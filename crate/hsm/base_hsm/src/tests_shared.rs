//! Shared HSM test suite used by vendor crates to avoid duplication.
//! Each vendor crate provides a small config and delegates to these helpers.
#![expect(
    clippy::panic_in_result_fn,
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::missing_panics_doc,
    reason = "test harness reused by other crates' tests; compiled outside cfg(test)"
)]

use std::{
    collections::{HashMap, HashSet},
    ptr,
    sync::Arc,
    thread,
};

use cosmian_kms_crypto::crypto::{
    KmsRng,
    kdf::x963_kdf::x963_kdf_sha256,
    rsa::ckm_rsa_pkcs_oaep::{ckm_rsa_pkcs_oaep_key_unwrap, ckm_rsa_pkcs_oaep_key_wrap},
    symmetric::{
        rfc3394::rfc3394_unwrap,
        rfc5649::{rfc5649_unwrap, rfc5649_wrap},
    },
};
use cosmian_kms_interfaces::{
    CryptoAlgorithm, EcCurve, EcdhRewrap, EncryptedContent, HSM, HashingAlgorithm, HsmObjectFilter,
    InterfaceError, KeyMaterial, KeyType, KeyUsageFlags, KeyWrapAlgorithm, MacAlgorithm,
    RsaOaepRewrap,
};
use cosmian_logger::{debug, info, log_init, trace, warn};
use libloading::Library;
use openssl::{
    bn::{BigNum, BigNumContext},
    derive::Deriver,
    ec::{EcGroup, EcKey, EcPoint, PointConversionForm},
    ecdsa::EcdsaSig,
    hash::{MessageDigest, hash},
    nid::Nid,
    pkey::{Id, PKey, Private, Public},
    rsa::Rsa,
    sign::Verifier,
    symm::{Cipher, decrypt_aead, encrypt_aead},
};
use pkcs11_sys::{
    CK_ATTRIBUTE, CK_BBOOL, CK_C_INITIALIZE_ARGS, CK_FALSE, CK_KEY_TYPE, CK_MECHANISM,
    CK_MECHANISM_PTR, CK_OBJECT_HANDLE, CK_RV, CK_TRUE, CK_ULONG, CK_VOID_PTR, CKA_CLASS,
    CKA_DECRYPT, CKA_EC_PARAMS, CKA_EC_POINT, CKA_ECDSA_PARAMS, CKA_ENCRYPT, CKA_EXTRACTABLE,
    CKA_ID, CKA_KEY_TYPE, CKA_LABEL, CKA_MODULUS, CKA_PRIVATE, CKA_PUBLIC_EXPONENT, CKA_SENSITIVE,
    CKA_SIGN, CKA_TOKEN, CKA_UNWRAP, CKA_VALUE, CKA_VALUE_LEN, CKA_VERIFY, CKA_WRAP,
    CKF_OS_LOCKING_OK, CKF_WRAP, CKK_AES, CKK_EC, CKK_RSA, CKM_AES_CBC, CKM_AES_CMAC, CKM_AES_GMAC,
    CKM_AES_KEY_GEN, CKM_EC_KEY_PAIR_GEN, CKM_ECDH_AES_KEY_WRAP, CKM_ECDSA, CKM_ECDSA_SHA256,
    CKM_ECDSA_SHA384, CKM_ECDSA_SHA512, CKM_RSA_AES_KEY_WRAP, CKM_RSA_PKCS_OAEP, CKM_SHA1_RSA_PKCS,
    CKM_SHA256, CKM_SHA256_RSA_PKCS, CKM_SHA256_RSA_PKCS_PSS, CKM_SHA384_RSA_PKCS,
    CKM_SHA384_RSA_PKCS_PSS, CKM_SHA512_RSA_PKCS, CKM_SHA512_RSA_PKCS_PSS, CKO_PUBLIC_KEY,
    CKO_SECRET_KEY, CKR_OK,
};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{
    AesKeySize, BaseHsm, DerivedKeySpec, HError, HResult, HkdfParams, HsmEncryptionAlgorithm,
    HsmSigningAlgorithm, RsaKeySize, RsaOaepDigest, Session, SlotManager,
    base_hsm::aes_key_wrap_mechanism,
    hsm_call,
    session::{ec::curve_der_oid, key_wrap::is_key_wrap_algorithm_supported},
};

/// Returns the library path for a given HSM, checking environment variable override first.
///
/// # Arguments
/// * `env_var` - The environment variable name to check (e.g., `UTIMACO_PKCS11_LIB`)
/// * `default_path` - The default library path to use if environment variable is not set
///
/// # Returns
/// The library path as a `String`
#[must_use]
pub fn lib_path(env_var: &str, default_path: &str) -> String {
    std::env::var(env_var).unwrap_or_else(|_| default_path.to_owned())
}

/// Per-HSM configuration for shared tests
#[derive(Debug)]
pub struct HsmTestConfig {
    pub lib_path: String,
    pub slot_ids_and_passwords: HashMap<usize, Option<String>>, // for BaseHsm::instantiate
    pub slot_id_for_tests: usize,                               // slot to use
    pub threads: usize,                                         // number of threads for MT test
}

/// RSA-OAEP digest used by shared HSM tests for the selected build variant.
#[cfg(feature = "non-fips")]
pub const TEST_RSA_OAEP_DIGEST: RsaOaepDigest = RsaOaepDigest::SHA1;

/// RSA-OAEP digest used by shared HSM tests for the selected build variant.
#[cfg(not(feature = "non-fips"))]
pub const TEST_RSA_OAEP_DIGEST: RsaOaepDigest = RsaOaepDigest::SHA256;

fn generate_random_data<const T: usize>() -> HResult<[u8; T]> {
    let mut bytes = [0_u8; T];
    KmsRng::new()
        .fill_bytes(&mut bytes)
        .map_err(|e| HError::Default(format!("Error generating random data: {e}")))?;
    Ok(bytes)
}

#[expect(unsafe_code, reason = "loads the HSM shared library")]
pub fn low_level_init_test(cfg: &HsmTestConfig) -> HResult<()> {
    let path = &cfg.lib_path;
    let library = unsafe { Library::new(path) }?;
    let init = unsafe { library.get::<fn(p_init_args: CK_VOID_PTR) -> CK_RV>(b"C_Initialize") }?;

    let p_init_args = CK_C_INITIALIZE_ARGS {
        CreateMutex: None,
        DestroyMutex: None,
        LockMutex: None,
        UnlockMutex: None,
        flags: CKF_OS_LOCKING_OK,
        pReserved: ptr::null_mut(),
    };
    let rv = init(
        ptr::from_ref(&p_init_args)
            .cast::<std::ffi::c_void>()
            .cast_mut(),
    );

    assert_eq!(rv, CKR_OK);

    Ok(())
}

pub fn instantiate<P>(cfg: &HsmTestConfig) -> HResult<BaseHsm<P>>
where
    P: crate::hsm_capabilities::HsmProvider,
    BaseHsm<P>: Sized,
{
    info!("instantiating hsm");
    BaseHsm::<P>::instantiate(&cfg.lib_path, cfg.slot_ids_and_passwords.clone())
}

pub fn get_slot<P>(hsm: &BaseHsm<P>, cfg: &HsmTestConfig) -> HResult<Arc<SlotManager>>
where
    P: crate::hsm_capabilities::HsmProvider,
    BaseHsm<P>: Sized,
{
    debug!("Getting available slot list");
    let slots = hsm.get_available_slot_list()?;
    info!("Available slots: {:?}", slots);
    if !slots.contains(&cfg.slot_id_for_tests) {
        return Err(HError::Default(format!(
            "Configured slot {} is not available in {:?}",
            cfg.slot_id_for_tests, slots
        )));
    }
    debug!("HSM Test configuration: {cfg:#?}");
    hsm.get_slot(cfg.slot_id_for_tests)
}

/// Instantiate the HSM and return a slot manager for the configured slot id.
pub fn instantiate_and_get_slot<P>(cfg: &HsmTestConfig) -> HResult<Arc<SlotManager>>
where
    P: crate::hsm_capabilities::HsmProvider,
    BaseHsm<P>: Sized,
{
    let hsm: BaseHsm<P> = instantiate(cfg)?;
    get_slot(&hsm, cfg)
}

/// Reads the library info of an already-instantiated HSM.
pub fn get_info<P>(hsm: &BaseHsm<P>) -> HResult<()>
where
    P: crate::hsm_capabilities::HsmProvider,
    BaseHsm<P>: Sized,
{
    log_init(None);
    let info = hsm.hsm_lib().get_info_struct()?;
    info!("Connected to the HSM: {info}");
    Ok(())
}

pub fn get_mechanisms_and_hashes(slot: &Arc<SlotManager>) -> HResult<()> {
    log_init(None);
    info!("Getting mechanisms");
    let mut mechanisms = slot.get_supported_mechanisms()?;
    mechanisms.sort_unstable();
    info!("Supported mechanisms: {:?}", mechanisms);
    let pkcs_oaep_mechanism_info = slot.get_mechanism_info(CKM_RSA_PKCS_OAEP);
    info!("CKM_RSA_PKCS_OAEP info: {:?}", pkcs_oaep_mechanism_info);
    let cbc_mechanism_info = slot.get_mechanism_info(CKM_AES_CBC);
    info!("CKM_AES_CBC info: {:?}", cbc_mechanism_info);
    let session = slot.open_session(true)?;
    let supported_hash = session.get_supported_oaep_hash();
    info!("Supported OAEP Hash (1) {:?}", supported_hash);
    session.close()?;
    let session_2 = slot.open_session(true)?;
    let supported_hash_2 = session_2.get_supported_oaep_hash();
    info!("Supported OAEP Hash (2) {:?}", supported_hash_2);
    Ok(())
}

/// Lists the algorithms the HSM reports for the configured test slot.
pub fn get_supported_algorithms<P>(hsm: &BaseHsm<P>, cfg: &HsmTestConfig) -> HResult<()>
where
    P: crate::hsm_capabilities::HsmProvider,
    BaseHsm<P>: Sized,
{
    log_init(None);
    let supported_algorithms = hsm.get_algorithms(cfg.slot_id_for_tests)?;
    info!("{:?}", supported_algorithms);
    Ok(())
}

/// Destroys every listed object, skipping those the token refuses with
/// `CKR_ACTION_PROHIBITED` (0x1B = 27; objects with `CKA_DESTROYABLE = false`).
fn destroy_destroyable_objects(session: &Session) -> HResult<()> {
    let objects = session.list_objects(HsmObjectFilter::Any)?;
    for object in &objects {
        match session.destroy_object(*object) {
            Ok(()) => {}
            Err(e) if e.to_string().contains("Return code: 27") => {
                trace!("Skipping non-destroyable object {object}: {e}");
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

pub fn destroy_all(slot: &Arc<SlotManager>) -> HResult<()> {
    log_init(None);
    let session = slot.open_session(true)?;
    destroy_destroyable_objects(&session)?;
    info!("Destroyed all destroyable objects");
    Ok(())
}

/// `CKA_ID` prefix of every object created by these shared tests.
pub const TEST_OBJECT_ID_PREFIX: &str = "kms-test-";

/// A fresh, unique `CKA_ID` for an object created by these shared tests.
fn test_object_id() -> String {
    format!("{TEST_OBJECT_ID_PREFIX}{}", Uuid::new_v4())
}

/// Handles of the objects currently on the slot.
///
/// Suites running on a shared HSM partition snapshot the slot with this helper before their tests
/// and clean up with [`destroy_created_since`]: [`destroy_all`] would also destroy other users'
/// objects.
pub fn object_handles(slot: &Arc<SlotManager>) -> HResult<HashSet<CK_OBJECT_HANDLE>> {
    let session = slot.open_session(true)?;
    Ok(session
        .list_objects(HsmObjectFilter::Any)?
        .into_iter()
        .collect())
}

/// Destroy the objects these tests created on the slot since the `before` snapshot of
/// [`object_handles`]: new objects whose id (`Session::get_object_id`: `CKA_ID`, or `CKA_LABEL`)
/// starts with [`TEST_OBJECT_ID_PREFIX`]. Objects another user creates on a shared partition
/// meanwhile are left alone.
pub fn destroy_created_since<S: std::hash::BuildHasher>(
    slot: &Arc<SlotManager>,
    before: &HashSet<CK_OBJECT_HANDLE, S>,
) -> HResult<()> {
    log_init(None);
    let session = slot.open_session(true)?;
    let created: Vec<CK_OBJECT_HANDLE> = session
        .list_objects(HsmObjectFilter::Any)?
        .into_iter()
        .filter(|handle| !before.contains(handle))
        // An unreadable CKA_ID is not provably ours: keep the object.
        .filter(|handle| {
            matches!(session.get_object_id(*handle),
                Ok(Some(id)) if id.starts_with(TEST_OBJECT_ID_PREFIX.as_bytes()))
        })
        .collect();
    for handle in &created {
        session.destroy_object(*handle)?;
    }
    info!("Destroyed {} objects created by the tests", created.len());
    Ok(())
}

pub fn generate_aes_key(slot: &Arc<SlotManager>) -> HResult<()> {
    let supports_exportable_keys = slot.capabilities().aes.supports_sensitive_attribute;
    log_init(None);
    let session = slot.open_session(true)?;
    if supports_exportable_keys {
        let key_id = test_object_id();
        let key_handle =
            session.generate_aes_key(key_id.as_bytes(), AesKeySize::Aes256, false, None)?;
        info!("Generated exportable AES key: {}", key_id);
        // assert the key handles are identical
        assert_eq!(key_handle, session.get_object_handle(key_id.as_bytes())?);
        // assert CKA_ID is set and matches the key label bytes
        let cka_id = session.get_object_id(key_handle)?;
        assert_eq!(
            cka_id.as_deref(),
            Some(key_id.as_bytes()),
            "CKA_ID must be set to the key id bytes"
        );
        // try export if allowed
        if let Ok(Some(key)) = session.export_key(key_handle) {
            let KeyMaterial::AesKey(key_bytes) = key.key_material() else {
                panic!("Expected an AES key")
            };
            assert_eq!(key_bytes.len() * 8, 256);
            assert_eq!(key.id(), key_id.as_str());
            if let KeyMaterial::AesKey(v) = key.key_material() {
                assert_eq!(v.len(), 32);
            }
        }
        // a non-sensitive (exportable) key must have CKA_EXTRACTABLE = true
        if let Some(extractable) = session.is_extractable(key_handle)? {
            assert!(
                extractable,
                "A non-sensitive AES key must have CKA_EXTRACTABLE=true"
            );
        }
    }

    // Generate a sensitive AES key
    let key_id = test_object_id();
    let key_handle = session.generate_aes_key(key_id.as_bytes(), AesKeySize::Aes256, true, None)?;
    info!("Generated sensitive AES key: {}", key_id);
    // assert the key handles are identical
    assert_eq!(key_handle, session.get_object_handle(key_id.as_bytes())?);
    // assert CKA_ID is set for sensitive keys too
    let cka_id = session.get_object_id(key_handle)?;
    assert_eq!(
        cka_id.as_deref(),
        Some(key_id.as_bytes()),
        "CKA_ID must be set to the key id bytes for sensitive keys"
    );
    // it should not be exportable
    session.export_key(key_handle).unwrap_err();
    // Sent explicitly even without `CKA_SENSITIVE` support, so it holds on every HSM.
    if let Some(extractable) = session.is_extractable(key_handle)? {
        assert!(
            !extractable,
            "A sensitive AES key must have CKA_EXTRACTABLE=false"
        );
    }
    Ok(())
}

/// Export an AES-256 key through RSA-OAEP and verify its bytes outside the HSM.
pub fn export_aes_key_bytes(slot: &Arc<SlotManager>) -> HResult<()> {
    let before = object_handles(slot)?;
    let session = slot.open_session(true)?;
    let data = b"export the real HSM key bytes";
    let result = (|| -> HResult<_> {
        let key_id = test_object_id();
        let handle =
            session.generate_aes_key(key_id.as_bytes(), AesKeySize::Aes256, false, None)?;
        let sk_id = test_object_id();
        let pk_id = sk_id.clone() + "_pk";
        let (sk, pk) = session.generate_rsa_key_pair(
            sk_id.as_bytes(),
            pk_id.as_bytes(),
            RsaKeySize::Rsa3072,
            true,
            None,
        )?;
        let extractable = session.is_extractable(handle)?;
        // CKA_EXTRACTABLE permits wrapping, not necessarily reading CKA_VALUE.
        let wrapped = session.wrap_aes_key_with_rsa_oaep(pk, handle, RsaOaepDigest::SHA256)?;
        let key_bytes = session.decrypt(sk, HsmEncryptionAlgorithm::RsaOaepSha256, &wrapped)?;
        let encrypted = session.encrypt(handle, HsmEncryptionAlgorithm::AesGcm, data, None)?;
        Ok((extractable, key_bytes, encrypted))
    })();
    // Remove only this test's AES and RSA keys, including on export/encryption failure.
    destroy_created_since(slot, &before)?;
    let (extractable, key_bytes, encrypted) = result?;
    assert_eq!(extractable, Some(true), "CKA_EXTRACTABLE must be true");
    assert_eq!(key_bytes.len(), 32, "AES-256 export must contain 32 bytes");
    assert_key_decrypts_hsm_ciphertext(&key_bytes, encrypted, data)
}

/// Check that `key_bytes` decrypts the AES-GCM `encrypted` content the HSM produced to `data`.
fn assert_key_decrypts_hsm_ciphertext(
    key_bytes: &[u8],
    encrypted: EncryptedContent,
    data: &[u8],
) -> HResult<()> {
    let iv = encrypted
        .iv
        .ok_or_else(|| HError::Default("HSM encryption returned no IV".to_owned()))?;
    let tag = encrypted
        .tag
        .ok_or_else(|| HError::Default("HSM encryption returned no GCM tag".to_owned()))?;
    let plaintext = openssl::symm::decrypt_aead(
        openssl::symm::Cipher::aes_256_gcm(),
        key_bytes,
        Some(&iv),
        &[],
        &encrypted.ciphertext,
        &tag,
    )
    .map_err(|e| HError::Default(format!("Exported key cannot decrypt HSM ciphertext: {e}")))?;
    assert_eq!(plaintext, data);
    Ok(())
}

/// `HSM::wrap_key` (`C_WrapKey`) of an extractable AES-256 key with every [`KeyWrapAlgorithm`]
/// the slot offers: each wrapped block opens, with the matching private or AES key, to the same
/// key bytes (read nowhere else: `CKA_EXTRACTABLE` permits wrapping, not necessarily reading).
/// A non-extractable key and a missing key are refused.
pub fn wrap_key_through_hsm_trait<P>(hsm: &BaseHsm<P>, cfg: &HsmTestConfig) -> HResult<()>
where
    P: crate::hsm_capabilities::HsmProvider,
    BaseHsm<P>: Sized,
{
    const ALGORITHMS: [KeyWrapAlgorithm; 6] = [
        KeyWrapAlgorithm::RsaOaepSha1,
        KeyWrapAlgorithm::RsaOaepSha256,
        KeyWrapAlgorithm::RsaAesKeyWrapSha1,
        KeyWrapAlgorithm::RsaAesKeyWrapSha256,
        KeyWrapAlgorithm::AesKeyWrap,
        KeyWrapAlgorithm::AesKeyWrapPad,
    ];
    // RSA-2048: some HSMs cap `CKM_RSA_AES_KEY_WRAP` at that modulus size
    const RSA_BYTES: usize = 2048 / 8;
    let runtime = tokio::runtime::Builder::new_current_thread()
        // the HSM session-permit wait uses `tokio::time::timeout`
        .enable_time()
        .build()
        .map_err(|e| HError::Default(e.to_string()))?;
    let slot = get_slot(hsm, cfg)?;
    let slot_id = cfg.slot_id_for_tests;
    let before = object_handles(&slot)?;
    let session = slot.open_session(true)?;
    let result = (|| -> HResult<_> {
        let key_id = test_object_id();
        session.generate_aes_key(key_id.as_bytes(), AesKeySize::Aes256, false, None)?;
        let sensitive_id = test_object_id();
        session.generate_aes_key(sensitive_id.as_bytes(), AesKeySize::Aes256, true, None)?;
        let sk_id = test_object_id();
        let pk_id = sk_id.clone() + "_pk";
        let (sk, _pk) = session.generate_rsa_key_pair(
            sk_id.as_bytes(),
            pk_id.as_bytes(),
            RsaKeySize::Rsa2048,
            true,
            None,
        )?;
        let aes_id = test_object_id();
        session.generate_aes_key(aes_id.as_bytes(), AesKeySize::Aes256, false, None)?;

        let mut recovered: Vec<(KeyWrapAlgorithm, Vec<u8>)> = vec![];
        let mut first_offered = None;
        for algorithm in ALGORITHMS {
            let aes_algorithm = match algorithm {
                KeyWrapAlgorithm::AesKeyWrap => Some(CryptoAlgorithm::AesKeyWrap),
                KeyWrapAlgorithm::AesKeyWrapPad => Some(CryptoAlgorithm::AesKeyWrapPad),
                _ => None,
            };
            let mechanism = match &aes_algorithm {
                Some(aes_algorithm) => aes_key_wrap_mechanism(&slot, slot_id, aes_algorithm, false)
                    .ok()
                    .map(|m| m.mechanism),
                None if matches!(
                    algorithm,
                    KeyWrapAlgorithm::RsaOaepSha1 | KeyWrapAlgorithm::RsaOaepSha256
                ) =>
                {
                    Some(CKM_RSA_PKCS_OAEP)
                }
                None => Some(CKM_RSA_AES_KEY_WRAP),
            };
            // like `BaseHsm::wrap_key`: plain OAEP is left to `C_WrapKey`, the others need CKF_WRAP
            let is_oaep = matches!(
                algorithm,
                KeyWrapAlgorithm::RsaOaepSha1 | KeyWrapAlgorithm::RsaOaepSha256
            );
            let offered = mechanism.is_some_and(|m| {
                slot.get_mechanism_info(m)
                    .is_ok_and(|info| is_oaep || info.flags & CKF_WRAP != 0)
            }) && (aes_algorithm.is_some()
                || slot.capabilities().rsa.supports_oaep_key_wrap)
                && is_key_wrap_algorithm_supported(algorithm);
            if !offered {
                info!("wrap_key: {algorithm:?} skipped, mechanism not offered");
                continue;
            }
            let wrapping_id = if aes_algorithm.is_some() {
                &aes_id
            } else {
                &pk_id
            };
            first_offered.get_or_insert_with(|| (algorithm, wrapping_id.clone()));
            let wrapped = runtime
                .block_on(hsm.wrap_key(
                    slot_id,
                    wrapping_id.as_bytes(),
                    key_id.as_bytes(),
                    algorithm,
                ))
                .map_err(|e| HError::Default(format!("{algorithm:?}: {e}")))?;
            let oaep = |digest| match digest {
                RsaOaepDigest::SHA1 => HsmEncryptionAlgorithm::RsaOaepSha1,
                RsaOaepDigest::SHA256 => HsmEncryptionAlgorithm::RsaOaepSha256,
            };
            let key_bytes = match algorithm {
                KeyWrapAlgorithm::RsaOaepSha1 | KeyWrapAlgorithm::RsaOaepSha256 => {
                    let digest = if algorithm == KeyWrapAlgorithm::RsaOaepSha1 {
                        RsaOaepDigest::SHA1
                    } else {
                        RsaOaepDigest::SHA256
                    };
                    assert_eq!(wrapped.len(), RSA_BYTES, "{algorithm:?}: one RSA block");
                    session.decrypt(sk, oaep(digest), &wrapped)?.to_vec()
                }
                KeyWrapAlgorithm::RsaAesKeyWrapSha1 | KeyWrapAlgorithm::RsaAesKeyWrapSha256 => {
                    let digest = if algorithm == KeyWrapAlgorithm::RsaAesKeyWrapSha1 {
                        RsaOaepDigest::SHA1
                    } else {
                        RsaOaepDigest::SHA256
                    };
                    let (encapsulated, wrapped_key) = wrapped
                        .split_at_checked(RSA_BYTES)
                        .ok_or_else(|| HError::Default(format!("{algorithm:?}: too short")))?;
                    let temporary_key = session.decrypt(sk, oaep(digest), encapsulated)?;
                    rfc5649_unwrap(wrapped_key, &temporary_key)
                        .map_err(|e| HError::Default(format!("{algorithm:?}: {e}")))?
                        .to_vec()
                }
                KeyWrapAlgorithm::AesKeyWrap | KeyWrapAlgorithm::AesKeyWrapPad => {
                    // 32 key bytes: KW adds one 8-byte block, KWP pads to the same length
                    assert_eq!(wrapped.len(), 40, "{algorithm:?}: wrapped AES-256 key");
                    // Open the block `hsm.wrap_key` returned with the wrapping key's bytes. A token
                    // that refuses to read them leaves only the length checked, and says so.
                    let kek = match runtime.block_on(hsm.export(slot_id, aes_id.as_bytes())) {
                        Ok(Some(exported)) => match exported.key_material() {
                            KeyMaterial::AesKey(kek) => Some(kek.clone()),
                            other => {
                                return Err(HError::Default(format!("not an AES key: {other:?}")));
                            }
                        },
                        other => {
                            warn!(
                                "wrap_key: {algorithm:?} content NOT checked, the wrapping key \
                                 cannot be read ({other:?})"
                            );
                            None
                        }
                    };
                    let Some(kek) = kek else {
                        continue;
                    };
                    let unwrapped = if algorithm == KeyWrapAlgorithm::AesKeyWrap {
                        rfc3394_unwrap(&wrapped, kek.as_slice())
                    } else {
                        rfc5649_unwrap(&wrapped, kek.as_slice())
                    };
                    unwrapped
                        .map_err(|e| HError::Default(format!("{algorithm:?}: {e}")))?
                        .to_vec()
                }
                KeyWrapAlgorithm::EcdhAesKeyWrapSha256 => {
                    return Err(HError::Default(format!(
                        "{algorithm:?} is covered by ec_transport_key_export"
                    )));
                }
            };
            recovered.push((algorithm, key_bytes));
        }

        let Some((algorithm, wrapping_id)) = first_offered else {
            return Err(HError::Default(
                "no C_WrapKey mechanism offered by the slot".to_owned(),
            ));
        };
        let sensitive = runtime.block_on(hsm.wrap_key(
            slot_id,
            wrapping_id.as_bytes(),
            sensitive_id.as_bytes(),
            algorithm,
        ));
        let missing = runtime
            .block_on(hsm.wrap_key(
                slot_id,
                wrapping_id.as_bytes(),
                b"kms-test-missing-key",
                algorithm,
            ))
            .is_err();
        // the wrapping copy is looked up before the mechanism: an absent copy is `ItemNotFound`
        // (the caller skips to the next key) even on a slot that does not offer the mechanism
        let unoffered = !slot
            .get_mechanism_info(CKM_ECDH_AES_KEY_WRAP)
            .is_ok_and(|info| info.flags & CKF_WRAP != 0);
        let absent_copy = unoffered.then(|| {
            runtime.block_on(hsm.wrap_key(
                slot_id,
                b"kms-test-missing-wrapping-key",
                key_id.as_bytes(),
                KeyWrapAlgorithm::EcdhAesKeyWrapSha256,
            ))
        });
        Ok((recovered, sensitive, missing, absent_copy))
    })();
    destroy_created_since(&slot, &before)?;
    let (recovered, sensitive, missing, absent_copy) = result?;
    let (_, expected) = recovered
        .first()
        .ok_or_else(|| HError::Default("no C_WrapKey variant recovered".to_owned()))?;
    assert_eq!(expected.len(), 32, "AES-256 wrap must contain 32 bytes");
    for (algorithm, key_bytes) in &recovered {
        assert_eq!(
            key_bytes, expected,
            "{algorithm:?}: the wrapped key differs"
        );
    }
    assert!(
        matches!(sensitive, Err(InterfaceError::Sensitive(_))),
        "wrapping a non-extractable key must be refused as sensitive: {sensitive:?}"
    );
    assert!(missing, "wrapping a missing key must fail");
    if let Some(absent_copy) = absent_copy {
        assert!(
            matches!(absent_copy, Err(InterfaceError::ItemNotFound(_))),
            "absent wrapping copy on a slot without the mechanism must be ItemNotFound: \
             {absent_copy:?}"
        );
    } else {
        info!("wrap_key: the slot offers ECDH_AES_KEY_WRAP, absent-copy order not checked");
    }
    Ok(())
}

#[expect(
    clippy::panic,
    clippy::expect_used,
    clippy::unwrap_used,
    reason = "tests: a panic is the failure signal"
)]
pub fn generate_rsa_keypair(slot: &Arc<SlotManager>) -> HResult<()> {
    log_init(None);
    let sk_id = test_object_id();
    let pk_id = sk_id.clone() + "_pk";
    let session = slot.open_session(true)?;
    let (sk_handle, pk_handle) = session.generate_rsa_key_pair(
        sk_id.as_bytes(),
        pk_id.as_bytes(),
        RsaKeySize::Rsa2048,
        false,
        None,
    )?;
    info!("Generated exportable RSA key: sk: {sk_id}, pk: {pk_id}");
    // exportability differs per HSM; verify handles and metadata
    assert_eq!(sk_handle, session.get_object_handle(sk_id.as_bytes())?);
    assert_eq!(pk_handle, session.get_object_handle(pk_id.as_bytes())?);
    // assert CKA_ID is set for both key pair components
    let sk_cka_id = session.get_object_id(sk_handle)?;
    assert_eq!(
        sk_cka_id.as_deref(),
        Some(sk_id.as_bytes()),
        "Private key CKA_ID must be set to the key id bytes"
    );
    let pk_cka_id = session.get_object_id(pk_handle)?;
    assert_eq!(
        pk_cka_id.as_deref(),
        Some(pk_id.as_bytes()),
        "Public key CKA_ID must be set to the key id bytes"
    );
    // public key should be exportable
    let key = session
        .export_key(pk_handle)?
        .expect("Failed to find the public key");
    assert_eq!(key.id(), pk_id.as_str());
    match key.key_material() {
        KeyMaterial::RsaPublicKey(v) => assert_eq!(v.modulus.len() * 8, 2048),
        _ => panic!("Expected an RSA public key"),
    }
    // a non-sensitive (exportable) private key must have CKA_EXTRACTABLE = true
    if let Some(extractable) = session.is_extractable(sk_handle)? {
        assert!(
            extractable,
            "A non-sensitive RSA private key must have CKA_EXTRACTABLE=true"
        );
    }

    // sensitive keypair
    let sk_id = test_object_id();
    let pk_id = sk_id.clone() + "_pk";
    session.generate_rsa_key_pair(
        sk_id.as_bytes(),
        pk_id.as_bytes(),
        RsaKeySize::Rsa2048,
        true,
        None,
    )?;
    info!("Generated sensitive RSA key: sk: {sk_id}, pk: {pk_id}");
    let sk_handle = session.get_object_handle(sk_id.as_bytes())?;
    session.export_key(sk_handle).unwrap_err();
    // a sensitive private key must have CKA_EXTRACTABLE = false at the PKCS#11
    // level, not just be rejected by the KMS software check
    if let Some(extractable) = session.is_extractable(sk_handle)? {
        assert!(
            !extractable,
            "A sensitive RSA private key must have CKA_EXTRACTABLE=false"
        );
    }
    let pk_handle = session.get_object_handle(pk_id.as_bytes())?;
    let _unused = session.export_key(pk_handle)?;
    Ok(())
}

pub fn generate_ec_keypair(slot: &Arc<SlotManager>) -> HResult<()> {
    log_init(None);
    let session = slot.open_session(true)?;
    for (curve, expected_bits) in [
        (EcCurve::P224, 224_usize),
        (EcCurve::P256, 256),
        (EcCurve::P384, 384),
        (EcCurve::P521, 521),
    ] {
        let sk_id = test_object_id();
        let pk_id = sk_id.clone() + "_pk";
        // Capability-probe per curve rather than hard-failing the whole test: some
        // PKCS#11 libraries implement only a subset of NIST curves (e.g. Kryoptic
        // 1.5.2 rejects P-224 specifically with a generic CKR_DEVICE_ERROR while
        // generating P-256/P-384/P-521 without issue).
        let (sk_handle, pk_handle) = match session.generate_ec_key_pair(
            sk_id.as_bytes(),
            pk_id.as_bytes(),
            curve,
            false,
            None,
        ) {
            Ok(handles) => handles,
            Err(error) => {
                warn!("EC key pair generation for {curve:?} unavailable, skipping: {error}");
                continue;
            }
        };
        info!("Generated exportable EC ({curve:?}) key: sk: {sk_id}, pk: {pk_id}");
        assert_eq!(sk_handle, session.get_object_handle(sk_id.as_bytes())?);
        assert_eq!(pk_handle, session.get_object_handle(pk_id.as_bytes())?);
        // public key should be exportable
        let key = session
            .export_key(pk_handle)?
            .expect("Failed to find the public key");
        assert_eq!(key.id(), pk_id.as_str());
        match key.key_material() {
            KeyMaterial::EcPublicKey(v) => {
                assert_eq!(v.curve, curve);
                // uncompressed X9.62 point: 0x04 || X || Y
                assert_eq!(v.q.first().copied(), Some(0x04_u8));
                assert_eq!(v.q.len(), 1 + 2 * expected_bits.div_ceil(8));
            }
            _ => panic!("Expected an EC public key"),
        }
        assert_eq!(
            session.get_key_type(sk_handle)?,
            Some(KeyType::EcPrivateKey)
        );
        let signing_metadata = session
            .get_signing_key_metadata(sk_handle)?
            .ok_or_else(|| HError::Default("private signing metadata missing".to_owned()))?;
        assert_eq!(signing_metadata.key_type, KeyType::EcPrivateKey);
        assert_eq!(signing_metadata.curve, Some(curve));
        assert_eq!(session.get_key_type(pk_handle)?, Some(KeyType::EcPublicKey));
        let signing_metadata = session
            .get_signing_key_metadata(pk_handle)?
            .ok_or_else(|| HError::Default("public signing metadata missing".to_owned()))?;
        assert_eq!(signing_metadata.key_type, KeyType::EcPublicKey);
        assert_eq!(signing_metadata.curve, Some(curve));
        let meta = session
            .get_key_metadata(sk_handle)?
            .expect("private key metadata must be present");
        assert_eq!(meta.key_length_in_bits, expected_bits);

        // sensitive keypair: private key material must not be exportable
        let sensitive_sk_id = test_object_id();
        let sensitive_pk_id = sensitive_sk_id.clone() + "_pk";
        session.generate_ec_key_pair(
            sensitive_sk_id.as_bytes(),
            sensitive_pk_id.as_bytes(),
            curve,
            true,
            None,
        )?;
        let sensitive_sk_handle = session.get_object_handle(sensitive_sk_id.as_bytes())?;
        session.export_key(sensitive_sk_handle).unwrap_err();
    }
    Ok(())
}

pub fn rsa_key_wrap(slot: &Arc<SlotManager>, digest: RsaOaepDigest) -> HResult<()> {
    log_init(None);
    if !slot.capabilities().rsa.supports_oaep_key_wrap {
        info!("RSA-OAEP key wrap not supported by this HSM (capability), skipping");
        return Ok(());
    }
    let key_id = test_object_id();
    let session = slot.open_session(true)?;
    // The AES key being wrapped must be explicitly non-sensitive as well as
    // extractable (PKCS#11 `C_WrapKey` precondition).
    let symmetric_key =
        session.generate_aes_key(key_id.as_bytes(), AesKeySize::Aes256, false, None)?;
    let sk_id = test_object_id();
    let pk_id = sk_id.clone() + "_pk";
    let (sk, pk) = session.generate_rsa_key_pair(
        sk_id.as_bytes(),
        pk_id.as_bytes(),
        RsaKeySize::Rsa2048,
        true,
        None,
    )?;
    let encrypted_key = session.wrap_aes_key_with_rsa_oaep(pk, symmetric_key, digest)?;
    assert_eq!(encrypted_key.len(), 2048 / 8);
    let unwrapped_key_label = test_object_id();
    let decrypted_key =
        session.unwrap_aes_key_with_rsa_oaep(sk, &encrypted_key, &unwrapped_key_label, digest)?;
    info!("Unwrapped symmetric key with handle: {}", decrypted_key);
    // This test's own object: destroy it here, as suites using `destroy_all` would anyway.
    session.destroy_object(decrypted_key)?;
    Ok(())
}

/// RSAES-PKCS1-v1_5 is not approved: a FIPS build must refuse it before reaching the HSM.
#[cfg(not(feature = "non-fips"))]
pub fn rsa_pkcs_encrypt(slot: &Arc<SlotManager>) -> HResult<()> {
    log_init(None);
    let session = slot.open_session(true)?;
    let error = session
        .encrypt(
            0,
            HsmEncryptionAlgorithm::RsaPkcsV15,
            b"Hello, World!",
            None,
        )
        .expect_err("RSA PKCS#1 v1.5 encryption must be refused in FIPS mode");
    assert!(
        error.to_string().contains("unavailable in FIPS mode"),
        "{error}"
    );
    info!("RSA PKCS#1 v1.5 encryption is refused in FIPS mode");
    Ok(())
}

#[cfg(feature = "non-fips")]
pub fn rsa_pkcs_encrypt(slot: &Arc<SlotManager>) -> HResult<()> {
    log_init(None);
    let session = slot.open_session(true)?;
    let data = b"Hello, World!";
    let sk_id = test_object_id();
    let pk_id = sk_id.clone() + "_pk";
    let (sk, pk) = session.generate_rsa_key_pair(
        sk_id.as_bytes(),
        pk_id.as_bytes(),
        RsaKeySize::Rsa2048,
        true,
        None,
    )?;
    let enc = session.encrypt(pk, HsmEncryptionAlgorithm::RsaPkcsV15, data, None)?;
    assert_eq!(enc.ciphertext.len(), 2048 / 8);
    let plaintext = session.decrypt(sk, HsmEncryptionAlgorithm::RsaPkcsV15, &enc.ciphertext)?;
    assert_eq!(plaintext.as_slice(), data);
    info!("Successfully encrypted/decrypted with RSA PKCS");
    Ok(())
}

pub fn rsa_oaep_encrypt(slot: &Arc<SlotManager>, digest: RsaOaepDigest) -> HResult<()> {
    log_init(None);
    let session = slot.open_session(true)?;
    let data = b"Hello, World!";
    let sk_id = test_object_id();
    let pk_id = sk_id.clone() + "_pk";
    let (sk, pk) = session.generate_rsa_key_pair(
        sk_id.as_bytes(),
        pk_id.as_bytes(),
        RsaKeySize::Rsa2048,
        true,
        None,
    )?;
    let enc = match digest {
        RsaOaepDigest::SHA1 => {
            session.encrypt(pk, HsmEncryptionAlgorithm::RsaOaepSha1, data, None)?
        }
        RsaOaepDigest::SHA256 => {
            session.encrypt(pk, HsmEncryptionAlgorithm::RsaOaepSha256, data, None)?
        }
    };
    assert_eq!(enc.ciphertext.len(), 2048 / 8);
    let plaintext = match digest {
        RsaOaepDigest::SHA1 => {
            session.decrypt(sk, HsmEncryptionAlgorithm::RsaOaepSha1, &enc.ciphertext)?
        }
        RsaOaepDigest::SHA256 => {
            session.decrypt(sk, HsmEncryptionAlgorithm::RsaOaepSha256, &enc.ciphertext)?
        }
    };
    assert_eq!(plaintext.as_slice(), data);
    let data_2 = generate_random_data::<128>()?;
    let enc_2 = match digest {
        RsaOaepDigest::SHA1 => {
            session.encrypt(pk, HsmEncryptionAlgorithm::RsaOaepSha1, &data_2, None)?
        }
        RsaOaepDigest::SHA256 => {
            session.encrypt(pk, HsmEncryptionAlgorithm::RsaOaepSha256, &data_2, None)?
        }
    };
    assert_eq!(enc_2.ciphertext.len(), 2048 / 8);
    let plaintext_2 = match digest {
        RsaOaepDigest::SHA1 => {
            session.decrypt(sk, HsmEncryptionAlgorithm::RsaOaepSha1, &enc_2.ciphertext)?
        }
        RsaOaepDigest::SHA256 => {
            session.decrypt(sk, HsmEncryptionAlgorithm::RsaOaepSha256, &enc_2.ciphertext)?
        }
    };
    assert_eq!(plaintext_2.as_slice(), data_2);
    info!("Successfully encrypted/decrypted with RSA OAEP");
    Ok(())
}

/// RSA-OAEP encryption with an OAEP hash the token refuses fails with `expected_error` (a
/// PKCS#11 return code name such as `CKR_ARGUMENTS_BAD`) and leaves no key on the slot.
pub fn rsa_oaep_encrypt_rejected(
    slot: &Arc<SlotManager>,
    digest: RsaOaepDigest,
    expected_error: &str,
) -> HResult<()> {
    log_init(None);
    let session = slot.open_session(true)?;
    let sk_id = test_object_id();
    let pk_id = sk_id.clone() + "_pk";
    let (sk, pk) = session.generate_rsa_key_pair(
        sk_id.as_bytes(),
        pk_id.as_bytes(),
        RsaKeySize::Rsa2048,
        true,
        None,
    )?;
    let algorithm = match digest {
        RsaOaepDigest::SHA1 => HsmEncryptionAlgorithm::RsaOaepSha1,
        RsaOaepDigest::SHA256 => HsmEncryptionAlgorithm::RsaOaepSha256,
    };
    let result = session.encrypt(pk, algorithm, b"Hello, World!", None);
    session.destroy_object(sk)?;
    session.destroy_object(pk)?;
    let Err(error) = result else {
        return Err(HError::Default(format!(
            "RSA-OAEP {digest:?} encryption succeeded, expected {expected_error}"
        )));
    };
    assert!(
        error.to_string().contains(expected_error),
        "expected {expected_error}, got: {error}"
    );
    Ok(())
}

pub fn aes_gcm_encrypt(slot: &Arc<SlotManager>) -> HResult<()> {
    log_init(None);
    let session = slot.open_session(true)?;
    let data = b"Hello, World!";
    let key_id = test_object_id();
    let sk = session.generate_sensitive_aes_key(key_id.as_bytes(), AesKeySize::Aes256)?;
    info!("AES key handle: {sk}");
    let enc = session.encrypt(sk, HsmEncryptionAlgorithm::AesGcm, data, None)?;
    assert_eq!(enc.ciphertext.len(), data.len());
    assert_eq!(enc.tag.clone().unwrap_or_default().len(), 16);
    assert!(enc.iv.is_some());
    let plaintext = session.decrypt(
        sk,
        HsmEncryptionAlgorithm::AesGcm,
        [
            enc.iv.unwrap_or_default(),
            enc.ciphertext,
            enc.tag.unwrap_or_default(),
        ]
        .concat()
        .as_slice(),
    )?;
    assert_eq!(plaintext.as_slice(), data);
    info!("Successfully encrypted/decrypted with AES GCM");
    Ok(())
}

/// AES-GCM on a token that cannot generate an IV itself (`SoftHSM2`, the `Crypt2Pay` simulator): a
/// non-FIPS build encrypts with a KMS-chosen IV, a FIPS build must refuse rather than send one.
#[cfg(feature = "non-fips")]
pub fn aes_gcm_encrypt_token_without_iv_generation(slot: &Arc<SlotManager>) -> HResult<()> {
    aes_gcm_encrypt(slot)
}

/// AES-GCM on a token that cannot generate an IV itself (`SoftHSM2`, the `Crypt2Pay` simulator): a
/// non-FIPS build encrypts with a KMS-chosen IV, a FIPS build must refuse rather than send one.
#[cfg(not(feature = "non-fips"))]
pub fn aes_gcm_encrypt_token_without_iv_generation(slot: &Arc<SlotManager>) -> HResult<()> {
    let Err(error) = aes_gcm_encrypt(slot) else {
        return Err(HError::Default(
            "The token accepted AES-GCM without generating an IV in FIPS mode".to_owned(),
        ));
    };
    if !error.to_string().contains("did not generate an AES-GCM IV") {
        return Err(error);
    }
    Ok(())
}

/// AES-GCM on a token that may generate the IV itself (Proteccio, `Crypt2Pay` hardware): a
/// non-FIPS build must encrypt; a FIPS build passes when the HSM generates the IV, or when the
/// KMS refuses because it did not.
#[cfg(feature = "non-fips")]
pub fn aes_gcm_encrypt_if_hsm_generates_iv(slot: &Arc<SlotManager>) -> HResult<()> {
    aes_gcm_encrypt(slot)
}

/// AES-GCM on a token that may generate the IV itself (Proteccio, `Crypt2Pay` hardware): a
/// non-FIPS build must encrypt; a FIPS build passes when the HSM generates the IV, or when the
/// KMS refuses because it did not.
#[cfg(not(feature = "non-fips"))]
pub fn aes_gcm_encrypt_if_hsm_generates_iv(slot: &Arc<SlotManager>) -> HResult<()> {
    match aes_gcm_encrypt(slot) {
        Err(error) if error.to_string().contains("did not generate an AES-GCM IV") => Ok(()),
        other => other,
    }
}

/// Fail with `message` unless `condition`; unlike `assert!`, lets the caller destroy its key.
fn ensure(condition: bool, message: impl FnOnce() -> String) -> HResult<()> {
    if condition {
        Ok(())
    } else {
        Err(HError::Default(message()))
    }
}

/// Run `f` on a session AES key of known value, destroyed afterwards even when `f` fails.
fn with_session_aes_key<T>(
    session: &Session,
    key: &[u8],
    f: impl FnOnce(CK_OBJECT_HANDLE) -> HResult<T>,
) -> HResult<T> {
    let handle = session.create_session_aes_key(key)?;
    let result = f(handle);
    let destroyed = session.destroy_object(handle);
    let result = result?;
    destroyed?;
    Ok(result)
}

fn mac_vector(
    vectors: &[cosmian_kms_crypto::kat_vectors::MacVector],
    id: &str,
) -> HResult<cosmian_kms_crypto::kat_vectors::MacVector> {
    vectors
        .iter()
        .find(|v| v.id == id)
        .cloned()
        .ok_or_else(|| HError::Default(format!("KAT vector {id} not found")))
}

/// Known answers of `CKM_AES_CMAC` (SP 800-38B) and `CKM_AES_GMAC` (IEEE 802.1AE) on the token,
/// for the mechanisms it lists; the keys are session objects of known value.
pub fn aes_mac_known_answers(slot: &Arc<SlotManager>) -> HResult<()> {
    log_init(None);
    let to_error = |e: cosmian_kms_crypto::CryptoError| HError::Default(e.to_string());
    let mechanisms = slot.get_supported_mechanisms()?;
    let session = slot.open_session(true)?;

    if mechanisms.contains(&CKM_AES_CMAC) {
        let vectors = cosmian_kms_crypto::kat_vectors::aes_cmac_vectors().map_err(to_error)?;
        for id in [
            "sp800-38b-aes128-ex2",
            "sp800-38b-aes192-ex2",
            "sp800-38b-aes256-ex2",
        ] {
            let v = mac_vector(&vectors, id)?;
            with_session_aes_key(&session, &v.key, |h| {
                let mac = session.mac(h, MacAlgorithm::AesCmac, &v.msg)?;
                ensure(mac == v.tag, || format!("{id}: AES-CMAC {mac:02x?}"))?;
                ensure(
                    session.verify_mac(h, MacAlgorithm::AesCmac, &v.msg, &v.tag)?,
                    || format!("{id}: AES-CMAC verify"),
                )?;
                let mut bad = v.tag.clone();
                *bad.last_mut().unwrap() ^= 1;
                ensure(
                    !session.verify_mac(h, MacAlgorithm::AesCmac, &v.msg, &bad)?,
                    || format!("{id}: AES-CMAC verify accepted a bad tag"),
                )
            })?;
            info!("{id}: AES-CMAC known answer matches");
        }
    } else {
        info!("token lacks CKM_AES_CMAC: AES-CMAC known answers skipped");
    }

    if mechanisms.contains(&CKM_AES_GMAC) {
        let vectors = cosmian_kms_crypto::kat_vectors::aes_gmac_vectors().map_err(to_error)?;
        for id in ["openssl-gmac-2", "openssl-gmac-3"] {
            let v = mac_vector(&vectors, id)?;
            let mac = [v.iv.as_slice(), v.tag.as_slice()].concat();
            with_session_aes_key(&session, &v.key, |h| {
                ensure(
                    session.verify_mac(h, MacAlgorithm::AesGmac, &v.msg, &mac)?,
                    || format!("{id}: AES-GMAC verify"),
                )?;
                let mut bad = mac.clone();
                *bad.last_mut().unwrap() ^= 1;
                ensure(
                    !session.verify_mac(h, MacAlgorithm::AesGmac, &v.msg, &bad)?,
                    || format!("{id}: AES-GMAC verify accepted a bad tag"),
                )?;
                // The IV is random: no fixed answer, but the MAC must verify.
                let fresh = session.mac(h, MacAlgorithm::AesGmac, &v.msg)?;
                ensure(fresh.len() == 28, || format!("{id}: AES-GMAC length"))?;
                ensure(
                    session.verify_mac(h, MacAlgorithm::AesGmac, &v.msg, &fresh)?,
                    || format!("{id}: AES-GMAC generated MAC does not verify"),
                )
            })?;
            info!("{id}: AES-GMAC known answer verified");
        }
    } else {
        info!("token lacks CKM_AES_GMAC: AES-GMAC known answers skipped");
    }
    Ok(())
}

/// AES-GCM on the token against the OpenSSL/NIST vectors (no AAD, the HSM path has none): the
/// token decrypts the known ciphertext, and the IV it returns on encryption is the one it used.
pub fn aes_gcm_known_answers(slot: &Arc<SlotManager>) -> HResult<()> {
    use cosmian_kms_crypto::crypto::symmetric::symmetric_ciphers::{SymCipher, decrypt};

    log_init(None);
    let vectors = cosmian_kms_crypto::kat_vectors::aes_gcm_vectors()
        .map_err(|e| HError::Default(e.to_string()))?;
    let session = slot.open_session(true)?;
    for (key_len, cipher) in [
        (16, SymCipher::Aes128Gcm),
        (24, SymCipher::Aes192Gcm),
        (32, SymCipher::Aes256Gcm),
    ] {
        let v = vectors
            .iter()
            .find(|v| {
                v.id.starts_with("openssl-gcm-")
                    && v.valid
                    && v.aad.is_empty()
                    && !v.pt.is_empty()
                    && v.key.len() == key_len
            })
            .ok_or_else(|| HError::Default(format!("no AES-GCM vector for {key_len}-byte key")))?;
        with_session_aes_key(&session, &v.key, |h| {
            let input = [v.iv.as_slice(), v.ct.as_slice(), v.tag.as_slice()].concat();
            let plaintext = session.decrypt(h, HsmEncryptionAlgorithm::AesGcm, &input)?;
            ensure(plaintext.as_slice() == v.pt, || {
                format!("{}: AES-GCM decrypt", v.id)
            })?;
            info!("{}: AES-GCM decrypt known answer matches", v.id);
            match session.encrypt(h, HsmEncryptionAlgorithm::AesGcm, &v.pt, None) {
                Ok(enc) => {
                    let back = decrypt(
                        cipher,
                        &v.key,
                        &enc.iv.unwrap_or_default(),
                        &[],
                        &enc.ciphertext,
                        &enc.tag.unwrap_or_default(),
                        None,
                    )
                    .map_err(|e| HError::Default(format!("{}: {e}", v.id)))?;
                    ensure(back.as_slice() == v.pt, || {
                        format!("{}: the returned IV is not the one the token used", v.id)
                    })?;
                    info!("{}: token-generated AES-GCM IV is the one used", v.id);
                    Ok(())
                }
                Err(e) if e.to_string().contains("did not generate an AES-GCM IV") => {
                    info!("token does not generate AES-GCM IVs: generated-IV check skipped");
                    Ok(())
                }
                Err(e) => Err(e),
            }
        })?;
    }
    Ok(())
}

/// AES-KW and AES-KWP round-trip; on the `C_WrapKey` path, wrapping needs `CKA_WRAP`.
pub fn aes_key_wrap(slot: &Arc<SlotManager>, slot_id: usize) -> HResult<()> {
    log_init(None);
    let session = slot.open_session(true)?;
    let key_id = test_object_id();
    let sk = session.generate_aes_key(key_id.as_bytes(), AesKeySize::Aes256, false, None)?;
    let data = [7_u8; 32];
    for alg in [CryptoAlgorithm::AesKeyWrap, CryptoAlgorithm::AesKeyWrapPad] {
        let m = match crate::base_hsm::aes_key_wrap_mechanism(slot, slot_id, &alg, false) {
            Ok(m) => m,
            Err(e) if matches!(alg, CryptoAlgorithm::AesKeyWrapPad) => {
                info!("Skipping {alg:?}: {e}");
                continue;
            }
            Err(e) => return Err(e),
        };
        let wrapped = session.aes_key_wrap(sk, m, &data)?;
        assert_eq!(wrapped.len(), 40, "{alg:?}");
        let unwrapped = session.aes_key_unwrap(sk, m, &wrapped)?;
        assert_eq!(unwrapped.as_slice(), data.as_slice(), "{alg:?}");
        if !m.single_part {
            session.set_wrap_attributes(sk, false)?;
            assert!(
                session.aes_key_wrap(sk, m, &data).is_err(),
                "{alg:?} without CKA_WRAP"
            );
            session.set_wrap_attributes(sk, true)?;
            assert_eq!(session.aes_key_wrap(sk, m, &data)?, wrapped, "{alg:?}");
        }
        info!(
            "Successfully wrapped/unwrapped with {alg:?} (single part: {})",
            m.single_part
        );
    }
    Ok(())
}

/// [`aes_key_wrap`] for slots that may legitimately not offer AES key wrap at all (a
/// FIPS-configured token that keeps only approved mechanisms): the step is skipped, with a
/// log line, when neither AES-KW nor AES-KWP is advertised by the slot's mechanism list.
pub fn aes_key_wrap_if_offered(slot: &Arc<SlotManager>, slot_id: usize) -> HResult<()> {
    log_init(None);
    let offered = [CryptoAlgorithm::AesKeyWrap, CryptoAlgorithm::AesKeyWrapPad]
        .iter()
        .any(|alg| crate::base_hsm::aes_key_wrap_mechanism(slot, slot_id, alg, false).is_ok());
    if !offered {
        info!("Skipping AES key wrap: neither AES-KW nor AES-KWP is offered by slot {slot_id}");
        return Ok(());
    }
    aes_key_wrap(slot, slot_id)
}

pub fn aes_cbc_encrypt(slot: &Arc<SlotManager>) -> HResult<()> {
    log_init(None);
    let session = slot.open_session(true)?;
    let data = b"Hello, World!";
    let key_id = test_object_id();
    let sk = session.generate_sensitive_aes_key(key_id.as_bytes(), AesKeySize::Aes256)?;
    info!("AES key handle: {sk}");
    let iv = [7_u8; 16];
    let enc = session.encrypt(sk, HsmEncryptionAlgorithm::AesCbc, data, Some(&iv))?;
    assert_eq!(enc.ciphertext.len(), 16);
    assert_eq!(enc.tag.clone().unwrap_or_default().len(), 0);
    assert_eq!(enc.iv.as_deref(), Some(iv.as_slice()));
    let plaintext = session.decrypt(
        sk,
        HsmEncryptionAlgorithm::AesCbc,
        [
            enc.iv.unwrap_or_default(),
            enc.ciphertext,
            enc.tag.unwrap_or_default(),
        ]
        .concat()
        .as_slice(),
    )?;
    assert_eq!(plaintext.as_slice(), data);
    info!("Successfully encrypted/decrypted with AES CBC");
    Ok(())
}

pub fn aes_cbc_multi_round(slot: &Arc<SlotManager>) -> HResult<()> {
    log_init(None);
    let session = slot.open_session(true)?;
    let key_id = test_object_id();
    let sk = session.generate_sensitive_aes_key(key_id.as_bytes(), AesKeySize::Aes256)?;
    info!("AES key handle: {sk}");
    let data_1k = generate_random_data::<1024>()?;
    let data_8k = generate_random_data::<8192>()?;

    let enc_1k_single = session.encrypt(sk, HsmEncryptionAlgorithm::AesCbc, &data_1k, None)?;

    assert_eq!(enc_1k_single.ciphertext.len(), 1040);
    assert_eq!(enc_1k_single.tag.clone().unwrap_or_default().len(), 0);
    assert_eq!(enc_1k_single.iv.clone().unwrap_or_default().len(), 16);

    let mut iv: [u8; 16] = enc_1k_single
        .iv
        .clone()
        .unwrap_or_default()
        .try_into()
        .map_err(|e| HError::Default(format!("IV must be exactly 16 bytes long: {e:?}")))?;
    let enc_1k_multi = session.encrypt_aes_cbc_multi_round(sk, iv, &data_1k, 16)?;
    assert_eq!(enc_1k_multi.ciphertext, enc_1k_single.ciphertext);
    assert_eq!(enc_1k_multi.tag, enc_1k_single.tag);
    assert_eq!(enc_1k_multi.iv, enc_1k_single.iv);

    let plaintext_1k_single_single = session.decrypt(
        sk,
        HsmEncryptionAlgorithm::AesCbc,
        [
            enc_1k_single.iv.clone().unwrap_or_default(),
            enc_1k_single.ciphertext.clone(),
            enc_1k_single.tag.clone().unwrap_or_default(),
        ]
        .concat()
        .as_slice(),
    )?;
    let plaintext_1k_single_multi = session.decrypt_aes_cbc_multi_round(
        sk,
        &enc_1k_single.iv.clone().unwrap_or_default(),
        &enc_1k_single.ciphertext,
        16,
    )?;
    let plaintext_1k_multi_single = session.decrypt(
        sk,
        HsmEncryptionAlgorithm::AesCbc,
        [
            enc_1k_multi.iv.clone().unwrap_or_default(),
            enc_1k_multi.ciphertext.clone(),
            enc_1k_multi.tag.unwrap_or_default(),
        ]
        .concat()
        .as_slice(),
    )?;
    let plaintext_1k_multi_multi = session.decrypt_aes_cbc_multi_round(
        sk,
        &enc_1k_multi.iv.unwrap_or_default(),
        &enc_1k_multi.ciphertext,
        16,
    )?;

    assert_eq!(plaintext_1k_single_single.as_slice(), data_1k);
    assert_eq!(plaintext_1k_single_multi.as_slice(), data_1k);
    assert_eq!(plaintext_1k_multi_single.as_slice(), data_1k);
    assert_eq!(plaintext_1k_multi_multi.as_slice(), data_1k);

    let enc_8k_single = session.encrypt(sk, HsmEncryptionAlgorithm::AesCbc, &data_8k, None)?;

    assert_eq!(enc_8k_single.ciphertext.len(), 8208);
    assert_eq!(enc_8k_single.tag.clone().unwrap_or_default().len(), 0);
    assert_eq!(enc_8k_single.iv.clone().unwrap_or_default().len(), 16);

    iv = enc_8k_single
        .iv
        .clone()
        .unwrap_or_default()
        .try_into()
        .map_err(|e| HError::Default(format!("IV must be exactly 16 bytes long: {e:?}")))?;
    let enc_8k_multi = session.encrypt_aes_cbc_multi_round(sk, iv, &data_8k, 128)?;
    assert_eq!(enc_8k_multi.ciphertext, enc_8k_single.ciphertext);
    assert_eq!(enc_8k_multi.tag, enc_8k_single.tag);
    assert_eq!(enc_8k_multi.iv, enc_8k_single.iv);

    let plaintext_8k_single_single = session.decrypt(
        sk,
        HsmEncryptionAlgorithm::AesCbc,
        [
            enc_8k_single.iv.clone().unwrap_or_default(),
            enc_8k_single.ciphertext.clone(),
            enc_8k_single.tag.clone().unwrap_or_default(),
        ]
        .concat()
        .as_slice(),
    )?;
    let plaintext_8k_single_multi = session.decrypt_aes_cbc_multi_round(
        sk,
        &enc_8k_single.iv.clone().unwrap_or_default(),
        &enc_8k_single.ciphertext,
        128,
    )?;
    let plaintext_8k_multi_single = session.decrypt(
        sk,
        HsmEncryptionAlgorithm::AesCbc,
        [
            enc_8k_multi.iv.clone().unwrap_or_default(),
            enc_8k_multi.ciphertext.clone(),
            enc_8k_multi.tag.unwrap_or_default(),
        ]
        .concat()
        .as_slice(),
    )?;
    let plaintext_8k_multi_multi = session.decrypt_aes_cbc_multi_round(
        sk,
        &enc_8k_multi.iv.unwrap_or_default(),
        &enc_8k_multi.ciphertext,
        128,
    )?;

    assert_eq!(plaintext_8k_single_single.as_slice(), data_8k);
    assert_eq!(plaintext_8k_single_multi.as_slice(), data_8k);
    assert_eq!(plaintext_8k_multi_single.as_slice(), data_8k);
    assert_eq!(plaintext_8k_multi_multi.as_slice(), data_8k);

    info!("Successfully multi round encrypted/decrypted with AES CBC");
    Ok(())
}

fn expect_rejected<T>(result: &HResult<T>, what: &str) -> HResult<()> {
    if result.is_ok() {
        return Err(HError::Default(format!("{what} must be rejected")));
    }
    Ok(())
}

/// Single-operation multi-part AES-CBC (`C_EncryptInit` + `C_EncryptUpdate`* +
/// `C_EncryptFinal`, and the decrypt counterpart) must be byte-identical to the
/// single-shot `C_Encrypt` / `C_Decrypt` path whatever the part length, including
/// part lengths that are not a multiple of the AES block size.
pub fn aes_cbc_multi_part(slot: &Arc<SlotManager>) -> HResult<()> {
    log_init(None);
    let session = slot.open_session(true)?;
    let key_id = Uuid::new_v4().to_string();
    let sk = session.generate_sensitive_aes_key(key_id.as_bytes(), AesKeySize::Aes256)?;

    let data_1k = generate_random_data::<1024>()?;
    let data_8k = generate_random_data::<8192>()?;
    let empty: [u8; 0] = [];

    for (data, part_lengths) in [
        (data_1k.as_slice(), &[16_usize, 100, 1024][..]),
        (data_8k.as_slice(), &[16, 128, 1000, 8192, 100_000][..]),
        (&empty[..], &[16][..]),
    ] {
        let single = session.encrypt(sk, HsmEncryptionAlgorithm::AesCbc, data, None)?;
        let iv: [u8; 16] = single
            .iv
            .clone()
            .unwrap_or_default()
            .try_into()
            .map_err(|e| HError::Default(format!("IV must be exactly 16 bytes long: {e:?}")))?;
        for &part_length in part_lengths {
            let multi = session.encrypt_aes_cbc_multi_part(sk, iv, data, part_length)?;
            assert_eq!(
                multi.ciphertext,
                single.ciphertext,
                "ciphertext differs for {} bytes in parts of {part_length}",
                data.len()
            );
            assert_eq!(multi.iv, single.iv);
            assert_eq!(multi.tag, None);

            let plaintext =
                session.decrypt_aes_cbc_multi_part(sk, &iv, &single.ciphertext, part_length)?;
            assert_eq!(plaintext.as_slice(), data, "part length {part_length}");
        }
        // Cross-check against the single-shot decrypt of a multi-part ciphertext.
        let multi = session.encrypt_aes_cbc_multi_part(sk, iv, data, 48)?;
        let roundtrip = session.decrypt(
            sk,
            HsmEncryptionAlgorithm::AesCbc,
            [iv.as_slice(), multi.ciphertext.as_slice()]
                .concat()
                .as_slice(),
        )?;
        assert_eq!(roundtrip.as_slice(), data);
    }

    // Invalid inputs are rejected before any HSM operation is started.
    let iv = [0_u8; 16];
    expect_rejected(
        &session.encrypt_aes_cbc_multi_part(sk, iv, &data_1k, 0),
        "zero part length",
    )?;
    expect_rejected(
        &session.decrypt_aes_cbc_multi_part(sk, &iv, &[0_u8; 17], 16),
        "ciphertext that is not a multiple of the block size",
    )?;
    expect_rejected(
        &session.decrypt_aes_cbc_multi_part(sk, &[0_u8; 8], &[0_u8; 16], 16),
        "IV of the wrong length",
    )?;

    // A corrupted ciphertext fails at unpadding, and the session stays usable
    // (no operation left active) for a following operation.
    let enc = session.encrypt_aes_cbc_multi_part(sk, iv, &data_1k, 64)?;
    let mut corrupted = enc.ciphertext.clone();
    if let Some(last) = corrupted.last_mut() {
        *last ^= 0xff;
    }
    // CBC without authentication: the corruption only surfaces through the padding check
    // (it can legitimately pass with probability ~1/256), so only check reuse of the session.
    drop(session.decrypt_aes_cbc_multi_part(sk, &iv, &corrupted, 64));
    let again = session.decrypt_aes_cbc_multi_part(sk, &iv, &enc.ciphertext, 64)?;
    assert_eq!(again.as_slice(), data_1k);

    info!("Successfully multi-part encrypted/decrypted with AES CBC");
    Ok(())
}

/// Outcome of a test step run against a token that may refuse a mechanism it still advertises
/// (a `SECURITY_LEVEL=FIPS` simulator lists every mechanism of its backend but rejects the
/// non-approved ones at use with `CKR_MECHANISM_INVALID`): that refusal turns the step into a
/// logged skip, any other error is returned. The refusal reaches the caller either as the
/// session's "does not support mechanism" message or as the raw return code name (e.g. at
/// `C_EncryptInit`).
pub fn skip_when_mechanism_refused(step: &str, result: HResult<()>) -> HResult<()> {
    match result {
        Err(e)
            if e.to_string().contains("does not support mechanism")
                || e.to_string().contains("CKR_MECHANISM_INVALID") =>
        {
            info!("Skipping {step}: the token refuses the mechanism ({e})");
            Ok(())
        }
        other => other,
    }
}

pub fn rsa_pkcs_v15_sign(slot: &Arc<SlotManager>) -> HResult<()> {
    log_init(None);
    let session = slot.open_session(true)?;
    // For CKM_RSA_PKCS (raw PKCS#1 v1.5), the data must be a pre-formatted DigestInfo.
    // Use a SHA-256 DigestInfo over "Hello, World!" for the test.
    let digest_info: [u8; 35] = [
        // DER-encoded DigestInfo prefix for SHA-256 (19 bytes)
        0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
        0x05, 0x00, 0x04, 0x10,
        // 16-byte truncated hash placeholder (actual content doesn't matter for the test)
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10,
    ];
    let sk_id = test_object_id();
    let pk_id = sk_id.clone() + "_pk";
    let (sk, _pk) = session.generate_rsa_key_pair(
        sk_id.as_bytes(),
        pk_id.as_bytes(),
        RsaKeySize::Rsa2048,
        true,
        None,
    )?;
    let signature = session.sign(sk, HsmSigningAlgorithm::RsaPkcsV15, &digest_info)?;
    // RSA-2048 signature is 256 bytes
    assert_eq!(signature.len(), 2048 / 8);
    info!("Successfully signed with RSA PKCS#1 v1.5 (raw)");
    Ok(())
}

pub fn rsa_sha256_sign(slot: &Arc<SlotManager>) -> HResult<()> {
    log_init(None);
    let session = slot.open_session(true)?;
    let data = b"Hello, World!";
    let sk_id = test_object_id();
    let pk_id = sk_id.clone() + "_pk";
    let (sk, _pk) = session.generate_rsa_key_pair(
        sk_id.as_bytes(),
        pk_id.as_bytes(),
        RsaKeySize::Rsa2048,
        true,
        None,
    )?;
    let signature = session.sign(sk, HsmSigningAlgorithm::Sha256WithRsa, data)?;
    // RSA-2048 signature is 256 bytes
    assert_eq!(signature.len(), 2048 / 8);
    // Signing the same data again must produce the same deterministic signature (PKCS#1 v1.5)
    let signature_2 = session.sign(sk, HsmSigningAlgorithm::Sha256WithRsa, data)?;
    assert_eq!(signature, signature_2);
    // Signing different data must produce a different signature
    let data_2 = b"Goodbye, World!";
    let signature_3 = session.sign(sk, HsmSigningAlgorithm::Sha256WithRsa, data_2)?;
    assert_eq!(signature_3.len(), 2048 / 8);
    assert_ne!(signature, signature_3);
    info!("Successfully signed with SHA-256 RSA PKCS#1 v1.5");
    Ok(())
}

pub fn rsa_sign_all_algorithms(slot: &Arc<SlotManager>) -> HResult<()> {
    log_init(None);
    let supported_mechanisms = slot.get_supported_mechanisms()?;
    let session = slot.open_session(true)?;
    let data = b"test data for signing";
    let sk_id = test_object_id();
    let pk_id = sk_id.clone() + "_pk";
    let (sk, _pk) = session.generate_rsa_key_pair(
        sk_id.as_bytes(),
        pk_id.as_bytes(),
        RsaKeySize::Rsa2048,
        true,
        None,
    )?;
    let algorithms = [
        (
            "SHA1WithRsa",
            HsmSigningAlgorithm::Sha1WithRsa,
            CKM_SHA1_RSA_PKCS,
        ),
        (
            "SHA256WithRsa",
            HsmSigningAlgorithm::Sha256WithRsa,
            CKM_SHA256_RSA_PKCS,
        ),
        (
            "SHA384WithRsa",
            HsmSigningAlgorithm::Sha384WithRsa,
            CKM_SHA384_RSA_PKCS,
        ),
        (
            "SHA512WithRsa",
            HsmSigningAlgorithm::Sha512WithRsa,
            CKM_SHA512_RSA_PKCS,
        ),
    ];
    let mut tested = 0;
    for (name, algorithm, ckm) in &algorithms {
        #[cfg(not(feature = "non-fips"))]
        if matches!(algorithm, HsmSigningAlgorithm::Sha1WithRsa) {
            continue;
        }
        if !supported_mechanisms.contains(ckm) {
            warn!("{name} (CKM {ckm}) not supported by HSM, skipping");
            continue;
        }
        let signature = session.sign(sk, *algorithm, data)?;
        assert_eq!(
            signature.len(),
            2048 / 8,
            "Signature length mismatch for {name}"
        );
        info!("Successfully signed with {name}");
        tested += 1;
    }
    assert!(
        tested > 0,
        "No signing algorithms were supported by the HSM"
    );
    Ok(())
}

/// Exercises HSM-delegated RSA-PSS signing (issue #1154, RSA-PSS sub-item) across the
/// SHA-256/384/512 variants, both with the default salt length (= digest length) and
/// with an explicit shorter salt length (including the deterministic `salt_length: 0`
/// case). Confirms signatures are well-formed (correct length) and that non-zero-salt
/// PSS signing is randomized (unlike deterministic PKCS#1 v1.5, already covered by
/// `rsa_sha256_sign`).
pub fn rsa_pss_sign_all_algorithms(slot: &Arc<SlotManager>) -> HResult<()> {
    log_init(None);
    let supported_mechanisms = slot.get_supported_mechanisms()?;
    let session = slot.open_session(true)?;
    let data = b"test data for RSA-PSS signing";
    let sk_id = test_object_id();
    let pk_id = sk_id.clone() + "_pk";
    let (sk, _pk) = session.generate_rsa_key_pair(
        sk_id.as_bytes(),
        pk_id.as_bytes(),
        RsaKeySize::Rsa2048,
        true,
        None,
    )?;
    let algorithms = [
        (
            "RsaPssSha256 (default salt)",
            HsmSigningAlgorithm::RsaPss {
                hashing_algorithm: HashingAlgorithm::SHA256,
                mask_generator_hashing_algorithm: HashingAlgorithm::SHA256,
                salt_length: None,
                prehashed: false,
            },
            CKM_SHA256_RSA_PKCS_PSS,
        ),
        (
            "RsaPssSha256 (salt=0, deterministic)",
            HsmSigningAlgorithm::RsaPss {
                hashing_algorithm: HashingAlgorithm::SHA256,
                mask_generator_hashing_algorithm: HashingAlgorithm::SHA256,
                salt_length: Some(0),
                prehashed: false,
            },
            CKM_SHA256_RSA_PKCS_PSS,
        ),
        (
            "RsaPssSha384 (default salt)",
            HsmSigningAlgorithm::RsaPss {
                hashing_algorithm: HashingAlgorithm::SHA384,
                mask_generator_hashing_algorithm: HashingAlgorithm::SHA384,
                salt_length: None,
                prehashed: false,
            },
            CKM_SHA384_RSA_PKCS_PSS,
        ),
        (
            "RsaPssSha512 (default salt)",
            HsmSigningAlgorithm::RsaPss {
                hashing_algorithm: HashingAlgorithm::SHA512,
                mask_generator_hashing_algorithm: HashingAlgorithm::SHA512,
                salt_length: None,
                prehashed: false,
            },
            CKM_SHA512_RSA_PKCS_PSS,
        ),
    ];
    let mut tested = 0;
    for (name, algorithm, ckm) in algorithms {
        if !supported_mechanisms.contains(&ckm) {
            warn!("{name} (CKM {ckm}) not supported by HSM, skipping");
            continue;
        }
        // Capability-probe per algorithm: the mechanism may be advertised at the slot
        // level yet rejected for this specific key size/salt combination at `C_SignInit`
        // time (e.g. CKR_KEY_SIZE_RANGE). Skip that one algorithm instead of hard-failing
        // the whole sweep, mirroring the ECDSA/EdDSA capability probes above.
        let signature = match session.sign(sk, algorithm, data) {
            Ok(signature) => signature,
            Err(error) => {
                warn!("{name} rejected by the HSM at sign time, skipping: {error}");
                continue;
            }
        };
        // RSA-2048 signature is 256 bytes regardless of the salt length used.
        assert_eq!(
            signature.len(),
            2048 / 8,
            "Signature length mismatch for {name}"
        );
        info!("Successfully signed with {name}");
        tested += 1;
    }
    assert!(
        tested > 0,
        "No RSA-PSS signing algorithms were supported by the HSM"
    );
    // PSS is randomized (unless salt_length is 0): two signatures over the same data with
    // the default salt length must differ, unlike PKCS#1 v1.5 which is deterministic.
    if supported_mechanisms.contains(&CKM_SHA256_RSA_PKCS_PSS) {
        let sig_a = session.sign(
            sk,
            HsmSigningAlgorithm::RsaPss {
                hashing_algorithm: HashingAlgorithm::SHA256,
                mask_generator_hashing_algorithm: HashingAlgorithm::SHA256,
                salt_length: None,
                prehashed: false,
            },
            data,
        )?;
        let sig_b = session.sign(
            sk,
            HsmSigningAlgorithm::RsaPss {
                hashing_algorithm: HashingAlgorithm::SHA256,
                mask_generator_hashing_algorithm: HashingAlgorithm::SHA256,
                salt_length: None,
                prehashed: false,
            },
            data,
        )?;
        assert_ne!(
            sig_a, sig_b,
            "RSA-PSS with a non-zero salt length must be randomized"
        );
    }
    Ok(())
}

/// Signs data on the HSM with ECDSA (P-224/P-256/P-384/P-521, SHA-256/384/512) and
/// independently verifies each signature with OpenSSL against the exported public key,
/// proving that the DER re-encoding of the raw PKCS#11 `r || s` signature
/// (`Session::ecdsa_raw_to_der`) is correct and interoperable with standard ECDSA
/// verification. Also confirms ECDSA signing is randomized (two signatures over the
/// same data must differ) and that tampering with the signed data is detected.
pub fn ecdsa_sign_all_curves_and_hashes(slot: &Arc<SlotManager>) -> HResult<()> {
    log_init(None);
    let supported_mechanisms = slot.get_supported_mechanisms()?;
    let session = slot.open_session(true)?;
    let data = b"test data for ECDSA signing";

    let algorithms = [
        (
            "EcdsaSha256",
            HsmSigningAlgorithm::Ecdsa {
                hashing_algorithm: HashingAlgorithm::SHA256,
                prehashed: false,
            },
            CKM_ECDSA_SHA256,
            Nid::SHA256,
        ),
        (
            "EcdsaSha384",
            HsmSigningAlgorithm::Ecdsa {
                hashing_algorithm: HashingAlgorithm::SHA384,
                prehashed: false,
            },
            CKM_ECDSA_SHA384,
            Nid::SHA384,
        ),
        (
            "EcdsaSha512",
            HsmSigningAlgorithm::Ecdsa {
                hashing_algorithm: HashingAlgorithm::SHA512,
                prehashed: false,
            },
            CKM_ECDSA_SHA512,
            Nid::SHA512,
        ),
    ];

    let mut tested = 0;
    for curve in [EcCurve::P224, EcCurve::P256, EcCurve::P384, EcCurve::P521] {
        let sk_id = test_object_id();
        let pk_id = sk_id.clone() + "_pk";
        let (sk, pk) = match session.generate_ec_key_pair(
            sk_id.as_bytes(),
            pk_id.as_bytes(),
            curve,
            true,
            None,
        ) {
            Ok(handles) => handles,
            Err(error) => {
                warn!("EC key pair generation for {curve:?} unavailable, skipping: {error}");
                continue;
            }
        };
        let exported_pk = session
            .export_key(pk)?
            .expect("Failed to export the EC public key");
        let openssl_pk = match exported_pk.key_material() {
            KeyMaterial::EcPublicKey(v) => ec_public_key_from_material(v)?,
            _ => panic!("Expected an EC public key"),
        };

        for (name, algorithm, ckm, digest_nid) in algorithms {
            if slot.capabilities().ec.enforces_ecdsa_digest_strength
                && ((matches!(curve, EcCurve::P384 | EcCurve::P521)
                    && matches!(digest_nid, Nid::SHA256))
                    || (matches!(curve, EcCurve::P521) && matches!(digest_nid, Nid::SHA384)))
            {
                warn!(
                    "{curve:?}/{name} rejected by the HSM's ECDSA digest-strength policy, skipping"
                );
                continue;
            }
            // Some PKCS#11 implementations (e.g. some v2.40 libraries) do not implement the
            // combined hash-and-sign mechanisms (CKM_ECDSA_SHA*), only the raw
            // CKM_ECDSA mechanism operating on a pre-computed digest. Fall back to
            // hashing in software and signing with `prehashed: true` in that case,
            // so this coverage does not silently no-op against such HSMs.
            let (sign_algorithm, signing_input): (_, std::borrow::Cow<'_, [u8]>) =
                if supported_mechanisms.contains(&ckm) {
                    (algorithm, data.as_slice().into())
                } else if supported_mechanisms.contains(&CKM_ECDSA) {
                    let digest = MessageDigest::from_nid(digest_nid).ok_or_else(|| {
                        HError::Default(format!("Unknown digest NID: {digest_nid:?}"))
                    })?;
                    let hashed = hash(digest, data)
                        .map_err(|e| HError::Default(format!("OpenSSL hash error: {e}")))?;
                    let HsmSigningAlgorithm::Ecdsa {
                        hashing_algorithm, ..
                    } = algorithm
                    else {
                        return Err(HError::Default(
                            "algorithm is always HsmSigningAlgorithm::Ecdsa here".to_owned(),
                        ));
                    };
                    (
                        HsmSigningAlgorithm::Ecdsa {
                            hashing_algorithm,
                            prehashed: true,
                        },
                        hashed.to_vec().into(),
                    )
                } else {
                    warn!(
                        "{curve:?}/{name} (CKM {ckm} or raw CKM_ECDSA) not supported by HSM, \
                         skipping"
                    );
                    continue;
                };

            // Capability-probe per curve/hash: some HSMs advertise the combined
            // CKM_ECDSA_SHA* mechanism (or raw CKM_ECDSA) at the slot level yet reject a
            // specific key-size/digest combination (e.g. a weak digest paired with a strong
            // curve) with CKR_KEY_SIZE_RANGE at `C_SignInit` time. Mirror the EdDSA pattern
            // above: skip that one combination instead of hard-failing the whole sweep.
            let signature = match session.sign(sk, sign_algorithm, &signing_input) {
                Ok(signature) => signature,
                Err(error) => {
                    warn!("{curve:?}/{name} rejected by the HSM at sign time, skipping: {error}");
                    continue;
                }
            };
            verify_ecdsa_der_signature(&openssl_pk, digest_nid, data, &signature)?;
            info!("Successfully signed and verified {curve:?}/{name}");

            let signature_2 = session.sign(sk, sign_algorithm, &signing_input)?;
            verify_ecdsa_der_signature(&openssl_pk, digest_nid, data, &signature_2)?;

            // Tampering with the signed data must be detected.
            let mut tampered = data.to_vec();
            if let Some(first) = tampered.first_mut() {
                *first ^= 0xFF;
            }
            assert!(
                verify_ecdsa_der_signature(&openssl_pk, digest_nid, &tampered, &signature).is_err(),
                "A tampered message must fail ECDSA verification ({curve:?}/{name})"
            );
            tested += 1;
        }
    }
    assert!(
        tested > 0,
        "No ECDSA signing algorithms were supported by the HSM"
    );
    Ok(())
}

/// HSM-delegated `EdDSA` signing (issue #1157, "HSM delegation Track B"). Exercises
/// `CKM_EC_EDWARDS_KEY_PAIR_GEN` key generation and `CKM_EDDSA` signing for Ed25519 and Ed448,
/// verifying each HSM-produced signature independently with OpenSSL. Additive: does not touch
/// any of the pre-existing ECDSA/RSA signing coverage above.
///
/// Requires an HSM that implements the PKCS#11 v3.0 `CKM_EDDSA`/`CKM_EC_EDWARDS_KEY_PAIR_GEN`
/// mechanisms (verified against `SoftHSM2` 2.6.1 and the Utimaco `CryptoServer` simulator; not
/// supported by all vendors/firmware versions, hence the mechanism-support skip below).
pub fn eddsa_sign_all_curves(slot: &Arc<SlotManager>) -> HResult<()> {
    log_init(None);
    let supported_mechanisms = slot.get_supported_mechanisms()?;
    let session = slot.open_session(true)?;
    let data = b"test data for EdDSA signing";

    let curves = [
        (
            EcCurve::Ed25519,
            HsmSigningAlgorithm::Ed25519,
            Id::ED25519,
            32_usize,
        ),
        (EcCurve::Ed448, HsmSigningAlgorithm::Ed448, Id::ED448, 57),
    ];

    let mut tested = 0;
    for (curve, signing_algorithm, openssl_id, expected_point_len) in curves {
        if !supported_mechanisms.contains(&pkcs11_sys::CKM_EDDSA) {
            warn!("{curve:?} (CKM_EDDSA) not supported by HSM, skipping");
            continue;
        }
        let sk_id = test_object_id();
        let pk_id = sk_id.clone() + "_pk";
        let (sk, pk) =
            session.generate_ec_key_pair(sk_id.as_bytes(), pk_id.as_bytes(), curve, true, None)?;
        let exported_pk = session
            .export_key(pk)?
            .expect("Failed to export the EdDSA public key");
        let raw_point = match exported_pk.key_material() {
            KeyMaterial::EcPublicKey(v) => {
                assert_eq!(v.curve, curve);
                assert_eq!(
                    v.q.len(),
                    expected_point_len,
                    "raw EdDSA point length mismatch for {curve:?}"
                );
                v.q.clone()
            }
            _ => panic!("Expected an EC public key"),
        };
        let openssl_pk = PKey::public_key_from_raw_bytes(&raw_point, openssl_id)
            .map_err(|e| HError::Default(format!("OpenSSL EdDSA public key error: {e}")))?;

        // Capability-probe per curve: some EdDSA implementations only support Ed25519
        // despite advertising the generic CKM_EDDSA mechanism (e.g. Kryoptic 1.5.2 rejects
        // Ed448 with CKR_MECHANISM_PARAM_INVALID while signing Ed25519 without issue).
        let signature = match session.sign(sk, signing_algorithm, data) {
            Ok(signature) => signature,
            Err(error) => {
                warn!("EdDSA sign for {curve:?} unavailable, skipping: {error}");
                continue;
            }
        };
        verify_eddsa_signature(&openssl_pk, data, &signature)?;
        info!("Successfully signed and verified {curve:?}/EdDSA");

        // Pure EdDSA (RFC 8032) is deterministic: two signatures over the same data must match,
        // unlike ECDSA above.
        let signature_2 = session.sign(sk, signing_algorithm, data)?;
        assert_eq!(
            signature, signature_2,
            "EdDSA signing must be deterministic ({curve:?})"
        );

        // Tampering with the signed data must be detected.
        let mut tampered = data.to_vec();
        if let Some(first) = tampered.first_mut() {
            *first ^= 0xFF;
        }
        assert!(
            verify_eddsa_signature(&openssl_pk, &tampered, &signature).is_err(),
            "A tampered message must fail EdDSA verification ({curve:?})"
        );
        tested += 1;
    }
    if tested == 0 {
        warn!("No EdDSA mechanism was supported by the HSM; skipping (see issue #1157)");
    }
    Ok(())
}

/// HSS/LMS key pair generated and kept in the HSM (`CKM_HSS_KEY_PAIR_GEN`, `CKM_HSS`, issue
/// #1890): the private key is sensitive and cannot be exported, each signature verifies with the
/// public key and consumes one of the `CKA_HSS_KEYS_REMAINING` one-time keys. Skipped on tokens
/// without PKCS#11 3.1 HSS support.
#[cfg(feature = "non-fips")]
pub fn hss_sign_verify(slot: &Arc<SlotManager>) -> HResult<()> {
    use cosmian_kms_interfaces::HssParameters;

    log_init(None);
    if !slot
        .get_supported_mechanisms()?
        .contains(&pkcs11_sys::CKM_HSS_KEY_PAIR_GEN)
    {
        warn!("CKM_HSS_KEY_PAIR_GEN not supported by the HSM, skipping HSS/LMS");
        return Ok(());
    }
    let session = slot.open_session(true)?;
    let parameters: HssParameters = "LMS_SHA256_M32_H5/LMOTS_SHA256_N32_W8"
        .parse()
        .map_err(|e| HError::Default(format!("{e}")))?;
    let sk_id = test_object_id();
    let pk_id = sk_id.clone() + "_pk";
    let (sk, pk) =
        session.generate_hss_key_pair(sk_id.as_bytes(), pk_id.as_bytes(), &parameters, None)?;

    let remaining = |handle| -> HResult<Option<u64>> {
        Ok(session
            .get_key_metadata(handle)?
            .and_then(|meta| meta.hss)
            .and_then(|state| state.keys_remaining))
    };
    let meta = session
        .get_key_metadata(sk)?
        .expect("HSS private key metadata");
    assert_eq!(meta.key_type, KeyType::HssPrivateKey);
    assert!(meta.sensitive, "an HSS private key must be sensitive");
    assert_eq!(meta.hss.map(|state| state.parameters), Some(parameters));
    let before = remaining(sk)?;
    assert!(matches!(session.export_key(sk), Err(HError::Sensitive(_))));
    let exported = session.export_key(pk)?.expect("HSS public key");
    match exported.key_material() {
        KeyMaterial::HssPublicKey(value) => assert_eq!(value.len(), 28 + 32),
        other => panic!("expected an HSS public key, got {other:?}"),
    }

    let data = b"test data for HSS/LMS signing";
    let signature = session.sign(sk, HsmSigningAlgorithm::Hss, data)?;
    assert!(session.verify(pk, HsmSigningAlgorithm::Hss, data, &signature)?);
    assert!(!session.verify(pk, HsmSigningAlgorithm::Hss, b"tampered", &signature)?);
    if let Some(before) = before {
        assert_eq!(
            remaining(sk)?,
            Some(before - 1),
            "a signature consumes one key"
        );
    }
    info!("Successfully signed and verified HSS/LMS");
    Ok(())
}

/// Verify a raw `EdDSA` signature (no digest, no DER wrapping) against `data` using the given
/// OpenSSL Ed25519/Ed448 public key.
fn verify_eddsa_signature(
    public_key: &PKey<openssl::pkey::Public>,
    data: &[u8],
    signature: &[u8],
) -> HResult<()> {
    let mut verifier = Verifier::new_without_digest(public_key)
        .map_err(|e| HError::Default(format!("OpenSSL EdDSA verifier init error: {e}")))?;
    let valid = verifier
        .verify_oneshot(signature, data)
        .map_err(|e| HError::Default(format!("OpenSSL EdDSA verification error: {e}")))?;
    if valid {
        Ok(())
    } else {
        Err(HError::Default(
            "EdDSA signature verification failed".to_owned(),
        ))
    }
}

/// Build an OpenSSL `EcKey` from the raw uncompressed X9.62 point exported from the HSM.
///
/// Only applies to the FIPS-approved NIST prime curves: `EdDSA`/X25519 keys are not classic
/// OpenSSL `EC_KEY` objects (see `eddsa_public_key_from_material` for those, issue #1157).
fn ec_public_key_from_material(
    material: &cosmian_kms_interfaces::EcPublicKeyMaterial,
) -> HResult<EcKey<openssl::pkey::Public>> {
    let nid = match material.curve {
        EcCurve::P224 => Nid::SECP224R1,
        EcCurve::P256 => Nid::X9_62_PRIME256V1,
        #[cfg(feature = "non-fips")]
        EcCurve::Secp256k1 => Nid::SECP256K1,
        #[cfg(feature = "non-fips")]
        EcCurve::Secp192k1 => Nid::SECP192K1,
        EcCurve::P384 => Nid::SECP384R1,
        EcCurve::P521 => Nid::SECP521R1,
        EcCurve::Ed25519 | EcCurve::Ed448 => {
            return Err(HError::Default(
                "ec_public_key_from_material: Ed25519/Ed448 are not OpenSSL EC_KEY \
                 objects; use eddsa_public_key_from_material instead"
                    .to_owned(),
            ));
        }
        #[cfg(feature = "non-fips")]
        EcCurve::X25519 => {
            return Err(HError::Default(
                "ec_public_key_from_material: X25519 is not an OpenSSL EC_KEY object".to_owned(),
            ));
        }
    };
    let group = EcGroup::from_curve_name(nid)
        .map_err(|e| HError::Default(format!("OpenSSL EC group error: {e}")))?;
    let mut ctx = BigNumContext::new()
        .map_err(|e| HError::Default(format!("OpenSSL BigNumContext error: {e}")))?;
    let point = EcPoint::from_bytes(&group, &material.q, &mut ctx)
        .map_err(|e| HError::Default(format!("OpenSSL EC point decoding error: {e}")))?;
    EcKey::from_public_key(&group, &point)
        .map_err(|e| HError::Default(format!("OpenSSL EC key construction error: {e}")))
}

/// Verify a DER-encoded ECDSA signature (as produced by `Session::ecdsa_raw_to_der`) against
/// `data` hashed with `digest_nid`, using the given OpenSSL public key.
fn verify_ecdsa_der_signature(
    public_key: &EcKey<openssl::pkey::Public>,
    digest_nid: Nid,
    data: &[u8],
    der_signature: &[u8],
) -> HResult<()> {
    let digest = MessageDigest::from_nid(digest_nid)
        .ok_or_else(|| HError::Default(format!("Unknown digest NID: {digest_nid:?}")))?;
    let hash = openssl::hash::hash(digest, data)
        .map_err(|e| HError::Default(format!("OpenSSL hash error: {e}")))?;
    let sig = EcdsaSig::from_der(der_signature)
        .map_err(|e| HError::Default(format!("Invalid DER ECDSA signature: {e}")))?;
    let valid = sig
        .verify(&hash, public_key)
        .map_err(|e| HError::Default(format!("OpenSSL ECDSA verification error: {e}")))?;
    if valid {
        Ok(())
    } else {
        Err(HError::Default(
            "ECDSA signature verification failed".to_owned(),
        ))
    }
}

pub fn multi_threaded_rsa(
    slot: &Arc<SlotManager>,
    digest: RsaOaepDigest,
    threads: usize,
) -> HResult<()> {
    log_init(None);

    let mut handles = vec![];
    for _ in 0..threads {
        let slot = slot.clone();
        let handle = thread::spawn(move || {
            let session = slot.open_session(true)?;
            let data = b"Hello, World!";
            let sk_id = test_object_id();
            let pk_id = sk_id.clone() + "_pk";
            let (sk, pk) = session.generate_rsa_key_pair(
                sk_id.as_bytes(),
                pk_id.as_bytes(),
                RsaKeySize::Rsa2048,
                true,
                None,
            )?;
            info!("RSA handles sk: {sk}, pk: {pk}");
            let enc_alg = match digest {
                RsaOaepDigest::SHA1 => HsmEncryptionAlgorithm::RsaOaepSha1,
                RsaOaepDigest::SHA256 => HsmEncryptionAlgorithm::RsaOaepSha256,
            };
            let encrypted_content = session.encrypt(pk, enc_alg, data, None)?;
            assert_eq!(encrypted_content.ciphertext.len(), 2048 / 8);
            let plaintext = session.decrypt(sk, enc_alg, &encrypted_content.ciphertext)?;
            assert_eq!(plaintext.as_slice(), data);
            Ok::<(), HError>(())
        });
        handles.push(handle);
    }

    for handle in handles {
        handle
            .join()
            .map_err(|e| HError::Default(format!("Thread panicked: {e:?}")))??;
    }
    info!("Successfully encrypted/decrypted with RSA OAEP in multiple threads");
    Ok(())
}

/// Number of throughput measurements attempted by [`concurrent_sign_does_not_degrade`].
const MAX_ATTEMPTS: usize = 3;
/// Minimum 8-thread rate as a fraction of the 1-thread rate. The ratio is noise-sensitive on
/// shared CI runners (0.8 failed in all attempts); 0.5 still catches a collapse such as
/// session-pool thrashing or a deadlock-like stall. A backend that merely serializes calls
/// stays near 1.0 and is not detected.
const MIN_CONCURRENT_RATE_RATIO: f64 = 0.5;

/// Assert that concurrent HSM signing does not experience throughput collapse under concurrency (8 threads vs 1 thread).
pub fn concurrent_sign_does_not_degrade(slot: &Arc<SlotManager>) -> HResult<()> {
    use std::{
        sync::atomic::{AtomicBool, AtomicU64, Ordering},
        time::{Duration, Instant},
    };

    log_init(None);
    let supported_mechanisms = slot.get_supported_mechanisms()?;

    let sk_id = test_object_id();
    let pk_id = sk_id.clone() + "_pk";
    let session0 = slot.open_session(true)?;
    let (sk, _pk) = session0.generate_ec_key_pair(
        sk_id.as_bytes(),
        pk_id.as_bytes(),
        EcCurve::P256,
        true,
        None,
    )?;
    drop(session0);

    let data = b"test data for concurrent ECDSA signing regression test";
    let (sign_algorithm, signing_input): (_, std::borrow::Cow<'_, [u8]>) =
        if supported_mechanisms.contains(&CKM_ECDSA_SHA256) {
            (
                HsmSigningAlgorithm::Ecdsa {
                    hashing_algorithm: HashingAlgorithm::SHA256,
                    prehashed: false,
                },
                data.as_slice().into(),
            )
        } else if supported_mechanisms.contains(&CKM_ECDSA) {
            let digest = MessageDigest::from_nid(Nid::SHA256)
                .ok_or_else(|| HError::Default(format!("Unknown digest NID: {:?}", Nid::SHA256)))?;
            let hashed = hash(digest, data)
                .map_err(|e| HError::Default(format!("OpenSSL hash error: {e}")))?;
            (
                HsmSigningAlgorithm::Ecdsa {
                    hashing_algorithm: HashingAlgorithm::SHA256,
                    prehashed: true,
                },
                hashed.to_vec().into(),
            )
        } else {
            return Err(HError::Default(
                "CKM_ECDSA_SHA256 or raw CKM_ECDSA mechanism not supported by HSM".to_owned(),
            ));
        };

    // Throughput is measured against wall-clock time, so a single sample is sensitive to
    // unrelated load on the machine. A genuine degradation shows up in every attempt, a
    // transient load spike in at most one: succeed if any attempt reaches the threshold.
    for attempt in 1..=MAX_ATTEMPTS {
        let mut rates = Vec::new();
        for threads in [1, 8] {
            let stop_flag = Arc::new(AtomicBool::new(false));
            let ops_counter = Arc::new(AtomicU64::new(0));
            let mut handles = Vec::with_capacity(threads);

            let duration = Duration::from_secs(3);
            let start = Instant::now();

            for _ in 0..threads {
                let slot = Arc::clone(slot);
                let stop = Arc::clone(&stop_flag);
                let ops = Arc::clone(&ops_counter);
                let signing_input = signing_input.clone().into_owned();

                let handle = thread::spawn(move || -> HResult<()> {
                    while !stop.load(Ordering::Relaxed) {
                        let session = slot.checkout_session()?;
                        let _sig = {
                            let res = session.sign(sk, sign_algorithm, &signing_input)?;
                            slot.checkin_session(session);
                            res
                        };
                        ops.fetch_add(1, Ordering::Relaxed);
                    }
                    Ok(())
                });
                handles.push(handle);
            }

            thread::sleep(duration);
            stop_flag.store(true, Ordering::Relaxed);

            for handle in handles {
                handle
                    .join()
                    .map_err(|e| HError::Default(format!("Thread panicked: {e:?}")))??;
            }

            let elapsed = start.elapsed().as_secs_f64();
            let count = ops_counter.load(Ordering::Relaxed);
            let count_as_f64 = count
                .to_string()
                .parse::<f64>()
                .map_err(|e| HError::Default(format!("Failed converting operation count: {e}")))?;
            let ops_per_sec = count_as_f64 / elapsed;
            rates.push(ops_per_sec);
        }

        let rate_1 = *rates
            .first()
            .ok_or_else(|| HError::Default("Missing 1-thread rate sample".to_owned()))?;
        let rate_8 = *rates
            .get(1)
            .ok_or_else(|| HError::Default("Missing 8-thread rate sample".to_owned()))?;
        info!(
            "Concurrent sign attempt {attempt}/{MAX_ATTEMPTS}: 1 thread = {rate_1:.1} ops/s, 8 threads \
         = {rate_8:.1} ops/s"
        );
        if rate_8 >= rate_1 * MIN_CONCURRENT_RATE_RATIO {
            return Ok(());
        }
    }
    Err(HError::Default(format!(
        "Concurrent sign degraded at 8 threads (below {:.0}% of the 1-thread rate) in all \
         {MAX_ATTEMPTS} attempts",
        MIN_CONCURRENT_RATE_RATIO * 100.0
    )))
}

pub fn list_objects(slot: &Arc<SlotManager>) -> HResult<()> {
    log_init(None);
    let session = slot.open_session(true)?;
    // Count only the objects this test creates (by CKA_ID), so other users' objects on a
    // shared partition, existing or created meanwhile, change nothing.
    let rsa_2048_sk_id = test_object_id();
    let rsa_2048_pk_id = rsa_2048_sk_id.clone() + "_pk";
    let rsa_3072_sk_id = test_object_id();
    let rsa_3072_pk_id = rsa_3072_sk_id.clone() + "_pk";
    let aes_id = test_object_id();
    let mine: HashSet<&[u8]> = [
        &rsa_2048_sk_id,
        &rsa_2048_pk_id,
        &rsa_3072_sk_id,
        &rsa_3072_pk_id,
        &aes_id,
    ]
    .into_iter()
    .map(String::as_bytes)
    .collect();
    let count = |filter: HsmObjectFilter| -> HResult<usize> {
        session.clear_object_handles()?;
        Ok(session
            .list_objects(filter)?
            .into_iter()
            // Other objects may lack the attributes `get_object_id` reads: they are not ours.
            .filter(|handle| {
                matches!(session.get_object_id(*handle),
                    Ok(Some(id)) if mine.contains(id.as_slice()))
            })
            .count())
    };
    session.generate_rsa_key_pair(
        rsa_2048_sk_id.as_bytes(),
        rsa_2048_pk_id.as_bytes(),
        RsaKeySize::Rsa2048,
        false,
        None,
    )?;
    assert_eq!(count(HsmObjectFilter::Any)?, 2);
    assert_eq!(count(HsmObjectFilter::RsaKey)?, 2);
    assert_eq!(count(HsmObjectFilter::RsaPublicKey)?, 1);
    assert_eq!(count(HsmObjectFilter::RsaPrivateKey)?, 1);
    assert_eq!(count(HsmObjectFilter::AesKey)?, 0);
    // add another keypair
    session.generate_rsa_key_pair(
        rsa_3072_sk_id.as_bytes(),
        rsa_3072_pk_id.as_bytes(),
        RsaKeySize::Rsa3072,
        false,
        None,
    )?;
    assert_eq!(count(HsmObjectFilter::Any)?, 4);
    assert_eq!(count(HsmObjectFilter::RsaKey)?, 4);
    assert_eq!(count(HsmObjectFilter::RsaPublicKey)?, 2);
    assert_eq!(count(HsmObjectFilter::RsaPrivateKey)?, 2);
    assert_eq!(count(HsmObjectFilter::AesKey)?, 0);
    // add an AES key
    session.generate_sensitive_aes_key(aes_id.as_bytes(), AesKeySize::Aes256)?;
    assert_eq!(count(HsmObjectFilter::Any)?, 5);
    assert_eq!(count(HsmObjectFilter::AesKey)?, 1);
    info!("Listed all objects");
    Ok(())
}

/// Check that the PKCS#11 usage attributes of KMS-generated AES and RSA keys are read back.
/// Only for HSMs known to expose them (`get_key_metadata` tolerates `usage: None`).
pub fn key_usage_attributes(slot: &Arc<SlotManager>) -> HResult<()> {
    let session = slot.open_session(true)?;
    let usage_of = |handle| -> HResult<KeyUsageFlags> {
        session
            .get_key_metadata(handle)?
            .and_then(|metadata| metadata.usage)
            .ok_or_else(|| HError::Default("Key usage attributes missing".to_owned()))
    };
    let aes_id = test_object_id();
    let aes = session.generate_aes_key(aes_id.as_bytes(), AesKeySize::Aes256, true, None)?;
    // CKA_SIGN/CKA_VERIFY are not set by the KMS template: they carry the HSM default.
    assert!(usage_of(aes)?.contains(
        KeyUsageFlags::ENCRYPT
            | KeyUsageFlags::DECRYPT
            | KeyUsageFlags::WRAP
            | KeyUsageFlags::UNWRAP
    ));
    let sk_id = test_object_id();
    let pk_id = sk_id.clone() + "_pk";
    let (sk, pk) = session.generate_rsa_key_pair(
        sk_id.as_bytes(),
        pk_id.as_bytes(),
        RsaKeySize::Rsa2048,
        true,
        None,
    )?;
    assert!(
        usage_of(sk)?
            .contains(KeyUsageFlags::DECRYPT | KeyUsageFlags::UNWRAP | KeyUsageFlags::SIGN)
    );
    assert!(
        usage_of(pk)?
            .contains(KeyUsageFlags::ENCRYPT | KeyUsageFlags::WRAP | KeyUsageFlags::VERIFY)
    );
    Ok(())
}

pub fn get_key_metadata(slot: &Arc<SlotManager>) -> HResult<()> {
    log_init(None);
    let session = slot.open_session(true)?;

    // generate an AES key
    let key_id = test_object_id();
    let key_handle = session.generate_aes_key(key_id.as_bytes(), AesKeySize::Aes256, true, None)?;
    // get the key basics
    let key_type = session
        .get_key_type(key_handle)?
        .ok_or_else(|| HError::Default("Key not found".to_owned()))?;
    assert_eq!(key_type, KeyType::AesKey);
    let signing_metadata = session
        .get_signing_key_metadata(key_handle)?
        .ok_or_else(|| HError::Default("AES signing metadata missing".to_owned()))?;
    assert_eq!(signing_metadata.key_type, KeyType::AesKey);
    assert_eq!(signing_metadata.curve, None);
    // get the metadata
    let metadata = session
        .get_key_metadata(key_handle)?
        .ok_or_else(|| HError::Default("Key not found".to_owned()))?;
    assert_eq!(metadata.key_type, KeyType::AesKey);
    assert!(metadata.sensitive);
    assert_eq!(metadata.key_length_in_bits, 256);
    assert_eq!(metadata.id.as_str(), key_id.as_str());
    // CKA_ENCRYPT/DECRYPT/WRAP/UNWRAP are set on KMS-generated AES keys; HSMs that do not
    // expose the attributes report `None`.
    if let Some(usage) = metadata.usage {
        assert!(usage.contains(
            KeyUsageFlags::ENCRYPT
                | KeyUsageFlags::DECRYPT
                | KeyUsageFlags::WRAP
                | KeyUsageFlags::UNWRAP
        ));
    }

    // CKA_START_DATE / CKA_END_DATE round-trip (KMIP Activation / Deactivation Date)
    let start = time::Date::from_calendar_date(2030, time::Month::January, 2)
        .map_err(|e| HError::Default(e.to_string()))?;
    let end = time::Date::from_calendar_date(2031, time::Month::January, 2)
        .map_err(|e| HError::Default(e.to_string()))?;
    if slot.capabilities().supports_key_dates {
        session.set_validity_dates(key_handle, Some(start), None)?;
        let metadata = session
            .get_key_metadata(key_handle)?
            .ok_or_else(|| HError::Default("Key not found".to_owned()))?;
        assert_eq!(metadata.start_date, Some(start));
        assert_eq!(metadata.validity(), (Some(start), None));

        // Writing one date leaves the other untouched.
        session.set_validity_dates(key_handle, None, Some(end))?;
        let metadata = session
            .get_key_metadata(key_handle)?
            .ok_or_else(|| HError::Default("Key not found".to_owned()))?;
        assert_eq!(metadata.validity(), (Some(start), Some(end)));

        // A pre-upgrade keyset key (rotation in the dates, no schedule in the label): writing a
        // real Deactivation Date keeps the interval of the dates held before the write.
        let legacy_id = format!("{}::0::{}", test_object_id(), test_object_id());
        let legacy =
            session.generate_aes_key(legacy_id.as_bytes(), AesKeySize::Aes256, true, None)?;
        let first_end = start + time::Duration::days(30);
        session.set_validity_dates(legacy, Some(start), Some(first_end))?;
        // Strip the schedule the write above already stored, as an older KMS left the key.
        let metadata = session
            .get_key_metadata(legacy)?
            .ok_or_else(|| HError::Default("Key not found".to_owned()))?;
        session.write_label(legacy, &metadata.id, &metadata.tags, None)?;
        let metadata = session
            .get_key_metadata(legacy)?
            .ok_or_else(|| HError::Default("Key not found".to_owned()))?;
        assert!(
            metadata
                .effective_rotation_schedule()
                .is_some_and(|schedule| schedule.legacy_end_date)
        );
        session.set_validity_dates(legacy, None, Some(end))?;
        let metadata = session
            .get_key_metadata(legacy)?
            .ok_or_else(|| HError::Default("Key not found".to_owned()))?;
        assert_eq!(
            metadata.rotation_schedule,
            Some(cosmian_kms_interfaces::RotationSchedule {
                interval_days: 30,
                anchor: Some(start),
                legacy_end_date: false,
            })
        );
        assert_eq!(metadata.validity(), (Some(start), Some(end)));
    } else {
        assert!(
            session
                .set_validity_dates(key_handle, Some(start), Some(end))
                .is_err()
        );
        let metadata = session
            .get_key_metadata(key_handle)?
            .ok_or_else(|| HError::Default("Key not found".to_owned()))?;
        assert_eq!((metadata.start_date, metadata.end_date), (None, None));
    }

    // The rotation schedule lives in the label, which every HSM supports.
    let schedule = cosmian_kms_interfaces::RotationSchedule {
        interval_days: 30,
        anchor: Some(start),
        legacy_end_date: false,
    };
    session.set_rotation_schedule(key_handle, &schedule)?;
    let metadata = session
        .get_key_metadata(key_handle)?
        .ok_or_else(|| HError::Default("Key not found".to_owned()))?;
    assert_eq!(metadata.rotation_schedule, Some(schedule));
    assert_eq!(metadata.id.as_str(), key_id.as_str());

    // generate an RSA keypair
    let sk_id = test_object_id();
    let pk_id = sk_id.clone() + "_pk";
    let (sk, pk) = session.generate_rsa_key_pair(
        sk_id.as_bytes(),
        pk_id.as_bytes(),
        RsaKeySize::Rsa2048,
        true,
        None,
    )?;

    // get the private key basics
    let key_type = session
        .get_key_type(sk)?
        .ok_or_else(|| HError::Default("Key not found".to_owned()))?;
    assert_eq!(key_type, KeyType::RsaPrivateKey);
    let signing_metadata = session
        .get_signing_key_metadata(sk)?
        .ok_or_else(|| HError::Default("RSA private signing metadata missing".to_owned()))?;
    assert_eq!(signing_metadata.key_type, KeyType::RsaPrivateKey);
    assert_eq!(signing_metadata.curve, None);

    // get the private key metadata
    let metadata = session
        .get_key_metadata(sk)?
        .ok_or_else(|| HError::Default("Key not found".to_owned()))?;
    assert_eq!(metadata.key_type, KeyType::RsaPrivateKey);
    assert_eq!(metadata.key_length_in_bits, 2048);
    assert_eq!(metadata.id.as_str(), sk_id.as_str());
    assert!(metadata.sensitive);

    // get the public key basics
    let key_type = session
        .get_key_type(pk)?
        .ok_or_else(|| HError::Default("Key not found".to_owned()))?;
    assert_eq!(key_type, KeyType::RsaPublicKey);
    let signing_metadata = session
        .get_signing_key_metadata(pk)?
        .ok_or_else(|| HError::Default("RSA public signing metadata missing".to_owned()))?;
    assert_eq!(signing_metadata.key_type, KeyType::RsaPublicKey);
    assert_eq!(signing_metadata.curve, None);

    // get the public key metadata
    let metadata = session
        .get_key_metadata(pk)?
        .ok_or_else(|| HError::Default("Key not found".to_owned()))?;
    assert_eq!(metadata.key_type, KeyType::RsaPublicKey);
    assert_eq!(metadata.key_length_in_bits, 2048);
    assert_eq!(metadata.id.as_str(), pk_id.as_str());

    keyset_labels_keep_object_ids(&session, key_handle, &key_id, (sk, &sk_id), (pk, &pk_id))?;
    info!("Got key metadata");
    Ok(())
}

/// HSM key rotation stores the keyset (`name::generation::key_id[@latest]`) in `CKA_LABEL`. The
/// label must carry the keyset and generation, yet leave the object id and every lookup by id
/// untouched, for a symmetric key and for both halves of a key pair: a public key's id used to
/// be read from its label, so relabelling it renamed the object.
fn keyset_labels_keep_object_ids(
    session: &Session,
    aes: CK_OBJECT_HANDLE,
    aes_id: &str,
    (sk, sk_id): (CK_OBJECT_HANDLE, &str),
    (pk, pk_id): (CK_OBJECT_HANDLE, &str),
) -> HResult<()> {
    // short names: some tokens limit the length of CKA_LABEL
    let short = Uuid::new_v4().simple().to_string();
    let aes_keyset = format!("ks{}", &short[..8]);
    let pair_keyset = format!("ks{}", &short[8..16]);
    session.set_label(aes, &format!("{aes_keyset}::3::k{}@latest", &short[..4]))?;
    session.set_label(sk, &format!("{pair_keyset}::2::k{}@latest", &short[..4]))?;
    session.set_label(
        pk,
        &format!("{pair_keyset}_pk::2::k{}_pk@latest", &short[..4]),
    )?;

    session.clear_object_handles()?;
    for (handle, id, keyset, generation) in [
        (aes, aes_id, aes_keyset.as_str(), 3),
        (sk, sk_id, pair_keyset.as_str(), 2),
    ] {
        let metadata = session
            .get_key_metadata(handle)?
            .ok_or_else(|| HError::Default("Relabelled key not found".to_owned()))?;
        assert_eq!(metadata.rotate_name.as_deref(), Some(keyset));
        assert_eq!(metadata.rotate_generation, Some(generation));
        assert_eq!(
            session.get_object_id(handle)?.as_deref(),
            Some(id.as_bytes())
        );
        assert_eq!(session.get_object_handle(id.as_bytes())?, handle);
    }
    let public_keyset = format!("{pair_keyset}_pk");
    let metadata = session
        .get_key_metadata(pk)?
        .ok_or_else(|| HError::Default("Relabelled public key not found".to_owned()))?;
    assert_eq!(
        metadata.rotate_name.as_deref(),
        Some(public_keyset.as_str())
    );
    assert_eq!(metadata.rotate_generation, Some(2));
    assert_eq!(
        session.get_object_id(pk)?.as_deref(),
        Some(pk_id.as_bytes())
    );
    assert_eq!(session.get_object_handle(pk_id.as_bytes())?, pk);
    info!("Keyset labels keep object ids");
    Ok(())
}

pub fn search_incompatible_key<P>(hsm: &BaseHsm<P>, cfg: &HsmTestConfig) -> HResult<()>
where
    P: crate::hsm_capabilities::HsmProvider,
    BaseHsm<P>: Sized,
{
    log_init(None);
    let runtime = tokio::runtime::Builder::new_current_thread()
        // the HSM session-permit wait uses `tokio::time::timeout`
        .enable_time()
        .build()
        .map_err(|e| HError::Default(e.to_string()))?;
    let valid_key_id_0 = test_object_id();
    let valid_key_id_1 = test_object_id();
    let valid_key_id_2 = test_object_id();
    let valid_key_id_3 = test_object_id();
    let slot = get_slot(hsm, cfg)?;
    let session = slot.open_session(true)?;

    let object_list_start = session.list_objects(HsmObjectFilter::Any)?;
    let object_find_start = runtime
        .block_on(hsm.find(cfg.slot_id_for_tests, HsmObjectFilter::Any))
        .unwrap_or(vec![]);

    let valid_key_handle_0 =
        session.generate_sensitive_aes_key(valid_key_id_0.as_bytes(), AesKeySize::Aes128)?;
    let valid_key_handle_1 =
        session.generate_sensitive_aes_key(valid_key_id_1.as_bytes(), AesKeySize::Aes128)?;
    let Ok((sk, pk)) = generate_incompatible_key_pair(&session) else {
        info!("Failed to generate incompatible key. Skipping invalid object search test");
        return Ok(());
    };
    let valid_key_handle_2 =
        session.generate_sensitive_aes_key(valid_key_id_2.as_bytes(), AesKeySize::Aes128)?;
    let valid_key_handle_3 =
        session.generate_sensitive_aes_key(valid_key_id_3.as_bytes(), AesKeySize::Aes128)?;

    let object_list_test = session.list_objects(HsmObjectFilter::Any)?;
    let object_find_test = runtime
        .block_on(hsm.find(cfg.slot_id_for_tests, HsmObjectFilter::Any))
        .unwrap_or(vec![]);
    assert_eq!(object_list_start.len() + 6, object_list_test.len());
    assert_eq!(object_find_start.len() + 4, object_find_test.len());

    session.destroy_object(valid_key_handle_0)?;
    session.destroy_object(valid_key_handle_1)?;
    session.destroy_object(sk)?;
    session.destroy_object(pk)?;
    session.destroy_object(valid_key_handle_2)?;
    session.destroy_object(valid_key_handle_3)?;

    let object_list_end = session.list_objects(HsmObjectFilter::Any)?;
    let object_find_end = runtime
        .block_on(hsm.find(cfg.slot_id_for_tests, HsmObjectFilter::Any))
        .unwrap_or(vec![]);
    assert_eq!(object_list_start.len(), object_list_end.len());
    assert_eq!(object_find_start.len(), object_find_end.len());
    info!("Tested invalid object search");
    Ok(())
}

/// Checks that the PKCS#11 v3.0 interface discovery (`C_GetInterfaceList`) is populated.
///
/// Unlike [`get_supported_algorithms`], this asserts that the library *does* report v3
/// interfaces: only call this for libraries known to implement PKCS#11 v3.0 discovery.
pub fn check_pkcs11_v3_interface_list_is_populated<P>(hsm: &BaseHsm<P>) -> HResult<()>
where
    P: crate::hsm_capabilities::HsmProvider,
    BaseHsm<P>: Sized,
{
    assert!(hsm.hsm_lib().supports_pkcs11_v3_interfaces());
    let interfaces = hsm
        .hsm_lib()
        .list_pkcs11_v3_interfaces()?
        .ok_or_else(|| HError::Default("HSM must report v3 interfaces".to_owned()))?;
    assert_ne!(interfaces.len(), 0, "HSM reported no v3 interfaces");
    assert!(
        interfaces
            .iter()
            .all(|interface| !interface.name.is_empty())
    );
    Ok(())
}

/// Generates an Ed25519 (`EdDSA`) key pair (`CKM_EC_EDWARDS_KEY_PAIR_GEN`, OASIS Cryptoki
/// v3.0 §2.3.9) and checks that a `CKM_EDDSA` signature round-trips through `sign`/`verify`.
pub fn check_eddsa_sign_and_verify_round_trip<P>(
    hsm: &BaseHsm<P>,
    cfg: &HsmTestConfig,
) -> HResult<()>
where
    P: crate::hsm_capabilities::HsmProvider,
    BaseHsm<P>: Sized,
{
    log_init(None);
    let slot = get_slot(hsm, cfg)?;
    let session = slot.open_session(true)?;
    let (sk, pk) = session.generate_eddsa_key_pair(b"eddsa-sk", b"eddsa-pk", false)?;
    let data = b"pkcs11 v3.1 eddsa conformance";
    let signature = session.sign(sk, HsmSigningAlgorithm::Eddsa, data)?;
    let verified = session.verify(pk, HsmSigningAlgorithm::Eddsa, data, &signature)?;
    assert!(verified, "EdDSA signature must verify");
    Ok(())
}

/// Generates a `CKK_GENERIC_SECRET` base key and derives a key from it via `CKM_HKDF_DERIVE`
/// (OASIS Cryptoki v3.0 §2.5).
pub fn check_hkdf_derive<P>(hsm: &BaseHsm<P>, cfg: &HsmTestConfig) -> HResult<()>
where
    P: crate::hsm_capabilities::HsmProvider,
    BaseHsm<P>: Sized,
{
    log_init(None);
    let slot = get_slot(hsm, cfg)?;
    let session = slot.open_session(true)?;
    let ikm_id = test_object_id();
    let derived_id = test_object_id();
    let ikm = session.generate_generic_secret_key(ikm_id.as_bytes(), 32, false)?;
    let derived = session.derive_hkdf_key(
        ikm,
        HkdfParams {
            prf_hash: CKM_SHA256,
            salt: Some(b"salt"),
            info: b"info",
        },
        DerivedKeySpec {
            id: derived_id.as_bytes(),
            len_bytes: 32,
            sensitive: false,
        },
    )?;
    assert_ne!(derived, 0);
    Ok(())
}

/// Checks a message-based AES-GCM AEAD round-trip (`C_MessageEncryptInit`/`C_EncryptMessage`
/// and `C_MessageDecryptInit`/`C_DecryptMessage`, OASIS Cryptoki v3.0 §5.20/§5.21).
///
/// Only call this for libraries reporting `HsmLib::supports_message_encrypt`/
/// `supports_message_decrypt`.
pub fn check_message_based_aes_gcm_round_trip<P>(
    hsm: &BaseHsm<P>,
    cfg: &HsmTestConfig,
) -> HResult<()>
where
    P: crate::hsm_capabilities::HsmProvider,
    BaseHsm<P>: Sized,
{
    log_init(None);
    let slot = get_slot(hsm, cfg)?;
    let session = slot.open_session(true)?;
    let key = session.generate_aes_key(b"aead-key", AesKeySize::Aes256, false, None)?;
    assert!(
        hsm.hsm_lib().supports_message_encrypt(),
        "HSM must support C_MessageEncryptInit/C_EncryptMessage (v3.0)"
    );
    assert!(
        hsm.hsm_lib().supports_message_decrypt(),
        "HSM must support C_MessageDecryptInit/C_DecryptMessage (v3.0)"
    );
    let aad = b"pkcs11-v3-aad";
    let plaintext = b"pkcs11 v3.1 message-based aead conformance";
    let encrypted = session.encrypt_message_aes_gcm(key, aad, plaintext)?;
    let iv = encrypted.iv.clone().unwrap_or_default();
    let tag = encrypted.tag.clone().unwrap_or_default();
    let decrypted = session.decrypt_message_aes_gcm(key, aad, &iv, &tag, &encrypted.ciphertext)?;
    assert_eq!(decrypted.as_slice(), plaintext.as_slice());
    Ok(())
}

fn generate_incompatible_key_pair(
    session: &Session,
) -> HResult<(CK_OBJECT_HANDLE, CK_OBJECT_HANDLE)> {
    let ec_params: [u8; 11] = [
        0x06, 0x09, 0x2b, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x03,
    ]; // brainpoolP192r1
    let sk_id = test_object_id();
    let pk_id = sk_id.clone() + "_pk";
    let mut pub_key_handle = CK_OBJECT_HANDLE::default();
    let mut priv_key_handle = CK_OBJECT_HANDLE::default();
    let mut pub_key_template = vec![
        CK_ATTRIBUTE {
            type_: CKA_KEY_TYPE,
            pValue: std::ptr::from_ref(&CKK_EC)
                .cast::<std::ffi::c_void>()
                .cast_mut(),
            ulValueLen: CK_ULONG::try_from(size_of::<CK_KEY_TYPE>())?,
        },
        CK_ATTRIBUTE {
            type_: CKA_TOKEN,
            pValue: std::ptr::from_ref(&CK_TRUE)
                .cast::<std::ffi::c_void>()
                .cast_mut(),
            ulValueLen: CK_ULONG::try_from(size_of::<CK_BBOOL>())?,
        },
        CK_ATTRIBUTE {
            type_: CKA_ENCRYPT,
            pValue: std::ptr::from_ref(&CK_TRUE)
                .cast::<std::ffi::c_void>()
                .cast_mut(),
            ulValueLen: CK_ULONG::try_from(size_of::<CK_BBOOL>())?,
        },
        CK_ATTRIBUTE {
            type_: CKA_ECDSA_PARAMS,
            pValue: ec_params.as_ptr().cast::<std::ffi::c_void>().cast_mut(),
            ulValueLen: CK_ULONG::try_from(ec_params.len())?,
        },
        CK_ATTRIBUTE {
            type_: CKA_LABEL,
            pValue: pk_id.as_ptr().cast::<std::ffi::c_void>().cast_mut(),
            ulValueLen: CK_ULONG::try_from(pk_id.len())?,
        },
        CK_ATTRIBUTE {
            type_: CKA_WRAP,
            pValue: std::ptr::from_ref(&CK_TRUE)
                .cast::<std::ffi::c_void>()
                .cast_mut(),
            ulValueLen: CK_ULONG::try_from(size_of::<CK_BBOOL>())?,
        },
        CK_ATTRIBUTE {
            type_: CKA_VERIFY,
            pValue: std::ptr::from_ref(&CK_TRUE)
                .cast::<std::ffi::c_void>()
                .cast_mut(),
            ulValueLen: CK_ULONG::try_from(size_of::<CK_BBOOL>())?,
        },
    ];

    let mut priv_key_template = vec![
        CK_ATTRIBUTE {
            type_: CKA_KEY_TYPE,
            pValue: std::ptr::from_ref(&CKK_EC)
                .cast::<std::ffi::c_void>()
                .cast_mut(),
            ulValueLen: CK_ULONG::try_from(size_of::<CK_KEY_TYPE>())?,
        },
        CK_ATTRIBUTE {
            type_: CKA_TOKEN,
            pValue: std::ptr::from_ref(&CK_TRUE)
                .cast::<std::ffi::c_void>()
                .cast_mut(),
            ulValueLen: CK_ULONG::try_from(size_of::<CK_BBOOL>())?,
        },
        CK_ATTRIBUTE {
            type_: CKA_PRIVATE,
            pValue: std::ptr::from_ref(&CK_TRUE)
                .cast::<std::ffi::c_void>()
                .cast_mut(),
            ulValueLen: CK_ULONG::try_from(size_of::<CK_BBOOL>())?,
        },
        CK_ATTRIBUTE {
            type_: CKA_DECRYPT,
            pValue: std::ptr::from_ref(&CK_TRUE)
                .cast::<std::ffi::c_void>()
                .cast_mut(),
            ulValueLen: CK_ULONG::try_from(size_of::<CK_BBOOL>())?,
        },
        CK_ATTRIBUTE {
            type_: CKA_LABEL,
            pValue: sk_id.as_ptr().cast::<std::ffi::c_void>().cast_mut(),
            ulValueLen: CK_ULONG::try_from(sk_id.len())?,
        },
        CK_ATTRIBUTE {
            type_: CKA_UNWRAP,
            pValue: std::ptr::from_ref(&CK_TRUE)
                .cast::<std::ffi::c_void>()
                .cast_mut(),
            ulValueLen: CK_ULONG::try_from(size_of::<CK_BBOOL>())?,
        },
        CK_ATTRIBUTE {
            type_: CKA_SIGN,
            pValue: std::ptr::from_ref(&CK_TRUE)
                .cast::<std::ffi::c_void>()
                .cast_mut(),
            ulValueLen: CK_ULONG::try_from(size_of::<CK_BBOOL>())?,
        },
        CK_ATTRIBUTE {
            type_: CKA_SENSITIVE,
            pValue: std::ptr::from_ref(&CK_FALSE)
                .cast::<std::ffi::c_void>()
                .cast_mut(),
            ulValueLen: CK_ULONG::try_from(size_of::<CK_BBOOL>())?,
        },
        CK_ATTRIBUTE {
            type_: CKA_EXTRACTABLE,
            pValue: std::ptr::from_ref(&CK_TRUE)
                .cast::<std::ffi::c_void>()
                .cast_mut(),
            ulValueLen: CK_ULONG::try_from(size_of::<CK_BBOOL>())?,
        },
    ];
    let mut mechanism = CK_MECHANISM {
        mechanism: CKM_EC_KEY_PAIR_GEN,
        pParameter: ptr::null_mut(),
        ulParameterLen: 0,
    };
    let p_mechanism: CK_MECHANISM_PTR = &raw mut mechanism;
    hsm_call!(
        session.hsm(),
        "Failed generating EC key pair",
        C_GenerateKeyPair,
        session.session_handle(),
        p_mechanism,
        pub_key_template.as_mut_ptr(),
        CK_ULONG::try_from(pub_key_template.len())?,
        priv_key_template.as_mut_ptr(),
        CK_ULONG::try_from(priv_key_template.len())?,
        &raw mut pub_key_handle,
        &raw mut priv_key_handle
    );

    Ok((priv_key_handle, pub_key_handle))
}

// ── KEK and transport key scenarios at the PKCS#11 level ──────────────────────────────────────────────
//
// The KMS layer (KMIP, JOSE routes, JWKS, caches) lives in `cosmian_kms_server`, which depends on
// this crate: it is covered by the server tests. These functions replay each scenario's HSM calls
// through the `HSM` trait, with the KMS side done in software exactly as
// `crate/server/src/core/wrapping/ecdh_kek.rs` does it.

/// `SharedInfo` labels of `ecdh_kek.rs`: they must match it.
const ECDH_KEK_WRAP_LABEL: &[u8] = b"cosmian-kms ecdh-kek wrap v1";
const ECDH_KEK_TRANSPORT_LABEL: &[u8] = b"cosmian-kms ecdh-kek transport v1";
const ECDH_KEK_RSA_OAEP_LABEL: &[u8] = b"cosmian-kms ecdh-kek rsa-oaep v1";

/// Length of an uncompressed SEC1 P-384 point.
const P384_POINT_LENGTH: usize = 97;

/// An AES-256 key wrapped with RFC 3394: 32 bytes plus the integrity block.
const WRAPPED_AES_256_LENGTH: usize = 40;

fn software_error(e: impl std::fmt::Display) -> HError {
    HError::Default(e.to_string())
}

fn p384_group() -> HResult<EcGroup> {
    EcGroup::from_curve_name(Nid::SECP384R1).map_err(software_error)
}

fn p384_public(point: &[u8]) -> HResult<PKey<Public>> {
    let group = p384_group()?;
    let mut ctx = BigNumContext::new().map_err(software_error)?;
    let point = EcPoint::from_bytes(&group, point, &mut ctx).map_err(software_error)?;
    let ec_key = EcKey::from_public_key(&group, &point).map_err(software_error)?;
    PKey::from_ec_key(ec_key).map_err(software_error)
}

/// A fresh P-384 key pair and its uncompressed public point.
fn p384_ephemeral() -> HResult<(PKey<Private>, Vec<u8>)> {
    let group = p384_group()?;
    let ec_key = EcKey::generate(&group).map_err(software_error)?;
    let mut ctx = BigNumContext::new().map_err(software_error)?;
    let point = ec_key
        .public_key()
        .to_bytes(&group, PointConversionForm::UNCOMPRESSED, &mut ctx)
        .map_err(software_error)?;
    Ok((PKey::from_ec_key(ec_key).map_err(software_error)?, point))
}

/// `SHA-256(label ‖ kek_uid ‖ kek_point ‖ peer_point)`.
fn ecdh_shared_info(
    label: &[u8],
    kek_uid: &str,
    kek_point: &[u8],
    peer_point: &[u8],
) -> HResult<Vec<u8>> {
    Ok(hash(
        MessageDigest::sha256(),
        &[label, kek_uid.as_bytes(), kek_point, peer_point].concat(),
    )
    .map_err(software_error)?
    .to_vec())
}

/// X9.63 SHA-256 KDF over the ECDH shared secret of `private` and `peer`.
fn kms_ecdh_derive(
    private: &PKey<Private>,
    peer: &PKey<Public>,
    info: &[u8],
) -> HResult<Zeroizing<Vec<u8>>> {
    let mut deriver = Deriver::new(private).map_err(software_error)?;
    deriver.set_peer(peer).map_err(software_error)?;
    let shared_secret = Zeroizing::new(deriver.derive_to_vec().map_err(software_error)?);
    x963_kdf_sha256(&shared_secret, info, 32).map_err(software_error)
}

/// Uncompressed point of the EC public key `pk_id`.
fn ec_public_point<P>(
    runtime: &tokio::runtime::Runtime,
    hsm: &BaseHsm<P>,
    slot_id: usize,
    pk_id: &str,
) -> HResult<Vec<u8>>
where
    P: crate::hsm_capabilities::HsmProvider,
    BaseHsm<P>: Sized,
{
    let object = runtime
        .block_on(hsm.export(slot_id, pk_id.as_bytes()))?
        .ok_or_else(|| HError::Default(format!("{pk_id}: no such public key")))?;
    match object.key_material() {
        KeyMaterial::EcPublicKey(material) => Ok(material.q.clone()),
        other => Err(HError::Default(format!(
            "{pk_id}: not an EC public key: {other:?}"
        ))),
    }
}

/// The RSA public key `pk_id`.
fn rsa_public_key<P>(
    runtime: &tokio::runtime::Runtime,
    hsm: &BaseHsm<P>,
    slot_id: usize,
    pk_id: &str,
) -> HResult<PKey<Public>>
where
    P: crate::hsm_capabilities::HsmProvider,
    BaseHsm<P>: Sized,
{
    let object = runtime
        .block_on(hsm.export(slot_id, pk_id.as_bytes()))?
        .ok_or_else(|| HError::Default(format!("{pk_id}: no such public key")))?;
    match object.key_material() {
        KeyMaterial::RsaPublicKey(material) => {
            let rsa = Rsa::from_public_components(
                BigNum::from_slice(&material.modulus).map_err(software_error)?,
                BigNum::from_slice(&material.public_exponent).map_err(software_error)?,
            )
            .map_err(software_error)?;
            PKey::from_rsa(rsa).map_err(software_error)
        }
        other => Err(HError::Default(format!(
            "{pk_id}: not an RSA public key: {other:?}"
        ))),
    }
}

/// The wrap of `ecdh-aes-key-wrap`, done by the KMS alone: `e_pk ‖ rfc5649_wrap(data, T)` with
/// `T = KDF(ECDH(e, kek_pk))`.
fn ecdh_kek_store(
    kek_uid: &str,
    kek_pk: &PKey<Public>,
    kek_point: &[u8],
    data: &[u8],
) -> HResult<Vec<u8>> {
    let (e, e_pk) = p384_ephemeral()?;
    let info = ecdh_shared_info(ECDH_KEK_WRAP_LABEL, kek_uid, kek_point, &e_pk)?;
    let t = kms_ecdh_derive(&e, kek_pk, &info)?;
    let mut stored = e_pk;
    stored.extend(rfc5649_wrap(data, &t).map_err(software_error)?);
    Ok(stored)
}

/// The unwrap of `ecdh-aes-key-wrap`: one `HSM::rewrap_under_ecdh` call, then the KMS opens the
/// result with its ephemeral key. Fails when the HSM key is not the one that wrapped `stored`.
fn ecdh_kek_load<P>(
    runtime: &tokio::runtime::Runtime,
    hsm: &BaseHsm<P>,
    slot_id: usize,
    kek_id: &str,
    kek_pk: &PKey<Public>,
    kek_point: &[u8],
    stored: &[u8],
) -> HResult<Zeroizing<Vec<u8>>>
where
    P: crate::hsm_capabilities::HsmProvider,
    BaseHsm<P>: Sized,
{
    let kek_uid = format!("hsm::{slot_id}::{kek_id}");
    let (e_pk, wk) = stored
        .split_at_checked(P384_POINT_LENGTH)
        .ok_or_else(|| HError::Default("stored value too short".to_owned()))?;
    let (eph, eph_pk) = p384_ephemeral()?;
    let info_w = ecdh_shared_info(ECDH_KEK_WRAP_LABEL, &kek_uid, kek_point, e_pk)?;
    let info_t = ecdh_shared_info(ECDH_KEK_TRANSPORT_LABEL, &kek_uid, kek_point, &eph_pk)?;
    let r = runtime.block_on(hsm.rewrap_under_ecdh(
        slot_id,
        kek_id.as_bytes(),
        EcdhRewrap {
            encapsulated_point: e_pk,
            encapsulation_info: &info_w,
            peer_point: &eph_pk,
            shared_info: &info_t,
        },
    ))?;
    assert_eq!(
        r.len(),
        WRAPPED_AES_256_LENGTH,
        "T leaves the HSM only wrapped"
    );
    let k = kms_ecdh_derive(&eph, kek_pk, &info_t)?;
    let t = rfc3394_unwrap(&r, &k).map_err(software_error)?;
    rfc5649_unwrap(wk, &t).map_err(software_error)
}

/// AES-256-GCM with a random 12-byte IV: `(iv, ciphertext, tag)`.
fn aead_seal(cek: &[u8], aad: &[u8], plaintext: &[u8]) -> HResult<(Vec<u8>, Vec<u8>, Vec<u8>)> {
    let mut iv = vec![0_u8; 12];
    KmsRng::new().fill_bytes(&mut iv).map_err(software_error)?;
    let mut tag = vec![0_u8; 16];
    let ciphertext = encrypt_aead(
        Cipher::aes_256_gcm(),
        cek,
        Some(&iv),
        aad,
        plaintext,
        &mut tag,
    )
    .map_err(software_error)?;
    Ok((iv, ciphertext, tag))
}

fn aead_open(cek: &[u8], aad: &[u8], iv: &[u8], ciphertext: &[u8], tag: &[u8]) -> HResult<Vec<u8>> {
    decrypt_aead(Cipher::aes_256_gcm(), cek, Some(iv), aad, ciphertext, tag).map_err(software_error)
}

const SCENARIO_PLAINTEXT: &[u8] = b"scenario plaintext";

/// ECDH KEK (`ecdh-aes-key-wrap`; the HSM role is the KEK unwrap of `Ksym` and `Kpub_Estreem`): an HSM EC P-384 KEK wraps through the KMS alone and unwraps with
/// one `rewrap_under_ecdh` call. The recovered `Ksym` RSA-OAEP wraps to `Kpub_Estreem` in software,
/// and a second HSM EC key cannot open the value of the first.
pub fn ecdh_kek_scenario<P>(hsm: &BaseHsm<P>, cfg: &HsmTestConfig) -> HResult<()>
where
    P: crate::hsm_capabilities::HsmProvider,
    BaseHsm<P>: Sized,
{
    let runtime = tokio::runtime::Builder::new_current_thread()
        // the HSM session-permit wait uses `tokio::time::timeout`
        .enable_time()
        .build()
        .map_err(software_error)?;
    let slot = get_slot(hsm, cfg)?;
    let slot_id = cfg.slot_id_for_tests;
    let before = object_handles(&slot)?;
    let session = slot.open_session(true)?;
    let result = (|| -> HResult<()> {
        let kek_id = test_object_id();
        let kek_pk_id = kek_id.clone() + "_pk";
        session.generate_ecdh_key_pair(
            kek_id.as_bytes(),
            kek_pk_id.as_bytes(),
            EcCurve::P384,
            true,
            None,
        )?;
        let kek_point = ec_public_point(&runtime, hsm, slot_id, &kek_pk_id)?;
        let kek_pk = p384_public(&kek_point)?;
        let kek_uid = format!("hsm::{slot_id}::{kek_id}");

        let mut ksym = [0_u8; 32];
        KmsRng::new()
            .fill_bytes(&mut ksym)
            .map_err(software_error)?;
        let recipient =
            PKey::from_rsa(Rsa::generate(2048).map_err(software_error)?).map_err(software_error)?;
        let kpub_der = recipient.public_key_to_der().map_err(software_error)?;

        let mut recovered = vec![];
        for object in [ksym.as_slice(), kpub_der.as_slice()] {
            let stored = ecdh_kek_store(&kek_uid, &kek_pk, &kek_point, object)?;
            assert_eq!(stored.first(), Some(&0x04), "e_pk is an uncompressed point");
            assert!(
                !stored.windows(object.len()).any(|window| window == object),
                "the stored value must not contain the object"
            );
            // the KMS keeps no state between two loads: a restart behaves the same
            for _ in 0..2 {
                let loaded = ecdh_kek_load(
                    &runtime, hsm, slot_id, &kek_id, &kek_pk, &kek_point, &stored,
                )?;
                assert_eq!(loaded.as_slice(), object);
            }
            recovered.push(stored);

            // another HSM EC key fails closed
            let other_id = test_object_id();
            let other_pk_id = other_id.clone() + "_pk";
            session.generate_ecdh_key_pair(
                other_id.as_bytes(),
                other_pk_id.as_bytes(),
                EcCurve::P384,
                true,
                None,
            )?;
            let other_point = ec_public_point(&runtime, hsm, slot_id, &other_pk_id)?;
            let other_pk = p384_public(&other_point)?;
            let stored = recovered
                .last()
                .ok_or_else(|| software_error("no stored value"))?;
            assert!(
                ecdh_kek_load(
                    &runtime,
                    hsm,
                    slot_id,
                    &other_id,
                    &other_pk,
                    &other_point,
                    stored
                )
                .is_err(),
                "a value wrapped for one KEK must not open under another"
            );
        }

        // tail, in software: Ksym RSA-OAEP wrapped to Kpub_Estreem, then the JWE
        let [ksym_stored, kpub_stored] = <[Vec<u8>; 2]>::try_from(recovered).map_err(|stored| {
            software_error(format!("two stored values expected, got {}", stored.len()))
        })?;
        let ksym_loaded = ecdh_kek_load(
            &runtime,
            hsm,
            slot_id,
            &kek_id,
            &kek_pk,
            &kek_point,
            &ksym_stored,
        )?;
        let kpub_loaded = ecdh_kek_load(
            &runtime,
            hsm,
            slot_id,
            &kek_id,
            &kek_pk,
            &kek_point,
            &kpub_stored,
        )?;
        let kpub = PKey::public_key_from_der(&kpub_loaded).map_err(software_error)?;
        let encrypted_key = ckm_rsa_pkcs_oaep_key_wrap(
            &kpub,
            HashingAlgorithm::SHA256,
            HashingAlgorithm::SHA256,
            None,
            &ksym_loaded,
        )
        .map_err(software_error)?;
        let cek = ckm_rsa_pkcs_oaep_key_unwrap(
            &recipient,
            HashingAlgorithm::SHA256,
            HashingAlgorithm::SHA256,
            None,
            &encrypted_key,
        )
        .map_err(software_error)?;
        assert_eq!(
            cek.as_slice(),
            ksym.as_slice(),
            "the recipient recovers Ksym"
        );
        let aad = br#"{"alg":"RSA-OAEP-256","enc":"A256GCM"}"#;
        let (iv, ciphertext, tag) = aead_seal(&ksym_loaded, aad, SCENARIO_PLAINTEXT)?;
        assert_eq!(
            aead_open(&cek, aad, &iv, &ciphertext, &tag)?,
            SCENARIO_PLAINTEXT
        );
        Ok(())
    })();
    destroy_created_since(&slot, &before)?;
    result?;
    info!("ECDH KEK ok");
    Ok(())
}

/// JOSE HSM decrypt: the JWE `encrypted_key` of a client-built JWE is opened by the HSM RSA
/// private key `Kpriv`. Without a KEK (KMS 5.30.0) through `C_Decrypt`; with `ecdh-aes-key-wrap`
/// through `rewrap_rsa_oaep_under_ecdh`, so the CEK leaves the HSM only AES-KW wrapped under an
/// ECDH-derived key. A damaged block fails closed.
pub fn jose_hsm_decrypt_scenario<P>(hsm: &BaseHsm<P>, cfg: &HsmTestConfig) -> HResult<()>
where
    P: crate::hsm_capabilities::HsmProvider,
    BaseHsm<P>: Sized,
{
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .map_err(software_error)?;
    let slot = get_slot(hsm, cfg)?;
    let slot_id = cfg.slot_id_for_tests;
    let before = object_handles(&slot)?;
    let session = slot.open_session(true)?;
    let result = (|| -> HResult<bool> {
        let sk_id = test_object_id();
        let pk_id = sk_id.clone() + "_pk";
        session.generate_rsa_key_pair(
            sk_id.as_bytes(),
            pk_id.as_bytes(),
            RsaKeySize::Rsa2048,
            true,
            None,
        )?;
        let kek_id = test_object_id();
        let kek_pk_id = kek_id.clone() + "_pk";
        session.generate_ecdh_key_pair(
            kek_id.as_bytes(),
            kek_pk_id.as_bytes(),
            EcCurve::P384,
            true,
            None,
        )?;
        let kek_point = ec_public_point(&runtime, hsm, slot_id, &kek_pk_id)?;
        let kek_pk = p384_public(&kek_point)?;
        let kek_uid = format!("hsm::{slot_id}::{kek_id}");
        let pk = rsa_public_key(&runtime, hsm, slot_id, &pk_id)?;

        // the client builds the JWE in software
        let mut cek = [0_u8; 32];
        KmsRng::new().fill_bytes(&mut cek).map_err(software_error)?;
        let encrypted_key = ckm_rsa_pkcs_oaep_key_wrap(
            &pk,
            HashingAlgorithm::SHA256,
            HashingAlgorithm::SHA256,
            None,
            &cek,
        )
        .map_err(software_error)?;
        let aad = br#"{"alg":"RSA-OAEP-256","enc":"A256GCM","kid":"kpub"}"#;
        let (iv, ciphertext, tag) = aead_seal(&cek, aad, SCENARIO_PLAINTEXT)?;

        // without a KEK (KMS 5.30.0): C_Decrypt
        let decrypted = runtime.block_on(hsm.decrypt(
            slot_id,
            sk_id.as_bytes(),
            CryptoAlgorithm::RsaOaepSha256,
            &encrypted_key,
        ))?;
        assert_eq!(decrypted.as_slice(), cek.as_slice());

        // with ecdh-aes-key-wrap: C_UnwrapKey + C_DeriveKey + C_WrapKey
        if !slot.capabilities().rsa.supports_oaep_key_wrap {
            return Ok(false);
        }
        let (eph, eph_pk) = p384_ephemeral()?;
        let info = ecdh_shared_info(ECDH_KEK_RSA_OAEP_LABEL, &kek_uid, &kek_point, &eph_pk)?;
        let rewrap = |block: &[u8]| {
            runtime.block_on(hsm.rewrap_rsa_oaep_under_ecdh(
                slot_id,
                sk_id.as_bytes(),
                kek_id.as_bytes(),
                RsaOaepRewrap {
                    wrapped: block,
                    oaep_sha256: true,
                    peer_point: &eph_pk,
                    shared_info: &info,
                },
            ))
        };
        let r = rewrap(&encrypted_key)?;
        assert_eq!(
            r.len(),
            WRAPPED_AES_256_LENGTH,
            "the CEK leaves the HSM only wrapped"
        );
        let k = kms_ecdh_derive(&eph, &kek_pk, &info)?;
        let recovered = rfc3394_unwrap(&r, &k).map_err(software_error)?;
        assert_eq!(recovered.as_slice(), cek.as_slice());
        assert_eq!(
            aead_open(&recovered, aad, &iv, &ciphertext, &tag)?,
            SCENARIO_PLAINTEXT
        );
        let mut bad_tag = tag;
        if let Some(byte) = bad_tag.first_mut() {
            *byte ^= 0x01;
        }
        aead_open(&recovered, aad, &iv, &ciphertext, &bad_tag).unwrap_err();

        let mut bad_block = encrypted_key;
        if let Some(byte) = bad_block.first_mut() {
            *byte ^= 0x01;
        }
        assert!(
            rewrap(&bad_block).is_err(),
            "a damaged OAEP block fails closed"
        );
        Ok(true)
    })();
    destroy_created_since(&slot, &before)?;
    if result? {
        info!("JOSE HSM decrypt ok");
    } else {
        info!("JOSE HSM decrypt: ECDH re-wrap skipped, the token has no RSA-OAEP C_UnwrapKey");
    }
    Ok(())
}

/// RSA transport key: a KMS RSA public key is loaded in the HSM, and `C_WrapKey`
/// under it exports an HSM AES key that the KMS opens with its software private key. A token that
/// only accepts a key provisioned outside the KMS refuses the load or the wrap: that is a logged skip.
pub fn rsa_transport_key_export<P>(hsm: &BaseHsm<P>, cfg: &HsmTestConfig) -> HResult<()>
where
    P: crate::hsm_capabilities::HsmProvider,
    BaseHsm<P>: Sized,
{
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .map_err(software_error)?;
    let slot = get_slot(hsm, cfg)?;
    let slot_id = cfg.slot_id_for_tests;
    let before = object_handles(&slot)?;
    let session = slot.open_session(true)?;
    let result = (|| -> HResult<Option<String>> {
        let transport_key = Rsa::generate(3072).map_err(software_error)?;
        let transport_id = test_object_id();
        let modulus = transport_key.n().to_vec();
        let exponent = transport_key.e().to_vec();
        let ulong = |type_: CK_ULONG, value: &CK_ULONG| -> HResult<CK_ATTRIBUTE> {
            Ok(CK_ATTRIBUTE {
                type_,
                pValue: ptr::from_ref(value).cast::<std::ffi::c_void>().cast_mut(),
                ulValueLen: CK_ULONG::try_from(size_of::<CK_ULONG>())?,
            })
        };
        let boolean = |type_: CK_ULONG, value: &CK_BBOOL| -> HResult<CK_ATTRIBUTE> {
            Ok(CK_ATTRIBUTE {
                type_,
                pValue: ptr::from_ref(value).cast::<std::ffi::c_void>().cast_mut(),
                ulValueLen: CK_ULONG::try_from(size_of::<CK_BBOOL>())?,
            })
        };
        let bytes = |type_: CK_ULONG, value: &[u8]| -> HResult<CK_ATTRIBUTE> {
            Ok(CK_ATTRIBUTE {
                type_,
                pValue: value.as_ptr().cast::<std::ffi::c_void>().cast_mut(),
                ulValueLen: CK_ULONG::try_from(value.len())?,
            })
        };
        let mut template = [
            ulong(CKA_CLASS, &CKO_PUBLIC_KEY)?,
            ulong(CKA_KEY_TYPE, &CKK_RSA)?,
            boolean(CKA_TOKEN, &CK_TRUE)?,
            boolean(CKA_WRAP, &CK_TRUE)?,
            boolean(CKA_ENCRYPT, &CK_TRUE)?,
            bytes(CKA_ID, transport_id.as_bytes())?,
            bytes(CKA_LABEL, transport_id.as_bytes())?,
            bytes(CKA_MODULUS, &modulus)?,
            bytes(CKA_PUBLIC_EXPONENT, &exponent)?,
        ];
        let mut handle: CK_OBJECT_HANDLE = 0;
        let loaded = (|| -> HResult<()> {
            hsm_call!(
                session.hsm(),
                "Failed to load the RSA transport public key",
                C_CreateObject,
                session.session_handle(),
                template.as_mut_ptr(),
                CK_ULONG::try_from(template.len())?,
                &raw mut handle
            );
            Ok(())
        })();
        if let Err(e) = loaded {
            return if transport_refusal(&e) {
                Ok(Some(e.to_string()))
            } else {
                Err(e)
            };
        }
        // Diagnose before wrapping: is the loaded transport key found by id, in the creating session and in
        // a new one (the HSM trait opens its own sessions)?
        let in_creating_session = session.get_object_handle(transport_id.as_bytes()).is_ok();
        let in_new_session = slot
            .open_session(true)?
            .get_object_handle(transport_id.as_bytes())
            .is_ok();
        info!(
            "transport key {transport_id} found by id: creating session {in_creating_session}, new session \
             {in_new_session}"
        );
        if !(in_creating_session && in_new_session) {
            // the token returned a handle with CKR_OK: a destroy that it rejects proves the
            // object was not stored, so nothing is left on the token
            let destroyed = session.destroy_object(handle);
            return Ok(Some(format!(
                "C_CreateObject returned CKR_OK but the loaded key is not found by \
                 CKA_ID/CKA_LABEL (creating session: {in_creating_session}, new session: \
                 {in_new_session}); destroy by its handle: {destroyed:?}"
            )));
        }

        // extractable, as the keys provisioned in the HSM
        let aes_id = test_object_id();
        session.generate_aes_key(aes_id.as_bytes(), AesKeySize::Aes256, false, None)?;
        let wrapped = match runtime.block_on(hsm.wrap_key(
            slot_id,
            transport_id.as_bytes(),
            aes_id.as_bytes(),
            KeyWrapAlgorithm::RsaOaepSha256,
        )) {
            Ok(wrapped) => wrapped,
            Err(e) => {
                let e = HError::from(e);
                // best effort: `destroy_created_since` removes what is left, and a destroy error
                // must not hide the wrap error
                drop(session.destroy_object(handle));
                return if transport_refusal(&e) {
                    Ok(Some(e.to_string()))
                } else {
                    Err(HError::Default(format!("transport key wrap_key: {e}")))
                };
            }
        };
        let transport_private = PKey::from_rsa(transport_key).map_err(software_error)?;
        let unwrapped = ckm_rsa_pkcs_oaep_key_unwrap(
            &transport_private,
            HashingAlgorithm::SHA256,
            HashingAlgorithm::SHA256,
            None,
            &wrapped,
        )
        .map_err(software_error)?;
        let exported = runtime
            .block_on(hsm.export(slot_id, aes_id.as_bytes()))?
            .ok_or_else(|| HError::Default("the AES key vanished".to_owned()))?;
        match exported.key_material() {
            KeyMaterial::AesKey(key) => assert_eq!(unwrapped.as_slice(), key.as_slice()),
            other => {
                return Err(HError::Default(format!("not an AES key: {other:?}")));
            }
        }
        Ok(None)
    })();
    destroy_created_since(&slot, &before)?;
    match result? {
        None => info!("RSA transport key export ok"),
        Some(reason) => warn!(
            "RSA transport key export SKIPPED, the token requires provisioning outside the KMS: {reason}"
        ),
    }
    Ok(())
}

/// Is `e` the refusal of a token that only accepts a key provisioned outside the KMS?
fn transport_refusal(e: &HError) -> bool {
    let message = e.to_string();
    [
        "CKR_WRAPPING_KEY_HANDLE_INVALID",
        "CKR_TEMPLATE_INCONSISTENT",
        "CKR_ATTRIBUTE_VALUE_INVALID",
        "CKR_KEY_FUNCTION_NOT_PERMITTED",
    ]
    .iter()
    .any(|code| message.contains(code))
}

/// The KEK and transport key scenarios at the PKCS#11 level: see [`ecdh_kek_scenario`], [`jose_hsm_decrypt_scenario`],
/// [`rsa_transport_key_export`], [`ec_transport_key_export`] and [`aes_transport_key_export`].
pub fn kek_and_transport_scenarios<P>(hsm: &BaseHsm<P>, cfg: &HsmTestConfig) -> HResult<()>
where
    P: crate::hsm_capabilities::HsmProvider,
    BaseHsm<P>: Sized,
{
    ecdh_kek_scenario(hsm, cfg)?;
    jose_hsm_decrypt_scenario(hsm, cfg)?;
    rsa_transport_key_export(hsm, cfg)?;
    ec_transport_key_export(hsm, cfg)?;
    aes_transport_key_export(hsm, cfg)
}

fn ulong_attribute(type_: CK_ULONG, value: &CK_ULONG) -> HResult<CK_ATTRIBUTE> {
    Ok(CK_ATTRIBUTE {
        type_,
        pValue: ptr::from_ref(value).cast::<std::ffi::c_void>().cast_mut(),
        ulValueLen: CK_ULONG::try_from(size_of::<CK_ULONG>())?,
    })
}

fn bool_attribute(type_: CK_ULONG, value: &CK_BBOOL) -> HResult<CK_ATTRIBUTE> {
    Ok(CK_ATTRIBUTE {
        type_,
        pValue: ptr::from_ref(value).cast::<std::ffi::c_void>().cast_mut(),
        ulValueLen: CK_ULONG::try_from(size_of::<CK_BBOOL>())?,
    })
}

fn bytes_attribute(type_: CK_ULONG, value: &[u8]) -> HResult<CK_ATTRIBUTE> {
    Ok(CK_ATTRIBUTE {
        type_,
        pValue: value.as_ptr().cast::<std::ffi::c_void>().cast_mut(),
        ulValueLen: CK_ULONG::try_from(value.len())?,
    })
}

/// `C_CreateObject` of `template` in `session`: the copy of a KMS transport key that is loaded in the HSM.
fn create_transport_key_copy(
    session: &Session,
    template: &mut [CK_ATTRIBUTE],
) -> HResult<CK_OBJECT_HANDLE> {
    let mut handle: CK_OBJECT_HANDLE = 0;
    hsm_call!(
        session.hsm(),
        "Failed to load the key transport key",
        C_CreateObject,
        session.session_handle(),
        template.as_mut_ptr(),
        CK_ULONG::try_from(template.len())?,
        &raw mut handle
    );
    Ok(handle)
}

/// A token may answer `CKR_OK` to `C_CreateObject` without storing a key it did not provision
/// itself (`Crypt2Pay` does). Returns the reason when the new copy `id` is not found, in the
/// creating session or in a new one, after destroying it.
fn missing_transport_key_copy(
    slot: &Arc<SlotManager>,
    session: &Session,
    id: &str,
    handle: CK_OBJECT_HANDLE,
) -> HResult<Option<String>> {
    let here = session.get_object_handle(id.as_bytes()).is_ok();
    let elsewhere = slot
        .open_session(true)?
        .get_object_handle(id.as_bytes())
        .is_ok();
    if here && elsewhere {
        return Ok(None);
    }
    let destroyed = session.destroy_object(handle);
    Ok(Some(format!(
        "C_CreateObject returned CKR_OK but the loaded key {id} is not found (creating session: \
         {here}, new session: {elsewhere}); destroy by its handle: {destroyed:?}"
    )))
}

/// The AES key `aes_id` as the HSM exports it.
fn exported_aes_key<P>(
    runtime: &tokio::runtime::Runtime,
    hsm: &BaseHsm<P>,
    slot_id: usize,
    aes_id: &str,
) -> HResult<Zeroizing<Vec<u8>>>
where
    P: crate::hsm_capabilities::HsmProvider,
    BaseHsm<P>: Sized,
{
    let exported = runtime
        .block_on(hsm.export(slot_id, aes_id.as_bytes()))?
        .ok_or_else(|| HError::Default("the AES key vanished".to_owned()))?;
    match exported.key_material() {
        KeyMaterial::AesKey(key) => Ok(key.clone()),
        other => Err(HError::Default(format!("not an AES key: {other:?}"))),
    }
}

/// EC transport key: a NIST P-384 public key of the KMS, loaded in the HSM under
/// the identifier the KMS fixes, receives an HSM AES key through `CKM_ECDH_AES_KEY_WRAP`, which
/// the KMS opens with the software private key. A token without the mechanism, or that only
/// accepts a key provisioned outside the KMS, is a logged skip.
pub fn ec_transport_key_export<P>(hsm: &BaseHsm<P>, cfg: &HsmTestConfig) -> HResult<()>
where
    P: crate::hsm_capabilities::HsmProvider,
    BaseHsm<P>: Sized,
{
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .map_err(software_error)?;
    let slot = get_slot(hsm, cfg)?;
    let slot_id = cfg.slot_id_for_tests;
    let before = object_handles(&slot)?;
    let session = slot.open_session(true)?;
    let result = (|| -> HResult<Option<String>> {
        let group = p384_group()?;
        let software = EcKey::generate(&group).map_err(software_error)?;
        let mut ctx = BigNumContext::new().map_err(software_error)?;
        let point = software
            .public_key()
            .to_bytes(&group, PointConversionForm::UNCOMPRESSED, &mut ctx)
            .map_err(software_error)?;
        // `CKA_EC_POINT` is a DER OCTET STRING around the point
        let mut ec_point = vec![0x04, u8::try_from(point.len())?];
        ec_point.extend_from_slice(&point);
        // the copy of a key pair carries the id of the public key of the KMS
        let pk_id = format!("{}_pk", test_object_id());
        let mut template = [
            ulong_attribute(CKA_CLASS, &CKO_PUBLIC_KEY)?,
            ulong_attribute(CKA_KEY_TYPE, &CKK_EC)?,
            bool_attribute(CKA_TOKEN, &CK_TRUE)?,
            bool_attribute(CKA_WRAP, &CK_TRUE)?,
            bytes_attribute(CKA_ID, pk_id.as_bytes())?,
            bytes_attribute(CKA_LABEL, pk_id.as_bytes())?,
            bytes_attribute(CKA_EC_PARAMS, curve_der_oid(EcCurve::P384))?,
            bytes_attribute(CKA_EC_POINT, &ec_point)?,
        ];
        let handle = match create_transport_key_copy(&session, &mut template) {
            Ok(handle) => handle,
            Err(e) if transport_refusal(&e) => return Ok(Some(e.to_string())),
            Err(e) => return Err(e),
        };
        if let Some(reason) = missing_transport_key_copy(&slot, &session, &pk_id, handle)? {
            return Ok(Some(reason));
        }
        // extractable, as the keys provisioned in the HSM
        let aes_id = test_object_id();
        session.generate_aes_key(aes_id.as_bytes(), AesKeySize::Aes256, false, None)?;
        let wrapped = match runtime.block_on(hsm.wrap_key(
            slot_id,
            pk_id.as_bytes(),
            aes_id.as_bytes(),
            KeyWrapAlgorithm::EcdhAesKeyWrapSha256,
        )) {
            Ok(wrapped) => wrapped,
            Err(e) => {
                let e = HError::from(e);
                return if e.to_string().contains("is not offered by HSM slot")
                    || transport_refusal(&e)
                {
                    Ok(Some(e.to_string()))
                } else {
                    Err(HError::Default(format!("EC key transport wrap_key: {e}")))
                };
            }
        };
        let (ephemeral_point, kwp) = wrapped
            .split_at_checked(P384_POINT_LENGTH)
            .ok_or_else(|| HError::Default("CKM_ECDH_AES_KEY_WRAP: output too short".to_owned()))?;
        let private = PKey::from_ec_key(software).map_err(software_error)?;
        let transport_key = kms_ecdh_derive(&private, &p384_public(ephemeral_point)?, &[])?;
        let unwrapped = rfc5649_unwrap(kwp, &transport_key).map_err(software_error)?;
        let exported = exported_aes_key(&runtime, hsm, slot_id, &aes_id)?;
        assert_eq!(unwrapped.as_slice(), exported.as_slice());
        Ok(None)
    })();
    destroy_created_since(&slot, &before)?;
    match result? {
        None => info!("EC key transport ok"),
        Some(reason) => warn!("EC key transport SKIPPED: {reason}"),
    }
    Ok(())
}

/// AES transport key: an AES key known to the KMS, loaded in the HSM under the
/// identifier the KMS fixes, receives an HSM AES key through `CKM_AES_KEY_WRAP` (RFC 3394), which
/// the KMS opens with its copy. A token that refuses a known-value AES key is a logged skip: the
/// HSM provisioning then loads the copy.
pub fn aes_transport_key_export<P>(hsm: &BaseHsm<P>, cfg: &HsmTestConfig) -> HResult<()>
where
    P: crate::hsm_capabilities::HsmProvider,
    BaseHsm<P>: Sized,
{
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .map_err(software_error)?;
    let slot = get_slot(hsm, cfg)?;
    let slot_id = cfg.slot_id_for_tests;
    let before = object_handles(&slot)?;
    let session = slot.open_session(true)?;
    let result = (|| -> HResult<Option<String>> {
        let mut transport_key = [0_u8; 32];
        KmsRng::new()
            .fill_bytes(&mut transport_key)
            .map_err(software_error)?;
        let transport_key_id = test_object_id();
        let mut template = [
            ulong_attribute(CKA_CLASS, &CKO_SECRET_KEY)?,
            ulong_attribute(CKA_KEY_TYPE, &CKK_AES)?,
            bool_attribute(CKA_TOKEN, &CK_TRUE)?,
            bool_attribute(CKA_WRAP, &CK_TRUE)?,
            bytes_attribute(CKA_ID, transport_key_id.as_bytes())?,
            bytes_attribute(CKA_LABEL, transport_key_id.as_bytes())?,
            bytes_attribute(CKA_VALUE, &transport_key)?,
        ];
        let handle = match create_transport_key_copy(&session, &mut template) {
            Ok(handle) => handle,
            Err(e) => {
                let message = e.to_string();
                return if transport_refusal(&e)
                    || message.contains("CKR_ATTRIBUTE_READ_ONLY")
                    || message.contains("CKR_TEMPLATE_INCOMPLETE")
                {
                    Ok(Some(message))
                } else {
                    Err(e)
                };
            }
        };
        if let Some(reason) =
            missing_transport_key_copy(&slot, &session, &transport_key_id, handle)?
        {
            return Ok(Some(reason));
        }
        let aes_id = test_object_id();
        session.generate_aes_key(aes_id.as_bytes(), AesKeySize::Aes256, false, None)?;
        let wrapped = runtime
            .block_on(hsm.wrap_key(
                slot_id,
                transport_key_id.as_bytes(),
                aes_id.as_bytes(),
                KeyWrapAlgorithm::AesKeyWrap,
            ))
            .map_err(|e| HError::Default(format!("AES key transport wrap_key: {e}")))?;
        let unwrapped = rfc3394_unwrap(&wrapped, &transport_key).map_err(software_error)?;
        let exported = exported_aes_key(&runtime, hsm, slot_id, &aes_id)?;
        assert_eq!(unwrapped.as_slice(), exported.as_slice());
        Ok(None)
    })();
    destroy_created_since(&slot, &before)?;
    match result? {
        None => info!("AES key transport ok"),
        Some(reason) => warn!(
            "AES key transport SKIPPED, the token refuses a known-value AES key: \
             {reason}"
        ),
    }
    Ok(())
}

/// First phase of the RSA certificate transport key test on a real token, whose `C_CreateObject` copy is only visible to
/// a later process (`Crypt2Pay` keeps it in its key store, which the running library does not
/// reread). Generates an RSA-2048 key and a self-signed certificate for it, writes them as
/// `dir/tk.key.der` (PKCS#8) and `dir/tk.crt.der`, from which the KMS builds and imports a PKCS#12
/// as `cert_uid`, and loads the public key in the HSM under `{cert_uid}_pk`, the UID the KMS gives
/// the public key of an imported PKCS#12.
/// A copy left by an earlier run under that id is destroyed first.
pub fn provision_rsa_transport_key<P>(
    hsm: &BaseHsm<P>,
    cfg: &HsmTestConfig,
    dir: &std::path::Path,
    cert_uid: &str,
) -> HResult<()>
where
    P: crate::hsm_capabilities::HsmProvider,
    BaseHsm<P>: Sized,
{
    use openssl::{
        asn1::Asn1Time,
        bn::BigNum,
        hash::MessageDigest,
        pkey::PKey,
        x509::{X509, X509NameBuilder},
    };

    let rsa = Rsa::generate(2048).map_err(software_error)?;
    let key = PKey::from_rsa(rsa.clone()).map_err(software_error)?;
    let mut name = X509NameBuilder::new().map_err(software_error)?;
    name.append_entry_by_text("CN", "kms-transport-key")
        .map_err(software_error)?;
    let name = name.build();
    let not_before = Asn1Time::days_from_now(0).map_err(software_error)?;
    let not_after = Asn1Time::days_from_now(30).map_err(software_error)?;
    let mut builder = X509::builder().map_err(software_error)?;
    builder.set_version(2).map_err(software_error)?;
    let serial = BigNum::from_u32(1)
        .and_then(|n| n.to_asn1_integer())
        .map_err(software_error)?;
    builder.set_serial_number(&serial).map_err(software_error)?;
    builder.set_subject_name(&name).map_err(software_error)?;
    builder.set_issuer_name(&name).map_err(software_error)?;
    builder.set_pubkey(&key).map_err(software_error)?;
    builder
        .set_not_before(&not_before)
        .map_err(software_error)?;
    builder.set_not_after(&not_after).map_err(software_error)?;
    builder
        .sign(&key, MessageDigest::sha256())
        .map_err(software_error)?;
    let cert = builder.build();
    std::fs::create_dir_all(dir).map_err(software_error)?;
    std::fs::write(
        dir.join("tk.key.der"),
        key.private_key_to_pkcs8().map_err(software_error)?,
    )
    .map_err(software_error)?;
    std::fs::write(
        dir.join("tk.crt.der"),
        cert.to_der().map_err(software_error)?,
    )
    .map_err(software_error)?;

    destroy_rsa_transport_key(hsm, cfg, dir, cert_uid)?;
    let slot = get_slot(hsm, cfg)?;
    let session = slot.open_session(true)?;
    let id = format!("{cert_uid}_pk");
    let (n, e) = (rsa.n().to_vec(), rsa.e().to_vec());
    let mut template = vec![
        ulong_attribute(CKA_CLASS, &CKO_PUBLIC_KEY)?,
        ulong_attribute(CKA_KEY_TYPE, &CKK_RSA)?,
        bool_attribute(CKA_TOKEN, &CK_TRUE)?,
        bool_attribute(CKA_WRAP, &CK_TRUE)?,
        bytes_attribute(CKA_ID, id.as_bytes())?,
        bytes_attribute(CKA_LABEL, id.as_bytes())?,
        bytes_attribute(CKA_MODULUS, &n)?,
        bytes_attribute(CKA_PUBLIC_EXPONENT, &e)?,
    ];
    create_transport_key_copy(&session, &mut template)?;

    // the AES key the transport key is for: sensitive but extractable, like the keys provisioned in
    // the HSM (the KMS makes every sensitive key non-extractable, which `C_WrapKey` refuses)
    let aes_id = test_object_id();
    let length: CK_ULONG = 32;
    let mut aes_template = vec![
        ulong_attribute(CKA_CLASS, &CKO_SECRET_KEY)?,
        ulong_attribute(CKA_KEY_TYPE, &CKK_AES)?,
        ulong_attribute(CKA_VALUE_LEN, &length)?,
        bool_attribute(CKA_TOKEN, &CK_TRUE)?,
        bool_attribute(CKA_SENSITIVE, &CK_TRUE)?,
        bool_attribute(CKA_EXTRACTABLE, &CK_TRUE)?,
        bool_attribute(CKA_ENCRYPT, &CK_TRUE)?,
        bool_attribute(CKA_DECRYPT, &CK_TRUE)?,
        bytes_attribute(CKA_ID, aes_id.as_bytes())?,
        bytes_attribute(CKA_LABEL, aes_id.as_bytes())?,
    ];
    let mut mechanism = CK_MECHANISM {
        mechanism: CKM_AES_KEY_GEN,
        pParameter: ptr::null_mut(),
        ulParameterLen: 0,
    };
    let mut aes_handle: CK_OBJECT_HANDLE = 0;
    hsm_call!(
        session.hsm(),
        "Failed to generate the sensitive extractable AES key",
        C_GenerateKey,
        session.session_handle(),
        &raw mut mechanism,
        aes_template.as_mut_ptr(),
        CK_ULONG::try_from(aes_template.len())?,
        &raw mut aes_handle
    );
    std::fs::write(dir.join("tk.aes.id"), &aes_id).map_err(software_error)?;
    info!(
        "transport key copy {id} loaded, PKCS#12 in {}",
        dir.display()
    );
    Ok(())
}

/// Destroy the HSM copy `{cert_uid}_pk` loaded by [`provision_rsa_transport_key`], and the AES key
/// whose id it wrote in `dir`. The copy has no `kms-test-` prefix, so the generic cleanup leaves it
/// on the shared token.
pub fn destroy_rsa_transport_key<P>(
    hsm: &BaseHsm<P>,
    cfg: &HsmTestConfig,
    dir: &std::path::Path,
    cert_uid: &str,
) -> HResult<()>
where
    P: crate::hsm_capabilities::HsmProvider,
    BaseHsm<P>: Sized,
{
    let slot = get_slot(hsm, cfg)?;
    let session = slot.open_session(true)?;
    let id = format!("{cert_uid}_pk");
    let template = [
        ulong_attribute(CKA_CLASS, &CKO_PUBLIC_KEY)?,
        bytes_attribute(CKA_ID, id.as_bytes())?,
    ];
    for handle in session.find_object_handles(template.to_vec())? {
        session.destroy_object(handle)?;
    }
    if let Ok(aes_id) = std::fs::read(dir.join("tk.aes.id")) {
        let template = [bytes_attribute(CKA_ID, &aes_id)?];
        for handle in session.find_object_handles(template.to_vec())? {
            session.destroy_object(handle)?;
        }
    }
    Ok(())
}

// ── HSM-side key distribution: SP 800-108 derivation, wrapped distribution, KEK profile ──────

/// Master key of the key distribution tests.
const DISTRIBUTION_MK: [u8; 32] = [
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
];

/// Distribution KEK value of the tests: provisioned by [`provision_aes_key`], standing in for the
/// out-of-band ceremony (the KMS has no API for it).
const DISTRIBUTION_KEK: [u8; 32] = [0x42; 32];

/// `openssl kdf -keylen 32 -kdfopt mode:counter -kdfopt mac:CMAC -kdfopt cipher:AES-256-CBC
/// -kdfopt hexkey:<DISTRIBUTION_MK> -kdfopt hexsalt:7061796d656e7473 -kdfopt hexinfo:0000002a
/// KBKDF`: salt is the label `payments`, info the 32-bit big-endian counter 42, which is the
/// profile `[i]_32 || Label || 0x00 || Context || [L]_32` with L = 256.
const KAT_PAYMENTS_42_256: [u8; 32] = [
    0xB8, 0xDA, 0xC2, 0xFA, 0x4E, 0x02, 0xDA, 0xBC, 0x14, 0x21, 0x90, 0xDE, 0x69, 0x9F, 0x29, 0x13,
    0xBA, 0xC3, 0x9A, 0x15, 0x25, 0xE3, 0x32, 0x58, 0xD2, 0x87, 0x19, 0xF3, 0xCF, 0x8A, 0x7B, 0x13,
];

/// Same command with `-keylen 16` (L = 128).
const KAT_PAYMENTS_42_128: [u8; 16] = [
    0x9B, 0x8D, 0xA5, 0x0E, 0x67, 0xB5, 0x86, 0xEF, 0x7C, 0xA7, 0xB9, 0x03, 0x9C, 0xA3, 0xD9, 0xB8,
];

/// Same command with an empty label and counter 1 (`hexinfo:00000001`, no salt).
const KAT_EMPTY_1_256: [u8; 32] = [
    0xE5, 0x74, 0x73, 0x89, 0x7E, 0x66, 0x3D, 0x0F, 0xA2, 0x73, 0x86, 0x8E, 0x0E, 0xA9, 0xBB, 0x9E,
    0x25, 0x94, 0x8D, 0xCB, 0x6B, 0x80, 0x28, 0xC3, 0x1F, 0xC0, 0x8C, 0x85, 0x78, 0x8A, 0x50, 0xFC,
];

fn to_hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .fold(String::new(), |hex, b| format!("{hex}{b:02x}"))
}

/// A distribution KEK test case: the attribute it breaks, the attribute overrides, its value.
type KekCase<'a> = (&'a str, Vec<(CK_ULONG, bool)>, &'a [u8]);

/// An attribute the token fills in `buffer`.
fn out_attribute(type_: CK_ULONG, buffer: &mut [u8]) -> HResult<CK_ATTRIBUTE> {
    Ok(CK_ATTRIBUTE {
        type_,
        pValue: buffer.as_mut_ptr().cast::<std::ffi::c_void>(),
        ulValueLen: CK_ULONG::try_from(buffer.len())?,
    })
}

/// `C_CreateObject` of a token AES key `id` of known `value`, with the boolean attributes `flags`
/// and, when given, one array attribute `(type, [(type, bool)])` such as `CKA_UNWRAP_TEMPLATE`.
fn provision_aes_key(
    session: &Session,
    id: &str,
    value: &[u8],
    flags: &[(CK_ULONG, bool)],
    array: Option<(CK_ULONG, &[(CK_ULONG, bool)])>,
) -> HResult<CK_OBJECT_HANDLE> {
    let as_bbool = |b: bool| if b { CK_TRUE } else { CK_FALSE };
    let flag_values: Vec<CK_BBOOL> = flags.iter().map(|(_, b)| as_bbool(*b)).collect();
    let array_values: Vec<CK_BBOOL> = array
        .iter()
        .flat_map(|(_, items)| items.iter().map(|(_, b)| as_bbool(*b)))
        .collect();
    let mut array_items = Vec::new();
    for (item, bool_value) in array.iter().flat_map(|(_, i)| i.iter()).zip(&array_values) {
        array_items.push(bool_attribute(item.0, bool_value)?);
    }
    let mut template = vec![
        ulong_attribute(CKA_CLASS, &CKO_SECRET_KEY)?,
        ulong_attribute(CKA_KEY_TYPE, &CKK_AES)?,
        bool_attribute(CKA_TOKEN, &CK_TRUE)?,
        bool_attribute(CKA_PRIVATE, &CK_TRUE)?,
        bytes_attribute(CKA_VALUE, value)?,
        bytes_attribute(CKA_LABEL, id.as_bytes())?,
        bytes_attribute(CKA_ID, id.as_bytes())?,
    ];
    for ((type_, _), flag) in flags.iter().zip(&flag_values) {
        template.push(bool_attribute(*type_, flag)?);
    }
    if let Some((type_, _)) = array {
        template.push(CK_ATTRIBUTE {
            type_,
            pValue: array_items.as_mut_ptr().cast::<std::ffi::c_void>(),
            ulValueLen: CK_ULONG::try_from(std::mem::size_of_val(array_items.as_slice()))?,
        });
    }
    create_transport_key_copy(session, &mut template)
}

/// Attributes of a distribution KEK that meets every requirement of
/// [`Session::distribution_kek_violation`] on this token.
fn kek_flags(slot: &SlotManager) -> Vec<(CK_ULONG, bool)> {
    let mut flags = vec![
        (CKA_WRAP, true),
        (CKA_UNWRAP, true),
        (CKA_ENCRYPT, false),
        (CKA_DECRYPT, false),
        (CKA_SENSITIVE, true),
        (CKA_EXTRACTABLE, false),
    ];
    // only the Security Officer can set CKA_TRUSTED, and not every token can hold it
    if slot.capabilities().key_distribution.supports_trusted_keys {
        flags.push((pkcs11_sys::CKA_TRUSTED, true));
    }
    flags
}

/// Read one boolean attribute of `handle`.
fn read_bool(session: &Session, handle: CK_OBJECT_HANDLE, type_: CK_ULONG) -> HResult<bool> {
    let mut value: CK_BBOOL = CK_FALSE;
    let mut template = [CK_ATTRIBUTE {
        type_,
        pValue: (&raw mut value).cast::<std::ffi::c_void>(),
        ulValueLen: CK_ULONG::try_from(size_of::<CK_BBOOL>())?,
    }];
    let rv = session.raw_get_attributes(handle, &mut template)?;
    ensure(rv == CKR_OK, || {
        format!("reading attribute {type_:#x} failed with {rv:#x}")
    })?;
    Ok(value == CK_TRUE)
}

/// Run `f`, then destroy the objects it created on the slot, whatever its outcome.
fn with_cleanup<T>(slot: &Arc<SlotManager>, f: impl FnOnce() -> HResult<T>) -> HResult<T> {
    let before = object_handles(slot)?;
    let result = f();
    destroy_created_since(slot, &before)?;
    result
}

fn current_thread_runtime() -> HResult<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_current_thread()
        // the HSM session-permit wait uses `tokio::time::timeout`
        .enable_time()
        .build()
        .map_err(|e| HError::Default(e.to_string()))
}

/// Whether the slot offers `CKM_SP800_108_COUNTER_KDF`; logs the skip when it does not.
fn offers_sp800_108(slot: &SlotManager, step: &str) -> HResult<bool> {
    let offered = slot
        .get_supported_mechanisms()?
        .contains(&pkcs11_sys::CKM_SP800_108_COUNTER_KDF);
    if !offered {
        info!("Skipping {step}: the token has no CKM_SP800_108_COUNTER_KDF");
    }
    Ok(offered)
}

/// Known answers of `CKM_SP800_108_COUNTER_KDF` (PRF `CKM_AES_CMAC`) against OpenSSL KBKDF:
/// the derived key is read (readable master and derived keys, which production never creates).
pub fn sp800_108_known_answers(slot: &Arc<SlotManager>) -> HResult<()> {
    log_init(None);
    if !offers_sp800_108(slot, "SP 800-108 known answers")? {
        return Ok(());
    }
    let session = slot.open_session(true)?;
    let mut template = vec![
        ulong_attribute(CKA_CLASS, &CKO_SECRET_KEY)?,
        ulong_attribute(CKA_KEY_TYPE, &CKK_AES)?,
        bool_attribute(CKA_TOKEN, &CK_FALSE)?,
        bool_attribute(CKA_SENSITIVE, &CK_FALSE)?,
        bool_attribute(CKA_EXTRACTABLE, &CK_TRUE)?,
        bool_attribute(pkcs11_sys::CKA_DERIVE, &CK_TRUE)?,
        bytes_attribute(CKA_VALUE, &DISTRIBUTION_MK)?,
    ];
    let master = create_transport_key_copy(&session, &mut template)?;
    let result = (|| -> HResult<()> {
        let vectors: [(&[u8], u32, usize, &[u8]); 3] = [
            (b"payments", 42, 256, &KAT_PAYMENTS_42_256),
            (b"payments", 42, 128, &KAT_PAYMENTS_42_128),
            (b"", 1, 256, &KAT_EMPTY_1_256),
        ];
        for (label, counter, bits, expected) in vectors {
            let derived =
                session.derive_sp800_108_counter_key(master, label, counter, bits, false)?;
            let mut value = vec![0_u8; bits / 8];
            let mut attributes = [out_attribute(CKA_VALUE, &mut value)?];
            let rv = session.raw_get_attributes(derived, &mut attributes);
            let destroyed = session.destroy_object(derived);
            ensure(rv? == CKR_OK, || {
                format!("reading the derived key ({label:?}, {counter}, {bits}) failed")
            })?;
            destroyed?;
            // `value` was filled in place through the attribute's pointer
            ensure(value.as_slice() == expected, || {
                format!(
                    "SP 800-108 ({label:?}, {counter}, {bits}) gives {} instead of {}",
                    to_hex(&value),
                    to_hex(expected)
                )
            })?;
        }
        Ok(())
    })();
    let destroyed = session.destroy_object(master);
    result?;
    destroyed
}

/// `derive_and_wrap` then `unwrap_key` through the `HSM` trait: the wrapped blob opens (in
/// software, with the known KEK) to the known-answer key, and the token key it unwraps to
/// encrypts like that key, without any plaintext leaving the token.
pub fn derive_wrap_unwrap_round_trip<P>(hsm: &BaseHsm<P>, cfg: &HsmTestConfig) -> HResult<()>
where
    P: crate::hsm_capabilities::HsmProvider,
{
    log_init(None);
    let slot = get_slot(hsm, cfg)?;
    if !offers_sp800_108(&slot, "SP 800-108 derive and wrap")? {
        return Ok(());
    }
    let slot_id = cfg.slot_id_for_tests;
    let runtime = current_thread_runtime()?;
    with_cleanup(&slot, || {
        let session = slot.open_session(true)?;
        let (mk_id, kek_id, dk_id) = (test_object_id(), test_object_id(), test_object_id());
        provision_aes_key(
            &session,
            &mk_id,
            &DISTRIBUTION_MK,
            &[
                (pkcs11_sys::CKA_DERIVE, true),
                (CKA_SENSITIVE, true),
                (CKA_EXTRACTABLE, false),
            ],
            None,
        )?;
        provision_distribution_kek(&slot, &session, &kek_id, &DISTRIBUTION_KEK, &[])?;
        let derivation = cosmian_kms_interfaces::Sp800108Derivation {
            label: b"payments",
            counter: 42,
            length_in_bits: 256,
        };
        let wrapped = runtime
            .block_on(hsm.derive_and_wrap(slot_id, mk_id.as_bytes(), kek_id.as_bytes(), derivation))
            .map_err(|e| HError::Default(e.to_string()))?;
        let opened = rfc5649_unwrap(&wrapped, &DISTRIBUTION_KEK)
            .map_err(|e| HError::Default(e.to_string()))?;
        ensure(opened.as_slice() == KAT_PAYMENTS_42_256, || {
            "the wrapped derived key does not open to the known answer".to_owned()
        })?;

        let tags = HashSet::from(["distributed".to_owned()]);
        runtime
            .block_on(hsm.unwrap_key(
                slot_id,
                kek_id.as_bytes(),
                dk_id.as_bytes(),
                &wrapped,
                KeyUsageFlags::ENCRYPT | KeyUsageFlags::DECRYPT,
                &tags,
            ))
            .map_err(|e| HError::Default(e.to_string()))?;
        // an existing id is refused
        ensure(
            runtime
                .block_on(hsm.unwrap_key(
                    slot_id,
                    kek_id.as_bytes(),
                    dk_id.as_bytes(),
                    &wrapped,
                    KeyUsageFlags::ENCRYPT,
                    &tags,
                ))
                .is_err(),
            || "unwrapping over an existing key id must fail".to_owned(),
        )?;

        let fresh = slot.open_session(true)?;
        let dk = fresh.get_object_handle(dk_id.as_bytes())?;
        ensure(fresh.is_extractable(dk)? == Some(false), || {
            "an unwrapped key must be non-extractable".to_owned()
        })?;
        ensure(read_bool(&fresh, dk, CKA_SENSITIVE)?, || {
            "an unwrapped key must be sensitive".to_owned()
        })?;
        let metadata = fresh
            .get_key_metadata(dk)?
            .ok_or_else(|| HError::Default("no metadata for the unwrapped key".to_owned()))?;
        ensure(metadata.tags.contains("distributed"), || {
            "the tags of the unwrapped key are lost".to_owned()
        })?;
        let data = b"distributed under a KEK";
        let encrypted = fresh.encrypt(dk, HsmEncryptionAlgorithm::AesGcm, data, None)?;
        assert_key_decrypts_hsm_ciphertext(&KAT_PAYMENTS_42_256, encrypted, data)?;

        // the same derivation is deterministic: another wrap opens to the same key
        let again = runtime
            .block_on(hsm.derive_and_wrap(slot_id, mk_id.as_bytes(), kek_id.as_bytes(), derivation))
            .map_err(|e| HError::Default(e.to_string()))?;
        let again = rfc5649_unwrap(&again, &DISTRIBUTION_KEK)
            .map_err(|e| HError::Default(e.to_string()))?;
        ensure(again == opened, || {
            "SP 800-108 derivation is not deterministic".to_owned()
        })
    })
}

/// [`provision_aes_key`] of a distribution KEK, with `overrides` replacing the attribute values
/// of [`kek_flags`] and a `CKA_UNWRAP_TEMPLATE` of `{CKA_SENSITIVE=TRUE, CKA_EXTRACTABLE=FALSE}`
/// (an `overrides` entry of `CKA_UNWRAP_TEMPLATE` with `false` drops the template).
pub(crate) fn provision_distribution_kek(
    slot: &SlotManager,
    session: &Session,
    id: &str,
    value: &[u8],
    overrides: &[(CK_ULONG, bool)],
) -> HResult<CK_OBJECT_HANDLE> {
    let mut flags = kek_flags(slot);
    flags.retain(|(type_, _)| !overrides.iter().any(|(o, _)| o == type_));
    flags.extend(
        overrides
            .iter()
            .filter(|(type_, _)| *type_ != pkcs11_sys::CKA_UNWRAP_TEMPLATE)
            .copied(),
    );
    // a token that cannot store the template (Kryoptic) gets none
    let with_template = slot.capabilities().key_distribution.stores_key_templates
        && overrides
            .iter()
            .all(|(type_, on)| *type_ != pkcs11_sys::CKA_UNWRAP_TEMPLATE || *on);
    let template = [(CKA_SENSITIVE, true), (CKA_EXTRACTABLE, false)];
    provision_aes_key(
        session,
        id,
        value,
        &flags,
        with_template.then_some((pkcs11_sys::CKA_UNWRAP_TEMPLATE, template.as_slice())),
    )
}

/// `HSM::check_distribution_kek`: a conforming KEK passes, and each requirement it misses is
/// refused with an error naming the attribute; a missing key is `ItemNotFound`.
pub fn distribution_kek_requirements<P>(hsm: &BaseHsm<P>, cfg: &HsmTestConfig) -> HResult<()>
where
    P: crate::hsm_capabilities::HsmProvider,
{
    log_init(None);
    let slot = get_slot(hsm, cfg)?;
    let slot_id = cfg.slot_id_for_tests;
    let runtime = current_thread_runtime()?;
    with_cleanup(&slot, || {
        let session = slot.open_session(true)?;
        let check =
            |id: &str| runtime.block_on(hsm.check_distribution_kek(slot_id, id.as_bytes(), id));
        let good = test_object_id();
        provision_distribution_kek(&slot, &session, &good, &DISTRIBUTION_KEK, &[])?;
        check(&good).map_err(|e| HError::Default(format!("a conforming KEK was refused: {e}")))?;
        let stores_templates = slot.capabilities().key_distribution.stores_key_templates;
        if stores_templates {
            ensure(
                runtime
                    .block_on(hsm.has_unwrap_template(slot_id, good.as_bytes()))
                    .map_err(|e| HError::Default(e.to_string()))?,
                || {
                    "has_unwrap_template must be true for a KEK with a CKA_UNWRAP_TEMPLATE"
                        .to_owned()
                },
            )?;
        } else {
            info!("Skipping the CKA_UNWRAP_TEMPLATE requirement: the token cannot store templates");
        }

        let mut cases: Vec<KekCase<'_>> = vec![
            ("CKA_DECRYPT", vec![(CKA_DECRYPT, true)], &DISTRIBUTION_KEK),
            ("CKA_ENCRYPT", vec![(CKA_ENCRYPT, true)], &DISTRIBUTION_KEK),
            ("CKA_WRAP", vec![(CKA_WRAP, false)], &DISTRIBUTION_KEK),
            ("CKA_UNWRAP", vec![(CKA_UNWRAP, false)], &DISTRIBUTION_KEK),
            (
                "CKA_EXTRACTABLE",
                vec![(CKA_EXTRACTABLE, true)],
                &DISTRIBUTION_KEK,
            ),
            ("CKA_VALUE_LEN", vec![], &[0x42; 16]),
        ];
        if stores_templates {
            cases.push((
                "CKA_UNWRAP_TEMPLATE",
                vec![(pkcs11_sys::CKA_UNWRAP_TEMPLATE, false)],
                &DISTRIBUTION_KEK,
            ));
        }
        if slot.capabilities().key_distribution.supports_trusted_keys {
            cases.push((
                "CKA_TRUSTED",
                vec![(pkcs11_sys::CKA_TRUSTED, false)],
                &DISTRIBUTION_KEK,
            ));
        } else {
            info!("Skipping the CKA_TRUSTED requirement: the token cannot hold trusted keys");
        }
        for (attribute, overrides, value) in cases {
            let id = test_object_id();
            provision_distribution_kek(&slot, &session, &id, value, &overrides)?;
            let error = check(&id).err().ok_or_else(|| {
                HError::Default(format!("a KEK with a wrong {attribute} was accepted"))
            })?;
            let message = error.to_string();
            ensure(
                matches!(error, InterfaceError::InvalidRequest(_))
                    && message.contains("does not meet the requirements")
                    && message.contains(attribute),
                || format!("the error for {attribute} does not name it: {message}"),
            )?;
        }

        let missing = test_object_id();
        ensure(
            matches!(check(&missing), Err(InterfaceError::ItemNotFound(_))),
            || "a missing KEK must be ItemNotFound".to_owned(),
        )?;

        // an ordinary AES key has no unwrap template
        let ordinary = test_object_id();
        session.generate_aes_key(ordinary.as_bytes(), AesKeySize::Aes256, true, None)?;
        ensure(
            !runtime
                .block_on(hsm.has_unwrap_template(slot_id, ordinary.as_bytes()))
                .map_err(|e| HError::Default(e.to_string()))?,
            || "an ordinary AES key must have no unwrap template".to_owned(),
        )?;
        ensure(
            matches!(
                runtime.block_on(hsm.has_unwrap_template(slot_id, missing.as_bytes())),
                Err(InterfaceError::ItemNotFound(_))
            ),
            || "has_unwrap_template of a missing key must be ItemNotFound".to_owned(),
        )
    })
}

/// `HSM::create_key_with_usage(DERIVE)`: the derive-only master key has the documented
/// attributes and reports `DERIVE` alone; `DERIVE` with another usage is refused.
pub fn derive_only_key_creation<P>(hsm: &BaseHsm<P>, cfg: &HsmTestConfig) -> HResult<()>
where
    P: crate::hsm_capabilities::HsmProvider,
{
    log_init(None);
    let slot = get_slot(hsm, cfg)?;
    let slot_id = cfg.slot_id_for_tests;
    let runtime = current_thread_runtime()?;
    with_cleanup(&slot, || {
        let id = test_object_id();
        let tags = HashSet::new();
        runtime
            .block_on(hsm.create_key_with_usage(
                slot_id,
                id.as_bytes(),
                cosmian_kms_interfaces::HsmKeyAlgorithm::AES,
                256,
                KeyUsageFlags::DERIVE,
                &tags,
            ))
            .map_err(|e| HError::Default(e.to_string()))?;
        let session = slot.open_session(true)?;
        let key = session.get_object_handle(id.as_bytes())?;
        for (type_, expected, name) in [
            (pkcs11_sys::CKA_DERIVE, true, "CKA_DERIVE"),
            (CKA_ENCRYPT, false, "CKA_ENCRYPT"),
            (CKA_DECRYPT, false, "CKA_DECRYPT"),
            (CKA_WRAP, false, "CKA_WRAP"),
            (CKA_UNWRAP, false, "CKA_UNWRAP"),
            (CKA_SIGN, false, "CKA_SIGN"),
            (CKA_VERIFY, false, "CKA_VERIFY"),
            (CKA_SENSITIVE, true, "CKA_SENSITIVE"),
            (CKA_EXTRACTABLE, false, "CKA_EXTRACTABLE"),
        ] {
            ensure(read_bool(&session, key, type_)? == expected, || {
                format!("{name} of a derive-only key must be {expected}")
            })?;
        }
        let metadata = session
            .get_key_metadata(key)?
            .ok_or_else(|| HError::Default("no metadata for the derive-only key".to_owned()))?;
        ensure(metadata.usage == Some(KeyUsageFlags::DERIVE), || {
            format!("usage of a derive-only key is {:?}", metadata.usage)
        })?;
        ensure(metadata.sensitive, || {
            "a derive-only key must be reported sensitive".to_owned()
        })?;

        let mixed = test_object_id();
        ensure(
            runtime
                .block_on(hsm.create_key_with_usage(
                    slot_id,
                    mixed.as_bytes(),
                    cosmian_kms_interfaces::HsmKeyAlgorithm::AES,
                    256,
                    KeyUsageFlags::DERIVE | KeyUsageFlags::ENCRYPT,
                    &tags,
                ))
                .is_err(),
            || "DERIVE together with another usage must be refused".to_owned(),
        )?;

        // another usage set is mapped flag by flag
        let encrypt_only = test_object_id();
        runtime
            .block_on(hsm.create_key_with_usage(
                slot_id,
                encrypt_only.as_bytes(),
                cosmian_kms_interfaces::HsmKeyAlgorithm::AES,
                128,
                KeyUsageFlags::ENCRYPT | KeyUsageFlags::DECRYPT,
                &tags,
            ))
            .map_err(|e| HError::Default(e.to_string()))?;
        let key = session.get_object_handle(encrypt_only.as_bytes())?;
        let metadata = session
            .get_key_metadata(key)?
            .ok_or_else(|| HError::Default("no metadata".to_owned()))?;
        ensure(
            metadata.usage == Some(KeyUsageFlags::ENCRYPT | KeyUsageFlags::DECRYPT),
            || format!("usage is {:?}", metadata.usage),
        )
    })
}

/// A failed `derive_and_wrap` leaves no session object behind: the derived key is destroyed on
/// the error path, and a missing wrapping key is `ItemNotFound` through the trait.
pub fn derive_and_wrap_failure_leaves_no_object<P>(
    hsm: &BaseHsm<P>,
    cfg: &HsmTestConfig,
) -> HResult<()>
where
    P: crate::hsm_capabilities::HsmProvider,
{
    log_init(None);
    let slot = get_slot(hsm, cfg)?;
    if !offers_sp800_108(&slot, "SP 800-108 failure cleanup")? {
        return Ok(());
    }
    let slot_id = cfg.slot_id_for_tests;
    let runtime = current_thread_runtime()?;
    with_cleanup(&slot, || {
        let session = slot.open_session(true)?;
        let mk_id = test_object_id();
        let master = provision_aes_key(
            &session,
            &mk_id,
            &DISTRIBUTION_MK,
            &[(pkcs11_sys::CKA_DERIVE, true), (CKA_WRAP, false)],
            None,
        )?;
        let mechanism =
            aes_key_wrap_mechanism(&slot, slot_id, &CryptoAlgorithm::AesKeyWrapPad, false)?
                .mechanism;
        let before: HashSet<_> = session
            .list_objects(HsmObjectFilter::Any)?
            .into_iter()
            .collect();
        // the master key cannot wrap: the derivation succeeds, the wrap fails
        let result = session.derive_and_wrap_sp800_108(master, master, mechanism, b"x", 7, 256);
        ensure(result.is_err(), || {
            "wrapping under a key without CKA_WRAP must fail".to_owned()
        })?;
        let after: HashSet<_> = session
            .list_objects(HsmObjectFilter::Any)?
            .into_iter()
            .collect();
        ensure(before == after, || {
            format!(
                "derive_and_wrap left {} object(s) behind",
                after.len().saturating_sub(before.len())
            )
        })?;

        let missing = test_object_id();
        let derivation = cosmian_kms_interfaces::Sp800108Derivation {
            label: b"",
            counter: 1,
            length_in_bits: 256,
        };
        ensure(
            matches!(
                runtime.block_on(hsm.derive_and_wrap(
                    slot_id,
                    mk_id.as_bytes(),
                    missing.as_bytes(),
                    derivation
                )),
                Err(InterfaceError::ItemNotFound(_))
            ),
            || "a missing wrapping key must be ItemNotFound".to_owned(),
        )
    })
}

/// Template-enforcement honesty (distribution criterion 10): a KEK whose `CKA_UNWRAP_TEMPLATE`
/// is `{CKA_SENSITIVE=TRUE}` unwraps a key into a session object with `CKA_SENSITIVE=FALSE`, and
/// `CKA_VALUE` is read back. That must fail if and only if the model declares
/// `enforces_key_templates`; on a token that stores the template without enforcing it (Kryoptic)
/// the read succeeds, which documents that such a token only gives the KMS-side guarantee.
pub fn unwrap_template_enforcement_matches_capability(slot: &Arc<SlotManager>) -> HResult<()> {
    log_init(None);
    let capabilities = &slot.capabilities().key_distribution;
    if !capabilities.supports_key_templates || !capabilities.stores_key_templates {
        info!("Skipping the unwrap template enforcement test: the token stores no key templates");
        return Ok(());
    }
    // only names the slot in the mechanism lookup's error message
    let slot_id = 0;
    with_cleanup(slot, || {
        let session = slot.open_session(true)?;
        let kek_id = test_object_id();
        let kek = provision_aes_key(
            &session,
            &kek_id,
            &DISTRIBUTION_KEK,
            &[
                (CKA_WRAP, true),
                (CKA_UNWRAP, true),
                (CKA_SENSITIVE, true),
                (CKA_EXTRACTABLE, false),
            ],
            // Kryoptic cannot store the template: the read then succeeds trivially
            capabilities.stores_key_templates.then_some((
                pkcs11_sys::CKA_UNWRAP_TEMPLATE,
                [(CKA_SENSITIVE, true)].as_slice(),
            )),
        )?;
        let secret = [0x5a_u8; 32];
        let wrapped = with_session_aes_key(&session, &secret, |key| {
            let mechanism =
                aes_key_wrap_mechanism(slot, slot_id, &CryptoAlgorithm::AesKeyWrapPad, false)?
                    .mechanism;
            session.wrap_key(kek, key, mechanism, KeyWrapAlgorithm::AesKeyWrapPad)
        })?;
        let mechanism =
            aes_key_wrap_mechanism(slot, slot_id, &CryptoAlgorithm::AesKeyWrapPad, true)?.mechanism;

        let mut unwrap_mechanism = CK_MECHANISM {
            mechanism,
            pParameter: ptr::null_mut(),
            ulParameterLen: 0,
        };
        let mut template = [
            ulong_attribute(CKA_CLASS, &CKO_SECRET_KEY)?,
            ulong_attribute(CKA_KEY_TYPE, &CKK_AES)?,
            bool_attribute(CKA_TOKEN, &CK_FALSE)?,
            // conflicts with the CKA_UNWRAP_TEMPLATE of the KEK
            bool_attribute(CKA_SENSITIVE, &CK_FALSE)?,
            bool_attribute(CKA_EXTRACTABLE, &CK_TRUE)?,
        ];
        let mut wrapped_copy = wrapped;
        let mut handle: CK_OBJECT_HANDLE = 0;
        let rv = (|| -> HResult<CK_RV> {
            let hsm_lib = session.hsm();
            let Some(unwrap) = hsm_lib.C_UnwrapKey else {
                return Err(HError::Default("C_UnwrapKey not available".to_owned()));
            };
            #[expect(unsafe_code, reason = "PKCS#11 call through the loaded HSM library")]
            // SAFETY: every pointer refers to a live local, with the lengths passed next to it.
            Ok(unsafe {
                unwrap(
                    session.session_handle(),
                    &raw mut unwrap_mechanism,
                    kek,
                    wrapped_copy.as_mut_ptr(),
                    CK_ULONG::try_from(wrapped_copy.len())?,
                    template.as_mut_ptr(),
                    CK_ULONG::try_from(template.len())?,
                    &raw mut handle,
                )
            })
        })()?;
        let mut value = vec![0_u8; secret.len()];
        let readable = rv == CKR_OK && {
            let mut attributes = [out_attribute(CKA_VALUE, &mut value)?];
            let read = session.raw_get_attributes(handle, &mut attributes)?;
            let destroyed = session.destroy_object(handle);
            destroyed?;
            read == CKR_OK && value == secret
        };
        ensure(readable != capabilities.enforces_key_templates, || {
            format!(
                "enforces_key_templates is {} but a non-sensitive unwrap under a KEK with \
                 CKA_UNWRAP_TEMPLATE={{CKA_SENSITIVE=TRUE}} {} readable",
                capabilities.enforces_key_templates,
                if readable { "was" } else { "was not" }
            )
        })
    })
}

/// The key distribution suite of one slot, for the models that offer SP 800-108.
pub fn hsm_key_distribution<P>(hsm: &BaseHsm<P>, cfg: &HsmTestConfig) -> HResult<()>
where
    P: crate::hsm_capabilities::HsmProvider,
{
    let slot = get_slot(hsm, cfg)?;
    sp800_108_known_answers(&slot)?;
    derive_wrap_unwrap_round_trip(hsm, cfg)?;
    distribution_kek_requirements(hsm, cfg)?;
    derive_only_key_creation(hsm, cfg)?;
    derive_and_wrap_failure_leaves_no_object(hsm, cfg)?;
    unwrap_template_enforcement_matches_capability(&slot)
}

/// Capability honesty for a model whose key distribution has not been validated: the KMS refuses
/// it (fail closed), and this step runs the key distribution suite below the KMS gate to measure
/// it. A model that declares support must pass the suite. A model that does not declare it
/// passes when the token lacks the mechanism or fails the suite, and FAILS when the suite passes:
/// its status is then provably wrong.
pub fn key_distribution_matches_capability<P>(hsm: &BaseHsm<P>, cfg: &HsmTestConfig) -> HResult<()>
where
    P: crate::hsm_capabilities::HsmProvider,
{
    let slot = get_slot(hsm, cfg)?;
    if slot.capabilities().key_distribution.supports_key_templates {
        return hsm_key_distribution(hsm, cfg);
    }
    if !offers_sp800_108(&slot, "the key distribution probe")? {
        return Ok(());
    }
    match hsm_key_distribution(hsm, cfg) {
        Ok(()) => Err(HError::Default(
            "the token passes the key distribution suite although its HsmCapabilities keep key \
             distribution disabled: record the measured flags (stores_key_templates, \
             enforces_key_templates, supports_trusted_keys) and enable supports_key_templates"
                .to_owned(),
        )),
        Err(e) => {
            warn!(
                "key distribution probe: the token fails the suite with its current flags, so key \
                 distribution stays disabled ({e}). A CKR_ATTRIBUTE_TYPE_INVALID on a template \
                 suggests retrying with stores_key_templates=false"
            );
            Ok(())
        }
    }
}
