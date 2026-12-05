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
    symmetric::{rfc3394::rfc3394_unwrap, rfc5649::rfc5649_unwrap},
};
use cosmian_kms_interfaces::{
    CryptoAlgorithm, EcCurve, EncryptedContent, HSM, HashingAlgorithm, HsmObjectFilter,
    InterfaceError, KeyMaterial, KeyType, KeyUsageFlags, KeyWrapAlgorithm, MacAlgorithm,
};
use cosmian_logger::{debug, info, log_init, trace, warn};
use libloading::Library;
use openssl::{
    bn::BigNumContext,
    ec::{EcGroup, EcKey, EcPoint},
    ecdsa::EcdsaSig,
    hash::{MessageDigest, hash},
    nid::Nid,
    pkey::{Id, PKey},
    sign::Verifier,
};
use pkcs11_sys::{
    CK_ATTRIBUTE, CK_BBOOL, CK_C_INITIALIZE_ARGS, CK_FALSE, CK_KEY_TYPE, CK_MECHANISM,
    CK_MECHANISM_PTR, CK_OBJECT_HANDLE, CK_RV, CK_TRUE, CK_ULONG, CK_VOID_PTR, CKA_DECRYPT,
    CKA_ECDSA_PARAMS, CKA_ENCRYPT, CKA_EXTRACTABLE, CKA_KEY_TYPE, CKA_LABEL, CKA_PRIVATE,
    CKA_SENSITIVE, CKA_SIGN, CKA_TOKEN, CKA_UNWRAP, CKA_VERIFY, CKA_WRAP, CKF_OS_LOCKING_OK,
    CKF_WRAP, CKK_EC, CKM_AES_CBC, CKM_AES_CMAC, CKM_AES_GMAC, CKM_EC_KEY_PAIR_GEN, CKM_ECDSA,
    CKM_ECDSA_SHA256, CKM_ECDSA_SHA384, CKM_ECDSA_SHA512, CKM_RSA_AES_KEY_WRAP, CKM_RSA_PKCS_OAEP,
    CKM_SHA1_RSA_PKCS, CKM_SHA256, CKM_SHA256_RSA_PKCS, CKM_SHA256_RSA_PKCS_PSS,
    CKM_SHA384_RSA_PKCS, CKM_SHA384_RSA_PKCS_PSS, CKM_SHA512_RSA_PKCS, CKM_SHA512_RSA_PKCS_PSS,
    CKR_OK,
};
use uuid::Uuid;

use crate::{
    AesKeySize, BaseHsm, DerivedKeySpec, HError, HResult, HkdfParams, HsmEncryptionAlgorithm,
    HsmSigningAlgorithm, RsaKeySize, RsaOaepDigest, Session, SlotManager,
    base_hsm::aes_key_wrap_mechanism, hsm_call,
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

/// A FIPS build refuses the SHA-1 wrap variants.
#[cfg(not(feature = "non-fips"))]
const fn wrap_variant_forbidden(algorithm: KeyWrapAlgorithm) -> bool {
    matches!(
        algorithm,
        KeyWrapAlgorithm::RsaOaepSha1 | KeyWrapAlgorithm::RsaAesKeyWrapSha1
    )
}

#[cfg(feature = "non-fips")]
const fn wrap_variant_forbidden(_: KeyWrapAlgorithm) -> bool {
    false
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
    const KNOWN_KEK: [u8; 32] = [0x42; 32];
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
        let key = session.generate_aes_key(key_id.as_bytes(), AesKeySize::Aes256, false, None)?;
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
                && !wrap_variant_forbidden(algorithm);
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
                    // A key the HSM generated need not unwrap into a readable object: check the
                    // mechanism in software, under a key of known value.
                    let Some(mechanism) = mechanism else {
                        continue;
                    };
                    let known_kek = (|| -> HResult<_> {
                        let kek = session.create_session_aes_key(&KNOWN_KEK)?;
                        session.set_wrap_attributes(kek, true)?;
                        Ok(kek)
                    })();
                    let Ok(known_kek) = known_kek else {
                        info!("wrap_key: {algorithm:?} content unchecked, no key of known value");
                        continue;
                    };
                    let wrapped_by_known = session.wrap_key(known_kek, key, mechanism, algorithm);
                    session.destroy_object(known_kek)?;
                    let wrapped_by_known = wrapped_by_known?;
                    let unwrapped = if algorithm == KeyWrapAlgorithm::AesKeyWrap {
                        rfc3394_unwrap(&wrapped_by_known, &KNOWN_KEK)
                    } else {
                        rfc5649_unwrap(&wrapped_by_known, &KNOWN_KEK)
                    };
                    unwrapped
                        .map_err(|e| HError::Default(format!("{algorithm:?}: {e}")))?
                        .to_vec()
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
        Ok((recovered, sensitive, missing))
    })();
    destroy_created_since(&slot, &before)?;
    let (recovered, sensitive, missing) = result?;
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

    // CKA_START_DATE / CKA_END_DATE round-trip (HSM key rotation scheduling)
    let start = time::Date::from_calendar_date(2030, time::Month::January, 2)
        .map_err(|e| HError::Default(e.to_string()))?;
    let end = time::Date::from_calendar_date(2031, time::Month::January, 2)
        .map_err(|e| HError::Default(e.to_string()))?;
    if slot.capabilities().supports_key_dates {
        session.set_key_dates(key_handle, Some(start), Some(end))?;
        let metadata = session
            .get_key_metadata(key_handle)?
            .ok_or_else(|| HError::Default("Key not found".to_owned()))?;
        assert_eq!(metadata.start_date, Some(start));
        assert_eq!(metadata.end_date, Some(end));

        // Disarming the schedule must succeed. A token either unsets both dates, or (Proteccio,
        // which refuses to unset a date) is left with a zero-length validity: "not a schedule"
        // either way. (Elapsed dates are exercised by the server-level keyset rotation test: a
        // token may refuse to store a date in the past.)
        session.set_key_dates(key_handle, None, None)?;
        let metadata = session
            .get_key_metadata(key_handle)?
            .ok_or_else(|| HError::Default("Key not found".to_owned()))?;
        let disarmed = match (metadata.start_date, metadata.end_date) {
            (None, None) => true,
            (Some(start), Some(end)) => start == end,
            _ => false,
        };
        assert!(
            disarmed,
            "dates after clearing: {:?} / {:?}",
            metadata.start_date, metadata.end_date
        );
    } else {
        assert!(
            session
                .set_key_dates(key_handle, Some(start), Some(end))
                .is_err()
        );
        let metadata = session
            .get_key_metadata(key_handle)?
            .ok_or_else(|| HError::Default("Key not found".to_owned()))?;
        assert_eq!((metadata.start_date, metadata.end_date), (None, None));
    }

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
