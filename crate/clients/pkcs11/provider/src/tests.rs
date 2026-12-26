use std::sync::atomic::{AtomicBool, Ordering};

use ckms::{
    config::{CKMS_CONF_ENV, ClientConfig},
    reexport::cosmian_kms_cli_actions::reexport::{
        cosmian_kmip::{
            kmip_0::kmip_types::{ErrorReason, State},
            kmip_2_1::{
                extra::VENDOR_ID_COSMIAN,
                kmip_attributes::Attributes,
                kmip_data_structures::{KeyBlock, KeyMaterial, KeyValue},
                kmip_objects::{Object, PrivateKey},
                kmip_operations::GetAttributes,
                kmip_types::{
                    AttributeReference, CryptographicAlgorithm, KeyFormatType, RecommendedCurve,
                    Tag, UniqueIdentifier,
                },
                requests::{
                    self, EcKeyUsage, create_ec_key_pair_request, create_rsa_key_pair_request,
                    create_symmetric_key_kmip_object, import_object_request,
                },
            },
        },
        cosmian_kms_client::{
            ExportObjectParams, KmsClient,
            reexport::cosmian_kms_client_utils::certificate_utils::{
                CertificationSource, CertifyRequestParams, build_certify_request,
            },
        },
    },
};
use cosmian_config_utils::ConfigUtils;
use cosmian_logger::{debug, log_init};
use cosmian_pkcs11_module::{
    ModuleError,
    core::{attribute::AttributeType, object::Object as Pkcs11Object},
    pkcs11::{
        C_CloseSession, C_Finalize, C_FindObjects, C_FindObjectsFinal, C_FindObjectsInit,
        C_GetAttributeValue, C_Initialize, C_Login, C_LoginUser, C_OpenSession,
        C_SetAttributeValue, C_Sign, C_SignFinal, C_SignInit, C_VerifyFinal, C_VerifyInit, SLOT_ID,
    },
    test_decrypt, test_encrypt,
    traits::{
        AES_GMAC_IV_SIZE, Backend, DigestType, KeyAlgorithm, KeyProtection, MacAlgorithm, MacUsage,
        PrivateKey as _, SearchOptions, SignatureAlgorithm, backend as registered_backend,
        register_backend,
    },
};
use openssl::hash::MessageDigest;
use pkcs11_sys::{
    CK_ATTRIBUTE, CK_FUNCTION_LIST, CK_INTERFACE, CK_INVALID_HANDLE, CK_MECHANISM, CK_OBJECT_CLASS,
    CK_PROFILE_ID, CK_ULONG, CK_USER_TYPE, CK_UTF8CHAR, CK_VERSION, CKA_CLASS, CKA_ID, CKA_LABEL,
    CKA_PRIVATE, CKA_PROFILE_ID, CKA_UNIQUE_ID, CKF_SERIAL_SESSION, CKM_SHA256_RSA_PKCS, CKO_DATA,
    CKO_PRIVATE_KEY, CKO_PROFILE, CKO_PUBLIC_KEY, CKP_AUTHENTICATION_TOKEN, CKP_BASELINE_PROVIDER,
    CKP_EXTENDED_PROVIDER, CKP_PUBLIC_CERTIFICATES_TOKEN, CKR_ARGUMENTS_BAD,
    CKR_ATTRIBUTE_READ_ONLY, CKR_BUFFER_TOO_SMALL, CKR_OK, CKR_OPERATION_NOT_INITIALIZED,
    CKR_SIGNATURE_INVALID, CKR_USER_TYPE_INVALID, CKU_CONTEXT_SPECIFIC, CKU_SO, CKU_USER,
    CRYPTOKI_VERSION_MAJOR, CRYPTOKI_VERSION_MINOR,
};
use serial_test::serial;
use test_kms_server::start_default_test_kms_server;

use crate::{
    C_GetFunctionList, C_GetInterface, C_GetInterfaceList,
    backend::{
        COSMIAN_PKCS11_DISK_ENCRYPTION_TAG, COSMIAN_PKCS11_GNUPG_KEY_TAG,
        COSMIAN_PKCS11_SSH_KEY_TAG, CliBackend,
    },
    error::{Pkcs11Error, result::Pkcs11Result},
    kms_object::{
        batch_export_skipping_denied, get_kms_disk_encryption_data_objects,
        get_kms_disk_encryption_data_objects_async, get_kms_object, kms_import_object_async,
        kms_import_symmetric_key_async, kms_revoke_object_async,
    },
    pkcs11_private_key::Pkcs11PrivateKey,
};

pub(crate) fn save_pkcs11_client_config() -> String {
    // Start or get the shared test KMS server context
    let rt = tokio::runtime::Runtime::new().expect("failed to create tokio runtime");
    let ctx = rt.block_on(async { start_default_test_kms_server().await });

    // Include PID to avoid cross-process file conflicts when cargo runs multiple
    // test binaries concurrently (cargo test --workspace --lib).
    let owner_file_path = std::env::temp_dir()
        .join(format!(
            "owner_{}_{}.toml",
            ctx.server_port,
            std::process::id()
        ))
        .to_string_lossy()
        .into_owned();
    if !std::path::Path::new(&owner_file_path).exists() {
        let conf = ClientConfig {
            kms_config: ctx.owner_client_config.clone(),
        };
        conf.to_toml(&owner_file_path)
            .expect("Failed to save owner test config");
    }
    owner_file_path
}

pub(crate) fn initialize_backend() -> Result<CliBackend, Pkcs11Error> {
    log_init(None);
    let rt = tokio::runtime::Runtime::new()?;
    let owner_client_conf = rt.block_on(async {
        let ctx = start_default_test_kms_server().await;

        let kms_rest_client = ctx.get_owner_client();
        create_keys(&kms_rest_client, COSMIAN_PKCS11_DISK_ENCRYPTION_TAG)
            .await
            .expect("failed to create keys");
        load_p12(COSMIAN_PKCS11_DISK_ENCRYPTION_TAG)
            .await
            .expect("failed to load p12");
        ctx.owner_client_config.clone()
    });

    CliBackend::instantiate(KmsClient::new_with_config(owner_client_conf)?)
}

async fn create_keys(
    kms_rest_client: &KmsClient,
    disk_encryption_tag: &str,
) -> Result<(), Pkcs11Error> {
    // Use 16-byte AES key material to satisfy AES-CBC requirements
    let vol1 = create_symmetric_key_kmip_object(
        VENDOR_ID_COSMIAN,
        &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16],
        &Attributes {
            cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
            ..Default::default()
        },
    )?;
    debug!("vol1: {}", vol1);
    let import_object_request = import_object_request(
        VENDOR_ID_COSMIAN,
        Some("vol1".to_owned()),
        vol1,
        None,
        false,
        true,
        [disk_encryption_tag, "vol1"],
    )?;
    let _vol1_id = kms_rest_client
        .import(import_object_request)
        .await?
        .unique_identifier;

    let vol2 = create_symmetric_key_kmip_object(
        VENDOR_ID_COSMIAN,
        &[4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19],
        &Attributes {
            cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
            ..Default::default()
        },
    )?;
    let import_object_request_2 = requests::import_object_request(
        VENDOR_ID_COSMIAN,
        Some("vol2".to_owned()),
        vol2,
        None,
        false,
        true,
        [disk_encryption_tag, "vol2"],
    )?;
    let _vol2_id = kms_rest_client
        .import(import_object_request_2)
        .await?
        .unique_identifier;

    Ok(())
}

async fn load_p12(disk_encryption_tag: &str) -> Result<String, Pkcs11Error> {
    let ctx = start_default_test_kms_server().await;

    let p12_bytes = include_bytes!("../../../../../test_data/pkcs11/certificate.p12");

    let p12_sk = Object::PrivateKey(PrivateKey {
        key_block: KeyBlock {
            key_format_type: KeyFormatType::PKCS12,
            key_compression_type: None,
            key_value: Some(KeyValue::Structure {
                key_material: KeyMaterial::ByteString(p12_bytes.to_vec().into()),
                attributes: None,
            }),
            // According to the KMIP spec, the cryptographic algorithm is not required
            // as long as it can be recovered from the Key Format Type or the Key Value.
            // Also, it should not be specified if the cryptographic length is not specified.
            cryptographic_algorithm: None,
            // See comment above
            cryptographic_length: None,
            key_wrapping_data: None,
        },
    });

    let import_object_request = import_object_request(
        VENDOR_ID_COSMIAN,
        Some("test.p12".to_owned()),
        p12_sk,
        None,
        false,
        true,
        [disk_encryption_tag, "luks_volume"],
    )?;
    let p12_id = ctx
        .get_owner_client()
        .import(import_object_request)
        .await?
        .unique_identifier;

    Ok(String::from(p12_id))
}

async fn test_kms_client() -> Result<(), Pkcs11Error> {
    let ctx = start_default_test_kms_server().await;

    let kms_rest_client = ctx.get_owner_client();
    create_keys(&kms_rest_client, COSMIAN_PKCS11_DISK_ENCRYPTION_TAG).await?;

    // Same listing as the provider: one non-exportable key carrying the tag (another test
    // process on a shared database) must not hide the keys created above.
    let objects = get_kms_disk_encryption_data_objects_async(
        &kms_rest_client,
        VENDOR_ID_COSMIAN,
        COSMIAN_PKCS11_DISK_ENCRYPTION_TAG,
    )
    .await?;

    // Expect two symmetric keys imported under the disk encryption tag
    assert_eq!(
        objects
            .into_iter()
            .filter(|o| matches!(o.object, Object::SymmetricKey(_)))
            .count(),
        2
    );

    Ok(())
}

#[test]
#[serial]
fn test_kms_client_and_backend() -> Result<(), Pkcs11Error> {
    log_init(None);

    // Must be called before the backend tests
    tokio::runtime::Runtime::new()?.block_on(async {
        test_kms_client().await.expect("failed to test kms client");
    });

    let backend = initialize_backend()?;

    // Disk-encryption symmetric keys should now appear as DataObjects (for VeraCrypt).
    let data_objects = backend.find_all_data_objects()?;
    assert!(
        data_objects.len() >= 2,
        "expected at least 2 data objects (vol1, vol2), got {}",
        data_objects.len()
    );
    let labels: Vec<String> = data_objects
        .iter()
        .map(|dao| dao.remote_id().to_owned())
        .collect();
    assert!(
        labels.contains(&"vol1".to_owned()),
        "expected 'vol1' in data object labels, got {labels:?}"
    );
    assert!(
        labels.contains(&"vol2".to_owned()),
        "expected 'vol2' in data object labels, got {labels:?}"
    );

    // RSA certificate — at least one from the P12 imported by initialize_backend();
    // other tests running against the shared server may add more.
    let certificates = backend.find_all_certificates()?;
    assert!(
        !certificates.is_empty(),
        "expected at least 1 certificate from the imported P12, got {}",
        certificates.len()
    );

    // Private key from the imported P12, plus any SSH keys added by concurrently
    // running tests that share the same test-server instance.
    let private_keys = backend.find_all_private_keys()?;
    assert!(
        !private_keys.is_empty(),
        "expected at least 1 private key from the imported P12, got {}",
        private_keys.len()
    );

    Ok(())
}

/// A sensitive key carrying the disk-encryption tag (another client, or another test process on
/// a shared database) cannot be exported: it must not hide the exportable ones.
#[test]
#[serial]
fn test_disk_encryption_listing_skips_non_exportable_keys() -> Result<(), Pkcs11Error> {
    log_init(None);
    let rt = tokio::runtime::Runtime::new()?;
    let client = rt.block_on(async {
        let client = start_default_test_kms_server().await.get_owner_client();
        create_keys(&client, COSMIAN_PKCS11_DISK_ENCRYPTION_TAG).await?;
        let sensitive = create_symmetric_key_kmip_object(
            VENDOR_ID_COSMIAN,
            &[9; 16],
            &Attributes {
                cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
                sensitive: Some(true),
                ..Default::default()
            },
        )?;
        client
            .import(import_object_request(
                VENDOR_ID_COSMIAN,
                Some("sensitive-vol".to_owned()),
                sensitive,
                Some(Attributes {
                    sensitive: Some(true),
                    ..Default::default()
                }),
                false,
                true,
                [COSMIAN_PKCS11_DISK_ENCRYPTION_TAG, "sensitive-vol"],
            )?)
            .await?;
        Ok::<_, Pkcs11Error>(std::sync::Arc::new(client))
    })?;

    let labels: Vec<String> = get_kms_disk_encryption_data_objects(
        &client,
        VENDOR_ID_COSMIAN,
        COSMIAN_PKCS11_DISK_ENCRYPTION_TAG,
    )?
    .into_iter()
    .map(|o| o.remote_id)
    .collect();
    assert!(
        labels.contains(&"vol1".to_owned()) && labels.contains(&"vol2".to_owned()),
        "exportable keys must still be listed, got {labels:?}"
    );

    // A failure that is not a denial must surface, never become an empty listing.
    let missing = rt.block_on(batch_export_skipping_denied(
        &client,
        vec!["no-such-object".to_owned()],
        ExportObjectParams::default,
    ));
    assert!(missing.is_err(), "a missing object must be an error");
    Ok(())
}

/// Get returns Deactivated objects (KMIP 2.1), so the token must drop a revoked key or
/// certificate itself: PAM and Kerberos PKINIT must not find a revoked credential.
#[test]
#[serial]
fn test_listing_skips_revoked_objects() -> Pkcs11Result<()> {
    // own tag: the shared disk-encryption tag is counted by other tests on the same server
    const TAG: &str = "revoked-listing-test";
    log_init(None);
    let rt = tokio::runtime::Runtime::new()?;
    let (client, active_id, revoked_id) = rt.block_on(async {
        let client = start_default_test_kms_server().await.get_owner_client();
        let active_id = client
            .create(requests::symmetric_key_create_request(
                VENDOR_ID_COSMIAN,
                None,
                128,
                CryptographicAlgorithm::AES,
                [TAG, "active-vol"],
                false,
                None,
            )?)
            .await?
            .unique_identifier
            .to_string();
        let revoked_id = client
            .create(requests::symmetric_key_create_request(
                VENDOR_ID_COSMIAN,
                None,
                128,
                CryptographicAlgorithm::AES,
                [TAG, "revoked-vol"],
                false,
                None,
            )?)
            .await?
            .unique_identifier
            .to_string();
        kms_revoke_object_async(&client, &revoked_id).await?;
        Ok::<_, Pkcs11Error>((std::sync::Arc::new(client), active_id, revoked_id))
    })?;

    let labels: Vec<String> =
        get_kms_disk_encryption_data_objects(&client, VENDOR_ID_COSMIAN, TAG)?
            .into_iter()
            .map(|o| o.remote_id)
            .collect();
    assert!(
        !labels.contains(&"revoked-vol".to_owned()),
        "a revoked key must not be listed, got {labels:?}"
    );
    assert!(
        labels.contains(&"active-vol".to_owned()),
        "an active key must be listed, got {labels:?}"
    );

    // a lookup by id refuses the revoked key too
    get_kms_object(&client, &active_id, KeyFormatType::Raw)?;
    let revoked = get_kms_object(&client, &revoked_id, KeyFormatType::Raw);
    assert!(
        matches!(
            revoked,
            Err(Pkcs11Error::KmipError(
                ErrorReason::Wrong_Key_Lifecycle_State,
                _
            ))
        ),
        "a revoked key must not be found by id, got {:?}",
        revoked.map(|o| o.remote_id)
    );
    Ok(())
}

#[test]
#[serial]
fn test_oracle_tde_objects_are_active_on_creation() -> Pkcs11Result<()> {
    log_init(None);
    tokio::runtime::Runtime::new()?.block_on(async {
        let ctx = start_default_test_kms_server().await;
        let client = ctx.get_owner_client();
        let key = kms_import_symmetric_key_async(
            &client,
            VENDOR_ID_COSMIAN,
            KeyAlgorithm::Aes256,
            32,
            true,
            Some("ORACLE.TDE.HSM.MK.ACTIVE_ON_CREATION_TEST"),
            MacUsage::default(),
        )
        .await?;
        let data = kms_import_object_async(
            &client,
            VENDOR_ID_COSMIAN,
            "ORACLE.SECURITY.KM.ENCRYPTION.ACTIVE_ON_CREATION_TEST",
            b"oracle tde data object",
        )
        .await?;
        for id in [key.remote_id, data.remote_id] {
            let state = client
                .get_attributes(GetAttributes {
                    unique_identifier: Some(UniqueIdentifier::TextString(id.clone())),
                    attribute_reference: Some(vec![AttributeReference::Standard(Tag::State)]),
                })
                .await?
                .attributes
                .state;
            assert_eq!(
                state,
                Some(State::Active),
                "{id} must be Active right after creation"
            );
        }
        Ok(())
    })
}

static INITIALIZED: AtomicBool = AtomicBool::new(false);

#[test]
#[serial]
#[expect(unsafe_code, reason = "PKCS#11 provider C ABI")]
fn test_get_function_list_rejects_null_output() {
    // SAFETY: passing null intentionally verifies the required argument validation.
    assert_eq!(
        unsafe { C_GetFunctionList(std::ptr::null_mut()) },
        CKR_ARGUMENTS_BAD
    );
}

/// Registers the PKCS#11 function list (and thereby the process-global backend).
///
/// Not a `#[test]`: `C_GetFunctionList` overwrites the global backend, so running it as an
/// independent parallel test would redirect a concurrently running `#[serial]` test to the
/// default `CKMS_CONF` server. It is only called from `#[serial]` tests.
#[expect(unsafe_code, reason = "PKCS#11 provider C ABI")]
pub(crate) fn test_init() {
    // export RUST_LOG="cosmian_pkcs11=trace,ckms=trace,cosmian_config_utils=trace"
    log_init(None);

    // `C_GetFunctionList` instantiates the backend and queries the KMS: point it at the test
    // server, otherwise it blocks forever on a server that is not running.
    let conf_path = save_pkcs11_client_config();
    // SAFETY: `#[serial]` ensures no other thread concurrently reads or modifies the process
    // environment (the lock is re-entrant for callers that are themselves `#[serial]`).
    unsafe {
        std::env::set_var(CKMS_CONF_ENV, &conf_path);
    }

    if !INITIALIZED.load(Ordering::SeqCst) {
        let func_list = &mut CK_FUNCTION_LIST::default();
        // Update the function list with this PKCS#11 entry function
        func_list.C_GetFunctionList = Some(C_GetFunctionList);
        unsafe {
            C_GetFunctionList(&mut std::ptr::from_mut(func_list));
        }
    }
}

#[test]
#[serial]
fn test_generate_random_is_served_by_the_kms() -> Pkcs11Result<()> {
    let backend = initialize_backend()?;

    // Larger than the KMS per-request `RNGRetrieve` limit (64 KiB) so the request is chunked.
    let mut first = vec![0_u8; 70_000];
    let mut second = vec![0_u8; 70_000];
    backend.generate_random(&mut first)?;
    backend.generate_random(&mut second)?;

    assert_ne!(first, second, "two calls must not return the same bytes");
    // The two chunks of one call (65_536 + 4_464 bytes) must not be a repeat of each other.
    assert_ne!(first.get(..4_464), first.get(65_536..));
    Ok(())
}

/// AES-CMAC and the PKCS#11 AES-GMAC (caller IV, tag only) through the provider backend against a
/// live KMS: the tags are the standard ones, tampering is rejected, and both run as KMIP `MAC`, so
/// they need the key's MAC Generate / MAC Verify usage bits.
#[test]
#[serial]
fn test_aes_mac_against_the_kms() -> Pkcs11Result<()> {
    use ckms::reexport::cosmian_kms_cli_actions::reexport::cosmian_kms_crypto::crypto::symmetric::mac::{
        aes_cmac, aes_gmac,
    };

    let backend = initialize_backend()?;
    let to_error = |e: &dyn std::fmt::Display| Pkcs11Error::Default(e.to_string());
    let data = b"cosmian pkcs11 aes mac".to_vec();
    let iv = [0x42_u8; AES_GMAC_IV_SIZE];
    let gmac = MacAlgorithm::AesGmac { iv };

    // A key generated with CKA_SIGN and CKA_VERIFY, and a default key (Encrypt bit, no MAC bits).
    let mac_key = backend
        .generate_key_with_mac_usage(
            KeyAlgorithm::Aes256,
            32,
            false,
            Some("test-aes-mac-1367-both"),
            MacUsage {
                generate: true,
                verify: true,
            },
        )
        .map_err(|e| to_error(&e))?;
    let plain_key = backend
        .generate_key(
            KeyAlgorithm::Aes256,
            32,
            false,
            Some("test-aes-mac-1367-plain"),
        )
        .map_err(|e| to_error(&e))?;

    let id = mac_key.remote_id();
    let key_bytes = mac_key.raw_bytes().map_err(|e| to_error(&e))?;
    let expected = aes_gmac(&key_bytes, iv, &data).map_err(|e| to_error(&e))?;
    let expected_tag = expected.get(AES_GMAC_IV_SIZE..).unwrap_or_default();

    // GMAC: the signature is the 16-byte tag of the standard algorithm for the caller's IV.
    let tag = backend.mac(id, gmac, &data).map_err(|e| to_error(&e))?;
    assert_eq!(tag, expected_tag);
    backend
        .mac_verify(id, gmac, &data, &tag)
        .map_err(|e| to_error(&e))?;

    let mut flipped = tag.clone();
    flipped[0] ^= 0xFF;
    let other_iv = MacAlgorithm::AesGmac {
        iv: [0x43; AES_GMAC_IV_SIZE],
    };
    for (algorithm, message, signature) in [
        (gmac, data.as_slice(), flipped.as_slice()),
        (other_iv, data.as_slice(), tag.as_slice()),
        (gmac, b"another message".as_slice(), tag.as_slice()),
    ] {
        assert!(matches!(
            backend.mac_verify(id, algorithm, message, signature),
            Err(ModuleError::SignatureInvalid)
        ));
    }

    // CMAC with the same key.
    let expected = aes_cmac(&key_bytes, &data).map_err(|e| to_error(&e))?;

    let tag = backend
        .mac(id, MacAlgorithm::AesCmac, &data)
        .map_err(|e| to_error(&e))?;
    assert_eq!(tag, expected);
    backend
        .mac_verify(id, MacAlgorithm::AesCmac, &data, &tag)
        .map_err(|e| to_error(&e))?;
    let mut flipped = tag;
    flipped[0] ^= 0xFF;
    assert!(matches!(
        backend.mac_verify(id, MacAlgorithm::AesCmac, &data, &flipped),
        Err(ModuleError::SignatureInvalid)
    ));
    // Without the MAC bits neither CMAC nor GMAC is allowed.
    for algorithm in [MacAlgorithm::AesCmac, gmac] {
        backend
            .mac(plain_key.remote_id(), algorithm, &data)
            .unwrap_err();
    }
    Ok(())
}

#[test]
#[serial]
#[expect(unsafe_code, reason = "PKCS#11 provider C ABI")]
fn test_generate_key_encrypt_decrypt() -> Pkcs11Result<()> {
    // Initialize the backend to create necessary keys
    let _backend = initialize_backend()?;

    // Ensure the PKCS#11 provider (which loads config via C_GetFunctionList) targets loopback
    let conf_path = save_pkcs11_client_config();
    // SAFETY: `#[serial]` ensures no other thread concurrently reads or modifies the process
    // environment, satisfying the thread-safety requirement for `set_var` (Rust 2024 edition).
    unsafe {
        std::env::set_var(CKMS_CONF_ENV, &conf_path);
    }

    test_init();
    assert_eq!(C_Initialize(std::ptr::null_mut()), CKR_OK);
    let mut handle = CK_INVALID_HANDLE;
    assert_eq!(
        // SAFETY: `SLOT_ID` is the only valid slot; the two null/None args are optional and
        // intentionally unused; `handle` is a properly-aligned out-parameter on the stack.
        unsafe {
            C_OpenSession(
                SLOT_ID,
                CKF_SERIAL_SESSION,
                std::ptr::null_mut(),
                None,
                &raw mut handle,
            )
        },
        CKR_OK
    );

    // Locate the pre-imported "vol1" AES key via C_FindObjects.
    // Search by label only (no CKA_CLASS), which triggers the label-as-id path
    // in load_find_context: find_all_objects() populates OBJECTS_STORE, then
    // get_using_id("vol1") returns the handle for the key imported by initialize_backend().
    let mut label_bytes = b"vol1".to_vec();
    let label_len: CK_ULONG = label_bytes.len().try_into()?;
    let mut template = [CK_ATTRIBUTE {
        type_: CKA_LABEL,
        pValue: label_bytes.as_mut_ptr().cast::<std::ffi::c_void>(),
        ulValueLen: label_len,
    }];
    let template_len: CK_ULONG = template.len().try_into()?;
    assert_eq!(
        // SAFETY: `handle` is a valid open session; `template` is a correctly-sized,
        // properly-aligned `CK_ATTRIBUTE` array with `template_len` elements, all alive
        // for the duration of the call.
        unsafe { C_FindObjectsInit(handle, template.as_mut_ptr(), template_len) },
        CKR_OK
    );
    let mut obj_handles = [CK_INVALID_HANDLE; 4];
    let mut count: CK_ULONG = 0;
    let max_count: CK_ULONG = obj_handles.len().try_into()?;
    assert_eq!(
        // SAFETY: `handle` is a valid open session after a successful C_FindObjectsInit;
        // `obj_handles` is a buffer of `max_count` elements; `count` is a valid stack
        // out-parameter.
        unsafe { C_FindObjects(handle, obj_handles.as_mut_ptr(), max_count, &raw mut count) },
        CKR_OK
    );
    assert_eq!(C_FindObjectsFinal(handle), CKR_OK);
    assert!(
        count > 0,
        "C_FindObjects should locate the pre-imported 'vol1' AES key"
    );
    let key_handle = obj_handles[0];

    // call to encrypt() test function
    let plaintext = vec![0_u8; 32];
    let encrypted_data = test_encrypt(handle, key_handle, plaintext.clone());
    // call to decrypt() test function
    let decrypted_data = test_decrypt(handle, key_handle, encrypted_data);
    assert_eq!(decrypted_data, plaintext);

    assert_eq!(C_CloseSession(handle), CKR_OK);
    assert_eq!(C_Finalize(std::ptr::null_mut()), CKR_OK);
    Ok(())
}

/// `VeraCrypt` discovers token keyfiles via `C_FindObjects` with `CKA_CLASS = CKO_DATA`.
/// This test verifies that disk-encryption symmetric keys are exposed as `CKO_DATA`
/// objects so `VeraCrypt` can list and select them.
#[test]
#[serial]
#[expect(unsafe_code, reason = "PKCS#11 provider C ABI")]
fn test_veracrypt_cko_data_find() -> Pkcs11Result<()> {
    let _backend = initialize_backend()?;

    let conf_path = save_pkcs11_client_config();
    // SAFETY: `#[serial]` ensures no other thread concurrently reads or modifies the process
    // environment, satisfying the thread-safety requirement for `set_var` (Rust 2024 edition).
    unsafe {
        std::env::set_var(CKMS_CONF_ENV, &conf_path);
    }

    test_init();
    assert_eq!(C_Initialize(std::ptr::null_mut()), CKR_OK);
    let mut handle = CK_INVALID_HANDLE;
    assert_eq!(
        // SAFETY: `SLOT_ID` is the only valid slot; the two null/None args are optional and
        // intentionally unused; `handle` is a properly-aligned out-parameter on the stack.
        unsafe {
            C_OpenSession(
                SLOT_ID,
                CKF_SERIAL_SESSION,
                std::ptr::null_mut(),
                None,
                &raw mut handle,
            )
        },
        CKR_OK
    );

    // Search for CKO_DATA objects — this is how VeraCrypt discovers keyfiles.
    let mut class: CK_OBJECT_CLASS = CKO_DATA;
    let mut template = [CK_ATTRIBUTE {
        type_: CKA_CLASS,
        pValue: std::ptr::from_mut(&mut class).cast::<std::ffi::c_void>(),
        ulValueLen: std::mem::size_of::<CK_OBJECT_CLASS>().try_into()?,
    }];
    let template_len: CK_ULONG = template.len().try_into()?;
    assert_eq!(
        // SAFETY: `handle` is a valid open session; `template` is a correctly-sized,
        // properly-aligned `CK_ATTRIBUTE` array with `template_len` elements, all alive
        // for the duration of the call.
        unsafe { C_FindObjectsInit(handle, template.as_mut_ptr(), template_len) },
        CKR_OK
    );
    let mut obj_handles = [CK_INVALID_HANDLE; 16];
    let mut count: CK_ULONG = 0;
    let max_count: CK_ULONG = obj_handles.len().try_into()?;
    assert_eq!(
        // SAFETY: `handle` is a valid open session after a successful C_FindObjectsInit;
        // `obj_handles` is a buffer of `max_count` elements; `count` is a valid stack
        // out-parameter.
        unsafe { C_FindObjects(handle, obj_handles.as_mut_ptr(), max_count, &raw mut count) },
        CKR_OK
    );
    assert_eq!(C_FindObjectsFinal(handle), CKR_OK);
    assert!(
        count >= 2,
        "VeraCrypt CKO_DATA search should find at least 2 disk-encryption keyfiles (vol1, \
         vol2), got {count}"
    );

    assert_eq!(C_CloseSession(handle), CKR_OK);
    assert_eq!(C_Finalize(std::ptr::null_mut()), CKR_OK);
    Ok(())
}

// ── SSH integration tests ────────────────────────────────────────────────────

pub(crate) async fn create_rsa_ssh_keypair(
    kms_rest_client: &KmsClient,
    bits: usize,
) -> (String, String) {
    let req = create_rsa_key_pair_request(
        VENDOR_ID_COSMIAN,
        None,
        [COSMIAN_PKCS11_SSH_KEY_TAG],
        bits,
        false,
        None,
    )
    .expect("failed to build RSA key pair request");
    let resp = kms_rest_client
        .create_key_pair(req)
        .await
        .expect("failed to create RSA SSH key pair");
    (
        resp.private_key_unique_identifier.to_string(),
        resp.public_key_unique_identifier.to_string(),
    )
}

pub(crate) async fn create_ec_ssh_keypair(
    kms_rest_client: &KmsClient,
    curve: RecommendedCurve,
) -> (String, String) {
    let req = create_ec_key_pair_request(
        VENDOR_ID_COSMIAN,
        None,
        [COSMIAN_PKCS11_SSH_KEY_TAG],
        curve,
        EcKeyUsage::SignAndKeyAgreement,
        false,
        None,
    )
    .expect("failed to build EC key pair request");
    let resp = kms_rest_client
        .create_key_pair(req)
        .await
        .expect("failed to create EC SSH key pair");
    (
        resp.private_key_unique_identifier.to_string(),
        resp.public_key_unique_identifier.to_string(),
    )
}

pub(crate) async fn create_rsa_gnupg_keypair(
    kms_rest_client: &KmsClient,
    bits: usize,
) -> (String, String) {
    let req = create_rsa_key_pair_request(
        VENDOR_ID_COSMIAN,
        None,
        [COSMIAN_PKCS11_GNUPG_KEY_TAG],
        bits,
        false,
        None,
    )
    .expect("failed to build RSA key pair request");
    let resp = kms_rest_client
        .create_key_pair(req)
        .await
        .expect("failed to create RSA GnuPG key pair");
    (
        resp.private_key_unique_identifier.to_string(),
        resp.public_key_unique_identifier.to_string(),
    )
}

/// `gnupg-pkcs11-scd` (manpage CONSTRAINTS) requires, for every private key object, a
/// certificate object with an *identical* `CKA_ID`. This test creates an RSA keypair tagged
/// `gnupg-card`, self-certifies its public key, and asserts both the discovery methods used
/// by `C_FindObjectsInit(CKA_CLASS=CKO_CERTIFICATE|CKO_PRIVATE_KEY)` surface the pair, and
/// that `Certificate::private_key_id()` (the cert's `CKA_ID`) equals the private key's own
/// `remote_id()` (its `CKA_ID`).
#[test]
#[serial]
fn test_gnupg_card_key_discovery() -> Pkcs11Result<()> {
    log_init(None);
    let rt = tokio::runtime::Runtime::new()?;
    let (owner_client_conf, rsa_sk_id, cert_id) = rt.block_on(async {
        let ctx = start_default_test_kms_server().await;
        let kms_rest_client = ctx.get_owner_client();
        let (rsa_sk_id, rsa_pk_id) = create_rsa_gnupg_keypair(&kms_rest_client, 2048).await;

        let certify_request = build_certify_request(
            VENDOR_ID_COSMIAN,
            &CertifyRequestParams {
                certificate_id: None,
                source: CertificationSource::PublicKey {
                    id: rsa_pk_id.clone(),
                    subject_name: "CN=gnupg-smartcard-test,O=Cosmian".to_owned(),
                },
                // No issuer: the server self-signs using the PrivateKeyLink of the public key.
                issuer_private_key_id: None,
                issuer_certificate_id: None,
                number_of_days: 365,
                certificate_extensions: None,
                tags: vec![COSMIAN_PKCS11_GNUPG_KEY_TAG.to_owned()],
            },
        )
        .expect("failed to build certify request");
        let cert_id = kms_rest_client
            .certify(certify_request)
            .await
            .expect("failed to certify RSA public key")
            .unique_identifier
            .to_string();

        (ctx.owner_client_config.clone(), rsa_sk_id, cert_id)
    });

    let backend = CliBackend::instantiate(KmsClient::new_with_config(owner_client_conf)?)?;

    let private_keys = backend.find_all_private_keys()?;
    assert!(
        private_keys.iter().any(|k| k.remote_id() == rsa_sk_id),
        "GnuPG RSA private key {rsa_sk_id} not found in find_all_private_keys"
    );

    let certificates = backend.find_all_certificates()?;
    let certificate = certificates
        .iter()
        .find(|c| c.remote_id() == cert_id)
        .expect("GnuPG certificate not found in find_all_certificates");
    assert_eq!(
        certificate.private_key_id(),
        rsa_sk_id,
        "certificate CKA_ID must equal the private key's own CKA_ID — the exact invariant \
         gnupg-pkcs11-scd requires"
    );
    Ok(())
}

/// `CKM_RSA_PKCS` (used by `gnupg-pkcs11-scd` and OpenSSH) receives a DER `DigestInfo` and must
/// only apply PKCS#1 v1.5 block formatting. The resulting signature must therefore be a
/// standard RSASSA-PKCS1-v1_5/SHA-256 signature of the original message, which the
/// independent `CKM_SHA256_RSA_PKCS` verification path accepts.
#[test]
#[serial]
fn test_rsa_pkcs_raw_signs_digest_info() -> Pkcs11Result<()> {
    log_init(None);
    let rt = tokio::runtime::Runtime::new()?;
    let (owner_client_conf, sk_id, pk_id) = rt.block_on(async {
        let ctx = start_default_test_kms_server().await;
        let kms_rest_client = ctx.get_owner_client();
        let (sk_id, pk_id) = create_rsa_gnupg_keypair(&kms_rest_client, 2048).await;
        (ctx.owner_client_config.clone(), sk_id, pk_id)
    });
    let backend = CliBackend::instantiate(KmsClient::new_with_config(owner_client_conf)?)?;

    let message = b"CKM_RSA_PKCS DigestInfo round trip";
    let digest = openssl::hash::hash(openssl::hash::MessageDigest::sha256(), message)
        .expect("failed to compute SHA-256 digest");
    // DER DigestInfo prefix for SHA-256 (RFC 8017 §9.2 note 1)
    let mut digest_info = vec![
        0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
        0x05, 0x00, 0x04, 0x20,
    ];
    digest_info.extend_from_slice(&digest);

    let signature = backend.remote_sign(
        &sk_id,
        &SignatureAlgorithm::RsaPkcs1v15Raw,
        &digest_info,
        KeyAlgorithm::Rsa,
    )?;
    backend.remote_verify(
        &pk_id,
        &SignatureAlgorithm::RsaPkcs1v15Sha256,
        message,
        &signature,
        KeyAlgorithm::Rsa,
    )?;
    // The same DigestInfo must also verify through the CKM_RSA_PKCS path itself.
    backend.remote_verify(
        &pk_id,
        &SignatureAlgorithm::RsaPkcs1v15Raw,
        &digest_info,
        &signature,
        KeyAlgorithm::Rsa,
    )?;
    Ok(())
}

/// Test remote RSA-PKCS1v15-SHA256 signing and verification for an `ssh-auth`-tagged
/// RSA-2048 keypair stored in the KMS.
#[test]
#[serial]
fn test_ssh_rsa_sign() -> Pkcs11Result<()> {
    log_init(None);
    let rt = tokio::runtime::Runtime::new()?;
    let (owner_client_conf, sk_id, pk_id) = rt.block_on(async {
        let ctx = start_default_test_kms_server().await;
        let kms_rest_client = ctx.get_owner_client();
        let (sk_id, pk_id) = create_rsa_ssh_keypair(&kms_rest_client, 2048).await;
        (ctx.owner_client_config.clone(), sk_id, pk_id)
    });

    let backend = CliBackend::instantiate(KmsClient::new_with_config(owner_client_conf)?)?;
    let data = b"hello ssh world, this is a test message for RSA signing";
    let signature = backend.remote_sign(
        &sk_id,
        &SignatureAlgorithm::RsaPkcs1v15Sha256,
        data,
        KeyAlgorithm::Rsa,
    )?;
    assert!(
        !signature.is_empty(),
        "RSA-2048 signature must not be empty"
    );
    // RSA-2048 produces a 256-byte signature
    assert_eq!(signature.len(), 256, "RSA-2048 signature must be 256 bytes");
    backend.remote_verify(
        &pk_id,
        &SignatureAlgorithm::RsaPkcs1v15Sha256,
        data,
        &signature,
        KeyAlgorithm::Rsa,
    )?;

    let mut tampered_signature = signature;
    if let Some(first_byte) = tampered_signature.first_mut() {
        *first_byte ^= 0xFF;
    }
    let error = backend
        .remote_verify(
            &pk_id,
            &SignatureAlgorithm::RsaPkcs1v15Sha256,
            data,
            &tampered_signature,
            KeyAlgorithm::Rsa,
        )
        .expect_err("tampered signature must be rejected");
    assert!(matches!(
        error,
        cosmian_pkcs11_module::ModuleError::SignatureInvalid
    ));
    Ok(())
}

/// `CKM_SHA{256,384,512}_RSA_PKCS_PSS` (PKCS#11 v3.1 §6.1.17, used by TLS 1.3 through
/// `pkcs11-provider`): the KMS signs the message with RSASSA-PSS. The signature verifies as bare
/// `CKM_RSA_PKCS_PSS` over the message digest, so the message was hashed exactly once.
#[test]
#[serial]
fn test_rsa_pss_hash_and_sign() -> Pkcs11Result<()> {
    log_init(None);
    let rt = tokio::runtime::Runtime::new()?;
    let (owner_client_conf, sk_id, pk_id) = rt.block_on(async {
        let ctx = start_default_test_kms_server().await;
        let kms_rest_client = ctx.get_owner_client();
        let (sk_id, pk_id) = create_rsa_ssh_keypair(&kms_rest_client, 2048).await;
        (ctx.owner_client_config.clone(), sk_id, pk_id)
    });
    let backend = CliBackend::instantiate(KmsClient::new_with_config(owner_client_conf)?)?;
    let message = b"TLS 1.3 CertificateVerify content";
    let hashed = |digest: DigestType, salt_length: u64| SignatureAlgorithm::RsaPssHashed {
        mask_generation_function: digest.clone(),
        digest,
        salt_length,
    };

    for (digest, md) in [
        (DigestType::Sha256, MessageDigest::sha256()),
        (DigestType::Sha384, MessageDigest::sha384()),
        (DigestType::Sha512, MessageDigest::sha512()),
    ] {
        let salt_length = u64::try_from(md.size())?;
        let algorithm = hashed(digest.clone(), salt_length);
        let signature = backend.remote_sign(&sk_id, &algorithm, message, KeyAlgorithm::Rsa)?;
        assert_eq!(signature.len(), 256, "RSA-2048 signature must be 256 bytes");
        backend.remote_verify(&pk_id, &algorithm, message, &signature, KeyAlgorithm::Rsa)?;

        let bare = SignatureAlgorithm::RsaPss {
            digest: digest.clone(),
            mask_generation_function: digest,
            salt_length,
        };
        let message_digest =
            openssl::hash::hash(md, message).map_err(|e| Pkcs11Error::Default(e.to_string()))?;
        backend.remote_verify(
            &pk_id,
            &bare,
            &message_digest,
            &signature,
            KeyAlgorithm::Rsa,
        )?;

        let mut tampered = signature.clone();
        if let Some(first_byte) = tampered.first_mut() {
            *first_byte ^= 0xFF;
        }
        for (data, signature) in [
            (&message[..], &tampered[..]),
            (b"another message", &signature[..]),
        ] {
            let error = backend
                .remote_verify(&pk_id, &algorithm, data, signature, KeyAlgorithm::Rsa)
                .expect_err("invalid signature must be rejected");
            assert!(matches!(error, ModuleError::SignatureInvalid), "{error:?}");
        }
        // bare PSS takes a digest: the message itself is not what was signed
        backend
            .remote_verify(&pk_id, &bare, message, &signature, KeyAlgorithm::Rsa)
            .expect_err("bare PSS over the message must not verify");
    }

    // edges: empty message, no salt, largest salt for RSA-2048/SHA-256 (k - 2 - hLen = 222)
    for (data, salt_length) in [(&b""[..], 32), (&message[..], 0), (&message[..], 222)] {
        let algorithm = hashed(DigestType::Sha256, salt_length);
        let signature = backend.remote_sign(&sk_id, &algorithm, data, KeyAlgorithm::Rsa)?;
        backend.remote_verify(&pk_id, &algorithm, data, &signature, KeyAlgorithm::Rsa)?;
    }
    let too_long_salt = hashed(DigestType::Sha256, 223);
    backend
        .remote_sign(&sk_id, &too_long_salt, message, KeyAlgorithm::Rsa)
        .expect_err("a salt longer than k - 2 - hLen must be rejected");
    Ok(())
}

/// `CKM_ECDSA_SHA{256,384,512}` (#1833): the KMS hashes the message and signs; the raw `r || s`
/// signature verifies with the same mechanism and with bare `CKM_ECDSA` over the digest, and a
/// tampered signature or another message is rejected.
#[test]
#[serial]
fn test_ecdsa_hash_and_sign() -> Pkcs11Result<()> {
    log_init(None);
    let rt = tokio::runtime::Runtime::new()?;
    let (owner_client_conf, p256, p384) = rt.block_on(async {
        let ctx = start_default_test_kms_server().await;
        let client = ctx.get_owner_client();
        let p256 = create_ec_ssh_keypair(&client, RecommendedCurve::P256).await;
        let p384 = create_ec_ssh_keypair(&client, RecommendedCurve::P384).await;
        (ctx.owner_client_config.clone(), p256, p384)
    });
    let backend = CliBackend::instantiate(KmsClient::new_with_config(owner_client_conf)?)?;
    let message = b"TLS 1.3 CertificateVerify content";

    for ((sk_id, pk_id), key_algorithm, signature_len) in [
        (&p256, KeyAlgorithm::EccP256, 64),
        (&p384, KeyAlgorithm::EccP384, 96),
    ] {
        for (digest, md) in [
            (DigestType::Sha256, MessageDigest::sha256()),
            (DigestType::Sha384, MessageDigest::sha384()),
            (DigestType::Sha512, MessageDigest::sha512()),
        ] {
            let algorithm = SignatureAlgorithm::EcdsaHashed { digest };
            let signature = backend.remote_sign(sk_id, &algorithm, message, key_algorithm)?;
            assert_eq!(signature.len(), signature_len, "raw r || s length");
            backend.remote_verify(pk_id, &algorithm, message, &signature, key_algorithm)?;

            let message_digest = openssl::hash::hash(md, message)
                .map_err(|e| Pkcs11Error::Default(e.to_string()))?;
            backend.remote_verify(
                pk_id,
                &SignatureAlgorithm::Ecdsa,
                &message_digest,
                &signature,
                key_algorithm,
            )?;

            let mut tampered = signature.clone();
            if let Some(last_byte) = tampered.last_mut() {
                *last_byte ^= 0xFF;
            }
            for (data, signature) in [
                (&message[..], &tampered[..]),
                (b"another message", &signature[..]),
            ] {
                let error = backend
                    .remote_verify(pk_id, &algorithm, data, signature, key_algorithm)
                    .expect_err("invalid signature must be rejected");
                assert!(matches!(error, ModuleError::SignatureInvalid), "{error:?}");
            }
        }
    }

    // edge: an empty message is hashed and signed like any other
    let algorithm = SignatureAlgorithm::EcdsaHashed {
        digest: DigestType::Sha256,
    };
    let signature = backend.remote_sign(&p256.0, &algorithm, b"", KeyAlgorithm::EccP256)?;
    backend.remote_verify(&p256.1, &algorithm, b"", &signature, KeyAlgorithm::EccP256)?;
    Ok(())
}

/// Test that a remote ECDSA P-256 signature can be produced for an
/// `ssh-auth`-tagged EC P-256 private key stored in the KMS.
/// The data passed is a pre-computed 32-byte SHA-256 digest, matching
/// the `CKM_ECDSA` behaviour used by OpenSSH.
#[test]
#[serial]
fn test_ssh_ecdsa_p256_sign() -> Pkcs11Result<()> {
    log_init(None);
    let rt = tokio::runtime::Runtime::new()?;
    let (owner_client_conf, sk_id) = rt.block_on(async {
        let ctx = start_default_test_kms_server().await;
        let kms_rest_client = ctx.get_owner_client();
        let (sk_id, _pk_id) = create_ec_ssh_keypair(&kms_rest_client, RecommendedCurve::P256).await;
        (ctx.owner_client_config.clone(), sk_id)
    });

    let backend = CliBackend::instantiate(KmsClient::new_with_config(owner_client_conf)?)?;
    // Pre-computed 32-byte SHA-256 digest (CKM_ECDSA convention)
    let prehash = [0x42_u8; 32];
    let signature = backend.remote_sign(
        &sk_id,
        &SignatureAlgorithm::Ecdsa,
        &prehash,
        KeyAlgorithm::EccP256,
    )?;
    assert!(
        !signature.is_empty(),
        "ECDSA P-256 signature must not be empty"
    );
    Ok(())
}

/// Issue #1833: OpenSSL's `pkcs11-provider` loads an EC key only if the private key object
/// serves `CKA_EC_POINT`. It must equal the public key's, come from the linked public key (so
/// sensitive keys work), and fall back to the private key material when no key is linked.
#[test]
#[serial]
fn test_ec_private_key_serves_the_public_key_ec_point() -> Pkcs11Result<()> {
    log_init(None);
    let rt = tokio::runtime::Runtime::new()?;
    let (owner_client_conf, pairs, sensitive_sk_id) = rt.block_on(async {
        let ctx = start_default_test_kms_server().await;
        let client = ctx.get_owner_client();
        let p256 = create_ec_ssh_keypair(&client, RecommendedCurve::P256).await;
        let p384 = create_ec_ssh_keypair(&client, RecommendedCurve::P384).await;
        let req = create_ec_key_pair_request(
            VENDOR_ID_COSMIAN,
            None,
            [COSMIAN_PKCS11_SSH_KEY_TAG],
            RecommendedCurve::P256,
            EcKeyUsage::SignAndKeyAgreement,
            true,
            None,
        )
        .expect("failed to build sensitive EC key pair request");
        let sensitive = client
            .create_key_pair(req)
            .await
            .expect("failed to create sensitive EC key pair");
        let sensitive_pair = (
            sensitive.private_key_unique_identifier.to_string(),
            sensitive.public_key_unique_identifier.to_string(),
        );
        (
            ctx.owner_client_config.clone(),
            [(p256, 65), (p384, 97), (sensitive_pair.clone(), 65)],
            sensitive_pair.0,
        )
    });

    let backend = CliBackend::instantiate(KmsClient::new_with_config(owner_client_conf.clone())?)?;
    // `Pkcs11PrivateKey::ec_point` reaches the KMS through the registered backend.
    register_backend(Box::new(CliBackend::instantiate(
        KmsClient::new_with_config(owner_client_conf)?,
    )?));
    let private_keys = backend.find_all_private_keys()?;
    let (p256_sk_id, p256_pk_id) = pairs[0].0.clone();
    for ((sk_id, pk_id), point_len) in pairs {
        let sk = private_keys
            .iter()
            .find(|k| k.remote_id() == sk_id)
            .expect("private key listed")
            .clone();
        let pk = backend.find_public_key(SearchOptions::Id(pk_id))?;
        let point = pk.ec_point()?;
        assert_eq!(point.len(), point_len);
        assert_eq!(sk.ec_point()?, point, "{sk_id}");
        let private_attr = Pkcs11Object::PrivateKey(sk).attribute(AttributeType::EcPoint)?;
        assert!(private_attr.is_some(), "{sk_id}");
        assert_eq!(
            private_attr,
            Pkcs11Object::PublicKey(pk).attribute(AttributeType::EcPoint)?
        );
    }

    // No `PublicKeyLink`: derived from the exportable private key...
    let unlinked = Pkcs11PrivateKey::new(
        p256_sk_id,
        KeyAlgorithm::EccP256,
        256,
        KeyProtection::default(),
        None,
    );
    assert_eq!(
        unlinked.ec_point()?,
        backend
            .find_public_key(SearchOptions::Id(p256_pk_id))?
            .ec_point()?
    );
    // ...and unavailable (not an error) when the private key cannot be exported.
    let unlinked_sensitive = Pkcs11Object::PrivateKey(std::sync::Arc::new(Pkcs11PrivateKey::new(
        sensitive_sk_id,
        KeyAlgorithm::EccP256,
        256,
        KeyProtection::default(),
        None,
    )));
    assert_eq!(unlinked_sensitive.attribute(AttributeType::EcPoint)?, None);
    Ok(())
}

// ── HSM-KEK PKCS#11 mandatory conformance tests ─────────────────────────────
//
// The 3 tests below exercise real PKCS#11 signing requests
// (`CliBackend::remote_sign`, the same code path used by `C_Sign`) against a
// KMS server backed by SoftHSM2 with a Key-Encryption-Key (HSM-KEK): every
// created key is transparently AES-wrapped by an HSM-resident KEK before
// being persisted, so these tests validate the full HSM-backed storage path,
// not just in-memory/software-only signing.
//
// Unlike the SSH-focused tests above (which only assert the signature is
// non-empty), each test here also calls the KMIP `SignatureVerify` operation
// against the freshly created public key, so a wrong signature format,
// wrong digest, or wrong curve handling would make the test fail loudly
// instead of silently passing on a shape-only check.

/// Test that SSH-tagged keypairs are returned by the backend's key-discovery
/// methods. The test creates one RSA-2048 and one EC P-256 keypair under the
/// `ssh-auth` tag and verifies that the corresponding key IDs appear in the
/// results of `find_all_private_keys` and `find_all_public_keys`.
#[test]
#[serial]
fn test_ssh_key_discovery() -> Pkcs11Result<()> {
    log_init(None);
    let rt = tokio::runtime::Runtime::new()?;
    let (owner_client_conf, rsa_sk_id, rsa_pk_id, ec_sk_id, ec_pk_id) = rt.block_on(async {
        let ctx = start_default_test_kms_server().await;
        let kms_rest_client = ctx.get_owner_client();
        let (rsa_sk, rsa_pk) = create_rsa_ssh_keypair(&kms_rest_client, 2048).await;
        let (ec_sk, ec_pk) = create_ec_ssh_keypair(&kms_rest_client, RecommendedCurve::P256).await;
        (
            ctx.owner_client_config.clone(),
            rsa_sk,
            rsa_pk,
            ec_sk,
            ec_pk,
        )
    });

    let backend = CliBackend::instantiate(KmsClient::new_with_config(owner_client_conf)?)?;

    // Private key discovery
    let private_keys = backend.find_all_private_keys()?;
    let pk_ids: Vec<String> = private_keys
        .iter()
        .map(|k| k.remote_id().to_owned())
        .collect();
    assert!(
        pk_ids.contains(&rsa_sk_id),
        "RSA SSH private key {rsa_sk_id} not found in find_all_private_keys"
    );
    assert!(
        pk_ids.contains(&ec_sk_id),
        "EC SSH private key {ec_sk_id} not found in find_all_private_keys"
    );

    // Public key discovery
    let public_keys = backend.find_all_public_keys()?;
    let pub_ids: Vec<String> = public_keys
        .iter()
        .map(|k| k.remote_id().to_owned())
        .collect();
    assert!(
        pub_ids.contains(&rsa_pk_id),
        "RSA SSH public key {rsa_pk_id} not found in find_all_public_keys"
    );
    assert!(
        pub_ids.contains(&ec_pk_id),
        "EC SSH public key {ec_pk_id} not found in find_all_public_keys"
    );
    Ok(())
}

/// PKCS#11 v3.0 Interfaces API gap-fill (issue #1153 follow-up): `C_GetInterfaceList` must
/// implement the standard two-call convention and return the sole "PKCS 11" v3.0 interface;
/// `C_GetInterface` must resolve that same interface both when `pInterfaceName`/`pVersion` are
/// null (any interface/version accepted) and when they exactly match.
#[test]
#[serial]
#[expect(unsafe_code, reason = "PKCS#11 provider C ABI")]
fn test_get_interface_list_and_get_interface() -> Pkcs11Result<()> {
    let _backend = initialize_backend()?;
    let conf_path = save_pkcs11_client_config();
    // SAFETY: `#[serial]` ensures no other thread concurrently reads or modifies the process
    // environment, satisfying the thread-safety requirement for `set_var` (Rust 2024 edition).
    unsafe {
        std::env::set_var(CKMS_CONF_ENV, &conf_path);
    }
    test_init();
    let backend_before_discovery = registered_backend()?;

    // First call: null buffer, learn the count.
    let mut count: CK_ULONG = 0;
    assert_eq!(
        // SAFETY: `pul_count` is a valid stack out-parameter; `p_interfaces_list` is
        // intentionally null (count-query call, per the two-call convention).
        unsafe { C_GetInterfaceList(std::ptr::null_mut(), &raw mut count) },
        CKR_OK
    );
    assert_eq!(
        count, 2,
        "this module exposes the same function table under two interface versions"
    );

    // Second call: too-small buffer must report CKR_BUFFER_TOO_SMALL and the required count.
    let mut zero_count: CK_ULONG = 1;
    let mut interfaces = [CK_INTERFACE {
        pInterfaceName: std::ptr::null_mut(),
        pFunctionList: std::ptr::null_mut(),
        flags: 0,
    }; 2];
    assert_eq!(
        // SAFETY: `interfaces` is a valid 2-element buffer; `zero_count` (1) under-reports its
        // capacity on purpose to exercise the too-small path.
        unsafe { C_GetInterfaceList(interfaces.as_mut_ptr(), &raw mut zero_count) },
        CKR_BUFFER_TOO_SMALL
    );
    assert_eq!(zero_count, 2);

    // Third call: correctly sized buffer must succeed and return the "PKCS 11" interface.
    let mut full_count: CK_ULONG = 2;
    assert_eq!(
        // SAFETY: `interfaces` is a valid 2-element buffer, matching `full_count`.
        unsafe { C_GetInterfaceList(interfaces.as_mut_ptr(), &raw mut full_count) },
        CKR_OK
    );
    assert_eq!(full_count, 2);
    for interface in &interfaces {
        assert!(!interface.pInterfaceName.is_null());
        // SAFETY: `pInterfaceName` was just populated by a successful `C_GetInterfaceList` call
        // above, and is guaranteed NUL-terminated by `PKCS11_INTERFACE_NAME`.
        let name = unsafe { std::ffi::CStr::from_ptr(interface.pInterfaceName.cast()) };
        assert_eq!(name.to_bytes(), b"PKCS 11");
    }
    // `C_GetInterface` with null name/version must resolve to the same sole interface.
    let mut interface_ptr: *mut CK_INTERFACE = std::ptr::null_mut();
    assert_eq!(
        // SAFETY: `pp_interface` is a valid stack out-parameter; name/version are
        // intentionally null (accept-any-interface call).
        unsafe {
            C_GetInterface(
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &raw mut interface_ptr,
                0,
            )
        },
        CKR_OK
    );
    assert!(!interface_ptr.is_null());

    // `C_GetInterface` with a matching name and major version must also succeed.
    let mut name_bytes = b"PKCS 11\0".to_vec();
    let mut version = CK_VERSION {
        major: CRYPTOKI_VERSION_MAJOR,
        minor: CRYPTOKI_VERSION_MINOR,
    };
    assert_eq!(
        // SAFETY: `name_bytes` is NUL-terminated and well within `MAX_INTERFACE_NAME_LEN`;
        // `version` is a valid, properly-aligned `CK_VERSION` on the stack.
        unsafe {
            C_GetInterface(
                name_bytes.as_mut_ptr().cast::<CK_UTF8CHAR>(),
                &raw mut version,
                &raw mut interface_ptr,
                0,
            )
        },
        CKR_OK
    );
    let backend_after_discovery = registered_backend()?;
    assert!(
        std::sync::Arc::ptr_eq(&backend_before_discovery, &backend_after_discovery),
        "interface discovery must not replace an already authenticated backend"
    );
    Ok(())
}

/// `C_GetInterface` must reject an unknown interface name, an unsupported major version, and any
/// non-zero `flags` request (this module's sole interface makes no special guarantees).
#[test]
#[serial]
#[expect(unsafe_code, reason = "PKCS#11 provider C ABI")]
fn test_get_interface_rejects_mismatches() -> Pkcs11Result<()> {
    let _backend = initialize_backend()?;
    let conf_path = save_pkcs11_client_config();
    // SAFETY: see other tests in this file for the `#[serial]` + `set_var` justification.
    unsafe {
        std::env::set_var(CKMS_CONF_ENV, &conf_path);
    }

    let mut interface_ptr: *mut CK_INTERFACE = std::ptr::null_mut();

    // Unknown interface name.
    let mut bad_name = b"NOT PKCS 11\0".to_vec();
    assert_eq!(
        // SAFETY: `bad_name` is NUL-terminated and within `MAX_INTERFACE_NAME_LEN`;
        // `interface_ptr` is a valid stack out-parameter.
        unsafe {
            C_GetInterface(
                bad_name.as_mut_ptr().cast::<CK_UTF8CHAR>(),
                std::ptr::null_mut(),
                &raw mut interface_ptr,
                0,
            )
        },
        CKR_ARGUMENTS_BAD
    );

    // Unsupported major version.
    let mut wrong_version = CK_VERSION { major: 1, minor: 0 };
    assert_eq!(
        // SAFETY: `wrong_version` is a valid, properly-aligned `CK_VERSION` on the stack;
        // `interface_ptr` is a valid stack out-parameter.
        unsafe {
            C_GetInterface(
                std::ptr::null_mut(),
                &raw mut wrong_version,
                &raw mut interface_ptr,
                0,
            )
        },
        CKR_ARGUMENTS_BAD
    );

    // A minor version *below* the implemented one (e.g. a v3.0 request against this v3.1
    // implementation) is backward-compatible and must be accepted, not rejected — a v3.1
    // interface is a superset of v3.0. Only a minor version *above* the implemented one is
    // truly unsupported.
    let mut compatible_minor = CK_VERSION {
        major: CRYPTOKI_VERSION_MAJOR,
        minor: 0,
    };
    assert_eq!(
        // SAFETY: `compatible_minor` and `interface_ptr` are valid stack values.
        unsafe {
            C_GetInterface(
                std::ptr::null_mut(),
                &raw mut compatible_minor,
                &raw mut interface_ptr,
                0,
            )
        },
        CKR_OK
    );
    assert!(!interface_ptr.is_null());

    let mut unsupported_minor = CK_VERSION {
        major: CRYPTOKI_VERSION_MAJOR,
        minor: CRYPTOKI_VERSION_MINOR.saturating_add(1),
    };
    assert_eq!(
        // SAFETY: `unsupported_minor` and `interface_ptr` are valid stack values.
        unsafe {
            C_GetInterface(
                std::ptr::null_mut(),
                &raw mut unsupported_minor,
                &raw mut interface_ptr,
                0,
            )
        },
        CKR_ARGUMENTS_BAD
    );

    // Non-zero flags: no interface satisfies any special guarantee.
    assert_eq!(
        // SAFETY: `interface_ptr` is a valid stack out-parameter; name/version are null.
        unsafe {
            C_GetInterface(
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &raw mut interface_ptr,
                1,
            )
        },
        CKR_ARGUMENTS_BAD
    );
    Ok(())
}

/// PKCS#11 v3.1 `C_LoginUser` (issue #1153 follow-up): this module exposes a single implicit
/// backend identity per slot, so `C_LoginUser` must succeed regardless of the supplied
/// `pUsername`, exactly like `C_Login`, when the deployment does not use PIN-as-access-token
/// mode (the default in tests).
#[test]
#[serial]
#[expect(unsafe_code, reason = "PKCS#11 provider C ABI")]
fn test_c_login_user() -> Pkcs11Result<()> {
    let _backend = initialize_backend()?;
    let conf_path = save_pkcs11_client_config();
    // SAFETY: see other tests in this file for the `#[serial]` + `set_var` justification.
    unsafe {
        std::env::set_var(CKMS_CONF_ENV, &conf_path);
    }

    test_init();
    assert_eq!(C_Initialize(std::ptr::null_mut()), CKR_OK);
    let mut handle = CK_INVALID_HANDLE;
    assert_eq!(
        // SAFETY: `SLOT_ID` is the only valid slot; the two null/None args are optional and
        // intentionally unused; `handle` is a properly-aligned out-parameter on the stack.
        unsafe {
            C_OpenSession(
                SLOT_ID,
                CKF_SERIAL_SESSION,
                std::ptr::null_mut(),
                None,
                &raw mut handle,
            )
        },
        CKR_OK
    );

    assert_eq!(
        // SAFETY: all optional byte buffers are null with zero lengths; `handle` is valid.
        unsafe {
            C_LoginUser(
                handle,
                CKU_CONTEXT_SPECIFIC,
                std::ptr::null_mut(),
                0,
                std::ptr::null_mut(),
                0,
            )
        },
        CKR_OPERATION_NOT_INITIALIZED
    );
    assert_eq!(
        // SAFETY: all optional byte buffers are null with zero lengths; `handle` is valid.
        unsafe {
            C_LoginUser(
                handle,
                CK_USER_TYPE::MAX,
                std::ptr::null_mut(),
                0,
                std::ptr::null_mut(),
                0,
            )
        },
        CKR_USER_TYPE_INVALID
    );
    assert_eq!(
        // SAFETY: the PIN buffer is optional outside PIN-as-access-token mode.
        unsafe { C_Login(handle, CKU_CONTEXT_SPECIFIC, std::ptr::null_mut(), 0) },
        CKR_OPERATION_NOT_INITIALIZED
    );
    assert_eq!(
        // SAFETY: the PIN buffer is optional outside PIN-as-access-token mode.
        unsafe { C_Login(handle, CK_USER_TYPE::MAX, std::ptr::null_mut(), 0) },
        CKR_USER_TYPE_INVALID
    );
    assert_eq!(
        // SAFETY: the PIN buffer is optional outside PIN-as-access-token mode.
        // This module exposes a single implicit identity per slot (no separate Security
        // Officer role), so the standard `CKU_SO` user type is accepted like `CKU_USER`
        // rather than rejected -- real-world clients such as `pkcs11-tool --login-type so`
        // rely on this.
        unsafe { C_Login(handle, CKU_SO, std::ptr::null_mut(), 0) },
        CKR_OK
    );

    let mut username = b"alice".to_vec();
    let user_type: CK_USER_TYPE = CKU_USER;
    assert_eq!(
        // SAFETY: `handle` is a valid open session; `username` is a well-formed UTF-8 buffer
        // whose length is passed accurately; no PIN is required outside PIN-as-access-token mode.
        unsafe {
            C_LoginUser(
                handle,
                user_type,
                std::ptr::null_mut(),
                0,
                username.as_mut_ptr(),
                username.len().try_into()?,
            )
        },
        CKR_OK
    );

    assert_eq!(C_CloseSession(handle), CKR_OK);
    assert_eq!(C_Finalize(std::ptr::null_mut()), CKR_OK);
    Ok(())
}

/// PKCS#11 Profiles v3.1 gap-fill (issue #1153 follow-up): the module must self-declare its
/// OASIS conformance profiles via `CKO_PROFILE` objects, discoverable through `C_FindObjects`
/// with `CKA_CLASS = CKO_PROFILE` — including on a session that has not called `C_Login`
/// (`CKA_PRIVATE` must be `CK_FALSE`).
#[test]
#[serial]
#[expect(unsafe_code, reason = "PKCS#11 provider C ABI")]
fn test_profile_objects_self_declared() -> Pkcs11Result<()> {
    let _backend = initialize_backend()?;
    let conf_path = save_pkcs11_client_config();
    // SAFETY: see other tests in this file for the `#[serial]` + `set_var` justification.
    unsafe {
        std::env::set_var(CKMS_CONF_ENV, &conf_path);
    }

    test_init();
    assert_eq!(C_Initialize(std::ptr::null_mut()), CKR_OK);
    let mut handle = CK_INVALID_HANDLE;
    assert_eq!(
        // SAFETY: `SLOT_ID` is the only valid slot; the two null/None args are optional and
        // intentionally unused; `handle` is a properly-aligned out-parameter on the stack.
        unsafe {
            C_OpenSession(
                SLOT_ID,
                CKF_SERIAL_SESSION,
                std::ptr::null_mut(),
                None,
                &raw mut handle,
            )
        },
        CKR_OK
    );

    // Search for CKO_PROFILE objects (no login performed on this session).
    let mut class: CK_OBJECT_CLASS = CKO_PROFILE;
    let mut template = [CK_ATTRIBUTE {
        type_: CKA_CLASS,
        pValue: (&raw mut class).cast::<std::ffi::c_void>(),
        ulValueLen: std::mem::size_of::<CK_OBJECT_CLASS>().try_into()?,
    }];
    let template_len: CK_ULONG = template.len().try_into()?;
    assert_eq!(
        // SAFETY: `handle` is a valid open session; `template` is a correctly-sized,
        // properly-aligned `CK_ATTRIBUTE` array with `template_len` elements, all alive
        // for the duration of the call.
        unsafe { C_FindObjectsInit(handle, template.as_mut_ptr(), template_len) },
        CKR_OK
    );
    let mut obj_handles = [CK_INVALID_HANDLE; 8];
    let mut count: CK_ULONG = 0;
    let max_count: CK_ULONG = obj_handles.len().try_into()?;
    assert_eq!(
        // SAFETY: `handle` is a valid open session after a successful C_FindObjectsInit;
        // `obj_handles` is a buffer of `max_count` elements; `count` is a valid stack
        // out-parameter.
        unsafe { C_FindObjects(handle, obj_handles.as_mut_ptr(), max_count, &raw mut count) },
        CKR_OK
    );
    assert_eq!(C_FindObjectsFinal(handle), CKR_OK);

    let count_usize = usize::try_from(count)?;
    assert!(
        count_usize >= 3,
        "expected at least Baseline/Authentication Token/Public Certificates Token profiles, \
         got {count_usize}"
    );

    // Verify each returned object really is a public (non-private), CKO_PROFILE object whose
    // CKA_PROFILE_ID is one of the profiles this module declares support for.
    let known_profiles: [CK_PROFILE_ID; 4] = [
        CKP_BASELINE_PROVIDER,
        CKP_EXTENDED_PROVIDER,
        CKP_AUTHENTICATION_TOKEN,
        CKP_PUBLIC_CERTIFICATES_TOKEN,
    ];
    let mut seen_profiles = Vec::new();
    let mut seen_unique_ids = std::collections::HashSet::new();
    for &obj_handle in obj_handles.iter().take(count_usize) {
        let mut sentinel = 0xA5_u8;
        let mut undersized = [CK_ATTRIBUTE {
            type_: CKA_UNIQUE_ID,
            pValue: (&raw mut sentinel).cast::<std::ffi::c_void>(),
            ulValueLen: 1,
        }];
        assert_eq!(
            // SAFETY: the one-byte output is valid; the call must report the required
            // size without writing beyond or modifying this undersized buffer.
            unsafe { C_GetAttributeValue(handle, obj_handle, undersized.as_mut_ptr(), 1) },
            CKR_BUFFER_TOO_SMALL
        );
        assert!(undersized[0].ulValueLen > 1);
        assert_eq!(sentinel, 0xA5);
        assert_eq!(
            // SAFETY: the template contains one valid attribute and `obj_handle` is live.
            unsafe { C_SetAttributeValue(handle, obj_handle, undersized.as_mut_ptr(), 1) },
            CKR_ATTRIBUTE_READ_ONLY
        );

        let mut class_value: CK_OBJECT_CLASS = 0;
        let mut private_value: pkcs11_sys::CK_BBOOL = 0;
        let mut profile_id_value: CK_PROFILE_ID = 0;
        let mut unique_id_value = [0_u8; 64];
        let mut attr_template = [
            CK_ATTRIBUTE {
                type_: CKA_CLASS,
                pValue: (&raw mut class_value).cast::<std::ffi::c_void>(),
                ulValueLen: std::mem::size_of::<CK_OBJECT_CLASS>().try_into()?,
            },
            CK_ATTRIBUTE {
                type_: CKA_PRIVATE,
                pValue: (&raw mut private_value).cast::<std::ffi::c_void>(),
                ulValueLen: std::mem::size_of::<pkcs11_sys::CK_BBOOL>().try_into()?,
            },
            CK_ATTRIBUTE {
                type_: CKA_PROFILE_ID,
                pValue: (&raw mut profile_id_value).cast::<std::ffi::c_void>(),
                ulValueLen: std::mem::size_of::<CK_PROFILE_ID>().try_into()?,
            },
            CK_ATTRIBUTE {
                type_: CKA_UNIQUE_ID,
                pValue: unique_id_value.as_mut_ptr().cast::<std::ffi::c_void>(),
                ulValueLen: unique_id_value.len().try_into()?,
            },
        ];
        let attr_template_len: CK_ULONG = attr_template.len().try_into()?;
        assert_eq!(
            // SAFETY: `handle` is a valid open session; `obj_handle` was just returned by
            // `C_FindObjects` above; `attr_template` entries all point to valid, correctly-sized,
            // properly-aligned stack buffers.
            unsafe {
                C_GetAttributeValue(
                    handle,
                    obj_handle,
                    attr_template.as_mut_ptr(),
                    attr_template_len,
                )
            },
            CKR_OK
        );
        assert_eq!(class_value, CKO_PROFILE);
        assert_eq!(
            private_value, 0,
            "profile objects must be public (CKA_PRIVATE = CK_FALSE) to be discoverable \
             pre-login"
        );
        assert!(
            known_profiles.contains(&profile_id_value),
            "unexpected CKA_PROFILE_ID: {profile_id_value}"
        );
        let unique_id_len = usize::try_from(attr_template[3].ulValueLen)?;
        let unique_id_bytes = unique_id_value.get(..unique_id_len).ok_or_else(|| {
            Pkcs11Error::Conversion(format!(
                "CKA_UNIQUE_ID length {unique_id_len} exceeds the test buffer"
            ))
        })?;
        let unique_id = std::str::from_utf8(unique_id_bytes)
            .map_err(|e| Pkcs11Error::Default(e.to_string()))?;
        assert!(unique_id.starts_with("pkcs11-profile:"));
        assert!(seen_unique_ids.insert(unique_id.to_owned()));
        seen_profiles.push(profile_id_value);
    }
    assert!(seen_profiles.contains(&CKP_BASELINE_PROVIDER));
    assert!(seen_profiles.contains(&CKP_AUTHENTICATION_TOKEN));
    assert!(seen_profiles.contains(&CKP_PUBLIC_CERTIFICATES_TOKEN));

    assert_eq!(
        find_profile_count(handle, CKP_BASELINE_PROVIDER)?,
        1,
        "CKA_PROFILE_ID must select exactly one declared profile"
    );
    assert_eq!(
        find_profile_count(handle, CK_PROFILE_ID::MAX)?,
        0,
        "an unknown CKA_PROFILE_ID must select no profiles"
    );

    assert_eq!(C_CloseSession(handle), CKR_OK);
    assert_eq!(C_Finalize(std::ptr::null_mut()), CKR_OK);
    Ok(())
}

#[expect(unsafe_code, reason = "PKCS#11 provider C ABI")]
fn find_profile_count(
    session: pkcs11_sys::CK_SESSION_HANDLE,
    requested_profile: CK_PROFILE_ID,
) -> Pkcs11Result<CK_ULONG> {
    let mut profile = requested_profile;
    let mut template = [CK_ATTRIBUTE {
        type_: CKA_PROFILE_ID,
        pValue: (&raw mut profile).cast::<std::ffi::c_void>(),
        ulValueLen: std::mem::size_of::<CK_PROFILE_ID>().try_into()?,
    }];
    let template_len = template.len().try_into()?;
    // SAFETY: `session` is open and the template references valid stack values.
    assert_eq!(
        unsafe { C_FindObjectsInit(session, template.as_mut_ptr(), template_len) },
        CKR_OK
    );
    let mut handles = [CK_INVALID_HANDLE; 4];
    let mut count = 0;
    let max_count = handles.len().try_into()?;
    // SAFETY: output buffers are valid for the supplied lengths.
    assert_eq!(
        unsafe { C_FindObjects(session, handles.as_mut_ptr(), max_count, &raw mut count) },
        CKR_OK
    );
    assert_eq!(C_FindObjectsFinal(session), CKR_OK);
    Ok(count)
}

/// Import an AES key of known value, with the MAC Generate / MAC Verify usage bits; returns its UID.
fn import_mac_kat_key(key: &[u8]) -> Pkcs11Result<String> {
    use ckms::reexport::cosmian_kms_cli_actions::reexport::cosmian_kmip::kmip_0::kmip_types::CryptographicUsageMask;

    // Never inside a backend call: the backend blocks on its own runtime.
    tokio::runtime::Runtime::new()?.block_on(async {
        let ctx = start_default_test_kms_server().await;
        let client = KmsClient::new_with_config(ctx.owner_client_config.clone())?;
        let object = create_symmetric_key_kmip_object(
            VENDOR_ID_COSMIAN,
            key,
            &Attributes {
                cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
                cryptographic_usage_mask: Some(
                    CryptographicUsageMask::MACGenerate | CryptographicUsageMask::MACVerify,
                ),
                ..Default::default()
            },
        )?;
        let request = import_object_request(
            VENDOR_ID_COSMIAN,
            None,
            object,
            None,
            false,
            false,
            ["pkcs11-kat-mac"],
        )?;
        Ok(client.import(request).await?.unique_identifier.to_string())
    })
}

/// Official AES-CMAC (SP 800-38B) and AES-GMAC (IEEE 802.1AE) vectors through the provider and the
/// KMS: known keys, known tags, tampering rejected.
#[test]
#[serial]
fn test_aes_mac_known_answers_against_the_kms() -> Pkcs11Result<()> {
    use ckms::reexport::cosmian_kms_cli_actions::reexport::cosmian_kms_crypto::kat_vectors::{
        aes_cmac_vectors, aes_gmac_vectors,
    };

    let to_error = |e: &dyn std::fmt::Display| Pkcs11Error::Default(e.to_string());
    let backend = initialize_backend()?;
    let cmac = aes_cmac_vectors().map_err(|e| to_error(&e))?;
    for id in [
        "sp800-38b-aes128-ex2",
        "sp800-38b-aes192-ex2",
        "sp800-38b-aes256-ex2",
    ] {
        let v = cmac
            .iter()
            .find(|v| v.id == id)
            .ok_or_else(|| Pkcs11Error::Default(format!("vector {id} not found")))?;
        let uid = import_mac_kat_key(&v.key)?;
        assert_eq!(
            backend.mac(&uid, MacAlgorithm::AesCmac, &v.msg)?,
            v.tag,
            "{id}"
        );
        backend.mac_verify(&uid, MacAlgorithm::AesCmac, &v.msg, &v.tag)?;
        let mut flipped = v.tag.clone();
        flipped[0] ^= 0xFF;
        assert!(
            matches!(
                backend.mac_verify(&uid, MacAlgorithm::AesCmac, &v.msg, &flipped),
                Err(ModuleError::SignatureInvalid)
            ),
            "{id}"
        );
    }

    let gmac = aes_gmac_vectors().map_err(|e| to_error(&e))?;
    for id in ["openssl-gmac-2", "openssl-gmac-3"] {
        let v = gmac
            .iter()
            .find(|v| v.id == id)
            .ok_or_else(|| Pkcs11Error::Default(format!("vector {id} not found")))?;
        let algorithm = MacAlgorithm::AesGmac {
            iv: v.iv[..].try_into().map_err(|e| to_error(&e))?,
        };
        let uid = import_mac_kat_key(&v.key)?;
        backend.mac_verify(&uid, algorithm, &v.msg, &v.tag)?;
        let mut flipped = v.tag.clone();
        flipped[0] ^= 0xFF;
        assert!(
            matches!(
                backend.mac_verify(&uid, algorithm, &v.msg, &flipped),
                Err(ModuleError::SignatureInvalid)
            ),
            "{id}"
        );
    }
    Ok(())
}

/// AES-GMAC generation with the caller's IV against the IEEE 802.1AE vectors.
#[test]
#[serial]
fn test_aes_gmac_known_answer_with_caller_iv() -> Pkcs11Result<()> {
    use ckms::reexport::cosmian_kms_cli_actions::reexport::cosmian_kms_crypto::kat_vectors::aes_gmac_vectors;

    let backend = initialize_backend()?;
    let gmac = aes_gmac_vectors().map_err(|e| Pkcs11Error::Default(e.to_string()))?;
    for id in ["openssl-gmac-2", "openssl-gmac-3"] {
        let v = gmac
            .iter()
            .find(|v| v.id == id)
            .ok_or_else(|| Pkcs11Error::Default(format!("vector {id} not found")))?;
        let iv = v.iv[..]
            .try_into()
            .map_err(|e: std::array::TryFromSliceError| Pkcs11Error::Default(e.to_string()))?;
        let uid = import_mac_kat_key(&v.key)?;
        assert_eq!(
            backend.mac(&uid, MacAlgorithm::AesGmac { iv }, &v.msg)?,
            v.tag,
            "{id}"
        );
    }
    Ok(())
}

/// Finds the object of `class` whose `CKA_ID` is `id` through the C ABI.
#[expect(unsafe_code, reason = "PKCS#11 provider C ABI")]
fn find_handle_by_class_and_id(
    session: pkcs11_sys::CK_SESSION_HANDLE,
    class: CK_OBJECT_CLASS,
    id: &str,
) -> Pkcs11Result<pkcs11_sys::CK_OBJECT_HANDLE> {
    let mut class = class;
    let mut id = id.as_bytes().to_vec();
    let mut template = [
        CK_ATTRIBUTE {
            type_: CKA_CLASS,
            pValue: (&raw mut class).cast::<std::ffi::c_void>(),
            ulValueLen: std::mem::size_of::<CK_OBJECT_CLASS>().try_into()?,
        },
        CK_ATTRIBUTE {
            type_: CKA_ID,
            pValue: id.as_mut_ptr().cast::<std::ffi::c_void>(),
            ulValueLen: id.len().try_into()?,
        },
    ];
    let template_len = template.len().try_into()?;
    // SAFETY: `session` is open and the template references values alive for the call.
    assert_eq!(
        unsafe { C_FindObjectsInit(session, template.as_mut_ptr(), template_len) },
        CKR_OK
    );
    let mut handles = [CK_INVALID_HANDLE; 4];
    let mut count = 0;
    let max_count = handles.len().try_into()?;
    // SAFETY: output buffers are valid for the supplied lengths.
    assert_eq!(
        unsafe { C_FindObjects(session, handles.as_mut_ptr(), max_count, &raw mut count) },
        CKR_OK
    );
    assert_eq!(C_FindObjectsFinal(session), CKR_OK);
    assert_eq!(count, 1, "expected one object with CKA_ID {id:?}");
    Ok(handles[0])
}

/// Issue #1835 against a live KMS: `C_SignInit` + `C_SignFinal` (no `C_SignUpdate`) signs the
/// empty message, with the same deterministic `CKM_SHA256_RSA_PKCS` signature as a one-shot
/// `C_Sign` of the empty message; `C_VerifyInit` + `C_VerifyFinal` verifies it and rejects a
/// tampered signature.
#[test]
#[serial]
#[expect(unsafe_code, reason = "PKCS#11 provider C ABI")]
fn test_empty_message_multi_part_sign_verify_against_the_kms() -> Pkcs11Result<()> {
    let (sk_id, pk_id) = tokio::runtime::Runtime::new()?.block_on(async {
        let ctx = start_default_test_kms_server().await;
        create_rsa_ssh_keypair(&ctx.get_owner_client(), 2048).await
    });
    test_init();
    assert_eq!(C_Initialize(std::ptr::null_mut()), CKR_OK);
    let mut session = CK_INVALID_HANDLE;
    // SAFETY: `SLOT_ID` is the only valid slot; `session` is a valid stack out-parameter.
    assert_eq!(
        unsafe {
            C_OpenSession(
                SLOT_ID,
                CKF_SERIAL_SESSION,
                std::ptr::null_mut(),
                None,
                &raw mut session,
            )
        },
        CKR_OK
    );
    let private_key = find_handle_by_class_and_id(session, CKO_PRIVATE_KEY, &sk_id)?;
    let public_key = find_handle_by_class_and_id(session, CKO_PUBLIC_KEY, &pk_id)?;
    let mut mechanism = CK_MECHANISM {
        mechanism: CKM_SHA256_RSA_PKCS,
        pParameter: std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    let mut multi_part = vec![0_u8; 256];
    let mut one_shot = vec![0_u8; 256];
    let mut empty = Vec::<u8>::new();
    let mut len: CK_ULONG = 256;
    // SAFETY: the mechanism and buffers outlive every call and match the lengths passed.
    unsafe {
        assert_eq!(C_SignInit(session, &raw mut mechanism, private_key), CKR_OK);
        assert_eq!(
            C_SignFinal(session, multi_part.as_mut_ptr(), &raw mut len),
            CKR_OK
        );
        assert_eq!(C_SignInit(session, &raw mut mechanism, private_key), CKR_OK);
        assert_eq!(
            C_Sign(
                session,
                empty.as_mut_ptr(),
                0,
                one_shot.as_mut_ptr(),
                &raw mut len
            ),
            CKR_OK
        );
        assert_eq!(multi_part, one_shot);

        assert_eq!(
            C_VerifyInit(session, &raw mut mechanism, public_key),
            CKR_OK
        );
        assert_eq!(C_VerifyFinal(session, multi_part.as_mut_ptr(), len), CKR_OK);
        multi_part[0] ^= 0xFF;
        assert_eq!(
            C_VerifyInit(session, &raw mut mechanism, public_key),
            CKR_OK
        );
        assert_eq!(
            C_VerifyFinal(session, multi_part.as_mut_ptr(), len),
            CKR_SIGNATURE_INVALID
        );
    }
    assert_eq!(C_CloseSession(session), CKR_OK);
    assert_eq!(C_Finalize(std::ptr::null_mut()), CKR_OK);
    Ok(())
}
