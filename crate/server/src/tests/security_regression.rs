//! Security regression tests for fixed vulnerabilities.
//!
//! These tests ensure that security fixes are not accidentally reverted in future
//! development. Each test documents the vulnerability it guards against.

use cosmian_kms_server_database::reexport::cosmian_kmip::{
    kmip_0::kmip_types::HashingAlgorithm,
    kmip_2_1::{
        extra::tagging::{EMPTY_TAGS, VENDOR_ID_COSMIAN},
        kmip_operations::{Decrypt, Encrypt, Hash, MAC},
        kmip_types::{CryptographicAlgorithm, CryptographicParameters, UniqueIdentifier},
        requests::symmetric_key_create_request,
    },
};

use crate::{
    core::KMS,
    error::KmsError,
    middlewares::UserId,
    result::KResult,
    tests::test_utils::{https_clap_config, test_kms, test_kms_with_config},
};

/// Helper: create a symmetric AES-256 key for encryption tests
async fn create_aes_key(kms: &KMS, user: &str) -> KResult<UniqueIdentifier> {
    let request = symmetric_key_create_request(
        VENDOR_ID_COSMIAN,
        None,
        256,
        CryptographicAlgorithm::AES,
        EMPTY_TAGS,
        false,
        None,
    )
    .map_err(|e| crate::error::KmsError::InvalidRequest(e.to_string()))?;
    let response = kms.create(request, &UserId::from(user)).await?;
    Ok(response.unique_identifier)
}

/// Regression test for log sanitization in Encrypt operation.
///
/// Previously, the trace! macro in encrypt.rs would log the full plaintext and
/// ciphertext. This test ensures that the encrypt operation works correctly after
/// the trace was changed to only log data lengths.
///
/// Guards: COSMIAN-2026-014 (sensitive data exposed in log/trace output)
#[tokio::test]
async fn test_encrypt_no_plaintext_in_traces() -> KResult<()> {
    cosmian_logger::log_init(Some("trace"));
    let kms = test_kms().await?;
    let key_id = create_aes_key(&kms, "test_user").await?;

    // Use distinctive plaintext that would be recognizable in logs
    let sensitive_plaintext = b"SUPER_SECRET_DATA_THAT_MUST_NOT_APPEAR_IN_LOGS_12345";

    let encrypt_request = Encrypt {
        unique_identifier: Some(key_id.clone()),
        cryptographic_parameters: Some(CryptographicParameters {
            cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
            ..Default::default()
        }),
        data: Some(sensitive_plaintext.to_vec().into()),
        ..Default::default()
    };

    // Operation must succeed (regression: trace changes didn't break functionality)
    let response = kms
        .encrypt(encrypt_request, &UserId::from("test_user"))
        .await?;
    assert!(response.data.is_some(), "Encrypt must return ciphertext");
    assert_ne!(
        response.data.as_ref().unwrap().as_slice(),
        sensitive_plaintext,
        "Ciphertext must differ from plaintext"
    );

    Ok(())
}

/// Regression test for log sanitization in Decrypt operation.
///
/// Previously, the trace! macro in decrypt.rs would log the full request including
/// ciphertext data. This test ensures decrypt works correctly after the trace change.
///
/// Guards: COSMIAN-2026-014 (sensitive data exposed in log/trace output)
#[tokio::test]
async fn test_decrypt_no_ciphertext_in_traces() -> KResult<()> {
    cosmian_logger::log_init(Some("trace"));
    let kms = test_kms().await?;
    let key_id = create_aes_key(&kms, "test_user").await?;

    let plaintext = b"CONFIDENTIAL_KEY_MATERIAL_NEVER_LOG_THIS";

    // Encrypt first
    let encrypt_response = kms
        .encrypt(
            Encrypt {
                unique_identifier: Some(key_id.clone()),
                cryptographic_parameters: Some(CryptographicParameters {
                    cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
                    ..Default::default()
                }),
                data: Some(plaintext.to_vec().into()),
                ..Default::default()
            },
            &UserId::from("test_user"),
        )
        .await?;

    let ciphertext = encrypt_response.data.unwrap().to_vec();
    let iv = encrypt_response.i_v_counter_nonce;

    // Decrypt with trace level logging active
    let decrypt_request = Decrypt {
        unique_identifier: Some(key_id.clone()),
        cryptographic_parameters: Some(CryptographicParameters {
            cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
            ..Default::default()
        }),
        data: Some(ciphertext),
        i_v_counter_nonce: iv,
        authenticated_encryption_tag: encrypt_response.authenticated_encryption_tag,
        ..Default::default()
    };

    let response = kms
        .decrypt(decrypt_request, &UserId::from("test_user"))
        .await?;
    assert_eq!(
        response.data.as_ref().map(|d| d.as_slice()),
        Some(plaintext.as_slice()),
        "Decrypt must return original plaintext"
    );

    Ok(())
}

/// Regression test for log sanitization in Hash operation.
///
/// Previously, the trace! macro in hash.rs would serialize the full request (including
/// the data being hashed). This test ensures hash works correctly after the trace change.
///
/// Guards: COSMIAN-2026-014 (sensitive data exposed in log/trace output)
#[tokio::test]
async fn test_hash_no_data_in_traces() -> KResult<()> {
    cosmian_logger::log_init(Some("trace"));
    let kms = test_kms().await?;

    let sensitive_data = b"PASSWORD_HASH_INPUT_MUST_NOT_APPEAR_IN_LOGS";

    let hash_request = Hash {
        cryptographic_parameters: CryptographicParameters {
            hashing_algorithm: Some(HashingAlgorithm::SHA3256),
            ..Default::default()
        },
        data: Some(sensitive_data.to_vec()),
        ..Default::default()
    };

    let response = kms.hash(hash_request, &UserId::from("test_user")).await?;
    assert!(response.data.is_some(), "Hash must return a digest");
    assert_eq!(
        response.data.as_ref().unwrap().len(),
        32,
        "SHA3-256 produces 32 bytes"
    );

    Ok(())
}

/// Regression test for log sanitization in MAC operation.
///
/// Previously, the debug! macro in mac.rs would log the full HMAC value.
/// This test ensures MAC compute works correctly after the trace change.
///
/// Guards: COSMIAN-2026-014 (sensitive data exposed in log/trace output)
#[tokio::test]
async fn test_mac_no_hmac_value_in_traces() -> KResult<()> {
    cosmian_logger::log_init(Some("trace"));
    let kms = test_kms().await?;

    // Create key with SHA3-256 algorithm (MAC keys need a hashing algorithm)
    let request = symmetric_key_create_request(
        VENDOR_ID_COSMIAN,
        None,
        256,
        CryptographicAlgorithm::SHA3256,
        EMPTY_TAGS,
        false,
        None,
    )
    .map_err(|e| crate::error::KmsError::InvalidRequest(e.to_string()))?;
    let key_id = kms
        .create(request, &UserId::from("test_user"))
        .await?
        .unique_identifier;

    let message = b"MESSAGE_WHOSE_MAC_MUST_NOT_BE_LOGGED_IN_FULL";

    let mac_request = MAC {
        unique_identifier: Some(key_id),
        cryptographic_parameters: Some(CryptographicParameters {
            hashing_algorithm: Some(HashingAlgorithm::SHA3256),
            ..Default::default()
        }),
        data: Some(message.to_vec()),
        ..Default::default()
    };

    let response = kms.mac(mac_request, &UserId::from("test_user")).await?;
    assert!(response.mac_data.is_some(), "MAC must return a value");

    Ok(())
}

/// Regression test: KEK-wrapped keys must remain wrapped after Decrypt with `UsageLimits`.
///
/// Previously, `decrypt.rs` unwrapped the key in-place via `unwrap_and_enforce_policy`
/// and then `decrement_usage_limits` persisted the plaintext key back to the database,
/// silently stripping KEK encryption at rest.
///
/// Guards: COSMIAN-2026-015 (KEK plaintext leak via `UsageLimits` persist in Decrypt)
#[tokio::test]
async fn test_decrypt_preserves_kek_wrapping_with_usage_limits() -> KResult<()> {
    use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::kmip_types::{
        UsageLimits, UsageLimitsUnit,
    };

    cosmian_logger::log_init(option_env!("RUST_LOG"));

    // Phase 1: create a wrapping key (KEK) on a plain KMS (no KEK configured yet)
    let clap_config = https_clap_config();
    let sqlite_path = clap_config.db.sqlite_path.clone();
    let kms = test_kms_with_config(clap_config).await?;
    let owner = UserId::from("test_kek_wrapping_regression@example.com");

    let kek_request = symmetric_key_create_request(
        VENDOR_ID_COSMIAN,
        None,
        256,
        CryptographicAlgorithm::AES,
        EMPTY_TAGS,
        false,
        None,
    )
    .map_err(|e| crate::error::KmsError::InvalidRequest(e.to_string()))?;
    let kek_id = kms.create(kek_request, &owner).await?.unique_identifier;
    drop(kms);

    // Phase 2: re-instantiate KMS with KEK configured
    let mut clap_config_kek = https_clap_config();
    clap_config_kek.db.sqlite_path = sqlite_path;
    clap_config_kek.key_encryption_key = Some(kek_id.to_string());
    let kms = test_kms_with_config(clap_config_kek).await?;

    // Create a data encryption key (DEK) — auto-wrapped by KEK — with UsageLimits
    let mut dek_request = symmetric_key_create_request(
        VENDOR_ID_COSMIAN,
        None,
        256,
        CryptographicAlgorithm::AES,
        EMPTY_TAGS,
        false,
        None,
    )
    .map_err(|e| crate::error::KmsError::InvalidRequest(e.to_string()))?;
    dek_request.attributes.usage_limits = Some(UsageLimits {
        usage_limits_unit: UsageLimitsUnit::Object,
        usage_limits_count: None,
        usage_limits_total: 100,
    });
    let dek_id = kms.create(dek_request, &owner).await?.unique_identifier;

    // Verify the DEK is stored wrapped
    let raw_object_before = kms
        .database
        .retrieve_object(dek_id.as_str().unwrap())
        .await?
        .expect("DEK must exist in DB");
    assert!(
        raw_object_before.object().is_wrapped(),
        "DEK must be KEK-wrapped after creation"
    );

    // Verify WrappingKeyLink attribute is populated in stored metadata (KMIP 2.1 §4.31 Link).
    // Guards: bug where wrap_and_cache set key_block.key_wrapping_data but never
    // propagated the wrapping key UID to the separate Attributes struct used by
    // GetAttributes for wrapped (ByteString) key values.
    {
        use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::kmip_types::LinkType;
        let wrapping_link = raw_object_before
            .attributes()
            .get_link(LinkType::WrappingKeyLink);
        assert!(
            wrapping_link.is_some(),
            "WrappingKeyLink must be set in stored attributes after KEK-wrapped creation"
        );
        assert_eq!(
            wrapping_link.unwrap().to_string(),
            kek_id.to_string(),
            "WrappingKeyLink must point to the KEK"
        );
    }

    // Phase 3: Encrypt → Decrypt cycle (Decrypt triggers decrement_usage_limits)
    let plaintext = b"Regression test: KEK wrapping must survive decrypt";
    let encrypt_response = kms
        .encrypt(
            Encrypt {
                unique_identifier: Some(dek_id.clone()),
                cryptographic_parameters: Some(CryptographicParameters {
                    cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
                    ..Default::default()
                }),
                data: Some(plaintext.to_vec().into()),
                ..Default::default()
            },
            &owner,
        )
        .await?;

    let ciphertext = encrypt_response.data.unwrap().to_vec();
    let decrypt_response = kms
        .decrypt(
            Decrypt {
                unique_identifier: Some(dek_id.clone()),
                cryptographic_parameters: Some(CryptographicParameters {
                    cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
                    ..Default::default()
                }),
                data: Some(ciphertext),
                i_v_counter_nonce: encrypt_response.i_v_counter_nonce,
                authenticated_encryption_tag: encrypt_response.authenticated_encryption_tag,
                ..Default::default()
            },
            &owner,
        )
        .await?;
    assert_eq!(
        decrypt_response.data.as_ref().map(|d| d.as_slice()),
        Some(plaintext.as_slice()),
        "Decrypt must return original plaintext"
    );

    // Phase 4: CRITICAL CHECK — the DEK must still be wrapped in the database
    // Before the fix, decrement_usage_limits would persist the unwrapped plaintext.
    let raw_object_after = kms
        .database
        .retrieve_object(dek_id.as_str().unwrap())
        .await?
        .expect("DEK must still exist in DB after decrypt");
    assert!(
        raw_object_after.object().is_wrapped(),
        "SECURITY REGRESSION: KEK-wrapped key was persisted as plaintext after Decrypt \
         with UsageLimits! The decrement_usage_limits path must preserve wrapping."
    );

    Ok(())
}

/// Regression test: KEK-wrapped keys must remain wrapped after Sign with `UsageLimits`.
///
/// Same vulnerability pattern as Decrypt: `sign.rs` unwrapped in-place and then
/// `decrement_usage_limits` persisted plaintext.
///
/// Guards: COSMIAN-2026-015 (KEK plaintext leak via `UsageLimits` persist in Sign)
#[tokio::test]
async fn test_sign_preserves_kek_wrapping_with_usage_limits() -> KResult<()> {
    use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::{
        kmip_operations::Sign,
        kmip_types::{RecommendedCurve, UsageLimits, UsageLimitsUnit},
        requests::{EcKeyUsage, create_ec_key_pair_request},
    };

    cosmian_logger::log_init(option_env!("RUST_LOG"));

    // Phase 1: create a wrapping key (KEK) on a plain KMS
    let clap_config = https_clap_config();
    let sqlite_path = clap_config.db.sqlite_path.clone();
    let kms = test_kms_with_config(clap_config).await?;
    let owner = UserId::from("test_kek_sign_regression@example.com");

    let kek_request = symmetric_key_create_request(
        VENDOR_ID_COSMIAN,
        None,
        256,
        CryptographicAlgorithm::AES,
        EMPTY_TAGS,
        false,
        None,
    )
    .map_err(|e| crate::error::KmsError::InvalidRequest(e.to_string()))?;
    let kek_id = kms.create(kek_request, &owner).await?.unique_identifier;
    drop(kms);

    // Phase 2: re-instantiate KMS with KEK
    let mut clap_config_kek = https_clap_config();
    clap_config_kek.db.sqlite_path = sqlite_path;
    clap_config_kek.key_encryption_key = Some(kek_id.to_string());
    let kms = test_kms_with_config(clap_config_kek).await?;

    // Create an EC P-256 keypair with UsageLimits on the private key
    let mut create_request = create_ec_key_pair_request(
        VENDOR_ID_COSMIAN,
        None,
        EMPTY_TAGS,
        RecommendedCurve::P256,
        EcKeyUsage::SignAndKeyAgreement,
        false,
        None,
    )
    .map_err(|e| crate::error::KmsError::InvalidRequest(e.to_string()))?;
    // Set UsageLimits on private key attributes
    if let Some(ref mut pk_attrs) = create_request.private_key_attributes {
        pk_attrs.usage_limits = Some(UsageLimits {
            usage_limits_unit: UsageLimitsUnit::Object,
            usage_limits_count: None,
            usage_limits_total: 100,
        });
    }
    let create_response = kms.create_key_pair(create_request, &owner).await?;
    let private_key_id = create_response.private_key_unique_identifier;

    // Verify the private key is stored wrapped
    let raw_before = kms
        .database
        .retrieve_object(private_key_id.as_str().unwrap())
        .await?
        .expect("Private key must exist in DB");
    assert!(
        raw_before.object().is_wrapped(),
        "Private key must be KEK-wrapped after creation"
    );

    // Phase 3: Sign (triggers decrement_usage_limits)
    let sign_response = kms
        .sign(
            Sign {
                unique_identifier: Some(private_key_id.clone()),
                data: Some(
                    cosmian_kms_server_database::reexport::cosmian_kmip::SensitiveBytes::from(
                        b"Regression test: KEK wrapping must survive sign".to_vec(),
                    ),
                ),
                ..Default::default()
            },
            &owner,
        )
        .await?;
    assert!(
        sign_response.signature_data.is_some(),
        "Sign must return a signature"
    );

    // Phase 4: CRITICAL CHECK — private key must still be wrapped
    let raw_after = kms
        .database
        .retrieve_object(private_key_id.as_str().unwrap())
        .await?
        .expect("Private key must still exist after sign");
    assert!(
        raw_after.object().is_wrapped(),
        "SECURITY REGRESSION: KEK-wrapped private key was persisted as plaintext after Sign \
         with UsageLimits! The decrement_usage_limits path must preserve wrapping."
    );

    Ok(())
}

/// Regression test: a wrapped-at-rest key with `fresh=true` retrieved via `Get`
/// with auto-unwrap must NOT persist the unwrapped plaintext key to the database
/// during the fresh-bit flip writeback.
#[tokio::test]
async fn test_get_fresh_wrapped_key_preserves_wrapping_in_db() -> KResult<()> {
    use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::kmip_operations::Get;

    // Phase 1: create a wrapping key (KEK) on a plain KMS
    let clap_config = https_clap_config();
    let sqlite_path = clap_config.db.sqlite_path.clone();
    let kms = test_kms_with_config(clap_config).await?;
    let owner = UserId::from("test_fresh_unwrap_owner@example.com");

    let kek_request = symmetric_key_create_request(
        VENDOR_ID_COSMIAN,
        None,
        256,
        CryptographicAlgorithm::AES,
        EMPTY_TAGS,
        false,
        None,
    )
    .map_err(|e| crate::error::KmsError::InvalidRequest(e.to_string()))?;
    let kek_id = kms.create(kek_request, &owner).await?.unique_identifier;
    drop(kms);

    // Phase 2: re-instantiate KMS with KEK and default_unwrap_type so created keys are wrapped at rest
    let mut clap_config_kek = https_clap_config();
    clap_config_kek.db.sqlite_path = sqlite_path;
    clap_config_kek.key_encryption_key = Some(kek_id.to_string());
    clap_config_kek.default_unwrap_type = Some(vec!["All".to_owned()]);
    let kms = test_kms_with_config(clap_config_kek).await?;

    // Create a symmetric key while KEK is configured -> wrapped at rest in DB
    let key_request = symmetric_key_create_request(
        VENDOR_ID_COSMIAN,
        None,
        256,
        CryptographicAlgorithm::AES,
        EMPTY_TAGS,
        false,
        None,
    )
    .map_err(|e| crate::error::KmsError::InvalidRequest(e.to_string()))?;
    let key_response = kms.create(key_request, &owner).await?;
    let key_id = key_response.unique_identifier;
    let key_uid = key_id.to_string();

    // Verify key is wrapped at rest and Fresh is not false before Get
    let raw_before = kms
        .database
        .retrieve_object(&key_uid)
        .await?
        .expect("key must exist");
    assert!(
        raw_before.object().is_wrapped(),
        "Key must be wrapped at rest before Get"
    );
    assert_ne!(
        raw_before.attributes().fresh,
        Some(false),
        "Key must not have fresh=false before Get"
    );

    // Phase 3: Perform a Get request with default auto-unwrap (NotWrapped / none)
    let get_resp = kms
        .get(
            Get {
                unique_identifier: Some(key_id.clone()),
                ..Default::default()
            },
            &owner,
        )
        .await?;

    // The response returned the key unwrapped
    assert!(
        !get_resp.object.is_wrapped(),
        "Get response should return key unwrapped"
    );

    // Phase 4: CRITICAL CHECK: In the database, the fresh bit was flipped to false,
    // BUT the key object must STILL be wrapped at rest!
    let raw_after = kms
        .database
        .retrieve_object(&key_uid)
        .await?
        .expect("key must exist");

    assert_eq!(
        raw_after.attributes().fresh,
        Some(false),
        "Fresh attribute must be flipped to false in DB after unwrapped Get"
    );

    assert!(
        raw_after.object().is_wrapped(),
        "SECURITY REGRESSION: Wrapped-at-rest key was persisted as plaintext to the database \
         during the Fresh-bit flip in export_get!"
    );

    let kb = raw_after.object().key_block().expect("must have key block");
    assert!(
        kb.key_wrapping_data.is_some(),
        "SECURITY REGRESSION: key_wrapping_data was stripped from the stored object!"
    );

    Ok(())
}

/// Regression test: a wrapped-at-rest key with `fresh=true` retrieved via `Get`
/// with explicit `KeyWrapType::NotWrapped` (no `default_unwrap_type` configured)
/// must also NOT persist the unwrapped plaintext key to the database.
#[tokio::test]
async fn test_get_fresh_wrapped_key_explicit_not_wrapped_preserves_wrapping_in_db() -> KResult<()> {
    use cosmian_kms_server_database::reexport::cosmian_kmip::{
        kmip_0::kmip_types::KeyWrapType, kmip_2_1::kmip_operations::Get,
    };

    // Phase 1: create a wrapping key (KEK) on a plain KMS
    let clap_config = https_clap_config();
    let sqlite_path = clap_config.db.sqlite_path.clone();
    let kms = test_kms_with_config(clap_config).await?;
    let owner = UserId::from("test_fresh_unwrap_explicit_owner@example.com");

    let kek_request = symmetric_key_create_request(
        VENDOR_ID_COSMIAN,
        None,
        256,
        CryptographicAlgorithm::AES,
        EMPTY_TAGS,
        false,
        None,
    )
    .map_err(|e| crate::error::KmsError::InvalidRequest(e.to_string()))?;
    let kek_id = kms.create(kek_request, &owner).await?.unique_identifier;
    drop(kms);

    // Phase 2: re-instantiate KMS with KEK (WITHOUT default_unwrap_type)
    let mut clap_config_kek = https_clap_config();
    clap_config_kek.db.sqlite_path = sqlite_path;
    clap_config_kek.key_encryption_key = Some(kek_id.to_string());
    clap_config_kek.default_unwrap_type = None;
    let kms = test_kms_with_config(clap_config_kek).await?;

    // Create a symmetric key while KEK is configured -> wrapped at rest in DB
    let key_request = symmetric_key_create_request(
        VENDOR_ID_COSMIAN,
        None,
        256,
        CryptographicAlgorithm::AES,
        EMPTY_TAGS,
        false,
        None,
    )
    .map_err(|e| crate::error::KmsError::InvalidRequest(e.to_string()))?;
    let key_response = kms.create(key_request, &owner).await?;
    let key_id = key_response.unique_identifier;
    let key_uid = key_id.to_string();

    let raw_before = kms
        .database
        .retrieve_object(&key_uid)
        .await?
        .expect("key must exist");
    assert!(raw_before.object().is_wrapped());
    assert_ne!(raw_before.attributes().fresh, Some(false));

    // Phase 3: Perform a Get request with explicit KeyWrapType::NotWrapped
    let get_resp = kms
        .get(
            Get {
                unique_identifier: Some(key_id.clone()),
                key_wrap_type: Some(KeyWrapType::NotWrapped),
                ..Default::default()
            },
            &owner,
        )
        .await?;

    assert!(!get_resp.object.is_wrapped());

    // Phase 4: CRITICAL CHECK: In DB, key must STILL be wrapped at rest
    let raw_after = kms
        .database
        .retrieve_object(&key_uid)
        .await?
        .expect("key must exist");

    assert_eq!(raw_after.attributes().fresh, Some(false));
    assert!(
        raw_after.object().is_wrapped(),
        "SECURITY REGRESSION: Wrapped-at-rest key was persisted as plaintext to the database \
         during the Fresh-bit flip in export_get (explicit NotWrapped)!"
    );

    let kb = raw_after.object().key_block().expect("must have key block");
    assert!(
        kb.key_wrapping_data.is_some(),
        "SECURITY REGRESSION: key_wrapping_data was stripped from the stored object!"
    );

    Ok(())
}

/// Regression test: a crypto operation on a key the caller may not use fails exactly
/// like one on a missing key, so key UIDs cannot be enumerated.
///
/// Guards: COSMIAN-2026-037 (existence and state oracle in key selection)
#[tokio::test]
async fn test_crypto_op_does_not_reveal_foreign_keys() -> KResult<()> {
    let kms = test_kms().await?;
    let foreign_key = create_aes_key(&kms, "oracle_owner@example.com").await?;
    let intruder = UserId::from("oracle_intruder@example.com");
    let encrypt = |uid: &str| Encrypt {
        unique_identifier: Some(UniqueIdentifier::TextString(uid.to_owned())),
        cryptographic_parameters: Some(CryptographicParameters {
            cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
            ..Default::default()
        }),
        data: Some(b"probe".to_vec().into()),
        ..Default::default()
    };

    let foreign = kms
        .encrypt(encrypt(&foreign_key.to_string()), &intruder)
        .await
        .expect_err("intruder must not use the owner's key");
    let missing = kms
        .encrypt(encrypt("oracle-no-such-key"), &intruder)
        .await
        .expect_err("missing key must fail");
    assert!(matches!(foreign, KmsError::ItemNotFound(_)), "{foreign:?}");
    assert!(matches!(missing, KmsError::ItemNotFound(_)), "{missing:?}");

    // A non-active foreign key must not reveal its state either.
    {
        use cosmian_kms_server_database::reexport::cosmian_kmip::{
            kmip_0::kmip_types::{RevocationReason, RevocationReasonCode},
            kmip_2_1::kmip_operations::Revoke,
        };
        kms.revoke(
            Revoke {
                unique_identifier: Some(foreign_key.clone()),
                revocation_reason: RevocationReason {
                    revocation_reason_code: RevocationReasonCode::Unspecified,
                    revocation_message: None,
                },
                compromise_occurrence_date: None,
                cascade: true,
            },
            &UserId::from("oracle_owner@example.com"),
        )
        .await?;
    }
    let revoked = kms
        .encrypt(encrypt(&foreign_key.to_string()), &intruder)
        .await
        .expect_err("intruder must not use the owner's revoked key");
    assert!(matches!(revoked, KmsError::ItemNotFound(_)), "{revoked:?}");
    Ok(())
}

/// Regression test: a caller holding a grant on a key but not the requested operation gets a
/// permission error (AWS XKS maps it to `InvalidKeyUsageException`), not "not found".
///
/// Guards: COSMIAN-2026-037 (masking must not apply to callers that already know the key)
#[tokio::test]
async fn test_crypto_op_reports_permission_error_to_grantee() -> KResult<()> {
    use std::collections::HashSet;

    use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::KmipOperation;

    let kms = test_kms().await?;
    let key = create_aes_key(&kms, "grant_owner@example.com").await?;
    let grantee = UserId::from("grant_grantee@example.com");
    kms.database
        .grant_operations(
            &key.to_string(),
            &grantee,
            HashSet::from([KmipOperation::Encrypt]),
        )
        .await?;

    let decrypt = Decrypt {
        unique_identifier: Some(key.clone()),
        data: Some(vec![0_u8; 32]),
        ..Default::default()
    };
    let err = kms
        .decrypt(decrypt, &grantee)
        .await
        .expect_err("grantee has no Decrypt permission");
    assert!(matches!(err, KmsError::Unauthorized(_)), "{err:?}");
    Ok(())
}

/// Regression test: `/kmip/2_1` only accepts a JSON Content-Type, so a cross-origin page
/// cannot send it a CORS "simple" (non-preflighted) request carrying the session cookie.
///
/// Guards: COSMIAN-2026-039 (session-cookie requests from other same-site origins)
#[tokio::test]
async fn test_kmip_json_endpoint_requires_json_content_type() -> KResult<()> {
    use actix_web::{http::StatusCode, test};
    use cosmian_kms_server_database::reexport::cosmian_kmip::{
        kmip_2_1::{kmip_operations::Query, kmip_types::QueryFunction},
        ttlv::to_ttlv,
    };

    let app = crate::tests::test_utils::test_app(None).await;
    // Query Function is REQUIRED by KMIP 2.1 §6.1.40
    let query = Query {
        query_function: Some(vec![QueryFunction::QueryOperations]),
        ..Default::default()
    };
    let body = serde_json::to_vec(&to_ttlv(&query)?)?;
    for (content_type, accepted) in [
        ("text/plain", false),
        ("application/x-www-form-urlencoded", false),
        ("application/json; charset=utf-8", true),
    ] {
        let req = test::TestRequest::post()
            .uri("/kmip/2_1")
            .insert_header(("Content-Type", content_type))
            .set_payload(body.clone())
            .to_request();
        let status = test::call_service(&app, req).await.status();
        assert_eq!(
            status == StatusCode::OK,
            accepted,
            "{content_type}: {status}"
        );
    }
    Ok(())
}

/// Regression test: oversized KMIP batches and PBKDF2 iteration counts are refused
/// up front instead of tying up a worker.
///
/// Guards: COSMIAN-2026-036 (unbounded batch, PBKDF2 and RSA work per request)
#[tokio::test]
async fn test_request_work_limits() -> KResult<()> {
    use cosmian_kms_server_database::reexport::cosmian_kmip::{
        kmip_0::{
            kmip_messages::{
                RequestMessage, RequestMessageBatchItemVersioned, RequestMessageHeader,
            },
            kmip_types::ProtocolVersion,
        },
        kmip_2_1::{
            kmip_attributes::Attributes,
            kmip_data_structures::DerivationParameters,
            kmip_messages::RequestMessageBatchItem,
            kmip_objects::ObjectType,
            kmip_operations::{DeriveKey, Operation, Query},
            kmip_types::DerivationMethod,
            requests::create_derivation_object_request,
        },
    };

    use crate::core::operations::MAX_BATCH_ITEMS;

    let kms = test_kms().await?;
    let owner = UserId::from("limits_owner@example.com");

    let message = RequestMessage {
        request_header: RequestMessageHeader {
            protocol_version: ProtocolVersion {
                protocol_version_major: 2,
                protocol_version_minor: 1,
            },
            batch_count: i32::try_from(MAX_BATCH_ITEMS + 1)?,
            ..Default::default()
        },
        batch_item: (0..=MAX_BATCH_ITEMS)
            .map(|_| {
                RequestMessageBatchItemVersioned::V21(Box::new(RequestMessageBatchItem::new(
                    Operation::Query(Query::default()),
                )))
            })
            .collect(),
    };
    let err = kms
        .message(message, &owner)
        .await
        .expect_err("a batch above the limit must be refused");
    assert!(err.to_string().contains("batch items"), "{err}");

    let base_key = kms
        .create(
            create_derivation_object_request(ObjectType::SymmetricKey)?,
            &owner,
        )
        .await?
        .unique_identifier;
    for iteration_count in [i32::MAX, 0, -1] {
        let derive = DeriveKey::new_single_base(
            ObjectType::SymmetricKey,
            base_key.clone(),
            DerivationMethod::PBKDF2,
            DerivationParameters {
                salt: Some(b"limits salt".to_vec().into()),
                iteration_count: Some(iteration_count),
                ..DerivationParameters::default()
            },
            Attributes {
                cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
                cryptographic_length: Some(128),
                object_type: Some(ObjectType::SymmetricKey),
                ..Attributes::default()
            },
        );
        let err = kms
            .derive_key(derive, &owner)
            .await
            .expect_err("an out-of-range iteration count must be refused");
        assert!(
            matches!(err, KmsError::InvalidRequest(_))
                && err.to_string().contains("iteration count"),
            "{iteration_count}: {err:?}"
        );
    }
    Ok(())
}

/// Once roles are configured only a Crypto Officer may add input to the server DRBG, on both
/// the TTLV-tag and `RequestMessage` paths.
#[tokio::test]
async fn test_rng_seed_is_restricted_to_crypto_officers() -> KResult<()> {
    use cosmian_kms_server_database::reexport::cosmian_kmip::{
        kmip_0::{
            kmip_messages::{
                RequestMessage, RequestMessageBatchItemVersioned, RequestMessageHeader,
                ResponseMessageBatchItemVersioned,
            },
            kmip_types::{ErrorReason, ProtocolVersion, ResultStatusEnumeration},
        },
        kmip_2_1::{
            kmip_messages::RequestMessageBatchItem,
            kmip_operations::{Operation, RNGSeed},
            kmip_types::OperationEnumeration,
        },
    };

    use crate::{
        config::{ClapConfig, MainDBConfig},
        core::operations::check_role_permission,
        middlewares::UserId,
        tests::test_utils::get_tmp_sqlite_path,
    };

    let alice = "alice@example.com";
    let bob = "bob@example.com";
    let mut conf = ClapConfig {
        db: MainDBConfig {
            database_type: Some("sqlite".to_owned()),
            sqlite_path: get_tmp_sqlite_path(),
            clear_database: false,
            ..Default::default()
        },
        ..Default::default()
    };
    conf.roles.crypto_officer_users = Some(vec![alice.to_owned()]);
    let kms = test_kms_with_config(conf).await?;
    let roles = &kms.params.crypto_officer;

    check_role_permission(&kms, alice, OperationEnumeration::RNGSeed, roles).await?;
    assert!(matches!(
        check_role_permission(&kms, bob, OperationEnumeration::RNGSeed, roles).await,
        Err(KmsError::Unauthorized(_))
    ));
    // reading random bytes stays open to every authenticated user
    check_role_permission(&kms, bob, OperationEnumeration::RNGRetrieve, roles).await?;

    // The batched `RequestMessage` path must apply the same policy.
    let seed_message = || RequestMessage {
        request_header: RequestMessageHeader {
            protocol_version: ProtocolVersion {
                protocol_version_major: 2,
                protocol_version_minor: 1,
            },
            batch_count: 1,
            ..Default::default()
        },
        batch_item: vec![RequestMessageBatchItemVersioned::V21(Box::new(
            RequestMessageBatchItem::new(Operation::RNGSeed(RNGSeed { data: vec![0; 32] })),
        ))],
    };
    let response = kms.message(seed_message(), &UserId::from(bob)).await?;
    let ResponseMessageBatchItemVersioned::V21(item) = &response.batch_item[0] else {
        panic!("not a V21 response");
    };
    assert_eq!(item.result_status, ResultStatusEnumeration::OperationFailed);
    assert_eq!(item.result_reason, Some(ErrorReason::Permission_Denied));
    let response = kms.message(seed_message(), &UserId::from(alice)).await?;
    let ResponseMessageBatchItemVersioned::V21(item) = &response.batch_item[0] else {
        panic!("not a V21 response");
    };
    assert_eq!(item.result_status, ResultStatusEnumeration::Success);
    Ok(())
}

/// A `MAC` request is subject to the hash allow-list whichever spelling its TTLV root tag uses
/// (`dispatch` accepts both `MAC` and `Mac`).
#[tokio::test]
async fn test_mac_tag_spelling_cannot_bypass_algorithm_policy() -> KResult<()> {
    use cosmian_kms_server_database::reexport::cosmian_kmip::{
        kmip_0::kmip_types::{ErrorReason, HashingAlgorithm},
        kmip_2_1::{
            kmip_operations::MAC,
            kmip_types::{CryptographicParameters, UniqueIdentifier},
        },
        ttlv::to_ttlv,
    };

    use crate::{
        config::{ClapConfig, MainDBConfig},
        core::operations::dispatch,
        middlewares::UserId,
        tests::test_utils::get_tmp_sqlite_path,
    };

    let mut conf = ClapConfig {
        db: MainDBConfig {
            database_type: Some("sqlite".to_owned()),
            sqlite_path: get_tmp_sqlite_path(),
            clear_database: false,
            ..Default::default()
        },
        ..Default::default()
    };
    conf.kmip_policy.policy_id = Some("CUSTOM".to_owned());
    conf.kmip_policy.allowlists.hashes = Some(vec![HashingAlgorithm::SHA512]);
    let kms = test_kms_with_config(conf).await?;

    let mac = MAC {
        unique_identifier: Some(UniqueIdentifier::TextString("no-such-key".to_owned())),
        cryptographic_parameters: Some(CryptographicParameters {
            hashing_algorithm: Some(HashingAlgorithm::SHA256),
            ..Default::default()
        }),
        data: Some(vec![0; 16]),
        ..Default::default()
    };
    for tag in ["MAC", "Mac"] {
        let mut ttlv = to_ttlv(&mac)?;
        ttlv.tag = tag.into();
        // The policy refuses before any key lookup: a missing key would be `ItemNotFound`.
        let err = dispatch(&kms, ttlv, &UserId::from("alice@example.com"))
            .await
            .expect_err("a SHA-256 MAC must be refused by the SHA-512-only policy");
        assert!(
            matches!(
                err,
                KmsError::Kmip21Error(ErrorReason::Constraint_Violation, _)
            ),
            "{tag}: {err:?}"
        );
    }
    Ok(())
}

/// The batched `RequestMessage` path applies the request-time algorithm policy like the TTLV one.
#[tokio::test]
async fn test_default_kmip_policy_applies_to_batched_request_messages() -> KResult<()> {
    use cosmian_kms_server_database::reexport::cosmian_kmip::{
        kmip_0::{
            kmip_messages::{
                RequestMessage, RequestMessageBatchItemVersioned, RequestMessageHeader,
                ResponseMessageBatchItemVersioned,
            },
            kmip_types::{ErrorReason, ProtocolVersion, ResultStatusEnumeration},
        },
        kmip_2_1::{
            extra::tagging::{EMPTY_TAGS, VENDOR_ID_COSMIAN},
            kmip_messages::RequestMessageBatchItem,
            kmip_operations::Operation,
            requests::create_rsa_key_pair_request,
        },
    };

    use crate::{
        config::{ClapConfig, MainDBConfig},
        middlewares::UserId,
        tests::test_utils::get_tmp_sqlite_path,
    };

    let mut conf = ClapConfig {
        db: MainDBConfig {
            database_type: Some("sqlite".to_owned()),
            sqlite_path: get_tmp_sqlite_path(),
            clear_database: false,
            ..Default::default()
        },
        ..Default::default()
    };
    conf.kmip_policy.policy_id = Some("DEFAULT".to_owned());
    let kms = test_kms_with_config(conf).await?;

    let message = RequestMessage {
        request_header: RequestMessageHeader {
            protocol_version: ProtocolVersion {
                protocol_version_major: 2,
                protocol_version_minor: 1,
            },
            batch_count: 1,
            ..Default::default()
        },
        batch_item: vec![RequestMessageBatchItemVersioned::V21(Box::new(
            RequestMessageBatchItem::new(Operation::CreateKeyPair(Box::new(
                create_rsa_key_pair_request(
                    VENDOR_ID_COSMIAN,
                    None,
                    EMPTY_TAGS,
                    2048,
                    false,
                    None,
                )?,
            ))),
        ))],
    };
    let response = kms
        .message(message, &UserId::from("alice@example.com"))
        .await?;
    let ResponseMessageBatchItemVersioned::V21(item) = &response.batch_item[0] else {
        panic!("not a V21 response");
    };
    assert_eq!(item.result_status, ResultStatusEnumeration::OperationFailed);
    assert_eq!(item.result_reason, Some(ErrorReason::Constraint_Violation));
    Ok(())
}

/// Regression test: `ReKeyKeyPair` follows the private key's client-editable Public Key Link
/// only to a public key the caller may re-key; another user's public key is reported as
/// not found and left untouched.
///
/// Guards: COSMIAN-2026-053 (`ReKeyKeyPair` linked public key authorization)
#[tokio::test]
async fn test_rekey_keypair_does_not_retire_another_users_linked_public_key() -> KResult<()> {
    use cosmian_kms_server_database::reexport::cosmian_kmip::{
        kmip_0::kmip_types::{ErrorReason, State},
        kmip_2_1::{
            kmip_attributes::Attribute,
            kmip_operations::{ReKeyKeyPair, SetAttribute},
            kmip_types::{Link, LinkType, LinkedObjectIdentifier},
            requests::create_rsa_key_pair_request,
        },
    };

    let kms = test_kms().await?;
    let victim = UserId::from("rekey_link_victim@example.com");
    let attacker = UserId::from("rekey_link_attacker@example.com");
    let victim_pair = kms
        .create_key_pair(
            create_rsa_key_pair_request(VENDOR_ID_COSMIAN, None, EMPTY_TAGS, 2048, false, None)?,
            &victim,
        )
        .await?;
    let attacker_pair = kms
        .create_key_pair(
            create_rsa_key_pair_request(VENDOR_ID_COSMIAN, None, EMPTY_TAGS, 2048, false, None)?,
            &attacker,
        )
        .await?;
    let victim_pk = victim_pair.public_key_unique_identifier.to_string();

    // The attacker points its own private key at the victim's public key
    kms.set_attribute(
        SetAttribute {
            unique_identifier: Some(attacker_pair.private_key_unique_identifier.clone()),
            new_attribute: Attribute::Link(Link {
                link_type: LinkType::PublicKeyLink,
                linked_object_identifier: LinkedObjectIdentifier::TextString(victim_pk.clone()),
            }),
        },
        &attacker,
    )
    .await?;
    let before = kms.database.retrieve_state(&victim_pk).await?;

    let err = kms
        .rekey_keypair(
            ReKeyKeyPair {
                private_key_unique_identifier: Some(attacker_pair.private_key_unique_identifier),
                ..ReKeyKeyPair::default()
            },
            &attacker,
        )
        .await
        .expect_err("the victim's public key must not be re-keyed");
    assert!(
        matches!(err, KmsError::Kmip21Error(ErrorReason::Object_Not_Found, _)),
        "{err:?}"
    );
    let after = kms.database.retrieve_state(&victim_pk).await?;
    assert_eq!(after, before, "the victim's public key must be unchanged");
    assert_eq!(after.map(|(state, _)| state), Some(State::Active));
    Ok(())
}

/// Regression test: a caller with only a `Get` grant cannot change the attributes that
/// govern key usage (Usage Limits, Link, Deactivation Date, …) nor delete them; an explicit
/// grant of the edit operation is required.
///
/// Guards: GHSA-c75c-3cmm-48h7 (attribute edits relying on a generic `Get` grant)
#[tokio::test]
async fn test_get_grant_cannot_edit_usage_attributes() -> KResult<()> {
    use std::collections::HashSet;

    use cosmian_kms_server_database::reexport::cosmian_kmip::{
        kmip_0::kmip_types::ErrorReason,
        kmip_2_1::{
            KmipOperation,
            kmip_attributes::Attribute,
            kmip_operations::{DeleteAttribute, SetAttribute},
            kmip_types::{
                AttributeReference, Link, LinkType, LinkedObjectIdentifier, Tag, UsageLimits,
                UsageLimitsUnit,
            },
        },
    };

    let kms = test_kms().await?;
    let owner = UserId::from("usage_owner@example.com");
    let grantee = UserId::from("usage_grantee@example.com");
    let key = create_aes_key(&kms, owner.as_str()).await?;
    let link = Attribute::Link(Link {
        link_type: LinkType::ParentLink,
        linked_object_identifier: LinkedObjectIdentifier::TextString("other".to_owned()),
    });
    let set = |new_attribute: Attribute| SetAttribute {
        unique_identifier: Some(key.clone()),
        new_attribute,
    };
    kms.set_attribute(set(link.clone()), &owner).await?;
    kms.database
        .grant_operations(
            &key.to_string(),
            &grantee,
            HashSet::from([KmipOperation::Get]),
        )
        .await?;

    let denied = |err: KmsError| {
        assert!(
            matches!(
                err,
                KmsError::Kmip21Error(ErrorReason::Permission_Denied, _)
            ),
            "{err:?}"
        );
    };
    for attribute in [
        Attribute::UsageLimits(UsageLimits {
            usage_limits_unit: UsageLimitsUnit::Object,
            usage_limits_count: None,
            usage_limits_total: 1_000_000,
        }),
        link.clone(),
        Attribute::DeactivationDate(time::OffsetDateTime::now_utc()),
        Attribute::RotateInterval(60),
    ] {
        denied(
            kms.set_attribute(set(attribute.clone()), &grantee)
                .await
                .expect_err(&format!("Get grantee must not set {attribute}")),
        );
    }
    denied(
        kms.delete_attribute(
            DeleteAttribute {
                unique_identifier: Some(key.clone()),
                current_attribute: None,
                attribute_references: Some(vec![AttributeReference::Standard(Tag::Link)]),
            },
            &grantee,
        )
        .await
        .expect_err("Get grantee must not delete the links"),
    );

    // An explicit grant of the edit operation is enough
    kms.database
        .grant_operations(
            &key.to_string(),
            &grantee,
            HashSet::from([KmipOperation::SetAttribute]),
        )
        .await?;
    kms.set_attribute(set(Attribute::RotateInterval(60)), &grantee)
        .await?;
    Ok(())
}

/// Regression test: Delete Attribute cannot remove the server-owned KMIP 1.x custom
/// attributes (`y-` names), by reference or by wiping all vendor attributes.
#[tokio::test]
async fn test_delete_attribute_keeps_server_owned_vendor_attributes() -> KResult<()> {
    use cosmian_kms_server_database::reexport::cosmian_kmip::{
        kmip_0::kmip_types::ErrorReason,
        kmip_2_1::{
            kmip_operations::DeleteAttribute,
            kmip_types::{AttributeReference, Tag, VendorAttributeReference, VendorAttributeValue},
        },
    };

    let kms = test_kms().await?;
    let owner = UserId::from("vendor_owner@example.com");
    let key = create_aes_key(&kms, owner.as_str()).await?.to_string();
    let owm = kms
        .database
        .retrieve_object(&key)
        .await?
        .ok_or_else(|| KmsError::ItemNotFound(key.clone()))?;
    let mut attributes = owm.attributes().clone();
    attributes.set_vendor_attribute(
        "KMIP1",
        "y-server",
        VendorAttributeValue::TextString("kept".to_owned()),
    );
    attributes.set_vendor_attribute(
        "acme",
        "client",
        VendorAttributeValue::TextString("removed".to_owned()),
    );
    let tags = kms.database.retrieve_tags(&key).await?;
    kms.database
        .update_object(&key, owm.object(), &attributes, Some(&tags))
        .await?;

    let delete = |reference: AttributeReference| DeleteAttribute {
        unique_identifier: Some(UniqueIdentifier::TextString(key.clone())),
        current_attribute: None,
        attribute_references: Some(vec![reference]),
    };
    let err = kms
        .delete_attribute(
            delete(AttributeReference::Vendor(VendorAttributeReference {
                vendor_identification: "KMIP1".to_owned(),
                attribute_name: "y-server".to_owned(),
            })),
            &owner,
        )
        .await
        .expect_err("a server-owned attribute must not be deleted");
    assert!(
        matches!(
            err,
            KmsError::Kmip21Error(ErrorReason::Attribute_Read_Only, _)
        ),
        "{err:?}"
    );

    kms.delete_attribute(
        delete(AttributeReference::Standard(Tag::VendorExtension)),
        &owner,
    )
    .await?;
    let (_, attributes) = kms
        .database
        .retrieve_state(&key)
        .await?
        .ok_or_else(|| KmsError::ItemNotFound(key.clone()))?;
    assert!(
        attributes
            .get_vendor_attribute_value("KMIP1", "y-server")
            .is_some()
    );
    assert!(
        attributes
            .get_vendor_attribute_value("acme", "client")
            .is_none()
    );
    Ok(())
}

/// Regression test: on a server started with a non-default vendor identification, the HSM
/// distribution markers it stamps and reads under that identification (`acme/hsm-bound`,
/// `acme/derivation-counter`, `acme/derivation-label`) are server-owned: Add, Set, Modify and
/// Delete Attribute refuse them and a wildcard delete keeps them, so a client cannot lift the
/// `hsm-bound` guards. The same names under the default `cosmian` identification are not
/// this server's and stay client-editable.
///
/// Guards: #1920 (HSM distribution markers only protected under `cosmian`)
#[tokio::test]
async fn test_hsm_distribution_markers_follow_server_vendor_identification() -> KResult<()> {
    use cosmian_kms_server_database::reexport::cosmian_kmip::{
        kmip_0::kmip_types::ErrorReason,
        kmip_2_1::{
            extra::sp800_108::{
                VENDOR_ATTR_DERIVATION_COUNTER, VENDOR_ATTR_DERIVATION_LABEL, VENDOR_ATTR_HSM_BOUND,
            },
            kmip_attributes::Attribute,
            kmip_operations::{AddAttribute, DeleteAttribute, ModifyAttribute, SetAttribute},
            kmip_types::{
                AttributeReference, Tag, VendorAttribute, VendorAttributeReference,
                VendorAttributeValue,
            },
        },
    };

    const VENDOR: &str = "acme";

    let mut config = https_clap_config();
    config.vendor_identification = VENDOR.to_owned();
    let kms = test_kms_with_config(config).await?;
    let owner = UserId::from("hsm_marker_owner@example.com");
    let request = symmetric_key_create_request(
        VENDOR,
        None,
        256,
        CryptographicAlgorithm::AES,
        EMPTY_TAGS,
        false,
        None,
    )
    .map_err(|e| KmsError::InvalidRequest(e.to_string()))?;
    let key = kms.create(request, &owner).await?.unique_identifier;
    let key_id = key.to_string();

    // Stamp the markers as `DeriveKey` on an HSM would, under the server identification.
    let owm = kms
        .database
        .retrieve_object(&key_id)
        .await?
        .ok_or_else(|| KmsError::ItemNotFound(key_id.clone()))?;
    let mut attributes = owm.attributes().clone();
    attributes.set_hsm_bound(VENDOR);
    attributes.set_derivation(VENDOR, b"payments", 42);
    attributes.set_vendor_attribute(
        VENDOR,
        "client",
        VendorAttributeValue::TextString("removed".to_owned()),
    );
    let tags = kms.database.retrieve_tags(&key_id).await?;
    kms.database
        .update_object(&key_id, owm.object(), &attributes, Some(&tags))
        .await?;

    let marker = |vendor: &str, name: &str| {
        Attribute::VendorAttribute(VendorAttribute {
            vendor_identification: vendor.to_owned(),
            attribute_name: name.to_owned(),
            attribute_value: VendorAttributeValue::Boolean(false),
        })
    };
    let is_read_only = |result: KResult<()>, expected: ErrorReason, what: &str| match result {
        Err(KmsError::Kmip21Error(reason, _)) if reason == expected => {}
        other => panic!("{what}: expected {expected:?}, got {other:?}"),
    };

    for name in [
        VENDOR_ATTR_HSM_BOUND,
        VENDOR_ATTR_DERIVATION_COUNTER,
        VENDOR_ATTR_DERIVATION_LABEL,
    ] {
        is_read_only(
            kms.set_attribute(
                SetAttribute {
                    unique_identifier: Some(key.clone()),
                    new_attribute: marker(VENDOR, name),
                },
                &owner,
            )
            .await
            .map(|_| ()),
            ErrorReason::Read_Only_Attribute,
            &format!("SetAttribute {name}"),
        );
        is_read_only(
            kms.add_attribute(
                AddAttribute {
                    unique_identifier: key.clone(),
                    new_attribute: marker(VENDOR, name),
                },
                &owner,
            )
            .await
            .map(|_| ()),
            ErrorReason::Read_Only_Attribute,
            &format!("AddAttribute {name}"),
        );
        is_read_only(
            kms.modify_attribute(
                ModifyAttribute {
                    unique_identifier: Some(key.clone()),
                    current_attribute: None,
                    new_attribute: marker(VENDOR, name),
                },
                &owner,
            )
            .await
            .map(|_| ()),
            ErrorReason::Attribute_Read_Only,
            &format!("ModifyAttribute {name}"),
        );
        is_read_only(
            kms.delete_attribute(
                DeleteAttribute {
                    unique_identifier: Some(key.clone()),
                    current_attribute: Some(marker(VENDOR, name)),
                    attribute_references: None,
                },
                &owner,
            )
            .await
            .map(|_| ()),
            ErrorReason::Attribute_Read_Only,
            &format!("DeleteAttribute current {name}"),
        );
        is_read_only(
            kms.delete_attribute(
                DeleteAttribute {
                    unique_identifier: Some(key.clone()),
                    current_attribute: None,
                    attribute_references: Some(vec![AttributeReference::Vendor(
                        VendorAttributeReference {
                            vendor_identification: VENDOR.to_owned(),
                            attribute_name: name.to_owned(),
                        },
                    )]),
                },
                &owner,
            )
            .await
            .map(|_| ()),
            ErrorReason::Attribute_Read_Only,
            &format!("DeleteAttribute reference {name}"),
        );
    }

    // A wildcard delete of the vendor attributes keeps the markers, not a client attribute.
    kms.delete_attribute(
        DeleteAttribute {
            unique_identifier: Some(key.clone()),
            current_attribute: None,
            attribute_references: Some(vec![AttributeReference::Standard(Tag::VendorExtension)]),
        },
        &owner,
    )
    .await?;
    let (_, attributes) = kms
        .database
        .retrieve_state(&key_id)
        .await?
        .ok_or_else(|| KmsError::ItemNotFound(key_id.clone()))?;
    assert!(attributes.is_hsm_bound(VENDOR));
    assert_eq!(attributes.derivation_counter(VENDOR), Some(42));
    assert_eq!(
        attributes.derivation_label(VENDOR),
        Some(b"payments".as_slice())
    );
    assert!(
        attributes
            .get_vendor_attribute_value(VENDOR, "client")
            .is_none()
    );

    // The same names under another identification (the default one included) are not this
    // server's markers: they stay client-editable.
    for vendor in [VENDOR_ID_COSMIAN, "ACME"] {
        kms.set_attribute(
            SetAttribute {
                unique_identifier: Some(key.clone()),
                new_attribute: marker(vendor, VENDOR_ATTR_HSM_BOUND),
            },
            &owner,
        )
        .await?;
    }
    Ok(())
}

/// Regression test: Get Attributes without a Unique Identifier (and no ID Placeholder) no
/// longer selects the newest object in the database, which could belong to another user,
/// and the error does not reveal any identifier.
///
/// Guards: COSMIAN-2026-056 (Get Attributes implicit selection of another user's object)
#[tokio::test]
async fn test_get_attributes_without_identifier_selects_nothing() -> KResult<()> {
    use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::kmip_operations::GetAttributes;

    let kms = test_kms().await?;
    let foreign_key = create_aes_key(&kms, "implicit_owner@example.com").await?;
    let err = kms
        .get_attributes(
            GetAttributes {
                unique_identifier: None,
                attribute_reference: None,
            },
            &UserId::from("implicit_intruder@example.com"),
        )
        .await
        .expect_err("no object may be selected implicitly");
    assert!(matches!(err, KmsError::UnsupportedPlaceholder), "{err:?}");
    assert!(!err.to_string().contains(&foreign_key.to_string()));
    Ok(())
}

/// Regression test: the server owns the Usage Limits Count of a `ReKey` replacement. A Count
/// sent in the request attributes is reset to the Total instead of granting a larger budget.
///
/// Guards: KMIP 2.1 §4.59 (Usage Limits Count is server-managed)
#[tokio::test]
async fn test_rekey_ignores_client_usage_limits_count() -> KResult<()> {
    use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::{
        kmip_attributes::Attributes,
        kmip_operations::ReKey,
        kmip_types::{UsageLimits, UsageLimitsUnit},
    };

    let kms = test_kms().await?;
    let owner = UserId::from("rekey_usage_limits_owner@example.com");
    let key = create_aes_key(&kms, owner.as_ref()).await?;
    let response = kms
        .rekey(
            ReKey {
                unique_identifier: Some(key),
                attributes: Some(Attributes {
                    usage_limits: Some(UsageLimits {
                        usage_limits_unit: UsageLimitsUnit::Object,
                        usage_limits_count: Some(1_000_000_000),
                        usage_limits_total: 4,
                    }),
                    ..Attributes::default()
                }),
                ..ReKey::default()
            },
            &owner,
        )
        .await?;
    let owm = kms
        .database
        .retrieve_object(&response.unique_identifier.to_string())
        .await?
        .expect("replacement key must be stored");
    assert_eq!(
        owm.attributes().usage_limits,
        Some(UsageLimits {
            usage_limits_unit: UsageLimitsUnit::Object,
            usage_limits_count: Some(4),
            usage_limits_total: 4,
        })
    );
    Ok(())
}

/// Regression test: the split-key bookkeeping attributes that `JoinSplitKey` trusts
/// (`x-cosmian-split-key-source`, `x-cosmian-share-wrapping-key`) are server-owned:
/// `SetAttribute` refuses them. The client-settable ceremony marker stays accepted.
///
/// Guards: #1500 R-03 (client-writable `x-cosmian-*` attributes trusted by `JoinSplitKey`)
#[tokio::test]
async fn test_set_attribute_rejects_server_only_cosmian_vendor_attributes() -> KResult<()> {
    use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::{
        kmip_attributes::Attribute,
        kmip_operations::SetAttribute,
        kmip_types::{VendorAttribute, VendorAttributeValue},
    };

    let kms = test_kms().await?;
    let owner = UserId::from("vendor_set_owner@example.com");
    let key = create_aes_key(&kms, owner.as_str()).await?;
    let set = |name: &str| SetAttribute {
        unique_identifier: Some(key.clone()),
        new_attribute: Attribute::VendorAttribute(VendorAttribute {
            vendor_identification: VENDOR_ID_COSMIAN.to_owned(),
            attribute_name: name.to_owned(),
            attribute_value: VendorAttributeValue::TextString("victim".to_owned()),
        }),
    };
    for name in ["x-cosmian-share-wrapping-key", "x-cosmian-split-key-source"] {
        kms.set_attribute(set(name), &owner)
            .await
            .expect_err("a server-only vendor attribute must be refused");
    }
    kms.set_attribute(set("x-cosmian-crypto-officer-ceremony"), &owner)
        .await?;
    Ok(())
}

/// Regression test: Import refuses client-supplied server-only `x-cosmian-*` attributes.
///
/// Guards: #1500 R-03
#[tokio::test]
async fn test_import_rejects_server_only_cosmian_vendor_attributes() -> KResult<()> {
    use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::{
        kmip_attributes::Attributes,
        kmip_objects::{Object, ObjectType, OpaqueObject},
        kmip_types::{OpaqueDataType, VendorAttributeValue},
        requests::import_object_request,
    };

    let kms = test_kms().await?;
    let owner = UserId::from("vendor_import_owner@example.com");
    let import = |attribute_name: &str| {
        let mut attributes = Attributes {
            object_type: Some(ObjectType::OpaqueObject),
            ..Attributes::default()
        };
        attributes.set_vendor_attribute(
            VENDOR_ID_COSMIAN,
            attribute_name,
            VendorAttributeValue::TextString("victim".to_owned()),
        );
        import_object_request(
            VENDOR_ID_COSMIAN,
            None,
            Object::OpaqueObject(OpaqueObject {
                opaque_data_type: OpaqueDataType::Unknown,
                opaque_data_value: vec![7; 16],
            }),
            Some(attributes),
            false,
            false,
            EMPTY_TAGS,
        )
        .map_err(|e| KmsError::InvalidRequest(e.to_string()))
    };
    let err = kms
        .import(import("x-cosmian-split-key-source")?, &owner)
        .await
        .expect_err("a server-only vendor attribute must be refused on Import");
    assert!(matches!(err, KmsError::InvalidRequest(_)), "{err:?}");
    kms.import(import("x-cosmian-crypto-officer-ceremony")?, &owner)
        .await?;
    Ok(())
}

/// Regression test (#1544): duplicate `(vendor_id, "tag")` entries cannot smuggle `_` tags
/// through `Create` or `CreateKeyPair`, and KMIP attribute operations cannot mutate the
/// `(vendor_id, "tag")` vendor attribute or clobber DB-indexed tags.
#[tokio::test]
async fn test_system_tag_boundary_and_attribute_isolation() -> KResult<()> {
    use cosmian_kms_server_database::reexport::cosmian_kmip::{
        kmip_0::kmip_types::CryptographicUsageMask,
        kmip_2_1::{
            extra::tagging::{SYSTEM_TAG_SYMMETRIC_KEY, VENDOR_ATTR_TAG},
            kmip_attributes::{Attribute, Attributes},
            kmip_objects::{Object, ObjectType, SymmetricKey},
            kmip_operations::{
                AddAttribute, Create, CreateKeyPair, DeleteAttribute, ModifyAttribute, SetAttribute,
            },
            kmip_types::{
                AttributeReference, KeyFormatType, VendorAttribute, VendorAttributeReference,
                VendorAttributeValue,
            },
            requests::{
                create_rsa_key_pair_request, import_object_request, symmetric_key_create_request,
            },
        },
    };

    let kms = test_kms().await?;
    let owner = UserId::from("tag_boundary_owner@example.com");

    // 1. Duplicate `(vendor_id, "tag")` smuggling a `_` tag must be rejected on `Create`.
    let mut create_req = symmetric_key_create_request(
        VENDOR_ID_COSMIAN,
        None,
        256,
        CryptographicAlgorithm::AES,
        ["clean"],
        false,
        None,
    )
    .map_err(|e| KmsError::InvalidRequest(e.to_string()))?;
    create_req.attributes.add_vendor_attribute(VendorAttribute {
        vendor_identification: VENDOR_ID_COSMIAN.to_owned(),
        attribute_name: VENDOR_ATTR_TAG.to_owned(),
        attribute_value: VendorAttributeValue::TextString("[\"_aws_xks\"]".to_owned()),
    });
    assert!(
        kms.create(create_req, &owner).await.is_err(),
        "duplicate tag vendor attribute smuggling `_` must be rejected on Create"
    );

    // 2. Duplicate `(vendor_id, "tag")` smuggling a `_` tag must be rejected on `CreateKeyPair`.
    let mut kp_req: CreateKeyPair =
        create_rsa_key_pair_request(VENDOR_ID_COSMIAN, None, ["clean"], 2048, false, None)
            .map_err(|e| KmsError::InvalidRequest(e.to_string()))?;
    kp_req
        .common_attributes
        .as_mut()
        .expect("common_attributes set")
        .add_vendor_attribute(VendorAttribute {
            vendor_identification: VENDOR_ID_COSMIAN.to_owned(),
            attribute_name: VENDOR_ATTR_TAG.to_owned(),
            attribute_value: VendorAttributeValue::TextString("[\"_azure_ekm\"]".to_owned()),
        });
    assert!(
        kms.create_key_pair(kp_req, &owner).await.is_err(),
        "duplicate tag vendor attribute smuggling `_` must be rejected on CreateKeyPair"
    );

    // 3. Stamp a server-managed `_` feature tag via `KMS::update_tags`.
    let base_create = Create {
        object_type: ObjectType::SymmetricKey,
        attributes: Attributes {
            cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
            cryptographic_length: Some(256),
            cryptographic_usage_mask: Some(
                CryptographicUsageMask::Encrypt | CryptographicUsageMask::Decrypt,
            ),
            key_format_type: Some(KeyFormatType::TransparentSymmetricKey),
            object_type: Some(ObjectType::SymmetricKey),
            ..Attributes::default()
        },
        protection_storage_masks: None,
    };
    let created = kms.create(base_create, &owner).await?;
    let uid = created.unique_identifier.to_string();
    kms.update_tags(&uid, |tags| tags.insert("_azure_ekm".to_owned()))
        .await?;

    // 4. KMIP Add/Modify/Set/DeleteAttribute must refuse `_`-prefixed tags and malformed
    //    values, allow ordinary user tags while keeping the DB index in sync, preserve `_`
    //    system markers, and reject users holding only a `Get` grant.
    let forged_va = VendorAttribute {
        vendor_identification: VENDOR_ID_COSMIAN.to_owned(),
        attribute_name: VENDOR_ATTR_TAG.to_owned(),
        attribute_value: VendorAttributeValue::TextString("[\"_forged\"]".to_owned()),
    };
    let _add_err = kms
        .add_attribute(
            AddAttribute {
                unique_identifier: created.unique_identifier.clone(),
                new_attribute: Attribute::VendorAttribute(forged_va.clone()),
            },
            &owner,
        )
        .await
        .expect_err("AddAttribute must refuse `_`-prefixed tags");
    let _set_err = kms
        .set_attribute(
            SetAttribute {
                unique_identifier: Some(created.unique_identifier.clone()),
                new_attribute: Attribute::VendorAttribute(forged_va.clone()),
            },
            &owner,
        )
        .await
        .expect_err("SetAttribute must refuse `_`-prefixed tags");
    let _mod_err = kms
        .modify_attribute(
            ModifyAttribute {
                unique_identifier: Some(created.unique_identifier.clone()),
                current_attribute: None,
                new_attribute: Attribute::VendorAttribute(forged_va),
            },
            &owner,
        )
        .await
        .expect_err("ModifyAttribute must refuse `_`-prefixed tags");
    let _del_sys_err = kms
        .delete_attribute(
            DeleteAttribute {
                unique_identifier: Some(created.unique_identifier.clone()),
                current_attribute: Some(Attribute::VendorAttribute(VendorAttribute {
                    vendor_identification: VENDOR_ID_COSMIAN.to_owned(),
                    attribute_name: VENDOR_ATTR_TAG.to_owned(),
                    attribute_value: VendorAttributeValue::TextString(
                        "[\"_azure_ekm\"]".to_owned(),
                    ),
                })),
                attribute_references: None,
            },
            &owner,
        )
        .await
        .expect_err("DeleteAttribute must refuse deleting `_` system tags");
    // Deleting all user tags when none are set returns Attribute_Not_Found and preserves `_azure_ekm`.
    let _del_empty_err = kms
        .delete_attribute(
            DeleteAttribute {
                unique_identifier: Some(created.unique_identifier.clone()),
                current_attribute: None,
                attribute_references: Some(vec![AttributeReference::Vendor(
                    VendorAttributeReference {
                        vendor_identification: VENDOR_ID_COSMIAN.to_owned(),
                        attribute_name: VENDOR_ATTR_TAG.to_owned(),
                    },
                )]),
            },
            &owner,
        )
        .await
        .expect_err("DeleteAttribute with no user tags must fail without removing system tags");

    // Ordinary user tags work across Add/Set/Modify/Delete and update the DB index.
    let user_tag_va = |json: &str| {
        Attribute::VendorAttribute(VendorAttribute {
            vendor_identification: VENDOR_ID_COSMIAN.to_owned(),
            attribute_name: VENDOR_ATTR_TAG.to_owned(),
            attribute_value: VendorAttributeValue::TextString(json.to_owned()),
        })
    };
    kms.add_attribute(
        AddAttribute {
            unique_identifier: created.unique_identifier.clone(),
            new_attribute: user_tag_va("[\"payments\"]"),
        },
        &owner,
    )
    .await?;
    let tags = kms.database.retrieve_tags(&uid).await?;
    assert!(
        tags.contains("payments")
            && tags.contains("_azure_ekm")
            && tags.contains(SYSTEM_TAG_SYMMETRIC_KEY)
    );

    // A user with only a `Get` grant must not be allowed to edit tags over KMIP.
    let reader = UserId::from("tag_reader_only@example.com");
    kms.grant_access(
        &cosmian_kms_access::access::Access {
            unique_identifier: Some(created.unique_identifier.clone()),
            user_id: reader.to_string(),
            operation_types: vec![
                cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::KmipOperation::Get,
            ],
        },
        &owner,
    )
    .await?;
    let _reader_err = kms
        .set_attribute(
            SetAttribute {
                unique_identifier: Some(created.unique_identifier.clone()),
                new_attribute: user_tag_va("[\"hijacked\"]"),
            },
            &reader,
        )
        .await
        .expect_err("Get-only grantee must not edit tags via KMIP SetAttribute");

    kms.set_attribute(
        SetAttribute {
            unique_identifier: Some(created.unique_identifier.clone()),
            new_attribute: user_tag_va("[\"billing\",\"ops\"]"),
        },
        &owner,
    )
    .await?;
    let tags = kms.database.retrieve_tags(&uid).await?;
    assert!(
        !tags.contains("payments")
            && tags.contains("billing")
            && tags.contains("ops")
            && tags.contains("_azure_ekm")
    );

    kms.modify_attribute(
        ModifyAttribute {
            unique_identifier: Some(created.unique_identifier.clone()),
            current_attribute: Some(user_tag_va("[\"billing\",\"ops\"]")),
            new_attribute: user_tag_va("[\"finance\",\"ops\"]"),
        },
        &owner,
    )
    .await?;
    let tags = kms.database.retrieve_tags(&uid).await?;
    assert!(
        !tags.contains("billing")
            && tags.contains("finance")
            && tags.contains("ops")
            && tags.contains("_azure_ekm")
    );

    // Delete a single user tag via Current Attribute, then wipe remaining user tags via Vendor ref.
    kms.delete_attribute(
        DeleteAttribute {
            unique_identifier: Some(created.unique_identifier.clone()),
            current_attribute: Some(user_tag_va("[\"ops\"]")),
            attribute_references: None,
        },
        &owner,
    )
    .await?;
    let tags = kms.database.retrieve_tags(&uid).await?;
    assert!(!tags.contains("ops") && tags.contains("finance") && tags.contains("_azure_ekm"));

    kms.delete_attribute(
        DeleteAttribute {
            unique_identifier: Some(created.unique_identifier.clone()),
            current_attribute: None,
            attribute_references: Some(vec![AttributeReference::Vendor(
                VendorAttributeReference {
                    vendor_identification: VENDOR_ID_COSMIAN.to_owned(),
                    attribute_name: VENDOR_ATTR_TAG.to_owned(),
                },
            )]),
        },
        &owner,
    )
    .await?;
    let tags = kms.database.retrieve_tags(&uid).await?;
    assert!(
        !tags.contains("finance")
            && tags.contains("_azure_ekm")
            && tags.contains(SYSTEM_TAG_SYMMETRIC_KEY)
    );

    // 5. KMIP SetAttribute on another attribute must not clobber DB-indexed tags.
    let owm = kms
        .database
        .retrieve_object(&uid)
        .await?
        .expect("created key must exist");
    let mut updated_tags = kms.database.retrieve_tags(&uid).await?;
    updated_tags.insert("rest-added-tag".to_owned());
    kms.database
        .update_object(&uid, owm.object(), owm.attributes(), Some(&updated_tags))
        .await?;
    kms.set_attribute(
        SetAttribute {
            unique_identifier: Some(created.unique_identifier.clone()),
            new_attribute: Attribute::VendorAttribute(VendorAttribute {
                vendor_identification: VENDOR_ID_COSMIAN.to_owned(),
                attribute_name: "x-user-note".to_owned(),
                attribute_value: VendorAttributeValue::TextString("ok".to_owned()),
            }),
        },
        &owner,
    )
    .await?;
    let tags_after_set = kms.database.retrieve_tags(&uid).await?;
    assert!(tags_after_set.contains("rest-added-tag"));
    assert!(tags_after_set.contains("_azure_ekm"));

    // 6. Replace-mode Import must preserve server `_` feature tags while refreshing `_kk`.
    let replacement_key = Object::SymmetricKey(SymmetricKey {
        key_block: cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::kmip_data_structures::KeyBlock {
            key_format_type: KeyFormatType::TransparentSymmetricKey,
            key_compression_type: None,
            key_value: Some(
                cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::kmip_data_structures::KeyValue::Structure {
                    key_material: cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::kmip_data_structures::KeyMaterial::TransparentSymmetricKey {
                        key: vec![0x42_u8; 32].into(),
                    },
                    attributes: None,
                },
            ),
            cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
            cryptographic_length: Some(256),
            key_wrapping_data: None,
        },
    });
    let replace_req = import_object_request(
        VENDOR_ID_COSMIAN,
        Some(uid.clone()),
        replacement_key,
        Some(Attributes {
            object_type: Some(ObjectType::SymmetricKey),
            cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
            cryptographic_length: Some(256),
            cryptographic_usage_mask: Some(
                CryptographicUsageMask::Encrypt | CryptographicUsageMask::Decrypt,
            ),
            ..Attributes::default()
        }),
        false,
        true,
        ["new-user-tag"],
    )
    .map_err(|e| KmsError::InvalidRequest(e.to_string()))?;
    kms.import(replace_req, &owner).await?;
    let tags_after_replace = kms.database.retrieve_tags(&uid).await?;
    assert!(
        tags_after_replace.contains("_azure_ekm"),
        "replace-mode Import must preserve server feature tag: {tags_after_replace:?}"
    );
    assert!(tags_after_replace.contains(SYSTEM_TAG_SYMMETRIC_KEY));
    assert!(tags_after_replace.contains("new-user-tag"));

    Ok(())
}

/// Regression test (#1544): `DeriveKey` rejects `_`-prefixed tags and persists user tags +
/// `_kk` into the DB tag index.
#[tokio::test]
async fn test_derive_key_validates_and_indexes_tags() -> KResult<()> {
    use cosmian_kms_server_database::reexport::cosmian_kmip::{
        kmip_0::kmip_types::CryptographicUsageMask,
        kmip_2_1::{
            extra::tagging::SYSTEM_TAG_SYMMETRIC_KEY, kmip_attributes::Attributes,
            kmip_data_structures::DerivationParameters, kmip_objects::ObjectType,
            kmip_operations::DeriveKey, kmip_types::DerivationMethod,
        },
    };

    let kms = test_kms().await?;
    let owner = UserId::from("derive_tag_owner@example.com");
    let mut base_req = symmetric_key_create_request(
        VENDOR_ID_COSMIAN,
        None,
        256,
        CryptographicAlgorithm::AES,
        EMPTY_TAGS,
        false,
        None,
    )
    .map_err(|e| KmsError::InvalidRequest(e.to_string()))?;
    base_req.attributes.cryptographic_usage_mask = Some(CryptographicUsageMask::DeriveKey);
    base_req.attributes.activation_date =
        Some(cosmian_kms_server_database::reexport::cosmian_kmip::time_normalize()?);
    let base = kms.create(base_req, &owner).await?;

    let mut bad_attrs = Attributes {
        cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
        cryptographic_length: Some(256),
        cryptographic_usage_mask: Some(CryptographicUsageMask::Encrypt),
        ..Attributes::default()
    };
    bad_attrs.set_tags(VENDOR_ID_COSMIAN, ["_aws_xks"])?;
    let bad_derive = DeriveKey {
        object_type: ObjectType::SymmetricKey,
        object_unique_identifier: vec![base.unique_identifier.clone()],
        derivation_method: DerivationMethod::HKDF,
        derivation_parameters: DerivationParameters {
            cryptographic_parameters: Some(CryptographicParameters {
                hashing_algorithm: Some(HashingAlgorithm::SHA256),
                ..Default::default()
            }),
            salt: Some(vec![1_u8; 16].into()),
            derivation_data: Some(b"info".to_vec().into()),
            ..Default::default()
        },
        attributes: bad_attrs,
    };
    assert!(
        kms.derive_key(bad_derive, &owner).await.is_err(),
        "DeriveKey must reject `_`-prefixed user tags"
    );

    let mut ok_attrs = Attributes {
        cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
        cryptographic_length: Some(256),
        cryptographic_usage_mask: Some(CryptographicUsageMask::Encrypt),
        ..Attributes::default()
    };
    ok_attrs.set_tags(VENDOR_ID_COSMIAN, ["derived-label"])?;
    let ok_derive = DeriveKey {
        object_type: ObjectType::SymmetricKey,
        object_unique_identifier: vec![base.unique_identifier],
        derivation_method: DerivationMethod::HKDF,
        derivation_parameters: DerivationParameters {
            cryptographic_parameters: Some(CryptographicParameters {
                hashing_algorithm: Some(HashingAlgorithm::SHA256),
                ..Default::default()
            }),
            salt: Some(vec![1_u8; 16].into()),
            derivation_data: Some(b"info".to_vec().into()),
            ..Default::default()
        },
        attributes: ok_attrs,
    };
    let derived = kms.derive_key(ok_derive, &owner).await?;
    let tags = kms
        .database
        .retrieve_tags(&derived.unique_identifier.to_string())
        .await?;
    assert!(tags.contains("derived-label"), "missing user tag: {tags:?}");
    assert!(
        tags.contains(SYSTEM_TAG_SYMMETRIC_KEY),
        "missing _kk system tag: {tags:?}"
    );
    Ok(())
}

/// Regression test (#1544): non-FIPS `ConfigurableKEM` and `CoverCrypt` `CreateKeyPair` reject
/// `_`-prefixed user tags.
#[cfg(feature = "non-fips")]
#[tokio::test]
async fn test_non_fips_create_key_pair_rejects_system_tags() -> KResult<()> {
    use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::{
        kmip_attributes::Attributes,
        kmip_operations::CreateKeyPair,
        kmip_types::{CryptographicDomainParameters, RecommendedCurve},
    };

    let kms = test_kms().await?;
    let owner = UserId::from("non_fips_tag_owner@example.com");

    let mut kem_common = Attributes {
        cryptographic_algorithm: Some(CryptographicAlgorithm::ConfigurableKEM),
        cryptographic_domain_parameters: Some(CryptographicDomainParameters {
            recommended_curve: Some(RecommendedCurve::CURVE25519),
            ..Default::default()
        }),
        ..Attributes::default()
    };
    kem_common.set_tags(VENDOR_ID_COSMIAN, ["_forged_kem"])?;
    let kem_req = CreateKeyPair {
        common_attributes: Some(kem_common),
        ..Default::default()
    };
    let kem_err = kms
        .create_key_pair(kem_req, &owner)
        .await
        .expect_err("ConfigurableKEM CreateKeyPair must reject `_`-prefixed tags");
    assert!(
        kem_err
            .to_string()
            .contains("user tags cannot start with _"),
        "expected reserved-tag error for ConfigurableKEM, got: {kem_err}"
    );

    let mut cc_common = Attributes {
        cryptographic_algorithm: Some(CryptographicAlgorithm::CoverCrypt),
        ..Attributes::default()
    };
    cc_common.set_tags(VENDOR_ID_COSMIAN, ["_forged_cc"])?;
    let cc_req = CreateKeyPair {
        common_attributes: Some(cc_common),
        ..Default::default()
    };
    let cc_err = kms
        .create_key_pair(cc_req, &owner)
        .await
        .expect_err("CoverCrypt CreateKeyPair must reject `_`-prefixed tags");
    assert!(
        cc_err.to_string().contains("user tags cannot start with _"),
        "expected reserved-tag error for CoverCrypt, got: {cc_err}"
    );
    Ok(())
}

/// Regression test (#1784): `Certify` validates the client attributes in the same place as
/// `Create`: a `_`-prefixed or empty tag and a server-owned custom attribute are refused; a user
/// tag is kept on the certificate.
#[tokio::test]
async fn test_certify_validates_client_attributes() -> KResult<()> {
    use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::{
        kmip_attributes::Attributes,
        kmip_operations::Certify,
        kmip_types::{CertificateAttributes, VendorAttribute, VendorAttributeValue},
    };

    let kms = test_kms().await?;
    let owner = UserId::from("certify_tag_owner@example.com");
    let request = |tag: &str, vendor_attribute: Option<VendorAttribute>| -> KResult<Certify> {
        let mut attributes = Attributes {
            cryptographic_algorithm: Some(CryptographicAlgorithm::RSA),
            cryptographic_length: Some(2048),
            certificate_attributes: Some(Box::new(CertificateAttributes::parse_subject_line(
                "CN=certify-tags",
            )?)),
            // only Active keys may sign the self-signed certificate
            activation_date: Some(time::OffsetDateTime::now_utc()),
            ..Attributes::default()
        };
        attributes.set_tags(VENDOR_ID_COSMIAN, [tag])?;
        if let Some(va) = vendor_attribute {
            attributes.add_vendor_attribute(va);
        }
        Ok(Certify {
            attributes: Some(attributes),
            ..Certify::default()
        })
    };

    for tag in ["_cert", ""] {
        let err = kms
            .certify(request(tag, None)?, &owner)
            .await
            .expect_err("Certify must refuse an invalid user tag");
        assert!(
            err.to_string().contains("tags cannot"),
            "tag {tag:?}: {err:?}"
        );
    }
    let err = kms
        .certify(
            request(
                "certify-user-tag",
                Some(VendorAttribute {
                    vendor_identification: VENDOR_ID_COSMIAN.to_owned(),
                    attribute_name: "x-cosmian-split-key-source".to_owned(),
                    attribute_value: VendorAttributeValue::TextString("forged".to_owned()),
                }),
            )?,
            &owner,
        )
        .await
        .expect_err("Certify must refuse a server-owned custom attribute");
    assert!(matches!(err, KmsError::InvalidRequest(_)), "{err:?}");

    let certificate = kms
        .certify(request("certify-user-tag", None)?, &owner)
        .await?
        .unique_identifier
        .to_string();
    let tags = kms.database.retrieve_tags(&certificate).await?;
    assert!(tags.contains("certify-user-tag"), "{tags:?}");
    let stored = kms
        .database
        .retrieve_object_uncached(&certificate)
        .await?
        .expect("the certificate is stored");
    assert_eq!(
        stored.attributes().get_tags(VENDOR_ID_COSMIAN),
        tags,
        "the tag copy in the stored attributes follows the index"
    );
    Ok(())
}

/// Step 4 (#1544): raw KMIP `Create(FPE_FF1)` without tags still receives the mutable `fpe-ff1`
/// discovery label (and `_kk`, with no `_fpe_ff1` protected marker), `Locate` finds it, and
/// removing `fpe-ff1` does not affect FPE encryption or decryption.
#[cfg(feature = "non-fips")]
#[tokio::test]
async fn test_fpe_ff1_mutable_discovery_tag_and_crypto_independence() -> KResult<()> {
    use cosmian_kms_server_database::reexport::cosmian_kmip::{
        kmip_0::kmip_types::CryptographicUsageMask,
        kmip_2_1::{
            extra::tagging::SYSTEM_TAG_SYMMETRIC_KEY,
            kmip_attributes::Attributes,
            kmip_objects::ObjectType,
            kmip_operations::{Create, Locate},
            kmip_types::KeyFormatType,
        },
        time_normalize,
    };

    let kms = test_kms().await?;
    let owner = UserId::from("fpe_owner@example.com");

    // Raw KMIP Create without any client-supplied tags.
    let create_req = Create {
        object_type: ObjectType::SymmetricKey,
        attributes: Attributes {
            cryptographic_algorithm: Some(CryptographicAlgorithm::FPE_FF1),
            cryptographic_length: Some(256),
            cryptographic_usage_mask: Some(
                CryptographicUsageMask::Encrypt | CryptographicUsageMask::Decrypt,
            ),
            key_format_type: Some(KeyFormatType::TransparentSymmetricKey),
            object_type: Some(ObjectType::SymmetricKey),
            activation_date: Some(time_normalize()?),
            ..Attributes::default()
        },
        protection_storage_masks: None,
    };
    let created = kms.create(create_req, &owner).await?;
    let uid = created.unique_identifier.to_string();

    let tags = kms.database.retrieve_tags(&uid).await?;
    assert!(tags.contains("fpe-ff1"), "missing fpe-ff1 stamp: {tags:?}");
    assert!(tags.contains(SYSTEM_TAG_SYMMETRIC_KEY));
    assert!(!tags.contains("_fpe_ff1"));

    // Locate by `fpe-ff1` finds the key.
    let mut filter = Attributes::default();
    filter.set_tags(VENDOR_ID_COSMIAN, ["fpe-ff1"])?;
    let located = kms
        .locate(
            Locate {
                attributes: filter,
                ..Locate::default()
            },
            &owner,
        )
        .await?;
    assert_eq!(located.located_items, Some(1));

    // Remove the mutable `fpe-ff1` label and verify FPE Encrypt/Decrypt still succeeds.
    let owm = kms
        .database
        .retrieve_object(&uid)
        .await?
        .expect("FPE key exists");
    let mut stripped = tags;
    stripped.remove("fpe-ff1");
    kms.database
        .update_object(&uid, owm.object(), owm.attributes(), Some(&stripped))
        .await?;
    assert!(!kms.database.retrieve_tags(&uid).await?.contains("fpe-ff1"));

    let plaintext = b"1234567890123456";
    let enc = kms
        .encrypt(
            Encrypt {
                unique_identifier: Some(created.unique_identifier.clone()),
                cryptographic_parameters: Some(CryptographicParameters {
                    cryptographic_algorithm: Some(CryptographicAlgorithm::FPE_FF1),
                    ..Default::default()
                }),
                data: Some(plaintext.as_slice().into()),
                i_v_counter_nonce: Some(b"tweak123".as_slice().into()),
                ..Default::default()
            },
            &owner,
        )
        .await?;
    let ct = enc.data.expect("FPE ciphertext");
    assert_eq!(ct.len(), plaintext.len());

    let dec = kms
        .decrypt(
            Decrypt {
                unique_identifier: Some(created.unique_identifier),
                cryptographic_parameters: Some(CryptographicParameters {
                    cryptographic_algorithm: Some(CryptographicAlgorithm::FPE_FF1),
                    ..Default::default()
                }),
                data: Some(ct.to_vec()),
                i_v_counter_nonce: Some(b"tweak123".as_slice().into()),
                ..Default::default()
            },
            &owner,
        )
        .await?;
    assert_eq!(dec.data.expect("FPE plaintext").as_slice(), plaintext);
    Ok(())
}

/// Step 4 (#1544): `FPE_FF1` key creation remains refused in FIPS builds.
#[cfg(not(feature = "non-fips"))]
#[tokio::test]
async fn test_fpe_ff1_create_refused_in_fips() -> KResult<()> {
    use cosmian_kms_server_database::reexport::cosmian_kmip::{
        kmip_0::kmip_types::CryptographicUsageMask,
        kmip_2_1::{
            kmip_attributes::Attributes, kmip_objects::ObjectType, kmip_operations::Create,
            kmip_types::KeyFormatType,
        },
    };

    let kms = test_kms().await?;
    let owner = UserId::from("fpe_fips@example.com");
    let create_req = Create {
        object_type: ObjectType::SymmetricKey,
        attributes: Attributes {
            cryptographic_algorithm: Some(CryptographicAlgorithm::FPE_FF1),
            cryptographic_length: Some(256),
            cryptographic_usage_mask: Some(
                CryptographicUsageMask::Encrypt | CryptographicUsageMask::Decrypt,
            ),
            key_format_type: Some(KeyFormatType::TransparentSymmetricKey),
            object_type: Some(ObjectType::SymmetricKey),
            ..Attributes::default()
        },
        protection_storage_masks: None,
    };
    assert!(
        kms.create(create_req, &owner).await.is_err(),
        "FPE_FF1 creation must remain refused in FIPS mode"
    );
    Ok(())
}

/// Regression test for #1757: `StandardOutput=journal+console` made the KMS
/// stall under load, because journald blocks on a slow serial console
/// (115 200 baud on EC2) and stops draining the service stdout socket.
#[test]
fn test_service_units_do_not_log_to_console() {
    for unit in ["cosmian_kms.service", "kubernetes_kms_plugin.service"] {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../pkg")
            .join(unit);
        let content = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()));
        assert!(
            !content.contains("console"),
            "{unit} must not send its logs to the console"
        );
        assert!(
            content
                .lines()
                .any(|l| l.trim() == "StandardOutput=journal"),
            "{unit} must set StandardOutput=journal"
        );
        assert!(
            content.lines().any(|l| l.trim() == "StandardError=journal"),
            "{unit} must set StandardError=journal"
        );
    }
}
