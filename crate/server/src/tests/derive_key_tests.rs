#[cfg(feature = "non-fips")]
use std::collections::HashSet;
#[cfg(feature = "non-fips")]
use std::sync::Arc;

use cosmian_kms_access::access::Access;
#[cfg(feature = "non-fips")]
use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_0::kmip_types::PaddingMethod;
use cosmian_kms_server_database::reexport::cosmian_kmip::{
    kmip_0::kmip_types::{BlockCipherMode, CryptographicUsageMask, ErrorReason, HashingAlgorithm},
    kmip_2_1::{
        KmipOperation,
        extra::tagging::{EMPTY_TAGS, VENDOR_ID_COSMIAN},
        kmip_attributes::Attributes,
        kmip_data_structures::{DerivationParameters, KeyMaterial, KeyValue},
        kmip_objects::{Object, ObjectType, SymmetricKey},
        kmip_operations::{Create, DeriveKey, Get},
        kmip_types::{
            CryptographicAlgorithm, CryptographicParameters, DerivationMethod, KeyFormatType,
            LinkType, UniqueIdentifier, UsageLimits, UsageLimitsUnit,
        },
        requests::{
            create_derivation_object_request, create_symmetric_key_kmip_object,
            import_object_request,
        },
    },
};
#[cfg(feature = "non-fips")]
use cosmian_kms_server_database::reexport::{
    cosmian_kmip::{
        kmip_0::kmip_types::{RevocationReason, RevocationReasonCode},
        kmip_2_1::{
            kmip_data_structures::KeyBlock,
            kmip_objects::{PublicKey, SecretData},
            kmip_operations::{Activate, CreateKeyPair, Decrypt, Destroy, Encrypt, Import, Revoke},
            kmip_types::{CryptographicDomainParameters, RecommendedCurve},
            requests::{EcKeyUsage, create_ec_key_pair_request},
        },
        time_normalize,
    },
    cosmian_kms_crypto::crypto::elliptic_curves::operation::{to_ec_private_key, to_ec_public_key},
};
#[cfg(feature = "non-fips")]
use zeroize::Zeroizing;

use crate::{
    core::KMS,
    error::KmsError,
    middlewares::UserId,
    result::KResult,
    tests::test_utils::{
        assert_stored_wrapped_by_kek, https_clap_config, test_kms, test_kms_with_config,
        test_kms_with_kek, unwrapped_key_bytes,
    },
};

/// Helper function to create a symmetric key for testing `DeriveKey` operations
fn create_base_symmetric_key_request() -> Create {
    create_derivation_object_request(ObjectType::SymmetricKey)
        .expect("Failed to create base symmetric key request")
}

/// Helper function to create a secret data object for testing `DeriveKey` operations
fn create_base_secret_data_request() -> Create {
    create_derivation_object_request(ObjectType::SecretData)
        .expect("Failed to create base secret data request")
}

/// Test PBKDF2 key derivation with default parameters
#[tokio::test]
async fn test_derive_key_pbkdf2_default() -> KResult<()> {
    let kms = test_kms().await?;
    let owner = UserId::from("test_user");

    // Create a base symmetric key
    let create_request = create_base_symmetric_key_request();
    let create_response = kms.create(create_request, &owner).await?;
    let base_key_id = create_response.unique_identifier;

    // Create DeriveKey request with PBKDF2
    let derive_request = DeriveKey::new_single_base(
        ObjectType::SymmetricKey,
        base_key_id.clone(),
        DerivationMethod::PBKDF2,
        DerivationParameters {
            cryptographic_parameters: Some(CryptographicParameters {
                hashing_algorithm: Some(HashingAlgorithm::SHA256),
                ..CryptographicParameters::default()
            }),
            initialization_vector: None,
            derivation_data: Some(b"test derivation data".to_vec().into()),
            salt: Some(b"test salt 16 byte".to_vec().into()),
            iteration_count: Some(100_000), // Lower than default for faster testing
        },
        Attributes {
            cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
            cryptographic_length: Some(128), // Derive a 128-bit key
            cryptographic_usage_mask: Some(
                CryptographicUsageMask::Encrypt | CryptographicUsageMask::Decrypt,
            ),
            key_format_type: Some(KeyFormatType::TransparentSymmetricKey),
            object_type: Some(ObjectType::SymmetricKey),
            ..Attributes::default()
        },
    );

    // Perform the derivation
    let derive_response = kms.derive_key(derive_request, &owner).await?;

    // Verify the response
    assert_ne!(derive_response.unique_identifier.to_string().len(), 0);

    // Retrieve the derived key to verify it was created correctly
    let get_request = Get {
        unique_identifier: Some(derive_response.unique_identifier.clone()),
        ..Default::default()
    };
    let get_response = kms.get(get_request, &owner).await?;

    // Verify the derived key properties
    match get_response.object {
        Object::SymmetricKey(SymmetricKey { key_block }) => {
            assert_eq!(key_block.key_format_type, KeyFormatType::Raw); // Will be converted to Raw on export
            assert_eq!(
                key_block.cryptographic_algorithm,
                Some(CryptographicAlgorithm::AES)
            );
            assert_eq!(key_block.cryptographic_length, Some(128));

            // Verify key material exists and has correct length
            match &key_block.key_value {
                Some(KeyValue::ByteString(key_bytes)) => {
                    assert_eq!(key_bytes.len(), 16); // 128 bits = 16 bytes
                }
                Some(KeyValue::Structure { key_material, .. }) => {
                    // Handle Structure format
                    match key_material {
                        KeyMaterial::TransparentSymmetricKey { key } => {
                            assert_eq!(key.len(), 16); // 128 bits = 16 bytes
                        }
                        KeyMaterial::ByteString(key_bytes) => {
                            assert_eq!(key_bytes.len(), 16); // 128 bits = 16 bytes
                        }
                        _ => panic!("Unexpected key material type"),
                    }
                }
                _ => panic!("Expected valid key value"),
            }
        }
        _ => panic!("Expected SymmetricKey object"),
    }

    Ok(())
}

/// Test PBKDF2 key derivation with different hash algorithms
#[tokio::test]
async fn test_derive_key_pbkdf2_different_hash_algorithms() -> KResult<()> {
    let kms = test_kms().await?;
    let owner = UserId::from("test_user");

    // Create a base symmetric key
    let create_request = create_base_symmetric_key_request();
    let create_response = kms.create(create_request, &owner).await?;
    let base_key_id = create_response.unique_identifier;

    let hash_algorithms = vec![
        HashingAlgorithm::SHA256,
        HashingAlgorithm::SHA384,
        HashingAlgorithm::SHA512,
    ];

    for hash_algorithm in hash_algorithms {
        let derive_request = DeriveKey::new_single_base(
            ObjectType::SymmetricKey,
            base_key_id.clone(),
            DerivationMethod::PBKDF2,
            DerivationParameters {
                cryptographic_parameters: Some(CryptographicParameters {
                    hashing_algorithm: Some(hash_algorithm),
                    ..CryptographicParameters::default()
                }),
                initialization_vector: None,
                derivation_data: Some(b"test derivation data".to_vec().into()),
                salt: Some(b"test salt 16 byte".to_vec().into()),
                iteration_count: Some(10_000), // Lower for faster testing
            },
            Attributes {
                cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
                cryptographic_length: Some(256),
                cryptographic_usage_mask: Some(
                    CryptographicUsageMask::Encrypt | CryptographicUsageMask::Decrypt,
                ),
                key_format_type: Some(KeyFormatType::TransparentSymmetricKey),
                object_type: Some(ObjectType::SymmetricKey),
                ..Attributes::default()
            },
        );

        let derive_response = kms.derive_key(derive_request, &owner).await?;
        assert_ne!(derive_response.unique_identifier.to_string().len(), 0);

        // Verify the derived key
        let get_request = Get {
            unique_identifier: Some(derive_response.unique_identifier),
            ..Default::default()
        };
        let get_response = kms.get(get_request, &owner).await?;

        match get_response.object {
            Object::SymmetricKey(SymmetricKey { key_block }) => {
                let key_bytes = key_block.key_bytes()?;
                assert_eq!(key_bytes.len(), 32); // 256 bits = 32 bytes
            }
            _ => panic!("Expected SymmetricKey object"),
        }
    }

    Ok(())
}

/// Test HKDF key derivation
#[tokio::test]
async fn test_derive_key_hkdf() -> KResult<()> {
    let kms = test_kms().await?;
    let owner = UserId::from("test_user");

    // Create a base symmetric key
    let create_request = create_base_symmetric_key_request();
    let create_response = kms.create(create_request, &owner).await?;
    let base_key_id = create_response.unique_identifier;

    // Create DeriveKey request with HKDF
    let derive_request = DeriveKey::new_single_base(
        ObjectType::SymmetricKey,
        base_key_id.clone(),
        DerivationMethod::HKDF,
        DerivationParameters {
            cryptographic_parameters: Some(CryptographicParameters {
                hashing_algorithm: Some(HashingAlgorithm::SHA256),
                ..CryptographicParameters::default()
            }),
            initialization_vector: None,
            derivation_data: Some(b"test info for HKDF".to_vec().into()),
            salt: Some(b"HKDF salt".to_vec().into()),
            iteration_count: None, // Not used for HKDF
        },
        Attributes {
            cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
            cryptographic_length: Some(192), // Derive a 192-bit key
            cryptographic_usage_mask: Some(
                CryptographicUsageMask::Encrypt | CryptographicUsageMask::Decrypt,
            ),
            key_format_type: Some(KeyFormatType::TransparentSymmetricKey),
            object_type: Some(ObjectType::SymmetricKey),
            ..Attributes::default()
        },
    );

    // Perform the derivation
    let derive_response = kms.derive_key(derive_request, &owner).await?;

    // Verify the response
    assert_ne!(derive_response.unique_identifier.to_string().len(), 0);

    // Retrieve the derived key to verify it was created correctly
    let get_request = Get {
        unique_identifier: Some(derive_response.unique_identifier),
        ..Default::default()
    };
    let get_response = kms.get(get_request, &owner).await?;

    // Verify the derived key properties
    match get_response.object {
        Object::SymmetricKey(SymmetricKey { key_block }) => {
            let key_bytes = key_block.key_bytes()?;
            assert_eq!(key_bytes.len(), 24); // 192 bits = 24 bytes
        }
        _ => panic!("Expected SymmetricKey object"),
    }

    Ok(())
}

/// Regression: the server owns the Usage Limits Count of a derived key. A client Count far
/// above the Total is reset to the Total in both the stored metadata and the key block.
#[tokio::test]
async fn test_derive_key_resets_client_usage_limits_count() -> KResult<()> {
    let kms = test_kms().await?;
    let owner = UserId::from("usage_limits_owner");
    let base_key_id = kms
        .create(create_base_symmetric_key_request(), &owner)
        .await?
        .unique_identifier;

    let derive_request = DeriveKey::new_single_base(
        ObjectType::SymmetricKey,
        base_key_id,
        DerivationMethod::HKDF,
        DerivationParameters {
            cryptographic_parameters: Some(CryptographicParameters {
                hashing_algorithm: Some(HashingAlgorithm::SHA256),
                ..CryptographicParameters::default()
            }),
            initialization_vector: None,
            derivation_data: Some(b"usage limits info".to_vec().into()),
            salt: Some(b"HKDF salt".to_vec().into()),
            iteration_count: None,
        },
        Attributes {
            cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
            cryptographic_length: Some(256),
            cryptographic_usage_mask: Some(
                CryptographicUsageMask::Encrypt | CryptographicUsageMask::Decrypt,
            ),
            key_format_type: Some(KeyFormatType::TransparentSymmetricKey),
            object_type: Some(ObjectType::SymmetricKey),
            usage_limits: Some(UsageLimits {
                usage_limits_unit: UsageLimitsUnit::Object,
                usage_limits_count: Some(1_000_000_000),
                usage_limits_total: 4,
            }),
            ..Attributes::default()
        },
    );
    let uid = kms
        .derive_key(derive_request, &owner)
        .await?
        .unique_identifier
        .to_string();

    let owm = kms
        .database
        .retrieve_object(&uid)
        .await?
        .expect("derived key must be stored");
    let expected = Some(UsageLimits {
        usage_limits_unit: UsageLimitsUnit::Object,
        usage_limits_count: Some(4),
        usage_limits_total: 4,
    });
    assert_eq!(owm.attributes().usage_limits, expected, "stored metadata");
    assert_eq!(
        owm.object().attributes()?.usage_limits,
        expected,
        "key-block attributes"
    );
    Ok(())
}

/// Test deriving from `SecretData` object
#[tokio::test]
async fn test_derive_key_from_secret_data() -> KResult<()> {
    let kms = test_kms().await?;
    let owner = UserId::from("test_user");

    // Create a base secret data object
    let create_request = create_base_secret_data_request();
    let create_response = kms.create(create_request, &owner).await?;
    let base_secret_id = create_response.unique_identifier;

    // Create DeriveKey request using the secret data as base
    let derive_request = DeriveKey::new_single_base(
        ObjectType::SymmetricKey,
        base_secret_id,
        DerivationMethod::PBKDF2,
        DerivationParameters {
            cryptographic_parameters: Some(CryptographicParameters {
                hashing_algorithm: Some(HashingAlgorithm::SHA256),
                ..CryptographicParameters::default()
            }),
            initialization_vector: None,
            derivation_data: Some(b"secret data derivation".to_vec().into()),
            salt: Some(b"secret salt 16 byte".to_vec().into()),
            iteration_count: Some(50_000),
        },
        Attributes {
            cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
            cryptographic_length: Some(256),
            cryptographic_usage_mask: Some(
                CryptographicUsageMask::Encrypt | CryptographicUsageMask::Decrypt,
            ),
            key_format_type: Some(KeyFormatType::TransparentSymmetricKey),
            object_type: Some(ObjectType::SymmetricKey),
            ..Attributes::default()
        },
    );

    // Perform the derivation
    let derive_response = kms.derive_key(derive_request, &owner).await?;
    assert_ne!(derive_response.unique_identifier.to_string().len(), 0);
    Ok(())
}

/// Test error cases for `DeriveKey` operation
#[tokio::test]
async fn test_derive_key_error_cases() -> KResult<()> {
    let kms = test_kms().await?;
    let owner = UserId::from("test_user");

    // Create a base symmetric key WITHOUT DeriveKey usage mask
    let create_request = Create {
        object_type: ObjectType::SymmetricKey,
        attributes: Attributes {
            cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
            cryptographic_length: Some(256),
            cryptographic_usage_mask: Some(
                CryptographicUsageMask::Encrypt | CryptographicUsageMask::Decrypt,
                // Note: Missing DeriveKey usage mask
            ),
            // Whole seconds: a sub-second "now" is still in the future for the state check.
            activation_date: Some(
                cosmian_kms_server_database::reexport::cosmian_kmip::time_normalize()?,
            ),
            key_format_type: Some(KeyFormatType::TransparentSymmetricKey),
            object_type: Some(ObjectType::SymmetricKey),
            ..Attributes::default()
        },
        protection_storage_masks: None,
    };
    let create_response = kms.create(create_request, &owner).await?;
    let invalid_key_id = create_response.unique_identifier;

    // Test 1: Missing DeriveKey usage mask should fail
    let derive_request = DeriveKey::new_single_base(
        ObjectType::SymmetricKey,
        invalid_key_id,
        DerivationMethod::PBKDF2,
        DerivationParameters {
            cryptographic_parameters: Some(CryptographicParameters {
                hashing_algorithm: Some(HashingAlgorithm::SHA256),
                ..CryptographicParameters::default()
            }),
            initialization_vector: None,
            derivation_data: Some(b"test derivation data".to_vec().into()),
            salt: Some(b"test salt 16 byte".to_vec().into()),
            iteration_count: Some(100_000),
        },
        Attributes {
            cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
            cryptographic_length: Some(128),
            cryptographic_usage_mask: Some(
                CryptographicUsageMask::Encrypt | CryptographicUsageMask::Decrypt,
            ),
            key_format_type: Some(KeyFormatType::TransparentSymmetricKey),
            object_type: Some(ObjectType::SymmetricKey),
            ..Attributes::default()
        },
    );

    let result = kms.derive_key(derive_request, &owner).await;
    match result {
        Err(e) => assert!(e.to_string().contains("DeriveKey usage mask"), "{e}"),
        Ok(_) => panic!("expected error"),
    }

    Ok(())
}

/// KMIP 2.1 §4.57 / Table 207: only an Active base object can be used to derive a key.
#[tokio::test]
async fn test_derive_key_preactive_base() -> KResult<()> {
    let kms = test_kms().await?;
    let owner = UserId::from("test_user");

    // A base key with the DeriveKey usage mask but no Activation Date stays Pre-Active.
    let mut create_request = create_base_symmetric_key_request();
    create_request.attributes.activation_date = None;
    let base_key_id = kms.create(create_request, &owner).await?.unique_identifier;

    let derive_with = |method| {
        DeriveKey::new_single_base(
            ObjectType::SymmetricKey,
            base_key_id.clone(),
            method,
            DerivationParameters {
                salt: Some(b"test salt 16 byte".to_vec().into()),
                iteration_count: Some(1000),
                ..DerivationParameters::default()
            },
            Attributes {
                cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
                cryptographic_length: Some(128),
                object_type: Some(ObjectType::SymmetricKey),
                ..Attributes::default()
            },
        )
    };

    let err = kms
        .derive_key(derive_with(DerivationMethod::PBKDF2), &owner)
        .await
        .expect_err("a Pre-Active base key must be refused");
    assert!(
        matches!(
            err,
            KmsError::Kmip21Error(ErrorReason::Wrong_Key_Lifecycle_State, _)
        ),
        "unexpected error: {err}"
    );

    Ok(())
}

/// Known answers of the OASIS draft vectors TC-DERIVEKEY-1 (HASH) and TC-DERIVEKEY-2 (HMAC):
/// SHA-256 over the key, and HMAC-SHA-256 of `0102` under the key, truncated to 128 bits.
#[cfg(feature = "non-fips")]
#[tokio::test]
async fn test_derive_key_hash_and_hmac_known_answers() -> KResult<()> {
    let kms = test_kms().await?;
    let owner = UserId::from("test_user");
    let base = create_symmetric_key_kmip_object(
        VENDOR_ID_COSMIAN,
        &hex::decode("00112233445566778899aabbccddeeff").expect("hex"),
        &Attributes {
            cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
            cryptographic_usage_mask: Some(CryptographicUsageMask::DeriveKey),
            ..Attributes::default()
        },
    )?;
    let import = import_object_request(
        VENDOR_ID_COSMIAN,
        None,
        base,
        None,
        false,
        false,
        EMPTY_TAGS,
    )?;
    let base_id = kms.import(import, &owner).await?.unique_identifier;

    let derive =
        |method, derivation_data: Option<&[u8]>, hashing_algorithm: Option<HashingAlgorithm>| {
            DeriveKey::new_single_base(
                ObjectType::SymmetricKey,
                base_id.clone(),
                method,
                DerivationParameters {
                    cryptographic_parameters: hashing_algorithm.map(|h| CryptographicParameters {
                        hashing_algorithm: Some(h),
                        ..CryptographicParameters::default()
                    }),
                    derivation_data: derivation_data.map(|d| d.to_vec().into()),
                    ..DerivationParameters::default()
                },
                Attributes {
                    cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
                    cryptographic_length: Some(128),
                    ..Attributes::default()
                },
            )
        };
    let derived_bytes = async |request: DeriveKey| -> KResult<Vec<u8>> {
        let uid = kms.derive_key(request, &owner).await?.unique_identifier;
        let object = kms
            .get(Get::new(uid, false, None, None), &owner)
            .await?
            .object;
        Ok(object.key_block()?.key_bytes()?.to_vec())
    };

    let sha256 = Some(HashingAlgorithm::SHA256);
    assert_eq!(
        hex::encode(derived_bytes(derive(DerivationMethod::HASH, None, sha256)).await?),
        "a8faed6abbf35c12a4b26e40f6feb19d"
    );
    assert_eq!(
        hex::encode(derived_bytes(derive(DerivationMethod::HMAC, Some(&[1, 2]), sha256)).await?),
        "1e15c1f1da233629f770fb0a04a5020e"
    );

    // HASH needs the hash algorithm and hashes the key or the data, not both; HMAC needs data.
    for request in [
        derive(DerivationMethod::HASH, None, None),
        derive(DerivationMethod::HASH, Some(&[1, 2]), sha256),
        derive(DerivationMethod::HMAC, None, sha256),
    ] {
        let err = kms
            .derive_key(request, &owner)
            .await
            .expect_err("invalid HASH/HMAC parameters must be refused");
        assert!(
            matches!(err, KmsError::InvalidRequest(_)),
            "unexpected error: {err}"
        );
    }
    // A 512-bit key exceeds the SHA-256 output: §6.1.14 requires an error.
    let mut too_long = derive(DerivationMethod::HASH, None, sha256);
    too_long.attributes.cryptographic_length = Some(512);
    kms.derive_key(too_long, &owner)
        .await
        .expect_err("a length beyond the digest size must be refused");
    Ok(())
}

/// Test PBKDF2 validation: missing salt should fail
#[tokio::test]
async fn test_derive_key_pbkdf2_missing_salt() -> KResult<()> {
    let kms = test_kms().await?;
    let owner = UserId::from("test_user");

    // Create a base symmetric key
    let create_request = create_base_symmetric_key_request();
    let create_response = kms.create(create_request, &owner).await?;
    let base_key_id = create_response.unique_identifier;

    // Create DeriveKey request with PBKDF2 but missing salt
    let derive_request = DeriveKey::new_single_base(
        ObjectType::SymmetricKey,
        base_key_id,
        DerivationMethod::PBKDF2,
        DerivationParameters {
            cryptographic_parameters: Some(CryptographicParameters {
                hashing_algorithm: Some(HashingAlgorithm::SHA256),
                ..CryptographicParameters::default()
            }),
            initialization_vector: None,
            derivation_data: Some(b"test derivation data".to_vec().into()),
            salt: None, // Missing salt - should cause error
            iteration_count: Some(100_000),
        },
        Attributes {
            cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
            cryptographic_length: Some(128),
            cryptographic_usage_mask: Some(
                CryptographicUsageMask::Encrypt | CryptographicUsageMask::Decrypt,
            ),
            key_format_type: Some(KeyFormatType::TransparentSymmetricKey),
            object_type: Some(ObjectType::SymmetricKey),
            ..Attributes::default()
        },
    );

    let result = kms.derive_key(derive_request, &owner).await;
    match result {
        Err(e) => assert!(
            e.to_string()
                .contains("Salt is mandatory when derivation method is PBKDF2")
        ),
        Ok(_) => panic!("expected error"),
    }

    Ok(())
}

/// A FIPS build refuses PBKDF2 parameters below NIST SP 800-132: a salt under 128 bits or fewer
/// than 1,000 iterations (the derived key is always at least 112 bits for AES).
#[cfg(not(feature = "non-fips"))]
#[tokio::test]
async fn test_derive_key_pbkdf2_fips_minimums() -> KResult<()> {
    let kms = test_kms().await?;
    let owner = UserId::from("test_user");
    let base_key_id = kms
        .create(create_base_symmetric_key_request(), &owner)
        .await?
        .unique_identifier;
    let derive = |salt: &[u8], iterations: i32| {
        DeriveKey::new_single_base(
            ObjectType::SymmetricKey,
            base_key_id.clone(),
            DerivationMethod::PBKDF2,
            DerivationParameters {
                cryptographic_parameters: Some(CryptographicParameters {
                    hashing_algorithm: Some(HashingAlgorithm::SHA256),
                    ..CryptographicParameters::default()
                }),
                initialization_vector: None,
                derivation_data: Some(b"test derivation data".to_vec().into()),
                salt: Some(salt.to_vec().into()),
                iteration_count: Some(iterations),
            },
            Attributes {
                cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
                cryptographic_length: Some(128),
                cryptographic_usage_mask: Some(
                    CryptographicUsageMask::Encrypt | CryptographicUsageMask::Decrypt,
                ),
                key_format_type: Some(KeyFormatType::TransparentSymmetricKey),
                object_type: Some(ObjectType::SymmetricKey),
                ..Attributes::default()
            },
        )
    };

    kms.derive_key(derive(&[7; 16], 1000), &owner).await?;
    for weak in [derive(&[7; 15], 1000), derive(&[7; 16], 999)] {
        assert!(matches!(
            kms.derive_key(weak, &owner).await,
            Err(KmsError::Kmip21Error(
                ErrorReason::Bad_Cryptographic_Parameters,
                _
            ))
        ));
    }
    Ok(())
}

/// Test non-existent base key
#[tokio::test]
async fn test_derive_key_nonexistent_base_key() -> KResult<()> {
    let kms = test_kms().await?;
    let owner = UserId::from("test_user");

    // Create DeriveKey request with non-existent base key
    let derive_request = DeriveKey::new_single_base(
        ObjectType::SymmetricKey,
        UniqueIdentifier::TextString("nonexistent-key-id".to_owned()),
        DerivationMethod::PBKDF2,
        DerivationParameters {
            cryptographic_parameters: Some(CryptographicParameters {
                hashing_algorithm: Some(HashingAlgorithm::SHA256),
                ..CryptographicParameters::default()
            }),
            initialization_vector: None,
            derivation_data: Some(b"test derivation data".to_vec().into()),
            salt: Some(b"test salt 16 byte".to_vec().into()),
            iteration_count: Some(100_000),
        },
        Attributes {
            cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
            cryptographic_length: Some(128),
            cryptographic_usage_mask: Some(
                CryptographicUsageMask::Encrypt | CryptographicUsageMask::Decrypt,
            ),
            key_format_type: Some(KeyFormatType::TransparentSymmetricKey),
            object_type: Some(ObjectType::SymmetricKey),
            ..Attributes::default()
        },
    );

    let result = kms.derive_key(derive_request, &owner).await;
    match result {
        Err(e) => {
            assert!(matches!(
                e,
                KmsError::Kmip21Error(ErrorReason::Object_Not_Found, _)
            ));
            assert!(e.to_string().contains("object not found for identifier"));
        }
        Ok(_) => panic!("expected error"),
    }

    Ok(())
}

/// A caller without `DeriveKey` permission gets the same answer as for a missing base key.
#[tokio::test]
async fn test_derive_key_without_permission_is_object_not_found() -> KResult<()> {
    let kms = test_kms().await?;
    let owner = UserId::from("derive_owner");
    let stranger = UserId::from("derive_stranger");

    let base_key_id = kms
        .create(create_base_symmetric_key_request(), &owner)
        .await?
        .unique_identifier;

    let derive_request = DeriveKey::new_single_base(
        ObjectType::SymmetricKey,
        base_key_id,
        DerivationMethod::PBKDF2,
        DerivationParameters {
            cryptographic_parameters: Some(CryptographicParameters {
                hashing_algorithm: Some(HashingAlgorithm::SHA256),
                ..CryptographicParameters::default()
            }),
            initialization_vector: None,
            derivation_data: Some(b"test derivation data".to_vec().into()),
            salt: Some(b"test salt 16 byte".to_vec().into()),
            iteration_count: Some(100_000),
        },
        Attributes {
            cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
            cryptographic_length: Some(128),
            object_type: Some(ObjectType::SymmetricKey),
            ..Attributes::default()
        },
    );
    let error = kms
        .derive_key(derive_request, &stranger)
        .await
        .expect_err("a user without permission must not derive");
    assert!(matches!(
        error,
        KmsError::Kmip21Error(ErrorReason::Object_Not_Found, _)
    ));
    Ok(())
}

/// `DeriveKey` creates a Managed Object, so with Crypto Officers configured an Operator
/// needs the `Create` right on top of the `DeriveKey` grant on the base key (#1492 F-037).
#[tokio::test]
async fn derive_key_requires_create_permission() -> KResult<()> {
    let crypto_officer = UserId::from("derive_co@example.com");
    let owner = UserId::from("derive_owner@example.com");
    let operator = UserId::from("derive_operator@example.com");
    let mut config = https_clap_config();
    config.roles.crypto_officer_users = Some(vec![crypto_officer.to_string()]);
    let kms = test_kms_with_config(config).await?;

    let grant_create = |user: &UserId| Access {
        unique_identifier: None,
        user_id: user.to_string(),
        operation_types: vec![KmipOperation::Create],
    };
    kms.grant_access(&grant_create(&owner), &crypto_officer)
        .await?;
    let base_key_id = kms
        .create(create_base_symmetric_key_request(), &owner)
        .await?
        .unique_identifier;
    kms.grant_access(
        &Access {
            unique_identifier: Some(base_key_id.clone()),
            user_id: operator.to_string(),
            operation_types: vec![KmipOperation::DeriveKey],
        },
        &owner,
    )
    .await?;

    let derive_request = DeriveKey::new_single_base(
        ObjectType::SymmetricKey,
        base_key_id,
        DerivationMethod::PBKDF2,
        DerivationParameters {
            cryptographic_parameters: Some(CryptographicParameters {
                hashing_algorithm: Some(HashingAlgorithm::SHA256),
                ..CryptographicParameters::default()
            }),
            initialization_vector: None,
            derivation_data: Some(b"test derivation data".to_vec().into()),
            salt: Some(b"test salt 16 byte".to_vec().into()),
            iteration_count: Some(100_000),
        },
        Attributes {
            cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
            cryptographic_length: Some(128),
            object_type: Some(ObjectType::SymmetricKey),
            ..Attributes::default()
        },
    );

    let error = kms
        .derive_key(derive_request.clone(), &operator)
        .await
        .expect_err("an Operator without the Create right must not derive a key");
    assert!(
        matches!(error, KmsError::Unauthorized(_)),
        "expected Unauthorized, got: {error}"
    );

    kms.grant_access(&grant_create(&operator), &crypto_officer)
        .await?;
    kms.derive_key(derive_request.clone(), &operator).await?;

    kms.derive_key(derive_request, &crypto_officer).await?;
    Ok(())
}

/// Test missing cryptographic length
#[tokio::test]
async fn test_derive_key_missing_cryptographic_length() -> KResult<()> {
    let kms = test_kms().await?;
    let owner = UserId::from("test_user");

    // Create a base symmetric key
    let create_request = create_base_symmetric_key_request();
    let create_response = kms.create(create_request, &owner).await?;
    let base_key_id = create_response.unique_identifier;

    // Create DeriveKey request without cryptographic length
    let derive_request = DeriveKey::new_single_base(
        ObjectType::SymmetricKey,
        base_key_id,
        DerivationMethod::PBKDF2,
        DerivationParameters {
            cryptographic_parameters: Some(CryptographicParameters {
                hashing_algorithm: Some(HashingAlgorithm::SHA256),
                ..CryptographicParameters::default()
            }),
            initialization_vector: None,
            derivation_data: Some(b"test derivation data".to_vec().into()),
            salt: Some(b"test salt 16 byte".to_vec().into()),
            iteration_count: Some(100_000),
        },
        Attributes {
            cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
            cryptographic_length: None, // Missing - should cause error
            cryptographic_usage_mask: Some(
                CryptographicUsageMask::Encrypt | CryptographicUsageMask::Decrypt,
            ),
            key_format_type: Some(KeyFormatType::TransparentSymmetricKey),
            object_type: Some(ObjectType::SymmetricKey),
            ..Attributes::default()
        },
    );

    let result = kms.derive_key(derive_request, &owner).await;
    match result {
        Err(e) => assert!(
            e.to_string()
                .contains("Cryptographic Length must be specified")
        ),
        Ok(_) => panic!("expected error"),
    }

    Ok(())
}

#[cfg(feature = "non-fips")]
fn x25519_import_attributes(
    uid: &str,
    object_type: ObjectType,
    recommended_curve: Option<RecommendedCurve>,
    usage_mask: CryptographicUsageMask,
    key_format_type: KeyFormatType,
    sensitive: bool,
) -> Attributes {
    Attributes {
        object_type: Some(object_type),
        unique_identifier: Some(UniqueIdentifier::TextString(uid.to_owned())),
        cryptographic_algorithm: Some(CryptographicAlgorithm::ECDH),
        cryptographic_length: Some(256),
        cryptographic_usage_mask: Some(usage_mask),
        key_format_type: Some(key_format_type),
        cryptographic_domain_parameters: Some(CryptographicDomainParameters {
            recommended_curve,
            ..CryptographicDomainParameters::default()
        }),
        activation_date: Some(time_normalize().expect("time_normalize")),
        sensitive: sensitive.then_some(true),
        ..Attributes::default()
    }
}

#[cfg(feature = "non-fips")]
async fn import_private_x25519_key(
    kms: &Arc<KMS>,
    owner: &UserId,
    uid: &str,
    public_key_uid: &str,
    private_key_bytes: &[u8],
    recommended_curve: Option<RecommendedCurve>,
    usage_mask: CryptographicUsageMask,
) -> KResult<String> {
    let curve = recommended_curve.unwrap_or(RecommendedCurve::CURVE25519);
    let object = to_ec_private_key(
        private_key_bytes,
        253,
        public_key_uid,
        curve,
        Some(CryptographicAlgorithm::ECDH),
        Some(usage_mask),
        true,
    )?;
    let attributes = x25519_import_attributes(
        uid,
        ObjectType::PrivateKey,
        recommended_curve,
        usage_mask,
        KeyFormatType::TransparentECPrivateKey,
        true,
    );
    let response = kms
        .import(
            Import {
                unique_identifier: UniqueIdentifier::TextString(uid.to_owned()),
                object_type: ObjectType::PrivateKey,
                replace_existing: Some(true),
                key_wrap_type: None,
                attributes,
                object,
            },
            owner,
        )
        .await?;
    Ok(response.unique_identifier.to_string())
}

#[cfg(feature = "non-fips")]
async fn import_public_x25519_key(
    kms: &Arc<KMS>,
    owner: &UserId,
    uid: &str,
    private_key_uid: &str,
    public_key_bytes: &[u8],
    recommended_curve: Option<RecommendedCurve>,
    usage_mask: CryptographicUsageMask,
) -> KResult<String> {
    let curve = recommended_curve.unwrap_or(RecommendedCurve::CURVE25519);
    let object = to_ec_public_key(
        public_key_bytes,
        253,
        private_key_uid,
        curve,
        Some(CryptographicAlgorithm::ECDH),
        Some(usage_mask),
    )?;
    let attributes = x25519_import_attributes(
        uid,
        ObjectType::PublicKey,
        recommended_curve,
        usage_mask,
        KeyFormatType::TransparentECPublicKey,
        false,
    );
    let response = kms
        .import(
            Import {
                unique_identifier: UniqueIdentifier::TextString(uid.to_owned()),
                object_type: ObjectType::PublicKey,
                replace_existing: Some(true),
                key_wrap_type: None,
                attributes,
                object,
            },
            owner,
        )
        .await?;
    Ok(response.unique_identifier.to_string())
}

#[cfg(feature = "non-fips")]
fn build_x25519_derive_request(private_uid: &str, peer_uid: &str, derived_uid: &str) -> DeriveKey {
    DeriveKey::new_asymmetric(
        UniqueIdentifier::TextString(private_uid.to_owned()),
        UniqueIdentifier::TextString(peer_uid.to_owned()),
        DerivationParameters::default(),
        Attributes {
            unique_identifier: Some(UniqueIdentifier::TextString(derived_uid.to_owned())),
            cryptographic_length: Some(256),
            object_type: Some(ObjectType::SecretData),
            ..Attributes::default()
        },
    )
}

#[cfg(feature = "non-fips")]
fn build_hkdf_chacha_request(base_uid: &str, derived_uid: &str) -> DeriveKey {
    DeriveKey::new_single_base(
        ObjectType::SymmetricKey,
        UniqueIdentifier::TextString(base_uid.to_owned()),
        DerivationMethod::HKDF,
        DerivationParameters {
            cryptographic_parameters: Some(CryptographicParameters {
                hashing_algorithm: Some(HashingAlgorithm::SHA256),
                ..CryptographicParameters::default()
            }),
            derivation_data: Some(b"share-seal/v1".to_vec().into()),
            salt: Some(b"share-seal-salt".to_vec().into()),
            iteration_count: None,
            initialization_vector: None,
        },
        Attributes {
            unique_identifier: Some(UniqueIdentifier::TextString(derived_uid.to_owned())),
            cryptographic_algorithm: Some(CryptographicAlgorithm::ChaCha20Poly1305),
            cryptographic_length: Some(256),
            cryptographic_usage_mask: Some(
                CryptographicUsageMask::Encrypt | CryptographicUsageMask::Decrypt,
            ),
            key_format_type: Some(KeyFormatType::TransparentSymmetricKey),
            object_type: Some(ObjectType::SymmetricKey),
            ..Attributes::default()
        },
    )
}

#[cfg(feature = "non-fips")]
async fn secret_bytes(kms: &Arc<KMS>, uid: &str) -> KResult<Zeroizing<Vec<u8>>> {
    let object = kms
        .database
        .retrieve_object(uid)
        .await?
        .expect("object must exist");
    match object.object() {
        Object::SecretData(SecretData { key_block, .. })
        | Object::SymmetricKey(SymmetricKey { key_block }) => {
            key_block.key_bytes().map_err(Into::into)
        }
        other => panic!("unexpected object type: {other:?}"),
    }
}

/// RFC 7748 §6.1 shared secret of Alice's private and Bob's public key.
#[cfg(feature = "non-fips")]
const RFC7748_SHARED_SECRET: &str =
    "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742";

/// Import the RFC 7748 §6.1 key pair as `alice-private` / `bob-public` for `owner` and derive
/// their shared secret as `derived_uid`. Returns the UID of the derived key.
#[cfg(feature = "non-fips")]
async fn derive_rfc7748_secret(
    kms: &Arc<KMS>,
    owner: &UserId,
    derived_uid: &str,
) -> KResult<String> {
    let alice_private =
        hex::decode("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
            .expect("alice private");
    let bob_public =
        hex::decode("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
            .expect("bob public");
    import_private_x25519_key(
        kms,
        owner,
        "alice-private",
        "bob-public",
        &alice_private,
        Some(RecommendedCurve::CURVE25519),
        CryptographicUsageMask::DeriveKey | CryptographicUsageMask::KeyAgreement,
    )
    .await?;
    import_public_x25519_key(
        kms,
        owner,
        "bob-public",
        "alice-private",
        &bob_public,
        Some(RecommendedCurve::CURVE25519),
        CryptographicUsageMask::KeyAgreement,
    )
    .await?;
    Ok(kms
        .derive_key(
            build_x25519_derive_request("alice-private", "bob-public", derived_uid),
            owner,
        )
        .await?
        .unique_identifier
        .to_string())
}

#[cfg(feature = "non-fips")]
#[tokio::test]
async fn test_derive_key_x25519_rfc_7748_vector() -> KResult<()> {
    let kms = test_kms().await?;
    let owner = UserId::from("x25519-owner");
    let derived_uid = "derived-rfc7748-secret";
    assert_eq!(
        derive_rfc7748_secret(&kms, &owner, derived_uid).await?,
        derived_uid
    );
    assert_eq!(
        secret_bytes(&kms, derived_uid).await?.as_slice(),
        hex::decode(RFC7748_SHARED_SECRET).expect("shared secret")
    );

    let private = kms
        .database
        .retrieve_object("alice-private")
        .await?
        .expect("private key must exist");
    let peer = kms
        .database
        .retrieve_object("bob-public")
        .await?
        .expect("public key must exist");
    let derived = kms
        .database
        .retrieve_object(derived_uid)
        .await?
        .expect("derived secret must exist");

    assert!(
        private
            .attributes()
            .get_links(LinkType::DerivedKeyLink)
            .iter()
            .any(|link| link.to_string() == derived_uid),
        "private key must point to the derived secret"
    );
    assert!(
        peer.attributes()
            .get_links(LinkType::DerivedKeyLink)
            .iter()
            .any(|link| link.to_string() == derived_uid),
        "peer public key must point to the derived secret"
    );
    let base_links = derived
        .attributes()
        .get_links(LinkType::DerivationBaseObjectLink);
    assert_eq!(base_links.len(), 2);
    assert_eq!(base_links[0].to_string(), "alice-private".to_owned());
    assert_eq!(base_links[1].to_string(), "bob-public".to_owned());

    Ok(())
}

#[cfg(feature = "non-fips")]
#[tokio::test]
async fn test_derive_key_x25519_can_feed_hkdf_and_chacha20_poly1305() -> KResult<()> {
    let kms = test_kms().await?;
    let owner = UserId::from("x25519-generated-owner");

    let alice = kms
        .create_key_pair(
            create_ec_key_pair_request(
                "cosmian",
                Some(UniqueIdentifier::TextString(
                    "alice-generated-private".to_owned(),
                )),
                ["x25519-generated-a"],
                RecommendedCurve::CURVE25519,
                EcKeyUsage::SignAndKeyAgreement,
                true,
                None,
            )?,
            &owner,
        )
        .await?;
    let bob = kms
        .create_key_pair(
            create_ec_key_pair_request(
                "cosmian",
                Some(UniqueIdentifier::TextString(
                    "bob-generated-private".to_owned(),
                )),
                ["x25519-generated-b"],
                RecommendedCurve::CURVE25519,
                EcKeyUsage::SignAndKeyAgreement,
                true,
                None,
            )?,
            &owner,
        )
        .await?;

    kms.derive_key(
        build_x25519_derive_request(
            &alice.private_key_unique_identifier.to_string(),
            &bob.public_key_unique_identifier.to_string(),
            "shared-secret-ab",
        ),
        &owner,
    )
    .await?;
    kms.derive_key(
        build_x25519_derive_request(
            &bob.private_key_unique_identifier.to_string(),
            &alice.public_key_unique_identifier.to_string(),
            "shared-secret-ba",
        ),
        &owner,
    )
    .await?;

    let shared_ab = secret_bytes(&kms, "shared-secret-ab").await?;
    let shared_ba = secret_bytes(&kms, "shared-secret-ba").await?;
    assert_eq!(shared_ab.as_slice(), shared_ba.as_slice());
    // Derived objects start Pre-Active; only Active objects may be derived from (§3.31).
    for uid in ["shared-secret-ab", "shared-secret-ba"] {
        kms.activate(
            Activate {
                unique_identifier: UniqueIdentifier::TextString(uid.to_owned()),
            },
            &owner,
        )
        .await?;
    }

    let sealing_key_ab = kms
        .derive_key(
            build_hkdf_chacha_request("shared-secret-ab", "sealing-key-ab"),
            &owner,
        )
        .await?;
    let sealing_key_ba = kms
        .derive_key(
            build_hkdf_chacha_request("shared-secret-ba", "sealing-key-ba"),
            &owner,
        )
        .await?;
    kms.activate(
        Activate {
            unique_identifier: sealing_key_ab.unique_identifier.clone(),
        },
        &owner,
    )
    .await?;
    kms.activate(
        Activate {
            unique_identifier: sealing_key_ba.unique_identifier.clone(),
        },
        &owner,
    )
    .await?;

    let plaintext = Zeroizing::new(b"share payload".to_vec());
    let aad = b"protocol=v1;deposit=42;share=1;holder=alice;epk=bob-public".to_vec();
    let nonce = vec![0xA5; 12];

    let encrypt_response = kms
        .encrypt(
            Encrypt {
                unique_identifier: Some(sealing_key_ab.unique_identifier.clone()),
                cryptographic_parameters: Some(CryptographicParameters {
                    cryptographic_algorithm: Some(CryptographicAlgorithm::ChaCha20Poly1305),
                    ..CryptographicParameters::default()
                }),
                data: Some(plaintext.clone().into()),
                i_v_counter_nonce: Some(nonce.clone().into()),
                authenticated_encryption_additional_data: Some(aad.clone().into()),
                ..Default::default()
            },
            &owner,
        )
        .await?;

    let decrypt_response = kms
        .decrypt(
            Decrypt {
                unique_identifier: Some(sealing_key_ba.unique_identifier.clone()),
                cryptographic_parameters: Some(CryptographicParameters {
                    cryptographic_algorithm: Some(CryptographicAlgorithm::ChaCha20Poly1305),
                    ..CryptographicParameters::default()
                }),
                data: encrypt_response.data.as_ref().map(|d| d.to_vec()),
                i_v_counter_nonce: Some(nonce.clone().into()),
                authenticated_encryption_additional_data: Some(aad.into()),
                authenticated_encryption_tag: encrypt_response.authenticated_encryption_tag.clone(),
                ..Default::default()
            },
            &owner,
        )
        .await?;
    assert_eq!(
        decrypt_response.data.expect("plaintext").as_slice(),
        plaintext.as_slice()
    );

    kms.revoke(
        Revoke {
            unique_identifier: Some(sealing_key_ab.unique_identifier.clone()),
            revocation_reason: RevocationReason {
                revocation_reason_code: RevocationReasonCode::Unspecified,
                revocation_message: None,
            },
            compromise_occurrence_date: None,
            cascade: true,
        },
        &owner,
    )
    .await?;
    kms.destroy(
        Destroy {
            unique_identifier: Some(sealing_key_ab.unique_identifier.clone()),
            remove: true,
            cascade: true,
            expected_object_type: None,
        },
        &owner,
    )
    .await?;
    kms.revoke(
        Revoke {
            unique_identifier: Some(sealing_key_ba.unique_identifier.clone()),
            revocation_reason: RevocationReason {
                revocation_reason_code: RevocationReasonCode::Unspecified,
                revocation_message: None,
            },
            compromise_occurrence_date: None,
            cascade: true,
        },
        &owner,
    )
    .await?;
    kms.destroy(
        Destroy {
            unique_identifier: Some(sealing_key_ba.unique_identifier.clone()),
            remove: true,
            cascade: true,
            expected_object_type: None,
        },
        &owner,
    )
    .await?;

    let reuse_result = kms
        .encrypt(
            Encrypt {
                unique_identifier: Some(sealing_key_ab.unique_identifier),
                cryptographic_parameters: Some(CryptographicParameters {
                    cryptographic_algorithm: Some(CryptographicAlgorithm::ChaCha20Poly1305),
                    ..CryptographicParameters::default()
                }),
                data: Some(b"again".to_vec().into()),
                i_v_counter_nonce: Some(nonce.into()),
                ..Default::default()
            },
            &owner,
        )
        .await;
    assert!(
        reuse_result.is_err(),
        "destroyed sealing key must no longer be usable"
    );

    Ok(())
}

#[cfg(feature = "non-fips")]
#[tokio::test]
async fn test_derive_key_x25519_authorization_is_generic() -> KResult<()> {
    let kms = test_kms().await?;
    let owner = UserId::from("x25519-auth-owner");
    let bob = UserId::from("x25519-auth-bob");

    let alice_private =
        hex::decode("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
            .expect("alice private");
    let bob_public =
        hex::decode("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
            .expect("bob public");

    import_private_x25519_key(
        &kms,
        &owner,
        "auth-private",
        "auth-public",
        &alice_private,
        Some(RecommendedCurve::CURVE25519),
        CryptographicUsageMask::DeriveKey | CryptographicUsageMask::KeyAgreement,
    )
    .await?;
    import_public_x25519_key(
        &kms,
        &owner,
        "auth-public",
        "auth-private",
        &bob_public,
        Some(RecommendedCurve::CURVE25519),
        CryptographicUsageMask::KeyAgreement,
    )
    .await?;

    kms.database
        .grant_operations(
            "auth-private",
            &bob,
            HashSet::from([KmipOperation::DeriveKey]),
        )
        .await?;

    let error = kms
        .derive_key(
            build_x25519_derive_request("auth-private", "auth-public", "auth-derived"),
            &bob,
        )
        .await
        .expect_err("missing permission must fail");
    assert!(
        error
            .to_string()
            .contains("requires access to both referenced objects"),
        "unexpected error: {error}"
    );
    assert!(
        kms.database
            .retrieve_object("auth-derived")
            .await?
            .is_none()
    );

    Ok(())
}

#[cfg(feature = "non-fips")]
#[tokio::test]
async fn test_derive_key_x25519_validation_failures_create_no_object() -> KResult<()> {
    let kms = test_kms().await?;
    let owner = UserId::from("x25519-validation-owner");
    let alice_private =
        hex::decode("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
            .expect("alice private");
    let bob_public =
        hex::decode("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
            .expect("bob public");

    import_private_x25519_key(
        &kms,
        &owner,
        "validation-private",
        "validation-public",
        &alice_private,
        Some(RecommendedCurve::CURVE25519),
        CryptographicUsageMask::DeriveKey | CryptographicUsageMask::KeyAgreement,
    )
    .await?;
    import_public_x25519_key(
        &kms,
        &owner,
        "validation-public",
        "validation-private",
        &bob_public,
        Some(RecommendedCurve::CURVE25519),
        CryptographicUsageMask::KeyAgreement,
    )
    .await?;

    let wrong_count = DeriveKey {
        object_type: ObjectType::SecretData,
        object_unique_identifier: vec![UniqueIdentifier::TextString(
            "validation-private".to_owned(),
        )],
        derivation_method: DerivationMethod::Asymmetric_Key,
        derivation_parameters: DerivationParameters::default(),
        attributes: Attributes {
            unique_identifier: Some(UniqueIdentifier::TextString(
                "x25519-wrong-count".to_owned(),
            )),
            cryptographic_length: Some(256),
            ..Attributes::default()
        },
    };
    let error = kms
        .derive_key(wrong_count, &owner)
        .await
        .expect_err("wrong count");
    assert!(error.to_string().contains("exactly two identifiers"));
    assert!(
        kms.database
            .retrieve_object("x25519-wrong-count")
            .await?
            .is_none()
    );

    let wrong_order =
        build_x25519_derive_request("validation-public", "validation-private", "x25519-order");
    let error = kms
        .derive_key(wrong_order, &owner)
        .await
        .expect_err("wrong order");
    assert!(
        error
            .to_string()
            .contains("first identifier must reference a private key")
    );
    assert!(
        kms.database
            .retrieve_object("x25519-order")
            .await?
            .is_none()
    );

    let wrong_type_request = DeriveKey::new_single_base(
        ObjectType::SecretData,
        UniqueIdentifier::TextString("validation-private".to_owned()),
        DerivationMethod::Asymmetric_Key,
        DerivationParameters::default(),
        Attributes {
            unique_identifier: Some(UniqueIdentifier::TextString("x25519-single".to_owned())),
            cryptographic_length: Some(256),
            ..Attributes::default()
        },
    );
    let error = kms
        .derive_key(wrong_type_request, &owner)
        .await
        .expect_err("single identifier");
    assert!(error.to_string().contains("exactly two identifiers"));
    assert!(
        kms.database
            .retrieve_object("x25519-single")
            .await?
            .is_none()
    );

    // Regression test: a mismatched top-level `ObjectType` (e.g. `PrivateKey`) must be
    // rejected rather than silently persisting a `SecretData` object under a misleading
    // response type.
    let mismatched_object_type = DeriveKey {
        object_type: ObjectType::PrivateKey,
        object_unique_identifier: vec![
            UniqueIdentifier::TextString("validation-private".to_owned()),
            UniqueIdentifier::TextString("validation-public".to_owned()),
        ],
        derivation_method: DerivationMethod::Asymmetric_Key,
        derivation_parameters: DerivationParameters::default(),
        attributes: Attributes {
            unique_identifier: Some(UniqueIdentifier::TextString(
                "x25519-mismatched-type".to_owned(),
            )),
            cryptographic_length: Some(256),
            ..Attributes::default()
        },
    };
    let error = kms
        .derive_key(mismatched_object_type, &owner)
        .await
        .expect_err("mismatched object type");
    assert!(
        error
            .to_string()
            .contains("asymmetric derivation must create a SecretData object")
    );
    assert!(
        kms.database
            .retrieve_object("x25519-mismatched-type")
            .await?
            .is_none()
    );

    let symmetric_base = kms
        .create(create_base_symmetric_key_request(), &owner)
        .await?;
    let symmetric_base_uid = symmetric_base.unique_identifier.to_string();
    let error = kms
        .derive_key(
            build_x25519_derive_request(
                &symmetric_base_uid,
                "validation-public",
                "x25519-object-type",
            ),
            &owner,
        )
        .await
        .expect_err("wrong object type");
    assert!(
        error
            .to_string()
            .contains("first identifier must reference a private key")
    );
    assert!(
        kms.database
            .retrieve_object("x25519-object-type")
            .await?
            .is_none()
    );

    import_private_x25519_key(
        &kms,
        &owner,
        "ed25519-private",
        "ed25519-public",
        &alice_private,
        Some(RecommendedCurve::CURVE25519),
        CryptographicUsageMask::DeriveKey | CryptographicUsageMask::KeyAgreement,
    )
    .await?;
    import_public_x25519_key(
        &kms,
        &owner,
        "ed25519-public",
        "ed25519-private",
        &bob_public,
        Some(RecommendedCurve::CURVE25519),
        CryptographicUsageMask::KeyAgreement,
    )
    .await?;
    for uid in ["ed25519-private", "ed25519-public"] {
        let owm = kms
            .database
            .retrieve_object(uid)
            .await?
            .expect("ed25519 fixture must exist");
        let mut attributes = owm.attributes().clone();
        attributes.cryptographic_domain_parameters = Some(CryptographicDomainParameters {
            recommended_curve: Some(RecommendedCurve::CURVEED25519),
            ..CryptographicDomainParameters::default()
        });
        kms.database
            .update_object(uid, owm.object(), &attributes, None)
            .await?;
    }
    let error = kms
        .derive_key(
            build_x25519_derive_request("ed25519-private", "validation-public", "x25519-ed"),
            &owner,
        )
        .await
        .expect_err("ed25519 must fail");
    assert!(error.to_string().contains("X25519 curve"));
    assert!(kms.database.retrieve_object("x25519-ed").await?.is_none());

    let missing_curve_public = Object::PublicKey(PublicKey {
        key_block: KeyBlock {
            key_format_type: KeyFormatType::TransparentECPublicKey,
            key_compression_type: None,
            key_value: Some(KeyValue::Structure {
                key_material: KeyMaterial::TransparentECPublicKey {
                    recommended_curve: RecommendedCurve::CURVE25519,
                    q_string: bob_public.clone(),
                },
                attributes: Some(Box::new(x25519_import_attributes(
                    "missing-curve-public",
                    ObjectType::PublicKey,
                    None,
                    CryptographicUsageMask::KeyAgreement,
                    KeyFormatType::TransparentECPublicKey,
                    false,
                ))),
            }),
            cryptographic_algorithm: Some(CryptographicAlgorithm::ECDH),
            cryptographic_length: Some(256),
            key_wrapping_data: None,
        },
    });
    kms.import(
        Import {
            unique_identifier: UniqueIdentifier::TextString("missing-curve-public".to_owned()),
            object_type: ObjectType::PublicKey,
            replace_existing: Some(true),
            key_wrap_type: None,
            attributes: x25519_import_attributes(
                "missing-curve-public",
                ObjectType::PublicKey,
                None,
                CryptographicUsageMask::KeyAgreement,
                KeyFormatType::TransparentECPublicKey,
                false,
            ),
            object: missing_curve_public,
        },
        &owner,
    )
    .await?;
    let missing_curve_owm = kms
        .database
        .retrieve_object("missing-curve-public")
        .await?
        .expect("missing-curve public key must exist");
    let mut missing_curve_attributes = missing_curve_owm.attributes().clone();
    missing_curve_attributes.cryptographic_domain_parameters = None;
    kms.database
        .update_object(
            "missing-curve-public",
            missing_curve_owm.object(),
            &missing_curve_attributes,
            None,
        )
        .await?;
    let error = kms
        .derive_key(
            build_x25519_derive_request(
                "validation-private",
                "missing-curve-public",
                "x25519-missing-curve",
            ),
            &owner,
        )
        .await
        .expect_err("missing curve");
    assert!(
        error
            .to_string()
            .contains("declare the X25519 curve attribute")
            || error.to_string().contains("X25519 curve")
    );
    assert!(
        kms.database
            .retrieve_object("x25519-missing-curve")
            .await?
            .is_none()
    );

    let error = kms
        .derive_key(
            DeriveKey::new_asymmetric(
                UniqueIdentifier::TextString("validation-private".to_owned()),
                UniqueIdentifier::TextString("validation-public".to_owned()),
                DerivationParameters::default(),
                Attributes {
                    unique_identifier: Some(UniqueIdentifier::TextString(
                        "x25519-symmetric".to_owned(),
                    )),
                    object_type: Some(ObjectType::SymmetricKey),
                    cryptographic_length: Some(256),
                    ..Attributes::default()
                },
            ),
            &owner,
        )
        .await
        .expect_err("symmetric request type");
    assert!(
        error
            .to_string()
            .contains("must create a SecretData object")
    );
    assert!(
        kms.database
            .retrieve_object("x25519-symmetric")
            .await?
            .is_none()
    );

    Ok(())
}

#[cfg(not(feature = "non-fips"))]
#[tokio::test]
async fn test_derive_key_asymmetric_not_supported_in_fips() -> KResult<()> {
    let kms = test_kms().await?;
    let owner = UserId::from("fips-owner");

    let error = kms
        .derive_key(
            DeriveKey::new_asymmetric(
                UniqueIdentifier::TextString("private-key".to_owned()),
                UniqueIdentifier::TextString("peer-public-key".to_owned()),
                DerivationParameters::default(),
                Attributes {
                    unique_identifier: Some(UniqueIdentifier::TextString(
                        "fips-x25519-secret".to_owned(),
                    )),
                    cryptographic_length: Some(256),
                    ..Attributes::default()
                },
            ),
            &owner,
        )
        .await
        .expect_err("fips must reject asymmetric derive");
    assert!(
        matches!(error, crate::error::KmsError::NotSupported(_)),
        "unexpected error: {error}"
    );

    Ok(())
}

/// With a server key encryption key configured, a PBKDF2-derived key is stored wrapped and
/// still holds the PBKDF2 output of the unwrapped base key.
#[tokio::test]
async fn test_derive_key_pbkdf2_is_wrapped_by_server_kek() -> KResult<()> {
    let (kms, kek_id) = test_kms_with_kek("kek-owner", https_clap_config).await?;
    let owner = UserId::from("kek_derive_owner");
    let base_uid = kms
        .create(create_base_symmetric_key_request(), &owner)
        .await?
        .unique_identifier
        .to_string();
    assert_stored_wrapped_by_kek(&kms, &base_uid, &kek_id).await;

    let salt = b"test salt 16 byte".to_vec();
    let derived_uid = kms
        .derive_key(
            DeriveKey::new_single_base(
                ObjectType::SymmetricKey,
                UniqueIdentifier::TextString(base_uid.clone()),
                DerivationMethod::PBKDF2,
                DerivationParameters {
                    cryptographic_parameters: Some(CryptographicParameters {
                        hashing_algorithm: Some(HashingAlgorithm::SHA256),
                        ..CryptographicParameters::default()
                    }),
                    initialization_vector: None,
                    derivation_data: None,
                    salt: Some(salt.clone().into()),
                    iteration_count: Some(10_000),
                },
                Attributes {
                    cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
                    cryptographic_length: Some(128),
                    cryptographic_usage_mask: Some(
                        CryptographicUsageMask::Encrypt | CryptographicUsageMask::Decrypt,
                    ),
                    key_format_type: Some(KeyFormatType::TransparentSymmetricKey),
                    object_type: Some(ObjectType::SymmetricKey),
                    ..Attributes::default()
                },
            ),
            &owner,
        )
        .await?
        .unique_identifier
        .to_string();
    assert_stored_wrapped_by_kek(&kms, &derived_uid, &kek_id).await;

    let base_bytes = unwrapped_key_bytes(&kms, &base_uid, &owner).await?;
    let mut expected = [0_u8; 16];
    openssl::pkcs5::pbkdf2_hmac(
        &base_bytes,
        &salt,
        10_000,
        openssl::hash::MessageDigest::sha256(),
        &mut expected,
    )
    .map_err(|e| KmsError::CryptographicError(e.to_string()))?;
    assert_eq!(
        unwrapped_key_bytes(&kms, &derived_uid, &owner)
            .await?
            .as_slice(),
        expected
    );
    Ok(())
}

/// With a server key encryption key configured, an X25519 shared secret is stored wrapped
/// and still equals the RFC 7748 §6.1 value.
#[cfg(feature = "non-fips")]
#[tokio::test]
async fn test_derive_key_x25519_is_wrapped_by_server_kek() -> KResult<()> {
    let (kms, kek_id) = test_kms_with_kek("kek-owner", https_clap_config).await?;
    let owner = UserId::from("x25519-kek-owner");
    let derived_uid = "derived-kek-secret";
    derive_rfc7748_secret(&kms, &owner, derived_uid).await?;
    assert_stored_wrapped_by_kek(&kms, derived_uid, &kek_id).await;
    assert_eq!(
        unwrapped_key_bytes(&kms, derived_uid, &owner)
            .await?
            .as_slice(),
        hex::decode(RFC7748_SHARED_SECRET).expect("shared secret")
    );
    Ok(())
}

/// Builds a `DeriveKey` over `base`, deriving `bits` bits with `method` and SHA-256.
fn bounded_derive_request(
    base: UniqueIdentifier,
    object_type: ObjectType,
    method: DerivationMethod,
    iterations: Option<i32>,
    bits: i32,
) -> DeriveKey {
    DeriveKey::new_single_base(
        object_type,
        base,
        method,
        DerivationParameters {
            cryptographic_parameters: Some(CryptographicParameters {
                hashing_algorithm: Some(HashingAlgorithm::SHA256),
                ..CryptographicParameters::default()
            }),
            initialization_vector: None,
            derivation_data: Some(b"bounded derivation".to_vec().into()),
            salt: Some(b"a 16 byte salt!!".to_vec().into()),
            iteration_count: iterations,
        },
        Attributes {
            cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
            cryptographic_length: Some(bits),
            cryptographic_usage_mask: Some(
                CryptographicUsageMask::Encrypt | CryptographicUsageMask::Decrypt,
            ),
            ..Attributes::default()
        },
    )
}

/// The derived length is bounded like a `Create` symmetric key (8..=8192 bits): a client can no
/// longer make the server allocate `i32::MAX / 8` bytes.
#[tokio::test]
async fn test_derive_key_rejects_out_of_range_length() -> KResult<()> {
    let kms = test_kms().await?;
    let owner = UserId::from("test_user");
    let base = kms
        .create(create_base_symmetric_key_request(), &owner)
        .await?
        .unique_identifier;

    for bits in [8200, i32::MAX, 0, -8] {
        let res = kms
            .derive_key(
                bounded_derive_request(
                    base.clone(),
                    ObjectType::SymmetricKey,
                    DerivationMethod::HKDF,
                    None,
                    bits,
                ),
                &owner,
            )
            .await;
        assert!(
            matches!(
                res,
                Err(KmsError::Kmip21Error(
                    ErrorReason::Invalid_Attribute_Value,
                    _
                ))
            ),
            "{bits} bits: {res:?}"
        );
    }

    kms.derive_key(
        bounded_derive_request(
            base,
            ObjectType::SecretData,
            DerivationMethod::HKDF,
            None,
            8192,
        ),
        &owner,
    )
    .await?;
    Ok(())
}

/// A derived Camellia, ARIA or SM4 key takes the same lengths as on `Create`.
#[cfg(feature = "non-fips")]
#[tokio::test]
async fn test_derive_key_non_fips_symmetric_lengths() -> KResult<()> {
    let kms = test_kms().await?;
    let owner = UserId::from("test_user");
    let base = kms
        .create(create_base_symmetric_key_request(), &owner)
        .await?
        .unique_identifier;
    let derive = |algorithm, bits| {
        let mut request = bounded_derive_request(
            base.clone(),
            ObjectType::SymmetricKey,
            DerivationMethod::HKDF,
            None,
            bits,
        );
        request.attributes.cryptographic_algorithm = Some(algorithm);
        request
    };

    for (algorithm, bits) in [
        (CryptographicAlgorithm::SM4, 128),
        (CryptographicAlgorithm::Camellia, 192),
        (CryptographicAlgorithm::ARIA, 256),
    ] {
        kms.derive_key(derive(algorithm, bits), &owner).await?;
    }
    for (algorithm, bits) in [
        (CryptographicAlgorithm::SM4, 256),
        (CryptographicAlgorithm::Camellia, 512),
        (CryptographicAlgorithm::ARIA, 64),
    ] {
        let res = kms.derive_key(derive(algorithm, bits), &owner).await;
        assert!(
            matches!(
                res,
                Err(KmsError::Kmip21Error(
                    ErrorReason::Invalid_Attribute_Value,
                    _
                ))
            ),
            "{algorithm} {bits} bits: {res:?}"
        );
    }
    Ok(())
}

/// A FIPS build refuses to derive a key it could never use, as `Create` does.
#[cfg(not(feature = "non-fips"))]
#[tokio::test]
async fn test_derive_key_non_fips_symmetric_refused_in_fips() -> KResult<()> {
    let kms = test_kms().await?;
    let owner = UserId::from("test_user");
    let base = kms
        .create(create_base_symmetric_key_request(), &owner)
        .await?
        .unique_identifier;
    for algorithm in [
        CryptographicAlgorithm::Camellia,
        CryptographicAlgorithm::ARIA,
        CryptographicAlgorithm::SM4,
    ] {
        let mut request = bounded_derive_request(
            base.clone(),
            ObjectType::SymmetricKey,
            DerivationMethod::HKDF,
            None,
            128,
        );
        request.attributes.cryptographic_algorithm = Some(algorithm);
        let res = kms.derive_key(request, &owner).await;
        assert!(
            matches!(res, Err(KmsError::NotSupported(_))),
            "{algorithm}: {res:?}"
        );
    }
    Ok(())
}

/// The PBKDF2 cap bounds iterations × output blocks, not only the iteration count.
#[tokio::test]
async fn test_derive_key_pbkdf2_total_work_is_capped() -> KResult<()> {
    let kms = test_kms().await?;
    let owner = UserId::from("test_user");
    let base = kms
        .create(create_base_symmetric_key_request(), &owner)
        .await?
        .unique_identifier;

    // 512 bits with SHA-256 = 2 blocks: 12M iterations of work.
    let res = kms
        .derive_key(
            bounded_derive_request(
                base,
                ObjectType::SymmetricKey,
                DerivationMethod::PBKDF2,
                Some(6_000_000),
                512,
            ),
            &owner,
        )
        .await;
    assert!(
        matches!(&res, Err(KmsError::InvalidRequest(m)) if m.contains("iteration count")),
        "{res:?}"
    );
    Ok(())
}

/// Creates a DH key pair on the RFC 3526 group of `bits` with the given private key usage
/// mask (the public key keeps its `KeyAgreement` default). Returns (private, public) ids.
#[cfg(feature = "non-fips")]
async fn dh_key_pair(
    kms: &Arc<KMS>,
    owner: &UserId,
    bits: i32,
    private_key_usage_mask: CryptographicUsageMask,
) -> KResult<(String, String)> {
    let response = kms
        .create_key_pair(
            CreateKeyPair {
                common_attributes: Some(Attributes {
                    cryptographic_algorithm: Some(CryptographicAlgorithm::DH),
                    cryptographic_length: Some(bits),
                    activation_date: Some(time_normalize()?),
                    ..Attributes::default()
                }),
                private_key_attributes: Some(Attributes {
                    cryptographic_usage_mask: Some(private_key_usage_mask),
                    ..Attributes::default()
                }),
                ..CreateKeyPair::default()
            },
            owner,
        )
        .await?;
    Ok((
        response.private_key_unique_identifier.to_string(),
        response.public_key_unique_identifier.to_string(),
    ))
}

#[cfg(feature = "non-fips")]
fn dh_derive_request(private_uid: &str, peer_uid: &str, length: Option<i32>) -> DeriveKey {
    DeriveKey::new_asymmetric(
        UniqueIdentifier::TextString(private_uid.to_owned()),
        UniqueIdentifier::TextString(peer_uid.to_owned()),
        DerivationParameters::default(),
        Attributes {
            cryptographic_length: length,
            object_type: Some(ObjectType::SecretData),
            ..Attributes::default()
        },
    )
}

// ── Software NIST SP 800-108, ENCRYPT and AWS Signature V4 (issue #1856) ────────────────────

/// Import `key` as an Active symmetric key of `algorithm` with the `DeriveKey` usage.
async fn import_derivation_base(
    kms: &KMS,
    owner: &UserId,
    key: &[u8],
    algorithm: CryptographicAlgorithm,
) -> KResult<UniqueIdentifier> {
    import_derivation_base_with_usage(
        kms,
        owner,
        key,
        algorithm,
        CryptographicUsageMask::DeriveKey,
    )
    .await
}

async fn import_derivation_base_with_usage(
    kms: &KMS,
    owner: &UserId,
    key: &[u8],
    algorithm: CryptographicAlgorithm,
    usage: CryptographicUsageMask,
) -> KResult<UniqueIdentifier> {
    let object = create_symmetric_key_kmip_object(
        VENDOR_ID_COSMIAN,
        key,
        &Attributes {
            cryptographic_algorithm: Some(algorithm),
            cryptographic_usage_mask: Some(usage),
            ..Attributes::default()
        },
    )?;
    let import = import_object_request(
        VENDOR_ID_COSMIAN,
        None,
        object,
        None,
        false,
        false,
        EMPTY_TAGS,
    )?;
    Ok(kms.import(import, owner).await?.unique_identifier)
}

/// A `DeriveKey` of a `bits`-bit AES key from `base`.
fn derive_aes(
    base: &UniqueIdentifier,
    method: DerivationMethod,
    parameters: DerivationParameters,
    bits: i32,
) -> DeriveKey {
    DeriveKey::new_single_base(
        ObjectType::SymmetricKey,
        base.clone(),
        method,
        parameters,
        Attributes {
            cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
            cryptographic_length: Some(bits),
            ..Attributes::default()
        },
    )
}

#[cfg(feature = "non-fips")]
const DH_PRIVATE_MASK: CryptographicUsageMask =
    CryptographicUsageMask::DeriveKey.union(CryptographicUsageMask::KeyAgreement);

/// Two DH 2048 parties derive the same 256-byte shared secret, stored as a non-extractable
/// `SecretData` of 2048 bits; an explicit matching length is accepted.
#[cfg(feature = "non-fips")]
#[tokio::test]
async fn test_derive_key_dh_two_parties_agree() -> KResult<()> {
    let kms = test_kms().await?;
    let owner = UserId::from("dh-owner");
    let (alice_private, alice_public) = dh_key_pair(&kms, &owner, 2048, DH_PRIVATE_MASK).await?;
    let (bob_private, bob_public) = dh_key_pair(&kms, &owner, 2048, DH_PRIVATE_MASK).await?;

    let alice_secret = kms
        .derive_key(dh_derive_request(&alice_private, &bob_public, None), &owner)
        .await?
        .unique_identifier
        .to_string();
    let bob_secret = kms
        .derive_key(
            dh_derive_request(&bob_private, &alice_public, Some(2048)),
            &owner,
        )
        .await?
        .unique_identifier
        .to_string();
    let z = secret_bytes(&kms, &alice_secret).await?;
    assert_eq!(z.len(), 256);
    assert_eq!(z, secret_bytes(&kms, &bob_secret).await?);

    let derived = kms
        .database
        .retrieve_object(&alice_secret)
        .await?
        .expect("derived secret must exist");
    let attributes = derived.attributes();
    assert_eq!(attributes.object_type, Some(ObjectType::SecretData));
    assert_eq!(attributes.cryptographic_length, Some(2048));
    assert_eq!(attributes.extractable, Some(false));
    let base_links = attributes.get_links(LinkType::DerivationBaseObjectLink);
    assert_eq!(
        base_links
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        [alice_private, bob_public]
    );
    Ok(())
}

/// DH derivation refuses a wrong length, a peer on another group, an X25519 peer, a private
/// key without `DeriveKey`, and creates no object.
#[cfg(feature = "non-fips")]
#[tokio::test]
async fn test_derive_key_dh_refusals() -> KResult<()> {
    let kms = test_kms().await?;
    let owner = UserId::from("dh-refusals-owner");
    let (alice_private, _) = dh_key_pair(&kms, &owner, 2048, DH_PRIVATE_MASK).await?;
    let (_, bob_public) = dh_key_pair(&kms, &owner, 2048, DH_PRIVATE_MASK).await?;
    let (_, other_group_public) = dh_key_pair(&kms, &owner, 3072, DH_PRIVATE_MASK).await?;
    let x25519_public = import_public_x25519_key(
        &kms,
        &owner,
        "dh-x25519-public",
        "dh-x25519-private",
        &hex::decode("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
            .expect("bob public"),
        Some(RecommendedCurve::CURVE25519),
        CryptographicUsageMask::KeyAgreement,
    )
    .await?;
    let (key_agreement_only, _) =
        dh_key_pair(&kms, &owner, 2048, CryptographicUsageMask::KeyAgreement).await?;

    for (request, expected) in [
        (
            dh_derive_request(&alice_private, &bob_public, Some(256)),
            "requires a 2048-bit output",
        ),
        (
            dh_derive_request(&alice_private, &other_group_public, None),
            "not on the Diffie-Hellman group",
        ),
        (
            dh_derive_request(&alice_private, &x25519_public, None),
            "peer public key material is not a Diffie-Hellman key",
        ),
        (
            dh_derive_request(&bob_public, &alice_private, None),
            "first identifier must reference a private key",
        ),
        (
            dh_derive_request(&key_agreement_only, &bob_public, None),
            "must allow DeriveKey and KeyAgreement",
        ),
    ] {
        let mut request = request;
        request.attributes.unique_identifier =
            Some(UniqueIdentifier::TextString("dh-refused".to_owned()));
        let error = kms.derive_key(request, &owner).await.expect_err(expected);
        assert!(error.to_string().contains(expected), "{expected}: {error}");
        assert!(kms.database.retrieve_object("dh-refused").await?.is_none());
    }
    Ok(())
}

/// The parameters `KMIPKit` sends to every method: AES, CBC and SHA-256, an IV and 16 bytes of
/// Derivation Data.
fn kmipkit_parameters(derivation_data: &[u8]) -> DerivationParameters {
    DerivationParameters {
        cryptographic_parameters: Some(CryptographicParameters {
            block_cipher_mode: Some(BlockCipherMode::CBC),
            hashing_algorithm: Some(HashingAlgorithm::SHA256),
            cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
            ..CryptographicParameters::default()
        }),
        initialization_vector: Some(vec![0x76; 16].into()),
        derivation_data: Some(derivation_data.to_vec().into()),
        ..DerivationParameters::default()
    }
}

fn data_parameters(derivation_data: &[u8]) -> DerivationParameters {
    DerivationParameters {
        derivation_data: Some(derivation_data.to_vec().into()),
        ..DerivationParameters::default()
    }
}

async fn derived_bytes(kms: &KMS, owner: &UserId, request: DeriveKey) -> KResult<Vec<u8>> {
    let uid = kms.derive_key(request, owner).await?.unique_identifier;
    let object = kms
        .get(Get::new(uid, false, None, None), owner)
        .await?
        .object;
    Ok(object.key_block()?.key_bytes()?.to_vec())
}

#[track_caller]
fn assert_reason<T: std::fmt::Debug>(result: KResult<T>, reason: ErrorReason) {
    match result {
        Err(KmsError::Kmip21Error(r, _)) if r == reason => {}
        other => panic!("expected {reason:?}, got {other:?}"),
    }
}

/// The `KMIPKit` request shape gives a key of the requested length, and other Derivation Data
/// gives another key.
async fn assert_kmipkit_shape(
    kms: &KMS,
    owner: &UserId,
    base: &UniqueIdentifier,
    method: DerivationMethod,
) -> KResult<()> {
    let first = derived_bytes(
        kms,
        owner,
        derive_aes(base, method, kmipkit_parameters(&[0x77; 16]), 128),
    )
    .await?;
    let second = derived_bytes(
        kms,
        owner,
        derive_aes(base, method, kmipkit_parameters(&[0x79; 16]), 128),
    )
    .await?;
    assert_eq!(first.len(), 16, "{method:?}");
    assert_ne!(first, second, "{method:?}");
    Ok(())
}

/// A database AES-256 key derives with software `NIST800-108-C` exactly what the HSM profile
/// derives (`KAT_PAYMENTS_42_256` of `crate/hsm/base_hsm/src/tests_shared.rs`), with the
/// derivation links set both ways.
#[tokio::test]
async fn test_derive_key_nist800_108c_software_matches_hsm_profile() -> KResult<()> {
    let kms = test_kms().await?;
    let owner = UserId::from("sp800_108_owner");
    let key = hex::decode("00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff")
        .expect("hex");
    let base = import_derivation_base(&kms, &owner, &key, CryptographicAlgorithm::AES).await?;
    let data = b"payments\0\0\0\0\x2a";

    let uid = kms
        .derive_key(
            derive_aes(
                &base,
                DerivationMethod::NIST800_108C,
                data_parameters(data),
                256,
            ),
            &owner,
        )
        .await?
        .unique_identifier;
    let derived = kms
        .get(Get::new(uid.clone(), false, None, None), &owner)
        .await?
        .object;
    assert_eq!(
        hex::encode(derived.key_block()?.key_bytes()?.as_slice()),
        "b8dac2fa4e02dabc142190de699f2913bac39a1525e33258d28719f3cf8a7b13"
    );
    let derived_owm = kms
        .database
        .retrieve_object(&uid.to_string())
        .await?
        .expect("derived key");
    let base_owm = kms
        .database
        .retrieve_object(&base.to_string())
        .await?
        .expect("base key");
    assert_eq!(
        derived_owm
            .attributes()
            .get_links(LinkType::DerivationBaseObjectLink)
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        [base.to_string()]
    );
    assert!(
        base_owm
            .attributes()
            .get_links(LinkType::DerivedKeyLink)
            .iter()
            .any(|link| link.to_string() == uid.to_string())
    );

    // A Hashing Algorithm alone selects HMAC: another key than the CMAC one.
    let hmac = derived_bytes(
        &kms,
        &owner,
        derive_aes(
            &base,
            DerivationMethod::NIST800_108C,
            DerivationParameters {
                cryptographic_parameters: Some(CryptographicParameters {
                    hashing_algorithm: Some(HashingAlgorithm::SHA256),
                    ..CryptographicParameters::default()
                }),
                ..data_parameters(data)
            },
            256,
        ),
    )
    .await?;
    assert_ne!(
        hmac.as_slice(),
        derived.key_block()?.key_bytes()?.as_slice()
    );

    assert_kmipkit_shape(&kms, &owner, &base, DerivationMethod::NIST800_108C).await?;
    assert_kmipkit_shape(&kms, &owner, &base, DerivationMethod::NIST800_108F).await
}

/// Feedback mode: an absent IV (empty `K(0)`) is not a zero IV, and the longest length works.
#[tokio::test]
async fn test_derive_key_nist800_108f_iv_and_length() -> KResult<()> {
    let kms = test_kms().await?;
    let owner = UserId::from("sp800_108_owner");
    let base =
        import_derivation_base(&kms, &owner, &[0x5a; 32], CryptographicAlgorithm::AES).await?;
    let no_iv = derived_bytes(
        &kms,
        &owner,
        derive_aes(
            &base,
            DerivationMethod::NIST800_108F,
            data_parameters(b"label\0ctx"),
            256,
        ),
    )
    .await?;
    let zero_iv = derived_bytes(
        &kms,
        &owner,
        derive_aes(
            &base,
            DerivationMethod::NIST800_108F,
            DerivationParameters {
                initialization_vector: Some(vec![0; 16].into()),
                ..data_parameters(b"label\0ctx")
            },
            256,
        ),
    )
    .await?;
    assert_ne!(no_iv, zero_iv);
    let longest = derived_bytes(
        &kms,
        &owner,
        DeriveKey::new_single_base(
            ObjectType::SecretData,
            base.clone(),
            DerivationMethod::NIST800_108F,
            data_parameters(b"label\0ctx"),
            Attributes {
                cryptographic_length: Some(8192),
                ..Attributes::default()
            },
        ),
    )
    .await?;
    assert_eq!(longest.len(), 1024);
    Ok(())
}

/// Requests software SP 800-108 refuses, each with its documented reason.
#[tokio::test]
async fn test_derive_key_sp800_108_refusals() -> KResult<()> {
    let kms = test_kms().await?;
    let owner = UserId::from("sp800_108_owner");
    let base =
        import_derivation_base(&kms, &owner, &[0x5a; 32], CryptographicAlgorithm::AES).await?;
    let data = b"payments\0\0\0\0\x01";

    // `wrapping_key_id` names an HSM distribution KEK: refused on a database base key.
    let mut distributed = derive_aes(
        &base,
        DerivationMethod::NIST800_108C,
        data_parameters(data),
        256,
    );
    distributed
        .attributes
        .set_wrapping_key_id(VENDOR_ID_COSMIAN, "a-kek");
    let res = kms.derive_key(distributed, &owner).await;
    assert!(
        matches!(&res, Err(KmsError::Kmip21Error(ErrorReason::Feature_Not_Supported, m))
            if m.contains("only supported for HSM base keys")),
        "{res:?}"
    );

    for (method, parameters) in [
        (
            DerivationMethod::NIST800_108F,
            DerivationParameters {
                salt: Some(vec![1; 16].into()),
                ..data_parameters(data)
            },
        ),
        (
            DerivationMethod::NIST800_108C,
            DerivationParameters {
                iteration_count: Some(1000),
                ..data_parameters(data)
            },
        ),
        (
            DerivationMethod::NIST800_108C,
            DerivationParameters::default(),
        ),
        (DerivationMethod::NIST800_108F, data_parameters(b"")),
    ] {
        assert_reason(
            kms.derive_key(derive_aes(&base, method, parameters, 256), &owner)
                .await,
            ErrorReason::Invalid_Field,
        );
    }

    for cryptographic_parameters in [
        CryptographicParameters {
            cryptographic_algorithm: Some(CryptographicAlgorithm::RSA),
            ..CryptographicParameters::default()
        },
        CryptographicParameters {
            hashing_algorithm: Some(HashingAlgorithm::SHA3256),
            ..CryptographicParameters::default()
        },
    ] {
        assert_reason(
            kms.derive_key(
                derive_aes(
                    &base,
                    DerivationMethod::NIST800_108C,
                    DerivationParameters {
                        cryptographic_parameters: Some(cryptographic_parameters),
                        ..data_parameters(data)
                    },
                    256,
                ),
                &owner,
            )
            .await,
            ErrorReason::Bad_Cryptographic_Parameters,
        );
    }

    // CMAC-AES needs an AES key length.
    let hmac_base = import_derivation_base(
        &kms,
        &owner,
        &[0x5a; 20],
        CryptographicAlgorithm::HMACSHA256,
    )
    .await?;
    assert_reason(
        kms.derive_key(
            derive_aes(
                &hmac_base,
                DerivationMethod::NIST800_108F,
                kmipkit_parameters(data),
                128,
            ),
            &owner,
        )
        .await,
        ErrorReason::Bad_Cryptographic_Parameters,
    );
    // CMAC-AES on a key of another algorithm, even of an AES length.
    let chacha_base =
        import_derivation_base(&kms, &owner, &[0x5a; 32], CryptographicAlgorithm::ChaCha20).await?;
    assert_reason(
        kms.derive_key(
            derive_aes(
                &chacha_base,
                DerivationMethod::NIST800_108C,
                kmipkit_parameters(data),
                128,
            ),
            &owner,
        )
        .await,
        ErrorReason::Bad_Cryptographic_Parameters,
    );
    // `[L]_32` encodes whole bytes: 129 bits is refused, not silently derived as 128.
    assert_reason(
        kms.derive_key(
            derive_aes(
                &base,
                DerivationMethod::NIST800_108C,
                data_parameters(data),
                129,
            ),
            &owner,
        )
        .await,
        ErrorReason::Invalid_Attribute_Value,
    );
    // Without Cryptographic Parameters an HMAC-SHA256 base key selects its HMAC.
    derived_bytes(
        &kms,
        &owner,
        derive_aes(
            &hmac_base,
            DerivationMethod::NIST800_108F,
            data_parameters(data),
            128,
        ),
    )
    .await?;
    Ok(())
}

/// A FIPS build refuses software SP 800-108 from a base key under 112 bits, and the methods that
/// are not approved KDFs.
#[cfg(not(feature = "non-fips"))]
#[tokio::test]
async fn test_derive_key_fips_refusals() -> KResult<()> {
    let kms = test_kms().await?;
    let owner = UserId::from("sp800_108_owner");
    let short = import_derivation_base(
        &kms,
        &owner,
        &[0x5a; 13],
        CryptographicAlgorithm::HMACSHA256,
    )
    .await?;
    assert_reason(
        kms.derive_key(
            derive_aes(
                &short,
                DerivationMethod::NIST800_108F,
                data_parameters(b"label"),
                128,
            ),
            &owner,
        )
        .await,
        ErrorReason::Bad_Cryptographic_Parameters,
    );
    let base =
        import_derivation_base(&kms, &owner, &[0x5a; 32], CryptographicAlgorithm::AES).await?;
    for method in [
        DerivationMethod::NIST800_108DPI,
        DerivationMethod::ENCRYPT,
        DerivationMethod::AWS_Signature_Version_4,
        DerivationMethod::HASH,
        DerivationMethod::HMAC,
    ] {
        assert_reason(
            kms.derive_key(
                derive_aes(&base, method, kmipkit_parameters(&[0x77; 16]), 128),
                &owner,
            )
            .await,
            ErrorReason::Feature_Not_Supported,
        );
    }
    Ok(())
}

/// Double-pipeline mode: the `KMIPKit` shape, deterministic, and not the counter-mode key.
#[cfg(feature = "non-fips")]
#[tokio::test]
async fn test_derive_key_nist800_108dpi() -> KResult<()> {
    let kms = test_kms().await?;
    let owner = UserId::from("sp800_108_owner");
    let base =
        import_derivation_base(&kms, &owner, &[0x5a; 32], CryptographicAlgorithm::AES).await?;
    assert_kmipkit_shape(&kms, &owner, &base, DerivationMethod::NIST800_108DPI).await?;
    let dpi = derive_aes(
        &base,
        DerivationMethod::NIST800_108DPI,
        data_parameters(b"label"),
        128,
    );
    let first = derived_bytes(&kms, &owner, dpi.clone()).await?;
    assert_eq!(first, derived_bytes(&kms, &owner, dpi).await?);
    let counter = derived_bytes(
        &kms,
        &owner,
        derive_aes(
            &base,
            DerivationMethod::NIST800_108C,
            data_parameters(b"label"),
            128,
        ),
    )
    .await?;
    assert_ne!(first, counter);
    Ok(())
}

/// `ENCRYPT`: ACVP AES-CBC-1.0 tg27/tc2099 (`test_vectors/kat/sources/aes_cbc.json`), ECB, the
/// zero default IV, padding, and the refusals.
#[cfg(feature = "non-fips")]
#[tokio::test]
async fn test_derive_key_encrypt() -> KResult<()> {
    let kms = test_kms().await?;
    let owner = UserId::from("encrypt_owner");
    let key = hex::decode("f30f9724b3b940bd5f53a40a2b27bd6991d56ab7bb16f0f08867310eb6a4631a")
        .expect("hex");
    let data = hex::decode("d79792e045842a314cd782018de1571f").expect("hex");
    let base = import_derivation_base_with_usage(
        &kms,
        &owner,
        &key,
        CryptographicAlgorithm::AES,
        ENCRYPT_BASE,
    )
    .await?;
    let parameters =
        |mode: Option<BlockCipherMode>, iv: Option<Vec<u8>>, data: &[u8]| DerivationParameters {
            cryptographic_parameters: Some(CryptographicParameters {
                block_cipher_mode: mode,
                ..CryptographicParameters::default()
            }),
            initialization_vector: iv.map(Into::into),
            derivation_data: Some(data.to_vec().into()),
            ..DerivationParameters::default()
        };
    let iv = hex::decode("c7951c6c119c59efee5213f3d44e18c7").expect("hex");
    let cbc = derived_bytes(
        &kms,
        &owner,
        derive_aes(
            &base,
            DerivationMethod::ENCRYPT,
            parameters(Some(BlockCipherMode::CBC), Some(iv), &data),
            128,
        ),
    )
    .await?;
    assert_eq!(hex::encode(cbc), "f67eb79a3f13815581fae519adc5ca29");

    // ECB, and CBC with an absent IV equal to CBC with a zero IV, both equal to the
    // single-block AES encryption of the data.
    let mut ecb_expected =
        openssl::symm::encrypt(openssl::symm::Cipher::aes_256_ecb(), &key, None, &data)
            .map_err(|e| KmsError::CryptographicError(e.to_string()))?;
    ecb_expected.truncate(16);
    for request in [
        parameters(Some(BlockCipherMode::ECB), None, &data),
        parameters(Some(BlockCipherMode::CBC), None, &data),
        parameters(Some(BlockCipherMode::CBC), Some(vec![0; 16]), &data),
    ] {
        assert_eq!(
            derived_bytes(
                &kms,
                &owner,
                derive_aes(&base, DerivationMethod::ENCRYPT, request, 128)
            )
            .await?,
            ecb_expected
        );
    }

    // PKCS5 padding: 16 bytes of data give 32 bytes.
    let mut padded = parameters(Some(BlockCipherMode::CBC), None, &data);
    if let Some(cp) = padded.cryptographic_parameters.as_mut() {
        cp.padding_method = Some(PaddingMethod::PKCS5);
    }
    assert_eq!(
        derived_bytes(
            &kms,
            &owner,
            derive_aes(&base, DerivationMethod::ENCRYPT, padded, 256)
        )
        .await?
        .len(),
        32
    );

    assert_reason(
        kms.derive_key(
            derive_aes(
                &base,
                DerivationMethod::ENCRYPT,
                parameters(None, None, &data),
                128,
            ),
            &owner,
        )
        .await,
        ErrorReason::Invalid_Field,
    );
    assert_reason(
        kms.derive_key(
            derive_aes(
                &base,
                DerivationMethod::ENCRYPT,
                parameters(Some(BlockCipherMode::GCM), None, &data),
                128,
            ),
            &owner,
        )
        .await,
        ErrorReason::Bad_Cryptographic_Parameters,
    );
    // An IV that is not 16 bytes long is refused, not handed to OpenSSL.
    for iv in [vec![0; 12], vec![0; 20], Vec::new()] {
        assert_reason(
            kms.derive_key(
                derive_aes(
                    &base,
                    DerivationMethod::ENCRYPT,
                    parameters(Some(BlockCipherMode::CBC), Some(iv), &data),
                    128,
                ),
                &owner,
            )
            .await,
            ErrorReason::Invalid_Field,
        );
    }
    // Without padding the data must be whole blocks; the output bounds the length (§6.1.14).
    assert_reason(
        kms.derive_key(
            derive_aes(
                &base,
                DerivationMethod::ENCRYPT,
                parameters(Some(BlockCipherMode::ECB), None, &data[..15]),
                120,
            ),
            &owner,
        )
        .await,
        ErrorReason::Invalid_Field,
    );
    // AES on a key of another algorithm is refused.
    let hmac_base = import_derivation_base_with_usage(
        &kms,
        &owner,
        &key,
        CryptographicAlgorithm::HMACSHA256,
        ENCRYPT_BASE,
    )
    .await?;
    assert_reason(
        kms.derive_key(
            derive_aes(
                &hmac_base,
                DerivationMethod::ENCRYPT,
                parameters(Some(BlockCipherMode::ECB), None, &data),
                128,
            ),
            &owner,
        )
        .await,
        ErrorReason::Bad_Cryptographic_Parameters,
    );
    kms.derive_key(
        derive_aes(
            &base,
            DerivationMethod::ENCRYPT,
            parameters(Some(BlockCipherMode::ECB), None, &data),
            256,
        ),
        &owner,
    )
    .await
    .expect_err("256 bits from a 16-byte encryption");
    Ok(())
}

/// The usage of an `ENCRYPT` base key: `ENCRYPT` is an encryption under it.
#[cfg(feature = "non-fips")]
const ENCRYPT_BASE: CryptographicUsageMask =
    CryptographicUsageMask::DeriveKey.union(CryptographicUsageMask::Encrypt);

/// `ENCRYPT` returns the encryption of caller-chosen data under the base key, so it needs the
/// Encrypt permission and the Encrypt usage on top of Derive Key; the other methods do not on a
/// base key without `MACGenerate` usage (see the HMAC/HASH test below).
#[cfg(feature = "non-fips")]
#[tokio::test]
async fn test_derive_key_encrypt_needs_encrypt_permission_and_usage() -> KResult<()> {
    let kms = test_kms().await?;
    let owner = UserId::from("encrypt_authz_owner");
    let grantee = UserId::from("encrypt_authz_grantee");
    let ecb = || DerivationParameters {
        cryptographic_parameters: Some(CryptographicParameters {
            block_cipher_mode: Some(BlockCipherMode::ECB),
            ..CryptographicParameters::default()
        }),
        derivation_data: Some(vec![0x42; 16].into()),
        ..DerivationParameters::default()
    };
    let encrypt = |base: &UniqueIdentifier| derive_aes(base, DerivationMethod::ENCRYPT, ecb(), 128);
    let grant = |base: &UniqueIdentifier, operation: KmipOperation| Access {
        unique_identifier: Some(base.clone()),
        user_id: grantee.to_string(),
        operation_types: vec![operation],
    };
    let import = |usage| {
        import_derivation_base_with_usage(
            &kms,
            &owner,
            &[0x5a; 32],
            CryptographicAlgorithm::AES,
            usage,
        )
    };

    let base = import(ENCRYPT_BASE | CryptographicUsageMask::Decrypt).await?;
    derived_bytes(&kms, &owner, encrypt(&base)).await?;
    kms.grant_access(&grant(&base, KmipOperation::DeriveKey), &owner)
        .await?;
    // Regression: a Derive Key grant alone gave the encryption of chosen data under the key.
    let refused = kms.derive_key(encrypt(&base), &grantee).await;
    if !matches!(refused, Err(KmsError::Unauthorized(_))) {
        return Err(KmsError::Default(format!(
            "expected Unauthorized, got {refused:?}"
        )));
    }
    // The other methods keep needing the Derive Key grant only.
    derived_bytes(
        &kms,
        &grantee,
        derive_aes(
            &base,
            DerivationMethod::HMAC,
            data_parameters(b"label"),
            128,
        ),
    )
    .await?;
    kms.grant_access(&grant(&base, KmipOperation::Encrypt), &owner)
        .await?;
    derived_bytes(&kms, &grantee, encrypt(&base)).await?;

    // Without the Encrypt usage, ENCRYPT is refused even to the owner and to an Encrypt grantee.
    for usage in [
        CryptographicUsageMask::DeriveKey,
        CryptographicUsageMask::DeriveKey | CryptographicUsageMask::Decrypt,
    ] {
        let base = import(usage).await?;
        assert_reason(
            kms.derive_key(encrypt(&base), &owner).await,
            ErrorReason::Incompatible_Cryptographic_Usage_Mask,
        );
        for operation in [KmipOperation::DeriveKey, KmipOperation::Encrypt] {
            kms.grant_access(&grant(&base, operation), &owner).await?;
        }
        assert_reason(
            kms.derive_key(encrypt(&base), &grantee).await,
            ErrorReason::Incompatible_Cryptographic_Usage_Mask,
        );
    }
    Ok(())
}

/// SEC-PM-02: on a key the MAC operation accepts (`MACGenerate` usage), `HMAC` returns the MAC
/// of caller-chosen data and `HASH` the digest of the key (the HMAC key itself for a long key),
/// so they need the MAC and Get permissions on top of Derive Key. Without `MACGenerate`, a Derive
/// Key grant keeps sufficing.
#[cfg(feature = "non-fips")]
#[tokio::test]
async fn test_derive_key_hmac_hash_on_a_mac_key_need_mac_and_get_permissions() -> KResult<()> {
    fn refused<T: std::fmt::Debug>(result: KResult<T>, expected: &str) -> KResult<()> {
        match result {
            Err(KmsError::Unauthorized(message)) if message.contains(expected) => Ok(()),
            other => Err(KmsError::Default(format!(
                "expected Unauthorized `{expected}`, got {other:?}"
            ))),
        }
    }
    let kms = test_kms().await?;
    let owner = UserId::from("hmac_authz_owner");
    let grantee = UserId::from("hmac_authz_grantee");
    let hmac = |base: &UniqueIdentifier| {
        derive_aes(
            base,
            DerivationMethod::HMAC,
            data_parameters(b"chosen"),
            128,
        )
    };
    let hash = |base: &UniqueIdentifier| {
        derive_aes(
            base,
            DerivationMethod::HASH,
            DerivationParameters {
                cryptographic_parameters: Some(CryptographicParameters {
                    hashing_algorithm: Some(HashingAlgorithm::SHA256),
                    ..CryptographicParameters::default()
                }),
                ..DerivationParameters::default()
            },
            128,
        )
    };
    let grant = |base: &UniqueIdentifier, operation: KmipOperation| Access {
        unique_identifier: Some(base.clone()),
        user_id: grantee.to_string(),
        operation_types: vec![operation],
    };
    let import = |usage| {
        import_derivation_base_with_usage(
            &kms,
            &owner,
            &[0x6b; 32],
            CryptographicAlgorithm::HMACSHA256,
            usage,
        )
    };

    let mac_key =
        import(CryptographicUsageMask::DeriveKey | CryptographicUsageMask::MACGenerate).await?;
    let by_owner = derived_bytes(&kms, &owner, hmac(&mac_key)).await?;
    derived_bytes(&kms, &owner, hash(&mac_key)).await?;
    kms.grant_access(&grant(&mac_key, KmipOperation::DeriveKey), &owner)
        .await?;
    // Regression: a Derive Key grant alone gave HMAC(K, chosen data) and the digest of K.
    refused(
        kms.derive_key(hmac(&mac_key), &grantee).await,
        "HMAC needs the MAC permission",
    )?;
    refused(
        kms.derive_key(hash(&mac_key), &grantee).await,
        "HASH needs the Get permission",
    )?;
    // A single PBKDF2 iteration is HMAC(K, salt ‖ INT(1)); two iterations are not a MAC.
    let pbkdf2 = |base: &UniqueIdentifier, iterations| {
        derive_aes(
            base,
            DerivationMethod::PBKDF2,
            DerivationParameters {
                salt: Some(b"chosen message".to_vec().into()),
                iteration_count: Some(iterations),
                ..DerivationParameters::default()
            },
            128,
        )
    };
    refused(
        kms.derive_key(pbkdf2(&mac_key, 1), &grantee).await,
        "PBKDF2 needs the MAC permission",
    )?;
    derived_bytes(&kms, &grantee, pbkdf2(&mac_key, 2)).await?;
    // The MAC permission opens HMAC (same output as the owner's), not HASH; Get opens HASH.
    kms.grant_access(&grant(&mac_key, KmipOperation::MAC), &owner)
        .await?;
    assert_eq!(
        derived_bytes(&kms, &grantee, hmac(&mac_key)).await?,
        by_owner
    );
    refused(
        kms.derive_key(hash(&mac_key), &grantee).await,
        "HASH needs the Get permission",
    )?;
    kms.grant_access(&grant(&mac_key, KmipOperation::Get), &owner)
        .await?;
    derived_bytes(&kms, &grantee, hash(&mac_key)).await?;

    // `Unrestricted` authorizes the MAC operation in non-FIPS builds, and the MACs of a
    // `MACVerify` key are accepted by its verification: gated the same way.
    for usage in [
        CryptographicUsageMask::Unrestricted,
        CryptographicUsageMask::MACVerify,
    ] {
        let key = import(CryptographicUsageMask::DeriveKey | usage).await?;
        kms.grant_access(&grant(&key, KmipOperation::DeriveKey), &owner)
            .await?;
        refused(
            kms.derive_key(hmac(&key), &grantee).await,
            "HMAC needs the MAC permission",
        )?;
    }

    // Without MACGenerate the MAC operation refuses the key: a Derive Key grant suffices.
    let derive_only = import(CryptographicUsageMask::DeriveKey).await?;
    kms.grant_access(&grant(&derive_only, KmipOperation::DeriveKey), &owner)
        .await?;
    derived_bytes(&kms, &grantee, hmac(&derive_only)).await?;
    derived_bytes(&kms, &grantee, hash(&derive_only)).await?;
    derived_bytes(&kms, &grantee, pbkdf2(&derive_only, 1)).await?;

    // HASH also follows the export rules of a Get: the digest of a non-extractable MAC key is
    // refused even to its owner, its MAC is not.
    let non_extractable = kms
        .create(
            Create {
                object_type: ObjectType::SymmetricKey,
                attributes: Attributes {
                    cryptographic_algorithm: Some(CryptographicAlgorithm::HMACSHA256),
                    cryptographic_length: Some(256),
                    cryptographic_usage_mask: Some(
                        CryptographicUsageMask::DeriveKey | CryptographicUsageMask::MACGenerate,
                    ),
                    extractable: Some(false),
                    // Whole seconds: a sub-second "now" is still in the future for the state check.
                    activation_date: Some(
                        cosmian_kms_server_database::reexport::cosmian_kmip::time_normalize()?,
                    ),
                    key_format_type: Some(KeyFormatType::TransparentSymmetricKey),
                    object_type: Some(ObjectType::SymmetricKey),
                    ..Attributes::default()
                },
                protection_storage_masks: None,
            },
            &owner,
        )
        .await?
        .unique_identifier;
    assert_reason(
        kms.derive_key(hash(&non_extractable), &owner).await,
        ErrorReason::Not_Extractable,
    );
    kms.derive_key(hmac(&non_extractable), &owner).await?;
    Ok(())
}

/// `AWS Signature Version 4`: the AWS documentation signing key, the `KMIPKit` shape, and the
/// refusals.
#[cfg(feature = "non-fips")]
#[tokio::test]
async fn test_derive_key_aws_sigv4() -> KResult<()> {
    let kms = test_kms().await?;
    let owner = UserId::from("aws_owner");
    let base = import_derivation_base(
        &kms,
        &owner,
        b"wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
        CryptographicAlgorithm::HMACSHA256,
    )
    .await?;
    let aws = |data: &[u8], bits| {
        DeriveKey::new_single_base(
            ObjectType::SecretData,
            base.clone(),
            DerivationMethod::AWS_Signature_Version_4,
            data_parameters(data),
            Attributes {
                cryptographic_length: Some(bits),
                ..Attributes::default()
            },
        )
    };
    assert_eq!(
        hex::encode(derived_bytes(&kms, &owner, aws(b"20120215/us-east-1/iam", 256)).await?),
        "f4780e2d9f65fa895f9c67b32ce1baf0b0d8a43505a000a1a9e090d414db404d"
    );
    assert_kmipkit_shape(
        &kms,
        &owner,
        &base,
        DerivationMethod::AWS_Signature_Version_4,
    )
    .await?;
    for data in [&b"a/b/c/d"[..], b"a//b", b"", b"/a"] {
        assert_reason(
            kms.derive_key(aws(data, 256), &owner).await,
            ErrorReason::Invalid_Field,
        );
    }
    kms.derive_key(aws(b"20120215/us-east-1/iam", 512), &owner)
        .await
        .expect_err("512 bits exceed the 256-bit signing key");
    Ok(())
}

/// Asymmetric `DeriveKey` checks the kill-switch on both the private key and the peer key.
#[cfg(feature = "non-fips")]
#[tokio::test]
async fn test_derive_key_x25519_refuses_a_disabled_private_or_peer_key() -> KResult<()> {
    use crate::core::operations::disable_key::{KeyDisableRequest, set_keys_disabled};

    let kms = test_kms().await?;
    let owner = UserId::from("x25519_disable_owner");
    derive_rfc7748_secret(&kms, &owner, "x25519-disable-0").await?;
    let set = |uid: &str, disabled: bool| {
        set_keys_disabled(
            &kms,
            KeyDisableRequest {
                unique_identifier: Some(uid.to_owned()),
                tags: None,
            },
            disabled,
            &owner,
        )
    };
    for (n, uid) in [(1, "alice-private"), (2, "bob-public")] {
        set(uid, true).await?;
        let result = kms
            .derive_key(
                build_x25519_derive_request(
                    "alice-private",
                    "bob-public",
                    &format!("x25519-disable-{n}"),
                ),
                &owner,
            )
            .await;
        assert!(
            matches!(
                &result,
                Err(KmsError::Kmip21Error(ErrorReason::Wrong_Key_Lifecycle_State, m))
                    if m.contains("disabled")
            ),
            "{uid}: {result:?}"
        );
        set(uid, false).await?;
    }
    kms.derive_key(
        build_x25519_derive_request("alice-private", "bob-public", "x25519-disable-3"),
        &owner,
    )
    .await?;
    Ok(())
}
