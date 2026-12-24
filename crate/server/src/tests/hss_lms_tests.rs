//! HSS/LMS (SP 800-208, RFC 8554) public-key storage and signature verification. The KMS is
//! verify-only: private keys, key generation and signing are refused.

use cosmian_kms_server_database::reexport::{
    cosmian_kmip::{
        kmip_0::kmip_types::{CryptographicUsageMask, ErrorReason},
        kmip_2_1::{
            extra::tagging::{EMPTY_TAGS, VENDOR_ID_COSMIAN},
            kmip_attributes::Attributes,
            kmip_data_structures::{KeyBlock, KeyMaterial, KeyValue},
            kmip_objects::{Object, PrivateKey, PublicKey},
            kmip_operations::Import,
            kmip_types::{CryptographicAlgorithm, KeyFormatType, UniqueIdentifier},
            requests::create_pqc_key_pair_request,
        },
    },
    cosmian_kms_crypto::kat_vectors::{HssLmsVerifyGroup, hss_lms_verify_groups},
};
use cosmian_logger::log_init;
use zeroize::Zeroizing;

use crate::{
    core::KMS, error::KmsError, middlewares::UserId, result::KResult, tests::test_utils::test_kms,
};

/// RFC 8554 Appendix F Test Case `n` (1 or 2): HSS `L = 2`, SHA-256/256.
fn rfc8554_test_case(n: u8) -> HssLmsVerifyGroup {
    hss_lms_verify_groups()
        .unwrap()
        .into_iter()
        .find(|g| g.parameter_set == format!("HSS L=2 Test Case {n}"))
        .unwrap()
}

fn key_block(bytes: &[u8], cryptographic_length: Option<i32>) -> KeyBlock {
    KeyBlock {
        key_format_type: KeyFormatType::Raw,
        key_compression_type: None,
        key_value: Some(KeyValue::Structure {
            key_material: KeyMaterial::ByteString(Zeroizing::new(bytes.to_vec()).into()),
            attributes: Some(Box::new(Attributes::default())),
        }),
        cryptographic_algorithm: Some(CryptographicAlgorithm::HSS_LMS),
        cryptographic_length,
        key_wrapping_data: None,
    }
}

fn hss_public_key(bytes: &[u8], cryptographic_length: Option<i32>) -> Object {
    Object::PublicKey(PublicKey {
        key_block: key_block(bytes, cryptographic_length),
    })
}

fn import_request(object: Object) -> Import {
    let object_type = object.object_type();
    Import {
        unique_identifier: UniqueIdentifier::TextString(String::new()),
        object_type,
        replace_existing: None,
        key_wrap_type: None,
        attributes: Attributes {
            object_type: Some(object_type),
            cryptographic_usage_mask: Some(CryptographicUsageMask::Verify),
            activation_date: Some(time::OffsetDateTime::now_utc() - time::Duration::seconds(1)),
            ..Attributes::default()
        },
        object,
    }
}

async fn import_public_key(kms: &KMS, owner: &UserId, bytes: &[u8]) -> KResult<String> {
    Ok(kms
        .import(import_request(hss_public_key(bytes, None)), owner)
        .await?
        .unique_identifier
        .to_string())
}

fn reason(result: KResult<impl std::fmt::Debug>) -> ErrorReason {
    match result {
        Err(KmsError::Kmip21Error(reason, _)) => reason,
        other => panic!("expected a KMIP error, got {other:?}"),
    }
}

#[tokio::test]
async fn test_hss_lms_rejects_malformed_keys_private_keys_and_key_generation() -> KResult<()> {
    log_init(option_env!("RUST_LOG"));
    let kms = test_kms().await?;
    let owner = UserId::from("hsslmsreject");
    let tc1 = rfc8554_test_case(1);

    let mut nine_levels = tc1.public_key.clone();
    nine_levels[..4].copy_from_slice(&9_u32.to_be_bytes());
    for (name, bytes) in [
        ("L = 9", nine_levels),
        (
            "truncated",
            tc1.public_key[..tc1.public_key.len() - 1].to_vec(),
        ),
        ("empty", Vec::new()),
    ] {
        let result = import_public_key(&kms, &owner, &bytes).await;
        assert_eq!(reason(result), ErrorReason::Invalid_Field, "{name}");
    }

    // a non-Raw format is refused
    let mut pkcs8 = hss_public_key(&tc1.public_key, None);
    pkcs8.key_block_mut()?.key_format_type = KeyFormatType::PKCS8;
    let result = kms.import(import_request(pkcs8), &owner).await;
    assert_eq!(reason(result), ErrorReason::Invalid_Field);

    // verify-only: no private key, no key generation
    let private_key = Object::PrivateKey(PrivateKey {
        key_block: key_block(&[7; 64], None),
    });
    let result = kms.import(import_request(private_key), &owner).await;
    assert_eq!(reason(result), ErrorReason::Feature_Not_Supported);
    let create = create_pqc_key_pair_request(
        VENDOR_ID_COSMIAN,
        EMPTY_TAGS,
        CryptographicAlgorithm::HSS_LMS,
        false,
    );
    match create {
        Ok(request) => {
            kms.create_key_pair(request, &owner).await.unwrap_err();
        }
        Err(e) => assert!(e.to_string().contains("HSS_LMS"), "{e}"),
    }
    Ok(())
}

/// Importing a valid key and verifying need OpenSSL's LMS, which the vcpkg OpenSSL of Windows
/// builds lacks.
#[cfg(not(target_os = "windows"))]
mod verification {
    use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::{
        kmip_operations::{Export, Get, GetAttributes, Register, SignatureVerify},
        kmip_types::ValidityIndicator,
    };

    use super::*;

    async fn verify(
        kms: &KMS,
        owner: &UserId,
        uid: &str,
        data: &[u8],
        signature: &[u8],
    ) -> KResult<Option<ValidityIndicator>> {
        let request = SignatureVerify {
            unique_identifier: Some(UniqueIdentifier::TextString(uid.to_owned())),
            data: Some(data.to_vec()),
            signature_data: Some(signature.to_vec()),
            ..Default::default()
        };
        Ok(kms
            .signature_verify(request, owner)
            .await?
            .validity_indicator)
    }

    #[tokio::test]
    async fn test_hss_lms_register_and_verify() -> KResult<()> {
        log_init(option_env!("RUST_LOG"));
        let kms = test_kms().await?;
        let owner = UserId::from("hsslmsregister");

        for n in [1, 2] {
            let tc = rfc8554_test_case(n);
            let test = tc.tests.first().unwrap();
            let import = import_request(hss_public_key(&tc.public_key, None));
            let uid = kms
                .register(
                    Register {
                        object_type: import.object_type,
                        attributes: import.attributes,
                        object: import.object,
                        protection_storage_masks: None,
                    },
                    &owner,
                )
                .await?
                .unique_identifier
                .to_string();
            assert_eq!(
                verify(&kms, &owner, &uid, &test.msg, &test.sig).await?,
                Some(ValidityIndicator::Valid),
                "RFC 8554 Test Case {n}"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn test_hss_lms_signature_verify() -> KResult<()> {
        log_init(option_env!("RUST_LOG"));
        let kms = test_kms().await?;
        let owner = UserId::from("hsslmsverify");
        let tc1 = rfc8554_test_case(1);
        let test = tc1.tests.first().unwrap();
        let uid = import_public_key(&kms, &owner, &tc1.public_key).await?;

        assert_eq!(
            verify(&kms, &owner, &uid, &test.msg, &test.sig).await?,
            Some(ValidityIndicator::Valid)
        );

        // tampered signature, wrong message, truncated signature: Invalid, not an error
        let mut tampered = test.sig.clone();
        tampered[200] ^= 1;
        assert_eq!(
            verify(&kms, &owner, &uid, &test.msg, &tampered).await?,
            Some(ValidityIndicator::Invalid)
        );
        assert_eq!(
            verify(&kms, &owner, &uid, b"another message", &test.sig).await?,
            Some(ValidityIndicator::Invalid)
        );
        assert_eq!(
            verify(&kms, &owner, &uid, &test.msg, &test.sig[..10]).await?,
            Some(ValidityIndicator::Invalid)
        );

        // the scheme hashes the message itself
        let digested = kms
            .signature_verify(
                SignatureVerify {
                    unique_identifier: Some(UniqueIdentifier::TextString(uid.clone())),
                    digested_data: Some(vec![0; 32]),
                    signature_data: Some(test.sig.clone()),
                    ..Default::default()
                },
                &owner,
            )
            .await;
        assert_eq!(reason(digested), ErrorReason::Invalid_Field);

        // multi-part: the message in two parts, the signature on the final part
        let (first, second) = test.msg.split_at(50);
        let init = kms
            .signature_verify(
                SignatureVerify {
                    unique_identifier: Some(UniqueIdentifier::TextString(uid.clone())),
                    data: Some(first.to_vec()),
                    init_indicator: Some(true),
                    final_indicator: Some(false),
                    ..Default::default()
                },
                &owner,
            )
            .await?;
        assert_eq!(init.validity_indicator, None);
        let last = kms
            .signature_verify(
                SignatureVerify {
                    unique_identifier: Some(UniqueIdentifier::TextString(uid)),
                    data: Some(second.to_vec()),
                    signature_data: Some(test.sig.clone()),
                    correlation_value: init.correlation_value,
                    init_indicator: Some(false),
                    final_indicator: Some(true),
                    ..Default::default()
                },
                &owner,
            )
            .await?;
        assert_eq!(last.validity_indicator, Some(ValidityIndicator::Valid));
        Ok(())
    }

    #[tokio::test]
    async fn test_hss_lms_import_stores_raw_key_with_server_set_attributes() -> KResult<()> {
        log_init(option_env!("RUST_LOG"));
        let kms = test_kms().await?;
        let owner = UserId::from("hsslmsimport");
        let tc1 = rfc8554_test_case(1);

        // a wrong client length is overwritten by 8 * m
        let uid = kms
            .import(
                import_request(hss_public_key(&tc1.public_key, Some(42))),
                &owner,
            )
            .await?
            .unique_identifier
            .to_string();
        let attributes = kms
            .get_attributes(
                GetAttributes {
                    unique_identifier: Some(UniqueIdentifier::TextString(uid.clone())),
                    attribute_reference: None,
                },
                &owner,
            )
            .await?
            .attributes;
        assert_eq!(
            attributes.cryptographic_algorithm,
            Some(CryptographicAlgorithm::HSS_LMS)
        );
        assert_eq!(attributes.cryptographic_length, Some(256));
        assert_eq!(attributes.key_format_type, Some(KeyFormatType::Raw));

        // Get and Export (no format, or Raw) return the stored bytes
        let stored = kms.get(Get::from(uid.as_str()), &owner).await?.object;
        let stored_block = stored.key_block()?;
        assert_eq!(stored_block.key_bytes_ref()?, tc1.public_key.as_slice());
        assert_eq!(stored_block.cryptographic_length, Some(256));
        for key_format_type in [None, Some(KeyFormatType::Raw)] {
            let exported = kms
                .export(
                    Export {
                        key_format_type,
                        ..Export::from(uid.as_str())
                    },
                    &owner,
                )
                .await?
                .object;
            assert_eq!(
                exported.key_block()?.key_bytes_ref()?,
                tc1.public_key.as_slice()
            );
        }
        // no SPKI form
        let pkcs8 = kms
            .export(
                Export {
                    key_format_type: Some(KeyFormatType::PKCS8),
                    ..Export::from(uid.as_str())
                },
                &owner,
            )
            .await;
        assert!(pkcs8.unwrap_err().to_string().contains("PKCS8"));

        // SHA-256/192 (ACVP, L = 1) has a 192-bit length
        let acvp = hss_lms_verify_groups()?.remove(0);
        let uid = import_public_key(&kms, &owner, &acvp.public_key).await?;
        let stored = kms.get(Get::from(uid.as_str()), &owner).await?.object;
        assert_eq!(stored.key_block()?.cryptographic_length, Some(192));
        Ok(())
    }

    /// Without a client usage mask the key is Verify-only, so Encrypt never reaches it.
    #[tokio::test]
    async fn test_hss_lms_import_without_usage_mask_is_verify_only() -> KResult<()> {
        use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::requests::encrypt_request;

        log_init(option_env!("RUST_LOG"));
        let kms = test_kms().await?;
        let owner = UserId::from("hsslmsmask");
        let mut request = import_request(hss_public_key(&rfc8554_test_case(1).public_key, None));
        request.attributes.cryptographic_usage_mask = None;
        let uid = kms
            .import(request, &owner)
            .await?
            .unique_identifier
            .to_string();
        let attributes = kms
            .get_attributes(
                GetAttributes {
                    unique_identifier: Some(UniqueIdentifier::TextString(uid.clone())),
                    attribute_reference: None,
                },
                &owner,
            )
            .await?
            .attributes;
        assert_eq!(
            attributes.cryptographic_usage_mask,
            Some(CryptographicUsageMask::Verify)
        );
        let encrypted = kms
            .encrypt(
                encrypt_request(&uid, None, vec![1], None, None, None)?,
                &owner,
            )
            .await;
        assert!(
            matches!(encrypted, Err(KmsError::Kmip21Error(..))),
            "{encrypted:?}"
        );
        Ok(())
    }
}
