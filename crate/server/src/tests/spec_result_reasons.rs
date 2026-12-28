//! KMIP 2.1 result reasons and eligibility rules checked against the specification text
//! (issue #1686 and the `KMIPKit` report #1674).

use cosmian_kms_server_database::reexport::{
    cosmian_kmip::{
        kmip_0::kmip_types::{
            CryptographicUsageMask, ErrorReason, KeyWrapType, PaddingMethod, RevocationReason,
            RevocationReasonCode, State,
        },
        kmip_2_1::{
            extra::tagging::{EMPTY_TAGS, VENDOR_ID_COSMIAN},
            kmip_attributes::{Attribute, Attributes},
            kmip_data_structures::KeyWrappingSpecification,
            kmip_operations::{Certify, Encrypt, Get, Revoke, SetAttribute, Sign, SignatureVerify},
            kmip_types::{
                CertificateAttributes, CryptographicAlgorithm, CryptographicParameters,
                EncodingOption, EncryptionKeyInformation, UniqueIdentifier, ValidityIndicator,
                WrappingMethod,
            },
            requests::{
                create_rsa_key_pair_request, secret_data_create_request,
                symmetric_key_create_request,
            },
        },
    },
    cosmian_kms_crypto::crypto::wrap::unwrap_key_block,
};
use cosmian_logger::log_init;

use crate::{
    core::KMS,
    error::KmsError,
    middlewares::UserId,
    result::KResult,
    tests::test_utils::{
        assert_stored_wrapped_by_kek, https_clap_config, test_kms, test_kms_with_kek,
    },
};

/// KMIP 2.1 §6.1.17: RSA Encrypt with parameters it cannot apply (an AES algorithm or an
/// unsupported padding) is `Unsupported_Cryptographic_Parameters`, not `General_Failure`.
#[tokio::test]
async fn test_encrypt_rsa_with_aes_params_is_unsupported_cryptographic_parameters() -> KResult<()> {
    log_init(None);
    let kms = test_kms().await?;
    let owner = UserId::from("encrypt_rsa_aes_params");
    let key_pair = kms
        .create_key_pair(
            create_rsa_key_pair_request(VENDOR_ID_COSMIAN, None, EMPTY_TAGS, 2048, false, None)?,
            &owner,
        )
        .await?;
    for parameters in [
        CryptographicParameters {
            cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
            ..CryptographicParameters::default()
        },
        CryptographicParameters {
            cryptographic_algorithm: Some(CryptographicAlgorithm::RSA),
            padding_method: Some(PaddingMethod::ANSI_X923),
            ..CryptographicParameters::default()
        },
    ] {
        let err = kms
            .encrypt(
                Encrypt {
                    unique_identifier: Some(key_pair.public_key_unique_identifier.clone()),
                    cryptographic_parameters: Some(parameters),
                    data: Some(b"plaintext".to_vec().into()),
                    ..Encrypt::default()
                },
                &owner,
            )
            .await
            .expect_err("RSA Encrypt with AES parameters must fail");
        assert!(
            matches!(
                err,
                KmsError::Kmip21Error(ErrorReason::Unsupported_Cryptographic_Parameters, _)
            ),
            "{err:?}"
        );
    }
    Ok(())
}

/// `Get` of `uid` wrapped by `wrapping_key` with `wrapping_method`.
fn wrapped_get(
    uid: &UniqueIdentifier,
    wrapping_method: WrappingMethod,
    wrapping_key: &UniqueIdentifier,
) -> Get {
    Get {
        unique_identifier: Some(uid.clone()),
        key_wrapping_specification: Some(KeyWrappingSpecification {
            wrapping_method,
            encryption_key_information: Some(EncryptionKeyInformation {
                unique_identifier: wrapping_key.clone(),
                cryptographic_parameters: None,
            }),
            ..KeyWrappingSpecification::default()
        }),
        ..Get::default()
    }
}

/// KMIP 2.1 §11.62: only the Encrypt Wrapping Method is implemented. Another one is
/// `Feature_Not_Supported` (`Key_Wrap_Type_Not_Supported` is about the Key Wrap Type), and a
/// wrapping key of a type that cannot wrap is `Invalid_Object_Type`.
#[tokio::test]
async fn test_get_wrap_mac_sign_is_feature_not_supported() -> KResult<()> {
    log_init(None);
    let kms = test_kms().await?;
    let owner = UserId::from("get_wrap_mac_sign");
    let aes = || {
        symmetric_key_create_request(
            VENDOR_ID_COSMIAN,
            None,
            256,
            CryptographicAlgorithm::AES,
            EMPTY_TAGS,
            false,
            None,
        )
    };
    let key = kms.create(aes()?, &owner).await?.unique_identifier;
    let kek = kms.create(aes()?, &owner).await?.unique_identifier;
    for method in [
        WrappingMethod::MACSign,
        WrappingMethod::EncryptThenMACSign,
        WrappingMethod::MACSignThenEncrypt,
        WrappingMethod::TR31,
    ] {
        let err = kms
            .get(wrapped_get(&key, method, &kek), &owner)
            .await
            .expect_err("only the Encrypt wrapping method is supported");
        assert!(
            matches!(
                err,
                KmsError::Kmip21Error(ErrorReason::Feature_Not_Supported, _)
            ),
            "{method:?}: {err:?}"
        );
    }

    let secret = kms
        .create(
            secret_data_create_request(VENDOR_ID_COSMIAN, None, EMPTY_TAGS, false, None)?,
            &owner,
        )
        .await?
        .unique_identifier;
    let err = kms
        .get(wrapped_get(&key, WrappingMethod::Encrypt, &secret), &owner)
        .await
        .expect_err("Secret Data cannot wrap");
    assert!(
        matches!(
            err,
            KmsError::Kmip21Error(ErrorReason::Invalid_Object_Type, _)
        ),
        "{err:?}"
    );

    kms.get(wrapped_get(&key, WrappingMethod::Encrypt, &kek), &owner)
        .await?;
    Ok(())
}

/// KMIP 2.1 §2.1: a Certificate is a Managed Cryptographic Object, so Signature Verify (§6.1.56)
/// accepts its UID and verifies with its public key (no chain or trust validation).
#[tokio::test]
async fn test_signature_verify_with_certificate() -> KResult<()> {
    log_init(None);
    let kms = test_kms().await?;
    let owner = UserId::from("signature_verify_with_certificate");
    let key_pair = kms
        .create_key_pair(
            create_rsa_key_pair_request(VENDOR_ID_COSMIAN, None, EMPTY_TAGS, 2048, false, None)?,
            &owner,
        )
        .await?;
    // self-signed by the key pair
    let cert_id = kms
        .certify(
            Certify {
                unique_identifier: Some(key_pair.public_key_unique_identifier),
                attributes: Some(Attributes {
                    certificate_attributes: Some(Box::new(
                        CertificateAttributes::parse_subject_line("CN=signature-verify")?,
                    )),
                    activation_date: Some(time::OffsetDateTime::now_utc()),
                    ..Attributes::default()
                }),
                ..Certify::default()
            },
            &owner,
        )
        .await?
        .unique_identifier
        .to_string();
    let data = b"the message both ends sign".to_vec();
    let signature = kms
        .sign(
            Sign {
                unique_identifier: Some(key_pair.private_key_unique_identifier),
                data: Some(data.clone().into()),
                ..Sign::default()
            },
            &owner,
        )
        .await?
        .signature_data;
    let verify = |data: Vec<u8>| SignatureVerify {
        unique_identifier: Some(UniqueIdentifier::TextString(cert_id.clone())),
        data: Some(data),
        signature_data: signature.clone(),
        ..SignatureVerify::default()
    };
    let valid = kms.signature_verify(verify(data.clone()), &owner).await?;
    assert_eq!(valid.validity_indicator, Some(ValidityIndicator::Valid));
    let tampered = kms
        .signature_verify(verify(b"the message both ends sigN".to_vec()), &owner)
        .await?;
    assert_eq!(
        tampered.validity_indicator,
        Some(ValidityIndicator::Invalid)
    );

    // A certificate is a Signature Verify object type: one whose usage mask lacks Verify is
    // refused for its mask, not its type.
    kms.set_attribute(
        SetAttribute {
            unique_identifier: Some(UniqueIdentifier::TextString(cert_id.clone())),
            new_attribute: Attribute::CryptographicUsageMask(CryptographicUsageMask::Encrypt),
        },
        &owner,
    )
    .await?;
    let err = kms
        .signature_verify(verify(data), &owner)
        .await
        .expect_err("a certificate without the Verify usage must not verify");
    assert!(
        matches!(
            err,
            KmsError::Kmip21Error(ErrorReason::Incompatible_Cryptographic_Usage_Mask, _)
        ),
        "{err:?}"
    );
    Ok(())
}

/// KMIP 2.1 §6.1.19: Get does not forbid a Deactivated object (§4.57 only forbids applying
/// protection with it): Get returns the key material.
#[tokio::test]
async fn test_get_deactivated_key_succeeds() -> KResult<()> {
    log_init(None);
    let kms = test_kms().await?;
    let owner = UserId::from("get_deactivated_key");
    let uid = kms
        .create(
            symmetric_key_create_request(
                VENDOR_ID_COSMIAN,
                None,
                256,
                CryptographicAlgorithm::AES,
                EMPTY_TAGS,
                false,
                None,
            )?,
            &owner,
        )
        .await?
        .unique_identifier;
    kms.revoke(
        Revoke {
            unique_identifier: Some(uid.clone()),
            revocation_reason: RevocationReason {
                revocation_reason_code: RevocationReasonCode::Unspecified,
                revocation_message: None,
            },
            compromise_occurrence_date: None,
            cascade: false,
        },
        &owner,
    )
    .await?;
    let response = kms
        .get(
            Get {
                unique_identifier: Some(uid),
                ..Get::default()
            },
            &owner,
        )
        .await?;
    assert_eq!(
        response.object.key_block()?.key_bytes()?.len(),
        32,
        "the Deactivated key is returned with its key material"
    );
    Ok(())
}

/// Get of a revoked key returns its current lifecycle: the key block carries
/// `State = Deactivated` and the Deactivation Date set by Revoke, not the values sealed in
/// the key block when the key was stored wrapped by the server KEK.
#[tokio::test]
async fn test_get_deactivated_key_returns_current_state() -> KResult<()> {
    log_init(None);
    let (kms, kek_id) = test_kms_with_kek("kek-owner", https_clap_config).await?;
    let owner = UserId::from("get_deactivated_key_state");
    let uid = create_aes_256(&kms, &owner).await?;
    assert_stored_wrapped_by_kek(&kms, &uid.to_string(), &kek_id).await;
    revoke_unspecified(&kms, &uid, &owner).await?;
    let response = kms
        .get(
            Get {
                unique_identifier: Some(uid),
                key_wrap_type: Some(KeyWrapType::NotWrapped),
                ..Get::default()
            },
            &owner,
        )
        .await?;
    let attributes = response.object.attributes()?;
    assert_eq!(attributes.state, Some(State::Deactivated));
    assert!(attributes.deactivation_date.is_some());
    Ok(())
}

/// A KEK-stored key unwrapped then re-wrapped for a Get under a client key with `TTLVEncoding`
/// seals its whole Key Value, attributes included: once decoded, they carry the current
/// lifecycle too.
#[tokio::test]
async fn test_get_rewrapped_deactivated_key_encodes_current_state() -> KResult<()> {
    log_init(None);
    let (kms, kek_id) = test_kms_with_kek("kek-owner", https_clap_config).await?;
    let owner = UserId::from("get_rewrapped_deactivated_key_state");
    let uid = create_aes_256(&kms, &owner).await?;
    let wrapping_uid = create_aes_256(&kms, &owner).await?;
    assert_stored_wrapped_by_kek(&kms, &uid.to_string(), &kek_id).await;
    revoke_unspecified(&kms, &uid, &owner).await?;
    let mut wrapped = kms
        .get(
            Get {
                unique_identifier: Some(uid),
                key_wrap_type: Some(KeyWrapType::NotWrapped),
                key_wrapping_specification: Some(KeyWrappingSpecification {
                    encryption_key_information: Some(EncryptionKeyInformation {
                        unique_identifier: wrapping_uid.clone(),
                        cryptographic_parameters: None,
                    }),
                    encoding_option: Some(EncodingOption::TTLVEncoding),
                    ..KeyWrappingSpecification::default()
                }),
                ..Get::default()
            },
            &owner,
        )
        .await?
        .object;
    let wrapping_key = kms
        .get(
            Get {
                unique_identifier: Some(wrapping_uid),
                key_wrap_type: Some(KeyWrapType::NotWrapped),
                ..Get::default()
            },
            &owner,
        )
        .await?
        .object;
    unwrap_key_block(wrapped.key_block_mut()?, &wrapping_key)?;
    let attributes = wrapped.attributes()?;
    assert_eq!(attributes.state, Some(State::Deactivated));
    assert!(attributes.deactivation_date.is_some());
    Ok(())
}

async fn create_aes_256(kms: &KMS, owner: &UserId) -> KResult<UniqueIdentifier> {
    Ok(kms
        .create(
            symmetric_key_create_request(
                VENDOR_ID_COSMIAN,
                None,
                256,
                CryptographicAlgorithm::AES,
                EMPTY_TAGS,
                false,
                None,
            )?,
            owner,
        )
        .await?
        .unique_identifier)
}

async fn revoke_unspecified(kms: &KMS, uid: &UniqueIdentifier, owner: &UserId) -> KResult<()> {
    kms.revoke(
        Revoke {
            unique_identifier: Some(uid.clone()),
            revocation_reason: RevocationReason {
                revocation_reason_code: RevocationReasonCode::Unspecified,
                revocation_message: None,
            },
            compromise_occurrence_date: None,
            cascade: false,
        },
        owner,
    )
    .await?;
    Ok(())
}
