//! KMIP 2.1 result reasons and eligibility rules checked against the specification text
//! (issue #1686 and the KMIPKit report #1674).

use cosmian_kms_server_database::reexport::cosmian_kmip::{
    kmip_0::kmip_types::{ErrorReason, PaddingMethod},
    kmip_2_1::{
        extra::tagging::{EMPTY_TAGS, VENDOR_ID_COSMIAN},
        kmip_data_structures::KeyWrappingSpecification,
        kmip_operations::{Encrypt, Get},
        kmip_types::{
            CryptographicAlgorithm, CryptographicParameters, EncryptionKeyInformation,
            UniqueIdentifier, WrappingMethod,
        },
        requests::{
            create_rsa_key_pair_request, secret_data_create_request, symmetric_key_create_request,
        },
    },
};
use cosmian_logger::log_init;

use crate::{error::KmsError, middlewares::UserId, result::KResult, tests::test_utils::test_kms};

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

/// KMIP 2.1 §11.29: only the Encrypt Wrapping Method is implemented. Another one is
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
