//! KMIP 2.1 result reasons and eligibility rules checked against the specification text
//! (issue #1686 and the KMIPKit report #1674).

use cosmian_kms_server_database::reexport::cosmian_kmip::{
    kmip_0::kmip_types::{ErrorReason, PaddingMethod},
    kmip_2_1::{
        extra::tagging::{EMPTY_TAGS, VENDOR_ID_COSMIAN},
        kmip_operations::Encrypt,
        kmip_types::{CryptographicAlgorithm, CryptographicParameters},
        requests::create_rsa_key_pair_request,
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
