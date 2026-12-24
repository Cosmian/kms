use std::sync::Arc;

use cosmian_kms_client_utils::reexport::cosmian_kmip::kmip_2_1::kmip_types::{
    RecommendedCurve, UniqueIdentifier,
};
use cosmian_kms_server_database::reexport::{
    cosmian_kmip::{
        kmip_0::kmip_types::{ErrorReason, HashingAlgorithm, PaddingMethod},
        kmip_2_1::{
            extra::tagging::{EMPTY_TAGS, VENDOR_ID_COSMIAN},
            kmip_operations::{Get, Sign, SignResponse, SignatureVerify},
            kmip_types::{CryptographicParameters, DigitalSignatureAlgorithm, ValidityIndicator},
            requests::{EcKeyUsage, create_ec_key_pair_request, create_rsa_key_pair_request},
        },
    },
    cosmian_kms_crypto::openssl::kmip_public_key_to_openssl,
};
use cosmian_logger::log_init;
use openssl::{
    hash::MessageDigest,
    pkey::{PKey, Public},
    rsa::Padding,
    sign::Verifier,
};

use crate::{
    core::KMS, error::KmsError, middlewares::UserId, result::KResult, tests::test_utils::test_kms,
};

const TEST_DATA: &[u8] = b"Hello, world! This is a test message for signing.";
const TEST_DATA_DIGESTED: &[u8] =
    b"b93c92a057b6d5d9fc506c6cccb41d4a944ce1f8954d7e051aa5813e2aa75261";

/// Test signing and verification (with and without digested data)
async fn test_single_signature(
    kms: Arc<KMS>,
    owner: &UserId,
    private_key_id: &UniqueIdentifier,
    public_key_id: &UniqueIdentifier,
) -> KResult<()> {
    // Sign using the raw data
    let sign_request = Sign {
        unique_identifier: Some(private_key_id.clone()),
        data: Some(TEST_DATA.to_vec().into()),
        ..Default::default()
    };
    let sign_response: SignResponse = kms.sign(sign_request, owner).await?;
    assert_eq!(sign_response.unique_identifier, *private_key_id);
    assert!(sign_response.signature_data.is_some());

    // Verify signature using raw data
    let signature = sign_response.signature_data.clone().unwrap();
    // Test signature verification using the public key and raw data
    let verify_request = SignatureVerify {
        unique_identifier: Some(public_key_id.clone()),
        data: Some(TEST_DATA.to_vec()),
        signature_data: Some(signature.clone()),
        ..Default::default()
    };
    let verify_response = kms.signature_verify(verify_request, owner).await?;
    // Verify the signature verification response
    assert_eq!(verify_response.unique_identifier, public_key_id.clone());
    assert_eq!(
        verify_response.validity_indicator,
        Some(ValidityIndicator::Valid)
    );

    // Now test signing with digested data
    let sign_request = Sign {
        unique_identifier: Some(private_key_id.clone()),
        digested_data: Some(hex::decode(TEST_DATA_DIGESTED).unwrap()),
        ..Default::default()
    };
    let sign_response: SignResponse = kms.sign(sign_request, owner).await?;
    assert_eq!(sign_response.unique_identifier, *private_key_id);
    assert!(sign_response.signature_data.is_some());

    // Verify signature
    let signature = sign_response.signature_data.unwrap();
    // Test signature verification using the public key and digested data
    let verify_request = SignatureVerify {
        unique_identifier: Some(public_key_id.clone()),
        digested_data: Some(hex::decode(TEST_DATA_DIGESTED).unwrap()),
        signature_data: Some(signature.clone()),
        ..Default::default()
    };
    let verify_response = kms.signature_verify(verify_request, owner).await?;
    // Verify the signature verification response
    assert_eq!(verify_response.unique_identifier, public_key_id.clone());
    assert_eq!(
        verify_response.validity_indicator,
        Some(ValidityIndicator::Valid)
    );

    Ok(())
}

/// Test streaming signature verification with multiple calls
async fn test_streaming_signature_verification(
    kms: Arc<KMS>,
    owner: &UserId,
    private_key_id: &UniqueIdentifier,
    public_key_id: &UniqueIdentifier,
) -> KResult<()> {
    // First, create a signature using regular (non-streaming) sign
    let sign_request = Sign {
        unique_identifier: Some(private_key_id.clone()),
        data: Some(TEST_DATA.to_vec().into()),
        ..Default::default()
    };
    let sign_response: SignResponse = kms.sign(sign_request, owner).await?;
    let signature = sign_response.signature_data.unwrap();

    // Now test streaming verification
    // Split test data into chunks for streaming verification
    let chunk_size = TEST_DATA.len() / 3;
    let chunks: Vec<&[u8]> = TEST_DATA.chunks(chunk_size).collect();

    // First call - init with first chunk
    let init_request = SignatureVerify {
        unique_identifier: Some(public_key_id.clone()),
        data: Some(chunks[0].to_vec()),
        signature_data: None, // No signature data in init call
        init_indicator: Some(true),
        final_indicator: Some(false),
        ..Default::default()
    };

    let init_response = kms.signature_verify(init_request, owner).await?;
    assert_eq!(init_response.unique_identifier, public_key_id.clone());
    assert!(init_response.validity_indicator.is_none()); // No result yet
    let mut correlation_value = init_response.correlation_value;
    assert!(correlation_value.is_some());

    // Middle calls - continue with remaining chunks except the last
    for chunk in chunks.iter().skip(1).take(chunks.len() - 2) {
        let continue_request = SignatureVerify {
            unique_identifier: Some(public_key_id.clone()),
            data: Some(chunk.to_vec()),
            signature_data: None,
            correlation_value: correlation_value.clone(),
            init_indicator: Some(false),
            final_indicator: Some(false),
            ..Default::default()
        };

        let continue_response = kms.signature_verify(continue_request, owner).await?;
        assert_eq!(continue_response.unique_identifier, public_key_id.clone());
        assert!(continue_response.validity_indicator.is_none()); // No result yet
        correlation_value = continue_response.correlation_value;
        assert!(correlation_value.is_some());
    }

    // Final call - finalize with last chunk and signature
    let final_request = SignatureVerify {
        unique_identifier: Some(public_key_id.clone()),
        data: Some(chunks.last().unwrap().to_vec()),
        signature_data: Some(signature),
        correlation_value: correlation_value.clone(),
        init_indicator: Some(false),
        final_indicator: Some(true),
        ..Default::default()
    };
    let final_response = kms.signature_verify(final_request, owner).await?;

    assert_eq!(final_response.unique_identifier, public_key_id.clone());
    assert_eq!(
        final_response.validity_indicator,
        Some(ValidityIndicator::Valid)
    );
    assert!(final_response.correlation_value.is_none()); // No correlation value in final response

    // Multi-part Sign: the chunks signed in parts verify as one message
    let mut sign_cv = None;
    let mut multi_part_signature = None;
    for (i, chunk) in chunks.iter().enumerate() {
        let response = kms
            .sign(
                Sign {
                    unique_identifier: Some(private_key_id.clone()),
                    data: Some(chunk.to_vec().into()),
                    correlation_value: sign_cv.clone(),
                    init_indicator: (i == 0).then_some(true),
                    final_indicator: (i == chunks.len() - 1).then_some(true),
                    ..Default::default()
                },
                owner,
            )
            .await?;
        sign_cv = response.correlation_value;
        multi_part_signature = response.signature_data;
    }
    assert!(sign_cv.is_none());
    let verify = kms
        .signature_verify(
            SignatureVerify {
                unique_identifier: Some(public_key_id.clone()),
                data: Some(TEST_DATA.to_vec()),
                signature_data: multi_part_signature,
                ..Default::default()
            },
            owner,
        )
        .await?;
    assert_eq!(verify.validity_indicator, Some(ValidityIndicator::Valid));

    Ok(())
}

#[tokio::test]
async fn test_sign_rsa() -> KResult<()> {
    log_init(None);

    let kms = test_kms().await?;
    let owner = UserId::from("test_user_rsa_sign");

    // Create RSA key pair
    let request = create_rsa_key_pair_request(
        VENDOR_ID_COSMIAN,
        None,       // private_key_id
        EMPTY_TAGS, // tags
        2048,       // cryptographic_length
        false,      // sensitive
        None,       // wrapping_key_id
    )?;
    let response = kms.create_key_pair(request, &owner).await?;

    // Test single-call signature
    test_single_signature(
        kms.clone(),
        &owner,
        &response.private_key_unique_identifier,
        &response.public_key_unique_identifier,
    )
    .await?;

    // Test streaming signature verification
    test_streaming_signature_verification(
        kms.clone(),
        &owner,
        &response.private_key_unique_identifier,
        &response.public_key_unique_identifier,
    )
    .await
}

/// Helper function to test signing for elliptic curves
async fn test_sign_ec_curve(curve: RecommendedCurve, test_name: &str) -> KResult<()> {
    log_init(None);

    let kms = test_kms().await?;
    let owner = UserId::from(format!("test_user_{test_name}_sign"));

    // Create EC key pair with specified curve
    let request = create_ec_key_pair_request(
        VENDOR_ID_COSMIAN,
        None,       // private_key_id
        EMPTY_TAGS, // tags
        curve,      // curve
        EcKeyUsage::SignAndKeyAgreement,
        false, // sensitive
        None,  // wrapping_key_id
    )?;
    let response = kms.create_key_pair(request, &owner).await?;

    // Test single-call signature
    test_single_signature(
        kms.clone(),
        &owner,
        &response.private_key_unique_identifier,
        &response.public_key_unique_identifier,
    )
    .await?;

    // Test streaming signature verification
    test_streaming_signature_verification(
        kms.clone(),
        &owner,
        &response.private_key_unique_identifier,
        &response.public_key_unique_identifier,
    )
    .await
}

#[tokio::test]
async fn test_sign_ecdsa_p256() -> KResult<()> {
    test_sign_ec_curve(RecommendedCurve::P256, "p256_rfc6979").await
}

#[tokio::test]
async fn test_sign_ecdsa_p384() -> KResult<()> {
    test_sign_ec_curve(RecommendedCurve::P384, "p384").await
}

#[tokio::test]
async fn test_sign_eddsa() -> KResult<()> {
    test_sign_ec_curve(RecommendedCurve::CURVEED25519, "eddsa").await
}

#[tokio::test]
async fn test_sign_ecdsa_k256() -> KResult<()> {
    test_sign_ec_curve(RecommendedCurve::SECP256K1, "k256_rfc6979").await
}

#[tokio::test]
async fn test_sign_ecdsa_p521() -> KResult<()> {
    test_sign_ec_curve(RecommendedCurve::P521, "p521").await
}

/// Creates an RSA-2048 key pair; the private key stores `stored` as its Cryptographic
/// Parameters. Returns the private key id and the OpenSSL public key.
async fn rsa_key_pair(
    kms: &KMS,
    owner: &UserId,
    stored: Option<CryptographicParameters>,
) -> KResult<(UniqueIdentifier, PKey<Public>)> {
    let mut request =
        create_rsa_key_pair_request(VENDOR_ID_COSMIAN, None, EMPTY_TAGS, 2048, false, None)?;
    if let Some(attributes) = request.private_key_attributes.as_mut() {
        attributes.cryptographic_parameters = stored;
    }
    let response = kms.create_key_pair(request, owner).await?;
    let public_key = kms
        .get(Get::from(&response.public_key_unique_identifier), owner)
        .await?
        .object;
    Ok((
        response.private_key_unique_identifier,
        kmip_public_key_to_openssl(&public_key)?,
    ))
}

fn sign_params(
    padding_method: Option<PaddingMethod>,
    hashing_algorithm: Option<HashingAlgorithm>,
    digital_signature_algorithm: Option<DigitalSignatureAlgorithm>,
) -> CryptographicParameters {
    CryptographicParameters {
        padding_method,
        hashing_algorithm,
        digital_signature_algorithm,
        ..Default::default()
    }
}

fn openssl_verifies(
    public_key: &PKey<Public>,
    padding: Padding,
    md: MessageDigest,
    signature: &[u8],
) -> bool {
    let mut verifier = Verifier::new(md, public_key).unwrap();
    verifier.set_rsa_padding(padding).unwrap();
    verifier
        .verify_oneshot(signature, TEST_DATA)
        .unwrap_or(false)
}

/// KMIP 2.1 §4.16: the request's signature scheme replaces the stored one as a group.
#[tokio::test]
async fn test_sign_rsa_request_padding_overrides_stored_scheme() -> KResult<()> {
    log_init(None);
    let kms = test_kms().await?;
    let owner = UserId::from("test_user_rsa_sign_stored_pss");
    let stored = Some(sign_params(
        Some(PaddingMethod::PSS),
        Some(HashingAlgorithm::SHA384),
        Some(DigitalSignatureAlgorithm::RSASSAPSS),
    ));
    let (private_key_id, public_key) = rsa_key_pair(&kms, &owner, stored).await?;
    let sign = |cryptographic_parameters| Sign {
        unique_identifier: Some(private_key_id.clone()),
        cryptographic_parameters,
        data: Some(TEST_DATA.to_vec().into()),
        ..Default::default()
    };

    // No request parameters: the stored RSASSA-PSS SHA-384 applies.
    let signature = kms.sign(sign(None), &owner).await?.signature_data.unwrap();
    assert!(openssl_verifies(
        &public_key,
        Padding::PKCS1_PSS,
        MessageDigest::sha384(),
        &signature
    ));

    // Request PKCS#1 v1.5: none of the stored scheme fields are inherited (hash = SHA-256).
    let signature = kms
        .sign(
            sign(Some(sign_params(Some(PaddingMethod::PKCS1v15), None, None))),
            &owner,
        )
        .await?
        .signature_data
        .unwrap();
    assert!(openssl_verifies(
        &public_key,
        Padding::PKCS1,
        MessageDigest::sha256(),
        &signature
    ));
    Ok(())
}

/// A multi-part Sign keeps the PKCS#1 v1.5 scheme of its initial part.
#[tokio::test]
async fn test_sign_rsa_multi_part_pkcs1v15() -> KResult<()> {
    log_init(None);
    let kms = test_kms().await?;
    let owner = UserId::from("test_user_rsa_sign_multi_part_pkcs1v15");
    let (private_key_id, public_key) = rsa_key_pair(&kms, &owner, None).await?;
    let chunks: Vec<&[u8]> = TEST_DATA.chunks(TEST_DATA.len() / 3).collect();
    let mut correlation_value = None;
    let mut signature = None;
    for (i, chunk) in chunks.iter().enumerate() {
        let response = kms
            .sign(
                Sign {
                    unique_identifier: Some(private_key_id.clone()),
                    cryptographic_parameters: if i == 0 {
                        Some(sign_params(
                            Some(PaddingMethod::PKCS1v15),
                            Some(HashingAlgorithm::SHA256),
                            None,
                        ))
                    } else {
                        None
                    },
                    data: Some(chunk.to_vec().into()),
                    correlation_value: correlation_value.clone(),
                    init_indicator: (i == 0).then_some(true),
                    final_indicator: (i == chunks.len() - 1).then_some(true),
                    ..Default::default()
                },
                &owner,
            )
            .await?;
        correlation_value = response.correlation_value;
        signature = response.signature_data;
    }
    assert!(openssl_verifies(
        &public_key,
        Padding::PKCS1,
        MessageDigest::sha256(),
        &signature.unwrap()
    ));
    Ok(())
}

/// Contradictory scheme fields, or a hash whose length differs from the Digested Data, are
/// refused with `Bad_Cryptographic_Parameters`.
#[tokio::test]
async fn test_sign_rsa_contradictory_parameters() -> KResult<()> {
    log_init(None);
    let kms = test_kms().await?;
    let owner = UserId::from("test_user_rsa_sign_contradictory");
    let (private_key_id, _) = rsa_key_pair(&kms, &owner, None).await?;
    let requests = [
        Sign {
            unique_identifier: Some(private_key_id.clone()),
            cryptographic_parameters: Some(sign_params(
                Some(PaddingMethod::PSS),
                None,
                Some(DigitalSignatureAlgorithm::SHA256WithRSAEncryption),
            )),
            data: Some(TEST_DATA.to_vec().into()),
            ..Default::default()
        },
        Sign {
            unique_identifier: Some(private_key_id.clone()),
            cryptographic_parameters: Some(sign_params(None, Some(HashingAlgorithm::SHA384), None)),
            digested_data: Some(vec![0; 32]),
            ..Default::default()
        },
    ];
    for request in requests {
        let error = kms.sign(request, &owner).await.unwrap_err();
        assert!(
            matches!(
                error,
                KmsError::Kmip21Error(ErrorReason::Bad_Cryptographic_Parameters, _)
            ),
            "{error:?}"
        );
    }
    Ok(())
}

/// FIPS builds keep refusing SHA-1 RSA signatures, whatever the padding.
#[cfg(not(feature = "non-fips"))]
#[tokio::test]
async fn test_sign_rsa_sha1_refused_in_fips() -> KResult<()> {
    log_init(None);
    let kms = test_kms().await?;
    let owner = UserId::from("test_user_rsa_sign_sha1_fips");
    let (private_key_id, _) = rsa_key_pair(&kms, &owner, None).await?;
    for padding in [PaddingMethod::PKCS1v15, PaddingMethod::PSS] {
        let request = Sign {
            unique_identifier: Some(private_key_id.clone()),
            cryptographic_parameters: Some(sign_params(
                Some(padding),
                Some(HashingAlgorithm::SHA1),
                None,
            )),
            data: Some(TEST_DATA.to_vec().into()),
            ..Default::default()
        };
        kms.sign(request, &owner).await.unwrap_err();
    }
    Ok(())
}
