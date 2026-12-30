use std::sync::Arc;

use cosmian_kms_client_utils::reexport::cosmian_kmip::kmip_2_1::kmip_types::{
    RecommendedCurve, UniqueIdentifier,
};
#[cfg(feature = "non-fips")]
use cosmian_kms_server_database::reexport::cosmian_kmip::{
    kmip_0::kmip_types::CryptographicUsageMask,
    kmip_2_1::{
        kmip_attributes::Attributes,
        kmip_objects::ObjectType,
        kmip_operations::{Create, CreateKeyPair},
        kmip_types::{CryptographicAlgorithm, KeyFormatType},
    },
    time_normalize,
};
use cosmian_kms_server_database::reexport::{
    cosmian_kmip::{
        kmip_0::kmip_types::{ErrorReason, HashingAlgorithm, PaddingMethod},
        kmip_2_1::{
            extra::tagging::{EMPTY_TAGS, VENDOR_ID_COSMIAN},
            kmip_operations::{Get, Sign, SignResponse, SignatureVerify},
            kmip_types::{CryptographicParameters, DigitalSignatureAlgorithm, ValidityIndicator},
            requests::{
                EcKeyUsage, create_ec_key_pair_request, create_pqc_key_pair_request,
                create_rsa_key_pair_request,
            },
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

/// A Brainpool key pair (RFC 5639) signs and verifies on the generic OpenSSL ECDSA path.
#[cfg(feature = "non-fips")]
#[tokio::test]
async fn test_sign_ecdsa_brainpool_p256r1() -> KResult<()> {
    test_sign_ec_curve(RecommendedCurve::BRAINPOOLP256R1, "brainpool_p256r1").await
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

/// Creates a DSA key pair of `bits` with the given private key usage mask. Returns the private
/// key id, the public key id and the exported SPKI of the public key as an OpenSSL key.
#[cfg(feature = "non-fips")]
async fn dsa_key_pair(
    kms: &KMS,
    owner: &UserId,
    bits: i32,
    private_key_usage_mask: Option<CryptographicUsageMask>,
) -> KResult<(UniqueIdentifier, UniqueIdentifier, PKey<Public>)> {
    let request = CreateKeyPair {
        common_attributes: Some(Attributes {
            cryptographic_algorithm: Some(CryptographicAlgorithm::DSA),
            cryptographic_length: Some(bits),
            activation_date: Some(time_normalize()?),
            ..Attributes::default()
        }),
        private_key_attributes: Some(Attributes {
            cryptographic_usage_mask: private_key_usage_mask,
            ..Attributes::default()
        }),
        ..CreateKeyPair::default()
    };
    let response = kms.create_key_pair(request, owner).await?;
    // Export the public key as SPKI DER
    let public_key = kms
        .get(
            Get {
                unique_identifier: Some(response.public_key_unique_identifier.clone()),
                key_format_type: Some(KeyFormatType::PKCS8),
                ..Get::default()
            },
            owner,
        )
        .await?
        .object;
    let spki = public_key.key_block()?.pkcs_der_bytes()?;
    Ok((
        response.private_key_unique_identifier,
        response.public_key_unique_identifier,
        PKey::public_key_from_der(&spki)?,
    ))
}

/// The `SignatureVerify` result of `signature` over `data` (a digest when `digested`).
#[cfg(feature = "non-fips")]
async fn kms_verify(
    kms: &KMS,
    owner: &UserId,
    key_id: &UniqueIdentifier,
    params: Option<CryptographicParameters>,
    data: &[u8],
    digested: bool,
    signature: Vec<u8>,
) -> KResult<Option<ValidityIndicator>> {
    let (data, digested_data) = if digested {
        (None, Some(data.to_vec()))
    } else {
        (Some(data.to_vec()), None)
    };
    Ok(kms
        .signature_verify(
            SignatureVerify {
                unique_identifier: Some(key_id.clone()),
                cryptographic_parameters: params,
                data,
                digested_data,
                signature_data: Some(signature),
                ..Default::default()
            },
            owner,
        )
        .await?
        .validity_indicator)
}

/// DSA (FIPS 186-4) 2048 and 3072 sign and verify through the KMS for every supported hash and
/// for Digested Data; the DER signatures verify with plain OpenSSL and the exported SPKI.
#[cfg(feature = "non-fips")]
#[tokio::test]
async fn test_sign_dsa() -> KResult<()> {
    log_init(None);
    let kms = test_kms().await?;
    let owner = UserId::from("test_user_dsa_sign");
    for bits in [2048, 3072] {
        let (private_key_id, public_key_id, spki) = dsa_key_pair(&kms, &owner, bits, None).await?;
        for (params, md) in [
            (None, MessageDigest::sha256()),
            (
                Some(sign_params(None, Some(HashingAlgorithm::SHA224), None)),
                MessageDigest::sha224(),
            ),
            (
                Some(sign_params(None, Some(HashingAlgorithm::SHA256), None)),
                MessageDigest::sha256(),
            ),
            (
                Some(sign_params(None, Some(HashingAlgorithm::SHA384), None)),
                MessageDigest::sha384(),
            ),
            (
                Some(sign_params(None, Some(HashingAlgorithm::SHA512), None)),
                MessageDigest::sha512(),
            ),
            (
                Some(sign_params(
                    None,
                    None,
                    Some(DigitalSignatureAlgorithm::DSAWithSHA224),
                )),
                MessageDigest::sha224(),
            ),
            (
                Some(sign_params(
                    None,
                    None,
                    Some(DigitalSignatureAlgorithm::DSAWithSHA256),
                )),
                MessageDigest::sha256(),
            ),
        ] {
            let signature = kms
                .sign(
                    Sign {
                        unique_identifier: Some(private_key_id.clone()),
                        cryptographic_parameters: params.clone(),
                        data: Some(TEST_DATA.to_vec().into()),
                        ..Default::default()
                    },
                    &owner,
                )
                .await?
                .signature_data
                .expect("signature");
            assert!(
                Verifier::new(md, &spki)?.verify_oneshot(&signature, TEST_DATA)?,
                "{bits} {params:?}"
            );
            assert_eq!(
                kms_verify(
                    &kms,
                    &owner,
                    &public_key_id,
                    params.clone(),
                    TEST_DATA,
                    false,
                    signature.clone()
                )
                .await?,
                Some(ValidityIndicator::Valid)
            );
            let mut tampered = signature;
            let last = tampered.len() - 1;
            tampered[last] ^= 0x01;
            assert_eq!(
                kms_verify(
                    &kms,
                    &owner,
                    &public_key_id,
                    params.clone(),
                    TEST_DATA,
                    false,
                    tampered
                )
                .await?,
                Some(ValidityIndicator::Invalid)
            );

            // Digested Data: the given digest is signed as is
            let digest = openssl::hash::hash(md, TEST_DATA)?.to_vec();
            let signature = kms
                .sign(
                    Sign {
                        unique_identifier: Some(private_key_id.clone()),
                        cryptographic_parameters: params.clone(),
                        digested_data: Some(digest.clone()),
                        ..Default::default()
                    },
                    &owner,
                )
                .await?
                .signature_data
                .expect("signature");
            assert!(Verifier::new(md, &spki)?.verify_oneshot(&signature, TEST_DATA)?);
            assert_eq!(
                kms_verify(
                    &kms,
                    &owner,
                    &public_key_id,
                    params,
                    &digest,
                    true,
                    signature
                )
                .await?,
                Some(ValidityIndicator::Valid)
            );
        }
    }
    Ok(())
}

/// DSA refuses SHA-1 and a contradictory hash, and a private key without the Sign usage.
#[cfg(feature = "non-fips")]
#[tokio::test]
async fn test_sign_dsa_refusals() -> KResult<()> {
    log_init(None);
    let kms = test_kms().await?;
    let owner = UserId::from("test_user_dsa_sign_refusals");
    let (private_key_id, _, _) = dsa_key_pair(&kms, &owner, 2048, None).await?;
    for (params, reason) in [
        (
            sign_params(None, Some(HashingAlgorithm::SHA1), None),
            ErrorReason::Unsupported_Cryptographic_Parameters,
        ),
        (
            sign_params(None, None, Some(DigitalSignatureAlgorithm::DSAWithSHA1)),
            ErrorReason::Unsupported_Cryptographic_Parameters,
        ),
        (
            sign_params(
                None,
                Some(HashingAlgorithm::SHA512),
                Some(DigitalSignatureAlgorithm::DSAWithSHA256),
            ),
            ErrorReason::Bad_Cryptographic_Parameters,
        ),
    ] {
        let error = kms
            .sign(
                Sign {
                    unique_identifier: Some(private_key_id.clone()),
                    cryptographic_parameters: Some(params.clone()),
                    data: Some(TEST_DATA.to_vec().into()),
                    ..Default::default()
                },
                &owner,
            )
            .await
            .expect_err("refused DSA signature parameters");
        assert!(
            matches!(&error, KmsError::Kmip21Error(r, _) if *r == reason),
            "{params:?}: {error:?}"
        );
    }

    let (verify_only, _, _) =
        dsa_key_pair(&kms, &owner, 2048, Some(CryptographicUsageMask::Verify)).await?;
    let error = kms
        .sign(
            Sign {
                unique_identifier: Some(verify_only),
                data: Some(TEST_DATA.to_vec().into()),
                ..Default::default()
            },
            &owner,
        )
        .await
        .expect_err("a private key without the Sign usage must not sign");
    assert!(
        matches!(
            error,
            KmsError::Kmip21Error(ErrorReason::Incompatible_Cryptographic_Usage_Mask, _)
        ),
        "{error:?}"
    );
    Ok(())
}

/// A Transparent DSA private key of the legacy `Create` path signs; its public component
/// verifies the signature.
#[cfg(feature = "non-fips")]
#[tokio::test]
async fn test_sign_dsa_transparent_private_key() -> KResult<()> {
    log_init(None);
    let kms = test_kms().await?;
    let owner = UserId::from("test_user_dsa_sign_transparent");
    let private_key_id = kms
        .create(
            Create {
                object_type: ObjectType::PrivateKey,
                attributes: Attributes {
                    cryptographic_algorithm: Some(CryptographicAlgorithm::DSA),
                    cryptographic_length: Some(2048),
                    cryptographic_usage_mask: Some(
                        CryptographicUsageMask::Sign | CryptographicUsageMask::Verify,
                    ),
                    object_type: Some(ObjectType::PrivateKey),
                    activation_date: Some(time_normalize()?),
                    ..Attributes::default()
                },
                protection_storage_masks: None,
            },
            &owner,
        )
        .await?
        .unique_identifier;
    let signature = kms
        .sign(
            Sign {
                unique_identifier: Some(private_key_id.clone()),
                data: Some(TEST_DATA.to_vec().into()),
                ..Default::default()
            },
            &owner,
        )
        .await?
        .signature_data
        .expect("signature");
    assert_eq!(
        kms_verify(
            &kms,
            &owner,
            &private_key_id,
            None,
            TEST_DATA,
            false,
            signature
        )
        .await?,
        Some(ValidityIndicator::Valid)
    );
    Ok(())
}

/// Creates the key pair of `request`; returns its private and public key ids.
async fn key_pair(
    kms: &KMS,
    owner: &UserId,
    request: CreateKeyPair,
) -> KResult<(UniqueIdentifier, UniqueIdentifier)> {
    let response = kms.create_key_pair(request, owner).await?;
    Ok((
        response.private_key_unique_identifier,
        response.public_key_unique_identifier,
    ))
}

fn ec_key_pair_request(curve: RecommendedCurve) -> KResult<CreateKeyPair> {
    Ok(create_ec_key_pair_request(
        VENDOR_ID_COSMIAN,
        None,
        EMPTY_TAGS,
        curve,
        EcKeyUsage::SignAndKeyAgreement,
        false,
        None,
    )?)
}

fn algorithm_params(algorithm: CryptographicAlgorithm) -> CryptographicParameters {
    CryptographicParameters {
        cryptographic_algorithm: Some(algorithm),
        ..Default::default()
    }
}

/// Signs then verifies `TEST_DATA` with `params` on both requests.
async fn sign_and_verify(
    kms: &KMS,
    owner: &UserId,
    (private_key_id, public_key_id): &(UniqueIdentifier, UniqueIdentifier),
    params: CryptographicParameters,
) -> KResult<()> {
    let signature = kms
        .sign(
            Sign {
                unique_identifier: Some(private_key_id.clone()),
                cryptographic_parameters: Some(params.clone()),
                data: Some(TEST_DATA.to_vec().into()),
                ..Default::default()
            },
            owner,
        )
        .await?
        .signature_data;
    let verify = kms
        .signature_verify(
            SignatureVerify {
                unique_identifier: Some(public_key_id.clone()),
                cryptographic_parameters: Some(params.clone()),
                data: Some(TEST_DATA.to_vec()),
                signature_data: signature,
                ..Default::default()
            },
            owner,
        )
        .await?;
    assert_eq!(
        verify.validity_indicator,
        Some(ValidityIndicator::Valid),
        "{params:?}"
    );
    Ok(())
}

/// Sign and `SignatureVerify` both refuse `params` with `Bad_Cryptographic_Parameters`.
async fn assert_refused(
    kms: &KMS,
    owner: &UserId,
    (private_key_id, public_key_id): &(UniqueIdentifier, UniqueIdentifier),
    params: CryptographicParameters,
) {
    let sign = kms
        .sign(
            Sign {
                unique_identifier: Some(private_key_id.clone()),
                cryptographic_parameters: Some(params.clone()),
                data: Some(TEST_DATA.to_vec().into()),
                ..Default::default()
            },
            owner,
        )
        .await
        .map(|_| ());
    let verify = kms
        .signature_verify(
            SignatureVerify {
                unique_identifier: Some(public_key_id.clone()),
                cryptographic_parameters: Some(params.clone()),
                data: Some(TEST_DATA.to_vec()),
                signature_data: Some(vec![0; 64]),
                ..Default::default()
            },
            owner,
        )
        .await
        .map(|_| ());
    for result in [sign, verify] {
        assert!(
            matches!(
                result,
                Err(KmsError::Kmip21Error(
                    ErrorReason::Bad_Cryptographic_Parameters,
                    _
                ))
            ),
            "{params:?}: {result:?}"
        );
    }
}

/// #1887: a request `Cryptographic Algorithm` of another family than the RSA or EC key is
/// refused instead of being ignored; the key's own family (and EC's aliases) is accepted.
#[tokio::test]
async fn test_sign_refuses_algorithm_contradicting_rsa_and_ec_keys() -> KResult<()> {
    log_init(None);
    let kms = test_kms().await?;
    let owner = UserId::from("test_user_sign_algorithm_contradicts_rsa_ec");

    let ec = key_pair(&kms, &owner, ec_key_pair_request(RecommendedCurve::P256)?).await?;
    assert_refused(
        &kms,
        &owner,
        &ec,
        algorithm_params(CryptographicAlgorithm::RSA),
    )
    .await;
    for accepted in [
        CryptographicAlgorithm::ECDSA,
        CryptographicAlgorithm::EC,
        CryptographicAlgorithm::ECDH,
    ] {
        sign_and_verify(&kms, &owner, &ec, algorithm_params(accepted)).await?;
    }
    sign_and_verify(&kms, &owner, &ec, CryptographicParameters::default()).await?;

    let rsa = key_pair(
        &kms,
        &owner,
        create_rsa_key_pair_request(VENDOR_ID_COSMIAN, None, EMPTY_TAGS, 2048, false, None)?,
    )
    .await?;
    for refused in [CryptographicAlgorithm::EC, CryptographicAlgorithm::ECDSA] {
        assert_refused(&kms, &owner, &rsa, algorithm_params(refused)).await;
    }
    sign_and_verify(
        &kms,
        &owner,
        &rsa,
        algorithm_params(CryptographicAlgorithm::RSA),
    )
    .await?;

    // Multi-part: the initial part's parameters are checked when the final part signs.
    let init = kms
        .sign(
            Sign {
                unique_identifier: Some(ec.0.clone()),
                cryptographic_parameters: Some(algorithm_params(CryptographicAlgorithm::RSA)),
                data: Some(TEST_DATA.to_vec().into()),
                init_indicator: Some(true),
                ..Default::default()
            },
            &owner,
        )
        .await?;
    let error = kms
        .sign(
            Sign {
                unique_identifier: Some(ec.0.clone()),
                data: Some(TEST_DATA.to_vec().into()),
                correlation_value: init.correlation_value,
                final_indicator: Some(true),
                ..Default::default()
            },
            &owner,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(
            error,
            KmsError::Kmip21Error(ErrorReason::Bad_Cryptographic_Parameters, _)
        ),
        "{error:?}"
    );
    Ok(())
}

/// #1887: `EdDSA` keys refuse another curve's algorithm, `ECDSA` and any Digital Signature
/// Algorithm; a Hashing Algorithm is ignored by pure `EdDSA` and tolerated.
#[tokio::test]
async fn test_sign_refuses_parameters_contradicting_eddsa_keys() -> KResult<()> {
    log_init(None);
    let kms = test_kms().await?;
    let owner = UserId::from("test_user_sign_algorithm_contradicts_eddsa");

    let ed25519 = key_pair(
        &kms,
        &owner,
        ec_key_pair_request(RecommendedCurve::CURVEED25519)?,
    )
    .await?;
    for refused in [
        CryptographicAlgorithm::Ed448,
        CryptographicAlgorithm::ECDSA,
        CryptographicAlgorithm::AES,
    ] {
        assert_refused(&kms, &owner, &ed25519, algorithm_params(refused)).await;
    }
    assert_refused(
        &kms,
        &owner,
        &ed25519,
        sign_params(None, None, Some(DigitalSignatureAlgorithm::ECDSAWithSHA256)),
    )
    .await;
    for accepted in [CryptographicAlgorithm::Ed25519, CryptographicAlgorithm::EC] {
        sign_and_verify(&kms, &owner, &ed25519, algorithm_params(accepted)).await?;
    }
    sign_and_verify(
        &kms,
        &owner,
        &ed25519,
        sign_params(None, Some(HashingAlgorithm::SHA256), None),
    )
    .await?;

    let ed448 = key_pair(
        &kms,
        &owner,
        ec_key_pair_request(RecommendedCurve::CURVEED448)?,
    )
    .await?;
    assert_refused(
        &kms,
        &owner,
        &ed448,
        algorithm_params(CryptographicAlgorithm::Ed25519),
    )
    .await;
    sign_and_verify(
        &kms,
        &owner,
        &ed448,
        algorithm_params(CryptographicAlgorithm::Ed448),
    )
    .await
}

/// #1887: ML-DSA and SLH-DSA keys accept only their own parameter set and no Digital
/// Signature Algorithm; a Hashing Algorithm (sent by audit checkpoints) is tolerated.
#[tokio::test]
async fn test_sign_refuses_parameters_contradicting_pqc_keys() -> KResult<()> {
    log_init(None);
    let kms = test_kms().await?;
    let owner = UserId::from("test_user_sign_algorithm_contradicts_pqc");
    let pqc =
        |algorithm| create_pqc_key_pair_request(VENDOR_ID_COSMIAN, EMPTY_TAGS, algorithm, false);

    let ml_dsa_44 = key_pair(&kms, &owner, pqc(CryptographicAlgorithm::MLDSA_44)?).await?;
    for refused in [
        CryptographicAlgorithm::MLDSA_87,
        CryptographicAlgorithm::SLHDSA_SHA2_128s,
    ] {
        assert_refused(&kms, &owner, &ml_dsa_44, algorithm_params(refused)).await;
    }
    assert_refused(
        &kms,
        &owner,
        &ml_dsa_44,
        sign_params(None, None, Some(DigitalSignatureAlgorithm::ECDSAWithSHA256)),
    )
    .await;
    sign_and_verify(
        &kms,
        &owner,
        &ml_dsa_44,
        algorithm_params(CryptographicAlgorithm::MLDSA_44),
    )
    .await?;
    sign_and_verify(
        &kms,
        &owner,
        &ml_dsa_44,
        sign_params(None, Some(HashingAlgorithm::SHA256), None),
    )
    .await?;

    let slh_dsa = key_pair(&kms, &owner, pqc(CryptographicAlgorithm::SLHDSA_SHA2_128s)?).await?;
    assert_refused(
        &kms,
        &owner,
        &slh_dsa,
        algorithm_params(CryptographicAlgorithm::SLHDSA_SHA2_128f),
    )
    .await;
    sign_and_verify(
        &kms,
        &owner,
        &slh_dsa,
        algorithm_params(CryptographicAlgorithm::SLHDSA_SHA2_128s),
    )
    .await
}
