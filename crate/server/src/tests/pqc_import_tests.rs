//! Regression tests: public keys of algorithms that have no OpenSSL/PKCS8 representation
//! (native hybrid KEM groups and `ConfigurableKEM`) must be importable into a KMS instance
//! unchanged, and remain usable for encapsulation afterwards. ML-KEM, ML-DSA and SLH-DSA keys
//! imported from plain PKCS#8 / SPKI DER must keep their algorithm and be usable.

#[cfg(feature = "non-fips")]
use cosmian_kms_client_utils::configurable_kem_utils::{
    KemAlgorithm, build_create_configurable_kem_keypair_request,
};
use cosmian_kms_server_database::reexport::{
    cosmian_kmip::{
        kmip_0::kmip_types::CryptographicUsageMask,
        kmip_2_1::{
            extra::tagging::{EMPTY_TAGS, VENDOR_ID_COSMIAN},
            kmip_attributes::Attributes,
            kmip_data_structures::{KeyBlock, KeyMaterial, KeyValue},
            kmip_objects::{Object, ObjectType, PrivateKey, PublicKey},
            kmip_operations::{Get, Import, Sign, SignatureVerify},
            kmip_types::{
                CryptographicAlgorithm, KeyFormatType, UniqueIdentifier, ValidityIndicator,
            },
            requests::{create_pqc_key_pair_request, decrypt_request, encrypt_request},
        },
        time_normalize,
    },
    cosmian_kms_crypto::crypto::pqc::unpack_kem_encapsulation,
};
use cosmian_logger::log_init;
use uuid::Uuid;

use crate::{
    core::KMS, error::KmsError, middlewares::UserId, result::KResult, tests::test_utils::test_kms,
};

/// Re-import `object` under a fresh identifier and return that identifier.
async fn reimport_public_key(kms: &KMS, owner: &UserId, object: &Object) -> KResult<String> {
    let new_uid = Uuid::new_v4().to_string();
    let request = Import {
        unique_identifier: UniqueIdentifier::TextString(new_uid.clone()),
        object_type: ObjectType::PublicKey,
        replace_existing: Some(false),
        key_wrap_type: None,
        attributes: Attributes {
            object_type: Some(ObjectType::PublicKey),
            // FIPS builds neither default the mask of an imported key nor let `Unrestricted` encrypt.
            cryptographic_usage_mask: Some(CryptographicUsageMask::Encrypt),
            ..Attributes::default()
        },
        object: object.clone(),
    };
    kms.import(request, owner).await?;
    Ok(new_uid)
}

#[tokio::test]
async fn test_import_hybrid_kem_public_key_cross_instance() -> KResult<()> {
    log_init(option_env!("RUST_LOG"));
    let kms = test_kms().await?;
    let owner = UserId::from("pqcimporthybrid");

    let cr = kms
        .create_key_pair(
            create_pqc_key_pair_request(
                VENDOR_ID_COSMIAN,
                EMPTY_TAGS,
                CryptographicAlgorithm::X25519MLKEM768,
                false,
            )?,
            &owner,
        )
        .await?;
    let priv_uid = cr.private_key_unique_identifier.to_string();
    let pub_uid = cr.public_key_unique_identifier.to_string();

    let gr = kms.get(Get::from(pub_uid.as_str()), &owner).await?;
    let new_uid = reimport_public_key(&kms, &owner, &gr.object).await?;

    // stored unmodified, not coerced to PKCS8
    let reimported = kms.get(Get::from(new_uid.as_str()), &owner).await?;
    let key_block = reimported.object.key_block()?;
    assert_eq!(key_block.key_format_type, KeyFormatType::Raw);
    assert_eq!(
        key_block.cryptographic_algorithm,
        Some(CryptographicAlgorithm::X25519MLKEM768)
    );

    // encapsulate against the re-imported public key
    let er = kms
        .encrypt(
            encrypt_request(&new_uid, None, vec![], None, None, None)?,
            &owner,
        )
        .await?;
    assert_eq!(er.i_v_counter_nonce, None);
    let (shared_secret, ciphertext) = unpack_kem_encapsulation(
        &er.data
            .ok_or_else(|| KmsError::InvalidRequest("no KEM data".to_owned()))?,
    )?;
    assert!(!shared_secret.is_empty());
    assert!(!ciphertext.is_empty());

    // decapsulate with the original private key (never re-imported)
    let dr = kms
        .decrypt(
            decrypt_request(&priv_uid, None, ciphertext.to_vec(), None, None, None),
            &owner,
        )
        .await?;
    let decapsulated = dr
        .data
        .ok_or_else(|| KmsError::InvalidRequest("no decapsulated secret".to_owned()))?;
    assert_eq!(decapsulated.as_slice(), shared_secret.as_slice());
    Ok(())
}

#[cfg(feature = "non-fips")]
#[tokio::test]
async fn test_import_configurable_kem_public_key_cross_instance() -> KResult<()> {
    log_init(option_env!("RUST_LOG"));
    let kms = test_kms().await?;
    let owner = UserId::from("pqcimportconfigurable");

    let cr = kms
        .create_key_pair(
            build_create_configurable_kem_keypair_request(
                VENDOR_ID_COSMIAN,
                None,
                EMPTY_TAGS,
                KemAlgorithm::MlKem768Curve25519,
                false,
                None,
            )
            .map_err(|e| KmsError::InvalidRequest(e.to_string()))?,
            &owner,
        )
        .await?;
    let pub_uid = cr.public_key_unique_identifier.to_string();

    let gr = kms.get(Get::from(pub_uid.as_str()), &owner).await?;
    let new_uid = reimport_public_key(&kms, &owner, &gr.object).await?;

    let reimported = kms.get(Get::from(new_uid.as_str()), &owner).await?;
    let key_block = reimported.object.key_block()?;
    assert_eq!(
        key_block.key_format_type,
        KeyFormatType::ConfigurableKEMPublicKey
    );
    assert_eq!(
        key_block.cryptographic_algorithm,
        Some(CryptographicAlgorithm::ConfigurableKEM)
    );

    let er = kms
        .encrypt(
            encrypt_request(&new_uid, None, vec![], None, None, None)?,
            &owner,
        )
        .await?;
    assert!(er.data.is_some_and(|d| !d.is_empty()));
    Ok(())
}

/// The OpenSSL FIPS provider does not serve X448MLKEM1024: a FIPS build refuses to create it.
#[cfg(not(feature = "non-fips"))]
#[tokio::test]
async fn test_create_x448_ml_kem_1024_refused_in_fips_build() -> KResult<()> {
    log_init(option_env!("RUST_LOG"));
    let kms = test_kms().await?;
    let owner = UserId::from("pqcx448fips");

    let result = kms
        .create_key_pair(
            create_pqc_key_pair_request(
                VENDOR_ID_COSMIAN,
                EMPTY_TAGS,
                CryptographicAlgorithm::X448MLKEM1024,
                false,
            )?,
            &owner,
        )
        .await;
    assert!(
        result.is_err(),
        "X448MLKEM1024 must be refused in a FIPS build"
    );
    Ok(())
}

/// The OpenSSL FIPS provider 3.5.9 has no LMS: a FIPS build refuses HSS/LMS public keys.
#[cfg(not(feature = "non-fips"))]
#[tokio::test]
async fn test_import_hss_lms_public_key_refused_in_fips_build() -> KResult<()> {
    use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_0::kmip_types::ErrorReason;
    use zeroize::Zeroizing;

    log_init(option_env!("RUST_LOG"));
    let kms = test_kms().await?;
    let owner = UserId::from("pqchsslmsfips");
    // RFC 8554 Test Case 1 public key header (L = 2, LMS_SHA256_M32_H5, LMOTS_SHA256_N32_W8)
    let mut bytes = vec![0, 0, 0, 2, 0, 0, 0, 5, 0, 0, 0, 4];
    bytes.resize(60, 0x5a);
    let object = Object::PublicKey(PublicKey {
        key_block: KeyBlock {
            key_format_type: KeyFormatType::Raw,
            key_compression_type: None,
            key_value: Some(KeyValue::Structure {
                key_material: KeyMaterial::ByteString(Zeroizing::new(bytes).into()),
                attributes: None,
            }),
            cryptographic_algorithm: Some(CryptographicAlgorithm::HSS_LMS),
            cryptographic_length: None,
            key_wrapping_data: None,
        },
    });
    let result = reimport_public_key(&kms, &owner, &object).await;
    assert!(
        matches!(
            result,
            Err(KmsError::Kmip21Error(ErrorReason::Feature_Not_Supported, _))
        ),
        "{result:?}"
    );
    Ok(())
}

/// Create a key pair, then import both halves again as a client does from PKCS#8 / SPKI files:
/// the DER bytes alone, without any algorithm. Returns the (private, public) identifiers.
async fn reimport_der_key_pair(
    kms: &KMS,
    owner: &UserId,
    algorithm: CryptographicAlgorithm,
    private_mask: CryptographicUsageMask,
    public_mask: CryptographicUsageMask,
) -> KResult<(String, String)> {
    let cr = kms
        .create_key_pair(
            create_pqc_key_pair_request(VENDOR_ID_COSMIAN, EMPTY_TAGS, algorithm, false)?,
            owner,
        )
        .await?;
    let mut imported = Vec::with_capacity(2);
    for (uid, object_type, mask) in [
        (
            cr.private_key_unique_identifier.to_string(),
            ObjectType::PrivateKey,
            private_mask,
        ),
        (
            cr.public_key_unique_identifier.to_string(),
            ObjectType::PublicKey,
            public_mask,
        ),
    ] {
        let created = kms.get(Get::from(uid.as_str()), owner).await?.object;
        let key_block = KeyBlock {
            key_format_type: KeyFormatType::PKCS8,
            key_compression_type: None,
            key_value: Some(KeyValue::Structure {
                key_material: KeyMaterial::ByteString(
                    created.key_block()?.pkcs_der_bytes()?.into(),
                ),
                attributes: None,
            }),
            cryptographic_algorithm: None,
            cryptographic_length: None,
            key_wrapping_data: None,
        };
        let object = if object_type == ObjectType::PrivateKey {
            Object::PrivateKey(PrivateKey { key_block })
        } else {
            Object::PublicKey(PublicKey { key_block })
        };
        let new_uid = Uuid::new_v4().to_string();
        kms.import(
            Import {
                unique_identifier: UniqueIdentifier::TextString(new_uid.clone()),
                object_type,
                replace_existing: Some(false),
                key_wrap_type: None,
                attributes: Attributes {
                    object_type: Some(object_type),
                    cryptographic_usage_mask: Some(mask),
                    // without an activation date the key stays `PreActive`
                    activation_date: Some(time_normalize()?),
                    ..Attributes::default()
                },
                object,
            },
            owner,
        )
        .await?;

        let stored = kms.get(Get::from(new_uid.as_str()), owner).await?.object;
        assert_eq!(
            stored.key_block()?.cryptographic_algorithm,
            Some(algorithm),
            "imported {object_type:?} lost its algorithm"
        );
        imported.push(new_uid);
    }
    let public_uid = imported.remove(1);
    Ok((imported.remove(0), public_uid))
}

#[tokio::test]
async fn test_import_ml_kem_der_keys_encapsulate_and_decapsulate() -> KResult<()> {
    log_init(option_env!("RUST_LOG"));
    let kms = test_kms().await?;
    let owner = UserId::from("pqcimportmlkem");

    for algorithm in [
        CryptographicAlgorithm::MLKEM_512,
        CryptographicAlgorithm::MLKEM_768,
        CryptographicAlgorithm::MLKEM_1024,
    ] {
        let (private_uid, public_uid) = reimport_der_key_pair(
            &kms,
            &owner,
            algorithm,
            CryptographicUsageMask::Decrypt,
            CryptographicUsageMask::Encrypt,
        )
        .await?;

        let er = kms
            .encrypt(
                encrypt_request(&public_uid, None, vec![], None, None, None)?,
                &owner,
            )
            .await?;
        let (shared_secret, ciphertext) = unpack_kem_encapsulation(
            &er.data
                .ok_or_else(|| KmsError::InvalidRequest("no KEM data".to_owned()))?,
        )?;
        let dr = kms
            .decrypt(
                decrypt_request(&private_uid, None, ciphertext.to_vec(), None, None, None),
                &owner,
            )
            .await?;
        let decapsulated = dr
            .data
            .ok_or_else(|| KmsError::InvalidRequest("no decapsulated secret".to_owned()))?;
        assert_eq!(decapsulated.as_slice(), shared_secret.as_slice());
    }
    Ok(())
}

#[tokio::test]
async fn test_import_pqc_signature_der_keys_sign_and_verify() -> KResult<()> {
    log_init(option_env!("RUST_LOG"));
    let kms = test_kms().await?;
    let owner = UserId::from("pqcimportsignature");
    let message = b"signed with an imported key".to_vec();

    for algorithm in [
        CryptographicAlgorithm::MLDSA_44,
        CryptographicAlgorithm::MLDSA_65,
        CryptographicAlgorithm::MLDSA_87,
        CryptographicAlgorithm::SLHDSA_SHA2_128f,
        CryptographicAlgorithm::SLHDSA_SHAKE_128f,
    ] {
        let (private_uid, public_uid) = reimport_der_key_pair(
            &kms,
            &owner,
            algorithm,
            CryptographicUsageMask::Sign,
            CryptographicUsageMask::Verify,
        )
        .await?;

        let signature = kms
            .sign(
                Sign {
                    unique_identifier: Some(UniqueIdentifier::TextString(private_uid)),
                    data: Some(message.clone().into()),
                    ..Sign::default()
                },
                &owner,
            )
            .await?
            .signature_data;
        assert!(signature.is_some(), "no signature with {algorithm}");
        let verified = kms
            .signature_verify(
                SignatureVerify {
                    unique_identifier: Some(UniqueIdentifier::TextString(public_uid)),
                    data: Some(message.clone()),
                    signature_data: signature,
                    ..SignatureVerify::default()
                },
                &owner,
            )
            .await?;
        assert_eq!(verified.validity_indicator, Some(ValidityIndicator::Valid));
    }
    Ok(())
}
