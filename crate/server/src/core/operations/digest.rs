use cosmian_kms_server_database::reexport::{
    cosmian_kmip::{
        kmip_0::kmip_types::HashingAlgorithm,
        kmip_2_1::{
            kmip_data_structures::{KeyBlock, KeyMaterial, KeyValue},
            kmip_objects::{
                Certificate, Object, OpaqueObject, PGPKey, PrivateKey, PublicKey, SecretData,
                SplitKey, SymmetricKey,
            },
            kmip_types::{Digest, KeyFormatType},
        },
        ttlv::KmipFlavor,
    },
    cosmian_kms_crypto::openssl::{kmip_private_key_to_openssl, kmip_public_key_to_openssl},
};

use super::export_get::{
    openssl_private_key_to_kmip_default_format, openssl_public_key_to_kmip_default_format,
};
use crate::result::KResult;

/// KMIP 2.1 §4.21 mandatory Digest: the SHA-256 of the Key Material in the default Key Format
/// Type of the object type and algorithm (§4.26 Table 81: Raw for a Symmetric Key, PKCS#1 for
/// RSA, Transparent EC for EC), converted the way Get returns it. Keys that cannot be converted
/// (wrapped, or not handled by OpenSSL) are hashed as stored, labelled with their own format.
pub(super) fn digest(object: &Object) -> KResult<Option<Digest>> {
    match object {
        Object::PublicKey(PublicKey { key_block })
        | Object::PrivateKey(PrivateKey { key_block }) => match default_format_key(object) {
            Some(default) => key_block_digest(default.key_block()?),
            None => key_block_digest(key_block),
        },
        Object::SymmetricKey(SymmetricKey { key_block })
            if key_block.key_wrapping_data.is_none() =>
        {
            match key_block.key_value.as_ref() {
                // The Raw key bytes, whether given bare (KMIP 1.x style), Raw or Transparent.
                Some(
                    KeyValue::ByteString(bytes)
                    | KeyValue::Structure {
                        key_material:
                            KeyMaterial::ByteString(bytes)
                            | KeyMaterial::TransparentSymmetricKey { key: bytes },
                        ..
                    },
                ) => Ok(Some(Digest {
                    hashing_algorithm: HashingAlgorithm::SHA256,
                    digest_value: Some(openssl::sha::sha256(bytes).to_vec()),
                    key_format_type: Some(KeyFormatType::Raw),
                })),
                _ => key_block_digest(key_block),
            }
        }
        Object::SymmetricKey(SymmetricKey { key_block })
        | Object::SecretData(SecretData { key_block, .. })
        | Object::PGPKey(PGPKey { key_block, .. })
        | Object::SplitKey(SplitKey { key_block, .. }) => key_block_digest(key_block),
        Object::Certificate(Certificate {
            certificate_value, ..
        }) => {
            // digest with openSSL SHA256
            let digest = openssl::sha::sha256(certificate_value);
            Ok(Some(Digest {
                hashing_algorithm: HashingAlgorithm::SHA256,
                digest_value: Some(digest.to_vec()),
                key_format_type: None,
            }))
        }
        Object::CertificateRequest(_) => Ok(None),
        Object::OpaqueObject(OpaqueObject {
            opaque_data_value, ..
        }) => {
            // digest with openSSL SHA256
            let digest = openssl::sha::sha256(opaque_data_value);
            Ok(Some(Digest {
                hashing_algorithm: HashingAlgorithm::SHA256,
                digest_value: Some(digest.to_vec()),
                key_format_type: None,
            }))
        }
    }
}

/// KMIP 2.1 §4.21 Digest of a registered object: the mandatory [`digest`], preceded, when a
/// private or public key was registered in another format, by the SHA-256 of the Key Material
/// as registered.
pub(super) fn registration_digests(object: &Object) -> KResult<Option<Vec<Digest>>> {
    let (Object::PrivateKey(PrivateKey { key_block }) | Object::PublicKey(PublicKey { key_block })) =
        object
    else {
        return Ok(digest(object)?.map(|d| vec![d]));
    };
    let registered = key_block_digest(key_block)?;
    Ok(match (registered, digest(object)?) {
        (Some(registered), Some(default))
            if registered.key_format_type != default.key_format_type =>
        {
            Some(vec![registered, default])
        }
        (_, default) => default.map(|d| vec![d]),
    })
}

/// The key in its default Key Format Type (KMIP 2.1 §4.26 Table 81), when it is an unwrapped
/// private or public key OpenSSL can convert.
fn default_format_key(object: &Object) -> Option<Object> {
    match object {
        Object::PrivateKey(PrivateKey { key_block }) if key_block.key_wrapping_data.is_none() => {
            kmip_private_key_to_openssl(object)
                .ok()
                .and_then(|key| openssl_private_key_to_kmip_default_format(&key, None).ok())
        }
        Object::PublicKey(PublicKey { key_block }) if key_block.key_wrapping_data.is_none() => {
            kmip_public_key_to_openssl(object)
                .ok()
                .and_then(|key| openssl_public_key_to_kmip_default_format(&key, None).ok())
        }
        _ => None,
    }
}

/// SHA-256 of the Key Material of `key_block` (§4.21: the Byte String, else the TTLV-encoded
/// structure), labelled with the key block's own Key Format Type.
fn key_block_digest(key_block: &KeyBlock) -> KResult<Option<Digest>> {
    let bytes = match key_block.key_value.as_ref() {
        None => return Ok(None),
        Some(
            KeyValue::ByteString(bytes)
            | KeyValue::Structure {
                key_material: KeyMaterial::ByteString(bytes),
                ..
            },
        ) => bytes.to_vec(),
        Some(KeyValue::Structure { key_material, .. }) => key_material
            .to_ttlv(key_block.key_format_type)?
            .to_bytes(KmipFlavor::Kmip2)?,
    };
    Ok(Some(Digest {
        hashing_algorithm: HashingAlgorithm::SHA256,
        digest_value: Some(openssl::sha::sha256(&bytes).to_vec()),
        key_format_type: Some(key_block.key_format_type),
    }))
}

#[cfg(test)]
mod tests {
    use cosmian_kms_server_database::reexport::cosmian_kmip::{
        kmip_0::kmip_types::HashingAlgorithm,
        kmip_2_1::{
            extra::tagging::{EMPTY_TAGS, VENDOR_ID_COSMIAN},
            kmip_attributes::Attributes,
            kmip_data_structures::{KeyBlock, KeyMaterial, KeyValue},
            kmip_objects::{Object, ObjectType, SymmetricKey},
            kmip_operations::{Get, GetAttributes, Register},
            kmip_types::{
                CryptographicAlgorithm, Digest, KeyFormatType, RecommendedCurve, UniqueIdentifier,
            },
            requests::{
                EcKeyUsage, create_ec_key_pair_request, create_rsa_key_pair_request,
                symmetric_key_create_request,
            },
        },
        ttlv::KmipFlavor,
    };

    use super::digest;
    use crate::{
        core::KMS, error::KmsError, middlewares::UserId, result::KResult,
        tests::test_utils::test_kms,
    };

    fn sha256_digest(bytes: &[u8], key_format_type: KeyFormatType) -> Digest {
        Digest {
            hashing_algorithm: HashingAlgorithm::SHA256,
            digest_value: Some(openssl::sha::sha256(bytes).to_vec()),
            key_format_type: Some(key_format_type),
        }
    }

    async fn stored_digests(
        kms: &KMS,
        owner: &UserId,
        uid: &UniqueIdentifier,
    ) -> KResult<Vec<Digest>> {
        Ok(kms
            .get_attributes(GetAttributes::from(uid.to_string()), owner)
            .await?
            .attributes
            .digest
            .unwrap_or_default())
    }

    async fn get_object(
        kms: &KMS,
        owner: &UserId,
        uid: &UniqueIdentifier,
        format: Option<KeyFormatType>,
    ) -> KResult<Object> {
        Ok(kms
            .get(Get::new(uid.clone(), false, None, format), owner)
            .await?
            .object)
    }

    /// KMIP 2.1 §4.21 / §4.26 Table 81 (#1865): the Digest of a created AES key is the SHA-256
    /// of the Raw key, not of the TTLV of the stored Transparent Symmetric Key, and Register of
    /// the same bytes gives the same Digest.
    #[tokio::test]
    async fn created_symmetric_key_digest_is_sha256_of_raw_key() -> KResult<()> {
        let kms = test_kms().await?;
        let owner = UserId::from("digest-owner@example.com");
        let request = symmetric_key_create_request(
            VENDOR_ID_COSMIAN,
            None,
            256,
            CryptographicAlgorithm::AES,
            EMPTY_TAGS,
            false,
            None,
        )?;
        let created = kms.create(request, &owner).await?.unique_identifier;
        let raw = get_object(&kms, &owner, &created, Some(KeyFormatType::Raw)).await?;
        let key = raw.key_block()?.key_bytes()?;
        let expected = vec![sha256_digest(&key, KeyFormatType::Raw)];
        let transparent_ttlv = KeyMaterial::TransparentSymmetricKey {
            key: key.clone().into(),
        }
        .to_ttlv(KeyFormatType::TransparentSymmetricKey)?
        .to_bytes(KmipFlavor::Kmip2)?;
        let wrong = openssl::sha::sha256(&transparent_ttlv).to_vec();

        let created_digests = stored_digests(&kms, &owner, &created).await?;
        if created_digests != expected
            || created_digests
                .iter()
                .any(|d| d.digest_value.as_deref() == Some(wrong.as_slice()))
        {
            return Err(KmsError::Default(format!(
                "Create digest {created_digests:?}, expected {expected:?}"
            )));
        }

        let registered = kms
            .register(
                Register {
                    object_type: ObjectType::SymmetricKey,
                    attributes: Attributes {
                        cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
                        cryptographic_length: Some(256),
                        ..Attributes::default()
                    },
                    object: Object::SymmetricKey(SymmetricKey {
                        key_block: KeyBlock {
                            key_format_type: KeyFormatType::Raw,
                            key_compression_type: None,
                            key_value: Some(KeyValue::Structure {
                                key_material: KeyMaterial::ByteString(key.into()),
                                attributes: None,
                            }),
                            cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
                            cryptographic_length: Some(256),
                            key_wrapping_data: None,
                        },
                    }),
                    protection_storage_masks: None,
                },
                &owner,
            )
            .await?
            .unique_identifier;
        let registered_digests = stored_digests(&kms, &owner, &registered).await?;
        if registered_digests != created_digests {
            return Err(KmsError::Default(format!(
                "Register digest {registered_digests:?} != Create digest {created_digests:?}"
            )));
        }
        Ok(())
    }

    /// KMIP 2.1 §4.21 / §4.26 Table 81 (#1865): both keys of a created RSA pair carry the
    /// SHA-256 of their PKCS#1 encoding.
    #[tokio::test]
    async fn created_rsa_key_pair_digests_are_sha256_of_pkcs1() -> KResult<()> {
        let kms = test_kms().await?;
        let owner = UserId::from("digest-owner@example.com");
        let request =
            create_rsa_key_pair_request(VENDOR_ID_COSMIAN, None, EMPTY_TAGS, 2048, false, None)?;
        let response = kms.create_key_pair(request, &owner).await?;
        for uid in [
            response.private_key_unique_identifier,
            response.public_key_unique_identifier,
        ] {
            let pkcs1 = get_object(&kms, &owner, &uid, Some(KeyFormatType::PKCS1)).await?;
            let expected = vec![sha256_digest(
                &pkcs1.key_block()?.key_bytes()?,
                KeyFormatType::PKCS1,
            )];
            let stored = stored_digests(&kms, &owner, &uid).await?;
            if stored != expected {
                return Err(KmsError::Default(format!(
                    "{uid}: digest {stored:?}, expected {expected:?}"
                )));
            }
        }
        Ok(())
    }

    /// KMIP 2.1 §4.21 / §4.26 Table 81 (#1865): both keys of a created EC P-256 pair carry the
    /// SHA-256 of the Key Material Get returns in the default (transparent EC) format.
    #[tokio::test]
    async fn created_ec_key_pair_digests_match_get_key_material() -> KResult<()> {
        let kms = test_kms().await?;
        let owner = UserId::from("digest-owner@example.com");
        let request = create_ec_key_pair_request(
            VENDOR_ID_COSMIAN,
            None,
            EMPTY_TAGS,
            RecommendedCurve::P256,
            EcKeyUsage::SignAndKeyAgreement,
            false,
            None,
        )?;
        let response = kms.create_key_pair(request, &owner).await?;
        for uid in [
            response.private_key_unique_identifier,
            response.public_key_unique_identifier,
        ] {
            let object = get_object(&kms, &owner, &uid, None).await?;
            let key_block = object.key_block()?;
            let Some(KeyValue::Structure { key_material, .. }) = key_block.key_value.as_ref()
            else {
                return Err(KmsError::Default(format!(
                    "{uid}: no plaintext key material"
                )));
            };
            let bytes = key_material
                .to_ttlv(key_block.key_format_type)?
                .to_bytes(KmipFlavor::Kmip2)?;
            let expected = vec![sha256_digest(&bytes, key_block.key_format_type)];
            let stored = stored_digests(&kms, &owner, &uid).await?;
            if stored != expected {
                return Err(KmsError::Default(format!(
                    "{uid}: digest {stored:?}, expected {expected:?}"
                )));
            }
        }
        Ok(())
    }

    /// An unwrapped Symmetric Key whose Key Value is a bare Byte String (KMIP 1.x style) gets the
    /// Raw digest of those bytes instead of an error.
    #[test]
    fn digest_of_bare_byte_string_symmetric_key_is_raw() -> KResult<()> {
        let key = vec![1_u8, 2, 3, 4];
        let object = Object::SymmetricKey(SymmetricKey {
            key_block: KeyBlock {
                key_format_type: KeyFormatType::Raw,
                key_compression_type: None,
                key_value: Some(KeyValue::ByteString(key.clone().into())),
                cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
                cryptographic_length: Some(256),
                key_wrapping_data: None,
            },
        });
        let expected = sha256_digest(&key, KeyFormatType::Raw);
        match digest(&object)? {
            Some(d) if d == expected => Ok(()),
            other => Err(KmsError::Default(format!(
                "digest {other:?}, expected {expected:?}"
            ))),
        }
    }

    /// A key registered without its Key Value has no Digest.
    #[test]
    fn digest_of_key_without_key_value_is_none() -> KResult<()> {
        let object = Object::SymmetricKey(SymmetricKey {
            key_block: KeyBlock {
                key_format_type: KeyFormatType::Raw,
                key_compression_type: None,
                key_value: None,
                cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
                cryptographic_length: Some(256),
                key_wrapping_data: None,
            },
        });
        digest(&object)?.map_or(Ok(()), |d| {
            Err(KmsError::Default(format!("unexpected digest {d:?}")))
        })
    }
}
