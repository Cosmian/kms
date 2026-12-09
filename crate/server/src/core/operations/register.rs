use cosmian_kms_server_database::reexport::cosmian_kmip::{
    creation_time,
    kmip_0::kmip_types::ErrorReason,
    kmip_2_1::{
        kmip_objects::ObjectType,
        kmip_operations::{Register, RegisterResponse},
        kmip_types::UniqueIdentifier,
    },
    time_normalize,
};
use cosmian_logger::{debug, trace};

use super::import::{initial_state, process_opaque_object};
use crate::{
    core::{
        KMS,
        operations::import::{
            process_certificate, process_pgp_key, process_private_key, process_public_key,
            process_secret_data, process_symmetric_key,
        },
    },
    error::KmsError,
    kms_bail,
    middlewares::UserId,
    result::KResult,
};

pub(crate) async fn register(
    kms: &KMS,
    mut request: Register,
    owner: &UserId,
) -> KResult<RegisterResponse> {
    trace!("Register request");
    KMS::reject_protection_storage_masks(request.protection_storage_masks.is_some())?;
    kms.enforce_create_permission(owner).await?;
    super::attributes::policy::reject_server_vendor_attributes(&request.attributes)?;
    super::attributes::policy::check_attributes_rotate_name_type("Register", &request.attributes)?;
    if let Ok(obj_attrs) = request.object.attributes() {
        super::attributes::policy::check_attributes_rotate_name_type("Register", obj_attrs)?;
    }

    if request.object_type != request.object.object_type() {
        kms_bail!(KmsError::InconsistentOperation(
            "Specified object type does not match the type of object to register.".to_owned()
        ))
    }

    super::create::reject_inapplicable_attributes(
        "Register",
        request.object_type,
        &request.attributes,
    )?;
    if let Some(length) = request.attributes.cryptographic_length.filter(|l| *l <= 0) {
        kms_bail!(KmsError::Kmip21Error(
            ErrorReason::Invalid_Attribute_Value,
            format!("Register: invalid Cryptographic Length {length}")
        ));
    }

    // Update lifecycle: determine state based on ActivationDate per KMIP 2.1 spec.
    let desired_state = initial_state(&request.attributes, "Register")?;

    // Set the state in the request attributes (used by process_* functions)
    request.attributes.state = Some(desired_state);

    // KMIP 2.1 §6.1.43: the Initial Date of the registered object SHALL be the current time,
    // whatever the client supplied.
    let initial_date = creation_time()?;
    request.attributes.initial_date = Some(initial_date);

    // KMIP 2.1 §4.28: Key Value Present SHALL be created by the server (false) when the Key
    // Value is absent from the registered Key Block (the Key Value Location may say where it is).
    if request
        .object
        .key_block()
        .is_ok_and(|key_block| key_block.key_value.is_none())
    {
        request.attributes.key_value_present = Some(false);
    }

    // KMIP 2.1 §4.21: the server SHALL set the Digest of a registered object, here the SHA-256
    // of its Key Material as registered (wrapped Key Material is not digested).
    if request
        .object
        .key_block()
        .ok()
        .is_none_or(|key_block| key_block.key_wrapping_data.is_none())
    {
        request.attributes.digest = super::digest::registration_digests(&request.object)?;
    }
    // KMIP 2.1 §4.24: Fresh SHALL be True for a new object unless the client registers it False.
    request.attributes.fresh.get_or_insert(true);

    // Also set it in the object's attributes for consistency
    let now_stored = time_normalize()?;
    if let Ok(object_attributes) = request.object.attributes_mut() {
        object_attributes.state = Some(desired_state);
        object_attributes.initial_date = Some(initial_date);
        object_attributes.last_change_date = Some(now_stored);
    }

    // Process the request based on the object type,
    let (uid, operations) = match request.object.object_type() {
        ObjectType::SymmetricKey => {
            Box::pin(process_symmetric_key(kms, request.into(), owner)).await?
        }
        ObjectType::Certificate => process_certificate(kms.vendor_id(), request.into(), owner)?,
        ObjectType::PublicKey => Box::pin(process_public_key(kms, request.into(), owner)).await?,
        ObjectType::PrivateKey => Box::pin(process_private_key(kms, request.into(), owner)).await?,
        ObjectType::SecretData => Box::pin(process_secret_data(kms, request.into(), owner)).await?,
        ObjectType::OpaqueObject => {
            // Reuse the import path logic (no unwrap/wrap for opaque objects)
            let (uid, ops) = process_opaque_object(kms.vendor_id(), request.into(), owner)?;
            (uid, ops)
        }
        ObjectType::PGPKey => Box::pin(process_pgp_key(kms, request.into(), owner)).await?,
        x => {
            return Err(KmsError::NotSupported(format!(
                "Register is not yet supported for objects of type : {x}"
            )));
        }
    };
    kms.constraints.check_new_objects(&operations)?;
    kms.database.atomic(owner, &operations).await?;
    debug!("Registered object with uid: {}", uid);
    Ok(RegisterResponse {
        unique_identifier: UniqueIdentifier::TextString(uid),
    })
}

#[cfg(test)]
mod tests {
    use cosmian_kms_server_database::reexport::cosmian_kmip::{
        kmip_0::kmip_types::{
            CryptographicUsageMask, ErrorReason, HashingAlgorithm, KeyValueLocation,
            KeyValueLocationType,
        },
        kmip_2_1::{
            kmip_attributes::Attributes,
            kmip_data_structures::{KeyBlock, KeyMaterial, KeyValue},
            kmip_objects::{Object, ObjectType, PublicKey, SymmetricKey},
            kmip_operations::{Export, Get, GetAttributes, Register},
            kmip_types::{CryptographicAlgorithm, CryptographicParameters, Digest, KeyFormatType},
        },
    };

    use crate::{
        error::KmsError, middlewares::UserId, result::KResult, tests::test_utils::test_kms,
    };

    /// KMIP 2.1 §4.27-§4.28 (TC-MDO-*): a key registered without its Key Value gets Key Value
    /// Present false, keeps its Key Value Location and is returned as registered by Get.
    #[tokio::test]
    async fn register_without_key_value() -> KResult<()> {
        let kms = test_kms().await?;
        let owner = UserId::from("mdo-owner@example.com");
        let location = KeyValueLocation {
            key_value_location_value: "HSM-13345".to_owned(),
            key_value_location_type: KeyValueLocationType::UninterpretedTextString,
        };
        let uid = kms
            .register(
                Register {
                    object_type: ObjectType::SymmetricKey,
                    attributes: Attributes {
                        cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
                        cryptographic_length: Some(128),
                        key_value_location: Some(location.clone()),
                        ..Attributes::default()
                    },
                    object: Object::SymmetricKey(SymmetricKey {
                        key_block: KeyBlock {
                            key_format_type: KeyFormatType::Raw,
                            key_compression_type: None,
                            key_value: None,
                            cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
                            cryptographic_length: Some(128),
                            key_wrapping_data: None,
                        },
                    }),
                    protection_storage_masks: None,
                },
                &owner,
            )
            .await?
            .unique_identifier;

        let attributes = kms
            .get_attributes(GetAttributes::from(uid.to_string()), &owner)
            .await?
            .attributes;

        let got = kms
            .get(Get::new(uid.clone(), false, None, None), &owner)
            .await?;
        let returned_as_registered = got.object.key_block()?.key_value.is_none();

        let converted = kms
            .get(
                Get::new(
                    uid,
                    false,
                    None,
                    Some(KeyFormatType::TransparentSymmetricKey),
                ),
                &owner,
            )
            .await;
        if attributes.key_value_present != Some(false)
            || attributes.key_value_location != Some(location)
            || !returned_as_registered
            || !matches!(
                converted,
                Err(KmsError::Kmip21Error(ErrorReason::Key_Value_Not_Present, _))
            )
        {
            return Err(KmsError::Default(format!(
                "metadata-only key mishandled: {attributes:?}, as registered: \
                 {returned_as_registered}, converted Get: {:?}",
                converted.err()
            )));
        }
        Ok(())
    }

    /// KMIP 2.1 §4.21 / §4.24 / §6.1.18 (TC-IMPEXP-1-20): Register sets the Digest (SHA-256 of
    /// the Key Material in the default Raw format) and Fresh true; Export returns the attributes
    /// Get Attributes reports, as they were before the key was served.
    #[tokio::test]
    async fn register_sets_digest_and_fresh_and_export_returns_them() -> KResult<()> {
        let kms = test_kms().await?;
        let owner = UserId::from("impexp-owner@example.com");
        let key = vec![0x5a_u8; 16];
        let uid = kms
            .register(
                Register {
                    object_type: ObjectType::SymmetricKey,
                    attributes: Attributes {
                        cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
                        cryptographic_length: Some(128),
                        ..Attributes::default()
                    },
                    object: Object::SymmetricKey(SymmetricKey {
                        key_block: KeyBlock {
                            key_format_type: KeyFormatType::Raw,
                            key_compression_type: None,
                            key_value: Some(KeyValue::Structure {
                                key_material: KeyMaterial::ByteString(key.clone().into()),
                                attributes: None,
                            }),
                            cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
                            cryptographic_length: Some(128),
                            key_wrapping_data: None,
                        },
                    }),
                    protection_storage_masks: None,
                },
                &owner,
            )
            .await?
            .unique_identifier;
        let expected_digest = Digest {
            hashing_algorithm: HashingAlgorithm::SHA256,
            digest_value: Some(openssl::sha::sha256(&key).to_vec()),
            key_format_type: Some(KeyFormatType::Raw),
        };

        let before = kms
            .get_attributes(GetAttributes::from(uid.to_string()), &owner)
            .await?
            .attributes;
        let mut exported = kms
            .export(
                Export {
                    unique_identifier: Some(uid.clone()),
                    ..Export::default()
                },
                &owner,
            )
            .await?
            .attributes;
        // Export also carries the tags, which Get Attributes leaves out unless asked for.
        let has_tags = exported.remove_tags(kms.vendor_id()).is_some();
        let after = kms
            .get_attributes(GetAttributes::from(uid.to_string()), &owner)
            .await?
            .attributes;
        if before.digest != Some(vec![expected_digest])
            || before.fresh != Some(true)
            || !has_tags
            || exported != before
            || after.fresh != Some(false)
        {
            return Err(KmsError::Default(format!(
                "before export: {before:?}, exported: {exported:?}, after: {after:?}"
            )));
        }
        Ok(())
    }

    /// A key registered without its Key Value (Key Value Present false) is no key material: the
    /// operations that read key bytes must refuse it, none may treat it as an empty key.
    #[tokio::test]
    async fn valueless_key_is_refused_by_key_consuming_operations() -> KResult<()> {
        use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::kmip_operations::{
            Activate, Encrypt, MAC,
        };

        let kms = test_kms().await?;
        let owner = UserId::from("mdo-negative@example.com");
        let uid = kms
            .register(
                Register {
                    object_type: ObjectType::SymmetricKey,
                    attributes: Attributes {
                        cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
                        cryptographic_length: Some(128),
                        cryptographic_usage_mask: Some(
                            CryptographicUsageMask::Encrypt
                                | CryptographicUsageMask::Decrypt
                                | CryptographicUsageMask::MACGenerate
                                | CryptographicUsageMask::DeriveKey,
                        ),
                        ..Attributes::default()
                    },
                    object: Object::SymmetricKey(SymmetricKey {
                        key_block: KeyBlock {
                            key_format_type: KeyFormatType::Raw,
                            key_compression_type: None,
                            key_value: None,
                            cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
                            cryptographic_length: Some(128),
                            key_wrapping_data: None,
                        },
                    }),
                    protection_storage_masks: None,
                },
                &owner,
            )
            .await?
            .unique_identifier;
        kms.activate(
            Activate {
                unique_identifier: uid.clone(),
            },
            &owner,
        )
        .await?;

        let encrypt = kms
            .encrypt(
                Encrypt {
                    unique_identifier: Some(uid.clone()),
                    data: Some(b"secret".to_vec().into()),
                    ..Encrypt::default()
                },
                &owner,
            )
            .await;
        let mac = kms
            .mac(
                MAC {
                    unique_identifier: Some(uid.clone()),
                    cryptographic_parameters: Some(CryptographicParameters {
                        hashing_algorithm: Some(HashingAlgorithm::SHA256),
                        ..CryptographicParameters::default()
                    }),
                    data: Some(b"data".to_vec()),
                    ..MAC::default()
                },
                &owner,
            )
            .await;
        let export_converted = kms
            .export(
                Export {
                    unique_identifier: Some(uid.clone()),
                    key_format_type: Some(KeyFormatType::TransparentSymmetricKey),
                    ..Export::default()
                },
                &owner,
            )
            .await;
        for (name, result) in [
            ("encrypt", encrypt.map(|_| ())),
            ("mac", mac.map(|_| ())),
            ("export converted", export_converted.map(|_| ())),
        ] {
            if result.is_ok() {
                return Err(KmsError::Default(format!(
                    "{name} accepted a key registered without its Key Value"
                )));
            }
        }
        Ok(())
    }

    /// KMIP 2.1 §6.1.40: a PGP Key can be registered, like it can be imported.
    #[cfg(feature = "non-fips")]
    #[tokio::test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "Result-returning test asserts with assert!/assert_eq!"
    )]
    async fn register_pgp_key() -> KResult<()> {
        use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::kmip_operations::Create;

        let kms = test_kms().await?;
        let owner = UserId::from("register-pgp@example.com");
        let created = kms
            .create(
                Create {
                    object_type: ObjectType::PGPKey,
                    attributes: Attributes {
                        object_type: Some(ObjectType::PGPKey),
                        cryptographic_algorithm: Some(CryptographicAlgorithm::Ed25519),
                        sensitive: Some(false),
                        ..Attributes::default()
                    },
                    protection_storage_masks: None,
                },
                &owner,
            )
            .await?
            .unique_identifier;
        let object = kms
            .get(Get::new(created.clone(), false, None, None), &owner)
            .await?
            .object;

        let registered = kms
            .register(
                Register {
                    object_type: ObjectType::PGPKey,
                    attributes: Attributes {
                        object_type: Some(ObjectType::PGPKey),
                        ..Attributes::default()
                    },
                    object,
                    protection_storage_masks: None,
                },
                &owner,
            )
            .await?
            .unique_identifier;
        assert_ne!(registered, created);
        let got = kms
            .get(Get::new(registered, false, None, None), &owner)
            .await?;
        assert!(matches!(got.object, Object::PGPKey(_)));
        Ok(())
    }

    #[tokio::test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "Result-returning test asserts with assert!/assert_eq!"
    )]
    async fn register_public_key_x509_roundtrips_via_get_and_export() -> KResult<()> {
        use openssl::{
            ec::{EcGroup, EcKey},
            nid::Nid,
            pkey::PKey,
            rsa::Rsa,
        };

        let kms = test_kms().await?;
        let owner = UserId::from("x509-pubkey@example.com");

        let rsa = Rsa::generate(2048)?;
        let rsa_spki = PKey::from_rsa(Rsa::from_public_components(
            rsa.n().to_owned()?,
            rsa.e().to_owned()?,
        )?)?
        .public_key_to_der()?;

        let ec_group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)?;
        let ec = EcKey::generate(&ec_group)?;
        let ec_spki = PKey::from_ec_key(EcKey::from_public_key(&ec_group, ec.public_key())?)?
            .public_key_to_der()?;

        for (alg, bits, spki, expected_default_fmt) in [
            (
                CryptographicAlgorithm::RSA,
                2048,
                rsa_spki,
                KeyFormatType::PKCS1,
            ),
            (
                CryptographicAlgorithm::EC,
                256,
                ec_spki,
                KeyFormatType::TransparentECPublicKey,
            ),
        ] {
            let uid = kms
                .register(
                    Register {
                        object_type: ObjectType::PublicKey,
                        attributes: Attributes {
                            cryptographic_algorithm: Some(alg),
                            cryptographic_length: Some(bits),
                            cryptographic_usage_mask: Some(CryptographicUsageMask::Verify),
                            ..Attributes::default()
                        },
                        object: Object::PublicKey(PublicKey {
                            key_block: KeyBlock {
                                key_format_type: KeyFormatType::X509,
                                key_compression_type: None,
                                key_value: Some(KeyValue::Structure {
                                    key_material: KeyMaterial::ByteString(spki.clone().into()),
                                    attributes: None,
                                }),
                                cryptographic_algorithm: Some(alg),
                                cryptographic_length: Some(bits),
                                key_wrapping_data: None,
                            },
                        }),
                        protection_storage_masks: None,
                    },
                    &owner,
                )
                .await?
                .unique_identifier;

            let got_x509 = kms
                .get(
                    Get::new(uid.clone(), false, None, Some(KeyFormatType::X509)),
                    &owner,
                )
                .await?;
            assert_eq!(
                got_x509.object.key_block()?.key_format_type,
                KeyFormatType::X509
            );
            assert_eq!(
                got_x509.object.key_block()?.key_bytes()?.as_slice(),
                spki.as_slice()
            );

            let exported_x509 = kms
                .export(
                    Export {
                        unique_identifier: Some(uid.clone()),
                        key_format_type: Some(KeyFormatType::X509),
                        ..Export::default()
                    },
                    &owner,
                )
                .await?;
            assert_eq!(
                exported_x509.object.key_block()?.key_format_type,
                KeyFormatType::X509
            );
            assert_eq!(
                exported_x509
                    .object
                    .key_block()?
                    .attributes()?
                    .key_format_type,
                Some(KeyFormatType::X509)
            );

            let got_default = kms
                .get(Get::new(uid.clone(), false, None, None), &owner)
                .await?;
            assert_eq!(
                got_default.object.key_block()?.key_format_type,
                expected_default_fmt
            );

            let attrs = kms
                .get_attributes(GetAttributes::from(uid.to_string()), &owner)
                .await?
                .attributes;
            let digests = attrs.digest.expect("registration digests");
            assert_eq!(digests.len(), 2);
            assert_eq!(digests[0].key_format_type, Some(KeyFormatType::X509));
            assert_eq!(digests[1].key_format_type, Some(expected_default_fmt));
        }
        Ok(())
    }

    #[tokio::test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "Result-returning test asserts with assert!/assert_eq!"
    )]
    async fn register_dsa_public_key_roundtrips_transparent_and_spki() -> KResult<()> {
        use num_bigint_dig::{BigInt, Sign};

        let kms = test_kms().await?;
        let owner = UserId::from("dsa-pubkey@example.com");

        let p_bytes = hex::decode(
            "00e237c55261ed6c66763b8df8dfef6a7c3d5288f98053771caba8ca7d0220847b35528eb7b5c0d45d4d\
             70cf6381802fd43caeca13f6b6dff89843a752082e5e6b243205f70b4a844bd5db3879dbe8ba1affaa50\
             97814f754f692116c3ef623bd5410539c7ec44b23cfc05ffa268f45743237b6ee06ddde412a81d8db913\
             76cccaecf5ea64a67d7121b48c266b614104ff776bb1f6b42cab8154359c6f8b1ffdff581003f2418c80\
             e532ff81021074f32c696c68364fe4fccc828e4e543c2758bad5aa5410c9f32b4cbd41711bedc05ee0d1\
             0a13d8508e865833279256b96834b4404c050aaeeaed379fc535536810544776f6288e1f8f641a0e9bfee\
             44c23c05b",
        )
        .map_err(|e| KmsError::Default(e.to_string()))?;
        let q_bytes = hex::decode("0085483f00d8a5993e75359f8785c2d4bb2790f12ca5452dea15d04a69")
            .map_err(|e| KmsError::Default(e.to_string()))?;
        let g_bytes = hex::decode(
            "008767bf3788afc1452cd1340456e5862e6e57b6dc1634c8fed4f49fd6a49c804c4181d544598e00598d\
             e166df882a57ee130f05f91f2f5298f0307ba4aab34e6c5a1a3ee6a80512f69094d4c092f256cc4592d6\
             958bb549bcde5129675a3b54f0fe4594da1cc91f8c115e5a875345cb757fc1dd8b01a2b231099c1907f0\
             a5b32950e90d66cda6834de2300f5c02313a4d48df2716a3f932d9c2c6b724f2ed4ee02490419536f08b\
             bef0e69650b93c46e34233cf36703db9f902c657817f6504a606ce739aa0cb50a21435929c73f6244741\
             3445a681b6569e9dae2b888d01319148fa6bfa694eacbbfdb419eca16a053225f7e00e46ee1bcd261a3e\
             43b5651c98",
        )
        .map_err(|e| KmsError::Default(e.to_string()))?;
        let y_bytes = hex::decode(
            "199467a820acd6b7e5189fcad9adc511f9dfca949fb16ecc940b6fae0b5ea28980be8d3a2019e26a315c\
             9f8a615b824601e59641bf3c25383f0731ca43d833ddf7030bb096a455cb99514c90840c4a3e2053189b\
             0c93d36270e31bc47e58e63f8db65ddde4306781a2a851abfba3037035c1ecf6e8a5bba732bd87dc2a90\
             ce9b2e28312fd77f72e479db539920a18f507c5b92419d965c50fbe7d3ac699a9aad2d8f2295317ef0b0\
             ec383107f60eec65283b775c9cab17ff97d80506d731eecee8af238c34751d593dd027d744ec96a5b8f1\
             8c30036a7390e4cfa421a5d6d8e347883094a45cd7042d8c69776256c9e8a9e30605f9dda7dbf4e02e75\
             e4dcff1a",
        )
        .map_err(|e| KmsError::Default(e.to_string()))?;
        let p = BigInt::from_bytes_be(Sign::Plus, &p_bytes);
        let q = BigInt::from_bytes_be(Sign::Plus, &q_bytes);
        let g = BigInt::from_bytes_be(Sign::Plus, &g_bytes);
        let y = BigInt::from_bytes_be(Sign::Plus, &y_bytes);

        let transparent_uid = kms
            .register(
                Register {
                    object_type: ObjectType::PublicKey,
                    attributes: Attributes {
                        cryptographic_algorithm: Some(CryptographicAlgorithm::DSA),
                        cryptographic_length: Some(2048),
                        cryptographic_usage_mask: Some(CryptographicUsageMask::Verify),
                        ..Attributes::default()
                    },
                    object: Object::PublicKey(PublicKey {
                        key_block: KeyBlock {
                            key_format_type: KeyFormatType::TransparentDSAPublicKey,
                            key_compression_type: None,
                            key_value: Some(KeyValue::Structure {
                                key_material: KeyMaterial::TransparentDSAPublicKey {
                                    p: Box::new(p.clone()),
                                    q: Box::new(q.clone()),
                                    g: Box::new(g.clone()),
                                    y: Box::new(y.clone()),
                                },
                                attributes: None,
                            }),
                            cryptographic_algorithm: Some(CryptographicAlgorithm::DSA),
                            cryptographic_length: Some(2048),
                            key_wrapping_data: None,
                        },
                    }),
                    protection_storage_masks: None,
                },
                &owner,
            )
            .await?
            .unique_identifier;

        let default_got = kms
            .get(Get::new(transparent_uid.clone(), false, None, None), &owner)
            .await?;
        let kb = default_got.object.key_block()?;
        assert_eq!(kb.key_format_type, KeyFormatType::TransparentDSAPublicKey);
        assert_eq!(
            kb.cryptographic_algorithm,
            Some(CryptographicAlgorithm::DSA)
        );
        assert_eq!(kb.cryptographic_length, Some(2048));
        assert!(matches!(
            &kb.key_value,
            Some(KeyValue::Structure {
                key_material: KeyMaterial::TransparentDSAPublicKey {
                    p: rp,
                    q: rq,
                    g: rg,
                    y: ry,
                },
                ..
            }) if **rp == p && **rq == q && **rg == g && **ry == y
        ));

        let x509_got = kms
            .get(
                Get::new(
                    transparent_uid.clone(),
                    false,
                    None,
                    Some(KeyFormatType::X509),
                ),
                &owner,
            )
            .await?;
        assert_eq!(
            x509_got.object.key_block()?.key_format_type,
            KeyFormatType::X509
        );
        let spki = x509_got.object.key_block()?.key_bytes()?;

        let t_attrs = kms
            .get_attributes(GetAttributes::from(transparent_uid.to_string()), &owner)
            .await?
            .attributes;
        assert_eq!(
            t_attrs.cryptographic_algorithm,
            Some(CryptographicAlgorithm::DSA)
        );
        let t_digests = t_attrs.digest.expect("DSA registration digest");
        assert_eq!(t_digests.len(), 1);
        assert_eq!(
            t_digests[0].key_format_type,
            Some(KeyFormatType::TransparentDSAPublicKey)
        );

        let x509_uid = kms
            .register(
                Register {
                    object_type: ObjectType::PublicKey,
                    attributes: Attributes {
                        cryptographic_algorithm: Some(CryptographicAlgorithm::DSA),
                        cryptographic_length: Some(2048),
                        cryptographic_usage_mask: Some(CryptographicUsageMask::Verify),
                        ..Attributes::default()
                    },
                    object: Object::PublicKey(PublicKey {
                        key_block: KeyBlock {
                            key_format_type: KeyFormatType::X509,
                            key_compression_type: None,
                            key_value: Some(KeyValue::Structure {
                                key_material: KeyMaterial::ByteString(spki.clone().into()),
                                attributes: None,
                            }),
                            cryptographic_algorithm: Some(CryptographicAlgorithm::DSA),
                            cryptographic_length: Some(2048),
                            key_wrapping_data: None,
                        },
                    }),
                    protection_storage_masks: None,
                },
                &owner,
            )
            .await?
            .unique_identifier;
        let x509_attrs = kms
            .get_attributes(GetAttributes::from(x509_uid.to_string()), &owner)
            .await?
            .attributes;
        let x509_digests = x509_attrs.digest.expect("X509 DSA digests");
        assert_eq!(x509_digests.len(), 2);
        assert_eq!(x509_digests[0].key_format_type, Some(KeyFormatType::X509));
        assert_eq!(
            x509_digests[1].key_format_type,
            Some(KeyFormatType::TransparentDSAPublicKey)
        );
        let x509_default = kms
            .get(Get::new(x509_uid.clone(), false, None, None), &owner)
            .await?;
        assert_eq!(
            x509_default.object.key_block()?.key_format_type,
            KeyFormatType::TransparentDSAPublicKey
        );

        // Incompatible formats return Key_Format_Type_Not_Supported, never General_Failure.
        let pkcs1_on_dsa = kms
            .get(
                Get::new(
                    transparent_uid.clone(),
                    false,
                    None,
                    Some(KeyFormatType::PKCS1),
                ),
                &owner,
            )
            .await;
        assert!(matches!(
            pkcs1_on_dsa,
            Err(KmsError::Kmip21Error(
                ErrorReason::Key_Format_Type_Not_Supported,
                _
            ))
        ));

        // Wrapping DSA public key: NoEncoding defaults to PKCS8 (SPKI) and rejects
        // TransparentDSAPublicKey; TTLVEncoding wraps TransparentDSAPublicKey cleanly.
        {
            use cosmian_kms_server_database::reexport::{
                cosmian_kmip::{
                    kmip_0::kmip_types::BlockCipherMode,
                    kmip_2_1::{
                        kmip_data_structures::KeyWrappingSpecification,
                        kmip_operations::Create,
                        kmip_types::{EncodingOption, EncryptionKeyInformation, WrappingMethod},
                    },
                },
                cosmian_kms_crypto::crypto::wrap::unwrap_key_block,
            };

            let wrap_uid = kms
                .create(
                    Create {
                        object_type: ObjectType::SymmetricKey,
                        attributes: Attributes {
                            cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
                            cryptographic_length: Some(256),
                            cryptographic_usage_mask: Some(
                                CryptographicUsageMask::WrapKey | CryptographicUsageMask::UnwrapKey,
                            ),
                            activation_date: Some(cosmian_kms_server_database::reexport::cosmian_kmip::time_normalize()?),
                            ..Attributes::default()
                        },
                        protection_storage_masks: None,
                    },
                    &owner,
                )
                .await?
                .unique_identifier;
            let kek = kms
                .get(Get::new(wrap_uid.clone(), false, None, None), &owner)
                .await?
                .object;
            let make_kws = |encoding| KeyWrappingSpecification {
                wrapping_method: WrappingMethod::Encrypt,
                encryption_key_information: Some(EncryptionKeyInformation {
                    unique_identifier: wrap_uid.clone(),
                    cryptographic_parameters: Some(CryptographicParameters {
                        block_cipher_mode: Some(BlockCipherMode::AESKeyWrapPadding),
                        ..CryptographicParameters::default()
                    }),
                }),
                mac_or_signature_key_information: None,
                attribute_name: None,
                encoding_option: Some(encoding),
            };

            let no_enc_default = kms
                .get(
                    Get::new(
                        transparent_uid.clone(),
                        false,
                        Some(make_kws(EncodingOption::NoEncoding)),
                        None,
                    ),
                    &owner,
                )
                .await?;
            assert_eq!(
                no_enc_default.object.key_block()?.key_format_type,
                KeyFormatType::PKCS8
            );
            let mut unwrapped_no_enc = no_enc_default.object;
            unwrap_key_block(unwrapped_no_enc.key_block_mut()?, &kek)?;
            assert_eq!(
                unwrapped_no_enc.key_block()?.key_bytes()?.as_slice(),
                spki.as_slice()
            );

            let no_enc_transparent = kms
                .get(
                    Get::new(
                        transparent_uid.clone(),
                        false,
                        Some(make_kws(EncodingOption::NoEncoding)),
                        Some(KeyFormatType::TransparentDSAPublicKey),
                    ),
                    &owner,
                )
                .await;
            assert!(matches!(
                no_enc_transparent,
                Err(KmsError::Kmip21Error(
                    ErrorReason::Key_Format_Type_Not_Supported,
                    _
                ))
            ));

            let ttlv_enc_default = kms
                .get(
                    Get::new(
                        transparent_uid,
                        false,
                        Some(make_kws(EncodingOption::TTLVEncoding)),
                        None,
                    ),
                    &owner,
                )
                .await?;
            assert_eq!(
                ttlv_enc_default.object.key_block()?.key_format_type,
                KeyFormatType::TransparentDSAPublicKey
            );
            let mut unwrapped_ttlv = ttlv_enc_default.object;
            unwrap_key_block(unwrapped_ttlv.key_block_mut()?, &kek)?;
            assert!(matches!(
                &unwrapped_ttlv.key_block()?.key_value,
                Some(KeyValue::Structure {
                    key_material: KeyMaterial::TransparentDSAPublicKey { .. },
                    ..
                })
            ));
        }

        // RSA-PSS SPKI keys use a non-Id::RSA key id and must keep PKCS8/X509 Get support.
        {
            let pss_spki = hex::decode(
                "30820120300b06092a864886f70d01010a0382010f003082010a0282010100af168444ecac1803b096\
                 f928ce5a9f2023b30826ea2ccbff0f74ea52a277cd92bded520eceaf162129b1cb98e3e70b4dfc6800\
                 779cd7af8e86ea0a560ba22f40a2dd428205689e12fb995c662b8e2ea67e6492c9c61296d0c2884f15\
                 c272795beab301818a83427b1e21560c7c34e49edfa33e42ea7b37221bbe30d81877cce16525a8b78e\
                 4354888f23fe3ab7af9f10ae1972ed0d7e4dc91c0e6f1931f0a9b7b986eca19572da1ee15f5366c2e4\
                 efaefe17ea1275601538950eba2df03f010c4e4ab0fe73d12255eb4790f5f069887ff41f0aa9326c79\
                 f5a595f2ac4703ae16b76f545c7fab62afafdd1475b6ed08045fb5635afa2bc75865c7217807acc00b\
                 0203010001",
            )
            .map_err(|e| KmsError::Default(e.to_string()))?;
            let pss_uid = kms
                .register(
                    Register {
                        object_type: ObjectType::PublicKey,
                        attributes: Attributes {
                            cryptographic_algorithm: Some(CryptographicAlgorithm::RSA),
                            cryptographic_length: Some(2048),
                            cryptographic_usage_mask: Some(CryptographicUsageMask::Verify),
                            ..Attributes::default()
                        },
                        object: Object::PublicKey(PublicKey {
                            key_block: KeyBlock {
                                key_format_type: KeyFormatType::X509,
                                key_compression_type: None,
                                key_value: Some(KeyValue::Structure {
                                    key_material: KeyMaterial::ByteString(pss_spki.clone().into()),
                                    attributes: None,
                                }),
                                cryptographic_algorithm: Some(CryptographicAlgorithm::RSA),
                                cryptographic_length: Some(2048),
                                key_wrapping_data: None,
                            },
                        }),
                        protection_storage_masks: None,
                    },
                    &owner,
                )
                .await?
                .unique_identifier;
            let pss_pkcs8 = kms
                .get(
                    Get::new(pss_uid.clone(), false, None, Some(KeyFormatType::PKCS8)),
                    &owner,
                )
                .await?;
            assert_eq!(
                pss_pkcs8.object.key_block()?.key_format_type,
                KeyFormatType::PKCS8
            );
            assert_eq!(
                pss_pkcs8.object.key_block()?.key_bytes()?.as_slice(),
                pss_spki.as_slice()
            );

            let pss_x509 = kms
                .get(
                    Get::new(pss_uid.clone(), false, None, Some(KeyFormatType::X509)),
                    &owner,
                )
                .await?;
            assert_eq!(
                pss_x509.object.key_block()?.key_format_type,
                KeyFormatType::X509
            );
            assert_eq!(
                pss_x509.object.key_block()?.key_bytes()?.as_slice(),
                pss_spki.as_slice()
            );

            let pss_pkcs1 = kms
                .get(
                    Get::new(pss_uid, false, None, Some(KeyFormatType::PKCS1)),
                    &owner,
                )
                .await;
            assert!(matches!(
                pss_pkcs1,
                Err(KmsError::Kmip21Error(
                    ErrorReason::Key_Format_Type_Not_Supported,
                    _
                ))
            ));
        }

        let rsa = openssl::rsa::Rsa::generate(2048)?;
        let rsa_spki = openssl::pkey::PKey::from_rsa(openssl::rsa::Rsa::from_public_components(
            rsa.n().to_owned()?,
            rsa.e().to_owned()?,
        )?)?
        .public_key_to_der()?;
        let rsa_uid = kms
            .register(
                Register {
                    object_type: ObjectType::PublicKey,
                    attributes: Attributes {
                        cryptographic_algorithm: Some(CryptographicAlgorithm::RSA),
                        cryptographic_length: Some(2048),
                        cryptographic_usage_mask: Some(CryptographicUsageMask::Verify),
                        ..Attributes::default()
                    },
                    object: Object::PublicKey(PublicKey {
                        key_block: KeyBlock {
                            key_format_type: KeyFormatType::X509,
                            key_compression_type: None,
                            key_value: Some(KeyValue::Structure {
                                key_material: KeyMaterial::ByteString(rsa_spki.into()),
                                attributes: None,
                            }),
                            cryptographic_algorithm: Some(CryptographicAlgorithm::RSA),
                            cryptographic_length: Some(2048),
                            key_wrapping_data: None,
                        },
                    }),
                    protection_storage_masks: None,
                },
                &owner,
            )
            .await?
            .unique_identifier;
        let dsa_on_rsa = kms
            .get(
                Get::new(
                    rsa_uid.clone(),
                    false,
                    None,
                    Some(KeyFormatType::TransparentDSAPublicKey),
                ),
                &owner,
            )
            .await;
        assert!(matches!(
            dsa_on_rsa,
            Err(KmsError::Kmip21Error(
                ErrorReason::Key_Format_Type_Not_Supported,
                _
            ))
        ));
        let raw_on_rsa = kms
            .get(
                Get::new(rsa_uid, false, None, Some(KeyFormatType::Raw)),
                &owner,
            )
            .await;
        assert!(matches!(
            raw_on_rsa,
            Err(KmsError::Kmip21Error(
                ErrorReason::Key_Format_Type_Not_Supported,
                _
            ))
        ));

        Ok(())
    }
}
