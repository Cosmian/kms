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
    // Only an Archive sets the Archive Date (KMIP 2.1 §4.5): a new object is not archived.
    request.attributes.archive_date = None;
    if let Ok(object_attributes) = request.object.attributes_mut() {
        object_attributes.archive_date = None;
    }
    KMS::reject_protection_storage_masks(request.protection_storage_masks.is_some())?;
    kms.enforce_create_permission(owner).await?;
    super::attributes::policy::reject_server_vendor_attributes(
        kms.vendor_id(),
        &request.attributes,
    )?;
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
    // KMIP 2.1 §4.29: Last Change Date SHALL always have a value, implicitly set by Register; an
    // Opaque Object has no key block, so only these request attributes are stored for it
    let now_stored = time_normalize()?;
    request.attributes.last_change_date = Some(now_stored);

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
    // KMIP 2.1 §4.6, §4.22, §4.61: the server sets the certificate metadata on Register from the
    // certificate, whatever the client supplied (only Import keeps supplied values, §6.1.25).
    if request.object_type == ObjectType::Certificate {
        super::attributes::clear_certificate_metadata(&mut request.attributes);
    }
    // KMIP 2.1 §4.24: Fresh SHALL be True for a new object unless the client registers it False.
    request.attributes.fresh.get_or_insert(true);

    // Also set it in the object's attributes for consistency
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
            kmip_types::{
                CryptographicAlgorithm, CryptographicParameters, Digest, KeyFormatType,
                UniqueIdentifier,
            },
        },
    };
    use num_bigint_dig::BigInt;

    use crate::{
        core::KMS,
        error::KmsError,
        middlewares::UserId,
        result::KResult,
        tests::{test_utils::test_kms, x509_fixtures::p256_key},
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

    /// KMIP 2.1 §4.29: Register sets the Last Change Date of an Opaque Object (no key block), and
    /// a later change never moves it back.
    #[tokio::test]
    async fn register_opaque_object_sets_last_change_date() -> KResult<()> {
        use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::{
            kmip_attributes::Attribute,
            kmip_objects::OpaqueObject,
            kmip_operations::AddAttribute,
            kmip_types::{Name, NameType, OpaqueDataType},
        };

        let kms = test_kms().await?;
        let owner = UserId::from("opaque-owner@example.com");
        let uid = kms
            .register(
                Register {
                    object_type: ObjectType::OpaqueObject,
                    attributes: Attributes {
                        object_type: Some(ObjectType::OpaqueObject),
                        ..Attributes::default()
                    },
                    object: Object::OpaqueObject(OpaqueObject {
                        opaque_data_type: OpaqueDataType::Unknown,
                        opaque_data_value: b"hello".to_vec(),
                    }),
                    protection_storage_masks: None,
                },
                &owner,
            )
            .await?
            .unique_identifier;
        let registered = kms
            .get_attributes(GetAttributes::from(uid.to_string()), &owner)
            .await?
            .attributes
            .last_change_date
            .ok_or_else(|| KmsError::Default("Register left no Last Change Date".to_owned()))?;

        kms.add_attribute(
            AddAttribute {
                unique_identifier: uid.clone(),
                new_attribute: Attribute::Name(Name {
                    name_value: "opaque-last-change".to_owned(),
                    name_type: NameType::UninterpretedTextString,
                }),
            },
            &owner,
        )
        .await?;
        let changed = kms
            .get_attributes(GetAttributes::from(uid.to_string()), &owner)
            .await?
            .attributes
            .last_change_date
            .ok_or_else(|| {
                KmsError::Default("Add Attribute left no Last Change Date".to_owned())
            })?;
        if changed < registered {
            return Err(KmsError::Default(format!(
                "Last Change Date moved back: {changed} < {registered}"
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

    /// Registers a public key holding `material` in `format`.
    async fn register_public_key(
        kms: &KMS,
        owner: &UserId,
        algorithm: CryptographicAlgorithm,
        bits: i32,
        format: KeyFormatType,
        material: KeyMaterial,
    ) -> KResult<UniqueIdentifier> {
        let register = Register {
            object_type: ObjectType::PublicKey,
            attributes: Attributes {
                cryptographic_algorithm: Some(algorithm),
                cryptographic_length: Some(bits),
                cryptographic_usage_mask: Some(CryptographicUsageMask::Verify),
                ..Attributes::default()
            },
            object: Object::PublicKey(PublicKey {
                key_block: KeyBlock {
                    key_format_type: format,
                    key_compression_type: None,
                    key_value: Some(KeyValue::Structure {
                        key_material: material,
                        attributes: None,
                    }),
                    cryptographic_algorithm: Some(algorithm),
                    cryptographic_length: Some(bits),
                    key_wrapping_data: None,
                },
            }),
            protection_storage_masks: None,
        };
        Ok(kms.register(register, owner).await?.unique_identifier)
    }

    async fn get_key(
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

    async fn digest_formats(
        kms: &KMS,
        owner: &UserId,
        uid: &UniqueIdentifier,
    ) -> KResult<Vec<Option<KeyFormatType>>> {
        let attributes = kms
            .get_attributes(GetAttributes::from(uid.to_string()), owner)
            .await?
            .attributes;
        Ok(attributes
            .digest
            .unwrap_or_default()
            .iter()
            .map(|digest| digest.key_format_type)
            .collect())
    }

    fn assert_format_not_supported<T>(result: &KResult<T>) {
        assert!(matches!(
            *result,
            Err(KmsError::Kmip21Error(
                ErrorReason::Key_Format_Type_Not_Supported,
                _
            ))
        ));
    }

    /// A toy DSA group (p=23, q=11, g=4, y=4^3): registration never validates DSA parameters.
    fn toy_dsa_material() -> KeyMaterial {
        let [p, q, g, y] = [23, 11, 4, 18].map(|v| Box::new(BigInt::from(v)));
        KeyMaterial::TransparentDSAPublicKey { p, q, g, y }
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

        for (alg, bits, spki, default_fmt) in [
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
            let material = KeyMaterial::ByteString(spki.clone().into());
            let uid =
                register_public_key(&kms, &owner, alg, bits, KeyFormatType::X509, material).await?;

            let got = get_key(&kms, &owner, &uid, Some(KeyFormatType::X509)).await?;
            assert_eq!(got.key_block()?.key_format_type, KeyFormatType::X509);
            assert_eq!(got.key_block()?.key_bytes()?.as_slice(), spki.as_slice());

            let export = Export {
                unique_identifier: Some(uid.clone()),
                key_format_type: Some(KeyFormatType::X509),
                ..Export::default()
            };
            let exported = kms.export(export, &owner).await?;
            assert_eq!(
                exported.object.key_block()?.key_format_type,
                KeyFormatType::X509
            );

            let default = get_key(&kms, &owner, &uid, None).await?;
            assert_eq!(default.key_block()?.key_format_type, default_fmt);
            assert_eq!(
                digest_formats(&kms, &owner, &uid).await?,
                [Some(KeyFormatType::X509), Some(default_fmt)]
            );
            for unsupported in [KeyFormatType::Raw, KeyFormatType::TransparentDSAPublicKey] {
                assert_format_not_supported(&get_key(&kms, &owner, &uid, Some(unsupported)).await);
            }
        }

        // RSA-PSS SPKI keys have a non-RSA OpenSSL key id and must keep PKCS8/X509 support.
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
        let material = KeyMaterial::ByteString(pss_spki.clone().into());
        let pss_uid = register_public_key(
            &kms,
            &owner,
            CryptographicAlgorithm::RSA,
            2048,
            KeyFormatType::X509,
            material,
        )
        .await?;
        for format in [KeyFormatType::PKCS8, KeyFormatType::X509] {
            let got = get_key(&kms, &owner, &pss_uid, Some(format)).await?;
            assert_eq!(got.key_block()?.key_format_type, format);
            assert_eq!(
                got.key_block()?.key_bytes()?.as_slice(),
                pss_spki.as_slice()
            );
        }
        assert_format_not_supported(
            &get_key(&kms, &owner, &pss_uid, Some(KeyFormatType::PKCS1)).await,
        );
        Ok(())
    }

    #[tokio::test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "Result-returning test asserts with assert!/assert_eq!"
    )]
    async fn register_dsa_public_key_roundtrips_transparent_and_spki() -> KResult<()> {
        let kms = test_kms().await?;
        let owner = UserId::from("dsa-pubkey@example.com");
        let dsa = CryptographicAlgorithm::DSA;
        let transparent = KeyFormatType::TransparentDSAPublicKey;

        let uid =
            register_public_key(&kms, &owner, dsa, 5, transparent, toy_dsa_material()).await?;
        let default = get_key(&kms, &owner, &uid, None).await?;
        let block = default.key_block()?;
        assert_eq!(block.key_format_type, transparent);
        assert_eq!(block.cryptographic_algorithm, Some(dsa));
        assert_eq!(block.cryptographic_length, Some(5));
        assert_eq!(block.key_material()?, &toy_dsa_material());
        assert_eq!(
            digest_formats(&kms, &owner, &uid).await?,
            [Some(transparent)]
        );

        // The same key registered as SPKI reads back as transparent by default.
        let spki = get_key(&kms, &owner, &uid, Some(KeyFormatType::X509)).await?;
        assert_eq!(spki.key_block()?.key_format_type, KeyFormatType::X509);
        let spki_material =
            KeyMaterial::ByteString(spki.key_block()?.key_bytes_ref()?.to_vec().into());
        let spki_uid =
            register_public_key(&kms, &owner, dsa, 5, KeyFormatType::X509, spki_material).await?;
        assert_eq!(
            digest_formats(&kms, &owner, &spki_uid).await?,
            [Some(KeyFormatType::X509), Some(transparent)]
        );
        let spki_default = get_key(&kms, &owner, &spki_uid, None).await?;
        assert_eq!(spki_default.key_block()?.key_format_type, transparent);

        // Incompatible formats return Key_Format_Type_Not_Supported, never General_Failure.
        assert_format_not_supported(&get_key(&kms, &owner, &uid, Some(KeyFormatType::PKCS1)).await);
        Ok(())
    }

    #[tokio::test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "Result-returning test asserts with assert!/assert_eq!"
    )]
    async fn export_wrapped_dsa_public_key_respects_encoding_option() -> KResult<()> {
        use cosmian_kms_server_database::reexport::{
            cosmian_kmip::{
                kmip_0::kmip_types::BlockCipherMode,
                kmip_2_1::{
                    kmip_data_structures::KeyWrappingSpecification,
                    kmip_operations::Create,
                    kmip_types::{EncodingOption, EncryptionKeyInformation, WrappingMethod},
                },
                time_normalize,
            },
            cosmian_kms_crypto::crypto::wrap::unwrap_key_block,
        };

        let kms = test_kms().await?;
        let owner = UserId::from("dsa-wrap@example.com");
        let dsa = CryptographicAlgorithm::DSA;
        let transparent = KeyFormatType::TransparentDSAPublicKey;
        let uid =
            register_public_key(&kms, &owner, dsa, 5, transparent, toy_dsa_material()).await?;
        let spki = get_key(&kms, &owner, &uid, Some(KeyFormatType::X509)).await?;

        let create = Create {
            object_type: ObjectType::SymmetricKey,
            attributes: Attributes {
                cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
                cryptographic_length: Some(256),
                cryptographic_usage_mask: Some(
                    CryptographicUsageMask::WrapKey | CryptographicUsageMask::UnwrapKey,
                ),
                activation_date: Some(time_normalize()?),
                ..Attributes::default()
            },
            protection_storage_masks: None,
        };
        let kek_uid = kms.create(create, &owner).await?.unique_identifier;
        let kek = get_key(&kms, &owner, &kek_uid, None).await?;
        let wrapping_spec = |encoding| KeyWrappingSpecification {
            wrapping_method: WrappingMethod::Encrypt,
            encryption_key_information: Some(EncryptionKeyInformation {
                unique_identifier: kek_uid.clone(),
                cryptographic_parameters: Some(CryptographicParameters {
                    block_cipher_mode: Some(BlockCipherMode::AESKeyWrapPadding),
                    ..CryptographicParameters::default()
                }),
            }),
            mac_or_signature_key_information: None,
            attribute_name: None,
            encoding_option: Some(encoding),
        };
        let get_wrapped = |encoding, format| {
            let get = Get::new(uid.clone(), false, Some(wrapping_spec(encoding)), format);
            kms.get(get, &owner)
        };

        // NoEncoding cannot carry a transparent structure: it defaults to SPKI and refuses
        // an explicit transparent format.
        let mut no_encoding = get_wrapped(EncodingOption::NoEncoding, None).await?.object;
        assert_eq!(
            no_encoding.key_block()?.key_format_type,
            KeyFormatType::PKCS8
        );
        unwrap_key_block(no_encoding.key_block_mut()?, &kek)?;
        assert_eq!(
            no_encoding.key_block()?.key_bytes()?,
            spki.key_block()?.key_bytes()?
        );
        assert_format_not_supported(
            &get_wrapped(EncodingOption::NoEncoding, Some(transparent)).await,
        );

        let mut ttlv_encoding = get_wrapped(EncodingOption::TTLVEncoding, None)
            .await?
            .object;
        assert_eq!(ttlv_encoding.key_block()?.key_format_type, transparent);
        unwrap_key_block(ttlv_encoding.key_block_mut()?, &kek)?;
        assert_eq!(
            ttlv_encoding.key_block()?.key_material()?,
            &toy_dsa_material()
        );
        assert_eq!(
            ttlv_encoding.key_block()?.attributes()?.key_format_type,
            Some(transparent)
        );
        Ok(())
    }

    /// Registers a private key holding `material` in `format`.
    #[cfg(feature = "non-fips")]
    async fn register_private_key(
        kms: &KMS,
        owner: &UserId,
        algorithm: CryptographicAlgorithm,
        bits: i32,
        format: KeyFormatType,
        material: KeyMaterial,
    ) -> KResult<UniqueIdentifier> {
        use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::kmip_objects::PrivateKey;

        let register = Register {
            object_type: ObjectType::PrivateKey,
            attributes: Attributes {
                cryptographic_algorithm: Some(algorithm),
                cryptographic_length: Some(bits),
                cryptographic_usage_mask: Some(CryptographicUsageMask::KeyAgreement),
                ..Attributes::default()
            },
            object: Object::PrivateKey(PrivateKey {
                key_block: KeyBlock {
                    key_format_type: format,
                    key_compression_type: None,
                    key_value: Some(KeyValue::Structure {
                        key_material: material,
                        attributes: None,
                    }),
                    cryptographic_algorithm: Some(algorithm),
                    cryptographic_length: Some(bits),
                    key_wrapping_data: None,
                },
            }),
            protection_storage_masks: None,
        };
        Ok(kms.register(register, owner).await?.unique_identifier)
    }

    /// The Transparent DH private and public key material of a fresh key on the group of `dh`.
    #[cfg(feature = "non-fips")]
    fn transparent_dh_materials(
        dh: openssl::dh::Dh<openssl::pkey::Params>,
    ) -> KResult<(KeyMaterial, KeyMaterial)> {
        use cosmian_kms_server_database::reexport::cosmian_kmip::SafeBigInt;
        use num_bigint_dig::Sign;

        let q = dh
            .prime_q()
            .map(|q| Box::new(BigInt::from_bytes_be(Sign::Plus, &q.to_vec())));
        let dh = dh.generate_key()?;
        let int = |n: &openssl::bn::BigNumRef| BigInt::from_bytes_be(Sign::Plus, &n.to_vec());
        let (p, g) = (Box::new(int(dh.prime_p())), Box::new(int(dh.generator())));
        Ok((
            KeyMaterial::TransparentDHPrivateKey {
                p: p.clone(),
                q: q.clone(),
                g: g.clone(),
                j: None,
                x: Box::new(SafeBigInt::from(int(dh.private_key()))),
            },
            KeyMaterial::TransparentDHPublicKey {
                p,
                q,
                g,
                j: None,
                y: Box::new(int(dh.public_key())),
            },
        ))
    }

    /// `KMIPKit` DH rows: a Transparent DH key on the RFC 5114 §2.3 group (Q set, J absent) reads
    /// back unchanged by default and as PKCS#8 / SPKI (X9.42 DHX) on request.
    #[cfg(feature = "non-fips")]
    #[tokio::test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "Result-returning test asserts with assert!/assert_eq!"
    )]
    async fn register_transparent_dh_keys_roundtrip() -> KResult<()> {
        use openssl::pkey::{Id, PKey};

        let kms = test_kms().await?;
        let owner = UserId::from("dh-register@example.com");
        let dh = CryptographicAlgorithm::DH;
        let (private, public) = transparent_dh_materials(openssl::dh::Dh::get_2048_256()?)?;

        let sk = register_private_key(
            &kms,
            &owner,
            dh,
            2048,
            KeyFormatType::TransparentDHPrivateKey,
            private.clone(),
        )
        .await?;
        let pk = register_public_key(
            &kms,
            &owner,
            dh,
            2048,
            KeyFormatType::TransparentDHPublicKey,
            public.clone(),
        )
        .await?;

        for (uid, format, material) in [
            (&sk, KeyFormatType::TransparentDHPrivateKey, &private),
            (&pk, KeyFormatType::TransparentDHPublicKey, &public),
        ] {
            let default = get_key(&kms, &owner, uid, None).await?;
            let block = default.key_block()?;
            assert_eq!(block.key_format_type, format);
            assert_eq!(block.cryptographic_algorithm, Some(dh));
            assert_eq!(block.cryptographic_length, Some(2048));
            assert_eq!(block.key_material()?, material);
        }

        let pkcs8 = get_key(&kms, &owner, &sk, Some(KeyFormatType::PKCS8)).await?;
        let private_key = PKey::private_key_from_pkcs8(&pkcs8.key_block()?.key_bytes()?)?;
        let spki = get_key(&kms, &owner, &pk, Some(KeyFormatType::PKCS8)).await?;
        let public_key = PKey::public_key_from_der(&spki.key_block()?.key_bytes()?)?;
        for (id, bits) in [
            (private_key.id(), private_key.bits()),
            (public_key.id(), public_key.bits()),
        ] {
            assert_eq!((id, bits), (Id::DHX, 2048));
        }
        assert!(private_key.public_eq(&public_key));

        // Incompatible formats return Key_Format_Type_Not_Supported
        assert_format_not_supported(
            &get_key(
                &kms,
                &owner,
                &pk,
                Some(KeyFormatType::TransparentDSAPublicKey),
            )
            .await,
        );
        assert_format_not_supported(
            &get_key(
                &kms,
                &owner,
                &sk,
                Some(KeyFormatType::TransparentDSAPrivateKey),
            )
            .await,
        );
        Ok(())
    }

    /// Without Q (RFC 3526 group 14) the key is a PKCS #3 DH key; a J is accepted and dropped.
    #[cfg(feature = "non-fips")]
    #[tokio::test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "Result-returning test asserts with assert!/assert_eq!"
    )]
    async fn register_transparent_dh_key_without_q_ignores_j() -> KResult<()> {
        use openssl::{
            bn::BigNum,
            dh::Dh,
            pkey::{Id, PKey},
        };

        let kms = test_kms().await?;
        let owner = UserId::from("dh-register-no-q@example.com");
        let group = Dh::from_pqg(
            BigNum::get_rfc3526_prime_2048()?,
            None,
            BigNum::from_u32(2)?,
        )?;
        let (_, mut public) = transparent_dh_materials(group)?;
        // OpenSSL knows the Q of the named group: drop it from the registered key
        if let KeyMaterial::TransparentDHPublicKey { q, .. } = &mut public {
            *q = None;
        }
        let mut with_j = public.clone();
        if let KeyMaterial::TransparentDHPublicKey { j, .. } = &mut with_j {
            *j = Some(Box::new(BigInt::from(2)));
        }
        let uid = register_public_key(
            &kms,
            &owner,
            CryptographicAlgorithm::DH,
            2048,
            KeyFormatType::TransparentDHPublicKey,
            with_j,
        )
        .await?;
        let default = get_key(&kms, &owner, &uid, None).await?;
        assert_eq!(default.key_block()?.key_material()?, &public);
        let spki = get_key(&kms, &owner, &uid, Some(KeyFormatType::PKCS8)).await?;
        let public_key = PKey::public_key_from_der(&spki.key_block()?.key_bytes()?)?;
        assert_eq!(public_key.id(), Id::DH);
        Ok(())
    }

    /// Invalid Transparent DH keys are refused with `Cryptographic_Failure`.
    #[cfg(feature = "non-fips")]
    #[tokio::test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "Result-returning test asserts with assert!/assert_eq!"
    )]
    async fn register_invalid_transparent_dh_keys_is_refused() -> KResult<()> {
        use cosmian_kms_server_database::reexport::cosmian_kmip::SafeBigInt;

        let kms = test_kms().await?;
        let owner = UserId::from("dh-register-invalid@example.com");
        let dh = CryptographicAlgorithm::DH;
        let (private, public) = transparent_dh_materials(openssl::dh::Dh::get_2048_256()?)?;

        let mut zero_x = private.clone();
        if let KeyMaterial::TransparentDHPrivateKey { x, .. } = &mut zero_x {
            **x = SafeBigInt::from(BigInt::from(0));
        }
        let mut negative_p = public.clone();
        if let KeyMaterial::TransparentDHPublicKey { p, .. } = &mut negative_p {
            **p = BigInt::from(-23);
        }
        let results = [
            register_private_key(
                &kms,
                &owner,
                dh,
                2048,
                KeyFormatType::TransparentDHPrivateKey,
                zero_x,
            )
            .await,
            register_public_key(
                &kms,
                &owner,
                dh,
                2048,
                KeyFormatType::TransparentDHPublicKey,
                negative_p,
            )
            .await,
            // Private key material under the public key format
            register_public_key(
                &kms,
                &owner,
                dh,
                2048,
                KeyFormatType::TransparentDHPublicKey,
                private,
            )
            .await,
        ];
        let [zero_x, negative_p, wrong_material] = results;
        // Invalid values are client errors (HTTP 422), not server failures
        for result in [zero_x, negative_p] {
            assert!(
                matches!(
                    result,
                    Err(KmsError::Kmip21Error(
                        ErrorReason::Bad_Cryptographic_Parameters,
                        _
                    ))
                ),
                "{result:?}"
            );
        }
        assert!(
            matches!(wrong_material, Err(KmsError::CryptographicError(_))),
            "{wrong_material:?}"
        );
        Ok(())
    }

    /// FIPS builds keep refusing Transparent DH keys with today's error.
    #[cfg(not(feature = "non-fips"))]
    #[tokio::test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "Result-returning test asserts with assert!/assert_eq!"
    )]
    async fn fips_refuses_transparent_dh_keys() -> KResult<()> {
        let kms = test_kms().await?;
        let owner = UserId::from("dh-register-fips@example.com");
        let [p, g, y] = [23, 5, 8].map(|v| Box::new(BigInt::from(v)));
        let result = register_public_key(
            &kms,
            &owner,
            CryptographicAlgorithm::DH,
            5,
            KeyFormatType::TransparentDHPublicKey,
            KeyMaterial::TransparentDHPublicKey {
                p,
                q: None,
                g,
                j: None,
                y,
            },
        )
        .await;
        assert!(
            matches!(&result, Err(KmsError::CryptographicError(m)) if m.contains("Unsupported key format type")),
            "{result:?}"
        );
        Ok(())
    }

    /// The Key Material of `key` in `format`, for a private (`private`) or a public key.
    fn ec_material(
        key: &openssl::pkey::PKey<openssl::pkey::Private>,
        private: bool,
        format: KeyFormatType,
    ) -> KResult<KeyMaterial> {
        use cosmian_kms_server_database::reexport::cosmian_kms_crypto::openssl::{
            openssl_private_key_to_kmip, openssl_public_key_to_kmip,
        };
        let object = if private {
            openssl_private_key_to_kmip(key, format, None)?
        } else {
            let public = openssl::pkey::PKey::public_key_from_der(&key.public_key_to_der()?)?;
            openssl_public_key_to_kmip(&public, format, None)?
        };
        Ok(object.key_block()?.key_material()?.clone())
    }

    /// Registers an active EC key, with `algorithms` (Attributes, Key Block) as its Cryptographic
    /// Algorithm and a Sign (private) or Verify (public) usage mask.
    async fn register_ec_key(
        kms: &KMS,
        owner: &UserId,
        object_type: ObjectType,
        format: KeyFormatType,
        material: KeyMaterial,
        algorithms: (
            Option<CryptographicAlgorithm>,
            Option<CryptographicAlgorithm>,
        ),
    ) -> KResult<UniqueIdentifier> {
        use cosmian_kms_server_database::reexport::cosmian_kmip::{
            kmip_2_1::kmip_objects::PrivateKey, time_normalize,
        };
        let key_block = KeyBlock {
            key_format_type: format,
            key_compression_type: None,
            key_value: Some(KeyValue::Structure {
                key_material: material,
                attributes: None,
            }),
            cryptographic_algorithm: algorithms.1,
            cryptographic_length: None,
            key_wrapping_data: None,
        };
        let (object, mask) = if object_type == ObjectType::PrivateKey {
            (
                Object::PrivateKey(PrivateKey { key_block }),
                CryptographicUsageMask::Sign,
            )
        } else {
            (
                Object::PublicKey(PublicKey { key_block }),
                CryptographicUsageMask::Verify,
            )
        };
        let register = Register {
            object_type,
            attributes: Attributes {
                cryptographic_algorithm: algorithms.0,
                cryptographic_usage_mask: Some(mask),
                activation_date: Some(time_normalize()?),
                ..Attributes::default()
            },
            object,
            protection_storage_masks: None,
        };
        Ok(kms.register(register, owner).await?.unique_identifier)
    }

    /// The stored Cryptographic Algorithm of `uid` and the one of its Cryptographic Parameters.
    async fn stored_algorithms(
        kms: &KMS,
        owner: &UserId,
        uid: &UniqueIdentifier,
    ) -> KResult<(
        Option<CryptographicAlgorithm>,
        Option<CryptographicAlgorithm>,
    )> {
        let attributes = kms
            .get_attributes(GetAttributes::from(uid.to_string()), owner)
            .await?
            .attributes;
        Ok((
            attributes.cryptographic_algorithm,
            attributes
                .cryptographic_parameters
                .and_then(|p| p.cryptographic_algorithm),
        ))
    }

    /// KMIP 2.1 §4.13: a registered EC key keeps the Cryptographic Algorithm the client gave
    /// (EC, ECDSA or ECDH), in every format, for private and public keys (#1934, `KMIPKit` D34).
    #[tokio::test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "Result-returning test asserts with assert!/assert_eq!"
    )]
    async fn register_ec_keys_keep_the_supplied_algorithm() -> KResult<()> {
        let kms = test_kms().await?;
        let owner = UserId::from("ec-register@example.com");
        let key = p256_key();
        let mut cases = Vec::new();
        for format in [
            KeyFormatType::PKCS8,
            KeyFormatType::ECPrivateKey,
            KeyFormatType::TransparentECPrivateKey,
        ] {
            cases.push((
                ObjectType::PrivateKey,
                format,
                ec_material(&key, true, format)?,
            ));
        }
        for format in [KeyFormatType::PKCS8, KeyFormatType::TransparentECPublicKey] {
            cases.push((
                ObjectType::PublicKey,
                format,
                ec_material(&key, false, format)?,
            ));
        }
        cases.push((
            ObjectType::PublicKey,
            KeyFormatType::X509,
            KeyMaterial::ByteString(key.public_key_to_der()?.into()),
        ));
        for algorithm in [
            CryptographicAlgorithm::EC,
            CryptographicAlgorithm::ECDSA,
            CryptographicAlgorithm::ECDH,
        ] {
            for (object_type, format, material) in &cases {
                let uid = register_ec_key(
                    &kms,
                    &owner,
                    *object_type,
                    *format,
                    material.clone(),
                    (Some(algorithm), Some(algorithm)),
                )
                .await?;
                let (stored, in_parameters) = stored_algorithms(&kms, &owner, &uid).await?;
                assert_eq!(stored, Some(algorithm), "{object_type:?} {format:?}");
                assert!(
                    in_parameters.is_none_or(|a| a == algorithm),
                    "{object_type:?} {format:?}: parameters say {in_parameters:?}"
                );
            }
        }
        Ok(())
    }

    /// A key pair registered as ECDSA signs and verifies; altered data does not verify.
    #[tokio::test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "Result-returning test asserts with assert!/assert_eq!"
    )]
    async fn registered_ecdsa_pair_signs_and_verifies() -> KResult<()> {
        use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::{
            kmip_operations::{Sign, SignatureVerify},
            kmip_types::ValidityIndicator,
        };
        let kms = test_kms().await?;
        let owner = UserId::from("ec-register-sign@example.com");
        let key = p256_key();
        let ecdsa = Some(CryptographicAlgorithm::ECDSA);
        let private = register_ec_key(
            &kms,
            &owner,
            ObjectType::PrivateKey,
            KeyFormatType::PKCS8,
            ec_material(&key, true, KeyFormatType::PKCS8)?,
            (ecdsa, ecdsa),
        )
        .await?;
        let public = register_ec_key(
            &kms,
            &owner,
            ObjectType::PublicKey,
            KeyFormatType::PKCS8,
            ec_material(&key, false, KeyFormatType::PKCS8)?,
            (ecdsa, ecdsa),
        )
        .await?;
        let parameters = Some(CryptographicParameters {
            hashing_algorithm: Some(HashingAlgorithm::SHA256),
            ..CryptographicParameters::default()
        });
        let signature = kms
            .sign(
                Sign {
                    unique_identifier: Some(private),
                    cryptographic_parameters: parameters.clone(),
                    data: Some(b"registered as ECDSA".to_vec().into()),
                    ..Sign::default()
                },
                &owner,
            )
            .await?
            .signature_data;
        for (data, expected) in [
            (&b"registered as ECDSA"[..], ValidityIndicator::Valid),
            (&b"registered as ECDSB"[..], ValidityIndicator::Invalid),
        ] {
            let verified = kms
                .signature_verify(
                    SignatureVerify {
                        unique_identifier: Some(public.clone()),
                        cryptographic_parameters: parameters.clone(),
                        data: Some(data.to_vec()),
                        signature_data: signature.clone(),
                        ..SignatureVerify::default()
                    },
                    &owner,
                )
                .await?;
            assert_eq!(verified.validity_indicator, Some(expected));
        }
        Ok(())
    }

    /// EC key material registered with an algorithm outside the EC family is stored as ECDH.
    #[tokio::test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "Result-returning test asserts with assert!/assert_eq!"
    )]
    async fn register_ec_key_with_non_ec_algorithm_is_stored_as_ecdh() -> KResult<()> {
        let kms = test_kms().await?;
        let owner = UserId::from("ec-register-rsa@example.com");
        let rsa = Some(CryptographicAlgorithm::RSA);
        let uid = register_ec_key(
            &kms,
            &owner,
            ObjectType::PrivateKey,
            KeyFormatType::PKCS8,
            ec_material(&p256_key(), true, KeyFormatType::PKCS8)?,
            (rsa, rsa),
        )
        .await?;
        assert_eq!(
            stored_algorithms(&kms, &owner, &uid).await?.0,
            Some(CryptographicAlgorithm::ECDH)
        );
        Ok(())
    }

    /// Sign with RSA Cryptographic Parameters on a key registered as ECDSA is refused.
    #[tokio::test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "Result-returning test asserts with assert!/assert_eq!"
    )]
    async fn sign_with_rsa_parameters_on_registered_ecdsa_key_is_refused() -> KResult<()> {
        use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::kmip_operations::Sign;
        let kms = test_kms().await?;
        let owner = UserId::from("ec-register-rsa-sign@example.com");
        let ecdsa = Some(CryptographicAlgorithm::ECDSA);
        let uid = register_ec_key(
            &kms,
            &owner,
            ObjectType::PrivateKey,
            KeyFormatType::PKCS8,
            ec_material(&p256_key(), true, KeyFormatType::PKCS8)?,
            (ecdsa, ecdsa),
        )
        .await?;
        let result = kms
            .sign(
                Sign {
                    unique_identifier: Some(uid),
                    cryptographic_parameters: Some(CryptographicParameters {
                        cryptographic_algorithm: Some(CryptographicAlgorithm::RSA),
                        hashing_algorithm: Some(HashingAlgorithm::SHA256),
                        ..CryptographicParameters::default()
                    }),
                    data: Some(b"data".to_vec().into()),
                    ..Sign::default()
                },
                &owner,
            )
            .await;
        assert!(
            matches!(
                &result,
                Err(KmsError::Kmip21Error(
                    ErrorReason::Bad_Cryptographic_Parameters,
                    _
                ))
            ),
            "{result:?}"
        );
        Ok(())
    }

    /// The Attributes win over the Key Block; the Key Block alone is kept (the `KMIPKit` case);
    /// no algorithm gives the ECDH default; a wrapped key keeps its algorithm.
    #[tokio::test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "Result-returning test asserts with assert!/assert_eq!"
    )]
    async fn register_ec_key_algorithm_precedence_and_default() -> KResult<()> {
        use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::{
            kmip_data_structures::KeyWrappingData, kmip_objects::PrivateKey,
            kmip_types::WrappingMethod,
        };
        let kms = test_kms().await?;
        let owner = UserId::from("ec-register-precedence@example.com");
        let key = p256_key();
        let (ec, ecdsa) = (
            Some(CryptographicAlgorithm::EC),
            Some(CryptographicAlgorithm::ECDSA),
        );
        for (algorithms, expected) in [
            ((None, None), CryptographicAlgorithm::ECDH),
            ((None, ec), CryptographicAlgorithm::EC),
            ((ecdsa, ec), CryptographicAlgorithm::ECDSA),
        ] {
            let uid = register_ec_key(
                &kms,
                &owner,
                ObjectType::PrivateKey,
                KeyFormatType::PKCS8,
                ec_material(&key, true, KeyFormatType::PKCS8)?,
                algorithms,
            )
            .await?;
            assert_eq!(
                stored_algorithms(&kms, &owner, &uid).await?.0,
                Some(expected),
                "{algorithms:?}"
            );
        }

        let wrapped = Register {
            object_type: ObjectType::PrivateKey,
            attributes: Attributes {
                cryptographic_algorithm: ecdsa,
                cryptographic_usage_mask: Some(CryptographicUsageMask::Sign),
                ..Attributes::default()
            },
            object: Object::PrivateKey(PrivateKey {
                key_block: KeyBlock {
                    key_format_type: KeyFormatType::PKCS8,
                    key_compression_type: None,
                    key_value: Some(KeyValue::ByteString(vec![7; 160].into())),
                    cryptographic_algorithm: ecdsa,
                    cryptographic_length: Some(256),
                    key_wrapping_data: Some(KeyWrappingData {
                        wrapping_method: WrappingMethod::Encrypt,
                        ..KeyWrappingData::default()
                    }),
                },
            }),
            protection_storage_masks: None,
        };
        let uid = kms.register(wrapped, &owner).await?.unique_identifier;
        assert_eq!(stored_algorithms(&kms, &owner, &uid).await?.0, ecdsa);
        Ok(())
    }

    /// The `KMIPKit` "transfer" round trip: a key registered as EC, read back by Get and
    /// registered again without Attributes, is still EC.
    #[tokio::test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "Result-returning test asserts with assert!/assert_eq!"
    )]
    async fn registered_ec_key_round_trips_through_get_and_register() -> KResult<()> {
        let kms = test_kms().await?;
        let owner = UserId::from("ec-register-transfer@example.com");
        let ec = Some(CryptographicAlgorithm::EC);
        let uid = register_ec_key(
            &kms,
            &owner,
            ObjectType::PrivateKey,
            KeyFormatType::PKCS8,
            ec_material(&p256_key(), true, KeyFormatType::PKCS8)?,
            (None, ec),
        )
        .await?;
        let object = get_key(&kms, &owner, &uid, None).await?;
        assert_eq!(object.key_block()?.cryptographic_algorithm, ec);
        let transferred = kms
            .register(
                Register {
                    object_type: ObjectType::PrivateKey,
                    attributes: Attributes::default(),
                    object,
                    protection_storage_masks: None,
                },
                &owner,
            )
            .await?
            .unique_identifier;
        assert_eq!(stored_algorithms(&kms, &owner, &transferred).await?.0, ec);
        Ok(())
    }

    /// A key stored as ECDH (no algorithm supplied) is returned as ECDH; an unsupported Key
    /// Format Type is still refused.
    #[tokio::test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "Result-returning test asserts with assert!/assert_eq!"
    )]
    async fn get_of_key_stored_as_ecdh_stays_ecdh() -> KResult<()> {
        let kms = test_kms().await?;
        let owner = UserId::from("ec-register-ecdh@example.com");
        let uid = register_ec_key(
            &kms,
            &owner,
            ObjectType::PrivateKey,
            KeyFormatType::PKCS8,
            ec_material(&p256_key(), true, KeyFormatType::PKCS8)?,
            (None, None),
        )
        .await?;
        for format in [None, Some(KeyFormatType::PKCS8)] {
            assert_eq!(
                get_key(&kms, &owner, &uid, format)
                    .await?
                    .key_block()?
                    .cryptographic_algorithm,
                Some(CryptographicAlgorithm::ECDH)
            );
        }
        assert_format_not_supported(&get_key(&kms, &owner, &uid, Some(KeyFormatType::Raw)).await);
        Ok(())
    }

    /// X25519 keys stay ECDH and Ed25519 keys keep Ed25519, whatever EC-family value is given.
    #[cfg(feature = "non-fips")]
    #[tokio::test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "Result-returning test asserts with assert!/assert_eq!"
    )]
    async fn register_x25519_and_ed25519_ignore_ec_and_ecdsa() -> KResult<()> {
        use openssl::pkey::PKey;
        let kms = test_kms().await?;
        let owner = UserId::from("ec-register-25519@example.com");
        for (key, supplied, expected) in [
            (
                PKey::generate_x25519()?,
                CryptographicAlgorithm::ECDSA,
                CryptographicAlgorithm::ECDH,
            ),
            (
                PKey::generate_ed25519()?,
                CryptographicAlgorithm::EC,
                CryptographicAlgorithm::Ed25519,
            ),
        ] {
            let uid = register_ec_key(
                &kms,
                &owner,
                ObjectType::PrivateKey,
                KeyFormatType::PKCS8,
                ec_material(&key, true, KeyFormatType::PKCS8)?,
                (Some(supplied), Some(supplied)),
            )
            .await?;
            assert_eq!(
                stored_algorithms(&kms, &owner, &uid).await?.0,
                Some(expected)
            );
        }
        Ok(())
    }
}
