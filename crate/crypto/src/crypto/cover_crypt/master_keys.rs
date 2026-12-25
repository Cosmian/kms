use cosmian_cover_crypt::{MasterPublicKey, MasterSecretKey, api::Covercrypt};
use cosmian_crypto_core::bytes_ser_de::Serializable;
use cosmian_kmip::{
    kmip_0::kmip_types::CryptographicUsageMask,
    kmip_2_1::{
        extra::tagging::{SYSTEM_TAG_PRIVATE_KEY, SYSTEM_TAG_PUBLIC_KEY},
        kmip_attributes::Attributes,
        kmip_data_structures::{KeyBlock, KeyMaterial, KeyValue},
        kmip_objects::{Object, ObjectType, PrivateKey, PublicKey},
        kmip_types::{
            CryptographicAlgorithm, KeyFormatType, Link, LinkType, LinkedObjectIdentifier,
        },
    },
};
use cosmian_logger::debug;
use zeroize::Zeroizing;

use crate::{
    crypto::{
        KeyPair, KeyPairIdentity, VENDOR_ATTR_COVER_CRYPT_ACCESS_STRUCTURE,
        cover_crypt::attributes::access_structure_from_attributes,
    },
    error::CryptoError,
};

/// Group a key UID with its KMIP Object
pub type KmipKeyUidObject = (String, Object);

/// Generate a new Covercrypt master keypair the attributes of a `CreateKeyPair`
/// operation.
pub fn create_master_keypair(
    identity: KeyPairIdentity<'_>,
    cover_crypt: &Covercrypt,
    sensitive: bool,
) -> Result<KeyPair, CryptoError> {
    let KeyPairIdentity {
        vendor_id,
        private_key_uid,
        public_key_uid,
        mut common_attributes,
        private_key_attributes: msk_attributes,
        public_key_attributes: mpk_attributes,
    } = identity;
    Attributes::check_user_tags(&common_attributes.get_tags(vendor_id))?;
    if let Some(attrs) = &msk_attributes {
        Attributes::check_user_tags(&attrs.get_tags(vendor_id))?;
    }
    if let Some(attrs) = &mpk_attributes {
        Attributes::check_user_tags(&attrs.get_tags(vendor_id))?;
    }
    let access_structure = access_structure_from_attributes(vendor_id, &common_attributes)?;

    debug!("server: access_structure: {access_structure:?}");

    let (mut msk, _) = cover_crypt
        .setup()
        .map_err(|e| CryptoError::Kmip(e.to_string()))?;
    msk.access_structure = access_structure;
    let mpk = cover_crypt.update_msk(&mut msk)?;

    // Removes the access structure from the common attributes.
    common_attributes.remove_vendor_attribute(vendor_id, VENDOR_ATTR_COVER_CRYPT_ACCESS_STRUCTURE);

    let msk_owm = create_msk_object(
        vendor_id,
        msk.serialize()?,
        msk_attributes.unwrap_or_else(|| common_attributes.clone()),
        public_key_uid,
        sensitive,
    )?;

    let mpk_owm = create_mpk_object(
        vendor_id,
        &mpk.serialize()?,
        mpk_attributes.unwrap_or(common_attributes),
        private_key_uid.to_owned(),
    )?;

    Ok(KeyPair((msk_owm, mpk_owm)))
}

pub fn create_msk_object(
    vendor_id: &str,
    msk_bytes: Zeroizing<Vec<u8>>,
    mut attributes: Attributes,
    mpk_uid: &str,
    sensitive: bool,
) -> Result<Object, CryptoError> {
    debug!(
        "create_msk_object: key len: {}, attributes: {attributes}",
        msk_bytes.len()
    );

    attributes.object_type = Some(ObjectType::PrivateKey);
    attributes.key_format_type = Some(KeyFormatType::CoverCryptSecretKey);
    attributes.set_cryptographic_usage_mask_bits(CryptographicUsageMask::Unrestricted);
    attributes.link = Some(vec![Link {
        link_type: LinkType::PublicKeyLink,
        linked_object_identifier: LinkedObjectIdentifier::TextString(mpk_uid.to_owned()),
    }]);
    attributes.sensitive = sensitive.then_some(true);

    // Add the SYSTEM_TAG_PRIVATE_KEY system tag to the attributes
    let mut tags = attributes.get_tags(vendor_id);
    tags.insert(SYSTEM_TAG_PRIVATE_KEY.to_owned());
    attributes.set_tags(vendor_id, tags)?;

    let cryptographic_length = Some(i32::try_from(msk_bytes.len())? * 8);
    Ok(Object::PrivateKey(PrivateKey {
        key_block: KeyBlock {
            cryptographic_algorithm: Some(CryptographicAlgorithm::CoverCrypt),
            key_format_type: KeyFormatType::CoverCryptSecretKey,
            key_compression_type: None,
            key_value: Some(KeyValue::Structure {
                key_material: KeyMaterial::ByteString(msk_bytes.into()),
                attributes: Some(Box::new(attributes)),
            }),
            cryptographic_length,
            key_wrapping_data: None,
        },
    }))
}

/// Create a Master Public Key Object from the passed key bytes,
/// Policy and optional additional attributes
///
/// see `cover_crypt_unwrap_master_public_key` for the reverse operation
fn create_mpk_object(
    vendor_id: &str,
    key: &Zeroizing<Vec<u8>>,
    mut attributes: Attributes,
    msk_uid: String,
) -> Result<Object, CryptoError> {
    attributes.sensitive = None;
    attributes.object_type = Some(ObjectType::PublicKey);
    attributes.key_format_type = Some(KeyFormatType::CoverCryptPublicKey);
    // Covercrypt keys are set to have unrestricted usage.
    attributes.set_cryptographic_usage_mask_bits(CryptographicUsageMask::Unrestricted);
    // link the public key to the private key
    attributes.link = Some(vec![Link {
        link_type: LinkType::PrivateKeyLink,
        linked_object_identifier: LinkedObjectIdentifier::TextString(msk_uid),
    }]);

    // Add the SYSTEM_TAG_PUBLIC_KEY system tag to the attributes
    let mut tags = attributes.get_tags(vendor_id);
    tags.insert(SYSTEM_TAG_PUBLIC_KEY.to_owned());
    attributes.set_tags(vendor_id, tags)?;

    let cryptographic_length = Some(i32::try_from(key.len())? * 8);
    Ok(Object::PublicKey(PublicKey {
        key_block: KeyBlock {
            cryptographic_algorithm: Some(CryptographicAlgorithm::CoverCrypt),
            key_format_type: KeyFormatType::CoverCryptPublicKey,
            key_compression_type: None,
            key_value: Some(KeyValue::Structure {
                key_material: KeyMaterial::ByteString(cosmian_kmip::SensitiveBytes::from(
                    key.to_vec(),
                )),
                attributes: Some(Box::new(attributes)),
            }),
            cryptographic_length,
            key_wrapping_data: None,
        },
    }))
}

pub fn cc_master_keypair_from_kmip_objects(
    msk: &Object,
    mpk: &Object,
) -> Result<(MasterSecretKey, MasterPublicKey), CryptoError> {
    let msk_bytes = msk.key_block()?.covercrypt_key_bytes()?;
    let msk = MasterSecretKey::deserialize(&msk_bytes)
        .map_err(|e| CryptoError::Kmip(format!("Failed deserializing the Covercrypt MSK: {e}")))?;

    let mpk_bytes = mpk.key_block()?.covercrypt_key_bytes()?;
    let mpk = MasterPublicKey::deserialize(&mpk_bytes)
        .map_err(|e| CryptoError::Kmip(format!("Failed deserializing the Covercrypt MPK: {e}")))?;

    Ok((msk, mpk))
}

pub fn kmip_objects_from_cc_master_keypair(
    msk: &MasterSecretKey,
    mpk: &MasterPublicKey,
    mut msk_obj: Object,
    mut mpk_obj: Object,
) -> Result<(Object, Object), CryptoError> {
    let msk_bytes = msk
        .serialize()
        .map_err(|e| CryptoError::Kmip(format!("Failed serializing the Covercrypt MSK: {e}")))?;

    let Some(KeyValue::Structure { key_material, .. }) = &mut msk_obj.key_block_mut()?.key_value
    else {
        return Err(CryptoError::Kmip(
            "wrong key value type for Covercrypt MSK".to_owned(),
        ));
    };

    match key_material {
        KeyMaterial::ByteString(bytes) => {
            *bytes = msk_bytes.into();
            Ok(())
        }
        _ => Err(CryptoError::Kmip(
            "wrong key material type for Covercrypt MSK".to_owned(),
        )),
    }?;

    let mpk_bytes = mpk
        .serialize()
        .map_err(|e| CryptoError::Kmip(format!("Failed serializing the Covercrypt MPK: {e}")))?;

    let Some(KeyValue::Structure { key_material, .. }) = &mut mpk_obj.key_block_mut()?.key_value
    else {
        return Err(CryptoError::Kmip(
            "wrong key value type for Covercrypt MPK".to_owned(),
        ));
    };

    match key_material {
        KeyMaterial::ByteString(bytes) => {
            *bytes = mpk_bytes.into();
            Ok(())
        }
        _ => Err(CryptoError::Kmip(
            "wrong key material type for Covercrypt MPK".to_owned(),
        )),
    }?;

    Ok((msk_obj, mpk_obj))
}
