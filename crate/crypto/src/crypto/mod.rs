use cosmian_kmip::{
    kmip_0::kmip_types::CryptographicUsageMask,
    kmip_2_1::{
        extra::tagging::{SYSTEM_TAG_PRIVATE_KEY, SYSTEM_TAG_PUBLIC_KEY},
        kmip_attributes::Attributes,
        kmip_data_structures::{KeyBlock, KeyMaterial, KeyValue},
        kmip_objects::{Object, ObjectType, PrivateKey, PublicKey},
        kmip_operations::{Decrypt, DecryptResponse, Encrypt, EncryptResponse},
        kmip_types::{
            CryptographicAlgorithm, KeyFormatType, LinkType, LinkedObjectIdentifier,
            UniqueIdentifier, VendorAttributeValue,
        },
    },
};
pub use elliptic_curves::CURVE_25519_Q_LENGTH_BITS;
pub use password_derivation::FIPS_MIN_SALT_SIZE;
use zeroize::Zeroizing;

use crate::error::CryptoError;

/// Whether this is a FIPS build, where the KMS enforces the NIST parameter bounds that the
/// OpenSSL FIPS provider does not check itself (e.g. through `PKCS5_PBKDF2_HMAC` or `HMAC`).
#[cfg(not(feature = "non-fips"))]
#[must_use]
pub const fn is_fips_build() -> bool {
    true
}

/// Whether this is a FIPS build (non-FIPS build: never).
#[cfg(feature = "non-fips")]
#[must_use]
pub const fn is_fips_build() -> bool {
    false
}

#[cfg(feature = "non-fips")]
pub mod anonymization;
pub mod certificates;
#[cfg(feature = "non-fips")]
pub mod cover_crypt;
pub mod dh_shared_keys;
pub mod elliptic_curves;
#[cfg(feature = "non-fips")]
pub mod ffc;
#[cfg(feature = "non-fips")]
pub(crate) mod float_conv;
#[cfg(feature = "non-fips")]
pub mod fpe;
pub mod kdf;
#[cfg(feature = "non-fips")]
pub mod kem;
#[cfg(feature = "non-fips")]
pub mod openpgp;
pub mod password_derivation;
pub mod pqc;
pub mod rng;
pub mod rsa;
pub mod secret;
pub mod signature_scheme;
pub mod split_key;
pub mod symmetric;
pub mod wrap;

pub use rng::KmsRng;

pub trait EncryptionSystem {
    fn encrypt(&self, request: &Encrypt) -> Result<EncryptResponse, CryptoError>;
}

impl<T: EncryptionSystem + ?Sized> EncryptionSystem for Box<T> {
    fn encrypt(&self, request: &Encrypt) -> Result<EncryptResponse, CryptoError> {
        (**self).encrypt(request)
    }
}

pub trait DecryptionSystem {
    fn decrypt(&self, request: &Decrypt) -> Result<DecryptResponse, CryptoError>;
}

/// A `KeyPair` is a tuple `(Object::PrivateKey, Object::PublicKey)`
///
/// Note: this object does not exist in the KMIP specs,
/// hence its definition here
pub struct KeyPair(pub (Object, Object));

impl KeyPair {
    /// Create a new `KeyPair` from a private and public key
    #[must_use]
    pub const fn new(private_key: Object, public_key: Object) -> Self {
        Self((private_key, public_key))
    }

    /// Get the private key
    #[must_use]
    pub const fn private_key(&self) -> &Object {
        &self.0.0
    }

    /// Get the public key
    #[must_use]
    pub const fn public_key(&self) -> &Object {
        &self.0.1
    }

    /// Get the private key
    pub const fn private_key_mut(&mut self) -> &mut Object {
        &mut self.0.0
    }

    /// Get the public key
    pub const fn public_key_mut(&mut self) -> &mut Object {
        &mut self.0.1
    }
}

/// Identity and attribute data shared by every key-pair generation routine:
/// the vendor, the unique identifiers of both keys and the attributes
/// to apply to the pair and to each of its members.
pub struct KeyPairIdentity<'a> {
    /// Vendor identifier used to namespace vendor attributes
    pub vendor_id: &'a str,
    /// Unique identifier of the private key
    pub private_key_uid: &'a str,
    /// Unique identifier of the public key
    pub public_key_uid: &'a str,
    /// Attributes common to both keys
    pub common_attributes: Attributes,
    /// Attributes specific to the private key
    pub private_key_attributes: Option<Attributes>,
    /// Attributes specific to the public key
    pub public_key_attributes: Option<Attributes>,
}

/// DER key material of a freshly generated key pair: a PKCS#8 private key and an SPKI public key.
#[derive(Clone, Copy)]
pub(crate) struct DerKeyMaterial<'a> {
    pub(crate) private_key_der: &'a Zeroizing<Vec<u8>>,
    pub(crate) public_key_der: &'a [u8],
    pub(crate) cryptographic_length: i32,
    pub(crate) key_format_type: KeyFormatType,
}

/// Algorithm and default usage masks applied to a DER-encoded key pair.
#[derive(Clone, Copy)]
pub(crate) struct DerKeyPolicy {
    pub(crate) cryptographic_algorithm: CryptographicAlgorithm,
    pub(crate) private_key_usage_mask: CryptographicUsageMask,
    pub(crate) public_key_usage_mask: CryptographicUsageMask,
}

/// Build a linked, tagged KMIP key pair from PKCS#8 / SPKI DER key bytes.
pub(crate) fn create_der_key_pair(
    identity: KeyPairIdentity<'_>,
    material: DerKeyMaterial<'_>,
    policy: DerKeyPolicy,
) -> Result<KeyPair, CryptoError> {
    let KeyPairIdentity {
        vendor_id,
        private_key_uid,
        public_key_uid,
        mut common_attributes,
        private_key_attributes,
        public_key_attributes,
    } = identity;
    let DerKeyMaterial {
        private_key_der,
        public_key_der,
        cryptographic_length,
        key_format_type,
    } = material;
    let DerKeyPolicy {
        cryptographic_algorithm,
        private_key_usage_mask,
        public_key_usage_mask,
    } = policy;

    // Recover tags and clean them from common attributes
    let tags = common_attributes.remove_tags(vendor_id).unwrap_or_default();
    Attributes::check_user_tags(&tags)?;

    // Build private key KMIP Object
    let mut priv_attrs = private_key_attributes.unwrap_or_default();
    priv_attrs.merge(&common_attributes, false);
    priv_attrs.cryptographic_algorithm = Some(cryptographic_algorithm);
    priv_attrs.cryptographic_length = Some(cryptographic_length);
    priv_attrs.key_format_type = Some(key_format_type);
    priv_attrs.object_type = Some(ObjectType::PrivateKey);
    priv_attrs.cryptographic_usage_mask = priv_attrs
        .cryptographic_usage_mask
        .or(Some(private_key_usage_mask));
    priv_attrs.unique_identifier = Some(UniqueIdentifier::TextString(private_key_uid.to_owned()));
    priv_attrs.set_link(
        LinkType::PublicKeyLink,
        LinkedObjectIdentifier::TextString(public_key_uid.to_owned()),
    );
    let mut sk_tags = tags.clone();
    sk_tags.insert(SYSTEM_TAG_PRIVATE_KEY.to_owned());
    priv_attrs.set_tags(vendor_id, sk_tags)?;

    let private_key_object = Object::PrivateKey(PrivateKey {
        key_block: KeyBlock {
            key_format_type,
            key_value: Some(KeyValue::Structure {
                key_material: KeyMaterial::ByteString(private_key_der.clone().into()),
                attributes: Some(Box::new(priv_attrs)),
            }),
            cryptographic_algorithm: Some(cryptographic_algorithm),
            cryptographic_length: Some(cryptographic_length),
            key_wrapping_data: None,
            key_compression_type: None,
        },
    });

    // Build public key KMIP Object
    let mut pub_attrs = public_key_attributes.unwrap_or_default();
    pub_attrs.merge(&common_attributes, false);
    pub_attrs.cryptographic_algorithm = Some(cryptographic_algorithm);
    pub_attrs.cryptographic_length = Some(cryptographic_length);
    pub_attrs.key_format_type = Some(key_format_type);
    pub_attrs.object_type = Some(ObjectType::PublicKey);
    pub_attrs.cryptographic_usage_mask = pub_attrs
        .cryptographic_usage_mask
        .or(Some(public_key_usage_mask));
    pub_attrs.unique_identifier = Some(UniqueIdentifier::TextString(public_key_uid.to_owned()));
    pub_attrs.set_link(
        LinkType::PrivateKeyLink,
        LinkedObjectIdentifier::TextString(private_key_uid.to_owned()),
    );
    let mut pk_tags = tags;
    pk_tags.insert(SYSTEM_TAG_PUBLIC_KEY.to_owned());
    pub_attrs.set_tags(vendor_id, pk_tags)?;

    let public_key_object = Object::PublicKey(PublicKey {
        key_block: KeyBlock {
            key_format_type,
            key_value: Some(KeyValue::Structure {
                key_material: KeyMaterial::ByteString(cosmian_kmip::SensitiveBytes::from(
                    public_key_der.to_vec(),
                )),
                attributes: Some(Box::new(pub_attrs)),
            }),
            cryptographic_algorithm: Some(cryptographic_algorithm),
            cryptographic_length: Some(cryptographic_length),
            key_wrapping_data: None,
            key_compression_type: None,
        },
    });

    Ok(KeyPair::new(private_key_object, public_key_object))
}

pub const VENDOR_ATTR_COVER_CRYPT_ATTR: &str = "cover_crypt_attributes";
pub const VENDOR_ATTR_COVER_CRYPT_ACCESS_STRUCTURE: &str = "cover_crypt_access_structure";
pub const VENDOR_ATTR_COVER_CRYPT_ACCESS_POLICY: &str = "cover_crypt_access_policy";
pub const VENDOR_ATTR_COVER_CRYPT_REKEY_ACTION: &str = "cover_crypt_rekey_action";

/// Extract an `Covercrypt` Access policy from attributes
pub fn access_policy_from_attributes(
    vendor_id: &str,
    attributes: &Attributes,
) -> Result<String, CryptoError> {
    attributes
        .get_vendor_attribute_value(vendor_id, VENDOR_ATTR_COVER_CRYPT_ACCESS_POLICY)
        .map_or_else(
            || {
                Err(CryptoError::Kmip(
                    "the attributes do not contain an Access Policy".to_owned(),
                ))
            },
            |bytes| {
                let VendorAttributeValue::ByteString(bytes) = bytes else {
                    return Err(CryptoError::Kmip(
                        "the Access Policy is not a byte string".to_owned(),
                    ));
                };
                String::from_utf8(bytes.clone()).map_err(|e| {
                    CryptoError::Kmip(format!(
                        "failed to read Access Policy string from the (vendor) attributes bytes: \
                         {e}"
                    ))
                })
            },
        )
}
