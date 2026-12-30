//! HSM interface.
//! This module defines the interface that an HSM must implement to be used as an object store and
//! a crypto oracle.

use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
};

use async_trait::async_trait;
use cosmian_kmip::kmip_2_1::{
    kmip_attributes::Attributes, kmip_objects::ObjectType, kmip_types::CryptographicAlgorithm,
};
use zeroize::Zeroizing;

use crate::{
    CryptoAlgorithm, EcdhRewrap, InterfaceError, InterfaceResult, KeyMetadata, KeyProvenance,
    KeyType, KeyWrapAlgorithm, MacAlgorithm, MacKeyMetadata, RotationSchedule, RsaOaepRewrap,
    SigningAlgorithm, SigningKeyMetadata, Sp800108Derivation,
    crypto_oracle::{EncryptedContent, KeyUsageFlags},
};

/// Supported key algorithms
pub enum HsmKeyAlgorithm {
    AES,
}

/// Supported key pair algorithms
#[derive(Debug, Clone, Copy)]
pub enum HsmKeypairAlgorithm {
    RSA,
    /// FIPS-approved NIST elliptic curve selected by `key_length_in_bits`.
    EC,
    /// FIPS-approved NIST elliptic curve selected by `key_length_in_bits`, for ECDH key agreement
    /// only (KMIP `ECDH`): the private key gets `CKA_DERIVE` instead of `CKA_SIGN`.
    Ecdh,
    /// secp256k1 (`CKM_EC_KEY_PAIR_GEN`) for non-FIPS ECDSA signing.
    #[cfg(feature = "non-fips")]
    Secp256k1,
    /// secp192k1 (`CKM_EC_KEY_PAIR_GEN`) for non-FIPS ECDSA signing.
    #[cfg(feature = "non-fips")]
    Secp192k1,
    /// Ed25519 (`CKM_EC_EDWARDS_KEY_PAIR_GEN`) for `EdDSA` signing.
    Ed25519,
    /// Ed448 (`CKM_EC_EDWARDS_KEY_PAIR_GEN`) for `EdDSA` signing.
    Ed448,
    /// X25519 (`CKM_EC_MONTGOMERY_KEY_PAIR_GEN`) for ECDH key agreement.
    #[cfg(feature = "non-fips")]
    X25519,
    /// HSS/LMS (`CKM_HSS_KEY_PAIR_GEN`, PKCS#11 3.1) with this parameter set, for stateful
    /// hash-based signing. The private key is always sensitive and never extractable.
    #[cfg(feature = "non-fips")]
    Hss(cosmian_kmip::kmip_2_1::extra::hss::HssParameters),
}

impl HsmKeypairAlgorithm {
    /// Whether the private key is created sensitive whatever the request says: a stateful
    /// HSS/LMS key must never leave the HSM (one-time keys could otherwise be reused).
    #[must_use]
    pub const fn is_always_sensitive(&self) -> bool {
        match self {
            #[cfg(feature = "non-fips")]
            Self::Hss(_) => true,
            _ => false,
        }
    }
}

/// Elliptic curves supported for HSM-delegated key generation and signing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EcCurve {
    P224,
    P256,
    P384,
    P521,
    /// secp256k1, used for non-FIPS ECDSA signing.
    #[cfg(feature = "non-fips")]
    Secp256k1,
    /// secp192k1, used for non-FIPS ECDSA signing.
    #[cfg(feature = "non-fips")]
    Secp192k1,
    /// Edwards curve used for `EdDSA` signing.
    Ed25519,
    /// Edwards curve used for `EdDSA` signing.
    Ed448,
    /// Montgomery curve used for X25519 ECDH key agreement.
    #[cfg(feature = "non-fips")]
    X25519,
}

impl EcCurve {
    /// Select a FIPS-approved NIST curve from a requested key length in bits.
    pub fn from_key_length_in_bits(key_length_in_bits: usize) -> InterfaceResult<Self> {
        match key_length_in_bits {
            256 => Ok(Self::P256),
            384 => Ok(Self::P384),
            521 => Ok(Self::P521),
            x => Err(InterfaceError::Default(format!(
                "Invalid key length: {x} bits, for an HSM EC key (valid values are 256, 384, 521)"
            ))),
        }
    }

    /// Return the curve field size in bits.
    #[must_use]
    pub const fn key_length_in_bits(self) -> usize {
        match self {
            Self::P224 => 224,
            Self::P256 => 256,
            Self::P384 => 384,
            Self::P521 => 521,
            Self::Ed25519 => 256,
            Self::Ed448 => 456,
            #[cfg(feature = "non-fips")]
            Self::Secp256k1 | Self::X25519 => 256,
            #[cfg(feature = "non-fips")]
            Self::Secp192k1 => 192,
        }
    }
}

/// Supported object filters on find
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum HsmObjectFilter {
    Any,
    AesKey,
    RsaKey,
    RsaPrivateKey,
    RsaPublicKey,
    EcKey,
    EcPrivateKey,
    EcPublicKey,
}

impl TryFrom<&Attributes> for HsmObjectFilter {
    type Error = InterfaceError;

    fn try_from(researched_attributes: &Attributes) -> InterfaceResult<Self> {
        let mut object_filter = if let Some(cryptographic_algorithm) =
            researched_attributes.cryptographic_algorithm
        {
            match cryptographic_algorithm {
                CryptographicAlgorithm::AES => Self::AesKey,
                CryptographicAlgorithm::RSA => Self::RsaKey,
                CryptographicAlgorithm::EC
                | CryptographicAlgorithm::ECDSA
                | CryptographicAlgorithm::ECDH
                | CryptographicAlgorithm::Ed25519
                | CryptographicAlgorithm::Ed448 => Self::EcKey,
                _ => {
                    return Err(InterfaceError::Default(format!(
                        "Unsupported cryptographic algorithm for HSMs: {cryptographic_algorithm}"
                    )));
                }
            }
        } else {
            Self::Any
        };

        if let Some(object_type) = researched_attributes.object_type {
            object_filter = match object_type {
                ObjectType::SymmetricKey => {
                    if object_filter == Self::RsaKey || object_filter == Self::EcKey {
                        return Err(InterfaceError::Default(
                            "Incompatible object type: SymmetricKey with RSA/EC".to_owned(),
                        ));
                    }
                    Self::AesKey
                }
                ObjectType::PublicKey => {
                    if object_filter == Self::AesKey {
                        return Err(InterfaceError::Default(
                            "Incompatible object type: PublicKey with AES".to_owned(),
                        ));
                    }
                    if object_filter == Self::EcKey {
                        Self::EcPublicKey
                    } else {
                        Self::RsaPublicKey
                    }
                }
                ObjectType::PrivateKey => {
                    if object_filter == Self::AesKey {
                        return Err(InterfaceError::Default(
                            "Incompatible object type: PrivateKey with AES".to_owned(),
                        ));
                    }
                    if object_filter == Self::EcKey {
                        Self::EcPrivateKey
                    } else {
                        Self::RsaPrivateKey
                    }
                }
                _ => {
                    return Err(InterfaceError::Default(format!(
                        "Unsupported object type for HSMs: {object_type}"
                    )));
                }
            };
        }

        Ok(object_filter)
    }
}

/// RSA private key value representation
/// All values are in big-endian format
pub struct RsaPrivateKeyMaterial {
    pub modulus: Vec<u8>,
    pub public_exponent: Vec<u8>,
    pub private_exponent: Zeroizing<Vec<u8>>,
    pub prime_1: Zeroizing<Vec<u8>>,
    pub prime_2: Zeroizing<Vec<u8>>,
    pub exponent_1: Zeroizing<Vec<u8>>,
    pub exponent_2: Zeroizing<Vec<u8>>,
    pub coefficient: Zeroizing<Vec<u8>>,
}

/// Prints only the modulus size: the private components must never reach the logs.
impl std::fmt::Debug for RsaPrivateKeyMaterial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RsaPrivateKeyMaterial")
            .field("modulus_len", &self.modulus.len())
            .finish_non_exhaustive()
    }
}

/// RSA public key value representation
/// All values are in big-endian format
#[derive(Debug)]
pub struct RsaPublicKeyMaterial {
    pub modulus: Vec<u8>,
    pub public_exponent: Vec<u8>,
}

/// EC private key value representation.
/// `d` is the private scalar in big-endian format; `curve` identifies the NIST curve.
pub struct EcPrivateKeyMaterial {
    pub curve: EcCurve,
    pub d: Zeroizing<Vec<u8>>,
}

/// Prints only the curve and the scalar length: `d` must never reach the logs.
impl std::fmt::Debug for EcPrivateKeyMaterial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EcPrivateKeyMaterial")
            .field("curve", &self.curve)
            .field("d_len", &self.d.len())
            .finish()
    }
}

/// EC public key value representation.
/// `q` is the public point in uncompressed X9.62 format (`0x04 || X || Y`).
#[derive(Debug)]
pub struct EcPublicKeyMaterial {
    pub curve: EcCurve,
    pub q: Vec<u8>,
}

/// Key material representation
pub enum KeyMaterial {
    AesKey(Zeroizing<Vec<u8>>),
    RsaPrivateKey(RsaPrivateKeyMaterial),
    RsaPublicKey(RsaPublicKeyMaterial),
    EcPrivateKey(EcPrivateKeyMaterial),
    EcPublicKey(EcPublicKeyMaterial),
    /// HSS/LMS public key, RFC 8554 §6.1 encoding (`CKA_VALUE`).
    #[cfg(feature = "non-fips")]
    HssPublicKey(Vec<u8>),
}

/// Prints the variant and sizes only: the `AesKey` bytes must never reach the logs.
impl std::fmt::Debug for KeyMaterial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::AesKey(key) => f
                .debug_tuple("AesKey")
                .field(&format_args!("<{} bytes>", key.len()))
                .finish(),
            Self::RsaPrivateKey(key) => f.debug_tuple("RsaPrivateKey").field(key).finish(),
            Self::RsaPublicKey(key) => f.debug_tuple("RsaPublicKey").field(key).finish(),
            Self::EcPrivateKey(key) => f.debug_tuple("EcPrivateKey").field(key).finish(),
            Self::EcPublicKey(key) => f.debug_tuple("EcPublicKey").field(key).finish(),
            #[cfg(feature = "non-fips")]
            Self::HssPublicKey(key) => f
                .debug_tuple("HssPublicKey")
                .field(&format_args!("<{} bytes>", key.len()))
                .finish(),
        }
    }
}

/// HSM object representation
#[derive(Debug)]
pub struct HsmObject {
    key_material: KeyMaterial,
    id: String,
    tags: HashSet<String>,
}

impl HsmObject {
    #[must_use]
    pub const fn new(key_material: KeyMaterial, label: String, tags: HashSet<String>) -> Self {
        Self {
            key_material,
            id: label,
            tags,
        }
    }

    #[must_use]
    pub const fn key_material(&self) -> &KeyMaterial {
        &self.key_material
    }

    #[must_use]
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Tags carried by the object (decoded from its HSM label).
    #[must_use]
    pub const fn tags(&self) -> &HashSet<String> {
        &self.tags
    }
}

/// Borrowed identifiers for an HSM key pair.
#[derive(Clone, Copy)]
pub struct HsmKeyPairIds<'a> {
    /// Private-key identifier.
    pub private: &'a [u8],
    /// Public-key identifier.
    pub public: &'a [u8],
}

/// Outcome of a successful [`HSM::reconfigure_slots`].
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct SlotReconfiguration {
    /// Slots whose new PIN could not be checked: another session of the process kept the token
    /// logged in (PKCS#11 login is application-wide), so the token did not verify it.
    pub pin_not_verified: Vec<usize>,
}

/// HSM trait
/// This trait defines the operations that can be performed on an HSM.
/// The HSM is assumed to be a PKCS#11 compliant device.
#[async_trait]
pub trait HSM: Send + Sync {
    /// Configure shared coordination for PIN-based logins.
    ///
    /// HSM backends that perform PIN logins must use this coordinator before attempting login.
    /// Backends that do not support coordinated login fail configuration rather than silently
    /// allowing concurrent PIN attempts.
    ///
    /// # Errors
    /// Returns an error when the backend cannot apply the coordinator.
    async fn configure_login_lock(
        &self,
        _login_lock: Arc<dyn HsmLoginLock>,
    ) -> InterfaceResult<()> {
        Err(InterfaceError::NotSupported(
            "HSM backend does not support coordinated PIN login".to_owned(),
        ))
    }

    /// Get the list of available slot identifiers for the HSM.
    ///
    /// This function retrieves the identifiers of all slots that the HSM
    /// has been initialized with.
    async fn get_available_slot_list(&self) -> InterfaceResult<Vec<usize>>;

    /// Replace the slots of this HSM instance at runtime, without reloading its PKCS#11 library.
    ///
    /// `slot_passwords` is the complete new slot → PIN map, as given at instantiation: slots
    /// absent from it are removed, new ones added, and slots whose PIN changed are logged in
    /// again. Running operations of the affected slots finish first. On error the slots keep
    /// their previous configuration.
    ///
    /// The default implementation refuses: the backend cannot be reconfigured at runtime.
    async fn reconfigure_slots(
        &self,
        _slot_passwords: &HashMap<usize, Option<Zeroizing<String>>>,
    ) -> InterfaceResult<SlotReconfiguration> {
        Err(InterfaceError::NotSupported(
            "this HSM cannot be reconfigured at runtime: restart the server".to_owned(),
        ))
    }

    /// Check that the HSM answers for a given slot (no session is opened).
    ///
    /// The default implementation only checks that the slot is configured. Backends able to
    /// contact the device should override it, to detect an HSM that became unreachable after
    /// the server started.
    async fn check_slot(&self, slot_id: usize) -> InterfaceResult<()> {
        if self.get_available_slot_list().await?.contains(&slot_id) {
            Ok(())
        } else {
            Err(InterfaceError::InvalidRequest(format!(
                "slot {slot_id} is not configured"
            )))
        }
    }

    /// Get the supported cryptographic algorithms for a given HSM slot.
    ///
    /// This function queries the HSM to retrieve the list of algorithms
    /// that can be used for cryptographic operations in the specified slot.
    /// The returned algorithms reflect the capabilities of the underlying
    /// HSM and may vary depending on the slot and device configuration.
    ///
    /// # Arguments
    /// * `slot_id` - the slot ID of the HSM
    ///
    /// # Returns
    /// * `InterfaceResult<Vec<CryptoAlgorithm>>` - the supported algorithms
    async fn get_supported_algorithms(
        &self,
        slot_id: usize,
    ) -> InterfaceResult<Vec<CryptoAlgorithm>>;

    /// Create the given key in the HSM.
    /// The key ID will be generated by the HSM and returned.
    ///
    /// The key will not be exportable from the HSM if the sensitive flag is set to true
    /// (the default for HSM keys: the KMS passes `true` unless the request says otherwise).
    /// # Arguments
    /// * `slot_id` - the slot ID of the HSM
    /// * `id` - the ID of the key
    /// * `algorithm` - the key algorithm to use
    /// * `key_length_in_bits` - the length of the key in bits
    /// * `sensitive` - `true` makes the key non-extractable (default for HSM keys)
    /// * `tags` - tags persisted with the key
    /// # Returns
    /// * `PluginResult<usize>` - the ID of the key
    async fn create_key<'a>(
        &'a self,
        slot_id: usize,
        id: &'a [u8],
        algorithm: HsmKeyAlgorithm,
        key_length_in_bits: usize,
        sensitive: bool,
        tags: &'a HashSet<String>,
    ) -> InterfaceResult<()>;

    /// Create the given key pair in the HSM.
    /// The private key ID and Public key ID will be generated by the HSM
    /// and returned in that order.
    ///
    /// The key pair will not be exportable from the HSM if the sensitive flag is set to true
    /// (the default for HSM keys: the KMS passes `true` unless the request says otherwise).
    /// # Arguments
    /// * `slot_id` - the slot ID of the HSM
    /// * `ids` - the private and public key identifiers
    /// * `algorithm` - the key pair algorithm to use
    /// * `key_length_in_bits` - the length of the key in bits
    /// * `sensitive` - `true` makes the key pair non-extractable (default for HSM keys)
    /// * `tags` - tags persisted with both keys
    /// # Returns
    /// * `PluginResult<(usize, usize)>` - the IDs of the private and public keys
    async fn create_keypair<'a>(
        &'a self,
        slot_id: usize,
        ids: HsmKeyPairIds<'a>,
        algorithm: HsmKeypairAlgorithm,
        key_length_in_bits: usize,
        sensitive: bool,
        tags: &'a HashSet<String>,
    ) -> InterfaceResult<()>;

    /// Export objects from the HSN.
    ///
    /// To be exportable, the object must have been created with the sensitive flag set to false.
    /// # Arguments
    /// * `slot_id` - the slot ID of the HSM
    /// * `object_id` - the ID of the object to export
    /// # Returns
    /// * `PluginResult<Option<HsmObject>>` - the exported object
    async fn export(&self, slot_id: usize, object_id: &[u8]) -> InterfaceResult<Option<HsmObject>>;

    /// Delete an object from the HSM.
    /// # Arguments
    /// * `slot_id` - the slot ID of the HSM
    /// * `object_id` - the ID of the object to delete
    /// # Returns
    /// * `PluginResult<()>` - the result of the operation
    async fn delete(&self, slot_id: usize, object_id: &[u8]) -> InterfaceResult<()>;

    /// Find objects in the HSM.
    /// # Arguments
    /// * `slot_id` - the slot ID of the HSM
    /// * `object_filter` - the filter to apply to the objects
    /// # Returns
    /// * `PluginResult<Vec<HsmId>>` - the IDs of the objects found
    async fn find(
        &self,
        slot_id: usize,
        object_filter: HsmObjectFilter,
    ) -> InterfaceResult<Vec<Vec<u8>>>;

    /// Encrypt data using the given key in the HSM.
    /// # Arguments
    /// * `slot_id` - the slot ID of the HSM
    /// * `key_id` - the ID of the key to use for encryption
    /// * `algorithm` - the encryption algorithm to use
    /// * `data` - the data to encrypt
    /// * `iv_counter_nonce` - caller-supplied IV or nonce
    /// # Returns
    /// * `PluginResult<Vec<u8>>` - the encrypted data
    async fn encrypt<'a>(
        &'a self,
        slot_id: usize,
        key_id: &'a [u8],
        algorithm: CryptoAlgorithm,
        data: &'a [u8],
        iv_counter_nonce: &'a [u8],
    ) -> InterfaceResult<EncryptedContent>;

    /// Decrypt data using the given key in the HSM.
    /// # Arguments
    /// * `slot_id` - the slot ID of the HSM
    /// * `key_id` - the ID of the key to use for decryption
    /// * `algorithm` - the encryption algorithm to use
    /// * `data` - the data to decrypt
    /// # Returns
    /// * `PluginResult<Vec<u8>>` - the decrypted data
    async fn decrypt(
        &self,
        slot_id: usize,
        key_id: &[u8],
        algorithm: CryptoAlgorithm,
        data: &[u8],
    ) -> InterfaceResult<Zeroizing<Vec<u8>>>;

    /// Set `CKA_WRAP`/`CKA_UNWRAP` on an AES key so AES-KW/KWP can (or cannot) use `C_WrapKey`.
    async fn set_key_wrap(
        &self,
        _slot_id: usize,
        _key_id: &[u8],
        _enabled: bool,
    ) -> InterfaceResult<()> {
        Err(InterfaceError::Default(
            "setting key wrap attributes is not supported".to_owned(),
        ))
    }

    /// Wrap the secret key `key_id` under the key `wrapping_key_id`, both on `slot_id`, by
    /// `C_WrapKey` with the mechanism `algorithm`. The HSM enforces `CKA_EXTRACTABLE`,
    /// `CKA_WRAP_WITH_TRUSTED` and `CKA_WRAP`; a non-extractable key gives
    /// [`InterfaceError::Sensitive`], a `wrapping_key_id` absent from the slot
    /// [`InterfaceError::ItemNotFound`].
    async fn wrap_key(
        &self,
        _slot_id: usize,
        _wrapping_key_id: &[u8],
        _key_id: &[u8],
        _algorithm: KeyWrapAlgorithm,
    ) -> InterfaceResult<Vec<u8>> {
        Err(InterfaceError::Default(
            "wrapping a key with C_WrapKey is not supported".to_owned(),
        ))
    }

    /// Create a secret key like [`HSM::create_key`], with the PKCS#11 usage attributes set from
    /// `usage` instead of the default "everything allowed" template. A `usage` of
    /// [`KeyUsageFlags::DERIVE`] alone makes a derive-only master key: `CKA_DERIVE=TRUE`, every
    /// other usage `FALSE`, `CKA_SENSITIVE=TRUE`, `CKA_EXTRACTABLE=FALSE` and a
    /// `CKA_DERIVE_TEMPLATE` of `{CKA_SENSITIVE=TRUE, CKA_WRAP_WITH_TRUSTED=TRUE}`.
    async fn create_key_with_usage<'a>(
        &'a self,
        _slot_id: usize,
        _id: &'a [u8],
        _algorithm: HsmKeyAlgorithm,
        _key_length_in_bits: usize,
        _usage: KeyUsageFlags,
        _tags: &'a HashSet<String>,
    ) -> InterfaceResult<()> {
        Err(InterfaceError::NotSupported(
            "restricting the usage of an HSM key is not supported".to_owned(),
        ))
    }

    /// Whether the key `key_id` has a non-empty `CKA_UNWRAP_TEMPLATE`. A token that does not
    /// expose the attribute (`CKR_ATTRIBUTE_TYPE_INVALID`) gives `Ok(false)`; any other read
    /// failure is an error.
    async fn has_unwrap_template(&self, _slot_id: usize, _key_id: &[u8]) -> InterfaceResult<bool> {
        Ok(false)
    }

    /// Whether the token accepts and returns `CKA_DERIVE_TEMPLATE` and `CKA_UNWRAP_TEMPLATE`.
    /// `hsm-bound` key distribution is refused on an HSM where this is `false`.
    fn supports_key_templates(&self) -> bool {
        false
    }

    /// Whether the firmware rejects a `C_DeriveKey`/`C_UnwrapKey` template that conflicts with
    /// `CKA_DERIVE_TEMPLATE`/`CKA_UNWRAP_TEMPLATE`. `false` means only the KMS-side guarantee
    /// level (level 1) holds for that model.
    fn enforces_key_templates(&self) -> bool {
        false
    }

    /// Whether `slot_id` offers `CKM_SP800_108_COUNTER_KDF`.
    async fn supports_sp800_108_counter_kdf(&self, _slot_id: usize) -> InterfaceResult<bool> {
        Ok(false)
    }

    /// Check the attributes of the distribution KEK `key_id`, see
    /// [`crate::CryptoOracle::check_distribution_kek`]. `uid` only labels the error message.
    async fn check_distribution_kek(
        &self,
        _slot_id: usize,
        _key_id: &[u8],
        _uid: &str,
    ) -> InterfaceResult<()> {
        Err(InterfaceError::NotSupported(
            "distribution KEKs are not supported".to_owned(),
        ))
    }

    /// See [`crate::CryptoOracle::derive_and_wrap`]; both keys are on `slot_id`.
    async fn derive_and_wrap(
        &self,
        _slot_id: usize,
        _base_key_id: &[u8],
        _wrapping_key_id: &[u8],
        _derivation: Sp800108Derivation<'_>,
    ) -> InterfaceResult<Vec<u8>> {
        Err(InterfaceError::NotSupported(
            "NIST SP 800-108 derivation inside the HSM is not supported".to_owned(),
        ))
    }

    /// See [`crate::CryptoOracle::unwrap_key`]; all keys are on `slot_id`.
    async fn unwrap_key(
        &self,
        _slot_id: usize,
        _unwrapping_key_id: &[u8],
        _key_id: &[u8],
        _wrapped: &[u8],
        _usage: KeyUsageFlags,
        _tags: &HashSet<String>,
    ) -> InterfaceResult<()> {
        Err(InterfaceError::NotSupported(
            "importing a wrapped key into the HSM is not supported".to_owned(),
        ))
    }

    /// Derive `T_s` from the EC private key `ec_key_id` and `request.encapsulated_point`, derive a
    /// second AES-256 key from the same key and `request.peer_point` (`CKM_ECDH1_DERIVE` with
    /// `CKD_SHA256_KDF`), then `C_WrapKey` (`CKM_AES_KEY_WRAP`, RFC 3394) `T_s` under it, all on
    /// `slot_id`. See [`crate::CryptoOracle::rewrap_under_ecdh`].
    async fn rewrap_under_ecdh(
        &self,
        _slot_id: usize,
        _ec_key_id: &[u8],
        _request: EcdhRewrap<'_>,
    ) -> InterfaceResult<Vec<u8>> {
        Err(InterfaceError::Default(
            "re-wrapping under an ECDH key is not supported".to_owned(),
        ))
    }

    /// `C_UnwrapKey` (RSA-OAEP) of `request.wrapped` under `rsa_key_id`, then `C_WrapKey` of the
    /// result under the key derived by ECDH from `ec_key_id` and `request.peer_point`, all on
    /// `slot_id`. See [`crate::CryptoOracle::rewrap_rsa_oaep_under_ecdh`].
    async fn rewrap_rsa_oaep_under_ecdh(
        &self,
        _slot_id: usize,
        _rsa_key_id: &[u8],
        _ec_key_id: &[u8],
        _request: RsaOaepRewrap<'_>,
    ) -> InterfaceResult<Vec<u8>> {
        Err(InterfaceError::Default(
            "re-wrapping an RSA-OAEP block under an ECDH key is not supported".to_owned(),
        ))
    }

    /// Get the type of the key.
    /// This should be a single call to the HSM.
    /// # Arguments
    /// * `slot_id` - the slot ID of the HSM
    /// * `key_id` - the ID of the key
    /// # Returns
    /// * `PluginResult<Option<KeyType>>` - the type of the key
    async fn get_key_type(&self, slot_id: usize, key_id: &[u8])
    -> InterfaceResult<Option<KeyType>>;

    /// Get the metadata of the key.
    /// This will be two to three calls to the HSM.
    /// # Arguments
    /// * `slot_id` - the slot ID of the HSM
    /// * `key_id` - the ID of the key
    /// # Returns
    /// * `PluginResult<Option<KeyMetadata>>` - the metadata of the key
    async fn get_key_metadata(
        &self,
        slot_id: usize,
        key_id: &[u8],
    ) -> InterfaceResult<Option<KeyMetadata>>;

    /// Read the attributes showing whether the key was generated in the HSM and can never be
    /// extracted. Returns `None` when the key does not exist.
    ///
    /// # Errors
    /// Returns an error when the HSM cannot read key provenance.
    async fn get_key_provenance(
        &self,
        _slot_id: usize,
        _key_id: &[u8],
    ) -> InterfaceResult<Option<KeyProvenance>> {
        Err(InterfaceError::Default(
            "reading key provenance is not supported".to_owned(),
        ))
    }

    /// Sign data using the given private key in the HSM, resolving the HSM-specific signing
    /// mechanism from the key's own on-HSM metadata within the SAME checked-out PKCS#11
    /// session as the sign operation itself — a single session checkout for the whole KMIP
    /// `Sign`, instead of a separate `get_key_metadata` call followed by a separate `sign`
    /// call.
    ///
    /// # Arguments
    /// * `slot_id` - the slot ID of the HSM
    /// * `key_id` - the ID of the private key to use for signing
    /// * `resolve_algorithm` - called once, synchronously, with the key's on-HSM metadata
    ///   (`SigningKeyMetadata`) resolved during this call's own session checkout; must select the
    ///   concrete `SigningAlgorithm` (or return an `Err`, which aborts the sign before any
    ///   `C_SignInit` call and is propagated to the caller)
    /// * `data` - the data to sign
    /// # Returns
    /// * `InterfaceResult<Vec<u8>>` - the signature bytes
    async fn sign_with_metadata(
        &self,
        slot_id: usize,
        key_id: &[u8],
        resolve_algorithm: Box<
            dyn for<'a> Fn(&'a SigningKeyMetadata) -> InterfaceResult<SigningAlgorithm>
                + Send
                + Sync
                + 'static,
        >,
        data: &[u8],
    ) -> InterfaceResult<Vec<u8>>;

    /// Verify a signature using the given key in the HSM, resolving the HSM-specific signing
    /// mechanism from the key's own on-HSM metadata within the SAME checked-out PKCS#11
    /// session as the verify operation itself. See `sign_with_metadata` for the rationale.
    ///
    /// # Arguments
    /// * `slot_id` - the slot ID of the HSM
    /// * `key_id` - the ID of the key to use for verification
    /// * `resolve_algorithm` - called once, synchronously, with the key's `SigningKeyMetadata`
    ///   resolved during this call's own session checkout; must select the concrete
    ///   `SigningAlgorithm` the signature was produced with (or return an `Err`, which aborts
    ///   the verify before any `C_VerifyInit` call)
    /// * `data` - the data that was signed
    /// * `signature` - the signature to verify
    /// # Returns
    /// * `InterfaceResult<bool>` - `true` if the signature is valid, `false` for a
    ///   cryptographically invalid signature. Returns `Err` for any other failure, including
    ///   an unsupported mechanism or an error returned by `resolve_algorithm`.
    async fn verify_with_metadata(
        &self,
        slot_id: usize,
        key_id: &[u8],
        resolve_algorithm: Box<
            dyn for<'a> Fn(&'a SigningKeyMetadata) -> InterfaceResult<SigningAlgorithm>
                + Send
                + Sync
                + 'static,
        >,
        data: &[u8],
        signature: &[u8],
    ) -> InterfaceResult<bool>;

    /// Compute a MAC over `data` using the given key in the HSM, resolving the HSM-specific MAC
    /// mechanism from the key's own on-HSM metadata within the SAME checked-out PKCS#11 session
    /// as the MAC operation itself. See `sign_with_metadata` for the rationale.
    ///
    /// The default implementation returns `InterfaceError::NotSupported`, preserving today's
    /// behavior for every HSM backend that does not override it (issue #1215).
    ///
    /// # Arguments
    /// * `slot_id` - the slot ID of the HSM
    /// * `key_id` - the ID of the key to use for MAC computation
    /// * `resolve_algorithm` - called once, synchronously, with the key's on-HSM metadata
    ///   (`MacKeyMetadata`) resolved during this call's own session checkout; must select the
    ///   concrete `MacAlgorithm` (or return an `Err`, which aborts the MAC before any
    ///   `C_SignInit` call and is propagated to the caller)
    /// * `data` - the data to authenticate
    /// # Returns
    /// * `InterfaceResult<Vec<u8>>` - the MAC bytes
    async fn mac_with_metadata(
        &self,
        _slot_id: usize,
        _key_id: &[u8],
        _resolve_algorithm: Box<
            dyn for<'a> Fn(&'a MacKeyMetadata) -> InterfaceResult<MacAlgorithm>
                + Send
                + Sync
                + 'static,
        >,
        _data: &[u8],
    ) -> InterfaceResult<Vec<u8>> {
        Err(InterfaceError::NotSupported(
            "MAC generation via this HSM backend is not supported".to_owned(),
        ))
    }

    /// Verify a MAC using the given key in the HSM, resolving the HSM-specific MAC mechanism
    /// from the key's own on-HSM metadata within the SAME checked-out PKCS#11 session as the
    /// verify operation itself. See `sign_with_metadata` for the rationale.
    ///
    /// The default implementation returns `InterfaceError::NotSupported`, preserving today's
    /// behavior for every HSM backend that does not override it (issue #1215).
    ///
    /// # Arguments
    /// * `slot_id` - the slot ID of the HSM
    /// * `key_id` - the ID of the key to use for MAC verification
    /// * `resolve_algorithm` - called once, synchronously, with the key's `MacKeyMetadata`
    ///   resolved during this call's own session checkout; must select the concrete
    ///   `MacAlgorithm` the MAC was produced with (or return an `Err`, which aborts the verify
    ///   before any `C_VerifyInit` call)
    /// * `data` - the data that was authenticated
    /// * `mac_data` - the MAC to verify
    /// # Returns
    /// * `InterfaceResult<bool>` - `true` if the MAC is valid, `false` for a cryptographically
    ///   invalid MAC. Returns `Err` for any other failure, including an unsupported mechanism or
    ///   an error returned by `resolve_algorithm`.
    async fn verify_mac_with_metadata(
        &self,
        _slot_id: usize,
        _key_id: &[u8],
        _resolve_algorithm: Box<
            dyn for<'a> Fn(&'a MacKeyMetadata) -> InterfaceResult<MacAlgorithm>
                + Send
                + Sync
                + 'static,
        >,
        _data: &[u8],
        _mac_data: &[u8],
    ) -> InterfaceResult<bool> {
        Err(InterfaceError::NotSupported(
            "MAC verification via this HSM backend is not supported".to_owned(),
        ))
    }

    /// Generate cryptographically secure random bytes using the HSM RNG.
    ///
    /// # Arguments
    /// * `slot_id` - the slot ID of the HSM to use for RNG
    /// * `len` - number of random bytes to generate
    ///
    /// # Returns
    /// * `InterfaceResult<Vec<u8>>` - random bytes
    async fn generate_random(&self, slot_id: usize, len: usize) -> InterfaceResult<Vec<u8>>;

    /// Seed the HSM RNG with the provided data. Some devices may not support seeding and
    /// can return an error; callers may choose to ignore such errors.
    async fn seed_random(&self, slot_id: usize, seed: &[u8]) -> InterfaceResult<()>;

    /// Write the KMIP validity period of a key into `CKA_START_DATE` (Activation Date) and
    /// `CKA_END_DATE` (Deactivation Date).
    ///
    /// Only the `Some` dates are written; an attribute is never cleared (KMIP forbids deleting
    /// either date). Fails when [`HSM::supports_key_dates`] is `false`.
    ///
    /// # Arguments
    /// * `slot_id` - the slot ID of the HSM
    /// * `key_id` - the ID of the key
    /// * `start` - Activation Date, whole UTC day
    /// * `end` - Deactivation Date, whole UTC day
    async fn set_key_validity_dates(
        &self,
        slot_id: usize,
        key_id: &[u8],
        start: Option<time::Date>,
        end: Option<time::Date>,
    ) -> InterfaceResult<()>;

    /// Persist the KMS auto-rotation schedule of a key in its tagged `CKA_LABEL`.
    ///
    /// Works on every HSM, including those that cannot store `CKA_START_DATE`/`CKA_END_DATE`.
    async fn set_key_rotation_schedule(
        &self,
        slot_id: usize,
        key_id: &[u8],
        schedule: RotationSchedule,
    ) -> InterfaceResult<()>;

    /// Whether the HSM can store `CKA_START_DATE`/`CKA_END_DATE` on keys.
    fn supports_key_dates(&self) -> bool;

    /// Set `CKA_LABEL` on a key object.
    ///
    /// The label encodes keyset metadata in the format
    /// `rotate_name::generation::key_id[@latest]`.
    ///
    /// # Arguments
    /// * `slot_id` - the slot ID of the HSM
    /// * `key_id` - the `CKA_ID` bytes of the key to update
    /// * `label` - the new label string to set
    async fn set_key_label(
        &self,
        slot_id: usize,
        key_id: &[u8],
        label: &str,
    ) -> InterfaceResult<()>;

    /// Get a reference to the underlying PKCS#11 library for direct function calls.
    ///
    /// This method provides access to the raw PKCS#11 library (`HsmLib`) to enable
    /// direct calls to PKCS#11 functions. This is primarily used for KMIP PKCS#11
    /// operations that need to map directly to specific PKCS#11 functions.
    ///
    /// # Returns
    /// * `Option<&dyn std::any::Any>` - A trait object that can be downcast to `Arc<HsmLib>`
    fn hsm_lib(&self) -> Option<&dyn std::any::Any>;
}

/// Coordinates a first PIN login for a slot across KMS processes sharing a database.
#[async_trait]
pub trait HsmLoginLock: Send + Sync {
    /// Acquire exclusive login coordination for a PKCS#11 slot.
    ///
    /// The lock is held only while checking the PIN state and performing the login, not for
    /// subsequent cryptographic operations. Implementations must keep it exclusive until the
    /// returned guard is explicitly released; a time-based expiry is not sufficient because
    /// `C_Login` may block for an unbounded duration.
    ///
    /// # Errors
    /// Returns an error when the shared lock backend is unavailable.
    async fn acquire(&self, slot_id: usize) -> InterfaceResult<Box<dyn HsmLoginLockGuard>>;
}

/// A held HSM login lock.
#[async_trait]
pub trait HsmLoginLockGuard: Send {
    /// Release the lock.
    ///
    /// # Errors
    /// Returns an error when the backend cannot confirm release.
    async fn release(self: Box<Self>) -> InterfaceResult<()>;
}

#[cfg(test)]
mod tests {
    use super::*;

    type MacAlgorithmResolver = Box<
        dyn for<'a> Fn(&'a MacKeyMetadata) -> InterfaceResult<MacAlgorithm> + Send + Sync + 'static,
    >;

    /// An `HSM` implementor that overrides nothing beyond the required methods — every real
    /// vendor backend today (`BaseHsm<P>`) is in exactly this situation for MAC generate/verify.
    struct NoopHsm;

    #[async_trait]
    impl HSM for NoopHsm {
        async fn get_available_slot_list(&self) -> InterfaceResult<Vec<usize>> {
            Err(InterfaceError::NotSupported("stub".to_owned()))
        }

        async fn get_supported_algorithms(
            &self,
            _slot_id: usize,
        ) -> InterfaceResult<Vec<CryptoAlgorithm>> {
            Err(InterfaceError::NotSupported("stub".to_owned()))
        }

        async fn create_key<'a>(
            &'a self,
            _slot_id: usize,
            _id: &'a [u8],
            _algorithm: HsmKeyAlgorithm,
            _key_length_in_bits: usize,
            _sensitive: bool,
            _tags: &'a HashSet<String>,
        ) -> InterfaceResult<()> {
            Err(InterfaceError::NotSupported("stub".to_owned()))
        }

        async fn create_keypair<'a>(
            &'a self,
            _slot_id: usize,
            _ids: HsmKeyPairIds<'a>,
            _algorithm: HsmKeypairAlgorithm,
            _key_length_in_bits: usize,
            _sensitive: bool,
            _tags: &'a HashSet<String>,
        ) -> InterfaceResult<()> {
            Err(InterfaceError::NotSupported("stub".to_owned()))
        }

        async fn export(
            &self,
            _slot_id: usize,
            _object_id: &[u8],
        ) -> InterfaceResult<Option<HsmObject>> {
            Err(InterfaceError::NotSupported("stub".to_owned()))
        }

        async fn delete(&self, _slot_id: usize, _object_id: &[u8]) -> InterfaceResult<()> {
            Err(InterfaceError::NotSupported("stub".to_owned()))
        }

        async fn find(
            &self,
            _slot_id: usize,
            _object_filter: HsmObjectFilter,
        ) -> InterfaceResult<Vec<Vec<u8>>> {
            Err(InterfaceError::NotSupported("stub".to_owned()))
        }

        async fn encrypt<'a>(
            &'a self,
            _slot_id: usize,
            _key_id: &'a [u8],
            _algorithm: CryptoAlgorithm,
            _data: &'a [u8],
            _iv_counter_nonce: &'a [u8],
        ) -> InterfaceResult<EncryptedContent> {
            Err(InterfaceError::NotSupported("stub".to_owned()))
        }

        async fn decrypt(
            &self,
            _slot_id: usize,
            _key_id: &[u8],
            _algorithm: CryptoAlgorithm,
            _data: &[u8],
        ) -> InterfaceResult<Zeroizing<Vec<u8>>> {
            Err(InterfaceError::NotSupported("stub".to_owned()))
        }

        async fn get_key_type(
            &self,
            _slot_id: usize,
            _key_id: &[u8],
        ) -> InterfaceResult<Option<KeyType>> {
            Err(InterfaceError::NotSupported("stub".to_owned()))
        }

        async fn get_key_metadata(
            &self,
            _slot_id: usize,
            _key_id: &[u8],
        ) -> InterfaceResult<Option<KeyMetadata>> {
            Err(InterfaceError::NotSupported("stub".to_owned()))
        }

        async fn sign_with_metadata(
            &self,
            _slot_id: usize,
            _key_id: &[u8],
            _resolve_algorithm: Box<
                dyn for<'a> Fn(&'a SigningKeyMetadata) -> InterfaceResult<SigningAlgorithm>
                    + Send
                    + Sync
                    + 'static,
            >,
            _data: &[u8],
        ) -> InterfaceResult<Vec<u8>> {
            Err(InterfaceError::NotSupported("stub".to_owned()))
        }

        async fn verify_with_metadata(
            &self,
            _slot_id: usize,
            _key_id: &[u8],
            _resolve_algorithm: Box<
                dyn for<'a> Fn(&'a SigningKeyMetadata) -> InterfaceResult<SigningAlgorithm>
                    + Send
                    + Sync
                    + 'static,
            >,
            _data: &[u8],
            _signature: &[u8],
        ) -> InterfaceResult<bool> {
            Err(InterfaceError::NotSupported("stub".to_owned()))
        }

        async fn generate_random(&self, _slot_id: usize, _len: usize) -> InterfaceResult<Vec<u8>> {
            Err(InterfaceError::NotSupported("stub".to_owned()))
        }

        async fn seed_random(&self, _slot_id: usize, _seed: &[u8]) -> InterfaceResult<()> {
            Err(InterfaceError::NotSupported("stub".to_owned()))
        }

        async fn set_key_validity_dates(
            &self,
            _slot_id: usize,
            _key_id: &[u8],
            _start: Option<time::Date>,
            _end: Option<time::Date>,
        ) -> InterfaceResult<()> {
            Ok(())
        }

        async fn set_key_rotation_schedule(
            &self,
            _slot_id: usize,
            _key_id: &[u8],
            _schedule: RotationSchedule,
        ) -> InterfaceResult<()> {
            Ok(())
        }

        fn supports_key_dates(&self) -> bool {
            false
        }

        async fn set_key_label(
            &self,
            _slot_id: usize,
            _key_id: &[u8],
            _label: &str,
        ) -> InterfaceResult<()> {
            Err(InterfaceError::NotSupported("stub".to_owned()))
        }

        fn hsm_lib(&self) -> Option<&dyn std::any::Any> {
            None
        }
    }

    /// Resolver that fails with a non-`NotSupported` error: the trait defaults must return
    /// `NotSupported` without ever invoking it.
    fn failing_resolver() -> MacAlgorithmResolver {
        Box::new(|_metadata: &MacKeyMetadata| {
            Err(InterfaceError::Default(
                "resolve_algorithm must not be called by the default implementation".to_owned(),
            ))
        })
    }

    /// Issue #1215: any `HSM` implementor that does not override `mac_with_metadata` /
    /// `verify_mac_with_metadata` must keep today's "not supported" behavior — every current
    /// vendor backend (`BaseHsm<P>`) is such an implementor.
    #[tokio::test]
    async fn test_mac_default_is_not_supported() {
        let result = NoopHsm
            .mac_with_metadata(0, b"key", failing_resolver(), b"data")
            .await;

        assert!(matches!(result, Err(InterfaceError::NotSupported(_))));
    }

    /// Issue #1215: same guarantee as `test_mac_default_is_not_supported`, for MAC verify.
    #[tokio::test]
    async fn test_verify_mac_default_is_not_supported() {
        let result = NoopHsm
            .verify_mac_with_metadata(0, b"key", failing_resolver(), b"data", b"mac")
            .await;

        assert!(matches!(result, Err(InterfaceError::NotSupported(_))));
    }
}

#[cfg(test)]
mod characterization_tests {
    //! Characterization tests pinning every outcome of `HsmObjectFilter::try_from(&Attributes)`.

    use cosmian_kmip::kmip_2_1::{
        kmip_attributes::Attributes, kmip_objects::ObjectType, kmip_types::CryptographicAlgorithm,
    };

    use super::HsmObjectFilter;

    fn filter(
        algorithm: Option<CryptographicAlgorithm>,
        object_type: Option<ObjectType>,
    ) -> Result<HsmObjectFilter, String> {
        let attributes = Attributes {
            cryptographic_algorithm: algorithm,
            object_type,
            ..Attributes::default()
        };
        HsmObjectFilter::try_from(&attributes).map_err(|e| e.to_string())
    }

    fn assert_filter(
        algorithm: Option<CryptographicAlgorithm>,
        object_type: Option<ObjectType>,
        expected: HsmObjectFilter,
    ) {
        let actual = filter(algorithm, object_type).unwrap();
        assert!(actual == expected);
    }

    #[test]
    fn characterization_hsm_object_filter_try_from_algorithm_only() {
        assert_filter(None, None, HsmObjectFilter::Any);
        assert_filter(
            Some(CryptographicAlgorithm::AES),
            None,
            HsmObjectFilter::AesKey,
        );
        assert_filter(
            Some(CryptographicAlgorithm::RSA),
            None,
            HsmObjectFilter::RsaKey,
        );
        assert_filter(
            Some(CryptographicAlgorithm::EC),
            None,
            HsmObjectFilter::EcKey,
        );
        assert_filter(
            Some(CryptographicAlgorithm::ECDSA),
            None,
            HsmObjectFilter::EcKey,
        );
        assert_filter(
            Some(CryptographicAlgorithm::ECDH),
            None,
            HsmObjectFilter::EcKey,
        );
    }

    #[test]
    fn characterization_hsm_object_filter_try_from_edwards_algorithms() {
        assert_filter(
            Some(CryptographicAlgorithm::Ed25519),
            None,
            HsmObjectFilter::EcKey,
        );
        assert_filter(
            Some(CryptographicAlgorithm::Ed448),
            None,
            HsmObjectFilter::EcKey,
        );
    }

    #[test]
    fn characterization_hsm_object_filter_try_from_object_type_only() {
        assert_filter(
            None,
            Some(ObjectType::SymmetricKey),
            HsmObjectFilter::AesKey,
        );
        assert_filter(
            None,
            Some(ObjectType::PublicKey),
            HsmObjectFilter::RsaPublicKey,
        );
        assert_filter(
            None,
            Some(ObjectType::PrivateKey),
            HsmObjectFilter::RsaPrivateKey,
        );
    }

    #[test]
    fn characterization_hsm_object_filter_try_from_symmetric_key_combinations() {
        assert_filter(
            Some(CryptographicAlgorithm::AES),
            Some(ObjectType::SymmetricKey),
            HsmObjectFilter::AesKey,
        );
        assert_eq!(
            filter(
                Some(CryptographicAlgorithm::RSA),
                Some(ObjectType::SymmetricKey)
            )
            .err()
            .unwrap(),
            "Incompatible object type: SymmetricKey with RSA/EC"
        );
        assert_eq!(
            filter(
                Some(CryptographicAlgorithm::EC),
                Some(ObjectType::SymmetricKey)
            )
            .err()
            .unwrap(),
            "Incompatible object type: SymmetricKey with RSA/EC"
        );
        assert_eq!(
            filter(
                Some(CryptographicAlgorithm::ECDSA),
                Some(ObjectType::SymmetricKey)
            )
            .err()
            .unwrap(),
            "Incompatible object type: SymmetricKey with RSA/EC"
        );
    }

    #[test]
    fn characterization_hsm_object_filter_try_from_public_key_combinations() {
        assert_filter(
            Some(CryptographicAlgorithm::RSA),
            Some(ObjectType::PublicKey),
            HsmObjectFilter::RsaPublicKey,
        );
        assert_filter(
            Some(CryptographicAlgorithm::EC),
            Some(ObjectType::PublicKey),
            HsmObjectFilter::EcPublicKey,
        );
        assert_filter(
            Some(CryptographicAlgorithm::ECDH),
            Some(ObjectType::PublicKey),
            HsmObjectFilter::EcPublicKey,
        );
        assert_eq!(
            filter(
                Some(CryptographicAlgorithm::AES),
                Some(ObjectType::PublicKey)
            )
            .err()
            .unwrap(),
            "Incompatible object type: PublicKey with AES"
        );
    }

    #[test]
    fn characterization_hsm_object_filter_try_from_private_key_combinations() {
        assert_filter(
            Some(CryptographicAlgorithm::RSA),
            Some(ObjectType::PrivateKey),
            HsmObjectFilter::RsaPrivateKey,
        );
        assert_filter(
            Some(CryptographicAlgorithm::EC),
            Some(ObjectType::PrivateKey),
            HsmObjectFilter::EcPrivateKey,
        );
        assert_filter(
            Some(CryptographicAlgorithm::ECDSA),
            Some(ObjectType::PrivateKey),
            HsmObjectFilter::EcPrivateKey,
        );
        assert_eq!(
            filter(
                Some(CryptographicAlgorithm::AES),
                Some(ObjectType::PrivateKey)
            )
            .err()
            .unwrap(),
            "Incompatible object type: PrivateKey with AES"
        );
    }

    #[test]
    fn characterization_hsm_object_filter_try_from_unsupported_algorithm() {
        assert_eq!(
            filter(Some(CryptographicAlgorithm::HMACSHA256), None)
                .err()
                .unwrap(),
            "Unsupported cryptographic algorithm for HSMs: HMACSHA256"
        );
        assert_eq!(
            filter(
                Some(CryptographicAlgorithm::HMACSHA256),
                Some(ObjectType::PublicKey)
            )
            .err()
            .unwrap(),
            "Unsupported cryptographic algorithm for HSMs: HMACSHA256"
        );
    }

    #[test]
    fn characterization_hsm_object_filter_try_from_unsupported_object_type() {
        assert_eq!(
            filter(None, Some(ObjectType::Certificate)).err().unwrap(),
            "Unsupported object type for HSMs: Certificate"
        );
        assert_eq!(
            filter(
                Some(CryptographicAlgorithm::AES),
                Some(ObjectType::SecretData)
            )
            .err()
            .unwrap(),
            "Unsupported object type for HSMs: SecretData"
        );
    }
}
