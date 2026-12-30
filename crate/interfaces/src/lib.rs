mod crypto_oracle;
mod error;
mod hsm;
mod object_handle;
mod stores;
mod user_id;

pub use cosmian_kmip::{
    kmip_0::kmip_types::HashingAlgorithm,
    kmip_2_1::extra::hss::{HssLevel, HssParameters, LmOtsType, LmsType},
};
pub use crypto_oracle::{
    CryptoAlgorithm, CryptoOracle, EcdhRewrap, EncryptedContent, EncryptionKeyMetadata,
    HssKeyState, KeyMetadata, KeyProvenance, KeyUsageFlags, KeyWrapAlgorithm, MacAlgorithm,
    MacKeyMetadata, RotationSchedule, RsaOaepRewrap, SigningAlgorithm, SigningKeyMetadata,
    Sp800108Derivation,
};
pub use error::{InterfaceError, InterfaceResult};
pub use hsm::{
    EcCurve, EcPrivateKeyMaterial, EcPublicKeyMaterial, HSM, HSM_ACTIVATION_CLOCK_SKEW,
    HsmKeyAlgorithm, HsmKeyPairIds, HsmKeypairAlgorithm, HsmLoginLock, HsmLoginLockGuard,
    HsmObject, HsmObjectFilter, HsmStore, KeyMaterial, RsaPrivateKeyMaterial, RsaPublicKeyMaterial,
    SlotReconfiguration,
};
pub use object_handle::{HsmUidParts, ObjectHandle};
pub use stores::{
    AtomicOperation, AuditSink, ChainHead, DestroyedFilter, EventDeadLetterRow,
    EventSubscriptionRow, FindOptions, GCM_MAX_INVOCATIONS, KeyInventoryBucket, ObjectWithMetadata,
    ObjectsStore, PermissionsStore, SealReason, WriteOutcome, extract_serial_hex_from_object,
};
pub use user_id::{EmptyUserId, UserId};

/// Number of seconds in one day — the finest granularity PKCS#11 `CK_DATE` can represent.
pub const SECS_PER_DAY: i64 = 24 * 3600;

/// Supported cryptographic object types
/// in plugins
#[derive(Debug, Clone, Eq, PartialEq)]
pub enum KeyType {
    AesKey,
    RsaPrivateKey,
    RsaPublicKey,
    EcPrivateKey,
    EcPublicKey,
    /// HSS/LMS private key (`CKK_HSS`), signing only, never extractable.
    #[cfg(feature = "non-fips")]
    HssPrivateKey,
    /// HSS/LMS public key (`CKK_HSS`), RFC 8554 §6.1 encoding in `CKA_VALUE`.
    #[cfg(feature = "non-fips")]
    HssPublicKey,
}

impl KeyType {
    /// Whether this is the public half of a key pair.
    #[must_use]
    pub const fn is_public_key(&self) -> bool {
        match self {
            Self::RsaPublicKey | Self::EcPublicKey => true,
            #[cfg(feature = "non-fips")]
            Self::HssPublicKey => true,
            _ => false,
        }
    }
}

#[macro_export]
macro_rules! as_hsm_uid {
    // Old format: hsm::<slot_id>::<key_id>
    ($slot:expr, $uuid:expr) => {
        format!("hsm::{}::{}", $slot, $uuid)
    };
    // New format: hsm::<model>::<slot_id>::<key_id>
    ($model:expr, $slot:expr, $uuid:expr) => {
        format!("hsm::{}::{}::{}", $model, $slot, $uuid)
    };
}
