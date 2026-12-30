//! # Crypto Oracle
//! The crypto oracle interface should be implemented by plugins that provide cryptographic
//! capabilities (encryption, decryption, signing) for a given key prefix.
//! Once implemented, a crypto oracle must be registered on the KMS instance for that prefix.
//! HSMs that implement the `HSM` interface have a blanket implementation of this interface called
//! `HsmCryptoOracle`.
use std::collections::HashSet;

use async_trait::async_trait;
use cosmian_kmip::{
    kmip_0::kmip_types::{BlockCipherMode, HashingAlgorithm, PaddingMethod},
    kmip_2_1::{
        extra::hss::HssParameters,
        kmip_types::{CryptographicAlgorithm, CryptographicParameters, DigitalSignatureAlgorithm},
    },
};
use zeroize::Zeroizing;

use crate::{InterfaceError, KeyType, error::InterfaceResult};

bitflags::bitflags! {
    /// PKCS#11 usage attributes read from an HSM key, as a bit set; attributes not defined on the
    /// key's class are never set.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct KeyUsageFlags: u8 {
        /// `CKA_ENCRYPT`
        const ENCRYPT = 1;
        /// `CKA_DECRYPT`
        const DECRYPT = 1 << 1;
        /// `CKA_SIGN`
        const SIGN = 1 << 2;
        /// `CKA_VERIFY`
        const VERIFY = 1 << 3;
        /// `CKA_WRAP`
        const WRAP = 1 << 4;
        /// `CKA_UNWRAP`
        const UNWRAP = 1 << 5;
        /// `CKA_DERIVE`
        const DERIVE = 1 << 6;
    }
}

/// KMS auto-rotation schedule of an HSM key, persisted in the tagged `CKA_LABEL`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RotationSchedule {
    /// Whole days between rotations; 0 = no automatic rotation.
    pub interval_days: u32,
    /// UTC day the current interval started; `None` when `interval_days == 0`.
    pub anchor: Option<time::Date>,
    /// `CKA_END_DATE` still holds a pre-upgrade rotation due date, not a Deactivation Date.
    pub legacy_end_date: bool,
}

#[derive(Debug, Clone)]
pub struct KeyMetadata {
    pub key_type: KeyType,
    pub key_length_in_bits: usize,
    pub sensitive: bool,
    pub id: String,
    /// Raw PKCS#11 `CKA_LABEL` as stored on the token: UTF-8 text, or lowercase hex when the
    /// bytes are not UTF-8 (compact binary tag envelope). Empty when the key has no label.
    pub label: String,
    /// Application tags persisted with the key.
    pub tags: HashSet<String>,
    /// Curve metadata for EC-family keys, including Edwards/Montgomery curves when enabled.
    pub curve: Option<crate::EcCurve>,
    /// Raw PKCS#11 `CKA_START_DATE` (KMIP Activation Date). Use [`KeyMetadata::validity`]
    /// to ignore a pre-upgrade rotation date.
    pub start_date: Option<time::Date>,
    /// Raw PKCS#11 `CKA_END_DATE` (KMIP Deactivation Date). Use [`KeyMetadata::validity`]
    /// to ignore a pre-upgrade rotation date.
    pub end_date: Option<time::Date>,
    /// Rotation schedule read from the tagged `CKA_LABEL`.
    /// `None`: the label carries no schedule section.
    pub rotation_schedule: Option<RotationSchedule>,
    /// Keyset name parsed from `CKA_LABEL` (`rotate_name::generation::key_id[@latest]`).
    /// `None` means the key has no keyset membership.
    pub rotate_name: Option<String>,
    /// Keyset generation counter parsed from `CKA_LABEL`.
    pub rotate_generation: Option<i32>,
    /// Usage attributes; None when not read (EC keys) or the HSM rejects them.
    pub usage: Option<KeyUsageFlags>,
    /// HSS/LMS private key state; `None` for every other key (and in FIPS builds).
    pub hss: Option<HssKeyState>,
}

/// State of an HSS/LMS private key held by an HSM, read on every retrieve.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HssKeyState {
    /// Parameter set (`CKA_HSS_LMS_TYPES`, `CKA_HSS_LMOTS_TYPES`).
    pub parameters: HssParameters,
    /// One-time keys left (`CKA_HSS_KEYS_REMAINING`); `None` when the HSM does not expose it.
    pub keys_remaining: Option<u64>,
}

impl KeyMetadata {
    /// Rotation schedule of the key, falling back to the pre-upgrade encoding.
    ///
    /// Before the schedule moved into the label, keyset keys stored the interval start in
    /// `CKA_START_DATE` and the next rotation in `CKA_END_DATE`. Such keys have no schedule
    /// section, so it is inferred from the two dates and flagged `legacy_end_date`. This also
    /// covers Proteccio keys whose rotation was disabled (`start == end`).
    #[must_use]
    pub fn effective_rotation_schedule(&self) -> Option<RotationSchedule> {
        if self.rotation_schedule.is_some() {
            return self.rotation_schedule;
        }
        let (start, end) = (self.start_date?, self.end_date?);
        self.rotate_name.as_ref()?;
        let interval_days = u32::try_from((end - start).whole_days().max(0)).unwrap_or(0);
        Some(RotationSchedule {
            interval_days,
            anchor: (interval_days > 0).then_some(start),
            legacy_end_date: true,
        })
    }

    /// KMIP validity period `(Activation Date, Deactivation Date)` stored in the HSM.
    ///
    /// A pre-upgrade rotation due date in `CKA_END_DATE` is not a Deactivation Date and is
    /// ignored, so old-format keys read as Active.
    #[must_use]
    pub fn validity(&self) -> (Option<time::Date>, Option<time::Date>) {
        let legacy = self
            .effective_rotation_schedule()
            .is_some_and(|schedule| schedule.legacy_end_date);
        (self.start_date, if legacy { None } else { self.end_date })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
/// Minimal on-HSM key metadata used to resolve a signing algorithm.
pub struct SigningKeyMetadata {
    /// PKCS#11 key type used to select the signing algorithm family.
    pub key_type: KeyType,
    /// EC curve for EC-family keys; `None` for RSA and symmetric keys.
    pub curve: Option<crate::EcCurve>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
/// Minimal on-HSM key metadata used to resolve an encryption algorithm.
pub struct EncryptionKeyMetadata {
    /// PKCS#11 key type used to select the encryption algorithm family.
    pub key_type: KeyType,
}

#[derive(Debug, Clone, PartialEq, Eq)]
/// Minimal on-HSM key metadata used to resolve a MAC algorithm.
pub struct MacKeyMetadata {
    /// PKCS#11 key type used to select the MAC algorithm family; must be `KeyType::AesKey`.
    pub key_type: KeyType,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CryptoAlgorithm {
    AesCbc,
    AesGcm,
    /// NIST SP 800-38F KW (RFC 3394)
    AesKeyWrap,
    /// NIST SP 800-38F KWP (RFC 5649)
    AesKeyWrapPad,
    RsaPkcsV15,
    RsaOaepSha256,
    RsaOaepSha1,
}

impl CryptoAlgorithm {
    pub fn from_kmip(value: &CryptographicParameters) -> Result<Option<Self>, InterfaceError> {
        value
            .cryptographic_algorithm
            .map_or(Ok(None), |algorithm| match algorithm {
                cosmian_kmip::kmip_2_1::kmip_types::CryptographicAlgorithm::AES => value
                    .block_cipher_mode
                    .map_or(
                        Ok(Some(Self::AesGcm)),
                        |block_cipher_mode| match block_cipher_mode {
                            BlockCipherMode::CBC => Ok(Some(Self::AesCbc)),
                            BlockCipherMode::GCM => Ok(Some(Self::AesGcm)),
                            BlockCipherMode::NISTKeyWrap => Ok(Some(Self::AesKeyWrap)),
                            BlockCipherMode::AESKeyWrapPadding => Ok(Some(Self::AesKeyWrapPad)),
                            bcm => Err(InterfaceError::Default(format!(
                                "Block cipher mode: {bcm:?} not supported for AES",
                            ))),
                        },
                    ),
                cosmian_kmip::kmip_2_1::kmip_types::CryptographicAlgorithm::RSA => value
                    .padding_method
                    .map_or(Ok(Some(Self::RsaOaepSha256)), |padding_method| {
                        match padding_method {
                            PaddingMethod::OAEP => match value.hashing_algorithm {
                                Some(HashingAlgorithm::SHA1) => Ok(Some(Self::RsaOaepSha1)),
                                _ => Ok(Some(Self::RsaOaepSha256)), // this is debatable
                            },
                            PaddingMethod::PKCS1v15 => Ok(Some(Self::RsaPkcsV15)),
                            pm => Err(InterfaceError::Default(format!(
                                "Padding method: {pm:?} not supported for RSA",
                            ))),
                        }
                    }),
                x => Err(InterfaceError::Default(format!(
                    "Cryptographic algorithm: {x:?} not supported",
                ))),
            })
    }

    /// KMIP cryptographic parameters identifying this algorithm (inverse of [`Self::from_kmip`]).
    #[must_use]
    pub fn to_kmip(&self) -> CryptographicParameters {
        let aes = |mode| CryptographicParameters {
            cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
            block_cipher_mode: Some(mode),
            ..Default::default()
        };
        let rsa = |padding, hashing| CryptographicParameters {
            cryptographic_algorithm: Some(CryptographicAlgorithm::RSA),
            padding_method: Some(padding),
            hashing_algorithm: hashing,
            ..Default::default()
        };
        match self {
            Self::AesCbc => aes(BlockCipherMode::CBC),
            Self::AesGcm => aes(BlockCipherMode::GCM),
            Self::AesKeyWrap => aes(BlockCipherMode::NISTKeyWrap),
            Self::AesKeyWrapPad => aes(BlockCipherMode::AESKeyWrapPadding),
            Self::RsaPkcsV15 => rsa(PaddingMethod::PKCS1v15, None),
            Self::RsaOaepSha256 => rsa(PaddingMethod::OAEP, Some(HashingAlgorithm::SHA256)),
            Self::RsaOaepSha1 => rsa(PaddingMethod::OAEP, Some(HashingAlgorithm::SHA1)),
        }
    }

    /// Whether this is an RSA encryption algorithm.
    #[must_use]
    pub const fn is_rsa(&self) -> bool {
        matches!(
            self,
            Self::RsaPkcsV15 | Self::RsaOaepSha256 | Self::RsaOaepSha1
        )
    }

    /// Selects a default AES algorithm from the provided list of supported algorithms.
    ///
    /// Preference order:
    /// 1. `AesGcm`
    /// 2. `AesCbc`
    pub fn get_aes_algorithm(supported_algorithms: &[Self]) -> InterfaceResult<Self> {
        if supported_algorithms.contains(&Self::AesGcm) {
            return Ok(Self::AesGcm);
        } else if supported_algorithms.contains(&Self::AesCbc) {
            return Ok(Self::AesCbc);
        }
        Err(InterfaceError::InvalidRequest(
            "AES not supported".to_owned(),
        ))
    }

    /// Selects a default RSA algorithm from the provided list of supported algorithms.
    ///
    /// Preference order:
    /// 1. `RsaOaepSha256`
    /// 2. `RsaOaepSha1`
    /// 3. `RsaPkcsV15`
    pub fn get_rsa_algorithm(supported_algorithms: &[Self]) -> InterfaceResult<Self> {
        if supported_algorithms.contains(&Self::RsaOaepSha256) {
            return Ok(Self::RsaOaepSha256);
        } else if supported_algorithms.contains(&Self::RsaOaepSha1) {
            return Ok(Self::RsaOaepSha1);
        } else if supported_algorithms.contains(&Self::RsaPkcsV15) {
            return Ok(Self::RsaPkcsV15);
        }
        Err(InterfaceError::InvalidRequest(
            "RSA not supported".to_owned(),
        ))
    }
}
/// PKCS#11 mechanism of an HSM-side `C_WrapKey` (see [`crate::HSM::wrap_key`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyWrapAlgorithm {
    /// `CKM_RSA_PKCS_OAEP`, SHA-1, MGF1-SHA-1
    RsaOaepSha1,
    /// `CKM_RSA_PKCS_OAEP`, SHA-256, MGF1-SHA-256
    RsaOaepSha256,
    /// `CKM_RSA_AES_KEY_WRAP`: AES-256 temporary key (KWP), OAEP SHA-1
    RsaAesKeyWrapSha1,
    /// `CKM_RSA_AES_KEY_WRAP`: AES-256 temporary key (KWP), OAEP SHA-256
    RsaAesKeyWrapSha256,
    /// `CKM_AES_KEY_WRAP` (RFC 3394)
    AesKeyWrap,
    /// `CKM_AES_KEY_WRAP_KWP` (RFC 5649)
    AesKeyWrapPad,
    /// `CKM_ECDH_AES_KEY_WRAP` (PKCS#11 3.0) under an EC public key: an ephemeral key on its curve,
    /// ECDH, ANSI X9.63 SHA-256 KDF without `SharedInfo`, then AES-256 KWP (RFC 5649). The HSM
    /// returns the uncompressed SEC1 point of the ephemeral key followed by the KWP output.
    EcdhAesKeyWrapSha256,
}

impl KeyWrapAlgorithm {
    /// Select the mechanism from the requested KMIP parameters and the type of the wrapping key.
    /// Unset fields take the defaults of the KMS: RSA-OAEP SHA-256 for an RSA public key,
    /// AES-KWP for an AES key; `PaddingMethod::None` selects `CKM_RSA_AES_KEY_WRAP`.
    pub fn resolve(
        params: Option<&CryptographicParameters>,
        wrapping_key_type: &KeyType,
    ) -> InterfaceResult<Self> {
        let params = params.cloned().unwrap_or_default();
        match wrapping_key_type {
            KeyType::RsaPublicKey => {
                if !matches!(
                    params.cryptographic_algorithm,
                    None | Some(CryptographicAlgorithm::RSA)
                ) {
                    return Err(InterfaceError::InvalidRequest(
                        "C_WrapKey with an RSA key needs an RSA algorithm".to_owned(),
                    ));
                }
                let sha1 = match params.hashing_algorithm {
                    Some(HashingAlgorithm::SHA1) => true,
                    None | Some(HashingAlgorithm::SHA256) => false,
                    Some(_) => {
                        return Err(InterfaceError::InvalidRequest(
                            "C_WrapKey with an RSA key supports SHA-1 or SHA-256".to_owned(),
                        ));
                    }
                };
                match (params.padding_method, sha1) {
                    (None | Some(PaddingMethod::OAEP), true) => Ok(Self::RsaOaepSha1),
                    (None | Some(PaddingMethod::OAEP), false) => Ok(Self::RsaOaepSha256),
                    (Some(PaddingMethod::None), true) => Ok(Self::RsaAesKeyWrapSha1),
                    (Some(PaddingMethod::None), false) => Ok(Self::RsaAesKeyWrapSha256),
                    _ => Err(InterfaceError::InvalidRequest(
                        "C_WrapKey with an RSA key supports RSA-OAEP or CKM_RSA_AES_KEY_WRAP \
                         (padding None)"
                            .to_owned(),
                    )),
                }
            }
            KeyType::AesKey => {
                if !matches!(
                    params.cryptographic_algorithm,
                    None | Some(CryptographicAlgorithm::AES)
                ) {
                    return Err(InterfaceError::InvalidRequest(
                        "C_WrapKey with an AES key needs an AES algorithm".to_owned(),
                    ));
                }
                match params.block_cipher_mode {
                    Some(BlockCipherMode::NISTKeyWrap) => Ok(Self::AesKeyWrap),
                    None | Some(BlockCipherMode::AESKeyWrapPadding) => Ok(Self::AesKeyWrapPad),
                    Some(_) => Err(InterfaceError::InvalidRequest(
                        "C_WrapKey with an AES key supports NISTKeyWrap or AESKeyWrapPadding"
                            .to_owned(),
                    )),
                }
            }
            _ => Err(InterfaceError::InvalidRequest(
                "the wrapping key must be an AES key or an RSA public key".to_owned(),
            )),
        }
    }

    /// KMIP cryptographic parameters identifying this algorithm (inverse of [`Self::resolve`]).
    #[must_use]
    pub fn to_kmip(&self) -> CryptographicParameters {
        let rsa = |padding, hashing| CryptographicParameters {
            cryptographic_algorithm: Some(CryptographicAlgorithm::RSA),
            padding_method: Some(padding),
            hashing_algorithm: Some(hashing),
            ..Default::default()
        };
        let aes = |mode| CryptographicParameters {
            cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
            block_cipher_mode: Some(mode),
            ..Default::default()
        };
        match self {
            Self::RsaOaepSha1 => rsa(PaddingMethod::OAEP, HashingAlgorithm::SHA1),
            Self::RsaOaepSha256 => rsa(PaddingMethod::OAEP, HashingAlgorithm::SHA256),
            Self::RsaAesKeyWrapSha1 => rsa(PaddingMethod::None, HashingAlgorithm::SHA1),
            Self::RsaAesKeyWrapSha256 => rsa(PaddingMethod::None, HashingAlgorithm::SHA256),
            Self::AesKeyWrap => aes(BlockCipherMode::NISTKeyWrap),
            Self::AesKeyWrapPad => aes(BlockCipherMode::AESKeyWrapPadding),
            Self::EcdhAesKeyWrapSha256 => CryptographicParameters {
                cryptographic_algorithm: Some(CryptographicAlgorithm::ECDH),
                hashing_algorithm: Some(HashingAlgorithm::SHA256),
                ..Default::default()
            },
        }
    }
}

/// Signing algorithms supported by the crypto oracle / HSM.
///
/// Each variant maps directly to a PKCS#11 signing mechanism.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigningAlgorithm {
    /// `CKM_RSA_PKCS` (raw PKCS#1 v1.5 — caller hashes)
    RsaPkcsV15,
    /// `CKM_RSA_PKCS` over a caller-supplied digest, wrapped as a PKCS#1 v1.5 `DigestInfo`.
    RsaPkcsV15Digest { hashing_algorithm: HashingAlgorithm },
    /// `CKM_SHA1_RSA_PKCS`
    Sha1WithRsa,
    /// `CKM_SHA256_RSA_PKCS`
    Sha256WithRsa,
    /// `CKM_SHA384_RSA_PKCS`
    Sha384WithRsa,
    /// `CKM_SHA512_RSA_PKCS`
    Sha512WithRsa,
    /// RSA-PSS signing. When `prehashed` is true the caller already supplied the digest, so HSM
    /// backends must use a raw pre-hash mechanism (e.g. `CKM_RSA_PKCS_PSS`) instead of a
    /// hashing mechanism such as `CKM_SHA256_RSA_PKCS_PSS`.
    RsaPss {
        hashing_algorithm: HashingAlgorithm,
        mask_generator_hashing_algorithm: HashingAlgorithm,
        salt_length: Option<u32>,
        prehashed: bool,
    },
    /// ECDSA signing. When `prehashed` is true the caller already supplied the digest, so HSM
    /// backends must use raw `CKM_ECDSA` instead of `CKM_ECDSA_SHA*`.
    Ecdsa {
        hashing_algorithm: HashingAlgorithm,
        prehashed: bool,
    },
    /// `CKM_EDDSA` over an Ed25519 private key (pure `EdDSA`, no pre-hashing; issue #1157).
    Ed25519,
    /// `CKM_EDDSA` over an Ed448 private key.
    Ed448,
    /// `CKM_HSS` (PKCS#11 3.1): HSS/LMS over the message itself (RFC 8554), single-part.
    #[cfg(feature = "non-fips")]
    Hss,
}

/// The signing algorithm of an HSS/LMS key, `None` for any other key type: HSS signs the
/// message itself, so `Digested Data` and any other algorithm are refused.
#[cfg(feature = "non-fips")]
fn hss_signing_algorithm(
    key_type: &KeyType,
    params: Option<&CryptographicParameters>,
    input_is_digest: bool,
) -> Option<Result<SigningAlgorithm, InterfaceError>> {
    if !matches!(key_type, KeyType::HssPrivateKey | KeyType::HssPublicKey) {
        return None;
    }
    if input_is_digest {
        return Some(Err(InterfaceError::InvalidRequest(
            "HSS/LMS signs the message itself: Digested Data is not supported".to_owned(),
        )));
    }
    let requested = params.and_then(|p| p.cryptographic_algorithm);
    if let Some(dsa) = params.and_then(|p| p.digital_signature_algorithm) {
        return Some(Err(InterfaceError::InvalidRequest(format!(
            "Digital signature algorithm {dsa:?} does not match the HSS/LMS key"
        ))));
    }
    Some(match requested {
        None | Some(CryptographicAlgorithm::HSS_LMS) => Ok(SigningAlgorithm::Hss),
        Some(other) => Err(InterfaceError::InvalidRequest(format!(
            "Cryptographic algorithm {other:?} does not match the HSS/LMS key"
        ))),
    })
}

/// FIPS builds have no HSS/LMS key type.
#[cfg(not(feature = "non-fips"))]
const fn hss_signing_algorithm(
    _key_type: &KeyType,
    _params: Option<&CryptographicParameters>,
    _input_is_digest: bool,
) -> Option<Result<SigningAlgorithm, InterfaceError>> {
    None
}

/// Whether RSA signatures over SHA-1 are allowed (non-FIPS builds only).
#[cfg(feature = "non-fips")]
const RSA_SHA1_SIGNATURES_ALLOWED: bool = true;
/// Whether RSA signatures over SHA-1 are allowed (non-FIPS builds only).
#[cfg(not(feature = "non-fips"))]
const RSA_SHA1_SIGNATURES_ALLOWED: bool = false;

impl SigningAlgorithm {
    /// Derive a `SigningAlgorithm` from KMIP `CryptographicParameters`.
    ///
    /// Resolution order:
    /// 1. `digital_signature_algorithm` (most explicit)
    /// 2. `cryptographic_algorithm` + `padding_method` + `hashing_algorithm`
    /// 3. fallback to the key's stored algorithm when request parameters are absent
    pub fn from_kmip(
        params: Option<&CryptographicParameters>,
        key_type: KeyType,
        curve: Option<crate::EcCurve>,
        input_is_digest: bool,
        input_len: usize,
    ) -> Result<Self, InterfaceError> {
        if let Some(hss) = hss_signing_algorithm(&key_type, params, input_is_digest) {
            return hss;
        }
        let Some(params) = params else {
            return Self::default_for_key(key_type, curve, input_is_digest, input_len);
        };

        // 1. explicit digital_signature_algorithm
        if let Some(dsa) = &params.digital_signature_algorithm {
            // Reject up-front any explicit algorithm family that does not match the actual key
            // type: without this check an RSA key requested with an ECDSA algorithm (or vice
            // versa) would fall through to the HSM, which rejects the mismatched mechanism with
            // an opaque low-level PKCS#11 return code instead of a clear KMIP error.
            let is_rsa_dsa = matches!(
                dsa,
                DigitalSignatureAlgorithm::SHA1WithRSAEncryption
                    | DigitalSignatureAlgorithm::SHA224WithRSAEncryption
                    | DigitalSignatureAlgorithm::SHA256WithRSAEncryption
                    | DigitalSignatureAlgorithm::SHA384WithRSAEncryption
                    | DigitalSignatureAlgorithm::SHA512WithRSAEncryption
                    | DigitalSignatureAlgorithm::RSASSAPSS
            );
            let is_ecdsa = matches!(
                dsa,
                DigitalSignatureAlgorithm::ECDSAWithSHA256
                    | DigitalSignatureAlgorithm::ECDSAWithSHA384
                    | DigitalSignatureAlgorithm::ECDSAWithSHA512
            );
            // Accept both the private key (signing) and the public key (verification): this
            // guard is shared by `sign` and `signature_verify` (the latter passes either key
            // type depending on whether the paired key was imported).
            let is_rsa_key = matches!(key_type, KeyType::RsaPrivateKey | KeyType::RsaPublicKey);
            let is_ec_key = matches!(key_type, KeyType::EcPrivateKey | KeyType::EcPublicKey);
            if (is_rsa_dsa && !is_rsa_key) || (is_ecdsa && !is_ec_key) {
                return Err(InterfaceError::InvalidRequest(format!(
                    "Unsupported digital signature algorithm for HSM signing: {dsa:?}"
                )));
            }

            return match dsa {
                DigitalSignatureAlgorithm::SHA1WithRSAEncryption => {
                    Self::rsa_pkcs1_from_hash(HashingAlgorithm::SHA1, input_is_digest)
                }
                // No SHA-224 mechanism: refused by `rsa_pkcs1_from_hash`, never signed as SHA-256.
                DigitalSignatureAlgorithm::SHA224WithRSAEncryption => {
                    Self::rsa_pkcs1_from_hash(HashingAlgorithm::SHA224, input_is_digest)
                }
                DigitalSignatureAlgorithm::SHA256WithRSAEncryption => {
                    Self::rsa_pkcs1_from_hash(HashingAlgorithm::SHA256, input_is_digest)
                }
                DigitalSignatureAlgorithm::SHA384WithRSAEncryption => {
                    Self::rsa_pkcs1_from_hash(HashingAlgorithm::SHA384, input_is_digest)
                }
                DigitalSignatureAlgorithm::SHA512WithRSAEncryption => {
                    Self::rsa_pkcs1_from_hash(HashingAlgorithm::SHA512, input_is_digest)
                }
                DigitalSignatureAlgorithm::RSASSAPSS => Self::rsa_pss_from_params(
                    params.hashing_algorithm,
                    params.mask_generator_hashing_algorithm,
                    params.salt_length,
                    input_is_digest,
                ),
                DigitalSignatureAlgorithm::ECDSAWithSHA256 => Ok(Self::Ecdsa {
                    hashing_algorithm: HashingAlgorithm::SHA256,
                    prehashed: input_is_digest,
                }),
                DigitalSignatureAlgorithm::ECDSAWithSHA384 => Ok(Self::Ecdsa {
                    hashing_algorithm: HashingAlgorithm::SHA384,
                    prehashed: input_is_digest,
                }),
                DigitalSignatureAlgorithm::ECDSAWithSHA512 => Ok(Self::Ecdsa {
                    hashing_algorithm: HashingAlgorithm::SHA512,
                    prehashed: input_is_digest,
                }),
                other => Err(InterfaceError::InvalidRequest(format!(
                    "Unsupported digital signature algorithm for HSM signing: {other:?}"
                ))),
            };
        }

        // 2. cryptographic_algorithm alone (EdDSA)
        if let Some(eddsa) =
            Self::eddsa_from_algorithm(params.cryptographic_algorithm, input_is_digest)
        {
            return eddsa;
        }

        // Same up-front key-family guard as for an explicit `digital_signature_algorithm`
        // above: an RSA key requested with `EC`/`ECDSA` (or an EC key with `RSA`) must fail
        // with a clear KMIP error rather than an opaque PKCS#11 mechanism error from the HSM.
        let is_rsa_key = matches!(key_type, KeyType::RsaPrivateKey | KeyType::RsaPublicKey);
        let is_ec_key = matches!(key_type, KeyType::EcPrivateKey | KeyType::EcPublicKey);
        match params.cryptographic_algorithm {
            Some(algorithm @ (CryptographicAlgorithm::EC | CryptographicAlgorithm::ECDSA))
                if !is_ec_key =>
            {
                return Err(InterfaceError::InvalidRequest(format!(
                    "Cryptographic algorithm {algorithm:?} does not match the {key_type:?} key"
                )));
            }
            Some(algorithm @ CryptographicAlgorithm::RSA) if !is_rsa_key => {
                return Err(InterfaceError::InvalidRequest(format!(
                    "Cryptographic algorithm {algorithm:?} does not match the {key_type:?} key"
                )));
            }
            _ => {}
        }

        // KMIP 2.1 §4.16: a Padding Method or Hashing Algorithm without a Cryptographic
        // Algorithm applies to the key's own (RSA or ECDSA) family.
        let algorithm = params.cryptographic_algorithm.or_else(|| {
            if params.padding_method.is_none() && params.hashing_algorithm.is_none() {
                return None;
            }
            if is_rsa_key {
                Some(CryptographicAlgorithm::RSA)
            } else if is_ec_key
                && !matches!(curve, Some(crate::EcCurve::Ed25519 | crate::EcCurve::Ed448))
            {
                Some(CryptographicAlgorithm::EC)
            } else {
                None
            }
        });

        // 3. cryptographic_algorithm + hashing_algorithm (EC/ECDSA)
        if matches!(
            algorithm,
            Some(CryptographicAlgorithm::EC | CryptographicAlgorithm::ECDSA)
        ) {
            return match params.hashing_algorithm {
                Some(HashingAlgorithm::SHA256) | None => Ok(Self::Ecdsa {
                    hashing_algorithm: HashingAlgorithm::SHA256,
                    prehashed: input_is_digest,
                }),
                Some(HashingAlgorithm::SHA384) => Ok(Self::Ecdsa {
                    hashing_algorithm: HashingAlgorithm::SHA384,
                    prehashed: input_is_digest,
                }),
                Some(HashingAlgorithm::SHA512) => Ok(Self::Ecdsa {
                    hashing_algorithm: HashingAlgorithm::SHA512,
                    prehashed: input_is_digest,
                }),
                Some(other) => Err(InterfaceError::InvalidRequest(format!(
                    "Unsupported hashing algorithm for ECDSA signing: {other:?}"
                ))),
            };
        }

        // 2. cryptographic_algorithm + padding_method + hashing_algorithm
        if algorithm == Some(CryptographicAlgorithm::RSA) {
            if params.padding_method == Some(PaddingMethod::PSS) {
                return Self::rsa_pss_from_params(
                    params.hashing_algorithm,
                    params.mask_generator_hashing_algorithm,
                    params.salt_length,
                    input_is_digest,
                );
            }
            return match params.hashing_algorithm {
                Some(HashingAlgorithm::SHA1) => {
                    Self::rsa_pkcs1_from_hash(HashingAlgorithm::SHA1, input_is_digest)
                }
                Some(HashingAlgorithm::SHA256) => {
                    Self::rsa_pkcs1_from_hash(HashingAlgorithm::SHA256, input_is_digest)
                }
                None => Self::rsa_pkcs1_from_hash(
                    Self::default_rsa_hash(input_is_digest, input_len),
                    input_is_digest,
                ),
                Some(HashingAlgorithm::SHA384) => {
                    Self::rsa_pkcs1_from_hash(HashingAlgorithm::SHA384, input_is_digest)
                }
                Some(HashingAlgorithm::SHA512) => {
                    Self::rsa_pkcs1_from_hash(HashingAlgorithm::SHA512, input_is_digest)
                }
                Some(other) => Err(InterfaceError::InvalidRequest(format!(
                    "Unsupported hashing algorithm for RSA signing: {other:?}"
                ))),
            };
        }

        Self::default_for_key(key_type, curve, input_is_digest, input_len)
    }

    /// `EdDSA` is selected by `cryptographic_algorithm` alone: KMIP has no
    /// `DigitalSignatureAlgorithm` variant for Ed25519/Ed448, and `EdDSA` never takes a separate
    /// hashing algorithm or padding method.
    fn eddsa_from_algorithm(
        algorithm: Option<CryptographicAlgorithm>,
        input_is_digest: bool,
    ) -> Option<Result<Self, InterfaceError>> {
        let (name, eddsa) = match algorithm? {
            CryptographicAlgorithm::Ed25519 => ("Ed25519", Self::Ed25519),
            CryptographicAlgorithm::Ed448 => ("Ed448", Self::Ed448),
            _ => return None,
        };
        Some(if input_is_digest {
            Err(InterfaceError::InvalidRequest(format!(
                "{name} does not support KMIP digested_data signing via CKM_EDDSA"
            )))
        } else {
            Ok(eddsa)
        })
    }

    fn default_for_key(
        key_type: KeyType,
        curve: Option<crate::EcCurve>,
        input_is_digest: bool,
        input_len: usize,
    ) -> Result<Self, InterfaceError> {
        match key_type {
            // Both the private key (signing) and the public key (verification) use the same
            // default mechanism selection: `signature_verify` has no `input_is_digest`
            // parameter of its own, so this also covers the `SignatureVerify` KMIP operation
            // delegating to a public/private key with no explicit algorithm requested.
            KeyType::RsaPrivateKey | KeyType::RsaPublicKey => Self::rsa_pkcs1_from_hash(
                Self::default_rsa_hash(input_is_digest, input_len),
                input_is_digest,
            ),
            KeyType::EcPrivateKey | KeyType::EcPublicKey => match curve {
                Some(crate::EcCurve::P384) => Ok(Self::Ecdsa {
                    hashing_algorithm: HashingAlgorithm::SHA384,
                    prehashed: input_is_digest,
                }),
                Some(crate::EcCurve::P521) => Ok(Self::Ecdsa {
                    hashing_algorithm: HashingAlgorithm::SHA512,
                    prehashed: input_is_digest,
                }),
                Some(crate::EcCurve::Ed25519) => {
                    if input_is_digest {
                        Err(InterfaceError::InvalidRequest(
                            "Ed25519 does not support KMIP digested_data signing via CKM_EDDSA"
                                .to_owned(),
                        ))
                    } else {
                        Ok(Self::Ed25519)
                    }
                }
                Some(crate::EcCurve::Ed448) => {
                    if input_is_digest {
                        Err(InterfaceError::InvalidRequest(
                            "Ed448 does not support KMIP digested_data signing via CKM_EDDSA"
                                .to_owned(),
                        ))
                    } else {
                        Ok(Self::Ed448)
                    }
                }
                #[cfg(feature = "non-fips")]
                Some(crate::EcCurve::X25519) => Err(InterfaceError::InvalidRequest(
                    "X25519 keys support key agreement, not signing".to_owned(),
                )),
                #[cfg(feature = "non-fips")]
                Some(crate::EcCurve::Secp256k1) => Ok(Self::Ecdsa {
                    hashing_algorithm: HashingAlgorithm::SHA256,
                    prehashed: input_is_digest,
                }),
                #[cfg(feature = "non-fips")]
                Some(crate::EcCurve::Secp192k1) => Ok(Self::Ecdsa {
                    hashing_algorithm: HashingAlgorithm::SHA256,
                    prehashed: input_is_digest,
                }),
                Some(crate::EcCurve::P224 | crate::EcCurve::P256) | None => Ok(Self::Ecdsa {
                    hashing_algorithm: HashingAlgorithm::SHA256,
                    prehashed: input_is_digest,
                }),
            },
            other @ KeyType::AesKey => Err(InterfaceError::InvalidRequest(format!(
                "Unsupported key type for HSM sign/verify: {other:?}"
            ))),
            // resolved by `hss_signing_algorithm` before the defaults
            #[cfg(feature = "non-fips")]
            KeyType::HssPrivateKey | KeyType::HssPublicKey => Ok(Self::Hss),
        }
    }

    /// Default hash for RSA PKCS#1 v1.5 when the request does not name one.
    ///
    /// The digest length is only meaningful when the caller supplied a digest
    /// (`digested_data`): for a raw message the length says nothing about the hash, so the
    /// default is always SHA-256 (the software RSA signing default). Inferring from a raw
    /// message length would silently pick SHA-1 for a 20-byte message, or SHA-384/SHA-512 for
    /// a 48/64-byte one, producing signatures no default-configured verifier accepts.
    const fn default_rsa_hash(input_is_digest: bool, input_len: usize) -> HashingAlgorithm {
        if input_is_digest && let Some(hash) = Self::infer_hash_from_digest_len(input_len) {
            return hash;
        }
        HashingAlgorithm::SHA256
    }

    /// FIPS: SHA-1 RSA signatures are not approved (SP 800-131A). Checked for both the
    /// hashing mechanism (`CKM_SHA1_RSA_PKCS`) and the pre-hashed `DigestInfo` variant, so a
    /// 20-byte `digested_data` cannot bypass the gate by going through raw `CKM_RSA_PKCS`.
    /// Non-FIPS: every hash `rsa_pkcs1_from_hash` otherwise supports is allowed.
    fn check_rsa_signature_hash_allowed(
        hashing_algorithm: HashingAlgorithm,
    ) -> Result<(), InterfaceError> {
        if !RSA_SHA1_SIGNATURES_ALLOWED && hashing_algorithm == HashingAlgorithm::SHA1 {
            return Err(InterfaceError::InvalidRequest(
                "RSA signatures with SHA-1 are unavailable in FIPS mode".to_owned(),
            ));
        }
        Ok(())
    }

    fn rsa_pkcs1_from_hash(
        hashing_algorithm: HashingAlgorithm,
        input_is_digest: bool,
    ) -> Result<Self, InterfaceError> {
        Self::check_rsa_signature_hash_allowed(hashing_algorithm)?;
        if input_is_digest {
            return match hashing_algorithm {
                HashingAlgorithm::SHA1
                | HashingAlgorithm::SHA256
                | HashingAlgorithm::SHA384
                | HashingAlgorithm::SHA512 => Ok(Self::RsaPkcsV15Digest { hashing_algorithm }),
                other => Err(InterfaceError::InvalidRequest(format!(
                    "Unsupported hashing algorithm for RSA PKCS#1 v1.5 signing: {other:?}"
                ))),
            };
        }
        match hashing_algorithm {
            HashingAlgorithm::SHA1 => Ok(Self::Sha1WithRsa),
            HashingAlgorithm::SHA256 => Ok(Self::Sha256WithRsa),
            HashingAlgorithm::SHA384 => Ok(Self::Sha384WithRsa),
            HashingAlgorithm::SHA512 => Ok(Self::Sha512WithRsa),
            other => Err(InterfaceError::InvalidRequest(format!(
                "Unsupported hashing algorithm for RSA PKCS#1 v1.5 signing: {other:?}"
            ))),
        }
    }

    const fn infer_hash_from_digest_len(input_len: usize) -> Option<HashingAlgorithm> {
        match input_len {
            20 => Some(HashingAlgorithm::SHA1),
            32 => Some(HashingAlgorithm::SHA256),
            48 => Some(HashingAlgorithm::SHA384),
            64 => Some(HashingAlgorithm::SHA512),
            _ => None,
        }
    }

    /// Resolve an RSASSA-PSS `SigningAlgorithm` variant from an optional KMIP hashing algorithm
    /// (defaulting to SHA-256, matching the software RSASSA-PSS default), an optional explicit
    /// MGF1 hash (defaulting to the signature hash when omitted), and an optional signed salt
    /// length (rejecting negative values, which are meaningless for PKCS#11's unsigned
    /// `CK_ULONG` salt-length parameter).
    fn rsa_pss_from_params(
        hashing_algorithm: Option<HashingAlgorithm>,
        mask_generator_hashing_algorithm: Option<HashingAlgorithm>,
        salt_length: Option<i32>,
        prehashed: bool,
    ) -> Result<Self, InterfaceError> {
        let salt_length = salt_length.map(u32::try_from).transpose().map_err(|_e| {
            InterfaceError::InvalidRequest(
                "RSASSA-PSS: salt_length must not be negative".to_owned(),
            )
        })?;
        let hashing_algorithm = hashing_algorithm.unwrap_or(HashingAlgorithm::SHA256);
        match hashing_algorithm {
            HashingAlgorithm::SHA384 => Ok(Self::RsaPss {
                hashing_algorithm,
                mask_generator_hashing_algorithm: mask_generator_hashing_algorithm
                    .unwrap_or(HashingAlgorithm::SHA384),
                salt_length,
                prehashed,
            }),
            HashingAlgorithm::SHA512 => Ok(Self::RsaPss {
                hashing_algorithm,
                mask_generator_hashing_algorithm: mask_generator_hashing_algorithm
                    .unwrap_or(HashingAlgorithm::SHA512),
                salt_length,
                prehashed,
            }),
            HashingAlgorithm::SHA256 => Ok(Self::RsaPss {
                hashing_algorithm,
                mask_generator_hashing_algorithm: mask_generator_hashing_algorithm
                    .unwrap_or(HashingAlgorithm::SHA256),
                salt_length,
                prehashed,
            }),
            other => Err(InterfaceError::InvalidRequest(format!(
                "Unsupported hashing algorithm for RSASSA-PSS signing: {other:?}"
            ))),
        }
    }
}

/// MAC algorithms supported by the crypto oracle / HSM.
///
/// HMAC variants map to the PKCS#11 HMAC mechanisms (e.g. `CKM_SHA256_HMAC`);
/// `AesCmac` to `CKM_AES_CMAC` (NIST SP 800-38B) and `AesGmac` to `CKM_AES_GMAC`
/// (NIST SP 800-38D).
///
/// A GMAC `MAC Data` is always `IV (12 bytes) || tag (16 bytes)`: a GMAC nonce must never repeat
/// under one key, so the implementation generates the IV itself when computing and reads it back
/// when verifying. Unlike the software path, an HSM key cannot take a caller-chosen IV: the KMIP
/// `MAC` `IVCounterNonce` extension is refused before the oracle is called.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MacAlgorithm {
    HmacSha1,
    HmacSha224,
    HmacSha256,
    HmacSha384,
    HmacSha512,
    HmacSha3224,
    HmacSha3256,
    HmacSha3384,
    HmacSha3512,
    AesCmac,
    AesGmac,
}

impl MacAlgorithm {
    /// Derive a `MacAlgorithm` from KMIP `CryptographicParameters`.
    ///
    /// `BlockCipherMode::CMAC` selects AES-CMAC and `BlockCipherMode::GCM` AES-GMAC; otherwise
    /// the HMAC hash is taken from `hashing_algorithm`.
    ///
    /// Unlike `SigningAlgorithm::from_kmip`, there is no stored-key fallback: an HSM-resident
    /// symmetric key carries no registered hash size, so the caller must supply
    /// `hashing_algorithm` explicitly (matching the existing software-MAC requirement, which
    /// also errors with "Hashing algorithm is required" when parameters are absent).
    ///
    /// No FIPS-mode restriction is applied here: NIST SP 800-131A Rev. 2 Table 7 marks
    /// HMAC-SHA-1 and HMAC-SHA-224 as "Acceptable" for MAC use.
    ///
    /// # Errors
    /// Returns `InterfaceError::InvalidRequest` if the block cipher mode is not CMAC/GCM and the
    /// hashing algorithm is missing or is not a supported HMAC hash.
    pub fn from_kmip(params: Option<&CryptographicParameters>) -> Result<Self, InterfaceError> {
        match params.and_then(|p| p.block_cipher_mode) {
            Some(BlockCipherMode::CMAC) => return Ok(Self::AesCmac),
            Some(BlockCipherMode::GCM) => return Ok(Self::AesGmac),
            _ => {}
        }
        let hashing_algorithm = params.and_then(|p| p.hashing_algorithm).ok_or_else(|| {
            InterfaceError::InvalidRequest("Hashing algorithm is required".to_owned())
        })?;
        match hashing_algorithm {
            HashingAlgorithm::SHA1 => Ok(Self::HmacSha1),
            HashingAlgorithm::SHA224 => Ok(Self::HmacSha224),
            HashingAlgorithm::SHA256 => Ok(Self::HmacSha256),
            HashingAlgorithm::SHA384 => Ok(Self::HmacSha384),
            HashingAlgorithm::SHA512 => Ok(Self::HmacSha512),
            HashingAlgorithm::SHA3224 => Ok(Self::HmacSha3224),
            HashingAlgorithm::SHA3256 => Ok(Self::HmacSha3256),
            HashingAlgorithm::SHA3384 => Ok(Self::HmacSha3384),
            HashingAlgorithm::SHA3512 => Ok(Self::HmacSha3512),
            other => Err(InterfaceError::InvalidRequest(format!(
                "Unsupported hashing algorithm for HMAC: {other:?}"
            ))),
        }
    }
}

#[derive(Debug, Default)]
pub struct EncryptedContent {
    pub ciphertext: Vec<u8>,
    pub iv: Option<Vec<u8>>,
    pub tag: Option<Vec<u8>>,
    /// Algorithm the oracle actually used; set by `CryptoOracle` implementations
    pub cryptographic_algorithm: Option<CryptoAlgorithm>,
}

/// Request to re-derive an ECDH-wrapped value inside the HSM and return it wrapped under a second
/// ECDH-derived key: see [`CryptoOracle::rewrap_under_ecdh`].
#[derive(Debug, Clone, Copy)]
pub struct EcdhRewrap<'a> {
    /// Uncompressed SEC1 point `e_pk` of the wrap-time ephemeral P-384 key, stored with the object.
    pub encapsulated_point: &'a [u8],
    /// `SharedInfo` of the X9.63 SHA-256 KDF that derives the wrapping value from `encapsulated_point`.
    pub encapsulation_info: &'a [u8],
    /// Uncompressed SEC1 point of the requester's ephemeral P-384 key for this unwrap.
    pub peer_point: &'a [u8],
    /// `SharedInfo` of the KDF deriving the key that wraps the value on its way back (a fixed
    /// 32-byte hash: HSMs may cap the `SharedInfo` length).
    pub shared_info: &'a [u8],
}

/// Request to recover a value RSA-OAEP wrapped under an HSM private key and return it wrapped
/// under an ECDH-derived key: see [`CryptoOracle::rewrap_rsa_oaep_under_ecdh`].
#[derive(Debug, Clone, Copy)]
pub struct RsaOaepRewrap<'a> {
    /// RSA-OAEP block, e.g. a JWE `encrypted_key`.
    pub wrapped: &'a [u8],
    /// `true`: OAEP with SHA-256 and MGF1-SHA-256; `false`: SHA-1 and MGF1-SHA-1.
    pub oaep_sha256: bool,
    /// Uncompressed SEC1 point of the requester's ephemeral P-384 key.
    pub peer_point: &'a [u8],
    /// `SharedInfo` of the ANSI X9.63 SHA-256 KDF (a fixed 32-byte hash).
    pub shared_info: &'a [u8],
}

/// NIST SP 800-108r1 counter-mode derivation request, see [`CryptoOracle::derive_and_wrap`].
///
/// The PRF is CMAC-AES. The KDF input is `[i]_32 || label || 0x00 || [counter]_32 || [L]_32`
/// (`i` is the KDF's own iteration counter, `L` is `length_in_bits`).
#[derive(Debug, Clone, Copy)]
pub struct Sp800108Derivation<'a> {
    /// Operator label: at most 64 bytes, without a `0x00` byte.
    pub label: &'a [u8],
    /// Operator counter, in the KDF `Context`.
    pub counter: u32,
    /// Length in bits of the derived key (128 or 256).
    pub length_in_bits: usize,
}

#[async_trait]
pub trait CryptoOracle: Send + Sync {
    /// Encrypt data
    /// # Arguments
    /// * `uid` - the ID of the key to use for encryption.
    /// * `data` - the data to encrypt.
    /// * `cryptographic_algorithm` - the cryptographic algorithm to use for encryption.
    /// * `authenticated_encryption_additional_data` - the additional data to use for authenticated encryption.
    /// * `iv_counter_nonce` - caller-supplied IV or nonce, when required by the protocol.
    /// # Returns
    /// * `Vec<u8>` - the encrypted data
    async fn encrypt(
        &self,
        uid: &str,
        data: &[u8],
        cryptographic_algorithm: Option<CryptoAlgorithm>,
        authenticated_encryption_additional_data: Option<&[u8]>,
        iv_counter_nonce: Option<&[u8]>,
    ) -> InterfaceResult<EncryptedContent>;

    /// Decrypt data
    /// # Arguments
    /// * `uid` - the ID of the key to use for decryption.
    /// * `data` - the data to decrypt.
    /// * `cryptographic_algorithm` - the cryptographic algorithm to use for decryption.
    /// * `authenticated_encryption_additional_data` - the additional data to use for authenticated decryption.
    /// # Returns
    /// * `Vec<u8>` - the decrypted data
    async fn decrypt(
        &self,
        uid: &str,
        data: &[u8],
        cryptographic_algorithm: Option<CryptoAlgorithm>,
        authenticated_encryption_additional_data: Option<&[u8]>,
    ) -> InterfaceResult<Zeroizing<Vec<u8>>>;

    /// Allow or forbid AES-KW/KWP through `C_WrapKey`/`C_UnwrapKey` on key `uid`
    /// (`CKA_WRAP`/`CKA_UNWRAP` on HSMs).
    async fn set_key_wrap(&self, _uid: &str, _enabled: bool) -> InterfaceResult<()> {
        Err(InterfaceError::Default(
            "setting key wrap attributes is not supported".to_owned(),
        ))
    }

    /// `C_WrapKey` of the key `uid` under the key `wrapping_key_id` with the mechanism `algorithm`:
    /// the wrapped key never leaves the HSM in clear. `wrapping_key_id` is either an HSM UID of
    /// this oracle on the same slot as `uid`, or a KMS UID that the HSM holds as a trusted copy
    /// (`CKA_ID` or `CKA_LABEL`). A wrapping key absent from the slot of `uid` gives
    /// [`InterfaceError::ItemNotFound`].
    async fn wrap_key(
        &self,
        _uid: &str,
        _wrapping_key_id: &str,
        _algorithm: KeyWrapAlgorithm,
    ) -> InterfaceResult<Vec<u8>> {
        Err(InterfaceError::Default(
            "wrapping a key with C_WrapKey is not supported".to_owned(),
        ))
    }

    /// Derive inside the HSM the AES-256 value `T_s` from the EC private key `ec_uid` and
    /// `request.encapsulated_point` (ECDH, ANSI X9.63 SHA-256 KDF over
    /// `request.encapsulation_info`), derive a second AES-256 key from `ec_uid` and
    /// `request.peer_point` (same KDF over `request.shared_info`), and return `T_s` AES-KW
    /// (RFC 3394) wrapped under it with `C_WrapKey`. `T_s` never leaves the HSM in clear: only the
    /// holder of the ephemeral private key behind `request.peer_point` re-derives the wrapping key.
    async fn rewrap_under_ecdh(
        &self,
        _ec_uid: &str,
        _request: EcdhRewrap<'_>,
    ) -> InterfaceResult<Vec<u8>> {
        Err(InterfaceError::Default(
            "re-wrapping under an ECDH key is not supported".to_owned(),
        ))
    }

    /// `C_UnwrapKey` (RSA-OAEP) of `request.wrapped` under the private key `rsa_uid` into an HSM
    /// session AES key, then `C_WrapKey` (`CKM_AES_KEY_WRAP`, RFC 3394) of it under the AES-256 key
    /// derived by ECDH between the EC private key `ec_uid` (same slot) and `request.peer_point`
    /// (X9.63 SHA-256 KDF over `request.shared_info`). The value never leaves the HSM in clear.
    async fn rewrap_rsa_oaep_under_ecdh(
        &self,
        _rsa_uid: &str,
        _ec_uid: &str,
        _request: RsaOaepRewrap<'_>,
    ) -> InterfaceResult<Vec<u8>> {
        Err(InterfaceError::Default(
            "re-wrapping an RSA-OAEP block under an ECDH key is not supported".to_owned(),
        ))
    }

    /// Whether this oracle's HSMs store `CKA_DERIVE_TEMPLATE`/`CKA_UNWRAP_TEMPLATE`, which
    /// `hsm-bound` key distribution requires.
    fn supports_key_templates(&self) -> bool {
        false
    }

    /// Whether `uid` is an HSM key with a non-empty `CKA_UNWRAP_TEMPLATE`, i.e. a distribution
    /// KEK profile (see [`HSM::check_distribution_kek`](crate::HSM::check_distribution_kek)).
    /// The KMS never opens a plaintext under such a key: it only wraps and unwraps inside the
    /// HSM. A read failure is an error, so callers fail closed.
    async fn is_distribution_kek(&self, _uid: &str) -> InterfaceResult<bool> {
        Ok(false)
    }

    /// Derive inside the HSM with NIST SP 800-108r1 counter mode (`CKM_SP800_108_COUNTER_KDF`,
    /// PRF `CKM_AES_CMAC`) from the master key `base_uid` a sensitive session key, wrap it
    /// (`CKM_AES_KEY_WRAP_KWP`) under the distribution KEK `wrapping_uid` (same slot), destroy the
    /// session key on every path, and return the wrapped bytes. The derived key never leaves the
    /// HSM in clear.
    ///
    /// Fails if the slot lacks the mechanism or `base_uid` is not a derive-capable AES key.
    async fn derive_and_wrap(
        &self,
        _base_uid: &str,
        _wrapping_uid: &str,
        _derivation: Sp800108Derivation<'_>,
    ) -> InterfaceResult<Vec<u8>> {
        Err(InterfaceError::NotSupported(
            "NIST SP 800-108 derivation inside the HSM is not supported".to_owned(),
        ))
    }

    /// `C_UnwrapKey` (`CKM_AES_KEY_WRAP_KWP`) of `wrapped` under the distribution KEK
    /// `unwrapping_uid` into the new token object `uid` (same slot): AES, `CKA_SENSITIVE=TRUE`,
    /// `CKA_EXTRACTABLE=FALSE` always, usage flags from `usage`, `tags` persisted in the label.
    /// The plaintext never reaches the KMS.
    async fn unwrap_key(
        &self,
        _uid: &str,
        _unwrapping_uid: &str,
        _wrapped: &[u8],
        _usage: KeyUsageFlags,
        _tags: &HashSet<String>,
    ) -> InterfaceResult<()> {
        Err(InterfaceError::NotSupported(
            "importing a wrapped key into the HSM is not supported".to_owned(),
        ))
    }

    /// Get the key type
    /// On HSMs, this should be a single call to the HSM.
    /// # Arguments
    /// * `uid` - the ID of the key
    /// # Returns
    /// * `KeyType` - the type of the key
    async fn get_key_type(&self, uid: &str) -> InterfaceResult<Option<KeyType>>;

    /// Get the metadata of a key
    /// On HSMs, this should be a double call to the HSM.
    /// # Arguments
    /// * `uid` - the ID of the key
    /// # Returns
    /// * `KeyMetadata` - the metadata of the key
    async fn get_key_metadata(&self, uid: &str) -> InterfaceResult<Option<KeyMetadata>>;

    /// Sign data using the key identified by `uid`.
    ///
    /// # Arguments
    /// * `uid` - the ID of the private key to use for signing
    /// * `data` - the data (or pre-digested data) to sign
    /// * `cryptographic_parameters` - optional cryptographic parameters (algorithm, padding, …)
    /// # Returns
    /// * `InterfaceResult<Vec<u8>>` - the raw signature bytes
    async fn sign(
        &self,
        uid: &str,
        data: &[u8],
        cryptographic_parameters: Option<&CryptographicParameters>,
        input_is_digest: bool,
    ) -> InterfaceResult<Vec<u8>>;

    /// Verify a signature using the key identified by `uid`.
    ///
    /// # Arguments
    /// * `uid` - the ID of the public key to use for verification
    /// * `data` - the data that was signed
    /// * `signature` - the signature to verify
    /// * `cryptographic_parameters` - optional cryptographic parameters (algorithm, padding, …)
    /// * `input_is_digest` - whether `data` is already a message digest.
    /// # Returns
    /// * `InterfaceResult<bool>` - `true` if the signature is valid
    async fn signature_verify(
        &self,
        uid: &str,
        data: &[u8],
        signature: &[u8],
        cryptographic_parameters: Option<&CryptographicParameters>,
        input_is_digest: bool,
    ) -> InterfaceResult<bool>;

    /// Compute a MAC (Message Authentication Code) using the key identified by `uid`.
    ///
    /// # Arguments
    /// * `uid` - the ID of the key to use for MAC computation
    /// * `data` - the data to authenticate
    /// * `cryptographic_parameters` - optional cryptographic parameters (algorithm, …)
    /// # Returns
    /// * `InterfaceResult<Vec<u8>>` - the MAC bytes
    async fn mac(
        &self,
        uid: &str,
        data: &[u8],
        cryptographic_parameters: Option<&CryptographicParameters>,
    ) -> InterfaceResult<Vec<u8>>;

    /// Verify a MAC using the key identified by `uid`.
    ///
    /// # Arguments
    /// * `uid` - the ID of the key to use for MAC verification
    /// * `data` - the data that was authenticated
    /// * `mac_data` - the MAC to verify
    /// * `cryptographic_parameters` - optional cryptographic parameters (algorithm, …)
    /// # Returns
    /// * `InterfaceResult<bool>` - `true` if the MAC is valid
    async fn mac_verify(
        &self,
        uid: &str,
        data: &[u8],
        mac_data: &[u8],
        cryptographic_parameters: Option<&CryptographicParameters>,
    ) -> InterfaceResult<bool>;
}

#[cfg(test)]
mod tests {

    use super::*;

    #[test]
    fn crypto_algorithm_to_kmip_round_trip() {
        for a in [
            CryptoAlgorithm::AesCbc,
            CryptoAlgorithm::AesGcm,
            CryptoAlgorithm::AesKeyWrap,
            CryptoAlgorithm::AesKeyWrapPad,
            CryptoAlgorithm::RsaPkcsV15,
            CryptoAlgorithm::RsaOaepSha256,
            CryptoAlgorithm::RsaOaepSha1,
        ] {
            let round_trip = CryptoAlgorithm::from_kmip(&a.to_kmip()).expect("from_kmip");
            assert_eq!(round_trip, Some(a));
        }
    }

    #[test]
    fn key_wrap_algorithm_resolves_the_requested_mechanism() {
        for (algorithm, key_type) in [
            (KeyWrapAlgorithm::RsaOaepSha1, KeyType::RsaPublicKey),
            (KeyWrapAlgorithm::RsaOaepSha256, KeyType::RsaPublicKey),
            (KeyWrapAlgorithm::RsaAesKeyWrapSha1, KeyType::RsaPublicKey),
            (KeyWrapAlgorithm::RsaAesKeyWrapSha256, KeyType::RsaPublicKey),
            (KeyWrapAlgorithm::AesKeyWrap, KeyType::AesKey),
            (KeyWrapAlgorithm::AesKeyWrapPad, KeyType::AesKey),
        ] {
            let params = algorithm.to_kmip();
            assert_eq!(
                KeyWrapAlgorithm::resolve(Some(&params), &key_type).expect("resolve"),
                algorithm
            );
        }
        // defaults
        assert_eq!(
            KeyWrapAlgorithm::resolve(None, &KeyType::RsaPublicKey).expect("resolve"),
            KeyWrapAlgorithm::RsaOaepSha256
        );
        assert_eq!(
            KeyWrapAlgorithm::resolve(None, &KeyType::AesKey).expect("resolve"),
            KeyWrapAlgorithm::AesKeyWrapPad
        );
        // refusals
        let sha384 = CryptographicParameters {
            hashing_algorithm: Some(HashingAlgorithm::SHA384),
            ..CryptographicParameters::default()
        };
        let aes_on_rsa = CryptographicParameters {
            cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
            ..CryptographicParameters::default()
        };
        let rsa_on_aes = CryptographicParameters {
            cryptographic_algorithm: Some(CryptographicAlgorithm::RSA),
            ..CryptographicParameters::default()
        };
        let gcm = CryptographicParameters {
            block_cipher_mode: Some(BlockCipherMode::GCM),
            ..CryptographicParameters::default()
        };
        assert!(matches!(
            KeyWrapAlgorithm::resolve(Some(&sha384), &KeyType::RsaPublicKey),
            Err(InterfaceError::InvalidRequest(_))
        ));
        assert!(matches!(
            KeyWrapAlgorithm::resolve(Some(&aes_on_rsa), &KeyType::RsaPublicKey),
            Err(InterfaceError::InvalidRequest(_))
        ));
        assert!(matches!(
            KeyWrapAlgorithm::resolve(Some(&rsa_on_aes), &KeyType::AesKey),
            Err(InterfaceError::InvalidRequest(_))
        ));
        assert!(matches!(
            KeyWrapAlgorithm::resolve(Some(&gcm), &KeyType::AesKey),
            Err(InterfaceError::InvalidRequest(_))
        ));
        assert!(matches!(
            KeyWrapAlgorithm::resolve(None, &KeyType::RsaPrivateKey),
            Err(InterfaceError::InvalidRequest(_))
        ));
    }

    fn params_with(
        digital_signature_algorithm: Option<DigitalSignatureAlgorithm>,
        cryptographic_algorithm: Option<CryptographicAlgorithm>,
        hashing_algorithm: Option<HashingAlgorithm>,
        padding_method: Option<PaddingMethod>,
        salt_length: Option<i32>,
    ) -> CryptographicParameters {
        CryptographicParameters {
            digital_signature_algorithm,
            cryptographic_algorithm,
            hashing_algorithm,
            padding_method,
            salt_length,
            ..Default::default()
        }
    }

    /// HSS/LMS signs the message itself: Digested Data, another algorithm or a Digital
    /// Signature Algorithm is an `InvalidRequest` (KMIP `Invalid_Field` on Sign).
    #[cfg(feature = "non-fips")]
    #[test]
    fn from_kmip_hss_is_pure_and_refuses_digests() {
        for key_type in [KeyType::HssPrivateKey, KeyType::HssPublicKey] {
            let hss = params_with(
                None,
                Some(CryptographicAlgorithm::HSS_LMS),
                None,
                None,
                None,
            );
            for params in [None, Some(&hss)] {
                assert_eq!(
                    SigningAlgorithm::from_kmip(params, key_type.clone(), None, false, 3)
                        .expect("HSS resolves"),
                    SigningAlgorithm::Hss
                );
                assert!(matches!(
                    SigningAlgorithm::from_kmip(params, key_type.clone(), None, true, 32),
                    Err(InterfaceError::InvalidRequest(_))
                ));
            }
            let ecdsa = params_with(None, Some(CryptographicAlgorithm::ECDSA), None, None, None);
            let dsa = params_with(
                Some(DigitalSignatureAlgorithm::SHA256WithRSAEncryption),
                None,
                None,
                None,
                None,
            );
            for params in [&ecdsa, &dsa] {
                assert!(matches!(
                    SigningAlgorithm::from_kmip(Some(params), key_type.clone(), None, false, 3),
                    Err(InterfaceError::InvalidRequest(_))
                ));
            }
        }
    }

    #[test]
    fn from_kmip_none_defaults_to_sha256_with_rsa() {
        assert_eq!(
            SigningAlgorithm::from_kmip(None, KeyType::RsaPrivateKey, None, false, 0)
                .expect("should resolve"),
            SigningAlgorithm::Sha256WithRsa
        );
    }

    #[test]
    fn from_kmip_none_defaults_to_curve_appropriate_ecdsa() {
        assert_eq!(
            SigningAlgorithm::from_kmip(
                None,
                KeyType::EcPrivateKey,
                Some(crate::EcCurve::P384),
                true,
                48,
            )
            .expect("should resolve"),
            SigningAlgorithm::Ecdsa {
                hashing_algorithm: HashingAlgorithm::SHA384,
                prehashed: true,
            }
        );
    }

    #[test]
    fn from_kmip_explicit_rsassa_pss_resolves_hash_and_defaults_salt_to_none() {
        for (hash, expected) in [
            (
                HashingAlgorithm::SHA256,
                SigningAlgorithm::RsaPss {
                    hashing_algorithm: HashingAlgorithm::SHA256,
                    mask_generator_hashing_algorithm: HashingAlgorithm::SHA256,
                    salt_length: None,
                    prehashed: false,
                },
            ),
            (
                HashingAlgorithm::SHA384,
                SigningAlgorithm::RsaPss {
                    hashing_algorithm: HashingAlgorithm::SHA384,
                    mask_generator_hashing_algorithm: HashingAlgorithm::SHA384,
                    salt_length: None,
                    prehashed: false,
                },
            ),
            (
                HashingAlgorithm::SHA512,
                SigningAlgorithm::RsaPss {
                    hashing_algorithm: HashingAlgorithm::SHA512,
                    mask_generator_hashing_algorithm: HashingAlgorithm::SHA512,
                    salt_length: None,
                    prehashed: false,
                },
            ),
        ] {
            let params = params_with(
                Some(DigitalSignatureAlgorithm::RSASSAPSS),
                None,
                Some(hash),
                None,
                None,
            );
            assert_eq!(
                SigningAlgorithm::from_kmip(Some(&params), KeyType::RsaPrivateKey, None, false, 0,)
                    .expect("should resolve"),
                expected,
                "hash: {hash:?}"
            );
        }
    }

    #[test]
    fn from_kmip_rsassa_pss_no_hash_defaults_to_sha256() {
        let params = params_with(
            Some(DigitalSignatureAlgorithm::RSASSAPSS),
            None,
            None,
            None,
            None,
        );
        assert_eq!(
            SigningAlgorithm::from_kmip(Some(&params), KeyType::RsaPrivateKey, None, false, 0)
                .expect("should resolve"),
            SigningAlgorithm::RsaPss {
                hashing_algorithm: HashingAlgorithm::SHA256,
                mask_generator_hashing_algorithm: HashingAlgorithm::SHA256,
                salt_length: None,
                prehashed: false,
            }
        );
    }

    #[test]
    fn from_kmip_rsassa_pss_honors_explicit_salt_length() {
        let params = params_with(
            Some(DigitalSignatureAlgorithm::RSASSAPSS),
            None,
            Some(HashingAlgorithm::SHA256),
            None,
            Some(0),
        );
        assert_eq!(
            SigningAlgorithm::from_kmip(Some(&params), KeyType::RsaPrivateKey, None, true, 32)
                .expect("should resolve"),
            SigningAlgorithm::RsaPss {
                hashing_algorithm: HashingAlgorithm::SHA256,
                mask_generator_hashing_algorithm: HashingAlgorithm::SHA256,
                salt_length: Some(0),
                prehashed: true,
            }
        );
    }

    #[test]
    fn from_kmip_rsassa_pss_honors_explicit_mgf_hash() {
        let mut params = params_with(
            Some(DigitalSignatureAlgorithm::RSASSAPSS),
            None,
            Some(HashingAlgorithm::SHA256),
            None,
            None,
        );
        params.mask_generator_hashing_algorithm = Some(HashingAlgorithm::SHA384);
        assert_eq!(
            SigningAlgorithm::from_kmip(Some(&params), KeyType::RsaPrivateKey, None, true, 32)
                .expect("should resolve"),
            SigningAlgorithm::RsaPss {
                hashing_algorithm: HashingAlgorithm::SHA256,
                mask_generator_hashing_algorithm: HashingAlgorithm::SHA384,
                salt_length: None,
                prehashed: true,
            }
        );
    }

    #[test]
    fn from_kmip_rsassa_pss_rejects_negative_salt_length() {
        let params = params_with(
            Some(DigitalSignatureAlgorithm::RSASSAPSS),
            None,
            Some(HashingAlgorithm::SHA256),
            None,
            Some(-1),
        );
        let err =
            SigningAlgorithm::from_kmip(Some(&params), KeyType::RsaPrivateKey, None, false, 0)
                .expect_err("must reject");
        assert!(matches!(err, InterfaceError::InvalidRequest(_)));
    }

    #[test]
    fn from_kmip_rsassa_pss_rejects_unsupported_hash() {
        let params = params_with(
            Some(DigitalSignatureAlgorithm::RSASSAPSS),
            None,
            Some(HashingAlgorithm::SHA1),
            None,
            None,
        );
        let err =
            SigningAlgorithm::from_kmip(Some(&params), KeyType::RsaPrivateKey, None, false, 0)
                .expect_err("must reject");
        assert!(matches!(err, InterfaceError::InvalidRequest(_)));
    }

    #[test]
    fn from_kmip_rsa_padding_method_pss_resolves_pss_variant() {
        let params = params_with(
            None,
            Some(CryptographicAlgorithm::RSA),
            Some(HashingAlgorithm::SHA384),
            Some(PaddingMethod::PSS),
            None,
        );
        assert_eq!(
            SigningAlgorithm::from_kmip(Some(&params), KeyType::RsaPrivateKey, None, false, 0)
                .expect("should resolve"),
            SigningAlgorithm::RsaPss {
                hashing_algorithm: HashingAlgorithm::SHA384,
                mask_generator_hashing_algorithm: HashingAlgorithm::SHA384,
                salt_length: None,
                prehashed: false,
            }
        );
    }

    /// KMIP 2.1 §4.16: Padding Method / Hashing Algorithm without a Cryptographic Algorithm
    /// apply to the key's own family.
    #[test]
    fn from_kmip_padding_or_hash_without_algorithm_uses_the_key_family() {
        let pss = params_with(None, None, None, Some(PaddingMethod::PSS), None);
        assert_eq!(
            SigningAlgorithm::from_kmip(Some(&pss), KeyType::RsaPrivateKey, None, false, 0)
                .expect("should resolve"),
            SigningAlgorithm::RsaPss {
                hashing_algorithm: HashingAlgorithm::SHA256,
                mask_generator_hashing_algorithm: HashingAlgorithm::SHA256,
                salt_length: None,
                prehashed: false,
            }
        );
        let sha384 = params_with(None, None, Some(HashingAlgorithm::SHA384), None, None);
        assert_eq!(
            SigningAlgorithm::from_kmip(
                Some(&sha384),
                KeyType::EcPrivateKey,
                Some(crate::EcCurve::P256),
                false,
                0
            )
            .expect("should resolve"),
            SigningAlgorithm::Ecdsa {
                hashing_algorithm: HashingAlgorithm::SHA384,
                prehashed: false,
            }
        );
        assert_eq!(
            SigningAlgorithm::from_kmip(Some(&sha384), KeyType::RsaPrivateKey, None, false, 0)
                .expect("should resolve"),
            SigningAlgorithm::Sha384WithRsa
        );
        // SHA224WithRSAEncryption is refused, not silently signed with SHA-256.
        let sha224_rsa = params_with(
            Some(DigitalSignatureAlgorithm::SHA224WithRSAEncryption),
            None,
            None,
            None,
            None,
        );
        SigningAlgorithm::from_kmip(Some(&sha224_rsa), KeyType::RsaPrivateKey, None, false, 0)
            .unwrap_err();
    }

    #[test]
    fn from_kmip_rsa_pkcs1v15_still_resolves_as_before() {
        let params = params_with(
            None,
            Some(CryptographicAlgorithm::RSA),
            Some(HashingAlgorithm::SHA384),
            None,
            None,
        );
        assert_eq!(
            SigningAlgorithm::from_kmip(Some(&params), KeyType::RsaPrivateKey, None, false, 0)
                .expect("should resolve"),
            SigningAlgorithm::Sha384WithRsa
        );
    }

    #[test]
    fn from_kmip_prehashed_rsa_pkcs1_uses_digest_variant() {
        let params = params_with(
            Some(DigitalSignatureAlgorithm::SHA384WithRSAEncryption),
            Some(CryptographicAlgorithm::RSA),
            Some(HashingAlgorithm::SHA384),
            None,
            None,
        );
        assert_eq!(
            SigningAlgorithm::from_kmip(Some(&params), KeyType::RsaPrivateKey, None, true, 48)
                .expect("should resolve"),
            SigningAlgorithm::RsaPkcsV15Digest {
                hashing_algorithm: HashingAlgorithm::SHA384,
            }
        );
    }

    #[test]
    fn from_kmip_prehashed_ecdsa_uses_raw_ecdsa_variant() {
        let params = params_with(
            Some(DigitalSignatureAlgorithm::ECDSAWithSHA512),
            Some(CryptographicAlgorithm::EC),
            Some(HashingAlgorithm::SHA512),
            None,
            None,
        );
        assert_eq!(
            SigningAlgorithm::from_kmip(Some(&params), KeyType::EcPrivateKey, None, true, 64)
                .expect("should resolve"),
            SigningAlgorithm::Ecdsa {
                hashing_algorithm: HashingAlgorithm::SHA512,
                prehashed: true,
            }
        );
    }

    #[test]
    /// Regression test: requesting `ECDSAWithSHA256` against an RSA key must be rejected early
    /// with a friendly `InvalidRequest` error instead of silently resolving to
    /// `SigningAlgorithm::Ecdsa`, which would otherwise reach the HSM and fail with an opaque,
    /// low-level PKCS#11 return code (see PR #1169 CI failure
    /// `test_vec_hsm_resident_rsa2048_sign_ecdsa_rejected`).
    fn from_kmip_rejects_ecdsa_algorithm_for_rsa_key() {
        let params = params_with(
            Some(DigitalSignatureAlgorithm::ECDSAWithSHA256),
            Some(CryptographicAlgorithm::RSA),
            Some(HashingAlgorithm::SHA256),
            None,
            None,
        );
        let err =
            SigningAlgorithm::from_kmip(Some(&params), KeyType::RsaPrivateKey, None, false, 32)
                .expect_err("should be rejected");
        assert!(
            err.to_string()
                .contains("Unsupported digital signature algorithm for HSM signing")
        );
    }

    #[test]
    /// Symmetric regression test: requesting an RSA-family algorithm against an EC key must
    /// also be rejected early.
    fn from_kmip_rejects_rsa_algorithm_for_ec_key() {
        let params = params_with(
            Some(DigitalSignatureAlgorithm::SHA256WithRSAEncryption),
            Some(CryptographicAlgorithm::EC),
            Some(HashingAlgorithm::SHA256),
            None,
            None,
        );
        let err =
            SigningAlgorithm::from_kmip(Some(&params), KeyType::EcPrivateKey, None, false, 32)
                .expect_err("should be rejected");
        assert!(
            err.to_string()
                .contains("Unsupported digital signature algorithm for HSM signing")
        );
    }

    /// HSM-delegated `EdDSA` signing (issue #1157). `EdDSA` has no `DigitalSignatureAlgorithm`
    /// variant in KMIP 2.1: it is resolved from `CryptographicAlgorithm::Ed25519`/`Ed448` alone,
    /// with no accompanying `hashing_algorithm`/`padding_method` (unlike RSA/ECDSA above).
    #[test]
    fn from_kmip_ed25519_resolves_via_cryptographic_algorithm_alone() {
        let params = params_with(
            None,
            Some(CryptographicAlgorithm::Ed25519),
            None,
            None,
            None,
        );
        assert_eq!(
            SigningAlgorithm::from_kmip(
                Some(&params),
                KeyType::EcPrivateKey,
                Some(crate::EcCurve::Ed25519),
                false,
                0,
            )
            .expect("should resolve"),
            SigningAlgorithm::Ed25519
        );
    }

    #[test]
    fn from_kmip_ed448_resolves_via_cryptographic_algorithm_alone() {
        let params = params_with(None, Some(CryptographicAlgorithm::Ed448), None, None, None);
        assert_eq!(
            SigningAlgorithm::from_kmip(
                Some(&params),
                KeyType::EcPrivateKey,
                Some(crate::EcCurve::Ed448),
                false,
                0,
            )
            .expect("should resolve"),
            SigningAlgorithm::Ed448
        );
    }

    #[test]
    fn from_kmip_rejects_prehashed_eddsa() {
        let params = params_with(
            None,
            Some(CryptographicAlgorithm::Ed25519),
            None,
            None,
            None,
        );
        let err = SigningAlgorithm::from_kmip(
            Some(&params),
            KeyType::EcPrivateKey,
            Some(crate::EcCurve::Ed25519),
            true,
            32,
        )
        .expect_err("must reject");
        assert!(matches!(err, InterfaceError::InvalidRequest(_)));
    }

    #[test]
    fn from_kmip_none_defaults_to_eddsa_for_ed25519_keys() {
        assert_eq!(
            SigningAlgorithm::from_kmip(
                None,
                KeyType::EcPrivateKey,
                Some(crate::EcCurve::Ed25519),
                false,
                0,
            )
            .expect("should resolve"),
            SigningAlgorithm::Ed25519
        );
    }

    #[test]
    fn from_kmip_raw_message_length_never_selects_the_rsa_hash() {
        // A raw (non-digest) message of a digest-like length must still default to SHA-256:
        // the length of a message says nothing about the hash to use.
        let rsa_params = params_with(None, Some(CryptographicAlgorithm::RSA), None, None, None);
        for len in [20, 32, 48, 64] {
            for params in [None, Some(&rsa_params)] {
                assert_eq!(
                    SigningAlgorithm::from_kmip(params, KeyType::RsaPrivateKey, None, false, len)
                        .expect("should resolve"),
                    SigningAlgorithm::Sha256WithRsa,
                    "len: {len}, params: {params:?}"
                );
            }
        }
    }

    #[test]
    fn from_kmip_digest_length_selects_the_rsa_digest_info_hash() {
        for (len, hashing_algorithm) in [
            (32, HashingAlgorithm::SHA256),
            (48, HashingAlgorithm::SHA384),
            (64, HashingAlgorithm::SHA512),
        ] {
            assert_eq!(
                SigningAlgorithm::from_kmip(None, KeyType::RsaPrivateKey, None, true, len)
                    .expect("should resolve"),
                SigningAlgorithm::RsaPkcsV15Digest { hashing_algorithm },
                "len: {len}"
            );
        }
    }

    #[cfg(not(feature = "non-fips"))]
    #[test]
    fn from_kmip_fips_rejects_sha1_rsa_signatures() {
        // Pre-hashed 20-byte digest: must not bypass the FIPS gate via raw `CKM_RSA_PKCS`.
        SigningAlgorithm::from_kmip(None, KeyType::RsaPrivateKey, None, true, 20)
            .expect_err("SHA-1 digest must be rejected in FIPS mode");
        let params = params_with(
            Some(DigitalSignatureAlgorithm::SHA1WithRSAEncryption),
            None,
            None,
            None,
            None,
        );
        for input_is_digest in [false, true] {
            SigningAlgorithm::from_kmip(
                Some(&params),
                KeyType::RsaPrivateKey,
                None,
                input_is_digest,
                20,
            )
            .expect_err("SHA1WithRSAEncryption must be rejected in FIPS mode");
        }
    }

    #[cfg(feature = "non-fips")]
    #[test]
    fn from_kmip_non_fips_accepts_sha1_rsa_digest() {
        assert_eq!(
            SigningAlgorithm::from_kmip(None, KeyType::RsaPrivateKey, None, true, 20)
                .expect("should resolve"),
            SigningAlgorithm::RsaPkcsV15Digest {
                hashing_algorithm: HashingAlgorithm::SHA1,
            }
        );
    }

    #[test]
    fn from_kmip_rejects_cryptographic_algorithm_key_family_mismatch() {
        let ec_params = params_with(None, Some(CryptographicAlgorithm::ECDSA), None, None, None);
        let err =
            SigningAlgorithm::from_kmip(Some(&ec_params), KeyType::RsaPrivateKey, None, false, 0)
                .expect_err("ECDSA on an RSA key must be rejected");
        assert!(matches!(err, InterfaceError::InvalidRequest(_)));

        let rsa_params = params_with(None, Some(CryptographicAlgorithm::RSA), None, None, None);
        let err = SigningAlgorithm::from_kmip(
            Some(&rsa_params),
            KeyType::EcPublicKey,
            Some(crate::EcCurve::P256),
            false,
            0,
        )
        .expect_err("RSA on an EC key must be rejected");
        assert!(matches!(err, InterfaceError::InvalidRequest(_)));
    }

    #[test]
    fn mac_algorithm_from_kmip_selects_cmac_gmac_and_hmac() {
        let with_mode = |block_cipher_mode| CryptographicParameters {
            cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
            block_cipher_mode: Some(block_cipher_mode),
            ..Default::default()
        };
        assert_eq!(
            MacAlgorithm::from_kmip(Some(&with_mode(BlockCipherMode::CMAC))).expect("CMAC"),
            MacAlgorithm::AesCmac
        );
        assert_eq!(
            MacAlgorithm::from_kmip(Some(&with_mode(BlockCipherMode::GCM))).expect("GCM"),
            MacAlgorithm::AesGmac
        );
        let sha256 = params_with(None, None, Some(HashingAlgorithm::SHA256), None, None);
        assert_eq!(
            MacAlgorithm::from_kmip(Some(&sha256)).expect("SHA-256"),
            MacAlgorithm::HmacSha256
        );
        assert!(matches!(
            MacAlgorithm::from_kmip(None),
            Err(InterfaceError::InvalidRequest(_))
        ));
    }

    #[test]
    fn key_usage_flags_set_semantics() {
        let all = [
            KeyUsageFlags::ENCRYPT,
            KeyUsageFlags::DECRYPT,
            KeyUsageFlags::SIGN,
            KeyUsageFlags::VERIFY,
            KeyUsageFlags::WRAP,
            KeyUsageFlags::UNWRAP,
        ];
        assert!((KeyUsageFlags::ENCRYPT | KeyUsageFlags::VERIFY).contains(KeyUsageFlags::ENCRYPT));
        assert!(!(KeyUsageFlags::ENCRYPT | KeyUsageFlags::VERIFY).contains(KeyUsageFlags::DECRYPT));
        assert!(KeyUsageFlags::empty().contains(KeyUsageFlags::empty()));
        assert_eq!(KeyUsageFlags::default(), KeyUsageFlags::empty());
        let mut flags = KeyUsageFlags::empty();
        flags |= KeyUsageFlags::SIGN;
        assert_eq!(flags, KeyUsageFlags::SIGN);
        for (i, a) in all.iter().enumerate() {
            let others = all
                .iter()
                .enumerate()
                .filter(|(j, _)| j != &i)
                .fold(KeyUsageFlags::empty(), |acc, (_, f)| acc | *f);
            assert!(!others.contains(*a), "constants overlap: {a:?}");
            assert!((others | *a).contains(*a));
        }
    }
}
