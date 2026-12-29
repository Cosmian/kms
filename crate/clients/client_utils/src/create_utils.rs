use base64::{Engine as _, engine::general_purpose};
use clap::ValueEnum;
use cosmian_kmip::{
    kmip_0::kmip_types::{BlockCipherMode, CryptographicUsageMask, HashingAlgorithm},
    kmip_2_1::{
        extra::sp800_108::encode_derivation_data,
        kmip_attributes::Attributes,
        kmip_data_structures::DerivationParameters,
        kmip_objects::ObjectType,
        kmip_operations::{CreateKeyPair, DeriveKey},
        kmip_types::{
            CryptographicAlgorithm, CryptographicParameters, DerivationMethod, KeyFormatType,
            RecommendedCurve, UniqueIdentifier,
        },
    },
};
use strum::EnumString;
use time::OffsetDateTime;
use zeroize::Zeroizing;

use crate::error::UtilsError;

#[derive(Default, Debug, Clone, Copy, EnumString, ValueEnum)]
#[strum(serialize_all = "kebab-case")]
pub enum Curve {
    /// Legacy: prefer nist-p384
    NistP256,
    #[default]
    NistP384,
    NistP521,
    #[cfg(feature = "non-fips")]
    X25519,
    Ed25519,
    #[cfg(feature = "non-fips")]
    X448,
    Ed448,
    #[cfg(feature = "non-fips")]
    Secp256k1,
    #[cfg(feature = "non-fips")]
    Secp192k1,
    #[cfg(feature = "non-fips")]
    Secp224k1,
    #[cfg(feature = "non-fips")]
    #[value(name = "brainpool-p256r1")]
    #[strum(serialize = "brainpool-p256r1")]
    BrainpoolP256r1,
    #[cfg(feature = "non-fips")]
    #[value(name = "brainpool-p384r1")]
    #[strum(serialize = "brainpool-p384r1")]
    BrainpoolP384r1,
    #[cfg(feature = "non-fips")]
    #[value(name = "brainpool-p512r1")]
    #[strum(serialize = "brainpool-p512r1")]
    BrainpoolP512r1,
}

impl From<Curve> for RecommendedCurve {
    fn from(curve: Curve) -> Self {
        match curve {
            Curve::NistP256 => Self::P256,
            Curve::NistP384 => Self::P384,
            Curve::NistP521 => Self::P521,
            #[cfg(feature = "non-fips")]
            Curve::X25519 => Self::CURVE25519,
            Curve::Ed25519 => Self::CURVEED25519,
            #[cfg(feature = "non-fips")]
            Curve::X448 => Self::CURVE448,
            Curve::Ed448 => Self::CURVEED448,
            #[cfg(feature = "non-fips")]
            Curve::Secp256k1 => Self::SECP256K1,
            #[cfg(feature = "non-fips")]
            Curve::Secp192k1 => Self::SECP192K1,
            #[cfg(feature = "non-fips")]
            Curve::Secp224k1 => Self::SECP224K1,
            #[cfg(feature = "non-fips")]
            Curve::BrainpoolP256r1 => Self::BRAINPOOLP256R1,
            #[cfg(feature = "non-fips")]
            Curve::BrainpoolP384r1 => Self::BRAINPOOLP384R1,
            #[cfg(feature = "non-fips")]
            Curve::BrainpoolP512r1 => Self::BRAINPOOLP512R1,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, EnumString, ValueEnum)]
pub enum SymmetricAlgorithm {
    #[cfg(feature = "non-fips")]
    Chacha20,
    #[default]
    Aes,
    Sha3,
    Shake,
    #[cfg(feature = "non-fips")]
    Camellia,
    #[cfg(feature = "non-fips")]
    Aria,
    #[cfg(feature = "non-fips")]
    Sm4,
}

impl SymmetricAlgorithm {
    /// Key length used when the user gives none: SM4 only has 128-bit keys.
    #[cfg(feature = "non-fips")]
    const fn default_number_of_bits(algorithm: Self) -> usize {
        if matches!(algorithm, Self::Sm4) {
            128
        } else {
            256
        }
    }

    #[cfg(not(feature = "non-fips"))]
    const fn default_number_of_bits(_algorithm: Self) -> usize {
        256
    }
}

#[derive(Debug, Clone, Copy, Default, EnumString, ValueEnum)]
pub enum SecretDataType {
    Password,
    #[default]
    Seed,
}

pub fn prepare_sym_key_elements(
    number_of_bits: Option<usize>,
    wrap_key_b64: &Option<String>,
    algorithm: SymmetricAlgorithm,
) -> Result<(usize, Option<Vec<u8>>, CryptographicAlgorithm), UtilsError> {
    let mut key_bytes = None;
    let number_of_bits = if let Some(key_b64) = &wrap_key_b64 {
        let bytes = general_purpose::STANDARD.decode(key_b64)?;
        let number_of_bits = bytes.len() * 8;
        key_bytes = Some(bytes);
        number_of_bits
    } else {
        number_of_bits.unwrap_or_else(|| SymmetricAlgorithm::default_number_of_bits(algorithm))
    };
    let algorithm = match algorithm {
        SymmetricAlgorithm::Aes => CryptographicAlgorithm::AES,
        #[cfg(feature = "non-fips")]
        SymmetricAlgorithm::Chacha20 => CryptographicAlgorithm::ChaCha20,
        #[cfg(feature = "non-fips")]
        SymmetricAlgorithm::Camellia => CryptographicAlgorithm::Camellia,
        #[cfg(feature = "non-fips")]
        SymmetricAlgorithm::Aria => CryptographicAlgorithm::ARIA,
        #[cfg(feature = "non-fips")]
        SymmetricAlgorithm::Sm4 => CryptographicAlgorithm::SM4,
        SymmetricAlgorithm::Sha3 => match number_of_bits {
            224 => CryptographicAlgorithm::SHA3224,
            256 => CryptographicAlgorithm::SHA3256,
            384 => CryptographicAlgorithm::SHA3384,
            512 => CryptographicAlgorithm::SHA3512,
            _ => {
                return Err(UtilsError::Default(format!(
                    "invalid number of bits for sha3 {number_of_bits}"
                )));
            }
        },
        SymmetricAlgorithm::Shake => match number_of_bits {
            128 => CryptographicAlgorithm::SHAKE128,
            256 => CryptographicAlgorithm::SHAKE256,
            _ => {
                return Err(UtilsError::Default(format!(
                    "invalid number of bits for shake {number_of_bits}"
                )));
            }
        },
    };
    Ok((number_of_bits, key_bytes, algorithm))
}

/// Convert Unix seconds (UTC) to a KMIP date, rejecting out-of-range values.
pub fn unix_seconds_to_datetime(timestamp: i64) -> Result<OffsetDateTime, UtilsError> {
    OffsetDateTime::from_unix_timestamp(timestamp)
        .map_err(|e| UtilsError::Default(format!("invalid Unix timestamp {timestamp}: {e}")))
}

/// Set the activation and/or deactivation date (Unix seconds, UTC) of an object to create.
///
/// `None` leaves the attribute untouched, so the request builder's default
/// (activation = now) still applies.
pub fn set_validity_dates(
    attributes: &mut Attributes,
    activation_date: Option<i64>,
    deactivation_date: Option<i64>,
) -> Result<(), UtilsError> {
    if let (Some(activation), Some(deactivation)) = (activation_date, deactivation_date)
        && deactivation <= activation
    {
        return Err(UtilsError::Default(format!(
            "the deactivation date ({deactivation}) must be after the activation date \
             ({activation})"
        )));
    }
    if let Some(ts) = activation_date {
        attributes.activation_date = Some(unix_seconds_to_datetime(ts)?);
    }
    if let Some(ts) = deactivation_date {
        attributes.deactivation_date = Some(unix_seconds_to_datetime(ts)?);
    }
    Ok(())
}

/// Same as [`set_validity_dates`] for a key pair.
///
/// The server reads the key-specific attributes first, so the dates go on the private and
/// public attributes the builder already created, and on the common ones. Absent blocks are
/// not created: an empty key-specific block would shadow the common attributes. Does nothing
/// when no date is given.
pub fn set_key_pair_validity_dates(
    request: &mut CreateKeyPair,
    activation_date: Option<i64>,
    deactivation_date: Option<i64>,
) -> Result<(), UtilsError> {
    if activation_date.is_none() && deactivation_date.is_none() {
        return Ok(());
    }
    set_validity_dates(
        request
            .common_attributes
            .get_or_insert_with(Attributes::default),
        activation_date,
        deactivation_date,
    )?;
    for attributes in [
        request.private_key_attributes.as_mut(),
        request.public_key_attributes.as_mut(),
    ]
    .into_iter()
    .flatten()
    {
        set_validity_dates(attributes, activation_date, deactivation_date)?;
    }
    Ok(())
}

/// What a NIST SP 800-108 counter-mode derivation inside an HSM needs.
pub struct Nist800108cDerivation<'a> {
    /// The HSM master key (`hsm::<model>::<slot>::<id>`).
    pub base_key_id: &'a str,
    /// The operator counter.
    pub counter: u32,
    /// UTF-8 label, at most 64 bytes, no NUL byte.
    pub label: &'a str,
    /// The distribution key that wraps the derived key, on the master key's HSM slot.
    pub wrapping_key_id: &'a str,
    /// Length of the derived key in bits.
    pub length_in_bits: usize,
    /// Algorithm of the derived key.
    pub algorithm: SymmetricAlgorithm,
    /// Optional unique identifier for the derived key.
    pub derived_key_id: Option<&'a str>,
}

/// Build the KMIP `DeriveKey` request of a NIST800-108-C derivation. Everything the KDF needs
/// travels as `Label || 0x00 || [counter]_32` derivation data: no salt, iteration count or
/// digest is part of this method, so none is sent.
///
/// # Errors
/// When the label or the length is invalid.
pub fn nist800_108c_derive_key_request(
    vendor_id: &str,
    derivation: &Nist800108cDerivation<'_>,
) -> Result<DeriveKey, UtilsError> {
    let derivation_data = encode_derivation_data(derivation.label.as_bytes(), derivation.counter)
        .map_err(|e| UtilsError::Default(e.to_string()))?;
    let mut attributes = derived_key_attributes(
        derivation.length_in_bits,
        derivation.algorithm,
        derivation.derived_key_id,
    )?;
    attributes.set_wrapping_key_id(vendor_id, derivation.wrapping_key_id);
    Ok(DeriveKey::new_single_base(
        ObjectType::SymmetricKey,
        UniqueIdentifier::TextString(derivation.base_key_id.to_owned()),
        DerivationMethod::NIST800_108C,
        DerivationParameters {
            derivation_data: Some(Zeroizing::new(derivation_data).into()),
            ..DerivationParameters::default()
        },
        attributes,
    ))
}

/// The attributes of a derived symmetric key, usable to encrypt and decrypt.
fn derived_key_attributes(
    length_in_bits: usize,
    algorithm: SymmetricAlgorithm,
    derived_key_id: Option<&str>,
) -> Result<Attributes, UtilsError> {
    let (length_in_bits, _, algorithm) =
        prepare_sym_key_elements(Some(length_in_bits), &None, algorithm)
            .map_err(|e| UtilsError::Default(format!("Invalid cryptographic length: {e}")))?;
    Ok(Attributes {
        cryptographic_algorithm: Some(algorithm),
        cryptographic_length: Some(
            i32::try_from(length_in_bits)
                .map_err(|e| UtilsError::Default(format!("Cryptographic length overflow: {e}")))?,
        ),
        cryptographic_usage_mask: Some(
            CryptographicUsageMask::Encrypt | CryptographicUsageMask::Decrypt,
        ),
        key_format_type: Some(KeyFormatType::TransparentSymmetricKey),
        object_type: Some(ObjectType::SymmetricKey),
        unique_identifier: derived_key_id.map(|id| UniqueIdentifier::TextString(id.to_owned())),
        ..Attributes::default()
    })
}

/// The block cipher mode of the `ENCRYPT` derivation method (AES).
#[derive(Debug, Clone, Copy, PartialEq, Eq, EnumString, ValueEnum)]
#[strum(serialize_all = "lowercase")]
pub enum DerivationBlockCipherMode {
    /// AES-CBC with the initialization vector (16 zero bytes when absent).
    Cbc,
    /// AES-ECB.
    Ecb,
}

impl From<DerivationBlockCipherMode> for BlockCipherMode {
    fn from(mode: DerivationBlockCipherMode) -> Self {
        match mode {
            DerivationBlockCipherMode::Cbc => Self::CBC,
            DerivationBlockCipherMode::Ecb => Self::ECB,
        }
    }
}

/// Parse a derivation method name as the `ckms` and Web UI users type it, case-insensitively:
/// `PBKDF2`, `HKDF`, `NIST800-108-C`, `NIST800-108-F`, `NIST800-108-DPI`, `ENCRYPT` or
/// `AWS-SIGV4` (`_` may replace `-`).
///
/// # Errors
/// Any other name.
pub fn parse_derivation_method(name: &str) -> Result<DerivationMethod, UtilsError> {
    match name.to_uppercase().replace('_', "-").as_str() {
        "PBKDF2" => Ok(DerivationMethod::PBKDF2),
        "HKDF" => Ok(DerivationMethod::HKDF),
        "NIST800-108-C" | "NIST800-108C" => Ok(DerivationMethod::NIST800_108C),
        "NIST800-108-F" | "NIST800-108F" => Ok(DerivationMethod::NIST800_108F),
        "NIST800-108-DPI" | "NIST800-108DPI" => Ok(DerivationMethod::NIST800_108DPI),
        "ENCRYPT" => Ok(DerivationMethod::ENCRYPT),
        "AWS-SIGV4" | "AWS-SIGNATURE-VERSION-4" => Ok(DerivationMethod::AWS_Signature_Version_4),
        _ => Err(UtilsError::Default(format!(
            "Unsupported derivation method: {name}"
        ))),
    }
}

/// What a derivation the KMS runs itself needs: every method but the HSM distribution of
/// `NIST800-108-C` (see [`nist800_108c_derive_key_request`]). Each method sends only the
/// parameters it uses.
pub struct KeyDerivation<'a> {
    /// The base key or secret data.
    pub base_key_id: &'a str,
    pub method: DerivationMethod,
    /// PBKDF2 and HKDF: required.
    pub salt: Option<&'a [u8]>,
    /// PBKDF2 only.
    pub iteration_count: i32,
    /// PBKDF2, HKDF, and the HMAC PRF of the NIST800-108 methods.
    pub hashing_algorithm: HashingAlgorithm,
    /// NIST800-108 methods: CMAC-AES as the PRF (an AES base key) instead of HMAC.
    pub cmac_prf: bool,
    /// ENCRYPT: required.
    pub block_cipher_mode: Option<DerivationBlockCipherMode>,
    /// PBKDF2, NIST800-108-F (`K(0)`) and ENCRYPT in CBC mode.
    pub initialization_vector: Option<&'a [u8]>,
    /// The KMIP Derivation Data: the HKDF info, the NIST800-108 `Label || 0x00 || Context`,
    /// the ENCRYPT plaintext or the AWS Signature V4 `Date/Region/Service`.
    pub derivation_data: Option<&'a [u8]>,
    /// Length of the derived key in bits.
    pub length_in_bits: usize,
    /// Algorithm of the derived key.
    pub algorithm: SymmetricAlgorithm,
    /// Optional unique identifier for the derived key.
    pub derived_key_id: Option<&'a str>,
}

/// Build the KMIP `DeriveKey` request of a [`KeyDerivation`].
///
/// # Errors
/// A PBKDF2 or HKDF derivation without salt, an ENCRYPT derivation without block cipher mode,
/// the asymmetric method, or an invalid length.
pub fn derive_key_request(derivation: &KeyDerivation<'_>) -> Result<DeriveKey, UtilsError> {
    let hashing = || {
        Some(CryptographicParameters {
            hashing_algorithm: Some(derivation.hashing_algorithm),
            ..CryptographicParameters::default()
        })
    };
    let salt = || {
        derivation
            .salt
            .map(|salt| salt.to_vec().into())
            .ok_or_else(|| {
                UtilsError::Default(format!("a salt is required with {}", derivation.method))
            })
    };
    let data = derivation
        .derivation_data
        .map(|data| Zeroizing::new(data.to_vec()).into());
    let initialization_vector = derivation
        .initialization_vector
        .map(|iv| iv.to_vec().into());
    let parameters = match derivation.method {
        DerivationMethod::PBKDF2 => DerivationParameters {
            cryptographic_parameters: hashing(),
            initialization_vector,
            salt: Some(salt()?),
            iteration_count: Some(derivation.iteration_count),
            ..DerivationParameters::default()
        },
        // RFC 5869 §2.3 permits an empty info: two derivations with the same base key, salt
        // and info give the same key.
        DerivationMethod::HKDF => DerivationParameters {
            cryptographic_parameters: hashing(),
            derivation_data: Some(data.unwrap_or_else(|| Zeroizing::new(Vec::new()).into())),
            salt: Some(salt()?),
            ..DerivationParameters::default()
        },
        DerivationMethod::NIST800_108C
        | DerivationMethod::NIST800_108F
        | DerivationMethod::NIST800_108DPI => DerivationParameters {
            cryptographic_parameters: if derivation.cmac_prf {
                Some(CryptographicParameters {
                    cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
                    ..CryptographicParameters::default()
                })
            } else {
                hashing()
            },
            initialization_vector,
            derivation_data: data,
            ..DerivationParameters::default()
        },
        DerivationMethod::ENCRYPT => DerivationParameters {
            cryptographic_parameters: Some(CryptographicParameters {
                block_cipher_mode: Some(
                    derivation
                        .block_cipher_mode
                        .ok_or_else(|| {
                            UtilsError::Default(
                                "a block cipher mode (cbc or ecb) is required with ENCRYPT"
                                    .to_owned(),
                            )
                        })?
                        .into(),
                ),
                cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
                ..CryptographicParameters::default()
            }),
            initialization_vector,
            derivation_data: data,
            ..DerivationParameters::default()
        },
        DerivationMethod::AWS_Signature_Version_4 => DerivationParameters {
            derivation_data: data,
            ..DerivationParameters::default()
        },
        other => {
            return Err(UtilsError::Default(format!(
                "Unsupported derivation method: {other}"
            )));
        }
    };
    Ok(DeriveKey::new_single_base(
        ObjectType::SymmetricKey,
        UniqueIdentifier::TextString(derivation.base_key_id.to_owned()),
        derivation.method,
        parameters,
        derived_key_attributes(
            derivation.length_in_bits,
            derivation.algorithm,
            derivation.derived_key_id,
        )?,
    ))
}

#[cfg(test)]
mod validity_date_tests {
    use cosmian_kmip::kmip_2_1::{kmip_attributes::Attributes, kmip_operations::CreateKeyPair};

    use super::{set_key_pair_validity_dates, set_validity_dates};
    use crate::error::UtilsError;

    fn ok(result: Result<(), UtilsError>) {
        if let Err(e) = result {
            panic!("unexpected error: {e}");
        }
    }

    #[test]
    fn no_date_changes_nothing() {
        let mut attributes = Attributes::default();
        ok(set_validity_dates(&mut attributes, None, None));
        assert_eq!(attributes, Attributes::default());
        let mut request = CreateKeyPair::default();
        ok(set_key_pair_validity_dates(&mut request, None, None));
        assert!(request.common_attributes.is_none());
    }

    #[test]
    fn deactivation_only_leaves_activation_untouched() {
        let mut attributes = Attributes::default();
        ok(set_validity_dates(
            &mut attributes,
            None,
            Some(1_900_000_000),
        ));
        assert!(attributes.activation_date.is_none());
        assert!(attributes.deactivation_date.is_some());
    }

    #[test]
    fn invalid_values_are_rejected() {
        let mut attributes = Attributes::default();
        assert!(set_validity_dates(&mut attributes, Some(i64::MAX), None).is_err());
        assert!(set_validity_dates(&mut attributes, None, Some(i64::MIN)).is_err());
        assert!(set_validity_dates(&mut attributes, Some(2_000), Some(1_000)).is_err());
        assert!(set_validity_dates(&mut attributes, Some(2_000), Some(2_000)).is_err());
        ok(set_validity_dates(&mut attributes, Some(-1), Some(1)));
    }

    #[test]
    fn key_pair_dates_reach_existing_blocks_only() {
        let mut request = CreateKeyPair {
            private_key_attributes: Some(Attributes::default()),
            ..CreateKeyPair::default()
        };
        ok(set_key_pair_validity_dates(&mut request, Some(1), Some(2)));
        assert!(request.public_key_attributes.is_none());
        for attributes in [&request.common_attributes, &request.private_key_attributes] {
            let attributes = attributes.as_ref();
            assert_eq!(
                attributes
                    .and_then(|a| a.deactivation_date)
                    .map(time::OffsetDateTime::unix_timestamp),
                Some(2)
            );
        }
    }
}
