use base64::{Engine as _, engine::general_purpose};
use clap::ValueEnum;
use cosmian_kmip::kmip_2_1::{
    kmip_attributes::Attributes,
    kmip_operations::CreateKeyPair,
    kmip_types::{CryptographicAlgorithm, RecommendedCurve},
};
use strum::EnumString;
use time::OffsetDateTime;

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
        number_of_bits.unwrap_or(256)
    };
    let algorithm = match algorithm {
        SymmetricAlgorithm::Aes => CryptographicAlgorithm::AES,
        #[cfg(feature = "non-fips")]
        SymmetricAlgorithm::Chacha20 => CryptographicAlgorithm::ChaCha20,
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
fn unix_seconds_to_datetime(timestamp: i64) -> Result<OffsetDateTime, UtilsError> {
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
