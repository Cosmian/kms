//! Pure-Rust `OpenPGP` packet layer (RFC 9580 / RFC 4880): armor, packet framing, key packets,
//! signature packets and transferable keys ([`Cert`]).
//!
//! This layer carries **no cryptography and no entropy**: it never hashes, verifies or signs.
//! It parses untrusted bytes into a data model and serializes that model back, and it exposes
//! the exact byte strings that fingerprints and signatures are computed over
//! ([`PublicKeyPacket::fingerprint_preimage`], [`Signature::hashed_trailer`], the
//! `Cert::*_preimage` functions) so that `cosmian_kms_crypto` can do the hashing with OpenSSL.
//! Having no OpenSSL, RNG or clock dependency, it builds for `wasm32-unknown-unknown`; the WASM
//! export path (`export_utils::openpgp_key_to_binary`) shares it with the native clients.

/// Define a `u8`-backed enum with an `Unknown(u8)` fallback so that values this crate does not
/// know survive a parse/serialize round trip.
macro_rules! byte_enum {
    ($(#[$meta:meta])* $name:ident { $($variant:ident = $value:expr),+ $(,)? }) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub enum $name {
            $(#[doc = concat!("Wire value `", stringify!($value), "`.")] $variant,)+
            /// A value this crate does not name.
            Unknown(u8),
        }

        impl From<u8> for $name {
            fn from(value: u8) -> Self {
                match value {
                    $($value => Self::$variant,)+
                    other => Self::Unknown(other),
                }
            }
        }

        impl From<$name> for u8 {
            fn from(value: $name) -> Self {
                match value {
                    $($name::$variant => $value,)+
                    $name::Unknown(other) => other,
                }
            }
        }
    };
}

pub mod armor;
pub mod cert;
pub mod key;
pub mod packet;
pub mod signature;

use thiserror::Error;
use zeroize::Zeroizing;

pub use self::{
    armor::{ArmorBlock, ArmorKind},
    cert::{Cert, Subkey, UserAttributeBinding, UserIdBinding},
    key::{Key, PublicKeyAlgorithm, PublicKeyPacket, PublicParams, SecretKeyMaterial},
    packet::{Mpi, Packet, Tag},
    signature::{
        HashAlgorithm, KeyFlags, Signature, SignatureBuilder, SignatureType, Subpacket,
        SubpacketArea, SubpacketValue,
    },
};

/// Errors raised while parsing or serializing `OpenPGP` data.
#[derive(Debug, Error)]
pub enum OpenPgpFormatError {
    #[error("failed to parse OpenPGP certificate: {0}")]
    Parse(String),
    #[error("failed to decode OpenPGP armor: {0}")]
    Armor(String),
    #[error("failed to serialize OpenPGP data: {0}")]
    Serialize(String),
    #[error("failed to parse OpenPGP certificate: no key found")]
    NoKeyFound,
    #[error("OpenPGP input contains multiple transferable keys")]
    MultipleKeys,
    #[error("failed to parse OpenPGP transferable key")]
    NotAKey,
}

/// Result alias of this module.
pub type Result<T, E = OpenPgpFormatError> = std::result::Result<T, E>;

pub(super) fn malformed(what: &str) -> OpenPgpFormatError {
    OpenPgpFormatError::Parse(what.to_owned())
}

/// Serialize an armored or binary `OpenPGP` transferable key as canonical binary packets.
///
/// # Errors
/// Returns an error if the input is not a single valid transferable secret or public key
/// or if the key cannot be serialized.
pub fn openpgp_key_to_binary(input: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    Cert::from_bytes(input)?.to_binary()
}
