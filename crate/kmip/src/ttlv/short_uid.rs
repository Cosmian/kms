//! The KMIP 2.1 `Short Unique Identifier` attribute (§4.56) is a 32-byte
//! `Byte String`, while the Rust model (and the stored JSON) keeps it as a hex
//! `String`. Serializing it through `serialize_newtype_struct` under the reserved
//! name [`SUID_NEWTYPE`] lets the TTLV serializer emit a `Byte String`, while
//! `serde_json` sees the inner hex string unchanged. On input, the TTLV
//! deserializer already hex-encodes a `Byte String` for this tag.

use serde::Serializer;

/// Reserved `serialize_newtype_struct` name telling the TTLV serializer to emit
/// the wrapped hex string as a TTLV `Byte String`.
pub const SUID_NEWTYPE: &str = "$KmipShortUid";

/// Serialize a hex string as a TTLV `Byte String` (a plain string for other formats).
///
/// # Errors
/// Propagates the serializer error.
pub fn serialize_hex_as_bytes<S>(value: &str, serializer: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    serializer.serialize_newtype_struct(SUID_NEWTYPE, value)
}

/// `Option` form of [`serialize_hex_as_bytes`], for `Attributes` fields.
///
/// # Errors
/// Propagates the serializer error.
pub fn serialize_option_hex_as_bytes<S>(
    value: &Option<String>,
    serializer: S,
) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    struct HexBytes<'a>(&'a str);
    impl serde::Serialize for HexBytes<'_> {
        fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            serialize_hex_as_bytes(self.0, serializer)
        }
    }
    match value {
        Some(hex) => serializer.serialize_some(&HexBytes(hex)),
        None => serializer.serialize_none(),
    }
}
