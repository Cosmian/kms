use std::fmt::Debug;

use time::OffsetDateTime;

use super::{
    TTLVBytesDeserializer, TTLVBytesSerializer,
    enum_lookup::{lookup_enum_code_for_tag, lookup_normalized_name, lookup_normalized_tag},
    error::TtlvError,
    kmip_big_int::KmipBigInt,
    wire::encoded_len,
};
use crate::{KmipResultHelper, kmip_1_4, kmip_2_1};

#[derive(Debug, Copy, Clone)]
pub enum KmipFlavor {
    Kmip1,
    Kmip2,
}

use std::borrow::Cow;
#[derive(Clone, Default, PartialEq, Eq)]
pub struct TTLV {
    pub tag: Cow<'static, str>,
    pub value: TTLValue,
}

/// Leaf tags whose value is a secret even when it is a `TextString`. `LinkedObjectIdentifier` is
/// there because the target of a `PKCS12PasswordLink` is the PKCS#12 password (or the id of the
/// secret holding it) and a leaf does not know the type of the link it belongs to. Likewise
/// `UniqueIdentifier`: a PKCS#12 export carries the PKCS#12 password in that of its
/// `EncryptionKeyInformation`, and the deserializer traces children on their own.
const SECRET_LEAF_TAGS: [&str; 6] = [
    "Password",
    "OneTimePassword",
    "HashedPassword",
    "TicketValue",
    "LinkedObjectIdentifier",
    "UniqueIdentifier",
];

/// `Debug` never prints the value of a secret leaf tag, on top of the `ByteString`/`BigInteger`
/// redaction of [`TTLValue`]. A whole incoming request is traced with `{:?}` by the deserializer,
/// so this keeps credentials out of trace logs.
impl std::fmt::Debug for TTLV {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut d = f.debug_struct("TTLV");
        d.field("tag", &self.tag);
        if SECRET_LEAF_TAGS.contains(&&*self.tag) && !matches!(self.value, TTLValue::Structure(_)) {
            d.field("value", &format_args!("<redacted>"));
        } else {
            d.field("value", &self.value);
        }
        d.finish()
    }
}

impl TTLV {
    /// Constructs a TTLV node with a borrowed static tag.
    #[must_use]
    pub const fn with_tag(tag: &'static str, value: TTLValue) -> Self {
        Self {
            tag: Cow::Borrowed(tag),
            value,
        }
    }
}

impl TTLV {
    pub fn find_version(bytes: &[u8]) -> Result<(i32, i32), TtlvError> {
        let mut major: i32 = i32::MAX;
        let mut minor: i32 = i32::MAX;
        let mut i = 0;
        while i < bytes.len() {
            if major != i32::MAX && minor != i32::MAX {
                // found them
                break;
            }
            if bytes.get(i..i + 8) == Some(&[0x42, 0x00, 0x6a, 0x02, 0x00, 0x00, 0x00, 0x04]) {
                // we found the protocol version major
                i += 8;
                // read the nez 4 bytes
                let Some(major_be) = bytes.get(i..i + 4) else {
                    return Err(TtlvError::from("Invalid KMIP version"));
                };
                major = i32::from_be_bytes(
                    major_be
                        .try_into()
                        .context("failed reading the major version")?,
                );
                i += 8;
            }
            if bytes.get(i..i + 8) == Some(&[0x42, 0x00, 0x6b, 0x02, 0x00, 0x00, 0x00, 0x04]) {
                // we found the protocol version minor
                i += 8;
                // read the nez 4 bytes
                let Some(minor_be) = bytes.get(i..i + 4) else {
                    return Err(TtlvError::from("Invalid KMIP version"));
                };
                minor = i32::from_be_bytes(
                    minor_be
                        .try_into()
                        .context("failed reading the minor version")?,
                );
            }
            i += 8;
        }
        if major == i32::MAX || minor == i32::MAX {
            return Err(TtlvError::from(
                "No Protocol Version Major and Minor found in the TTLV message",
            ));
        }
        Ok((major, minor))
    }

    pub fn to_bytes(&self, kmip_flavor: KmipFlavor) -> Result<Vec<u8>, TtlvError> {
        let len = encoded_len(self);
        let mut writer = Vec::with_capacity(len);
        match kmip_flavor {
            KmipFlavor::Kmip1 => TTLVBytesSerializer::new(&mut writer)
                .write_ttlv::<kmip_1_4::kmip_types::Tag>(self)?,
            KmipFlavor::Kmip2 => TTLVBytesSerializer::new(&mut writer)
                .write_ttlv::<kmip_2_1::kmip_types::Tag>(self)?,
        }
        // Every wire round-trip test exercises this: the Structure length fields rely on it.
        debug_assert_eq!(
            writer.len(),
            len,
            "encoded_len disagrees with the bytes written"
        );
        Ok(writer)
    }

    pub fn from_bytes(bytes: &[u8], kmip_flavor: KmipFlavor) -> Result<Self, TtlvError> {
        let (ttlv, _) = match kmip_flavor {
            KmipFlavor::Kmip1 => {
                TTLVBytesDeserializer::new(bytes).read_ttlv::<kmip_1_4::kmip_types::Tag>()?
            }
            KmipFlavor::Kmip2 => {
                TTLVBytesDeserializer::new(bytes).read_ttlv::<kmip_2_1::kmip_types::Tag>()?
            }
        };
        Ok(ttlv)
    }

    /// Recursively resolve enumeration variant names to their numeric codes.
    ///
    /// When a TTLV tree is deserialized from JSON, enumeration values like
    /// `"Create"` or `"AES"` are stored with `value: 0` and `name: "Create"`.
    /// The binary TTLV serializer uses the numeric `value` field, so these must
    /// be resolved before calling `to_bytes()`.
    pub fn resolve_enumeration_values(&mut self) {
        match &mut self.value {
            TTLValue::Enumeration(en) => {
                if en.value == 0 && !en.name.is_empty() {
                    // Use tag-aware lookup to disambiguate shared variant names
                    // (e.g. "SHA3256" in HashingAlgorithm vs CryptographicAlgorithm)
                    if let Some((code, canonical)) = lookup_enum_code_for_tag(&en.name, &self.tag) {
                        en.value = code;
                        if !canonical.is_empty() {
                            en.name = canonical.into();
                        }
                    }
                }
            }
            TTLValue::Structure(children) => {
                for child in children {
                    child.resolve_enumeration_values();
                }
            }
            _ => {}
        }
    }

    /// Recursively rename tags and enumeration values for the KMIP Profiles 2.1 JSON encoding:
    /// a tag takes its §5.5.1.1 normalized name (e.g. `PKCS_12FriendlyName`); an extension
    /// value (`0x8000_0000..=0x8FFF_FFFF`) loses its name so it serializes as `0x%08X`; any
    /// other value known for its tag takes its §5.5.1.1 normalized name (e.g. `PKCS1V1_5`).
    /// Unknown tags and values keep their name. Renaming goes by value: the tree must carry the
    /// enumeration values, as `to_ttlv` builds it (a JSON-decoded tree only has names).
    pub fn normalize_spec_names(&mut self) {
        match &mut self.value {
            TTLValue::Enumeration(en) => {
                if (0x8000_0000..=0x8FFF_FFFF).contains(&en.value) {
                    en.name = Cow::Borrowed("");
                } else if let Some(name) = lookup_normalized_name(&self.tag, en.value) {
                    en.name = Cow::Borrowed(name);
                }
            }
            TTLValue::Structure(children) => {
                for child in children {
                    child.normalize_spec_names();
                }
            }
            _ => {}
        }
        // after the value: enumerations are looked up under the server's tag name
        if let Some(name) = lookup_normalized_tag(&self.tag) {
            self.tag = Cow::Borrowed(name);
        }
    }
}

#[derive(Clone, Eq)]
pub enum TTLValue {
    Structure(Vec<TTLV>),
    Integer(i32),
    LongInteger(i64),
    BigInteger(KmipBigInt),
    Enumeration(KmipEnumerationVariant),
    Boolean(bool),
    TextString(String),
    ByteString(Vec<u8>),
    DateTime(OffsetDateTime),
    Interval(u32),
    DateTimeExtended(i128),
}

/// `Debug` never prints `ByteString` / `BigInteger` content: it is whatever the client sent
/// (keys, plaintext, IVs). `TextString` is printed as is.
impl std::fmt::Debug for TTLValue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Structure(v) => f.debug_tuple("Structure").field(v).finish(),
            Self::Integer(v) => f.debug_tuple("Integer").field(v).finish(),
            Self::LongInteger(v) => f.debug_tuple("LongInteger").field(v).finish(),
            Self::BigInteger(_) => f.write_str("BigInteger(<redacted>)"),
            Self::Enumeration(v) => f.debug_tuple("Enumeration").field(v).finish(),
            Self::Boolean(v) => f.debug_tuple("Boolean").field(v).finish(),
            Self::TextString(v) => f.debug_tuple("TextString").field(v).finish(),
            Self::ByteString(v) => write!(f, "ByteString(<{} bytes>)", v.len()),
            Self::DateTime(v) => f.debug_tuple("DateTime").field(v).finish(),
            Self::Interval(v) => f.debug_tuple("Interval").field(v).finish(),
            Self::DateTimeExtended(v) => f.debug_tuple("DateTimeExtended").field(v).finish(),
        }
    }
}

impl Default for TTLValue {
    fn default() -> Self {
        Self::TextString(String::default())
    }
}

impl PartialEq for TTLValue {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Structure(l0), Self::Structure(r0)) => l0 == r0,
            (Self::Integer(l0), Self::Integer(r0)) => l0 == r0,
            (Self::LongInteger(l0), Self::LongInteger(r0)) => l0 == r0,
            (Self::BigInteger(l0), Self::BigInteger(r0)) => l0 == r0,
            (Self::Enumeration(l0), Self::Enumeration(r0)) => l0 == r0,
            (Self::Boolean(l0), Self::Boolean(r0)) => l0 == r0,
            (Self::TextString(l0), Self::TextString(r0)) => l0 == r0,
            (Self::ByteString(l0), Self::ByteString(r0)) => l0 == r0,
            (Self::DateTime(l0), Self::DateTime(r0)) => l0.unix_timestamp() == r0.unix_timestamp(),
            (Self::Interval(l0), Self::Interval(r0)) => l0 == r0,
            (Self::DateTimeExtended(l0), Self::DateTimeExtended(r0)) => l0 == r0,
            (_, _) => false,
        }
    }
}

/// This holds the KMIP enumeration variant value and name
/// JSON uses the name, the byte serializer uses the value
#[derive(Clone)]
pub struct KmipEnumerationVariant {
    pub value: u32,
    pub name: Cow<'static, str>,
}

impl Debug for KmipEnumerationVariant {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KmipEnumerationVariant")
            .field("value", &format!("0x{:08x}", self.value))
            .field("name", &self.name)
            .finish()
    }
}

/// Two KMIP enumeration variants are equal if their names are equal
/// or if their values are equal
///
/// # Explanation
/// When serializing a TTLV from a KMIP Object which has an enumeration using
/// the `KmipEnumerationSerialize` derivation, both the name and the value
/// are serialized and will be present in the TTLV Output.
/// However, JSON serialization of the TTLV will only serialize the name and not the value.
/// Therefore, when deserializing from JSON, the value will be missing.
impl PartialEq for KmipEnumerationVariant {
    fn eq(&self, other: &Self) -> bool {
        if self.name.is_empty() || other.name.is_empty() {
            return self.value == other.value;
        }
        self.name == other.name
    }
}
impl Eq for KmipEnumerationVariant {}

#[derive(strum::FromRepr)]
#[repr(u8)]
pub enum TtlvType {
    Structure = 0x01,
    Integer = 0x02,
    LongInteger = 0x03,
    BigInteger = 0x04,
    Enumeration = 0x05,
    Boolean = 0x06,
    TextString = 0x07,
    ByteString = 0x08,
    DateTime = 0x09,
    Interval = 0x0A,
    DateTimeExtended = 0x0B,
}

impl TtlvType {
    #[must_use]
    pub const fn to_byte(self) -> u8 {
        match self {
            Self::Structure => 0x01,
            Self::Integer => 0x02,
            Self::LongInteger => 0x03,
            Self::BigInteger => 0x04,
            Self::Enumeration => 0x05,
            Self::Boolean => 0x06,
            Self::TextString => 0x07,
            Self::ByteString => 0x08,
            Self::DateTime => 0x09,
            Self::Interval => 0x0A,
            Self::DateTimeExtended => 0x0B,
        }
    }
}

impl TryFrom<u8> for TtlvType {
    type Error = TtlvError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        Self::from_repr(value).ok_or_else(|| TtlvError::from(format!("Invalid type byte: {value}")))
    }
}

#[cfg(test)]
mod debug_redaction_tests {
    use super::{TTLV, TTLValue};

    /// A credential traced with `{:?}` (the deserializer traces the whole request) must not show
    /// any of its secrets.
    #[test]
    fn debug_hides_credential_secrets() {
        let ttlv = TTLV {
            tag: "Credential".into(),
            value: TTLValue::Structure(vec![
                TTLV {
                    tag: "Username".into(),
                    value: TTLValue::TextString("alice".to_owned()),
                },
                TTLV {
                    tag: "Password".into(),
                    value: TTLValue::TextString("SECRET-MARKER".to_owned()),
                },
                TTLV {
                    tag: "OneTimePassword".into(),
                    value: TTLValue::TextString("SECRET-MARKER".to_owned()),
                },
                TTLV {
                    tag: "HashedPassword".into(),
                    value: TTLValue::ByteString(b"SECRET-MARKER".to_vec()),
                },
            ]),
        };
        for shown in [format!("{ttlv:?}"), format!("{ttlv:#?}")] {
            assert!(!shown.contains("SECRET-MARKER"), "{shown}");
            assert!(!shown.contains("83, 69, 67, 82"), "{shown}");
            assert!(shown.contains("alice"), "{shown}");
        }
    }
}
