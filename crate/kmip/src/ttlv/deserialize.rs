use core::fmt;
use std::{borrow::Cow, str::FromStr};

use cosmian_logger::trace;
use serde::{
    Deserialize,
    de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor},
};
use serde_json::Value;
use time::{OffsetDateTime, format_description::well_known::Iso8601};
use tracing::instrument;

use super::{TTLV, kmip_big_int::KmipBigInt};
use crate::{
    kmip_1_4, kmip_2_1,
    ttlv::{KmipEnumerationVariant, TTLValue, mask_components::parse_mask_components},
};

/// Hex string decoded directly into bytes, without an intermediate `String`.
struct HexBytes(Vec<u8>);

impl<'de> Deserialize<'de> for HexBytes {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct HexVisitor;
        impl Visitor<'_> for HexVisitor {
            type Value = HexBytes;

            fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
                formatter.write_str("a hex string")
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<HexBytes, E> {
                hex::decode(v).map(HexBytes).map_err(|_e| {
                    E::custom(format!(
                        "Invalid value for a ByteString: not a hex string of {} chars",
                        v.len()
                    ))
                })
            }
        }
        deserializer.deserialize_str(HexVisitor)
    }
}

impl<'de> Deserialize<'de> for TTLV {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        // see https://serde.rs/deserialize-struct.html

        #[derive(Deserialize)]
        #[serde(field_identifier, rename_all = "lowercase")]
        enum Field {
            Tag,
            Type,
            Value,
        }

        struct TTLVVisitor;

        impl<'de> Visitor<'de> for TTLVVisitor {
            type Value = TTLV;

            fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
                formatter.write_str("struct TTLV")
            }

            // This is not officially supported in TTLV and will only be called
            // if the user is attempting to deserialize an array of TTLV
            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                let mut array = Vec::new();
                while let Some(element) = seq.next_element::<TTLV>()? {
                    array.push(element);
                }
                // Add a wrapper Array around the elements
                let tag = array
                    .first()
                    .map_or_else(|| "Unknown".into(), |v| v.tag.clone());
                Ok(TTLV {
                    tag,
                    value: TTLValue::Structure(array),
                })
            }

            #[instrument(level = "trace", skip(self, map))]
            fn visit_map<V>(self, mut map: V) -> Result<Self::Value, V::Error>
            where
                V: MapAccess<'de>,
            {
                let mut tag: Option<String> = None;
                let mut typ: Option<String> = None;
                let mut value: Option<Pending> = None;

                while let Some(key) = map.next_key()? {
                    match key {
                        Field::Tag => {
                            if tag.is_some() {
                                return Err(de::Error::duplicate_field("tag"));
                            }
                            tag = Some(map.next_value()?);
                        }
                        Field::Type => {
                            if typ.is_some() {
                                return Err(de::Error::duplicate_field("type"));
                            }
                            typ = Some(map.next_value()?);
                        }
                        Field::Value => {
                            if value.is_some() {
                                return Err(de::Error::duplicate_field("value"));
                            }
                            // An Integer may be a mask string, decoded once the tag is known
                            value = Some(match typ.as_deref() {
                                Some(t) if t != "Integer" => {
                                    Pending::Decoded(map.next_value_seed(TypedValue(t))?)
                                }
                                _ => map.next_value::<Pending>()?,
                            });
                        }
                    }
                }
                let tag_str = tag.ok_or_else(|| de::Error::missing_field("tag"))?;
                let tag = resolve_tag(tag_str);
                let value = match value.ok_or_else(|| de::Error::missing_field("value"))? {
                    Pending::Decoded(v) => v,
                    Pending::Structure(children) => match typ.as_deref() {
                        None | Some("Structure") => TTLValue::Structure(children),
                        Some(t) => {
                            return Err(de::Error::custom(format!(
                                "Invalid value for {t}: an array"
                            )));
                        }
                    },
                    Pending::Scalar(Value::String(s))
                        if typ.as_deref() == Some("Integer") && is_mask_tag(&tag) =>
                    {
                        TTLValue::Integer(
                            parse_mask_components(&s, |c| c == '|').map_err(de::Error::custom)?,
                        )
                    }
                    Pending::Scalar(v) => TypedValue(typ.as_deref().unwrap_or("Structure"))
                        .deserialize(v)
                        .map_err(de::Error::custom)?,
                };
                Ok(TTLV { tag, value })
            }
        }

        const FIELDS: &[&str] = &["tag", "value"];
        deserializer.deserialize_struct("TTLV", FIELDS, TTLVVisitor)
    }
}

/// Integer tags whose JSON value may be a mask string (KMIP Profiles 2.1 §5.5.1.6.4).
fn is_mask_tag(tag: &str) -> bool {
    matches!(
        tag,
        "CryptographicUsageMask" | "StorageStatusMask" | "ProtectionStorageMask"
    )
}

/// Decodes a JSON `value` as the TTLV `type` that names it.
struct TypedValue<'a>(&'a str);

impl<'de> DeserializeSeed<'de> for TypedValue<'_> {
    type Value = TTLValue;

    fn deserialize<D: serde::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> Result<TTLValue, D::Error> {
        Ok(match self.0 {
            "Structure" => TTLValue::Structure(Vec::deserialize(deserializer)?),
            "Integer" => {
                let i_64 = deserialize_integer(&Value::deserialize(deserializer)?)?;
                let i_32 = i_64.try_into().map_err(|e| {
                    de::Error::custom(format!("Invalid value for i32: {i_64}. Error: {e}"))
                })?;
                TTLValue::Integer(i_32)
            }
            "LongInteger" => {
                let i_64 = deserialize_integer(&Value::deserialize(deserializer)?)?;
                TTLValue::LongInteger(i_64)
            }
            "BigInteger" => {
                let hex = String::deserialize(deserializer)?;
                if hex.get(0..2).ok_or_else(|| {
                    de::Error::custom(format!(
                        "visit_map: indexing slicing failed for BigInteger \
                         0..2 ({} chars)",
                        hex.len()
                    ))
                })? != "0x"
                {
                    return Err(de::Error::custom(format!(
                        "Invalid value for Mask: missing 0x prefix ({} chars)",
                        hex.len()
                    )));
                }
                let bytes = hex::decode(hex.get(2..).ok_or_else(|| {
                    de::Error::custom(format!(
                        "visit_map: indexing slicing failed for BigInteger \
                         2.. ({} chars)",
                        hex.len()
                    ))
                })?)
                .map_err(|_e| {
                    de::Error::custom(format!(
                        "Invalid value for Mask: not a hex string ({} chars)",
                        hex.len()
                    ))
                })?;
                // build the `KmipBigInt` using the bytes representation.
                let v = KmipBigInt::from_signed_bytes_be(bytes.as_slice());
                TTLValue::BigInteger(v)
            }
            "Enumeration" => {
                trace!("visit_map: Enumeration");
                let e = KmipEnumerationVariant::deserialize(deserializer)?;
                TTLValue::Enumeration(e)
            }
            "Boolean" => {
                let b = bool::deserialize(deserializer)?;
                TTLValue::Boolean(b)
            }
            "TextString" => {
                let s = String::deserialize(deserializer)?;
                TTLValue::TextString(s)
            }
            "ByteString" => TTLValue::ByteString(HexBytes::deserialize(deserializer)?.0),
            "DateTime" => {
                let date_str = String::deserialize(deserializer)?;
                let date = if date_str.starts_with("0x") {
                    parse_hex_time::<D::Error>(&date_str, HexTimeUnit::Seconds)?
                } else {
                    OffsetDateTime::parse(&date_str, &Iso8601::DEFAULT).map_err(|_e| {
                        de::Error::custom(format!("Invalid value for an RFC3339 date: {date_str}"))
                    })?
                };
                TTLValue::DateTime(date)
            }
            "Interval" => TTLValue::Interval(u32::deserialize(deserializer)?),
            "DateTimeExtended" => {
                let hex = String::deserialize(deserializer)?;
                if hex.get(0..2).ok_or_else(|| {
                    de::Error::custom(format!(
                        "visit_map: indexing slicing failed for \
                         DateTimeExtended 0..2: {hex}"
                    ))
                })? != "0x"
                {
                    return Err(de::Error::custom(format!(
                        "Invalid value for DateTimeExtended hex String: {hex} \
                         (should start with 0x)"
                    )));
                }
                let bytes = hex::decode(hex.get(2..).ok_or_else(|| {
                    de::Error::custom(format!(
                        "visit_map: indexing slicing failed for \
                         DateTimeExtended 2..: {hex}"
                    ))
                })?)
                .map_err(|_e| {
                    de::Error::custom(format!("Invalid value for DateTimeExtended: {hex}"))
                })?;
                let dte = i128::from(u64::from_be_bytes(bytes.as_slice().try_into().map_err(
                    |e| {
                        de::Error::custom(format!(
                            "Invalid value for i128 hex String: {hex}. Error: \
                             {e}",
                        ))
                    },
                )?));
                TTLValue::DateTimeExtended(dte)
            }
            t => return Err(de::Error::custom(format!("Unknown type: {t}"))),
        })
    }
}

/// A JSON `value`, read before or without `type` (KMIP Profiles 2.1 §5.5.1.6 does not order
/// the keys). An array can only be a Structure and is decoded at once; any other value is
/// kept until the end of the object, when its type is known.
enum Pending {
    Decoded(TTLValue),
    Structure(Vec<TTLV>),
    Scalar(Value),
}

impl<'de> Deserialize<'de> for Pending {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct PendingVisitor;

        impl<'de> Visitor<'de> for PendingVisitor {
            type Value = Pending;

            fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
                formatter.write_str("a TTLV value")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Pending, A::Error> {
                let mut children = Vec::with_capacity(seq.size_hint().unwrap_or(0));
                while let Some(child) = seq.next_element::<TTLV>()? {
                    children.push(child);
                }
                Ok(Pending::Structure(children))
            }

            fn visit_bool<E: de::Error>(self, v: bool) -> Result<Pending, E> {
                Ok(Pending::Scalar(Value::Bool(v)))
            }

            fn visit_i64<E: de::Error>(self, v: i64) -> Result<Pending, E> {
                Ok(Pending::Scalar(Value::from(v)))
            }

            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Pending, E> {
                Ok(Pending::Scalar(Value::from(v)))
            }

            fn visit_f64<E: de::Error>(self, v: f64) -> Result<Pending, E> {
                Ok(Pending::Scalar(Value::from(v)))
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<Pending, E> {
                Ok(Pending::Scalar(Value::from(v)))
            }

            fn visit_string<E: de::Error>(self, v: String) -> Result<Pending, E> {
                Ok(Pending::Scalar(Value::from(v)))
            }
        }

        deserializer.deserialize_any(PendingVisitor)
    }
}

/// Resolves a JSON tag to its KMIP name: a `0x` + 6 hex digits tag (KMIP Profiles 2.1
/// §5.5.1.3) and a normalized alias (e.g. `PKCS_12FriendlyName`) both become the name the
/// rest of the crate matches on. Unknown tags are kept as sent.
fn resolve_tag(tag: String) -> Cow<'static, str> {
    if let Some(hex) = tag
        .strip_prefix("0x")
        .or_else(|| tag.strip_prefix("0X"))
        .filter(|h| h.len() == 6)
    {
        let known = u32::from_str_radix(hex, 16).ok().and_then(|v| {
            kmip_2_1::kmip_types::Tag::from_repr(v)
                .map(<&'static str>::from)
                .or_else(|| kmip_1_4::kmip_types::Tag::from_repr(v).map(<&'static str>::from))
        });
        return known.map_or(Cow::Owned(tag), Cow::Borrowed);
    }
    kmip_2_1::kmip_types::Tag::from_str(&tag)
        .map_or(Cow::Owned(tag), |known| Cow::Borrowed(known.into()))
}

fn deserialize_integer<E>(v: &Value) -> Result<i64, E>
where
    E: de::Error,
{
    if let Some(s) = v.as_str() {
        if !s.starts_with("0x") {
            return Err(de::Error::custom(format!(
                "Invalid value for integer hex String: {s} (should start with 0x)"
            )));
        }
        let hex_part = &s[2..];
        let mut buf = [0_u8; 8];
        if hex_part.len() == 8 {
            hex::decode_to_slice(hex_part, &mut buf[4..]).map_err(|e| {
                de::Error::custom(format!(
                    "Invalid value for i64 hex String: {v} (not a hex string). Error: {e}",
                ))
            })?;
        } else if hex_part.len() == 16 {
            hex::decode_to_slice(hex_part, &mut buf).map_err(|e| {
                de::Error::custom(format!(
                    "Invalid value for i64 hex String: {v} (not a hex string). Error: {e}",
                ))
            })?;
        } else {
            return Err(de::Error::custom(format!(
                "Invalid value for hex String: {hex_part}",
            )));
        }
        return Ok(i64::from_be_bytes(buf));
    }
    v.as_i64()
        .ok_or_else(|| de::Error::custom(format!("visit_map: not a valid i64 integer: {v}")))
}

#[derive(Debug, Copy, Clone)]
enum HexTimeUnit {
    Seconds,
    // Microseconds,
}

/// Parse a hex string into a `OffsetDateTime`.
/// The hex string is expected to be in big-endian format
/// and in the format `0x<hex>`.
fn parse_hex_time<E: de::Error>(hex: &str, unit: HexTimeUnit) -> Result<OffsetDateTime, E> {
    let bytes = hex::decode(hex.get(2..).ok_or_else(|| {
        de::Error::custom(format!(
            "visit_map: indexing slicing failed for DateTimeExtended 2..: {hex}"
        ))
    })?)
    .map_err(|e| {
        de::Error::custom(format!(
            "Invalid value for i64 hex String: {hex} (not a hex string). Error: {e}",
        ))
    })?;

    Ok(match unit {
        HexTimeUnit::Seconds => {
            let v = i64::from_be_bytes(bytes.as_slice().try_into().map_err(|e| {
                de::Error::custom(format!(
                    "Invalid value for i64 hex String: {hex}. Error: {e}",
                ))
            })?);
            OffsetDateTime::from_unix_timestamp(v).map_err(|e| {
                de::Error::custom(format!(
                    "Invalid value for unix seconds timestamp: {hex}. Error: {e}",
                ))
            })?
        } // HexTimeUnit::Microseconds => {
          //     let v = i128::from_be_bytes(bytes.as_slice().try_into().map_err(|e| {
          //         de::Error::custom(format!(
          //             "Invalid value for i128 hex String: {hex}. Error: {e}",
          //         ))
          //     })?);
          //     OffsetDateTime::from_unix_timestamp_nanos(v * 1000).map_err(|e| {
          //         de::Error::custom(format!(
          //             "Invalid value for unix micro-seconds timestamp: {hex}. Error: {e}",
          //         ))
          //     })?
          // }
    })
}

impl<'de> Deserialize<'de> for KmipEnumerationVariant {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct KmipEnumVisitor;

        impl Visitor<'_> for KmipEnumVisitor {
            type Value = KmipEnumerationVariant;

            fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
                formatter.write_str("struct TTLV")
            }

            fn visit_string<E>(self, v: String) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                self.visit_str(v.as_str())
            }

            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                trace!("visit_str: {} chars", v.len());
                if v.starts_with("0x") {
                    let hex_string = v.get(2..).ok_or_else(|| {
                        de::Error::custom("Invalid hex string for enumeration value: {v}")
                    })?;
                    let bytes = hex::decode(hex_string).map_err(|e| {
                        de::Error::custom(format!(
                            "Invalid hex string for enumeration value: {v}. Error: {e}"
                        ))
                    })?;
                    let index = u32::from_be_bytes(bytes.try_into().map_err(|e| {
                        de::Error::custom(format!(
                            "Invalid byte length for enumeration value: {v}. Error: {e:?}"
                        ))
                    })?);
                    Ok(KmipEnumerationVariant {
                        value: index,
                        name: "".into(),
                    })
                } else {
                    Ok(KmipEnumerationVariant {
                        value: 0,
                        name: v.to_owned().into(),
                    })
                }
            }

            // all signed integers are converted to i64 by default
            fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                trace!("visit_i64: {}", v);
                Ok(KmipEnumerationVariant {
                    value: u32::try_from(v).map_err(|e| {
                        de::Error::custom(format!(
                            "Invalid i64 value for enumeration index: {v}. Error: {e:?}"
                        ))
                    })?,
                    name: "".into(),
                })
            }

            // all unsigned integers are converted to u64 by default
            fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                trace!("visit_u64: {}", v);
                Ok(KmipEnumerationVariant {
                    value: u32::try_from(v).map_err(|e| {
                        de::Error::custom(format!(
                            "Invalid u64 value for enumeration index: {v}. Error: {e:?}"
                        ))
                    })?,
                    name: "".into(),
                })
            }

            // all floating point numbers are converted to f64 by default
            fn visit_f64<E>(self, v: f64) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                trace!("visit_f64: {}", v);
                Err(de::Error::custom(format!(
                    "Invalid f64 value for enumeration index: {v}"
                )))
            }
        }

        deserializer.deserialize_any(KmipEnumVisitor)
    }
}
