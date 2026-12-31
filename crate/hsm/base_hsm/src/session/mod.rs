use std::collections::HashSet;

use cosmian_crypto_core::bytes_ser_de::Deserializer;
use cosmian_kms_interfaces::RotationSchedule;

use crate::{HError, HResult};

const TAGGED_LABEL_MARKER: &str = "cosmian-kms-tags-v1";
/// UTF-8-safe prefix for encoded tagged labels stored in `CKA_LABEL`.
const TAGGED_LABEL_HEX_PREFIX: &[u8] = b"CKTAG1:";
/// LEB128 binary tag marker prefix used inside the UTF-8-safe representation.
const TAGGED_LABEL_LEB128_MAGIC: &[u8] = b"CKTAG1";

const fn nibble_to_hex(nibble: u8) -> u8 {
    match nibble {
        0..=9 => b'0' + nibble,
        10..=15 => b'a' + nibble - 10,
        _ => b'?',
    }
}

fn encode_hex(bytes: &[u8]) -> Vec<u8> {
    let mut encoded = Vec::with_capacity(bytes.len().saturating_mul(2));
    for &byte in bytes {
        encoded.push(nibble_to_hex(byte >> 4));
        encoded.push(nibble_to_hex(byte & 0x0F));
    }
    encoded
}

pub(crate) fn utf8_label(id: &[u8]) -> Vec<u8> {
    String::from_utf8(id.to_vec()).map_or_else(|_| encode_hex(id), String::into_bytes)
}

const fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn decode_hex(bytes: &[u8]) -> Option<Vec<u8>> {
    if !bytes.len().is_multiple_of(2) {
        return None;
    }
    bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            let high = hex_value(pair.first().copied()?)?;
            let low = hex_value(pair.get(1).copied()?)?;
            Some((high << 4) | low)
        })
        .collect()
}

/// Version of the rotation-schedule section appended after the tags of a tagged label.
const SCHEDULE_SECTION_VERSION: u64 = 1;
/// Julian day of 1970-01-01, the epoch of the serialized schedule anchor.
const UNIX_EPOCH_JULIAN_DAY: i32 = 2_440_588;
const SCHEDULE_FLAG_LEGACY_END_DATE: u64 = 1;

fn write_schedule(
    ser: &mut cosmian_crypto_core::bytes_ser_de::Serializer,
    schedule: &RotationSchedule,
) -> HResult<()> {
    let anchor = match schedule.anchor {
        None => 0,
        Some(date) => u64::try_from(i64::from(date.to_julian_day() - UNIX_EPOCH_JULIAN_DAY) + 1)
            .map_err(|e| HError::Default(format!("Rotation anchor before 1970: {e}")))?,
    };
    let flags = if schedule.legacy_end_date {
        SCHEDULE_FLAG_LEGACY_END_DATE
    } else {
        0
    };
    // One short ASCII string (`version:interval_days:anchor:flags`) rather than LEB128 integers:
    // an anchor of ~20 000 days always has a byte >= 0x80, which would make the compact binary
    // label invalid UTF-8 and force the doubled hex form on short-label HSMs (Proteccio, 128 B).
    let text = format!(
        "{SCHEDULE_SECTION_VERSION}:{}:{anchor}:{flags}",
        schedule.interval_days
    );
    ser.write_vec(text.as_bytes())
        .map_err(|e| HError::Default(format!("Failed serializing rotation schedule: {e}")))?;
    Ok(())
}

/// Reads the optional schedule section. `None` when absent, malformed or of an unknown version.
fn read_schedule(de: &mut Deserializer) -> Option<RotationSchedule> {
    let text = String::from_utf8(de.read_vec().ok()?).ok()?;
    let mut fields = text.split(':');
    if fields.next()?.parse::<u64>().ok()? != SCHEDULE_SECTION_VERSION {
        return None;
    }
    let interval_days = fields.next()?.parse::<u32>().ok()?;
    let anchor = match fields.next()?.parse::<u64>().ok()? {
        0 => None,
        days => {
            let julian = i32::try_from(days - 1)
                .ok()?
                .checked_add(UNIX_EPOCH_JULIAN_DAY)?;
            Some(time::Date::from_julian_day(julian).ok()?)
        }
    };
    let flags = fields.next()?.parse::<u64>().ok()?;
    Some(RotationSchedule {
        interval_days,
        anchor,
        legacy_end_date: flags & SCHEDULE_FLAG_LEGACY_END_DATE != 0,
    })
}

/// Serializes the tags and the rotation schedule of a key into a `CKA_LABEL` payload.
///
/// Returns `Ok(None)` when there is nothing to persist (no tags, no schedule) or, without a
/// schedule, when the tags do not fit `max_len`. A schedule is never dropped silently: if it
/// does not fit, the call fails.
pub(crate) fn serialize_tagged_label(
    id: &[u8],
    tags: Option<&HashSet<String>>,
    schedule: Option<&RotationSchedule>,
    max_len: Option<usize>,
) -> HResult<Option<Vec<u8>>> {
    let tags = tags.filter(|tags| !tags.is_empty());
    if tags.is_none() && schedule.is_none() {
        return Ok(None);
    }

    let mut bytes = Vec::new();
    bytes.extend_from_slice(TAGGED_LABEL_LEB128_MAGIC);
    let mut ser = cosmian_crypto_core::bytes_ser_de::Serializer::new();
    ser.write_vec(id)
        .map_err(|e| HError::Default(format!("Failed serializing id: {e}")))?;
    ser.write_leb128_u64(u64::try_from(tags.map_or(0, HashSet::len))?)
        .map_err(|e| HError::Default(format!("Failed serializing tag count: {e}")))?;
    for tag in tags.into_iter().flatten() {
        ser.write_vec(tag.as_bytes())
            .map_err(|e| HError::Default(format!("Failed serializing tag: {e}")))?;
    }
    if let Some(schedule) = schedule {
        write_schedule(&mut ser, schedule)?;
    }
    bytes.extend_from_slice(&ser.finalize());

    let mut encoded = TAGGED_LABEL_HEX_PREFIX.to_vec();
    encoded.extend(encode_hex(&bytes));
    if let Some(max) = max_len {
        if encoded.len() <= max {
            return Ok(Some(encoded));
        }
        // The hex form doubles the payload size and can exceed short HSM label
        // limits (Proteccio caps CKA_LABEL at 128 bytes). Fall back to the
        // compact LEB128 binary form when it still fits and is valid UTF-8
        // (the case for the ASCII ids KMS normally produces), so tags survive
        // instead of being silently dropped.
        if bytes.len() <= max && std::str::from_utf8(&bytes).is_ok() {
            return Ok(Some(bytes));
        }
        if schedule.is_some() {
            return Err(HError::Default(format!(
                "CKA_LABEL too long to carry the rotation schedule ({} bytes, limit {max})",
                bytes.len()
            )));
        }
        return Ok(None);
    }
    Ok(Some(encoded))
}

type TaggedLabel = (String, HashSet<String>, Option<RotationSchedule>);

fn deserialize_tagged_payload(payload: &[u8]) -> Option<TaggedLabel> {
    let mut de = Deserializer::new(payload);
    let id_bytes = de.read_vec().ok()?;
    let num_tags = de.read_leb128_u64().ok()?;
    let capacity = usize::try_from(num_tags).ok()?;
    let mut tags = HashSet::with_capacity(capacity);
    for _ in 0..num_tags {
        let tag = String::from_utf8(de.read_vec().ok()?).ok()?;
        tags.insert(tag);
    }
    let schedule = read_schedule(&mut de);
    Some((String::from_utf8(id_bytes).ok()?, tags, schedule))
}

pub(crate) fn deserialize_tagged_label(bytes: Vec<u8>) -> HResult<TaggedLabel> {
    if let Some(encoded) = bytes.strip_prefix(TAGGED_LABEL_HEX_PREFIX)
        && let Some(decoded) = decode_hex(encoded)
        && let Some(payload) = decoded.strip_prefix(TAGGED_LABEL_LEB128_MAGIC)
        && let Some(result) = deserialize_tagged_payload(payload)
    {
        return Ok(result);
    }

    if let Some(payload) = bytes.strip_prefix(TAGGED_LABEL_LEB128_MAGIC)
        && let Some(result) = deserialize_tagged_payload(payload)
    {
        return Ok(result);
    }

    if let Ok((marker, tags, id_str)) =
        serde_json::from_slice::<(String, HashSet<String>, String)>(&bytes)
        && marker == TAGGED_LABEL_MARKER
    {
        return Ok((id_str, tags, None));
    }
    if let Ok((marker, tags, id_bytes)) =
        serde_json::from_slice::<(String, HashSet<String>, Vec<u8>)>(&bytes)
        && marker == TAGGED_LABEL_MARKER
    {
        return String::from_utf8(id_bytes)
            .map(|id| (id, tags, None))
            .map_err(|error| HError::Default(format!("Failed decoding HSM key label: {error}")));
    }

    String::from_utf8(bytes)
        .map(|label| (label, HashSet::new(), None))
        .map_err(|error| HError::Default(format!("Failed decoding HSM key label: {error}")))
}

#[cfg(test)]
#[expect(
    clippy::panic_in_result_fn,
    reason = "tests: a panic is the failure signal"
)]
mod tests {
    use std::collections::HashSet;

    use cosmian_crypto_core::bytes_ser_de::Deserializer;
    use cosmian_kms_interfaces::RotationSchedule;

    use super::{
        TAGGED_LABEL_HEX_PREFIX, TAGGED_LABEL_LEB128_MAGIC, decode_hex, deserialize_tagged_label,
        serialize_tagged_label, utf8_label,
    };

    #[test]
    fn tagged_label_round_trip() {
        let tags = HashSet::from(["bench".to_owned(), "disk".to_owned()]);
        let encoded = serialize_tagged_label(b"key-id", Some(&tags), None, None);
        assert!(encoded.is_ok());
        let Ok(Some(encoded)) = encoded else {
            return;
        };
        assert!(encoded.iter().all(u8::is_ascii));
        assert_eq!(
            deserialize_tagged_label(encoded).ok(),
            Some(("key-id".to_owned(), tags, None))
        );
    }

    #[test]
    fn tagged_label_exceeding_max_len_falls_back_to_none() {
        let tags = HashSet::from(["bench".to_owned(), "disk".to_owned()]);
        let encoded = serialize_tagged_label(b"key-id", Some(&tags), None, Some(10));
        assert_eq!(encoded.ok(), Some(None));
    }

    #[test]
    fn tagged_label_falls_back_to_binary_when_hex_exceeds_limit() -> crate::HResult<()> {
        // Mirrors the delegated-benchmark key UID + tag set: the hex form is
        // ~190 bytes (over Proteccio's 128-byte CKA_LABEL cap) while the compact
        // LEB128 binary form is ~92 bytes and must be selected so tags survive.
        let id = b"pkcs11_ec_01234567-89ab-cdef-0123-456789abcdef";
        let tags = HashSet::from([
            "pkcs11-bench".to_owned(),
            "disk-encryption".to_owned(),
            "_sk".to_owned(),
            "_pk".to_owned(),
        ]);
        let encoded =
            serialize_tagged_label(id, Some(&tags), None, Some(128))?.ok_or_else(|| {
                crate::HError::Default("binary form must fit within 128 bytes".to_owned())
            })?;
        if encoded.len() > 128 {
            return Err(crate::HError::Default(format!(
                "binary label exceeds the HSM limit: {} bytes",
                encoded.len()
            )));
        }
        let (roundtrip_id, roundtrip_tags, _) = deserialize_tagged_label(encoded)?;
        if roundtrip_id.as_bytes() != id.as_slice() {
            return Err(crate::HError::Default("id did not round-trip".to_owned()));
        }
        if roundtrip_tags != tags {
            return Err(crate::HError::Default("tags did not round-trip".to_owned()));
        }
        Ok(())
    }

    #[test]
    fn plain_label_remains_compatible() {
        assert_eq!(
            deserialize_tagged_label(b"key-id".to_vec()).ok(),
            Some(("key-id".to_owned(), HashSet::new(), None))
        );
    }

    #[test]
    fn binary_identifier_falls_back_to_utf8_hex_label() {
        assert_eq!(utf8_label(&[0x00, 0xFF]), b"00ff");
    }

    fn schedule() -> RotationSchedule {
        RotationSchedule {
            interval_days: 30,
            anchor: time::Date::from_julian_day(super::UNIX_EPOCH_JULIAN_DAY + 20_000).ok(),
            legacy_end_date: true,
        }
    }

    #[test]
    fn schedule_round_trips_in_hex_and_binary_forms() -> crate::HResult<()> {
        let tags = HashSet::from(["t".to_owned()]);
        let expected = ("id".to_owned(), tags.clone(), Some(schedule()));
        let hex = serialize_tagged_label(b"id", Some(&tags), Some(&schedule()), None)?
            .ok_or_else(|| crate::HError::Default("no label".to_owned()))?;
        assert!(hex.starts_with(TAGGED_LABEL_HEX_PREFIX));
        assert_eq!(deserialize_tagged_label(hex)?, expected);

        // Max length too small for the hex form: the binary form is used (it is valid UTF-8).
        let binary = serialize_tagged_label(b"id", Some(&tags), Some(&schedule()), Some(32))?
            .ok_or_else(|| crate::HError::Default("no label".to_owned()))?;
        assert!(binary.starts_with(TAGGED_LABEL_LEB128_MAGIC));
        assert!(!binary.starts_with(TAGGED_LABEL_HEX_PREFIX));
        assert_eq!(deserialize_tagged_label(binary)?, expected);
        Ok(())
    }

    #[test]
    fn schedule_without_anchor_round_trips() -> crate::HResult<()> {
        let schedule = RotationSchedule::default();
        let label = serialize_tagged_label(b"id", None, Some(&schedule), None)?
            .ok_or_else(|| crate::HError::Default("no label".to_owned()))?;
        assert_eq!(
            deserialize_tagged_label(label)?,
            ("id".to_owned(), HashSet::new(), Some(schedule))
        );
        Ok(())
    }

    #[test]
    fn keyset_label_with_schedule_fits_a_128_byte_limit() -> crate::HResult<()> {
        let tags = HashSet::from(["rotate:hsm::1::keyset-name-0123456789".to_owned()]);
        let label = serialize_tagged_label(
            b"keyset-name-0123456789",
            Some(&tags),
            Some(&schedule()),
            Some(128),
        )?
        .ok_or_else(|| crate::HError::Default("no label".to_owned()))?;
        assert!(label.len() <= 128);
        assert!(label.starts_with(TAGGED_LABEL_LEB128_MAGIC));
        assert_eq!(
            deserialize_tagged_label(label)?,
            ("keyset-name-0123456789".to_owned(), tags, Some(schedule()))
        );
        Ok(())
    }

    #[test]
    fn schedule_over_label_limit_is_an_error() {
        let tags = HashSet::from(["tag".to_owned()]);
        let long_id = [b'a'; 120];
        assert!(matches!(
            serialize_tagged_label(&long_id, Some(&tags), Some(&schedule()), Some(128)),
            Err(crate::HError::Default(_))
        ));
        // Without a schedule the same label still degrades to a plain label.
        assert_eq!(
            serialize_tagged_label(&long_id, Some(&tags), None, Some(128)).ok(),
            Some(None)
        );
    }

    /// Decoder of the label format before the schedule section existed (N-1 reader).
    fn read_id_and_tags_only(label: &[u8]) -> Option<(String, HashSet<String>)> {
        let decoded = decode_hex(label.strip_prefix(TAGGED_LABEL_HEX_PREFIX)?)?;
        let mut de = Deserializer::new(decoded.strip_prefix(TAGGED_LABEL_LEB128_MAGIC)?);
        let id = String::from_utf8(de.read_vec().ok()?).ok()?;
        let count = de.read_leb128_u64().ok()?;
        let mut tags = HashSet::new();
        for _ in 0..count {
            tags.insert(String::from_utf8(de.read_vec().ok()?).ok()?);
        }
        Some((id, tags))
    }

    #[test]
    fn n_minus_1_reader_ignores_schedule_section() -> crate::HResult<()> {
        let tags = HashSet::from(["t".to_owned()]);
        let label = serialize_tagged_label(b"id", Some(&tags), Some(&schedule()), None)?
            .ok_or_else(|| crate::HError::Default("no label".to_owned()))?;
        assert_eq!(read_id_and_tags_only(&label), Some(("id".to_owned(), tags)));
        Ok(())
    }

    #[test]
    fn unknown_schedule_version_reads_as_none() -> crate::HResult<()> {
        let mut ser = cosmian_crypto_core::bytes_ser_de::Serializer::new();
        ser.write_vec(b"id")
            .and_then(|_| ser.write_leb128_u64(0))
            .and_then(|_| ser.write_vec(b"2:30:0:0"))
            .map_err(|e| crate::HError::Default(e.to_string()))?;
        let mut label = TAGGED_LABEL_LEB128_MAGIC.to_vec();
        label.extend(ser.finalize().iter());
        assert_eq!(
            deserialize_tagged_label(label)?,
            ("id".to_owned(), HashSet::new(), None)
        );
        Ok(())
    }
}

#[cfg(test)]
#[expect(
    clippy::panic_in_result_fn,
    reason = "tests: a panic is the failure signal"
)]
mod message_signature_tests;

mod aes;
mod aes_key_wrap;
pub(crate) mod ec;
mod ecdh_rewrap;
mod eddsa;
#[cfg(feature = "non-fips")]
mod hss;
pub(crate) mod key_wrap;
mod message_aead;
pub(crate) mod message_context;
mod message_sign;
mod message_verify;
mod rsa;
mod sp800_108;

mod session_impl;
pub(crate) use ec::{curve_byte_size, curve_from_der_oid};
pub use rsa::RsaOaepDigest;
pub(crate) use session_impl::AES_GMAC_IV_LENGTH;
pub use session_impl::{
    AesKeySize, DerivedKeySpec, HkdfParams, HsmEncryptionAlgorithm, HsmSigningAlgorithm,
    RsaKeySize, Session,
};
