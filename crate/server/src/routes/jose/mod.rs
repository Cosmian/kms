mod aes_gcm;
mod algorithm;
pub(crate) mod cek_cache;
mod models;
pub(crate) mod tags;

pub(crate) mod decrypt;
pub(crate) mod encrypt;
pub(crate) mod error;
pub(crate) mod keys;
pub(crate) mod mac;
pub(crate) mod sign;
pub(crate) mod unwrap;
pub(crate) mod verify;

// Re-export handlers under names that callers (start_kms_server, test_utils) can use
// directly without the double-path (crypto::encrypt::encrypt).
// Re-export shared types used by handlers and algorithm module
pub(crate) use algorithm::{
    JoseAlgorithm, JoseEncAlgorithm, cek_size_bytes, jose_oaep_hashes, jose_to_kmip_params,
};
pub(crate) use decrypt::decrypt as decrypt_handler;
pub(crate) use encrypt::encrypt as encrypt_handler;
pub(crate) use error::{
    CryptoApiError, CryptoResult, b64_decode, b64_encode, crypto_json_error_handler,
};
pub(crate) use keys::{create_key as create_key_handler, delete_key as delete_key_handler};
pub(crate) use mac::mac as mac_handler;
pub(crate) use models::*;
pub(crate) use sign::sign as sign_handler;
pub(crate) use tags::{
    add_tags as add_tags_handler, list_tags as list_tags_handler,
    remove_tags as remove_tags_handler,
};
pub(crate) use unwrap::unwrap_key as unwrap_key_handler;
pub(crate) use verify::verify as verify_handler;

/// Build the RFC 7515 §2 JWS Signing Input: `ASCII(protected_b64 + "." + payload_b64)`.
fn jws_signing_input(protected_b64: &str, payload_b64: &str) -> Vec<u8> {
    let mut signing_input = Vec::with_capacity(protected_b64.len() + 1 + payload_b64.len());
    signing_input.extend_from_slice(protected_b64.as_bytes());
    signing_input.push(b'.');
    signing_input.extend_from_slice(payload_b64.as_bytes());
    signing_input
}

/// Return the ECDSA coordinate byte-length for JOSE EC algorithms (None for non-EC algs).
///
/// Per RFC 7518 §3.4:
///   ES256 → P-256 → 32 bytes
///   ES384 → P-384 → 48 bytes
///   ES512 → P-521 → 66 bytes
pub(crate) const fn ecdsa_coord_size(alg: JoseAlgorithm) -> Option<usize> {
    match alg {
        JoseAlgorithm::ES256 => Some(32),
        JoseAlgorithm::ES384 => Some(48),
        JoseAlgorithm::ES512 => Some(66),
        _ => None,
    }
}

/// Convert an ECDSA signature from DER/ASN.1 encoding to JOSE fixed-size r||s (IEEE P1363).
///
/// RFC 7518 §3.4 requires that the signature be the concatenation of the zero-padded
/// big-endian integer representations of `r` and `s`, each `coord_size` bytes long.
pub(crate) fn ecdsa_der_to_p1363(der: &[u8], coord_size: usize) -> Result<Vec<u8>, CryptoApiError> {
    fn bad(msg: &str) -> CryptoApiError {
        CryptoApiError::InternalError(format!("Invalid ECDSA DER signature: {msg}"))
    }

    // Minimal DER ECDSA signature: 30 len 02 rlen r 02 slen s (at least 8 bytes)
    if der.len() < 8 || der.first() != Some(&0x30) {
        return Err(bad("bad SEQUENCE tag or too short"));
    }

    // Parse outer SEQUENCE length — only definite short (1-byte) and definite long
    // 1-byte forms are needed; ECDSA signatures for P-256/P-384/P-521 are tiny.
    let b1 = *der.get(1).ok_or_else(|| bad("truncated at length byte"))?;
    let header_end: usize = if b1 & 0x80 == 0 {
        2
    } else {
        if (b1 & 0x7f) != 1 {
            return Err(bad("unsupported multi-byte length encoding"));
        }
        if der.len() < 4 {
            return Err(bad("truncated at extended length"));
        }
        3
    };

    let data = der
        .get(header_end..)
        .ok_or_else(|| bad("truncated after SEQUENCE header"))?;

    // Parse first INTEGER (r): tag 0x02, length, value
    if data.first() != Some(&0x02) {
        return Err(bad("expected INTEGER tag for r"));
    }
    let r_len = usize::from(*data.get(1).ok_or_else(|| bad("truncated at r length"))?);
    let r_full = data
        .get(2..2 + r_len)
        .ok_or_else(|| bad("r value truncated"))?;

    // Parse second INTEGER (s)
    let rest = data
        .get(2 + r_len..)
        .ok_or_else(|| bad("truncated before s"))?;
    if rest.first() != Some(&0x02) {
        return Err(bad("expected INTEGER tag for s"));
    }
    let s_len = usize::from(*rest.get(1).ok_or_else(|| bad("truncated at s length"))?);
    let s_full = rest
        .get(2..2 + s_len)
        .ok_or_else(|| bad("s value truncated"))?;

    // Strip the leading 0x00 DER inserts to keep the sign bit clear
    let r = r_full.strip_prefix(&[0x00_u8][..]).unwrap_or(r_full);
    let s = s_full.strip_prefix(&[0x00_u8][..]).unwrap_or(s_full);

    if r.len() > coord_size || s.len() > coord_size {
        return Err(bad(&format!(
            "r ({}) or s ({}) exceeds coord_size ({coord_size})",
            r.len(),
            s.len()
        )));
    }

    // Left-pad r and s to coord_size bytes and concatenate
    let mut p1363 = vec![0_u8; coord_size * 2];
    let r_start = coord_size - r.len();
    let s_start = coord_size * 2 - s.len();
    p1363
        .get_mut(r_start..coord_size)
        .ok_or_else(|| bad("r placement out of bounds"))?
        .copy_from_slice(r);
    p1363
        .get_mut(s_start..)
        .ok_or_else(|| bad("s placement out of bounds"))?
        .copy_from_slice(s);
    Ok(p1363)
}

/// Strip leading zero bytes from a DER integer value, keeping at least one byte.
fn strip_der_zeros(buf: &[u8]) -> &[u8] {
    let pos = buf.iter().position(|&b| b != 0).unwrap_or(buf.len() - 1);
    buf.get(pos..).unwrap_or(buf)
}

/// Convert an ECDSA signature from JOSE fixed-size r||s (IEEE P1363) to DER/ASN.1.
///
/// The JOSE signature is `coord_size` bytes of `r` followed by `coord_size` bytes of `s`,
/// both zero-padded to the curve's coordinate size.
pub(crate) fn ecdsa_p1363_to_der(p1363: &[u8]) -> Result<Vec<u8>, CryptoApiError> {
    if !p1363.len().is_multiple_of(2) || p1363.is_empty() {
        return Err(CryptoApiError::InternalError(
            "P1363 ECDSA signature must have even, non-zero length".to_owned(),
        ));
    }
    let coord_size = p1363.len() / 2;
    let (r_raw, s_raw) = p1363.split_at(coord_size);

    let r_stripped = strip_der_zeros(r_raw);
    let s_stripped = strip_der_zeros(s_raw);

    // If the high bit is set, DER requires a leading 0x00 to indicate a positive integer
    let r_needs_pad = r_stripped.first().is_some_and(|&b| b >= 0x80);
    let s_needs_pad = s_stripped.first().is_some_and(|&b| b >= 0x80);

    let r_encoded_len = r_stripped.len() + usize::from(r_needs_pad);
    let s_encoded_len = s_stripped.len() + usize::from(s_needs_pad);

    // SEQUENCE content: 02 r_len r 02 s_len s
    let seq_len = 2 + r_encoded_len + 2 + s_encoded_len;
    // Lengths for P-256/P-384/P-521 are well under 256, so seq_len and component
    // lengths always fit in a u8 without truncation.
    let seq_len_byte = u8::try_from(seq_len).map_err(|e| {
        CryptoApiError::InternalError(format!("ECDSA DER: sequence length overflows u8: {e}"))
    })?;
    let r_len_byte = u8::try_from(r_encoded_len).map_err(|e| {
        CryptoApiError::InternalError(format!("ECDSA DER: r length overflows u8: {e}"))
    })?;
    let s_len_byte = u8::try_from(s_encoded_len).map_err(|e| {
        CryptoApiError::InternalError(format!("ECDSA DER: s length overflows u8: {e}"))
    })?;

    // DER length encoding: short form for 0-127, long form (0x81 <len>) for 128-255.
    // P-521 SEQUENCE content is ~138 bytes so long form is required for ES512.
    let needs_long_form = seq_len >= 0x80;
    let header_len = if needs_long_form { 3 } else { 2 };
    let mut der = Vec::with_capacity(header_len + seq_len);
    der.push(0x30);
    if needs_long_form {
        der.push(0x81);
    }
    der.push(seq_len_byte);

    der.push(0x02);
    der.push(r_len_byte);
    if r_needs_pad {
        der.push(0x00);
    }
    der.extend_from_slice(r_stripped);

    der.push(0x02);
    der.push(s_len_byte);
    if s_needs_pad {
        der.push(0x00);
    }
    der.extend_from_slice(s_stripped);

    Ok(der)
}

/// Deserialize a protected-header member as an optional string, treating any
/// non-string JSON value like an absent member (same as `Value::as_str`).
/// `Cow` so that strings containing JSON escapes still deserialize.
pub(super) fn lenient_str<'de, D>(
    deserializer: D,
) -> Result<Option<std::borrow::Cow<'de, str>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(serde::Deserialize)]
    #[serde(untagged)]
    enum MaybeStr<'a> {
        #[serde(borrow)]
        Str(std::borrow::Cow<'a, str>),
        Other(serde::de::IgnoredAny),
    }
    Ok(
        match <MaybeStr as serde::Deserialize>::deserialize(deserializer)? {
            MaybeStr::Str(s) => Some(s),
            MaybeStr::Other(_) => None,
        },
    )
}

/// Reject protected headers that are not JSON objects (e.g. JSON arrays or primitives)
/// before deserializing into typed structs whose fields would otherwise be mapped by position
/// from a JSON array by serde.
pub(super) fn ensure_json_object(json_bytes: &[u8]) -> Result<(), CryptoApiError> {
    let first_non_ws = json_bytes
        .iter()
        .copied()
        .find(|b| !b.is_ascii_whitespace());
    if first_non_ws != Some(b'{') {
        return Err(CryptoApiError::BadRequest(
            "Protected header must be a JSON object".to_owned(),
        ));
    }
    Ok(())
}

/// Name a `/v1/crypto` request in the audit log as `METHOD /route/pattern` and, when given,
/// the key it acts on. Calling it again overwrites the previous values.
pub(crate) fn audit(req: &actix_web::HttpRequest, kid: Option<&str>) {
    use actix_web::HttpMessage as _;

    use crate::middlewares::{KmipObjectUid, KmipOperationName};

    let operation = req
        .match_pattern()
        .map(|pattern| format!("{} {pattern}", req.method()));
    let mut extensions = req.extensions_mut();
    if let Some(operation) = operation {
        extensions.insert(KmipOperationName(operation));
    }
    if let Some(kid) = kid {
        extensions.insert(KmipObjectUid(kid.to_owned()));
    }
}
#[cfg(test)]
mod lenient_str_tests {
    use std::borrow::Cow;

    use serde::Deserialize;

    #[derive(Deserialize)]
    struct H<'a> {
        #[serde(default, borrow, deserialize_with = "super::lenient_str")]
        kid: Option<Cow<'a, str>>,
    }

    #[test]
    fn escaped_string_is_kept_and_non_string_is_absent() {
        let h: H = serde_json::from_str(r#"{"kid":"a\u0062\/c"}"#).unwrap();
        assert_eq!(h.kid.as_deref(), Some("ab/c"));
        let h: H = serde_json::from_str(r#"{"kid":42}"#).unwrap();
        assert!(h.kid.is_none());
        let h: H = serde_json::from_str(r"{}").unwrap();
        assert!(h.kid.is_none());
    }

    #[test]
    fn test_ensure_json_object_rejects_arrays_and_primitives() {
        use super::ensure_json_object;

        ensure_json_object(br#"{"kid":"k1"}"#).unwrap();
        ensure_json_object(b"  \n\t {\"kid\":\"k1\"} ").unwrap();

        for input in [
            &b"[\"k1\",\"dir\",\"A256GCM\"]"[..],
            b"\"just a string\"",
            b"12345",
            b"true",
            b"",
            b"   ",
        ] {
            ensure_json_object(input).unwrap_err();
        }
    }
}

#[cfg(test)]
mod characterization_tests {
    use super::{ecdsa_der_to_p1363, ecdsa_p1363_to_der};

    /// `(coordinate size, P1363 r || s, DER ECDSA-Sig-Value)` for P-256, P-384 and P-521. Each case
    /// has a first half with the high bit set (needs a DER sign byte) and a second half with
    /// leading zero bytes (stripped by DER).
    fn vectors() -> [(usize, Vec<u8>, Vec<u8>); 3] {
        [
            (
                32,
                [&[0x80][..], &[0x11; 31], &[0x00, 0x00, 0x7f], &[0x22; 29]].concat(),
                [
                    &[0x30, 0x43, 0x02, 0x21, 0x00, 0x80][..],
                    &[0x11; 31],
                    &[0x02, 0x1e, 0x7f],
                    &[0x22; 29],
                ]
                .concat(),
            ),
            (
                48,
                [&[0xff][..], &[0x55; 47], &[0x00, 0x01], &[0x66; 46]].concat(),
                [
                    &[0x30, 0x64, 0x02, 0x31, 0x00, 0xff][..],
                    &[0x55; 47],
                    &[0x02, 0x2f, 0x01],
                    &[0x66; 46],
                ]
                .concat(),
            ),
            (
                66,
                [&[0x01][..], &[0x33; 65], &[0x00, 0x80], &[0x44; 64]].concat(),
                [
                    &[0x30, 0x81, 0x88, 0x02, 0x42, 0x01][..],
                    &[0x33; 65],
                    &[0x02, 0x42, 0x00, 0x80],
                    &[0x44; 64],
                ]
                .concat(),
            ),
        ]
    }

    #[test]
    fn valid_vectors_are_byte_exact_in_both_directions() {
        for (n, p1363, der) in vectors() {
            assert_eq!(ecdsa_p1363_to_der(&p1363).unwrap(), der, "n={n}");
            assert_eq!(ecdsa_der_to_p1363(&der, n).unwrap(), p1363, "n={n}");
        }
    }

    #[test]
    fn p1363_to_der_rejects_odd_and_empty_input() {
        for input in [&[][..], &[1, 2, 3]] {
            assert_eq!(
                ecdsa_p1363_to_der(input).unwrap_err().to_string(),
                "P1363 ECDSA signature must have even, non-zero length"
            );
        }
    }

    #[test]
    fn der_to_p1363_malformed_inputs() {
        let (n, p1363, der) = vectors().into_iter().next().unwrap();

        let truncated = &der[..der.len() - 1];
        assert_eq!(
            ecdsa_der_to_p1363(truncated, n).unwrap_err().to_string(),
            "Invalid ECDSA DER signature: s value truncated"
        );

        let mut wrong_tag = der.clone();
        wrong_tag[0] = 0x31;
        assert_eq!(
            ecdsa_der_to_p1363(&wrong_tag, n).unwrap_err().to_string(),
            "Invalid ECDSA DER signature: bad SEQUENCE tag or too short"
        );

        // Bytes after the SEQUENCE are ignored.
        let mut trailing = der;
        trailing.push(0x00);
        assert_eq!(ecdsa_der_to_p1363(&trailing, n).unwrap(), p1363);

        // `r` with a redundant leading zero: 33 significant bytes once the sign byte is removed.
        let non_minimal = [
            &[0x30, 0x44, 0x02, 0x22, 0x00, 0x00, 0x80][..],
            &[0x11; 31],
            &[0x02, 0x1e, 0x7f],
            &[0x22; 29],
        ]
        .concat();
        assert_eq!(
            ecdsa_der_to_p1363(&non_minimal, n).unwrap_err().to_string(),
            "Invalid ECDSA DER signature: r (33) or s (30) exceeds coord_size (32)"
        );
    }
}
