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
use std::sync::Arc;

pub(crate) use algorithm::{
    JoseAlgorithm, JoseEncAlgorithm, cek_size_bytes, ensure_dir_key_matches_enc,
    ensure_jws_alg_matches_key, jose_oaep_hashes, jose_to_kmip_params,
};
use cosmian_kms_server_database::reexport::{
    cosmian_kmip::kmip_2_1::KmipOperation, cosmian_kms_interfaces::ObjectWithMetadata,
};
pub(crate) use decrypt::decrypt as decrypt_handler;
pub(crate) use encrypt::encrypt as encrypt_handler;
pub(crate) use error::{
    CryptoApiError, CryptoResult, b64_decode, b64_encode, crypto_json_error_handler,
};
pub(crate) use keys::{create_key as create_key_handler, delete_key as delete_key_handler};
pub(crate) use mac::mac as mac_handler;
pub(crate) use models::*;
use openssl::{bn::BigNum, ecdsa::EcdsaSig};
pub(crate) use sign::sign as sign_handler;
pub(crate) use tags::{
    add_tags as add_tags_handler, list_tags as list_tags_handler,
    remove_tags as remove_tags_handler,
};
pub(crate) use unwrap::unwrap_key as unwrap_key_handler;
pub(crate) use verify::verify as verify_handler;

use crate::{
    core::{KMS, ObjectHandle, retrieve_object_utils::retrieve_object_for_operation},
    middlewares::UserId,
};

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
    let bad = |e: openssl::error::ErrorStack| {
        CryptoApiError::InternalError(format!("Invalid ECDSA DER signature: {e}"))
    };
    let pad = i32::try_from(coord_size).map_err(|e| {
        CryptoApiError::InternalError(format!("Invalid ECDSA DER signature: coord_size: {e}"))
    })?;
    let sig = EcdsaSig::from_der(der).map_err(bad)?;
    Ok([
        sig.r().to_vec_padded(pad).map_err(bad)?,
        sig.s().to_vec_padded(pad).map_err(bad)?,
    ]
    .concat())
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
    let bad = |e: openssl::error::ErrorStack| {
        CryptoApiError::InternalError(format!("ECDSA DER encoding failed: {e}"))
    };
    let (r, s) = p1363.split_at(p1363.len() / 2);
    EcdsaSig::from_private_components(
        BigNum::from_slice(r).map_err(bad)?,
        BigNum::from_slice(s).map_err(bad)?,
    )
    .and_then(|sig| sig.to_der())
    .map_err(bad)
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

/// Stored key `kid`, read to check a JOSE `alg`/`enc` against it. `GetAttributes` exposes no
/// key material and admits every state; the KMIP operation that follows enforces its own
/// permission and state.
async fn stored_key(
    kms: &KMS,
    user: &UserId,
    kid: &str,
) -> Result<Arc<ObjectWithMetadata>, CryptoApiError> {
    Box::pin(retrieve_object_for_operation(
        ObjectHandle::from(kid),
        KmipOperation::GetAttributes,
        kms,
        user,
    ))
    .await
    .map_err(CryptoApiError::from)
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

        // OpenSSL reports malformed DER without naming the cause.
        let truncated = &der[..der.len() - 1];
        ecdsa_der_to_p1363(truncated, n).unwrap_err();

        let mut wrong_tag = der.clone();
        wrong_tag[0] = 0x31;
        ecdsa_der_to_p1363(&wrong_tag, n).unwrap_err();

        // Bytes after the SEQUENCE are ignored.
        let mut trailing = der;
        trailing.push(0x00);
        assert_eq!(ecdsa_der_to_p1363(&trailing, n).unwrap(), p1363);

        // `r` with a redundant leading zero is not minimal DER.
        let non_minimal = [
            &[0x30, 0x44, 0x02, 0x22, 0x00, 0x00, 0x80][..],
            &[0x11; 31],
            &[0x02, 0x1e, 0x7f],
            &[0x22; 29],
        ]
        .concat();
        ecdsa_der_to_p1363(&non_minimal, n).unwrap_err();
    }
}
