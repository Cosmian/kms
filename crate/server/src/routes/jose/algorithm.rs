use cosmian_kms_server_database::reexport::cosmian_kmip::{
    kmip_0::kmip_types::{
        BlockCipherMode, CryptographicUsageMask, HashingAlgorithm, PaddingMethod,
    },
    kmip_2_1::kmip_types::{
        CryptographicAlgorithm, CryptographicParameters, DigitalSignatureAlgorithm,
        RecommendedCurve,
    },
};
use serde::{Deserialize, Serialize};

use super::CryptoApiError;

/// JOSE `alg` identifier per RFC 7518.
///
/// Covers key-management, signature, and MAC algorithms supported by `/v1/crypto`.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Serialize,
    Deserialize,
    strum::IntoStaticStr,
    strum::Display,
    strum::EnumString,
    strum::VariantNames,
)]
#[strum(parse_err_ty = String, parse_err_fn = unknown_jose_alg)]
pub(crate) enum JoseAlgorithm {
    /// Direct key agreement — no key wrapping (RFC 7518 §4.5)
    #[serde(rename = "dir")]
    #[strum(serialize = "dir")]
    Dir,
    // ── RSA-OAEP key management (RFC 7518 §4.3) ──
    /// RSAES-OAEP using SHA-1 and MGF1 with SHA-1
    #[serde(rename = "RSA-OAEP")]
    #[strum(serialize = "RSA-OAEP")]
    RsaOaep,
    /// RSAES-OAEP using SHA-256 and MGF1 with SHA-256
    #[serde(rename = "RSA-OAEP-256")]
    #[strum(serialize = "RSA-OAEP-256")]
    RsaOaep256,
    // ── ECDH-ES key management (RFC 7518 §4.6) ──
    //
    // FIPS-available for NIST curves (P-256/P-384/P-521, SP 800-56Ar3 approved).
    // X25519 (OKP) support is layered on top at the decrypt/keys/JWKS call sites,
    // gated `#[cfg(feature = "non-fips")]` there — the enum variant itself is
    // curve-agnostic since the JOSE `alg` string is shared between EC and OKP keys.
    /// ECDH-ES Direct Key Agreement — the derived key is the CEK directly
    #[serde(rename = "ECDH-ES")]
    #[strum(serialize = "ECDH-ES")]
    EcdhEs,
    /// ECDH-ES with AES-128 Key Wrap of a random CEK
    #[serde(rename = "ECDH-ES+A128KW")]
    #[strum(serialize = "ECDH-ES+A128KW")]
    EcdhEsA128KW,
    /// ECDH-ES with AES-256 Key Wrap of a random CEK
    #[serde(rename = "ECDH-ES+A256KW")]
    #[strum(serialize = "ECDH-ES+A256KW")]
    EcdhEsA256KW,
    // ── RSA PKCS#1 v1.5 signatures (RFC 7518 §3.3) ──
    RS256,
    RS384,
    RS512,
    // ── RSA PSS signatures (RFC 7518 §3.5) ──
    PS256,
    PS384,
    PS512,
    // ── ECDSA signatures (RFC 7518 §3.4) ──
    ES256,
    ES384,
    ES512,
    // ── HMAC (RFC 7518 §3.2) ──
    HS256,
    HS384,
    HS512,
    // ── Post-quantum / EdDSA algorithms ──
    EdDSA,
    /// ML-DSA-44 under its registered JOSE name `ML-DSA-44` (RFC 9964 §5); the pre-RFC name
    /// `MLDSA44`, emitted by KMS ≤ 5.31, is still accepted on input but never emitted.
    #[serde(rename = "ML-DSA-44", alias = "MLDSA44")]
    #[strum(to_string = "ML-DSA-44", serialize = "MLDSA44")]
    MLDSA44,
}

fn unknown_jose_alg(s: &str) -> String {
    format!(
        "Unknown JOSE alg identifier '{s}'. Supported: {}.",
        <JoseAlgorithm as strum::VariantNames>::VARIANTS.join(", ")
    )
}

impl JoseAlgorithm {
    /// Return the static string identifier for this JOSE algorithm.
    #[must_use]
    pub(crate) fn as_str(self) -> &'static str {
        self.into()
    }
}

/// JOSE `enc` content-encryption algorithm identifier (RFC 7518 §5.1).
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Serialize,
    Deserialize,
    strum::IntoStaticStr,
    strum::Display,
    strum::EnumString,
    strum::VariantNames,
)]
#[strum(parse_err_ty = String, parse_err_fn = unknown_jose_enc)]
pub(crate) enum JoseEncAlgorithm {
    A128GCM,
    A192GCM,
    A256GCM,
}

fn unknown_jose_enc(s: &str) -> String {
    format!(
        "Unsupported content-encryption algorithm '{s}'. Supported: {}.",
        <JoseEncAlgorithm as strum::VariantNames>::VARIANTS.join(", ")
    )
}

impl JoseEncAlgorithm {
    /// Return the static string identifier for this content-encryption algorithm.
    #[must_use]
    pub(crate) fn as_str(self) -> &'static str {
        self.into()
    }
}

/// Derive KMIP `CryptographicParameters` from JOSE algorithm identifiers.
///
/// For encrypt/decrypt, pass both `alg` and `enc`.
/// For sign/verify, pass only `alg` (set `enc = None`).
/// For MAC, pass only `alg` (set `enc = None`).
pub(crate) fn jose_to_kmip_params(
    alg: JoseAlgorithm,
    enc: Option<JoseEncAlgorithm>,
) -> Result<CryptographicParameters, CryptoApiError> {
    enc.map_or_else(
        || build_alg_params(alg),
        |enc_val| build_enc_params(alg, enc_val),
    )
}

/// Build KMIP parameters for content-encryption operations (encrypt/decrypt).
///
/// For `dir`: returns AES-GCM parameters (used directly by KMIP Encrypt).
/// For `RSA-OAEP` / `RSA-OAEP-256`: returns AES-GCM parameters for the CEK
/// (the RSA wrapping is handled inline by the REST handler, not via KMIP).
fn build_enc_params(
    alg: JoseAlgorithm,
    enc: JoseEncAlgorithm,
) -> Result<CryptographicParameters, CryptoApiError> {
    match alg {
        JoseAlgorithm::Dir
        | JoseAlgorithm::RsaOaep
        | JoseAlgorithm::RsaOaep256
        | JoseAlgorithm::EcdhEs
        | JoseAlgorithm::EcdhEsA128KW
        | JoseAlgorithm::EcdhEsA256KW => {}
        _ => {
            return Err(CryptoApiError::UnsupportedAlgorithm(format!(
                "Unsupported key management algorithm '{alg}'. Supported: dir, RSA-OAEP, \
                 RSA-OAEP-256, ECDH-ES, ECDH-ES+A128KW, ECDH-ES+A256KW."
            )));
        }
    }

    // padding_method is co-located with block_cipher_mode intentionally:
    // GCM is a stream-cipher mode and requires PaddingMethod::None; CBC-like modes
    // require PKCS5 padding.  Adding a new enc here without also setting the right
    // padding_method would be a silent crypto error.
    let (block_cipher_mode, padding_method) = match enc {
        JoseEncAlgorithm::A128GCM | JoseEncAlgorithm::A192GCM | JoseEncAlgorithm::A256GCM => {
            (BlockCipherMode::GCM, PaddingMethod::None)
        }
    };

    Ok(CryptographicParameters {
        cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
        block_cipher_mode: Some(block_cipher_mode),
        padding_method: Some(padding_method),
        // tag_length is in bytes; JOSE GCM always uses 128-bit (16-byte) authentication tag
        tag_length: Some(16),
        ..Default::default()
    })
}

/// Build KMIP parameters for sign/verify operations.
fn build_alg_params(alg: JoseAlgorithm) -> Result<CryptographicParameters, CryptoApiError> {
    // MAC algorithms
    if let Some(params) = try_mac_params(alg) {
        return Ok(params);
    }

    // Signature algorithms — returns (DigitalSignatureAlgorithm, Option<HashingAlgorithm>).
    //
    // hashing_algorithm is co-located with the DSA variant intentionally:
    // PSS requires an explicit hash; splitting into two separate match arms risks a
    // new PSS variant silently inheriting `None` and making the KMS pick an
    // undefined default hash.  Never split this into two separate match arms.
    let (digital_signature_algorithm, hashing_algorithm) = match alg {
        JoseAlgorithm::RS256 => (DigitalSignatureAlgorithm::SHA256WithRSAEncryption, None),
        JoseAlgorithm::RS384 => (DigitalSignatureAlgorithm::SHA384WithRSAEncryption, None),
        JoseAlgorithm::RS512 => (DigitalSignatureAlgorithm::SHA512WithRSAEncryption, None),
        JoseAlgorithm::PS256 => (
            DigitalSignatureAlgorithm::RSASSAPSS,
            Some(HashingAlgorithm::SHA256),
        ),
        JoseAlgorithm::PS384 => (
            DigitalSignatureAlgorithm::RSASSAPSS,
            Some(HashingAlgorithm::SHA384),
        ),
        JoseAlgorithm::PS512 => (
            DigitalSignatureAlgorithm::RSASSAPSS,
            Some(HashingAlgorithm::SHA512),
        ),
        JoseAlgorithm::ES256 => (DigitalSignatureAlgorithm::ECDSAWithSHA256, None),
        JoseAlgorithm::ES384 => (DigitalSignatureAlgorithm::ECDSAWithSHA384, None),
        JoseAlgorithm::ES512 => (DigitalSignatureAlgorithm::ECDSAWithSHA512, None),
        JoseAlgorithm::EdDSA | JoseAlgorithm::MLDSA44 => {
            // These use CryptographicAlgorithm directly, not DigitalSignatureAlgorithm
            return build_pqc_params(alg);
        }
        // Dir and HS* (already handled by try_mac_params) are not signature algorithms.
        _ => {
            return Err(CryptoApiError::UnsupportedAlgorithm(format!(
                "Algorithm '{alg}' is not a signature algorithm."
            )));
        }
    };

    Ok(CryptographicParameters {
        digital_signature_algorithm: Some(digital_signature_algorithm),
        hashing_algorithm,
        ..Default::default()
    })
}

/// Build KMIP parameters for MAC operations.
fn try_mac_params(alg: JoseAlgorithm) -> Option<CryptographicParameters> {
    let (crypto_alg, hashing_alg) = match alg {
        JoseAlgorithm::HS256 => (CryptographicAlgorithm::HMACSHA256, HashingAlgorithm::SHA256),
        JoseAlgorithm::HS384 => (CryptographicAlgorithm::HMACSHA384, HashingAlgorithm::SHA384),
        JoseAlgorithm::HS512 => (CryptographicAlgorithm::HMACSHA512, HashingAlgorithm::SHA512),
        _ => return None,
    };

    Some(CryptographicParameters {
        cryptographic_algorithm: Some(crypto_alg),
        hashing_algorithm: Some(hashing_alg),
        ..Default::default()
    })
}

/// Build KMIP parameters for post-quantum / `EdDSA` algorithms.
fn build_pqc_params(alg: JoseAlgorithm) -> Result<CryptographicParameters, CryptoApiError> {
    let crypto_alg = match alg {
        JoseAlgorithm::EdDSA => CryptographicAlgorithm::Ed25519,
        JoseAlgorithm::MLDSA44 => CryptographicAlgorithm::MLDSA_44,
        other => {
            return Err(CryptoApiError::UnsupportedAlgorithm(format!(
                "Unknown PQC/EdDSA alg identifier '{other}'."
            )));
        }
    };

    Ok(CryptographicParameters {
        cryptographic_algorithm: Some(crypto_alg),
        ..Default::default()
    })
}

// ─── Key creation helpers ───────────────────────────────────────────────────

/// Derive the symmetric key size (in bits) from a JOSE algorithm identifier.
///
/// Returns `None` for non-symmetric algorithms.
pub(crate) fn key_bits_from_alg(alg: &str) -> Option<usize> {
    match alg {
        // AES-GCM content-encryption (RFC 7518 §5.1)
        "A128GCM" => Some(128),
        "A192GCM" => Some(192),
        // AES-256-GCM and HMAC-SHA-256 both require 256-bit keys
        "A256GCM" | "HS256" => Some(256),
        // HMAC (RFC 7518 §3.2) — minimum key size equals hash output size
        "HS384" => Some(384),
        "HS512" => Some(512),
        _ => None,
    }
}

/// Map a JOSE `alg` string to a default `CryptographicUsageMask`.
///
/// The mapping follows the natural operation class:
/// - Signing algs → `Sign | Verify`
/// - Encryption algs (`dir` + enc) → `Encrypt | Decrypt`
/// - MAC algs → `MACGenerate | MACVerify`
pub(crate) fn usage_mask_from_alg(alg: &str) -> CryptographicUsageMask {
    match alg {
        // Signature algorithms
        "RS256" | "RS384" | "RS512" | "PS256" | "PS384" | "PS512" | "ES256" | "ES384" | "ES512"
        | "EdDSA" | "MLDSA44" => CryptographicUsageMask::Sign | CryptographicUsageMask::Verify,
        // MAC algorithms
        "HS256" | "HS384" | "HS512" => {
            CryptographicUsageMask::MACGenerate | CryptographicUsageMask::MACVerify
        }
        // ECDH-ES key-agreement algorithms — the static EC/OKP key is used purely for
        // key agreement, never for encrypt/decrypt of arbitrary data.
        "ECDH-ES" | "ECDH-ES+A128KW" | "ECDH-ES+A256KW" => CryptographicUsageMask::KeyAgreement,
        // Encryption algorithms (including "dir" which uses AES-GCM)
        _ => CryptographicUsageMask::Encrypt | CryptographicUsageMask::Decrypt,
    }
}

/// Map a JOSE `crv` string to a KMIP `RecommendedCurve`.
pub(crate) fn curve_from_crv(crv: &str) -> Result<RecommendedCurve, CryptoApiError> {
    match crv {
        "P-256" => Ok(RecommendedCurve::P256),
        "P-384" => Ok(RecommendedCurve::P384),
        "P-521" => Ok(RecommendedCurve::P521),
        "Ed25519" => Ok(RecommendedCurve::CURVEED25519),
        #[cfg(feature = "non-fips")]
        "X25519" => Ok(RecommendedCurve::CURVE25519),
        other => Err(CryptoApiError::BadRequest(format!(
            "Unsupported curve '{other}'. Supported: P-256, P-384, P-521, Ed25519, \
             X25519 (non-FIPS)."
        ))),
    }
}

/// Map a JOSE `alg` string to the KMIP `CryptographicAlgorithm` used for symmetric key creation.
pub(crate) fn symmetric_algorithm_from_alg(
    alg: &str,
) -> Result<CryptographicAlgorithm, CryptoApiError> {
    match alg {
        "A128GCM" | "A192GCM" | "A256GCM" | "dir" => Ok(CryptographicAlgorithm::AES),
        "HS256" => Ok(CryptographicAlgorithm::HMACSHA256),
        "HS384" => Ok(CryptographicAlgorithm::HMACSHA384),
        "HS512" => Ok(CryptographicAlgorithm::HMACSHA512),
        other => Err(CryptoApiError::BadRequest(format!(
            "Algorithm '{other}' is not a symmetric/MAC algorithm."
        ))),
    }
}

// ─── RSA-OAEP helpers ───────────────────────────────────────────────────────

/// Return `(oaep_hash, mgf1_hash)` for an RSA-OAEP key management algorithm.
///
/// Per RFC 7518 §4.3:
/// - `RSA-OAEP`     → SHA-1  + MGF1-SHA-1
/// - `RSA-OAEP-256` → SHA-256 + MGF1-SHA-256
pub(crate) fn jose_oaep_hashes(
    alg: JoseAlgorithm,
) -> Result<(HashingAlgorithm, HashingAlgorithm), CryptoApiError> {
    match alg {
        JoseAlgorithm::RsaOaep => Ok((HashingAlgorithm::SHA1, HashingAlgorithm::SHA1)),
        JoseAlgorithm::RsaOaep256 => Ok((HashingAlgorithm::SHA256, HashingAlgorithm::SHA256)),
        other => Err(CryptoApiError::InternalError(format!(
            "jose_oaep_hashes called with non-OAEP alg '{other}'"
        ))),
    }
}

/// Return the CEK size in bytes for a given content-encryption algorithm.
///
/// Per RFC 7518 §5.1:
/// - A128GCM → 16 bytes (128 bits)
/// - A192GCM → 24 bytes (192 bits)
/// - A256GCM → 32 bytes (256 bits)
pub(crate) const fn cek_size_bytes(enc: JoseEncAlgorithm) -> usize {
    match enc {
        JoseEncAlgorithm::A128GCM => 16,
        JoseEncAlgorithm::A192GCM => 24,
        JoseEncAlgorithm::A256GCM => 32,
    }
}

#[cfg(test)]
mod characterization_tests {
    use super::{JoseAlgorithm, JoseEncAlgorithm};

    #[test]
    fn alg_names_round_trip() {
        let table = [
            (JoseAlgorithm::Dir, "dir"),
            (JoseAlgorithm::RsaOaep, "RSA-OAEP"),
            (JoseAlgorithm::RsaOaep256, "RSA-OAEP-256"),
            (JoseAlgorithm::EcdhEs, "ECDH-ES"),
            (JoseAlgorithm::EcdhEsA128KW, "ECDH-ES+A128KW"),
            (JoseAlgorithm::EcdhEsA256KW, "ECDH-ES+A256KW"),
            (JoseAlgorithm::RS256, "RS256"),
            (JoseAlgorithm::RS384, "RS384"),
            (JoseAlgorithm::RS512, "RS512"),
            (JoseAlgorithm::PS256, "PS256"),
            (JoseAlgorithm::PS384, "PS384"),
            (JoseAlgorithm::PS512, "PS512"),
            (JoseAlgorithm::ES256, "ES256"),
            (JoseAlgorithm::ES384, "ES384"),
            (JoseAlgorithm::ES512, "ES512"),
            (JoseAlgorithm::HS256, "HS256"),
            (JoseAlgorithm::HS384, "HS384"),
            (JoseAlgorithm::HS512, "HS512"),
            (JoseAlgorithm::EdDSA, "EdDSA"),
            (JoseAlgorithm::MLDSA44, "ML-DSA-44"),
        ];
        for (variant, name) in table {
            assert_eq!(variant.as_str(), name);
            assert_eq!(variant.to_string(), name);
            assert_eq!(name.parse::<JoseAlgorithm>(), Ok(variant));
        }
    }

    #[test]
    fn enc_names_round_trip() {
        let table = [
            (JoseEncAlgorithm::A128GCM, "A128GCM"),
            (JoseEncAlgorithm::A192GCM, "A192GCM"),
            (JoseEncAlgorithm::A256GCM, "A256GCM"),
        ];
        for (variant, name) in table {
            assert_eq!(variant.as_str(), name);
            assert_eq!(variant.to_string(), name);
            assert_eq!(name.parse::<JoseEncAlgorithm>(), Ok(variant));
        }
    }

    #[test]
    fn unknown_names_report_the_supported_list() {
        assert_eq!(
            "INVALID".parse::<JoseAlgorithm>(),
            Err(
                "Unknown JOSE alg identifier 'INVALID'. Supported: dir, RSA-OAEP, RSA-OAEP-256, \
                 ECDH-ES, ECDH-ES+A128KW, ECDH-ES+A256KW, RS256, RS384, RS512, PS256, PS384, \
                 PS512, ES256, ES384, ES512, HS256, HS384, HS512, EdDSA, ML-DSA-44."
                    .to_owned()
            )
        );
        assert_eq!(
            "A128CBC".parse::<JoseEncAlgorithm>(),
            Err("Unsupported content-encryption algorithm 'A128CBC'. \
                 Supported: A128GCM, A192GCM, A256GCM."
                .to_owned())
        );
    }

    /// RFC 9964 §5 registers `ML-DSA-44`; the pre-RFC name `MLDSA44` stays accepted on input
    /// so JWS objects signed by KMS ≤ 5.31 still verify, but is never emitted.
    #[test]
    fn ml_dsa_44_registered_name_and_legacy_alias() {
        for name in ["ML-DSA-44", "MLDSA44"] {
            assert_eq!(name.parse::<JoseAlgorithm>(), Ok(JoseAlgorithm::MLDSA44));
            assert_eq!(
                serde_json::from_value::<JoseAlgorithm>(name.into()).ok(),
                Some(JoseAlgorithm::MLDSA44)
            );
        }
        assert_eq!(
            serde_json::to_string(&JoseAlgorithm::MLDSA44)
                .ok()
                .as_deref(),
            Some("\"ML-DSA-44\"")
        );
        for name in [
            "ml-dsa-44",
            "ML-DSA44",
            "MLDSA-44",
            "ML-DSA-44 ",
            "ML-DSA-44\0",
            "ML-DSA-65",
            "",
        ] {
            assert!(
                name.parse::<JoseAlgorithm>().is_err(),
                "{name:?} must be rejected"
            );
            assert!(
                serde_json::from_value::<JoseAlgorithm>(name.into()).is_err(),
                "{name:?} must be rejected by serde"
            );
        }
    }
}
