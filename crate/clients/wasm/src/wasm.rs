use std::{cell::RefCell, str::FromStr};

use base64::{Engine as _, engine::general_purpose};
#[cfg(feature = "non-fips")]
use cosmian_kms_client_utils::configurable_kem_utils::{
    KemAlgorithm, build_create_configurable_kem_keypair_request,
};
use cosmian_kms_client_utils::{
    attributes_utils::{
        LOCATE_ENRICH_ATTRIBUTE_KEYS, build_selected_attribute, parse_selected_attributes_flatten,
    },
    certificate_utils::{
        Algorithm, CertificationSource, CertifyRequestParams, build_certify_request,
        build_re_certify_request,
    },
    cover_crypt_utils::{
        CoverCryptEncryptionHint, CoverCryptRekeyAction, build_covercrypt_rekey_keypair_request,
        build_create_covercrypt_master_keypair_request, build_create_covercrypt_usk_request,
    },
    create_utils::{
        Curve, DerivationBlockCipherMode, KeyDerivation, Nist800108cDerivation, SymmetricAlgorithm,
        derive_key_request, nist800_108c_derive_key_request, parse_derivation_method,
        prepare_sym_key_elements, set_key_pair_validity_dates, set_validity_dates,
    },
    error::UtilsError,
    export_utils::{
        CertificateExportFormat, ExportKeyFormat, WrappingAlgorithm, der_to_pem, export_request,
        get_export_key_format_type, get_request, openpgp_key_to_binary,
        prepare_certificate_export_elements, prepare_key_export_elements, tag_from_object,
    },
    import_utils::{
        CertificateInputFormat, ImportKeyFormat, KeyMaterialSource, KeyUsage,
        build_private_key_from_der_bytes, build_usage_mask_from_key_usage,
        prepare_certificate_attributes, prepare_key_import_elements,
        read_object_from_json_ttlv_bytes, set_unwrapping_key_id,
    },
    locate_utils::{
        LocateCriteria, ObjectLinkIds, build_locate_request, parse_date_range,
        parse_vendor_attribute, parse_vendor_attribute_value,
    },
    reexport::cosmian_kmip::{
        kmip_0::{
            self,
            kmip_types::{
                BlockCipherMode, CertificateType, HashingAlgorithm, RevocationReason,
                RevocationReasonCode, SecretDataType,
            },
        },
        kmip_2_1::{
            KmipOperation,
            extra::{hss::HssParameters, tagging::VENDOR_ID_COSMIAN},
            kmip_attributes::{Attribute, Attributes},
            kmip_data_structures::{DerivationParameters, KeyMaterial, KeyValue},
            kmip_objects::{
                Certificate as KmipCertificate, Object, ObjectType,
                OpaqueObject as KmipOpaqueObject, PrivateKey,
            },
            kmip_operations::{
                Activate, ActivateResponse, Archive, ArchiveResponse, CertifyResponse,
                CreateKeyPair, CreateKeyPairResponse, CreateResponse, CreateSplitKeyResponse,
                Decrypt, DecryptResponse, DeleteAttribute, DeleteAttributeResponse, DeriveKey,
                DeriveKeyResponse, Destroy, DestroyResponse, EncryptResponse, ExportResponse,
                GetAttributes, GetAttributesResponse, GetResponse, Hash, HashResponse,
                ImportResponse, JoinSplitKeyResponse, LocateResponse, MAC, MACVerify,
                ModifyAttribute, ModifyAttributeResponse, Query, QueryResponse, ReCertifyResponse,
                ReKey, ReKeyKeyPair, ReKeyKeyPairResponse, ReKeyResponse, Recover, RecoverResponse,
                RevokeResponse, SetAttribute, SetAttributeResponse, Sign, SignResponse,
                SignatureVerify, SignatureVerifyResponse, Validate, ValidateResponse,
            },
            kmip_types::{
                AttributeReference, CryptographicAlgorithm, CryptographicParameters,
                DerivationMethod, KeyFormatType, LinkType, LinkedObjectIdentifier, OpaqueDataType,
                QueryFunction, RecommendedCurve, Tag, UniqueIdentifier, VendorAttribute,
            },
            requests::{
                EcKeyUsage, PgpKeyCreateCommon, build_revoke_key_request,
                create_ec_key_pair_request, create_hss_lms_key_pair_request,
                create_pqc_key_pair_request, create_rsa_key_pair_request,
                create_secret_data_kmip_object, create_symmetric_key_kmip_object, decrypt_request,
                encrypt_request, get_ec_private_key_request, get_ec_public_key_request,
                get_rsa_private_key_request, get_rsa_public_key_request, import_object_request,
                pgp_key_create_request, secret_data_create_request, symmetric_key_create_request,
            },
        },
        ttlv::{TTLV, from_ttlv, to_ttlv},
    },
    rsa_utils::{HashFn, RsaEncryptionAlgorithm},
    symmetric_utils::{DataEncryptionAlgorithm, parse_decrypt_elements},
};
use js_sys::Uint8Array;
use serde::{Deserialize, Serialize};
use wasm_bindgen::prelude::*;
use x509_cert::{
    Certificate,
    der::{Decode, DecodePem, Encode},
};
use zeroize::Zeroizing;

use crate::macros::{to_wasm_ttlv, wasm_response_parser};

// ── Vendor-id module-level state ──────────────────────────────────────────────
// Stores the vendor identification string that the connected KMS server uses for
// KMIP VendorAttribute operations.  Defaults to VENDOR_ID_COSMIAN ("cosmian")
// and is overwritten by `set_vendor_id()` once the UI has queried the server.
thread_local! {
    static VENDOR_ID: RefCell<String> = RefCell::new(VENDOR_ID_COSMIAN.to_owned());
}

/// Returns the currently configured vendor identification string.
fn get_vendor_id() -> String {
    VENDOR_ID.with(|v| v.borrow().clone())
}

/// Converts an `Option<String>` containing an empty or whitespace-only value to `None`.
///
/// This guards against UI form fields that produce `""` when cleared by the user,
/// which wasm-bindgen passes as `Some("")` rather than `None`.
fn none_if_empty(s: Option<String>) -> Option<String> {
    s.filter(|v| !v.trim().is_empty())
}

/// Set the vendor identification used for all KMIP `VendorAttribute` operations.
///
/// Call this once at UI startup after querying the KMS server's
/// `QueryServerInformation` response via [`query_server_information_ttlv_request`].
#[wasm_bindgen]
pub fn set_vendor_id(vendor_id: &str) {
    VENDOR_ID.with(|v| {
        vendor_id.clone_into(&mut v.borrow_mut());
    });
}

/// Build a KMIP `Query` TTLV request that asks the server for
/// its `vendor_identification` (via `QueryServerInformation`).
#[wasm_bindgen]
pub fn query_server_information_ttlv_request() -> Result<JsValue, JsValue> {
    let request = Query {
        query_function: Some(vec![QueryFunction::QueryServerInformation]),
        ..Default::default()
    };
    to_wasm_ttlv(&request)
}

/// Parse a KMIP `QueryResponse` TTLV string and return the `vendor_identification`
/// reported by the server, or `"cosmian"` when absent.
#[wasm_bindgen]
pub fn parse_query_server_information_response(response: &str) -> Result<JsValue, JsValue> {
    let ttlv: TTLV = serde_json::from_str(response).map_err(|e| JsValue::from(e.to_string()))?;
    let qr: QueryResponse = from_ttlv(&ttlv).map_err(|e| JsValue::from(e.to_string()))?;
    let vendor_id = qr
        .vendor_identification
        .unwrap_or_else(|| VENDOR_ID_COSMIAN.to_owned());
    Ok(JsValue::from_str(&vendor_id))
}
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Serialize, Clone)]
struct AlgoOption {
    value: String,
    label: String,
}

// Try to parse KeyFormatType from various string representations (robust to spacing/case)
fn parse_key_format_type_flexible(s: &str) -> Result<KeyFormatType, JsValue> {
    if let Ok(k) = KeyFormatType::from_str(s) {
        return Ok(k);
    }
    let norm = s
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-' && *c != '_')
        .collect::<String>()
        .to_lowercase();
    let fips_candidates: &[KeyFormatType] = &[
        KeyFormatType::Raw,
        KeyFormatType::Opaque,
        KeyFormatType::PKCS1,
        KeyFormatType::PKCS8,
        KeyFormatType::X509,
        KeyFormatType::ECPrivateKey,
        KeyFormatType::TransparentSymmetricKey,
        KeyFormatType::TransparentDSAPrivateKey,
        KeyFormatType::TransparentDSAPublicKey,
        KeyFormatType::TransparentRSAPrivateKey,
        KeyFormatType::TransparentRSAPublicKey,
        KeyFormatType::TransparentDHPrivateKey,
        KeyFormatType::TransparentDHPublicKey,
        KeyFormatType::TransparentECPrivateKey,
        KeyFormatType::TransparentECPublicKey,
        KeyFormatType::PKCS12,
        KeyFormatType::PKCS10,
        KeyFormatType::PKCS7,
        KeyFormatType::EnclaveECKeyPair,
        KeyFormatType::EnclaveECSharedKey,
    ];
    for v in fips_candidates.iter().chain(NON_FIPS_KEY_FORMAT_TYPES) {
        let display = v.to_string();
        let display_norm = display
            .chars()
            .filter(|c| !c.is_whitespace() && *c != '-' && *c != '_')
            .collect::<String>()
            .to_lowercase();
        if display_norm == norm {
            return Ok(*v);
        }
    }
    Err(JsValue::from("Invalid KeyFormatType"))
}

/// Key format types only non-FIPS builds parse.
#[cfg(feature = "non-fips")]
const NON_FIPS_KEY_FORMAT_TYPES: &[KeyFormatType] = &[
    KeyFormatType::CoverCryptSecretKey,
    KeyFormatType::CoverCryptPublicKey,
];

#[cfg(not(feature = "non-fips"))]
const NON_FIPS_KEY_FORMAT_TYPES: &[KeyFormatType] = &[];

/// UI options from groups of `(value, label)` pairs, in order.
fn algo_options(groups: &[&[(&str, &str)]]) -> Vec<AlgoOption> {
    groups
        .iter()
        .copied()
        .flatten()
        .map(|&(value, label)| AlgoOption {
            value: value.to_owned(),
            label: label.to_owned(),
        })
        .collect()
}

// Internal helpers to build algorithm option lists that reflect client_utils

fn list_symmetric_algorithms() -> Vec<AlgoOption> {
    let mut algs = fips_symmetric_alg_options();
    algs.extend(non_fips_symmetric_alg_options());
    algs
}

/// FIPS-approved symmetric algorithms (always available).
fn fips_symmetric_alg_options() -> Vec<AlgoOption> {
    [("Aes", "AES"), ("Sha3", "SHA3"), ("Shake", "SHAKE")]
        .into_iter()
        .map(|(value, label)| AlgoOption {
            value: value.to_owned(),
            label: label.to_owned(),
        })
        .collect()
}

/// Extra symmetric algorithms only available in non-FIPS builds.
#[cfg(feature = "non-fips")]
fn non_fips_symmetric_alg_options() -> Vec<AlgoOption> {
    [
        ("Chacha20", "ChaCha20"),
        ("Camellia", "Camellia"),
        ("Aria", "ARIA"),
        ("Sm4", "SM4"),
    ]
    .into_iter()
    .map(|(value, label)| AlgoOption {
        value: value.to_owned(),
        label: label.to_owned(),
    })
    .collect()
}

#[cfg(not(feature = "non-fips"))]
const fn non_fips_symmetric_alg_options() -> Vec<AlgoOption> {
    vec![]
}

fn list_ec_algorithms() -> Vec<AlgoOption> {
    // In non-FIPS mode Secp224k1 is prepended before the NIST curves, so
    // the final order is: [Secp224k1?], P-256, P-384, P-521, [non-FIPS curves…]
    non_fips_ec_alg_options_prepend()
        .into_iter()
        .chain(fips_ec_alg_options())
        .chain(non_fips_ec_alg_options_append())
        .collect()
}

/// FIPS-approved EC curves (always available).
fn fips_ec_alg_options() -> impl Iterator<Item = AlgoOption> {
    [
        ("nist-p256", "NIST P-256 (legacy)"),
        ("nist-p384", "NIST P-384"),
        ("nist-p521", "NIST P-521"),
        ("ed25519", "Ed25519"),
        ("ed448", "Ed448"),
    ]
    .into_iter()
    .map(|(value, label)| AlgoOption {
        value: value.to_owned(),
        label: label.to_owned(),
    })
}

/// Non-FIPS EC curves that appear before the NIST curves in the list.
#[cfg(feature = "non-fips")]
fn non_fips_ec_alg_options_prepend() -> Vec<AlgoOption> {
    vec![AlgoOption {
        value: "secp224k1".to_owned(),
        label: "SECP224k1".to_owned(),
    }]
}

#[cfg(not(feature = "non-fips"))]
const fn non_fips_ec_alg_options_prepend() -> Vec<AlgoOption> {
    vec![]
}

/// Non-FIPS EC curves appended after the NIST curves.
#[cfg(feature = "non-fips")]
fn non_fips_ec_alg_options_append() -> Vec<AlgoOption> {
    [
        ("secp256k1", "SECP256k1"),
        ("x25519", "X25519"),
        ("x448", "X448"),
        ("brainpool-p256r1", "Brainpool P-256r1"),
        ("brainpool-p384r1", "Brainpool P-384r1"),
        ("brainpool-p512r1", "Brainpool P-512r1"),
    ]
    .into_iter()
    .map(|(value, label)| AlgoOption {
        value: value.to_owned(),
        label: label.to_owned(),
    })
    .collect()
}

#[cfg(not(feature = "non-fips"))]
const fn non_fips_ec_alg_options_append() -> Vec<AlgoOption> {
    vec![]
}

#[wasm_bindgen]
pub fn get_symmetric_algorithms() -> Result<JsValue, JsValue> {
    serde_wasm_bindgen::to_value(&list_symmetric_algorithms())
        .map_err(|e| JsValue::from(e.to_string()))
}

#[wasm_bindgen]
pub fn get_ec_algorithms() -> Result<JsValue, JsValue> {
    serde_wasm_bindgen::to_value(&list_ec_algorithms()).map_err(|e| JsValue::from(e.to_string()))
}

/// Covercrypt algorithms are offered by non-FIPS builds only.
#[cfg(feature = "non-fips")]
fn push_covercrypt_algorithms(variants: &mut Vec<CryptographicAlgorithm>) {
    variants.push(CryptographicAlgorithm::CoverCrypt);
}

#[cfg(not(feature = "non-fips"))]
const fn push_covercrypt_algorithms(_variants: &mut Vec<CryptographicAlgorithm>) {}

/// `X448MLKEM1024` is served by non-FIPS builds only.
#[cfg(feature = "non-fips")]
fn push_non_fips_pqc_algorithms(variants: &mut Vec<CryptographicAlgorithm>) {
    variants.push(CryptographicAlgorithm::X448MLKEM1024);
}

#[cfg(not(feature = "non-fips"))]
const fn push_non_fips_pqc_algorithms(_variants: &mut Vec<CryptographicAlgorithm>) {}

/// Returns the list of cryptographic algorithms available in this build.
/// Now reuses EC and Symmetric lists for feature-driven consistency.
#[wasm_bindgen]
pub fn get_crypto_algorithms() -> Result<JsValue, JsValue> {
    let sym = list_symmetric_algorithms();
    let ec_list = list_ec_algorithms();

    let mut variants: Vec<CryptographicAlgorithm> = vec![
        CryptographicAlgorithm::AES,
        CryptographicAlgorithm::RSA,
        CryptographicAlgorithm::ECDSA,
        CryptographicAlgorithm::ECDH,
        CryptographicAlgorithm::EC,
        CryptographicAlgorithm::SHA3224,
        CryptographicAlgorithm::SHA3256,
        CryptographicAlgorithm::SHA3384,
        CryptographicAlgorithm::SHA3512,
    ];
    push_covercrypt_algorithms(&mut variants);

    if ec_list.iter().any(|o| o.value == "ed25519") {
        variants.push(CryptographicAlgorithm::Ed25519);
    }
    if ec_list.iter().any(|o| o.value == "ed448") {
        variants.push(CryptographicAlgorithm::Ed448);
    }

    if sym.iter().any(|o| o.value.eq_ignore_ascii_case("chacha20")) {
        variants.push(CryptographicAlgorithm::ChaCha20);
        variants.push(CryptographicAlgorithm::ChaCha20Poly1305);
    }

    // PQC algorithms (served by the OpenSSL FIPS provider; X448MLKEM1024 is non-FIPS only)
    {
        variants.push(CryptographicAlgorithm::MLKEM_512);
        variants.push(CryptographicAlgorithm::MLKEM_768);
        variants.push(CryptographicAlgorithm::MLKEM_1024);
        variants.push(CryptographicAlgorithm::MLDSA_44);
        variants.push(CryptographicAlgorithm::MLDSA_65);
        variants.push(CryptographicAlgorithm::MLDSA_87);
        variants.push(CryptographicAlgorithm::X25519MLKEM768);
        variants.push(CryptographicAlgorithm::SLHDSA_SHA2_128s);
        variants.push(CryptographicAlgorithm::SLHDSA_SHA2_128f);
        variants.push(CryptographicAlgorithm::SLHDSA_SHA2_192s);
        variants.push(CryptographicAlgorithm::SLHDSA_SHA2_192f);
        variants.push(CryptographicAlgorithm::SLHDSA_SHA2_256s);
        variants.push(CryptographicAlgorithm::SLHDSA_SHA2_256f);
        variants.push(CryptographicAlgorithm::SLHDSA_SHAKE_128s);
        variants.push(CryptographicAlgorithm::SLHDSA_SHAKE_128f);
        variants.push(CryptographicAlgorithm::SLHDSA_SHAKE_192s);
        variants.push(CryptographicAlgorithm::SLHDSA_SHAKE_192f);
        variants.push(CryptographicAlgorithm::SLHDSA_SHAKE_256s);
        variants.push(CryptographicAlgorithm::SLHDSA_SHAKE_256f);
    }
    push_non_fips_pqc_algorithms(&mut variants);

    let algorithms: Vec<AlgoOption> = variants
        .into_iter()
        .map(|alg| {
            let value = alg.to_string();
            let label = value.clone();
            AlgoOption { value, label }
        })
        .collect();

    serde_wasm_bindgen::to_value(&algorithms).map_err(|e| JsValue::from(e.to_string()))
}

/// Certificate EC curves only non-FIPS builds offer (listed first).
#[cfg(feature = "non-fips")]
const NON_FIPS_CERTIFICATE_EC_CURVES: &[(&str, &str)] = &[("nist-p192", "NIST P-192")];

#[cfg(not(feature = "non-fips"))]
const NON_FIPS_CERTIFICATE_EC_CURVES: &[(&str, &str)] = &[];

/// Certificate RSA sizes only non-FIPS builds offer.
#[cfg(feature = "non-fips")]
const NON_FIPS_CERTIFICATE_RSA_SIZES: &[(&str, &str)] = &[("rsa1024", "RSA 1024")];

#[cfg(not(feature = "non-fips"))]
const NON_FIPS_CERTIFICATE_RSA_SIZES: &[(&str, &str)] = &[];

/// Certificate hybrid KEMs only non-FIPS builds offer.
#[cfg(feature = "non-fips")]
const NON_FIPS_CERTIFICATE_HYBRID_KEMS: &[(&str, &str)] = &[
    ("x448-ml-kem-1024", "X448/ML-KEM-1024 (Hybrid KEM)"),
    ("ml-kem-512-p256", "ML-KEM-512/P-256 (Hybrid KEM)"),
    ("ml-kem-768-p256", "ML-KEM-768/P-256 (Hybrid KEM)"),
    (
        "ml-kem-512-curve25519",
        "ML-KEM-512/Curve25519 (Hybrid KEM)",
    ),
    (
        "ml-kem-768-curve25519",
        "ML-KEM-768/Curve25519 (Hybrid KEM)",
    ),
];

#[cfg(not(feature = "non-fips"))]
const NON_FIPS_CERTIFICATE_HYBRID_KEMS: &[(&str, &str)] = &[];

/// Returns the list of certificate key generation algorithms (RSA sizes and EC curves)
/// mirroring `crate/clients/client_utils/src/certificate_utils.rs` `Algorithm` variants.
#[wasm_bindgen]
pub fn get_certificate_algorithms() -> Result<JsValue, JsValue> {
    let opts = algo_options(&[
        NON_FIPS_CERTIFICATE_EC_CURVES,
        &[
            ("nist-p224", "NIST P-224"),
            ("nist-p256", "NIST P-256 (legacy)"),
            ("nist-p384", "NIST P-384"),
            ("nist-p521", "NIST P-521"),
            // Edwards curves
            ("ed25519", "Ed25519"),
            ("ed448", "Ed448"),
        ],
        NON_FIPS_CERTIFICATE_RSA_SIZES,
        &[
            ("rsa2048", "RSA 2048"),
            ("rsa3072", "RSA 3072"),
            ("rsa4096", "RSA 4096"),
            // PQC signing algorithms (ML-DSA)
            ("ml-dsa-44", "ML-DSA-44 (PQC)"),
            ("ml-dsa-65", "ML-DSA-65 (PQC)"),
            ("ml-dsa-87", "ML-DSA-87 (PQC)"),
            // PQC signing algorithms (SLH-DSA SHA2)
            ("slh-dsa-sha2-128s", "SLH-DSA-SHA2-128s (PQC)"),
            ("slh-dsa-sha2-128f", "SLH-DSA-SHA2-128f (PQC)"),
            ("slh-dsa-sha2-192s", "SLH-DSA-SHA2-192s (PQC)"),
            ("slh-dsa-sha2-192f", "SLH-DSA-SHA2-192f (PQC)"),
            ("slh-dsa-sha2-256s", "SLH-DSA-SHA2-256s (PQC)"),
            ("slh-dsa-sha2-256f", "SLH-DSA-SHA2-256f (PQC)"),
            // PQC signing algorithms (SLH-DSA SHAKE)
            ("slh-dsa-shake-128s", "SLH-DSA-SHAKE-128s (PQC)"),
            ("slh-dsa-shake-128f", "SLH-DSA-SHAKE-128f (PQC)"),
            ("slh-dsa-shake-192s", "SLH-DSA-SHAKE-192s (PQC)"),
            ("slh-dsa-shake-192f", "SLH-DSA-SHAKE-192f (PQC)"),
            ("slh-dsa-shake-256s", "SLH-DSA-SHAKE-256s (PQC)"),
            ("slh-dsa-shake-256f", "SLH-DSA-SHAKE-256f (PQC)"),
            // ML-KEM and hybrid KEM algorithms (subject key for CA-issued certificates)
            ("ml-kem-512", "ML-KEM-512 (KEM)"),
            ("ml-kem-768", "ML-KEM-768 (KEM)"),
            ("ml-kem-1024", "ML-KEM-1024 (KEM)"),
            ("x25519-ml-kem-768", "X25519/ML-KEM-768 (Hybrid KEM)"),
        ],
        NON_FIPS_CERTIFICATE_HYBRID_KEMS,
    ]);

    serde_wasm_bindgen::to_value(&opts).map_err(|e| JsValue::from(e.to_string()))
}

/// Returns supported key format types for UI filters.
#[wasm_bindgen]
pub fn get_key_format_types() -> Result<JsValue, JsValue> {
    // Prefer KMIP 2.1 enum variants directly
    let variants: &[KeyFormatType] = &[
        KeyFormatType::Raw,
        KeyFormatType::Opaque,
        KeyFormatType::PKCS1,
        KeyFormatType::PKCS8,
        KeyFormatType::X509,
        KeyFormatType::ECPrivateKey,
        KeyFormatType::TransparentSymmetricKey,
        KeyFormatType::TransparentDSAPrivateKey,
        KeyFormatType::TransparentDSAPublicKey,
        KeyFormatType::TransparentRSAPrivateKey,
        KeyFormatType::TransparentRSAPublicKey,
        KeyFormatType::TransparentDHPrivateKey,
        KeyFormatType::TransparentDHPublicKey,
        KeyFormatType::TransparentECPrivateKey,
        KeyFormatType::TransparentECPublicKey,
        KeyFormatType::PKCS12,
        KeyFormatType::CoverCryptSecretKey,
        KeyFormatType::CoverCryptPublicKey,
        KeyFormatType::OpenPgpSecretKey,
        KeyFormatType::OpenPgpPublicKey,
    ];

    let formats: Vec<AlgoOption> = variants
        .iter()
        .map(|k| {
            let value = k.to_string();
            let label = match k {
                KeyFormatType::CoverCryptSecretKey => String::from("CoverCrypt Secret Key"),
                KeyFormatType::CoverCryptPublicKey => String::from("CoverCrypt Public Key"),
                KeyFormatType::OpenPgpSecretKey => String::from("OpenPGP Secret Key"),
                KeyFormatType::OpenPgpPublicKey => String::from("OpenPGP Public Key"),
                _ => value.clone(),
            };
            AlgoOption { value, label }
        })
        .collect();

    serde_wasm_bindgen::to_value(&formats).map_err(|e| JsValue::from(e.to_string()))
}

/// Returns supported KMIP object types for UI filters.
#[wasm_bindgen]
pub fn get_object_types() -> Result<JsValue, JsValue> {
    let variants: &[ObjectType] = &[
        ObjectType::Certificate,
        ObjectType::SymmetricKey,
        ObjectType::PublicKey,
        ObjectType::PrivateKey,
        ObjectType::SplitKey,
        ObjectType::SecretData,
        ObjectType::OpaqueObject,
        ObjectType::PGPKey,
        ObjectType::CertificateRequest,
    ];
    let types: Vec<AlgoOption> = variants
        .iter()
        .map(|v| {
            let value = v.to_string();
            let label = v.to_string();
            AlgoOption { value, label }
        })
        .collect();
    serde_wasm_bindgen::to_value(&types).map_err(|e| JsValue::from(e.to_string()))
}

/// Returns KMIP lifecycle states for UI filters.
#[wasm_bindgen]
pub fn get_object_states() -> Result<JsValue, JsValue> {
    let mut states: Vec<AlgoOption> = Vec::new();
    // Use KMIP 1.0 State enum to derive names/labels
    let variants = [
        kmip_0::kmip_types::State::PreActive,
        kmip_0::kmip_types::State::Active,
        kmip_0::kmip_types::State::Deactivated,
        kmip_0::kmip_types::State::Compromised,
        kmip_0::kmip_types::State::Destroyed,
        kmip_0::kmip_types::State::Destroyed_Compromised,
    ];
    for s in variants {
        let label = s.to_string();
        // Use UI labels for value to keep client-side filtering stable
        states.push(AlgoOption {
            value: label.clone(),
            label,
        });
    }
    serde_wasm_bindgen::to_value(&states).map_err(|e| JsValue::from(e.to_string()))
}

/// Returns the list of delegable KMIP operations for the access-rights UI.
///
/// The `create` operation is excluded because it is handled separately
/// (it applies to the wildcard object `*`, not to a specific object).
#[wasm_bindgen]
pub fn get_kmip_operations() -> Result<JsValue, JsValue> {
    let all_ops = [
        KmipOperation::Certify,
        KmipOperation::Decrypt,
        KmipOperation::DeriveKey,
        KmipOperation::Destroy,
        KmipOperation::Encrypt,
        KmipOperation::Export,
        KmipOperation::Get,
        KmipOperation::GetAttributes,
        KmipOperation::Hash,
        KmipOperation::Import,
        KmipOperation::Locate,
        KmipOperation::MAC,
        KmipOperation::Revoke,
        KmipOperation::Rekey,
        KmipOperation::Sign,
        KmipOperation::SignatureVerify,
        KmipOperation::Validate,
        KmipOperation::SetAttribute,
        KmipOperation::ModifyAttribute,
        KmipOperation::AddAttribute,
        KmipOperation::DeleteAttribute,
        KmipOperation::Activate,
    ];
    let operations: Vec<AlgoOption> = all_ops
        .iter()
        .map(|op| {
            // Use serde_json to get the canonical serialised name (matches
            // `#[serde(rename_all = "lowercase")]` on KmipOperation), e.g.
            // "setattribute" instead of the Display value "set_attribute".
            let value = serde_json::to_string(op)
                .unwrap_or_default()
                .trim_matches('"')
                .to_owned();
            let label = match op {
                KmipOperation::DeriveKey => "Derive Key".to_owned(),
                KmipOperation::GetAttributes => "Get Attributes".to_owned(),
                KmipOperation::SignatureVerify => "Signature Verify".to_owned(),
                KmipOperation::SetAttribute => "Set Attribute".to_owned(),
                KmipOperation::ModifyAttribute => "Modify Attribute".to_owned(),
                KmipOperation::AddAttribute => "Add Attribute".to_owned(),
                KmipOperation::DeleteAttribute => "Delete Attribute".to_owned(),
                KmipOperation::MAC => "MAC".to_owned(),
                _ => {
                    // Capitalize first letter
                    let s = op.to_string();
                    let mut chars = s.chars();
                    chars.next().map_or_else(String::new, |c| {
                        c.to_uppercase().collect::<String>() + chars.as_str()
                    })
                }
            };
            AlgoOption { value, label }
        })
        .collect();
    serde_wasm_bindgen::to_value(&operations).map_err(|e| JsValue::from(e.to_string()))
}

#[wasm_bindgen(start)]
pub fn init_panic_hook() {
    // Improve error messages for panics in the browser console
    console_error_panic_hook::set_once();
}

#[cfg(feature = "non-fips")]
const FIPS_MODE: bool = false;

#[cfg(not(feature = "non-fips"))]
const FIPS_MODE: bool = true;

/// Returns true when compiled in FIPS mode (default), false in non-FIPS builds.
#[wasm_bindgen]
#[must_use]
pub fn is_fips_mode() -> bool {
    // `then_some` (non-const) keeps this non-const: wasm_bindgen exports cannot be
    // `const fn` and no lint attribute survives its macro.
    FIPS_MODE.then_some(()).is_some()
}

/// Deserializes an option field, treating an explicit JS `undefined`/`null` like a missing key.
///
/// `serde_wasm_bindgen` reads `undefined` as a unit value, which a plain `bool`/`Vec` field rejects.
fn undefined_as_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de> + Default,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

/// A JS integer, a numeric string (form inputs) or `undefined`/`null`.
#[derive(Deserialize)]
#[serde(untagged)]
enum LenientInt {
    Int(i64),
    Text(String),
    Missing(()),
}

/// Reads a number the way the former positional `wasm_bindgen` parameters did: numeric strings are
/// parsed and `undefined`/`null`/empty give `None`.
fn lenient_option_number<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: TryFrom<i64>,
    T::Error: std::fmt::Display,
{
    let value = match LenientInt::deserialize(deserializer)? {
        LenientInt::Int(value) => value,
        LenientInt::Text(text) if text.trim().is_empty() => return Ok(None),
        LenientInt::Text(text) => text
            .trim()
            .parse::<i64>()
            .map_err(serde::de::Error::custom)?,
        LenientInt::Missing(()) => return Ok(None),
    };
    T::try_from(value)
        .map(Some)
        .map_err(serde::de::Error::custom)
}

/// Like [`lenient_option_number`], with `0` for a missing value (the former `wasm_bindgen` default).
fn lenient_number<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: TryFrom<i64> + Default,
    T::Error: std::fmt::Display,
{
    Ok(lenient_option_number(deserializer)?.unwrap_or_default())
}

// Locate request
/// Options for [`locate_ttlv_request`]; field names match the former positional parameters.
#[derive(Deserialize, Serialize)]
pub struct LocateTtlvRequestOptions {
    /// Tags.
    #[serde(default, deserialize_with = "undefined_as_default")]
    pub tags: Option<Vec<String>>,
    /// Cryptographic algorithm.
    #[serde(default, deserialize_with = "undefined_as_default")]
    pub cryptographic_algorithm: Option<String>,
    /// Cryptographic length.
    #[serde(default, deserialize_with = "lenient_option_number")]
    pub cryptographic_length: Option<usize>,
    /// Key format type.
    #[serde(default, deserialize_with = "undefined_as_default")]
    pub key_format_type: Option<String>,
    /// Object type.
    #[serde(default, deserialize_with = "undefined_as_default")]
    pub object_type: Option<String>,
    /// Public key id.
    #[serde(default, deserialize_with = "undefined_as_default")]
    pub public_key_id: Option<String>,
    /// Private key id.
    #[serde(default, deserialize_with = "undefined_as_default")]
    pub private_key_id: Option<String>,
    /// Certificate id.
    #[serde(default, deserialize_with = "undefined_as_default")]
    pub certificate_id: Option<String>,
    /// Custom attributes, as `VENDOR:NAME=[TYPE:]VALUE`.
    #[serde(default, deserialize_with = "undefined_as_default")]
    pub vendor_attributes: Vec<String>,
    /// Date ranges, as `NAME=START..END` with Unix seconds bounds.
    #[serde(default, deserialize_with = "undefined_as_default")]
    pub date_ranges: Vec<String>,
    /// KMIP `MaximumItems`: largest number of identifiers to return.
    #[serde(default, deserialize_with = "lenient_option_number")]
    pub maximum_items: Option<i32>,
    /// KMIP `OffsetItems`: number of matching objects to skip.
    #[serde(default, deserialize_with = "lenient_option_number")]
    pub offset_items: Option<i32>,
}

#[wasm_bindgen]
pub fn locate_ttlv_request(options: JsValue) -> Result<JsValue, JsValue> {
    let LocateTtlvRequestOptions {
        tags,
        cryptographic_algorithm,
        cryptographic_length,
        key_format_type,
        object_type,
        public_key_id,
        private_key_id,
        certificate_id,
        vendor_attributes,
        date_ranges,
        maximum_items,
        offset_items,
    } = serde_wasm_bindgen::from_value(options)
        .map_err(|e| JsValue::from_str(&format!("Invalid options: {e}")))?;
    let vendor_attributes = vendor_attributes
        .iter()
        .map(|value| parse_vendor_attribute(value))
        .collect::<Result<Vec<_>, _>>()
        .map_err(JsValue::from)?;
    let date_ranges = date_ranges
        .iter()
        .map(|value| parse_date_range(value))
        .collect::<Result<Vec<_>, _>>()
        .map_err(JsValue::from)?;
    let vendor_id = get_vendor_id();
    let vendor_id = vendor_id.as_str();
    let cryptographic_algorithm = none_if_empty(cryptographic_algorithm);
    let key_format_type = none_if_empty(key_format_type);
    let object_type = none_if_empty(object_type);
    let public_key_id = none_if_empty(public_key_id);
    let private_key_id = none_if_empty(private_key_id);
    let certificate_id = none_if_empty(certificate_id);
    let cryptographic_algorithm: Option<CryptographicAlgorithm> = cryptographic_algorithm
        .as_deref()
        .map(|s| CryptographicAlgorithm::from_str(s).map_err(|e| JsValue::from(e.to_string())))
        .transpose()?;

    let cryptographic_length = cryptographic_length
        .map(|x| i32::try_from(x).map_err(|e| JsValue::from(e.to_string())))
        .transpose()?;

    let key_format_type: Option<KeyFormatType> = key_format_type
        .as_deref()
        .map(parse_key_format_type_flexible)
        .transpose()?;

    let object_type: Option<ObjectType> = object_type
        .as_deref()
        .map(|s| ObjectType::try_from(s).map_err(|e| JsValue::from(e.to_string())))
        .transpose()?;

    let request = build_locate_request(
        vendor_id,
        tags,
        &LocateCriteria {
            cryptographic_algorithm,
            cryptographic_length,
            key_format_type,
            object_type,
            vendor_attributes,
            date_ranges,
            maximum_items,
            offset_items,
        },
        &ObjectLinkIds {
            certificate_id,
            private_key_id,
            public_key_id,
        },
    )
    .map_err(|e| JsValue::from(e.to_string()))?;
    to_wasm_ttlv(&request)
}

wasm_response_parser!(parse_locate_ttlv_response, LocateResponse);

// Create keys Requests

/// Optional settings of the `create_*_ttlv_request` exports, passed as one JS object so the
/// exports keep a sane arity; the key names are the `snake_case` names listed here.
///
/// Dates are Unix seconds (UTC); a missing date keeps the server default (activation = creation
/// time, no deactivation). Unknown keys are rejected by [`parse_create_options`] so a misspelled
/// option cannot be silently dropped, and exports that cannot wrap the new object refuse a `wrap_key_id`.
#[derive(Deserialize, Default)]
struct CreateOptions {
    #[serde(default, deserialize_with = "undefined_as_default")]
    wrap_key_id: Option<String>,
    #[serde(default, deserialize_with = "lenient_option_number")]
    activation_date: Option<i64>,
    #[serde(default, deserialize_with = "lenient_option_number")]
    deactivation_date: Option<i64>,
    /// Custom attributes of the new object, each as `VENDOR:NAME=[TYPE:]VALUE`: the syntax of
    /// `ckms --vendor-attribute` and of the Locate filter. Sent in the creation request itself.
    #[serde(default, deserialize_with = "undefined_as_default")]
    vendor_attributes: Vec<String>,
}

/// Parse the `vendor_attributes` option and add them to the attributes of a create request.
fn apply_vendor_attributes(
    attributes: &mut Attributes,
    vendor_attributes: &[String],
) -> Result<(), JsValue> {
    if vendor_attributes.is_empty() {
        return Ok(());
    }
    let parsed = vendor_attributes
        .iter()
        .map(|value| parse_vendor_attribute(value))
        .collect::<Result<Vec<_>, _>>()
        .map_err(JsValue::from)?;
    attributes
        .vendor_attributes
        .get_or_insert_with(Vec::new)
        .extend(parsed);
    Ok(())
}

/// Same as [`apply_vendor_attributes`] for the common attributes of a `CreateKeyPair` request,
/// which both keys inherit.
fn apply_key_pair_vendor_attributes(
    request: &mut CreateKeyPair,
    vendor_attributes: &[String],
) -> Result<(), JsValue> {
    if vendor_attributes.is_empty() {
        return Ok(());
    }
    apply_vendor_attributes(
        request
            .common_attributes
            .get_or_insert_with(Attributes::default),
        vendor_attributes,
    )
}

fn reject_wrap_key_id(wrap_key_id: Option<&str>) -> Result<(), JsValue> {
    if wrap_key_id.is_some_and(|id| !id.is_empty()) {
        return Err(JsValue::from_str(
            "this object type cannot be created wrapped: remove `wrap_key_id`",
        ));
    }
    Ok(())
}

fn parse_create_options(options: JsValue) -> Result<CreateOptions, JsValue> {
    parse_create_options_with(options, &[])
}

/// Like [`parse_create_options`], for a function that reads `extra_keys` of the same object itself.
fn parse_create_options_with(
    options: JsValue,
    extra_keys: &[&str],
) -> Result<CreateOptions, JsValue> {
    if options.is_undefined() || options.is_null() {
        return Ok(CreateOptions::default());
    }
    // `serde_wasm_bindgen` only reads the declared fields of a struct, so `deny_unknown_fields`
    // has no effect: check the keys by hand.
    let object: &js_sys::Object = options
        .dyn_ref()
        .ok_or_else(|| JsValue::from_str("Invalid options: expected an object"))?;
    for key in js_sys::Object::keys(object) {
        match key.as_string().as_deref() {
            Some("wrap_key_id" | "activation_date" | "deactivation_date" | "vendor_attributes") => {
            }
            Some(key) if extra_keys.contains(&key) => {}
            other => {
                return Err(JsValue::from_str(&format!(
                    "Invalid options: unknown key {}",
                    other.unwrap_or("<non-string>")
                )));
            }
        }
    }
    serde_wasm_bindgen::from_value(options)
        .map_err(|e| JsValue::from_str(&format!("Invalid options: {e}")))
}

fn apply_validity_dates(
    attributes: &mut Attributes,
    activation_date: Option<i64>,
    deactivation_date: Option<i64>,
) -> Result<(), JsValue> {
    set_validity_dates(attributes, activation_date, deactivation_date)
        .map_err(|e| JsValue::from_str(&e.to_string()))
}

/// Same as [`apply_validity_dates`] for a `CreateKeyPair` request.
fn apply_key_pair_validity_dates(
    request: &mut CreateKeyPair,
    activation_date: Option<i64>,
    deactivation_date: Option<i64>,
) -> Result<(), JsValue> {
    set_key_pair_validity_dates(request, activation_date, deactivation_date)
        .map_err(|e| JsValue::from_str(&e.to_string()))
}

#[wasm_bindgen]
pub fn create_rsa_key_pair_ttlv_request(
    private_key_id: Option<String>,
    tags: Vec<String>,
    cryptographic_length: usize,
    sensitive: bool,
    options: JsValue,
) -> Result<JsValue, JsValue> {
    let CreateOptions {
        wrap_key_id: wrapping_key_id,
        activation_date,
        deactivation_date,
        vendor_attributes,
    } = parse_create_options(options)?;
    let vendor_id = get_vendor_id();
    let vendor_id = vendor_id.as_str();
    let private_key_id = none_if_empty(private_key_id).map(UniqueIdentifier::TextString);
    let wrapping_key_id = none_if_empty(wrapping_key_id);
    let mut request: CreateKeyPair = create_rsa_key_pair_request(
        vendor_id,
        private_key_id,
        tags,
        cryptographic_length,
        sensitive,
        wrapping_key_id.as_ref(),
    )
    .map_err(|e| JsValue::from_str(&format!("Key pair creation failed: {e}")))?;
    apply_key_pair_validity_dates(&mut request, activation_date, deactivation_date)?;
    apply_key_pair_vendor_attributes(&mut request, &vendor_attributes)?;
    to_wasm_ttlv(&request)
}

#[wasm_bindgen]
pub fn create_ec_key_pair_ttlv_request(
    private_key_id: Option<String>,
    tags: Vec<String>,
    recommended_curve: &str,
    usage: &str,
    sensitive: bool,
    options: JsValue,
) -> Result<JsValue, JsValue> {
    let CreateOptions {
        wrap_key_id: wrapping_key_id,
        activation_date,
        deactivation_date,
        vendor_attributes,
    } = parse_create_options(options)?;
    let vendor_id = get_vendor_id();
    let vendor_id = vendor_id.as_str();
    let private_key_id = none_if_empty(private_key_id).map(UniqueIdentifier::TextString);
    let wrapping_key_id = none_if_empty(wrapping_key_id);
    let recommended_curve: RecommendedCurve = Curve::from_str(recommended_curve)
        .map_err(|e| JsValue::from_str(&format!("Invalid recommended curve: {e}")))?
        .into();
    let usage = match usage {
        "sign" => EcKeyUsage::Sign,
        "key-agreement" => EcKeyUsage::KeyAgreement,
        "sign-and-key-agreement" => EcKeyUsage::SignAndKeyAgreement,
        other => return Err(JsValue::from_str(&format!("Invalid EC key usage: {other}"))),
    };
    let mut request: CreateKeyPair = create_ec_key_pair_request(
        vendor_id,
        private_key_id,
        tags,
        recommended_curve,
        usage,
        sensitive,
        wrapping_key_id.as_ref(),
    )
    .map_err(|e| JsValue::from_str(&format!("Key pair creation failed: {e}")))?;
    apply_key_pair_validity_dates(&mut request, activation_date, deactivation_date)?;
    apply_key_pair_vendor_attributes(&mut request, &vendor_attributes)?;
    to_wasm_ttlv(&request)
}

wasm_response_parser!(parse_create_keypair_ttlv_response, CreateKeyPairResponse);

/// Create a PQC (ML-KEM or ML-DSA) key pair TTLV request.
///
/// `algorithm` must be one of: `ml-kem-512`, `ml-kem-768`, `ml-kem-1024`,
/// `ml-dsa-44`, `ml-dsa-65`, `ml-dsa-87`.
#[wasm_bindgen]
pub fn create_pqc_key_pair_ttlv_request(
    tags: Vec<String>,
    algorithm: &str,
    sensitive: bool,
    options: JsValue,
) -> Result<JsValue, JsValue> {
    let CreateOptions {
        activation_date,
        deactivation_date,
        wrap_key_id,
        vendor_attributes,
    } = parse_create_options(options)?;
    reject_wrap_key_id(wrap_key_id.as_deref())?;
    let vendor_id = get_vendor_id();
    let crypto_algorithm = match algorithm {
        "ml-kem-512" => CryptographicAlgorithm::MLKEM_512,
        "ml-kem-768" => CryptographicAlgorithm::MLKEM_768,
        "ml-kem-1024" => CryptographicAlgorithm::MLKEM_1024,
        "ml-dsa-44" => CryptographicAlgorithm::MLDSA_44,
        "ml-dsa-65" => CryptographicAlgorithm::MLDSA_65,
        "ml-dsa-87" => CryptographicAlgorithm::MLDSA_87,
        "x25519-ml-kem-768" => CryptographicAlgorithm::X25519MLKEM768,
        #[cfg(feature = "non-fips")]
        "x448-ml-kem-1024" => CryptographicAlgorithm::X448MLKEM1024,
        "slh-dsa-sha2-128s" => CryptographicAlgorithm::SLHDSA_SHA2_128s,
        "slh-dsa-sha2-128f" => CryptographicAlgorithm::SLHDSA_SHA2_128f,
        "slh-dsa-sha2-192s" => CryptographicAlgorithm::SLHDSA_SHA2_192s,
        "slh-dsa-sha2-192f" => CryptographicAlgorithm::SLHDSA_SHA2_192f,
        "slh-dsa-sha2-256s" => CryptographicAlgorithm::SLHDSA_SHA2_256s,
        "slh-dsa-sha2-256f" => CryptographicAlgorithm::SLHDSA_SHA2_256f,
        "slh-dsa-shake-128s" => CryptographicAlgorithm::SLHDSA_SHAKE_128s,
        "slh-dsa-shake-128f" => CryptographicAlgorithm::SLHDSA_SHAKE_128f,
        "slh-dsa-shake-192s" => CryptographicAlgorithm::SLHDSA_SHAKE_192s,
        "slh-dsa-shake-192f" => CryptographicAlgorithm::SLHDSA_SHAKE_192f,
        "slh-dsa-shake-256s" => CryptographicAlgorithm::SLHDSA_SHAKE_256s,
        "slh-dsa-shake-256f" => CryptographicAlgorithm::SLHDSA_SHAKE_256f,
        #[cfg(feature = "non-fips")]
        "ml-kem-512-p256"
        | "ml-kem-768-p256"
        | "ml-kem-512-curve25519"
        | "ml-kem-768-curve25519" => {
            // ConfigurableKEM hybrid algorithms use a different key creation path
            let kem_algorithm = match algorithm {
                "ml-kem-512-p256" => KemAlgorithm::MlKem512P256,
                "ml-kem-768-p256" => KemAlgorithm::MlKem768P256,
                "ml-kem-512-curve25519" => KemAlgorithm::MlKem512Curve25519,
                _ => KemAlgorithm::MlKem768Curve25519,
            };
            let mut request: CreateKeyPair = build_create_configurable_kem_keypair_request(
                &vendor_id,
                None,
                tags,
                kem_algorithm,
                sensitive,
                None,
            )
            .map_err(|e| JsValue::from_str(&format!("Hybrid KEM key pair creation failed: {e}")))?;
            apply_key_pair_validity_dates(&mut request, activation_date, deactivation_date)?;
            apply_key_pair_vendor_attributes(&mut request, &vendor_attributes)?;
            return to_wasm_ttlv(&request);
        }
        _ => {
            return Err(JsValue::from_str(&format!(
                "Invalid PQC algorithm: {algorithm}. \
                 Use one of: ml-kem-512, ml-kem-768, ml-kem-1024, ml-dsa-44, ml-dsa-65, ml-dsa-87, \
                 x25519-ml-kem-768, \
                 slh-dsa-sha2-128s, slh-dsa-sha2-128f, slh-dsa-sha2-192s, slh-dsa-sha2-192f, \
                 slh-dsa-sha2-256s, slh-dsa-sha2-256f, slh-dsa-shake-128s, slh-dsa-shake-128f, \
                 slh-dsa-shake-192s, slh-dsa-shake-192f, slh-dsa-shake-256s, slh-dsa-shake-256f \
                 (non-FIPS builds also: x448-ml-kem-1024, ml-kem-512-p256, ml-kem-768-p256, \
                 ml-kem-512-curve25519, ml-kem-768-curve25519)"
            )));
        }
    };
    let mut request: CreateKeyPair =
        create_pqc_key_pair_request(&vendor_id, tags, crypto_algorithm, sensitive)
            .map_err(|e| JsValue::from_str(&format!("PQC key pair creation failed: {e}")))?;
    apply_key_pair_validity_dates(&mut request, activation_date, deactivation_date)?;
    apply_key_pair_vendor_attributes(&mut request, &vendor_attributes)?;
    to_wasm_ttlv(&request)
}

/// `X448MLKEM1024` is offered by non-FIPS builds only.
#[cfg(feature = "non-fips")]
const NON_FIPS_PQC_X448_KEM: &[(&str, &str)] = &[("x448-ml-kem-1024", "X448MLKEM1024")];

#[cfg(not(feature = "non-fips"))]
const NON_FIPS_PQC_X448_KEM: &[(&str, &str)] = &[];

/// `ConfigurableKEM` hybrid KEMs are offered by non-FIPS builds only.
#[cfg(feature = "non-fips")]
const NON_FIPS_PQC_HYBRID_KEMS: &[(&str, &str)] = &[
    ("ml-kem-512-p256", "ML-KEM-512/P-256"),
    ("ml-kem-768-p256", "ML-KEM-768/P-256"),
    ("ml-kem-512-curve25519", "ML-KEM-512/Curve25519"),
    ("ml-kem-768-curve25519", "ML-KEM-768/Curve25519"),
];

#[cfg(not(feature = "non-fips"))]
const NON_FIPS_PQC_HYBRID_KEMS: &[(&str, &str)] = &[];

/// HSS/LMS key pairs are created on an HSM, in non-FIPS builds only.
#[cfg(feature = "non-fips")]
const NON_FIPS_PQC_HSS: &[(&str, &str)] = &[("hss-lms", "HSS/LMS (HSM only)")];

#[cfg(not(feature = "non-fips"))]
const NON_FIPS_PQC_HSS: &[(&str, &str)] = &[];

/// Build a `CreateKeyPair` request for an HSS/LMS key pair generated on an HSM.
/// `private_key_id` is the HSM id `hsm::<slot>::<key id>`; `hss_parameters` lists the
/// levels, e.g. `LMS_SHA256_M32_H10/LMOTS_SHA256_N32_W4,LMS_SHA256_M32_H5/LMOTS_SHA256_N32_W8`.
/// Exported by every build so the UI type-checks; FIPS servers refuse `HSS_LMS`.
#[wasm_bindgen]
pub fn create_hss_lms_key_pair_ttlv_request(
    private_key_id: String,
    hss_parameters: &str,
    tags: Vec<String>,
    options: JsValue,
) -> Result<JsValue, JsValue> {
    let CreateOptions {
        activation_date,
        deactivation_date,
        wrap_key_id,
        vendor_attributes,
    } = parse_create_options(options)?;
    reject_wrap_key_id(wrap_key_id.as_deref())?;
    let parameters =
        HssParameters::from_str(hss_parameters).map_err(|e| JsValue::from_str(&e.to_string()))?;
    let mut request = create_hss_lms_key_pair_request(
        &get_vendor_id(),
        UniqueIdentifier::TextString(private_key_id),
        tags,
        &parameters,
    )
    .map_err(|e| JsValue::from_str(&format!("HSS/LMS key pair creation failed: {e}")))?;
    apply_key_pair_validity_dates(&mut request, activation_date, deactivation_date)?;
    apply_key_pair_vendor_attributes(&mut request, &vendor_attributes)?;
    to_wasm_ttlv(&request)
}

/// Returns the list of PQC algorithms available.
#[wasm_bindgen]
pub fn get_pqc_algorithms() -> Result<JsValue, JsValue> {
    let algorithms = algo_options(&[
        &[
            ("ml-kem-512", "ML-KEM-512"),
            ("ml-kem-768", "ML-KEM-768"),
            ("ml-kem-1024", "ML-KEM-1024"),
            ("ml-dsa-44", "ML-DSA-44"),
            ("ml-dsa-65", "ML-DSA-65"),
            ("ml-dsa-87", "ML-DSA-87"),
            ("x25519-ml-kem-768", "X25519MLKEM768"),
        ],
        NON_FIPS_PQC_X448_KEM,
        &[
            ("slh-dsa-sha2-128s", "SLH-DSA-SHA2-128s"),
            ("slh-dsa-sha2-128f", "SLH-DSA-SHA2-128f"),
            ("slh-dsa-sha2-192s", "SLH-DSA-SHA2-192s"),
            ("slh-dsa-sha2-192f", "SLH-DSA-SHA2-192f"),
            ("slh-dsa-sha2-256s", "SLH-DSA-SHA2-256s"),
            ("slh-dsa-sha2-256f", "SLH-DSA-SHA2-256f"),
            ("slh-dsa-shake-128s", "SLH-DSA-SHAKE-128s"),
            ("slh-dsa-shake-128f", "SLH-DSA-SHAKE-128f"),
            ("slh-dsa-shake-192s", "SLH-DSA-SHAKE-192s"),
            ("slh-dsa-shake-192f", "SLH-DSA-SHAKE-192f"),
            ("slh-dsa-shake-256s", "SLH-DSA-SHAKE-256s"),
            ("slh-dsa-shake-256f", "SLH-DSA-SHAKE-256f"),
        ],
        NON_FIPS_PQC_HYBRID_KEMS,
        NON_FIPS_PQC_HSS,
    ]);
    serde_wasm_bindgen::to_value(&algorithms).map_err(|e| JsValue::from(e.to_string()))
}

/// Options of [`create_sym_key_ttlv_request`] that [`CreateOptions`] does not carry.
#[derive(Deserialize, Default)]
struct SymKeyCreateOptions {
    /// Cryptographic usages of the key (`derive-key`, `encrypt`, ...); the algorithm default when empty.
    #[serde(default, deserialize_with = "undefined_as_default")]
    key_usage: Option<Vec<String>>,
}

#[wasm_bindgen]
pub fn create_sym_key_ttlv_request(
    key_id: Option<String>,
    tags: Vec<String>,
    number_of_bits: Option<usize>,
    symmetric_algorithm: &str,
    sensitive: bool,
    wrap_key_b64: Option<String>,
    options: JsValue,
) -> Result<JsValue, JsValue> {
    let SymKeyCreateOptions { key_usage } = if options.is_undefined() || options.is_null() {
        SymKeyCreateOptions::default()
    } else {
        serde_wasm_bindgen::from_value(options.clone())
            .map_err(|e| JsValue::from_str(&format!("Invalid options: {e}")))?
    };
    let CreateOptions {
        wrap_key_id,
        activation_date,
        deactivation_date,
        vendor_attributes,
    } = parse_create_options_with(options, &["key_usage"])?;
    let usage_mask = key_usage
        .filter(|usages| !usages.is_empty())
        .map(|usages| {
            let usages = usages
                .iter()
                .map(|usage| {
                    usage
                        .parse::<KeyUsage>()
                        .map_err(|e| JsValue::from_str(&format!("Invalid key usage {usage}: {e}")))
                })
                .collect::<Result<Vec<_>, _>>()?;
            build_usage_mask_from_key_usage(&usages)
                .ok_or_else(|| JsValue::from_str("Invalid key usage"))
        })
        .transpose()?;
    let vendor_id = get_vendor_id();
    let vendor_id = vendor_id.as_str();
    let key_id = none_if_empty(key_id);
    let wrap_key_id = none_if_empty(wrap_key_id);
    let wrap_key_b64 = none_if_empty(wrap_key_b64);
    if usage_mask.is_some() && wrap_key_b64.is_some() {
        return Err(JsValue::from_str(
            "key_usage cannot be combined with an imported key (wrap_key_b64)",
        ));
    }
    let algorithm = SymmetricAlgorithm::from_str(symmetric_algorithm)
        .map_err(|e| JsValue::from_str(&format!("Invalid cryptographic algorithm: {e}")))?;
    let (number_of_bits, key_bytes, algorithm) =
        prepare_sym_key_elements(number_of_bits, &wrap_key_b64, algorithm).map_err(|e| {
            JsValue::from_str(&format!("Error building symmetric key elements: {e}"))
        })?;

    if let Some(key_bytes) = key_bytes {
        let mut object = create_symmetric_key_kmip_object(
            vendor_id,
            key_bytes.as_slice(),
            &Attributes {
                cryptographic_algorithm: Some(algorithm),
                ..Default::default()
            },
        )
        .map_err(|e| JsValue::from_str(&format!("Error creating symmetric key: {e}")))?;
        if let Some(wrapping_key_id) = &wrap_key_id {
            let attributes = object.attributes_mut().map_err(|e| {
                JsValue::from_str(&format!("Error creating symmetric key attributes: {e}"))
            })?;
            attributes.set_wrapping_key_id(vendor_id, wrapping_key_id);
        }
        let mut request =
            import_object_request(vendor_id, key_id, object, None, false, false, tags)
                .map_err(|e| JsValue::from_str(&format!("Error forging import request: {e}")))?;
        // `import_object_request` stamps activation = now: override it afterwards
        apply_validity_dates(&mut request.attributes, activation_date, deactivation_date)?;
        apply_vendor_attributes(&mut request.attributes, &vendor_attributes)?;
        to_wasm_ttlv(&request)
    } else {
        let key_id = key_id.map(UniqueIdentifier::TextString);
        let mut request = symmetric_key_create_request(
            vendor_id,
            key_id,
            number_of_bits,
            algorithm,
            tags,
            sensitive,
            wrap_key_id.as_ref(),
        )
        .map_err(|e| JsValue::from_str(&format!("Sym key request creation failed: {e}")))?;
        if usage_mask.is_some() {
            request.attributes.cryptographic_usage_mask = usage_mask;
        }
        apply_validity_dates(&mut request.attributes, activation_date, deactivation_date)?;
        apply_vendor_attributes(&mut request.attributes, &vendor_attributes)?;
        to_wasm_ttlv(&request)
    }
}

#[wasm_bindgen]
pub fn create_secret_data_ttlv_request(
    secret_type: &str,
    secret_value: Option<String>,
    secret_id: Option<String>,
    tags: Vec<String>,
    sensitive: bool,
    options: JsValue,
) -> Result<JsValue, JsValue> {
    let CreateOptions {
        wrap_key_id,
        activation_date,
        deactivation_date,
        vendor_attributes,
    } = parse_create_options(options)?;
    let vendor_id = get_vendor_id();
    let vendor_id = vendor_id.as_str();
    let secret_value = none_if_empty(secret_value);
    let secret_id = none_if_empty(secret_id);
    let wrap_key_id = none_if_empty(wrap_key_id);
    let secret_data_type = SecretDataType::from_str(secret_type)
        .map_err(|e| JsValue::from_str(&format!("Invalid secret data type: {e}")))?;

    if let Some(secret_value) = secret_value {
        let mut object = create_secret_data_kmip_object(
            vendor_id,
            secret_value.as_bytes(),
            secret_data_type,
            &Attributes::default(),
        )
        .map_err(|e| JsValue::from_str(&format!("Error creating secret data: {e}")))?;
        if let Some(wrapping_key_id) = &wrap_key_id {
            let attributes = object.attributes_mut().map_err(|e| {
                JsValue::from_str(&format!("Error creating secret data attributes: {e}"))
            })?;
            attributes.set_wrapping_key_id(vendor_id, wrapping_key_id);
        }
        let mut request =
            import_object_request(vendor_id, secret_id, object, None, false, false, tags)
                .map_err(|e| JsValue::from_str(&format!("Error forging import request: {e}")))?;
        // `import_object_request` stamps activation = now: override it afterwards
        apply_validity_dates(&mut request.attributes, activation_date, deactivation_date)?;
        apply_vendor_attributes(&mut request.attributes, &vendor_attributes)?;
        to_wasm_ttlv(&request)
    } else {
        let secret_id = secret_id.map(UniqueIdentifier::TextString);
        let mut request =
            secret_data_create_request(vendor_id, secret_id, tags, sensitive, wrap_key_id.as_ref())
                .map_err(|e| {
                    JsValue::from_str(&format!("Secret Data request creation failed: {e}"))
                })?;
        apply_validity_dates(&mut request.attributes, activation_date, deactivation_date)?;
        apply_vendor_attributes(&mut request.attributes, &vendor_attributes)?;
        to_wasm_ttlv(&request)
    }
}

/// Builds the TTLV `Create` request for an `OpenPGP` key (`Ed25519` or `RSA`).
#[wasm_bindgen]
pub fn create_pgp_key_ttlv_request(
    key_id: Option<String>,
    tags: Vec<String>,
    algorithm: &str,
    cryptographic_length: Option<i32>,
    user_id: Option<String>,
    sensitive: bool,
    options: JsValue,
) -> Result<JsValue, JsValue> {
    let CreateOptions {
        wrap_key_id,
        activation_date,
        deactivation_date,
        vendor_attributes,
    } = parse_create_options(options)?;
    let vendor_id = get_vendor_id();
    let vendor_id = vendor_id.as_str();
    let key_id = none_if_empty(key_id).map(UniqueIdentifier::TextString);
    let user_id = none_if_empty(user_id);
    let wrap_key_id = none_if_empty(wrap_key_id);

    let algo = match algorithm.to_ascii_lowercase().as_str() {
        "ed25519" => CryptographicAlgorithm::Ed25519,
        "rsa" => CryptographicAlgorithm::RSA,
        other => {
            return Err(JsValue::from_str(&format!(
                "Invalid OpenPGP algorithm: {other}. Expected 'Ed25519' or 'RSA'"
            )));
        }
    };

    let mut request = pgp_key_create_request(
        key_id,
        algo,
        cryptographic_length,
        user_id.as_deref(),
        PgpKeyCreateCommon {
            vendor_id,
            tags,
            sensitive,
            wrap_key_id: wrap_key_id.as_ref(),
        },
    )
    .map_err(|e| JsValue::from_str(&format!("OpenPGP Key request creation failed: {e}")))?;
    apply_validity_dates(&mut request.attributes, activation_date, deactivation_date)?;
    apply_vendor_attributes(&mut request.attributes, &vendor_attributes)?;

    to_wasm_ttlv(&request)
}

/// Returns the `OpenPGP` key algorithms supported by this build.
#[wasm_bindgen]
pub fn get_pgp_algorithms() -> Result<JsValue, JsValue> {
    let algos = vec![
        AlgoOption {
            value: "Ed25519".to_owned(),
            label: "Ed25519 (Curve25519)".to_owned(),
        },
        AlgoOption {
            value: "RSA".to_owned(),
            label: "RSA".to_owned(),
        },
    ];
    serde_wasm_bindgen::to_value(&algos).map_err(|e| JsValue::from(e.to_string()))
}

/// Encrypt to an `OpenPGP` key. No cryptographic parameters: the server always uses
/// `SEIPDv1` / AES-256 to the certificate's encryption subkey.
#[wasm_bindgen]
pub fn encrypt_pgp_ttlv_request(
    key_unique_identifier: &str,
    plaintext: Vec<u8>,
) -> Result<JsValue, JsValue> {
    let request = encrypt_request(key_unique_identifier, None, plaintext, None, None, None)
        .map_err(|e| JsValue::from_str(&format!("Encryption failed: {e}")))?;
    to_wasm_ttlv(&request)
}

/// Decrypt an `OpenPGP` message (binary or ASCII-armored).
#[wasm_bindgen]
pub fn decrypt_pgp_ttlv_request(
    key_unique_identifier: &str,
    ciphertext: Vec<u8>,
) -> Result<JsValue, JsValue> {
    let request = decrypt_request(key_unique_identifier, None, ciphertext, None, None, None);
    to_wasm_ttlv(&request)
}

wasm_response_parser!(parse_create_ttlv_response, CreateResponse);

wasm_response_parser!(parse_create_split_key_ttlv_response, CreateSplitKeyResponse);

wasm_response_parser!(parse_join_split_key_ttlv_response, JoinSplitKeyResponse);

/// Create an Opaque Object (via Import) TTLV request.
///
/// If `object_value` is provided, builds an `OpaqueObject` and forges an `Import` request.
/// Wrapping key id can be provided to set the object wrapping attribute.
#[wasm_bindgen]
pub fn create_opaque_object_ttlv_request(
    object_value: Option<String>,
    object_id: Option<String>,
    tags: Vec<String>,
    _sensitive: bool,
    options: JsValue,
) -> Result<JsValue, JsValue> {
    let CreateOptions {
        wrap_key_id,
        activation_date,
        deactivation_date,
        vendor_attributes,
    } = parse_create_options(options)?;
    let vendor_id = get_vendor_id();
    let vendor_id = vendor_id.as_str();
    let object_id = none_if_empty(object_id);
    let wrap_key_id = none_if_empty(wrap_key_id);
    let data = object_value.map(String::into_bytes).unwrap_or_default();

    let mut object = Object::OpaqueObject(KmipOpaqueObject {
        opaque_data_type: OpaqueDataType::Unknown,
        opaque_data_value: data,
    });

    if let Some(wrapping_key_id) = &wrap_key_id {
        let attributes = object.attributes_mut().map_err(|e| {
            JsValue::from_str(&format!("Error creating opaque object attributes: {e}"))
        })?;
        attributes.set_wrapping_key_id(vendor_id, wrapping_key_id);
    }

    let mut request = import_object_request(vendor_id, object_id, object, None, false, false, tags)
        .map_err(|e| JsValue::from_str(&format!("Error forging import request: {e}")))?;
    // `import_object_request` stamps activation = now: override it afterwards
    apply_validity_dates(&mut request.attributes, activation_date, deactivation_date)?;
    apply_vendor_attributes(&mut request.attributes, &vendor_attributes)?;
    to_wasm_ttlv(&request)
}

// Decrypt requests
#[wasm_bindgen]
pub fn decrypt_sym_ttlv_request(
    key_unique_identifier: &str,
    ciphertext: Vec<u8>,
    authentication_data: Option<Vec<u8>>,
    data_encryption_algorithm: JsValue,
) -> Result<JsValue, JsValue> {
    let cryptographic_parameters: CryptographicParameters =
        serde_wasm_bindgen::from_value::<DataEncryptionAlgorithm>(data_encryption_algorithm)?
            .into();
    let (ciphertext, nonce, tag) = parse_decrypt_elements(&cryptographic_parameters, ciphertext)
        .map_err(|e| JsValue::from(e.to_string()))?;
    let request: Decrypt = decrypt_request(
        key_unique_identifier,
        Some(nonce),
        ciphertext,
        Some(tag),
        authentication_data,
        Some(cryptographic_parameters),
    );
    to_wasm_ttlv(&request)
}

#[wasm_bindgen]
pub fn decrypt_rsa_ttlv_request(
    key_unique_identifier: &str,
    ciphertext: Vec<u8>,
    encryption_algorithm: JsValue,
    hash_fn: JsValue,
) -> Result<JsValue, JsValue> {
    let encryption_algorithm =
        serde_wasm_bindgen::from_value::<RsaEncryptionAlgorithm>(encryption_algorithm)?;
    let hash_fn = serde_wasm_bindgen::from_value::<HashFn>(hash_fn)?;
    let request = decrypt_request(
        key_unique_identifier,
        None,
        ciphertext,
        None,
        None,
        Some(encryption_algorithm.to_cryptographic_parameters(hash_fn)),
    );
    to_wasm_ttlv(&request)
}

#[wasm_bindgen]
pub fn decrypt_ec_ttlv_request(
    key_unique_identifier: &str,
    ciphertext: Vec<u8>,
) -> Result<JsValue, JsValue> {
    let request = decrypt_request(key_unique_identifier, None, ciphertext, None, None, None);
    to_wasm_ttlv(&request)
}

wasm_response_parser!(parse_decrypt_ttlv_response, DecryptResponse);

// Activate request
#[wasm_bindgen]
pub fn activate_ttlv_request(unique_identifier: String) -> Result<JsValue, JsValue> {
    let request = Activate {
        unique_identifier: UniqueIdentifier::TextString(unique_identifier),
    };
    to_wasm_ttlv(&request)
}

wasm_response_parser!(parse_activate_ttlv_response, ActivateResponse);

/// Builds an Archive request (KMIP 2.1 §6.1.4) for `unique_identifier` (a UID or a JSON
/// array of tags).
///
/// Archive is not a lifecycle State: the server only sets the Archive Date. The State is
/// unchanged and the object stays on-line and usable (Locate still returns it). Archiving an
/// already archived object fails with `Object_Archived`.
#[wasm_bindgen]
pub fn archive_ttlv_request(unique_identifier: String) -> Result<JsValue, JsValue> {
    let request = Archive {
        unique_identifier: Some(UniqueIdentifier::TextString(unique_identifier)),
    };
    to_wasm_ttlv(&request)
}

wasm_response_parser!(parse_archive_ttlv_response, ArchiveResponse);

/// Builds a Recover request (KMIP 2.1 §6.1.42) for `unique_identifier` (a UID or a JSON
/// array of tags).
///
/// Recover deletes the Archive Date set by Archive; the State is unchanged. Recovering an
/// object that is not archived succeeds and changes nothing.
#[wasm_bindgen]
pub fn recover_ttlv_request(unique_identifier: String) -> Result<JsValue, JsValue> {
    let request = Recover {
        unique_identifier: Some(UniqueIdentifier::TextString(unique_identifier)),
    };
    to_wasm_ttlv(&request)
}

wasm_response_parser!(parse_recover_ttlv_response, RecoverResponse);

// Destroy request
#[wasm_bindgen]
pub fn destroy_ttlv_request(unique_identifier: String, remove: bool) -> Result<JsValue, JsValue> {
    let unique_identifier = UniqueIdentifier::TextString(unique_identifier);
    let request = Destroy {
        unique_identifier: Some(unique_identifier),
        remove,
        cascade: false,
        expected_object_type: None,
    };
    to_wasm_ttlv(&request)
}

wasm_response_parser!(parse_destroy_ttlv_response, DestroyResponse);

// Encrypt requests
#[wasm_bindgen]
pub fn encrypt_sym_ttlv_request(
    key_unique_identifier: &str,
    encryption_policy: Option<String>,
    plaintext: Vec<u8>,
    nonce: Option<Vec<u8>>,
    authentication_data: Option<Vec<u8>>,
    data_encryption_algorithm: JsValue,
) -> Result<JsValue, JsValue> {
    let encryption_policy = none_if_empty(encryption_policy);
    let cryptographic_parameters: Option<CryptographicParameters> = if data_encryption_algorithm
        .is_null()
        || data_encryption_algorithm.is_undefined()
    {
        None
    } else {
        Some(
            serde_wasm_bindgen::from_value::<DataEncryptionAlgorithm>(data_encryption_algorithm)?
                .into(),
        )
    };
    let request = encrypt_request(
        key_unique_identifier,
        encryption_policy,
        plaintext,
        nonce,
        authentication_data,
        cryptographic_parameters,
    )
    .map_err(|e| JsValue::from_str(&format!("Encryption failed: {e}")))?;
    to_wasm_ttlv(&request)
}

#[wasm_bindgen]
pub fn encrypt_rsa_ttlv_request(
    key_unique_identifier: &str,
    plaintext: Vec<u8>,
    encryption_algorithm: JsValue,
    hash_fn: JsValue,
) -> Result<JsValue, JsValue> {
    let encryption_algorithm =
        serde_wasm_bindgen::from_value::<RsaEncryptionAlgorithm>(encryption_algorithm)?;
    let hash_fn = serde_wasm_bindgen::from_value::<HashFn>(hash_fn)?;
    let request = encrypt_request(
        key_unique_identifier,
        None,
        plaintext,
        None,
        None,
        Some(encryption_algorithm.to_cryptographic_parameters(hash_fn)),
    )
    .map_err(|e| JsValue::from_str(&format!("Encryption failed: {e}")))?;
    to_wasm_ttlv(&request)
}

#[wasm_bindgen]
pub fn encrypt_ec_ttlv_request(
    key_unique_identifier: &str,
    plaintext: Vec<u8>,
) -> Result<JsValue, JsValue> {
    let request = encrypt_request(key_unique_identifier, None, plaintext, None, None, None)
        .map_err(|e| JsValue::from_str(&format!("Encryption failed: {e}")))?;
    to_wasm_ttlv(&request)
}

wasm_response_parser!(parse_encrypt_ttlv_response, EncryptResponse);

// FPE (Format-Preserving Encryption) requests
#[wasm_bindgen]
pub fn create_fpe_key_ttlv_request(
    key_id: Option<String>,
    tags: Vec<String>,
    sensitive: bool,
    options: JsValue,
) -> Result<JsValue, JsValue> {
    let CreateOptions {
        activation_date,
        deactivation_date,
        wrap_key_id,
        vendor_attributes,
    } = parse_create_options(options)?;
    reject_wrap_key_id(wrap_key_id.as_deref())?;
    let vendor_id = get_vendor_id();
    let vendor_id = vendor_id.as_str();
    let mut all_tags = tags;
    if !all_tags.iter().any(|tag| tag == "fpe-ff1") {
        all_tags.push("fpe-ff1".to_owned());
    }
    let key_id = none_if_empty(key_id).map(UniqueIdentifier::TextString);
    let mut request = symmetric_key_create_request(
        vendor_id,
        key_id,
        256,
        CryptographicAlgorithm::FPE_FF1,
        &all_tags,
        sensitive,
        None,
    )
    .map_err(|e| JsValue::from_str(&format!("FPE key request creation failed: {e}")))?;
    apply_validity_dates(&mut request.attributes, activation_date, deactivation_date)?;
    apply_vendor_attributes(&mut request.attributes, &vendor_attributes)?;
    let objects = to_ttlv(&request).map_err(|e| JsValue::from(e.to_string()))?;
    serde_wasm_bindgen::to_value(&objects).map_err(|e| JsValue::from(e.to_string()))
}

#[wasm_bindgen]
pub fn encrypt_fpe_ttlv_request(
    key_unique_identifier: &str,
    plaintext: Vec<u8>,
    tweak: Option<Vec<u8>>,
    authenticated_data: Option<Vec<u8>>,
) -> Result<JsValue, JsValue> {
    let request = encrypt_request(
        key_unique_identifier,
        None,
        plaintext,
        tweak,
        authenticated_data,
        Some(CryptographicParameters {
            cryptographic_algorithm: Some(CryptographicAlgorithm::FPE_FF1),
            ..CryptographicParameters::default()
        }),
    )
    .map_err(|e| JsValue::from_str(&format!("FPE encryption failed: {e}")))?;
    let objects = to_ttlv(&request).map_err(|e| JsValue::from(e.to_string()))?;
    serde_wasm_bindgen::to_value(&objects).map_err(|e| JsValue::from(e.to_string()))
}

#[wasm_bindgen]
pub fn decrypt_fpe_ttlv_request(
    key_unique_identifier: &str,
    ciphertext: Vec<u8>,
    tweak: Option<Vec<u8>>,
    authenticated_data: Option<Vec<u8>>,
) -> Result<JsValue, JsValue> {
    let request = decrypt_request(
        key_unique_identifier,
        tweak,
        ciphertext,
        None,
        authenticated_data,
        Some(CryptographicParameters {
            cryptographic_algorithm: Some(CryptographicAlgorithm::FPE_FF1),
            ..CryptographicParameters::default()
        }),
    );
    let objects = to_ttlv(&request).map_err(|e| JsValue::from(e.to_string()))?;
    serde_wasm_bindgen::to_value(&objects).map_err(|e| JsValue::from(e.to_string()))
}

// Sign requests
fn js_to_cryptographic_parameters(
    alg: Option<JsValue>,
) -> Result<Option<CryptographicParameters>, JsValue> {
    if alg.is_none() {
        return Ok(None);
    }
    let Some(v) = alg else {
        return Ok(None);
    };
    if v.is_null() || v.is_undefined() {
        return Ok(None);
    }
    if let Some(s) = v.as_string() {
        let s_norm = s.trim().to_lowercase();
        let cp = match s_norm.as_str() {
            // RSA
            // The server refuses any RSA signature padding other than PSS and PKCS1v15.
            "rsassapss" => CryptographicParameters {
                cryptographic_algorithm: Some(CryptographicAlgorithm::RSA),
                padding_method: Some(kmip_0::kmip_types::PaddingMethod::PSS),
                hashing_algorithm: None,
                ..Default::default()
            },
            // ECDSA variants
            "ecdsa-with-sha256" => CryptographicParameters {
                cryptographic_algorithm: Some(CryptographicAlgorithm::ECDSA),
                padding_method: Some(kmip_0::kmip_types::PaddingMethod::None),
                hashing_algorithm: Some(HashFn::Sha256.into()),
                ..Default::default()
            },
            "ecdsa-with-sha384" => CryptographicParameters {
                cryptographic_algorithm: Some(CryptographicAlgorithm::ECDSA),
                padding_method: Some(kmip_0::kmip_types::PaddingMethod::None),
                hashing_algorithm: Some(HashFn::Sha384.into()),
                ..Default::default()
            },
            "ecdsa-with-sha512" => CryptographicParameters {
                cryptographic_algorithm: Some(CryptographicAlgorithm::ECDSA),
                padding_method: Some(kmip_0::kmip_types::PaddingMethod::None),
                hashing_algorithm: Some(HashFn::Sha512.into()),
                ..Default::default()
            },
            _ => {
                return Err(JsValue::from_str(&format!(
                    "Unsupported signature algorithm: '{s}'"
                )));
            }
        };
        return Ok(Some(cp));
    }
    // Try to deserialize a full `CryptographicParameters` object
    let cp: CryptographicParameters = serde_wasm_bindgen::from_value(v).map_err(|e| {
        JsValue::from_str(&format!(
            "Invalid CryptographicParameters value: {e}. Expect string algorithm or CP object."
        ))
    })?;
    Ok(Some(cp))
}

#[wasm_bindgen]
pub fn sign_ttlv_request(
    key_unique_identifier: &str,
    data_or_digest: Vec<u8>,
    cryptographic_parameters: Option<JsValue>,
    digested: bool,
) -> Result<JsValue, JsValue> {
    let cp = js_to_cryptographic_parameters(cryptographic_parameters).map_err(|e| {
        JsValue::from_str(&format!(
            "sign_ttlv_request: invalid cryptographic parameters for key '{key_unique_identifier}': {e:?}"
        ))
    })?;
    let request = if digested {
        Sign {
            unique_identifier: Some(UniqueIdentifier::TextString(
                key_unique_identifier.to_owned(),
            )),
            cryptographic_parameters: cp,
            digested_data: Some(data_or_digest),
            ..Default::default()
        }
    } else {
        Sign {
            unique_identifier: Some(UniqueIdentifier::TextString(
                key_unique_identifier.to_owned(),
            )),
            cryptographic_parameters: cp,
            data: Some(data_or_digest.into()),
            ..Default::default()
        }
    };
    to_wasm_ttlv(&request)
}

wasm_response_parser!(parse_sign_ttlv_response, SignResponse);

#[wasm_bindgen]
pub fn signature_verify_ttlv_request(
    key_unique_identifier: &str,
    data_or_digest: Vec<u8>,
    signature: Vec<u8>,
    cryptographic_parameters: Option<JsValue>,
    digested: bool,
) -> Result<JsValue, JsValue> {
    let cp = js_to_cryptographic_parameters(cryptographic_parameters).map_err(|e| {
        JsValue::from_str(&format!(
            "signature_verify_ttlv_request: invalid cryptographic parameters for key '{key_unique_identifier}': {e:?}"
        ))
    })?;
    let request = if digested {
        SignatureVerify {
            unique_identifier: Some(UniqueIdentifier::TextString(
                key_unique_identifier.to_owned(),
            )),
            cryptographic_parameters: cp,
            digested_data: Some(data_or_digest),
            signature_data: Some(signature),
            ..Default::default()
        }
    } else {
        SignatureVerify {
            unique_identifier: Some(UniqueIdentifier::TextString(
                key_unique_identifier.to_owned(),
            )),
            cryptographic_parameters: cp,
            data: Some(data_or_digest),
            signature_data: Some(signature),
            ..Default::default()
        }
    };
    to_wasm_ttlv(&request)
}

wasm_response_parser!(
    parse_signature_verify_ttlv_response,
    SignatureVerifyResponse
);

// Export request
#[wasm_bindgen]
pub fn export_ttlv_request(
    unique_identifier: &str,
    unwrap: bool,
    key_format: &str,
    wrap_key_id: Option<String>,
    wrapping_algorithm: Option<String>,
    allow_revoked: bool,
) -> Result<JsValue, JsValue> {
    let wrap_key_id = none_if_empty(wrap_key_id);
    let wrapping_algorithm = none_if_empty(wrapping_algorithm);
    let key_format = ExportKeyFormat::from_str(key_format)
        .map_err(|e| JsValue::from_str(&format!("Invalid key format: {e}")))?;
    let wrapping_algorithm = wrapping_algorithm.and_then(|s| {
        WrappingAlgorithm::from_str(&s)
            .map_err(|e| JsValue::from_str(&format!("Invalid wrapping algorithm: {e}")))
            .ok()
    });
    let (key_format_type, _encode_to_pem, encode_to_ttlv, wrapping_cryptographic_parameters) =
        prepare_key_export_elements(&key_format, &wrapping_algorithm)
            .map_err(|e| JsValue::from_str(&format!("Error preparing export elements: {e}")))?;
    // Same as the CLI: Get refuses destroyed objects, Export returns them without key material.
    if allow_revoked {
        to_wasm_ttlv(&export_request(
            unique_identifier,
            unwrap,
            wrap_key_id.as_deref(),
            key_format_type,
            encode_to_ttlv,
            wrapping_cryptographic_parameters,
        ))
    } else {
        to_wasm_ttlv(&get_request(
            unique_identifier,
            unwrap,
            wrap_key_id.as_deref(),
            key_format_type,
            encode_to_ttlv,
            wrapping_cryptographic_parameters,
        ))
    }
}

#[wasm_bindgen]
pub fn parse_export_ttlv_response(response: &str, key_format: &str) -> Result<JsValue, JsValue> {
    // let response = parse_ttlv_response::<ExportResponse>(response)?;
    let key_format = ExportKeyFormat::from_str(key_format)
        .map_err(|e| JsValue::from_str(&format!("Invalid export key format type: {e}")))?;
    let ttlv: TTLV = serde_json::from_str(response).map_err(|e| JsValue::from(e.to_string()))?;
    // `export_ttlv_request` sends either a Get or an Export: only the object is used.
    let object = if ttlv.tag == "GetResponse" {
        from_ttlv::<GetResponse>(&ttlv)
            .map_err(|e| JsValue::from(e.to_string()))?
            .object
    } else {
        from_ttlv::<ExportResponse>(&ttlv)
            .map_err(|e| JsValue::from(e.to_string()))?
            .object
    };
    let data = match key_format {
        ExportKeyFormat::JsonTtlv => {
            let kmip_object = object;
            let mut ttlv = to_ttlv(&kmip_object).map_err(|e| JsValue::from(e.to_string()))?;
            ttlv.tag = tag_from_object(&kmip_object).into();
            let bytes = serde_json::to_vec::<TTLV>(&ttlv)
                .map_err(|e| JsValue::from_str(&format!("{e}")))?;
            JsValue::from(Uint8Array::from(bytes.as_slice()))
        }
        ExportKeyFormat::Base64 => {
            let kmip_object = object;
            let string = general_purpose::STANDARD.encode(get_object_bytes(&kmip_object)?);
            JsValue::from(string)
        }
        ExportKeyFormat::PgpSecretBinary | ExportKeyFormat::PgpPublicBinary => {
            let kmip_object = object;
            let armored = get_object_bytes(&kmip_object)?;
            let binary =
                openpgp_key_to_binary(&armored).map_err(|e| JsValue::from_str(&format!("{e}")))?;
            JsValue::from(Uint8Array::from(binary.as_slice()))
        }
        _ => {
            let kmip_object = object;
            let object_type = kmip_object.object_type();
            let bytes = {
                let mut bytes = get_object_bytes(&kmip_object)?;
                let (key_format_type, encode_to_pem) = get_export_key_format_type(&key_format);

                if encode_to_pem {
                    let format_type = key_format_type
                        .ok_or_else(|| {
                            UtilsError::Default(
                                "Server Error: the Key Format Type should be known at this stage"
                                    .to_owned(),
                            )
                        })
                        .map_err(|e| JsValue::from_str(&e.to_string()))?;
                    bytes = der_to_pem(bytes.as_slice(), format_type, object_type)
                        .map_err(|e| JsValue::from_str(&format!("{e}")))?
                        .to_vec();
                }
                bytes
            };
            JsValue::from(Uint8Array::from(bytes.as_slice()))
        }
    };
    Ok(data)
}

fn get_object_bytes(object: &Object) -> Result<Vec<u8>, JsValue> {
    let key_block = object
        .key_block()
        .map_err(|e| JsValue::from_str(&format!("{e}")))?;
    match key_block
        .key_value
        .as_ref()
        .ok_or_else(|| JsValue::from_str("Key value is missing"))?
    {
        KeyValue::ByteString(v) => Ok(v.to_vec()),
        KeyValue::Structure { key_material, .. } => match key_material {
            KeyMaterial::ByteString(v) => Ok(v.to_vec()),
            KeyMaterial::TransparentSymmetricKey { key } => Ok(key.to_vec()),
            KeyMaterial::TransparentECPrivateKey { .. }
            | KeyMaterial::TransparentECPublicKey { .. } => key_block
                .ec_raw_bytes()
                .map(|v| v.to_vec())
                .map_err(|e| JsValue::from_str(&e.to_string())),
            x => Err(JsValue::from_str(&format!(
                "Unsupported key material type: {x:?}"
            ))),
        },
    }
}

// Get requests
#[wasm_bindgen]
pub fn get_rsa_private_key_ttlv_request(key_unique_identifier: &str) -> Result<JsValue, JsValue> {
    let request = get_rsa_private_key_request(key_unique_identifier);
    to_wasm_ttlv(&request)
}

#[wasm_bindgen]
pub fn get_rsa_public_key_ttlv_request(key_unique_identifier: &str) -> Result<JsValue, JsValue> {
    let request = get_rsa_public_key_request(key_unique_identifier);
    to_wasm_ttlv(&request)
}

#[wasm_bindgen]
pub fn get_ec_private_key_ttlv_request(key_unique_identifier: &str) -> Result<JsValue, JsValue> {
    let request = get_ec_private_key_request(key_unique_identifier);
    to_wasm_ttlv(&request)
}

#[wasm_bindgen]
pub fn get_ec_public_key_ttlv_request(key_unique_identifier: &str) -> Result<JsValue, JsValue> {
    let request = get_ec_public_key_request(key_unique_identifier);
    to_wasm_ttlv(&request)
}

// Import request
/// Options for [`import_ttlv_request`]; field names match the former positional parameters.
#[derive(Deserialize, Serialize)]
pub struct ImportTtlvRequestOptions {
    /// Unique identifier.
    #[serde(default, deserialize_with = "undefined_as_default")]
    pub unique_identifier: Option<String>,
    /// Key format.
    pub key_format: String,
    /// Public key id.
    #[serde(default, deserialize_with = "undefined_as_default")]
    pub public_key_id: Option<String>,
    /// Private key id.
    #[serde(default, deserialize_with = "undefined_as_default")]
    pub private_key_id: Option<String>,
    /// Certificate id.
    #[serde(default, deserialize_with = "undefined_as_default")]
    pub certificate_id: Option<String>,
    /// Unwrap on import.
    #[serde(default, deserialize_with = "undefined_as_default")]
    pub unwrap: bool,
    /// Replace existing object.
    #[serde(default, deserialize_with = "undefined_as_default")]
    pub replace_existing: bool,
    /// Tags.
    #[serde(default, deserialize_with = "undefined_as_default")]
    pub tags: Vec<String>,
    /// Key usages.
    #[serde(default, deserialize_with = "undefined_as_default")]
    pub key_usage: Option<Vec<String>>,
    /// Wrapping key id.
    #[serde(default, deserialize_with = "undefined_as_default")]
    pub wrapping_key_id: Option<String>,
    /// With `unwrap`: the key that unwraps the object, replacing the one named in the file
    /// (an HSM key on the target HSM for a key wrapped on another HSM).
    #[serde(default, deserialize_with = "undefined_as_default")]
    pub unwrapping_key_id: Option<String>,
}

#[wasm_bindgen]
pub fn import_ttlv_request(key_bytes: &[u8], options: JsValue) -> Result<JsValue, JsValue> {
    let ImportTtlvRequestOptions {
        unique_identifier,
        key_format,
        public_key_id,
        private_key_id,
        certificate_id,
        unwrap,
        replace_existing,
        tags,
        key_usage,
        wrapping_key_id,
        unwrapping_key_id,
    } = serde_wasm_bindgen::from_value(options)
        .map_err(|e| JsValue::from_str(&format!("Invalid options: {e}")))?;
    let vendor_id = get_vendor_id();
    let vendor_id = vendor_id.as_str();
    let unique_identifier = none_if_empty(unique_identifier);
    let public_key_id = none_if_empty(public_key_id);
    let private_key_id = none_if_empty(private_key_id);
    let certificate_id = none_if_empty(certificate_id);
    let wrapping_key_id = none_if_empty(wrapping_key_id);
    let unwrapping_key_id = none_if_empty(unwrapping_key_id);
    let key_usage = key_usage.map(|vec| {
        vec.into_iter()
            .filter_map(|s| s.parse::<KeyUsage>().ok())
            .collect()
    });
    let key_format =
        ImportKeyFormat::from_str(&key_format).map_err(|e| JsValue::from(e.to_string()))?;

    if unwrapping_key_id.is_some() && !unwrap {
        return Err(JsValue::from_str("unwrapping_key_id requires unwrap"));
    }
    let (object, import_attributes) = prepare_key_import_elements(
        vendor_id,
        &key_usage,
        KeyMaterialSource {
            format: &key_format,
            bytes: key_bytes.to_vec(),
        },
        &ObjectLinkIds {
            certificate_id,
            private_key_id,
            public_key_id,
        },
        wrapping_key_id.as_ref(),
    )
    .map_err(|e| JsValue::from(e.to_string()))?;
    let mut object = object;
    if let Some(unwrapping_key_id) = &unwrapping_key_id {
        set_unwrapping_key_id(&mut object, unwrapping_key_id)
            .map_err(|e| JsValue::from(e.to_string()))?;
    }
    let request = import_object_request(
        vendor_id,
        unique_identifier,
        object,
        Some(import_attributes),
        unwrap,
        replace_existing,
        tags,
    )
    .map_err(|e| JsValue::from_str(&format!("Error forging import request: {e}")))?;

    to_wasm_ttlv(&request)
}

wasm_response_parser!(parse_import_ttlv_response, ImportResponse);

// Revoke request
#[wasm_bindgen]
pub fn revoke_ttlv_request(
    unique_identifier: &str,
    revocation_reason_message: String,
    revocation_reason_code: Option<String>,
) -> Result<JsValue, JsValue> {
    let reason_code = revocation_reason_code.map_or(RevocationReasonCode::Unspecified, |s| {
        cosmian_kms_client_utils::revoke_utils::try_parse_revocation_reason_code(&s)
            .unwrap_or(RevocationReasonCode::Unspecified)
    });
    let revocation_reason = RevocationReason {
        revocation_reason_code: reason_code,
        revocation_message: Some(revocation_reason_message),
    };
    let request = build_revoke_key_request(unique_identifier, revocation_reason)
        .map_err(|e| JsValue::from_str(&format!("Revocation request creation failed: {e}")))?;
    to_wasm_ttlv(&request)
}

wasm_response_parser!(parse_revoke_ttlv_response, RevokeResponse);

// Covercrypt requests
#[wasm_bindgen]
pub fn create_cc_master_keypair_ttlv_request(
    access_structure: &str,
    tags: Vec<String>,
    sensitive: bool,
    options: JsValue,
) -> Result<JsValue, JsValue> {
    let CreateOptions {
        wrap_key_id: wrapping_key_id,
        activation_date,
        deactivation_date,
        vendor_attributes,
    } = parse_create_options(options)?;
    let vendor_id = get_vendor_id();
    let vendor_id = vendor_id.as_str();
    let wrapping_key_id = none_if_empty(wrapping_key_id);
    let mut request = build_create_covercrypt_master_keypair_request(
        vendor_id,
        access_structure,
        tags,
        sensitive,
        wrapping_key_id.as_ref(),
    )
    .map_err(|e| JsValue::from_str(&format!("Covercrypt master keypair creation failed: {e}")))?;
    apply_key_pair_validity_dates(&mut request, activation_date, deactivation_date)?;
    apply_key_pair_vendor_attributes(&mut request, &vendor_attributes)?;
    to_wasm_ttlv(&request)
}

#[wasm_bindgen]
pub fn create_cc_user_key_ttlv_request(
    master_secret_key_id: &str,
    access_policy: &str,
    tags: Vec<String>,
    sensitive: bool,
    options: JsValue,
) -> Result<JsValue, JsValue> {
    let CreateOptions {
        wrap_key_id: wrapping_key_id,
        activation_date,
        deactivation_date,
        vendor_attributes,
    } = parse_create_options(options)?;
    let vendor_id = get_vendor_id();
    let vendor_id = vendor_id.as_str();
    let wrapping_key_id = none_if_empty(wrapping_key_id);
    let mut request = build_create_covercrypt_usk_request(
        vendor_id,
        access_policy,
        master_secret_key_id,
        tags,
        sensitive,
        wrapping_key_id.as_ref(),
    )
    .map_err(|e| JsValue::from_str(&format!("Covercrypt user key creation failed: {e}")))?;
    apply_validity_dates(&mut request.attributes, activation_date, deactivation_date)?;
    apply_vendor_attributes(&mut request.attributes, &vendor_attributes)?;
    to_wasm_ttlv(&request)
}

#[wasm_bindgen]
pub fn encrypt_cc_ttlv_request(
    key_unique_identifier: &str,
    encryption_policy: String,
    plaintext: Vec<u8>,
    authentication_data: Option<Vec<u8>>,
) -> Result<JsValue, JsValue> {
    let request = encrypt_request(
        key_unique_identifier,
        Some(encryption_policy),
        plaintext,
        None,
        authentication_data,
        Some(CryptographicParameters {
            cryptographic_algorithm: Some(CryptographicAlgorithm::CoverCrypt),
            ..Default::default()
        }),
    )
    .map_err(|e| JsValue::from_str(&format!("Encryption failed: {e}")))?;
    to_wasm_ttlv(&request)
}

#[wasm_bindgen]
pub fn decrypt_cc_ttlv_request(
    key_unique_identifier: &str,
    ciphertext: Vec<u8>,
    authentication_data: Option<Vec<u8>>,
) -> Result<JsValue, JsValue> {
    let request = decrypt_request(
        key_unique_identifier,
        None,
        ciphertext,
        None,
        authentication_data,
        Some(CryptographicParameters {
            cryptographic_algorithm: Some(CryptographicAlgorithm::CoverCrypt),
            ..Default::default()
        }),
    );
    to_wasm_ttlv(&request)
}

// Covercrypt master key edits — `ReKeyKeyPair` requests carrying a Covercrypt action, one
// per `ckms cc` command (`keys rekey`/`prune`, `access-structure add-attribute`/…/
// `add-dimension`). Their response parses with `parse_rekey_keypair_ttlv_response`. A
// qualified attribute is written `"Dimension::name"`; an encryption hint is `Classic`,
// `PostQuantum` or `Hybridized`.

fn cc_rekey_ttlv_request(
    master_secret_key_id: &str,
    action: &CoverCryptRekeyAction,
) -> Result<JsValue, JsValue> {
    let request =
        build_covercrypt_rekey_keypair_request(&get_vendor_id(), master_secret_key_id, action)
            .map_err(|e| JsValue::from_str(&format!("Covercrypt re-key request failed: {e}")))?;
    to_wasm_ttlv(&request)
}

fn cc_encryption_hint(encryption_hint: &str) -> Result<CoverCryptEncryptionHint, JsValue> {
    CoverCryptEncryptionHint::from_str(encryption_hint)
        .map_err(|e| JsValue::from_str(&e.to_string()))
}

/// Renew the master secrets of every right `access_policy` covers — user keys are then
/// refreshed by the server (`ckms cc keys rekey`).
#[wasm_bindgen]
pub fn rekey_cc_access_policy_ttlv_request(
    master_secret_key_id: &str,
    access_policy: String,
) -> Result<JsValue, JsValue> {
    cc_rekey_ttlv_request(
        master_secret_key_id,
        &CoverCryptRekeyAction::RekeyAccessPolicy(access_policy),
    )
}

/// Remove all but the latest master secret of every right `access_policy` covers
/// (`ckms cc keys prune`).
#[wasm_bindgen]
pub fn prune_cc_access_policy_ttlv_request(
    master_secret_key_id: &str,
    access_policy: String,
) -> Result<JsValue, JsValue> {
    cc_rekey_ttlv_request(
        master_secret_key_id,
        &CoverCryptRekeyAction::PruneAccessPolicy(access_policy),
    )
}

/// Add `attribute` (`"Dimension::name"`) to an existing dimension — in a hierarchical one,
/// ranked right above the existing attribute named `after` (`None`: at the very bottom)
/// (`ckms cc access-structure add-attribute`).
#[wasm_bindgen]
pub fn add_cc_attribute_ttlv_request(
    master_secret_key_id: &str,
    attribute: String,
    encryption_hint: &str,
    after: Option<String>,
) -> Result<JsValue, JsValue> {
    cc_rekey_ttlv_request(
        master_secret_key_id,
        &CoverCryptRekeyAction::AddAttribute(vec![(
            attribute,
            cc_encryption_hint(encryption_hint)?,
            none_if_empty(after),
        )]),
    )
}

/// Rename `attribute` (`"Dimension::name"`) to `new_name` (unqualified)
/// (`ckms cc access-structure rename-attribute`).
#[wasm_bindgen]
pub fn rename_cc_attribute_ttlv_request(
    master_secret_key_id: &str,
    attribute: String,
    new_name: String,
) -> Result<JsValue, JsValue> {
    cc_rekey_ttlv_request(
        master_secret_key_id,
        &CoverCryptRekeyAction::RenameAttribute(vec![(attribute, new_name)]),
    )
}

/// Stop encrypting under `attribute` (`"Dimension::name"`) — existing ciphertexts still
/// decrypt (`ckms cc access-structure disable-attribute`).
#[wasm_bindgen]
pub fn disable_cc_attribute_ttlv_request(
    master_secret_key_id: &str,
    attribute: String,
) -> Result<JsValue, JsValue> {
    cc_rekey_ttlv_request(
        master_secret_key_id,
        &CoverCryptRekeyAction::DisableAttribute(vec![attribute]),
    )
}

/// Remove `attribute` (`"Dimension::name"`) from the access structure
/// (`ckms cc access-structure remove-attribute`).
#[wasm_bindgen]
pub fn remove_cc_attribute_ttlv_request(
    master_secret_key_id: &str,
    attribute: String,
) -> Result<JsValue, JsValue> {
    cc_rekey_ttlv_request(
        master_secret_key_id,
        &CoverCryptRekeyAction::DeleteAttribute(vec![attribute]),
    )
}

/// Add a new dimension named `dimension` with `attributes` (unqualified names, lowest first
/// if `hierarchical`), `encryption_hints[i]` being the hint of `attributes[i]` — both must
/// have the same length (`ckms cc access-structure add-dimension`).
#[wasm_bindgen]
pub fn add_cc_dimension_ttlv_request(
    master_secret_key_id: &str,
    dimension: String,
    attributes: Vec<String>,
    encryption_hints: Vec<String>,
    hierarchical: bool,
) -> Result<JsValue, JsValue> {
    if attributes.len() != encryption_hints.len() {
        return Err(JsValue::from_str(&format!(
            "{} attributes but {} encryption hints: one hint per attribute is expected",
            attributes.len(),
            encryption_hints.len()
        )));
    }
    let attributes = attributes
        .into_iter()
        .zip(encryption_hints)
        .map(|(name, hint)| Ok((format!("{dimension}::{name}"), cc_encryption_hint(&hint)?)))
        .collect::<Result<_, JsValue>>()?;
    cc_rekey_ttlv_request(
        master_secret_key_id,
        &if hierarchical {
            CoverCryptRekeyAction::AddHierarchy(dimension, attributes)
        } else {
            CoverCryptRekeyAction::AddAnarchy(dimension, attributes)
        },
    )
}

// Certificate requests
/// Options for [`import_certificate_ttlv_request`]; field names match the former positional parameters.
#[derive(Deserialize, Serialize)]
pub struct ImportCertificateTtlvRequestOptions {
    /// Certificate id.
    #[serde(default, deserialize_with = "undefined_as_default")]
    pub certificate_id: Option<String>,
    /// Input format.
    pub input_format: String,
    /// Private key id.
    #[serde(default, deserialize_with = "undefined_as_default")]
    pub private_key_id: Option<String>,
    /// Public key id.
    #[serde(default, deserialize_with = "undefined_as_default")]
    pub public_key_id: Option<String>,
    /// Issuer certificate id.
    #[serde(default, deserialize_with = "undefined_as_default")]
    pub issuer_certificate_id: Option<String>,
    /// PKCS12 password.
    #[serde(default, deserialize_with = "undefined_as_default")]
    pub pkcs12_password: Option<String>,
    /// Replace existing object.
    #[serde(default, deserialize_with = "undefined_as_default")]
    pub replace_existing: bool,
    /// Tags.
    #[serde(default, deserialize_with = "undefined_as_default")]
    pub tags: Vec<String>,
    /// Key usages.
    #[serde(default, deserialize_with = "undefined_as_default")]
    pub key_usage: Option<Vec<String>>,
}

#[wasm_bindgen]
pub fn import_certificate_ttlv_request(
    certificate_bytes: &[u8],
    options: JsValue,
) -> Result<JsValue, JsValue> {
    let ImportCertificateTtlvRequestOptions {
        certificate_id,
        input_format,
        private_key_id,
        public_key_id,
        issuer_certificate_id,
        pkcs12_password,
        replace_existing,
        tags,
        key_usage,
    } = serde_wasm_bindgen::from_value(options)
        .map_err(|e| JsValue::from_str(&format!("Invalid options: {e}")))?;
    let vendor_id = get_vendor_id();
    let vendor_id = vendor_id.as_str();
    let certificate_id = none_if_empty(certificate_id);
    let private_key_id = none_if_empty(private_key_id);
    let public_key_id = none_if_empty(public_key_id);
    let issuer_certificate_id = none_if_empty(issuer_certificate_id);
    let pkcs12_password = none_if_empty(pkcs12_password);
    let input_format = CertificateInputFormat::from_str(&input_format)
        .map_err(|e| JsValue::from(e.to_string()))?;
    let key_usage: Option<Vec<KeyUsage>> = key_usage.map(|vec| {
        vec.into_iter()
            .filter_map(|s| s.parse::<KeyUsage>().ok()) // Parse and filter out errors
            .collect()
    });
    let attributes =
        prepare_certificate_attributes(&issuer_certificate_id, &private_key_id, &public_key_id);
    let request = match input_format {
        CertificateInputFormat::JsonTtlv => {
            let object: Object = read_object_from_json_ttlv_bytes(certificate_bytes)
                .map_err(|e| JsValue::from(e.to_string()))?;
            import_object_request(
                vendor_id,
                certificate_id,
                object,
                attributes,
                false,
                replace_existing,
                tags,
            )
        }
        CertificateInputFormat::Pem => {
            let certificate = Certificate::from_pem(certificate_bytes)
                .map_err(|e| JsValue::from(e.to_string()))?;
            let object = Object::Certificate(KmipCertificate {
                certificate_type: CertificateType::X509,
                certificate_value: certificate
                    .to_der()
                    .map_err(|e| JsValue::from(e.to_string()))?,
            });
            import_object_request(
                vendor_id,
                certificate_id,
                object,
                attributes,
                false,
                replace_existing,
                tags,
            )
        }
        CertificateInputFormat::Der => {
            let certificate = Certificate::from_der(certificate_bytes)
                .map_err(|e| JsValue::from(e.to_string()))?;
            let object = Object::Certificate(KmipCertificate {
                certificate_type: CertificateType::X509,
                certificate_value: certificate
                    .to_der()
                    .map_err(|e| JsValue::from(e.to_string()))?,
            });
            import_object_request(
                vendor_id,
                certificate_id,
                object,
                attributes,
                false,
                replace_existing,
                tags,
            )
        }
        CertificateInputFormat::Pkcs12 => {
            let cryptographic_usage_mask = key_usage
                .as_deref()
                .and_then(build_usage_mask_from_key_usage);
            let pkcs12_bytes = Zeroizing::from(certificate_bytes.to_vec());
            let private_key = build_private_key_from_der_bytes(KeyFormatType::PKCS12, pkcs12_bytes);
            let mut attributes = private_key.attributes().cloned().unwrap_or_default();
            attributes.set_cryptographic_usage_mask(cryptographic_usage_mask);
            if let Some(password) = &pkcs12_password {
                attributes.set_link(
                    LinkType::PKCS12PasswordLink,
                    LinkedObjectIdentifier::TextString(password.clone()),
                );
            }
            import_object_request(
                vendor_id,
                certificate_id,
                private_key,
                Some(attributes),
                false,
                replace_existing,
                tags,
            )
        }
        CertificateInputFormat::Chain => Err(UtilsError::Default(
            "Chain import not supported from the UI.".to_owned(),
        ))
        .map_err(|e| JsValue::from(e.to_string()))?,
        CertificateInputFormat::CCADB => Err(UtilsError::Default(
            "CCADB import not supported from the UI.".to_owned(),
        ))
        .map_err(|e| JsValue::from(e.to_string()))?,
    }
    .map_err(|e| JsValue::from_str(&format!("Error forging import request: {e}")))?;
    to_wasm_ttlv(&request)
}

#[wasm_bindgen]
pub fn export_certificate_ttlv_request(
    unique_identifier: &str,
    output_format: &str,
    pkcs12_password: Option<String>,
) -> Result<JsValue, JsValue> {
    let pkcs12_password = none_if_empty(pkcs12_password);
    let output_format = CertificateExportFormat::from_str(output_format)
        .map_err(|e| JsValue::from(e.to_string()))?;
    let (key_format_type, wrapping_key_id) =
        prepare_certificate_export_elements(&output_format, pkcs12_password);
    let request = export_request(
        unique_identifier,
        false,
        wrapping_key_id.as_deref(),
        Some(key_format_type),
        false,
        None,
    );
    to_wasm_ttlv(&request)
}

#[wasm_bindgen]
pub fn parse_export_certificate_ttlv_response(
    response: &str,
    output_format: &str,
) -> Result<JsValue, JsValue> {
    // let response = parse_ttlv_response::<ExportResponse>(response)?;
    let output_format = CertificateExportFormat::from_str(output_format)
        .map_err(|e| JsValue::from(e.to_string()))?;
    let ttlv: TTLV = serde_json::from_str(response).map_err(|e| JsValue::from(e.to_string()))?;
    let response: ExportResponse = from_ttlv(&ttlv).map_err(|e| JsValue::from(e.to_string()))?;
    let object = response.object;
    let object_type = response.object_type;
    match &object {
        Object::Certificate(KmipCertificate {
            certificate_value, ..
        }) => {
            let data = match output_format {
                CertificateExportFormat::JsonTtlv => {
                    let mut ttlv = to_ttlv(&object).map_err(|e| JsValue::from(e.to_string()))?;
                    ttlv.tag = tag_from_object(&object).into();
                    let bytes = serde_json::to_vec::<TTLV>(&ttlv)
                        .map_err(|e| JsValue::from_str(&format!("{e}")))?;
                    JsValue::from(Uint8Array::from(bytes.as_slice()))
                }
                CertificateExportFormat::Pem => {
                    // save the pem to a file
                    let pem = x509_cert::der::pem::encode_string(
                        "CERTIFICATE",
                        x509_cert::der::pem::LineEnding::CRLF,
                        certificate_value,
                    )
                    .map_err(|e| JsValue::from(e.to_string()))?;
                    JsValue::from(Uint8Array::from(pem.as_bytes()))
                }
                CertificateExportFormat::Pkcs12 => {
                    // PKCS12 is exported as a private key object
                    Err(UtilsError::Default(
                        "PKCS12: invalid object returned by the server.".to_owned(),
                    ))
                    .map_err(|e| JsValue::from(e.to_string()))?
                }
                #[cfg(feature = "non-fips")]
                CertificateExportFormat::Pkcs12Legacy => {
                    // PKCS12 is exported as a private key object
                    Err(UtilsError::Default(
                        "PKCS12: invalid object returned by the server.".to_owned(),
                    ))
                    .map_err(|e| JsValue::from(e.to_string()))?
                }
                CertificateExportFormat::Pkcs7 => {
                    // save the pem to a file
                    let pem = x509_cert::der::pem::encode_string(
                        "PKCS7",
                        x509_cert::der::pem::LineEnding::CRLF,
                        certificate_value,
                    )
                    .map_err(|e| JsValue::from(e.to_string()))?;
                    JsValue::from(Uint8Array::from(pem.as_bytes()))
                }
            };
            Ok(data)
        }
        // PKCS12 is exported as a private key object
        Object::PrivateKey(PrivateKey { key_block }) => {
            let p12_bytes = key_block
                .pkcs_der_bytes()
                .map_err(|e| JsValue::from(e.to_string()))?
                .to_vec();
            Ok(JsValue::from(Uint8Array::from(p12_bytes.as_slice())))
        }
        _ => Err(UtilsError::Default(format!(
            "The object is not a certificate but a {object_type}"
        )))
        .map_err(|e| JsValue::from(e.to_string()))?,
    }
}

// Validate request
#[wasm_bindgen]
pub fn validate_certificate_ttlv_request(
    unique_identifier: Option<String>,
    validity_time: Option<String>,
) -> Result<JsValue, JsValue> {
    let unique_identifier = none_if_empty(unique_identifier);
    let validity_time = none_if_empty(validity_time);
    let unique_identifier = unique_identifier.map(|id| vec![UniqueIdentifier::TextString(id)]);
    let request = Validate {
        certificate: None,
        unique_identifier,
        validity_time,
    };
    to_wasm_ttlv(&request)
}

wasm_response_parser!(parse_validate_ttlv_response, ValidateResponse);

#[wasm_bindgen]
pub fn encrypt_certificate_ttlv_request(
    unique_identifier: &str,
    plaintext: Vec<u8>,
    authentication_data: Option<Vec<u8>>,
    encryption_algorithm: &str,
) -> Result<JsValue, JsValue> {
    let encryption_algorithm: RsaEncryptionAlgorithm =
        RsaEncryptionAlgorithm::from_str(encryption_algorithm)
            .map_err(|e| JsValue::from(e.to_string()))?;
    let cryptographic_parameters = encryption_algorithm.to_cryptographic_parameters(HashFn::Sha256);
    let request = encrypt_request(
        unique_identifier,
        None,
        plaintext,
        None,
        authentication_data,
        Some(cryptographic_parameters),
    )
    .map_err(|e| JsValue::from_str(&format!("Encryption failed: {e}")))?;
    to_wasm_ttlv(&request)
}

#[wasm_bindgen]
pub fn decrypt_certificate_ttlv_request(
    unique_identifier: &str,
    ciphertext: Vec<u8>,
    authentication_data: Option<Vec<u8>>,
    encryption_algorithm: &str,
) -> Result<JsValue, JsValue> {
    let encryption_algorithm: RsaEncryptionAlgorithm =
        RsaEncryptionAlgorithm::from_str(encryption_algorithm)
            .map_err(|e| JsValue::from(e.to_string()))?;
    let cryptographic_parameters = encryption_algorithm.to_cryptographic_parameters(HashFn::Sha256);
    let request = decrypt_request(
        unique_identifier,
        None,
        ciphertext,
        None,
        authentication_data,
        Some(cryptographic_parameters),
    );
    to_wasm_ttlv(&request)
}

// Certify request

/// Options for [`certify_ttlv_request`]; field names match the former positional parameters.
#[derive(Deserialize, Serialize)]
pub struct CertifyTtlvRequestOptions {
    /// Certificate id.
    #[serde(default, deserialize_with = "undefined_as_default")]
    pub certificate_id: Option<String>,
    /// CSR format.
    #[serde(default, deserialize_with = "undefined_as_default")]
    pub certificate_signing_request_format: Option<String>,
    /// Public key to certify.
    #[serde(default, deserialize_with = "undefined_as_default")]
    pub public_key_id_to_certify: Option<String>,
    /// Certificate to re-certify.
    #[serde(default, deserialize_with = "undefined_as_default")]
    pub certificate_id_to_re_certify: Option<String>,
    /// Generate a key pair.
    #[serde(default, deserialize_with = "undefined_as_default")]
    pub generate_key_pair: bool,
    /// Subject name.
    #[serde(default, deserialize_with = "undefined_as_default")]
    pub subject_name: Option<String>,
    /// Key algorithm.
    #[serde(default, deserialize_with = "undefined_as_default")]
    pub algorithm: Option<String>,
    /// Issuer private key id.
    #[serde(default, deserialize_with = "undefined_as_default")]
    pub issuer_private_key_id: Option<String>,
    /// Issuer certificate id.
    #[serde(default, deserialize_with = "undefined_as_default")]
    pub issuer_certificate_id: Option<String>,
    /// Validity in days.
    #[serde(default, deserialize_with = "lenient_number")]
    pub number_of_days: usize,
    /// Tags.
    #[serde(default, deserialize_with = "undefined_as_default")]
    pub tags: Vec<String>,
}

#[wasm_bindgen]
pub fn certify_ttlv_request(
    certificate_signing_request: Option<Vec<u8>>,
    certificate_extensions: Option<Vec<u8>>,
    options: JsValue,
) -> Result<JsValue, JsValue> {
    let CertifyTtlvRequestOptions {
        certificate_id,
        certificate_signing_request_format,
        public_key_id_to_certify,
        certificate_id_to_re_certify,
        generate_key_pair,
        subject_name,
        algorithm,
        issuer_private_key_id,
        issuer_certificate_id,
        number_of_days,
        tags,
    } = serde_wasm_bindgen::from_value(options)
        .map_err(|e| JsValue::from_str(&format!("Invalid options: {e}")))?;
    let vendor_id = get_vendor_id();
    let vendor_id = vendor_id.as_str();
    let certificate_id = none_if_empty(certificate_id);
    let certificate_signing_request_format = none_if_empty(certificate_signing_request_format);
    let public_key_id_to_certify = none_if_empty(public_key_id_to_certify);
    let certificate_id_to_re_certify = none_if_empty(certificate_id_to_re_certify);
    let subject_name = none_if_empty(subject_name);
    let algorithm = none_if_empty(algorithm);
    let issuer_private_key_id = none_if_empty(issuer_private_key_id);
    let issuer_certificate_id = none_if_empty(issuer_certificate_id);
    let algorithm = Algorithm::from_str(&algorithm.unwrap_or_else(|| "rsa4096".to_owned()))
        .map_err(|e| JsValue::from(e.to_string()))?;
    let source = if let Some(request) = certificate_signing_request {
        CertificationSource::Csr {
            request,
            format: certificate_signing_request_format,
        }
    } else if let Some(id) = public_key_id_to_certify {
        CertificationSource::PublicKey {
            id,
            subject_name: subject_name.ok_or_else(|| {
                JsValue::from("subject name is required when certifying a public key")
            })?,
        }
    } else if let Some(certificate_id) = certificate_id_to_re_certify {
        CertificationSource::ReCertify { certificate_id }
    } else if generate_key_pair {
        CertificationSource::GenerateKeyPair {
            subject_name: subject_name.ok_or_else(|| {
                JsValue::from("subject name is required when generating a keypair")
            })?,
            algorithm,
        }
    } else {
        return Err(JsValue::from(
            "Supply a certificate signing request, a public key id or an existing certificate id \
             or request a keypair to be generated",
        ));
    };
    let request = build_certify_request(
        vendor_id,
        &CertifyRequestParams {
            certificate_id,
            source,
            issuer_private_key_id,
            issuer_certificate_id,
            number_of_days,
            certificate_extensions,
            tags,
        },
    )
    .map_err(|e| JsValue::from(e.to_string()))?;
    to_wasm_ttlv(&request)
}

wasm_response_parser!(parse_certify_ttlv_response, CertifyResponse);

/// Build a KMIP `ReCertify` TTLV request.
///
/// Unlike `certify_ttlv_request` with an existing certificate UID (which
/// replaces in-place), this sends the dedicated KMIP `ReCertify` operation
/// that creates a **new certificate** with a fresh UID and links the old and
/// new certificates via `ReplacedObjectLink` / `ReplacementObjectLink`.
#[wasm_bindgen]
pub fn re_certify_ttlv_request(
    certificate_id_to_re_certify: &str,
    issuer_private_key_id: Option<String>,
    issuer_certificate_id: Option<String>,
    number_of_days: usize,
    tags: Vec<String>,
) -> Result<JsValue, JsValue> {
    let vendor_id = get_vendor_id();
    let vendor_id = vendor_id.as_str();
    let issuer_private_key_id = none_if_empty(issuer_private_key_id);
    let issuer_certificate_id = none_if_empty(issuer_certificate_id);
    let request = build_re_certify_request(
        vendor_id,
        certificate_id_to_re_certify,
        &issuer_private_key_id,
        &issuer_certificate_id,
        number_of_days,
        tags,
    )
    .map_err(|e| JsValue::from(e.to_string()))?;
    to_wasm_ttlv(&request)
}

wasm_response_parser!(parse_re_certify_ttlv_response, ReCertifyResponse);

// Attributes request

/// Returns the canonical list of attribute key strings used to enrich KMIP Locate results.
///
/// Sourced from [`cosmian_kms_client_utils::attributes_utils::LOCATE_ENRICH_ATTRIBUTE_KEYS`] —
/// single source of truth defined next to `parse_selected_attributes_flatten`.
#[wasm_bindgen]
pub fn get_locate_enrich_attribute_keys() -> Result<JsValue, JsValue> {
    serde_wasm_bindgen::to_value(LOCATE_ENRICH_ATTRIBUTE_KEYS)
        .map_err(|e| JsValue::from(e.to_string()))
}

#[wasm_bindgen]
pub fn get_attributes_ttlv_request(unique_identifier: String) -> Result<JsValue, JsValue> {
    let unique_identifier = UniqueIdentifier::TextString(unique_identifier);
    let request = GetAttributes {
        unique_identifier: Some(unique_identifier),
        attribute_reference: None,
    };
    to_wasm_ttlv(&request)
}

/// Same as `get_attributes_ttlv_request`, but can force requesting tags.
///
/// Some callers (notably UI/WASM) rely on tags being returned, but the server may not include
/// `Tag::Tag` unless explicitly requested.
#[wasm_bindgen]
pub fn get_attributes_ttlv_request_with_options(
    unique_identifier: String,
    force_tags: bool,
) -> Result<JsValue, JsValue> {
    let unique_identifier = UniqueIdentifier::TextString(unique_identifier);

    let attribute_reference = if force_tags {
        Some(vec![AttributeReference::Standard(Tag::Tag)])
    } else {
        None
    };

    let request = GetAttributes {
        unique_identifier: Some(unique_identifier),
        attribute_reference,
    };

    to_wasm_ttlv(&request)
}

#[wasm_bindgen]
pub fn parse_get_attributes_ttlv_response(
    response: &str,
    selected_attributes: Vec<String>,
) -> Result<JsValue, JsValue> {
    let ttlv: TTLV = serde_json::from_str(response).map_err(|e| JsValue::from(e.to_string()))?;
    let GetAttributesResponse {
        unique_identifier: _,
        attributes,
    } = from_ttlv(&ttlv).map_err(|e| JsValue::from(e.to_string()))?;
    let results =
        parse_selected_attributes_flatten(&get_vendor_id(), &attributes, selected_attributes)
            .map_err(|e| JsValue::from(e.to_string()))?;
    Ok(serde_wasm_bindgen::to_value(&results)?)
}

#[wasm_bindgen]
pub fn set_attribute_ttlv_request(
    unique_identifier: String,
    attribute_name: &str,
    attribute_value: String,
) -> Result<JsValue, JsValue> {
    let unique_identifier = UniqueIdentifier::TextString(unique_identifier);
    let attribute = build_selected_attribute(attribute_name, attribute_value)
        .map_err(|e| JsValue::from(e.to_string()))?;
    let request = SetAttribute {
        unique_identifier: Some(unique_identifier),
        new_attribute: attribute,
    };
    to_wasm_ttlv(&request)
}

wasm_response_parser!(parse_set_attribute_ttlv_response, SetAttributeResponse);

/// Build a KMIP `SetAttribute` TTLV request that sets a vendor attribute on an object.
///
/// Vendor attributes carry custom key-value metadata (e.g. `x-cosmian-crypto-officer-ceremony`).
/// This binding uses the Rust KMIP type system directly — avoiding the raw-TTLV-JSON pitfall
/// where `VendorAttribute.AttributeValue` must be hex-encoded bytes.
///
/// # Arguments
/// * `unique_identifier` — The UID of the object to update.
/// * `vendor_id` — The vendor identification string (e.g. `"cosmian"`).
/// * `attr_name` — The vendor attribute name (e.g. `"x-cosmian-crypto-officer-ceremony"`).
/// * `attr_type` — The value type, one of the `ckms` types: `text`, `integer`, `long-integer`,
///   `big-integer`, `bytes` (hex), `boolean`, `date-time` (Unix seconds), `interval` or
///   `date-time-extended`. Locate matches on the type, so it must be the one to search with.
/// * `attr_value` — The value, in the format of `attr_type`.
#[wasm_bindgen]
pub fn set_vendor_attribute_ttlv_request(
    unique_identifier: String,
    vendor_id: &str,
    attr_name: &str,
    attr_type: &str,
    attr_value: &str,
) -> Result<JsValue, JsValue> {
    let attr = Attribute::VendorAttribute(VendorAttribute {
        vendor_identification: vendor_id.to_owned(),
        attribute_name: attr_name.to_owned(),
        attribute_value: parse_vendor_attribute_value(attr_type, attr_value)
            .map_err(JsValue::from)?,
    });
    let request = SetAttribute {
        unique_identifier: Some(UniqueIdentifier::TextString(unique_identifier)),
        new_attribute: attr,
    };
    to_wasm_ttlv(&request)
}

/// Build a `SetAttribute` request that sets one custom attribute given as
/// `VENDOR:NAME=[TYPE:]VALUE`, the syntax of `ckms --vendor-attribute`.
#[wasm_bindgen]
pub fn set_vendor_attribute_spec_ttlv_request(
    unique_identifier: String,
    vendor_attribute: &str,
) -> Result<JsValue, JsValue> {
    let request = SetAttribute {
        unique_identifier: Some(UniqueIdentifier::TextString(unique_identifier)),
        new_attribute: Attribute::VendorAttribute(
            parse_vendor_attribute(vendor_attribute).map_err(JsValue::from)?,
        ),
    };
    to_wasm_ttlv(&request)
}

#[wasm_bindgen]
pub fn modify_attribute_ttlv_request(
    unique_identifier: String,
    attribute_name: &str,
    attribute_value: String,
) -> Result<JsValue, JsValue> {
    let unique_identifier = UniqueIdentifier::TextString(unique_identifier);
    let attribute = build_selected_attribute(attribute_name, attribute_value)
        .map_err(|e| JsValue::from(e.to_string()))?;
    let request = ModifyAttribute {
        current_attribute: None,
        unique_identifier: Some(unique_identifier),
        new_attribute: attribute,
    };
    to_wasm_ttlv(&request)
}

wasm_response_parser!(
    parse_modify_attribute_ttlv_response,
    ModifyAttributeResponse
);

#[wasm_bindgen]
pub fn delete_attribute_ttlv_request(
    unique_identifier: String,
    attribute_name: &str,
) -> Result<JsValue, JsValue> {
    let unique_identifier = UniqueIdentifier::TextString(unique_identifier);
    let request = match attribute_name {
        "public_key_id"
        | "private_key_id"
        | "certificate_id"
        | "pkcs12_certificate_id"
        | "pkcs12_password_certificate"
        | "parent_id"
        | "child_id"
        | "rotate_name" => {
            let attribute = build_selected_attribute(attribute_name, String::new())
                .map_err(|e| JsValue::from(e.to_string()))?;
            DeleteAttribute {
                unique_identifier: Some(unique_identifier),
                current_attribute: Some(attribute),
                attribute_references: None,
            }
        }
        "rotate_interval" | "rotate_offset" => {
            let attribute = build_selected_attribute(attribute_name, "0".to_owned())
                .map_err(|e| JsValue::from(e.to_string()))?;
            DeleteAttribute {
                unique_identifier: Some(unique_identifier),
                current_attribute: Some(attribute),
                attribute_references: None,
            }
        }
        _ => {
            let attribute_tag =
                Tag::from_str(attribute_name).map_err(|e| JsValue::from(e.to_string()))?;
            let attribute_reference = AttributeReference::Standard(attribute_tag);
            let references = vec![attribute_reference];
            DeleteAttribute {
                unique_identifier: Some(unique_identifier),
                current_attribute: None,
                attribute_references: Some(references),
            }
        }
    };
    to_wasm_ttlv(&request)
}

wasm_response_parser!(
    parse_delete_attribute_ttlv_response,
    DeleteAttributeResponse
);

/// Returns the list of hash algorithms supported by the server.
#[wasm_bindgen]
pub fn get_hash_algorithms() -> Result<JsValue, JsValue> {
    let algorithms: Vec<AlgoOption> = vec![
        AlgoOption {
            value: "SHA256".to_owned(),
            label: "SHA-256".to_owned(),
        },
        AlgoOption {
            value: "SHA384".to_owned(),
            label: "SHA-384".to_owned(),
        },
        AlgoOption {
            value: "SHA512".to_owned(),
            label: "SHA-512".to_owned(),
        },
        AlgoOption {
            value: "SHA3224".to_owned(),
            label: "SHA3-224".to_owned(),
        },
        AlgoOption {
            value: "SHA3256".to_owned(),
            label: "SHA3-256".to_owned(),
        },
        AlgoOption {
            value: "SHA3384".to_owned(),
            label: "SHA3-384".to_owned(),
        },
        AlgoOption {
            value: "SHA3512".to_owned(),
            label: "SHA3-512".to_owned(),
        },
    ];
    serde_wasm_bindgen::to_value(&algorithms).map_err(|e| JsValue::from(e.to_string()))
}

/// Build a KMIP Hash TTLV request.
///
/// `hashing_algorithm` must be one of: `SHA256`, `SHA384`, `SHA512`,
/// `SHA3224`, `SHA3256`, `SHA3384`, `SHA3512`.
#[wasm_bindgen]
pub fn hash_ttlv_request(data: &[u8], hashing_algorithm: &str) -> Result<JsValue, JsValue> {
    let algorithm = match hashing_algorithm {
        "SHA256" => HashingAlgorithm::SHA256,
        "SHA384" => HashingAlgorithm::SHA384,
        "SHA512" => HashingAlgorithm::SHA512,
        "SHA3224" => HashingAlgorithm::SHA3224,
        "SHA3256" => HashingAlgorithm::SHA3256,
        "SHA3384" => HashingAlgorithm::SHA3384,
        "SHA3512" => HashingAlgorithm::SHA3512,
        _ => {
            return Err(JsValue::from(format!(
                "Unsupported hashing algorithm: {hashing_algorithm}"
            )));
        }
    };
    let request = Hash {
        cryptographic_parameters: CryptographicParameters {
            hashing_algorithm: Some(algorithm),
            ..CryptographicParameters::default()
        },
        data: Some(data.to_vec()),
        ..Default::default()
    };
    to_wasm_ttlv(&request)
}

wasm_response_parser!(parse_hash_ttlv_response, HashResponse);

/// MAC flavours the KMS supports, as `(value, label)`.
const MAC_TYPES: [(&str, &str); 3] = [
    ("HMAC", "HMAC"),
    ("AES-CMAC", "AES-CMAC"),
    ("AES-GMAC", "AES-GMAC"),
];

/// HMAC hash functions, as `(value, label, algorithm)`; the single source of the list and of the parsing.
const MAC_HASHES: [(&str, &str, HashingAlgorithm); 9] = [
    ("SHA1", "SHA-1", HashingAlgorithm::SHA1),
    ("SHA224", "SHA-224", HashingAlgorithm::SHA224),
    ("SHA256", "SHA-256", HashingAlgorithm::SHA256),
    ("SHA384", "SHA-384", HashingAlgorithm::SHA384),
    ("SHA512", "SHA-512", HashingAlgorithm::SHA512),
    ("SHA3224", "SHA3-224", HashingAlgorithm::SHA3224),
    ("SHA3256", "SHA3-256", HashingAlgorithm::SHA3256),
    ("SHA3384", "SHA3-384", HashingAlgorithm::SHA3384),
    ("SHA3512", "SHA3-512", HashingAlgorithm::SHA3512),
];

/// Returns the MAC types (`HMAC`, `AES-CMAC`, `AES-GMAC`) as `{ value, label }` options.
#[wasm_bindgen]
pub fn get_mac_types() -> Result<JsValue, JsValue> {
    let options: Vec<AlgoOption> = MAC_TYPES
        .iter()
        .map(|&(value, label)| AlgoOption {
            value: value.to_owned(),
            label: label.to_owned(),
        })
        .collect();
    serde_wasm_bindgen::to_value(&options).map_err(|e| JsValue::from(e.to_string()))
}

/// Returns the HMAC hashing algorithms as `{ value, label }` options.
#[wasm_bindgen]
pub fn get_mac_hashing_algorithms() -> Result<JsValue, JsValue> {
    let options: Vec<AlgoOption> = MAC_HASHES
        .iter()
        .map(|&(value, label, _)| AlgoOption {
            value: value.to_owned(),
            label: label.to_owned(),
        })
        .collect();
    serde_wasm_bindgen::to_value(&options).map_err(|e| JsValue::from(e.to_string()))
}

/// HMAC selects the hash; AES-CMAC and AES-GMAC select the AES block cipher mode and take no hash.
fn mac_cryptographic_parameters(
    mac_type: &str,
    hashing_algorithm: Option<String>,
) -> Result<CryptographicParameters, JsValue> {
    let aes_mode = |mode| CryptographicParameters {
        block_cipher_mode: Some(mode),
        cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
        ..CryptographicParameters::default()
    };
    match mac_type {
        "HMAC" => {
            let name = hashing_algorithm
                .ok_or_else(|| JsValue::from("HMAC requires a hashing algorithm"))?;
            let hash = MAC_HASHES
                .iter()
                .find(|&&(value, _, _)| value == name.as_str())
                .map(|&(_, _, hash)| hash)
                .ok_or_else(|| {
                    JsValue::from(format!("Unsupported HMAC hashing algorithm: {name}"))
                })?;
            Ok(CryptographicParameters {
                hashing_algorithm: Some(hash),
                ..CryptographicParameters::default()
            })
        }
        "AES-CMAC" => Ok(aes_mode(BlockCipherMode::CMAC)),
        "AES-GMAC" => Ok(aes_mode(BlockCipherMode::GCM)),
        other => Err(JsValue::from(format!("Unsupported MAC type: {other}"))),
    }
}

/// Build a KMIP `MAC` TTLV request (single part).
///
/// `mac_type` is one of [`get_mac_types`]; `hashing_algorithm` one of
/// [`get_mac_hashing_algorithms`], required by `HMAC` and omitted (`undefined`) for AES MACs.
#[wasm_bindgen]
pub fn mac_ttlv_request(
    unique_identifier: &str,
    data: &[u8],
    mac_type: &str,
    hashing_algorithm: Option<String>,
) -> Result<JsValue, JsValue> {
    let request = MAC {
        unique_identifier: Some(UniqueIdentifier::TextString(unique_identifier.to_owned())),
        cryptographic_parameters: Some(mac_cryptographic_parameters(mac_type, hashing_algorithm)?),
        data: Some(data.to_vec()),
        ..MAC::default()
    };
    to_wasm_ttlv(&request)
}

/// Build a KMIP `MACVerify` TTLV request (single part); `mac_data` is the MAC to check
/// (for AES-GMAC, the IV followed by the tag).
#[wasm_bindgen]
pub fn mac_verify_ttlv_request(
    unique_identifier: &str,
    data: &[u8],
    mac_data: &[u8],
    mac_type: &str,
    hashing_algorithm: Option<String>,
) -> Result<JsValue, JsValue> {
    let request = MACVerify {
        unique_identifier: UniqueIdentifier::TextString(unique_identifier.to_owned()),
        cryptographic_parameters: Some(mac_cryptographic_parameters(mac_type, hashing_algorithm)?),
        data: data.to_vec(),
        mac_data: mac_data.to_vec(),
        correlation_value: None,
        init_indicator: None,
        final_indicator: None,
    };
    to_wasm_ttlv(&request)
}

/// Options for [`derive_key_ttlv_request`]; field names match the former positional parameters.
#[derive(Deserialize, Serialize)]
pub struct DeriveKeyTtlvRequestOptions {
    /// Unique identifier of the base key.
    pub base_key_id: String,
    /// `PBKDF2`, `HKDF`, `NIST800-108-C`, `NIST800-108-F`, `NIST800-108-DPI`, `ENCRYPT` or
    /// `AWS-SIGV4` (case-insensitive, `_` may replace `-`).
    pub derivation_method: String,
    /// PBKDF2 iteration count.
    #[serde(default, deserialize_with = "lenient_number")]
    pub iteration_count: i32,
    /// Hashing algorithm, e.g. `SHA256` (the default): PBKDF2, HKDF and the HMAC PRF of the
    /// NIST800-108 methods.
    #[serde(default, deserialize_with = "undefined_as_default")]
    pub hashing_algorithm: Option<String>,
    /// Output key algorithm, e.g. `aes`.
    pub symmetric_algorithm: String,
    /// Output key length in bits.
    #[serde(default, deserialize_with = "lenient_number")]
    pub cryptographic_length: usize,
    /// Optional unique identifier for the derived key.
    #[serde(default, deserialize_with = "undefined_as_default")]
    pub derived_key_id: Option<String>,
    /// NIST800-108 methods: CMAC-AES as the PRF (AES base key) instead of HMAC.
    #[serde(default, deserialize_with = "undefined_as_default")]
    pub cmac: bool,
    /// `ENCRYPT` only (required): the AES block cipher mode, `cbc` or `ecb`.
    #[serde(default, deserialize_with = "undefined_as_default")]
    pub block_cipher_mode: Option<String>,
    /// The KMIP Derivation Data bytes: the HKDF info (empty when absent), the NIST800-108
    /// `Label || 0x00 || Context`, the `ENCRYPT` plaintext or the `AWS-SIGV4`
    /// `Date/Region/Service`.
    #[serde(default, deserialize_with = "undefined_as_default")]
    pub derivation_data: Option<Vec<u8>>,
    /// HSM `NIST800-108-C` only: the operator counter (0 to 4294967295).
    #[serde(default, deserialize_with = "undefined_as_default")]
    pub counter: Option<u32>,
    /// HSM `NIST800-108-C` only: the label, UTF-8, at most 64 bytes, no NUL byte.
    #[serde(default, deserialize_with = "undefined_as_default")]
    pub label: Option<String>,
    /// HSM `NIST800-108-C` only: the distribution key that wraps the derived key.
    #[serde(default, deserialize_with = "undefined_as_default")]
    pub wrapping_key_id: Option<String>,
}

/// Build a KMIP `DeriveKey` TTLV request.
///
/// Derives a new symmetric key from an existing key or secret data object.
///
/// - `salt`: salt bytes, required (may be empty) by PBKDF2 and HKDF, ignored by the other methods.
/// - `initialization_vector`: optional IV bytes: PBKDF2, `K(0)` of NIST800-108-F (empty or the
///   PRF output length) and the IV of ENCRYPT in CBC mode (zero when absent).
/// - `options`: [`DeriveKeyTtlvRequestOptions`].
///
/// As in `ckms derive-key`, NIST800-108-C derives inside an HSM (HSM distribution: `counter`
/// and `wrapping_key_id` required, everything else but the length, algorithm and derived key
/// id ignored) when the base key id starts with `hsm::` or a `counter`, `label` or
/// `wrapping_key_id` is given; otherwise the KMS derives in software from the derivation data.
#[wasm_bindgen]
pub fn derive_key_ttlv_request(
    salt: &[u8],
    initialization_vector: Option<Vec<u8>>,
    options: JsValue,
) -> Result<JsValue, JsValue> {
    let DeriveKeyTtlvRequestOptions {
        base_key_id,
        derivation_method,
        iteration_count,
        hashing_algorithm,
        symmetric_algorithm,
        cryptographic_length,
        derived_key_id,
        cmac,
        block_cipher_mode,
        derivation_data,
        counter,
        label,
        wrapping_key_id,
    } = serde_wasm_bindgen::from_value(options)
        .map_err(|e| JsValue::from_str(&format!("Invalid options: {e}")))?;
    let derivation_data = derivation_data.map(Zeroizing::new);
    // An empty IV is no IV: ENCRYPT in CBC mode then uses the zero IV.
    let initialization_vector = initialization_vector.unwrap_or_default();
    let derived_key_id = none_if_empty(derived_key_id);
    let label = none_if_empty(label);
    let wrapping_key_id = none_if_empty(wrapping_key_id);
    let method = parse_derivation_method(&derivation_method)
        .map_err(|e| JsValue::from_str(&e.to_string()))?;
    let algorithm = SymmetricAlgorithm::from_str(&symmetric_algorithm)
        .map_err(|e| JsValue::from_str(&format!("Invalid symmetric algorithm: {e}")))?;
    let hsm_distribution = base_key_id.starts_with("hsm::")
        || counter.is_some()
        || label.is_some()
        || wrapping_key_id.is_some();
    let request = if method == DerivationMethod::NIST800_108C && hsm_distribution {
        let counter =
            counter.ok_or_else(|| JsValue::from_str("counter is required with NIST800-108-C"))?;
        let wrapping_key_id = wrapping_key_id
            .ok_or_else(|| JsValue::from_str("wrapping_key_id is required with NIST800-108-C"))?;
        nist800_108c_derive_key_request(
            get_vendor_id().as_str(),
            &Nist800108cDerivation {
                base_key_id: &base_key_id,
                counter,
                label: label.as_deref().unwrap_or_default(),
                wrapping_key_id: &wrapping_key_id,
                length_in_bits: cryptographic_length,
                algorithm,
                derived_key_id: derived_key_id.as_deref(),
            },
        )
    } else {
        let hashing_algorithm = hashing_algorithm.unwrap_or_else(|| "SHA256".to_owned());
        let hashing_algorithm = MAC_HASHES
            .iter()
            .find(|&&(value, _, _)| value.eq_ignore_ascii_case(&hashing_algorithm))
            .map(|&(_, _, hash)| hash)
            .ok_or_else(|| {
                JsValue::from_str(&format!(
                    "Unsupported hashing algorithm: {hashing_algorithm}"
                ))
            })?;
        let block_cipher_mode = block_cipher_mode
            .filter(|mode| !mode.is_empty())
            .map(|mode| DerivationBlockCipherMode::from_str(&mode.to_lowercase()))
            .transpose()
            .map_err(|e| JsValue::from_str(&format!("Invalid block cipher mode: {e}")))?;
        derive_key_request(&KeyDerivation {
            base_key_id: &base_key_id,
            method,
            salt: Some(salt),
            iteration_count,
            hashing_algorithm,
            cmac_prf: cmac,
            block_cipher_mode,
            initialization_vector: (!initialization_vector.is_empty())
                .then_some(initialization_vector.as_slice()),
            derivation_data: derivation_data.as_deref().map(Vec::as_slice),
            length_in_bits: cryptographic_length,
            algorithm,
            derived_key_id: derived_key_id.as_deref(),
        })
    }
    .map_err(|e| JsValue::from_str(&e.to_string()))?;
    to_wasm_ttlv(&request)
}

wasm_response_parser!(parse_derive_key_ttlv_response, DeriveKeyResponse);

/// Build a KMIP `DeriveKey` TTLV request for asymmetric (X25519 ECDH) key agreement.
///
/// Derives a shared secret from a local X25519 private key and a peer's X25519
/// public key. The result is always persisted as a `SecretData` object of 256
/// bits (32 bytes); it is not usable directly as a symmetric key and should be
/// expanded (e.g. via HKDF) before use.
///
/// - `private_key_id`: unique identifier of the local X25519 private key.
/// - `peer_public_key_id`: unique identifier of the peer's X25519 public key.
/// - `derived_key_id`: optional unique identifier for the newly derived secret data.
#[wasm_bindgen]
pub fn derive_key_asymmetric_ttlv_request(
    private_key_id: &str,
    peer_public_key_id: &str,
    derived_key_id: Option<String>,
) -> Result<JsValue, JsValue> {
    let derived_key_id = none_if_empty(derived_key_id);

    let attributes = Attributes {
        object_type: Some(ObjectType::SecretData),
        unique_identifier: derived_key_id.map(UniqueIdentifier::TextString),
        ..Attributes::default()
    };

    let request = DeriveKey::new_asymmetric(
        UniqueIdentifier::TextString(private_key_id.to_owned()),
        UniqueIdentifier::TextString(peer_public_key_id.to_owned()),
        DerivationParameters::default(),
        attributes,
    );

    to_wasm_ttlv(&request)
}

wasm_response_parser!(parse_derive_key_asymmetric_ttlv_response, DeriveKeyResponse);

// ── ReKey (symmetric key rotation) ───────────────────────────────────────────

/// Build a KMIP `ReKey` TTLV request for a symmetric key.
#[wasm_bindgen]
pub fn rekey_ttlv_request(unique_identifier: String) -> Result<JsValue, JsValue> {
    let request = ReKey {
        unique_identifier: Some(UniqueIdentifier::TextString(unique_identifier)),
        ..ReKey::default()
    };
    to_wasm_ttlv(&request)
}

wasm_response_parser!(parse_rekey_ttlv_response, ReKeyResponse);

// ── ReKey Key Pair (asymmetric key rotation) ─────────────────────────────────

/// Build a KMIP `ReKeyKeyPair` TTLV request for an asymmetric key pair.
#[wasm_bindgen]
pub fn rekey_keypair_ttlv_request(
    private_key_unique_identifier: String,
) -> Result<JsValue, JsValue> {
    let request = ReKeyKeyPair {
        private_key_unique_identifier: Some(UniqueIdentifier::TextString(
            private_key_unique_identifier,
        )),
        ..ReKeyKeyPair::default()
    };
    to_wasm_ttlv(&request)
}

wasm_response_parser!(parse_rekey_keypair_ttlv_response, ReKeyKeyPairResponse);

// ── Rotation policy helpers ──────────────────────────────────────────────────

/// Build a KMIP `SetAttribute` TTLV request to set `RotateInterval` on a key.
#[wasm_bindgen]
pub fn set_rotate_interval_ttlv_request(
    unique_identifier: String,
    interval_secs: i64,
) -> Result<JsValue, JsValue> {
    let request = SetAttribute {
        unique_identifier: Some(UniqueIdentifier::TextString(unique_identifier)),
        new_attribute: Attribute::RotateInterval(interval_secs),
    };
    to_wasm_ttlv(&request)
}

/// Build a KMIP `SetAttribute` TTLV request to set `RotateOffset` on a key.
#[wasm_bindgen]
pub fn set_rotate_offset_ttlv_request(
    unique_identifier: String,
    offset_secs: i64,
) -> Result<JsValue, JsValue> {
    let request = SetAttribute {
        unique_identifier: Some(UniqueIdentifier::TextString(unique_identifier)),
        new_attribute: Attribute::RotateOffset(offset_secs),
    };
    to_wasm_ttlv(&request)
}

/// Build a KMIP `SetAttribute` TTLV request to set `RotateName` on a key.
#[wasm_bindgen]
pub fn set_rotate_name_ttlv_request(
    unique_identifier: String,
    name: String,
) -> Result<JsValue, JsValue> {
    let request = SetAttribute {
        unique_identifier: Some(UniqueIdentifier::TextString(unique_identifier)),
        new_attribute: Attribute::RotateName(name.into()),
    };
    to_wasm_ttlv(&request)
}

/// Rotation-policy fields extracted from a `GetAttributes` response.
#[derive(Serialize)]
struct RotationPolicyDto {
    interval: i64,
    offset: i64,
    name: Option<String>,
    generation: i32,
    date: Option<String>,
}

/// Parse a `GetAttributes` response and extract only the rotation-policy fields.
///
/// Returns a JS object with keys: `interval`, `offset`,
/// `name`, `generation`, `date` (string or null).
#[wasm_bindgen]
pub fn parse_rotation_policy_response(response: &str) -> Result<JsValue, JsValue> {
    let ttlv: TTLV = serde_json::from_str(response).map_err(|e| JsValue::from(e.to_string()))?;
    let GetAttributesResponse {
        unique_identifier: _,
        attributes,
    } = from_ttlv(&ttlv).map_err(|e| JsValue::from(e.to_string()))?;

    let policy = RotationPolicyDto {
        interval: attributes.rotate_interval.unwrap_or(0),
        offset: attributes.rotate_offset.unwrap_or(0),
        name: attributes.rotate_name.and_then(|rn| rn.rotate_name_value),
        generation: attributes.rotate_generation.unwrap_or(0),
        date: attributes.rotate_date.map(|d| d.to_string()),
    };

    Ok(serde_wasm_bindgen::to_value(&policy)?)
}

/// X.509 certificate metadata extracted from a KMIP `ExportResponse` so the Web UI
/// can display subject, issuer, serial number and validity window without a separate parser.
#[derive(Debug, PartialEq, Eq, Serialize)]
struct CertificateSummaryDto {
    subject: String,
    issuer: String,
    serial_hex: String,
    not_before_ms: i64,
    not_after_ms: i64,
}

fn bytes_to_lower_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn extract_certificate_summary_from_export_response(
    response: &str,
) -> Result<CertificateSummaryDto, String> {
    if response.trim().is_empty() {
        return Err("Empty Export response".to_owned());
    }
    let ttlv: TTLV = serde_json::from_str(response).map_err(|e| e.to_string())?;
    let parsed: ExportResponse = from_ttlv(&ttlv).map_err(|e| e.to_string())?;
    let Object::Certificate(KmipCertificate {
        certificate_value, ..
    }) = parsed.object
    else {
        return Err(format!(
            "The object is not a certificate but a {}",
            parsed.object_type
        ));
    };

    let cert = Certificate::from_der(&certificate_value).map_err(|e| e.to_string())?;
    let tbs = cert.tbs_certificate;
    let not_before_ms = i64::try_from(tbs.validity.not_before.to_unix_duration().as_millis())
        .map_err(|e| e.to_string())?;
    let not_after_ms = i64::try_from(tbs.validity.not_after.to_unix_duration().as_millis())
        .map_err(|e| e.to_string())?;

    Ok(CertificateSummaryDto {
        subject: tbs.subject.to_string(),
        issuer: tbs.issuer.to_string(),
        serial_hex: bytes_to_lower_hex(tbs.serial_number.as_bytes()),
        not_before_ms,
        not_after_ms,
    })
}

/// Parse a KMIP `ExportResponse` carrying an X.509 certificate and return its
/// `subject`, `issuer`, lowercase `serial_hex`, `not_before_ms` and `not_after_ms`.
#[wasm_bindgen]
pub fn parse_certificate_summary_from_export_ttlv_response(
    response: &str,
) -> Result<JsValue, JsValue> {
    let summary =
        extract_certificate_summary_from_export_response(response).map_err(JsValue::from)?;
    let serializer = serde_wasm_bindgen::Serializer::json_compatible();
    summary
        .serialize(&serializer)
        .map_err(|e| JsValue::from(e.to_string()))
}

#[cfg(test)]
mod certificate_summary_tests {
    use std::str::FromStr;

    use x509_cert::{
        Certificate, TbsCertificate, Version,
        der::{
            Encode,
            asn1::{BitString, OctetStringRef, UtcTime},
        },
        name::Name,
        serial_number::SerialNumber,
        spki::{AlgorithmIdentifierOwned, ObjectIdentifier, SubjectPublicKeyInfoOwned},
        time::{Time, Validity},
    };

    use super::{
        Attributes, CertificateType, ExportResponse, KmipCertificate, Object, ObjectType,
        UniqueIdentifier, extract_certificate_summary_from_export_response, to_ttlv,
    };

    fn build_sample_cert_der() -> Result<Vec<u8>, String> {
        let alg = AlgorithmIdentifierOwned {
            oid: ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2"),
            parameters: None,
        };
        let subject = Name::from_str("CN=kms-cert-summary-test").map_err(|e| e.to_string())?;
        let issuer = Name::from_str("CN=kms-root-ca").map_err(|e| e.to_string())?;
        let serial = SerialNumber::new(&[0x0a, 0xbc]).map_err(|e| e.to_string())?;
        let not_before = Time::from(
            UtcTime::from_unix_duration(std::time::Duration::from_secs(1_735_689_601))
                .map_err(|e| e.to_string())?,
        );
        let not_after = Time::from(
            UtcTime::from_unix_duration(std::time::Duration::from_secs(2_051_222_401))
                .map_err(|e| e.to_string())?,
        );
        let spki = SubjectPublicKeyInfoOwned {
            algorithm: AlgorithmIdentifierOwned {
                oid: ObjectIdentifier::new_unwrap("1.2.840.10045.2.1"),
                parameters: None,
            },
            subject_public_key: BitString::from_bytes(&[0x04, 0x01, 0x02])
                .map_err(|e| e.to_string())?,
        };
        let tbs = TbsCertificate {
            version: Version::V3,
            serial_number: serial,
            signature: alg.clone(),
            issuer,
            validity: Validity {
                not_before,
                not_after,
            },
            subject,
            subject_public_key_info: spki,
            issuer_unique_id: None,
            subject_unique_id: None,
            extensions: None,
        };
        let sig_bytes = OctetStringRef::new(&[0x30, 0x00]).map_err(|e| e.to_string())?;
        let cert = Certificate {
            tbs_certificate: tbs,
            signature_algorithm: alg,
            signature: BitString::from_bytes(sig_bytes.as_bytes()).map_err(|e| e.to_string())?,
        };
        cert.to_der().map_err(|e| e.to_string())
    }

    fn wrap_export_json(object_type: ObjectType, object: Object) -> Result<String, String> {
        let resp = ExportResponse {
            object_type,
            unique_identifier: UniqueIdentifier::TextString("cert-1".to_owned()),
            attributes: Attributes {
                object_type: Some(object_type),
                ..Default::default()
            },
            object,
        };
        let mut ttlv = to_ttlv(&resp).map_err(|e| e.to_string())?;
        ttlv.tag = "ExportResponse".into();
        serde_json::to_string(&ttlv).map_err(|e| e.to_string())
    }

    #[test]
    fn extracts_subject_issuer_serial_and_validity_dates_from_exported_certificate()
    -> Result<(), String> {
        let der = build_sample_cert_der()?;
        if der.is_empty() {
            return Err("DER should not be empty".to_owned());
        }

        let json = wrap_export_json(
            ObjectType::Certificate,
            Object::Certificate(KmipCertificate {
                certificate_type: CertificateType::X509,
                certificate_value: der,
            }),
        )?;

        let s = extract_certificate_summary_from_export_response(&json)?;
        if !s.subject.contains("CN=kms-cert-summary-test") {
            return Err(format!("unexpected subject: {}", s.subject));
        }
        if !s.issuer.contains("CN=kms-root-ca") {
            return Err(format!("unexpected issuer: {}", s.issuer));
        }
        if s.serial_hex != "0abc" {
            return Err(format!("unexpected serial: {}", s.serial_hex));
        }
        if s.not_before_ms != 1_735_689_601_000 || s.not_after_ms != 2_051_222_401_000 {
            return Err(format!(
                "unexpected validity: {}..{}",
                s.not_before_ms, s.not_after_ms
            ));
        }
        Ok(())
    }

    #[test]
    fn rejects_empty_malformed_and_non_certificate_responses() -> Result<(), String> {
        let Err(_) = extract_certificate_summary_from_export_response("") else {
            return Err("expected error for empty input".to_owned());
        };
        let Err(_) = extract_certificate_summary_from_export_response("   ") else {
            return Err("expected error for whitespace input".to_owned());
        };
        let Err(_) = extract_certificate_summary_from_export_response("{not-json") else {
            return Err("expected error for malformed JSON".to_owned());
        };

        let bad_der_json = wrap_export_json(
            ObjectType::Certificate,
            Object::Certificate(KmipCertificate {
                certificate_type: CertificateType::X509,
                certificate_value: vec![0x30, 0x03, 0x01, 0x02, 0x03],
            }),
        )?;
        let Err(_) = extract_certificate_summary_from_export_response(&bad_der_json) else {
            return Err("expected error for malformed DER".to_owned());
        };
        Ok(())
    }
}
