use std::{
    sync::Mutex,
    time::{Duration, Instant},
};

use cosmian_kms_client::{
    KmsClient,
    cosmian_kmip::kmip_0::kmip_types::{
        BlockCipherMode, HashingAlgorithm, PaddingMethod, RevocationReason, RevocationReasonCode,
    },
    kmip_2_1::{
        extra::fips::{
            FIPS_PRIVATE_ECC_MASK_SIGN_ECDH, FIPS_PRIVATE_RSA_MASK, FIPS_PUBLIC_ECC_MASK_SIGN_ECDH,
            FIPS_PUBLIC_RSA_MASK,
        },
        kmip_operations::{CreateKeyPair, Destroy, Encrypt},
        kmip_types::{
            CryptographicAlgorithm, CryptographicParameters, DigitalSignatureAlgorithm,
            RecommendedCurve, UniqueIdentifier,
        },
        requests::{
            EcKeyUsage, build_revoke_key_request, create_ec_key_pair_request,
            create_pqc_key_pair_request, create_rsa_key_pair_request, symmetric_key_create_request,
        },
    },
};
use cosmian_kms_crypto::crypto::is_fips_build;
use tokio::runtime::Runtime;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::error::result::{KmsCliResult, KmsCliResultHelper as _};

/// Track HSM keys created during benchmark for cleanup
#[derive(Default, Clone)]
pub(super) struct HsmKeyLedger {
    keys: std::sync::Arc<Mutex<Vec<UniqueIdentifier>>>,
}

impl HsmKeyLedger {
    /// Create a new empty key ledger.
    pub(super) fn new() -> Self {
        Self::default()
    }

    /// Register an HSM key UID for cleanup at the end of the benchmark.
    pub(super) fn register(&self, uid: UniqueIdentifier) {
        if let Ok(mut keys) = self.keys.lock() {
            keys.push(uid);
        }
    }

    /// Destroy all registered keys with `remove: true` to delete from the HSM.
    pub(super) async fn destroy_all(&self, client: &KmsClient) -> Result<(), String> {
        let keys = {
            if let Ok(mut k) = self.keys.lock() {
                k.drain(..).collect::<Vec<_>>()
            } else {
                return Err("Failed to lock key ledger".to_owned());
            }
        };

        let mut errors = Vec::new();
        for uid in keys {
            let req = Destroy {
                unique_identifier: Some(uid.clone()),
                remove: true,
                ..Default::default()
            };
            match client.destroy(req).await {
                Ok(_) => eprintln!("[bench] Destroyed key: {uid:?}"),
                Err(e) => {
                    eprintln!("[bench] Failed to destroy key {uid:?}: {e}");
                    errors.push(format!("{uid:?}: {e}"));
                }
            }
        }

        if errors.is_empty() {
            Ok(())
        } else {
            Err(format!(
                "Failed to destroy {} keys: {:?}",
                errors.len(),
                errors
            ))
        }
    }
}

/// Send lightweight requests to the KMS server for `warmup_secs` seconds to
/// warm up HTTP connection pools, TLS sessions, and server-side caches.
pub(super) fn run_warmup(rt: &Runtime, client: &KmsClient, warmup_secs: u64) -> KmsCliResult<()> {
    if warmup_secs == 0 {
        return Ok(());
    }
    let warmup_duration = Duration::from_secs(warmup_secs);
    eprintln!("[bench] Warmup: {warmup_secs}s...");
    let start = Instant::now();

    // Create a temporary AES-128 key for warmup
    let key_id = create_sym_key(
        rt,
        client,
        "warmup-aes-128",
        128,
        CryptographicAlgorithm::AES,
    )?;
    let params = aes_gcm_params();
    let data = Zeroizing::new(vec![0xAB_u8; 64]);

    let mut count: u64 = 0;
    while start.elapsed() < warmup_duration {
        let enc_req = Encrypt {
            unique_identifier: Some(key_id.clone()),
            cryptographic_parameters: Some(params.clone()),
            data: Some(data.clone().into()),
            ..Default::default()
        };
        drop(rt.block_on(client.encrypt(enc_req)));
        count += 1;
    }

    // Clean up the warmup key
    drop(rt.block_on(client.destroy(Destroy {
        unique_identifier: Some(key_id),
        ..Default::default()
    })));

    eprintln!(
        "[bench] Warmup complete: {count} requests in {:.1}s",
        start.elapsed().as_secs_f64()
    );
    Ok(())
}

// =============================================================================
// FIPS MASK HELPERS
// =============================================================================

pub(super) fn with_fips_rsa_masks(mut req: CreateKeyPair) -> CreateKeyPair {
    if let Some(a) = req.common_attributes.as_mut() {
        a.cryptographic_usage_mask = Some(FIPS_PRIVATE_RSA_MASK | FIPS_PUBLIC_RSA_MASK);
    }
    if let Some(a) = req.private_key_attributes.as_mut() {
        a.cryptographic_usage_mask = Some(FIPS_PRIVATE_RSA_MASK);
    }
    if let Some(a) = req.public_key_attributes.as_mut() {
        a.cryptographic_usage_mask = Some(FIPS_PUBLIC_RSA_MASK);
    }
    req
}

pub(super) fn with_fips_ec_masks(mut req: CreateKeyPair) -> CreateKeyPair {
    if let Some(a) = req.common_attributes.as_mut() {
        a.cryptographic_usage_mask =
            Some(FIPS_PRIVATE_ECC_MASK_SIGN_ECDH | FIPS_PUBLIC_ECC_MASK_SIGN_ECDH);
    }
    if let Some(a) = req.private_key_attributes.as_mut() {
        a.cryptographic_usage_mask = Some(FIPS_PRIVATE_ECC_MASK_SIGN_ECDH);
    }
    if let Some(a) = req.public_key_attributes.as_mut() {
        a.cryptographic_usage_mask = Some(FIPS_PUBLIC_ECC_MASK_SIGN_ECDH);
    }
    req
}

// =============================================================================
// CRYPTOGRAPHIC PARAMETER HELPERS
// =============================================================================

pub(super) fn aes_gcm_params() -> CryptographicParameters {
    CryptographicParameters {
        cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
        block_cipher_mode: Some(BlockCipherMode::GCM),
        ..Default::default()
    }
}

/// AES-CBC parameters. Used by the HSM-resident encrypt bench (`--hsm`) —
/// the oracle supports `CryptoAlgorithm::AesCbc` alongside `AesGcm`, unlike
/// the software `bench_encrypt` group, which does not have a dedicated
/// AES-CBC category (only GCM/GCM-SIV/XTS/ChaCha20).
pub(super) fn aes_cbc_params() -> CryptographicParameters {
    CryptographicParameters {
        cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
        block_cipher_mode: Some(BlockCipherMode::CBC),
        ..Default::default()
    }
}

#[cfg(feature = "non-fips")]
pub(super) fn chacha20_params() -> CryptographicParameters {
    CryptographicParameters {
        cryptographic_algorithm: Some(CryptographicAlgorithm::ChaCha20),
        ..Default::default()
    }
}

pub(super) fn rsa_oaep_params() -> CryptographicParameters {
    CryptographicParameters {
        cryptographic_algorithm: Some(CryptographicAlgorithm::RSA),
        padding_method: Some(PaddingMethod::OAEP),
        hashing_algorithm: Some(HashingAlgorithm::SHA256),
        ..Default::default()
    }
}

/// RSA-OAEP with SHA-1 (`CryptoAlgorithm::RsaOaepSha1` on the HSM oracle).
/// Distinct from `rsa_oaep_params()` (SHA-256): the oracle selects the OAEP
/// hash/MGF1 variant from `hashing_algorithm`, so both are separate
/// HSM-delegated operations worth benchmarking individually. Not gated by
/// `non-fips`: confirmed supported by the oracle unconditionally (see
/// `test_data/vectors/hsm/resident_rsa2048_encrypt_oaep_sha1`).
pub(super) fn rsa_oaep_sha1_params() -> CryptographicParameters {
    CryptographicParameters {
        cryptographic_algorithm: Some(CryptographicAlgorithm::RSA),
        padding_method: Some(PaddingMethod::OAEP),
        hashing_algorithm: Some(HashingAlgorithm::SHA1),
        ..Default::default()
    }
}

/// RSA PKCS#1 v1.5 encrypt (`CryptoAlgorithm::RsaPkcsV15` on the HSM oracle).
/// Not gated by `non-fips` like the software `rsa_pkcs15_params()` below: the
/// HSM oracle exposes `CKM_RSA_PKCS` encrypt in a non-FIPS build (see
/// `test_data/vectors/hsm/resident_rsa2048_encrypt_pkcs1v15`). A FIPS server
/// refuses it, so the HSM benchmarks skip it when built without `non-fips`.
pub(super) fn hsm_rsa_pkcs1v15_encrypt_params() -> CryptographicParameters {
    CryptographicParameters {
        cryptographic_algorithm: Some(CryptographicAlgorithm::RSA),
        padding_method: Some(PaddingMethod::PKCS1v15),
        ..Default::default()
    }
}

/// RSA encrypt variants benchmarked against an HSM, as `(label, parameters)`.
///
/// A FIPS build keeps only RSA-OAEP-SHA256: the FIPS HSM support check refuses both
/// RSA-OAEP-SHA1 and RSA PKCS#1 v1.5 (NIST SP 800-131A r2), so benchmarking them would time a
/// rejection rather than an encryption.
pub(super) fn hsm_rsa_encrypt_variants() -> Vec<(&'static str, CryptographicParameters)> {
    let fips = is_fips_build();
    [
        ("rsa-oaep", rsa_oaep_params()),
        ("rsa-oaep-sha1", rsa_oaep_sha1_params()),
        ("rsa-pkcs1v15", hsm_rsa_pkcs1v15_encrypt_params()),
    ]
    .into_iter()
    .filter(|(label, _)| !fips || *label == "rsa-oaep")
    .collect()
}

/// RSA PKCS#1 v1.5 sign, hash-and-sign in one HSM call
/// (`SigningAlgorithm::Sha1WithRsa`/`Sha256WithRsa`/`Sha384WithRsa`/
/// `Sha512WithRsa` on the oracle, selected via the explicit
/// `DigitalSignatureAlgorithm::SHA*WithRSAEncryption`, non-digested input —
/// see `test_data/vectors/hsm/resident_rsa2048_sign_sha{1,256,384,512}`).
/// Not gated by `non-fips`: confirmed supported unconditionally by the oracle.
pub(super) fn hsm_rsa_pkcs1v15_sign_params(
    dsa: DigitalSignatureAlgorithm,
) -> CryptographicParameters {
    CryptographicParameters {
        digital_signature_algorithm: Some(dsa),
        ..Default::default()
    }
}

pub(super) fn rsa_kwp_params() -> CryptographicParameters {
    CryptographicParameters {
        cryptographic_algorithm: Some(CryptographicAlgorithm::RSA),
        hashing_algorithm: Some(HashingAlgorithm::SHA256),
        ..Default::default()
    }
}

#[cfg(feature = "non-fips")]
pub(super) fn rsa_pkcs15_params() -> CryptographicParameters {
    CryptographicParameters {
        cryptographic_algorithm: Some(CryptographicAlgorithm::RSA),
        padding_method: Some(PaddingMethod::PKCS1v15),
        hashing_algorithm: Some(HashingAlgorithm::SHA256),
        ..Default::default()
    }
}

pub(super) fn aes_xts_params() -> CryptographicParameters {
    CryptographicParameters {
        cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
        block_cipher_mode: Some(BlockCipherMode::XTS),
        ..Default::default()
    }
}

#[cfg(feature = "non-fips")]
pub(super) fn aes_gcm_siv_params() -> CryptographicParameters {
    CryptographicParameters {
        cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
        block_cipher_mode: Some(BlockCipherMode::GCMSIV),
        ..Default::default()
    }
}

#[cfg(feature = "non-fips")]
pub(super) fn kem_params() -> CryptographicParameters {
    CryptographicParameters {
        cryptographic_algorithm: Some(CryptographicAlgorithm::ConfigurableKEM),
        ..Default::default()
    }
}

// =============================================================================
// DETERMINISTIC SETUP KEY IDENTIFIERS
// =============================================================================

/// Deterministic unique identifier of a benchmark setup key: `bench-<name>`, or
/// `<hsm_prefix>::bench-<name>` for an HSM-resident key (`hsm_prefix` = `hsm::<slot>`).
///
/// Each call site passes its own `name`, so keys in use at the same time never share an
/// identifier; characters other than ASCII letters, digits, `.`, `_` and `-` (e.g. the `/` of
/// `ML-KEM-512/P-256`) become `-`. Key-creation benchmarks, which create many keys, use
/// [`hsm_uid`] instead.
pub(super) fn bench_uid(hsm_prefix: Option<&str>, name: &str) -> UniqueIdentifier {
    let name: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '-'
            }
        })
        .collect();
    UniqueIdentifier::TextString(hsm_prefix.map_or_else(
        || format!("bench-{name}"),
        |prefix| format!("{prefix}::bench-{name}"),
    ))
}

/// Remove the key with this deterministic identifier, and its `_pk` public key, left by an
/// earlier run or protocol pass, so that it can be created again.
///
/// The key is revoked first, as the server refuses to destroy an active key. A missing key is
/// the normal case, so errors are ignored.
pub(super) async fn remove_leftover_key(client: &KmsClient, uid: &UniqueIdentifier) {
    for id in [uid.to_string(), format!("{uid}_pk")] {
        if let Ok(revoke) = build_revoke_key_request(
            &id,
            RevocationReason {
                revocation_reason_code: RevocationReasonCode::CessationOfOperation,
                revocation_message: Some("benchmark key re-created".to_owned()),
            },
        ) {
            drop(client.revoke(revoke).await);
        }
        drop(
            client
                .destroy(Destroy {
                    unique_identifier: Some(UniqueIdentifier::TextString(id)),
                    remove: true,
                    ..Default::default()
                })
                .await,
        );
    }
}

/// Set the private key identifier of a key pair request built without one; the server derives
/// the public key identifier as `<uid>_pk`.
pub(super) fn with_private_key_uid(mut req: CreateKeyPair, uid: UniqueIdentifier) -> CreateKeyPair {
    req.private_key_attributes
        .get_or_insert_with(cosmian_kms_client::kmip_2_1::kmip_attributes::Attributes::default)
        .unique_identifier = Some(uid);
    req
}

// =============================================================================
// KEY CREATION HELPERS
// =============================================================================

pub(super) fn create_sym_key(
    rt: &Runtime,
    client: &KmsClient,
    name: &str,
    bits: usize,
    algo: CryptographicAlgorithm,
) -> KmsCliResult<UniqueIdentifier> {
    rt.block_on(async {
        let uid = bench_uid(None, name);
        remove_leftover_key(client, &uid).await;
        let req = symmetric_key_create_request(
            &client.config.vendor_id,
            Some(uid),
            bits,
            algo,
            ["bench"],
            false,
            None,
        )
        .context("symmetric key request")?;
        Ok(client
            .create(req)
            .await
            .context("create symmetric key")?
            .unique_identifier)
    })
}

#[cfg(feature = "non-fips")]
pub(super) fn try_create_sym_key(
    rt: &Runtime,
    client: &KmsClient,
    name: &str,
    bits: usize,
    algo: CryptographicAlgorithm,
) -> Option<UniqueIdentifier> {
    rt.block_on(async {
        let uid = bench_uid(None, name);
        remove_leftover_key(client, &uid).await;
        let req = symmetric_key_create_request(
            &client.config.vendor_id,
            Some(uid),
            bits,
            algo,
            ["bench"],
            false,
            None,
        )
        .ok()?;
        client.create(req).await.ok().map(|r| r.unique_identifier)
    })
}

pub(super) fn create_rsa_kp(
    rt: &Runtime,
    client: &KmsClient,
    name: &str,
    bits: usize,
) -> KmsCliResult<(UniqueIdentifier, UniqueIdentifier)> {
    rt.block_on(async {
        let uid = bench_uid(None, name);
        remove_leftover_key(client, &uid).await;
        let req = with_fips_rsa_masks(
            create_rsa_key_pair_request(
                &client.config.vendor_id,
                Some(uid),
                ["bench"],
                bits,
                false,
                None,
            )
            .context("RSA key pair request")?,
        );
        let resp = client
            .create_key_pair(req)
            .await
            .context("create RSA key pair")?;
        Ok((
            resp.public_key_unique_identifier,
            resp.private_key_unique_identifier,
        ))
    })
}

pub(super) fn try_create_ec_kp(
    rt: &Runtime,
    client: &KmsClient,
    name: &str,
    curve: RecommendedCurve,
) -> Option<(UniqueIdentifier, UniqueIdentifier)> {
    rt.block_on(async {
        let uid = bench_uid(None, name);
        remove_leftover_key(client, &uid).await;
        let req = with_fips_ec_masks(
            create_ec_key_pair_request(
                &client.config.vendor_id,
                Some(uid),
                ["bench"],
                curve,
                EcKeyUsage::SignAndKeyAgreement,
                false,
                None,
            )
            .ok()?,
        );
        let resp = client.create_key_pair(req).await.ok()?;
        Some((
            resp.public_key_unique_identifier,
            resp.private_key_unique_identifier,
        ))
    })
}

/// Create EC key pair *without* FIPS usage masks — needed for ECIES/Salsa
/// because those operations require Encrypt/Decrypt usage, not Sign/ECDH.
#[cfg(feature = "non-fips")]
pub(super) fn try_create_ec_kp_no_fips(
    rt: &Runtime,
    client: &KmsClient,
    name: &str,
    curve: RecommendedCurve,
) -> Option<(UniqueIdentifier, UniqueIdentifier)> {
    rt.block_on(async {
        let uid = bench_uid(None, name);
        remove_leftover_key(client, &uid).await;
        let req = create_ec_key_pair_request(
            &client.config.vendor_id,
            Some(uid),
            ["bench"],
            curve,
            EcKeyUsage::SignAndKeyAgreement,
            false,
            None,
        )
        .ok()?;
        let resp = client.create_key_pair(req).await.ok()?;
        Some((
            resp.public_key_unique_identifier,
            resp.private_key_unique_identifier,
        ))
    })
}

pub(super) fn try_create_pqc_kp(
    rt: &Runtime,
    client: &KmsClient,
    name: &str,
    algorithm: CryptographicAlgorithm,
) -> Option<(UniqueIdentifier, UniqueIdentifier)> {
    rt.block_on(async {
        let uid = bench_uid(None, name);
        remove_leftover_key(client, &uid).await;
        let req = with_private_key_uid(
            create_pqc_key_pair_request(&client.config.vendor_id, ["bench"], algorithm, false)
                .ok()?,
            uid,
        );
        let resp = client.create_key_pair(req).await.ok()?;
        Some((
            resp.public_key_unique_identifier,
            resp.private_key_unique_identifier,
        ))
    })
}

// =============================================================================
// HSM-RESIDENT KEY HELPERS
// =============================================================================
//
// Creating a key whose `unique_identifier` carries an `hsm::<slot>::` prefix
// (the legacy flat single-HSM UID format — see
// `crate/server/src/config/params/server_params.rs::build_hsm_instances`)
// causes the server to generate the key material directly ON the HSM (via the
// registered `HsmStore`/`CryptoOracle`), and any subsequent Encrypt/Sign
// against that key executes on the HSM itself (PKCS#11) instead of in KMS
// software. See `crate/interfaces/src/hsm/hsm_store.rs` and
// `crate/server/src/core/operations/key_ops/crypto_op.rs` ("Oracle routing").
//
// `hsm_prefix` is expected to already contain `hsm::<slot>` (built by the
// `--hsm-slot` CLI flag). Setup keys get the deterministic identifier
// `hsm::<slot>::bench-<name>` (see [`bench_uid`]).

/// Build a fresh HSM-resident unique identifier, `<hsm_prefix>::<label>_<uuid>`, for the
/// key-creation benchmarks, which create many keys and cannot reuse one identifier.
pub(super) fn hsm_uid(hsm_prefix: &str, label: &str) -> String {
    format!("{hsm_prefix}::{label}_{}", Uuid::new_v4())
}

/// Create an HSM-resident symmetric key (e.g. AES). Key generation happens on
/// the HSM itself via `HsmKeyAlgorithm::AES`.
pub(super) fn try_create_hsm_sym_key(
    rt: &Runtime,
    client: &KmsClient,
    hsm_prefix: &str,
    name: &str,
    bits: usize,
    algo: CryptographicAlgorithm,
    ledger: &HsmKeyLedger,
) -> Option<UniqueIdentifier> {
    rt.block_on(async {
        let uid = bench_uid(Some(hsm_prefix), name);
        remove_leftover_key(client, &uid).await;
        let req = match symmetric_key_create_request(
            &client.config.vendor_id,
            Some(uid.clone()),
            bits,
            algo,
            ["bench"],
            true, // sensitive: HSMs (e.g. Luna) may refuse extractable keys
            None,
        ) {
            Ok(req) => req,
            Err(e) => {
                eprintln!("[bench] Failed to build symmetric key request ({algo:?}, {bits} bits, UID={uid}): {e}");
                return None;
            }
        };
        match client.create(req).await {
            Ok(resp) => {
                ledger.register(resp.unique_identifier.clone());
                Some(resp.unique_identifier)
            }
            Err(e) => {
                eprintln!("[bench] Failed to create HSM symmetric key ({algo:?}, {bits} bits, UID={uid}): {e}");
                None
            }
        }
    })
}

/// Create an HSM-resident RSA key pair. Key generation happens on the HSM
/// itself via `HsmKeypairAlgorithm::RSA`.
pub(super) fn try_create_hsm_rsa_kp(
    rt: &Runtime,
    client: &KmsClient,
    hsm_prefix: &str,
    name: &str,
    bits: usize,
    ledger: &HsmKeyLedger,
) -> Option<(UniqueIdentifier, UniqueIdentifier)> {
    rt.block_on(async {
        let uid = bench_uid(Some(hsm_prefix), name);
        remove_leftover_key(client, &uid).await;
        let req = match create_rsa_key_pair_request(
            &client.config.vendor_id,
            Some(uid.clone()),
            ["bench"],
            bits,
            true, // sensitive: HSMs (e.g. Luna) may refuse extractable private keys
            None,
        ) {
            Ok(req) => req,
            Err(e) => {
                eprintln!(
                    "[bench] Failed to build RSA key pair request ({bits} bits, UID={uid}): {e}"
                );
                return None;
            }
        };
        match client.create_key_pair(req).await {
            Ok(resp) => {
                ledger.register(resp.public_key_unique_identifier.clone());
                ledger.register(resp.private_key_unique_identifier.clone());
                Some((
                    resp.public_key_unique_identifier,
                    resp.private_key_unique_identifier,
                ))
            }
            Err(e) => {
                eprintln!(
                    "[bench] Failed to create HSM RSA key pair ({bits} bits, UID={uid}): {e}"
                );
                None
            }
        }
    })
}

/// Create an HSM-resident EC/EdDSA key pair for the given curve. Key
/// generation happens on the HSM itself via `HsmKeypairAlgorithm::EC` (NIST
/// curves) or `HsmKeypairAlgorithm::Ed25519`/`Ed448`.
///
/// Curve support on the HSM oracle: P-224/256/384/521 , Ed25519/Ed448
/// (all FIPS). Note: as of this writing, Ed25519/Ed448 keys can be created on
/// the HSM but `Sign` against them fails on `SoftHSM2` (`CKR_MECHANISM_INVALID`)
/// — this helper is still useful for HSM key-*creation* timing, but callers
/// must not use its output for HSM sign benchmarks.
pub(super) fn try_create_hsm_ec_kp(
    rt: &Runtime,
    client: &KmsClient,
    hsm_prefix: &str,
    name: &str,
    curve: RecommendedCurve,
    ledger: &HsmKeyLedger,
) -> Option<(UniqueIdentifier, UniqueIdentifier)> {
    rt.block_on(async {
        let uid = bench_uid(Some(hsm_prefix), name);
        remove_leftover_key(client, &uid).await;
        let req = match create_ec_key_pair_request(
            &client.config.vendor_id,
            Some(uid.clone()),
            ["bench"],
            curve,
            EcKeyUsage::SignAndKeyAgreement,
            true, // sensitive: HSMs (e.g. Luna) may refuse extractable private keys
            None,
        ) {
            Ok(req) => req,
            Err(e) => {
                eprintln!(
                    "[bench] Failed to build EC key pair request ({curve:?}, UID={uid}): {e}"
                );
                return None;
            }
        };
        match client.create_key_pair(req).await {
            Ok(resp) => {
                ledger.register(resp.public_key_unique_identifier.clone());
                ledger.register(resp.private_key_unique_identifier.clone());
                Some((
                    resp.public_key_unique_identifier,
                    resp.private_key_unique_identifier,
                ))
            }
            Err(e) => {
                eprintln!("[bench] Failed to create HSM EC key pair ({curve:?}, UID={uid}): {e}");
                None
            }
        }
    })
}

// =============================================================================
// ENCRYPT BENCHMARKS
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(not(feature = "non-fips"))]
    const EXPECTED_LABELS: [&str; 1] = ["rsa-oaep"];
    #[cfg(feature = "non-fips")]
    const EXPECTED_LABELS: [&str; 3] = ["rsa-oaep", "rsa-oaep-sha1", "rsa-pkcs1v15"];

    #[test]
    fn hsm_rsa_encrypt_variants_follow_build_mode() {
        let variants = hsm_rsa_encrypt_variants();
        let labels: Vec<_> = variants.iter().map(|(label, _)| *label).collect();
        assert_eq!(labels, EXPECTED_LABELS);
        if is_fips_build() {
            for (label, params) in &variants {
                assert_eq!(params.padding_method, Some(PaddingMethod::OAEP), "{label}");
                assert_eq!(
                    params.hashing_algorithm,
                    Some(HashingAlgorithm::SHA256),
                    "{label}"
                );
            }
        }
    }
}
