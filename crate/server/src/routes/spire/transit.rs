//! SPIRE-compatible Transit engine — key management and signing.
//!
//! Routes:
//!   `POST/PUT /keys/{name}`           — create transit key (PUT: SPIRE 1.15+
//!                                       `vault` `KeyManager` plugin)
//!   `POST   /keys/{name}/config`      — update key config (`deletion_allowed`; no-op)
//!   `GET    /keys/{name}`             — read transit key info (public key + version map)
//!   `GET    /keys`                    — list transit keys
//!   `DELETE /keys/{name}`             — delete transit key
//!   `POST   /sign/{name}/{alg}`       — sign (prehashed)
//!
//! Encryption routes (`encrypt`, `decrypt`, `keys/{name}/rotate`) live in
//! [`super::transit_encryption`].
//!
//! Key names are stored in the KMS as user tags `vault_transit:{name}`.
//! A signing transit key is an asymmetric key pair (`PrivateKey` + `PublicKey`);
//! an `aes256-gcm96` encryption key is one `SymmetricKey` per key version.
//!
//! Supported key types:
//!   - `aes256-gcm96` — AES-256-GCM encryption key (FIPS + non-FIPS; Vault default)
//!   - `ecdsa-p256`  — EC P-256 (FIPS + non-FIPS)
//!   - `ecdsa-p384`  — EC P-384 (FIPS + non-FIPS)
//!   - `rsa-2048`    — RSA 2048 (FIPS + non-FIPS)
//!   - `rsa-4096`    — RSA 4096 (FIPS + non-FIPS)
//!   - `ed25519`     — Ed25519 (non-FIPS only)
//!   - `ml-dsa-65`   — ML-DSA 65 (non-FIPS only)

use std::collections::{BTreeSet, HashMap};

use actix_web::{
    HttpRequest, HttpResponse, delete, get, post, put,
    web::{Data, Json, Path},
};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
use cosmian_kms_interfaces::UserId;
use cosmian_kms_server_database::reexport::{
    cosmian_kmip::{
        kmip_0::kmip_types::{RevocationReason, RevocationReasonCode, State},
        kmip_2_1::{
            kmip_attributes::Attributes,
            kmip_objects::ObjectType,
            kmip_operations::{Destroy, Operation, Revoke, Sign},
            kmip_types::{
                CryptographicAlgorithm, CryptographicParameters, DigitalSignatureAlgorithm,
                LinkType, LinkedObjectIdentifier, RecommendedCurve, UniqueIdentifier,
            },
            requests::{EcKeyUsage, create_ec_key_pair_request, create_rsa_key_pair_request},
        },
    },
    cosmian_kms_crypto::openssl::kmip_public_key_to_openssl,
};
use cosmian_logger::{debug, trace};
use serde::{Deserialize, Serialize};
use time::format_description::well_known::Rfc3339;
use zeroize::Zeroizing;

use crate::{
    core::{KMS, operations::algorithm_policy::enforce_kmip_algorithm_policy_for_request},
    error::KmsError,
    result::KResult,
    routes::spire::{
        error::{SpireApiError, SpireResult},
        transit_encryption::{
            AES256_GCM96, create_symmetric_version, find_owned_symmetric_versions,
            symmetric_key_info,
        },
    },
};

/// Protected server-managed marker tag stamped on every Vault/SPIRE transit key.
pub(crate) const TRANSIT_SYSTEM_TAG: &str = "_vault_transit";

/// Protected server-managed tag prefix identifying a transit key by name: `_vault_transit:{name}`.
pub(crate) const TRANSIT_SYSTEM_TAG_PREFIX: &str = "_vault_transit:";

/// Legacy mutable tag prefix kept alongside [`TRANSIT_SYSTEM_TAG_PREFIX`] for compatibility
/// with SPIRE keys created by KMS 5.31.0 or earlier and existing metadata queries:
/// `vault_transit:{name}`.
pub(crate) const TRANSIT_TAG_PREFIX: &str = "vault_transit:";

/// Maximum SQL `tags.tag` column width (`VARCHAR(255)`).
const MAX_TRANSIT_TAG_LEN: usize = 255;

/// Build the protected system tag string for a transit key name (`_vault_transit:{name}`).
pub(crate) fn transit_system_tag_name(name: &str) -> String {
    format!("{TRANSIT_SYSTEM_TAG_PREFIX}{name}")
}

/// Build the legacy compatibility tag string for a transit key name (`vault_transit:{name}`).
pub(crate) fn transit_tag_name(name: &str) -> String {
    format!("{TRANSIT_TAG_PREFIX}{name}")
}

/// Validate a transit key name before creating keys so the resulting system tag fits in
/// `VARCHAR(255)` and is non-empty.
fn validate_transit_key_name(name: &str) -> SpireResult<()> {
    if name.is_empty() {
        return Err(SpireApiError::BadRequest(
            "transit key name must not be empty".to_owned(),
        ));
    }
    if TRANSIT_SYSTEM_TAG_PREFIX.len() + name.len() > MAX_TRANSIT_TAG_LEN {
        return Err(SpireApiError::BadRequest(format!(
            "transit key name '{name}' is too long (maximum {} bytes)",
            MAX_TRANSIT_TAG_LEN - TRANSIT_SYSTEM_TAG_PREFIX.len()
        )));
    }
    Ok(())
}

// ── Request / Response types ──────────────────────────────────────────────────

#[derive(Deserialize)]
pub(crate) struct CreateTransitKeyRequest {
    /// Vault key type; defaults to `aes256-gcm96`, as in Vault.
    #[serde(rename = "type", default = "default_key_type")]
    pub key_type: String,
    /// `exportable` is accepted in the JSON body but always forced to `false`.
    #[serde(default)]
    pub exportable: bool,
    /// Vault's key auto-rotation interval. The KMS performs **no** time-based
    /// key rotation, so only a disabled value (absent, `0`, `"0"`, `""` or
    /// `null`) is accepted; any non-zero interval is rejected with `400` rather
    /// than silently ignored. SPIRE always sends `0`.
    #[serde(default)]
    pub auto_rotate_period: Option<serde_json::Value>,
}

fn default_key_type() -> String {
    AES256_GCM96.to_owned()
}

/// Per-version metadata returned inside the `keys` map.
#[derive(Serialize)]
pub(crate) struct TransitKeyVersion {
    /// SPKI PEM public key (`-----BEGIN PUBLIC KEY-----`).
    pub public_key: String,
    /// RFC 3339 creation timestamp.
    pub creation_time: String,
}

/// Full transit key metadata as expected by the Vault API.
#[derive(Serialize)]
pub(crate) struct TransitKeyInfo {
    pub name: String,
    #[serde(rename = "type")]
    pub key_type: String,
    pub exportable: bool,
    pub allow_deletion: bool,
    /// Latest key version: always `1` for asymmetric keys, which cannot be rotated.
    pub latest_version: u32,
    /// Map from version number string to key version metadata.
    pub keys: HashMap<String, TransitKeyVersionEntry>,
}

/// Value of the `keys` map, whose shape depends on the key type (as in Vault).
#[derive(Serialize)]
#[serde(untagged)]
pub(crate) enum TransitKeyVersionEntry {
    /// Asymmetric keys: public key and creation time.
    Asymmetric(TransitKeyVersion),
    /// Symmetric keys: creation time as a Unix timestamp.
    Symmetric(i64),
}

#[derive(Serialize)]
pub(crate) struct TransitKeyInfoWrapper {
    pub data: TransitKeyInfo,
}

#[derive(Serialize)]
pub(crate) struct TransitKeyListData {
    pub keys: Vec<String>,
}

#[derive(Serialize)]
pub(crate) struct TransitKeyListWrapper {
    pub data: TransitKeyListData,
}

#[derive(Deserialize)]
pub(crate) struct SignTransitRequest {
    /// Base64-encoded data to sign.
    pub input: String,
    /// When `true` (default), `input` is already a hash digest (prehashed).
    #[serde(default = "default_true")]
    pub prehashed: bool,
    /// RSA signature scheme requested by the client: `"pss"` (default) or
    /// `"pkcs1v15"`.
    ///
    /// This field applies to RSA keys only and is ignored for other key types,
    /// matching Vault (which documents it as RSA-only). When absent the default is
    /// `"pss"`, mirroring Vault's own documented default. SPIRE's `vault`
    /// key manager always sends this field explicitly for RSA keys.
    #[serde(default)]
    pub signature_algorithm: Option<String>,
}

const fn default_true() -> bool {
    true
}

#[derive(Serialize)]
pub(crate) struct SignTransitData {
    pub signature: String,
}

#[derive(Serialize)]
pub(crate) struct SignTransitResponse {
    pub data: SignTransitData,
}

// ── Helpers ───────────────────────────────────────────────────────────────────

/// Map a Vault key type string to a `RecommendedCurve` (`ed25519`).
fn curve_from_key_type(key_type: &str) -> Option<RecommendedCurve> {
    (key_type == "ed25519").then_some(RecommendedCurve::CURVEED25519)
}

/// Vault transit type of an RSA key of `bits`, `None` for a size Vault does not define.
const fn transit_rsa_key_type(bits: u32) -> Option<&'static str> {
    match bits {
        2048 => Some("rsa-2048"),
        3072 => Some("rsa-3072"),
        4096 => Some("rsa-4096"),
        _ => None,
    }
}

/// Derive the Vault transit key type from the key material (authoritative: the `find`
/// result's `Attributes` often omit the curve). `None` for a key with no Vault type.
fn transit_key_type_from_pkey(
    pkey: &openssl::pkey::PKey<openssl::pkey::Public>,
) -> Option<&'static str> {
    use openssl::{nid::Nid, pkey::Id};

    match pkey.id() {
        Id::EC => match pkey.ec_key().ok()?.group().curve_name()? {
            Nid::X9_62_PRIME256V1 => Some("ecdsa-p256"),
            Nid::SECP384R1 => Some("ecdsa-p384"),
            Nid::SECP521R1 => Some("ecdsa-p521"),
            _ => None,
        },
        Id::RSA => transit_rsa_key_type(pkey.rsa().ok()?.size() * 8),
        Id::ED25519 => Some("ed25519"),
        _ => None,
    }
}

/// Derive the Vault transit key type from stored KMIP `Attributes`. `None` for a key with no
/// Vault type, or whose curve or length is not recorded.
fn transit_key_type_from_attrs(attrs: &Attributes) -> Option<&'static str> {
    match attrs.cryptographic_algorithm? {
        CryptographicAlgorithm::EC
        | CryptographicAlgorithm::ECDSA
        | CryptographicAlgorithm::ECDH => match attrs
            .cryptographic_domain_parameters
            .as_ref()?
            .recommended_curve?
        {
            RecommendedCurve::P256 => Some("ecdsa-p256"),
            RecommendedCurve::P384 => Some("ecdsa-p384"),
            RecommendedCurve::P521 => Some("ecdsa-p521"),
            RecommendedCurve::CURVEED25519 => Some("ed25519"),
            _ => None,
        },
        CryptographicAlgorithm::RSA => {
            transit_rsa_key_type(u32::try_from(attrs.cryptographic_length?).ok()?)
        }
        CryptographicAlgorithm::Ed25519 => Some("ed25519"),
        CryptographicAlgorithm::MLDSA_65 => Some("ml-dsa-65"),
        _ => None,
    }
}

/// The Vault transit type and SPKI PEM of the transit key `name`: from its linked public key
/// (authoritative), else from its attributes (with no PEM). A key with no Vault type is refused.
async fn transit_key_type(
    kms: &KMS,
    name: &str,
    attrs: &Attributes,
) -> SpireResult<(&'static str, String)> {
    let public_key = match attrs.get_link(LinkType::PublicKeyLink) {
        // A missing linked key falls back to the attributes; a failed read or conversion does not.
        Some(LinkedObjectIdentifier::TextString(pub_uid)) => {
            match kms
                .database
                .retrieve_object_arc(&pub_uid)
                .await
                .map_err(KmsError::from)?
            {
                Some(owm) => {
                    Some(kmip_public_key_to_openssl(owm.object()).map_err(KmsError::from)?)
                }
                None => None,
            }
        }
        _ => None,
    };
    let key_type = public_key
        .as_ref()
        .and_then(transit_key_type_from_pkey)
        .or_else(|| transit_key_type_from_attrs(attrs))
        .ok_or_else(|| {
            SpireApiError::BadRequest(format!(
                "transit key '{name}' has no Vault transit key type"
            ))
        })?;
    let pem = public_key
        .and_then(|pkey| pkey.public_key_to_pem().ok())
        .and_then(|pem| String::from_utf8(pem).ok())
        .unwrap_or_default();
    Ok((key_type, pem))
}

/// Map a Vault key type string to a KMS `RecommendedCurve` (for EC keys).
fn transit_curve_from_key_type(key_type: &str) -> Option<RecommendedCurve> {
    match key_type {
        "ecdsa-p256" => Some(RecommendedCurve::P256),
        "ecdsa-p384" => Some(RecommendedCurve::P384),
        other => curve_from_key_type(other),
    }
}

/// Map a Vault key type string to an RSA bit count.
fn transit_rsa_bits_from_key_type(key_type: &str) -> Option<usize> {
    match key_type {
        "rsa-2048" => Some(2048),
        "rsa-4096" => Some(4096),
        _ => None,
    }
}

/// Map a Vault `hash_algorithm` URL path segment to a KMIP `HashingAlgorithm`; any other value
/// is a 400, as `openapi.yaml` documents.
fn transit_hash_alg_to_kmip(
    hash_alg: &str,
) -> SpireResult<
    cosmian_kms_server_database::reexport::cosmian_kmip::kmip_0::kmip_types::HashingAlgorithm,
> {
    use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_0::kmip_types::HashingAlgorithm;
    match hash_alg {
        "sha2-256" | "sha-256" => Ok(HashingAlgorithm::SHA256),
        "sha2-384" | "sha-384" => Ok(HashingAlgorithm::SHA384),
        "sha2-512" | "sha-512" => Ok(HashingAlgorithm::SHA512),
        other => Err(SpireApiError::BadRequest(format!(
            "unsupported hash algorithm '{other}': use sha2-256, sha2-384 or sha2-512"
        ))),
    }
}

/// Map a Vault `signature_algorithm` value to a KMIP `DigitalSignatureAlgorithm`
/// for RSA keys.
///
/// - `Some("pkcs1v15")` → `SHA{256,384,512}WithRSAEncryption` (PKCS#1 v1.5),
///   selected from the request's hashing algorithm.
/// - `Some("pss")` or `None` → `RSASSAPSS` (Vault's documented default).
///
/// Returns a `BadRequest` error for any other value, or for a hashing algorithm
/// that has no PKCS#1 v1.5 mapping.
fn rsa_digital_signature_algorithm(
    signature_algorithm: Option<&str>,
    hash_alg: cosmian_kms_server_database::reexport::cosmian_kmip::kmip_0::kmip_types::HashingAlgorithm,
) -> SpireResult<DigitalSignatureAlgorithm> {
    use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_0::kmip_types::HashingAlgorithm;
    match signature_algorithm {
        Some("pkcs1v15") => match hash_alg {
            HashingAlgorithm::SHA256 => Ok(DigitalSignatureAlgorithm::SHA256WithRSAEncryption),
            HashingAlgorithm::SHA384 => Ok(DigitalSignatureAlgorithm::SHA384WithRSAEncryption),
            HashingAlgorithm::SHA512 => Ok(DigitalSignatureAlgorithm::SHA512WithRSAEncryption),
            other => Err(SpireApiError::BadRequest(format!(
                "unsupported hashing algorithm {other:?} for pkcs1v15 RSA signing"
            ))),
        },
        Some("pss") | None => Ok(DigitalSignatureAlgorithm::RSASSAPSS),
        Some(other) => Err(SpireApiError::BadRequest(format!(
            "unsupported signature_algorithm '{other}'. Supported: pss, pkcs1v15"
        ))),
    }
}

/// Build an `Attributes` filter for finding objects of `object_type` carrying `tag`.
fn transit_key_filter_for_tag(
    kms: &KMS,
    tag: &str,
    object_type: ObjectType,
) -> KResult<Attributes> {
    let mut filter = Attributes {
        object_type: Some(object_type),
        ..Default::default()
    };
    filter.set_tags(kms.vendor_id(), [tag]).map_err(|e| {
        KmsError::ServerError(format!("failed to build transit key tag filter: {e}"))
    })?;
    Ok(filter)
}

/// Find the transit signing key named `name` **owned by** `user`.
///
/// Ownership is required (`user_must_be_owner = true`): a key another user tagged and shared
/// with `*` (or with this identity) must never be selected. Protected `_vault_transit:<name>`
/// matches take precedence over legacy `vault_transit:<name>` keys. Several protected matches
/// (concurrent creates of one name) resolve by [`state_rank`], then to the lowest UID; several
/// legacy matches are refused as ambiguous because the legacy tag is user-editable.
pub(crate) async fn find_owned_transit_key(
    kms: &KMS,
    user: &UserId,
    name: &str,
) -> SpireResult<Option<(String, Attributes)>> {
    let system_tag = transit_system_tag_name(name);
    let system_filter = transit_key_filter_for_tag(kms, &system_tag, ObjectType::PrivateKey)
        .map_err(SpireApiError::from)?;
    let system_results = kms
        .database
        .find(Some(&system_filter), None, user, true, kms.vendor_id())
        .await
        .map_err(|e| SpireApiError::InternalError(e.to_string()))?;
    if let Some((uid, _state, attrs)) = system_results
        .into_iter()
        .min_by(|a, b| (state_rank(a.1), &a.0).cmp(&(state_rank(b.1), &b.0)))
    {
        return Ok(Some((uid, attrs)));
    }

    // Legacy compatibility fallback for asymmetric SPIRE keys created by KMS 5.31.0 or earlier.
    let legacy_tag = transit_tag_name(name);
    let legacy_filter = transit_key_filter_for_tag(kms, &legacy_tag, ObjectType::PrivateKey)
        .map_err(SpireApiError::from)?;
    let legacy_results = kms
        .database
        .find(Some(&legacy_filter), None, user, true, kms.vendor_id())
        .await
        .map_err(|e| SpireApiError::InternalError(e.to_string()))?;
    if legacy_results.len() > 1 {
        return Err(SpireApiError::InternalError(format!(
            "ambiguous legacy transit key '{name}': {} owned private keys match `{legacy_tag}`",
            legacy_results.len()
        )));
    }
    Ok(legacy_results
        .into_iter()
        .next()
        .map(|(uid, _state, attrs)| (uid, attrs)))
}

/// Return `true` when a Vault `auto_rotate_period` value disables rotation.
///
/// Vault accepts the interval as either an integer number of seconds or a
/// duration string. Since the KMS performs no time-based rotation, only a value
/// that unambiguously means "no rotation" is accepted; anything else is treated
/// as an unsupported request by the caller.
fn auto_rotate_disabled(value: Option<&serde_json::Value>) -> bool {
    match value {
        None | Some(serde_json::Value::Null) => true,
        Some(serde_json::Value::Number(n)) => n.as_f64() == Some(0.0),
        Some(serde_json::Value::String(s)) => matches!(s.trim(), "" | "0" | "0s" | "0m" | "0h"),
        Some(_) => false,
    }
}

// ── Route handlers ────────────────────────────────────────────────────────────

/// Create an ML-DSA-65 transit key.
///
/// Returns `Some(response)` when `body.key_type` is `ml-dsa-65`, or `None` to let the
/// caller fall through to the other key types.
async fn create_pqc_transit_key(
    kms: &KMS,
    user: &UserId,
    name: &str,
    body: &CreateTransitKeyRequest,
    legacy_tags: [&str; 1],
    system_tags: [&str; 2],
) -> SpireResult<Option<Json<TransitKeyInfoWrapper>>> {
    use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::requests::create_pqc_key_pair_request;

    if body.key_type != "ml-dsa-65" {
        return Ok(None);
    }

    let create_req = create_pqc_key_pair_request(
        kms.vendor_id(),
        legacy_tags,
        CryptographicAlgorithm::MLDSA_65,
        // sensitive = true → non-exportable at KMIP level (see EC branch).
        true,
    )
    .map_err(|e| SpireApiError::InternalError(e.to_string()))?;

    enforce_kmip_algorithm_policy_for_request(
        &kms.params,
        &Operation::CreateKeyPair(Box::new(create_req.clone())),
    )
    .map_err(|e| SpireApiError::BadRequest(e.to_string()))?;
    kms.create_key_pair_with_system_tags(create_req, user, &system_tags)
        .await
        .map_err(SpireApiError::from)?;

    debug!("vault transit: created ML-DSA-65 key '{name}'");
    Ok(Some(key_created_response(
        name.to_owned(),
        body.key_type.clone(),
    )))
}

/// `POST /keys/{name}` — create a new transit signing key.
///
/// `exportable` is silently forced to `false` — transit keys cannot be exported.
#[post("/keys/{name}")]
pub(crate) async fn create_transit_key(
    req: HttpRequest,
    kms: Data<KMS>,
    name: Path<String>,
    body: Json<CreateTransitKeyRequest>,
) -> SpireResult<Json<TransitKeyInfoWrapper>> {
    create_transit_key_impl(req, kms, name, body).await
}

/// `PUT /keys/{name}` — same as `POST /keys/{name}` (see below).
///
/// SPIRE's `vault` `KeyManager` plugin (landed in SPIRE 1.15.0) issues
/// `PUT /v1/transit/keys/{name}` to create its signing keys, while the Vault
/// HTTP API itself (and this KMS's own negative-scenario tests) use `POST` —
/// both must create the same key.
#[put("/keys/{name}")]
pub(crate) async fn create_transit_key_put(
    req: HttpRequest,
    kms: Data<KMS>,
    name: Path<String>,
    body: Json<CreateTransitKeyRequest>,
) -> SpireResult<Json<TransitKeyInfoWrapper>> {
    create_transit_key_impl(req, kms, name, body).await
}

/// Build a transit key creation response with default values.
fn key_created_response(name: String, key_type: String) -> Json<TransitKeyInfoWrapper> {
    Json(TransitKeyInfoWrapper {
        data: TransitKeyInfo {
            name,
            key_type,
            exportable: false,
            allow_deletion: true,
            latest_version: 1,
            keys: HashMap::new(),
        },
    })
}

async fn create_transit_key_impl(
    req: HttpRequest,
    kms: Data<KMS>,
    name: Path<String>,
    body: Json<CreateTransitKeyRequest>,
) -> SpireResult<Json<TransitKeyInfoWrapper>> {
    let user = kms.get_user(&req);
    let name = name.into_inner();
    let body = body.into_inner();
    validate_transit_key_name(&name)?;

    trace!(
        user = %user,
        "{} vault transit keys/{name} type={}",
        req.method(),
        body.key_type
    );

    // Vault lets a client request an exportable key; transit keys here are never
    // exportable, so make the override visible in the logs instead of hiding it.
    if body.exportable {
        debug!(
            "vault transit: 'exportable: true' requested for key '{name}' is ignored, transit \
             keys are always created non-exportable"
        );
    }

    // The KMS performs no time-based key rotation; reject a non-zero
    // auto_rotate_period rather than silently ignoring it. SPIRE sends `0`.
    if !auto_rotate_disabled(body.auto_rotate_period.as_ref()) {
        return Err(SpireApiError::BadRequest(
            "auto_rotate_period is not supported: the KMS performs no time-based key rotation \
             (send 0 or omit the field)"
                .to_owned(),
        ));
    }

    // Vault semantics: creating an existing key is a no-op. Never create a second
    // key under the same name — lookups would then pick one arbitrarily.
    if let Some((_uid, attrs)) = find_owned_transit_key(&kms, &user, &name).await? {
        debug!("vault transit: key '{name}' already exists, not re-creating");
        let (key_type, _) = transit_key_type(&kms, &name, &attrs).await?;
        return Ok(key_created_response(name, key_type.to_owned()));
    }
    let versions = find_owned_symmetric_versions(&kms, &user, &name).await?;
    if !versions.is_empty() {
        debug!("vault transit: key '{name}' already exists, not re-creating");
        return Ok(Json(symmetric_key_info(name, &versions)));
    }

    if body.key_type == AES256_GCM96 {
        create_symmetric_version(&kms, &user, &name, 1).await?;
        return Ok(key_created_response(name, body.key_type));
    }

    let legacy_tag = transit_tag_name(&name);
    let legacy_tags = [legacy_tag.as_str()];
    let system_tag = transit_system_tag_name(&name);
    let system_tags = [TRANSIT_SYSTEM_TAG, system_tag.as_str()];

    // EC key types (also handles ed25519 in non-FIPS via curve matching)
    if let Some(curve) = transit_curve_from_key_type(&body.key_type) {
        // `sensitive = true` marks the private key as non-exportable at the KMIP
        // level: the `Get`/`Export` guard in `core::operations::export_get` denies
        // retrieval whenever `sensitive == Some(true)`. This enforces the
        // `exportable: false` invariant server-side for *all* API surfaces (KMIP,
        // `ckms`), not just the Vault-compatible HTTP dialect. Signing happens
        // server-side and does not require export, so it is unaffected.
        let create_req = create_ec_key_pair_request(
            kms.vendor_id(),
            None,
            legacy_tags,
            curve,
            EcKeyUsage::Sign,
            true,
            None,
        )
        .map_err(|e| SpireApiError::InternalError(e.to_string()))?;

        enforce_kmip_algorithm_policy_for_request(
            &kms.params,
            &Operation::CreateKeyPair(Box::new(create_req.clone())),
        )
        .map_err(|e| SpireApiError::BadRequest(e.to_string()))?;
        kms.create_key_pair_with_system_tags(create_req, &user, &system_tags)
            .await
            .map_err(SpireApiError::from)?;

        debug!(
            "vault transit: created EC key '{name}' type={}",
            body.key_type
        );
        return Ok(key_created_response(name, body.key_type));
    }

    // ML-DSA-65 transit keys use the PQC key-pair request.
    if let Some(resp) =
        create_pqc_transit_key(&kms, &user, &name, &body, legacy_tags, system_tags).await?
    {
        return Ok(resp);
    }

    // RSA key types
    if let Some(bits) = transit_rsa_bits_from_key_type(&body.key_type) {
        // sensitive = true → non-exportable at KMIP level (see EC branch).
        let create_req =
            create_rsa_key_pair_request(kms.vendor_id(), None, legacy_tags, bits, true, None)
                .map_err(|e| SpireApiError::InternalError(e.to_string()))?;

        enforce_kmip_algorithm_policy_for_request(
            &kms.params,
            &Operation::CreateKeyPair(Box::new(create_req.clone())),
        )
        .map_err(|e| SpireApiError::BadRequest(e.to_string()))?;
        kms.create_key_pair_with_system_tags(create_req, &user, &system_tags)
            .await
            .map_err(SpireApiError::from)?;

        debug!("vault transit: created RSA key '{name}' bits={bits}");
        return Ok(key_created_response(name, body.key_type));
    }

    Err(SpireApiError::BadRequest(format!(
        "unsupported transit key type '{}'. Supported: aes256-gcm96, ecdsa-p256, ecdsa-p384, \
         rsa-2048, rsa-4096, ed25519, ml-dsa-65",
        body.key_type
    )))
}

/// `GET /keys/{name}` — read transit key metadata including the public key.
///
/// Returns the Vault-compatible response with `latest_version`, `type`,
/// and `keys["1"].public_key` (SPKI PEM) that SPIRE's `KeyManager` plugin
/// requires at startup to warm its in-memory key cache.
#[get("/keys/{name}")]
pub(crate) async fn get_transit_key(
    req: HttpRequest,
    kms: Data<KMS>,
    name: Path<String>,
) -> SpireResult<Json<TransitKeyInfoWrapper>> {
    let user = kms.get_user(&req);
    let name = name.into_inner();

    let Some((_priv_uid, attrs)) = find_owned_transit_key(&kms, &user, &name).await? else {
        let versions = find_owned_symmetric_versions(&kms, &user, &name).await?;
        if versions.is_empty() {
            return Err(SpireApiError::NotFound(format!(
                "transit key '{name}' not found"
            )));
        }
        return Ok(Json(symmetric_key_info(name, &versions)));
    };

    // Creation timestamp (RFC3339) for the key version map
    let creation_time = attrs
        .initial_date
        .and_then(|dt| dt.format(&Rfc3339).ok())
        .unwrap_or_else(|| {
            time::OffsetDateTime::now_utc()
                .format(&Rfc3339)
                .unwrap_or_default()
        });

    let (key_type, public_key_pem) = transit_key_type(&kms, &name, &attrs).await?;

    let mut keys = HashMap::new();
    keys.insert(
        "1".to_owned(),
        TransitKeyVersionEntry::Asymmetric(TransitKeyVersion {
            public_key: public_key_pem,
            creation_time,
        }),
    );

    Ok(Json(TransitKeyInfoWrapper {
        data: TransitKeyInfo {
            name,
            key_type: key_type.to_owned(),
            exportable: false,
            allow_deletion: true,
            latest_version: 1,
            keys,
        },
    }))
}

/// `POST /keys/{name}/config` — update transit key configuration.
///
/// Vault requires callers to POST `{"deletion_allowed": true}` before a key
/// can be deleted.  In Cosmian KMS, deletion policy is controlled server-side;
/// this endpoint accepts the request and returns `204 No Content` so SPIRE's
/// background delete worker can proceed to the actual `DELETE /keys/{name}` call.
///
/// This is an intentional no-op: it deliberately does **not** verify that the
/// named key exists (nor that the caller owns it). The subsequent
/// `DELETE /keys/{name}` performs the real owner-scoped lookup and returns
/// `404` if the key is absent, so nothing is leaked by always answering `204`.
#[post("/keys/{name}/config")]
pub(crate) async fn configure_transit_key(
    _req: HttpRequest,
    _kms: Data<KMS>,
    name: Path<String>,
    _body: Json<serde_json::Value>,
) -> SpireResult<HttpResponse> {
    trace!(
        "POST vault transit keys/{}/config (no-op)",
        name.into_inner()
    );
    Ok(HttpResponse::NoContent().finish())
}

/// `GET /keys` — list all transit key names.
///
/// Note: unlike Vault — whose `LIST` on an empty/absent path returns
/// `404` — this endpoint always returns `200` with a (possibly empty) `keys`
/// array. This is an intentional, SPIRE-compatible superset: SPIRE's Go SDK
/// treats an empty list and a 404 identically, and a plain `200` avoids the
/// ambiguity of a 404 that could also mean "route not found".
#[get("/keys")]
pub(crate) async fn list_transit_keys(
    req: HttpRequest,
    kms: Data<KMS>,
) -> SpireResult<Json<TransitKeyListWrapper>> {
    let user = kms.get_user(&req);

    let mut names = Vec::new();
    // Signing keys are private keys; encryption keys are symmetric keys.
    for object_type in [ObjectType::PrivateKey, ObjectType::SymmetricKey] {
        let filter = Attributes {
            object_type: Some(object_type),
            ..Default::default()
        };

        // Owned keys only, consistent with get/sign/delete. Read authoritative DB tags
        // rather than `attributes.vendor_attributes` so REST tag edits and KEK-wrapped
        // Redis objects stay consistent.
        let results = kms
            .database
            .find(Some(&filter), None, &user, true, kms.vendor_id())
            .await
            .map_err(|e| SpireApiError::InternalError(e.to_string()))?;

        for (uid, _state, _attrs) in results {
            let tags = kms
                .database
                .retrieve_tags(&uid)
                .await
                .map_err(|e| SpireApiError::InternalError(e.to_string()))?;
            let mut found_system = false;
            for tag in &tags {
                if let Some(key_name) = tag.strip_prefix(TRANSIT_SYSTEM_TAG_PREFIX) {
                    names.push(key_name.to_owned());
                    found_system = true;
                }
            }
            if !found_system {
                for tag in &tags {
                    if let Some(key_name) = tag.strip_prefix(TRANSIT_TAG_PREFIX) {
                        names.push(key_name.to_owned());
                    }
                }
            }
        }
    }
    names.sort();
    names.dedup();

    Ok(Json(TransitKeyListWrapper {
        data: TransitKeyListData { keys: names },
    }))
}

/// `true` for a key destroyed without `remove` (a tombstone): it can no longer be used.
pub(crate) const fn is_destroyed(state: State) -> bool {
    matches!(state, State::Destroyed | State::Destroyed_Compromised)
}

/// Rank of a transit key among duplicates, lowest first: an Active key serves every operation,
/// a revoked key still decrypts and verifies, a pre-active one ranks with it, a tombstone
/// serves nothing.
pub(crate) const fn state_rank(state: State) -> u8 {
    match state {
        State::Active => 0,
        State::PreActive | State::Deactivated | State::Compromised => 1,
        State::Destroyed | State::Destroyed_Compromised => 2,
    }
}

/// `DELETE /keys/{name}` — delete a transit key.
///
/// Destroys every private or symmetric key **owned by** the caller and tagged
/// `_vault_transit:<name>` or `vault_transit:<name>` (public keys go by cascade), so no
/// duplicate or legacy-only key resurfaces under the deleted name. Owned keys under the name
/// already destroyed without `remove` (tombstones, public keys included) are removed from the
/// database, as `Destroy` with `remove` does, so the name can be created again.
#[delete("/keys/{name}")]
pub(crate) async fn delete_transit_key(
    req: HttpRequest,
    kms: Data<KMS>,
    name: Path<String>,
) -> SpireResult<HttpResponse> {
    let user = kms.get_user(&req);
    let name = name.into_inner();

    let mut uids = BTreeSet::new();
    let mut tombstones = BTreeSet::new();
    for tag in [transit_system_tag_name(&name), transit_tag_name(&name)] {
        for object_type in [
            ObjectType::PrivateKey,
            ObjectType::PublicKey,
            ObjectType::SymmetricKey,
        ] {
            let filter =
                transit_key_filter_for_tag(&kms, &tag, object_type).map_err(SpireApiError::from)?;
            let found = kms
                .database
                .find(Some(&filter), None, &user, true, kms.vendor_id())
                .await
                .map_err(|e| SpireApiError::InternalError(e.to_string()))?;
            for (uid, state, _attrs) in found {
                // A tombstone cannot be destroyed again; live public keys go by cascade.
                if is_destroyed(state) {
                    tombstones.insert(uid);
                } else if object_type != ObjectType::PublicKey {
                    uids.insert(uid);
                }
            }
        }
    }
    if uids.is_empty() && tombstones.is_empty() {
        return Err(SpireApiError::NotFound(format!(
            "transit key '{name}' not found"
        )));
    }

    for uid in uids {
        let revoke_req = Revoke {
            unique_identifier: Some(UniqueIdentifier::TextString(uid.clone())),
            revocation_reason: RevocationReason {
                revocation_reason_code: RevocationReasonCode::CessationOfOperation,
                revocation_message: None,
            },
            compromise_occurrence_date: None,
            cascade: true,
        };
        drop(kms.revoke(revoke_req, &user).await);

        let destroy_req = Destroy {
            unique_identifier: Some(UniqueIdentifier::TextString(uid)),
            remove: true,
            cascade: true,
            ..Default::default()
        };
        kms.destroy(destroy_req, &user)
            .await
            .map_err(SpireApiError::from)?;
    }
    // Ownership was enforced by `find(.., user_must_be_owner = true)` above.
    for uid in tombstones {
        kms.database
            .delete(&uid)
            .await
            .map_err(|e| SpireApiError::InternalError(e.to_string()))?;
    }

    debug!("vault transit: deleted key '{name}'");
    Ok(HttpResponse::NoContent().finish())
}

/// `POST /sign/{name}/{hash_alg}` — sign prehashed data.
///
/// SPIRE passes a SHA-256 digest; the response signature is prefixed with `vault:v1:`.
/// ECDSA signatures are returned in ASN.1 DER format (as produced by OpenSSL).
#[post("/sign/{name}/{hash_alg}")]
pub(crate) async fn sign_with_transit_key(
    req: HttpRequest,
    kms: Data<KMS>,
    path: Path<(String, String)>,
    body: Json<SignTransitRequest>,
) -> SpireResult<Json<SignTransitResponse>> {
    sign_with_transit_key_impl(req, kms, path, body).await
}

/// `PUT /sign/{name}/{hash_alg}` — same as `POST /sign/{name}/{hash_alg}` (see below).
///
/// SPIRE's `vault` `KeyManager` plugin issues `PUT` for its transit
/// sign calls, while the Vault HTTP API itself uses `POST`.
#[put("/sign/{name}/{hash_alg}")]
pub(crate) async fn sign_with_transit_key_put(
    req: HttpRequest,
    kms: Data<KMS>,
    path: Path<(String, String)>,
    body: Json<SignTransitRequest>,
) -> SpireResult<Json<SignTransitResponse>> {
    sign_with_transit_key_impl(req, kms, path, body).await
}

async fn sign_with_transit_key_impl(
    req: HttpRequest,
    kms: Data<KMS>,
    path: Path<(String, String)>,
    body: Json<SignTransitRequest>,
) -> SpireResult<Json<SignTransitResponse>> {
    let user = kms.get_user(&req);
    let (name, hash_alg_path) = path.into_inner();
    let body = body.into_inner();

    trace!(
        user = %user,
        "{} vault transit sign/{name}/{hash_alg_path}",
        req.method()
    );

    let input_bytes = BASE64_STANDARD
        .decode(&body.input)
        .map_err(|_e| SpireApiError::BadRequest("invalid base64 in 'input' field".to_owned()))?;

    let (private_key_uid, attrs) = find_owned_transit_key(&kms, &user, &name)
        .await?
        .ok_or_else(|| SpireApiError::NotFound(format!("transit key '{name}' not found")))?;

    let hash_alg = transit_hash_alg_to_kmip(&hash_alg_path)?;

    // The Vault `signature_algorithm` field (pss | pkcs1v15) is RSA-only. For RSA
    // keys, translate it into the KMIP `DigitalSignatureAlgorithm` so the requested
    // scheme is actually honored; without this the RSA default (RSASSA-PSS) would be
    // used regardless of what the client asked for. Non-RSA keys ignore the field.
    let digital_signature_algorithm =
        if attrs.cryptographic_algorithm == Some(CryptographicAlgorithm::RSA) {
            Some(rsa_digital_signature_algorithm(
                body.signature_algorithm.as_deref(),
                hash_alg,
            )?)
        } else {
            None
        };

    let (data, digested_data) = if body.prehashed {
        (None, Some(input_bytes))
    } else {
        (Some(Zeroizing::new(input_bytes)), None)
    };

    let sign_req = Sign {
        unique_identifier: Some(UniqueIdentifier::TextString(private_key_uid)),
        cryptographic_parameters: Some(CryptographicParameters {
            hashing_algorithm: Some(hash_alg),
            digital_signature_algorithm,
            ..Default::default()
        }),
        digested_data,
        data: data.map(Into::into),
        ..Default::default()
    };

    enforce_kmip_algorithm_policy_for_request(&kms.params, &Operation::Sign(sign_req.clone()))
        .map_err(|e| SpireApiError::BadRequest(e.to_string()))?;

    let resp = kms
        .sign(sign_req, &user)
        .await
        .map_err(SpireApiError::from)?;

    let sig_bytes = resp.signature_data.ok_or_else(|| {
        SpireApiError::InternalError("Sign response missing signature_data".to_owned())
    })?;

    // Vault signature format: vault:v1:<base64(raw_sig)>
    let signature = format!("vault:v1:{}", BASE64_STANDARD.encode(&sig_bytes));

    Ok(Json(SignTransitResponse {
        data: SignTransitData { signature },
    }))
}

#[cfg(test)]
#[expect(
    clippy::panic_in_result_fn,
    reason = "Result-returning tests assert with assert!/assert_eq!"
)]
pub(crate) mod tests {
    use cosmian_kms_server_database::reexport::cosmian_kmip::{
        kmip_0::kmip_types::HashingAlgorithm,
        kmip_2_1::{
            kmip_attributes::Attributes,
            kmip_types::{
                CryptographicAlgorithm, CryptographicDomainParameters, DigitalSignatureAlgorithm,
                RecommendedCurve,
            },
        },
    };

    use super::{
        CreateTransitKeyRequest, auto_rotate_disabled, rsa_digital_signature_algorithm,
        transit_curve_from_key_type, transit_hash_alg_to_kmip, transit_key_type_from_attrs,
        transit_rsa_bits_from_key_type, transit_tag_name,
    };

    #[test]
    fn transit_key_name_must_be_non_empty_and_fit_the_tag_column() {
        let max = super::MAX_TRANSIT_TAG_LEN - super::TRANSIT_SYSTEM_TAG_PREFIX.len();
        super::validate_transit_key_name(&"a".repeat(max))
            .expect("a name of exactly the maximum length is accepted");
        assert!(matches!(
            super::validate_transit_key_name(&"a".repeat(max + 1)),
            Err(super::SpireApiError::BadRequest(m)) if m.contains("too long")
        ));
        assert!(matches!(
            super::validate_transit_key_name(""),
            Err(super::SpireApiError::BadRequest(m)) if m.contains("must not be empty")
        ));
        // The bound is in bytes: `max / 2 + 1` two-byte characters exceed it.
        assert!(super::validate_transit_key_name(&"é".repeat(max / 2 + 1)).is_err());
    }

    #[test]
    fn auto_rotate_disabled_accepts_zero_forms() {
        use serde_json::json;
        assert!(auto_rotate_disabled(None));
        assert!(auto_rotate_disabled(Some(&json!(null))));
        assert!(auto_rotate_disabled(Some(&json!(0))));
        assert!(auto_rotate_disabled(Some(&json!("0"))));
        assert!(auto_rotate_disabled(Some(&json!("0s"))));
        assert!(auto_rotate_disabled(Some(&json!(""))));
        // Any real rotation interval is rejected.
        assert!(!auto_rotate_disabled(Some(&json!(3600))));
        assert!(!auto_rotate_disabled(Some(&json!("24h"))));
        assert!(!auto_rotate_disabled(Some(&json!("720h"))));
    }

    #[test]
    fn create_request_parses_exportable_in_all_forms() {
        let absent: CreateTransitKeyRequest =
            serde_json::from_str(r#"{"type":"ecdsa-p256"}"#).unwrap();
        assert_eq!(absent.key_type, "ecdsa-p256");
        assert!(!absent.exportable);
        assert!(absent.auto_rotate_period.is_none());

        let not_exportable: CreateTransitKeyRequest = serde_json::from_str(
            r#"{"type":"ecdsa-p256","exportable":false,"auto_rotate_period":0}"#,
        )
        .unwrap();
        assert!(!not_exportable.exportable);
        assert!(auto_rotate_disabled(
            not_exportable.auto_rotate_period.as_ref()
        ));

        // `exportable: true` is accepted (and later ignored by the handler)...
        let exportable: CreateTransitKeyRequest =
            serde_json::from_str(r#"{"type":"rsa-2048","exportable":true}"#).unwrap();
        assert!(exportable.exportable);

        // ...but a non-boolean value is still a malformed request.
        assert!(
            serde_json::from_str::<CreateTransitKeyRequest>(
                r#"{"type":"rsa-2048","exportable":"yes"}"#
            )
            .is_err()
        );
    }

    #[test]
    fn tag_name_is_prefixed() {
        assert_eq!(transit_tag_name("my-key"), "vault_transit:my-key");
    }

    #[test]
    fn curve_from_key_type_maps_fips_curves() {
        assert_eq!(
            transit_curve_from_key_type("ecdsa-p256"),
            Some(RecommendedCurve::P256)
        );
        assert_eq!(
            transit_curve_from_key_type("ecdsa-p384"),
            Some(RecommendedCurve::P384)
        );
        assert_eq!(transit_curve_from_key_type("rsa-2048"), None);
        assert_eq!(transit_curve_from_key_type("unknown"), None);
    }

    #[test]
    fn curve_from_key_type_maps_ed25519_in_non_fips() {
        assert_eq!(
            transit_curve_from_key_type("ed25519"),
            Some(RecommendedCurve::CURVEED25519)
        );
    }

    #[test]
    fn rsa_bits_from_key_type_maps_supported_sizes() {
        assert_eq!(transit_rsa_bits_from_key_type("rsa-2048"), Some(2048));
        assert_eq!(transit_rsa_bits_from_key_type("rsa-4096"), Some(4096));
        assert_eq!(transit_rsa_bits_from_key_type("rsa-1024"), None);
        assert_eq!(transit_rsa_bits_from_key_type("ecdsa-p256"), None);
    }

    #[test]
    fn hash_alg_to_kmip_maps_vault_names() {
        for (name, expected) in [
            ("sha2-256", HashingAlgorithm::SHA256),
            ("sha-256", HashingAlgorithm::SHA256),
            ("sha2-384", HashingAlgorithm::SHA384),
            ("sha-384", HashingAlgorithm::SHA384),
            ("sha2-512", HashingAlgorithm::SHA512),
            ("sha-512", HashingAlgorithm::SHA512),
        ] {
            assert_eq!(transit_hash_alg_to_kmip(name).unwrap(), expected, "{name}");
        }
    }

    /// A hash the server does not map is a 400, never a silent SHA-256.
    #[test]
    fn hash_alg_to_kmip_rejects_unknown_names() {
        for name in [
            "md5",
            "sha1",
            "sha2-224",
            "sha3-256",
            "",
            "SHA2-256",
            "sha2-256\0",
            "sha2-256 ",
        ] {
            assert!(
                matches!(
                    transit_hash_alg_to_kmip(name),
                    Err(super::SpireApiError::BadRequest(_))
                ),
                "{name:?}"
            );
        }
    }

    /// The key material gives the real Vault type, or none.
    #[test]
    fn key_type_from_pkey_maps_vault_types() {
        use openssl::{
            ec::{EcGroup, EcKey},
            nid::Nid,
            pkey::{PKey, Private},
            rsa::Rsa,
        };

        use super::transit_key_type_from_pkey;

        let key_type = |key: PKey<Private>| {
            let public = PKey::public_key_from_der(&key.public_key_to_der().unwrap()).unwrap();
            transit_key_type_from_pkey(&public)
        };
        let ec = |nid| {
            PKey::from_ec_key(EcKey::generate(&EcGroup::from_curve_name(nid).unwrap()).unwrap())
                .unwrap()
        };
        let rsa = |bits| PKey::from_rsa(Rsa::generate(bits).unwrap()).unwrap();
        assert_eq!(key_type(ec(Nid::X9_62_PRIME256V1)), Some("ecdsa-p256"));
        assert_eq!(key_type(ec(Nid::SECP384R1)), Some("ecdsa-p384"));
        assert_eq!(key_type(ec(Nid::SECP521R1)), Some("ecdsa-p521"));
        assert_eq!(key_type(rsa(2048)), Some("rsa-2048"));
        assert_eq!(key_type(rsa(3072)), Some("rsa-3072"));
        assert_eq!(key_type(PKey::generate_ed25519().unwrap()), Some("ed25519"));
        assert_eq!(key_type(PKey::generate_ed448().unwrap()), None);
    }

    /// A curve Vault does not define has no transit type.
    #[cfg(feature = "non-fips")]
    #[test]
    fn key_type_from_pkey_has_no_type_for_secp256k1() {
        use openssl::{
            ec::{EcGroup, EcKey},
            nid::Nid,
            pkey::PKey,
        };

        let key = PKey::from_ec_key(
            EcKey::generate(&EcGroup::from_curve_name(Nid::SECP256K1).unwrap()).unwrap(),
        )
        .unwrap();
        let public = PKey::public_key_from_der(&key.public_key_to_der().unwrap()).unwrap();
        assert_eq!(super::transit_key_type_from_pkey(&public), None);
    }

    fn ec_attrs(curve: Option<RecommendedCurve>) -> Attributes {
        Attributes {
            cryptographic_algorithm: Some(CryptographicAlgorithm::EC),
            cryptographic_domain_parameters: Some(CryptographicDomainParameters {
                recommended_curve: curve,
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    #[test]
    fn key_type_from_attrs_maps_ec_and_rsa() {
        for (curve, expected) in [
            (RecommendedCurve::P256, "ecdsa-p256"),
            (RecommendedCurve::P384, "ecdsa-p384"),
            (RecommendedCurve::P521, "ecdsa-p521"),
        ] {
            assert_eq!(
                transit_key_type_from_attrs(&ec_attrs(Some(curve))),
                Some(expected)
            );
        }
        // A missing or unknown curve has no Vault type.
        assert_eq!(transit_key_type_from_attrs(&ec_attrs(None)), None);
        assert_eq!(
            transit_key_type_from_attrs(&ec_attrs(Some(RecommendedCurve::SECP256K1))),
            None
        );

        // Transit keys are created as ECDSA, and keys of earlier versions are ECDH.
        for algorithm in [CryptographicAlgorithm::ECDSA, CryptographicAlgorithm::ECDH] {
            let attrs = Attributes {
                cryptographic_algorithm: Some(algorithm),
                ..ec_attrs(Some(RecommendedCurve::P384))
            };
            assert_eq!(transit_key_type_from_attrs(&attrs), Some("ecdsa-p384"));
        }

        let rsa = |cryptographic_length| Attributes {
            cryptographic_algorithm: Some(CryptographicAlgorithm::RSA),
            cryptographic_length,
            ..Default::default()
        };
        assert_eq!(
            transit_key_type_from_attrs(&rsa(Some(2048))),
            Some("rsa-2048")
        );
        assert_eq!(
            transit_key_type_from_attrs(&rsa(Some(3072))),
            Some("rsa-3072")
        );
        assert_eq!(
            transit_key_type_from_attrs(&rsa(Some(4096))),
            Some("rsa-4096")
        );
        assert_eq!(transit_key_type_from_attrs(&rsa(Some(1024))), None);
        assert_eq!(transit_key_type_from_attrs(&rsa(None)), None);
    }

    #[test]
    fn key_type_from_attrs_maps_non_fips_algorithms() {
        assert_eq!(
            transit_key_type_from_attrs(&ec_attrs(Some(RecommendedCurve::CURVEED25519))),
            Some("ed25519")
        );
        let algorithm = |cryptographic_algorithm| Attributes {
            cryptographic_algorithm: Some(cryptographic_algorithm),
            ..Default::default()
        };
        assert_eq!(
            transit_key_type_from_attrs(&algorithm(CryptographicAlgorithm::Ed25519)),
            Some("ed25519")
        );
        assert_eq!(
            transit_key_type_from_attrs(&algorithm(CryptographicAlgorithm::MLDSA_65)),
            Some("ml-dsa-65")
        );
        for other in [
            CryptographicAlgorithm::MLDSA_44,
            CryptographicAlgorithm::Ed448,
            CryptographicAlgorithm::AES,
        ] {
            assert_eq!(transit_key_type_from_attrs(&algorithm(other)), None);
        }
        assert_eq!(transit_key_type_from_attrs(&Attributes::default()), None);
    }

    #[test]
    fn rsa_signature_algorithm_defaults_to_pss() {
        assert_eq!(
            rsa_digital_signature_algorithm(None, HashingAlgorithm::SHA256).unwrap(),
            DigitalSignatureAlgorithm::RSASSAPSS
        );
        assert_eq!(
            rsa_digital_signature_algorithm(Some("pss"), HashingAlgorithm::SHA512).unwrap(),
            DigitalSignatureAlgorithm::RSASSAPSS
        );
    }

    #[test]
    fn rsa_signature_algorithm_maps_pkcs1v15_per_hash() {
        assert_eq!(
            rsa_digital_signature_algorithm(Some("pkcs1v15"), HashingAlgorithm::SHA256).unwrap(),
            DigitalSignatureAlgorithm::SHA256WithRSAEncryption
        );
        assert_eq!(
            rsa_digital_signature_algorithm(Some("pkcs1v15"), HashingAlgorithm::SHA384).unwrap(),
            DigitalSignatureAlgorithm::SHA384WithRSAEncryption
        );
        assert_eq!(
            rsa_digital_signature_algorithm(Some("pkcs1v15"), HashingAlgorithm::SHA512).unwrap(),
            DigitalSignatureAlgorithm::SHA512WithRSAEncryption
        );
    }

    #[test]
    fn rsa_signature_algorithm_rejects_unknown_scheme() {
        let result = rsa_digital_signature_algorithm(Some("nope"), HashingAlgorithm::SHA256);
        assert!(matches!(
            result,
            Err(crate::routes::spire::error::SpireApiError::BadRequest(_))
        ));
    }

    // ── Cross-AppRole isolation tests ─────────────────────────────────────────
    // These tests verify that transit keys created by one AppRole (owner) are
    // invisible and inaccessible to a different AppRole.  They operate at the
    // KMS layer (owner: &str) rather than the HTTP layer so they do not require
    // a live auth-verifier; the spire_token_middleware tests already cover the
    // identity-extraction path.

    use std::sync::Arc;

    use cosmian_kms_interfaces::UserId;
    use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::{
        extra::tagging::VENDOR_ID_COSMIAN,
        kmip_objects::ObjectType,
        kmip_operations::Locate,
        requests::{EcKeyUsage, create_ec_key_pair_request, get_ec_private_key_request},
    };

    use crate::{core::KMS, result::KResult, tests::test_utils::test_kms};

    /// Create a KMS instance backed by a fresh in-memory `SQLite` database.
    async fn isolation_test_kms() -> KResult<Arc<KMS>> {
        test_kms().await
    }

    /// Build a P-256 key-pair creation request tagged as a transit key for `name`.
    fn transit_create_req_for(name: &str) -> KResult<cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::kmip_operations::CreateKeyPair>{
        let tag = transit_tag_name(name);
        Ok(create_ec_key_pair_request(
            VENDOR_ID_COSMIAN,
            None,
            vec![tag.as_str()],
            RecommendedCurve::P256,
            EcKeyUsage::Sign,
            true,
            None,
        )?)
    }

    /// Tenant B cannot `Get` a private key that was created by tenant A.
    #[tokio::test]
    async fn test_transit_cross_approle_get_isolation() -> KResult<()> {
        let kms = isolation_test_kms().await?;

        // Tenant A creates a transit key and we record the private key UID.
        let resp = kms
            .create_key_pair(transit_create_req_for("my-key")?, &UserId::from("tenant-a"))
            .await?;
        let priv_uid = resp
            .private_key_unique_identifier
            .as_str()
            .expect("private key uid")
            .to_owned();

        // Tenant B tries to Get the same UID — must fail.
        let result = kms
            .get(
                get_ec_private_key_request(&priv_uid),
                &UserId::from("tenant-b"),
            )
            .await;
        assert!(
            result.is_err(),
            "tenant-b must not be able to Get tenant-a's private key"
        );
        Ok(())
    }

    /// Tenant B's `Locate` (list) must not include keys created by tenant A.
    #[tokio::test]
    async fn test_transit_cross_approle_list_isolation() -> KResult<()> {
        let kms = isolation_test_kms().await?;

        // Tenant A creates a transit key.
        kms.create_key_pair(
            transit_create_req_for("secret-key")?,
            &UserId::from("tenant-a"),
        )
        .await?;

        // Tenant B lists all private keys — result must be empty.
        let locate = Locate {
            attributes: Attributes {
                object_type: Some(ObjectType::PrivateKey),
                ..Default::default()
            },
            ..Locate::default()
        };
        let resp = kms.locate(locate, &UserId::from("tenant-b")).await?;
        let count = resp.located_items.unwrap_or(0);
        assert_eq!(
            count, 0,
            "tenant-b's Locate returned {count} objects owned by tenant-a (expected 0)"
        );
        Ok(())
    }

    /// Each tenant's `Locate` only sees its own keys even when both have keys.
    #[tokio::test]
    async fn test_transit_two_tenants_see_only_own_keys() -> KResult<()> {
        let kms = isolation_test_kms().await?;

        // Tenant A creates two transit keys; tenant B creates one.
        kms.create_key_pair(transit_create_req_for("key-a1")?, &UserId::from("tenant-a"))
            .await?;
        kms.create_key_pair(transit_create_req_for("key-a2")?, &UserId::from("tenant-a"))
            .await?;
        kms.create_key_pair(transit_create_req_for("key-b1")?, &UserId::from("tenant-b"))
            .await?;

        // Locate private keys for each tenant.
        let private_key_locate = || Locate {
            attributes: Attributes {
                object_type: Some(ObjectType::PrivateKey),
                ..Default::default()
            },
            ..Locate::default()
        };
        let a_count = kms
            .locate(private_key_locate(), &UserId::from("tenant-a"))
            .await?
            .located_items
            .unwrap_or(0);
        let b_count = kms
            .locate(private_key_locate(), &UserId::from("tenant-b"))
            .await?
            .located_items
            .unwrap_or(0);

        assert_eq!(
            a_count, 2,
            "tenant-a should locate exactly 2 private keys, got {a_count}"
        );
        assert_eq!(
            b_count, 1,
            "tenant-b should locate exactly 1 private key, got {b_count}"
        );
        Ok(())
    }

    /// A key another user tagged with the same transit name and shared with `*`
    /// must never be resolved by name for this tenant (key-substitution guard).
    #[tokio::test]
    async fn test_transit_name_lookup_ignores_wildcard_shared_keys() -> KResult<()> {
        use cosmian_kms_access::access::Access;
        use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::{
            KmipOperation, kmip_types::UniqueIdentifier,
        };

        let kms = isolation_test_kms().await?;
        let attacker = UserId::from("attacker");
        let tenant = UserId::from("tenant-a");

        let attacker_key = kms
            .create_key_pair(transit_create_req_for("x509-CA-A")?, &attacker)
            .await?;
        kms.grant_access(
            &Access {
                unique_identifier: Some(attacker_key.private_key_unique_identifier.clone()),
                user_id: "*".to_owned(),
                operation_types: vec![KmipOperation::Sign, KmipOperation::GetAttributes],
            },
            &attacker,
        )
        .await?;

        assert!(
            super::find_owned_transit_key(&kms, &tenant, "x509-CA-A")
                .await
                .map_err(|e| crate::error::KmsError::ServerError(format!("{e:?}")))?
                .is_none(),
            "a key owned by another user must not resolve by name"
        );

        let own_key = kms
            .create_key_pair(transit_create_req_for("x509-CA-A")?, &tenant)
            .await?;
        let (resolved, _) = super::find_owned_transit_key(&kms, &tenant, "x509-CA-A")
            .await
            .map_err(|e| crate::error::KmsError::ServerError(format!("{e:?}")))?
            .expect("tenant's own key");
        assert_eq!(
            UniqueIdentifier::TextString(resolved),
            own_key.private_key_unique_identifier
        );
        Ok(())
    }

    /// Revoke (cascade) a key: it leaves the Active state but keeps its tags.
    pub(crate) async fn revoke_key(
        kms: &KMS,
        user: &UserId,
        uid: super::UniqueIdentifier,
    ) -> KResult<()> {
        kms.revoke(
            super::Revoke {
                unique_identifier: Some(uid),
                revocation_reason: super::RevocationReason {
                    revocation_reason_code: super::RevocationReasonCode::CessationOfOperation,
                    revocation_message: None,
                },
                compromise_occurrence_date: None,
                cascade: true,
            },
            user,
        )
        .await?;
        Ok(())
    }

    /// Revoke then destroy without `remove`, leaving a tombstone that keeps its tags.
    pub(crate) async fn tombstone(
        kms: &KMS,
        user: &UserId,
        uid: super::UniqueIdentifier,
    ) -> KResult<()> {
        drop(revoke_key(kms, user, uid.clone()).await);
        kms.destroy(
            super::Destroy {
                unique_identifier: Some(uid),
                remove: false,
                cascade: true,
                ..Default::default()
            },
            user,
        )
        .await?;
        Ok(())
    }

    /// Step 2 (#1544): asymmetric transit creation dual-writes `_vault_transit*` + legacy
    /// `vault_transit:<name>`, handlers keep working when the mutable legacy tag is removed,
    /// and legacy asymmetric keys (KMS 5.31.0 or earlier) preserve UID/public key and verify
    /// signatures.
    #[tokio::test]
    async fn test_transit_asymmetric_protected_tags_and_legacy_continuity() -> KResult<()> {
        use actix_web::{
            App, HttpMessage,
            dev::Service,
            test as actix_test,
            web::{Data, JsonConfig},
        };
        use base64::{Engine, engine::general_purpose::STANDARD as B64};
        use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::kmip_types::LinkType;
        use openssl::{ecdsa::EcdsaSig, pkey::PKey, sha::sha256};
        use serde_json::{Value, json};

        use crate::middlewares::{AuthMethod, AuthenticatedUser};

        let kms = isolation_test_kms().await?;
        let user = UserId::from("spire-server");

        let app = actix_test::init_service(
            App::new()
                .app_data(Data::from(kms.clone()))
                .app_data(JsonConfig::default().content_type_required(false))
                .wrap_fn({
                    let u = user.clone();
                    move |req, srv| {
                        req.extensions_mut().insert(AuthenticatedUser {
                            username: u.clone(),
                            auth_method: AuthMethod::SpireToken,
                            roles: Vec::new(),
                            domain: None,
                        });
                        srv.call(req)
                    }
                })
                .service(super::create_transit_key)
                .service(super::get_transit_key)
                .service(super::list_transit_keys)
                .service(super::delete_transit_key)
                .service(super::sign_with_transit_key),
        )
        .await;

        // 1. New asymmetric key receives protected + legacy tags on both private and public keys.
        let create_resp = actix_test::call_service(
            &app,
            actix_test::TestRequest::post()
                .uri("/keys/new-ca")
                .set_json(json!({"type": "ecdsa-p256"}))
                .to_request(),
        )
        .await;
        assert_eq!(create_resp.status().as_u16(), 200);

        let (priv_uid, attrs) = super::find_owned_transit_key(&kms, &user, "new-ca")
            .await
            .map_err(|e| crate::error::KmsError::ServerError(format!("{e:?}")))?
            .expect("created transit key");
        let priv_tags = kms.database.retrieve_tags(&priv_uid).await?;
        assert!(priv_tags.contains(super::TRANSIT_SYSTEM_TAG));
        assert!(priv_tags.contains("_vault_transit:new-ca"));
        assert!(priv_tags.contains("vault_transit:new-ca"));

        let pub_uid = attrs
            .get_link(LinkType::PublicKeyLink)
            .expect("linked public key")
            .to_string();
        let pub_tags = kms.database.retrieve_tags(&pub_uid).await?;
        assert!(pub_tags.contains(super::TRANSIT_SYSTEM_TAG));
        assert!(pub_tags.contains("_vault_transit:new-ca"));
        assert!(pub_tags.contains("vault_transit:new-ca"));

        // Removing the mutable legacy tag from DB must NOT break GET, LIST, SIGN, or DELETE.
        let priv_owm = kms
            .database
            .retrieve_object(&priv_uid)
            .await?
            .expect("private key exists");
        let mut stripped = priv_tags.clone();
        stripped.remove("vault_transit:new-ca");
        kms.database
            .update_object(
                &priv_uid,
                priv_owm.object(),
                priv_owm.attributes(),
                Some(&stripped),
            )
            .await?;

        let list_resp = actix_test::call_service(
            &app,
            actix_test::TestRequest::get().uri("/keys").to_request(),
        )
        .await;
        assert_eq!(list_resp.status().as_u16(), 200);
        let list_body: Value = actix_test::read_body_json(list_resp).await;
        assert_eq!(list_body["data"]["keys"], json!(["new-ca"]));

        let digest = sha256(b"spire-x509-tbs");
        let sign_resp = actix_test::call_service(
            &app,
            actix_test::TestRequest::post()
                .uri("/sign/new-ca/sha2-256")
                .set_json(json!({"input": B64.encode(digest), "prehashed": true}))
                .to_request(),
        )
        .await;
        assert_eq!(sign_resp.status().as_u16(), 200);

        // 2. Pre-5.30 legacy key (only `vault_transit:legacy-ca`) keeps UID + public key + valid sig.
        let legacy_pair = kms
            .create_key_pair(transit_create_req_for("legacy-ca")?, &user)
            .await?;
        let legacy_priv_uid = legacy_pair.private_key_unique_identifier.to_string();

        let (resolved_uid, _) = super::find_owned_transit_key(&kms, &user, "legacy-ca")
            .await
            .map_err(|e| crate::error::KmsError::ServerError(format!("{e:?}")))?
            .expect("legacy key resolves");
        assert_eq!(resolved_uid, legacy_priv_uid);

        let get_resp = actix_test::call_service(
            &app,
            actix_test::TestRequest::get()
                .uri("/keys/legacy-ca")
                .to_request(),
        )
        .await;
        assert_eq!(get_resp.status().as_u16(), 200);
        let get_body: Value = actix_test::read_body_json(get_resp).await;
        let pub_pem = get_body["data"]["keys"]["1"]["public_key"]
            .as_str()
            .expect("public_key PEM");

        let legacy_sign_resp = actix_test::call_service(
            &app,
            actix_test::TestRequest::post()
                .uri("/sign/legacy-ca/sha2-256")
                .set_json(json!({"input": B64.encode(digest), "prehashed": true}))
                .to_request(),
        )
        .await;
        assert_eq!(legacy_sign_resp.status().as_u16(), 200);
        let sig_body: Value = actix_test::read_body_json(legacy_sign_resp).await;
        let sig_str = sig_body["data"]["signature"]
            .as_str()
            .expect("signature")
            .strip_prefix("vault:v1:")
            .expect("vault:v1: prefix");
        let sig_der = B64.decode(sig_str).expect("base64 sig");
        let pkey = PKey::public_key_from_pem(pub_pem.as_bytes()).expect("valid SPKI PEM");
        let ec_key = pkey.ec_key().expect("EC public key");
        let ecdsa_sig = EcdsaSig::from_der(&sig_der).expect("DER signature");
        assert!(
            ecdsa_sig
                .verify(&digest, &ec_key)
                .expect("verify signature"),
            "signature from legacy transit key must verify against its returned public key"
        );

        // 3. Duplicate legacy-only keys fail closed on lookup; DELETE destroys both.
        let dup1 = kms
            .create_key_pair(transit_create_req_for("dup-ca")?, &user)
            .await?;
        let dup2 = kms
            .create_key_pair(transit_create_req_for("dup-ca")?, &user)
            .await?;
        assert!(
            super::find_owned_transit_key(&kms, &user, "dup-ca")
                .await
                .is_err(),
            "duplicate legacy keys must not silently select one"
        );
        let del_resp = actix_test::call_service(
            &app,
            actix_test::TestRequest::delete()
                .uri("/keys/dup-ca")
                .to_request(),
        )
        .await;
        assert_eq!(del_resp.status().as_u16(), 204);
        for dup in [&dup1, &dup2] {
            assert!(
                kms.database
                    .retrieve_object(&dup.private_key_unique_identifier.to_string())
                    .await?
                    .is_none(),
                "DELETE must destroy every legacy duplicate"
            );
        }

        // 4. Duplicate protected keys resolve to the lowest UID; DELETE also removes a
        //    legacy-only key of the same name so it cannot resurface.
        let protected_tag = super::transit_system_tag_name("dup-protected");
        let system_tags = [super::TRANSIT_SYSTEM_TAG, protected_tag.as_str()];
        let mut protected_uids = Vec::new();
        for _ in 0..2 {
            let resp = kms
                .create_key_pair_with_system_tags(
                    transit_create_req_for("dup-protected")?,
                    &user,
                    &system_tags,
                )
                .await?;
            protected_uids.push(resp.private_key_unique_identifier.to_string());
        }
        let legacy_only = kms
            .create_key_pair(transit_create_req_for("dup-protected")?, &user)
            .await?
            .private_key_unique_identifier
            .to_string();
        let (resolved, _) = super::find_owned_transit_key(&kms, &user, "dup-protected")
            .await
            .map_err(|e| crate::error::KmsError::ServerError(format!("{e:?}")))?
            .expect("protected duplicates resolve to one key");
        assert_eq!(Some(&resolved), protected_uids.iter().min());
        let del_resp = actix_test::call_service(
            &app,
            actix_test::TestRequest::delete()
                .uri("/keys/dup-protected")
                .to_request(),
        )
        .await;
        assert_eq!(del_resp.status().as_u16(), 204);
        for uid in protected_uids.iter().chain([&legacy_only]) {
            assert!(
                kms.database.retrieve_object(uid).await?.is_none(),
                "DELETE must destroy every key tagged with the name: {uid}"
            );
        }
        let gone = actix_test::call_service(
            &app,
            actix_test::TestRequest::delete()
                .uri("/keys/dup-protected")
                .to_request(),
        )
        .await;
        assert_eq!(gone.status().as_u16(), 404);

        // 5. A tombstone (destroyed without `remove`) under the name does not block DELETE,
        //    which removes it with its public key.
        let tomb = kms
            .create_key_pair(transit_create_req_for("tomb")?, &user)
            .await?;
        tombstone(&kms, &user, tomb.private_key_unique_identifier.clone()).await?;
        let live = kms
            .create_key_pair(transit_create_req_for("tomb")?, &user)
            .await?
            .private_key_unique_identifier
            .to_string();
        let resp = actix_test::call_service(
            &app,
            actix_test::TestRequest::delete()
                .uri("/keys/tomb")
                .to_request(),
        )
        .await;
        assert_eq!(resp.status().as_u16(), 204);
        for uid in [
            live,
            tomb.private_key_unique_identifier.to_string(),
            tomb.public_key_unique_identifier.to_string(),
        ] {
            assert!(
                kms.database.retrieve_object(&uid).await?.is_none(),
                "DELETE must remove {uid}"
            );
        }

        // 5b. A name whose only key is a tombstone is freed by DELETE and can be created again.
        let dead = kms
            .create_key_pair(transit_create_req_for("dead")?, &user)
            .await?;
        tombstone(&kms, &user, dead.private_key_unique_identifier.clone()).await?;
        let resp = actix_test::call_service(
            &app,
            actix_test::TestRequest::delete()
                .uri("/keys/dead")
                .to_request(),
        )
        .await;
        assert_eq!(resp.status().as_u16(), 204);
        assert!(
            super::find_owned_transit_key(&kms, &user, "dead")
                .await
                .map_err(|e| crate::error::KmsError::ServerError(format!("{e:?}")))?
                .is_none(),
            "the name must be free after DELETE"
        );
        assert!(
            kms.database
                .retrieve_object(&dead.public_key_unique_identifier.to_string())
                .await?
                .is_none()
        );
        let recreate = actix_test::call_service(
            &app,
            actix_test::TestRequest::post()
                .uri("/keys/dead")
                .set_json(json!({"type": "ecdsa-p256"}))
                .to_request(),
        )
        .await;
        assert_eq!(recreate.status().as_u16(), 200);
        let (recreated, _) = super::find_owned_transit_key(&kms, &user, "dead")
            .await
            .map_err(|e| crate::error::KmsError::ServerError(format!("{e:?}")))?
            .expect("the name is created again");
        assert_ne!(recreated, dead.private_key_unique_identifier.to_string());

        // 5c. Same for a symmetric name whose only version is a tombstone.
        super::super::transit_encryption::create_symmetric_version(&kms, &user, "dead-sym", 1)
            .await
            .map_err(|e| crate::error::KmsError::ServerError(format!("{e:?}")))?;
        let dead_sym = super::super::transit_encryption::find_owned_symmetric_versions(
            &kms, &user, "dead-sym",
        )
        .await
        .map_err(|e| crate::error::KmsError::ServerError(format!("{e:?}")))?;
        tombstone(
            &kms,
            &user,
            super::UniqueIdentifier::TextString(dead_sym[0].uid.clone()),
        )
        .await?;
        let resp = actix_test::call_service(
            &app,
            actix_test::TestRequest::delete()
                .uri("/keys/dead-sym")
                .to_request(),
        )
        .await;
        assert_eq!(resp.status().as_u16(), 204);
        assert!(
            super::super::transit_encryption::find_owned_symmetric_versions(
                &kms, &user, "dead-sym"
            )
            .await
            .map_err(|e| crate::error::KmsError::ServerError(format!("{e:?}")))?
            .is_empty()
        );

        // 6. DELETE never touches another owner's key or tombstone, even one shared with `*`
        //    for Destroy.
        let attacker = UserId::from("attacker");
        let foreign_tomb = kms
            .create_key_pair(transit_create_req_for("shared-del")?, &attacker)
            .await?;
        tombstone(
            &kms,
            &attacker,
            foreign_tomb.private_key_unique_identifier.clone(),
        )
        .await?;
        let foreign = kms
            .create_key_pair(transit_create_req_for("shared-del")?, &attacker)
            .await?
            .private_key_unique_identifier;
        kms.grant_access(
            &cosmian_kms_access::access::Access {
                unique_identifier: Some(foreign.clone()),
                user_id: "*".to_owned(),
                operation_types: vec![
                    cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::KmipOperation::Revoke,
                    cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::KmipOperation::Destroy,
                ],
            },
            &attacker,
        )
        .await?;
        let resp = actix_test::call_service(
            &app,
            actix_test::TestRequest::delete()
                .uri("/keys/shared-del")
                .to_request(),
        )
        .await;
        assert_eq!(resp.status().as_u16(), 404);
        for uid in [
            foreign,
            foreign_tomb.private_key_unique_identifier,
            foreign_tomb.public_key_unique_identifier,
        ] {
            assert!(
                kms.database
                    .retrieve_object(&uid.to_string())
                    .await?
                    .is_some(),
                "DELETE must not touch another owner's {uid}"
            );
        }

        // 7. Among protected duplicates an Active key wins over a lower-UID revoked key, which
        //    wins over a lower-UID tombstone.
        let mut ranked = Vec::new();
        for _ in 0..3 {
            ranked.push(
                kms.create_key_pair_with_system_tags(
                    transit_create_req_for("ranked")?,
                    &user,
                    &[
                        super::TRANSIT_SYSTEM_TAG,
                        super::transit_system_tag_name("ranked").as_str(),
                    ],
                )
                .await?
                .private_key_unique_identifier,
            );
        }
        ranked.sort_by_key(ToString::to_string);
        let [lowest, middle, highest] = <[_; 3]>::try_from(ranked)
            .map_err(|_e| crate::error::KmsError::ServerError("three keys".to_owned()))?;
        tombstone(&kms, &user, lowest).await?;
        revoke_key(&kms, &user, middle.clone()).await?;
        let resolve = || async {
            super::find_owned_transit_key(&kms, &user, "ranked")
                .await
                .map_err(|e| crate::error::KmsError::ServerError(format!("{e:?}")))
                .map(|found| found.map(|(uid, _)| uid))
        };
        assert_eq!(resolve().await?, Some(highest.to_string()));
        revoke_key(&kms, &user, highest).await?;
        assert_eq!(resolve().await?, Some(middle.to_string()));
        Ok(())
    }

    /// #1887: an unknown `hash_alg` is a 400, and the reported key type is the real one, for
    /// the create-of-an-existing-key path and for a P-521 key tagged through KMIP.
    #[tokio::test]
    async fn test_transit_rejects_unknown_hash_and_reports_real_key_type() -> KResult<()> {
        use actix_web::{App, test as actix_test, web::JsonConfig};
        use serde_json::{Value, json};

        let kms = isolation_test_kms().await?;
        let user = UserId::from(kms.params.default_username.as_str());
        let app = actix_test::init_service(
            App::new()
                .app_data(actix_web::web::Data::from(kms.clone()))
                .app_data(JsonConfig::default().content_type_required(false))
                .service(super::create_transit_key)
                .service(super::get_transit_key)
                .service(super::sign_with_transit_key),
        )
        .await;
        let key_type = |body: Value| body["data"]["type"].as_str().map(ToOwned::to_owned);

        for _ in 0..2 {
            let resp = actix_test::call_service(
                &app,
                actix_test::TestRequest::post()
                    .uri("/keys/k384")
                    .set_json(json!({"type": "ecdsa-p384"}))
                    .to_request(),
            )
            .await;
            assert_eq!(resp.status().as_u16(), 200);
            let body: Value = actix_test::read_body_json(resp).await;
            assert_eq!(key_type(body).as_deref(), Some("ecdsa-p384"));
        }

        let resp = actix_test::call_service(
            &app,
            actix_test::TestRequest::post()
                .uri("/sign/k384/md5")
                .set_json(json!({"input": "AAAAAAAAAAAAAAAAAAAAAA==", "prehashed": true}))
                .to_request(),
        )
        .await;
        assert_eq!(resp.status().as_u16(), 400);

        let p521 = create_ec_key_pair_request(
            VENDOR_ID_COSMIAN,
            None,
            vec![transit_tag_name("k521").as_str()],
            RecommendedCurve::P521,
            EcKeyUsage::Sign,
            true,
            None,
        )?;
        kms.create_key_pair(p521, &user).await?;
        let resp = actix_test::call_service(
            &app,
            actix_test::TestRequest::get()
                .uri("/keys/k521")
                .to_request(),
        )
        .await;
        assert_eq!(resp.status().as_u16(), 200);
        let body: Value = actix_test::read_body_json(resp).await;
        assert_eq!(key_type(body).as_deref(), Some("ecdsa-p521"));
        Ok(())
    }
}
