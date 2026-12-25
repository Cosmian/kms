//! Vault-compatible Transit engine — symmetric `aes256-gcm96` keys.
//!
//! Routes (mounted under `/v1/{transit_mount}/`):
//!   `POST/PUT /encrypt/{name}`      — AES-256-GCM encrypt, returns `vault:vN:<base64>`
//!   `POST/PUT /decrypt/{name}`      — decrypt a `vault:vN:<base64>` ciphertext
//!   `POST/PUT /keys/{name}/rotate`  — add a new key version
//!
//! Both verbs are registered because Vault's Go client (used by the `transit`
//! seal of `HashiCorp` Vault) sends `PUT` for every write, whereas the Vault HTTP
//! documentation and `curl` examples use `POST`.
//!
//! Each key version is a distinct KMS `SymmetricKey` carrying two tags:
//! `vault_transit:{name}` and `vault_transit_version:{n}`. Encryption uses the
//! latest version (or `key_version` when supplied); decryption selects the
//! version embedded in the ciphertext, so ciphertexts produced before a rotation
//! remain decryptable. Keys are created `sensitive` (never exportable) and the
//! cryptography runs inside the KMS (HSM-backed when the KMS key-encryption key
//! lives in an HSM).
//!
//! Ciphertext body layout matches Vault: `nonce (12 bytes) || ciphertext || tag (16 bytes)`.

use std::collections::HashMap;

use actix_web::{
    HttpRequest, post, put,
    web::{Data, Json, Path},
};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
use cosmian_kms_interfaces::UserId;
use cosmian_kms_server_database::reexport::cosmian_kmip::{
    kmip_0::kmip_types::{BlockCipherMode, State},
    kmip_2_1::{
        kmip_attributes::Attributes,
        kmip_objects::ObjectType,
        kmip_operations::{Decrypt, Encrypt},
        kmip_types::{CryptographicAlgorithm, CryptographicParameters, UniqueIdentifier},
        requests::symmetric_key_create_request,
    },
};
use cosmian_logger::{debug, trace};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::{
    error::{SpireApiError, SpireResult},
    transit::{
        TRANSIT_SYSTEM_TAG, TransitKeyInfo, TransitKeyInfoWrapper, TransitKeyVersionEntry,
        is_destroyed, state_rank, transit_system_tag_name, transit_tag_name,
    },
};
use crate::{core::KMS, error::KmsError};

/// Vault key type of the symmetric transit keys served by this module.
pub(crate) const AES256_GCM96: &str = "aes256-gcm96";

/// Protected system tag prefix carrying the Vault key version of a symmetric transit key.
const TRANSIT_VERSION_SYSTEM_TAG_PREFIX: &str = "_vault_transit_version:";

/// Legacy mutable tag prefix kept alongside [`TRANSIT_VERSION_SYSTEM_TAG_PREFIX`] for
/// compatibility with symmetric transit keys created by KMS 5.30.0 and 5.31.0.
pub(crate) const TRANSIT_VERSION_TAG_PREFIX: &str = "vault_transit_version:";

/// AES-GCM nonce length used by Vault (96 bits).
const GCM_NONCE_LEN: usize = 12;
/// AES-GCM authentication tag length used by Vault (128 bits).
const GCM_TAG_LEN: usize = 16;

/// One stored version of a symmetric transit key.
pub(crate) struct SymmetricKeyVersion {
    pub version: u32,
    pub uid: String,
    pub attributes: Attributes,
    /// Other live protected keys claiming this version (concurrent rotations); decryption
    /// tries them after `uid` so data encrypted with any of them stays readable.
    pub alternates: Vec<String>,
}

// ── Request / Response types ──────────────────────────────────────────────────

#[derive(Deserialize)]
pub(crate) struct EncryptTransitRequest {
    /// Base64-encoded plaintext. Required, but optional for serde so that a
    /// `batch_input`-only body gets the explicit "not supported" error.
    #[serde(default)]
    pub plaintext: Option<String>,
    /// Key version to encrypt with; defaults to the latest version.
    #[serde(default)]
    pub key_version: Option<u32>,
    /// Base64-encoded AEAD associated data.
    #[serde(default)]
    pub associated_data: Option<String>,
    /// Key-derivation context: derived keys are not supported, so any value is rejected.
    #[serde(default)]
    pub context: Option<String>,
    /// Batch mode is not supported, so any value is rejected rather than silently ignored.
    #[serde(default)]
    pub batch_input: Option<serde_json::Value>,
}

#[derive(Serialize)]
pub(crate) struct EncryptTransitData {
    pub ciphertext: String,
    pub key_version: u32,
}

#[derive(Serialize)]
pub(crate) struct EncryptTransitResponse {
    pub data: EncryptTransitData,
}

#[derive(Deserialize)]
pub(crate) struct DecryptTransitRequest {
    /// Vault ciphertext `vault:vN:<base64>`. Required, but optional for serde so that
    /// a `batch_input`-only body gets the explicit "not supported" error.
    #[serde(default)]
    pub ciphertext: Option<String>,
    /// Base64-encoded AEAD associated data (must match the value used to encrypt).
    #[serde(default)]
    pub associated_data: Option<String>,
    /// Key-derivation context: derived keys are not supported, so any value is rejected.
    #[serde(default)]
    pub context: Option<String>,
    /// Batch mode is not supported, so any value is rejected rather than silently ignored.
    #[serde(default)]
    pub batch_input: Option<serde_json::Value>,
}

#[derive(Serialize)]
pub(crate) struct DecryptTransitData {
    pub plaintext: String,
}

#[derive(Serialize)]
pub(crate) struct DecryptTransitResponse {
    pub data: DecryptTransitData,
}

// ── Helpers ───────────────────────────────────────────────────────────────────

fn system_version_tag(version: u32) -> String {
    format!("{TRANSIT_VERSION_SYSTEM_TAG_PREFIX}{version}")
}

fn legacy_version_tag(version: u32) -> String {
    format!("{TRANSIT_VERSION_TAG_PREFIX}{version}")
}

/// Format a Vault ciphertext: `vault:v{version}:{base64(nonce || ct || tag)}`.
fn format_ciphertext(version: u32, nonce: &[u8], ciphertext: &[u8], tag: &[u8]) -> String {
    let mut body = Vec::new();
    body.extend_from_slice(nonce);
    body.extend_from_slice(ciphertext);
    body.extend_from_slice(tag);
    format!("vault:v{version}:{}", BASE64_STANDARD.encode(body))
}

/// Parsed Vault ciphertext.
#[derive(Debug, PartialEq, Eq)]
struct ParsedCiphertext {
    version: u32,
    nonce: Vec<u8>,
    ciphertext: Vec<u8>,
    tag: Vec<u8>,
}

/// Parse `vault:v{version}:{base64(nonce || ct || tag)}`.
fn parse_ciphertext(value: &str) -> SpireResult<ParsedCiphertext> {
    let invalid =
        || SpireApiError::BadRequest("invalid ciphertext: expected vault:vN:<base64>".to_owned());
    let rest = value.strip_prefix("vault:v").ok_or_else(invalid)?;
    let (version, body) = rest.split_once(':').ok_or_else(invalid)?;
    let version: u32 = version.parse().map_err(|_e| invalid())?;
    if version == 0 {
        return Err(invalid());
    }
    let raw = BASE64_STANDARD.decode(body).map_err(|_e| invalid())?;
    if raw.len() < GCM_NONCE_LEN + GCM_TAG_LEN {
        return Err(invalid());
    }
    let (nonce, rest) = raw.split_at(GCM_NONCE_LEN);
    let (ciphertext, tag) = rest.split_at(rest.len() - GCM_TAG_LEN);
    Ok(ParsedCiphertext {
        version,
        nonce: nonce.to_vec(),
        ciphertext: ciphertext.to_vec(),
        tag: tag.to_vec(),
    })
}

/// Reject the Vault options this implementation does not support.
fn reject_unsupported_options(
    context: Option<&str>,
    batch_input: Option<&serde_json::Value>,
) -> SpireResult<()> {
    if context.is_some_and(|c| !c.is_empty()) {
        return Err(SpireApiError::BadRequest(
            "'context' is not supported: transit keys are not derived keys".to_owned(),
        ));
    }
    if batch_input.is_some_and(|b| !b.is_null()) {
        return Err(SpireApiError::BadRequest(
            "'batch_input' is not supported".to_owned(),
        ));
    }
    Ok(())
}

fn decode_associated_data(value: Option<&str>) -> SpireResult<Option<Vec<u8>>> {
    value
        .filter(|v| !v.is_empty())
        .map(|v| {
            BASE64_STANDARD.decode(v).map_err(|_e| {
                SpireApiError::BadRequest("invalid base64 in 'associated_data' field".to_owned())
            })
        })
        .transpose()
}

fn aes_gcm_parameters() -> CryptographicParameters {
    CryptographicParameters {
        cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
        block_cipher_mode: Some(BlockCipherMode::GCM),
        ..Default::default()
    }
}

/// Return every version of the symmetric transit key `name` **owned by** `user`,
/// sorted by ascending version.
///
/// Ownership is required for the same key-substitution reason as
/// [`super::transit`]'s asymmetric lookup. Both protected `_vault_transit:<name>` keys
/// and legacy (KMS 5.31.0 or earlier) `vault_transit:<name>` keys are discovered so every
/// pre-existing version stays pinned to its original UID across rotations. Version numbers
/// are read from the authoritative DB tag index (never `attributes.vendor_attributes`). Protected
/// version tags take precedence over legacy-only collisions. Several protected keys claiming one
/// version (concurrent rotations) resolve by [`state_rank`] (Active, then revoked, then destroyed),
/// then to the lowest UID, the other non-destroyed ones becoming `alternates`; several legacy-only
/// keys claiming one version fail closed as ambiguous because the legacy tags are user-editable.
pub(crate) async fn find_owned_symmetric_versions(
    kms: &KMS,
    user: &UserId,
    name: &str,
) -> SpireResult<Vec<SymmetricKeyVersion>> {
    let system_name_tag = transit_system_tag_name(name);
    let legacy_name_tag = transit_tag_name(name);

    let mut candidates: HashMap<String, (State, Attributes)> = HashMap::new();
    for tag in [&system_name_tag, &legacy_name_tag] {
        let mut filter = Attributes {
            object_type: Some(ObjectType::SymmetricKey),
            ..Default::default()
        };
        filter
            .set_tags(kms.vendor_id(), [tag.as_str()])
            .map_err(|e| {
                SpireApiError::InternalError(format!("failed to build transit key tag filter: {e}"))
            })?;
        let results = kms
            .database
            .find(Some(&filter), None, user, true, kms.vendor_id())
            .await
            .map_err(|e| SpireApiError::InternalError(e.to_string()))?;
        for (uid, state, attributes) in results {
            candidates.entry(uid).or_insert((state, attributes));
        }
    }

    // Track `(is_protected, state, SymmetricKeyVersion)` per version number so protected
    // versions win over legacy-only collisions while legacy duplicates fail closed.
    let mut by_version: HashMap<u32, (bool, State, SymmetricKeyVersion)> = HashMap::new();
    let mut legacy_collisions: Vec<u32> = Vec::new();
    for (uid, (state, attributes)) in candidates {
        let tags = kms
            .database
            .retrieve_tags(&uid)
            .await
            .map_err(|e| SpireApiError::InternalError(e.to_string()))?;
        let has_system_name = tags.contains(&system_name_tag);
        let parsed_system_version = tags.iter().find_map(|t| {
            t.strip_prefix(TRANSIT_VERSION_SYSTEM_TAG_PREFIX)?
                .parse::<u32>()
                .ok()
        });
        let (version, is_protected) = if let Some(v) = parsed_system_version {
            (v, has_system_name)
        } else if let Some(v) = tags.iter().find_map(|t| {
            t.strip_prefix(TRANSIT_VERSION_TAG_PREFIX)?
                .parse::<u32>()
                .ok()
        }) {
            (v, false)
        } else {
            continue;
        };

        let entry = SymmetricKeyVersion {
            version,
            uid,
            attributes,
            alternates: Vec::new(),
        };
        match by_version.get_mut(&version) {
            None => {
                by_version.insert(version, (is_protected, state, entry));
            }
            Some(slot) if is_protected && !slot.0 => *slot = (true, state, entry),
            Some(slot) if !is_protected && slot.0 => {}
            Some(slot) if is_protected => {
                if (state_rank(state), &entry.uid) < (state_rank(slot.1), &slot.2.uid) {
                    let (_, previous_state, previous) =
                        std::mem::replace(slot, (true, state, entry));
                    slot.2.alternates = previous.alternates;
                    if !is_destroyed(previous_state) {
                        slot.2.alternates.push(previous.uid);
                    }
                } else if !is_destroyed(state) {
                    slot.2.alternates.push(entry.uid);
                }
            }
            Some(_) => legacy_collisions.push(version),
        }
    }
    // Decided after the scan: a protected key of the version wins whatever the iteration order.
    if let Some(version) = legacy_collisions.into_iter().find(|v| {
        by_version
            .get(v)
            .is_some_and(|(protected, _, _)| !protected)
    }) {
        return Err(SpireApiError::InternalError(format!(
            "ambiguous transit key '{name}': multiple owned legacy symmetric keys match version \
             {version}"
        )));
    }

    let mut versions: Vec<SymmetricKeyVersion> =
        by_version.into_values().map(|(_, _, v)| v).collect();
    versions.sort_by_key(|v| v.version);
    Ok(versions)
}

/// Create version `version` of the symmetric transit key `name` for `user`.
pub(crate) async fn create_symmetric_version(
    kms: &KMS,
    user: &UserId,
    name: &str,
    version: u32,
) -> SpireResult<()> {
    let legacy_name_tag = transit_tag_name(name);
    let legacy_ver_tag = legacy_version_tag(version);
    let system_name_tag = transit_system_tag_name(name);
    let system_ver_tag = system_version_tag(version);
    // sensitive = true → the key can never be exported (Get/Export are refused);
    // encryption and decryption happen server-side and are unaffected.
    let create_req = symmetric_key_create_request(
        kms.vendor_id(),
        None,
        256,
        CryptographicAlgorithm::AES,
        [legacy_name_tag.as_str(), legacy_ver_tag.as_str()],
        true,
        None,
    )
    .map_err(|e| SpireApiError::InternalError(e.to_string()))?;
    kms.create_with_system_tags(
        create_req,
        user,
        &[
            TRANSIT_SYSTEM_TAG,
            system_name_tag.as_str(),
            system_ver_tag.as_str(),
        ],
    )
    .await
    .map_err(SpireApiError::from)?;
    debug!("vault transit: created {AES256_GCM96} key '{name}' version {version}");
    Ok(())
}

/// Build the Vault key-info response for a symmetric key.
///
/// For symmetric keys Vault maps each version to its creation time as a Unix timestamp.
pub(crate) fn symmetric_key_info(
    name: String,
    versions: &[SymmetricKeyVersion],
) -> TransitKeyInfoWrapper {
    let keys: HashMap<String, TransitKeyVersionEntry> = versions
        .iter()
        .map(|v| {
            let created = v
                .attributes
                .initial_date
                .map_or(0, time::OffsetDateTime::unix_timestamp);
            (
                v.version.to_string(),
                TransitKeyVersionEntry::Symmetric(created),
            )
        })
        .collect();
    TransitKeyInfoWrapper {
        data: TransitKeyInfo {
            name,
            key_type: AES256_GCM96.to_owned(),
            exportable: false,
            allow_deletion: true,
            latest_version: versions.last().map_or(1, |v| v.version),
            keys,
        },
    }
}

/// Map a KMS decryption failure to a client error without leaking oracle details.
/// Single 400 message for every ciphertext-dependent decrypt failure (malformed
/// ciphertext, unknown key version, AEAD failure), so callers cannot tell them apart.
const DECRYPT_FAILED: &str = "cipher: message authentication failed";

fn require_kms_response_data<T>(data: Option<T>, operation: &str) -> SpireResult<T> {
    data.ok_or_else(|| SpireApiError::InternalError(format!("{operation} response missing data")))
}

fn decrypt_failed(reason: &dyn std::fmt::Display) -> SpireApiError {
    debug!("vault transit: decryption failed: {reason}");
    SpireApiError::BadRequest(DECRYPT_FAILED.to_owned())
}

fn decrypt_error(e: KmsError) -> SpireApiError {
    match e {
        KmsError::Unauthorized(_) => SpireApiError::Forbidden(e.to_string()),
        other => decrypt_failed(&other),
    }
}

// ── Route handlers ────────────────────────────────────────────────────────────

/// `POST /encrypt/{name}` — encrypt with the latest (or requested) key version.
#[post("/encrypt/{name}")]
pub(crate) async fn encrypt_with_transit_key(
    req: HttpRequest,
    kms: Data<KMS>,
    name: Path<String>,
    body: Json<EncryptTransitRequest>,
) -> SpireResult<Json<EncryptTransitResponse>> {
    encrypt_impl(&req, &kms, &name.into_inner(), body.into_inner()).await
}

/// `PUT /encrypt/{name}` — same as `POST` (Vault's Go client writes with `PUT`).
#[put("/encrypt/{name}")]
pub(crate) async fn encrypt_with_transit_key_put(
    req: HttpRequest,
    kms: Data<KMS>,
    name: Path<String>,
    body: Json<EncryptTransitRequest>,
) -> SpireResult<Json<EncryptTransitResponse>> {
    encrypt_impl(&req, &kms, &name.into_inner(), body.into_inner()).await
}

async fn encrypt_impl(
    req: &HttpRequest,
    kms: &KMS,
    name: &str,
    body: EncryptTransitRequest,
) -> SpireResult<Json<EncryptTransitResponse>> {
    let user = kms.get_user(req);
    trace!(user = %user, "{} vault transit encrypt/{name}", req.method());

    reject_unsupported_options(body.context.as_deref(), body.batch_input.as_ref())?;
    let plaintext = body
        .plaintext
        .ok_or_else(|| SpireApiError::BadRequest("missing 'plaintext' field".to_owned()))?;
    let plaintext = Zeroizing::new(BASE64_STANDARD.decode(&plaintext).map_err(|_e| {
        SpireApiError::BadRequest("invalid base64 in 'plaintext' field".to_owned())
    })?);
    let associated_data = decode_associated_data(body.associated_data.as_deref())?;

    let versions = find_owned_symmetric_versions(kms, &user, name).await?;
    let key = match body.key_version.filter(|v| *v != 0) {
        Some(requested) => versions
            .iter()
            .find(|v| v.version == requested)
            .ok_or_else(|| {
                SpireApiError::BadRequest(format!(
                    "key version {requested} does not exist for transit key '{name}'"
                ))
            })?,
        None => versions
            .last()
            .ok_or_else(|| SpireApiError::NotFound(format!("encryption key '{name}' not found")))?,
    };

    let resp = kms
        .encrypt(
            Encrypt {
                unique_identifier: Some(UniqueIdentifier::TextString(key.uid.clone())),
                cryptographic_parameters: Some(aes_gcm_parameters()),
                data: Some(plaintext.into()),
                authenticated_encryption_additional_data: associated_data.map(Into::into),
                ..Default::default()
            },
            &user,
        )
        .await
        .map_err(SpireApiError::from)?;

    let missing =
        |field: &str| SpireApiError::InternalError(format!("Encrypt response missing {field}"));
    let nonce = resp.i_v_counter_nonce.ok_or_else(|| missing("nonce"))?;
    let tag = resp
        .authenticated_encryption_tag
        .ok_or_else(|| missing("authentication tag"))?;
    let ciphertext = require_kms_response_data(resp.data, "Encrypt")?;
    if nonce.len() != GCM_NONCE_LEN || tag.len() != GCM_TAG_LEN {
        return Err(SpireApiError::InternalError(format!(
            "unexpected AES-GCM nonce/tag length {}/{}",
            nonce.len(),
            tag.len()
        )));
    }

    Ok(Json(EncryptTransitResponse {
        data: EncryptTransitData {
            ciphertext: format_ciphertext(key.version, &nonce, &ciphertext, &tag),
            key_version: key.version,
        },
    }))
}

/// `POST /decrypt/{name}` — decrypt a `vault:vN:` ciphertext.
#[post("/decrypt/{name}")]
pub(crate) async fn decrypt_with_transit_key(
    req: HttpRequest,
    kms: Data<KMS>,
    name: Path<String>,
    body: Json<DecryptTransitRequest>,
) -> SpireResult<Json<DecryptTransitResponse>> {
    decrypt_impl(&req, &kms, &name.into_inner(), body.into_inner()).await
}

/// `PUT /decrypt/{name}` — same as `POST` (Vault's Go client writes with `PUT`).
#[put("/decrypt/{name}")]
pub(crate) async fn decrypt_with_transit_key_put(
    req: HttpRequest,
    kms: Data<KMS>,
    name: Path<String>,
    body: Json<DecryptTransitRequest>,
) -> SpireResult<Json<DecryptTransitResponse>> {
    decrypt_impl(&req, &kms, &name.into_inner(), body.into_inner()).await
}

async fn decrypt_impl(
    req: &HttpRequest,
    kms: &KMS,
    name: &str,
    body: DecryptTransitRequest,
) -> SpireResult<Json<DecryptTransitResponse>> {
    let user = kms.get_user(req);
    trace!(user = %user, "{} vault transit decrypt/{name}", req.method());

    reject_unsupported_options(body.context.as_deref(), body.batch_input.as_ref())?;
    let ciphertext = body
        .ciphertext
        .ok_or_else(|| SpireApiError::BadRequest("missing 'ciphertext' field".to_owned()))?;
    let parsed = parse_ciphertext(&ciphertext).map_err(|e| decrypt_failed(&e))?;
    let associated_data = decode_associated_data(body.associated_data.as_deref())?;

    let versions = find_owned_symmetric_versions(kms, &user, name).await?;
    if versions.is_empty() {
        return Err(SpireApiError::NotFound(format!(
            "encryption key '{name}' not found"
        )));
    }
    let key = versions
        .iter()
        .find(|v| v.version == parsed.version)
        .ok_or_else(|| decrypt_failed(&format!("unknown key version {}", parsed.version)))?;

    let request = Decrypt {
        unique_identifier: Some(UniqueIdentifier::TextString(key.uid.clone())),
        cryptographic_parameters: Some(aes_gcm_parameters()),
        data: Some(parsed.ciphertext),
        i_v_counter_nonce: Some(parsed.nonce.into()),
        authenticated_encryption_additional_data: associated_data.map(Into::into),
        authenticated_encryption_tag: Some(parsed.tag.into()),
        ..Default::default()
    };
    // Copy the request only when a concurrent rotation left alternate keys for this version.
    let retry = (!key.alternates.is_empty()).then(|| request.clone());
    let mut result = kms.decrypt(request, &user).await;
    if let Some(retry) = retry {
        for uid in &key.alternates {
            if result.is_ok() {
                break;
            }
            let attempt = Decrypt {
                unique_identifier: Some(UniqueIdentifier::TextString(uid.clone())),
                ..retry.clone()
            };
            // Keep the first key's error: every alternate failing is the same AEAD failure.
            if let Ok(resp) = kms.decrypt(attempt, &user).await {
                result = Ok(resp);
            }
        }
    }
    let resp = result.map_err(decrypt_error)?;

    let plaintext = require_kms_response_data(resp.data, "Decrypt")?;
    Ok(Json(DecryptTransitResponse {
        data: DecryptTransitData {
            plaintext: BASE64_STANDARD.encode(plaintext.as_slice()),
        },
    }))
}

/// `POST /keys/{name}/rotate` — create a new version of a symmetric transit key.
///
/// Asymmetric (signing) transit keys keep a single version and cannot be rotated.
#[post("/keys/{name}/rotate")]
pub(crate) async fn rotate_transit_key(
    req: HttpRequest,
    kms: Data<KMS>,
    name: Path<String>,
) -> SpireResult<Json<TransitKeyInfoWrapper>> {
    rotate_impl(&req, &kms, name.into_inner()).await
}

/// `PUT /keys/{name}/rotate` — same as `POST` (Vault's Go client writes with `PUT`).
#[put("/keys/{name}/rotate")]
pub(crate) async fn rotate_transit_key_put(
    req: HttpRequest,
    kms: Data<KMS>,
    name: Path<String>,
) -> SpireResult<Json<TransitKeyInfoWrapper>> {
    rotate_impl(&req, &kms, name.into_inner()).await
}

async fn rotate_impl(
    req: &HttpRequest,
    kms: &KMS,
    name: String,
) -> SpireResult<Json<TransitKeyInfoWrapper>> {
    let user = kms.get_user(req);
    trace!(user = %user, "{} vault transit keys/{name}/rotate", req.method());

    let latest = find_owned_symmetric_versions(kms, &user, &name)
        .await?
        .last()
        .map(|v| v.version);
    let Some(latest) = latest else {
        if super::transit::find_owned_transit_key(kms, &user, &name)
            .await?
            .is_some()
        {
            return Err(SpireApiError::BadRequest(format!(
                "transit key '{name}' is an asymmetric signing key; rotation is only supported \
                 for {AES256_GCM96} keys"
            )));
        }
        return Err(SpireApiError::NotFound(format!(
            "transit key '{name}' not found"
        )));
    };
    let next = latest.checked_add(1).ok_or_else(|| {
        SpireApiError::BadRequest(format!("transit key '{name}' cannot be rotated further"))
    })?;
    create_symmetric_version(kms, &user, &name, next).await?;

    let versions = find_owned_symmetric_versions(kms, &user, &name).await?;
    Ok(Json(symmetric_key_info(name, &versions)))
}

#[cfg(test)]
#[expect(
    clippy::panic_in_result_fn,
    reason = "test code: failures must abort the test"
)]
mod tests {
    use std::sync::Arc;

    use actix_web::{
        App, HttpMessage,
        dev::Service,
        test as actix_test,
        web::{Data, JsonConfig},
    };
    use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
    use cosmian_kms_interfaces::UserId;
    use serde_json::{Value, json};

    use super::{
        DECRYPT_FAILED, GCM_NONCE_LEN, GCM_TAG_LEN, decrypt_with_transit_key,
        decrypt_with_transit_key_put, encrypt_with_transit_key, encrypt_with_transit_key_put,
        find_owned_symmetric_versions, format_ciphertext, parse_ciphertext,
        require_kms_response_data, rotate_transit_key, rotate_transit_key_put,
    };
    use crate::{
        core::KMS,
        middlewares::{AuthMethod, AuthenticatedUser},
        result::KResult,
        routes::spire::transit::{create_transit_key, get_transit_key, list_transit_keys},
        tests::test_utils::test_kms,
    };

    #[test]
    fn ciphertext_format_roundtrip() {
        let nonce = [1_u8; GCM_NONCE_LEN];
        let tag = [2_u8; GCM_TAG_LEN];
        let ct = format_ciphertext(7, &nonce, b"secret", &tag);
        assert!(ct.starts_with("vault:v7:"));
        let parsed = parse_ciphertext(&ct).unwrap();
        assert_eq!(parsed.version, 7);
        assert_eq!(parsed.nonce, nonce);
        assert_eq!(parsed.ciphertext, b"secret");
        assert_eq!(parsed.tag, tag);
        // Empty plaintext is valid: nonce || tag only.
        let empty = parse_ciphertext(&format_ciphertext(1, &nonce, b"", &tag)).unwrap();
        assert_eq!(empty.ciphertext, Vec::<u8>::new());
    }

    #[test]
    fn ciphertext_parse_rejects_malformed_values() {
        let short = BASE64_STANDARD.encode([0_u8; GCM_NONCE_LEN + GCM_TAG_LEN - 1]);
        let ok_body = BASE64_STANDARD.encode([0_u8; GCM_NONCE_LEN + GCM_TAG_LEN]);
        for bad in [
            String::new(),
            "vault:v1".to_owned(),
            format!("vault:1:{ok_body}"),
            format!("vault:v0:{ok_body}"),
            format!("vault:vx:{ok_body}"),
            format!("vault:v-1:{ok_body}"),
            format!("vault:v1:{short}"),
            "vault:v1:!!notbase64".to_owned(),
            format!("other:v1:{ok_body}"),
        ] {
            assert!(parse_ciphertext(&bad).is_err(), "accepted {bad:?}");
        }
    }

    #[test]
    fn missing_kms_response_data_is_an_error() {
        let error = require_kms_response_data::<()>(None, "Encrypt")
            .expect_err("missing response data must be rejected");
        assert!(error.to_string().contains("Encrypt response missing data"));
    }

    /// Call one transit route as `user` (injected as the authenticated identity).
    async fn call(
        kms: &Arc<KMS>,
        user: &str,
        method: &str,
        uri: &str,
        body: Option<Value>,
    ) -> (u16, Value) {
        let username = UserId::from(user);
        let app = actix_test::init_service(
            App::new()
                .app_data(Data::from(kms.clone()))
                .app_data(JsonConfig::default().content_type_required(false))
                .wrap_fn(move |req, srv| {
                    req.extensions_mut().insert(AuthenticatedUser {
                        username: username.clone(),
                        auth_method: AuthMethod::SpireToken,
                        roles: Vec::new(),
                        domain: None,
                    });
                    srv.call(req)
                })
                .service(create_transit_key)
                .service(get_transit_key)
                .service(list_transit_keys)
                .service(rotate_transit_key)
                .service(rotate_transit_key_put)
                .service(encrypt_with_transit_key)
                .service(encrypt_with_transit_key_put)
                .service(decrypt_with_transit_key)
                .service(decrypt_with_transit_key_put),
        )
        .await;
        let req = match method {
            "PUT" => actix_test::TestRequest::put(),
            "GET" => actix_test::TestRequest::get(),
            _ => actix_test::TestRequest::post(),
        }
        .uri(uri);
        let req = match body {
            Some(b) => req.set_json(b),
            None => req,
        };
        let resp = actix_test::call_service(&app, req.to_request()).await;
        let status = resp.status().as_u16();
        let bytes = actix_test::read_body(resp).await;
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    fn b64(data: &[u8]) -> String {
        BASE64_STANDARD.encode(data)
    }

    async fn encrypt(kms: &Arc<KMS>, user: &str, key: &str, body: Value) -> (u16, Value) {
        call(kms, user, "PUT", &format!("/encrypt/{key}"), Some(body)).await
    }

    /// Encrypt with one specific key UID and format the result as a `vault:v{version}:`
    /// ciphertext, bypassing the version selection of the route.
    async fn encrypt_with_uid(
        kms: &KMS,
        user: &UserId,
        uid: &str,
        version: u32,
        plaintext: &[u8],
    ) -> KResult<String> {
        use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::{
            kmip_operations::Encrypt, kmip_types::UniqueIdentifier,
        };
        let enc = kms
            .encrypt(
                Encrypt {
                    unique_identifier: Some(UniqueIdentifier::TextString(uid.to_owned())),
                    cryptographic_parameters: Some(super::aes_gcm_parameters()),
                    data: Some(plaintext.to_vec().into()),
                    ..Default::default()
                },
                user,
            )
            .await?;
        let missing = |field: &str| crate::error::KmsError::ServerError(format!("no {field}"));
        Ok(format_ciphertext(
            version,
            &enc.i_v_counter_nonce.ok_or_else(|| missing("nonce"))?,
            &enc.data.ok_or_else(|| missing("ciphertext"))?,
            &enc.authenticated_encryption_tag
                .ok_or_else(|| missing("tag"))?,
        ))
    }

    async fn decrypt(kms: &Arc<KMS>, user: &str, key: &str, body: Value) -> (u16, Value) {
        call(kms, user, "PUT", &format!("/decrypt/{key}"), Some(body)).await
    }

    fn ciphertext(resp: &Value) -> String {
        resp["data"]["ciphertext"].as_str().unwrap().to_owned()
    }

    #[tokio::test]
    async fn encrypt_decrypt_roundtrip_with_vault_format() -> KResult<()> {
        let kms = test_kms().await?;
        // An empty body creates Vault's default key type.
        let (status, created) = call(&kms, "alice", "POST", "/keys/unseal", Some(json!({}))).await;
        assert_eq!(status, 200, "{created}");
        assert_eq!(created["data"]["type"], "aes256-gcm96");

        let (status, enc) = encrypt(
            &kms,
            "alice",
            "unseal",
            json!({"plaintext": b64(b"root key")}),
        )
        .await;
        assert_eq!(status, 200, "{enc}");
        let ct = ciphertext(&enc);
        assert!(ct.starts_with("vault:v1:"), "{ct}");
        assert_eq!(enc["data"]["key_version"], 1);
        // Vault's transit seal splits on ':' and expects exactly 3 parts.
        assert_eq!(ct.split(':').count(), 3);

        // POST and PUT are both accepted.
        let (status, dec) = call(
            &kms,
            "alice",
            "POST",
            "/decrypt/unseal",
            Some(json!({"ciphertext": ct})),
        )
        .await;
        assert_eq!(status, 200, "{dec}");
        assert_eq!(dec["data"]["plaintext"], b64(b"root key"));

        // Fresh nonce per call.
        let (_, enc2) = encrypt(
            &kms,
            "alice",
            "unseal",
            json!({"plaintext": b64(b"root key")}),
        )
        .await;
        assert_ne!(ciphertext(&enc2), ct);
        Ok(())
    }

    #[tokio::test]
    async fn rotation_keeps_old_ciphertexts_decryptable() -> KResult<()> {
        let kms = test_kms().await?;
        call(
            &kms,
            "alice",
            "POST",
            "/keys/k",
            Some(json!({"type": "aes256-gcm96"})),
        )
        .await;
        let (_, enc_v1) = encrypt(&kms, "alice", "k", json!({"plaintext": b64(b"v1 data")})).await;

        let (status, rotated) = call(&kms, "alice", "PUT", "/keys/k/rotate", None).await;
        assert_eq!(status, 200, "{rotated}");
        assert_eq!(rotated["data"]["latest_version"], 2);

        let (_, enc_v2) = encrypt(&kms, "alice", "k", json!({"plaintext": b64(b"v2 data")})).await;
        assert!(ciphertext(&enc_v2).starts_with("vault:v2:"));

        // Explicit older version.
        let (status, enc_old) = encrypt(
            &kms,
            "alice",
            "k",
            json!({"plaintext": b64(b"x"), "key_version": 1}),
        )
        .await;
        assert_eq!(status, 200, "{enc_old}");
        assert!(ciphertext(&enc_old).starts_with("vault:v1:"));

        for (enc, expected) in [(&enc_v1, b"v1 data"), (&enc_v2, b"v2 data")] {
            let (status, dec) =
                decrypt(&kms, "alice", "k", json!({"ciphertext": ciphertext(enc)})).await;
            assert_eq!(status, 200, "{dec}");
            assert_eq!(dec["data"]["plaintext"], b64(expected));
        }

        let (status, info) = call(&kms, "alice", "GET", "/keys/k", None).await;
        assert_eq!(status, 200);
        assert_eq!(info["data"]["latest_version"], 2);
        assert!(info["data"]["keys"]["1"].is_i64());
        assert!(info["data"]["keys"]["2"].is_i64());

        let (_, list) = call(&kms, "alice", "GET", "/keys", None).await;
        assert_eq!(list["data"]["keys"], json!(["k"]));
        Ok(())
    }

    #[tokio::test]
    async fn invalid_requests_are_rejected() -> KResult<()> {
        let kms = test_kms().await?;
        call(
            &kms,
            "alice",
            "POST",
            "/keys/k",
            Some(json!({"type": "aes256-gcm96"})),
        )
        .await;
        let (_, enc) = encrypt(
            &kms,
            "alice",
            "k",
            json!({"plaintext": b64(b"data"), "associated_data": b64(b"aad")}),
        )
        .await;
        let ct = ciphertext(&enc);

        // AAD must match.
        let (status, dec) = decrypt(
            &kms,
            "alice",
            "k",
            json!({"ciphertext": ct, "associated_data": b64(b"aad")}),
        )
        .await;
        assert_eq!(status, 200, "{dec}");
        let (status, _) = decrypt(&kms, "alice", "k", json!({"ciphertext": ct})).await;
        assert_eq!(status, 400);

        // Tampered ciphertext body.
        let mut raw = BASE64_STANDARD
            .decode(ct.trim_start_matches("vault:v1:"))
            .unwrap();
        raw[GCM_NONCE_LEN] ^= 1;
        let tampered = format!("vault:v1:{}", b64(&raw));
        let (status, _) = decrypt(
            &kms,
            "alice",
            "k",
            json!({"ciphertext": tampered, "associated_data": b64(b"aad")}),
        )
        .await;
        assert_eq!(status, 400);

        // Unknown version, unknown key, unsupported options, bad base64.
        let other_version = ct.replacen("vault:v1:", "vault:v9:", 1);
        assert_eq!(
            decrypt(&kms, "alice", "k", json!({"ciphertext": other_version}))
                .await
                .0,
            400
        );
        assert_eq!(
            encrypt(&kms, "alice", "nope", json!({"plaintext": b64(b"x")}))
                .await
                .0,
            404
        );
        assert_eq!(
            encrypt(
                &kms,
                "alice",
                "k",
                json!({"plaintext": b64(b"x"), "key_version": 5})
            )
            .await
            .0,
            400
        );
        assert_eq!(
            encrypt(
                &kms,
                "alice",
                "k",
                json!({"plaintext": b64(b"x"), "context": "Y3R4"})
            )
            .await
            .0,
            400
        );
        assert_eq!(
            encrypt(
                &kms,
                "alice",
                "k",
                json!({"plaintext": "x", "batch_input": [{}]})
            )
            .await
            .0,
            400
        );
        assert_eq!(
            encrypt(&kms, "alice", "k", json!({"plaintext": "%%"}))
                .await
                .0,
            400
        );
        assert_eq!(
            call(&kms, "alice", "POST", "/keys/nope/rotate", None)
                .await
                .0,
            404
        );
        Ok(())
    }

    #[tokio::test]
    async fn decrypt_failures_share_one_error_message() -> KResult<()> {
        let kms = test_kms().await?;
        call(&kms, "alice", "POST", "/keys/k", Some(json!({}))).await;
        let (_, enc) = encrypt(&kms, "alice", "k", json!({"plaintext": b64(b"data")})).await;
        let ct = ciphertext(&enc);
        let mut raw = BASE64_STANDARD
            .decode(ct.trim_start_matches("vault:v1:"))
            .unwrap();
        raw[GCM_NONCE_LEN] ^= 1;

        for bad in [
            format!("vault:v1:{}", b64(&raw)),
            ct.replacen("vault:v1:", "vault:v9:", 1),
            ct.replacen("vault:", "xxx:", 1),
            ct[..20].to_owned(),
        ] {
            let (status, body) = decrypt(&kms, "alice", "k", json!({"ciphertext": bad})).await;
            assert_eq!(status, 400, "{bad}");
            assert_eq!(body, json!({"errors": [DECRYPT_FAILED]}), "{bad}");
        }
        Ok(())
    }

    #[tokio::test]
    async fn unsupported_options_are_rejected_explicitly() -> KResult<()> {
        let kms = test_kms().await?;
        call(&kms, "alice", "POST", "/keys/k", Some(json!({}))).await;
        let (_, enc) = encrypt(&kms, "alice", "k", json!({"plaintext": b64(b"data")})).await;
        let ct = ciphertext(&enc);

        let batch = json!({"errors": ["'batch_input' is not supported"]});
        let context =
            json!({"errors": ["'context' is not supported: transit keys are not derived keys"]});
        let cases = [
            (
                "/encrypt/k",
                json!({"batch_input": [{"plaintext": b64(b"x")}]}),
                &batch,
            ),
            (
                "/decrypt/k",
                json!({"batch_input": [{"ciphertext": ct}]}),
                &batch,
            ),
            (
                "/decrypt/k",
                json!({"ciphertext": ct, "batch_input": [{}]}),
                &batch,
            ),
            (
                "/decrypt/k",
                json!({"ciphertext": ct, "context": "Y3R4"}),
                &context,
            ),
        ];
        for (uri, body, expected) in cases {
            let (status, resp) = call(&kms, "alice", "PUT", uri, Some(body.clone())).await;
            assert_eq!(status, 400, "{uri} {body}");
            assert_eq!(&resp, expected, "{uri} {body}");
        }

        // A body without the required field gets a Vault-formatted error.
        assert_eq!(
            encrypt(&kms, "alice", "k", json!({})).await,
            (400, json!({"errors": ["missing 'plaintext' field"]}))
        );
        assert_eq!(
            decrypt(&kms, "alice", "k", json!({})).await,
            (400, json!({"errors": ["missing 'ciphertext' field"]}))
        );
        Ok(())
    }

    #[tokio::test]
    async fn asymmetric_keys_cannot_encrypt_or_rotate() -> KResult<()> {
        let kms = test_kms().await?;
        call(
            &kms,
            "alice",
            "POST",
            "/keys/sig",
            Some(json!({"type": "ecdsa-p256"})),
        )
        .await;
        assert_eq!(
            call(&kms, "alice", "POST", "/keys/sig/rotate", None)
                .await
                .0,
            400
        );
        assert_eq!(
            encrypt(&kms, "alice", "sig", json!({"plaintext": b64(b"x")}))
                .await
                .0,
            404
        );
        // Re-creating with another type is a no-op that reports the existing type.
        let (_, again) = call(&kms, "alice", "POST", "/keys/sig", Some(json!({}))).await;
        assert_eq!(again["data"]["type"], "ecdsa-p256");
        Ok(())
    }

    #[tokio::test]
    async fn keys_are_isolated_between_owners() -> KResult<()> {
        let kms = test_kms().await?;
        call(
            &kms,
            "tenant-a",
            "POST",
            "/keys/shared-name",
            Some(json!({})),
        )
        .await;
        let (_, enc) = encrypt(
            &kms,
            "tenant-a",
            "shared-name",
            json!({"plaintext": b64(b"a")}),
        )
        .await;

        assert!(
            find_owned_symmetric_versions(&kms, &UserId::from("tenant-b"), "shared-name")
                .await
                .unwrap()
                .is_empty()
        );
        let ct = ciphertext(&enc);
        assert_eq!(
            decrypt(&kms, "tenant-b", "shared-name", json!({"ciphertext": ct}))
                .await
                .0,
            404
        );
        assert_eq!(
            encrypt(
                &kms,
                "tenant-b",
                "shared-name",
                json!({"plaintext": b64(b"b")})
            )
            .await
            .0,
            404
        );
        assert_eq!(
            call(&kms, "tenant-b", "POST", "/keys/shared-name/rotate", None)
                .await
                .0,
            404
        );

        // Tenant B's own key of the same name cannot decrypt tenant A's ciphertext.
        call(
            &kms,
            "tenant-b",
            "POST",
            "/keys/shared-name",
            Some(json!({})),
        )
        .await;
        assert_eq!(
            decrypt(&kms, "tenant-b", "shared-name", json!({"ciphertext": ct}))
                .await
                .0,
            400
        );
        Ok(())
    }

    /// Step 2 (#1544): nightly symmetric keys carrying legacy `vault_transit:<name>` +
    /// `vault_transit_version:<n>` stay pinned to their original UIDs after rotation to
    /// protected v3, old v1/v2 ciphertexts still decrypt, and duplicate same-tier versions
    /// fail closed instead of silently selecting a UID.
    #[tokio::test]
    async fn nightly_symmetric_versions_pinned_across_rotation_and_ambiguity_refused() -> KResult<()>
    {
        use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::{
            kmip_types::CryptographicAlgorithm, requests::symmetric_key_create_request,
        };

        use super::{TRANSIT_SYSTEM_TAG, legacy_version_tag, transit_tag_name};

        let kms = test_kms().await?;
        let user = UserId::from("vault-unseal");

        // Seed nightly legacy v1 and v2 directly via KMIP Create (no `_vault_transit*` tags).
        let seed_legacy = |ver: u32| -> KResult<
            cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::kmip_operations::Create,
        > {
            let name_tag = transit_tag_name("unseal");
            let ver_tag = legacy_version_tag(ver);
            symmetric_key_create_request(
                kms.vendor_id(),
                None,
                256,
                CryptographicAlgorithm::AES,
                [name_tag.as_str(), ver_tag.as_str()],
                true,
                None,
            )
            .map_err(|e| crate::error::KmsError::InvalidRequest(e.to_string()))
        };
        let uid_v1 = kms
            .create(seed_legacy(1)?, &user)
            .await?
            .unique_identifier
            .to_string();
        let uid_v2 = kms
            .create(seed_legacy(2)?, &user)
            .await?
            .unique_identifier
            .to_string();

        // Encrypt ciphertexts under v1 and v2 before rotation.
        let (s1, enc_v1) = encrypt(
            &kms,
            "vault-unseal",
            "unseal",
            json!({"plaintext": b64(b"seal-v1"), "key_version": 1}),
        )
        .await;
        assert_eq!(s1, 200, "{enc_v1}");
        let ct_v1 = ciphertext(&enc_v1);
        assert!(ct_v1.starts_with("vault:v1:"));

        let (s2, enc_v2) = encrypt(
            &kms,
            "vault-unseal",
            "unseal",
            json!({"plaintext": b64(b"seal-v2"), "key_version": 2}),
        )
        .await;
        assert_eq!(s2, 200, "{enc_v2}");
        let ct_v2 = ciphertext(&enc_v2);
        assert!(ct_v2.starts_with("vault:v2:"));

        // Rotate: creates v3 with protected `_vault_transit*` tags + legacy aliases.
        let (sr, rot) = call(&kms, "vault-unseal", "POST", "/keys/unseal/rotate", None).await;
        assert_eq!(sr, 200, "{rot}");
        assert_eq!(rot["data"]["latest_version"], 3);

        let versions = find_owned_symmetric_versions(&kms, &user, "unseal")
            .await
            .map_err(|e| crate::error::KmsError::ServerError(format!("{e:?}")))?;
        assert_eq!(versions.len(), 3);
        assert_eq!(
            (versions[0].version, versions[0].uid.as_str()),
            (1, uid_v1.as_str())
        );
        assert_eq!(
            (versions[1].version, versions[1].uid.as_str()),
            (2, uid_v2.as_str())
        );
        assert_eq!(versions[2].version, 3);

        let v3_tags = kms.database.retrieve_tags(&versions[2].uid).await?;
        assert!(v3_tags.contains(TRANSIT_SYSTEM_TAG));
        assert!(v3_tags.contains("_vault_transit:unseal"));
        assert!(v3_tags.contains("_vault_transit_version:3"));
        assert!(v3_tags.contains("vault_transit:unseal"));
        assert!(v3_tags.contains("vault_transit_version:3"));

        // Old v1 and v2 ciphertexts still decrypt to the original plaintexts.
        let (d1, dec1) =
            decrypt(&kms, "vault-unseal", "unseal", json!({"ciphertext": ct_v1})).await;
        assert_eq!(d1, 200, "{dec1}");
        assert_eq!(dec1["data"]["plaintext"], b64(b"seal-v1"));

        let (d2, dec2) =
            decrypt(&kms, "vault-unseal", "unseal", json!({"ciphertext": ct_v2})).await;
        assert_eq!(d2, 200, "{dec2}");
        assert_eq!(dec2["data"]["plaintext"], b64(b"seal-v2"));

        // Encrypt/decrypt under new protected v3 works too.
        let (s3, enc_v3) = encrypt(
            &kms,
            "vault-unseal",
            "unseal",
            json!({"plaintext": b64(b"seal-v3")}),
        )
        .await;
        assert_eq!(s3, 200, "{enc_v3}");
        let ct_v3 = ciphertext(&enc_v3);
        assert!(ct_v3.starts_with("vault:v3:"));
        let (d3, dec3) =
            decrypt(&kms, "vault-unseal", "unseal", json!({"ciphertext": ct_v3})).await;
        assert_eq!(d3, 200, "{dec3}");
        assert_eq!(dec3["data"]["plaintext"], b64(b"seal-v3"));

        // A user-planted legacy key claiming version 3 cannot collide with protected v3.
        kms.create(seed_legacy(3)?, &user).await?;
        let after_collision = find_owned_symmetric_versions(&kms, &user, "unseal")
            .await
            .map_err(|e| crate::error::KmsError::ServerError(format!("{e:?}")))?;
        assert_eq!(after_collision[2].uid, versions[2].uid);

        // A second protected v3 (concurrent rotations) resolves to the lowest UID.
        super::create_symmetric_version(&kms, &user, "unseal", 3)
            .await
            .map_err(|e| crate::error::KmsError::ServerError(format!("{e:?}")))?;
        let v3_uids = kms
            .database
            .list_uids_for_tags(&std::collections::HashSet::from([
                "_vault_transit:unseal".to_owned(),
                "_vault_transit_version:3".to_owned(),
            ]))
            .await?;
        assert_eq!(v3_uids.len(), 2);
        let after_dup = find_owned_symmetric_versions(&kms, &user, "unseal")
            .await
            .map_err(|e| crate::error::KmsError::ServerError(format!("{e:?}")))?;
        assert_eq!(after_dup.len(), 3);
        assert_eq!(Some(&after_dup[2].uid), v3_uids.iter().min());

        // A second planted legacy v3 never makes the protected v3 ambiguous, whatever the
        // candidate iteration order.
        kms.create(seed_legacy(3)?, &user).await?;
        for _ in 0..32 {
            let resolved = find_owned_symmetric_versions(&kms, &user, "unseal")
                .await
                .map_err(|e| crate::error::KmsError::ServerError(format!("{e:?}")))?;
            assert_eq!(Some(&resolved[2].uid), v3_uids.iter().min());
        }

        // Data encrypted with the protected v3 that lost the tie-break still decrypts.
        let mut v3_sorted: Vec<&String> = v3_uids.iter().collect();
        v3_sorted.sort();
        let (lowest_v3, highest_v3) = (v3_sorted[0].clone(), v3_sorted[1].clone());
        let ct_loser = encrypt_with_uid(&kms, &user, &highest_v3, 3, b"seal-v3-loser").await?;
        let (dl, decl) = decrypt(
            &kms,
            "vault-unseal",
            "unseal",
            json!({"ciphertext": ct_loser}),
        )
        .await;
        assert_eq!(dl, 200, "{decl}");
        assert_eq!(decl["data"]["plaintext"], b64(b"seal-v3-loser"));

        // A ciphertext no v3 key opens still yields the single opaque error.
        let mut raw = BASE64_STANDARD
            .decode(ct_loser.trim_start_matches("vault:v3:"))
            .map_err(|e| crate::error::KmsError::ServerError(e.to_string()))?;
        raw[GCM_NONCE_LEN] ^= 1;
        let (dt, dect) = decrypt(
            &kms,
            "vault-unseal",
            "unseal",
            json!({"ciphertext": format!("vault:v3:{}", b64(&raw))}),
        )
        .await;
        assert_eq!(dt, 400, "{dect}");
        assert_eq!(dect, json!({"errors": [DECRYPT_FAILED]}));

        // A destroyed (not removed) lowest v3 ranks after the live one: encrypt and decrypt
        // still work through the live v3.
        super::super::transit::tests::tombstone(
            &kms,
            &user,
            cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::kmip_types::UniqueIdentifier::TextString(lowest_v3),
        )
        .await?;
        for _ in 0..32 {
            let ranked = find_owned_symmetric_versions(&kms, &user, "unseal")
                .await
                .map_err(|e| crate::error::KmsError::ServerError(format!("{e:?}")))?;
            assert_eq!(ranked[2].uid, highest_v3);
            assert_eq!(ranked[2].alternates, Vec::<String>::new());
        }

        // A third protected v3 appears; the lower-UID one of the two live v3 is revoked: the
        // Active one wins, the revoked one stays a decryption alternate.
        super::create_symmetric_version(&kms, &user, "unseal", 3)
            .await
            .map_err(|e| crate::error::KmsError::ServerError(format!("{e:?}")))?;
        let third_v3 = kms
            .database
            .list_uids_for_tags(&std::collections::HashSet::from([
                "_vault_transit:unseal".to_owned(),
                "_vault_transit_version:3".to_owned(),
            ]))
            .await?
            .into_iter()
            .find(|uid| !v3_uids.contains(uid))
            .expect("third v3");
        let (revoked_v3, active_v3) = if third_v3 < highest_v3 {
            (third_v3, highest_v3.clone())
        } else {
            (highest_v3.clone(), third_v3)
        };
        let ct_revoked = encrypt_with_uid(&kms, &user, &revoked_v3, 3, b"seal-v3-revoked").await?;
        super::super::transit::tests::revoke_key(
            &kms,
            &user,
            cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::kmip_types::UniqueIdentifier::TextString(revoked_v3.clone()),
        )
        .await?;
        for _ in 0..32 {
            let ranked = find_owned_symmetric_versions(&kms, &user, "unseal")
                .await
                .map_err(|e| crate::error::KmsError::ServerError(format!("{e:?}")))?;
            assert_eq!(ranked[2].uid, active_v3);
            assert_eq!(ranked[2].alternates, vec![revoked_v3.clone()]);
        }
        let (dr, decr) = decrypt(
            &kms,
            "vault-unseal",
            "unseal",
            json!({"ciphertext": ct_revoked}),
        )
        .await;
        assert_eq!(dr, 200, "{decr}");
        assert_eq!(decr["data"]["plaintext"], b64(b"seal-v3-revoked"));
        let (sl, enc_live) = encrypt(
            &kms,
            "vault-unseal",
            "unseal",
            json!({"plaintext": b64(b"seal-v3-live")}),
        )
        .await;
        assert_eq!(sl, 200, "{enc_live}");
        let (dlive, dec_live) = decrypt(
            &kms,
            "vault-unseal",
            "unseal",
            json!({"ciphertext": ciphertext(&enc_live)}),
        )
        .await;
        assert_eq!(dlive, 200, "{dec_live}");
        assert_eq!(dec_live["data"]["plaintext"], b64(b"seal-v3-live"));

        // Two legacy-only keys claiming version 1 fail closed as ambiguous.
        kms.create(seed_legacy(1)?, &user).await?;
        assert!(
            find_owned_symmetric_versions(&kms, &user, "unseal")
                .await
                .is_err(),
            "duplicate legacy keys sharing a version number must fail closed"
        );
        Ok(())
    }
}
