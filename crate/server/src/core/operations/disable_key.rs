//! Reversible key disable / emergency kill-switch (issue #1363).
//!
//! A disabled object keeps its key material and its lifecycle state; it is only refused by every
//! cryptographic use (see [`ensure_enabled`]) until [`set_keys_disabled`] enables it again.
//! The flag is the server-owned `x-cosmian-disabled` vendor attribute, mirrored by the
//! `_disabled` system tag so that `Locate` by tag lists disabled objects.

use std::collections::HashSet;

use cosmian_kms_server_database::reexport::{
    cosmian_kmip::{
        kmip_0::kmip_types::ErrorReason,
        kmip_2_1::{KmipOperation, extra::tagging::SYSTEM_TAG_DISABLED},
        time_normalize,
    },
    cosmian_kms_interfaces::{AtomicOperation, ObjectWithMetadata},
};
use cosmian_logger::{debug, warn};
use serde::{Deserialize, Serialize};

use crate::{
    core::{
        KMS, operations::key_ops::crypto_op::VERSIONED_UPDATE_MAX_ATTEMPTS, uid_utils::ObjectHandle,
    },
    error::KmsError,
    middlewares::UserId,
    result::KResult,
};

/// Body of `POST /keys/disable` and `POST /keys/enable`: exactly one of `unique_identifier`
/// or `tags` (every listed tag must match: bulk kill-switch).
#[derive(Debug, Default, Serialize, Deserialize)]
pub(crate) struct KeyDisableRequest {
    /// The object to disable or enable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) unique_identifier: Option<String>,
    /// Disable or enable every object carrying all these tags.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) tags: Option<Vec<String>>,
}

/// Response of `POST /keys/disable` and `POST /keys/enable`.
#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct KeyDisableResponse {
    /// The objects whose flag was written (already in the requested state: still listed).
    pub(crate) unique_identifiers: Vec<String>,
}

/// Refuse the use of a disabled object. Fails closed with `Wrong_Key_Lifecycle_State`, which the
/// cloud proxies already translate (AWS XKS `InvalidStateException`, Azure EKM `KeyDisabled`).
///
/// Call it once the caller is known to be authorized on `owm`, so the refusal reveals nothing
/// to a caller that cannot use the key.
pub(crate) fn ensure_enabled(owm: &ObjectWithMetadata) -> KResult<()> {
    if owm.is_disabled() {
        return Err(disabled_error(owm.id()));
    }
    Ok(())
}

pub(crate) fn disabled_error(uid: &str) -> KmsError {
    KmsError::Kmip21Error(
        ErrorReason::Wrong_Key_Lifecycle_State,
        format!("key {uid} is disabled"),
    )
}

/// Write the flag with an optimistic-lock update: a concurrent Destroy, rotation or usage-limit
/// write between the read and this write is never overwritten with the stale snapshot.
async fn write_flag(
    kms: &KMS,
    mut owm: std::sync::Arc<ObjectWithMetadata>,
    disabled: bool,
    user: &UserId,
) -> KResult<()> {
    for attempt in 1..=VERSIONED_UPDATE_MAX_ATTEMPTS {
        let id = owm.id().to_owned();
        let mut attributes = owm.attributes().clone();
        attributes.set_disabled(disabled);
        attributes.last_change_date = Some(time_normalize()?);
        let mut tags = kms.database.retrieve_tags(&id).await?;
        if disabled {
            tags.insert(SYSTEM_TAG_DISABLED.to_owned());
        } else {
            tags.remove(SYSTEM_TAG_DISABLED);
        }
        // Keep the tag copy in the attributes in step with the index.
        attributes.set_tags(kms.vendor_id(), &tags)?;
        let mut object = owm.object().clone();
        if let Ok(object_attributes) = object.attributes_mut() {
            object_attributes.set_tags(kms.vendor_id(), &tags)?;
        }
        let operation = match owm.version() {
            Some(version) => AtomicOperation::UpdateObjectIfVersion((
                id.clone(),
                object,
                attributes,
                Some(tags),
                version,
            )),
            None => AtomicOperation::UpdateObject((id.clone(), object, attributes, Some(tags))),
        };
        match kms.database.atomic(user, &[operation]).await {
            Ok(_) => return Ok(()),
            Err(e) => {
                let e = KmsError::from(e);
                if !matches!(e, KmsError::Conflict(_)) || attempt == VERSIONED_UPDATE_MAX_ATTEMPTS {
                    return Err(e);
                }
                // Reload the committed row (not the cache) before retrying.
                owm = kms
                    .database
                    .retrieve_object(&id)
                    .await?
                    .map(std::sync::Arc::new)
                    .ok_or_else(|| KmsError::ItemNotFound(format!("object {id} not found")))?;
            }
        }
    }
    Ok(())
}

/// Disable (`disabled == true`) or enable the requested objects.
///
/// Authorization: when a Crypto Officer list is configured only an active Crypto Officer may
/// call; otherwise the object owner or a holder of the `Revoke` right (a freeze is strictly
/// weaker than a revoke). Objects the caller cannot act on are reported as not found. Every
/// target is validated before the first write, so an unsupported target (an HSM key, which
/// cannot store the flag) aborts the whole request.
pub(crate) async fn set_keys_disabled(
    kms: &KMS,
    request: KeyDisableRequest,
    disabled: bool,
    user: &UserId,
) -> KResult<KeyDisableResponse> {
    let action = if disabled { "disable" } else { "enable" };
    if kms.params.crypto_officer.is_configured() && !kms.is_crypto_officer(user).await? {
        return Err(KmsError::Unauthorized(format!(
            "{action}: only a Crypto Officer may {action} keys"
        )));
    }

    let uids: Vec<String> = match (request.unique_identifier, request.tags) {
        (Some(uid), None) => vec![uid],
        (None, Some(tags)) if !tags.is_empty() => {
            let tags: HashSet<String> = tags.into_iter().collect();
            kms.database
                .list_uids_for_tags(&tags)
                .await?
                .into_iter()
                .collect()
        }
        _ => {
            return Err(KmsError::InvalidRequest(format!(
                "{action}: provide either a unique identifier or a non-empty list of tags"
            )));
        }
    };

    let mut targets = Vec::with_capacity(uids.len());
    for uid in &uids {
        let Some(owm) = kms.database.retrieve_object_arc(uid).await? else {
            continue;
        };
        // Re-enabling is reserved to the owner when no Crypto Officer list is configured: a
        // delegate holding only `Revoke` may freeze a key, never lift the freeze.
        let may_act = if disabled || kms.params.crypto_officer.is_configured() {
            kms.user_can_perform_operation(&owm, user, &KmipOperation::Revoke)
                .await?
        } else {
            owm.owner() == user
        };
        if !may_act {
            continue;
        }
        // Checked after authorization: a tag match on an HSM key the caller cannot use must
        // neither reveal its identifier nor block the request.
        if ObjectHandle::from(uid.as_str()).is_hsm() {
            return Err(KmsError::NotSupported(format!(
                "{action}: HSM key {uid} cannot be disabled (the HSM cannot store the flag); \
                 revoke it or restrict its access instead"
            )));
        }
        targets.push(owm);
    }
    if targets.is_empty() {
        return Err(KmsError::ItemNotFound(format!(
            "{action}: no object found for the given identifier or tags"
        )));
    }

    // Every target is tried: a failed write must not leave the later ones untouched, and the
    // error names the objects left unchanged.
    let mut done = Vec::with_capacity(targets.len());
    let mut failed = Vec::new();
    for owm in targets {
        let id = owm.id().to_owned();
        if let Err(e) = write_flag(kms, owm, disabled, user).await {
            warn!("{action}: key {id} not {action}d: {e}");
            failed.push(id);
            continue;
        }
        // Audit events must survive any RUST_LOG setting: error! level is intentional.
        tracing::error!(
            target: "audit",
            user = %user,
            object_id = %id,
            "KEY_{}: object {action}d by an administrator",
            action.to_uppercase()
        );
        debug!("{action}d key {id}");
        done.push(id);
    }
    if !failed.is_empty() {
        return Err(KmsError::ServerError(format!(
            "{action}: failed for [{}]; {action}d: [{}]",
            failed.join(", "),
            done.join(", ")
        )));
    }
    Ok(KeyDisableResponse {
        unique_identifiers: done,
    })
}
