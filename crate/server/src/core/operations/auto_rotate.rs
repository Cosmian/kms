//! Auto-rotation scheduler.
//!
//! This module provides:
//! - [`run_auto_rotation`] — iterates keys due for rotation and triggers re-key operations.
//! - [`dispatch_renewal_warnings`] — sends notifications when keys approach their rotation date.

use cosmian_kms_access::events::EventType;
use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::{
    kmip_objects::ObjectType,
    kmip_operations::{ReCertify, ReKey, ReKeyKeyPair, ReKeyKeyPairResponse},
    kmip_types::UniqueIdentifier,
};
use cosmian_logger::{debug, info, warn};

use crate::{
    core::{
        KMS,
        operations::{
            recertify::recertify,
            rekey::{rekey, rekey_keypair},
        },
        uid_utils::ObjectHandle,
    },
    error::KmsError,
    middlewares::UserId,
    result::KResult,
};

/// Threshold days at which renewal warnings are emitted before the next scheduled rotation.
///
/// Ordered ascending so that `.find(|&&t| days <= t)` returns the most specific (smallest)
/// matching threshold — e.g. a key due in 5 days matches threshold 7, not 30.
const WARNING_THRESHOLDS_DAYS: [i64; 3] = [1, 7, 30];

/// Age after which a renewal-warning record is purged: longer than a key stays at one
/// threshold (23 days, from 30 to 7).
const WARNING_RECORD_RETENTION_DAYS: i64 = 31;

/// Rotate all keys that are past their scheduled rotation time.
///
/// Queries the database for Active keys whose `rotate_interval` has elapsed
/// since their last rotation (or since `initial_date` for the first rotation),
/// then issues a `ReKey` or `ReKeyKeyPair` on behalf of the key owner.
///
/// Each key is rotated independently: a failure on one key never blocks the others.
/// A key whose rotation fails with `Conflict` (modified concurrently) is skipped without a metric;
/// if it is still due, the next check rotates it.
/// HSM-resident keys (UID prefix `hsm::`) are rotated on the HSM: AES keys via
/// `C_GenerateKey`, key pairs via `C_GenerateKeyPair`; the scheduler acts as the HSM admin.
///
/// # Metrics
///
/// Increments the `kms.key.auto_rotation` `OTel` counter on each rotation that succeeds or fails
/// (a `Conflict` skip is not counted), labeled
/// with `uid`, `algorithm`, and `outcome` (`"success"` / `"failure"`).
pub(crate) async fn run_auto_rotation(kms: &KMS) {
    let now = time::OffsetDateTime::now_utc();
    let due_keys = match kms.database.find_due_for_rotation(now).await {
        Ok(keys) => keys,
        Err(e) => {
            warn!("[auto-rotate] Failed to query keys due for rotation: {e}");
            return;
        }
    };

    if due_keys.is_empty() {
        debug!("[auto-rotate] No keys due for rotation at {now}");
        return;
    }
    info!(
        "[auto-rotate] Found {} key(s) due for rotation",
        due_keys.len()
    );

    for (uid, owner) in &due_keys {
        if let Err(e) = Box::pin(rotate_one_key(
            kms,
            ObjectHandle::from(uid),
            &UserId::from(owner.as_str()),
        ))
        .await
        {
            // Logged inside rotate_one_key; the outer loop continues.
            debug!("[auto-rotate] rotate_one_key returned: {e}");
        }
    }
}

/// Attempt to rotate a single key, returning `Ok(())` on success.
///
/// After a successful rotation the replacement key inherits the original key's
/// rotation policy (`rotate_automatic = true`, `rotate_interval`, `rotate_offset`)
/// so that auto-rotation continues indefinitely — matching the behaviour of
/// AWS KMS, Azure Key Vault, and GCP Cloud KMS.
///
/// Errors are also logged as `warn!` here so the caller loop can continue.
async fn rotate_one_key(kms: &KMS, handle: ObjectHandle<'_>, owner: &UserId) -> KResult<()> {
    let uid = handle.as_str();
    // Retrieve the object to determine its type, algorithm, and rotation policy.
    // We capture the policy here so the replacement can be re-armed after rotation.
    let owm = match kms.database.retrieve_object_arc(uid).await {
        Ok(Some(owm)) => owm,
        Ok(None) => {
            warn!("[auto-rotate] Key {uid} not found; skipping");
            return Ok(());
        }
        Err(e) => {
            warn!("[auto-rotate] Failed to retrieve key {uid}: {e}; skipping");
            return Ok(());
        }
    };

    let object_type = owm.object().object_type();
    let algorithm = owm
        .attributes()
        .cryptographic_algorithm
        .map_or_else(|| "unknown".to_owned(), |a| format!("{a:?}"));

    // Capture the rotation policy before dispatching so we can re-arm the replacement.
    // The HSM re-key re-stamps CKA_START_DATE/CKA_END_DATE on the replacement itself;
    // HsmStore::update_object cannot persist a re-armed policy.
    let old_policy = if handle.is_hsm() {
        None
    } else {
        owm.attributes()
            .rotate_interval
            .filter(|&i| i > 0)
            .map(|interval| (interval, owm.attributes().rotate_offset))
    };

    // The Rotate Offset is the Offset of the re-key (KMIP 2.1 §4.54): the replacement's
    // Activation Date is now + Offset and, when the old key has an Activation Date, its other
    // dates shift by as much (Tables 298/303/308). Without a Rotate Offset (0), a chain never
    // inherits an elapsed Deactivation Date. HSM re-keys refuse an Offset: they stamp their
    // own dates.
    let offset = (!handle.is_hsm()).then(|| owm.attributes().rotate_offset.unwrap_or(0));

    // Dispatch to the appropriate KMIP rotation operation and return the new key's UID (and
    // the new pair for a key pair).
    let new_uid_result: KResult<Rotated> = match object_type {
        ObjectType::SymmetricKey => {
            let request = ReKey {
                unique_identifier: Some(UniqueIdentifier::TextString(uid.to_owned())),
                offset,
                attributes: None,
                protection_storage_masks: None,
            };
            Box::pin(rekey(kms, request, owner))
                .await
                .map(|r| (r.unique_identifier.to_string(), None))
        }
        ObjectType::PrivateKey => {
            let request = ReKeyKeyPair {
                private_key_unique_identifier: Some(UniqueIdentifier::TextString(uid.to_owned())),
                offset,
                ..ReKeyKeyPair::default()
            };
            Box::pin(rekey_keypair(kms, request, owner))
                .await
                .map(|r| (r.private_key_unique_identifier.to_string(), Some(r)))
        }
        ObjectType::Certificate => {
            let request = ReCertify {
                unique_identifier: Some(UniqueIdentifier::TextString(uid.to_owned())),
                offset,
                ..Default::default()
            };
            Box::pin(recertify(kms, request, owner))
                .await
                .map(|r| (r.unique_identifier.to_string(), None))
        }
        // Public keys are rotated atomically as a side-effect of rotating the paired
        // PrivateKey via `rekey_keypair`. Schedule auto-rotation on the PrivateKey instead.
        ObjectType::PublicKey => {
            debug!(
                "[auto-rotate] Skipping {uid}: PublicKey is rotated as part of its paired \
                 PrivateKey rotation"
            );
            return Ok(());
        }
        other => {
            debug!(
                "[auto-rotate] Skipping {uid}: object type {other:?} has no auto-rotation support"
            );
            return Ok(());
        }
    };

    finish_rotation(kms, uid, owner, &algorithm, old_policy, new_uid_result).await
}

/// The replacement's UID and, for a key pair, the re-key response.
type Rotated = (String, Option<ReKeyKeyPairResponse>);

/// Log and count the outcome of a rotation, re-arming the replacement on success.
async fn finish_rotation(
    kms: &KMS,
    uid: &str,
    owner: &UserId,
    algorithm: &str,
    old_policy: Option<(i64, Option<i64>)>,
    new_uid_result: KResult<Rotated>,
) -> KResult<()> {
    // The rotation commits against the key's version as read, so a concurrent write makes it
    // fail with `Conflict` without persisting anything. If that write was another rotation,
    // the key is now Deactivated and leaves `find_due_for_rotation`; otherwise it is still
    // due and the next tick rotates it.
    if let Err(KmsError::Conflict(msg)) = &new_uid_result {
        info!(
            "[auto-rotate] Key {uid} was modified concurrently ({msg}); skipped until the next check"
        );
        return Ok(());
    }

    match &new_uid_result {
        Ok((new_uid, pair)) => {
            info!("[auto-rotate] Key {uid} (owner={owner}, algo={algorithm}) rotated successfully");
            if let Some(ref m) = kms.metrics {
                m.record_key_auto_rotation(uid, algorithm, "success");
            }
            let automatic = [("automatic", "true".to_owned())];
            if let Some(pair) = pair {
                kms.publish_keypair_rotated(pair, Some(uid), owner, &automatic)
                    .await;
            } else {
                kms.publish_event(
                    EventType::Rotated,
                    new_uid,
                    owner,
                    &[("replaces", uid.to_owned()), automatic[0].clone()],
                )
                .await;
            }
            // Re-arm the replacement key with the original rotation policy so that
            // auto-rotation continues indefinitely without operator intervention.
            // `set_rotation_metadata_from` zeroes `rotate_interval` to prevent
            // accidental double-rotation on manual rekeys; the scheduler is
            // responsible for re-arming its own replacements.
            if let Some((interval, offset)) = old_policy
                && let Err(e) =
                    rearm_rotation_policy(kms, ObjectHandle::from(new_uid), interval, offset).await
            {
                warn!(
                    "[auto-rotate] Failed to re-arm rotation policy on replacement {new_uid}: {e}"
                );
            }
        }
        Err(e) => {
            warn!("[auto-rotate] Failed to rotate key {uid} (owner={owner}): {e}");
            if let Some(ref m) = kms.metrics {
                m.record_key_auto_rotation(uid, algorithm, "failure");
            }
        }
    }

    new_uid_result.map(|_| ())
}

/// Re-arm the rotation policy on a replacement key after a successful auto-rotation.
///
/// `set_rotation_metadata_from` intentionally zeroes `rotate_interval` and clears
/// `rotate_offset` on manual rekeys so the user must opt back in. For auto-rotation, the
/// scheduler re-arms the replacement here, preserving perpetual rotation — matching AWS KMS,
/// Azure Key Vault, and GCP Cloud KMS. The Rotate Offset is kept: it is the Offset of every
/// automatic re-key of the chain (KMIP 2.1 §4.54).
async fn rearm_rotation_policy(
    kms: &KMS,
    handle: ObjectHandle<'_>,
    interval: i64,
    offset: Option<i64>,
) -> KResult<()> {
    let new_uid = handle.as_str();
    let owm = match kms.database.retrieve_object(new_uid).await {
        Ok(Some(owm)) => owm,
        Ok(None) => {
            return Err(crate::error::KmsError::ServerError(format!(
                "Replacement key {new_uid} not found; cannot re-arm rotation policy"
            )));
        }
        Err(e) => {
            return Err(crate::error::KmsError::ServerError(format!(
                "Failed to retrieve replacement key {new_uid}: {e}"
            )));
        }
    };

    let (_id, object, mut new_attrs) = owm.into_parts();
    new_attrs.rotate_automatic = Some(true);
    new_attrs.rotate_interval = Some(interval);
    new_attrs.rotate_offset = offset;

    kms.database
        .update_object(new_uid, &object, &new_attrs, None)
        .await
        .map_err(|e| crate::error::KmsError::ServerError(e.to_string()))
}

/// Check keys approaching rotation and emit renewal-warning log events.
///
/// For each Active key whose next rotation falls within the next
/// [`WARNING_THRESHOLDS_DAYS`] days, an `info!` event is emitted at the
/// most urgent matching threshold, an `OTel` counter is incremented and an `expiring` event
/// is published (see [`crate::core::events`]). These thresholds are fixed, independent of
/// `--events-certificate-expiry-warning-days`.
///
/// Deduplication is stored in the database (`claim_expiry_warning`), so a restart or the next
/// run on another instance does not send a `(uid, threshold)` warning twice. A key stays at
/// most 23 days at one threshold, so records older than [`WARNING_RECORD_RETENTION_DAYS`]
/// (keys rotated or no longer scheduled) are purged.
pub(crate) async fn dispatch_renewal_warnings(kms: &KMS) {
    let now = time::OffsetDateTime::now_utc();
    let now_ts = now.unix_timestamp();
    let purge_before = (now - time::Duration::days(WARNING_RECORD_RETENTION_DAYS)).unix_timestamp();
    let max_horizon = WARNING_THRESHOLDS_DAYS.iter().copied().max().unwrap_or(30);
    let horizon = now + time::Duration::days(max_horizon);

    // Reuse the existing query with a future horizon to find all keys due within the window
    let approaching = match kms.database.find_due_for_rotation(horizon).await {
        Ok(keys) => keys,
        Err(e) => {
            debug!("[auto-rotate] Failed to query keys for renewal warnings: {e}");
            return;
        }
    };

    for (uid, owner) in &approaching {
        let Ok(Some(owm)) = kms.database.retrieve_object_arc(uid).await else {
            continue;
        };

        let attrs = owm.attributes();
        let Some(days) = days_until_next_rotation(attrs, now) else {
            continue;
        };

        // Already past deadline → run_auto_rotation handles it; nothing to warn.
        // Same-day keys (days == 0, i.e. less than one full day remaining) are still
        // valid warning targets at the 1-day threshold.
        if days < 0 {
            continue;
        }

        // Find the most urgent matching threshold
        let Some(&threshold) = WARNING_THRESHOLDS_DAYS.iter().find(|&&t| days <= t) else {
            continue;
        };

        // Deduplication: skip if this (uid, threshold) pair was already warned, by this
        // instance or another one. Without the record, skip rather than flood.
        match kms
            .database
            .claim_expiry_warning(uid, threshold, now_ts, purge_before)
            .await
        {
            Ok(true) => {}
            Ok(false) => continue,
            Err(e) => {
                warn!("[auto-rotate] Cannot record the renewal warning of {uid}: {e}");
                continue;
            }
        }

        let algorithm = attrs
            .cryptographic_algorithm
            .map_or_else(|| "unknown".to_owned(), |a| format!("{a:?}"));

        info!(
            "[auto-rotate] Key {uid} (owner={owner}) rotation due in {days} day(s) \
             (warning threshold: {threshold} days)"
        );

        if let Some(ref m) = kms.metrics {
            m.record_rotation_warning(uid, &algorithm, threshold);
        }

        kms.publish_event(
            EventType::Expiring,
            uid,
            &UserId::from(owner.as_str()),
            &[
                ("days_remaining", days.to_string()),
                ("threshold_days", threshold.to_string()),
            ],
        )
        .await;
    }
}

/// Compute the number of whole days until the next scheduled rotation for a key.
///
/// Returns `None` if the rotation schedule cannot be determined (no interval, no anchor date)
/// or the schedule leaves the supported date range.
/// Returns a negative number if the deadline has already passed.
fn days_until_next_rotation(
    attrs: &cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::kmip_attributes::Attributes,
    now: time::OffsetDateTime,
) -> Option<i64> {
    let interval_secs = attrs.rotate_interval.filter(|&s| s > 0)?;
    let interval = time::Duration::seconds(interval_secs);

    let next_rotation = if let Some(last_rotate) = attrs.rotate_date {
        last_rotate.checked_add(interval)?
    } else {
        attrs.initial_date?.checked_add(interval)?
    };

    Some((next_rotation - now).whole_days())
}

#[cfg(test)]
#[expect(
    clippy::panic_in_result_fn,
    reason = "Result-returning tests assert with assert!/assert_eq!"
)]
mod tests {
    use std::collections::HashSet;

    use cosmian_kms_server_database::reexport::{
        cosmian_kmip::{
            kmip_0::kmip_types::{ErrorReason, State},
            kmip_2_1::{
                kmip_attributes::{Attribute, Attributes},
                kmip_operations::SetAttribute,
                kmip_types::{CryptographicAlgorithm, UniqueIdentifier},
                requests::{create_symmetric_key_kmip_object, symmetric_key_create_request},
            },
        },
        cosmian_kms_crypto::crypto::KmsRng,
    };

    use super::{days_until_next_rotation, finish_rotation};
    use crate::{
        core::operations::{
            auto_rotate::{dispatch_renewal_warnings, run_auto_rotation},
            set_attribute,
        },
        middlewares::UserId,
        result::KResult,
        tests::test_utils::test_kms,
    };

    // ── Helper ────────────────────────────────────────────────────────────────

    fn make_aes256_key()
    -> cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::kmip_objects::Object {
        let mut bytes = [0_u8; 32];
        KmsRng::new().fill_bytes(&mut bytes).unwrap();
        create_symmetric_key_kmip_object(
            "x-vendor",
            &bytes,
            &Attributes {
                cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
                ..Default::default()
            },
        )
        .unwrap()
    }

    // ── Unit tests for days_until_next_rotation() ─────────────────────────────

    fn now() -> time::OffsetDateTime {
        time::OffsetDateTime::now_utc()
    }

    /// Key with `initial_date` 3 days ago, `rotate_interval` = 1 day → 2 days past deadline.
    #[test]
    fn test_overdue_key_initial_date() {
        let now = now();
        let attrs = Attributes {
            rotate_interval: Some(86_400), // 1 day
            initial_date: Some(now - time::Duration::days(3)),
            ..Default::default()
        };
        let days = days_until_next_rotation(&attrs, now).expect("should have a schedule");
        assert!(days < 0, "expected negative (overdue), got {days}");
    }

    /// Key with `initial_date` 30 min ago, `rotate_interval` = 1 h → 0 days remaining (same day).
    #[test]
    fn test_upcoming_key_same_day() {
        let now = now();
        let attrs = Attributes {
            rotate_interval: Some(3600),
            initial_date: Some(now - time::Duration::minutes(30)),
            ..Default::default()
        };
        let days = days_until_next_rotation(&attrs, now).expect("should have a schedule");
        assert_eq!(days, 0, "30 min remaining → 0 whole days, got {days}");
    }

    /// Key with `initial_date` 1 week ago, `rotate_interval` = 10 days → 3 days remaining.
    #[test]
    fn test_key_not_yet_due() {
        let now = now();
        let attrs = Attributes {
            rotate_interval: Some(10 * 86_400), // 10 days
            initial_date: Some(now - time::Duration::days(7)),
            ..Default::default()
        };
        let days = days_until_next_rotation(&attrs, now).expect("should have a schedule");
        assert_eq!(days, 3, "10 - 7 = 3 days remaining, got {days}");
    }

    /// Key rotated 3 days ago with a 7-day interval → 4 days remaining.
    #[test]
    fn test_key_uses_rotate_date_when_set() {
        let now = now();
        let attrs = Attributes {
            rotate_interval: Some(7 * 86_400), // 7 days
            rotate_date: Some(now - time::Duration::days(3)),
            initial_date: Some(now - time::Duration::days(30)), // ignored when rotate_date is set
            ..Default::default()
        };
        let days = days_until_next_rotation(&attrs, now).expect("should have a schedule");
        assert_eq!(
            days, 4,
            "rotate_date 3 days ago + 7-day interval → 4 remaining, got {days}"
        );
    }

    /// `rotate_offset` is the re-key Offset (KMIP 2.1 §4.54), not a delay: the first deadline
    /// is `initial_date + rotate_interval` (§4.51).
    #[test]
    fn test_rotate_offset_does_not_delay_the_deadline() {
        let now = now();
        let attrs = Attributes {
            rotate_interval: Some(10 * 86_400),
            rotate_offset: Some(5 * 86_400),
            initial_date: Some(now - time::Duration::days(6)),
            ..Default::default()
        };
        // next = initial + interval = -6 + 10 = +4 days from now
        let days = days_until_next_rotation(&attrs, now).expect("should have a schedule");
        assert_eq!(days, 4, "offset ignored: 4 days remaining, got {days}");
    }

    /// Key with no `rotate_interval` → `None` (no rotation schedule).
    #[test]
    fn test_no_interval_returns_none() {
        let now = now();
        let attrs = Attributes {
            rotate_interval: None,
            initial_date: Some(now - time::Duration::hours(2)),
            ..Default::default()
        };
        assert!(
            days_until_next_rotation(&attrs, now).is_none(),
            "missing interval should return None"
        );
    }

    /// Key with `rotate_interval = 0` → `None` (disabled).
    #[test]
    fn test_zero_interval_returns_none() {
        let now = now();
        let attrs = Attributes {
            rotate_interval: Some(0),
            initial_date: Some(now - time::Duration::hours(2)),
            ..Default::default()
        };
        assert!(
            days_until_next_rotation(&attrs, now).is_none(),
            "zero interval should return None"
        );
    }

    /// Key with no anchor dates → `None`.
    #[test]
    fn test_no_anchor_dates_returns_none() {
        let now = now();
        let attrs = Attributes {
            rotate_interval: Some(3600),
            initial_date: None,
            rotate_date: None,
            ..Default::default()
        };
        assert!(
            days_until_next_rotation(&attrs, now).is_none(),
            "no anchor dates should return None"
        );
    }

    /// A schedule outside the date range has no next rotation instead of panicking.
    #[test]
    fn test_out_of_range_schedule_returns_none() {
        let now = now();
        let attrs = Attributes {
            rotate_interval: Some(i64::MAX),
            rotate_date: Some(now),
            ..Default::default()
        };
        assert!(days_until_next_rotation(&attrs, now).is_none(), "{attrs:?}");
    }

    /// Rotation values are KMIP Intervals (0..=`u32::MAX` seconds): larger or negative values
    /// are refused on write.
    #[tokio::test]
    async fn test_set_attribute_rejects_out_of_range_rotation_values() -> KResult<()> {
        let kms = test_kms().await?;
        let owner = UserId::from("rotation_bounds_test@example.com");
        let uid = uuid::Uuid::new_v4().to_string();
        kms.database
            .create(
                Some(uid.clone()),
                &owner,
                &make_aes256_key(),
                &Attributes {
                    cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
                    state: Some(State::Active),
                    ..Default::default()
                },
                &HashSet::new(),
                "",
            )
            .await
            .map_err(|e| crate::error::KmsError::ServerError(e.to_string()))?;

        for rejected in [
            Attribute::RotateInterval(i64::MAX),
            Attribute::RotateOffset(-1),
        ] {
            let res = Box::pin(set_attribute(
                &kms,
                SetAttribute {
                    unique_identifier: Some(UniqueIdentifier::TextString(uid.clone())),
                    new_attribute: rejected.clone(),
                },
                &owner,
            ))
            .await;
            assert!(
                matches!(
                    res,
                    Err(crate::error::KmsError::Kmip21Error(
                        ErrorReason::Invalid_Attribute_Value,
                        _
                    ))
                ),
                "{rejected:?}: {res:?}"
            );
        }

        Box::pin(set_attribute(
            &kms,
            SetAttribute {
                unique_identifier: Some(UniqueIdentifier::TextString(uid)),
                new_attribute: Attribute::RotateInterval(i64::from(u32::MAX)),
            },
            &owner,
        ))
        .await?;
        Ok(())
    }

    /// Create refuses Interval attributes (KMIP 2.1 §10.1.2) outside 0..=`u32::MAX` seconds:
    /// they could not be returned on the TTLV wire as an `Interval`.
    #[tokio::test]
    async fn test_create_rejects_out_of_range_interval_values() -> KResult<()> {
        let kms = test_kms().await?;
        let owner = UserId::from("interval_bounds_test@example.com");
        for set in [
            |a: &mut Attributes| a.rotate_interval = Some(-1),
            |a: &mut Attributes| a.rotate_offset = Some(i64::from(u32::MAX) + 1),
            |a: &mut Attributes| a.protection_period = Some(-1),
        ] {
            let mut request = symmetric_key_create_request(
                kms.vendor_id(),
                None,
                256,
                CryptographicAlgorithm::AES,
                Vec::<String>::new(),
                false,
                None,
            )?;
            set(&mut request.attributes);
            let res = Box::pin(kms.create(request, &owner)).await;
            assert!(
                matches!(
                    res,
                    Err(crate::error::KmsError::Kmip21Error(
                        ErrorReason::Invalid_Attribute_Value,
                        _
                    ))
                ),
                "{res:?}"
            );
        }
        Ok(())
    }

    /// Out-of-range schedules and offsets stored before the write-side bound used to panic the
    /// scheduler on every tick; the schedule is skipped and the offset fails the re-key.
    #[tokio::test]
    async fn test_auto_rotation_survives_out_of_range_schedule() -> KResult<()> {
        let kms = test_kms().await?;
        let owner = UserId::from("out_of_range_schedule_test@example.com");
        let now = time::OffsetDateTime::now_utc();

        let mut uids = Vec::new();
        for schedule in [
            Attributes {
                rotate_interval: Some(i64::MAX),
                initial_date: Some(now - time::Duration::hours(1)),
                ..Default::default()
            },
            Attributes {
                rotate_interval: Some(3600),
                rotate_offset: Some(i64::MAX),
                initial_date: Some(now - time::Duration::hours(2)),
                ..Default::default()
            },
        ] {
            let uid = uuid::Uuid::new_v4().to_string();
            // `database.create` bypasses the write-side validation, like a pre-bound stored value.
            kms.database
                .create(
                    Some(uid.clone()),
                    &owner,
                    &make_aes256_key(),
                    &Attributes {
                        cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
                        state: Some(State::Active),
                        rotate_automatic: Some(true),
                        ..schedule
                    },
                    &HashSet::new(),
                    "",
                )
                .await
                .map_err(|e| crate::error::KmsError::ServerError(e.to_string()))?;
            uids.push(uid);
        }

        run_auto_rotation(&kms).await;
        dispatch_renewal_warnings(&kms).await;

        for uid in uids {
            let owm = kms
                .database
                .retrieve_object_arc(&uid)
                .await
                .map_err(|e| crate::error::KmsError::ServerError(e.to_string()))?
                .expect("key must still exist");
            assert_eq!(owm.state(), State::Active, "{uid} must not be rotated");
        }
        Ok(())
    }

    // ── Integration: run_auto_rotation dispatches ReKey for due symmetric key ─

    /// Verify that `run_auto_rotation` issues a `ReKey` for a symmetric key whose
    /// rotation deadline has already passed:
    /// - The original key must end up `Deactivated` (KMIP §4.57 transition 6).
    /// - A new key linked via `ReplacedObjectLink` must exist in the database.
    #[tokio::test]
    async fn test_auto_rotation_rotates_due_symmetric_key() -> KResult<()> {
        let kms = test_kms().await?;
        let owner = UserId::from("auto_rotate_test_owner@example.com");
        let now = time::OffsetDateTime::now_utc();

        // Create a key that is 2 h past its 1-h rotation deadline
        let uid = uuid::Uuid::new_v4().to_string();
        let key_object = make_aes256_key();
        let key_attrs = Attributes {
            cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
            state: Some(State::Active),
            rotate_automatic: Some(true),
            rotate_interval: Some(3600),
            initial_date: Some(now - time::Duration::hours(2)),
            ..Default::default()
        };
        kms.database
            .create(
                Some(uid.clone()),
                &owner,
                &key_object,
                &key_attrs,
                &HashSet::new(),
                "",
            )
            .await
            .map_err(|e| crate::error::KmsError::ServerError(e.to_string()))?;

        // Trigger auto-rotation
        run_auto_rotation(&kms).await;

        // Original key must be Deactivated
        let owm = kms
            .database
            .retrieve_object_arc(&uid)
            .await
            .map_err(|e| crate::error::KmsError::ServerError(e.to_string()))?
            .expect("original key must still exist after rotation");
        assert_eq!(
            owm.state(),
            State::Deactivated,
            "original key must be Deactivated after auto-rotation"
        );

        // A replacement key must be linked via ReplacedObjectLink
        let replacement_linked = owm
            .attributes()
            .link
            .as_deref()
            .unwrap_or_default()
            .iter()
            .any(|lnk| {
                lnk.link_type
                    == cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::kmip_types::LinkType::ReplacementObjectLink
            });
        assert!(
            replacement_linked,
            "original key must have a ReplacementObjectLink to the new key"
        );

        Ok(())
    }

    /// Verify that `run_auto_rotation` skips HSM-resident keys (uid prefix `hsm::`).
    #[tokio::test]
    async fn test_auto_rotation_skips_hsm_keys() -> KResult<()> {
        let kms = test_kms().await?;
        let owner = UserId::from("auto_rotate_hsm_test@example.com");
        let now = time::OffsetDateTime::now_utc();

        // Store a key with an HSM-style UID (bypasses database-level HSM routing
        // because no real HSM is configured; we just verify the scheduler skips it)
        let hsm_uid = format!("hsm::softhsm2::0::{}", uuid::Uuid::new_v4());
        let key_object = make_aes256_key();
        let key_attrs = Attributes {
            cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
            state: Some(State::Active),
            rotate_automatic: Some(true),
            rotate_interval: Some(3600),
            initial_date: Some(now - time::Duration::hours(2)),
            ..Default::default()
        };

        // Create in the SQL store directly (the Database will route to the
        // default SQL backend since the HSM routes are not configured in tests)
        if kms
            .database
            .create(
                Some(hsm_uid.clone()),
                &owner,
                &key_object,
                &key_attrs,
                &HashSet::new(),
                "",
            )
            .await
            .is_ok()
        {
            // If the key was created, verify run_auto_rotation does NOT rotate it
            run_auto_rotation(&kms).await;

            let owm = kms
                .database
                .retrieve_object(&hsm_uid)
                .await
                .map_err(|e| crate::error::KmsError::ServerError(e.to_string()))?
                .expect("HSM key must still exist");
            // State must remain Active (not rotated, not deactivated)
            assert_eq!(
                owm.state(),
                State::Active,
                "HSM key must remain Active — scheduler must not rotate it"
            );
        }
        // If create() rejected the HSM uid (routing error), the test trivially passes
        // because there is nothing to be accidentally rotated.

        Ok(())
    }
    /// Verify that a key whose owner only set `RotateInterval` (without `RotateAutomatic`)
    /// is still picked up and rotated by the scheduler.
    ///
    /// Regression test for the bug where `find_due_for_rotation` requires
    /// `rotate_automatic = true`, but `SetAttribute RotateInterval` did not implicitly
    /// set it, causing the cron to silently skip such keys.
    #[tokio::test]
    async fn test_auto_rotation_implicit_enable_via_set_interval() -> KResult<()> {
        let kms = test_kms().await?;
        let owner = UserId::from("implicit_enable_test@example.com");
        let now = time::OffsetDateTime::now_utc();

        // Create an overdue key — but WITHOUT rotate_automatic, simulating a key
        // that was configured only with interval+offset via SetAttribute.
        let uid = uuid::Uuid::new_v4().to_string();
        let key_object = make_aes256_key();
        let key_attrs = Attributes {
            cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
            state: Some(State::Active),
            rotate_interval: Some(3600),
            initial_date: Some(now - time::Duration::hours(2)), // already overdue
            // rotate_automatic intentionally absent
            ..Default::default()
        };
        kms.database
            .create(
                Some(uid.clone()),
                &owner,
                &key_object,
                &key_attrs,
                &HashSet::new(),
                "",
            )
            .await
            .map_err(|e| crate::error::KmsError::ServerError(e.to_string()))?;

        // Without the fix, the scheduler would never rotate this key.
        // Confirm it is NOT yet in the due-for-rotation result.
        let due_before = kms
            .database
            .find_due_for_rotation(now)
            .await
            .map_err(|e| crate::error::KmsError::ServerError(e.to_string()))?;
        assert!(
            !due_before.iter().any(|(u, _)| u == &uid),
            "key without rotate_automatic must not appear in find_due_for_rotation before SetAttribute"
        );

        // Now simulate what a user would do: call SetAttribute RotateInterval.
        // The fix auto-sets rotate_automatic = true when rotate_automatic is absent.
        Box::pin(set_attribute(
            &kms,
            SetAttribute {
                unique_identifier: Some(UniqueIdentifier::TextString(uid.clone())),
                new_attribute: Attribute::RotateInterval(3600),
            },
            &owner,
        ))
        .await?;

        // rotate_automatic must now be true in the stored attributes.
        let owm = kms
            .database
            .retrieve_object_arc(&uid)
            .await
            .map_err(|e| crate::error::KmsError::ServerError(e.to_string()))?
            .expect("key must exist after SetAttribute");
        assert_eq!(
            owm.attributes().rotate_automatic,
            Some(true),
            "SetAttribute RotateInterval must implicitly set rotate_automatic = true"
        );

        // The key must now appear in find_due_for_rotation.
        let due_after = kms
            .database
            .find_due_for_rotation(now)
            .await
            .map_err(|e| crate::error::KmsError::ServerError(e.to_string()))?;
        assert!(
            due_after.iter().any(|(u, _)| u == &uid),
            "key must appear in find_due_for_rotation after SetAttribute RotateInterval"
        );

        // Finally, the scheduler must rotate it.
        run_auto_rotation(&kms).await;
        let rotated = kms
            .database
            .retrieve_object_arc(&uid)
            .await
            .map_err(|e| crate::error::KmsError::ServerError(e.to_string()))?
            .expect("key must still exist after rotation");
        assert_eq!(
            rotated.state(),
            State::Deactivated,
            "original key must be Deactivated after scheduler runs"
        );

        Ok(())
    }

    /// Verify that `Certify` sets `initial_date` on the new certificate so that the
    /// auto-rotation scheduler can compute the first rotation deadline without any
    /// manual override.
    ///
    /// Regression test: freshly-created certificates with `rotate_automatic = true`
    /// and `rotate_interval > 0` were silently skipped by the scheduler because
    /// `initial_date` was `None`, causing `days_until_next_rotation` to return `None`.
    #[tokio::test]
    async fn test_certify_sets_initial_date_for_auto_rotation() -> KResult<()> {
        use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::{
            kmip_operations::Certify,
            kmip_types::{CertificateAttributes, CryptographicDomainParameters, RecommendedCurve},
        };

        let kms = test_kms().await?;
        let owner = UserId::from("initial_date_cert_test@example.com");

        // Create a self-signed EC certificate.
        let certify_req = Certify {
            attributes: Some(Attributes {
                cryptographic_algorithm: Some(CryptographicAlgorithm::ECDSA),
                cryptographic_domain_parameters: Some(CryptographicDomainParameters {
                    recommended_curve: Some(RecommendedCurve::P256),
                    ..CryptographicDomainParameters::default()
                }),
                activation_date: Some(time::OffsetDateTime::now_utc()),
                certificate_attributes: Some(Box::new(CertificateAttributes::parse_subject_line(
                    "CN=initial-date-test",
                )?)),
                ..Attributes::default()
            }),
            ..Certify::default()
        };
        let cert_id = kms
            .certify(certify_req, &owner)
            .await?
            .unique_identifier
            .to_string();

        let cert_owm = kms
            .database
            .retrieve_object_arc(&cert_id)
            .await
            .map_err(|e| crate::error::KmsError::ServerError(e.to_string()))?
            .expect("certificate must exist after Certify");

        assert!(
            cert_owm.attributes().initial_date.is_some(),
            "Certify must set initial_date so the scheduler can compute the first rotation deadline"
        );

        // Now enable auto-rotation via SetAttribute RotateInterval
        // (which also auto-sets rotate_automatic = true).
        Box::pin(set_attribute(
            &kms,
            SetAttribute {
                unique_identifier: Some(UniqueIdentifier::TextString(cert_id.clone())),
                new_attribute: Attribute::RotateInterval(3600),
            },
            &owner,
        ))
        .await?;

        // The cert must appear in find_due_for_rotation at now + 2h
        // because next_rotation = initial_date + 1h < now + 2h.
        let horizon = time::OffsetDateTime::now_utc() + time::Duration::hours(2);
        let due = kms
            .database
            .find_due_for_rotation(horizon)
            .await
            .map_err(|e| crate::error::KmsError::ServerError(e.to_string()))?;
        assert!(
            due.iter().any(|(uid, _)| uid == &cert_id),
            "certificate must appear in find_due_for_rotation once initial_date + interval has elapsed"
        );

        Ok(())
    }

    /// Verify that `Certify` with `rotate_automatic = true` and `rotate_interval` embedded
    /// in the request attributes is enough to make `find_due_for_rotation` pick up the
    /// certificate once the interval has elapsed — without any subsequent `SetAttribute` call.
    ///
    /// This is the ergonomic "one-shot" API for callers who know the rotation policy at
    /// creation time.
    #[tokio::test]
    async fn test_certify_with_rotation_policy_found_by_scheduler() -> KResult<()> {
        use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::{
            kmip_operations::Certify,
            kmip_types::{CertificateAttributes, CryptographicDomainParameters, RecommendedCurve},
        };

        let kms = test_kms().await?;
        let owner = UserId::from("certify_with_policy_test@example.com");

        // Certify with rotation policy baked in — no separate SetAttribute needed.
        let certify_req = Certify {
            attributes: Some(Attributes {
                cryptographic_algorithm: Some(CryptographicAlgorithm::ECDSA),
                cryptographic_domain_parameters: Some(CryptographicDomainParameters {
                    recommended_curve: Some(RecommendedCurve::P256),
                    ..CryptographicDomainParameters::default()
                }),
                activation_date: Some(time::OffsetDateTime::now_utc()),
                certificate_attributes: Some(Box::new(CertificateAttributes::parse_subject_line(
                    "CN=policy-at-creation-test",
                )?)),
                rotate_automatic: Some(true),
                rotate_interval: Some(3600), // 1 hour
                ..Attributes::default()
            }),
            ..Certify::default()
        };
        let cert_id = kms
            .certify(certify_req, &owner)
            .await?
            .unique_identifier
            .to_string();

        // The cert must appear in find_due_for_rotation at now + 2h.
        let horizon = time::OffsetDateTime::now_utc() + time::Duration::hours(2);
        let due = kms
            .database
            .find_due_for_rotation(horizon)
            .await
            .map_err(|e| crate::error::KmsError::ServerError(e.to_string()))?;
        assert!(
            due.iter().any(|(uid, _)| uid == &cert_id),
            "certificate with rotation policy embedded in Certify request must appear in \
             find_due_for_rotation once initial_date + interval has elapsed"
        );

        Ok(())
    }

    /// Verify that `run_auto_rotation` issues a `ReCertify` for a self-signed certificate whose
    /// rotation deadline has already passed:
    /// - The original certificate must end up `Deactivated`.
    /// - A new certificate linked via `ReplacementObjectLink` must exist in the database.
    ///
    /// This test exercises the `Certificate` arm added to `rotate_one_key`.
    #[tokio::test]
    async fn test_auto_rotation_rotates_due_certificate() -> KResult<()> {
        use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::{
            kmip_operations::Certify,
            kmip_types::{
                CertificateAttributes, CryptographicAlgorithm, CryptographicDomainParameters,
                RecommendedCurve,
            },
        };

        let kms = test_kms().await?;
        let owner = UserId::from("auto_rotate_cert_test@example.com");
        let now = time::OffsetDateTime::now_utc();

        // Step 1: Create a self-signed EC certificate via the Certify operation.
        // Certify with no unique_identifier and only certificate_attributes generates
        // a fresh EC keypair and signs a self-signed certificate.
        let certify_req = Certify {
            attributes: Some(Attributes {
                cryptographic_algorithm: Some(CryptographicAlgorithm::ECDSA),
                cryptographic_domain_parameters: Some(CryptographicDomainParameters {
                    recommended_curve: Some(RecommendedCurve::P256),
                    ..CryptographicDomainParameters::default()
                }),
                activation_date: Some(time::OffsetDateTime::now_utc()),
                certificate_attributes: Some(Box::new(CertificateAttributes::parse_subject_line(
                    "CN=auto-rotate-test",
                )?)),
                ..Attributes::default()
            }),
            ..Certify::default()
        };
        let cert_id = kms
            .certify(certify_req, &owner)
            .await?
            .unique_identifier
            .to_string();

        // The Certify operation creates the new keypair in Active state — no explicit
        // Activate call needed. The signing private key is ready for recertify().
        let cert_owm = kms
            .database
            .retrieve_object_arc(&cert_id)
            .await
            .map_err(|e| crate::error::KmsError::ServerError(e.to_string()))?
            .expect("certificate must exist after Certify");

        // Step 2: Set rotation attributes on the certificate so it is immediately due.
        let mut cert_attrs = cert_owm.attributes().clone();
        cert_attrs.rotate_automatic = Some(true);
        cert_attrs.rotate_interval = Some(3600); // 1 hour
        cert_attrs.initial_date = Some(now - time::Duration::hours(2)); // 2 h ago → overdue
        kms.database
            .update_object(&cert_id, cert_owm.object(), &cert_attrs, None)
            .await
            .map_err(|e| crate::error::KmsError::ServerError(e.to_string()))?;

        // Diagnostic: verify find_due_for_rotation returns this cert.
        let due = kms
            .database
            .find_due_for_rotation(time::OffsetDateTime::now_utc())
            .await
            .map_err(|e| crate::error::KmsError::ServerError(e.to_string()))?;
        let found_cert = due.iter().any(|(uid, _)| uid == &cert_id);
        assert!(
            found_cert,
            "certificate {cert_id} must appear in find_due_for_rotation before auto-rotation"
        );

        // Step 4: Trigger auto-rotation.
        run_auto_rotation(&kms).await;

        // Step 5: The original certificate must be Deactivated.
        let updated_owm = kms
            .database
            .retrieve_object_arc(&cert_id)
            .await
            .map_err(|e| crate::error::KmsError::ServerError(e.to_string()))?
            .expect("original certificate must still exist after rotation");
        assert_eq!(
            updated_owm.state(),
            State::Deactivated,
            "original certificate must be Deactivated after auto-rotation"
        );

        // Step 6: A ReplacementObjectLink must point to the new certificate.
        let has_replacement = updated_owm
            .attributes()
            .link
            .as_deref()
            .unwrap_or_default()
            .iter()
            .any(|lnk| {
                lnk.link_type == cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::kmip_types::LinkType::ReplacementObjectLink
            });
        assert!(
            has_replacement,
            "original certificate must have a ReplacementObjectLink to the new certificate"
        );

        Ok(())
    }

    /// Verify that after a successful auto-rotation the replacement key is re-armed with the
    /// original rotation policy so that perpetual rotation chains work without operator
    /// intervention — matching the behaviour of AWS KMS, Azure Key Vault, and GCP Cloud KMS.
    #[tokio::test]
    async fn test_auto_rotation_perpetual_chain() -> KResult<()> {
        let kms = test_kms().await?;
        let owner = UserId::from("perpetual_chain_test@example.com");
        let now = time::OffsetDateTime::now_utc();

        // Create a key that is 2 h past its 1-h rotation deadline.
        let uid = uuid::Uuid::new_v4().to_string();
        let key_object = make_aes256_key();
        let key_attrs = Attributes {
            cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
            state: Some(State::Active),
            rotate_automatic: Some(true),
            rotate_interval: Some(3600), // 1 hour
            initial_date: Some(now - time::Duration::hours(2)),
            ..Default::default()
        };
        kms.database
            .create(
                Some(uid.clone()),
                &owner,
                &key_object,
                &key_attrs,
                &HashSet::new(),
                "",
            )
            .await
            .map_err(|e| crate::error::KmsError::ServerError(e.to_string()))?;

        // First rotation cycle.
        run_auto_rotation(&kms).await;

        // Retrieve the original key and follow ReplacementObjectLink to the new key.
        let old_owm = kms
            .database
            .retrieve_object_arc(&uid)
            .await
            .map_err(|e| crate::error::KmsError::ServerError(e.to_string()))?
            .expect("original key must exist");
        assert_eq!(
            old_owm.state(),
            State::Deactivated,
            "original key must be Deactivated after first rotation"
        );

        let new_uid = old_owm
            .attributes()
            .link
            .as_deref()
            .unwrap_or_default()
            .iter()
            .find(|lnk| {
                lnk.link_type
                    == cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::kmip_types::LinkType::ReplacementObjectLink
            })
            .map(|lnk| lnk.linked_object_identifier.to_string())
            .expect("original key must have a ReplacementObjectLink");

        // The replacement key MUST have the same rotation policy re-armed.
        let new_owm = kms
            .database
            .retrieve_object_arc(&new_uid)
            .await
            .map_err(|e| crate::error::KmsError::ServerError(e.to_string()))?
            .expect("replacement key must exist");

        let new_attrs = new_owm.attributes();
        assert_eq!(
            new_attrs.rotate_automatic,
            Some(true),
            "replacement key must have rotate_automatic = true"
        );
        assert_eq!(
            new_attrs.rotate_interval,
            Some(3600),
            "replacement key must inherit the original rotate_interval"
        );

        Ok(())
    }

    /// Verify that `dispatch_renewal_warnings` deduplicates: the same threshold must
    /// only emit once across consecutive cron ticks, and a different (more urgent)
    /// threshold must emit when the deadline draws nearer.
    #[tokio::test]
    async fn test_renewal_warning_deduplication() -> KResult<()> {
        let kms = test_kms().await?;
        let owner = UserId::from("warning_dedup_test@example.com");
        let now = time::OffsetDateTime::now_utc();

        // Create a key due in 5 days — matches the 7-day threshold.
        let uid = uuid::Uuid::new_v4().to_string();
        let key_object = make_aes256_key();
        let key_attrs = Attributes {
            cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
            state: Some(State::Active),
            rotate_automatic: Some(true),
            rotate_interval: Some(7 * 86_400), // 7 days
            initial_date: Some(now - time::Duration::days(2)), // 2 days ago → due in 5 days
            ..Default::default()
        };
        kms.database
            .create(
                Some(uid.clone()),
                &owner,
                &key_object,
                &key_attrs,
                &HashSet::new(),
                "",
            )
            .await
            .map_err(|e| crate::error::KmsError::ServerError(e.to_string()))?;

        // A claim that returns `false` proves the warning was already recorded.
        let claim = |threshold: i64| {
            let kms = &kms;
            let uid = uid.clone();
            async move {
                kms.database
                    .claim_expiry_warning(&uid, threshold, now.unix_timestamp(), 0)
                    .await
                    .map_err(|e| crate::error::KmsError::ServerError(e.to_string()))
            }
        };

        // First call: the warning is emitted and recorded at threshold 7.
        dispatch_renewal_warnings(&kms).await;
        assert!(!claim(7).await?, "threshold 7 must be recorded");

        // Second call (a restart or another instance would do the same): still recorded once.
        dispatch_renewal_warnings(&kms).await;
        assert!(!claim(7).await?, "threshold 7 must stay recorded");

        // Manually advance to within 1 day by updating initial_date.
        let owm = kms
            .database
            .retrieve_object_arc(&uid)
            .await
            .map_err(|e| crate::error::KmsError::ServerError(e.to_string()))?
            .expect("key must exist");
        let mut attrs_1d = owm.attributes().clone();
        attrs_1d.initial_date = Some(now - time::Duration::days(6)); // due in 1 day
        kms.database
            .update_object(&uid, owm.object(), &attrs_1d, None)
            .await
            .map_err(|e| crate::error::KmsError::ServerError(e.to_string()))?;

        // Third call: the more urgent threshold (1 day) fires and is recorded.
        dispatch_renewal_warnings(&kms).await;
        assert!(!claim(1).await?, "threshold 1 must be recorded");

        Ok(())
    }

    /// Verify that the private key generated by the `Certify` operation (the "generate key pair
    /// and issue a certificate" path) has `initial_date` set so that the auto-rotation scheduler
    /// can compute the first rotation deadline after the user calls `SetAttribute RotateInterval`.
    ///
    /// Regression test: without the fix, `certify_op.rs` stored the generated key pair via
    /// `AtomicOperation::Upsert` without calling `setup_with_lifecycle()`, leaving
    /// `initial_date = None`.  `is_due_for_rotation` then returned `false` immediately because
    /// neither `rotate_date` nor `initial_date` was set, so the scheduler silently skipped the
    /// key forever.
    #[tokio::test]
    async fn test_auto_rotation_keypair_from_certify_flow() -> KResult<()> {
        use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::{
            kmip_attributes::Attribute,
            kmip_operations::Certify,
            kmip_types::{CertificateAttributes, CryptographicAlgorithm, LinkType},
        };

        let kms = test_kms().await?;
        let owner = UserId::from("certify_keypair_rotation_test@example.com");

        // Create a self-signed RSA certificate via Certify — this also creates a fresh RSA
        // keypair internally (the `Subject::KeypairAndSubjectName` code path).
        let certify_req = Certify {
            attributes: Some(Attributes {
                cryptographic_algorithm: Some(CryptographicAlgorithm::RSA),
                cryptographic_length: Some(2048),
                activation_date: Some(time::OffsetDateTime::now_utc()),
                certificate_attributes: Some(Box::new(CertificateAttributes::parse_subject_line(
                    "CN=keypair-rotation-test",
                )?)),
                ..Attributes::default()
            }),
            ..Certify::default()
        };
        let cert_id = kms
            .certify(certify_req, &owner)
            .await?
            .unique_identifier
            .to_string();

        // Follow PrivateKeyLink to get the private key UID.
        let cert_owm = kms
            .database
            .retrieve_object_arc(&cert_id)
            .await
            .map_err(|e| crate::error::KmsError::ServerError(e.to_string()))?
            .expect("certificate must exist after Certify");
        let sk_uid = cert_owm
            .attributes()
            .link
            .as_deref()
            .unwrap_or_default()
            .iter()
            .find(|lnk| lnk.link_type == LinkType::PrivateKeyLink)
            .map(|lnk| lnk.linked_object_identifier.to_string())
            .expect("certificate must have a PrivateKeyLink");

        // Regression: the private key must have `initial_date` set so the scheduler can compute
        // the first rotation deadline without any manual override.
        let sk_owm = kms
            .database
            .retrieve_object_arc(&sk_uid)
            .await
            .map_err(|e| crate::error::KmsError::ServerError(e.to_string()))?
            .expect("private key must exist after Certify");
        assert!(
            sk_owm.attributes().initial_date.is_some(),
            "Certify must set initial_date on the generated private key so the scheduler can \
             compute the first rotation deadline (regression: setup_with_lifecycle was never \
             called in certify_op.rs)"
        );

        // Set RotateInterval on the private key — this implicitly enables auto-rotation
        // (rotate_automatic = true) and sets rotate_name.
        Box::pin(set_attribute(
            &kms,
            SetAttribute {
                unique_identifier: Some(UniqueIdentifier::TextString(sk_uid.clone())),
                new_attribute: Attribute::RotateInterval(3600),
            },
            &owner,
        ))
        .await?;

        // Confirm the key appears in find_due_for_rotation at now + 2 h
        // (initial_date ≈ now, interval = 1 h → next rotation ≈ now + 1 h < now + 2 h).
        let horizon = time::OffsetDateTime::now_utc() + time::Duration::hours(2);
        let due = kms
            .database
            .find_due_for_rotation(horizon)
            .await
            .map_err(|e| crate::error::KmsError::ServerError(e.to_string()))?;
        assert!(
            due.iter().any(|(uid, _)| uid == &sk_uid),
            "private key from Certify flow must appear in find_due_for_rotation after \
             SetAttribute RotateInterval"
        );

        // Make the key immediately overdue so run_auto_rotation (which uses now internally)
        // will pick it up.  Backdate initial_date to 2 h ago — the same pattern used by
        // test_auto_rotation_rotates_due_certificate and similar tests.
        let sk_owm2 = kms
            .database
            .retrieve_object_arc(&sk_uid)
            .await
            .map_err(|e| crate::error::KmsError::ServerError(e.to_string()))?
            .expect("private key must still exist");
        let mut overdue_attrs = sk_owm2.attributes().clone();
        overdue_attrs.initial_date =
            Some(time::OffsetDateTime::now_utc() - time::Duration::hours(2));
        kms.database
            .update_object(&sk_uid, sk_owm2.object(), &overdue_attrs, None)
            .await
            .map_err(|e| crate::error::KmsError::ServerError(e.to_string()))?;

        // Trigger auto-rotation: the scheduler must issue a ReKeyKeyPair.
        run_auto_rotation(&kms).await;

        // The original private key must be Deactivated after rotation.
        let updated_sk = kms
            .database
            .retrieve_object_arc(&sk_uid)
            .await
            .map_err(|e| crate::error::KmsError::ServerError(e.to_string()))?
            .expect("private key must still exist after auto-rotation");
        assert_eq!(
            updated_sk.state(),
            State::Deactivated,
            "private key from Certify flow must be Deactivated after auto-rotation"
        );

        Ok(())
    }

    /// Verify that a certificate enrolled in a keyset follows the documented `@N` UID scheme
    /// (`cert-id@1`, `cert-id@2`, …) on each successive auto-rotation, matching the symmetric
    /// and key-pair keyset UID scheme.
    #[tokio::test]
    async fn test_recertify_keyset_uid_scheme() -> KResult<()> {
        use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::{
            kmip_operations::Certify,
            kmip_types::{
                CertificateAttributes, CryptographicDomainParameters, LinkType, RecommendedCurve,
            },
        };

        let kms = test_kms().await?;
        let owner = UserId::from("keyset_cert_uid_test@example.com");
        let now = time::OffsetDateTime::now_utc();

        // Issue a self-signed EC certificate; its auto-assigned UID becomes the keyset name.
        let certify_req = Certify {
            attributes: Some(Attributes {
                cryptographic_algorithm: Some(CryptographicAlgorithm::ECDSA),
                cryptographic_domain_parameters: Some(CryptographicDomainParameters {
                    recommended_curve: Some(RecommendedCurve::P256),
                    ..CryptographicDomainParameters::default()
                }),
                activation_date: Some(time::OffsetDateTime::now_utc()),
                certificate_attributes: Some(Box::new(CertificateAttributes::parse_subject_line(
                    "CN=keyset-uid-test",
                )?)),
                ..Attributes::default()
            }),
            ..Certify::default()
        };
        let cert_id = kms
            .certify(certify_req, &owner)
            .await?
            .unique_identifier
            .to_string();

        // Enroll the certificate in a keyset and make it immediately overdue.
        let owm = kms
            .database
            .retrieve_object_arc(&cert_id)
            .await
            .map_err(|e| crate::error::KmsError::ServerError(e.to_string()))?
            .expect("certificate must exist after Certify");
        let mut attrs = owm.attributes().clone();
        attrs.rotate_name = Some(cert_id.clone().into()); // keyset name = cert UID (gen 0 invariant)
        attrs.rotate_automatic = Some(true);
        attrs.rotate_interval = Some(3600); // 1 hour
        attrs.initial_date = Some(now - time::Duration::hours(2)); // overdue
        kms.database
            .update_object(&cert_id, owm.object(), &attrs, None)
            .await
            .map_err(|e| crate::error::KmsError::ServerError(e.to_string()))?;

        // First auto-rotation — new UID must be `{cert_id}@1`.
        run_auto_rotation(&kms).await;

        let gen0_owm = kms
            .database
            .retrieve_object_arc(&cert_id)
            .await
            .map_err(|e| crate::error::KmsError::ServerError(e.to_string()))?
            .expect("gen-0 cert must still exist after rotation");
        assert_eq!(
            gen0_owm.state(),
            State::Deactivated,
            "gen-0 certificate must be Deactivated after auto-rotation"
        );

        let gen1_uid = gen0_owm
            .attributes()
            .link
            .as_deref()
            .unwrap_or_default()
            .iter()
            .find(|lnk| lnk.link_type == LinkType::ReplacementObjectLink)
            .map(|lnk| lnk.linked_object_identifier.to_string())
            .expect("gen-0 cert must have a ReplacementObjectLink");
        assert_eq!(
            gen1_uid,
            format!("{cert_id}@1"),
            "first rotation must produce UID '{cert_id}@1'"
        );

        // Verify gen-1 attributes.
        let gen1_owm = kms
            .database
            .retrieve_object_arc(&gen1_uid)
            .await
            .map_err(|e| crate::error::KmsError::ServerError(e.to_string()))?
            .expect("gen-1 cert must exist");
        let gen1_attrs = gen1_owm.attributes();
        assert_eq!(
            gen1_attrs
                .rotate_name
                .as_ref()
                .and_then(cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::kmip_types::RotateName::value),
            Some(cert_id.as_str()),
            "gen-1 cert must inherit rotate_name"
        );
        assert_eq!(
            gen1_attrs.rotate_generation,
            Some(1),
            "gen-1 cert must have rotate_generation = 1"
        );

        Ok(())
    }

    /// A `Conflict` (concurrent modification) is a skip, not a failure; any other error still
    /// surfaces so the failure is logged and counted.
    #[tokio::test]
    async fn test_finish_rotation_skips_conflict_only() -> KResult<()> {
        use crate::error::KmsError;

        let kms = test_kms().await?;
        let owner = UserId::from("owner");
        let conflict = Err(KmsError::Conflict("stale version".to_owned()));
        finish_rotation(&kms, "uid", &owner, "AES", None, conflict).await?;
        let failure = Err(KmsError::ServerError("boom".to_owned()));
        let result = finish_rotation(&kms, "uid", &owner, "AES", None, failure).await;
        assert!(matches!(result, Err(KmsError::ServerError(_))));
        Ok(())
    }

    // ── Certificates whose lifecycle dates elapsed before the renewal ─────────

    /// Issue a self-signed EC certificate (and its key pair) owned by `owner`.
    async fn certify_self_signed(kms: &crate::core::KMS, owner: &UserId) -> KResult<String> {
        use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::{
            kmip_operations::Certify,
            kmip_types::{CertificateAttributes, CryptographicDomainParameters, RecommendedCurve},
        };

        let certify_req = Certify {
            attributes: Some(Attributes {
                cryptographic_algorithm: Some(CryptographicAlgorithm::ECDSA),
                cryptographic_domain_parameters: Some(CryptographicDomainParameters {
                    recommended_curve: Some(RecommendedCurve::P256),
                    ..CryptographicDomainParameters::default()
                }),
                activation_date: Some(time::OffsetDateTime::now_utc()),
                certificate_attributes: Some(Box::new(CertificateAttributes::parse_subject_line(
                    "CN=elapsed-lifecycle-test",
                )?)),
                ..Attributes::default()
            }),
            ..Certify::default()
        };
        Ok(kms
            .certify(certify_req, owner)
            .await?
            .unique_identifier
            .to_string())
    }

    /// Store `state` (column and attributes) on the certificate and apply `edit` to its
    /// attributes, bypassing the lifecycle so the dates can be backdated.
    async fn rewrite_certificate(
        kms: &crate::core::KMS,
        cert_id: &str,
        state: State,
        edit: impl FnOnce(&mut Attributes),
    ) -> KResult<()> {
        let owm = kms
            .database
            .retrieve_object(cert_id)
            .await?
            .expect("certificate must exist");
        let mut attributes = owm.attributes().clone();
        attributes.state = Some(state);
        edit(&mut attributes);
        kms.database
            .update_object(cert_id, owm.object(), &attributes, None)
            .await?;
        kms.database.update_state(cert_id, state).await?;
        Ok(())
    }

    /// Assert that `old_id` was renewed: it is Deactivated with a `ReplacementObjectLink` to a
    /// persisted certificate whose `ReplacedObjectLink` points back. Returns the successor.
    async fn assert_renewed(
        kms: &crate::core::KMS,
        old_id: &str,
    ) -> KResult<cosmian_kms_server_database::reexport::cosmian_kms_interfaces::ObjectWithMetadata>
    {
        use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::{
            kmip_objects::ObjectType, kmip_types::LinkType,
        };

        let old = kms
            .database
            .retrieve_object(old_id)
            .await?
            .expect("old certificate must still exist");
        assert_eq!(old.state(), State::Deactivated, "old certificate {old_id}");
        let new_id = old
            .attributes()
            .get_link(LinkType::ReplacementObjectLink)
            .expect("old certificate must link its replacement")
            .to_string();
        let new = kms
            .database
            .retrieve_object(&new_id)
            .await?
            .expect("replacement certificate must be persisted");
        assert_eq!(new.object().object_type(), ObjectType::Certificate);
        assert_eq!(
            new.attributes()
                .get_link(LinkType::ReplacedObjectLink)
                .map(|link| link.to_string()),
            Some(old_id.to_owned()),
            "replacement {new_id} must link the certificate it replaces"
        );
        Ok(new)
    }

    /// `ReCertify` renews a certificate whose Activation and/or Deactivation Date elapsed
    /// before the request. Retrieval persists the automatic transition (bumping the stored
    /// version); the renewal must commit against that write instead of conflicting with it.
    #[tokio::test]
    async fn test_recertify_after_elapsed_lifecycle_dates() -> KResult<()> {
        use super::ReCertify;

        let kms = test_kms().await?;
        let owner = UserId::from("recertify_elapsed_dates@example.com");
        let now = time::OffsetDateTime::now_utc();
        // (stored state, Deactivation Date): activation elapsed → Active, then retired by the
        // renewal; deactivation elapsed → Deactivated; both elapsed → Deactivated.
        let cases = [
            (State::PreActive, None),
            (State::Active, Some(now - time::Duration::hours(1))),
            (State::PreActive, Some(now - time::Duration::hours(1))),
        ];
        for (stored_state, deactivation_date) in cases {
            let cert_id = certify_self_signed(&kms, &owner).await?;
            rewrite_certificate(&kms, &cert_id, stored_state, |attributes| {
                attributes.activation_date = Some(now - time::Duration::hours(2));
                attributes.deactivation_date = deactivation_date;
            })
            .await?;

            let new_id = kms
                .recertify(
                    ReCertify {
                        unique_identifier: Some(UniqueIdentifier::TextString(cert_id.clone())),
                        ..Default::default()
                    },
                    &owner,
                )
                .await?
                .unique_identifier
                .to_string();

            let new = assert_renewed(&kms, &cert_id).await?;
            assert_eq!(
                new.id(),
                new_id,
                "{stored_state}: response names the successor"
            );
        }
        Ok(())
    }

    /// The scheduler renews, on its first tick, a due Active certificate whose Deactivation
    /// Date has elapsed (the renewal used to `Conflict` with the automatic deactivation it
    /// triggered, and was skipped on every tick), and re-arms the successor's rotation policy.
    #[tokio::test]
    async fn test_auto_rotation_renews_certificate_with_elapsed_deactivation() -> KResult<()> {
        let kms = test_kms().await?;
        let owner = UserId::from("auto_rotate_elapsed_deactivation@example.com");
        let now = time::OffsetDateTime::now_utc();
        let cert_id = certify_self_signed(&kms, &owner).await?;
        rewrite_certificate(&kms, &cert_id, State::Active, |attributes| {
            attributes.rotate_automatic = Some(true);
            attributes.rotate_interval = Some(3600);
            attributes.initial_date = Some(now - time::Duration::hours(2));
            attributes.deactivation_date = Some(now - time::Duration::hours(1));
        })
        .await?;

        run_auto_rotation(&kms).await;

        let new = assert_renewed(&kms, &cert_id).await?;
        assert_eq!(new.attributes().rotate_automatic, Some(true));
        assert_eq!(new.attributes().rotate_interval, Some(3600));
        let due = kms
            .database
            .find_due_for_rotation(time::OffsetDateTime::now_utc())
            .await?;
        assert!(
            !due.iter().any(|(uid, _)| uid == &cert_id),
            "the renewed certificate must leave the rotation schedule"
        );
        Ok(())
    }

    // ── Renewal chains: every generation is dated from its own rotation ───────
    //
    // Time is simulated by backdating the stored dates (`age`) before each tick; the re-key
    // paths stamp the real clock, so the tests assert on dates relative to the test start.

    /// Create an AES key rotating every hour (`edit` adjusts the attributes) and return its UID.
    async fn create_rotating_aes(
        kms: &crate::core::KMS,
        owner: &UserId,
        state: State,
        edit: impl FnOnce(&mut Attributes),
    ) -> KResult<String> {
        let uid = uuid::Uuid::new_v4().to_string();
        let mut attributes = Attributes {
            cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
            state: Some(state),
            rotate_automatic: Some(true),
            rotate_interval: Some(3600),
            ..Default::default()
        };
        edit(&mut attributes);
        kms.database
            .create(
                Some(uid.clone()),
                owner,
                &make_aes256_key(),
                &attributes,
                &HashSet::new(),
                "",
            )
            .await?;
        Ok(uid)
    }

    /// Edit the stored attributes of `uid`; the state column is left untouched.
    async fn rewrite(
        kms: &crate::core::KMS,
        uid: &str,
        edit: impl FnOnce(&mut Attributes),
    ) -> KResult<()> {
        let owm = kms
            .database
            .retrieve_object(uid)
            .await?
            .expect("key must exist");
        let mut attributes = owm.attributes().clone();
        edit(&mut attributes);
        kms.database
            .update_object(uid, owm.object(), &attributes, None)
            .await?;
        Ok(())
    }

    /// Make `hours` pass for `uid`: shift every stored date back by that much.
    async fn age(kms: &crate::core::KMS, uid: &str, hours: i64) -> KResult<()> {
        let shift = time::Duration::hours(hours);
        rewrite(kms, uid, |attributes| {
            for date in [
                &mut attributes.initial_date,
                &mut attributes.rotate_date,
                &mut attributes.activation_date,
                &mut attributes.deactivation_date,
            ] {
                *date = date.map(|d| d - shift);
            }
        })
        .await
    }

    /// Assert that `uid` was rotated (it is Deactivated) and return its replacement's UID.
    async fn replacement_of(kms: &crate::core::KMS, uid: &str) -> KResult<String> {
        use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::kmip_types::LinkType;

        let old = kms
            .database
            .retrieve_object(uid)
            .await?
            .expect("rotated key must still exist");
        assert_eq!(old.state(), State::Deactivated, "{uid} must be rotated");
        Ok(old
            .attributes()
            .get_link(LinkType::ReplacementObjectLink)
            .expect("rotated key must link its replacement")
            .to_string())
    }

    /// The auto-rotated chain keeps rotating generation after generation: each replacement is
    /// Active, re-armed, linked back, and not rotated again by an immediate second tick.
    #[tokio::test]
    async fn test_auto_rotation_chain_renews_over_several_cycles() -> KResult<()> {
        use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::kmip_types::LinkType;

        let kms = test_kms().await?;
        let owner = UserId::from("auto_rotate_chain@example.com");
        let started = now();
        let mut head = create_rotating_aes(&kms, &owner, State::Active, |attributes| {
            attributes.initial_date = Some(started - time::Duration::hours(2));
        })
        .await?;

        for cycle in 1..=3 {
            run_auto_rotation(&kms).await;
            let next = replacement_of(&kms, &head).await?;

            let new = kms
                .database
                .retrieve_object(&next)
                .await?
                .expect("successor");
            assert_eq!(new.state(), State::Active, "cycle {cycle}");
            assert_eq!(
                new.attributes().rotate_automatic,
                Some(true),
                "cycle {cycle}"
            );
            assert_eq!(
                new.attributes().rotate_interval,
                Some(3600),
                "cycle {cycle}"
            );
            assert_eq!(
                new.attributes()
                    .get_link(LinkType::ReplacedObjectLink)
                    .map(|link| link.to_string()),
                Some(head.clone()),
                "cycle {cycle}"
            );

            // Just rotated: the next tick must leave the new head alone.
            run_auto_rotation(&kms).await;
            let again = kms
                .database
                .retrieve_object(&next)
                .await?
                .expect("successor");
            assert_eq!(again.state(), State::Active, "cycle {cycle}: rotated twice");

            age(&kms, &next, 2).await?;
            head = next;
        }
        let last = kms.database.retrieve_object(&head).await?.expect("head");
        assert_eq!(last.state(), State::Active);
        Ok(())
    }

    /// A replacement is dated from the rotation (KMIP 2.1 Re-key with Offset 0): it activates
    /// now and keeps the window between the old Activation and Deactivation Dates, instead of
    /// inheriting the previous generation's dates.
    #[tokio::test]
    async fn test_auto_rotation_dates_replacement_from_now() -> KResult<()> {
        let kms = test_kms().await?;
        let owner = UserId::from("auto_rotate_dates@example.com");
        let started = now();
        let window = time::Duration::minutes(150);
        let mut head = create_rotating_aes(&kms, &owner, State::Active, |attributes| {
            attributes.initial_date = Some(started - time::Duration::hours(2));
            attributes.activation_date = Some(started - time::Duration::hours(2));
            attributes.deactivation_date = Some(started + time::Duration::minutes(30));
        })
        .await?;

        for cycle in 1..=2 {
            run_auto_rotation(&kms).await;
            let next = replacement_of(&kms, &head).await?;

            let new = kms
                .database
                .retrieve_object(&next)
                .await?
                .expect("successor");
            assert_eq!(new.state(), State::Active, "cycle {cycle}");
            let activation = new.attributes().activation_date.expect("Activation Date");
            let deactivation = new
                .attributes()
                .deactivation_date
                .expect("Deactivation Date");
            assert!(
                activation >= started - time::Duration::seconds(1),
                "cycle {cycle}: activation {activation} predates the rotation"
            );
            assert!(
                (deactivation - activation - window).abs() < time::Duration::seconds(2),
                "cycle {cycle}: window {} instead of {window}",
                deactivation - activation
            );
            assert!(deactivation > now(), "cycle {cycle}: born past its end");

            age(&kms, &next, 2).await?;
            head = next;
        }
        Ok(())
    }

    /// The Rotate Offset is the Offset of every automatic re-key (KMIP 2.1 §4.54): each
    /// replacement activates that long after its rotation, is Pre-Active until then, and keeps
    /// the Rotate Offset for the next generation.
    #[tokio::test]
    async fn test_auto_rotation_uses_rotate_offset_as_rekey_offset() -> KResult<()> {
        let kms = test_kms().await?;
        let owner = UserId::from("auto_rotate_offset@example.com");
        let started = now();
        let offset = time::Duration::minutes(30);
        let mut head = create_rotating_aes(&kms, &owner, State::Active, |attributes| {
            attributes.initial_date = Some(started - time::Duration::hours(2));
            attributes.rotate_offset = Some(offset.whole_seconds());
        })
        .await?;

        for cycle in 1..=2 {
            run_auto_rotation(&kms).await;
            let next = replacement_of(&kms, &head).await?;

            let new = kms
                .database
                .retrieve_object(&next)
                .await?
                .expect("successor");
            assert_eq!(new.state(), State::PreActive, "cycle {cycle}");
            let activation = new.attributes().activation_date.expect("Activation Date");
            assert!(
                (activation - started - offset).abs() < time::Duration::seconds(5),
                "cycle {cycle}: activation {activation} is not rotation + {offset}"
            );
            assert_eq!(
                new.attributes().rotate_offset,
                Some(offset.whole_seconds()),
                "cycle {cycle}: the Rotate Offset must reach the next generation"
            );
            assert_eq!(
                new.attributes().rotate_interval,
                Some(3600),
                "cycle {cycle}"
            );

            // Time passes: the Activation Date is reached and the generation is due again.
            age(&kms, &next, 2).await?;
            head = next;
        }
        Ok(())
    }

    /// Without an Activation Date there is no window to shift: the replacement activates now
    /// and keeps the Deactivation Date as is (`Attributes::for_replacement`).
    #[tokio::test]
    async fn test_auto_rotation_without_activation_date_keeps_deactivation_date() -> KResult<()> {
        let kms = test_kms().await?;
        let owner = UserId::from("auto_rotate_no_activation@example.com");
        let started = now();
        let deactivation = started + time::Duration::hours(1);
        let uid = create_rotating_aes(&kms, &owner, State::Active, |attributes| {
            attributes.initial_date = Some(started - time::Duration::hours(2));
            attributes.deactivation_date = Some(deactivation);
        })
        .await?;

        run_auto_rotation(&kms).await;

        let next = replacement_of(&kms, &uid).await?;
        let new = kms
            .database
            .retrieve_object(&next)
            .await?
            .expect("successor");
        let activation = new.attributes().activation_date.expect("Activation Date");
        assert!(activation >= started - time::Duration::seconds(1));
        let kept = new
            .attributes()
            .deactivation_date
            .expect("Deactivation Date");
        assert!((kept - deactivation).abs() < time::Duration::seconds(2));
        Ok(())
    }

    /// A Pre-Active key (stored state, Activation Date ahead) joins the schedule once its
    /// Activation Date has passed, without anyone having to use it first.
    #[tokio::test]
    async fn test_auto_rotation_activates_due_pre_active_key() -> KResult<()> {
        use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::kmip_types::LinkType;

        let kms = test_kms().await?;
        let owner = UserId::from("auto_rotate_pre_active@example.com");
        let started = now();
        let uid = create_rotating_aes(&kms, &owner, State::PreActive, |attributes| {
            attributes.initial_date = Some(started - time::Duration::hours(2));
            attributes.activation_date = Some(started + time::Duration::hours(1));
        })
        .await?;

        // Activation Date ahead: the interval elapsed, but the key is not yet in service.
        run_auto_rotation(&kms).await;
        let untouched = kms.database.retrieve_object(&uid).await?.expect("key");
        assert_eq!(untouched.state(), State::PreActive);
        assert!(
            untouched
                .attributes()
                .get_link(LinkType::ReplacementObjectLink)
                .is_none()
        );

        // The Activation Date passes; the stored state is still Pre-Active.
        age(&kms, &uid, 2).await?;
        run_auto_rotation(&kms).await;
        let next = replacement_of(&kms, &uid).await?;
        let new = kms
            .database
            .retrieve_object(&next)
            .await?
            .expect("successor");
        assert_eq!(new.state(), State::Active);
        Ok(())
    }

    /// A key pair created by `CreateKeyPair` and armed on its private key keeps rotating:
    /// each new private key is Active, re-armed and linked to its public key.
    #[tokio::test]
    async fn test_auto_rotation_key_pair_chain_renews() -> KResult<()> {
        use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::{
            extra::tagging::VENDOR_ID_COSMIAN,
            kmip_types::{LinkType, RecommendedCurve},
            requests::{EcKeyUsage, create_ec_key_pair_request},
        };

        let kms = test_kms().await?;
        let owner = UserId::from("auto_rotate_key_pair_chain@example.com");
        let request = create_ec_key_pair_request(
            VENDOR_ID_COSMIAN,
            None,
            Vec::<String>::new(),
            RecommendedCurve::P256,
            EcKeyUsage::Sign,
            false,
            None,
        )?;
        let mut head = kms
            .create_key_pair(request, &owner)
            .await?
            .private_key_unique_identifier
            .to_string();
        let started = now();
        rewrite(&kms, &head, |attributes| {
            attributes.rotate_automatic = Some(true);
            attributes.rotate_interval = Some(3600);
            attributes.initial_date = Some(started - time::Duration::hours(2));
        })
        .await?;

        for cycle in 1..=2 {
            run_auto_rotation(&kms).await;
            let next = replacement_of(&kms, &head).await?;

            let new = kms
                .database
                .retrieve_object(&next)
                .await?
                .expect("private key");
            assert_eq!(new.state(), State::Active, "cycle {cycle}");
            assert_eq!(
                new.attributes().rotate_automatic,
                Some(true),
                "cycle {cycle}"
            );
            assert_eq!(
                new.attributes().rotate_interval,
                Some(3600),
                "cycle {cycle}"
            );
            let public = new
                .attributes()
                .get_link(LinkType::PublicKeyLink)
                .expect("the new private key must link its public key")
                .to_string();
            let public = kms
                .database
                .retrieve_object(&public)
                .await?
                .expect("public key");
            assert_eq!(public.state(), State::Active, "cycle {cycle}");

            // Just rotated: not rotated again by the next tick.
            run_auto_rotation(&kms).await;
            let again = kms
                .database
                .retrieve_object(&next)
                .await?
                .expect("private key");
            assert_eq!(again.state(), State::Active, "cycle {cycle}: rotated twice");

            age(&kms, &next, 2).await?;
            head = next;
        }
        Ok(())
    }
}
