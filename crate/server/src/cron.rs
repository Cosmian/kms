use std::{future::Future, sync::Arc};

use cosmian_kms_access::audit::{AuditEventDraft, AuditResult, audit_now};
use cosmian_kms_server_database::reexport::cosmian_kmip::{
    kmip_0::kmip_types::State,
    kmip_2_1::kmip_objects::{Object, ObjectType},
};
use cosmian_logger::{debug, error, info, warn};
use tokio::sync::oneshot;

use crate::{
    core::{
        KMS,
        creation_conflicts::publish_creation_conflict_copies,
        operations::{
            certificate_expiry::run_certificate_expiry_scan, dispatch_renewal_warnings,
            run_auto_rotation,
        },
    },
    result::KResult,
};

const CLUSTER_HEARTBEAT_INTERVAL_SECS: u64 = 5;
/// Period of the publication of creations discarded by multi-region replication (#1906).
const CREATION_CONFLICT_INTERVAL_SECS: u64 = 60;
pub(crate) const CLUSTER_NODE_TIMEOUT_SECS: i64 = 15;

/// Whether this node belongs to a follower region of a multi-region deployment.
///
/// The job locks of [`run_with_cluster_lock`] live in the node's own database, and each region has
/// its own, so they do not exclude a job running in another region: a job that must run in one
/// region only is skipped on a follower.
fn is_follower_region(kms: &KMS) -> bool {
    kms.params.region_role == crate::config::RegionRole::Follower
}

/// One run of the auto-rotation job. Rotation creates a new key version and a renewal warning is a
/// notification: run in every region, both would be duplicated, so only the leader region runs them.
async fn run_auto_rotation_job(kms: &Arc<KMS>) {
    if is_follower_region(kms) {
        debug!("[auto-rotate-cron] Skipping auto-rotation on follower region");
        return;
    }
    run_with_cluster_lock(kms, "auto-rotation", || async {
        run_auto_rotation(kms).await;
        dispatch_renewal_warnings(kms).await;
    })
    .await;
}

async fn run_with_cluster_lock<F, Fut>(kms: &Arc<KMS>, lock_name: &str, action: F)
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = ()>,
{
    match kms.database.with_cron_lock(lock_name, action).await {
        Ok(true) => {}
        Ok(false) => debug!("[{lock_name}] Skipping scheduled work; another node holds the lock"),
        Err(e) => warn!("[{lock_name}] Failed to acquire or release cluster lock: {e}"),
    }
}

/// Publish this node's heartbeat and elect a leader, shown by `/cluster/status` only. Also
/// refreshes the leader-region claim of a leader region that has a `region_id`, and publishes
/// the creations that multi-region replication discarded (every region: their staging is local
/// to the region whose row lost).
pub fn spawn_cluster_heartbeat_cron(kms: Arc<KMS>) -> oneshot::Sender<()> {
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();

    std::thread::spawn(move || {
        let rt = match tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        {
            Ok(rt) => rt,
            Err(e) => {
                warn!("[cluster-heartbeat] Failed to build runtime: {e}");
                return;
            }
        };

        rt.block_on(async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(
                CLUSTER_HEARTBEAT_INTERVAL_SECS,
            ));
            let claim_period =
                std::time::Duration::from_secs(kms.region_leader_refresh_interval_secs());
            // The claim was just written at startup: first refresh one period later.
            let mut claim_interval =
                tokio::time::interval_at(tokio::time::Instant::now() + claim_period, claim_period);
            let mut conflict_interval = tokio::time::interval(std::time::Duration::from_secs(
                CREATION_CONFLICT_INTERVAL_SECS,
            ));
            let mut shutdown_rx = shutdown_rx;
            loop {
                tokio::select! {
                    _ = interval.tick() => {
                        update_cluster_heartbeat(&kms).await;
                    }
                    _ = claim_interval.tick() => {
                        kms.refresh_region_leader_claim().await;
                    }
                    _ = conflict_interval.tick() => {
                        publish_creation_conflict_copies(&kms).await;
                    }
                    _ = &mut shutdown_rx => {
                        debug!("[cluster-heartbeat] Shutdown signal received; stopping");
                        break;
                    }
                }
            }
        });
    });

    shutdown_tx
}

pub(crate) async fn update_cluster_heartbeat(kms: &Arc<KMS>) {
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let stale_before = now.saturating_sub(CLUSTER_NODE_TIMEOUT_SECS);
    let node_id = &kms.node_id;
    let version = env!("CARGO_PKG_VERSION");
    let existing_nodes = match kms.database.list_cluster_nodes(stale_before).await {
        Ok(nodes) => nodes,
        Err(e) => {
            warn!("[cluster-heartbeat] Failed to list nodes before heartbeat: {e}");
            return;
        }
    };
    let is_leader = existing_nodes
        .iter()
        .any(|node| node.node_id == node_id.as_str() && node.is_leader);

    if let Err(e) = kms
        .database
        .record_cluster_heartbeat(node_id, version, now, is_leader, stale_before)
        .await
    {
        warn!("[cluster-heartbeat] Failed to persist node heartbeat: {e}");
        return;
    }

    // Only elect when no live leader exists; the check is repeated under the lock.
    if !existing_nodes.iter().any(|node| node.is_leader)
        && let Err(e) = kms
            .database
            .with_cron_lock("cluster-heartbeat-leader", || async {
                match kms.database.list_cluster_nodes(stale_before).await {
                    Ok(nodes) if nodes.iter().any(|node| node.is_leader) => {}
                    Ok(_) => {
                        if let Err(e) = kms
                            .database
                            .record_cluster_heartbeat(node_id, version, now, true, stale_before)
                            .await
                        {
                            warn!("[cluster-heartbeat] Failed to publish leader status: {e}");
                        }
                    }
                    Err(e) => {
                        warn!("[cluster-heartbeat] Failed to list nodes during election: {e}");
                    }
                }
            })
            .await
    {
        warn!("[cluster-heartbeat] Leader election failed: {e}");
    }

    match kms.database.list_cluster_nodes(stale_before).await {
        Ok(nodes) => {
            if let Some(metrics) = &kms.metrics {
                metrics.update_cluster_nodes_count(i64::try_from(nodes.len()).unwrap_or(i64::MAX));
                metrics.update_cluster_leader(
                    nodes
                        .iter()
                        .any(|node| node.node_id == node_id.as_str() && node.is_leader),
                );
            }
        }
        Err(e) => warn!("[cluster-heartbeat] Failed to list live nodes: {e}"),
    }
}

/// Spawns the KV TTL-expiry cron thread: periodically destroys secret
/// versions whose `options.ttl` (issue #863) has elapsed.
///
/// Returns a `oneshot::Sender<()>` that cleanly stops the thread when sent.
/// Not spawned when `interval_secs == 0`.
pub fn spawn_kv_ttl_cron(kms: Arc<KMS>, interval_secs: u64) -> oneshot::Sender<()> {
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();

    std::thread::spawn(move || {
        let rt = match tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        {
            Ok(rt) => rt,
            Err(e) => {
                warn!("[kv-ttl-cron] Failed to build runtime: {e}");
                return;
            }
        };

        rt.block_on(async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(interval_secs));
            let mut shutdown_rx = shutdown_rx;
            loop {
                tokio::select! {
                    _ = interval.tick() => {
                        run_with_cluster_lock(&kms, "kv-ttl", || async {
                            match Box::pin(crate::routes::kv::metadata::sweep_expired_versions(&kms)).await {
                                Ok(0) => {}
                                Ok(destroyed) => {
                                    info!("[kv-ttl-cron] destroyed {destroyed} expired KV secret version(s)");
                                }
                                Err(e) => warn!("[kv-ttl-cron] sweep failed: {e}"),
                            }
                        }).await;
                    }
                    _ = &mut shutdown_rx => {
                        debug!("[kv-ttl-cron] Shutdown signal received; stopping");
                        break;
                    }
                }
            }
        });
    });

    shutdown_tx
}

/// Spawn a background thread that periodically runs the key auto-rotation check.
/// The thread runs independently of the metrics cron and is spawned whenever
/// `auto_rotation_check_interval_secs > 0` in the server configuration.
///
/// Returns a `oneshot::Sender<()>` that cleanly stops the thread when sent.
pub fn spawn_auto_rotation_cron(kms: Arc<KMS>) -> oneshot::Sender<()> {
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let interval_secs = kms.params.auto_rotation_check_interval_secs;

    std::thread::spawn(move || {
        let rt = match tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        {
            Ok(rt) => rt,
            Err(e) => {
                debug!("[auto-rotate-cron] Failed to build runtime: {}", e);
                return;
            }
        };

        rt.block_on(async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(interval_secs));
            let mut shutdown_rx = shutdown_rx;
            loop {
                tokio::select! {
                    _ = interval.tick() => {
                        debug!("[auto-rotate-cron] Running scheduled key auto-rotation check");
                        run_auto_rotation_job(&kms).await;
                    }
                    _ = &mut shutdown_rx => {
                        debug!("[auto-rotate-cron] Shutdown signal received; stopping cron thread");
                        break;
                    }
                }
            }
        });
    });

    shutdown_tx
}

/// Spawn a background thread that periodically publishes the certificate expiry warnings
/// (`--events-certificate-expiry-scan-hours`). A scan runs on one node of a cluster and in the
/// leader region only: it publishes events and records the scan time in the database.
///
/// Returns a `oneshot::Sender<()>` that cleanly stops the thread when sent. Not spawned when
/// `interval` is zero.
pub fn spawn_certificate_expiry_cron(
    kms: Arc<KMS>,
    interval: std::time::Duration,
) -> oneshot::Sender<()> {
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    // `tokio::time::interval` panics on a zero period.
    if interval.is_zero() {
        return shutdown_tx;
    }

    std::thread::spawn(move || {
        let rt = match tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        {
            Ok(rt) => rt,
            Err(e) => {
                warn!("[certificate-expiry] Failed to build runtime, no expiry scan: {e}");
                return;
            }
        };

        rt.block_on(async move {
            let mut interval = tokio::time::interval(interval);
            let mut shutdown_rx = shutdown_rx;
            loop {
                tokio::select! {
                    _ = interval.tick() => {
                        if is_follower_region(&kms) {
                            debug!("[certificate-expiry] Skipping the scan on follower region");
                            continue;
                        }
                        run_with_cluster_lock(&kms, "certificate-expiry", || async {
                            run_certificate_expiry_scan(&kms).await;
                        }).await;
                    }
                    _ = &mut shutdown_rx => {
                        debug!("[certificate-expiry] Shutdown signal received; stopping");
                        break;
                    }
                }
            }
        });
    });

    shutdown_tx
}

/// Spawn a background thread that writes signed audit checkpoints (`--audit-signing-key`).
///
/// Returns a `oneshot::Sender<()>` that cleanly stops the thread when sent.
pub fn spawn_audit_checkpoint_cron(kms: Arc<KMS>) -> oneshot::Sender<()> {
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();

    std::thread::spawn(move || {
        let rt = match tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        {
            Ok(rt) => rt,
            Err(e) => {
                error!(
                    "[audit-checkpoint] Failed to build runtime, audit checkpoints are NOT written: {e}"
                );
                return;
            }
        };
        rt.block_on(crate::core::audit::run_audit_checkpoints(kms, shutdown_rx));
    });

    shutdown_tx
}

/// When the background CRL scheduler runs, and which of its runs check CRL expiry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CrlRefreshSchedule {
    /// Delay between startup and the first run.
    first_run: std::time::Duration,
    /// Interval between two runs.
    period: std::time::Duration,
    /// Every `full_check_every`-th run, starting with the first, also regenerates the CRLs near
    /// their `nextUpdate`; the other runs only republish CRLs whose revoked set changed.
    full_check_every: u64,
}

impl CrlRefreshSchedule {
    /// Schedule for `crl_refresh_check_hours` and `crl_revocation_check_minutes`; `None` when the
    /// scheduler is disabled (`check_hours == 0`).
    ///
    /// With `revocation_check_minutes == 0` the scheduler keeps its original behaviour: a full run
    /// at startup, then every `check_hours`. Otherwise it runs every `revocation_check_minutes`
    /// (capped at `check_hours`), skips the run at startup so that a node does not regenerate CRLs
    /// from a database that replication has not caught up yet, and runs the expiry check on the
    /// largest whole number of periods that does not exceed `check_hours`, so never later than
    /// configured.
    pub(crate) fn new(check_hours: u32, revocation_check_minutes: u32) -> Option<Self> {
        if check_hours == 0 {
            return None;
        }
        let expiry_period_secs = u64::from(check_hours).saturating_mul(3600);
        if revocation_check_minutes == 0 {
            return Some(Self {
                first_run: std::time::Duration::ZERO,
                period: std::time::Duration::from_secs(expiry_period_secs),
                full_check_every: 1,
            });
        }
        let period_secs = u64::from(revocation_check_minutes)
            .saturating_mul(60)
            .min(expiry_period_secs);
        let period = std::time::Duration::from_secs(period_secs);
        Some(Self {
            first_run: period,
            period,
            full_check_every: (expiry_period_secs / period_secs).max(1),
        })
    }

    /// Whether run number `run` (0 for the first) also checks expiry.
    pub(crate) const fn is_full_check(&self, run: u64) -> bool {
        run.is_multiple_of(self.full_check_every)
    }
}

/// Spawn a background thread that keeps the stored CRLs current.
///
/// The scheduler follows [`CrlRefreshSchedule`]: its full runs regenerate any stored CRL whose
/// `nextUpdate` timestamp is within `crl_refresh_overlap_hours` of the current time or whose
/// revoked set changed; its runs in between (every `crl_revocation_check_minutes`) only
/// republish CRLs whose revoked set changed.
///
/// The expiry check prevents relying parties from seeing an expired CRL during the window
/// between expiry and the next revocation-triggered regeneration — analogous to EJBCA's
/// "CRL Overlap Time" and AWS PCA's 1-day overlap. The revoked-set check bounds how long a CRL
/// can miss a revocation that reached this node by replication (multi-region deployments).
///
/// Returns a `oneshot::Sender<()>` that cleanly stops the thread when sent.
/// No thread is spawned when `crl_refresh_check_hours == 0`.
pub fn spawn_crl_refresh_cron(kms: Arc<KMS>) -> oneshot::Sender<()> {
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let overlap_hours = i64::from(kms.params.crl_refresh_overlap_hours);
    let Some(schedule) = CrlRefreshSchedule::new(
        kms.params.crl_refresh_check_hours,
        kms.params.crl_revocation_check_minutes,
    ) else {
        return shutdown_tx;
    };

    std::thread::spawn(move || {
        let rt = match tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        {
            Ok(rt) => rt,
            Err(e) => {
                warn!("[crl-refresh-cron] Failed to build runtime: {e}");
                return;
            }
        };

        rt.block_on(async move {
            let now = tokio::time::Instant::now();
            // A delay from an out-of-range TOML value must not overflow `Instant`.
            let start = now.checked_add(schedule.first_run).unwrap_or(now);
            let mut interval = tokio::time::interval_at(start, schedule.period);
            // Without the revocation check (`first_run` zero) the interval keeps tokio's default
            // catch-up behaviour, as before that check existed; with it, missed runs are not
            // replayed back to back.
            if !schedule.first_run.is_zero() {
                interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            }
            let mut shutdown_rx = shutdown_rx;
            let mut run: u64 = 0;
            loop {
                tokio::select! {
                    _ = interval.tick() => {
                        let full_check = schedule.is_full_check(run);
                        run = run.wrapping_add(1);
                        debug!(
                            "[crl-refresh-cron] Running scheduled CRL check (expiry: {full_check})"
                        );
                        run_with_cluster_lock(&kms, "crl-refresh", || async {
                            if full_check {
                                refresh_expiring_crls(&kms, overlap_hours).await;
                            } else {
                                refresh_crls_with_changed_revocations(&kms).await;
                            }
                        }).await;
                    }
                    _ = &mut shutdown_rx => {
                        debug!("[crl-refresh-cron] Shutdown signal received; stopping");
                        break;
                    }
                }
            }
        });
    });

    shutdown_tx
}

/// Stable `event` field of the per-object expiry alert line; monitoring tools match on it.
const EXPIRY_ALERT_EVENT: &str = "object_expiring";

/// `operation` of the audit event recorded for each object about to expire.
const EXPIRY_AUDIT_OPERATION: &str = "expiry:object-expiring";

/// An object whose expiry falls within the alert window.
#[derive(Debug)]
pub(crate) struct ExpiringObject {
    pub(crate) uid: String,
    /// `ObjectType` display string, e.g. `SymmetricKey`, `Certificate`; `unknown` when unset.
    pub(crate) object_type: String,
    pub(crate) expires_at: time::OffsetDateTime,
    /// `"deactivation_date"` or `"x509_not_after"`: whichever comes first.
    pub(crate) source: &'static str,
}

/// X.509 `notAfter` of the stored certificate `uid`; `None` (with a warning) when it cannot be
/// loaded or parsed.
async fn certificate_not_after(kms: &KMS, uid: &str) -> Option<time::OffsetDateTime> {
    let owm = match kms.database.retrieve_object_arc(uid).await {
        Ok(Some(owm)) => owm,
        Ok(None) => return None,
        Err(e) => {
            warn!(uid, "[expiry-alert] Failed to load certificate {uid}: {e}");
            return None;
        }
    };
    let Object::Certificate(cert) = owm.object() else {
        return None;
    };
    match x509_parser::parse_x509_certificate(&cert.certificate_value) {
        Ok((_, x509)) => Some(x509.validity().not_after.to_datetime()),
        Err(e) => {
            warn!(uid, "[expiry-alert] Cannot parse certificate {uid}: {e}");
            None
        }
    }
}

/// List the PreActive/Active objects whose earliest expiry (Deactivation Date or, for
/// certificates, X.509 `notAfter`) lies in `(now, now + horizon_days]`.
///
/// Objects already past their date are not reported: the KMS treats them as Deactivated.
pub(crate) async fn find_expiring_objects(
    kms: &KMS,
    now: time::OffsetDateTime,
    horizon_days: u32,
) -> KResult<Vec<ExpiringObject>> {
    let horizon = now + time::Duration::days(i64::from(horizon_days));
    let mut expiring = Vec::new();
    // shortcut: loads the attributes of every PreActive/Active object per check; add a projection
    // query (uid, type, DeactivationDate) if checks get slow on very large databases.
    for state in [State::PreActive, State::Active] {
        for (uid, _state, attributes) in kms
            .database
            .find_all(None, Some(state), kms.vendor_id())
            .await?
        {
            let not_after = if attributes.object_type == Some(ObjectType::Certificate) {
                certificate_not_after(kms, &uid).await
            } else {
                None
            };
            let earliest = [
                (attributes.deactivation_date, "deactivation_date"),
                (not_after, "x509_not_after"),
            ]
            .into_iter()
            .filter_map(|(date, source)| date.map(|d| (d, source)))
            .min_by_key(|(date, _)| *date);
            if let Some((expires_at, source)) = earliest
                && now < expires_at
                && expires_at <= horizon
            {
                expiring.push(ExpiringObject {
                    uid,
                    object_type: attributes
                        .object_type
                        .map_or_else(|| "unknown".to_owned(), |t| t.to_string()),
                    expires_at,
                    source,
                });
            }
        }
    }
    Ok(expiring)
}

/// Log one WARN line per object about to expire, then an INFO summary line. When audit is
/// enabled, each WARN line also gets one event in the audit trail, with the same field names in
/// its `details`. The field names of the WARN line are an external contract for monitoring tools.
async fn log_expiring_objects(kms: &KMS) {
    let now = time::OffsetDateTime::now_utc();
    let horizon_days = kms.params.expiry_alert_horizon_days;
    let expiring = match find_expiring_objects(kms, now, horizon_days).await {
        Ok(expiring) => expiring,
        Err(e) => {
            warn!("[expiry-alert] Failed to list objects: {e}");
            return;
        }
    };
    let audit = kms.audit_store.as_ref();
    let mut drafts = Vec::new();
    for o in &expiring {
        let days_left = (o.expires_at - now).whole_days();
        let expires_at = o
            .expires_at
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap_or_else(|_| o.expires_at.to_string());
        warn!(
            event = EXPIRY_ALERT_EVENT,
            uid = o.uid.as_str(),
            object_type = o.object_type.as_str(),
            expiry_source = o.source,
            expires_at = expires_at.as_str(),
            days_left,
            "[expiry-alert] {} {} expires in {days_left} day(s) at {expires_at} ({})",
            o.object_type,
            o.uid,
            o.source
        );
        if audit.is_some() {
            drafts.push(AuditEventDraft {
                timestamp: audit_now(),
                operation: EXPIRY_AUDIT_OPERATION.to_owned(),
                user: "server".to_owned(),
                object_uid: Some(o.uid.clone()),
                algorithm: None,
                client_ip: None,
                result: AuditResult::Success,
                duration_ms: 0,
                request_id: None,
                details: Some(
                    serde_json::json!({
                        "object_type": o.object_type,
                        "expiry_source": o.source,
                        "expires_at": expires_at,
                        "days_left": days_left,
                    })
                    .to_string(),
                ),
            });
        }
    }
    if let Some(store) = audit
        && !drafts.is_empty()
    {
        let n = drafts.len();
        if !store.persist(drafts, true).await {
            warn!("[expiry-alert] Failed to write {n} expiry event(s) to the audit trail");
        }
    }
    info!(
        event = "expiry_check",
        expiring = expiring.len(),
        horizon_days,
        "[expiry-alert] {} object(s) expire within {horizon_days} day(s)",
        expiring.len()
    );
}

/// One run of the expiry alert job. The follower region replicates the same objects, so only the
/// leader region logs them. Each node still logs once per interval: monitoring dedups on `uid`.
async fn run_expiry_alert_job(kms: &Arc<KMS>) {
    if is_follower_region(kms) {
        debug!("[expiry-alert] Skipping expiry check on follower region");
        return;
    }
    run_with_cluster_lock(kms, "expiry-alert", || async {
        log_expiring_objects(kms).await;
    })
    .await;
}

/// Spawn a background thread that logs a WARN line per object expiring within
/// `expiry_alert_horizon_days`, every `expiry_alert_check_interval_secs` (first check at startup).
///
/// Not to be spawned when the interval is 0. Returns a `oneshot::Sender<()>` that stops the
/// thread when sent.
pub fn spawn_expiry_alert_cron(kms: Arc<KMS>) -> oneshot::Sender<()> {
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let interval_secs = kms.params.expiry_alert_check_interval_secs;

    std::thread::spawn(move || {
        let rt = match tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        {
            Ok(rt) => rt,
            Err(e) => {
                warn!("[expiry-alert-cron] Failed to build runtime: {e}");
                return;
            }
        };

        rt.block_on(async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(interval_secs));
            let mut shutdown_rx = shutdown_rx;
            loop {
                tokio::select! {
                    _ = interval.tick() => run_expiry_alert_job(&kms).await,
                    _ = &mut shutdown_rx => {
                        debug!("[expiry-alert-cron] Shutdown signal received; stopping");
                        break;
                    }
                }
            }
        });
    });

    shutdown_tx
}

/// Scan all stored CRLs and regenerate those expiring within `overlap_hours`, or whose set of
/// revoked certificates is out of date.
pub(crate) async fn refresh_expiring_crls(kms: &Arc<KMS>, overlap_hours: i64) {
    refresh_crls(kms, Some(overlap_hours)).await;
}

/// Scan all stored CRLs and regenerate only those whose set of revoked certificates is out of
/// date, whatever their `nextUpdate`.
pub(crate) async fn refresh_crls_with_changed_revocations(kms: &Arc<KMS>) {
    refresh_crls(kms, None).await;
}

/// Regenerate the stored CRLs whose revoked set is out of date and, when `expiry_overlap_hours`
/// is set, those whose `nextUpdate` falls within that many hours.
async fn refresh_crls(kms: &Arc<KMS>, expiry_overlap_hours: Option<i64>) {
    // CRL content is public information (RFC 5280 §3) — no special role required.
    let _signer = crate::middlewares::UserId::from(kms.params.default_username.as_str());

    if is_follower_region(kms) {
        debug!("[crl-refresh-cron] Skipping background CRL refresh on follower region");
        return;
    }

    // Enumerate all issuer IDs stored in the `crls` table.
    let issuers = match kms.database.list_crl_issuers().await {
        Ok(ids) => ids,
        Err(e) => {
            warn!("[crl-refresh-cron] Failed to list CRL issuers from DB: {e}");
            return;
        }
    };

    let now = time::OffsetDateTime::now_utc();

    for (issuer_id, next_update_str) in issuers {
        let expiring_within = expiry_overlap_hours.filter(|overlap_hours| {
            let threshold = now + time::Duration::hours(*overlap_hours);
            time::OffsetDateTime::parse(
                &next_update_str,
                &time::format_description::well_known::Rfc3339,
            )
            .map_or(true, |next_update| next_update <= threshold) // stale if unparsable
        });

        let refresh_reason = if let Some(overlap_hours) = expiring_within {
            Some(format!("expires within {overlap_hours}h"))
        } else {
            // Not near expiry: still republish when a revocation (e.g. served by a follower
            // region and replicated here) is missing from the stored CRL.
            match kms.database.get_crl(&issuer_id).await {
                Ok(Some((der, _))) => match Box::pin(
                    crate::core::operations::generate_crl::crl_revocations_changed(
                        kms, &issuer_id, &der,
                    ),
                )
                .await
                {
                    Ok(true) => Some("revoked certificates changed".to_owned()),
                    Ok(false) => None,
                    Err(e) => {
                        warn!(
                            issuer_id = issuer_id.as_str(),
                            "[crl-refresh-cron] Revocation check failed for '{issuer_id}': {e}"
                        );
                        None
                    }
                },
                Ok(None) => None,
                Err(e) => {
                    warn!(
                        issuer_id = issuer_id.as_str(),
                        "[crl-refresh-cron] Failed to load CRL for '{issuer_id}': {e}"
                    );
                    None
                }
            }
        };
        let Some(refresh_reason) = refresh_reason else {
            continue;
        };

        info!(
            issuer_id = issuer_id.as_str(),
            "[crl-refresh-cron] Regenerating CRL for issuer '{issuer_id}' ({refresh_reason})"
        );

        // Server-triggered: `default_username` usually has no grant on the CA key.
        if let Err(e) = Box::pin(crate::core::operations::generate_crl::regenerate_crl(
            kms, &issuer_id,
        ))
        .await
        {
            warn!(
                issuer_id = issuer_id.as_str(),
                "[crl-refresh-cron] CRL refresh failed for '{issuer_id}': {e}"
            );
        }
    }
}
/// Spawns the metrics cron thread: refreshes the uptime gauge every second,
/// reconciles backend object counters every 5 minutes, and re-syncs the
/// `kms.keys.active.count` and `kms.objects.total` gauges every
/// `metrics_count_interval_secs`. The COUNT refresh is skipped entirely when
/// `metrics_count_interval_secs == 0`.
///
/// Returns a oneshot Sender that, when sent, cleanly stops the cron thread.
///
/// # Errors
/// This function does not return errors; if the cron runtime cannot be built,
/// it logs the failure and no thread is spawned.
pub fn spawn_metrics_cron(kms: Arc<KMS>) -> oneshot::Sender<()> {
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let count_interval_secs = kms.params.metrics_count_interval_secs;

    std::thread::spawn(move || {
        // Dedicated single-thread Tokio runtime for the cron loop
        let rt = match tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        {
            Ok(rt) => rt,
            Err(e) => {
                debug!("[metrics-cron] Failed to build runtime: {}", e);
                return; // Do not panic: skip spawning the cron loop
            }
        };

        rt.block_on(async move {
            // `tokio::time::interval` panics on a zero period; the arm is disabled when 0.
            let mut interval =
                tokio::time::interval(std::time::Duration::from_secs(count_interval_secs.max(1)));
            let mut uptime_interval = tokio::time::interval(std::time::Duration::from_secs(1));
            let mut reconcile_interval = tokio::time::interval(std::time::Duration::from_secs(300));
            let mut shutdown_rx = shutdown_rx;
            loop {
                tokio::select! {
                    _ = interval.tick(), if count_interval_secs > 0 => {
                        // Not cluster-locked: the gauges live in this process's OTel exporter.
                        if let Some(ref metrics) = kms.metrics {
                            // ── Key inventory and expiry gauges ────────────────────────────────
                            metrics.sync_key_gauges(&kms.database).await;

                            match kms.database.count_all_non_destroyed_objects().await {
                                Ok(count) => {
                                    debug!(
                                        "[metrics-cron] kms.objects.total synced to {}",
                                        count
                                    );
                                    metrics.update_objects_total(
                                        i64::try_from(count).unwrap_or(i64::MAX),
                                    );
                                }
                                Err(e) => {
                                    debug!(
                                        "[metrics-cron] Failed to sync kms.objects.total: {}",
                                        e
                                    );
                                }
                            }
                        }
                    }
                    _ = reconcile_interval.tick() => {
                        run_with_cluster_lock(&kms, "metrics-reconcile", || async {
                            if let Err(e) = kms.database.reconcile_all_object_counts().await {
                                debug!("[metrics-cron] reconcile_all_object_counts failed: {}", e);
                            }
                        }).await;
                    }
                    _ = uptime_interval.tick() => {
                        if let Some(ref metrics) = kms.metrics {
                            metrics.update_uptime();
                        }
                    }
                    _ = &mut shutdown_rx => {
                        debug!("[metrics-cron] Shutdown signal received; stopping cron thread");
                        break;
                    }
                }
            }
        });
    });

    shutdown_tx
}

#[cfg(test)]
#[expect(
    clippy::panic_in_result_fn,
    reason = "Result-returning tests assert with assert!/assert_eq!"
)]
mod tests {
    use std::time::Duration;

    use cosmian_kms_access::audit::{AuditEvent, AuditResult};
    use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::{
        extra::tagging::{EMPTY_TAGS, VENDOR_ID_COSMIAN},
        kmip_attributes::{Attribute, Attributes},
        kmip_operations::{Certify, SetAttribute},
        kmip_types::{
            CertificateAttributes, CryptographicAlgorithm, CryptographicDomainParameters,
            RecommendedCurve, UniqueIdentifier,
        },
        requests::symmetric_key_create_request,
    };

    use super::{
        CrlRefreshSchedule, EXPIRY_AUDIT_OPERATION, find_expiring_objects, log_expiring_objects,
        run_auto_rotation_job,
    };
    use crate::{
        config::RegionRole,
        middlewares::UserId,
        result::KResult,
        tests::test_utils::{https_clap_config, test_kms_follower, test_kms_with_config},
    };

    /// A key due for rotation is rotated by the leader region, and left alone by a follower
    /// region: each region has its own job lock, so a follower rotating it too would fork the key.
    #[tokio::test]
    async fn test_auto_rotation_runs_on_leader_region_only() -> KResult<()> {
        for (role, rotated) in [(RegionRole::Follower, false), (RegionRole::Leader, true)] {
            let conf = https_clap_config();
            let kms = match role {
                RegionRole::Follower => test_kms_follower(conf).await?,
                RegionRole::Leader => test_kms_with_config(conf).await?,
            };
            let owner = UserId::from("alice");
            let request = symmetric_key_create_request(
                VENDOR_ID_COSMIAN,
                None,
                256,
                CryptographicAlgorithm::AES,
                EMPTY_TAGS,
                false,
                None,
            )?;
            let uid = kms.create(request, &owner).await?.unique_identifier;
            kms.set_attribute(
                SetAttribute {
                    unique_identifier: Some(uid.clone()),
                    new_attribute: Attribute::RotateInterval(1),
                },
                &owner,
            )
            .await?;
            tokio::time::sleep(Duration::from_secs(2)).await;
            let is_due = async || -> KResult<bool> {
                let due = kms
                    .database
                    .find_due_for_rotation(time::OffsetDateTime::now_utc())
                    .await?;
                Ok(due
                    .iter()
                    .any(|(id, _)| UniqueIdentifier::TextString(id.clone()) == uid))
            };
            assert!(is_due().await?, "the key must be due before the job runs");

            run_auto_rotation_job(&kms).await;

            assert_eq!(is_due().await?, !rotated, "{role:?}: rotated={rotated}");
        }
        Ok(())
    }

    /// Each expiry warning is also recorded in the audit trail when audit is enabled.
    #[tokio::test]
    async fn test_expiry_alert_writes_audit_events() -> KResult<()> {
        let path =
            std::env::temp_dir().join(format!("kms_expiry_audit_{}.jsonl", std::process::id()));
        std::fs::remove_file(&path).ok();
        let mut config = https_clap_config();
        config.audit.audit_enable = true;
        config.audit.audit_channel_capacity = 128;
        config.audit.audit_max_backlog = 64;
        config.audit.file.audit_file_path = Some(path.clone());
        let kms = test_kms_with_config(config).await?;
        let owner = UserId::from("expiry_alert@example.com");
        let request = symmetric_key_create_request(
            VENDOR_ID_COSMIAN,
            None,
            256,
            CryptographicAlgorithm::AES,
            EMPTY_TAGS,
            false,
            None,
        )?;
        let uid = kms.create(request, &owner).await?.unique_identifier;
        kms.set_attribute(
            SetAttribute {
                unique_identifier: Some(uid.clone()),
                new_attribute: Attribute::DeactivationDate(
                    time::OffsetDateTime::now_utc() + time::Duration::days(5),
                ),
            },
            &owner,
        )
        .await?;

        log_expiring_objects(&kms).await;

        let file = std::fs::File::open(&path)?;
        let mut events = Vec::new();
        for line in std::io::BufRead::lines(std::io::BufReader::new(file)) {
            let event: AuditEvent = serde_json::from_str(&line?)?;
            if event.operation == EXPIRY_AUDIT_OPERATION {
                events.push(event);
            }
        }
        std::fs::remove_file(&path).ok();
        assert_eq!(events.len(), 1, "{events:?}");
        let event = &events[0];
        assert_eq!(event.object_uid.as_deref(), Some(uid.to_string().as_str()));
        assert_eq!(event.user, "server");
        assert_eq!(event.result, AuditResult::Success);
        let details: serde_json::Value =
            serde_json::from_str(event.details.as_deref().expect("details"))?;
        assert_eq!(details["expiry_source"], "deactivation_date");
        assert_eq!(details["object_type"], "SymmetricKey");
        assert_eq!(details["days_left"], 4);
        assert!(details["expires_at"].is_string());
        Ok(())
    }

    /// A batch of expiring objects yields one audit event each, and an object outside the horizon
    /// yields none.
    #[tokio::test]
    async fn test_expiry_alert_audits_each_object_inside_horizon_only() -> KResult<()> {
        let path = std::env::temp_dir().join(format!(
            "kms_expiry_audit_batch_{}.jsonl",
            std::process::id()
        ));
        std::fs::remove_file(&path).ok();
        let mut config = https_clap_config();
        config.audit.audit_enable = true;
        config.audit.audit_channel_capacity = 128;
        config.audit.audit_max_backlog = 64;
        config.audit.file.audit_file_path = Some(path.clone());
        let kms = test_kms_with_config(config).await?;
        let owner = UserId::from("expiry_alert@example.com");
        let now = time::OffsetDateTime::now_utc();
        let mut uids = Vec::new();
        for days in [3, 7, 365] {
            let request = symmetric_key_create_request(
                VENDOR_ID_COSMIAN,
                None,
                256,
                CryptographicAlgorithm::AES,
                EMPTY_TAGS,
                false,
                None,
            )?;
            let uid = kms.create(request, &owner).await?.unique_identifier;
            kms.set_attribute(
                SetAttribute {
                    unique_identifier: Some(uid.clone()),
                    new_attribute: Attribute::DeactivationDate(now + time::Duration::days(days)),
                },
                &owner,
            )
            .await?;
            uids.push(uid.to_string());
        }

        log_expiring_objects(&kms).await;

        let file = std::fs::File::open(&path)?;
        let mut audited = Vec::new();
        for line in std::io::BufRead::lines(std::io::BufReader::new(file)) {
            let event: AuditEvent = serde_json::from_str(&line?)?;
            if event.operation == EXPIRY_AUDIT_OPERATION {
                audited.extend(event.object_uid);
            }
        }
        std::fs::remove_file(&path).ok();
        audited.sort();
        let mut expected = vec![uids[0].clone(), uids[1].clone()];
        expected.sort();
        assert_eq!(audited, expected, "365 days is outside the 30-day horizon");
        Ok(())
    }

    /// Keys are reported by Deactivation Date and certificates by X.509 `notAfter`, only inside
    /// the horizon.
    #[tokio::test]
    async fn test_find_expiring_objects_reports_deactivation_and_x509_expiry() -> KResult<()> {
        let kms = test_kms_with_config(https_clap_config()).await?;
        let owner = UserId::from("expiry_alert@example.com");
        let now = time::OffsetDateTime::now_utc();

        let mut key_uids = Vec::new();
        for days in [5, 60] {
            let request = symmetric_key_create_request(
                VENDOR_ID_COSMIAN,
                None,
                256,
                CryptographicAlgorithm::AES,
                EMPTY_TAGS,
                false,
                None,
            )?;
            let uid = kms.create(request, &owner).await?.unique_identifier;
            kms.set_attribute(
                SetAttribute {
                    unique_identifier: Some(uid.clone()),
                    new_attribute: Attribute::DeactivationDate(now + time::Duration::days(days)),
                },
                &owner,
            )
            .await?;
            key_uids.push(uid.to_string());
        }
        let (soon, late) = (&key_uids[0], &key_uids[1]);

        let mut attributes = Attributes {
            cryptographic_algorithm: Some(CryptographicAlgorithm::ECDSA),
            cryptographic_domain_parameters: Some(CryptographicDomainParameters {
                recommended_curve: Some(RecommendedCurve::P256),
                ..CryptographicDomainParameters::default()
            }),
            activation_date: Some(now),
            certificate_attributes: Some(Box::new(CertificateAttributes::parse_subject_line(
                "CN=expiry-alert-test",
            )?)),
            ..Attributes::default()
        };
        attributes.set_requested_validity_days(kms.vendor_id(), 10);
        let cert = kms
            .certify(
                Certify {
                    attributes: Some(attributes),
                    ..Certify::default()
                },
                &owner,
            )
            .await?
            .unique_identifier
            .to_string();

        let expiring = find_expiring_objects(&kms, now, 30).await?;
        let find = |uid: &str| expiring.iter().find(|o| o.uid == uid);
        assert_eq!(find(soon).map(|o| o.source), Some("deactivation_date"));
        let cert_hit = find(&cert).expect("certificate must be reported");
        assert_eq!(cert_hit.source, "x509_not_after");
        assert_eq!(cert_hit.object_type, "Certificate");
        assert!(
            find(late).is_none(),
            "60 days is outside the 30-day horizon"
        );

        let expiring = find_expiring_objects(&kms, now, 3).await?;
        assert!(
            expiring.iter().all(|o| o.uid != *soon && o.uid != cert),
            "5-day key and 10-day certificate are outside a 3-day horizon"
        );
        Ok(())
    }

    /// `crl_revocation_check_minutes = 0` keeps the original schedule: a full run at startup,
    /// then every `crl_refresh_check_hours`.
    #[test]
    fn crl_schedule_without_revocation_check_runs_at_startup() {
        let schedule = CrlRefreshSchedule::new(1, 0).expect("scheduler enabled");
        assert_eq!(schedule.first_run, Duration::ZERO);
        assert_eq!(schedule.period, Duration::from_secs(3600));
        assert!((0..5).all(|run| schedule.is_full_check(run)));
    }

    /// Default settings: a run every 5 minutes, none at startup, and the expiry check on every
    /// 12th run (hourly), starting with the first.
    #[test]
    fn crl_schedule_default_delays_first_run_and_checks_expiry_hourly() {
        let schedule = CrlRefreshSchedule::new(1, 5).expect("scheduler enabled");
        assert_eq!(schedule.first_run, Duration::from_secs(300));
        assert_eq!(schedule.period, Duration::from_secs(300));
        assert_eq!(schedule.full_check_every, 12);
        assert!(schedule.is_full_check(0));
        assert!(!schedule.is_full_check(1));
        assert!(!schedule.is_full_check(11));
        assert!(schedule.is_full_check(12));
    }

    /// A period that does not divide `crl_refresh_check_hours` rounds the expiry check down, so it
    /// never runs later than configured (8 × 7 min = 56 min ≤ 1 h).
    #[test]
    fn crl_schedule_rounds_expiry_check_down() {
        let schedule = CrlRefreshSchedule::new(1, 7).expect("scheduler enabled");
        assert_eq!(schedule.full_check_every, 8);
    }

    /// A revocation check slower than the expiry check is capped at the expiry period, and every
    /// run is then a full one.
    #[test]
    fn crl_schedule_caps_revocation_period_at_expiry_period() {
        let schedule = CrlRefreshSchedule::new(1, 90).expect("scheduler enabled");
        assert_eq!(schedule.period, Duration::from_secs(3600));
        assert_eq!(schedule.first_run, Duration::from_secs(3600));
        assert_eq!(schedule.full_check_every, 1);
        let equal = CrlRefreshSchedule::new(1, 60).expect("scheduler enabled");
        assert_eq!(equal.full_check_every, 1);
    }

    /// `crl_refresh_check_hours = 0` disables the scheduler whatever the revocation check says;
    /// extreme values do not overflow.
    #[test]
    fn crl_schedule_disabled_and_extreme_values() {
        assert_eq!(CrlRefreshSchedule::new(0, 0), None);
        assert_eq!(CrlRefreshSchedule::new(0, 5), None);
        let schedule = CrlRefreshSchedule::new(u32::MAX, u32::MAX).expect("scheduler enabled");
        assert_eq!(
            schedule.period,
            Duration::from_secs(u64::from(u32::MAX) * 60)
        );
        assert_eq!(schedule.full_check_every, 60);
        let minimal = CrlRefreshSchedule::new(1, 1).expect("scheduler enabled");
        assert_eq!(minimal.period, Duration::from_secs(60));
        assert_eq!(minimal.full_check_every, 60);
    }
}
