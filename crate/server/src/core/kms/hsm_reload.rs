//! Reload of the HSM configuration (`[hsm]` keys and `[[hsm_instances]]`) while the server runs.
//!
//! Triggered by `SIGHUP` (Unix) or `POST /hsm/reload`, a reload reads the configuration sources of
//! the server again, validates the whole configuration as at startup, and applies its HSM part
//! only. The PKCS#11 libraries are never unloaded: an instance that stays keeps its library and
//! only its slots change ([`HSM::reconfigure_slots`]); a removed instance is kept loaded in
//! [`HSM_REGISTRY`] until the process exits, because `C_Finalize` on a library shared with another
//! instance would end that instance too. Every attempt writes one `hsm:config-reload` audit event.

use std::{
    collections::{BTreeMap, HashMap},
    sync::{Arc, LazyLock, Mutex, PoisonError},
    time::Instant,
};

use cosmian_kms_access::audit::{AuditEventDraft, AuditResult, audit_now};
use cosmian_kms_server_database::reexport::cosmian_kms_interfaces::{
    CryptoOracle, HSM, HsmStore, ObjectHandle, ObjectsStore,
};
use cosmian_logger::{info, warn};
use serde::Serialize;

use super::KMS;
use crate::{
    config::{ClapConfig, HsmInstanceParams, ServerParams},
    error::KmsError,
    middlewares::UserId,
    result::KResult,
    routes::health::HsmProbes,
};

/// Operation name of the audit event written for every reload attempt.
pub(crate) const HSM_RELOAD_AUDIT_OPERATION: &str = "hsm:config-reload";

/// Audit user of a reload triggered by `SIGHUP`: the process cannot know who sent the signal.
#[cfg(any(unix, test))]
const SIGHUP_ACTOR: &str = "system:sighup";

/// An HSM instance shared by the runtime, its object store and crypto oracle.
type SharedHsm = Arc<dyn HSM + Send + Sync>;

/// HSM instances removed by a reload, by `(prefix, model)`. They stay loaded until the process
/// exits (see the module documentation) and are reused when the same instance is added back.
static HSM_REGISTRY: LazyLock<Mutex<HashMap<(String, String), SharedHsm>>> =
    LazyLock::new(Mutex::default);

/// The HSM configuration in force, swapped as a whole by a reload.
pub(crate) struct HsmRuntime {
    /// HSM instances in configuration order.
    pub(crate) instances: Vec<HsmInstanceParams>,
    /// The HSM of each instance, same order as `instances`.
    pub(crate) hsms: Vec<SharedHsm>,
    /// `/health` probe state, keyed by instance index: it starts afresh with each configuration.
    pub(crate) probes: HsmProbes,
}

/// What asked for a reload; recorded in its audit event.
#[derive(Clone, Copy)]
pub(crate) enum ReloadTrigger<'a> {
    /// `SIGHUP` sent to the server process; there is no `SIGHUP` outside Unix.
    #[cfg(any(unix, test))]
    Signal,
    /// `POST /hsm/reload` by this Crypto Officer.
    Api(&'a UserId),
}

impl ReloadTrigger<'_> {
    const fn name(self) -> &'static str {
        match self {
            #[cfg(any(unix, test))]
            Self::Signal => "sighup",
            Self::Api(_) => "api",
        }
    }

    fn user(self) -> String {
        match self {
            #[cfg(any(unix, test))]
            Self::Signal => SIGHUP_ACTOR.to_owned(),
            Self::Api(user) => user.as_str().to_owned(),
        }
    }
}

/// Changes of one HSM instance kept by a reload (same prefix and model).
#[derive(Debug, Serialize, PartialEq, Eq)]
pub(crate) struct HsmInstanceChange {
    pub(crate) prefix: String,
    pub(crate) slots_added: Vec<usize>,
    pub(crate) slots_removed: Vec<usize>,
    pub(crate) pin_changed_slots: Vec<usize>,
    pub(crate) admins_changed: bool,
}

/// What a reload changes; the answer of `POST /hsm/reload` and the details of its audit event.
/// It never holds a PIN.
#[derive(Debug, Default, Serialize, PartialEq, Eq)]
pub(crate) struct HsmConfigDiff {
    /// Prefixes of the added instances (a model change of a prefix is a removal plus an addition).
    pub(crate) added: Vec<String>,
    /// Prefixes of the removed instances.
    pub(crate) removed: Vec<String>,
    pub(crate) changed: Vec<HsmInstanceChange>,
    /// Slots, by prefix, whose new PIN the token could not check: another session of the process
    /// kept it logged in (PKCS#11 login is application-wide).
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) pin_not_verified: BTreeMap<String, Vec<usize>>,
}

impl HsmConfigDiff {
    /// Compare the instances in force with those of the new configuration.
    pub(crate) fn compute(old: &[HsmInstanceParams], new: &[HsmInstanceParams]) -> Self {
        let mut diff = Self::default();
        for instance in new {
            match old.iter().find(|o| o.prefix == instance.prefix) {
                Some(previous) if previous.model == instance.model => {
                    let slots = cosmian_kms_base_hsm::diff_slots(
                        &previous.slot_passwords,
                        &instance.slot_passwords,
                    );
                    let admins_changed = sorted(&previous.admin) != sorted(&instance.admin);
                    if admins_changed || !slots.is_empty() {
                        diff.changed.push(HsmInstanceChange {
                            prefix: instance.prefix.clone(),
                            slots_added: slots.added,
                            slots_removed: slots.removed,
                            pin_changed_slots: slots.changed,
                            admins_changed,
                        });
                    }
                }
                Some(previous) => {
                    diff.removed.push(previous.prefix.clone());
                    diff.added.push(instance.prefix.clone());
                }
                None => diff.added.push(instance.prefix.clone()),
            }
        }
        diff.removed.extend(
            old.iter()
                .filter(|o| !new.iter().any(|n| n.prefix == o.prefix))
                .map(|o| o.prefix.clone()),
        );
        diff.added.sort_unstable();
        diff.removed.sort_unstable();
        diff.changed
            .sort_unstable_by(|a, b| a.prefix.cmp(&b.prefix));
        diff
    }

    /// Whether the reload changes nothing.
    pub(crate) const fn is_empty(&self) -> bool {
        self.added.is_empty() && self.removed.is_empty() && self.changed.is_empty()
    }
}

fn sorted(users: &[String]) -> Vec<&str> {
    let mut users: Vec<&str> = users.iter().map(String::as_str).collect();
    users.sort_unstable();
    users.dedup();
    users
}

/// Refuse a configuration that drops the HSM instance or slot holding a configured key
/// encryption key (or HSM transport key), or the PIN of that slot: every wrapped object would
/// become unreadable.
fn check_wrapping_keys_kept(
    params: &ServerParams,
    current: &[HsmInstanceParams],
    new: &[HsmInstanceParams],
) -> KResult<()> {
    let has_pin = |instances: &[HsmInstanceParams], prefix: &str, slot: usize| {
        instances.iter().any(|instance| {
            instance.prefix == prefix
                && instance
                    .slot_passwords
                    .get(&slot)
                    .is_some_and(Option::is_some)
        })
    };
    let keys = [
        ("key_encryption_key", params.key_wrapping_key.as_deref()),
        (
            "previous_key_encryption_key",
            params.previous_key_wrapping_key.as_deref(),
        ),
        ("hsm_transport_key", params.hsm_transport_key.as_deref()),
    ];
    for (setting, uid) in keys {
        let Some(uid) = uid else { continue };
        let handle = ObjectHandle::from(uid);
        if !handle.is_hsm() {
            continue;
        }
        let parts = handle.hsm_parts()?;
        let kept = new.iter().any(|instance| {
            instance.prefix == parts.prefix && instance.slot_passwords.contains_key(&parts.slot_id)
        });
        if !kept {
            return Err(KmsError::InvalidRequest(format!(
                "the new configuration drops HSM slot {} of instance '{}', which holds the \
                 {setting} {uid}",
                parts.slot_id, parts.prefix
            )));
        }
        if has_pin(current, &parts.prefix, parts.slot_id)
            && !has_pin(new, &parts.prefix, parts.slot_id)
        {
            return Err(KmsError::InvalidRequest(format!(
                "the new configuration drops the PIN of HSM slot {} of instance '{}', which holds \
                 the {setting} {uid}",
                parts.slot_id, parts.prefix
            )));
        }
    }
    Ok(())
}

/// Whether a reload whose post-swap wrapping checks failed restored the previous configuration.
#[derive(Clone, Copy)]
enum Rollback {
    /// No rollback was attempted.
    NotNeeded,
    /// The previous configuration is back in force.
    Restored,
    /// Restoring failed: the new configuration stays in force.
    RestoreFailed,
}

/// A configuration refused by the startup parser or the HSM loader is a client error (HTTP 422),
/// whatever variant they report it with.
fn refused(error: KmsError) -> KmsError {
    match error {
        KmsError::ServerError(message) => KmsError::InvalidRequest(message),
        other => other,
    }
}

/// Get the HSM of a removed or new `(prefix, model)` instance: reused from [`HSM_REGISTRY`], or
/// loaded without any slot (the slots are set by `reconfigure_slots`). Reloads are serialized, so
/// two of them never load the same instance.
async fn registered_hsm(instance: &HsmInstanceParams) -> KResult<SharedHsm> {
    let key = registry_key(instance);
    if let Some(hsm) = HSM_REGISTRY
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .get(&key)
    {
        return Ok(hsm.clone());
    }
    // `dlopen` and `C_Initialize` block, for seconds on a network HSM
    let library_model = instance.model.clone();
    let hsm = tokio::task::spawn_blocking(move || {
        KMS::instantiate_one_hsm(&library_model, HashMap::new())
    })
    .await
    .map_err(|e| KmsError::ServerError(format!("HSM loading task: {e}")))?
    .map_err(refused)?;
    keep_loaded(instance, hsm.clone());
    Ok(hsm)
}

/// Keep `hsm` loaded until the process exits (see [`HSM_REGISTRY`]).
fn keep_loaded(instance: &HsmInstanceParams, hsm: SharedHsm) {
    HSM_REGISTRY
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert(registry_key(instance), hsm);
}

/// The [`HSM_REGISTRY`] key of an instance: its `(prefix, model)`.
fn registry_key(instance: &HsmInstanceParams) -> (String, String) {
    (instance.prefix.clone(), instance.model.clone())
}

/// One reconfigured HSM and the slots to give it back if the reload fails (`None`: no slot).
type Undo<'a> = (SharedHsm, Option<&'a HashMap<usize, Option<String>>>);

/// HSM object stores keyed by prefix.
type HsmStores = HashMap<String, Arc<dyn ObjectsStore + Sync + Send>>;
/// HSM crypto oracles keyed by prefix.
type HsmOracles = HashMap<String, Box<dyn CryptoOracle + Sync + Send>>;

/// The object stores and crypto oracles of the HSM instances, keyed by prefix (`instances` and
/// `hsms` are aligned).
pub(super) fn hsm_stores_and_oracles(
    instances: &[HsmInstanceParams],
    hsms: &[SharedHsm],
    vendor_id: &str,
) -> (HsmStores, HsmOracles) {
    let mut stores = HsmStores::new();
    let mut oracles = HsmOracles::new();
    for (instance, hsm) in instances.iter().zip(hsms) {
        let store = hsm_store(instance, hsm.clone(), vendor_id);
        stores.insert(instance.prefix.clone(), Arc::new(store.clone()));
        oracles.insert(instance.prefix.clone(), Box::new(store));
    }
    (stores, oracles)
}

/// The object store and crypto oracle of one HSM instance.
pub(super) fn hsm_store(instance: &HsmInstanceParams, hsm: SharedHsm, vendor_id: &str) -> HsmStore {
    if instance.admin.iter().any(|a| a == "*") {
        warn!(
            "HSM instance '{}': hsm_admin \"*\" grants HSM administration to every authenticated \
             user",
            instance.prefix
        );
    }
    HsmStore::new(hsm, &instance.admin, vendor_id, &instance.prefix)
}

impl KMS {
    /// Reload the HSM configuration from the configuration sources of the server
    /// ([`ServerParams::config_loader`]) and apply its HSM part; every other setting keeps its
    /// startup value.
    ///
    /// The whole configuration must be valid, as at startup. Affected HSM slots are drained
    /// (bounded wait), new PINs are checked with one login each, then the HSM instances, crypto
    /// oracles and object stores are swapped together. When a key encryption key or an HSM
    /// transport key is configured, the startup wrapping checks run again on the new
    /// configuration, and a failure restores the previous one. Writes one audit event.
    ///
    /// # Errors
    /// Fails, leaving the previous HSM configuration in force, if the server has no
    /// configuration source or the configuration cannot be loaded, is invalid, drops the slot of
    /// a key encryption key or names an unsupported HSM, if a slot stays busy, a PIN is refused,
    /// or a wrapping check fails.
    pub(crate) async fn reload_hsm_config_from_source(
        &self,
        trigger: ReloadTrigger<'_>,
    ) -> KResult<HsmConfigDiff> {
        let loader = self.params.config_loader.clone();
        self.reload_hsm(trigger, move || {
            let loader = loader.ok_or_else(|| {
                KmsError::InvalidRequest(
                    "this server was not started from a configuration that can be reloaded"
                        .to_owned(),
                )
            })?;
            loader().map_err(|e| {
                // a parse error can quote a line of the file, PIN included: keep it out of the
                // answer and of the audit trail
                warn!("HSM configuration reload: cannot load the configuration: {e}");
                KmsError::InvalidRequest(
                    "cannot load the server configuration (details in the server log)".to_owned(),
                )
            })
        })
        .await
    }

    /// [`Self::reload_hsm_config_from_source`] with `new_config` as the loaded configuration.
    #[cfg(test)]
    pub(crate) async fn reload_hsm_config(
        &self,
        new_config: ClapConfig,
        trigger: ReloadTrigger<'_>,
    ) -> KResult<HsmConfigDiff> {
        self.reload_hsm(trigger, move || Ok(new_config)).await
    }

    async fn reload_hsm<F>(&self, trigger: ReloadTrigger<'_>, load: F) -> KResult<HsmConfigDiff>
    where
        F: FnOnce() -> KResult<ClapConfig> + Send + 'static,
    {
        let _serialized = self.hsm_reload_lock.lock().await;
        let started = Instant::now();
        // reading the file, resolving `secret://` values and parsing block
        let new_params = match tokio::task::spawn_blocking(move || {
            let params = ServerParams::try_from(load()?).map_err(refused)?;
            crate::start_kms_server::check_startup_params(&params).map_err(refused)?;
            Ok::<_, KmsError>(params)
        })
        .await
        {
            Ok(params) => params,
            Err(e) => Err(KmsError::ServerError(format!(
                "HSM configuration reload task: {e}"
            ))),
        };
        let (result, rolled_back) = match new_params {
            Ok(new_params) => Box::pin(self.apply_hsm_config(new_params)).await,
            Err(e) => (Err(e), Rollback::NotNeeded),
        };
        self.audit_hsm_reload(trigger, &result, rolled_back, started)
            .await;
        result
    }

    /// Returns the outcome and the rollback done when the post-swap wrapping checks failed.
    async fn apply_hsm_config(
        &self,
        new_params: ServerParams,
    ) -> (KResult<HsmConfigDiff>, Rollback) {
        let current = self.hsm_runtime();
        let mut diff = HsmConfigDiff::compute(&current.instances, &new_params.hsm_instances);
        if let Err(e) =
            check_wrapping_keys_kept(&self.params, &current.instances, &new_params.hsm_instances)
        {
            return (Err(e), Rollback::NotNeeded);
        }
        if diff.is_empty() {
            return (Ok(diff), Rollback::NotNeeded);
        }
        match self
            .apply_hsm_instances(&current, new_params.hsm_instances)
            .await
        {
            Ok(not_verified) => diff.pin_not_verified = not_verified,
            Err(e) => return (Err(e), Rollback::NotNeeded),
        }
        if self.params.key_wrapping_key.is_none() && self.params.hsm_transport_key.is_none() {
            return (Ok(diff), Rollback::NotNeeded);
        }
        let Err(e) = self.run_wrapping_checks().await else {
            return (Ok(diff), Rollback::NotNeeded);
        };
        let restored = self
            .apply_hsm_instances(&self.hsm_runtime(), current.instances.clone())
            .await;
        match restored {
            Ok(_) => {
                let message =
                    format!("the new HSM configuration fails the startup wrapping checks: {e}");
                // a server-side failure stays a server error; only a refused configuration is a
                // client error
                let error = match e {
                    KmsError::ServerError(_) | KmsError::Database(_) => {
                        KmsError::ServerError(message)
                    }
                    _ => KmsError::InvalidRequest(message),
                };
                (Err(error), Rollback::Restored)
            }
            Err(restore_error) => (
                Err(KmsError::ServerError(format!(
                    "the new HSM configuration fails the startup wrapping checks ({e}) and \
                     restoring the previous configuration failed ({restore_error}): the new \
                     configuration is active"
                ))),
                Rollback::RestoreFailed,
            ),
        }
    }

    /// The startup checks of the key encryption key and of the HSM transport key, in startup
    /// order. They read the live configuration, so they run after the swap.
    async fn run_wrapping_checks(&self) -> KResult<()> {
        crate::core::wrapping::ensure_kek_wrapping(self).await?;
        crate::core::wrapping::ensure_hsm_transport_key(self).await?;
        crate::core::wrapping::migrate_from_previous_kek(self).await?;
        crate::core::wrapping::bind_stored_objects(self).await?;
        crate::core::wrapping::rewrap_with_rsa_aes_key_wrap(self).await
    }

    /// Reconfigure the HSMs for `target`, then swap the HSM runtime, crypto oracles and object
    /// stores. On error the reconfigured HSMs get their previous slots back and nothing is
    /// swapped.
    async fn apply_hsm_instances(
        &self,
        current: &HsmRuntime,
        target: Vec<HsmInstanceParams>,
    ) -> KResult<BTreeMap<String, Vec<usize>>> {
        let mut undo: Vec<Undo<'_>> = Vec::new();
        let mut not_verified = BTreeMap::new();
        let prepared = self
            .prepare_hsms(current, &target, &mut undo, &mut not_verified)
            .await;
        let hsms = match prepared {
            Ok(hsms) => hsms,
            Err(e) => {
                let no_slot = HashMap::new();
                for (hsm, slots) in undo.into_iter().rev() {
                    if let Err(undo_error) = hsm.reconfigure_slots(slots.unwrap_or(&no_slot)).await
                    {
                        warn!("HSM configuration reload: restoring HSM slots failed: {undo_error}");
                    }
                }
                return Err(e);
            }
        };
        self.swap_hsm_runtime(target, hsms).await;
        Ok(not_verified)
    }

    /// One HSM per `target` instance with its slots set, and the slots of removed instances
    /// closed. Each change is pushed on `undo` as soon as it is made.
    async fn prepare_hsms<'a>(
        &self,
        current: &'a HsmRuntime,
        target: &[HsmInstanceParams],
        undo: &mut Vec<Undo<'a>>,
        not_verified: &mut BTreeMap<String, Vec<usize>>,
    ) -> KResult<Vec<SharedHsm>> {
        let same = |a: &HsmInstanceParams, b: &HsmInstanceParams| {
            a.prefix == b.prefix && a.model == b.model
        };
        let mut hsms = Vec::with_capacity(target.len());
        for instance in target {
            let kept = current
                .instances
                .iter()
                .zip(&current.hsms)
                .find(|(c, _)| same(c, instance));
            let (hsm, previous_slots) = match kept {
                Some((kept, hsm)) => (hsm.clone(), Some(&kept.slot_passwords)),
                None => (registered_hsm(instance).await?, None),
            };
            let reconfigured = hsm
                .reconfigure_slots(&instance.slot_passwords)
                .await
                .map_err(|e| {
                    KmsError::InvalidRequest(format!("HSM instance '{}': {e}", instance.prefix))
                })?;
            undo.push((hsm.clone(), previous_slots));
            if !reconfigured.pin_not_verified.is_empty() {
                warn!(
                    "HSM instance '{}': the PIN of slot(s) {:?} could not be checked: another \
                     session keeps the token logged in",
                    instance.prefix, reconfigured.pin_not_verified
                );
                not_verified.insert(instance.prefix.clone(), reconfigured.pin_not_verified);
            }
            hsms.push(hsm);
        }
        for (removed, hsm) in current.instances.iter().zip(&current.hsms) {
            if target.iter().any(|t| same(t, removed)) {
                continue;
            }
            keep_loaded(removed, hsm.clone());
            hsm.reconfigure_slots(&HashMap::new()).await.map_err(|e| {
                KmsError::InvalidRequest(format!("HSM instance '{}': {e}", removed.prefix))
            })?;
            undo.push((hsm.clone(), Some(&removed.slot_passwords)));
        }
        Ok(hsms)
    }

    /// Install the new HSM instances. The crypto oracle write lock waits for the oracle calls in
    /// flight and holds new ones until the object stores and the runtime are swapped too.
    async fn swap_hsm_runtime(&self, instances: Vec<HsmInstanceParams>, hsms: Vec<SharedHsm>) {
        let (stores, oracles) =
            hsm_stores_and_oracles(&instances, &hsms, &self.params.vendor_identification);
        let mut oracle_map = self.crypto_oracles.write().await;
        oracle_map.retain(|prefix, _| prefix != "hsm" && !prefix.starts_with("hsm::"));
        oracle_map.extend(oracles);
        self.database.replace_hsm_object_stores(stores).await;
        self.set_hsm_runtime(HsmRuntime {
            instances,
            hsms,
            probes: HsmProbes::default(),
        });
        self.hsm_not_extractable.invalidate_all();
        drop(oracle_map);
        // an unwrap started before the swap may have cached its key after the first clear
        self.database.clear_object_caches();
    }

    /// One audit event and one log line per reload attempt. The details hold prefixes, slot
    /// numbers and flags, never a PIN.
    async fn audit_hsm_reload(
        &self,
        trigger: ReloadTrigger<'_>,
        result: &KResult<HsmConfigDiff>,
        rolled_back: Rollback,
        started: Instant,
    ) {
        let (mut details, audit_result) = match result {
            Ok(diff) => {
                info!(
                    "HSM configuration reloaded ({}): added {:?}, removed {:?}, changed {:?}; \
                     every other setting keeps its startup value",
                    trigger.name(),
                    diff.added,
                    diff.removed,
                    diff.changed.iter().map(|c| &c.prefix).collect::<Vec<_>>()
                );
                let fields = match serde_json::to_value(diff) {
                    Ok(serde_json::Value::Object(fields)) => fields,
                    _ => serde_json::Map::new(),
                };
                (fields, AuditResult::Success)
            }
            Err(e) => {
                let outcome = if matches!(rolled_back, Rollback::RestoreFailed) {
                    "failed, the new configuration stays active"
                } else {
                    "refused, the previous configuration is kept"
                };
                warn!(
                    "HSM configuration reload {outcome} ({}): {e}",
                    trigger.name()
                );
                (serde_json::Map::new(), AuditResult::Failure(e.to_string()))
            }
        };
        details.insert("trigger".to_owned(), trigger.name().into());
        match rolled_back {
            Rollback::NotNeeded => {}
            Rollback::Restored => {
                details.insert("rolled_back".to_owned(), true.into());
            }
            Rollback::RestoreFailed => {
                details.insert("rolled_back".to_owned(), false.into());
            }
        }
        let Some(store) = &self.audit_store else {
            return;
        };
        let draft = AuditEventDraft {
            timestamp: audit_now(),
            operation: HSM_RELOAD_AUDIT_OPERATION.to_owned(),
            user: trigger.user(),
            object_uid: None,
            algorithm: None,
            client_ip: None,
            result: audit_result,
            duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
            request_id: None,
            details: Some(serde_json::Value::Object(details).to_string()),
        };
        if !store.persist(vec![draft], true).await {
            warn!("HSM configuration reload: failed to write its audit event");
        }
    }
}

/// The `SIGHUP` signals received since [`listen_for_sighup`]: they are queued until the server
/// runs, instead of terminating the process while it starts.
pub(crate) struct Hangups {
    #[cfg(unix)]
    signals: Option<tokio::signal::unix::Signal>,
}

/// Install the `SIGHUP` handler: call it first when the server starts. From then on `SIGHUP` no
/// longer terminates the process.
#[cfg(unix)]
pub(crate) fn listen_for_sighup() -> Hangups {
    let signals = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
        .inspect_err(|e| {
            warn!(
                "cannot listen to SIGHUP, the HSM configuration can only be reloaded with POST \
                 /hsm/reload: {e}"
            );
        })
        .ok();
    Hangups { signals }
}

/// No `SIGHUP` outside Unix: the HSM configuration is reloaded with `POST /hsm/reload`.
#[cfg(not(unix))]
pub(crate) const fn listen_for_sighup() -> Hangups {
    Hangups {}
}

/// Reload the HSM configuration on each `SIGHUP`. Never completes: run it next to the HTTP
/// server and drop it when the server stops.
#[cfg(unix)]
pub(crate) async fn reload_hsm_config_on_sighup(kms: &KMS, hangups: Hangups) {
    if let Some(mut signals) = hangups.signals {
        while signals.recv().await.is_some() {
            reload_on_signal(kms).await;
        }
    }
    std::future::pending::<()>().await;
}

/// No `SIGHUP` outside Unix.
#[cfg(not(unix))]
pub(crate) async fn reload_hsm_config_on_sighup(_kms: &KMS, _hangups: Hangups) {
    std::future::pending::<()>().await;
}

/// With a fail-closed audit trail, the intent of the reload is recorded before anything changes,
/// as for an HTTP request; the outcome is logged and audited by the reload itself.
#[cfg(unix)]
async fn reload_on_signal(kms: &KMS) {
    info!("SIGHUP received: reloading the HSM configuration");
    if kms.params.audit_fail_closed()
        && let Some(store) = &kms.audit_store
    {
        let intent = crate::middlewares::intent_draft(
            "SIGHUP hsm reload",
            Some(SIGHUP_ACTOR),
            None,
            uuid::Uuid::new_v4(),
        );
        if !store.persist(vec![intent], false).await {
            warn!("HSM configuration reload refused: its audit intent cannot be recorded");
            return;
        }
    }
    // already logged and audited
    drop(
        kms.reload_hsm_config_from_source(ReloadTrigger::Signal)
            .await,
    );
}

#[cfg(test)]
#[expect(
    clippy::panic_in_result_fn,
    reason = "Result-returning tests assert with assert!/assert_eq!"
)]
mod tests {
    use std::path::Path;

    use cosmian_kms_access::audit::{AuditEvent, AuditResult};

    use super::{
        HSM_RELOAD_AUDIT_OPERATION, HsmConfigDiff, HsmInstanceChange, ReloadTrigger,
        check_wrapping_keys_kept,
    };
    use crate::{
        config::{ClapConfig, HsmInstanceParams, ServerParams},
        error::KmsError,
        middlewares::UserId,
        result::KResult,
        tests::test_utils::{
            enable_file_audit, https_clap_config, startup_checked_clap_config, test_kms,
            test_kms_with_config, test_kms_with_config_loader,
        },
    };

    fn instance(
        prefix: &str,
        model: &str,
        admins: &[&str],
        slots: &[(usize, Option<&str>)],
    ) -> HsmInstanceParams {
        HsmInstanceParams {
            model: model.to_owned(),
            admin: admins.iter().map(|a| (*a).to_owned()).collect(),
            slot_passwords: slots
                .iter()
                .map(|(slot, pin)| (*slot, pin.map(str::to_owned)))
                .collect(),
            prefix: prefix.to_owned(),
        }
    }

    #[test]
    fn diff_reports_added_removed_and_changed_instances() {
        let old = [
            instance(
                "hsm",
                "softhsm2",
                &["alice"],
                &[(1, Some("1234")), (2, Some("1234"))],
            ),
            instance("hsm::utimaco", "utimaco", &["alice"], &[(0, Some("1234"))]),
        ];
        let new = [
            instance(
                "hsm",
                "softhsm2",
                &["bob"],
                &[(1, Some("5678")), (3, Some("1234"))],
            ),
            instance("hsm::kryoptic", "kryoptic", &["alice"], &[(0, None)]),
        ];
        assert_eq!(
            HsmConfigDiff::compute(&old, &new),
            HsmConfigDiff {
                added: vec!["hsm::kryoptic".to_owned()],
                removed: vec!["hsm::utimaco".to_owned()],
                changed: vec![HsmInstanceChange {
                    prefix: "hsm".to_owned(),
                    slots_added: vec![3],
                    slots_removed: vec![2],
                    pin_changed_slots: vec![1],
                    admins_changed: true,
                }],
                pin_not_verified: std::collections::BTreeMap::new(),
            }
        );
    }

    #[test]
    fn identical_or_reordered_configurations_make_an_empty_diff() {
        let a = instance(
            "hsm::softhsm2",
            "softhsm2",
            &["alice", "bob"],
            &[(1, Some("1"))],
        );
        let b = instance("hsm::softhsm2_1", "softhsm2", &["alice"], &[(2, Some("1"))]);
        let reordered_admins = instance(
            "hsm::softhsm2",
            "softhsm2",
            &["bob", "alice"],
            &[(1, Some("1"))],
        );
        assert!(HsmConfigDiff::compute(&[a.clone(), b.clone()], &[b, reordered_admins]).is_empty());
        assert!(HsmConfigDiff::compute(&[], &[]).is_empty());
        assert!(!HsmConfigDiff::compute(&[], &[a]).is_empty());
    }

    #[test]
    fn a_model_change_of_a_prefix_is_a_removal_and_an_addition() {
        let old = [instance("hsm", "softhsm2", &["alice"], &[(1, Some("1"))])];
        let new = [instance("hsm", "utimaco", &["alice"], &[(1, Some("1"))])];
        let diff = HsmConfigDiff::compute(&old, &new);
        assert_eq!(diff.added, vec!["hsm".to_owned()]);
        assert_eq!(diff.removed, vec!["hsm".to_owned()]);
        assert_eq!(diff.changed, vec![]);
    }

    #[test]
    fn the_diff_never_holds_a_pin() -> KResult<()> {
        let old = [instance(
            "hsm",
            "softhsm2",
            &["alice"],
            &[(1, Some("old-pin-1794"))],
        )];
        let new = [instance(
            "hsm",
            "softhsm2",
            &["alice"],
            &[(1, Some("new-pin-1794"))],
        )];
        let json = serde_json::to_string(&HsmConfigDiff::compute(&old, &new))?;
        assert!(!json.contains("pin-1794"), "{json}");
        assert!(json.contains(r#""pin_changed_slots":[1]"#), "{json}");
        Ok(())
    }

    #[test]
    fn dropping_the_slot_or_instance_of_the_kek_is_refused() {
        let params = ServerParams {
            key_wrapping_key: Some("hsm::softhsm2::4::kek".to_owned()),
            ..ServerParams::default()
        };
        let slot = |slot, pin| [instance("hsm::softhsm2", "softhsm2", &[], &[(slot, pin)])];
        let kept = slot(4, Some("secret-pin"));
        check_wrapping_keys_kept(&params, &kept, &kept).unwrap();
        check_wrapping_keys_kept(&params, &kept, &slot(4, Some("new-pin"))).unwrap();

        for new in [
            slot(5, Some("secret-pin")).to_vec(),
            vec![instance("hsm", "softhsm2", &[], &[(4, Some("secret-pin"))])],
            // the PIN of the KEK slot dropped
            slot(4, None).to_vec(),
            vec![],
        ] {
            let err = check_wrapping_keys_kept(&params, &kept, &new)
                .unwrap_err()
                .to_string();
            assert!(err.contains("hsm::softhsm2::4::kek"), "{err}");
            assert!(err.contains("key_encryption_key"), "{err}");
            assert!(!err.contains("secret-pin"), "{err}");
        }

        // a slot that had no PIN may keep having none
        check_wrapping_keys_kept(&params, &slot(4, None), &slot(4, None)).unwrap();

        // a software KEK does not depend on the HSM configuration
        let software = ServerParams {
            key_wrapping_key: Some("kek".to_owned()),
            ..ServerParams::default()
        };
        check_wrapping_keys_kept(&software, &kept, &[]).unwrap();
    }

    fn audited_config(path: &Path) -> ClapConfig {
        let mut config = startup_checked_clap_config();
        enable_file_audit(&mut config, path);
        config
    }

    fn reload_events(path: &Path) -> KResult<Vec<AuditEvent>> {
        let mut events = Vec::new();
        for line in std::fs::read_to_string(path)?.lines() {
            let event: AuditEvent = serde_json::from_str(line)?;
            if event.operation == HSM_RELOAD_AUDIT_OPERATION {
                events.push(event);
            }
        }
        Ok(events)
    }

    /// Without an HSM: an unchanged configuration is a successful no-op, invalid ones are refused
    /// and leave the configuration in force; every attempt writes one audit event.
    #[tokio::test]
    async fn reload_attempts_are_validated_and_each_audited_once() -> KResult<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("audit.jsonl");
        let kms = test_kms_with_config(audited_config(&path)).await?;
        let officer = UserId::from("officer@example.com");

        let diff = kms
            .reload_hsm_config(audited_config(&path), ReloadTrigger::Api(&officer))
            .await?;
        assert!(diff.is_empty(), "{diff:?}");

        // invalid as a whole: refused by the startup parser
        let mut invalid = audited_config(&path);
        invalid.previous_key_encryption_key = Some("previous".to_owned());
        let err = kms
            .reload_hsm_config(invalid, ReloadTrigger::Signal)
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("previous_key_encryption_key"),
            "{err}"
        );

        // an HSM model this build cannot load
        let mut unknown_model = audited_config(&path);
        unknown_model.hsm.hsm_model = "foo".to_owned();
        unknown_model.hsm.hsm_slot = vec![1];
        unknown_model.hsm.hsm_password = vec!["pin-never-logged-1794".to_owned()];
        let err = kms
            .reload_hsm_config(unknown_model, ReloadTrigger::Api(&officer))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("foo"), "{err}");
        assert!(kms.hsm_runtime().instances.is_empty());

        let events = reload_events(&path)?;
        let summary: Vec<(&str, bool)> = events
            .iter()
            .map(|e| (e.user.as_str(), e.result == AuditResult::Success))
            .collect();
        assert_eq!(
            summary,
            vec![
                ("officer@example.com", true),
                ("system:sighup", false),
                ("officer@example.com", false),
            ]
        );
        let details: serde_json::Value =
            serde_json::from_str(events[1].details.as_deref().unwrap_or("{}"))?;
        assert_eq!(details["trigger"], "sighup");
        assert!(!std::fs::read_to_string(&path)?.contains("pin-never-logged-1794"));
        Ok(())
    }

    /// `POST /hsm/reload` needs a JSON body, so that a cross-site form posting with the session
    /// cookie of a Crypto Officer cannot trigger a reload (CSRF): such a request is refused before
    /// the handler runs and writes no reload event; a JSON request from the officer is handled.
    #[actix_web::test]
    async fn the_reload_route_refuses_a_request_without_a_json_body() -> KResult<()> {
        use actix_web::{App, http::header, test, web::Data};

        let dir = tempfile::tempdir()?;
        let path = dir.path().join("audit.jsonl");
        let mut config = audited_config(&path);
        config.roles.crypto_officer_users = Some(vec![config.default_username.clone()]);
        config.roles.crypto_officer_require_ceremony = false;
        let kms = test_kms_with_config(config).await?;
        let app = test::init_service(
            App::new()
                .app_data(Data::from(kms.clone()))
                .service(crate::routes::reload_hsm_config),
        )
        .await;

        for (content_type, body) in [
            ("application/x-www-form-urlencoded", "a=b"),
            ("text/plain", "{}"),
        ] {
            let request = test::TestRequest::post()
                .uri("/hsm/reload")
                .insert_header((header::CONTENT_TYPE, content_type))
                .set_payload(body)
                .to_request();
            let status = test::call_service(&app, request).await.status();
            assert!(status.is_client_error(), "{content_type}: {status}");
        }
        assert!(reload_events(&path).unwrap_or_default().is_empty());

        // a JSON request reaches the reload, refused here: no configuration source
        let request = test::TestRequest::post()
            .uri("/hsm/reload")
            .set_json(serde_json::json!({}))
            .to_request();
        let status = test::call_service(&app, request).await.status();
        assert_eq!(status, actix_web::http::StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(reload_events(&path)?.len(), 1);
        Ok(())
    }

    /// A server started without a configuration source (tests, embedders) refuses the reload.
    #[tokio::test]
    async fn reload_without_configuration_source_is_refused() -> KResult<()> {
        let kms = test_kms().await?;
        let err = kms
            .reload_hsm_config_from_source(ReloadTrigger::Signal)
            .await
            .unwrap_err();
        assert!(
            matches!(&err, KmsError::InvalidRequest(m) if m.contains("can be reloaded")),
            "{err}"
        );
        Ok(())
    }

    /// A configuration that cannot be loaded is reported without its content.
    #[tokio::test]
    async fn an_unreadable_configuration_is_refused_without_its_content() -> KResult<()> {
        let kms = test_kms_with_config_loader(
            https_clap_config(),
            std::sync::Arc::new(|| {
                Err(KmsError::ServerError(
                    "Cannot parse kms server config: hsm_password = \"leaked-1794\"".to_owned(),
                ))
            }),
        )
        .await?;
        let err = kms
            .reload_hsm_config_from_source(ReloadTrigger::Signal)
            .await
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("cannot load the server configuration"),
            "{err}"
        );
        assert!(!err.contains("leaked-1794"), "{err}");
        Ok(())
    }
}
