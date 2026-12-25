use std::{str::FromStr, time::Duration};

use cosmian_kmip::{
    kmip_0::kmip_types::State,
    kmip_2_1::{extra::tagging::SYSTEM_TAG_CERTIFICATE_SERIAL_PREFIX, kmip_objects::Object},
};
use cosmian_kms_interfaces::ObjectWithMetadata;
use cosmian_logger::reexport::tracing;
use serde::{Deserialize, Serialize};

use crate::{
    core::extract_serial_hex_from_object,
    db_error,
    error::{DbError, DbResult},
};

/// Completion marker for the `PostgreSQL` `objects.attributes` conversion from `json` to `jsonb`.
pub(crate) const ATTRIBUTES_JSONB_PARAM: &str = "attributes_jsonb_converted";

/// Completion marker for the one-time scan deriving wrapping-key IDs from stored objects.
pub(crate) const WRAPPING_KEY_BACKFILL_PARAM: &str = "wrapping_key_id_backfilled";

/// Completion marker for the one-time certificate `_serial=<HEX>` tag backfill.
pub(crate) const CERTIFICATE_SERIAL_TAG_BACKFILL_PARAM: &str = "certificate_serial_tag_backfilled";

/// Completion marker for the one-time sync of the stored JSON `State` with the lifecycle column.
pub(crate) const STORED_STATE_SYNC_PARAM: &str = "stored_state_synced";

/// Rows per `StoredStateSync` batch: bounds memory, and each committed batch survives a restart
/// (already synced rows are skipped by `synced_state_json`).
#[cfg(not(test))]
pub(crate) const STATE_SYNC_BATCH: i64 = 1000;

/// Small in tests so that the existing fixtures run several batches.
#[cfg(test)]
pub(crate) const STATE_SYNC_BATCH: i64 = 2;

/// Whether a batch of `len` rows is the last one (shorter than [`STATE_SYNC_BATCH`]).
pub(crate) fn is_last_state_sync_batch(len: usize) -> bool {
    i64::try_from(len).is_ok_and(|len| len < STATE_SYNC_BATCH)
}

/// Oldest KMS release able to serve a database written by this binary. Bump only with an
/// intentional breaking storage change (see the database-compatibility rules).
pub(crate) const MIN_COMPATIBLE_VERSION: &str = "5.30.0";

/// Ephemeral target version recorded while an upgrade is in flight (`db_state = "upgrading"`),
/// cleared once the upgrade finishes so older binaries refuse a crashed newer migration.
pub(crate) const UPGRADING_TO_PARAM: &str = "upgrading_to";

/// Maximum time a starting instance waits for another instance's migration lock.
pub(crate) const MIGRATION_LOCK_TIMEOUT: Duration = Duration::from_mins(31);
const MIGRATION_LOCK_POLL_INTERVAL: Duration = Duration::from_millis(500);

/// Data transformations whose markers and version checkpoints are owned by the runner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MigrationStep {
    /// `PostgreSQL` converts `objects.attributes` from `json` to `jsonb`; other backends have
    /// nothing to convert.
    AttributesJsonb,
    /// Make pre-existing wrapped objects discoverable through `find_wrapped_by`.
    WrappingKeyIdBackfill,
    /// Add serial lookup tags to certificates created before that tag existed.
    CertificateSerialTagBackfill,
    /// Write the state clients already see (lifecycle column, `PreActive` deferring to the
    /// attributes) into the stored attribute and embedded-attribute JSON.
    StoredStateSync,
}

/// Strictly ascending release boundaries; adding a step also requires backend and scenario tests.
pub(crate) const MIGRATION_STEPS: [MigrationStep; 4] = [
    MigrationStep::AttributesJsonb,
    MigrationStep::WrappingKeyIdBackfill,
    MigrationStep::CertificateSerialTagBackfill,
    MigrationStep::StoredStateSync,
    // Adding a new migration step starts here.
];

impl MigrationStep {
    pub(crate) const fn version(self) -> &'static str {
        match self {
            Self::AttributesJsonb => "5.15.0",
            Self::WrappingKeyIdBackfill => "5.25.0",
            Self::CertificateSerialTagBackfill => "5.29.0",
            Self::StoredStateSync => "5.30.0",
        }
    }

    pub(crate) const fn marker(self) -> &'static str {
        match self {
            Self::AttributesJsonb => ATTRIBUTES_JSONB_PARAM,
            Self::WrappingKeyIdBackfill => WRAPPING_KEY_BACKFILL_PARAM,
            Self::CertificateSerialTagBackfill => CERTIFICATE_SERIAL_TAG_BACKFILL_PARAM,
            Self::StoredStateSync => STORED_STATE_SYNC_PARAM,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Version(u32, u32, u32);

impl FromStr for Version {
    type Err = DbError;

    fn from_str(value: &str) -> DbResult<Self> {
        let parse = || -> Option<Self> {
            let core = value.split_once(['-', '+']).map_or(value, |(core, _)| core);
            let (major, rest) = core.split_once('.')?;
            let (minor, patch) = rest.split_once('.')?;
            Some(Self(
                major.parse().ok()?,
                minor.parse().ok()?,
                patch.parse().ok()?,
            ))
        };
        parse().ok_or_else(|| {
            db_error!("Invalid database migration version '{value}': expected MAJOR.MINOR.PATCH")
        })
    }
}

fn newer_database_error(recorded: &str, target: &str) -> DbError {
    db_error!(
        "Database version {recorded} is newer than this KMS server version {target}: \
         refusing to start. Upgrade the KMS server to {recorded} or later."
    )
}

fn older_database_error(recorded: &str, minimum: &str) -> DbError {
    db_error!(
        "Legacy database: recorded version {recorded} is older than the minimum supported version \
         {minimum} (pre-{minimum} data is unsupported; export and re-import)."
    )
}

/// Poll without blocking the runtime; attempts may borrow a dedicated mutable backend connection.
pub(crate) async fn wait_for_migration_lock(
    lock_name: &str,
    max_wait: Duration,
    mut try_acquire: impl AsyncFnMut() -> DbResult<bool>,
) -> DbResult<()> {
    tokio::time::timeout(max_wait, async {
        loop {
            if try_acquire().await? {
                return Ok(());
            }
            tokio::time::sleep(MIGRATION_LOCK_POLL_INTERVAL).await;
        }
    })
    .await
    .map_err(|error| {
        db_error!(
            "Timed out after {max_wait:?} waiting for database migration lock '{lock_name}': \
             held by another KMS instance ({error})"
        )
    })?
}

/// `_serial=<HEX>` tag for a certificate object (same value as `set_certificate_serial_tag`),
/// `None` (with a warning) for any other object or an unparsable certificate.
pub(crate) fn certificate_serial_tag(uid: &str, object: &Object) -> Option<String> {
    let Some(hex) = extract_serial_hex_from_object(object) else {
        tracing::warn!(
            %uid,
            "serial tag backfill: skipping object with unparsable certificate DER or non-certificate payload"
        );
        return None;
    };
    Some(format!("{SYSTEM_TAG_CERTIFICATE_SERIAL_PREFIX}{hex}"))
}

fn set_state_json(map: &mut serde_json::Value, state: &serde_json::Value) -> bool {
    match map.as_object_mut() {
        Some(map) if map.get("State") != Some(state) => {
            map.insert("State".to_owned(), state.clone());
            true
        }
        _ => false,
    }
}

/// Write the state the read path reports for `column` into the stored `attributes` JSON and, when
/// present, the key block's embedded attributes. Edits JSON values in place so no other byte of
/// the stored documents changes. A destroyed object payload is pinned by the stores (MySQL
/// `update-object-with-object`, the `PostgreSQL` state trigger), so only `attributes` change then.
/// Returns whether anything changed.
pub(crate) fn sync_state_json(
    column: State,
    object: &mut serde_json::Value,
    attributes: &mut serde_json::Value,
) -> bool {
    let attributes_state = attributes
        .get("State")
        .and_then(|state| serde_json::from_value::<State>(state.clone()).ok());
    let state = ObjectWithMetadata::stored_state_precedence(column, attributes_state);
    let Ok(state) = serde_json::to_value(state) else {
        return false;
    };
    let mut changed = set_state_json(attributes, &state);
    if !matches!(column, State::Destroyed | State::Destroyed_Compromised) {
        for variant in object
            .as_object_mut()
            .into_iter()
            .flat_map(|m| m.values_mut())
        {
            if let Some(embedded) = variant.pointer_mut("/KeyBlock/KeyValue/Attributes") {
                changed |= set_state_json(embedded, &state);
            }
        }
    }
    changed
}

/// [`sync_state_json`] for one SQL row: the new `(object, attributes)` documents when the row
/// changes. A row whose state or JSON does not parse is skipped with a warning, so a junk row
/// cannot abort startup.
pub(crate) fn synced_state_json(
    uid: &str,
    state: &str,
    object_json: &str,
    mut attributes: serde_json::Value,
) -> Option<(String, serde_json::Value)> {
    let column = match State::try_from(state) {
        Ok(column) => column,
        Err(error) => {
            tracing::warn!(%uid, %error, "state sync: skipping object with an invalid state column");
            return None;
        }
    };
    let mut object = match serde_json::from_str(object_json) {
        Ok(object) => object,
        Err(error) => {
            tracing::warn!(%uid, %error, "state sync: skipping object that failed to parse");
            return None;
        }
    };
    sync_state_json(column, &mut object, &mut attributes).then(|| (object.to_string(), attributes))
}

/// Persisted as JSON strings (`"ready"` and `"upgrading"`) on every backend.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum DbState {
    Ready,
    Upgrading,
}

/// Backend metadata: SQL `parameters` rows or plain Redis keys, with stable serialization.
pub(crate) trait DbParameters {
    /// Unknown names are absent; startup readers must also handle an uncreated parameters table.
    async fn get_parameter(&self, name: &str) -> DbResult<Option<String>>;

    /// Store the text verbatim; the provided state setter owns JSON serialization.
    async fn set_parameter(&self, name: &str, value: &str) -> DbResult<()>;

    /// Remove a parameter if present; requires an existing parameters table on SQL backends.
    async fn delete_parameter(&self, name: &str) -> DbResult<()>;

    async fn get_db_version(&self) -> DbResult<Option<String>> {
        self.get_parameter("db_version").await
    }

    async fn set_db_version(&self, version: &str) -> DbResult<()> {
        self.set_parameter("db_version", version).await
    }

    async fn get_min_compatible_version(&self) -> DbResult<Option<String>> {
        self.get_parameter("min_compatible_version").await
    }

    async fn set_min_compatible_version(&self, version: &str) -> DbResult<()> {
        self.set_parameter("min_compatible_version", version).await
    }

    async fn get_db_state(&self) -> DbResult<Option<DbState>> {
        self.get_parameter("db_state")
            .await?
            .map(|state| serde_json::from_str(&state).map_err(DbError::from))
            .transpose()
    }

    async fn set_db_state(&self, state: DbState) -> DbResult<()> {
        self.set_parameter("db_state", &serde_json::to_string(&state)?)
            .await
    }
}

/// Startup-only migrations, serialized before any pool is exposed to request handlers.
pub(crate) trait Migrate: DbParameters {
    /// Owns the backend's lock or session until dropped, including error paths.
    type MigrationLock;

    /// A populated, unversioned database is refused when this is `None`.
    const UNVERSIONED_BASELINE: Option<&'static str>;

    /// Recorded versions below this floor are refused (for example pre-5.0 SQL or pre-5.12 Redis).
    const MIN_RECORDED_VERSION: Option<&'static str> = None;

    /// Check for stored objects, not metadata or the migration lock itself.
    async fn has_data(&self) -> DbResult<bool>;

    /// Wait for a cross-instance lock and retain its dedicated resource until guard drop.
    async fn acquire_migration_lock(&self) -> DbResult<Self::MigrationLock>;

    /// Deterministically release a migration lock that needs an async command before returning.
    async fn release_migration_lock(&self, _lock: Self::MigrationLock) -> DbResult<()> {
        Ok(())
    }

    /// Idempotent schema DDL and the optional wipe, without data backfills.
    async fn ensure_schema(&self, clear_database: bool) -> DbResult<()>;

    /// Data changes only: implementations must be idempotent and must not manage markers.
    async fn apply_step(&self, step: MigrationStep) -> DbResult<()>;

    /// Validate the recorded version before DDL, then keep the lock through the final ready stamp.
    async fn bootstrap(&self, clear_database: bool, target: &str) -> DbResult<Vec<MigrationStep>> {
        let lock = self.acquire_migration_lock().await?;
        let result = run_bootstrap(self, clear_database, target).await;
        if let Err(error) = self.release_migration_lock(lock).await {
            tracing::warn!(%error, "Failed to release database migration lock");
        }
        result
    }
}

async fn run_bootstrap(
    db: &(impl Migrate + ?Sized),
    clear_database: bool,
    target: &str,
) -> DbResult<Vec<MigrationStep>> {
    let target_version = target.parse::<Version>()?;
    if clear_database {
        db.ensure_schema(true).await?;
        db.set_db_version(target).await?;
        db.set_min_compatible_version(min_compatible_floor(target)?)
            .await?;
        db.delete_parameter(UPGRADING_TO_PARAM).await?;
        db.set_db_state(DbState::Ready).await?;
        return Ok(Vec::new());
    }

    let stored_version = db.get_db_version().await?;
    let stored_min_compatible = db.get_min_compatible_version().await?;
    let stored_state = db.get_db_state().await?;
    let stored_upgrading_to = db.get_parameter(UPGRADING_TO_PARAM).await?;
    let recorded_pair = match stored_version.as_deref() {
        Some(version) => Some((version, version.parse::<Version>()?, false)),
        None if db.has_data().await? => {
            let baseline = unversioned_baseline(db)?;
            Some((baseline, baseline.parse::<Version>()?, true))
        }
        None => None,
    };

    if let Some((recorded, recorded_version, from_baseline)) = recorded_pair {
        refuse_if_incompatible(
            stored_min_compatible.as_deref().or(Some(recorded)),
            target,
            target_version,
        )?;
        check_minimum_recorded(recorded, recorded_version, db_min_recorded(db))?;
        if from_baseline {
            tracing::info!(
                baseline = recorded,
                "Unversioned database with data; assuming the migration baseline"
            );
        }
    }
    if stored_state == Some(DbState::Upgrading) {
        refuse_if_newer_migration_interrupted(
            stored_upgrading_to.as_deref(),
            stored_version.as_deref(),
            target,
            target_version,
        )?;
        tracing::warn!("Interrupted database migration detected; resuming");
    }

    let newer_writer = recorded_pair.is_some_and(|(_, recorded, _)| recorded > target_version);
    let mut marked_upgrading = false;
    if let Some((recorded, recorded_version, _)) = recorded_pair {
        if newer_writer {
            tracing::info!(
                recorded = %recorded,
                target,
                "Database written by a newer compatible KMS: leaving its schema untouched"
            );
        } else if recorded_version < target_version {
            db.set_parameter(UPGRADING_TO_PARAM, target).await?;
            db.set_db_state(DbState::Upgrading).await?;
            marked_upgrading = true;
        }
    }

    // Under the N-1 expand policy a newer compatible writer already created a superset
    // of this binary's schema, so the DDL (functions, triggers, purges) is skipped.
    if !newer_writer {
        db.ensure_schema(false).await?;
    }

    let Some((_, recorded_version, _)) = recorded_pair else {
        stamp_versions(db, false, stored_min_compatible.as_deref(), target).await?;
        if stored_upgrading_to.is_some() {
            db.delete_parameter(UPGRADING_TO_PARAM).await?;
        }
        db.set_db_state(DbState::Ready).await?;
        return Ok(Vec::new());
    };

    let applied = apply_pending_steps(db, recorded_version, target_version).await?;
    stamp_versions(db, newer_writer, stored_min_compatible.as_deref(), target).await?;
    if marked_upgrading || stored_upgrading_to.is_some() {
        db.delete_parameter(UPGRADING_TO_PARAM).await?;
    }
    if !newer_writer {
        // A newer compatible writer owns the state; never stamp it from an older binary.
        db.set_db_state(DbState::Ready).await?;
    }
    tracing::info!(
        target,
        applied_steps = applied.len(),
        "Database migration completed"
    );
    Ok(applied)
}

const fn db_min_recorded<M: Migrate + ?Sized>(_: &M) -> Option<&'static str> {
    M::MIN_RECORDED_VERSION
}

fn unversioned_baseline<M: Migrate + ?Sized>(_: &M) -> DbResult<&'static str> {
    M::UNVERSIONED_BASELINE.ok_or_else(|| {
        db_error!(
            "Legacy database: it holds data but no recorded KMS version \
             (pre-5.12.0 Redis/Findex data is unsupported; export and re-import)."
        )
    })
}

fn check_minimum_recorded(
    recorded: &str,
    recorded_version: Version,
    minimum: Option<&'static str>,
) -> DbResult<()> {
    if let Some(minimum) = minimum
        && recorded_version < minimum.parse::<Version>()?
    {
        return Err(older_database_error(recorded, minimum));
    }
    Ok(())
}

/// A binary never requires a reader newer than itself (migration tests run older targets).
fn min_compatible_floor(target: &str) -> DbResult<&str> {
    Ok(
        if MIN_COMPATIBLE_VERSION.parse::<Version>()? <= target.parse::<Version>()? {
            MIN_COMPATIBLE_VERSION
        } else {
            target
        },
    )
}

/// Record `db_version` (newest writer) and `min_compatible_version` without ever lowering either.
async fn stamp_versions(
    db: &(impl DbParameters + ?Sized),
    newer_writer: bool,
    stored_min_compatible: Option<&str>,
    target: &str,
) -> DbResult<()> {
    if !newer_writer {
        db.set_db_version(target).await?;
    }
    let floor = min_compatible_floor(target)?;
    let keep_stored = match stored_min_compatible {
        Some(stored) => stored.parse::<Version>()? >= floor.parse::<Version>()?,
        None => false,
    };
    if !keep_stored {
        db.set_min_compatible_version(floor).await?;
    }
    Ok(())
}

/// Refuse a database whose required reader (`min_compatible_version`, else the legacy
/// `db_version` fallback that keeps unmarked databases fail-closed) is newer than this binary.
fn refuse_if_incompatible(
    required: Option<&str>,
    target: &str,
    target_version: Version,
) -> DbResult<()> {
    match required {
        Some(required) if required.parse::<Version>()? > target_version => {
            Err(newer_database_error(required, target))
        }
        _ => Ok(()),
    }
}

/// A newer binary that crashed mid-upgrade (DDL or data step) leaves `db_state = upgrading` and
/// `upgrading_to` (or `db_version`) above `target`: an older binary must not start over it.
fn refuse_if_newer_migration_interrupted(
    upgrading_to: Option<&str>,
    recorded: Option<&str>,
    target: &str,
    target_version: Version,
) -> DbResult<()> {
    for candidate in [upgrading_to, recorded].into_iter().flatten() {
        if candidate.parse::<Version>()? > target_version {
            return Err(db_error!(
                "Database version {candidate} was left mid-migration (state upgrading) by a \
                 newer KMS than {target}: refusing to start. Resume the migration with KMS \
                 {candidate} or later."
            ));
        }
    }
    Ok(())
}

async fn apply_pending_steps(
    database: &(impl Migrate + ?Sized),
    recorded: Version,
    target: Version,
) -> DbResult<Vec<MigrationStep>> {
    let mut applied = Vec::new();
    for step in MIGRATION_STEPS {
        let version = step.version().parse::<Version>()?;
        if !(recorded < version && version <= target) {
            continue;
        }
        if database.get_parameter(step.marker()).await?.as_deref() != Some("true") {
            tracing::info!(
                ?step,
                version = step.version(),
                "Applying database migration step"
            );
            let started = std::time::Instant::now();
            database.apply_step(step).await?;
            tracing::info!(?step, elapsed = ?started.elapsed(), "Database migration step applied");
            database.set_parameter(step.marker(), "true").await?;
            applied.push(step);
        }
        database.set_db_version(step.version()).await?;
    }
    Ok(applied)
}

#[cfg(test)]
mod tests {
    use std::{
        cell::{Cell, RefCell},
        collections::HashMap,
        rc::Rc,
    };

    use super::*;
    use crate::db_ensure;

    #[derive(Default)]
    struct InMemoryMigrationBackend {
        parameters: RefCell<HashMap<String, String>>,
        fail_schema: Cell<bool>,
        fail_step: Cell<Option<MigrationStep>>,
        attempted: RefCell<Vec<MigrationStep>>,
        locked: Rc<Cell<bool>>,
        schema_runs: Cell<usize>,
    }

    struct InMemoryMigrationLock(Rc<Cell<bool>>);

    impl Drop for InMemoryMigrationLock {
        fn drop(&mut self) {
            self.0.set(false);
        }
    }

    #[expect(
        clippy::unused_async_trait_impl,
        reason = "in-memory test backend implements an async trait without awaiting"
    )]
    impl DbParameters for InMemoryMigrationBackend {
        async fn get_parameter(&self, name: &str) -> DbResult<Option<String>> {
            Ok(self.parameters.borrow().get(name).cloned())
        }

        async fn set_parameter(&self, name: &str, value: &str) -> DbResult<()> {
            self.parameters
                .borrow_mut()
                .insert(name.to_owned(), value.to_owned());
            Ok(())
        }

        async fn delete_parameter(&self, name: &str) -> DbResult<()> {
            self.parameters.borrow_mut().remove(name);
            Ok(())
        }
    }

    #[expect(
        clippy::unused_async_trait_impl,
        reason = "in-memory test backend implements an async trait without awaiting"
    )]
    impl Migrate for InMemoryMigrationBackend {
        type MigrationLock = InMemoryMigrationLock;

        const MIN_RECORDED_VERSION: Option<&'static str> = Some("5.0.0");
        const UNVERSIONED_BASELINE: Option<&'static str> = Some("5.15.0");

        async fn has_data(&self) -> DbResult<bool> {
            Ok(true)
        }

        async fn acquire_migration_lock(&self) -> DbResult<Self::MigrationLock> {
            db_ensure!(!self.locked.replace(true), "Test migration lock is held");
            Ok(InMemoryMigrationLock(Rc::clone(&self.locked)))
        }

        async fn ensure_schema(&self, clear_database: bool) -> DbResult<()> {
            db_ensure!(!clear_database, "Unexpected test database clear");
            self.schema_runs.set(self.schema_runs.get() + 1);
            db_ensure!(!self.fail_schema.get(), "Injected schema DDL failure");
            Ok(())
        }

        async fn apply_step(&self, step: MigrationStep) -> DbResult<()> {
            self.attempted.borrow_mut().push(step);
            db_ensure!(
                self.fail_step.get() != Some(step),
                "Injected migration failure: {step:?}"
            );
            Ok(())
        }
    }

    #[tokio::test]
    async fn test_migration_step_failure_preserves_checkpoint_and_resumes() -> DbResult<()> {
        let database = InMemoryMigrationBackend::default();
        database.set_db_version("5.20.0").await?;
        database.set_db_state(DbState::Ready).await?;
        database
            .fail_step
            .set(Some(MigrationStep::CertificateSerialTagBackfill));

        let error = database
            .bootstrap(false, "5.29.0")
            .await
            .err()
            .ok_or_else(|| db_error!("The selected migration step must fail"))?;
        db_ensure!(
            error
                .to_string()
                .contains("Injected migration failure: CertificateSerialTagBackfill"),
            "Unexpected migration failure: {error}"
        );
        db_ensure!(
            database
                .get_parameter(WRAPPING_KEY_BACKFILL_PARAM)
                .await?
                .as_deref()
                == Some("true"),
            "The completed first step must be marked"
        );
        db_ensure!(
            database
                .get_parameter(CERTIFICATE_SERIAL_TAG_BACKFILL_PARAM)
                .await?
                .is_none(),
            "A failed step must not be marked complete"
        );
        db_ensure!(
            database.get_db_version().await?.as_deref() == Some("5.25.0"),
            "The failed step must leave the previous version checkpoint"
        );
        db_ensure!(
            database.get_db_state().await? == Some(DbState::Upgrading),
            "The failed migration must remain upgrading"
        );
        let lock = database.acquire_migration_lock().await?;
        drop(lock);

        database.fail_step.set(None);
        let applied = database.bootstrap(false, "5.29.0").await?;
        db_ensure!(
            applied == [MigrationStep::CertificateSerialTagBackfill],
            "Resume must apply only the previously failed step: {applied:?}"
        );
        db_ensure!(
            database.attempted.borrow().as_slice()
                == [
                    MigrationStep::WrappingKeyIdBackfill,
                    MigrationStep::CertificateSerialTagBackfill,
                    MigrationStep::CertificateSerialTagBackfill,
                ],
            "The completed step must not be re-applied"
        );
        db_ensure!(
            database
                .get_parameter(CERTIFICATE_SERIAL_TAG_BACKFILL_PARAM)
                .await?
                .as_deref()
                == Some("true"),
            "The resumed step must be marked complete"
        );
        db_ensure!(
            database.get_db_version().await?.as_deref() == Some("5.29.0"),
            "The resumed migration must stamp the target version"
        );
        db_ensure!(
            database.get_db_state().await? == Some(DbState::Ready),
            "The resumed migration must finish ready"
        );
        Ok(())
    }

    async fn seed(
        database: &InMemoryMigrationBackend,
        db_version: &str,
        min_compatible: Option<&str>,
    ) -> DbResult<()> {
        database.set_db_version(db_version).await?;
        database.set_db_state(DbState::Ready).await?;
        if let Some(min_compatible) = min_compatible {
            database.set_min_compatible_version(min_compatible).await?;
        }
        Ok(())
    }

    async fn versions(database: &InMemoryMigrationBackend) -> DbResult<(String, String)> {
        Ok((
            database.get_db_version().await?.unwrap_or_default(),
            database
                .get_min_compatible_version()
                .await?
                .unwrap_or_default(),
        ))
    }

    #[tokio::test]
    async fn test_patch_rollback_on_compatible_database() -> DbResult<()> {
        let database = InMemoryMigrationBackend::default();
        seed(&database, "5.30.0", None).await?;

        database.bootstrap(false, "5.30.1").await?;
        db_ensure!(
            versions(&database).await? == ("5.30.1".to_owned(), "5.30.0".to_owned()),
            "The newer patch must record itself and the compatibility floor"
        );
        let schema_runs = database.schema_runs.get();

        database.bootstrap(false, "5.30.0").await?;
        db_ensure!(
            versions(&database).await? == ("5.30.1".to_owned(), "5.30.0".to_owned()),
            "A compatible rollback must not lower db_version"
        );
        db_ensure!(
            database.schema_runs.get() == schema_runs,
            "A compatible rollback must leave the newer schema untouched"
        );
        db_ensure!(
            database.get_db_state().await? == Some(DbState::Ready),
            "The rollback must finish ready"
        );
        Ok(())
    }

    #[tokio::test]
    async fn test_min_compatible_version_above_binary_is_refused() -> DbResult<()> {
        let database = InMemoryMigrationBackend::default();
        seed(&database, "5.31.0", Some("5.31.0")).await?;

        let error = database
            .bootstrap(false, "5.30.0")
            .await
            .err()
            .ok_or_else(|| db_error!("A database requiring 5.31.0 must be refused"))?;
        db_ensure!(error.to_string().contains("5.31.0"), "Unexpected: {error}");
        db_ensure!(
            versions(&database).await? == ("5.31.0".to_owned(), "5.31.0".to_owned()),
            "A refusal must not change the stored versions"
        );
        db_ensure!(
            database.schema_runs.get() == 0,
            "A refusal must precede DDL"
        );
        Ok(())
    }

    #[tokio::test]
    async fn test_db_version_without_min_compatible_is_refused() -> DbResult<()> {
        let database = InMemoryMigrationBackend::default();
        seed(&database, "5.31.0", None).await?;

        let error = database
            .bootstrap(false, "5.30.0")
            .await
            .err()
            .ok_or_else(|| db_error!("An unmarked newer database must stay refused"))?;
        db_ensure!(error.to_string().contains("5.31.0"), "Unexpected: {error}");
        db_ensure!(
            database.schema_runs.get() == 0,
            "A refusal must precede DDL"
        );
        Ok(())
    }

    #[tokio::test]
    async fn test_interrupted_newer_migration_is_refused_even_if_compatible() -> DbResult<()> {
        let database = InMemoryMigrationBackend::default();
        database.bootstrap(false, "5.30.0").await?;

        // Real 5.30.0 -> 5.31.0 upgrade crashes inside `ensure_schema`: `db_version` is still
        // 5.30.0, so `upgrading_to` is what protects a rollback to 5.30.0.
        database.fail_schema.set(true);
        let schema_err = database
            .bootstrap(false, "5.31.0")
            .await
            .err()
            .ok_or_else(|| db_error!("Injected schema failure must abort 5.31.0"))?;
        db_ensure!(
            schema_err.to_string().contains("Injected schema DDL"),
            "Unexpected: {schema_err}"
        );
        db_ensure!(
            versions(&database).await? == ("5.30.0".to_owned(), "5.30.0".to_owned()),
            "A crashed schema upgrade must not advance db_version"
        );
        db_ensure!(
            database.get_parameter(UPGRADING_TO_PARAM).await?.as_deref() == Some("5.31.0"),
            "The in-flight target must be recorded before DDL"
        );
        let schema_runs = database.schema_runs.get();

        let error = database
            .bootstrap(false, "5.30.0")
            .await
            .err()
            .ok_or_else(|| db_error!("A half-migrated newer database must be refused"))?;
        db_ensure!(
            error.to_string().contains("mid-migration") && error.to_string().contains("5.31.0"),
            "Unexpected: {error}"
        );
        db_ensure!(
            database.schema_runs.get() == schema_runs,
            "A refusal must precede DDL"
        );
        db_ensure!(
            database.get_db_state().await? == Some(DbState::Upgrading),
            "A refusal must not change the state"
        );

        database.fail_schema.set(false);
        database.bootstrap(false, "5.31.0").await?;
        db_ensure!(
            database.get_parameter(UPGRADING_TO_PARAM).await?.is_none(),
            "Completing the resumed upgrade must clear upgrading_to"
        );
        db_ensure!(
            database.get_db_state().await? == Some(DbState::Ready),
            "Resumed upgrade must finish ready"
        );
        database.bootstrap(false, "5.30.0").await?;
        Ok(())
    }

    #[tokio::test]
    async fn test_interrupted_newer_step_migration_is_refused_by_intermediate_binary()
    -> DbResult<()> {
        let database = InMemoryMigrationBackend::default();
        seed(&database, "5.20.0", None).await?;
        database.fail_step.set(Some(MigrationStep::StoredStateSync));

        let step_err = database
            .bootstrap(false, "5.31.0")
            .await
            .err()
            .ok_or_else(|| db_error!("Injected step failure must abort 5.31.0"))?;
        db_ensure!(
            step_err.to_string().contains("StoredStateSync"),
            "Unexpected: {step_err}"
        );
        db_ensure!(
            database.get_db_version().await?.as_deref() == Some("5.29.0"),
            "Checkpoint must remain at 5.29.0"
        );
        let schema_runs = database.schema_runs.get();

        let error = database
            .bootstrap(false, "5.30.0")
            .await
            .err()
            .ok_or_else(|| db_error!("5.30.0 must refuse a migration started by 5.31.0"))?;
        db_ensure!(
            error.to_string().contains("5.31.0") && error.to_string().contains("mid-migration"),
            "Unexpected: {error}"
        );
        db_ensure!(
            database.schema_runs.get() == schema_runs,
            "A refusal must precede DDL"
        );

        database.fail_step.set(None);
        database.bootstrap(false, "5.31.0").await?;
        db_ensure!(
            database.get_parameter(UPGRADING_TO_PARAM).await?.is_none()
                && versions(&database).await? == ("5.31.0".to_owned(), "5.30.0".to_owned()),
            "Resumed 5.31.0 upgrade must complete cleanly"
        );
        Ok(())
    }

    #[tokio::test]
    async fn test_unversioned_populated_schema_failure_records_upgrading_to() -> DbResult<()> {
        // Simulates a populated 5.15-5.29 SQL database (`db_version` absent) whose first 5.31.0
        // start fails inside `ensure_schema`: `upgrading_to` must already be set so 5.30.0 refuses.
        let database = InMemoryMigrationBackend::default();
        database.fail_schema.set(true);

        let schema_err = database
            .bootstrap(false, "5.31.0")
            .await
            .err()
            .ok_or_else(|| db_error!("Injected schema failure must abort 5.31.0"))?;
        db_ensure!(
            schema_err.to_string().contains("Injected schema DDL"),
            "Unexpected: {schema_err}"
        );
        db_ensure!(
            database.get_db_version().await?.is_none()
                && database.get_parameter(UPGRADING_TO_PARAM).await?.as_deref() == Some("5.31.0")
                && database.get_db_state().await? == Some(DbState::Upgrading),
            "Unversioned populated DB must persist upgrading_to before DDL"
        );
        let schema_runs = database.schema_runs.get();

        let error = database
            .bootstrap(false, "5.30.0")
            .await
            .err()
            .ok_or_else(|| db_error!("5.30.0 must refuse crashed unversioned 5.31.0 upgrade"))?;
        db_ensure!(
            error.to_string().contains("5.31.0") && error.to_string().contains("mid-migration"),
            "Unexpected: {error}"
        );
        db_ensure!(
            database.schema_runs.get() == schema_runs,
            "Refusal must precede DDL"
        );
        Ok(())
    }

    #[test]
    fn test_db_state_serialization_is_stable() {
        assert_eq!(
            serde_json::to_string(&DbState::Ready).ok().as_deref(),
            Some("\"ready\"")
        );
        assert_eq!(
            serde_json::to_string(&DbState::Upgrading).ok().as_deref(),
            Some("\"upgrading\"")
        );
        assert_eq!(
            serde_json::from_str::<DbState>("\"upgrading\"").ok(),
            Some(DbState::Upgrading)
        );
        assert_eq!(serde_json::from_str::<DbState>("\"bogus\"").ok(), None);
    }

    #[test]
    fn test_migration_versions_parse_and_compare() -> DbResult<()> {
        db_ensure!(
            "5.20.0".parse::<Version>()? == Version(5, 20, 0),
            "Version parse failed"
        );
        db_ensure!(
            "5.9.9".parse::<Version>()? < "5.10.0".parse::<Version>()?,
            "Minor versions must compare numerically"
        );
        db_ensure!(
            "5.24.99".parse::<Version>()? < "5.25.0".parse::<Version>()?,
            "Minor version must precede patch version"
        );
        db_ensure!(
            "4.29.0".parse::<Version>()? < "5.0.0".parse::<Version>()?,
            "Major version ordering failed"
        );
        Ok(())
    }

    #[test]
    fn test_migration_versions_strip_suffixes() -> DbResult<()> {
        for version in ["5.29.0-rc.1", "5.29.0+build.2", "5.29.0-rc.1+build.2"] {
            db_ensure!(
                version.parse::<Version>()? == Version(5, 29, 0),
                "Suffix was not stripped: {version}"
            );
        }
        Ok(())
    }

    #[test]
    fn test_migration_versions_reject_invalid_input() -> DbResult<()> {
        for version in [
            "",
            "5.20",
            "5.20.0.1",
            "5.-1.0",
            "a.20.0",
            "4294967296.0.0",
            "5.20. 0",
            "5.20.0oops",
            "+5.20.0",
            "5.+20.0",
        ] {
            let error = version
                .parse::<Version>()
                .err()
                .ok_or_else(|| db_error!("Invalid version unexpectedly accepted: {version}"))?;
            db_ensure!(
                error
                    .to_string()
                    .contains("Invalid database migration version"),
                "Unexpected parse error: {error}"
            );
        }
        Ok(())
    }

    #[test]
    fn test_migration_steps_are_ordered_and_reachable() -> DbResult<()> {
        for (previous, next) in MIGRATION_STEPS.iter().zip(MIGRATION_STEPS.iter().skip(1)) {
            db_ensure!(
                previous.version().parse::<Version>()? < next.version().parse::<Version>()?,
                "Migration steps must be strictly ascending"
            );
            db_ensure!(
                previous.marker() != next.marker(),
                "Migration markers must differ"
            );
        }
        let last = MIGRATION_STEPS
            .last()
            .ok_or_else(|| db_error!("Migration step registry must not be empty"))?;
        db_ensure!(
            last.version().parse::<Version>()? <= env!("CARGO_PKG_VERSION").parse::<Version>()?,
            "The last migration exceeds the running package version"
        );
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn test_migration_lock_wait_polls_then_acquires_or_times_out() -> DbResult<()> {
        // The paused clock auto-advances through the poll sleeps, so elapsed time is exact.
        let attempts = Cell::new(0_u32);
        let start = tokio::time::Instant::now();
        wait_for_migration_lock("polled-lock", MIGRATION_LOCK_TIMEOUT, async || {
            attempts.set(attempts.get().saturating_add(1));
            Ok(attempts.get() == 2)
        })
        .await?;
        db_ensure!(
            attempts.get() == 2 && start.elapsed() == MIGRATION_LOCK_POLL_INTERVAL,
            "Expected one blocked attempt, one poll interval, then success"
        );

        let start = tokio::time::Instant::now();
        let error =
            wait_for_migration_lock("held-test-lock", MIGRATION_LOCK_TIMEOUT, async || Ok(false))
                .await
                .err()
                .ok_or_else(|| db_error!("A held migration lock must time out"))?;
        db_ensure!(
            start.elapsed() == MIGRATION_LOCK_TIMEOUT,
            "The lock wait must give up exactly at the cap"
        );
        db_ensure!(
            error.to_string().contains("Timed out after 1860s")
                && error.to_string().contains("held-test-lock"),
            "Timeout must name the 31 minute cap and the lock: {error}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn test_migration_lock_propagates_backend_errors() -> DbResult<()> {
        let error = wait_for_migration_lock("failed-lock", Duration::from_secs(1), async || {
            Err(db_error!("Backend lock acquisition failed"))
        })
        .await
        .err()
        .ok_or_else(|| db_error!("A backend lock error must fail startup"))?;
        db_ensure!(
            error.to_string() == "Database Error: Backend lock acquisition failed",
            "Backend error was not propagated: {error}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn test_migration_recorded_version_and_markers_select_steps() -> DbResult<()> {
        const BOTH: [MigrationStep; 2] = [
            MigrationStep::WrappingKeyIdBackfill,
            MigrationStep::CertificateSerialTagBackfill,
        ];
        type Case<'a> = (&'a str, &'a [(&'a str, &'a str)], &'a [MigrationStep]);
        let cases: [Case<'_>; 4] = [
            // Recorded before the 5.15.0 step: every step up to the 5.29.0 target is offered.
            (
                "pre-5.15",
                &[("db_version", "5.14.0")],
                &MIGRATION_STEPS[..3],
            ),
            // A crash after a checkpoint leaves `upgrading`; the run resumes from the checkpoint.
            (
                "interrupted run",
                &[("db_version", "5.24.0"), ("db_state", "\"upgrading\"")],
                &BOTH,
            ),
            // Completion markers win over the version window: nothing is re-applied.
            (
                "markers already set",
                &[
                    ("db_version", "5.20.0"),
                    (WRAPPING_KEY_BACKFILL_PARAM, "true"),
                    (CERTIFICATE_SERIAL_TAG_BACKFILL_PARAM, "true"),
                ],
                &[],
            ),
            // Unversioned and populated: assumed to be the 5.15.0 baseline.
            ("unversioned", &[], &BOTH),
        ];
        for (name, parameters, expected) in cases {
            let database = InMemoryMigrationBackend::default();
            for (key, value) in parameters {
                database.set_parameter(key, value).await?;
            }
            let applied = database.bootstrap(false, "5.29.0").await?;
            db_ensure!(
                applied == expected && database.attempted.borrow().as_slice() == expected,
                "{name}: expected steps {expected:?}, applied {applied:?}"
            );
            db_ensure!(
                database.get_db_version().await?.as_deref() == Some("5.29.0")
                    && database.get_db_state().await? == Some(DbState::Ready),
                "{name}: the run must stamp the target version and finish ready"
            );
        }

        let legacy = InMemoryMigrationBackend::default();
        legacy.set_db_version("4.20.0").await?;
        let error = legacy
            .bootstrap(false, "5.29.0")
            .await
            .err()
            .ok_or_else(|| db_error!("A pre-5.0.0 database must be refused"))?;
        db_ensure!(
            error.to_string().contains("Legacy database")
                && error.to_string().contains("4.20.0")
                && error.to_string().contains("5.0.0"),
            "Unexpected pre-5.0.0 error: {error}"
        );
        Ok(())
    }

    #[test]
    fn test_sync_state_json_follows_the_read_path_precedence() -> DbResult<()> {
        use serde_json::json;

        let object = |state: &str| {
            json!({"SymmetricKey": {"KeyBlock": {"KeyValue": {
                "KeyMaterial": {"Key": [1, 2]}, "Attributes": {"State": state, "Extra": 1}}}}})
        };
        let mut destroyed_object = object("Deactivated");
        let mut attributes = json!({"State": "Deactivated", "Unknown": [1]});
        db_ensure!(
            sync_state_json(State::Destroyed, &mut destroyed_object, &mut attributes)
                && attributes == json!({"State": "Destroyed", "Unknown": [1]})
                && destroyed_object == object("Deactivated"),
            "Destroyed column: only the attributes change, got {attributes}, {destroyed_object}"
        );
        db_ensure!(
            !sync_state_json(State::Destroyed, &mut destroyed_object, &mut attributes),
            "An already synced row must report no change"
        );

        let mut active_object = object("PreActive");
        let mut attributes = json!({"State": "Active"});
        db_ensure!(
            sync_state_json(State::PreActive, &mut active_object, &mut attributes)
                && attributes == json!({"State": "Active"})
                && active_object == object("Active"),
            "PreActive column defers to the attributes: got {attributes}, {active_object}"
        );

        let mut active_object = object("PreActive");
        let mut attributes = json!({"State": "PreActive"});
        db_ensure!(
            sync_state_json(State::Active, &mut active_object, &mut attributes)
                && attributes == json!({"State": "Active"})
                && active_object == object("Active"),
            "Active column wins: got {attributes}, {active_object}"
        );

        let mut certificate = json!({"Certificate": {"CertificateValue": [1]}});
        let mut attributes = json!({"CertificateType": "X509"});
        db_ensure!(
            sync_state_json(State::Deactivated, &mut certificate, &mut attributes)
                && attributes == json!({"CertificateType": "X509", "State": "Deactivated"})
                && certificate == json!({"Certificate": {"CertificateValue": [1]}}),
            "An object without key block only gets its attributes synced: {attributes}"
        );

        // A wrapped key's `KeyValue` is the ciphertext byte array: nothing to sync inside it.
        let mut wrapped = json!({"SymmetricKey": {"KeyBlock": {"KeyValue": [1, 2, 3]}}});
        let mut attributes = json!({"State": "Active"});
        db_ensure!(
            sync_state_json(State::Deactivated, &mut wrapped, &mut attributes)
                && attributes == json!({"State": "Deactivated"})
                && wrapped == json!({"SymmetricKey": {"KeyBlock": {"KeyValue": [1, 2, 3]}}}),
            "A wrapped key keeps its ciphertext untouched: {attributes}, {wrapped}"
        );
        Ok(())
    }

    #[test]
    fn test_certificate_serial_tag_rejects_invalid_der_and_non_certificates() -> DbResult<()> {
        use std::sync::{Arc, Mutex};

        use tracing::{
            Event, Level, Metadata, Subscriber,
            field::{Field, Visit},
            span::{Attributes, Id, Record},
        };

        struct WarnVisitor(String);
        impl Visit for WarnVisitor {
            fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
                use std::fmt::Write;
                let _ = write!(self.0, "{}={value:?} ", field.name());
            }
        }
        struct WarnSubscriber(Arc<Mutex<Vec<String>>>);
        impl Subscriber for WarnSubscriber {
            fn enabled(&self, metadata: &Metadata<'_>) -> bool {
                metadata.level() == &Level::WARN
            }

            fn new_span(&self, _span: &Attributes<'_>) -> Id {
                Id::from_u64(1)
            }

            fn record(&self, _span: &Id, _values: &Record<'_>) {}

            fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

            fn event(&self, event: &Event<'_>) {
                if event.metadata().level() == &Level::WARN {
                    let mut visitor = WarnVisitor(String::new());
                    event.record(&mut visitor);
                    if let Ok(mut guard) = self.0.lock() {
                        guard.push(visitor.0);
                    }
                }
            }

            fn enter(&self, _span: &Id) {}

            fn exit(&self, _span: &Id) {}
        }

        let warnings = Arc::new(Mutex::new(Vec::new()));
        let bad_der: Object = serde_json::from_str(
            r#"{"Certificate":{"CertificateType":"X509","CertificateValue":[222,173,190,239]}}"#,
        )?;
        let non_cert: Object = serde_json::from_str(
            r#"{"OpaqueObject":{"OpaqueDataType":"Unknown","OpaqueDataValue":[1,2,3,4]}}"#,
        )?;
        tracing::subscriber::with_default(
            WarnSubscriber(Arc::clone(&warnings)),
            || -> DbResult<()> {
                db_ensure!(
                    certificate_serial_tag("junk_bad_cert_der", &bad_der).is_none(),
                    "Garbage DER must not produce a certificate serial tag"
                );
                db_ensure!(
                    certificate_serial_tag("junk_non_cert_tagged_cert", &non_cert).is_none(),
                    "A non-certificate object must not produce a certificate serial tag"
                );
                Ok(())
            },
        )?;
        let recorded = warnings
            .lock()
            .map_err(|error| db_error!("Warn log mutex poisoned: {error}"))?;
        db_ensure!(
            recorded.len() == 2
                && recorded
                    .iter()
                    .any(|line| line.contains("junk_bad_cert_der"))
                && recorded
                    .iter()
                    .any(|line| line.contains("junk_non_cert_tagged_cert")),
            "Expected warnings for both invalid certificate objects, got {recorded:?}"
        );
        Ok(())
    }
}
