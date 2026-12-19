//! Redis migration metadata, lease lock, and runner wiring.

use std::sync::{Arc, LazyLock, Mutex, PoisonError};

use cosmian_logger::reexport::tracing;
use redis::Script;
use uuid::Uuid;

use crate::{
    DbError,
    error::DbResult,
    stores::{
        RedisWithFindex,
        migrate::{
            DbParameters, MIGRATION_LOCK_TIMEOUT, MIGRATION_STEPS, Migrate, MigrationStep,
            UPGRADING_TO_PARAM, wait_for_migration_lock,
        },
        redis::{
            objects_db::{ACTIVE_KEY_COUNT_KEY, LIVE_COUNT_KEY},
            redis_with_findex::REDIS_KDF_SALT_KEY,
        },
    },
};

/// Redis key that serializes concurrent startup migrations across KMS instances.
pub(crate) const REDIS_MIGRATION_LOCK_KEY: &str = "kms_db_migration_lock";

/// Lease duration (30 minutes) for [`REDIS_MIGRATION_LOCK_KEY`].
///
/// While a migration holds the lease, every metadata write fences against its token so an expired
/// holder cannot overwrite a successor's version, state, or `upgrading_to` marker.
pub(crate) const REDIS_MIGRATION_LOCK_LEASE_MS: u64 = 1_800_000;

static FENCED_SET_PARAMETER_SCRIPT: LazyLock<Script> = LazyLock::new(|| {
    Script::new(
        r#"
if redis.call("GET", KEYS[1]) ~= ARGV[1] then
    return 0
end
redis.call("SET", KEYS[2], ARGV[2])
return 1
"#,
    )
});

static FENCED_DEL_PARAMETER_SCRIPT: LazyLock<Script> = LazyLock::new(|| {
    Script::new(
        r#"
if redis.call("GET", KEYS[1]) ~= ARGV[1] then
    return 0
end
redis.call("DEL", KEYS[2])
return 1
"#,
    )
});

static RELEASE_MIGRATION_LOCK_SCRIPT: LazyLock<Script> = LazyLock::new(|| {
    Script::new(
        r#"
if redis.call("GET", KEYS[1]) == ARGV[1] then
    return redis.call("DEL", KEYS[1])
else
    return 0
end
"#,
    )
});

static CLEAR_PRESERVING_LOCK_SCRIPT: LazyLock<Script> = LazyLock::new(|| {
    Script::new(
        r#"
local token = redis.call("GET", KEYS[1])
local pttl = redis.call("PTTL", KEYS[1])
local salt = redis.call("GET", KEYS[2])
redis.call("FLUSHDB")
if token then
    if pttl and pttl > 0 then
        redis.call("SET", KEYS[1], token, "PX", pttl)
    else
        redis.call("SET", KEYS[1], token, "PX", ARGV[1])
    end
end
-- the KDF salt belongs to the key held in memory: clearing the data must not drop it
if salt then
    redis.call("SET", KEYS[2], salt)
end
return 1
"#,
    )
});

/// Guard holding a Redis migration lease token until deterministically released or dropped.
pub(crate) struct RedisMigrationLock {
    mgr: redis::aio::ConnectionManager,
    token: String,
    active_token: Arc<Mutex<Option<String>>>,
    released: bool,
}

impl Drop for RedisMigrationLock {
    fn drop(&mut self) {
        if self.released {
            return;
        }
        self.released = true;
        *self
            .active_token
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = None;
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let mut mgr = self.mgr.clone();
            let token = std::mem::take(&mut self.token);
            handle.spawn(async move {
                if let Err(error) = RELEASE_MIGRATION_LOCK_SCRIPT
                    .key(REDIS_MIGRATION_LOCK_KEY)
                    .arg(&token)
                    .invoke_async::<i32>(&mut mgr)
                    .await
                {
                    tracing::warn!(%error, "Failed to release Redis migration lock on drop");
                }
            });
        }
    }
}

impl RedisWithFindex {
    fn active_migration_token(&self) -> Option<String> {
        self.migration_lock_token
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl DbParameters for RedisWithFindex {
    async fn get_parameter(&self, name: &str) -> DbResult<Option<String>> {
        redis::cmd("GET")
            .arg(name)
            .query_async(&mut self.mgr.clone())
            .await
            .map_err(|e| {
                DbError::DatabaseError(format!("Failed to get database parameter '{name}': {e}"))
            })
    }

    async fn set_parameter(&self, name: &str, value: &str) -> DbResult<()> {
        let mut mgr = self.mgr.clone();
        if let Some(token) = self.active_migration_token() {
            let ok: i32 = FENCED_SET_PARAMETER_SCRIPT
                .key(REDIS_MIGRATION_LOCK_KEY)
                .key(name)
                .arg(&token)
                .arg(value)
                .invoke_async(&mut mgr)
                .await
                .map_err(|e| {
                    DbError::DatabaseError(format!(
                        "Failed to set database parameter '{name}': {e}"
                    ))
                })?;
            if ok == 0 {
                return Err(DbError::DatabaseError(format!(
                    "Redis migration lock '{REDIS_MIGRATION_LOCK_KEY}' expired or was replaced \
                     before setting parameter '{name}'"
                )));
            }
            return Ok(());
        }
        redis::cmd("SET")
            .arg(name)
            .arg(value)
            .query_async::<()>(&mut mgr)
            .await
            .map_err(|e| {
                DbError::DatabaseError(format!("Failed to set database parameter '{name}': {e}"))
            })?;

        Ok(())
    }

    async fn delete_parameter(&self, name: &str) -> DbResult<()> {
        let mut mgr = self.mgr.clone();
        if let Some(token) = self.active_migration_token() {
            let ok: i32 = FENCED_DEL_PARAMETER_SCRIPT
                .key(REDIS_MIGRATION_LOCK_KEY)
                .key(name)
                .arg(&token)
                .invoke_async(&mut mgr)
                .await
                .map_err(|e| {
                    DbError::DatabaseError(format!(
                        "Failed to delete database parameter '{name}': {e}"
                    ))
                })?;
            if ok == 0 {
                return Err(DbError::DatabaseError(format!(
                    "Redis migration lock '{REDIS_MIGRATION_LOCK_KEY}' expired or was replaced \
                     before deleting parameter '{name}'"
                )));
            }
            return Ok(());
        }
        redis::cmd("DEL")
            .arg(name)
            .query_async::<()>(&mut mgr)
            .await
            .map_err(|e| {
                DbError::DatabaseError(format!("Failed to delete database parameter '{name}': {e}"))
            })?;

        Ok(())
    }
}

impl Migrate for RedisWithFindex {
    type MigrationLock = RedisMigrationLock;

    const MIN_RECORDED_VERSION: Option<&'static str> = Some("5.12.0");
    const UNVERSIONED_BASELINE: Option<&'static str> = None;

    async fn has_data(&self) -> DbResult<bool> {
        let mut mgr = self.mgr.clone();
        let dbsize: usize = redis::cmd("DBSIZE")
            .query_async(&mut mgr)
            .await
            .map_err(|e| DbError::DatabaseError(format!("Failed to get Redis DB size: {e}")))?;
        if dbsize == 0 {
            return Ok(false);
        }
        let mut exists_cmd = redis::cmd("EXISTS");
        exists_cmd
            .arg(REDIS_MIGRATION_LOCK_KEY)
            .arg(REDIS_KDF_SALT_KEY)
            .arg("db_version")
            .arg("min_compatible_version")
            .arg(UPGRADING_TO_PARAM)
            .arg("db_state")
            .arg(LIVE_COUNT_KEY)
            .arg(ACTIVE_KEY_COUNT_KEY);
        for step in MIGRATION_STEPS {
            exists_cmd.arg(step.marker());
        }
        let metadata_keys: usize = exists_cmd.query_async(&mut mgr).await.map_err(|e| {
            DbError::DatabaseError(format!("Failed to check Redis metadata keys: {e}"))
        })?;
        Ok(dbsize > metadata_keys)
    }

    async fn acquire_migration_lock(&self) -> DbResult<Self::MigrationLock> {
        let token = Uuid::new_v4().to_string();
        let mut mgr = self.mgr.clone();
        wait_for_migration_lock(
            REDIS_MIGRATION_LOCK_KEY,
            MIGRATION_LOCK_TIMEOUT,
            async || {
                let response: Option<String> = redis::cmd("SET")
                    .arg(REDIS_MIGRATION_LOCK_KEY)
                    .arg(&token)
                    .arg("NX")
                    .arg("PX")
                    .arg(REDIS_MIGRATION_LOCK_LEASE_MS)
                    .query_async(&mut mgr)
                    .await
                    .map_err(|e| {
                        DbError::DatabaseError(format!(
                            "Failed to acquire Redis migration lock '{REDIS_MIGRATION_LOCK_KEY}': {e}"
                        ))
                    })?;
                Ok(response.is_some())
            },
        )
        .await?;
        *self
            .migration_lock_token
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(token.clone());
        Ok(RedisMigrationLock {
            mgr: self.mgr.clone(),
            token,
            active_token: Arc::clone(&self.migration_lock_token),
            released: false,
        })
    }

    async fn release_migration_lock(&self, mut lock: Self::MigrationLock) -> DbResult<()> {
        *lock
            .active_token
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = None;
        let removed: i32 = RELEASE_MIGRATION_LOCK_SCRIPT
            .key(REDIS_MIGRATION_LOCK_KEY)
            .arg(&lock.token)
            .invoke_async(&mut lock.mgr)
            .await
            .map_err(|e| {
                DbError::DatabaseError(format!(
                    "Failed to release Redis migration lock '{REDIS_MIGRATION_LOCK_KEY}': {e}"
                ))
            })?;
        lock.released = true;
        if removed == 0 {
            tracing::warn!(
                lock_key = REDIS_MIGRATION_LOCK_KEY,
                "Redis migration lock was already expired or replaced before release"
            );
        }
        Ok(())
    }

    async fn ensure_schema(&self, clear_database: bool) -> DbResult<()> {
        if clear_database {
            let _: i32 = CLEAR_PRESERVING_LOCK_SCRIPT
                .key(REDIS_MIGRATION_LOCK_KEY)
                .key(REDIS_KDF_SALT_KEY)
                .arg(REDIS_MIGRATION_LOCK_LEASE_MS)
                .invoke_async(&mut self.mgr.clone())
                .await
                .map_err(|e| {
                    DbError::DatabaseError(format!("Failed to clear Redis database: {e}"))
                })?;
        } else {
            // Drop counters orphaned by an older KMS (downgrade then upgrade).
            self.purge_orphan_gcm_invocations().await?;
        }
        Ok(())
    }

    async fn apply_step(&self, step: MigrationStep) -> DbResult<()> {
        match step {
            MigrationStep::AttributesJsonb => Ok(()),
            MigrationStep::WrappingKeyIdBackfill => self.backfill_wrapped_by_index().await,
            MigrationStep::CertificateSerialTagBackfill => {
                Box::pin(self.backfill_certificate_serial_tags()).await
            }
            MigrationStep::StoredStateSync => Box::pin(self.sync_stored_state()).await,
        }
    }
}
