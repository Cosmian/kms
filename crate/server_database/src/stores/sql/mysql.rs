use std::{
    collections::{HashMap, HashSet},
    path::PathBuf,
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

use async_trait::async_trait;
use cosmian_kmip::{
    kmip_0::kmip_types::{ErrorReason, State},
    kmip_2_1::{KmipOperation, kmip_attributes::Attributes, kmip_objects::Object},
};
use cosmian_kms_interfaces::{
    AtomicOperation, EventDeadLetterRow, EventSubscriptionRow, FindOptions, GCM_MAX_INVOCATIONS,
    InterfaceError, InterfaceResult, KeyInventoryBucket, ObjectWithMetadata, ObjectsStore,
    PermissionsStore, UserId,
};
use cosmian_logger::{debug, info, trace, warn};
#[cfg(feature = "non-fips")]
use mysql_async::ClientIdentity;
use mysql_async::{Conn, Pool, SslOpts, Transaction, prelude::*};
use rawsql::Loader;
use serde_json::Value;
use url::Url;
use uuid::Uuid;

use crate::{
    core::{CRON_LEASE_TTL_SECS, CRON_LOCK_CONNECTIONS, ClusterLockGuard, ClusterNode},
    db_bail, db_error,
    error::{DbError, DbResult, DbResultHelper},
    migrate_block_cipher_mode_if_needed,
    stores::{
        attribute_index::{IndexEntry, index_entries},
        migrate::{
            DbParameters, MIGRATION_LOCK_TIMEOUT, Migrate, MigrationStep, STATE_SYNC_BATCH,
            certificate_serial_tag, is_last_state_sync_batch, synced_state_json,
            wait_for_migration_lock,
        },
        mysql_queries,
        sql::{
            crl_number_from_sql, crl_number_to_sql,
            database::SqlDatabase,
            key_inventory_row,
            locate_query::{
                LocateParam, LocateQuery, MySqlPlaceholder, filter_due_for_rotation,
                find_by_rotate_name_query, find_due_for_rotation_query, query_all_from_attributes,
                query_from_attributes,
            },
            merge_granted_operations, parse_deactivation_dates,
        },
    },
};

// Deadlock handling parameters for MySQL (ER_LOCK_DEADLOCK = 1213)
const MYSQL_DEADLOCK_MAX_RETRIES: u32 = 6;

/// `SslOpts` of the `VERIFY_CA`/`VERIFY_IDENTITY` modes: with `ssl-ca`, that CA is the only trust
/// anchor (the system CA store is not consulted).
fn verify_ssl_opts(ca_path: Option<&str>) -> SslOpts {
    ca_path.map_or_else(SslOpts::default, |ca_path| {
        SslOpts::default()
            .with_root_certs(vec![PathBuf::from(ca_path).into()])
            .with_disable_built_in_roots(true)
    })
}

fn validate_client_identity_parameters(
    identity_path: Option<&str>,
    identity_password: Option<&str>,
) -> DbResult<()> {
    if identity_path.is_none() && identity_password.is_some() {
        return Err(DbError::DatabaseError(
            "ssl-client-identity-password requires ssl-client-identity".to_owned(),
        ));
    }
    Ok(())
}

#[cfg(feature = "non-fips")]
fn configure_client_identity(
    mut ssl_opts: SslOpts,
    identity_path: Option<&str>,
    identity_password: Option<&str>,
) -> DbResult<SslOpts> {
    validate_client_identity_parameters(identity_path, identity_password)?;
    if let Some(path) = identity_path {
        let mut identity = ClientIdentity::new(PathBuf::from(path).into());
        if let Some(password) = identity_password {
            identity = identity.with_password(password.to_owned());
        }
        ssl_opts = ssl_opts.with_client_identity(Some(identity));
    }
    Ok(ssl_opts)
}

#[cfg(not(feature = "non-fips"))]
fn configure_client_identity(
    ssl_opts: SslOpts,
    identity_path: Option<&str>,
    identity_password: Option<&str>,
) -> DbResult<SslOpts> {
    validate_client_identity_parameters(identity_path, identity_password)?;
    if identity_path.is_some() || identity_password.is_some() {
        return Err(DbError::DatabaseError(
            "PKCS12 client identity is prohibited in FIPS mode. Use non-FIPS mode or configure \
             MySQL without client identity."
                .to_owned(),
        ));
    }
    Ok(ssl_opts)
}

/// True for errors that a retry of the whole transaction cures. `mysql_async` renders server
/// errors as `ERROR <code> (<sqlstate>): <message>` (wrapped in a "Server error" message on the
/// commit path):
/// - 1213 `ER_LOCK_DEADLOCK`: an `InnoDB` deadlock, or a Galera certification conflict
///   ("WSREP detected deadlock/conflict and aborted the transaction");
/// - handler error 149 (`HA_ERR_LOCK_DEADLOCK`), e.g. 1180 `ER_ERROR_DURING_COMMIT` "Got error 149 -
///   'Lock deadlock; Retry transaction' during COMMIT": a Galera certification conflict at COMMIT.
fn is_mysql_deadlock(msg: &str) -> bool {
    msg.contains("ERROR 1213 (") || msg.contains("Got error 149 ")
}

fn mysql_deadlock_backoff_ms(attempt: u32) -> u64 {
    // Exponential-ish backoff capped by retry count: 50, 100, 200, 400, 800, 1600ms
    let cap = attempt.min(MYSQL_DEADLOCK_MAX_RETRIES);
    50_u64 * (1_u64 << cap)
}

/// The SQL text of the named query.
fn mysql_query(name: &str) -> DbResult<&'static String> {
    mysql_queries()?
        .get(name)
        .ok_or_else(|| db_error!("{name} SQL query can't be found"))
}

fn my_sql_row_to_owm(row: &mysql_async::Row) -> Result<ObjectWithMetadata, DbError> {
    let id: String = row.get(0).context("missing id")?;
    let object_json: String = row.get(1).context("missing object")?;
    let attrs_json: Value = row.get(2).context("missing attributes")?;
    let owner: String = row.get(3).context("missing owner")?;
    let state_str: String = row.get(4).context("missing state")?;
    let domain: String = row.get(5).unwrap_or_default();
    let version: u64 = row.get(6).context("missing version")?;
    let object: Object =
        serde_json::from_str(&object_json).context("failed deserializing the object")?;
    let object = migrate_block_cipher_mode_if_needed(object);
    let attributes: Attributes =
        serde_json::from_value(attrs_json).context("failed deserializing the Attributes")?;
    let state = State::try_from(state_str.as_str()).context("failed converting the state")?;
    Ok(ObjectWithMetadata::new(id, object, owner, state, attributes, domain).with_version(version))
}

/// MySQL error codes meaning "this column / key already exists" (`ER_DUP_FIELDNAME`, `ER_DUP_KEYNAME`).
const MYSQL_ALREADY_EXISTS_CODES: [u16; 2] = [1060, 1061];

/// Set once the server refused `GET_LOCK`: later jobs go straight to the lease, and the
/// message is logged once.
static GET_LOCK_REFUSED: AtomicBool = AtomicBool::new(false);

/// True once the server refused `GET_LOCK` (Galera/PXC) and TTL leases are in use.
#[cfg(test)]
pub(crate) fn get_lock_refused() -> bool {
    GET_LOCK_REFUSED.load(Ordering::Relaxed)
}

/// Run a schema-changing statement that MySQL cannot make `IF NOT EXISTS`. Several nodes may
/// bootstrap the same fresh database at once: another node creating the column or index between
/// our existence check and this statement is a success, not a failure.
async fn ddl_if_missing(conn: &mut mysql_async::Conn, sql: &str) -> DbResult<()> {
    match conn.query_drop(sql).await {
        Err(mysql_async::Error::Server(e)) if MYSQL_ALREADY_EXISTS_CODES.contains(&e.code) => {
            Ok(())
        }
        other => other.map_err(DbError::from),
    }
}

/// The `MySQL` connector is also compatible to connect a `MariaDB`
/// see: <https://mariadb.com/kb/en/mariadb-vs-mysql-compatibility>/
#[derive(Clone)]
pub(crate) struct MySqlPool {
    pool: Pool,
    lock_pool: Pool,
}

/// Dropping the dedicated connection disconnects it: the server rolls back the open
/// transaction, which releases the lock row.
pub(crate) struct MySqlMigrationLock {
    _conn: Conn,
}

impl MySqlPool {
    /// Do not expose connections until schema initialization and migrations have completed.
    pub(crate) async fn instantiate(
        connection_url: &str,
        clear_database: bool,
        max_connections: Option<u32>,
    ) -> DbResult<Self> {
        Self::instantiate_at_version(
            connection_url,
            clear_database,
            max_connections,
            env!("CARGO_PKG_VERSION"),
        )
        .await
        .map(|(pool, _)| pool)
    }

    /// Explicit targets and applied steps make intermediate upgrades observable in scenario tests.
    pub(crate) async fn instantiate_at_version(
        connection_url: &str,
        clear_database: bool,
        max_connections: Option<u32>,
        target: &str,
    ) -> DbResult<(Self, Vec<MigrationStep>)> {
        // Parse URL for TLS parameters first
        let url = Url::parse(connection_url)
            .map_err(|e| DbError::DatabaseError(format!("Invalid MySQL URL: {e}")))?;
        let query_params: HashMap<_, _> = url.query_pairs().collect();

        // Build a clean URL without SSL parameters that mysql_async doesn't recognize
        let mut clean_url = url.clone();
        clean_url.set_query(None);
        let mut clean_query = clean_url.query_pairs_mut();
        for (key, value) in &query_params {
            // Remove our custom SSL parameters
            if key != "ssl-mode"
                && key != "ssl_mode"
                && key != "ssl-ca"
                && key != "ssl_ca"
                && key != "ssl-client-identity"
                && key != "ssl_client_identity"
                && key != "ssl-client-identity-password"
                && key != "ssl_client_identity_password"
            {
                clean_query.append_pair(key, value);
            }
        }
        drop(clean_query);

        let mut opts = mysql_async::Opts::from_url(clean_url.as_ref()).map_err(DbError::from)?;

        // Check for TLS configuration via ssl-mode parameter
        if let Some(ssl_mode) = query_params
            .get("ssl-mode")
            .or_else(|| query_params.get("ssl_mode"))
        {
            let mode_upper = ssl_mode.to_uppercase();
            match mode_upper.as_str() {
                "DISABLED" => {
                    // Explicitly disable TLS
                    opts = mysql_async::OptsBuilder::from_opts(opts)
                        .ssl_opts(None)
                        .into();
                }
                "REQUIRED" | "PREFERRED" | "VERIFY_CA" | "VERIFY_IDENTITY" => {
                    // Build SslOpts for TLS
                    let mut ssl_opts = SslOpts::default();

                    // For REQUIRED/PREFERRED: skip all verification (encrypt but don't verify)
                    // For VERIFY_CA/VERIFY_IDENTITY: verify certificates
                    if mode_upper == "REQUIRED" || mode_upper == "PREFERRED" {
                        ssl_opts = ssl_opts
                            .with_danger_accept_invalid_certs(true)
                            .with_danger_skip_domain_validation(true);
                    } else {
                        ssl_opts = verify_ssl_opts(
                            query_params
                                .get("ssl-ca")
                                .or_else(|| query_params.get("ssl_ca"))
                                .map(AsRef::as_ref),
                        );
                    }

                    ssl_opts = configure_client_identity(
                        ssl_opts,
                        query_params
                            .get("ssl-client-identity")
                            .or_else(|| query_params.get("ssl_client_identity"))
                            .map(AsRef::as_ref),
                        query_params
                            .get("ssl-client-identity-password")
                            .or_else(|| query_params.get("ssl_client_identity_password"))
                            .map(AsRef::as_ref),
                    )?;

                    opts = mysql_async::OptsBuilder::from_opts(opts)
                        .ssl_opts(Some(ssl_opts))
                        .into();
                }
                _ => {
                    return Err(DbError::DatabaseError(format!(
                        "Unknown ssl-mode: {ssl_mode}"
                    )));
                }
            }
        }

        // Pool sizing defaults: conservative pool tuned to CPU.
        // Session settings (READ COMMITTED + shorter lock wait timeout) are applied in
        // `get_configured_conn()` when acquiring a connection for transactional work.
        // Rationale: MySQL/MariaDB can suffer from too many concurrent connections
        // (threads, buffer pool pressure). Using min(10, 2 × CPU cores) balances
        // parallelism with stability for typical services.
        let default_conns: usize = std::thread::available_parallelism()
            .map_or(1, usize::from)
            .saturating_mul(2)
            .min(10);
        let max_conns: usize = max_connections
            .and_then(|v| usize::try_from(v).ok())
            .unwrap_or(default_conns);

        let mut opts_builder = mysql_async::OptsBuilder::from_opts(opts.clone());
        let pool_constraints = mysql_async::PoolConstraints::new(0, max_conns)
            .ok_or_else(|| DbError::DatabaseError("Invalid pool constraints".to_owned()))?;
        opts_builder = opts_builder
            .pool_opts(mysql_async::PoolOpts::default().with_constraints(pool_constraints));

        let lock_pool_constraints = mysql_async::PoolConstraints::new(0, CRON_LOCK_CONNECTIONS)
            .ok_or_else(|| DbError::DatabaseError("Invalid lock pool constraints".to_owned()))?;
        let lock_opts = mysql_async::OptsBuilder::from_opts(opts)
            .pool_opts(mysql_async::PoolOpts::default().with_constraints(lock_pool_constraints));
        let lock_pool = Pool::new(lock_opts);
        let pool = Pool::new(opts_builder);

        let pool = Self { pool, lock_pool };
        let applied = pool.bootstrap(clear_database, target).await?;
        pool.reconcile_attribute_index().await?;
        Ok((pool, applied))
    }

    /// Rebuilds the `object_attributes` rows of every object whose index is missing or was
    /// derived from another version of the row (first start after an upgrade, objects written by
    /// an older KMS in between), and drops the rows of deleted objects.
    ///
    /// Deliberately outside the migration lock: the first full reindex of a large database must
    /// not hold the cross-instance lock. Each object is rewritten in its own transaction behind a
    /// row lock and a version re-check, so concurrent instances are safe and an interrupted run
    /// resumes at the next start.
    async fn reconcile_attribute_index(&self) -> DbResult<()> {
        let started = std::time::Instant::now();
        let mut conn = self.pool.get_conn().await.map_err(DbError::from)?;
        conn.query_drop(mysql_query("purge-orphan-object-attributes")?)
            .await
            .map_err(DbError::from)?;
        let mut last = String::new();
        let mut total = 0_usize;
        loop {
            let rows: Vec<mysql_async::Row> = conn
                .exec(
                    mysql_query("select-objects-attribute-index-stale")?,
                    (last.as_str(), ATTRIBUTE_INDEX_BATCH),
                )
                .await
                .map_err(DbError::from)?;
            let Some(last_row) = rows.last() else {
                break;
            };
            last = last_row.get(0).context("missing id")?;
            let count = rows.len();
            for row in rows {
                let uid: String = row.get(0).context("missing id")?;
                let version: i64 = row.get(2).context("missing version")?;
                let entries = match row
                    .get::<Value, _>(1)
                    .context("missing attributes")
                    .and_then(|raw| {
                        serde_json::from_value::<Attributes>(raw).map_err(DbError::from)
                    })
                    .and_then(|attributes| index_entries(&attributes))
                {
                    Ok(entries) => entries,
                    Err(e) => {
                        warn!("attribute index: skipping object '{uid}': {e}");
                        continue;
                    }
                };
                if let Err(e) = reindex_object(&mut conn, &uid, version, &entries).await {
                    warn!("attribute index: object '{uid}' not indexed: {e}");
                }
            }
            total += count;
            info!("attribute index: {count} objects reindexed ({total} so far)");
        }
        info!(
            "attribute index: reconciled {total} objects in {:?}",
            started.elapsed()
        );
        Ok(())
    }

    /// `MySQL` has no transactional DDL and the scan runs in autocommit: an interrupted run
    /// leaves its marker unset, and the idempotent scan re-runs cleanly on the next start.
    async fn backfill_wrapping_key_id(&self) -> DbResult<()> {
        let mut conn = self.pool.get_conn().await.map_err(DbError::from)?;
        let update_sql = mysql_query("update-wrapping-key-id")?;
        let null_rows: Vec<(String, String)> = conn
            .query(mysql_query("select-objects-null-wrapping-key")?)
            .await
            .map_err(DbError::from)?;
        for (id, object_json) in &null_rows {
            match serde_json::from_str::<Object>(object_json) {
                Ok(obj) => {
                    if let Some(wrapping_uid) = obj.wrapping_key_uid() {
                        conn.exec_drop(update_sql, (&wrapping_uid, id))
                            .await
                            .map_err(DbError::from)?;
                    }
                }
                Err(e) => warn!(
                    "wrapping_key_id backfill: skipping object {id} that failed to \
                     deserialize: {e}"
                ),
            }
        }
        Ok(())
    }

    /// Autocommit per batch (keyset pagination on `id`); the sync is idempotent, so an
    /// interrupted run resumes and the marker is set only after the last batch.
    async fn sync_stored_state(&self) -> DbResult<()> {
        let mut conn = self.pool.get_conn().await.map_err(DbError::from)?;
        let update_sql = mysql_query("update-object-state-json")?;
        let mut after = String::new();
        loop {
            let rows: Vec<(String, String, Value, String, String)> = conn
                .exec(
                    mysql_query("select-objects-state-sync")?,
                    (&after, STATE_SYNC_BATCH),
                )
                .await
                .map_err(DbError::from)?;
            let last_batch = is_last_state_sync_batch(rows.len());
            let last_id = rows.last().map(|row| row.0.clone());
            for (id, object_json, attributes, state, attributes_text) in rows {
                if let Some((object, synced)) =
                    synced_state_json(&id, &state, &object_json, attributes.clone())
                {
                    conn.exec_drop(
                        update_sql,
                        (
                            object,
                            synced.to_string(),
                            &id,
                            &object_json,
                            &attributes_text,
                            &state,
                        ),
                    )
                    .await
                    .map_err(DbError::from)?;
                }
            }
            match last_id {
                Some(id) if !last_batch => after = id,
                _ => return Ok(()),
            }
        }
    }

    /// Same autocommit shape as the wrapping-key backfill; `INSERT IGNORE` keeps it idempotent.
    async fn backfill_certificate_serial_tags(&self) -> DbResult<()> {
        let mut conn = self.pool.get_conn().await.map_err(DbError::from)?;
        let insert_sql = mysql_query("insert-tags-if-absent")?;
        let missing_rows: Vec<(String, String)> = conn
            .query(mysql_query("select-certificates-missing-serial-tag")?)
            .await
            .map_err(DbError::from)?;
        for (id, object_json) in &missing_rows {
            match serde_json::from_str::<Object>(object_json) {
                Ok(obj) => {
                    if let Some(tag) = certificate_serial_tag(id, &obj) {
                        conn.exec_drop(insert_sql, (id, &tag))
                            .await
                            .map_err(DbError::from)?;
                    }
                }
                Err(e) => warn!(
                    "serial tag backfill: skipping object {id} that failed to \
                     deserialize: {e}"
                ),
            }
        }
        Ok(())
    }

    pub(crate) async fn health_check(&self) -> DbResult<()> {
        let mut conn = self.pool.get_conn().await.map_err(DbError::from)?;
        conn.query_drop(mysql_query("health-check")?)
            .await
            .map_err(DbError::from)
    }

    pub(crate) async fn try_acquire_cron_lock(
        &self,
        lock_name: &str,
    ) -> DbResult<Option<Box<dyn ClusterLockGuard>>> {
        if GET_LOCK_REFUSED.load(Ordering::Relaxed) {
            return try_acquire_cron_lease(self.lock_pool.clone(), lock_name).await;
        }
        let mut conn = self.lock_pool.get_conn().await.map_err(DbError::from)?;
        // NULL (a GET_LOCK internal error) must not panic the row conversion.
        let acquired: Option<Option<i64>> = match conn
            .exec_first(mysql_query("try-cron-lock")?, (lock_name,))
            .await
        {
            Ok(acquired) => acquired,
            // Galera refuses GET_LOCK (Percona XtraDB Cluster strict mode: 1105; MariaDB Galera:
            // 1235): fall back to a committed lease row, which Galera replicates to every node.
            Err(mysql_async::Error::Server(e))
                if matches!(e.code, 1105 | 1235) && e.message.contains("GET_LOCK") =>
            {
                if !GET_LOCK_REFUSED.swap(true, Ordering::Relaxed) {
                    info!(
                        "GET_LOCK refused (Galera/PXC strict mode): using committed leases in kms_cron_leases"
                    );
                }
                drop(conn);
                return try_acquire_cron_lease(self.lock_pool.clone(), lock_name).await;
            }
            Err(e) => return Err(DbError::from(e)),
        };
        match acquired.flatten() {
            Some(1) => Ok(Some(Box::new(MySqlCronLock {
                conn,
                lock_name: lock_name.to_owned(),
            }))),
            Some(0) => Ok(None),
            _ => Err(DbError::DatabaseError(
                "MySQL GET_LOCK returned an unexpected result".to_owned(),
            )),
        }
    }

    pub(crate) async fn try_acquire_hsm_login_lock(
        &self,
        lock_name: &str,
    ) -> DbResult<Option<Box<dyn ClusterLockGuard>>> {
        try_acquire_hsm_login_lock(self.lock_pool.clone(), lock_name).await
    }

    pub(crate) async fn record_cluster_heartbeat(
        &self,
        node_id: &str,
        version: &str,
        last_heartbeat: i64,
        is_leader: bool,
        stale_before: i64,
    ) -> DbResult<()> {
        let mut conn = self.pool.get_conn().await.map_err(DbError::from)?;
        let mut tx = conn
            .start_transaction(mysql_async::TxOpts::default())
            .await
            .map_err(DbError::from)?;
        if is_leader {
            tx.query_drop(mysql_query("clear-cluster-leader")?)
                .await
                .map_err(DbError::from)?;
        }
        tx.exec_drop(
            mysql_query("upsert-cluster-node")?,
            (node_id, version, last_heartbeat, is_leader),
        )
        .await
        .map_err(DbError::from)?;
        tx.commit().await.map_err(DbError::from)?;
        // Outside the transaction: this full scan would otherwise wait on another node's row
        // while holding ours, and two concurrent heartbeats would deadlock.
        conn.exec_drop(mysql_query("delete-stale-cluster-nodes")?, (stale_before,))
            .await
            .map_err(DbError::from)
    }

    pub(crate) async fn list_cluster_nodes(
        &self,
        minimum_heartbeat: i64,
    ) -> DbResult<Vec<ClusterNode>> {
        let mut conn = self.pool.get_conn().await.map_err(DbError::from)?;
        let rows: Vec<(String, String, i64, i8)> = conn
            .exec(
                mysql_query("select-live-cluster-nodes")?,
                (minimum_heartbeat,),
            )
            .await
            .map_err(DbError::from)?;
        Ok(rows
            .into_iter()
            .map(
                |(node_id, version, last_heartbeat, is_leader)| ClusterNode {
                    node_id,
                    version,
                    last_heartbeat,
                    is_leader: is_leader != 0,
                },
            )
            .collect())
    }

    // Helper to obtain a pooled connection and configure session settings consistently
    // - Isolation level: READ COMMITTED (reduces deadlocks vs REPEATABLE READ)
    // - Lock wait timeout: 10s (avoid long stalls under contention)
    async fn get_configured_conn(&self) -> DbResult<mysql_async::Conn> {
        let mut conn = self.pool.get_conn().await.map_err(DbError::from)?;
        conn.query_drop(mysql_query("set-session-isolation-read-committed")?)
            .await
            .map_err(DbError::from)?;
        conn.query_drop(mysql_query("set-session-lock-wait-timeout")?)
            .await
            .map_err(DbError::from)?;
        Ok(conn)
    }
}

struct MySqlCronLock {
    conn: mysql_async::Conn,
    lock_name: String,
}

#[async_trait]
impl ClusterLockGuard for MySqlCronLock {
    async fn release(mut self: Box<Self>) -> DbResult<()> {
        // NULL (lock not held) must reach the error branch, not panic the row conversion.
        let released: Option<Option<i64>> = self
            .conn
            .exec_first(mysql_query("release-cron-lock")?, (&self.lock_name,))
            .await
            .map_err(DbError::from)?;
        if released.flatten() == Some(1) {
            Ok(())
        } else {
            Err(DbError::DatabaseError(
                "MySQL cron named lock was not held during release".to_owned(),
            ))
        }
    }
}

/// TTL lease used when `GET_LOCK` is unavailable and for HSM PIN coordination. The committed row
/// is replicated by Galera, and competing updates are rejected by certification.
async fn try_acquire_cron_lease(
    pool: Pool,
    lease_name: &str,
) -> DbResult<Option<Box<dyn ClusterLockGuard>>> {
    let holder = Uuid::new_v4().to_string();
    // The macro's `?` needs a `DbError` context: resolve the queries outside the driver block.
    let insert_lease = mysql_query("insert-cron-lease")?;
    let acquire_lease = mysql_query("acquire-cron-lease")?;
    let mut conn = pool.get_conn().await.map_err(DbError::from)?;
    let attempt = async {
        conn.exec_drop(insert_lease, (lease_name,)).await?;
        conn.exec_drop(
            acquire_lease,
            (holder.as_str(), CRON_LEASE_TTL_SECS, lease_name),
        )
        .await?;
        Ok::<_, mysql_async::Error>(conn.affected_rows())
    }
    .await;
    drop(conn);
    match attempt {
        Ok(1) => Ok(Some(Box::new(MySqlCronLease {
            pool,
            name: lease_name.to_owned(),
            holder,
        }))),
        // The lease is held and unexpired.
        Ok(_) => Ok(None),
        // Another Galera node won the same row first: certification failure, retry next tick.
        Err(mysql_async::Error::Server(e)) if e.code == 1213 => Ok(None),
        Err(e) => Err(DbError::from(e)),
    }
}

async fn try_acquire_hsm_login_lock(
    pool: Pool,
    lock_name: &str,
) -> DbResult<Option<Box<dyn ClusterLockGuard>>> {
    let holder = Uuid::new_v4().to_string();
    let insert_lock = mysql_query("insert-cron-lease")?;
    let acquire_lock = mysql_query("acquire-hsm-login-lock")?;
    let mut conn = pool.get_conn().await.map_err(DbError::from)?;
    let attempt = async {
        conn.exec_drop(insert_lock, (lock_name,)).await?;
        conn.exec_drop(acquire_lock, (holder.as_str(), lock_name))
            .await?;
        Ok::<_, mysql_async::Error>(conn.affected_rows())
    }
    .await;
    drop(conn);
    match attempt {
        Ok(1) => Ok(Some(Box::new(MySqlCronLease {
            pool,
            name: lock_name.to_owned(),
            holder,
        }))),
        Ok(_) => Ok(None),
        Err(mysql_async::Error::Server(e)) if e.code == 1213 => Ok(None),
        Err(e) => Err(DbError::from(e)),
    }
}

/// A committed MySQL lock row. Scheduled-job locks expire; HSM PIN login locks use a far-future
/// expiry and require manual recovery if the process exits before releasing them.
struct MySqlCronLease {
    pool: Pool,
    name: String,
    holder: String,
}

#[async_trait]
impl ClusterLockGuard for MySqlCronLease {
    async fn release(self: Box<Self>) -> DbResult<()> {
        let mut conn = self.pool.get_conn().await.map_err(DbError::from)?;
        // 0 rows: the lease expired and was taken over; nothing to release.
        conn.exec_drop(
            mysql_query("release-cron-lease")?,
            (&self.name, &self.holder),
        )
        .await
        .map_err(DbError::from)
    }

    async fn renew(&mut self) -> DbResult<()> {
        let mut conn = self.pool.get_conn().await.map_err(DbError::from)?;
        conn.exec_drop(
            mysql_query("renew-cron-lease")?,
            (CRON_LEASE_TTL_SECS, &self.name, &self.holder),
        )
        .await
        .map_err(DbError::from)?;
        if conn.affected_rows() == 1 {
            Ok(())
        } else {
            Err(DbError::DatabaseError(format!(
                "MySQL shared lease '{}' was lost",
                self.name
            )))
        }
    }
}

#[cfg(test)]
impl MySqlPool {
    /// Test-only: expire a lease as if its holder had died, without waiting for the TTL.
    pub(crate) async fn expire_cron_lease(&self, lease_name: &str) -> DbResult<()> {
        let mut conn = self.pool.get_conn().await.map_err(DbError::from)?;
        conn.exec_drop(
            "UPDATE kms_cron_leases SET expires_at = CURRENT_TIMESTAMP(6) - INTERVAL 1 SECOND WHERE name = ?",
            (lease_name,),
        )
        .await
        .map_err(DbError::from)
    }
}

// Note: TLS can be enabled by compiling mysql_async with a TLS backend feature
// and configuring SslOpts within OptsBuilder. This module does not hardwire TLS
// to keep the default build backend-agnostic.

impl SqlDatabase for MySqlPool {
    fn get_loader(&self) -> DbResult<&'static Loader> {
        mysql_queries()
    }
}

#[async_trait(?Send)]
impl ObjectsStore for MySqlPool {
    async fn create(
        &self,
        uid: Option<String>,
        owner: &UserId,
        object: &Object,
        attributes: &Attributes,
        tags: &HashSet<String>,
        domain: &str,
    ) -> InterfaceResult<String> {
        async fn transact(
            tx: &mut Transaction<'_>,
            uid: Option<String>,
            owner: &str,
            object: &Object,
            attributes: &Attributes,
            tags: &HashSet<String>,
            domain: &str,
        ) -> DbResult<String> {
            create_(uid, owner, object, attributes, tags, domain, tx).await
        }
        let max_retries = MYSQL_DEADLOCK_MAX_RETRIES;
        for attempt in 0..max_retries {
            let mut conn = self.get_configured_conn().await?;
            let mut tx = conn
                .start_transaction(mysql_async::TxOpts::default())
                .await
                .map_err(DbError::from)?;
            match transact(
                &mut tx,
                uid.clone(),
                owner,
                object,
                attributes,
                tags,
                domain,
            )
            .await
            {
                Ok(v) => match tx.commit().await {
                    Ok(()) => return Ok(v),
                    Err(e) => {
                        let msg = e.to_string();
                        let is_deadlock = is_mysql_deadlock(&msg);
                        if is_deadlock && attempt + 1 < max_retries {
                            let delay_ms = mysql_deadlock_backoff_ms(attempt);
                            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                            continue;
                        }
                        return Err(InterfaceError::from(DbError::from(e)));
                    }
                },
                Err(e) => {
                    if let Err(re) = tx.rollback().await.map_err(DbError::from) {
                        return Err(InterfaceError::from(re));
                    }
                    let is_deadlock = matches!(
                        &e,
                        crate::DbError::SqlError(msg) | crate::DbError::DatabaseError(msg)
                        if is_mysql_deadlock(msg)
                    );
                    if is_deadlock && attempt + 1 < max_retries {
                        let delay_ms = mysql_deadlock_backoff_ms(attempt);
                        tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                        continue;
                    }
                    return Err(InterfaceError::from(e));
                }
            }
        }
        Err(InterfaceError::from(DbError::DatabaseError(
            "too much contention: too many attempts".to_owned(),
        )))
    }

    async fn retrieve(&self, uid: &str) -> InterfaceResult<Option<ObjectWithMetadata>> {
        Ok(retrieve_(uid, &self.pool).await?)
    }

    async fn retrieve_state(&self, uid: &str) -> InterfaceResult<Option<(State, Attributes)>> {
        let mut conn = self.pool.get_conn().await.map_err(DbError::from)?;
        let row_opt: Option<mysql_async::Row> = conn
            .exec_first(mysql_query("select-object-state")?, (uid,))
            .await
            .map_err(DbError::from)?;
        if let Some(row) = row_opt {
            let state_str: String = row
                .get(0)
                .ok_or_else(|| InterfaceError::Db("missing state".to_owned()))?;
            let state = State::try_from(state_str.as_str())
                .map_err(|e| InterfaceError::Db(format!("invalid state: {e}")))?;
            let attrs_json: Value = row
                .get(1)
                .ok_or_else(|| InterfaceError::Db("missing attributes".to_owned()))?;
            let attrs: Attributes = serde_json::from_value(attrs_json)
                .map_err(|e| InterfaceError::Db(format!("invalid attributes: {e}")))?;
            Ok(Some((state, attrs)))
        } else {
            Ok(None)
        }
    }

    async fn retrieve_tags(&self, uid: &str) -> InterfaceResult<HashSet<String>> {
        Ok(retrieve_tags_(uid, &self.pool).await?)
    }

    async fn update_object(
        &self,
        uid: &str,
        object: &Object,
        attributes: &Attributes,
        tags: Option<&HashSet<String>>,
    ) -> InterfaceResult<()> {
        async fn transact(
            tx: &mut Transaction<'_>,
            uid: &str,
            object: &Object,
            attributes: &Attributes,
            tags: Option<&HashSet<String>>,
        ) -> DbResult<()> {
            update_object_(uid, object, attributes, tags, None, tx).await
        }
        let max_retries = MYSQL_DEADLOCK_MAX_RETRIES;
        for attempt in 0..max_retries {
            let mut conn = self.get_configured_conn().await?;
            let mut tx = conn
                .start_transaction(mysql_async::TxOpts::default())
                .await
                .map_err(DbError::from)?;
            match transact(&mut tx, uid, object, attributes, tags).await {
                Ok(()) => match tx.commit().await {
                    Ok(()) => return Ok(()),
                    Err(e) => {
                        let msg = e.to_string();
                        let is_deadlock = is_mysql_deadlock(&msg);
                        if is_deadlock && attempt + 1 < max_retries {
                            let delay_ms = mysql_deadlock_backoff_ms(attempt);
                            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                            continue;
                        }
                        return Err(InterfaceError::from(DbError::from(e)));
                    }
                },
                Err(e) => {
                    if let Err(re) = tx.rollback().await.map_err(DbError::from) {
                        return Err(InterfaceError::from(re));
                    }
                    let is_deadlock = matches!(
                        &e,
                        crate::DbError::SqlError(msg) | crate::DbError::DatabaseError(msg)
                        if is_mysql_deadlock(msg)
                    );
                    if is_deadlock && attempt + 1 < max_retries {
                        let delay_ms = mysql_deadlock_backoff_ms(attempt);
                        tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                        continue;
                    }
                    return Err(InterfaceError::from(e));
                }
            }
        }
        Err(InterfaceError::from(DbError::DatabaseError(
            "too much contention: too many attempts".to_owned(),
        )))
    }

    async fn update_state(&self, uid: &str, state: State) -> InterfaceResult<()> {
        self.update_state_retrying(uid, state, false).await
    }

    async fn update_state_allow_downgrade(&self, uid: &str, state: State) -> InterfaceResult<()> {
        self.update_state_retrying(uid, state, true).await
    }

    async fn delete(&self, uid: &str) -> InterfaceResult<()> {
        async fn transact(tx: &mut Transaction<'_>, uid: &str) -> DbResult<()> {
            delete_(uid, tx).await
        }
        let max_retries = MYSQL_DEADLOCK_MAX_RETRIES;
        for attempt in 0..max_retries {
            let mut conn = self.get_configured_conn().await?;
            let mut tx = conn
                .start_transaction(mysql_async::TxOpts::default())
                .await
                .map_err(DbError::from)?;
            match transact(&mut tx, uid).await {
                Ok(()) => match tx.commit().await {
                    Ok(()) => return Ok(()),
                    Err(e) => {
                        let msg = e.to_string();
                        let is_deadlock = is_mysql_deadlock(&msg);
                        if is_deadlock && attempt + 1 < max_retries {
                            let delay_ms = mysql_deadlock_backoff_ms(attempt);
                            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                            continue;
                        }
                        return Err(InterfaceError::from(DbError::from(e)));
                    }
                },
                Err(e) => {
                    if let Err(re) = tx.rollback().await.map_err(DbError::from) {
                        return Err(InterfaceError::from(re));
                    }
                    let is_deadlock = matches!(
                        &e,
                        crate::DbError::SqlError(msg) | crate::DbError::DatabaseError(msg)
                        if is_mysql_deadlock(msg)
                    );
                    if is_deadlock && attempt + 1 < max_retries {
                        let delay_ms = mysql_deadlock_backoff_ms(attempt);
                        tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                        continue;
                    }
                    return Err(InterfaceError::from(e));
                }
            }
        }
        Err(InterfaceError::from(DbError::DatabaseError(
            "too much contention: too many attempts".to_owned(),
        )))
    }

    async fn atomic(
        &self,
        user: &UserId,
        operations: &[AtomicOperation],
    ) -> InterfaceResult<Vec<String>> {
        async fn transact(
            tx: &mut Transaction<'_>,
            user: &str,
            operations: &[AtomicOperation],
        ) -> DbResult<Vec<String>> {
            atomic_(user, operations, tx).await
        }
        let max_retries = MYSQL_DEADLOCK_MAX_RETRIES;
        for attempt in 0..max_retries {
            let mut conn = self.get_configured_conn().await?;
            let mut tx = conn
                .start_transaction(mysql_async::TxOpts::default())
                .await
                .map_err(DbError::from)?;
            match transact(&mut tx, user, operations).await {
                Ok(v) => match tx.commit().await {
                    Ok(()) => return Ok(v),
                    Err(e) => {
                        let msg = e.to_string();
                        let is_deadlock = is_mysql_deadlock(&msg);
                        if is_deadlock && attempt + 1 < max_retries {
                            let delay_ms = mysql_deadlock_backoff_ms(attempt);
                            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                            continue;
                        }
                        return Err(InterfaceError::from(DbError::from(e)));
                    }
                },
                Err(e) => {
                    if let Err(re) = tx.rollback().await.map_err(DbError::from) {
                        return Err(InterfaceError::from(re));
                    }
                    let is_deadlock = matches!(
                        &e,
                        crate::DbError::SqlError(msg) | crate::DbError::DatabaseError(msg)
                        if is_mysql_deadlock(msg)
                    );
                    if is_deadlock && attempt + 1 < max_retries {
                        let delay_ms = mysql_deadlock_backoff_ms(attempt);
                        tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                        continue;
                    }
                    return Err(InterfaceError::from(e));
                }
            }
        }
        Err(InterfaceError::from(DbError::DatabaseError(
            "too much contention: too many attempts".to_owned(),
        )))
    }

    async fn is_object_owned_by(&self, uid: &str, owner: &UserId) -> InterfaceResult<bool> {
        Ok(is_object_owned_by_(uid, owner, &self.pool).await?)
    }

    async fn get_parameter(&self, name: &'static str) -> InterfaceResult<Option<String>> {
        let mut conn = self.pool.get_conn().await.map_err(DbError::from)?;
        Ok(conn
            .exec_first(mysql_query("select-parameter")?, (name,))
            .await
            .map_err(DbError::from)?)
    }

    async fn set_parameter(&self, name: &'static str, value: &str) -> InterfaceResult<()> {
        Ok(DbParameters::set_parameter(self, name, value).await?)
    }

    async fn get_or_insert_parameter(
        &self,
        name: &'static str,
        value: &str,
    ) -> InterfaceResult<String> {
        let mut conn = self.pool.get_conn().await.map_err(DbError::from)?;
        conn.exec_drop(mysql_query("insert-parameter-if-absent")?, (name, value))
            .await
            .map_err(DbError::from)?;
        let stored: Option<String> = conn
            .exec_first(mysql_query("select-parameter")?, (name,))
            .await
            .map_err(DbError::from)?;
        Ok(stored.ok_or_else(|| DbError::DatabaseError(format!("parameter {name} not stored")))?)
    }

    async fn list_uids_for_tags(&self, tags: &HashSet<String>) -> InterfaceResult<HashSet<String>> {
        Ok(list_uids_for_tags_(tags, &self.pool).await?)
    }

    async fn find(
        &self,
        researched_attributes: Option<&Attributes>,
        state: Option<State>,
        user: &UserId,
        user_must_be_owner: bool,
        vendor_id: &str,
    ) -> InterfaceResult<Vec<(String, State, Attributes)>> {
        self.find_with_options(
            researched_attributes,
            state,
            user,
            user_must_be_owner,
            vendor_id,
            &FindOptions::default(),
        )
        .await
    }

    async fn find_with_options(
        &self,
        researched_attributes: Option<&Attributes>,
        state: Option<State>,
        user: &UserId,
        user_must_be_owner: bool,
        vendor_id: &str,
        options: &FindOptions,
    ) -> InterfaceResult<Vec<(String, State, Attributes)>> {
        let locate = query_from_attributes::<MySqlPlaceholder>(
            researched_attributes,
            state,
            user,
            user_must_be_owner,
            vendor_id,
            options,
        )?;
        trace!("find: {:?}", locate.sql);
        Ok(run_locate_query(locate, &self.pool).await?)
    }

    async fn find_wrapped_by(
        &self,
        wrapping_key_uid: &str,
        user: &UserId,
    ) -> InterfaceResult<Vec<(String, State, Attributes)>> {
        let user_s: &str = user;
        let sql = mysql_query("find-wrapped-by")?;
        let mut conn = self
            .pool
            .get_conn()
            .await
            .map_err(|e| InterfaceError::Db(format!("MySQL connection error: {e}")))?;
        let rows: Vec<(String, String, Value)> = conn
            .exec(sql, (user_s, user_s, user_s, wrapping_key_uid))
            .await
            .map_err(|e| InterfaceError::Db(format!("MySQL query error: {e}")))?;
        let mut out = Vec::with_capacity(rows.len());
        for (uid, state_str, attrs_val) in rows {
            let state = State::try_from(state_str.as_str())
                .map_err(|e| InterfaceError::Db(format!("invalid state: {e}")))?;
            let attrs: Attributes = serde_json::from_value(attrs_val)
                .map_err(|e| InterfaceError::Db(format!("invalid attributes: {e}")))?;
            out.push((uid, state, attrs));
        }
        Ok(out)
    }

    async fn find_all_wrapped_by(&self, wrapping_key_uid: &str) -> InterfaceResult<Vec<String>> {
        let sql = mysql_query("select-ids-wrapped-by")?;
        let mut conn = self
            .pool
            .get_conn()
            .await
            .map_err(|e| InterfaceError::Db(format!("MySQL connection error: {e}")))?;
        conn.exec(sql, (wrapping_key_uid,))
            .await
            .map_err(|e| InterfaceError::Db(format!("MySQL query error: {e}")))
    }

    async fn find_due_for_rotation(
        &self,
        now: time::OffsetDateTime,
    ) -> InterfaceResult<Vec<(String, String)>> {
        let sql = find_due_for_rotation_query::<MySqlPlaceholder>();
        let mut conn = self
            .pool
            .get_conn()
            .await
            .map_err(|e| InterfaceError::Db(format!("MySQL connection error: {e}")))?;
        let rows: Vec<(String, String, serde_json::Value)> = conn
            .exec(&sql, ())
            .await
            .map_err(|e| InterfaceError::Db(format!("MySQL query error: {e}")))?;
        Ok(filter_due_for_rotation(
            rows.into_iter().map(|(uid, owner, attrs_val)| {
                (
                    uid,
                    owner,
                    serde_json::from_value(attrs_val).unwrap_or_default(),
                )
            }),
            now,
        ))
    }

    async fn find_by_rotate_name(
        &self,
        name: &str,
        generation: Option<i32>,
        owner: &UserId,
    ) -> InterfaceResult<Vec<(String, Attributes)>> {
        let mut conn = self
            .pool
            .get_conn()
            .await
            .map_err(|e| InterfaceError::Db(format!("MySQL connection error: {e}")))?;
        let locate = find_by_rotate_name_query::<MySqlPlaceholder>(name, generation, owner);
        let params: Vec<mysql_async::Value> = locate
            .params
            .into_iter()
            .map(|p| match p {
                crate::stores::sql::locate_query::LocateParam::Text(s) => {
                    mysql_async::Value::Bytes(s.into_bytes())
                }
                crate::stores::sql::locate_query::LocateParam::I64(i) => mysql_async::Value::Int(i),
            })
            .collect();
        let rows: Vec<(String, serde_json::Value)> = conn
            .exec(locate.sql, params)
            .await
            .map_err(|e| InterfaceError::Db(format!("MySQL query error: {e}")))?;
        let mut results = Vec::with_capacity(rows.len());
        for (uid, attrs_val) in rows {
            let attrs: Attributes = serde_json::from_value(attrs_val).unwrap_or_default();
            results.push((uid, attrs));
        }
        Ok(results)
    }

    async fn find_all(
        &self,
        researched_attributes: Option<&Attributes>,
        state: Option<State>,
        vendor_id: &str,
    ) -> InterfaceResult<Vec<(String, State, Attributes)>> {
        self.find_all_with_options(
            researched_attributes,
            state,
            vendor_id,
            &FindOptions::default(),
        )
        .await
    }

    async fn find_all_with_options(
        &self,
        researched_attributes: Option<&Attributes>,
        state: Option<State>,
        vendor_id: &str,
        options: &FindOptions,
    ) -> InterfaceResult<Vec<(String, State, Attributes)>> {
        let locate = query_all_from_attributes::<MySqlPlaceholder>(
            researched_attributes,
            state,
            vendor_id,
            options,
        )?;
        trace!("find_all: {:?}", locate.sql);
        Ok(run_locate_query(locate, &self.pool).await?)
    }

    async fn count_all_non_destroyed(&self) -> InterfaceResult<u64> {
        let mut conn = self.pool.get_conn().await.map_err(DbError::from)?;
        let count: Option<u64> = conn
            .query_first(mysql_query("count-all-non-destroyed")?)
            .await
            .map_err(DbError::from)?;
        Ok(count.unwrap_or(0))
    }

    async fn reserve_gcm_invocations(
        &self,
        uid: &str,
        invocations: u64,
    ) -> InterfaceResult<Option<u64>> {
        if invocations > GCM_MAX_INVOCATIONS {
            return Ok(None);
        }
        for attempt in 0..MYSQL_DEADLOCK_MAX_RETRIES {
            let mut conn = self.get_configured_conn().await?;
            let mut tx = conn
                .start_transaction(mysql_async::TxOpts::default())
                .await
                .map_err(DbError::from)?;
            let outcome = match reserve_gcm_invocations_(uid, invocations, &mut tx).await {
                Ok(total) => tx.commit().await.map(|()| total).map_err(DbError::from),
                Err(e) => {
                    tx.rollback().await.map_err(DbError::from)?;
                    Err(e)
                }
            };
            match outcome {
                Ok(total) => return Ok(total),
                Err(DbError::SqlError(msg) | DbError::DatabaseError(msg))
                    if is_mysql_deadlock(&msg) && attempt + 1 < MYSQL_DEADLOCK_MAX_RETRIES =>
                {
                    tokio::time::sleep(Duration::from_millis(mysql_deadlock_backoff_ms(attempt)))
                        .await;
                }
                Err(e) => return Err(InterfaceError::from(e)),
            }
        }
        Err(InterfaceError::from(DbError::DatabaseError(
            "too much contention: too many attempts".to_owned(),
        )))
    }

    async fn delete_gcm_invocations(&self, uid: &str) -> InterfaceResult<()> {
        let mut conn = self.pool.get_conn().await.map_err(DbError::from)?;
        conn.exec_drop(mysql_query("delete-gcm-invocations")?, (uid,))
            .await
            .map_err(DbError::from)?;
        Ok(())
    }

    async fn reserve_derivation(
        &self,
        master_uid: &str,
        keyset_base: &str,
        label_digest: &str,
        length_bits: u32,
        counter: u32,
    ) -> InterfaceResult<bool> {
        let sql = mysql_query("reserve-derivation")?;
        for attempt in 0..MYSQL_DEADLOCK_MAX_RETRIES {
            let mut conn = self.get_configured_conn().await?;
            match conn
                .exec_drop(
                    sql,
                    (master_uid, label_digest, length_bits, counter, keyset_base),
                )
                .await
            {
                Ok(()) => return Ok(conn.affected_rows() == 1),
                // Galera: the other node certified the same row first; the retry sees it.
                Err(mysql_async::Error::Server(e))
                    if e.code == 1213 && attempt + 1 < MYSQL_DEADLOCK_MAX_RETRIES =>
                {
                    tokio::time::sleep(Duration::from_millis(mysql_deadlock_backoff_ms(attempt)))
                        .await;
                }
                Err(e) => return Err(InterfaceError::from(DbError::from(e))),
            }
        }
        Err(InterfaceError::from(DbError::DatabaseError(
            "too much contention: too many attempts".to_owned(),
        )))
    }

    async fn max_derivation_counter(
        &self,
        keyset_base: &str,
        label_digest: &str,
        length_bits: u32,
    ) -> InterfaceResult<Option<u32>> {
        let mut conn = self.pool.get_conn().await.map_err(DbError::from)?;
        let max: Option<Option<u32>> = conn
            .exec_first(
                mysql_query("max-derivation-counter")?,
                (keyset_base, label_digest, length_bits),
            )
            .await
            .map_err(DbError::from)?;
        Ok(max.flatten())
    }

    async fn count_non_destroyed_keys(&self) -> InterfaceResult<u64> {
        let mut conn = self.pool.get_conn().await.map_err(DbError::from)?;
        // Filters on the ObjectType attribute instead of parsing the full
        // object JSON.
        let count: Option<u64> = conn
            .query_first(mysql_query("count-non-destroyed-keys")?)
            .await
            .map_err(DbError::from)?;
        Ok(count.unwrap_or(0))
    }

    async fn key_inventory(&self) -> InterfaceResult<Vec<(KeyInventoryBucket, u64)>> {
        let mut conn = self.pool.get_conn().await.map_err(DbError::from)?;
        let rows: Vec<(String, Option<String>, Option<i64>, Option<String>, i64)> = conn
            .query(mysql_query("key-inventory")?)
            .await
            .map_err(DbError::from)?;
        Ok(rows
            .into_iter()
            .map(|(object_type, algorithm, key_length, state, count)| {
                key_inventory_row(object_type, algorithm, key_length, state, count)
            })
            .collect())
    }

    async fn key_deactivation_dates(&self) -> InterfaceResult<Vec<time::OffsetDateTime>> {
        let mut conn = self.pool.get_conn().await.map_err(DbError::from)?;
        let raw: Vec<String> = conn
            .query(mysql_query("key-deactivation-dates")?)
            .await
            .map_err(DbError::from)?;
        Ok(parse_deactivation_dates(raw))
    }
}

impl DbParameters for MySqlPool {
    async fn get_parameter(&self, name: &str) -> DbResult<Option<String>> {
        let mut conn = self.get_configured_conn().await?;
        if conn
            .query_first::<mysql_async::Row, _>(mysql_query("has-table-parameters")?)
            .await
            .map_err(DbError::from)?
            .is_none()
        {
            return Ok(None);
        }
        conn.exec_first(mysql_query("select-parameter")?, (name,))
            .await
            .map_err(DbError::from)
    }

    async fn set_parameter(&self, name: &str, value: &str) -> DbResult<()> {
        let mut conn = self.get_configured_conn().await?;
        if conn
            .query_first::<mysql_async::Row, _>(mysql_query("has-table-parameters")?)
            .await
            .map_err(DbError::from)?
            .is_none()
        {
            conn.query_drop(mysql_query("create-table-parameters")?)
                .await
                .map_err(DbError::from)?;
        }
        let sql = mysql_query("upsert-parameter")?;
        conn.exec_drop(sql, (name, value))
            .await
            .map_err(DbError::from)?;
        Ok(())
    }

    async fn delete_parameter(&self, name: &str) -> DbResult<()> {
        let mut conn = self.get_configured_conn().await?;
        let sql = mysql_query("delete-parameter")?;
        conn.exec_drop(sql, (name,)).await.map_err(DbError::from)?;
        Ok(())
    }
}

impl Migrate for MySqlPool {
    type MigrationLock = MySqlMigrationLock;

    const MIN_RECORDED_VERSION: Option<&'static str> = Some("5.0.0");
    // SQL databases stopped recording `db_version` on normal startup in 5.15.0 (#646).
    const UNVERSIONED_BASELINE: Option<&'static str> = Some("5.15.0");

    async fn has_data(&self) -> DbResult<bool> {
        let mut conn = self.pool.get_conn().await.map_err(DbError::from)?;
        if conn
            .query_first::<mysql_async::Row, _>(mysql_query("has-table-objects")?)
            .await
            .map_err(DbError::from)?
            .is_none()
        {
            return Ok(false);
        }
        Ok(conn
            .query_first::<mysql_async::Row, _>(mysql_query("has-objects")?)
            .await
            .map_err(DbError::from)?
            .is_some())
    }

    async fn acquire_migration_lock(&self) -> DbResult<Self::MigrationLock> {
        // Unpooled (same options, TLS included), so the pool slot is freed while the
        // session (and the row lock) lives on.
        let pooled = self.pool.get_conn().await.map_err(DbError::from)?;
        let mut conn = Conn::new(pooled.opts().clone())
            .await
            .map_err(DbError::from)?;
        drop(pooled);
        conn.query_drop(mysql_query("create-table-migration-lock")?)
            .await
            .map_err(DbError::from)?;
        let has_row = mysql_query("has-migration-lock-row")?;
        let insert_row = mysql_query("insert-migration-lock-row")?;
        let lock_row = mysql_query("select-migration-lock")?;
        wait_for_migration_lock(
            "MySQL table kms_migration_lock",
            MIGRATION_LOCK_TIMEOUT,
            async || {
                let attempt = async {
                    // Only insert when a plain read misses the row: `INSERT IGNORE` on a row
                    // another instance holds waits out `innodb_lock_wait_timeout`.
                    if conn
                        .query_first::<mysql_async::Row, _>(has_row)
                        .await?
                        .is_none()
                    {
                        conn.query_drop(insert_row).await?;
                    }
                    conn.query_drop("START TRANSACTION").await?;
                    conn.query_first::<mysql_async::Row, _>(lock_row).await
                }
                .await;
                match attempt {
                    Ok(row) => Ok(row.is_some()),
                    // ER_LOCK_NOWAIT (MySQL, Percona) or ER_LOCK_WAIT_TIMEOUT (MariaDB NOWAIT,
                    // or a first-start insert racing another instance): held elsewhere.
                    Err(mysql_async::Error::Server(e)) if matches!(e.code, 1205 | 3572) => {
                        conn.query_drop("ROLLBACK").await.map_err(DbError::from)?;
                        Ok(false)
                    }
                    Err(e) => Err(DbError::from(e)),
                }
            },
        )
        .await?;
        Ok(MySqlMigrationLock { _conn: conn })
    }

    async fn ensure_schema(&self, clear_database: bool) -> DbResult<()> {
        let queries = mysql_queries()?;
        // Bootstrap: create tables if they don't exist
        let mut conn = self.pool.get_conn().await.map_err(DbError::from)?;
        // object_attributes is derived from objects: a table of a development build without `seq`
        // is dropped here, recreated below and rebuilt by reconcile_attribute_index.
        let layout_sql = queries.get("object-attributes-layout").ok_or_else(|| {
            DbError::DatabaseError("Missing SQL query: object-attributes-layout".to_owned())
        })?;
        let layout: Option<(i64, i64)> =
            conn.query_first(layout_sql).await.map_err(DbError::from)?;
        if let Some((total, 0)) = layout
            && total > 0
        {
            let drop_sql = queries.get("drop-table-object_attributes").ok_or_else(|| {
                DbError::DatabaseError("Missing SQL query: drop-table-object_attributes".to_owned())
            })?;
            conn.query_drop(drop_sql).await.map_err(DbError::from)?;
        }
        for name in [
            "create-table-parameters",
            "create-table-objects",
            "create-table-read_access",
            "create-table-tags",
            "create-table-object_attributes",
            "create-table-crypto_officer_activations",
            "create-table-crls",
            "create-table-ui_session_revocations",
            "create-table-gcm_invocations",
            "create-table-derivation_reservations",
            "create-table-cluster-nodes",
            "create-table-event_subscriptions",
            "create-table-event_dead_letters",
            "create-table-event_expiry_warnings",
            "create-table-cron-locks",
            "create-table-cron-leases",
        ] {
            let sql = queries
                .get(name)
                .ok_or_else(|| DbError::DatabaseError(format!("Missing SQL query: {name}")))?;
            conn.query_drop(sql).await.map_err(DbError::from)?;
        }
        // Drop counters orphaned by an older KMS (downgrade then upgrade).
        let purge_sql = queries.get("purge-orphan-gcm-invocations").ok_or_else(|| {
            DbError::DatabaseError("Missing SQL query: purge-orphan-gcm-invocations".to_owned())
        })?;
        conn.query_drop(purge_sql).await.map_err(DbError::from)?;
        // Erase the sealed record of ceremony activations revoked by an older KMS.
        let tombstone_sql = queries
            .get("tombstone-revoked-crypto-officer-activations")
            .ok_or_else(|| {
                DbError::DatabaseError(
                    "Missing SQL query: tombstone-revoked-crypto-officer-activations".to_owned(),
                )
            })?;
        conn.query_drop(tombstone_sql)
            .await
            .map_err(DbError::from)?;

        // Add wrapping_key_id column if not present.
        // MySQL 8.0 does not support `ALTER TABLE ... ADD COLUMN IF NOT EXISTS`,
        // so we check with SHOW COLUMNS first.
        let has_col_sql = queries.get("has-column-wrapping-key-id").ok_or_else(|| {
            DbError::DatabaseError("Missing SQL query: has-column-wrapping-key-id".to_owned())
        })?;
        let rows: Vec<mysql_async::Row> = conn.query(has_col_sql).await.map_err(DbError::from)?;
        if rows.is_empty() {
            let add_col = queries.get("add-column-wrapping-key-id").ok_or_else(|| {
                DbError::DatabaseError("Missing SQL query: add-column-wrapping-key-id".to_owned())
            })?;
            ddl_if_missing(&mut conn, add_col).await?;
        }

        // Add the optimistic-locking `version` column if not present (same reason as above).
        let has_version_sql = queries.get("has-column-version").ok_or_else(|| {
            DbError::DatabaseError("Missing SQL query: has-column-version".to_owned())
        })?;
        let rows: Vec<mysql_async::Row> =
            conn.query(has_version_sql).await.map_err(DbError::from)?;
        if rows.is_empty() {
            let add_col = queries.get("add-column-version").ok_or_else(|| {
                DbError::DatabaseError("Missing SQL query: add-column-version".to_owned())
            })?;
            ddl_if_missing(&mut conn, add_col).await?;
        }

        // Add the authorization domain to legacy object tables.
        let has_domain_sql = queries.get("has-column-domain").ok_or_else(|| {
            DbError::DatabaseError("Missing SQL query: has-column-domain".to_owned())
        })?;
        let rows: Vec<mysql_async::Row> =
            conn.query(has_domain_sql).await.map_err(DbError::from)?;
        if rows.is_empty() {
            let add_col = queries.get("add-column-domain").ok_or_else(|| {
                DbError::DatabaseError("Missing SQL query: add-column-domain".to_owned())
            })?;
            ddl_if_missing(&mut conn, add_col).await?;
        }

        // Add activated_by column to crypto_officer_activations if not present.
        // MySQL 8.0 does not support ADD COLUMN IF NOT EXISTS.
        let has_co_col_sql = queries.get("has-column-co-activated-by").ok_or_else(|| {
            DbError::DatabaseError("Missing SQL query: has-column-co-activated-by".to_owned())
        })?;
        let co_col_rows: Vec<mysql_async::Row> =
            conn.query(has_co_col_sql).await.map_err(DbError::from)?;
        if co_col_rows.is_empty() {
            let add_co_col = queries.get("add-column-co-activated-by").ok_or_else(|| {
                DbError::DatabaseError("Missing SQL query: add-column-co-activated-by".to_owned())
            })?;
            ddl_if_missing(&mut conn, add_co_col).await?;
        }
        // Note: MySQL does not support partial (filtered) unique indexes.
        // Uniqueness of active activations per user is enforced at the application
        // layer in database_permissions.rs::activate_crypto_officer_ceremony, which
        // revokes any existing active record for the same user before inserting.

        // Ensure the read-path indexes exist. MySQL 8.0 has no
        // `CREATE INDEX IF NOT EXISTS`, so check information_schema first.
        let has_index_sql = queries
            .get("has-index")
            .ok_or_else(|| DbError::DatabaseError("Missing SQL query: has-index".to_owned()))?;
        for (table, index_name, create_name) in [
            ("objects", "idx_objects_owner", "create-index-objects-owner"),
            ("objects", "idx_objects_state", "create-index-objects-state"),
            (
                "read_access",
                "idx_read_access_userid",
                "create-index-read_access-userid",
            ),
            (
                "objects",
                "idx_objects_wrapping_key_id",
                "create-index-objects-wrapping-key-id",
            ),
            ("tags", "idx_tags_tag_id", "create-index-tags-tag-id"),
            (
                "object_attributes",
                "idx_object_attributes_name_value",
                "create-index-object_attributes-lookup",
            ),
            (
                "object_attributes",
                "idx_object_attributes_name_num",
                "create-index-object_attributes-range",
            ),
        ] {
            let existing: Vec<mysql_async::Row> = conn
                .exec(has_index_sql, (table, index_name))
                .await
                .map_err(DbError::from)?;
            if existing.is_empty() {
                let create_sql = queries.get(create_name).ok_or_else(|| {
                    DbError::DatabaseError(format!("Missing SQL query: {create_name}"))
                })?;
                ddl_if_missing(&mut conn, create_sql).await?;
            }
        }

        // Optional: clear database content for tests to ensure isolation
        if clear_database {
            for name in [
                "clean-table-objects",
                "clean-table-read_access",
                "clean-table-tags",
                "clean-table-object_attributes",
                "clean-table-crls",
                "clean-table-ui_session_revocations",
                "clean-table-gcm_invocations",
                "clean-table-derivation_reservations",
                "clean-table-event_subscriptions",
                "clean-table-event_dead_letters",
                "clean-table-event_expiry_warnings",
            ] {
                if let Some(sql) = queries.get(name) {
                    conn.query_drop(sql).await.map_err(DbError::from)?;
                }
            }
        }
        Ok(())
    }

    async fn apply_step(&self, step: MigrationStep) -> DbResult<()> {
        match step {
            MigrationStep::AttributesJsonb => Ok(()),
            MigrationStep::WrappingKeyIdBackfill => self.backfill_wrapping_key_id().await,
            MigrationStep::CertificateSerialTagBackfill => {
                self.backfill_certificate_serial_tags().await
            }
            MigrationStep::StoredStateSync => self.sync_stored_state().await,
        }
    }
}

#[async_trait(?Send)]
impl PermissionsStore for MySqlPool {
    async fn list_user_operations_granted(
        &self,
        user: &UserId,
    ) -> InterfaceResult<HashMap<String, (String, State, HashSet<KmipOperation>)>> {
        Ok(list_user_granted_access_rights_(user, &self.pool).await?)
    }

    async fn list_object_operations_granted(
        &self,
        uid: &str,
    ) -> InterfaceResult<HashMap<String, HashSet<KmipOperation>>> {
        Ok(list_accesses_(uid, &self.pool).await?)
    }

    async fn grant_operations(
        &self,
        uid: &str,
        user: &UserId,
        operations: HashSet<KmipOperation>,
    ) -> InterfaceResult<()> {
        Ok(insert_access_(uid, user, operations, &self.pool).await?)
    }

    async fn remove_operations(
        &self,
        uid: &str,
        user: &UserId,
        operations: HashSet<KmipOperation>,
    ) -> InterfaceResult<()> {
        Ok(remove_access_(uid, user, operations, &self.pool).await?)
    }

    async fn list_user_operations_on_object(
        &self,
        uid: &str,
        user: &UserId,
        no_inherited_access: bool,
    ) -> InterfaceResult<HashSet<KmipOperation>> {
        Ok(list_user_access_rights_on_object_(uid, user, no_inherited_access, &self.pool).await?)
    }

    async fn activate_crypto_officer_ceremony(
        &self,
        sealed_record: &str,
        activated_by: &str,
        revoked_by: &str,
    ) -> InterfaceResult<()> {
        let mut conn = self
            .pool
            .get_conn()
            .await
            .map_err(|e| InterfaceError::from(DbError::from(e)))?;
        let mut tx = conn
            .start_transaction(mysql_async::TxOpts::default())
            .await
            .map_err(|e| InterfaceError::from(DbError::from(e)))?;
        // Revoke only this user's prior active record.
        let revoke_sql = mysql_query("revoke-crypto-officer-activation")?;
        tx.exec_drop(revoke_sql, (revoked_by, activated_by))
            .await
            .map_err(|e| InterfaceError::from(DbError::from(e)))?;
        let insert_sql = mysql_query("insert-crypto-officer-activation")?;
        tx.exec_drop(insert_sql, (sealed_record, activated_by))
            .await
            .map_err(|e| InterfaceError::from(DbError::from(e)))?;
        tx.commit()
            .await
            .map_err(|e| InterfaceError::from(DbError::from(e)))?;
        Ok(())
    }

    async fn get_crypto_officer_activation_by(
        &self,
        user: &str,
    ) -> InterfaceResult<Option<String>> {
        let sql = mysql_query("select-active-crypto-officer-activation-by")?;
        let mut conn = self
            .pool
            .get_conn()
            .await
            .map_err(|e| InterfaceError::from(DbError::from(e)))?;
        let result: Option<String> = conn
            .exec_first(sql, (user,))
            .await
            .map_err(|e| InterfaceError::from(DbError::from(e)))?;
        Ok(result)
    }

    async fn is_any_crypto_officer_activated(&self) -> InterfaceResult<bool> {
        let sql = mysql_query("select-any-active-crypto-officer-activation")?;
        let mut conn = self
            .pool
            .get_conn()
            .await
            .map_err(|e| InterfaceError::from(DbError::from(e)))?;
        let count: Option<u64> = conn
            .exec_first(sql, ())
            .await
            .map_err(|e| InterfaceError::from(DbError::from(e)))?;
        let count = count.ok_or_else(|| {
            InterfaceError::Db("active crypto officer count query returned no rows".to_owned())
        })?;
        Ok(count > 0)
    }

    async fn revoke_crypto_officer_activation(
        &self,
        revoked_by: &str,
        activated_by: &str,
    ) -> InterfaceResult<()> {
        let sql = mysql_query("revoke-crypto-officer-activation")?;
        let mut conn = self
            .pool
            .get_conn()
            .await
            .map_err(|e| InterfaceError::from(DbError::from(e)))?;
        conn.exec_drop(sql, (revoked_by, activated_by))
            .await
            .map_err(|e| InterfaceError::from(DbError::from(e)))?;
        Ok(())
    }

    async fn upsert_crl(
        &self,
        issuer_id: &str,
        crl_der: &[u8],
        crl_number: u64,
        generated_at: &str,
        next_update: &str,
    ) -> InterfaceResult<bool> {
        let sql = mysql_query("upsert-crl")?;

        let crl_number_i = crl_number_to_sql(crl_number);
        for attempt in 0..MYSQL_DEADLOCK_MAX_RETRIES {
            let mut conn = self.get_configured_conn().await?;
            match conn
                .exec_drop(
                    sql,
                    (issuer_id, crl_der, crl_number_i, generated_at, next_update),
                )
                .await
            {
                // 1 inserted, 2 updated, 0 kept a stored CRL with a CRL Number ≥ this one.
                Ok(()) => return Ok(conn.affected_rows() > 0),
                // Galera: the other node certified the same row first; the retry re-evaluates
                // the condition against it instead of dropping a possibly higher CRL.
                Err(mysql_async::Error::Server(e))
                    if e.code == 1213 && attempt + 1 < MYSQL_DEADLOCK_MAX_RETRIES =>
                {
                    tokio::time::sleep(Duration::from_millis(mysql_deadlock_backoff_ms(attempt)))
                        .await;
                }
                Err(e) => return Err(InterfaceError::from(DbError::from(e))),
            }
        }
        Err(InterfaceError::from(DbError::DatabaseError(
            "too much contention: too many attempts".to_owned(),
        )))
    }

    async fn get_crl(&self, issuer_id: &str) -> InterfaceResult<Option<(Vec<u8>, String)>> {
        let sql = mysql_query("select-crl")?;
        let mut conn = self
            .pool
            .get_conn()
            .await
            .map_err(|e| InterfaceError::from(DbError::from(e)))?;
        let row_opt: Option<mysql_async::Row> = conn
            .exec_first(sql, (issuer_id,))
            .await
            .map_err(|e| InterfaceError::from(DbError::from(e)))?;
        Ok(row_opt.and_then(|mut row| {
            let der: Vec<u8> = row.take(0)?;
            let generated_at: String = row.take(1)?;
            Some((der, generated_at))
        }))
    }

    async fn list_crl_issuers(&self) -> InterfaceResult<Vec<(String, String)>> {
        let sql = mysql_query("list-crl-issuers")?;
        let mut conn = self
            .pool
            .get_conn()
            .await
            .map_err(|e| InterfaceError::from(DbError::from(e)))?;
        let rows: Vec<mysql_async::Row> = conn
            .exec(sql, ())
            .await
            .map_err(|e| InterfaceError::from(DbError::from(e)))?;
        Ok(rows
            .into_iter()
            .filter_map(|mut row| {
                let issuer_id: String = row.take(0)?;
                let next_update: String = row.take(1)?;
                Some((issuer_id, next_update))
            })
            .collect())
    }

    async fn get_max_crl_number(&self) -> InterfaceResult<Option<u64>> {
        let mut conn = self
            .pool
            .get_conn()
            .await
            .map_err(|e| InterfaceError::from(DbError::from(e)))?;
        let row_opt: Option<mysql_async::Row> = conn
            .exec_first(mysql_query("select-max-crl-number")?, ())
            .await
            .map_err(|e| InterfaceError::from(DbError::from(e)))?;
        // MAX() returns one row; the value is NULL when the table is empty.
        // `take::<Option<i64>>` handles NULL gracefully: row.take returns
        // Some(None) for NULL, Some(Some(v)) for an actual value, and None
        // when the column index is out of bounds.
        Ok(row_opt
            .and_then(|mut row| row.take::<Option<i64>, _>(0))
            .flatten()
            .map(crl_number_from_sql))
    }

    async fn revoke_ui_session(&self, sid: &str, expires_at: i64, now: i64) -> InterfaceResult<()> {
        let mut conn = self
            .pool
            .get_conn()
            .await
            .map_err(|e| InterfaceError::from(DbError::from(e)))?;
        conn.exec_drop(
            mysql_query("insert-ui-session-revocation")?,
            (sid, expires_at),
        )
        .await
        .map_err(|e| InterfaceError::from(DbError::from(e)))?;
        // Housekeeping only: a failed purge must not lose the revocation just written.
        if let Err(e) = conn
            .exec_drop(mysql_query("purge-ui-session-revocations")?, (now,))
            .await
        {
            warn!("Failed to purge expired UI session revocations: {e}");
        }
        Ok(())
    }

    async fn is_ui_session_revoked(&self, sid: &str) -> InterfaceResult<bool> {
        let mut conn = self
            .pool
            .get_conn()
            .await
            .map_err(|e| InterfaceError::from(DbError::from(e)))?;
        let row_opt: Option<mysql_async::Row> = conn
            .exec_first(mysql_query("select-ui-session-revocation")?, (sid,))
            .await
            .map_err(|e| InterfaceError::from(DbError::from(e)))?;
        Ok(row_opt.is_some())
    }

    async fn insert_event_subscription(&self, row: &EventSubscriptionRow) -> InterfaceResult<()> {
        let mut conn = self
            .pool
            .get_conn()
            .await
            .map_err(|e| InterfaceError::from(DbError::from(e)))?;
        conn.exec_drop(
            mysql_query("insert-event-subscription")?,
            (&row.id, &row.owner, &row.definition, row.created_at),
        )
        .await
        .map_err(|e| InterfaceError::from(DbError::from(e)))?;
        Ok(())
    }

    async fn list_event_subscriptions(&self) -> InterfaceResult<Vec<EventSubscriptionRow>> {
        let mut conn = self
            .pool
            .get_conn()
            .await
            .map_err(|e| InterfaceError::from(DbError::from(e)))?;
        let rows: Vec<(String, String, String, i64)> = conn
            .exec(mysql_query("list-event-subscriptions")?, ())
            .await
            .map_err(|e| InterfaceError::from(DbError::from(e)))?;
        Ok(rows
            .into_iter()
            .map(|(id, owner, definition, created_at)| EventSubscriptionRow {
                id,
                owner,
                definition,
                created_at,
            })
            .collect())
    }

    async fn delete_event_subscription(&self, id: &str) -> InterfaceResult<bool> {
        let mut conn = self
            .pool
            .get_conn()
            .await
            .map_err(|e| InterfaceError::from(DbError::from(e)))?;
        let mut tx = conn
            .start_transaction(mysql_async::TxOpts::default())
            .await
            .map_err(|e| InterfaceError::from(DbError::from(e)))?;
        tx.exec_drop(
            mysql_query("delete-event-dead-letters-of-subscription")?,
            (id,),
        )
        .await
        .map_err(|e| InterfaceError::from(DbError::from(e)))?;
        tx.exec_drop(mysql_query("delete-event-subscription")?, (id,))
            .await
            .map_err(|e| InterfaceError::from(DbError::from(e)))?;
        let deleted = tx.affected_rows() > 0;
        tx.commit()
            .await
            .map_err(|e| InterfaceError::from(DbError::from(e)))?;
        Ok(deleted)
    }

    async fn insert_event_dead_letter(
        &self,
        row: &EventDeadLetterRow,
        purge_before: i64,
    ) -> InterfaceResult<()> {
        let mut conn = self
            .pool
            .get_conn()
            .await
            .map_err(|e| InterfaceError::from(DbError::from(e)))?;
        conn.exec_drop(
            mysql_query("insert-event-dead-letter")?,
            (
                &row.id,
                &row.subscription_id,
                &row.event,
                row.attempts,
                &row.last_error,
                row.failed_at,
            ),
        )
        .await
        .map_err(|e| InterfaceError::from(DbError::from(e)))?;
        // Housekeeping only: a failed purge must not lose the dead letter just written.
        if let Err(e) = conn
            .exec_drop(mysql_query("purge-event-dead-letters")?, (purge_before,))
            .await
        {
            warn!("Failed to purge old event dead letters: {e}");
        }
        Ok(())
    }

    async fn list_event_dead_letters(
        &self,
        limit: i64,
    ) -> InterfaceResult<Vec<EventDeadLetterRow>> {
        let mut conn = self
            .pool
            .get_conn()
            .await
            .map_err(|e| InterfaceError::from(DbError::from(e)))?;
        let rows: Vec<(String, String, String, i64, String, i64)> = conn
            .exec(mysql_query("list-event-dead-letters")?, (limit,))
            .await
            .map_err(|e| InterfaceError::from(DbError::from(e)))?;
        Ok(rows
            .into_iter()
            .map(
                |(id, subscription_id, event, attempts, last_error, failed_at)| {
                    EventDeadLetterRow {
                        id,
                        subscription_id,
                        event,
                        attempts,
                        last_error,
                        failed_at,
                    }
                },
            )
            .collect())
    }

    async fn delete_event_dead_letter(&self, id: &str) -> InterfaceResult<bool> {
        let mut conn = self
            .pool
            .get_conn()
            .await
            .map_err(|e| InterfaceError::from(DbError::from(e)))?;
        conn.exec_drop(mysql_query("delete-event-dead-letter")?, (id,))
            .await
            .map_err(|e| InterfaceError::from(DbError::from(e)))?;
        Ok(conn.affected_rows() > 0)
    }

    async fn claim_expiry_warning(
        &self,
        uid: &str,
        threshold_days: i64,
        now: i64,
        purge_before: i64,
    ) -> InterfaceResult<bool> {
        let insert_sql = mysql_query("insert-event-expiry-warning")?;
        let update_sql = mysql_query("update-event-expiry-warning")?;
        let mut conn = self.get_configured_conn().await?;
        // Housekeeping only: a failed purge must not prevent the claim.
        if let Err(e) = conn
            .exec_drop(mysql_query("purge-event-expiry-warnings")?, (purge_before,))
            .await
        {
            warn!("Failed to purge old expiry warnings: {e}");
        }
        for attempt in 0..MYSQL_DEADLOCK_MAX_RETRIES {
            // `ON DUPLICATE KEY UPDATE` cannot tell "unchanged" from "inserted" when the URL sets
            // `client_found_rows`; the UPDATE's WHERE makes matched rows equal changed rows.
            let claimed = match conn.exec_drop(insert_sql, (uid, threshold_days, now)).await {
                Ok(()) if conn.affected_rows() == 1 => Ok(true),
                Ok(()) => conn
                    .exec_drop(update_sql, (threshold_days, now, uid, threshold_days))
                    .await
                    .map(|()| conn.affected_rows() == 1),
                Err(e) => Err(e),
            };
            match claimed {
                Ok(claimed) => return Ok(claimed),
                // Galera: the other node certified the same row first; the retry sees it.
                Err(mysql_async::Error::Server(e))
                    if e.code == 1213 && attempt + 1 < MYSQL_DEADLOCK_MAX_RETRIES =>
                {
                    tokio::time::sleep(Duration::from_millis(mysql_deadlock_backoff_ms(attempt)))
                        .await;
                }
                Err(e) => return Err(InterfaceError::from(DbError::from(e))),
            }
        }
        Err(InterfaceError::from(DbError::DatabaseError(
            "too much contention: too many attempts".to_owned(),
        )))
    }
}

/// Reindex one object in its own transaction, unless it was rewritten or deleted since its
/// stale row was read (the next start retries it).
async fn reindex_object(
    conn: &mut Conn,
    uid: &str,
    version: i64,
    entries: &std::collections::BTreeSet<IndexEntry>,
) -> DbResult<()> {
    let mut tx = conn
        .start_transaction(mysql_async::TxOpts::default())
        .await
        .map_err(DbError::from)?;
    let current: Option<i64> = tx
        .exec_first(mysql_query("select-object-version-for-update")?, (uid,))
        .await
        .map_err(DbError::from)?;
    if current == Some(version) {
        write_index_entries(&mut tx, uid, entries).await?;
    }
    tx.commit().await.map_err(DbError::from)?;
    Ok(())
}

/// Objects reindexed per query by the startup reconcile.
const ATTRIBUTE_INDEX_BATCH: i64 = 1000;

/// Replace the `object_attributes` rows of `uid` by those of `attributes` and record the version
/// of its (already written) `objects` row: call it after the object row is written, in the same
/// transaction.
async fn write_attribute_index(
    tx: &mut Transaction<'_>,
    uid: &str,
    attributes: &Attributes,
) -> DbResult<()> {
    write_index_entries(tx, uid, &index_entries(attributes)?).await
}

async fn write_index_entries(
    tx: &mut Transaction<'_>,
    uid: &str,
    entries: &std::collections::BTreeSet<IndexEntry>,
) -> DbResult<()> {
    delete_attribute_index(tx, uid).await?;
    // one round trip: `exec_batch` sends one statement per row outside MariaDB bulk mode
    let rows = serde_json::to_string(
        &entries
            .iter()
            .map(|e| JsonIndexRow {
                n: &e.name,
                i: e.inst,
                v: &e.value,
                x: e.num,
            })
            .collect::<Vec<_>>(),
    )?;
    tx.exec_drop(
        mysql_query("insert-object-attributes-json")?,
        (uid, rows, uid),
    )
    .await
    .map_err(DbError::from)?;
    Ok(())
}

/// One `object_attributes` row as read by `JSON_TABLE` in `insert-object-attributes-json`.
/// A `None` num leaves `$.x` absent, which `JSON_TABLE` reads as SQL NULL.
#[derive(serde::Serialize)]
struct JsonIndexRow<'a> {
    n: &'a str,
    i: i32,
    v: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    x: Option<i64>,
}

async fn delete_attribute_index(tx: &mut Transaction<'_>, uid: &str) -> DbResult<()> {
    tx.exec_drop(mysql_query("delete-object-attributes")?, (uid,))
        .await
        .map_err(DbError::from)?;
    Ok(())
}

pub(super) async fn create_(
    uid: Option<String>,
    owner: &str,
    object: &Object,
    attributes: &Attributes,
    tags: &HashSet<String>,
    domain: &str,
    tx: &mut Transaction<'_>,
) -> DbResult<String> {
    let object_json = serde_json::to_string(object).map_err(|e| {
        DbError::ConversionError(format!("failed serializing the object to JSON: {e}").into())
    })?;
    let attributes_json = serde_json::to_string(attributes).map_err(|e| {
        DbError::ConversionError(format!("failed serializing the attributes to JSON: {e}").into())
    })?;
    let uid = uid.unwrap_or_else(|| Uuid::new_v4().to_string());
    let wrapping_key_id = object.wrapping_key_uid();
    tx.exec_drop(
        mysql_query("insert-objects")?,
        (
            uid.clone(),
            object_json,
            attributes_json,
            attributes.state.unwrap_or(State::PreActive).to_string(),
            owner.to_owned(),
            wrapping_key_id,
            domain.to_owned(),
        ),
    )
    .await
    .map_err(DbError::from)?;
    for tag in tags {
        tx.exec_drop(mysql_query("insert-tags")?, (uid.clone(), tag.as_str()))
            .await
            .map_err(DbError::from)?;
    }
    write_attribute_index(tx, &uid, attributes).await?;
    trace!("Created in DB: {uid} / {owner}");
    Ok(uid)
}

pub(super) async fn retrieve_(uid: &str, pool: &Pool) -> DbResult<Option<ObjectWithMetadata>> {
    let mut conn = pool.get_conn().await.map_err(DbError::from)?;
    let row_opt: Option<mysql_async::Row> = conn
        .exec_first(mysql_query("select-object")?, (uid,))
        .await
        .map_err(DbError::from)?;
    row_opt.map(|r| my_sql_row_to_owm(&r)).transpose()
}

async fn retrieve_tags_(uid: &str, pool: &Pool) -> DbResult<HashSet<String>> {
    let mut conn = pool.get_conn().await.map_err(DbError::from)?;
    let rows: Vec<mysql_async::Row> = conn
        .exec(mysql_query("select-tags")?, (uid,))
        .await
        .map_err(DbError::from)?;
    let tags = rows
        .iter()
        .map(|r| r.get::<String, _>(0).unwrap_or_default())
        .collect::<HashSet<String>>();
    Ok(tags)
}

/// Update an object; when `expected_version` is set, only if the stored version matches,
/// else `DbError::Conflict`.
pub(super) async fn update_object_(
    uid: &str,
    object: &Object,
    attributes: &Attributes,
    tags: Option<&HashSet<String>>,
    expected_version: Option<u64>,
    tx: &mut Transaction<'_>,
) -> DbResult<()> {
    let object_json = serde_json::to_string(object).map_err(|e| {
        DbError::ConversionError(format!("failed serializing the object to JSON: {e}").into())
    })?;

    let attributes_json = serde_json::to_string(attributes).map_err(|e| {
        DbError::ConversionError(format!("failed serializing the attributes to JSON: {e}").into())
    })?;

    let wrapping_key_id = object.wrapping_key_uid();

    if let Some(version) = expected_version {
        tx.exec_drop(
            mysql_query("update-object-with-object-if-version")?,
            (object_json, attributes_json, wrapping_key_id, uid, version),
        )
        .await
        .map_err(DbError::from)?;
        // The version is bumped on every successful write, so 0 affected rows means
        // the stored version differs (or the object is gone).
        if tx.affected_rows() == 0 {
            return Err(DbError::Conflict(format!(
                "object {uid} was modified concurrently (expected version {version})"
            )));
        }
    } else {
        tx.exec_drop(
            mysql_query("update-object-with-object")?,
            (object_json, attributes_json, wrapping_key_id, uid),
        )
        .await
        .map_err(DbError::from)?;
    }

    // Insert the new tags if any
    if let Some(tags) = tags {
        // delete the existing tags
        tx.exec_drop(mysql_query("delete-tags")?, (uid,))
            .await
            .map_err(DbError::from)?;

        for tag in tags {
            tx.exec_drop(mysql_query("insert-tags")?, (uid, tag.as_str()))
                .await
                .map_err(DbError::from)?;
        }
    }
    write_attribute_index(tx, uid, attributes).await?;

    trace!("Updated in DB: {uid}");
    Ok(())
}

/// Same order as `kms_state_join` in `pgsql_object_state_events.sql`: the later lifecycle phase
/// wins, and a compromise is never forgotten.
fn join_state(stored: State, new: State) -> State {
    const fn phase(s: State) -> u8 {
        match s {
            State::PreActive => 1,
            State::Active => 2,
            State::Deactivated | State::Compromised => 3,
            State::Destroyed | State::Destroyed_Compromised => 4,
        }
    }
    const fn compromised(s: State) -> bool {
        matches!(s, State::Compromised | State::Destroyed_Compromised)
    }
    let compromised = compromised(stored) || compromised(new);
    match (phase(stored).max(phase(new)), compromised) {
        (4, true) => State::Destroyed_Compromised,
        (4, false) => State::Destroyed,
        (3, true) => State::Compromised,
        (3, false) => State::Deactivated,
        (2, _) => State::Active,
        _ => State::PreActive,
    }
}

/// Unconditional state write (batch UNDO); `update_state_` is the monotonic one.
pub(super) async fn force_state_(
    uid: &str,
    state: State,
    tx: &mut Transaction<'_>,
) -> DbResult<()> {
    tx.exec_drop(
        mysql_query("update-object-with-state")?,
        (state.to_string(), uid),
    )
    .await
    .map_err(DbError::from)?;
    trace!("Updated in DB: {uid}");
    Ok(())
}

/// Monotonic lifecycle write: the stored state is joined with `state` so a write planned on a
/// stale read never regresses it.
pub(super) async fn update_state_(
    uid: &str,
    state: State,
    tx: &mut Transaction<'_>,
) -> DbResult<()> {
    // the row lock makes a concurrent writer on another Galera node fail certification (1213)
    // and retry on the joined state
    let stored: Option<Option<String>> = tx
        .exec_first(mysql_query("select-object-state-for-update")?, (uid,))
        .await
        .map_err(DbError::from)?;
    let joined = match stored.flatten() {
        Some(s) => join_state(
            State::try_from(s.as_str()).context("failed converting the state")?,
            state,
        ),
        None => state,
    };
    force_state_(uid, joined, tx).await
}

impl MySqlPool {
    /// Retry loop of `update_state` and `update_state_allow_downgrade`.
    async fn update_state_retrying(
        &self,
        uid: &str,
        state: State,
        allow_downgrade: bool,
    ) -> InterfaceResult<()> {
        async fn transact(
            tx: &mut Transaction<'_>,
            uid: &str,
            state: State,
            allow_downgrade: bool,
        ) -> DbResult<()> {
            if allow_downgrade {
                force_state_(uid, state, tx).await
            } else {
                update_state_(uid, state, tx).await
            }
        }
        let max_retries = MYSQL_DEADLOCK_MAX_RETRIES;
        for attempt in 0..max_retries {
            let mut conn = self.get_configured_conn().await?;
            let mut tx = conn
                .start_transaction(mysql_async::TxOpts::default())
                .await
                .map_err(DbError::from)?;
            match transact(&mut tx, uid, state, allow_downgrade).await {
                Ok(()) => match tx.commit().await {
                    Ok(()) => return Ok(()),
                    Err(e) => {
                        let msg = e.to_string();
                        let is_deadlock = is_mysql_deadlock(&msg);
                        if is_deadlock && attempt + 1 < max_retries {
                            let delay_ms = mysql_deadlock_backoff_ms(attempt);
                            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                            continue;
                        }
                        return Err(InterfaceError::from(DbError::from(e)));
                    }
                },
                Err(e) => {
                    if let Err(re) = tx.rollback().await.map_err(DbError::from) {
                        return Err(InterfaceError::from(re));
                    }
                    let is_deadlock = matches!(
                        &e,
                        crate::DbError::SqlError(msg) | crate::DbError::DatabaseError(msg)
                        if is_mysql_deadlock(msg)
                    );
                    if is_deadlock && attempt + 1 < max_retries {
                        let delay_ms = mysql_deadlock_backoff_ms(attempt);
                        tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                        continue;
                    }
                    return Err(InterfaceError::from(e));
                }
            }
        }
        Err(InterfaceError::from(DbError::DatabaseError(
            "too much contention: too many attempts".to_owned(),
        )))
    }
}

/// Add `invocations` to the AES-GCM invocation count of `uid` under a row lock; `None` (nothing
/// added) when the new count would exceed the cap.
async fn reserve_gcm_invocations_(
    uid: &str,
    invocations: u64,
    tx: &mut Transaction<'_>,
) -> DbResult<Option<u64>> {
    // the row must exist to be locked
    tx.exec_drop(mysql_query("init-gcm-invocations")?, (uid,))
        .await
        .map_err(DbError::from)?;
    let current: i64 = tx
        .exec_first(mysql_query("select-gcm-invocations-for-update")?, (uid,))
        .await
        .map_err(DbError::from)?
        .unwrap_or_default();
    let total = current.cast_unsigned() + invocations;
    if total > GCM_MAX_INVOCATIONS {
        return Ok(None);
    }
    tx.exec_drop(mysql_query("update-gcm-invocations")?, (invocations, uid))
        .await
        .map_err(DbError::from)?;
    Ok(Some(total))
}

pub(super) async fn delete_(uid: &str, tx: &mut Transaction<'_>) -> DbResult<()> {
    tx.exec_drop(mysql_query("delete-object")?, (uid,))
        .await
        .map_err(DbError::from)?;

    tx.exec_drop(mysql_query("delete-tags")?, (uid,))
        .await
        .map_err(DbError::from)?;
    delete_attribute_index(tx, uid).await?;

    tx.exec_drop(mysql_query("delete-read-access-for-object")?, (uid,))
        .await
        .map_err(DbError::from)?;

    trace!("Deleted in DB: {uid}");
    Ok(())
}

pub(super) async fn upsert_(
    owner: &str,
    (uid, object, attributes, tags, state, domain): &(
        String,
        Object,
        Attributes,
        Option<HashSet<String>>,
        State,
        String,
    ),
    tx: &mut Transaction<'_>,
) -> DbResult<()> {
    let (uid, tags, state) = (uid.as_str(), tags.as_ref(), *state);
    let object_json = serde_json::to_string(object).map_err(|e| {
        DbError::ConversionError(format!("failed serializing the object to JSON: {e}").into())
    })?;
    let attributes_json = serde_json::to_string(attributes).map_err(|e| {
        DbError::ConversionError(format!("failed serializing the attributes to JSON: {e}").into())
    })?;
    let wrapping_key_id = object.wrapping_key_uid();

    // If the object already exists, ensure the caller owns it before overwriting.
    // SQLite and PostgreSQL enforce this via `WHERE objects.owner=$5` on ON CONFLICT DO UPDATE.
    // In MySQL, `ON DUPLICATE KEY UPDATE` cannot have a WHERE clause.
    let existing_owner_row: Option<mysql_async::Row> = tx
        .exec_first(mysql_query("select-object-for-update")?, (uid,))
        .await
        .map_err(DbError::from)?;
    if let Some(row) = existing_owner_row {
        let existing_owner: String = row.get(3).context("missing owner")?;
        if existing_owner != owner {
            return Err(DbError::Unauthorized(format!(
                "User '{owner}' does not own object '{uid}' and cannot overwrite it"
            )));
        }
        tx.exec_drop(
            mysql_query("replace-object-with-object")?,
            (&object_json, &attributes_json, wrapping_key_id, uid),
        )
        .await
        .map_err(DbError::from)?;
        tx.exec_drop(
            mysql_query("update-object-with-state")?,
            (state.to_string(), uid),
        )
        .await
        .map_err(DbError::from)?;
    } else {
        tx.exec_drop(
            mysql_query("insert-objects")?,
            (
                uid,
                object_json,
                attributes_json,
                state.to_string(),
                owner,
                wrapping_key_id,
                // Only a new row takes the domain; the update branch above keeps the stored one.
                domain.as_str(),
            ),
        )
        .await
        .map_err(DbError::from)?;
    }

    // Insert the new tags if present
    if let Some(tags) = tags {
        tx.exec_drop(mysql_query("delete-tags")?, (uid,))
            .await
            .map_err(DbError::from)?;
        for tag in tags {
            tx.exec_drop(mysql_query("insert-tags")?, (uid, tag.as_str()))
                .await
                .map_err(DbError::from)?;
        }
    }
    write_attribute_index(tx, uid, attributes).await?;

    trace!("Upserted in DB: {uid}");
    Ok(())
}

pub(super) async fn list_uids_for_tags_(
    tags: &HashSet<String>,
    pool: &Pool,
) -> DbResult<HashSet<String>> {
    let tags_params = tags.iter().map(|_| "?").collect::<Vec<_>>().join(", ");
    let raw_sql = mysql_query("select-uids-from-tags")?.replace("@TAGS", &tags_params);
    let mut conn = pool.get_conn().await.map_err(DbError::from)?;
    let mut params: Vec<mysql_async::Value> = Vec::with_capacity(tags.len() + 1);
    for tag in tags {
        params.push(mysql_async::Value::Bytes(tag.clone().into_bytes()));
    }
    params.push(mysql_async::Value::Int(i64::from(i16::try_from(
        tags.len(),
    )?)));
    let rows: Vec<mysql_async::Row> = conn.exec(raw_sql, params).await.map_err(DbError::from)?;
    let uids = rows
        .iter()
        .map(|r| r.get::<String, _>(0).unwrap_or_default())
        .collect::<HashSet<String>>();
    Ok(uids)
}

pub(super) async fn list_accesses_(
    uid: &str,
    pool: &Pool,
) -> DbResult<HashMap<String, HashSet<KmipOperation>>> {
    debug!("Uid = {}", uid);
    let mut conn = pool.get_conn().await.map_err(DbError::from)?;
    let rows: Vec<mysql_async::Row> = conn
        .exec(
            mysql_query("select-rows-read_access-with-object-id")?,
            (uid,),
        )
        .await
        .map_err(DbError::from)?;
    let mut ids: HashMap<String, HashSet<KmipOperation>> = HashMap::with_capacity(rows.len());
    for row in rows {
        let userid: String = row
            .get(0)
            .ok_or_else(|| DbError::ConversionError(String::from("missing userid").into()))?;
        let perms_val: Value = row
            .get(1)
            .ok_or_else(|| DbError::ConversionError(String::from("missing permissions").into()))?;
        let perms: HashSet<KmipOperation> = serde_json::from_value(perms_val).map_err(|e| {
            DbError::ConversionError(format!("failed deserializing operations: {e}").into())
        })?;
        ids.insert(userid, perms);
    }
    debug!("Listed {} rows", ids.len());
    Ok(ids)
}

pub(super) async fn list_user_granted_access_rights_(
    user: &str,
    pool: &Pool,
) -> DbResult<HashMap<String, (String, State, HashSet<KmipOperation>)>> {
    debug!("Owner = {}", user);
    let mut conn = pool.get_conn().await.map_err(DbError::from)?;
    let rows: Vec<mysql_async::Row> = conn
        .exec(mysql_query("select-objects-access-obtained")?, (user,))
        .await
        .map_err(DbError::from)?;
    let mut ids: HashMap<String, (String, State, HashSet<KmipOperation>)> =
        HashMap::with_capacity(rows.len());
    for row in rows {
        let uid: String = row
            .get(0)
            .ok_or_else(|| DbError::ConversionError(String::from("missing uid").into()))?;
        let owner: String = row
            .get(1)
            .ok_or_else(|| DbError::ConversionError(String::from("missing owner").into()))?;
        let state_str: String = row
            .get(2)
            .ok_or_else(|| DbError::ConversionError(String::from("missing state").into()))?;
        let state = State::try_from(state_str.as_str()).map_err(|e| {
            DbError::ConversionError(format!("failed converting the state: {e}").into())
        })?;
        let ops_val: Value = row
            .get(3)
            .ok_or_else(|| DbError::ConversionError(String::from("missing operations").into()))?;
        let ops: HashSet<KmipOperation> = serde_json::from_value(ops_val).map_err(|e| {
            DbError::ConversionError(format!("failed deserializing the operations: {e}").into())
        })?;
        merge_granted_operations(&mut ids, uid, owner, state, ops);
    }
    debug!("Listed {} rows", ids.len());
    Ok(ids)
}

pub(super) async fn list_user_access_rights_on_object_(
    uid: &str,
    userid: &str,
    no_inherited_access: bool,
    pool: &Pool,
) -> DbResult<HashSet<KmipOperation>> {
    let mut user_perms = perms(pool, uid, userid).await?;
    if no_inherited_access || userid == "*" {
        return Ok(user_perms);
    }
    user_perms.extend(perms(pool, uid, "*").await?);
    Ok(user_perms)
}

async fn perms(pool: &Pool, uid: &str, userid: &str) -> DbResult<HashSet<KmipOperation>> {
    let mut conn = pool.get_conn().await.map_err(DbError::from)?;
    let row_opt: Option<mysql_async::Row> = conn
        .exec_first(
            mysql_query("select-user-accesses-for-object")?,
            (uid, userid),
        )
        .await
        .map_err(DbError::from)?;
    if let Some(row) = row_opt {
        let perms_raw: Value = row
            .get(0)
            .ok_or_else(|| DbError::ConversionError(String::from("missing permissions").into()))?;
        serde_json::from_value(perms_raw).map_err(|e| {
            DbError::ConversionError(format!("failed deserializing the permissions: {e}").into())
        })
    } else {
        Ok(HashSet::new())
    }
}

pub(super) async fn insert_access_(
    uid: &str,
    userid: &str,
    operation_types: HashSet<KmipOperation>,
    pool: &Pool,
) -> DbResult<()> {
    let mut perms = list_user_access_rights_on_object_(uid, userid, false, pool).await?;
    if operation_types.is_subset(&perms) {
        return Ok(());
    }
    perms.extend(operation_types.iter().copied());
    let json = serde_json::to_string(&perms).map_err(|e| {
        DbError::ConversionError(format!("failed serializing the permissions to JSON: {e}").into())
    })?;
    let mut conn = pool.get_conn().await.map_err(DbError::from)?;
    conn.exec_drop(mysql_query("upsert-row-read_access")?, (uid, userid, json))
        .await
        .map_err(DbError::from)?;
    trace!("Insert read access right in DB: {uid} / {userid}");
    Ok(())
}

pub(super) async fn remove_access_(
    uid: &str,
    userid: &str,
    operation_types: HashSet<KmipOperation>,
    pool: &Pool,
) -> DbResult<()> {
    let perms = list_user_access_rights_on_object_(uid, userid, true, pool)
        .await?
        .difference(&operation_types)
        .copied()
        .collect::<HashSet<_>>();
    let mut conn = pool.get_conn().await.map_err(DbError::from)?;
    if perms.is_empty() {
        conn.exec_drop(mysql_query("delete-rows-read_access")?, (uid, userid))
            .await
            .map_err(DbError::from)?;
        return Ok(());
    }
    let json = serde_json::to_string(&perms).map_err(|e| {
        DbError::ConversionError(format!("failed serializing the permissions to JSON: {e}").into())
    })?;
    conn.exec_drop(
        mysql_query("update-rows-read_access-with-permission")?,
        (json, uid, userid),
    )
    .await
    .map_err(DbError::from)?;
    Ok(())
}

pub(super) async fn is_object_owned_by_(uid: &str, owner: &str, pool: &Pool) -> DbResult<bool> {
    let mut conn = pool.get_conn().await.map_err(DbError::from)?;
    let row_opt: Option<mysql_async::Row> = conn
        .exec_first(mysql_query("has-row-objects")?, (uid, owner))
        .await
        .map_err(DbError::from)?;
    Ok(row_opt.is_some())
}

/// Run a query built by the locate query builders and decode its
/// `(id, state, attributes)` rows.
async fn run_locate_query(
    locate: LocateQuery,
    pool: &Pool,
) -> DbResult<Vec<(String, State, Attributes)>> {
    let mut conn = pool.get_conn().await.map_err(DbError::from)?;
    let params: Vec<mysql_async::Value> = locate
        .params
        .into_iter()
        .map(|p| match p {
            LocateParam::Text(s) => mysql_async::Value::Bytes(s.into_bytes()),
            LocateParam::I64(i) => mysql_async::Value::Int(i),
        })
        .collect();
    let rows: Vec<mysql_async::Row> = conn.exec(locate.sql, params).await.map_err(DbError::from)?;
    to_qualified_uids(&rows)
}

/// Convert a list of rows into a list of qualified uids
fn to_qualified_uids(rows: &[mysql_async::Row]) -> DbResult<Vec<(String, State, Attributes)>> {
    let mut uids = Vec::with_capacity(rows.len());
    for row in rows {
        let raw = row
            .get::<Value, _>(2)
            .ok_or_else(|| DbError::ConversionError(String::from("missing attributes").into()))?;
        let attrs: Attributes = serde_json::from_value(raw).map_err(|e| {
            DbError::ConversionError(format!("failed deserializing attributes: {e}").into())
        })?;
        let uid: String = row
            .get::<String, _>(0)
            .ok_or_else(|| DbError::ConversionError(String::from("missing uid").into()))?;
        let state_str: String = row
            .get::<String, _>(1)
            .ok_or_else(|| DbError::ConversionError(String::from("missing state").into()))?;
        let state = State::try_from(state_str.as_str()).map_err(|e| {
            DbError::ConversionError(format!("failed converting the state: {e}").into())
        })?;
        uids.push((uid, state, attrs));
    }
    Ok(uids)
}

pub(super) async fn atomic_(
    owner: &str,
    operations: &[AtomicOperation],
    tx: &mut Transaction<'_>,
) -> DbResult<Vec<String>> {
    let mut uids = Vec::with_capacity(operations.len());
    for operation in operations {
        match operation {
            AtomicOperation::Create((uid, _owner_field, object, attributes, tags, domain)) => {
                if let Err(e) = create_(
                    Some(uid.clone()),
                    owner,
                    object,
                    attributes,
                    tags,
                    domain,
                    tx,
                )
                .await
                {
                    // Keep the typed reason so callers still see `ObjectAlreadyExists`.
                    if matches!(
                        e,
                        DbError::Kmip21Error(ErrorReason::Object_Already_Exists, _)
                    ) {
                        return Err(e);
                    }
                    db_bail!("creation of object {uid} failed: {e}");
                }
                uids.push(uid.clone());
            }
            AtomicOperation::UpdateObject((uid, object, attributes, tags)) => {
                if let Err(e) =
                    update_object_(uid, object, attributes, tags.as_ref(), None, tx).await
                {
                    db_bail!("update of object {uid} failed: {e}");
                }
                uids.push(uid.clone());
            }
            AtomicOperation::CompareAndSwapObject {
                uid,
                expected_version,
                object,
                attributes,
                tags,
            } => {
                // The row lock taken here holds until the update below commits.
                let row: Option<mysql_async::Row> = tx
                    .exec_first(mysql_query("select-object-for-update")?, (uid,))
                    .await
                    .map_err(DbError::from)?;
                let Some(row) = row else {
                    return Err(DbError::Conflict(uid.clone()));
                };
                let existing_owner: String = row.get(3).context("missing owner")?;
                let existing_state: String = row.get(4).context("missing state")?;
                let existing_version: u64 = row.get(5).context("missing version")?;
                // Same outcome as PostgreSQL/SQLite, where any mismatch matches no row.
                if existing_owner != owner
                    || existing_state == State::Destroyed.to_string()
                    || existing_state == State::Destroyed_Compromised.to_string()
                    || existing_version != *expected_version
                {
                    return Err(DbError::Conflict(uid.clone()));
                }
                if let Err(e) =
                    update_object_(uid, object, attributes, tags.as_ref(), None, tx).await
                {
                    db_bail!("compare-and-swap update of object {uid} failed: {e}");
                }
                uids.push(uid.clone());
            }
            AtomicOperation::UpdateObjectIfVersion((
                uid,
                object,
                attributes,
                tags,
                expected_version,
            )) => {
                match update_object_(
                    uid,
                    object,
                    attributes,
                    tags.as_ref(),
                    Some(*expected_version),
                    tx,
                )
                .await
                {
                    Ok(()) => {}
                    // Keep the typed conflict so callers can retry.
                    Err(e @ DbError::Conflict(_)) => return Err(e),
                    Err(e) => db_bail!("update of object {uid} failed: {e}"),
                }
                uids.push(uid.clone());
            }
            AtomicOperation::UpdateState((uid, state)) => {
                if let Err(e) = update_state_(uid, *state, tx).await {
                    db_bail!("update of the state of object {uid} failed: {e}");
                }
                uids.push(uid.clone());
            }
            AtomicOperation::ResetState((uid, state)) => {
                if let Err(e) = force_state_(uid, *state, tx).await {
                    db_bail!("reset of the state of object {uid} failed: {e}");
                }
                uids.push(uid.clone());
            }
            AtomicOperation::Upsert(upsert) => {
                upsert_(owner, upsert, tx).await?;
                uids.push(upsert.0.clone());
            }
            AtomicOperation::Delete(uid) => {
                if let Err(e) = delete_(uid, tx).await {
                    db_bail!("deletion of object {uid} failed: {e}");
                }
                uids.push(uid.clone());
            }
        }
    }
    Ok(uids)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Galera reports a certification conflict at COMMIT as 1180 / handler error 149 (nightly
    /// `db:galera`, Percona `XtraDB` Cluster): the transaction must be retried, not failed.
    #[test]
    fn is_mysql_deadlock_matches_innodb_and_galera_conflicts() {
        let commit_conflict = mysql_async::Error::Server(mysql_async::ServerError {
            code: 1180,
            state: "HY000".to_owned(),
            message: "Got error 149 - 'Lock deadlock; Retry transaction' during COMMIT".to_owned(),
        });
        for retryable in [
            "ERROR 1213 (40001): Deadlock found when trying to get lock; try restarting transaction"
                .to_owned(),
            "ERROR 1213 (40001): WSREP detected deadlock/conflict and aborted the transaction. \
             Try restarting the transaction"
                .to_owned(),
            commit_conflict.to_string(),
            DbError::from(commit_conflict).to_string(),
        ] {
            assert!(is_mysql_deadlock(&retryable), "{retryable}");
        }
        for fatal in [
            "",
            "ERROR 1062 (23000): Duplicate entry 'a' for key 'objects.PRIMARY'",
            "ERROR 1180 (HY000): Got error 28 - 'No space left on device' during COMMIT",
        ] {
            assert!(!is_mysql_deadlock(fatal), "{fatal}");
        }
    }

    #[test]
    fn verify_ssl_opts_pins_the_configured_ca() {
        let opts = verify_ssl_opts(Some("/etc/kms/mysql-ca.pem"));
        assert!(opts.disable_built_in_roots());
        assert_eq!(opts.root_certs().len(), 1);
    }

    #[test]
    fn verify_ssl_opts_without_ca_keeps_system_roots() {
        let opts = verify_ssl_opts(None);
        assert!(!opts.disable_built_in_roots());
        assert_eq!(opts.root_certs(), []);
    }

    /// `RELEASE_LOCK` returns NULL when the named lock no longer exists. That used to panic in the
    /// row conversion (killing the cron thread); it must be reported as an error.
    // docker run --name mysql --env MYSQL_DATABASE=kms --env MYSQL_USER=kms --env MYSQL_PASSWORD=kms --env MYSQL_ROOT_PASSWORD=cosmian -p 3306:3306 -d mysql:8.0.42
    #[ignore = "Requires a running MySQL or MariaDB instance"]
    #[tokio::test]
    async fn test_db_mysql_release_of_vanished_cron_lock_is_an_error() {
        let url = option_env!("KMS_MYSQL_URL").unwrap_or("mysql://kms:kms@localhost:3306/kms");
        let pool = MySqlPool::instantiate(url, false, None)
            .await
            .expect("instantiate MySQL pool");
        let queries = mysql_queries().expect("MySQL queries");
        let name = format!("vanished-{}", Uuid::new_v4());

        let mut conn = pool.lock_pool.get_conn().await.expect("lock connection");
        let held: Option<Option<i64>> = match conn
            .exec_first(queries["try-cron-lock"].as_str(), (name.as_str(),))
            .await
        {
            Ok(held) => held,
            // Percona XtraDB Cluster refuses GET_LOCK: there is no lock to vanish.
            Err(mysql_async::Error::Server(e)) if matches!(e.code, 1105 | 1235) => return,
            Err(e) => panic!("take lock: {e}"),
        };
        assert_eq!(held.flatten(), Some(1));
        // Drop the lock behind the guard's back: the later RELEASE_LOCK then answers NULL.
        let dropped: Option<Option<i64>> = conn
            .exec_first(queries["release-cron-lock"].as_str(), (name.as_str(),))
            .await
            .expect("drop lock");
        assert_eq!(dropped.flatten(), Some(1));

        let guard: Box<dyn ClusterLockGuard> = Box::new(MySqlCronLock {
            conn,
            lock_name: name,
        });
        guard
            .release()
            .await
            .expect_err("releasing a vanished lock must be an error, not a panic");
    }

    /// A table created by a development build without `seq` is rebuilt at the next start and
    /// its objects are reindexed.
    #[ignore = "Requires a running MySQL or MariaDB instance"]
    #[tokio::test]
    async fn test_db_mysql_object_attributes_layout_rebuilt() -> DbResult<()> {
        use cosmian_kmip::kmip_2_1::{
            extra::tagging::VENDOR_ID_COSMIAN, kmip_attributes::Attributes,
            kmip_objects::ObjectType, kmip_types::CryptographicAlgorithm,
            requests::create_symmetric_key_kmip_object,
        };

        let url = option_env!("KMS_MYSQL_URL").unwrap_or("mysql://kms:kms@localhost:3306/kms");
        let pool = MySqlPool::instantiate(url, true, None).await?;
        let attributes = Attributes {
            cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
            object_type: Some(ObjectType::SymmetricKey),
            ..Attributes::default()
        };
        let object = create_symmetric_key_kmip_object(VENDOR_ID_COSMIAN, &[0_u8; 32], &attributes)?;
        let uid = pool
            .create(
                None,
                &UserId::from("owner"),
                &object,
                object.attributes()?,
                &HashSet::new(),
                "",
            )
            .await?;
        let mut conn = pool.pool.get_conn().await.map_err(DbError::from)?;
        for ddl in [
            "DROP TABLE object_attributes",
            "CREATE TABLE object_attributes (id VARCHAR(128) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL, name VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL, inst INT NOT NULL, value VARCHAR(191) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL, num BIGINT, PRIMARY KEY (id, name, inst, value))",
            "CREATE INDEX idx_object_attributes_name_value ON object_attributes (name, value, id)",
            "CREATE INDEX idx_object_attributes_name_num ON object_attributes (name, num, id)",
        ] {
            conn.query_drop(ddl).await.map_err(DbError::from)?;
        }
        drop(conn);
        drop(pool);

        let pool = MySqlPool::instantiate(url, false, None).await?;
        let mut conn = pool.pool.get_conn().await.map_err(DbError::from)?;
        let layout_sql = mysql_queries()?
            .get("object-attributes-layout")
            .ok_or_else(|| DbError::DatabaseError("Missing SQL query".to_owned()))?;
        let layout: Option<(i64, i64)> =
            conn.query_first(layout_sql).await.map_err(DbError::from)?;
        crate::db_ensure!(
            matches!(layout, Some((_, 1))),
            "object_attributes not rebuilt: {layout:?}"
        );
        let versions: Option<i64> = conn
            .exec_first(
                "SELECT COUNT(*) FROM object_attributes WHERE id = ? AND name = '_version'",
                (&uid,),
            )
            .await
            .map_err(DbError::from)?;
        crate::db_ensure!(
            versions == Some(1),
            "object '{uid}' not reindexed after the rebuild"
        );
        Ok(())
    }

    /// First holder gets the lock, a second one is refused, and it is free again once released
    /// (`GET_LOCK` on MySQL/MariaDB, the `kms_cron_locks` row lock on Galera).
    #[ignore = "Requires a running MySQL or MariaDB instance"]
    #[tokio::test]
    async fn test_db_mysql_cron_lock_excludes_second_holder() {
        let url = option_env!("KMS_MYSQL_URL").unwrap_or("mysql://kms:kms@localhost:3306/kms");
        let pool = MySqlPool::instantiate(url, false, None)
            .await
            .expect("instantiate MySQL pool");
        let name = format!("exclusive-{}", Uuid::new_v4());

        let first = pool
            .try_acquire_cron_lock(&name)
            .await
            .expect("first acquire")
            .expect("first holder gets the lock");
        assert!(
            pool.try_acquire_cron_lock(&name)
                .await
                .expect("second acquire")
                .is_none(),
            "a second holder must be refused"
        );
        first.release().await.expect("release");
        pool.try_acquire_cron_lock(&name)
            .await
            .expect("third acquire")
            .expect("the lock is free after release")
            .release()
            .await
            .expect("release");
    }

    /// HSM login locks must not expire while a blocking PKCS#11 login is still running.
    #[ignore = "Requires a running MySQL or MariaDB instance"]
    #[tokio::test]
    async fn test_db_mysql_hsm_login_lock_does_not_expire() {
        let url = option_env!("KMS_MYSQL_URL").unwrap_or("mysql://kms:kms@localhost:3306/kms");
        let pool = MySqlPool::instantiate(url, false, None)
            .await
            .expect("instantiate MySQL pool");
        let name = format!("hsm-pin-login-test-{}", Uuid::new_v4());
        let guard = pool
            .try_acquire_hsm_login_lock(&name)
            .await
            .expect("acquire HSM login lock")
            .expect("HSM login lock is available");
        let mut conn = pool.lock_pool.get_conn().await.expect("lock connection");
        let expiry_year: Option<i32> = conn
            .exec_first(
                "SELECT YEAR(expires_at) FROM kms_cron_leases WHERE name = ?",
                (&name,),
            )
            .await
            .expect("read HSM login lock expiry");
        assert_eq!(
            expiry_year,
            Some(9999),
            "an HSM login lock must remain held until explicitly released"
        );
        drop(conn);
        guard.release().await.expect("release HSM login lock");
    }

    // ---- Live TLS tests: `mysql-mtls` from docker-compose.yml (`--require-secure-transport`,
    // server certificate CN=mysql without SAN) ----

    fn mtls_mysql_url() -> &'static str {
        option_env!("KMS_MYSQL_MTLS_URL").unwrap_or("mysql://kms:kms@127.0.0.1:3309/kms")
    }

    fn test_cert(relative: &str) -> String {
        format!(
            "{}/../../test_data/certificates/{relative}",
            env!("CARGO_MANIFEST_DIR")
        )
    }

    /// The mTLS server URL with `params` appended as query pairs.
    fn mysql_tls_url(params: &[(&str, &str)]) -> DbResult<String> {
        let mut url = Url::parse(mtls_mysql_url()).map_err(|e| db_error!(e))?;
        url.query_pairs_mut().extend_pairs(params);
        Ok(url.into())
    }

    /// Opens a pool through `MySqlPool::instantiate` and reports the `Ssl_cipher` of the session
    /// (empty when the session is not encrypted).
    async fn mysql_session_cipher(url: &str) -> Result<String, String> {
        let pool = MySqlPool::instantiate(url, false, Some(1))
            .await
            .map_err(|e| e.to_string())?;
        let mut conn = pool.pool.get_conn().await.map_err(|e| e.to_string())?;
        let row: Option<(String, String)> = conn
            .query_first("SHOW SESSION STATUS LIKE 'Ssl_cipher'")
            .await
            .map_err(|e| e.to_string())?;
        Ok(row.map(|(_, cipher)| cipher).unwrap_or_default())
    }

    /// Each case is `(label, url, expected_message)`: `None` expects an encrypted session,
    /// `Some(fragment)` expects a refusal whose message contains `fragment`.
    async fn assert_mysql_tls_outcomes(cases: Vec<(&str, String, Option<&str>)>) -> DbResult<()> {
        let url = Url::parse(mtls_mysql_url()).map_err(|e| db_error!(e))?;
        let address = format!(
            "{}:{}",
            url.host_str().unwrap_or("127.0.0.1"),
            url.port().unwrap_or(3306)
        );
        // A server that is down must fail the test loudly, not count as a "refusal".
        tokio::net::TcpStream::connect(&address)
            .await
            .map_err(|e| {
                DbError::DatabaseError(format!("mysql-mtls is not reachable at {address}: {e}"))
            })?;

        let mut mismatches = Vec::new();
        for (label, url, expected) in cases {
            let outcome = mysql_session_cipher(&url).await;
            let as_expected = match (&outcome, expected) {
                (Ok(cipher), None) => !cipher.is_empty(),
                (Err(message), Some(fragment)) => message.contains(fragment),
                _ => false,
            };
            if !as_expected {
                mismatches.push(format!("{label}: expected {expected:?}, got {outcome:?}"));
            }
        }
        if mismatches.is_empty() {
            return Ok(());
        }
        Err(DbError::DatabaseError(mismatches.join("\n")))
    }

    type TlsCase = (&'static str, String, Option<&'static str>);

    /// Refusals that do not depend on the client's ability to present a certificate.
    fn server_refusal_cases() -> DbResult<Vec<TlsCase>> {
        Ok(vec![(
            "DISABLED vs a server requiring secure transport",
            mysql_tls_url(&[("ssl-mode", "DISABLED")])?,
            Some("insecure transport"),
        )])
    }

    /// ssl-mode matrix against a server that requires TLS. There is no `VERIFY_CA` + right CA
    /// success case: the test server certificate (CN=mysql, no SAN) cannot match the host the
    /// tests connect to, and verification includes the host name.
    #[cfg(feature = "non-fips")]
    #[ignore = "Requires the `mysql-mtls` docker-compose service (mise run test:db:mysql)"]
    #[tokio::test]
    async fn test_mysql_tls_sslmode_matrix() -> DbResult<()> {
        let wrong_ca = test_cert("chain/root/ca/certs/ca.cert.pem");
        let identity = test_cert("client_server/db/mysql-client.p12");
        let with_identity = |mode: &'static str, ca: Option<&str>| {
            let mut params = vec![
                ("ssl-mode", mode),
                ("ssl-client-identity", identity.as_str()),
                ("ssl-client-identity-password", "password"),
            ];
            if let Some(ca) = ca {
                params.push(("ssl-ca", ca));
            }
            mysql_tls_url(&params)
        };

        let mut cases = server_refusal_cases()?;
        cases.extend([
            (
                "REQUIRED + client certificate",
                with_identity("REQUIRED", None)?,
                None,
            ),
            (
                "VERIFY_CA + wrong CA",
                with_identity("VERIFY_CA", Some(&wrong_ca))?,
                Some("TLS error"),
            ),
            (
                "VERIFY_CA without ssl-ca: the test CA is not a system root",
                with_identity("VERIFY_CA", None)?,
                Some("TLS error"),
            ),
        ]);
        assert_mysql_tls_outcomes(cases).await
    }

    /// FIPS builds cannot load the PKCS#12 client identity, so a server that requires a client
    /// certificate is unreachable: the refusals must still be explicit.
    #[cfg(not(feature = "non-fips"))]
    #[ignore = "Requires the `mysql-mtls` docker-compose service (mise run test:db:mysql)"]
    #[tokio::test]
    async fn test_mysql_tls_sslmode_matrix() -> DbResult<()> {
        let identity = test_cert("client_server/db/mysql-client.p12");
        let mut cases = server_refusal_cases()?;
        cases.push((
            "REQUIRED + PKCS#12 client certificate",
            mysql_tls_url(&[
                ("ssl-mode", "REQUIRED"),
                ("ssl-client-identity", &identity),
                ("ssl-client-identity-password", "password"),
            ])?,
            Some("prohibited in FIPS mode"),
        ));
        assert_mysql_tls_outcomes(cases).await
    }

    #[test]
    fn join_state_is_a_monotonic_join() {
        use State::{
            Active, Compromised, Deactivated, Destroyed, Destroyed_Compromised, PreActive,
        };
        for (stored, new, want) in [
            (Active, PreActive, Active),
            (Deactivated, Active, Deactivated),
            (Destroyed, Deactivated, Destroyed),
            (Compromised, Destroyed, Destroyed_Compromised),
            (Destroyed, Compromised, Destroyed_Compromised),
            (PreActive, Active, Active),
            (Destroyed_Compromised, Active, Destroyed_Compromised),
        ] {
            assert_eq!(join_state(stored, new), want, "{stored:?} + {new:?}");
        }
        let all = [
            PreActive,
            Active,
            Deactivated,
            Compromised,
            Destroyed,
            Destroyed_Compromised,
        ];
        for a in all {
            for b in all {
                assert_eq!(join_state(a, b), join_state(b, a), "{a:?} / {b:?}");
            }
        }
    }

    #[test]
    fn client_identity_password_requires_identity() -> DbResult<()> {
        validate_client_identity_parameters(None, None)?;
        if validate_client_identity_parameters(None, Some("password")).is_ok() {
            return Err(DbError::DatabaseError(
                "A client-identity password without an identity must be rejected".to_owned(),
            ));
        }
        Ok(())
    }
}
