use std::collections::{HashMap, HashSet};

use async_trait::async_trait;
use cosmian_kmip::{
    kmip_0::kmip_types::State,
    kmip_2_1::{KmipOperation, kmip_attributes::Attributes, kmip_objects::Object},
};
use cosmian_kms_interfaces::{
    AtomicOperation, EventDeadLetterRow, EventSubscriptionRow, FindOptions, GCM_MAX_INVOCATIONS,
    InterfaceError, InterfaceResult, KeyInventoryBucket, ObjectWithMetadata, ObjectsStore,
    PermissionsStore, UserId,
};
use cosmian_logger::reexport::tracing;
use deadpool_postgres::{Config as PgConfig, GenericClient, ManagerConfig, Pool, RecyclingMethod};
use openssl::{
    ssl::{SslConnector, SslFiletype, SslMethod, SslVerifyMode},
    x509::{
        X509,
        store::{X509Store, X509StoreBuilder},
    },
};
use postgres_openssl::MakeTlsConnector;
use rawsql::Loader;
use tokio_postgres::types::{Json, ToSql};
use uuid::Uuid;

use crate::{
    core::{CRON_LOCK_CONNECTIONS, ClusterLockGuard, ClusterNode, StagedCreationConflict},
    db_error,
    error::{DbError, DbResult},
    migrate_block_cipher_mode_if_needed,
    stores::{
        attribute_index::{IndexEntry, index_entries},
        migrate::{
            DbParameters, MIGRATION_LOCK_TIMEOUT, Migrate, MigrationStep, STATE_SYNC_BATCH,
            certificate_serial_tag, is_last_state_sync_batch, synced_state_json,
            wait_for_migration_lock,
        },
        pgsql_queries,
        sql::{
            crl_number_from_sql, crl_number_to_sql,
            database::SqlDatabase,
            key_inventory_row,
            locate_query::{
                LocateParam, LocateQuery, PgSqlPlaceholder, filter_due_for_rotation,
                query_all_from_attributes, query_from_attributes,
            },
            merge_granted_operations, parse_deactivation_dates,
        },
    },
};

// Retry parameters for transient PostgreSQL errors (deadlocks, serialization,
// and connection failures during failover).
pub(crate) const PG_MAX_RETRIES: u32 = 6;

/// Bounds on getting a pooled connection: a database that accepts TCP but never answers
/// (frozen host, paused container) fails the request instead of blocking it forever.
/// A `Timeout` pool error is not transient, so `pg_retry!` returns it at once.
/// Known limit: a query already in flight when the database freezes still blocks; these
/// timeouts cover only connection acquisition and recycling.
const PG_POOL_TIMEOUTS: deadpool_postgres::Timeouts = deadpool_postgres::Timeouts {
    wait: Some(std::time::Duration::from_secs(30)),
    create: Some(std::time::Duration::from_secs(5)),
    recycle: Some(std::time::Duration::from_secs(1)),
};

pub(crate) fn pg_retry_backoff_ms(attempt: u32) -> u64 {
    let cap = attempt.min(PG_MAX_RETRIES);
    50_u64 * (1_u64 << cap)
}

fn decode_pg_ssl_file_query_value(value: &str) -> String {
    // Keep the common fast path allocation-free.
    if !value.as_bytes().iter().any(|b| *b == b'%' || *b == b'+') {
        return value.to_owned();
    }

    // Decode query value semantics (`%xx` and `+`) without reparsing the full URL.
    // This is required when PostgreSQL URLs are split manually (multi-host support),
    // otherwise OpenSSL receives encoded file paths like `%2Fhome%2F...`.
    let encoded = format!("v={value}");
    url::form_urlencoded::parse(encoded.as_bytes())
        .find_map(|(k, v)| (k == "v").then(|| v.into_owned()))
        .unwrap_or_else(|| value.to_owned())
}

/// Trust store holding only the certificates of `path`. `set_ca_file` would add them to the
/// system CAs; libpq trusts `sslrootcert` alone, so a pinned private CA must too.
fn pinned_ca_store(path: &str) -> DbResult<X509Store> {
    let load_err =
        |e: &dyn std::fmt::Display| DbError::DatabaseError(format!("Failed to load CA: {e}"));
    let pem = std::fs::read(path).map_err(|e| load_err(&e))?;
    let certs = X509::stack_from_pem(&pem).map_err(|e| load_err(&e))?;
    let mut store = X509StoreBuilder::new().map_err(|e| load_err(&e))?;
    for cert in certs {
        store.add_cert(cert).map_err(|e| load_err(&e))?;
    }
    Ok(store.build())
}

/// `(mode for tokio-postgres, verify chain, verify hostname)` implied by the URL's `sslmode`.
fn pg_tls_policy(query_params: &HashMap<String, String>) -> DbResult<(&'static str, bool, bool)> {
    let sslmode = query_params.get("sslmode").map_or("prefer", String::as_str);
    // libpq only verifies the chain for plain `require` when a root cert is given.
    Ok(match sslmode {
        "disable" => ("disable", false, false),
        // tokio-postgres has no `allow`; `prefer` can only add encryption.
        "allow" | "prefer" => ("prefer", false, false),
        "require" => ("require", query_params.contains_key("sslrootcert"), false),
        // Like libpq: without a pinned CA and the hostname check, any certificate issued by a
        // system CA would be accepted.
        "verify-ca" if !query_params.contains_key("sslrootcert") => {
            return Err(DbError::DatabaseError(
                "PostgreSQL sslmode=verify-ca requires sslrootcert=<ca.pem>: it skips the \
                 hostname check, so the server must chain to a pinned CA (or use \
                 sslmode=verify-full)"
                    .to_owned(),
            ));
        }
        "verify-ca" => ("require", true, false),
        "verify-full" => ("require", true, true),
        other => {
            return Err(DbError::DatabaseError(format!(
                "invalid PostgreSQL sslmode '{other}': expected one of disable, allow, prefer, \
                 require, verify-ca, verify-full"
            )));
        }
    })
}

/// Whether connecting with this URL authenticates the server certificate.
pub(crate) fn pg_url_verifies_server_cert(url: &str) -> bool {
    pg_tls_policy(&extract_query_params(url)).is_ok_and(|(_, verify_chain, _)| verify_chain)
}

/// Turns a libpq-style `PostgreSQL` URL into what tokio-postgres can enforce: the URL
/// (ssl file params stripped, `sslmode` rewritten to one of `disable`/`prefer`/`require`,
/// the only values tokio-postgres parses) and a TLS connector carrying the certificate
/// checks that `sslmode` implies. Shared by the object-store and audit connections.
///
/// The connector is always returned; tokio-postgres ignores it for `sslmode=disable`.
pub(crate) fn prepare_pg_connection(url: &str) -> DbResult<(String, MakeTlsConnector)> {
    let query_params = extract_query_params(url);
    let (wire_mode, verify_chain, verify_hostname) = pg_tls_policy(&query_params)?;

    let mut builder = SslConnector::builder(SslMethod::tls())
        .map_err(|e| DbError::DatabaseError(format!("TLS setup failed: {e}")))?;
    builder.set_verify(if verify_chain {
        SslVerifyMode::PEER
    } else {
        SslVerifyMode::NONE
    });

    if wire_mode != "disable" {
        if let Some(ca_file) = query_params.get("sslrootcert") {
            let ca_file = decode_pg_ssl_file_query_value(ca_file.as_ref());
            builder.set_cert_store(pinned_ca_store(&ca_file)?);
        }
        if let Some(cert_file) = query_params.get("sslcert") {
            let cert_file = decode_pg_ssl_file_query_value(cert_file.as_ref());
            builder
                .set_certificate_file(cert_file.as_str(), SslFiletype::PEM)
                .map_err(|e| DbError::DatabaseError(format!("Failed to load client cert: {e}")))?;
        }
        if let Some(key_file) = query_params.get("sslkey") {
            let key_file = decode_pg_ssl_file_query_value(key_file.as_ref());
            builder
                .set_private_key_file(key_file.as_str(), SslFiletype::PEM)
                .map_err(|e| DbError::DatabaseError(format!("Failed to load client key: {e}")))?;
        }
    }

    let mut connector = MakeTlsConnector::new(builder.build());
    if !verify_hostname {
        // postgres-openssl checks the hostname by default; `verify-ca` must not.
        connector.set_callback(|config, _domain| {
            config.set_verify_hostname(false);
            Ok(())
        });
    }

    let clean_url = rebuild_url_without_ssl_params(url, &query_params);
    let sep = if clean_url.contains('?') { '&' } else { '?' };
    Ok((format!("{clean_url}{sep}sslmode={wire_mode}"), connector))
}

/// Get a client from the pool, retrying on transient connection errors.
/// Used by Migrate trait methods for startup resilience.
async fn pg_get_client(pool: &deadpool_postgres::Pool) -> DbResult<deadpool_postgres::Object> {
    for attempt in 0..PG_MAX_RETRIES {
        match pool.get().await.map_err(DbError::from) {
            Ok(client) => return Ok(client),
            Err(e) if e.is_transient() && attempt + 1 < PG_MAX_RETRIES => {
                let delay = pg_retry_backoff_ms(attempt);
                tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
            }
            Err(e) => return Err(e),
        }
    }
    Err(DbError::DatabaseError("too many retry attempts".to_owned()))
}

/// Single-attempt connection acquisition for use inside `pg_retry_tx!`.
/// On retryable failure, sleeps (backoff) then returns Err so the outer loop
/// can check retryability and continue. On non-retryable failure, returns Err
/// immediately.
async fn pg_get_client_for_tx(
    pool: &deadpool_postgres::Pool,
    attempt: u32,
) -> DbResult<deadpool_postgres::Object> {
    match pool.get().await.map_err(DbError::from) {
        Ok(client) => Ok(client),
        Err(e) if e.is_transient() && attempt + 1 < PG_MAX_RETRIES => {
            let delay = pg_retry_backoff_ms(attempt);
            tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
            Err(e)
        }
        Err(e) => Err(e),
    }
}

/// Retry an operation on transient connection errors (e.g. during failover).
/// Each attempt gets a fresh connection from the pool so multi-host URLs can resolve
/// to the new primary. With `RecyclingMethod::Verified` the pool itself discards
/// dead connections during `pool.get()`, so every retry receives a live connection.
macro_rules! pg_retry {
    ($pool:expr, | $client:ident | $body:expr) => {{
        let mut last_err: Option<InterfaceError> = None;
        for attempt in 0..PG_MAX_RETRIES {
            match $pool.get().await {
                Ok($client) => {
                    let result: InterfaceResult<_> = (async { $body }).await;
                    match result {
                        Ok(v) => return Ok(v),
                        Err(e) => {
                            if e.is_transient() && attempt + 1 < PG_MAX_RETRIES {
                                let delay_ms = pg_retry_backoff_ms(attempt);
                                tracing::warn!(
                                    attempt,
                                    delay_ms,
                                    error = %e,
                                    "PostgreSQL retryable error — retrying"
                                );
                                // Release the connection before sleeping through the back-off.
                                drop($client);
                                tokio::time::sleep(std::time::Duration::from_millis(delay_ms))
                                    .await;
                                last_err = Some(e);
                                continue;
                            }
                            return Err(e);
                        }
                    }
                }
                Err(e) => {
                    let e = InterfaceError::from(DbError::from(e));
                    if e.is_transient() && attempt + 1 < PG_MAX_RETRIES {
                        let delay_ms = pg_retry_backoff_ms(attempt);
                        tracing::warn!(
                            attempt,
                            delay_ms,
                            error = %e,
                            "PostgreSQL pool error — retrying"
                        );
                        tokio::time::sleep(std::time::Duration::from_millis(delay_ms)).await;
                        last_err = Some(e);
                        continue;
                    }
                    return Err(e);
                }
            }
        }
        Err(last_err.unwrap_or_else(|| {
            InterfaceError::from(DbError::DatabaseError("too many retry attempts".to_owned()))
        }))
    }};
}

/// Retry a transactional operation on transient errors.
/// Gets a fresh connection and starts a new transaction on each retry.
/// Uses `pg_get_client_for_tx` for connection acquisition with backoff.
/// With `RecyclingMethod::Verified` the pool discards dead connections at
/// `pool.get()` time, guaranteeing a live connection for every retry.
macro_rules! pg_retry_tx {
    ($pool:expr, | $tx:ident | $body:expr) => {{
        'retry: for attempt in 0..PG_MAX_RETRIES {
            // `client` (and `$tx`, when bound) live only inside this block, so both
            // are dropped — and the connection returned to the pool — before the
            // `sleep` below runs, instead of being held across the back-off.
            let delay_ms: u64 = 'release_connection: {
                let mut client = match pg_get_client_for_tx(&$pool, attempt).await {
                    Ok(c) => c,
                    Err(e) => {
                        if e.is_transient() && attempt + 1 < PG_MAX_RETRIES {
                            continue 'retry; // pg_get_client_for_tx already slept; no client to release
                        }
                        return Err(InterfaceError::from(e)); // bail out of the whole function
                    }
                };
                let $tx = match client.transaction().await {
                    Ok(tx) => tx,
                    Err(e) => {
                        let e = DbError::from(e);
                        if e.is_transient() && attempt + 1 < PG_MAX_RETRIES {
                            let delay_ms = pg_retry_backoff_ms(attempt);
                            tracing::warn!(
                                attempt,
                                delay_ms,
                                error = %e,
                                "PostgreSQL BEGIN failed — retrying"
                            );
                            break 'release_connection delay_ms; // <-- here
                        }
                        return Err(InterfaceError::from(e));
                    }
                };
                match (async { $body }).await {
                    Ok(v) => match $tx.commit().await {
                        Ok(()) => return Ok(v), // success: return straight out
                        Err(e) => {
                            let e = DbError::from(e);
                            if e.is_transient() && attempt + 1 < PG_MAX_RETRIES {
                                let delay_ms = pg_retry_backoff_ms(attempt);
                                tracing::warn!(
                                    attempt,
                                    delay_ms,
                                    error = %e,
                                    "PostgreSQL COMMIT failed — retrying"
                                );
                                break 'release_connection delay_ms; // <-- here too
                            }
                            return Err(InterfaceError::from(e));
                        }
                    },
                    Err(e) => {
                        if e.is_transient() && attempt + 1 < PG_MAX_RETRIES {
                            let delay_ms = pg_retry_backoff_ms(attempt);
                            tracing::warn!(
                                attempt,
                                delay_ms,
                                error = %e,
                                "PostgreSQL transaction body failed — retrying"
                            );
                            break 'release_connection delay_ms; // <-- and here
                        }
                        return Err(InterfaceError::from(e));
                    }
                }
            };
            tokio::time::sleep(std::time::Duration::from_millis(delay_ms)).await;
        }
        Err(InterfaceError::from(DbError::DatabaseError(
            "too much contention: too many attempts".to_owned(),
        )))
    }};
}

/// The SQL text of the named query.
fn pgsql_query(name: &str) -> DbResult<&'static String> {
    pgsql_queries()?
        .get(name)
        .ok_or_else(|| db_error!("{name} SQL query can't be found"))
}

/// Objects reindexed per query by the startup reconcile.
const ATTRIBUTE_INDEX_BATCH: i64 = 1000;

/// Replace the `object_attributes` rows of `uid` by those of `attributes` and record the version
/// of its (already written) `objects` row: call it after the object row is written, in the same
/// transaction.
async fn write_attribute_index(
    tx: &deadpool_postgres::Transaction<'_>,
    uid: &str,
    attributes: &Attributes,
) -> DbResult<()> {
    write_index_entries(tx, uid, &index_entries(attributes)?).await
}

async fn write_index_entries(
    tx: &deadpool_postgres::Transaction<'_>,
    uid: &str,
    entries: &std::collections::BTreeSet<IndexEntry>,
) -> DbResult<()> {
    delete_attribute_index(tx, uid).await?;
    // one statement writes the rows and the `_version` marker (empty arrays: marker only)
    let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
    let insts: Vec<i32> = entries.iter().map(|e| e.inst).collect();
    let values: Vec<&str> = entries.iter().map(|e| e.value.as_str()).collect();
    let nums: Vec<Option<i64>> = entries.iter().map(|e| e.num).collect();
    let stmt = tx
        .prepare_cached(pgsql_query("insert-object-attributes-unnest")?)
        .await?;
    tx.execute(&stmt, &[&uid, &names, &insts, &values, &nums])
        .await?;
    Ok(())
}

async fn delete_attribute_index(
    tx: &deadpool_postgres::Transaction<'_>,
    uid: &str,
) -> DbResult<()> {
    let stmt = tx
        .prepare_cached(pgsql_query("delete-object-attributes")?)
        .await?;
    tx.execute(&stmt, &[&uid]).await?;
    Ok(())
}

/// Reindex one object in its own transaction, unless it was rewritten or deleted since its
/// stale row was read (the next start retries it).
async fn reindex_object(
    client: &mut deadpool_postgres::Object,
    uid: &str,
    version: i64,
    entries: &std::collections::BTreeSet<IndexEntry>,
) -> DbResult<()> {
    let tx = client.transaction().await?;
    let current = tx
        .query_opt(pgsql_query("select-object-version-for-update")?, &[&uid])
        .await?
        .map(|row| row.get::<_, i64>(0));
    if current == Some(version) {
        write_index_entries(&tx, uid, entries).await?;
    }
    tx.commit().await?;
    Ok(())
}

/// Append a lifecycle event for `uid` (the new state is derived onto `objects` by trigger).
async fn insert_state_event(
    tx: &deadpool_postgres::Transaction<'_>,
    uid: &str,
    state: State,
) -> DbResult<()> {
    let stmt = tx
        .prepare_cached(pgsql_query("insert-object-state-event")?)
        .await
        .map_err(DbError::from)?;
    tx.execute(&stmt, &[&uid, &state.to_string()])
        .await
        .map_err(DbError::from)?;
    Ok(())
}

/// Tombstone the lifecycle events this node has observed for `uid`.
async fn tombstone_state_events(
    tx: &deadpool_postgres::Transaction<'_>,
    uid: &str,
) -> DbResult<()> {
    let stmt = tx
        .prepare_cached(pgsql_query("tombstone-object-state-events")?)
        .await
        .map_err(DbError::from)?;
    tx.execute(&stmt, &[&uid]).await.map_err(DbError::from)?;
    Ok(())
}

/// Remove the lifecycle events (and their tombstones) of a deleted object.
async fn delete_state_events(tx: &deadpool_postgres::Transaction<'_>, uid: &str) -> DbResult<()> {
    for name in [
        pgsql_query("delete-object-state-event-tombstones")?,
        pgsql_query("delete-object-state-events")?,
    ] {
        let stmt = tx.prepare_cached(name).await.map_err(DbError::from)?;
        tx.execute(&stmt, &[&uid]).await.map_err(DbError::from)?;
    }
    Ok(())
}

/// Event-log tables' triggers and functions (see the file header for why it is not a rawsql entry).
const OBJECT_STATE_EVENT_LOG_SQL: &str = include_str!("pgsql_object_state_events.sql");

/// Run a named startup step whose cost grows with the data, and log its duration so that
/// operators can see where a slow start goes.
async fn timed_startup_step(client: &deadpool_postgres::Object, step: &str) -> DbResult<()> {
    let started = std::time::Instant::now();
    client
        .batch_execute(pgsql_query(step)?)
        .await
        .map_err(|e| {
            // Display of the driver error is only "db error": convert to keep the SQLSTATE.
            let e = DbError::from(e);
            db_error!("startup step {step}: {e}")
        })?;
    tracing::info!(step, elapsed = ?started.elapsed(), "PostgreSQL startup step done");
    Ok(())
}

/// Install the event-log triggers and functions unless this node already runs this release's
/// batch. Re-creating a trigger locks its live table, so it is skipped when nothing changed; the
/// check is a per-node catalog read because triggers and functions are not replicated.
async fn install_object_state_event_log(client: &deadpool_postgres::Object) -> DbResult<()> {
    let started = std::time::Instant::now();
    let current: bool = client
        .query_one(
            pgsql_query("select-object-state-event-log-current")?,
            &[&OBJECT_STATE_EVENT_LOG_SQL],
        )
        .await
        .map_err(DbError::from)?
        .try_get(0)
        .map_err(DbError::from)?;
    if current {
        tracing::info!(elapsed = ?started.elapsed(), "PostgreSQL lifecycle triggers up to date");
        return Ok(());
    }
    client
        .batch_execute(OBJECT_STATE_EVENT_LOG_SQL)
        .await
        .map_err(DbError::from)?;
    client
        .execute(
            pgsql_query("mark-object-state-event-log")?,
            &[&OBJECT_STATE_EVENT_LOG_SQL],
        )
        .await
        .map_err(DbError::from)?;
    tracing::info!(elapsed = ?started.elapsed(), "PostgreSQL lifecycle triggers installed");
    Ok(())
}

/// Decode one row of `select-unpublished-object-creation-conflicts`. The error carries the name
/// of the column that failed: the row holds key material, and the decoding message (a serde
/// message can quote the value it rejected) must not be logged.
fn decode_staged_creation_conflict(
    row: &tokio_postgres::Row,
) -> Result<StagedCreationConflict, (&'static str, DbError)> {
    fn column<E: Into<DbError>>(name: &'static str) -> impl FnOnce(E) -> (&'static str, DbError) {
        move |e| (name, e.into())
    }
    let object_json: String = row.try_get(3).map_err(column("object"))?;
    let object: Object = serde_json::from_str(&object_json).map_err(column("object"))?;
    let Json(attributes): Json<Attributes> = row.try_get(4).map_err(column("attributes"))?;
    let state = row
        .try_get::<_, Option<String>>(5)
        .map_err(column("state"))?
        .map(|s| State::try_from(s.as_str()))
        .transpose()
        .map_err(column("state"))?;
    Ok(StagedCreationConflict {
        copy_uid: row.try_get(0).map_err(column("copy_uid"))?,
        object_id: row.try_get(1).map_err(column("object_id"))?,
        creation_id: row.try_get(2).map_err(column("creation_id"))?,
        object: migrate_block_cipher_mode_if_needed(object),
        attributes,
        state,
        owner: row
            .try_get::<_, Option<String>>(6)
            .map_err(column("owner"))?
            .unwrap_or_default(),
        domain: row.try_get(7).map_err(column("domain"))?,
    })
}

#[derive(Clone)]
pub(crate) struct PgPool {
    pool: Pool,
    lock_pool: Pool,
}

/// Dropping the detached client ends its session, which releases the advisory lock.
pub(crate) struct PgMigrationLock {
    _client: deadpool_postgres::ClientWrapper,
}

impl PgPool {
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
        let (url, tls) = prepare_pg_connection(connection_url)?;

        let mut cfg = PgConfig::new();
        cfg.url = Some(url);
        cfg.manager = Some(ManagerConfig {
            // Verified runs `simple_query("")` on every recycled connection.
            // This fails immediately at the OS level (ECONNRESET) for any dead
            // connection, even in the race window where `is_closed()` still
            // returns `false`. Without this, a dropped dead connection is pushed
            // back to the idle pool without any check, and the next `pool.get()`
            // re-validates only via `is_closed()`—which races against the
            // tokio-postgres background task that sets the flag. Verified
            // eliminates that race and ensures failover to a live host.
            recycling_method: RecyclingMethod::Verified,
        });

        // Pool sizing defaults: conservative pool tuned to CPU.
        // Keep behavior consistent with the MySQL backend.
        let default_conns: usize = std::thread::available_parallelism()
            .map_or(1, usize::from)
            .saturating_mul(2)
            .min(10);
        let max_conns: usize = max_connections
            .and_then(|v| usize::try_from(v).ok())
            .unwrap_or(default_conns);
        cfg.pool = Some(deadpool_postgres::PoolConfig {
            max_size: max_conns,
            timeouts: PG_POOL_TIMEOUTS,
            ..Default::default()
        });

        let mut lock_cfg = cfg.clone();
        lock_cfg.pool = Some(deadpool_postgres::PoolConfig {
            max_size: CRON_LOCK_CONNECTIONS,
            timeouts: PG_POOL_TIMEOUTS,
            ..Default::default()
        });
        // deadpool refuses timeouts without a runtime.
        let runtime = Some(deadpool_postgres::Runtime::Tokio1);
        let pool = cfg
            .create_pool(runtime, tls.clone())
            .map_err(|e| db_error!(e))?;
        let lock_pool = lock_cfg
            .create_pool(runtime, tls)
            .map_err(|e| db_error!(e))?;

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
    pub(crate) async fn reconcile_attribute_index(&self) -> DbResult<()> {
        let started = std::time::Instant::now();
        let mut client = pg_get_client(&self.pool).await?;
        client
            .execute(pgsql_query("purge-orphan-object-attributes")?, &[])
            .await
            .map_err(DbError::from)?;
        let mut last = String::new();
        let mut total = 0_usize;
        let mut failed = 0_usize;
        loop {
            let rows = client
                .query(
                    pgsql_query("select-objects-attribute-index-stale")?,
                    &[&last, &ATTRIBUTE_INDEX_BATCH],
                )
                .await
                .map_err(DbError::from)?;
            let Some(last_row) = rows.last() else {
                break;
            };
            last = last_row.get(0);
            let count = rows.len();
            for row in rows {
                let uid: String = row.get(0);
                let version: i64 = row.get(2);
                let entries = match row
                    .try_get::<_, Json<Attributes>>(1)
                    .map_err(DbError::from)
                    .and_then(|Json(attributes)| index_entries(&attributes))
                {
                    Ok(entries) => entries,
                    Err(e) => {
                        tracing::warn!("attribute index: skipping object '{uid}': {e}");
                        failed += 1;
                        continue;
                    }
                };
                if let Err(e) = reindex_object(&mut client, &uid, version, &entries).await {
                    tracing::warn!("attribute index: object '{uid}' not indexed: {e}");
                    failed += 1;
                }
            }
            total += count;
            tracing::info!("attribute index: {count} objects checked ({total} so far)");
        }
        if failed > 0 {
            tracing::warn!(
                "attribute index: reconciled {total} objects in {:?}, {failed} not indexed (Locate misses them until the next start)",
                started.elapsed()
            );
        } else {
            tracing::info!(
                "attribute index: reconciled {total} objects in {:?}",
                started.elapsed()
            );
        }
        Ok(())
    }

    /// Re-running the conversion on a `jsonb` column rebuilds every expression index on
    /// `attributes` under an exclusive lock, so only a `json` column is converted.
    async fn convert_attributes_to_jsonb(&self) -> DbResult<()> {
        let client = pg_get_client(&self.pool).await?;
        let is_jsonb: bool = client
            .query_one(pgsql_query("is-attributes-jsonb")?, &[])
            .await
            .map_err(DbError::from)?
            .try_get(0)
            .map_err(DbError::from)?;
        if !is_jsonb {
            client
                .batch_execute(pgsql_query("alter-attributes-jsonb")?)
                .await
                .map_err(DbError::from)?;
        }
        Ok(())
    }

    /// The scan and updates share a transaction, so an interrupted run leaves no partial backfill.
    async fn backfill_wrapping_key_id(&self) -> DbResult<()> {
        let mut client = pg_get_client(&self.pool).await?;
        let tx = client.transaction().await.map_err(DbError::from)?;
        let update_stmt = tx
            .prepare(pgsql_query("update-wrapping-key-id")?)
            .await
            .map_err(DbError::from)?;
        let null_rows = tx
            .query(pgsql_query("select-objects-null-wrapping-key")?, &[])
            .await
            .map_err(DbError::from)?;
        for row in &null_rows {
            let id: String = row.try_get(0).map_err(DbError::from)?;
            let object_json: String = row.try_get(1).map_err(DbError::from)?;
            match serde_json::from_str::<Object>(&object_json) {
                Ok(obj) => {
                    if let Some(wrapping_uid) = obj.wrapping_key_uid() {
                        tx.execute(&update_stmt, &[&wrapping_uid, &id])
                            .await
                            .map_err(DbError::from)?;
                    }
                }
                Err(e) => tracing::warn!(
                    uid = %id,
                    error = %e,
                    "wrapping_key_id backfill: skipping object that failed to deserialize"
                ),
            }
        }
        tx.commit().await.map_err(DbError::from)
    }

    /// One transaction per batch (keyset pagination on `id`): the step is idempotent, so an
    /// interrupted run resumes and the marker is set only after the last batch.
    async fn sync_stored_state(&self) -> DbResult<()> {
        let mut client = pg_get_client(&self.pool).await?;
        let mut after = String::new();
        loop {
            let tx = client.transaction().await.map_err(DbError::from)?;
            let update_stmt = tx
                .prepare(pgsql_query("update-object-state-json")?)
                .await
                .map_err(DbError::from)?;
            let rows = tx
                .query(
                    pgsql_query("select-objects-state-sync")?,
                    &[&after, &STATE_SYNC_BATCH],
                )
                .await
                .map_err(DbError::from)?;
            for row in &rows {
                let id: String = row.try_get(0).map_err(DbError::from)?;
                let object_json: String = row.try_get(1).map_err(DbError::from)?;
                let Json(read_attributes): Json<serde_json::Value> =
                    row.try_get(2).map_err(DbError::from)?;
                let state: String = row.try_get(3).map_err(DbError::from)?;
                if let Some((object, attributes)) =
                    synced_state_json(&id, &state, &object_json, read_attributes.clone())
                {
                    tx.execute(
                        &update_stmt,
                        &[
                            &object,
                            &Json(attributes),
                            &id,
                            &object_json,
                            &Json(read_attributes),
                            &state,
                        ],
                    )
                    .await
                    .map_err(DbError::from)?;
                }
            }
            tx.commit().await.map_err(DbError::from)?;
            match rows.last() {
                Some(last) if !is_last_state_sync_batch(rows.len()) => {
                    after = last.try_get(0).map_err(DbError::from)?;
                }
                _ => return Ok(()),
            }
        }
    }

    /// Same transactional shape as the wrapping-key backfill.
    async fn backfill_certificate_serial_tags(&self) -> DbResult<()> {
        let mut client = pg_get_client(&self.pool).await?;
        let tx = client.transaction().await.map_err(DbError::from)?;
        let missing_rows = tx
            .query(pgsql_query("select-certificates-missing-serial-tag")?, &[])
            .await
            .map_err(DbError::from)?;
        let insert_tag_stmt = tx
            .prepare(pgsql_query("insert-tags-if-absent")?)
            .await
            .map_err(DbError::from)?;
        for row in &missing_rows {
            let id: String = row.try_get(0).map_err(DbError::from)?;
            let object_json: String = row.try_get(1).map_err(DbError::from)?;
            match serde_json::from_str::<Object>(&object_json) {
                Ok(obj) => {
                    if let Some(tag) = certificate_serial_tag(&id, &obj) {
                        tx.execute(&insert_tag_stmt, &[&id, &tag])
                            .await
                            .map_err(DbError::from)?;
                    }
                }
                Err(e) => tracing::warn!(
                    uid = %id,
                    error = %e,
                    "serial tag backfill: skipping object that failed to deserialize"
                ),
            }
        }
        tx.commit().await.map_err(DbError::from)
    }

    pub(crate) async fn health_check(&self) -> DbResult<()> {
        let client = self.pool.get().await.map_err(|e| db_error!(e))?;
        client
            .query_one(pgsql_query("health-check")?, &[])
            .await
            .map(|_| ())
            .map_err(|e| db_error!(e))
    }

    pub(crate) async fn try_acquire_cron_lock(
        &self,
        lock_name: &str,
    ) -> DbResult<Option<Box<dyn ClusterLockGuard>>> {
        let client = self.lock_pool.get().await.map_err(|e| db_error!(e))?;
        let row = client
            .query_one(pgsql_query("try-cron-lock")?.as_str(), &[&lock_name])
            .await
            .map_err(DbError::from)?;
        if row.get::<_, bool>(0) {
            Ok(Some(Box::new(PgCronLock {
                client: Some(client),
                lock_name: lock_name.to_owned(),
            })))
        } else {
            Ok(None)
        }
    }

    pub(crate) async fn record_cluster_heartbeat(
        &self,
        node_id: &str,
        version: &str,
        last_heartbeat: i64,
        is_leader: bool,
        stale_before: i64,
    ) -> DbResult<()> {
        let mut client = self.pool.get().await.map_err(|e| db_error!(e))?;
        let tx = client.transaction().await.map_err(DbError::from)?;
        if is_leader {
            tx.execute(pgsql_query("clear-cluster-leader")?.as_str(), &[])
                .await
                .map_err(DbError::from)?;
        }
        tx.execute(
            pgsql_query("upsert-cluster-node")?.as_str(),
            &[&node_id, &version, &last_heartbeat, &is_leader],
        )
        .await
        .map_err(DbError::from)?;
        tx.commit().await.map_err(DbError::from)?;
        // Outside the transaction: the leader's `clear-cluster-leader` locks every row, so a
        // DELETE on stale rows inside the transaction could deadlock with another node's heartbeat.
        client
            .execute(
                pgsql_query("delete-stale-cluster-nodes")?.as_str(),
                &[&stale_before],
            )
            .await
            .map_err(DbError::from)?;
        Ok(())
    }

    pub(crate) async fn list_cluster_nodes(
        &self,
        minimum_heartbeat: i64,
    ) -> DbResult<Vec<ClusterNode>> {
        let client = self.pool.get().await.map_err(|e| db_error!(e))?;
        let rows = client
            .query(
                pgsql_query("select-live-cluster-nodes")?.as_str(),
                &[&minimum_heartbeat],
            )
            .await
            .map_err(DbError::from)?;
        Ok(rows
            .iter()
            .map(|row| ClusterNode {
                node_id: row.get(0),
                version: row.get(1),
                last_heartbeat: row.get(2),
                is_leader: row.get(3),
            })
            .collect())
    }

    /// Staged discarded creations not published yet (see [`StagedCreationConflict`]): the
    /// publication deletes each row it handles.
    ///
    /// A row this release cannot decode (for example an object written by a newer release in
    /// another region) is skipped with a warning naming its `copy_uid` only, so that it does not
    /// block the publication of the other rows; it stays staged for a release that can read it.
    pub(crate) async fn list_unpublished_creation_conflicts(
        &self,
        limit: i64,
    ) -> DbResult<Vec<StagedCreationConflict>> {
        let client = self.pool.get().await.map_err(|e| db_error!(e))?;
        let rows = client
            .query(
                pgsql_query("select-unpublished-object-creation-conflicts")?.as_str(),
                &[&limit],
            )
            .await
            .map_err(DbError::from)?;
        Ok(rows
            .iter()
            .filter_map(|row| match decode_staged_creation_conflict(row) {
                Ok(staged) => Some(staged),
                Err((column, _undisplayed)) => {
                    let copy_uid = row.try_get::<_, String>(0).unwrap_or_default();
                    tracing::warn!(
                        copy_uid,
                        column,
                        "[creation-conflict] staged creation skipped: a column cannot be decoded"
                    );
                    None
                }
            })
            .collect())
    }

    /// Delete the staged row, then write the copy of the staged creation, its lifecycle event and
    /// its attribute index, all in one transaction, as `create` does. When the copy UID already
    /// exists, only the staged row is deleted. The insert carries the discarded `creation_id`,
    /// which the derive trigger keeps.
    ///
    /// Deleting the staged row leaves the key material in the copy only, so that `Destroy` of
    /// the copy erases it and a copy removed later is never published again. The deletion comes
    /// first and gates the insert: a node of the region that listed the row before another node
    /// published it finds the row gone (the concurrent delete waits for the other transaction)
    /// and writes nothing, even if the copy was removed in between.
    pub(crate) async fn publish_creation_conflict_copy(
        &self,
        staged: &StagedCreationConflict,
        object: &Object,
        attributes: &Attributes,
        state: State,
    ) -> DbResult<bool> {
        let mut client = self.pool.get().await.map_err(|e| db_error!(e))?;
        let tx = client.transaction().await.map_err(DbError::from)?;
        let claimed = tx
            .execute(
                pgsql_query("delete-object-creation-conflict")?.as_str(),
                &[&staged.copy_uid],
            )
            .await
            .map_err(DbError::from)?
            > 0;
        if !claimed {
            // Dropping the transaction rolls it back: it wrote nothing.
            return Ok(false);
        }
        let object_json = serde_json::to_string(object).map_err(DbError::from)?;
        let inserted = tx
            .query_opt(
                pgsql_query("insert-object-creation-conflict-copy")?.as_str(),
                &[
                    &staged.copy_uid,
                    &object_json,
                    &Json(attributes),
                    &state.to_string(),
                    &staged.owner,
                    &object.wrapping_key_uid(),
                    &staged.domain,
                    &staged.creation_id,
                ],
            )
            .await
            .map_err(DbError::from)?
            .is_some();
        if inserted {
            insert_state_event(&tx, &staged.copy_uid, state).await?;
            write_attribute_index(&tx, &staged.copy_uid, attributes).await?;
        }
        tx.commit().await.map_err(DbError::from)?;
        Ok(inserted)
    }

    /// Run a query built by the locate query builders and decode its
    /// `(id, state, attributes)` rows.
    async fn run_locate_query(
        &self,
        locate: &LocateQuery,
    ) -> InterfaceResult<Vec<(String, State, Attributes)>> {
        pg_retry!(self.pool, |client| {
            let stmt = client
                .prepare(&locate.sql)
                .await
                .map_err(|e| InterfaceError::from(DbError::from(e)))?;
            let params: Vec<&(dyn ToSql + Sync)> = locate
                .params
                .iter()
                .map(|p| -> &(dyn ToSql + Sync) {
                    match p {
                        LocateParam::Text(s) => s,
                        LocateParam::I64(i) => i,
                    }
                })
                .collect();
            let rows = client
                .query(&stmt, &params)
                .await
                .map_err(|e| InterfaceError::from(DbError::from(e)))?;
            let mut out = Vec::with_capacity(rows.len());
            for row in rows {
                let uid: String = row.get(0);
                let state_str: String = row.get(1);
                let state = State::try_from(state_str.as_str())
                    .map_err(|e| InterfaceError::from(DbError::from(e)))?;
                let Json(attrs): Json<Attributes> = row
                    .try_get(2)
                    .map_err(|e| InterfaceError::from(DbError::from(e)))?;
                out.push((uid, state, attrs));
            }
            Ok(out)
        })
    }

    #[cfg(test)]
    pub(crate) const fn raw_pool(&self) -> &Pool {
        &self.pool
    }
}

struct PgCronLock {
    client: Option<deadpool_postgres::Object>,
    lock_name: String,
}

// A session-level advisory lock outlives a pooled connection. If the job is cancelled or panics
// before `release`, close the session instead of returning it to the pool still holding the lock.
impl Drop for PgCronLock {
    fn drop(&mut self) {
        if let Some(client) = self.client.take() {
            drop(deadpool_postgres::Object::take(client));
        }
    }
}

#[async_trait]
impl ClusterLockGuard for PgCronLock {
    async fn release(mut self: Box<Self>) -> DbResult<()> {
        let Some(client) = self.client.as_ref() else {
            return Ok(());
        };
        let row = client
            .query_one(
                pgsql_query("release-cron-lock")?.as_str(),
                &[&self.lock_name],
            )
            .await
            .map_err(DbError::from)?;
        if row.get::<_, bool>(0) {
            // Unlocked cleanly: hand the connection back to the pool instead of closing it.
            drop(self.client.take());
            Ok(())
        } else {
            Err(DbError::DatabaseError(
                "PostgreSQL cron advisory lock was not held during release".to_owned(),
            ))
        }
    }
}

impl SqlDatabase for PgPool {
    fn get_loader(&self) -> DbResult<&'static Loader> {
        pgsql_queries()
    }
}

#[async_trait(?Send)]
impl ObjectsStore for PgPool {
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
            tx: &deadpool_postgres::Transaction<'_>,
            uid: &str,
            owner: &str,
            object: &Object,
            attributes: &Attributes,
            tags: &HashSet<String>,
            domain: &str,
        ) -> DbResult<String> {
            let object_json = serde_json::to_string(object).map_err(DbError::from)?;
            let attrs_param = Json(attributes);
            let state = attributes.state.unwrap_or(State::PreActive).to_string();
            let wrapping_key_id = object.wrapping_key_uid();
            // Events left for a reused UID (older-node delete, late replicated event) must not be
            // joined into the new row by the insert trigger.
            tombstone_state_events(tx, uid).await?;
            let stmt = tx
                .prepare_cached(pgsql_query("insert-objects")?)
                .await
                .map_err(DbError::from)?;
            tx.execute(
                &stmt,
                &[
                    &uid,
                    &object_json,
                    &attrs_param,
                    &state,
                    &owner,
                    &wrapping_key_id,
                    &domain,
                ],
            )
            .await
            .map_err(DbError::from)?;
            insert_state_event(tx, uid, attributes.state.unwrap_or(State::PreActive)).await?;
            if !tags.is_empty() {
                let transaction_stmt = tx
                    .prepare_cached(pgsql_query("insert-tags")?)
                    .await
                    .map_err(DbError::from)?;
                for tag in tags {
                    tx.execute(&transaction_stmt, &[&uid, tag])
                        .await
                        .map_err(DbError::from)?;
                }
            }
            write_attribute_index(tx, uid, attributes).await?;
            Ok(uid.to_owned())
        }

        let uid = uid.unwrap_or_else(|| Uuid::new_v4().to_string());
        pg_retry_tx!(self.pool, |tx| {
            transact(&tx, &uid, owner, object, attributes, tags, domain).await
        })
    }

    async fn retrieve(&self, uid: &str) -> InterfaceResult<Option<ObjectWithMetadata>> {
        pg_retry!(self.pool, |client| {
            let stmt = client
                .prepare_cached(pgsql_query("select-object")?)
                .await
                .map_err(|e| InterfaceError::from(DbError::from(e)))?;
            let rows = client
                .query(&stmt, &[&uid])
                .await
                .map_err(|e| InterfaceError::from(DbError::from(e)))?;
            if let Some(row) = rows.first() {
                let id: String = row.get(0);
                let object_json: String = row.get(1);
                let object: Object = serde_json::from_str(&object_json)
                    .map_err(|e| InterfaceError::from(DbError::from(e)))?;
                let object = migrate_block_cipher_mode_if_needed(object);
                let Json(attributes): Json<Attributes> = row
                    .try_get(2)
                    .map_err(|e| InterfaceError::from(DbError::from(e)))?;
                let owner: String = row.get(3);
                let state_str: String = row.get(4);
                let domain: String = row
                    .try_get(5)
                    .map_err(|e| InterfaceError::from(DbError::from(e)))?;
                let version: i64 = row.get(6);
                let state = State::try_from(state_str.as_str())
                    .map_err(|e| InterfaceError::from(DbError::from(e)))?;
                Ok(Some(
                    ObjectWithMetadata::new(id, object, owner, state, attributes, domain)
                        .with_version(u64::try_from(version).unwrap_or_default()),
                ))
            } else {
                Ok(None)
            }
        })
    }

    async fn retrieve_state(&self, uid: &str) -> InterfaceResult<Option<(State, Attributes)>> {
        pg_retry!(self.pool, |client| {
            let stmt = client
                .prepare_cached(pgsql_query("select-object-state")?)
                .await
                .map_err(|e| InterfaceError::from(DbError::from(e)))?;
            let rows = client
                .query(&stmt, &[&uid])
                .await
                .map_err(|e| InterfaceError::from(DbError::from(e)))?;
            if let Some(row) = rows.first() {
                let state_str: String = row.get(0);
                let state = State::try_from(state_str.as_str())
                    .map_err(|e| InterfaceError::from(DbError::from(e)))?;
                let Json(attrs): Json<Attributes> = row
                    .try_get(1)
                    .map_err(|e| InterfaceError::from(DbError::from(e)))?;
                Ok(Some((state, attrs)))
            } else {
                Ok(None)
            }
        })
    }

    async fn retrieve_tags(&self, uid: &str) -> InterfaceResult<HashSet<String>> {
        pg_retry!(self.pool, |client| {
            let stmt = client
                .prepare_cached(pgsql_query("select-tags")?)
                .await
                .map_err(|e| InterfaceError::from(DbError::from(e)))?;
            let rows = client
                .query(&stmt, &[&uid])
                .await
                .map_err(|e| InterfaceError::from(DbError::from(e)))?;
            Ok(rows.iter().map(|r| r.get::<_, String>(0)).collect())
        })
    }

    async fn update_object(
        &self,
        uid: &str,
        object: &Object,
        attributes: &Attributes,
        tags: Option<&HashSet<String>>,
    ) -> InterfaceResult<()> {
        async fn transact(
            tx: &deadpool_postgres::Transaction<'_>,
            uid: &str,
            object: &Object,
            attributes: &Attributes,
            tags: Option<&HashSet<String>>,
        ) -> DbResult<()> {
            let object_json = serde_json::to_string(object).map_err(DbError::from)?;
            let attrs_param = Json(attributes);
            let wrapping_key_id = object.wrapping_key_uid();
            let stmt = tx
                .prepare_cached(pgsql_query("update-object-with-object")?)
                .await
                .map_err(DbError::from)?;
            tx.execute(&stmt, &[&object_json, &attrs_param, &wrapping_key_id, &uid])
                .await
                .map_err(DbError::from)?;
            if let Some(tags) = tags {
                let delete_stmt = tx
                    .prepare_cached(pgsql_query("delete-tags")?)
                    .await
                    .map_err(DbError::from)?;
                tx.execute(&delete_stmt, &[&uid])
                    .await
                    .map_err(DbError::from)?;
                let insert_stmt = tx
                    .prepare_cached(pgsql_query("insert-tags")?)
                    .await
                    .map_err(DbError::from)?;
                for tag in tags {
                    tx.execute(&insert_stmt, &[&uid, tag])
                        .await
                        .map_err(DbError::from)?;
                }
            }
            write_attribute_index(tx, uid, attributes).await?;
            Ok(())
        }

        pg_retry_tx!(self.pool, |tx| {
            transact(&tx, uid, object, attributes, tags).await
        })
    }

    async fn update_state(&self, uid: &str, state: State) -> InterfaceResult<()> {
        pg_retry_tx!(self.pool, |tx| {
            insert_state_event(&tx, uid, state).await
        })
    }

    async fn update_state_allow_downgrade(&self, uid: &str, state: State) -> InterfaceResult<()> {
        pg_retry_tx!(self.pool, |tx| {
            tombstone_state_events(&tx, uid).await?;
            insert_state_event(&tx, uid, state).await
        })
    }

    async fn delete(&self, uid: &str) -> InterfaceResult<()> {
        async fn transact(tx: &deadpool_postgres::Transaction<'_>, uid: &str) -> DbResult<()> {
            delete_state_events(tx, uid).await?;
            let d1 = tx
                .prepare_cached(pgsql_query("delete-object")?)
                .await
                .map_err(DbError::from)?;
            tx.execute(&d1, &[&uid]).await.map_err(DbError::from)?;
            let d2 = tx
                .prepare_cached(pgsql_query("delete-tags")?)
                .await
                .map_err(DbError::from)?;
            tx.execute(&d2, &[&uid]).await.map_err(DbError::from)?;
            delete_attribute_index(tx, uid).await?;
            let d3 = tx
                .prepare_cached(pgsql_query("delete-read-access-for-object")?)
                .await
                .map_err(DbError::from)?;
            tx.execute(&d3, &[&uid]).await.map_err(DbError::from)?;
            Ok(())
        }
        pg_retry_tx!(self.pool, |tx| transact(&tx, uid).await)
    }

    async fn atomic(
        &self,
        user: &UserId,
        operations: &[AtomicOperation],
    ) -> InterfaceResult<Vec<String>> {
        async fn transact(
            tx: &deadpool_postgres::Transaction<'_>,
            user: &str,
            operations: &[AtomicOperation],
        ) -> DbResult<Vec<String>> {
            let mut uids = Vec::with_capacity(operations.len());
            for op in operations {
                match op {
                    AtomicOperation::Create((uid, owner, object, attributes, tags, domain)) => {
                        // inline create within same transaction
                        let object_json = serde_json::to_string(object).map_err(DbError::from)?;
                        let attrs_param = Json(attributes);
                        let state = attributes.state.unwrap_or(State::PreActive).to_string();
                        let wrapping_key_id = object.wrapping_key_uid();
                        // Events left for a reused UID (older-node delete, late replicated event)
                        // must not be joined into the new row by the insert trigger.
                        tombstone_state_events(tx, uid).await?;
                        let stmt = tx
                            .prepare_cached(pgsql_query("insert-objects")?)
                            .await
                            .map_err(DbError::from)?;
                        let owner_s: &str = owner;
                        tx.execute(
                            &stmt,
                            &[
                                &uid,
                                &object_json,
                                &attrs_param,
                                &state,
                                &owner_s,
                                &wrapping_key_id,
                                &domain,
                            ],
                        )
                        .await
                        .map_err(DbError::from)?;
                        insert_state_event(tx, uid, attributes.state.unwrap_or(State::PreActive))
                            .await?;
                        if !tags.is_empty() {
                            let insert_stmt = tx
                                .prepare_cached(pgsql_query("insert-tags")?)
                                .await
                                .map_err(DbError::from)?;
                            for tag in tags {
                                tx.execute(&insert_stmt, &[&uid, tag])
                                    .await
                                    .map_err(DbError::from)?;
                            }
                        }
                        write_attribute_index(tx, uid, attributes).await?;
                        uids.push(uid.clone());
                    }
                    AtomicOperation::UpdateObject((uid, object, attributes, tags))
                    | AtomicOperation::UpdateObjectIfVersion((uid, object, attributes, tags, _)) => {
                        let object_json = serde_json::to_string(object).map_err(DbError::from)?;
                        let attrs_param = Json(attributes);
                        let wrapping_key_id = object.wrapping_key_uid();
                        if let AtomicOperation::UpdateObjectIfVersion((.., expected)) = op {
                            let expected = i64::try_from(*expected).map_err(|e| db_error!(e))?;
                            let stmt = tx
                                .prepare_cached(pgsql_query(
                                    "update-object-with-object-if-version",
                                )?)
                                .await
                                .map_err(DbError::from)?;
                            let n = tx
                                .execute(
                                    &stmt,
                                    &[
                                        &object_json,
                                        &attrs_param,
                                        &wrapping_key_id,
                                        &uid,
                                        &expected,
                                    ],
                                )
                                .await
                                .map_err(DbError::from)?;
                            if n == 0 {
                                return Err(DbError::Conflict(format!(
                                    "object '{uid}' was modified concurrently (expected version {expected})"
                                )));
                            }
                        } else {
                            let stmt = tx
                                .prepare_cached(pgsql_query("update-object-with-object")?)
                                .await
                                .map_err(DbError::from)?;
                            tx.execute(
                                &stmt,
                                &[&object_json, &attrs_param, &wrapping_key_id, &uid],
                            )
                            .await
                            .map_err(DbError::from)?;
                        }
                        if let Some(tags) = tags {
                            let delete_stmt = tx
                                .prepare_cached(pgsql_query("delete-tags")?)
                                .await
                                .map_err(DbError::from)?;
                            tx.execute(&delete_stmt, &[&uid])
                                .await
                                .map_err(DbError::from)?;
                            let insert_stmt = tx
                                .prepare_cached(pgsql_query("insert-tags")?)
                                .await
                                .map_err(DbError::from)?;
                            for tag in tags {
                                tx.execute(&insert_stmt, &[&uid, tag])
                                    .await
                                    .map_err(DbError::from)?;
                            }
                        }
                        write_attribute_index(tx, uid, attributes).await?;
                        uids.push(uid.clone());
                    }
                    AtomicOperation::CompareAndSwapObject {
                        uid,
                        expected_version,
                        object,
                        attributes,
                        tags,
                    } => {
                        let object_json = serde_json::to_string(object).map_err(DbError::from)?;
                        let attrs_param = Json(attributes);
                        let expected_version =
                            i64::try_from(*expected_version).map_err(|e| db_error!(e))?;
                        let wrapping_key_id = object.wrapping_key_uid();
                        let stmt = tx
                            .prepare_cached(pgsql_query("update-object-if-owned-version")?)
                            .await
                            .map_err(DbError::from)?;
                        let destroyed_state = State::Destroyed.to_string();
                        let destroyed_compromised_state = State::Destroyed_Compromised.to_string();
                        let affected = tx
                            .execute(
                                &stmt,
                                &[
                                    &object_json,
                                    &attrs_param,
                                    &wrapping_key_id,
                                    &uid,
                                    &user,
                                    &expected_version,
                                    &destroyed_state,
                                    &destroyed_compromised_state,
                                ],
                            )
                            .await
                            .map_err(DbError::from)?;
                        if affected == 0 {
                            return Err(DbError::Conflict(uid.clone()));
                        }
                        if let Some(tags) = tags {
                            let delete_stmt = tx
                                .prepare_cached(pgsql_query("delete-tags")?)
                                .await
                                .map_err(DbError::from)?;
                            tx.execute(&delete_stmt, &[&uid])
                                .await
                                .map_err(DbError::from)?;
                            let insert_stmt = tx
                                .prepare_cached(pgsql_query("insert-tags")?)
                                .await
                                .map_err(DbError::from)?;
                            for tag in tags {
                                tx.execute(&insert_stmt, &[&uid, tag])
                                    .await
                                    .map_err(DbError::from)?;
                            }
                        }
                        write_attribute_index(tx, uid, attributes).await?;
                        uids.push(uid.clone());
                    }
                    AtomicOperation::UpdateState((uid, state)) => {
                        insert_state_event(tx, uid, *state).await?;
                        uids.push(uid.clone());
                    }
                    AtomicOperation::ResetState((uid, state)) => {
                        tombstone_state_events(tx, uid).await?;
                        insert_state_event(tx, uid, *state).await?;
                        uids.push(uid.clone());
                    }
                    AtomicOperation::Upsert((uid, object, attributes, tags, state, domain)) => {
                        let object_json = serde_json::to_string(object).map_err(DbError::from)?;
                        let attrs_param = Json(attributes);
                        let wrapping_key_id = object.wrapping_key_uid();
                        tombstone_state_events(tx, uid).await?;
                        let stmt = tx
                            .prepare_cached(pgsql_query("upsert-object")?)
                            .await
                            .map_err(DbError::from)?;
                        let st = state.to_string();
                        let rows_affected = tx
                            .execute(
                                &stmt,
                                &[
                                    &uid,
                                    &object_json,
                                    &attrs_param,
                                    &st,
                                    &user,
                                    &wrapping_key_id,
                                    &domain,
                                ],
                            )
                            .await
                            .map_err(DbError::from)?;
                        if rows_affected == 0 {
                            return Err(DbError::Unauthorized(format!(
                                "User '{user}' does not own object '{uid}' and cannot overwrite it"
                            )));
                        }
                        insert_state_event(tx, uid, *state).await?;
                        if let Some(tags) = tags {
                            let delete_stmt = tx
                                .prepare_cached(pgsql_query("delete-tags")?)
                                .await
                                .map_err(DbError::from)?;
                            tx.execute(&delete_stmt, &[&uid])
                                .await
                                .map_err(DbError::from)?;
                            let insert_stmt = tx
                                .prepare_cached(pgsql_query("insert-tags")?)
                                .await
                                .map_err(DbError::from)?;
                            for tag in tags {
                                tx.execute(&insert_stmt, &[&uid, tag])
                                    .await
                                    .map_err(DbError::from)?;
                            }
                        }
                        write_attribute_index(tx, uid, attributes).await?;
                        uids.push(uid.clone());
                    }
                    AtomicOperation::Delete(uid) => {
                        delete_state_events(tx, uid).await?;
                        let d1 = tx
                            .prepare_cached(pgsql_query("delete-object")?)
                            .await
                            .map_err(DbError::from)?;
                        tx.execute(&d1, &[&uid]).await.map_err(DbError::from)?;
                        let d2 = tx
                            .prepare_cached(pgsql_query("delete-tags")?)
                            .await
                            .map_err(DbError::from)?;
                        tx.execute(&d2, &[&uid]).await.map_err(DbError::from)?;
                        delete_attribute_index(tx, uid).await?;
                        let d3 = tx
                            .prepare_cached(pgsql_query("delete-read-access-for-object")?)
                            .await
                            .map_err(DbError::from)?;
                        tx.execute(&d3, &[&uid]).await.map_err(DbError::from)?;
                        uids.push(uid.clone());
                    }
                }
            }
            Ok(uids)
        }

        pg_retry_tx!(self.pool, |tx| transact(&tx, user, operations).await)
    }

    async fn is_object_owned_by(&self, uid: &str, owner: &UserId) -> InterfaceResult<bool> {
        let owner_s: &str = owner;
        pg_retry!(self.pool, |client| {
            let stmt = client
                .prepare_cached(pgsql_query("has-row-objects")?)
                .await
                .map_err(|e| InterfaceError::from(DbError::from(e)))?;
            let row = client
                .query_opt(&stmt, &[&uid, &owner_s])
                .await
                .map_err(|e| InterfaceError::from(DbError::from(e)))?;
            Ok(row.is_some())
        })
    }

    async fn get_parameter(&self, name: &'static str) -> InterfaceResult<Option<String>> {
        pg_retry!(self.pool, |client| {
            let row = client
                .query_opt(pgsql_query("select-parameter")?, &[&name])
                .await
                .map_err(|e| InterfaceError::from(DbError::from(e)))?;
            row.map(|row| row.try_get::<usize, String>(0))
                .transpose()
                .map_err(|e| InterfaceError::from(DbError::from(e)))
        })
    }

    async fn set_parameter(&self, name: &'static str, value: &str) -> InterfaceResult<()> {
        Ok(DbParameters::set_parameter(self, name, value).await?)
    }

    async fn get_or_insert_parameter(
        &self,
        name: &'static str,
        value: &str,
    ) -> InterfaceResult<String> {
        pg_retry!(self.pool, |client| {
            client
                .execute(pgsql_query("insert-parameter-if-absent")?, &[&name, &value])
                .await
                .map_err(|e| InterfaceError::from(DbError::from(e)))?;
            let row = client
                .query_one(pgsql_query("select-parameter")?, &[&name])
                .await
                .map_err(|e| InterfaceError::from(DbError::from(e)))?;
            Ok(row.get::<usize, String>(0))
        })
    }

    async fn list_uids_for_tags(&self, tags: &HashSet<String>) -> InterfaceResult<HashSet<String>> {
        pg_retry!(self.pool, |client| {
            let mut tag_vec: Vec<String> = tags.iter().cloned().collect();
            tag_vec.sort();
            let tag_refs: Vec<&str> = tag_vec.iter().map(String::as_str).collect();
            let len_i32: i32 =
                i32::try_from(tags.len()).map_err(|e| InterfaceError::Db(e.to_string()))?;
            let stmt = client
                .prepare_cached(pgsql_query("list-uids-for-tags")?)
                .await
                .map_err(|e| InterfaceError::from(DbError::from(e)))?;
            let rows = client
                .query(&stmt, &[&&tag_refs[..], &len_i32])
                .await
                .map_err(|e| InterfaceError::from(DbError::from(e)))?;
            let mut out = HashSet::new();
            for r in rows {
                out.insert(r.get::<_, String>(0));
            }
            Ok(out)
        })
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
        let locate = query_from_attributes::<PgSqlPlaceholder>(
            researched_attributes,
            state,
            user,
            user_must_be_owner,
            vendor_id,
            options,
        )?;
        cosmian_logger::debug!("PG find query: {}", locate.sql);
        self.run_locate_query(&locate).await
    }

    async fn find_wrapped_by(
        &self,
        wrapping_key_uid: &str,
        user: &UserId,
    ) -> InterfaceResult<Vec<(String, State, Attributes)>> {
        let user_s: &str = user;
        pg_retry!(self.pool, |client| {
            let sql = pgsql_query("find-wrapped-by")?;
            let rows = client
                .query(sql, &[&wrapping_key_uid, &user_s])
                .await
                .map_err(|e| InterfaceError::from(DbError::from(e)))?;
            let mut out = Vec::with_capacity(rows.len());
            for row in rows {
                let uid: String = row.get(0);
                let state_str: String = row.get(1);
                let state = State::try_from(state_str.as_str())
                    .map_err(|e| InterfaceError::from(DbError::from(e)))?;
                let Json(attrs): Json<Attributes> = row
                    .try_get(2)
                    .map_err(|e| InterfaceError::from(DbError::from(e)))?;
                out.push((uid, state, attrs));
            }
            Ok(out)
        })
    }

    async fn find_all_wrapped_by(&self, wrapping_key_uid: &str) -> InterfaceResult<Vec<String>> {
        pg_retry!(self.pool, |client| {
            let sql = pgsql_query("select-ids-wrapped-by")?;
            let rows = client
                .query(sql, &[&wrapping_key_uid])
                .await
                .map_err(|e| InterfaceError::from(DbError::from(e)))?;
            Ok(rows.iter().map(|row| row.get::<_, String>(0)).collect())
        })
    }

    async fn find_due_for_rotation(
        &self,
        now: time::OffsetDateTime,
    ) -> InterfaceResult<Vec<(String, String)>> {
        pg_retry!(self.pool, |client| {
            let sql = crate::stores::sql::locate_query::find_due_for_rotation_query::<
                crate::stores::sql::locate_query::PgSqlPlaceholder,
            >();
            let rows = client
                .query(&sql, &[])
                .await
                .map_err(|e| InterfaceError::from(DbError::from(e)))?;
            Ok(filter_due_for_rotation(
                rows.iter().map(|row| {
                    let attrs = match row.try_get::<_, Json<Attributes>>(2) {
                        Ok(Json(a)) => a,
                        Err(_) => Attributes::default(),
                    };
                    (row.get(0), row.get(1), attrs)
                }),
                now,
            ))
        })
    }

    async fn find_by_rotate_name(
        &self,
        name: &str,
        generation: Option<i32>,
        owner: &UserId,
    ) -> InterfaceResult<Vec<(String, Attributes)>> {
        let name = name.to_owned();
        let owner = owner.to_owned();
        pg_retry!(self.pool, |client| {
            let locate = crate::stores::sql::locate_query::find_by_rotate_name_query::<
                crate::stores::sql::locate_query::PgSqlPlaceholder,
            >(&name, generation, &owner);
            let stmt = client
                .prepare(&locate.sql)
                .await
                .map_err(|e| InterfaceError::from(DbError::from(e)))?;
            let mut owned: Vec<Box<dyn ToSql + Sync>> = Vec::with_capacity(locate.params.len());
            for p in locate.params {
                match p {
                    crate::stores::sql::locate_query::LocateParam::Text(s) => {
                        owned.push(Box::new(s));
                    }
                    crate::stores::sql::locate_query::LocateParam::I64(i) => {
                        owned.push(Box::new(i));
                    }
                }
            }
            let params: Vec<&(dyn ToSql + Sync)> =
                owned.iter().map(std::convert::AsRef::as_ref).collect();
            let rows = client
                .query(&stmt, &params)
                .await
                .map_err(|e| InterfaceError::from(DbError::from(e)))?;
            let mut results = Vec::with_capacity(rows.len());
            for row in rows {
                let uid: String = row.get(0);
                let attrs: Attributes = match row.try_get::<_, Json<Attributes>>(1) {
                    Ok(Json(a)) => a,
                    Err(_) => Attributes::default(),
                };
                results.push((uid, attrs));
            }
            Ok(results)
        })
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
        let locate = query_all_from_attributes::<PgSqlPlaceholder>(
            researched_attributes,
            state,
            vendor_id,
            options,
        )?;
        cosmian_logger::debug!("PG find_all query: {}", locate.sql);
        self.run_locate_query(&locate).await
    }

    async fn count_all_non_destroyed(&self) -> InterfaceResult<u64> {
        pg_retry!(self.pool, |client| {
            let row = client
                .query_one(pgsql_query("count-all-non-destroyed")?, &[])
                .await
                .map_err(|e| InterfaceError::from(DbError::from(e)))?;
            let count: i64 = row.get(0);
            Ok(u64::try_from(count).unwrap_or(0))
        })
    }

    async fn reserve_gcm_invocations(
        &self,
        uid: &str,
        invocations: u64,
    ) -> InterfaceResult<Option<u64>> {
        if invocations > GCM_MAX_INVOCATIONS {
            return Ok(None);
        }
        // within the cap, so they fit an i64
        let (invocations, max) = (invocations.cast_signed(), GCM_MAX_INVOCATIONS.cast_signed());
        pg_retry!(self.pool, |client| {
            let row = client
                .query_opt(
                    pgsql_query("reserve-gcm-invocations")?,
                    &[&uid, &invocations, &max],
                )
                .await
                .map_err(|e| InterfaceError::from(DbError::from(e)))?;
            Ok(row.map(|row| row.get::<_, i64>(0).cast_unsigned()))
        })
    }

    async fn delete_gcm_invocations(&self, uid: &str) -> InterfaceResult<()> {
        pg_retry!(self.pool, |client| {
            client
                .execute(pgsql_query("delete-gcm-invocations")?, &[&uid])
                .await
                .map_err(|e| InterfaceError::from(DbError::from(e)))?;
            Ok(())
        })
    }

    async fn reserve_derivation(
        &self,
        master_uid: &str,
        keyset_base: &str,
        label_digest: &str,
        length_bits: u32,
        counter: u32,
    ) -> InterfaceResult<bool> {
        let length_bits = i32::try_from(length_bits).map_err(|e| {
            db_error!("derivation length {length_bits} bits does not fit the database column: {e}")
        })?;
        let counter = i64::from(counter);
        pg_retry!(self.pool, |client| {
            let inserted = client
                .execute(
                    pgsql_query("reserve-derivation")?,
                    &[
                        &master_uid,
                        &label_digest,
                        &length_bits,
                        &counter,
                        &keyset_base,
                    ],
                )
                .await
                .map_err(|e| InterfaceError::from(DbError::from(e)))?;
            Ok(inserted == 1)
        })
    }

    async fn max_derivation_counter(
        &self,
        keyset_base: &str,
        label_digest: &str,
        length_bits: u32,
    ) -> InterfaceResult<Option<u32>> {
        let length_bits = i32::try_from(length_bits).map_err(|e| {
            db_error!("derivation length {length_bits} bits does not fit the database column: {e}")
        })?;
        pg_retry!(self.pool, |client| {
            let row = client
                .query_one(
                    pgsql_query("max-derivation-counter")?,
                    &[&keyset_base, &label_digest, &length_bits],
                )
                .await
                .map_err(|e| InterfaceError::from(DbError::from(e)))?;
            row.get::<_, Option<i64>>(0)
                .map(u32::try_from)
                .transpose()
                .map_err(|e| {
                    InterfaceError::from(db_error!(
                        "stored derivation counter is out of range: {e}"
                    ))
                })
        })
    }

    async fn count_non_destroyed_keys(&self) -> InterfaceResult<u64> {
        pg_retry!(self.pool, |client| {
            // Filters on the ObjectType attribute; avoids parsing the object JSON.
            let row = client
                .query_one(pgsql_query("count-non-destroyed-keys")?, &[])
                .await
                .map_err(|e| InterfaceError::from(DbError::from(e)))?;
            let count: i64 = row.get(0);
            Ok(u64::try_from(count).unwrap_or(0))
        })
    }

    async fn key_inventory(&self) -> InterfaceResult<Vec<(KeyInventoryBucket, u64)>> {
        pg_retry!(self.pool, |client| {
            let rows = client
                .query(pgsql_query("key-inventory")?, &[])
                .await
                .map_err(|e| InterfaceError::from(DbError::from(e)))?;
            rows.iter()
                .map(|row| {
                    Ok(key_inventory_row(
                        row.try_get(0)?,
                        row.try_get(1)?,
                        row.try_get(2)?,
                        row.try_get(3)?,
                        row.try_get(4)?,
                    ))
                })
                .collect::<Result<Vec<_>, tokio_postgres::Error>>()
                .map_err(|e| InterfaceError::from(DbError::from(e)))
        })
    }

    async fn key_deactivation_dates(&self) -> InterfaceResult<Vec<time::OffsetDateTime>> {
        pg_retry!(self.pool, |client| {
            let rows = client
                .query(pgsql_query("key-deactivation-dates")?, &[])
                .await
                .map_err(|e| InterfaceError::from(DbError::from(e)))?;
            let raw = rows
                .iter()
                .map(|row| row.try_get::<_, String>(0))
                .collect::<Result<Vec<_>, tokio_postgres::Error>>()
                .map_err(|e| InterfaceError::from(DbError::from(e)))?;
            Ok(parse_deactivation_dates(raw))
        })
    }
}

impl DbParameters for PgPool {
    async fn get_parameter(&self, name: &str) -> DbResult<Option<String>> {
        let client = pg_get_client(&self.pool).await?;
        let parameters_exist: bool = client
            .query_one(pgsql_query("has-table-parameters")?, &[])
            .await
            .map_err(DbError::from)?
            .try_get(0)
            .map_err(DbError::from)?;
        if !parameters_exist {
            return Ok(None);
        }
        let row = client
            .query_opt(pgsql_query("select-parameter")?, &[&name])
            .await
            .map_err(DbError::from)?;
        row.map(|row| row.try_get(0).map_err(DbError::from))
            .transpose()
    }

    async fn set_parameter(&self, name: &str, value: &str) -> DbResult<()> {
        let client = pg_get_client(&self.pool).await?;
        let parameters_exist: bool = client
            .query_one(pgsql_query("has-table-parameters")?, &[])
            .await
            .map_err(DbError::from)?
            .try_get(0)
            .map_err(DbError::from)?;
        if !parameters_exist {
            client
                .batch_execute(pgsql_query("create-table-parameters")?)
                .await
                .map_err(DbError::from)?;
        }
        let sql = pgsql_query("upsert-parameter")?;
        client
            .execute(sql, &[&name, &value])
            .await
            .map_err(DbError::from)?;
        Ok(())
    }

    async fn delete_parameter(&self, name: &str) -> DbResult<()> {
        let client = pg_get_client(&self.pool).await?;
        let sql = pgsql_query("delete-parameter")?;
        client.execute(sql, &[&name]).await.map_err(DbError::from)?;
        Ok(())
    }
}

impl Migrate for PgPool {
    type MigrationLock = PgMigrationLock;

    const MIN_RECORDED_VERSION: Option<&'static str> = Some("5.0.0");
    // SQL databases stopped recording `db_version` on normal startup in 5.15.0 (#646).
    const UNVERSIONED_BASELINE: Option<&'static str> = Some("5.15.0");

    async fn has_data(&self) -> DbResult<bool> {
        let client = pg_get_client(&self.pool).await?;
        let table_exists: bool = client
            .query_one(pgsql_query("has-table-objects")?, &[])
            .await
            .map_err(DbError::from)?
            .try_get(0)
            .map_err(DbError::from)?;
        if !table_exists {
            return Ok(false);
        }
        Ok(client
            .query_opt(pgsql_query("has-objects")?, &[])
            .await
            .map_err(DbError::from)?
            .is_some())
    }

    async fn acquire_migration_lock(&self) -> DbResult<Self::MigrationLock> {
        // Detached, so the pool slot is freed while the session (and the lock) lives on.
        let client = deadpool_postgres::Object::take(pg_get_client(&self.pool).await?);
        let lock_query = pgsql_query("select-migration-advisory-lock")?;
        wait_for_migration_lock(
            "PostgreSQL advisory lock (1263358785, 2)",
            MIGRATION_LOCK_TIMEOUT,
            async || {
                client
                    .query_one(lock_query, &[])
                    .await
                    .and_then(|row| row.try_get(0))
                    .map_err(DbError::from)
            },
        )
        .await?;
        Ok(PgMigrationLock { _client: client })
    }

    async fn ensure_schema(&self, clear_database: bool) -> DbResult<()> {
        let started = std::time::Instant::now();
        let client = pg_get_client(&self.pool).await?;
        // Bootstrap schema if needed: create tables if they don't exist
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
            "create-index-derivation_reservations-keyset",
            "create-table-cluster-nodes",
            "create-table-event_subscriptions",
            "create-table-event_dead_letters",
            "create-table-event_expiry_warnings",
            "create-table-object_state_events",
            "create-table-object_state_event_tombstones",
            "create-table-object_creation_conflicts",
        ] {
            let sql = self.get_query(name)?;
            client.batch_execute(sql).await.map_err(DbError::from)?;
        }
        // Drop counters orphaned by an older KMS (downgrade then upgrade).
        timed_startup_step(&client, "purge-orphan-gcm-invocations").await?;
        // Erase the sealed record of ceremony activations revoked by an older KMS.
        timed_startup_step(&client, "tombstone-revoked-crypto-officer-activations").await?;
        // Add wrapping_key_id column if not present (idempotent).
        client
            .batch_execute(self.get_query("add-column-wrapping-key-id")?)
            .await
            .map_err(DbError::from)?;
        // Optimistic-locking version counter (idempotent).
        client
            .batch_execute(self.get_query("add-column-version")?)
            .await
            .map_err(DbError::from)?;
        // Authorization domain for OPA domain-scoped policies (idempotent).
        client
            .batch_execute(self.get_query("add-column-domain")?)
            .await
            .map_err(DbError::from)?;
        // Row write clock read by the lifecycle derive trigger (idempotent).
        client
            .batch_execute(self.get_query("add-column-written-at")?)
            .await
            .map_err(DbError::from)?;
        // Creation identity read by the derive trigger to stage discarded creations (idempotent).
        client
            .batch_execute(self.get_query("add-column-creation-id")?)
            .await
            .map_err(DbError::from)?;
        // End-of-life attributes snapshot read by the lifecycle merge trigger (idempotent).
        client
            .batch_execute(self.get_query("add-column-object_state_events-attributes")?)
            .await
            .map_err(DbError::from)?;
        // Creation of each lifecycle event, read by the derive trigger and the backfill (idempotent).
        client
            .batch_execute(self.get_query("add-column-object_state_events-creation-id")?)
            .await
            .map_err(DbError::from)?;
        // Add activated_by column to crypto_officer_activations (idempotent).
        // PostgreSQL supports ADD COLUMN IF NOT EXISTS since 9.6.
        client
            .batch_execute(self.get_query("add-column-co-activated-by")?)
            .await
            .map_err(DbError::from)?;
        // Unique partial index: at most one active activation record per user.
        // Prevents duplicate active records even under concurrent JoinSplitKey requests.
        client
            .batch_execute(self.get_query("create-unique-index-co-activations-active")?)
            .await
            .map_err(DbError::from)?;
        // Attribute indexes of a development build without INCLUDE (id): dropped here, recreated
        // by the loop below (the rows are kept, so no reindex).
        for row in client
            .query(
                self.get_query("select-object-attributes-indexes-without-include")?,
                &[],
            )
            .await
            .map_err(DbError::from)?
        {
            let drop = match row.get::<usize, &str>(0) {
                "idx_object_attributes_name_value" => "drop-index-object_attributes-lookup",
                "idx_object_attributes_name_num" => "drop-index-object_attributes-range",
                _ => continue,
            };
            timed_startup_step(&client, drop).await?;
        }
        // Create the read-path indexes (idempotent). PostgreSQL supports
        // `CREATE INDEX IF NOT EXISTS`, so these are safe to run on every start.
        // They are built synchronously: on a large existing table, the first start
        // after an upgrade blocks writes to `objects` while each new index builds.
        for name in [
            "create-index-objects-owner",
            "create-index-objects-state",
            "create-index-read_access-userid",
            "create-index-objects-wrapping-key-id",
            "create-index-tags-tag-id",
            "create-index-object_attributes-lookup",
            "create-index-object_attributes-range",
            "create-index-objects-rotate-lookup",
            "create-index-objects-rotate-auto",
            "create-index-objects-type-state",
            "create-index-object_state_events-object_id",
        ] {
            timed_startup_step(&client, name).await?;
        }
        // Phase 1 — Schema: real PRIMARY KEYs for logical replication (PostgreSQL only)
        // `tags` and `read_access` have UNIQUE constraints on nullable columns by default.
        // Logical replication requires a non-nullable PRIMARY KEY as REPLICA IDENTITY.
        let tags_has_pk = client
            .query_one(self.get_query("select-constraint-exists")?, &[&"tags_pkey"])
            .await
            .map_err(DbError::from)?
            .get::<usize, bool>(0);
        if !tags_has_pk {
            for name in [
                "phase1-tags-id-not-null",
                "phase1-tags-tag-not-null",
                "phase1-tags-pkey-index-reset",
                "phase1-tags-pkey-index",
                "phase1-tags-pkey",
                "phase1-tags-drop-unique",
            ] {
                timed_startup_step(&client, name).await?;
            }
        }

        let read_access_has_pk = client
            .query_one(
                self.get_query("select-constraint-exists")?,
                &[&"read_access_pkey"],
            )
            .await
            .map_err(DbError::from)?
            .get::<usize, bool>(0);
        if !read_access_has_pk {
            for name in [
                "phase1-read-access-id-not-null",
                "phase1-read-access-userid-not-null",
                "phase1-read-access-pkey-index-reset",
                "phase1-read-access-pkey-index",
                "phase1-read-access-pkey",
                "phase1-read-access-drop-unique",
            ] {
                timed_startup_step(&client, name).await?;
            }
        }

        let co_has_pk = client
            .query_one(
                self.get_query("select-constraint-exists")?,
                &[&"crypto_officer_activations_pkey"],
            )
            .await
            .map_err(DbError::from)?
            .get::<usize, bool>(0);
        if !co_has_pk {
            for name in [
                "phase1-co-activations-id",
                "phase1-co-activations-pkey-index-reset",
                "phase1-co-activations-pkey-index",
                "phase1-co-activations-pkey",
            ] {
                timed_startup_step(&client, name).await?;
            }
        }

        // Phase 2 — Object lifecycle state as an insert-only replicated event log.
        // Spock `last_update_wins` drops an incoming row whose commit timestamp is older than the
        // local row before any trigger runs, so a state stored on `objects` cannot converge.
        // Events are only ever inserted (never updated), so they never conflict; `objects.state`
        // (and the key material of a destroyed object) is derived from them by triggers marked
        // ENABLE ALWAYS so they also fire in replication apply sessions.
        // shortcut: events are never compacted; compaction needs cross-region coordination.
        install_object_state_event_log(&client).await?;

        // Reconcile with an older KMS (row 7): drop events of deleted objects, then give every
        // event-less object, or object whose state outran its events, one event with its state.
        // One set-based pass each, linear in the object and event counts.
        for name in [
            "purge-orphan-object-state-event-tombstones",
            "purge-orphan-object-state-events",
            "backfill-object-state-events",
        ] {
            timed_startup_step(&client, name).await?;
        }

        // Optionally clear any existing data (useful for tests)
        if clear_database {
            for name in [
                // Remove dependent rows first to avoid potential constraints if present
                "clean-table-read_access",
                "clean-table-tags",
                "clean-table-object_attributes",
                "clean-table-object_state_event_tombstones",
                "clean-table-object_state_events",
                "clean-table-object_creation_conflicts",
                "clean-table-objects",
                "clean-table-crls",
                "clean-table-ui_session_revocations",
                "clean-table-gcm_invocations",
                "clean-table-derivation_reservations",
                "clean-table-event_subscriptions",
                "clean-table-event_dead_letters",
                "clean-table-event_expiry_warnings",
            ] {
                let sql = self.get_query(name)?;
                client.batch_execute(sql).await.map_err(DbError::from)?;
            }
        }
        tracing::info!(elapsed = ?started.elapsed(), "PostgreSQL schema ensured");
        Ok(())
    }

    async fn apply_step(&self, step: MigrationStep) -> DbResult<()> {
        match step {
            MigrationStep::AttributesJsonb => self.convert_attributes_to_jsonb().await,
            MigrationStep::WrappingKeyIdBackfill => self.backfill_wrapping_key_id().await,
            MigrationStep::CertificateSerialTagBackfill => {
                self.backfill_certificate_serial_tags().await
            }
            MigrationStep::StoredStateSync => self.sync_stored_state().await,
        }
    }
}

#[async_trait(?Send)]
impl PermissionsStore for PgPool {
    async fn list_user_operations_granted(
        &self,
        user: &UserId,
    ) -> InterfaceResult<HashMap<String, (String, State, HashSet<KmipOperation>)>> {
        let user_s: &str = user;
        pg_retry!(self.pool, |client| {
            let stmt = client
                .prepare_cached(pgsql_query("select-objects-access-obtained")?)
                .await
                .map_err(|e| InterfaceError::from(DbError::from(e)))?;
            let rows = client
                .query(&stmt, &[&user_s])
                .await
                .map_err(|e| InterfaceError::from(DbError::from(e)))?;
            let mut map = HashMap::with_capacity(rows.len());
            for row in rows {
                let id: String = row.get(0);
                let owner: String = row.get(1);
                let state_str: String = row.get(2);
                let state = State::try_from(state_str.as_str())
                    .map_err(|e| InterfaceError::Db(e.to_string()))?;
                let Json(perms): Json<HashSet<KmipOperation>> = row
                    .try_get(3)
                    .map_err(|e| InterfaceError::from(DbError::from(e)))?;
                merge_granted_operations(&mut map, id, owner, state, perms);
            }
            Ok(map)
        })
    }

    async fn list_object_operations_granted(
        &self,
        uid: &str,
    ) -> InterfaceResult<HashMap<String, HashSet<KmipOperation>>> {
        pg_retry!(self.pool, |client| {
            let stmt = client
                .prepare_cached(pgsql_query("select-rows-read_access-with-object-id")?)
                .await
                .map_err(|e| InterfaceError::from(DbError::from(e)))?;
            let rows = client
                .query(&stmt, &[&uid])
                .await
                .map_err(|e| InterfaceError::from(DbError::from(e)))?;
            let mut map = HashMap::with_capacity(rows.len());
            for row in rows {
                let userid: String = row.get(0);
                let Json(ops): Json<HashSet<KmipOperation>> = row
                    .try_get(1)
                    .map_err(|e| InterfaceError::from(DbError::from(e)))?;
                map.insert(userid, ops);
            }
            Ok(map)
        })
    }

    async fn grant_operations(
        &self,
        uid: &str,
        user: &UserId,
        operations: HashSet<KmipOperation>,
    ) -> InterfaceResult<()> {
        let user_s: &str = user;
        // Merge with existing permissions (this read is itself retried)
        let existing = self.list_user_operations_on_object(uid, user, true).await?;
        let mut combined = existing;
        combined.extend(operations);
        pg_retry!(self.pool, |client| {
            let json = Json(&combined);
            let stmt = client
                .prepare_cached(pgsql_query("upsert-row-read_access")?)
                .await
                .map_err(|e| InterfaceError::from(DbError::from(e)))?;
            client
                .execute(&stmt, &[&uid, &user_s, &json])
                .await
                .map_err(|e| InterfaceError::from(DbError::from(e)))?;
            Ok(())
        })
    }

    async fn remove_operations(
        &self,
        uid: &str,
        user: &UserId,
        operations: HashSet<KmipOperation>,
    ) -> InterfaceResult<()> {
        let user_s: &str = user;
        let current = self.list_user_operations_on_object(uid, user, true).await?;
        let remaining: HashSet<KmipOperation> = current.difference(&operations).copied().collect();
        pg_retry!(self.pool, |client| {
            if remaining.is_empty() {
                let d = client
                    .prepare_cached(pgsql_query("delete-rows-read_access")?)
                    .await
                    .map_err(|e| InterfaceError::from(DbError::from(e)))?;
                client
                    .execute(&d, &[&uid, &user_s])
                    .await
                    .map_err(|e| InterfaceError::from(DbError::from(e)))?;
                return Ok(());
            }
            let json = Json(&remaining);
            let u = client
                .prepare_cached(pgsql_query("update-rows-read_access-with-permission")?)
                .await
                .map_err(|e| InterfaceError::from(DbError::from(e)))?;
            client
                .execute(&u, &[&uid, &user_s, &json])
                .await
                .map_err(|e| InterfaceError::from(DbError::from(e)))?;
            Ok(())
        })
    }

    async fn list_user_operations_on_object(
        &self,
        uid: &str,
        user: &UserId,
        no_inherited_access: bool,
    ) -> InterfaceResult<HashSet<KmipOperation>> {
        let user_s: &str = user;
        pg_retry!(self.pool, |client| {
            let stmt = client
                .prepare_cached(pgsql_query("select-user-accesses-for-object")?)
                .await
                .map_err(|e| InterfaceError::from(DbError::from(e)))?;
            let mut perms: HashSet<KmipOperation> = client
                .query_opt(&stmt, &[&uid, &user_s])
                .await
                .map_err(|e| InterfaceError::from(DbError::from(e)))?
                .map(|row| {
                    row.try_get::<_, Json<HashSet<KmipOperation>>>(0)
                        .map(|Json(p)| p)
                })
                .transpose()
                .map_err(|e| InterfaceError::from(DbError::from(e)))?
                .unwrap_or_default();
            if !no_inherited_access
                && user != "*"
                && let Some(row) = client
                    .query_opt(&stmt, &[&uid, &"*"])
                    .await
                    .map_err(|e| InterfaceError::from(DbError::from(e)))?
            {
                let Json(all): Json<HashSet<KmipOperation>> = row
                    .try_get(0)
                    .map_err(|e| InterfaceError::from(DbError::from(e)))?;
                perms.extend(all);
            }
            Ok(perms)
        })
    }

    async fn activate_crypto_officer_ceremony(
        &self,
        sealed_record: &str,
        activated_by: &str,
        revoked_by: &str,
    ) -> InterfaceResult<()> {
        let sealed = sealed_record.to_owned();
        let activated_by_s = activated_by.to_owned();
        let revoked_by_s = revoked_by.to_owned();
        pg_retry_tx!(self.pool, |tx| {
            // Revoke only this user's prior active record, then insert the new one.
            let revoke_stmt = tx
                .prepare(pgsql_query("revoke-crypto-officer-activation")?)
                .await
                .map_err(|e| InterfaceError::from(DbError::from(e)))?;
            tx.execute(
                &revoke_stmt,
                &[&revoked_by_s.as_str(), &activated_by_s.as_str()],
            )
            .await
            .map_err(|e| InterfaceError::from(DbError::from(e)))?;
            let insert_stmt = tx
                .prepare(pgsql_query("insert-crypto-officer-activation")?)
                .await
                .map_err(|e| InterfaceError::from(DbError::from(e)))?;
            tx.execute(&insert_stmt, &[&sealed.as_str(), &activated_by_s.as_str()])
                .await
                .map_err(|e| InterfaceError::from(DbError::from(e)))?;
            Ok::<(), InterfaceError>(())
        })
    }

    async fn get_crypto_officer_activation_by(
        &self,
        user: &str,
    ) -> InterfaceResult<Option<String>> {
        pg_retry!(self.pool, |client| {
            let stmt = client
                .prepare(pgsql_query("select-active-crypto-officer-activation-by")?)
                .await
                .map_err(|e| InterfaceError::from(DbError::from(e)))?;
            let row = client
                .query_opt(&stmt, &[&user])
                .await
                .map_err(|e| InterfaceError::from(DbError::from(e)))?;
            Ok(row.map(|row| row.get(0)))
        })
    }

    async fn is_any_crypto_officer_activated(&self) -> InterfaceResult<bool> {
        pg_retry!(self.pool, |client| {
            let stmt = client
                .prepare(pgsql_query("select-any-active-crypto-officer-activation")?)
                .await
                .map_err(|e| InterfaceError::from(DbError::from(e)))?;
            let row = client
                .query_one(&stmt, &[])
                .await
                .map_err(|e| InterfaceError::from(DbError::from(e)))?;
            let count: i64 = row.get(0);
            Ok(count > 0)
        })
    }

    async fn revoke_crypto_officer_activation(
        &self,
        revoked_by: &str,
        activated_by: &str,
    ) -> InterfaceResult<()> {
        pg_retry!(self.pool, |client| {
            let stmt = client
                .prepare(pgsql_query("revoke-crypto-officer-activation")?)
                .await
                .map_err(|e| InterfaceError::from(DbError::from(e)))?;
            client
                .execute(&stmt, &[&revoked_by, &activated_by])
                .await
                .map_err(|e| InterfaceError::from(DbError::from(e)))?;
            Ok(())
        })
    }

    async fn upsert_crl(
        &self,
        issuer_id: &str,
        crl_der: &[u8],
        crl_number: u64,
        generated_at: &str,
        next_update: &str,
    ) -> InterfaceResult<bool> {
        let crl_number_i = crl_number_to_sql(crl_number);
        pg_retry!(self.pool, |client| {
            let stmt = client
                .prepare(pgsql_query("upsert-crl")?)
                .await
                .map_err(|e| InterfaceError::from(DbError::from(e)))?;
            // 0 rows: the `DO UPDATE … WHERE` kept a stored CRL with a CRL Number ≥ this one.
            let rows = client
                .execute(
                    &stmt,
                    &[
                        &issuer_id,
                        &crl_der,
                        &crl_number_i,
                        &generated_at,
                        &next_update,
                    ],
                )
                .await
                .map_err(|e| InterfaceError::from(DbError::from(e)))?;
            Ok(rows > 0)
        })
    }

    async fn get_crl(&self, issuer_id: &str) -> InterfaceResult<Option<(Vec<u8>, String)>> {
        pg_retry!(self.pool, |client| {
            let stmt = client
                .prepare(pgsql_query("select-crl")?)
                .await
                .map_err(|e| InterfaceError::from(DbError::from(e)))?;
            let rows = client
                .query(&stmt, &[&issuer_id])
                .await
                .map_err(|e| InterfaceError::from(DbError::from(e)))?;
            Ok(rows.first().map(|row| {
                let der: Vec<u8> = row.get(0);
                let generated_at: String = row.get(1);
                (der, generated_at)
            }))
        })
    }

    async fn list_crl_issuers(&self) -> InterfaceResult<Vec<(String, String)>> {
        pg_retry!(self.pool, |client| {
            let stmt = client
                .prepare(pgsql_query("list-crl-issuers")?)
                .await
                .map_err(|e| InterfaceError::from(DbError::from(e)))?;
            let rows = client
                .query(&stmt, &[])
                .await
                .map_err(|e| InterfaceError::from(DbError::from(e)))?;
            Ok(rows
                .iter()
                .map(|row| {
                    let issuer_id: String = row.get(0);
                    let next_update: String = row.get(1);
                    (issuer_id, next_update)
                })
                .collect())
        })
    }

    async fn get_max_crl_number(&self) -> InterfaceResult<Option<u64>> {
        pg_retry!(self.pool, |client| {
            let rows = client
                .query(pgsql_query("select-max-crl-number")?, &[])
                .await
                .map_err(|e| InterfaceError::from(DbError::from(e)))?;
            // MAX() returns one row; the value is NULL when the table is empty.
            let max: Option<i64> = rows.first().and_then(|row| row.get::<_, Option<i64>>(0));
            Ok(max.map(crl_number_from_sql))
        })
    }

    async fn revoke_ui_session(&self, sid: &str, expires_at: i64, now: i64) -> InterfaceResult<()> {
        pg_retry!(self.pool, |client| {
            client
                .execute(
                    pgsql_query("insert-ui-session-revocation")?,
                    &[&sid, &expires_at],
                )
                .await
                .map_err(|e| InterfaceError::from(DbError::from(e)))?;
            // Housekeeping only: a failed purge must not lose the revocation just written.
            if let Err(e) = client
                .execute(pgsql_query("purge-ui-session-revocations")?, &[&now])
                .await
            {
                tracing::warn!(
                    "Failed to purge expired UI session revocations: {}",
                    DbError::from(e)
                );
            }
            Ok(())
        })
    }

    async fn is_ui_session_revoked(&self, sid: &str) -> InterfaceResult<bool> {
        pg_retry!(self.pool, |client| {
            let rows = client
                .query(pgsql_query("select-ui-session-revocation")?, &[&sid])
                .await
                .map_err(|e| InterfaceError::from(DbError::from(e)))?;
            Ok(!rows.is_empty())
        })
    }

    async fn insert_event_subscription(&self, row: &EventSubscriptionRow) -> InterfaceResult<()> {
        pg_retry!(self.pool, |client| {
            client
                .execute(
                    pgsql_query("insert-event-subscription")?,
                    &[&row.id, &row.owner, &row.definition, &row.created_at],
                )
                .await
                .map_err(|e| InterfaceError::from(DbError::from(e)))?;
            Ok(())
        })
    }

    async fn list_event_subscriptions(&self) -> InterfaceResult<Vec<EventSubscriptionRow>> {
        pg_retry!(self.pool, |client| {
            let rows = client
                .query(pgsql_query("list-event-subscriptions")?, &[])
                .await
                .map_err(|e| InterfaceError::from(DbError::from(e)))?;
            Ok(rows
                .iter()
                .map(|r| EventSubscriptionRow {
                    id: r.get(0),
                    owner: r.get(1),
                    definition: r.get(2),
                    created_at: r.get(3),
                })
                .collect())
        })
    }

    async fn delete_event_subscription(&self, id: &str) -> InterfaceResult<bool> {
        async fn transact(tx: &deadpool_postgres::Transaction<'_>, id: &str) -> DbResult<bool> {
            if tx
                .execute(pgsql_query("delete-event-subscription")?, &[&id])
                .await?
                == 0
            {
                return Ok(false);
            }
            tx.execute(
                pgsql_query("delete-event-dead-letters-of-subscription")?,
                &[&id],
            )
            .await?;
            Ok(true)
        }

        pg_retry_tx!(self.pool, |tx| transact(&tx, id).await)
    }

    async fn insert_event_dead_letter(
        &self,
        row: &EventDeadLetterRow,
        purge_before: i64,
    ) -> InterfaceResult<()> {
        pg_retry!(self.pool, |client| {
            client
                .execute(
                    pgsql_query("insert-event-dead-letter")?,
                    &[
                        &row.id,
                        &row.subscription_id,
                        &row.event,
                        &row.attempts,
                        &row.last_error,
                        &row.failed_at,
                    ],
                )
                .await
                .map_err(|e| InterfaceError::from(DbError::from(e)))?;
            // Housekeeping only: a failed purge must not lose the dead letter just written.
            if let Err(e) = client
                .execute(pgsql_query("purge-event-dead-letters")?, &[&purge_before])
                .await
            {
                tracing::warn!(
                    "Failed to purge old event dead letters: {}",
                    DbError::from(e)
                );
            }
            Ok(())
        })
    }

    async fn list_event_dead_letters(
        &self,
        limit: u32,
    ) -> InterfaceResult<Vec<EventDeadLetterRow>> {
        pg_retry!(self.pool, |client| {
            let rows = client
                .query(
                    pgsql_query("list-event-dead-letters")?,
                    &[&i64::from(limit)],
                )
                .await
                .map_err(|e| InterfaceError::from(DbError::from(e)))?;
            Ok(rows
                .iter()
                .map(|r| EventDeadLetterRow {
                    id: r.get(0),
                    subscription_id: r.get(1),
                    event: r.get(2),
                    attempts: r.get(3),
                    last_error: r.get(4),
                    failed_at: r.get(5),
                })
                .collect())
        })
    }

    async fn delete_event_dead_letter(&self, id: &str) -> InterfaceResult<bool> {
        pg_retry!(self.pool, |client| {
            let deleted = client
                .execute(pgsql_query("delete-event-dead-letter")?, &[&id])
                .await
                .map_err(|e| InterfaceError::from(DbError::from(e)))?;
            Ok(deleted > 0)
        })
    }

    async fn claim_expiry_warning(
        &self,
        uid: &str,
        threshold_days: i64,
        now: i64,
        purge_before: i64,
    ) -> InterfaceResult<bool> {
        pg_retry!(self.pool, |client| {
            // Housekeeping only: a failed purge must not prevent the claim.
            if let Err(e) = client
                .execute(
                    pgsql_query("purge-event-expiry-warnings")?,
                    &[&purge_before],
                )
                .await
            {
                tracing::warn!("Failed to purge old expiry warnings: {}", DbError::from(e));
            }
            let claimed = client
                .execute(
                    pgsql_query("claim-event-expiry-warning")?,
                    &[&uid, &threshold_days, &now],
                )
                .await
                .map_err(|e| InterfaceError::from(DbError::from(e)))?;
            Ok(claimed > 0)
        })
    }
}

// ---------------------------------------------------------------------------
// Multi-host URL helpers
// ---------------------------------------------------------------------------

/// SSL-related query parameters that are handled via `MakeTlsConnector`
/// and must be stripped from the URL before passing to `deadpool-postgres`.
const SSL_PARAMS: &[&str] = &["sslmode", "sslrootcert", "sslcert", "sslkey"];

/// Extract query parameters from a `PostgreSQL` connection URL by splitting on `?`/`&`.
/// This avoids `Url::parse()` which cannot handle multi-host connection strings.
pub(crate) fn extract_query_params(url: &str) -> HashMap<String, String> {
    let mut params = HashMap::new();
    if let Some(query_start) = url.find('?') {
        let query = &url[query_start + 1..];
        for pair in query.split('&') {
            if let Some((key, value)) = pair.split_once('=') {
                params.insert(key.to_owned(), value.to_owned());
            }
        }
    }
    params
}

/// Rebuild the connection URL, removing only SSL-related query parameters.
/// Other parameters like `target_session_attrs` are preserved for `tokio-postgres`.
pub(crate) fn rebuild_url_without_ssl_params(
    url: &str,
    params: &HashMap<String, String>,
) -> String {
    let base = url.split('?').next().unwrap_or(url);
    let non_ssl_params: Vec<String> = params
        .iter()
        .filter(|(k, _)| !SSL_PARAMS.contains(&k.as_str()))
        .map(|(k, v)| format!("{k}={v}"))
        .collect();
    if non_ssl_params.is_empty() {
        base.to_owned()
    } else {
        format!("{}?{}", base, non_ssl_params.join("&"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A server that accepts TCP but never answers must fail `instantiate`, not hang it.
    #[tokio::test]
    async fn silent_server_fails_instead_of_hanging() -> Result<(), Box<dyn std::error::Error>> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();
        // Keep every accepted socket open and unanswered.
        let acceptor = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let _held = stream;
                    std::future::pending::<()>().await;
                });
            }
        });
        let url = format!("postgresql://kms:kms@127.0.0.1:{port}/kms");
        let res = tokio::time::timeout(
            std::time::Duration::from_secs(15),
            PgPool::instantiate(&url, false, None),
        )
        .await;
        acceptor.abort();
        match res {
            Ok(Err(_)) => Ok(()),
            Ok(Ok(_)) => Err("connected to a silent server".into()),
            Err(_) => Err("PgPool::instantiate hung past 15 s".into()),
        }
    }

    #[test]
    fn test_extract_query_params_single_host() {
        let url = "localhost:5432/kms?sslmode=require";
        let params = extract_query_params(url);
        assert_eq!(params.get("sslmode"), Some(&"require".to_owned()));
        assert_eq!(params.len(), 1);
    }

    #[test]
    fn test_extract_query_params_multi_host() {
        let url = "host1:5432,host2:5432/kms?target_session_attrs=read-write&sslmode=require";
        let params = extract_query_params(url);
        assert_eq!(
            params.get("target_session_attrs"),
            Some(&"read-write".to_owned())
        );
        assert_eq!(params.get("sslmode"), Some(&"require".to_owned()));
        assert_eq!(params.len(), 2);
    }

    #[test]
    fn test_extract_query_params_no_params() {
        let url = "localhost:5432/kms";
        let params = extract_query_params(url);
        assert!(params.is_empty());
    }

    #[test]
    fn test_rebuild_url_strips_only_ssl_params() {
        let url = "host1:5432,host2:5432/kms?target_session_attrs=read-write&sslmode=require&sslrootcert=/path/ca.pem";
        let params = extract_query_params(url);
        let clean = rebuild_url_without_ssl_params(url, &params);
        assert_eq!(
            clean,
            "host1:5432,host2:5432/kms?target_session_attrs=read-write"
        );
    }

    #[test]
    fn test_rebuild_url_all_ssl_params_stripped() {
        let url =
            "localhost:5432/kms?sslmode=require&sslcert=/c.pem&sslkey=/k.pem&sslrootcert=/ca.pem";
        let params = extract_query_params(url);
        let clean = rebuild_url_without_ssl_params(url, &params);
        assert_eq!(clean, "localhost:5432/kms");
    }

    #[test]
    fn test_rebuild_url_preserves_non_ssl_params() {
        let url = "localhost:5432/kms?target_session_attrs=read-write&application_name=cosmian_kms";
        let params = extract_query_params(url);
        let clean = rebuild_url_without_ssl_params(url, &params);
        // Both non-SSL params should be preserved (order may vary)
        assert!(clean.contains("target_session_attrs=read-write"));
        assert!(clean.contains("application_name=cosmian_kms"));
        assert!(clean.starts_with("localhost:5432/kms?"));
    }

    #[test]
    fn test_rebuild_url_no_params() {
        let url = "localhost:5432/kms";
        let params = extract_query_params(url);
        let clean = rebuild_url_without_ssl_params(url, &params);
        assert_eq!(clean, url);
    }

    #[test]
    fn test_prepare_pg_connection_maps_sslmode() {
        use tokio_postgres::config::SslMode;
        let verify_ca = format!(
            "sslmode=verify-ca&sslrootcert={}/../../test_data/certificates/client_server/ca/ca.crt",
            env!("CARGO_MANIFEST_DIR")
        );

        let cases = [
            ("", SslMode::Prefer),
            ("sslmode=disable", SslMode::Disable),
            // `disable` never touches the certificate files.
            (
                "sslmode=disable&sslrootcert=/nonexistent/ca.pem",
                SslMode::Disable,
            ),
            ("sslmode=allow", SslMode::Prefer),
            ("sslmode=prefer", SslMode::Prefer),
            ("sslmode=require", SslMode::Require),
            (verify_ca.as_str(), SslMode::Require),
            ("sslmode=verify-full", SslMode::Require),
            // `sslmode` appended after other params.
            (
                "target_session_attrs=read-write&sslmode=verify-full",
                SslMode::Require,
            ),
        ];
        for (query, expected) in cases {
            let url = format!("postgresql://u:p@localhost/db?{query}");
            let mode = prepare_pg_connection(&url)
                .ok()
                .and_then(|(url, _)| url.parse::<tokio_postgres::Config>().ok())
                .map(|c| c.get_ssl_mode());
            assert_eq!(mode, Some(expected), "query: {query}");
        }
    }

    #[test]
    fn test_prepare_pg_connection_rejects_unknown_sslmode_without_leaking_url() {
        for bad in ["Require", "verify_full", "bogus", ""] {
            let url = format!("postgresql://u:s3cret-pw@localhost/db?sslmode={bad}");
            let message = prepare_pg_connection(&url)
                .err()
                .map_or_else(String::new, |e| e.to_string());
            assert!(message.contains("sslmode"), "'{bad}' accepted: {message}");
            assert!(!message.contains("s3cret-pw"), "message: {message}");
        }
    }

    #[test]
    fn test_pg_url_verifies_server_cert() {
        let base = "postgresql://u:p@h/db";
        for (query, verified) in [
            ("", false),
            ("?sslmode=disable", false),
            ("?sslmode=prefer", false),
            ("?sslmode=require", false),
            ("?sslmode=require&sslrootcert=/ca.pem", true),
            ("?sslmode=verify-ca&sslrootcert=/ca.pem", true),
            ("?sslmode=verify-full&sslrootcert=/ca.pem", true),
        ] {
            assert_eq!(
                pg_url_verifies_server_cert(&format!("{base}{query}")),
                verified,
                "{query}"
            );
        }
    }

    #[test]
    fn test_verify_ca_without_sslrootcert_is_rejected() {
        // libpq refuses `verify-ca` with no root certificate; the system store must not stand in.
        for url in [
            "postgresql://u:s3cret-pw@localhost/db?sslmode=verify-ca",
            "postgresql://u:s3cret-pw@localhost/db?sslmode=verify-ca&sslcert=/c.pem",
        ] {
            let message = prepare_pg_connection(url)
                .err()
                .map_or_else(String::new, |e| e.to_string());
            assert!(message.contains("sslrootcert"), "{url} accepted: {message}");
            assert!(!message.contains("s3cret-pw"), "message: {message}");
            assert!(!pg_url_verifies_server_cert(url), "{url}");
        }
        // `verify-full` keeps using the default store with the hostname check (5.28.0 behavior).
        let verify_full =
            prepare_pg_connection("postgresql://u:p@localhost/db?sslmode=verify-full")
                .map(|_| ())
                .map_err(|e| e.to_string());
        assert_eq!(verify_full, Ok(()));
        assert!(pg_url_verifies_server_cert(
            "postgresql://u:p@localhost/db?sslmode=verify-full"
        ));
    }

    #[test]
    fn test_prepare_pg_connection_bad_ca_file_errors() {
        let result = prepare_pg_connection(
            "postgresql://u:p@localhost/db?sslmode=verify-ca&sslrootcert=/nonexistent/ca.pem",
        );
        assert!(result.is_err());
    }

    #[test]
    fn test_multi_host_url_preserved_in_rebuild() {
        let url = "host1:5432,host2:5433,host3:5434/kms?target_session_attrs=read-write";
        let params = extract_query_params(url);
        let clean = rebuild_url_without_ssl_params(url, &params);
        assert_eq!(clean, url);
    }

    #[test]
    fn test_pg_retry_backoff_ms() {
        assert_eq!(pg_retry_backoff_ms(0), 50); // 50 * 2^0
        assert_eq!(pg_retry_backoff_ms(1), 100); // 50 * 2^1
        assert_eq!(pg_retry_backoff_ms(5), 1600); // 50 * 2^5
        assert_eq!(pg_retry_backoff_ms(6), 3200); // 50 * 2^6 (capped at PG_MAX_RETRIES)
        assert_eq!(pg_retry_backoff_ms(100), 3200); // capped
    }

    // Regression test for issue #1027: the pooled connection must be released
    // before sleeping through the retry back-off, not held across it.
    // A size-1 pool pins to one connection, so if `pool.status().available`
    // never reports idle while a retryable transaction backs off, it's held.
    #[ignore = "Requires a running PostgreSQL instance"]
    #[tokio::test]
    async fn pg_connection_released_during_backoff() -> DbResult<()> {
        let postgres_url =
            option_env!("KMS_POSTGRES_URL").unwrap_or("postgresql://kms:kms@127.0.0.1:5432/kms");
        let pg = PgPool::instantiate(postgres_url, true, Some(1)).await?;

        let pool_for_task = pg.pool.clone();
        let handle: tokio::task::JoinHandle<InterfaceResult<()>> = tokio::spawn(async move {
            pg_retry_tx!(pool_for_task, |tx| {
                tx.batch_execute(
                    "DO $$ BEGIN RAISE EXCEPTION 'simulated deadlock detected' USING \
                     ERRCODE = '40001'; END $$;",
                )
                .await
                .map_err(|e| InterfaceError::from(DbError::from(e)))
            })
        });

        let mut idle_samples = 0_usize;
        let mut total_samples = 0_usize;
        while !handle.is_finished() {
            total_samples += 1;
            if pg.pool.status().available >= 1 {
                idle_samples += 1;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        // Exhausts all retries and ends in an error — expected, only the
        // connection-holding behavior along the way is under test here.
        drop(handle.await);

        if idle_samples * 2 <= total_samples.max(1) {
            return Err(DbError::DatabaseError(format!(
                "pool reported idle in only {idle_samples}/{total_samples} samples — \
                 connection appears held during back-off sleep"
            )));
        }

        Ok(())
    }

    /// Attribute indexes created by a development build without `INCLUDE (id)` are recreated
    /// with it at the next start.
    #[ignore = "Requires a running PostgreSQL instance"]
    #[tokio::test]
    async fn test_db_postgresql_object_attributes_indexes_upgraded() -> DbResult<()> {
        let postgres_url =
            option_env!("KMS_POSTGRES_URL").unwrap_or("postgresql://kms:kms@127.0.0.1:5432/kms");
        let pg = PgPool::instantiate(postgres_url, true, Some(1)).await?;
        pg_get_client(&pg.pool)
            .await?
            .batch_execute(
                "DROP INDEX idx_object_attributes_name_value; \
                 DROP INDEX idx_object_attributes_name_num; \
                 CREATE INDEX idx_object_attributes_name_value ON object_attributes (name, value, id); \
                 CREATE INDEX idx_object_attributes_name_num ON object_attributes (name, num, id) WHERE num IS NOT NULL;",
            )
            .await
            .map_err(DbError::from)?;
        drop(pg);
        let pg = PgPool::instantiate(postgres_url, false, Some(1)).await?;
        let client = pg_get_client(&pg.pool).await?;
        for name in [
            "idx_object_attributes_name_value",
            "idx_object_attributes_name_num",
        ] {
            let def: String = client
                .query_one(
                    "SELECT indexdef FROM pg_indexes WHERE schemaname = current_schema() \
                     AND tablename = 'object_attributes' AND indexname = $1",
                    &[&name],
                )
                .await
                .map_err(DbError::from)?
                .get(0);
            crate::db_ensure!(def.contains("INCLUDE (id)"), "{name} not upgraded: {def}");
        }
        Ok(())
    }

    // ---- Live TLS tests: `postgres` (plaintext) and `postgres-mtls` (ssl=on, server cert
    // CN=postgres, no SAN) from docker-compose.yml ----

    fn plain_pg_url() -> &'static str {
        option_env!("KMS_POSTGRES_URL").unwrap_or("postgresql://kms:kms@127.0.0.1:5432/kms")
    }

    fn mtls_pg_url() -> &'static str {
        option_env!("KMS_POSTGRES_MTLS_URL").unwrap_or("postgresql://kms:kms@127.0.0.1:5433/kms")
    }

    fn test_cert(relative: &str) -> String {
        format!(
            "{}/../../test_data/certificates/{relative}",
            env!("CARGO_MANIFEST_DIR")
        )
    }

    /// `base` with its host optionally replaced and `params` appended as query pairs.
    fn pg_tls_url(base: &str, host: Option<&str>, params: &[(&str, &str)]) -> DbResult<String> {
        let mut url = url::Url::parse(base).map_err(|e| db_error!(e))?;
        if let Some(host) = host {
            url.set_host(Some(host)).map_err(|e| db_error!(e))?;
        }
        url.query_pairs_mut().extend_pairs(params);
        Ok(url.into())
    }

    /// Connects through `prepare_pg_connection` and reports `pg_stat_ssl.ssl` for the session.
    async fn pg_session_uses_tls(url: &str) -> Result<bool, String> {
        let (url, tls) = prepare_pg_connection(url).map_err(|e| e.to_string())?;
        let (client, connection) = tokio_postgres::connect(&url, tls)
            .await
            .map_err(|e| e.to_string())?;
        tokio::spawn(connection);
        let sql = pgsql_queries()
            .map_err(|e| e.to_string())?
            .get("select-pg-backend-ssl")
            .ok_or_else(|| "select-pg-backend-ssl SQL query can't be found".to_owned())?;
        client
            .query_one(sql, &[])
            .await
            .map(|row| row.get(0))
            .map_err(|e| e.to_string())
    }

    #[ignore = "Requires running `postgres` and `postgres-mtls` docker-compose services"]
    #[tokio::test]
    async fn test_db_postgresql_tls_sslmode_matrix() -> DbResult<()> {
        let ca = test_cert("client_server/ca/ca.crt");
        let wrong_ca = test_cert("chain/root/ca/certs/ca.cert.pem");
        let (plain, mtls) = (plain_pg_url(), mtls_pg_url());

        // `Some(ssl)`: connection accepted with `pg_stat_ssl.ssl == ssl`; `None`: refused
        // during the TLS handshake (a server that is down would not match).
        let cases: Vec<(&str, String, Option<bool>)> = vec![
            (
                "require vs plaintext server",
                pg_tls_url(plain, None, &[("sslmode", "require")])?,
                None,
            ),
            (
                "prefer vs plaintext server",
                pg_tls_url(plain, None, &[("sslmode", "prefer")])?,
                Some(false),
            ),
            (
                "require vs TLS server",
                pg_tls_url(mtls, None, &[("sslmode", "require")])?,
                Some(true),
            ),
            (
                "require + wrong CA vs TLS server (chain checked once a root cert is given)",
                pg_tls_url(
                    mtls,
                    None,
                    &[("sslmode", "require"), ("sslrootcert", &wrong_ca)],
                )?,
                None,
            ),
            (
                "verify-ca + right CA, hostname mismatch ignored",
                pg_tls_url(
                    mtls,
                    None,
                    &[("sslmode", "verify-ca"), ("sslrootcert", &ca)],
                )?,
                Some(true),
            ),
            (
                "verify-ca + wrong CA",
                pg_tls_url(
                    mtls,
                    None,
                    &[("sslmode", "verify-ca"), ("sslrootcert", &wrong_ca)],
                )?,
                None,
            ),
            (
                "verify-full + right CA, host 127.0.0.1 not in the certificate",
                pg_tls_url(
                    mtls,
                    None,
                    &[("sslmode", "verify-full"), ("sslrootcert", &ca)],
                )?,
                None,
            ),
            (
                "verify-full + right CA, host postgres via hostaddr",
                pg_tls_url(
                    mtls,
                    Some("postgres"),
                    &[
                        ("sslmode", "verify-full"),
                        ("sslrootcert", &ca),
                        ("hostaddr", "127.0.0.1"),
                    ],
                )?,
                Some(true),
            ),
        ];

        for (label, url, expected) in cases {
            let outcome = pg_session_uses_tls(&url).await;
            let as_expected = match (&outcome, expected) {
                (Ok(ssl), Some(want)) => *ssl == want,
                (Err(message), None) => message.contains("TLS handshake"),
                _ => false,
            };
            if !as_expected {
                return Err(DbError::DatabaseError(format!(
                    "{label}: expected {expected:?}, got {outcome:?}"
                )));
            }
        }

        // Same refusal through the pool path.
        let url = pg_tls_url(plain, None, &[("sslmode", "require")])?;
        let message = PgPool::instantiate(&url, false, Some(1))
            .await
            .err()
            .map_or_else(String::new, |e| e.to_string());
        if !message.contains("TLS") {
            return Err(DbError::DatabaseError(format!(
                "pool: sslmode=require vs plaintext server must fail the TLS handshake, got: {message:?}"
            )));
        }
        Ok(())
    }
}
