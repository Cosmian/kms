// SQLite backend implementation on top of rusqlite
use std::{
    collections::{HashMap, HashSet},
    fs::{File, TryLockError},
    path::{Path, PathBuf},
    sync::{
        Arc, OnceLock, PoisonError,
        atomic::{AtomicUsize, Ordering},
    },
};

use async_trait::async_trait;
use cosmian_kmip::{
    kmip_0::kmip_types::{ErrorReason, State},
    kmip_2_1::{KmipOperation, kmip_attributes::Attributes, kmip_objects::Object},
};
use cosmian_kms_interfaces::{
    AtomicOperation, FindOptions, GCM_MAX_INVOCATIONS, InterfaceError, InterfaceResult,
    KeyInventoryBucket, ObjectWithMetadata, ObjectsStore, PermissionsStore, UserId,
};
use cosmian_logger::reexport::tracing;
use rusqlite::{OptionalExtension, Row, params_from_iter};
use serde_json::Value;
use uuid::Uuid;

use super::{
    crl_number_from_sql, crl_number_to_sql, key_inventory_row,
    locate_query::{
        LocateParam, LocateQuery, SqlitePlaceholder, filter_due_for_rotation,
        find_by_rotate_name_query, find_due_for_rotation_query, query_all_from_attributes,
        query_from_attributes,
    },
    merge_granted_operations, parse_deactivation_dates,
};
use crate::{
    core::ClusterNode,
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
        pgsql_queries, sqlite_queries,
    },
};

/// Create `path` if missing and restrict it to its owner (0600 on Unix), an existing file
/// included; no-op on other platforms. Returns the open handle.
#[cfg(unix)]
fn open_owner_only(path: &Path) -> std::io::Result<File> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let file = File::options()
        .create(true)
        .write(true)
        .truncate(false)
        .mode(0o600)
        .open(path)?;
    file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    Ok(file)
}

/// Create `path` if missing; permissions are left to the platform (see the Unix variant).
#[cfg(not(unix))]
fn open_owner_only(path: &Path) -> std::io::Result<File> {
    File::options()
        .create(true)
        .write(true)
        .truncate(false)
        .open(path)
}

/// Async handle over a `rusqlite` connection; blocking calls run on tokio's blocking pool.
/// The mutex serialises access to the connection; readers stay parallel because each reader
/// is its own `Connection`. Dropping the last clone closes the `SQLite` handle synchronously.
#[derive(Clone)]
struct Connection(Arc<std::sync::Mutex<rusqlite::Connection>>);

impl Connection {
    async fn open(path: &Path) -> DbResult<Self> {
        let path = path.to_path_buf();
        let conn = tokio::task::spawn_blocking(move || -> DbResult<rusqlite::Connection> {
            // the database holds wrapped keys: never leave it readable by other users
            open_owner_only(&path)?;
            Ok(rusqlite::Connection::open(path)?)
        })
        .await
        .map_err(|e| DbError::DatabaseError(format!("sqlite open task failed: {e}")))??;
        Ok(Self(Arc::new(std::sync::Mutex::new(conn))))
    }

    async fn call<F, R, E>(&self, f: F) -> DbResult<R>
    where
        F: FnOnce(&mut rusqlite::Connection) -> Result<R, E> + Send + 'static,
        R: Send + 'static,
        E: Into<DbError> + Send + 'static,
    {
        let conn = Arc::clone(&self.0);
        tokio::task::spawn_blocking(move || {
            let mut guard = conn
                .lock()
                .map_err(|e| DbError::DatabaseError(format!("sqlite connection poisoned: {e}")))?;
            f(&mut guard).map_err(Into::into)
        })
        .await
        .map_err(|e| DbError::DatabaseError(format!("sqlite task failed: {e}")))?
    }
}

/// A write run in its own savepoint of a shared transaction (see `SqlitePool::group_write`).
type GroupedWrite = Box<dyn FnOnce(&rusqlite::Connection) -> DbResult<Vec<String>> + Send>;

/// A write waiting for the next group commit, with the channel its result is sent on.
struct QueuedWrite {
    run: GroupedWrite,
    done: tokio::sync::oneshot::Sender<DbResult<Vec<String>>>,
}

/// Runs every queued write in one transaction (see `SqlitePool::group_write`) and sends each
/// caller its own result.
fn commit_group(c: &mut rusqlite::Connection, queue: &std::sync::Mutex<Vec<QueuedWrite>>) {
    // push and take cannot leave the queue half-updated, so a poisoned lock is still usable
    let writes = std::mem::take(&mut *queue.lock().unwrap_or_else(PoisonError::into_inner));
    let (runs, dones): (Vec<_>, Vec<_>) = writes.into_iter().map(|w| (w.run, w.done)).unzip();
    for (done, result) in dones.into_iter().zip(run_group(c, runs)) {
        // a caller that went away still has its write committed, as with a plain `call`
        done.send(result).ok();
    }
}

/// Runs `runs` in one deferred transaction, each in its own savepoint so that a failing write
/// rolls back alone, and commits once.
/// shortcut: no cap on group size, add one if a single commit's latency becomes visible under very high concurrency
fn run_group(c: &mut rusqlite::Connection, runs: Vec<GroupedWrite>) -> Vec<DbResult<Vec<String>>> {
    let fail_all = |n: usize, msg: &str| {
        (0..n)
            .map(|_| Err(DbError::DatabaseError(msg.to_owned())))
            .collect()
    };
    let n = runs.len();
    let mut tx = match c.transaction() {
        Ok(tx) => tx,
        Err(e) => return fail_all(n, &e.to_string()),
    };
    let mut results = Vec::with_capacity(n);
    for run in runs {
        let result = run_in_savepoint(&mut tx, run);
        if let Err(e) = &result
            && tx.is_autocommit()
        {
            // SQLite rolled the whole transaction back (I/O error, disk full)
            return fail_all(n, &format!("sqlite group commit rolled back: {e}"));
        }
        results.push(result);
    }
    if let Err(e) = tx.commit() {
        let msg = format!("sqlite group commit failed: {e}");
        for result in &mut results {
            if result.is_ok() {
                *result = Err(DbError::DatabaseError(msg.clone()));
            }
        }
    }
    results
}

fn run_in_savepoint(
    tx: &mut rusqlite::Transaction<'_>,
    run: GroupedWrite,
) -> DbResult<Vec<String>> {
    let sp = tx.savepoint()?;
    let uids = run(&sp)?;
    sp.commit()?;
    Ok(uids)
}

/// Index rows of created objects, written in batches instead of in each create's commit
/// (#1777): every create would otherwise rewrite the tail leaf of about 20 `(name, value)`
/// ranges of the attribute index, while a batch rewrites each of them once.
#[derive(Default)]
struct DeferredIndex {
    pending: std::sync::Mutex<Vec<PendingIndex>>,
    /// Held until a flush's rows are committed (by its blocking task, even if the flushing
    /// caller is dropped), so that a Locate flushing after another flush took the queue waits
    /// for those rows.
    flushing: Arc<tokio::sync::Mutex<()>>,
    /// Wakes the background flusher once `INDEX_FLUSH_OBJECTS` objects are queued.
    full: tokio::sync::Notify,
}

/// The index rows of one created object.
struct PendingIndex {
    uid: String,
    /// The `objects.attributes` the rows were derived from: an object rewritten (and indexed
    /// by its writer) or deleted since its create no longer stores it, and is skipped.
    attributes_json: Arc<str>,
    entries: Vec<IndexEntry>,
}

impl DeferredIndex {
    /// Queues the index rows of created objects. Called inside their group-commit write, so
    /// the rows are queued even if the creating caller is dropped (its write still commits).
    /// A write that then rolls back leaves no object, and the flush skips its rows.
    fn push(&self, rows: impl IntoIterator<Item = PendingIndex>) {
        let mut pending = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
        pending.extend(rows);
        if pending.len() >= INDEX_FLUSH_OBJECTS {
            self.full.notify_one();
        }
    }
}

/// Writes every queued index row in one transaction; on failure the rows are queued again.
async fn flush_deferred_index(writer: &Connection, deferred: &Arc<DeferredIndex>) -> DbResult<()> {
    let index_sql = AttributeIndexSql::load()?;
    let stored_sql = sqlite_query("select-object-attributes-json")?;
    let flushing = Arc::clone(&deferred.flushing).lock_owned().await;
    let batch = std::mem::take(
        &mut *deferred
            .pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner),
    );
    if batch.is_empty() {
        return Ok(());
    }
    let deferred = Arc::clone(deferred);
    writer
        .call(
            move |c: &mut rusqlite::Connection| -> Result<(), rusqlite::Error> {
                let _flushing = flushing;
                let written = write_index_batch(c, index_sql, stored_sql, &batch);
                if written.is_err() {
                    deferred
                        .pending
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .extend(batch);
                }
                written
            },
        )
        .await
}

fn write_index_batch(
    c: &mut rusqlite::Connection,
    index_sql: AttributeIndexSql,
    stored_sql: &str,
    batch: &[PendingIndex],
) -> Result<(), rusqlite::Error> {
    let tx = c.transaction()?;
    {
        let mut stored = tx.prepare_cached(stored_sql)?;
        for p in batch {
            let attributes: Option<String> = stored.query_row([&p.uid], |r| r.get(0)).optional()?;
            if attributes.as_deref() == Some(&*p.attributes_json) {
                index_sql.write(&tx, &p.uid, &p.entries)?;
            }
        }
    }
    tx.commit()
}

/// Flushes the deferred index every `INDEX_FLUSH_INTERVAL`, or as soon as it is full. Holds
/// only `Weak`s, like the checkpointer: it ends once the pool is dropped.
fn spawn_index_flusher(writer: &Connection, deferred: &Arc<DeferredIndex>) {
    let writer = Arc::downgrade(&writer.0);
    let deferred = Arc::downgrade(deferred);
    tokio::spawn(async move {
        while let Some(d) = deferred.upgrade() {
            tokio::select! {
                () = tokio::time::sleep(INDEX_FLUSH_INTERVAL) => {}
                () = d.full.notified() => {}
            }
            let Some(w) = writer.upgrade() else { break };
            if let Err(e) = flush_deferred_index(&Connection(w), &d).await {
                tracing::warn!("attribute index: deferred flush failed, retrying: {e}");
            }
        }
    });
}

/// Runs a PASSIVE checkpoint on `checkpointer` for each request the writer's WAL hook sends.
/// The task holds only a `Weak`, so dropping the pool closes every handle, at the latest when
/// an in-flight checkpoint returns; it ends when the writer (owner of the sender) is dropped.
fn spawn_checkpointer(
    checkpointer: &Connection,
    mut requests: tokio::sync::mpsc::Receiver<()>,
) -> DbResult<()> {
    // A connection opened before the switch to WAL (fresh file) only opens the WAL in a read
    // transaction; without that read the checkpoint is a no-op returning -1 frames.
    let read_sql = sqlite_query("read-schema-page")?;
    let conn = Arc::downgrade(&checkpointer.0);
    tokio::spawn(async move {
        while requests.recv().await.is_some() {
            let Some(conn) = conn.upgrade() else { break };
            // PASSIVE never blocks the writer or readers; a concurrent checkpoint makes it BUSY
            match Connection(conn)
                .call(move |c: &mut rusqlite::Connection| {
                    c.query_row(read_sql, [], |_| Ok(()))?;
                    c.wal_checkpoint_v2(
                        Some(rusqlite::MAIN_DB),
                        rusqlite::wal::CheckpointMode::PASSIVE,
                    )
                })
                .await
            {
                Ok((log, _)) if log < 0 => {
                    tracing::warn!("SQLite WAL checkpoint skipped: database not in WAL mode");
                }
                Ok(_) => {}
                Err(e) => tracing::warn!("SQLite WAL checkpoint failed: {e}"),
            }
        }
    });
    Ok(())
}

/// Maps a `rusqlite` error from an object insert, turning a constraint violation into
/// an "already exists" KMIP error.
fn map_insert_error(error: rusqlite::Error) -> DbError {
    match error {
        rusqlite::Error::SqliteFailure(sqlite_error, _)
            if sqlite_error.code == rusqlite::ErrorCode::ConstraintViolation =>
        {
            DbError::Kmip21Error(
                ErrorReason::Object_Already_Exists,
                "one or more objects already exist".to_owned(),
            )
        }
        other => DbError::from(other),
    }
}

/// `SQLite` flavour of the shared queries (`$n` placeholders rewritten to `?n`).
fn sqlite_converted_queries() -> DbResult<&'static HashMap<String, String>> {
    static CELL: OnceLock<HashMap<String, String>> = OnceLock::new();
    if let Some(map) = CELL.get() {
        return Ok(map);
    }
    let mut map = HashMap::new();
    for (k, v) in pgsql_queries()?.iter() {
        map.insert(k.clone(), replace_dollars_with_qn(v));
    }
    for (k, v) in sqlite_queries()?.iter() {
        map.insert(k.clone(), replace_dollars_with_qn(v));
    }
    Ok(CELL.get_or_init(|| map))
}

/// The SQL text of the named query (`SQLite` overrides first, `$n` placeholders as `?n`).
fn sqlite_query(name: &str) -> DbResult<&'static str> {
    sqlite_converted_queries()?
        .get(name)
        .map(String::as_str)
        .ok_or_else(|| db_error!("{name} SQL query can't be found"))
}

/// Returns whether `error` indicates a transient `SQLite` lock (`SQLITE_BUSY`/`SQLITE_LOCKED`),
/// as opposed to a genuine, non-recoverable failure.
fn is_transient_lock_error(error: &DbError) -> bool {
    let msg = error.to_string();
    msg.contains("database is locked") || msg.contains("database table is locked")
}

/// Retries `operation` while it fails with a transient `SQLite` lock error, using capped
/// exponential backoff, up to `MAX_LOCK_RETRY_ELAPSED`.
///
/// `SQLite`'s own `busy_timeout` `PRAGMA` only protects a connection that is *already open*
/// against contention from other connections. It cannot help while a connection is being
/// opened, nor while a fresh writer is bootstrapping its schema against a database file whose
/// previous writer connection (e.g. from an immediately-preceding `KMS` instance in the same
/// process, as in some tests) has not finished releasing its lock yet. This retry loop
/// absorbs that narrow window, as well as contention from other processes and connections.
async fn retry_on_transient_lock<T, F, Fut>(mut operation: F) -> DbResult<T>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = DbResult<T>>,
{
    const MAX_LOCK_RETRY_ELAPSED: std::time::Duration = std::time::Duration::from_secs(5);
    const INITIAL_BACKOFF: std::time::Duration = std::time::Duration::from_millis(20);
    const MAX_BACKOFF: std::time::Duration = std::time::Duration::from_millis(250);

    let start = std::time::Instant::now();
    let mut backoff = INITIAL_BACKOFF;
    loop {
        match operation().await {
            Ok(value) => return Ok(value),
            Err(e) if is_transient_lock_error(&e) && start.elapsed() < MAX_LOCK_RETRY_ELAPSED => {
                tracing::debug!("SQLite transient lock encountered, retrying in {backoff:?}: {e}");
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(MAX_BACKOFF);
            }
            Err(e) => return Err(e),
        }
    }
}

#[derive(Clone)]
pub(crate) struct SqlitePool {
    /// Dedicated connection for write operations (create, update, delete).
    writer: Connection,
    /// Pool of connections for read operations (retrieve, find, list).
    /// `SQLite` WAL mode allows concurrent readers alongside a single writer.
    readers: Vec<Connection>,
    /// Round-robin counter for distributing reads across the pool.
    reader_idx: Arc<AtomicUsize>,
    /// Dedicated connection running the WAL checkpoints the writer requests, so that a commit
    /// never waits for a checkpoint (see `WAL_CHECKPOINT_FRAMES`). Closed with the pool.
    _checkpointer: Connection,
    migration_lock_path: PathBuf,
    /// Writes waiting for the next group commit on `writer`.
    write_queue: Arc<std::sync::Mutex<Vec<QueuedWrite>>>,
    /// Index rows of created objects not written yet (see `DeferredIndex`).
    deferred_index: Arc<DeferredIndex>,
}

/// Closing the owned handle releases the OS lock without deleting the shared sidecar.
pub(crate) struct SqliteMigrationLock {
    _file: File,
}

impl SqlitePool {
    /// Opens `count` connections to the same `SQLite` database and applies
    /// `PRAGMAs` to each. Returns them in a `Vec`.
    async fn open_connections(path: &Path, count: usize) -> DbResult<Vec<Connection>> {
        let mut conns = Vec::with_capacity(count);
        let pragmas = sqlite_query("connection-pragmas")?;
        for _ in 0..count {
            // Opening a connection and applying its startup PRAGMAs can transiently race
            // against a previous writer connection to the same file that has not finished
            // closing yet (see `retry_on_transient_lock` for details), so this whole
            // open-and-configure step is retried on a transient lock error.
            let conn = retry_on_transient_lock(|| async {
                let conn = Connection::open(path).await?;
                conn.call(
                    move |c: &mut rusqlite::Connection| -> Result<(), rusqlite::Error> {
                        c.execute_batch(pragmas)
                    },
                )
                .await?;
                Ok(conn)
            })
            .await?;
            conns.push(conn);
        }
        Ok(conns)
    }

    /// Do not expose connections until schema initialization and migrations have completed.
    pub(crate) async fn instantiate(
        path: &Path,
        clear_database: bool,
        max_connections: Option<u32>,
    ) -> DbResult<Self> {
        Self::instantiate_at_version(
            path,
            clear_database,
            max_connections,
            env!("CARGO_PKG_VERSION"),
        )
        .await
        .map(|(pool, _)| pool)
    }

    /// Explicit targets and applied steps make intermediate upgrades observable in scenario tests.
    pub(crate) async fn instantiate_at_version(
        path: &Path,
        clear_database: bool,
        max_connections: Option<u32>,
        target: &str,
    ) -> DbResult<(Self, Vec<MigrationStep>)> {
        // Determine reader pool size: default to 2×CPUs capped at 32,
        // matching the MySQL/PostgreSQL backend pool sizing strategy.
        // Note: total connections = num_readers + 2 (dedicated writer and checkpointer).
        let default_readers: usize = std::thread::available_parallelism()
            .map_or(1, usize::from)
            .saturating_mul(2)
            .min(32);
        let num_readers: usize = max_connections
            .and_then(|v| usize::try_from(v).ok())
            .unwrap_or(default_readers)
            .max(1);

        // Open the writer connection
        let writer_vec = Self::open_connections(path, 1).await?;
        let writer = writer_vec
            .into_iter()
            .next()
            .ok_or_else(|| DbError::DatabaseError("Failed to open writer connection".to_owned()))?;

        // Registered before bootstrap so the startup reindex is checkpointed off the writer too.
        // A WAL hook replaces SQLite's auto-checkpoint on the writer: never set
        // `PRAGMA wal_autocheckpoint`, it would remove the hook.
        let (checkpoint_tx, checkpoint_rx) = tokio::sync::mpsc::channel::<()>(1);
        writer
            .call(
                move |c: &mut rusqlite::Connection| -> Result<(), rusqlite::Error> {
                    c.wal_hook(Some(
                        move |wal: &mut rusqlite::hooks::Wal, frames: std::ffi::c_int| {
                            if frames >= WAL_WRITER_CHECKPOINT_FRAMES {
                                // the commit already happened: an error here must not fail it
                                if let Err(e) = wal.checkpoint() {
                                    tracing::debug!("SQLite inline WAL checkpoint failed: {e}");
                                }
                            } else if frames >= WAL_CHECKPOINT_FRAMES {
                                // full: a checkpoint is already pending
                                checkpoint_tx.try_send(()).ok();
                            }
                            Ok(())
                        },
                    ))
                },
            )
            .await?;
        let checkpointer = Self::open_connections(path, 1)
            .await?
            .into_iter()
            .next()
            .ok_or_else(|| {
                DbError::DatabaseError("Failed to open checkpointer connection".to_owned())
            })?;
        spawn_checkpointer(&checkpointer, checkpoint_rx)?;

        // Open the reader connections
        let readers = Self::open_connections(path, num_readers).await?;

        let mut migration_lock_path = path.as_os_str().to_os_string();
        migration_lock_path.push(".migration.lock");
        let pool = Self {
            writer,
            readers,
            reader_idx: Arc::new(AtomicUsize::new(0)),
            _checkpointer: checkpointer,
            migration_lock_path: PathBuf::from(migration_lock_path),
            write_queue: Arc::default(),
            deferred_index: Arc::default(),
        };
        let applied = pool.bootstrap(clear_database, target).await?;
        pool.reconcile_attribute_index().await?;
        spawn_index_flusher(&pool.writer, &pool.deferred_index);
        Ok((pool, applied))
    }

    /// Writes the queued index rows: every query that reads `object_attributes` calls it
    /// first, so that it finds every object this pool created.
    async fn flush_index(&self) -> DbResult<()> {
        flush_deferred_index(&self.writer, &self.deferred_index).await
    }

    /// Runs `run` on the writer in a group commit: one transaction for every write queued while
    /// the writer was busy, each write in its own savepoint (see `run_group`).
    ///
    /// Invariant: the queue is non-empty only while exactly one leader task has not drained it
    /// yet. The write pushed into an empty queue becomes the leader; writes pushed while it
    /// waits for the writer join its group. No `.await` separates the push from the spawn of the
    /// leader's blocking task, so a cancelled caller cannot leave the queue without a leader.
    async fn group_write(&self, run: GroupedWrite) -> DbResult<Vec<String>> {
        let (done, result) = tokio::sync::oneshot::channel();
        let leader = {
            let mut queue = self
                .write_queue
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            queue.push(QueuedWrite { run, done });
            queue.len() == 1
        };
        if leader {
            let conn = Arc::clone(&self.writer.0);
            let queue = Arc::clone(&self.write_queue);
            // the blocking task drains the queue on every path, even if this caller is dropped
            tokio::task::spawn_blocking(move || match conn.lock() {
                Ok(mut c) => commit_group(&mut c, &queue),
                Err(e) => {
                    let msg = format!("sqlite connection poisoned: {e}");
                    let writes =
                        std::mem::take(&mut *queue.lock().unwrap_or_else(PoisonError::into_inner));
                    for write in writes {
                        write
                            .done
                            .send(Err(DbError::DatabaseError(msg.clone())))
                            .ok();
                    }
                }
            })
            .await
            .map_err(|e| DbError::DatabaseError(format!("sqlite task failed: {e}")))?;
        }
        result.await.map_err(|e| {
            DbError::DatabaseError(format!("sqlite group commit dropped the write: {e}"))
        })?
    }

    /// Rebuilds the `object_attributes` rows of every object whose index is missing or was
    /// derived from another version of the row (first start after an upgrade, objects written by
    /// an older KMS in between), and drops the rows of deleted objects.
    ///
    /// Deliberately outside the migration lock: the first full reindex of a large database must
    /// not hold the cross-instance lock. Each object is rewritten in its own transaction, so
    /// concurrent instances are safe and an interrupted run resumes at the next start.
    async fn reconcile_attribute_index(&self) -> DbResult<()> {
        let started = std::time::Instant::now();
        let purge = sqlite_query("purge-orphan-object-attributes")?;
        let stale = sqlite_query("select-objects-attribute-index-stale")?;
        let lock = sqlite_query("select-object-version-for-update")?;
        let index_sql = AttributeIndexSql::load()?;
        self.writer
            .call(
                move |c: &mut rusqlite::Connection| -> Result<(), rusqlite::Error> {
                    c.execute(purge, [])?;
                    Ok(())
                },
            )
            .await?;
        let mut last = String::new();
        let mut total = 0_usize;
        loop {
            let after = last.clone();
            let batch: Vec<(String, String, i64)> = self
                .writer
                .call(
                    move |c: &mut rusqlite::Connection| -> Result<Vec<(String, String, i64)>, rusqlite::Error> {
                        let mut stmt = c.prepare_cached(stale)?;
                        stmt.query_map(
                            rusqlite::params![after, ATTRIBUTE_INDEX_BATCH],
                            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                        )?
                        .collect()
                    },
                )
                .await?;
            let Some((last_uid, _, _)) = batch.last() else {
                break;
            };
            last.clone_from(last_uid);
            let count = batch.len();
            for (uid, attributes_json, version) in batch {
                let entries: Vec<IndexEntry> =
                    match serde_json::from_str::<Attributes>(&attributes_json)
                        .map_err(DbError::from)
                        .and_then(|a| index_entries(&a))
                    {
                        Ok(entries) => entries.into_iter().collect(),
                        Err(e) => {
                            tracing::warn!("attribute index: skipping object '{uid}': {e}");
                            continue;
                        }
                    };
                let uid_for_log = uid.clone();
                let outcome = self
                    .writer
                    .call(
                        move |c: &mut rusqlite::Connection| -> Result<(), rusqlite::Error> {
                            let tx = c.transaction()?;
                            let current: Option<i64> = tx
                                .query_row(lock, rusqlite::params![uid], |r| r.get(0))
                                .optional()?;
                            // rewritten or deleted since the batch was read: next start retries
                            if current == Some(version) {
                                index_sql.write(&tx, &uid, &entries)?;
                            }
                            tx.commit()
                        },
                    )
                    .await;
                if let Err(e) = outcome {
                    tracing::warn!("attribute index: object '{uid_for_log}' not indexed: {e}");
                }
            }
            total += count;
            tracing::info!("attribute index: {count} objects reindexed ({total} so far)");
        }
        tracing::info!(
            "attribute index: reconciled {total} objects in {:?}",
            started.elapsed()
        );
        Ok(())
    }

    async fn create_schema(&self, clear_database: bool) -> DbResult<()> {
        let ddl = [
            sqlite_query("create-table-parameters")?,
            sqlite_query("create-table-objects")?,
            sqlite_query("create-table-read_access")?,
            sqlite_query("create-table-tags")?,
            sqlite_query("create-table-object_attributes")?,
            sqlite_query("create-index-objects-owner")?,
            sqlite_query("create-index-objects-state")?,
            sqlite_query("create-index-read_access-userid")?,
            sqlite_query("create-index-tags-tag-id")?,
            sqlite_query("create-index-object_attributes-lookup")?,
            sqlite_query("create-index-object_attributes-range")?,
            sqlite_query("create-index-objects-rotate-lookup")?,
            sqlite_query("create-index-objects-rotate-auto")?,
            sqlite_query("create-index-objects-type-state")?,
            sqlite_query("create-table-crypto_officer_activations")?,
            sqlite_query("create-table-crls")?,
            sqlite_query("create-table-ui_session_revocations")?,
            sqlite_query("create-table-gcm_invocations")?,
            sqlite_query("create-table-derivation_reservations")?,
            sqlite_query("create-index-derivation_reservations-keyset")?,
            sqlite_query("create-table-cluster-nodes")?,
        ];
        let cleanup = [
            sqlite_query("clean-table-objects")?,
            sqlite_query("clean-table-read_access")?,
            sqlite_query("clean-table-tags")?,
            sqlite_query("clean-table-object_attributes")?,
            sqlite_query("clean-table-crls")?,
            sqlite_query("clean-table-ui_session_revocations")?,
            sqlite_query("clean-table-gcm_invocations")?,
            sqlite_query("clean-table-derivation_reservations")?,
        ];
        let purge_gcm_invocations = sqlite_query("purge-orphan-gcm-invocations")?;
        let tombstone_revoked_co = sqlite_query("tombstone-revoked-crypto-officer-activations")?;
        let table_info_objects_sql = sqlite_query("table-info-objects")?;
        let table_info_attributes_sql = sqlite_query("table-info-object_attributes")?;
        let drop_attributes_sql = sqlite_query("drop-table-object_attributes")?;
        let add_version_sql = sqlite_query("add-column-version")?;
        retry_on_transient_lock(|| async {
            self.writer
                .call(
                    move |c: &mut rusqlite::Connection| -> Result<(), rusqlite::Error> {
                        let tx = c.transaction()?;
                        // object_attributes is derived from objects: rebuilt by reconcile_attribute_index
                        let attribute_columns: Vec<String> = tx
                            .prepare(table_info_attributes_sql)?
                            .query_map([], |row| row.get(1))?
                            .collect::<Result<_, _>>()?;
                        if !attribute_columns.is_empty()
                            && !attribute_columns.iter().any(|c| c == "seq")
                        {
                            tx.execute_batch(drop_attributes_sql)?;
                        }
                        for query in ddl {
                            tx.execute(query, [])?;
                        }
                        let has_version: bool = {
                            let mut stmt = tx.prepare(table_info_objects_sql)?;
                            let mut rows = stmt.query([])?;
                            let mut found = false;
                            while let Some(row) = rows.next()? {
                                let col_name: String = row.get(1)?;
                                if col_name == "version" {
                                    found = true;
                                    break;
                                }
                            }
                            found
                        };
                        if !has_version {
                            tx.execute_batch(add_version_sql)?;
                        }
                        if clear_database {
                            for query in cleanup {
                                tx.execute(query, [])?;
                            }
                        }
                        // Drop counters orphaned by an older KMS that deleted keys without
                        // deleting their counters (downgrade then upgrade).
                        tx.execute(purge_gcm_invocations, [])?;
                        // Erase the sealed record of ceremony activations revoked by an older KMS.
                        tx.execute(tombstone_revoked_co, [])?;
                        tx.commit()?;
                        Ok(())
                    },
                )
                .await
        })
        .await
    }

    async fn ensure_wrapping_key_schema(&self) -> DbResult<()> {
        let table_info_objects_sql = sqlite_query("table-info-objects")?;
        let add_wrapping_sql = sqlite_query("add-column-wrapping-key-id")?;
        let idx_wrapping_sql = sqlite_query("create-index-objects-wrapping-key-id")?;
        retry_on_transient_lock(|| async {
            self.writer
                .call(
                    move |c: &mut rusqlite::Connection| -> Result<(), rusqlite::Error> {
                        let tx = c.transaction()?;
                        let has_column: bool = {
                            let mut stmt = tx.prepare(table_info_objects_sql)?;
                            let mut rows = stmt.query([])?;
                            let mut found = false;
                            while let Some(row) = rows.next()? {
                                let col_name: String = row.get(1)?;
                                if col_name == "wrapping_key_id" {
                                    found = true;
                                    break;
                                }
                            }
                            found
                        };
                        if !has_column {
                            tx.execute_batch(add_wrapping_sql)?;
                        }
                        tx.execute_batch(idx_wrapping_sql)?;
                        tx.commit()?;
                        Ok(())
                    },
                )
                .await
        })
        .await
    }

    async fn ensure_activation_schema(&self) -> DbResult<()> {
        let table_info_co_sql = sqlite_query("table-info-crypto-officer-activations")?;
        let add_co_col_sql = sqlite_query("add-column-co-activated-by")?;
        let idx_co_active_sql = sqlite_query("create-unique-index-co-activations-active")?;
        retry_on_transient_lock(|| async {
            self.writer
                .call(
                    move |c: &mut rusqlite::Connection| -> Result<(), rusqlite::Error> {
                        let has_activated_by: bool = {
                            let mut stmt = c.prepare(table_info_co_sql)?;
                            let mut rows = stmt.query([])?;
                            let mut found = false;
                            while let Some(row) = rows.next()? {
                                let col_name: String = row.get(1)?;
                                if col_name == "activated_by" {
                                    found = true;
                                    break;
                                }
                            }
                            found
                        };
                        if !has_activated_by {
                            c.execute_batch(add_co_col_sql)?;
                        }
                        // Unique partial index: at most one active record per user.
                        // SQLite supports partial indexes since 3.8.9 (2014-08-15).
                        c.execute_batch(idx_co_active_sql)?;
                        Ok(())
                    },
                )
                .await
        })
        .await
    }

    async fn backfill_wrapping_key_id(&self) -> DbResult<()> {
        let select_null_wrapping_sql = sqlite_query("select-objects-null-wrapping-key")?;
        let update_wrapping_sql = sqlite_query("update-wrapping-key-id")?;
        retry_on_transient_lock(|| async {
            self.writer
                .call(
                    move |c: &mut rusqlite::Connection| -> Result<(), rusqlite::Error> {
                        let tx = c.transaction()?;
                        let pairs: Vec<(String, String)> = {
                            let mut stmt = tx.prepare(select_null_wrapping_sql)?;
                            let mut rows = stmt.query([])?;
                            let mut out = Vec::new();
                            while let Some(row) = rows.next()? {
                                out.push((row.get(0)?, row.get(1)?));
                            }
                            out
                        };
                        for (id, object_json) in &pairs {
                            match serde_json::from_str::<Object>(object_json) {
                                Ok(obj) => {
                                    if let Some(wrapping_uid) = obj.wrapping_key_uid() {
                                        tx.execute(
                                            update_wrapping_sql,
                                            rusqlite::params![wrapping_uid, id],
                                        )?;
                                    }
                                }
                                Err(e) => tracing::warn!(
                                    uid = %id,
                                    error = %e,
                                    "wrapping_key_id backfill: skipping object that failed to \
                                     deserialize"
                                ),
                            }
                        }
                        tx.commit()?;
                        Ok(())
                    },
                )
                .await
        })
        .await
    }

    /// Each batch (keyset pagination on `id`) commits on its own; the step is idempotent, so an
    /// interrupted run resumes and the marker is set only after the last batch.
    async fn sync_stored_state(&self) -> DbResult<()> {
        let select_sql = sqlite_query("select-objects-state-sync")?;
        let update_sql = sqlite_query("update-object-state-json")?;
        let mut after = String::new();
        loop {
            let next = retry_on_transient_lock(|| {
                let after = after.clone();
                async move {
                    self.writer
                        .call(
                            move |c: &mut rusqlite::Connection| -> Result<Option<String>, rusqlite::Error> {
                                let tx = c.transaction()?;
                                let rows: Vec<(String, String, String, String)> = {
                                    let mut stmt = tx.prepare(select_sql)?;
                                    let mut rows =
                                        stmt.query(rusqlite::params![after, STATE_SYNC_BATCH])?;
                                    let mut out = Vec::new();
                                    while let Some(row) = rows.next()? {
                                        out.push((
                                            row.get(0)?,
                                            row.get(1)?,
                                            row.get(2)?,
                                            row.get(3)?,
                                        ));
                                    }
                                    out
                                };
                                for (id, object_json, attributes_json, state) in &rows {
                                    let Ok(attributes) = serde_json::from_str(attributes_json)
                                    else {
                                        tracing::warn!(
                                            uid = %id,
                                            "state sync: skipping object with unparsable attributes"
                                        );
                                        continue;
                                    };
                                    if let Some((object, attributes)) =
                                        synced_state_json(id, state, object_json, attributes)
                                    {
                                        tx.execute(
                                            update_sql,
                                            rusqlite::params![
                                                object,
                                                attributes.to_string(),
                                                id,
                                                object_json,
                                                attributes_json,
                                                state
                                            ],
                                        )?;
                                    }
                                }
                                tx.commit()?;
                                Ok(if is_last_state_sync_batch(rows.len()) {
                                    None
                                } else {
                                    rows.last().map(|row| row.0.clone())
                                })
                            },
                        )
                        .await
                }
            })
            .await?;
            match next {
                Some(id) => after = id,
                None => return Ok(()),
            }
        }
    }

    async fn backfill_certificate_serial_tags(&self) -> DbResult<()> {
        let select_missing = sqlite_query("select-certificates-missing-serial-tag")?;
        let insert_tag = sqlite_query("insert-tags-if-absent")?;
        retry_on_transient_lock(|| async {
            self.writer
                .call(
                    move |c: &mut rusqlite::Connection| -> Result<(), rusqlite::Error> {
                        let tx = c.transaction()?;
                        let rows: Vec<(String, String)> = {
                            let mut stmt = tx.prepare(select_missing)?;
                            let mut rows = stmt.query([])?;
                            let mut out = Vec::new();
                            while let Some(row) = rows.next()? {
                                out.push((row.get(0)?, row.get(1)?));
                            }
                            out
                        };
                        for (id, object_json) in &rows {
                            match serde_json::from_str::<Object>(object_json) {
                                Ok(obj) => {
                                    if let Some(tag) = certificate_serial_tag(id, &obj) {
                                        tx.execute(insert_tag, rusqlite::params![id, tag])?;
                                    }
                                }
                                Err(e) => tracing::warn!(
                                    uid = %id,
                                    error = %e,
                                    "serial tag backfill: skipping object that failed to \
                                     deserialize"
                                ),
                            }
                        }
                        tx.commit()?;
                        Ok(())
                    },
                )
                .await
        })
        .await
    }

    /// Returns a reader connection using round-robin distribution.
    fn reader(&self) -> &Connection {
        let idx = self.reader_idx.fetch_add(1, Ordering::Relaxed) % self.readers.len();
        self.readers.get(idx).unwrap_or(&self.writer)
    }

    pub(crate) async fn health_check(&self) -> DbResult<()> {
        let sql = sqlite_query("health-check")?;
        self.writer
            .call(move |c| c.query_row(sql, [], |_row| Ok(())))
            .await
    }

    pub(crate) async fn record_cluster_heartbeat(
        &self,
        node_id: &str,
        version: &str,
        last_heartbeat: i64,
        is_leader: bool,
        stale_before: i64,
    ) -> DbResult<()> {
        let node_id = node_id.to_owned();
        let version = version.to_owned();
        let clear_leader = sqlite_query("clear-cluster-leader")?;
        let upsert = sqlite_query("upsert-cluster-node")?;
        let delete_stale = sqlite_query("delete-stale-cluster-nodes")?;
        self.writer
            .call(move |conn| -> Result<(), rusqlite::Error> {
                let tx = conn.transaction()?;
                if is_leader {
                    tx.execute(clear_leader, [])?;
                }
                tx.execute(
                    upsert,
                    rusqlite::params![node_id, version, last_heartbeat, is_leader],
                )?;
                tx.execute(delete_stale, [stale_before])?;
                tx.commit()
            })
            .await
    }

    pub(crate) async fn list_cluster_nodes(
        &self,
        minimum_heartbeat: i64,
    ) -> DbResult<Vec<ClusterNode>> {
        let select = sqlite_query("select-live-cluster-nodes")?;
        self.writer
            .call(move |conn| -> Result<Vec<ClusterNode>, rusqlite::Error> {
                let mut statement = conn.prepare(select)?;
                statement
                    .query_map([minimum_heartbeat], |row| {
                        Ok(ClusterNode {
                            node_id: row.get(0)?,
                            version: row.get(1)?,
                            last_heartbeat: row.get(2)?,
                            is_leader: row.get::<_, i64>(3)? != 0,
                        })
                    })?
                    .collect()
            })
            .await
    }
}

fn replace_dollars_with_qn(sql: &str) -> String {
    // Convert occurrences of $N to ?N for rusqlite, but leave JSON paths like '$.foo' unchanged.
    let mut out = String::with_capacity(sql.len());
    let bytes = sql.as_bytes();
    let mut i = 0;
    let mut in_single_quote = false;
    while i < bytes.len() {
        let ch = bytes.get(i).map(|b| char::from(*b)).unwrap_or_default();
        if ch == '\'' {
            in_single_quote = !in_single_quote;
            out.push(ch);
            i += 1;
            continue;
        }
        if !in_single_quote && ch == '$' {
            // If next char is a digit, treat as placeholder and replace '$' with '?'
            if i + 1 < bytes.len()
                && bytes
                    .get(i + 1)
                    .is_some_and(|b| char::from(*b).is_ascii_digit())
            {
                out.push('?');
                i += 1;
                continue;
            }
        }
        out.push(ch);
        i += 1;
    }
    out
}

fn sqlite_row_to_owm(row: &Row<'_>) -> Result<ObjectWithMetadata, DbError> {
    let id: String = row.get(0)?;
    let object_json: String = row.get(1)?;
    let attributes_json: String = row.get(2)?;
    let owner: String = row.get(3)?;
    let state_str: String = row.get(4)?;
    let object: Object = serde_json::from_str(&object_json)?;
    let object = migrate_block_cipher_mode_if_needed(object);
    let attributes: Attributes = serde_json::from_str(&attributes_json)?;
    let state = State::try_from(state_str.as_str()).map_err(|e| db_error!(e))?;
    let version: i64 = row.get(5)?;
    let owm = ObjectWithMetadata::new(id, object, owner, state, attributes);
    Ok(owm.with_version(u64::try_from(version).unwrap_or_default()))
}

#[async_trait(?Send)]
impl ObjectsStore for SqlitePool {
    async fn create(
        &self,
        uid: Option<String>,
        owner: &UserId,
        object: &Object,
        attributes: &Attributes,
        tags: &HashSet<String>,
    ) -> InterfaceResult<String> {
        let uid = uid.unwrap_or_else(|| Uuid::new_v4().to_string());
        let object_json = serde_json::to_string(object)
            .map_err(|e| InterfaceError::Db(format!("failed serializing object: {e}")))?;
        let attributes_json: Arc<str> = serde_json::to_string(attributes)
            .map_err(|e| InterfaceError::Db(format!("failed serializing attributes: {e}")))?
            .into();
        let state_s = attributes.state.unwrap_or(State::PreActive).to_string();
        let owner_s: String = owner.as_str().to_owned();
        let wrapping_key_id = object.wrapping_key_uid();

        let insert_object = sqlite_query("insert-objects")?;
        let insert_tag = sqlite_query("insert-tags")?;

        let tags_owned: HashSet<String> = tags.clone();
        let pending = PendingIndex {
            uid: uid.clone(),
            attributes_json: Arc::clone(&attributes_json),
            entries: index_entries(attributes)?.into_iter().collect(),
        };
        let uid_for_closure = uid.clone();
        let deferred = Arc::clone(&self.deferred_index);
        self.group_write(Box::new(
            move |c: &rusqlite::Connection| -> DbResult<Vec<String>> {
                c.execute(
                    insert_object,
                    rusqlite::params![
                        uid_for_closure,
                        object_json,
                        &*attributes_json,
                        state_s,
                        owner_s,
                        wrapping_key_id,
                    ],
                )
                .map_err(map_insert_error)?;
                for tag in &tags_owned {
                    c.execute(
                        insert_tag,
                        params_from_iter([&uid_for_closure, tag.as_str()]),
                    )
                    .map_err(map_insert_error)?;
                }
                deferred.push([pending]);
                Ok(Vec::new())
            },
        ))
        .await?;
        Ok(uid)
    }

    async fn retrieve(&self, uid: &str) -> InterfaceResult<Option<ObjectWithMetadata>> {
        let select_object: &str = sqlite_query("select-object")?;
        let uid_s = uid.to_owned();
        let res = self.reader()
            .call(move |c: &mut rusqlite::Connection| -> Result<Option<ObjectWithMetadata>, rusqlite::Error> {
                let mut stmt = c.prepare_cached(select_object)?;
                let row = stmt
                    .query_row(params_from_iter([&uid_s]), |row| {
                            sqlite_row_to_owm(row).map_err(|_err| rusqlite::Error::InvalidQuery)
                    })
                    .optional()?;
                Ok(row)
            })
            .await?;
        Ok(res)
    }

    async fn retrieve_state(&self, uid: &str) -> InterfaceResult<Option<(State, Attributes)>> {
        let sql: &str = sqlite_query("select-object-state")?;
        let uid_s = uid.to_owned();
        let res = self
            .reader()
            .call(move |c: &mut rusqlite::Connection| -> Result<Option<(State, Attributes)>, rusqlite::Error> {
                let mut stmt = c.prepare_cached(sql)?;
                let row = stmt
                    .query_row(params_from_iter([&uid_s]), |row| {
                        let state_str: String = row.get(0)?;
                        let state = State::try_from(state_str.as_str())
                            .map_err(|_e| rusqlite::Error::InvalidQuery)?;
                        let attrs_str: String = row.get(1)?;
                        let attrs: Attributes = serde_json::from_str(&attrs_str)
                            .map_err(|_e| rusqlite::Error::InvalidQuery)?;
                        Ok((state, attrs))
                    })
                    .optional()?;
                Ok(row)
            })
            .await?;
        Ok(res)
    }

    async fn retrieve_tags(&self, uid: &str) -> InterfaceResult<HashSet<String>> {
        let sql: &str = sqlite_query("select-tags")?;
        let uid_s = uid.to_owned();
        let tags = self
            .reader()
            .call(
                move |c: &mut rusqlite::Connection| -> Result<HashSet<String>, rusqlite::Error> {
                    let mut stmt = c.prepare_cached(sql)?;
                    let mut rows = stmt.query(params_from_iter([&uid_s]))?;
                    let mut tags = HashSet::new();
                    while let Some(r) = rows.next()? {
                        let tag: String = r.get(0)?;
                        tags.insert(tag);
                    }
                    Ok(tags)
                },
            )
            .await?;
        Ok(tags)
    }

    async fn update_object(
        &self,
        uid: &str,
        object: &Object,
        attributes: &Attributes,
        tags: Option<&HashSet<String>>,
    ) -> InterfaceResult<()> {
        let object_json = serde_json::to_string(object)
            .map_err(|e| InterfaceError::Db(format!("failed serializing object: {e}")))?;
        let attributes_json = serde_json::to_string(attributes)
            .map_err(|e| InterfaceError::Db(format!("failed serializing attributes: {e}")))?;
        let wrapping_key_id = object.wrapping_key_uid();

        let sql_update: &'static str = sqlite_query("update-object-with-object")?;
        let sql_delete_tags: &'static str = sqlite_query("delete-tags")?;
        let sql_insert_tag: &'static str = sqlite_query("insert-tags")?;
        let index_sql = AttributeIndexSql::load()?;
        let index: Vec<IndexEntry> = index_entries(attributes)?.into_iter().collect();

        let uid_s = uid.to_owned();
        let tags_owned: Option<HashSet<String>> = tags.cloned();
        self.writer
            .call(
                move |c: &mut rusqlite::Connection| -> Result<(), rusqlite::Error> {
                    let tx = c.transaction()?;
                    tx.execute(
                        sql_update,
                        rusqlite::params![object_json, attributes_json, wrapping_key_id, uid_s],
                    )?;
                    if let Some(tags) = tags_owned.as_ref() {
                        tx.execute(sql_delete_tags, params_from_iter([&uid_s]))?;
                        for tag in tags {
                            tx.execute(sql_insert_tag, params_from_iter([&uid_s, tag.as_str()]))?;
                        }
                    }
                    index_sql.write(&tx, &uid_s, &index)?;
                    tx.commit()?;
                    Ok(())
                },
            )
            .await?;
        Ok(())
    }

    async fn update_state(&self, uid: &str, state: State) -> InterfaceResult<()> {
        let sql: &'static str = sqlite_query("update-object-with-state")?;
        let state_s = state.to_string();
        let uid_s = uid.to_owned();
        self.writer
            .call(
                move |c: &mut rusqlite::Connection| -> Result<(), rusqlite::Error> {
                    let tx = c.transaction()?;
                    tx.execute(sql, params_from_iter([state_s, uid_s]))?;
                    tx.commit()?;
                    Ok(())
                },
            )
            .await?;
        Ok(())
    }

    async fn delete(&self, uid: &str) -> InterfaceResult<()> {
        let del_obj: &'static str = sqlite_query("delete-object")?;
        let del_tags: &'static str = sqlite_query("delete-tags")?;
        let del_access: &'static str = sqlite_query("delete-read-access-for-object")?;
        let index_sql = AttributeIndexSql::load()?;
        let uid_s = uid.to_owned();
        self.writer
            .call(
                move |c: &mut rusqlite::Connection| -> Result<(), rusqlite::Error> {
                    let tx = c.transaction()?;
                    tx.execute(del_obj, params_from_iter([&uid_s]))?;
                    tx.execute(del_tags, params_from_iter([&uid_s]))?;
                    index_sql.delete(&tx, &uid_s)?;
                    tx.execute(del_access, params_from_iter([&uid_s]))?;
                    tx.commit()?;
                    Ok(())
                },
            )
            .await?;
        Ok(())
    }

    async fn atomic(
        &self,
        user: &UserId,
        operations: &[AtomicOperation],
    ) -> InterfaceResult<Vec<String>> {
        let user_s: String = user.as_str().to_owned();
        let mut ops_owned = Vec::with_capacity(operations.len());
        let mut pending = Vec::new();
        for op in operations {
            ops_owned.push(OwnedOp::from_atomic(op, &mut pending)?);
        }
        let deferred = Arc::clone(&self.deferred_index);
        let v = self
            .group_write(Box::new(move |c: &rusqlite::Connection| {
                let uids = apply_owned_ops(c, &user_s, &ops_owned)?;
                deferred.push(pending);
                Ok(uids)
            }))
            .await?;
        Ok(v)
    }

    async fn is_object_owned_by(&self, uid: &str, owner: &UserId) -> InterfaceResult<bool> {
        let sql: &'static str = sqlite_query("has-row-objects")?;
        let uid_s = uid.to_owned();
        let owner_s: String = owner.as_str().to_owned();
        let owned = self
            .reader()
            .call(
                move |c: &mut rusqlite::Connection| -> Result<bool, rusqlite::Error> {
                    let mut stmt = c.prepare_cached(sql)?;
                    let exists = stmt.exists(params_from_iter([&uid_s, &owner_s]))?;
                    Ok(exists)
                },
            )
            .await?;
        Ok(owned)
    }

    async fn get_parameter(&self, name: &'static str) -> InterfaceResult<Option<String>> {
        Ok(DbParameters::get_parameter(self, name).await?)
    }

    async fn set_parameter(&self, name: &'static str, value: &str) -> InterfaceResult<()> {
        Ok(DbParameters::set_parameter(self, name, value).await?)
    }

    async fn get_or_insert_parameter(
        &self,
        name: &'static str,
        value: &str,
    ) -> InterfaceResult<String> {
        let insert_param: &'static str = sqlite_query("insert-parameter-if-absent")?;
        let select_param: &'static str = sqlite_query("select-parameter")?;
        let value_s = value.to_owned();
        let stored = retry_on_transient_lock(|| {
            let value_s = value_s.clone();
            async move {
                self.writer
                    .call(
                        move |c: &mut rusqlite::Connection| -> Result<String, rusqlite::Error> {
                            let tx = c.transaction()?;
                            tx.execute(insert_param, params_from_iter([&name, &value_s.as_str()]))?;
                            let stored =
                                tx.query_row(select_param, params_from_iter([&name]), |row| {
                                    row.get::<_, String>(0)
                                })?;
                            tx.commit()?;
                            Ok(stored)
                        },
                    )
                    .await
            }
        })
        .await?;
        Ok(stored)
    }

    async fn list_uids_for_tags(&self, tags: &HashSet<String>) -> InterfaceResult<HashSet<String>> {
        let placeholders = (1..=tags.len())
            .map(|i| format!("${i}"))
            .collect::<Vec<_>>()
            .join(", ");
        let raw_sql = sqlite_query("select-uids-from-tags")?
            .replace("@TAGS", &placeholders)
            .replace("@LEN", &format!("${}", tags.len() + 1));
        let sql = replace_dollars_with_qn(&raw_sql);
        let tag_list: Vec<String> = tags.iter().cloned().collect();
        let len_val: i64 = i64::try_from(tags.len()).unwrap_or(0);
        let set = self
            .reader()
            .call(
                move |c: &mut rusqlite::Connection| -> Result<HashSet<String>, rusqlite::Error> {
                    let mut stmt = c.prepare_cached(&sql)?;
                    // Build dynamic params: tags then len
                    let mut param_refs: Vec<&dyn rusqlite::ToSql> =
                        Vec::with_capacity(tag_list.len() + 1);
                    for t in &tag_list {
                        param_refs.push(t);
                    }
                    param_refs.push(&len_val);
                    let mut rows = stmt.query(rusqlite::params_from_iter(param_refs.iter()))?;
                    let mut ids = HashSet::new();
                    while let Some(r) = rows.next()? {
                        let id: String = r.get(0)?;
                        ids.insert(id);
                    }
                    Ok(ids)
                },
            )
            .await?;
        Ok(set)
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
        let locate = query_from_attributes::<SqlitePlaceholder>(
            researched_attributes,
            state,
            user,
            user_must_be_owner,
            vendor_id,
            options,
        )?;
        Ok(self.run_locate_query(locate).await?)
    }

    async fn find_wrapped_by(
        &self,
        wrapping_key_uid: &str,
        user: &UserId,
    ) -> InterfaceResult<Vec<(String, State, Attributes)>> {
        let sql: &'static str = sqlite_query("find-wrapped-by")?;
        let uid_s = wrapping_key_uid.to_owned();
        let user_s: String = user.as_str().to_owned();
        let rows = self
            .reader()
            .call(
                move |c: &mut rusqlite::Connection| -> Result<
                    Vec<(String, State, Attributes)>,
                    rusqlite::Error,
                > {
                    let mut stmt = c.prepare(sql)?;
                    let mut q =
                        stmt.query(params_from_iter([uid_s.as_str(), user_s.as_str()]))?;
                    let mut out = Vec::new();
                    while let Some(r) = q.next()? {
                        let id: String = r.get(0)?;
                        let state_str: String = r.get(1)?;
                        let state = State::try_from(state_str.as_str())
                            .map_err(|_e| rusqlite::Error::InvalidQuery)?;
                        let raw: String = r.get(2)?;
                        let attrs = if raw.is_empty() {
                            Attributes::default()
                        } else {
                            serde_json::from_str::<Attributes>(&raw)
                                .map_err(|_e| rusqlite::Error::InvalidQuery)?
                        };
                        out.push((id, state, attrs));
                    }
                    Ok(out)
                },
            )
            .await?;
        Ok(rows)
    }

    async fn find_all_wrapped_by(&self, wrapping_key_uid: &str) -> InterfaceResult<Vec<String>> {
        let sql: &'static str = sqlite_query("select-ids-wrapped-by")?;
        let uid_s = wrapping_key_uid.to_owned();
        let ids = self
            .reader()
            .call(
                move |c: &mut rusqlite::Connection| -> Result<Vec<String>, rusqlite::Error> {
                    let mut stmt = c.prepare(sql)?;
                    stmt.query_map([uid_s.as_str()], |r| r.get(0))?
                        .collect::<Result<Vec<String>, _>>()
                },
            )
            .await?;
        Ok(ids)
    }

    async fn find_due_for_rotation(
        &self,
        now: time::OffsetDateTime,
    ) -> InterfaceResult<Vec<(String, String)>> {
        let sql = find_due_for_rotation_query::<SqlitePlaceholder>();
        let rows = self
            .reader()
            .call(
                move |c: &mut rusqlite::Connection| -> Result<
                    Vec<(String, String, String)>,
                    rusqlite::Error,
                > {
                    let mut stmt = c.prepare(&sql)?;
                    let mut q = stmt.query([])?;
                    let mut out = Vec::new();
                    while let Some(r) = q.next()? {
                        let id: String = r.get(0)?;
                        let owner: String = r.get(1)?;
                        let attrs_json: String = r.get(2)?;
                        out.push((id, owner, attrs_json));
                    }
                    Ok(out)
                },
            )
            .await?;

        Ok(filter_due_for_rotation(
            rows.into_iter().map(|(uid, owner, attrs_json)| {
                (
                    uid,
                    owner,
                    serde_json::from_str(&attrs_json).unwrap_or_default(),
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
        let locate = find_by_rotate_name_query::<SqlitePlaceholder>(name, generation, owner);
        let sql = replace_dollars_with_qn(&locate.sql);
        let locate_params = locate.params;
        let rows = self
            .reader()
            .call(
                move |c: &mut rusqlite::Connection| -> Result<
                    Vec<(String, String)>,
                    rusqlite::Error,
                > {
                    let mut stmt = c.prepare(&sql)?;
                    let values: Vec<rusqlite::types::Value> = locate_params
                        .into_iter()
                        .map(|p| match p {
                            crate::stores::sql::locate_query::LocateParam::Text(s) => {
                                rusqlite::types::Value::Text(s)
                            }
                            crate::stores::sql::locate_query::LocateParam::I64(i) => {
                                rusqlite::types::Value::Integer(i)
                            }
                        })
                        .collect();
                    let mut q = stmt.query(rusqlite::params_from_iter(values.iter()))?;
                    let mut out = Vec::new();
                    while let Some(r) = q.next()? {
                        let id: String = r.get(0)?;
                        let attrs_json: String = r.get(1)?;
                        out.push((id, attrs_json));
                    }
                    Ok(out)
                },
            )
            .await?;

        let mut results = Vec::with_capacity(rows.len());
        for (uid, attrs_json) in rows {
            let attrs: Attributes = serde_json::from_str(&attrs_json).unwrap_or_default();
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
        let locate = query_all_from_attributes::<SqlitePlaceholder>(
            researched_attributes,
            state,
            vendor_id,
            options,
        )?;
        Ok(self.run_locate_query(locate).await?)
    }

    async fn count_all_non_destroyed(&self) -> InterfaceResult<u64> {
        let sql = sqlite_query("count-all-non-destroyed")?;
        let count = self
            .reader()
            .call(
                |c: &mut rusqlite::Connection| -> Result<u64, rusqlite::Error> {
                    c.query_row(sql, [], |row| row.get(0))
                },
            )
            .await?;
        Ok(count)
    }

    async fn reserve_gcm_invocations(
        &self,
        uid: &str,
        invocations: u64,
    ) -> InterfaceResult<Option<u64>> {
        if invocations > GCM_MAX_INVOCATIONS {
            return Ok(None);
        }
        let sql = sqlite_query("reserve-gcm-invocations")?;
        let uid = uid.to_owned();
        // within the cap, so it fits an i64
        let (invocations, max) = (invocations.cast_signed(), GCM_MAX_INVOCATIONS.cast_signed());
        let total = self
            .writer
            .call(
                move |c: &mut rusqlite::Connection| -> Result<Option<i64>, rusqlite::Error> {
                    c.query_row(sql, rusqlite::params![uid, invocations, max], |row| {
                        row.get(0)
                    })
                    .optional()
                },
            )
            .await?;
        Ok(total.map(i64::cast_unsigned))
    }

    async fn delete_gcm_invocations(&self, uid: &str) -> InterfaceResult<()> {
        let sql = sqlite_query("delete-gcm-invocations")?;
        let uid = uid.to_owned();
        self.writer
            .call(
                move |c: &mut rusqlite::Connection| -> Result<(), rusqlite::Error> {
                    c.execute(sql, rusqlite::params![uid])?;
                    Ok(())
                },
            )
            .await?;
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
        let sql = sqlite_query("reserve-derivation")?;
        let params = (
            master_uid.to_owned(),
            label_digest.to_owned(),
            length_bits,
            counter,
            keyset_base.to_owned(),
        );
        let inserted = self
            .writer
            .call(
                move |c: &mut rusqlite::Connection| -> Result<usize, rusqlite::Error> {
                    c.execute(sql, params)
                },
            )
            .await?;
        Ok(inserted == 1)
    }

    async fn max_derivation_counter(
        &self,
        keyset_base: &str,
        label_digest: &str,
        length_bits: u32,
    ) -> InterfaceResult<Option<u32>> {
        let sql = sqlite_query("max-derivation-counter")?;
        let params = (keyset_base.to_owned(), label_digest.to_owned(), length_bits);
        Ok(self
            .reader()
            .call(
                move |c: &mut rusqlite::Connection| -> Result<Option<u32>, rusqlite::Error> {
                    c.query_row(sql, params, |row| row.get(0))
                },
            )
            .await?)
    }

    async fn count_non_destroyed_keys(&self) -> InterfaceResult<u64> {
        // Filters on the ObjectType attribute (served by idx_objects_type_state)
        // instead of parsing the full object JSON.
        let sql = sqlite_query("count-non-destroyed-keys")?;
        let count = self
            .reader()
            .call(
                |c: &mut rusqlite::Connection| -> Result<u64, rusqlite::Error> {
                    c.query_row(sql, [], |row| row.get(0))
                },
            )
            .await?;
        Ok(count)
    }

    async fn key_inventory(&self) -> InterfaceResult<Vec<(KeyInventoryBucket, u64)>> {
        let sql = sqlite_query("key-inventory")?;
        let rows = self
            .reader()
            .call(
                |c: &mut rusqlite::Connection| -> Result<Vec<_>, rusqlite::Error> {
                    let mut stmt = c.prepare(sql)?;
                    let rows = stmt.query_map([], |row| {
                        Ok(key_inventory_row(
                            row.get(0)?,
                            row.get(1)?,
                            row.get(2)?,
                            row.get(3)?,
                            row.get(4)?,
                        ))
                    })?;
                    rows.collect()
                },
            )
            .await?;
        Ok(rows)
    }

    async fn key_deactivation_dates(&self) -> InterfaceResult<Vec<time::OffsetDateTime>> {
        let sql = sqlite_query("key-deactivation-dates")?;
        let raw = self
            .reader()
            .call(
                |c: &mut rusqlite::Connection| -> Result<Vec<String>, rusqlite::Error> {
                    let mut stmt = c.prepare(sql)?;
                    let rows = stmt.query_map([], |row| row.get(0))?;
                    rows.collect()
                },
            )
            .await?;
        Ok(parse_deactivation_dates(raw))
    }
}

impl DbParameters for SqlitePool {
    async fn get_parameter(&self, name: &str) -> DbResult<Option<String>> {
        let has_parameters = sqlite_query("has-table-parameters")?;
        let select_param = sqlite_query("select-parameter")?;
        let name = name.to_owned();
        self.reader()
            .call(
                move |c: &mut rusqlite::Connection| -> Result<Option<String>, rusqlite::Error> {
                    let parameters_exist: bool =
                        c.query_row(has_parameters, [], |row| row.get(0))?;
                    if !parameters_exist {
                        return Ok(None);
                    }
                    let mut statement = c.prepare_cached(select_param)?;
                    statement.query_row([name], |row| row.get(0)).optional()
                },
            )
            .await
    }

    async fn set_parameter(&self, name: &str, value: &str) -> DbResult<()> {
        let has_parameters: &'static str = sqlite_query("has-table-parameters")?;
        let create_parameters: &'static str = sqlite_query("create-table-parameters")?;
        let upsert_param: &'static str = sqlite_query("upsert-parameter")?;
        retry_on_transient_lock(|| {
            let name = name.to_owned();
            let value = value.to_owned();
            async move {
                self.writer
                    .call(
                        move |c: &mut rusqlite::Connection| -> Result<(), rusqlite::Error> {
                            let tx = c.transaction()?;
                            let exists: bool =
                                tx.query_row(has_parameters, [], |row| row.get(0))?;
                            if !exists {
                                tx.execute(create_parameters, [])?;
                            }
                            tx.execute(upsert_param, rusqlite::params![name, value])?;
                            tx.commit()?;
                            Ok(())
                        },
                    )
                    .await
            }
        })
        .await
    }

    async fn delete_parameter(&self, name: &str) -> DbResult<()> {
        let delete_param: &'static str = sqlite_query("delete-parameter")?;
        retry_on_transient_lock(|| {
            let name = name.to_owned();
            async move {
                self.writer
                    .call(
                        move |c: &mut rusqlite::Connection| -> Result<(), rusqlite::Error> {
                            let tx = c.transaction()?;
                            tx.execute(delete_param, rusqlite::params![name])?;
                            tx.commit()?;
                            Ok(())
                        },
                    )
                    .await
            }
        })
        .await
    }
}

impl Migrate for SqlitePool {
    type MigrationLock = SqliteMigrationLock;

    const MIN_RECORDED_VERSION: Option<&'static str> = Some("5.0.0");
    // SQL databases stopped recording `db_version` on normal startup in 5.15.0 (#646).
    const UNVERSIONED_BASELINE: Option<&'static str> = Some("5.15.0");

    async fn has_data(&self) -> DbResult<bool> {
        let has_table = sqlite_query("has-table-objects")?;
        let has_objects = sqlite_query("has-objects")?;
        self.reader()
            .call(move |c| {
                let exists: bool = c.query_row(has_table, [], |row| row.get(0))?;
                if !exists {
                    return Ok(false);
                }
                c.prepare_cached(has_objects)?.exists([])
            })
            .await
    }

    async fn acquire_migration_lock(&self) -> DbResult<Self::MigrationLock> {
        let lock_name = self.migration_lock_path.display().to_string();
        let file = open_owner_only(&self.migration_lock_path).map_err(|error| {
            db_error!("Cannot open SQLite migration lock '{lock_name}': {error}")
        })?;
        wait_for_migration_lock(&lock_name, MIGRATION_LOCK_TIMEOUT, async || {
            match file.try_lock() {
                Ok(()) => Ok(true),
                Err(TryLockError::WouldBlock) => Ok(false),
                Err(TryLockError::Error(error)) => Err(db_error!(
                    "Cannot acquire SQLite migration lock '{lock_name}': {error}"
                )),
            }
        })
        .await?;
        Ok(SqliteMigrationLock { _file: file })
    }

    async fn ensure_schema(&self, clear_database: bool) -> DbResult<()> {
        let enable_wal_sql = sqlite_query("enable-wal")?;
        retry_on_transient_lock(|| async {
            self.writer
                .call(move |c| c.execute_batch(enable_wal_sql))
                .await
        })
        .await?;
        self.create_schema(clear_database).await?;
        self.ensure_wrapping_key_schema().await?;
        self.ensure_activation_schema().await?;
        let optimize_sql = sqlite_query("optimize-planner")?;
        retry_on_transient_lock(|| async {
            self.writer
                .call(
                    move |c: &mut rusqlite::Connection| -> Result<(), rusqlite::Error> {
                        c.execute_batch(optimize_sql)
                    },
                )
                .await
        })
        .await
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
impl PermissionsStore for SqlitePool {
    async fn list_user_operations_granted(
        &self,
        user: &UserId,
    ) -> InterfaceResult<HashMap<String, (String, State, HashSet<KmipOperation>)>> {
        let sql: &'static str = sqlite_query("select-objects-access-obtained")?;
        let user_s: String = user.as_str().to_owned();
        let list = self
            .reader()
            .call(
                move |c: &mut rusqlite::Connection| -> Result<
                    HashMap<String, (String, State, HashSet<KmipOperation>)>,
                    rusqlite::Error,
                > {
                    let mut stmt = c.prepare_cached(sql)?;
                    let mut rows = stmt.query(params_from_iter([&user_s]))?;
                    let mut ids: HashMap<String, (String, State, HashSet<KmipOperation>)> =
                        HashMap::new();
                    while let Some(r) = rows.next()? {
                        let id: String = r.get(0)?;
                        let owner: String = r.get(1)?;
                        let state_str: String = r.get(2)?;
                        let state = State::try_from(state_str.as_str())
                            .map_err(|_err| rusqlite::Error::InvalidQuery)?;
                        let perms_raw: String = r.get(3)?;
                        let perms: HashSet<KmipOperation> = serde_json::from_str(&perms_raw)
                            .map_err(|_err| rusqlite::Error::InvalidQuery)?;
                        merge_granted_operations(&mut ids, id, owner, state, perms);
                    }
                    Ok(ids)
                },
            )
            .await?;
        Ok(list)
    }

    async fn list_object_operations_granted(
        &self,
        uid: &str,
    ) -> InterfaceResult<HashMap<String, HashSet<KmipOperation>>> {
        let sql: &'static str = sqlite_query("select-rows-read_access-with-object-id")?;
        let uid_s = uid.to_owned();
        let map = self.reader()
            .call(move |c: &mut rusqlite::Connection| -> Result<HashMap<String, HashSet<KmipOperation>>, rusqlite::Error> {
                let mut stmt = c.prepare_cached(sql)?;
                let mut rows = stmt.query(params_from_iter([&uid_s]))?;
                let mut ids: HashMap<String, HashSet<KmipOperation>> = HashMap::new();
                while let Some(r) = rows.next()? {
                    let user: String = r.get(0)?;
                    let perms_val: Value = r.get(1)?;
                    let perms: HashSet<KmipOperation> = serde_json::from_value(perms_val)
                        .map_err(|_err| rusqlite::Error::InvalidQuery)?;
                    ids.insert(user, perms);
                }
                Ok(ids)
            })
            .await?;
        Ok(map)
    }

    async fn grant_operations(
        &self,
        uid: &str,
        user: &UserId,
        operations: HashSet<KmipOperation>,
    ) -> InterfaceResult<()> {
        let sql_select: &'static str = sqlite_query("select-user-accesses-for-object")?;
        let sql_upsert: &'static str = sqlite_query("upsert-row-read_access")?;
        let uid_s = uid.to_owned();
        let user_s: String = user.as_str().to_owned();
        self.writer
            .call(
                move |c: &mut rusqlite::Connection| -> Result<(), rusqlite::Error> {
                    let mut stmt = c.prepare_cached(sql_select)?;
                    let mut perms: HashSet<KmipOperation> = stmt
                        .query_row(params_from_iter([&uid_s, &user_s]), |row| {
                            let raw: String = row.get(0)?;
                            let p: HashSet<KmipOperation> = serde_json::from_str(&raw)
                                .map_err(|_err| rusqlite::Error::InvalidQuery)?;
                            Ok(p)
                        })
                        .optional()?
                        .unwrap_or_default();
                    if operations.is_subset(&perms) {
                        return Ok(());
                    }
                    perms.extend(operations.iter().copied());
                    let json_str = serde_json::to_string(&perms)
                        .map_err(|_err| rusqlite::Error::InvalidQuery)?;
                    c.execute(sql_upsert, params_from_iter([&uid_s, &user_s, &json_str]))?;
                    Ok(())
                },
            )
            .await?;
        Ok(())
    }

    async fn remove_operations(
        &self,
        uid: &str,
        user: &UserId,
        operations: HashSet<KmipOperation>,
    ) -> InterfaceResult<()> {
        let sql_select: &'static str = sqlite_query("select-user-accesses-for-object")?;
        let sql_delete: &'static str = sqlite_query("delete-rows-read_access")?;
        let sql_update: &'static str = sqlite_query("update-rows-read_access-with-permission")?;
        let uid_s = uid.to_owned();
        let user_s: String = user.as_str().to_owned();
        let operations = operations.clone();
        self.writer
            .call(
                move |c: &mut rusqlite::Connection| -> Result<(), rusqlite::Error> {
                    let mut stmt = c.prepare_cached(sql_select)?;
                    let perms: HashSet<KmipOperation> = stmt
                        .query_row(params_from_iter([&uid_s, &user_s]), |row| {
                            let raw: String = row.get(0)?;
                            let p: HashSet<KmipOperation> = serde_json::from_str(&raw)
                                .map_err(|_err| rusqlite::Error::InvalidQuery)?;
                            Ok(p)
                        })
                        .optional()?
                        .unwrap_or_default();
                    let perms: HashSet<KmipOperation> =
                        perms.difference(&operations).copied().collect();
                    if perms.is_empty() {
                        c.execute(sql_delete, params_from_iter([&uid_s, &user_s]))?;
                        return Ok(());
                    }
                    let json_str = serde_json::to_string(&perms)
                        .map_err(|_err| rusqlite::Error::InvalidQuery)?;
                    c.execute(sql_update, params_from_iter([&uid_s, &user_s, &json_str]))?;
                    Ok(())
                },
            )
            .await?;
        Ok(())
    }

    async fn list_user_operations_on_object(
        &self,
        uid: &str,
        user: &UserId,
        no_inherited_access: bool,
    ) -> InterfaceResult<HashSet<KmipOperation>> {
        let mut user_perms = self.perms(uid, user).await?;
        if !no_inherited_access && user != "*" {
            user_perms.extend(self.perms(uid, "*").await?);
        }
        Ok(user_perms)
    }

    async fn activate_crypto_officer_ceremony(
        &self,
        sealed_record: &str,
        activated_by: &str,
        revoked_by: &str,
    ) -> InterfaceResult<()> {
        let revoke_sql: &'static str = sqlite_query("revoke-crypto-officer-activation")?;
        let insert_sql: &'static str = sqlite_query("insert-crypto-officer-activation")?;
        let sealed = sealed_record.to_owned();
        let activated_by_s = activated_by.to_owned();
        let revoked_by_s = revoked_by.to_owned();
        self.writer
            .call(
                move |c: &mut rusqlite::Connection| -> Result<(), rusqlite::Error> {
                    let tx = c.transaction()?;
                    // Revoke only this user's prior active record (0 rows affected is fine).
                    tx.execute(
                        revoke_sql,
                        params_from_iter([&revoked_by_s, &activated_by_s]),
                    )?;
                    tx.execute(insert_sql, params_from_iter([&sealed, &activated_by_s]))?;
                    tx.commit()?;
                    Ok(())
                },
            )
            .await?;
        Ok(())
    }

    async fn get_crypto_officer_activation_by(
        &self,
        user: &str,
    ) -> InterfaceResult<Option<String>> {
        let sql: &'static str = sqlite_query("select-active-crypto-officer-activation-by")?;
        let user_s = user.to_owned();
        let result: Option<String> = self
            .reader()
            .call(
                move |c: &mut rusqlite::Connection| -> Result<Option<String>, rusqlite::Error> {
                    c.query_row(sql, params_from_iter([&user_s]), |row| row.get(0))
                        .optional()
                },
            )
            .await?;
        Ok(result)
    }

    async fn is_any_crypto_officer_activated(&self) -> InterfaceResult<bool> {
        let sql: &'static str = sqlite_query("select-any-active-crypto-officer-activation")?;
        let count: i64 = self
            .reader()
            .call(
                move |c: &mut rusqlite::Connection| -> Result<i64, rusqlite::Error> {
                    c.query_row(sql, [], |row| row.get(0))
                },
            )
            .await?;
        Ok(count > 0)
    }

    async fn revoke_crypto_officer_activation(
        &self,
        revoked_by: &str,
        activated_by: &str,
    ) -> InterfaceResult<()> {
        let sql: &'static str = sqlite_query("revoke-crypto-officer-activation")?;
        let revoked_by_s = revoked_by.to_owned();
        let activated_by_s = activated_by.to_owned();
        self.writer
            .call(
                move |c: &mut rusqlite::Connection| -> Result<(), rusqlite::Error> {
                    let tx = c.transaction()?;
                    tx.execute(sql, params_from_iter([&revoked_by_s, &activated_by_s]))?;
                    tx.commit()?;
                    Ok(())
                },
            )
            .await?;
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
        let sql: &'static str = sqlite_query("upsert-crl")?;
        let issuer_id_s = issuer_id.to_owned();
        let crl_der_v = crl_der.to_vec();

        let crl_number_i = crl_number_to_sql(crl_number);
        let generated_at_s = generated_at.to_owned();
        let next_update_s = next_update.to_owned();
        Ok(self
            .writer
            .call(
                move |c: &mut rusqlite::Connection| -> Result<bool, rusqlite::Error> {
                    let tx = c.transaction()?;
                    // 0 changes: the upsert `WHERE` kept a stored CRL with a CRL Number ≥ this one.
                    let changes = tx.execute(
                        sql,
                        rusqlite::params![
                            issuer_id_s,
                            crl_der_v,
                            crl_number_i,
                            generated_at_s,
                            next_update_s
                        ],
                    )?;
                    tx.commit()?;
                    Ok(changes > 0)
                },
            )
            .await?)
    }

    async fn get_crl(&self, issuer_id: &str) -> InterfaceResult<Option<(Vec<u8>, String)>> {
        let sql: &'static str = sqlite_query("select-crl")?;
        let issuer_id_s = issuer_id.to_owned();
        let result: Option<(Vec<u8>, String)> = self
            .reader()
            .call(
                move |c: &mut rusqlite::Connection| -> Result<
                    Option<(Vec<u8>, String)>,
                    rusqlite::Error,
                > {
                    c.query_row(sql, rusqlite::params![issuer_id_s], |row| {
                        Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, String>(1)?))
                    })
                    .optional()
                },
            )
            .await?;
        Ok(result)
    }

    async fn list_crl_issuers(&self) -> InterfaceResult<Vec<(String, String)>> {
        let sql: &'static str = sqlite_query("list-crl-issuers")?;
        let result: Vec<(String, String)> = self
            .reader()
            .call(
                move |c: &mut rusqlite::Connection| -> Result<Vec<(String, String)>, rusqlite::Error> {
                    let mut stmt = c.prepare_cached(sql)?;
                    let mut q = stmt.query([])?;
                    let mut out = Vec::new();
                    while let Some(r) = q.next()? {
                        out.push((r.get::<_, String>(0)?, r.get::<_, String>(1)?));
                    }
                    Ok(out)
                },
            )
            .await?;
        Ok(result)
    }

    async fn get_max_crl_number(&self) -> InterfaceResult<Option<u64>> {
        let sql = sqlite_query("select-max-crl-number")?;
        let max: Option<i64> = self
            .reader()
            .call(
                move |c: &mut rusqlite::Connection| -> Result<Option<i64>, rusqlite::Error> {
                    // MAX() returns a single row with NULL when the table is empty.
                    // Use Option<i64> to handle both NULL and actual values.
                    c.query_row(sql, [], |row| row.get::<_, Option<i64>>(0))
                        .optional()
                        .map(Option::flatten)
                },
            )
            .await?;
        Ok(max.map(crl_number_from_sql))
    }

    async fn revoke_ui_session(&self, sid: &str, expires_at: i64, now: i64) -> InterfaceResult<()> {
        let purge_sql: &'static str = sqlite_query("purge-ui-session-revocations")?;
        let insert_sql: &'static str = sqlite_query("insert-ui-session-revocation")?;
        let sid_s = sid.to_owned();
        self.writer
            .call(
                move |c: &mut rusqlite::Connection| -> Result<(), rusqlite::Error> {
                    let tx = c.transaction()?;
                    tx.execute(insert_sql, rusqlite::params![sid_s, expires_at])?;
                    tx.execute(purge_sql, rusqlite::params![now])?;
                    tx.commit()?;
                    Ok(())
                },
            )
            .await?;
        Ok(())
    }

    async fn is_ui_session_revoked(&self, sid: &str) -> InterfaceResult<bool> {
        let sql: &'static str = sqlite_query("select-ui-session-revocation")?;
        let sid_s = sid.to_owned();
        let found: Option<i64> = self
            .reader()
            .call(
                move |c: &mut rusqlite::Connection| -> Result<Option<i64>, rusqlite::Error> {
                    c.query_row(sql, rusqlite::params![sid_s], |row| row.get::<_, i64>(0))
                        .optional()
                },
            )
            .await?;
        Ok(found.is_some())
    }
}

impl SqlitePool {
    /// Run a query built by the locate query builders and decode its
    /// `(id, state, attributes)` rows.
    async fn run_locate_query(
        &self,
        locate: LocateQuery,
    ) -> DbResult<Vec<(String, State, Attributes)>> {
        if locate.uses_attribute_index {
            self.flush_index().await?;
        }
        let sql = replace_dollars_with_qn(&locate.sql);
        let values: Vec<rusqlite::types::Value> = locate
            .params
            .into_iter()
            .map(|p| match p {
                LocateParam::Text(s) => rusqlite::types::Value::Text(s),
                LocateParam::I64(i) => rusqlite::types::Value::Integer(i),
            })
            .collect();
        self
            .reader()
            .call(
                move |c: &mut rusqlite::Connection| -> Result<
                    Vec<(String, State, Attributes)>,
                    rusqlite::Error,
                > {
                    let mut stmt = c.prepare_cached(&sql)?;
                    let mut q = stmt.query(params_from_iter(values.iter()))?;
                    let mut out = Vec::new();
                    while let Some(r) = q.next()? {
                        let id: String = r.get(0)?;
                        let state_str: String = r.get(1)?;
                        let state = State::try_from(state_str.as_str())
                            .map_err(|_err| rusqlite::Error::InvalidQuery)?;
                        let raw: String = r.get(2)?;
                        let attrs = if raw.is_empty() {
                            Attributes::default()
                        } else {
                            serde_json::from_str::<Attributes>(&raw)
                                .map_err(|_err| rusqlite::Error::InvalidQuery)?
                        };
                        out.push((id, state, attrs));
                    }
                    Ok(out)
                },
            )
            .await
    }

    async fn perms(&self, uid: &str, userid: &str) -> DbResult<HashSet<KmipOperation>> {
        let sql: &'static str = sqlite_query("select-user-accesses-for-object")?;
        let uid_s = uid.to_owned();
        let user_s = userid.to_owned();
        self.reader()
            .call(move |c: &mut rusqlite::Connection| -> Result<HashSet<KmipOperation>, rusqlite::Error> {
                let mut stmt = c.prepare_cached(sql)?;
                let res = stmt
                    .query_row(params_from_iter([&uid_s, &user_s]), |row| {
                        let raw: String = row.get(0)?;
                        let p: HashSet<KmipOperation> = serde_json::from_str(&raw)
                            .map_err(|_err| rusqlite::Error::InvalidQuery)?;
                        Ok(p)
                    })
                    .optional()?;
                Ok(res.unwrap_or_default())
            })
            .await
    }
}

// atomic_sqlite replaced by apply_owned_ops using an owned op representation

/// Objects reindexed per query by the startup reconcile.
const ATTRIBUTE_INDEX_BATCH: i64 = 1000;

/// WAL size (frames) at which the writer asks the checkpointer for a checkpoint: `SQLite`'s
/// default `wal_autocheckpoint`. With `synchronous=NORMAL` the WAL is fsynced only at a
/// checkpoint, so the power-loss window stays close to the default: one background checkpoint
/// later, bounded by `WAL_WRITER_CHECKPOINT_FRAMES`.
const WAL_CHECKPOINT_FRAMES: std::ffi::c_int = 1000;

/// Backstop: past this WAL size the writer checkpoints inline, bounding the WAL (~16 MiB) if
/// the checkpointer falls behind or stops.
const WAL_WRITER_CHECKPOINT_FRAMES: std::ffi::c_int = 4 * WAL_CHECKPOINT_FRAMES;

/// Queued objects that wake the background flusher before `INDEX_FLUSH_INTERVAL`.
const INDEX_FLUSH_OBJECTS: usize = 512;

/// Pause between two background flushes: about how long another KMS process sharing the
/// database file waits before Locate finds a new object.
const INDEX_FLUSH_INTERVAL: std::time::Duration = std::time::Duration::from_millis(100);

/// The statements keeping `object_attributes` in step with `objects` (all `'static`, so they
/// move into the `'static` closures of the connection thread).
#[derive(Clone, Copy)]
struct AttributeIndexSql {
    delete: &'static str,
    insert: &'static str,
    marker: &'static str,
}

impl AttributeIndexSql {
    fn load() -> DbResult<Self> {
        Ok(Self {
            delete: sqlite_query("delete-object-attributes")?,
            insert: sqlite_query("insert-object-attribute")?,
            marker: sqlite_query("insert-object-attributes-version-marker")?,
        })
    }

    fn delete(self, tx: &rusqlite::Connection, uid: &str) -> Result<(), rusqlite::Error> {
        tx.execute(self.delete, [uid])?;
        Ok(())
    }

    /// Replaces the rows of `uid` and records the version of its (already written) `objects`
    /// row: call it after the object row is written, in the same transaction.
    fn write(
        self,
        tx: &rusqlite::Connection,
        uid: &str,
        entries: &[IndexEntry],
    ) -> Result<(), rusqlite::Error> {
        self.delete(tx, uid)?;
        let mut stmt = tx.prepare_cached(self.insert)?;
        for e in entries {
            stmt.execute(rusqlite::params![uid, e.name, e.inst, e.value, e.num])?;
        }
        tx.execute(self.marker, [uid])?;
        Ok(())
    }
}

#[derive(Clone)]
enum OwnedOp {
    /// Its index rows are deferred (see `DeferredIndex`).
    Create {
        uid: String,
        object_json: String,
        attributes_json: Arc<str>,
        wrapping_key_id: Option<String>,
        state_s: String,
        tags: HashSet<String>,
    },
    Upsert {
        uid: String,
        object_json: String,
        attributes_json: String,
        wrapping_key_id: Option<String>,
        tags: Option<HashSet<String>>,
        state_s: String,
        index: Vec<IndexEntry>,
    },
    UpdateObject {
        uid: String,
        object_json: String,
        attributes_json: String,
        wrapping_key_id: Option<String>,
        tags: Option<HashSet<String>>,
        expected_version: Option<i64>,
        index: Vec<IndexEntry>,
    },
    CompareAndSwapObject {
        uid: String,
        expected_version: i64,
        object_json: String,
        attributes_json: String,
        wrapping_key_id: Option<String>,
        tags: Option<HashSet<String>>,
        index: Vec<IndexEntry>,
    },
    UpdateState {
        uid: String,
        state_s: String,
    },
    Delete(String),
}

impl OwnedOp {
    /// The index rows of a `Create` go to `deferred`, to be queued once the operations commit.
    fn from_atomic(op: &AtomicOperation, deferred: &mut Vec<PendingIndex>) -> DbResult<Self> {
        match op {
            AtomicOperation::Create((uid, _owner, obj, attrs, tags)) => {
                let object_json = serde_json::to_string(obj).map_err(|e| {
                    DbError::DatabaseError(format!("failed serializing the object to JSON: {e}"))
                })?;
                let attributes_json: Arc<str> = serde_json::to_string(attrs)
                    .map_err(|e| {
                        DbError::DatabaseError(format!(
                            "failed serializing the attributes to JSON: {e}"
                        ))
                    })?
                    .into();
                let wrapping_key_id = obj.wrapping_key_uid();
                let state_s = attrs.state.unwrap_or(State::PreActive).to_string();
                deferred.push(PendingIndex {
                    uid: uid.clone(),
                    attributes_json: Arc::clone(&attributes_json),
                    entries: index_entries(attrs)?.into_iter().collect(),
                });
                Ok(Self::Create {
                    uid: uid.clone(),
                    object_json,
                    attributes_json,
                    wrapping_key_id,
                    state_s,
                    tags: tags.clone(),
                })
            }
            AtomicOperation::Upsert((uid, obj, attrs, tags, state)) => {
                let object_json = serde_json::to_string(obj).map_err(|e| {
                    DbError::DatabaseError(format!("failed serializing the object to JSON: {e}"))
                })?;
                let attributes_json = serde_json::to_string(attrs).map_err(|e| {
                    DbError::DatabaseError(format!(
                        "failed serializing the attributes to JSON: {e}"
                    ))
                })?;
                let wrapping_key_id = obj.wrapping_key_uid();
                let state_s = state.to_string();
                Ok(Self::Upsert {
                    uid: uid.clone(),
                    object_json,
                    attributes_json,
                    wrapping_key_id,
                    tags: tags.clone(),
                    state_s,
                    index: index_entries(attrs)?.into_iter().collect(),
                })
            }
            AtomicOperation::UpdateObject((uid, obj, attrs, tags)) => {
                Self::update_object(uid, obj, attrs, tags, None)
            }
            AtomicOperation::UpdateObjectIfVersion((uid, obj, attrs, tags, expected)) => {
                let expected = i64::try_from(*expected).map_err(|e| {
                    DbError::DatabaseError(format!("expected version out of range: {e}"))
                })?;
                Self::update_object(uid, obj, attrs, tags, Some(expected))
            }
            AtomicOperation::CompareAndSwapObject {
                uid,
                expected_version,
                object,
                attributes,
                tags,
            } => {
                let expected_version = i64::try_from(*expected_version).map_err(|e| {
                    DbError::DatabaseError(format!("expected version out of range: {e}"))
                })?;
                let object_json = serde_json::to_string(object).map_err(|e| {
                    DbError::DatabaseError(format!("failed serializing the object to JSON: {e}"))
                })?;
                let attributes_json = serde_json::to_string(attributes).map_err(|e| {
                    DbError::DatabaseError(format!(
                        "failed serializing the attributes to JSON: {e}"
                    ))
                })?;
                let wrapping_key_id = object.wrapping_key_uid();
                Ok(Self::CompareAndSwapObject {
                    uid: uid.clone(),
                    expected_version,
                    object_json,
                    attributes_json,
                    wrapping_key_id,
                    tags: tags.clone(),
                    index: index_entries(attributes)?.into_iter().collect(),
                })
            }
            AtomicOperation::UpdateState((uid, state))
            | AtomicOperation::ResetState((uid, state)) => Ok(Self::UpdateState {
                uid: uid.clone(),
                state_s: state.to_string(),
            }),
            AtomicOperation::Delete(uid) => Ok(Self::Delete(uid.clone())),
        }
    }

    fn update_object(
        uid: &str,
        obj: &Object,
        attrs: &Attributes,
        tags: &Option<HashSet<String>>,
        expected_version: Option<i64>,
    ) -> DbResult<Self> {
        let object_json = serde_json::to_string(obj).map_err(|e| {
            DbError::DatabaseError(format!("failed serializing the object to JSON: {e}"))
        })?;
        let attributes_json = serde_json::to_string(attrs).map_err(|e| {
            DbError::DatabaseError(format!("failed serializing the attributes to JSON: {e}"))
        })?;
        Ok(Self::UpdateObject {
            uid: uid.to_owned(),
            object_json,
            attributes_json,
            wrapping_key_id: obj.wrapping_key_uid(),
            tags: tags.clone(),
            expected_version,
            index: index_entries(attrs)?.into_iter().collect(),
        })
    }
}

fn apply_owned_ops(
    tx: &rusqlite::Connection,
    owner: &str,
    ops: &[OwnedOp],
) -> DbResult<Vec<String>> {
    let mut uids = Vec::with_capacity(ops.len());
    let ins_obj_sql = sqlite_query("insert-objects")?;
    let ins_tag_sql = sqlite_query("insert-tags")?;
    let upd_obj_sql = sqlite_query("update-object-with-object")?;
    let update_if_owned_version_sql = sqlite_query("update-object-if-owned-version")?;
    let upd_obj_if_version_sql = sqlite_query("update-object-with-object-if-version")?;
    let del_tag_sql = sqlite_query("delete-tags")?;
    let ups_obj_sql = sqlite_query("upsert-object")?;
    let upd_st_sql = sqlite_query("update-object-with-state")?;
    let del_obj_sql = sqlite_query("delete-object")?;
    let del_acc_sql = sqlite_query("delete-read-access-for-object")?;
    let exists_obj_sql = sqlite_query("exists-object")?;
    let index_sql = AttributeIndexSql::load()?;

    for op in ops {
        match op {
            OwnedOp::Create {
                uid,
                object_json,
                attributes_json,
                wrapping_key_id,
                state_s,
                tags,
            } => {
                let mut stmt = tx.prepare_cached(exists_obj_sql)?;
                let exists = stmt.exists(params_from_iter([uid]))?;
                if exists {
                    return Err(DbError::Kmip21Error(
                        ErrorReason::Object_Already_Exists,
                        "one or more objects already exist".to_owned(),
                    ));
                }
                tx.execute(
                    ins_obj_sql,
                    rusqlite::params![
                        uid,
                        object_json,
                        &**attributes_json,
                        state_s,
                        owner,
                        wrapping_key_id,
                    ],
                )?;
                for tag in tags {
                    tx.execute(ins_tag_sql, params_from_iter([uid, tag.as_str()]))?;
                }
                uids.push(uid.clone());
            }
            OwnedOp::Upsert {
                uid,
                object_json,
                attributes_json,
                wrapping_key_id,
                tags,
                state_s,
                index,
            } => {
                let rows_affected = tx.execute(
                    ups_obj_sql,
                    rusqlite::params![
                        uid,
                        object_json,
                        attributes_json,
                        state_s,
                        owner,
                        wrapping_key_id,
                    ],
                )?;
                if rows_affected == 0 {
                    return Err(DbError::Unauthorized(format!(
                        "User '{owner}' does not own object '{uid}' and cannot overwrite it"
                    )));
                }
                if let Some(tags) = tags {
                    tx.execute(del_tag_sql, params_from_iter([uid]))?;
                    for tag in tags {
                        tx.execute(ins_tag_sql, params_from_iter([uid, tag.as_str()]))?;
                    }
                }
                index_sql.write(tx, uid, index)?;
                uids.push(uid.clone());
            }
            OwnedOp::UpdateObject {
                uid,
                object_json,
                attributes_json,
                wrapping_key_id,
                tags,
                expected_version,
                index,
            } => {
                if let Some(expected) = expected_version {
                    let rows_affected = tx.execute(
                        upd_obj_if_version_sql,
                        rusqlite::params![
                            object_json,
                            attributes_json,
                            wrapping_key_id,
                            uid,
                            expected
                        ],
                    )?;
                    if rows_affected == 0 {
                        return Err(DbError::Conflict(format!(
                            "object '{uid}' was modified concurrently (expected version \
                             {expected})"
                        )));
                    }
                } else {
                    tx.execute(
                        upd_obj_sql,
                        rusqlite::params![object_json, attributes_json, wrapping_key_id, uid],
                    )?;
                }
                if let Some(tags) = tags {
                    tx.execute(del_tag_sql, params_from_iter([uid]))?;
                    for tag in tags {
                        tx.execute(ins_tag_sql, params_from_iter([uid, tag.as_str()]))?;
                    }
                }
                index_sql.write(tx, uid, index)?;
                uids.push(uid.clone());
            }
            OwnedOp::CompareAndSwapObject {
                uid,
                expected_version,
                object_json,
                attributes_json,
                wrapping_key_id,
                tags,
                index,
            } => {
                let destroyed_state = State::Destroyed.to_string();
                let destroyed_compromised_state = State::Destroyed_Compromised.to_string();
                let rows_affected = tx.execute(
                    update_if_owned_version_sql,
                    rusqlite::params![
                        object_json,
                        attributes_json,
                        wrapping_key_id,
                        uid,
                        owner,
                        expected_version,
                        destroyed_state,
                        destroyed_compromised_state,
                    ],
                )?;
                if rows_affected == 0 {
                    return Err(DbError::Conflict(uid.clone()));
                }
                if let Some(tags) = tags {
                    tx.execute(del_tag_sql, params_from_iter([uid]))?;
                    for tag in tags {
                        tx.execute(ins_tag_sql, params_from_iter([uid, tag.as_str()]))?;
                    }
                }
                index_sql.write(tx, uid, index)?;
                uids.push(uid.clone());
            }
            OwnedOp::UpdateState { uid, state_s } => {
                tx.execute(upd_st_sql, params_from_iter([state_s, uid]))?;
                uids.push(uid.clone());
            }
            OwnedOp::Delete(uid) => {
                tx.execute(del_obj_sql, params_from_iter([uid]))?;
                tx.execute(del_tag_sql, params_from_iter([uid]))?;
                index_sql.delete(tx, uid)?;
                tx.execute(del_acc_sql, params_from_iter([uid]))?;
                uids.push(uid.clone());
            }
        }
    }
    Ok(uids)
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use cosmian_kms_interfaces::PermissionsStore;
    use tempfile::TempDir;

    use super::{SqlitePool, sqlite_converted_queries};
    use crate::{DbError, error::DbResult};

    /// The state-sync `UPDATE` must not overwrite a row a client rewrote after the sync read it.
    #[test]
    fn test_state_json_update_skips_concurrently_rewritten_row() -> DbResult<()> {
        let conn = rusqlite::Connection::open_in_memory()?;
        conn.execute(
            "CREATE TABLE objects (id TEXT, object TEXT, attributes TEXT, state TEXT)",
            [],
        )?;
        conn.execute(
            "INSERT INTO objects VALUES ('u', 'obj-v1', '{\"State\":\"A\"}', 'Active')",
            [],
        )?;
        let sql = sqlite_converted_queries()?
            .get("update-object-state-json")
            .ok_or_else(|| DbError::DatabaseError("query not found".to_owned()))?;
        // A client rewrites the row after the sync read it.
        conn.execute("UPDATE objects SET object='obj-v2' WHERE id='u'", [])?;
        let stale = rusqlite::params!["synced", "{}", "u", "obj-v1", "{\"State\":\"A\"}", "Active"];
        if conn.execute(sql, stale)? != 0 {
            return Err(DbError::DatabaseError(
                "stale sync overwrote a rewritten row".to_owned(),
            ));
        }
        let fresh = rusqlite::params!["synced", "{}", "u", "obj-v2", "{\"State\":\"A\"}", "Active"];
        if conn.execute(sql, fresh)? != 1 {
            return Err(DbError::DatabaseError(
                "sync skipped an unchanged row".to_owned(),
            ));
        }
        Ok(())
    }

    /// Fail unless the `crls` table holds exactly `expected` issuers.
    async fn expect_crl_issuers(pool: &SqlitePool, expected: usize) -> DbResult<()> {
        let actual = pool
            .list_crl_issuers()
            .await
            .map_err(|e| DbError::DatabaseError(e.to_string()))?
            .len();
        if actual != expected {
            return Err(DbError::DatabaseError(format!(
                "crls: expected {expected} issuer(s), got {actual}"
            )));
        }
        Ok(())
    }

    /// `clear_database` must also empty the `crls` table, not leave stale CRLs behind.
    #[tokio::test]
    async fn test_clear_database_empties_crls() -> DbResult<()> {
        let dir = TempDir::new()?;
        let file = dir.path().join("crls.db");
        {
            let pool = SqlitePool::instantiate(&file, true, None).await?;
            pool.upsert_crl(
                "issuer",
                &[1, 2, 3],
                1,
                "2026-01-01T00:00:00Z",
                "2026-01-02T00:00:00Z",
            )
            .await
            .map_err(|e| DbError::DatabaseError(e.to_string()))?;
            expect_crl_issuers(&pool, 1).await?;
        }
        // Re-opening without clearing keeps the CRL...
        expect_crl_issuers(&SqlitePool::instantiate(&file, false, None).await?, 1).await?;
        // ...clearing removes it.
        expect_crl_issuers(&SqlitePool::instantiate(&file, true, None).await?, 0).await
    }

    /// A revocation is visible to another pool on the same file (another KMS instance), is
    /// purged once expired, and is removed by `clear_database`.
    #[tokio::test]
    async fn test_ui_session_revocations_are_shared_purged_and_cleared() {
        let dir = TempDir::new().expect("temp dir");
        let file = dir.path().join("revocations.db");
        let node_a = SqlitePool::instantiate(&file, true, None)
            .await
            .expect("node A");
        let node_b = SqlitePool::instantiate(&file, false, None)
            .await
            .expect("node B");

        node_a
            .revoke_ui_session("old", 100, 0)
            .await
            .expect("revoke");
        assert!(node_b.is_ui_session_revoked("old").await.expect("lookup"));

        // A later revocation drops the entries expired by then.
        node_a
            .revoke_ui_session("new", 300, 200)
            .await
            .expect("revoke");
        assert!(!node_b.is_ui_session_revoked("old").await.expect("lookup"));
        assert!(node_b.is_ui_session_revoked("new").await.expect("lookup"));

        let cleared = SqlitePool::instantiate(&file, true, None)
            .await
            .expect("cleared");
        assert!(!cleared.is_ui_session_revoked("new").await.expect("lookup"));
    }

    /// A commit past `WAL_CHECKPOINT_FRAMES` (but below the inline backstop) is not checkpointed
    /// inside the commit, but by the background connection afterwards. The current-thread test
    /// runtime cannot run the background task until the test awaits, so the first check is
    /// deterministic.
    #[tokio::test]
    async fn test_wal_checkpoint_runs_off_the_writer() -> DbResult<()> {
        let dir = TempDir::new()?;
        let file = dir.path().join("wal.db");
        let pool = SqlitePool::instantiate(&file, true, Some(1)).await?;
        let before = std::fs::metadata(&file)?.len();
        fill_wal(&pool, 1500)?;
        let after_commit = std::fs::metadata(&file)?.len();
        crate::db_ensure!(
            after_commit == before,
            "the commit checkpointed inline ({before} -> {after_commit} bytes)"
        );
        for _ in 0..200 {
            if std::fs::metadata(&file)?.len() > before {
                return Ok(());
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        Err(DbError::DatabaseError(
            "the WAL was not checkpointed into the database file within 10 s".to_owned(),
        ))
    }

    /// Past `WAL_WRITER_CHECKPOINT_FRAMES` the writer checkpoints inside its own commit: the
    /// pages are in the main database file as soon as the commit returns.
    #[tokio::test]
    async fn test_wal_backstop_checkpoints_inline() -> DbResult<()> {
        let dir = TempDir::new()?;
        let file = dir.path().join("backstop.db");
        let pool = SqlitePool::instantiate(&file, true, Some(1)).await?;
        let before = std::fs::metadata(&file)?.len();
        fill_wal(&pool, 4500)?;
        let after = std::fs::metadata(&file)?.len();
        crate::db_ensure!(
            after > before,
            "a 4500-page commit was not checkpointed inline ({before} -> {after} bytes)"
        );
        Ok(())
    }

    /// Commit one transaction of about `pages` pages on the writer, synchronously (no await, so
    /// the background checkpointer cannot run meanwhile on a current-thread runtime).
    fn fill_wal(pool: &SqlitePool, pages: u32) -> DbResult<()> {
        let c = pool
            .writer
            .0
            .lock()
            .map_err(|e| DbError::DatabaseError(format!("writer poisoned: {e}")))?;
        c.execute_batch("CREATE TABLE wal_fill (b BLOB);")?;
        c.execute(
            "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < ?1)
             INSERT INTO wal_fill SELECT zeroblob(3000) FROM n;",
            [pages],
        )?;
        Ok(())
    }

    /// An AES key object and its attributes.
    fn key_object() -> DbResult<(
        cosmian_kmip::kmip_2_1::kmip_objects::Object,
        cosmian_kmip::kmip_2_1::kmip_attributes::Attributes,
    )> {
        use cosmian_kmip::kmip_2_1::{
            extra::tagging::VENDOR_ID_COSMIAN, kmip_attributes::Attributes,
            kmip_objects::ObjectType, kmip_types::CryptographicAlgorithm,
            requests::create_symmetric_key_kmip_object,
        };
        let attributes = Attributes {
            cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
            object_type: Some(ObjectType::SymmetricKey),
            ..Attributes::default()
        };
        let object = create_symmetric_key_kmip_object(VENDOR_ID_COSMIAN, &[0_u8; 32], &attributes)?;
        let attributes = object.attributes()?.clone();
        Ok((object, attributes))
    }

    /// Creates an AES key under `uid` (a fresh UUID when `None`).
    async fn create_key(pool: &SqlitePool, uid: Option<String>) -> DbResult<String> {
        let (object, attributes) = key_object()?;
        Ok(cosmian_kms_interfaces::ObjectsStore::create(
            pool,
            uid,
            &cosmian_kms_interfaces::UserId::from("owner"),
            &object,
            &attributes,
            &std::collections::HashSet::new(),
        )
        .await?)
    }

    /// Number of `_version` rows (0 or 1) of `uid` in `object_attributes`.
    async fn version_rows(pool: &SqlitePool, uid: &str) -> DbResult<i64> {
        let uid = uid.to_owned();
        pool.writer
            .call(move |c: &mut rusqlite::Connection| {
                c.query_row(
                    "SELECT COUNT(*) FROM object_attributes WHERE id = ?1 AND name = '_version'",
                    [uid],
                    |r| r.get(0),
                )
            })
            .await
    }

    /// Number of `object_attributes` rows of `uid`, its `_version` marker included.
    async fn index_rows(pool: &SqlitePool, uid: &str) -> DbResult<i64> {
        let uid = uid.to_owned();
        pool.writer
            .call(move |c: &mut rusqlite::Connection| {
                c.query_row(
                    "SELECT COUNT(*) FROM object_attributes WHERE id = ?1",
                    [uid],
                    |r| r.get(0),
                )
            })
            .await
    }

    /// UIDs of the AES keys of `owner` (of `length` bits when given), through the index.
    async fn locate_aes(pool: &SqlitePool, length: Option<i32>) -> DbResult<HashSet<String>> {
        use cosmian_kmip::kmip_2_1::{
            extra::tagging::VENDOR_ID_COSMIAN, kmip_attributes::Attributes,
            kmip_types::CryptographicAlgorithm,
        };
        let filter = Attributes {
            cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
            cryptographic_length: length,
            ..Attributes::default()
        };
        Ok(cosmian_kms_interfaces::ObjectsStore::find(
            pool,
            Some(&filter),
            None,
            &cosmian_kms_interfaces::UserId::from("owner"),
            true,
            VENDOR_ID_COSMIAN,
        )
        .await?
        .into_iter()
        .map(|(uid, _, _)| uid)
        .collect())
    }

    /// Creates an AES key under `uid` whose stored attributes say `length` bits.
    async fn create_key_of_length(pool: &SqlitePool, uid: &str, length: i32) -> DbResult<()> {
        let (object, mut attributes) = key_object()?;
        attributes.cryptographic_length = Some(length);
        cosmian_kms_interfaces::ObjectsStore::create(
            pool,
            Some(uid.to_owned()),
            &cosmian_kms_interfaces::UserId::from("owner"),
            &object,
            &attributes,
            &HashSet::new(),
        )
        .await?;
        Ok(())
    }

    /// #1777: a create commits only its `objects` and `tags` rows; its index rows are written
    /// in a later batch, at the latest by the first Locate, which then finds every key.
    #[tokio::test]
    async fn test_create_defers_index_until_locate() -> DbResult<()> {
        let dir = TempDir::new()?;
        let pool = SqlitePool::instantiate(&dir.path().join("defer.db"), true, Some(1)).await?;
        let mut uids = HashSet::new();
        {
            // keeps the background flusher out until the rows are checked
            let _flushing = pool.deferred_index.flushing.lock().await;
            for _ in 0..8 {
                uids.insert(create_key(&pool, None).await?);
            }
            for uid in &uids {
                crate::db_ensure!(
                    index_rows(&pool, uid).await? == 0,
                    "object '{uid}' indexed in its create commit"
                );
            }
        }
        let found = locate_aes(&pool, None).await?;
        crate::db_ensure!(found == uids, "Locate missed created keys: {found:?}");
        for uid in &uids {
            crate::db_ensure!(
                version_rows(&pool, uid).await? == 1,
                "object '{uid}' not indexed by the flush"
            );
        }
        Ok(())
    }

    /// A tag-only Locate (the SPIRE transit and PKI key lookup) is served by the tags table, so it
    /// never waits for the deferred index, even while a flush holds it. A filter on an indexed
    /// attribute (here the object type) does wait for that flush.
    #[tokio::test]
    async fn test_tag_only_locate_does_not_wait_for_the_index() -> DbResult<()> {
        use std::time::Duration;

        use cosmian_kmip::kmip_2_1::{
            extra::tagging::VENDOR_ID_COSMIAN, kmip_attributes::Attributes,
            kmip_objects::ObjectType,
        };
        use cosmian_kms_interfaces::{ObjectsStore, UserId};

        async fn find(pool: &SqlitePool, filter: &Attributes) -> DbResult<Vec<String>> {
            Ok(ObjectsStore::find(
                pool,
                Some(filter),
                None,
                &UserId::from("owner"),
                true,
                VENDOR_ID_COSMIAN,
            )
            .await?
            .into_iter()
            .map(|(uid, _, _)| uid)
            .collect())
        }

        let dir = TempDir::new()?;
        let pool = SqlitePool::instantiate(&dir.path().join("tags.db"), true, Some(1)).await?;
        let (object, attributes) = key_object()?;
        let uid = ObjectsStore::create(
            &pool,
            None,
            &UserId::from("owner"),
            &object,
            &attributes,
            &HashSet::from(["transit".to_owned()]),
        )
        .await?;
        let mut tagged = Attributes::default();
        tagged.set_tags(VENDOR_ID_COSMIAN, ["transit"])?;
        let typed = Attributes {
            object_type: Some(ObjectType::SymmetricKey),
            ..tagged.clone()
        };

        let flushing = pool.deferred_index.flushing.lock().await;
        let found = tokio::time::timeout(Duration::from_secs(5), find(&pool, &tagged))
            .await
            .ok()
            .transpose()?;
        crate::db_ensure!(
            found == Some(vec![uid.clone()]),
            "a tag-only Locate waited for the index flush, or found {found:?}"
        );
        let waited = tokio::time::timeout(Duration::from_millis(200), find(&pool, &typed))
            .await
            .is_err();
        crate::db_ensure!(
            waited,
            "a Locate on an indexed attribute skipped the index flush"
        );
        drop(flushing);
        let found = find(&pool, &typed).await?;
        crate::db_ensure!(found == [uid], "typed Locate found {found:?}");
        Ok(())
    }

    /// Without any Locate, the background flusher indexes a created key.
    #[tokio::test]
    async fn test_background_flush_indexes_without_locate() -> DbResult<()> {
        let dir = TempDir::new()?;
        let pool = SqlitePool::instantiate(&dir.path().join("timer.db"), true, Some(1)).await?;
        let uid = create_key(&pool, None).await?;
        for _ in 0..100 {
            if version_rows(&pool, &uid).await? == 1 {
                return Ok(());
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        Err(DbError::DatabaseError(format!(
            "object '{uid}' not indexed within 5 s"
        )))
    }

    /// An update or a delete committed before the flush wins: the flush never writes the rows
    /// of the attributes the object was created with.
    #[tokio::test]
    async fn test_flush_skips_objects_rewritten_or_deleted_since_create() -> DbResult<()> {
        use cosmian_kms_interfaces::ObjectsStore;
        let dir = TempDir::new()?;
        let pool = SqlitePool::instantiate(&dir.path().join("race.db"), true, Some(1)).await?;

        // updated before the flush
        create_key_of_length(&pool, "updated", 256).await?;
        let (object, mut attributes) = key_object()?;
        attributes.cryptographic_length = Some(128);
        pool.update_object("updated", &object, &attributes, None)
            .await?;

        // deleted before the flush
        create_key_of_length(&pool, "deleted", 256).await?;
        pool.delete("deleted").await?;

        // deleted, then created again under the same UID with other attributes
        create_key_of_length(&pool, "recreated", 256).await?;
        pool.delete("recreated").await?;
        create_key_of_length(&pool, "recreated", 128).await?;

        let wide = locate_aes(&pool, Some(256)).await?;
        crate::db_ensure!(wide.is_empty(), "stale create rows located: {wide:?}");
        let narrow = locate_aes(&pool, Some(128)).await?;
        let expected: HashSet<String> = ["updated", "recreated"].map(str::to_owned).into();
        crate::db_ensure!(narrow == expected, "current rows not located: {narrow:?}");
        crate::db_ensure!(
            index_rows(&pool, "deleted").await? == 0,
            "a deleted object was indexed"
        );
        Ok(())
    }

    /// A create whose caller is dropped while its write waits for the writer still commits,
    /// and its index rows are still queued: Locate finds the object.
    #[tokio::test]
    async fn test_dropped_create_caller_still_indexes() -> DbResult<()> {
        use cosmian_kms_interfaces::ObjectsStore;
        let dir = TempDir::new()?;
        let pool = SqlitePool::instantiate(&dir.path().join("drop.db"), true, Some(1)).await?;
        let (locked_tx, locked_rx) = std::sync::mpsc::channel::<()>();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let writer = std::sync::Arc::clone(&pool.writer.0);
        let holder = std::thread::spawn(move || {
            let _guard = writer.lock();
            locked_tx.send(()).ok();
            release_rx.recv().ok();
        });
        locked_rx
            .recv()
            .map_err(|e| DbError::DatabaseError(e.to_string()))?;
        let dropped = tokio::time::timeout(
            std::time::Duration::from_millis(100),
            create_key_of_length(&pool, "dropped", 256),
        )
        .await;
        crate::db_ensure!(dropped.is_err(), "the create did not wait for the writer");
        release_tx.send(()).ok();
        holder
            .join()
            .map_err(|_e| DbError::DatabaseError("writer holder panicked".to_owned()))?;
        // the abandoned write commits on its own blocking task
        for _ in 0..100 {
            if pool.retrieve("dropped").await?.is_some() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        let found = locate_aes(&pool, None).await?;
        crate::db_ensure!(
            found.contains("dropped"),
            "an abandoned create was committed but not located: {found:?}"
        );
        Ok(())
    }

    /// A flush that fails keeps its rows queued and fails the Locate; the next flush writes
    /// them.
    #[tokio::test]
    async fn test_failed_flush_requeues_rows() -> DbResult<()> {
        let dir = TempDir::new()?;
        let file = dir.path().join("requeue.db");
        let pool = SqlitePool::instantiate(&file, true, Some(1)).await?;
        rusqlite::Connection::open(&file)?.execute_batch(
            "CREATE TRIGGER fail_index BEFORE INSERT ON object_attributes \
             BEGIN SELECT RAISE(ABORT, 'index write refused'); END;",
        )?;
        let uid = create_key(&pool, None).await?;
        crate::db_ensure!(
            locate_aes(&pool, None).await.is_err(),
            "Locate succeeded although its flush failed"
        );
        rusqlite::Connection::open(&file)?.execute_batch("DROP TRIGGER fail_index;")?;
        // only rows queued again can index the object before a restart
        let found = locate_aes(&pool, None).await?;
        crate::db_ensure!(
            found == HashSet::from([uid.clone()]),
            "object '{uid}' not located after a retried flush: {found:?}"
        );
        Ok(())
    }

    /// Index rows still queued when the pool goes away are rebuilt by the next startup.
    #[tokio::test]
    async fn test_queued_index_rows_are_rebuilt_after_restart() -> DbResult<()> {
        let dir = TempDir::new()?;
        let file = dir.path().join("restart.db");
        let uid = {
            let pool = SqlitePool::instantiate(&file, true, Some(1)).await?;
            create_key(&pool, None).await?
        };
        let pool = SqlitePool::instantiate(&file, false, Some(1)).await?;
        let found = locate_aes(&pool, None).await?;
        crate::db_ensure!(
            found == HashSet::from([uid.clone()]),
            "object '{uid}' not located after a restart: {found:?}"
        );
        Ok(())
    }

    /// Both keys of an `atomic` key-pair create are located.
    #[tokio::test]
    async fn test_atomic_creates_are_located() -> DbResult<()> {
        use cosmian_kms_interfaces::{AtomicOperation, ObjectsStore, UserId};
        let dir = TempDir::new()?;
        let pool = SqlitePool::instantiate(&dir.path().join("pair.db"), true, Some(1)).await?;
        let (object, attributes) = key_object()?;
        let owner = UserId::from("owner");
        let ops = ["first", "second"].map(|uid| {
            AtomicOperation::Create((
                uid.to_owned(),
                owner.clone(),
                object.clone(),
                attributes.clone(),
                HashSet::new(),
            ))
        });
        pool.atomic(&owner, &ops).await?;
        let found = locate_aes(&pool, None).await?;
        let expected: HashSet<String> = ["first", "second"].map(str::to_owned).into();
        crate::db_ensure!(found == expected, "atomic creates not located: {found:?}");
        Ok(())
    }

    /// A failing write inside a group commit rolls back alone, the statements it already ran
    /// included (an `atomic` creating a fresh object, then a duplicate UID); the other writes of
    /// its group are committed and indexed.
    #[tokio::test]
    async fn test_group_commit_isolates_a_failing_write() -> DbResult<()> {
        use cosmian_kms_interfaces::{AtomicOperation, ObjectsStore, UserId};
        let dir = TempDir::new()?;
        let pool = SqlitePool::instantiate(&dir.path().join("group.db"), true, Some(1)).await?;
        create_key(&pool, Some("dup".to_owned())).await?;

        // Hold the writer until all 32 writes are queued, so that they commit in one group.
        let (locked_tx, locked_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let writer = std::sync::Arc::clone(&pool.writer.0);
        let holder = tokio::task::spawn_blocking(move || {
            let _guard = writer.lock();
            locked_tx.send(()).ok();
            release_rx.recv().ok();
        });
        locked_rx
            .await
            .map_err(|e| DbError::DatabaseError(e.to_string()))?;

        let uids: Vec<String> = (0..31).map(|_| uuid::Uuid::new_v4().to_string()).collect();
        let (object, attributes) = key_object()?;
        let owner = UserId::from("owner");
        let failing = [
            AtomicOperation::Create((
                "partial".to_owned(),
                owner.clone(),
                object.clone(),
                attributes.clone(),
                std::collections::HashSet::new(),
            )),
            AtomicOperation::Create((
                "dup".to_owned(),
                owner.clone(),
                object,
                attributes,
                std::collections::HashSet::new(),
            )),
        ];
        let creates =
            futures::future::join_all(uids.iter().map(|uid| create_key(&pool, Some(uid.clone()))));
        let (created, failed, ()) = tokio::join!(creates, pool.atomic(&owner, &failing), async {
            while pool
                .write_queue
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .len()
                < 32
            {
                tokio::task::yield_now().await;
            }
            release_tx.send(()).ok();
        });
        holder
            .await
            .map_err(|e| DbError::DatabaseError(e.to_string()))?;
        pool.flush_index().await?;

        crate::db_ensure!(
            matches!(&failed, Err(e) if e.to_string().contains("already exist")),
            "duplicate UID not rejected: {failed:?}"
        );
        crate::db_ensure!(
            pool.retrieve("partial").await?.is_none() && index_rows(&pool, "partial").await? == 0,
            "the failed write was partially committed"
        );
        for (uid, result) in uids.iter().zip(created) {
            crate::db_ensure!(result.is_ok(), "write '{uid}' failed: {result:?}");
            crate::db_ensure!(
                pool.retrieve(uid).await?.is_some(),
                "object '{uid}' not committed"
            );
            crate::db_ensure!(
                version_rows(&pool, uid).await? == 1,
                "object '{uid}' not indexed"
            );
        }
        Ok(())
    }

    /// A table created by a development build without `seq` is rebuilt at startup and its
    /// objects are reindexed.
    #[tokio::test]
    async fn test_old_object_attributes_layout_is_rebuilt() -> DbResult<()> {
        let dir = TempDir::new()?;
        let file = dir.path().join("layout.db");
        let uid = {
            let pool = SqlitePool::instantiate(&file, true, Some(1)).await?;
            let uid = create_key(&pool, None).await?;
            pool.writer
                .call(|c: &mut rusqlite::Connection| {
                    c.execute_batch(
                        "DROP TABLE object_attributes;
                         CREATE TABLE object_attributes (id VARCHAR(128) NOT NULL, name VARCHAR(255) NOT NULL, inst INTEGER NOT NULL, value VARCHAR(191) NOT NULL, num BIGINT, CONSTRAINT object_attributes_pkey PRIMARY KEY (id, name, inst, value));
                         CREATE INDEX idx_object_attributes_name_value ON object_attributes (name, value, id);",
                    )
                })
                .await?;
            uid
        };
        let pool = SqlitePool::instantiate(&file, false, Some(1)).await?;
        let columns: Vec<String> = pool
            .writer
            .call(|c: &mut rusqlite::Connection| {
                c.prepare("PRAGMA table_info(object_attributes)")?
                    .query_map([], |r| r.get(1))?
                    .collect::<Result<Vec<String>, _>>()
            })
            .await?;
        crate::db_ensure!(
            columns.iter().any(|c| c == "seq"),
            "object_attributes not rebuilt: {columns:?}"
        );
        crate::db_ensure!(
            version_rows(&pool, &uid).await? == 1,
            "object '{uid}' not reindexed after the rebuild"
        );
        Ok(())
    }

    /// Numeric Locate filters (a date range and the usage-mask bit test) are served by the
    /// partial `(name, num, seq, id)` index, and an equality filter by the covering
    /// `(name, value, seq, id)` index.
    #[tokio::test]
    async fn test_locate_numeric_filters_use_partial_num_index() -> DbResult<()> {
        use cosmian_kmip::{
            kmip_0::kmip_types::CryptographicUsageMask,
            kmip_2_1::{
                extra::tagging::VENDOR_ID_COSMIAN, kmip_attributes::Attributes,
                kmip_operations::LocateDateRange, kmip_types::CryptographicAlgorithm,
            },
        };
        use cosmian_kms_interfaces::FindOptions;
        use time::OffsetDateTime;

        use super::{LocateParam, SqlitePlaceholder, query_all_from_attributes};

        let dir = TempDir::new()?;
        let pool = SqlitePool::instantiate(&dir.path().join("plan.db"), true, Some(1)).await?;
        let date_range = FindOptions {
            date_ranges: vec![LocateDateRange {
                attribute_name: "ActivationDate".to_owned(),
                start: OffsetDateTime::UNIX_EPOCH,
                end: OffsetDateTime::now_utc(),
            }],
            ..FindOptions::default()
        };
        let usage_mask = Attributes {
            cryptographic_usage_mask: Some(CryptographicUsageMask::Encrypt),
            ..Attributes::default()
        };
        let algorithm = Attributes {
            cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
            ..Attributes::default()
        };
        for (case, attributes, options, index) in [
            (
                "date range",
                None,
                &date_range,
                "idx_object_attributes_name_num",
            ),
            (
                "usage mask",
                Some(&usage_mask),
                &FindOptions::default(),
                "idx_object_attributes_name_num",
            ),
            // index-only: `id` must stay in the insertion-ordered equality index
            (
                "equality",
                Some(&algorithm),
                &FindOptions::default(),
                "COVERING INDEX idx_object_attributes_name_value",
            ),
        ] {
            let locate = query_all_from_attributes::<SqlitePlaceholder>(
                attributes,
                None,
                VENDOR_ID_COSMIAN,
                options,
            )?;
            let sql = format!(
                "EXPLAIN QUERY PLAN {}",
                super::replace_dollars_with_qn(&locate.sql)
            );
            let values: Vec<rusqlite::types::Value> = locate
                .params
                .into_iter()
                .map(|p| match p {
                    LocateParam::Text(s) => rusqlite::types::Value::Text(s),
                    LocateParam::I64(i) => rusqlite::types::Value::Integer(i),
                })
                .collect();
            let plan = pool
                .reader()
                .call(
                    move |c: &mut rusqlite::Connection| -> Result<Vec<String>, rusqlite::Error> {
                        let mut stmt = c.prepare(&sql)?;
                        stmt.query_map(rusqlite::params_from_iter(values.iter()), |r| r.get(3))?
                            .collect()
                    },
                )
                .await?;
            crate::db_ensure!(
                plan.iter().any(|d| d.contains(index)),
                "{case} not served by {index}: {plan:?}"
            );
        }
        Ok(())
    }

    /// The database file (new or pre-existing) and its migration lock are owner-only.
    #[cfg(unix)]
    #[tokio::test]
    async fn test_sqlite_file_permissions_0o600() -> DbResult<()> {
        use std::{
            fs,
            os::unix::fs::{MetadataExt, PermissionsExt},
        };

        let dir = TempDir::new()?;
        let fresh = dir.path().join("fresh.db");
        let existing = dir.path().join("existing.db");
        fs::write(&existing, b"")?;
        fs::set_permissions(&existing, fs::Permissions::from_mode(0o644))?;
        for file in [&fresh, &existing] {
            SqlitePool::instantiate(file, false, None).await?;
            let mode = fs::metadata(file)?.mode() & 0o777;
            crate::db_ensure!(mode == 0o600, "{file:?} has mode {mode:o}");
            let lock = format!("{}.migration.lock", file.display());
            let lock_mode = fs::metadata(&lock)?.mode() & 0o777;
            crate::db_ensure!(lock_mode == 0o600, "{lock} has mode {lock_mode:o}");
        }
        Ok(())
    }
}

#[cfg(test)]
mod characterization_tests {
    //! Characterization tests pinning the BASE round-robin reader selection of `SqlitePool`.

    use std::{path::Path, sync::atomic::Ordering};

    use tempfile::TempDir;

    use super::SqlitePool;

    #[tokio::test]
    async fn characterization_sqlite_reader_round_robin_cycles_over_all_readers() {
        let tmp = TempDir::new().unwrap();
        let pool = SqlitePool::instantiate(&tmp.path().join("kms.db"), true, Some(3))
            .await
            .unwrap();
        assert_eq!(pool.readers.len(), 3);
        pool.reader_idx.store(0, Ordering::Relaxed);

        let expected = [0_usize, 1, 2, 0, 1, 2, 0];
        for want in expected {
            let got = pool.reader();
            assert!(std::ptr::eq(got, std::ptr::from_ref(&pool.readers[want])));
        }
        assert_eq!(pool.reader_idx.load(Ordering::Relaxed), 7);
    }

    #[tokio::test]
    async fn characterization_sqlite_reader_single_reader_always_selected() {
        let tmp = TempDir::new().unwrap();
        let pool = SqlitePool::instantiate(Path::new(&tmp.path().join("kms.db")), true, Some(0))
            .await
            .unwrap();
        // `max_connections = 0` is clamped to one reader
        assert_eq!(pool.readers.len(), 1);
        for _ in 0..4 {
            assert!(std::ptr::eq(pool.reader(), pool.readers.first().unwrap()));
        }
    }

    #[tokio::test]
    async fn characterization_sqlite_reader_counter_wraps_modulo_readers() {
        let tmp = TempDir::new().unwrap();
        let pool = SqlitePool::instantiate(&tmp.path().join("kms.db"), true, Some(4))
            .await
            .unwrap();
        // The counter wraps around usize::MAX: usize::MAX % 4 == 3, then wraps to 0.
        pool.reader_idx.store(usize::MAX, Ordering::Relaxed);
        assert!(std::ptr::eq(
            pool.reader(),
            std::ptr::from_ref(&pool.readers[3])
        ));
        assert!(std::ptr::eq(pool.reader(), pool.readers.first().unwrap()));
    }
}
