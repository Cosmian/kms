//! `AuditStore`: a cheaply cloneable handle to the audit writer task.
//!
//! * `AuditStore` is a cheaply cloneable handle (wraps a channel `Sender`) shared by
//!   every backend — File (`start_with_max_size`) and `PostgreSQL` (`start_postgres`).
//! * A single background tokio task is the **sole owner** of the sink (see
//!   `file_sink::FileSink` / `cosmian_kms_server_database::PgAuditSink`), the monotonic
//!   event counter, and the previous-row hash. This design avoids any mutex around the
//!   sink and guarantees write order under concurrent requests.
//! * Initialization policy intentionally differs per backend: the File backend always
//!   starts immediately (`start_with_max_size()` returns synchronously; recovery and lock
//!   acquisition happen inside the spawned task, self-healing in the background — see
//!   `FileSink::resume`). The `PostgreSQL` backend connects, acquires its advisory lock,
//!   and verifies the chain SYNCHRONOUSLY inside `start_postgres()` — a failure there
//!   propagates up to `Kms::create_audit_store`, which aborts server startup: there is
//!   no runtime fallback to the file backend, even if `--audit-file-path` is also set.
//! * The middleware calls `enqueue()` which is a non-blocking `try_send`.  If the
//!   channel is full (beyond the configured capacity) the draft is silently dropped
//!   and an error is logged — we never block the request path.

use std::{
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

use cosmian_kms_access::audit::AuditEventDraft;
use cosmian_kms_interfaces::{AuditSink, ChainHead};
use cosmian_logger::error;
use tokio::sync::{mpsc, watch};

use super::{
    file_sink::{AuditWriteState, FileSink},
    writer::{CommittedHead, writer_loop},
};
use crate::{error::KmsError, result::KResult};

/// Message sent to the writer task over the channel.
pub(crate) enum WriterMsg {
    /// A draft event to persist. Boxed so the `Flush` variant (a bare `oneshot::Sender`)
    /// doesn't force every enum instance to reserve `AuditEventDraft`'s full size.
    Event(Box<AuditEventDraft>),
    /// Drafts to persist in order; `ack` receives `true` only if every one was durably
    /// written (fail-closed mode awaits it).
    Durable {
        drafts: Vec<AuditEventDraft>,
        ack: tokio::sync::oneshot::Sender<bool>,
    },
    /// A synchronization barrier: the writer acknowledges once every message
    /// enqueued before this one has been written (and, for `File`, `fsync`'d).
    /// Used by tests to await the writer's progress deterministically instead
    /// of sleeping.
    #[cfg(test)]
    Flush(tokio::sync::oneshot::Sender<()>),
}

/// Cloneable handle to the file audit writer task.
#[derive(Clone)]
pub(crate) struct AuditStore {
    sender: mpsc::Sender<WriterMsg>,
    /// Counts events dropped because the channel was full or the writer failed to persist them.
    /// Checked by the writer loop to emit a sentinel event before the next real event.
    dropped_count: Arc<AtomicU64>,
    /// Set by the writer once the configured `max_size_bytes` cap is reached.
    write_state: Arc<AuditWriteState>,
    /// Last durably written `(id, row_hash)`, published by the writer task.
    head: watch::Receiver<CommittedHead>,
}

impl AuditStore {
    /// Initialises the audit file store and spawns the background writer task.
    ///
    /// Returns immediately: the channel is created and handed back synchronously so the
    /// middleware can start enqueueing events right away, even before the writer has
    /// acquired the lock or opened the file. `channel_capacity` is the number of events
    /// that can be buffered before new events are dropped. Must be ≥ 1.
    ///
    /// `max_size_bytes`, when `Some`, stops all writes once the file reaches that many
    /// bytes — see `AuditFileConfig::audit_file_max_size_bytes`. `None` is unlimited.
    ///
    /// Recovery, locking, and opening all happen inside `FileSink::resume`, awaited by
    /// the spawned writer task. This call never blocks on file I/O or lock contention.
    ///
    /// # Errors
    /// Returns an error if `channel_capacity` is zero.
    pub(crate) fn start_with_max_size(
        path: &Path,
        channel_capacity: usize,
        max_size_bytes: Option<u64>,
    ) -> KResult<Self> {
        if channel_capacity == 0 {
            return Err(KmsError::ServerError(
                "audit: channel_capacity must be at least 1".to_owned(),
            ));
        }

        let (tx, rx) = mpsc::channel::<WriterMsg>(channel_capacity);
        let (head_tx, head_rx) = watch::channel((-1, [0_u8; 32]));
        let dropped_count = Arc::new(AtomicU64::new(0));
        let dropped_count_for_writer = Arc::clone(&dropped_count);
        let write_state = Arc::new(AuditWriteState::new(max_size_bytes));
        let write_state_for_writer = Arc::clone(&write_state);
        let path = path.to_path_buf();

        tokio::spawn(async move {
            let mut sink = FileSink::new(path, write_state_for_writer, false);
            match sink.resume().await {
                Ok(chain_head) => {
                    writer_loop(
                        sink,
                        chain_head.next_id,
                        chain_head.prev_hash,
                        rx,
                        dropped_count_for_writer,
                        head_tx,
                    )
                    .await;
                }
                Err(e) => {
                    error!(
                        "AuditFileStore: audit sink failed to resume ({e}) — audit logging is \
                         disabled for this process"
                    );
                }
            }
        });

        Ok(Self {
            sender: tx,
            dropped_count,
            write_state,
            head: head_rx,
        })
    }

    /// Connects to the `PostgreSQL` audit backend, acquires `instance_id`'s advisory
    /// lock, ensures the schema is current, and verifies the entire existing chain —
    /// all SYNCHRONOUSLY, before returning. Unlike [`Self::start_with_max_size`] (File),
    /// a failure at any of these steps propagates as an error here, and
    /// `Kms::create_audit_store` aborts server startup on it — there is no runtime
    /// fallback to the file backend, even if `--audit-file-path` is also set.
    ///
    /// `channel_capacity` is the number of events that can be buffered before new events
    /// are dropped once steady-state writing begins. Must be ≥ 1.
    ///
    /// # Errors
    /// Returns an error if `channel_capacity` is 0, the connection/advisory
    /// lock/schema-validation fails, or the existing chain fails full verification.
    #[cfg(feature = "audit-postgres")]
    pub(crate) async fn start_postgres(
        url: &str,
        instance_id: &str,
        channel_capacity: usize,
        fail_closed: bool,
    ) -> KResult<Self> {
        if channel_capacity == 0 {
            return Err(KmsError::ServerError(
                "audit: channel_capacity must be at least 1".to_owned(),
            ));
        }

        let mut sink = cosmian_kms_server_database::PgAuditSink::connect(url, instance_id)
            .await
            .map_err(|e| {
                KmsError::ServerError(format!(
                    "audit: cannot connect to the PostgreSQL audit backend: {e}"
                ))
            })?;
        sink.set_fail_closed(fail_closed);
        let chain_head = sink.resume().await.map_err(|e| {
            KmsError::ServerError(format!(
                "audit: cannot resume the PostgreSQL audit chain: {e}"
            ))
        })?;

        // The PostgreSQL backend has no size-cap concept; `AuditWriteState::default()`
        // (`max_size_bytes: None`) makes `enqueue()`'s fast pre-check a permanent no-op.
        Ok(Self::spawn_writer(
            sink,
            chain_head,
            channel_capacity,
            Arc::new(AuditWriteState::default()),
        ))
    }

    #[cfg(not(feature = "audit-postgres"))]
    pub(crate) async fn start_postgres(
        _url: &str,
        _instance_id: &str,
        _channel_capacity: usize,
        _fail_closed: bool,
    ) -> KResult<Self> {
        Err(KmsError::ServerError(
            "PostgreSQL audit support is not enabled in this build (Cargo feature `audit-postgres`)"
                .to_owned(),
        ))
    }

    /// Like [`Self::start_with_max_size`], but synchronous about recovery: the lock is
    /// acquired and the chain verified before returning, and a broken chain aborts startup
    /// (`--audit-fail-closed`). Torn-tail repair is still allowed.
    ///
    /// # Errors
    /// Returns an error if `channel_capacity` is 0 or the existing chain is broken.
    pub(crate) async fn start_file_fail_closed(
        path: &Path,
        channel_capacity: usize,
        max_size_bytes: Option<u64>,
    ) -> KResult<Self> {
        if channel_capacity == 0 {
            return Err(KmsError::ServerError(
                "audit: channel_capacity must be at least 1".to_owned(),
            ));
        }
        let write_state = Arc::new(AuditWriteState::new(max_size_bytes));
        let mut sink = FileSink::new(path.to_path_buf(), Arc::clone(&write_state), true);
        let chain_head = sink
            .resume()
            .await
            .map_err(|e| KmsError::ServerError(format!("audit: {e}")))?;
        Ok(Self::spawn_writer(
            sink,
            chain_head,
            channel_capacity,
            write_state,
        ))
    }

    /// Creates the channel and spawns the writer task owning `sink`, resumed at `head`.
    fn spawn_writer<S: AuditSink + 'static>(
        sink: S,
        head: ChainHead,
        channel_capacity: usize,
        write_state: Arc<AuditWriteState>,
    ) -> Self {
        let (tx, rx) = mpsc::channel::<WriterMsg>(channel_capacity);
        let (head_tx, head_rx) = watch::channel((-1, [0_u8; 32]));
        let dropped_count = Arc::new(AtomicU64::new(0));
        let dropped_count_for_writer = Arc::clone(&dropped_count);
        tokio::spawn(async move {
            writer_loop(
                sink,
                head.next_id,
                head.prev_hash,
                rx,
                dropped_count_for_writer,
                head_tx,
            )
            .await;
        });
        Self {
            sender: tx,
            dropped_count,
            write_state,
            head: head_rx,
        }
    }

    /// `(id, row_hash)` of the last event durably written by the writer (`(-1, zeros)` while
    /// the chain is empty or the writer has not resumed yet).
    pub(crate) fn committed_head(&self) -> CommittedHead {
        *self.head.borrow()
    }

    /// Enqueues one or more draft events for writing.  Non-blocking: if the channel is
    /// full an event is dropped and the `dropped_count` counter is incremented.  The writer
    /// loop drains that counter before each real event and emits a synthetic
    /// `operation = "audit:eviction"` sentinel that joins the hash chain — making drops
    /// detectable by `ckms audit verify` and compliance tools.
    ///
    /// If the writer has reported that the configured `max_size_bytes` cap was reached,
    /// every draft is rejected immediately (same observable effect as a full channel) —
    /// the writer will never write them anyway.
    ///
    /// **Note**: for batch requests, `try_send` is called per-draft sequentially.
    /// If the channel fills mid-batch, early drafts are persisted and later ones are
    /// dropped — the sentinel will account for them on the next successful enqueue.
    /// Returns `true` if every draft was successfully queued, `false` if any was dropped.
    pub(crate) fn enqueue(&self, drafts: impl IntoIterator<Item = AuditEventDraft>) -> bool {
        if self.write_state.size_limit_reached.load(Ordering::Relaxed) {
            return false;
        }

        let mut all_queued = true;
        for draft in drafts {
            match self.sender.try_send(WriterMsg::Event(Box::new(draft))) {
                Ok(()) => {}
                Err(mpsc::error::TrySendError::Full(_)) => {
                    self.dropped_count.fetch_add(1, Ordering::Relaxed);
                    error!("AuditFileStore: channel full, dropping audit event");
                    all_queued = false;
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    error!("AuditFileStore: writer task has stopped, audit event dropped");
                    all_queued = false;
                }
            }
        }
        all_queued
    }

    /// Durably persists `drafts` (in order) and returns `true` only if every one was
    /// written (file `fsync` / PostgreSQL commit) — the fail-closed write-ahead primitive.
    ///
    /// With `wait_for_room == false` a full channel refuses immediately (`false`) instead
    /// of queueing: the request must not run if its intent record cannot even be queued.
    /// With `true` the call waits for room (the operation already ran; its outcome is
    /// awaited, never dropped).
    pub(crate) async fn persist(&self, drafts: Vec<AuditEventDraft>, wait_for_room: bool) -> bool {
        if self.write_state.size_limit_reached.load(Ordering::Relaxed) {
            return false;
        }
        let (ack, ack_rx) = tokio::sync::oneshot::channel();
        let msg = WriterMsg::Durable { drafts, ack };
        let sent = if wait_for_room {
            self.sender.send(msg).await.is_ok()
        } else {
            match self.sender.try_send(msg) {
                Ok(()) => true,
                Err(mpsc::error::TrySendError::Full(_)) => {
                    error!("AuditFileStore: channel full, audit record refused (fail-closed)");
                    false
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    error!(
                        "AuditFileStore: writer task has stopped, audit record refused (fail-closed)"
                    );
                    false
                }
            }
        };
        sent && ack_rx.await.unwrap_or(false)
    }

    /// Whether the `--audit-file-max-size-bytes` cap was reached (nothing is written anymore).
    pub(crate) fn is_size_limit_reached(&self) -> bool {
        self.write_state.size_limit_reached.load(Ordering::Relaxed)
    }

    /// Number of writer messages queued and not yet processed.
    pub(crate) fn backlog(&self) -> usize {
        self.sender.max_capacity() - self.sender.capacity()
    }

    /// Whether the writer task has stopped (its receiver is gone).
    pub(crate) fn is_writer_stopped(&self) -> bool {
        self.sender.is_closed()
    }
}

/// Test-only constructors and barriers on `AuditStore`.
#[cfg(test)]
impl AuditStore {
    /// Awaits until every event enqueued before this call has been written by
    /// the writer task (and, for the real `File` sink, `fsync`'d). Unlike
    /// `enqueue`, this uses a blocking `send` so the barrier itself is never
    /// dropped under channel saturation.
    ///
    /// Gives tests a deterministic drain point instead of a fixed sleep. A
    /// no-op if the writer task has already stopped.
    pub(crate) async fn flush(&self) {
        let (tx, rx) = tokio::sync::oneshot::channel();
        if self.sender.send(WriterMsg::Flush(tx)).await.is_ok() {
            let _ = rx.await;
        }
    }

    /// Same as [`Self::start_with_max_size`] with no file-size cap (unlimited, the
    /// current/default behavior). Only production code goes through
    /// `start_with_max_size` directly (it always has an `Option<u64>` cap to pass,
    /// even when it's `None`); this convenience wrapper is kept for the many tests
    /// that don't care about the cap at all.
    pub(crate) fn start(path: &Path, channel_capacity: usize) -> KResult<Self> {
        Self::start_with_max_size(path, channel_capacity, None)
    }

    /// Creates a store whose channel receiver is immediately dropped.
    /// Every `try_send` returns `TrySendError::Closed` so `enqueue()` always
    /// returns `false` — no race with a live writer draining the channel.
    pub(crate) fn new_disconnected() -> Self {
        Self::new_stalled(1).0
    }

    /// Creates a store whose channel nothing drains while the returned receiver is held:
    /// the channel saturates after `capacity` messages. Dropping the receiver closes it.
    pub(crate) fn new_stalled(capacity: usize) -> (Self, mpsc::Receiver<WriterMsg>) {
        let (sender, rx) = mpsc::channel::<WriterMsg>(capacity);
        (
            Self {
                sender,
                dropped_count: Arc::new(AtomicU64::new(0)),
                write_state: Arc::new(AuditWriteState::default()),
                head: watch::channel((-1, [0_u8; 32])).1,
            },
            rx,
        )
    }
}

#[cfg(test)]
mod tests {
    use std::{
        io::BufRead as _,
        path::{Path, PathBuf},
        sync::{Arc, atomic::AtomicU64},
    };

    use async_trait::async_trait;
    use cosmian_kms_access::audit::{
        AuditEvent, AuditEventDraft, AuditResult, compute_row_hash, verify_event,
    };
    use cosmian_kms_interfaces::{
        AuditSink, ChainHead, InterfaceError, InterfaceResult, WriteOutcome,
    };
    use time::OffsetDateTime;
    use tokio::sync::{mpsc, watch};

    use super::{AuditStore, WriterMsg};
    use crate::core::audit::{
        SIZE_CAP_SENTINEL_OPERATION,
        file_sink::lock_file_path,
        writer::{CommittedHead, Persisted, write_draft_to_chain, writer_loop},
    };

    /// Head sender for tests that run `writer_loop` directly and ignore the head.
    fn test_head_tx() -> watch::Sender<CommittedHead> {
        watch::channel((-1, [0_u8; 32])).0
    }

    /// Small channel capacity used in all tests.  Large enough for the ≤5-event
    /// functional tests; small enough to fill quickly in the saturation test.
    const TEST_CAPACITY: usize = 16;

    fn temp_path(label: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "kms_audit_test_{}_{label}.jsonl",
            std::process::id()
        ))
    }

    fn make_draft() -> AuditEventDraft {
        AuditEventDraft {
            timestamp: OffsetDateTime::now_utc(),
            operation: "Encrypt".to_owned(),
            user: "alice".to_owned(),
            object_uid: Some("obj-1".to_owned()),
            algorithm: Some("AES-256-GCM".to_owned()),
            client_ip: Some("127.0.0.1".to_owned()),
            result: AuditResult::Success,
            duration_ms: 5,
            request_id: None,
            details: None,
        }
    }

    fn read_events(path: &Path) -> Vec<AuditEvent> {
        let file = std::fs::File::open(path).unwrap();
        std::io::BufReader::new(file)
            .lines()
            .filter_map(|l| {
                let l = l.unwrap();
                if l.trim().is_empty() {
                    None
                } else {
                    Some(serde_json::from_str::<AuditEvent>(&l).unwrap())
                }
            })
            .collect()
    }

    fn assert_valid_chain(events: &[AuditEvent]) {
        for ev in events {
            assert!(verify_event(ev), "id={} has invalid row_hash", ev.id);
        }
        for w in events.windows(2) {
            if let [prev, curr] = w {
                assert_eq!(
                    curr.prev_hash, prev.row_hash,
                    "chain broken between id={} and id={}",
                    prev.id, curr.id
                );
            }
        }
    }

    /// On a current-thread runtime (the default for `#[tokio::test]`) the writer
    /// task does not run until we yield.  Sending 2× capacity synchronously fills
    /// the channel; the second half is dropped without blocking or panicking.
    #[tokio::test]
    async fn enqueue_drops_when_channel_full() {
        let path = temp_path("capacity");
        std::fs::remove_file(&path).ok();

        let store = AuditStore::start(&path, TEST_CAPACITY).unwrap();
        for _ in 0..(TEST_CAPACITY * 2) {
            store.enqueue(std::iter::once(make_draft()));
        }
        // Deterministic drain barrier instead of a fixed sleep: once flush()
        // returns, every event enqueued above has been written (and synced).
        store.flush().await;
        drop(store);

        let events = read_events(&path);
        // most one sentinel for the dropped half, so the total is at most
        // TEST_CAPACITY + 1.  Crucially, it must be strictly less than
        // TEST_CAPACITY * 2 (confirming that drops occurred).
        assert!(
            events.len() <= TEST_CAPACITY + 1,
            "at most TEST_CAPACITY + 1 events (real + sentinel); got {}",
            events.len()
        );
        assert!(
            events.len() < TEST_CAPACITY * 2,
            "some events must have been dropped; got {} (none dropped?)",
            events.len()
        );
        assert_valid_chain(&events);

        std::fs::remove_file(&path).ok();
    }

    /// `flush()` is an ordering barrier: once it returns, every event enqueued before
    /// it is already durable on disk (no fixed sleep), in enqueue order, with no drops
    /// and no eviction sentinel while the channel has room.
    #[tokio::test]
    async fn flush_waits_for_all_previously_enqueued_events() {
        let path = temp_path("flush_ordering");
        std::fs::remove_file(&path).ok();

        let store = AuditStore::start(&path, TEST_CAPACITY).unwrap();
        let operations = ["Create", "Encrypt", "Decrypt", "Revoke", "Destroy"];
        for operation in operations {
            let mut draft = make_draft();
            operation.clone_into(&mut draft.operation);
            assert!(store.enqueue(std::iter::once(draft)));
        }
        store.flush().await;

        // Read while the store (and its writer task) is still alive: the barrier alone
        // guarantees visibility.
        let events = read_events(&path);
        assert_eq!(
            events
                .iter()
                .map(|e| e.operation.as_str())
                .collect::<Vec<_>>(),
            operations
        );
        assert_valid_chain(&events);
        drop(store);

        std::fs::remove_file(&path).ok();
    }

    /// `flush()` returns immediately instead of hanging when the writer task is gone
    /// (the channel receiver is closed), and the store keeps rejecting events.
    #[tokio::test]
    async fn flush_is_a_noop_when_writer_has_stopped() {
        let store = AuditStore::new_disconnected();
        store.flush().await;
        assert!(!store.enqueue(std::iter::once(make_draft())));
    }

    async fn write_events(path: &Path, operations: &[&str]) {
        let store = AuditStore::start(path, TEST_CAPACITY).unwrap();
        for operation in operations {
            let mut draft = make_draft();
            (*operation).clone_into(&mut draft.operation);
            assert!(store.enqueue(std::iter::once(draft)));
        }
        store.flush().await;
    }

    /// Fail-closed start once the previous (dropped) store's writer task released the lock:
    /// a lock refusal is a different error from the one the tests look for.
    async fn start_fail_closed(path: &Path) -> crate::result::KResult<AuditStore> {
        for _ in 0..100 {
            match AuditStore::start_file_fail_closed(path, TEST_CAPACITY, None).await {
                Err(e) if e.to_string().contains("audit log lock") => {
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                }
                result => return result,
            }
        }
        AuditStore::start_file_fail_closed(path, TEST_CAPACITY, None).await
    }

    /// Fail-closed startup refuses a tampered chain instead of sealing it and rolling.
    #[tokio::test]
    async fn fail_closed_file_start_refuses_tampered_chain() {
        let path = temp_path("fail_closed_tampered");
        std::fs::remove_file(&path).ok();
        write_events(&path, &["Create", "Encrypt", "Decrypt"]).await;
        let content = std::fs::read_to_string(&path).unwrap();
        let mut lines: Vec<String> = content.lines().map(str::to_owned).collect();
        lines[1] = lines[1].replace("alice", "mallory");
        std::fs::write(&path, lines.join("\n") + "\n").unwrap();

        let err = start_fail_closed(&path)
            .await
            .err()
            .expect("a tampered chain must abort startup");

        assert!(err.to_string().contains("is broken"), "{err}");
        let stem = path.file_stem().unwrap().to_string_lossy().into_owned();
        let sealed = std::fs::read_dir(path.parent().unwrap())
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| {
                let name = e.file_name().to_string_lossy().into_owned();
                name.starts_with(&stem) && name.contains(".corrupt.")
            })
            .count();
        assert_eq!(
            sealed, 0,
            "the evidence must stay in place, not be sealed aside"
        );
        std::fs::remove_file(&path).ok();
    }

    /// A torn tail was never acknowledged: fail-closed startup still repairs it.
    #[tokio::test]
    async fn fail_closed_file_start_accepts_torn_tail() {
        let path = temp_path("fail_closed_torn");
        std::fs::remove_file(&path).ok();
        write_events(&path, &["Create", "Encrypt"]).await;
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap();
        std::io::Write::write_all(&mut file, b"{\"id\":2,\"timest").unwrap();
        drop(file);

        let store = start_fail_closed(&path)
            .await
            .expect("a torn tail must be repaired, not refused");
        assert!(store.persist(vec![make_draft()], true).await);

        let events = read_events(&path);
        // The repair is recorded as the next event, then the persisted draft follows.
        assert_eq!(
            events.iter().map(|e| e.id).collect::<Vec<_>>(),
            [0, 1, 2, 3]
        );
        assert_eq!(events[2].operation, "audit:torn-write-recovered");
        assert_valid_chain(&events);
        std::fs::remove_file(&path).ok();
    }

    /// Fail-closed startup must fail (not wait forever) when a peer holds the file lock.
    #[tokio::test]
    async fn fail_closed_file_start_refuses_when_the_lock_is_held() {
        let path = temp_path("fail_closed_locked");
        std::fs::remove_file(&path).ok();
        let holder = AuditStore::start(&path, TEST_CAPACITY).unwrap();
        holder.flush().await;

        let err = AuditStore::start_file_fail_closed(&path, TEST_CAPACITY, None)
            .await
            .err()
            .expect("a held lock must abort fail-closed startup");
        assert!(err.to_string().contains("audit log lock"), "{err}");
        drop(holder);
        std::fs::remove_file(&path).ok();
    }

    /// A durable write is acknowledged only once the row is on disk, and a size-capped
    /// sink refuses it.
    #[tokio::test]
    async fn persist_acknowledges_durable_write_and_refuses_when_capped() {
        let path = temp_path("persist_durable");
        std::fs::remove_file(&path).ok();
        let store = AuditStore::start(&path, TEST_CAPACITY).unwrap();
        assert!(store.persist(vec![make_draft(), make_draft()], false).await);
        assert_eq!(read_events(&path).len(), 2);
        std::fs::remove_file(&path).ok();

        let capped_path = temp_path("persist_capped");
        std::fs::remove_file(&capped_path).ok();
        let capped = AuditStore::start_with_max_size(&capped_path, TEST_CAPACITY, Some(1)).unwrap();
        assert!(
            !capped.persist(vec![make_draft()], false).await,
            "a size-cap sentinel written in place of the draft must refuse it"
        );
        std::fs::remove_file(&capped_path).ok();
    }

    /// When the channel fills and a later event is enqueued, the writer emits a
    /// sentinel `audit:eviction` event in the chain before the next real event.
    #[tokio::test]
    async fn sentinel_emitted_after_drops() {
        let path = temp_path("sentinel");
        std::fs::remove_file(&path).ok();

        let store = AuditStore::start(&path, TEST_CAPACITY).unwrap();
        // Saturate: send 2× capacity so the second half is dropped.
        for _ in 0..(TEST_CAPACITY * 2) {
            store.enqueue(std::iter::once(make_draft()));
        }
        // One more real event — the writer will emit the sentinel first.
        store.enqueue(std::iter::once(make_draft()));
        store.flush().await;
        drop(store);

        let events = read_events(&path);
        assert_valid_chain(&events);

        let sentinel = events
            .iter()
            .find(|e| e.operation == "audit:eviction")
            .expect("expected an audit:eviction sentinel event");
        // Sentinel result must be Failure with the drop count.
        match &sentinel.result {
            cosmian_kms_access::audit::AuditResult::Failure(msg) => {
                assert!(
                    msg.contains("dropped"),
                    "sentinel reason should mention 'dropped': {msg}"
                );
            }
            cosmian_kms_access::audit::AuditResult::Success => {
                panic!("expected Failure, got Success")
            }
        }

        std::fs::remove_file(&path).ok();
    }

    /// Write events across two store lifetimes and verify the chain is seamless.
    #[tokio::test]
    async fn chain_resumes_on_restart() {
        let path = temp_path("resume");
        std::fs::remove_file(&path).ok();

        // Phase 1: write 3 events
        {
            let store = AuditStore::start(&path, TEST_CAPACITY).unwrap();
            for _ in 0..3 {
                store.enqueue(std::iter::once(make_draft()));
            }
            store.flush().await;
        }

        // Phase 2: resume from the same file, write 2 more
        {
            let store = AuditStore::start(&path, TEST_CAPACITY).unwrap();
            for _ in 0..2 {
                store.enqueue(std::iter::once(make_draft()));
            }
            store.flush().await;
        }

        let events = read_events(&path);
        assert_eq!(events.len(), 5, "expected 5 total events after restart");
        for (i, ev) in events.iter().enumerate() {
            assert_eq!(
                ev.id,
                i64::try_from(i).unwrap(),
                "id must be sequential across restart"
            );
        }
        assert_valid_chain(&events);

        std::fs::remove_file(&path).ok();
    }

    /// Verifies that after a sequence of successful writes the ids are strictly
    /// sequential and all chain links are valid.  Mid-run write failures are
    /// covered directly by `faulty_sink_error_does_not_advance_chain_and_reuses_slot`.
    #[tokio::test]
    async fn write_failure_does_not_advance_chain() {
        let path = temp_path("no_advance");
        std::fs::remove_file(&path).ok();

        let store = AuditStore::start(&path, TEST_CAPACITY).unwrap();
        for _ in 0..5 {
            store.enqueue(std::iter::once(make_draft()));
        }
        store.flush().await;
        drop(store);

        let events = read_events(&path);
        assert_eq!(events.len(), 5);
        for (i, ev) in events.iter().enumerate() {
            assert_eq!(ev.id, i64::try_from(i).unwrap(), "id gap at position {i}");
        }
        assert_valid_chain(&events);

        std::fs::remove_file(&path).ok();
    }

    /// `start()` must never abort on a tampered last event — a complete row whose hash
    /// doesn't match its own bytes is structurally distinct from a torn write, so it is
    /// routed to seal-and-roll: the old file is sealed aside as evidence and a fresh
    /// chain (a reanchor row) starts at the original path.
    #[tokio::test]
    async fn resume_seals_and_rolls_tampered_last_line() {
        let path = temp_path("tampered");
        std::fs::remove_file(&path).ok();

        // Write 2 valid events
        {
            let store = AuditStore::start(&path, TEST_CAPACITY).unwrap();
            store.enqueue(std::iter::once(make_draft()));
            store.enqueue(std::iter::once(make_draft()));
            store.flush().await;
        }

        // Overwrite the file with the last event's row_hash zeroed out
        let content = std::fs::read_to_string(&path).unwrap();
        let mut lines: Vec<String> = content.lines().map(str::to_owned).collect();
        let mut last_ev: AuditEvent = serde_json::from_str(lines.last().unwrap()).unwrap();
        last_ev.row_hash = [0_u8; 32];
        *lines.last_mut().unwrap() = serde_json::to_string(&last_ev).unwrap();
        std::fs::write(&path, lines.join("\n") + "\n").unwrap();

        let store = AuditStore::start(&path, TEST_CAPACITY)
            .expect("start() must always succeed, even on a tampered log tail");
        store.flush().await;
        drop(store);

        let sealed = find_sealed_file(&path);
        assert!(sealed.is_some(), "expected a *.corrupt.jsonl sealed file");

        let events = read_events(&path);
        assert_eq!(
            events.len(),
            1,
            "fresh chain must start with just the reanchor row"
        );
        assert_eq!(events[0].id, 0);
        assert_eq!(events[0].prev_hash, [0_u8; 32]);
        assert_eq!(events[0].operation, "audit:reanchor");
        let details = events[0].details.as_deref().unwrap_or_default();
        assert!(details.contains("hash_mismatch"), "details: {details}");
        assert!(
            details.contains(
                &sealed
                    .unwrap()
                    .file_name()
                    .unwrap()
                    .to_string_lossy()
                    .into_owned()
            ),
            "details must name the sealed file: {details}"
        );

        std::fs::remove_file(&path).ok();
        cleanup_sealed_files(&path);
    }

    /// The final row must link to its predecessor even when its own row hash was
    /// recomputed after tampering. The interior scan intentionally skips the physical
    /// tail to preserve torn-write recovery, so `classify_tail` enforces this link.
    #[tokio::test]
    async fn resume_seals_and_rolls_last_row_with_broken_chain_link() {
        let path = temp_path("last_link_tamper");
        std::fs::remove_file(&path).ok();

        {
            let store = AuditStore::start(&path, TEST_CAPACITY).unwrap();
            store.enqueue(std::iter::once(make_draft()));
            store.enqueue(std::iter::once(make_draft()));
            store.flush().await;
        }

        let content = std::fs::read_to_string(&path).unwrap();
        let mut lines: Vec<String> = content.lines().map(str::to_owned).collect();
        let last_index = lines.len() - 1;
        let mut last_event: AuditEvent = serde_json::from_str(&lines[last_index]).unwrap();
        last_event.prev_hash = [0xA5; 32];
        last_event.row_hash = compute_row_hash(&last_event);
        lines[last_index] = serde_json::to_string(&last_event).unwrap();
        std::fs::write(&path, lines.join("\n") + "\n").unwrap();

        let store = AuditStore::start(&path, TEST_CAPACITY).unwrap();
        store.flush().await;
        drop(store);

        assert!(
            find_sealed_file(&path).is_some(),
            "a final row with a broken prev_hash link must be sealed"
        );
        let events = read_events(&path);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].operation, "audit:reanchor");

        std::fs::remove_file(&path).ok();
        cleanup_sealed_files(&path);
    }

    // ── Always-start: lock contention and self-healing ────────────────────

    /// An unwritable path (here: a path that walks *through* an existing plain file,
    /// deterministic on every platform/CI user unlike relying on permissions, which root
    /// ignores) must never abort startup. `start()` succeeds immediately; the writer
    /// keeps retrying in the background and self-heals the moment the fault clears.
    #[tokio::test]
    async fn start_self_heals_after_unwritable_path_is_fixed() {
        let blocker = temp_path("unopenable_blocker");
        std::fs::remove_file(&blocker).ok();
        std::fs::write(&blocker, b"i am a file, not a directory").unwrap();
        // `blocker` is a file, so treating it as a parent directory fails until removed.
        let bogus_path = blocker.join("audit.jsonl");

        let store = AuditStore::start(&bogus_path, TEST_CAPACITY)
            .expect("start() must always succeed, even for an unwritable path");

        // While broken, enqueued events are dropped (logged), never causing a panic.
        store.enqueue(std::iter::once(make_draft()));

        // Fix the fault — the writer must notice on its next retry and self-heal.
        std::fs::remove_file(&blocker).ok();

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            store.enqueue(std::iter::once(make_draft()));
            if bogus_path.exists() {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "writer never self-healed after the fault was fixed"
            );
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        store.flush().await;

        let events = read_events(&bogus_path);
        assert!(
            !events.is_empty(),
            "expected at least one persisted event after self-heal"
        );

        std::fs::remove_file(&bogus_path).ok();
        cleanup_sealed_files(&bogus_path);
    }

    /// While a peer instance holds the exclusive lock, the writer must not touch the
    /// file at all — events are buffered in the channel, not dropped, and flushed in
    /// order once the lock is released and acquired.
    #[tokio::test]
    async fn lock_contention_buffers_until_released() {
        let path = temp_path("lock_contention");
        std::fs::remove_file(&path).ok();

        let lock_path = lock_file_path(&path);
        if let Some(parent) = lock_path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        let held = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&lock_path)
            .unwrap();
        held.try_lock()
            .expect("peer lock must be free before the writer starts");

        let store = AuditStore::start(&path, TEST_CAPACITY)
            .expect("start() must always succeed even when the lock is held by a peer");

        store.enqueue(std::iter::once(make_draft()));
        store.enqueue(std::iter::once(make_draft()));
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        assert!(
            !path.exists(),
            "must not write anything while the lock is held by a peer"
        );

        // Release the peer's lock — the writer should acquire it and flush the buffer.
        held.unlock().expect("release peer lock");
        drop(held);

        store.flush().await;
        let events = read_events(&path);
        assert_eq!(
            events.len(),
            2,
            "buffered events must be flushed once the lock is acquired"
        );
        assert_valid_chain(&events);

        std::fs::remove_file(&path).ok();
        std::fs::remove_file(&lock_path).ok();
    }

    /// A zero channel capacity is rejected before any file I/O or task spawn.
    #[test]
    fn start_fails_with_zero_capacity() {
        let path = temp_path("zero_capacity");
        std::fs::remove_file(&path).ok();

        let result = AuditStore::start(&path, 0);
        assert!(result.is_err(), "start() must reject channel_capacity == 0");
        let err = result.err().unwrap().to_string();
        assert!(
            err.contains("channel_capacity must be at least 1"),
            "unexpected error message: {err}"
        );

        std::fs::remove_file(&path).ok();
    }

    /// A last line that isn't valid JSON at all, but the file DOES end in `\n` (a complete,
    /// terminated, garbage row — not an interrupted write), must seal-and-roll rather than
    /// abort startup.
    #[tokio::test]
    async fn start_seals_and_rolls_malformed_last_line() {
        let path = temp_path("malformed_last_line");
        std::fs::remove_file(&path).ok();
        std::fs::write(&path, b"{not valid json at all\n").unwrap();

        let store = AuditStore::start(&path, TEST_CAPACITY)
            .expect("start() must always succeed, even on structural garbage");
        store.flush().await;
        drop(store);

        let sealed = find_sealed_file(&path);
        assert!(sealed.is_some(), "expected a *.corrupt.jsonl sealed file");

        let events = read_events(&path);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].operation, "audit:reanchor");
        let details = events[0].details.as_deref().unwrap_or_default();
        assert!(details.contains("unparsable"), "details: {details}");

        std::fs::remove_file(&path).ok();
        cleanup_sealed_files(&path);
    }

    /// Interior-chain verification runs unconditionally on every boot, so it catches a
    /// mid-chain tamper that `classify_tail`'s tail-window read alone cannot see (the
    /// last row is untouched and still verifies fine in isolation).
    #[tokio::test]
    async fn startup_always_catches_mid_chain_tamper() {
        let path = temp_path("interior_verify");
        std::fs::remove_file(&path).ok();

        {
            let store = AuditStore::start(&path, TEST_CAPACITY).unwrap();
            for _ in 0..3 {
                store.enqueue(std::iter::once(make_draft()));
            }
            store.flush().await;
        }

        // Tamper an EARLY row's content without touching its stored row_hash — the last
        // row is untouched and would look perfectly fine to a tail-only check.
        let content = std::fs::read_to_string(&path).unwrap();
        let mut lines: Vec<String> = content.lines().map(str::to_owned).collect();
        let mut row0: AuditEvent = serde_json::from_str(&lines[0]).unwrap();
        row0.operation = "Destroy".to_owned();
        lines[0] = serde_json::to_string(&row0).unwrap();
        std::fs::write(&path, lines.join("\n") + "\n").unwrap();

        let store = AuditStore::start(&path, TEST_CAPACITY)
            .expect("start() must always succeed, even on a mid-chain tamper");
        store.flush().await;
        drop(store);

        assert!(
            find_sealed_file(&path).is_some(),
            "a mid-chain tamper must always be caught and seal-and-rolled"
        );

        std::fs::remove_file(&path).ok();
        cleanup_sealed_files(&path);
    }

    /// Finds the `*.corrupt.<ext>` sibling file sealed next to `path`, if any.
    fn find_sealed_file(path: &Path) -> Option<PathBuf> {
        let parent = path.parent()?;
        let stem = path.file_stem()?.to_string_lossy().into_owned();
        std::fs::read_dir(parent)
            .ok()?
            .filter_map(Result::ok)
            .find_map(|entry| {
                let name = entry.file_name().to_string_lossy().into_owned();
                (name.starts_with(&stem) && name.contains(".corrupt.")).then(|| entry.path())
            })
    }

    /// Removes every `*.corrupt.<ext>` sibling of `path` left behind by a test.
    fn cleanup_sealed_files(path: &Path) {
        while let Some(sealed) = find_sealed_file(path) {
            std::fs::remove_file(&sealed).ok();
        }
    }

    /// A torn (interrupted) write — an incomplete trailing fragment with no terminating
    /// `\n` — is truncated away and the chain continues in place, with a
    /// `audit:torn-write-recovered` sentinel as the next event. No prior verified row is
    /// ever removed.
    #[tokio::test]
    async fn torn_write_truncates_and_continues() {
        let path = temp_path("torn");
        std::fs::remove_file(&path).ok();

        {
            let store = AuditStore::start(&path, TEST_CAPACITY).unwrap();
            store.enqueue(std::iter::once(make_draft()));
            store.enqueue(std::iter::once(make_draft()));
            store.flush().await;
        }
        let before = read_events(&path);
        assert_eq!(before.len(), 2);

        // Simulate a crash mid-write: append an incomplete JSON fragment, no trailing '\n'.
        {
            use std::io::Write as _;
            let mut f = std::fs::OpenOptions::new()
                .append(true)
                .open(&path)
                .unwrap();
            write!(f, "{{\"id\":2,\"timestamp\":\"broken-mid-write").unwrap();
        }

        let store = AuditStore::start(&path, TEST_CAPACITY)
            .expect("start() must always succeed, even after a torn write");
        store.flush().await;
        drop(store);

        assert!(
            find_sealed_file(&path).is_none(),
            "a torn write must never seal-and-roll"
        );

        let events = read_events(&path);
        assert_eq!(events.len(), 3, "2 original + 1 torn-write sentinel");
        assert_eq!(events[0].id, before[0].id);
        assert_eq!(events[1].id, before[1].id);
        assert_eq!(events[2].operation, "audit:torn-write-recovered");
        assert_eq!(events[2].prev_hash, before[1].row_hash);
        assert_valid_chain(&events);

        let raw = std::fs::read_to_string(&path).unwrap();
        assert!(
            !raw.contains("broken-mid-write"),
            "torn fragment must be discarded"
        );

        std::fs::remove_file(&path).ok();
    }

    /// A complete, verified last row missing only its trailing `\n` (crash between the
    /// JSON write and the newline write) is resumed in place, not truncated or sealed —
    /// the line boundary is repaired before the next append.
    #[tokio::test]
    async fn resume_repairs_missing_trailing_newline() {
        let path = temp_path("missing_nl");
        std::fs::remove_file(&path).ok();

        {
            let store = AuditStore::start(&path, TEST_CAPACITY).unwrap();
            store.enqueue(std::iter::once(make_draft()));
            store.enqueue(std::iter::once(make_draft()));
            store.flush().await;
        }

        // Strip the final newline — the last row is complete and valid, just unterminated.
        let content = std::fs::read_to_string(&path).unwrap();
        std::fs::write(&path, content.trim_end_matches('\n')).unwrap();

        {
            let store = AuditStore::start(&path, TEST_CAPACITY)
                .expect("start() must always succeed on a missing trailing newline");
            store.enqueue(std::iter::once(make_draft()));
            store.flush().await;
        }

        assert!(find_sealed_file(&path).is_none());

        let events = read_events(&path);
        assert_eq!(events.len(), 3, "2 original + 1 new event after resume");
        for (i, ev) in events.iter().enumerate() {
            assert_eq!(ev.id, i64::try_from(i).unwrap());
        }
        assert_valid_chain(&events);

        std::fs::remove_file(&path).ok();
    }

    // ── max_size_bytes write-stop cap ─────────────────────────────────────

    /// `None` (the default) stays unlimited: many events past what would be a tiny
    /// cap are all written, proving the cap machinery is fully opt-in.
    #[tokio::test]
    async fn size_cap_none_is_unlimited() {
        let path = temp_path("size_cap_none");
        std::fs::remove_file(&path).ok();

        let store = AuditStore::start_with_max_size(&path, TEST_CAPACITY, None).unwrap();
        for _ in 0..5 {
            store.enqueue(std::iter::once(make_draft()));
        }
        store.flush().await;
        drop(store);

        let events = read_events(&path);
        assert_eq!(events.len(), 5);
        assert_valid_chain(&events);

        std::fs::remove_file(&path).ok();
    }

    /// A file already at (or past) the configured cap when the writer starts must
    /// accept no new event at all — the cap is enforced before any queued event is
    /// processed, not just after a write.
    #[tokio::test]
    async fn size_cap_already_reached_blocks_all_writes() {
        let path = temp_path("size_cap_already_reached");
        std::fs::remove_file(&path).ok();

        // Baseline: 2 valid events, unbounded.
        {
            let store = AuditStore::start(&path, TEST_CAPACITY).unwrap();
            store.enqueue(std::iter::once(make_draft()));
            store.enqueue(std::iter::once(make_draft()));
            store.flush().await;
        }
        let baseline = read_events(&path);
        assert_eq!(baseline.len(), 2);
        let cap = std::fs::metadata(&path).unwrap().len();

        // Cap set to exactly the current file length: already at (>=) the cap.
        let store = AuditStore::start_with_max_size(&path, TEST_CAPACITY, Some(cap)).unwrap();
        // Synchronize on the writer having performed its startup cap check.
        store.flush().await;

        let queued = store.enqueue(std::iter::once(make_draft()));
        assert!(
            !queued,
            "enqueue() must report false once the file is already at its size cap"
        );
        store.flush().await;
        drop(store);

        let events = read_events(&path);
        assert_eq!(
            events.len(),
            2,
            "no new event may be written when the file starts already at the cap"
        );
        assert_valid_chain(&events);

        std::fs::remove_file(&path).ok();
    }

    /// The event that would reach the cap is replaced by a final sentinel. Later events
    /// are rejected and the chain remains valid through the sentinel.
    #[tokio::test]
    async fn size_cap_writes_terminal_sentinel_then_blocks_further_writes() {
        let path = temp_path("size_cap_crossing");
        std::fs::remove_file(&path).ok();

        // Baseline: 3 valid events, unbounded.
        {
            let store = AuditStore::start(&path, TEST_CAPACITY).unwrap();
            for _ in 0..3 {
                store.enqueue(std::iter::once(make_draft()));
            }
            store.flush().await;
        }
        let len_before = std::fs::metadata(&path).unwrap().len();
        // A single event is always far more than 1 byte, so the very next write is
        // guaranteed to cross this cap — regardless of the exact per-event
        // serialized length, which can vary slightly (e.g. timestamp width).
        let cap = len_before + 1;

        // `len_before < cap`: the writer must not be capped on startup.
        let store = AuditStore::start_with_max_size(&path, TEST_CAPACITY, Some(cap)).unwrap();
        store.enqueue(std::iter::once(make_draft()));
        store.flush().await;

        let events_after_crossing = read_events(&path);
        assert_eq!(
            events_after_crossing.len(),
            4,
            "the size-cap sentinel must be the final persisted event"
        );
        assert_valid_chain(&events_after_crossing);
        let sentinel = events_after_crossing.last().expect("size-cap sentinel");
        assert_eq!(sentinel.operation, SIZE_CAP_SENTINEL_OPERATION);
        assert_eq!(
            sentinel.result,
            AuditResult::Failure("audit file size limit reached".to_owned())
        );

        let queued = store.enqueue(std::iter::once(make_draft()));
        assert!(
            !queued,
            "enqueue() must report false once the cap has been crossed"
        );
        store.flush().await;
        drop(store);

        let events_final = read_events(&path);
        assert_eq!(
            events_final.len(),
            4,
            "no event may be written after the size-cap sentinel"
        );
        assert_valid_chain(&events_final);

        std::fs::remove_file(&path).ok();
    }

    // ── Fault injection on the write path ────────────────────────────────

    /// A mock `AuditSink` that fails `write_event_atomic` for calls whose 0-based
    /// index satisfies `should_fail`, allowing precise control over exactly
    /// which write in a sequence fails.
    struct FaultySink {
        events: Vec<AuditEvent>,
        call_count: usize,
        should_fail: fn(usize) -> bool,
    }

    impl FaultySink {
        fn new(should_fail: fn(usize) -> bool) -> Self {
            Self {
                events: Vec::new(),
                call_count: 0,
                should_fail,
            }
        }
    }

    #[async_trait]
    impl AuditSink for FaultySink {
        fn name(&self) -> &'static str {
            "faulty"
        }

        async fn resume(&mut self) -> InterfaceResult<ChainHead> {
            Ok(ChainHead::EMPTY)
        }

        async fn write_event_atomic(
            &mut self,
            event: &AuditEvent,
        ) -> InterfaceResult<WriteOutcome> {
            let idx = self.call_count;
            self.call_count += 1;
            if (self.should_fail)(idx) {
                return Err(InterfaceError::Default(
                    "simulated write failure".to_owned(),
                ));
            }
            self.events.push(event.clone());
            Ok(WriteOutcome::Written)
        }
    }

    /// A single failed write mid-run must not advance the chain: the failed draft is
    /// lost, the next successful write reuses its `id`/`prev_hash` slot, and that write
    /// is preceded by an `audit:eviction` sentinel accounting for the loss.
    #[tokio::test]
    async fn faulty_sink_error_does_not_advance_chain_and_reuses_slot() {
        let (tx, rx) = mpsc::channel::<WriterMsg>(TEST_CAPACITY);
        let dropped_count = Arc::new(AtomicU64::new(0));
        // Fail exactly the 3rd write call (0-based index 2).
        let sink = FaultySink::new(|idx| idx == 2);

        let handle = tokio::spawn(async move {
            writer_loop(sink, 0, [0_u8; 32], rx, dropped_count, test_head_tx()).await
        });

        for _ in 0..5 {
            tx.send(WriterMsg::Event(Box::new(make_draft())))
                .await
                .unwrap();
        }
        drop(tx);

        let sink = handle.await.unwrap();
        assert_eq!(
            sink.events.len(),
            5,
            "4 of the 5 drafts plus one eviction sentinel for the failed write"
        );
        for (i, ev) in sink.events.iter().enumerate() {
            assert_eq!(
                ev.id,
                i64::try_from(i).unwrap(),
                "ids must stay contiguous — the failed write's slot must be reused, not skipped"
            );
        }
        let sentinel = &sink.events[2];
        assert_eq!(sentinel.operation, "audit:eviction");
        assert_eq!(
            sentinel.result,
            AuditResult::Failure("1 events dropped (channel full or write failed)".to_owned())
        );
        assert_valid_chain(&sink.events);
    }

    /// A failed eviction sentinel keeps the loss pending: no event is chained until a
    /// sentinel covering every lost event (including the one it held back) is written.
    #[tokio::test]
    async fn faulty_sink_failed_sentinel_is_retried_with_cumulative_count() {
        let (tx, rx) = mpsc::channel::<WriterMsg>(TEST_CAPACITY);
        let dropped_count = Arc::new(AtomicU64::new(0));
        // Call 0: 1st draft fails. Call 1: sentinel for it fails (2nd draft held back).
        let sink = FaultySink::new(|idx| idx < 2);

        let handle = tokio::spawn(async move {
            writer_loop(sink, 0, [0_u8; 32], rx, dropped_count, test_head_tx()).await
        });

        for _ in 0..3 {
            tx.send(WriterMsg::Event(Box::new(make_draft())))
                .await
                .unwrap();
        }
        drop(tx);

        let sink = handle.await.unwrap();
        assert_eq!(sink.events.len(), 2, "sentinel + 3rd draft");
        let sentinel = sink.events.first().unwrap();
        assert_eq!(sentinel.operation, "audit:eviction");
        assert_eq!(
            sentinel.result,
            AuditResult::Failure("2 events dropped (channel full or write failed)".to_owned())
        );
        assert_valid_chain(&sink.events);
    }

    /// When every write fails, nothing is persisted, every loss stays counted for the
    /// next sentinel, and the writer loop still exits cleanly once the channel closes.
    #[tokio::test]
    async fn faulty_sink_all_writes_fail_persists_nothing() {
        let (tx, rx) = mpsc::channel::<WriterMsg>(TEST_CAPACITY);
        let dropped_count = Arc::new(AtomicU64::new(0));
        let sink = FaultySink::new(|_| true);

        let counter = Arc::clone(&dropped_count);
        let handle = tokio::spawn(async move {
            writer_loop(sink, 0, [0_u8; 32], rx, counter, test_head_tx()).await
        });

        for _ in 0..3 {
            tx.send(WriterMsg::Event(Box::new(make_draft())))
                .await
                .unwrap();
        }
        drop(tx);

        let sink = handle.await.unwrap();
        assert!(
            sink.events.is_empty(),
            "no event should be persisted when every write fails"
        );
        assert_eq!(
            dropped_count.load(std::sync::atomic::Ordering::Relaxed),
            3,
            "every failed write must be counted for the eviction sentinel"
        );
    }

    /// A mock `AuditSink` whose write reports `Resynced` exactly once, at a configured
    /// id, as if a prior write with a lost acknowledgement already durably occupies that
    /// slot with different content. Every other write succeeds normally.
    struct ResyncingSink {
        events: Vec<AuditEvent>,
        resync_once_at_id: i64,
        resync_to: ChainHead,
        resynced: bool,
    }

    #[async_trait]
    impl AuditSink for ResyncingSink {
        fn name(&self) -> &'static str {
            "resyncing"
        }

        async fn resume(&mut self) -> InterfaceResult<ChainHead> {
            Ok(ChainHead::EMPTY)
        }

        async fn write_event_atomic(
            &mut self,
            event: &AuditEvent,
        ) -> InterfaceResult<WriteOutcome> {
            if event.id == self.resync_once_at_id && !self.resynced {
                self.resynced = true;
                return Ok(WriteOutcome::Resynced(self.resync_to));
            }
            self.events.push(event.clone());
            Ok(WriteOutcome::Written)
        }
    }

    /// `write_draft_to_chain` must retry the *same* draft at the corrected position when
    /// the sink reports `Resynced`, instead of dropping it or leaving the chain wedged on
    /// a slot nothing will ever fill again.
    #[tokio::test]
    async fn resync_outcome_retries_same_draft_at_corrected_position() {
        let resync_to = ChainHead {
            next_id: 5,
            prev_hash: [0x42_u8; 32],
        };
        let mut sink = ResyncingSink {
            events: Vec::new(),
            resync_once_at_id: 0,
            resync_to,
            resynced: false,
        };
        let draft = make_draft();
        let mut prev_hash = [0_u8; 32];

        let (next_id, persisted) = write_draft_to_chain(&mut sink, draft, 0, &mut prev_hash).await;

        assert!(matches!(persisted, Persisted::Draft));
        assert_eq!(
            next_id, 6,
            "must continue past the resynced position, not the original one"
        );
        assert_eq!(
            sink.events.len(),
            1,
            "exactly one event must be durably written, not a duplicate at the old slot"
        );
        assert_eq!(sink.events[0].id, 5);
        assert_eq!(sink.events[0].prev_hash, [0x42_u8; 32]);
        assert_eq!(prev_hash, sink.events[0].row_hash);
    }

    #[tokio::test]
    async fn committed_head_follows_durable_writes() {
        let path = temp_path("committed_head");
        std::fs::remove_file(&path).ok();
        let store = AuditStore::start(&path, TEST_CAPACITY).unwrap();

        assert!(store.persist(vec![make_draft(), make_draft()], true).await);

        let events = read_events(&path);
        assert_eq!(events.len(), 2);
        assert_eq!(store.committed_head(), (1, events[1].row_hash));
        std::fs::remove_file(&path).ok();
    }
}

/// Live tests for the real, crate-private `PostgreSQL` controlling path
/// (`AuditStore::start_postgres`/`enqueue`/`flush`) — proving the server's own startup
/// call site actually recovers content corruption, not just the
/// `cosmian_kms_server_database` sink underneath it in isolation.
#[cfg(all(test, feature = "audit-postgres"))]
mod live_postgres_tests {
    use cosmian_kms_access::audit::{AuditEventDraft, AuditResult, audit_now};
    use cosmian_kms_interfaces::AuditSink;
    use cosmian_kms_server_database::{PgAuditReader, PgAuditSink};
    use tokio_postgres::NoTls;
    use uuid::Uuid;

    use super::AuditStore;

    const TEST_CAPACITY: usize = 16;

    /// Live audit database URL — same convention and default as the
    /// `cosmian_kms_server_database` audit live tests.
    fn audit_url() -> String {
        option_env!("KMS_AUDIT_POSTGRES_URL")
            .unwrap_or("postgresql://kms_audit:kms_audit@127.0.0.1:5436/kms_audit?sslmode=disable")
            .to_owned()
    }

    fn unique_instance_id(label: &str) -> String {
        format!("test-store-{label}-{}", Uuid::new_v4())
    }

    fn make_draft() -> AuditEventDraft {
        AuditEventDraft {
            timestamp: audit_now(),
            operation: "Encrypt".to_owned(),
            user: "alice".to_owned(),
            object_uid: Some("obj-1".to_owned()),
            algorithm: Some("AES-256-GCM".to_owned()),
            client_ip: Some("127.0.0.1".to_owned()),
            result: AuditResult::Success,
            duration_ms: 5,
            request_id: None,
            details: None,
        }
    }

    #[tokio::test]
    #[ignore = "Requires a running PostgreSQL instance (KMS_AUDIT_POSTGRES_URL)"]
    async fn postgres_corruption_starts_on_next_generation() {
        let instance_id = unique_instance_id("recovery");
        let url = audit_url();

        // Seed a clean 3-row generation 0 directly through the sink, exactly as the real
        // writer task would.
        {
            let mut sink = PgAuditSink::connect(&url, &instance_id).await.unwrap();
            sink.resume().await.unwrap();
            let d0 = make_draft().finalize(0, [0_u8; 32]);
            sink.write_event_atomic(&d0).await.unwrap();
            let d1 = make_draft().finalize(1, d0.row_hash);
            sink.write_event_atomic(&d1).await.unwrap();
            let d2 = make_draft().finalize(2, d1.row_hash);
            sink.write_event_atomic(&d2).await.unwrap();
        }

        // Corrupt the tail row's own hash, bypassing the append-only trigger — the same
        // administrator-bypass threat model every other tamper test in this repository
        // uses.
        let (raw, connection) = tokio_postgres::connect(&url, NoTls).await.unwrap();
        tokio::spawn(async move {
            drop(connection.await);
        });
        raw.batch_execute("ALTER TABLE kms_audit_events DISABLE TRIGGER kms_audit_no_update;")
            .await
            .unwrap();
        raw.execute(
            "UPDATE kms_audit_events SET row_hash = $2 WHERE instance_id = $1 AND \
             chain_generation = 0 AND id = 2",
            &[&instance_id, &vec![0_u8; 32]],
        )
        .await
        .unwrap();
        raw.batch_execute("ALTER TABLE kms_audit_events ENABLE TRIGGER kms_audit_no_update;")
            .await
            .unwrap();

        // Forensic baseline: captured after corruption, before recovery.
        let reader = PgAuditReader::connect(&url).await.unwrap();
        let sealed_before = reader.events_page(&instance_id, 0, -1).await.unwrap();

        let store = AuditStore::start_postgres(&url, &instance_id, TEST_CAPACITY, false)
            .await
            .expect("start_postgres() must recover content corruption, not abort startup");

        store.enqueue(std::iter::once(make_draft()));
        store.flush().await;
        drop(store);

        let sealed_after = reader.events_page(&instance_id, 0, -1).await.unwrap();
        assert_eq!(
            sealed_before.len(),
            sealed_after.len(),
            "sealed generation 0 must not gain or lose rows"
        );
        for (before, after) in sealed_before.iter().zip(sealed_after.iter()) {
            assert_eq!(
                before.row_hash, after.row_hash,
                "sealed generation 0 must not change"
            );
        }

        let gen1 = reader.events_page(&instance_id, 1, -1).await.unwrap();
        assert_eq!(
            gen1.len(),
            2,
            "generation 1 must contain the reanchor plus the one enqueued event"
        );
        let reanchor = gen1.first().expect("generation 1 reanchor");
        let event = gen1.get(1).expect("generation 1 event");
        assert_eq!(reanchor.operation, "audit:reanchor");
        assert_eq!(reanchor.id, 0);
        assert_eq!(reanchor.prev_hash, [0_u8; 32]);
        let details: serde_json::Value =
            serde_json::from_str(reanchor.details.as_deref().unwrap()).unwrap();
        assert_eq!(details.get("sealed_generation").unwrap(), 0);
        assert_eq!(details.get("new_generation").unwrap(), 1);
        assert_eq!(details.get("first_failure_id").unwrap(), 2);
        assert_eq!(details.get("reason").unwrap(), "hash_mismatch");

        assert_eq!(event.id, 1);
        assert_eq!(
            event.prev_hash, reanchor.row_hash,
            "the event enqueued after recovery must link to the reanchor"
        );
    }

    /// A channel-full eviction sentinel's timestamp must survive a real `PostgreSQL`
    /// round trip: if it doesn't (a nanosecond-precision timestamp re-hashes differently
    /// after `TIMESTAMPTZ` truncates it to microseconds), `resume()` would wrongly seal
    /// generation 0 as tampered instead of resuming it cleanly.
    #[tokio::test]
    #[ignore = "Requires a running PostgreSQL instance (KMS_AUDIT_POSTGRES_URL)"]
    async fn postgres_eviction_sentinel_survives_round_trip() {
        let instance_id = unique_instance_id("eviction");
        let url = audit_url();

        let store = AuditStore::start_postgres(&url, &instance_id, 1, false)
            .await
            .unwrap();

        // `enqueue` is synchronous (plain `try_send`, no `.await`), so this loop never
        // yields to the writer task — with channel_capacity=1, only the first draft is
        // buffered and every other one is deterministically dropped, forcing an
        // eviction sentinel before the writer's next successful write.
        store.enqueue((0..20).map(|_| make_draft()));
        store.enqueue(std::iter::once(make_draft()));
        store.flush().await;
        drop(store);

        let mut sink = PgAuditSink::connect(&url, &instance_id).await.unwrap();
        let head = sink
            .resume()
            .await
            .expect("resume must succeed after a clean sentinel round trip");
        assert!(
            head.next_id > 0,
            "resume must continue generation 0, not reanchor after a false hash mismatch"
        );

        let reader = PgAuditReader::connect(&url).await.unwrap();
        assert_eq!(
            reader.list_generations(&instance_id).await.unwrap(),
            vec![0],
            "no seal-and-roll should have occurred — generation 0 must still be the only one"
        );

        // The premise of this test is that a sentinel actually got written and survived
        // the round trip — without this, `resume()` succeeding proves nothing (an empty
        // or sentinel-free generation would pass the assertions above just as well).
        let events = reader.events_page(&instance_id, 0, -1).await.unwrap();
        let sentinel = events
            .iter()
            .find(|e| e.operation == "audit:eviction")
            .expect("an audit:eviction sentinel must be present in generation 0");
        assert!(
            matches!(&sentinel.result, AuditResult::Failure(msg) if msg.contains("dropped")),
            "sentinel result should record the drop: {:?}",
            sentinel.result
        );
    }
}

#[cfg(all(test, not(feature = "audit-postgres")))]
mod disabled_postgres_tests {
    use super::AuditStore;
    use crate::error::KmsError;

    #[tokio::test]
    async fn postgres_backend_fails_explicitly_when_not_compiled() {
        let result = AuditStore::start_postgres("", "", 1, false).await;
        assert!(matches!(
            result,
            Err(KmsError::ServerError(message))
                if message.contains("Cargo feature `audit-postgres`")
        ));
    }
}
