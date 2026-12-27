//! Shared audit writer loop.
//!
//! The task owns the sink and chain head; backends provide persistence and recovery.

use std::sync::{Arc, atomic::AtomicU64};

use cosmian_kms_access::audit::{AuditEventDraft, AuditResult, audit_now};
use cosmian_kms_interfaces::{AuditSink, WriteOutcome};
use cosmian_logger::{debug, error};
use tokio::sync::{mpsc, watch};

use super::{SIZE_CAP_SENTINEL_OPERATION, store::WriterMsg};

/// `(id, row_hash)` of the last durably written event; `(-1, [0; 32])` for an empty chain.
pub(crate) type CommittedHead = (i64, [u8; 32]);

/// Minimum interval between capacity warnings.
const CAPPED_DEBUG_LOG_INTERVAL: std::time::Duration = std::time::Duration::from_millis(500);

/// Consumes queued events and returns the sink after shutdown synchronisation.
pub(super) async fn writer_loop<S: AuditSink>(
    sink: S,
    next_id: i64,
    prev_hash: [u8; 32],
    mut rx: mpsc::Receiver<WriterMsg>,
    dropped_count: Arc<AtomicU64>,
    head_tx: watch::Sender<CommittedHead>,
) -> S {
    let mut chain = ChainWriter {
        sink,
        next_id,
        prev_hash,
        dropped_count,
        head_tx,
        last_capped_log: None,
    };

    chain.publish_head();
    while let Some(msg) = rx.recv().await {
        match msg {
            WriterMsg::Event(draft) => {
                chain.write_one(*draft).await;
                chain.publish_head();
            }
            WriterMsg::Durable { drafts, ack } => {
                let mut all_ok = true;
                for draft in drafts {
                    all_ok &= chain.write_one(draft).await;
                }
                // Published before the ack so a requester sees its own records in the head.
                chain.publish_head();
                // The requester may have stopped waiting; the records are written regardless.
                let _ = ack.send(all_ok);
            }
            // Every prior message has already been written above; simply acknowledge.
            // Ignore a dropped receiver (caller stopped waiting).
            #[cfg(test)]
            WriterMsg::Flush(ack) => {
                let _ = ack.send(());
            }
        }
    }

    if let Err(e) = chain.sink.final_sync().await {
        error!("AuditFileStore: final sync failed: {e}");
    }
    debug!("AuditFileStore: writer loop exited (channel closed)");
    chain.sink
}

/// What [`write_draft_to_chain`] durably stored.
pub(super) enum Persisted {
    /// The requested draft.
    Draft,
    /// The size-cap sentinel, written instead of the draft.
    SizeCapSentinel,
    /// Nothing: the event is lost.
    Nothing,
}

/// Sink plus the chain head owned by the writer task.
struct ChainWriter<S: AuditSink> {
    sink: S,
    next_id: i64,
    prev_hash: [u8; 32],
    dropped_count: Arc<AtomicU64>,
    head_tx: watch::Sender<CommittedHead>,
    last_capped_log: Option<std::time::Instant>,
}

impl<S: AuditSink> ChainWriter<S> {
    /// Publishes the last durably written `(id, row_hash)` to `AuditStore::committed_head`.
    fn publish_head(&self) {
        let head = (self.next_id.saturating_sub(1), self.prev_hash);
        self.head_tx.send_if_modified(|current| {
            let changed = *current != head;
            *current = head;
            changed
        });
    }

    /// Writes one draft (preceded by an eviction sentinel when drops occurred) and returns
    /// `true` only if the draft itself was durably stored.
    async fn write_one(&mut self, draft: AuditEventDraft) -> bool {
        if self.sink.is_write_capacity_exceeded() {
            let now = std::time::Instant::now();
            let should_log = self
                .last_capped_log
                .is_none_or(|logged_at| now.duration_since(logged_at) >= CAPPED_DEBUG_LOG_INTERVAL);
            if should_log {
                debug!(
                    "AuditFileStore: sink '{}' is at capacity — event dropped",
                    self.sink.name()
                );
                self.last_capped_log = Some(now);
            }
            return false;
        }

        // Emit a sentinel before the real event if any drops occurred since the last write.
        let n_dropped = self
            .dropped_count
            .swap(0, std::sync::atomic::Ordering::Relaxed);
        if n_dropped > 0 {
            let sentinel = make_eviction_sentinel(n_dropped);
            let (next_id, persisted) =
                write_draft_to_chain(&mut self.sink, sentinel, self.next_id, &mut self.prev_hash)
                    .await;
            self.next_id = next_id;
            if matches!(persisted, Persisted::Nothing) {
                // Nothing may be chained before the loss is: count this event too and retry later.
                self.dropped_count.fetch_add(
                    n_dropped.saturating_add(1),
                    std::sync::atomic::Ordering::Relaxed,
                );
                return false;
            }
        }
        if self.sink.is_write_capacity_exceeded() {
            return false;
        }
        let (next_id, persisted) =
            write_draft_to_chain(&mut self.sink, draft, self.next_id, &mut self.prev_hash).await;
        self.next_id = next_id;
        match persisted {
            Persisted::Draft => true,
            // A size-cap sentinel replaced the event: the event itself is lost.
            Persisted::SizeCapSentinel => false,
            Persisted::Nothing => {
                self.dropped_count
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                false
            }
        }
    }
}

/// Writes one draft and advances the chain head only on success. If the sink reports
/// that the requested slot was already durably occupied by a valid link in this same
/// chain (see [`WriteOutcome::Resynced`] — e.g. a prior write whose acknowledgement was
/// lost), the same draft is retried at the corrected position instead of being dropped
/// or permanently wedging the chain on a slot nothing will ever fill again.
///
/// Returns the next chain id and what was persisted: the draft itself, the size-cap
/// sentinel replacing it, or nothing (the event is lost and the caller must account for it).
pub(super) async fn write_draft_to_chain<S: AuditSink>(
    sink: &mut S,
    draft: AuditEventDraft,
    next_id: i64,
    prev_hash: &mut [u8; 32],
) -> (i64, Persisted) {
    // A resync can only ever move `id` forward, and the composite primary key means at
    // most one is ever expected per draft; this bound only guarantees termination
    // against a pathologically/adversarially pre-filled range of slots.
    const MAX_RESYNC_ATTEMPTS: u32 = 8;

    let mut draft = draft;
    let mut writing_size_cap_sentinel = false;
    let mut id = next_id;
    let mut ph = *prev_hash;
    for _attempt in 0..MAX_RESYNC_ATTEMPTS {
        let event = draft.clone().finalize(id, ph);
        match sink.write_event_atomic(&event).await {
            Ok(WriteOutcome::Written) => {
                *prev_hash = event.row_hash;
                let next = id.checked_add(1).unwrap_or_else(|| {
                    error!(
                        "AuditFileStore: id counter overflow at i64::MAX — \
                         audit logging stopped. Rotate the log file and restart."
                    );
                    id
                });
                let persisted = if writing_size_cap_sentinel {
                    Persisted::SizeCapSentinel
                } else {
                    Persisted::Draft
                };
                return (next, persisted);
            }
            Ok(WriteOutcome::CapacityReached) if !writing_size_cap_sentinel => {
                draft = make_size_cap_sentinel();
                writing_size_cap_sentinel = true;
            }
            Ok(WriteOutcome::CapacityReached) => {
                error!("AuditFileStore: sink rejected size-cap sentinel at id={id}");
                return (id, Persisted::Nothing);
            }
            Ok(WriteOutcome::Resynced(head)) => {
                id = head.next_id;
                ph = head.prev_hash;
                // Propagate immediately: if every remaining attempt then errors or is
                // exhausted, the caller must still resume from the corrected hash, not
                // the stale one it called us with.
                *prev_hash = ph;
            }
            Err(e) => {
                error!("AuditFileStore: failed to write event id={id}: {e} — event dropped");
                // Reuse this chain position after a failed write.
                return (id, Persisted::Nothing);
            }
        }
    }
    error!("AuditFileStore: exhausted resync attempts at id={id} — event dropped");
    (id, Persisted::Nothing)
}

/// Builds a chained sentinel recording events dropped by channel saturation or failed writes.
fn make_eviction_sentinel(n_dropped: u64) -> AuditEventDraft {
    AuditEventDraft {
        // Every other production draft uses `audit_now()`, truncated to the microsecond
        // resolution PostgreSQL's TIMESTAMPTZ stores — a nanosecond timestamp here would
        // re-hash differently after a PostgreSQL round trip and falsely report tampering.
        timestamp: audit_now(),
        operation: "audit:eviction".to_owned(),
        user: "server".to_owned(),
        object_uid: None,
        algorithm: None,
        client_ip: None,
        result: AuditResult::Failure(format!(
            "{n_dropped} events dropped (channel full or write failed)"
        )),
        duration_ms: 0,
        request_id: None,
        details: None,
    }
}

fn make_size_cap_sentinel() -> AuditEventDraft {
    AuditEventDraft {
        timestamp: audit_now(),
        operation: SIZE_CAP_SENTINEL_OPERATION.to_owned(),
        user: "server".to_owned(),
        object_uid: None,
        algorithm: None,
        client_ip: None,
        result: AuditResult::Failure("audit file size limit reached".to_owned()),
        duration_ms: 0,
        request_id: None,
        details: None,
    }
}
