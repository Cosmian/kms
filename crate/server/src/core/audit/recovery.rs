//! Tail classification and tamper-evident recovery for the audit hash chain.
//!
//! Hash chain
//! ==========
//! Each persisted row carries:
//!   `prev_hash` — SHA-256 of the previous row's canonical bytes (all-zeros for row 0)
//!   `row_hash`  — SHA-256 of this row's canonical bytes (including `prev_hash`)
//!
//! Use `ckms audit verify --path <file>` to validate the chain offline.
//!
//! Recovery is routed by cause (see `TailOutcome`) rather than one global policy: a torn
//! (interrupted) write is truncated and the chain resumes in place; a tampered or
//! structurally invalid row is sealed aside as forensic evidence and a fresh chain
//! starts.

use std::{
    io::{Read, Seek, Write},
    path::{Path, PathBuf},
};

use cosmian_kms_access::audit::{
    AuditEvent, AuditEventDraft, AuditResult, verify_chain_link, verify_event,
};
use cosmian_kms_interfaces::SealReason;
use cosmian_logger::{debug, error};
use time::OffsetDateTime;

use super::file_sink::write_recovery_sentinel;
use crate::{error::KmsError, result::KResult};

/// Bytes read from the end of an existing log to locate the last complete event
/// at startup.  64 KiB comfortably covers many events; a single serialised
/// `AuditEventFull` is typically <2 KiB.
const TAIL_WINDOW: u64 = 65_536;

/// Result of parsing+verifying one candidate JSONL row.
enum RowCheck {
    /// Parsed and `row_hash` matches.
    Verified(AuditEvent),
    /// Parsed but `row_hash` doesn't match its own bytes — tampered.
    HashMismatch(AuditEvent),
    /// Didn't deserialize as an `AuditEvent` at all.
    Unparsable,
}

fn check_row(line: &str) -> RowCheck {
    match serde_json::from_str::<AuditEvent>(line) {
        Ok(event) if verify_event(&event) => RowCheck::Verified(event),
        Ok(event) => RowCheck::HashMismatch(event),
        Err(_) => RowCheck::Unparsable,
    }
}

/// Outcome of classifying the tail of an existing (or absent) audit log at startup.
/// Routes recovery by cause instead of one global policy — see the module docs.
#[derive(Debug)]
enum TailOutcome {
    /// No file, or an empty one: start a brand-new chain.
    Genesis,
    /// The tail is trustworthy; continue the chain from it.
    Resume {
        next_id: i64,
        prev_hash: [u8; 32],
        /// The file's last byte isn't `\n` even though the last row is valid — the
        /// trailing newline write didn't make it to disk. Must be repaired before the
        /// next append or the next row would concatenate onto this one.
        needs_leading_nl: bool,
    },
    /// A torn (interrupted) write: the last row is incomplete, but the row before it
    /// (or genesis) is trustworthy. Truncate the torn fragment and continue in place.
    TruncateContinue {
        /// Byte length to truncate the file to — always the end of the last verified row.
        keep_len: u64,
        next_id: i64,
        prev_hash: [u8; 32],
        bytes_discarded: u64,
        discard_offset: u64,
    },
    /// A complete row is tampered, or the tail is structural garbage with no trustworthy
    /// anchor to fall back to. Seal the file aside as evidence and start a fresh chain.
    SealAndRoll {
        reason: SealReason,
        claimed_last_id: Option<i64>,
        failure_offset: u64,
    },
}

/// Metadata for the first invalid interior row.
struct InteriorChainFailure {
    reason: SealReason,
    claimed_last_id: Option<i64>,
    failure_offset: u64,
}

/// Result of verifying every audit row except the physical tail row.
///
/// `previous_event` is the row the tail must link to when the tail is complete.
struct InteriorChainVerification {
    previous_event: Option<AuditEvent>,
    failure: Option<InteriorChainFailure>,
}

/// Classifies the tail of `path` to decide how startup should recover.
///
/// Reads only the last `TAIL_WINDOW` bytes and retains the last **two**
/// candidate rows so `TruncateContinue` can fall back past a torn fragment to
/// the row before it.
///
/// # Errors
/// Returns an error only for I/O faults (cannot open/stat/read the path) — never for a
/// data-corruption condition, which is always routed to a `TailOutcome` variant instead.
fn classify_tail(path: &Path, previous_event: Option<&AuditEvent>) -> KResult<TailOutcome> {
    if !path.exists() {
        return Ok(TailOutcome::Genesis);
    }

    let mut file = std::fs::File::open(path).map_err(|e| {
        KmsError::ServerError(format!(
            "audit: cannot open existing log file {}: {e}",
            path.display()
        ))
    })?;

    let file_len = file
        .metadata()
        .map_err(|e| KmsError::ServerError(format!("audit: cannot stat log file: {e}")))?
        .len();

    if file_len == 0 {
        return Ok(TailOutcome::Genesis);
    }

    let seek_pos = file_len.saturating_sub(TAIL_WINDOW);
    if seek_pos > 0 {
        file.seek(std::io::SeekFrom::Start(seek_pos))
            .map_err(|e| KmsError::ServerError(format!("audit: cannot seek log file: {e}")))?;
    }

    let mut buf = vec![0_u8; usize::try_from(file_len - seek_pos).unwrap_or(usize::MAX)];
    file.read_exact(&mut buf)
        .map_err(|e| KmsError::ServerError(format!("audit: cannot read log file tail: {e}")))?;

    let ends_with_newline = buf.last() == Some(&b'\n');
    let newline_positions: Vec<usize> = buf
        .iter()
        .enumerate()
        .filter_map(|(i, &b)| (b == b'\n').then_some(i))
        .collect();

    if newline_positions.is_empty() {
        // No row boundary anywhere in the window: either one row far larger than
        // TAIL_WINDOW, or the seek landed inside one. Can't safely discriminate
        // torn-vs-tampered without risking misclassification — seal.
        return Ok(TailOutcome::SealAndRoll {
            reason: SealReason::Unparsable,
            claimed_last_id: None,
            failure_offset: seek_pos,
        });
    }

    // Complete rows are the byte ranges between consecutive newlines, [start, end).
    let mut rows: Vec<(usize, usize)> = Vec::new();
    let mut prev_end = 0_usize;
    for &nl in &newline_positions {
        rows.push((prev_end, nl));
        prev_end = nl + 1;
    }

    // If seek_pos > 0 the first row may be a fragment cut by the seek — it belongs to an
    // earlier, already-durable row and isn't needed for classification.
    if seek_pos > 0 {
        if rows.len() > 1 {
            rows.remove(0);
        } else {
            return Ok(TailOutcome::SealAndRoll {
                reason: SealReason::Unparsable,
                claimed_last_id: None,
                failure_offset: seek_pos,
            });
        }
    }

    // The trailing fragment after the final newline, if the buffer doesn't end in '\n'.
    let trailing = (!ends_with_newline).then_some((prev_end, buf.len()));

    // Blank rows (consecutive newlines at EOF) are skipped rather than kept as candidates —
    // `check_row("")` always fails, which would otherwise misclassify a trailing blank line
    // in an otherwise-healthy log as tampering. Matches `verify_interior_chain`'s handling.
    let mut candidates: Vec<(String, u64, u64)> = rows
        .iter()
        .filter_map(|&(s, e)| {
            let line = String::from_utf8_lossy(buf.get(s..e).unwrap_or(&[])).into_owned();
            if line.trim().is_empty() {
                None
            } else {
                Some((
                    line,
                    seek_pos + u64::try_from(s).unwrap_or(u64::MAX),
                    seek_pos + u64::try_from(e).unwrap_or(u64::MAX),
                ))
            }
        })
        .collect();
    if let Some((s, e)) = trailing {
        candidates.push((
            String::from_utf8_lossy(buf.get(s..e).unwrap_or(&[])).into_owned(),
            seek_pos + u64::try_from(s).unwrap_or(u64::MAX),
            seek_pos + u64::try_from(e).unwrap_or(u64::MAX),
        ));
    }

    // Keep only the last two candidates.
    let keep_from = candidates.len().saturating_sub(2);
    let candidates = candidates.get(keep_from..).unwrap_or(&[]);
    let Some((last_line, last_start, last_end)) = candidates.last().cloned() else {
        // Can't happen (newline_positions was non-empty), but never panic on a
        // recovery path — fall back to the safest outcome.
        return Ok(TailOutcome::SealAndRoll {
            reason: SealReason::Unparsable,
            claimed_last_id: None,
            failure_offset: seek_pos,
        });
    };
    let second_last = (candidates.len() == 2)
        .then(|| candidates.first())
        .flatten()
        .map(|(line, _, _)| line);

    if ends_with_newline {
        return Ok(match check_row(&last_line) {
            RowCheck::Verified(event) if verify_chain_link(&event, previous_event) => {
                match event.id.checked_add(1) {
                    Some(next_id) => TailOutcome::Resume {
                        next_id,
                        prev_hash: event.row_hash,
                        needs_leading_nl: false,
                    },
                    None => TailOutcome::SealAndRoll {
                        reason: SealReason::IdOverflow,
                        claimed_last_id: Some(event.id),
                        failure_offset: last_start,
                    },
                }
            }
            RowCheck::Verified(event) => TailOutcome::SealAndRoll {
                reason: SealReason::BrokenLink,
                claimed_last_id: Some(event.id),
                failure_offset: last_start,
            },
            RowCheck::HashMismatch(event) => TailOutcome::SealAndRoll {
                reason: SealReason::HashMismatch,
                claimed_last_id: Some(event.id),
                failure_offset: last_start,
            },
            RowCheck::Unparsable => TailOutcome::SealAndRoll {
                reason: SealReason::Unparsable,
                claimed_last_id: None,
                failure_offset: last_start,
            },
        });
    }

    // No trailing newline. If the last row is itself complete and verified, it's simply
    // missing its terminator (crash between the JSON write and the newline write) — not a
    // torn write at all.
    if let RowCheck::Verified(event) = check_row(&last_line) {
        return Ok(if !verify_chain_link(&event, previous_event) {
            TailOutcome::SealAndRoll {
                reason: SealReason::BrokenLink,
                claimed_last_id: Some(event.id),
                failure_offset: last_start,
            }
        } else if let Some(next_id) = event.id.checked_add(1) {
            TailOutcome::Resume {
                next_id,
                prev_hash: event.row_hash,
                needs_leading_nl: true,
            }
        } else {
            TailOutcome::SealAndRoll {
                reason: SealReason::IdOverflow,
                claimed_last_id: Some(event.id),
                failure_offset: last_start,
            }
        });
    }

    // Otherwise this is a torn-write candidate: valid only if the row before it is a
    // trustworthy fallback anchor. `second_last` is always `Some` here: reaching this
    // point requires `!ends_with_newline`, which guarantees at least one interior row
    // exists before the trailing fragment (the empty-interior case already returned
    // `SealAndRoll` above, when `seek_pos > 0` and `rows.len() <= 1`, or was excluded by
    // the `newline_positions.is_empty()` check).
    let Some(anchor_line) = second_last else {
        // Can't happen per the invariant above, but never panic on a recovery path.
        return Ok(TailOutcome::SealAndRoll {
            reason: SealReason::Unparsable,
            claimed_last_id: None,
            failure_offset: last_start,
        });
    };
    match check_row(anchor_line) {
        RowCheck::Verified(event) => match event.id.checked_add(1) {
            Some(next_id) => Ok(TailOutcome::TruncateContinue {
                keep_len: last_start,
                next_id,
                prev_hash: event.row_hash,
                bytes_discarded: last_end - last_start,
                discard_offset: last_start,
            }),
            None => Ok(TailOutcome::SealAndRoll {
                reason: SealReason::IdOverflow,
                claimed_last_id: Some(event.id),
                failure_offset: last_start,
            }),
        },
        RowCheck::HashMismatch(_) | RowCheck::Unparsable => Ok(TailOutcome::SealAndRoll {
            reason: SealReason::Unparsable,
            claimed_last_id: None,
            failure_offset: last_start,
        }),
    }
}

/// Scans every row of the audit log except the last one, checking both `verify_event`
/// and the chain link to the previous row. Runs unconditionally on every boot — this is
/// the only way an interior break (e.g. a middle row tampered in place) is ever caught,
/// since `classify_tail`'s tail-window read cannot see it.
///
/// The last row is deliberately never checked here: its fate (resume / torn-write /
/// seal-at-tail) is `classify_tail`'s job alone, and applying this function's stricter
/// "any defect seals the file" rule to it would misclassify an ordinary torn write (an
/// interrupted, incomplete last line) as tampering.
///
/// Streams the file line-by-line (`BufReader`) rather than loading it into memory, so
/// memory use stays constant even for a large, long-lived log (runtime is still linear in
/// the number of rows).
///
/// Returns the penultimate verified event when every interior row verifies, or the first
/// broken interior row's recovery metadata.
///
/// # Errors
/// Returns an error only if the file cannot be opened or read.
fn verify_interior_chain(path: &Path) -> KResult<InteriorChainVerification> {
    if !path.exists() {
        return Ok(InteriorChainVerification {
            previous_event: None,
            failure: None,
        });
    }

    let file = std::fs::File::open(path).map_err(|e| {
        KmsError::ServerError(format!(
            "audit: cannot open log file for startup verification: {e}"
        ))
    })?;
    let reader = std::io::BufReader::new(file);

    let mut prev: Option<AuditEvent> = None;
    // One-line lookback: a line is only checked once we know a following line exists,
    // which is exactly what makes it an interior row and not the (unchecked) last one.
    let mut pending: Option<(String, u64)> = None;
    let mut offset: u64 = 0;

    for line_bytes in std::io::BufRead::split(reader, b'\n') {
        let line_bytes = line_bytes.map_err(|e| {
            KmsError::ServerError(format!(
                "audit: cannot read log file for startup verification: {e}"
            ))
        })?;
        // Split on raw bytes and decode lossily (matching `classify_tail`) instead of
        // `BufRead::lines()`, whose `str` decoding turns a torn write that severs a
        // multi-byte UTF-8 sequence into an `InvalidData` I/O error — which would
        // otherwise be indistinguishable from a real I/O fault and retried forever.
        let consumed = u64::try_from(line_bytes.len()).unwrap_or(u64::MAX) + 1;
        let line_offset = offset;
        offset += consumed;
        let line = String::from_utf8_lossy(&line_bytes).into_owned();

        if let Some((pending_line, pending_offset)) = pending.take()
            && !pending_line.trim().is_empty()
        {
            match check_row(&pending_line) {
                RowCheck::Verified(event) => {
                    if verify_chain_link(&event, prev.as_ref()) {
                        prev = Some(event);
                    } else {
                        return Ok(InteriorChainVerification {
                            previous_event: None,
                            failure: Some(InteriorChainFailure {
                                reason: SealReason::BrokenLink,
                                claimed_last_id: Some(event.id),
                                failure_offset: pending_offset,
                            }),
                        });
                    }
                }
                RowCheck::HashMismatch(event) => {
                    return Ok(InteriorChainVerification {
                        previous_event: None,
                        failure: Some(InteriorChainFailure {
                            reason: SealReason::HashMismatch,
                            claimed_last_id: Some(event.id),
                            failure_offset: pending_offset,
                        }),
                    });
                }
                RowCheck::Unparsable => {
                    return Ok(InteriorChainVerification {
                        previous_event: None,
                        failure: Some(InteriorChainFailure {
                            reason: SealReason::Unparsable,
                            claimed_last_id: prev.as_ref().map(|p| p.id),
                            failure_offset: pending_offset,
                        }),
                    });
                }
            }
        }
        pending = Some((line, line_offset));
    }

    Ok(InteriorChainVerification {
        previous_event: prev,
        failure: None,
    })
}

/// Truncates the audit file to `keep_len` (discarding a torn tail write) and appends an
/// `audit:torn-write-recovered` sentinel as the first event of this session, joining the
/// hash chain normally.
///
/// Invariant: `keep_len` always came from `classify_tail` as the byte offset immediately
/// after the last row that both parsed and verified — a verified row is never removed.
fn truncate_and_continue(
    path: &Path,
    keep_len: u64,
    next_id: i64,
    prev_hash: [u8; 32],
    bytes_discarded: u64,
    discard_offset: u64,
) -> KResult<(i64, [u8; 32])> {
    let file = std::fs::OpenOptions::new()
        .write(true)
        .open(path)
        .map_err(|e| {
            KmsError::ServerError(format!(
                "audit: cannot open log file for truncation {}: {e}",
                path.display()
            ))
        })?;
    file.set_len(keep_len)
        .map_err(|e| KmsError::ServerError(format!("audit: cannot truncate log file: {e}")))?;
    drop(file);

    error!(
        "AuditFileStore: torn write recovered — discarded {bytes_discarded} byte(s) at offset \
         {discard_offset} (process likely killed mid-write); resuming chain at id={next_id}"
    );

    let mut sink = open_append(path).map_err(|e| {
        KmsError::ServerError(format!(
            "audit: cannot reopen log file after truncation {}: {e}",
            path.display()
        ))
    })?;

    let details = serde_json::json!({
        "bytes_discarded": bytes_discarded,
        "offset": discard_offset,
    })
    .to_string();
    let draft = AuditEventDraft {
        timestamp: OffsetDateTime::now_utc(),
        operation: "audit:torn-write-recovered".to_owned(),
        user: "server".to_owned(),
        object_uid: None,
        algorithm: None,
        client_ip: None,
        result: AuditResult::Success,
        duration_ms: 0,
        request_id: None,
        details: Some(details),
    };
    let mut chain_prev_hash = prev_hash;
    let final_next_id = write_recovery_sentinel(&mut sink, draft, next_id, &mut chain_prev_hash);

    Ok((final_next_id, chain_prev_hash))
}

/// Builds the sealed filename for a corrupted audit log: `<stem>.<RFC3339-compact
/// UTC>.<8 hex>.corrupt.<ext>`. The timestamp gives lexicographic chronological ordering
/// across sealed files; the trailing hex resolves same-second collisions.
fn sealed_file_path(path: &Path) -> PathBuf {
    let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("audit");
    let ext = path.extension().and_then(|s| s.to_str()).unwrap_or("jsonl");
    let now = OffsetDateTime::now_utc();
    let ts = format!(
        "{:04}{:02}{:02}T{:02}{:02}{:02}Z",
        now.year(),
        u8::from(now.month()),
        now.day(),
        now.hour(),
        now.minute(),
        now.second()
    );
    // Collision-avoidance only, not security-sensitive — derived from a fresh UUID
    // instead of pulling in a dedicated RNG crate.
    let suffix = hex::encode(&uuid::Uuid::new_v4().as_bytes()[..4]);
    path.with_file_name(format!("{stem}.{ts}.{suffix}.corrupt.{ext}"))
}

/// Seals a corrupted/tampered audit file aside as forensic evidence and starts a fresh
/// chain at `path`.
///
/// Order is load-bearing: the old file is renamed **before** the fresh one is opened, so
/// the lock holder never observes a half-migrated state (rename, then open — never the
/// reverse).
fn seal_and_roll(
    path: &Path,
    reason: SealReason,
    claimed_last_id: Option<i64>,
    failure_offset: u64,
) -> KResult<(i64, [u8; 32])> {
    let (sha256_hex, size) = cosmian_kms_access::audit::sha256_file(path).map_err(|e| {
        KmsError::ServerError(format!(
            "audit: cannot read log file to seal {}: {e}",
            path.display()
        ))
    })?;

    let sealed_path = sealed_file_path(path);
    std::fs::rename(path, &sealed_path).map_err(|e| {
        KmsError::ServerError(format!(
            "audit: cannot seal corrupted log file {} -> {}: {e}",
            path.display(),
            sealed_path.display()
        ))
    })?;

    error!(
        "AuditFileStore: sealed corrupted audit log as {} (reason={}, sha256={sha256_hex}, \
         size={size}, claimed_last_id={claimed_last_id:?}, failure_offset={failure_offset}) — \
         starting a fresh chain",
        sealed_path.display(),
        reason.as_str(),
    );

    // fsync the containing directory so the rename itself is durable.
    if let Some(parent) = path.parent()
        && let Ok(dir) = std::fs::File::open(parent)
    {
        drop(dir.sync_all());
    }

    let mut sink = open_append(path).map_err(|e| {
        KmsError::ServerError(format!(
            "audit: cannot open fresh log file {}: {e}",
            path.display()
        ))
    })?;

    let sealed_name = sealed_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let details = serde_json::json!({
        "sealed_file": sealed_name,
        "sha256": sha256_hex,
        "size": size,
        "claimed_last_id": claimed_last_id,
        "failure_offset": failure_offset,
        "reason": reason.as_str(),
    })
    .to_string();
    let draft = AuditEventDraft {
        timestamp: OffsetDateTime::now_utc(),
        operation: "audit:reanchor".to_owned(),
        user: "server".to_owned(),
        object_uid: None,
        algorithm: None,
        client_ip: None,
        result: AuditResult::Success,
        duration_ms: 0,
        request_id: None,
        details: Some(details),
    };

    // Reanchor is a new chain root — continuity across a sealed, untrusted tail is never
    // asserted (see module docs).
    let mut prev_hash = [0_u8; 32];
    let next_id = write_recovery_sentinel(&mut sink, draft, 0, &mut prev_hash);

    Ok((next_id, prev_hash))
}

/// Opens the audit file for appending, creating parent directories if needed.
#[cfg(not(windows))]
pub(super) fn open_append(path: &Path) -> std::io::Result<std::fs::File> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
}

/// Opens the audit file for appending, creating parent directories if needed.
///
/// `append(true)` on Windows grants `FILE_APPEND_DATA` without `FILE_WRITE_DATA`, so the torn-tail
/// repair (`set_len`) would fail with "Access is denied": open for writing and position at the end.
#[cfg(windows)]
pub(super) fn open_append(path: &Path) -> std::io::Result<std::fs::File> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(path)?;
    file.seek(std::io::SeekFrom::End(0))?;
    Ok(file)
}

/// Refuses to continue past a broken chain when fail-closed audit is enabled.
fn refuse_if_fail_closed(
    path: &Path,
    fail_closed: bool,
    reason: SealReason,
    failure_offset: u64,
) -> KResult<()> {
    if fail_closed {
        return Err(KmsError::ServerError(format!(
            "audit: the hash chain of {} is broken (reason={reason:?}, offset={failure_offset}) \
             — refusing to start because --audit-fail-closed is set; inspect it with \
             `ckms audit verify --path {}` and move the file aside to start a new chain",
            path.display(),
            path.display()
        )));
    }
    Ok(())
}

/// Runs an interior-chain integrity scan (unconditional, every boot) plus tail
/// classification and any required recovery (line-terminator repair, truncate-and-
/// continue, or seal-and-roll), then opens the file for the writer loop.
///
/// Only ever called after the exclusive lock is held — the peer's tail would otherwise be
/// a moving target.
///
/// A break found anywhere in the interior of the chain (never the last row — see
/// `verify_interior_chain`) routes straight to seal-and-roll.
///
/// With `fail_closed`, a broken chain returns an error instead of being sealed. Torn-write
/// truncation and the missing-newline repair stay allowed: a torn row was never
/// acknowledged, so no operation ran for it.
///
/// # Errors
/// Returns an error for content-independent I/O faults (cannot read/truncate/rename/
/// open) and, with `fail_closed`, for a broken chain. Otherwise a data-corruption
/// condition is always routed to a `TailOutcome` variant and handled without error (see
/// `classify_tail`).
pub(super) fn recover_and_open(
    path: &Path,
    fail_closed: bool,
) -> KResult<(std::fs::File, i64, [u8; 32])> {
    let verification = verify_interior_chain(path)?;
    let (next_id, prev_hash) = if let Some(failure) = verification.failure {
        refuse_if_fail_closed(path, fail_closed, failure.reason, failure.failure_offset)?;
        seal_and_roll(
            path,
            failure.reason,
            failure.claimed_last_id,
            failure.failure_offset,
        )?
    } else {
        let previous_event = verification.previous_event;
        match classify_tail(path, previous_event.as_ref())? {
            TailOutcome::Genesis => (0, [0_u8; 32]),
            TailOutcome::Resume {
                next_id,
                prev_hash,
                needs_leading_nl,
            } => {
                if needs_leading_nl {
                    // The prior process wrote the JSON row but crashed before its trailing
                    // '\n' hit disk. The row itself is valid — just fix the line boundary
                    // before the writer task appends anything new.
                    let mut f = open_append(path).map_err(|e| {
                        KmsError::ServerError(format!(
                            "audit: cannot repair missing line terminator in {}: {e}",
                            path.display()
                        ))
                    })?;
                    f.write_all(b"\n").map_err(|e| {
                        KmsError::ServerError(format!(
                            "audit: cannot repair missing line terminator in {}: {e}",
                            path.display()
                        ))
                    })?;
                    f.sync_data().map_err(|e| {
                        KmsError::ServerError(format!(
                            "audit: cannot sync line-terminator repair in {}: {e}",
                            path.display()
                        ))
                    })?;
                } else {
                    debug!(
                        "AuditFileStore: resuming at id={next_id}, prev_hash={}",
                        hex::encode(&prev_hash[..8]) /* first 8 bytes (16 hex chars) sufficient for diagnostics */
                    );
                }
                (next_id, prev_hash)
            }
            TailOutcome::TruncateContinue {
                keep_len,
                next_id,
                prev_hash,
                bytes_discarded,
                discard_offset,
            } => truncate_and_continue(
                path,
                keep_len,
                next_id,
                prev_hash,
                bytes_discarded,
                discard_offset,
            )?,
            TailOutcome::SealAndRoll {
                reason,
                claimed_last_id,
                failure_offset,
            } => {
                refuse_if_fail_closed(path, fail_closed, reason, failure_offset)?;
                seal_and_roll(path, reason, claimed_last_id, failure_offset)?
            }
        }
    };

    let file = open_append(path).map_err(|e| {
        KmsError::ServerError(format!(
            "audit: cannot open log file {}: {e}",
            path.display()
        ))
    })?;

    Ok((file, next_id, prev_hash))
}
