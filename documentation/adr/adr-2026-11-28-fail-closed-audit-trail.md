---
title: "ADR-2026-11-28: Fail-closed audit trail"
status: "Accepted"
date: "2026-11-28"
authors: "KMS maintainers"
tags: ["architecture", "decision", "audit", "security"]
supersedes: ""
superseded_by: ""
---

# ADR-2026-11-28: Fail-closed audit trail

## Status

Accepted

## Context

Issue #1382. The audit pipeline is best effort: an event is queued after the operation ran, a full queue or a failed write drops it (`audit:eviction`), and `--audit-failure-mode reject` only turns a queue refusal into a 503 after the operation completed. A broken chain at startup is sealed aside and replaced by a new genesis. Regulated deployments need the opposite: no operation without a durable record, and no silent chain reset.

## Decision

1. **Opt-in `--audit-fail-closed`.** It supersedes `--audit-failure-mode`; the default stays best effort.
2. **Write-ahead intent.** Every request first persists an `audit:intent` record and waits for the durable write (file `fsync`, PostgreSQL commit) through `AuditStore::persist`, a `WriterMsg::Durable` message acknowledged by the single writer task. A refusal returns HTTP 503 (KMIP `OperationFailed` on the socket server) before anything runs. A full queue refuses instead of waiting.
3. **Awaited outcome.** The outcome record is awaited too, waiting for queue room. If it fails the response is a 503; the intent record proves the attempt.
4. **Startup refuses a broken chain.** The file sink verifies the interior chain and returns an error instead of seal-and-roll (`recover_and_open(.., fail_closed)`); the PostgreSQL sink aborts on a corrupt generation. A torn tail is still repaired (an interrupted write, not tampering).
5. **Health.** `/health` carries an `audit` dependency (writer stopped, size cap reached, or backlog at `--audit-max-backlog`): `DEGRADED`, `DOWN` when fail-closed.

## Consequences

- Every audited request pays one durable write before it runs and one after: latency and throughput depend on `fsync` / commit time.
- A full disk, an unreachable audit database, or reaching `--audit-file-max-size-bytes` stops service (every request gets 503); operators must monitor `/health`, which reports the size cap.
- Fail-closed audit requires `--audit-enable`; a request refused before it runs (for example by authentication) gets a failure outcome closing its intent.
- Startup fails instead of waiting when the file lock cannot be taken.
- The single writer task keeps ordering and the chain head without a lock; durable messages share the channel with ordinary events.

## Alternatives Considered

- Keep the best-effort queue and only alert: it cannot give "no unrecorded operation".

## References

- Amends [ADR-2026-08-14](2026-08-14-audit-log-always-start-recovery.md): content corruption aborts startup when fail-closed is enabled; the always-start policy stays the default. Issue #1382.
