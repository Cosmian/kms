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
5. **Health.** `/health` carries an `audit` dependency (writer stopped, or backlog above `--audit-max-backlog`): `DEGRADED`, `DOWN` when fail-closed.

## Consequences

- Every audited request pays one durable write before it runs and one after: latency and throughput depend on `fsync` / commit time.
- A full disk or an unreachable audit database stops service; operators must monitor `/health`.
- The single writer task keeps ordering and the chain head without a lock; durable messages share the channel with ordinary events.
- Rejected alternative: keep the best-effort queue and only alert. It cannot give "no unrecorded operation".
