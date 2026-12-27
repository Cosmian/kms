---
title: "ADR-2026-11-28: Signed and timestamped audit checkpoints"
status: "Amended"
date: "2026-11-28"
amended: "2026-12-01"
authors: "KMS maintainers"
tags: ["architecture", "decision", "audit", "security", "crypto"]
supersedes: ""
superseded_by: ""
---

# ADR-2026-11-28: Signed and timestamped audit checkpoints

## Status

Accepted — amended 2026-12-01 (see Amendment below)

## Context

Issues #1373 and #1459. The audit hash chain is unkeyed SHA-256: whoever can write the file (or bypass the PostgreSQL triggers) can rewrite events, recompute the later hashes and pass `ckms audit verify`. Rotated files cannot be verified on their own, and nothing proves when a record existed.

## Decision

1. **Checkpoint event.** With `--audit-signing-key`, a background cron (same pattern as the other crons) signs `domain || head_id || head_hash` (EC key, through the regular `Sign` operation as `--default-username`) and appends an `audit:checkpoint` event whose `details` hold `CheckpointDetails`. A checkpoint is written every `--audit-checkpoint-events` new events, or every `--audit-checkpoint-seconds` when there are new events. The head comes from `AuditStore::committed_head`, published by the writer task after a durable write.
2. **RFC 3161 timestamp.** With `--audit-tsa-url`, the SHA-256 of the signature is sent to the TSA; the response is checked (status, imprint, nonce) and the token stored. A TSA failure does not block the checkpoint: it records `timestamp_error`. Token handling uses the OpenSSL `TS_*` API through a small FFI module (`openssl-sys` lacks it), kept in `crypto/src/openssl/tsa{,_ffi}.rs`.
3. **Verification.** `ckms audit verify --checkpoint-key <pem> [--tsa-ca <pem>]` checks the signature, that the anchored head matches the event in the file (or the `--prev-hash` seed when it precedes the file), and the token; with `--tsa-ca` a checkpoint without a token is rejected, since `timestamp_error` is unsigned and a stripped token could hide behind it. `--prev-hash` seeds a rotated file with the last `row_hash` of its predecessor.

## Consequences

- Rewriting the log now requires the signing key. Events after the last checkpoint, and truncation back to an older checkpoint, are not covered: keep the latest checkpoint outside the store.
- The signing key must be usable for Sign by `--default-username`; startup fails if it cannot sign (with a probe message distinct from any checkpoint message). Only EC keys (ECDSA, SHA-256, tested with P-256) are supported: RSA, Ed25519 and ML-DSA signing paths are not covered by server tests. A keyset name resolves to its latest generation, and the concrete key is recorded in the event's `object_uid`. `ckms audit verify --checkpoint-key` takes one key, so a log spanning a re-key is verified one segment at a time.
- The token chain is verified as of its `genTime`, so tokens stay valid after the TSA certificate expires. Revocation is not checked.
- `--checkpoint-key` verifies the file backend only; checkpoints are written for both backends.
- The checkpoint thread uses a single-thread runtime because KMS futures are not `Send`.

## Alternatives Considered

- An HMAC chain: needs a secret on the audit host, so a compromised host still forges the log.
- Off-host anchoring only (operator copies the head): kept as a complement, but not automated here.

## References

- RFC 3161 (Time-Stamp Protocol); issues #1373 and #1459.

## Amendment — 2026-12-01: closing #1373

Three statements of the Consequences above no longer hold:

- The audit signing key may also be an ML-DSA (FIPS 204) key: it signs the raw message (no digest) and is covered by a server test. RSA and Ed25519 keys go through the same Sign path (and the verifier accepts them) but are not covered by server tests.
- `ckms audit verify --checkpoint-key` is repeatable: a checkpoint is valid if any key verifies it, so a log spanning a re-key is verified in one run.
- `--checkpoint-key` also verifies the PostgreSQL backend, per instance and generation (ids restart at 0 in each generation, so each one is its own chain); an instance with no checkpoint at all fails with `NO CHECKPOINT`.
