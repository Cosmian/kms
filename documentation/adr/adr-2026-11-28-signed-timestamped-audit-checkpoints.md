---
title: "ADR-2026-11-28: Signed and timestamped audit checkpoints"
status: "Accepted"
date: "2026-11-28"
authors: "KMS maintainers"
tags: ["architecture", "decision", "audit", "security", "crypto"]
supersedes: ""
superseded_by: ""
---

# ADR-2026-11-28: Signed and timestamped audit checkpoints

## Status

Accepted

## Context

Issues #1373 and #1459. The audit hash chain is unkeyed SHA-256: whoever can write the file (or bypass the PostgreSQL triggers) can rewrite events, recompute the later hashes and pass `ckms audit verify`. Rotated files cannot be verified on their own, and nothing proves when a record existed.

## Decision

1. **Checkpoint event.** With `--audit-signing-key`, a background cron (same pattern as the other crons) signs `domain || head_id || head_hash` (SHA-256, EC or RSA key, through the regular `Sign` operation as `--default-username`) and appends an `audit:checkpoint` event whose `details` hold `CheckpointDetails`. A checkpoint is written every `--audit-checkpoint-events` new events, or every `--audit-checkpoint-seconds` when there are new events. The head comes from `AuditStore::committed_head`, published by the writer task after a durable write.
2. **RFC 3161 timestamp.** With `--audit-tsa-url`, the SHA-256 of the signature is sent to the TSA; the response is checked (status, imprint, nonce) and the token stored. A TSA failure does not block the checkpoint: it records `timestamp_error`. Token handling uses the OpenSSL `TS_*` API through a small FFI module (`openssl-sys` lacks it), kept in `crypto/src/openssl/tsa{,_ffi}.rs`.
3. **Verification.** `ckms audit verify --checkpoint-key <pem> [--tsa-ca <pem>]` checks the signature, that the anchored head matches the event in the file, and the token. `--prev-hash` seeds a rotated file with the last `row_hash` of its predecessor.

## Consequences

- Rewriting the log now requires the signing key. Events after the last checkpoint, and truncation back to an older checkpoint, are not covered: keep the latest checkpoint outside the store.
- The signing key must be usable for Sign by `--default-username`. Keyset names and non-SHA-256 schemes are not supported.
- The checkpoint thread uses a single-thread runtime because KMS futures are not `Send`.
- ML-DSA / Ed25519 keys are not supported by this design (a hash algorithm is passed to Sign).
