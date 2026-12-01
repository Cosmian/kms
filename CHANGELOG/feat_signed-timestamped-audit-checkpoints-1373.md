## Features

### Configuration

- `cosmian_kms configure` now has an audit step (inside step 8, "Logging and audit configuration"): it enables the audit log, selects the file or PostgreSQL backend, and configures signed checkpoints (signing key UID, event and time intervals, optional RFC 3161 TSA URL, validated like the server does).

### Audit Logging

- Signed audit checkpoints accept an ML-DSA (FIPS 204) signing key as well as EC, RSA and Ed25519 ([#1373](https://github.com/Cosmian/kms/issues/1373)).
- `ckms audit verify --checkpoint-key` now verifies the PostgreSQL audit backend too (per instance and generation, `NO CHECKPOINT` when an instance has none), and can be repeated to verify a log across signing-key rotations.
