## Features

### Audit

- Fail-closed audit trail (`--audit-fail-closed`): an `audit:intent` record is durably written before every request, and the request is refused (HTTP 503) if it cannot be; the outcome record is awaited; a broken chain aborts startup instead of being sealed; `/health` reports an `audit` dependency (`--audit-max-backlog`) ([#1382](https://github.com/Cosmian/kms/issues/1382))
- Signed audit checkpoints (`--audit-signing-key`, `--audit-checkpoint-events`, `--audit-checkpoint-seconds`) with optional RFC 3161 timestamps (`--audit-tsa-url`) ([#1373](https://github.com/Cosmian/kms/issues/1373))
- `ckms audit verify`: `--prev-hash` verifies a rotated file, `--checkpoint-key` / `--tsa-ca` verify checkpoints and timestamp tokens ([#1459](https://github.com/Cosmian/kms/issues/1459))

## Documentation

- Audit logs: fail-closed audit, checkpoints and timestamps, new `verify` options
