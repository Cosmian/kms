## Security

- Restrict the Windows installer's interactive-upgrade backup (`<install dir>.upgrade-backup`: `kms.toml`, data, logs) to `SYSTEM` and Administrators before anything is copied; a stale or pre-created backup directory is removed first (COSMIAN-2026-087).
  **Upgrade action:** after an interactive upgrade from 5.30.0 on Windows, delete any remaining `<install dir>.upgrade-backup` directory and rotate the secrets of the previous `kms.toml`.

## Bug Fixes

### KMIP

- `SetAttribute`, `ModifyAttribute` and `AddAttribute` reject a Deactivation Date change on an object that is not Pre-Active or Active (`Wrong_Key_Lifecycle_State`, KMIP 2.1 §4.18). This closes the re-activation of a Deactivated HSM key by moving its end date.
- `Create Split Key` honours a client-supplied `Sensitive` attribute on the shares (default stays `Sensitive=true`, documented deviation from KMIP 2.1 §4.55).
- `Validate` rejects certificates that carry `noRevAvail` together with a CA `basicConstraints`, CRL Distribution Points, Freshest CRL or an OCSP AIA entry (RFC 9608 §3).
- JOSE public-key import no longer echoes duplicate `key_ops` values (RFC 7517 §4.3).

### Azure EKM

- The key lineage follows a `ReplacementObjectLink` only when the successor confirms it with a `ReplacedObjectLink` back, so a link planted by a client with an attribute-edit grant is no longer followed.

### HSM

- The AES-GCM invocation cap (SP 800-38D §8.3) is enforced for HSM keys used through `hsm_transport_key`; counters are stored in the shared database under the HSM uid (no schema change; the startup orphan purge skips `hsm::` uids).
- An HSM administrator has rights only on keys of its own HSM instance (KMIP access check and `Locate`).
- `hsm_transport_key` requires RSA >= 2048 bits, EC P-256/P-384/P-521, or AES 128/192/256.

### Crypto

- FIPS builds refuse RSA-OAEP with SHA-1 in the ECDH re-wrap path used by JOSE `RSA-OAEP` decrypt.
- Secret backends truncate HTTP error bodies to 512 bytes; the Azure AD token error carries no body.

### Support bundle and logging

- Support bundles (`cosmian_kms --support-bundle`, `ckms server support-bundle`) are written owner-only (0600) and never over an existing file or symlink.
- The support-bundle scrubber also redacts quoted JSON keys, multi-line `Some(...)` values, quoted values with spaces and `redis://:password@host` URLs.
- A rolling log directory created by the server is 0750 on Unix.
- Rolling log files are bounded by the new `rolling_log_max_files` option (`--rolling-log-max-files`, `KMS_ROLLING_LOG_MAX_FILES`, default 30, `0` keeps every file); old daily files are pruned at startup and then hourly.
  **Upgrade action:** set `rolling_log_max_files = 0` to keep every log file, as in 5.30.0.

### Windows

- The Windows installers launch PowerShell from `%SystemRoot%\System32` instead of searching `PATH`.
- Windows readiness (#1692): on Windows the default `tmp_path` is under `root_data_path`, the default UI directory is the install directory's `ui`, and the installer sets `rolling_log_dir` for the `LocalSystem` service. The support-bundle documentation no longer points Windows logs to `%LOCALAPPDATA%`.
- CNG key storage provider: private-key buffers are zeroized, a persisted key's export policy can no longer be widened through `NCryptSetProperty`, `NCryptEnumAlgorithms` null-checks its output pointers, `NCryptFreeBuffer` frees key-name buffers with the right layout, and every `unsafe` block of `provider.rs` documents its invariant.

### Client

- `HttpClientConfig` debug output redacts tokens, passwords and custom headers.

### Helm

- The chart exported `KMS_SERVER_WORKERS`, which the server does not read; the value is now `kms.httpWorkers` and exports `KMS_HTTP_WORKERS`.
  **Upgrade action:** rename `kms.serverWorkers` to `kms.httpWorkers` in your values file.
- New `kms.multiRegion` value: when `true`, the chart refuses an empty `kms.regionRole`, so a region cannot silently start as a second leader. The multi-region examples create the database Secret from a file instead of a command-line password.

## Features

### Configuration

- `resources/kms.toml` documents the 5.30.0 and 5.31.0 options (`tls_groups`, `hsm_transport_key`, `previous_key_encryption_key`, audit, rolling log) and the configuration wizard asks for `previous_key_encryption_key`.

## Documentation

- Replication and downgrade notes for the `kek_rsa_aes_rewrapped` and `kek_migrated_from` markers and the three KEK job locks; corrected `ckms` commands (rotation, CSI, operator pages), worker option, MySQL client-certificate example, Ansible README row, 21 test-task entries.

## Testing

- Non-regression vectors for #1701 (mandatory Asynchronous Indicator, rotate attributes stripped for 2.0), #1702 (Get of X.509 public key), #1574 (DeleteAttribute of the last Name), #1649 (system-tag rejections), the Deactivation Date guard, RFC 9608 conflicting extensions and split-key `Sensitive`; complete `tls_groups` client fixture in `test_data`.
