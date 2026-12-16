# Upgrading to 5.31

This page is for operators moving a running KMS from 5.30 to 5.31. 5.31 closes two advisories (COSMIAN-2026-086 and COSMIAN-2026-087, listed in `SECURITY.md`), makes KMIP 1.x/2.0 responses follow the negotiated protocol version, and adds server key-encryption-key re-wrapping, an HSM transport key, a support bundle, rolling log files and an in-place `cosmian_kms upgrade` command. Most changes need no action; the tables below list the ones that do. The full detail of each item is in the archived branch files under `CHANGELOG/5.31.0/`.

<!-- diagrams: none: checklist of per-area upgrade actions in tables; the architecture is the one of the 5.30 upgrade page -->

## Before you upgrade

1. **Follow the generic procedure** of [Upgrading the KMS](./index.md): back up the database with the server stopped and plan recovery as "restore the backup with the old binary".
2. **Stop every replica before the first start of 5.31 if you change `key_encryption_key`** (or switch an HSM RSA key encryption key to `rsa-aes-key-wrap`): the first start re-wraps the stored objects, and a replica still running the old configuration cannot read the re-wrapped rows. There is no rolling procedure for that change.
3. **Upgrade `ckms` and the `cosmian.kms` Ansible collection together with the server** (see the `Rotate Name` row of [KMIP clients](#kmip-clients)).

## Server configuration and startup

| From 5.31 | What to do on an existing installation |
|---|---|
| Rolling daily log files are written by default (`kms.YYYY-MM-DD` in `/var/log/cosmian` on Linux, `%LOCALAPPDATA%\Cosmian KMS Server` on Windows, `~/Library/Logs` on macOS), and at most `rolling_log_max_files` files are kept (default 30; old files are pruned at startup, then hourly). | No action for the packaged service. To keep console-only logging set `rolling_log_dir = ""` (`--rolling-log-dir ""`, `KMS_ROLLING_LOG_DIR=`). To keep every log file, as in 5.30, set `rolling_log_max_files = 0` (`--rolling-log-max-files`, `KMS_ROLLING_LOG_MAX_FILES`). |
| The expiry-alert job is enabled by default: once a day it logs one `WARN` line per key or certificate expiring within 30 days. | No action. Tune it with `expiry_alert_check_interval_secs` (default `86400`, at least `60`) and `expiry_alert_horizon_days` (default `30`); `expiry_alert_check_interval_secs = 0` turns the job off. |
| The new `hsm_transport_key` setting (`--hsm-transport-key`, `KMS_HSM_TRANSPORT_KEY`) is checked at startup: the server refuses to start when a slot of a configured HSM instance holds no copy of the transport key generation in use. | No action if you do not set it. Otherwise load the copy of the transport key on every configured slot before restarting, and create the transport key on a KMS started without `hsm_transport_key`. It must be RSA of at least 2048 bits, EC P-256, P-384 or P-521, or AES 128, 192 or 256. |
| The new `tls_groups` setting (`--tls-groups`, `KMS_TLS_GROUPS`) selects the TLS key-exchange groups; an unknown group stops the server at startup. | No action if you do not set it (the OpenSSL default groups apply). |

## Authentication and identities

| From 5.31 | What to do on an existing installation |
|---|---|
| The server logs a warning at startup for every `jwt_auth_provider` configured without an audience; such a provider accepts any token the identity provider issued to another application for the same user. | Set the audience of each provider (`issuer,jwks_uri,audience`). |

## Database and storage

| From 5.31 | What to do on an existing installation |
|---|---|
| Changing `key_encryption_key` re-wraps every object still protected by the previous key encryption key at the next start (`previous_key_encryption_key`, `--previous-key-encryption-key`, `KMS_PREVIOUS_KEY_ENCRYPTION_KEY`, or the key recorded by the `kek_row_bound` marker). A row that cannot be re-wrapped fails the start, and the next start retries it. | Stop every replica, start one with the new setting, and wait for the start log `re-wrapped N stored objects from the previous key encryption key … (0 failed)` before restarting the others. Create a new KEK under a new UID: a new key under the same UID makes the stored objects unreadable. |
| Switching an HSM RSA `key_encryption_key` to `rsa-aes-key-wrap` re-wraps, at the next start, the objects still protected by plain RSA-OAEP. | Same procedure as the row above. |
| The shared `parameters` table gains the markers `kek_rsa_aes_rewrapped` and `kek_migrated_from`, and the database an `upgrading_to` marker while a migration runs. No table or column changes. | No action. See [database tables](../../configuration/database/tables.md) and [database migrations](database_migrations.md). |

## KMIP clients

| From 5.31 | What to do on an existing installation |
|---|---|
| `Certify` no longer adds `id-ce-noRevAvail` to self-signed CA certificates, and `Validate` rejects a certificate that carries it together with `CA:TRUE`, a CRL distribution point or an OCSP access location (RFC 9608 §3). | Check roots issued by earlier versions with a CA extension config: `openssl x509 -in root.pem -noout -text \| grep -i "No Revocation"`. Re-issue any that match; chains anchored on them validate as `Invalid` after the upgrade. |
| KMIP 1.0 to 1.3 and 2.0 responses carry only the fields, operations, Result Reasons and attributes defined by the negotiated version (`Authenticated Encryption Tag`, Query operation list, attributes PyKMIP-based clients cannot decode). | No action; clients that failed on `Get` since 5.30 (for example VAST Data) work again. |
| A KMIP 2.x request with `AsynchronousIndicator = Mandatory` is refused with `Feature Not Supported`, and 2.0 responses no longer carry the 2.1 `Rotate*` attributes. | Send `AsynchronousIndicator` as optional, or not at all. |
| The `Rotate Name` attribute is encoded as the KMIP 2.1 §4.53 structure; the legacy text form is still accepted on input, and a `URI` name type is refused with `Feature Not Supported`. | Upgrade `ckms` and the Ansible collection with the server. |
| The Rotate Offset is the offset of every automatic re-key, instead of a delay of the first rotation. | A key armed with an offset above 0 now gets a Pre-Active replacement for that many seconds, and its keyset has no usable key meanwhile: unset the offset to keep a keyset in continuous use. |
| `SetAttribute`, `ModifyAttribute` and `AddAttribute` refuse a Deactivation Date change on an object that is neither Pre-Active nor Active (`Wrong_Key_Lifecycle_State`). | No action. |
| Tags starting with `_` are reserved: every operation that sets tags rejects them, and a user holding only a `Get` grant can no longer edit tags (COSMIAN-2026-086). | Stop writing `_`-prefixed tags from clients; remove tag edits from `Get`-only users. |
| One KMIP message shares a CPU budget between its items, waits at most 30 s for a free CPU slot before RSA key generation (3072 bits and more) or PBKDF2 (above 1 M iterations), refuses items after a 64 MiB multi-item response, and rejects a `Log` message above 64 KiB or a `Locate` filter on more than 32 tags (`Server_Limit_Exceeded` or `Response_Too_Large`). | Split a message that packs many RSA-4096 key pairs (about 54 per message) or PBKDF2 derivations (300 M iterations per message), and retry after `Server_Limit_Exceeded`. No action for single-operation requests. |

## FIPS and HSM

| From 5.31 | What to do on an existing installation |
|---|---|
| An HSM administrator has rights only on the keys of its own HSM instance. | No action; review the administrators of each HSM instance if one relied on cross-instance access. |
| FIPS builds refuse RSA-OAEP with SHA-1 in the ECDH re-wrap path used by JOSE `RSA-OAEP` decrypt. | Use SHA-256 or stronger with `RSA-OAEP` in JOSE clients (`RSA-OAEP-256`). |
| A PIN the HSM token refuses (`CKR_PIN_INCORRECT`, `CKR_PIN_LOCKED`, `CKR_PIN_EXPIRED`) is not retried on every request: the slot reports the failure until the server restarts. | After correcting the PIN, restart the server. |

## HTTP APIs and integrations

| From 5.31 | What to do on an existing installation |
|---|---|
| New `GET /support/bundle` endpoint (Crypto Officers only); the Azure EKM key lineage follows a `ReplacementObjectLink` only when the successor links back with `ReplacedObjectLink`. | No action. |
| JOSE and `/.well-known/jwks.json` read the unwrapped key when a server `key_encryption_key` is set. | No action. |

## Command-line client (ckms)

| From 5.31 | What to do on an existing installation |
|---|---|
| NIST P-384 is the default curve of `ckms ec keys create` and `ckms ssh ca create`, and is preselected in the Web UI. NIST P-256 stays supported. | Pass `--curve nist-p256` in scripts that rely on the previous default. |
| `ckms ec sign --curve` is optional and has no default. | Pass `--curve` only to select the digest of a P-384 or P-521 key. |

## Packages and installers

| From 5.31 | What to do on an existing installation |
|---|---|
| The Windows installer restricts the interactive-upgrade backup (`<install dir>.upgrade-backup`) to `SYSTEM` and Administrators (COSMIAN-2026-087). | After an interactive upgrade from 5.30.0 on Windows, delete any remaining `<install dir>.upgrade-backup` directory and rotate the secrets of the previous `kms.toml`. |
| `cosmian_kms upgrade` upgrades a deb or rpm installation in place from a signed package, with backup and rollback (Linux only). | No action; see [automatic upgrade](automatic_upgrade.md). |
| The GitHub Releases page carries only the non-FIPS packages. | Download FIPS packages from package.cosmian.com. |

## Deployment tooling and developers

| From 5.31 | What to do on an existing installation |
|---|---|
| The Helm chart exports `KMS_HTTP_WORKERS` from `kms.httpWorkers`; the former `kms.serverWorkers` exported a variable the server never read. | Rename `kms.serverWorkers` to `kms.httpWorkers` in your values file. |
| New `kms.regionRole` (`leader` or `follower`) and `kms.multiRegion` values; with `kms.multiRegion: true` the chart refuses an empty `kms.regionRole`. | No action for a single region. See [Helm](../../integrations/kubernetes/helm.md#multi-region-active-active). |

## Downgrading

Restore the pre-upgrade database backup and the pre-upgrade `kms.toml`: a 5.30 server rejects the unknown keys of 5.31 (`rolling_log_max_files`, `hsm_transport_key`, `previous_key_encryption_key`, `tls_groups`, `expiry_alert_*`) at startup. Objects re-wrapped by `rsa-aes-key-wrap` or under a new key encryption key are not readable by 5.30: see the downgrade notes of the `kek_rsa_aes_rewrapped` and `kek_migrated_from` markers in [database tables](../../configuration/database/tables.md).

## Verify the upgrade

- run `curl --cacert <CA> https://<host>/health` and expect 200 with `UP`;
- create, locate, get, use and rotate a key with your real client applications;
- check that the start log shows no `re-wrapped … (N failed)` with `N > 0` after a key-encryption-key change;
- check that `/var/log/cosmian` (or your `rolling_log_dir`) receives `kms.YYYY-MM-DD` files and that the expiry job logs no unexpected `WARN` lines.
