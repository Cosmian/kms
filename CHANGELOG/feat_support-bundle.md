## Features

### Support

- New `GET /support/bundle` endpoint, `ckms server support-bundle [-o FILE]` command and Web UI page "Support Bundle" (Crypto Officers only): download a `.tar.gz` for Eviden support with a manifest, the server configuration, health, cluster and HSM status, and the newest rolling log files. Passwords, PINs, tokens, keys and connection credentials are removed; user names, e-mail addresses and IP addresses are replaced by pseudonyms derived from a per-bundle random salt. When file logging is disabled, the manifest says so and the service logs must be attached separately.
- New `cosmian_kms [-c kms.toml] --support-bundle` option: builds the same support bundle on the KMS host from its configuration and log files and writes `kms-support-bundle-<UTC timestamp>.tar.gz` in the current directory, then exits. No Crypto Officer or login is required (host access is the trust boundary); the database, HSMs and telemetry are never opened, so health and cluster status are marked "not collected". The manifest records how the bundle was generated (`generated_by`).

### Logging

- Rolling daily log files are now written by default (`kms.YYYY-MM-DD` in `/var/log/cosmian` on Linux, `%LOCALAPPDATA%\Cosmian KMS Server` on Windows, `~/Library/Logs` on macOS), so logs can be read from files instead of `journalctl`. **Upgrade action:** none for the packaged service; to keep the previous console-only behavior set `rolling_log_dir = ""` (or pass `--rolling-log-dir ""`, or set `KMS_ROLLING_LOG_DIR=`). The server does not delete old files: rotate them with `logrotate`. The default `rolling_log_name` is `kms`, as the code always used (the help text said `cosmian_kms`). The configuration wizard now offers file logging by default, and an empty directory means "disabled".

## Documentation

- New "Support bundle" page under a new "Troubleshooting & support" menu entry, covering every way to get the bundle (Web UI, `ckms`, `GET /support/bundle`, `cosmian_kms --support-bundle`). The documentation menu is reorganised: Configuration is split into Server configuration, Databases, Security, Web UI, Observability and Audit & SIEM; CLI & Web UI follows Troubleshooting & support; the KMIP operations are nested under "Operations".
