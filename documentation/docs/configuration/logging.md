# Log output

The Eviden KMS server outputs logs to the console by default at `INFO` level.

![Log level settings and the three log outputs of the KMS server](diagrams/logging_overview.svg)

> **For OTLP metrics & traces**: see [Metrics & Traces (OTLP)](./otlp-telemetry.md).
> **For the monitoring stack** (Grafana, VictoriaMetrics, OTel Collector): see [Monitoring stack setup](./monitoring-setup.md).
> **For audit logging** (compliance, SIEM): see [Audit logging](./audit-logs.md).
> **For every log call-site across all components**: see [Log call-site reference](./log-reference.md).

---

## Adjusting the log level

The log level can be adjusted by setting either:

- the `RUST_LOG` environment variable,
- the `rust_log` setting in the TOML configuration file in the `[logging]` section,
- the `--rust-log` command line argument.

Available levels: `trace`, `debug`, `info`, `warn`, `error`. The default is `info`.

Example:

```bash
RUST_LOG=info,cosmian=info,cosmian_kms_server=info,actix_web=info,mysql=info
```

The first `info` sets the default log level for all crates. Individual crates can be overridden:

- To get detailed logs of user requests, set `cosmian_kms_server` to `debug`:

```bash
RUST_LOG=info,cosmian=info,cosmian_kms_server=debug,actix_web=info,mysql=info
```

- To debug HTTP issues, set `actix_web` to `debug`:

```bash
RUST_LOG=info,cosmian=info,cosmian_kms_server=info,actix_web=debug,mysql=info
```

> **⚠️ WARNING:** Setting the log level to `debug` or `trace` may leak sensitive information
> in the logs.

---

## Console and syslog logging

Logging to the console is enabled by default. It can be disabled via:

- the `quiet` parameter in the TOML configuration file in the `[logging]` section,
- the `--quiet` command line argument,
- the `KMS_LOG_QUIET` environment variable set to `true`.

On Linux, logs can be redirected to syslog instead of stdout by setting:

- the `log_to_syslog` parameter in the TOML configuration file in the `[logging]` section,
- the `--log-to-syslog` command line argument,
- the `KMS_LOG_TO_SYSLOG` environment variable set to `true`.

---

## Rolling log files

The server writes daily rolling log files **by default**, in addition to the console, so that the
logs can be read from a file instead of `journalctl` or `docker logs`. Files are named
`<name>.YYYY-MM-DD`, where `<name>` defaults to `kms`.

| Platform | Default directory                                        |
| -------- | ------------------------------------------------------- |
| Linux    | `/var/log/cosmian` (the `LogsDirectory` of the systemd service) |
| Windows  | `%LOCALAPPDATA%\\Cosmian KMS Server`                    |
| macOS    | `~/Library/Logs/`                                       |

To disable file logging, set `rolling_log_dir` to an empty string (`--rolling-log-dir ""`,
`KMS_ROLLING_LOG_DIR=` or `rolling_log_dir = ""` in the `[logging]` section).
When a configuration file is used (`-c`, `COSMIAN_KMS_CONF` or the default `/etc/cosmian/kms.toml`),
command line arguments and environment variables are ignored: on a packaged install, set
`rolling_log_dir = ""` in the `[logging]` section.

The server does not rotate away old files: remove or archive them with your usual log
management (for example `logrotate`).

> **Warning (Windows):** The server does **not** expand Windows environment variables
> such as `%LOCALAPPDATA%` in configuration files. If you override `rolling_log_dir`
> in `kms.toml`, you must use the fully-expanded path, for example:
>
> ```toml
> rolling_log_dir = "C:\\\\Users\\\\<username>\\\\AppData\\\\Local\\\\Cosmian KMS Server"
> ```
>
> When `rolling_log_dir` is not set, the server resolves the `LOCALAPPDATA`
> environment variable at runtime and defaults to
> `C:\\Users\\<username>\\AppData\\Local\\Cosmian KMS Server`.
> When running as a Windows service under LocalSystem, the variable may not be set;
> the server then falls back to `C:\\ProgramData\\Cosmian KMS Server`.
> The Windows installer sets `rolling_log_dir` in `kms.toml`, so the installed service writes to
> `C:\\Program Files\\Cosmian KMS Server\\logs`.
>
> **Note (macOS):** The server defaults to `~/Library/Logs/` which is the standard
> per-user log directory on macOS and is writable without root. If you run the server
> as a LaunchDaemon (root), you may override this with
> `--rolling-log-dir /Library/Logs/`.
>
> **Graceful fallback:** If the configured rolling log directory does not exist and cannot
> be created, or is not writable by the current process, the server disables file logging
> with a warning message on stderr and continues operating normally. This prevents the
> server from panicking due to inaccessible log paths.

The directory and file name can be overridden via:

- the `rolling_log_dir` / `rolling_log_name` entries in the TOML configuration
  file (`[logging]` section),
- the `--rolling-log-dir` / `--rolling-log-name` command line arguments,
- the `KMS_ROLLING_LOG_DIR` / `KMS_ROLLING_LOG_NAME` environment variables.

## Support bundle

To help Eviden support diagnose a problem, an active Crypto Officer can download a single
`.tar.gz` archive from the server. It contains a manifest (version, FIPS mode, OpenSSL version,
operating system), the server configuration, the health, cluster and HSM status, and the three
newest rolling log files (the last 16 MiB of each). The audit log, the database content and key
material are never included.

Passwords, PINs, tokens, keys and connection credentials are removed. User names, e-mail
addresses and IP addresses are replaced by pseudonyms derived from a random salt that is
discarded once the bundle is built, so the same value has the same pseudonym within one bundle
only.

Download it with any of:

- the **Support Bundle** page of the Web UI,
- `ckms server support-bundle --output kms-support-bundle.tar.gz`,
- `GET /support/bundle`.
- `cosmian_kms [-c kms.toml] --support-bundle` on the KMS host: writes
  `kms-support-bundle-<UTC timestamp>.tar.gz` in the current directory. It needs read access to
  the configuration and log files (no Crypto Officer, no login), starts no server and opens
  neither the database nor the HSMs, so the health and cluster entries only say "not collected":
  use one of the other methods for live status.

Log files are only included when [rolling log files](#rolling-log-files) are enabled (the
default). When file logging is disabled, the manifest says so: attach the service logs (`journalctl`,
`docker logs`) to the support request separately. Redaction is heuristic: review the archive
before sending it.
