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

On Windows, `log_to_syslog` is ignored and the server logs a warning when it is set: logs go to the
console and to the rolling log files.

---

## Rolling log files

The server writes daily rolling log files **by default**, in addition to the console, so that the
logs can be read from a file instead of `journalctl` or `docker logs`. Files are named
`<name>.YYYY-MM-DD`, where `<name>` defaults to `kms`.

| Platform | Default directory                                        |
| -------- | ------------------------------------------------------- |
| Linux    | `/var/log/cosmian` (the `LogsDirectory` of the systemd service) |
| Windows  | `%LOCALAPPDATA%\Cosmian KMS Server`                     |
| macOS    | `~/Library/Logs/`                                       |

To disable file logging, set `rolling_log_dir` to an empty string (`--rolling-log-dir ""`,
`KMS_ROLLING_LOG_DIR=` or `rolling_log_dir = ""` in the `[logging]` section).
When a configuration file is used (`-c`, `COSMIAN_KMS_CONF` or the default `/etc/cosmian/kms.toml`),
command line arguments and environment variables are ignored: on a packaged install, set
`rolling_log_dir = ""` in the `[logging]` section.

The server keeps the newest 30 daily files and deletes older ones (at start-up, then every hour),
so file logging cannot fill the disk over time. Change the number with `rolling_log_max_files`
(`--rolling-log-max-files`, `KMS_ROLLING_LOG_MAX_FILES`); `0` keeps every file, in which case
remove or archive them yourself (for example with `logrotate`). Only files named
`<name>.YYYY-MM-DD` are ever deleted.

The log lines carry user identities, client addresses and object UIDs. When the server creates
the log directory itself (it does not exist yet), it is created with mode `0750` on Unix, so other
local users cannot read the log files whatever umask the logger applies to them. An existing
directory keeps its owner's permissions: under the packaged systemd unit, `LogsDirectory=cosmian`
and `UMask=0027` already give `0750` and `0640`. If you point `rolling_log_dir` at an existing
directory, make sure only the service account and your administrators can read it.

> **Warning (Windows):** The server does **not** expand Windows environment variables
> such as `%LOCALAPPDATA%` in configuration files. If you override `rolling_log_dir`
> in `kms.toml`, you must use the fully-expanded path, for example:
>
> ```toml
> rolling_log_dir = 'C:\Users\<username>\AppData\Local\Cosmian KMS Server'
> ```
>
> When `rolling_log_dir` is not set, the server writes to `%LOCALAPPDATA%\Cosmian KMS Server` of the
> account that runs it, for example `C:\Users\<username>\AppData\Local\Cosmian KMS Server`.
> A service running as LocalSystem therefore writes to
> `C:\Windows\System32\config\systemprofile\AppData\Local\Cosmian KMS Server`.
> `C:\ProgramData\Cosmian KMS Server` is used only when `LOCALAPPDATA` is not set.
> The Windows installer sets `rolling_log_dir` in `kms.toml`, so the installed service writes to
> `C:\Program Files\Cosmian KMS Server\logs`.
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

The newest rolling log files are part of the [support bundle](../troubleshooting/support_bundle.md) sent to Eviden support.
