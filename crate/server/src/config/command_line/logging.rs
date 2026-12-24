use std::path::PathBuf;

use clap::Args;
use clap_config_fallback::ConfigArgs;
use serde::{Deserialize, Serialize};

#[cfg(target_os = "linux")]
#[must_use]
pub fn get_default_rolling_log_dir() -> PathBuf {
    // Matches `LogsDirectory=cosmian` of the systemd unit, the only writable log location of the
    // hardened service.
    PathBuf::from("/var/log/cosmian")
}

/// `%LOCALAPPDATA%\Cosmian KMS Server` of the account running the server. For a service under
/// `LocalSystem` that is
/// `C:\Windows\System32\config\systemprofile\AppData\Local\Cosmian KMS Server`, so the installer
/// sets `rolling_log_dir` to `<install dir>\logs`. `C:\ProgramData\Cosmian KMS Server` only when
/// `LOCALAPPDATA` is unset.
#[cfg(target_os = "windows")]
#[must_use]
pub fn get_default_rolling_log_dir() -> PathBuf {
    windows_rolling_log_dir(std::env::var_os("LOCALAPPDATA"))
}

/// Pure helper of [`get_default_rolling_log_dir`], so tests need not mutate the environment.
#[cfg(target_os = "windows")]
fn windows_rolling_log_dir(localappdata: Option<std::ffi::OsString>) -> PathBuf {
    localappdata.map_or_else(
        || PathBuf::from(r"C:\ProgramData\Cosmian KMS Server"),
        |dir| PathBuf::from(dir).join("Cosmian KMS Server"),
    )
}

#[cfg(target_os = "macos")]
#[must_use]
pub fn get_default_rolling_log_dir() -> PathBuf {
    // Use ~/Library/Logs/ which is the standard per-user log directory on macOS
    // and is writable without root.
    std::env::var_os("HOME").map_or_else(
        || PathBuf::from("/tmp"),
        |home| PathBuf::from(home).join("Library/Logs"),
    )
}

/// File name prefix of the rolling log files when `rolling_log_name` is not set.
const DEFAULT_ROLLING_LOG_NAME: &str = "kms";

/// Daily files kept when `rolling_log_max_files` is not set (about one month).
const DEFAULT_ROLLING_LOG_MAX_FILES: u32 = 30;

/// Create the rolling log directory tree, `0750` on Unix: the log lines carry user identities,
/// client addresses and object UIDs, so other local users must not traverse it. An existing
/// directory (for instance the systemd `LogsDirectory`) keeps the mode its owner gave it.
/// # Errors
/// If the directory cannot be created.
pub fn create_rolling_log_dir(dir: &std::path::Path) -> std::io::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o750);
    }
    builder.create(dir)
}

impl LoggingConfig {
    /// Directory and file name prefix of the rolling log files, or `None` when file logging is
    /// disabled with an empty `rolling_log_dir`. File logging is on by default so that the logs
    /// can be read (and bundled by `/support/bundle`) without `journalctl`.
    #[must_use]
    pub fn rolling_log_target(&self) -> Option<(PathBuf, String)> {
        let dir = self
            .rolling_log_dir
            .clone()
            .unwrap_or_else(get_default_rolling_log_dir);
        if dir.as_os_str().is_empty() {
            return None;
        }
        let name = self
            .rolling_log_name
            .clone()
            .filter(|name| !name.is_empty())
            .unwrap_or_else(|| DEFAULT_ROLLING_LOG_NAME.to_owned());
        Some((dir, name))
    }

    /// Number of newest daily log files kept, or `None` to keep them all (`rolling_log_max_files = 0`).
    #[must_use]
    pub fn rolling_log_retention(&self) -> Option<usize> {
        match self
            .rolling_log_max_files
            .unwrap_or(DEFAULT_ROLLING_LOG_MAX_FILES)
        {
            0 => None,
            n => usize::try_from(n).ok(),
        }
    }
}

#[derive(Debug, Default, Args, ConfigArgs, Deserialize, Serialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct LoggingConfig {
    /// An alternative to setting the `RUST_LOG` environment variable.
    /// Setting this variable will override the `RUST_LOG` environment variable
    #[clap(long, env("KMS_RUST_LOG"), verbatim_doc_comment)]
    pub rust_log: Option<String>,

    /// The OTLP collector URL for gRPC
    /// (for instance, <http://localhost:4317>)
    /// If not set, the telemetry system will not be initialized.
    /// https:// is not supported by this build: use a local or sidecar collector.
    /// Plaintext http:// connections require --otlp-allow-insecure.
    #[clap(long, env("KMS_OTLP_URL"), verbatim_doc_comment)]
    pub otlp: Option<String>,

    /// Allow insecure (plaintext HTTP) OTLP connections.
    /// WARNING: Enabling this exposes telemetry data (including encryption
    /// operation metadata) over an unencrypted channel.
    /// Only use for development or when the collector is on localhost.
    #[clap(long, env("KMS_OTLP_ALLOW_INSECURE"), default_value = "false")]
    pub otlp_allow_insecure: bool,

    /// Do not log to stdout
    #[clap(long, env("KMS_LOG_QUIET"), default_value = "false")]
    pub quiet: bool,

    #[clap(long, env("KMS_LOG_TO_SYSLOG"), default_value = "false")]
    /// Log to syslog (ignored on Windows, but accepted so that the shared `kms.toml` template loads)
    pub log_to_syslog: bool,

    /// The directory for daily rolling logs: <rolling_log_name>.YYYY-MM-DD.
    /// File logging is enabled by default. An empty value (`--rolling-log-dir ""`) disables it.
    /// The server disables file logging with a warning when the directory is not writable.
    /// Defaults:
    ///   Linux: /var/log/cosmian
    ///   Windows: %LOCALAPPDATA%\Cosmian KMS Server
    ///   macOS: ~/Library/Logs/
    ///
    /// WARNING: Windows environment variables (e.g. %LOCALAPPDATA%) are NOT
    /// expanded in this option. Use the fully-resolved path.
    // clap's default `PathBuf` parser rejects an empty value, the documented way to disable it.
    #[clap(
        long,
        env("KMS_ROLLING_LOG_DIR"),
        value_parser = |value: &str| Ok::<_, std::convert::Infallible>(PathBuf::from(value)),
        verbatim_doc_comment
    )]
    pub rolling_log_dir: Option<PathBuf>,

    /// The name of the rolling log file: <rolling_log_name>.YYYY-MM-DD.
    /// Defaults to `kms` if not set.
    #[clap(long, env("KMS_ROLLING_LOG_NAME"), verbatim_doc_comment)]
    pub rolling_log_name: Option<String>,

    /// The number of daily rolling log files to keep; older ones are deleted at start-up and
    /// then hourly. Defaults to 30. `0` keeps every file (the disk usage is then unbounded).
    #[clap(long, env("KMS_ROLLING_LOG_MAX_FILES"), verbatim_doc_comment)]
    pub rolling_log_max_files: Option<u32>,

    /// Enable metering in addition to tracing when telemetry is enabled
    #[clap(long, env("KMS_ENABLE_METERING"), default_value = "false")]
    pub enable_metering: bool,

    /// The name of the environment (development, test, production, etc.)
    /// This will be added to the telemetry data if telemetry is enabled
    #[clap(
        long,
        env("KMS_ENVIRONMENT"),
        default_value = "development",
        verbatim_doc_comment
    )]
    pub environment: Option<String>,

    /// Enable ANSI colors in the logs to stdout
    #[clap(
        long,
        env("KMS_ANSI_COLORS"),
        default_value = "false",
        verbatim_doc_comment
    )]
    pub ansi_colors: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_logging_is_on_by_default() {
        let (dir, name) = LoggingConfig::default().rolling_log_target().unwrap();
        assert_eq!(dir, get_default_rolling_log_dir());
        assert_eq!(name, "kms");
    }

    #[test]
    fn explicit_values_win_and_empty_values_are_handled() {
        let custom = LoggingConfig {
            rolling_log_dir: Some(PathBuf::from("/data/logs")),
            rolling_log_name: Some("audit".to_owned()),
            ..LoggingConfig::default()
        };
        assert_eq!(
            custom.rolling_log_target(),
            Some((PathBuf::from("/data/logs"), "audit".to_owned()))
        );

        let empty_name = LoggingConfig {
            rolling_log_dir: Some(PathBuf::from("/data/logs")),
            rolling_log_name: Some(String::new()),
            ..LoggingConfig::default()
        };
        assert_eq!(empty_name.rolling_log_target().unwrap().1, "kms");

        let disabled = LoggingConfig {
            rolling_log_dir: Some(PathBuf::new()),
            ..LoggingConfig::default()
        };
        assert_eq!(disabled.rolling_log_target(), None);
    }

    /// The documented opt-outs, through the real argument parser and the real TOML loader.
    #[test]
    fn empty_rolling_log_dir_disables_file_logging_from_cli_and_toml() {
        use crate::config::ClapConfig;

        let from_cli = ClapConfig::load_from_args([
            "cosmian_kms",
            "--print-default-config",
            "--rolling-log-dir",
            "",
        ])
        .unwrap();
        assert_eq!(from_cli.logging.rolling_log_target(), None);

        let enabled =
            ClapConfig::load_from_args(["cosmian_kms", "--print-default-config"]).unwrap();
        assert!(enabled.logging.rolling_log_target().is_some());

        let dir = tempfile::tempdir().unwrap();
        let toml = dir.path().join("kms.toml");
        std::fs::write(&toml, "[logging]\nrolling_log_dir = \"\"\n").unwrap();
        let from_toml = ClapConfig::load_from_args([
            "cosmian_kms".to_owned(),
            "-c".to_owned(),
            toml.display().to_string(),
        ])
        .unwrap();
        assert_eq!(from_toml.logging.rolling_log_target(), None);
    }

    #[test]
    fn log_retention_defaults_to_thirty_and_zero_keeps_everything() {
        let retention = |max| {
            LoggingConfig {
                rolling_log_max_files: max,
                ..LoggingConfig::default()
            }
            .rolling_log_retention()
        };
        assert_eq!(retention(None), Some(30));
        assert_eq!(retention(Some(7)), Some(7));
        assert_eq!(retention(Some(0)), None);
    }

    #[cfg(unix)]
    #[test]
    fn rolling_log_dir_is_created_without_world_access() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("a/b");
        create_rolling_log_dir(&dir).unwrap();
        let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&dir) & 0o007, 0);
        assert_eq!(mode(dir.parent().unwrap()) & 0o007, 0);
        // idempotent on an existing directory
        create_rolling_log_dir(&dir).unwrap();
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn windows_default_log_dir_is_under_localappdata() {
        assert_eq!(
            windows_rolling_log_dir(Some(r"C:\Users\alice\AppData\Local".into())),
            PathBuf::from(r"C:\Users\alice\AppData\Local\Cosmian KMS Server")
        );
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn windows_default_log_dir_falls_back_to_programdata() {
        assert_eq!(
            windows_rolling_log_dir(None),
            PathBuf::from(r"C:\ProgramData\Cosmian KMS Server")
        );
    }
}
