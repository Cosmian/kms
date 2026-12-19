//! Start-up steps shared by the console entry point (`main.rs`) and the Windows SCM service
//! (`windows_service.rs`), so both validate, log and load the OpenSSL providers identically.

use std::{
    path::{Path, PathBuf},
    time::Duration,
};

use cosmian_logger::{TelemetryConfig, TracingConfig, info, tracing_init, warn};

use crate::{
    config::{
        ClapConfig, LoggingConfig, OpenTelemetryConfig, create_rolling_log_dir,
        secret_flags_on_command_line,
    },
    core::KMS,
    openssl_providers::{cpu_features_info, safe_openssl_version_info},
    result::{KResult, KResultHelper},
    routes::support_bundle::is_rolling_log_date,
};

/// Default `RUST_LOG` filter when neither the configuration nor the environment sets one.
const DEFAULT_RUST_LOG: &str = "info,cosmian=info,cosmian_kms_server=info,actix_web=info";

/// Get the appropriate `rust_log` value, preferring config over environment
fn effective_rust_log(config_rust_log: Option<String>, info_only: bool) -> Option<String> {
    if info_only {
        Some("info".to_owned())
    } else {
        config_rust_log.or_else(|| {
            // Only fall back to environment or default if not in config
            std::env::var("RUST_LOG")
                .ok()
                .or_else(|| Some(DEFAULT_RUST_LOG.to_owned()))
        })
    }
}

/// Pre-validate the rolling log directory.
///
/// `tracing-appender` panics if the directory is not writable: gracefully disable file logging
/// (returns `None`) when the configured path cannot be used.
fn writable_rolling_log_target(logging: &LoggingConfig) -> Option<(PathBuf, String)> {
    logging.rolling_log_target().and_then(|(dir, name)| {
        // Attempt to create the directory hierarchy (0750 on Unix).
        if let Err(e) = create_rolling_log_dir(&dir) {
            eprintln!(
                "WARNING: Cannot create rolling log directory '{}': {e}. \
                     File logging disabled. Use --rolling-log-dir or KMS_ROLLING_LOG_DIR \
                     to specify an alternative writable path.",
                dir.display()
            );
            return None;
        }
        // Verify write access by creating and removing a temporary probe file.
        let probe = dir.join(".cosmian_kms_write_probe");
        match std::fs::File::create(&probe) {
            Ok(file) => {
                drop(file);
                std::fs::remove_file(&probe).ok();
            }
            Err(e) => {
                eprintln!(
                    "WARNING: Rolling log directory '{}' is not writable: {e}. \
                         File logging disabled. Use --rolling-log-dir or KMS_ROLLING_LOG_DIR \
                         to specify an alternative writable path.",
                    dir.display()
                );
                return None;
            }
        }
        Some((dir, name))
    })
}

/// Delete all but the `keep` newest `<name>.YYYY-MM-DD` files of `dir` and return how many were
/// deleted. Symlinks and files that do not follow the daily naming are left alone.
fn prune_rolling_logs(dir: &Path, name: &str, keep: usize) -> std::io::Result<usize> {
    let prefix = format!("{name}.");
    let mut files = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        // `DirEntry::metadata` does not follow symlinks.
        if let Some(file_name) = entry.file_name().to_str()
            && file_name
                .strip_prefix(&prefix)
                .is_some_and(is_rolling_log_date)
            && entry.metadata().is_ok_and(|m| m.is_file())
        {
            files.push(file_name.to_owned());
        }
    }
    // The date suffix sorts lexicographically: newest first.
    files.sort_unstable_by(|a, b| b.cmp(a));
    let mut removed = 0;
    for old in files.iter().skip(keep) {
        match std::fs::remove_file(dir.join(old)) {
            Ok(()) => removed += 1,
            Err(e) => warn!("cannot delete the old log file {old}: {e}"),
        }
    }
    Ok(removed)
}

/// Prune now, then every hour, forever.
fn retention_loop(dir: &Path, name: &str, keep: usize) -> ! {
    loop {
        match prune_rolling_logs(dir, name, keep) {
            Ok(0) => {}
            Ok(n) => info!("deleted {n} rolling log file(s) older than the newest {keep}"),
            Err(e) => warn!(
                "cannot prune the rolling log files in {}: {e}",
                dir.display()
            ),
        }
        std::thread::sleep(Duration::from_secs(3600));
    }
}

/// Bound the disk usage of the rolling log files for as long as the server runs (the logger
/// writes one new file per day and never deletes any).
fn spawn_log_retention(dir: PathBuf, name: String, keep: usize) {
    let spawned = std::thread::Builder::new()
        .name("log-retention".to_owned())
        .spawn(move || retention_loop(&dir, &name, keep));
    if let Err(e) = spawned {
        warn!("rolling log retention is not running: {e}");
    }
}

/// `log_to_syslog` has no effect on Windows: say so instead of silently ignoring it.
#[cfg(windows)]
fn warn_ignored_syslog(logging: &LoggingConfig) {
    if logging.log_to_syslog {
        warn!("log_to_syslog is ignored on Windows: logs go to stdout and the rolling log files");
    }
}

#[cfg(not(windows))]
const fn warn_ignored_syslog(_logging: &LoggingConfig) {}

/// Validate the telemetry settings, initialise tracing, check OpenSSL and load its providers.
///
/// The returned guards must live until the server stops: dropping them stops the log writers.
pub fn init_logging_and_crypto(clap_config: &ClapConfig) -> KResult<cosmian_logger::LoggingGuards> {
    // Reject plaintext OTLP endpoints unless explicitly allowed
    if let Some(url) = &clap_config.logging.otlp {
        let otel_config = Some(OpenTelemetryConfig {
            otlp_url: Some(url.clone()),
            otlp_allow_insecure: clap_config.logging.otlp_allow_insecure,
            enable_metering: clap_config.logging.enable_metering,
            environment: clap_config.logging.environment.clone(),
        });
        KMS::validate_otlp_url(url, &otel_config)?;
    }

    let log_to_file = writable_rolling_log_target(&clap_config.logging);
    let log_retention = clap_config.logging.rolling_log_retention();

    // Initialize the tracing system
    let guards = tracing_init(&TracingConfig {
        service_name: "cosmian_kms".to_owned(),
        otlp: clap_config
            .logging
            .otlp
            .as_ref()
            .map(|url| TelemetryConfig {
                version: option_env!("CARGO_PKG_VERSION").map(String::from),
                environment: clap_config.logging.environment.clone(),
                otlp_url: url.to_owned(),
                enable_metering: clap_config.logging.enable_metering,
            }),
        no_log_to_stdout: clap_config.logging.quiet,
        #[cfg(not(target_os = "windows"))]
        log_to_syslog: clap_config.logging.log_to_syslog,
        // Use safe rust_log configuration without environment variable setting
        rust_log: effective_rust_log(clap_config.logging.rust_log.clone(), clap_config.info),
        log_to_file: log_to_file.clone(),
        with_ansi_colors: clap_config.logging.ansi_colors,
    });

    if let (Some((dir, name)), Some(keep)) = (log_to_file, log_retention) {
        spawn_log_retention(dir, name, keep);
    }

    let (ossl_version, ossl_dir, ossl_number) = safe_openssl_version_info();
    if ossl_number == 0 {
        tracing::error!(
            "OpenSSL does not appear to be available (version number is 0). \
             Please verify that OpenSSL is correctly installed and accessible."
        );
        return Err(crate::error::KmsError::ServerError(
            "OpenSSL is not available – cannot start the KMS server".to_owned(),
        ));
    }
    info!(
        "Starting Cosmian KMS server version {}",
        env!("CARGO_PKG_VERSION")
    );
    info!("OpenSSL version: {ossl_version}, in {ossl_dir}, number: {ossl_number:x}");
    info!("{}", cpu_features_info());

    // Secrets given as flags are visible in the process list: the flag names are logged, never
    // their values.
    for flag in secret_flags_on_command_line(std::env::args_os()) {
        warn!(
            "secret passed on the command line via {flag}: it is visible in the process list; \
             use the KMS_* environment variable or the config file"
        );
    }

    warn_ignored_syslog(&clap_config.logging);

    // For an explanation of OpenSSL providers,
    //  https://docs.openssl.org/3.1/man7/crypto/#openssl-providers

    // Load the appropriate OpenSSL provider based on FIPS mode and OpenSSL version
    crate::openssl_providers::init_openssl_providers()
        .context("unable to load the required OpenSSL provider")?;

    info!("Command line / file config: {clap_config:#?}");

    Ok(guards)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prune_keeps_the_newest_daily_files_and_foreign_files() {
        let dir = tempfile::tempdir().unwrap();
        let names = [
            "kms.2026-01-01",
            "kms.2026-01-02",
            "kms.2026-01-03",
            "kms.2026-01-04",
            "kms.notes",
            "other.2026-01-01",
        ];
        for n in names {
            std::fs::write(dir.path().join(n), n).unwrap();
        }
        assert_eq!(prune_rolling_logs(dir.path(), "kms", 2).unwrap(), 2);
        let mut left: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.map(|e| e.file_name().to_string_lossy().into_owned()))
            .collect::<Result<_, _>>()
            .unwrap();
        left.sort();
        assert_eq!(
            left,
            [
                "kms.2026-01-03",
                "kms.2026-01-04",
                "kms.notes",
                "other.2026-01-01"
            ]
        );
    }
}
