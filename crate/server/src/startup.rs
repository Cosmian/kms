//! Start-up steps shared by the console entry point (`main.rs`) and the Windows SCM service
//! (`windows_service.rs`), so both validate, log and load the OpenSSL providers identically.

use std::path::PathBuf;

use cosmian_logger::{TelemetryConfig, TracingConfig, info, tracing_init, warn};

use crate::{
    config::{ClapConfig, LoggingConfig, OpenTelemetryConfig, secret_flags_on_command_line},
    core::KMS,
    openssl_providers::{cpu_features_info, safe_openssl_version_info},
    result::{KResult, KResultHelper},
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
        // Attempt to create the directory hierarchy.
        if let Err(e) = std::fs::create_dir_all(&dir) {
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
        log_to_file,
        with_ansi_colors: clap_config.logging.ansi_colors,
    });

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
