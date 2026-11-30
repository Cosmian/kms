use std::{fs, fs::OpenOptions, io::Write, path::PathBuf, sync::Once};

use cosmian_logger::reexport::tracing::Level;
use tracing_error::ErrorLayer;
use tracing_subscriber::{
    EnvFilter, Registry, fmt::format::FmtSpan, layer::SubscriberExt, util::SubscriberInitExt,
};

static TRACING_INIT: Once = Once::new();

pub(crate) fn initialize_logging(log_name: &str, level: Option<Level>, log_home: Option<String>) {
    TRACING_INIT.call_once(|| {
        init(log_name, level, log_home).unwrap_or_else(|e| {
            drop(writeln!(
                std::io::stderr(),
                "Failed to initialize logging: {e}"
            ));
        });
    });
}

#[cfg(not(target_os = "linux"))]
fn init(
    log_name: &str,
    level: Option<Level>,
    log_home: Option<String>,
) -> Result<(), Box<dyn std::error::Error>> {
    let log_home = match log_home {
        None => {
            let log_home = std::env::home_dir().ok_or("No home directory HomeDirError")?;
            log_home.join(".cosmian")
        }
        Some(log_home) => PathBuf::from(log_home),
    };
    log_to_file(log_name, level.unwrap_or(Level::INFO), &log_home)
}

#[cfg(target_os = "linux")]
/// For Linux, log to `$COSMIAN_PKCS11_LOGGING_FOLDER` if set,
/// otherwise fall back to `~/.cosmian/` (user-writable, no root required).
fn init(
    log_name: &str,
    level: Option<Level>,
    log_home: Option<String>,
) -> Result<(), Box<dyn std::error::Error>> {
    let level = level.unwrap_or(Level::INFO);
    let log_folder = match std::env::var("COSMIAN_PKCS11_LOGGING_FOLDER") {
        Ok(folder) => PathBuf::from(folder),
        Err(_) => {
            if let Some(path) = log_home {
                PathBuf::from(path)
            } else {
                let home = std::env::home_dir().ok_or("No home directory HomeDirError")?;
                home.join(".cosmian")
            }
        }
    };

    // stderr, never stdout: hosts such as gnupg-pkcs11-scd and ssh-pkcs11-helper speak a protocol on
    // stdout and treat any extra line as an invalid response.
    drop(writeln!(
        std::io::stderr(),
        "cosmian-pkcs11 module logging at {level} level to file {}/{log_name}.log",
        log_folder.display()
    ));
    log_to_file(log_name, level, &log_folder)
}

fn log_to_file(
    log_name: &str,
    level: Level,
    log_home: &PathBuf,
) -> Result<(), Box<dyn std::error::Error>> {
    // Use `create_dir_all` to create the directory and all its parent directories
    // if they do not exist.
    let log_home = PathBuf::from(log_home);
    if !log_home.exists() {
        fs::create_dir_all(&log_home)?;
    }

    let log_path = log_home.join(format!("{log_name}.log"));
    // Open the file in append mode, or create it if it doesn't exist.
    let file = OpenOptions::new()
        .append(true)
        .create(true)
        .open(log_path)?;
    let env_filter = EnvFilter::new(
        format!("info,cosmian_pkcs11={level},cosmian_pkcs11_module={level}").as_str(),
    );
    Registry::default()
        .with(
            tracing_subscriber::fmt::layer()
                .with_writer(std::sync::Mutex::new(file))
                .with_span_events(FmtSpan::ENTER),
        )
        .with(env_filter)
        .with(ErrorLayer::default())
        .try_init()?;
    Ok(())
}
