//! `cosmian_kms upgrade`: replace the installed Cosmian KMS deb/rpm package by a newer signed
//! release from `https://package.cosmian.com/kms/`, rolling back everything on failure.
//!
//! The installed, running binary drives both the upgrade and the rollback: it is the known-good
//! build, so a broken release cannot block its own rollback. It never writes package-owned files
//! itself: the GPG-verified package is installed with `dpkg`/`rpm`, and rollback reinstalls the
//! signed package of the current version before restoring byte-exact snapshots of
//! `/etc/cosmian`, `/usr/local/cosmian` and the database.

#[cfg(unix)]
mod backup;
#[cfg(unix)]
mod cmd;
#[cfg(unix)]
mod journal;
#[cfg(unix)]
mod orchestrator;
#[cfg(unix)]
mod package;
#[cfg(unix)]
mod service;

use crate::result::KResult;

/// Entry point of `cosmian_kms upgrade [OPTIONS]`.
///
/// # Errors
/// Fails when preflight checks fail, or when the upgrade fails (in which case everything has
/// been rolled back, unless the error says otherwise).
#[cfg(unix)]
pub async fn run_upgrade() -> KResult<()> {
    use clap::Parser as _;

    // TLS to package.cosmian.com goes through OpenSSL, including the FIPS provider.
    crate::openssl_providers::init_openssl_providers()?;
    orchestrator::run(orchestrator::UpgradeArgs::parse_from(
        std::env::args().skip(1),
    ))
    .await
}

/// Entry point of `cosmian_kms upgrade`: unsupported on this platform.
///
/// # Errors
/// Always fails.
#[cfg(not(unix))]
#[cfg_attr(
    not(test),
    expect(
        clippy::unused_async,
        reason = "same signature as the unix implementation"
    )
)]
pub async fn run_upgrade() -> KResult<()> {
    use crate::kms_bail;

    kms_bail!(
        "`cosmian_kms upgrade` supports only Linux deb/rpm installations managed by systemd. On \
         Windows, run the new installer over the existing installation: it keeps kms.toml, data \
         and logs (see \
         https://docs.cosmian.com/key_management_system/installation/installation_getting_started.html)"
    )
}

#[cfg(all(test, not(unix)))]
mod tests {
    use super::run_upgrade;

    #[tokio::test]
    async fn upgrade_is_refused_with_a_pointer_to_the_installer() {
        let err = run_upgrade().await.unwrap_err();
        assert!(
            err.to_string().contains("run the new installer"),
            "unexpected message: {err}"
        );
    }
}
