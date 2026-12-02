//! Preflight, upgrade and rollback sequencing.

use std::{
    ffi::OsString,
    fs::{File, TryLockError},
    os::unix::fs::OpenOptionsExt as _,
    path::{Path, PathBuf},
    time::Duration,
};

use clap::Parser;
use cosmian_kms_server_database::MainDbParams;

use super::{
    backup::{
        DbBackup, backup_db, plan_db_backup, restore_config_if_changed, restore_db, restore_files,
        snapshot_files,
    },
    cmd::{capture, command, on_path, require_tool, say},
    journal::{Journal, Phase, RollbackStep, rollback_steps},
    package::{
        BINARY, FEATURES, INDEX_URL, Installed, PackageFormat, check_package_file, client,
        detect_installed, download, install, latest_version, package_url, parse_exact_version,
        sig_path, verify_signature,
    },
    service::{
        ROLLBACK_HEALTH_TIMEOUT, UNIT, probe_base_url, systemctl, unit_property, unit_state,
        wait_healthy,
    },
};
use crate::{config::ClapConfig, error::KmsError, kms_bail, kms_error, result::KResult};

const DEFAULT_CONFIG: &str = "/etc/cosmian/kms.toml";

#[derive(Parser, Debug)]
#[command(
    name = "cosmian_kms upgrade",
    bin_name = "cosmian_kms upgrade",
    about = "Upgrade this Cosmian KMS server from package.cosmian.com, rolling back everything on failure"
)]
pub(super) struct UpgradeArgs {
    /// Target release X.Y.Z; default: the latest release on package.cosmian.com
    #[arg(long)]
    to: Option<String>,
    /// Server config file; default: `COSMIAN_KMS_CONF` of `cosmian_kms.service`, else /etc/cosmian/kms.toml
    #[arg(short = 'c', long)]
    config: Option<PathBuf>,
    /// Where backups and the journal of each upgrade are kept
    #[arg(long, default_value = "/var/backups/cosmian-kms")]
    backup_dir: PathBuf,
    /// Seconds to wait for the new version to answer /version and /health
    #[arg(long, default_value_t = 600)]
    health_timeout: u64,
    /// Do not back up / restore the database (the operator has an external backup). On a shared
    /// database, stop every node first, or other nodes' writes made during the upgrade are lost
    /// on restore.
    #[arg(long)]
    skip_db_backup: bool,
    /// Do not ask for confirmation
    #[arg(short = 'y', long)]
    yes: bool,
    /// Roll back an interrupted upgrade from its session directory
    #[arg(long, conflicts_with_all = ["to", "skip_db_backup", "yes"])]
    rollback: Option<PathBuf>,
}

/// Runtime facts re-read from the configuration file.
struct Runtime {
    db_params: MainDbParams,
    base_url: String,
}

fn load_runtime(config_path: &Path) -> KResult<Runtime> {
    let conf = ClapConfig::load_from_args([
        OsString::from("cosmian_kms"),
        OsString::from("-c"),
        config_path.as_os_str().to_owned(),
    ])?;
    let db_params = conf.db.init(&conf.workspace.init()?)?;
    let base_url = probe_base_url(
        &conf.http.hostname,
        conf.http.port,
        conf.tls.is_tls_enabled(),
    );
    Ok(Runtime {
        db_params,
        base_url,
    })
}

pub(super) async fn run(args: UpgradeArgs) -> KResult<()> {
    if let Some(session) = &args.rollback {
        return rollback_session(&std::path::absolute(session)?).await;
    }

    // ---- Preflight: nothing is changed yet ----
    if capture(&mut command("id", ["-u"]), "id").await?.trim() != "0" {
        kms_bail!("cosmian_kms upgrade must run as root");
    }
    if !Path::new("/run/systemd/system").exists()
        || capture(&mut command("systemctl", ["cat", UNIT]), "systemctl cat")
            .await
            .is_err()
    {
        kms_bail!("systemd unit {UNIT} not found");
    }
    require_tool("gpgv")?;
    require_tool("cp")?;
    if on_path("dpkg") {
        for tool in ["dpkg", "dpkg-deb", "dpkg-query"] {
            require_tool(tool)?;
        }
    } else {
        require_tool("rpm")?;
    }

    let installed = detect_installed().await?;
    if std::fs::canonicalize(std::env::current_exe()?)? != Path::new(BINARY) {
        kms_bail!("run the installed binary {BINARY}");
    }
    if installed.version != env!("CARGO_PKG_VERSION") {
        kms_bail!(
            "installed package version {} does not match this binary {}",
            installed.version,
            env!("CARGO_PKG_VERSION")
        );
    }

    // Operator-supplied relative paths mean the shell's cwd: resolve them before the chdir.
    let explicit_config = args
        .config
        .as_deref()
        .map(std::path::absolute)
        .transpose()?;
    let backup_dir = std::path::absolute(&args.backup_dir)?;

    // Relative DB paths resolve against the cwd exactly as in the service.
    let working_dir = match unit_property("WorkingDirectory").await?.as_str() {
        "" => PathBuf::from("/"),
        dir => PathBuf::from(dir),
    };
    std::env::set_current_dir(&working_dir)?;

    let config_path = match explicit_config {
        Some(path) => path,
        None => unit_property("Environment")
            .await?
            .split_whitespace()
            .find_map(|token| token.strip_prefix("COSMIAN_KMS_CONF="))
            .map_or_else(|| PathBuf::from(DEFAULT_CONFIG), PathBuf::from),
    };
    if !config_path.is_file() {
        kms_bail!(
            "upgrade requires the server configuration file {}",
            config_path.display()
        );
    }
    let config_path = std::path::absolute(config_path)?;
    let runtime = load_runtime(&config_path)?;
    let db_backup = plan_db_backup(&runtime.db_params, &backup_dir, args.skip_db_backup)?;

    let client = client()?;
    let to = if let Some(to) = &args.to {
        if parse_exact_version(to).is_none() {
            kms_bail!("invalid version {to}");
        }
        to.clone()
    } else {
        let index = client
            .get(INDEX_URL)
            .send()
            .await?
            .error_for_status()?
            .text()
            .await?;
        latest_version(&index)
            .ok_or_else(|| kms_error!("no release found on package.cosmian.com"))?
    };
    let (current, target) = (
        parse_exact_version(&installed.version),
        parse_exact_version(&to),
    );
    if target == current {
        return say(format!("Cosmian KMS is already at {to}"));
    }
    if target < current {
        kms_bail!("downgrade to {to} is not supported");
    }

    if !args.yes
        && !dialoguer::Confirm::new()
            .with_prompt(format!(
                "Upgrade Cosmian KMS {} -> {to} ({FEATURES}, {}, {})? {UNIT} will be stopped.",
                installed.version,
                installed.link.as_str(),
                installed.format.as_str()
            ))
            .default(false)
            .interact()
            .map_err(|e| kms_error!(e))?
    {
        return say("aborted");
    }

    // ---- Session: downloads and verification; a failure here changes nothing ----
    tokio::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&backup_dir)
        .await?;
    let _lock = lock_backup_dir(&backup_dir)?;

    let stamp = time::OffsetDateTime::now_utc()
        .format(&time::macros::format_description!(
            "[year][month][day]T[hour][minute][second]Z"
        ))
        .map_err(|e| kms_error!(e))?;
    let session = backup_dir.join(format!("{stamp}-{}-to-{to}", installed.version));
    let packages = session.join("packages");
    tokio::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&packages)
        .await?;
    let current_package =
        fetch_verified(&client, &installed, &installed.version, &packages).await?;
    let target_package = fetch_verified(&client, &installed, &to, &packages).await?;

    let mut journal = Journal {
        from: installed.version.clone(),
        to,
        format: installed.format,
        package_name: installed.name,
        link: installed.link,
        current_package,
        target_package,
        unit: unit_state().await?,
        config_path,
        working_dir,
        db_backup,
        phase: Phase::Prepared,
    };
    journal.save(&session).await?;
    say(format!(
        "Backup and journal: {0}. If this command is interrupted, run: cosmian_kms upgrade --rollback {0}",
        session.display()
    ))?;

    // ---- Upgrade, with full rollback on failure ----
    match execute(
        &mut journal,
        &session,
        &runtime,
        Duration::from_secs(args.health_timeout),
    )
    .await
    {
        Ok(()) => say(format!(
            "Cosmian KMS upgraded {} -> {}. Backup kept in {}.",
            journal.from,
            journal.to,
            session.display()
        )),
        Err(cause) => {
            let cause = message(&cause);
            rollback(&mut journal, &session, &cause).await?;
            kms_bail!(
                "upgrade to {} failed: {cause}; rolled back to {} (backup kept in {})",
                journal.to,
                journal.from,
                session.display()
            )
        }
    }
}

/// Download a package and its signature, verify the signature and the package identity.
async fn fetch_verified(
    client: &reqwest::Client,
    installed: &Installed,
    version: &str,
    packages: &Path,
) -> KResult<PathBuf> {
    let (url, file_name) = package_url(
        installed.format,
        version,
        installed.link,
        std::env::consts::ARCH,
    )?;
    let file = packages.join(file_name);
    let sig = sig_path(&file);
    download(client, &url, &file).await?;
    download(client, &format!("{url}.asc"), &sig).await?;
    verify_signature(&file, &sig, packages).await?;
    check_package_file(
        installed.format,
        &file,
        &installed.name,
        version,
        installed.link,
    )
    .await?;
    Ok(file)
}

/// Take the exclusive upgrade lock of `backup_dir`; it is released when the returned file drops.
fn lock_backup_dir(backup_dir: &Path) -> KResult<File> {
    let lock = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .mode(0o600)
        .open(backup_dir.join(".lock"))?;
    match lock.try_lock() {
        Ok(()) => Ok(lock),
        Err(TryLockError::WouldBlock) => kms_bail!("another cosmian_kms upgrade is running"),
        Err(TryLockError::Error(e)) => Err(e.into()),
    }
}

/// Record `phase` on disk, then in memory: a failed save must not make a rollback believe the
/// upgrade is further along than the journal says.
async fn set_phase(journal: &mut Journal, session: &Path, phase: Phase) -> KResult<()> {
    let mut next = journal.clone();
    next.phase = phase;
    next.save(session).await?;
    journal.phase = phase;
    Ok(())
}

async fn execute(
    journal: &mut Journal,
    session: &Path,
    runtime: &Runtime,
    health_timeout: Duration,
) -> KResult<()> {
    set_phase(journal, session, Phase::Stopping).await?;
    systemctl(&["stop", UNIT]).await?;
    snapshot_files(session, &journal.config_path).await?;
    backup_db(session, &journal.db_backup, &runtime.db_params).await?;

    set_phase(journal, session, Phase::Installing).await?;
    install(journal.format, &journal.target_package, false).await?;
    // dpkg --force-confold and the rpm scriptlets keep kms.toml; make sure of it.
    restore_config_if_changed(session, &journal.config_path).await?;
    systemctl(&["daemon-reload"]).await?;
    // Some pre-5.30 maintainer scripts disable the unit.
    if journal.unit.enabled {
        systemctl(&["enable", UNIT]).await?;
    }

    set_phase(journal, session, Phase::Starting).await?;
    systemctl(&["start", UNIT]).await?;
    wait_healthy(&runtime.base_url, &journal.to, health_timeout).await?;
    if !journal.unit.active {
        systemctl(&["stop", UNIT]).await?;
    }
    set_phase(journal, session, Phase::Completed).await
}

/// Roll back an interrupted upgrade from its session directory (`--rollback`).
async fn rollback_session(session: &Path) -> KResult<()> {
    let Some(backup_dir) = session.parent() else {
        kms_bail!("{} is not a session directory", session.display());
    };
    // Lock first: a still-running upgrade must finish (and save its phase) before it is judged.
    let _lock = lock_backup_dir(backup_dir)?;
    let mut journal = Journal::load(session).await?;
    match journal.phase {
        Phase::Completed => kms_bail!(
            "upgrade {}→{} completed; restoring its backup would discard writes made since — restore manually from {}",
            journal.from,
            journal.to,
            session.display()
        ),
        Phase::RolledBack => return say("already rolled back"),
        _ => {}
    }
    // /usr/sbin/cosmian_kms may already be the new binary: re-verify what will be reinstalled.
    let current = &journal.current_package;
    let packages = current
        .parent()
        .ok_or_else(|| kms_error!("invalid package path {}", current.display()))?;
    verify_signature(current, &sig_path(current), packages).await?;
    std::env::set_current_dir(&journal.working_dir)?;
    rollback(&mut journal, session, "interrupted upgrade").await?;
    say(format!("Rolled back to {}", journal.from))
}

async fn rollback(journal: &mut Journal, session: &Path, cause: &str) -> KResult<()> {
    for step in rollback_steps(journal.phase) {
        say(format!("Rolling back: {step:?}"))?;
        if let Err(e) = rollback_step(*step, journal, session).await {
            kms_bail!(
                "ROLLBACK FAILED at {step:?}: {} (upgrade error: {cause}). Manual recovery:\n{}",
                message(&e),
                manual_recovery(journal, session)
            );
        }
    }
    set_phase(journal, session, Phase::RolledBack).await
}

/// The message of an error without its `Unexpected server error:` prefix, so that wrapping
/// errors do not repeat it.
fn message(error: &KmsError) -> String {
    match error {
        KmsError::ServerError(message) => message.clone(),
        other => other.to_string(),
    }
}

/// Stop the unit; a failure is ignored only when the unit is already inactive.
async fn stop_service() -> KResult<()> {
    if let Err(e) = systemctl(&["stop", UNIT]).await
        && unit_state().await?.active
    {
        return Err(e);
    }
    Ok(())
}

async fn rollback_step(step: RollbackStep, journal: &Journal, session: &Path) -> KResult<()> {
    match step {
        RollbackStep::StopService => stop_service().await,
        RollbackStep::ReinstallCurrentPackage => {
            install(journal.format, &journal.current_package, true).await
        }
        RollbackStep::RestoreFiles => {
            // The reinstalled package's maintainer scripts may have started the unit.
            stop_service().await?;
            restore_files(session, &journal.config_path).await
        }
        RollbackStep::RestoreDatabase => {
            stop_service().await?;
            let runtime = load_runtime(&journal.config_path)?;
            let name = session
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            restore_db(session, &journal.db_backup, &runtime.db_params, &name).await
        }
        RollbackStep::RestoreServiceState => {
            systemctl(&["daemon-reload"]).await?;
            systemctl(&[
                if journal.unit.enabled {
                    "enable"
                } else {
                    "disable"
                },
                UNIT,
            ])
            .await?;
            if journal.unit.active {
                systemctl(&["start", UNIT]).await?;
                let runtime = load_runtime(&journal.config_path)?;
                wait_healthy(&runtime.base_url, &journal.from, ROLLBACK_HEALTH_TIMEOUT).await?;
            }
            Ok(())
        }
    }
}

/// Commands an operator can run by hand when the automatic rollback failed.
fn manual_recovery(journal: &Journal, session: &Path) -> String {
    let install = match journal.format {
        PackageFormat::Deb => "dpkg --force-confold --force-downgrade -i",
        PackageFormat::Rpm => "rpm -U --oldpackage",
    };
    let s = session.display();
    let db = match &journal.db_backup {
        DbBackup::Sqlite { dir } => {
            format!("rm -rf {0} && cp -aT {s}/db/sqlite {0}", dir.display())
        }
        DbBackup::Postgresql => format!(
            "drop the tables absent from {s}/db/postgresql.tables, then: pg_restore --clean --if-exists --single-transaction --dbname=<database URI> {s}/db/postgresql.dump"
        ),
        DbBackup::Mysql => format!(
            "drop the tables absent from {s}/db/mysql.tables, then: mysql <options> <database> < {s}/db/mysql.sql"
        ),
        DbBackup::Skipped => "(no database backup was taken)".to_owned(),
    };
    format!(
        "systemctl stop {UNIT}\n{install} {}\nrm -rf /etc/cosmian /usr/local/cosmian\ncp -aT {s}/files/etc-cosmian /etc/cosmian\ncp -aT {s}/files/usr-local-cosmian /usr/local/cosmian\n{db}\nsystemctl start {UNIT}",
        journal.current_package.display()
    )
}
