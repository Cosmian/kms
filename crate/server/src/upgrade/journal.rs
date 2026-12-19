//! Crash-safe record of an upgrade session, read back by `--rollback`.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use tokio::io::AsyncWriteExt as _;

use super::{
    backup::DbBackup,
    package::{Link, PackageFormat},
    service::UnitState,
};
use crate::result::KResult;

/// Progress of the upgrade. It is saved **before** the action it names, so a crash in the middle
/// of an action is rolled back conservatively.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(super) enum Phase {
    Prepared,
    Stopping,
    Installing,
    Starting,
    Completed,
    RolledBack,
}

/// Holds no database URL and no secret: both are re-read from the restored configuration file.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub(super) struct Journal {
    pub from: String,
    pub to: String,
    pub format: PackageFormat,
    pub package_name: String,
    pub link: Link,
    pub current_package: PathBuf,
    pub target_package: PathBuf,
    pub unit: UnitState,
    pub config_path: PathBuf,
    pub working_dir: PathBuf,
    pub db_backup: DbBackup,
    pub phase: Phase,
}

const FILE: &str = "state.json";

impl Journal {
    /// Atomically write `state.json` (mode 0600) in the session directory.
    pub(super) async fn save(&self, session: &Path) -> KResult<()> {
        let tmp = session.join("state.json.tmp");
        let mut file = tokio::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)
            .await?;
        file.write_all(&serde_json::to_vec_pretty(self)?).await?;
        file.sync_all().await?;
        tokio::fs::rename(&tmp, session.join(FILE)).await?;
        Ok(())
    }

    pub(super) async fn load(session: &Path) -> KResult<Self> {
        Ok(serde_json::from_slice(
            &tokio::fs::read(session.join(FILE)).await?,
        )?)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum RollbackStep {
    StopService,
    ReinstallCurrentPackage,
    RestoreFiles,
    RestoreDatabase,
    RestoreServiceState,
}

/// What undoes an upgrade interrupted or failed in `phase`. `Completed` and `RolledBack` are
/// refused by the callers before this is consulted.
pub(super) const fn rollback_steps(phase: Phase) -> &'static [RollbackStep] {
    use RollbackStep::{
        ReinstallCurrentPackage, RestoreDatabase, RestoreFiles, RestoreServiceState, StopService,
    };
    match phase {
        Phase::Prepared | Phase::Completed | Phase::RolledBack => &[],
        Phase::Stopping => &[RestoreServiceState],
        Phase::Installing => &[
            StopService,
            ReinstallCurrentPackage,
            RestoreFiles,
            RestoreServiceState,
        ],
        Phase::Starting => &[
            StopService,
            ReinstallCurrentPackage,
            RestoreFiles,
            RestoreDatabase,
            RestoreServiceState,
        ],
    }
}

#[cfg(test)]
#[expect(
    clippy::panic_in_result_fn,
    reason = "Result-returning tests assert with assert!/assert_eq!"
)]
mod tests {
    use super::{
        Journal, Phase,
        RollbackStep::{
            ReinstallCurrentPackage, RestoreDatabase, RestoreFiles, RestoreServiceState,
            StopService,
        },
        rollback_steps,
    };
    use crate::{
        result::KResult,
        upgrade::{
            backup::DbBackup,
            package::{Link, PackageFormat},
            service::UnitState,
        },
    };

    #[test]
    fn rollback_steps_table() {
        assert_eq!(rollback_steps(Phase::Prepared), []);
        assert_eq!(rollback_steps(Phase::Stopping), [RestoreServiceState]);
        assert_eq!(
            rollback_steps(Phase::Installing),
            [
                StopService,
                ReinstallCurrentPackage,
                RestoreFiles,
                RestoreServiceState
            ]
        );
        assert_eq!(
            rollback_steps(Phase::Starting),
            [
                StopService,
                ReinstallCurrentPackage,
                RestoreFiles,
                RestoreDatabase,
                RestoreServiceState
            ]
        );
        assert_eq!(rollback_steps(Phase::Completed), []);
        assert_eq!(rollback_steps(Phase::RolledBack), []);
    }

    #[tokio::test]
    async fn journal_round_trip() -> KResult<()> {
        let dir = tempfile::TempDir::new()?;
        let mut journal = Journal {
            from: "5.29.0".to_owned(),
            to: "5.30.0".to_owned(),
            format: PackageFormat::Deb,
            package_name: "cosmian-kms-server".to_owned(),
            link: Link::Static,
            current_package: "/b/current.deb".into(),
            target_package: "/b/target.deb".into(),
            unit: UnitState {
                enabled: true,
                active: false,
            },
            config_path: "/etc/cosmian/kms.toml".into(),
            working_dir: "/var/lib/cosmian".into(),
            db_backup: DbBackup::Sqlite {
                dir: "/var/lib/cosmian/sqlite-data".into(),
            },
            phase: Phase::Prepared,
        };
        journal.save(dir.path()).await?;
        journal.phase = Phase::Starting;
        journal.save(dir.path()).await?;
        let loaded = Journal::load(dir.path()).await?;
        assert_eq!(loaded.phase, Phase::Starting);
        assert_eq!(loaded.unit, journal.unit);
        assert!(matches!(loaded.db_backup, DbBackup::Sqlite { .. }));
        Ok(())
    }
}
