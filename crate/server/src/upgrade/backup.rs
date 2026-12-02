//! Byte-exact snapshots of the installed trees and the database, and their restoration.
//!
//! The service is stopped before any snapshot is taken. Restoring the database brings back the
//! exact original state: tables created by the new version are dropped, so they cannot survive
//! and be reused by a later retry.

use std::{
    path::{Path, PathBuf},
    process::Stdio,
};

use cosmian_kms_server_database::MainDbParams;
use percent_encoding::percent_decode_str;
use serde::{Deserialize, Serialize};
use tokio::process::Command;
use url::Url;
use zeroize::Zeroizing;

use super::cmd::{capture, command, on_path, run, say};
use crate::{kms_bail, kms_error, result::KResult};

const ETC: &str = "/etc/cosmian";
const USR: &str = "/usr/local/cosmian";
/// Live tree and its name under `<session>/files/`.
const TREES: [(&str, &str); 2] = [(ETC, "etc-cosmian"), (USR, "usr-local-cosmian")];

const PG_TABLES_SQL: &str =
    "SELECT tablename FROM pg_tables WHERE schemaname = current_schema() ORDER BY 1";
const MYSQL_TABLES_SQL: &str =
    "SELECT table_name FROM information_schema.tables WHERE table_schema = DATABASE() ORDER BY 1";
const PG_URL_UNSUPPORTED: &str = "multi-host or non-URL PostgreSQL connection strings are not supported by the automatic backup: back up the database yourself and pass --skip-db-backup";
const NO_BACKUP_WARNING: &str = "WARNING: no database backup; rollback relies on the previous version reading the migrated database";

/// How the database is backed up. Holds no URL and no secret: they are re-read from the
/// configuration file.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub(super) enum DbBackup {
    Sqlite { dir: PathBuf },
    Postgresql,
    Mysql,
    Skipped,
}

/// `cp -aT`: keeps owners, modes and xattrs (GNU cp; Linux only).
async fn copy_tree(src: &Path, dst: &Path) -> KResult<()> {
    if let Some(parent) = dst.parent() {
        tokio::fs::create_dir_all(parent).await?;
    }
    run(
        command("cp", ["-aT"]).arg(src).arg(dst),
        &format!("cp {} -> {}", src.display(), dst.display()),
    )
    .await
}

/// Where the snapshot of the configuration file lives in the session.
fn config_snapshot(session: &Path, config_path: &Path) -> PathBuf {
    config_path.strip_prefix(ETC).map_or_else(
        |_| session.join("files/config.toml"),
        |rel| session.join("files/etc-cosmian").join(rel),
    )
}

/// Snapshot `/etc/cosmian`, `/usr/local/cosmian` and, when it lives elsewhere, the config file.
pub(super) async fn snapshot_files(session: &Path, config_path: &Path) -> KResult<()> {
    for (live, name) in TREES {
        if Path::new(live).exists() {
            copy_tree(Path::new(live), &session.join("files").join(name)).await?;
        }
    }
    if !config_path.starts_with(ETC) {
        copy_tree(config_path, &config_snapshot(session, config_path)).await?;
    }
    Ok(())
}

/// Replace the live trees by their snapshots; a tree without snapshot did not exist and is left
/// removed.
pub(super) async fn restore_files(session: &Path, config_path: &Path) -> KResult<()> {
    for (live, name) in TREES {
        match tokio::fs::remove_dir_all(live).await {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
        let snapshot = session.join("files").join(name);
        if snapshot.exists() {
            copy_tree(&snapshot, Path::new(live)).await?;
        }
    }
    if !config_path.starts_with(ETC) {
        copy_tree(&config_snapshot(session, config_path), config_path).await?;
    }
    Ok(())
}

/// Put the snapshot of the config file back when the installation changed it.
pub(super) async fn restore_config_if_changed(session: &Path, config_path: &Path) -> KResult<()> {
    let snapshot = config_snapshot(session, config_path);
    if tokio::fs::read(&snapshot).await? != tokio::fs::read(config_path).await? {
        copy_tree(&snapshot, config_path).await?;
    }
    Ok(())
}

fn require_db_tool(tool: &str) -> KResult<()> {
    if !on_path(tool) {
        kms_bail!(
            "{tool} not found on PATH: install it, or back up the database yourself and pass --skip-db-backup"
        );
    }
    Ok(())
}

/// Preflight: decide how to back up the database, and check it is possible, before any change.
pub(super) fn plan_db_backup(
    params: &MainDbParams,
    backup_dir: &Path,
    skip: bool,
) -> KResult<DbBackup> {
    if skip {
        return Ok(DbBackup::Skipped);
    }
    match params {
        MainDbParams::Sqlite(dir, _) => {
            let dir = std::path::absolute(dir)?;
            if backup_dir.starts_with(&dir) || dir.starts_with(backup_dir) {
                kms_bail!(
                    "the backup directory {} and the SQLite directory {} must not contain each other",
                    backup_dir.display(),
                    dir.display()
                );
            }
            Ok(DbBackup::Sqlite { dir })
        }
        MainDbParams::Postgres(url, _) => {
            for tool in ["pg_dump", "pg_restore", "psql"] {
                require_db_tool(tool)?;
            }
            pg_conn(url)?;
            Ok(DbBackup::Postgresql)
        }
        MainDbParams::Mysql(url, _) => {
            for tool in ["mysqldump", "mysql"] {
                require_db_tool(tool)?;
            }
            mysql_args(url)?;
            Ok(DbBackup::Mysql)
        }
        #[cfg(feature = "non-fips")]
        MainDbParams::RedisFindex(..) => kms_bail!(
            "Redis-findex backups are not automated: back up Redis (e.g. BGSAVE and copy dump.rdb), then rerun with --skip-db-backup"
        ),
    }
}

fn decode(raw: &str) -> KResult<String> {
    Ok(percent_decode_str(raw)
        .decode_utf8()
        .map_err(|e| kms_error!("invalid percent-encoding in database URL: {e}"))?
        .into_owned())
}

/// libpq URI (without password) and password of a PostgreSQL URL as sqlx reads it. The password
/// is passed to the tools in `PGPASSWORD`, never in argv.
fn pg_conn(url: &str) -> KResult<(String, Option<Zeroizing<String>>)> {
    let Ok(mut url) = Url::parse(url) else {
        kms_bail!("{PG_URL_UNSUPPORTED}");
    };
    let mut password = url.password().map(decode).transpose()?.map(Zeroizing::new);
    // Key names come from sqlx-postgres 0.9.1 options/parse.rs.
    let mut pairs = Vec::new();
    for (key, value) in url.query_pairs() {
        let key = match key.as_ref() {
            "password" => {
                password = Some(Zeroizing::new(value.into_owned()));
                continue;
            }
            "statement-cache-capacity" => continue,
            "ssl-mode" => "sslmode",
            "ssl-root-cert" | "ssl-ca" => "sslrootcert",
            "ssl-cert" => "sslcert",
            "ssl-key" => "sslkey",
            other => other,
        };
        pairs.push((key.to_owned(), value.into_owned()));
    }
    url.set_password(None)
        .map_err(|()| kms_error!("{PG_URL_UNSUPPORTED}"))?;
    url.set_query(None);
    if !pairs.is_empty() {
        url.query_pairs_mut().extend_pairs(&pairs);
    }
    Ok((url.to_string(), password))
}

/// `mysql`/`mysqldump` options, database name and password of a MySQL URL as sqlx reads it.
/// The password is passed in `MYSQL_PWD`, never in argv.
fn mysql_args(url: &Url) -> KResult<(Vec<String>, String, Option<Zeroizing<String>>)> {
    let db = url.path().trim_start_matches('/').to_owned();
    if db.is_empty() {
        kms_bail!("the MySQL URL has no database name");
    }
    let mut args = vec![
        format!(
            "--host={}",
            url.host_str()
                .map_or("localhost", |h| h.trim_matches(['[', ']']))
        ),
        format!("--port={}", url.port().unwrap_or(3306)),
    ];
    let user = decode(url.username())?;
    if !user.is_empty() {
        args.push(format!("--user={user}"));
    }
    // Key names come from sqlx-mysql 0.9.1.
    for (key, value) in url.query_pairs() {
        let flag = match key.as_ref() {
            "sslmode" | "ssl-mode" => "ssl-mode",
            "sslca" | "ssl-ca" => "ssl-ca",
            "sslcert" | "ssl-cert" => "ssl-cert",
            "sslkey" | "ssl-key" => "ssl-key",
            "charset" => "default-character-set",
            "socket" => "socket",
            "collation"
            | "statement-cache-capacity"
            | "timezone"
            | "time-zone"
            | "tls-sni-servername" => continue,
            other => kms_bail!(
                "unsupported MySQL URL option '{other}' for the automatic backup: pass --skip-db-backup"
            ),
        };
        args.push(format!("--{flag}={value}"));
    }
    // The mysql client treats `localhost` as a Unix socket and ignores --port; sqlx uses TCP.
    if !args.iter().any(|a| a.starts_with("--socket=")) {
        args.push("--protocol=TCP".to_owned());
    }
    let password = url.password().map(decode).transpose()?.map(Zeroizing::new);
    Ok((args, db, password))
}

struct Pg {
    uri: String,
    password: Option<Zeroizing<String>>,
}

impl Pg {
    fn new(params: &MainDbParams) -> KResult<Self> {
        let MainDbParams::Postgres(url, _) = params else {
            kms_bail!("the configured database is not PostgreSQL");
        };
        let (uri, password) = pg_conn(url)?;
        Ok(Self { uri, password })
    }

    fn command(&self, program: &str) -> Command {
        let mut cmd = command(program, [format!("--dbname={}", self.uri)]);
        if let Some(password) = &self.password {
            cmd.env("PGPASSWORD", password.as_str());
        }
        cmd
    }

    async fn tables(&self) -> KResult<Vec<String>> {
        let mut cmd = self.command("psql");
        cmd.args(["-XAt", "-v", "ON_ERROR_STOP=1", "-c", PG_TABLES_SQL]);
        Ok(lines(&capture(&mut cmd, "psql").await?))
    }
}

struct My {
    args: Vec<String>,
    db: String,
    password: Option<Zeroizing<String>>,
}

impl My {
    fn new(params: &MainDbParams) -> KResult<Self> {
        let MainDbParams::Mysql(url, _) = params else {
            kms_bail!("the configured database is not MySQL/MariaDB");
        };
        let (args, db, password) = mysql_args(url)?;
        Ok(Self { args, db, password })
    }

    fn command(&self, program: &str) -> Command {
        let mut cmd = command(program, &self.args);
        if let Some(password) = &self.password {
            cmd.env("MYSQL_PWD", password.as_str());
        }
        cmd
    }

    async fn tables(&self) -> KResult<Vec<String>> {
        let mut cmd = self.command("mysql");
        cmd.args(["-N", "-B", "-e", MYSQL_TABLES_SQL]).arg(&self.db);
        Ok(lines(&capture(&mut cmd, "mysql").await?))
    }
}

fn lines(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_owned)
        .collect()
}

/// Back up the database into `<session>/db/`. The service is stopped.
pub(super) async fn backup_db(
    session: &Path,
    backup: &DbBackup,
    params: &MainDbParams,
) -> KResult<()> {
    let db = session.join("db");
    tokio::fs::create_dir_all(&db).await?;
    match backup {
        // Copies kms.db together with its -wal and -shm files.
        DbBackup::Sqlite { dir } => copy_tree(dir, &db.join("sqlite")).await,
        DbBackup::Postgresql => {
            let pg = Pg::new(params)?;
            tokio::fs::write(db.join("postgresql.tables"), pg.tables().await?.join("\n")).await?;
            let mut cmd = pg.command("pg_dump");
            cmd.arg("--format=custom")
                .arg(format!("--file={}", db.join("postgresql.dump").display()));
            run(&mut cmd, "pg_dump").await
        }
        DbBackup::Mysql => {
            let my = My::new(params)?;
            tokio::fs::write(db.join("mysql.tables"), my.tables().await?.join("\n")).await?;
            let mut cmd = my.command("mysqldump");
            cmd.args([
                "--single-transaction",
                "--routines",
                "--triggers",
                "--no-tablespaces",
            ])
            .arg(format!("--result-file={}", db.join("mysql.sql").display()))
            .arg(&my.db);
            run(&mut cmd, "mysqldump").await
        }
        DbBackup::Skipped => say(NO_BACKUP_WARNING),
    }
}

/// Move the live SQLite directory next to itself as `<dir>.failed-upgrade-<session>`, keeping
/// whatever the new version wrote (same parent, so same filesystem). Safe to run again after an
/// interrupted restore: an existing `.failed-upgrade` copy is kept and the leftover is removed.
async fn move_aside(dir: &Path, session_name: &str) -> KResult<()> {
    let mut failed = dir.to_path_buf().into_os_string();
    failed.push(format!(".failed-upgrade-{session_name}"));
    if !dir.exists() {
        return Ok(());
    }
    if Path::new(&failed).exists() {
        tokio::fs::remove_dir_all(dir).await?;
    } else {
        tokio::fs::rename(dir, failed).await?;
    }
    Ok(())
}

/// Restore the database to the exact state `backup_db` captured.
pub(super) async fn restore_db(
    session: &Path,
    backup: &DbBackup,
    params: &MainDbParams,
    session_name: &str,
) -> KResult<()> {
    let db = session.join("db");
    match backup {
        DbBackup::Sqlite { dir } => {
            move_aside(dir, session_name).await?;
            copy_tree(&db.join("sqlite"), dir).await
        }
        DbBackup::Postgresql => {
            let pg = Pg::new(params)?;
            let keep = lines(&tokio::fs::read_to_string(db.join("postgresql.tables")).await?);
            let drops = pg
                .tables()
                .await?
                .iter()
                .filter(|t| !keep.contains(t))
                .map(|t| {
                    format!(
                        "DROP TABLE IF EXISTS \"{}\" CASCADE;",
                        t.replace('"', "\"\"")
                    )
                })
                .collect::<Vec<_>>()
                .join(" ");
            if !drops.is_empty() {
                let mut cmd = pg.command("psql");
                cmd.args(["-v", "ON_ERROR_STOP=1", "-c", &drops]);
                run(&mut cmd, "psql (drop tables created by the new version)").await?;
            }
            let mut cmd = pg.command("pg_restore");
            cmd.args([
                "--clean",
                "--if-exists",
                "--single-transaction",
                "--exit-on-error",
            ])
            .arg(db.join("postgresql.dump"));
            run(&mut cmd, "pg_restore").await
        }
        DbBackup::Mysql => {
            let my = My::new(params)?;
            let keep = lines(&tokio::fs::read_to_string(db.join("mysql.tables")).await?);
            let drops = my
                .tables()
                .await?
                .iter()
                .filter(|t| !keep.contains(t))
                .map(|t| format!("DROP TABLE IF EXISTS `{}`;", t.replace('`', "``")))
                .collect::<Vec<_>>()
                .join(" ");
            if !drops.is_empty() {
                let mut cmd = my.command("mysql");
                cmd.arg("-e")
                    .arg(format!("SET FOREIGN_KEY_CHECKS=0; {drops}"))
                    .arg(&my.db);
                run(&mut cmd, "mysql (drop tables created by the new version)").await?;
            }
            let mut cmd = my.command("mysql");
            cmd.arg(&my.db)
                .stdin(Stdio::from(std::fs::File::open(db.join("mysql.sql"))?));
            run(&mut cmd, "mysql restore").await
        }
        DbBackup::Skipped => say(NO_BACKUP_WARNING),
    }
}

#[cfg(test)]
#[expect(
    clippy::panic_in_result_fn,
    reason = "Result-returning tests assert with assert!/assert_eq!"
)]
mod tests {
    use url::Url;

    use super::{mysql_args, pg_conn};
    use crate::result::KResult;

    #[tokio::test]
    async fn move_aside_can_run_twice() -> KResult<()> {
        let root = tempfile::TempDir::new()?;
        let dir = root.path().join("sqlite-data");
        std::fs::create_dir(&dir)?;
        std::fs::write(dir.join("kms.db"), "new")?;
        super::move_aside(&dir, "s").await?;
        let failed = root.path().join("sqlite-data.failed-upgrade-s");
        assert_eq!(std::fs::read_to_string(failed.join("kms.db"))?, "new");
        // Interrupted restore: a partial copy is back in place, the second run clears it.
        std::fs::create_dir(&dir)?;
        std::fs::write(dir.join("kms.db"), "partial")?;
        super::move_aside(&dir, "s").await?;
        assert!(!dir.exists());
        assert_eq!(std::fs::read_to_string(failed.join("kms.db"))?, "new");
        // Nothing left to move aside: still fine.
        super::move_aside(&dir, "s").await
    }

    #[test]
    fn pg_conn_strips_password_and_maps_sqlx_options() -> KResult<()> {
        let (uri, password) = pg_conn(
            "postgresql://kms:p%40ss@db:5432/kms?ssl-mode=require&statement-cache-capacity=10",
        )?;
        assert_eq!(uri, "postgresql://kms@db:5432/kms?sslmode=require");
        assert_eq!(password.as_deref().map(String::as_str), Some("p@ss"));
        let (uri, password) = pg_conn("postgresql://kms@db/kms?password=x%20y")?;
        assert_eq!(uri, "postgresql://kms@db/kms");
        assert_eq!(password.as_deref().map(String::as_str), Some("x y"));
        Ok(())
    }

    #[test]
    fn pg_conn_refuses_multi_host() {
        let err = pg_conn("postgresql://u:p@h1:5432,h2:5432/db?target_session_attrs=read-write")
            .unwrap_err();
        assert!(err.to_string().contains("--skip-db-backup"));
    }

    #[test]
    fn mysql_args_maps_options_and_rejects_unknown() -> KResult<()> {
        let url = Url::parse("mysql://kms:kms@localhost:3306/kms?ssl-mode=REQUIRED")?;
        let (args, db, password) = mysql_args(&url)?;
        assert!(args.contains(&"--ssl-mode=REQUIRED".to_owned()));
        assert!(args.contains(&"--user=kms".to_owned()));
        assert!(args.contains(&"--protocol=TCP".to_owned()));
        assert_eq!(db, "kms");
        assert_eq!(password.as_deref().map(String::as_str), Some("kms"));
        // An explicit socket must not be overridden by TCP.
        let sock = Url::parse("mysql://kms@localhost/kms?socket=/run/mysqld/mysqld.sock")?;
        let (args, _, _) = mysql_args(&sock)?;
        assert!(args.contains(&"--socket=/run/mysqld/mysqld.sock".to_owned()));
        assert!(!args.contains(&"--protocol=TCP".to_owned()));
        let bad = Url::parse("mysql://kms@localhost/kms?foo=1")?;
        mysql_args(&bad).unwrap_err();
        Ok(())
    }
}
