# Upgrading the KMS

Every release page lists what changes by area and what to do on an existing installation. The procedure below applies to every release.

![Upgrade procedure: backup, stop, upgrade, verify, roll back](diagrams/index_overview.svg)

## Upgrade procedure

1. Read the release page for your target version and apply its **What to do** column.
2. Check that your source version is supported: see [supported source versions](./database_migrations.md#supported-source-versions).
3. Take a cold backup with the server stopped. For SQLite, copy the whole `sqlite_path` directory (`cp -a`). For the other backends, use the backend's own dump tool.
4. Stop every node: do not run two versions of the server against one database.
5. Upgrade the server, `ckms` and the packages together, then start the server. The database migrates at startup; see [Database Migrations](./database_migrations.md).
6. Run the "Verify the upgrade" list of the release page.
7. To go back, restore the pre-upgrade backup and the pre-upgrade `kms.toml`, and start the old binary.

## Automatic upgrade with `cosmian_kms upgrade`

On a Linux server installed from a Cosmian `.deb` or `.rpm` package and managed by systemd, run as root:

```sh
/usr/sbin/cosmian_kms upgrade            # latest release on package.cosmian.com
/usr/sbin/cosmian_kms upgrade --to 5.30.0 --yes
```

The command downloads the package of the target release and the package of the installed release from `https://package.cosmian.com/kms/`, verifies their GPG signatures against the Cosmian signing key embedded in the binary, then stops `cosmian_kms.service`, backs up `/etc/cosmian`, `/usr/local/cosmian` and the database, installs the new package with `dpkg`/`rpm` (your `kms.toml` is kept), restarts the service and waits until `/version` reports the new version and `/health` answers. The service ends in the state it had before (enabled, active).

If any step fails, everything is rolled back: the previous package is reinstalled, the two trees are restored byte for byte, the database is restored (the SQLite directory byte for byte; PostgreSQL and MySQL from their logical dump, after dropping the tables the new version created; nothing with `--skip-db-backup`), and the service is restored to its original state. A new version that refuses to start is detected within seconds and rolled back: for example 5.30 refuses a `kms.toml` that binds `0.0.0.0` without authentication, so set up authentication or bind `127.0.0.1` before upgrading (see [Upgrading to 5.30](./upgrade_to_5_30.md)). The backups and a journal stay in `/var/backups/cosmian-kms/<timestamp>-<from>-to-<to>/`. If the command is interrupted (for example a lost SSH session), run `cosmian_kms upgrade --rollback <that directory>`.

| Database | Backup taken by the command |
|---|---|
| SQLite | Copy of the `sqlite_path` directory |
| PostgreSQL | `pg_dump` (needs `pg_dump`, `pg_restore` and `psql` on `PATH`) |
| MySQL / MariaDB | `mysqldump` (needs `mysqldump` and `mysql` on `PATH`) |
| Redis with Findex | Not automated: back up Redis yourself, then pass `--skip-db-backup` |

`--skip-db-backup` skips the database backup and restore. On a database shared by several nodes, stop every node first: writes made by other nodes during the upgrade are lost on restore. The command exists only from the release that ships it, and the signed package of the currently installed version must be on package.cosmian.com (custom builds are refused before anything changes). Downgrades, Docker and Kubernetes images, macOS and Windows installers are not handled by this command. Read the release page and apply its **What to do** column first.

## Release pages

| Release | Page | Highlights |
|---|---|---|
| 5.30 | [Upgrading to 5.30](./upgrade_to_5_30.md) | Secure-by-default configuration and identities, KMIP 2.1 conformance, versioned database migrations, multi-node cluster support |

Releases earlier than 5.30 are documented in the changelog (`CHANGELOG.md` in the repository root).
