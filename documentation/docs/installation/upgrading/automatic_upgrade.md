# Upgrading with `cosmian_kms upgrade`

![cosmian_kms upgrade: verify, back up, install, health check, roll back on failure](diagrams/automatic_upgrade_overview.svg)

`cosmian_kms upgrade` replaces the installed Cosmian KMS package by a newer signed release from `https://package.cosmian.com/kms/`, and puts everything back if any step fails. This page explains how to run it, what it changes, and how to recover when it is interrupted. Read the [release page](./index.md#release-pages) of the target version first: the command upgrades the software, it does not apply the configuration changes a release asks for.

## What the command does and does not cover

| Covered | Not covered |
|---|---|
| Linux servers installed from a Cosmian `.deb` or `.rpm` package and managed by systemd (`cosmian_kms.service`) | macOS and Windows installers, Docker and Kubernetes images, APK packages |
| FIPS and non-FIPS, static and dynamic packages: the command picks the variant that is installed | Downgrades (`downgrade to <version> is not supported`) |
| SQLite, PostgreSQL and MySQL/MariaDB backups | Redis with Findex (*non-FIPS only*): back up Redis yourself and pass `--skip-db-backup` |
| One node | Several nodes on one shared database: stop every node first |

On Windows, run the new installer over the existing installation; see [Silent install, upgrade and uninstall](../installation_getting_started.md#silent-install-upgrade-and-uninstall).

Preconditions, all checked before anything is changed:

- You run `/usr/sbin/cosmian_kms upgrade` as root, from the installed binary, and its version equals the installed package version.
- The signed package of the **currently installed** version is still on package.cosmian.com. It is what a rollback reinstalls. Custom builds are refused.
- `gpgv` and `cp` are on `PATH`, with `dpkg`, `dpkg-deb` and `dpkg-query` on Debian-based systems or `rpm` elsewhere.
- For PostgreSQL, `pg_dump`, `pg_restore` and `psql` are on `PATH`; for MySQL/MariaDB, `mysqldump` and `mysql`.
- The server configuration file exists. By default it is the `COSMIAN_KMS_CONF` value of `cosmian_kms.service`, else `/etc/cosmian/kms.toml`; override it with `--config`.
- The command exists only from the release that ships it: an older installed binary has no `upgrade` subcommand.

## Upgrade

```sh
/usr/sbin/cosmian_kms upgrade            # latest release on package.cosmian.com
/usr/sbin/cosmian_kms upgrade --to <X.Y.Z> --yes
```

Without `--yes` the command shows the installed and target versions, the variant and the package format, and asks for confirmation. When the target equals the installed version it prints `Cosmian KMS is already at <version>` and exits with status 0.

| Option | Default | Purpose |
|---|---|---|
| `--to <X.Y.Z>` | latest release | Target release |
| `-c, --config <FILE>` | see above | Server configuration file |
| `--backup-dir <DIR>` | `/var/backups/cosmian-kms` | Where the backups and the journal of each upgrade are kept |
| `--health-timeout <SECONDS>` | `600` | How long to wait for the new version to answer `/version` and `/health` |
| `--skip-db-backup` | off | Skip the database backup and restore |
| `-y, --yes` | off | Do not ask for confirmation |
| `--rollback <SESSION_DIR>` | none | Roll back an interrupted upgrade (see below) |

The steps, in order:

1. **Verify.** The packages of the installed and of the target version are downloaded with their `.asc` signatures. The signature is checked with `gpgv` against the Cosmian signing key embedded in the binary, and the package name, version and variant are checked against what is expected. A failure here changes nothing on the host.
2. **Stop and back up.** `cosmian_kms.service` is stopped, then `/etc/cosmian`, `/usr/local/cosmian` and the database are copied into the session directory `<backup-dir>/<UTC timestamp>-<from>-to-<to>/`.
3. **Install.** The target package is installed with `dpkg` or `rpm`. Your `kms.toml` is kept.
4. **Start and verify.** The unit is enabled again if it was, started, and the command waits until `/version` reports the new version and `/health` answers. A unit that fails or restarts is detected within seconds and does not wait for the whole timeout.
5. **Finish.** The service ends in the state it had before (enabled or not, running or not). The command prints `Cosmian KMS upgraded <from> -> <to>. Backup kept in <session>.`

The backup is kept: delete old session directories yourself once you no longer need them.

!!! warning
    A new release may refuse a configuration that the previous one accepted. For example 5.30 refuses to start on a non-loopback address such as `0.0.0.0` without an authentication method (see [Upgrading to 5.30](./upgrade_to_5_30.md)). The upgrade then fails at step 4 and is rolled back automatically, so the server keeps running the old version. Fix the configuration first, then upgrade.

## What a failure restores

If any step fails after the backup, the command rolls back and exits with an error such as `upgrade to <to> failed: <cause>; rolled back to <from> (backup kept in <session>)`:

- the previous package is reinstalled from its verified copy;
- `/etc/cosmian` and `/usr/local/cosmian` are restored from the backup;
- the database is restored: the SQLite directory byte for byte (what the new version wrote is kept next to it as `<sqlite dir>.failed-upgrade-<session>`), PostgreSQL and MySQL from their logical dump after dropping the tables the new version created, and nothing with `--skip-db-backup`;
- the service is enabled or disabled, and started or left stopped, as it was.

| Database | Backup taken by the command |
|---|---|
| SQLite | Copy of the `sqlite_path` directory, with its `-wal` and `-shm` files |
| PostgreSQL | `pg_dump` in custom format. The password travels in `PGPASSWORD`, never on the command line |
| MySQL / MariaDB | `mysqldump`. The password travels in `MYSQL_PWD`, never on the command line |

Database URLs the automatic backup cannot translate to client options (multi-host PostgreSQL strings, unknown MySQL options) are refused before anything changes, with a message that points to `--skip-db-backup`.

!!! note
    With `--skip-db-backup` the command restores no database on rollback. A server release must not open a database that a newer release has migrated (see [Upgrading to 5.30](./upgrade_to_5_30.md)), so when the new version has already migrated the database, a rollback needs **your own backup** restored before the old version starts. On a database shared with other nodes, writes made by those nodes during the upgrade are also lost on restore.

## Recover an interrupted upgrade

If the command is killed (for example a lost SSH session), it printed a recovery line at the start:

```sh
/usr/sbin/cosmian_kms upgrade --rollback /var/backups/cosmian-kms/<timestamp>-<from>-to-<to>
```

`--rollback` reads the journal (`state.json`) of the session, verifies the signature of the saved package again, and undoes only what the recorded phase reached. Running it twice is safe: the second run prints `already rolled back`. It refuses a session whose upgrade completed (`upgrade <from>→<to> completed; restoring its backup would discard writes made since`): restore those backups by hand if you really want to go back.

Run it with the installed `/usr/sbin/cosmian_kms`, which may already be the new release. This works from any release that ships the command.

If an automatic rollback itself fails, the error starts with `ROLLBACK FAILED at <step>` and lists the manual commands: stop the service, reinstall the saved package, copy the two trees back from `<session>/files/`, restore the database from `<session>/db/`, start the service.

## See also

- [Upgrading the KMS](./index.md): the procedure that applies to every release
- [Database Migrations](./database_migrations.md): what happens to the database at startup
- [Verifying release signatures](../installation_getting_started.md#verifying-release-signatures): checking a package by hand
