# Back up and restore

The KMS nodes are stateless: everything worth keeping is in the database, plus the keys that protect it when you use a
key encryption key (KEK) or an HSM. This page gives, for each deployment profile of
[High availability and deployment profiles](./high_availability_mode.md), what to back up, how to restore it, and
the recovery point and recovery time you can expect. Every procedure is run end to end by `mise run test:db:backup-restore` (see [How the procedures are tested](#how-the-procedures-are-tested)).

![The database is backed up to a separate site and restored after a disaster](diagrams/backup_restore_overview.svg)

!!! warning
    **Replication is not a backup.** A `Destroy`, a `Revoke` or a deletion by mistake is replicated to every node of a
    Galera cluster and to every region of a Spock deployment within seconds. Only a backup, with point-in-time recovery
    when you need to go back to the moment before the mistake, brings it back.

## What to back up

| What | Why | How |
| ---- | --- | --- |
| The database | It holds every object, attribute, tag and permission | The procedures below |
| The KEK, when `key_encryption_key` is set | The database then holds the objects wrapped under the KEK: without the KEK the backup is unreadable | Keep the KEK where it lives, in an HSM or in a KMS object, with its own backup and custody, **separate from the database backup** |
| The HSM keys (`hsm::` identifiers) | They never leave the HSM and are not in the database | Back them up with the HSM vendor's procedure, out of band. In a multi-region deployment, each region needs the same HSM keys |
| `kms.toml`, the TLS certificates and the client certificate authorities | The new node needs the same configuration | Your configuration management, or a copy of `/etc/cosmian` |

Without a KEK, objects are stored in clear in the database: the backup holds plaintext key material. Encrypt it and
restrict access to it as you would the keys themselves. With a KEK, the backup holds wrapped keys, which stay bound to
their database row (see [Database tables](../configuration/database/tables.md)), so restore the rows as they were
backed up. The upgrade command takes its own backup before each upgrade: see
[Upgrading with cosmian_kms upgrade](./upgrading/automatic_upgrade.md).

## Choosing the procedure

| Profile | Database | Back up and restore with | Tested in CI |
| ------- | -------- | ------------------------ | ------------ |
| 1, single node | SQLite (default) | [SQLite online backup](#sqlite) | yes |
| 1 to 5, shared database | PostgreSQL | [Base backup and WAL archiving](#postgresql) (pgBackRest in production) | yes (`pg_basebackup`, and pgBackRest) |
| 1 to 5, shared database | MySQL / MariaDB | [Dump and binary log](#mysql-and-mariadb) | yes (MySQL) |
| 1 to 5, shared database | Redis with Findex (non-FIPS) | Snapshot the whole Redis database (RDB or AOF) in one operation, and keep `redis_master_password`: the backup is unreadable without it | no |
| 6, multi-region | PostgreSQL with Spock | [Restore one region, rebuild the others](#spock-multi-region-postgresql) | yes (pgEdge) |
| 6, multi-region | MySQL Galera | [xtrabackup and SST](#galera-multi-region-mysql) | yes (Percona XtraDB Cluster) |

In profiles 2 to 5 the nodes share one database: back it up once, whatever the number of nodes. In profile 6 each region
has its own database, but the regions are not independent backups: follow the Spock or Galera procedure.

## Check the backup

A backup you have never read back is not a backup. Check each one when it is taken, and again before a restore: a
corrupted file restored in a hurry gives a database that looks fine and is not.

| Engine | Check | Rejects |
| ------ | ----- | ------- |
| SQLite | `PRAGMA integrity_check` must print `ok` | A truncated file or an overwritten page (`database disk image is malformed`) |
| PostgreSQL, and a Spock region | `pg_verifybackup <base backup directory>` | A file that no longer matches the backup manifest (`checksum mismatch`) |
| PostgreSQL with pgBackRest | `pgbackrest --stanza=<name> --output=text verify` must print nothing | A repository file whose checksum no longer matches (`checksum invalid`). The command exits 0 even then: read its report |
| MySQL / MariaDB | The last lines of the dump end with `-- Dump completed on <date>` | A truncated dump |
| Galera with XtraBackup | `innochecksum` on every `*.ibd` file and on `ibdata1` of the prepared backup | A page whose checksum no longer matches (`Exceeded the maximum allowed checksum mismatch count`) |

`mise run test:db:backup-restore` corrupts a copy of the backup of each engine and requires the check to accept the intact
backup and reject the corrupted one. A truncated MySQL dump that is loaded anyway fails the object verification.

## SQLite

The KMS runs SQLite in WAL mode, so copying `kms.db` while the server runs can give a corrupt file. Use the SQLite backup
API, which gives a consistent copy without stopping the KMS:

```sh
sqlite3 /var/lib/cosmian-kms/sqlite-data/kms.db ".backup '/backup/kms.db'"
sqlite3 /backup/kms.db "PRAGMA integrity_check"   # must print: ok
```

The test uses the same API through Python's `sqlite3.Connection.backup()`.

To restore, stop the KMS, put the backup in the `sqlite_path` directory as `kms.db`, **delete any `kms.db-wal` and
`kms.db-shm` left by the lost database**, and start the KMS. SQLite has no log to replay: you recover the state of the
last backup. Schedule the backup at the interval of data you accept to lose.

## PostgreSQL

Continuous WAL archiving plus periodic base backups give point-in-time recovery (PITR): the restored database is the
state at any moment between the base backup and the last archived WAL segment.

On the primary, archive the WAL, then take a base backup while the KMS runs:

```ini
# postgresql.conf
wal_level = replica
archive_mode = on
archive_timeout = 5                                   # seconds; bounds the loss window
archive_command = 'test ! -f /wal/%f && cp %p /wal/%f.tmp && mv /wal/%f.tmp /wal/%f'
```

The copy goes to a temporary name and is renamed once complete: a crash during the copy never leaves a truncated
segment in the archive, which would stop the recovery with `archive file ... has wrong size`.

```sh
pg_basebackup --username kms --pgdata /backup/base --wal-method stream --checkpoint fast
```

The archive and the backup go to a **separate site**, not to the volume of the database. To restore, create a new data
directory from `/backup/base`, add a `recovery.signal` file and these settings, and start PostgreSQL:

```ini
# postgresql.auto.conf
restore_command = 'cp /wal/%f %p'
recovery_target_time = '2026-01-15 10:42:00+00'       # omit to replay the whole archive
recovery_target_action = 'promote'
```

Wait until `pg_is_in_recovery()` is false, then start the KMS nodes on it. Choose the target just before the mistake
you are recovering from.

For production, use [pgBackRest](https://pgbackrest.org/user-guide.html) instead of `cp`: it adds parallel and
incremental backups, compression, encryption, retention and a repository on object storage. After `stanza-create`, set
`archive_command = 'pgbackrest --stanza=<name> archive-push %p'`, run `pgbackrest --stanza=<name> backup`, and restore
with `pgbackrest --stanza=<name> --delta --type=time "--target=<timestamp>" --target-action=promote restore`
(PostgreSQL stopped). CI runs these commands too, with a repository on a local volume, in the pgBackRest scenarios
below; the stock PostgreSQL image has no pgBackRest, so the test installs the package from the PGDG apt repository. Run
`pgbackrest --stanza=<name> --output=text verify` after each backup.

For a managed PostgreSQL service, use its snapshot and PITR feature; the restored instance replaces `database_url`.

## MySQL and MariaDB

A logical dump gives a consistent starting point; the binary log, archived continuously, gives PITR from there.

```sh
mysqldump --user root --databases kms --single-transaction --source-data=2 --flush-logs \
  --routines --triggers --no-tablespaces > backup.sql
```

`--source-data=2` (`--master-data=2` on MariaDB and on MySQL before 8.0.26) writes the binary log file and position of the dump in a comment (`MASTER_LOG_FILE` and
`MASTER_LOG_POS`, or `SOURCE_LOG_FILE` and `SOURCE_LOG_POS`, depending on the version) and `--flush-logs` starts a new
file at that point. Stream the binary log to a separate site from that file onward:

```sh
mysqlbinlog --read-from-remote-server --host <primary> --user <user> --raw --stop-never \
  --result-file=/binlog-archive/ <first binary log file>
```

To restore, start an empty server, load the dump, then replay the archive from the dump position up to the target:

```sh
mysql --user root < backup.sql
mysqlbinlog --start-position=<MASTER_LOG_POS> [--stop-position=<position before the mistake>] \
  /binlog-archive/<file> | mysql --user root
```

Repeat the replay for each archived file after the first. Binary logging is on by default in MySQL 8.0; on MariaDB set
`log_bin`. Keep `binlog_expire_logs_seconds` (default 30 days) longer than the interval between dumps.
Percona XtraBackup gives faster physical backups for large databases.

## Spock multi-region PostgreSQL

!!! note
    This procedure follows the [pgEdge documentation](https://docs.pgedge.com/ansible/recovery/).
    `mise run test:db:backup-restore --backend spock` runs it on two pgEdge PostgreSQL 16 regions with Spock 5.

Do not restore each region from its own backup: regions restored to different moments have no common position from
which to resume replication, and the disagreement would be replicated. Restore **one** region and rebuild the others
from it:

1. Stop the KMS nodes of every region. Pick the region to restore from, with PITR if needed (the [PostgreSQL](#postgresql)
   procedure applied to that region).
2. On the restored database, remove the Spock metadata it came back with: `spock.sub_drop` for every subscription,
   `spock.node_drop` for the nodes of the other regions, then `pg_replication_origin_drop` for the replication origins
   behind them. The region keeps its own node and its replication sets. Replication slots are not part of a backup; drop
   any inactive `spk_*` slot left on it by a lost region.
3. Rebuild each other region **empty**: create its Spock node, then `spock.sub_create(..., synchronize_structure := true,
   synchronize_data := true)` on the restored region (the `spock sub-create` command of the pgEdge CLI does the same) and
   `spock.sub_wait_for_sync`. Add the replicated tables and the delta-apply setting of the GCM counter as described in
   [Multi-region active-active deployment](../configuration/database/multi_region.md#which-tables-are-replicated), then
   create the subscription of the restored region on the rebuilt one, so that the mesh works both ways.
4. Keep `region_role` as before: exactly one leader. Start the KMS nodes of the restored region, then the others, and
   check `GET /health?strict=true` in each region.

The data of the other regions written after the chosen backup point is discarded: it is replaced by the restored
state. The HSM keys of each region are not in the database (see [What to back up](#what-to-back-up)).

## Galera multi-region MySQL

!!! note
    This procedure follows the [Percona XtraDB Cluster](https://docs.percona.com/percona-xtradb-cluster/8.0/state-snapshot-transfer.html)
    and [XtraBackup](https://docs.percona.com/percona-xtrabackup/8.0/restore-a-backup.html) documentation.
    `mise run test:db:backup-restore --backend galera` runs it on a two-node Percona XtraDB Cluster 8.0.

- **Lose a node**: no backup is needed. Start it empty (or with its old data directory) and it rejoins the cluster
  through a state snapshot transfer (SST) from a donor. The default `xtrabackup-v2` method keeps the donor available.
  Start the first node of a restarted cluster alone, before the others.
- **Lose the whole cluster, or undo a mistake**: take regular physical backups with Percona XtraBackup (`xtrabackup
  --backup`, then `--prepare`) on one node. To restore, stop every node, restore the prepared backup on **one** node
  with `--copy-back`. The copy does not restore `grastate.dat`: a node started on it has no cluster state and
  bootstraps a new cluster by itself (the test relies on this). If `grastate.dat` is present, set `safe_to_bootstrap: 1`
  on that node only. Then start the other nodes empty: they receive the data by SST (or IST). The regions are nodes of one
  cluster, so this restores every region.
- **Point in time**: only if you archive the binary log of one node (`log_bin`) as in
  [MySQL and MariaDB](#mysql-and-mariadb): restore the backup on that node, replay its log up to the target, then let
  the other nodes join. This combination is not validated.

Writes made to the cluster after the backup are lost, in every region.

## After a restore

- **Revocations and destructions after the backup come back undone.** Objects revoked (including as compromised) or
  destroyed after the backup are `Active` again, and the key material of a destroyed object is back. Before reopening
  client traffic, replay from the audit log the `Revoke` and `Destroy` operations recorded after the backup time. Keys
  created after the backup are gone: tell their owners.
- Start the KMS on the restored database and check `GET /health?strict=true`. Then read objects back with `ckms`, for
  example `ckms locate` and an export of a known key, and compare it with a trusted copy. The test does this for every
  kind of object with `populate_db.sh verify`.
- With a KEK, make sure the KMS starts with the same KEK as the one that wrapped the backup.
- A restore on a database that is shared with other nodes needs every KMS node stopped first, then started on the
  restored database.

## Recovery point and recovery time

The **recovery point objective** (RPO) is the data you lose; the **recovery time objective** (RTO) is the time from the
disaster to a verified, serving KMS.

| Profile and engine | RPO | RTO |
| ------------------ | --- | --- |
| 1, SQLite | The time since the last backup: the backup interval | Copy the file and start: seconds |
| 1 to 5, PostgreSQL | With archiving: the `archive_timeout` plus the time to ship the segment; without: the backup interval | Restore the base backup and replay the WAL: grows with the size of the database and the amount of WAL |
| 1 to 5, MySQL / MariaDB | With the binary log streamed: the streaming lag, about a second; without: the dump interval | Load the dump and replay the log: grows with the size of the database and of the log |
| 6, Spock | As for PostgreSQL, for the region restored; the other regions lose what they wrote after it; none when a single region is lost | The restore of one region plus the copy of its data into each other region; the copy alone when a region is lost |
| 6, Galera | The time since the last physical backup, in every region; none when a single node is lost | The restore on one node plus the SST of the others; the SST alone when a node is lost |

Measured by `mise run test:db:backup-restore` on a developer machine (Docker Desktop on macOS, non-FIPS binaries) with the
small data set seeded by `populate_db.sh` (one object of each kind), with a 1 second resolution. The RTO runs from the
destruction of the database to a successful verification of every object, and so includes the restore, the start of
the KMS and the verification; it does not include detecting the disaster or provisioning a host. Expect it to grow with
the size of your database: measure it on yours.

| Engine | Scenario | RTO | RPO |
| ------ | -------- | --- | --- |
| SQLite | online backup | 5 to 7 s | time since the backup |
| PostgreSQL | base backup only | 10 to 12 s | time since the backup |
| PostgreSQL | PITR to a chosen time | 10 to 11 s | none by construction (stops at the target) |
| PostgreSQL | PITR to the end of the archive | 11 to 13 s | 4 to 5 s (`archive_timeout` 5 s) |
| PostgreSQL with pgBackRest | full backup only | 13 to 21 s | time since the backup |
| PostgreSQL with pgBackRest | PITR to a chosen time | 13 to 16 s | none by construction (stops at the target) |
| PostgreSQL with pgBackRest | PITR to the end of the archive | 13 to 14 s | 2 to 5 s (`archive_timeout` 5 s) |
| MySQL | dump only | 27 to 37 s | time since the dump |
| MySQL | binary log replayed to a position | 30 to 41 s | none by construction |
| MySQL | binary log replayed to the end | 30 to 39 s | 0 to 1 s (streaming lag) |
| Galera | one node lost, rebuilt by SST | 35 to 37 s | none (the other node holds everything) |
| Galera | whole cluster restored from the backup on one node | 18 to 20 s | time since the backup, in every region |
| Galera | second node added empty after the restore (SST) | 31 to 33 s | none |
| Spock | one region lost, rebuilt empty from the other | 11 to 14 s | none |
| Spock | one region restored (PITR to the end of the archive) | 10 to 18 s | 4 to 5 s (`archive_timeout` 5 s) |
| Spock | one region restored (base backup only) | 9 to 21 s | time since the backup, in every region |
| Spock | restored region and the other one rebuilt, PITR to the end | 21 to 37 s | 4 to 5 s |
| Spock | restored region and the other one rebuilt, base backup only | 20 to 47 s | time since the backup, in every region |

The Spock ranges cover four runs, one of which was markedly slower than the other two (18, 21, 37 and 47 s): the
range keeps it. The "restored region and the other one rebuilt" rows run from the destruction of both regions to both
serving, so they include the restore row above them.

## How the procedures are tested

`mise run test:db:backup-restore --backend sqlite|postgresql|pgbackrest|mysql|galera|spock|all` (add `--variant non-fips` for non-FIPS binaries)
fills the database with `populate_db.sh`, backs it up while the KMS runs, writes two marker objects after the backup
(the second after the recovery target), destroys the database, restores it, and checks with `ckms` that every object is
back and that the markers are present or absent exactly as the scenario says. It also checks that the verification
fails on an empty database, that the backup is not empty, and that a corrupted backup is detected (see [Check the backup](#check-the-backup)). PostgreSQL, pgBackRest, MySQL, Galera and Spock need Docker. The timings are written
to `target/db-backup-restore/<variant>/backup-restore-<backend>.tsv`. CI runs it as the `db:backup-restore` unit; the
task is described in the [test task README](https://github.com/Cosmian/kms/blob/develop/.mise/tasks/test/README.md).

## See also

- [High availability and deployment profiles](./high_availability_mode.md)
- [Multi-region active-active deployment](../configuration/database/multi_region.md)
- [Database migrations](./upgrading/database_migrations.md)
- [Upgrading with cosmian_kms upgrade](./upgrading/automatic_upgrade.md)
