## Documentation

### Database
- Add the Back up and restore page: backup, restore and point-in-time recovery procedures for SQLite, PostgreSQL (WAL archiving, pgBackRest), MySQL/MariaDB (dump and binary log), Redis-with-Findex, Spock multi-region and Galera multi-region, HSM keys kept out of band, and the RPO and RTO measured per profile ([#1663](https://github.com/Cosmian/kms/issues/1663))

## Testing

- Add `mise run test:db:backup-restore --backend sqlite|postgresql|pgbackrest|mysql|galera|spock`: it seeds a database, backs it up, wipes it, restores it (with point-in-time recovery for PostgreSQL, pgBackRest and MySQL, the loss of a node and the SST for Galera, and the loss of a region and the rebuild of the other regions for Spock) and verifies the objects with `ckms`; each backend also corrupts a copy of its backup and requires the documented integrity check (`PRAGMA integrity_check`, `pg_verifybackup`, `pgbackrest verify`, the dump completion marker, `innochecksum`) to reject it; it runs in CI as the `db:backup-restore` unit

---

Closes #1663
