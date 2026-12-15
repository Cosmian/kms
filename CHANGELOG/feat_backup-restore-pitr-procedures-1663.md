## Documentation

### Database
- Add the Back up and restore page: backup, restore and point-in-time recovery procedures for SQLite, PostgreSQL (WAL archiving, pgBackRest), MySQL/MariaDB (dump and binary log), Redis-with-Findex, Spock multi-region and Galera multi-region, HSM keys kept out of band, and the RPO and RTO measured per profile ([#1663](https://github.com/Cosmian/kms/issues/1663))

## Testing

- Add `mise run test:db:backup-restore --backend sqlite|postgresql|mysql`: it seeds a database, backs it up, wipes it, restores it (with point-in-time recovery for PostgreSQL and MySQL) and verifies the objects with `ckms`; it runs in CI as the `db:backup-restore` unit

---

Closes #1663
