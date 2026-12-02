## Testing

- Added `test:interop:percona-pg-tde`, a live test of Percona PostgreSQL 17 `pg_tde` against the KMS over KMIP/mTLS: principal key registration, `tde_heap` encryption on disk, key retrieval after a restart, and failure without the KMS.
- Added `test_postgres_pg_tde_2_2`, replaying the `pg_tde` 2.2 KMIP requests (`Locate`, `Register`, `Get` + `GetAttributes` batch) captured from the live test.

## Documentation

- Percona `pg_tde` page: described the automated integration test and the Docker image it uses.

---

Closes #854
