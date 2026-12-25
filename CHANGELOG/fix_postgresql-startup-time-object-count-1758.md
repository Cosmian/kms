## Bug Fixes

### Database
- PostgreSQL and MariaDB startup no longer grows quadratically with the object count ([#1758](https://github.com/Cosmian/kms/issues/1758)). The purge of orphan AES-GCM counters no longer rescans `objects` for each counter row, which PostgreSQL did once `work_mem` was exceeded and MariaDB did always. On PostgreSQL, the lifecycle event-log reconcile is one set-based pass instead of one function call per object. The lifecycle triggers are re-created only when one is missing, disabled, or installed by another release, so a restart no longer takes a table lock on `objects`. Each startup step that scans data, and each migration step, logs its duration at INFO.

---

Closes #1758
