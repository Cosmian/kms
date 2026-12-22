## Features

### Database

- Make key creation faster on large databases by keeping the Locate attribute index (`object_attributes`) in insertion order ([#1777](https://github.com/Cosmian/kms/issues/1777)):
  - SQLite: concurrent `Create` and atomic writes commit together in one transaction, each in its own savepoint, so a write that fails (duplicate UID, conflict) is rolled back alone and returns its own error.
  - SQLite, MySQL, MariaDB and Percona: a new `seq` column is the third key of both attribute indexes, so the index rows of a new object are appended instead of written at the place of its random UUID. PostgreSQL gets the same effect with `INCLUDE (id)` indexes. Locate still reads only the index.
  - A table or indexes created by a development build since 5.31.0 with the previous layout are rebuilt at startup.
  - End to end on SQLite (`ckms bench --load --mode key-creation`, server built from source, median of 4 rounds on one machine), throughput rises from 674 to 1523 keys per second at concurrency 4 and from 740 to 2150 at concurrency 16. PostgreSQL gains 3 % at concurrency 4 and 9 % at concurrency 16 (median of 7 rounds), MySQL 9 % and 24 % (median of 6 rounds).
  - A Locate that combines several attribute filters can be slower: up to 2× on PostgreSQL and SQLite in the `locate` micro-benchmark.

---

Refs #1777
