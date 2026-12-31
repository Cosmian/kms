## Bug Fixes

### Database

- Object cache: on a cluster or multi-region deployment with a SQL database, a node no longer serves an object whose stored content another node (or replication) rewrote without changing its state. The periodic revalidation of a cached object (every 2 seconds) now also compares the row `version` and, on PostgreSQL, the `written_at` stamp, so a cached object is refetched once either differs. No schema change. Redis-with-Findex and HSM stores have no such marker and keep the state and attribute revalidation ([#1954](https://github.com/Cosmian/kms/issues/1954))

---

Refs #1954
