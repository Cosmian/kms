## Features

### Database

- Make object creation cheaper with the Locate attribute index kept, written in the same transaction as the object, so Locate still finds a key right after its Create ([#1777](https://github.com/Cosmian/kms/issues/1777)):
  - SQLite: a dedicated background connection runs the WAL checkpoints, so a commit no longer waits for one. The checkpoint threshold stays at SQLite's default of 1000 pages, and past 4000 pages the writer checkpoints itself. The server opens one more SQLite connection than before.
  - SQLite and PostgreSQL: `idx_object_attributes_name_num` only covers the index rows that hold a number, which removes about two thirds of its writes. MySQL, MariaDB and Percona keep the full index.
  - PostgreSQL and MySQL: the index rows and the version row of an object are written with one statement instead of one per row plus one (MySQL) or two (PostgreSQL).
  - Redis-with-Findex: the index keywords of one object are written concurrently instead of one after the other.
  - In the `locate` micro-benchmark (`create_with_vendor_attrs`, same machine), creating one object takes 42 % less time on SQLite, 58 % less on PostgreSQL, 22 % less on MySQL and 86 % less on Redis-with-Findex. End to end on SQLite (`mise run bench:load --mode key-creation`), the 95th-percentile latency at concurrency 1 drops from 13.5 ms to 2.5 ms and the throughput at concurrency 16 rises from 355 to 425 keys per second.

---

Refs #1777
