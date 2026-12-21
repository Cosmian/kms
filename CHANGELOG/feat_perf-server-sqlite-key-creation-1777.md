## Features

### Database

- Make object creation cheaper with the Locate attribute index kept, written in the same transaction as the object, so Locate still finds a key right after its Create ([#1777](https://github.com/Cosmian/kms/issues/1777)):
  - SQLite: a dedicated background connection runs the WAL checkpoints, so a commit no longer waits for one. The checkpoint threshold stays at SQLite's default of 1000 pages, and past 4000 pages the writer checkpoints itself. The server opens one more SQLite connection than before.
  - SQLite and PostgreSQL: `idx_object_attributes_name_num` only covers the index rows that hold a number, which removes about two thirds of its writes. MySQL, MariaDB and Percona keep the full index.
  - PostgreSQL and MySQL: the index rows and the version row of an object are written with one statement instead of one per row plus one (MySQL) or two (PostgreSQL).

---

Refs #1777
