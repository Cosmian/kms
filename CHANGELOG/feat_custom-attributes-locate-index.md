## Features

### Server
- Locate applies every attribute of the request in the database, custom (vendor) attributes, names, usage masks and dates included, through a new `object_attributes` index (SQLite, PostgreSQL, MySQL) or `attr::` keywords (Redis-with-Findex). The index is built at the first start after the upgrade and completed at every start. While a previous release still shares the database (rolling upgrade, cluster), objects it writes are not found by their attributes, and internal lookups such as CRL generation miss them, until this release restarts.
- Locate honours KMIP date ranges: two instances of a Date attribute (KMIP 1.4 §4.9, KMIP 2.1 §6.1.28) match the objects whose attribute lies in the inclusive range.

### CLI
- `ckms locate` accepts `--vendor-attribute VENDOR:NAME=HEX` and `--date-range NAME=START..END` (Unix seconds), each repeatable, to locate objects by custom attributes and Date attributes.

### Web UI
- The Locate page filters by custom attributes (`VENDOR:NAME=HEX`) and by Date attribute ranges (`NAME=START..END`), like `ckms locate`.

### Setup action
- PostgreSQL multi-region (Spock) deployments wired before this release: run `SELECT spock.repset_add_table('default', 'object_attributes');` on every node after the upgrade, so the new index table replicates. Single-region, MySQL/Galera and Redis deployments need nothing.

## Bug Fixes

### Server
- Locate no longer ignores a filter on a Date attribute: objects that do not carry the requested date no longer match. A filter on Original Creation Date matches nothing, as the server does not set that attribute on Create.

## Build
- Add the `locate` Criterion benchmark (`cargo bench -p cosmian_kms_server_database --bench locate`) comparing server-side and client-side filtering on SQLite, PostgreSQL, MySQL and Redis.
