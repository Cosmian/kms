## Breaking Changes

### Database
- MySQL/MariaDB: the database server must be MySQL 8.0.4 or later, or MariaDB 10.6 or later (`JSON_TABLE`): on an older server the KMS starts but every object write fails. **Upgrade action:** upgrade the database server before the KMS.

## Features

### Server
- Locate applies every attribute of the request in the database, custom (vendor) attributes, names, usage masks and dates included, through a new `object_attributes` index (SQLite, PostgreSQL, MySQL) or `attr::` keywords (Redis-with-Findex). The index is built at the first start after the upgrade and completed at every start. While a previous release still shares the database (rolling upgrade, cluster), objects it writes are not found by their attributes, and internal lookups such as CRL generation miss them, until this release restarts.
- Locate honours KMIP date ranges: two instances of a Date attribute (KMIP 1.4 §4.9, KMIP 2.1 §6.1.28) match the objects whose attribute lies in the inclusive range.
- A Locate filter on more than 32 tags and attribute values together (custom attributes, names, dates, usage masks, one per leaf) is refused with `Invalid_Field`, like the 32-tag limit: PostgreSQL took 1.0 s to plan 32, 21 s to plan 256 and over 4 minutes for 1024, on a table holding one object. Narrow the filter or split the request.

### CLI
- `ckms locate` accepts `--vendor-attribute VENDOR:NAME=[TYPE:]VALUE` and `--date-range NAME=START..END` (Unix seconds), each repeatable, to locate objects by custom attributes and Date attributes. `TYPE` is `text`, `integer`, `long-integer`, `big-integer`, `bytes`, `boolean`, `date-time` (Unix seconds), `interval` or `date-time-extended`; without it the value is hex bytes. The type is part of the match.
- `ckms attributes set|modify|delete` accept `--attribute-type` (default `bytes`, so existing commands are unchanged) to write custom attributes of the types above.

- Every `ckms` creation command (`sym keys create`, `rsa|ec keys create`, `secret-data create`, `opaque-object create`, and the Covercrypt, PQC, FPE and PGP key commands) accepts a repeatable `--vendor-attribute VENDOR:NAME=[TYPE:]VALUE`: the object is created with all its custom attributes in one request. `ckms attributes set|modify|delete` accept the same repeatable flag, so several custom attributes can be written in one call.

### Web UI
- The Locate page filters by custom attributes (`VENDOR:NAME=[TYPE:]VALUE`) and by Date attribute ranges (`NAME=START..END`), like `ckms locate`.
- The Attribute Set page sets a custom (vendor) attribute of any value type.
- Every creation form (symmetric, RSA, EC, PQC, Covercrypt, FPE, PGP, secret data, opaque object) takes any number of custom attributes (`VENDOR:NAME=[TYPE:]VALUE`), created with the object like `ckms --vendor-attribute`; both keys of a key pair carry them. The Attribute Set page accepts additional custom attributes in the same submission.

### Database
- New `object_attributes` index table. **Upgrade action:** on PostgreSQL multi-region (Spock) deployments wired before this release, run `SELECT spock.repset_add_table('default', 'object_attributes');` on every node after the upgrade, so the new index table replicates. Single-region, MySQL/Galera and Redis deployments need nothing.

## Bug Fixes

### Server
- Locate no longer ignores a filter on a Date attribute: objects that do not carry the requested date no longer match.
- Locate by Certificate Attributes (for example a subject CN) only constrains the fields the request sets: the other fields, empty in the request, no longer have to be empty on the certificate.
- A custom (vendor) attribute holding an empty byte string is no longer rejected with `unknown variant 'Structure'` when sent as JSON TTLV.

## Build
- Add the `locate` Criterion benchmark (`cargo bench -p cosmian_kms_server_database --bench locate`) comparing server-side and client-side filtering on SQLite, PostgreSQL, MySQL and Redis.
