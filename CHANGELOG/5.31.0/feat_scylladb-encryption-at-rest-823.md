## Features

- ScyllaDB encryption at rest (tables and commitlog) with the KMS as KMIP host: new integration page `integrations/databases/scylladb.md` (configuration, verification, troubleshooting).

## Testing

- Added `test:interop:scylladb`, a live test of ScyllaDB (`scylladb/scylla` image, no licence key) against the KMS over KMIP/mTLS: control writes in clear, then `system_info_encryption` and a table with `scylla_encryption_options` using the KMS (`Create`, `Activate`, `Locate`, `Get` + `GetAttributes`), no plaintext in the commitlog or in the encrypted table SSTables, key retrieval after a restart, and failure without the KMS.
