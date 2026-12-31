## Bug Fixes

### Database

- Multi-region PostgreSQL (Spock): an object created with the same UID in two regions, as two leaders rotating the same key to `<name>@<generation>` during a split brain do, no longer loses the key material of the row that replication discards. Each `objects` row now carries the identifier of its creation (`creation_id`); the derive trigger of the region whose row loses stages it in the new node-local (not replicated) table `object_creation_conflicts`, and every KMS node publishes it every minute as a Deactivated copy (same key material and owner, no Name, rotation attributes or tags, `ReplacementObjectLink` to the contested UID), logs the two UIDs at ERROR level and increments the new OpenTelemetry counter `kms.region.creation_conflicts.total`. The staged row is deleted in the transaction that writes the copy, so the key material then lives in the copy only: destroying the copy erases it, and a removed copy is not published again. Data encrypted with the discarded key stays decryptable with the copy UID; re-encrypt it, then destroy the copy. Access rights are not copied. Rows written before the upgrade, or while a region runs an older release, are not protected: upgrade every region ([#1906](https://github.com/Cosmian/kms/issues/1906))
  - **Upgrade action:** on a multi-region PostgreSQL deployment, run `ALTER TABLE objects ADD COLUMN IF NOT EXISTS creation_id VARCHAR(36);` on every node before starting this release in any region: Spock discards replicated rows carrying a column the receiving node lacks. `mise run test:db:multi-region-guards` checks it.

### Setup action

- PostgreSQL multi-region (Spock): `object_creation_conflicts` must stay out of the replication set, like `cluster_nodes`. A new deployment runs `SELECT spock.repset_remove_table('default', 'object_creation_conflicts');` on every node after `spock.repset_add_all_tables`. A deployment wired before this release does not replicate the table, unless it was added since (`repset_add_all_tables` run again, or automatic DDL replication): then run the same statement on every node. `mise run test:db:multi-region-guards` (`mr_guard_cluster_tables`) checks it, and the monitoring query `pg_spock_replication_set` and its alert `SpockReplicationSetIncomplete` no longer count the table as missing. Single-region, MySQL/Galera and Redis deployments need nothing.

## Documentation

- Multi-region: document the copies of objects created with the same UID in two regions and the operator procedure ([#1906](https://github.com/Cosmian/kms/issues/1906))

---

Fixes #1906
