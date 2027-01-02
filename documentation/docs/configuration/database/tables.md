# Database tables

This page describes the tables used by the KMS server to persist its data, and the links between them.
It applies to the SQL backends: **SQLite**, **PostgreSQL**, **MySQL**, **MariaDB**, and **Percona XtraDB Cluster**.

The Redis-with-Findex backend does not use relational tables; see [Redis with Findex](./redis.md).

![Database tables and the relations between them](diagrams/tables_schema-relations.svg)

## Overview

The KMS object-store schema has fourteen tables shared by all SQL backends, plus `object_state_events`, `object_state_event_tombstones` and `object_creation_conflicts` on PostgreSQL, and `kms_migration_lock`, `kms_cron_locks` and `kms_cron_leases` on MySQL, MariaDB, and Percona XtraDB Cluster. The optional [PostgreSQL audit backend](#postgresql-audit-database) adds `kms_audit_events` and `kms_audit_control` in its own separate database.

| Table | Purpose |
| ----- | ------- |
| `parameters` | Internal key/value store (migration state, database version, one-time markers) |
| `objects` | KMIP objects (keys, certificates, secrets, and so on) |
| `read_access` | Per-user read permissions granted on objects |
| `tags` | Tags attached to objects, used by `Locate` |
| `object_attributes` | One row per leaf of each object's attributes, so `Locate` filters on any attribute, vendor attributes and date ranges included, without scanning `objects` |
| `crypto_officer_activations` | Records of the Crypto Officer activation ceremony |
| `crls` | Most recently signed CRL per issuer CA (RFC 5280 §5), for CDP serving after restart |
| `ui_session_revocations` | Web UI sessions revoked by logout, shared by every KMS instance on the database |
| `event_subscriptions`, `event_dead_letters` | Webhook subscriptions to key lifecycle events, and the events that could not be delivered |
| `event_expiry_warnings` | Last rotation warning (`expiring` event) sent for each key, so that every instance and region sends it once |
| `gcm_invocations` | Number of AES-GCM invocations with a random IV made with each key (NIST SP 800-38D §8.3) |
| `derivation_reservations` | Every NIST800-108-C key derivation ever made from an HSM master key, so that none is made twice |
| `cluster_nodes` | Recent node heartbeats, KMS version, and elected leader |
| `object_state_events`, `object_state_event_tombstones` | Insert-only object lifecycle log from which `objects.state` is derived (PostgreSQL only) |
| `object_creation_conflicts` | Objects created with the same UID in two regions whose row replication discarded, kept on the node until the server publishes them as Deactivated copies (PostgreSQL only, not replicated) |
| `kms_migration_lock` | Startup migration coordination row (MySQL, MariaDB, and Percona XtraDB Cluster only) |
| `kms_cron_locks` | Row locks of the previous release's scheduled jobs when `GET_LOCK` is refused; no longer used (MySQL, MariaDB, and Percona XtraDB Cluster only) |
| `kms_cron_leases` | Scheduled-job TTL leases (MySQL, MariaDB, and Percona XtraDB Cluster only, when `GET_LOCK` is refused) |

Every PostgreSQL deployment, single- or multi-region, keeps the lifecycle state of objects in the two insert-only tables `object_state_events` and `object_state_event_tombstones`, created at startup, from which `ENABLE ALWAYS` triggers derive `objects.state`. In a multi-region active-active deployment they make the state converge across regions (see [Multi-region active-active PostgreSQL](./postgresql_multi_region.md)).
The links between tables are **logical** relationships (enforced by the application, not by SQL foreign-key constraints).

On a multi-region deployment, which of these tables are replicated, and how Spock (PostgreSQL) or Galera (MySQL) selects them, is explained in [Which tables are replicated](multi_region.md#which-tables-are-replicated).

## objects

The central table. One row per KMIP object.

| Column | Type | Description |
| ------ | ---- | ----------- |
| `id` | `VARCHAR(128)` | Primary key. The object's unique identifier (UID). |
| `object` | `VARCHAR` (PG/SQLite) / `LONGTEXT` (MySQL) | The serialized KMIP object (JSON). |
| `attributes` | `jsonb` (PG) / `json` (MySQL) | The KMIP attributes attached to the object. |
| `state` | `VARCHAR(32)` | The KMIP lifecycle state of the object (for example `Active`, `Destroyed`). |
| `owner` | `VARCHAR(255)` | The user identifier of the object's owner. |
| `wrapping_key_id` | `VARCHAR(128)` | The UID of the key that wraps this object. Self-reference to `objects.id`. |
| `domain` | `VARCHAR(255) NOT NULL DEFAULT ''` | OPA authorization domain stamped from the creator's identity; empty for legacy or domainless objects. |
| `version` | `BIGINT NOT NULL DEFAULT 0` (PG/MySQL) / `INTEGER NOT NULL DEFAULT 0` (SQLite) | Optimistic-lock counter, incremented on every write; key rotation commits only if the version it read is still current. |
| `written_at` | `TIMESTAMPTZ` (PG only, nullable) | Time of the last local write of the row, set by the lifecycle derive trigger and replicated with the row. See **Replication (`written_at`)** below. |
| `creation_id` | `VARCHAR(36)` (PG only, nullable) | Identifier of the creation that wrote the row: a random UUID drawn by the lifecycle derive trigger on a local insert, kept by every update and replicated with the row. See **Replication (`creation_id`)** below. |

**Replication (OPA domain).** All backends. In a cluster the instances share the column. Under Spock the column replicates with the `objects` row (whole-row last-update-wins), so every node must have it before any region starts this release: run the pre-start `ALTER TABLE` of [Multi-region active-active deployment](./multi_region.md) on every node.

**Downgrade (OPA domain).** DEGRADED. The additive column is ignored by older KMS versions, which do not enforce OPA domain policies; disable OPA and verify that standard access rights provide the required authorization before downgrading. On Redis-with-Findex, an older KMS that rewrites an object drops its domain. On every backend, objects created by an older KMS (before the upgrade, or by a node of a previous release in a rolling upgrade) have no domain and are reachable only by their owner and `SuperAdmin` under OPA. To give such an object a domain, re-create or re-import it as a user of that domain.

The following secondary indexes are created on `objects`:

| Index | Columns | Backends |
| ----- | ------- | -------- |
| `idx_objects_owner` | `owner` | all |
| `idx_objects_state` | `state` | all |
| `idx_objects_wrapping_key_id` | `wrapping_key_id` | all |
| `idx_objects_rotate_name` | `RotateName` attribute, `owner` (partial: `RotateName` present) | PostgreSQL, SQLite |
| `idx_objects_rotate_auto` | `state` (partial: `RotateAutomatic` = true) | PostgreSQL, SQLite |
| `idx_objects_type_state` | `ObjectType` attribute, `state` | PostgreSQL, SQLite |

Indexes are created at server startup. On an existing large database, the first start after an upgrade takes proportionally longer, and PostgreSQL blocks writes to `objects` while each new index builds.

**Replication (`written_at`).** PostgreSQL only; MySQL and SQLite do not have the column (Galera certifies writes instead of keeping the last one). In a cluster the instances share the row. Under Spock the column replicates with the row (whole-row last-update-wins). A replicated update is applied without last-update-wins when the local row was last written by replication from the same region, which a lifecycle re-derivation does to a newer local row; the derive trigger then keeps the local row when the incoming `written_at` is older, so an identifier written in two regions before replication settled converges. Only rows rewritten that way (a `written_at` later than the row's own commit timestamp) are compared, so a region whose clock steps back still replicates its updates. The comparison uses the regions' wall clocks (keep them synchronized) and write times rather than commit times: two writes closer than one transaction's duration can still keep different rows. Rows with a NULL `written_at` are not compared. Existing multi-region deployments must add the column on every node before upgrading any region (see [Multi-region active-active deployment](./multi_region.md#which-tables-are-replicated)).

**Downgrade (`written_at`).** SAFE for single-node and cluster deployments: the previous release writes `objects` with explicit column lists and ignores the column. A previous release that reinstalls its own derive trigger stops maintaining `written_at`; rows it updates keep their previous value and rows it creates have none (NULL, not compared), so in a multi-region deployment the same-identifier case above can diverge again, as documented for the lifecycle triggers below. Upgrade every region before relying on convergence.

**Replication (`creation_id`).** PostgreSQL only; MySQL and SQLite do not have the column. A local insert draws the value unless the writer sets it (the server sets it only on the copies described in [`object_creation_conflicts`](#object_creation_conflicts)); no statement of the KMS updates it, and an upsert of an existing row keeps it. The value is not secret. Under Spock it replicates with the row. When a replicated update carries a `creation_id` different from the local row's, the same UID was created independently in two regions, for example by two leaders rotating the same key to `<name>@<generation>` during a split brain: the derive trigger stages the row that convergence discards in `object_creation_conflicts`. Rows with a NULL `creation_id` (written before the upgrade, or by an older release) are not compared. Each lifecycle event records the `creation_id` of the row it was written for, and only the events of the row's creation apply to it (see [`object_state_events`](#object_state_events-and-object_state_event_tombstones)). The column is added at startup by `ADD COLUMN IF NOT EXISTS` (no table rewrite). On Spock the DDL is not replicated, and Spock discards a replicated row carrying a column the receiving node lacks: existing multi-region deployments must add the column on every node before upgrading any region (see [Multi-region active-active deployment](./multi_region.md#which-tables-are-replicated)).

**Downgrade (`creation_id`).** SAFE for single-node and cluster deployments: the previous release writes `objects` with explicit column lists and ignores the column. Started on a database this release wrote, the previous release leaves the schema and the triggers untouched (newer compatible writer), so the derive trigger keeps drawing `creation_id` and staging discarded creations; the copies are published at the next start of this release. A database that runs an older release's derive trigger (a region not upgraded yet) draws no `creation_id`: rows created there have none (NULL, not compared), so in a multi-region deployment a UID created in two regions while releases are mixed is converged as before, without keeping the discarded row. Upgrade every region before relying on this protection.

**Downgrade (Usage Limits).** The current release consumes the KMIP `Usage Limits` budget of an object by decrementing `UsageLimitsCount` and never changes `UsageLimitsTotal`, the configured budget; both are stored in the `attributes` column and in the key block attributes. The remaining budget is the smaller of the Count and the Total, or the Total when the Count is absent. Releases before it ignore the Count and decrement and enforce the Total only. After an upgrade, objects written by such a release therefore keep their remaining budget, including those carrying a stale Count above their decremented Total. The downgrade verdict is DEGRADED:

- An earlier release grants every usage-limited object its full Total again, including objects the current release has exhausted, unless the procedure below runs first.
- Mixed-version operation (an earlier release and the current release serving the same database, for example during a rolling restart) is not supported for usage-limited objects: the two releases cannot share one representation of the budget, and the earlier release ignores the consumption recorded by the current release.

To downgrade without restoring spent budgets:

1. Quiesce all writers: stop client traffic and every server instance except one current-release instance, reachable only by the administrator.
2. For each object that carries a `UsageLimits` attribute, read it with `ckms attributes get --id <UID> --attribute UsageLimits` and compute the remaining budget: the smaller of `UsageLimitsCount` and `UsageLimitsTotal`, or `UsageLimitsTotal` when the Count is absent.
3. As the object owner, or a user granted `ModifyAttribute` on the object, send a KMIP `ModifyAttribute` request whose `NewAttribute` is `UsageLimits` with the same `UsageLimitsUnit` and `UsageLimitsTotal` set to the remaining budget, as JSON TTLV to the `/kmip/2_1` endpoint (see [The JSON TTLV KMIP API](../../kmip_support/json_ttlv_api.md)). The server sets the Count to the new Total. `ckms attributes set` and `ckms attributes modify` cannot set `Usage Limits`.
4. Verify with `ckms attributes get --id <UID> --attribute UsageLimits` that `UsageLimitsTotal` and `UsageLimitsCount` both equal the remaining budget, back up the database, stop the last current-release instance, then start the earlier release.

After upgrading again, the Total the earlier release decremented caps the remaining budget, so its consumption is kept.

**Downgrade (MySQL).** SAFE. No storage change: an older node writes the state and the payload without the lifecycle join and the Destroyed guard, as before.

**Downgrade (Certificate Subject/Issuer attributes).** DEGRADED. The `attributes` column of a certificate registered, imported or certified by this release holds the 24 KMIP `Certificate Subject *` / `Certificate Issuer *` items (`CertificateSubjectCN` … `CertificateIssuerDNQualifier`), set from the certificate unless the client supplied them. Releases before 5.32.0 ignore these keys when reading and drop them when they rewrite the row (any attribute update). Get Attributes of this release derives the same items from the certificate when they are absent, so only a client-supplied value that differs from the certificate is lost; but Locate by these items no longer finds a certificate whose row an older release rewrote, until it is re-registered. The X.509 Certificate Issuer/Subject Structures are computed on read and never stored.

**Downgrade (Application Specific Information).** DEGRADED. KMIP 2.1 §4.4 permits several `ApplicationSpecificInformation` instances on an object. An object with zero or one instance is stored exactly as before: one instance is a JSON object in the `attributes` column, in the key block attributes of the `object` column and in the Redis-findex attributes. An object with two or more instances stores them as a JSON array there, and as repeated TTLV elements inside a key block wrapped by the server KEK. Releases up to 5.31.0 cannot read such an object: Get, Get Attributes, Export, Locate results that load it and cryptographic operations on it fail for that object, also while releases are mixed during a rolling upgrade. Only this release can create such objects. Before downgrading, list them (SQLite `SELECT id FROM objects WHERE json_type(attributes, '$.ApplicationSpecificInformation') = 'array'`, PostgreSQL `SELECT id FROM objects WHERE jsonb_typeof(attributes -> 'ApplicationSpecificInformation') = 'array'`, MySQL `SELECT id FROM objects WHERE JSON_TYPE(JSON_EXTRACT(attributes, '$.ApplicationSpecificInformation')) = 'ARRAY'`, Redis-findex: Locate by each namespace) and reduce each to one instance with `DeleteAttribute` (Current Attribute) on this release. No schema change: the column values replicate as they are in clusters and multi-region deployments.

**Row binding.** When the server `key_encryption_key` (KEK) is configured, the wrapped plaintext of every
object it protects carries the vendor attribute `x-cosmian-stored-uid` (vendor `cosmian`), the UID of the
row, in the key value attributes, and the wrapping uses the TTLV encoding. This is a KMIP vendor
attribute because the binding must sit inside the wrapped key block and KMIP has no attribute for it;
see [Vendor Attributes](../../kmip_support/vendor_attributes.md). The server refuses to
unwrap an object whose binding is missing or names another row, so a ciphertext copied from one row to
another (same or different owner) is no longer served. Objects wrapped by an explicit user wrapping key
are not concerned. The binding covers the UID only: a database writer who can change `owner` can also add
`read_access` rows, so binding the owner would protect nothing.

The binding is only as strong as the integrity of the KEK wrapping. It holds with an AES KEK (AES key wrap,
AES key wrap with padding, AES-GCM, including an HSM AES KEK). With an RSA KEK, anyone who holds the
public key can build a ciphertext, so the binding does not stop a database writer who forges one.
An RSA KEK wraps with `CKM_RSA_AES_KEY_WRAP` (RSA-OAEP of an ephemeral AES-256 key, then AES key wrap with
padding), so neither the UID length nor the key type is limited. An HSM RSA KEK builds it from the HSM's RSA-OAEP,
and uses plain RSA-OAEP while the object fits one block (190 bytes with a 2048-bit key and SHA-256).

On the first start with a KEK (or after `key_encryption_key` changes), the server wraps again, bound to
their row, the objects wrapped by the KEK that carry no binding (query `select-ids-wrapped-by`), then
records `kek_row_bound` = KEK UID so later restarts skip the scan. On PostgreSQL and MySQL/MariaDB HA
clusters, concurrent replicas wait for that marker before serving traffic (multi-replica HA is not
supported on SQLite or Redis-with-Findex; see [High availability](../../installation/high_availability_mode.md#rules-common-to-profiles-2-to-5)).
The scan trusts the rows it finds at that moment: it cannot tell a ciphertext moved before the first
start of this version from a genuine row. An object bound to another row is left unchanged and fails on
read. Without a KEK, objects are stored in clear and are not bound.

**Downgrade (row binding).** BREAKING for mixed-version operation, DEGRADED for a downgrade (verdict of
`/kms-db-compat`; the change needs the approval given in
[issue #1519](https://github.com/Cosmian/kms/issues/1519)).

- No table, column or query used by the previous release changes. The previous release unwraps a bound object
  with the TTLV encoding recorded in its key wrapping data, and returns the key material unchanged, but the
  unwrapped key value keeps the attribute `x-cosmian-stored-uid`. The previous release does not reattach
  the stored attributes to a key value that has attributes, so a bound object that is itself used by the
  previous release to wrap or unwrap other keys is refused with a missing usage mask.
- Rows the previous release writes carry no binding. Once `kek_row_bound` is set, this version skips the
  startup scan and refuses those rows with `key material is not bound to this row` until `kek_row_bound` is
  deleted (`DELETE FROM parameters WHERE name = 'kek_row_bound';` on SQLite, PostgreSQL and MySQL,
  `DEL kms::parameter::kek_row_bound` on Redis-with-Findex) and this version is restarted: do not run both
  versions at once on one database with a KEK (rolling upgrades are not supported).
- To downgrade, stop every instance of this version and start the previous release. Before upgrading back,
  stop the previous release and delete `kek_row_bound` (see above) if the previous release wrote any
  KEK-wrapped objects, so starting this version binds them.
- A software RSA KEK wraps with `CKM_RSA_AES_KEY_WRAP`, which the previous release reads. An HSM RSA KEK keeps RSA-OAEP
  for an object that fits one block; a larger object (long UID, RSA private key) is wrapped with
  `CKM_RSA_AES_KEY_WRAP`, which the previous release cannot read from an HSM KEK: the previous release could not store
  these objects, so a downgrade needs the pre-upgrade backup when such rows exist.
  `key_encryption_key_wrapping_algorithm = "rsa-aes-key-wrap"` is opt-in because of this: objects wrapped by an HSM
  RSA KEK while it is set use `CKM_RSA_AES_KEY_WRAP` whatever their size (the HSM then receives only the ephemeral
  AES key), so the previous release cannot read them. At the first start with it, a startup pass re-wraps every plain RSA-OAEP row of that key encryption key the same way (marker `kek_rsa_aes_rewrapped`), so after that start no row of the key encryption key is readable by the previous release. Objects wrapped with `ecdh-aes-key-wrap` (stored as `e_pk ‖ wk`, algorithm `ECDH`) cannot be read by the previous release either.
  If the previous release ran again on this database and wrote plain RSA-OAEP rows, delete `kek_rsa_aes_rewrapped`
  (same statements as `kek_row_bound`) before starting this version again, so the startup pass re-wraps them.

**Downgrade (key disable).** DEGRADED for a disabled key. Disabling a key stores the vendor attribute `x-cosmian-disabled` (vendor `cosmian`) in the object attributes (the `attributes` column, or the attributes stored beside the object in Redis-findex), which are authoritative, plus the system tag `_disabled`, which only serves lookups. The key block and its embedded attributes are not modified, so the flag is never read from them. No table, column or index changes and the key material is never modified. An older KMS ignores the attribute: it does not refuse a disabled key, so a downgrade silently re-enables every disabled key. Enable the keys first (`ckms locate --tag _disabled` lists them; `ckms sym keys enable --tag _disabled` enables them) or accept that they are usable again. Mixed-version operation is not supported while a key is disabled: an older instance serving the same database ignores the flag.

**Replication (key disable).** The flag is part of the `objects` row (attributes and tags), so it is visible to every instance of a cluster as soon as it is committed. An instance caches objects in memory; it revalidates a cached object at most every 2 seconds against the database and drops it when its state, `sensitive` flag or disabled flag changed, so a disable takes effect on every cluster node within about 2 seconds. Conflict class: last-update-wins on the `objects` row, accepted because disable and enable are both explicit administrator decisions on one key (the later commit wins). Under Spock or Galera the flag crosses regions with the row, so a region can still use a disabled key for the replication lag; do not claim cross-region immediacy. No new table: nothing to add to the replication set.

**Downgrade (HSS/LMS keys).** DEGRADED. HSS/LMS public keys (non-FIPS builds) store the Cryptographic Algorithm `HSS_LMS` (`0x8880000A`) in the `object` and `attributes` columns. No table, column or index changes. Releases before 5.32.0 cannot deserialize these rows: Get, Export and Signature Verify of an HSS/LMS key fail, and so does any Locate whose result includes one (for example an unfiltered `ckms locate` by the key owner), also on the older nodes while releases are mixed in a rolling upgrade. The older release never rewrites these rows, so they are intact after upgrading again. Before downgrading, export each HSS/LMS key (`ckms locate --algorithm HSS_LMS`, then `ckms pqc keys export -f raw`), destroy it, and re-import it with `ckms pqc keys import -f hss-lms-pub` after upgrading again.

**Replication (HSS/LMS keys).** The keys are ordinary rows of the replicated `objects` table. Verification writes nothing: there is no LMS state counter to keep consistent across instances or regions, which is why the KMS is verify-only.

## read_access

Stores the operations that a given user is allowed to perform on a given object.

| Column | Type | Description |
| ------ | ---- | ----------- |
| `id` | `VARCHAR(128)` | The object UID. References `objects.id`. |
| `userid` | `VARCHAR(255)` | The user identifier granted access. |
| `permissions` | `json` | The operations granted to the user, serialized as JSON. |

The pair (`id`, `userid`) is unique.
In PostgreSQL (converted at startup) and MySQL (since 5.14.0), it is the composite `PRIMARY KEY (id, userid)` (providing valid `REPLICA IDENTITY` for logical replication); in SQLite it is declared `UNIQUE (id, userid)`.

A secondary index `idx_read_access_userid` is created on `userid`.

**Downgrade.** SAFE. The PostgreSQL primary key covers the columns of the previous unique constraint, and an older KMS always writes both columns. Its `ON CONFLICT (id, userid)` is served by the key.

## tags

Stores the tags attached to objects. Tags are used to locate objects by tag.

| Column | Type | Description |
| ------ | ---- | ----------- |
| `id` | `VARCHAR(128)` | The object UID. References `objects.id`. |
| `tag` | `VARCHAR(255)` | A single tag. |

The pair (`id`, `tag`) is unique.
In PostgreSQL (converted at startup) and MySQL (since 5.14.0), it is the composite `PRIMARY KEY (id, tag)` (providing valid `REPLICA IDENTITY` for logical replication); in SQLite it is declared `UNIQUE (id, tag)`.

A secondary index `idx_tags_tag_id` on (`tag`, `id`) supports Locate-by-tags lookups.

**Downgrade.** SAFE. The PostgreSQL primary key covers the columns of the previous unique constraint, and an older KMS always writes both columns.

## object_attributes

Index of the attributes of every object, used by `Locate` to apply *all* the attributes of a request (names, usage masks, dates, [custom attributes](../../kmip_support/attributes.md)) in SQL instead of in the client. It is derived data: the source of truth stays `objects.attributes`.

| Column | Type | Description |
| ------ | ---- | ----------- |
| `id` | `VARCHAR(128)` | The object UID. References `objects.id`. |
| `name` | `VARCHAR(255)` | Dotted path of the attribute leaf (`Name.NameValue`, `ActivationDate`), or `Attribute:<vendor byte length>:<vendor>:<name>` for a custom attribute. |
| `inst` | `INTEGER` | Instance number of a multi-instance attribute, so the leaves of one requested structure match the same stored instance. |
| `value` | `VARCHAR(191)` | The leaf as text. A longer value, or one starting with `#` or ending with a space, is stored as `#` and its SHA-256 in hex. |
| `num` | `BIGINT` | The leaf as an integer when it is one (dates in seconds, masks), for range, bit-mask and `>=` tests. |
| `seq` | `INTEGER` (SQLite, row id) / `BIGINT AUTO_INCREMENT` (MySQL, MariaDB, Percona) | Insertion order of the row. Not present on PostgreSQL. |

A `name` longer than 255 bytes, starting with `#` or ending with a space is hashed the same way. Hashing a trailing space keeps comparisons exact on MySQL and MariaDB, whose `utf8mb4_bin` collation ignores trailing spaces (`'a' = 'a '`).

On PostgreSQL, the primary key is (`id`, `name`, `inst`, `value`). On SQLite it is `seq` and (`id`, `name`, `inst`, `value`) is a unique constraint; on MySQL, MariaDB and Percona it stays (`id`, `name`, `inst`, `value`), with an extra key on `seq`.

The secondary indexes `idx_object_attributes_name_value` and `idx_object_attributes_name_num` serve equality and range probes, and hold `id` so that Locate reads only the index. Their entries are kept in insertion order, so a new object adds its entries at the end of each (`name`, `value`) instead of at a random place keyed by its UUID; this keeps object creation fast on large databases:

| Backend | `idx_object_attributes_name_value` | `idx_object_attributes_name_num` |
| ------- | ---------------------------------- | -------------------------------- |
| PostgreSQL | (`name`, `value`) `INCLUDE (id)` | (`name`, `num`) `INCLUDE (id)` `WHERE num IS NOT NULL` |
| SQLite | (`name`, `value`, `seq`, `id`) | (`name`, `num`, `seq`, `id`) `WHERE num IS NOT NULL` |
| MySQL, MariaDB, Percona | (`name`, `value`, `seq`, `id`) | (`name`, `num`, `seq`, `id`) |

PostgreSQL orders the entries of equal keys by their physical row location, which is close to insertion order. MySQL, MariaDB and Percona have no partial indexes, so there `idx_object_attributes_name_num` covers every row.

At startup, a table or indexes created by a development build with the previous layout are rebuilt: on SQLite, MySQL, MariaDB and Percona the table is dropped, recreated and reindexed from `objects`; on PostgreSQL only the two indexes are dropped and recreated. A `_version` row per object records the `objects.version` the rows were derived from.

The table is created, and rebuilt for the objects whose `_version` row is missing or stale, at startup; the first start after an upgrade reindexes every object once.

The startup rebuild does not detect a change of the row format: rows written by an unreleased development build from before the current `name` and `value` encoding (the vendor byte length in a custom attribute name, the hashing of a value starting with `#` or ending with a space) are kept until their object is updated. Until then, a Locate by a Vendor Attribute, or by such a value, misses those objects. No release wrote the older format. Recover with `DELETE FROM object_attributes;` and a restart, which reindexes every object.

**Downgrade.** DEGRADED. A previous KMS ignores the table; objects it writes or updates have no current `_version` row and are reindexed at the next start of this release. While a previous release still shares the database (rolling upgrade, cluster), a Locate served by this release does not find those objects by their attributes, and may still match their previous attributes, until this release restarts; internal lookups that filter by attribute, such as CRL generation (certificates and their links), miss them too, so do not generate CRLs while releases are mixed. Residual: an object deleted then re-created under the same UID by a previous release can keep stale rows; recover with `DELETE FROM object_attributes;` and a restart.

**Replication.** Derived data written in the same transaction as the object, read by every instance that locates objects.
*Cluster (several KMS instances on one database):* shared, nothing is kept in process memory.
*PostgreSQL multi-region (Spock):* replicated with the other `public` tables, as insert and delete of rows keyed by object UID. An object created in one region is found by its custom attributes in the others once its rows have replicated (asynchronous lag). Two regions that update the same object while partitioned each replace the index rows of that object: the object row is last-update-wins, but the index rows of both updates can remain until the object is next updated, so a Locate on a value of the losing update can return the object in the meantime. The primary key gives `REPLICA IDENTITY DEFAULT`. On a deployment wired before this release, run `SELECT spock.repset_add_table('default', 'object_attributes');` on every node (see [Which tables are replicated](multi_region.md#which-tables-are-replicated)).
*MySQL / Galera:* replicated synchronously like every InnoDB table with a primary key. `seq` values are interleaved per node (`wsrep_auto_increment_control`); they only order index entries, so gaps and interleaving are harmless.
*Redis with Findex:* there is no table; the same leaves are Findex keywords (`attr::` prefix) in the shared Redis database, indexed in the same write as the object. The backfill of the keywords of objects written by an older KMS runs at every start, so a restart repairs the objects an older release wrote in the meantime.

## parameters

A generic key/value store used internally by the KMS for database metadata.

| Column | Type | Description |
| ------ | ---- | ----------- |
| `name` | `VARCHAR(128)` | Primary key. The parameter name. |
| `value` | `VARCHAR(256)` | The parameter value. |

Known parameters:

| `name` | Meaning |
| ------ | ------- |
| `db_state` | Database migration state (`"ready"` or `"upgrading"`). |
| `db_version` | KMS version the database was last migrated to. |
| `upgrading_to` | Target KMS version recorded before the upgrade runs application DDL or data migrations and removed on completion. KMS binaries that read it can refuse startup after a newer upgrade stopped before advancing `db_version`. |
| `attributes_jsonb_converted` | PostgreSQL-only marker recording that `objects.attributes` was converted to `jsonb`. |
| `min_compatible_version` | Oldest KMS release able to serve this database; startup is refused only when it is newer than the binary (`db_version` is the fallback when it is absent). Never lowered. |
| `wrapping_key_id_backfilled` | One-time marker recording that the `objects.wrapping_key_id` backfill completed. |
| `kek_row_bound` | UID of the `key_encryption_key` under which every stored object is bound to its database row. Written only by a startup pass that hit no error (rows bound to another row are logged, not retried), so the scan is skipped while the UID is unchanged and rerun after a KEK change. On Redis-Findex it is stored AES-256-GCM encrypted under `kms::parameter::kek_row_bound`. Delete it (`DELETE FROM parameters WHERE name = 'kek_row_bound';` on SQL, `DEL kms::parameter::kek_row_bound` on Redis-Findex) to force a new scan after an older server ran on the database. |
| `kek_rsa_aes_rewrapped` | UID of the HSM RSA `key_encryption_key` whose plain RSA-OAEP rows were all re-wrapped with `rsa-aes-key-wrap`. Written only by a startup pass that hit no error; set to the empty string when the key encryption key no longer uses `rsa-aes-key-wrap`, so a later switch reruns the pass. The `rewrap-rsa-aes-key-wrap` lock serializes the pass between replicas. |
| `kek_migrated_from` | UID of the previous `key_encryption_key` whose stored objects were all re-wrapped under the current one (`previous_key_encryption_key`, or the UID read from `kek_row_bound`). Written only by a startup pass that hit no error, so the scan is skipped while it names the previous KEK. The `migrate-key-encryption-key` lock serializes the pass between replicas. |
| `certificate_serial_tag_backfilled` | One-time marker recording that the `_serial=<HEX>` tag backfill for existing certificates completed. |
| `stored_state_synced` | One-time marker recording that the `StoredStateSync` startup step (lifecycle `State` written into the stored attributes and key-block attributes) completed. |
| `kv_metadata_uid_key` | Hex-encoded 32-byte key initialized by the leader region at startup; followers only read it after replication. It derives internal identifiers for the [KV secret store](../secret_backends.md#internal-record-identifiers) and SSH CA/role records. On Redis-Findex it is stored AES-256-GCM encrypted under `kms::parameter::kv_metadata_uid_key`. |
| `certificate_expiry_last_scan` | RFC 3339 time of the last [certificate expiry scan](../event-notifications.md#certificate-expiry-warnings), written by the node that ran it (leader region only). It makes each warning threshold fire once per certificate across restarts and cluster nodes. Older servers ignore it (downgrade safe); deleting it repeats, at the next scan, the warnings of the certificates already inside a window. |

**Downgrade (`min_compatible_version`, `upgrading_to`).** After a completed upgrade, a rollback inside the compatibility window leaves `db_version` and the schema untouched. While `db_state = "upgrading"`, an older binary that reads `upgrading_to` refuses startup if the recorded target is newer than the binary, even before `db_version` advances. The original 5.30.0 release does not read this marker. After an interrupted upgrade, resume with the same or a newer release, or restore the cold pre-upgrade backup before starting an older binary (see [Interrupted upgrades](../../installation/upgrading/database_migrations.md#interrupted-upgrades)).

**Replication.** Both parameters are shared `parameters` rows keyed by `name` (Redis uses shared metadata keys). The startup lock serializes writes against one database; `min_compatible_version` is never lowered, and `upgrading_to` is removed on completion. No Spock setup change is needed for the existing table, but replication lag can hide a marker written in another region. Follow the [deployment requirements](../../installation/upgrading/database_migrations.md#multiple-instances-and-high-availability) rather than relying on cross-region lock or marker visibility.

**Replication (`kek_row_bound`).** On PostgreSQL and MySQL/MariaDB clusters sharing one database, the `bind-stored-objects` lock serializes the startup scan so one replica binds the rows while the others wait for `kek_row_bound`. On a multi-region PostgreSQL/Spock deployment, the lock is local to each region's database while `objects` and `parameters` replicate asynchronously: stop all `<= 5.29.x` writers in every region and let Spock replication catch up before starting this version (or changing `key_encryption_key`), otherwise a region that finishes first replicates `kek_row_bound` before remote unbound rows arrive and causes other regions to skip them. If a row was missed that way, delete `kek_row_bound` on each region after replication catches up and restart.

**Downgrade (`kek_rsa_aes_rewrapped`, `kek_migrated_from`).** Both markers are ignored by the previous release (it reads no `parameters` row it does not know), and no table, column or query changes. `kek_rsa_aes_rewrapped`: see the HSM RSA paragraph of the row-binding downgrade above (rows re-wrapped with `rsa-aes-key-wrap` are not readable by the previous release; delete the marker after the previous release wrote plain RSA-OAEP rows). `kek_migrated_from`: the objects it covers were re-wrapped under the current KEK and bound to their row, so the previous release can read them only while it runs with that KEK; objects it writes under the previous KEK are not migrated until the marker is deleted (same statements as `kek_row_bound`) and this version restarts.

**Replication (`kek_rsa_aes_rewrapped`, `kek_migrated_from`).** Both are shared `parameters` rows (primary key `name`; on Redis-with-Findex, shared metadata keys), written once at startup, idempotent, with *last-update-wins* semantics (a marker holds a KEK UID that every node computes identically). On PostgreSQL and MySQL/MariaDB clusters, the `rewrap-rsa-aes-key-wrap` and `migrate-key-encryption-key` locks serialize each pass while other replicas wait for the marker. On a multi-region PostgreSQL/Spock deployment, the locks are local to each region's database and the markers replicate asynchronously: as for `kek_row_bound`, let replication catch up before starting this version in every region, otherwise a region that finishes first can replicate a marker before the remote rows arrive, and the other regions skip them. No new table, so no `spock.repset_add_table` is needed; on Galera the rows replicate synchronously. Lag window: the replication delay of Spock; no security decision depends on these markers.

**Downgrade (`stored_state_synced`).** DEGRADED, cosmetic. An older KMS reads the lifecycle state from the `objects.state` column (the stored attribute `State` only matters while the column is `PreActive`) and ignores the marker, so the rewritten JSON is harmless. The database keeps `db_version` at this version, so the step does not run again on a later upgrade, and state JSON that the older KMS let lag stays as it is. The swapped-role gate run (`mise run test:db:upgrade --backend sqlite --old-kms <this build> --new-kms <5.29.0 build>`) fails at the first `GetAttributes` of `mig_kek` with `one or more objects already exist`; it fails identically when the old server is the unmodified `develop` build, so the failure is not caused by this step (its cause was not investigated), and the run cannot confirm the state-JSON rewrite on its own. The claim above comes from reading the 5.29.0 read path, not from a passing downgrade run.

**Replication (`stored_state_synced`).** The step adds no table, column or key, and the marker lives in `parameters`, in the shared database. On SQLite, PostgreSQL and MySQL it reads each row, then rewrites `objects.object` and `objects.attributes` with an `UPDATE` guarded by the `object`, `attributes` and `state` values it read, so a row another client or instance of the same database rewrote in between is left unchanged and keeps the stored `State` JSON that writer produced. The guard cannot see a write that has not reached the local node yet: under Spock (asynchronous replication) a remote region's write can still be overwritten by the sync, so stop every other region's writers before the first start of this version; Galera certifies writes synchronously, so the guard covers it. Redis-with-Findex has no guard: its sync rewrites the object, attributes and tags it scanned, so stop all other instances before the first start of this version. The step runs under the startup migration lock, which serializes migrating instances but not instances already serving requests. On PostgreSQL the step runs in one transaction, which can be long on a large `objects` table. No Spock command is required after the upgrade.

## `kms_migration_lock`

Used on MySQL, MariaDB, and Percona XtraDB Cluster to serialize startup migrations across concurrently starting KMS instances.

| Column | Type | Description |
| ------ | ---- | ----------- |
| `id` | `TINYINT` | Primary key (contains a single coordination row `id = 1`). |

## `kms_cron_locks`

Used by KMS versions before 6.0 on MySQL, MariaDB, and Percona XtraDB Cluster when the server refuses `GET_LOCK` (Galera): a scheduled job held its row `FOR UPDATE NOWAIT` in an open transaction, which excluded only the KMS nodes connected to the same database node. The current KMS no longer reads or writes it (see [`kms_cron_leases`](#kms_cron_leases)) but still creates it at startup (`CREATE TABLE IF NOT EXISTS`).

| Column | Type | Description |
| ------ | ---- | ----------- |
| `name` | `VARCHAR(128)` | Primary key: the job lock name. |

**Downgrade.** An older KMS ignores this table; the only effect is that its scheduled jobs run on every node, as before this table existed.

## `kms_cron_leases`

Used on MySQL, MariaDB, and Percona XtraDB Cluster when the server refuses `GET_LOCK` (Galera). A scheduled job takes a committed, replicated lease on its row, so the job runs on one KMS node of the whole cluster, whichever database node it is connected to. The running job renews the lease every 100 seconds; a holder that dies loses it after 300 seconds. Times come from the clock (`CURRENT_TIMESTAMP(6)`) of the database node running each statement: keep the Galera nodes NTP-synchronised. Created at startup (`CREATE TABLE IF NOT EXISTS`).

| Column | Type | Description |
| ------ | ---- | ----------- |
| `name` | `VARCHAR(128)` | Primary key: the job lock name. |
| `holder` | `VARCHAR(64)` | Random identifier of the lease holder (a new one per acquisition). |
| `expires_at` | `DATETIME(6)` | Instant after which another node may take the lease over. |

**Downgrade.** SAFE. An older KMS ignores this table; its scheduled jobs then use `kms_cron_locks` again (one node per database node, as before). During a rolling upgrade, nodes of different versions do not exclude each other: the coordination is degraded until every node runs 6.0.

## crypto_officer_activations

Records the Crypto Officer activation ceremony.
One row is added each time the Crypto Officer role is activated via a split-key ceremony.

| Column | Type | Description |
| ------ | ---- | ----------- |
| `activated_at` | `TIMESTAMP` | When the activation was created (defaults to `CURRENT_TIMESTAMP`). |
| `sealed_record` | `TEXT` | The sealed record produced by the activation ceremony (AES-256-GCM encrypted). |
| `revoked_at` | `TIMESTAMP` | When the activation was revoked, or `NULL` while still active. |
| `revoked_by` | `VARCHAR(255)` | The user who revoked the activation. |

In MySQL, an additional `id INTEGER PRIMARY KEY AUTO_INCREMENT` column is added.
In PostgreSQL, an `id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY` column is added to provide valid `REPLICA IDENTITY` for logical replication. The KMS fills it with a random 64-bit value; the identity default is only used by an older KMS.
In SQLite there is no explicit `id` column; the active activation is the latest row where `revoked_at IS NULL`.
Revocation erases `sealed_record` (empty string); a record is valid only for the user it was sealed for. At startup, records revoked by an older KMS are erased too.

**Replication.** Instances of a cluster share one database. In a multi-region PostgreSQL (Spock) deployment, only the leader region writes activations, and other regions see them after the replication lag. Each node has its own identity sequence and Spock does not replicate sequences, so the KMS sets a random `id`: rows written by different regions never collide, after a leader-region change or while the regions are partitioned. In MySQL (Galera), `AUTO_INCREMENT` values are interleaved per node (`wsrep_auto_increment_control`, on by default).

**Downgrade.** SAFE. The schema is unchanged; an older KMS lets the identity default fill `id`, inserts with an explicit column list and never reads revoked rows (`revoked_at IS NULL` filter), so their emptied `sealed_record` is ignored. Rows an older KMS revokes keep their sealed record until the next start of this version. While an older KMS is the leader, a leader-region change can again make its first activation fail with `Object_Already_Exists`.

**Accepted residual risk.** The sealed record is not bound to the time of the activation: a database writer who
copied an active `sealed_record` can insert it again for the same user after the activation was revoked, and
reactivate the role. Restrict write access to this table and audit its changes. See
[issue #1519](https://github.com/Cosmian/kms/issues/1519).

## `object_state_events` and `object_state_event_tombstones`

PostgreSQL only. Insert-only lifecycle log from which `objects.state` is derived by `ENABLE ALWAYS` triggers (see [State conflict resolution](./postgresql_multi_region.md#state-conflict-resolution-lifecycle-event-log)). Both tables have a UUID primary key and are never updated. The `attributes` and `creation_id` columns are added at startup (`ALTER TABLE … ADD COLUMN IF NOT EXISTS`).

| Column | Type | Description |
| ------ | ---- | ----------- |
| `event_id` | `UUID` | Primary key of the event. |
| `object_id` | `VARCHAR(128)` | The `objects.id` the event applies to. |
| `state` | `VARCHAR(32)` | The lifecycle state recorded. |
| `object` | `VARCHAR` | For `Destroyed` events, the zeroized object JSON snapshot; otherwise `NULL`. |
| `wrapping_key_id` | `VARCHAR(128)` | For `Destroyed` events, the wrapping key id snapshot; otherwise `NULL`. |
| `recorded_at` | `TIMESTAMPTZ` | When the event was recorded. |
| `attributes` | `JSONB` | For `Deactivated`, `Compromised`, `Destroyed` and `Destroyed_Compromised` events, the `objects.attributes` snapshot of the writing transaction, from which the merge trigger rebuilds the attributes of a row after a multi-region conflict; otherwise `NULL`, and `NULL` in events written by an older KMS. |
| `creation_id` | `VARCHAR(36)` | `objects.creation_id` of the row when the event was written: the event applies only to that creation of the UID. `NULL` in events written by an older KMS, which apply to every creation. |

`object_state_event_tombstones` holds only `event_id UUID PRIMARY KEY`: an event listed there no longer counts (used by backward transitions such as batch UNDO).

Applying a lifecycle event or a tombstone locally also advances `objects.version`: conditional writes using a snapshot from before that transition fail with a conflict.

**Replication.** Both tables are insert-only and replicated. The apply triggers advance `objects.version` on local writes; in replication apply sessions the `_rederive` constraint triggers re-derive `objects.state` without changing the version or `objects.written_at`, and rewrite the row only when the derived state changes, is Destroyed, or its `attributes` need the conflict rebuild below. The deferred `trg_objects_attributes_remerge` trigger re-checks that rebuild at the commit of every replicated `objects` write, including writes without a state event. An object created with the same UID in two regions before either creation replicated converges on the later commit in every region, and on the later write when either region writes it again before replication settles (see `objects.written_at` and [Multi-region active-active deployment](./multi_region.md#operating-notes)). An event counts only for the creation it was written for (same `creation_id`, or `NULL` on either side): a Revoke or Destroy that a region made on its own creation of such a UID does not reach the row that convergence kept, and the published copy of the discarded creation keeps the state that creation reached (see [`object_creation_conflicts`](#object_creation_conflicts)). The column replicates with the event, so every node must have it before any region starts this release (the pre-start `ALTER TABLE` of [Multi-region active-active deployment](./multi_region.md#which-tables-are-replicated)).

**Attribute rebuild (#1933).** In a replication apply session, when a row's `State` attribute contradicts the merged end-of-life state and another end-of-life write was concurrent with the deciding one, the trigger rebuilds `objects.attributes` from the event snapshots and marks the `object_attributes` rows of the object stale (they are rebuilt at the next start or write). The deciding snapshot only fills what the row lacks, then its own state date (and, for a revocation, its reason) applies, so the other region's later edits are kept. The rebuild never removes keys: an attribute deleted between two snapshots can come back. Concurrency is detected from the state dates, which have a one-second resolution: two end-of-life writes of different regions with the same date are taken as sequential and not rebuilt. Single-region deployments only pay for the snapshot stored with each `Deactivated`, `Compromised`, `Destroyed` and `Destroyed_Compromised` event.

**Downgrade.** DEGRADED. Release 5.29.0 predates the migration runner's newer-version check: it starts on this database. A binary with that check refuses startup only when the recorded database version exceeds its own version.

Releases 5.30.0 and 5.31.0 have the newer-writer check: they skip their schema setup on this database and leave this release's triggers and functions in place, so `objects.written_at` keeps being maintained. Their own apply triggers are reinstalled only by the deliberate-downgrade procedure, or by a binary without the check (5.29.0); the two `_rederive` triggers then stay in place and only re-derive the state in replication apply sessions, and a region running such a binary can again keep two different objects created concurrently with the same UID in two regions: upgrade every region before relying on convergence.

With the lifecycle triggers installed, older nodes' direct state writes are replaced by the event-derived state. Activate, Revoke and Destroy therefore cannot change the state of objects with events. Destroy can still zeroize their payload.

Stop all older nodes before starting this release. Do not use mixed-version rolling restarts. Repeat lifecycle operations served by older nodes after the cutover; startup cannot reconstruct transitions that the trigger suppressed.

Older releases write their events without `object_state_events.creation_id`: such an event applies to every creation of its UID, as before the column existed. Older releases ignore `object_state_events.attributes` and write their events without it; the merge trigger keeps last-update-wins `attributes` for a conflict whose deciding event has no snapshot. They also leave `trg_objects_attributes_remerge` installed, which only rewrites rows without changing them under their trigger batch: drop it with the `DROP TRIGGER IF EXISTS trg_objects_attributes_remerge ON objects;` statement below when downgrading.

Older releases' deletes and `clear_database` leave events and tombstones behind. Startup purges these orphans and adds baseline events for event-less objects.

It also records stored states that add information to the event join, preserving later phases and compromise status.

### Deliberate PostgreSQL downgrade and return

This procedure addresses the lifecycle triggers only; it does not establish compatibility of unrelated release changes.

1. Stop every KMS node in every region, let replication catch up, and back up each database before modifying it.
2. On each database, remove the lifecycle triggers below. Do not assume that DDL is replicated. Keep the event tables and their contents.

    ```sql
    BEGIN;
    DROP TRIGGER IF EXISTS trg_objects_state_derive ON objects;
    DROP TRIGGER IF EXISTS trg_object_state_events_apply ON object_state_events;
    DROP TRIGGER IF EXISTS trg_object_state_event_tombstones_apply ON object_state_event_tombstones;
    DROP TRIGGER IF EXISTS trg_object_state_events_rederive ON object_state_events;
    DROP TRIGGER IF EXISTS trg_object_state_event_tombstones_rederive ON object_state_event_tombstones;
    DROP TRIGGER IF EXISTS trg_objects_attributes_remerge ON objects;
    COMMIT;
    ```

3. Start the older release. This procedure does not bypass a newer-version refusal in a binary that implements that check.
4. Before returning to this release, stop every older node again and let replication catch up. Startup reinstalls the triggers and appends missing state information from `objects`, including a Destroyed payload snapshot.

Startup re-creates the triggers and their functions only when one of the four triggers (`trg_objects_state_derive`, the two `_apply` triggers and `trg_objects_attributes_remerge`) is missing or not `ENABLE ALWAYS`, a function is missing, the legacy `objects_state_monotonic_guard()` function is present, or the comment on `trg_objects_state_derive` is not the SHA-256 of this release's trigger definitions. This release writes that comment after installing the triggers, through the `kms_object_state_log_mark(text)` function, and adds the `kms_state_phase(text)` function. An older release ignores both functions and its own install re-creates `trg_objects_state_derive` without the comment, so the next start of this release reinstalls its definitions. The check reads the catalog of the node the KMS is connected to: triggers and functions are not replicated by default.

**Limits.** Reconciliation preserves the join, not an arbitrary replacement: a state lowered by the older release (such as batch UNDO) cannot override surviving events. Do not delete and recreate an object with the same UID during the downgrade.

If a UID is reused, surviving events can override the replacement object's state or payload. The older release's `clear_database` does not remove this risk. Use a tested backup/restore plan for these cases.

The startup reconcile is one set-based pass over `objects` and the surviving events: its cost grows linearly with the object and event counts, and events are not compacted. Each startup step that scans data logs its duration at INFO (`PostgreSQL startup step done`), as do the trigger check (`PostgreSQL lifecycle triggers up to date` or `installed`) and the whole schema check (`PostgreSQL schema ensured`).

## `object_creation_conflicts`

PostgreSQL only. In a multi-region deployment, an object created with the same UID in two regions before either creation replicated keeps one row in every region (see `objects.creation_id`). The derive trigger of the region whose row is discarded inserts that row here, in the replication apply session, before it is overwritten. The server publishes each row, every minute, as a new object under `copy_uid`, and deletes the row in the same transaction: same key material, owner and domain, Deactivated (or Compromised or Destroyed when the discarded row already was), without Name, rotation attributes or tags, with a `ReplacementObjectLink` to the contested UID, and with the discarded `creation_id`. It then logs the two UIDs at ERROR level and increments `kms.region.creation_conflicts.total`. Access rights granted on the contested UID are not copied: only the owner can use the copy until it grants some. The operator procedure is in [Multi-region active-active deployment](./multi_region.md#objects-created-with-the-same-uid-in-two-regions).

| Column | Type | Description |
| ------ | ---- | ----------- |
| `copy_uid` | `VARCHAR(128)` | Primary key. UID of the copy: the discarded `creation_id`, so that the nodes publishing the same staged row write one copy. |
| `object_id` | `VARCHAR(128)` | The contested `objects.id`. |
| `creation_id` | `VARCHAR(36)` | `objects.creation_id` of the discarded row. |
| `object` | `VARCHAR` | The discarded serialized KMIP object, with its key material. |
| `attributes` | `jsonb` | The discarded row's attributes. |
| `state` | `VARCHAR(32)` | The discarded row's lifecycle state. |
| `owner` | `VARCHAR(255)` | The discarded row's owner. |
| `wrapping_key_id` | `VARCHAR(128)` | The discarded row's wrapping key UID. |
| `domain` | `VARCHAR(255) NOT NULL DEFAULT ''` | The discarded row's authorization domain. |
| `detected_at` | `TIMESTAMPTZ` | When the row was staged. |

The table holds key material like `objects`, and is protected the same way (database access, wrapping of the stored keys), but only until publication: the server deletes each row in the transaction that writes its copy, and writes the copy only when that deletion found the row, so that a node that listed the row before another node of the region published it writes nothing. The key material then lives in the copy only, so `Destroy` of the copy erases it, and a copy destroyed or removed is never published again. A row stays only while no node of the region runs this release, or when it cannot be decoded (a warning names its `copy_uid`).

**Replication.** Node-local: the table must stay out of the Spock replication set, like `cluster_nodes` (`mr_guard_cluster_tables` fails otherwise, and `mr_guard_replication_set_complete` does not require it). Only the region whose row lost stages the discarded creation, and its rows are deleted by the publication, so replicating them would only send their deletions to the other regions and copy key material into a region rebuilt with `synchronize_data`. The copies are written to `objects` by an ordinary session and replicate. If two regions ever write the same copy before replication settles, the two copies carry the same `creation_id` and converge like any concurrent write, without being staged again. A deployment wired before this table existed does not replicate it; if it was added since (by running `spock.repset_add_all_tables` again, or by automatic DDL replication), remove it on every node: `SELECT spock.repset_remove_table('default', 'object_creation_conflicts');` (see [Multi-region active-active deployment](./multi_region.md#which-tables-are-replicated)).

**Downgrade.** SAFE. An older release ignores the table. A database that runs an older release's derive trigger stages nothing; on a database this release wrote, the older release leaves the trigger, which keeps staging, and the staged rows, with their key material, wait on that node for the next start of this release, which publishes and deletes them. Copies already published are ordinary Deactivated objects.

## `crls`

Stores the most recently generated CRL for each issuer CA, persisted so that the
public CDP endpoint (`GET /public/certificates/{issuer_id}/crl`) can serve the
last signed CRL immediately after a server restart without requiring a manual
`generate-crl` call.

One row per CA certificate. A regenerated CRL replaces the row only when its `crl_number`
is higher than the stored one for the same issuer (conditional upsert on `issuer_id`); a
CRL with a lower or equal number is not stored, so the stored CRL Number never
decreases (RFC 5280 §5.2.3).

| Column | Type | Description |
| ------ | ---- | ----------- |
| `issuer_id` | `VARCHAR(128)` | Primary key. The UID of the issuer CA certificate in the `objects` table. |
| `crl_der` | `BYTEA` (PG) / `BLOB` (SQLite) / `LONGBLOB` (MySQL) | DER-encoded signed CRL bytes. |
| `crl_number` | `BIGINT` | Monotonically increasing CRL sequence number (RFC 5280 §5.2.3). |
| `generated_at` | `VARCHAR(32)` | ISO-8601 UTC timestamp of when this CRL was signed. |
| `next_update` | `VARCHAR(32)` | ISO-8601 UTC timestamp of CRL expiry (= `generated_at` + validity days). |

The Redis-with-Findex backend stores each CRL as a JSON value under the key
`crl:<issuer_id>`, replaced by an atomic script under the same rule.

**Downgrade.** SAFE. The schema is unchanged. A previous release replaces the row
unconditionally, so a node still running it can lower the stored CRL Number: finish a
rolling upgrade before relying on the rule.

**Replication.** Cluster: the condition is evaluated by the shared database on the latest
committed row. Galera: a conflicting concurrent write is aborted by certification and retried,
then compared again. Spock (multi-region): replicated rows are applied last-update-wins without
the condition, so CRLs are generated only in the leader region; after a leader change let the
table replicate first.

## `ui_session_revocations`

`/ui/logout` records the id of the Web UI session it ends here, and every KMS instance sharing the
database refuses a cookie carrying a revoked id, so a logout on one node of a load-balanced
deployment is honored by all of them. Each authenticated request that carries a session cookie
reads one row by primary key; a failed read refuses the session.

| Column | Type | Description |
| ------ | ---- | ----------- |
| `sid` | `VARCHAR(64)` | Primary key. The random session id (32 hex characters) sealed in the cookie. |
| `expires_at` | `BIGINT` | Absolute expiry of the session (Unix seconds). A revocation older than this is useless and is deleted at the next logout. |

The Redis-with-Findex backend stores a key `ui_session_revoked:<sid>` with a time-to-live equal to the
remaining lifetime of the session, so Redis expires it by itself.

**Replication.** The table is read from the database on every request, so it needs no replication in a
cluster of KMS instances sharing one database. It is an ordinary `public` table with a primary key and
is replicated like the other ones:

- Galera: replicated synchronously, like every InnoDB table.
- PostgreSQL with Spock (multi-region): it is part of the replication set created by
  `spock.repset_add_all_tables('default', ARRAY['public'])`. On a deployment that was set up before this
  table existed, add it on every node after upgrading, otherwise a logout is not seen by the other
  regions: `SELECT spock.repset_add_table('default', 'ui_session_revocations');`. Revoking the same session
  in two regions at once inserts the same row twice, which converges. Replication is asynchronous: a region
  that has not received the row yet still accepts the cookie, for the length of the replication lag.
- Redis-with-Findex: not a multi-region backend; in a cluster the instances share the same Redis.

**Downgrade.** SAFE. An older KMS ignores this table. The Web UI cookies of the two releases are not
interchangeable (the session key derivation changed), so a revoked session cannot be replayed on an
older node.

## `event_subscriptions` and `event_dead_letters`

Created at startup with `CREATE TABLE IF NOT EXISTS`, whether or not event notifications are
enabled (see [Event notifications](../event-notifications.md)).

`event_subscriptions` holds the webhook subscriptions created by Crypto Officers:

| Column | Type | Description |
| ------ | ---- | ----------- |
| `id` | `VARCHAR(64)` | Primary key. Random UUID. |
| `owner` | `VARCHAR(255)` | The Crypto Officer that created the subscription. |
| `definition` | `TEXT` | JSON document: webhook URL and the event type, object type and tag filters. |
| `created_at` | `BIGINT` | Creation time (Unix seconds). |

`event_dead_letters` holds the events that could not be delivered after all the retries:

| Column | Type | Description |
| ------ | ---- | ----------- |
| `id` | `VARCHAR(64)` | Primary key. Random UUID. |
| `subscription_id` | `VARCHAR(64)` | The subscription, or `config:<n>` for a webhook of `kms.toml`. Logical link, deleting a subscription deletes its dead letters. |
| `payload` | `TEXT` | The CloudEvent that was not delivered. Holds object identifiers and metadata, no key material. |
| `attempts` | `BIGINT` | Delivery attempts made. |
| `last_error` | `TEXT` | Last delivery error, without the URL. |
| `failed_at` | `BIGINT` | Time of the last failure (Unix seconds). Older rows are purged when a new dead letter is stored. |

The Redis-with-Findex backend stores the same documents in the hashes `events:subscriptions` and
`events:dead_letters` (field = `id`, value = JSON sealed with AES-256-GCM under the database key, like
the objects), so webhook URLs and event bodies are encrypted at rest.

**Replication.** Both tables are ordinary `public` tables with a primary key:

- PostgreSQL with Spock (multi-region): both tables are in the replication set created by
  `spock.repset_add_all_tables('default', ARRAY['public'])`, so a subscription made in one region applies
  to the events of every region. On a deployment set up before these tables existed, add them on every
  node after upgrading: `SELECT spock.repset_add_table('default', 'event_subscriptions');` and the same
  for `event_dead_letters`. Rows have random primary keys, so concurrent inserts never conflict.
- MySQL with Galera: both tables replicate synchronously like the others; no setup is needed.
- Redis-with-Findex: not a multi-region backend; in a cluster the instances share the same Redis.
- Cluster: both tables are in the shared database. The subscriptions are shared; the queue and the delivery of an event stay in the memory of the instance that handled the operation (events still queued when the instance stops are lost). A change made through another instance, or replicated from another region, is seen within 30 seconds. See [Several instances and regions](../event-notifications.md#several-instances-and-regions).

**Downgrade.** SAFE. An older KMS ignores these tables (and Redis hashes) and delivers no event; no
existing table or column changes.

## `event_expiry_warnings`

Created at startup with `CREATE TABLE IF NOT EXISTS`, like the other event tables. The scheduled
rotation job claims a row before publishing an `expiring` event for a key, so a warning threshold (30,
7 or 1 days) is sent once, whichever instance runs the job.

| Column | Type | Description |
| ------ | ---- | ----------- |
| `uid` | `VARCHAR(128)` | Primary key. The key's `objects.id`. |
| `threshold_days` | `BIGINT` | The last warning threshold sent, in days. |
| `warned_at` | `BIGINT` | When that warning was sent (Unix seconds). Older rows are purged at every claim. |

A claim inserts the row, or replaces it only when the threshold differs; the warning is sent only
when a row was inserted or changed. On SQLite and PostgreSQL this is one upsert; on MySQL an
`INSERT IGNORE` followed by an `UPDATE` restricted to a different threshold.

The Redis-with-Findex backend uses the hash `events:expiry_warnings` (field = object UID, value = sealed
JSON `threshold_days` and `warned_at`); a claim is a compare-and-swap on that field (Lua script), so two
instances never both send the same warning.

**Replication.**

- Cluster: the table is in the shared database, so an instance never re-sends a warning another
  instance already sent. Two instances claiming the same key at once get one `true` (row lock).
- PostgreSQL with Spock (multi-region): in the replication set created by
  `spock.repset_add_all_tables('default', ARRAY['public'])`. On a deployment set up before this table
  existed, run `SELECT spock.repset_add_table('default', 'event_expiry_warnings');` on every node after
  upgrading, otherwise every region sends its own warnings. Conflict class: last-update-wins on one
  row per key; both sides write the same threshold, so losing one side is harmless. Replication is
  asynchronous: two regions that run the job within the replication lag can both send the same
  warning once.
- MySQL with Galera: replicated synchronously; two nodes claiming the same row at once are serialized
  by certification (the loser retries and sees the row).
- Redis-with-Findex: not a multi-region backend; in a cluster the instances share the same Redis.

**Downgrade.** SAFE. An older KMS ignores this table (and Redis hash) and sends no `expiring` event.
Rows of deleted keys, or left by a downgrade, are purged by age at the next claim, so a re-upgrade
needs no reconciliation.

## `gcm_invocations`

NIST SP 800-38D §8.3 allows at most 2^32 AES-GCM invocations with a random IV under one key.
The server reserves each invocation in this table **before** encrypting, so a crash wastes an
invocation and never lets one be used twice. It counts one per single-part `Encrypt`, one per
multi-part `Encrypt` stream, one per item of a bulk `Encrypt`, one per AES-GCM `MAC` (GMAC) and
one per software AES-GCM key wrap. Decryption is not counted.

| Column | Type | Description |
| ------ | ---- | ----------- |
| `object_id` | `VARCHAR(128)` | Primary key. The UID of the AES key in the `objects` table. |
| `count` | `BIGINT` | Invocations made so far, at most 4294967296 (2^32). |

The row is independent of the object: counting does not change the object version, so it never
conflicts with a `ReKey` or any other write to the key, and it is not visible through KMIP
attributes. Once the cap is reached, `Encrypt`, `MAC` and wrapping with that key fail with
`Permission_Denied`: rekey. Destroying or deleting the key deletes the row; a new key starts at 0.

The count is per UID, not per key material: exporting a key and importing it again under another
UID restarts the count. Keeping a key fresh is the operator's responsibility (SP 800-38D §8.1).
Keys that stay in an HSM are not counted here: the HSM module enforces the cap under its Security
Policy. An HSM key that the KMS encrypts with itself ([`hsm_transport_key`](../../hsm_support/hsm_transport_key.md))
is counted here under its HSM UID (`hsm::...`), which has no row in `objects`: the startup purge
of orphan counters leaves such rows alone. A 5.30.0 server purges them at its startup (harmless:
counting restarts from 0, as for the other downgrade effects), and the rows live in the shared
database, so they follow the same replication rules as the other counters. The Redis-with-Findex
backend (non-FIPS builds only) keeps the count in `gcm_invocations::<uid>` keys instead of a table.

**Multi-region.** Every region increments the count of a key, so the table is replicated with Spock delta-apply on
`count` (each region's increment is added, not overwritten): see
[Scheduled jobs and cluster coordination](./multi_region.md#scheduled-jobs-and-cluster-coordination).

**Downgrade.** An older KMS ignores this table (and the Redis keys). It does not count its own
AES-GCM invocations, so after upgrading again the count under-reports those invocations: rekey
AES-GCM keys that were used heavily while downgraded. An older KMS also deletes keys without
deleting their counters; the upgraded server removes counters whose object no longer exists at
every startup. That purge does not rescan `objects` for each counter: on PostgreSQL and SQLite it
is an anti-join (`NOT EXISTS`), whatever the `work_mem` setting; on MySQL and MariaDB it probes a
keyed copy of the object UIDs, materialized once in binary collation. To remove the counters
manually, run `DROP TABLE gcm_invocations;` (SQL) or
`redis-cli --scan --pattern 'gcm_invocations::*' | xargs -r redis-cli DEL` (Redis).

## `derivation_reservations`

A [NIST800-108-C derivation](../../hsm_support/hsm_key_derivation_distribution.md) produces the same key
from the same master key generation, label, length and counter, whatever the owner or the distribution
KEK. `DeriveKey` and the Re-Key of a derived key insert one row per tuple **before** the HSM derives, in a
single atomic insert: if the row already exists the request is refused, so a tuple is derived at most
once. A derivation that fails after the insert keeps its row: its counter is burned.

| Column | Type | Description |
| ------ | ---- | ----------- |
| `master_uid` | `VARCHAR(255)` | UID of the master key generation (`hsm::<prefix>::<slot>::<id>`). |
| `label_digest` | `CHAR(64)` | Hex SHA-256 of the derivation label, so the primary key stays within the MySQL index size limit. |
| `length_bits` | `INTEGER` | Length of the derived key (128 or 256). |
| `counter` | `BIGINT` | The 32-bit derivation counter. |
| `keyset_base` | `VARCHAR(255)` | Keyset of the master key (UID without generation), used by Re-Key to find the highest counter. |

The primary key is (`master_uid`, `label_digest`, `length_bits`, `counter`). An index on
(`keyset_base`, `label_digest`, `length_bits`) serves the highest-counter lookup of Re-Key; the table is
empty on upgrade, so creating it costs nothing at first start.

Rows are never deleted: not by `Destroy`, not by `Destroy` with `remove`, not by any startup purge. A
removed derived key cannot be re-derived. The master key lives in an HSM, so `master_uid` references no
row of `objects`. The Redis-with-Findex backend keeps one key
`derivation_reservations::<length>::<counter>::<label digest>::<master uid>` per tuple and one key
`derivation_max_counter::<length>::<label digest>::<keyset base>` holding the highest counter, both
written by one Lua script.

**Replication.** Every instance of a cluster reads and writes the shared table, so the check holds across
the cluster. The rows are insert-only, keyed by the tuple:

- Galera: replicated synchronously; when two nodes insert the same row at once, certification lets one
  win and the other is refused.
- PostgreSQL with Spock (multi-region): part of the replication set created by
  `spock.repset_add_all_tables('default', ARRAY['public'])`. On a deployment set up before this table
  existed, add it on every node after upgrading:
  `SELECT spock.repset_add_table('default', 'derivation_reservations', synchronize_data := true);`, before serving traffic. Replication is asynchronous:
  during the replication lag two regions can both reserve the same tuple and derive the same key twice
  (a duplicate of the same key, never a disclosure); the two identical rows then converge.
- Redis-with-Findex: not a multi-region backend; in a cluster the instances share the same Redis.

**Downgrade.** SAFE. An older KMS ignores this table (and the Redis keys). The NIST800-108-C derivation
does not exist in older releases, so they cannot derive a tuple behind the table's back.

## `cluster_nodes`

Stores one heartbeat per running KMS process. Each node refreshes its row every five seconds;
rows older than fifteen seconds are pruned. One node is marked as leader for display; no work
depends on it. Node IDs are regenerated on process restart, and stale rows are removed by the
next heartbeat.

| Column | Type | Description |
| ------ | ---- | ----------- |
| `node_id` | `VARCHAR(64)` (PG/MySQL) / `TEXT` (SQLite) | Process-specific UUID and primary key. |
| `version` | `VARCHAR(64)` (PG/MySQL) / `TEXT` (SQLite) | KMS package version reported by the process. |
| `last_heartbeat` | `BIGINT` (PG/MySQL) / `INTEGER` (SQLite) | Last heartbeat as Unix seconds. |
| `is_leader` | `BOOLEAN` (PG/MySQL) / `INTEGER` (SQLite, 0 or 1) | Whether this node is the displayed cluster leader. |

In a multi-region active-active deployment each region keeps its own rows: remove the table from the replication set
(see [Scheduled jobs and cluster coordination](./multi_region.md#scheduled-jobs-and-cluster-coordination)).

## Links between tables

- `objects.id` is referenced by `read_access.id`, `tags.id` and `object_attributes.id`: one object can have many access rows, tags and attribute rows.
- `objects.wrapping_key_id` points to `objects.id`: a wrapping key is itself an object, and many objects can be wrapped by the same key.
- `crls.issuer_id` logically references `objects.id` (the CA certificate): one CA has at most one current CRL row.
- `gcm_invocations.object_id` logically references `objects.id` (an AES key): one key has at most one counter row.
- `event_expiry_warnings.uid` logically references `objects.id` (a key): one key has at most one warning row, purged by age rather than on delete.
- `event_dead_letters.subscription_id` logically references `event_subscriptions.id` (or a `config:<n>` webhook of `kms.toml`).
- `objects.owner` and `read_access.userid` hold user identifiers.
  Users are authenticated identities and are **not** stored in a dedicated table.
- `object_creation_conflicts.object_id` logically references `objects.id` (the contested UID), and `object_creation_conflicts.copy_uid` the `objects.id` of the published copy.
- `parameters`, `crypto_officer_activations` and `derivation_reservations` are standalone and do not reference `objects`.
- `cluster_nodes` is a standalone, ephemeral registry; it does not reference `objects`.

These relationships are managed by the application layer (`crate/server_database/`) rather than database foreign-key constraints.

## PostgreSQL audit database

Used only by the [PostgreSQL audit backend](../audit-postgresql-backend.md)
(`--audit-postgres-url`), in a database distinct from the object store. Its schema is defined in
[`audit.sql`](https://github.com/Cosmian/kms/blob/develop/crate/server_database/src/stores/audit/audit.sql).

### `kms_audit_events`

Append-only, hash-chained audit events. One row per event.

| Column | Type | Description |
| ------ | ---- | ----------- |
| `instance_id` | `TEXT` | KMS instance owning the chain (1 to 255 characters). |
| `chain_generation` | `BIGINT` | Chain generation (≥ 0); a new one starts after a seal-and-roll. |
| `id` | `BIGINT` | Position of the event in its generation (≥ 0). |
| `timestamp` | `TIMESTAMPTZ` | When the event was recorded (microsecond precision). |
| `operation` | `TEXT` | KMIP operation or `audit:*` system event. |
| `username` | `TEXT` | Authenticated user. |
| `object_uid` | `TEXT` | UID of the object concerned, or `NULL`. |
| `algorithm` | `TEXT` | Algorithm used, or `NULL`. |
| `client_ip` | `TEXT` | Client IP address, or `NULL`. |
| `result` | `TEXT` | Outcome of the operation. |
| `duration_ms` | `BIGINT` | Duration of the operation in milliseconds (≥ 0). |
| `request_id` | `UUID` | Request correlation ID, or `NULL`. |
| `details` | `TEXT` | Event-specific JSON details, or `NULL`. |
| `prev_hash` | `BYTEA` | SHA-256 `row_hash` of the previous event (32 bytes; zeros for the first event). |
| `row_hash` | `BYTEA` | SHA-256 of this row's fields and `prev_hash` (32 bytes). |

The primary key is (`instance_id`, `chain_generation`, `id`). A secondary index
`idx_kms_audit_events_timestamp` on `timestamp` serves auditors' time-range queries; the KMS
does not use it.

These triggers keep the table append-only:

| Trigger | Fires | Effect |
| ------- | ----- | ------ |
| `kms_audit_no_update` | `BEFORE UPDATE`, per row | Rejects the update (`kms_audit_reject_mutation()`). |
| `kms_audit_no_delete` | `BEFORE DELETE`, per row | Rejects the delete (`kms_audit_reject_mutation()`). |
| `kms_audit_no_truncate` | `BEFORE TRUNCATE`, per statement | Rejects the truncate (`kms_audit_reject_mutation()`). |
| `kms_audit_no_insert_sealed` | `BEFORE INSERT`, per row | When the instance has a `kms_audit_control` row, rejects an insert into any generation other than its `active_generation` (`kms_audit_reject_sealed_insert()`). |

`UPDATE`, `DELETE` and `TRUNCATE` are also revoked from `PUBLIC`.

### `kms_audit_control`

The generation currently accepting writes, per instance.

| Column | Type | Description |
| ------ | ---- | ----------- |
| `instance_id` | `TEXT` | Primary key. KMS instance (1 to 255 characters). |
| `active_generation` | `BIGINT` | Generation currently accepting writes (≥ 0). |
| `updated_at` | `TIMESTAMPTZ` | When `active_generation` last changed (defaults to `now()`). |

`kms_audit_events.instance_id` logically references `kms_audit_control.instance_id`; as for the
object-store tables, there is no foreign-key constraint.
