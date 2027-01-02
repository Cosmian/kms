# Multi-region active-active deployment

This page explains how Eviden KMS runs **active-active** across regions on PostgreSQL logical
multi-master replication: what the topology looks like, what is replicated, how conflicting
writes converge, and what the limits are. Operator settings are summarized here;
the full reference stays in
[Multi-region active-active PostgreSQL](./postgresql_multi_region.md);
the MySQL variant is [below](#mysql-with-galera).

![Two regions with local read-write PostgreSQL and async replication](diagrams/multi_region_region-topology.svg)

## Why active-active

A single-writer PostgreSQL (primary plus hot standbys) forces every region to write to one
place. In an active-active deployment each region runs its own KMS instance group and its own
local PostgreSQL node: reads and writes are served locally for low latency, and the nodes converge
asynchronously. The implementation is generic and is validated against pgEdge Community (Spock)
as the reference; other logical multi-master extensions (EDB Postgres Distributed, Postgres-BDR)
are expected to behave the same way but are not part of the CI validation.

## What is Spock

Spock is a PostgreSQL extension, developed by pgEdge, for multi-master replication: every node accepts writes and
replicates them to the others. Native PostgreSQL logical replication can already run in both directions, but it has
no conflict resolution: two regions changing the same row make replication fail or the nodes diverge. Spock adds
conflict resolution and conflict-free counters (delta-apply). Eviden KMS does not embed or call Spock: it relies on
the guarantees below, and the operator installs and wires the extension. Spock needs `wal_level = logical`,
`track_commit_timestamp = on` (conflict resolution compares commit timestamps) and
`shared_preload_libraries = 'spock'`; the validated image is `pgedge/pgedge-postgres` with Spock 5 on PostgreSQL 16.
See the [Spock documentation](https://docs.pgedge.com/spock-v5/v5-0-12/conflicts) and its
[configuration guide](https://github.com/pgEdge/spock/blob/main/docs/configuring.md).

| Spock concept | Meaning | Where it matters for the KMS |
| ------------- | ------- | ---------------------------- |
| Node | One PostgreSQL database taking part in the group | One per region |
| Subscription | A one-way logical replication link from a provider node to a subscriber node | One in each direction makes a two-region group (a full mesh with more regions) |
| Replication set | The list of tables a node publishes | Every `public` table except `cluster_nodes` and `object_creation_conflicts` (see [Which tables are replicated](#which-tables-are-replicated)) |
| Conflict resolution (`last_update_wins`) | When two regions change the same row, the version with the latest commit timestamp is kept | Object payload, attributes and tags; lifecycle states need another mechanism (see [Object-state conflict merge](#object-state-conflict-merge)) |
| Delta-apply | A numeric column is replicated as an increment instead of a new value | `gcm_invocations.count`, so the AES-GCM counts of the regions add up |

Replication is **asynchronous**: a commit succeeds locally and reaches the other regions after the replication lag.
The KMS creates its lifecycle triggers as `ENABLE ALWAYS` so that they also fire on rows applied by replication.
`mise run test:db:multi-region-guards` checks the extension, the node, the subscriptions and these settings on every
node.

MySQL has no Spock: the Galera alternative is described [below](#mysql-with-galera).

## Which tables are replicated

### What "public" means

On PostgreSQL, `public` is the default **schema** (namespace) of a database; it is not a visibility setting. The
KMS never qualifies a schema name (no `CREATE SCHEMA`, `SET SCHEMA` or `search_path` in its code): its tables are
created in the database named in the connection URL, in the first existing schema of the connection's
`search_path`. With the PostgreSQL default (`"$user", public`) that is `public`, so in a database dedicated to the
KMS "the `public` tables" are **all the KMS tables**. The audit store of a PostgreSQL audit backend is a separate
database and is not part of this replication.

!!! warning
    If a schema named like the KMS role exists (for example `kms`), or the URL or the role sets `search_path`,
    the tables are created there instead, `repset_add_all_tables('default', ARRAY['public'])` replicates nothing
    of the KMS, and `mr_guard_replication_set_complete` (which only looks at `public`) cannot see it. Check on
    every node, as the KMS role: `SELECT schemaname, tablename FROM pg_tables WHERE tablename = 'objects';` must
    return `public`. If the database holds other applications' tables in `public`, `repset_add_all_tables` also
    adds them: dedicate the database to the KMS.

| Table (PostgreSQL) | Replicated by Spock | Why |
| ------------------ | ------------------- | --- |
| `objects`, `tags`, `read_access`, `parameters` | Yes | Object store, last-update-wins |
| `object_attributes` | Yes | Locate index derived from the object, rows keyed by object UID; added in this release, see the upgrade step below |
| `object_state_events`, `object_state_event_tombstones` | Yes | Insert-only lifecycle log (see [Object-state conflict merge](#object-state-conflict-merge)) |
| `crypto_officer_activations`, `crls` | Yes | Written by the leader region, read by every region |
| `gcm_invocations` | Yes, with delta-apply | The AES-GCM counts of the regions add up |
| `ui_session_revocations` | Yes | A Web UI logout is honored by every region |
| `derivation_reservations` | Yes | A NIST800-108-C derivation made in one region is refused in the others |
| `event_subscriptions`, `event_dead_letters` | Yes | A subscription applies to every region and a dead letter is listed from every region; random primary keys never conflict. The region that handles an operation delivers its event (see [Several instances and regions](../event-notifications.md#several-instances-and-regions)) |
| `event_expiry_warnings` | Yes | A rotation warning sent by one region is not sent again by the others; last-update-wins on one row per key, both sides write the same threshold. Two regions running the rotation job within the replication lag can both send it |
| `cluster_nodes` | **No** | Heartbeats and elected leader are per region |
| `object_creation_conflicts` | **No** | A creation that replication discarded, staged by the region whose row lost until its KMS publishes it as a copy, then deleted (see [Objects created with the same UID in two regions](#objects-created-with-the-same-uid-in-two-regions) and the upgrade step below) |

**Existing deployments.** `repset_add_all_tables` ran when the replication was set up, so `object_attributes`, created by the first start of this release, is not replicated until you run, on every node:

```sql
SELECT spock.repset_add_table('default', 'object_attributes', synchronize_data := true);
SELECT spock.repset_add_table('default', 'derivation_reservations', synchronize_data := true);
```

Run it before the upgraded regions serve traffic. Without `synchronize_data := true`, rows written before the table joins the replication set are never copied to the other regions: a derivation reserved in that window can be made again in another region, and an object indexed in that window is not found by its custom attributes in the other regions until it is next updated or every region restarts (the startup reconcile rebuilds the index rows).

Until then `mr_guard_replication_set_complete` fails and a Locate on custom attributes does not see the objects created in the other regions. Replication is asynchronous: an object just created in another region may not be found by its custom attributes for the replication lag.

`object_creation_conflicts`, created by the first start of 5.32.0, is node-local and must stay **out** of the replication set. `repset_add_all_tables` ran before it existed, so there is nothing to do, unless the table was added afterwards: by running `repset_add_all_tables` again after the upgrade, or by automatic DDL replication (`spock.enable_ddl_replication` with `spock.include_ddl_repset`). Then run, on every node:

```sql
SELECT spock.repset_remove_table('default', 'object_creation_conflicts');
```

Until then `mr_guard_cluster_tables` fails, each node sends the deletion of the rows it publishes to the other regions, and a region rebuilt with `synchronize_data` receives the staged rows, with their key material, of the region it copies.

**`objects.written_at`, `objects.domain` and `object_state_events.attributes` columns.** This release adds the `written_at` and `domain` columns to `objects` and the `attributes` column to `object_state_events` at startup (see [Database tables](tables.md#objects)). Spock discards a replicated transaction whose row carries a column the receiving node does not have, so a region upgraded first would lose its writes in the regions not yet upgraded. Before starting this release in any region, run on every node:

```sql
ALTER TABLE objects ADD COLUMN IF NOT EXISTS written_at TIMESTAMPTZ;
ALTER TABLE objects ADD COLUMN IF NOT EXISTS domain VARCHAR(255) NOT NULL DEFAULT '';
ALTER TABLE object_state_events ADD COLUMN IF NOT EXISTS attributes jsonb;
```

The previous release keeps working with these columns. `mr_guard_state_event_triggers` fails on a node without any of them.

**`objects.creation_id` and `object_state_events.creation_id` columns.** Release 5.32.0 adds the `creation_id` column to `objects` and to `object_state_events` at startup (see [Database tables](tables.md#objects)), for the same reason as `written_at` above: before starting 5.32.0 in any region, run on every node:

```sql
ALTER TABLE objects ADD COLUMN IF NOT EXISTS creation_id VARCHAR(36);
ALTER TABLE object_state_events ADD COLUMN IF NOT EXISTS creation_id VARCHAR(36);
```

The previous release keeps working with the columns. `mr_guard_state_event_triggers` fails on a node without either.

`kms_migration_lock` and `kms_cron_locks` exist on MySQL only. The full list and the purpose of each table is in
[Database tables](tables.md).

### How Spock selects the tables

Spock does not replicate a schema: it replicates the tables that belong to a **replication set**, and a
subscription receives the rows of the tables of the sets it subscribes to. A Spock node comes with the sets
`default` (insert, update, delete, truncate), `default_insert_only` and `ddl_sql`; the KMS tables are added to
`default`.

`spock.repset_add_all_tables('default', ARRAY['public'])` is the command that ties the two notions together: it
adds to the `default` set **every table that exists in the `public` schema when the command runs**. It is a
one-time snapshot, not a rule that stays active, so:

- A table created **afterwards** is not replicated until it is added with
  `spock.repset_add_table('default', '<table>')`. This is what an upgrade that adds a table needs on every node
  (for example `ui_session_revocations` on a deployment set up before it existed).
- Spock replicates rows, not schema changes (`spock.enable_ddl_replication` is `off` by default): every node
  creates the table itself. The KMS does it at startup with `CREATE TABLE IF NOT EXISTS`, so each region has the
  table as soon as its KMS is upgraded, whether or not the table is replicated.
- Updates and deletes are replicated through the row's `REPLICA IDENTITY`, in practice the `PRIMARY KEY`; every
  KMS table has one (checked by `mr_guard_primary_keys`).
- `cluster_nodes` and `object_creation_conflicts` are removed from the set on purpose (`spock.repset_remove_table`).

To list the tables of the `public` schema that a node does **not** publish (an empty result is correct;
`cluster_nodes` and `object_creation_conflicts` are excluded on purpose):

```sql
SELECT t.tablename
FROM pg_tables t
WHERE t.schemaname = 'public'
  AND t.tablename NOT IN ('cluster_nodes', 'object_creation_conflicts')
  AND NOT EXISTS (SELECT 1 FROM spock.replication_set_table r
                  WHERE r.set_reloid = format('public.%I', t.tablename)::regclass);
```

`mise run test:db:multi-region-guards` runs this check (`mr_guard_replication_set_complete`) and fails with the
`repset_add_table` command to run.

### How Galera selects the tables

Galera has no replication set and no schema filter, and MySQL has no `public` schema: every committed change to an
**InnoDB** table with a primary key, in any database of the cluster, is replicated to every node (the system
`mysql.*` tables and non-InnoDB tables aside). The KMS tables are all InnoDB, in the `kms` database. The rules that
matter:

- A new table is replicated from its creation: `CREATE TABLE` is replicated as a schema change
  (total order isolation, the default of `wsrep_OSU_method`, shown as `TOI` by `SHOW VARIABLES LIKE
  'wsrep_OSU_method'`), so the KMS startup on one node creates it everywhere and there is no operator step
  on upgrade.
- Tables of another storage engine are not replicated (`wsrep_replicate_myisam = OFF`); the KMS creates none.
- Every table needs a `PRIMARY KEY`; Percona XtraDB Cluster in strict mode (`pxc_strict_mode = ENFORCING`)
  refuses writes to a table without one. `mr_guard_mysql_primary_keys` checks it.
- A table cannot be excluded, which is why `cluster_nodes` is replicated on Galera.

## Global architecture

Three rules shape everything else:

- **Every region writes locally.** There is no proxying between regions.
- **One global leader.** `region_role = "leader"` (the default) or `"follower"`; exactly one region is
  the leader. There is no election: the role changes only when an operator changes the topology.
- **Only data that cannot be merged is leader-gated.** CRL generation and Crypto Officer ceremony
  activation/revocation are accepted on the leader only; a follower rejects them with an HTTP 422 telling the
  client to retry against the leader region. Background key auto-rotation runs on the leader only, a follower
  skips it. Everything else is written in any region.

## What converges, and how

| Data | Written by | Convergence |
| ---- | ---------- | ----------- |
| Object payload, attributes, tags | any region | Whole-row last-update-wins (Spock `last_update_wins`), including one UID created in two regions (see [Operating notes](#operating-notes)); an update handed back to the same origin by a lifecycle re-derivation is settled by `objects.written_at` |
| Disabled flag (`x-cosmian-disabled`, `_disabled` tag) | any region | Part of the object row: whole-row last-update-wins; a disable and an enable of one key racing across regions keeps the later commit |
| Object lifecycle `State` | any region | Deterministic join over an insert-only event log (see below) |
| Grants (`read_access`) | any region | Whole-row last-update-wins; a concurrent grant and revoke on the same object and user can drop one side |
| CRLs (`crls`) | leader only | Replicated to followers, which serve it from the public CDP endpoint |
| Ceremony activations | leader only | Replicated; a mismatched `ceremony_secret` fails secure |
| AES-GCM invocation counts (`gcm_invocations`) | any region | Replicated and merged by delta-apply, so the counts of the regions add up |
| NIST800-108-C derivation reservations (`derivation_reservations`) | any region | Insert-only rows keyed by the derivation; during the replication lag two regions can derive the same key once each, then the identical rows converge |
| Node heartbeats (`cluster_nodes`) | every region, for its own nodes | **Not replicated**: each region lists its own nodes only |

The replicated tables carry real primary keys, created automatically and idempotently at startup
(see [Internals: Database Tables](./tables.md)).

## Object-state conflict merge

Two regions can change the state of the same object at nearly the same time, for example
one region destroys a key while another deactivates it. Whatever the commit order,
a `Destroyed` or `Compromised` object must never be silently moved back to a less restrictive state.

![Concurrent Destroyed and Deactivated events converge on Destroyed](diagrams/multi_region_event-convergence.svg)

### Why not a column on `objects`

Spock's `last_update_wins` compares commit timestamps and discards an incoming row older than
the local row *before* any trigger runs. A state column guarded by a trigger therefore cannot
converge: the older `Destroyed` row is simply dropped on the node that wrote `Deactivated` later.

### The event log

On PostgreSQL every state change is **appended** to `object_state_events` and never updated, so two
regions never write the same row and nothing can conflict. Triggers marked `ENABLE ALWAYS`
(so they also fire in replication apply sessions) derive `objects.state` from the events:

![Object state derived from insert-only events and tombstones by triggers](diagrams/multi_region_state-derivation.svg)

The derived state is the join of all live events:

$$\text{PreActive} < \text{Active} < \text{Deactivated} \;/\; \text{Compromised} < \text{Destroyed}$$

with a sticky *compromised* flag, so `Compromised` joined with `Destroyed` yields
`Destroyed_Compromised`.

The `Destroyed` event also carries the zeroized object written by the Destroy operation, in the same
transaction. A concurrent payload write from another region therefore cannot bring key material back
on a destroyed object.

The end-of-life events (`Deactivated`, `Compromised`, `Destroyed`, `Destroyed_Compromised`) also carry
the stored attributes written in the same transaction. Last-update-wins keeps the `attributes` of one
region's row, which can be those of the state that lost; when replication brings the conflicting events
together, the trigger rebuilds `attributes` from these snapshots so that they describe the merged state:
the snapshots fill what the kept row lacks, the event that gives the state adds its own date (and, for a
revocation, its reason), the compromise reason and dates of a compromised state come last, and `State` is
the merged state. The other region's later edits (name, links, custom attributes) are kept. A merged
`Destroyed_Compromised` thus keeps both the destroy date and the compromise. A later write of the object by
the region whose state lost is merged the same way when it replicates.

Limits:

- The rebuild runs only for a real conflict: the row's `State` attribute contradicts the merged state and
  another end-of-life write did not know the deciding one (its state date is missing from the deciding
  snapshot). A state-only change (expiry, destroy after use) keeps its stored attributes, as before.
- When the row kept by last-update-wins already carries the merged state, it is kept as is, and the other
  region's dates and revocation reason are not added.
- The rebuild never removes attributes: one deleted between two lifecycle events can come back.
- Concurrency is detected from the state dates, which have a one-second resolution: two end-of-life writes
  made in the same second in different regions are taken as sequential, and the attributes are not rebuilt.
- The Locate index of a rebuilt object (`object_attributes`) is rebuilt at the next start of a KMS node or at
  the next write of the object; until then a Locate on its dates can still see the attributes of the region
  whose row last-update-wins kept.
- A region still running an earlier release never rebuilds the attributes. Upgrade every region before
  relying on attribute convergence after a conflict.

### Backward transitions

A few operations legitimately move the state backwards (KMIP batch Undo, import with replace). They
tombstone only the events **their region has observed** and append a new one. A higher transition
made concurrently in another region and not yet received still wins when it arrives.

## Scheduled jobs and cluster coordination

The nodes of a region coordinate through their local database (see [Cluster coordination](../../installation/cluster_coordination.md)):
job locks and heartbeats never cross a region. This has three consequences.

![Per-region job locks and heartbeats; selected tables replicate across regions](diagrams/multi_region_job-locks-replication.svg)

Which region runs each job, and which features the leader region keeps to itself:

| Job or feature | Lock name | Runs on, in a multi-region deployment |
| -------------- | --------- | ------------------------------------- |
| Key auto-rotation and renewal warnings | `auto-rotation` | one node at a time, **leader region only** |
| CRL refresh | `crl-refresh` | one node at a time, **leader region only** |
| CRL generation (`generate-crl`) | none | **leader region only**; a follower answers HTTP 422 |
| Crypto Officer ceremony activation and revocation | none | **leader region only**; a follower answers HTTP 422 |
| Startup row binding of KEK-wrapped objects | `bind-stored-objects` | one node at a time **per region**, at startup (see [`kek_row_bound`](tables.md#parameters)) |
| Startup re-wrap to `rsa-aes-key-wrap` (HSM RSA KEK) | `rewrap-rsa-aes-key-wrap` | one node at a time **per region**, at startup |
| Startup migration from the previous `key_encryption_key` | `migrate-key-encryption-key` | one node at a time **per region**, at startup |
| Object counter reconciliation | `metrics-reconcile` | one node at a time, in every region |
| Metrics gauges refresh (`kms.keys.active.count`, `kms.objects.total`) | none | every node of every region (each node exports its own gauges) |
| KV secret TTL expiry | `kv-ttl` | one node at a time, in every region (repeating it converges) |
| Every other KMIP operation and REST route | none | every region, locally; except that a follower's KV v2 and SSH CA/role requests return a retry error until the leader's `kv_metadata_uid_key` has replicated (see [Operating notes](#operating-notes)) |

- **A job lock excludes a job in its own region only.** Two regions would run the same job at the same time, so a
  job that must run once runs on the leader region only: key auto-rotation and its renewal warnings (a follower
  skips them, like the CRL refresh). Enable `auto_rotation_check_interval_secs` on the leader region; it has no effect
  on a follower. A job that is safe to repeat runs in every region: KV secret TTL expiry (destroying a version twice
  converges through the lifecycle event log) and the metrics refresh.
- **`GET /cluster/status` and `kms.cluster.nodes` show the local region.** The `cluster_nodes` table is excluded from
  replication and each region elects its own display leader. Replicated, the heartbeat rows of the regions would
  overwrite each other every time a leader is elected (the election rewrites every row).
- **AES-GCM invocation counts add up across regions.** The count kept per key against the cap of NIST SP 800-38D §8.3
  is a counter updated in every region. With whole-row last-update-wins the regions would overwrite each other's
  increments, and the counts would be too low. Spock delta-apply on `gcm_invocations.count` applies each region's
  *increment* instead. The cap is still checked against the local value: with replication lag, a key can exceed the
  cap by what the other regions reserved during the lag.
  Each node leases invocations from the store in blocks of 4,096 and records the whole block when it leases it, so
  the overshoot during the lag is counted in whole blocks, and the unused part of a block counts as used.
- **Read-modify-write on an object is regional.** KMIP Usage Limits counters and Vault KV v2 check-and-set versions
  are updated with a version check on the object row. Two regions both pass their local check and last-update-wins
  keeps one row: a key with Usage Limits can be used up to its limit in each region, and a check-and-set write can
  succeed in two regions.

Configure these tables on every node, after adding the `public` tables to the replication set
(`object_creation_conflicts`, local to each node too, is described in
[Objects created with the same UID in two regions](#objects-created-with-the-same-uid-in-two-regions)):

```sql
SELECT spock.repset_add_all_tables('default', ARRAY['public']);
SELECT spock.repset_remove_table('default', 'cluster_nodes');
SELECT spock.repset_remove_table('default', 'object_creation_conflicts');
ALTER TABLE gcm_invocations ALTER COLUMN count
  SET (log_old_value = true, delta_apply_function = spock.delta_apply);
```

`mise run test:db:multi-region-guards` checks both settings.

On an existing deployment upgraded to a release that adds the `ui_session_revocations` table (Web UI logout
revocation), `repset_add_all_tables` has already run: add the new table on every node with
`SELECT spock.repset_add_table('default', 'ui_session_revocations');`, otherwise a logout in one region is not
seen by the others. Likewise for the `derivation_reservations` table (HSM key derivation):
`SELECT spock.repset_add_table('default', 'derivation_reservations', synchronize_data := true);`, before serving
traffic, otherwise a derivation made in one region can be made again in another. Likewise for the key lifecycle event tables:
`SELECT spock.repset_add_table('default', 'event_subscriptions', synchronize_data := true);`,
`SELECT spock.repset_add_table('default', 'event_dead_letters', synchronize_data := true);` and
`SELECT spock.repset_add_table('default', 'event_expiry_warnings', synchronize_data := true);`, before the upgraded
regions serve traffic, otherwise a subscription made in one region does not apply to the others and every region
sends its own rotation warnings. Rows written before a table joins the replication set are copied only with
`synchronize_data := true`; for a table already added without it, run
`SELECT spock.sub_resync_table('<subscription>', '<table>');` on each subscriber node.

## Leader region failover

There is no election: promoting a region is an operator decision, and the one hazard is **two leaders** (two regions
generating CRLs and activating ceremonies on the same data). Three mechanisms keep it to one.

**Fencing.** Before promoting, make sure the old leader region can no longer act: stop its KMS nodes, cut its network
path to the clients and to the other region's database, or power it off. The KMS cannot fence a region it cannot
reach.

**Leader claim.** Set `region_id` (`--region-id`, `KMS_REGION_ID`) on every region, with a different value per
region. A leader region with a `region_id` writes the row `region_leader = <region_id>,<unix seconds>` into the
`parameters` table, which replicates like the other data, and refreshes it three times per
`region_leader_claim_ttl_minutes` (`--region-leader-claim-ttl-minutes`, default 5, from 1 to 1440). A leader
**refuses to start** while another region holds a claim younger than the TTL, and the running leader logs an error
when it sees such a claim. A claim of the same region, an absent claim and an expired claim do not block. A malformed
claim blocks until an operator removes the row. Without `region_id` the check is off and the settings behave as before.
The claim detects a second leader; it does not fence one: a running leader that sees another region's claim keeps
acting as leader and only logs the error, so fencing stays an operator action.

**Promotion.** [`promote_region.sh`](https://github.com/Cosmian/kms/blob/develop/.mise/scripts/ops/promote_region.sh)
runs the steps in order and stops at the first failure:

```bash
.mise/scripts/ops/promote_region.sh \
  --region-id region-b --config /etc/cosmian/kms.toml \
  --database-url 'postgresql://kms:<PASSWORD>@region-b-db:5432/kms?sslmode=verify-full' \
  --old-leader-url https://kms.region-a.example.com \
  --claim-ttl-minutes 5 --restart-cmd 'systemctl restart cosmian_kms'
```

1. **Fence check**: it refuses to continue while `--old-leader-url` answers on `/health`, and also when the old leader
   does not answer for a reason other than a refused connection (a timeout may be a network partition): `--force`
   overrides that case once you have fenced the old leader. Without `--old-leader-url` nothing proves that the old
   leader is down, so the script requires `--force`.
2. **Claim**: it waits for the claim of the old leader to expire (`--timeout`, by default the TTL plus one minute).
   An absent `region_leader` row counts as released, and the script continues at once. The row is also absent when
   the old leader's claim never replicated to this region, for example when replication was wired after the first
   leader start (see **Limits**): while the leader runs, check that the row exists in every region's database.
   `--claim-ttl-minutes` (1 to 1440, default 5) must equal the `region_leader_claim_ttl_minutes` of the old leader.
   `--force` deletes the claim instead: use it only once the old leader is fenced by other means.
3. **Configuration**: it sets `region_role = "leader"` and `region_id` in the TOML file, keeps the previous file as
   `<config>.bak` and flushes the new file to disk with `sync`.
4. **Restart**: it runs `--restart-cmd`, then prints `PROMOTE_REGION_OK region=<id> elapsed=<n>s`.

The script reads and writes the claim with `psql "$DATABASE_URL"`; set `KMS_PROMOTE_SQL_CMD` to another SQL client that
reads the statement on standard input (for example `mysql -N -B ...` on Galera). Restart every node of the promoted
region, and set `region_role = "follower"` on the old leader region before it returns: it is refused as a leader while
the new claim is fresh, and must be re-enabled as a follower.

Two rules keep a hard power cut from bringing back an older role (field-tested on a two-region PostgreSQL + Spock
deployment, where two regions acting as leader lost certificate revocations and diverged on rotated key versions):

- **Every non-leader node says `follower` on disk.** The server default is `leader` (single-region deployments rely on
  it), so in a multi-region deployment write `region_role = "follower"` explicitly in every node's configuration, and
  make a node a leader only by promoting it. Only one region's files may say `leader` at any time.
- **Run `sync` after changing the role.** `promote_region.sh` does it for the promoted region. When you demote a
  region by hand (editing `region_role = "follower"`), run `sync` on each node before restarting it, so that a power
  cut cannot restore the previous file content and bring back a second leader.

**Planned switchover.** Demote first, then promote: set `region_role = "follower"` on the current leader region, run
`sync`, restart its nodes one at a time, then run `promote_region.sh` for the new leader (the demoted region still
answers on `/health`, so omit `--old-leader-url` and pass `--force`, which also deletes its claim). The data path is
never interrupted; only CRL generation, ceremonies and auto-rotation pause, about 30 s in the field test.

**Expected recovery time (RTO).** The detection time, plus the claim expiry (up to the TTL after the last refresh,
5 minutes by default; use `--force` after fencing to skip it), plus the restart of the promoted region. CRLs issued by
the old leader stay served by every region until their `nextUpdate`, so the promoted leader has that long to publish
new ones.

**Limits.** The claim read and write are not atomic across regions: two leaders that start within the replication lag
of each other can both succeed, and the running leaders then report each other in their logs. The TTL assumes the
clocks of the regions agree to within a fraction of it. A claim dated in the future (a fast clock) blocks the
other regions until its date passes. A claim is a safety net against a mistaken start, not a replacement for fencing.
When replication is wired after the first leader start, delete the `region_leader` row once so that the next refresh
inserts it again: Spock skips the update of a row the other region never received.

**Game-day drill.** `mise run test:db:pgedge` runs `test_pgedge_leader_region_failover_drill` against two pgEdge
nodes: region A leads and generates a CRL, region A is lost, a second leader is refused, `promote_region.sh` promotes
region B once the claim expired, region B generates CRLs, and the former leader is refused in turn. The test prints
`FAILOVER_DRILL_RTO <seconds>`. Run the same steps in a pre-production environment before relying on them.

## Objects created with the same UID in two regions

Fencing the old leader remains the rule (see [Leader region failover](#leader-region-failover)). When it fails, two
leaders can create the same UID independently: automatic rotation names a key's successor `<name>@<generation>`, so
two leaders rotating the same key both create `<name>@<generation>`, each with its own key material, and each region
encrypts with its own. A client that retries a `Create` with its own identifier on the other region does the same.
Replication then keeps one row per UID in every region (the later commit). Release 5.32.0 and later keep the other
one as well, so that the data encrypted with it stays decryptable (PostgreSQL with Spock only):

1. Every object row carries the identifier of the creation that wrote it (`objects.creation_id`). When a replicated
   row of another creation overwrites a local row, the region whose row loses stages it in
   `object_creation_conflicts`, a table local to each node and not replicated (see
   [Database tables](./tables.md#object_creation_conflicts)).
2. Every minute, each KMS node publishes the staged rows of its region as new objects, and deletes each staged row in
   the transaction that writes its copy: the key material is then held by the copy only. The UID of the copy is the
   discarded creation identifier (a UUID), the key material, owner and domain are the discarded ones, and the copy is
   Deactivated (it decrypts and verifies, it never encrypts or signs), or Compromised or Destroyed when the discarded
   creation reached that state (item 4; a Destroyed copy has no key material), has no Name, no rotation attributes
   and no tags, and has a `ReplacementObjectLink` to the contested UID. Keyset lookups and the rotation scheduler never
   select it. Access rights granted on the contested UID are not copied.
3. The node logs a `[creation-conflict]` message at ERROR level that names the contested UID and the copy UID (no
   key material), and increments the OpenTelemetry counter `kms.region.creation_conflicts.total`. Alert on any
   increase.
4. Lifecycle operations stay with the creation they were made on. Each lifecycle event records the creation of the
   row it was written for (`object_state_events.creation_id`), and only the events of the kept creation apply to the
   kept row. A Revoke or Destroy that the losing region made on its own creation while partitioned therefore leaves
   the kept row's state and key material as they are, and the copy shows the state that creation reached
   (Compromised, Destroyed).

When it happens:

1. Fence one of the two leaders if that is not done yet.
2. Find the copies: the `[creation-conflict]` error log names each contested UID and its copy, and
   `kms.region.creation_conflicts.total` counts them. The owner can also run a KMIP `Locate` with a
   `ReplacementObjectLink` to the contested UID: it returns the copy and, for a rotation successor, the predecessor
   key, which the rotation linked to the same UID (the copy is the one without a Rotate Name).
3. Decrypt the data that the region whose row lost encrypted under the contested UID with the copy UID instead
   (decryption with the contested UID now fails for that data), and re-encrypt it with the current key. Grant access
   to the copy first if users other than its owner must decrypt.
4. Destroy the copy once nothing depends on it, like any key: its key material is erased, and a copy destroyed or
   removed is never published again.

Limits: the protection needs every region on 5.32.0 or later. A row written before the upgrade, or in a region whose
database has not run 5.32.0 yet (NULL `creation_id`), is converged as before. An older release started on a database
that 5.32.0 already wrote leaves its schema and triggers untouched (newer compatible writer): the staging continues,
but only the nodes running 5.32.0 or later publish the copies; until then the staged rows keep the discarded key
material on the node that staged them. A lifecycle event written by a release before 5.32.0 carries no creation and
still applies to every creation of its UID. The copy keeps the discarded row as it was when
replication overwrote it; a write made in the losing region after that is not in the copy. A node of the losing region
can keep serving the discarded key material under the contested UID from its object cache after replication overwrote
the row (the cache revalidates the state, not the key material, and an entry stays while it is used): data that region
encrypts under the contested UID until its nodes restart, until the entry is left unused for
`unwrapped_cache_max_age`, or until `unwrapped_cache_max_ttl` when set (see [Object cache](../object-cache.md)), also
needs the copy. MySQL with Galera certifies writes instead of keeping the last one and
is not concerned.

## Operating Spock

A 2-region field test of KMS 5.30.0 (PostgreSQL 18.7 and 16.16, Spock 5.0.15, two AWS regions, round-trip time about
67 ms) kept every acknowledged key across KMS kills, PostgreSQL and host crashes, partitions, region loss, disk full,
clock skew and rolling upgrades. Replication lag was about 37 ms and client-visible unavailability 3 s at most. It also
showed which settings and procedures an operator must add: none of them needs a code change. The recovery point
objective (RPO) equals the replication lag.

### WAL retention

With the default `max_slot_wal_keep_size = -1`, a replication slot keeps WAL for as long as its peer is absent, until
the disk is full: about 13.6 GB per hour at 300 object creations per second.

- Set `max_slot_wal_keep_size` to a bound that covers the longest outage you accept (for example the creation rate times
  that duration). A peer that stays away longer loses its slot and must be rebuilt, see
  [Rebuilding a destroyed region](#rebuilding-a-destroyed-region).
- Put the WAL on a separate volume, so that a full WAL volume does not stop the data files.
- Alert at 70 % of the WAL volume.

### Apply errors

The default `spock.exception_behaviour = transdiscard` drops a transaction that the peer rejects, silently: in the
field test, 12 keys acknowledged in one region were missing in the other while the subscription still reported
`replicating`.

- Set `spock.exception_behaviour = sub_disable` in `postgresql.conf` on every node. Replication then stops at the
  first error, and resumes without loss once the cause is fixed and the subscription is enabled again
  (`spock.sub_enable`). Do not skip the failed transaction (`spock.alter_sub_skip_lsn`): that loses it.
- Monitor `spock.exception_log` (any new row is an incident) and the subscription status. The monitoring stack of
  the repository raises `SpockApplyError` for one hour after each new row, and `PostgresExporterScrapeError` when
  the exporter cannot read the Spock tables (see [Multi-region monitoring](https://github.com/Cosmian/kms/blob/develop/monitoring/README.md#multi-region-monitoring)).

### Reconnection after a partition

After the network was repaired, replication resumed only about 70 s later, and 119 s after an ACL drop that left the
TCP connections hanging. Shorten both delays:

- Add TCP keepalives to the DSN of every subscription, for example
  `keepalives=1 keepalives_idle=10 keepalives_interval=5 keepalives_count=3`.
- Lower `wal_sender_timeout` (default 60 s) on every node so that a publisher drops a dead subscriber sooner.

Treat these values as a starting point and tune them against your own network: too short a timeout drops healthy
connections during a latency spike.

### Clock synchronization

`last_update_wins` follows commit timestamps. With a +30 s skew, one region won 20 of 20 conflicts. The leader dates
each CRL from its own clock: with a +10 min skew, a CRL was rejected as "not yet valid". The `objects.written_at`
write clock, which settles same-identifier writes (see [Operating notes](#operating-notes)), is a wall clock too.

- Run chrony (or an equivalent) on every database and KMS host.
- Alert when a clock drifts by 1 s or more from the others.

### Rebuilding a destroyed region

Run on the surviving node, then on the new one:

1. On the survivor, drop the orphan subscription (`spock.sub_drop`) and the replication slot of the lost region
   (`pg_drop_replication_slot`, see `pg_replication_slots`). Without this the slot retains WAL, see
   [WAL retention](#wal-retention).
2. On the new node, create the subscription to the survivor with `spock.sub_create(..., synchronize_structure := true,
   synchronize_data := true)`. The field test copied 2.3 M objects (5.9 GB) in 168 s. Then create the reverse
   subscription on the survivor, without synchronization, because the replication is bidirectional.
3. Add the tables to the replication set on the new node: `spock.repset_add_all_tables('default', ARRAY['public'])`,
   then `spock.repset_remove_table('default', 'cluster_nodes')` and
   `spock.repset_remove_table('default', 'object_creation_conflicts')`.
4. **Check the wiring.** `repset_add_all_tables` can deadlock with the apply worker of the freshly synchronized node.
   The wiring then fails quietly, and outbound replication is mute while Spock reports `replicating`. On every node,
   list the public tables missing from the replication set, and retry step 3 until the query returns no row:

   ```sql
   SELECT t.tablename FROM pg_tables t
   WHERE t.schemaname = 'public' AND t.tablename NOT IN ('cluster_nodes', 'object_creation_conflicts')
     AND NOT EXISTS (SELECT 1 FROM spock.replication_set_table r
                     WHERE r.set_reloid = format('public.%I', t.tablename)::regclass);
   ```

   This is the check of `mr_guard_replication_set_complete`, which `mise run test:db:multi-region-guards` runs only
   against its own pgEdge test containers. In production, the monitoring stack runs the same query on every node and
   raises `SpockReplicationSetIncomplete` when a table stays outside the replication set for 5 minutes. Finish with
   the convergence check of the next section.

### Health is not convergence

`spock.sub_show_status()` showed `replicating` while the peer was stopped, and `/health` showed `UP` while replication
ran in one direction only. Neither proves that the regions agree. Compare row counts and a checksum of `objects` in
both directions on a schedule, and after any rebuild.

### Promotion and restarts

Restart the KMS nodes of a region **one at a time** when you change `region_role`: startup time grows with the
database size, and restarting both nodes of a region at once cut its data path for 303 s. The startup time of
releases before 5.32.0 grows with the object count ([#1758](https://github.com/Cosmian/kms/issues/1758)); on those,
run `ALTER ROLE <kms_user> SET work_mem = '256MB'` on every node (role settings are not replicated) until you upgrade.

### PKI and grants

- Revoke certificates on the leader region. A revocation on a follower is accepted, but no CRL includes it until the
  leader regenerates one (see [Operating notes](#operating-notes)).
- Send `grant` and `revoke` of an object through one region only: concurrent changes of `read_access` drop one
  side, and the field test saw a revocation undone after a partition. After a partition, compare `read_access`
  across the regions.

### Clients and load balancers

- Probe `GET /health?strict=true`.
- After a failure, keep an endpoint out of rotation for longer than 5 s: with a 5 s quarantine, a client that
  preferred the failed region halved its throughput.
- Before 5.32.0, an API-token KMS answered `401` instead of `503` when its database was down
  ([#1759](https://github.com/Cosmian/kms/issues/1759)): treat a `401` from it as an outage.

## Operating notes

- Set `region_role` once per region (`--region-role` or `KMS_REGION_ROLE`) and `region_id` (`--region-id`); never configure two leaders (see [Leader region failover](#leader-region-failover)). On Kubernetes
  the Helm chart sets it with `kms.regionRole` (set `kms.multiRegion: true` so that an empty role is refused rather than run as a second leader) and ships example values for a leader and a follower region
  ([Helm chart](../../integrations/kubernetes/helm.md#multi-region-active-active)).
- Do not enable `clear_database` on a multi-region node: the deletes replicate to every region.
- Use identical `ceremony_secret` values in every region.
- The leader initializes the shared KV/SSH identifier key (`kv_metadata_uid_key` in `parameters`) at startup.
  Followers only read the replicated value; until it arrives, KV and SSH CA/role requests return a retry error
  instead of creating a competing key. No leader-side API request is needed to bootstrap it. Existing deployments
  that already generated different keys in separate regions require operator reconciliation before enabling traffic;
  startup does not rewrite existing records.
- Check `GET /health?strict=true` of each region separately: a region's health is its own database, HSMs and KMIP
  socket server.
- The validated topology is **two nodes**. In a three-node or larger full mesh, an `objects` update
  that reaches a node before its insert is discarded together with its whole transaction
  (Spock `transdiscard`), which can drop that transaction's lifecycle events on that node.
- Lifecycle events are never compacted; compaction would need cross-region coordination.
- **Client-chosen unique identifiers.** When two regions create an object with the same client-chosen
  identifier before either creation has replicated (for example a client that retries a `Create` whose
  response was lost, on the other region), the object of the later commit wins in every region once
  replication settles, and the other one is kept as a Deactivated copy (see
  [Objects created with the same UID in two regions](#objects-created-with-the-same-uid-in-two-regions)). During the replication lag, the two regions serve different key material for that
  identifier. Make client-chosen identifiers unique per region (or let the server generate them), retry an
  ambiguous `Create` only on the region that received it. Updates, `Activate` and `Destroy` of that identifier
  in either region before replication has settled converge too: the later write wins in every region, and
  lifecycle states merge as described in [Object-state conflict merge](#object-state-conflict-merge). Two
  exceptions keep different rows until the `UPDATE` below is run: two writes closer to each other than the
  duration of one database transaction, and a write that changes only the lifecycle state of an object larger
  than about 2 kB (replication does not resend its unchanged key material).
  Deleting the identifier in one region while both creations are in flight leaves the object present in only
  one region: Spock replicates a delete by primary key and keeps no tombstone, so the delete removes the other
  region's row, and that region's insert then recreates the row on the deleting node. No release repairs it by
  itself, so avoid it by the same rules. To detect it, run `SELECT id FROM objects WHERE id = '<uid>';` in every
  region once replication has settled. To repair it, run the following in one transaction on the node that
  still holds the object (it deletes the object, its tags, grants, attribute index and lifecycle events; the
  deletes replicate to the other regions):

  ```sql
  BEGIN;
  DELETE FROM object_state_event_tombstones WHERE event_id IN
    (SELECT event_id FROM object_state_events WHERE object_id = '<uid>');
  DELETE FROM object_state_events WHERE object_id = '<uid>';
  DELETE FROM objects WHERE id = '<uid>';
  DELETE FROM tags WHERE id = '<uid>';
  DELETE FROM object_attributes WHERE id = '<uid>';
  DELETE FROM read_access WHERE id = '<uid>';
  COMMIT;
  ```

  Then wait for replication and check that no row of the identifier is left in any region. A SQL repair does not
  invalidate the in-memory caches: the server of that node can keep serving the object until its entry is evicted
  (see [Object cache](../object-cache.md)) or the server restarts.
  Releases from 5.30.0 before 5.32.0 can instead keep the two objects diverged permanently
  (COSMIAN-2026-090, listed in `SECURITY.md`). Upgrade every region; to repair an
  affected identifier, run
  `UPDATE objects SET object = object || '', attributes = attributes || '{}'::jsonb WHERE id = ANY(ARRAY['<uid>', ...]);`
  on the node that holds the object to keep: its row then replaces the other regions' row
  (seconds, depending on the replication lag). The statement rewrites `object` and `attributes` on purpose:
  replication does not resend an unchanged large (TOAST) value, so an `UPDATE` that leaves them untouched
  would not repair a large key or certificate.
- SQLite and Redis-with-Findex are not multi-region targets: a `region_role = "follower"` on them is rejected
  at startup.
- Objects stored in an HSM do not replicate, including HSM-backed sub-CA keys: a region that signs CRLs or OCSP
  responses with such a key needs the same HSM keys.
- Auto-rotation of HSM-resident keys runs on the leader region only, like every auto-rotation: the new key is created
  in the leader region's HSM, which does not replicate. The other regions' HSMs are not rotated by the job, and a
  rotated `hsm::` identifier replicated with the object metadata must be provisioned in each region's HSM before that
  region uses it.
- A certificate revoked on a follower does not regenerate the CRL (the follower's automatic regeneration is refused).
  The leader republishes it at the next run of its CRL revocation check (every `crl_revocation_check_minutes`,
  default 5 min when `region_id` is set or the role is `follower`, when `kms_public_url` is set), which regenerates a stored CRL whose revoked certificates changed;
  every `crl_refresh_check_hours` (default 1 h) it also regenerates a CRL near its `nextUpdate`
  (`crl_refresh_overlap_hours`, default 24 h). To publish a revocation at once, revoke on the leader region, or run
  `ckms certificates generate-crl` on the leader after revoking on a follower.
- The same check repairs a CRL that misses a revocation after replication converges, such as one published by a
  second leader or by a leader that restarted on a database that had not caught up. To narrow the second case, the
  CRL scheduler does not run at startup: its first run comes one `crl_revocation_check_minutes` period later.
  A leader without `region_id` keeps the single-region default (no check, a run at startup): set `region_id`,
  or set `crl_revocation_check_minutes` explicitly.
- The OCSP response cache is per KMS process: a revocation evicts the cached response of the node that served it
  only, and the other nodes of every region answer nonce-less requests from their cache until `ocsp_cache_ttl_secs`
  (default 86400 s) elapses. Keep `ocsp_cache_ttl_secs` low in a multi-region deployment.
- Upgrade one region first, then the others in the same window, stopping every older node before starting the new release.
  On PostgreSQL, release 5.29.0 starts on the upgraded database, but lifecycle triggers override its direct state writes.
  See [Database tables](./tables.md#deliberate-postgresql-downgrade-and-return) for the downgrade procedure and round-trip limits.
  On Galera, start the first node alone before the others.
- To check a deployment, run `mise run test:db:multi-region-guards`: it verifies the primary keys,
  the `ENABLE ALWAYS` triggers, the Spock wiring (PostgreSQL), the Galera wiring (MySQL) and the operator
  configuration (exactly one leader, PostgreSQL or MySQL backend identical across regions, identical ceremony secret).

## MySQL with Galera

A region can instead run on a **MySQL Galera cluster** spanning the regions (Percona XtraDB Cluster is the validated
flavor, tested with two nodes; MariaDB Galera and MySQL Group Replication in multi-primary mode are expected to work
but are not validated). Galera certifies each transaction on every node and aborts a conflicting commit (error 1213),
which the KMS already retries, so there is no last-update-wins merge to guard against:

| Data | Convergence on Galera |
| ---- | --------------------- |
| Object payload, attributes, tags | Certification: a conflicting commit is retried |
| Object lifecycle `State` | The KMS joins the stored state with the new one in the writing transaction (`Destroyed` and `Compromised` never regress); a batch Undo writes the state explicitly |
| Key material of a `Destroyed` object | An update of the payload leaves the zeroized payload in place |
| AES-GCM invocation counts | Exact: the counter row is locked, no delta-apply is needed |
| Grants | Read-modify-write: a concurrent grant and revoke can drop one side, as on PostgreSQL |
| Usage Limits counters, KV v2 check-and-set | Exact: certification aborts the concurrent commit, which retries on the fresh row |
| Node heartbeats (`cluster_nodes`) | **Replicated**: Galera cannot exclude a table, so `GET /cluster/status` lists the nodes of every region |

Operating notes:

- Point all the KMS nodes of a region at the **same** database node, and run an arbitrator (`garbd`) in a third site.
- Start the KMS servers of different regions one after the other when you can. Two servers that start at the same
  time on two Galera nodes can make one of them stop with `ERROR 1213 (40001): Deadlock found when trying to get lock`,
  while both create the schema and record the database version. The error is transient: the second start succeeds, so
  run the server under a supervisor that restarts it (the packaged systemd unit has `Restart=on-failure` and
  `RestartSec=3s`, and Kubernetes restarts a failed pod). It is most likely on an empty database or with a high latency
  between the Galera nodes. A script or a CI job that starts several regions at once must tolerate one restart.
- Scheduled jobs: Percona XtraDB Cluster in strict mode (and MariaDB Galera) refuses `GET_LOCK`. The KMS then takes a
  committed lease on a row of `kms_cron_leases` (300 seconds, renewed every 100 seconds while the job runs, on the clock of the database
  node: keep the nodes NTP-synchronised), which Galera replicates: a job runs once across the cluster. A rolling upgrade from a release before 6.0 is
  degraded until every node runs 6.0. Key auto-rotation is leader-region only anyway.
- `region_role = "follower"` is accepted on PostgreSQL and MySQL only.
- A node still running the previous release keeps plain state writes until every region is upgraded.

!!! warning
    Grants use whole-row last-write-wins. Re-check the effective permissions of an object after a
    concurrent grant and revoke in two regions.
