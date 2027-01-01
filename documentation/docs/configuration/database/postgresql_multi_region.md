# Multi-region active-active PostgreSQL (Spock / pgEdge / BDR)

The KMS supports multi-region active-active deployments using PostgreSQL with a logical multi-master replication extension, validated with pgEdge Spock (`ghcr.io/pgedge/pgedge-postgres`); other extensions are not validated (see [Extension requirements](#extension-requirements)). In this topology, each region runs a local KMS instance group connected to a local PostgreSQL node, serving local reads and writes for minimum latency. State converges asynchronously across regions via bidirectional logical replication.

!!! note
    A region can run on a MySQL Galera cluster instead (Percona XtraDB Cluster): see [MySQL with Galera](./multi_region.md#mysql-with-galera). A `region_role = "follower"` on SQLite or Redis-with-Findex is rejected at startup.

KMS server nodes do not communicate directly with each other over the network. All cross-region state coordination and replication are handled entirely at the database layer:

![Leader and follower regions with multi-master PostgreSQL replication](diagrams/configuration_multi-region-topology.svg)

The validated topology has two PostgreSQL nodes. Larger meshes are not supported by this deployment profile; see the [replication limits](./multi_region.md#operating-notes).

## Topology and `region_role`

To prevent split-brain conflicts on operations requiring global coordination, the deployment defines a topological role per region via the `region_role` configuration setting:

```toml
# /etc/cosmian/kms.toml
region_role = "leader"    # exactly one region per deployment
# region_role = "follower"  # all other regions
```

Or via CLI flag `--region-role <leader|follower>` or environment variable `KMS_REGION_ROLE`.

Give each region its own `region_id` (`--region-id`, `KMS_REGION_ID`): a leader then refuses to start while another
region holds a fresh leader claim, which catches a second leader. The claim lifetime is
`region_leader_claim_ttl_minutes` (`--region-leader-claim-ttl-minutes`, default 5). To replace a lost leader, follow
[Leader region failover](./multi_region.md#leader-region-failover).

## Leader-only operations

Exactly one region across the entire deployment MUST be designated `leader` (`region_role = "leader"`, which is the default). All other regions MUST be configured as `follower`.

The `leader` region is the only region permitted to execute:

1. **X.509 CRL generation and background refresh** — RFC 5280 §5.2.3 requires strict per-issuer `crlNumber` monotonicity. Concurrent issuance from uncoordinated writers violates this requirement.
2. **Crypto Officer ceremony activation and revocation** — Key ceremonies rely on dual-control quorum and activation history; safety takes priority over local write availability.
3. **Background key auto-rotation and renewal warnings** — the job locks of the [cluster coordination](../../installation/cluster_coordination.md) live in each region's own database, so they cannot keep two regions from rotating the same key. A follower skips the job; enable `auto_rotation_check_interval_secs` on the leader region.

If a client attempts CRL generation or ceremony activation/revocation against a node configured with `region_role = "follower"`, the request is rejected immediately with an HTTP 422 error instructing the client to target the leader region. Background CRL refresh and auto-rotation cron tasks on followers are automatically skipped.

CRL endpoints and the Crypto Officer ceremony across regions are described in [CRL and Crypto Officer ceremony across regions](./multi_region_crl_ceremony.md).

Every other operation (key generation, encryption, decryption, access grants, Locate, etc.) executes locally on any region with no leader dependency.

![Object created in region A and used from region B after replication](diagrams/configuration_object-replication.svg)

## State conflict resolution (lifecycle event log)

In multi-region active-active replication, object `State` transitions can race across regions (e.g. an object deactivated in region A while destroyed in region B). Spock's commit-timestamp last-write-wins (LWW) drops an incoming row older than the local row before any trigger runs, so a state column on `objects` cannot converge.

On PostgreSQL the KMS therefore records every lifecycle transition as an insert-only row in `object_state_events` (a row is never updated, so it never conflicts). `ENABLE ALWAYS` triggers derive `objects.state` from the live events, so they also fire in replication apply sessions. The derived state is the join of all events, using the NIST SP 800-57 / KMIP lifecycle phases plus a sticky *compromised* flag:

$$\text{PreActive} < \text{Active} < \text{Deactivated} \;/\; \text{Compromised} < \text{Destroyed}$$

`Compromised` joined with `Destroyed` yields `Destroyed_Compromised`. The zeroized payload written by Destroy is snapshotted in the destroyed event, so a concurrent payload write in another region cannot restore key material on a destroyed object.

End-of-life events also snapshot the stored attributes. When the regions converge on a row whose attributes belong to the state that lost, the triggers rebuild them from the snapshots so that they describe the merged state (see [The event log](./multi_region.md#the-event-log)).

A legitimate backward transition (KMIP batch UNDO, import-replace) removes only the events its region has observed (rows in `object_state_event_tombstones`) and appends a new event. A higher transition made concurrently in another region and not yet received still wins. Events are never compacted, and the validated topology is two nodes.

## Permissions and access control (LWW)

`read_access` holds one row per object and user, with the list of granted operations. Every grant or revoke rewrites
that whole row, and concurrent writes converge through the replication extension's row-level conflict resolution
(`last_update_wins`): one region's change is dropped, with no error. This applies to changes of *different* operations
too. For example, a revocation of `decrypt` in one region and a grant of `encrypt` in the other during a partition can
end with `decrypt` granted again.

Make access-right changes (`grant` and `revoke`) in one region only, and after a partition compare `read_access` across
the regions (see [PKI and grants](./multi_region.md#pki-and-grants)). Storing one row per operation, so that
concurrent changes merge, is tracked in [#1909](https://github.com/Cosmian/kms/issues/1909).

## Extension requirements

The implementation is validated with pgEdge Spock. Another logical multi-master extension needs the same settings
and an equivalent of Spock delta-apply for `gcm_invocations.count`; it is not validated. Requirements:

- `wal_level = logical`
- `track_commit_timestamp = on`
- Every public KMS table in the replication set except the node-local `cluster_nodes` and
  `object_creation_conflicts`, including the lifecycle event tables `object_state_events` and
  `object_state_event_tombstones`, and delta-apply on `gcm_invocations.count`. With Spock, run on every node:

  ```sql
  SELECT spock.repset_add_all_tables('default', ARRAY['public']);
  SELECT spock.repset_remove_table('default', 'cluster_nodes');
  SELECT spock.repset_remove_table('default', 'object_creation_conflicts');
  ALTER TABLE gcm_invocations ALTER COLUMN count
    SET (log_old_value = true, delta_apply_function = spock.delta_apply);
  ```

See [Multi-region active-active deployment](./multi_region.md#scheduled-jobs-and-cluster-coordination) for why.

## Operating

WAL retention, apply-error behaviour, reconnection after a partition, clock synchronization, region rebuild and the
health checks are in [Operating Spock](./multi_region.md#operating-spock).

## See also

- [Databases overview](./configuration.md)
- [Multi-region active-active deployment](./multi_region.md)
- [CRL and Crypto Officer ceremony across regions](./multi_region_crl_ceremony.md)
- [Database tables](./tables.md)
