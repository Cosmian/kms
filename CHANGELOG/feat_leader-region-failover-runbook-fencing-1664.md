## Features

### Multi-region

- Add the `region_id` setting (`--region-id`, `KMS_REGION_ID`) and `region_leader_claim_ttl_minutes`
  (`--region-leader-claim-ttl-minutes`, `KMS_REGION_LEADER_CLAIM_TTL_MINUTES`, default 5). A leader region with a
  `region_id` writes a claim in the replicated `parameters` table, refreshes it while it runs, and **refuses to start**
  while another region holds a claim younger than the TTL, so a second leader is detected at startup. Without
  `region_id` the behavior is unchanged; no schema change. The configuration wizard asks for the `region_id` of a leader
  region.
- Add the leader-region failover runbook ([Multi-region active-active deployment](../documentation/docs/configuration/database/multi_region.md#leader-region-failover))
  and `.mise/scripts/ops/promote_region.sh`, which checks that the old leader is down (`--old-leader-url`, or `--force`
  once the operator fenced it), waits for (or with `--force` deletes) its claim, switches `region_role` and `region_id`
  in the configuration file and restarts the region. The claim detects a second leader; it does not fence a running one.
- `promote_region.sh` flushes the rewritten configuration file with `sync`, and the runbook states two rules from the
  field test: keep `region_role = "follower"` explicit on disk on every non-leader node, and run `sync` after any
  role change; it also documents the planned switchover (demote, then promote).
- Add a game-day drill to `mise run test:db:pgedge` (`test_pgedge_leader_region_failover_drill`): the leader region is
  lost, a second leader is refused, region B is promoted and generates CRLs, and the recovery time is printed.

---

Closes #1664
