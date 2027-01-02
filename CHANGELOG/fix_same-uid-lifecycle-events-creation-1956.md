## Bug Fixes

### Database

- Multi-region PostgreSQL (Spock): a Revoke or Destroy made in one region on its own creation of a UID that another region also created during a partition no longer applies to the row that replication kept. Before, the Destroy also replaced the kept key's material with the destroyed payload of the other key. Each lifecycle event now records the creation of the row it was written for (`object_state_events.creation_id`), and only the events of the row's creation (or events written by an older release, without one) are derived onto it; the published copy of the discarded creation shows the state that creation reached (Compromised, Destroyed) ([#1956](https://github.com/Cosmian/kms/issues/1956)).
  - **Upgrade action:** on a multi-region PostgreSQL deployment, run `ALTER TABLE object_state_events ADD COLUMN IF NOT EXISTS creation_id VARCHAR(36);` on every node before starting this release in any region: Spock discards replicated rows carrying a column the receiving node lacks. `mise run test:db:multi-region-guards` checks it.

---

Fixes #1956
