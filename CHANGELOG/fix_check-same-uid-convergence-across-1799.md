## Bug Fixes

### Database

- Multi-region PostgreSQL (Spock): an object created with the same client-chosen UID in two regions now converges even when a region updates, activates or destroys it before replication settles (except a state-only change of an object larger than about 2 kB); previously both regions could keep different rows, with different key material, permanently ([#1799](https://github.com/Cosmian/kms/issues/1799)). PostgreSQL gets a new `objects.written_at` column, the time of the row's last local write, which the lifecycle trigger uses to settle these replicated updates.
  - **Upgrade action:** on a multi-region PostgreSQL deployment, run `ALTER TABLE objects ADD COLUMN IF NOT EXISTS written_at TIMESTAMPTZ;` on every node before starting this release in any region: Spock discards replicated rows carrying a column the receiving node lacks. `mise run test:db:multi-region-guards` checks it.

---

Fixes #1799
