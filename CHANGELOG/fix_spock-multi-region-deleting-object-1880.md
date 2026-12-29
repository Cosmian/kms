## Documentation

- Multi-region (PostgreSQL + Spock): document how to detect and repair a client-chosen identifier that was created in two regions before replication settled and then deleted in one of them. The object stays in one region only (Spock keeps no delete tombstone); the multi-region guide now gives the SQL transaction that removes it from every region ([#1880](https://github.com/Cosmian/kms/issues/1880)).

## Testing

- `test:db:pgedge` covers that scenario in both creation orders and on either deleting region, and checks that the documented repair leaves no row of the identifier in any region.

---

Fixes #1880
