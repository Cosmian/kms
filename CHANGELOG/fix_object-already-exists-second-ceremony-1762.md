## Bug Fixes

- PostgreSQL multi-region (Spock): a Crypto Officer ceremony activated in a region promoted to leader no longer fails with `Object_Already_Exists`. Activation rows now get a random id, so rows written by different regions never collide ([#1762](https://github.com/Cosmian/kms/issues/1762)).

## Testing

- `test:db:pgedge` covers Crypto Officer activations written in both regions and, in non-FIPS mode, a ceremony activated after a leader-region change.
