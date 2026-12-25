## Bug Fixes

- `JoinSplitKey` on Crypto Officer ceremony shares no longer fails with `Object_Already_Exists` when the source key UID is already taken (a second join of the same shares, a key destroyed but not purged, a row replicated from another region). The first join still returns the source key UID; later joins store the reconstructed key under a new UUID ([#1785](https://github.com/Cosmian/kms/issues/1785)).
