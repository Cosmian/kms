## Bug Fixes

### Server
- Wait for the peer replica holding the `bind-stored-objects` startup lock to set `kek_row_bound` (or release the lock on failure) before opening HTTP/KMIP traffic, instead of skipping the wait and serving unbound KEK rows ([#1550](https://github.com/Cosmian/kms/issues/1550)).

## Documentation

- Align the `tables.md` row-binding downgrade instructions with `kek_row_bound` (including `kms::parameter::kek_row_bound` on Redis-with-Findex) ([#1550](https://github.com/Cosmian/kms/issues/1550)).
