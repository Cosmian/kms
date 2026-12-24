## Bug Fixes

### Database
- PostgreSQL: a database that accepts the connection but never answers (frozen host, paused container) no longer blocks KMIP requests and server start forever. Getting a pooled connection now fails after at most 30 s waiting for a free connection, 5 s creating one and 1 s recycling one. A query already running when the database freezes is not interrupted.

## Build

- Add the `test_pgedge_partition_negative` and `test_pgedge_region_outage_negative` multi-region tests (replication partition, region database stopped, restarted, paused or unreachable at startup) to `mise run test:db:pgedge` and `mise run test:db:multi-region-guards`.
