## Bug Fixes

### Database

- MySQL backend: retry transactions that a Galera cluster (Percona XtraDB Cluster, MariaDB Galera) aborts on a certification conflict, reported as `ERROR 1213 … WSREP detected deadlock/conflict` or as `ERROR 1180 … Got error 149 - 'Lock deadlock; Retry transaction' during COMMIT`. These conflicts made concurrent writes on two active-active nodes fail instead of being retried.

## Build

- Docker images: build `curl`, `libssh2` and `wget` against zlib 1.4. The image's nixpkgs zlib 1.3.2 already carries the CVE-2026-85091 patch, but Grype flags it by version and fails the image scan.

## CI

- Release: the crates.io publication resumes a partly published tag and waits out the crates.io rate limit (HTTP 429) instead of failing; GHCR image pushes retry on transient registry errors.
- Nightly: the `otel` observability test no longer exits silently on a SIGPIPE, and the database upgrade gate retries a container whose random host port was already in use.
