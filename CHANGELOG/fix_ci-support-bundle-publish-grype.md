## Bug Fixes

### Server
- `GET /support/bundle` answered 500 ("application data is not configured correctly") because the handler extracted `Data<Arc<KMS>>` while the server registers `Data<KMS>`.

## Build

- `cargo publish` of `cosmian_kms_server` compiles again: the `upgrade` command's signing key is embedded from a copy inside the crate (kept in sync with `nix/signing-keys/` by a unit test) instead of a path outside it.
- The Docker image scan fetches the Grype vulnerability database with retries and fails if it cannot, instead of scanning without it.
