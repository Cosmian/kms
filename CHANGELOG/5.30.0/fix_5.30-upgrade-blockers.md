## Bug Fixes

### Upgrade from 5.29.x
- Keep the order of the `jwt_auth_provider` entries (command-line flags or TOML list). It was random at every start, so with two or more providers a user's identity flipped between `email` and `email#<issuer>` across restarts and cluster nodes. The first provider keeps the bare `email`.
- Refuse a configuration rejected by the 5.30 startup checks (no authentication on a non-loopback bind, non-random `ui_session_salt`, `http://` verifier URLs, authentication bypass options) before the database is opened. A refused start no longer migrates the database, so the previous release still opens it.
- Make a software RSA `key_encryption_key` work when `key_encryption_key_wrapping_algorithm` is unset: it wraps with `CKM_RSA_AES_KEY_WRAP` (as with `rsa-oaep`). Before, every wrap failed with `BlockCipherMode is only used for a SymmetricKey object`, so `rsa-oaep` had to be set; databases of 5.29.0 and earlier therefore already carry the configured algorithm.
- Run the 5.30 `StoredStateSync` migration step in batches of 1000 rows, each batch committed on its own: memory stays bounded and an interrupted run resumes instead of starting over.

### Packaging
- Print a warning with the last 20 log lines at the end of a Debian or RPM upgrade when `cosmian_kms.service` is not running afterwards (for example a kept `kms.toml` that 5.30 refuses). The package stays installed.
- Helm: default to `strategy.type=Recreate` so that two KMS versions never run on one database during an upgrade, and raise the `startupProbe` budget to 60 minutes so that a long database migration is not killed. **Upgrade action:** with `--reuse-values`, add `--set strategy.type=Recreate` (see [Upgrading to 5.30](documentation/docs/installation/upgrading/upgrade_to_5_30.md)).

## Documentation

- Upgrade guide to 5.30: effect of `crypto_officer_users` on object creation, the `kek_row_bound` recovery, strict configuration parsing (`[auth]` table of old packaged `kms.toml`), the refusal before the database is opened, the package warning.
- Remove the 58-character UID limit of an RSA key encryption key from the 5.30.0 release notes: it does not apply.
