## Bug Fixes

- Multi-region (PostgreSQL Spock): the `objects.domain` column is added by a guarded pre-add step and documented in the replication guide; `derivation_reservations` is added to the replication set with its existing rows.
- Redis-with-Findex: the OPA domain of an object is kept when the object is rewritten.
- A newly generated CRL that cannot be persisted is reported as an error instead of being served from cache and later replaced by the older stored CRL.
- Vault PKI `sign-intermediate`: an unparsable `ttl` is refused instead of being ignored.
- Bulk kill-switch: a key whose write fails no longer stops the run; every key is tried and the error lists the keys changed and the keys left unchanged.
- HSM configuration reload: a failed rollback is reported as a server error and logged as "the new configuration stays active".
- HSM store failures are no longer returned as an empty result (CBOM inventory and HSM-only searches), and an unsupported HSM-store request returns `Feature_Not_Supported` instead of `General_Failure`.
- PostgreSQL startup errors include the SQLSTATE and server message.
- `transit` key-type lookups report database and key-conversion errors instead of discarding them.
- `ckms derive-key` refuses `--wrapping-key-id`, `--counter` and `--label` when the method is not NIST800-108-C.

## Documentation

- OpenAPI: `/ui/login_as` request and responses (realm, 400 on unknown realm).
- Server configuration template: `opa_url` and `certify_default_ca_uid`.
