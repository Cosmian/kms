## Testing

- Shared stdlib KMIP JSON-TTLV test helper `.mise/scripts/lib/kmip_json.py` (moved from `.mise/scripts/test/db/kmip_json_client.py`): `post` (plain HTTP, TLS, mTLS, optional `RequestMessage` envelope), `wait_ready`, `find_all`/`find_first` (same semantics as the Rust vector runner), `load_vector` (`{{name}}`, `{{hex:name}}`, `{{$ENV}}` substitution of `test_data/vectors/**` requests), payload builders, and the cross-version attribute normalizer with its known per-version differences. Bash scripts use it through `python3 kmip_json.py post|find|wait-ready`.
- Migrated `verify_db_upgrade.py`, `generate_db_migration_fixtures.sh`, `test_jose.sh` and `test_secret_cosmian_kms.sh` to it; `test_kmip_json.py` is its self-check, run by `test:db:upgrade`.
