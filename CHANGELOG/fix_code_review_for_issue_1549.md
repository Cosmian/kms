## Bug Fixes

### Database
- Record the in-flight target version (`upgrading_to`) before startup DDL or migration steps run and clear it on completion, so rolling back to an older KMS after a newer release crashes mid-upgrade is refused even before `db_version` advances ([#1549](https://github.com/Cosmian/kms/issues/1549)).
- Read `MIN_COMPATIBLE_VERSION` from `migrate.rs` in the database upgrade gate script instead of hardcoding `5.30.0`, and deduplicate the startup parameter reads in `Migrate::bootstrap` ([#1549](https://github.com/Cosmian/kms/issues/1549)).
