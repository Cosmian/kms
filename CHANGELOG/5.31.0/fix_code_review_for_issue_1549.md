## Bug Fixes

### Database
- Record the in-flight target version (`upgrading_to`) before startup DDL or migration steps run (including on unversioned 5.15–5.29 SQL databases) and clear it on completion. Binaries that read this marker can refuse a crashed newer upgrade before `db_version` advances. Fence Redis migration metadata writes against the active lease token ([#1549](https://github.com/Cosmian/kms/issues/1549)).
- Read `MIN_COMPATIBLE_VERSION` from `migrate.rs` in the database upgrade gate script instead of hardcoding `5.30.0`, and deduplicate the startup parameter reads in `Migrate::bootstrap` ([#1549](https://github.com/Cosmian/kms/issues/1549)).
