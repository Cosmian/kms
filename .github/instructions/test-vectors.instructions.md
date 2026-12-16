---
name: 'Test Vectors'
description: 'Keep test vector directories, the runner registration, and the README count in sync'
applyTo: 'test_data/vectors/**, crate/test_kms_server/**/*.rs'
---

# Test vector sync

A test vector change spans the data directory, the runner, and the README.

## Checklist

- [ ] Directory created: `test_data/vectors/<category>/<name>/`
- [ ] `manifest.toml` and TTLV-JSON step files written
- [ ] Test function added to `crate/test_kms_server/src/vector_runner.rs`
- [ ] `crate/test_kms_server/README.md` regenerated with `mise run docs:sync-vectors` (never hand-edited)
- [ ] Vector committed in the `test_data` submodule, then the gitlink bumped
- [ ] Run `/kms-test-vector` for the guided workflow

## When a vector is mandatory

1. Any KMIP behavior change under `crate/kmip/src/`, `crate/server/src/core/operations/` or `crate/server/src/routes/kmip/` adds or updates a vector. This covers wire tags, serialization, 1.x⇄2.x conversions, attribute shaping, response shape, enumeration values and Result Reasons. Sync rule 4.10 enforces it; `Sync-Exempt: 4.10 <reason>` is allowed only for pure refactors.
2. A bug reported from a third-party integration ships a replay vector under `test_data/vectors/fips/integrations/<client>/`, using the client's KMIP version and `wire_format = "binary"` when the client speaks binary TTLV.
3. A field, value or reason defined only by some protocol versions ships a `fips/kmip_versions/<v>/<scenario>` vector for the oldest version that lacks it and for the first one that defines it. Use `assert_none_field` / `assert_fields_absent` for the absence, raw `RequestMessage` steps (`raw_request = true`) to mix minors in one vector, and update `COVERAGE.md`.

> Rule 4.10 of `/kms-sync-rules`.
