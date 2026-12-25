---
name: 'Test Vectors'
description: 'Keep test vector directories, their manifest gating, and the generated README in sync'
applyTo: 'test_vectors/**, crate/test_kms_server/**/*.rs'
---

# Test vector sync

A test vector change spans the data directory and the README. `crate/test_kms_server/build.rs` generates one test per vector directory (`test_vec_<path under test_vectors, non-alphanumeric characters as _>`): no Rust file lists vectors.

## Checklist

- [ ] Directory created: `test_vectors/<category>/<name>/`
- [ ] `manifest.toml` and TTLV-JSON step files written
- [ ] Gating set in `manifest.toml` when needed (`non_fips`, `fips_only`, `ignore`); `build.rs` generates the test
- [ ] `crate/test_kms_server/README.md` regenerated with `mise run docs:sync-vectors` (never hand-edited)
- [ ] Vector committed under `test_vectors/` in this repository (never in the `test_data` submodule)
- [ ] Run `/kms-test-vector` for the guided workflow

## When a vector is mandatory

1. Any KMIP behavior change under `crate/kmip/src/`, `crate/server/src/core/operations/` or `crate/server/src/routes/kmip/` adds or updates a vector. This covers wire tags, serialization, 1.x⇄2.x conversions, attribute shaping, response shape, enumeration values and Result Reasons. Sync rule 4.10 enforces it; `Sync-Exempt: 4.10 <reason>` is allowed only for pure refactors.
2. A bug reported from a third-party integration ships a replay vector under `test_vectors/fips/integrations/<client>/`, using the client's KMIP version and `wire_format = "binary"` when the client speaks binary TTLV.
3. A field, value or reason defined only by some protocol versions ships a `fips/kmip_versions/<v>/<scenario>` vector for the oldest version that lacks it and for the first one that defines it. Use `assert_none_field` / `assert_fields_absent` for the absence, raw `RequestMessage` steps (`raw_request = true`) to mix minors in one vector, and update `COVERAGE.md`.

> Rule 4.10 of `/kms-sync-rules`.
