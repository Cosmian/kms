---
title: "ADR-2026-11-30: Ship the Python client as PyO3 bindings of the Rust KMS client, built with maturin"
status: "Proposed"
date: "2026-11-30"
authors: "KMS maintainers; Python integrators, operators, security auditors"
tags: ["architecture", "decision", "python", "supply-chain"]
supersedes: ""
superseded_by: ""
---

# ADR-2026-11-30: Ship the Python client as PyO3 bindings of the Rust KMS client, built with maturin

## Status

Proposed

## Context

- The `cosmian-kms` package on PyPI stopped at 4.22.1 and fails against KMS 5.x (issue #577): the
  `EncryptResponse.iv_counter_nonce` field was renamed `i_v_counter_nonce`, the nonce is lost and
  decryption fails.
- The 4.x bindings lived in `crate/pyo3/` and were deleted in commit `5a826b465`. They depended on
  `cloudproof` and on the unmaintained `pyo3-asyncio` 0.20.
- A tender asks for high-level-language client interfaces besides PKCS#11; Python is the first one.
- A client written in Python would duplicate the KMIP request building, the TLS/mTLS/OAuth2 logic and
  the `ckms.toml` handling of `cosmian_kms_client`, and would drift from every server release.

## Decision

Add the workspace crate `crate/clients/python` (`cdylib`, module `cosmian_kms`) that wraps
`cosmian_kms_client::KmsClient` and the request builders of `cosmian_kms_client_utils`, with:

- `pyo3` 0.30 (feature `macros`, `abi3-py39`): one wheel per platform for every Python >= 3.9.
- `pyo3-async-runtimes` 0.30 (feature `tokio-runtime`) to expose the operations as Python coroutines,
  keeping the 4.x async API.
- `maturin` (a build tool installed from PyPI, pinned and hash-locked, never a Cargo dependency) to build
  and publish the wheels.
- Configuration read from the same `ckms.toml` as `ckms` (`KmsClient.from_config`), by reusing
  `ckms::config::ClientConfig`, including `secret://` resolution.
- PyPI publication only from release tags, in a job separate from the build jobs, using PyPI trusted
  publishing (no stored token).

Supply-chain vetting (issue #1265): `cargo deny check` passes (licenses MIT/Apache-2.0, no advisory).
`cargo vet` reports 7 unvetted crates, recorded as exemptions with `cargo vet add-exemption`:
`pyo3`, `pyo3-build-config`, `pyo3-ffi`, `pyo3-macros`, `pyo3-macros-backend` and `target-lexicon` ship
build-time code (build.rs / proc-macro, priority backlog), `pyo3-async-runtimes` does not.

## Consequences

### Positive

- **POS-001**: the Python API follows the Rust client, hence every server release, without a second
  KMIP implementation.
- **POS-002**: the 4.x method names are kept (`create_symmetric_key`, `encrypt`, `decrypt`, `get_object`,
  `revoke_key`, `destroy_key`).
- **POS-003**: the nonce regression is fixed and covered by a test.

### Negative

- **NEG-001**: 7 new third-party crates, 6 of them executing build-time code, exempted from `cargo vet`
  until audited.
- **NEG-002**: the wheel embeds the Rust client (OpenSSL TLS stack): wheels are larger than a pure
  Python package, and each target needs a native build.
- **NEG-003**: the Covercrypt methods of the 4.x client are not ported (they depended on `cloudproof`).

## Alternatives Considered

### Pure Python client over the JSON TTLV REST API

- **ALT-001 Description**: a pure Python package (`requests` + hand-built TTLV).
- **ALT-002 Rejection Reason**: duplicates KMIP request building and every authentication mode, and
  drifts from the server; no new Rust dependency, but a larger long-term maintenance cost.

### Keep `pyo3-asyncio`

- **ALT-003 Description**: upgrade the 4.x crate as is.
- **ALT-004 Rejection Reason**: unmaintained, and pinned to PyO3 0.20.

### UniFFI / cffi bindings

- **ALT-005 Description**: generate bindings from a C ABI or an interface definition.
- **ALT-006 Rejection Reason**: no native async support towards `asyncio`, extra generator toolchain.

## Implementation Notes

- **IMP-001**: wheels (Linux x86_64/aarch64 in `manylinux_2_28` containers, macOS arm64, Windows x86_64) are built by
  `.github/workflows/python-client.yml` for `v*` tags and on manual dispatch, and published to PyPI
  only for `v*` tags; the pytest suite runs on every pull request touching the crate as the
  `interop:python-client` unit of `test-all.yml`.
- **IMP-002**: tests: `mise run test:interop:python-client` builds the wheel, installs it in a virtualenv
  and runs the pytest suite against a local KMS server.

## References

- **REF-001**: issue #577; supply-chain policy: issue #1265.
- **REF-002**: `crate/clients/python/`, `crate/clients/client/src/kms_rest_client.rs`.
- **REF-003**: `git show 5a826b465^:crate/pyo3/<file>` (the 4.x bindings).
