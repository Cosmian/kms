## Testing

- `cargo test-fips` and `cargo test-non-fips` (and the CI, Windows and `mise` runners) now run `--lib --tests --workspace`, so the integration test targets that were never executed (`crate/crypto/tests`, `crate/kmip/tests`, `crate/clients/ckms/tests`) run in CI; the Unix-only k8s binaries (`cosmian-kms-csi-provider`, `kubernetes-kms-plugin`) set `test = false` so that Windows still compiles ([#1428](https://github.com/Cosmian/kms/issues/1428)).
- `mise run test:ui:wasm` now also starts a plain-HTTP KMS (`test_configs/server/test/ui_integration.toml`) and runs the UI Vitest integration suite, which had stopped compiling with Vitest 5 (`describe.sequential`, `sendKmipRequest` signature) and is revived.
- New `mise run dev:ci-orphan-suites --strict` guard, run in the `changes` job of `main.yml`, fails when a Rust integration test target, a Vitest config or a Python test file is not run by any CI-reachable command. New `mise run dev:python-tests` runs the MISE helper script unit tests in CI.
- New `mise run sbom:test` runs the SBOM, CBOM and PSIRT generator regression tests (`.mise/scripts/test/pkg/test_*.py`), which never ran in CI, in a venv installed from the new hash-locked `.mise/scripts/test/pkg/requirements-sbom.txt` (`jsonschema` 4.26.0, to validate against the vendored CycloneDX 1.6 schema).

## CI

- `main.yml` runs `dev:python-tests` and `dev:ci-orphan-suites --strict` before dispatching the test units.
- The `release-security` job of `supply-chain.yml` runs `mise run sbom:test`; `python-dependency-audit` and Dependabot cover `requirements-sbom.txt`.
