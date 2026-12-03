## Features

### Python client
- New `cosmian-kms` 5.x Python package (`crate/clients/python`, import name `cosmian_kms`), built with PyO3 and maturin from the Rust KMS client, so it follows every server release. `abi3` wheels (Python 3.9 or later) for Linux x86_64/aarch64, macOS arm64 and Windows x86_64. Asynchronous `KmsClient` covering create (symmetric keys, RSA/EC/Ed25519/ML-DSA key pairs), import, get, export, locate, revoke, destroy, encrypt, decrypt, sign, signature verify, MAC, MAC verify and certify; configuration read from the same `ckms.toml` as `ckms` (`KmsClient.from_config`). `KmsEncryptResponse.iv_counter_nonce()` fixes the lost nonce of the 4.x package ([#577](https://github.com/Cosmian/kms/issues/577)).
- New `python-client.yml` workflow builds the wheels and publishes them to PyPI through trusted publishing on `v*` release tags only.

## Documentation

- New [Python client](documentation/docs/integrations/python_client.md) integration page and ADR `adr-2026-11-30-python-client-pyo3-maturin`.

## Build

- New dependencies `pyo3` 0.30, `pyo3-async-runtimes` 0.30 and `maturin` 1.16 (hash-locked in `requirements-python-client.txt`), vetted per the supply-chain policy (`cargo deny`, `cargo vet` exemptions, `pip-audit`).

## Testing

- New `mise run test:interop:python-client` task: builds the wheel, installs it in a throwaway virtualenv and runs the pytest suite (12 tests) against a live non-FIPS KMS.
