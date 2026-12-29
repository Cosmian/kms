---
name: 'Rust Crypto (FIPS)'
description: 'FIPS 140-3 cryptographic rules for crate/crypto/'
applyTo: 'crate/crypto/**/*.rs'
---

# Cryptographic primitives rules

## FIPS-approved algorithms (default build)

Only these algorithms are allowed without the `non-fips` feature flag:

- **Symmetric**: AES-128, AES-256 (GCM, CBC, CTR, KW, KWP)
- **Asymmetric**: RSA (2048, 3072, 4096), EC (P-256, P-384, P-521), Ed25519/Ed448 (signing only)
- **Hash**: SHA-256, SHA-384, SHA-512, SHA-3
- **MAC**: HMAC-SHA-256, HMAC-SHA-384, HMAC-SHA-512, CMAC-AES
- **KDF**: HKDF, SP 800-108 KBKDF, ANSI X9.63 (SHA-256; SP 800-56A shared secrets)
- **Post-quantum** (served by the OpenSSL FIPS provider, request `fips=yes`): ML-KEM-512/768/1024, ML-DSA-44/65/87, SLH-DSA, and the hybrid groups/KEMs `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`

## Non-FIPS algorithms (require `#[cfg(feature = "non-fips")]`)

- Covercrypt (and its RustCrypto hybrid KEMs P256/R25519 + ML-KEM), AES-XTS, ChaCha20-Poly1305, `X448MLKEM1024` (refused in FIPS builds by `hybrid_kem_algorithm_name`)
- Put `#[cfg(feature = "non-fips")]` on a function, module, `impl`, struct field, enum variant or match arm. Never wrap statements or blocks inside a function body (`#[cfg(..)] { .. }`, `#[cfg(..)] let ..`, paired `#[cfg(feature..)]`/`#[cfg(not(feature..))]` statements) and never branch on `cfg!(feature = "non-fips")` at runtime: split into two functions with opposite `#[cfg]` and call the right one. About 30 existing files violate this (e.g. `create_key_pair.rs`, `export_get.rs`, `decrypt.rs`): legacy — when you touch one, fix it in the same change.

## OpenSSL provider initialization

- Production KMS server initialization must use `init_openssl_providers()` in `crate/server/src/openssl_providers.rs` (loads once per process) rather than call `Provider::load` or `Provider::try_load` directly. This rule does not apply to test setup.
- FIPS mode loads the `fips` provider; non-FIPS mode loads the `legacy` provider on top of the active `default` provider.
- No external OpenSSL dependency — `crate/crypto/build.rs` downloads and builds OpenSSL 3.6.5 (main library) plus the OpenSSL FIPS provider 3.5.9 (`fips.so` in FIPS builds; version pinned in `crate/crypto/openssl_versions.json`, CMVP status in `documentation/docs/certifications_and_compliance/fips.md`), and emits `OPENSSL_CONF` and `OPENSSL_MODULES` at compile time via `cargo:rustc-env`.

## Key size enforcement

- RSA keys below 2048 bits are rejected in FIPS mode.
- EC curves not in {P-256, P-384, P-521} are rejected in FIPS mode.

## Testing crypto changes

```bash
cargo test -p cosmian_kms_crypto              # FIPS mode
cargo test -p cosmian_kms_crypto --features non-fips  # non-FIPS mode
```

> Run `/cryptography-review` for changes in this crate and for algorithm selection, key lifecycle/policy, provider initialization, or FIPS gates elsewhere. Do not use a clean mechanical audit as a crypto-review skip condition.
