# Changelog

All notable changes to this crate will be documented in this file.

## [1.1.0] - 2026-12-06

### 🐛 Bug Fixes

- Upgrade `curve25519-dalek` to 5.1 (RUSTSEC-2026-0620). Keys, points and shared secrets are byte-identical to 1.0.0 (known-answer tests added); the dependency on `cosmian_crypto_core`'s `curve25519` feature (dalek 4) is dropped.

## [1.0.0] - 2026-02-13

### 🚀 Features

- Initial pure-Rust Curve25519 (Ristretto25519) provider implementing the `R25519GroupProvider` marker trait.
- Expose `R25519Point` and `R25519Scalar` building blocks and validate compatibility with the generic KEM adapter.

### 🧪 Testing

- Add cyclic-group/NIKE/KEM conformance tests using the core trait test helpers.

### ⚙️ Miscellaneous Tasks

- Add this crate changelog.
