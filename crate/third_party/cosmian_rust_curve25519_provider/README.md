# cosmian_rust_curve25519_provider 1.1.0 (vendored)

Copy of `crates/rust_curve25519` from <https://github.com/Cosmian/crypto_core>
(branch `fix/curve25519-dalek-5`) built on `curve25519-dalek` 5.1, the first release patched
against RUSTSEC-2026-0620. Published 1.0.0 pulls `curve25519-dalek` 4.1.3, which has no fix.

Wired in through `[patch.crates-io]` in the root `Cargo.toml` and listed in its workspace `members`,
so that `tests/kat.rs` (byte-for-byte compatibility with 1.0.0) runs in the SQLite CI job. Delete
this directory, the `[patch.crates-io]` entry, the `members` entry and the
`[policy.cosmian_rust_curve25519_provider]` entry of `supply-chain/config.toml` once
`cosmian_rust_curve25519_provider` >= 1.1.0 is on crates.io and
`cargo update -p cosmian_rust_curve25519_provider` has been run.
