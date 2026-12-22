## Breaking Changes

- OpenPGP (non-FIPS): messages encrypted with a symmetric cipher other than AES (3DES, CAST5, Twofish, Camellia) can no longer be decrypted; ECDH on NIST curves and X448/Ed448 keys are no longer usable for encrypt, decrypt, sign or verify, and keys of other algorithms (DSA, ElGamal, Brainpool, secp256k1) can only be stored. Messages, signatures and v4/v6 keys made by the previous implementation and by current GnuPG with SHA-2 self-signatures and AES remain readable.
- **Upgrade action:** decrypt and re-encrypt stored messages that use a non-AES cipher before upgrading.

## Bug Fixes

### Hardening

- OpenPGP (non-FIPS): signatures hashed with MD5, SHA-1 or RIPEMD-160 (including key self-signatures and subkey bindings) are refused (revocation signatures excepted), so `Encrypt` refuses a key whose subkey bindings use SHA-1. **Upgrade action:** re-certify such keys (`gpg --cert-digest-algo SHA256`) and import them again.
- OpenPGP (non-FIPS): a signature without a creation time, dated more than one hour in the future or past its Signature Expiration Time no longer verifies; v3 signature packets inside a transferable key are ignored.
- OpenPGP (non-FIPS): `Sign` refuses a revoked or expired certificate, and a primary key whose newest self-signature Key Flags exclude signing; `SignatureVerify` no longer accepts a signature by such a primary key. A certificate whose revocations or self-signatures exceed the verification cap (8 per component, 16 user IDs) is treated as revoked or unusable instead of being trusted.
- OpenPGP (non-FIPS): `Encrypt` and `Sign` need an RSA key of at least 2048 bits, and no operation accepts more than 16384 bits.
- OpenPGP (non-FIPS): `Decrypt` reports a single error for every failure before the message is authenticated.

### OpenPGP

- OpenPGP (non-FIPS): ECDSA signatures by NIST P-384 and P-521 keys use SHA-384 and SHA-512 (RFC 9580 Section 5.2.3.2) instead of SHA-256.
- OpenPGP (non-FIPS): Marker and Padding packets are ignored in keys and messages (RFC 9580 Sections 5.8 and 5.14), and an armor CRC-24 that does not match is ignored (RFC 9580 Section 6.1).

## Features

- OpenPGP (non-FIPS): v6 keys (RFC 9580) can be imported and used for `Encrypt`, `Decrypt`, `Sign` and `SignatureVerify`; `Encrypt` emits PKESK v6 + SEIPD v2 (AES-256 OCB) for a v6 key, and `Decrypt` also reads SEIPD v2 (OCB or GCM) messages.

## Build

- Remove every RUSTSEC advisory exception: `deny.toml` and `.cargo/audit.toml` no longer ignore RUSTSEC-2023-0071 (rsa), RUSTSEC-2026-0387 (crypto-bigint) or RUSTSEC-2026-0620 (curve25519-dalek), and `sbom/openvex.json` now records them as `fixed`. `jsonwebtoken` is upgraded to 12 and `ssh-key`/`ssh-encoding` to 0.7/0.4 (rsa 0.10, elliptic-curve 0.14, crypto-bigint 0.7, curve25519-dalek 5.1). `cosmian_rust_curve25519_provider` 1.1.0 (Covercrypt, non-FIPS) is carried in `crate/third_party/` through a temporary `[patch.crates-io]` until it is published on crates.io.

## Refactor

- OpenPGP (non-FIPS) no longer depends on the `pgp` (rPGP) crate, whose `rsa` 0.9 and RustCrypto 0.13 dependencies had no patched release. Packet parsing, armor and certificate handling are a pure-Rust layer in `cosmian_kms_client_utils` (also used by the WASM client); all cryptography (RSA, Ed25519, ECDSA, ECDH Curve25519, X25519, AES, OCB/GCM, hashes) runs on OpenSSL.
- Ed25519/X25519 sealbox ECIES is implemented in-tree (X25519 on OpenSSL, XSalsa20-Poly1305 from RustCrypto) and stays libsodium `crypto_box_seal` compatible, removing `cosmian_crypto_core`'s `ecies` feature and `crypto_box`.
