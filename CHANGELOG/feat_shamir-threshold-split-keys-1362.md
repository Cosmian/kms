## Features

### Shamir M-of-N threshold split keys

- **`CreateSplitKey` / `JoinSplitKey`** now support the KMIP Split Key Method `PolynomialSharingPrimeField` (Shamir secret sharing from `cosmian_crypto_core` over the P-256 scalar field, reported as the share Prime Field Size): a key of any length is split into N shares (2 ≤ M ≤ N ≤ 255) and any M of them rebuild it. The shared value is SHA3-256 of the polynomial constant, used as an AES-256 key-wrapping key (RFC 5649) for the key; every share carries the wrapped key, so a corrupted share or shares of different splits are detected at join. Fewer than M shares are refused. `XOR` (n-of-n) stays the default; `PolynomialSharingGF2^8` and `PolynomialSharingGF2^16` are unsupported. Share wrapping with the ceremony key (`x-cosmian-share-wrapping-key`) is unchanged. A Crypto Officer ceremony still requires every share. Available in FIPS and non-FIPS builds.
- **CLI:** `ckms sym keys create-split-key` gains `--threshold` (`-t`) and the `--parts` alias of `--total-parts`; `--method polynomial-prime-field` (alias `shamir`) selects Shamir sharing, which is also chosen when `--threshold` is below `--total-parts`. `ckms sym keys join-split-key` accepts any M shares of a Shamir split.
- **Web UI:** the Split Key page has an optional Threshold (M) field.

## Bug Fixes

- **Web UI:** Join Split Key sent the share UIDs as `PrivateKeyUniqueIdentifier` and a fixed `XOR` method, which `JoinSplitKey` does not define, so the server refused every join; shares are now sent as `UniqueIdentifier`, which also lets the page join Shamir M-of-N shares.

## Documentation

- New page "Shamir split keys" (KMIP support) explaining the M-of-N split and join built on `cosmian_crypto_core`.

## Build

- The pinned Rust toolchain moves to 1.100.1, required by `cosmian_crypto_core` 12.
- Shamir sharing uses `cosmian_crypto_core` 12, `cosmian_crypto_base` 3.1 and `cosmian_openssl_provider` 1.0 pinned by git rev (`15aefb0`, from Cosmian/crypto_core#147: `P256Scalar::random` draws from the given RNG, so every sharing coefficient descends from `KmsRng`). The pin must move to the released crates.io versions before this branch is released.

## Testing

- Any-M-of-N reconstruction, mixed-split, corrupted-share and threshold rejection in `crate/crypto`; server round-trip test; `ckms` binary tests; the `create_split_key_sss` test vector is now a real Shamir 2-of-3 vector and no longer ignored.
