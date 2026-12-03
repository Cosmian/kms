## Features

### Shamir M-of-N threshold split keys

- **`CreateSplitKey` / `JoinSplitKey`** now support the KMIP Split Key Method `PolynomialSharingGF2^8` (Shamir secret sharing over GF(2^8)): a key of any length is split into N shares (2 ≤ M ≤ N ≤ 255) and any M of them rebuild it. Fewer than M shares are refused, and when more than M are joined a share inconsistent with the others is refused. `XOR` (n-of-n) stays the default; `PolynomialSharingGF2^16` and `Prime Field` remain unsupported. Share wrapping with the ceremony key (`x-cosmian-share-wrapping-key`) is unchanged. A Crypto Officer ceremony still requires every share. Available in FIPS and non-FIPS builds (only GF(2^8) arithmetic and the KMS DRBG are used).
- **CLI:** `ckms sym keys create-split-key` gains `--threshold` (`-t`) and the `--parts` alias of `--total-parts`; `--method polynomial-gf28` (alias `shamir`) selects Shamir sharing, which is also chosen when `--threshold` is below `--total-parts`. `ckms sym keys join-split-key` accepts any M shares of a Shamir split.
- **Web UI:** the Split Key page has an optional Threshold (M) field.

## Testing

- Known-answer tests (FIPS 197 GF(2^8) products, a fixed polynomial), any-M-of-N reconstruction, tamper and threshold rejection in `crate/crypto`; server round-trip test; `ckms` binary tests; the `create_split_key_sss` test vector is now a real Shamir 2-of-3 vector and no longer ignored.
