## Bug Fixes

### KMIP

- `CreateKeyPair` for `EC`, `ECDH` or `ECDSA` without a `RecommendedCurve` now creates a P-256, P-224 or P-521 key pair when the `CryptographicLength` is 256, 224 or 521, and a P-384 key pair otherwise, in FIPS and non-FIPS builds. It used to create an X25519 key pair in non-FIPS builds, which cannot sign, and a P-521 key pair in FIPS builds, whatever the length ([#1685](https://github.com/Cosmian/kms/issues/1685)). **Upgrade action:** KMIP clients that omit the curve and need an X25519 key (for example for `DeriveKey`) must set `RecommendedCurve` to `CURVE25519`. `ckms` and the Web UI always send a curve and are not affected.
- `ReKeyKeyPair` keeps the curve of an imported EC, X25519 or X448 private key ([#1685](https://github.com/Cosmian/kms/issues/1685)).
