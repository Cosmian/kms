## Bug Fixes

### KMIP

- `CreateKeyPair` for `EC`, `ECDH` or `ECDSA` without a `RecommendedCurve` now picks the NIST curve of the `CryptographicLength` (224, 256, 384, 521), or P-384 when the length is also missing, in FIPS and non-FIPS builds. It used to create an X25519 key pair in non-FIPS builds, which cannot sign, and a P-521 key pair in FIPS builds ([#1685](https://github.com/Cosmian/kms/issues/1685)).
- `CreateKeyPair` rejects a `CryptographicLength` that does not match the requested `RecommendedCurve` with `Invalid_Attribute_Value`, instead of silently ignoring it ([#1685](https://github.com/Cosmian/kms/issues/1685)).
- `ReKeyKeyPair` keeps the curve of an imported EC, X25519 or X448 private key ([#1685](https://github.com/Cosmian/kms/issues/1685)).
