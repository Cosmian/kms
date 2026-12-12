## Bug Fixes

### KMIP

- Support `KeyFormatType::X509` (SPKI DER) in public-key `Get` and `Export` ([#1684](https://github.com/Cosmian/kms/issues/1684)).
- Support `TransparentDSAPublicKey` and `Id::DSA` (`PKCS8` / `X509` / default `Get` and `Export`, `CryptographicAlgorithm::DSA` normalization, and registration digests), and return `KeyFormatTypeNotSupported` for mismatched public-key format conversions ([#1684](https://github.com/Cosmian/kms/issues/1684)).
- Document PKCS#12 `<id>_pk` extraction and `PublicKeyLink` linking from `<id>_sk` (code and test landed in [#1678](https://github.com/Cosmian/kms/pull/1678)) ([#1684](https://github.com/Cosmian/kms/issues/1684)).
