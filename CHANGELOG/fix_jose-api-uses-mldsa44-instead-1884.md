## Bug Fixes

### REST API

- JOSE REST API (`/v1/crypto/sign`, `/v1/crypto/verify`): ML-DSA-44 now uses the registered JOSE name `ML-DSA-44` (RFC 9964) in requests and in the JWS protected header, so KMS signatures interoperate with other JOSE libraries. The former name `MLDSA44` is still accepted on input, so JWS objects signed by earlier versions still verify ([#1884](https://github.com/Cosmian/kms/issues/1884)).
