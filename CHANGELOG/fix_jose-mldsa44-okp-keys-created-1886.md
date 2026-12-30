## Features

### REST API

- JOSE REST API: `POST /v1/crypto/keys` creates ML-DSA-44 key pairs with `{"kty": "AKP", "alg": "ML-DSA-44"}` (RFC 9964 §4). The response carries the raw public key in `pub`, and the JWKS endpoint publishes ML-DSA-44 public keys as `AKP` JWKs. AKP keys can be generated, not imported ([#1886](https://github.com/Cosmian/kms/issues/1886)).

## Bug Fixes

### REST API

- JOSE REST API: `alg` and `enc` are bound to the stored key. `/v1/crypto/sign` and `/v1/crypto/verify` refuse an `alg` that does not match the key (for example `ML-DSA-44` on an Ed25519 key, `ES384` on a P-256 key), and `alg: dir` encrypt/decrypt refuse an `enc` whose size differs from the AES key, with HTTP 400 `bad_request` instead of signing or encrypting with the key's own algorithm. Mismatches that the KMIP layer used to report as 422 `crypto_failure` (an AES key on `/sign`, an RSA key with `dir`) are now 400 `bad_request` ([#1886](https://github.com/Cosmian/kms/issues/1886)).
- JOSE REST API: `POST /v1/crypto/keys` refuses `ES256`/`ES384`/`ES512` on a curve other than P-256/P-384/P-521, and `alg: MLDSA44` for every `kty` ([#1886](https://github.com/Cosmian/kms/issues/1886)).
- JOSE REST API, keys stored in an HSM: because `alg`/`enc` are now checked against the stored key, a user who is not an administrator of the HSM needs an explicit `GetAttributes` grant on the key, besides the operation's own grant, to call `/v1/crypto/verify` and `alg: dir` encrypt/decrypt (`/v1/crypto/sign` already needed it); otherwise the request gets HTTP 403. Keys stored in the KMS database are not affected ([#1886](https://github.com/Cosmian/kms/issues/1886)).

## Security

- JOSE keys created with `{"kty": "OKP", "alg": "MLDSA44"}` were Ed25519 keys whose signatures were labelled ML-DSA-44; such requests are now refused and `alg` is checked against the signing key (COSMIAN-2026-093). **Upgrade action:** destroy keys created with `{"kty": "OKP", "alg": "MLDSA44"}` (they stay Ed25519 keys), create an ML-DSA-44 key pair with `{"kty": "AKP", "alg": "ML-DSA-44"}` or `ckms pqc keys create -a ml-dsa-44`, and sign again whatever they signed.

---

Closes #1886
