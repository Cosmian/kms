## Bug Fixes

### KMIP

- Sign and Signature Verify return `Bad_Cryptographic_Parameters` when the request's `Cryptographic Algorithm` names another family than the key (for example `RSA` on an EC key, `MLDSA_87` on an ML-DSA-44 key, `ECDSA` on an Ed25519 key), or when a `Digital Signature Algorithm` is set on an Ed25519, Ed448, ML-DSA or SLH-DSA key; these parameters were silently ignored. A `Hashing Algorithm` or `Padding Method` on these pure schemes is still tolerated ([#1887](https://github.com/Cosmian/kms/issues/1887)).
- Encrypt and Decrypt refuse a request `Cryptographic Algorithm` that differs from the symmetric key's (for example AES under an HMAC key, ChaCha20-Poly1305, Camellia or ARIA under an AES key) with `Bad_Cryptographic_Parameters`, instead of running the requested cipher under the key. A `ChaCha20` key still serves ChaCha20-Poly1305; a key with no recorded algorithm is not bound. Clients that encrypt under a key of another algorithm must use a key of the right algorithm ([#1887](https://github.com/Cosmian/kms/issues/1887)).

### Integrations

- Vault transit (SPIRE): `sign/{name}/{hash_alg}` returns 400 for a hash other than `sha2-256`, `sha2-384`, `sha2-512` (and the `sha-256`, `sha-384`, `sha-512` aliases) instead of signing with SHA-256, as the OpenAPI spec documents. `GET` and `POST /keys/{name}` report the real key type (`ecdsa-p521`, `rsa-3072`, and `ecdsa-p384` on re-create) and return 400 for a key with no Vault type, instead of `ecdsa-p256` or `rsa-2048` ([#1887](https://github.com/Cosmian/kms/issues/1887)).
- AWS XKS: encrypt and decrypt pin AES-GCM, so a key whose stored Cryptographic Parameters set another block cipher mode no longer changes the mode ([#1887](https://github.com/Cosmian/kms/issues/1887)).
