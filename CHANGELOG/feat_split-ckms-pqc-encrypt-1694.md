## Features

### Crypto

- New KEM-DEM file encryption under a PQC KEM key (ML-KEM-512/768/1024, X25519MLKEM768; X448MLKEM1024 and ConfigurableKEM in non-FIPS builds): the shared secret of a KMS encapsulation is turned into an AES-256-GCM key with HKDF-SHA256, and the output holds a format version byte, the length-prefixed encapsulation, the nonce, the ciphertext and the tag. The AES-GCM IV is generated inside OpenSSL, never by the caller. ([#1694](https://github.com/Cosmian/kms/issues/1694))

---

Closes #1694
