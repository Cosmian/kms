## Features

### Crypto

- New KEM-DEM file encryption under a PQC KEM key (ML-KEM-512/768/1024, X25519MLKEM768; X448MLKEM1024 and ConfigurableKEM in non-FIPS builds): the shared secret of a KMS encapsulation is turned into an AES-256-GCM key with HKDF-SHA256, and the output holds a format version byte, the length-prefixed encapsulation, the nonce, the ciphertext and the tag. The AES-GCM IV is generated inside OpenSSL, never by the caller. ([#1694](https://github.com/Cosmian/kms/issues/1694))

### CLI

- `ckms pqc encrypt <FILE>` / `ckms pqc decrypt <FILE>` now encrypt and decrypt a file with a PQC KEM key (KEM + AES-256-GCM); by default the output is the input path with its extension replaced by `enc` / `plain`, and an output path equal to the input is refused. The former encapsulation-only commands are renamed `ckms pqc encapsulate` / `ckms pqc decapsulate`, with the same flags and output. **Upgrade action:** scripts that called `ckms pqc encrypt` / `ckms pqc decrypt` to encapsulate or decapsulate must call `ckms pqc encapsulate` / `ckms pqc decapsulate`. ([#1694](https://github.com/Cosmian/kms/issues/1694))

### Web UI

- New **PQC → Encrypt** and **PQC → Decrypt** pages, in FIPS and non-FIPS builds: same file format as `ckms pqc encrypt` / `ckms pqc decrypt` (a file encrypted by one decrypts with the other); HKDF and AES-256-GCM run in the browser's WebCrypto. ([#1694](https://github.com/Cosmian/kms/issues/1694))

---

Closes #1694
