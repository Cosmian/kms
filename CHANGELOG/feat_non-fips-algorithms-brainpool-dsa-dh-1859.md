## Features

### KMIP / Crypto (non-FIPS builds only)

- Create Camellia (128, 192 or 256 bits, default 256), ARIA (128, 192 or 256 bits, default 256) and SM4 (128 bits) symmetric keys, with `Create` or `DeriveKey`; any other length returns `Invalid_Attribute_Value`. Encrypt and Decrypt with them: Camellia-CBC, ARIA-CBC and ARIA-GCM (default for ARIA), SM4-CBC; CBC uses PKCS#5 padding by default. They cannot wrap or unwrap keys (`Unsupported_Cryptographic_Parameters`) ([#1859](https://github.com/Cosmian/kms/issues/1859))
- Create Key Pair on the Brainpool curves brainpoolP256r1, brainpoolP384r1 and brainpoolP512r1 (RFC 5639) for `EC`, `ECDSA` and `ECDH`; ECDSA Sign and Signature Verify work with these keys
- Create Key Pair for DSA (2048 or 3072 bits, default 3072) and DH (2048, 3072 or 4096 bits, default 3072, on the RFC 3526 MODP groups with G = 2); keys are stored as PKCS#8 / SPKI and `Get` returns Transparent DSA / DH keys by default. A `Qlength` domain parameter returns `Invalid_Attribute_Value`
- DSA Sign and Signature Verify with SHA-224, SHA-256 (default), SHA-384 or SHA-512; SHA-1 is refused
- DH key agreement through `DeriveKey` with the `Asymmetric_Key` method: the private key needs the `DeriveKey` and `KeyAgreement` usages, and the result is a non-extractable `SecretData` holding the shared secret padded to the prime length
- Register and Get Transparent DH private and public keys (KMIP 1.x and 2.x); Q is optional and J is accepted and ignored
- FIPS builds keep refusing every one of these algorithms with `Feature_Not_Supported`, on `Create`, `CreateKeyPair`, `Register` and now also `DeriveKey`: a FIPS `DeriveKey` no longer creates a Camellia, ARIA, SM4, ChaCha20, ChaCha20-Poly1305 or FPE-FF1 key that no FIPS operation could use
- Mixed-version clusters: a server of the previous version cannot `Get` the new Brainpool, DSA or DH keys; Camellia, ARIA and SM4 keys read back fine

### CLI (non-FIPS builds only)

- `ckms sym keys create -a camellia|aria|sm4` (SM4 defaults to 128 bits) and `ckms derive-key -a camellia|aria|sm4`
- `ckms sym encrypt|decrypt -d camellia-cbc|aria-cbc|aria-gcm|sm4-cbc`, server side only; a Camellia, ARIA or SM4 key needs its matching `-d` value, the default `aes-gcm` is refused with `Bad_Cryptographic_Parameters`
- `ckms ec keys create --curve brainpool-p256r1|brainpool-p384r1|brainpool-p512r1`; `ckms ec sign` uses SHA-256, SHA-384 or SHA-512 to match the curve

### Web UI (non-FIPS servers only)

- Symmetric key creation offers Camellia, ARIA and SM4 with their valid key lengths; symmetric encrypt and decrypt offer Camellia-CBC, ARIA-CBC, ARIA-GCM and SM4-CBC; EC key pair creation offers the Brainpool r1 curves

### Testing

- KMIPKit conformance: the Camellia-256, ARIA-256, SM4-128, EC brainpoolP256r1, DSA-2048, DH-2048 and DH Private / Public Key rows now pass and are flipped in `expected.tsv`

---

Closes #1859
