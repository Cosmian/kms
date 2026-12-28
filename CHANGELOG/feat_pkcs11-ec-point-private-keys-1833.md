## Features

### PKCS#11

- Serve `CKA_EC_POINT` on `CKK_EC` private keys (P-256, P-384, P-521, secp256k1), the value the OpenSSL 3 `pkcs11-provider` reads to load an EC key from a `pkcs11:` URI; it is taken from the linked public key, so sensitive keys work and no private key material is exported ([#1833](https://github.com/Cosmian/kms/issues/1833))

## Bug Fixes

### PKCS#11

- `CKA_EC_POINT` on P-384, P-521 and secp256k1 public keys no longer fails the whole `C_GetAttributeValue` call: only P-256 was handled ([#1833](https://github.com/Cosmian/kms/issues/1833))

---

Refs #1833
