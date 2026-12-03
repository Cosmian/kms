## Features

### Server
- Add `rsa-aes-key-wrap` to `key_encryption_key_wrapping_algorithm` (`--key-encryption-key-wrapping-algorithm`, `KMS_KEY_ENCRYPTION_KEY_WRAPPING_ALGORITHM`). With an HSM RSA key encryption key, every object is wrapped with `CKM_RSA_AES_KEY_WRAP` whatever its size, so the HSM only receives a random 32-byte AES key and an AES key never reaches the HSM in clear. Until now an object that fits one RSA-OAEP block (an AES-256 key with its row binding, for instance) was sent to the HSM with plain RSA-OAEP. The value is opt-in: the previous release cannot read `CKM_RSA_AES_KEY_WRAP` from an HSM key encryption key, so the default is unchanged and a downgrade needs the pre-upgrade backup (see the database tables documentation)
- ReKey of a key wrapped with `CKM_RSA_AES_KEY_WRAP` by an HSM key encryption key no longer fails with "Padding method None not supported for RSA"
