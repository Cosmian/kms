## Features

### Server
- Add `rsa-aes-key-wrap` to `key_encryption_key_wrapping_algorithm` (`--key-encryption-key-wrapping-algorithm`, `KMS_KEY_ENCRYPTION_KEY_WRAPPING_ALGORITHM`). With an HSM RSA key encryption key, every object is wrapped with `CKM_RSA_AES_KEY_WRAP` whatever its size, so the HSM only receives a random 32-byte AES key and an AES key never reaches the HSM in clear. Until now an object that fits one RSA-OAEP block (an AES-256 key with its row binding, for instance) was sent to the HSM with plain RSA-OAEP. The value is opt-in: the previous release cannot read `CKM_RSA_AES_KEY_WRAP` from an HSM key encryption key, so the default is unchanged and a downgrade needs the pre-upgrade backup (see the database tables documentation)
- ReKey of a key wrapped with `CKM_RSA_AES_KEY_WRAP` by an HSM key encryption key no longer fails with "Padding method None not supported for RSA"
- Export (and Get) of a `sensitive` HSM symmetric key with a Key Wrapping Specification is no longer refused with `Sensitive`: the HSM wraps the key itself (`C_WrapKey`) and the KMS returns the raw wrapped block, so the key never transits in clear between the HSM and the KMS. The mechanism is the requested one: RSA-OAEP (SHA-256, or SHA-1 in non-FIPS builds) or `CKM_RSA_AES_KEY_WRAP` (RSA with padding `None`) under a KMS RSA public key that the HSM holds as a trusted key (`CKA_ID` or `CKA_LABEL` is the public key UID), or AES-KWP / AES-KW under an HSM AES key, or RSA-OAEP / `CKM_RSA_AES_KEY_WRAP` under an HSM RSA public key, of the same slot. Imported back, the key stays wrapped in the database and is unwrapped with the private key or the HSM key, then served from the unwrapped cache. A non-extractable key is refused as `Sensitive`; an HSM private key as wrapping key, or an algorithm that `C_WrapKey` does not offer, is refused. The `HSM` and `CryptoOracle` interfaces gain an optional `wrap_key` method taking a `KeyWrapAlgorithm` (PKCS#11 implementation in the base HSM crate)
- Add `key_encryption_key_transport_key` (`--key-encryption-key-transport-key`, `KMS_KEY_ENCRYPTION_KEY_TRANSPORT_KEY`): the UID of an HSM EC P-256 private key on the slot of an HSM RSA key encryption key used with `rsa-aes-key-wrap`. The random AES key of `CKM_RSA_AES_KEY_WRAP` then never crosses the KMS-HSM channel in clear: the server encrypts it itself with the key encryption key public key at wrap, and at unwrap the HSM recovers it in a session object (`C_UnwrapKey`) and returns it only AES-KW wrapped (`CKM_AES_KEY_WRAP`) under a key derived by ECDH (`CKM_ECDH1_DERIVE`, ANSI X9.63 SHA-256 KDF) with an ephemeral server key. The stored format is unchanged. The `HSM` and `CryptoOracle` interfaces gain an optional `rewrap_under_ecdh` method (PKCS#11 implementation in the base HSM crate)
- `key_encryption_key_transport_key` is optional and needs `key_encryption_key_wrapping_algorithm`: a value that is not an HSM UID (`hsm::<slot>::<id>`), or given without the algorithm, is rejected at argument parsing.
- Switching an HSM RSA `key_encryption_key` to `rsa-aes-key-wrap` re-wraps, at the next start, every object it still protects with plain RSA-OAEP (one last `C_Decrypt` each), under the `rewrap-rsa-aes-key-wrap` cluster lock and the `kek_rsa_aes_rewrapped` marker; startup fails if a row cannot be re-wrapped and the next start retries it.
- The server log now says why a `Get` of a `Deactivated` object (for instance the previous version of a rotated key) is refused with `Permission_Denied`; the client still receives the generic `DENIED`

### HSM

- A KMIP `CreateKeyPair` of algorithm `ECDH` on a NIST curve and an HSM UID now creates a key-agreement key: the HSM private key gets `CKA_DERIVE` instead of `CKA_SIGN` (as X25519 already did). `EC` and `ECDSA` keys stay signing keys

### CLI

- Add `--usage <sign|key-agreement|sign-and-key-agreement>` to `ckms ec keys create` (default `sign-and-key-agreement`, unchanged behaviour); `key-agreement` on an HSM UID creates a derive-only ECDH key, e.g. the `key_encryption_key_transport_key`

### UI

- Add a Usage selector (sign, key agreement, both) to the EC key pair creation form, matching `ckms ec keys create --usage`
