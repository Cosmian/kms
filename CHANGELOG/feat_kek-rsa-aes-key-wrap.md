## Features

### Server
- Add `rsa-aes-key-wrap` to `key_encryption_key_wrapping_algorithm` (`--key-encryption-key-wrapping-algorithm`, `KMS_KEY_ENCRYPTION_KEY_WRAPPING_ALGORITHM`). With an HSM RSA key encryption key, every object is wrapped with `CKM_RSA_AES_KEY_WRAP` whatever its size, so the HSM only receives a random 32-byte AES key and an AES key never reaches the HSM in clear. Until now an object that fits one RSA-OAEP block (an AES-256 key with its row binding, for instance) was sent to the HSM with plain RSA-OAEP. The value is opt-in: the previous release cannot read `CKM_RSA_AES_KEY_WRAP` from an HSM key encryption key, so the default is unchanged and a downgrade needs the pre-upgrade backup (see the database tables documentation)
- ReKey of a key wrapped with `CKM_RSA_AES_KEY_WRAP` by an HSM key encryption key no longer fails with "Padding method None not supported for RSA"
- Export (and Get) of a `sensitive` HSM symmetric key with a Key Wrapping Specification is no longer refused with `Sensitive`: the HSM wraps the key itself (`C_WrapKey`) and the KMS returns the raw wrapped block, so the key never transits in clear between the HSM and the KMS. The mechanism is the requested one: RSA-OAEP (SHA-256, or SHA-1 in non-FIPS builds) or `CKM_RSA_AES_KEY_WRAP` (RSA with padding `None`) under a KMS RSA public key that the HSM holds as a trusted key (`CKA_ID` or `CKA_LABEL` is the public key UID), or AES-KWP / AES-KW under an HSM AES key, or RSA-OAEP / `CKM_RSA_AES_KEY_WRAP` under an HSM RSA public key, of the same slot. Imported back, the key stays wrapped in the database and is unwrapped with the private key or the HSM key, then served from the unwrapped cache. A non-extractable key is refused as `Sensitive`; an HSM private key as wrapping key, or an algorithm that `C_WrapKey` does not offer, is refused. The `HSM` and `CryptoOracle` interfaces gain an optional `wrap_key` method taking a `KeyWrapAlgorithm` (PKCS#11 implementation in the base HSM crate)
- Add `key_encryption_key_wrapping_algorithm = "ecdh-aes-key-wrap"` for an HSM EC P-384 key encryption key: each object is AES-KWP wrapped under a key derived by ECDH (ANSI X9.63 SHA-256 KDF) between an ephemeral server key and the KEK; at a cache miss the HSM re-derives it (`C_DeriveKey`) and returns it only AES-KW wrapped under a second ECDH-derived key, so neither the key material nor its wrapping key crosses the KMS-HSM channel in clear. The server checks it at startup with one round trip. The `HSM` and `CryptoOracle` interfaces gain an optional `rewrap_under_ecdh` method.
- Switching an HSM RSA `key_encryption_key` to `rsa-aes-key-wrap` re-wraps, at the next start, every object it still protects with plain RSA-OAEP (one last `C_Decrypt` each), under the `rewrap-rsa-aes-key-wrap` cluster lock and the `kek_rsa_aes_rewrapped` marker; startup fails if a row cannot be re-wrapped and the next start retries it.
- With `ecdh-aes-key-wrap`, `POST /v1/crypto/decrypt` (`RSA-OAEP`, `RSA-OAEP-256`) recovers the JWE CEK with an RSA-OAEP `C_UnwrapKey` in the HSM and receives it only AES-KW wrapped under an ECDH-derived key, so the CEK never crosses the KMS-HSM channel in clear. The HSM RSA private key needs `CKA_UNWRAP` and must be on the slot and HSM instance of `key_encryption_key`; there is no `C_Decrypt` fallback, and a key that does not meet this fails with `422 decryption_failed`. The `HSM` and `CryptoOracle` interfaces gain an optional `rewrap_rsa_oaep_under_ecdh` method
- Changing `key_encryption_key` no longer locks users out of stored keys: at the next start, every object still wrapped by the previous key encryption key is re-wrapped once under the new one, bound to its row, under the `migrate-key-encryption-key` cluster lock and the `kek_migrated_from` marker. The previous key encryption key is the new `previous_key_encryption_key` setting (`--previous-key-encryption-key`, `KMS_PREVIOUS_KEY_ENCRYPTION_KEY`) or, when unset, the key named by the `kek_row_bound` marker (written since 5.30.0). Until re-wrapped, its rows are readable like the current KEK's (bound to their row), and importing a key it wrapped needs a `Decrypt` grant on it. Any row that cannot be re-wrapped fails startup and is retried at the next start. Stop every replica before the first start with the new key encryption key: rolling upgrades are not supported
- The server log now says why a `Get` of a `Deactivated` object (for instance the previous version of a rotated key) is refused with `Permission_Denied`; the client still receives the generic `DENIED`
- Add `hsm_transport_key` (`--hsm-transport-key`, `KMS_HSM_TRANSPORT_KEY`): the UID of a KMS certificate, RSA or NIST EC key pair, or AES key of which the HSM holds a copy; its rotations (ReKey, ReKeyKeyPair, ReCertify, auto-rotation) are followed through `ReplacementObjectLink`, the previous generation standing in until a slot holds the copy of the new one. Encrypt and Decrypt with a sensitive HSM AES key then run in the KMS: the HSM wraps the key under that copy (`C_WrapKey`: RSA-OAEP SHA-256, `CKM_ECDH_AES_KEY_WRAP` or AES key wrap), the KMS unwraps it and caches it in memory only. A key the HSM refuses to wrap because it is not extractable is still used inside the HSM. The `KeyWrapAlgorithm` interface gains `EcdhAesKeyWrapSha256`

### HSM

- A KMIP `CreateKeyPair` of algorithm `ECDH` on a NIST curve and an HSM UID now creates a key-agreement key: the HSM private key gets `CKA_DERIVE` instead of `CKA_SIGN` (as X25519 already did). `EC` and `ECDSA` keys stay signing keys

### CLI

- Add `--usage <sign|key-agreement|sign-and-key-agreement>` to `ckms ec keys create` (default `sign-and-key-agreement`, unchanged behaviour); `key-agreement` on an HSM UID creates a derive-only ECDH key, e.g. an `ecdh-aes-key-wrap` key encryption key

### UI

- Add a Usage selector (sign, key agreement, both) to the EC key pair creation form, matching `ckms ec keys create --usage`

## Bug Fixes

### API

- Importing a PKCS#12 now links its private key to the public key (`PublicKeyLink`), which `hsm_transport_key` needs to find the HSM copy of a certificate key.

- JOSE (`/v1/crypto/encrypt`, `/decrypt`, `/unwrap`, and the public JWK members returned by `/v1/crypto/keys`) and `/.well-known/jwks.json` no longer fail or silently skip keys when a server `key_encryption_key` is set: they read the unwrapped key. Until now any KEK made RSA-OAEP encryption to an imported public key fail, software-key decryption fail, and the JWKS publish no key

## Documentation

- The HSM documentation page `hsm_operations.md` is split into one page per topic (authorization, wrapping, KMIP operations, PKCS#11 compatibility); links to anchors that moved must follow
- The page "Wrapping KMS keys with an HSM key" is now "Symmetric KEK", the ECDH page is "ECDH KEK", and the new "RSA KEK" page covers `rsa-oaep` and `rsa-aes-key-wrap`
- The "ECDH KEK" page gains a "Renew the key encryption key" procedure: create a new HSM EC P-384 key under a new UID, restart every replica with it as `key_encryption_key`, then destroy the old pair once the start logs `re-wrapped N stored objects from the previous key encryption key … (0 failed)`. A new key under the same UID makes every stored object unreadable
- The "HSM Key Rotation" pages (overview, how-to, reference, explanation) are now listed under "HSM Support" in the documentation menu instead of KMIP Support → Operations → Key rotation; the page URLs are unchanged
- The "Protecting KMS keys with an HSM key" page states that the TLS channel opened by the vendor PKCS#11 library (`ssl="on"` for Crypt2pay, `SSL=1` for Proteccio, NTLS for Luna) already protects every KMS-HSM exchange, provided TLS is enabled in that library configuration. Its table and diagram no longer ask "KEY IN CLEAR?" but show what reaches the HSM inside TLS
- The "Protecting KMS keys with an HSM key" page gains a section on `hsm_transport_key`: the supported transport keys, how the HSM copy is loaded, rotation and the AES-GCM invocation count
- The Kryoptic and Crypt2Pay tasks gain a two-process test for `hsm_transport_key` with an RSA certificate (non-FIPS; `crypt2pay_provision_transport_key`, then the server `test_hsm_transport_key_certificate`, then `crypt2pay_destroy_transport_key`): a key loaded with `C_CreateObject` is only visible to a later process on Crypt2Pay
- The "Security Audit (OWASP)" and "Multi-Framework Security Audit" pages are removed, with the `mise run audit`, `audit:owasp` and `audit:multi` tasks and their scripts; `audit:cargo-fix` and `audit:npm` remain
