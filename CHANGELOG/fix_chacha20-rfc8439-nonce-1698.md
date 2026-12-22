## Bug Fixes

### KMIP / Crypto

- Pure ChaCha20 (non-FIPS) Encrypt and Decrypt accept a 12-byte RFC 8439 nonce (IV = counter ‖ nonce) in addition to
  the 8-byte nonce of the KMIP test vectors. A key's stored `IV Length` (64 or 96 bits) pins the nonce length; on a key
  without it, a 12-byte nonce whose first 4 bytes are zero is refused with `Invalid Field`, because it would reuse the
  keystream of an 8-byte nonce. A server-generated nonce, and the nonce prefix of bulk items, is 12 bytes when the
  request or key `IV Length` is 96. One nonce encrypts at most 2^32 blocks of 64 bytes. A ChaCha20 key's `IV Length`
  is fixed at creation: an attribute edit that changes it fails with `Invalid Attribute Value`, and Create, Register,
  Import, Re-Key and Derive Key refuse a ChaCha20 key whose `IV Length` is not 64 or 96 with
  `Invalid Attribute Value`. Pure ChaCha20 on a key of another algorithm (e.g. AES) fails with
  `Bad Cryptographic Parameters`
  ([#1698](https://github.com/Cosmian/kms/issues/1698)).
- FIPS builds refuse to create a ChaCha20 or ChaCha20-Poly1305 key with `Unsupported Cryptographic Parameters` instead
  of creating a key that can never be used ([#1698](https://github.com/Cosmian/kms/issues/1698)).
- **Upgrade action:** a pure ChaCha20 key created before this release with a stored `IV Length` other than 64 no
  longer encrypts or decrypts with an 8-byte nonce, and its `IV Length` can no longer be changed; data encrypted under
  it with an 8-byte nonce must be decrypted with a new ChaCha20 key holding the same key material and no `IV Length`.
  Pure ChaCha20 under a key of another algorithm (including ChaCha20-Poly1305) is refused on Decrypt too
  ([#1698](https://github.com/Cosmian/kms/issues/1698)).

---

Closes #1698
