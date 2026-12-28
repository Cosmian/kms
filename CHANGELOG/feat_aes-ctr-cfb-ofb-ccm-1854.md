## Features

### KMIP / Crypto

- KMIP `Encrypt` and `Decrypt` accept AES with `Block Cipher Mode` `CTR`, `CFB` (CFB-128) and `OFB` (NIST SP 800-38A, 16-byte IV) and `CCM` (NIST SP 800-38C, 96-bit nonce and 128-bit tag), for 128, 192 and 256-bit keys, in non-FIPS builds. When the request carries no IV the server generates one and returns it. The modes are single-part only; `Tag Length` other than 16 on CCM fails with `Bad Cryptographic Parameters`, and other IV or nonce lengths with `Invalid Field`. FIPS builds still refuse them with `Unsupported Cryptographic Parameters`. The KMIPKit `Algorithms and modes: Encrypt and Decrypt` rows for AES-CTR, AES-CFB, AES-OFB and AES-CCM now pass ([#1854](https://github.com/Cosmian/kms/issues/1854)).

- KMIP 1.0–1.3 `Decrypt` splits the 16-byte AES-CCM tag off `Data`, as it does for GCM, so KMIP 1.x clients can decrypt what AES-CCM `Encrypt` returns.

### CLI

- `ckms sym encrypt|decrypt --data-encryption-algorithm` accepts `aes-ctr`, `aes-cfb`, `aes-ofb` and `aes-ccm` in non-FIPS builds. `aes-ccm` is server side only: client-side file encryption refuses it because CCM cannot stream.

### Web UI

- The symmetric Encrypt and Decrypt forms offer AES-CTR, AES-CFB, AES-OFB and AES-CCM when the server is not FIPS.

## Bug Fixes

### KMIP

- `Decrypt` (single, bulk and multi-part) and bulk `Encrypt` now refuse `Fixed Field Length`, `Invocation Field Length`, `Counter Length` and `Initial Counter Value` with `Unsupported Cryptographic Parameters`, as single-part `Encrypt` already did, instead of ignoring them. `Decrypt` checks only the request: a key that stores these fields still decrypts the data encrypted under it.
- `Decrypt` refuses a non-empty `Authenticated Encryption Tag` with `Invalid Field` when the mode has no tag (CBC, ECB, XTS, CTR, CFB, OFB, pure ChaCha20, key wrap), instead of ignoring it. A KMIP 1.0–1.2 `Decrypt` without `Cryptographic Parameters` on a key that stores such a mode used to return the plaintext without its last 16 bytes, split off as a GCM tag; it now fails. **Upgrade action:** KMIP 1.x clients send the block cipher mode in `Decrypt`.

### CLI

- `ckms sym encrypt --nonce` (server side) writes the caller's nonce into the output file: the server only returns an IV it generated, so the file used to miss it and could not be decrypted.

### Web UI

- The symmetric Encrypt form no longer fails when the response carries no IV or tag (AES-CBC, AES-XTS and the new unauthenticated modes).
- The symmetric Encrypt form decodes the hex nonce the user enters, instead of sending the text itself, and writes that nonce into the output file, which the server does not return, so the file can be decrypted. A nonce that is not an even number of hex digits is refused, instead of being encrypted under a nonce with zero bytes in place of the typo.

## Documentation

- The Cryptographic Algorithms page is reorganized by family (symmetric, asymmetric, key wrapping, KEM, signatures, derivation, MAC, hash), with a FIPS mode and a standard column in every table, and new diagrams: the FIPS / non-FIPS overview, the AES CTR, CFB and OFB keystreams, the AES-CCM first block, the ChaCha20 IV, the hybrid KEM, the PQC KEM-DEM flow and the SP 800-108 PRF selection. It now lists AES-CBC and AES-ECB, and states that AES-XTS is non-FIPS only and HMAC is served in FIPS mode.

---

Closes #1854
