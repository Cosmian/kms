## Features

### KMIP / Crypto

- KMIP `Encrypt` and `Decrypt` accept AES with `Block Cipher Mode` `CTR`, `CFB` (CFB-128) and `OFB` (NIST SP 800-38A, 16-byte IV) and `CCM` (NIST SP 800-38C, 96-bit nonce and 128-bit tag), for 128, 192 and 256-bit keys, in non-FIPS builds. When the request carries no IV the server generates one and returns it. The modes are single-part only; `Tag Length` other than 16 on CCM fails with `Bad Cryptographic Parameters`, and other IV or nonce lengths with `Invalid Field`. FIPS builds still refuse them with `Unsupported Cryptographic Parameters`. The KMIPKit `Algorithms and modes: Encrypt and Decrypt` rows for AES-CTR, AES-CFB, AES-OFB and AES-CCM now pass ([#1854](https://github.com/Cosmian/kms/issues/1854)).

### CLI

- `ckms sym encrypt|decrypt --data-encryption-algorithm` accepts `aes-ctr`, `aes-cfb`, `aes-ofb` and `aes-ccm` in non-FIPS builds. `aes-ccm` is server side only: client-side file encryption refuses it because CCM cannot stream.

### Web UI

- The symmetric Encrypt and Decrypt forms offer AES-CTR, AES-CFB, AES-OFB and AES-CCM when the server is not FIPS.

## Bug Fixes

### CLI

- `ckms sym encrypt --nonce` (server side) writes the caller's nonce into the output file: the server only returns an IV it generated, so the file used to miss it and could not be decrypted.

### Web UI

- The symmetric Encrypt form no longer fails when the response carries no IV or tag (AES-CBC, AES-XTS and the new unauthenticated modes).

---

Closes #1854
