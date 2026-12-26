## Features

### KMIP / Crypto

- KMIP `Encrypt` and `Decrypt` accept AES with `Block Cipher Mode` `CTR`, `CFB` (CFB-128) and `OFB` (NIST SP 800-38A, 16-byte IV) and `CCM` (NIST SP 800-38C, 96-bit nonce and 128-bit tag), for 128, 192 and 256-bit keys, in non-FIPS builds. When the request carries no IV the server generates one and returns it. The modes are single-part only; `Tag Length` other than 16 on CCM fails with `Bad Cryptographic Parameters`, and other IV or nonce lengths with `Invalid Field`. FIPS builds still refuse them with `Unsupported Cryptographic Parameters`. The KMIPKit `Algorithms and modes: Encrypt and Decrypt` rows for AES-CTR, AES-CFB, AES-OFB and AES-CCM now pass ([#1854](https://github.com/Cosmian/kms/issues/1854)).

---

Closes #1854
