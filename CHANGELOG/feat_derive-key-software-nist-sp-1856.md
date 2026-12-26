## Features

### KMIP / Crypto

- Derive Key supports every KMIP 2.1 Derivation Method ([#1856](https://github.com/Cosmian/kms/issues/1856)):
  - `NIST800-108-C` (counter mode) on a database base key now derives in software instead of being refused; an HSM base key keeps the HSM derivation and wrapped distribution, and a software request with a `wrapping_key_id` distribution key is refused with `Feature_Not_Supported`.
  - `NIST800-108-F` (feedback mode), in FIPS and non-FIPS builds; counter and feedback modes run in the OpenSSL provider `KBKDF` (the FIPS provider in FIPS builds, base key of at least 112 bits).
  - `NIST800-108-DPI` (double-pipeline iteration mode), `ENCRYPT` (AES-CBC/ECB of the Derivation Data) and `AWS Signature Version 4` (the AWS signing key, Derivation Data `Date/Region/Service`), in non-FIPS builds only.
  - The SP 800-108 PRF is CMAC-AES when the Cryptographic Parameters name AES, else HMAC with the named Hashing Algorithm; the fixed input is `[i]_32 || Derivation Data || [L]_32`.
  - The 30 KMIPKit `Algorithms: Derive Key` rows for these methods now pass.
  - The Cryptographic Parameters a Derive Key method uses are now checked against the configured KMIP algorithm allow-lists: the algorithm and the hashing algorithm (as for MAC, except `HASH`, checked as for Hash), plus the block cipher mode and padding for `ENCRYPT`.

### CLI

- `ckms derive-key --derivation-method` accepts `nist800-108-c` on a database key (software), `nist800-108-f`, `nist800-108-dpi`, `encrypt` and `aws-sigv4`, with the new `--cmac` (CMAC-AES PRF) and `--block-cipher-mode cbc|ecb` flags; `--info` gets the `--derivation-data` alias and is the Derivation Data of every method but PBKDF2.

### Web UI

- The Derive Key page offers the software NIST SP 800-108 methods, `ENCRYPT` and `AWS Signature Version 4`.

---

Closes #1856
