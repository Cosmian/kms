## Features

### KMIP / Crypto

- HSS/LMS stateful hash-based signature verification (NIST SP 800-208, RFC 8554), non-FIPS builds: HSS/LMS public keys are imported or registered in `Raw` format with the new `Cryptographic Algorithm` extension value `HSS_LMS` (`0x8880000A`) and default to the `Verify` usage mask, and `SignatureVerify` (single and multi-part) checks HSS signatures of 1 to 8 levels for every SP 800-208 parameter set. The KMS is verify-only: HSS/LMS private keys, key generation and signing are refused with `Feature_Not_Supported`; `Digested Data` is refused with `Invalid_Field`. FIPS builds refuse HSS/LMS keys (the OpenSSL FIPS provider 3.5.9 has no LMS), and Windows builds refuse them too (their vcpkg OpenSSL has no LMS). The `DEFAULT` and `PQC` KMIP policies allow `HSS_LMS` in non-FIPS builds, and the cryptographic inventory classifies it as quantum-safe. After a downgrade, or on older nodes during a rolling upgrade, a previous release cannot read stored HSS/LMS public keys and fails any Locate whose result includes one. Before downgrading, export and destroy the HSS/LMS keys and re-import them after upgrading again (see the database tables page). XMSS verification is not available ([#1673](https://github.com/Cosmian/kms/issues/1673))

### CLI

- `ckms pqc keys import -f hss-lms-pub` imports an HSS/LMS public key (RFC 8554 §6.1 encoding), and `ckms pqc sign-verify` verifies HSS/LMS signatures with it (non-FIPS servers)

### Web UI

- The PQC key import page offers the "HSS/LMS public key" format (hidden in FIPS mode); the PQC verify page checks HSS/LMS signatures

## Build

- The non-FIPS OpenSSL 3.6.5 is configured with `enable-lms` (`crate/crypto/build.rs`, `nix/openssl.nix`); a cached non-FIPS OpenSSL tree without LMS is rebuilt once

---

Closes #1673
