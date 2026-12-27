---
title: "ADR-2026-12-26: Derive keys with software NIST SP 800-108 for database base keys"
status: "Proposed"
date: "2026-12-26"
authors: "KMS maintainers; operators, security auditors, contributors"
tags: ["architecture", "decision", "crypto", "kmip"]
supersedes: ""
superseded_by: ""
---

# ADR-2026-12-26: Derive keys with software NIST SP 800-108 for database base keys

## Status

Proposed

## Context

- Issue #1715 added `DeriveKey` with `NIST800-108-C` for HSM master keys only: the HSM derives and wraps
  the key under a distribution KEK, and a database base key was refused ("There is no software SP 800-108
  path").
- The KMIPKit conformance report (#1674, sub-issue #1856) sends `NIST800-108-C`, `NIST800-108-F`,
  `NIST800-108-DPI`, `ENCRYPT` and `AWS Signature Version 4` Derive Key requests on a registered database
  AES key: all 30 rows fail.
- A database base key's bytes are already readable by the KMS, so deriving from it in software takes no
  guarantee away. The HSM distribution shape (`wrapping_key_id` naming a distribution KEK) must still not run
  in software: the KMS would hold in the clear a key the operator expects to exist only wrapped.
- The cardinal rules require a vetted library over a reimplementation, and FIPS builds must stay inside the
  FIPS provider boundary. OpenSSL has a `KBKDF` (`EVP_KDF`) for counter and feedback modes but no
  double-pipeline iteration mode, and the `openssl` crate has no safe `KBKDF` wrapper.

## Decision

- `derive_key` routes `NIST800-108-C` by base key: an `hsm::` handle keeps the HSM path unchanged; any other
  base derives in software, unless the request carries `wrapping_key_id`, which is refused with
  `Feature_Not_Supported`.
- `cosmian_kms_crypto::crypto::kdf::sp800_108` implements counter and feedback modes through the provider's
  `KBKDF` (raw FFI, `use-l` and `use-separator` off, the fixed input passed whole): the FIPS provider computes
  them in FIPS builds. Double-pipeline iteration mode is written over the provider PRFs (HMAC, CMAC-AES) and
  compiled in non-FIPS builds only.
- The fixed input is the caller's Derivation Data followed by `[L]_32`, with the counter `[i]_32` before it:
  with the HSM-format data `Label || 0x00 || [counter]_32` and CMAC-AES, a database key derives exactly what
  the HSM derives.
- `ENCRYPT` (AES-CBC/ECB of the Derivation Data) and `AWS Signature Version 4` (the AWS signing key chain)
  are not approved KDFs: non-FIPS builds only.

## Consequences

### Positive

- **POS-001**: every KMIP Derivation Method is supported in non-FIPS builds; FIPS builds gain software
  `NIST800-108-C` and `NIST800-108-F` computed by the FIPS provider.
- **POS-002**: one PRF selection rule (KMIP 2.1 §7.12, Cryptographic Parameters first, then the base key)
  for the three SP 800-108 modes, and the software counter mode is byte-compatible with the HSM profile.

### Negative

- **NEG-001**: a raw `EVP_KDF` FFI block to maintain until the `openssl` crate offers a `KBKDF` wrapper.
- **NEG-002**: the double-pipeline mode is hand-written; ACVP `KDF-1.0` vectors pin it.
- **NEG-003**: the provider `KBKDF` requires a feedback IV that is empty or one PRF output long; other
  lengths are refused with `Bad_Cryptographic_Parameters`.

## Alternatives Considered

### Keep NIST800-108-C HSM-only (#1715)

- **ALT-001 Description**: keep refusing database base keys.
- **ALT-002 Rejection Reason**: the KMIPKit rows stay failing, and the refusal protects nothing, since the KMS
  already reads a database key's bytes.

### Hand-write all three modes

- **ALT-003 Description**: compute counter, feedback and double pipeline over the PRFs, as the X9.63 KDF is.
- **ALT-004 Rejection Reason**: counter and feedback would leave the FIPS provider boundary and reimplement a
  vetted library service.

### Route every mode through EVP_KDF

- **ALT-005 Description**: use the provider for the double-pipeline mode too.
- **ALT-006 Rejection Reason**: impossible, OpenSSL has no double-pipeline `KBKDF` mode.

## Implementation Notes

- **IMP-001**: ACVP `KDF-1.0` vectors (ACVP-Server `975de31`) are unit tests of `sp800_108.rs`; KAT test
  vectors under `test_vectors/kat/derive_key/` and `test_vectors/non-fips/` cover the KMIP path.
- **IMP-002**: `ckms derive-key` and the Web UI expose the new methods; `NIST800-108-C` keeps the HSM
  distribution path for an `hsm::` key or when the HSM-only flags are given.

## References

- **REF-001**: issues #1856, #1715, #1674; NIST SP 800-108r1-upd1 §4.1–§4.3; KMIP 2.1 §6.1.14 and §7.12.
- **REF-002**: `crate/crypto/src/crypto/kdf/sp800_108.rs`, `crate/server/src/core/operations/derive_key.rs`.
