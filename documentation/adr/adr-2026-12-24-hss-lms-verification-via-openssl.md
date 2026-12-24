---
title: "ADR-2026-12-24: Verify HSS/LMS signatures with OpenSSL's LMS, non-FIPS and verify-only"
status: "Proposed"
date: "2026-12-24"
authors: "KMS maintainers; operators, security auditors, firmware-signing integrators"
tags: ["architecture", "decision", "crypto", "pqc"]
supersedes: ""
superseded_by: ""
---

# ADR-2026-12-24: Verify HSS/LMS signatures with OpenSSL's LMS, non-FIPS and verify-only

## Status

Proposed

## Context

- Issue #1673 asks for LMS/HSS and XMSS (NIST SP 800-208) signature verification and public-key
  storage: firmware and code signing for long-lived OT/IoT assets, CNSA 2.0.
- LMS, HSS and XMSS are stateful: a one-time key reused twice breaks the scheme. SP 800-208 requires
  the state to be managed in a way a replicated KMS (several instances, multi-region PostgreSQL Spock
  or MySQL Galera) cannot guarantee, so signing in the KMS is out of scope.
- OpenSSL 3.6 verifies single-tree LMS signatures in its default and FIPS providers, but `lms` is
  disabled by default (`enable-lms`). It has no HSS chaining, no SubjectPublicKeyInfo decoder and no
  XMSS. The pinned OpenSSL FIPS provider 3.5.9 predates LMS.
- Neither KMIP 2.1 nor KMIP 3.0 defines an LMS or HSS `Cryptographic Algorithm`.

## Decision

- Build the non-FIPS OpenSSL 3.6.5 with `enable-lms` (`crate/crypto/build.rs`, `nix/openssl.nix`); the
  FIPS provider build is unchanged.
- Add the KMIP extension value `CryptographicAlgorithm::HSS_LMS = 0x8880000A`. Public keys are stored
  in Key Format Type `Raw` with the RFC 8554 §6.1 HSS encoding; a plain LMS key is HSS with `L = 1`.
- Verify HSS signatures (RFC 8554 §6.3) in `crate/crypto/src/crypto/pqc/hss_lms.rs`: the
  key and signature are parsed with checked slicing in Rust, and each of the `L` links is one OpenSSL
  LMS verification (RFC 8554 §5.4.2, Algorithm 6) (`EVP_PKEY_verify_message_init` + `EVP_PKEY_verify`).
- Non-FIPS only. Private keys, key generation and `Sign` are refused in every build.
- XMSS is left to a separate issue: no OpenSSL release or vetted crate implements it.

## Consequences

### Positive

- **POS-001**: no new third-party dependency to vet (sync rule 4.19); one crypto stack.
- **POS-002**: the FIPS path opens when a CMVP-validated OpenSSL 3.6+ FIPS provider is pinned.
- **POS-003**: the KMS holds no stateful private key, so replication cannot cause one-time-key reuse.

### Negative

- **NEG-001**: HSS chaining is protocol glue on top of OpenSSL, written and tested here (NIST ACVP
  and RFC 8554 Appendix F vectors).
- **NEG-002**: Windows builds use the vcpkg OpenSSL, built without `enable-lms`: no HSS/LMS
  verification there.
- **NEG-003**: N-1 servers cannot read objects whose algorithm is `HSS_LMS` (new persisted enum value).
- **NEG-004**: only Raw keys; SubjectPublicKeyInfo/PEM keys (RFC 9708) and X.509 certificates with
  HSS/LMS keys are not supported.

## Alternatives Considered

### `hbs-lms` or RustCrypto `lms-signature` crates

- **ALT-001 Description**: verify LMS/HSS with a pure-Rust crate.
- **ALT-002 Rejection Reason**: a new dependency to vet, a second crypto stack, and no FIPS path.

### liboqs (`oqs` crate)

- **ALT-003 Description**: liboqs implements LMS and XMSS verification.
- **ALT-004 Rejection Reason**: a large C dependency with its own build and vetting; XMSS alone does
  not justify it (user decision on #1673).

### Separate `LMS` and `HSS` algorithm values

- **ALT-005 Description**: one value per encoding.
- **ALT-006 Rejection Reason**: LMS is HSS with `L = 1`; one format avoids length-based guessing
  between encodings (an LMS type code 5 to 8 collides with `L` = 5 to 8).

### Single-level HSS only

- **ALT-007 Description**: accept `L = 1` only, as OpenSSL does.
- **ALT-008 Rejection Reason**: multi-level HSS is what long-lived firmware signers use, and the RFC
  8554 Appendix F test cases are `L = 2`. The cost is at most 8 LMS verifications per request.
