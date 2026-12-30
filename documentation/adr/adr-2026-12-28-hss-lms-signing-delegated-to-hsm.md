---
title: "ADR-2026-12-28: HSS/LMS signing delegated to the HSM (CKM_HSS)"
status: "Proposed"
date: "2026-12-28"
authors: "KMS maintainers; operators, security auditors, firmware-signing integrators"
tags: ["architecture", "decision", "crypto", "pqc", "hsm"]
supersedes: ""
superseded_by: ""
---

# ADR-2026-12-28: HSS/LMS signing delegated to the HSM (CKM_HSS)

## Status

Proposed. Amends, and does not supersede, ADR-2026-12-24 (HSS/LMS verification via OpenSSL):
software HSS/LMS keys stay verify-only.

## Context

- Issue #1890 asks to sign with HSS/LMS (NIST SP 800-208, RFC 8554). The schemes are stateful: a
  one-time key used twice breaks them. A replicated KMS database cannot guarantee single use.
- PKCS#11 3.1 §6.14 defines `CKM_HSS_KEY_PAIR_GEN` and `CKM_HSS`; the HSM keeps the one-time-key
  counter (`CKA_HSS_KEYS_REMAINING`) and returns `CKR_KEY_EXHAUSTED`.

## Decision

- The KMS signs with HSS/LMS only through `CKM_HSS` on HSM-resident keys generated with
  `CKM_HSS_KEY_PAIR_GEN`, with `CKA_SENSITIVE = true`, `CKA_EXTRACTABLE = false`,
  `CKA_COPYABLE = false`. The HSM alone holds the counter.
- The parameter set travels in the `hss-parameters` vendor attribute (IANA LMS type names, levels top
  to bottom, comma separated). The remaining count is exposed as the KMIP `Usage Limits` attribute.
- Exhaustion returns `Permission_Denied`, as an exhausted KMIP Usage Limits.
- Non-FIPS builds only. HSM-side cloning, HA replication or restore of an HSS key to another HSM is an
  operator requirement: PKCS#11 gives no portable way to detect it.

## Consequences

### Positive

- **POS-001**: no stateful private key in the KMS: replicated KMS instances cannot reuse a one-time key.
- **POS-002**: no new dependency; the KMS adds no LMS cryptography.

### Negative

- **NEG-001**: no CI-runnable token implements `CKM_HSS`; the live path is tested on a Luna partition
  only (`test_hsm_luna_hss_sign_verify`, ignored by default).
- **NEG-002**: an HSM cloned or restored by the operator can reuse one-time keys.

## Alternatives Considered

### Software stateful signing with a KMS-side counter

- **ALT-001 Rejection Reason**: unsafe on replicated databases (SP 800-208 §8).

### Named parameter sets as `CryptographicAlgorithm` values

- **ALT-002 Rejection Reason**: combinatorial (80 single-level pairs, more with several levels).

### A vendor attribute for the counter

- **ALT-003 Rejection Reason**: KMIP `Usage Limits` already models a remaining-use counter.
