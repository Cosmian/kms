# Post-quantum readiness

This page states the post-quantum cryptography (PQC) capabilities of the Eviden KMS, for supplier
questionnaires and RFP answers. Each row links to the page that documents the capability.

![Post-quantum readiness of the Eviden KMS: keys, TLS, policy, audit log and inventory](diagrams/pqc_readiness_overview.svg)

## Available capabilities

| Capability | Status | Reference |
|------------|--------|-----------|
| ML-KEM (FIPS 203), ML-DSA (FIPS 204), SLH-DSA (FIPS 205) and hybrid KEM keys, per FIPS or non-FIPS build | Available | [Algorithms](cryptographic_algorithms/algorithms.md) |
| OpenSSL FIPS provider 3.5.9 | Included in FIPS builds; certification status as stated on the FIPS page | [FIPS 140-3](fips.md) |
| Hybrid post-quantum TLS key exchange on the HTTPS and KMIP socket listeners: the OpenSSL default groups negotiate `X25519MLKEM768` (verified on the FIPS build), restrictable with `tls_groups` | Available | [TLS](../configuration/tls.md#tls-key-exchange-groups) |
| `PQC` KMIP policy preset: refuses classical asymmetric keys, AES below 256 bits and hashes below SHA-384, including stored keys on use | Available | [KMIP algorithm policy](cryptographic_algorithms/kmip_policy.md#what-the-pqc-policy-enforces) |
| Audit log checkpoints signed with ML-DSA (`--audit-signing-key`) | Available | [Audit logs](../configuration/audit-logs.md) |
| HSS/LMS (NIST SP 800-208) signature verification, verify-only, non-FIPS builds | Available | [HSS/LMS](cryptographic_algorithms/algorithms.md#hsslms--stateful-hash-based-signature-verification) |
| HSS/LMS signing with keys generated and kept in an HSM (PKCS#11 3.1 `CKM_HSS`), non-FIPS builds | Available | [HSS/LMS signing in an HSM](../hsm_support/hsm_hss_lms_signing.md) |
| Cryptographic bill of materials (CBOM) of the build | Available | [CBOM](audit/cbom.md) |
| Migration procedure (hybrid KEM, ML-DSA and SLH-DSA signing, PQC certificate authority, enforcement) | Documented | [Migrating to post-quantum cryptography](../use_cases/pqc_migration.md) |

## Not yet available

| Capability | Status | Reference |
|------------|--------|-----------|
| CBOM inventory of the keys managed by the KMS | Not available | [issue #1369](https://github.com/Cosmian/kms/issues/1369) |
| ML-DSA JWT verification | Not available | [issue #1671](https://github.com/Cosmian/kms/issues/1671) |
| XMSS signature verification | Not available: no OpenSSL or vetted library implements it | [issue #1673](https://github.com/Cosmian/kms/issues/1673) |
