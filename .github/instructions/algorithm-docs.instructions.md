---
name: 'Algorithm documentation'
description: 'Keep the HSM algorithm support matrix and the cryptographic algorithms page in step with the code, and name the governing standard for every algorithm or mechanism'
applyTo: 'documentation/docs/hsm_support/algorithm_support.md, documentation/docs/certifications_and_compliance/cryptographic_algorithms/algorithms.md, crate/hsm/**/*.rs, crate/crypto/src/**/*.rs, crate/server/src/core/operations/**/*.rs, crate/kmip/src/kmip_2_1/kmip_types.rs'
---

# Algorithm documentation (`algorithm_support.md` and `algorithms.md`)

Two pages state what the KMS can do cryptographically. They go stale silently, so update them **automatically, in the same change**, never as a follow-up and never only when asked.

| Page | Answers | Source of truth |
|---|---|---|
| `documentation/docs/hsm_support/algorithm_support.md` | Which PKCS#11 mechanisms and capabilities each HSM model offers, and how each cell was established | `crate/hsm/<model>/src/lib.rs` (`HsmCapabilities`), `crate/hsm/base_hsm/src/tests_shared.rs`, the shared steps each `test_hsm_<model>_all` calls |
| `documentation/docs/certifications_and_compliance/cryptographic_algorithms/algorithms.md` | Which algorithms, key sizes and KDFs the KMS serves, whether they are FIPS-approved, and under which standard | `crate/crypto/src/`, the KMIP operations in `crate/server/src/core/operations/`, the FIPS/non-FIPS gating |

## When to update

Sync rule 4.22 (`.github/sync-map.toml`, run `/kms-sync-rules`) fails a change that touches the source of truth without touching the page. Update the page when you:

- add, remove or rename an algorithm, curve, hash, padding, KDF, key-wrapping scheme or MAC, or move one between FIPS and non-FIPS (`algorithms.md`);
- add, change or remove a `CKM_*` mechanism, an `HsmCapabilities` field, or a field's value for a model (`algorithm_support.md`);
- add a shared step to `tests_shared.rs`, or add or remove a `shared::…` call in a model's `test_hsm_<model>_all`: a cell is ✅ only while a step that a model's suite runs proves it;
- add a column, that is a new HSM model (also rule 4.13).

If the page already says the right thing, a commit trailer `Sync-Exempt: 4.22 <reason>` is the only exemption.

## Name the standard, every time

Every algorithm, mechanism or derivation method on either page names the standard that defines it, in the same row or in the sentence that introduces it. A reader must be able to check the behaviour against a document without opening the code.

- NIST: `NIST SP 800-NN[rN]` or `FIPS NNN-N`, with the title in the references list. Example: counter-mode KDF → `NIST SP 800-108r1`; CMAC → `NIST SP 800-38B`; AES key wrap → `NIST SP 800-38F`.
- IETF: `RFC NNNN` (`RFC 5649` for AES-KWP, `RFC 5869` for HKDF, `RFC 8018` for PBKDF2).
- PKCS#11: the mechanism name **and the version that defines it** (`v2.40` or `v3.0`). A v3.0-only mechanism (for example `CKM_SP800_108_COUNTER_KDF`) is flagged as such on `algorithm_support.md`, because a v2.40 library may not offer it. `hsm_pkcs11_compatibility.md` is the page that lists the library-version rules.
- KMIP: the operation and the enumeration (`Derive Key`, `DerivationMethod`) and the KMIP version.
- A KDF or wrap scheme that exists only for HSM models says so ("HSM only") and links its how-to page.
- New standards go in the `References` list of `algorithms.md` in the same change.

Verify every citation as `docs.instructions.md` § Specification references requires: fetch the document and confirm the identifier, the title and, only if you quote one, the section heading. When a section cannot be verified, cite the document, not a section number. Never write an OID, mechanism value or parameter from memory.

## `algorithm_support.md` rules

- A cell value follows the legend of the page and nothing else: ✅ only when a shared step run by that model's `test_hsm_<model>_all` covers it, 📄 from vendor documentation, ❌ from a `HsmCapabilities` flag or a confirmed refusal, ⚠️ for a known blocked issue, — when unchecked.
- Say how a ✅ was established when pull requests do not run it: pull requests run the software simulators only; the real-hardware legs (Proteccio, Crypt2Pay) run on upstream builds and Luna sits on a private network (`.github/workflows/README.md`).
- A capability flag set to a non-default value gets its observed reason in the code comment and a row in the quirks table; the page states what was measured, not the vendor's claim.
- Keep the column order of every table identical, and the narrative notes after the table they qualify.

## `algorithms.md` rules

- A new algorithm gets a table row (algorithm, key type, FIPS mode, standard), a `###` details section when it has parameters a user sets, and a `References` entry.
- "FIPS mode" is `Yes` only for an algorithm served by the OpenSSL FIPS provider or run inside a FIPS-validated HSM; everything else is `No`/`Restricted`, matching the build gating (rule 4.8).
- Derivation methods list the implementation (`OpenSSL`, or `HSM`): a method the server cannot run in software must say so.

## Check before finishing

1. `/kms-sync-rules`: rule 4.22 reports no MISSING companion.
2. `/kms-docs-verify` on the two pages (links, flags, env vars, versions).
3. Every new standard identifier was fetched in this session; the `References` list matches the citations.
4. If a page was already stale for something unrelated to your change, say so in the report instead of widening the diff.

> Rule 4.22 of `/kms-sync-rules`.
