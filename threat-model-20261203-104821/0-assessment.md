# Threat Model Assessment — Eviden KMS

**Date**: 2026-12-03

**Scope**: Incremental review of the current `rbac_rego` worktree, including local tracked changes and the checked-out Authentication Server submodule.

**Overall Risk Posture**: INCOMPLETE; the reviewed paths include critical-risk baseline exposures.

| Comparison with 2026-11-14 baseline | Count |
| --- | ---: |
| Baseline findings | 51 |
| Evidence still present, including partial confirmation | 46 |
| Candidate resolutions requiring manual verification | 2 |
| Hypotheses requiring validation | 2 |
| Unreviewed | 1 |
| Resolved | 0 verified |
| New confirmed findings | 0 |
| Newly identified static conditions, not yet scored or reproduced | 3 |
| New dependency-advisory matches requiring applicability review | 2 |

This is **not a complete threat-model refresh**: 961 files differ from baseline commit `17926f40bf6f58d37dd7adfdcb986e21ee74ecaf`, and F-048 and the full change set have not been independently verified. Unreviewed does not mean resolved or safe. See [DELTA.md](DELTA.md) and the [prior assessment](../threat-model-20261114-173721/0-assessment.md).

## Key Findings

- **F-001**: Auth Verifier session handlers still permit cross-session operations without a handler-level owner or realm check after cookie authentication. Exploitability depends on obtaining an authorized session and relevant identifiers.
- **F-003**: The no-authentication fallback still injects the configured default user. The non-Windows default listener is `0.0.0.0`; TLS and authentication require configuration.
- **F-008**: Split and join operations still reconstruct key material without carrying the source's extractability and sensitivity attributes into the new object. Sensitive shares block ordinary plaintext `Get`, but server-side reconstruction remains possible under its access conditions.
- **F-025**: CRL responses with no known length are buffered before the size check, and cache eviction is age-based; request reachability and practical impact were not reverified.
- **F-052 and F-053**: Static review identified cross-instance HSM administrator checks and native crypto authorization that bypasses OPA decisions. Both existed at baseline and have not been independently scored or reproduced.
- **F-054**: The new KV route uses native permissions for writes and deletes without an OPA object decision; new path creation also lacks a separate OPA create decision. Other role, authentication and owner checks still apply. Not reproduced.
- **F-002, F-010, F-014, F-036 and F-049**: The specific baseline code conditions remain at least partly present. Deployment preconditions and complete exploit paths need independent review.
- **Other baseline results**: 46 conditions remain at least partly present; F-012/F-016 appear mitigated but require manual verification, F-007/F-022 remain hypotheses, and F-048 is unreviewed. Some original claims were narrowed or fixed in part (F-024, F-030, F-031 and F-040).
- **Dependency audit**: RustSec reports `curve25519-dalek` 4.1.3 and `kube-client` 4.2.0; the affected AVX-512 and OpenSSL connector configurations are not established by this scan.

## Risk Summary

| Category | Risk Level | Notes |
| --- | --- | --- |
| Authentication and authorization | Critical exposure possible | F-001 and F-003; F-014 and F-036 depend on deployment conditions. |
| KMIP protocol security | High exposure possible | F-008 and F-010; static traces only. |
| Cloud routes | High exposure possible | F-002 path persists; authorization assumptions require validation. |
| HSM trust boundary | Not determined | F-052 identifies a static cross-instance authorization condition; hardware was not exercised. |
| Dependency supply chain | Not determined | Two lockfile advisory matches; build-feature reachability not established. |

## Recommended Actions

1. Restrict Auth Verifier session operations by ownership and realm, with privileged cross-user actions separately authorized.
2. Do not expose unauthenticated defaults; configure authentication and TLS, and restrict network access.
3. Review split-key attribute propagation and privileged Google CSE authorization, then add negative regression tests.
4. Validate per-instance HSM authorization and ensure OPA is consistently consulted for protected operations.
5. Determine whether deployed build configurations use either affected dependency path.
6. Complete the outstanding baseline validation and changed-code review before relying on this assessment.

## Scope Limitations

The examined parent commit is `0f085dd9177f02ff31d0c9b30674923738d06173`; `authentication/` is checked out at `012d6613833876ef67b01cd47c234763d04ea703`, not the parent gitlink. The worktree contains uncommitted changes. The earlier isolated merge with `origin/develop` remains conflicted and was not analyzed; this report is **not** an assessment of that merge. Analysis is static, with no live exploit probes, FIPS validation, HSM or database backend tests. Existing CVSS vectors are inherited estimates, not rescored. The dependency scan covers the Rust lockfile only.
