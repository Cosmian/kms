# Threat Model Assessment — Eviden KMS

**Date**: 2026-12-05
**Scope**: Pushed UI OIDC domain-and-role login and downstream session/OPA flow, commit `089e9132c8a411801b0d665e1fda0aa52770d17d`
**Overall Risk Posture**: HIGH provisional for the scoped flow

## Key Findings

- F-001: A retained encrypted session cookie is not invalidated server-side by logout or browser max-age; roles remain a snapshot. This can prolong privileged access.
- F-002: Email identity is accepted without verifying `email_verified`; exploitation requires an issuer that provides attacker-controlled unverified emails.
- OIDC role trust is off by default, and production token validation checks issuer, expiry, audience, signature and nonce at login.
- The workspace dependency audit returned 17 advisory entries; applicability to this deployment was not fully investigated.

## Risk Summary

| Category | Risk Level | Notes |
|----------|------------|-------|
| Authentication & Authorization | HIGH provisional | F-001 confirmed by source; live replay not run; F-002 conditional |
| KMIP Protocol Security | Not assessed | Only session-to-OPA propagation was traced |
| Cryptographic Implementation | Not assessed | Cookie implementation was inspected for lifecycle, not cryptographic correctness |
| HSM Trust Boundary | Not assessed | Outside requested login subsystem |
| Dependency Supply Chain | Incomplete | Advisory scan performed; runtime reachability not established |

## Recommended Actions (Priority Order)

1. Design server-enforced expiry and revocation for OIDC sessions and test replay and role removal.
2. Verify each supported issuer's email assurance; design a stable identity mapping or require verified email.
3. Triage dependency advisories against deployed features, network controls, and fixes.

## Scope Limitations

This is a static, subsystem-focused assessment, not a complete KMS security audit. It did not test a live IdP/KMS, prove the demo realm allows unverified email, evaluate all KMIP operations, inspect HSM or cloud-provider flows, or calculate CVSS 4.0 vectors. `insecure` builds disable OIDC issuer and expiry checks and must not be used as evidence for production validation. No remediation was applied.

## Verification Performed

- Read the pushed merge delta and traced callback, cookie store, middleware, KMIP context, and example policy.
- Rendered both Mermaid diagrams with `mmdc`; checked the inventory with `python3 -m json.tool`.
- Ran `cargo audit` against an isolated advisory database and `cargo tree -p cosmian_kms_server` for the HTTP and cookie dependencies. The audit exited nonzero with 17 workspace vulnerability entries; applicability remains unverified.
