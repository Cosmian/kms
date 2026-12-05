# Security Findings — Eviden KMS

## Summary

| Severity | Count |
|----------|-------|
| 🔴 CRITICAL | 0 |
| 🟠 HIGH | 1 provisional |
| 🟡 MEDIUM | 0 |
| 🔵 LOW | 0 |
| ⚪ INFO | 1 conditional |

Severity is a preliminary risk assessment, not a calculated CVSS 4.0 score. A live exploit and deployment-specific impact were not verified.

---

## Finding Cards

### [F-001] 🟠 HIGH — Session cookies retain privileges beyond logout and expiry

| Field | Value |
|-------|-------|
| **STRIDE** | S / E / I / A |
| **CWE** | CWE-613: Insufficient Session Expiration |
| **OWASP** | A07:2025 — Authentication Failures |
| **CVSS 4.0** | Not determined — vector and score require deployment-specific validation |
| **Component** | Cookie session and OIDC authorization context |
| **File** | `crate/server/src/start_kms_server.rs:1392-1401` |

#### Description

The session is stored in the encrypted cookie itself. The 24-hour max-age controls browser behavior but is not checked by the server's cookie store; its load deserializes state, its save ignores TTL, and its delete does nothing. Consequently a retained cookie remains usable even after logout or the cookie's browser expiry while the encryption key is unchanged. The callback also does not retain or enforce ID-token expiry, and requests do not refresh roles or consult the IdP, so removal of roles or account access does not invalidate this snapshot. This session architecture predates the merge; the merge newly places trusted OIDC role/domain claims into it.

#### Evidence

- `crate/server/src/routes/ui_auth.rs:51-63,412-418,791-799`.
- `crate/server/src/middlewares/session_auth.rs:85-103`.
- `actix-session` 0.8.0 `src/storage/cookie.rs:52-98` and `src/middleware.rs:325-350`.
- `test_data/opa/kms.rego:48-58,73-102` demonstrates potential policy impact, not that every operation is reachable.

#### Attack Scenario

An authorized user saves their cookie, loses their role or logs out, and manually sends the retained cookie to a session-enabled endpoint. With a stable session key and a permissive policy, the retained identity and roles remain effective. Restart invalidates cookies only when the key is ephemeral; a persistent configured salt preserves the key.

#### Proposed Fix (review before applying)

Use revocable server-side session state with a server-enforced absolute expiry no later than the ID token's expiry, revoke it on logout, and define a bounded mechanism for IdP account/role changes. Verify replay after expiry, logout, role removal, and restart, including persistent-key deployments.

---

### [F-002] ⚪ INFO — Unverified email can become a KMS identity under permissive issuers

| Field | Value |
|-------|-------|
| **STRIDE** | S / E / I |
| **CWE** | CWE-287: Improper Authentication |
| **OWASP** | A07:2025 — Authentication Failures |
| **CVSS 4.0** | Not determined — issuer behavior and impact not verified |
| **Component** | OIDC callback |
| **File** | `crate/server/src/routes/ui_auth.rs:392-418` |

#### Description

The callback uses the ID-token `email` as the KMS identity without checking `email_verified`. If an operator-configured issuer issues signed ID tokens containing attacker-controlled unverified emails, an attacker can collide with another KMS identity. This is a conditional risk, not a demonstrated exploit of the provided realm, which restricts email changes to administrators. It predates the merge and does not depend on trusting roles.

#### Evidence

`crate/server/src/routes/ui_auth.rs:392-418` selects the email and establishes the session; `test_data/opa/kms.rego:48-50` allows object owners.

#### Attack Scenario

An attacker obtains a valid token from a permissive issuer with the victim's email, then authenticates as that KMS identity. The issuer must permit this claim assignment; this prerequisite was not tested.

#### Proposed Fix (review before applying)

Prefer a stable issuer-and-subject identity mapping. If email remains the identity, require an explicit verified-email assertion or a documented equivalent issuer contract, with migration and collision handling.

---

## Dependency Audit Candidates

`cargo audit` reported 17 vulnerable package-version entries across the workspace, not 17 verified vulnerabilities in this login flow. `cargo tree` confirms `actix-http 3.20.3` and `cookie 0.16.2` are dependencies of the server. In particular, RUSTSEC-2026-0554 describes keep-alive connection exhaustion; RUSTSEC-2026-0594 requires a specific fork/thread scenario not established here. Review all advisory reachability and deployment conditions separately before assigning findings or scores.

The reported IDs are RUSTSEC-2026-0552, 0553, 0554, 0594 (two `cookie` versions), 0620, 0600, 0544, 0524, 0339, 0341, 0342, 0523, 0338, 0340, 0538, and 0592. The advisory database revision was `7720381ba9643c278c87f0a39c94c5e129d1522d` (updated 2026-12-05).
