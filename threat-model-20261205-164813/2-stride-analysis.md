# STRIDE-A Analysis — Eviden KMS

## Analysis Matrix

| ID | Component / Data Flow | Threat Type | Threat Description | Evidence | CVSS 4.0 | CWE | Status |
|----|----------------------|-------------|-------------------|----------|----------|-----|--------|
| T-001 | Cookie session to OPA | Spoofing / elevation | A copied or retained cookie remains usable after browser expiry, logout, and IdP role revocation while its encryption key remains valid. | `crate/server/src/start_kms_server.rs:1392-1401`; `crate/server/src/middlewares/session_auth.rs:85-103`; actix-session 0.8.0 `src/storage/cookie.rs:52-98` | Not determined | CWE-613 | Confirmed by source; live replay not run |
| T-002 | OIDC email to session | Spoofing / elevation | If an issuer issues an attacker-controlled, unverified victim email, KMS accepts it as the victim identity. | `crate/server/src/routes/ui_auth.rs:392-418`; `test_data/opa/kms.rego:48-50` | Not determined | CWE-287 | Conditional; issuer behavior not verified |
| T-003 | ID token to session | Tampering | Forged or mixed-in roles may be accepted. | `crate/server/src/routes/ui_auth.rs:68-99,309-389,412-418` | Not determined | CWE-345 | No evidence of bypass; signature, audience, issuer in production, nonce and opt-in are present |
| T-004 | Session to OPA | Repudiation | Denied authorization actions may lack attribution. | `crate/server/src/core/retrieve_object_utils.rs:269-300` | Not determined | CWE-778 | No evidence of missing denial attribution; allow-side auditing not assessed |
| T-005 | Session to key operations | Information disclosure | Stale privileged sessions can retain access to key material. | T-001; `test_data/opa/kms.rego:73-102` | Not determined | CWE-200 | Confirmed consequence conditional on OPA policy and reachable operation |
| T-006 | HTTP listener | Denial of service | Advisory reports partial keep-alive requests can exhaust connection resources. | `Cargo.lock:169`; cargo-audit RUSTSEC-2026-0554; `cargo tree -p cosmian_kms_server -i actix-http` | Not determined | CWE-400 | Candidate; deployment exploitability not tested |
| T-007 | Privileged session | Abuse | A formerly authorized user can intentionally retain a cookie for later use. | T-001 | Not determined | CWE-613 | Confirmed by source; live replay not run |

## Threat Narrative

### T-001: Revoked or expired session replay

**Attack scenario**: A user retains a valid session cookie while privileged, then presents its value manually after role removal, account deletion, normal browser expiry, or logout.

**Pre-conditions**: The user or attacker has a previously valid cookie; the session encryption key remains unchanged; the relevant endpoint accepts session authentication and the configured policy grants the retained role.

**Impact**: Authorization can continue beyond intended session lifetime or revocation; the example policy grants SuperAdmin cross-domain access and CryptoOfficer key retrieval/export within its domain.

**Evidence**: `ui_auth.rs:51-63,412-418,791-799`; `session_auth.rs:85-103`; `start_kms_server.rs:1269-1279,1392-1401`; actix-session 0.8.0 `storage/cookie.rs:52-98` and `middleware.rs:325-350`.

**Mitigations present**: Cookie encryption/authentication, HttpOnly, SameSite Lax, Secure with HTTPS, token validation at login, opt-in role trust, and random session keys when no persistent salt is configured.

**Gaps**: Cookie max-age is not server-side expiration; the store ignores TTL and its delete is a no-op. No role refresh or OIDC expiry check occurs in `SessionAuth`.

### T-002: Unverified email used as identity

**Attack scenario**: An issuer allows an attacker to authenticate with an unverified email equal to an existing KMS user and issues that value in an ID token. The KMS treats it as the victim, and ownership rules may authorize the victim's objects.

**Pre-conditions**: The configured issuer must actually issue such tokens to an attacker; this has not been demonstrated for the provided Keycloak realm.

**Impact**: Identity collision and access to victim-owned objects, independent of role-claim opt-in.

**Evidence**: `ui_auth.rs:392-418`; `test_data/opa/kms.rego:48-50`.

**Mitigations present**: Signed token, audience, production issuer/expiry and nonce validation; demo Keycloak profile restricts email editing to administrators.

**Gaps**: No `email_verified` check or issuer-and-subject-based identity mapping appears in this callback.
