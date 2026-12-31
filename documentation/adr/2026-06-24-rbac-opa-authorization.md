---
title: "ADR-2026-06-24: RBAC Authorization Model with OPA Sidecar"
status: "Accepted"
date: "2026-06-24"
authors: "Cosmian Engineering"
tags: ["architecture", "decision", "security", "rbac", "opa", "authorization", "multi-tenant"]
supersedes: ""
superseded_by: ""
---

## Status

**Accepted** — merged on branch `rbac_rego`, [PR #998](https://github.com/Cosmian/kms/pull/998)

## Context

### Prior state

The Cosmian KMS has always enforced a per-object, per-user, per-operation grant
table stored in the KMS database (the *legacy permission layer*).  Every managed
object carries an owner, and other users may be granted specific KMIP operations
via explicit `AddAccess` / `RevokeAccess` calls.  The owner always has full
access to their own objects.

This model has two structural gaps for enterprise deployments:

1. **No role-based abstractions.** Access is granted object-by-object.
   There is no concept of a *role* that covers many objects at once.
2. **No central policy enforcement.** Policy lives only in the KMS database;
   auditors, SOC teams, and governance tooling cannot inspect or override it
   without calling KMS-specific APIs.

### Requirements driving this ADR

| Requirement | Detail |
|---|---|
| **Role-based decisions** | Support CryptoOfficer, Auditor, User, DomainAdmin, SuperAdmin roles out of the box, with role semantics expressible in a human-readable policy file. |
| **Dynamic roles** | Role names and the operations they permit must be changeable at runtime without restarting the KMS server.  Role vocabulary must **not** be hardcoded in the KMS binary or configuration file. |
| **Domain isolation** | Keys belong to a *domain* (a tenant identifier). Most roles are constrained to their own domain; only a SuperAdmin is cross-domain. |
| **Separation of duties** | Auditor and CryptoOfficer must be mutually constrainable — enforced in policy, not in code. |
| **Audit trail** | Every access decision must be attributable to a policy rule, visible in OPA's structured logs. |
| **Backward compatibility** | Operators who do not configure OPA must see no behavior change. |
| **Fail-closed** | Any failure in the authorization path (network, parse error, OPA timeout) must result in denial, not approval. |

### Constraints

- The KMS is Actix-web 4.x, async/multi-threaded Tokio runtime.
- Roles reach the KMS as JWT claims from an external Identity Provider (IdP)
  or Authentication Server; the KMS must not hard-code role names.
- The KMIP 2.1 specification does **not** define user authorization roles.
  The five roles adopted here are drawn from FIPS 140-3 §7.4, NIST SP 800-57
  Part 2 §4.3, and ANSI/INCITS 359-2004 (RBAC standard).

## Decision

### OPA as an authorization sidecar

[Open Policy Agent (OPA)](https://www.openpolicyagent.org/) is deployed as a
sidecar process alongside the KMS server.  The KMS calls OPA over its REST Data
API (`POST /v1/data/kms/allow`) for every access-control decision.

**Why a sidecar, not an embedded library?**

- Policy files (`.rego`) are human-readable and version-controlled independently
  of the Rust binary.
- Operators can reload policy without restarting the KMS.
- OPA's decision log (`--log-level=info`) produces a structured audit trail
  independent of KMS logs.
- A sidecar allows OPA to hold its own data documents (role assignments, domain
  maps) pushed via the OPA Data API — the KMS never needs to store role data.

### Three evaluation modes

Three modes are supported, selected via `--opa-url` (enables OPA) and
`--opa-mode`:

| Mode | `KMS_OPA_MODE` | Behavior |
|---|---|---|
| **Disabled** | *(absent `--opa-url`)* | OPA is not called; only legacy DB grants decide. |
| **Exclusive** | `exclusive` | OPA is the sole decision maker; the legacy DB grant table is not consulted.  Suitable for greenfield deployments that manage all access through policy. |
| **Enforcing** | `enforcing` | OPA is authoritative.  If OPA denies (or errors, or times out) → deny.  If OPA allows → allow, with no ownership or DB grant check, except on HSM-backed objects, where the legacy HSM-admin / grant check must also allow.  Native Crypto Officers (activated, or listed in `crypto_officer.users`) acting on non-HSM objects skip OPA and use the legacy KMS permission logic. |

`Enforcing` differs from `Exclusive` only for native Crypto Officers and HSM-backed objects,
which keep using the legacy KMS permission logic.  Per-object grants never veto an OPA allow
on a non-HSM object.

### Input document

The KMS sends the following JSON document to OPA with every evaluation request:

```json
{
  "input": {
    "user":          "alice@acme.com",
    "user_domain":   "acme",
    "roles":         ["CryptoOfficer"],
    "operation":     "create",
    "object_uid":    "*",
    "object_domain": "acme",
    "is_owner":      false
  }
}
```

| Field | Source | Notes |
|---|---|---|
| `user` | JWT `email` (else `sub`), TLS CN, or API-token ID | Authenticated identity; never forged. |
| `user_domain` | JWT `as_rid` private claim (`as_domain` is accepted as a legacy alias) | Empty for non-JWT authentication or when the claim is absent. |
| `roles` | JWT `roles` claim (RFC 9068 array) | **Never set by KMS config.** Empty for non-JWT auth → fail-closed. |
| `operation` | `KmipOperation::to_string()` | Lowercase snake_case KMIP operation name (e.g. `"create"`, `"decrypt"`). |
| `object_uid` | Target object UID | `"*"` for object-less operations. |
| `object_domain` | Domain stamped on the object at creation | `""` when no domain was stamped; equals `user_domain` for object-less operations. |
| `is_owner` | `user == object.owner()` | Owners always receive access regardless of role. |

**Key invariant**: The KMS is role-vocabulary-agnostic.  It forwards whatever
role strings the JWT carries and lets Rego interpret them.  Adding a new role
(e.g. `"DataEngineer"`) requires only a Rego change, not a KMS change or
restart.

### Default Rego policy (`test_configs/opa/kms.rego`)

The repository ships a reference policy implementing five standard roles:

| Role | Scope | Permitted operations | Normative source |
|---|---|---|---|
| `SuperAdmin` | Global (cross-domain) | All operations | ANSI/INCITS 359-2004 §4.2 |
| `DomainAdmin` | Own domain | All operations | ANSI/INCITS 359-2004 §4.2 |
| `CryptoOfficer` | Own domain | Key lifecycle: `create`, `create_key_pair`, `import`, `get`, `export`, `locate`, `get_attributes`, `set_attribute`, `modify_attribute`, `delete_attribute`, `add_attribute`, `activate`, `revoke`, `archive`, `recover`, `destroy`, `rekey`, `rekey_key_pair` | FIPS 140-3 §7.4; NIST SP 800-57 Part 2 §4.3 |
| `Auditor` | Own domain | Read-only metadata: `locate`, `get_attributes` (no `get`: an Auditor cannot read key material; no `mac`, which the KMS sends for both MAC and MACVerify) | NIST SP 800-57 Part 2 §4.3; NIST SP 800-53 AU-9 |
| `User` | Own domain | Crypto-use only: `encrypt`, `decrypt`, `sign`, `signature_verify`, `mac`, `mac_verify`, `derive_key`, `locate`, `get_attributes` | FIPS 140-3 §7.4; PKCS#11 v3.0 |

Owners always have full access to their objects, regardless of role. The domain-scoped roles (every role except `SuperAdmin`) also require the caller's domain and the object's domain to be non-empty and equal, so a caller without a domain, or an object without one, never matches them.

Operators may supply their own Rego file; the default policy is a starting
point, not a requirement.

### Fail-closed design

Any error condition in the OPA call path results in *denial*:

- Network timeout (5 s hardcoded in `OpaClient`)
- HTTP non-2xx from OPA (redirects are not followed, so a 3xx response is a denial too)
- JSON parse failure
- OPA returns `{"result": null}` (undefined policy)

The decision is `Ok(false)` in all these cases.  The KMS never silently grants
access when authorization state is unknown.

### Task-local context propagation

The authenticated user's roles and domain are extracted by the auth middleware
and stored in a `tokio::task_local!` variable (`OPA_USER_CONTEXT`).  Every
async operation within the HTTP request's task scope reads this context when
building the OPA input document.

`thread_local!` was explicitly rejected because:

- Tokio's multi-threaded scheduler migrates tasks across OS threads at every
  `.await` point.
- A `thread_local!` value set before an `.await` may be invisible — or belong to
  a *different* request — when the task resumes on another thread.

`tokio::task_local!` (backed by Tokio's `task_local!` macro) is scoped to the
logical async task and survives `.await` migration safely.

## Consequences

### Positive

- **POS-001 Dynamic policy**: Operators can update role definitions and reload OPA
  (`SIGHUP` or bundle polling) without restarting the KMS.
- **POS-002 Role-vocabulary independence**: KMS config carries no role strings.
  Role names, operations, and domain constraints are entirely OPA's domain.
- **POS-003 Audit trail**: OPA's decision log and the `/v1/data/kms/reasons` debug rule provide a per-request, policy-attributed audit record independently of KMS logs.
- **POS-004 Backward compatibility**: `Disabled` mode (no `--opa-url`) leaves
  existing deployments completely unchanged.
- **POS-005 Native KMS role kept in `Enforcing` mode**: Native Crypto Officers and the
  split-key ceremony keep working without JWT roles, and HSM-backed keys stay under the
  HSM-admin / explicit-grant rules even when OPA allows.
- **POS-006 Separation of duties**: The Auditor / CryptoOfficer SSD constraint is
  expressed in the Rego policy comment as a role-assignment-time requirement;
  enforcement is policy-level, not hard-coded.

### Negative

- **NEG-001 Extra network hop**: Every permission check incurs a local HTTP round-trip
  to the OPA sidecar.  The 5-second timeout and fail-closed semantics mitigate
  risk but do not eliminate latency.  OPA should be co-located on the same host
  or within the same pod/container group.
- **NEG-002 Role assignment is the authentication server's responsibility**: The KMS
  no longer stores or manages role assignments.  Roles are issued by the authentication
  server as a `roles` array in the JWT (RFC 9068 §2.2.3.1) and forwarded verbatim to OPA
  as `input.roles`.  OPA itself holds no role data; the Rego policy interprets the role
  strings it receives from the JWT.  Operators who want to use OPA's Data API
  (`PUT /v1/data/`) to store role assignments may do so, but the reference Rego policy
  does not require it.  This design adds an operational dependency on the authentication
  server's user and role management.
- **NEG-003 JWT-only roles**: Non-JWT authentication methods (TLS client certificates,
  API tokens) provide no JWT `roles` claim, so `input.roles` is empty.  The Rego
  policy can grant access to owners or on `is_owner`, but pure role-based rules
  will fail-closed for those auth methods unless the policy explicitly handles them.
- **NEG-004 `Enforcing` mode is not a dual gate**: An OPA allow on a non-HSM object is
  sufficient, with no ownership or DB grant check, so per-object grants cannot veto an
  OPA decision; a policy that must honour them has to encode them in Rego (for example
  through `input.is_owner`).  Only native Crypto Officers and HSM-backed objects are
  evaluated by the legacy KMS permission logic.

## Alternatives Considered

### Embedded OPA Go library via FFI

- **ALT-001 Description**: Compile OPA as a Go shared library and call it from Rust via FFI.
- **ALT-002 Rejection Reason**: Significant build complexity; cross-language memory management;
  not idiomatic in Rust; breaks the FIPS build which does not allow arbitrary C/Go linkage.

### Role enum in `kms.toml`

- **ALT-003 Description**: Define allowed roles as an enum or list in the server configuration file.
- **ALT-004 Rejection Reason**: Hard-codes role vocabulary in KMS config; operators cannot rename
  roles without a KMS change and restart. Defeats the "dynamic roles" requirement.

### Static role mapping in database

- **ALT-005 Description**: Store role-to-permission mappings in the KMS database (e.g. a `roles` table).
- **ALT-006 Rejection Reason**: Same problem as enum-in-config; role changes require a database
  migration or admin API call; no independent audit log; no human-readable policy file.

### Casbin (Rust-native)

- **ALT-007 Description**: Use the Rust `casbin` crate for policy-based access control.
- **ALT-008 Rejection Reason**: Smaller ecosystem; less operator familiarity; no native audit-log
  integration comparable to OPA's; would still require a sidecar model for live policy reload.

### OPA bundled as in-process Wasm

- **ALT-009 Description**: Compile the Rego policy to Wasm and evaluate it in-process.
- **ALT-010 Rejection Reason**: Experimental OPA Wasm support does not cover the Data API;
  cannot be updated without redeployment; no audit log support.

## Implementation Notes

- **IMP-001**: The `OpaClient` uses a 5-second HTTP timeout with fail-closed semantics.
  OPA must be co-located (same host or pod) to avoid latency issues.
- **IMP-002**: Domain is stamped on the objects created by the `Create` operation from the creator's JWT `as_rid` claim (`as_domain` is accepted as a legacy alias) via `OpaUserContext`. The other creation operations (`CreateKeyPair`, `Import`, `Certify`, `DeriveKey`, `ReKey`) do not stamp it yet and store an empty domain, like the objects of databases upgraded from pre-OPA KMS versions. An empty domain means "no domain": the `same_domain` rule of the reference policy requires both domains to be non-empty and equal, so such an object is only reachable by its owner and by the `SuperAdmin` role (fail-closed).
- **IMP-003**: The `domain` column is added to the SQL backends (SQLite, PostgreSQL, MySQL/MariaDB)
  with `ALTER TABLE objects ADD COLUMN domain` when an existing database is opened, so the migration
  is applied automatically on server startup (`IF NOT EXISTS` on PostgreSQL, a `SHOW COLUMNS` check
  on MySQL/MariaDB). Redis-findex has no schema and does not persist the domain.
- **IMP-004**: `enforce_create_permission` explicitly preserves KMS-native CryptoOfficer
  access (`crypto_officer.users` list) for the `Create` right even when OPA is active,
  so split-key ceremony participants retain their ability to create key shares.
- **IMP-005 Success criteria**: All 15 OPA test vectors in `test_vectors/opa/` pass,
  covering all five roles × disabled/exclusive/enforcing modes × allow and deny paths.

## References

- **REF-001**: [`test_configs/opa/kms.rego`](../../test_configs/opa/kms.rego) — reference Rego policy
- **REF-002**: [`crate/server/src/core/opa/`](../../crate/server/src/core/opa/) — OPA client, input type, mode enum, task-local context
- **REF-003**: [`crate/server/src/middlewares/jwt/jwt_token_auth.rs`](../../crate/server/src/middlewares/jwt/jwt_token_auth.rs) — JWT domain/roles extraction into `AuthenticatedUser`
- **REF-004**: [`crate/server/src/middlewares/auth_verifier/token.rs`](../../crate/server/src/middlewares/auth_verifier/token.rs) — Auth Verifier JWT domain/roles extraction
- **REF-005**: [`crate/server/src/core/retrieve_object_utils.rs`](../../crate/server/src/core/retrieve_object_utils.rs) — `user_has_permission()` integration point
- **REF-006**: [`test_vectors/opa/`](../../test_vectors/opa/) — integration test vectors (15 total)
- **REF-007**: FIPS 140-3 §7.4 — CryptoOfficer and User mandatory module roles
- **REF-008**: NIST SP 800-57 Part 2 §4.3 — Key management role definitions
- **REF-009**: ANSI/INCITS 359-2004 §4.2 — Hierarchical + Constrained RBAC
- **REF-010**: NIST SP 800-53 Rev 5 AC-5, AC-6, AU-9 — Separation of duties, least privilege, audit
- **REF-011**: RFC 9068 §2.2.3.1 — `roles` claim in JWT access tokens
- **REF-012**: [PR #998](https://github.com/Cosmian/kms/pull/998) — implementation PR

---

## Amendment — 2026-10-13: `Enforcing` mode is authoritative, not a dual gate

### Problem

This ADR, the `--opa-mode` help text and the Mode 3 documentation described `Enforcing` as a *dual gate*: OPA **and**
the native KMS permission system both had to allow the request. The shipped behaviour differs. Commit `b61a88f2`
("test: add new OPA test scenarios", 2026-08-19) made `user_has_permission()` return `true` as soon as OPA allows a
non-HSM object. Before that change, the ownership/grant check re-denied role-based access that OPA had explicitly
granted (for example a `CryptoOfficer` reading `GetAttributes` on a peer's key), which left every field of the Web UI
Locate page except the UID at N/A.

### Decision

Keep the behaviour of the code and align the documentation, the help text and this ADR to it:

- **OPA is authoritative.** A denial, an error or a timeout is final (fail-closed).
- **An OPA allow is sufficient** for non-HSM objects and for object-less operations such as `Create`. No ownership or
  DB grant check follows, so a per-object grant never vetoes an OPA allow and never overrides an OPA denial. A policy
  that must honour ownership has to express it in Rego (for example through `input.is_owner`).
- **Native Crypto Officers keep the legacy path.** Activated officers and ceremony candidates listed in
  `crypto_officer.users` skip OPA on non-HSM objects, so the key ceremony does not depend on JWT roles.
- **HSM-backed objects need both.** OPA must allow, then the legacy owner / HSM-admin / explicit-grant check must also
  allow, because OPA does not evaluate HSM administration.

`Enforcing` therefore differs from `Exclusive` only for native Crypto Officers and HSM-backed objects.

### Consequences

Operators who want per-object grants to restrict access on non-HSM objects must either run with OPA disabled or encode
the rule in the Rego policy: a grant created with `ckms access-rights grant` neither widens nor narrows what OPA allows.
