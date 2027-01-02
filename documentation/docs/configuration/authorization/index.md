# Authorization

The Eviden KMS implements **two independent, composable authorization systems**
that can be used alone or together.

| System | Decides based on | Configured via |
| ------ | ---------------- | -------------- |
| **Native KMS permissions** | Object ownership + per-user grants | Runtime API (`/access/grant`, `/access/revoke`) and `kms.toml` |
| **OPA RBAC** | JWT roles + domain scoping | Rego policy on an OPA sidecar + Eviden Authentication Server |

![Authorization: native KMS permissions and OPA RBAC](diagrams/index_overview.svg)

---

## Quick-start: pick your mode

| Mode | Name | When to use |
| :--: | ---- | ----------- |
| **1** | [Native KMS only](mode1.md) | Default. Suitable for single-tenant or air-gapped deployments. |
| **2** | [Exclusive OPA](mode2.md) | Multi-tenant or regulated environments where all access decisions must go through OPA. |
| **3** | [OPA + Native KMS](mode3.md) | OPA decides every dispatchable KMIP operation; HSM-backed objects also pass the native HSM authorization check. |

The OPA modes require the **Eviden Authentication Server** (JWT issuer) and an
**OPA sidecar** running the reference Rego policy. See the
[OPA + Authentication Verifier setup guide](opa-authverifier-setup.md) for a step-by-step
walkthrough.

---

## CryptoOfficer role and split-key ceremony

Independent of OPA, the KMS also provides a built-in **CryptoOfficer** role
that satisfies the ISO/IEC 19790:2012 §7.4 / FIPS 140-3 mandatory two-role
model.

The role can optionally require a **split-key ceremony** (XOR n-of-n,
NIST SP 800-57 Part 2 Rev. 1 dual control) before the CryptoOfficer gains
unrestricted access:

→ **[Role management and key ceremony](key_ceremony.md)**

!!! warning "Interaction with OPA modes"
    In either active OPA mode, every dispatchable KMIP operation—including operations used by
    the key ceremony—is evaluated by Rego. Membership or activation in `crypto_officer_users`
    does not bypass the policy. Assign JWT roles and domains that authorize the required
    operations; the default Rego policy may need extending for a complete ceremony flow. In
    enforcing mode, HSM-backed objects also require the native HSM authorization check.

---

## OPA role model

![OPA role hierarchy: SuperAdmin down to User, with own-domain scoping](diagrams/index_role-model.svg)

| Role | Allowed operations | Domain-scoped? |
| ---- | ------------------ | :------------: |
| `SuperAdmin` | All KMIP operations | No |
| `DomainAdmin` | All implemented KMIP operations | **Yes** |
| `CryptoOfficer` | create, import, certify, validate, get, export, locate, get_attributes, set_attribute, modify_attribute, delete_attribute, add_attribute, activate, revoke, destroy, rekey | **Yes** |
| `Auditor` | locate, get_attributes | **Yes** |
| `User` | encrypt, decrypt, sign, signature_verify, mac, derive_key, validate, locate, get_attributes | **Yes** |

The names are the `operation` values the KMS sends. Several KMIP operations share one:
`CreateKeyPair` is `create`, `Register` is `import`, `ReKeyKeyPair` is `rekey` and `MACVerify` is
`mac`. `Archive` is `set_attribute` and `Recover` is `delete_attribute`; `GetUsageAllocation` is
the operation the key protects data with (`encrypt` or `mac` for a symmetric key, either one is
enough; `sign` for a private key; `encrypt` for a public key). The `Auditor` role has no `get`:
`get` returns the key material, which an auditor does not
need to inspect the state of the keys (`get_attributes` does); it has no `mac` either, since `mac`
also computes tags with the key. In the reference policy, unsupported
operations are denied by default for role-based access, and each role is limited to its listed
operations. Every dispatchable operation is evaluated by OPA in the active modes; the server does
not dispatch unsupported KMIP operations.

### Object owner override

Regardless of role, the object **owner** always has full access. The `is_owner`
flag is computed by the KMS and included in the OPA input.

---

## Architecture overview

![OPA RBAC architecture: client, Auth Server, KMS and OPA policy plane](diagrams/index_architecture.svg)

---

## Domain model

Domain-based isolation enforces "within own domain" scoping for `DomainAdmin`,
`CryptoOfficer`, `Auditor`, and `User` roles.

- **User domain** (`user_domain`) — from the `as_rid` JWT private claim (the legacy name
  `as_domain` is accepted as an alias; a bare `domain` claim is **not** read).
- **Object domain** (`object_domain`) — stamped at creation from the creator's
  `user_domain`; stored immutably in the `domain` column of the `objects` table.
- **Object-less operations** (e.g. `Create`) — `object_domain` = `user_domain`.

!!! warning "A missing domain never matches (fail-closed)"
    The reference policy's `same_domain` rule requires **both** the caller's domain and the
    object's domain to be non-empty and equal. A token without an `as_rid` claim, an mTLS or
    API-token caller, and an object that carries no domain never match: such a caller can only act
    on objects it owns, unless it holds the `SuperAdmin` role, and even `Create` is denied to
    it for every other role.

!!! note "Existing objects (pre-migration)"
    Objects created before RBAC deployment have `domain = ""`. They remain
    accessible to their owner but invisible to domain-scoped role rules. Only
    `SuperAdmin` can access them via the role path.

!!! note "Where the domain is recorded"
    Every operation that creates objects (`Create`, `CreateKeyPair`, `Import`, `Register`,
    `Certify`, `DeriveKey`, split-key operations, KV secrets…) stamps them with the caller's
    domain. `ReKey`, `ReKeyKeyPair` and automatic rotation give the replacement key the domain
    of the key it replaces. Replacing an existing object (`Import` with `replace_existing`)
    keeps its domain: an object never moves to another domain.

---

## OPA input document

For every dispatchable KMIP operation (in Modes 2 and 3), the KMS sends:

```json
{
  "input": {
    "user":          "alice@acme.com",
    "user_domain":   "acme.com",
    "roles":         ["CryptoOfficer"],
    "operation":     "create",
    "object_uid":    "*",
    "object_domain": "acme.com",
    "is_owner":      false
  }
}
```

| Field | Source | Default |
| ----- | ------ | ------- |
| `user` | JWT verified `email` (`email#issuer` for the second and later JWT providers; `sub` for Authentication Verifier tokens of the first realm, `sub#realm` for the second and later `auth_verifier_realm` realms; `sub` for SPIFFE JWT-SVIDs) / TLS CN / `default_username` for API-token callers | — |
| `user_domain` | JWT `as_rid` (legacy alias `as_domain`) of a trusted issuer (see below) | `""` |
| `roles` | JWT `roles` (RFC 9068) of a trusted issuer (see below) | `[]` |
| `operation` | KMIP operation name (snake_case) | — |
| `object_uid` | Target object UID | `"*"` |
| `object_domain` | `objects.domain` column | `user_domain` |
| `is_owner` | `user == object.owner` | `false` |

Response: `{"result": true}`. Any error or non-`true` value → `false` (fail-closed).

The `roles` and `as_rid` claims are read from Authentication Verifier tokens (`[auth_verifier]`,
which must then list its accepted realms in `auth_verifier_realm`: the server refuses to start
with OPA and without it) and, for a third-party identity provider configured with `jwt_auth_provider`, only when its
issuer URI is listed in `jwt_trust_authorization_claims` (`--jwt-trust-authorization-claims`,
`KMS_JWT_TRUST_AUTHORIZATION_CLAIMS`). The other providers still authenticate their users, with
no roles and no domain: list only an identity provider whose administrators alone can set these
claims. The Web UI OIDC login has the equivalent `ui_oidc_trust_authorization_claims` setting.

Every natively authenticated route (KMIP, access rights, KV, tokenization, Microsoft DKE…) sends
the caller's roles and domain. Routes with their own authentication (Google CSE, AWS XKS,
Azure EKM, SPIRE) carry no roles. When OPA is enabled, a Web UI session lasts at most 1 hour
instead of 24 hours, because it caches the roles and domain of the login: a role revoked at the
identity provider stops applying within the hour.

---

## Configuration reference

```toml
# kms.toml
[opa]
# OPA server base URL (http:// or https://). Omit to disable OPA (Mode 1).
# Setting it requires opa_mode below to be "exclusive" or "enforcing":
# a URL with the default mode "disabled" is refused at startup.
opa_url  = "http://localhost:8181"

# "exclusive" → Mode 2; "enforcing" → Mode 3.
opa_mode = "enforcing"
```

!!! warning "Protect the OPA channel"
    The KMS has no OPA-specific client authentication (no bearer token or client certificate) and trusts a successful decision from the configured endpoint. Transport errors, timeouts, redirects, non-2xx responses and malformed responses fail closed; however, an attacker who can intercept or alter cleartext traffic to a remote OPA endpoint can impersonate OPA and return a forged successful allow decision. Keep OPA on the KMS host loopback interface, or strongly prefer `https://` with a valid server certificate for any remote OPA endpoint. HTTPS authenticates the OPA server and protects the decision exchange in transit; it does not authenticate the KMS client. If the OPA service also needs client authentication, use a TLS-terminating proxy configured to authenticate the KMS. The server logs a warning for a cleartext `http://` URL to a non-loopback host.

See the [setup guide](opa-authverifier-setup.md) for Authentication Server and OPA
sidecar configuration.

---

## Normative references

| Standard | Usage |
| -------- | ----- |
| RFC 7519 | JWT claims (`sub`, `exp`, `iat`, `iss`) |
| RFC 9068 §2.2.3.1 | `roles` as IANA-registered JWT claim |
| RFC 7643 §4.1.2 | SCIM `roles` attribute definition |
| ISO/IEC 19790:2012 §7.4 (adopted by FIPS 140-3) | `CryptoOfficer` and `User` mandatory module roles |
| NIST SP 800-57 Part 2 Rev. 1 | Key management role definitions |
| ANSI/INCITS 359-2004 §4.2 | Hierarchical RBAC model |
| NIST SP 800-53 Rev 5 AC-5, AC-6, AU-9 | Least privilege, separation of duties |
