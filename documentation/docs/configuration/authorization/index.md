# Authorization

The Eviden KMS implements **two independent, composable authorization systems**
that can be used alone or together.

| System | Decides based on | Configured via |
| ------ | ---------------- | -------------- |
| **Native KMS permissions** | Object ownership + per-user grants | Runtime API (`/access/grant`, `/access/revoke`) and `kms.toml` |
| **OPA RBAC** | JWT roles + domain scoping | Rego policy on an OPA sidecar + Eviden Authentication Server |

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
NIST SP 800-57 Part 2 §4.6 dual control) before the CryptoOfficer gains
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

```mermaid
graph TD
    SA["SuperAdmin<br/>cross-domain"] -->|subsumes| DA
    DA["DomainAdmin<br/>full access, own domain"] -->|subsumes| CO
    DA -->|subsumes| AU
    CO["CryptoOfficer<br/>key lifecycle, own domain"] -->|subsumes| US
    AU["Auditor<br/>read-only, own domain"]
    US["User<br/>crypto-use only, own domain"]
```

| Role | Allowed operations | Domain-scoped? |
| ---- | ------------------ | :------------: |
| `SuperAdmin` | All KMIP operations | No |
| `DomainAdmin` | All implemented KMIP operations | **Yes** |
| `CryptoOfficer` | create, create_key_pair, import, get, get_attribute_list, export, locate, get_attributes, set_attribute, modify_attribute, delete_attribute, add_attribute, activate, certify, revoke, destroy, rekey, rekey_key_pair, re_certify, register, join_split_key | **Yes** |
| `Auditor` | locate, get_attributes, list_access, query_access, mac_verify | **Yes** |
| `User` | encrypt, decrypt, sign, signature_verify, mac, mac_verify, derive_key, locate, get_attributes | **Yes** |

The `Auditor` role has no `get`: `get` returns the key material, which an auditor does not need to
inspect the state of the keys (`get_attributes` does). In the reference policy, unsupported
operations are denied by default for role-based access, and each role is limited to its listed
operations. Every dispatchable operation is evaluated by OPA in the active modes; the server does
not dispatch unsupported KMIP operations.

### Object owner override

Regardless of role, the object **owner** always has full access. The `is_owner`
flag is computed by the KMS and included in the OPA input.

---

## Architecture overview

```mermaid
flowchart TB
    subgraph AuthPlane["Eviden Authentication Server"]
        AuthSrv["Auth Server<br/>password + TOTP"]
    end

    subgraph PolicyPlane["Policy Plane"]
        OPA["OPA Server<br/>/v1/data/kms/allow"]
        Rego["kms.rego"]
        OPA -.- Rego
    end

    subgraph KMSPlane["Eviden KMS"]
        KMS["KMS Server"]
        DB[("KMS Database")]
        KMS -.- DB
    end

    U(["Client"])

    U -->|"Login"| AuthSrv
    AuthSrv -->|"JWT: email, roles, as_rid"| U
    U -->|"KMIP + JWT"| KMS
    KMS -->|"OpaInput"| OPA
    OPA -->|"allow: true/false"| KMS
```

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

!!! warning "Where the domain is recorded"
    Only the `Create` operation stamps the creator's domain on the new object. Objects produced
    by `CreateKeyPair`, `Import`, `Certify`, `DeriveKey`, `ReKey` and the other operations that
    write objects atomically are stored with an empty domain, so the domain-scoped roles cannot
    reach them: only their owner and the `SuperAdmin`s can. The Redis-Findex backend does not
    persist the domain at all, so with it every object has an empty domain. The server logs a
    warning at startup when OPA is combined with Redis-Findex.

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
| `user` | JWT `email` (falls back to `sub` when absent or blank) / TLS CN / API-token id | — |
| `user_domain` | JWT `as_rid` (legacy alias `as_domain`) | `""` |
| `roles` | JWT `roles` (RFC 9068) | `[]` |
| `operation` | KMIP operation name (snake_case) | — |
| `object_uid` | Target object UID | `"*"` |
| `object_domain` | `objects.domain` column | `user_domain` |
| `is_owner` | `user == object.owner` | `false` |

Response: `{"result": true}`. Any error or non-`true` value → `false` (fail-closed).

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
| FIPS 140-3 §7.4 | `CryptoOfficer` and `User` mandatory module roles |
| NIST SP 800-57 Part 2 §4.3 | Key management role definitions |
| ANSI/INCITS 359-2004 §4.2 | Hierarchical RBAC model |
| NIST SP 800-53 Rev 5 AC-5, AC-6, AU-9 | Least privilege, separation of duties |
