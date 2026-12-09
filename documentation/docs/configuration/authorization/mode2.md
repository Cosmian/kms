# Mode 2 — Exclusive OPA (RBAC)

When the OPA server is configured with `opa_mode = "exclusive"`, OPA is the **sole
authorization decision maker** for every dispatchable KMIP operation. The native KMS permission
system (ownership and grants) is not consulted. The reference policy allows object owners and
applies role and domain rules to other callers; operations not granted by a role are denied.

```toml
# kms.toml — Mode 2
[opa]
opa_url  = "http://localhost:8181"
opa_mode = "exclusive"
```

| Environment variable | Example |
| -------------------- | ------- |
| `KMS_OPA_URL`        | `http://localhost:8181` |
| `KMS_OPA_MODE`       | `exclusive` |

---

## Prerequisites

- **JWT authentication required** — all users must authenticate via JWT issued by the
  Eviden Authentication Server. The JWT must contain the `roles` and `as_rid` claims
  (the legacy name `as_domain` is accepted as an alias; a bare `domain` claim is not read).
  A token without a domain claim carries no domain and is denied by every role-based rule.
- **Non-JWT auth is fail-closed** — mTLS and API token users receive `roles: []` in the
  OPA input, causing all role-based rules to evaluate to `false`.
- **Native KMS permissions are ignored** — ownership is represented by `input.is_owner`
  in the OPA policy; database grants and native Crypto Officer status do not bypass or
  override the OPA decision.
- **Key ceremony permissions come from OPA** — membership in `crypto_officer.users` does
  not bypass policy evaluation. The JWT roles and domain must authorize each required
  operation; the reference policy may need extending for the complete ceremony flow.

---

## Sequence diagram

```mermaid
sequenceDiagram
    actor Client
    participant AuthSrv as Authentication Server
    participant KMS as KMS Server
    participant OPA as OPA Server
    participant DB as KMS Database

    Client->>AuthSrv: POST /login (username + password + TOTP)
    AuthSrv-->>Client: JWT (email, roles, as_rid)

    Client->>KMS: KMIP request + Bearer JWT
    KMS->>KMS: Verify JWT signature via JWKS
    KMS->>KMS: Extract email (or sub), roles, as_rid

    KMS->>DB: retrieve_objects(uid_or_tags)
    DB-->>KMS: ObjectWithMetadata (owner, domain)

    KMS->>OPA: POST /v1/data/kms/allow
    Note right of KMS: {input: user, roles,<br/>user_domain, operation,<br/>object_uid, object_domain,<br/>is_owner}
    OPA->>OPA: Evaluate kms.rego
    OPA-->>KMS: {result: true/false}

    alt OPA allows
        KMS->>DB: Execute KMIP operation
        KMS-->>Client: KMIP response (success)
    else OPA denies or unreachable
        KMS-->>Client: Error: Access Denied
    end
```

---

## OPA decision flowchart

The Rego policy evaluates rules top-to-bottom. The first matching rule grants access:

```mermaid
flowchart TD
    Start([OPA receives input]) --> Owner{is_owner?}
    Owner -->|Yes| Allow([Allow])
    Owner -->|No| SA{SuperAdmin role?}
    SA -->|Yes| Allow
    SA -->|No| DA{DomainAdmin role?}
    DA -->|Yes, same domain| Allow
    DA -->|No| CO{CryptoOfficer role?}
    CO -->|Yes, same domain + valid op| Allow
    CO -->|No| AU{Auditor role?}
    AU -->|Yes, same domain + audit op| Allow
    AU -->|No| US{User role?}
    US -->|Yes, same domain + user op| Allow
    US -->|No| Deny([Deny])
```

---

## Fail-closed behaviour

```mermaid
flowchart LR
    KMS([KMS sends query]) --> OPA{OPA reachable?}
    OPA -->|Yes, result=true| Allow([Allow])
    OPA -->|Yes, result=false| Deny([Deny])
    OPA -->|Timeout / error / non-2xx| Deny
    OPA -->|Response parse failure| Deny
```

If OPA is configured but unreachable, **all requests are denied**. This is
intentional: a crashed sidecar does not degrade the KMS to open access.

---

## What is NOT evaluated in Mode 2

| Native KMS concept | Evaluated? | Reason |
| ------------------ | :--------: | ------ |
| Object ownership grants | No | OPA handles `is_owner` directly |
| Per-user operation grants | No | Replaced by role-based rules |
| `Get` super-privilege | No | OPA does not implement this shortcut |
| Privileged users (creation rights) | No | OPA decides `Create` for every caller; native privileged-user and Crypto Officer settings do not bypass it |
| HSM admin bypass | No | OPA handles all HSM key decisions |
| Ceremony super-admin | No | The native ceremony role does not bypass OPA; role/domain permissions in Rego decide KMIP operations |

Unsupported or otherwise ungranted operations remain denied by the reference policy's default-deny rule, except for its unconditional `SuperAdmin` rule. The server still rejects KMIP operations that it does not dispatch.

---

## Deploying the OPA sidecar

The KMS has no OPA-specific client authentication (no bearer token or client certificate) and trusts successful responses from the configured OPA endpoint. Errors, timeouts, redirects, non-2xx responses and malformed responses fail closed. A forged successful response is different: if an attacker can intercept or alter cleartext traffic to a remote OPA endpoint, they can impersonate OPA and return an allow decision. Run OPA as a sidecar bound to the KMS host's loopback interface when possible. For a remote OPA endpoint, strongly prefer `https://` with a valid server certificate; HTTPS authenticates OPA and protects decisions in transit, but does not authenticate the KMS client.

Minimal start:

```bash
opa run --server --addr 127.0.0.1:8181 kms.rego
```

Production (hot-reloadable via bundles):

```bash
opa run --server --addr 127.0.0.1:8181 \
  --set bundles.kms.service=policy-service \
  --set bundles.kms.resource=kms/bundle.tar.gz \
  --set services.policy-service.url=https://policy.example.com
```

The policy can be updated at runtime without restarting KMS or OPA.

!!! warning "Harden a production OPA"
    - Keep the OPA port off public and shared networks. For remote OPA, use an `https://` `opa_url` with a valid server certificate. If the service also needs to authenticate KMS clients, put a TLS-terminating reverse proxy that authenticates the KMS in front of OPA.
    - Pin the OPA image by digest rather than by a mutable tag such as `latest` or `edge`.
    - Serve the policy as a signed bundle and restrict who can publish it: the bundle is the authorization policy of the whole KMS.
    - Do not expose the `/v1/data/kms/reasons` debug endpoint or console decision logs to untrusted readers: they contain user identities and object identifiers.

---

## Debugging denied requests

Query the debug endpoint to see which rules matched:

```bash
curl -s -X POST http://localhost:8181/v1/data/kms/reasons \
  -H "Content-Type: application/json" \
  -d '{
    "input": {
      "user": "alice@acme.com",
      "user_domain": "acme.com",
      "roles": ["CryptoOfficer"],
      "operation": "destroy",
      "object_uid": "key-123",
      "object_domain": "acme.com",
      "is_owner": false
    }
  }'
```

Response: `{"result": ["crypto_officer"]}` — the `CryptoOfficer` role allows `destroy`.

If the response contains `"denied"`, no rule matched.

---

## See also

- [Authorization overview](index.md) — role model, JWT claims, OPA input document
- [Mode 3 — Enforcing](mode3.md) — OPA stays authoritative; HSM-backed objects also use the native KMS check
- [Try RBAC with Keycloak and OPA](rbac-keycloak-opa-demo.md) — run the roles end to end with a Keycloak, OPA and KMS Docker Compose stack
- Rego policy source: `test_data/opa/kms.rego`
