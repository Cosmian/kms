# SPIRE / SPIFFE — Workload Identity and FIPS-Backed PKI

> Eviden KMS serves as the single `vault_addr` for SPIRE: it implements the
> transit and PKI engines (`/v1/transit/*`, `/v1/{pki_mount}/*`) directly, and
> transparently proxies all auth requests (`/v1/auth/*`) to the Cosmian Authentication
> Server (auth-verifier), which handles AppRole login, token lifecycle, and
> Kubernetes auth. Together they let
> [SPIRE](https://spiffe.io/docs/latest/spire-about/) (the SPIFFE Runtime Environment)
> use Cosmian's FIPS 140-3 KMS as its certificate authority and key custodian —
> **without requiring a separate secrets management cluster or a reverse proxy**.

![SPIRE with Eviden KMS: plugins, Vault-compatible API and storage](diagrams/spire_spiffe_architecture.svg)

## Architecture overview

SPIRE delegates two distinct roles to Eviden KMS through its built-in Vault plugins:

- **`KeyManager "hashicorp_vault"`** stores SPIRE's private signing keys (X.509 CA key and
  JWT signing keys) and performs every signature with them, through the KMS **Transit engine**.
- **`UpstreamAuthority "vault"`** gets SPIRE's intermediate CA certificate signed by the KMS
  root CA, through the KMS **PKI engine**.

Both plugins authenticate with the same AppRole token, issued by the auth-verifier through
the KMS `/v1/auth/*` proxy.

## End-to-end flow

![SPIRE with Eviden KMS: setup and SVID flow from admin to workload](diagrams/spire_spiffe_end-to-end.svg)

Steps 1–4 are the SPIRE server's Vault-compatible flow: it logs in with its AppRole, then uses
the KMS PKI engine to sign its intermediate CA and (optionally) the transit engine to store and
use its own signing keys. Steps 5–6 are the **only** interaction the AI agent workload has with
SPIRE: it authenticates to the SPIRE Agent through the Workload API and receives a SPIFFE SVID
(JWT-SVID and/or X.509-SVID), which it uses to authenticate to *other* services. The workload
never talks to the KMS and holds **no** AppRole credentials — SPIFFE identity (5–6) and the KMS
AppRole (2–4) are two independent, non-overlapping capabilities: the former for the workload,
the latter for the SPIRE server.

## What is it?

[SPIFFE](https://spiffe.io/) (Secure Production Identity Framework For Everyone) defines
a standard for issuing cryptographic identities — **SVIDs** (SPIFFE Verifiable
Identity Documents) — to software workloads, identified by a `spiffe://<trust-domain>/...`
URI. **SPIRE** is the reference runtime that issues and rotates these identities.

SPIRE needs two things from an external secrets/PKI backend:

- An **`UpstreamAuthority`** to sign its intermediate CA certificate.
- A **`KeyManager`** to store the private keys it uses internally.

Both of SPIRE's built-in `vault` plugins use a specific HTTP API for crypto operations and
authentication. Eviden KMS implements the subset of that API SPIRE needs: it handles the
**Transit engine** (`/v1/transit/*`) and the **PKI engine**
(`/v1/{pki_mount}/root/sign-intermediate`) natively, and transparently proxies all
**AppRole auth** calls (`/v1/auth/*`) to the Cosmian Authentication Server. Point SPIRE's
`vault_addr` at the KMS, and every private key SPIRE would normally manage itself is
generated, stored, and used exclusively inside the FIPS 140-3-validated KMS.

## Why use it?

| Need                                 | How this integration addresses it                                                                                                                                                  |
| ------------------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Private-key custody**              | SPIRE's CA and transit keys are generated and stored exclusively inside Eviden KMS — never on the SPIRE server's local disk.                                                      |
| **FIPS 140-3 compliance**            | All signing operations (CA rotation, transit `sign`) are executed by the FIPS-validated KMS, not by SPIRE's built-in `disk`/`memory` key manager.                                  |
| **No additional cluster to operate** | Reuses infrastructure you already run (Eviden KMS + auth-verifier) instead of standing up and hardening a separate secrets management cluster just for SPIRE.                     |
| **Centralized audit trail**          | Every CA signature and transit `sign` call is a KMIP operation logged by the KMS with identity, timestamp, and key identifier.                                                     |
| **Post-quantum-ready transit keys**  | Transit keys support `ml-dsa-65` (non-FIPS builds) alongside classical `ecdsa-p256/p384` and `rsa-2048/4096`.                                                                      |
| **Drop-in `vault_addr`**             | SPIRE's `UpstreamAuthority "vault"` and `KeyManager "hashicorp_vault"` plugins need no code changes — only configuration pointing `vault_addr` at the KMS. No nginx or extra proxy required. |

## Who should use it?

- **Platform/security teams** implementing machine-to-machine (M2M) workload authentication
  between services or AI agents, who already run (or plan to run) Eviden KMS.
- **SPIRE operators** who want FIPS 140-3/HSM-backed key custody for SPIRE's CA and
  transit keys without deploying and operating a separate secrets management cluster.
- **Teams issuing identities to AI agent workloads** (e.g. LLM-backed autonomous agents)
  that need short-lived, verifiable SPIFFE identities (JWT-SVIDs or X.509-SVIDs) to
  authenticate to each other and to internal services.

## Architecture

KMS acts as the single `vault_addr` for the entire SPIRE deployment. Internally it routes
by path: `/v1/transit/*` and `/v1/pki/*` are handled directly, while `/v1/auth/*` is
transparently proxied to auth-verifier. SPIRE never needs to know about the two-service
split — it connects to one endpoint.

![Deployment view: Cosmian backend, SPIRE runtime and workloads](diagrams/spire_spiffe_deployment.svg)

KMS proxies `/v1/auth/*` to the auth-verifier URL configured via
`vault_auth_verifier_url`. No nginx or additional reverse proxy is needed — the same
TLS client already used for token validation is reused for the proxy.

### KMS endpoint groups

The KMS exposes three distinct path groups under its `vault_addr`. Each group has a
different purpose, a different caller, and a different backend implementation.

| Path group | Handled by | Caller | Purpose | Output type |
|---|---|---|---|---|
| `/v1/auth/*` | auth-verifier *(proxied)* | SPIRE server | AppRole login, token validation, renewal, revocation — all HTTP methods forwarded transparently | Vault token (`hvs.*`) / 204 No Content |
| `/v1/{mount}/keys/*` | Eviden KMS *(native)* | SPIRE `KeyManager` | Create (`CreateKeyPair`), read (`Find`+`Get`), configure (no-op), list (`Find`), delete (`Revoke`+`Destroy`) asymmetric key pairs; private key `sensitive=true` (non-exportable) | `TransitKeyInfo` (name, type, public key PEM, version map) / 204 No Content |
| `/v1/{mount}/sign/{name}/{hash_alg}` | Eviden KMS *(native)* | SPIRE `KeyManager` | Server-side signing (`Sign`); private key never leaves the KMS | Signature string (`vault:v1:` prefix + base64) |
| `/v1/{mount}/root/sign-intermediate` | Eviden KMS *(native)* | SPIRE `UpstreamAuthority` | Sign a SPIRE intermediate CA CSR with the pre-provisioned Root CA key (`Find`→`Certify`→`Find`+`Get`) — **only** implemented PKI path | `SignIntermediateResult` (signed cert PEM, issuing CA PEM, CA chain PEMs) |

#### `/v1/auth/*` — Authentication proxy

Handled by **auth-verifier** (the KMS forwards all `/v1/auth/*` requests transparently).
The KMS never processes credentials itself.

| Method | Path | Caller | Purpose | Output type |
|---|---|---|---|---|
| `POST` | `/v1/auth/approle/login` | SPIRE server | Exchange `role_id`+`secret_id` for a Vault token | Vault token (`hvs.*` string + lease metadata) |
| `GET` | `/v1/auth/token/lookup-self` | KMS middleware (internal) | Validate an `X-Vault-Token` and retrieve `entity_id` (used as KMS owner) | Token metadata (`entity_id`, `expire_time`, policies) |
| `POST` | `/v1/auth/token/renew-self` | SPIRE server | Extend a token's TTL | Renewed Vault token (same `hvs.*` string, updated `lease_duration`) |
| `POST` | `/v1/auth/token/revoke-self` | SPIRE server | Immediately invalidate the caller's own token | 204 No Content |

All HTTP methods (`GET`, `POST`, `PUT`, `DELETE`) on any `/v1/auth/{path}` are forwarded
unchanged to auth-verifier — the KMS never inspects the body or response of auth requests.

> For admin operations (create/delete roles, mint `secret_id`), operators call the
> **auth-verifier directly** — those paths are not proxied by the KMS. See
> [Two planes](#two-planes-data-plane-vs-management-plane) below.

#### `/v1/{mount}/keys/*` and `/v1/{mount}/sign/*` — Transit engine

Handled **natively** by the KMS. Caller: SPIRE server (`KeyManager "hashicorp_vault"` plugin).
Requires `X-Vault-Token`; the `entity_id` from the token becomes
the KMIP object owner, enforcing per-AppRole isolation.

Each transit key is stored as a KMIP `PrivateKey`+`PublicKey` pair tagged with the protected
system tags `_vault_transit` and `_vault_transit:{name}` (plus the `vault_transit:{name}`
alias), with `sensitive=true` set at creation time — the private key is
permanently non-exportable at every API surface.

| Method | Path | KMIP op | Purpose | Output type |
|---|---|---|---|---|
| `POST`/`PUT` | `/v1/{mount}/keys/{name}` | `CreateKeyPair` | Create a named key pair | `TransitKeyInfo` (name, type, version map with public key PEM) |
| `GET` | `/v1/{mount}/keys/{name}` | `Find`→`Get` | Read key metadata and public key PEM | `TransitKeyInfo` (same shape as create) |
| `GET` | `/v1/{mount}/keys` | `Find` | List all transit key names owned by the caller | Key name list |
| `POST` | `/v1/{mount}/keys/{name}/config` | *(no-op)* | Accept SPIRE's config call without error | 204 No Content |
| `DELETE` | `/v1/{mount}/keys/{name}` | `Revoke`+`Destroy` | Permanently delete key pair | 204 No Content |
| `POST`/`PUT` | `/v1/{mount}/sign/{name}/{hash_alg}` | `Sign` | Sign a pre-hashed input server-side (private key never leaves KMS) | Signature string (`vault:v1:` prefix + base64) |
| `POST`/`PUT` | `/v1/{mount}/encrypt/{name}`, `/v1/{mount}/decrypt/{name}`, `/v1/{mount}/keys/{name}/rotate` | `Encrypt` / `Decrypt` / `Create` | AES-256-GCM with `aes256-gcm96` keys (Vault auto-unseal) — see [HashiCorp Vault auto-unseal](hashicorp_vault_auto_unseal.md) | `vault:vN:` ciphertext / base64 plaintext |

#### `/v1/{mount}/root/sign-intermediate` — PKI engine (single endpoint)

> **Scope note**: The KMS implements **only** this one path from the full Vault PKI
> namespace. Other PKI paths (`/v1/{mount}/ca`, `/v1/{mount}/issue/*`,
> `/v1/{mount}/cert/*`, etc.) are **not** implemented and will return `404`. SPIRE's
> `UpstreamAuthority "vault"` plugin calls only `sign-intermediate`, so no other path
> is needed.

Handled **natively** by the KMS. Caller: SPIRE server (`UpstreamAuthority "vault"` plugin).
Requires `X-Vault-Token` (authentication only — the signing always executes as the server
admin, so the caller's AppRole does not need to own the CA key).

| Method | Path | KMIP ops | Purpose | Output type |
|---|---|---|---|---|
| `POST`/`PUT` | `/v1/{mount}/root/sign-intermediate` | `Find` → `Certify` → `Find`+`Get` (CA cert chain) | Sign a SPIRE intermediate CA CSR with the pre-provisioned Root CA key | `SignIntermediateResult` (signed intermediate certificate PEM, issuing CA certificate PEM, CA chain PEM list) |

The CA key is located by the tag configured in `vault_pki_ca_key_label` (default
`vault_pki_ca`). The Root CA key and its certificate **never leave the KMS** — only the
newly signed intermediate certificate is returned. Returns `HTTP 500` if the CA key or
its linked certificate is absent.

> **Authentication for `/v1/transit/*` and `/v1/pki/*`**: every request to these
> native KMS paths must carry a valid `X-Vault-Token` header. The KMS validates it by
> calling `/v1/auth/token/lookup-self` on the auth-verifier (results cached for 30 s).
> The token determines the **owner** of all KMS objects created or used during the
> request, ensuring strict multi-tenant isolation.

#### Several PKI mounts (one CA per environment)

One KMS can act as the upstream authority of several SPIRE deployments (environment, region,
business unit), each with its own CA key and policy. Declare one `[[vault_pki.mounts]]` table
per mount in the server TOML file; there is no command-line equivalent.

```toml
[vault]
vault_api_enabled = true
vault_auth_verifier_url = "https://auth.example.com"

[[vault_pki.mounts]]
name = "eu-prod"                                  # served at /v1/eu-prod/root/sign-intermediate
ca_key_label = "ca-eu-prod"                       # tag of the CA private key of this mount
allowed_trust_domains = ["eu.example.org"]
uri_san_patterns = ["spiffe://eu\\.example\\.org/.*"]
max_ttl_days = 30
allowed_algorithms = ["prime256v1", "secp384r1"]
name_constraints = true

[[vault_pki.mounts]]
name = "us-staging"
ca_key_label = "ca-us-staging"
allowed_trust_domains = ["us.staging.example.org"]
max_ttl_days = 90
```

| Key | Required | Meaning |
|---|---|---|
| `name` | yes | Mount name, a single path segment. Unique, and different from `vault_transit_mount`, `kv_mount`, `auth`, `crypto`, `inventory`, `secrets`, `ssh` and `sys`. |
| `ca_key_label` | yes | KMIP tag of the CA private key, owned by `default_username`. Unique across mounts: one CA per mount. |
| `allowed_trust_domains` | no | SPIFFE trust domains of the CSR URI SANs (`spiffe://<domain>/...`). Lower-case letters, digits, `.`, `-`, `_`. |
| `uri_san_patterns` | no | Regular expressions, anchored on the whole URI, that every CSR URI SAN must match (one of them). |
| `max_ttl_days` | no | Longest validity. A longer `ttl` or an unparsable one is refused with `400`; no `ttl` means this value. |
| `allowed_algorithms` | no | Accepted CSR public key algorithms: `rsa`, `prime256v1`, `secp384r1`, `secp521r1`, `ed25519`. |
| `name_constraints` | no | Adds a critical `nameConstraints` extension permitting only `allowed_trust_domains` URIs to the issued intermediate, so it cannot issue URI SANs outside its trust domains (other name forms such as DNS or e-mail are not constrained). Requires `allowed_trust_domains`. |

Behavior:

- The path selects the mount: its CA key signs, its policy applies. A path under no configured
  mount is a `404`. The server refuses to start on a duplicate name or CA label, or an invalid
  policy.
- When `allowed_trust_domains` or `uri_san_patterns` is set, the CSR must carry at least one URI
  SAN and **every URI SAN of the CSR** (the ones the CA signs) and of the request's `uri_sans`
  must satisfy it. A policy violation is a `400`.
- Access is per mount, as the `certify` access right is held on the CA private key of the mount:
  `ckms access-rights grant spire:<entity> certify --object-uid <ca-key-uid-of-the-mount>`. A grant
  on `eu-prod` does not open `us-staging` (`403`).
- Without any `[[vault_pki.mounts]]`, the single mount `vault_pki_mount` / `vault_pki_ca_key_label`
  is served exactly as before, with no policy.
- The policy is checked on the CSR that is signed: `csr` must be one PEM `CERTIFICATE REQUEST`
  block (on every mount). On a configured mount the CSR may only request `subjectAltName` (URI
  names only: a DNS, IP, e-mail or other name is refused) and `extendedKeyUsage`, each at most
  once (the server sets `keyUsage` itself, so a CSR `keyUsage` is refused), and an RSA key must
  have at least 2048 bits. The subject DN of the CSR is not checked. Violations are a `400` and
  are logged.
  The CSR signature (proof of possession) is verified on every mount.
- The mount policy is bound to the CA key, not to the route: a KMIP `Certify` (or
  `ckms certificates certify`) signed by the mount's CA key is held to the same rules: URI trust
  domains and patterns, key algorithms, `max_ttl_days`, URI SANs only, and, for a CA certificate,
  `basicConstraints` `pathlen:0` plus, with `name_constraints`, a `nameConstraints` extension
  permitting only `allowed_trust_domains`. The renewal of the mount CA's own self-signed
  certificate that adds no extension is not constrained.

### Two planes: data plane vs management plane

This deployment has **two distinct access planes**, and conflating them is the most
common source of confusion:

| Plane                | Who                      | Reaches                        | Endpoints                                                                  |
| -------------------- | ------------------------ | ------------------------------ | -------------------------------------------------------------------------- |
| **Data plane**       | SPIRE servers            | the **KMS only**               | `/v1/auth/approle/login`, `/v1/auth/token/*`, `/v1/transit/*`, `/v1/pki/*` |
| **Management plane** | Platform operators       | the **auth-verifier directly** | `/login?realm=_` (admin), `/auth/approle/*` (role/secret-id CRUD)          |

Why AppRole **creation** is not on the data plane: creating a role or minting a
`secret_id` requires an **admin session cookie** obtained from the auth-verifier's
`POST /login?realm=_` (HTTP Basic admin credentials). The KMS proxy only forwards
`/v1/auth/*` and does **not** forward cookies or expose `/login`, so admin operations
**cannot** and **should not** traverse the KMS. This is deliberate: the public,
SPIRE-facing endpoint (the KMS) never carries privileged admin credentials.

**Consequence for deployment:** the auth-verifier's admin API is reached **directly** by
operators — it is a **separate endpoint** from the KMS, never proxied by it. Because that
admin API mints AppRoles (and therefore access to any tenant's keys), it is strongly
recommended to keep it on a limited-exposure endpoint (a private network, `localhost` on
the host, or an mTLS-gated ingress) rather than the open internet. The KMS remains the
only endpoint the SPIRE server ever touches.

### Provisioning AppRoles (operator, management plane)

An operator creates one AppRole per SPIRE tenant and hands the tenant its `role_id` +
`secret_id` out-of-band. Point `--auth-verifier-url` **directly at the auth-verifier**
(all `ckms vault approle` sub-commands are admin operations against it):

```bash
export CKMS_VAULT_AUTH_URL="https://auth-verifier.internal:8443"   # the auth-verifier
export CKMS_VAULT_ADMIN_USER="admin"
export CKMS_VAULT_ADMIN_PASSWORD="…"

# 1. Create a role for a SPIRE server (its NAME becomes the KMS object owner).
ckms vault approle create-role spire-prod --token-ttl 3600 --token-policies default

# 2. Read the stable role_id and mint a secret_id — give both to the SPIRE operator.
ckms vault approle get-role-id spire-prod
ckms vault approle generate-secret-id spire-prod
```

> SPIRE performs the data-plane AppRole *login* itself against the KMS `vault_addr`
> (`POST /v1/auth/approle/login`); there is no `login` sub-command in `ckms vault approle`.
>
> Keep the `secret_id_accessor` returned by `generate-secret-id` in a secure store —
> it is the only handle available to revoke the `secret_id` without deleting the entire
> role. See [Manage AppRole credentials](spire_spiffe_getting_started.md#4-manage-approle-credentials) for rotation and
> automation guidance.

Equivalent raw calls (used by the test harness `provision.sh`): `POST /login?realm=_`
for the admin cookie, then `POST /auth/approle/role/{name}` and
`POST /auth/approle/role/{name}/secret-id` against the auth-verifier.

## Next steps

- [Getting started](spire_spiffe_getting_started.md): run the local demo stack, then create and rotate your AppRole.
- [Setup and detailed flows](spire_spiffe_setup.md): the production checklist and each flow in detail.
- [Reference](spire_spiffe_reference.md): configuration, CLI, HTTP endpoints, security notes and troubleshooting.
- [Workload authentication (JWT-SVID)](spire_spiffe_jwt_svid.md): authenticate application workloads to the KMS.
