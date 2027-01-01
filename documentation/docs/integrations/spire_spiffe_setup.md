# SPIRE / SPIFFE setup and detailed flows

The production checklist to stand up SPIRE with Eviden KMS as its `vault_addr`, then each flow between the admin, SPIRE, the auth-verifier and the KMS in detail.

![SPIRE with Eviden KMS: setup and SVID flow from admin to workload](diagrams/spire_spiffe_end-to-end.svg)

## Setup (installation and configuration)

This section is the systematic, production-oriented checklist to stand up the full
stack. Each step links to the detailed reference for that component. In order:

| # | Step | What you do | Reference |
|---|------|-------------|-----------|
| 1 | **Install Eviden KMS** | Install and start the KMS (Docker, Linux packages, macOS, or Windows). | [KMS installation](../installation/installation_getting_started.md) |
| 2 | **Install the auth-verifier** | Deploy the Cosmian Authentication Server that the KMS proxies `/v1/auth/*` to. | `authentication/server/documentation/docs/installation.md` |
| 3 | **Enable the Vault API on the KMS** | Turn on the SPIRE-compatible API and point it at the auth-verifier. | [Configuration reference](spire_spiffe_reference.md#configuration-reference) |
| 4 | **Create the PKI CA key** | Create the KMS key the PKI engine signs intermediate CAs with. | [PKI CA key provisioning](#0-pki-ca-key-provisioning-prerequisite) |
| 5 | **Provision AppRoles** | Create one AppRole per SPIRE server and hand out its `role_id`/`secret_id`. | [Provisioning AppRoles](spire_spiffe.md#provisioning-approles-operator-management-plane) |
| 6 | **Configure the SPIRE server** | Point SPIRE's `vault_addr` at the KMS and wire the `UpstreamAuthority`/`KeyManager` plugins. | [SPIRE server configuration](#spire-server-configuration) |
| 7 | **Start SPIRE and verify** | Start the SPIRE server/agent and confirm the intermediate CA is signed and SVIDs issue. | [Quick start](spire_spiffe_getting_started.md#quick-start-local-demo-stack) |

### Step 3 — Enable the Vault API on the KMS

Set at least these in the KMS configuration (full list in the
[Configuration reference](spire_spiffe_reference.md#configuration-reference)):

```toml
[vault]
vault_api_enabled          = true
# The auth-verifier from step 2 — reached internally by the KMS (server-to-server).
vault_auth_verifier_url    = "https://auth.example.com:8443"
vault_auth_verifier_ca_cert = "/etc/cosmian/certs/auth-verifier-ca.crt"
vault_transit_mount        = "transit"
vault_pki_mount            = "pki"
vault_pki_ca_key_label     = "vault_pki_ca"
```

### SPIRE server configuration

Point SPIRE's `vault_addr` at the **KMS** (not the auth-verifier — the KMS proxies
`/v1/auth/*` for you). A complete `server.conf`:

```hcl
server {
    bind_address = "0.0.0.0"
    bind_port    = "8081"

    # Trust domain — must match the SPIFFE IDs used by your workloads.
    trust_domain = "example.org"

    data_dir  = "/var/lib/spire/server"
    log_level = "INFO"

    ca_subject = {
        country      = ["FR"],
        organization = ["Example"],
        common_name  = "Example SPIRE Intermediate CA",
    }

    ca_ttl                = "24h"   # how often SPIRE rotates its intermediate CA
    default_x509_svid_ttl = "1h"    # workload SVID lifetime
}

plugins {
    # ── Upstream Authority: Eviden KMS PKI engine (Vault-compatible) ─────────
    # Signs SPIRE's intermediate CA CSR via the KMS. Built-in to SPIRE — no
    # plugin_cmd required. vault_addr points at the KMS; the KMS proxies
    # /v1/auth/* to the auth-verifier and handles /v1/pki/* natively.
    UpstreamAuthority "vault" {
        plugin_data {
            vault_addr   = "https://kms.example.com:9998"
            # CA cert that verifies the KMS TLS certificate.
            ca_cert_path = "/etc/spire/server/kms-ca.crt"

            # AppRole login — credentials are read from the environment variables
            # VAULT_APPROLE_ID and VAULT_APPROLE_SECRET_ID (the role_id/secret_id
            # you provisioned in step 5). Do not hard-code the secret here.
            approle_auth {
                approle_auth_mount_point = "approle"
            }

            # Must match vault_pki_mount on the KMS (default: "pki").
            pki_mount_point = "pki"
        }
    }

    # ── Key Manager ───────────────────────────────────────────────────────────
    # Stores SPIRE's own signing keys. "disk" is built-in and sufficient for most
    # deployments. SPIRE's Vault-backed KeyManager ("vault") is a separate,
    # externally-distributed plugin (not bundled in the SPIRE image); if you use
    # it, point transit_engine_path at the KMS transit mount.
    KeyManager "disk" {
        plugin_data {
            keys_path = "/var/lib/spire/server/keys.json"
        }
    }

    # ── Node Attestor ─────────────────────────────────────────────────────────
    # join_token is the simplest for a first bring-up; for production prefer a
    # stronger attestor such as x509pop or a platform-specific one (TPM, k8s_psat).
    NodeAttestor "join_token" {
        plugin_data {}
    }

    # ── Data Store ────────────────────────────────────────────────────────────
    DataStore "sql" {
        plugin_data {
            database_type     = "sqlite3"
            connection_string = "/var/lib/spire/server/datastore.sqlite3"
        }
    }
}
```

Provide the AppRole credentials from step 5 to the SPIRE server process via
environment variables (e.g. in the systemd unit or container env):

```bash
export VAULT_APPROLE_ID="<role_id>"
export VAULT_APPROLE_SECRET_ID="<secret_id>"
```

> The AppRole **name** (e.g. `spire-prod`) becomes the KMS object owner, so each
> SPIRE server gets an isolated key namespace on the shared KMS. See
> [Cross-AppRole isolation](spire_spiffe_reference.md#cross-approle-isolation).

## Detailed flows

### 0. PKI CA key provisioning (prerequisite)

Before SPIRE can sign its intermediate CA, the KMS must hold a CA key with the tag
configured in `--vault-pki-ca-key-label` (default: `vault_pki_ca`).

When the Vault token verifier is the only authentication method, the KMS answers `401`
to token-less requests, so `ckms` must authenticate with an **API token**, which acts as the
server admin (`default_username`). A client certificate or JWT whose identity equals
`default_username` is refused with `401 external identity collides with the KMS default_username`,
so use a certificate with a different CN only to seed the token key. Make the KMS trust the CA
that signed that certificate, declare the token key id, and choose a `default_username`
distinct from every real identity:

```toml
# kms.toml
default_username = "kms-default-user"
api_token_id = "spire-admin-token"      # id of the symmetric key holding the token

[tls]
clients_ca_cert_file = "/etc/cosmian/clients-ca.crt"   # CA that signed the bootstrap client cert
```

Create the token key once, through a certificate (CN != `default_username`) that the CA above
signed, then use the token as `access_token`:

```bash
TOKEN=$(openssl rand -base64 32)
ckms --conf /etc/cosmian/bootstrap-ckms.toml sym keys create --bytes-b64 "$TOKEN" spire-admin-token
```

```toml
# ckms.toml
[http_config]
server_url = "https://kms.example.com:9998"
access_token = "<the $TOKEN value>"
```

Create the key once with the `ckms` CLI:

```bash
# Generate a P-384 key pair and a self-signed root CA certificate in KMS.
# The --tag value must match vault_pki_ca_key_label in the KMS configuration.
ckms --accept-invalid-certs \
  certificates certify \
  --generate-key-pair \
  --algorithm nist-p384 \
  --certificate-id vault_pki_ca_cert \
  --subject-name "CN=My Root CA,O=Acme,C=FR" \
  --tag vault_pki_ca \
  --days 3650
```

> This step must complete **before** SPIRE server starts — the
> `POST /v1/pki/root/sign-intermediate` call (step 3 of the end-to-end flow) fails
> immediately if the key is absent.

Then, once the AppRoles exist (step 1), grant each SPIRE server's KMS identity
(`spire:<AppRole name>`) the `certify` access right on the CA **private key**. A valid
Vault token only authenticates the caller; without this grant `sign-intermediate`
returns `403 Forbidden`, so a token issued for another purpose (e.g. transit-only)
cannot obtain an intermediate CA certificate chaining to your root:

```bash
# The private key UID is the bare UUID returned by locate (the public key ends in `_pk`).
ckms --accept-invalid-certs locate --tag vault_pki_ca
ckms --accept-invalid-certs access-rights grant spire:spire-server-a certify \
  --object-uid <ca-private-key-uid>
```

The CA key must be **owned** by the server admin (`default_username`); keys that are
only shared with it are ignored, and exactly one owned key may carry the label. CSRs
must not request their own `basicConstraints` — the KMS always sets
`CA:TRUE, pathlen:0`.

### 1. AppRole provisioning (admin bootstrap)

An administrator provisions one `AppRole` per SPIRE server. AI agent workloads do **not**
need a KMS AppRole — they authenticate to SPIRE (and, through it, to other services) via
their SPIFFE SVID, not via the KMS. See [Workload SVID issuance](#5-workload-svid-issuance-ai-agent-identity).

![Admin provisions the SPIRE server AppRole through auth-verifier](diagrams/spire_spiffe_approle-provisioning.svg)

#### AppRole credentials — what `role_id` and `secret_id` mean

Two distinct kinds of "admin" appear in this integration — do not confuse them:

| Term                    | What it is                                                                                                  | Used for                                                                                 |
| ----------------------- | ----------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------- |
| **Auth-verifier admin** | A **human** administrator account (`Admin` struct) authenticated with username + password in the `_` realm. | Calling `POST /v1/auth/approle/role/{name}` and other role-management endpoints.         |
| **AppRole**             | A **machine** identity with `role_id` + `secret_id` credentials. No relationship to the `Admin` concept.    | Used by the SPIRE server to obtain `hvs.*` tokens from auth-verifier.                   |

An AppRole has three credentials, each with a distinct purpose and lifecycle:

| Credential           | What it is                                                                | Analogy              | Stability                                                                                                   |
| -------------------- | ------------------------------------------------------------------------- | -------------------- | ----------------------------------------------------------------------------------------------------------- |
| `role_id`            | Stable UUID auto-assigned by auth-verifier when the AppRole is created.   | Machine *username*.  | **Permanent.** Changing it requires reconfiguring all consumers (SPIRE config, agent config).               |
| `secret_id`          | A one-time or time-limited random secret generated on demand by an admin. | Machine *password*.  | **Ephemeral.** Rotate freely via `generate-secret-id`; invalidate the old one via its `secret_id_accessor`. |
| `secret_id_accessor` | Opaque UUID returned alongside `secret_id`.                               | *Revocation handle.* | Never given to SPIRE — kept by the human admin for rotation and revocation only.                            |

##### From AppRole credentials to KMS object ownership — the exact chain

The `role_id` UUID is only used at login time to look up the AppRole record.
What the KMS ultimately uses as the object owner is the AppRole **name** — a
human-readable string like `"spire-server"` (or, per tenant, `"spire-server-a"`/`"spire-server-b"`).

```text
① SPIRE sends login:
     POST /v1/auth/approle/login  →  { role_id: "<UUID>", secret_id: "<one-time-secret>" }

② auth-verifier looks up AppRole by role_id → finds AppRole with name = "spire-server"
   Issues token:  hvs.xxxxx   carrying   entity = "spire-server"   (the NAME, not the UUID)

③ KMS spire_token_middleware validates the token:
     GET /v1/auth/token/lookup-self  →  { data: { entity_id: "spire-server", ... } }

④ KMS sets:  AuthenticatedUser { username: "spire-server" }
   → every KMS object created under this token is owned by "spire-server"
```

The mapping from AppRole name to KMS owner is therefore 1-to-1:

| AppRole name       | KMS `username`     | KMS objects owned                                                                 |
| ------------------ | ------------------ | --------------------------------------------------------------------------------- |
| `spire-server-a`   | `spire-server-a`   | Signed intermediate certificates and transit key pairs owned by tenant A's server  |
| `spire-server-b`   | `spire-server-b`   | Signed intermediate certificates and transit key pairs owned by tenant B's server  |

`spire-server-a` cannot read, sign with, or delete objects owned by `spire-server-b`,
and vice versa — each AppRole has a **fully isolated KMS object namespace**.

> **PKI root CA exception.**
> The root CA `PrivateKey` (tagged `vault_pki_ca`) is owned by the **server admin**
> (`default_username`), not by any AppRole.
> The `sign-intermediate` handler always looks up the CA key among keys owned by the
> server admin, regardless of which AppRole token the caller presents.
> This is intentional: the root CA is shared infrastructure, not a per-tenant resource.
> AppRole authentication on the PKI endpoint only proves *who is requesting* the
> signature; the caller must additionally hold the `certify` access right on the CA
> private key (see [PKI CA key provisioning](#0-pki-ca-key-provisioning-prerequisite)).
>
> Transit keys are resolved by name among keys **owned** by the calling AppRole only —
> a key another user shares under the same name is never used. Creating a transit key
> whose name already exists is a no-op (Vault semantics), not a duplicate.

### 2. SPIRE intermediate CA rotation (PKI engine)

SPIRE's `UpstreamAuthority "vault"` plugin logs in with its AppRole, then submits a CSR
to be signed as its intermediate CA.

![SPIRE server logs in with AppRole and gets its intermediate CA signed](diagrams/spire_spiffe_sign-intermediate.svg)

`uri_sans` (at least one `spiffe://` URI) is mandatory — the KMS rejects a request with
an empty list with HTTP 400. The `ca_chain` in the response excludes the root and the
signed certificate itself (Vault ≥1.11 semantics).

### 3. Transit key lifecycle (KeyManager engine)

SPIRE's `KeyManager "hashicorp_vault"` plugin drives this engine. The lifecycle of a transit key
is the same regardless of which AppRole-authenticated client (in practice, SPIRE's
`KeyManager "hashicorp_vault"` plugin) calls it:

![Transit engine: create a key, read it and sign with it](diagrams/spire_spiffe_transit-api.svg)

### 4. Vault token validation (cross-service call, cached)

Every request into the KMS's `/v1/transit/*` and `/v1/pki/*` scopes carries an
`X-Vault-Token` header. The KMS validates it against auth-verifier and caches the result
for 30 seconds (configurable) to avoid a round-trip on every request:

![Vault token validation with a SHA-256 keyed cache](diagrams/spire_spiffe_token-validation.svg)

### 5. Workload SVID issuance (AI agent identity)

JWT-SVIDs are signed by the **SPIRE Server** using its JWT signing key. When the
`KeyManager "hashicorp_vault"` plugin is configured, that signing key lives exclusively in the KMS
transit engine — the SPIRE Server calls `/v1/transit/sign/{name}/{hash_alg}` every time it
mints a SVID. The KMS performs the cryptographic operation server-side and returns the
signature; the private key never leaves the KMS.

The workload itself only needs the SPIRE Agent unix socket — it never talks to the KMS
directly for SVID issuance:

![JWT-SVID signing delegated to the KMS transit engine](diagrams/spire_spiffe_jwt-svid-signing.svg)

The JWKS bundle (public key) used to **verify** the JWT-SVID is fetched from the SPIRE
Server's trust bundle endpoint — which serves the public key corresponding to the transit
key pair stored in the KMS. Only the KMS holds the private half.

> **Why this matters for security:** even if the SPIRE Server process is compromised, the
> attacker cannot extract the JWT signing key — it exists only as a KMIP `PrivateKey`
> object with `sensitive=true` inside the KMS. They can call `/v1/transit/sign` while
> their token is valid, but that window is bounded by `vault_token_ttl_secs` and closed
> by revoking the AppRole `secret_id` (see [Incident response](spire_spiffe_reference.md#incident-response)).
