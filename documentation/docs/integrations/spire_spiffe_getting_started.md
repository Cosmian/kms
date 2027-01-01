# SPIRE / SPIFFE getting started

Run the local demo stack, then follow the operator guide to create, verify and rotate the AppRole credentials of your SPIRE server.

![SPIRE with Eviden KMS: setup and SVID flow from admin to workload](diagrams/spire_spiffe_end-to-end.svg)

## Quick start (local demo stack)

The KMS repository ships a working end-to-end demo under `test_data/spire/` (used by the
project's own integration tests). It runs Eviden KMS and auth-verifier as regular host
processes and the SPIRE server, SPIRE agent, and AI agent workload containers via Docker
Compose.

The fastest way to run the full stack from source:

```bash
mise run test:spire --variant non-fips
```

For a step-by-step breakdown (matching the numbered steps in the end-to-end flow diagram
above):

```bash
# 0. Generate local test TLS certificates (once)
bash test_data/spire/certs/generate-test-certs.sh

# Start auth-verifier and KMS as host processes (vault API enabled in kms.toml)
auth_verifier test_data/spire/config/auth_verifier.toml &
cosmian_kms --config test_data/spire/config/kms.toml &

# 0. Create the PKI CA key in KMS (must exist before SPIRE starts)
ckms --accept-invalid-certs \
  certificates certify --generate-key-pair --algorithm nist-p384 \
  --certificate-id vault_pki_ca_cert \
  --subject-name "CN=Eviden KMS Root CA,O=Cosmian,C=FR" \
  --tag vault_pki_ca --days 3650

# 1. Provision AppRoles (one per SPIRE server tenant; the harness also mints a
#    throwaway "mistral-agents" AppRole purely to smoke-test the transit engine)
#    Admin API calls go directly to auth-verifier (port 8443).
#    The smoke-test login uses the KMS vault_addr (port 9998), which proxies to auth-verifier.
AUTH_VERIFIER_URL=https://localhost:8443 \
  VAULT_ADDR=https://localhost:9998 \
  VAULT_CACERT=test_data/spire/certs/ca.crt \
  bash test_data/spire/setup/provision.sh

# 2–4. Start SPIRE server (injects APPROLE_* env from provision output),
#       generate join token, start SPIRE agent
docker compose --profile spire up -d spire-server
# ... (see .mise/tasks/test/spire/_default for the full token-generation and agent-start sequence)
```

A successful run shows the SPIRE server signing its intermediate CA through the PKI
engine, then each workload container printing its issued SPIFFE ID and a passing identity
check.

> In a production deployment, Eviden KMS and auth-verifier run as long-lived services
> (not `cargo run`/dev processes), and SPIRE Agent should use a stronger node attestor
> (e.g. `x509pop` or TPM-based attestation) instead of the `join_token` attestor used in
> this local demo.

## Getting started (customer/operator guide)

This section is the day-one checklist for customers who operate their own SPIRE server
against a Cosmian-managed KMS deployment. It covers:

1. **Provision your AppRole** (you are the administrator — `kms.example.com:8443`)
2. **Configure SPIRE** to use the KMS as its Vault-compatible backend
3. **Verify** end-to-end connectivity before starting SPIRE

```text
                                ┌──────────────────────────────────────┐
                                │         kms.example.com              │
  SPIRE server ──vault_addr──▶  │  KMS :443  (/v1/transit, /v1/pki)   │
  Admin ops   ──:8443──────▶    │  Auth-verifier :8443  (AppRoles)     │
                                └──────────────────────────────────────┘
```

- **KMS** (`https://kms.example.com`) handles cryptographic operations (transit keys,
  PKI signing) and proxies AppRole **login** requests.
- **Auth-verifier** (`https://kms.example.com:8443`) manages identities (AppRole CRUD).
  You connect to it **directly** to create and manage AppRoles.

### Prerequisites — download the auth-verifier CA certificate

The auth-verifier uses a private CA. Extract it from the TLS handshake:

```bash
openssl s_client -connect kms.example.com:8443 -showcerts </dev/null 2>/dev/null \
  | python3 -c "
import sys, re
certs = re.findall(r'(-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----)',
                   sys.stdin.read(), re.DOTALL)
print(certs[1])
" > auth-ca.pem

# Verify
openssl x509 -in auth-ca.pem -noout -subject
```

> The auth-verifier sends its CA certificate as the second certificate in the TLS
> handshake chain. This command extracts it and saves it to `auth-ca.pem`.

### 1. Create your AppRole

AppRoles are managed **directly** on the auth-verifier. Authenticate as admin (HTTP Basic
Auth) to get a session cookie, then use that cookie for all management operations.

The super admin `admin` (realm `_`) is created on the first start of the auth-verifier with the
password of its `[bootstrap_admin]` section (`password`, or `password_env` to read it from an
environment variable; at least 12 characters, `change_me` is refused). Without that section, the
auth-verifier generates a random password, writes it once to its log and asks for a new one at the
first login. The snippets below read it from `AUTH_ADMIN_PASSWORD`.

```toml
# auth_verifier.toml
[bootstrap_admin]
password_env = "AUTH_BOOTSTRAP_ADMIN_PASSWORD"
```

#### Option A — using `ckms` (recommended)

Install `ckms` from the [Cosmian releases page](https://github.com/Cosmian/kms/releases), then:

```bash
export CKMS_VAULT_AUTH_URL="https://kms.example.com:8443"
export CKMS_VAULT_AUTH_CA_CERT="auth-ca.pem"
export CKMS_VAULT_ADMIN_USER="admin"
export CKMS_VAULT_ADMIN_PASSWORD="${AUTH_ADMIN_PASSWORD}"

# Create the role (1-hour token TTL)
ckms vault approle create-role spire-prod --token-ttl 3600

# Read the stable role_id
export VAULT_APPROLE_ID=$(ckms vault approle get-role-id spire-prod)
echo "role_id: $VAULT_APPROLE_ID"

# Mint a secret_id — see §"Manage AppRole credentials" for rotation and automation guidance
export VAULT_APPROLE_SECRET_ID=$(
  ckms vault approle generate-secret-id spire-prod \
    | awk '/^secret_id:/{print $2}')
echo "secret_id: $VAULT_APPROLE_SECRET_ID"
```

#### Option B — using `curl` only (no `ckms` required)

```bash
AUTH_URL="https://kms.example.com:8443"
AUTH_CA="auth-ca.pem"
ADMIN_USER="admin"
ADMIN_PASSWORD="${AUTH_ADMIN_PASSWORD}"
ROLE_NAME="spire-prod"
COOKIE_JAR="/tmp/auth-admin-cookies.txt"

# Step 1 — Get an admin session cookie
curl -s -c "$COOKIE_JAR" --cacert "$AUTH_CA" \
  -X POST -u "$ADMIN_USER:$ADMIN_PASSWORD" \
  -H "Content-Type: application/json" -d "{}" \
  "$AUTH_URL/login?realm=_"
echo ""

# Step 2 — Create the AppRole
curl -s -b "$COOKIE_JAR" --cacert "$AUTH_CA" \
  -X POST -H "Content-Type: application/json" \
  -d '{"token_ttl":3600,"secret_id_ttl":0,"token_policies":["default"],"bind_secret_id":true}' \
  "$AUTH_URL/auth/approle/role/$ROLE_NAME"
echo ""

# Step 3 — Read the stable role_id
export VAULT_APPROLE_ID=$(curl -s -b "$COOKIE_JAR" --cacert "$AUTH_CA" \
  "$AUTH_URL/auth/approle/role/$ROLE_NAME/role-id" \
  | python3 -c "import sys,json; print(json.load(sys.stdin)['data']['role_id'])")
echo "role_id: $VAULT_APPROLE_ID"

# Step 4 — Generate a secret_id
SECRET_RESP=$(curl -s -b "$COOKIE_JAR" --cacert "$AUTH_CA" \
  -X POST -H "Content-Type: application/json" -d '{"ttl":0,"num_uses":0}' \
  "$AUTH_URL/auth/approle/role/$ROLE_NAME/secret-id")
export VAULT_APPROLE_SECRET_ID=$(echo "$SECRET_RESP" \
  | python3 -c "import sys,json; print(json.load(sys.stdin)['data']['secret_id'])")
echo "secret_id: $VAULT_APPROLE_SECRET_ID"
```

> **Session duration**: the `_ea_` admin cookie is valid for the session duration
> configured on the auth-verifier (default: several hours). Rerun Step 1 if subsequent
> calls return `401 Session error`.
>
> **Key isolation**: the AppRole name (`spire-prod`) becomes your isolated namespace on
> the KMS. Another tenant's AppRole can never read, sign with, or delete your transit
> keys or PKI certificates.
>
> **One-shot script**: `test_data/spire/setup/kms_setup.sh` runs all four steps above
> end-to-end (`ROLE_NAME=my-spire bash test_data/spire/setup/kms_setup.sh`).

### 2. Verify your AppRole credentials

Before configuring SPIRE, confirm the credentials work end-to-end:

```bash
KMS_URL="https://kms.example.com"

# Exchange AppRole credentials for a KMS token
TOKEN=$(curl -s \
  -X POST -H "Content-Type: application/json" \
  -d "{\"role_id\":\"$VAULT_APPROLE_ID\",\"secret_id\":\"$VAULT_APPROLE_SECRET_ID\"}" \
  "$KMS_URL/v1/auth/approle/login" \
  | python3 -c "import sys,json; print(json.load(sys.stdin)['auth']['client_token'])")
echo "Token: $TOKEN"

# Validate the token and inspect your identity
curl -s -H "X-Vault-Token: $TOKEN" "$KMS_URL/v1/auth/token/lookup-self"
echo ""

# List transit keys owned by your AppRole (empty on first use)
curl -s -H "X-Vault-Token: $TOKEN" "$KMS_URL/v1/transit/keys"
echo ""
```

A `200` response with `"entity_id": "spire-prod"` confirms credentials and KMS
connectivity are working.

### 3. Configure your SPIRE server

Add a `vault` upstream authority to `server.conf` (point `vault_addr` at the **KMS**,
not the auth-verifier — the KMS proxies `/v1/auth/*` for you):

```hcl
UpstreamAuthority "vault" {
    plugin_data {
        # KMS base URL — not the auth-verifier URL.
        vault_addr = "https://kms.example.com"

        # KMS uses a Let's Encrypt certificate — trusted by default.
        # Provide ca_cert_path only if using a private CA.
        # ca_cert_path = "/etc/spire/server/kms-ca.crt"

        # Credentials are read from environment variables:
        #   VAULT_APPROLE_ID / VAULT_APPROLE_SECRET_ID
        approle_auth {
            approle_auth_mount_point = "approle"
        }

        # PKI mount (default: "pki").
        pki_mount_point = "pki"
    }
}
```

#### Optional: store SPIRE's own keys in the KMS (Transit KeyManager)

```hcl
KeyManager "hashicorp_vault" {
    plugin_data {
        vault_addr = "https://kms.example.com"
        approle_auth {
            approle_auth_mount_point = "approle"
        }
        transit_engine_path  = "transit"
        key_identifier_value = "spire-server-1"
    }
}
```

Set the environment variables, then start SPIRE:

```bash
export VAULT_APPROLE_ID="<role_id from step 1>"
export VAULT_APPROLE_SECRET_ID="<secret_id from step 1>"
spire-server run -config /etc/spire/server/server.conf
```

### 4. Manage AppRole credentials

#### Why rotate `secret_id`

There are three distinct reasons, each with different urgency:

| Trigger | When it bites | Action |
|---------|--------------|--------|
| **`secret_id_ttl` expiry** | The `secret_id` becomes invalid after the configured TTL. A running SPIRE server is unaffected (its Vault token is independent), but the *next restart* silently fails to log in — a time-bomb that strikes at the worst moment. | Rotate before the TTL expires **or** set `secret_id_ttl = 0` (no expiry). |
| **Security hygiene / rotation policy** | Even with `secret_id_ttl = 0`, a leaked `secret_id` lets an attacker obtain tokens. Rotating it periodically limits the window during which a compromised credential is usable. | Rotate before every deployment, or on a schedule (e.g., 30 days). |
| **Incident response** | If a `secret_id` is suspected to have leaked, revoking it via its `secret_id_accessor` immediately prevents any future login. The running SPIRE server's current token remains valid until it expires. | Revoke via `secret_id_accessor`; see [Incident response](spire_spiffe_reference.md#incident-response). |

> **Production recommendation** — set `secret_id_ttl = 0` (no expiry) to eliminate the
> time-bomb scenario. Rotate `secret_id` only on deployment and on security incidents.
> Never set `num_uses = 1` for a long-lived SPIRE server: if SPIRE restarts unexpectedly
> before a new `secret_id` is provisioned, it will fail to come back.

#### Who rotates `secret_id`

Only a **platform operator** with **management-plane** admin access to the auth-verifier
can mint a new `secret_id`. The SPIRE server itself holds only data-plane credentials:
it can log in and obtain tokens, but it cannot create roles or generate new secret_ids.
This separation is intentional — but it means credential renewal requires an
out-of-band administrative step that must be integrated into your deployment process.

```text
Platform operator  →  auth-verifier management API  →  new secret_id
                       (POST /auth/approle/role/{name}/secret-id)

Operator  →  injects new secret_id into SPIRE env  →  SPIRE restarts
```

The `secret_id_accessor` returned when the `secret_id` was minted is the only handle
available to revoke it. **Store the accessor securely** — it is required for the
incident-response procedure and has no other purpose.

#### Rotate `secret_id` (CLI)

```bash
# Option A — ckms
export VAULT_APPROLE_SECRET_ID=$(
  ckms vault approle generate-secret-id spire-prod \
    | awk '/^secret_id:/{print $2}')

# Option B — curl (reuse cookie jar from Step 1)
SECRET_RESP=$(curl -s -b "$COOKIE_JAR" --cacert "$AUTH_CA" \
  -X POST -H "Content-Type: application/json" -d '{"ttl":0,"num_uses":0}' \
  "$AUTH_URL/auth/approle/role/$ROLE_NAME/secret-id")
export VAULT_APPROLE_SECRET_ID=$(echo "$SECRET_RESP" \
  | python3 -c "import sys,json; print(json.load(sys.stdin)['data']['secret_id'])")
```

After generating the new `secret_id`, update SPIRE's configuration or environment
variable and restart the SPIRE server. The old `secret_id` remains valid until
explicitly revoked via its accessor.

#### Automation patterns

Because the SPIRE server cannot mint its own `secret_id`, renewal requires operator
tooling. Choose the pattern that fits your infrastructure:

| Pattern | How | When to use |
|---------|-----|------------|
| **`secret_id_ttl = 0`, manual rotation** | Never expire the `secret_id`; rotate only on deployment or incident. | Simplest; acceptable when deploy frequency is high relative to any rotation policy. |
| **Pre-deployment CI pipeline** | Pipeline step calls `generate-secret-id`, writes result to a Kubernetes Secret or encrypted store, then restarts SPIRE. | Best fit for GitOps-style deployments where SPIRE is redeployed on every release. |
| **Kubernetes Operator (recommended)** | The [Cosmian KMS Kubernetes Operator](kubernetes/operator.md) calls `generate-secret-id`, materialises the result as a `Secret`, and triggers a rolling restart — all declaratively. | Best for Kubernetes-native teams; no imperative scripts. |
| **External Secrets Operator (ESO)** | ESO `PushSecret` or a custom generator calls `POST /auth/approle/role/{name}/secret-id` on the auth-verifier and writes the result to a K8s Secret. | Kubernetes teams already running ESO; requires a custom generator since the auth-verifier is not a vanilla Vault. |
| **PAM-orchestrated rotation (Segura, CyberArk, etc.)** | The PAM's rotation workflow calls `POST /auth/approle/role/{name}/secret-id` on the auth-verifier, vaults the result, then delivers the new `secret_id` to SPIRE and triggers a restart. | Enterprise environments where a PAM already owns credential lifecycle and audit trails. Full TISAX-compliant session recording. |
| **`num_uses = 1` (one-shot)** | Mint a single-use `secret_id` immediately before each restart; SPIRE consumes it at login. | Strongest security posture; requires tight coupling between the operator and restart orchestration. Not suitable if SPIRE may restart unexpectedly. |

---

#### PAM integration (Segura, CyberArk, and equivalents)

A Privileged Access Manager (PAM) such as Segura is a natural fit for AppRole credential
lifecycle management: it already owns privileged account inventory, rotation schedules,
and full audit recording (required for TISAX). The integration is **entirely on the PAM
configuration side** — no KMS code changes are required.

##### How it works

The PAM takes on the role that the Kubernetes Operator plays in simpler deployments: it
calls the auth-verifier management API on a schedule (or on demand), vaults the result,
and delivers it to SPIRE.

![Rotating the SPIRE AppRole secret_id with a PAM solution](diagrams/spire_spiffe_secret-id-rotation.svg)

##### What the PAM must store

| Item | Where in PAM | Purpose |
|---|---|---|
| `role_id` | PAM account record for `spire-{name}` | Stable — never changes; used at every login |
| `secret_id` | PAM secret (rotated on schedule) | Delivered to SPIRE env before each restart |
| `secret_id_accessor` | PAM secret, archived with timestamp | Emergency revocation handle — `POST /auth/approle/role/{name}/secret-id-accessor/destroy` |
| auth-verifier admin credential | PAM account (privileged) | Required to call the management API; must be a strong credential, session-recorded |

##### Required API calls (in order)

The PAM needs to make exactly two HTTP calls to the **auth-verifier** (not the KMS):

**Step 1 — Admin login** (once per rotation workflow execution):

```http
POST /login?realm=_
Host: auth-verifier.internal:8443
Authorization: Basic <base64(admin_user:admin_password)>
Content-Type: application/json

{}
```

Response: `Set-Cookie: session=<cookie>` — valid for the duration of the rotation session.

**Step 2 — Generate new `secret_id`** (once per AppRole being rotated):

```http
POST /auth/approle/role/{name}/secret-id
Host: auth-verifier.internal:8443
Cookie: session=<cookie>
Content-Type: application/json

{"ttl": 0, "num_uses": 0}
```

Response:

```json
{
  "data": {
    "secret_id": "b4a3c2d1-...",
    "secret_id_accessor": "f9e8d7c6-..."
  }
}
```

The **accessor** is the only handle available to revoke this specific `secret_id` without
deleting the entire AppRole. Store it in the PAM alongside the `secret_id` it identifies.

##### Delivering the `secret_id` to SPIRE

After vaulting the new credentials, the PAM must update SPIRE's configuration.
The exact mechanism depends on the deployment:

| Deployment | Delivery method |
|---|---|
| Kubernetes | Patch the `Secret` that SPIRE reads via `secretKeyRef`, then `kubectl rollout restart deployment/spire-server` |
| Systemd on VM | Write to the env file that `ExecStart` sources (e.g. `/etc/spire/approle.env`), then `systemctl restart spire-server` |
| Docker Compose | Update the `.env` file, then `docker compose restart spire-server` |

> **Important**: the SPIRE server **must be restarted** after the credential is updated.
> A running SPIRE server holds a live Vault token — it does not re-read `secret_id` from
> disk until the next login, which only happens on restart. The restart is therefore
> **part of the rotation**, not optional cleanup.

##### PAM session recording and TISAX audit

Every rotation workflow execution runs as a PAM-brokered privileged session:

- The admin credential used to call the auth-verifier is vaulted in the PAM — operators
  never see it in plaintext.
- The session is recorded end-to-end: which PAM user triggered the rotation, at what time,
  what responses were received.
- The `secret_id_accessor` provides a correlation handle: if a `secret_id` is later found
  to have been misused, the accessor links the credential back to the rotation session that
  created it.

This satisfies TISAX's non-repudiation requirements for privileged access to identity
infrastructure without requiring any custom audit hook in the KMS or auth-verifier.

---

**Non-PAM environments** (VMs, bare-metal, Kubernetes): use a CI/CD pipeline step that calls
`ckms vault approle generate-secret-id` and injects the result before restarting the workload
identity server process.

#### List and delete roles

```bash
# List all AppRoles
ckms vault approle list-roles

# curl equivalent
curl -s -b "$COOKIE_JAR" --cacert "$AUTH_CA" \
  "$AUTH_URL/auth/approle/role?list=true"

# Delete a role (destroys all its secret_ids and revokes any outstanding tokens)
ckms vault approle delete-role spire-prod

# curl equivalent
curl -s -b "$COOKIE_JAR" --cacert "$AUTH_CA" -X DELETE \
  "$AUTH_URL/auth/approle/role/spire-prod"
```
