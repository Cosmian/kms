# SPIRE / SPIFFE reference

Configuration keys, CLI commands, HTTP endpoints, security notes, test coverage and troubleshooting for the Vault-compatible SPIRE integration.

<!-- diagrams: none: reference tables; the architecture is drawn on spire_spiffe.md -->

## Configuration reference

Enable the SPIRE-compatible API on the KMS with these flags/environment variables
(`crate/server/src/config/command_line/vault_config.rs`):

| Flag                                         | Environment variable                           | Default        | Description                                                                                                                                                                   |
| -------------------------------------------- | ---------------------------------------------- | -------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `--vault-api-enabled`                        | `KMS_VAULT_API_ENABLED`                        | `false`        | Enables the `/v1/transit/*`, `/v1/<vault_pki_mount>/*`, and `/v1/auth/*` (proxy) scopes.                                                                                      |
| `--vault-auth-verifier-url`                  | `KMS_VAULT_AUTH_VERIFIER_URL`                  | *(none)*       | Base URL of auth-verifier. Used for both `X-Vault-Token` validation (middleware) **and** as the upstream target for the `/v1/auth/*` proxy. Required when the API is enabled. |
| `--vault-auth-verifier-ca-cert`              | `KMS_VAULT_AUTH_VERIFIER_CA_CERT`              | *(none)*       | PEM CA certificate used to verify auth-verifier's TLS certificate (for self-signed/private CAs).                                                                              |
| `--vault-auth-verifier-accept-invalid-certs` | `KMS_VAULT_AUTH_VERIFIER_ACCEPT_INVALID_CERTS` | `false`        | Skip TLS verification when calling auth-verifier. **Test/dev only** — use `--vault-auth-verifier-ca-cert` in production.                                                      |
| `--vault-transit-mount`                      | `KMS_VAULT_TRANSIT_MOUNT`                      | `transit`      | Mount name served at `/v1/<mount>/keys/…`.                                                                                                                                    |
| `--vault-pki-mount`                          | `KMS_VAULT_PKI_MOUNT`                          | `pki`          | Mount name served at `/v1/<mount>/root/sign-intermediate`.                                                                                                                    |
| `--vault-pki-ca-key-label`                   | `KMS_VAULT_PKI_CA_KEY_LABEL`                   | `vault_pki_ca` | KMIP tag of the KMS key used as the PKI engine's signing key. Must already exist in the KMS.                                                                                  |
| `--vault-token-cache-ttl-secs`               | `KMS_VAULT_TOKEN_CACHE_TTL_SECS`               | `30`           | Lifetime of cached `lookup-self` results. Set to `0` to disable caching.                                                                                                      |
| *(TOML only)* `[[vault_pki.mounts]]`          | —                                              | *(none)*       | One entry per PKI mount, each with its own CA key and issuance policy. When present, `vault_pki_mount` and `vault_pki_ca_key_label` are ignored. See [Several PKI mounts](spire_spiffe.md#several-pki-mounts-one-ca-per-environment). |

> **No extra proxy configuration is needed.** The `/v1/auth/*` proxy reuses
> `vault_auth_verifier_url` and the same TLS client built from
> `vault_auth_verifier_ca_cert` (or `vault_auth_verifier_accept_invalid_certs`).
> Set SPIRE's `vault_addr` to the KMS HTTPS address (e.g. `https://kms.example.com:9998`).

## CLI reference

`ckms vault approle` provisions and manages `AppRole` identities in auth-verifier
(`crate/clients/clap/src/actions/vault/approle.rs`):

| Subcommand           | Auth required        | Purpose                                                                   |
| -------------------- | -------------------- | ------------------------------------------------------------------------- |
| `create-role`        | auth-verifier admin¹ | Create or update a role (`token_ttl`, `token_policies`, `secret_id_ttl`). |
| `list-roles`         | auth-verifier admin¹ | List all roles.                                                           |
| `get-role-id`        | auth-verifier admin¹ | Retrieve a role's stable `role_id`.                                       |
| `generate-secret-id` | auth-verifier admin¹ | Generate a new `secret_id` for a role.                                    |
| `destroy-secret-id`  | auth-verifier admin¹ | Invalidate a `secret_id` by its accessor.                                 |
| `delete-role`        | auth-verifier admin¹ | Permanently delete a role.                                                |

¹ "auth-verifier admin" means a **human administrator account** (`Admin` struct) in the
`_` realm of the Cosmian Authentication Server — not an AppRole.
These subcommands authenticate to auth-verifier with
`--admin-user`/`CKMS_VAULT_ADMIN_USER` and `--admin-password`/`CKMS_VAULT_ADMIN_PASSWORD`
(plain username + password, distinct from the `role_id`/`secret_id` machine credentials).
The `--auth-verifier-url`/`CKMS_VAULT_AUTH_URL` flag points directly at auth-verifier,
bypassing the KMS proxy. Add `--accept-invalid-certs` (or `--auth-verifier-ca-cert <pem>`)
when the auth-verifier uses a self-signed/private CA. SPIRE performs the data-plane AppRole
*login* itself against the KMS `vault_addr`, so there is no `login` subcommand here.

## HTTP endpoint reference

**auth-verifier** (`/v1/auth/*`):

| Method   | Path                                             | Purpose                                                             |
| -------- | ------------------------------------------------ | ------------------------------------------------------------------- |
| `POST`   | `/v1/auth/approle/login`                         | Exchange `role_id`+`secret_id` for a Vault token (unauthenticated). |
| `POST`   | `/v1/auth/approle/role/{name}`                   | Create/update a role (admin).                                       |
| `GET`    | `/v1/auth/approle/role/{name}/role-id`           | Read a role's `role_id` (admin).                                    |
| `POST`   | `/v1/auth/approle/role/{name}/secret-id`         | Generate a `secret_id` (admin).                                     |
| `POST`   | `/v1/auth/approle/role/{name}/secret-id/destroy` | Invalidate a `secret_id` (admin).                                   |
| `DELETE` | `/v1/auth/approle/role/{name}`                   | Delete a role (admin).                                              |
| `GET`    | `/v1/auth/approle/role`                          | List roles (admin).                                                 |
| `GET`    | `/v1/auth/token/lookup-self`                     | Validate the caller's own token (used by the KMS middleware).       |
| `POST`   | `/v1/auth/token/renew-self`                      | Renew the caller's own token.                                       |
| `POST`   | `/v1/auth/token/revoke-self`                     | Revoke the caller's own token.                                      |

> `/v1/auth/kubernetes/*` is also available as an alternative login method (Kubernetes
> service-account JWT), for workloads running inside a Kubernetes cluster instead of
> using AppRole credentials.

**Eviden KMS — Transit engine** (mount: `{vault_transit_mount}`, default `transit`):

Each transit key is stored as an asymmetric **key pair** (`PrivateKey` + `PublicKey`) in
the KMS.
Both objects carry the protected tags `_vault_transit` and `_vault_transit:{name}` and the
`vault_transit:{name}` alias.
`sensitive=true` is set at creation time so the private key is permanently non-exportable
at every API surface (Vault HTTP, KMIP, `ckms`).
Signing is always performed server-side.

| Method   | Path                             | KMIP operation                                          | KMS object(s)                                                                              | Tag / identifier                                                                  | Key types                                                                                                    |
| -------- | -------------------------------- | ------------------------------------------------------- | ------------------------------------------------------------------------------------------ | --------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------ |
| `POST`   | `/v1/{mount}/keys/{name}`        | `CreateKeyPair`                                         | `PrivateKey` + `PublicKey` **created**; `sensitive=true`                                   | `_vault_transit`, `_vault_transit:{name}`, `vault_transit:{name}` on both objects | `ecdsa-p256`, `ecdsa-p384`, `rsa-2048`, `rsa-4096` (FIPS + non-FIPS); `ed25519`, `ml-dsa-65` (non-FIPS only) |
| `GET`    | `/v1/{mount}/keys/{name}`        | `Find` → `Get`                                          | `PrivateKey` **read** (by tag) → follows `PublicKeyLink` → `PublicKey` **read** (for PEM)  | `_vault_transit:{name}` (fallback `vault_transit:{name}`)                         | —                                                                                                            |
| `GET`    | `/v1/{mount}/keys`               | `Find` (all `PrivateKey`)                               | All `PrivateKey` objects **read**, filtered by tag prefix                                  | prefix `vault_transit:`                                                           | —                                                                                                            |
| `POST`   | `/v1/{mount}/keys/{name}/config` | *(no-op)*                                               | none                                                                                       | —                                                                                 | —                                                                                                            |
| `DELETE` | `/v1/{mount}/keys/{name}`        | `Revoke` (cascade) + `Destroy` (cascade, `remove=true`) | Every owned `PrivateKey` (+ linked `PublicKey`) and `SymmetricKey` **permanently deleted** | `_vault_transit:{name}` or `vault_transit:{name}`                                 | —                                                                                                            |
| `POST`   | `/v1/{mount}/sign/{name}/{alg}`  | `Sign`                                                  | `PrivateKey` **used** (never exported); signature prefixed `vault:v1:`                     | `_vault_transit:{name}` (fallback `vault_transit:{name}`)                         | —                                                                                                            |

`{alg}` (`hash_alg`) is `sha2-256`, `sha2-384` or `sha2-512` (aliases `sha-256`, `sha-384`, `sha-512`); any other
value returns `400 Bad Request`. `GET` and `POST /v1/{mount}/keys/{name}` report the real key type, read from the
public key: a P-521 or RSA-3072 key tagged as a transit key through KMIP is reported as `ecdsa-p521` or `rsa-3072`,
and a key with no Vault type (another curve or RSA size) returns `400 Bad Request`.

**Eviden KMS — PKI engine** (mount: `{vault_pki_mount}`, default `pki`):

The PKI CA key is a server-level resource owned by the server admin (`default_username`).
All three steps of the sign-intermediate flow execute as the server admin, regardless of
which AppRole token the caller presents — the token is validated for authentication only.

| Method         | Path                                 | KMIP operation(s)                                                                                           | KMS object(s)                                                                                                                                                                                                                         | Tag / identifier                                                                                                                               |
| -------------- | ------------------------------------ | ----------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------- |
| `POST` / `PUT` | `/v1/{mount}/root/sign-intermediate` | ① `Find` (CA `PrivateKey`) → ② `Certify` (creates signed `Certificate`) → ③ `Find`+`Get` (CA `Certificate`) | ① CA `PrivateKey` **read** as server admin; ② signed `Certificate` **created** in KMS (returned in response); ③ CA `Certificate` **read** via link chain: CA `PrivateKey → PublicKeyLink → PublicKey → CertificateLink → Certificate` | CA key tag: `vault_pki_ca_key_label` config (default `vault_pki_ca`); signed cert: auto-assigned UID; CA cert: resolved by KMIP link traversal |

> **Provisioning prerequisite**: the CA `PrivateKey` and its linked CA `Certificate` must
> be created **before** SPIRE starts.
> Use `ckms certificates certify --generate-key-pair --tag vault_pki_ca ...` (see the
> [PKI CA key provisioning](spire_spiffe_setup.md#0-pki-ca-key-provisioning-prerequisite) section).
> The endpoint returns HTTP 500 if the CA key is absent.

## Security notes

### Cross-AppRole isolation

**Auth-verifier alone is sufficient to enforce per-AppRole object isolation in the KMS.**
No additional access-control configuration is required.

The guarantee holds because:

1. Auth-verifier maps `role_id` → AppRole `name` and embeds it as `entity_id` in the issued token.
2. The KMS `spire_token_middleware` reads `entity_id` from the `lookup-self` response and
   sets `AuthenticatedUser { username: entity_id }`.
3. Every `Find`, `Get`, `Sign`, `Revoke`, and `Destroy` call in the transit handler passes
   this `username` to the KMS database, which enforces:

   ```sql
   WHERE (objects.owner = :username OR read_access.userid = :username)
   ```

A token for `"spire-server-b"` therefore returns an empty result set for any object owned
by `"spire-server-a"` — not a 403, but a 404 (object not found).
This is enforced at the database layer and cannot be circumvented by manipulating HTTP headers.

> **⚠ Do not set `KMS_FORCE_DEFAULT_USERNAME=true`** (or `--force-default-username`) on a
> KMS instance used with this integration.
> That option replaces every authenticated identity — including AppRole tokens — with the
> server's `default_username`, collapsing all AppRoles into a single shared owner and
> eliminating all cross-tenant isolation.
> Its default is `false`; the SPIRE integration requires it stays that way.

### Other security notes

- `exportable` is always forced to `false` server-side, regardless of what a client
  requests — transit private keys can never leave the KMS.
- `ml-dsa-65` and `ed25519` transit key types require the KMS `non-fips` feature; they
  are unavailable in FIPS builds. `ecdsa-p256`, `ecdsa-p384`, `rsa-2048`, and `rsa-4096`
  are available in both FIPS and non-FIPS builds.
- The 30-second token validation cache means a revoked token can still be accepted for
  up to `vault_token_cache_ttl_secs` seconds. Lower this value (or set it to `0`) if your
  threat model requires faster revocation propagation.
- Prefer `--vault-auth-verifier-ca-cert` over `--vault-auth-verifier-accept-invalid-certs`
  in any non-throwaway environment — the latter disables TLS certificate verification
  entirely for calls to auth-verifier.
- The KMS's `/v1/transit/*` and `/v1/pki/*` scopes depend on auth-verifier being
  reachable: a cache-miss during an auth-verifier outage will cause new requests to those
  scopes to fail until connectivity is restored. When `vault_api_enabled = true`, this
  dependency extends to **all** scopes that accept `X-Vault-Token` (KMIP, `/v1/crypto`,
  MS-DKE, tokenize): any request carrying an `X-Vault-Token` header that is not in the
  cache will also fail during an auth-verifier outage. Clients that present an `X-Vault-Token`
  but fall back to native auth on failure should not — the optional middleware rejects
  invalid/unresolvable tokens with `403` rather than falling through, to prevent a
  compromised token from being retried with a different identity.
- **Single authentication — `X-Vault-Token` accepted on all scopes**: when
  `vault_api_enabled = true`, a client that authenticates via AppRole does not need
  a separate native KMS credential (TLS client cert, JWT/OIDC, API token) to access
  KMIP or other endpoints. A valid `X-Vault-Token` is sufficient for any KMS scope.
  Native auth methods continue to work unchanged for clients that do not send
  `X-Vault-Token`. If a request carries an `X-Vault-Token` that cannot be validated
  (cache miss and auth-verifier unreachable or rejects the token), the request is
  rejected with `403` — it does **not** fall through to native auth.
- Transit `creation_time` has whole-second precision (KMIP `InitialDate` is POSIX
  seconds), unlike Vault's nanosecond timestamps. In a fast rotation-retry loop where two
  keys for the same logical SPIRE key id are created within the same wall-clock second,
  SPIRE's newest-key tiebreak may be non-deterministic. Operators should avoid sub-second
  rotation cycles until this is resolved.

### Incident response

This section answers the two most critical security questions for operators:
**what happens when a SPIRE server is compromised**, and **how to bound
the damage while waiting for a revoked certificate to expire**.

#### Background: what a compromised SPIRE server can do

A SPIRE server holds:

1. **AppRole credentials** (`role_id` + `secret_id`) — used to authenticate to the KMS
   and request a fresh intermediate CA certificate.
2. **A live `X-Vault-Token`** — valid for `vault_token_ttl_secs` seconds (default: 1 hour).
3. **The ability to issue SVIDs** to any workload whose SPIRE registration entry it controls.

An attacker who controls the SPIRE server process can therefore:

- Request new intermediate CA certificates (until the AppRole is revoked).
- Issue SVIDs to any registered workload identity — allowing impersonation.
- Perform transit operations (sign, encrypt) under the `spire-server` AppRole — but **only on objects it owns**.
  It cannot touch transit keys of other tenants' AppRoles (e.g. `spire-server-b`).

It **cannot**:

- Extract or export the KMS CA private key (KMIP `Sensitive` attribute blocks all export).
- Access objects owned by other AppRoles — the KMS database enforces strict per-owner isolation.
- Forge a token for a different AppRole — the auth-verifier issues tokens, not the SPIRE server.

---

#### Step-by-step: responding to a compromised SPIRE server

##### Step 1 — Cut access immediately (revoke the `secret_id`)

The `secret_id_accessor` is the revocation handle you saved when you created the AppRole.
Revoking it means the SPIRE server cannot log in again once its current token expires.

```bash
# ckms
ckms vault approle destroy-secret-id spire-prod \
  --accessor <accessor-uuid>

# curl
curl -s -b "$COOKIE_JAR" --cacert "$AUTH_CA" \
  -X POST -H "Content-Type: application/json" \
  -d '{"secret_id_accessor":"<accessor-uuid>"}' \
  "$AUTH_URL/auth/approle/role/spire-prod/secret-id-accessor/destroy"
```

> **If you did not save the accessor**, delete and re-create the entire AppRole.
> This is more disruptive but equally effective.

```bash
ckms vault approle delete-role spire-prod
ckms vault approle create-role spire-prod   # then re-provision SPIRE
```

##### Step 2 — Wait for the live token to expire (or force-revoke it)

Revoking the `secret_id` stops *future* logins. The token the attacker already holds
remains valid for up to `vault_token_ttl_secs` seconds (default 1 h, configurable).

If you know the token value, revoke it immediately:

```bash
# The compromised SPIRE server's token
curl -s -H "X-Vault-Token: hvs.ATTACKER_TOKEN" \
  -X POST https://<kms>:9998/v1/auth/token/revoke-self
```

If you do not know the token, lower `vault_token_cache_ttl_secs` to `0` in `kms.toml`
and restart the KMS. This forces a live lookup on every request — any token already
invalidated by the auth-verifier will be rejected immediately instead of being served
from cache.

##### Step 3 — Rotate the intermediate CA key

Even if the attacker never extracted the CA private key (they cannot — the KMS blocks
export), SPIRE may have signed intermediate certificates under that key. Rotating the
key label invalidates all trust chains that reference the old intermediate.

```bash
# 1. Create a new CA key pair with a new label
ckms certificates certify \
  --generate-key-pair --algorithm nist-p384 \
  --tag vault_pki_ca_new \
  --subject-name "CN=Cosmian KMS Root CA v2,O=Cosmian,C=FR" \
  --days 3650

# 2. Update kms.toml: vault_pki_ca_key_label = "vault_pki_ca_new"
# 3. Restart the KMS
```

After the restart, the old label (`vault_pki_ca`) is orphaned in the KMS database but
no longer reachable via the PKI endpoint.

##### Step 4 — Re-provision the legitimate SPIRE server

```bash
# Generate a new secret_id for the legitimate SPIRE server
ckms vault approle generate-secret-id spire-prod

# Update SPIRE server config with the new secret_id and the new CA label, then restart
```

##### Step 5 — Re-attest all SPIRE agents

SPIRE agents that were attested to the compromised SPIRE server must be re-attested to
the new server. The fastest path is to:

1. Restart the SPIRE server with a fresh join token.
2. Clear each agent's data directory (`/var/lib/spire/agent` or wherever `data_dir` points).
3. Restart each agent — it will re-attest and fetch a fresh SVID.

---

#### Certificate revocation and blast-radius control

SVIDs are short-lived X.509 certificates issued by the SPIRE agent to workloads.
A workload that already holds an SVID from a compromised SPIRE server will
**continue to present that SVID successfully until it expires** — even after you
have revoked the SPIRE server's AppRole and rotated the CA key.

The blast radius is therefore bounded by the **SVID TTL**, not by the revocation event.

| SVID TTL (`svid_ttl` in SPIRE agent config) | Maximum post-revocation exposure |
|----|---|
| 1 hour (SPIRE default) | Up to 1 hour |
| 24 hours | Up to 24 hours |
| 1 hour with SPIFFE federation rotation | Until trust bundle propagates (minutes) |

**Operational recommendation: keep SVIDs short-lived.**

Set `svid_ttl` in your SPIRE agent configuration to the shortest value your workloads
can tolerate. One hour is a reasonable default for most services. For high-security
workloads, 5–15 minutes is achievable with modern SPIRE versions without meaningful
overhead.

```hcl
# spire-agent.conf
agent {
  svid_ttl = "1h"   # ← keep this short; it is your blast-radius ceiling
  ...
}
```

**Why rotating the CA key (Step 3) does help, eventually:**

When the KMS CA key label changes, the *new* intermediate CA certificate issued by
the re-provisioned SPIRE server has a different issuer chain. Validators that refresh
their trust bundle from SPIRE (which they do on every SVID renewal) will eventually
only trust the new chain. Old SVIDs signed under the old intermediate will stop being
accepted once:

- The validator re-fetches its trust bundle from SPIRE (happens on SVID renewal), **and**
- The old SVID's TTL expires (the validator may cache the old bundle for one renewal cycle).

---

#### Summary: the three knobs that control blast radius

| Knob | Where to set it | Effect |
|---|---|---|
| `svid_ttl` | SPIRE agent `agent.conf` | Caps how long a stolen SVID remains valid |
| `vault_token_ttl_secs` | KMS `kms.toml` | Caps how long a stolen AppRole token lets the attacker sign new intermediates |
| `vault_token_cache_ttl_secs` | KMS `kms.toml` | Caps revocation propagation delay (set to `0` during an incident for immediate effect) |

All three are configurable without code changes. Keep them as short as your workloads
and network latency allow.

## Adversarial test coverage

The integration harness (`mise run test:spire --variant non-fips`) does not stop at the
happy path. After the multi-tenant end-to-end flow (two independent SPIRE servers, four
Mistral workloads) and a SPIRE-server log gate, it runs a suite of **adversarial /
negative-path** tests that attack the auth, PKI, and transit surfaces. Each maps to a
numbered scenario; all are asserted **live** against a running KMS + auth-verifier stack.

| #   | Attack / edge case                                                                                         | Expected behaviour                                                                        | Where it runs                     |
| --- | ---------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------- | --------------------------------- |
| 1   | `secret_id` created with `num_uses=1`, 10 concurrent logins                                                | Exactly **one** login succeeds (`BEGIN IMMEDIATE` + `rows_affected` guard)                | `test_negative_scenarios.sh`      |
| 2   | auth-verifier killed, then a proxied `/v1/auth/*` call                                                     | KMS returns **502 Bad Gateway**; recovers after restart                                   | `.mise/tasks/test/spire/_default` (inline) |
| 3   | Token self-revoked, then replayed                                                                          | Rejected (**403**); the `vault_token_cache_ttl_secs` window is the theoretical worst case | `test_negative_scenarios.sh`      |
| 4   | `sign-intermediate` with empty/missing `uri_sans`, malformed CSR, or no token                              | **4xx** (SPIFFE URI SAN mandatory; auth required)                                         | `test_negative_scenarios.sh`      |
| 5   | Transit key requested with `exportable:true`; unwrapped export of a sensitive key                          | `exportable` forced **false**; unwrapped export **DENIED** (`ResultReason=Sensitive`)     | `test_negative_scenarios.sh`      |
| 6   | Unsupported transit key type (FIPS algorithm rejection is a documented SKIP here)                          | Unknown type → **4xx** (no 5xx / panic)                                                   | `.mise/tasks/test/spire/_default` (inline) |
| 7   | Kubernetes login with unknown role, `alg:none` forged JWT, or missing fields                               | **4xx** — never a 5xx                                                                     | `test_negative_scenarios.sh`      |
| 8   | AppRole login fuzzing: empty / non-JSON / wrong types / deeply nested / 1 MB body / wrong method           | **4xx** (413 for oversize); auth path healthy afterwards                                  | `test_negative_scenarios.sh`      |
| 9   | Proxy path traversal `/v1/auth/../admins`, `%2e%2e`, nested `..`; unauthenticated admin CRUD via the proxy | Dot-segments → **400**; unauth admin CRUD → **401**                                       | `test_negative_scenarios.sh`      |
| 10  | KMS started with a non-existent `vault_pki_ca_key_label`                                                   | `sign-intermediate` fails fast with **500** naming the missing label (no hang/panic)      | `.mise/tasks/test/spire/_default` (inline) |
| 11  | Cross-tenant: one tenant's token used to get / sign / delete / list another tenant's transit key           | **404** on every cross-tenant access; key stays isolated and intact                       | `test_negative_scenarios.sh`      |
| 12  | Two-step delete, then recreate a key with the same name                                                    | Delete → `GET` **404**; recreate → **200** and usable (no orphaned KMIP object)           | `test_negative_scenarios.sh`      |

> **Cross-tenant isolation (scenario 11)** is the strongest guarantee here: because the KMS
> object owner is the AppRole *name* (see [AppRole credentials](spire_spiffe_setup.md#approle-credentials--what-role_id-and-secret_id-mean)),
> two SPIRE servers with distinct AppRoles cannot see or touch each other's transit keys.
> The PKI **root CA is intentionally shared** — it is loaded as the server admin so that any
> authenticated tenant can chain to the same root, by design.

## Troubleshooting

| Symptom                                                        | Cause                                                          | Fix                                                                                                                                      |
| -------------------------------------------------------------- | -------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------- |
| SPIRE startup fails with "key not found"                       | AppRole credentials/PKI CA key not provisioned yet             | Run the provisioning step (`provision.sh` or equivalent `ckms vault approle` calls) before starting SPIRE.                               |
| KMS returns `502 Bad Gateway` on `/v1/auth/*` calls            | auth-verifier not reachable by KMS                             | Confirm auth-verifier is up and `vault_auth_verifier_url` is correctly set in the KMS config.                                            |
| Workload can't obtain an SVID                                  | SPIRE workload registration entry missing or selector mismatch | List registered entries on the SPIRE server and verify the workload's selector matches its registration.                                 |
| `403 permission denied` calling `/v1/transit/*` or `/v1/pki/*` | Invalid, expired, or unrecognized `X-Vault-Token`              | Re-run AppRole login to obtain a fresh token; confirm `vault_auth_verifier_url` on the KMS points to the correct auth-verifier instance. |
| `403 permission denied` calling `/v1/auth/approle/login`       | Invalid `role_id` or `secret_id`                               | Verify the AppRole was provisioned via the auth-verifier admin API; re-run `provision.sh` if credentials were lost.                      |

## See also

- [Eviden KMS installation](../installation/installation_getting_started.md) — install and run the KMS (Docker, Linux packages, macOS, Windows).
- **auth-verifier installation** — `authentication/server/documentation/docs/installation.md` — deploy the Cosmian Authentication Server that backs the KMS `/v1/auth/*` proxy.
- `test_data/spire/setup/kms_setup.sh` — Bash script that runs all provisioning steps in one shot (`ROLE_NAME=my-spire bash test_data/spire/setup/kms_setup.sh`).
- `crate/server/documentation/openapi.yaml` — OpenAPI schema for the `/v1/transit/*` and `/v1/<pki_mount>/*` paths.
- `ckms vault approle --help` — full CLI reference for AppRole provisioning.
