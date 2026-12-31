# KMS User Interface

The **KMS User Interface (UI)** is a web-based application served from the **KMS server**, allowing users to perform key management operations easily.

![The Web UI is served by the KMS and signs users in with the configured method](diagrams/ui_overview.svg)

## Accessing the User Interface

Once the **KMS server** is running, open the following URL in your browser:

```plaintext
https://YOUR_KMS_URL/ui
```

Replace `YOUR_KMS_URL` with the actual KMS server address.

If the KMS is running behind a reverse proxy, set [`kms_public_url`](server_configuration_file.md#manual-configuration) in the server configuration to the public-facing URL — this is required for the OIDC redirect flow to work correctly.

The UI bundle is served from the path configured by [`ui_index_html_folder`](server_configuration_file.md#manual-configuration) (defaults to the built-in bundle shipped with the server).

### Sidebar groups and optional modules

The sidebar organizes pages into five groups: **Objects**, **Crypto**, **Integrations**, **Governance**, and **Operations**. Users can show or hide optional modules (such as **SSH**, **MAC**, **Derive Key**, **Attributes**, **Split Keys**, or **Generate Password**) and switch back to the classic per-family menu (**Go back to legacy UI**) from **Preferences** (`⚙`) in the header. Every permitted page remains reachable via **Quick jump** (`Ctrl+K` / `⌘K`).

The Web UI shows **Secrets (KV)** when the KV store is enabled, **HSM Status** and HSM key creation on the CSR form when an HSM is configured, and **Google CSE** when the KMS serves that integration. The **Crypto Officer** page is visible to configured Crypto Officers, including candidates who have not yet activated their role. **Rotation Policy** remains available in the **Locate** detail panel and via **Quick jump** without the auto-rotation scheduler because it also manages keysets for manual rotation.

The UI reads these settings after login. If the endpoint is unavailable, such as with an older KMS, the UI keeps the previous menu behavior. Visibility does not change permissions. KMS instances serving the same UI through a load balancer should use matching feature settings.

## Authentication Configuration

The UI automatically detects the authentication method configured on the KMS server and adapts its login flow accordingly:

- **OIDC Authentication**: The UI presents a **LOGIN** button that redirects to the identity provider. See [Configuring OIDC Authentication](#configuring-oidc-authentication) below.
- **Cosmian Authentication Server Login**: The UI presents a username/password form (with an optional TOTP step) that authenticates directly against a [Cosmian authentication server](#configuring-cosmian-authentication-server-login). See [Configuring Cosmian Authentication Server Login](#configuring-cosmian-authentication-server-login) below.
- **SAML Single Sign-On**: Users sign in at the organisation's SAML identity provider through the Authentication Verifier. See [Configuring SAML Single Sign-On](#configuring-saml-single-sign-on) below.
- **Certificate Authentication**: The UI presents an **ACCESS KMS** button. The browser negotiates the [mTLS](tls.md) handshake and submits the client certificate automatically. If no valid certificate is available, the login page is shown again with an error. See [Configuring Certificate Authentication](#configuring-certificate-authentication-mtls) below.
- **No authentication configured**: No login is required — the UI takes you directly to the key management interface. However, a warning banner is displayed:

    !!! warning
    To remove the warning "Authentication is disabled on this KMS server", configure an [authentication method like explained in the next sections](#authentication-configuration).

---

### Configuring OIDC Authentication

To enable authentication via **OIDC**, configure the KMS UI with details from the selected **OIDC compliant tenant**.

#### 1. Using the Configuration File (`.toml`)

Add the following section to your **KMS configuration file**:

```toml
[ui_config.ui_oidc_auth]
ui_oidc_client_id = "your_client_id"
ui_oidc_client_secret = "your_client_secret"  # (optional)
ui_oidc_issuer_url = "https://your_oidc_issuer_url"
ui_oidc_logout_url = "https://your_oidc_logout_url"
```

If your KMS is accessible behind a proxy, also specify the public KMS URL in the generic section:

```toml
kms_public_url = "your_kms_public_url"
```

You may also need to register the following URIs in your Identity Provider (IdP) application settings:

- Allowed redirect/callback URI: `https://YOUR_KMS_URL/ui/callback`
- Application Login URI: `https://YOUR_KMS_URL/ui/login`
- Logout URI: `https://YOUR_KMS_URL/ui/login`

#### 2. Using Command-Line Arguments

```bash
--ui-oidc-client-id "your_client_id" \
--ui-oidc-client-secret "your_client_secret" \
--ui-oidc-issuer-url "https://your_oidc_issuer_url" \
--ui-oidc-logout-url "https://your_oidc_logout_url"
```

!!! note
    The UI login flow always uses PKCE (`code_challenge_method=S256`). The client secret is optional — see the [PKCE Authentication guide](pkce_authentication.md) for per-provider configuration instructions.

#### OIDC roles and domain for OPA

The UI does not trust ID-token authorization claims by default. To use them for OPA, enable `ui_oidc_trust_authorization_claims` under `[ui_config.ui_oidc_auth]` and configure the provider to include the `roles` array and `as_rid` domain in the signed ID token. The legacy `as_domain` claim is also accepted; a bare `domain` claim is not. Missing claims leave roles or domain empty.

Enable this only when the configured identity provider issues these claims from administrator-controlled assignments: users must not be able to edit their own roles or domain. The UI session expires no later than the ID token or 24 hours, whichever is earlier. Role or domain changes do not immediately revoke an existing session; sign in again to obtain updated claims.

!!! note
    API Token authentication is not supported by the UI.

---

### Configuring Certificate Authentication (mTLS)

When the KMS server is started with mutual TLS and a client CA (`clients_ca_cert_file`), the UI switches to certificate-based login. See [Enabling TLS](tls.md) for server-side configuration.

The browser handles the mTLS handshake transparently: Chrome presents the client certificate during the TLS handshake and the KMS server extracts the **`Subject CN`** of the certificate and uses it as the KMS **username**. For example, a certificate with `CN=alice` identifies the user as `alice` for all access-control decisions.

Users who have no valid client certificate installed will see a "CERT identity verification failed" error on the login page.

#### Step 1 — Obtain your client certificate

The client certificate must be **signed by the CA configured in `clients_ca_cert_file`** on the server. Obtain it from your PKI or administrator. If you are using the KMS setup wizard, it generates a `client.crt` + `client.key` pair automatically.

#### Step 2 — Convert PEM to PKCS#12 (if needed)

Browsers import certificates as **PKCS#12 (`.p12`)** bundles. If you have separate PEM files, convert them:

```bash
openssl pkcs12 -export \
  -certpbe PBE-SHA1-3DES -keypbe PBE-SHA1-3DES -macalg sha1 \
  -in client.crt \
  -inkey client.key \
  -certfile ca.crt \
  -out client.p12 \
  -passout pass:your-password
```

!!! warning "macOS / Chrome compatibility"
    OpenSSL 3.x generates PKCS#12 files with AES-256 ciphers by default. macOS
    Security.framework (which Chrome on macOS uses) **cannot import** that format.
    The `-certpbe PBE-SHA1-3DES -keypbe PBE-SHA1-3DES -macalg sha1` flags select
    the older 3DES format that macOS accepts.

If you already have a `.p12` file generated by the KMS wizard (`client.p12`), skip this step — it is already in the correct format.

#### Step 3 — Install the certificate in the browser

=== "Linux (Chrome)"

    1. Open [`chrome://settings/certificates`](chrome://settings/certificates)
       (or **Settings → Privacy and security → Security → Manage certificates**).
    2. Go to the **Your certificates** tab.
    3. Click **Import**, select `client.p12`, and enter the password when prompted.

=== "macOS (Chrome / Safari)"

    Chrome and Safari on macOS read client certificates from the **system keychain** — do not use Chrome's built-in certificate manager.

    1. Double-click `client.p12` in Finder, or run:
       ```bash
       security import client.p12 -k ~/Library/Keychains/login.keychain-db
       ```
    2. Open **Keychain Access**, find your certificate under **My Certificates**.
    3. Double-click the certificate → expand **Trust** → set **"When using this certificate"** to **Always Trust** (or ensure the signing CA is already trusted).

=== "Windows (Chrome / Edge)"

    Chrome and Edge on Windows read client certificates from the **Windows Certificate Store**.

    1. Double-click `client.p12` → follow the Import Wizard → store in **Personal**.
    2. If the signing CA is not already trusted, also import `ca.crt` into **Trusted Root Certification Authorities** using `certmgr.msc`.

!!! tip
    After installing or changing a client certificate, **fully close and relaunch the browser**. Browsers cache TLS session state and will not renegotiate with the new certificate until all windows are closed.

!!! warning "Certificate CN = KMS username"
    The **Common Name (CN)** of the client certificate becomes the KMS username. Make sure the CN matches the identity you want to use for access control. A wildcard CN (`*`) is explicitly rejected by the server.

---

### Configuring Cosmian Authentication Server Login

When the KMS is deployed alongside a [Cosmian authentication server](https://github.com/Cosmian/authentication) ("AS"), the UI can offer a native username/password (with optional TOTP) login form that authenticates end users directly against it — the same capability as `ckms login cosmian`, exposed in the browser.

![Web UI login against the Cosmian authentication server](diagrams/ui_cosmian-login.svg)

The AS's session token is validated by the KMS server and never forwarded to the browser: only the resulting user identity is kept in the KMS's own session cookie.

#### Using the Configuration File (`.toml`)

```toml
[auth_verifier]
auth_verifier_url = "https://your-auth-server:8443"
auth_verifier_realm = "your_realm"
auth_verifier_accept_invalid_certs = false  # set true only for dev/test self-signed certs
```

Both `auth_verifier_url` and `auth_verifier_realm` must be set for the UI login form to appear — `auth_verifier_url` alone only enables validation of bearer tokens already issued by the AS for direct API access.

The `[auth_verifier]` table is read from the configuration file only: it has no command-line flag and no environment variable.

!!! note
    If the account requires a password change or has an expired password, the UI surfaces the Cosmian authentication server's message directly; the password must be changed through the Cosmian authentication server (or its own admin UI), not through the KMS.

---

### Configuring SAML Single Sign-On

When an Authentication Verifier realm is configured as a SAML 2.0 service provider, Web UI users can sign in at the
organisation's identity provider (Microsoft Entra ID, Okta, ADFS, Keycloak, ...). The KMS does not process SAML
itself: the Authentication Verifier validates the SAML response and issues its `_ea_` session cookie, which the KMS
then accepts as the Web UI credential **for the configured realm only**. Sessions of any other realm of the same
Authentication Verifier are rejected.

![SAML single sign-on of the Web UI through the Authentication Verifier](diagrams/ui_saml-login.svg)

#### Prerequisites

- Authentication Verifier 0.5.0 or later, built with the `saml` feature (Docker image
  `ghcr.io/cosmian/auth-verifier-saml`).
- The Authentication Verifier `/saml/` routes are served from the **KMS public origin**, behind a reverse proxy,
  without changing the `/saml/` path prefix. The `_ea_` cookie is bound to the host the browser contacted, so it
  only reaches the KMS when both are served from the same host.
- `kms_public_url` uses `https://`. The server refuses to start otherwise.
- `auth_verifier_url` uses `https://` and `auth_verifier_saml_realm` is a regular realm: not empty and not the admin
  realm `_`. The server refuses to start otherwise (the session cookie is sent to `auth_verifier_url` on logout, and
  admin-realm sessions must never authenticate to the KMS).
- State-changing API calls authenticated by the session cookie (`POST` to `/kmip`, `/v1/crypto`, `/tokenize`, ...) must
  send `Content-Type: application/json` or `application/octet-stream`; the Web UI does. Other content types are
  rejected, which stops forged cross-origin form posts. List any other UI origin in `cors_allowed_origins`.
- The reverse proxy reaches the Authentication Verifier over HTTPS, so that the `_ea_` cookie carries the `Secure`
  flag.
- In the SAML realm of the Authentication Verifier, `sp_acs_url` is `https://<kms host>/saml/<realm>/acs` and
  `allowed_return_origins` contains `https://<kms host>`.

Example reverse-proxy configuration (nginx):

```nginx
server {
    listen 443 ssl;
    server_name kms.example.com;

    location /saml/ { proxy_pass https://auth-verifier.internal:8443; }
    location /      { proxy_pass https://kms.internal:9998; }
}
```

#### Server configuration

```toml
kms_public_url = "https://kms.example.com"

[auth_verifier]
auth_verifier_url        = "https://auth-verifier.internal:8443"
auth_verifier_saml_realm = "kms-saml"
```

When `auth_verifier_saml_realm` is set, `GET /ui/auth_method` advertises `AUTH_VERIFIER_SAML` and the login page shows
a **Single sign-on (SSO)** button, which starts sign-in at `https://kms.example.com/ui/login_saml`. The KMS redirects to
`/saml/<realm>/login`, the identity provider authenticates the user, and the browser returns to the UI with the `_ea_`
cookie. Logging out of the UI revokes the Authentication Verifier session and expires the cookie.

!!! note
    The KMS user identity is the `sub` claim of the session, mapped by the Authentication Verifier from the SAML
    assertion. Configure the realm's `subject_attribute` (for example `email`) so that it matches the identities
    used in KMS access rights.

!!! note
    Besides its signature, realm and expiry, the KMS checks that the session of every Authentication Verifier token
    (`_ea_` cookie or `Authorization: Bearer`) is still live, with `GET {auth_verifier_url}/whoami`; a live session is
    cached for 30 seconds. A session ended by UI logout is refused at once by the KMS instance that served the logout;
    one revoked on the Authentication Verifier, or idle past the realm's stale age, is refused within 30 seconds. The
    KMS must reach `auth_verifier_url`, through the `[proxy]` settings when they are configured (as for the JWKS
    fetch): when it cannot, Authentication Verifier tokens are refused.

---
