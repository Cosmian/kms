# TOML configuration file

The KMS server can be configured using a TOML file. When a configuration file is provided,
the [command line arguments](./server_cli.md) are ignored (except `--help` / `--version`).

![The KMS loads one TOML file, created by the wizard or by hand](diagrams/server_configuration_file_overview.svg)

## Interactive configuration wizard

The fastest way to create a valid configuration file is the built-in interactive wizard:

```bash
cosmian_kms configure
```

![Interactive wizard: questions, optional PKI, kms.toml written](diagrams/server_configuration_file_wizard.svg)

The wizard guides you step-by-step through all configuration sections:

| Step  | Section                | What it covers                                                                                                                                                                    |
| ----- | ---------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 1/10  | **Deployment profile** | [High-availability decision tree](../installation/high_availability_mode.md#choosing-a-profile) (profiles 1 to 6); limits the database choice, writes `region_role` for profile 6 |
| 2/10  | **Database**           | Type (SQLite / PostgreSQL / MySQL / Redis-Findex), URL, paths, cache settings                                                                                                     |
| 3/10  | **HTTP server**        | Listening port and hostname                                                                                                                                                       |
| 4/10  | **TLS / Certificates** | Enable TLS; optionally generates a self-signed PKI (CA → server + client certs)                                                                                                   |
| 5/10  | **KMIP socket server** | Enable the binary KMIP socket listener (port 5696)                                                                                                                                |
| 6/10  | **Authentication**     | API token, JWT/OIDC providers, mTLS client certificates                                                                                                                           |
| 7/10  | **HSM**                | Model, admin user, slot numbers and passwords                                                                                                                                     |
| 8/10  | **Logging**            | Log level, OTLP endpoint, syslog, rolling logs                                                                                                                                    |
| 9/10  | **Proxy**              | Outbound proxy for JWKS fetch (URL, auth, exclusions)                                                                                                                             |
| 10/10 | **Advanced**           | Workspace paths, KEK, MS DKE, KMIP policy, Google CSE, Azure EKM, AWS XKS, Web UI                                                                                                 |

At the end the wizard writes the resulting TOML file to the default system path
(`/etc/cosmian/kms.toml` on Linux/macOS, `C:\Program Files\Cosmian KMS Server\kms.toml` on Windows, so run the wizard from an elevated shell)
and prints the command to start the server:

```bash
Start the server with:
  cosmian_kms -c /etc/cosmian/kms.toml
```

### Self-signed PKI generation

When TLS is enabled and you choose to generate certificates, the wizard creates a
complete PKI under the chosen output directory (default `/etc/cosmian/`):

| File         | Description                                                           |
| ------------ | --------------------------------------------------------------------- |
| `ca.crt`     | Self-signed CA certificate (RSA-4096, valid 10 years by default)      |
| `server.crt` | Server leaf certificate signed by the CA (RSA-2048)                   |
| `server.key` | Server private key (PKCS#8 PEM)                                       |
| `client.crt` | Client leaf certificate signed by the CA — distribute to mTLS clients |
| `client.key` | Client private key (PKCS#8 PEM)                                       |

Distribute `client.crt` and `client.key` to any client that must authenticate
with mutual TLS. You can verify the chain at any time with:

```bash
openssl verify -CAfile /etc/cosmian/ca.crt /etc/cosmian/server.crt
openssl verify -CAfile /etc/cosmian/ca.crt /etc/cosmian/client.crt
```

---

## Manual configuration

Configuration file loading precedence:

1. Command line flag `-c/--config <FILE>` (highest precedence). If the file does not exist, the server exits with an error.
2. Environment variable `COSMIAN_KMS_CONF` (must point to an existing file).
3. Default system path: `/etc/cosmian/kms.toml` (Linux/macOS). On Windows: `kms.toml` in the directory of `cosmian_kms.exe` if it exists (this is where the installer puts it), else `kms.toml` in the install directory `%ProgramFiles%\Cosmian KMS Server` (`C:\Program Files\Cosmian KMS Server`).
4. If none of the above files is found, the server falls back to parsing the [command line arguments](./server_cli.md) and environment variables.

> **Important:** If a configuration file is found via the default system path (rule 3) **and** extra
> command-line arguments are also provided, the server exits with an error. This prevents silently
> ignoring arguments the user intended to take effect. To use a different configuration, point
> explicitly to it with `-c/--config <FILE>`.
> Examples:

```bash
# Explicit configuration file
./cosmian-kms -c ./test_configs/server/auth/jwt.toml

# Using an environment variable
export COSMIAN_KMS_CONF=./test_configs/server/auth/jwt.toml
./cosmian-kms
```

The file should be a TOML file with the following structure:

```toml
# The default username to use when no authentication method is provided
default_username = "admin"

# Role of this node's region in a multi-region active-active deployment:
# `leader` (default) or `follower`. Exactly one region of the deployment is the leader;
# a single-region deployment keeps `leader`.
# Only the leader generates CRLs and activates or revokes Crypto Officer ceremonies.
# A follower requires `PostgreSQL` with logical multi-master replication
# or a `MySQL` Galera cluster.
region_role = "leader"

# Identifier of this node's region in a multi-region active-active deployment (letters,
# digits, `.`, `_` and `-`, at most 64 characters). When set on a `leader` region, the
# leader writes a claim to the replicated `parameters` table and refuses to start while
# another region holds a claim younger than `region_leader_claim_ttl_minutes`: this
# detects a second leader. Unset disables the check.
# region_id = "<region id>"

# How long, in minutes, the leader claim of another region blocks the start of a leader
# in this region. The running leader refreshes its claim, so after a leader is lost the
# claim expires this long after its last refresh. Only used when `region_id` is set.
region_leader_claim_ttl_minutes = 5

# When an authentication method is provided, perform the authentication
# but always use the default username instead of the one provided by the authentication method
force_default_username = false

# This setting enables the Microsoft Double Key Encryption service feature of this server.
#
# It should contain the external URL of this server as configured in Azure App Registrations
# as the DKE Service (<https://learn.microsoft.com/en-us/purview/double-key-encryption-setup#register-your-key-store>)
#
# The URL should be something like <https://cse.my_domain.com/ms_dke>
# ms_dke_service_url = "<ms dke service url>"

# The exposed URL of the KMS - this is required if Google CSE configuration is activated.
# If this server is running on the domain `cse.my_domain.com` with this public URL,
# The configured URL from Google admin  should be something like <https://cse.my_domain.com/google_cse>
# The URL is also used during the authentication flow initiated from the KMS UI.
# kms_public_url = "kms-public-url"

# Print the server configuration information and exit
info = false

# The HSM model.
# `Thales Luna SA`, `Trustway Proteccio`, `Trustway Crypt2pay`, `Utimaco General Purpose HSM`,
# `Smartcard HSM`, `AWS CloudHSM`, `Azure Cloud HSM`, `GCP Cloud HSM`, `SoftHSM2`, `Kryoptic`,
# and `Idemia SPHERE`
# are natively supported.
# Other HSMs are supported too; specify `other` and check the documentation
# hsm_model    = "softhsm2"           # luna | softhsm2 | utimaco | proteccio | crypt2pay | smartcardhsm | aws_cloudhsm | azure_cloud_hsm | gcp_cloud_hsm | kryoptic | idemia_sphere | other
# List of KMS usernames that are granted HSM admin privileges.
# HSM admins can create, destroy, and potentially export objects on the HSM.
# Use "*" as the only entry to grant all authenticated users admin access.
# Repeat the option or use a comma-separated list to specify multiple admins:
#   `--hsm-admin alice@example.com --hsm-admin bob@example.com`
#   or set `KMS_HSM_ADMIN=alice@example.com,bob@example.com`
# hsm_admin    = ["admin"]            # KMS users with admin rights on this HSM
# HSM slot number. The slots used must be listed.
# Repeat this option to specify multiple slots
# while specifying a password for each slot (or an empty string for no password)
# e.g.
# ```sh
#   --hsm-slot 1 --hsm-password password1 \
#   --hsm-slot 2 --hsm-password password2
# ```
# hsm_slot     = [0]                  # PKCS#11 slot indices
# Password for the user logging in to the HSM Slot specified with `--hsm_slot`
# Provide an empty string for no password
# see `--hsm_slot` for more information.
# Set `KMS_HSM_PASSWORD` to avoid the password appearing in `ps` output.
# hsm_password = ["changeme"]         # Login passwords (same order as hsm_slot)
#
# ── New multi-instance format ─────────────────────────────────────────────────
# Uses the new UID convention: hsm::<model>::<slot_id>::<key_id>
# To connect HSMs, declare one [[hsm_instances]] section per device.
# `Thales Luna SA`, `Trustway Proteccio`, `Trustway Crypt2pay`, `Utimaco General Purpose HSM`,
# `Smartcard HSM`, `SoftHSM2`, and `Kryoptic` are natively supported.
# Other HSMs are supported too; specify `other` and check the documentation.
#
# The first entry gets the routing prefix "hsm::<model>", the second
# "hsm::<model>_1", etc. Object UIDs take the form "<prefix>::<slot>::<key-id>".
#
## [[hsm_instances]]
## hsm_model    = "softhsm2"           # luna | softhsm2 | utimaco | proteccio | crypt2pay | smartcardhsm | aws_cloudhsm | azure_cloud_hsm | gcp_cloud_hsm | kryoptic | idemia_sphere | other
## hsm_admin    = ["tech@example.com"] # KMS users with admin rights on this HSM
## hsm_slot     = [0]                  # PKCS#11 slot indices (use softhsm2-util --show-slots to list them)
## hsm_password = ["changeme"]         # Login passwords (same order as hsm_slot)
#
## [[hsm_instances]]
## hsm_model    = "utimaco"
## hsm_admin    = ["tech@example.com"]
## hsm_slot     = [0, 1]
## hsm_password = ["slot0pass", "slot1pass"]

# Force all newly created and imported keys to be wrapped by the key specified in this field.
# This is most useful to ensure that an HSM key wraps all keys in the KMS database.
# Note: This setting is ignored when a key is imported in JSON TTLV format and is already wrapped.
# key_encryption_key = "kek ID"

# Algorithm used to wrap keys at rest with `key_encryption_key`:
# `aes-gcm`, `aes-key-wrap` (NIST SP 800-38F KW, RFC 3394), `aes-key-wrap-padding`
# (NIST SP 800-38F KWP, RFC 5649) or `rsa-oaep` (SHA-256). The AES modes need an AES key
# encryption key, `rsa-oaep` an RSA one. Unset: AES-GCM for an HSM AES key, RSA-OAEP
# (SHA-256) for an HSM RSA key, AES-KWP for a software AES key, `CKM_RSA_AES_KEY_WRAP` (as
# `rsa-oaep`) for a software RSA key. Startup probing covers HSM AES keys and `ecdh-aes-key-wrap`.
# `rsa-aes-key-wrap` (`CKM_RSA_AES_KEY_WRAP`: RSA-OAEP SHA-256 of an ephemeral AES-256 key,
# then AES-KWP) needs an RSA key; with an HSM RSA key, the HSM receives only the ephemeral
# key, never the wrapped key material.
# `ecdh-aes-key-wrap` needs an HSM EC P-384 key (`CKA_DERIVE`): each object is AES-KWP wrapped
# under a key derived by ECDH between an ephemeral server key and the KEK; the HSM
# re-derives it at unwrap and returns it only AES-KW wrapped under a second ECDH key, so
# neither the key material nor the wrapping key crosses the KMS-HSM channel in clear.
# key_encryption_key_wrapping_algorithm = "aes-key-wrap-padding"

# UID of the key encryption key that `key_encryption_key` replaces. At startup, every
# object it still wraps is re-wrapped once under `key_encryption_key`, bound to its row,
# and stays readable as before until then. Unset: the previous key encryption key is read
# from the database (`kek_row_bound`) when it names another key. Startup fails while an
# object cannot be re-wrapped.
# previous_key_encryption_key = "hsm::0::old_kek"

# UID of the KMS key (a certificate, an RSA or NIST EC private or public key, or an AES
# key) of which the HSM holds a copy, that receives the HSM symmetric keys before they are
# used in the KMS: for a certificate or a key, the HSM copy is the public key, its `CKA_ID`
# or `CKA_LABEL` being the UID of the public key in the KMS; for an AES key, the HSM copy is
# an AES key whose `CKA_ID` or `CKA_LABEL` is this UID. When set, Encrypt and Decrypt with a
# sensitive HSM AES key run in the KMS: at a miss of the unwrapped objects cache the HSM
# wraps the key under that copy (`C_WrapKey`: RSA-OAEP SHA-256, `CKM_ECDH_AES_KEY_WRAP`, or
# AES key wrap RFC 3394), the KMS unwraps it and caches it in memory only. A key the HSM
# refuses to wrap because it is not extractable is still used inside the HSM.
# Rotations (`ReKey`, `ReKeyKeyPair`, `ReCertify`, auto-rotation) are followed through
# `ReplacementObjectLink`: the newest generation is used, and the previous one while a slot
# has no copy of the newest yet. The setting keeps the UID it was given.
#   `--hsm-transport-key tk_cert`
#   or set `KMS_HSM_TRANSPORT_KEY=tk_cert`
# hsm_transport_key = "tk_cert"

# Specifies which KMIP object types should be automatically unwrapped when retrieved.
# Repeat this option to specify multiple object types
# e.g.
# ```sh
#   --default-unwrap-type SecretData \
#   --default-unwrap-type SymmetricKey
# ```
# default_unwrap_type = ["SecretData", "SymmetricKey"]

# **Deprecated** — use `--crypto-officer-users` (under `[roles]`) instead.
#
# List of users who have the right to create and import objects and grant
# the `Create` access right to other users. Kept for backward compatibility;
# if set and `[roles] crypto_officer_users` is not configured, these users
# are promoted to the `CryptoOfficer` role automatically on startup.
# privileged_users = ["<user_id_1>", "<user_id_2>"]

# Interval in seconds between background refreshes of the `kms.objects.total`
# and `kms.keys.active.count` metrics. Each refresh runs a full COUNT over the
# objects table, which is expensive on very large databases.
# Set to 0 to disable both the startup seed and the periodic refresh.
# Default: 30.
# metrics_count_interval_secs = 30

# Interval in seconds between background checks for objects about to expire.
# Each check logs one WARN line per object (any type with a Deactivation Date,
# and certificates by their X.509 notAfter) expiring within `expiry_alert_horizon_days`.
# The first check runs at startup. Set to 0 to disable; otherwise at least 60.
# Default: 86400 (daily).
# expiry_alert_check_interval_secs = 86400

# Look-ahead window, in days, of the expiry alert check. At most 36500. Default: 30.
# expiry_alert_horizon_days = 30

# Check the database configuration documentation pages for more information
[db]
# The main database of the KMS server that holds default cryptographic objects and permissions.
# - postgresql: `PostgreSQL`. The database URL must be provided
# - mysql: `MySql` or `MariaDB`. The database URL must be provided
# - sqlite: `SQLite`. The data will be stored at the `sqlite_path` directory
#   A key must be supplied on every call
# - redis-findex [non-FIPS]: a Redis database with encrypted data and indexes thanks to Findex.
#   The Redis URL must be provided, as well as the redis-master-password and the redis-findex-label
database_type = "sqlite"
# The URL of the database for `Postgres`, `MySQL`, or `Findex-Redis`
# database_url = "<database-url>"
# The directory path of the `SQLite`
# sqlite_path = "<sqlite-path>"
# redis-findex: a master password used to encrypt the Redis data and indexes
# redis_master_password = "<redis master password>"

# Clear the database on start.
# WARNING: This will delete ALL the data in the database
clear_database = false

# When a wrapped object is fetched from the database,
# it is unwrapped and stored in the unwrapped cache.
# This option specifies the maximum age in minutes of the unwrapped objects in the cache
# after its last use.
# The default is 15 minutes.
# About 2/3 of the objects will be evicted after this time; the other 1/3 will be evicted
# after a maximum of 150% of the time.
unwrapped_cache_max_age = 15 # minutes

# TLS configuration of the Socket server and HTTP server
[tls]
# The server's X.509 certificate in PEM format.
# Provide a PEM containing the server leaf certificate,
# optionally followed by intermediate certificates (full chain). When provided along with
# `--tls-key-file`, the servers will start in TLS mode.
# Do not use in combination with `--tls-p12-file`.
# tls_cert_file = "path/to/server.crt"
# The server's private key in PEM format (PKCS#8 or traditional format).
# Must correspond to the certificate in `--tls-cert-file`.
# Do not use in combination with `--tls-p12-file`.
# tls_key_file = "path/to/server.key"
# Optional certificate chain in PEM format (intermediate CAs).
# If not provided, the chain may be appended to `--tls-cert-file` instead.
# Do not use in combination with `--tls-p12-file`.
# tls_chain_file = "path/to/chain.pem"

# The KMS server optional PKCS#12 Certificates and Key file as an alternative
# to providing the key, certificate and chain in PEM format.
# When provided, the Socket and HTTP server will start in TLS Mode.
# tls_p12_file = "[tls p12 file]"
# The password to open the PKCS#12 Certificates and Key file
# tls_p12_password = "[tls p12 password]"

# The server's optional X. 509 certificate in PEM format validates the client certificate presented for authentication.
# If provided, clients must present a certificate signed by this authority for authentication.
# Mandatory to start the socket server.
# clients_ca_cert_file = "[authority cert file]"

# Directory of PEM certificate revocation lists (CRLs) used to reject revoked client
# certificates presented for mTLS authentication.
# The directory must be in OpenSSL hashed-directory format (run `openssl rehash <dir>`):
# one `<issuer-subject-hash>.r0` (then `.r1`, ...) file per issuing CA.
# When set, the CRL of the CA that issued each client certificate must be present and
# not expired, otherwise the client is rejected (fail-closed). A renewed CRL must be added
# under the next suffix (`.r1`, `.r2`, ...) and is then picked up without restarting the
# server; an overwritten `.rN` file is not reloaded until restart.
# Requires `--clients-ca-cert-file`.
# clients_crl_dir = "/etc/cosmian/client-crls"

# The socket server listens to KMIP binary requests on the IANA-registered 4696 port.
# The socket server will only start if the TLS configuration is provided **and** client certificate authentication
# is enabled.
[socket_server]
# Start the KMIP socket server? If this is set to true, the TLS config must be provided, featuring a server PKCS#12 file and a client certificate authority certificate file
# socket_server_start = false

# The KMS socket server port
# socket_server_port = 5696

# The KMS socket server hostname
# socket_server_hostname = "0.0.0.0"

# The HTTP server listens to KMIP requests on the /kmip and /kmip/2_1 endpoints.
# It also serves the web UI on the /ui endpoint.
# If the TLS configuration is provided, the server will start in HTTPS mode.
[http]
# The KMS HTTP server port
port = 9998
# The KMS HTTP server hostname
hostname = "0.0.0.0"

# Allow starting without any authentication method on a non-loopback address. Development only.
# insecure_allow_unauthenticated = false

# An optional API token to use for authentication on the HTTP server.
# api_token_id = "<secret-api-token>"

# Maximum number of requests per second per IP address allowed by the rate limiter.
# When set, the server enforces this limit to mitigate `DoS` and brute-force attacks.
# Requests exceeding the limit receive HTTP 429 Too Many Requests.
# Leave unset (default) to disable rate limiting.
# rate_limit_per_second = 100

# Number of actix-web HTTP worker threads.
# Defaults to the number of logical CPUs. On I/O-heavy workloads (e.g. `PostgreSQL` backend)
# setting this to `2 * <number of CPU cores>` improves throughput by keeping more Tokio
# threads busy while others are waiting on network I/O.
# Can also be set via the `TOKIO_WORKER_THREADS` environment variable (Tokio runtime),
# but this flag controls only the actix-web application workers.
# http_workers = 8

# Comma-separated list of origins allowed to make cross-origin requests to the KMIP API.
# Required for any Web UI deployment: the browser Fetch API sends an `Origin` header on
# every POST request — even when the page is served by the KMS itself — and actix-cors
# rejects it unless the exact origin appears in this list.
# The value must match byte-for-byte what the user types in the browser address bar
# (scheme + hostname + port). The server bind address (`0.0.0.0`) and the server IP
# are not equivalent to a DNS hostname. The Docker image pre-populates loopback
# addresses; add any custom hostname explicitly. Example: `http://kms.example.com:9998`.
# cors_allowed_origins = ["http://localhost:9998", "http://127.0.0.1:9998"]

# If using a forward proxy for outbound JWKS requests,
# set the proxy parameters here.
[proxy]
# The proxy URL:
#   - e.g., `https://secure.example` for an HTTP proxy
#   - e.g., `socks5://192.168.1.1:9000` for a SOCKS proxy
# proxy_url = "https://proxy.example.com:8080"

# Set the Proxy-Authorization header username using Basic auth.
# proxy_basic_auth_username = "[proxy username]"

# Set the Proxy-Authorization header password using Basic auth.
# proxy_basic_auth_password = "[proxy password]"

# Set the Proxy-Authorization header to a specified value.
# proxy_custom_auth_header = "my_custom_auth_token"

# The No Proxy exclusion list to this Proxy
# proxy_exclusion_list = ["domain1", "domain2"]

# Check the Authenticating Users documentation pages for more information.
[idp_auth]
# JWT authentication provider configuration.
#
# The expected argument is --jwt-auth-provider="`PROVIDER_CONFIG_1`" --jwt-auth-provider="`PROVIDER_CONFIG_2`" ...
# where each `PROVIDER_CONFIG_N` defines one identity provider configuration.
#
# Each provider configuration `PROVIDER_CONFIG_N` should be in the format: "`JWT_ISSUER_URI,JWKS_URI,JWT_AUDIENCE_1,JWT_AUDIENCE_2,...`"
# where:
# - `JWT_ISSUER_URI`: The issuer URI of the JWT token (required)
# - `JWKS_URI`: The JWKS (JSON Web Key Set) URI (optional, defaults to <JWT_ISSUER_URI>/.well-known/jwks.json)
# - `JWT_AUDIENCE_1..N`: One or more audience values for the JWT token (optional)
#
# Examples:
# --jwt-auth-provider="https://accounts.google.com,https://www.googleapis.com/oauth2/v3/certs, kacls-migration, another-audience"
# --jwt-auth-provider="https://login.microsoftonline.com/612da4de-35c0-42de-ba56-174b69062c96/v2.0,https://login.microsoftonline.com/612da4de-35c0-42de-ba56-174b69062c96/discovery/v2.0/keys"
# --jwt-auth-provider="https://<your-tenant>.<region>.auth0.com/""
# This argument can be repeated to configure multiple identity providers.
# jwt_auth_provider = [
#   "https://accounts.google.com,https://www.googleapis.com/oauth2/v3/certs,my-audience,another_client_id",
#   "https://auth0.example.com,,my-app",
#   "https://keycloak.example.com/auth/realms/myrealm,,"
# ]

# Accept SPIFFE JWT-SVIDs from the configured `--jwt-auth-provider` issuers.
#
# A SPIFFE JWT-SVID carries no `email` claim, only a `sub` claim shaped as `spiffe://<trust-domain>/<workload-path>`. When this flag is enabled, a JWT that validates successfully (signature, issuer, audience, expiry) against a configured issuer but has no `email` claim is authenticated using its `sub` claim **only if** `sub` starts with `spiffe://`; every other JWT still requires `email` as before.
#
# The flag is global: it applies to every `--jwt-auth-provider`. Every provider MUST specify an audience (`issuer,jwks_uri,audience`), and the SVID MUST carry a matching `aud` claim; otherwise the server refuses to start, since an SVID minted for another service could be replayed against the KMS.
#
# Disabled by default: enabling it only makes sense when the configured issuer(s) are a SPIFFE-aware JWKS source (e.g. a SPIRE OIDC Discovery Provider).
# jwt_svid_auth = false

# Issuers trusted to assign OPA roles and object domains.
#
# The `roles` and `as_rid` claims of a bearer JWT become the caller's OPA roles and
# object domain only when the token was validated by a `--jwt-auth-provider` whose
# issuer URI (first field of its configuration) is listed here. Tokens from any other
# issuer still authenticate, but with no roles and no domain.
#
# Not set by default: a generic identity provider often lets users or tenant admins
# set arbitrary claims, which would let them grant themselves roles. Each value must
# equal the issuer URI of a configured `--jwt-auth-provider`, otherwise the server
# refuses to start.
#
# Example: --jwt-trust-authorization-claims="https://auth.example.com"
#
# This argument can be repeated or given as a comma-separated list.
# jwt_trust_authorization_claims = ["https://keycloak.example.com/auth/realms/myrealm"]

# Accept JWTs with no `email` claim from the configured `--jwt-auth-provider` issuers, identified by their `sub` claim (e.g. Kubernetes projected service account tokens, whose `sub` is `system:serviceaccount:<namespace>:<name>`).
#
# A token that validates successfully (signature, issuer, audience, expiry) and has no `email` claim is authenticated as its `sub`, suffixed `#<issuer>` for every provider but the first one. A verified `email` still takes priority, and SPIFFE subjects keep the JWT-SVID path when `--jwt-svid-auth` is also set. The token MUST carry a non-empty `aud` claim and a non-blank `sub`.
#
# The flag is global: it applies to every `--jwt-auth-provider`, so enable it only when every provider's `sub` values can be trusted as KMS user ids. Every provider MUST specify an audience (`issuer,jwks_uri,audience`), since a token minted for another service could otherwise be replayed against the KMS, and a distinct issuer, since subjects are only unique per issuer; otherwise the server refuses to start.
# jwt_subject_auth = false

[workspace]
# The root folder where the KMS will store its data A relative path is taken relative to the user's HOME directory
# root_data_path = "./cosmian-kms"

# The folder to store temporary data (non-persistent data readable by no one but the current instance during the current execution) Defaults to `/tmp`; on Windows to `tmp` under `root_data_path`
# tmp_path = "/tmp"

# Check the logging documentation pages for more information
[logging]
# An alternative to setting the `RUST_LOG` environment variable.
# Setting this variable will override the `RUST_LOG` environment variable
rust_log = "info,cosmian_kms=info"

# The OTLP collector URL for gRPC
# (for instance, <http://localhost:4317>)
# If not set, the telemetry system will not be initialized.
# https:// is not supported by this build: use a local or sidecar collector.
# Plaintext http:// connections require --otlp-allow-insecure.
# otlp = "http://localhost:4317"

# Do not log to stdout
quiet = false

# Log to syslog (ignored on Windows, but accepted so that the shared `kms.toml` template loads)
log_to_syslog = false

# The directory for daily rolling logs: <rolling_log_name>.YYYY-MM-DD.
# File logging is enabled by default. An empty value (`--rolling-log-dir ""`) disables it.
# The server disables file logging with a warning when the directory is not writable.
# Defaults:
#   Linux: /var/log/cosmian
#   Windows: %LOCALAPPDATA%\Cosmian KMS Server
#   macOS: ~/Library/Logs/
#
# WARNING: Windows environment variables (e.g. %LOCALAPPDATA%) are NOT
# expanded in this option. Use the fully-resolved path.
# rolling_log_dir = "/var/log/cosmian"
# The name of the rolling log file: <rolling_log_name>.YYYY-MM-DD.
# Defaults to `kms` if not set.
# rolling_log_name = "kms"
# The number of daily rolling log files to keep; older ones are deleted at start-up and
# then hourly. Defaults to 30. `0` keeps every file (the disk usage is then unbounded).
# rolling_log_max_files = 30

# Enable metering in addition to tracing when telemetry is enabled
# enable_metering = false

# The name of the environment (development, test, production, etc.)
# This will be added to the telemetry data if telemetry is enabled
# environment = "development"

# Enable ANSI colors in the logs to stdout
ansi_colors = false

# Generic configuration to edit the path to static UI application files
# To use the Web UI, ensure the `kms_public_url` is set to the correct public URL above.
[ui_config]
# The UI distribution folder
# ui_index_html_folder = "/usr/local/cosmian/ui/dist"

# A secret salt used to derive the session cookie encryption key.
# It must be random: at least 32 bytes encoded as hex or base64
# (generate one with `openssl rand -hex 32`); passphrases are rejected at startup.
# This MUST be identical across all KMS instances behind the same load balancer.
# This should only be provided when `ui_index_html_folder` is explicitly defined.
# ui_session_salt = "<openssl rand -hex 32>"

# Configuration for the handling of authentication with OIDC from the KMS UI.
# This is used to authenticate users when they access the KMS UI.
# The same Identity Provider must **also** be configured in the [idp_auth] section above.
[ui_config.ui_oidc_auth]
# The client ID of the configured OIDC tenant for UI Auth
# ui_oidc_client_id = "<client id>"
# The client secret of the configured OIDC tenant for UI Auth
# ui_oidc_client_secret = "<client secret>" (optional)
# The issuer URI of the configured OIDC tenant for UI Auth
# ui_oidc_issuer_url = "<issuer-url>"
# The logout URI of the configured OIDC tenant for UI Auth
# ui_oidc_logout_url = "<logout-url>"
# Trust administrator-controlled roles and realm claims in this issuer's ID tokens
# ui_oidc_trust_authorization_claims = false

[google_cse_config]
# This setting turns on endpoints handling Google CSE feature
google_cse_enable = false

# This setting turns off the validation of the tokens used by this server's Google Workspace CSE feature
# google_cse_disable_tokens_validation = false

# This setting contains the list of KACLS server URLs that can access this server for Google CSE migration, through the privilegedunwrap endpoint (used to fetch exposed jwks on server start)
# google_cse_incoming_url_whitelist = ["[kacls_url_1]", "[kacls_url_2]"]

# PEM PKCS8 RSA private key used to ensure consistency of certificate handling and privileged unwrap operations across server restarts and multiple server instances. If not provided, a random key will be generated at server startup
# google_cse_migration_key = "<google_cse_existing_migration_key>"

# Emails (`IdP` `email`/`google_email` claim) allowed to call privilegedwrap, privilegedunwrap and privilegedprivatekeydecrypt. Empty: only whitelisted KACLS migration tokens are accepted on privilegedunwrap
# google_cse_privileged_users = ["[admin_email_1]", "[admin_email_2]"]

[azure_ekm_config]
# This setting turns on/off the endpoints handling Azure EKM features
azure_ekm_enable = false

[aws_xks_config]
# This setting turns on endpoints handling the AWS XKS feature
aws_xks_enable = false

[kmip]
# Name tags and enumerations in `POST /kmip` JSON responses with the KMIP Profiles 2.1
# §5.5.1.1 normalized names (e.g. `PKCS_12FriendlyName`, `PKCS1V1_5`, `SHA_256`) and send
# extension values (0x80000000-0x8FFFFFFF) as hex (e.g. `0x80000001`).
# On by default since 5.32. Set it to `false` for Rust clients up to 5.31 (e.g. the PKCS#11
# provider) that post JSON to `/kmip` and cannot decode these names.
# `/kmip/2_1` and binary TTLV responses are not affected.
json_spec_names = true
# UID of the CA certificate that signs a PKCS#10 request sent to Certify without issuer link.
# The requester needs the `certify` right on it and on its private key. Unset (default):
# such requests are refused.
# certify_default_ca_uid = "default-ca"

[kmip.allowlists]

[notifications.smtp]
# The KMS HTTP server port
port = 0

[jwks_endpoint]
# Enable the `GET /.well-known/jwks.json` endpoint.
#
# When set, the server publicly exposes all active public keys whose
# `CryptographicUsageMask` includes `Verify` as a RFC 7517 JSON Web Key Set.
# The endpoint is **unauthenticated** — no credentials are required to fetch it,
# and no authentication middleware is applied. Defaults to `false`.
jwks_endpoint_enabled = false
# Maximum number of public keys returned in a single JWKS response.
#
# When the server holds more eligible keys than this limit, the response is
# truncated and an `X-JWKS-Truncated: true` header is added to signal consumers.
# Increase this value if your deployment performs frequent key rotation and all
# overlapping verification keys must be simultaneously discoverable.
jwks_endpoint_max_keys = 50
# Automatically tag key pairs created via the REST crypto API for JWKS inclusion.
#
# When `true` (the default), every key pair created via `POST /v1/crypto/keys`
# receives the `"jwks"` tag and immediately appears in
# `GET /.well-known/jwks.json`.
#
# Set to `false` to disable this behaviour globally.  Operators must then
# manually tag each public key via `POST /v1/crypto/keys/{kid}/tags` before
# it is published in the JWKS document.
#
# This setting has no effect on keys created directly through the KMIP protocol.
jwks_endpoint_auto_tag = true

[auth_verifier]
# Accept invalid or self-signed TLS certificates when fetching the JWKS.
#
# **Development and testing only.** Never set this in production.
auth_verifier_accept_invalid_certs = false


[vault]
# Enable the Vault-compatible `/v1/transit/` and `/v1/<vault_pki_mount>/` scopes.
#
# Defaults to `false`. Set to `true` to enable the Vault-compatible API. Requires `vault_auth_verifier_url` to be set.
vault_api_enabled = false
# Skip TLS certificate verification when calling the auth-verifier.
#
# **Security warning**: only set this to `true` in test or development environments. In production, use `vault_auth_verifier_ca_cert` to provide the correct CA certificate. Defaults to `false`.
vault_auth_verifier_accept_invalid_certs = false
# Vault transit mount name used by the `/v1/<mount>/keys/…` routes.
#
# Transit keys are served at `/v1/<vault_transit_mount>/keys/<name>`.
# Defaults to `"transit"`.
vault_transit_mount = ""
# Vault PKI mount name used by the `/v1/<mount>/root/sign-intermediate` route.
#
# Defaults to `"pki"`.
vault_pki_mount = ""
# KMIP label of the KMS key used as the intermediate CA signing key for the PKI engine.
#
# The key must already exist in the KMS (create with `ckms ec keys create --tag <label>`).
# Defaults to `"vault_pki_ca"`.
vault_pki_ca_key_label = ""
# Lifetime of vault token validation cache entries in seconds.
#
# Successful `lookup-self` responses from the auth-verifier are cached
# for this duration to reduce round-trips on every transit/PKI request.
# Set to `0` to disable caching. Defaults to `30`.
vault_token_cache_ttl_secs = 0

# Several PKI mounts, each with its own CA key and issuance policy (TOML only). When present,
# `vault_pki_mount` and `vault_pki_ca_key_label` are ignored. Each mount is served at
# `/v1/<name>/root/sign-intermediate`; any other `/v1/<name>/` is a 404. Grant `certify` on the
# CA private key of a mount to the identities allowed to use it.
# [[vault_pki.mounts]]
# name = "eu-prod"
# ca_key_label = "ca-eu-prod"
# allowed_trust_domains = ["eu.example.org"]
# uri_san_patterns = ["spiffe://eu\\.example\\.org/.*"]
# max_ttl_days = 30
# allowed_algorithms = ["prime256v1", "secp384r1"]
# name_constraints = true

[kv]
# Enable the Vault KV v2-compatible `/<kv_mount>/` scope.
#
# Defaults to `false`.
kv_enabled = false
# KV mount name used by the `/<kv_mount>/data/*` and `/<kv_mount>/metadata/*` routes.
#
# Mirrors `vault_transit_mount`/`vault_pki_mount`. Defaults to `"kv"`.
kv_mount = ""
# Interval, in seconds, between KV TTL-expiry sweeps (destroys secret versions whose `options.ttl` has elapsed). `0` disables the sweep. Defaults to `30`
kv_ttl_check_interval_secs = 30

[roles]
# Require a split-key ceremony to activate the Crypto Officer role.
#
# When `true`, users listed in `crypto_officer_users` are candidates only —
# the role is inactive until a KMIP `JoinSplitKey` with all shares tagged
# `x-cosmian-crypto-officer-ceremony` completes
# (NIST SP 800-57 Part 2 Rev 1 §4.6 split knowledge, XOR n-of-n).
crypto_officer_require_ceremony = false

# Users with the Crypto Officer role (ISO/IEC 19790 "Crypto Officer" / PKCS#11 `CKU_SO`).
#
# May manage key lifecycle (create, import, certify, rekey, activate, revoke, destroy)
# and access raw key material (get, export — "key output" per ISO/IEC 19790 §7.4.3).
# When active, gains ownership bypass on all Managed Objects.
# When set, only listed users (plus those explicitly granted the `Create` right) can
# create and import objects.
# crypto_officer_users = ["alice@example.com", "bob@example.com"]

# Hex-encoded 32-byte secret for ceremony record encryption.
#
# Required when any role has `require_ceremony = true`.
# All ceremony activation records are AES-256-GCM encrypted with keys
# derived from this secret, preventing forgery via direct database writes
# and protecting participant identities at rest.
#
# Generate with: `openssl rand -hex 32`
# ceremony_secret = ""

# UID of a KMS symmetric key to use as the ceremony record sealing key.
#
# When set, the key material is read once at startup from the KMS object store (a direct
# database read that bypasses KMIP authorization) and used in place of `ceremony_secret`.
# The key must exist and be an AES-256 symmetric key (32 bytes of key material): the
# server refuses to start otherwise. It protects the ceremony records at rest, so keep
# access to this object restricted to the administrators of the server.
#
# **Bootstrap constraint**: the ceremony sealing key must be created before
# enabling `crypto_officer_require_ceremony = true`. Create it while the server
# is in config-only CO mode (no ceremony required), then enable ceremony mode:
#
# ```bash
# # 1. Start server with require_ceremony = false
# # 2. Create the sealing key:
# ckms sym keys create --number-of-bits 256 ceremony-seal-2026
# # 3. Set ceremony_key_id = "ceremony-seal-2026" in kms.toml
# # 4. Enable require_ceremony = true and restart
# ```
#
# If both `ceremony_secret` and `ceremony_key_id` are set, `ceremony_key_id` takes precedence.
#
# The key is loaded once at startup (the log line
# `ceremony sealing key loaded from object store` confirms it): restart the server after
# changing the referenced key or the setting.
# ceremony_key_id = ""

# UID of a KMS symmetric key to use for AES-KW (RFC 5649) wrapping of split-key shares.
#
# When set, `CreateSplitKey` encrypts each share's raw bytes with this key (AES-128/192/256-KWP)
# before storing in the database.  `JoinSplitKey` automatically detects the
# `x-cosmian-share-wrapping-key` vendor attribute on each share and unwraps the bytes before
# XOR reconstruction.
#
# The wrapping key must already exist in the KMS object store and must be an AES symmetric key.
# When the KMS is HSM-backed, this key can be HSM-resident, providing hardware boundary
# protection equivalent to purpose-built HSM split-key solutions.
#
# Generate a suitable key before enabling ceremony mode:
# ```bash
# ckms sym keys create --number-of-bits 256 ceremony-wrap-2026
# ```
#
# Rotate by creating a new key, updating this value, and re-running the ceremony
# (existing wrapped shares require the original key; re-ceremony is mandatory on rotation).
# ceremony_wrapping_key_id = "ceremony-wrap-key"

[crl]
# Default CRL validity period in days for CA certificates managed by this server.
#
# When a CRL is generated without an explicit validity override (e.g., via
# `GET /certificates/{id}/crl?validity_days=N`), this value is used.
#
# This value is in whole days (minimum 1 day / 24 h); enterprise PKIs commonly
# use 7–28 days. Avoid the practical minimum of 1 day unless
# `crl_refresh_overlap_hours` is also lowered below 24: a 1-day CRL satisfies
# the default 24-hour refresh-overlap condition immediately after creation,
# causing the hourly scheduler to continuously re-sign it.
#
# Valid range: 1–365 when set via the CLI flag.
# Default: 7.
#
# This range is enforced by clap's argument parser only; it is not
# currently re-validated when the value comes from a TOML config file, so
# a value outside 1–365 in `kms.toml` is silently accepted.
crl_default_validity_days = 7
# How often (in hours) the background CRL refresh scheduler wakes up to
# check whether any stored CRL needs to be regenerated.
#
# Set to 0 to disable the background scheduler entirely.
# When disabled, CRLs are only refreshed on certificate revocation events.
#
# The scheduler is only spawned when `kms_public_url` is ALSO configured
# (the CDP endpoint must be active); with `kms_public_url` unset, this
# setting has no effect and CRLs are only refreshed on revocation events,
# which can allow an expired CRL to be served in the meantime.
#
# Default: 1 (wake up hourly).
crl_refresh_check_hours = 1
# CRL overlap window in hours.
#
# The background scheduler regenerates a CRL when its `nextUpdate` timestamp
# is within this many hours of the current time.  This prevents relying parties
# from seeing an expired CRL during the window between expiry and the next
# revocation-triggered regeneration.
#
# Analogy: EJBCA "CRL Overlap Time" (default 10 % of validity); AWS PCA uses
# a 1-day overlap by default.
#
# Default: 24 (regenerate 24 hours before expiry).
crl_refresh_overlap_hours = 24

# How often (in minutes) the background CRL scheduler checks, between two
# `crl_refresh_check_hours` runs, that every stored CRL lists exactly the
# certificates revoked in the database, and regenerates one that does not.
#
# This bounds how long a CRL can miss a revocation that reached this node by
# replication: a revocation served by a follower region, or a CRL published by a
# leader that restarted before its database caught up. Each check reads the
# revoked certificates of every issuer that has a stored CRL.
#
# When non-zero, the scheduler also skips its run at startup: its first run
# comes one check period later, so that a node does not regenerate CRLs from a
# database that has not caught up with replication yet. A value above
# `crl_refresh_check_hours` is capped at it.
#
# 0 disables both: the scheduler then runs at startup and every
# `crl_refresh_check_hours` only.
# Has no effect when the scheduler itself is disabled (see
# `crl_refresh_check_hours`) or on a `follower` region.
#
# Valid range: 0–1440 when set via the CLI flag.
# Default when unset: 5 when `region_id` is set or on a `follower` region (ready if
# it is promoted), 0 otherwise, so a single-region server keeps its startup run and
# hourly schedule. The check runs on the leader only: a multi-region leader without
# `region_id` gets 0 and must set the value explicitly.
# crl_revocation_check_minutes = 5


[ocsp]
# Enable the OCSP responder endpoint at `GET /ocsp/{encoded_request}` and `POST /ocsp/`.
#
# When `false` (default) all `/ocsp/` routes return 404.
ocsp_enabled = false
# OCSP response validity period in seconds (`thisUpdate` → `nextUpdate`).
#
# Determines how long a signed response may be cached by relying parties and
# CDN/proxy intermediaries per RFC 5019 §5.  Shorter values increase freshness;
# longer values reduce load on the KMS (and HSM) signing key.
#
# Default: 86400 (24 hours).
ocsp_cache_ttl_secs = 86400
# Nonce handling policy for OCSP responses (RFC 9654 §2.1).
#
# - `optional` (default): echo the nonce if present, proceed without one if absent.
# - `required`: reject requests that carry no nonce (returns `malformedRequest`).
# - `ignore`: never include a nonce in responses (suitable for pre-produced/cached responses).
#
# Per RFC 9654 §2.1, the responder MUST accept nonces of 16–128 octets and echo
# them verbatim.  Nonces shorter than 16 octets are silently ignored.
ocsp_nonce_policy = "optional"
# Include the signing certificate in OCSP `BasicResponse`s.
#
# Only the signer certificate itself is embedded — not its issuing chain.
# Set to `true` (default) when `ocsp_responder_cert_uid` is configured so that
# clients can verify the delegated responder's own certificate without an
# additional fetch; delegated responders whose signer chain includes
# intermediates the client does not already trust must distribute those
# intermediates out of band. Safe to set `false` when the CA signs responses
# directly.
#
# This is a bare CLI switch: passing `--ocsp-include-cert-chain` only ever
# sets it to `true` (already the default). To set it to `false`, use the
# `ocsp_include_cert_chain = false` key in the TOML config file instead.
ocsp_include_cert_chain = true
# Archive-cutoff extension value in seconds (RFC 6960 §4.4.4).
#
# When non-zero, the `id-pkix-ocsp-archive-cutoff` extension is added to each
# `BasicResponse` with value = now − `ocsp_archive_cutoff_secs`. This tells clients
# how far back the responder maintains revocation records.
#
# Set to 0 (default) to disable the extension.
# Typical values: 365 days = 31536000.
ocsp_archive_cutoff_secs = 0

[est]
# Enable the EST endpoints under `/.well-known/est/`.
#
# When `false` (default) all `/.well-known/est/` routes return 404.
est_enabled = false
# UID of the CA certificate object in the KMS that signs EST-enrolled certificates.
#
# The CA private key must be linked to this certificate. Must be set when
# `est_enabled = true`. Certificates are issued as the reserved `[enrollment-service]`
# identity: the CA owner must grant it `certify` on this certificate and on its private
# key (plus `create` when `crypto_officer_users` is set). Issued certificates are owned by
# the CA owner.
# est_ca_uid = "..."
# Require TLS client-certificate authentication for `/simpleenroll` (RFC 7030 §3.3.2).
#
# When `true` (default) initial enrollment is only accepted over mutual TLS.
# When `false`, HTTP Basic authentication (RFC 7030 §3.2.3) with
# `est_bootstrap_username` / `est_bootstrap_password` is accepted as a fallback for
# devices that have no certificate yet. `/simplereenroll` always requires a client
# certificate (RFC 7030 §4.2.2).
est_require_client_cert = true
# Username accepted for HTTP Basic bootstrap authentication on `/simpleenroll`.
# est_bootstrap_username = "..."
# Password accepted for HTTP Basic bootstrap authentication on `/simpleenroll`.
#
# At least 8 characters. Prefer the `KMS_EST_BOOTSTRAP_PASSWORD` environment variable (or
# the configuration file) to the command line, where it is visible in the process list.
# est_bootstrap_password = "..."
# Name of the `[templates.<name>]` section whose issuance policy (key type and size,
# EKU, Subject/SAN patterns, validity) is enforced on EST enrollments.
#
# Required when `est_enabled = true`. The template must set `subject_cn_regex` (or
# `allow_any_identity = true`): the enrollment secret authenticates a class of devices,
# not the name a device asks for.
# est_template = "iot_device"

[scep]
# Enable the SCEP endpoint at `/scep`.
#
# When `false` (default) the `/scep` route returns 404.
scep_enabled = false
# UID of the CA certificate object in the KMS that signs SCEP-enrolled certificates.
#
# SCEP encrypts requests to the CA public key, so this MUST be an RSA CA whose private
# key is linked to the certificate. Must be set when `scep_enabled = true`.
# Certificates are issued as the reserved `[enrollment-service]` identity: the CA owner
# must grant it `certify` on this certificate and on its private key (plus `create` when
# `crypto_officer_users` is set). Issued certificates are owned by the CA owner.
# scep_ca_uid = "..."
# Shared secret a device must put in the PKCS#10 `challengePassword` attribute for an
# initial enrollment (`PKCSReq`). Must be set when `scep_enabled = true`.
#
# At least 8 characters. Prefer the `KMS_SCEP_CHALLENGE_PASSWORD` environment variable (or
# the configuration file) to the command line, where it is visible in the process list.
# scep_challenge_password = "..."
# Accept `RenewalReq` messages signed with a still-valid certificate issued by the SCEP
# CA without requiring the challenge password (RFC 8894 §2.3, §2.4).
#
# When `false` (default), renewal requests are rejected with `badRequest` and a device
# must re-enroll with the challenge password. Set to `true` only if every certificate
# issued by the SCEP CA may be renewed by whoever holds its private key.
scep_allow_renewal_without_challenge = false
# Name of the `[templates.<name>]` section whose issuance policy (key type and size,
# EKU, Subject/SAN patterns, validity) is enforced on SCEP enrollments.
#
# Required when `scep_enabled = true`. The template must set `subject_cn_regex` (or
# `allow_any_identity = true`): the enrollment secret authenticates a class of devices,
# not the name a device asks for.
# scep_template = "iot_device"

[tsp]
# Enable the Timestamping Authority endpoint at `POST /tsp`.
#
# When `false` (default) the `/tsp` route returns 404.
tsp_enabled = false
# UID of the TSA certificate in the KMS, or of its private key (an RSA or elliptic-curve
# key held by the KMS, not in an HSM). Must be set when `tsp_enabled = true`.
#
# The certificate must have an extended key usage whose only purpose is `timeStamping`,
# marked critical (RFC 3161 §2.3), for example one issued with
# `extendedKeyUsage = critical, timeStamping`, and be linked to the private key. The
# `sign` right on the private key is required of every caller; grant it to the users of
# the TSA. The certificate must not be a CA certificate: `cA`, `keyCertSign` and
# `cRLSign` are refused.
# tsp_signing_key_uid = "..."
# TSA policy OID, in dotted form, put in every token (RFC 3161 §2.4.2).
#
# A request that names another policy is refused. Use an OID of an arc you own.
# Must be set when `tsp_enabled = true`.
# tsp_policy_oid = "1.3.6.1.4.1.99999.1"
# `accuracy.seconds` put in every token: how far the TSA clock may differ from UTC
# (RFC 3161 §2.4.2). `0` leaves the field out.
tsp_accuracy_seconds = 1
# Put the subject of the TSA certificate in the token (`TSTInfo.tsa`, RFC 3161 §2.4.2).
tsp_include_tsa_name = true

[cmc]
# Enable the CMC endpoint at `POST /cmc`.
#
# When `false` (default) the `/cmc` route returns 404.
cmc_enabled = false
# UID of the CA certificate object in the KMS that signs the certificates issued through
# CMC and the CMC responses. Its private key must be linked to the certificate and held by
# the KMS (not a non-extractable HSM key). Must be set when `cmc_enabled = true`.
# cmc_ca_uid = "..."
# Name of the `[templates.<name>]` section whose issuance policy (key type and size,
# EKU, Subject/SAN patterns, validity) is enforced on every CMC certification request.
#
# Required when `cmc_enabled = true`. A PKCS#10 request may only ask for the extensions
# the template allows (no CA certificate), and every issued certificate carries the
# enrolled-certificate policy: it is never accepted as a KMS user.
# cmc_template = "..."

# Certificate templates for EST / SCEP / CMC enrollment. Regular expressions are anchored.
# [templates.iot_device]
# name = "iot_device"
# min_rsa_key_bits = 2048
# allowed_ec_curves = ["prime256v1"]
# allowed_ekus = ["clientAuth"]
# max_validity_days = 365
# default_validity_days = 90
# subject_cn_regex = "[a-z0-9-]+\\.iot\\.example\\.com"
# SANs are default-deny: a CSR carrying a SAN type without a pattern below is refused, and
# iPAddress and other SANs (no pattern), and URI SANs without `san_uri_regex` /
# `san_uri_trust_domains`, need `allow_any_identity = true` and none of `san_dns_regex`,
# `san_email_regex`, `san_upn_regex`. The URI keys, when set, are enforced on their own.
# san_uri_regex = "spiffe://example\\.com/.*"
# san_uri_trust_domains = ["example.com"]
# Accepted key algorithms (empty: RSA and `allowed_ec_curves`; `ed25519` only when listed).
# allowed_algorithms = ["rsa", "prime256v1"]
# Let a CA bound through `[issuer_profiles]` sign CA certificates (CA:TRUE, keyCertSign).
# allow_ca = false
# san_dns_regex = "[a-z0-9-]+\\.iot\\.example\\.com"
# san_email_regex = ".*@example\\.com"
# san_upn_regex = ".*@example\\.com"
# A template must set `subject_cn_regex`, or opt in to any subject name explicitly (this also
# accepts the `serialNumber`, `UID` and `emailAddress` subject attributes, and any SAN when no
# `san_*_regex` is set).
# allow_any_identity = false

# Issuance profiles bound to issuers. The key is a tag of a CA private key or certificate and the
# value the name of a `[templates.<name>]` section: every `Certify` / `ReCertify` (and
# auto-rotation) signed by that issuer is then refused when the CSR, the requested extensions or
# the validity violate the template (EKUs, CA:TRUE, keyCertSign, SAN / subject patterns, key type,
# maximum validity); a request without validity gets `default_validity_days`. An issuer
# without a tag is unconstrained. The tag must not also be the `ca_key_label` of a Vault PKI mount:
# a mount carries its own profile.
# [issuer_profiles]
# web-ca = "iot_device"

[audit]
enabled = false
channel_capacity = 0
trusted_proxy_cidrs = []
failure_mode = "continue"
# Refuse any operation whose audit record cannot be durably stored (requires `enabled = true`).
fail_closed = false
# Queued writer messages at which `/health` reports the audit pipeline as down
# (0 = `channel_capacity`).
max_backlog = 0

[audit.file]

[opa]
# OPA sidecar base URL (`http://` or `https://`). Requires `--opa-mode exclusive` or `--opa-mode enforcing`: a URL combined with the default `disabled` mode is refused at startup. The KMS has no OPA-specific authentication (no bearer token, no client certificate) and trusts the answers it gets, so keep OPA on the loopback interface or a trusted private network, or reach it through a TLS-terminating proxy that authenticates callers. A cleartext `http://` URL to a host other than the loopback interface is refused unless `--opa-allow-cleartext-http` is set. Example: `http://localhost:8181`
# opa_url = "http://localhost:8181"
# Accept a cleartext `http://` `--opa-url` to a host other than the loopback interface, such as a Compose service name. Authorization decisions then travel unencrypted and unauthenticated: set it only when the network between the KMS and OPA is private and trusted
# opa_allow_cleartext_http = false
# OPA evaluation mode: `"disabled"` (default; OPA is not consulted), `"exclusive"` (OPA only) or `"enforcing"` (OPA is authoritative: an OPA allow is sufficient, with no ownership or DB grant check, and an OPA denial, error or timeout is final). In `"enforcing"` mode the KMS permission logic still applies to native Crypto Officers (and the candidates listed in `[roles] crypto_officer_users`) on non-HSM objects, who skip OPA, and to HSM-backed objects, which must also pass it after OPA allows. `"exclusive"` and `"enforcing"` require `--opa-url`
opa_mode = "disabled"

[audit.postgres]
# PostgreSQL audit database (URI-style DSN). Setting it selects the PostgreSQL audit backend
# instead of [audit.file]; must be a different database than [db] database_url.
# url = "postgresql://kms_audit:password@localhost:5432/kms_audit"
# Identifies this KMS instance's audit hash chain. Required when `url` is set; must be stable
# across restarts and unique per KMS instance sharing the audit database.
# instance_id = "kms-primary"

[audit.checkpoint]
# UID or keyset name of the private key that signs checkpoints (EC, RSA, Ed25519 or ML-DSA).
# Setting it enables signed checkpoints; the server refuses to start if the key cannot sign.
# signing_key = "audit-signing-key"
# Write a checkpoint after this many new events.
every_events = 1000
# Write a checkpoint at least this often (seconds) when there are new events.
every_seconds = 300
# RFC 3161 time-stamping authority (http:// or https://, no credentials in the URL).
# tsa_url = "https://tsa.example.com/tsr"

[events]
# Push key lifecycle events (created, activated, rotated, revoked, destroyed, expiring) as
# CloudEvents 1.0 JSON to HTTPS webhooks. Subscriptions are managed by Crypto Officers
# (`ckms events ...`); `webhook_urls` below receive every event.
enabled = false
# Hex-encoded secret (at least 32 bytes) the per-webhook HMAC-SHA256 signing keys derive from.
# Required when `enabled = true`; prefer the KMS_EVENTS_SIGNING_SECRET environment variable.
# signing_secret = "<64+ hex characters>"
# Webhooks that receive every event.
webhook_urls = []
# Allow http:// and private, loopback, link-local or internal webhook hosts (testing only).
allow_insecure_targets = false
# Delivery attempts per event and webhook; the delay doubles between attempts.
max_attempts = 5
# Delay before the first retry (milliseconds).
retry_initial_delay_ms = 1000
# Timeout of one delivery attempt (seconds).
request_timeout_seconds = 10
# Days a dead letter (event that could not be delivered) is kept.
dead_letter_retention_days = 30
# Warn this many days before an active or pre-active certificate expires: one `expiring`
# event per certificate and threshold (see `GET /certificates` to list them).
certificate_expiry_warning_days = [30, 7, 1]
# Hours between two certificate expiry scans; 0 disables the scan.
certificate_expiry_scan_hours = 24
```

---

## CORS configuration

Cross-Origin Resource Sharing (CORS) controls which browser origins are allowed
to make requests to the KMS HTTP API.

![CORS check of a browser request against the allow-list](diagrams/server_configuration_file_cors.svg)

When `cors_allowed_origins` is **not** set in the configuration file, CLI, or
environment, the server builds the allowed-origins list automatically:

1. The standard loopback addresses (`localhost`, `127.0.0.1`, `0.0.0.0`,
   `[::1]`, `[::]`) on the configured port and scheme (HTTP or HTTPS) are
   always included so the bundled Web UI works out-of-the-box when accessed
   from the same machine.
2. If `kms_public_url` is set, its value is **automatically appended** to the
   default list.  This means that in the common deployment scenario where
   `kms_public_url` is configured (e.g. `https://kms.example.com`), the Web
   UI is accessible at that URL without any additional `cors_allowed_origins`
   entry.

When `cors_allowed_origins` **is** set explicitly, the automatic defaults
(including `kms_public_url`) are **not** merged in — the explicit list is used
verbatim.  This lets operators lock down the allow-list precisely.

Although the KMS serves its own Web UI from the same host and port, the
browser's Fetch API sends an `Origin` header on every non-GET/HEAD request
(including `POST`) — even when the request originates from the same page. The
actix-cors middleware compares this header against the explicit allow-list and
returns HTTP 400 if the value is not present. There is no DNS resolution or
network-interface expansion: the comparison is a byte-for-byte string match.

This means the origins in the allow-list must contain the **exact URL** the user
types in the browser's address bar — scheme, hostname, and port all included.
Configuring `0.0.0.0` (the bind address) or the server's IP address does **not**
match a hostname-based origin such as `http://kms.example.com:9998`, and vice
versa.

The binary automatically provides loopback addresses
(`localhost`, `127.0.0.1`, `0.0.0.0`, `[::1]`, `[::]` on the configured port) so that
browser access from the same machine works out-of-the-box. Any other hostname,
IP address, or port must be added explicitly.

CLI clients (`ckms`, scripts, curl) do not send an `Origin` header and are
not affected by this setting.

```toml
[http]
# Allow a Vite dev-server and a custom front-end to reach the KMIP API.
cors_allowed_origins = ["http://127.0.0.1:5173", "https://app.example.com"]
```

The same list can be provided via the environment variable
`KMS_CORS_ALLOWED_ORIGINS` (comma-separated) or the CLI flag
`--cors-allowed-origins`.

The public `GET /health` and `GET /version` endpoints answer these origins too:
the Web UI reads them from the browser, so they must be readable when the UI is
served from another origin.

!!! warning "Security implications"
Every origin in `cors_allowed_origins` can issue **authenticated**
cross-origin requests to the KMS — session cookies and credentials are
forwarded for each listed origin.

    - **Only add origins you fully control and trust.**  A compromised or
      malicious site listed here can read and manage all cryptographic objects
      accessible to the authenticated user.
    - **Never use a wildcard (`*`).**  `actix-cors` rejects a wildcard when
      `supports_credentials()` is active, and a wildcard CORS policy would
      expose every user's keys to any website on the internet.
    - **Add every URL users will type in their browser** — scheme, hostname,
      and port must all match exactly.  `0.0.0.0` (bind address) and the
      server's IP address are not interchangeable with the DNS hostname used
      by the browser.
    - **Security note:** while a user is authenticated to the KMS, avoid
      browsing untrusted sites in the same browser session.  CORS is a
      browser-enforced defense in depth; its effectiveness depends on the
      browser correctly implementing the same-origin policy, which cannot be
      guaranteed across all browser versions and configurations.

    **Enterprise integration scopes are not affected by this setting.**
    The Google CSE, Microsoft DKE, and AWS XKS endpoints retain their own
    permissive CORS policy as required by their respective integration
    contracts — `cors_allowed_origins` has no effect on those routes.
