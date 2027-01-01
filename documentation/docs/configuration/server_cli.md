# Server CLI

```text

Usage: cosmian_kms [OPTIONS] [KEY_ENCRYPTION_KEY]

Arguments:
  [KEY_ENCRYPTION_KEY]
          Force all keys imported or created in the KMS, which are not protected by a key encryption key, to be wrapped by the specified key encryption key (KEK)

Options:
  -c, --config <COSMIAN_KMS_CONF>
          Explicit configuration file path provided via -c / --config. When set, this file takes precedence over the `COSMIAN_KMS_CONF` environment variable and the default system path. All other command line arguments (except `--help` / `--version`) and environment variables are ignored once the configuration file is loaded

      --vendor-identification <VENDOR_IDENTIFICATION>
          The vendor identification string reported in KMIP `QueryServerInformation` responses

          [env: KMS_VENDOR_IDENTIFICATION=]
          [default: cosmian]

      --default-username <DEFAULT_USERNAME>
          The default username to use when no authentication method is provided

          [env: KMS_DEFAULT_USERNAME=]
          [default: admin]

      --force-default-username
          When an authentication method is provided, perform the authentication
          but always use the default username instead of the one provided by the authentication method

          [env: KMS_FORCE_DEFAULT_USERNAME=]

      --region-role <REGION_ROLE>
          Role of this node's region in a multi-region active-active deployment:
          `leader` (default) or `follower`. Exactly one region of the deployment is the leader;
          a single-region deployment keeps `leader`.
          Only the leader generates CRLs and activates or revokes Crypto Officer ceremonies.
          A follower requires `PostgreSQL` with logical multi-master replication
          or a `MySQL` Galera cluster.

          Possible values:
          - leader:   The single region allowed to generate CRLs and activate/revoke Crypto Officer ceremonies. Default; correct for single-region deployments
          - follower: A non-leader region. CRL generation and Crypto Officer ceremony activation/revocation are rejected with a clear error naming the restriction

          [env: KMS_REGION_ROLE=]
          [default: leader]

      --region-id <REGION_ID>
          Identifier of this node's region in a multi-region active-active deployment (letters,
          digits, `.`, `_` and `-`, at most 64 characters). When set on a `leader` region, the
          leader writes a claim to the replicated `parameters` table and refuses to start while
          another region holds a claim younger than `region_leader_claim_ttl_minutes`: this
          detects a second leader. Unset disables the check.

          [env: KMS_REGION_ID=]

      --region-leader-claim-ttl-minutes <REGION_LEADER_CLAIM_TTL_MINUTES>
          How long, in minutes, the leader claim of another region blocks the start of a leader
          in this region. The running leader refreshes its claim, so after a leader is lost the
          claim expires this long after its last refresh. Only used when `region_id` is set.

          [env: KMS_REGION_LEADER_CLAIM_TTL_MINUTES=]
          [default: 5]

      --ms-dke-service-url <MS_DKE_SERVICE_URL>
          This setting enables the Microsoft Double Key Encryption service feature of this server.

          It should contain the external URL of this server as configured in Azure App Registrations
          as the DKE Service (<https://learn.microsoft.com/en-us/purview/double-key-encryption-setup#register-your-key-store>)

          The URL should be something like <https://cse.my_domain.com/ms_dke>

          [env: KMS_MS_DKE_SERVICE_URL=]

      --info
          Print the server configuration information and exit

      --print-default-config
          Serialize the default server configuration as TOML to stdout and exit. This is used to keep the documentation in sync with the Rust struct

      --support-bundle
          Write a redacted diagnostic archive for Eviden support to
          ./kms-support-bundle-<UTC timestamp>.tar.gz and exit. Uses this host's configuration
          and log files; does not start the server, open the database or HSMs, or require a
          Crypto Officer. Usage: `cosmian_kms [-c kms.toml] --support-bundle`

      --hsm-model <HSM_MODEL>
          The HSM model.
          `Thales Luna SA`, `Trustway Proteccio`, `Trustway Crypt2pay`, `Utimaco General Purpose HSM`,
          `Smartcard HSM`, `AWS CloudHSM`, `Azure Cloud HSM`, `GCP Cloud HSM`, `SoftHSM2`, `Kryoptic`,
          and `Idemia SPHERE`
          are natively supported.
          Other HSMs are supported too; specify `other` and check the documentation

          [default: proteccio]
          [possible values: luna, proteccio, crypt2pay, utimaco, softhsm2, smartcardhsm, aws_cloudhsm, azure_cloud_hsm, gcp_cloud_hsm, kryoptic, idemia_sphere, other]

      --hsm-admin <HSM_ADMIN>...
          List of KMS usernames that are granted HSM admin privileges.
          HSM admins can create, destroy, and potentially export objects on the HSM.
          Use "*" as the only entry to grant all authenticated users admin access.
          Repeat the option or use a comma-separated list to specify multiple admins:
            `--hsm-admin alice@example.com --hsm-admin bob@example.com`
            or set `KMS_HSM_ADMIN=alice@example.com,bob@example.com`

          [env: KMS_HSM_ADMIN=]
          [default: admin]

      --hsm-slot <HSM_SLOT>
          HSM slot number. The slots used must be listed.
          Repeat this option to specify multiple slots
          while specifying a password for each slot (or an empty string for no password)
          e.g.
          ```sh
            --hsm-slot 1 --hsm-password password1 \
            --hsm-slot 2 --hsm-password password2
          ```

          [env: KMS_HSM_SLOT=]

      --hsm-password <HSM_PASSWORD>
          Password for the user logging in to the HSM Slot specified with `--hsm_slot`
          Provide an empty string for no password
          see `--hsm_slot` for more information.
          Set `KMS_HSM_PASSWORD` to avoid the password appearing in `ps` output.

          [env: KMS_HSM_PASSWORD=]

      --key-encryption-key-wrapping-algorithm <KEY_ENCRYPTION_KEY_WRAPPING_ALGORITHM>
          Algorithm used to wrap keys at rest with `key_encryption_key`:
          `aes-gcm`, `aes-key-wrap` (NIST SP 800-38F KW, RFC 3394), `aes-key-wrap-padding`
          (NIST SP 800-38F KWP, RFC 5649) or `rsa-oaep` (SHA-256). The AES modes need an AES key
          encryption key, `rsa-oaep` an RSA one. Unset: AES-GCM for an HSM AES key, RSA-OAEP
          (SHA-256) for an HSM RSA key, AES-KWP for a software AES key, `CKM_RSA_AES_KEY_WRAP` (as
          `rsa-oaep`) for a software RSA key. Startup probing covers HSM AES keys and `ecdh-aes-key-wrap`.
          `rsa-aes-key-wrap` (`CKM_RSA_AES_KEY_WRAP`: RSA-OAEP SHA-256 of an ephemeral AES-256 key,
          then AES-KWP) needs an RSA key; with an HSM RSA key, the HSM receives only the ephemeral
          key, never the wrapped key material.
          `ecdh-aes-key-wrap` needs an HSM EC P-384 key (`CKA_DERIVE`): each object is AES-KWP wrapped
          under a key derived by ECDH between an ephemeral server key and the KEK; the HSM
          re-derives it at unwrap and returns it only AES-KW wrapped under a second ECDH key, so
          neither the key material nor the wrapping key crosses the KMS-HSM channel in clear.

          [env: KMS_KEY_ENCRYPTION_KEY_WRAPPING_ALGORITHM=]
          [possible values: aes-gcm, aes-key-wrap, aes-key-wrap-padding, rsa-oaep, rsa-aes-key-wrap, ecdh-aes-key-wrap]

      --previous-key-encryption-key <PREVIOUS_KEY_ENCRYPTION_KEY>
          UID of the key encryption key that `key_encryption_key` replaces. At startup, every
          object it still wraps is re-wrapped once under `key_encryption_key`, bound to its row,
          and stays readable as before until then. Unset: the previous key encryption key is read
          from the database (`kek_row_bound`) when it names another key. Startup fails while an
          object cannot be re-wrapped.

          [env: KMS_PREVIOUS_KEY_ENCRYPTION_KEY=]

      --hsm-transport-key <HSM_TRANSPORT_KEY>
          UID of the KMS key (a certificate, an RSA or NIST EC private or public key, or an AES
          key) of which the HSM holds a copy, that receives the HSM symmetric keys before they are
          used in the KMS: for a certificate or a key, the HSM copy is the public key, its `CKA_ID`
          or `CKA_LABEL` being the UID of the public key in the KMS; for an AES key, the HSM copy is
          an AES key whose `CKA_ID` or `CKA_LABEL` is this UID. When set, Encrypt and Decrypt with a
          sensitive HSM AES key run in the KMS: at a miss of the unwrapped objects cache the HSM
          wraps the key under that copy (`C_WrapKey`: RSA-OAEP SHA-256, `CKM_ECDH_AES_KEY_WRAP`, or
          AES key wrap RFC 3394), the KMS unwraps it and caches it in memory only. A key the HSM
          refuses to wrap because it is not extractable is still used inside the HSM.
          Rotations (`ReKey`, `ReKeyKeyPair`, `ReCertify`, auto-rotation) are followed through
          `ReplacementObjectLink`: the newest generation is used, and the previous one while a slot
          has no copy of the newest yet. The setting keeps the UID it was given.
            `--hsm-transport-key tk_cert`
            or set `KMS_HSM_TRANSPORT_KEY=tk_cert`

          [env: KMS_HSM_TRANSPORT_KEY=]

      --default-unwrap-type <DEFAULT_UNWRAP_TYPE>
          Specifies which KMIP object types should be automatically unwrapped when retrieved.
          Repeat this option to specify multiple object types
          e.g.
          ```sh
            --default-unwrap-type SecretData \
            --default-unwrap-type SymmetricKey
          ```

          [possible values: All, Certificate, CertificateRequest, OpaqueObject, PGPKey, PrivateKey, PublicKey, SecretData, SplitKey, SymmetricKey]

      --kms-public-url <KMS_PUBLIC_URL>
          The exposed URL of the KMS - this is required if Google CSE configuration is activated.
          If this server is running on the domain `cse.my_domain.com` with this public URL,
          The configured URL from Google admin  should be something like <https://cse.my_domain.com/google_cse>
          The URL is also used during the authentication flow initiated from the KMS UI.

          [env: KMS_PUBLIC_URL=]

      --database-type <DATABASE_TYPE>
          The main database of the KMS server that holds default cryptographic objects and permissions.
          - postgresql: `PostgreSQL`. The database URL must be provided
          - mysql: `MySql` or `MariaDB`. The database URL must be provided
          - sqlite: `SQLite`. The data will be stored at the `sqlite_path` directory
            A key must be supplied on every call
          - redis-findex [non-FIPS]: a Redis database with encrypted data and indexes thanks to Findex.
            The Redis URL must be provided, as well as the redis-master-password and the redis-findex-label

          [env: KMS_DATABASE_TYPE=]
          [possible values: postgresql, mysql, sqlite, redis-findex]

      --database-url <DATABASE_URL>
          The URL of the database for `Postgres`, `MySQL`, or `Findex-Redis`

          [env: KMS_DATABASE_URL=]

      --sqlite-path <SQLITE_PATH>
          The directory path of the `SQLite`

          [env: KMS_SQLITE_PATH=]
          [default: ./sqlite-data]

      --redis-master-password <REDIS_MASTER_PASSWORD>
          redis-findex: a master password used to encrypt the Redis data and indexes

          [env: KMS_REDIS_MASTER_PASSWORD=]

      --clear-database
          Clear the database on start.
          WARNING: This will delete ALL the data in the database

          [env: KMS_CLEAR_DATABASE=]

      --max-connections <MAX_CONNECTIONS>
          Maximum number of connections for the relational database pool. When not provided, falls back to the current defaults: - `PostgreSQL`/`MySQL`: min(10, 2 × CPU cores), fallback 10 - `SQLite`: number of CPUs

          [env: KMS_DB_MAX_CONNECTIONS=]

      --unwrapped-cache-max-age <UNWRAPPED_CACHE_MAX_AGE>
          When a wrapped object is fetched from the database,
          it is unwrapped and stored in the unwrapped cache.
          This option specifies the maximum age in minutes of the unwrapped objects in the cache
          after its last use.
          The default is 15 minutes.
          About 2/3 of the objects will be evicted after this time; the other 1/3 will be evicted
          after a maximum of 150% of the time.

          [env: KMS_UNWRAPPED_CACHE_MAX_AGE=]
          [default: 15]

      --unwrapped-cache-max-size <UNWRAPPED_CACHE_MAX_SIZE>
          Maximum number of entries in the unwrapped key cache.
          When the cache is full, the least-recently-used entry is evicted.
          Set this above the number of distinct wrapped keys in your deployment
          to avoid LRU thrashing. The default is 1000.

          [env: KMS_UNWRAPPED_CACHE_MAX_SIZE=]
          [default: 1000]

      --unwrapped-cache-max-ttl <UNWRAPPED_CACHE_MAX_TTL>
          Absolute time-to-live in minutes for entries in the unwrapped key cache.
          When set, a cached unwrapped key is evicted at most this many minutes after
          it was first inserted, regardless of how frequently it is accessed.
          This caps plaintext key residency for continuously-used (hot) keys and
          satisfies compliance policies that require a hard upper bound on in-memory
          key material exposure.
          When not set (the default), only the time-to-idle window applies and hot
          keys may remain cached indefinitely.
          When set, value must be ≥ `unwrapped-cache-max-age`.

          [env: KMS_UNWRAPPED_CACHE_MAX_TTL=]

      --disable-unwrapped-cache
          Disable the unwrapped key cache entirely.
          When set, every operation that needs plaintext key material will perform
          a full KEK-unwrap (or HSM call) on every request instead of serving the
          key from memory.
          Use this in high-security environments where no plaintext key material
          should persist in process memory beyond a single operation.
          Disabling the cache significantly increases CPU and HSM load.

          [env: KMS_DISABLE_UNWRAPPED_CACHE=]

      --socket-server-start
          Start the KMIP socket server? If this is set to true, the TLS config must be provided, featuring a server PKCS#12 file and a client certificate authority certificate file

          [env: KMS_SOCKET_SERVER_START=]

      --socket-server-port <SOCKET_SERVER_PORT>
          The KMS socket server port

          [env: KMS_SOCKET_SERVER_PORT=]
          [default: 5696]

      --socket-server-hostname <SOCKET_SERVER_HOSTNAME>
          The KMS socket server hostname

          [env: KMS_SOCKET_SERVER_HOSTNAME=]
          [default: 0.0.0.0]

      --tls-p12-file <TLS_P12_FILE>
          The KMS server optional PKCS#12 Certificates and Key file as an alternative
          to providing the key, certificate and chain in PEM format.
          When provided, the Socket and HTTP server will start in TLS Mode.

          [env: KMS_TLS_P12_FILE=]

      --tls-p12-password <TLS_P12_PASSWORD>
          The password to open the PKCS#12 Certificates and Key file

          [env: KMS_TLS_P12_PASSWORD=]

      --tls-cert-file <TLS_CERT_FILE>
          The server's X.509 certificate in PEM format.
          Provide a PEM containing the server leaf certificate,
          optionally followed by intermediate certificates (full chain). When provided along with
          `--tls-key-file`, the servers will start in TLS mode.
          Do not use in combination with `--tls-p12-file`.

          [env: KMS_TLS_CERT_FILE=]

      --tls-key-file <TLS_KEY_FILE>
          The server's private key in PEM format (PKCS#8 or traditional format).
          Must correspond to the certificate in `--tls-cert-file`.
          Do not use in combination with `--tls-p12-file`.

          [env: KMS_TLS_KEY_FILE=]

      --tls-chain-file <TLS_CHAIN_FILE>
          Optional certificate chain in PEM format (intermediate CAs).
          If not provided, the chain may be appended to `--tls-cert-file` instead.
          Do not use in combination with `--tls-p12-file`.

          [env: KMS_TLS_CHAIN_FILE=]

      --clients-ca-cert-file <CLIENTS_CA_CERT_FILE>
          The server's optional X. 509 certificate in PEM format validates the client certificate presented for authentication.
          If provided, clients must present a certificate signed by this authority for authentication.
          Mandatory to start the socket server.

          [env: KMS_CLIENTS_CA_CERT_FILE=]

      --clients-crl-dir <CLIENTS_CRL_DIR>
          Directory of PEM certificate revocation lists (CRLs) used to reject revoked client
          certificates presented for mTLS authentication.
          The directory must be in OpenSSL hashed-directory format (run `openssl rehash <dir>`):
          one `<issuer-subject-hash>.r0` (then `.r1`, ...) file per issuing CA.
          When set, the CRL of the CA that issued each client certificate must be present and
          not expired, otherwise the client is rejected (fail-closed). A renewed CRL must be added
          under the next suffix (`.r1`, `.r2`, ...) and is then picked up without restarting the
          server; an overwritten `.rN` file is not reloaded until restart.
          Requires `--clients-ca-cert-file`.

          [env: KMS_CLIENTS_CRL_DIR=]

      --tls-cipher-suites <TLS_CIPHER_SUITES>
          Colon-separated list of TLS cipher suites to enable:
          Example: --tls-cipher-suites `"TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256"`
          If not specified, OpenSSL default cipher suites will be used:
          ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:ECDHE-ECDSA-AES128-GCM-SHA256:\
          ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:\
          DHE-RSA-AES128-GCM-SHA256:DHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-AES128-SHA256:ECDHE-RSA-AES128-SHA256:\
          ECDHE-ECDSA-AES128-SHA:ECDHE-RSA-AES256-SHA384:ECDHE-RSA-AES128-SHA:ECDHE-ECDSA-AES256-SHA384:\
          ECDHE-ECDSA-AES256-SHA:ECDHE-RSA-AES256-SHA:DHE-RSA-AES128-SHA256:DHE-RSA-AES128-SHA:\
          DHE-RSA-AES256-SHA256:DHE-RSA-AES256-SHA:ECDHE-ECDSA-DES-CBC3-SHA:ECDHE-RSA-DES-CBC3-SHA:\
          EDH-RSA-DES-CBC3-SHA:AES128-GCM-SHA256:AES256-GCM-SHA384:AES128-SHA256:AES256-SHA256:AES128-SHA:\
          AES256-SHA:DES-CBC3-SHA:!DSS"
          Otherwise, the ANSSI TLS 1.2 guide recommends prioritizing AEAD suites using ECDHE
          key exchange, with AES-GCM/AES-CCM (preferred) and ChaCha20-Poly1305 as an acceptable
          alternative.

          Example (TLS 1.2):
          `TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384:TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256:TLS_ECDHE_ECDSA_WITH_AES_256_CCM:TLS_ECDHE_ECDSA_WITH_AES_128_CCM:TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256:TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384:TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256:TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256`

          [env: KMS_TLS_CIPHER_SUITES=]

      --tls-groups <TLS_GROUPS>
          Colon-separated list of TLS key-exchange groups, in preference order (OpenSSL
          `SSL_CTX_set1_groups_list` syntax). Applies to the HTTPS and the KMIP socket listeners.
          Example: `X25519MLKEM768:SecP256r1MLKEM768`, hybrid post-quantum groups only for TLS 1.3.
          The list does not restrict the DHE key exchange of TLS 1.2: to refuse every classical key
          exchange also set `--tls-cipher-suites` to TLS 1.3 suites only, which makes TLS 1.3 the minimum.
          If not specified, the OpenSSL default list is used (X25519MLKEM768 first with OpenSSL 3.6).
          An unknown group name makes the server fail at startup.

          [env: KMS_TLS_GROUPS=]

      --port <PORT>
          The KMS HTTP server port

          [env: KMS_PORT=]
          [default: 9998]

      --hostname <HOSTNAME>
          The KMS HTTP server hostname

          [env: KMS_HOSTNAME=]
          [default: 0.0.0.0]

      --api-token-id <API_TOKEN_ID>
          An optional API token to use for authentication on the HTTP server.

          [env: KMS_API_TOKEN=]

      --rate-limit-per-second <RATE_LIMIT_PER_SECOND>
          Maximum number of requests per second per IP address allowed by the rate limiter.
          When set, the server enforces this limit to mitigate `DoS` and brute-force attacks.
          Requests exceeding the limit receive HTTP 429 Too Many Requests.
          Leave unset (default) to disable rate limiting.

          [env: KMS_RATE_LIMIT_PER_SECOND=]

      --insecure-allow-unauthenticated
          Allow starting without any authentication method on a non-loopback address. Development only.

          [env: KMS_INSECURE_ALLOW_UNAUTHENTICATED=]

      --cors-allowed-origins <CORS_ALLOWED_ORIGINS>
          Comma-separated list of origins allowed to make cross-origin requests to the KMIP API.
          Required for any Web UI deployment: the browser Fetch API sends an `Origin` header on
          every POST request — even when the page is served by the KMS itself — and actix-cors
          rejects it unless the exact origin appears in this list.
          The value must match byte-for-byte what the user types in the browser address bar
          (scheme + hostname + port). The server bind address (`0.0.0.0`) and the server IP
          are not equivalent to a DNS hostname. The Docker image pre-populates loopback
          addresses; add any custom hostname explicitly. Example: `http://kms.example.com:9998`.

          [env: KMS_CORS_ALLOWED_ORIGINS=]

      --http-workers <HTTP_WORKERS>
          Number of actix-web HTTP worker threads.
          Defaults to the number of logical CPUs. On I/O-heavy workloads (e.g. `PostgreSQL` backend)
          setting this to `2 * <number of CPU cores>` improves throughput by keeping more Tokio
          threads busy while others are waiting on network I/O.
          Can also be set via the `TOKIO_WORKER_THREADS` environment variable (Tokio runtime),
          but this flag controls only the actix-web application workers.

          [env: KMS_HTTP_WORKERS=]

      --jwks-enabled
          Enable the `GET /.well-known/jwks.json` endpoint.

          When set, the server exposes all public keys with the `Verify` usage mask as a
          RFC 7517 JSON Web Key Set. Defaults to `false`; set to `true` to enable public key
          discovery for JWT verification.

          [env: KMS_JWKS_ENABLED=]

      --proxy-url <PROXY_URL>
          The proxy URL:
            - e.g., `https://secure.example` for an HTTP proxy
            - e.g., `socks5://192.168.1.1:9000` for a SOCKS proxy

          [env: KMS_PROXY_URL=]

      --proxy-basic-auth-username <PROXY_BASIC_AUTH_USERNAME>
          Set the Proxy-Authorization header username using Basic auth.

          [env: KMS_PROXY_BASIC_AUTH_USERNAME=]

      --proxy-basic-auth-password <PROXY_BASIC_AUTH_PASSWORD>
          Set the Proxy-Authorization header password using Basic auth.

          [env: KMS_PROXY_BASIC_AUTH_PASSWORD=]

      --proxy-custom-auth-header <PROXY_CUSTOM_AUTH_HEADER>
          Set the Proxy-Authorization header to a specified value.

          [env: KMS_PROXY_CUSTOM_AUTH_HEADER=]

      --proxy-exclusion-list <PROXY_EXCLUSION_LIST>
          The No Proxy exclusion list to this Proxy

          [env: KMS_PROXY_NO_PROXY=]

      --jwt-auth-provider <JWT_AUTH_PROVIDER>
          JWT authentication provider configuration.

          The expected argument is --jwt-auth-provider="`PROVIDER_CONFIG_1`" --jwt-auth-provider="`PROVIDER_CONFIG_2`" ...
          where each `PROVIDER_CONFIG_N` defines one identity provider configuration.

          Each provider configuration `PROVIDER_CONFIG_N` should be in the format: "`JWT_ISSUER_URI,JWKS_URI,JWT_AUDIENCE_1,JWT_AUDIENCE_2,...`"
          where:
          - `JWT_ISSUER_URI`: The issuer URI of the JWT token (required)
          - `JWKS_URI`: The JWKS (JSON Web Key Set) URI (optional, defaults to <JWT_ISSUER_URI>/.well-known/jwks.json)
          - `JWT_AUDIENCE_1..N`: One or more audience values for the JWT token (optional)

          Examples:
          --jwt-auth-provider="https://accounts.google.com,https://www.googleapis.com/oauth2/v3/certs, kacls-migration, another-audience"
          --jwt-auth-provider="https://login.microsoftonline.com/612da4de-35c0-42de-ba56-174b69062c96/v2.0,https://login.microsoftonline.com/612da4de-35c0-42de-ba56-174b69062c96/discovery/v2.0/keys"
          --jwt-auth-provider="https://<your-tenant>.<region>.auth0.com/""
          This argument can be repeated to configure multiple identity providers.

          [env: KMS_JWT_AUTH_PROVIDER=]

      --jwt-svid-auth
          Accept SPIFFE JWT-SVIDs from the configured `--jwt-auth-provider` issuers.

          A SPIFFE JWT-SVID carries no `email` claim, only a `sub` claim shaped as `spiffe://<trust-domain>/<workload-path>`. When this flag is enabled, a JWT that validates successfully (signature, issuer, audience, expiry) against a configured issuer but has no `email` claim is authenticated using its `sub` claim **only if** `sub` starts with `spiffe://`; every other JWT still requires `email` as before.

          The flag is global: it applies to every `--jwt-auth-provider`. Every provider MUST specify an audience (`issuer,jwks_uri,audience`), and the SVID MUST carry a matching `aud` claim; otherwise the server refuses to start, since an SVID minted for another service could be replayed against the KMS.

          Disabled by default: enabling it only makes sense when the configured issuer(s) are a SPIFFE-aware JWKS source (e.g. a SPIRE OIDC Discovery Provider).

          [env: KMS_JWT_SVID_AUTH=]

      --jwt-trust-authorization-claims <JWT_TRUST_AUTHORIZATION_CLAIMS>
          Issuers trusted to assign OPA roles and object domains.

          The `roles` and `as_rid` claims of a bearer JWT become the caller's OPA roles and
          object domain only when the token was validated by a `--jwt-auth-provider` whose
          issuer URI (first field of its configuration) is listed here. Tokens from any other
          issuer still authenticate, but with no roles and no domain.

          Not set by default: a generic identity provider often lets users or tenant admins
          set arbitrary claims, which would let them grant themselves roles. Each value must
          equal the issuer URI of a configured `--jwt-auth-provider`, otherwise the server
          refuses to start.

          Example: --jwt-trust-authorization-claims="https://auth.example.com"

          This argument can be repeated or given as a comma-separated list.

          [env: KMS_JWT_TRUST_AUTHORIZATION_CLAIMS=]

      --jwt-subject-auth
          Accept JWTs with no `email` claim from the configured `--jwt-auth-provider` issuers, identified by their `sub` claim (e.g. Kubernetes projected service account tokens, whose `sub` is `system:serviceaccount:<namespace>:<name>`).

          A token that validates successfully (signature, issuer, audience, expiry) and has no `email` claim is authenticated as its `sub`, suffixed `#<issuer>` for every provider but the first one. A verified `email` still takes priority, and SPIFFE subjects keep the JWT-SVID path when `--jwt-svid-auth` is also set. The token MUST carry a non-empty `aud` claim and a non-blank `sub`.

          The flag is global: it applies to every `--jwt-auth-provider`, so enable it only when every provider's `sub` values can be trusted as KMS user ids. Every provider MUST specify an audience (`issuer,jwks_uri,audience`), since a token minted for another service could otherwise be replayed against the KMS, and a distinct issuer, since subjects are only unique per issuer; otherwise the server refuses to start.

          [env: KMS_JWT_SUBJECT_AUTH=]

      --enable
          Disable the embedded web UI. When set to false, the UI HTML assets are not served and all `/ui/` routes return 404

          [env: KMS_UI_ENABLE=]

  -u, --ui-index-html-folder <UI_INDEX_HTML_FOLDER>
          The UI distribution folder

          [env: COSMIAN_UI_DIST_PATH=]

      --ui-session-salt <UI_SESSION_SALT>
          A secret salt used to derive the session cookie encryption key.
          It must be random: at least 32 bytes encoded as hex or base64
          (generate one with `openssl rand -hex 32`); passphrases are rejected at startup.
          This MUST be identical across all KMS instances behind the same load balancer.
          This should only be provided when `ui_index_html_folder` is explicitly defined.

          [env: KMS_SESSION_SALT=]

      --ui-oidc-client-id <UI_OIDC_CLIENT_ID>
          The client ID of the configured OIDC tenant for UI Auth

          [env: UI_OIDC_CLIENT_ID=]

      --ui-oidc-client-secret <UI_OIDC_CLIENT_SECRET>
          The client secret of the configured OIDC tenant for UI Auth

          [env: UI_OIDC_CLIENT_SECRET=]

      --ui-oidc-issuer-url <UI_OIDC_ISSUER_URL>
          The issuer URI of the configured OIDC tenant for UI Auth

          [env: UI_OIDC_ISSUER_URL=]

      --ui-oidc-logout-url <UI_OIDC_LOGOUT_URL>
          The logout URI of the configured OIDC tenant for UI Auth

          [env: UI_OIDC_LOGOUT_URL=]

      --ui-oidc-trust-authorization-claims
          Trust administrator-controlled roles and realm claims in this issuer's ID tokens

          [env: UI_OIDC_TRUST_AUTHORIZATION_CLAIMS=]

      --google-cse-enable
          This setting turns on endpoints handling Google CSE feature

          [env: KMS_GOOGLE_CSE_ENABLE=]

      --google-cse-disable-tokens-validation
          This setting turns off the validation of the tokens used by this server's Google Workspace CSE feature

          [env: KMS_GOOGLE_CSE_DISABLE_TOKENS_VALIDATION=]

      --google-cse-incoming-url-whitelist <GOOGLE_CSE_INCOMING_URL_WHITELIST>
          This setting contains the list of KACLS server URLs that can access this server for Google CSE migration, through the privilegedunwrap endpoint (used to fetch exposed jwks on server start)

          [env: KMS_GOOGLE_CSE_INCOMING_URL_WHITELIST=]

      --google-cse-migration-key <GOOGLE_CSE_MIGRATION_KEY>
          PEM PKCS8 RSA private key used to ensure consistency of certificate handling and privileged unwrap operations across server restarts and multiple server instances. If not provided, a random key will be generated at server startup

          [env: KMS_GOOGLE_CSE_MIGRATION_KEY=]

      --google-cse-privileged-users <GOOGLE_CSE_PRIVILEGED_USERS>
          Emails (`IdP` `email`/`google_email` claim) allowed to call privilegedwrap, privilegedunwrap and privilegedprivatekeydecrypt. Empty: only whitelisted KACLS migration tokens are accepted on privilegedunwrap

          [env: KMS_GOOGLE_CSE_PRIVILEGED_USERS=]

      --azure-ekm-enable
          This setting turns on/off the endpoints handling Azure EKM features

          [env: KMS_AZURE_EKM_ENABLE=]

      --azure-ekm-path-prefix <AZURE_EKM_PATH_PREFIX>
          Optional path prefix set within Managed HSM during EKM configuration.

          Enables multi-customer use or isolation of different MHSM pools using the same proxy.
          Must be max 64 characters: letters (a-z, A-Z), numbers (0-9), slashes (/), dashes (-).

          [env: KMS_AZURE_EKM_PATH_PREFIX=]

      --azure-ekm-disable-client-auth
          WARNING: This bypasses mTLS authentication entirely. Only use for testing!

          [env: KMS_AZURE_EKM_DISABLE_CLIENT_AUTH=]

      --azure-ekm-proxy-vendor <AZURE_EKM_PROXY_VENDOR>
          Proxy vendor name to report in /info endpoint

          [env: KMS_AZURE_EKM_PROXY_VENDOR=]
          [default: Cosmian]

      --azure-ekm-proxy-name <AZURE_EKM_PROXY_NAME>
          Proxy name to report in /info endpoint

          [env: KMS_AZURE_EKM_PROXY_NAME=]
          [default: "EKM Proxy Service"]

      --azure-ekm-ekm-vendor <AZURE_EKM_EKM_VENDOR>
          EKMS vendor name report in the /info endpoint

          [env: KMS_AZURE_EKM_VENDOR=]
          [default: Cosmian]

      --azure-ekm-ekm-product <AZURE_EKM_EKM_PRODUCT>
          Product Name and Version of the EKMS to report in the /info endpoint

          [env: KMS_AZURE_EKM_PRODUCT=]
          [default: "Cosmian KMS v5.31.0"]

      --root-data-path <ROOT_DATA_PATH>
          The root folder where the KMS will store its data A relative path is taken relative to the user's HOME directory

          [env: KMS_ROOT_DATA_PATH=]
          [default: ./cosmian-kms]

      --tmp-path <TMP_PATH>
          The folder to store temporary data (non-persistent data readable by no one but the current instance during the current execution) Defaults to `/tmp`; on Windows to `tmp` under `root_data_path`

          [env: KMS_TMP_PATH=]
          [default: /tmp]

      --rust-log <RUST_LOG>
          An alternative to setting the `RUST_LOG` environment variable.
          Setting this variable will override the `RUST_LOG` environment variable

          [env: KMS_RUST_LOG=]

      --otlp <OTLP>
          The OTLP collector URL for gRPC
          (for instance, <http://localhost:4317>)
          If not set, the telemetry system will not be initialized.
          https:// is not supported by this build: use a local or sidecar collector.
          Plaintext http:// connections require --otlp-allow-insecure.

          [env: KMS_OTLP_URL=]

      --otlp-allow-insecure
          Allow insecure (plaintext HTTP) OTLP connections. WARNING: Enabling this exposes telemetry data (including encryption operation metadata) over an unencrypted channel. Only use for development or when the collector is on localhost

          [env: KMS_OTLP_ALLOW_INSECURE=]

      --quiet
          Do not log to stdout

          [env: KMS_LOG_QUIET=]

      --log-to-syslog
          Log to syslog (ignored on Windows, but accepted so that the shared `kms.toml` template loads)

          [env: KMS_LOG_TO_SYSLOG=]

      --rolling-log-dir <ROLLING_LOG_DIR>
          The directory for daily rolling logs: <rolling_log_name>.YYYY-MM-DD.
          File logging is enabled by default. An empty value (`--rolling-log-dir ""`) disables it.
          The server disables file logging with a warning when the directory is not writable.
          Defaults:
            Linux: /var/log/cosmian
            Windows: %LOCALAPPDATA%\Cosmian KMS Server
            macOS: ~/Library/Logs/

          WARNING: Windows environment variables (e.g. %LOCALAPPDATA%) are NOT
          expanded in this option. Use the fully-resolved path.

          [env: KMS_ROLLING_LOG_DIR=]

      --rolling-log-name <ROLLING_LOG_NAME>
          The name of the rolling log file: <rolling_log_name>.YYYY-MM-DD.
          Defaults to `kms` if not set.

          [env: KMS_ROLLING_LOG_NAME=]

      --rolling-log-max-files <ROLLING_LOG_MAX_FILES>
          The number of daily rolling log files to keep; older ones are deleted at start-up and
          then hourly. Defaults to 30. `0` keeps every file (the disk usage is then unbounded).

          [env: KMS_ROLLING_LOG_MAX_FILES=]

      --enable-metering
          Enable metering in addition to tracing when telemetry is enabled

          [env: KMS_ENABLE_METERING=]

      --environment <ENVIRONMENT>
          The name of the environment (development, test, production, etc.)
          This will be added to the telemetry data if telemetry is enabled

          [env: KMS_ENVIRONMENT=]
          [default: development]

      --ansi-colors
          Enable ANSI colors in the logs to stdout

          [env: KMS_ANSI_COLORS=]

      --crypto-officer-users <CRYPTO_OFFICER_USERS>
          Users with the Crypto Officer role (ISO/IEC 19790 "Crypto Officer" / PKCS#11 `CKU_SO`).

          May manage key lifecycle (create, import, certify, rekey, activate, revoke, destroy)
          and access raw key material (get, export — "key output" per ISO/IEC 19790 §7.4.3).
          When active, gains ownership bypass on all Managed Objects.
          When set, only listed users (plus those explicitly granted the `Create` right) can
          create and import objects.

      --crypto-officer-require-ceremony
          Require a split-key ceremony to activate the Crypto Officer role.

          When `true`, users listed in `crypto_officer_users` are candidates only —
          the role is inactive until a KMIP `JoinSplitKey` with all shares tagged
          `x-cosmian-crypto-officer-ceremony` completes
          (NIST SP 800-57 Part 2 Rev 1 §4.6 split knowledge, XOR n-of-n).

      --ceremony-secret <CEREMONY_SECRET>
          Hex-encoded 32-byte secret for ceremony record encryption.

          Required when any role has `require_ceremony = true`.
          All ceremony activation records are AES-256-GCM encrypted with keys
          derived from this secret, preventing forgery via direct database writes
          and protecting participant identities at rest.

          Generate with: `openssl rand -hex 32`

          [env: KMS_CEREMONY_SECRET=]

      --ceremony-key-id <CEREMONY_KEY_ID>
          UID of a KMS symmetric key to use as the ceremony record sealing key.

          When set, the key material is read once at startup from the KMS object store (a direct
          database read that bypasses KMIP authorization) and used in place of `ceremony_secret`.
          The key must exist and be an AES-256 symmetric key (32 bytes of key material): the
          server refuses to start otherwise. It protects the ceremony records at rest, so keep
          access to this object restricted to the administrators of the server.

          **Bootstrap constraint**: the ceremony sealing key must be created before
          enabling `crypto_officer_require_ceremony = true`. Create it while the server
          is in config-only CO mode (no ceremony required), then enable ceremony mode:

          ```bash
          # 1. Start server with require_ceremony = false
          # 2. Create the sealing key:
          ckms sym keys create --number-of-bits 256 ceremony-seal-2026
          # 3. Set ceremony_key_id = "ceremony-seal-2026" in kms.toml
          # 4. Enable require_ceremony = true and restart
          ```

          If both `ceremony_secret` and `ceremony_key_id` are set, `ceremony_key_id` takes precedence.

          The key is loaded once at startup (the log line
          `ceremony sealing key loaded from object store` confirms it): restart the server after
          changing the referenced key or the setting.

          [env: KMS_CEREMONY_KEY_ID=]

      --ceremony-wrapping-key-id <CEREMONY_WRAPPING_KEY_ID>
          UID of a KMS symmetric key to use for AES-KW (RFC 5649) wrapping of split-key shares.

          When set, `CreateSplitKey` encrypts each share's raw bytes with this key (AES-128/192/256-KWP)
          before storing in the database.  `JoinSplitKey` automatically detects the
          `x-cosmian-share-wrapping-key` vendor attribute on each share and unwraps the bytes before
          XOR reconstruction.

          The wrapping key must already exist in the KMS object store and must be an AES symmetric key.
          When the KMS is HSM-backed, this key can be HSM-resident, providing hardware boundary
          protection equivalent to purpose-built HSM split-key solutions.

          Generate a suitable key before enabling ceremony mode:
          ```bash
          ckms sym keys create --number-of-bits 256 ceremony-wrap-2026
          ```

          Rotate by creating a new key, updating this value, and re-running the ceremony
          (existing wrapped shares require the original key; re-ceremony is mandatory on rotation).

          [env: KMS_CEREMONY_WRAP_KEY_ID=]

      --aws-xks-enable
          This setting turns on endpoints handling the AWS XKS feature

          [env: KMS_AWS_XKS_ENABLE=]

      --aws-xks-region <AWS_XKS_REGION>
          The AWS XKS region to use for signing requests (sigv4)

          [env: KMS_AWS_XKS_REGION=]

      --aws-xks-service <AWS_XKS_SERVICE>
          The AWS XKS service name to use for signing requests (sigv4)

          [env: KMS_AWS_XKS_SERVICE=]

      --aws-xks-sigv4-access-key-id <AWS_XKS_SIGV4_ACCESS_KEY_ID>
          The AWS XKS `SigV4` access key ID used to sign requests

          [env: KMS_AWS_XKS_SIGV4_ACCESS_KEY_ID=]

      --aws-xks-sigv4-secret-access-key <AWS_XKS_SIGV4_SECRET_ACCESS_KEY>
          [env: KMS_AWS_XKS_SIGV4_SECRET_ACCESS_KEY=]

      --opa-url <OPA_URL>
          OPA sidecar base URL (`http://` or `https://`). Requires `--opa-mode exclusive` or `--opa-mode enforcing`: a URL combined with the default `disabled` mode is refused at startup. The KMS has no OPA-specific authentication (no bearer token, no client certificate) and trusts the answers it gets, so keep OPA on the loopback interface or a trusted private network, or reach it through a TLS-terminating proxy that authenticates callers. A cleartext `http://` URL to a host other than the loopback interface is refused unless `--opa-allow-cleartext-http` is set. Example: `http://localhost:8181`

          [env: KMS_OPA_URL=]

      --opa-allow-cleartext-http
          Accept a cleartext `http://` `--opa-url` to a host other than the loopback interface, such as a Compose service name. Authorization decisions then travel unencrypted and unauthenticated: set it only when the network between the KMS and OPA is private and trusted

          [env: KMS_OPA_ALLOW_CLEARTEXT_HTTP=]

      --opa-mode <OPA_MODE>
          OPA evaluation mode: `"disabled"` (default; OPA is not consulted), `"exclusive"` (OPA only) or `"enforcing"` (OPA is authoritative: an OPA allow is sufficient, with no ownership or DB grant check, and an OPA denial, error or timeout is final). In `"enforcing"` mode the KMS permission logic still applies to native Crypto Officers (and the candidates listed in `[roles] crypto_officer_users`) on non-HSM objects, who skip OPA, and to HSM-backed objects, which must also pass it after OPA allows. `"exclusive"` and `"enforcing"` require `--opa-url`

          [env: KMS_OPA_MODE=]
          [default: disabled]

      --kmip-policy-id <POLICY_ID>
          KMIP algorithm policy selector.

          Accepted values (case-insensitive):
          - `DEFAULT`: enforce the built-in conservative allowlists (aligned with ANSSI/NIST/FIPS).
          - `CUSTOM`: enforce the allowlists provided under `[kmip.allowlists]`.
          - `PQC`: enforce the built-in post-quantum allowlists (no classical asymmetric keys, AES-256, SHA-384+).

          [env: KMS_POLICY_ID=]

      --kmip-json-spec-names [<JSON_SPEC_NAMES>]
          Name tags and enumerations in `POST /kmip` JSON responses with the KMIP Profiles 2.1
          §5.5.1.1 normalized names (e.g. `PKCS_12FriendlyName`, `PKCS1V1_5`, `SHA_256`) and send
          extension values (0x80000000-0x8FFFFFFF) as hex (e.g. `0x80000001`).
          On by default since 5.32. Set it to `false` for Rust clients up to 5.31 (e.g. the PKCS#11
          provider) that post JSON to `/kmip` and cannot decode these names.
          `/kmip/2_1` and binary TTLV responses are not affected.
          The bare flag `--kmip-json-spec-names` still means `true`.

          [env: KMS_KMIP_JSON_SPEC_NAMES=]
          [default: true]
          [possible values: true, false]

      --kmip-certify-default-ca-uid <CERTIFY_DEFAULT_CA_UID>
          UID of the CA certificate that signs a PKCS#10 request sent to Certify without issuer
          (no `CertificateLink` and no `PrivateKeyLink` in the request Attributes, KMIP 2.1 §6.1.6).
          The requester needs the `certify` right on this certificate and on its private key,
          as with an explicit issuer link: grant it to `*` to let every user use it.
          The Active key state, the KMIP algorithm policy and `[issuer_profiles]` still apply.
          Unset (default): such a request is refused. Public keys, key pairs and certificates
          certified without issuer are self-signed either way.

          [env: KMS_KMIP_CERTIFY_DEFAULT_CA_UID=]

      --auto-rotation-check-interval-secs <AUTO_ROTATION_CHECK_INTERVAL_SECS>
          Interval in seconds between background auto-rotation checks.
          Set to 0 (default) to disable the auto-rotation background task.
          When enabled, must be at least 60 seconds to avoid excessive database churn.

          [default: 0]

      --metrics-count-interval-secs <METRICS_COUNT_INTERVAL_SECS>
          Interval in seconds between background refreshes of the `kms.objects.total`
          and `kms.keys.active.count` metrics. Each refresh runs a full COUNT over the
          objects table, which is expensive on very large databases.
          Set to 0 to disable both the startup seed and the periodic refresh.
          Default: 30.

          [default: 30]

      --expiry-alert-check-interval-secs <EXPIRY_ALERT_CHECK_INTERVAL_SECS>
          Interval in seconds between background checks for objects about to expire.
          Each check logs one WARN line per object (any type with a Deactivation Date,
          and certificates by their X.509 notAfter) expiring within `expiry_alert_horizon_days`.
          The first check runs at startup. Set to 0 to disable; otherwise at least 60.
          Default: 86400 (daily).

          [default: 86400]

      --expiry-alert-horizon-days <EXPIRY_ALERT_HORIZON_DAYS>
          Look-ahead window, in days, of the expiry alert check. At most 36500. Default: 30.

          [default: 30]

      --keyset-warn-depth <KEYSET_WARN_DEPTH>
          Depth at which a successful keyset chain decryption triggers a server-side warning.
          Keyset chain traversal is unbounded (stopped only by cycle detection);
          this threshold emits a warning log so operators can flag stale ciphertexts.
          Default: 5.

          [default: 5]

      --backend <BACKEND>
          Possible values:
          - vault:       `HashiCorp` Vault KV-v2. Path format: `secret://<mount>/<path>[#<field>]`
          - aws-ssm:     AWS Systems Manager Parameter Store. Path format: `secret://<region>/<parameter-name>`
          - azure-kv:    Azure Key Vault. Path format: `secret://<vault-name>/secrets/<name>[/<version>]`
          - cosmian-kms: Another Cosmian KMS server (KMIP Get). Path format: `secret://<host>[:<port>]/<object-id>`

          [env: KMS_SECRET_BACKEND=]

      --vault-addr <VAULT_ADDR>
          [env: VAULT_ADDR=]
          [default: http://127.0.0.1:8200]

      --vault-token <VAULT_TOKEN>
          [env: VAULT_TOKEN=]
          [default: ""]

      --aws-access-key-id <AWS_ACCESS_KEY_ID>
          [env: AWS_ACCESS_KEY_ID=]
          [default: ""]

      --aws-secret-access-key <AWS_SECRET_ACCESS_KEY>
          [env: AWS_SECRET_ACCESS_KEY=]
          [default: ""]

      --aws-session-token <AWS_SESSION_TOKEN>
          [env: AWS_SESSION_TOKEN=]

      --azure-tenant-id <AZURE_TENANT_ID>
          [env: AZURE_TENANT_ID=]
          [default: ""]

      --azure-client-id <AZURE_CLIENT_ID>
          [env: AZURE_CLIENT_ID=]
          [default: ""]

      --azure-client-secret <AZURE_CLIENT_SECRET>
          [env: AZURE_CLIENT_SECRET=]
          [default: ""]

      --cosmian-kms-secret-token <COSMIAN_KMS_SECRET_TOKEN>
          [env: COSMIAN_KMS_SECRET_TOKEN=]

      --cosmian-kms-insecure-certs
          [env: COSMIAN_KMS_INSECURE_CERTS=]

      --jwks-endpoint-enabled
          Enable the `GET /.well-known/jwks.json` endpoint.

          When set, the server publicly exposes all active public keys whose
          `CryptographicUsageMask` includes `Verify` as a RFC 7517 JSON Web Key Set.
          The endpoint is **unauthenticated** — no credentials are required to fetch it,
          and no authentication middleware is applied. Defaults to `false`.

          [env: KMS_JWKS_ENDPOINT_ENABLED=]

      --jwks-endpoint-max-keys <JWKS_ENDPOINT_MAX_KEYS>
          Maximum number of public keys returned in a single JWKS response.

          When the server holds more eligible keys than this limit, the response is
          truncated and an `X-JWKS-Truncated: true` header is added to signal consumers.
          Increase this value if your deployment performs frequent key rotation and all
          overlapping verification keys must be simultaneously discoverable.

          [env: KMS_JWKS_ENDPOINT_MAX_KEYS=]
          [default: 50]

      --jwks-endpoint-auto-tag
          Automatically tag key pairs created via the REST crypto API for JWKS inclusion.

          When `true` (the default), every key pair created via `POST /v1/crypto/keys`
          receives the `"jwks"` tag and immediately appears in
          `GET /.well-known/jwks.json`.

          Set to `false` to disable this behaviour globally.  Operators must then
          manually tag each public key via `POST /v1/crypto/keys/{kid}/tags` before
          it is published in the JWKS document.

          This setting has no effect on keys created directly through the KMIP protocol.

          [env: KMS_JWKS_ENDPOINT_AUTO_TAG=]

      --vault-api-enabled
          Enable the Vault-compatible `/v1/transit/` and `/v1/<vault_pki_mount>/` scopes.

          Defaults to `false`. Set to `true` to enable the Vault-compatible API. Requires `vault_auth_verifier_url` to be set.

          [env: KMS_VAULT_API_ENABLED=]

      --vault-auth-verifier-url <VAULT_AUTH_VERIFIER_URL>
          Base URL of the token verifier: a Cosmian Auth Verifier or an OpenBao/Vault server.

          The KMS validates `X-Vault-Token` with `GET <url>/v1/auth/token/lookup-self` and forwards `/v1/auth/*` (logins) to `<url>/v1/auth/*`. With the Auth Verifier, requires the version that serves `/v1/auth/*`.

          Required when `vault_api_enabled = true`. Example: `https://auth.example.com`

          [env: KMS_VAULT_AUTH_VERIFIER_URL=]

      --vault-auth-verifier-ca-cert <VAULT_AUTH_VERIFIER_CA_CERT>
          Path to a PEM-encoded CA certificate used to verify the auth-verifier's TLS certificate.

          Optional. When set, the KMS will trust this CA when connecting to `vault_auth_verifier_url`. Useful when auth-verifier uses a self-signed or private CA certificate.

          [env: KMS_VAULT_AUTH_VERIFIER_CA_CERT=]

      --vault-auth-verifier-accept-invalid-certs
          Skip TLS certificate verification when calling the auth-verifier.

          **Security warning**: only set this to `true` in test or development environments. In production, use `vault_auth_verifier_ca_cert` to provide the correct CA certificate. Defaults to `false`.

          [env: KMS_VAULT_AUTH_VERIFIER_ACCEPT_INVALID_CERTS=]

      --vault-transit-mount <VAULT_TRANSIT_MOUNT>
          Vault transit mount name used by the `/v1/<mount>/keys/…` routes.

          Transit keys are served at `/v1/<vault_transit_mount>/keys/<name>`.
          Defaults to `"transit"`.

          [env: KMS_VAULT_TRANSIT_MOUNT=]
          [default: transit]

      --vault-pki-mount <VAULT_PKI_MOUNT>
          Vault PKI mount name used by the `/v1/<mount>/root/sign-intermediate` route.

          Defaults to `"pki"`.

          [env: KMS_VAULT_PKI_MOUNT=]
          [default: pki]

      --vault-pki-ca-key-label <VAULT_PKI_CA_KEY_LABEL>
          KMIP label of the KMS key used as the intermediate CA signing key for the PKI engine.

          The key must already exist in the KMS (create with `ckms ec keys create --tag <label>`).
          Defaults to `"vault_pki_ca"`.

          [env: KMS_VAULT_PKI_CA_KEY_LABEL=]
          [default: vault_pki_ca]

      --vault-token-cache-ttl-secs <VAULT_TOKEN_CACHE_TTL_SECS>
          Lifetime of vault token validation cache entries in seconds.

          Successful `lookup-self` responses from the auth-verifier are cached
          for this duration to reduce round-trips on every transit/PKI request.
          Set to `0` to disable caching. Defaults to `30`.

          [env: KMS_VAULT_TOKEN_CACHE_TTL_SECS=]
          [default: 30]

      --kv-enabled
          Enable the Vault KV v2-compatible `/<kv_mount>/` scope.

          Defaults to `false`.

          [env: KMS_KV_ENABLED=]

      --kv-mount <KV_MOUNT>
          KV mount name used by the `/<kv_mount>/data/*` and `/<kv_mount>/metadata/*` routes.

          Mirrors `vault_transit_mount`/`vault_pki_mount`. Defaults to `"kv"`.

          [env: KMS_KV_MOUNT=]
          [default: kv]

      --kv-ttl-check-interval-secs <KV_TTL_CHECK_INTERVAL_SECS>
          Interval, in seconds, between KV TTL-expiry sweeps (destroys secret versions whose `options.ttl` has elapsed). `0` disables the sweep. Defaults to `30`

          [env: KMS_KV_TTL_CHECK_INTERVAL_SECS=]
          [default: 30]

      --audit-enable
          Enable the structured audit event pipeline.

          When disabled (the default) no audit file is created and no background writer task is spawned.  The value can also be toggled at config-file level (`[audit] enable = true`).

          [env: KMS_AUDIT_ENABLE=]

      --audit-file-path <AUDIT_FILE_PATH>
          Path to the JSONL audit log file.

          When `--audit-enable` is set and this option is omitted, the file
          defaults to `<root-data-path>/audit.jsonl`.

          [env: KMS_AUDIT_FILE_PATH=]

      --audit-file-max-size-bytes <AUDIT_FILE_MAX_SIZE_BYTES>
          Stops all further writes once the audit file reaches this many bytes.

          The event that would reach this size is replaced by a final
          `audit:size-cap-reached` event. Later events are dropped according to
          `--audit-failure-mode` until the log is remediated and the KMS is restarted.

          Omitted (the default) means unlimited. Must be > 0 when set.

          [env: KMS_AUDIT_FILE_MAX_SIZE_BYTES=]

      --audit-postgres-url <AUDIT_POSTGRES_URL>
          `PostgreSQL` connection URL for the audit database.

          When set, audit events are written to this `PostgreSQL` database instead of the
          JSONL file — backend selection is config-time only, based solely on whether this
          is set; there is no runtime fallback between the two: a connectivity failure at
          startup still aborts the server. If `--audit-file-path` is also set, it is only
          used to log a warning that it's ignored (or, on connection failure, that it is
          NOT used as a fallback). This database MUST be a different database than the
          main object-storage database (`--database-url`) when that database is also
          `PostgreSQL` — the server refuses to start otherwise, since sharing one database
          would let the KMS's own object-store role bypass the audit database's
          append-only grants.

          [env: KMS_AUDIT_POSTGRES_URL=]

      --audit-instance-id <AUDIT_INSTANCE_ID>
          Identifies this KMS instance's audit hash chain when using the `PostgreSQL`
          backend.

          Must be STABLE across restarts and UNIQUE per KMS instance sharing the same audit
          database — a second instance reusing an `instance_id` is rejected at startup by an
          advisory-lock check, before any event is written. Required (no default) when
          `--audit-postgres-url` is set. Kubernetes deployments should set this from the
          `StatefulSet` ordinal or the downward API, not an ephemeral pod hostname.

          [env: KMS_AUDIT_INSTANCE_ID=]

      --audit-channel-capacity <AUDIT_CHANNEL_CAPACITY>
          Capacity of the bounded in-memory channel between request threads and the
          audit writer task.

          When the channel is full, incoming events are dropped (non-blocking) and
          an `error!` is logged.  Each event is ≈500 B, so the default (4 096 × 500 B
          ≈ 2 MiB) absorbs short bursts without blocking request threads.

          Must be ≥ 1.  Raise this value if you see `"AuditFileStore: channel full"`
          in the server log under sustained high load.

          [env: KMS_AUDIT_CHANNEL_CAPACITY=]
          [default: 4096]

      --audit-trusted-proxy-cidrs <AUDIT_TRUSTED_PROXY_CIDRS>
          Only set this if the KMS sits behind a reverse proxy or load balancer.

          When set, `X-Forwarded-For` is trusted only if the direct TCP peer is one of the
          proxy addresses listed here; the client address is then the rightmost entry that is
          not itself a listed proxy. It is recorded as the audit `client_ip` and keys the EST/SCEP
          failed-authentication lockout. This must be scoped to your proxy's own address(es) —
          trusting it from any peer lets a remote attacker forge `client_ip` in the audit trail.

          Format: comma-separated IP addresses or CIDR blocks, e.g.
          `"10.0.0.0/8,172.16.0.0/12"`. Single IPs can be expressed as `/32` (IPv4)
          or `/128` (IPv6).

          [env: KMS_AUDIT_TRUSTED_PROXY_CIDRS=]

      --audit-failure-mode <AUDIT_FAILURE_MODE>
          What to do when an audit event cannot be queued (channel full or writer dead).

          `continue` (default): log the error, keep serving normally.
          `reject`: return HTTP 503 to the client. The KMIP operation has already
          executed at this point — this signals that its outcome was not recorded,
          it does not prevent the operation from completing.

          Possible values:
          - continue: Log the error and keep serving — no service disruption (default)
          - reject:   Return 503 to the client when the event could not be queued

          [env: KMS_AUDIT_FAILURE_MODE=]
          [default: continue]

      --audit-fail-closed
          Fail-closed audit: refuse any operation whose audit record cannot be stored.

          When set, every request first writes an `audit:intent` record and waits for it
          to be durably stored (file `fsync` / PostgreSQL commit). If that fails, the server
          returns HTTP 503 / KMIP `OperationFailed` and runs nothing. The outcome record is
          then awaited too. The server refuses to start on a broken audit hash chain.
          This supersedes `--audit-failure-mode`.

          [env: KMS_AUDIT_FAIL_CLOSED=]

      --audit-max-backlog <AUDIT_MAX_BACKLOG>
          Audit backlog (queued writer messages) at which `/health` reports the audit
          pipeline as down.

          `0` (the default) means the full `--audit-channel-capacity`. Otherwise it must be
          between 1 and `--audit-channel-capacity`.

          [env: KMS_AUDIT_MAX_BACKLOG=]
          [default: 0]

      --audit-signing-key <AUDIT_SIGNING_KEY>
          UID of the private key that signs checkpoints (EC, RSA, Ed25519 or ML-DSA).

          EC keys sign with ECDSA over SHA-256; ML-DSA keys (FIPS 204) sign the raw message.
          Setting it enables checkpoints. The key must be usable for Sign by the server's
          default username (`--default-username`). Verify with `ckms audit verify
          --checkpoint-key <public key PEM>`.

          [env: KMS_AUDIT_SIGNING_KEY=]

      --audit-checkpoint-events <AUDIT_CHECKPOINT_EVENTS>
          Write a checkpoint after this many audit events.

          [env: KMS_AUDIT_CHECKPOINT_EVENTS=]
          [default: 1000]

      --audit-checkpoint-seconds <AUDIT_CHECKPOINT_SECONDS>
          Write a checkpoint at least this often (seconds) when new events exist.

          [env: KMS_AUDIT_CHECKPOINT_SECONDS=]
          [default: 300]

      --audit-tsa-url <AUDIT_TSA_URL>
          URL of an RFC 3161 time-stamping authority; each checkpoint signature is
          timestamped through it. Requires `--audit-signing-key`.

          [env: KMS_AUDIT_TSA_URL=]

      --events-enable
          Publish key and certificate lifecycle events (created, activated, rotated, revoked,
          destroyed, expiring) to webhooks. Requires `--events-signing-secret`.

          [env: KMS_EVENTS_ENABLE=]

      --events-signing-secret <EVENTS_SIGNING_SECRET>
          Hex-encoded secret of at least 32 bytes that signs the webhook payloads
          (HMAC-SHA256, `X-KMS-Signature` header). The signing key of an API subscription is
          derived from it, so no signing key is stored in the database. Generate with
          `openssl rand -hex 32`.

          [env: KMS_EVENTS_SIGNING_SECRET=]

      --events-webhook-url <EVENTS_WEBHOOK_URLS>
          Webhook URLs that receive every event, in addition to the subscriptions created
          through the API. The `n`-th URL (from 0) is signed with the key derived from the signing
          secret by NIST SP 800-108r1 counter mode (HMAC-SHA256, label `cosmian-kms-events-v1`,
          context `config:<n>`, 256 bits). The flag and the environment variable split on `,`:
          set a URL containing `,` in the TOML `webhook_urls` array instead.

          [env: KMS_EVENTS_WEBHOOK_URL=]

      --events-allow-insecure-targets
          Allow `http://` webhooks and webhooks on private, loopback, link-local or internal host
          names (also checked at delivery time).
          Off by default: a webhook is a server-side request and must not reach internal services.

          [env: KMS_EVENTS_ALLOW_INSECURE_TARGETS=]

      --events-max-attempts <EVENTS_MAX_ATTEMPTS>
          Delivery attempts per event and webhook before the event is dead-lettered.

          [env: KMS_EVENTS_MAX_ATTEMPTS=]
          [default: 5]

      --events-retry-initial-delay-ms <EVENTS_RETRY_INITIAL_DELAY_MS>
          Delay before the first retry (milliseconds); it doubles on every retry, up to 5 minutes.

          [env: KMS_EVENTS_RETRY_INITIAL_DELAY_MS=]
          [default: 1000]

      --events-request-timeout-seconds <EVENTS_REQUEST_TIMEOUT_SECONDS>
          Timeout of one delivery attempt (seconds).

          [env: KMS_EVENTS_REQUEST_TIMEOUT_SECONDS=]
          [default: 10]

      --events-dead-letter-retention-days <EVENTS_DEAD_LETTER_RETENTION_DAYS>
          Days a dead letter is kept in the database.

          [env: KMS_EVENTS_DEAD_LETTER_RETENTION_DAYS=]
          [default: 30]

      --events-certificate-expiry-warning-days <EVENTS_CERTIFICATE_EXPIRY_WARNING_DAYS>
          Warn this many days (comma-separated, each a threshold) before an active or pre-active
          certificate expires: one `expiring` event per certificate and threshold, published by the
          certificate expiry scan.

          [env: KMS_EVENTS_CERTIFICATE_EXPIRY_WARNING_DAYS=]
          [default: 30,7,1]

      --events-certificate-expiry-scan-hours <EVENTS_CERTIFICATE_EXPIRY_SCAN_HOURS>
          Hours between two certificate expiry scans; 0 disables the scan (the discovery
          endpoint `GET /certificates` stays available).

          [env: KMS_EVENTS_CERTIFICATE_EXPIRY_SCAN_HOURS=]
          [default: 24]

      --crl-default-validity-days <CRL_DEFAULT_VALIDITY_DAYS>
          Default CRL validity period in days for CA certificates managed by this server.

          When a CRL is generated without an explicit validity override (e.g., via
          `GET /certificates/{id}/crl?validity_days=N`), this value is used.

          This value is in whole days (minimum 1 day / 24 h); enterprise PKIs commonly
          use 7–28 days. Avoid the practical minimum of 1 day unless
          `crl_refresh_overlap_hours` is also lowered below 24: a 1-day CRL satisfies
          the default 24-hour refresh-overlap condition immediately after creation,
          causing the hourly scheduler to continuously re-sign it.

          Valid range: 1–365 when set via the CLI flag.
          Default: 7.

          This range is enforced by clap's argument parser only; it is not
          currently re-validated when the value comes from a TOML config file, so
          a value outside 1–365 in `kms.toml` is silently accepted.

          [default: 7]

      --crl-refresh-check-hours <CRL_REFRESH_CHECK_HOURS>
          How often (in hours) the background CRL refresh scheduler wakes up to
          check whether any stored CRL needs to be regenerated.

          Set to 0 to disable the background scheduler entirely.
          When disabled, CRLs are only refreshed on certificate revocation events.

          The scheduler is only spawned when `kms_public_url` is ALSO configured
          (the CDP endpoint must be active); with `kms_public_url` unset, this
          setting has no effect and CRLs are only refreshed on revocation events,
          which can allow an expired CRL to be served in the meantime.

          Default: 1 (wake up hourly).

          [default: 1]

      --crl-refresh-overlap-hours <CRL_REFRESH_OVERLAP_HOURS>
          CRL overlap window in hours.

          The background scheduler regenerates a CRL when its `nextUpdate` timestamp
          is within this many hours of the current time.  This prevents relying parties
          from seeing an expired CRL during the window between expiry and the next
          revocation-triggered regeneration.

          Analogy: EJBCA "CRL Overlap Time" (default 10 % of validity); AWS PCA uses
          a 1-day overlap by default.

          Default: 24 (regenerate 24 hours before expiry).

          [default: 24]

      --crl-revocation-check-minutes <CRL_REVOCATION_CHECK_MINUTES>
          How often (in minutes) the background CRL scheduler checks, between two
          `crl_refresh_check_hours` runs, that every stored CRL lists exactly the
          certificates revoked in the database, and regenerates one that does not.

          This bounds how long a CRL can miss a revocation that reached this node by
          replication: a revocation served by a follower region, or a CRL published by a
          leader that restarted before its database caught up. Each check reads the
          revoked certificates of every issuer that has a stored CRL.

          When non-zero, the scheduler also skips its run at startup: its first run
          comes one check period later, so that a node does not regenerate CRLs from a
          database that has not caught up with replication yet. A value above
          `crl_refresh_check_hours` is capped at it.

          0 disables both: the scheduler then runs at startup and every
          `crl_refresh_check_hours` only.
          Has no effect when the scheduler itself is disabled (see
          `crl_refresh_check_hours`) or on a `follower` region.

          Valid range: 0–1440 when set via the CLI flag.
          Default when unset: 5 when `region_id` is set or on a `follower` region (ready if
          it is promoted), 0 otherwise, so a single-region server keeps its startup run and
          hourly schedule. The check runs on the leader only: a multi-region leader without
          `region_id` gets 0 and must set the value explicitly.

      --ocsp-enabled
          Enable the OCSP responder endpoint at `GET /ocsp/{encoded_request}` and `POST /ocsp/`.

          When `false` (default) all `/ocsp/` routes return 404.

      --ocsp-ca-uid <OCSP_CA_UID>
          UID of the CA certificate object in the KMS.

          Used to verify that incoming OCSP requests are for certificates issued by
          this CA (by comparing issuer name hash and key hash), and to retrieve
          certificate states for revocation lookup.

          Must be set when `ocsp_enabled = true`.

      --ocsp-responder-cert-uid <OCSP_RESPONDER_CERT_UID>
          UID of the dedicated OCSP signing certificate (RFC 6960 §4.2.2.2 authorized responder).

          When set, OCSP responses are signed by this delegated key+certificate rather
          than the CA's own private key.  The referenced certificate MUST have:
          - `extKeyUsage: OCSPSigning` (OID 1.3.6.1.5.5.7.3.9)

          It SHOULD also have the `id-pkix-ocsp-nocheck` extension (OID
          1.3.6.1.5.5.7.48.1.5, RFC 6960 §4.2.2.2.1) — this is only one of three
          RFC-sanctioned ways to let relying parties check the responder certificate's
          own revocation status (the others being a CDP/AIA pointer, or local policy), so
          its absence is not required, only logged as a warning.

          The `OCSPSigning` requirement is enforced at request time: the server rejects
          the delegated certificate (and refuses to sign) if it is missing.

          The referenced key is loaded into an in-process OpenSSL key for signing;
          this path does not currently dispatch to `kms.crypto_oracles`, so a
          non-extractable HSM-resident key will fail here while an extractable key
          is exported from the HSM to sign.

          When unset, the CA's own private key is used (acceptable for small deployments;
          not recommended for production CAs where the signing key must stay offline).

      --ocsp-cache-ttl-secs <OCSP_CACHE_TTL_SECS>
          OCSP response validity period in seconds (`thisUpdate` → `nextUpdate`).

          Determines how long a signed response may be cached by relying parties and
          CDN/proxy intermediaries per RFC 5019 §5.  Shorter values increase freshness;
          longer values reduce load on the KMS (and HSM) signing key.

          Default: 86400 (24 hours).

          [default: 86400]

      --ocsp-nonce-policy <OCSP_NONCE_POLICY>
          Nonce handling policy for OCSP responses (RFC 9654 §2.1).

          - `optional` (default): echo the nonce if present, proceed without one if absent.
          - `required`: reject requests that carry no nonce (returns `malformedRequest`).
          - `ignore`: never include a nonce in responses (suitable for pre-produced/cached responses).

          Per RFC 9654 §2.1, the responder MUST accept nonces of 16–128 octets and echo
          them verbatim.  Nonces shorter than 16 octets are silently ignored.

          [default: optional]

      --ocsp-include-cert-chain
          Include the signing certificate in OCSP `BasicResponse`s.

          Only the signer certificate itself is embedded — not its issuing chain.
          Set to `true` (default) when `ocsp_responder_cert_uid` is configured so that
          clients can verify the delegated responder's own certificate without an
          additional fetch; delegated responders whose signer chain includes
          intermediates the client does not already trust must distribute those
          intermediates out of band. Safe to set `false` when the CA signs responses
          directly.

          This is a bare CLI switch: passing `--ocsp-include-cert-chain` only ever
          sets it to `true` (already the default). To set it to `false`, use the
          `ocsp_include_cert_chain = false` key in the TOML config file instead.

      --ocsp-archive-cutoff-secs <OCSP_ARCHIVE_CUTOFF_SECS>
          Archive-cutoff extension value in seconds (RFC 6960 §4.4.4).

          When non-zero, the `id-pkix-ocsp-archive-cutoff` extension is added to each
          `BasicResponse` with value = now − `ocsp_archive_cutoff_secs`. This tells clients
          how far back the responder maintains revocation records.

          Set to 0 (default) to disable the extension.
          Typical values: 365 days = 31536000.

          [default: 0]

      --est-enabled
          Enable the EST endpoints under `/.well-known/est/`.

          When `false` (default) all `/.well-known/est/` routes return 404.

      --est-ca-uid <EST_CA_UID>
          UID of the CA certificate object in the KMS that signs EST-enrolled certificates.

          The CA private key must be linked to this certificate. Must be set when
          `est_enabled = true`. Certificates are issued as the reserved `[enrollment-service]`
          identity: the CA owner must grant it `certify` on this certificate and on its private
          key (plus `create` when `crypto_officer_users` is set). Issued certificates are owned by
          the CA owner.

      --est-require-client-cert <EST_REQUIRE_CLIENT_CERT>
          Require TLS client-certificate authentication for `/simpleenroll` (RFC 7030 §3.3.2).

          When `true` (default) initial enrollment is only accepted over mutual TLS.
          When `false`, HTTP Basic authentication (RFC 7030 §3.2.3) with
          `est_bootstrap_username` / `est_bootstrap_password` is accepted as a fallback for
          devices that have no certificate yet. `/simplereenroll` always requires a client
          certificate (RFC 7030 §4.2.2).

          [default: true]
          [possible values: true, false]

      --est-bootstrap-username <EST_BOOTSTRAP_USERNAME>
          Username accepted for HTTP Basic bootstrap authentication on `/simpleenroll`.

      --est-bootstrap-password <EST_BOOTSTRAP_PASSWORD>
          Password accepted for HTTP Basic bootstrap authentication on `/simpleenroll`.

          At least 8 characters. Prefer the `KMS_EST_BOOTSTRAP_PASSWORD` environment variable (or
          the configuration file) to the command line, where it is visible in the process list.

          [env: KMS_EST_BOOTSTRAP_PASSWORD]

      --est-template <EST_TEMPLATE>
          Name of the `[templates.<name>]` section whose issuance policy (key type and size,
          EKU, Subject/SAN patterns, validity) is enforced on EST enrollments.

          Required when `est_enabled = true`. The template must set `subject_cn_regex` (or
          `allow_any_identity = true`): the enrollment secret authenticates a class of devices,
          not the name a device asks for.

      --scep-enabled
          Enable the SCEP endpoint at `/scep`.

          When `false` (default) the `/scep` route returns 404.

      --scep-ca-uid <SCEP_CA_UID>
          UID of the CA certificate object in the KMS that signs SCEP-enrolled certificates.

          SCEP encrypts requests to the CA public key, so this MUST be an RSA CA whose private
          key is linked to the certificate. Must be set when `scep_enabled = true`.
          Certificates are issued as the reserved `[enrollment-service]` identity: the CA owner
          must grant it `certify` on this certificate and on its private key (plus `create` when
          `crypto_officer_users` is set). Issued certificates are owned by the CA owner.

      --scep-challenge-password <SCEP_CHALLENGE_PASSWORD>
          Shared secret a device must put in the PKCS#10 `challengePassword` attribute for an
          initial enrollment (`PKCSReq`). Must be set when `scep_enabled = true`.

          At least 8 characters. Prefer the `KMS_SCEP_CHALLENGE_PASSWORD` environment variable (or
          the configuration file) to the command line, where it is visible in the process list.

          [env: KMS_SCEP_CHALLENGE_PASSWORD]

      --scep-allow-renewal-without-challenge <SCEP_ALLOW_RENEWAL_WITHOUT_CHALLENGE>
          Accept `RenewalReq` messages signed with a still-valid certificate issued by the SCEP
          CA without requiring the challenge password (RFC 8894 §2.3, §2.4).

          When `false` (default), renewal requests are rejected with `badRequest` and a device
          must re-enroll with the challenge password. Set to `true` only if every certificate
          issued by the SCEP CA may be renewed by whoever holds its private key.

          [default: false]
          [possible values: true, false]

      --scep-template <SCEP_TEMPLATE>
          Name of the `[templates.<name>]` section whose issuance policy (key type and size,
          EKU, Subject/SAN patterns, validity) is enforced on SCEP enrollments.

          Required when `scep_enabled = true`. The template must set `subject_cn_regex` (or
          `allow_any_identity = true`): the enrollment secret authenticates a class of devices,
          not the name a device asks for.

      --tsp-enabled
          Enable the Timestamping Authority endpoint at `POST /tsp`.

          When `false` (default) the `/tsp` route returns 404.

      --tsp-signing-key-uid <TSP_SIGNING_KEY_UID>
          UID of the TSA certificate in the KMS, or of its private key (an RSA or elliptic-curve
          key held by the KMS, not in an HSM). Must be set when `tsp_enabled = true`.

          The certificate must have an extended key usage whose only purpose is `timeStamping`,
          marked critical (RFC 3161 §2.3), for example one issued with
          `extendedKeyUsage = critical, timeStamping`, and be linked to the private key. The
          `sign` right on the private key is required of every caller; grant it to the users of
          the TSA. The certificate must not be a CA certificate: `cA`, `keyCertSign` and
          `cRLSign` are refused.

      --tsp-policy-oid <TSP_POLICY_OID>
          TSA policy OID, in dotted form, put in every token (RFC 3161 §2.4.2).

          A request that names another policy is refused. Use an OID of an arc you own.
          Must be set when `tsp_enabled = true`.

      --tsp-accuracy-seconds <TSP_ACCURACY_SECONDS>
          `accuracy.seconds` put in every token: how far the TSA clock may differ from UTC
          (RFC 3161 §2.4.2). `0` leaves the field out.

          [default: 1]

      --tsp-include-tsa-name <TSP_INCLUDE_TSA_NAME>
          Put the subject of the TSA certificate in the token (`TSTInfo.tsa`, RFC 3161 §2.4.2).

          [default: true]
          [possible values: true, false]

      --cmc-enabled
          Enable the CMC endpoint at `POST /cmc`.

          When `false` (default) the `/cmc` route returns 404.

      --cmc-ca-uid <CMC_CA_UID>
          UID of the CA certificate object in the KMS that signs the certificates issued through
          CMC and the CMC responses. Its private key must be linked to the certificate and held by
          the KMS (not a non-extractable HSM key). Must be set when `cmc_enabled = true`.

      --cmc-template <CMC_TEMPLATE>
          Name of the `[templates.<name>]` section whose issuance policy (key type and size,
          EKU, Subject/SAN patterns, validity) is enforced on every CMC certification request.

          Required when `cmc_enabled = true`. A PKCS#10 request may only ask for the extensions
          the template allows (no CA certificate), and every issued certificate carries the
          enrolled-certificate policy: it is never accepted as a KMS user.

  -h, --help
          Print help (see a summary with '-h')

  -V, --version
          Print version
```
