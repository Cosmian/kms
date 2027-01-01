# Log Call-Site Directory

This page lists every production log call-site across all Eviden KMS components,
grouped by domain and crate.

It is not listed in the navigation menu but is accessible via
It is not listed in the navigation menu but is accessible via
[Logging and telemetry](./logging.md).

## How to read this page

The index is organised by usage-domains. Within each domain, each table covers one crate (the UI section is an exception). All tables, ui included, have 5 columns:

| Column        | Meaning                                                    |
| ------------- | ---------------------------------------------------------- |
| **Level**     | `error` `warn` `info` `debug` `trace`                      |
| **Message**   | Constant log string; interpolated values shown as `{name}` |
| **File**      | Source file relative to the crate root                     |
| **Variables** | Each `{name}` — description; `—` when none                 |
| **Notes**     | Reserved for security flags and operator guidance          |

Rows are ordered by severity (`error` → `warn` → `info` → `debug` → `trace`), then
alphabetically by message. Test files are excluded.

> **Tip:** The level filter defaults to `error`.
> Switching to `all` or `trace` reveals hundreds of rows and the page will become long.

---

## Domain: KMS Server

### `cosmian_kms_server`

Crate path: `crate/server`
`RUST_LOG` target: `cosmian_kms_server`

| Level | Message | File | Variables | Notes |
|---|---|---|---|---|
| `error` | `Authentication method configured, but no authentication provided` | `src/middlewares/ensure_auth.rs` | - | Returns 401. Check middleware stack - auth is configured but no bearer/cert/API-token was sent. |
| `error` | `API token authentication: the API token key could not be read from the database: {e}` | `src/middlewares/api_token/api_token_middleware.rs` | `e`: database error | Returns 503. The API token key could not be read - check database connectivity, then the stored API token key object. |
| `error` | `AWS XKS Sigv4 middleware should not be enabled if the aws_xks_params are not set` | `src/routes/aws_xks/sigv4_middleware.rs` | - | Server misconfiguration - enable XKS routes only when `aws_xks_params` is set. |
| `error` | `Error handling socket client: {}` | `src/socket_server.rs` | - | Unix socket handler crashed. The server continues running. |
| `error` | `Failed to open index.html: {e:?}` | `src/start_kms_server.rs` | `e`: caught error | UI not served - verify `ui_index_html_folder` points to a built UI artifact. |
| `error` | `Socket server failed to acquire write lock for stop request: {}` | `src/socket_server.rs` | - | Internal threading issue on shutdown. Server may need SIGTERM if it hangs. |
| `error` | `Socket server failed to connect to itself: {}` | `src/socket_server.rs` | - | Internal stop-signal socket unreachable. Port may be in use by another process. |
| `error` | `Socket server failed to get local address for stop signal` | `src/socket_server.rs` | - | Network/IPC failure. Check connectivity and port availability. |
| `error` | `Socket server failed to write stop request` | `src/socket_server.rs` | - | Network/IPC failure. Check connectivity and port availability. |
| `error` | `Socket server stop signal contained error: {}` | `src/socket_server.rs` | - | Stop channel returned an error. Inspect the formatted error value. |
| `error` | `Windows service failed: {e}` | `src/windows_service.rs` | `e`: caught error | Fatal Windows service error, logged to the rolling log file when logging had started. The service stops with service-specific exit code 1 (`sc query CosmianKMS`; System event log). Run the service command line from an elevated console to see errors raised before logging starts. |
| `error` | `{:?} {} 401 unauthorized: Client and server authentication tokens mismatch` | `src/middlewares/api_token/api_token_auth.rs` | - | API token mismatch - rotate the `kms_api_token_id` / `kms_api_token` config values. |
| `error` | `{status_code} - {message}` | `src/routes/mod.rs` | `status_code`: HTTP status code<br>`message`: human-readable message text | Unhandled HTTP error response emitted to the client. |
| `error` | `{}` | `src/start_kms_server.rs` | - | Catch-all error log. Inspect the formatted value for the actual error. |
| `warn` | `Activate: object {} is already Active, rejecting` | `src/core/operations/activate.rs` | - | - |
| `warn` | `AWS XKS create: key {uid} already exists (ignoring creation).` | `src/routes/aws_xks/key_metadata.rs` | `uid`: KMIP object UID | - |
| `warn` | `Azure EKM client authentication is disabled, this should only be done in tests, and won't work for production environments.` | `src/routes/azure_ekm/mod.rs` | - | - |
| `warn` | `Fetch JWKS: {e}` | `src/middlewares/jwt/jwks.rs` | `e`: caught error | - |
| `warn` | `Socket server: connection failed: {e}` | `src/socket_server.rs` | `e`: caught error | - |
| `warn` | `UI folder invalid or Linux default detected, falling back to: {fallback:#?}` | `src/config/params/server_params.rs` | `fallback`: fallback UI folder path | - |
| `warn` | `{:?} {} 401 unauthorized: bad JWT` | `src/middlewares/jwt/jwt_token_auth.rs` | - | - |
| `warn` | `{error:?}` | `src/middlewares/jwt/jwt_token_auth.rs` | `error`: error detail | ×2 in this file |
| `warn` | `{status_code} - {message}` | `src/routes/mod.rs` | `status_code`: HTTP status code<br>`message`: human-readable message text | - |
| `warn` | `{status} - {}` | `src/routes/jose/error.rs` | `status`: HTTP response status | - |
| `info` | `AUTHENTICATION token: {:?}` | `src/routes/google_cse/jwt.rs` | - | - |
| `info` | `AUTHORIZATION token headers: {:?}` | `src/routes/google_cse/jwt.rs` | - | - |
| `info` | `AUTHORIZATION token: {:?}` | `src/routes/google_cse/jwt.rs` | - | - |
| `info` | `azure EKM API enabled at {}` | `src/routes/azure_ekm/mod.rs` | - | - |
| `info` | `Command line / file config: {clap_config:#?}` | `src/startup.rs` | `clap_config`: parsed CLI configuration | - |
| `info` | `Creating key pair for certification - private key: {sk_uid}, public key: {pk_uid}` | `src/core/operations/certify/resolve_subject.rs` | `sk_uid`: private key UID<br>`pk_uid`: public key UID | - |
| `info` | `Destroyed object` | `src/core/operations/destroy.rs` | - | - |
| `info` | `Exported object of type: {}` | `src/core/operations/export_get.rs` | - | - |
| `info` | `Extracted IDP Configs: {:#?}` | `src/config/command_line/idp_auth_config.rs` | - | - |
| `info` | `Feature Test enabled` | `src/main.rs` | - | - |
| `info` | `Found Google CSE migration key, importing it.` | `src/start_kms_server.rs` | - | - |
| `info` | `GET /access/list/{object_id} {user}` | `src/routes/access.rs` | `object_id`: KMIP object UID<br>`user`: authenticated user identity | - |
| `info` | `GET /access/obtained {user}` | `src/routes/access.rs` | `user`: authenticated user identity | - |
| `info` | `GET /access/owned {user}` | `src/routes/access.rs` | `user`: authenticated user identity | - |
| `info` | `GET /certs` | `src/routes/google_cse/mod.rs` | - | - |
| `info` | `GET /download-cli {}` | `src/routes/mod.rs` | - | - |
| `info` | `GET /google_cse/status {}` | `src/routes/google_cse/mod.rs` | - | - |
| `info` | `GET /health {}` | `src/routes/health.rs` | - | - |
| `info` | `GET /hsm/status {}` | `src/routes/mod.rs` | - | - |
| `info` | `GET /me {user}` | `src/routes/access.rs` | `user`: authenticated user identity | - |
| `info` | `GET /server-info {}` | `src/routes/mod.rs` | - | - |
| `info` | `GET /version {}` | `src/routes/mod.rs` | - | - |
| `info` | `GET /version {}` | `src/routes/ms_dke/mod.rs` | - | - |
| `info` | `Key pair created for certification` | `src/core/operations/certify/resolve_subject.rs` | - | - |
| `info` | `KMIP Request message with {} operation(s): {:?}` | `src/core/operations/message.rs` | - | - |
| `info` | `KMS Server configuration: {server_params:#?}` | `src/start_kms_server.rs` | `server_params`: server configuration (debug display) | - |
| `info` | `Load default provider` | `src/openssl_providers.rs` | - | - |
| `info` | `Load FIPS provider` | `src/openssl_providers.rs` | - | - |
| `info` | `Load legacy provider` | `src/openssl_providers.rs` | - | - |
| `info` | `No migration key found, creating new RSA keypair.` | `src/start_kms_server.rs` | - | - |
| `info` | `OpenSSL version: {ossl_version}, in {ossl_dir}, number: {ossl_number:x}` | `src/startup.rs` | `ossl_version`: OpenSSL version string<br>`ossl_dir`: OpenSSL modules directory<br>`ossl_number`: OpenSSL version number (hex) | - |
| `info` | `POST /access/grant` | `src/routes/access.rs` | - | - |
| `info` | `POST /access/revoke` | `src/routes/access.rs` | - | - |
| `info` | `POST /aws/kms/xks/v1/health - request id {} - operation {}` | `src/routes/aws_xks/health_status.rs` | - | - |
| `info` | `POST /ekm/info api-version={} user={}` | `src/routes/azure_ekm/mod.rs` | - | - |
| `info` | `POST /ekm/{}/metadata api-version={} user={}` | `src/routes/azure_ekm/mod.rs` | - | - |
| `info` | `POST /ekm/{}/unwrapkey alg={:?} api-version={} user={}` | `src/routes/azure_ekm/mod.rs` | - | - |
| `info` | `POST /ekm/{}/wrapkey alg={:?} api-version={} user={}` | `src/routes/azure_ekm/mod.rs` | - | - |
| `info` | `POST /google_cse/delegate: not implemented yet` | `src/routes/google_cse/mod.rs` | - | - |
| `info` | `POST /google_cse/wrapprivatekey: not implemented yet` | `src/routes/google_cse/mod.rs` | - | - |
| `info` | `POST /google_cse/{info_msg}` | `src/routes/google_cse/mod.rs` | `info_msg`: route info message | - |
| `info` | `POST /kms/xks/v1/keys/{key_id}/decrypt - operation: {} - id: {} - user: {}` | `src/routes/aws_xks/encrypt_decrypt/decrypt_.rs` | `key_id`: XKS key identifier | - |
| `info` | `POST /kms/xks/v1/keys/{key_id}/encrypt - operation: {} - id: {} - user: {}` | `src/routes/aws_xks/encrypt_decrypt/encrypt_.rs` | `key_id`: XKS key identifier | - |
| `info` | `POST /kms/xks/v1/keys/{key_id}/metadata - operation: {} - id: {} - user: {}` | `src/routes/aws_xks/key_metadata.rs` | `key_id`: XKS key identifier | - |
| `info` | `Refreshing JWKS` | `src/middlewares/jwt/jwks.rs` | - | - |
| `info` | `Response TTLV: {ttlv:?}` | `src/routes/kmip/handlers.rs` | `ttlv`: TTLV-encoded response | - |
| `info` | `Revoked object type: {}` | `src/core/operations/revoke.rs` | - | - |
| `info` | `RSA Keypair for Google CSE already exists (detected by UNIQUE constraint). Continuing without error.` | `src/start_kms_server.rs` | - | - |
| `info` | `RSA Keypair for Google CSE already exists (pre-check).` | `src/start_kms_server.rs` | - | - |
| `info` | `RSA Keypair for Google CSE already exists.` | `src/start_kms_server.rs` | - | - |
| `info` | `RSA Keypair for Google CSE created.` | `src/start_kms_server.rs` | - | - |
| `info` | `Server started with --info. Exiting` | `src/main.rs` | - | - |
| `info` | `Serving index.html from {}` | `src/start_kms_server.rs` | - | - |
| `info` | `Serving UI from {}` | `src/start_kms_server.rs` | - | - |
| `info` | `Socket server listening on {}` | `src/socket_server.rs` | - | - |
| `info` | `Socket server shutting down due to stop request` | `src/socket_server.rs` | - | - |
| `info` | `Socket server stop signal sent` | `src/socket_server.rs` | - | - |
| `info` | `Starting the HTTPS KMS server...` | `src/start_kms_server.rs` | - | - |
| `info` | `Windows service received Stop signal, shutting down...` | `src/windows_service.rs` | - | - |
| `info` | `Windows service reporting Running to SCM` | `src/windows_service.rs` | - | - |
| `info` | `{}` | `src/startup.rs` | - | - |
| `debug` | `<== encrypted {} ciphertexts` | `src/core/operations/encrypt.rs` | - | - |
| `debug` | `==> encrypting {} clear texts` | `src/core/operations/encrypt.rs` | - | - |
| `debug` | `[metrics-cron] Failed to build runtime: {}` | `src/cron.rs` | - | - |
| `debug` | `[metrics-cron] Shutdown signal received; stopping cron thread` | `src/cron.rs` | - | - |
| `debug` | `[OK] base64 of encrypted_dek has been removed` | `src/routes/google_cse/operations.rs` | - | - |
| `debug` | `[OK] recovered private_key DER bytes (len: {}). Perform RSA decryption` | `src/routes/google_cse/operations.rs` | - | - |
| `debug` | `[{idx}] Certificate carries id-ce-noRevAvail (RFC 9608): skipping CRL check` | `src/core/operations/validate.rs` | `idx`: certificate index in validation chain | - |
| `debug` | `[{idx}] Verifying certificate: subject: {:?}` | `src/core/operations/validate.rs` | `idx`: certificate index in validation chain | - |
| `debug` | `Access granted on {}` | `src/routes/access.rs` | - | - |
| `debug` | `Access revoke for {}` | `src/routes/access.rs` | - | - |
| `debug` | `Activate: object {} current state = {:?}` | `src/core/operations/activate.rs` | - | - |
| `debug` | `AES-GCM decryption failed (expected for implicit rejection): {e}` | `src/routes/jose/aes_gcm.rs` | `e`: caught error | - |
| `debug` | `algorithm: {ca:?}, ciphertext length: {}` | `src/core/operations/encrypt.rs` | `ca`: cryptographic algorithm | - |
| `debug` | `allocation_size: {allocation_size}` | `src/routes/google_cse/operations.rs` | `allocation_size`: allocated buffer size | ×2 in this file |
| `debug` | `API token authentication failed: {e:?}` | `src/middlewares/api_token/api_token_middleware.rs` | `e`: caught error | - |
| `debug` | `Authentication token check: validation disabled` | `src/routes/google_cse/operations.rs` | - | - |
| `debug` | `Building and signing certificate` | `src/core/operations/certify/build_certificate.rs` | - | - |
| `debug` | `check algorithm` | `src/routes/google_cse/operations.rs` | - | - |
| `debug` | `Client certificate authentication failed: {e:?}` | `src/middlewares/tls_auth.rs` | `e`: caught error | - |
| `debug` | `computing resource_key_hash` | `src/routes/google_cse/operations.rs` | - | - |
| `debug` | `Configuration TOML: {conf_str}` | `src/config/command_line/clap_config.rs` | `conf_str`: configuration TOML string | ×2 in this file |
| `debug` | `create_user_decryption_key_: Access Policy: {access_policy:?}` | `src/core/cover_crypt/create_user_decryption_key.rs` | `access_policy`: Covercrypt access policy expression | - |
| `debug` | `CSE Error: {:?}` | `src/routes/google_cse/mod.rs` | - | - |
| `debug` | `decode encrypted_dek` | `src/routes/google_cse/operations.rs` | - | - |
| `debug` | `decrypt private key` | `src/routes/google_cse/operations.rs` | - | - |
| `debug` | `decrypt_bulk: ==> decrypted {} plaintexts` | `src/core/operations/decrypt.rs` | - | - |
| `debug` | `decrypt_bulk: ==> decrypting {} ciphertexts` | `src/core/operations/decrypt.rs` | - | - |
| `debug` | `Decryption Oracle for prefix: {prefix}, total ciphertext is {} bytes long` | `src/core/operations/decrypt.rs` | `prefix`: decryption oracle prefix bytes | - |
| `debug` | `DeriveKey operation completed successfully` | `src/core/operations/derive_key.rs` | - | - |
| `debug` | `DeriveKey operation starting` | `src/core/operations/derive_key.rs` | - | - |
| `debug` | `DeriveKey: No derivation data (info) provided for HKDF` | `src/core/operations/derive_key.rs` | - | - |
| `debug` | `DeriveKey: No iteration count provided for PBKDF2, using default` | `src/core/operations/derive_key.rs` | - | - |
| `debug` | `EKM Error: {:?}` | `src/routes/azure_ekm/error.rs` | - | - |
| `debug` | `Enable Google CSE JWT Authorization: {enable_google_cse_authentication}` | `src/start_kms_server.rs` | `enable_google_cse_authentication`: whether Google CSE JWT auth is on | - |
| `debug` | `encode base64 wrapped_dek` | `src/routes/google_cse/operations.rs` | - | - |
| `debug` | `encrypting with RSA {algorithm:?} {padding:?} hashing_fn:{hashing_fn:?} mgf1:{mgf1_hash_fn:?} label_len:{}` | `src/core/operations/encrypt.rs` | `algorithm`: cryptographic algorithm<br>`padding`: asymmetric padding scheme<br>`hashing_fn`: hash function<br>`mgf1_hash_fn`: MGF1 hash function | - |
| `debug` | `entering` | `src/routes/google_cse/jwt.rs` | - | - |
| `debug` | `entering` | `src/routes/google_cse/operations.rs` | - | ×9 in this file |
| `debug` | `exiting with success` | `src/routes/google_cse/operations.rs` | - | ×4 in this file |
| `debug` | `exiting with success: decrypt_size: {decrypt_size}` | `src/routes/google_cse/operations.rs` | `decrypt_size`: decrypted payload length | ×2 in this file |
| `debug` | `exiting with success: {}` | `src/routes/google_cse/operations.rs` | - | - |
| `debug` | `exporting private key with format: {:?}` | `src/core/operations/export_get.rs` | - | - |
| `debug` | `fetching {jwks_uri}` | `src/middlewares/jwt/jwks.rs` | `jwks_uri`: JWKS endpoint URL | - |
| `debug` | `from_rsa` | `src/routes/google_cse/operations.rs` | - | - |
| `debug` | `Get Attributes: available vendor attributes: [{}]` | `src/core/operations/attributes/get.rs` | - | - |
| `debug` | `Get Attributes: fallback vendor attribute match {}:{} from object attributes` | `src/core/operations/attributes/get.rs` | - | - |
| `debug` | `Get Attributes: no vendor attributes present on object` | `src/core/operations/attributes/get.rs` | - | - |
| `debug` | `Get Attributes: requested vendor attribute not found {}:{}` | `src/core/operations/attributes/get.rs` | - | - |
| `debug` | `Get Attributes: returning vendor attribute match {}:{}` | `src/core/operations/attributes/get.rs` | - | - |
| `debug` | `Get input certificates as bytes` | `src/core/operations/validate.rs` | - | - |
| `debug` | `get rsa public key on {current_kacls_url}` | `src/routes/google_cse/operations.rs` | `current_kacls_url`: current KACLS server URL | - |
| `debug` | `get_crl_bytes: exiting in success with {} CRLs` | `src/core/operations/validate.rs` | - | - |
| `debug` | `get_status` | `src/routes/google_cse/operations.rs` | - | - |
| `debug` | `Google CSE request authorized for user {authentication_email}` | `src/routes/google_cse/jwt.rs` | `authentication_email`: email from the authentication token | - |
| `debug` | `Imported object with uid: {}` | `src/core/operations/import.rs` | - | - |
| `debug` | `Importing leaf certificate with attributes: {}` | `src/core/operations/import.rs` | - | - |
| `debug` | `Importing PKCS12: private_key_id={:?}, leaf_certificate_id={:?}, chain={:?}` | `src/core/operations/import.rs` | - | - |
| `debug` | `JWT authentication failed: {e:?}` | `src/middlewares/jwt/jwt_middleware.rs` | `e`: caught error | - |
| `debug` | `Key successfully unwrapped with wrapping key: {}` | `src/core/wrapping/unwrap.rs` | - | - |
| `debug` | `Key wrap type: {:?}` | `src/core/operations/export_get.rs` | - | - |
| `debug` | `Key wrapped successfully by key {}` | `src/core/wrapping/wrap.rs` | - | - |
| `debug` | `no token validation` | `src/routes/google_cse/operations.rs` | - | - |
| `debug` | `Number of certificates in chain: {certificates_number}` | `src/core/operations/validate.rs` | `certificates_number`: number of certificates in chain | - |
| `debug` | `object is not wrapped, no need to unwrap` | `src/core/wrapping/unwrap.rs` | - | - |
| `debug` | `Object type: {}, with unique identifier: {}, destroyed by user {}` | `src/core/operations/destroy.rs` | - | - |
| `debug` | `Object with unique identifier: {} revoked by user {}` | `src/core/operations/revoke.rs` | - | - |
| `debug` | `OpenSSL Extensions: {}` | `src/core/operations/certify/build_certificate.rs` | - | - |
| `debug` | `Parent CRL verification: revocation status: {res:?}` | `src/core/operations/validate.rs` | `res`: result (debug display) | - |
| `debug` | `proxy_config: {config:#?}` | `src/config/params/proxy_params.rs` | `config`: configuration (debug display) | - |
| `debug` | `re-wrapping key with current KMS` | `src/routes/google_cse/operations.rs` | - | - |
| `debug` | `Registered object with uid: {}` | `src/core/operations/register.rs` | - | - |
| `debug` | `Request already authenticated, skipping Ensure Auth middleware` | `src/middlewares/ensure_auth.rs` | - | - |
| `debug` | `request.encrypted_data_encryption_key: {}` | `src/routes/google_cse/operations.rs` | - | - |
| `debug` | `Retrieved Attributes for {} {}, tags {:?}` | `src/core/operations/attributes/get.rs` | - | - |
| `debug` | `retrieving RSA private key from KMS` | `src/routes/google_cse/operations.rs` | - | - |
| `debug` | `Revocation status: result: {res:?}` | `src/core/operations/validate.rs` | `res`: result (debug display) | - |
| `debug` | `RSA key pair generation: size in bits: {key_size_in_bits}` | `src/core/operations/create_key_pair.rs` | `key_size_in_bits`: RSA key size in bits | - |
| `debug` | `RSA-OAEP encrypt: wrapped CEK ({} bytes) with {} ({} bit key)` | `src/routes/jose/encrypt.rs` | - | - |
| `debug` | `RSA-OAEP unwrap failed or CEK size mismatch — using implicit rejection` | `src/routes/jose/decrypt.rs` | - | - |
| `debug` | `Setting key_wrap_type to NotWrapped due to default_unwrap_types` | `src/core/operations/export_get.rs` | - | - |
| `debug` | `signature_verify: effective CP => alg={:?} pad={:?} hash={:?} dsa={:?} mgf1_hash={:?}` | `src/core/operations/signature_verify.rs` | - | - |
| `debug` | `Sigv4 Middleware - Adding missing HOST header: {}` | `src/routes/aws_xks/sigv4_middleware.rs` | - | - |
| `debug` | `Socket server received stop signal: {result:?}` | `src/socket_server.rs` | `result`: operation result | - |
| `debug` | `socket server: client connected from {}` | `src/socket_server.rs` | - | - |
| `debug` | `socket server: client {} disconnected` | `src/socket_server.rs` | - | - |
| `debug` | `success` | `src/routes/google_cse/operations.rs` | - | - |
| `debug` | `tls_config: {config:#?}` | `src/config/params/tls_params.rs` | `config`: configuration (debug display) | - |
| `debug` | `Token authentication successful` | `src/middlewares/api_token/api_token_auth.rs` | - | - |
| `debug` | `unwrap key` | `src/routes/google_cse/operations.rs` | - | ×2 in this file |
| `debug` | `Unwrapped cache hit` | `src/core/kms/other_kms_methods.rs` | - | - |
| `debug` | `Unwrapped cache miss. Calling unwrap` | `src/core/kms/other_kms_methods.rs` | - | - |
| `debug` | `user signed data via crypto oracle using: {uid}` | `src/core/operations/sign.rs` | `uid`: KMIP object UID | - |
| `debug` | `validate_tokens` | `src/routes/google_cse/operations.rs` | - | - |
| `debug` | `wrap dek` | `src/routes/google_cse/operations.rs` | - | ×2 in this file |
| `debug` | `Xks Error: {:?}` | `src/routes/aws_xks/error.rs` | - | - |
| `debug` | `XKS Proxy - Path not found: {}` | `src/routes/aws_xks/error.rs` | - | - |
| `debug` | `{conf:#?}` | `src/config/params/server_params.rs` | `conf`: configuration (debug display) | - |
| `debug` | `{res:#?}` | `src/config/params/server_params.rs` | `res`: result (debug display) | - |
| `debug` | `{ui_index_html_folder:#?}` | `src/config/params/server_params.rs` | `ui_index_html_folder`: configured UI folder path | ×2 in this file |
| `debug` | `{wrap_request:?}` | `src/routes/google_cse/jwt.rs` | `wrap_request`: CSE wrap request (debug display) | - |
| `debug` | `{} identifiers` | `src/core/operations/validate.rs` | - | - |
| `trace` | `:` | `src/core/operations/attributes/dispatch_macros.rs` | — | — |
| `trace` | `: {:?}` | `src/core/operations/attributes/dispatch_macros.rs` | — | — |
| `trace` | `[api_token_auth] Authorization header received (length: {} chars)` | `src/middlewares/api_token/api_token_auth.rs` | — | — |
| `trace` | `[api_token_auth] comparing client token ({} chars) with server token` | `src/middlewares/api_token/api_token_auth.rs` | — | — |
| `trace` | `[destroy] Failed to destroy linked private key {}: {:?}. Continuing with public key destruction.` | `src/core/operations/destroy.rs` | — | — |
| `trace` | `algorithm: {:?}, padding: {:?}, hashing_fn: {:?}` | `src/core/operations/decrypt.rs` | — | — |
| `trace` | `algorithm={:?}, data_len={}` | `src/core/operations/hash.rs` | — | — |
| `trace` | `All certificates have been sorted` | `src/core/operations/validate.rs` | — | ×2 in this file |
| `trace` | `Already an unwrapped key` | `src/core/kms/other_kms_methods.rs` | — | — |
| `trace` | `Attribute: Object type {:?} does not have attributes (nor key block)` | `src/core/operations/attributes/add.rs` | — | — |
| `trace` | `authorization token validated successfully` | `src/routes/google_cse/jwt.rs` | — | — |
| `trace` | `build_pkcs12_for_private_key: {} with format: {:?}` | `src/core/operations/export_get.rs` | — | — |
| `trace` | `building chain from leaf certificate:  {}` | `src/core/operations/export_get.rs` | — | — |
| `trace` | `building the PKCS12` | `src/core/operations/export_get.rs` | — | — |
| `trace` | `Certificate attribute link: {}` | `src/core/operations/certify/certify_op.rs` | — | — |
| `trace` | `Certificate attributes links: None` | `src/core/operations/certify/certify_op.rs` | — | — |
| `trace` | `Certify X509Req or Certificate:{unique_identifier}` | `src/core/operations/certify/certify_op.rs` | `unique_identifier` — … | — |
| `trace` | `Checking key with ID: {}` | `src/core/retrieve_object_utils.rs` | — | — |
| `trace` | `Checking permissions to wrap with key {wrapping_key_uid}` | `src/core/wrapping/wrap.rs` | `wrapping_key_uid` — … | — |
| `trace` | `Checking usage mask for wrapping key {wrapping_key_uid}` | `src/core/wrapping/wrap.rs` | `wrapping_key_uid` — … | — |
| `trace` | `Client certificate common name: {}` | `src/middlewares/tls_auth.rs` | — | — |
| `trace` | `configure_cipher_suites: Enable default cipher suites (mozilla_intermediate_v5)` | `src/tls_config.rs` | — | — |
| `trace` | `configure_cipher_suites: Setting custom cipher string: {suites}` | `src/tls_config.rs` | `suites` — … | — |
| `trace` | `Configuring client certificate verification for {}` | `src/tls_config.rs` | — | — |
| `trace` | `converting the private key {} to openssl pkey` | `src/core/operations/export_get.rs` | — | — |
| `trace` | `create_base_openssl_acceptor: creating OpenSSL SslAcceptorBuilder for {server_type}` | `src/tls_config.rs` | `server_type` — … | — |
| `trace` | `Creating object of type {:?} with UID {} and attributes {}` | `src/core/operations/create.rs` | — | — |
| `trace` | `Creating OpenSSL SslAcceptor for socket server` | `src/socket_server.rs` | — | — |
| `trace` | `Creating OpenSSL SslAcceptorBuilder with TLS parameters` | `src/start_kms_server.rs` | — | — |
| `trace` | `CRL deserialized OK: {crl_path}` | `src/core/operations/validate.rs` | `crl_path` — … | ×2 in this file |
| `trace` | `cryptographic_algorithm: {cryptographic_algorithm}` | `src/core/operations/create_key_pair.rs` | `cryptographic_algorithm` — … | — |
| `trace` | `curve: {curve}` | `src/core/operations/create_key_pair.rs` | `curve` — … | — |
| `trace` | `DELETE /v1/crypto/keys/{kid}` | `src/routes/jose/keys.rs` | `kid` — … | — |
| `trace` | `Description: {:?}` | `src/core/operations/attributes/add.rs` | — | — |
| `trace` | `ECB encrypt result: ciphertext_len={}` | `src/core/operations/encrypt.rs` | — | — |
| `trace` | `ECB encrypt: plaintext_len={}, padding_method={padding_method:?}` | `src/core/operations/encrypt.rs` | `padding_method` — … | — |
| `trace` | `effective RSA CP -> padding={:?} hashing={:?} mgf1={:?} label_len={}` | `src/core/operations/decrypt.rs` | — | — |
| `trace` | `encrypt result: ciphertext_len={}, tag_len={}` | `src/core/operations/encrypt.rs` | — | — |
| `trace` | `entering` | `src/routes/google_cse/jwt.rs` | — | ×2 in this file |
| `trace` | `Entering get_key_and_cipher` | `src/core/operations/encrypt.rs` | — | — |
| `trace` | `Entering import KMIP operation: uid={}, object_type={}` | `src/core/operations/import.rs` | — | — |
| `trace` | `export_get_private_key: {} for operation: {}` | `src/core/operations/export_get.rs` | — | — |
| `trace` | `Extracting key block for decryption to identify key format type...` | `src/core/operations/decrypt.rs` | — | — |
| `trace` | `Fetching public key: {public_key_name} and attempting to extract RSA modulus and public exponent from key material` | `src/routes/utils.rs` | `public_key_name` — … | — |
| `trace` | `Found CRL URI: {crl_uri}` | `src/core/operations/validate.rs` | `crl_uri` — … | — |
| `trace` | `found link to certificate: {}` | `src/core/certificate/find.rs` | — | — |
| `trace` | `found link to public key: {}. Will get certificate link from there` | `src/core/certificate/find.rs` | — | — |
| `trace` | `Found uid: {}, attributes: {}` | `src/core/operations/locate.rs` | — | — |
| `trace` | `function={:?}` | `src/core/operations/pkcs11.rs` | — | — |
| `trace` | `Get Attributes: computing LinkType set` | `src/core/operations/attributes/get.rs` | — | — |
| `trace` | `GET KEY /{} {:?}` | `src/routes/ms_dke/mod.rs` | — | — |
| `trace` | `get_crl_bytes: entering: uri_list: {uri_list:?}` | `src/core/operations/validate.rs` | `uri_list` — … | — |
| `trace` | `got key bytes of length: {}, aead: {:?}. Proceeding to get the nonce...` | `src/core/operations/decrypt.rs` | — | — |
| `trace` | `HMAC computed: {} bytes` | `src/core/operations/mac.rs` | — | — |
| `trace` | `Ignoring tag {x:?} which does not match to an attribute` | `src/core/operations/attributes/get.rs` | `x` — … | — |
| `trace` | `import opaque_object: uid={}` | `src/core/operations/import.rs` | — | — |
| `trace` | `import secret_data: uid={}` | `src/core/operations/import.rs` | — | — |
| `trace` | `Internal create key pair` | `src/core/operations/create_key_pair.rs` | — | — |
| `trace` | `Internal create private key` | `src/core/kms/other_kms_methods.rs` | — | — |
| `trace` | `Internal create private key (FIPS build)` | `src/core/kms/other_kms_methods.rs` | — | — |
| `trace` | `Internal rekey key pair Covercrypt` | `src/core/cover_crypt/rekey_keys.rs` | — | — |
| `trace` | `Issuer certificate id: {}` | `src/core/operations/certify/resolve_issuer.rs` | — | — |
| `trace` | `Issuer private key id: {}` | `src/core/operations/certify/resolve_issuer.rs` | — | — |
| `trace` | `Issuer Subject name: {:?}` | `src/core/operations/certify/certify_op.rs` | — | — |
| `trace` | `iv_counter_nonce: {}, ciphertext: {}, authenticated_tag: {}` | `src/routes/google_cse/operations.rs` | — | — |
| `trace` | `JWT Authentication...` | `src/middlewares/jwt/jwt_token_auth.rs` | — | — |
| `trace` | `key id {}` | `src/core/operations/decrypt.rs` | — | — |
| `trace` | `key_format_type: {key_format_type:?}` | `src/core/operations/export_get.rs` | `key_format_type` — … | — |
| `trace` | `Leaf certificate extracted from PKCS12` | `src/core/operations/import.rs` | — | — |
| `trace` | `Link: {}` | `src/core/operations/attributes/add.rs` | — | — |
| `trace` | `Mac: algorithm: {algorithm:?}` | `src/core/operations/mac.rs` | `algorithm` — … | — |
| `trace` | `matching on key format type: {:?}` | `src/core/operations/encrypt.rs` | — | — |
| `trace` | `matching on public key format type: {:?}` | `src/core/operations/decrypt.rs` | — | — |
| `trace` | `ModifyAttribute: ActivationDate: {:?}` | `src/core/operations/attributes/modify.rs` | — | — |
| `trace` | `ModifyAttribute: Link: {}` | `src/core/operations/attributes/modify.rs` | — | — |
| `trace` | `ModifyAttribute: Name: {}` | `src/core/operations/attributes/modify.rs` | — | — |
| `trace` | `ModifyAttribute: retrieved target object {}` | `src/core/operations/attributes/modify.rs` | — | — |
| `trace` | `ModifyAttribute: VendorAttribute: {}` | `src/core/operations/attributes/modify.rs` | — | — |
| `trace` | `Name: {name}` | `src/core/operations/attributes/add.rs` | `name` — … | — |
| `trace` | `no effective cryptographic parameters; defaults will apply` | `src/core/operations/decrypt.rs` | — | — |
| `trace` | `No issuer certificate id provided` | `src/core/operations/certify/resolve_issuer.rs` | — | — |
| `trace` | `No issuer private key id provided` | `src/core/operations/certify/resolve_issuer.rs` | — | — |
| `trace` | `No UI folder containing index.html found at {}` | `src/start_kms_server.rs` | — | — |
| `trace` | `Non revocable keys detected: won't be revoked {non_revocable_key_id:?}` | `src/core/operations/revoke.rs` | `non_revocable_key_id` — … | — |
| `trace` | `OpenSSL Private Key instantiated before signing` | `src/core/operations/sign.rs` | — | — |
| `trace` | `OpenSSL Public Key instantiated before encryption` | `src/core/operations/encrypt.rs` | — | — |
| `trace` | `params: {server_params:?}` | `src/core/kms/mod.rs` | `server_params` — … | — |
| `trace` | `PKCS12 parsed successfully` | `src/core/operations/import.rs` | — | — |
| `trace` | `plaintext length: {} bytes` | `src/core/operations/decrypt.rs` | — | — |
| `trace` | `plaintext_len={}, nonce_len={}, aad_len={}, padding_method={padding_method:?}` | `src/core/operations/encrypt.rs` | `padding_method` — … | — |
| `trace` | `POST /v1/crypto/decrypt` | `src/routes/jose/decrypt.rs` | — | — |
| `trace` | `POST /v1/crypto/encrypt kid={} alg={}` | `src/routes/jose/encrypt.rs` | — | — |
| `trace` | `POST /v1/crypto/keys kty={}` | `src/routes/jose/keys.rs` | — | — |
| `trace` | `POST /v1/crypto/keys/unwrap` | `src/routes/jose/unwrap.rs` | — | — |
| `trace` | `POST /v1/crypto/mac kid={}` | `src/routes/jose/mac.rs` | — | — |
| `trace` | `POST /v1/crypto/sign kid={}` | `src/routes/jose/sign.rs` | — | — |
| `trace` | `POST /v1/crypto/verify` | `src/routes/jose/verify.rs` | — | — |
| `trace` | `post_process_private_key: operation type: {operation_type:?}` | `src/core/operations/export_get.rs` | `operation_type` — … | — |
| `trace` | `Private key extracted from PKCS12` | `src/core/operations/import.rs` | — | — |
| `trace` | `Private key linked to leaf certificate` | `src/core/operations/import.rs` | — | — |
| `trace` | `Private key operation created` | `src/core/operations/import.rs` | — | — |
| `trace` | `Private key wrapped and cached` | `src/core/operations/import.rs` | — | — |
| `trace` | `Processing KMIP operation: {operation_name} with user: {user:?}` | `src/core/operations/message.rs` | `operation_name` — …<br>`user` — … | — |
| `trace` | `Processing PKCS12 import` | `src/core/operations/import.rs` | — | — |
| `trace` | `Public key extracted from PKCS12` | `src/core/operations/import.rs` | — | — |
| `trace` | `Request: {:?}` | `src/routes/azure_ekm/mod.rs` | — | ×2 in this file |
| `trace` | `Response sent to {}` | `src/socket_server.rs` | — | — |
| `trace` | `Retrieved certificate: {} for private key: {}` | `src/core/certificate/find.rs` | — | — |
| `trace` | `Retrieving certificate for private key: {}` | `src/core/certificate/find.rs` | — | — |
| `trace` | `Retrieving issuer private key and certificate: private_key_id: {:?}, certificate_id: {:?}` | `src/core/certificate/find.rs` | — | — |
| `trace` | `Root and possibly leaf removed from initial certificate list. Left: {}` | `src/core/operations/validate.rs` | — | — |
| `trace` | `Sensitive: {:?}` | `src/core/operations/attributes/add.rs` | — | — |
| `trace` | `Set Attribute: Link: {}` | `src/core/operations/attributes/set.rs` | — | — |
| `trace` | `Set Attribute: Name: {}` | `src/core/operations/attributes/set.rs` | — | — |
| `trace` | `Set Attribute: Object type {:?} does not have attributes (nor key block)` | `src/core/operations/attributes/set.rs` | — | — |
| `trace` | `Set Attribute: Retrieved target object` | `src/core/operations/attributes/set.rs` | — | — |
| `trace` | `Set Attribute: Vendor Attribute: {}` | `src/core/operations/attributes/set.rs` | — | — |
| `trace` | `sk_uid: {sk_uid}, pk_uid: {pk_uid}` | `src/core/operations/create_key_pair.rs` | `sk_uid` — …<br>`pk_uid` — … | — |
| `trace` | `Subject name: {:?}` | `src/core/operations/certify/certify_op.rs` | — | — |
| `trace` | `The wrapping key {wrapping_key_uid} is authorized to wrap keys` | `src/core/wrapping/wrap.rs` | `wrapping_key_uid` — … | — |
| `trace` | `TLS Authentication...` | `src/middlewares/tls_auth.rs` | — | — |
| `trace` | `TLS Authentication: no peer certificate found` | `src/middlewares/tls_auth.rs` | — | — |
| `trace` | `Token authentication using this API token ID: {api_token_id}` | `src/middlewares/api_token/api_token_auth.rs` | `api_token_id` — … | — |
| `trace` | `token decoded with {app_name} jwt config` | `src/routes/google_cse/jwt.rs` | `app_name` — … | — |
| `trace` | `Try to validate token from issuer: {issuer_uri:?}` | `src/routes/google_cse/jwt.rs` | `issuer_uri` — … | — |
| `trace` | `UID: {:?}, State: {:?}, Attributes: {}` | `src/core/operations/locate.rs` | — | - |
| `trace` | `uid={:?}` | `src/core/operations/mac.rs` | — | — |
| `trace` | `uid={:?}, data_len={}` | `src/core/operations/encrypt.rs` | — | — |
| `trace` | `uid={}` | `src/core/operations/mac.rs` | — | — |
| `trace` | `uid={} remove={} cascade={}` | `src/core/operations/destroy.rs` | — | — |
| `trace` | `UIDs count (post-truncate): {}` | `src/core/operations/locate.rs` | — | — |
| `trace` | `updated_master_secret_key_bytes len: {}` | `src/core/cover_crypt/create_user_decryption_key.rs` | — | — |
| `trace` | `User {user} does not have permission for operation {operation_type:?} on object {}` | `src/core/retrieve_object_utils.rs` | `user` — …<br>`operation_type` — … | — |
| `trace` | `User {user} has permission for operation {operation_type:?} on object {}` | `src/core/retrieve_object_utils.rs` | `user` — …<br>`operation_type` — … | — |
| `trace` | `valid_jwt user claims: {:?}` | `src/routes/google_cse/jwt.rs` | — | — |
| `trace` | `validate token: KACLS URL {google_cse_kacls_url}` | `src/routes/google_cse/jwt.rs` | `google_cse_kacls_url` — … | — |
| `trace` | `validate_cse_authorization_token: KACLS URL {google_cse_kacls_url}` | `src/routes/google_cse/jwt.rs` | `google_cse_kacls_url` — … | — |
| `trace` | `validating authentication token, expected JWT issuer: {}` | `src/middlewares/jwt/jwt_config.rs` | — | — |
| `trace` | `validating CSE authorization token, expected issuer : {}` | `src/routes/google_cse/jwt.rs` | — | — |
| `trace` | `Vendor Attribute: {}` | `src/core/operations/attributes/add.rs` | — | — |
| `trace` | `verify_chain_signature: entering: number of certificates: {}` | `src/core/operations/validate.rs` | — | — |
| `trace` | `verify_crls: exiting in success` | `src/core/operations/validate.rs` | — | — |
| `trace` | `Waiting for test socket server to start...` | `src/socket_server.rs` | — | — |
| `trace` | `wrapped_key length: {} chars` | `src/routes/google_cse/operations.rs` | — | ×2 in this file |
| `trace` | `Wrapping key retrieved successfully: {wrapping_key}` | `src/core/wrapping/wrap.rs` | `wrapping_key` — … | — |
| `trace` | `Wrapping key with id: {wrapping_key_id}` | `src/core/wrapping/wrap.rs` | `wrapping_key_id` — … | — |
| `trace` | `{debug_msg}. Certificate: subject: {:?}, AKI: {:?}, SKI: {:?}` | `src/core/operations/validate.rs` | `debug_msg` — … | — |
| `trace` | `{info_msg} request received` | `src/routes/google_cse/mod.rs` | `info_msg` — … | — |
| `trace` | `{jwt_authorization_config:#?}` | `src/routes/google_cse/jwt.rs` | `jwt_authorization_config` — … | — |
| `error` | `Failed to convert response message to TTLV: {}` | `src/routes/kmip/handlers.rs` | — | ×2 in this file |
| `error` | `OpenSSL does not appear to be available (version number is 0).              Please verify that OpenSSL is correctly installed and accessible.` | `src/startup.rs` | — | — |
| `warn` | `Import: CRL check could not be completed ({e}),                              proceeding with {desired_state:?} state` | `src/core/operations/import.rs` | `e`, `desired_state` | — |
| `warn` | `The UI index HTML folder does not contain an index.html file:                  {ui_index_html_folder:#?}` | `src/config/params/server_params.rs` | `ui_index_html_folder` | — |
| `warn` | `Unsupported Block Cipher Mode for AES: {x:?}. The Authenticated                                  Encryption Tag will NOT be extracted.` | `src/routes/kmip/handlers.rs` | `x` | — |
| `warn` | `User-supplied keyUsage in extension config overrides the RFC-mandated PQC keyUsage              extension (RFC 9881/9909/9935)` | `src/core/operations/certify/build_certificate.rs` | — | — |
| `debug` | `...unwrapping the key block with key uid: {unwrapping_key_uid} using an encryption              oracle, user: {user}` | `src/core/wrapping/unwrap.rs` | `unwrapping_key_uid`, `user` | — |
| `debug` | `...unwrapping the key block with key uid: {unwrapping_key_uid} using the KMS, user:              {user}` | `src/core/wrapping/unwrap.rs` | `unwrapping_key_uid`, `user` | — |
| `debug` | `...wrapping the key block with key uid: {wrapping_key_uid} using an encryption              oracle, user: {user}` | `src/core/wrapping/wrap.rs` | `wrapping_key_uid`, `user` | — |
| `debug` | `...wrapping the key block with key uid: {wrapping_key_uid} using the KMS, user:              {user}` | `src/core/wrapping/wrap.rs` | `wrapping_key_uid`, `user` | — |
| `debug` | `[kms-init] Failed to seed kms.objects.total: {e}` | `src/core/kms/mod.rs` | `e` | — |
| `debug` | `[metrics-cron] Failed to sync kms.objects.total: {}` | `src/cron.rs` | — | — |
| `debug` | `[metrics-cron] kms.objects.total synced to {}` | `src/cron.rs` | — | — |
| `debug` | `[metrics-cron] reconcile_all_object_counts failed: {}` | `src/cron.rs` | — | — |
| `debug` | `API Token Middleware: An authenticated user was found; there is no need to                      authenticate twice...` | `src/middlewares/api_token/api_token_middleware.rs` | — | — |
| `debug` | `DeriveKey: No derivation data provided - this may be acceptable if a Secret Data              object identifier is provided` | `src/core/operations/derive_key.rs` | — | — |
| `debug` | `Import: certificate is revoked per CRL check,                              setting state to Compromised` | `src/core/operations/import.rs` | — | — |
| `debug` | `JWT: An authenticated user was found; there is no need to authenticate                      twice...` | `src/middlewares/jwt/jwt_middleware.rs` | — | — |
| `debug` | `The user: {user}, is authorized to wrap with the key {wrapping_key_uid}. Encoding: {:?},          format: {}` | `src/core/wrapping/wrap.rs` | `user`, `wrapping_key_uid` | — |
| `debug` | `This is a {major}.{minor} Decrypt message. Extracting                                      Authenticated Encryption Tag of length {len} from Data field` | `src/routes/kmip/handlers.rs` | `major`, `minor`, `len` | — |
| `trace` | `post-process symmetric key uid={} final_format={:?}` | `src/core/operations/export_get.rs` | — | — |
| `trace` | `process_symmetric_key enter uid={} requested_format={:?} wrap_type={:?}` | `src/core/operations/export_get.rs` | — | — |
| `trace` | `process_symmetric_key exit uid={} final_format={:?}` | `src/core/operations/export_get.rs` | — | — |
| `trace` | `process_symmetric_key key_block initial format={:?} wrapped={} uid={}` | `src/core/operations/export_get.rs` | — | — |
| `trace` | `process_symmetric_key missing key_value structure uid={}` | `src/core/operations/export_get.rs` | — | — |
| `trace` | `process_symmetric_key set Raw uid={}` | `src/core/operations/export_get.rs` | — | — |
| `trace` | `process_symmetric_key set TransparentSymmetricKey uid={}` | `src/core/operations/export_get.rs` | — | — |
| `trace` | `processing symmetric key uid={} state={:?} requested_format={:?}` | `src/core/operations/export_get.rs` | — | — |
| `trace` | `retrieved object uid={} type={:?} state={:?} key_fmt={:?}` | `src/core/operations/export_get.rs` | — | — |
| `info` | `\n{:?}` | `src/routes/kmip/handlers.rs` | — | — |
| `trace` | `JWK has been found:\n{jwk:?}` | `src/middlewares/jwt/jwt_config.rs` | `jwk` | — |
| `trace` | `JWK has been found:\n{jwk:?}` | `src/routes/google_cse/jwt.rs` | `jwk` | — |
| `warn` | `failed to re-wrap dependant {dep_uid} with new key: {e}, skipping` | `src/core/operations/rekey/common.rs` | `dep_uid`, `e` | - |
| `warn` | `failed to unwrap dependant {dep_uid}: {e}, skipping` | `src/core/operations/rekey/common.rs` | `dep_uid`, `e` | - |
| `warn` | `skipping re-wrap of dependant {dep_uid}: owned by '{}', not by '{owner}'` | `src/core/operations/rekey/common.rs` | `dep_uid`, `owner` | - |
| `warn` | `wrapped dependant {dep_uid} not found, skipping` | `src/core/operations/rekey/common.rs` | `dep_uid` | - |
| `warn` | `{}: keyset chain depth {} ≥ warn threshold {} for uid {};                              consider re-encrypting with the latest key` | `src/core/operations/key_ops/crypto_op.rs` | - | - |
| `info` | `Rekey finalized: old={} → new={}, user={user}` | `src/core/operations/rekey/common.rs` | `user` | - |
| `debug` | `[auto-rotate-cron] Failed to build runtime: {}` | `src/cron.rs` | - | - |
| `debug` | `[auto-rotate-cron] Running scheduled key auto-rotation check` | `src/cron.rs` | - | - |
| `debug` | `[auto-rotate-cron] Shutdown signal received; stopping cron thread` | `src/cron.rs` | - | - |
| `trace` | `execute_keyset_try_each: key {} failed for {}: {}` | `src/core/operations/key_ops/crypto_op.rs` | - | - |
| `trace` | `HSM ReKey: old={uid} → new={new_uid} (slot={slot_id}, gen={new_gen}), user={user}` | `src/core/operations/rekey/hsm.rs` | `uid`, `new_uid`, `slot_id`, `new_gen`, `user` | - |
| `trace` | `ReKey: resolved keyset ref '{}' → '{}'` | `src/core/operations/rekey/symmetric/mod.rs` | - | - |
| `trace` | `walk_keyset_chain: keyset '{}' has {} keys in chain` | `src/core/uid_utils.rs` | - | - |
| `trace` | `` Found valid JWK in JWKS at `{jwks_uri}`: {jwk:#?} `` | `src/middlewares/jwt/jwks.rs` | `jwks_uri`, `jwk` | - |
| `trace` | `` Ignoring invalid JWK in JWKS at `{jwks_uri}`: {e}: {v:#?} `` | `src/middlewares/jwt/jwks.rs` | `jwks_uri`, `e`, `v` | - |
| `trace` | `` PKCS#11 `C_Finalize` failed: {e} `` | `src/core/operations/pkcs11.rs` | `e` | - |
| `trace` | `` PKCS#11 `C_GetInfo` failed: {e} `` | `src/core/operations/pkcs11.rs` | `e` | - |
| `trace` | `` PKCS#11 `C_Initialize` called on already initialized library - treating as success `` | `src/core/operations/pkcs11.rs` | - | - |
| `trace` | `` PKCS#11 `C_Initialize` failed: {e} `` | `src/core/operations/pkcs11.rs` | `e` | - |
| `trace` | `ReKeyKeyPair: resolved keyset ref '{}' → '{}'` | `src/core/operations/rekey/keypair/mod.rs` | - | - |
| `warn` | `find_wrapped_by({old_uid}) failed — skipping re-wrap of dependants: {e}` | `src/core/operations/rekey/common.rs` | `old_uid`, `e` | - |
| `warn` | `[auto-rotate] Failed to query keys due for rotation: {e}` | `src/core/operations/auto_rotate.rs` | `e` | - |
| `warn` | `[auto-rotate] Failed to re-arm rotation policy on replacement {new_uid}: {e}` | `src/core/operations/auto_rotate.rs` | `new_uid`, `e` | - |
| `warn` | `[auto-rotate] Failed to retrieve key {uid}: {e}; skipping` | `src/core/operations/auto_rotate.rs` | `uid`, `e` | - |
| `warn` | `[auto-rotate] Failed to rotate key {uid} (owner={owner}): {e}` | `src/core/operations/auto_rotate.rs` | `uid`, `owner`, `e` | - |
| `warn` | `[auto-rotate] Key {uid} not found; skipping` | `src/core/operations/auto_rotate.rs` | `uid` | - |
| `info` | `[auto-rotate] Found {} key(s) due for rotation` | `src/core/operations/auto_rotate.rs` | - | - |
| `info` | `[auto-rotate] Key {uid} (owner={owner}) rotation due in {days} day(s)              (warning threshold: {threshold} days)` | `src/core/operations/auto_rotate.rs` | `uid`, `owner`, `days`, `threshold` | - |
| `info` | `[auto-rotate] Key {uid} (owner={owner}, algo={algorithm}) rotated successfully` | `src/core/operations/auto_rotate.rs` | `uid`, `owner`, `algorithm` | - |
| `debug` | `[auto-rotate] Failed to query keys for renewal warnings: {e}` | `src/core/operations/auto_rotate.rs` | `e` | - |
| `debug` | `[auto-rotate] No keys due for rotation at {now}` | `src/core/operations/auto_rotate.rs` | `now` | - |
| `debug` | `[auto-rotate] rotate_one_key returned: {e}` | `src/core/operations/auto_rotate.rs` | `e` | - |
| `debug` | `[auto-rotate] Skipping {uid}: object type {other:?} has no auto-rotation support` | `src/core/operations/auto_rotate.rs` | `uid`, `other` | - |
| `debug` | `[auto-rotate] Skipping {uid}: PublicKey is rotated as part of its paired                  PrivateKey rotation` | `src/core/operations/auto_rotate.rs` | `uid` | - |
| `warn` | `Azure EKM JSON deserialization error: {err}` | `src/routes/azure_ekm/mod.rs` | `err` | - |
| `warn` | `` JWKS endpoint enabled — all active public keys with the "jwks" tag will be publicly exposed (unauthenticated) at                  `{kms_public_url}/.well-known/jwks.json`. Up to {} keys will be served.                  Ensure this is intentional. Configure via the `[jwks_endpoint]` section in the server configuration file. `` | `src/start_kms_server.rs` | `kms_public_url` | - |
| `warn` | `JWKS response truncated: more than {} eligible public keys found` | `src/routes/jwks.rs` | - | - |
| `warn` | `Key uid={uid} found by Locate but missing on retrieve — skipping` | `src/routes/jwks.rs` | `uid` | - |
| `warn` | `Skipping key uid={uid} from JWKS (conversion failed): {e}` | `src/routes/jwks.rs` | `uid`, `e` | - |
| `info` | `GET /.well-known/jwks.json` | `src/routes/jwks.rs` | - | - |
| `trace` | `DELETE /v1/crypto/keys/{kid}/tags` | `src/routes/jose/tags.rs` | `kid` | - |
| `trace` | `GET /v1/crypto/keys/{kid}/tags` | `src/routes/jose/tags.rs` | `kid` | - |
| `trace` | `` JWKS key order is database insertion order — not stable across restarts or backends.          Returning {} eligible key(s); consumers must match by `kid`, not position. `` | `src/routes/jwks.rs` | - | - |
| `trace` | `POST /v1/crypto/keys/{kid}/tags` | `src/routes/jose/tags.rs` | `kid` | - |
| `warn` | `CRYPTO_OFFICER_ACCESS: crypto officer {user} bypassed normal permission check on {id} for {operation_type:?}` | `src/core/retrieve_object_utils.rs` | `user`, `id`, `operation_type` | - |
| `info` | `GET /access/crypto_officer/status {user}` | `src/routes/access.rs` | `user` | - |
| `error` | `Failed to serialize response to JSON: {e}` | `src/routes/kmip/handlers.rs` | `e` | - |
| `info` | `http_workers not configured; defaulting to total core count ({total})` | `src/start_kms_server.rs` | `total` | - |
| `info` | `KMS HTTP server configured with {http_workers} worker thread(s)` | `src/start_kms_server.rs` | `http_workers` | - |
| `debug` | `POST /kmip {}.{} Binary. Request: {:?} {}` | `src/routes/kmip/handlers.rs` | - | - |
| `debug` | `POST /kmip {}.{} JSON. Request: {:?} {}` | `src/routes/kmip/handlers.rs` | - | - |
| `debug` | `POST /kmip/2_1. Request: {:?} {}` | `src/routes/kmip/handlers.rs` | - | - |
| `warn` | `JOSE CEK cache insert error for {uid}: {e}` | `src/routes/jose/cek_cache.rs` | `uid`, `e` | - |
| `warn` | `JOSE CEK cache peek error for {uid}: {e}` | `src/routes/jose/cek_cache.rs` | `uid`, `e` | - |
| `warn` | `JOSE CEK cache: failed to construct KMIP SymmetricKey: {e}` | `src/routes/jose/cek_cache.rs` | `e` | - |
| `warn` | `JOSE CEK cache: unexpected CEK length {other} bytes — not an AES-128/192/256 key` | `src/routes/jose/cek_cache.rs` | `other` | - |
| `warn` | `JOSE CEK cache: unexpected object type for {uid}` | `src/routes/jose/cek_cache.rs` | `uid` | - |
| `debug` | `JOSE CEK cache hit for {uid}` | `src/routes/jose/cek_cache.rs` | `uid` | - |
| `debug` | `JOSE CEK cached for {uid}` | `src/routes/jose/cek_cache.rs` | `uid` | - |
| `debug` | `TLS: an authenticated user was already present; skipping certificate check` | `src/middlewares/tls_auth.rs` | - | - |
| `debug` | `Object with unique identifier: {handle} destroyed` | `src/core/operations/destroy.rs` | `handle` | - |
| `trace` | `[destroy-core] certificate zeroization uid={handle}` | `src/core/operations/destroy.rs` | `handle` | - |
| `trace` | `[destroy-core] opaque object zeroization uid={handle} len={}` | `src/core/operations/destroy.rs` | `handle` | - |
| `trace` | `HSM get_key_type probe for '{handle}' failed: {e}; proceeding with destroy` | `src/core/operations/destroy.rs` | `handle`, `e` | - |
| `trace` | `Retrieving private key for certificate: certificate_handle: {:?}` | `src/core/certificate/find.rs` | - | - |
| `error` | `SECURITY: KMS compiled with 'insecure' feature — ALL JWT and Auth Verifier signature              validation is DISABLED. Any syntactically valid token is accepted without signature              verification. This binary MUST NOT be used in production.` | `src/start_kms_server.rs` | - | - |
| `warn` | `OIDC: discovery document at {discovery_url} is missing required fields` | `src/start_kms_server.rs` | `discovery_url` | - |
| `warn` | `OIDC: failed to build HTTP client for discovery: {e}` | `src/start_kms_server.rs` | `e` | - |
| `warn` | `OIDC: failed to build JwksManager for UI OIDC: {e}` | `src/start_kms_server.rs` | `e` | - |
| `warn` | `OIDC: failed to fetch discovery document from {discovery_url}: {e}` | `src/start_kms_server.rs` | `discovery_url`, `e` | - |
| `warn` | `OIDC: failed to parse discovery document from {discovery_url}: {e}` | `src/start_kms_server.rs` | `discovery_url`, `e` | - |
| `warn` | `SECURITY: auth_verifier_accept_invalid_certs is TRUE — TLS certificate verification              is DISABLED for Auth Verifier JWKS fetches. Only use in dev/test environments.` | `src/start_kms_server.rs` | - | - |
| `warn` | `SECURITY: vault_api_enabled is true but rate_limit_per_second is not set. The              unauthenticated auth proxy at /v1/auth/* can be used as a DoS amplifier. Set              rate_limit_per_second in the server config for production deployments.` | `src/start_kms_server.rs` | - | - |
| `warn` | `SECURITY: vault_auth_verifier_accept_invalid_certs is TRUE — TLS certificate              verification is DISABLED for Vault auth-verifier connections. Only use in dev/test.` | `src/start_kms_server.rs` | - | - |
| `warn` | `SPIRE API internal error: {m}` | `src/routes/spire/error.rs` | `m` | - |
| `warn` | `SPIRE auth proxy: rejected path traversal attempt: {path}` | `src/routes/spire/auth_proxy.rs` | `path` | - |
| `warn` | `UI is enabled but ui_session_salt is not set. A random salt will be generated                  per process, which invalidates existing sessions on restart. Set a persistent                  salt for production use.` | `src/start_kms_server.rs` | - | - |
| `warn` | `vault auth proxy: auth-verifier unreachable: {e}` | `src/routes/spire/auth_proxy.rs` | `e` | - |
| `warn` | `vault auth proxy: failed to read auth-verifier response body: {e}` | `src/routes/spire/auth_proxy.rs` | `e` | - |
| `warn` | `vault_api_enabled = true but vault_auth_verifier_url is not set —                      Vault-compatible API will NOT be registered.                      Set vault_auth_verifier_url in the server config.` | `src/start_kms_server.rs` | - | - |
| `warn` | `{log_prefix}: validation failed: {e}; rejecting request` | `src/middlewares/spire_token.rs` | `log_prefix`, `e` | - |
| `info` | `OIDC: discovered endpoints from {discovery_url}` | `src/start_kms_server.rs` | `discovery_url` | - |
| `debug` | `AuthVerifier Middleware: an authenticated user was already found; skipping.` | `src/middlewares/auth_verifier/middleware.rs` | - | - |
| `debug` | `` AuthVerifier Middleware: authenticated user `{}` `` | `src/middlewares/auth_verifier/middleware.rs` | - | - |
| `debug` | `AuthVerifier Middleware: authentication failed: {e:?}` | `src/middlewares/auth_verifier/middleware.rs` | `e` | - |
| `debug` | `OIDC: authorization_endpoint={authorization_endpoint}` | `src/start_kms_server.rs` | `authorization_endpoint` | - |
| `debug` | `OIDC: jwks_uri={jwks_uri}` | `src/start_kms_server.rs` | `jwks_uri` | - |
| `debug` | `OIDC: token_endpoint={token_endpoint}` | `src/start_kms_server.rs` | `token_endpoint` | - |
| `debug` | `Session: request already authenticated, skipping` | `src/middlewares/session_auth.rs` | - | - |
| `debug` | `SPIRE auth proxy → {target}` | `src/routes/spire/auth_proxy.rs` | `target` | - |
| `debug` | `vault pki: signed intermediate certificate uid={cert_uid}` | `src/routes/spire/pki.rs` | `cert_uid` | - |
| `debug` | `vault pki: using CA private key uid={ca_private_key_uid}` | `src/routes/spire/pki.rs` | `ca_private_key_uid` | - |
| `debug` | `vault transit: created EC key '{name}' type={}` | `src/routes/spire/transit.rs` | `name` | - |
| `debug` | `vault transit: created ML-DSA-65 key '{name}'` | `src/routes/spire/transit.rs` | `name` | - |
| `debug` | `vault transit: created RSA key '{name}' bits={bits}` | `src/routes/spire/transit.rs` | `name`, `bits` | - |
| `debug` | `vault transit: deleted key '{name}'` | `src/routes/spire/transit.rs` | `name` | - |
| `debug` | `{log_prefix}: non-ASCII X-Vault-Token header; rejecting` | `src/middlewares/spire_token.rs` | `log_prefix` | - |
| `trace` | `force_refresh: cooldown active, skipping` | `src/middlewares/jwt/jwks.rs` | - | - |
| `trace` | `POST vault transit keys/{}/config (no-op)` | `src/routes/spire/transit.rs` | - | - |
| `trace` | `POST/PUT vault pki root/sign-intermediate` | `src/routes/spire/pki.rs` | - | - |
| `trace` | `Session Authentication...` | `src/middlewares/session_auth.rs` | - | - |
| `trace` | `Session: no user_id in session, passing through` | `src/middlewares/session_auth.rs` | - | - |
| `trace` | `{log_prefix}: missing X-Vault-Token header` | `src/middlewares/spire_token.rs` | `log_prefix` | - |
| `trace` | `{log_prefix}: no X-Vault-Token; deferring to native auth` | `src/middlewares/spire_token.rs` | `log_prefix` | - |
| `trace` | `{} vault transit keys/{name} type={}` | `src/routes/spire/transit.rs` | `name` | - |
| `trace` | `{} vault transit sign/{name}/{hash_alg_path}` | `src/routes/spire/transit.rs` | `name`, `hash_alg_path` | - |
| `info` | `Starting Cosmian KMS server version {}` | `src/startup.rs` | - | - |
| `trace` | `ModifyAttribute: Extractable: {:?}` | `src/core/operations/attributes/modify.rs` | - | - |
| `trace` | `ModifyAttribute: Sensitive: {:?}` | `src/core/operations/attributes/modify.rs` | - | - |
| `trace` | `Set Attribute: Sensitive: {:?}` | `src/core/operations/attributes/set.rs` | - | - |
| `warn` | `` `privileged_users` is deprecated; please migrate to `[roles] crypto_officer_users` in kms.toml `` | `src/config/params/server_params.rs` | - | - |
| `warn` | `ceremony check DB error for user {user}: {e}; falling back to Operator role` | `src/core/operations/dispatch.rs` | `user`, `e` | - |
| `warn` | `ceremony_secret loaded — ensure the KMS_CEREMONY_SECRET environment variable is used in production to avoid persisting the secret to disk. If loaded from a config file, ensure it has restrictive permissions (0600) and is not committed to version control.` | `src/config/params/server_params.rs` | - | - |
| `warn` | `CreateSplitKey: partial failure — {} share(s) already stored but remaining shares could not be created. Manual cleanup required.` | `src/core/operations/create_split_key.rs` | - | - |
| `trace` | `CreateSplitKey: overriding total_parts from {total_parts} to {n_co_i32} (matches crypto_officer_users count)` | `src/core/operations/create_split_key.rs` | `total_parts`, `n_co_i32` | - |
| `warn` | `CreateSplitKey: ceremony source key could not be destroyed after split — key material may still be accessible. Manual destruction required.` | `src/core/operations/create_split_key.rs` | - | - |
| `error` | `CRYPTO_OFFICER_ACCESS: crypto officer bypassed ownership check` | `src/core/kms/permissions.rs` | - | - |
| `error` | `CRYPTO_OFFICER_CEREMONY_ACTIVATED: Crypto Officer ceremony completed` | `src/core/operations/join_split_key.rs` | - | - |
| `error` | `CRYPTO_OFFICER_DISABLED: Crypto Officer ceremony activation revoked` | `src/core/kms/permissions.rs` | - | - |
| `warn` | `` SECURITY: Crypto Officer is active in config-only mode (require_ceremony = false). Any user listed in `crypto_officer_users` is a permanent super-admin with no runtime activation gate. Consider enabling `crypto_officer_require_ceremony = true` in production deployments. `` | `src/config/params/server_params.rs` | - | - |
| `warn` | `SECURITY: Crypto Officer is configured but rate_limit_per_second is not set. The ceremony activation endpoint performs crypto operations on every request. Set rate_limit_per_second in the server config to protect against abuse in production deployments.` | `src/start_kms_server.rs` | - | - |
| `debug` | `CreateSplitKey: resolved ceremony parameters` | `src/core/operations/create_split_key.rs` | - | - |
| `info` | `POST /access/crypto_officer/disable` | `src/routes/access.rs` | - | - |
| `info` | `JoinSplitKey: CO ceremony auto-activated via reconstructed key` | `src/core/operations/join_split_key.rs` | - | - |
| `info` | `PEER_REVOCATION_CLEANUP: revoked victim GET access on caller's share` | `src/core/kms/permissions.rs` | - | - |
| `debug` | `JoinSplitKey: shares reconstructed` | `src/core/operations/join_split_key.rs` | - | - |
| `error` | `CreateSplitKey: ceremony source key destroyed after successful split` | `src/core/operations/create_split_key.rs` | `uid` (source key UID), `user`, `session_id` | Audit — ceremony source key destroyed; split shares are now the only copies |
| `error` | `CreateSplitKey: split-key share stored` | `src/core/operations/create_split_key.rs` | `uid` (share UID), `part`, `total`, `source` (source key UID), `owner`, `user`, `session_id` | Audit — ceremony share created; `session_id` correlates all shares from one CreateSplitKey call |
| `error` | `JoinSplitKey: reconstructed key stored` | `src/core/operations/join_split_key.rs` | `uid` (reconstructed key UID), `shares` (count), `user`, `session_id` | Audit — key reconstructed from split-key shares |
| `error` | `JoinSplitKey: CO ceremony activation failed — rolling back reconstructed key from DB` | `src/core/operations/join_split_key.rs` | `uid` (reconstructed key UID), `user`, `session_id`, `error` (activation error) | Audit — compensating delete triggered; activation failure made the ceremony invalid; key is being removed |
| `error` | `JoinSplitKey: CRITICAL — reconstructed key rollback failed; orphaned key remains in DB, manual cleanup required` | `src/core/operations/join_split_key.rs` | `uid` (orphaned key UID), `user`, `session_id`, `rollback_error` (delete error) | CRITICAL audit — DB is in inconsistent state; manual deletion of the `uid` object is required; alert SIEM |
| `warn` | `` `force_default_username = true` combined with `privileged_users` is deprecated and will become an error in a future release. All requests run under the same identity, making Crypto Officer dual-control meaningless. Please migrate to `[roles] crypto_officer_users` and remove `force_default_username`. `` | `src/config/params/server_params.rs` | - | - |
| `info` | `ceremony sealing key loaded from object store` | `src/core/kms/mod.rs` | - | - |
| `warn` | `SigV4 failure: {sigv4_err}` | `src/routes/aws_xks/sigv4_middleware.rs` | `sigv4_err`: SigV4 validation error detail (signature mismatch, expired timestamp, bad credentials, etc.) | Authentication failure — check client SigV4 credentials, clock skew (±5 min), and signed headers. |
| `warn` | `[{idx}] CRL distribution point unreachable for '{:?}', skipping                          revocation check: {e}` | `src/core/operations/validate.rs` | `idx`, `e` | - |
| `warn` | `CRL signature could not be verified against chain issuers;                          issuer: {crl_issuer:?}, path: {crl_path}.                          Continuing (trusted local delivery).` | `src/core/operations/validate.rs` | `crl_issuer`, `crl_path` | - |
| `info` | `GET /certificates/{}/crl` | `src/routes/crl.rs` | - | - |
| `info` | `GET /public/certificates/{}/crl (unauthenticated)` | `src/routes/crl.rs` | - | - |
| `debug` | `Auto-injecting CRL Distribution Point: {crl_url}` | `src/core/operations/certify/build_certificate.rs` | `crl_url` | - |
| `debug` | `CRL cache hit: {uri}` | `src/core/operations/validate.rs` | `uri` | - |
| `debug` | `CRL fetched: uri={uri} size={}` | `src/core/operations/validate.rs` | `uri` | - |
| `debug` | `CRL generated successfully for issuer '{}': {} entries, validity {} days` | `src/core/operations/generate_crl.rs` | - | - |
| `debug` | `CRL response received: uri={uri} status={}` | `src/core/operations/validate.rs` | `uri` | - |
| `debug` | `Generating CRL for issuer certificate: {}` | `src/core/operations/generate_crl.rs` | - | - |
| `error` (audit) | `CRYPTO_OFFICER_ACCESS: crypto officer generating CRL (find_all bypass)` | `src/core/operations/generate_crl.rs` | `user`, `issuer_id` | Emitted every time a CO generates a CRL; always visible regardless of `RUST_LOG`. |
| `info` | `Auto-CRL: triggered CRL regeneration for issuer '{issuer_id}' after certificate revocation` | `src/core/operations/revoke.rs` | `issuer_id`, `user` | Emitted on every successful auto-regen trigger. |
| `warn` | `Auto-CRL: CRL regeneration failed for issuer '{issuer_id}': {e}` | `src/core/operations/revoke.rs` | `issuer_id`, `e` | Signing or DB error during auto-regen; Revoke still succeeds. |
| `trace` | `Found {} revoked certificate(s) for issuer '{}'` | `src/core/operations/generate_crl.rs` | - | - |
| `warn` | `Failed to load CRL from database for issuer '{issuer_id}': {e}` | `src/core/operations/generate_crl.rs` | `issuer_id`, `e` | - |
| `warn` | `[crl-refresh-cron] CRL refresh failed for '{issuer_id}': {e}` | `src/cron.rs` | `issuer_id`, `e` | - |
| `warn` | `[crl-refresh-cron] Failed to build runtime: {e}` | `src/cron.rs` | `e` | - |
| `warn` | `[crl-refresh-cron] Failed to list CRL issuers from DB: {e}` | `src/cron.rs` | `e` | - |
| `debug` | `[crl-refresh-cron] Shutdown signal received; stopping` | `src/cron.rs` | - | - |
| `debug` | `[kms-init] Failed to read max CRL number from DB: {e};                          using unix timestamp as CRL counter seed` | `src/core/kms/mod.rs` | `e` | - |
| `warn` | `OPA request failed (fail-closed deny): {e}` | `src/core/opa/client.rs` | `e` | - |
| `warn` | `OPA response parse failed (fail-closed deny): {e}` | `src/core/opa/client.rs` | `e` | - |
| `warn` | `OPA returned non-2xx (fail-closed deny): {status}` | `src/core/opa/client.rs` | `status`: HTTP status returned by OPA | The request is denied (fail-closed). A redirect is a non-2xx answer too, because redirects are not followed. The response body is only logged at `debug` level. |
| `debug` | `OPA non-2xx response body: {body_text:?}` | `src/core/opa/client.rs` | `body_text`: body of the non-2xx OPA response | May echo policy or input details; enable `debug` only while troubleshooting. |
| `trace` | `OPA {mode} decision for user={:?} op={} obj={:?}: allowed` | `src/core/retrieve_object_utils.rs` | `mode`: `exclusive` or `enforcing` | Only allowed decisions are traced; a denial is logged as `OPA_DENIED` (`warn`, `audit` target). |
| `info` | `GET /ocsp/ ({} bytes)` | `src/routes/ocsp/handler.rs` | - | - |
| `info` | `POST /ocsp/ ({} bytes)` | `src/routes/ocsp/handler.rs` | - | - |
| `debug` | `OCSP cache HIT` | `src/routes/ocsp/handler.rs` | - | - |
| `debug` | `OCSP GET request path exceeds MAX_OCSP_GET_ENCODED_LEN` | `src/routes/ocsp/handler.rs` | - | - |
| `error` | `AWS XKS: failed to spawn key access migration thread: {error}` | `src/start_kms_server.rs` | `error` | - |
| `error` | `AWS XKS: failed to start key access migration runtime: {error}` | `src/start_kms_server.rs` | `error` | - |
| `error` | `AWS XKS: pre-existing key access migration failed: {error}` | `src/start_kms_server.rs` | `error` | - |
| `error` | `AuditFileStore: channel full, dropping audit event` | `src/core/audit/store.rs` | - | Channel at capacity; event dropped, accounted for by an eviction sentinel on next successful write |
| `error` | `AuditFileStore: final sync failed: {e}` | `src/core/audit/writer.rs` | `e` | `fsync` failure during graceful shutdown |
| `error` | `AuditFileStore: id counter overflow at i64::MAX —                      audit logging stopped. Rotate the log file and restart.` | `src/core/audit/writer.rs` | - | id space exhausted; audit logging halts until the log file is rotated |
| `error` | `AuditFileStore: writer task has stopped, audit event dropped` | `src/core/audit/store.rs` | - | Channel closed; `enqueue` silently drops the event |
| `debug` | `AuditFileStore: resuming at id={next_id}, prev_hash={}` | `src/core/audit/recovery.rs` | `next_id`, `prev_hash` | `prev_hash` is truncated to its first 8 bytes (hex) |
| `debug` | `AuditFileStore: writer loop exited (channel closed)` | `src/core/audit/writer.rs` | - | Graceful shutdown complete |
| `error` | `AuditFileStore: audit log lock {} held by another instance ({e}) —                          buffering events until it is released` | `src/core/audit/file_sink.rs` | `e`: lock acquisition error | Normal in HA deployments: another KMS instance holds the audit log lock. Events buffered (up to channel capacity) and file open will retry periodically. |
| `error` | `AuditFileStore: sealed corrupted audit log as {} (reason={}, sha256={sha256_hex},          size={size}, claimed_last_id={claimed_last_id:?}, failure_offset={failure_offset}) —          starting a fresh chain` | `src/core/audit/recovery.rs` | `sha256_hex`: SHA256 of sealed file<br>`size`: file size in bytes<br>`claimed_last_id`: last event ID if readable<br>`failure_offset`: byte offset where corruption detected | **Security:** Corrupted log sealed as forensic evidence with RFC3339 timestamp. New chain started at id=0 (`audit:reanchor` event). Offline verification: run `ckms audit verify` on the live log (or its containing directory) — it cross-checks the sealed file's SHA-256 through the live log's reanchor event; running it directly on the sealed file fails chain verification instead, since the sealed file is an intentionally broken chain. |
| `error` | `AuditFileStore: torn write recovered — discarded {bytes_discarded} byte(s) at offset          {discard_offset} (process likely killed mid-write); resuming chain at id={next_id}` | `src/core/audit/recovery.rs` | `bytes_discarded`: incomplete bytes dropped<br>`discard_offset`: offset in file<br>`next_id`: resuming event ID | Process killed mid-write (crash/SIGKILL). Incomplete event discarded; hash chain preserved. |
| `debug` | `AuditFileStore: still waiting on audit log lock {} ({e})` | `src/core/audit/file_sink.rs` | `e`: lock acquisition error | Debug: subsequent retry attempt (not the first). Implies a preceding "audit log lock held by another instance" error. |
| `error` | `AuditFileStore: audit log {} stopped at its configured max_size_bytes cap              ({len} bytes, cap {cap}) — audit writing is blocked until the log is safely              remediated and the KMS is restarted` | `src/core/audit/file_sink.rs` | `len`: actual file length in bytes<br>`cap`: configured `max_size_bytes` | First transition into the capped state only (logged once). A final `audit:size-cap-reached` event replaces the event that would reach the cap; later events are dropped according to `--audit-failure-mode` until the log is remediated and the KMS restarted. |
| `error` | `AuditFileStore: recovery task failed to run ({join_err}) — retrying` | `src/core/audit/file_sink.rs` | `join_err`: task join error (tokio thread panic or cancellation) | Audit recovery background task crashed; will retry after backoff interval. Monitor frequency to detect systemic issues. |
| `error` | `AuditFileStore: cannot acquire audit log lock {} ({e}) — retrying` | `src/core/audit/file_sink.rs` | `e`: lock acquisition error other than contention (EACCES, EROFS, directory-creation failure) | Deployment fault distinct from the benign "held by another instance" case; retried on the same interval. |
| `trace` | `Extractable: {:?}` | `src/core/operations/attributes/add.rs` | - | - |
| `trace` | `Set Attribute: Extractable: {:?}` | `src/core/operations/attributes/set.rs` | - | - |
| `debug` | `[crl-refresh-cron] Skipping background CRL refresh on follower region` | `src/cron.rs` | - | - |
| `warn` | `no email in JWT` | `src/middlewares/jwt/jwt_token_auth.rs` | - | Emitted when a validated JWT has no email claim, `--jwt-subject-auth` is not enabled, and `--jwt-svid-auth` is not enabled or sub is not a valid SPIFFE ID |
| `debug` | `JWT-SVID access granted to {sub}!` | `src/middlewares/jwt/jwt_token_auth.rs` | `sub`: SPIFFE ID (URI) from JWT sub claim | Workload authenticated via SPIFFE JWT-SVID with full URI mapped to KMS UserId |
| `debug` | `DeriveKey asymmetric operation completed successfully` | `src/core/operations/derive_key.rs` | - | Emitted after a non-FIPS X25519 ECDH `DeriveKey` request has validated both referenced keys, derived the shared secret, and persisted the resulting `SecretData` object. |
| `warn` | `JWK serialization failed uid={uid}: {e}` | `src/routes/jwks.rs` | `uid`: unique identifier of the key object being published in the JWKS; `e`: the `serde_json` serialization error | Emitted when a typed `Jwk` fails to serialize to JSON; the affected key is skipped and omitted from the JWKS `keys` array rather than emitting an invalid `null` entry. |
| `warn` | `JWKS refresh failed while validating a JWT-SVID: {error:?}` | `src/middlewares/jwt/jwt_token_auth.rs` | `error`: error detail | JWKS endpoint unreachable |
| `warn` | `JWT-SVID for {sub} rejected: missing or empty 'aud' claim` | `src/middlewares/jwt/jwt_token_auth.rs` | `sub`: SPIFFE ID of the rejected SVID | Possible cross-service SVID replay attempt |
| `warn` | `{:?} {} 401 unauthorized: {error}` | `src/middlewares/jwt/jwt_token_auth.rs` | `error` | - |
| `debug` | `CRL cache entry stale, refetching: {uri}` | `src/core/operations/validate.rs` | `uri` | - |
| `debug` | `vault transit: key '{name}' already exists, not re-creating` | `src/routes/spire/transit.rs` | `name` | ×2 in this file |
| `trace` | `import pgp_key: uid={}` | `src/core/operations/import.rs` | - | - |
| `error` | `AuditFileStore: audit sink failed to resume ({e}) — audit logging is disabled for this process` | `src/core/audit/store.rs` | `e` | Only reachable if the recovered log file's metadata cannot be `stat`'d at all (lock acquisition and recovery/open faults retry indefinitely and never reach here). The writer task exits and audit logging stays off for the rest of the process lifetime — it is not retried. |
| `error` | `AuditFileStore: failed to write recovery sentinel id={}: {e} — event dropped` | `src/core/audit/file_sink.rs` | `id`: sentinel event ID<br>`e`: I/O error | A torn-write-recovered or reanchor sentinel written during recovery (before the writer task exists) failed to persist; the chain does not advance past this `id` and the sentinel is dropped. |
| `debug` | `AuditFileStore: sink '{}' is at capacity — event dropped` | `src/core/audit/writer.rs` | sink name (`AuditSink::name()`) | Throttled to at most once every 500ms while blocked events keep arriving after the sink reports `is_write_capacity_exceeded() == true`. |
| `error` | `AuditFileStore: cannot open or stat audit log {} ({e}) — retrying` | `src/core/audit/file_sink.rs` | `e` | - |
| `error` | `AuditFileStore: recovery sentinel id counter overflow at i64::MAX` | `src/core/audit/file_sink.rs` | - | - |
| `error` | `AuditFileStore: exhausted resync attempts at id={id} — event dropped` | `src/core/audit/writer.rs` | `id` | - |
| `error` | `AuditFileStore: failed to write event id={id}: {e} — event dropped` | `src/core/audit/writer.rs` | `id`, `e` | - |
| `error` | `AuditFileStore: sink rejected size-cap sentinel at id={id}` | `src/core/audit/writer.rs` | `id` | - |
| `warn` | `Connected to the PostgreSQL audit backend; ignoring --audit-file-path ({}) since both were set` | `src/core/kms/mod.rs` | - | - |
| `warn` | `PostgreSQL audit backend unavailable ({e}); --audit-file-path ({}) is set but is NOT used as a runtime fallback — startup aborts` | `src/core/kms/mod.rs` | `e` | - |
| `warn` | `Logout: failed to revoke the Auth Verifier session: {e}` | `src/routes/ui_auth.rs` | `e`: network, TLS or HTTP status error returned while calling `DELETE /sessions` on the Auth Verifier | UI logout still succeeds and the `_ea_` cookie is expired, but the Auth Verifier session stays valid until it expires. Check that `auth_verifier_url` is reachable from the KMS. |
| `debug` | `Auth Verifier session cookie rejected: {e}` | `src/routes/ui_auth.rs` | `e`: reason the `_ea_` cookie was rejected (invalid signature, expired, wrong realm, empty or reserved subject) | Expected after the SAML session expires. Repeated wrong-realm rejections indicate a cookie issued for another Auth Verifier realm. |
| `warn` | `EST simplereenroll rejected: {e}` | `src/routes/est/enroll.rs` | `e` | - |
| `warn` | `SCEP request {} rejected (failInfo={}): {}` | `src/routes/scep/pki_operation.rs` | - | - |
| `info` | `GET /.well-known/est/cacerts` | `src/routes/est/cacerts.rs` | - | - |
| `info` | `GET /.well-known/est/csrattrs` | `src/routes/est/csrattrs.rs` | - | - |
| `warn` | `Legacy OpenSSL provider unavailable ({e}); old PKCS#12/RC2 formats are unsupported on this build. All other algorithms (including PQC and Covercrypt) are unaffected.` | `src/openssl_providers.rs` | `e` | - |
| `warn` | `Legacy OpenSSL provider unavailable ({e}); old PKCS#12/RC2 formats are unsupported in this test run. All other algorithms are unaffected.` | `src/openssl_providers.rs` | `e` | - |
| `debug` | `decrypt request: {}` | `src/routes/aws_xks/encrypt_decrypt/decrypt_.rs` | - | - |
| `debug` | `encrypt request: {}` | `src/routes/aws_xks/encrypt_decrypt/encrypt_.rs` | - | - |
| `debug` | `get metadata request: {}` | `src/routes/aws_xks/key_metadata.rs` | - | - |
| `debug` | `vault transit: 'exportable: true' requested for key '{name}' is ignored, transit keys are always created non-exportable` | `src/routes/spire/transit.rs` | `name` | - |
| `debug` | `{log_prefix}: validated entity={} policies={:?}` | `src/middlewares/spire_token.rs` | `log_prefix` | - |
| `trace` | `ignoring embedded key material in JWT headers (x5u: {:?}, x5c: {} cert(s), x5t: {:?}); the key is taken from the configured JWKS` | `src/middlewares/jwt/jwt_config.rs` | - | - |
| `trace` | `valid_jwt headers: typ={:?} alg={:?} kid={:?}` | `src/middlewares/jwt/jwt_config.rs` | - | - |
| `warn` | `[kv-ttl-cron] Failed to build runtime: {e}` | `src/cron.rs` | `e` | - |
| `info` | `[kv-ttl-cron] destroyed {destroyed} expired KV secret version(s)` | `src/cron.rs` | `destroyed` | - |
| `debug` | `[kv-ttl-cron] Shutdown signal received; stopping` | `src/cron.rs` | - | - |
| `debug` | `ModifyAttribute: persisting attributes for {id}` | `src/core/operations/attributes/modify.rs` | `id` | - |
| `debug` | `Object with unique identifier: {id} revoked` | `src/core/operations/revoke.rs` | `id` | - |
| `debug` | `SetAttribute: implicitly enabling rotate_automatic for key '{id}' (RotateInterval > 0 with no explicit RotateAutomatic)` | `src/core/operations/attributes/set.rs` | `id` | - |
| `trace` | `Locate: filtering out HSM key {uid} — user {user} has no grants` | `src/core/operations/locate.rs` | `uid`, `user` | - |
| `trace` | `SetAttribute: writing CKA_LABEL '{label}' on HSM key '{id}'` | `src/core/operations/attributes/set.rs` | `label`, `id` | - |
| `warn` | `SECURITY: no authentication method is configured: every request is served as the default user '{}'. Configure mTLS, JWT/OIDC, an API token or the Auth Verifier for production deployments.` | `src/start_kms_server.rs` | - | - |
| `warn` | `SECURITY: rate_limit_per_second is not set: request rate limiting is disabled.` | `src/start_kms_server.rs` | - | - |
| `warn` | `Socket server: {MAX_SOCKET_CONNECTIONS} connections already active, dropping new connection` | `src/socket_server.rs` | `MAX_SOCKET_CONNECTIONS` | - |
| `debug` | `Generated JWT for original KACLS` | `src/routes/google_cse/operations.rs` | - | - |
| `warn` | `Session: rejecting reserved service identity from stored session user_id: {error}` | `src/middlewares/session_auth.rs` | `error` | - |
| `warn` | `{log_prefix}: rejecting reserved service identity in SPIRE auth: {error}` | `src/middlewares/spire_token.rs` | `log_prefix`, `error` | - |
| `error` | `enrollment audit: {operation} event could not be queued` | `src/routes/enrollment.rs` | `operation` | Audit event lost; check the audit backend. |
| `error` | `enrollment: deactivating non-conforming certificate {uid}: {e}` | `src/routes/enrollment.rs` | `uid`, `e` | Issued certificate failed the end-entity check and was deactivated; investigate the CA/template. |
| `warn` | `` enrollment audit: {operation} refused for `{principal}` from {client}: {} `` | `src/routes/enrollment.rs` | `operation`, `principal`, `client` | - |
| `warn` | `enrollment: CA certificate not found: {uid}` | `src/routes/enrollment.rs` | `uid` | - |
| `warn` | `EST simpleenroll refused: {client} is locked out` | `src/routes/est/enroll.rs` | `client` | 10 failures lock the address out, 30 s doubling up to 1 h. |
| `warn` | `EST simpleenroll rejected: the client certificate was enrolled elsewhere` | `src/routes/est/enroll.rs` | - | - |
| `warn` | `EST simpleenroll rejected: {e}` | `src/routes/est/enroll.rs` | `e` | - |
| `warn` | `SCEP PKIOperation refused: {client} is locked out` | `src/routes/scep/pki_operation.rs` | `client` | 10 failures lock the address out, 30 s doubling up to 1 h. |
| `warn` | `SCEP: refusing a pkiMessage from {client} with an invalid transactionID ({})` | `src/routes/scep/pki_operation.rs` | `client` | - |
| `warn` | `SCEP: unreadable pkiMessage from {client}: {e}` | `src/routes/scep/pki_operation.rs` | `client`, `e` | - |
| `warn` | `SECURITY: EST/SCEP is enabled but rate_limit_per_second is not set. The enrollment endpoints are reachable before authentication; set rate_limit_per_second in the server configuration for production deployments (failed authentications are also locked out per client address).` | `src/config/params/server_params.rs` | - | Set `rate_limit_per_second` in production. |
| `warn` | `SECURITY: SCEP is enabled without TLS. A network attacker can substitute the CA certificate returned by GetCACert and observe or replay requests. Enable TLS, or have devices verify the CA fingerprint out of band.` | `src/config/params/server_params.rs` | - | Enable TLS or have devices pin the CA fingerprint. |
| `info` | `` enrollment audit: {operation} succeeded for `{principal}` from {client}: certificate {uid} `` | `src/routes/enrollment.rs` | `operation`, `principal`, `client`, `uid` | - |
| `info` | `POST /.well-known/est/simpleenroll from {client}` | `src/routes/est/enroll.rs` | `client` | - |
| `info` | `POST /.well-known/est/simplereenroll from {client}` | `src/routes/est/enroll.rs` | `client` | - |
| `info` | `SCEP PKIOperation from {client}: messageType={} transactionID={}` | `src/routes/scep/pki_operation.rs` | `client` | - |
| `debug` | `enrollment: issued certificate {uid} (serial {serial_hex}) from CA {ca_uid}` | `src/routes/enrollment.rs` | `uid`, `serial_hex`, `ca_uid` | - |
| `trace` | `RNGSeed: {} bytes` | `src/core/operations/rng_seed.rs` | - | - |
| `warn` | `` enrollment: CA `{ca_uid}` could not be used by `{ENROLLMENT_SERVICE_USER}`: {error}. The CA owner must grant it `certify` on the CA certificate and private key (and `decrypt` on the wrapping key if the CA key is wrapped, and `create` when Crypto Officers are configured). `` | `src/routes/enrollment.rs` | `ca_uid`, `ENROLLMENT_SERVICE_USER`, `error` | - |
| `error` | `` SCEP: the enrollment CA `{ca_uid}` cannot be used: {e} `` | `src/routes/scep/pki_operation.rs` | `ca_uid`, `e` | Server-side detail only: the client gets a fixed HTTP 500 without CA identifiers. |
| `warn` | `enrollment: CA certificate not found: {ca_uid}` | `src/routes/enrollment.rs` | `ca_uid` | - |
| `warn` | `enrollment: the CA private key {} is not Active` | `src/routes/enrollment.rs` | key uid | Logged only; the enrollment error carries no UID. |
| `warn` | `SCEP request {} from {client} rejected: {reason} (messageType={message_type})` | `src/routes/scep/pki_operation.rs` | `client`, `reason`, `message_type` | Counts toward the enrollment lockout. |
| `warn` | `enrollment: refused by the KMIP algorithm policy: {e}` | `src/routes/enrollment.rs` | `e` | - |
| `warn` | `enrollment: the CA private key {} is refused by the KMIP algorithm policy: {e}` | `src/routes/enrollment.rs` | `e` | - |
| `debug` | `RSA-OAEP HSM unwrap failed: {e}` | `src/routes/jose/decrypt.rs` | `e` | - |
| `info` | `POST /certificates/csr` | `src/routes/csr.rs` | - | Request to generate a PKCS#10 CSR; the HSM signs it for non-extractable keys. |
| `trace` | `found certificate {certificate_id} linked to HSM private key {}` | `src/core/certificate/find.rs` | `certificate_id` | - |
| `warn` | `could not restore CKA_WRAP/CKA_UNWRAP on HSM key {kek}: {e4}` | `src/core/wrapping/wrap.rs` | `kek`, `e4` | - |
| `warn` | `unwrap: declared {requested:?} failed for key wrapped by {unwrapping_key_uid} ({e}); retrying with the HSM default for objects wrapped before HSM wrapping honoured the requested mode` | `src/core/wrapping/unwrap.rs` | `requested`, `unwrapping_key_uid`, `e` | - |
| `info` | `Enabled CKA_WRAP/CKA_UNWRAP on HSM key encryption key {kek} for {alg:?}` | `src/core/wrapping/wrap.rs` | `kek`, `alg` | - |
| `warn` | `EST simpleenroll rejected: {reason}` | `src/routes/est/enroll.rs` | `reason` | - |
| `warn` | `EST simplereenroll rejected: {reason}` | `src/routes/est/enroll.rs` | `reason` | - |
| `debug` | `The unwrapping key {} is itself wrapped, unwrapping it first` | `src/core/wrapping/unwrap.rs` | - | - |
| `info` | `XKS {operation} internal error: {:?}` | `src/routes/aws_xks/error.rs` | `operation`: XKS operation (`Encrypt` or `Decrypt`) | - |
| `debug` | `{operation}: activation_date={:?} <= now, setting state to Active` | `src/core/operations/import.rs` | `operation`: KMIP operation (`Import` or `Register`) | - |
| `debug` | `{operation}: no activation_date or future date, setting state to PreActive` | `src/core/operations/import.rs` | `operation`: KMIP operation (`Import` or `Register`) | - |
| `trace` | `ignoring certificate '{uid}': not issued by the CA '{}'` | `src/core/certificate/find.rs` | `uid` | - |
| `trace` | `skipping certificate '{uid}': cannot parse DER` | `src/core/certificate/find.rs` | `uid` | - |
| `error` | `Failed to process request: {error_message}` | `src/routes/kmip/handlers.rs` | `error_message` | ×2 in this file |
| `warn` | `Failed to process KMIP request: {error_message}` | `src/routes/kmip/handlers.rs` | `error_message` | - |
| `error` | `Failed to convert Response TTLV to bytes: {e}` | `src/routes/kmip/handlers.rs` | `e` | - |
| `error` | `Operation processing failed: {error}` | `src/core/operations/message.rs` | `error` | - |
| `error` | `Undo of batch item {} failed, it keeps its Success status: {e}` | `src/core/operations/batch_undo.rs` | `e` | - |
| `error` | `Undo: cannot read object {uid} after batch item {item_index}: {e}` | `src/core/operations/batch_undo.rs` | `uid`, `item_index`, `e` | - |
| `error` | `Undo: cannot snapshot the batch item: {e}` | `src/core/operations/batch_undo.rs` | `e` | - |
| `warn` | `Certificate chain is invalid: {reason}` | `src/core/operations/validate.rs` | `reason` | - |
| `warn` | `ReCertify: not relinking key '{key_uid}': '{user}' cannot certify with it` | `src/core/operations/recertify.rs` | `key_uid`, `user` | - |
| `warn` | `Undo: object {uid} changed after batch item {}; the item keeps its Success status` | `src/core/operations/batch_undo.rs` | `uid` | - |
| `warn` | `Undo: snapshot budget of the batch exhausted; the item cannot be undone` | `src/core/operations/batch_undo.rs` | - | - |
| `info` | `KMIP Log operation from user {user:?}: {message:?}` | `src/core/operations/message.rs` | `user`, `message` | - |
| `info` | `KMIP Login: ticket issued to user {user:?}` | `src/core/operations/login.rs` | `user` | - |
| `info` | `KMIP Logout: ticket of user {user:?} invalidated` | `src/core/operations/login.rs` | `user` | - |
| `info` | `KMIP Set Constraints from user {user:?}: {} constraint(s)` | `src/core/operations/constraints.rs` | `user` | - |
| `info` | `Undo: batch item {} reverted, created object {uid} deleted` | `src/core/operations/batch_undo.rs` | `uid` | - |
| `info` | `Undo: batch item {} reverted, object {} restored to state {}` | `src/core/operations/batch_undo.rs` | - | - |
| `debug` | `Added object attribute` | `src/core/operations/attributes/add.rs` | - | - |
| `debug` | `Azure EKM unwrap, correlation id {}` | `src/routes/azure_ekm/handlers.rs` | - | - |
| `debug` | `Azure EKM wrap, correlation id {}` | `src/routes/azure_ekm/handlers.rs` | - | - |
| `debug` | `Created secret data` | `src/core/kms/other_kms_methods.rs` | - | - |
| `debug` | `Created symmetric key` | `src/core/kms/other_kms_methods.rs` | - | - |
| `debug` | `CreateKeyPair request` | `src/core/operations/create_key_pair.rs` | - | - |
| `debug` | `ModifyAttribute request` | `src/core/operations/attributes/modify.rs` | - | - |
| `debug` | `Set object attribute` | `src/core/operations/attributes/set.rs` | - | - |
| `debug` | `SetAttribute request` | `src/core/operations/attributes/set.rs` | - | - |
| `debug` | `Signature verification with key {}: {validity_indicator:?}` | `src/core/operations/signature_verify.rs` | `validity_indicator` | - |
| `debug` | `socket server: received request ({} bytes)` | `src/socket_server.rs` | - | - |
| `debug` | `Synchronized embedded object attributes` | `src/core/operations/attributes/add.rs` | - | - |
| `debug` | `Synchronized embedded object attributes` | `src/core/operations/attributes/set.rs` | - | - |
| `trace` | `[destroy-core] uid={handle} type={:?} pre-state={:?}` | `src/core/operations/destroy.rs` | `handle` | - |
| `trace` | `[destroy] uid={} type={:?} state={:?} remove={}` | `src/core/operations/destroy.rs` | - | - |
| `trace` | `[revoke] cascade skipped: {msg}` | `src/core/operations/revoke.rs` | `msg` | - |
| `trace` | `Activate request` | `src/core/operations/activate.rs` | - | - |
| `trace` | `AddAttribute request` | `src/core/operations/attributes/add.rs` | - | - |
| `trace` | `certificate parent id is: {parent_id}` | `src/core/operations/export_get.rs` | `parent_id` | - |
| `trace` | `Certify key-pair subject {unique_identifier}` | `src/core/operations/certify/certify_op.rs` | `unique_identifier` | - |
| `trace` | `Certify public-key subject {unique_identifier}` | `src/core/operations/certify/certify_op.rs` | `unique_identifier` | - |
| `trace` | `Check request` | `src/core/operations/check.rs` | - | - |
| `trace` | `Create request` | `src/core/operations/create.rs` | - | - |
| `trace` | `CreateSplitKey request` | `src/core/operations/create_split_key.rs` | - | - |
| `trace` | `DeleteAttribute request` | `src/core/operations/attributes/delete.rs` | - | - |
| `trace` | `Destroy request` | `src/core/operations/destroy.rs` | - | - |
| `trace` | `DiscoverVersions request` | `src/core/operations/discover_versions.rs` | - | - |
| `trace` | `Encrypting with symmetric key` | `src/core/operations/encrypt.rs` | - | - |
| `trace` | `Export request` | `src/core/operations/export.rs` | - | - |
| `trace` | `Get request` | `src/core/operations/get.rs` | - | - |
| `trace` | `get_attribute_list uid={} refs=[{}]` | `src/core/operations/attributes/get_list.rs` | - | - |
| `trace` | `GetAttributes request` | `src/core/operations/attributes/get.rs` | - | - |
| `trace` | `Locate request` | `src/core/operations/locate.rs` | - | - |
| `trace` | `Mac: part: {part:?}, data len: {}` | `src/core/operations/mac.rs` | `part` | - |
| `trace` | `` PKCS#11 `{func:?}` not implemented `` | `src/core/operations/pkcs11.rs` | `func` | - |
| `trace` | `Private key lifecycle attributes initialized` | `src/core/operations/create_key_pair.rs` | - | - |
| `trace` | `Processing requested attribute references` | `src/core/operations/attributes/get.rs` | - | - |
| `trace` | `Public key lifecycle attributes initialized` | `src/core/operations/create_key_pair.rs` | - | - |
| `trace` | `Query request` | `src/core/operations/query.rs` | - | - |
| `trace` | `ReCertify request` | `src/core/operations/recertify.rs` | - | - |
| `trace` | `Register request` | `src/core/operations/register.rs` | - | - |
| `trace` | `ReKey request` | `src/core/operations/rekey/symmetric/mod.rs` | - | - |
| `trace` | `ReKeyKeyPair request` | `src/core/operations/rekey/keypair/mod.rs` | - | - |
| `trace` | `request: {username} ({} bytes)` | `src/start_kms_server.rs` | `username` | - |
| `trace` | `Retrieved object attributes` | `src/core/operations/attributes/get.rs` | - | - |
| `trace` | `Retrieved object for activation` | `src/core/operations/activate.rs` | - | - |
| `trace` | `Retrieved object for AddAttribute` | `src/core/operations/attributes/add.rs` | - | - |
| `trace` | `Retrieved object for DeleteAttribute` | `src/core/operations/attributes/delete.rs` | - | - |
| `trace` | `Retrieved object for GetAttributes` | `src/core/operations/attributes/get.rs` | - | - |
| `trace` | `Returning object attributes` | `src/core/operations/attributes/get.rs` | - | - |
| `trace` | `Revoke request` | `src/core/operations/revoke.rs` | - | - |
| `trace` | `RNGRetrieve request` | `src/core/operations/rng_retrieve.rs` | - | - |
| `trace` | `Sign request` | `src/core/operations/sign.rs` | - | - |
| `trace` | `SignatureVerify request` | `src/core/operations/signature_verify.rs` | - | - |
| `trace` | `Validate request` | `src/core/operations/validate.rs` | - | - |
| `warn` | `Failed to persist automatic transition of object {} to {target}: {e}` | `src/core/retrieve_object_utils.rs` | `target`, `e` | - |
| `info` | `[auto-rotate] Key {uid} was modified concurrently ({msg}); skipped until the next check` | `src/core/operations/auto_rotate.rs` | `uid`, `msg` | - |
| `trace` | `Auto-transitioning object {} from {effective_state} to {target}` | `src/core/retrieve_object_utils.rs` | `effective_state`, `target` | - |
| `error` | `KV API internal error: {detail}` | `src/routes/kv/error.rs` | `detail` | - |
| `error` | `SSH_CERTIFICATE_ISSUED: SSH certificate signed by the KMS CA` | `src/routes/ssh/mod.rs` | - | - |
| `warn` | `[kv-ttl-cron] cannot expire KV version object {uid}: {error}` | `src/routes/kv/metadata.rs` | `uid`, `error` | - |
| `warn` | `[kv-ttl-cron] sweep failed: {e}` | `src/cron.rs` | `e` | - |
| `warn` | `Session: refusing a cookie-authenticated {} without a JSON Content-Type` | `src/middlewares/session_auth.rs` | - | - |
| `debug` | `KMIP request [{}] protocol_version={major}.{minor} unique_identifier={} cryptographic_algorithm={} block_cipher_mode={}` | `src/routes/kmip/audit.rs` | `major`, `minor` | - |
| `trace` | `Mac: AES {mode:?}` | `src/core/operations/mac.rs` | `mode` | - |
| `warn` | `[cluster-heartbeat] Failed to build runtime: {e}` | `src/cron.rs` | `e` | - |
| `warn` | `[cluster-heartbeat] Failed to list live nodes: {e}` | `src/cron.rs` | `e` | - |
| `warn` | `[cluster-heartbeat] Failed to list nodes before heartbeat: {e}` | `src/cron.rs` | `e` | - |
| `warn` | `[cluster-heartbeat] Failed to list nodes during election: {e}` | `src/cron.rs` | `e` | - |
| `warn` | `[cluster-heartbeat] Failed to persist node heartbeat: {e}` | `src/cron.rs` | `e` | - |
| `warn` | `[cluster-heartbeat] Failed to publish leader status: {e}` | `src/cron.rs` | `e` | - |
| `warn` | `[cluster-heartbeat] Leader election failed: {e}` | `src/cron.rs` | `e` | - |
| `warn` | `[{lock_name}] Failed to acquire or release cluster lock: {e}` | `src/cron.rs` | `lock_name`, `e` | - |
| `warn` | `health check: {what}: {detail}` | `src/routes/health.rs` | `what`, `detail` | - |
| `info` | `GET /cluster/status {}` | `src/routes/cluster.rs` | - | - |
| `debug` | `[auto-rotate-cron] Skipping auto-rotation on follower region` | `src/cron.rs` | - | - |
| `debug` | `[cluster-heartbeat] Shutdown signal received; stopping` | `src/cron.rs` | - | - |
| `debug` | `[{lock_name}] Skipping scheduled work; another node holds the lock` | `src/cron.rs` | `lock_name` | - |
| `info` | `Encrypted Data: alg={:?} value_len={}` | `src/routes/ms_dke/mod.rs` | - | - |
| `trace` | `ciphertext (ECB): {} bytes, aad: {} bytes, padding_method: {padding_method:?}` | `src/core/operations/decrypt.rs` | `padding_method` | - |
| `trace` | `ciphertext: {} bytes, nonce: {} bytes, aad: {} bytes, tag: {} bytes, padding_method: {padding_method:?}` | `src/core/operations/decrypt.rs` | `padding_method` | - |
| `trace` | `object_handle: <{} chars>, user: {user}, operation_type: {operation_type:?}` | `src/core/retrieve_object_utils.rs` | `user`, `operation_type` | - |
| `trace` | `POST /{key_name}/{key_id}/Decrypt` | `src/routes/ms_dke/mod.rs` | `key_name`, `key_id` | - |
| `trace` | `Request: request_context={:?} alg={:?} value_len={}` | `src/routes/azure_ekm/mod.rs` | - | ×2 in this file |
| `trace` | `Certify: unique_identifier={:?}, request type={:?}, request value: {}` | `src/core/operations/certify/certify_op.rs` | - | - |
| `trace` | `Decrypt: uid={:?}, data: {}` | `src/core/operations/decrypt.rs` | - | - |
| `warn` | `[crl-refresh-cron] Failed to load CRL for '{issuer_id}': {e}` | `src/cron.rs` | `issuer_id` (CA certificate UID), `e` (database error) | The revoked-certificates check is skipped for this issuer until the next run. |
| `warn` | `[crl-refresh-cron] Revocation check failed for '{issuer_id}': {e}` | `src/cron.rs` | `issuer_id` (CA certificate UID), `e` (error) | Comparing the stored CRL with the revoked certificates failed; retried at the next run. |
| `info` | `[crl-refresh-cron] Regenerating CRL for issuer '{issuer_id}' ({refresh_reason})` | `src/cron.rs` | `issuer_id` (CA certificate UID), `refresh_reason` (`expires within <N>h` or `revoked certificates changed`) | Leader region only. |
| `debug` | `Session: authenticated user '{username}'` | `src/middlewares/session_auth.rs` | `username` | - |
| `debug` | `UI session cookie rejected: {reason}` | `src/middlewares/ui_session.rs` | `reason` | - |
| `warn` | `` AWS XKS is enabled but `crypto_officer.users` is empty: no Crypto Officer is configured to monitor, rotate, revoke, or destroy XKS keys. AWS never triggers these operations on your behalf — configure a Crypto Officer and use the API token to manage XKS keys as `default_username`. External TLS/JWT identities must differ from `default_username`. See crate/server/src/routes/aws_xks/README.md. `` | `src/start_kms_server.rs` | - | - |
| `warn` | `External identity collides with the KMS default_username` | `src/middlewares/ensure_auth.rs` | - | - |
| `debug` | `vault transit: created {AES256_GCM96} key '{name}' version {version}` | `src/routes/spire/transit_encryption.rs` | `AES256_GCM96`, `name`, `version` | - |
| `debug` | `vault transit: decryption failed: {reason}` | `src/routes/spire/transit_encryption.rs` | `reason` | - |
| `trace` | `{} vault transit decrypt/{name}` | `src/routes/spire/transit_encryption.rs` | `name` | - |
| `trace` | `{} vault transit encrypt/{name}` | `src/routes/spire/transit_encryption.rs` | `name` | - |
| `trace` | `{} vault transit keys/{name}/rotate` | `src/routes/spire/transit_encryption.rs` | `name` | - |
| `warn` | `OPA_DENIED: request denied by the OPA policy, or OPA was unavailable (fail-closed)` | `src/core/retrieve_object_utils.rs` | Structured fields: `user`, `roles`, `user_domain`, `operation`, `object_id`, `object_domain`, `mode` | Audit event on the `audit` log target, emitted only when `RUST_LOG` enables it (for example `audit=warn`). Also raised when OPA is unreachable (fail-closed). Identity and domain fields use `Debug` formatting, so control characters are escaped. |
| `warn` | `` SECURITY: `--opa-url` uses cleartext http:// to a non-loopback host. Authorization decisions travel unauthenticated and unencrypted: keep OPA on the KMS host's loopback or a trusted private network, or put it behind a TLS-terminating proxy and use https://. `` | `src/config/params/server_params.rs` | - | Logged once at startup, only when `opa_allow_cleartext_http` is set: without it the server refuses to start. Cleartext HTTP is acceptable only on a trusted private network such as the Compose network of `deploy/rbac_rego`: the KMS has no OPA-specific authentication and cannot authenticate its answers. |
| `debug` | `JWT Access granted to {email:?}!` | `src/middlewares/jwt/jwt_token_auth.rs` | `email`: email claim used as the authenticated username | Escaped with `Debug` formatting; emitted on successful OIDC JWT authentication. |
| `warn` | `[metrics] Failed to sync kms.keys.active.count: {e}` | `src/core/otel_metrics.rs` | `e` | - |
| `warn` | `[metrics] Failed to sync kms.keys.expiring_soon.count: {e}` | `src/core/otel_metrics.rs` | `e` | - |
| `debug` | `[metrics] kms.keys.active.count synced: {} bucket(s)` | `src/core/otel_metrics.rs` | - | - |
| `warn` | `login_as: too many attempts from {client_ip}` | `src/routes/ui_auth.rs` | `client_ip` (peer, or the client reported by a trusted proxy) | The per-IP or per-username `login_as` quota is exhausted; the request is answered `429` and not relayed. |
| `warn` | `UI session cookie refresh failed: {e}` | `src/middlewares/ui_session.rs` | `e` (error) | The refreshed cookie could not be sealed; the previous cookie stays valid until it expires. |
| `warn` | `UI session revocation failed: {e}` | `src/middlewares/ui_session.rs` | `e` (error) | Logout could not record the revocation in the database; the browser cookie is dropped, but a copy of it stays valid until it expires. |
| `warn` | `UI session revocation lookup failed, refusing the session: {e}` | `src/middlewares/ui_session.rs` | `e` (error) | The database could not be read; the logged-in session is refused (fail closed). |
| `warn` | `` ui_session_salt is not configured — using a randomly generated ephemeral session key. Sessions will be invalidated on server restart and are not portable across instances. For persistent sessions and load-balanced deployments, set `ui_session_salt` (or KMS_SESSION_SALT) to a strong random secret value. `` | `src/start_kms_server.rs` | - | Each instance seals its cookies with its own random key, so behind a load balancer users are logged out whenever a request reaches another instance. |
| `debug` | `UI session cookie rejected: revoked` | `src/middlewares/ui_session.rs` | - | The session id was revoked by a logout on this or another instance. |
| `error` | `OCSP certificate status lookup failed: {e}` | `src/routes/ocsp/handler.rs` | `e` | - |
| `debug` | `Serving UI feature flags` | `src/routes/ui_auth.rs` | - | - |
| `trace` | `GET /ui/config` | `src/routes/ui_auth.rs` | - | - |
| `warn` | `[{idx}] CRL not obtainable for '{:?}', skipping revocation check: {e}` | `src/core/operations/validate.rs` | `idx`, `e` | - |
| `error` | `cannot bind stored object {uid} to its row: {e}` | `src/core/wrapping/wrap.rs` | `uid`, `e` | - |
| `warn` | `failed to bind dependant {dep_uid} to its row: {e}, skipping` | `src/core/operations/rekey/common.rs` | `dep_uid`, `e` | - |
| `warn` | `SECURITY: no key_encryption_key is configured: objects are stored without server-side KEK wrapping and are not bound to their database row. Configure a KEK for production deployments.` | `src/start_kms_server.rs` | - | - |
| `warn` | `SECURITY: audit logging is disabled: KMIP (HTTP and socket) and provider requests are not recorded. Enable it with --audit-enable (KMS_AUDIT_ENABLE) for production deployments.` | `src/start_kms_server.rs` | - | Enable audit logging for production deployments, see [Audit logging](./audit-logs.md). |
| `debug` | `KACLS migration token validation skipped: {e}` | `src/routes/google_cse/jwt.rs` | `e` | - |
| `trace` | `authentication token validated for {email}` | `src/routes/google_cse/jwt.rs` | `email` | - |
| `warn` | `HSM instance '{}': hsm_admin "*" grants HSM administration to every authenticated user` | `src/core/kms/hsm_reload.rs` | - | - |
| `warn` | `secret passed on the command line via {flag}: it is visible in the process list; use the KMS_* environment variable or the config file` | `src/startup.rs` | `flag` | - |
| `warn` | `log_to_syslog is ignored on Windows: logs go to stdout and the rolling log files` | `src/startup.rs` | - | - |
| `error` | `[audit-checkpoint] cannot write the checkpoint at id={}: {e}` | `src/core/audit/checkpoint.rs` | `e` | - |
| `error` | `[audit-checkpoint] timestamp authority failure: {e}` | `src/core/audit/checkpoint.rs` | `e` | - |
| `error` | `audit: event not recorded — rejecting response` | `src/middlewares/audit/mod.rs` | - | - |
| `error` | `audit: event(s) not recorded — rejecting response` | `src/middlewares/audit/mod.rs` | - | - |
| `error` | `audit: intent record not persisted — refusing request (fail-closed)` | `src/middlewares/audit/mod.rs` | - | - |
| `error` | `audit: intent record not persisted — refusing request (fail-closed)` | `src/routes/kmip/handlers.rs` | - | - |
| `error` | `AuditFileStore: channel full, audit record refused (fail-closed)` | `src/core/audit/store.rs` | - | - |
| `error` | `AuditFileStore: writer task has stopped, audit record refused (fail-closed)` | `src/core/audit/store.rs` | - | - |
| `debug` | `[audit-checkpoint] shutdown signal received` | `src/core/audit/checkpoint.rs` | - | - |
| `error` | `[audit-checkpoint] Failed to build runtime, audit checkpoints are NOT written: {e}` | `src/cron.rs` | `e` | - |
| `warn` | `stored object {uid} is bound to row {bound_uid}: left untouched` | `src/core/wrapping/wrap.rs` | `uid`, `bound_uid` | - |
| `info` | `bound {bound} stored objects to their row ({failed} failed)` | `src/core/wrapping/wrap.rs` | `bound`, `failed` | - |
| `info` | `stored objects already bound for KEK {kek}: skipping the scan` | `src/core/wrapping/wrap.rs` | `kek` | - |
| `debug` | `Azure EKM: key '{key_name}' resolved to '{}' for user {user}` | `src/routes/azure_ekm/handlers.rs` | `key_name`, `user` | - |
| `warn` | `[events] cannot build the runtime, events are NOT delivered: {e}` | `src/core/events/mod.rs` | `e` | - |
| `warn` | `[events] cannot derive the signing keys, events are NOT delivered: {e}` | `src/core/events/dispatcher.rs` | `e` | - |
| `warn` | `[events] event {} not delivered to {} after {attempts} attempt(s): {last_error}` | `src/core/events/dispatcher.rs` | `attempts`, `last_error` | - |
| `warn` | `[events] ignoring subscription {}: bad definition: {e}` | `src/core/events/dispatcher.rs` | `e` | - |
| `info` | `DELETE /events/subscriptions` | `src/routes/events.rs` | - | - |
| `info` | `POST /events/subscriptions` | `src/routes/events.rs` | - | - |
| `debug` | `[events] {} delivered to {}` | `src/core/events/dispatcher.rs` | - | - |
| `warn` | `[certificate-expiry] Failed to build runtime, no expiry scan: {e}` | `src/cron.rs` | `e` | - |
| `warn` | `[certificate-expiry] scan failed: {e}` | `src/core/operations/certificate_expiry.rs` | `e` | - |
| `info` | `GET /certificates` | `src/routes/certificates.rs` | - | - |
| `debug` | `[certificate-expiry] Shutdown signal received; stopping` | `src/cron.rs` | - | - |
| `debug` | `[certificate-expiry] Skipping the scan on follower region` | `src/cron.rs` | - | - |
| `info` | `certificate.expiry.warning: {} expires within {threshold_days} day(s)` | `src/core/operations/certificate_expiry.rs` | `threshold_days` | - |
| `info` | `GET /support/bundle {user}` | `src/routes/support_bundle.rs` | `user` | - |
| `info` | `Vault-compatible API enabled: transit at {transit_scope_path}, PKI at {}, auth proxy at /v1/auth` | `src/start_kms_server.rs` | `transit_scope_path` | - |
| `debug` | `vault pki sign-intermediate: requested_validity_days={days}` | `src/routes/spire/pki.rs` | `days` | - |
| `warn` | `CBOM: certificate {uid} is not valid DER, classified from its attributes: {e}` | `src/core/inventory/mod.rs` | `uid`, `e` | - |
| `info` | `GET /v1/inventory/cbom {user}` | `src/routes/inventory.rs` | `user` | - |
| `error` | `cannot re-wrap stored object {uid} from the previous key encryption key {kek}: {e}` | `src/core/wrapping/wrap.rs` | `uid`, `kek`, `e` | `uid`: row that kept its old wrapping; `kek`: previous key encryption key; `e`: cause. Startup fails after the scan and the next start retries; keep the previous KEK available |
| `error` | `cannot re-wrap stored object {uid} with rsa-aes-key-wrap: {e}` | `src/core/wrapping/wrap.rs` | `uid`, `e` | - |
| `warn` | `Skipping key uid={uid} from JWKS (unwrap failed): {e}` | `src/routes/jwks.rs` | `uid`, `e` | - |
| `info` | `key_encryption_key {kek} no longer uses rsa-aes-key-wrap: the re-wrap marker is cleared` | `src/core/wrapping/wrap.rs` | `kek` | - |
| `info` | `migrating stored objects from the previous key encryption key {previous}{} to {kek}` | `src/core/wrapping/wrap.rs` | `previous`: previous key encryption key UID; `kek`: current `key_encryption_key` | Start of the one-time migration (`previous_key_encryption_key` or `kek_row_bound`) |
| `info` | `re-wrapped {bound} stored objects from the previous key encryption key {kek} ({failed} failed)` | `src/core/wrapping/wrap.rs` | `bound`: rows re-wrapped under the new KEK; `kek`: previous KEK; `failed`: rows left wrapped by it | Any `failed` > 0 fails startup |
| `info` | `re-wrapped {bound} stored objects with rsa-aes-key-wrap ({failed} failed)` | `src/core/wrapping/wrap.rs` | `bound`, `failed` | - |
| `info` | `stored objects already migrated from the previous key encryption key {previous}: skipping the scan` | `src/core/wrapping/wrap.rs` | `previous`: previous key encryption key UID | `kek_migrated_from` marker matches: no scan |
| `info` | `stored objects already re-wrapped with rsa-aes-key-wrap for KEK {kek}: skipping the scan` | `src/core/wrapping/wrap.rs` | `kek` | - |
| `info` | `waiting for another server instance holding '{lock_name}'` | `src/core/wrapping/wrap.rs` | `lock_name` | - |
| `debug` | `{uid}: not extractable, the operation runs in the HSM` | `src/core/wrapping/hsm_transport_key.rs` | `uid` | - |
| `debug` | `{uid}: {e}, the previous transport key generation may stand in` | `src/core/wrapping/hsm_transport_key.rs` | `uid`, `e` | - |
| `warn` | `HSM ReKey: failed to set the Activation Date of '{new}': {e}` | `src/core/operations/rekey/hsm.rs` | `new`, `e` | - |
| `warn` | `HSM ReKey: failed to set the Deactivation Date of '{old}': {e}` | `src/core/operations/rekey/hsm.rs` | `old`, `e` | - |
| `trace` | `create_base_openssl_acceptor: setting TLS groups for {server_type}: {groups}` | `src/tls_config.rs` | `server_type`, `groups` | - |
| `trace` | `SetAttribute: disabling rotation schedule on HSM key '{id}'` | `src/core/operations/attributes/set.rs` | `id` | - |
| `trace` | `SetAttribute: writing a {days}-day rotation schedule on HSM key '{id}'` | `src/core/operations/attributes/set.rs` | `days`, `id` | - |
| `warn` | `Locate: failed to persist transition of object {uid} to {target}: {e}` | `src/core/operations/locate.rs` | `uid`, `target`, `e` | - |
| `warn` | `Azure EKM: failed to stamp {AZURE_EKM_SYSTEM_TAG} on '{key_name}': {e}` | `src/routes/azure_ekm/mod.rs` | `AZURE_EKM_SYSTEM_TAG`, `key_name`, `e` | - |
| `debug` | `DeriveKey NIST800-108-C stored {uid}` | `src/core/operations/derive_key_hsm.rs` | `uid`: stored wrapped derived key | Logs no key material: the key is stored wrapped under the distribution KEK |
| `debug` | `Imported the wrapped key into the HSM as {uid}` | `src/core/operations/import_hsm.rs` | `uid`: `hsm::` identifier of the new token key | Logs no key material: the unwrap ran inside the HSM |
| `warn` | `[expiry-alert-cron] Failed to build runtime: {e}` | `src/cron.rs` | `e` | - |
| `warn` | `[expiry-alert] Cannot parse certificate {uid}: {e}` | `src/cron.rs` | `uid`, `e` | - |
| `warn` | `[expiry-alert] Failed to list objects: {e}` | `src/cron.rs` | `e` | - |
| `warn` | `[expiry-alert] Failed to load certificate {uid}: {e}` | `src/cron.rs` | `uid`, `e` | - |
| `warn` | `[expiry-alert] {} {} expires in {days_left} day(s) at {expires_at} ({})` | `src/cron.rs` | `days_left`, `expires_at` | - |
| `info` | `expiry_check` | `src/cron.rs` | - | - |
| `debug` | `[expiry-alert-cron] Shutdown signal received; stopping` | `src/cron.rs` | - | - |
| `debug` | `[expiry-alert] Skipping expiry check on follower region` | `src/cron.rs` | - | - |
| `warn` | `[expiry-alert] Failed to write {n} expiry event(s) to the audit trail` | `src/cron.rs` | `n` | - |
| `error` | `` [region-leader] failed to refresh the claim of region `{region_id}`: {e} `` | `src/core/region_leader.rs` | `region_id`, `e` | - |
| `error` | `` [region-leader] two leaders: region `{holder}` claimed the leadership {age_secs}s ago while this region `{region_id}` is leader. Stop and fence one of the two regions `` | `src/core/region_leader.rs` | `holder`, `age_secs`, `region_id` | - |
| `info` | `` [region-leader] the claim of region `{holder}` is {age_secs}s old and expired: region `{region_id}` takes the leadership `` | `src/core/region_leader.rs` | `holder`, `age_secs`, `region_id` | - |
| `debug` | `` [region-leader] claim of region `{region_id}` refreshed `` | `src/core/region_leader.rs` | `region_id` | - |
| `warn` | `cannot delete the old log file {old}: {e}` | `src/startup.rs` | `old`, `e` | - |
| `warn` | `cannot prune the rolling log files in {}: {e}` | `src/startup.rs` | `e` | - |
| `warn` | `` JWT provider `{issuer}` has no audience: any token it issued for another application is accepted. Append the expected audience to `jwt_auth_provider` (`issuer,jwks_uri,audience`). `` | `src/config/params/server_params.rs` | `issuer` | - |
| `warn` | `rolling log retention is not running: {e}` | `src/startup.rs` | `e` | - |
| `info` | `deleted {n} rolling log file(s) older than the newest {keep}` | `src/startup.rs` | `n`, `keep` | - |
| `warn` | `[auto-rotate] Cannot record the renewal warning of {uid}: {e}` | `src/core/operations/auto_rotate.rs` | `uid`: key whose rotation is due; `e`: database error | The `expiring` warning is not sent this run; the next scheduled run retries it. |
| `warn` | `[events] event {} not delivered to {}: {SATURATED}` | `src/core/events/dispatcher.rs` | event id, webhook URL, `SATURATED`: fixed reason text | The webhook already has 8 deliveries in flight (slow or unreachable receiver); the event is stored as a dead letter at once. |
| `debug` | `alternative names not reported: {e}` | `src/core/operations/attributes/get.rs` | `e` | - |
| `debug` | `Created Key Pair with cryptographic algorithm {:?}` | `src/core/operations/create_key_pair.rs` | - | - |
| `debug` | `Created Object of type {:?}` | `src/core/operations/create.rs` | - | - |
| `error` | `KEY_{}: object {action}d by an administrator` | `src/core/operations/disable_key.rs` | `action` | - |
| `info` | `POST /keys/disable` | `src/routes/key_disable.rs` | - | - |
| `info` | `POST /keys/enable` | `src/routes/key_disable.rs` | - | - |
| `debug` | `{action}d key {id}` | `src/core/operations/disable_key.rs` | `action`, `id` | - |
| `warn` | `the TSA certificate {uid} has no PrivateKeyLink attribute` | `src/routes/tsp/signer.rs` | `uid` | - |
| `info` | `POST /tsp: time-stamp response issued for {user}: serial {}, {} byte request` | `src/routes/tsp/mod.rs` | `user` | - |
| `debug` | `POST /tsp from {user}: {} byte request` | `src/routes/tsp/mod.rs` | `user` | - |
| `warn` | `CMC: request refused: {}` | `src/core/operations/cmc.rs` | - | - |
| `warn` | `CMC: request {} refused: {}` | `src/core/operations/cmc.rs` | - | - |
| `warn` | `CMC: revocation {} refused: {}` | `src/core/operations/cmc.rs` | - | - |
| `warn` | `CMS verification failed: {reason}` | `src/routes/cms/mod.rs` | `reason` | - |
| `info` | `POST /cmc: response for {user}: {} bytes` | `src/routes/cmc/mod.rs` | `user` | - |
| `debug` | `CMC: request signed by {:?}` | `src/core/operations/cmc.rs` | - | - |
| `debug` | `CMS open failed: {e}` | `src/core/operations/cms.rs` | `e` | - |
| `debug` | `CMS open: invalid message: {e}` | `src/core/operations/cms.rs` | `e` | - |
| `debug` | `CMS open: no certificate for the key: {e}` | `src/core/operations/cms.rs` | `e` | - |
| `debug` | `CMS verify: invalid message: {e}` | `src/core/operations/cms.rs` | `e` | - |
| `debug` | `original KACLS is this KACLS: unwrapping locally` | `src/routes/google_cse/operations.rs` | - | - |
| `error` | `certify audit: the profile refusal event could not be queued` | `src/core/operations/certify/build_certificate.rs` | - | - |
| `warn` | `` certify audit: `{user}` refused by the issuance profile `{}` of issuer {}: {reason} `` | `src/core/operations/certify/build_certificate.rs` | `user`, `reason` | - |
| `warn` | `JWT for subject {sub} rejected: missing or empty 'aud' claim` | `src/middlewares/jwt/jwt_token_auth.rs` | `sub` = `sub` claim of the token | `--jwt-subject-auth`: the token carries no usable audience; mint it for the KMS audience (e.g. a projected ServiceAccount token with `audience: cosmian-kms`). |
| `debug` | `JWT subject access granted to {sub}` | `src/middlewares/jwt/jwt_token_auth.rs` | `sub` = `sub` claim of the token | - |
| `debug` | `POST /cmc from {user}: {} byte request` | `src/routes/cmc/mod.rs` | `user` | - |
| `trace` | `POST /v1/cms/envelope` | `src/routes/cms/mod.rs` | - | - |
| `trace` | `POST /v1/cms/open` | `src/routes/cms/mod.rs` | - | - |
| `trace` | `POST /v1/cms/sign` | `src/routes/cms/mod.rs` | - | - |
| `trace` | `POST /v1/cms/verify` | `src/routes/cms/mod.rs` | - | - |
| `warn` | `CMC: cannot delete the public key {key_uid}: {e}` | `src/core/operations/cmc.rs` | `key_uid`, `e` | - |
| `info` | `CRL {crl_number} for issuer '{issuer_certificate_id}' not stored: the database holds a CRL with a CRL Number greater than or equal to it` | `src/core/operations/generate_crl.rs` | `crl_number`, `issuer_certificate_id` | - |
| `warn` | `` AWS XKS create: could not stamp `{AWS_XKS_SYSTEM_TAG}` on {uid}: {err} `` | `src/routes/aws_xks/key_metadata.rs` | `AWS_XKS_SYSTEM_TAG`, `uid`, `err` | - |
| `warn` | `` AWS XKS create: key {uid} already exists with a direct `{AWS_XKS_SERVICE_USER}` grant; stamping `{AWS_XKS_SYSTEM_TAG}` and preserving existing grants. `` | `src/routes/aws_xks/key_metadata.rs` | `uid`, `AWS_XKS_SERVICE_USER`, `AWS_XKS_SYSTEM_TAG` | - |
| `warn` | `` AWS XKS: failed to backfill `{AWS_XKS_SYSTEM_TAG}` on key `{uid}`: {error} `` | `src/start_kms_server.rs` | `AWS_XKS_SYSTEM_TAG`, `uid`, `error` | - |
| `warn` | `` AWS XKS: found {} object(s) with mutable legacy tag `{AWS_XKS_LEGACY_TAG}` and no direct `{AWS_XKS_SERVICE_USER}` grant ({}); no ACLs were changed automatically. Verify provenance and grant `{AWS_XKS_SERVICE_USER}` explicitly if any UID is a genuine legacy XKS key. `` | `src/start_kms_server.rs` | `AWS_XKS_LEGACY_TAG`, `AWS_XKS_SERVICE_USER` | - |
| `warn` | `` AWS XKS: skipping reconcile for key `{uid}` (grant check failed: {error}) `` | `src/start_kms_server.rs` | `uid`, `error` | - |
| `warn` | `` AWS XKS: skipping reconcile for key `{uid}` (object lookup failed: {error}) `` | `src/start_kms_server.rs` | `uid`, `error` | - |
| `warn` | `cannot listen to SIGHUP, the HSM configuration can only be reloaded with POST /hsm/reload: {e}` | `src/core/kms/hsm_reload.rs` | `e`: signal registration error | Startup; `SIGHUP` then keeps its default action (terminate) |
| `warn` | `HSM configuration reload refused: its audit intent cannot be recorded` | `src/core/kms/hsm_reload.rs` | - | Fail-closed audit: the `SIGHUP` reload is not applied |
| `warn` | `HSM configuration reload: cannot load the configuration: {e}` | `src/core/kms/hsm_reload.rs` | `e`: load or parse error, with its line, values redacted | The API answer only says the configuration cannot be loaded |
| `warn` | `HSM configuration reload: failed to write its audit event` | `src/core/kms/hsm_reload.rs` | - | The reload result stands; check the audit backend |
| `warn` | `HSM configuration reload: restoring HSM slots failed: {undo_error}` | `src/core/kms/hsm_reload.rs` | `undo_error`: HSM error while restoring the previous slots | Security: an HSM instance may run with a partial configuration; restart the KMS |
| `warn` | `HSM instance '{}': the PIN of slot(s) {:?} could not be checked: another session keeps the token logged in` | `src/core/kms/hsm_reload.rs` | `{}`: HSM instance prefix; `{:?}`: slot ids | The reload is applied; check the PIN with an operation on the slot |
| `info` | `` AWS XKS: backfilled `{AWS_XKS_SYSTEM_TAG}` on {stamped} existing key(s) already granted to `{AWS_XKS_SERVICE_USER}` `` | `src/start_kms_server.rs` | `AWS_XKS_SYSTEM_TAG`, `stamped`, `AWS_XKS_SERVICE_USER` | - |
| `info` | `HSM configuration reloaded ({}): added {:?}, removed {:?}, changed {:?}; every other setting keeps its startup value` | `src/core/kms/hsm_reload.rs` | `{}`: trigger; then the added, removed and changed HSM instance prefixes | Never contains a PIN |
| `info` | `KMIP Set Defaults from user {user:?}: {} object default(s)` | `src/core/operations/defaults.rs` | `user` | - |
| `info` | `POST /hsm/reload {user}` | `src/routes/mod.rs` | `user`: authenticated caller | - |
| `info` | `SIGHUP received: reloading the HSM configuration` | `src/core/kms/hsm_reload.rs` | - | - |
| `debug` | `Certify: no issuer link on the certificate request, signing with the default CA '{uid}'` | `src/core/operations/certify/resolve_issuer.rs` | `uid`: the `[kmip] certify_default_ca_uid` certificate UID | A Certify of a PKCS#10 request without issuer link uses the configured default CA; the requester's `certify` rights are still checked |
| `info` | `unwrapped a KMS <= 4.18 RFC 5649 wrapped key for resource_name {:?}` | `src/routes/google_cse/operations.rs` | - | - |
| `trace` | `state {state} does not allow operation {operation_type}` | `src/core/retrieve_object_utils.rs` | `state`, `operation_type` | - |
| `debug` | `[crl-refresh-cron] Running scheduled CRL check (expiry: {full_check})` | `src/cron.rs` | `full_check` | - |
| `debug` | `ignoring authorization claims from an issuer not listed in --jwt-trust-authorization-claims: roles={:?} domain={:?}` | `src/middlewares/jwt/jwt_token_auth.rs` | - | - |
| `trace` | `ApplicationSpecificInformation: {asi}` | `src/core/operations/attributes/add.rs` | `asi` | - |
| `trace` | `ModifyAttribute: ApplicationSpecificInformation: {}` | `src/core/operations/attributes/modify.rs` | - | - |
| `trace` | `Set Attribute: ApplicationSpecificInformation: {}` | `src/core/operations/attributes/set.rs` | - | - |
| `warn` | `` AWS XKS: cannot read the grants of legacy-tagged key `{uid}`: {error} `` | `src/start_kms_server.rs` | `uid`, `error` | - |
| `warn` | `` AWS XKS: cannot read the tags of legacy-tagged key `{uid}`: {error} `` | `src/start_kms_server.rs` | `uid`, `error` | - |
| `warn` | `certificate metadata of {} not derived: {e}` | `src/core/operations/attributes/get.rs` | `e` | - |
| `warn` | `CMC: revoke of {uid} failed: {}` | `src/core/operations/cmc.rs` | `uid` | - |
| `warn` | `CMS verify: cannot encode the signer certificate: {e}` | `src/routes/cms/mod.rs` | `e` | - |
| `warn` | `CMS verify: cannot parse the signer certificate: {e}` | `src/routes/cms/mod.rs` | `e` | - |
| `warn` | `distribution KEK check on {kek_uid} failed: {e}` | `src/core/operations/export_get.rs` | `kek_uid`, `e` | - |
| `warn` | `` vault pki: mount `{}` refused a CSR from `{user}`: {e} `` | `src/routes/spire/pki.rs` | `user`, `e` | - |
| `warn` | `{action}: key {id} not {action}d: {e}` | `src/core/operations/disable_key.rs` | `action`, `id`, `e` | - |
| `warn` | `CBOM: the public key of certificate {} cannot be read, classified unknown: {e}` | `src/core/inventory/mod.rs` | `e` | - |
| `warn` | `HSM configuration reload {outcome} ({}): {e}` | `src/core/kms/hsm_reload.rs` | `outcome`, `e` | - |
| `error` | `[events] dispatcher not running: {} event(s) dropped so far` | `src/core/events/mod.rs` | - | - |
| `warn` | `[events] queue full: {} event(s) dropped so far` | `src/core/events/mod.rs` | - | - |
| `warn` | `[events] cannot build the {} event of {draft_uid}: {e}` | `src/core/events/dispatcher.rs` | `draft_uid`, `e` | - |
| `warn` | `[events] cannot read the state: {e}` | `src/core/events/dispatcher.rs` | `e` | - |
| `warn` | `[events] cannot read the tags: {e}` | `src/core/events/dispatcher.rs` | `e` | - |
| `warn` | `[events] cannot read the replaced key of {new_uid}: {e}` | `src/core/events/mod.rs` | `new_uid`, `e` | - |
| `warn` | `[events] cannot read the state of {uid}: {e}` | `src/core/events/mod.rs` | `uid`, `e` | - |
| `warn` | `[events] cannot read the tags of {uid}: {e}` | `src/core/events/mod.rs` | `uid`, `e` | - |
| `warn` | `[events] cannot load the subscriptions, the {} event of {} reaches only the {} previously loaded subscription(s): {e}` | `src/core/events/dispatcher.rs` | `e` | - |
| `error` | `[events] event {} to {} lost after {} attempt(s) ({}): cannot store its dead letter: {e}` | `src/core/events/dispatcher.rs` | `e` | - |
| `warn` | `[certificate-expiry] skipping '{uid}': cannot format notAfter: {e}` | `src/core/operations/certificate_expiry.rs` | `uid`, `e` | - |
| `warn` | `[certificate-expiry] skipping '{uid}': not a parsable X.509 certificate: {e}` | `src/core/operations/certificate_expiry.rs` | `uid`, `e` | - |
| `warn` | `` [certificate-expiry] skipping '{uid}': notAfter `{}` is out of range `` | `src/core/operations/certificate_expiry.rs` | `uid` | - |
| `warn` | `` [certificate-expiry] unparsable {LAST_SCAN_PARAM} `{t}` ({e}): scanning as a first scan `` | `src/core/operations/certificate_expiry.rs` | `LAST_SCAN_PARAM`, `t`, `e` | - |
| `debug` | `[certificate-expiry] skipping '{uid}': gone or not a certificate` | `src/core/operations/certificate_expiry.rs` | `uid` | ×2 in this file |
| `error` | `` [creation-conflict] the UID `{}` was created in two regions with different content; replication kept one of them. The discarded one is kept as the Deactivated object `{}`: decrypt the data it protects with this UID, re-encrypt it, then destroy that object (see multi_region.md) `` | `src/core/creation_conflicts.rs` | - | - |
| `warn` | `[creation-conflict] failed to list the staged creation conflicts: {e}` | `src/core/creation_conflicts.rs` | `e` | - |
| `warn` | `` [creation-conflict] failed to publish the copy `{}` of `{}`: {e} `` | `src/core/creation_conflicts.rs` | `e` | - |
| `debug` | `` [creation-conflict] copy `{}` of `{}` already published: nothing written `` | `src/core/creation_conflicts.rs` | - | - |

### `cosmian_kms_server_database`

Crate path: `crate/server_database`
`RUST_LOG` target: `cosmian_kms_server_database`

| Level | Message | File | Variables | Notes |
|---|---|---|---|---|
| `debug` | `Listed {} rows` | `src/stores/sql/mysql.rs` | - | ×2 in this file |
| `debug` | `Owner = {}` | `src/stores/sql/mysql.rs` | - | - |
| `debug` | `PG find query: {}` | `src/stores/sql/pgsql.rs` | - | - |
| `debug` | `Uid = {}` | `src/stores/sql/mysql.rs` | - | - |
| `trace` | `Created in DB: {uid} / {owner}` | `src/stores/sql/mysql.rs` | `uid` — …<br>`owner` — … | — |
| `trace` | `Deleted in DB: {uid}` | `src/stores/sql/mysql.rs` | `uid` — … | — |
| `trace` | `find: tags: {tags:?}` | `src/stores/redis/redis_with_findex.rs` | `tags` — … | — |
| `trace` | `find: uids before permissions: {:?}` | `src/stores/redis/redis_with_findex.rs` | — | — |
| `trace` | `find: user must be owner` | `src/stores/redis/redis_with_findex.rs` | — | — |
| `trace` | `Insert read access right in DB: {uid} / {userid}` | `src/stores/sql/mysql.rs` | `uid` — …<br>`userid` — … | — |
| `trace` | `Invalidating the cache for {}` | `src/core/unwrapped_cache.rs` | — | — |
| `trace` | `Updated in DB: {uid}` | `src/stores/sql/mysql.rs` | `uid` — … | ×2 in this file |
| `trace` | `Upserted in DB: {uid}` | `src/stores/sql/mysql.rs` | `uid` — … | — |
| `debug` | `[redis-bootstrap] skipping key {key}: {e}` | `src/stores/redis/objects_db.rs` | `key`, `e` | ×2 in this file |
| `debug` | `[redis-metrics] reconcile: live_objects={live_count}, non_destroyed_keys={key_count}` | `src/stores/redis/redis_with_findex.rs` | `live_count`, `key_count` | — |
| `debug` | `` [redis-metrics] bootstrapped {} live object(s) into `{}` `` | `src/stores/redis/redis_with_findex.rs` | - | - |
| `debug` | `` [redis-metrics] bootstrapped {} non-destroyed key(s) into `{}` `` | `src/stores/redis/redis_with_findex.rs` | - | - |
| `debug` | `[redis-scan-rotation] skipping key {key}: {e}` | `src/stores/redis/objects_db.rs` | `key`, `e` | - |
| `warn` | `PostgreSQL BEGIN failed — retrying` | `src/stores/sql/pgsql.rs` | `attempt`, `delay_ms`, `error` | - |
| `warn` | `PostgreSQL COMMIT failed — retrying` | `src/stores/sql/pgsql.rs` | `attempt`, `delay_ms`, `error` | - |
| `warn` | `PostgreSQL pool error — retrying` | `src/stores/sql/pgsql.rs` | `attempt`, `delay_ms`, `error` | - |
| `warn` | `PostgreSQL retryable error — retrying` | `src/stores/sql/pgsql.rs` | `attempt`, `delay_ms`, `error` | - |
| `warn` | `PostgreSQL transaction body failed — retrying` | `src/stores/sql/pgsql.rs` | `attempt`, `delay_ms`, `error` | - |
| `debug` | `[redis-scan-all] skipping key {key}: {e}` | `src/stores/redis/objects_db.rs` | `key`, `e` | - |
| `debug` | `PG find_all query: {}` | `src/stores/sql/pgsql.rs` | - | - |
| `warn` | `wrapping_key_id backfill: skipping object that failed to                                      deserialize` | `src/stores/sql/sqlite.rs` | - | - |
| `warn` | `wrapping_key_id backfill: skipping object that failed to deserialize` | `src/stores/sql/pgsql.rs` | - | - |
| `warn` | `wrapping_key_id backfill: skipping object {id} that failed to                          deserialize: {e}` | `src/stores/sql/mysql.rs` | `id`, `e` | - |
| `debug` | `[redis-scan-wrapped] skipping key {key}: {e}` | `src/stores/redis/objects_db.rs` | `key`, `e` | - |
| `debug` | `PostgreSQL error` | `src/error/db_error.rs` | `code`: SQLSTATE code<br>`message`: raw driver error message | Internal only — never surfaced via `SqlError` (which carries just the code) to avoid leaking table/constraint names to clients. |
| `debug` | `SQLite transient lock encountered, retrying in {backoff:?}: {e}` | `src/stores/sql/sqlite.rs` | `backoff`: delay before the next retry attempt<br>`e`: the underlying "database is locked" error | Emitted while retrying a transient SQLite lock contention error; not an operator-actionable warning by itself, only relevant if retries are repeatedly exhausted. |
| `trace` | `find: {:?}` | `src/stores/sql/mysql.rs` | - | - |
| `trace` | `find_all: {:?}` | `src/stores/sql/mysql.rs` | - | - |
| `error` | `audit: dedicated advisory-lock session ended unexpectedly: {e}` | `src/stores/audit/pgsql.rs` | `e` | - |
| `error` | `audit: instance_id={} sealed generation {sealed_generation} (reason={}, first_failure_id={}, evidence={evidence}) — starting generation {new_generation}` | `src/stores/audit/pgsql.rs` | `sealed_generation`, `evidence`, `new_generation` | - |
| `error` | `audit: advisory lock for instance_id={instance_id} held by another writer — waiting up to {timeout:?} (e.g. a rolling update's outgoing instance)` | `src/stores/audit/pgsql.rs` | `instance_id`, `timeout` | - |
| `warn` | `RotateNameCache: predicate invalidation failed ({e}); clearing cache` | `src/core/rotate_name_cache.rs` | `e` | - |
| `warn` | `audit: PostgreSQL server certificate is not verified; use sslmode=verify-full&sslrootcert=<ca.pem> in --audit-postgres-url` | `src/stores/audit/pgsql.rs` | - | - |
| `error` | `atomic: objects {uids:?} were committed but the Findex index could not be updated after {INDEX_WRITE_ATTEMPTS} attempts (index needs repair): {e}` | `src/stores/redis/redis_with_findex.rs` | `uids`, `INDEX_WRITE_ATTEMPTS`, `e` | - |
| `warn` | `atomic: active-key counter not updated for {uids:?} (reconcile will fix): {e}` | `src/stores/redis/redis_with_findex.rs` | `uids`, `e` | - |
| `warn` | `atomic: live-object counter not updated for {uids:?} (reconcile will fix): {e}` | `src/stores/redis/redis_with_findex.rs` | `uids`, `e` | - |
| `warn` | `serial tag backfill: skipping object that failed to deserialize` | `src/stores/sql/sqlite.rs` | `uid` (object uid), `error` (deserialization error) | One-time startup backfill of `_serial=` tags; the certificate stays untagged. |
| `warn` | `serial tag backfill: skipping object that failed to deserialize` | `src/stores/sql/pgsql.rs` | `uid` (object uid), `error` (deserialization error) | One-time startup backfill of `_serial=` tags; the certificate stays untagged. |
| `warn` | `serial tag backfill: skipping object {id} that failed to deserialize: {e}` | `src/stores/sql/mysql.rs` | `id` (object uid), `e` (deserialization error) | One-time startup backfill of `_serial=` tags; the certificate stays untagged. |
| `warn` | `serial tag backfill: skipping object {uid} that failed to decrypt or deserialize: {e}` | `src/stores/redis/redis_with_findex.rs` | `uid` (object uid), `e` (error) | One-time startup backfill of `_serial=` tags; the certificate stays untagged. |
| `info` | `GET_LOCK refused (Galera/PXC strict mode): using committed leases in kms_cron_leases` | `src/stores/sql/mysql.rs` | - | Galera (Percona XtraDB Cluster, MariaDB Galera); logged once per process. |
| `error` | `cron lock '{lock_name}' renewal failed, the job keeps running: {e}` | `src/core/mod.rs` | `lock_name`, `e` | The lease in `kms_cron_leases` was lost or could not be renewed; another node may run the same job. |
| `warn` | `Failed to release database migration lock` | `src/stores/migrate.rs` | - | - |
| `warn` | `Failed to release Redis migration lock on drop` | `src/stores/redis/migrations/mod.rs` | - | - |
| `warn` | `Interrupted database migration detected; resuming` | `src/stores/migrate.rs` | - | - |
| `warn` | `Redis migration lock was already expired or replaced before release` | `src/stores/redis/migrations/mod.rs` | - | - |
| `warn` | `serial tag backfill: skipping object with unparsable certificate DER or non-certificate payload` | `src/stores/migrate.rs` | - | - |
| `info` | `Applying database migration step` | `src/stores/migrate.rs` | - | - |
| `info` | `Database migration completed` | `src/stores/migrate.rs` | - | - |
| `info` | `Unversioned database with data; assuming the migration baseline` | `src/stores/migrate.rs` | - | - |
| `error` | `ceremony record verification failed (tampered record, or ceremony_keys mismatch across regions); treating as inactive` | `src/core/database_permissions.rs` | `role`, `user`, `error` | Security: audit event on every check of the user. Tampered record, or `ceremony_secret`/`ceremony_key_id` differing between regions. |
| `debug` | `[metrics] skipping unparsable DeactivationDate {json}: {e}` | `src/stores/sql/mod.rs` | `json`, `e` | - |
| `warn` | `Failed to purge expired UI session revocations: {e}` | `src/stores/sql/mysql.rs` | `e` (error) | Housekeeping after a logout failed; the revocation itself was recorded. Expired rows are purged by the next logout. |
| `warn` | `find: object store '{prefix}' failed: {e}` | `src/core/database_objects.rs` | `prefix`, `e` | ×2 in this file |
| `error` | `ceremony record was sealed for another user (record moved between rows); treating as inactive` | `src/core/database_permissions.rs` | - | - |
| `warn` | `state sync: skipping object that failed to parse` | `src/stores/migrate.rs` | `uid` (object uid), `error` (JSON parse error) | One-time 5.30.0 startup state sync; the row keeps its stored JSON unchanged. |
| `warn` | `state sync: skipping object with an invalid state column` | `src/stores/migrate.rs` | `uid` (object uid), `error` (state parse error) | One-time 5.30.0 startup state sync; the row keeps its stored JSON unchanged. |
| `warn` | `state sync: skipping object with unparsable attributes` | `src/stores/sql/sqlite.rs` | `uid` (object uid) | One-time 5.30.0 startup state sync; the row keeps its stored JSON unchanged. |
| `info` | `Database written by a newer compatible KMS: leaving its schema untouched` | `src/stores/migrate.rs` | - | - |
| `warn` | `Failed to purge an old event dead letter: {e}` | `src/stores/redis/redis_with_findex.rs` | `e` | - |
| `warn` | `Failed to purge old event dead letters: {e}` | `src/stores/redis/redis_with_findex.rs` | `e` | - |
| `warn` | `Failed to purge old event dead letters: {e}` | `src/stores/sql/mysql.rs` | `e` | - |
| `warn` | `Failed to purge old event dead letters: {e}` | `src/stores/sql/sqlite.rs` | `e` | - |
| `warn` | `attribute index: object '{uid_for_log}' not indexed: {e}` | `src/stores/sql/sqlite.rs` | `uid_for_log`, `e` | The startup reconciliation could not rewrite the `object_attributes` rows of this object; Locate by attribute may miss it until the next startup. |
| `warn` | `attribute index: object '{uid}' not indexed: {e}` | `src/stores/sql/mysql.rs` | `uid`, `e` | The startup reconciliation could not rewrite the `object_attributes` rows of this object; Locate by attribute may miss it until the next startup. |
| `warn` | `attribute index: object '{uid}' not indexed: {e}` | `src/stores/sql/pgsql.rs` | `uid`, `e` | The startup reconciliation could not rewrite the `object_attributes` rows of this object; Locate by attribute may miss it until the next startup. |
| `warn` | `attribute index: skipping object '{uid}': {e}` | `src/stores/sql/mysql.rs` | `uid`, `e` | Object skipped by the startup reconciliation (unreadable record); it is not findable by attribute filters. |
| `warn` | `attribute index: skipping object '{uid}': {e}` | `src/stores/sql/pgsql.rs` | `uid`, `e` | Object skipped by the startup reconciliation (unreadable record); it is not findable by attribute filters. |
| `warn` | `attribute index: skipping object '{uid}': {e}` | `src/stores/sql/sqlite.rs` | `uid`, `e` | Object skipped by the startup reconciliation (unreadable record); it is not findable by attribute filters. |
| `info` | `attribute index: reconciled {total} objects in {:?}` | `src/stores/sql/mysql.rs` | `total` | Startup reconciliation of the attribute index finished. |
| `info` | `attribute index: reconciled {total} objects in {:?}` | `src/stores/sql/pgsql.rs` | `total` | Startup reconciliation of the attribute index finished. |
| `info` | `attribute index: reconciled {total} objects in {:?}` | `src/stores/sql/sqlite.rs` | `total` | Startup reconciliation of the attribute index finished. |
| `warn` | `SQLite WAL checkpoint failed: {e}` | `src/stores/sql/sqlite.rs` | `e` | - |
| `warn` | `SQLite WAL checkpoint skipped: database not in WAL mode` | `src/stores/sql/sqlite.rs` | - | - |
| `debug` | `SQLite inline WAL checkpoint failed: {e}` | `src/stores/sql/sqlite.rs` | `e` | - |
| `info` | `Database migration step applied` | `src/stores/migrate.rs` | `step`, `elapsed` | Duration of one one-time migration step at startup. |
| `info` | `PostgreSQL lifecycle triggers installed` | `src/stores/sql/pgsql.rs` | `elapsed` | The lifecycle triggers were missing, disabled or installed by another release and were re-created (takes a lock on `objects`). |
| `info` | `PostgreSQL lifecycle triggers up to date` | `src/stores/sql/pgsql.rs` | `elapsed` | The lifecycle triggers already match this release: startup skipped their re-creation. |
| `info` | `PostgreSQL schema ensured` | `src/stores/sql/pgsql.rs` | `elapsed` | Total duration of the PostgreSQL schema check and startup reconcile. |
| `info` | `PostgreSQL startup step done` | `src/stores/sql/pgsql.rs` | `step`, `elapsed` | Duration of one startup step whose cost grows with the data (orphan purges, state backfill, index creation): use it to see where a slow start goes. |
| `warn` | `Failed to purge an old expiry warning: {e}` | `src/stores/redis/redis_with_findex.rs` | `e`: Redis error | Records of sent `expiring` warnings older than 31 days stay until a later purge succeeds; no event is lost or duplicated. |
| `warn` | `Failed to purge old expiry warnings: {e}` | `src/stores/sql/mysql.rs` | `e`: database error | Same as above, table `event_expiry_warnings`. |
| `warn` | `Failed to purge old expiry warnings: {e}` | `src/stores/sql/sqlite.rs` | `e`: database error | Same as above, table `event_expiry_warnings`. |
| `warn` | `Skipping unreadable entry {field} of {key}: {e}` | `src/stores/redis/redis_with_findex.rs` | `field`: entry id; `key`: hash (`events:subscriptions`, `events:dead_letters`, `events:expiry_warnings`); `e`: decryption or JSON error | The entry cannot be decrypted with the database key (written with another key, or altered) and is left out of the listing. Security: investigate an unexpected occurrence. |
| `warn` | `attribute index: reconciled {total} objects in {:?}, {failed} not indexed (Locate misses them until the next start)` | `src/stores/sql/mysql.rs` | `total`, `failed` | - |
| `warn` | `attribute index: reconciled {total} objects in {:?}, {failed} not indexed (Locate misses them until the next start)` | `src/stores/sql/pgsql.rs` | `total`, `failed` | - |
| `warn` | `attribute index: reconciled {total} objects in {:?}, {failed} not indexed (Locate misses them until the next start)` | `src/stores/sql/sqlite.rs` | `total`, `failed` | - |
| `warn` | `attribute keywords not indexed, Locate on its attributes misses the object: {e}` | `src/stores/redis/objects_db.rs` | `e` | - |
| `info` | `attribute index: orphan rows purged in {:?}` | `src/stores/sql/mysql.rs` | - | - |
| `info` | `attribute index: {count} objects checked ({total} so far)` | `src/stores/sql/mysql.rs` | `count`, `total` | - |
| `info` | `attribute index: {count} objects checked ({total} so far)` | `src/stores/sql/pgsql.rs` | `count`, `total` | - |
| `info` | `attribute index: {count} objects checked ({total} so far)` | `src/stores/sql/sqlite.rs` | `count`, `total` | - |
| `warn` | `Failed to purge expired UI session revocations: {}` | `src/stores/sql/pgsql.rs` | - | - |
| `warn` | `Failed to purge old event dead letters: {}` | `src/stores/sql/pgsql.rs` | - | - |
| `warn` | `Failed to purge old expiry warnings: {}` | `src/stores/sql/pgsql.rs` | - | - |
| `warn` | `Skipping unparsable entry {field} of {key}: {e}` | `src/stores/redis/redis_with_findex.rs` | `field`, `key`, `e` | - |
| `warn` | `[creation-conflict] staged creation skipped: a column cannot be decoded` | `src/stores/sql/pgsql.rs` | - | - |

### `cosmian_kms_crypto`

Crate path: `crate/crypto`
`RUST_LOG` target: `cosmian_kms_crypto`

| Level   | Message                                                                                                                                                                                                                                | File                                                | Variables                                                                         | Notes           |
| ------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------- | --------------------------------------------------------------------------------- | --------------- |
| `warn`  | `test_openssl_cli_compat: openssl CLI call failed, skipping test: {output:#?}`                                                                                                                                                         | `src/crypto/rsa/ckm_rsa_aes_key_wrap.rs`            | `output`: output                                                                  | -               |
| `warn`  | `test_openssl_cli_compat: openssl CLI not found, skipping test`                                                                                                                                                                        | `src/crypto/rsa/ckm_rsa_aes_key_wrap.rs`            | -                                                                                 | -               |
| `warn`  | `test_openssl_cli_compat: openssl CLI output is not valid UTF-8`                                                                                                                                                                       | `src/crypto/rsa/ckm_rsa_aes_key_wrap.rs`            | -                                                                                 | -               |
| `info`  | `===> Wrapping asymmetric key with asymmetric key`                                                                                                                                                                                     | `src/crypto/wrap/tests.rs`                          | -                                                                                 | -               |
| `info`  | `===> Wrapping asymmetric key with symmetric key`                                                                                                                                                                                      | `src/crypto/wrap/tests.rs`                          | -                                                                                 | -               |
| `info`  | `===> Wrapping symmetric key with asymmetric key`                                                                                                                                                                                      | `src/crypto/wrap/tests.rs`                          | -                                                                                 | -               |
| `info`  | `===> Wrapping symmetric key with symmetric key`                                                                                                                                                                                       | `src/crypto/wrap/tests.rs`                          | -                                                                                 | -               |
| `info`  | `value is: {:?}`                                                                                                                                                                                                                       | `src/openssl/x509_extensions.rs`                    | -                                                                                 | ×2 in this file |
| `debug` | `attribute: {attribute:?}, encryption_hint: {encryption_hint:?}`                                                                                                                                                                       | `src/crypto/cover_crypt/access_structure.rs`        | `attribute`: KMIP attribute (debug display)<br>`encryption_hint`: encryption hint | -               |
| `debug` | `create_dk_object: key len: {}, attributes: {attributes}`                                                                                                                                                                              | `src/crypto/kem.rs`                                 | `attributes`: KMIP attribute (debug display)s                                     | -               |
| `debug` | `create_msk_object: key len: {}, attributes: {attributes}`                                                                                                                                                                             | `src/crypto/cover_crypt/master_keys.rs`             | `attributes`: KMIP attribute (debug display)s                                     | -               |
| `debug` | `Decrypted data with user key {} of len (Plain/Enc): {}/{}`                                                                                                                                                                            | `src/crypto/cover_crypt/decryption.rs`              | -                                                                                 | -               |
| `debug` | `RSA key pair generated: private key id: {private_key_uid}`                                                                                                                                                                            | `src/crypto/rsa/operation.rs`                       | `private_key_uid`: private key uid                                                | -               |
| `debug` | `RSA key pair generation: size in bits: {key_size_in_bits}`                                                                                                                                                                            | `src/crypto/rsa/operation.rs`                       | `key_size_in_bits`: RSA key size in bits                                          | -               |
| `debug` | `server: access_structure: {access_structure:?}`                                                                                                                                                                                       | `src/crypto/cover_crypt/master_keys.rs`             | `access_structure`: Covercrypt access structure                                   | -               |
| `debug` | `using GCM`                                                                                                                                                                                                                            | `src/crypto/wrap/wrap_key.rs`                       | -                                                                                 | -               |
| `debug` | `wrapping with CKM_RSA (v1.5)`                                                                                                                                                                                                         | `src/crypto/wrap/wrap_key.rs`                       | -                                                                                 | -               |
| `debug` | `wrapping with CKM_RSA_AES_KEY_WRAP and hashing function: {hashing_fn}`                                                                                                                                                                | `src/crypto/wrap/wrap_key.rs`                       | `hashing_fn`: hash function                                                       | -               |
| `debug` | `wrapping with CKM_RSA_OAEP and hashing function: {hashing_fn}`                                                                                                                                                                        | `src/crypto/wrap/wrap_key.rs`                       | `hashing_fn`: hash function                                                       | -               |
| `trace` | `Access Policy: {access_policy:?}`                                                                                                                                                                                                     | `src/crypto/cover_crypt/user_key.rs`                | `access_policy` — …                                                               | —               |
| `trace` | `bytes len: {}, bits: {}`                                                                                                                                                                                                              | `src/crypto/rsa/operation.rs`                       | —                                                                                 | ×2 in this file |
| `trace` | `ChaCha20 (pure) encryption: key_len={}, nonce_len={}, pt_len={}`                                                                                                                                                                      | `src/crypto/symmetric/symmetric_ciphers.rs`         | —                                                                                 | —               |
| `trace` | `Created user decryption key with access policy: {access_policy:?}`                                                                                                                                                                    | `src/crypto/cover_crypt/user_key.rs`                | `access_policy` — …                                                               | —               |
| `trace` | `Ed25519`                                                                                                                                                                                                                              | `src/crypto/elliptic_curves/ecies/salsa_sealbox.rs` | —                                                                                 | —               |
| `trace` | `encrypted_bytes len: {}`                                                                                                                                                                                                              | `src/crypto/cover_crypt/decryption.rs`              | —                                                                                 | —               |
| `trace` | `encrypted_header parsed`                                                                                                                                                                                                              | `src/crypto/cover_crypt/decryption.rs`              | —                                                                                 | —               |
| `trace` | `encryption_policy: {ap:?}`                                                                                                                                                                                                            | `src/crypto/cover_crypt/encryption.rs`              | `ap` — …                                                                          | ×2 in this file |
| `trace` | `instantiate entering`                                                                                                                                                                                                                 | `src/crypto/cover_crypt/decryption.rs`              | —                                                                                 | —               |
| `trace` | `Instantiated hybrid Covercrypt encipher for public key id: {public_key_uid}`                                                                                                                                                          | `src/crypto/cover_crypt/encryption.rs`              | `public_key_uid` — …                                                              | —               |
| `trace` | `Key format type: convert Rsa<Public> openssl object`                                                                                                                                                                                  | `src/openssl/public_key.rs`                         | —                                                                                 | —               |
| `trace` | `Key format type: TransparentDSAPublicKey`                                                                                                                                                                                             | `src/openssl/public_key.rs`                         | —                                                                                 | —               |
| `trace` | `Key format type: TransparentRSAPublicKey`                                                                                                                                                                                             | `src/openssl/public_key.rs`                         | —                                                                                 | —               |
| `trace` | `key_wrapping_specification: {}`                                                                                                                                                                                                       | `src/crypto/wrap/wrap_key.rs`                       | —                                                                                 | —               |
| `trace` | `nonce_len={}, tag_len={}`                                                                                                                                                                                                             | `src/crypto/wrap/wrap_key.rs`                       | —                                                                                 | —               |
| `trace` | `output object: {output}`                                                                                                                                                                                                              | `src/crypto/rsa/operation.rs`                       | `output` — …                                                                      | —               |
| `trace` | `private key converted OK`                                                                                                                                                                                                             | `src/crypto/elliptic_curves/operation.rs`           | —                                                                                 | —               |
| `trace` | `public key converted OK`                                                                                                                                                                                                              | `src/crypto/elliptic_curves/operation.rs`           | —                                                                                 | —               |
| `trace` | `using RFC-3394 (AES Key Wrap, no padding)`                                                                                                                                                                                            | `src/crypto/wrap/wrap_key.rs`                       | —                                                                                 | —               |
| `trace` | `using RFC-5649 (AES Key Wrap with Padding)`                                                                                                                                                                                           | `src/crypto/wrap/wrap_key.rs`                       | —                                                                                 | —               |
| `trace` | `with object type: {:?}`                                                                                                                                                                                                               | `src/crypto/wrap/wrap_key.rs`                       | —                                                                                 | —               |
| `trace` | `wrapping key: format={}`                                                                                                                                                                                                              | `src/crypto/wrap/wrap_key.rs`                       | —                                                                                 | —               |
| `trace` | `X25519`                                                                                                                                                                                                                               | `src/crypto/elliptic_curves/ecies/salsa_sealbox.rs` | —                                                                                 | —               |
| `trace` | `{}`                                                                                                                                                                                                                                   | `src/openssl/public_key.rs`                         | —                                                                                 | —               |
| `warn`  | `test_openssl_cli_compat: openssl version is not OpenSSL 3: {res}, skipping                      test`                                                                                                                                 | `src/crypto/rsa/ckm_rsa_aes_key_wrap.rs`            | `res`                                                                             | —               |
| `info`  | `\n\next: {:?}`                                                                                                                                                                                                                        | `src/openssl/x509_extensions.rs`                    | —                                                                                 | ×2 in this file |
| `debug` | `Instantiated hybrid CoverCrypt decipher for user decryption key id:              {user_decryption_key_uid}`                                                                                                                           | `src/crypto/cover_crypt/decryption.rs`              | `user_decryption_key_uid`                                                         | —               |
| `debug` | `symmetric wrapping using {cryptographic_algorithm} and                          block_cipher_mode: {:?}, padding_method: {:?}`                                                                                                        | `src/crypto/wrap/wrap_key.rs`                       | `cryptographic_algorithm`                                                         | —               |
| `trace` | `algorithm: {algorithm:?}, block_cipher_mode: {block_cipher_mode:?}, key_size:              {key_size}`                                                                                                                                | `src/crypto/symmetric/symmetric_ciphers.rs`         | `algorithm`, `block_cipher_mode`, `key_size`                                      | —               |
| `trace` | `encrypt: sym_cipher: {sym_cipher:?}, key length: {}, nonce length: {}, aad length: {},          plaintext length: {}, padding_method: {padding_method:?}`                                                                             | `src/crypto/symmetric/symmetric_ciphers.rs`         | `sym_cipher`, `padding_method`                                                    | —               |
| `warn` | `` ignored `basicConstraints` extension's value: {value} `` | `src/openssl/x509_extensions.rs` | `value` | - |
| `info` | `` RFC 3394 is deprecated in favor of RFC 5649 and is supported only for legacy compatibility. Please consider using `BlockCipherMode::AESKeyWrapPadding` (RFC 5649) for new applications instead of `BlockCipherMode::NISTKeyWrap `. `` | `src/crypto/symmetric/symmetric_ciphers.rs` | - | ×2 in this file |
| `warn` | `` Delegated OCSP responder certificate does not carry the `id-pkix-ocsp-nocheck`              extension (OID 1.3.6.1.5.5.7.48.1.5, RFC 6960 §4.2.2.2.1). Relying parties may              attempt to recursively check this certificate's own revocation status via CDP,              AIA, or local policy instead. `` | `src/openssl/ocsp.rs` | - | - |
| `trace` | `bytes len: {}, bits: {}, curve_bits: {:?}` | `src/crypto/elliptic_curves/operation.rs` | - | ×2 in this file |
| `trace` | `Refreshed user decryption key` | `src/crypto/cover_crypt/user_key.rs` | - | - |
| `debug` | `Encrypted data with auth data {}, len (Plain/Enc): {}/{}` | `src/crypto/cover_crypt/encryption.rs` | - | - |
| `trace` | `authenticated_encryption_additional_data: {}` | `src/crypto/cover_crypt/encryption.rs` | - | - |
| `trace` | `decrypt: ad: {}` | `src/crypto/cover_crypt/decryption.rs` | - | - |
| `error` | `Error verifying ({:?}) signature: {} bytes, data: {} bytes, error: {err:?}` | `src/crypto/rsa/verify.rs` | `err` | - |
| `error` | `Error verifying digest ({:?}) signature: {} bytes, data: {} bytes, error: {err:?}` | `src/crypto/rsa/verify.rs` | `err` | ×2 in this file |
| `error` | `Error verifying raw ({:?}) signature: {} bytes, data: {} bytes, error: {err:?}` | `src/crypto/rsa/verify.rs` | `err` | - |
| `trace` | `AES-CCM decrypt failed: {e}` | `src/crypto/symmetric/aes_ccm.rs` | `e` | - |
| `debug` | `DSA verify: {e}` | `src/crypto/ffc.rs` | `e` | ×2 in this file |

### `cosmian_kmip`

Crate path: `crate/kmip`
`RUST_LOG` target: `cosmian_kmip`

| Level   | Message                                                                                                                   | File                                                               | Variables                                          | Notes           |
| ------- | ------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------ | -------------------------------------------------- | --------------- |
| `warn`  | `Custom attribute name does not start with 'x-' or 'y-': {}`                                                              | `src/kmip_1_4/kmip_attributes.rs`                                  | -                                                  | -               |
| `warn`  | `Failed to deserialize KMIP 2.1 attribute: {}`                                                                            | `src/kmip_1_4/kmip_attributes.rs`                                  | -                                                  | -               |
| `warn`  | `KMIP 2.1 does not support the KMIP 1 attribute {attribute:?}`                                                            | `src/kmip_1_4/kmip_attributes.rs`                                  | `attribute`: KMIP attribute (debug display)        | ×8 in this file |
| `warn`  | `Unexpected value type for y-unsupported-2_1-attribute: {:?}`                                                             | `src/kmip_1_4/kmip_attributes.rs`                                  | -                                                  | -               |
| `debug` | `[serialize] writing tag: {}`                                                                                             | `src/ttlv/wire/ttlv_bytes_serializer.rs`                           | -                                                  | -               |
| `debug` | `Converting KMIP 2.1 QueryResponse to KMIP 1.4: {value}`                                                                  | `src/kmip_1_4/kmip_operations.rs`                                  | `value`: value                                     | -               |
| `trace` | `... => This is an Object => identifier: key: Object`                                                                     | `src/ttlv/kmip_ttlv_deserializer/deserializer.rs`                  | —                                                  | —               |
| `trace` | `... coerced ShortUniqueIdentifier ByteString -> hex string: {}`                                                          | `src/ttlv/kmip_ttlv_deserializer/deserializer.rs`                  | —                                                  | —               |
| `trace` | `... coerced {} Enumeration(code={}) -> string`                                                                           | `src/ttlv/kmip_ttlv_deserializer/deserializer.rs`                  | —                                                  | —               |
| `trace` | `... coerced {} Enumeration(name={}) -> string`                                                                           | `src/ttlv/kmip_ttlv_deserializer/deserializer.rs`                  | —                                                  | —               |
| `trace` | `... coerced {} Integer({}) -> string`                                                                                    | `src/ttlv/kmip_ttlv_deserializer/deserializer.rs`                  | —                                                  | —               |
| `trace` | `... deserializing an adjacently tagged structure`                                                                        | `src/ttlv/kmip_ttlv_deserializer/deserializer.rs`                  | —                                                  | —               |
| `trace` | `... deserializing enum at root`                                                                                          | `src/ttlv/kmip_ttlv_deserializer/deserializer.rs`                  | —                                                  | —               |
| `trace` | `... deserializing enum that is the only child of the current element`                                                    | `src/ttlv/kmip_ttlv_deserializer/deserializer.rs`                  | —                                                  | —               |
| `trace` | `... deserializing transparent seq with tag: {tag}`                                                                       | `src/ttlv/kmip_ttlv_deserializer/deserializer.rs`                  | `tag` — …                                          | —               |
| `trace` | `... detected VendorAttribute triple children; deserializing element itself as enum variant`                              | `src/ttlv/kmip_ttlv_deserializer/deserializer.rs`                  | —                                                  | —               |
| `trace` | `... enum: index: {:#x}`                                                                                                  | `src/ttlv/kmip_ttlv_deserializer/deserializer.rs`                  | —                                                  | —               |
| `trace` | `... enum: name: {}`                                                                                                      | `src/ttlv/kmip_ttlv_deserializer/deserializer.rs`                  | —                                                  | —               |
| `trace` | `... identifier: key: {}`                                                                                                 | `src/ttlv/kmip_ttlv_deserializer/deserializer.rs`                  | —                                                  | —               |
| `trace` | `... str: key: {}`                                                                                                        | `src/ttlv/kmip_ttlv_deserializer/deserializer.rs`                  | —                                                  | —               |
| `trace` | `... structure recognized as byte-like; concatenated len={} for tag {}`                                                   | `src/ttlv/kmip_ttlv_deserializer/deserializer.rs`                  | —                                                  | —               |
| `trace` | `... structure: 1.4 Object`                                                                                               | `src/ttlv/kmip_ttlv_deserializer/deserializer.rs`                  | —                                                  | —               |
| `trace` | `... structure: 2.1 Object`                                                                                               | `src/ttlv/kmip_ttlv_deserializer/deserializer.rs`                  | —                                                  | —               |
| `trace` | `... structure: tag: {}`                                                                                                  | `src/ttlv/kmip_ttlv_deserializer/deserializer.rs`                  | —                                                  | —               |
| `trace` | `... tag: {}`                                                                                                             | `src/ttlv/kmip_ttlv_deserializer/deserializer.rs`                  | —                                                  | —               |
| `trace` | `===> KeyMaterial: Deserializing Bytes String for key format type: {:?}`                                                  | `src/kmip_2_1/kmip_data_structures.rs`                             | —                                                  | ×2 in this file |
| `trace` | `===> KeyMaterial: Deserializing key format type: {f:?} as struct`                                                        | `src/kmip_1_4/kmip_data_structures.rs`                             | `f` — …                                            | —               |
| `trace` | `===> KeyMaterial: Deserializing Structure for key format type: {f:?}`                                                    | `src/kmip_2_1/kmip_data_structures.rs`                             | `f` — …                                            | —               |
| `trace` | `===> KeyMaterial: Deserializing {:?} key format type as seq`                                                             | `src/kmip_1_4/kmip_data_structures.rs`                             | —                                                  | —               |
| `trace` | `==> Deserializing KeyBlock`                                                                                              | `src/kmip_1_4/kmip_data_structures.rs`                             | —                                                  | —               |
| `trace` | `==> Deserializing KeyBlock`                                                                                              | `src/kmip_2_1/kmip_data_structures.rs`                             | —                                                  | —               |
| `trace` | `array_access: next_element_seed in seq: {}, current index: {}, elem at index:  {:?}`                                     | `src/ttlv/kmip_ttlv_deserializer/array_deserializer.rs`            | —                                                  | —               |
| `trace` | `Checking usage mask authorization {:?} for flag: {:?}`                                                                   | `src/kmip_2_1/kmip_attributes.rs`                                  | —                                                  | —               |
| `trace` | `Converting KMIP 2.1 CreateKeyPairResponse to KMIP 1.4: {value}`                                                          | `src/kmip_1_4/kmip_operations.rs`                                  | `value` — …                                        | —               |
| `trace` | `Converting KMIP 2.1 CreateResponse to KMIP 1.4: {value}`                                                                 | `src/kmip_1_4/kmip_operations.rs`                                  | `value` — …                                        | —               |
| `trace` | `Converting KMIP 2.1 DecryptResponse to KMIP 1.4: {value}`                                                                | `src/kmip_1_4/kmip_operations.rs`                                  | `value` — …                                        | —               |
| `trace` | `Converting KMIP 2.1 DestroyResponse to KMIP 1.4: {value}`                                                                | `src/kmip_1_4/kmip_operations.rs`                                  | `value` — …                                        | —               |
| `trace` | `Converting KMIP 2.1 EncryptResponse to KMIP 1.4: {value}`                                                                | `src/kmip_1_4/kmip_operations.rs`                                  | `value` — …                                        | —               |
| `trace` | `Converting KMIP 2.1 GetAttributesResponse to KMIP 1.4: {value}`                                                          | `src/kmip_1_4/kmip_operations.rs`                                  | `value` — …                                        | —               |
| `trace` | `Converting KMIP 2.1 GetResponse to KMIP 1.4: {value}`                                                                    | `src/kmip_1_4/kmip_operations.rs`                                  | `value` — …                                        | —               |
| `trace` | `Converting KMIP 2.1 ImportResponse to KMIP 1.4: {value}`                                                                 | `src/kmip_1_4/kmip_operations.rs`                                  | `value` — …                                        | —               |
| `trace` | `Converting KMIP 2.1 LocateResponse to KMIP 1.4: {value}`                                                                 | `src/kmip_1_4/kmip_operations.rs`                                  | `value` — …                                        | —               |
| `trace` | `Converting KMIP 2.1 RegisterResponse to KMIP 1.4: {value}`                                                               | `src/kmip_1_4/kmip_operations.rs`                                  | `value` — …                                        | —               |
| `trace` | `Converting KMIP 2.1 SignResponse to KMIP 1.4: {value}`                                                                   | `src/kmip_1_4/kmip_operations.rs`                                  | `value` — …                                        | —               |
| `trace` | `current struct: {}, num children: {}, next child {:?}`                                                                   | `src/ttlv/kmip_ttlv_deserializer/structure_walker.rs`              | —                                                  | —               |
| `trace` | `deserialize_any of enum variant: name: {}`                                                                               | `src/ttlv/kmip_ttlv_deserializer/deserializer.rs`                  | —                                                  | —               |
| `trace` | `deserialize_any of enum variant: value: {}`                                                                              | `src/ttlv/kmip_ttlv_deserializer/deserializer.rs`                  | —                                                  | —               |
| `trace` | `deserialize_any value of BigInt: {:?}`                                                                                   | `src/ttlv/kmip_ttlv_deserializer/deserializer.rs`                  | —                                                  | —               |
| `trace` | `deserialize_any value of Structure: {:?}`                                                                                | `src/ttlv/kmip_ttlv_deserializer/deserializer.rs`                  | —                                                  | —               |
| `trace` | `deserialize_any: map access state: key, tag: {}`                                                                         | `src/ttlv/kmip_ttlv_deserializer/deserializer.rs`                  | —                                                  | —               |
| `trace` | `deserialize_any: map access state: {:?}, index: {}, child: {:?}`                                                         | `src/ttlv/kmip_ttlv_deserializer/deserializer.rs`                  | —                                                  | —               |
| `trace` | `deserialize_any: state:  {:?}`                                                                                           | `src/ttlv/kmip_ttlv_deserializer/kmip_big_int_deserializer.rs`     | —                                                  | —               |
| `trace` | `deserialize_bool: state:  {:?}`                                                                                          | `src/ttlv/kmip_ttlv_deserializer/deserializer.rs`                  | —                                                  | —               |
| `trace` | `deserialize_bytes: state:  {:?}`                                                                                         | `src/ttlv/kmip_ttlv_deserializer/deserializer.rs`                  | —                                                  | —               |
| `trace` | `deserialize_bytes_buff: state:  {:?}`                                                                                    | `src/ttlv/kmip_ttlv_deserializer/deserializer.rs`                  | —                                                  | —               |
| `trace` | `deserialize_char: state:  {:?}`                                                                                          | `src/ttlv/kmip_ttlv_deserializer/deserializer.rs`                  | —                                                  | —               |
| `trace` | `deserialize_enum: name {name}, element: {:?}`                                                                            | `src/ttlv/kmip_ttlv_deserializer/deserializer.rs`                  | `name` — …                                         | —               |
| `trace` | `deserialize_f32: state:  {:?}`                                                                                           | `src/ttlv/kmip_ttlv_deserializer/deserializer.rs`                  | —                                                  | —               |
| `trace` | `deserialize_f64: state:  {:?}`                                                                                           | `src/ttlv/kmip_ttlv_deserializer/deserializer.rs`                  | —                                                  | —               |
| `trace` | `deserialize_i128: element: {:?}`                                                                                         | `src/ttlv/kmip_ttlv_deserializer/deserializer.rs`                  | —                                                  | —               |
| `trace` | `deserialize_i16 state:  {:?}`                                                                                            | `src/ttlv/kmip_ttlv_deserializer/deserializer.rs`                  | —                                                  | —               |
| `trace` | `deserialize_i32: state:  {:?}`                                                                                           | `src/ttlv/kmip_ttlv_deserializer/deserializer.rs`                  | —                                                  | —               |
| `trace` | `deserialize_i64: state:  {:?}`                                                                                           | `src/ttlv/kmip_ttlv_deserializer/deserializer.rs`                  | —                                                  | —               |
| `trace` | `deserialize_identifier: map state: {:?}, element: {:?}`                                                                  | `src/ttlv/kmip_ttlv_deserializer/deserializer.rs`                  | —                                                  | —               |
| `trace` | `deserialize_ignored_any: state:  {:?}`                                                                                   | `src/ttlv/kmip_ttlv_deserializer/deserializer.rs`                  | —                                                  | —               |
| `trace` | `deserialize_map: calling Untagged Enum deserializer for: {:?}`                                                           | `src/ttlv/kmip_ttlv_deserializer/deserializer.rs`                  | —                                                  | —               |
| `trace` | `deserialize_new_type_struct with name: {name}, state:  {:?}`                                                             | `src/ttlv/kmip_ttlv_deserializer/deserializer.rs`                  | `name` — …                                         | —               |
| `trace` | `deserialize_option: state:  {:?}`                                                                                        | `src/ttlv/kmip_ttlv_deserializer/deserializer.rs`                  | —                                                  | —               |
| `trace` | `deserialize_seq: child index: {}: {:?}`                                                                                  | `src/ttlv/kmip_ttlv_deserializer/deserializer.rs`                  | —                                                  | —               |
| `trace` | `deserialize_seq: state:  {:?}`                                                                                           | `src/ttlv/kmip_ttlv_deserializer/kmip_big_int_deserializer.rs`     | —                                                  | —               |
| `trace` | `deserialize_str: map state: {:?}, element tag: {}`                                                                       | `src/ttlv/kmip_ttlv_deserializer/deserializer.rs`                  | —                                                  | —               |
| `trace` | `deserialize_string: state:  {:?}`                                                                                        | `src/ttlv/kmip_ttlv_deserializer/deserializer.rs`                  | —                                                  | —               |
| `trace` | `deserialize_struct: name {name}, fields: {fields:?}, element: {:?}`                                                      | `src/ttlv/kmip_ttlv_deserializer/deserializer.rs`                  | `name` — …<br>`fields` — …                         | —               |
| `trace` | `deserialize_tuple: child index: {}, current :  {:?}`                                                                     | `src/ttlv/kmip_ttlv_deserializer/deserializer.rs`                  | —                                                  | —               |
| `trace` | `deserialize_tuple: state:  {:?}`                                                                                         | `src/ttlv/kmip_ttlv_deserializer/kmip_big_int_deserializer.rs`     | —                                                  | —               |
| `trace` | `deserialize_tuple_struct: name: {name}, len: {len},  state:  {:?}`                                                       | `src/ttlv/kmip_ttlv_deserializer/deserializer.rs`                  | `name` — …<br>`len` — …                            | —               |
| `trace` | `deserialize_u16: state:  {:?}`                                                                                           | `src/ttlv/kmip_ttlv_deserializer/deserializer.rs`                  | —                                                  | —               |
| `trace` | `deserialize_u32: state: {}: {:?}`                                                                                        | `src/ttlv/kmip_ttlv_deserializer/deserializer.rs`                  | —                                                  | —               |
| `trace` | `deserialize_u64: state:  {}: {:?}`                                                                                       | `src/ttlv/kmip_ttlv_deserializer/deserializer.rs`                  | —                                                  | —               |
| `trace` | `deserialize_u8: state:  {:?}`                                                                                            | `src/ttlv/kmip_ttlv_deserializer/deserializer.rs`                  | —                                                  | —               |
| `trace` | `deserialize_unit: state:  {:?}`                                                                                          | `src/ttlv/kmip_ttlv_deserializer/deserializer.rs`                  | —                                                  | —               |
| `trace` | `deserialize_unit_struct with name: {name}, state:  {:?}`                                                                 | `src/ttlv/kmip_ttlv_deserializer/deserializer.rs`                  | `name` — …                                         | —               |
| `trace` | `deserializing OffsetDateTime at tag: {}, value: {}, index: {}`                                                           | `src/ttlv/kmip_ttlv_deserializer/offset_date_time_deserializer.rs` | —                                                  | —               |
| `trace` | `element:  {:?}`                                                                                                          | `src/ttlv/kmip_ttlv_deserializer/enum_walker.rs`                   | —                                                  | —               |
| `trace` | `element: {:?}`                                                                                                           | `src/ttlv/kmip_ttlv_deserializer/structure_walker.rs`              | —                                                  | —               |
| `trace` | `Finished serializing byte sequence as ByteString, parent: {:?}`                                                          | `src/ttlv/kmip_ttlv_serializer.rs`                                 | —                                                  | —               |
| `trace` | `Finished serializing the sequence, the parent is: {:?}`                                                                  | `src/ttlv/kmip_ttlv_serializer.rs`                                 | —                                                  | —               |
| `trace` | `from_ttlv: {s:?}`                                                                                                        | `src/ttlv/kmip_ttlv_deserializer/deserializer.rs`                  | `s` — …                                            | —               |
| `trace` | `Key: State ? {:?}`                                                                                                       | `src/ttlv/kmip_ttlv_deserializer/adjacently_tagged_structure.rs`   | —                                                  | —               |
| `trace` | `key_wrap_type: {key_wrap_type:?}, attributes: {attributes}`                                                              | `src/kmip_2_1/requests/import.rs`                                  | `key_wrap_type` — …<br>`attributes` — …            | —               |
| `trace` | `MessageBatchItem operation: {operation:?}`                                                                               | `src/kmip_1_4/kmip_messages.rs`                                    | `operation` — …                                    | —               |
| `trace` | `MessageBatchItem operation: {operation:?}`                                                                               | `src/kmip_2_1/kmip_messages.rs`                                    | `operation` — …                                    | —               |
| `trace` | `MessageBatchItem request payload: {request_payload}`                                                                     | `src/kmip_1_4/kmip_messages.rs`                                    | `request_payload` — …                              | —               |
| `trace` | `MessageBatchItem request payload: {request_payload}`                                                                     | `src/kmip_2_1/kmip_messages.rs`                                    | `request_payload` — …                              | —               |
| `trace` | `MessageResponseBatchItem operation: {operation:?}`                                                                       | `src/kmip_1_4/kmip_messages.rs`                                    | `operation` — …                                    | —               |
| `trace` | `MessageResponseBatchItem operation: {operation:?}`                                                                       | `src/kmip_2_1/kmip_messages.rs`                                    | `operation` — …                                    | —               |
| `trace` | `MessageResponseBatchItem response payload: {response_payload}`                                                           | `src/kmip_1_4/kmip_messages.rs`                                    | `response_payload` — …                             | —               |
| `trace` | `MessageResponseBatchItem response payload: {response_payload}`                                                           | `src/kmip_2_1/kmip_messages.rs`                                    | `response_payload` — …                             | —               |
| `trace` | `newtype_variant_seed: child index: {}, at root: {}, current tag: {:?}`                                                   | `src/ttlv/kmip_ttlv_deserializer/enum_walker.rs`                   | —                                                  | —               |
| `trace` | `Not a BulkData`                                                                                                          | `src/kmip_2_1/extra/bulk_data.rs`                                  | —                                                  | —               |
| `trace` | `Object Visitor: visit_map: key: {key:?},`                                                                                | `src/kmip_1_4/kmip_objects.rs`                                     | `key` — …                                          | —               |
| `trace` | `Object Visitor: visit_map: key: {key:?},`                                                                                | `src/kmip_2_1/kmip_objects.rs`                                     | `key` — …                                          | —               |
| `trace` | `Seq Element: serializing a seq element with tag {}, stack is: {:?}`                                                      | `src/ttlv/kmip_ttlv_serializer.rs`                                 | —                                                  | —               |
| `trace` | `seq_access: next_element_seed: state:  {:?}`                                                                             | `src/ttlv/kmip_ttlv_deserializer/kmip_big_int_deserializer.rs`     | —                                                  | —               |
| `trace` | `serialize_map of len: {len:?}. Current: {:?}`                                                                            | `src/ttlv/kmip_ttlv_serializer.rs`                                 | `len` — …                                          | —               |
| `trace` | `serialize_newtype_variant, name: {name}::{variant} (variant index: {variant_index})`                                     | `src/ttlv/kmip_ttlv_serializer.rs`                                 | `name` — …<br>`variant` — …<br>`variant_index` — … | —               |
| `trace` | `serialize_seq of len: {len:?} in receiver: {:?}`                                                                         | `src/ttlv/kmip_ttlv_serializer.rs`                                 | `len` — …                                          | —               |
| `trace` | `serialize_seq of len: {len:?} in receiver: {:?} (byte accumulation mode)`                                                | `src/ttlv/kmip_ttlv_serializer.rs`                                 | `len` — …                                          | —               |
| `trace` | `serialize_struct named: {name} in parent: {:?}`                                                                          | `src/ttlv/kmip_ttlv_serializer.rs`                                 | `name` — …                                         | —               |
| `trace` | `serialize_struct, no parent found, creating a new one with tag: {}`                                                      | `src/ttlv/kmip_ttlv_serializer.rs`                                 | —                                                  | —               |
| `trace` | `serialize_tuple of len {len}. Current: {:?}`                                                                             | `src/ttlv/kmip_ttlv_serializer.rs`                                 | `len` — …                                          | —               |
| `trace` | `serialize_tuple_struct {name} of len {len}. Current: {:?}`                                                               | `src/ttlv/kmip_ttlv_serializer.rs`                                 | `name` — …<br>`len` — …                            | —               |
| `trace` | `serialize_unit_variant, name: {name}::{variant}; variant_index: {variant_index}`                                         | `src/ttlv/kmip_ttlv_serializer.rs`                                 | `name` — …<br>`variant` — …<br>`variant_index` — … | —               |
| `trace` | `serializing a struct field with name: {key}, stack: {:?}`                                                                | `src/ttlv/kmip_ttlv_serializer.rs`                                 | `key` — …                                          | —               |
| `trace` | `struct_variant with fields: {fields:?}: state:  {:?}`                                                                    | `src/ttlv/kmip_ttlv_deserializer/enum_walker.rs`                   | `fields` — …                                       | —               |
| `trace` | `Structure finalized, stack: {:?}`                                                                                        | `src/ttlv/kmip_ttlv_serializer.rs`                                 | —                                                  | —               |
| `trace` | `tag: {:?}, content: {:?}`                                                                                                | `src/ttlv/kmip_ttlv_deserializer/adjacently_tagged_structure.rs`   | —                                                  | —               |
| `trace` | `tuple_variant of len: {len}, child index: {}, current: {:?}`                                                             | `src/ttlv/kmip_ttlv_deserializer/enum_walker.rs`                   | `len` — …                                          | —               |
| `trace` | `unique_identifier: {unique_identifier}`                                                                                  | `src/kmip_2_1/requests/import.rs`                                  | `unique_identifier` — …                            | —               |
| `trace` | `unit_variant: child index: {}, current: {:?}`                                                                            | `src/ttlv/kmip_ttlv_deserializer/enum_walker.rs`                   | —                                                  | —               |
| `trace` | `Untagged Enum map: next_value_seed: current tag:  {:?}, at root: {}`                                                     | `src/ttlv/kmip_ttlv_deserializer/untagged_enum_walker.rs`          | —                                                  | —               |
| `trace` | `Value: State ? {:?}`                                                                                                     | `src/ttlv/kmip_ttlv_deserializer/adjacently_tagged_structure.rs`   | —                                                  | —               |
| `trace` | `visit_f64: {}`                                                                                                           | `src/ttlv/deserialize.rs`                                          | —                                                  | —               |
| `trace` | `visit_i64: {}`                                                                                                           | `src/ttlv/deserialize.rs`                                          | —                                                  | —               |
| `trace` | `visit_map: Enumeration`                                                                                                  | `src/ttlv/deserialize.rs`                                          | —                                                  | —               |
| `trace` | `visit_u64: {}`                                                                                                           | `src/ttlv/deserialize.rs`                                          | —                                                  | —               |
| `trace` | `... replacing  "Object" with: {name}`                                                                                    | `src/ttlv/kmip_ttlv_serializer.rs`                                 | `name`                                             |                 |
| `trace` | `serialize_seq, no parent found. This is a direct vec![] serialization. Creating                  a new one with tag: {}` | `src/ttlv/kmip_ttlv_serializer.rs`                                 | —                                                  | —               |
| `trace` | `serialize_struct_variant {name}::{variant} (variant index: {variant_index}) of len              {len}. Current: {:?}`    | `src/ttlv/kmip_ttlv_serializer.rs`                                 | `name`, `variant`, `variant_index`, `len`          | —               |
| `trace` | `serialize_tuple_variant {name}::{variant} (variant index: {variant_index}) of len              {len}. Current: {:?}`     | `src/ttlv/kmip_ttlv_serializer.rs`                                 | `name`, `variant`, `variant_index`, `len`          | —               |
| `trace` | `Untagged Enum map: next_key_seed: completed?: {}, at root: {}, index: {}, current              tag: {:?}`                | `src/ttlv/kmip_ttlv_deserializer/untagged_enum_walker.rs`          | —                                                  | —               |
| `warn` | `KMIP 2.1 does not support the KMIP 1 attribute Storage Status Mask {v:?}` | `src/kmip_1_4/kmip_attributes.rs` | `v` | - |
| `trace` | `... assuming deserialization of BigInteger: {bi:?}` | `src/ttlv/kmip_ttlv_deserializer/deserializer.rs` | `bi` | - |
| `trace` | `... assuming deserialization of ByteString: <{} bytes>` | `src/ttlv/kmip_ttlv_deserializer/deserializer.rs` | - | - |
| `trace` | `... added a struct field: {key}, the parent struct now has {} children` | `src/ttlv/kmip_ttlv_serializer.rs` | `key` | - |
| `trace` | `... Seq element added, the current parent now has {} children` | `src/ttlv/kmip_ttlv_serializer.rs` | - | - |
| `trace` | `... text string: value of {} chars` | `src/ttlv/kmip_ttlv_deserializer/deserializer.rs` | - | - |
| `trace` | `visit_str: {} chars` | `src/ttlv/deserialize.rs` | - | - |

### `cosmian_kms_interfaces`

Crate path: `crate/interfaces`
`RUST_LOG` target: `cosmian_kms_interfaces`

| Level   | Message                                                                                                                                                                 | File                          | Variables                                                      | Notes                                                                                    |
| ------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------- | -------------------------------------------------------------- | ---------------------------------------------------------------------------------------- |
| `error` | `Failed to decode object_id {}`                                                                                                                                         | `src/hsm/hsm_store.rs`        | -                                                              | Malformed object ID in PKCS#11 session. Key may have been created by a different client. |
| `debug` | `Created HSM AES Key of length {key_length} with id {uid}`                                                                                                              | `src/hsm/hsm_store.rs`        | `key_length`: key length<br>`uid`: KMIP object UID             | -                                                                                        |
| `debug` | `HSM find: incompatible filter, skipping HSM search: {e}`                                                                                                               | `src/hsm/hsm_store.rs`        | `e`: caught error                                              | -                                                                                        |
| `debug` | `Is {owner} an HSM admin? {}`                                                                                                                                           | `src/hsm/hsm_store.rs`        | `owner`: object owner identity                                 | -                                                                                        |
| `debug` | `No researched_attributes provided. Defaulting to empty filter attributes`                                                                                              | `src/hsm/hsm_store.rs`        | -                                                              | -                                                                                        |
| `debug` | `sign: using algorithm {algorithm:?} for key {uid}`                                                                                                                     | `src/hsm/hsm_store.rs`        | `algorithm`: cryptographic algorithm<br>`uid`: KMIP object UID | -                                                                                        |
| `debug` | `User '{}' is not an HSM admin; skipping HSM keys for ownership query`                                                                                                  | `src/hsm/hsm_store.rs`        | -                                                              | -                                                                                        |
| `debug` | `Using default algorithm to decrypt`                                                                                                                                    | `src/hsm/hsm_store.rs`        | -                                                              | -                                                                                        |
| `debug` | `Using default algorithm to encrypt`                                                                                                                                    | `src/hsm/hsm_store.rs`        | -                                                              | -                                                                                        |
| `debug` | `{e}`                                                                                                                                                                   | `src/hsm/hsm_store.rs`        | `e`: caught error                                              | -                                                                                        |
| `trace` | `Found: {uid}`                                                                                                                                                          | `src/hsm/hsm_store.rs`        | `uid` — …                                                      | —                                                                                        |
| `trace` | `Getting metadata for: {:02X?}`                                                                                                                                         | `src/hsm/hsm_store.rs`        | —                                                              | —                                                                                        |
| `warn`  | `count_all_non_destroyed not implemented for this ObjectsStore backend —              kms.objects.total will read 0 until a real implementation is provided`            | `src/stores/objects_store.rs` | —                                                              | —                                                                                        |
| `warn`  | `count_non_destroyed_keys not implemented for this ObjectsStore backend —              kms.keys.active.count will read 0 until a real implementation is provided`       | `src/stores/objects_store.rs` | —                                                              | —                                                                                        |
| `warn`  | `HSM count_non_destroyed_keys: failed to list slots: {e}`                                                                                                               | `src/hsm/hsm_store.rs`        | `e`                                                            | —                                                                                        |
| `warn`  | `ModifyAttribute/SetAttribute on HSM key {uid}: attribute update accepted but not              persisted to PKCS#11 slot (HSM does not support KMIP attribute storage)` | `src/hsm/hsm_store.rs`        | `uid`                                                          | —                                                                                        |
| `debug` | `encrypt: an RSA private key {uid} was specified. Trying to use                              public key {pk_uid} for encryption`                                        | `src/hsm/hsm_store.rs`        | `uid`, `pk_uid`                                                | —                                                                                        |
| `debug` | `HSM count_non_destroyed_keys: slot {slot_id} query failed: {e}`                                                                                                        | `src/hsm/hsm_store.rs`        | `slot_id`, `e`                                                 | —                                                                                        |
| `debug` | `HSM key {uid} export failed ({e}); falling back to metadata-only stub for                      attribute operations`                                                   | `src/hsm/hsm_store.rs`        | `uid`, `e`                                                     | —                                                                                        |
| `debug` | `Creating {algorithm:?} keypair with uid: {uid}` | `src/hsm/hsm_store.rs` | `algorithm`: KMIP `CryptographicAlgorithm` requested for the keypair (RSA, ECDSA, Ed25519, ...); `uid`: HSM-resident unique identifier the keypair will be stored under | Logged before delegating `CreateKeyPair` to the HSM; generalized from an RSA-only message to cover the EC/Ed25519 keypair creation support added in this change |
| `debug` | `signature_verify: using algorithm {algorithm:?} for key {uid}` | `src/hsm/hsm_store.rs` | `algorithm`, `uid` | - |
| `debug` | `mac: using algorithm {algorithm:?} for key {uid}` | `src/hsm/hsm_store.rs` | `algorithm`, `uid` | - |
| `debug` | `mac_verify: using algorithm {algorithm:?} for key {uid}` | `src/hsm/hsm_store.rs` | `algorithm`, `uid` | - |
| `warn` | `HSM key_inventory: failed to list slots: {e}` | `src/hsm/hsm_store.rs` | `e` | - |
| `warn` | `HSM key_inventory: slot {slot_id} typed query failed, slot skipped: {e}` | `src/hsm/hsm_store.rs` | `slot_id`, `e` | - |
| `warn` | `key_deactivation_dates not implemented for this ObjectsStore backend — kms.keys.expiring_soon.count will not include its keys` | `src/stores/objects_store.rs` | - | - |
| `warn` | `key_inventory not implemented for this ObjectsStore backend — kms.keys.active.count will not include its keys` | `src/stores/objects_store.rs` | - | - |
| `debug` | `HSM key_inventory: slot {slot_id} query failed: {e}` | `src/hsm/hsm_store.rs` | `slot_id`, `e` | - |
| `warn` | `Failed deleting HSM key {key_id} after its validity dates could not be written: {delete_error}` | `src/hsm/hsm_store.rs` | `key_id`, `delete_error` | - |
| `debug` | `Unsupported attribute for HSMs: date ranges` | `src/hsm/hsm_store.rs` | - | An HSM cannot filter on dates, so a Locate with a date range returns nothing from the HSM. |

### `cosmian_kms_access`

Crate path: `crate/access`
`RUST_LOG` target: `cosmian_kms_access`

_No production log call-sites in this crate._

### `cosmian_kms_base_hsm`

Crate path: `crate/hsm/base_hsm`
`RUST_LOG` target: `cosmian_kms_base_hsm`

| Level | Message | File | Variables | Notes |
|---|---|---|---|---|
| `warn` | `HSM library already initialized (CKR_CRYPTOKI_ALREADY_INITIALIZED); continuing` | `src/hsm_lib.rs` | - | - |
| `warn` | `user already logged in, ignoring logging` | `src/slots.rs` | - | - |
| `debug` | `Creating new session: {session_handle}. Logging in? {logging_in}` | `src/session/session_impl.rs` | `session_handle`: session handle<br>`logging_in`: logging in | - |
| `debug` | `Found {} possible handles` | `src/session/session_impl.rs` | - | - |
| `debug` | `Invalid object, skipping` | `src/kms_hsm.rs` | - | - |
| `debug` | `Logging in session {session_handle} with password` | `src/slots.rs` | `session_handle`: session handle | - |
| `debug` | `Opening a session on slot: {slot_id}. Read write? {read_write}. Logging in? {}` | `src/slots.rs` | `slot_id`: PKCS#11 slot identifier<br>`read_write`: read write | - |
| `debug` | `Performing multi round AES CBC decryption` | `src/session/session_impl.rs` | - | - |
| `debug` | `Performing multi round AES CBC encryption` | `src/session/session_impl.rs` | - | - |
| `debug` | `Retrieved HSM key type for key handle {key_handle}: {key_type:?}` | `src/session/session_impl.rs` | `key_handle`: key handle<br>`key_type`: key type | - |
| `debug` | `Retrieving HSM key attributes for key handle: {key_handle}` | `src/session/session_impl.rs` | `key_handle`: key handle | - |
| `debug` | `Reusing slot {slot_id}` | `src/base_hsm.rs` | `slot_id`: PKCS#11 slot identifier | - |
| `debug` | `Using PKCS#11 library with {:?}` | `src/base_hsm.rs` | - | - |
| `trace` | `Doing round with {round_length} bytes. {processed_length} of {total_length} done` | `src/session/session_impl.rs` | `round_length` — …<br>`processed_length` — …<br>`total_length` — … | ×2 in this file |
| `trace` | `Found {object_count} objects` | `src/session/session_impl.rs` | `object_count` — … | — |
| `debug` | `OAEP hash {hash} not supported: {e}` | `src/session/session_impl.rs` | `hash`, `e` | - |
| `debug` | `Could not terminate the decryption operation after an error: {e}` | `src/session/session_impl.rs` | `e` | - |
| `debug` | `Could not terminate the encryption operation after an error: {e}` | `src/session/session_impl.rs` | `e` | - |
| `warn` | `{} failed: {rv:#010x} ({}); context dropped` | `src/session/message_context.rs` | `rv` | - |
| `debug` | `PKCS#11 message-based {0} unsupported for mechanism {mechanism_type:#x} ({1}); using C_{2}Init` | `src/session/message_context.rs` | `0`, `mechanism_type`, `1`, `2` | - |
| `debug` | `PKCS#11 v3 message AES-GCM decrypt unsupported; using classic: {reason}` | `src/session/session_impl.rs` | `reason` | - |
| `debug` | `PKCS#11 v3 message AES-GCM failed; trying classic AES-GCM: {message_error}` | `src/session/session_impl.rs` | `message_error` | - |
| `debug` | `PKCS#11 v3 message AES-GCM unsupported; using classic AES-GCM: {reason}` | `src/session/session_impl.rs` | `reason` | - |
| `warn` | `could not hide OPENSSL_CONF from msvcrt-based PKCS#11 libraries: {e}` | `src/hsm_lib.rs` | `e` | - |
| `warn` | `{e}` | `src/slots.rs` | `e` | - |
| `warn` | `Failed to destroy a temporary HSM session object: {e}` | `src/session/sp800_108.rs` | `e`: PKCS#11 error | The derived session object may stay on the HSM until the session closes |
| `warn` | `HSS: could not destroy the rejected key {handle}: {err}` | `src/session/hss.rs` | `handle`, `err` | - |

---

## Domain: CLI (`ckms`)

### `cosmian_kms_cli_actions`

Crate path: `crate/clients/clap`
`RUST_LOG` target: `cosmian_kms_cli_actions`

| Level   | Message                                                                        | File                                              | Variables                                                                                           | Notes           |
| ------- | ------------------------------------------------------------------------------ | ------------------------------------------------- | --------------------------------------------------------------------------------------------------- | --------------- |
| `info`  | `[{email}] - certificate ID used: {certificate_unique_identifier}`             | `src/actions/google/key_pairs/create.rs`          | `email`: Google Workspace user email<br>`certificate_unique_identifier`: KMS UID of the certificate | -               |
| `info`  | `[{email}] - Import PKCS12 file before using it in Google key pair generation` | `src/actions/google/key_pairs/create.rs`          | `email`: Google Workspace user email                                                                | -               |
| `info`  | `ModifyAttributes response for {effective_uid}: {attribute}`                   | `src/actions/attributes/modify.rs`                | `effective_uid`: resolved KMIP object UID<br>`attribute`: updated attribute name and value          | -               |
| `info`  | `SetAttributes response for {unique_identifier}: {attribute}`                  | `src/actions/attributes/set.rs`                   | `unique_identifier`: KMIP object UID<br>`attribute`: attribute name and value that was set          | -               |
| `debug` | `{decrypt_request}`                                                            | `src/actions/cover_crypt/decrypt.rs`              | `decrypt_request`: full Covercrypt decrypt request (debug display)                                  | -               |
| `debug` | `{encrypt_request}`                                                            | `src/actions/cover_crypt/encrypt.rs`              | `encrypt_request`: full Covercrypt encrypt request (debug display)                                  | -               |
| `debug` | `access_structure: {access_structure}`                                         | `src/actions/cover_crypt/keys/create_key_pair.rs` | `access_structure`: Covercrypt access structure (debug display)                                     | -               |
| `debug` | `Creating new leaf certificate with attributes: {attributes}`                  | `src/actions/google/key_pairs/create.rs`          | `attributes`: X.509 certificate attributes being submitted                                          | -               |
| `debug` | `GetAttributes response for {unique_identifier}: {attributes}`                 | `src/actions/attributes/get.rs`                   | `unique_identifier`: KMIP object UID<br>`attributes`: structured attributes response                | -               |
| `debug` | `import certificate as {format_label} file`                                    | `src/actions/certificates/import_certificate.rs`  | `format_label`: certificate format name (e.g. `PEM`, `DER`)                                         | -               |
| `debug` | `import certificate as PKCS12 file`                                            | `src/actions/certificates/import_certificate.rs`  | -                                                                                                   | -               |
| `debug` | `import certificate chain as PEM file`                                         | `src/actions/certificates/import_certificate.rs`  | -                                                                                                   | -               |
| `trace` | `{self}`                                                                       | `src/actions/attributes/delete.rs`                | `self` — full delete action configuration (debug display)                                           | —               |
| `trace` | `{self}`                                                                       | `src/actions/attributes/get.rs`                   | `self` — full get-attributes action configuration (debug display)                                   | —               |
| `trace` | `{self}`                                                                       | `src/actions/attributes/modify.rs`                | `self` — full modify action configuration (debug display)                                           | —               |
| `trace` | `{self}`                                                                       | `src/actions/attributes/set.rs`                   | `self` — full set-attributes action configuration (debug display)                                   | —               |
| `trace` | `{id}`                                                                         | `src/actions/shared/get_key_uid.rs`               | `id` — resolved KMIP object UID                                                                     | —               |
| `trace` | `data_encryption_algorithm: {data_encryption_algorithm}`                       | `src/actions/symmetric/encrypt.rs`                | `data_encryption_algorithm` — selected symmetric encryption algorithm                               | —               |
| `trace` | `Determine the certificate to use - either existing or newly created`          | `src/actions/google/key_pairs/create.rs`          | —                                                                                                   | —               |
| `trace` | `import certificate as TTLV JSON file`                                         | `src/actions/certificates/import_certificate.rs`  | —                                                                                                   | —               |
| `trace` | `response for {unique_identifier}: <none>`                                     | `src/actions/attributes/delete.rs`                | `unique_identifier` — KMIP object UID (no attribute was present)                                    | —               |
| `trace` | `unwrap using server-side HSM crypto oracle for key: {key_id}`                 | `src/actions/shared/unwrap_key.rs`                | `key_id` — UID of the key being unwrapped via the HSM crypto oracle                                 | —               |
| `info`  | `[{email}] - Generating new leaf certificate with extensions file: {:?}`       | `src/actions/google/key_pairs/create.rs`          | `email`                                                                                             | —               |
| `debug` | `GetAttributes response for {unique_identifier}: {}`                           | `src/actions/attributes/get.rs`                   | `unique_identifier`                                                                                 | —               |
| `debug` | `MoveFileExW(DELAY_UNTIL_REBOOT) failed for '{}'; leftover file is harmless.`  | `src/actions/cng.rs`                              | —                                                                                                   | —               |
| `trace` | `dek length {}`                                                                | `src/actions/symmetric/decrypt.rs`                | —                                                                                                   | ×2 in this file |
| `trace` | `encapsulation length {}`                                                      | `src/actions/symmetric/decrypt.rs`                | —                                                                                                   | —               |
| `trace` | `encryption algorithm {:?}, key id {:?}, ciphertext (len={}): {:?}`            | `src/actions/symmetric/decrypt.rs`                | —                                                                                                   | —               |
| `trace` | `Leaf certificate attributes: {}`                                              | `src/actions/certificates/import_certificate.rs`  | —                                                                                                   | —               |
| `trace` | `pkcs7_object: {:?}`                                                           | `src/actions/google/key_pairs/create.rs`          | —                                                                                                   | —               |
| `trace` | `response for {unique_identifier}: {}`                                         | `src/actions/attributes/delete.rs`                | `unique_identifier`                                                                                 | —               |
| `trace` | `wrapped_key_bytes: {:?}`                                                      | `src/actions/google/key_pairs/create.rs`          | —                                                                                                   | —               |
| `trace` | `certificate_file: {:?}, certificate_id: {:?}, input_format: {:?}, private_key_id: {:?}, public_key_id: {:?}, issuer_certificate_id: {:?}, replace_existing: {}, tags: {:?}, key_usage: {:?}` | `src/actions/certificates/import_certificate.rs` | - | - |
| `trace` | `certificate_file: {:?}, certificate_id: {:?}, tags: {:?}, output_format: {:?}, allow_revoked: {}` | `src/actions/certificates/export_certificate.rs` | - | - |
| `trace` | `dek (len={})` | `src/actions/symmetric/encrypt.rs` | - | - |

---

### `ckms`

Crate path: `crate/clients/ckms`
`RUST_LOG` target: `ckms`

| Level   | Message                                       | File              | Variables                                                               | Notes |
| ------- | --------------------------------------------- | ----------------- | ----------------------------------------------------------------------- | ----- |
| `info`  | `Starting KMS CLI`                            | `src/commands.rs` | -                                                                       | -     |
| `info`  | `Starting KMS CLI configuration wizard`       | `src/commands.rs` | -                                                                       | -     |
| `debug` | `Loading configuration from: {conf_path_buf}` | `src/config.rs`   | `conf_path_buf`: filesystem path of the configuration file being loaded | -     |
| `trace` | `Configuration: {config}`                     | `src/commands.rs` | `config` — full resolved CLI configuration (pretty debug display)       | —     |
| `info`  | `Configuration saved at {}`                   | `src/commands.rs` | —                                                                       | —     |

---

### `cosmian_kms_client`

Crate path: `crate/clients/client`
`RUST_LOG` target: `cosmian_kms_client`

| Level | Message | File | Variables | Notes |
|---|---|---|---|---|
| `info` | `GET {server_url}` | `src/kms_rest_client.rs` | `server_url`: full URL of the GET request being sent | - |
| `info` | `The decrypted file is available at {output_file}` | `src/file_utils.rs` | `output_file`: path to the decrypted output file | ×2 in this file |
| `info` | `The encrypted file is available at {output_file}` | `src/file_utils.rs` | `output_file`: path to the encrypted output file | ×2 in this file |
| `info` | `Using server URL: {}` | `src/http_client/client.rs` | — | — |
| `trace` | `<==\n{}` | `src/kms_rest_client.rs` | — | - |
| `trace` | `==>\n{}` | `src/kms_rest_client.rs` | — | - |
| `warn` | `Failed to set TLS 1.2 cipher list '{}' (using defaults): {}` | `src/http_client/tls.rs` | — | — |
| `warn` | `Failed to set TLS 1.3 ciphersuites '{}' (using defaults): {}` | `src/http_client/tls.rs` | — | — |
| `warn` | `Unknown TLS 1.2 IANA cipher suite '{}' (skipping)` | `src/http_client/tls.rs` | — | — |
| `info` | `Using proxy: {:?}` | `src/http_client/client.rs` | — | — |
| `warn` | `` ckms config: `{}` is deprecated — rename it to `{}` in your                          ckms.toml to silence this warning. `` | `src/http_client/client.rs` | - | - |
| `debug` | `Connection error, retrying with backoff (is_connect): {e}` | `src/http_client/client.rs` | `e` | - |
| `warn` | `Failed to load system CA bundle {bundle}: {e}` | `src/http_client/tls.rs` | `bundle`, `e` | - |
| `debug` | `OAuth2 callback connection error: {e}` | `src/http_client/login.rs` | `e`: hyper error on a connection to the local OAuth2 redirect listener | Harmless noise from browsers that open and drop speculative connections |

---

### `cosmian_kms_client_utils`

Crate path: `crate/clients/client_utils`
`RUST_LOG` target: `cosmian_kms_client_utils`

| Level  | Message                                                                                                                                                                    | File                  | Variables | Notes |
| ------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------- | --------- | ----- |
| `info` | `WARNING: the PEM file contains multiple objects. Only the private key will                      be imported. A corresponding public key will be generated automatically.` | `src/import_utils.rs` | —         | —     |

---

## Domain: PKCS#11

### `cosmian_pkcs11`

Crate path: `crate/clients/pkcs11/provider`
`RUST_LOG` target: `cosmian_pkcs11`

| Level   | Message                                                                                                                                                                                                                                                                    | File                        | Variables                                                                                             | Notes                                                                                           |
| ------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------- | ----------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------- |
| `error` | `Failed to parse RSA private key: {:?}`                                                                                                                                                                                                                                    | `src/pkcs11_private_key.rs` | -                                                                                                     | -                                                                                               |
| `error` | `Failed to parse RSA public key: {:?}`                                                                                                                                                                                                                                     | `src/pkcs11_public_key.rs`  | -                                                                                                     | -                                                                                               |
| `error` | `Public key is not an RSA key`                                                                                                                                                                                                                                             | `src/pkcs11_public_key.rs`  | -                                                                                                     | -                                                                                               |
| `error` | `remote_sign failed for Pkcs11PrivateKey with remote_id {}: {e}`                                                                                                                                                                                                           | `src/pkcs11_private_key.rs` | `e`: caught error                                                                                     | Remote signing via PKCS#11 failed. Check KMS connectivity and key permissions.                  |
| `error` | `Unsupported cryptographic algorithm: {:?}`                                                                                                                                                                                                                                | `src/kms_object.rs`         | -                                                                                                     | -                                                                                               |
| `error` | `Unsupported key algorithm: {:?}`                                                                                                                                                                                                                                          | `src/kms_object.rs`         | -                                                                                                     | -                                                                                               |
| `warn`  | `create_private_key_from_id: {id} has type {:?} (expected PrivateKey), skipping`                                                                                                                                                                                           | `src/backend.rs`            | `id`: object ID                                                                                       | -                                                                                               |
| `warn`  | `create_symmetric_key_from_id: {id} has type {:?} (expected SymmetricKey), skipping`                                                                                                                                                                                       | `src/backend.rs`            | `id`: object ID                                                                                       | -                                                                                               |
| `debug` | `decrypt: decrypt_ctx: {ctx:?}`                                                                                                                                                                                                                                            | `src/backend.rs`            | `ctx`: ctx                                                                                            | -                                                                                               |
| `debug` | `encrypt: ctx: {ctx:?}`                                                                                                                                                                                                                                                    | `src/backend.rs`            | `ctx`: ctx                                                                                            | -                                                                                               |
| `debug` | `kms_import_object_async: label: {label}, data (length): {}`                                                                                                                                                                                                               | `src/kms_object.rs`         | `label`: label                                                                                        | -                                                                                               |
| `debug` | `Locate response: ids: {:?}`                                                                                                                                                                                                                                               | `src/kms_object.rs`         | -                                                                                                     | -                                                                                               |
| `debug` | `Located objects: tags: {tags:?}, type: {object_type:?} => {uniques_identifiers:?}`                                                                                                                                                                                        | `src/kms_object.rs`         | `tags`: KMIP tag set<br>`object_type`: KMIP object type<br>`uniques_identifiers`: uniques identifiers | -                                                                                               |
| `debug` | `remote_sign: remote_id: {remote_id}, algorithm: {algorithm:?}`                                                                                                                                                                                                            | `src/backend.rs`            | `remote_id`: remote id<br>`algorithm`: cryptographic algorithm                                        | -                                                                                               |
| `debug` | `vol1: {}`                                                                                                                                                                                                                                                                 | `src/tests.rs`              | -                                                                                                     | -                                                                                               |
| `trace` | `create_object: {label:?}`                                                                                                                                                                                                                                                 | `src/backend.rs`            | `label` — …                                                                                           | —                                                                                               |
| `trace` | `find_all_certificates`                                                                                                                                                                                                                                                    | `src/backend.rs`            | —                                                                                                     | —                                                                                               |
| `trace` | `find_all_data_objects: entering`                                                                                                                                                                                                                                          | `src/backend.rs`            | —                                                                                                     | —                                                                                               |
| `trace` | `find_all_data_objects: found {} objects`                                                                                                                                                                                                                                  | `src/backend.rs`            | —                                                                                                     | —                                                                                               |
| `trace` | `find_all_objects: entering`                                                                                                                                                                                                                                               | `src/backend.rs`            | —                                                                                                     | —                                                                                               |
| `trace` | `find_all_objects: found {} keys`                                                                                                                                                                                                                                          | `src/backend.rs`            | —                                                                                                     | —                                                                                               |
| `trace` | `find_all_private_keys`                                                                                                                                                                                                                                                    | `src/backend.rs`            | —                                                                                                     | —                                                                                               |
| `trace` | `find_all_public_keys`                                                                                                                                                                                                                                                     | `src/backend.rs`            | —                                                                                                     | —                                                                                               |
| `trace` | `find_all_symmetric_keys`                                                                                                                                                                                                                                                  | `src/backend.rs`            | —                                                                                                     | —                                                                                               |
| `trace` | `find_certificate`                                                                                                                                                                                                                                                         | `src/backend.rs`            | —                                                                                                     | —                                                                                               |
| `trace` | `find_data_object: {:?}`                                                                                                                                                                                                                                                   | `src/backend.rs`            | —                                                                                                     | —                                                                                               |
| `trace` | `find_private_key: {:?}`                                                                                                                                                                                                                                                   | `src/backend.rs`            | —                                                                                                     | —                                                                                               |
| `trace` | `find_public_key: {:?}`                                                                                                                                                                                                                                                    | `src/backend.rs`            | —                                                                                                     | —                                                                                               |
| `trace` | `find_symmetric_key: {:?}`                                                                                                                                                                                                                                                 | `src/backend.rs`            | —                                                                                                     | —                                                                                               |
| `trace` | `get_kms_certificate_objects_async: found {} Certificate objects`                                                                                                                                                                                                          | `src/kms_object.rs`         | —                                                                                                     | —                                                                                               |
| `trace` | `get_kms_certificate_objects_async: no Certificate objects found for tags: {:?}`                                                                                                                                                                                           | `src/kms_object.rs`         | —                                                                                                     | —                                                                                               |
| `trace` | `get_kms_secret_data_objects_async: found {} SecretData objects`                                                                                                                                                                                                           | `src/kms_object.rs`         | —                                                                                                     | —                                                                                               |
| `trace` | `get_kms_secret_data_objects_async: no SecretData objects found for tags: {:?}`                                                                                                                                                                                            | `src/kms_object.rs`         | —                                                                                                     | —                                                                                               |
| `warn`  | `create_object_from_attributes: unsupported object type: {other}, skipping                      {id}`                                                                                                                                                                      | `src/backend.rs`            | `other`, `id`                                                                                         | —                                                                                               |
| `warn`  | `create_private_key_from_id: unsupported key/algorithm for PrivateKey {id}:                      {e}, skipping`                                                                                                                                                            | `src/backend.rs`            | `id`, `e`                                                                                             | —                                                                                               |
| `warn`  | `create_private_key_object: unsupported key/algorithm for PrivateKey {id}:                      {e}, skipping`                                                                                                                                                             | `src/backend.rs`            | `id`, `e`                                                                                             | —                                                                                               |
| `warn`  | `create_public_key_object: unsupported key/algorithm for PublicKey {id}: {e},                      skipping`                                                                                                                                                               | `src/backend.rs`            | `id`, `e`                                                                                             | —                                                                                               |
| `warn`  | `create_symmetric_key_from_id: unsupported key/algorithm for SymmetricKey                      {id}: {e}, skipping`                                                                                                                                                        | `src/backend.rs`            | `id`, `e`                                                                                             | —                                                                                               |
| `warn`  | `create_symmetric_key_object: unsupported key/algorithm for SymmetricKey                      {id}: {e}, skipping`                                                                                                                                                         | `src/backend.rs`            | `id`, `e`                                                                                             | —                                                                                               |
| `warn`  | `find_all_data_objects: failed to build DataObject for disk-encryption                          key: {e}, skipping`                                                                                                                                                        | `src/backend.rs`            | `e`                                                                                                   | —                                                                                               |
| `warn`  | `find_all_objects: failed to build DataObject for disk-encryption key:                          {e}, skipping`                                                                                                                                                             | `src/backend.rs`            | `e`                                                                                                   | —                                                                                               |
| `trace` | `find_all_objects: total {} objects (including disk-encryption DataObjects)`                                                                                                                                                                                               | `src/backend.rs`            | —                                                                                                     | —                                                                                               |
| `trace` | `get_kms_disk_encryption_data_objects_async: found {} SymmetricKey objects`                                                                                                                                                                                                | `src/kms_object.rs`         | —                                                                                                     | —                                                                                               |
| `trace` | `get_kms_disk_encryption_data_objects_async: no SymmetricKey objects found for tag:              {disk_encryption_tag}`                                                                                                                                                    | `src/kms_object.rs`         | `disk_encryption_tag`                                                                                 | —                                                                                               |
| `error` | `ensure_backend_registered: failed to instantiate base KMS client: {}` | `src/lib.rs` | `{}`: caught error building the low-level KMS HTTP client | Renamed from `C_GetFunctionList: failed to instantiate base KMS client: {}`. PKCS#11 provider failed to create the KMS client while (re)registering the backend. Check server URL and auth in ckms.toml. |
| `error` | `ensure_backend_registered: failed to instantiate KMS client: {}.                      Check that ckms.toml exists alongside the DLL                      (C:\opt\oracle\extapi\64\pkcs11\ckms.toml),                      at ~/.cosmian/ckms.toml, or set CKMS_CONF to its path.` | `src/lib.rs` | `{}`: caught error building the KMS client | Renamed from `C_GetFunctionList: failed to instantiate KMS client: {}...`. Same failure mode, now also reported from `C_GetInterface`'s backend-registration path, not only `C_GetFunctionList`. |
| `error` | `ensure_backend_registered: failed to load ckms.toml: {}.                  Check that ckms.toml exists alongside the DLL                  (C:\opt\oracle\extapi\64\pkcs11\ckms.toml),                  at ~/.cosmian/ckms.toml, or set CKMS_CONF to its path.` | `src/lib.rs` | `{}`: caught error reading/parsing ckms.toml | Renamed from `C_GetFunctionList: failed to load ckms.toml: {}...`. Configuration file missing or invalid; verify the search paths listed in the message. |
| `error` | `remote_verify failed for Pkcs11PublicKey with remote_id {}: {e}` | `src/pkcs11_public_key.rs` | `e` | - |
| `debug` | `remote_verify: remote_id: {remote_id}, algorithm: {algorithm:?}` | `src/backend.rs` | `remote_id`, `algorithm` | - |
| `warn` | `find_all_objects: failed to build Certificate object: {e}, skipping` | `src/backend.rs` | `e` | - |
| `warn` | `find_all_objects: failed to fetch Certificate objects: {e}, skipping certificates` | `src/backend.rs` | `e` | - |
| `warn` | `create_public_key_from_id: failed to build Pkcs11PublicKey for {id}: {e}, skipping` | `src/backend.rs` | `id`, `e` | - |
| `warn` | `create_public_key_from_id: failed to export public key {id}: {e}, skipping` | `src/backend.rs` | `id`, `e` | - |
| `debug` | `encrypt_message: ctx: {ctx:?}` | `src/backend.rs` | `ctx` | - |
| `debug` | `kms_encrypt_async: ciphertext_len: {}` | `src/kms_object.rs` | - | - |
| `warn` | `batch export denied ({batch_error}); retrying object by object` | `src/kms_object.rs` | `batch_error` | - |
| `warn` | `skipping object {id}: {error}` | `src/kms_object.rs` | `id`, `error` | - |
| `debug` | `mac: remote_id: {remote_id}, algorithm: {algorithm:?}` | `src/backend.rs` | `remote_id`, `algorithm` | - |
| `debug` | `mac_verify: remote_id: {remote_id}, algorithm: {algorithm:?}` | `src/backend.rs` | `remote_id`, `algorithm` | - |
| `trace` | `generate_key: {algorithm:?}-{key_length}, {label:?}, {mac_usage:?}` | `src/backend.rs` | `algorithm`, `key_length`, `label`, `mac_usage` | - |
| `error` | `failed to initialize PKCS#11 runtime: {error}` | `src/lib.rs` | `error` | - |
| `error` | `C_Login: Auth Verifier login failed for user '{user}': {e}` | `src/lib.rs` | `user` = user name taken from the `<user>:<password>` PIN; `e` = login error returned by the Auth Verifier | Wrong credentials or Auth Verifier unreachable. The password is never logged. |
| `error` | `C_Login: Auth Verifier requires TOTP, not supported for PKCS#11 login` | `src/lib.rs` | - | The account has a second factor enabled; use an account without TOTP or log in with a bearer token as PIN. |
| `error` | `C_Login: PIN has the form <user>:<password> but [http_config.cosmian_conf] is not set in ckms.toml` | `src/lib.rs` | - | Add `[http_config.cosmian_conf]` to `ckms.toml`, or pass a bearer token as PIN. |
| `debug` | `skipping revoked object {id}` | `src/kms_object.rs` | `id` | - |
| `error` | `Failed to parse {:?} public key: {:?}` | `src/pkcs11_public_key.rs` | - | - |

### `cosmian_pkcs11_module`

Crate path: `crate/clients/pkcs11/module`
`RUST_LOG` target: `cosmian_pkcs11_module`

| Level | Message | File | Variables | Notes |
|---|---|---|---|---|
| `error` | `C_GetAttributeValue: error: {e}, session: {:?}, object: {:?}, type: {:?}` | `src/pkcs11.rs` | `e`: caught error | - |
| `error` | `certificate: type_ unimplemented: {type_:?}` | `src/core/object.rs` | `type_`: type  | - |
| `error` | `Data object: type_ unimplemented: {type_:?}` | `src/core/object.rs` | `type_`: type  | - |
| `error` | `Failed to extract RSA key parameters: {e:?}` | `src/core/object.rs` | `e`: caught error | - Could not read RSA key components from HSM object. Key may be non-exportable. |
| `error` | `Failed to parse RSA private key from PKCS#8 DER: {e:?}` | `src/core/object.rs` | `e`: caught error | - HSM returned a malformed RSA PKCS#8 blob. Check HSM firmware and key type. |
| `error` | `pParameter incorrect: {} != {}` | `src/core/mechanism.rs` | - | PKCS#11 mechanism parameter size mismatch. Client sent the wrong parameter struct. |
| `error` | `private_key: type_ unimplemented: {type_:?}` | `src/core/object.rs` | `type_`: type  | - |
| `error` | `profile: type_ unimplemented: {type_:?}` | `src/core/object.rs` | `type_`: type  | - |
| `error` | `public_key: type_ unimplemented: {type_:?}` | `src/core/object.rs` | `type_`: type  | - |
| `error` | `symmetric_key: type_ unimplemented: {type_:?}` | `src/core/object.rs` | `type_`: type  | - |
| `error` | `Unsupported hashAlg: {}` | `src/core/mechanism.rs` | - | PKCS#11 hash algorithm not supported. Use SHA-256 or SHA-384. |
| `error` | `Unsupported mgf: {}` | `src/core/mechanism.rs` | - | PKCS#11 MGF algorithm not supported. Use MGF1 with a supported hash. |
| `error` | `{}: {}` | `src/pkcs11.rs` | - | Generic two-part error - inspect both values for the error type and detail. |
| `info` | `C_CloseAllSessions: slot: {:?}` | `src/pkcs11.rs` | - | - |
| `info` | `C_CloseSession: session: {:?}` | `src/pkcs11.rs` | - | - |
| `info` | `C_FindObjects: session: {:?}, no more objects to return` | `src/pkcs11.rs` | - | - |
| `info` | `C_FindObjects: session: {:?}, returning {} object with handles {:?}` | `src/pkcs11.rs` | - | - |
| `info` | `C_GetAttributeValue: session: {:?}, object: {:?} [handle: {}], type: {:?}` | `src/pkcs11.rs` | - | - |
| `info` | `C_OpenSession: slot={slotID:?} flags={flags:?} session handle written` | `src/pkcs11.rs` | `slotID`: slotID<br>`flags`: flags | - |
| `debug` | `C_DestroyObject: session: {hSession:?}, hObject: {hObject}` | `src/pkcs11.rs` | `hSession`: hSession<br>`hObject`: hObject | - |
| `debug` | `CKO_DATA search: label_filter={:?}, store has {} DataObjects` | `src/sessions.rs` | - | - |
| `debug` | `create_object: attributes: {attributes:?}` | `src/sessions.rs` | `attributes`: KMIP attribute (debug display)s | - |
| `debug` | `create_object: created object with handle: {handle}` | `src/sessions.rs` | `handle`: PKCS#11 object handle | - |
| `debug` | `destroy_object: handle: {handle}` | `src/sessions.rs` | `handle`: PKCS#11 object handle | ×2 in this file |
| `debug` | `generate_key: generated key with handle: {handle}` | `src/sessions.rs` | `handle`: PKCS#11 object handle | - |
| `debug` | `generate_key: generating key with mechanism: {:?} and attributes: {:?}` | `src/sessions.rs` | - | - |
| `debug` | `load_find_context: display current store: {find_ctx}` | `src/sessions.rs` | `find_ctx`: find ctx | - |
| `debug` | `load_find_context_by_class: added {} objects with handles: {:?}` | `src/sessions.rs` | - | - |
| `debug` | `map_oracle_tde_security_to_mk: processing label: {label}` | `src/sessions.rs` | `label`: label | - |
| `debug` | `Object: {}, attribute: {:?} => {:?}` | `src/core/object.rs` | - | - |
| `debug` | `parse_mechanism: {mechanism:?}` | `src/core/mechanism.rs` | `mechanism`: PKCS#11 mechanism | - |
| `debug` | `session: {h} found` | `src/sessions.rs` | `h`: h | - |
| `debug` | `STORE: inserting new object with remote id: {id} and handle: {handle}` | `src/objects_store.rs` | `id`: object ID<br>`handle`: PKCS#11 object handle | - |
| `debug` | `STORE: updating object with remote id: {id} and handle: {handle}` | `src/objects_store.rs` | `id`: object ID<br>`handle`: PKCS#11 object handle | - |
| `trace` | `Attribute::try_from: attribute parsed: {:?} => {:?}` | `src/core/attribute.rs` | — | — |
| `trace` | `Attribute::try_from: parsing attribute: {:?}` | `src/core/attribute.rs` | — | — |
| `trace` | `Attribute::try_from: type: {attr_type:?}` | `src/core/attribute.rs` | `attr_type` — … | — |
| `trace` | `Attributes::try_from: parsing single attribute: {attr:?}` | `src/core/attribute.rs` | `attr` — … | — |
| `trace` | `C_FindObjects: session: {:?}, objects available: {:?}` | `src/pkcs11.rs` | — | — |
| `trace` | `C_GetAttributeValue: session: {:?}, object: {:?}` | `src/pkcs11.rs` | — | — |
| `trace` | `C_GetSessionInfo: session: {:?}, slot: {:?}, state: {:?}, flags: {:?}` | `src/pkcs11.rs` | — | — |
| `trace` | `create_object: class: {class:?}` | `src/sessions.rs` | `class` — … | — |
| `trace` | `create_object: Object not supported: {o}` | `src/sessions.rs` | `o` — … | — |
| `trace` | `load_find_context succeeded` | `src/sessions.rs` | — | — |
| `info` | `C_FindObjectsInit: session: {hSession:?}, load Objects Store context for                  attributes: {attributes:?}` | `src/pkcs11.rs` | `hSession`, `attributes` | — |
| `debug` | `C_CreateObject: session: {hSession:?}, pTemplate: {pTemplate:?}, ulCount:              {ulCount:?}, phObject: {phObject:?}` | `src/pkcs11.rs` | `hSession`, `pTemplate`, `ulCount`, `phObject` | — |
| `debug` | `C_Decrypt: pEncryptedData: {pEncryptedData:?}, ulEncryptedDataLen:              {ulEncryptedDataLen:?}, pData: {pData:?}, pulDataLen: {pulDataLen:?}` | `src/pkcs11.rs` | `pEncryptedData`, `ulEncryptedDataLen`, `pData`, `pulDataLen` | — |
| `debug` | `C_DecryptInit: session: {hSession:?}, hKey: {hKey:?}, mechanism: {mechanism:?},                  object: {object:?}` | `src/pkcs11.rs` | `hSession`, `hKey`, `mechanism`, `object` | — |
| `debug` | `C_Encrypt: pData: {pData:?}, ulDataLen: {ulDataLen:?}, pEncryptedData:              {pEncryptedData:?}, pulEncryptedDataLen: {pulEncryptedDataLen:?}` | `src/pkcs11.rs` | `pData`, `ulDataLen`, `pEncryptedData`, `pulEncryptedDataLen` | — |
| `debug` | `C_EncryptInit: session: {hSession:?}, hKey: {hKey:?}, mechanism: {mechanism:?},                  object: {object:?}` | `src/pkcs11.rs` | `hSession`, `hKey`, `mechanism`, `object` | — |
| `debug` | `C_GenerateKey: session: {hSession:?}, pMechanism: {pMechanism:?}, pTemplate:              {pTemplate:?}, ulCount: {ulCount:?}, phKey: {phKey:?}` | `src/pkcs11.rs` | `hSession`, `pMechanism`, `pTemplate`, `ulCount`, `phKey` | — |
| `debug` | `load_find_context_by_class: loading for class: {search_class:?} and options:              {search_options:?}, attributes: {attributes:?}` | `src/sessions.rs` | `search_class`, `search_options`, `attributes` | — |
| `debug` | `load_find_context_by_class: search by id: {} -> handle:                                          {} -> certificate: {}:{}` | `src/sessions.rs` | — | — |
| `warn` | `load_find_context_by_class: no {search_class:?} object found for id                              {id}` | `src/sessions.rs` | `search_class`, `id` | ×2 in this file |
| `debug` | `load_find_context_by_class: search by id: {} -> handle: {} ->                              object: {}:{}` | `src/sessions.rs` | - | - |
| `debug` | `load_find_context_by_class: backend fallback — search by id: {}                                  -> handle: {} -> object: {}:{}` | `src/sessions.rs` | - | - |
| `error` | `CKM_AES_GCM pParameter incorrect size: {} != {}` | `src/core/mechanism.rs` | actual size in bytes, expected `CK_GCM_PARAMS` size in bytes | Caller passed a mechanism parameter buffer of the wrong size for `CKM_AES_GCM`; request is rejected before any unaligned/OOB read. |
| `error` | `CKM_AES_GCM: unsupported ulTagBits {} (only {} is supported)` | `src/core/mechanism.rs` | requested tag length in bits, only supported tag length in bits (128) | The module only implements the standard 128-bit GCM authentication tag; any other `ulTagBits` value is rejected. |
| `debug` | `parse_mechanism: CKM_AES_GCM iv_len: {}, aad_len: {}` | `src/core/mechanism.rs` | IV length in bytes, AAD length in bytes | Diagnostic trace emitted after successfully parsing a `CK_GCM_PARAMS` mechanism parameter (read via `read_unaligned` for C-caller safety). No sensitive key material is logged. |
| `warn` | `CKO_DATA search: failed to refresh {remote_id} from KMS: {e}, keeping cached stub` | `src/sessions.rs` | `remote_id`, `e` | - |
| `warn` | `CKO_DATA search: full fetch for {remote_id} returned no object, keeping cached stub` | `src/sessions.rs` | `remote_id` | - |
| `warn` | `load_find_context_by_class: failed to refresh public key {} with full key material: {e}, using cached (metadata-only) object` | `src/sessions.rs` | `e` | - |
| `debug` | `CKO_DATA match: remote_id={remote_id}, handle={handle}` | `src/sessions.rs` | `remote_id`, `handle` | - |
| `error` | `CKM_RSA_PKCS_OAEP pParameter incorrect size: {} != {}` | `src/core/mechanism.rs` | - | - |
| `error` | `CKM_RSA_PKCS_OAEP: unsupported hashAlg/mgf combination {hash_alg}/{mgf} (only SHA-256/MGF1-SHA256 is supported)` | `src/core/mechanism.rs` | `hash_alg`, `mgf` | - |
| `warn` | `load_find_context: id {label_or_id} not found in store` | `src/sessions.rs` | `label_or_id` | - |
| `debug` | `load_find_context: loading for label/id: {label_or_id:?} and attributes: {attributes:?}` | `src/sessions.rs` | `label_or_id`, `attributes` | - |
| `debug` | `load_find_context: search by id: {label_or_id} -> handle: {} -> object: {}: {}` | `src/sessions.rs` | `label_or_id` | - |
| `trace` | `Generated {len} random bytes` | `src/pkcs11.rs` | `len` | - |
| `debug` | `C_Decrypt: session: {:?}, encrypted_data_len: {:?}, cleartext_len: {:?}` | `src/pkcs11.rs` | - | - |
| `debug` | `C_Encrypt: session: {:?}, plain_data_len: {:?}, ciphertext_len: {:?}` | `src/pkcs11.rs` | - | - |
| `debug` | `destroy_object: revoke skipped: {e}` | `src/sessions.rs` | `e` | - |
| `error` | `CKM_AES_GMAC pParameter incorrect size: {} != {}` | `src/core/mechanism.rs` | - | - |
| `error` | `CKM_AES_GMAC: unsupported ulTagBits {tag_bits} (only {AES_GCM_TAG_BITS} is supported)` | `src/core/mechanism.rs` | `tag_bits`, `AES_GCM_TAG_BITS` | - |
| `error` | `CKM_AES_CMAC takes no parameter but ulParameterLen is {parameter_len}` | `src/core/mechanism.rs` | `parameter_len` | - |
| `debug` | `parse_mechanism: iv: {} bytes` | `src/core/mechanism.rs` | - | - |
| `trace` | `Attribute::try_from: value: <{} bytes>` | `src/core/attribute.rs` | - | - |
| `warn` | `private_key {}: CKA_EC_POINT unavailable: {e}` | `src/core/object.rs` | `e` | - |
| `error` | `parse_mechanism: hashAlg {digest_algorithm:?} does not match the hash of mechanism {mechanism_type:#x} ({mechanism_digest:?})` | `src/core/mechanism.rs` | `digest_algorithm`, `mechanism_type`, `mechanism_digest` | - |

---

## Domain: CNG (Windows)

### `cosmian_cng`

Crate path: `crate/clients/cng`
`RUST_LOG` target: `cosmian_cng`

| Level   | Message                                                                          | File              | Variables                                                      | Notes                                                                        |
| ------- | -------------------------------------------------------------------------------- | ----------------- | -------------------------------------------------------------- | ---------------------------------------------------------------------------- |
| `error` | `CNG KSP decrypt: {e}`                                                           | `src/provider.rs` | `e`: caught error                                              | Decryption via CNG failed. Check key state and CNG provider logs.            |
| `error` | `CNG KSP delete_key: {e}`                                                        | `src/provider.rs` | `e`: caught error                                              | -                                                                            |
| `error` | `CNG KSP encrypt: {e}`                                                           | `src/provider.rs` | `e`: caught error                                              | -                                                                            |
| `error` | `CNG KSP enum_keys: {e}`                                                         | `src/provider.rs` | `e`: caught error                                              | -                                                                            |
| `error` | `CNG KSP export_key private: {e}`                                                | `src/provider.rs` | `e`: caught error                                              | -                                                                            |
| `error` | `CNG KSP export_key: {e}`                                                        | `src/provider.rs` | `e`: caught error                                              | -                                                                            |
| `error` | `CNG KSP finalize_key: {e}`                                                      | `src/provider.rs` | `e`: caught error                                              | -                                                                            |
| `error` | `CNG KSP import_key attrs: {e}`                                                  | `src/provider.rs` | `e`: caught error                                              | -                                                                            |
| `error` | `CNG KSP import_key backend: {e}`                                                | `src/provider.rs` | `e`: caught error                                              | -                                                                            |
| `error` | `CNG KSP import_key parse blob: {e}`                                             | `src/provider.rs` | `e`: caught error                                              | -                                                                            |
| `error` | `CNG KSP open_key attrs({name}): {e}`                                            | `src/provider.rs` | `name`: key or object name<br>`e`: caught error                | -                                                                            |
| `error` | `CNG KSP open_key pub({name}): {e}`                                              | `src/provider.rs` | `name`: key or object name<br>`e`: caught error                | -                                                                            |
| `error` | `CNG KSP open_key({name}): {e}`                                                  | `src/provider.rs` | `name`: key or object name<br>`e`: caught error                | -                                                                            |
| `error` | `CNG KSP open_provider: {e}`                                                     | `src/provider.rs` | `e`: caught error                                              | CNG provider DLL failed to load or initialise. Verify the DLL is registered. |
| `error` | `CNG KSP sign_hash: {e}`                                                         | `src/provider.rs` | `e`: caught error                                              | Signing via CNG failed. Key may be non-exportable or in an invalid state.    |
| `error` | `CNG KSP verify_signature: {e}`                                                  | `src/provider.rs` | `e`: caught error                                              | -                                                                            |
| `info`  | `CNG KSP provider already registered; skipping BCryptRegisterProvider`           | `src/registry.rs` | -                                                              | -                                                                            |
| `info`  | `DLL was locked; old copy renamed to '{}' and scheduled for deletion on reboot.` | `src/registry.rs` | -                                                              | -                                                                            |
| `debug` | `BCryptAddContextFunction returned {status:#010x} (may already exist)`           | `src/registry.rs` | `status`: HTTP response status                                 | -                                                                            |
| `debug` | `BCryptRemoveContextFunctionProvider returned {status:#010x}`                    | `src/registry.rs` | `status`: HTTP response status                                 | -                                                                            |
| `debug` | `CNG KSP GetKeyStorageInterface called`                                          | `src/lib.rs`      | -                                                              | -                                                                            |
| `debug` | `CNG KSP register: source dll={}`                                                | `src/registry.rs` | -                                                              | -                                                                            |
| `debug` | `CNG KSP unregister`                                                             | `src/registry.rs` | -                                                              | -                                                                            |
| `debug` | `CNG KSP: create_ec_key_pair name={key_name} curve={curve:?}`                    | `src/backend.rs`  | `key_name`: CNG key name<br>`curve`: elliptic curve identifier | -                                                                            |
| `debug` | `CNG KSP: create_rsa_key_pair name={key_name} bits={bit_length}`                 | `src/backend.rs`  | `key_name`: CNG key name<br>`bit_length`: key size in bits     | -                                                                            |
| `debug` | `CNG KSP: decoded PEM to {} bytes DER`                                           | `src/key.rs`      | -                                                              | -                                                                            |
| `debug` | `CNG KSP: decrypt_data uid={uid} len={}`                                         | `src/backend.rs`  | `uid`: KMIP object UID                                         | -                                                                            |
| `debug` | `CNG KSP: destroy_key uid={uid}`                                                 | `src/backend.rs`  | `uid`: KMIP object UID                                         | -                                                                            |
| `debug` | `CNG KSP: encrypt_data uid={uid} len={}`                                         | `src/backend.rs`  | `uid`: KMIP object UID                                         | -                                                                            |
| `debug` | `CNG KSP: export_private_key_pkcs8 uid={uid}`                                    | `src/backend.rs`  | `uid`: KMIP object UID                                         | -                                                                            |
| `debug` | `CNG KSP: export_public_key_spki uid={uid}`                                      | `src/backend.rs`  | `uid`: KMIP object UID                                         | -                                                                            |
| `debug` | `CNG KSP: finalize import blob len={}, first_bytes={:?}`                         | `src/key.rs`      | -                                                              | -                                                                            |
| `debug` | `CNG KSP: finalized key '{}' → priv={}, pub={}`                                  | `src/key.rs`      | -                                                              | -                                                                            |
| `debug` | `CNG KSP: import_rsa_private_key name={key_name}`                                | `src/backend.rs`  | `key_name`: CNG key name                                       | -                                                                            |
| `debug` | `CNG KSP: revoke_key uid={uid}`                                                  | `src/backend.rs`  | `uid`: KMIP object UID                                         | -                                                                            |
| `debug` | `CNG KSP: sign_hash uid={uid} hash_len={}`                                       | `src/backend.rs`  | `uid`: KMIP object UID                                         | -                                                                            |
| `debug` | `CNG KSP: verify_signature uid={uid} hash_len={} sig_len={}`                     | `src/backend.rs`  | `uid`: KMIP object UID                                         | -                                                                            |
| `debug` | `Copying {} -> {}`                                                               | `src/registry.rs` | -                                                              | -                                                                            |
| `debug` | `MoveFileExW(DELAY_UNTIL_REBOOT) failed for '{}'; leftover file is harmless.`    | `src/registry.rs` | -                                                              | -                                                                            |
| `trace` | `CNG KSP: list_cng_keys`                                                         | `src/backend.rs`  | —                                                              | —                                                                            |
| `trace` | `CNG KSP: locate_key_by_name tag={tag}`                                          | `src/backend.rs`  | `tag` — …                                                      | —                                                                            |
| `trace` | `CNG KSP: locate_public_key_by_name tag={tag}`                                   | `src/backend.rs`  | `tag` — …                                                      | —                                                                            |

## Domain: Web UI

The Web UI emits browser console messages via `console.*`. These are visible in the
browser developer tools (F12 → Console tab) and are not captured by `RUST_LOG` or
the OTLP pipeline.

Crate path: `ui/src/`

| Level   | Message                                                  | File                                              | Variables                                                     | Notes           |
| ------- | -------------------------------------------------------- | ------------------------------------------------- | ------------------------------------------------------------- | --------------- |
| `info`  | `[KMS] vendor_id set to "{vendorId}"`                    | `App.tsx`                                         | `vendorId`: vendor identifier string received from the server | -               |
| `error` | `Aggregate date error:`                                  | `actions/Tokenize/TokenizeAggregateDate.tsx`      | —                                                             | —               |
| `error` | `Aggregate number error:`                                | `actions/Tokenize/TokenizeAggregateNumber.tsx`    | —                                                             | —               |
| `error` | `Certificate validation failed:`                         | `pages/LoginPage.tsx`                             | —                                                             | —               |
| `error` | `Error creating FPE key:`                                | `actions/FPE/FpeKeysCreate.tsx`                   | —                                                             | —               |
| `error` | `Error fetching create permission:`                      | `actions/Access/AccessObtained.tsx`               | —                                                             | —               |
| `error` | `Error fetching CSE information:`                        | `actions/Keys/CseInfo.tsx`                        | —                                                             | —               |
| `error` | `Error fetching Get for ${uid}:`                         | `components/common/Locate.tsx`                    | `uid`                                                         | ×3 in this file |
| `error` | `Error fetching HSM status:`                             | `actions/Objects/HsmStatus.tsx`                   | —                                                             | —               |
| `error` | `Error fetching privileged access:`                      | `actions/Access/AccessGrant.tsx`                  | —                                                             | —               |
| `error` | `Error fetching privileged access:`                      | `actions/Access/AccessRevoke.tsx`                 | —                                                             | —               |
| `error` | `Error getting attributes:`                              | `actions/Attributes/AttributeGet.tsx`             | —                                                             | —               |
| `error` | `Error listing objects:`                                 | `actions/Access/AccessObtained.tsx`               | —                                                             | —               |
| `error` | `Error listing objects:`                                 | `actions/Objects/ObjectsOwned.tsx`                | —                                                             | —               |
| `error` | `Error loading certificate algorithms from WASM:`        | `actions/Certificates/CertificateCertify.tsx`     | —                                                             | —               |
| `error` | `Error loading EC algorithms from WASM:`                 | `actions/EC/ECKeysCreate.tsx`                     | —                                                             | —               |
| `error` | `Error loading hash algorithms from WASM:`               | `actions/Symmetric/SymmetricHash.tsx`             | —                                                             | —               |
| `error` | `Error loading PQC algorithms from WASM:`                | `actions/PQC/PqcKeysCreate.tsx`                   | —                                                             | —               |
| `error` | `Error loading symmetric algorithms from WASM:`          | `actions/Keys/SymKeysCreate.tsx`                  | —                                                             | —               |
| `error` | `Error parsing tags JSON:`                               | `actions/CloudProviders/AwsExportKeyMaterial.tsx` | —                                                             | —               |
| `error` | `Error parsing tags JSON:`                               | `utils/azureByok.ts`                              | —                                                             | —               |
| `error` | `Fallback Locate without KFT failed:`                    | `components/common/Locate.tsx`                    | —                                                             | —               |
| `error` | `Hash tokenize error:`                                   | `actions/Tokenize/TokenizeHash.tsx`               | —                                                             | —               |
| `error` | `Login error:`                                           | `contexts/AuthContext.tsx`                        | —                                                             | —               |
| `error` | `Login error:`                                           | `pages/LoginPage.tsx`                             | —                                                             | —               |
| `error` | `Noise tokenize error:`                                  | `actions/Tokenize/TokenizeNoise.tsx`              | —                                                             | —               |
| `error` | `Scale number error:`                                    | `actions/Tokenize/TokenizeScaleNumber.tsx`        | —                                                             | —               |
| `error` | `WASM init failed:`                                      | `App.tsx`                                         | —                                                             | —               |
| `error` | `Word mask error:`                                       | `actions/Tokenize/TokenizeWordMask.tsx`           | —                                                             | —               |
| `error` | `Word pattern mask error:`                               | `actions/Tokenize/TokenizeWordPatternMask.tsx`    | —                                                             | —               |
| `error` | `Word tokenize error:`                                   | `actions/Tokenize/TokenizeWordTokenize.tsx`       | —                                                             | —               |
| `warn`  | `[KMS] Could not query server vendor_id, using default:` | `App.tsx`                                         | —                                                             | —               |
| `warn`  | `State+KFT fallback Locate without KFT failed:`          | `components/common/Locate.tsx`                    | —                                                             | —               |
| `warn`  | `Symmetric google_cse key check failed:`                 | `actions/Keys/CseInfo.tsx`                        | —                                                             | —               |
| `error` | `Auth Verifier login failed:` | `pages/LoginPage.tsx` | - | - |
| `error` | `Error loading OpenPGP algorithms from WASM:` | `actions/Pgp/PgpKeysCreate.tsx` | - | - |
| `error` | `Error fetching Get for ${row.object_id}:` | `components/common/Locate.tsx` | `row.object_id`: UID whose attributes could not be retrieved | The Locate row remains un-enriched and shows unavailable attributes. Check the browser network request and KMS response for this UID. |
| `error` | `Error loading certificate algorithms from WASM:` | `actions/Certificates/CertificateGenerateCsr.tsx` | - | - |
| `error` | `Error loading EC algorithms from WASM:` | `actions/Secrets/SshCa.tsx` | - | - |
| `error` | `Error loading MAC options from WASM:` | `actions/MAC/macParams.ts` | - | - |
| `warn` | `Could not load UI configuration; retaining existing menu behavior` | `utils/uiConfig.ts` | - | - |
| `error` | `FPE ${mode} error:` | `actions/FPE/FpeCipherForm.tsx` | `mode`: `encrypt` or `decrypt` | The Web UI also reports the failure. Check the browser console for details. |

---

<script src="../javascripts/log_filter.js"></script>
