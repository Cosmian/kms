# 5.30.0 release notes (full text)

Full text of the `## [5.30.0]` entry of `CHANGELOG.md` as it was before it was condensed into a summary.

## [5.30.0] - 2026-11-28

### ⚠️ Breaking Changes

#### Vault API

- `vault_auth_verifier_url` now receives standard Vault paths: the KMS calls `GET <url>/v1/auth/token/lookup-self` and forwards `/v1/auth/*` requests unchanged (it used to call `/auth/token/lookup-self` and strip `/v1`). **Upgrade action:** point it at an OpenBao/Vault server, or at a Cosmian Auth Verifier that serves `/v1/auth/*`; upgrade an older Auth Verifier together with the KMS ([#863](https://github.com/Cosmian/kms/issues/863))

#### Database

- Objects wrapped by the server `key_encryption_key` are bound to their database row: the wrapped plaintext carries the vendor attribute `x-cosmian-stored-uid` and an object whose binding is missing or names another row is refused. At every start with a `key_encryption_key` the server wraps the existing objects again, bound to their row (SQLite, PostgreSQL, MySQL, Redis-with-Findex), so no manual migration is needed. **Upgrade action:** stop every 5.29.0 instance before starting 5.30.0, because KEK-wrapped objects written by 5.29.0 after the first 5.30.0 start are refused until the `kek_row_bound` parameter is deleted and 5.30.0 restarted. A software RSA `key_encryption_key` wraps with `CKM_RSA_AES_KEY_WRAP`, so the UID length is not limited ([#1519](https://github.com/Cosmian/kms/issues/1519))

### 🔒 Security

- Bump the statically linked OpenSSL from 3.6.2 to 3.6.5 (CVE-2026-63073, CVE-2026-34182, CVE-2026-75803) and build the Docker image runtime (curl, wget, bash, glibc, CA bundle) from nixos-26.05 instead of nixos-24.11, which removes the fixable CVEs of curl 8.11.0, openssl 3.3.2, nghttp2 1.64.0 and zlib 1.3.1 (COSMIAN-2026-049, [#1349](https://github.com/Cosmian/kms/issues/1349))
- Stop a configured Operator role from administering PKCS#11: Operators lose `PKCS11`, `RNGSeed` and `SetConstraints` once roles are configured, and `PKCS11` and Set Constraints need a configured Crypto Officer; Operators keep every other operation on the objects they own or were granted. **Upgrade action:** add `[roles] crypto_officer_users` before calling Set Constraints (COSMIAN-2026-050)
- Stop writing KMIP payloads to debug logs: the KMIP request debug log (`cosmian_kms_server=debug`) reads an allowlist of fields from the raw request (protocol version, key identifier, algorithm, block cipher mode), and the `Display` of KMIP 2.1 operations and objects prints only `<N bytes>` for byte strings (data, IV, nonce, AAD, tags, signatures, MACs, PKCS#11 parameters, opaque and certificate values), so logging `{request}` cannot leak plaintext, ciphertext or PINs (COSMIAN-2026-051)
- Bound the work of KMIP requests: reject cyclic or oversized certificate chains, and resolve only the HSM keys granted to a user who is not an HSM administrator before a Locate, within the requested page, instead of enumerating every HSM key (COSMIAN-2026-052)
- Require the `Rekey` permission on the public key named by the Public Key Link of the private key in `ReKeyKeyPair` (`Object_Not_Found` otherwise), so another user's linked public key is no longer retired (COSMIAN-2026-053)
- Resolve the subject and the issuer of `ReCertify` as the requester instead of the certificate owner (COSMIAN-2026-054)
- Use the ID Placeholder (no table scan) for a `Get Attributes` without Unique Identifier, so it no longer selects another user's newest object (COSMIAN-2026-056)
- Make Decrypt by a bare keyset name reject the modes without wrong-key detection (CBC, ECB, CTR, XTS, ChaCha20, FPE and RSA PKCS#1 v1.5) with `Feature_Not_Supported`, including stored parameters; bare HSM keyset decryption defaults to AES-GCM or RSA-OAEP-SHA256 and never falls back to CBC or PKCS#1 v1.5. **Upgrade action:** address the generation explicitly (`name@N`) for these modes (COSMIAN-2026-057)
- Treat retired HSM key generations as `Deactivated` for Encrypt, Sign and MAC (`Wrong_Key_Lifecycle_State`); Decrypt and verification still accept every generation. Protection eligibility uses a live, fail-closed head lookup and label or date writes invalidate cached metadata (COSMIAN-2026-058)
- Apply the configured KMIP algorithm policy to HSM keys addressed by their UID, including keys never enrolled in a keyset (COSMIAN-2026-059)
- Check the `Rekey` permission before the object type in HSM `ReKey` and hide HSM keys from callers without any grant (COSMIAN-2026-060)
- Count an `X-Vault-Token` as configured authentication on every scope (KMIP, `/v1/crypto`, `/tokenize`, MS-DKE, KV, SSH): with `vault_api_enabled = true` and `vault_auth_verifier_url` as the only authentication method, a request without credentials is rejected instead of running as the default user. The SSH endpoints and `/v1/secrets/password` apply the same rule. **Upgrade action:** send `X-Vault-Token` or authenticate another way, for example an mTLS client certificate whose CN is `default_username` for `ckms` provisioning (COSMIAN-2026-061, [#1437](https://github.com/Cosmian/kms/issues/1437), [#864](https://github.com/Cosmian/kms/issues/864))
- Apply the server `key_encryption_key` to every object-creation path: derived keys, split-key shares, joined keys, key pairs generated by `Certify` and KV secret versions are now stored wrapped; wrapping accepts split-key shares and `Get`/`Export` of a share honours `key_wrap_type = NotWrapped`. **Upgrade action:** join or re-split split-key shares before downgrading, because 5.29.0 cannot join shares created by 5.30.0 (COSMIAN-2026-062, [#1437](https://github.com/Cosmian/kms/issues/1437))
- Keep secrets out of trace and debug logs: `Sensitive<T>` redacts the secret-bearing KMIP fields, and the TTLV serializer stack dumps, `#[instrument]` span fields (private-key big-integer limbs), the TTLV deserializer traces and error messages echoing hex input, the symmetric decrypt trace, the Covercrypt AAD logs, the `ckms sym encrypt` DEK trace, the PKCS#12 password traces, the Azure EKM wrap/unwrap request, the Microsoft DKE encrypted data and the PKCS#11 provider no longer print them; `Debug` of `OpaqueObject` and `RNGSeed` prints only the byte length (COSMIAN-2026-063, [#1426](https://github.com/Cosmian/kms/issues/1426), [#1445](https://github.com/Cosmian/kms/issues/1445))
- Return a fixed text as the `message` of a `DOWN` dependency in the public `GET /health`; the error detail (database driver text with host, user or file paths, PKCS#11 return code) goes to the server log as `health check: ...` (COSMIAN-2026-064)
- Upgrade `rusqlite` 0.37 to 0.41 (`libsqlite3-sys` 0.39.1, bundled SQLite 3.54 or later) and replace `tokio-rusqlite` with an in-house async connection wrapper, fixing RUSTSEC-2026-0459 (CVE-2026-119375, uninitialised page-cache memory) (COSMIAN-2026-065)
- Bump `actix-http` 3.20.3 to 3.21.3, fixing RUSTSEC-2026-0552, RUSTSEC-2026-0553 and RUSTSEC-2026-0554 (request framing and keep-alive timeout) (COSMIAN-2026-066)
- Bump `libz-sys` 1.1.31 to 1.1.33, fixing RUSTSEC-2026-0544 (zlib heap buffer overflow in `gzwrite`, MySQL-family backends) (COSMIAN-2026-067)
- Remove the unmaintained `chrono` (RUSTSEC-2026-0543) and `humantime` (RUSTSEC-2026-0542) crates: `time` replaces `chrono`, AWS XKS `SigV4` verification runs on OpenSSL HMAC-SHA256 instead of `scratchstack-aws-signature`, `ckms login oauth` builds its PKCE challenge locally with `KmsRng` and compares the callback `state` in constant time, and the Kubernetes operator parses refresh intervals with a small internal parser (COSMIAN-2026-068)
- Override the Web UI dependency `minimatch` to `^11.0.1`, fixing the denial of service GHSA-g3hv-75wg-m249 (COSMIAN-2026-069)
- Enforce the `WrapKey` usage mask when wrapping with a Certificate: the certificate's own mask or, when it has none, the mask of the public key it links to with `PublicKeyLink` (same owner); a certificate with neither is refused with `is not meant to wrap keys`. **Upgrade action:** in FIPS builds, link a certificate imported without a usage mask to a public key carrying `WrapKey`, or give it a `CryptographicUsageMask` with `WrapKey` (COSMIAN-2026-070, [#1457](https://github.com/Cosmian/kms/issues/1457))
- Make `DeriveKey` require the Create permission (Crypto Officers are unaffected), apply the `kmip.policy_id` request policy to every KMIP request sent by the JOSE and SPIRE transit routes (a SPIRE policy denial is a client error, not HTTP 500), and answer `does not exist or is not accessible` (`Permission_Denied`) for wrap and unwrap with a missing key or any key the caller may not use. **Upgrade action:** grant Create to users that derive keys (COSMIAN-2026-071, [#1492](https://github.com/Cosmian/kms/issues/1492))
- Refuse to start without any authentication method on a non-loopback address unless `insecure_allow_unauthenticated = true` (`--insecure-allow-unauthenticated`, `KMS_INSECURE_ALLOW_UNAUTHENTICATED=true`, development only; Helm `kms.insecureAllowUnauthenticated`). The Docker image, the packaged `kms.toml` and the Helm chart bind `0.0.0.0`. **Upgrade action:** configure an authentication method or set the opt-in (COSMIAN-2026-072, [#1486](https://github.com/Cosmian/kms/issues/1486))
- Reject Auth Verifier bearer tokens of the admin realm (`_`) and, when `auth_verifier_realm` is set, of any other realm; the UI login enforces the same realm (COSMIAN-2026-073)
- Require `email_verified: true` for JWT and UI OIDC logins and identify users of the second and later `jwt_auth_provider` entries as `email#<jwt_issuer_uri>` (the UI OIDC identity too, unless its issuer is the first provider's). **Upgrade action:** write access grants and role lists for those users in that form; IdPs that omit `email_verified`, such as Microsoft Entra ID access tokens, are rejected (COSMIAN-2026-074)
- Reject with 401 any client certificate CN, JWT identity, Auth Verifier or SAML subject or UI session user equal to `default_username` (HTTP scopes and KMIP socket server); only the API token or the non-authenticated mode acts as `default_username`. **Upgrade action:** choose a `default_username` distinct from every real identity and provision with an API token (COSMIAN-2026-075)
- Throttle `POST /ui/login_as` on the KMS side, always on: 10 attempts per minute per client IP (the peer, or the `X-Forwarded-For` client when the peer is in `trusted_proxy_cidrs`) and 5 per minute per username (case-insensitive; a username over 256 bytes gets `400`), answered with `429 Too Many Requests` and `Retry-After` before any credential is relayed; a `429` from the Auth Verifier is relayed as `429` instead of `401` (COSMIAN-2026-076, [#1487](https://github.com/Cosmian/kms/issues/1487))
- Enforce the Web UI session lifetime on the server and make logout revoke the session: the sealed `auth_session` cookie carries a random session id, a session idle for more than 1 hour or older than 24 hours is refused, and `/ui/logout` revokes the session id so a copied cookie stops working. The revocation is stored in the KMS database (`ui_session_revocations` table, or `ui_session_revoked:<sid>` keys with a TTL in Redis-with-Findex), so a logout is honoured by every instance, and a session is refused when the database cannot be read. **Upgrade action:** on multi-region PostgreSQL with Spock, run `SELECT spock.repset_add_table('default', 'ui_session_revocations');` on every node (COSMIAN-2026-077, [#1487](https://github.com/Cosmian/kms/issues/1487))
- Use `ui_session_salt` as the secret input of the Web UI session-key derivation (the public KMS URL only binds the key to the deployment) and reject a salt that is not random. **Upgrade action:** `ui_session_salt` (`--ui-session-salt`, `KMS_SESSION_SALT`) must be at least 32 random bytes as hex (`openssl rand -hex 32`) or base64, and the same on every instance behind a load balancer; a passphrase stops the server at startup with `ui_session_salt must be random`. The new key invalidates Web UI sessions once, and instances of 5.29.0 and 5.30.0 cannot read each other's cookies (COSMIAN-2026-078, [#1487](https://github.com/Cosmian/kms/issues/1487))
- Reject revoked mTLS client certificates: the new `clients_crl_dir` option (`--clients-crl-dir`, `KMS_CLIENTS_CRL_DIR`) points to an OpenSSL hashed directory of CRLs checked on the HTTPS and KMIP socket servers, fail-closed (a missing or expired CRL of the issuing CA rejects its clients). **Upgrade action:** to enforce revocation, set `clients_crl_dir` (requires `clients_ca_cert_file`), run `openssl rehash` and publish renewed CRLs under the next suffix (`.r1`, `.r2`, ...) (COSMIAN-2026-079, [#1493](https://github.com/Cosmian/kms/issues/1493))
- Stop a failing database lookup from looking like "nothing found": `Locate`, CRL generation and OCSP return the error, and OCSP answers an unsigned `tryLater` response instead of `unknown` (COSMIAN-2026-080, [#1493](https://github.com/Cosmian/kms/issues/1493))
- Cap CRL downloads while streaming (chunked responses included), cache only parseable CRLs (256 entries, 64 MiB) and run at most 8 downloads at once (COSMIAN-2026-081, [#1493](https://github.com/Cosmian/kms/issues/1493))
- Resolve CRL Distribution Point host names in the KMS, reject them when any address is internal, then pin the address; the blocked IPv4 ranges include `0.0.0.0/8`, `100.64.0.0/10`, `192.0.0.0/24`, the documentation, benchmarking, multicast and reserved ranges, and IPv6 multicast, documentation and NAT64-embedded addresses. **Upgrade action:** a CRL Distribution Point on a private, CGNAT or other blocked address is no longer fetched (`Validate` reports the chain invalid, `Import` warns and keeps `Active`); publish the CRL on a public address or serve it from the KMS (`kms_public_url`) (COSMIAN-2026-082, [#1493](https://github.com/Cosmian/kms/issues/1493))
- Stop marking an imported certificate `Compromised` when its CRL cannot be fetched, parsed or verified: only a certificate listed in a verified CRL is (COSMIAN-2026-083, [#1493](https://github.com/Cosmian/kms/issues/1493))

### 🚀 Features

#### Multi-node Cluster & Multi-region ([#1366](https://github.com/Cosmian/kms/issues/1366))

- Run scheduled jobs (auto-rotation, CRL refresh, metrics reconciliation, KV secret TTL expiry) under a PostgreSQL advisory lock or a MySQL/MariaDB named lock, so a job runs on one node at a time; SQLite is single-node and Redis-with-Findex is not coordinated yet. When Percona XtraDB Cluster refuses named locks in strict mode, the server logs one warning and runs the jobs on every node, as before
- Write a node heartbeat to the new `cluster_nodes` table (a node is gone after 15 s without heartbeat), elect a leader for display only, and add the authenticated `GET /cluster/status` and the `kms.cluster.nodes` metric
- Report per-dependency latency and HSM status in `GET /health`: a failing HSM is `DEGRADED` (HTTP 200), a failing or silent database is `DOWN` (HTTP 503); each HSM slot and the database are probed with a 2 s limit, so `/health` never hangs. `GET /health?strict=true` answers 503 for `DEGRADED` too (for load balancers and Keepalived), and a `kmip` dependency reports the KMIP socket server task, `DEGRADED` when it has stopped
- Add the Web UI **Server Health** page (`/ui/server-health`) with the status of `GET /health`, each dependency with its latency and message, the live nodes of `GET /cluster/status` and a manual or periodic refresh, plus a three-state footer marker; `GET /health` and `GET /version` answer the origins of `cors_allowed_origins`, the footer fetches `/health` on its own with a 5 s timeout so a slow or non-JSON answer no longer hides the server version, and a `DEGRADED` node is no longer shown in red
- Add the `region_role` setting (`--region-role`, `KMS_REGION_ROLE`, `leader` by default or `follower`) for multi-region active-active deployments on PostgreSQL with logical multi-master replication or MySQL Galera (a follower on SQLite or Redis-with-Findex is rejected at startup): CRL generation and Crypto Officer ceremony activation and revocation run on the leader only (a follower answers HTTP 422), key auto-rotation and renewal warnings run on the leader only, and the KV/SSH internal identifier key is initialised by the leader
- Keep `cluster_nodes` out of the replication set, merge `gcm_invocations.count` by Spock delta-apply so regional counts add up, and make lifecycle events advance the object version so conditional writes reject snapshots taken before a state transition
- Make scheduled jobs mutually exclusive across Galera nodes: when the database refuses `GET_LOCK` (Percona XtraDB Cluster strict mode, MariaDB Galera), a job takes a replicated 300 s lease in the new `kms_cron_leases` table, renewed every 100 s, and another node takes over once it expires; until now every node ran every job. **Upgrade action:** upgrade every node (old and new nodes do not exclude each other until then, so jobs may run twice during a rolling upgrade) and keep the database nodes NTP-synchronised ([#1511](https://github.com/Cosmian/kms/issues/1511), [#1535](https://github.com/Cosmian/kms/pull/1535))
- Make MySQL lifecycle writes monotonic (`Destroyed` and `Compromised` never regress, `Destroyed_Compromised` is kept, a payload update never brings key material back on a `Destroyed` object) on every MySQL deployment, and accept a column or index created by another node between the existence check and the `ALTER`/`CREATE INDEX`, so nodes starting together on a fresh database no longer stop with `Duplicate key name 'idx_objects_owner'`
- Give PostgreSQL `tags` and `read_access` a primary key, add an identity primary key `id` to `crypto_officer_activations`, and create the insert-only `object_state_events` and `object_state_event_tombstones` tables with triggers that derive `objects.state` from them; the log is reconciled with `objects` at every startup. **Upgrade action:** stop every older node before starting the first 5.30.0 node: while the triggers are installed, the state written by 5.29.0 is replaced by the state derived from the events. For a deliberate downgrade, drop the three lifecycle triggers first (see Database tables)
- Start `cosmian_kms configure` with the deployment-profile decision tree of the high-availability guide: the profile restricts the database choice, writes `region_role`, skips the "clear database" prompt for shared data, defaults the HTTP and KMIP socket hosts to `0.0.0.0` for multi-node profiles and prints the operating notes
- Document the [Cluster coordination](documentation/docs/installation/cluster_coordination.md) page, the reworked [High availability and deployment profiles](documentation/docs/installation/high_availability_mode.md) page with the [HAProxy and Keepalived](documentation/docs/installation/haproxy_keepalived.md) setup, `strict` and the `kmip` dependency in OpenAPI, and the Galera and multi-region deployments
- Test with `mise run test:db:multi-region-guards` (pgEdge proofs of CRL and ceremony gating, object-state conflict merge, grant races, primary keys and operator-configuration detectors), wire the pgEdge, Galera and guard legs into CI, and cover the health client, the Server Health page and the footer with unit and Playwright tests

#### Database Migration Runner ([#1270](https://github.com/Cosmian/kms/issues/1270), [#1271](https://github.com/Cosmian/kms/issues/1271), [#1272](https://github.com/Cosmian/kms/issues/1272))

- Add a shared version-sequenced startup migration runner with per-step completion markers and persisted version checkpoints, wired into SQLite (sidecar file lock, retried every 500 ms for up to 31 minutes; resumable wrapping-key ID and certificate serial-tag backfills), PostgreSQL, MySQL, MariaDB and Percona XtraDB Cluster (cross-instance locks), and Redis-with-Findex (30-minute `kms_db_migration_lock` lease and resumption of interrupted runs, with `5.20.0`/`5.24.0`/`5.28.0` fixtures). Databases stamped by a newer KMS, or older than `5.0.0` (SQL) or `5.12.0` (Redis-Findex), are refused at startup
- Add the `StoredStateSync` startup step (SQLite, PostgreSQL, MySQL/MariaDB, Redis-with-Findex): it writes the lifecycle state clients already see (the `objects.state` column) into the stored attributes and key-block attributes, which can lag the column after `Deactivate`, `Destroy` and `Revoke`; rows with a NULL state or attributes are skipped, destroyed objects keep their pinned payload, and unparsable rows are skipped with a warning. API output is unchanged ([#1539](https://github.com/Cosmian/kms/pull/1539))
- Convert PostgreSQL object attributes from `json` to `jsonb` once instead of rebuilding the attribute expression indexes under an exclusive lock at every startup, skip data backfills when `--clear-database` is set, and correct the documented MySQL primary-key schema update version to `5.14.0`
- Test every release from 5.9.0 with `mise run test:db:upgrade`, which replaces `test:upgrade-db`, `test:db:upgrade-all` and `test:db:upgrade-sqlite`: each backend fills a database with a published image, upgrades it to the branch server and re-verifies it after the upgrade, a restart and a restore, with and without a key encryption key; the nightly `db:upgrade` CI leg runs it (schedule, tag and dispatch only). The verifiers accept the two Get Attributes reporting changes of 5.13.0 (`KeyFormatType` in the format a Get returns, `State` from the enforced column) and Redis 5.12.x re-certified certificates whose record lost a tag

#### Vault-compatible API & KV Secret Store ([#863](https://github.com/Cosmian/kms/issues/863), [#864](https://github.com/Cosmian/kms/issues/864), [#1365](https://github.com/Cosmian/kms/issues/1365))

- Add a Vault KV v2-compatible secret store backed by KMIP `SecretData` objects, served on `/<kv_mount>` and `/v1/<kv_mount>` so the `vault` and `bao` CLIs can use the KMS: versioned writes and reads (`?version=N`), soft delete, metadata, `LIST`, hard delete, `options.ttl` with a background sweep that wipes destroyed versions, `options.cas` and `options.expected_owner`. Enable it with the new `[kv]` settings `kv_enabled` (default `false`), `kv_mount` (default `kv`) and `kv_ttl_check_interval_secs` (default `30`, `0` disables the sweep); a `kv_mount` equal to `vault_transit_mount` or `vault_pki_mount` is refused at startup
- Take KV access rights from the path's metadata object (write needs `Import`, read needs `Get`, metadata and listing need `Locate` or `Get`, deletes need `Destroy`), derive its identifier from the path with a server key (`kv_metadata_uid_key`), serialise concurrent writes with a database compare-and-swap (the loser gets `409 Conflict`), enforce TTL expiry per version on read, bound paths to 1,000 versions and 10,000 list candidates, strip user-supplied system (`_`) tags on `Import` and reject them on `Create`, and answer all malformed requests with the Vault `errors` envelope. **Upgrade action:** a UI session-cookie write on the KV scopes must send `Content-Type: application/json` (or `application/octet-stream`), otherwise `415`
- Add KMS-managed short-lived OpenSSH certificate issuance (`/v1/ssh/*`) with roles (`allowed_users`; an empty list restricts a role to Crypto Officers), CA key re-validation at signing time, the Key ID `<requester>/<role>/<serial>`, `SSH_CERTIFICATE_ISSUED` audit events and 3072-bit minimum RSA keys, and password generation (`/v1/secrets/password`); a role user needs no raw `Sign` right on the CA key and HSM CA keys must be created sensitive
- Add HashiCorp Vault auto-unseal with `seal "transit"`: the Transit engine adds `aes256-gcm96` keys (the default type), `encrypt/{name}` and `decrypt/{name}` with `vault:vN:` ciphertexts and `keys/{name}/rotate`, backed by non-exportable AES-256 KMS keys, one per version
- Add `ckms kv put|get|list|delete`, `ckms ssh sign|ca create|ca set|ca public-key|role put`, `ckms password`, and the Web UI pages **Secrets (KV)**, SSH certificate signing, **SSH CA & Roles** and password generation (key pairs are generated in the browser)
- Document the KV store, OpenBao KMIP auto-unseal, the HashiCorp Vault auto-unseal guide, SSH CA setup and a database-agnostic external credential rotation pattern; test against the real OpenBao CLI and a real `sshd` (`test:interop:openbao`, `test:db:openbao`, `test:interop:openbao-kmip`, `test:interop:ssh-secrets`, `test:spire:vault-transit-seal`) and add the `no-committed-credentials` pre-commit hook

#### AES-CMAC & AES-GMAC ([#1367](https://github.com/Cosmian/kms/issues/1367))

- Add AES-CMAC (NIST SP 800-38B) and AES-GMAC (NIST SP 800-38D) to the KMIP `MAC` and `MACVerify` operations, single-part and multi-part, with AES-128/192/256 keys, selected by `Block Cipher Mode` = `CMAC` or `GCM`; a GMAC `MAC Data` is the 12-byte IV followed by the 16-byte tag, GMAC runs through the OpenSSL provider's `GMAC` `EVP_MAC` (FIPS provider included), the vendor extension `IVCounterNonce` lets a client choose the IV (random when absent), and the default KMIP algorithm policy allows `CMAC`
- Add `ckms mac compute|verify --mode {hmac,cmac,gmac}` (the AES key needs the `MAC Generate` and `MAC Verify` usage bits), the `CKM_AES_CMAC` and `CKM_AES_GMAC` PKCS#11 mechanisms, delegation of AES-CMAC and AES-GMAC to HSM-resident AES keys, and a MAC type selector in the Web UI whose type and hash lists come from the WASM client (data and MAC fields must be whole hex bytes)
- Generate every AES-GCM IV inside the OpenSSL FIPS provider in a FIPS build (NIST SP 800-38D §9.1) and reject an `Encrypt` or `MAC` (GMAC) request, a PKCS#11 `C_EncryptInit` or an HSM encryption carrying a client-chosen IV; a FIPS build never sends an IV to an HSM and rejects RSA PKCS#1 v1.5 and SHA-1 OAEP encryption on HSM keys. **Upgrade action:** leave `IVCounterNonce` and `--nonce` out for AES-GCM (the server returns the IV it generated; `C_EncryptMessage` with `CKG_GENERATE_RANDOM` is the PKCS#11 way); the option `allows_caller_iv_in_fips` is removed; non-FIPS builds still accept a caller IV
- Count the AES-GCM invocations of each key in the new `gcm_invocations` table and answer `Encrypt`, `MAC` and AES-GCM wrapping with `Permission_Denied` once a key reaches 2^32 invocations (NIST SP 800-38D §8.3; decryption stays possible, re-key to continue). Invocations are leased from the store in blocks of 4096 per key and node, so the recorded count can exceed the real one by at most 4095 per key and node run; Redis-with-Findex enforces the cap too. **Upgrade action:** a downgrade is degraded, because 5.29.0 does not count its own invocations (see `gcm_invocations` in the database tables documentation)
- Refuse to start a FIPS server when the non-validated `default` OpenSSL provider is active (for example through `OPENSSL_CONF`) and set the `fips=yes` default property; reject HMAC generation with a key under 112 bits and PBKDF2 `DeriveKey` with a salt under 16 bytes, fewer than 1,000 iterations or a derived key under 14 bytes in a FIPS build (verifying with a legacy HMAC key stays possible); compute SHA-1 key identifiers, the AWS XKS integrity hash and the JOSE CEK cache key through OpenSSL EVP, and derive and seal the Crypto Officer ceremony records with OpenSSL (stored records stay readable); a FIPS `ckms` no longer offers AES-XTS and its `pkcs11 capabilities` and `bench` skip the caller-IV and RSA PKCS#1 v1.5 checks; the Web UI hides the AES-GCM nonce field in FIPS mode
- Fix `Import` of an Ed25519 PKCS#8 key in a FIPS build closing the TLS connection of an in-flight request (the OpenSSL decoder left failed provider attempts on the thread's error queue; the queue is drained after the parse), fix RSA PKCS#1 v1.5 signing with SHA-224 silently hashing with SHA-256, and let the default HSM key-wrapping probe tolerate a key encryption key that does not exist yet
- Import the official known-answer tests the crypto layer can consume (NIST ACVP, CAVP, Wycheproof, OpenSSL test data, pinned by commit and SHA-256) into `test_data/vectors/kat/sources`, with NIST CMAC and GMAC vectors, document that `CKM_AES_GMAC` runs as KMIP `MAC`/`MACVerify`, and lower the HSM signing-throughput ratio gate from 80% to 50%

#### FIPS: PQC & EdDSA ([#1522](https://github.com/Cosmian/kms/issues/1522))

- Expose ML-KEM-512/768/1024, ML-DSA-44/65/87, the 12 SLH-DSA parameter sets, `X25519MLKEM768`, Ed25519 and Ed448 in FIPS builds, served by the OpenSSL FIPS provider 3.5.9 (CMVP #5586); `X448MLKEM1024`, `ConfigurableKEM`, standalone X25519/X448, secp256k1 and P-192 stay non-FIPS
- Accept these algorithms in FIPS builds for `CreateKeyPair`, `Sign`, `SignatureVerify`, KEM `Encrypt`/`Decrypt`, `Export`, `Certify` (RFC 9881, 9909, 9935), JOSE, JWKS, SSH certificates, SPIRE transit keys, SCEP and the HSM EdDSA paths, allow them in the `DEFAULT` KMIP policy of a FIPS build, and make Google CSE reject `RSA/ECB/PKCS1Padding` decryption in FIPS builds, since the 3.5.9 provider accepts RSA PKCS#1 v1.5 decryption
- Make `ckms pqc`, PQC and EdDSA `certify`, Ed25519/Ed448 signing, the benchmarks, the WASM algorithm lists and the Web UI PQC pages available in FIPS builds, and run the `ckms` integration tests in FIPS builds; `ckms pkcs11 verify` no longer builds a KMS client before loading the library under test (in a FIPS build `C_GetInterfaceList` returned `CKR_FUNCTION_FAILED`), while `ckms pkcs11 capabilities` and `bench` still cannot load the PKCS#11 library in a FIPS build
- Replace the hand-written `extern "C"` block and the duplicated hybrid and ML-KEM encapsulate/decapsulate code with shared safe-signature functions, and generate seeded ML-KEM/ML-DSA keys through `EVP_PKEY_fromdata` so the provider's pairwise consistency test runs on import ([#894](https://github.com/Cosmian/kms/issues/894), [#1251](https://github.com/Cosmian/kms/issues/1251))
- Document ML-KEM, ML-DSA, SLH-DSA, `X25519MLKEM768`, Ed25519 and Ed448 as FIPS-mode algorithms (algorithms, KMIP policy, PKI, RNG, HSM support)

#### Idemia SPHERE HSM

- Add the `idemia_sphere` HSM model (`--hsm-model idemia_sphere`, `hsm_model = "idemia_sphere"`), tested against the Idemia HSM Simulator, with the PKCS#11 library overridable through `IDEMIA_SPHERE_PKCS11_LIB`; the server now starts with an HSM on Windows (`idemia_sphere`, `softhsm2` and `other`)
- Package a Windows FIPS server installer (`cosmian-kms-server-fips-static-openssl_<version>_x86_64.exe`) that ships the OpenSSL FIPS provider under `<install dir>\openssl`, sets `OPENSSL_CONF`, `OPENSSL_MODULES` and `OPENSSL_CONF_INCLUDE` for the `CosmianKMS` service and provides `openssl\cosmian_kms_fips.cmd` to run the server from a console; the non-FIPS installers also carry `openssl\variant.txt`
- Test on Windows with the `test-hsm-idemia` CI job and the `test:hsm:idemia-sphere-simulator` task (FIPS and non-FIPS), run `test:hsm:other` on Windows (SoftHSM2 behind the IV shim), test Windows FIPS builds against the OpenSSL FIPS provider, and install the packaged FIPS installer silently in CI to check that the service answers `GET /version` and that the server refuses to start without the provider
- Document the [Idemia SPHERE](documentation/docs/hsm_support/idemia_sphere.md) HSM page (simulator setup, configuration, observed `FIPS` mode limitations) and the Windows FIPS installer in [Getting started](documentation/docs/installation/installation_getting_started.md)

#### Ansible Collection ([#1372](https://github.com/Cosmian/kms/issues/1372))

- Add the `cosmian.kms` Ansible collection under `ansible/` (published to Ansible Galaxy on `ansible-v*` releases) with the roles `kms_server` (deb, rpm or container install), `kms_config` and `kms_health`, and idempotent check-mode modules over the KMIP JSON API: `kms_key`, `kms_certificate`, `kms_access` and `kms_rotation_policy`; unit tests, a Molecule scenario, `ansible-lint` and `ansible-test sanity` run in CI

#### OpenVEX

- Add `sbom/openvex.json`, an OpenVEX v0.2.0 document for the RUSTSEC-2023-0071 and RUSTSEC-2026-0387 exceptions, validated by `mise run sbom:validate`, applied to the Grype Docker image scan (`--vex`) and published next to the SBOMs

#### Observability ([#1412](https://github.com/Cosmian/kms/issues/1412))

- Label `kms.keys.active.count` with `object_type`, `algorithm`, `key_length` and `state` (one series per combination, capped at 1000 with an `__overflow__` series), add the `kms.keys.expiring_soon.count` gauge (PreActive and Active keys whose `DeactivationDate` falls within 7, 30 or 90 days) and an `outcome` label (`success`, `error`) to `kms.kmip.operations.total` and `kms.hsm.operations.total`; update the bundled Grafana dashboard and `monitoring/OTLP_METRICS.md`. **Upgrade action:** aggregate dashboards with `sum(kms_keys_active_count)` to get the total

#### Web UI / WASM

- Add an **Activate** button to Pre-Active rows of the Locate results, an Activate page for each object family, and the `activate_ttlv_request` and `parse_activate_ttlv_response` WASM bindings ([#1356](https://github.com/Cosmian/kms/issues/1356))
- Expose every Covercrypt master-key re-key action as WASM exports building the `ReKeyKeyPair` TTLV request (`rekey_cc_access_policy_ttlv_request`, `prune_cc_access_policy_ttlv_request`, `add_cc_attribute_ttlv_request`, `rename_cc_attribute_ttlv_request`, `disable_cc_attribute_ttlv_request`, `remove_cc_attribute_ttlv_request`, `add_cc_dimension_ttlv_request`), backed by `CoverCryptRekeyAction`, `CoverCryptEncryptionHint` and `build_covercrypt_rekey_keypair_request` in `cosmian_kms_client_utils`, with tests that check each client request equals the server one
- Add `GET /ui/config` to report the optional UI sections for the signed-in user, and hide the unavailable KV, HSM, Google CSE and Crypto Officer sections (the previous menu is kept when the server provides no UI feature settings)

#### Sensitive Value Redaction ([#1426](https://github.com/Cosmian/kms/issues/1426))

- Add `cosmian_kmip::Sensitive<T>` (`SensitiveBytes`, `SensitiveString`), a zeroizing wrapper whose `Debug` and `Display` print only the size (`<N bytes>`), with an unchanged wire and stored JSON format and constant-time comparison (also for `Secret<LENGTH>` and `SafeBigInt`); the secret-bearing KMIP fields (`Encrypt`/`Decrypt` data, IV, AAD and tag, `PKCS11` parameters, `DerivationParameters`, `DecryptedData`, `Sign` data, `KeyValue`/`KeyMaterial` bytes, KMIP 1.4 and 2.1) use it. Rust API: build a `SensitiveBytes` with `.into()` and get a `Zeroizing<Vec<u8>>` back with `into_zeroizing()` or `to_zeroizing()`
- Give `SafeBigInt`, `Secret<LENGTH>`, `TTLValue`, `CredentialValue`, `KmipBigInt`, `DataToEncrypt`, `BulkData` and the HSM key-material types a redacting `Debug`, hide the PKCS#12 password target in `Link`, `EncryptionKeyInformation` and `TTLV` `Debug` (every `UniqueIdentifier` text value and the credential password tags too), show byte strings and big integers as sizes in `ttlv_parser` output, and zeroize the KMIP 1.4 `Encrypt`, `DecryptResponse` and derivation data

#### KMIP Interoperability

- Add the KMIP 2.1 `Ping` operation (§6.1.36), advertised by Query and allowed for Operators
- Return Located Items whenever every store returned all matches and no Offset Items was given, keep a requested future Activation Date on `CreateSplitKey` shares (they stay Pre-Active) and let Add Attribute work on them, decode the `Validate` `Certificate` list as Certificate structures (KMIP 2.1 Table 340) instead of ignoring bare byte strings, infer the HMAC algorithm of `MAC` and `MAC Verify` from the key's Cryptographic Algorithm (Table 259), support SHA-224 in `Hash`, accept a Key Format Type together with a Key Wrapping Specification in `Export` and `Get` (§6.1.19), keep the key's own format when wrapping a byte-string key with No Encoding, and take the PKCS#12 container password from the Secret Data designated by the PKCS#12 Password Link (`Bad Password` otherwise)
- Run the live tests of the external KMIPKit KMIP 2.1 client against a local server over binary TTLV and mTLS with `mise run test:kmipkit -v non-fips|fips` (Docker; wired into `test_all.yml`, non-FIPS only)

#### Benchmarks

- Add `mise run bench:compare <base_version> <new_version> [threshold]`, which downloads the `ckms_bench` reports published on package.cosmian.com for both versions and compares every load-test point and Criterion median (default threshold 5%; noise is reported separately; `--fail` exits non-zero on a regression)
- Add `ckms bench --cek-switch` and `mise run bench:jose-cek-switch`: fixed-rate JWE decrypt and re-encrypt over several KMS servers sharing one HSM token with a CEK switch mid-run, a 100 ms latency timeline, recovery time and HSM unwrap counts, run by `benchmark.yml`; concurrent `POST /v1/crypto/decrypt` requests carrying the same new RSA-OAEP `encrypted_key` now trigger one HSM unwrap per server instead of one per in-flight request

#### CLI

- Save the `refresh_token` returned by the identity provider (scope `offline_access`) in `[http_config.oauth2_conf]` with `ckms login oauth`, add `ckms login oauth --refresh` to renew the token without a browser, and redact `client_secret` and `refresh_token` in `Oauth2LoginConfig` `Debug`

#### HSM

- Rotate HSM-resident keys with the auto-rotation scheduler ([#1425](https://github.com/Cosmian/kms/issues/1425)): due AES keys through `C_GenerateKey` and RSA/EC pairs through `C_GenerateKeyPair`, once per due date, keeping the interval and retiring the old label. The scheduler acts as the HSM admin and rotates only an enrolled keyset head with valid `CKA_START_DATE` / `CKA_END_DATE`; a positive `SetAttribute RotateInterval` (or the first manual re-key) enrolls a key under its full base UID, and renewal warnings apply to HSM keys
- Support `ReKeyKeyPair` on HSM private keys (the public key UID is the new private key UID + `_pk`; `Offset`, `Attributes` and Protection Storage Masks return `Feature_Not_Supported`); Encrypt, Sign, MAC, Decrypt, Signature Verify and MAC Verify on a keyset address (bare UID, `@latest`, `@first`, `@0`, `@N`) run on the HSM. **Upgrade action:** a FIPS build cannot AES-GCM encrypt by keyset name on an HSM that cannot generate the GCM IV (SoftHSM2, Kryoptic): use an HSM that generates the IV, or a non-FIPS build
- Derive the KMIP `CryptographicUsageMask` of HSM AES and RSA keys from their PKCS#11 `CKA_ENCRYPT`/`CKA_DECRYPT`/`CKA_SIGN`/`CKA_VERIFY`/`CKA_WRAP`/`CKA_UNWRAP` attributes instead of a hardcoded mask (AES `CKA_SIGN`/`CKA_VERIFY` map to `MACGenerate`/`MACVerify`); HSMs that do not expose these attributes keep the previous mask ([#1456](https://github.com/Cosmian/kms/issues/1456))

### 🐛 Bug Fixes

#### HSM

- Serve a non-extractable RSA HSM key as a private/public key stub instead of a symmetric-key stub, make `ReKey`/`ReKeyKeyPair` on `name@first`/`name@0` of a keyset whose generation 0 is retired an error instead of silently rotating the head, and report an HSM key at generation `i32::MAX` as a re-key error instead of aborting the server
- Reject `SetAttribute RotateInterval > 0` on an HSM public key (set it on the private key), `SetAttribute RotateAutomatic` on an HSM key (`Feature_Not_Supported`; use `RotateInterval 0` to disarm) and rotation attributes in an HSM `Create` or `CreateKeyPair`, instead of accepting or silently dropping them. **Upgrade action:** stop sending these attributes for HSM keys
- Answer an HSM `ReKey`/`ReKeyKeyPair` on a missing key with `Item_Not_Found` (was `Invalid_Field`) and on a wrong object type with `Invalid_Object_Type` (was `Feature_Not_Supported`); a missing explicitly addressed generation never redirects to the head
- Disarm an HSM rotation schedule (`SetAttribute RotateInterval 0`) on tokens that refuse to unset a `CK_DATE` (Utimaco simulator, Proteccio): the date is written as an empty attribute first, then as a zeroed `CK_DATE`, then, when both are refused, as a zero-length validity; Signature Verify and MAC Verify by a bare keyset name try every generation until one verifies
- Create keys and key pairs on an HSM without an explicit `Sensitive` attribute as not sensitive (`Sensitive=false` is sent to the HSM), as in 5.29.0 and as KMIP 2.1 §4.55 requires; send `Sensitive=true` (`ckms ... --sensitive`) for a non-exportable HSM key ([#1490](https://github.com/Cosmian/kms/issues/1490); [fix_pre-release-review-findings](fix_pre-release-review-findings.md))
- Retry classic PKCS#11 AES-GCM when message-based encryption fails (before rejecting an HSM KEK at startup), decrypt through the classic API when a PKCS#11 v3 library's message-decrypt init is unsupported, remember per slot that the message API was refused, and accept a caller-supplied 12-byte AES-GCM IV for HSM encryption only where the build and profile allow it (wrong-length, all-zero and unsupported-profile IVs are rejected before any driver call)
- Stop the AES-GCM fallback when a message operation cannot be finalized, validate driver-reported output lengths, reject all-zero message-generated IVs, keep GCM plaintext buffers zeroized on error paths, name every standard `CKR_*` return code in HSM errors (for example `CKR_KEY_HANDLE_INVALID`, previously `CKR_UNKNOWN`), and explain in the key-wrap errors that some HSMs cannot wrap imported keys
- Fix `ckms pkcs11 capabilities` reading a PKCS#11 v2.x function table returned by `C_GetInterface` as the longer v3.0 table, which read past its end and could end the command without output, and stop tracing Crypt2Pay credentials in host preparation (VPN and config files stay private, shell re-entry secrets travel through the environment, vendor libraries are installed with `0755`)
- Select the RSAES-PKCS1-v1_5 `encrypt/rsa-pkcs` and `decrypt/rsa-pkcs` modes of `bench:pkcs11 --delegated` in non-FIPS builds only, which fixes the nightly `test:hsm - fips` run aborting with `RsaPkcsV15 is unavailable in FIPS mode`

#### PKCS#11

- Return `CKR_GENERAL_ERROR` instead of terminating the host process when the PKCS#11 provider hits an internal panic: every `C_*` entry point is guarded, and after such an event the library refuses all further calls (including `C_Finalize` and `C_Initialize`) until the host process restarts. A failure to start the Tokio runtime or seed the key RNG, an oversized symmetric key length and an unusable session table in `C_OpenSession` are reported as ordinary PKCS#11 errors
- Create the keys and data objects of `C_GenerateKey`/`C_CreateObject` (`ORACLE.TDE.HSM.MK.*`, `ORACLE.SECURITY.KM.ENCRYPTION.*`, `DATA_OBJECT_SUPPORTED_IDEN`) `Active` instead of `PreActive` on import, fixing `ORA-28353` when opening the Oracle TDE keystore. **Upgrade action:** activate objects created by earlier versions once with `ckms ... activate`
- Stop returning `CKA_VALUE` of sensitive or non-extractable secret and private keys: `CKA_SENSITIVE`, `CKA_EXTRACTABLE`, `CKA_NEVER_EXTRACTABLE` and `CKA_ALWAYS_SENSITIVE` mirror the KMS `Sensitive`, `Extractable`, `NeverExtractable` and `AlwaysSensitive` attributes, and `C_GetAttributeValue` answers `CKR_ATTRIBUTE_SENSITIVE` with `ulValueLen = CK_UNAVAILABLE_INFORMATION` for a protected `CKA_VALUE`. **Upgrade action:** applications that created secret keys without `CKA_SENSITIVE=true` and relied on the former hard-coded values must set the attributes explicitly ([#1491](https://github.com/Cosmian/kms/issues/1491))
- Derive the CNG key export policy from the KMS key attributes, failing closed: `NCryptExportKey` of a private key returns `NTE_PERM` unless the KMS key is explicitly `Extractable=true` and neither `Sensitive` nor `NeverExtractable`; private keys created through the KSP are created `Sensitive` and non-extractable ([#1491](https://github.com/Cosmian/kms/issues/1491))
- Reject a null `CKM_AES_CBC` parameter and check the IV length before reading it in the PKCS#11 module

#### KMIP

- Return the KMIP 2.1 Result Reason of each operation's error table, with version-specific binary response tags and Result Reason values for KMIP 1.x clients (`Wrong_Key_Lifecycle_State`, `Invalid_Object_Type`, `Incompatible_Cryptographic_Usage_Mask`, `Object_Not_Found` for Destroy, Revoke and DeriveKey, `Invalid_Attribute_Value`, `Read_Only_Attribute`, `Feature_Not_Supported`, `Object_Already_Exists`, `Unsupported_Cryptographic_Parameters`, `Missing_Initialization_Vector`, ...), encode the KMIP 2.1 RNG Seed `DataLength`, and echo the `Operation` and `UniqueBatchItemID` of malformed Request Message responses instead of answering `Operation_Not_Supported` ([#1312](https://github.com/Cosmian/kms/issues/1312), [#1313](https://github.com/Cosmian/kms/issues/1313)). **Upgrade action:** match on the Result Reasons of the KMIP error tables rather than on the former codes
- Follow KMIP 2.1 §4.57 for lifecycle: Revoke of a Pre-Active object (Opaque Objects included) with a non-compromise reason and Destroy of an Active object return `Wrong_Key_Lifecycle_State`, Revoke checks permission before any state (no existence or state oracle), a compromise of a Destroyed object yields Destroyed Compromised, Compromise Date is set, and Destroy sets the Destroy Date and returns `Object_Destroyed` for an already destroyed object. **Upgrade action:** destroy a never-activated object directly, or activate it before use and revoke it when retiring it
- Enforce BatchCount consistency, default an omitted batch error option to `Stop`, echo Client Correlation Values, reject unsupported critical Message Extensions, limit Undo batches to 1,000 items (`Server_Limit_Exceeded`), bound the whole encoded response by Maximum Response Size, and fail only the item of an operation the server does not implement (`Operation_Not_Supported`). **Upgrade action:** send `BatchErrorContinuationOption=Continue` when later items must still run, and check every result
- Make batch Undo revert the earlier items for real (created objects deleted, modified objects restored, one transaction per item, `Operation Undone` reported only for reverted items), snapshot and restore only objects the requester may change and only when they are still as the item left them, keep the usage-limit budget consumed by an undone item, and keep `Success` for an item that cannot be reverted (tag, keyset and HSM handles, re-key of a wrapping key, Covercrypt, Create/Join Split Key, Destroy with remove)
- Create `Certify` objects Pre-Active unless the request's Activation Date has passed, accept a managed Certificate Request by Unique Identifier and require the Certificate Request Type, have `Validate` report an invalid, expired, revoked or destroyed chain as a successful response with Validity Indicator `Invalid`, and make `ckms certificates validate` exit with an error unless the chain is `Valid`. **Upgrade action:** send an Activation Date in Certify or Activate the certificate; upgrade `ckms` together with the server
- Interpret `IV Length` in bits only when the server generates the IV and ignore it when the client supplies the IV, require the `MACGenerate` usage bit for MAC and `MACVerify` for MAC Verify (HMAC and HMAC-SHA3 keys created by `symmetric_key_create_request` get both bits, HMAC-SHA3224 to HMAC-SHA3512 keys can be created), accept the HMAC algorithm from the request, compare MACs in constant time, and honour `Random IV = false`. **Upgrade action:** send `96`, not `12`, for AES-GCM and let the server generate the IV; create new keys with both MAC bits and re-MAC the data
- Require ownership or an explicit grant of the edit operation to set, add, modify or delete Usage Limits, Cryptographic Usage Mask, Activation/Deactivation Date, Link, Rotate Interval and Revocation Reason (a `Get` grant is no longer enough), make Protection Storage Mask server-managed and read-only, and stop clients from deleting server-owned KMIP 1.x (`y-`) custom attributes. **Upgrade action:** grant the edit operation explicitly or let the owner perform it
- Refine attribute operations: Get Attributes returns all stored attributes (including `CertificateType`, `DigitalSignatureAlgorithm`, `NISTKeyType`, `PKCS12FriendlyName`, `ProtectionLevel`, `UsageLimits` and the X.509 identifier, issuer and subject), no longer invents Lease Time, Destroy Date or Random Number Generator values (so Get Attribute List lists only the attributes set on the object), derives the Short Unique Identifier from the SHA-256 of the Unique Identifier (§4.56), reports the Key Format Type a default Get produces (`PKCS1` for RSA, `Raw` for symmetric keys) and rejects duplicate Attribute References; Add, Set, Modify and Delete follow the attribute rules (`Read_Only_Attribute`, `Attribute_Single_Valued`, `Attribute_Not_Found`, `Attribute_Instance_Not_Found`, `Multi_Valued_Attribute`, new `Current Attribute` field, Last Change Date updated, Set Activation Date requires Pre-Active), and Set Attribute `Name` replaces the name. **Upgrade action:** treat absent attributes as absent
- Fix the KMIP encodings: KMIP 1.4 Recommended Curve (SECP256K1 = `0x19`, Brainpool from `0x37`; 1.4 curve requests previously selected the wrong curve), Key Compression Type, KMIP 2.1 Usage Limits Unit (Byte = 1, Object = 2; persisted `Block` and `Operation` still read as `Object`), Validation Authority Type, NIST Key Type, Key Value Location Type, Client Registration Method, SECT113R2 and the KMIP 1.4 SHA3-RSA signature algorithms; the Message Extension's Vendor Extension, the Hashed Password and its timestamp use their specified types, the binary decoder rejects wrong fixed lengths, misaligned Structures and Booleans other than 0/1, and the JSON TTLV encoding writes Date-Times in whole seconds
- Complete the object-creation operations: Create Key Pair resolves algorithm, length and curve from the Private/Public Key Attributes as well as the Common Attributes and rejects conflicting values (`Invalid_Attribute`), Create and Register reject Cryptographic Domain Parameters on symmetric keys and secret data, Register sets the Initial Date, the Digest and `Fresh`, accepts an object without its Key Value (Key Value Present false), and Import keeps a client-supplied State and rejects a mismatching Object Type. **Upgrade action:** send consistent attributes for both keys of a pair
- Complete the derivation, split and rotation operations: DeriveKey requires an Active base object, supports the HASH and HMAC methods outside FIPS mode (§7.12), and its KMIP 1.4 request requires the Object Type (**Upgrade action:** send `ObjectType`, for example `SymmetricKey`); Create Split Key rejects Protection Storage Masks and Prime Field Size and applies the requested attributes, Join Split Key applies every requested attribute; Re-key, Re-key Key Pair and Re-certify keep the state and Deactivation Date of a non-Active old object, copy or shift the replacement dates per Tables 298 and 303, reset the Usage Limits Count, encode Offset as an Interval and honour the Certificate Request
- Complete the crypto operations: multi-part Encrypt, Decrypt, Hash, MAC, MAC Verify, Sign and Signature Verify keep their state server-side under a random Correlation Value bound to the user, operation and key (1024 in total, 64 per user, 5 idle minutes or one hour), with `Invalid_Correlation_Value` for unknown values; Decrypt rejects AEAD tags shorter than 12 bytes or differing from the Tag Length; Bulk Encrypt rejects a reused client IV, IV Length is bounded to 1024 bits and a server-generated GCM IV is at least 96 bits; Sign with an RSA key and a non-RSA Digital Signature Algorithm returns `Unsupported_Cryptographic_Parameters`
- Bound server resources: multi-part Sign and Signature Verify buffers are capped at 16 MiB per operation, 64 MiB per user and 256 MiB in total, the socket-server requests in flight share a process-wide 256 MiB budget reserved before each body is allocated, and Login/Logout ticket redemption no longer scans the whole ticket store for each Ticket credential (expired tickets are purged when the next ticket is issued)
- Complete Locate, Get, Export and Query: Locate returns objects newest first (descending Initial Date, merged across stores), empties the ID Placeholder when several objects match and decodes the KMIP 1.4 Storage Status Mask as an Integer bit mask; Export of a Destroyed object succeeds without key material and returns all attributes as Get Attributes reports them; a KMIP 2.0 Query no longer lists Ping, Set Constraints and Get Constraints, models Object Groups and answers Query Extension List/Map with the `CertificateAttributes` extension; the `/kmip` endpoints process every minor version of KMIP 1 and 2 and reject other majors with `Unsupported_Protocol_Version`; PKCS11 function codes follow `CK_FUNCTION_LIST_3_0` and `PKCS11` is advertised only when an HSM and a Crypto Officer are configured
- Add KMIP Login/Logout tickets bound to the transport-authenticated user (a Ticket credential of another user is refused with `Invalid Ticket`), server-wide Set Constraints and Get Constraints enforced by every object-creating operation (`Constraint_Violation`), `Check` evaluation of Usage Limits Count and refusal of requests carrying a Hashed Password credential (`Feature_Not_Supported`; the server holds no client password)
- Keep deployed clients working: Revoke of an already Deactivated or Destroyed object stays a no-op, Locate accepts any Offset Items below the server bound, Validate accepts a text Validity Time, certificate attributes keep their `CertificateSubjectCn`-style JSON names, an empty Query is accepted, Extractable can be set back to true, and RSA keys wrapped without a requested format are wrapped as PKCS#8 / SPKI; AWS and Azure BYOK export wrap a private key as PKCS#8 whatever format the KMS stores
- Guard key rotation against concurrent re-keys of the same key ([#1006](https://github.com/Cosmian/kms/issues/1006)): `objects` rows carry a `version` counter (new column on SQLite, PostgreSQL and MySQL added at startup, stored in the record for Redis-Findex) and `Re-Key`, `Re-Key Key Pair` and `Re-Certify` commit the replacements, the retirement of the old key and the re-wrapped dependants in one atomic batch conditional on the version read at the start; the losing request gets a `Conflict` (HTTP 409 for a direct JSON-TTLV operation) and persists nothing. Persist the automatic activation and deactivation of an object with a version-consistent snapshot, and report a `Conflict` on Redis-Findex when the object was deleted in the meantime
- Fix KMIP `Usage Limits` accounting: the budget is reserved atomically (version-checked update with retries, `Conflict` after 8 failed attempts) before the operation, so concurrent requests can no longer overrun it, and consumption decrements the `Usage Limits Count`, never the Total (§4.59); the remaining budget is the smaller of Count and Total, so objects whose Total an earlier release decremented keep their remaining budget. **Upgrade action:** a downgrade with usage-limited objects is degraded and mixed-version operation is unsupported: quiesce all writers and set each object's Usage Limits Total to its remaining budget before downgrading (see `objects` in the database tables documentation)
- Set an imported certificate to `Compromised` when its issuer, referenced by the `CertificateLink` of the `Import` request, lists it in the HTTP(S) CRL of its distribution point, following the stored `CertificateLink` chain up to the root so leaves of intermediate CAs are covered; a CRL that cannot be obtained is skipped with a warning by `Import` instead of marking the certificate ([#1461](https://github.com/Cosmian/kms/issues/1461))
- Return an error instead of panicking when the TTLV deserializer is asked for a `char`, a tuple struct or a tuple/struct enum variant, and make `deserialize_byte_buf` behave like `deserialize_bytes`

#### Google CSE

- Restrict the privileged endpoints: `privilegedwrap` and `privilegedprivatekeydecrypt` accept only the identity-provider tokens of the emails listed in the new `google_cse_privileged_users` option (`--google-cse-privileged-users`, `KMS_GOOGLE_CSE_PRIVILEGED_USERS`, empty by default), and `privilegedunwrap` accepts only such a user or a KACLS migration token. **Upgrade action:** list the administrators allowed to call these endpoints in `google_cse_privileged_users` ([#1485](https://github.com/Cosmian/kms/issues/1485), [#1534](https://github.com/Cosmian/kms/pull/1534))
- Accept a KACLS migration token on `privilegedunwrap` only when its `aud` is `kacls-migration`, its `kacls_url` is this KACLS and its `resource_name` is the requested resource; the tokens of the KACLS listed in `google_cse_incoming_url_whitelist` no longer authenticate end users on the other CSE endpoints nor on the KMIP API ([#1485](https://github.com/Cosmian/kms/issues/1485), [#1534](https://github.com/Cosmian/kms/pull/1534))
- Sign the KACLS migration tokens with OpenSSL instead of the `rsa` crate, so the server performs no `rsa` private-key operation (RUSTSEC-2023-0071), and correct the Marvin statements of `deny.toml`, `.cargo/audit.toml`, `sbom/openvex.json` and `SECURITY.md` ([#1485](https://github.com/Cosmian/kms/issues/1485))
- Reject tokens naming a reserved service identity (such as the AWS XKS service identity) on every token path, reject SHA-1 RSA signatures in `private_key_sign` in FIPS builds with an explicit error, log signature and data lengths instead of their bytes on verification failures and zeroize decrypted key buffers ([#1528](https://github.com/Cosmian/kms/pull/1528))

#### Web UI

- Replace `actix-session` and `actix-identity` with an in-house AES-256-GCM `auth_session` cookie (`HttpOnly`, `SameSite=Lax`, `Secure` under the same rule as before, 24-hour expiry enforced by the server, key derived from `ui_session_salt`), which removes `cookie` 0.16 (RUSTSEC-2026-0594, private-cookie nonce reuse after `fork`) from the workspace and locks `cookie` 0.18 at 0.18.3 ([#1480](https://github.com/Cosmian/kms/issues/1480)). **Upgrade action:** expect Web UI users to log in again once; the separately shipped Auth Verifier has its own `Cargo.lock` and is not covered
- Send the selected date for `activation_date` and `deactivation_date` in Set Attribute and Modify Attribute (`moment()` did not understand the Ant Design date picker value and sent the current day at midnight)
- Show a friendly "revoke first" message instead of the raw `422: Wrong_Key_Lifecycle_State: DENIED` error when destroying a non-revoked object ([#1207](https://github.com/Cosmian/kms/issues/1207)), and serve the page when a link or a reload targets an **FPE** (`/ui/fpe/*`) or **HSM Status** (`/ui/hsm-status`) page instead of answering 404

#### CLI

- Stop lower-casing the output of `ckms ... keys export --key-format base64` and of the WASM `parse_export_ttlv_response` (used by the Web UI key export), so the exported text decodes back to the key bytes ([#1499](https://github.com/Cosmian/kms/issues/1499))
- Make `--sensitive` of `ckms sym keys create`, `ckms rsa keys create` and `ckms ec keys create` accept an optional value: `--sensitive` and `--sensitive true` keep the key non-exportable and `--sensitive false` sends `Sensitive=false` explicitly (opt-out of the HSM default)
- Make `ckms login` and `ckms logout` save only the obtained tokens (the one-off `--url`, `--accept-invalid-certs`, `--header` and proxy flags are no longer written to `ckms.toml`), warn when certificate verification is disabled, write `ckms.toml`, exported keys and objects, PKCS#12 bundles, decrypted files and KEM shared secrets readable by their owner only (0600 on Unix; existing files are reset), and replace `ckms.toml` atomically ([#1497](https://github.com/Cosmian/kms/issues/1497))
- Require an `https://` server URL for the `ckms` Auth Verifier login except for loopback hosts, and make `auth_verifier_login` and the OAuth callback follow no redirect, ignore the `HTTP(S)_PROXY` environment and use the host CA bundle instead of the bundled webpki roots

#### Crypto

- Free the OCSP basic response after successful encoding instead of leaking it on each request, and return an error if allocating the OCSP signer certificate stack fails instead of silently omitting it

#### Database

- Warn at startup that, without a `key_encryption_key`, objects are stored in clear and are not bound to their row ([#1519](https://github.com/Cosmian/kms/issues/1519))

#### Packaging

- Keep `cosmian_kms.service` enabled and running across Debian and RPM upgrades: the post-remove script of 5.29.0 and earlier stops and disables the unit during an upgrade, so `preinst`/`%pre` record the state, `postinst`/`%posttrans` restore it (the service restarts on the new binary) and `postrm`/`%postun` stop and disable the unit on removal only. **Upgrade action:** a 5.29.0 package reinstalled over itself ends disabled and stopped; merge the new `region_role` and `[kv]` keys of the packaged `kms.toml` by hand, and run a non-interactive Debian upgrade over an edited `kms.toml` with `-o Dpkg::Options::=--force-confold` (recover with `dpkg --configure -a --force-confold`)
- Keep `kms.toml`, `data` and `logs` across Windows installer upgrades: a silent or "don't uninstall" reinstall no longer overwrites `kms.toml` (the packaged template is written to `kms.toml.new`), and "uninstall before installing" saves and restores `kms.toml`, `data` and `logs` around the old uninstaller. **Upgrade action:** back up `kms.toml` and `data` first

#### Hardening

- Run the server in secure-by-default mode: require the `exp`, `iss`, `aud` and `sub` claims in the UI OIDC `id_token` (a missing email is a 401, not a 500), and refuse to start with `google_cse_disable_tokens_validation` or `azure_ekm_disable_client_auth` set unless the KMS is built with the `insecure` feature. **Upgrade action:** remove these options from production configurations ([#1485](https://github.com/Cosmian/kms/issues/1485), [#1534](https://github.com/Cosmian/kms/pull/1534))
- Stop answering cross-origin browser requests (permissive CORS) on the Microsoft DKE `/ms_dke` scope; its clients are native Office applications that send no `Origin` ([#1485](https://github.com/Cosmian/kms/issues/1485))
- Harden the HTTP clients that call the Auth Verifier and the Vault-compatible token verifier: redirects are never followed, requests time out (5 s connect, 10 s total) and the relayed `/v1/auth/*` response is limited to 1 MiB (`502` beyond); the JWKS of the Auth Verifier is refreshed periodically, a token that no cached key validates triggers one more fetch (at most every 5 seconds) and a failed fetch keeps the last good keys. **Upgrade action:** `auth_verifier_url`, `auth_verifier_jwks_uri` and `vault_auth_verifier_url` must use `https://` (`http://` only for `127.0.0.1`, `::1` and `localhost`), otherwise the server refuses to start ([#1487](https://github.com/Cosmian/kms/issues/1487))
- Default `scep_allow_renewal_without_challenge` to `false`: `GetCACaps` no longer advertises `Renewal` and a `RenewalReq` is refused (`badRequest`). **Upgrade action:** set `scep_allow_renewal_without_challenge = true` (or `--scep-allow-renewal-without-challenge true`) when devices renew with a still-valid certificate and no challenge; otherwise they re-enroll with `PKCSReq` and the challenge ([#1493](https://github.com/Cosmian/kms/issues/1493))
- Bound client-controlled KMIP parameters ([#1489](https://github.com/Cosmian/kms/issues/1489)): `GET /certificates/{id}/crl` rejects `validity_days` above 365 (HTTP 422) instead of panicking, `RotateInterval` and `RotateOffset` must be KMIP Intervals (0..=4294967295 s) and out-of-range stored schedules are skipped by the auto-rotation scheduler, `DeriveKey` limits the derived length to 8-8192 bits and PBKDF2 work to 10,000,000 (PBKDF2 and key-pair generation run on the blocking pool), FPE data and tweak are limited to 4096 bytes and `CreateSplitKey` rejects objects larger than 8 KiB. `Locate` rejects `OffsetItems` above 1,000,000 and the algorithm policy also checks the Key Wrapping Specification of `Get` as it does for `Export` ([#1500](https://github.com/Cosmian/kms/issues/1500))
- Make `CreateSplitKey` refuse a source key that is `Sensitive` or not extractable (`Extractable=false` or `NeverExtractable=true`) with the KMIP `Sensitive` / `Not_Extractable` error instead of returning its plaintext in shares ([#1490](https://github.com/Cosmian/kms/issues/1490)); with `crypto_officer.require_ceremony`, only Crypto Officer candidates and the `default_username` provisioning identity trigger a ceremony split, and any other caller holding `Create` gets an ordinary split they own ([#1500](https://github.com/Cosmian/kms/issues/1500))
- Stop clients from writing the server-only vendor attributes `x-cosmian-split-key-source` and `x-cosmian-share-wrapping-key` (`SetAttribute`, `AddAttribute`, `ModifyAttribute`, `Import`, `Register`, `Create`, `CreateKeyPair`), so `JoinSplitKey` cannot be steered by forged attributes ([#1500](https://github.com/Cosmian/kms/issues/1500))
- Bound pre-authentication resources: the AWS XKS `SigV4` middleware rejects request bodies above 2 MiB (HTTP 413) while reading them and no longer turns body read errors into an empty body (HTTP 400), with stricter parsing (duplicate `Authorization` parameters, duplicate or uppercase `SignedHeaders`, absent signed headers, a differing `x-amz-content-sha256` and presigned authentication are rejected), the OCSP responder resolves all `CertID`s of a request with one certificate scan and limits cache misses to one lookup and signature per CPU, and the KMIP socket server reserves its 256 MiB in-flight budget as request bytes arrive instead of for the declared length ([#1488](https://github.com/Cosmian/kms/issues/1488))
- Mask proxy credentials, the Redis URL password and the Google CSE migration key in startup configuration dumps, audit the KMIP socket server and the `/google_cse`, `/ms_dke`, `/aws` and `/azureekm` scopes when audit logging is enabled (requests refused by the AWS XKS `SigV4` middleware are recorded, unnamed requests are recorded as `METHOD /route/pattern`), and log a `SECURITY:` warning at startup when audit logging is disabled ([#1494](https://github.com/Cosmian/kms/issues/1494))
- Trust only the CA of `ssl-ca` for MySQL `ssl-mode=VERIFY_CA`/`VERIFY_IDENTITY` (the system CA store is no longer consulted; `ssl-ca` must hold the root CA of the server chain), accept a Crypto Officer ceremony record only for the user it was sealed for and erase it on revocation (SQL backends also erase records revoked by older releases at startup). **Upgrade action:** on Redis, run the Crypto Officer disable again for users revoked before the upgrade ([#1495](https://github.com/Cosmian/kms/issues/1495))
- Send `Strict-Transport-Security`, `Referrer-Policy: same-origin` and `X-Content-Type-Options: nosniff` on every response and serve the Web UI index page and static assets with a `Content-Security-Policy` restricting scripts, styles, images, connections, objects and base URI to the server itself; `GET /version` no longer reports the OpenSSL build string (the `(FIPS)` / `(non-FIPS)` flavour stays; `GET /server-info` keeps the detail for authenticated users); `/ui/logout` accepts `POST` only (`GET` returns 405). **Upgrade action:** a reverse proxy or customised UI loading external resources must serve them from the KMS origin, and custom scripts calling `GET /ui/logout` must switch to `POST` ([#1500](https://github.com/Cosmian/kms/issues/1500), [#1528](https://github.com/Cosmian/kms/pull/1528))
- Harden the server process: purge idle per-IP keys of the rate limiter every minute, warn about each secret passed as a command-line flag (values are never logged), parse the API-token `Authorization` header before reading the token key from the database, use plain `http` for the `cosmian_kms` secret backend only for `localhost`, `127.0.0.1` and `::1`, run the AWS XKS key-access migration once per database (tagging an object `aws-xks` no longer grants it again to the XKS service identity after each restart), create SQLite database and migration-lock files with mode 0600 (existing files are tightened) and remove the unused MySQL `upsert-object` query ([#1500](https://github.com/Cosmian/kms/issues/1500))
- Warn at startup when an HSM instance sets `hsm_admin = "*"`, stop printing slot passwords in `HsmInstanceParams` `Debug`, and end the wait for a pooled HSM session after 30 s instead of waiting indefinitely ([#1500](https://github.com/Cosmian/kms/issues/1500))
- Derive the master key of new Redis-with-Findex databases with a random per-database salt stored in `kms_kdf_salt` (existing databases keep the legacy salt). **Upgrade action:** a database created empty by 5.30.0 cannot be read by an older release ([#1500](https://github.com/Cosmian/kms/issues/1500))
- Reject OTLP `https://` endpoints at startup, because TLS transport is not compiled into the OTLP exporter. **Upgrade action:** use an `http://` endpoint on a local or sidecar OpenTelemetry Collector with `--otlp-allow-insecure` and let the collector forward over TLS ([#1500](https://github.com/Cosmian/kms/issues/1500))
- Stop the Kubernetes operator publishing the unsalted SHA-256 of a secret (`KMSSecret` `status.lastSecretHash` is removed and cleared on the next reconcile; restarts use a constant-time comparison with the managed Secret) and reject, in the mutating webhook, an annotated pod with invalid injection annotations instead of admitting it without the init container ([#1500](https://github.com/Cosmian/kms/issues/1500))
- Harden the monitoring stack: no default credentials, the P12 password passed through `KMS_TLS_P12_PASSWORD`, VictoriaMetrics published on `127.0.0.1` only, images pinned by digest and no placeholder Redis master password in `resources/kms.toml`. **Upgrade action:** set the credentials and expose VictoriaMetrics yourself if you need it ([#1500](https://github.com/Cosmian/kms/issues/1500))
- Release builders no longer hold release credentials ([#1498](https://github.com/Cosmian/kms/issues/1498)): version bump, Nix hash, generated-docs and SBOM jobs run without `PAT_TOKEN` or persisted credentials and upload a data patch that the Git-only `commit-generated.yml` validates and transplants onto the branch tip without force; `sync-branches` is Git-only; `cargo-publish.yml` is split into a credential-free `verify` and a tag-only `publish` job in the `crates-io` environment; package uploads run on hosted runners in the `package-publish` environment with a write-only rsync key (`.mise/scripts/release/push_package.sh`). **Upgrade action (release administrators):** create the `crates-io` and `package-publish` environments, the `kms-ci-upload` account on `package.cosmian.com` with a restricted `rrsync -wo` key, and make `PAT_TOKEN` available to the repository (see `.github/workflows/README_main.md`)
- Add `mise run sbom:check-advisories` (and `--policy-only` in `sbom:validate`), which rejects vulnerable lock entries, the QUIC stack or HTTP/3 in the shipped graphs and ignore/OpenVEX mismatches, and `mise run dev:ci-security` for the credential-isolation, restricted-upload and advisory regression tests

#### Dependencies

- Pin the Web UI supply chain: install scripts are blocked (`pnpm.onlyBuiltDependencies` empty, `strict-dep-builds`), npm versions published less than 7 days ago are rejected (`minimum-release-age`, with exact-version exclusions that cite an advisory), the CVE `pnpm.overrides` use `^`, pnpm 10.34.9 is pinned by hash and run through Corepack with `--frozen-lockfile`, `moment` is dropped in favour of `dayjs`, and the `npm-policy`, `pnpm-frozen-lockfile` and `npm-audit` hooks are added ([#1265](https://github.com/Cosmian/kms/issues/1265))
- Bump the Web UI development dependencies `vitest` to 5.0.5 (`@vitest/mocker`: GHSA-qxg6-89mg-rqv8, GHSA-xp26-3454-mjgp), `knip` to 6.43.0 and override `zod` to `>=4.6.6` (GHSA-mrhx-c7xc-m3w5)
- Update `Cargo.lock`: `quinn-proto` 0.11.16 to 0.11.19 (RUSTSEC-2026-0523, RUSTSEC-2026-0524), `quinn-udp` 0.5.15 to 0.5.16 (RUSTSEC-2026-0538) and `rustix` 1.1.4 to 1.1.6 (RUSTSEC-2026-0486); the QUIC stack is not compiled in
- Remove the stale `cargo vet` exemptions of the crates dropped from `Cargo.lock` (`base64` 0.20.0, `cookie` 0.16.2 and 0.18.1)

#### Observability

- Remove the non-exported root `kms` TRACE span ([#1458](https://github.com/Cosmian/kms/issues/1458))

### ♻️ Refactor

- Remove every clippy suppression from non-test Rust source and deny `allow_attributes` / `allow_attributes_without_reason` workspace-wide (tests use `#[expect(<lint>, reason = "...")]`); move the generated Kubernetes gRPC bindings to the `cosmian_kms_k8s_plugin_proto` and `cosmian_kms_csi_provider_proto` crates, box the large `Operation`, `Attribute`, `KeyValue`, batch-item and `ckms` command variants, let `from_ttlv` borrow its `TTLV` argument, generate `From<Enum> for u32` from `#[kmip_enum]`, make `Database::instantiate` take a `CacheParams` struct and `WordMasker::new` fallible, and drop the redundant field-name prefixes of the server configuration structs (TOML keys, CLI flags and environment variables are unchanged)
- Use existing safe OpenSSL APIs for CRL Number extensions, SCEP CMS construction, attribute OIDs and OCSP request parsing, digest lookup, certificate stacks and response serialization, and serialize PKCS#11 `C_GetInfo` fields without reading uninitialized structure padding
- Separate the HSM session encryption/decryption dispatch from the GCM, CBC and OAEP parameter handling, preserving IV ownership, ciphertext framing, FIPS policy and message-decryption errors
- Remove the unused KMIP 1.4 `TransparentSymmetricKey` and `Transparent{Dsa,Rsa,Dh,Ecdsa,Ecdh,Ecmqv}PrivateKey` structs (key material uses the `KeyMaterial` variants), the stale `TODO`/`FIXME` comments and the dead commented-out tests (the pending work is tracked in [#1451](https://github.com/Cosmian/kms/issues/1451) to [#1463](https://github.com/Cosmian/kms/issues/1463)), and use `HashMap::extract_if` for multi-part stream eviction
- Regroup `.mise/scripts/test/` into one subfolder per `.mise/tasks/test/` group (`obs`, `cloud`, `hsm`, `pkcs11`, `interop`, `pki`, `spire`, `ui`, `pkg`, `k8s`, `db`) plus `vectors`, with every reference updated; the Python lockfile checks and Dependabot follow the lockfiles into their new folders ([#1418](https://github.com/Cosmian/kms/issues/1418))
- Rust API: `cosmian_kmip::kmip_1_4::kmip_operations` request/response structs carry `Option` for the omitted `unique_identifier` (and similar) fields, `Validate.certificate` is `Option<Vec<Certificate>>`, `RequestMessageHeader::default()` no longer sets a 1 MiB Maximum Response Size, and `cosmian_kms_crypto::crypto::fpe` takes `num_bigint_dig::BigUint`

### 🧪 Testing

- Run the OASIS XML vector harness (`ckms` test suite, non-FIPS) on every vector of `kmip/v1.0`, `v1.3`, `v1.4`, `v2.0` and `v2.1` (the two PKCS11 vectors against a SoftHSM2 token) and the published KMIP Test Cases notes, assert that KMIP 3.0 requests are rejected, compare responses field by field with every tolerance listed in `tests/xml/deviations.rs`, and add the `negative/robustness` (raw-HTTP and malformed-TTLV) and `negative/security` (cross-tenant and wrapping-key) vector directories with the `cert_roles` and `cert_constraints` server configurations
- Cover the HSM GCM capability and IV-policy matrix, the message fallback, stored-IV decryption, authentication failures, framing boundaries and key-wrap misrouting, with `test:hsm:other` (a SoftHSM2 PKCS#11 shim for a v2 library and two v3 libraries refusing the message API, FIPS and non-FIPS), `test:hsm:nix-helpers`, the `pkcs11_gcm_iv_probe` scripts, real-token HSM keyset rotation tests (SoftHSM2, Kryoptic, Utimaco simulator, Proteccio, Crypt2Pay loader tests) and the sign-in tests of the SPIRE Mistral identity (JWT trust bundles through the SPIFFE SDK)
- Add a subprocess test and `mise run test:pkcs11:panic [--lib <path>]` that load the real shipped-profile PKCS#11 library, trigger a contained panic and check that later calls are refused
- Test the Web UI session cookie end to end (OIDC `login_flow` and `callback` round trip against a mock IdP, SPIFFE `login_svid`, live `auth_session` cookie attributes, lifetime and removal at logout), make the SPIRE test tasks use an mTLS `admin` client certificate, and test that expired KMIP tickets are refused without sleeping
- Add regression tests for revoked certificate import (`test_import_revoked_leaf_with_issuer_link_is_compromised`, `test_import_revoked_leaf_issued_by_intermediate_is_compromised`, `test_import_good_leaf_with_unpublished_root_crl_stays_active`) and replace the ignored `ckms` test with a self-contained one
- Isolate XML draft and registration vector servers by owner on the `KMS_TEST_DB` backend so unfiltered Locate requests cannot select objects of unrelated tests, run the full workspace suite in SQLite tasks and scope the other database tasks to database tests and the packages that start the shared test server, check that `ModifyAttribute` of the `ActivationDate` of an Active key is refused (AKLC-M-3-14), ignore `test_set_attribute` with a reference to [#1463](https://github.com/Cosmian/kms/issues/1463), delete `crate/server/src/tests/google_cse/cse_test.sh` (it held an OAuth client secret and refresh token in clear text; `init_kms_cse.sh` reads a local ckms config) and make `mise run test:cloud:google-cse-remote` local only, with read-only tests against `cse.cosmian.com` and `cse.test.cosmian.com` ([#1435](https://github.com/Cosmian/kms/issues/1435))
- Split the aggregated test tasks: `test:ui:standard` no longer runs the auth, OIDC and SAML E2E suites (the `--standard-only` flag is removed; use `test:ui:auth`, `test:ui:oidc`, `test:ui:saml` or `test:ui`), `test:obs:audit` no longer runs the OpenSearch, Splunk and PostgreSQL compatibility checks (use `test:obs:audit-opensearch`, `test:obs:audit-splunk`, `test:obs:audit-postgres` or `test:obs`) and `test:k8s:plugin-mtls` replaces `test:k8s:plugin --mtls`; each test task checks its prerequisites and exits 77 (`skip_test`) when it cannot run, and each group prints a PASS/SKIP/FAIL summary. **Upgrade action:** update scripts and CI jobs that call the former task names (`test:psql` is now `test:db:psql`, `test:hsm-softhsm2` is `test:hsm:softhsm2`, `test:ocsp` is `test:pki:ocsp`, `test:siem-filebeat` is `test:obs:filebeat`, `test:wasm` is `test:ui:wasm`, `test:secret_aws` is `test:cloud:secret-aws`, `test:cef` and `test:siem` are `test:obs`, `test:matrix` is `test:hsm:matrix`, `test:vectors-rekey` is `dev:vectors-rekey`)

### ⚙️ Build

- Remove the `csv`, `log`, `native-tls`, `strum_macros`, `fs4`, `etcetera`, `itertools`, `num-bigint` and `actix-rt` workspace dependencies and the unused `der`, `csv`, `pem`, `assert_cmd`, `lazy_static`, `num-format`, `rand_core` and `tiny-keccak` declarations (and the dead error variants `CkmsError::{CsvError, DerError}`, `KmsClientError::PemError`, `KmsCliError::CargoError`); replace `aes-kw`, `argon2`, `aes-gcm-siv`, `hmac`, `subtle`, `sha3`, `p256`, `pkcs1`, `const-oid` and the direct `sha2` dependency of `cosmian_kms_server` with the linked OpenSSL 3.6.5 and `der` (Argon2id and AES-GCM-SIV outputs are byte-identical); no dependency is added or upgraded
- Make `cosmian_kms_server_database` extract certificate serials with `openssl` instead of `x509-parser` (hex output unchanged), make `cosmian_kms_client` depend on neither `actix-web`, `reqwest` nor `oauth2` (the OAuth2 callback listener is a small `hyper` server with the same `/authorization` contract), and format the Kubernetes operator timestamps with `time` (`Z` suffix instead of `+00:00`). Rust API: `cosmian_pkcs11_module::traits::PublicKey::rsa_public_key` returns `openssl::rsa::Rsa<Public>`, `ec_p256_public_key` returns `openssl::ec::EcKey<Public>`, `ModuleError::Pkcs1DerError` is renamed `ModuleError::Der` and `DataObject::data_hash` is removed
- Bump the CMVP-validated OpenSSL FIPS provider from 3.1.2 to 3.5.9 (FIPS 140-3, CMVP #5586), built separately from the main OpenSSL 3.6.5 and loaded at runtime ([#1502](https://github.com/Cosmian/kms/issues/1502)); pin the OpenSSL versions and SHA-256 once in `crate/crypto/openssl_versions.json` (the cargo build, Nix, packaging and smoke-test scripts, SBOM targets and Windows FIPS script derive from it), choose the provider library extension from the target OS, write `fipsmodule.cnf` with `openssl fipsinstall -pedantic` (Security Policy #5586 approved mode), make a failing provider self-test fail the build of regenerated trees, refuse HKDF `DeriveKey` base keys under 112 bits in FIPS builds, share the OpenSSL snippets between the Nix expressions (`nix/common.nix`) and rename the SBOM targets `openssl_3_1_2` / `openssl_3_6_5` to `openssl_fips` / `openssl_main`
- Build the shipped PKCS#11 library (`libcosmian_pkcs11.so`, `.dylib`, `cosmian_pkcs11.dll`) with the new `pkcs11-provider` Cargo profile (`panic = "unwind"`, so panics can be contained; `ckms` and the server keep `panic = "abort"`), fail packaging when the Nix CLI output lacks `libcosmian_pkcs11.so`, and remove `panic = "abort"` from the `dev` profile
- Remove the legacy `.mise/scripts/nix.sh` dispatcher: `mise run build:docker` calls `nix_build docker-image-<variant>` directly (`--variant` and `--load` unchanged; the unused `--test` and `--force` options and tarball reuse are gone) and stale `nix.sh ... test <type>` hints point to the matching `mise run test:...` tasks ([#1420](https://github.com/Cosmian/kms/issues/1420))
- Bump the workspace version to 5.30.0 (the Kubernetes proto crate pins and the `cosmian_kms_server_database` version come from the root workspace, so `release.sh` only seds the root `Cargo.toml` and the docs), bump `actix-web` to 4.18.2 and `actix-files` to 0.7.4, add the `ssh-key` 0.6.7 dependency, and build the `cosmian_kms_server`, workspace non-FIPS and manual FIPS pre-commit test hooks with the `insecure` feature required by the server unit tests
- Reuse the packaged server and CLI outputs when generating SBOMs, stop generating debug information that the development profile already strips, and refresh the UI WASM, server, macOS CLI and musl CLI vendor hashes from packaging CI without changing lockfiles

### ⚙️ CI

- Run each pull-request CI job only when files related to it changed: `.github/ci-paths.toml` describes every CI unit by trigger regexes and legs, `mise run dev:ci-changes` emits the `suites-matrix` of the `test-suites` job of `test_all.yml` (one leg per unit, run through the reusable `test-group.yml`), nightly, tag and manual runs stay complete (`--all --event <schedule|tag|workflow_dispatch>`), the `cla.yml` workflow is removed (the CLA Assistant GitHub App enforces the CLA) and `mise run dev:ci-changes --self-test` checks the classifier; fail-open paths of the classifier (non-ASCII file names, `pkg/kms.toml`, `.rustfmt.toml`, the `test_data` and `.github/reusable_scripts` submodules) are fixed and the workflows are documented in `.github/workflows/README_main.md`
- Reduce CI cost: add small Nix dev-shell, `build.rs` OpenSSL and Windows vcpkg caches, keep MySQL-family FIPS legs, HSM benchmarks, the full Windows lib suite and publication dry runs in non-PR runs, pin the package upload host key, run the PKCS#11 support report and `pkcs11-check` once in the `pkcs11` group job, stop passing the Google, AWS and Azure test secrets to any job but `test-cloud`, and connect with `hyper-util`'s `HttpConnector` (IPv6/IPv4 happy eyeballs), which avoids a ~2 s wait on Windows when `localhost` resolves to `::1` first
- Reduce Docker Hub pull-rate-limit exposure: authenticate Docker Hub pulls with the `DOCKERHUB_USERNAME`/`DOCKERHUB_TOKEN` secrets (skipped when absent, for example fork PRs) and collapse the `features`/`link` and `features` matrix axes of `packages-test` and `alpine-packages-test` into in-job loops (56 to 14 and 12 to 6 legs, same combinations)
- Run the `ui`, `wasm` and `spire` test types in a `test-nix-js` job that receives no cloud or test secrets, add the `npm-dependency-audit` job (`mise run audit:npm`: npm policy check, OSV-Scanner on `ui/pnpm-lock.yaml`, `npm audit signatures`; on a pull request OSV-Scanner fails only on advisories the base branch does not already have) and install `npm@11.11.0` before it (npm 10.9.9 intermittently stopped `npm audit signatures` with `EMISSINGSIGNATUREKEY`)
- Run `mise run test:docker-scan` after `Test Docker image` in `packaging-docker.yml` (Syft and Grype on the image, `Cargo.lock` and `ui/pnpm-lock.yaml`; fails on fixable High or Critical findings; SBOMs and reports uploaded as `image-scan-*`), and add the `npm` ecosystem for `/ui` to `dependabot.yml`
- Run `mise run docs:check-ai` (AI-docs validator) in the documentation job and the `Benchmark` workflow nightly on `develop` (02:00 UTC) with a `compare` job that runs `mise run bench:compare <version> <ref> 5 --fail` against the highest released version with a published `ckms_bench` report; install Nix before the `bench:hsm` and `bench:pkcs11` steps of `benchmark.yml` and run only `bench:load` when `server_version` is set
- Isolate package signing in `sign-packages`, `sign-apk` and `sign-k8s-plugin` jobs (build jobs hold no GPG key), declare job-level permissions in every workflow, pass workflow inputs through `env:` instead of expanding them in `run:` scripts and make `cargo-deny` deny unknown registries and git sources ([#1500](https://github.com/Cosmian/kms/issues/1500))
- Take the dispatched `packaging.yml` run ID of the nightly `package-and-commit-sbom` job from the URL printed by `gh workflow run` and poll the run list for up to 3 minutes when none is printed, instead of a single query after a fixed 10 s sleep

### 📚 Documentation

- Add the [Upgrading the KMS](documentation/docs/installation/upgrading/index.md) landing page (upgrade procedure and table of release pages) and rework the [Upgrading to 5.30](documentation/docs/installation/upgrading/upgrade_to_5_30.md) page (renamed from `upgrade_5_to_5_30.md`) to list, by area, what 5.30 changes for an existing installation and what to do; it covers server configuration, identities, database, KMIP clients, FIPS and HSM, HTTP APIs, `ckms`, packages and deployment tooling
- Define the per-release upgrade page convention (`upgrade_to_<MAJOR>_<MINOR>.md`, skeleton and area order) in `.github/instructions/docs.instructions.md` and document the upgrade-page step in the `/kms-changelog` and `/kms-release-notes` skills
- Document the HSM key rotation by how-to, reference and explanation pages (keyset addressing per operation, retired generations, auto-rotation due rule and error reasons), the matrix of who generates the AES-GCM IV by KMS build, PKCS#11 library and HSM FIPS mode (`documentation/docs/hsm_support/hsm_operations.md`), the sensitive-by-default HSM keys and that sensitive keys cannot be split
- Sync the `kmip_support` pages with the KMIP conformance work (crypto operations, object operations, attribute operations, key rotation, batch semantics, ID Placeholder, protocol versions), add the `kmip_support/_login.md` and `kmip_support/tickets.md` pages, and make `update_readme_kmip.py` read the KMIP 2.x operation headings and fail when none is found
- Document `clients_crl_dir`, the CRL download safeguards and the SCEP renewal default, `google_cse_privileged_users` and the migration token rules, the Web UI session lifetime, revocation limits and `login_as` throttling, the Auth Verifier and Vault verifier client rules and the `ui_session_salt` format, and the row binding of KEK-wrapped objects with its downgrade verdict and the accepted replay risk of a revoked Crypto Officer activation by a database writer
- Add the `/rust-best-practices` skill and make `rust.instructions.md` the single owner of the zero-suppression lint policy, remove three redundant Rust skills (their coverage moves to `/rust-best-practices`, `/rust-refactor` and `/kms-caveman`), consolidate the Rust review orchestration (`/rust-review-all` runs 9 phases, `/code-quality` 8, evidence-based report schema), document the agent decision and verification flow in `.github/skills/README.md`, stop renewing Nix vendor hashes in feature, fix or dependency PRs (the nightly `nix-update-hashes.yml` does it), document the npm dependency policy in `CONTRIBUTING.md` and describe the layout of `.mise/scripts/test/` in its `README.md`
- Fix the database configuration page (remove the non-working MySQL `--mysql-user-cert-file` example, fix the migration table name, headings and admonitions, keep a single Redis section) ([#1136](https://github.com/Cosmian/kms/issues/1136)) and list every integration on the home page ([#1226](https://github.com/Cosmian/kms/issues/1226))

## Added after the first consolidation (#1532, #1554–#1563)

### feat_audit-fail-closed-checkpoints-1382-1373-1459.md

#### Features

##### Audit

- Fail-closed audit trail (`--audit-fail-closed`, requires `--audit-enable`): an `audit:intent` record is durably written before every request, and the request is refused (HTTP 503) if it cannot be; the outcome record is awaited; a broken chain aborts startup instead of being sealed; `/health` reports an `audit` dependency (`--audit-max-backlog`, default: the channel capacity) ([#1382](https://github.com/Cosmian/kms/issues/1382))
- Signed audit checkpoints (`--audit-signing-key`, `--audit-checkpoint-events`, `--audit-checkpoint-seconds`) with optional RFC 3161 timestamps (`--audit-tsa-url`) ([#1373](https://github.com/Cosmian/kms/issues/1373))
- `ckms audit verify`: `--prev-hash` verifies a rotated file, `--checkpoint-key` / `--tsa-ca` verify checkpoints and timestamp tokens (file backend only; checkpoints do not detect truncation back to an older checkpoint) ([#1459](https://github.com/Cosmian/kms/issues/1459), [#1373](https://github.com/Cosmian/kms/issues/1373))

#### Documentation

- Audit logs: fail-closed audit, checkpoints and timestamps, new `verify` options

---

Closes #1382
Closes #1459
Refs #1373

### feat_bind-stored-objects-marker-1550.md

#### Features

- Startup row binding of KEK-wrapped objects records a `kek_row_bound` parameter (the KEK UID) once a pass finishes without error, so later starts skip the full scan. A failed row leaves the marker unset and is retried at the next start; the pass runs under a cluster lock so only one replica scans ([#1550](https://github.com/Cosmian/kms/issues/1550)).

### feat_decouple-min-compatible-version-1549.md

#### Features

- Database startup gate: the database now records `min_compatible_version` (5.30.0) next to `db_version`. Startup is refused only when `min_compatible_version` is newer than the binary, so a 5.30.x patch rollback starts, keeps `db_version` at the newer writer and leaves the newer schema untouched. Databases without the parameter keep the previous `db_version` refusal, and a newer release that stopped mid-migration (`upgrading`) is always refused ([#1549](https://github.com/Cosmian/kms/issues/1549)).
- DB upgrade gate: new `compatible-rollback` phase (old release >= 5.30.0 started on the candidate-written database).

### feat_jose-public-jwk-create-response-1455.md

#### Features

- JOSE `POST /v1/crypto/keys` now returns the public JWK members (`x`, `y` for EC/OKP, `n`, `e` for RSA) of generated key pairs, matching `/.well-known/jwks.json` ([#1455](https://github.com/Cosmian/kms/issues/1455)).

### feat_pkcs11-data-object-zeroizing-1460.md

#### Security

- PKCS#11 module: `CKA_VALUE` bytes and every raw attribute buffer returned by `C_GetAttributeValue` (including private-key components) are now held in `Zeroizing` buffers and wiped on drop ([#1460](https://github.com/Cosmian/kms/issues/1460)).

### feat_split-database-configuration-page-1501.md

#### Documentation

- Split the Databases configuration page into one page per topic (SQLite, PostgreSQL, PostgreSQL high availability, multi-region PostgreSQL, CRL and ceremony across regions, MySQL/MariaDB, TLS / mTLS, maintenance, unwrapped objects cache); `configuration.md` is kept as an index so existing URLs keep working ([#1501](https://github.com/Cosmian/kms/issues/1501)).

### feat_upgrade-rollback-docs-helm-strategy-1548.md

#### Features

- Helm chart: optional `strategy` value rendered as the Deployment update strategy (default unchanged, Kubernetes `RollingUpdate`); use `strategy.type=Recreate` for upgrades that cannot run two KMS versions at once ([#1548](https://github.com/Cosmian/kms/issues/1548)).

#### Documentation

- Upgrade guides: failed 5.30 starts on PostgreSQL leave lifecycle triggers behind, restoring a backup after live traffic resurrects revoked/destroyed keys (replay the audit log, keep audit in a dedicated database), and Helm multi-replica upgrades need `Recreate` ([#1548](https://github.com/Cosmian/kms/issues/1548)).

### fix_kmip-issues-1451-1452-1453-1546.md

#### Bug Fixes

##### KMIP

- Resolve batch-relative Linked Object Identifiers (KMIP 2.1 Unique Identifier Enumeration and Integer encodings) inside a Request Message: an Enumeration designates the Unique Identifier returned by the most recent earlier item of that kind, an Integer the zero-based nth identifier returned earlier (negative counts back from the current item). They are stored as Text Strings; an identifier that designates nothing fails its item with `Invalid_Field`, and a bare (non-batched) operation carrying one is refused with `Invalid_Field` ([#1451](https://github.com/Cosmian/kms/issues/1451))
- Pick the Cryptographic Algorithm of generated elliptic-curve key pairs from their intended usage instead of always `ECDH` for NIST/SECG curves: `ECDSA` to sign, `ECDH` for key agreement, `EC` for both; in FIPS builds the usage masks follow. Keys created by `ckms ec keys create`, the Web UI and the JWKS endpoint (with an `alg`) get `EC`, `ECDSA` or `ECDH` accordingly, and SPIRE transit and SSH CA keys are `ECDSA`. A Locate filtered on `ECDH` no longer matches newly created NIST-curve keys: filter on `EC` or `ECDSA` (existing keys, and EC keys imported or registered, stay `ECDH`). A custom `kmip_policy` algorithm allowlist that lists only `ECDH` for NIST keys must also list `EC` (and `ECDSA`). The JWKS endpoint answers 400 instead of creating a mislabelled key when the curve cannot do what `alg` asks ([#1452](https://github.com/Cosmian/kms/issues/1452))
- Register accepts a PGP Key, like Import ([#1546](https://github.com/Cosmian/kms/issues/1546))
- Create Split Key without a Unique Identifier generates a symmetric key from the request Attributes (Cryptographic Algorithm required), splits it and stores only the shares, as KMIP 2.1 §6.1.12 requires; it was refused as not supported ([#1546](https://github.com/Cosmian/kms/issues/1546))
- Re-key of a Pre-Active key returns `Permission_Denied` and Query Objects lists PGP Key (both already fixed in 5.30, [#1546](https://github.com/Cosmian/kms/issues/1546)); RNG Seed Response uses the `DataLength` tag, `AmountOfSeedData` is still accepted

#### Refactor

##### KMIP

- Remove the `BigUint` conversions from `KmipBigInt`; `BigInt` is its only interchange type ([#1453](https://github.com/Cosmian/kms/issues/1453))

#### Documentation

- Correct the KMIP support matrix: PGP Key does not exist in KMIP 1.0 and 1.1 and Register supports it; document Create Split Key without a Unique Identifier

---

Closes #1451
Closes #1452
Closes #1453
Closes #1546

### fix_kubernetes-confused-deputy-hardening-1496.md

#### Bug Fixes

##### Kubernetes
- Restrict the KMS plugin `Decrypt` to the configured KEK and the older KEKs explicitly listed in `allowed_decryption_key_ids` ([#1496](https://github.com/Cosmian/kms/issues/1496)).
- Avoid echoing malformed secret UID annotations into operator logs.

#### Security

- Enforce `allowed_uids_by_namespace` in the operator admission webhook: Pod injection with a KMS UID outside the namespace allowlist is denied, and webhook errors no longer admit the Pod (COSMIAN-2026-084).

### fix_pr-1532-review-findings.md

#### Breaking Changes

##### Kubernetes operator, CSI provider and KMS plugin

- The Kubernetes operator, the Secrets Store CSI provider and the KMS v2 plugin now fail closed and refuse to serve until their configuration lists who may use the KMS credential ([#1496](https://github.com/Cosmian/kms/issues/1496)). Existing configuration files must add the new keys:
  - operator and CSI provider: `allowed_uids_by_namespace` (namespace → list of KMS UIDs). An absent or empty map refuses every `KMSSecret` / mount. The CSI driver must also run with `podInfoOnMount: true`.
  - KMS plugin: `allowed_peer_uids` (list of UIDs, normally the kube-apiserver UID). The plugin does not start with an empty list.

#### Bug Fixes

##### Kubernetes

- Operator: require an exact `KMSSecret` controller owner reference, including its UID, before updating a target `Secret`; label-only and legacy Secrets are not adopted. Kubernetes garbage-collects the managed Secret when its `KMSSecret` is deleted.
- CSI provider: take the pod namespace from the CSI driver (`csi.storage.k8s.io/pod.namespace`), refuse KMS UIDs not allowlisted for it (KMS tag lists included), and reject `objectName` values that are absolute or contain `..`.
- KMS plugin: check the kernel peer credentials of every connection on the Unix socket and drop peers whose UID is not in `allowed_peer_uids`; configure `socket_gid` for non-root apiserver UIDs and use socket mode `0660`.

#### Documentation

- Kubernetes operator page: document the allowlist and ownership rules, correct the configuration keys, and remove the Helm installation instructions (the chart has no operator values). CSI provider and KMS plugin pages document the new keys.

---

Closes #1496

### review_doc.md

#### Documentation

- Regroup the Other integrations by topic (Network appliances, SSH/OpenPGP/email, Secrets management, KMIP clients and conformance) in `nav.yml`, `SUMMARY.md`, README and the book landing page; synchronize the whole Integrations section between `nav.yml` and `SUMMARY.md`; cross-link pages that share a topic; fix the outdated "HashiCorp Vault is not supported for auto-unseal" note ([#1411](https://github.com/Cosmian/kms/issues/1411))

---

Closes #1411

## Added after the second consolidation (#1571, #1578, #1593)

Branch files merged after the second consolidation, verbatim.

### docs_ekm-sql-server-provider.md

#### Documentation

- Microsoft SQL Server EKM: aligned the integration page with the `ekm_sql_server` provider 0.2.0 (deployment script steps and flags, configuration field reference, supported algorithms, uninstall procedure, integration test prerequisites, troubleshooting) and added the Auth Verifier block to `config.toml.example`.

#### Testing

- Added `ekm_provider` server test pinning the KMIP calls the SQL Server EKM provider relies on (key names and tags, Pre-Active state, RSA-OAEP-SHA256 and AES-CBC round trips).

### feat_dell-storage-kmip-compat.md

#### Documentation

- Added integration pages for Dell Data Domain (DD Encryption) and Dell SAN storage (PowerStore, PowerMax, Unity XT). The SAN page states that Dell's KTP client only accepts qualified KMIP vendors, so Dell E-Lab qualification is required.

#### Testing

- Added the `dell_data_domain` and `dell_san_ktp` test vectors (KMIP 1.2, derived from Dell documentation, not live captures), including Application Specific Information over KMIP 1.x.
- Added `ttlv_tests::integrations::dell_san`, replaying the `dell_san_ktp` vector requests (Username and Password credentials) over the KMIP socket on port 5696.

### feat_tde-auth-verifier-login-and-client-secrets.md

#### Features

##### Clients
- `secret://` URIs work in `ckms.toml` for `ckms`, the PKCS#11 library and the CNG KSP. The backend is selected with `CKMS_SECRET_BACKEND` (`vault | aws-ssm | azure-kv | cosmian-kms`), with the same credential environment variables as the server. Values are resolved in memory and never written back to the file.
- PKCS#11: the `C_Login` PIN accepts `<user>:<password>` when `[http_config.cosmian_conf]` is set; the library logs in to the Auth Verifier and uses the JWT it issues (Oracle TDE `IDENTIFIED BY "user:password"`). A PIN without `:` is still a JWT.

##### Server
- The `secret://` resolver moves to the new crate `cosmian_kms_secret_backends`, shared with the clients. Server flags and environment variables are unchanged.

#### Testing

- Server: Locate by KMIP `Name` for an RSA key pair and an AES key created as the EKM SQL Server provider does.
- `ckms`: unit tests of secret resolution, end-to-end tests with the `cosmian-kms` backend (`ckms` and `ckms pkcs11 verify`), provider tests of the PIN modes, and an Auth Verifier login test run by `mise run test:ui:auth`.

#### Documentation

- Secret backends: client configuration section. Oracle TDE: Auth Verifier login/password. MS SQL Server EKM: credential modes and key names (provider 0.2.0).

### fix_5.30-upgrade-blockers.md

#### Bug Fixes

##### Upgrade from 5.29.x
- Keep the order of the `jwt_auth_provider` entries (command-line flags or TOML list). It was random at every start, so with two or more providers a user's identity flipped between `email` and `email#<issuer>` across restarts and cluster nodes. The first provider keeps the bare `email`.
- Refuse a configuration rejected by the 5.30 startup checks (no authentication on a non-loopback bind, non-random `ui_session_salt`, `http://` verifier URLs, authentication bypass options) before the database is opened. A refused start no longer migrates the database, so the previous release still opens it.
- Make a software RSA `key_encryption_key` work when `key_encryption_key_wrapping_algorithm` is unset: it wraps with `CKM_RSA_AES_KEY_WRAP` (as with `rsa-oaep`). Before, every wrap failed with `BlockCipherMode is only used for a SymmetricKey object`, so `rsa-oaep` had to be set; databases of 5.29.0 and earlier therefore already carry the configured algorithm.
- Run the 5.30 `StoredStateSync` migration step in batches of 1000 rows, each batch committed on its own: memory stays bounded and an interrupted run resumes instead of starting over.

##### Packaging
- Print a warning with the last 20 log lines at the end of a Debian or RPM upgrade when `cosmian_kms.service` is not running afterwards (for example a kept `kms.toml` that 5.30 refuses). The package stays installed.
- Helm: default to `strategy.type=Recreate` so that two KMS versions never run on one database during an upgrade, and raise the `startupProbe` budget to 60 minutes so that a long database migration is not killed. **Upgrade action:** with `--reuse-values`, add `--set strategy.type=Recreate` (see [Upgrading to 5.30](documentation/docs/installation/upgrading/upgrade_to_5_30.md)).

#### Documentation

- Upgrade guide to 5.30: effect of `crypto_officer_users` on object creation, the `kek_row_bound` recovery, strict configuration parsing (`[auth]` table of old packaged `kms.toml`), the refusal before the database is opened, the package warning.
- Remove the 58-character UID limit of an RSA key encryption key from the 5.30.0 release notes: it does not apply.

### fix_azure-ekm-rekey-lineage.md

#### Bug Fixes

##### Azure EKM
- Keep the key id registered in Azure Managed HSM usable after `Re-Key` / `Re-Key Key Pair`. `/metadata` and `/wrapkey` now use the newest generation of the key (found by following the Replacement Object links) and `/unwrapkey` opens data wrapped by any generation, newest first. Previously both returned `KeyDisabled` once the registered key was Deactivated. The Azure identity's grant on the registered key covers its rotation lineage, only through the `/azureekm` routes; a successor owned by another user ends the lineage. After an RSA rotation `/metadata` returns the new public key.

### test_idemia-aes-gcm-kek-matrix.md

#### Bug Fixes

##### Windows installer and service

- **Hardening:** the server installer now installs in `C:\Program Files\Cosmian KMS Server` instead of `%LOCALAPPDATA%\Cosmian KMS Server`. The `CosmianKMS` service runs as `LocalSystem`; from the user-writable directory, any process of the installing user could replace `cosmian_kms.exe` or `kms.toml` and obtain SYSTEM at the next service start. `data`, `logs` and `kms.toml` are now accessible to `SYSTEM` and Administrators only.
- The service used a data path relative to its working directory and created its SQLite database in `C:\Windows\System32\cosmian-kms\sqlite-data`, orphaned by the uninstaller. The installer now sets `root_data_path` and `rolling_log_dir` to `<install dir>\data` and `<install dir>\logs`. **Upgrade action:** nothing to do, the installer copies an existing `C:\Windows\System32\cosmian-kms\sqlite-data` database to `<install dir>\data\sqlite-data` (the original is left in place and can be deleted once the upgraded server is verified) and moves the files of a previous `%LOCALAPPDATA%` install.
- The uninstaller no longer deletes `<install dir>\data` (the key database).
- A fresh install binds `127.0.0.1:9998` instead of `0.0.0.0:9998`, so the service starts without an authentication method. **Upgrade action:** to accept remote clients, set `hostname` in the `[http]` section of `kms.toml`, configure authentication and open the firewall port.
- The service now handles the host `Shutdown` control, stops gracefully, and reports a non-zero exit code when the server fails, so the recovery actions of the service apply (`sc failureflag`).
- `cosmian_kms.exe` run from a console finds the `kms.toml` that sits next to it, as the service does.
- The CLI installer reports when the CNG KSP could not be registered (it runs without elevation) with the elevated command to run, no longer offers to launch `ckms` on the finish page, unregisters the KSP before deleting `ckms.exe`, and the server and CLI uninstallers remove their `PATH` entry without turning `%VAR%` entries of `PATH` into fixed values.

##### HSM

- Windows, FIPS build: an OpenSSL-based PKCS#11 library built with mingw (SoftHSM2, the backend of the Idemia SPHERE simulator) no longer fails to log in (`Failed logging in. Return code: 160`, `CKR_PIN_INCORRECT`) on the first HSM operation. The KMS now hides its `OPENSSL_CONF` from the library's `msvcrt.dll` environment before loading it, so the library does not load the KMS's OpenSSL FIPS provider a second time.

#### Documentation

- Windows: service management, silent install, upgrade, firewall and uninstall behaviour of the server installer; corrected installation directories (`Cosmian KMS Server`, `Cosmian KMS CLI`), default configuration path and CLI examples.

#### CI

- The Windows package smoke test also runs for the non-FIPS server installer and checks the install location, ACLs, data directory and service recovery settings.

#### Testing

- Idemia SPHERE simulator: `test_hsm_idemia.ps1 -SimulatorLevel <FIPS|NON_FIPS>` runs a KMS build against either simulator security level (all four FIPS / non-FIPS combinations). All four combinations run the same steps (key-level tests, vectors, startup, shared-server suites, `cosmian_kms.exe` start with KMIP smoke) with an HSM-held AES-GCM key-encryption key; FIPS builds reach the simulator through the IV-generating shim. The `windows-hsm-idemia` CI leg also runs the combination with the other simulator level.
