# Security Findings — Eviden KMS

## Summary

This is an incomplete incremental static review. Of 51 baseline findings, 46 conditions remain at least partly present, two candidate resolutions require manual verification, two remain hypotheses and one is unreviewed. Three newly identified conditions are unscored and unreproduced. Historical titles, ratings and CVSS vectors are inherited and may not reflect narrowed current evidence; current qualifications in [DELTA.md](DELTA.md) take precedence.

## Finding Cards

### F-054 — Unscored: KV writes and deletes do not consult OPA object authorization

| Field | Value |
| --- | --- |
| STRIDE / CWE / OWASP | T, D, E / CWE-863 / A01:2025 |
| CVSS 4.0 | Not determined; scoring and exploit reproduction pending |
| Evidence | `crate/server/src/routes/kv/metadata.rs:422-433`; `crate/server/src/core/kms/permissions.rs:334-374`; `crate/server/src/routes/kv/mod.rs:215-229,265-360` |

**Description and evidence**: KV reads consult the OPA-aware permission helper, whereas writes and deletes check native ownership, active crypto-officer status or exact grants. First writes go from an operation-role check to direct database creation without a separate OPA create decision. The KV route did not exist at baseline.

**Attack scenario**: An authenticated caller with the necessary native permissions and role gate writes or deletes a KV path despite a denying OPA policy. Non-owner writes additionally require the correct `expected_owner`. First-write creation depends on the role gate and request constraints. No live exploit was run.

**Proposed fix**: Apply OPA decisions consistently to KV create, update and delete operations in configured OPA modes; add denial and outage tests for owners, non-owners, crypto officers and native grants.

### F-053 — Unscored: OPA decisions bypassed by native crypto authorization

| Field | Value |
| --- | --- |
| STRIDE / CWE / OWASP | I, E / CWE-863 / A01:2025 |
| CVSS 4.0 | Not determined; scoring and exploit reproduction pending |
| Evidence | `crate/server/src/core/operations/decrypt.rs:312-322`; `crate/server/src/core/operations/key_ops/crypto_op.rs:427-440,794-833,1115-1143`; `documentation/docs/configuration/authorization/mode2.md:21` |

**Description and evidence**: Decrypt's local key selection uses native ownership or operation/Get grants rather than an OPA decision. This applies even when the configured OPA mode is exclusive or enforcing; the authorization guide acknowledges native-only paths. The original baseline has the same selection pattern.

**Attack scenario**: A user with a native grant can decrypt an eligible unwrapped key's ciphertext even after OPA denies that user; the separate operation-level role gate must also permit the request. This is a static trace, not a live reproduction.

**Proposed fix**: Route every protected operation through a consistent OPA decision in configured OPA modes, with explicitly documented exceptions and regression tests for existing grants, policy denials, and OPA outages.

### F-052 — Unscored: Cross-instance HSM administrator authorization

| Field | Value |
| --- | --- |
| STRIDE / CWE / OWASP | I, E / CWE-863 / A01:2025 |
| CVSS 4.0 | Not determined; scoring and exploit reproduction pending |
| Evidence | `crate/server/src/core/retrieve_object_utils.rs:456-465`; `crate/server/src/core/operations/locate.rs:84-107`; `crate/interfaces/src/hsm/hsm_store.rs:604-625` |

**Description and evidence**: A user listed as administrator for any configured HSM satisfies the administrator check in `user_has_permission` without comparing the target UID's HSM prefix. Locate likewise disables grant-based HSM filtering for an administrator of any instance. The HSM store's ordinary find path does not independently require administrator status. This is newly identified in this assessment, not proven introduced since the baseline.

**Attack scenario**: With two HSMs and different administrator lists, an administrator of one may locate or access metadata on the other's keys when the request passes outer authorization. Get or Export may expose key material only where the other key's sensitivity and extractability permit it. No hardware exploit was run.

**Proposed fix**: Bind administrator checks and Locate filtering to the instance selected by the key's prefix; test two independently administered HSMs and both OPA and non-OPA paths.

### F-001 — Critical: Auth Verifier session authorization

| Field | Value |
| --- | --- |
| STRIDE / CWE / OWASP | E / CWE-862 / A01:2025 |
| CVSS 4.0 | 9.3 — `CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:L/SC:H/SI:H/SA:N` |
| Evidence | `authentication/server/src/server/auth_verifier.rs:539-552`; `authentication/server/src/server/endpoints/sessions_endpoints.rs:17-144` |

**Description and evidence**: A validated session cookie reaches endpoints that use caller-provided session or realm identifiers without checking ownership. Returned `SessionData` includes `cookie_string`. Static trace; no exploit was run.

**Attack scenario**: A session holder with a target identifier reads, changes, or deletes another session; impact depends on the endpoint and session state.

**Proposed fix**: Separate self-service from administrative operations, enforce target ownership and realm constraints, and avoid returning session credentials.

### F-003 — Critical: Unauthenticated default identity

| Field | Value |
| --- | --- |
| STRIDE / CWE / OWASP | E / CWE-1188 / A02:2025 (baseline mapping; review) |
| CVSS 4.0 | 9.2 — `CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N` |
| Evidence | `crate/server/src/middlewares/ensure_auth.rs:49-64`; `crate/server/src/config/command_line/http_config.rs:13` |

**Description and evidence**: Where no authentication is configured, the middleware inserts the default identity; non-Windows defaults bind all interfaces. Startup warns about no authentication.

**Attack scenario**: A caller that can reach such an instance performs operations as its default user.

**Proposed fix**: Require explicit unsafe-mode opt-in or safe network and authentication defaults; configure TLS and network isolation.

### F-002 — High: Privileged Google CSE unwrap

| Field | Value |
| --- | --- |
| STRIDE / CWE / OWASP | I / CWE-863 / A01:2025 |
| CVSS 4.0 | 8.2 — `CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N` |
| Evidence | `crate/server/src/routes/google_cse/operations.rs:777-810`; `crate/server/src/routes/google_cse/jwt.rs:312-328` |

**Description and evidence**: The path accepts an authentication token and uses the default user to unwrap; it does not process a separate authorization token. Actual token issuance and deployment configuration were not tested.

**Attack scenario**: An eligible caller with an accepted token and target wrapped key obtains a DEK without the expected privileged authorization.

**Proposed fix**: Require explicit privileged authorization, bind the operation and resource to the token, and add negative tests for ordinary identities.

### F-014 — High: Email used as JWT identity

| Field | Value |
| --- | --- |
| STRIDE / CWE / OWASP | S, E / CWE-290 / A07:2025 |
| CVSS 4.0 | 7.6 — `CVSS:4.0/AV:N/AC:L/AT:P/PR:L/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N` |
| Evidence | `crate/server/src/middlewares/jwt/jwt_token_auth.rs:112-135` |

**Description and evidence**: A validated token's nonblank email is mapped to the user identity without checking `email_verified` at that mapping.

**Attack scenario**: A permissive issuer allows an attacker to claim another user's email.

**Proposed fix**: Bind identity to a trusted issuer and immutable subject, or enforce verified email and namespace isolation.

### F-008 — High: Split-key attribute bypass

| Field | Value |
| --- | --- |
| STRIDE / CWE / OWASP | I / CWE-424 / A01:2025 |
| CVSS 4.0 | 7.1 — `CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N` |
| Evidence | `crate/server/src/core/operations/create_split_key.rs:70-76,133`; `crate/server/src/core/operations/join_split_key.rs:317-393,605-650` |

**Description and evidence**: The split handler reads the source after a Get authorization, while the reconstructed object's attributes are freshly built. Share objects are marked sensitive, so the path requires successful server-side reconstruction rather than a plain share Get.

**Attack scenario**: A caller with all required permissions reconstructs a protected key into an object that does not retain the original protection flags.

**Proposed fix**: Enforce source extraction restrictions and preserve restrictive attributes through split and join; test Get-only and non-extractable cases.

### F-010 — High: Split-key allocation amplification

| Field | Value |
| --- | --- |
| STRIDE / CWE / OWASP | D / CWE-770 / A06:2025 (baseline mapping; review) |
| CVSS 4.0 | 7.1 — `CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N` |
| Evidence | `crate/server/src/core/operations/create_split_key.rs:112-133,209-219`; `crate/crypto/src/crypto/split_key/mod.rs:32-65` |

**Description and evidence**: The handler limits requested parts to 255 but the split function allocates a source-sized buffer per part. The maximum source size and resulting practical impact remain unverified.

**Attack scenario**: An authorized user repeatedly splits sufficiently large objects, increasing memory and CPU pressure.

**Proposed fix**: Enforce an aggregate share-byte budget before allocation and add boundary tests.

### F-025 — Medium: CRL resource exhaustion

| Field | Value |
| --- | --- |
| STRIDE / CWE / OWASP | D / CWE-770 / A06:2025 |
| CVSS 4.0 | 6.0 — `CVSS:4.0/AV:N/AC:L/AT:P/PR:L/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N` |
| Evidence | `crate/server/src/core/operations/validate.rs:595,702-707,769-795` |

**Description and evidence**: A missing response length is treated as zero and `response.bytes()` buffers the response before the 10 MiB check. Cached entries are pruned by age, not by a total byte or entry limit. The request has a 30-second timeout.

**Attack scenario**: A caller able to induce CRL fetches from an attacker-controlled reachable server may cause memory pressure with a large unknown-length response or many distinct CRL URLs. Caller reachability and practical impact were not reverified.

**Proposed fix**: Enforce a byte budget while streaming and bound the cache by total size and entry count.

### F-036 — Low: Auth Verifier JWKS rotation

| Field | Value |
| --- | --- |
| STRIDE / CWE / OWASP | D, S / CWE-324 / A04:2025 (baseline mapping; review) |
| CVSS 4.0 | 2.3 — `CVSS:4.0/AV:N/AC:H/AT:P/PR:L/UI:N/VC:N/VI:N/VA:L/SC:N/SI:N/SA:N` |
| Evidence | `crate/server/src/middlewares/auth_verifier/token.rs:201-280` |

**Description and evidence**: This verifier refreshes its key set only if empty, not when validation against cached keys fails.

**Attack scenario**: A signing-key rotation leaves valid new tokens rejected until the cache is otherwise refreshed or restarted.

**Proposed fix**: Refresh periodically and retry on a key miss with a bounded cooldown.

### F-049 — Informational: OPA context scope

| Field | Value |
| --- | --- |
| STRIDE / CWE / OWASP | E / CWE-863 / A01:2025 |
| CVSS 4.0 | Not scored |
| Evidence | `crate/server/src/core/opa/context.rs:25-36`; `crate/server/src/routes/access.rs:164-181` |

**Description and evidence**: Missing task-local context yields empty roles and domain. KMIP and one access route set it, but a route-wide review has not established equivalent behavior elsewhere.

**Attack scenario**: A deployment expects role-based access on a path that does not provide the context; the actual outcome depends on that path and policy.

**Proposed fix**: Trace all OPA-guarded route entry points and explicitly propagate or reject absent context.

## Advisory Matches Requiring Applicability Review

The `Cargo.lock` scan found `RUSTSEC-2026-0620` for `curve25519-dalek` 4.1.3 and `RUSTSEC-2026-0600` for `kube-client` 4.2.0. The first requires an affected AVX-512 backend; the second requires the affected OpenSSL TLS connector and cluster CA configuration. Neither is counted as a confirmed application vulnerability. The lockfile also contains yanked `pin-project-lite` 0.2.17. See [DELTA.md](DELTA.md).

## Additional Baseline Rechecks

The following entries summarize current static evidence; historical scores, attack scenarios and remediation are preserved in [the baseline findings](../threat-model-20261114-173721/3-findings.md). Current caveats supersede historical claims. No current exploit was reproduced.

### F-004 — still-present: Auth Verifier ships a default super-admin (admin / change_me) that the KMS accepts on its bearer path

Bootstrap administrator remains in `authentication/server/src/database/trait.rs:72-92,110-119`; bearer identity mapping is at `crate/server/src/middlewares/auth_verifier/token.rs:114-120,160-163`. Cookie realm checks are a partial mitigation; the checked-out submodule differs from the parent gitlink.

### F-005 — still-present: AWS XKS SigV4 middleware buffers the whole body before authentication, with no size cap

XKS request body is folded before the verification semaphore (`crate/server/src/routes/aws_xks/sigv4_middleware.rs:159-167,189-190`); a reachable enabled XKS endpoint is required.

### F-006 — still-present: Unauthenticated OCSP responder amplifies CPU and database work (opt-in feature)

The opt-in responder loops over requests up to its cap of 128 (`crate/server/src/routes/ocsp/handler.rs:341`); certificate lookups are in `crate/server/src/core/certificate/find.rs:83-100`. Actual resource impact was not measured.

### F-007 — hypothesis: MySQL ssl-ca adds to the system trust store instead of pinning the CA

MySQL root configuration remains at `crate/server_database/src/stores/sql/mysql.rs:255-261`; whether the configured CA supplements built-in roots requires confirmation of driver behavior. The original trust-store claim is not verified.

### F-009 — still-present: Unbounded work in DeriveKey, RSA key generation and FPE pins a worker thread

Derive length is checked after derivation; PBKDF2 has a 10-million iteration cap, RSA permits up to 16,384 bits, and FF1 is non-FIPS. CPU impact is unmeasured; review `crate/server/src/core/operations/derive_key.rs` and associated algorithm limits.

### F-011 — still-present: HSM keys are created extractable and non-sensitive, contradicting the documentation

HSM templates can make non-sensitive AES, RSA and EC keys extractable (`crate/interfaces/src/hsm/hsm_store.rs:338`); actual HSM behavior and configuration were not tested.

### F-012 — resolved-verify-manually: Long-lived PAT and crates.io token exposed to workflows that run third-party code

The inspected workflows separate compile verification from credential-bearing publish (`.github/workflows/cargo-publish.yml:17-81`); generated-doc workflows and `.mise/tasks/docs/mdbook-build` separate the documented paths. The original exposure appears resolved in code, but external environment protections and actual token scopes require manual verification.

### F-013 — still-present: Dangerous opt-out switches (CSE token validation, Azure EKM client authentication) are not gated behind insecure

Google CSE token validation and Azure EKM client-authentication opt-outs remain operator-configurable in their respective configuration paths. Deployment choices and compensating controls were not checked.

### F-015 — still-present: No CRL or OCSP revocation checking on mTLS client certificates

The mTLS setup in `crate/server/src/tls_config.rs` verifies peers and CAs; no CRL or OCSP revocation check was found in the inspected setup. External termination may provide additional controls.

### F-016 — resolved-verify-manually: Self-hosted runner host SSH key mounted into a mutable root container (8 jobs)

The old host `id_rsa` mount and mutable container references were absent from the checked workflows; package upload uses a dedicated environment key (`.github/workflows/packaging.yml:34-65`). Manual verification of runner and environment protections is still required.

### F-017 — still-present: Windows CNG key storage provider makes every key plaintext-exportable

CNG export behavior remains at `crate/clients/cng/src/provider.rs:354-357,1058-1061`; KMS authorization and exportability restrictions still constrain retrieval.

### F-018 — still-present: Secrets printed in info-level startup logs

`crate/server/src/start_kms_server.rs:591` logs server parameters, and proxy debug fields include password and custom auth header (`crate/server/src/config/params/proxy_params.rs:54-60`); the OPA URL debug value is now redacted. Actual logging exposure depends on configured values and sinks.

### F-019 — still-present: Backend errors collapse to empty results; fail-open CRL generation

Per-store lookup failures can become empty results (`crate/server_database/src/core/database_objects.rs:627-650,681-694`); CRL find-all uses this path (`crate/server/src/core/operations/generate_crl.rs:508`). Fault-injection impact has not been tested.

### F-020 — still-present: Auth Verifier login rate limiter is keyed on the connection IP

The Auth Verifier rate limiter keys by connection IP (`authentication/server/src/middleware/login_rate_limit.rs:112-119`), so clients behind a shared proxy can share a bucket; deployment behavior is untested.

### F-021 — still-present: Kubernetes operator is a confused deputy for KMSSecret tenants

The Kubernetes operator uses a shared KMS identity; confused-deputy impact depends on Kubernetes RBAC, object access and KMS grants. No live deployment was examined.

### F-022 — hypothesis: default_username collision: an identity equal to the admin name inherits its privileges (hypothesis)

An identity colliding with `default_username` remains a conditional mapping hypothesis; whether attacker-controlled identities can obtain the privileges required for exploitation is not established.

### F-023 — still-present: CSI provider is a confused deputy: any pod can request any readable KMS object

The Kubernetes CSI provider uses a shared KMS identity; cross-tenant access depends on actual pod, provider and KMS permissions. No live deployment was examined.

### F-024 — still-present: UI session cookie is stateless and irrevocable; TTL not enforced server-side

The sealed UI cookie now includes a server-checked expiry (`crate/server/src/middlewares/ui_session.rs:40-50,73-98,145-171`; `session_auth.rs:90-140`), fixing the original past-TTL claim. No per-session revocation or account-status recheck was found in the inspected path.

### F-026 — still-present: MS DKE scope uses permissive CORS with credentials

`crate/server/src/start_kms_server.rs:1529-1558` uses permissive CORS for MS DKE. Unauthenticated fallback requires an unconfigured auth deployment; actual browser and private-network preflight behavior was not tested.

### F-027 — still-present: Database rows and ceremony records are unauthenticated (no AAD binding)

Ceremony sealing binds to role but not row identity (`crate/server_database/src/ceremony_keys.rs:101-145`), and successfully unsealed payloads are accepted (`database_permissions.rs:240-241`). Requires a database writer; runtime key-substitution impact is unverified.

### F-028 — still-present: ckms.toml, exported keys and decrypt outputs are written with the default umask

Config, key-export and decrypt-output writers use default file modes (`crate/clients/ckms/src/config.rs:57-67`; `crate/clients/client/src/file_utils.rs:67-74`; `crate/clients/clap/src/actions/shared/export_key.rs:163-195`). Exposure needs a permissive umask and shared traversable host.

### F-029 — still-present: Raw internal error text returned in 5xx bodies (regression of COSMIAN-2026-013)

5xx bodies include internal error text (`crate/server/src/routes/mod.rs:99-116`). Plain text and nosniff are not secrecy controls; a reachable failing request is required and none was run.

### F-030 — still-present: Audit logging is opt-in and covers only two production call sites

Audit remains opt-in (`crate/server/src/config/command_line/audit_config.rs:118-129`); HTTP coverage has expanded, but provider scopes such as MS DKE and mTLS socket transport are outside the inspected middleware coverage (`crate/server/src/start_kms_server.rs:1524-1558,1923,1953,2219-2224`).

### F-031 — still-present: UsageLimits bypass through batch Undo and non-atomic read-modify-write

Undo restores complete snapshots (`crate/server/src/core/operations/batch_undo.rs:329-370`), potentially restoring usage counters. The separate concurrent reservation race is mitigated by version-conditional atomic updates and retries (`crate/server/src/core/operations/key_ops/crypto_op.rs:835-889`).

### F-032 — still-present: CRL distribution-point SSRF guard checks IP literals only

The CRL URL guard rejects literal private addresses and known internal names but accepts domain names (`crate/server/src/core/certificate/mod.rs:95-115`); the redirect-disabled fetch does not pin DNS (`crate/server/src/core/operations/validate.rs:685-707`). An outbound/status oracle is possible; no probe was run.

### F-033 — still-present: Session-key KDF uses the public URL as the password (offline test via an anonymous cookie)

The configured-salt session key derives from the public URL (`crate/server/src/start_kms_server.rs:748-776`); an unset salt uses a random key (`:1311-1331`) and salt length is checked. Guessable configured salt and cookie forgery were not demonstrated.

### F-034 — still-present: Vault-token and login clients have no timeout or redirect policy and accept http://

Vault URL parsing does not require HTTPS (`crate/server/src/config/params/server_params.rs:1031-1039`) and its shared client has no explicit timeout/redirect policy (`crate/server/src/start_kms_server.rs:1341-1364`); Auth Verifier login also lacks these (`crate/server/src/routes/ui_auth.rs:454-476`). OIDC exchange disables redirects and logout has a timeout. Endpoints are operator configured.

### F-035 — still-present: The Marvin (RUSTSEC-2023-0071) ignore justification is false for the CSE migration JWT

CSE migration signs RS256 with a retrieved private RSA key after validating a Migrator token (`crate/server/src/routes/google_cse/operations.rs:994-1001,1057-1116`). The advisory-ignore rationale conflicts with this path; remote timing exploitability was not demonstrated.

### F-037 — still-present: DeriveKey creates objects outside the Create permission gate

DeriveKey is separately granted (`crate/access/src/access.rs:143-169`); derivation checks base-object access and stores a new object for the caller (`crate/server/src/core/operations/derive_key.rs:198-205,696-706`). Whether this conflicts with intended Create policy needs a policy decision.

### F-038 — still-present: kmip.policy_id is not enforced at JOSE and SPIRE transit entry points

Algorithm policy is applied at KMIP dispatch (`crate/server/src/core/operations/dispatch.rs:215-220`), whereas JOSE and SPIRE invoke key creation directly (`crate/server/src/routes/jose/keys.rs:320-370`; `crate/server/src/routes/spire/transit.rs:438-448,575-613`). Impact depends on intended cross-API policy scope.

### F-039 — still-present: Existence and state oracle on wrap and unwrap key lookup

Unwrap distinguishes lookup, state, usage and permission errors (`crate/server/src/core/wrapping/unwrap.rs:200-204,245-279`); Import requires Create (`crate/server/src/core/operations/import.rs:88-90,232-234`). This is a conditional authenticated oracle, not a demonstrated exploit.

### F-040 — still-present: KMIP socket in-flight memory budget can be starved by a few slow mTLS clients

The mTLS socket reserves its global 256 MiB budget from declared lengths before reading (`crate/server/src/socket_server.rs:35-42,528-570,615-623`), so slow valid clients may hold it until deadline. The permit is dropped before response writing; the original response-write starvation claim was not reproduced.

### F-041 — still-present: Import marks an Active certificate Compromised on any CRL fetch error

Import with omitted State maps a `KmsError::Certificate` CRL failure to Compromised (`crate/server/src/core/operations/import.rs:115-152`); other transient errors proceed Active. Create permission is required and broader victim impact was not established.

### F-042 — still-present: Unbounded validity_days aborts the whole server and lets a CRL carry a far-future nextUpdate

Unchecked CRL validity arithmetic persists (`crate/server/src/core/operations/generate_crl.rs:385-387,423`) for an `Option<u32>` input. The baseline debug/SQLite abort at 2,950,000 days was historical and was not reproduced on this worktree.

### F-043 — still-present: PKCS#11 module advertises keys as non-extractable but serves CKA_VALUE

The PKCS#11 module advertises non-extractable/sensitive attributes but returns `CKA_VALUE` (`crate/clients/pkcs11/module/src/core/object.rs:201-215,251-303`; `pkcs11.rs:1067-1070`). KMS export/get controls remain a separate boundary; bypass was not demonstrated.

### F-044 — still-present: Kubernetes KMS v2 plugin decrypts under a caller-supplied key_id

The Kubernetes KMS v2 plugin uses the request's `key_id` for Decrypt (`crate/clients/k8s/plugin/src/service.rs:133-149`); its socket is mode 0660 (`main.rs:96-102`) and KMS authorization still applies. Unauthorized use was not demonstrated; key selection also supports rotation.

### F-045 — still-present: ckms login and logout persist one-off overrides into ckms.toml

Changed CLI configuration is saved (`crate/clients/ckms/src/commands.rs:207-212`), so login/logout overrides can persist. The user must invoke an override; broader security impact is unverified.

### F-046 — still-present: BFF OIDC callback does not require the iss and aud claims to be present in the ID token

BFF OIDC callback configures audience and production issuer validation but does not require those claims to exist (`crate/server/src/routes/ui_auth.rs:284-300`); a validly signed token in the relevant flow is required and impact is untested.

### F-047 — still-present: A database file and 20 test certificate and key files are tracked in the Auth Verifier submodule

The checked-out Auth Verifier submodule still tracks the database and test certificate/key paths; contents were not read. Checkout `012d661...` differs from the parent gitlink, so the expected revision was not assessed.

### F-048 — unreviewed: Advisories for quinn-proto, quinn-udp and rustix in Cargo.lock, none reachable, none in the VEX

The current lockfile has `quinn-proto` 0.11.19, `quinn-udp` 0.5.16 and `rustix` 1.1.6. The cached RustSec scan reported no matches for these three crates, unlike the baseline scan. Feature reachability, VEX and the baseline process concern remain unverified.

### F-050 — still-present: EST first-enrolment and SCEP trust model is coarse (documented design)

EST defaults to client certificates (`crate/server/src/config/command_line/est_config.rs:50-59`); optional Basic bootstrap and SCEP challenge are shared credentials with template-bounded enrollment. Credential compromise, enabled endpoints and deployment impact are unverified.

### F-051 — still-present: Unbounded RotateInterval or RotateOffset crash-loops the server once auto-rotation is enabled

Unchecked rotation arithmetic persists (`crate/server_database/src/stores/sql/locate_query.rs:710-730`; `crate/server/src/core/operations/auto_rotate.rs:347-363`); scheduling is opt-in. Baseline debug/SQLite reproduction is historical, not a current-worktree reproduction.
