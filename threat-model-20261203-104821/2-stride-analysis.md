# STRIDE-A Analysis — Eviden KMS

## Analysis Matrix

Statuses describe rechecked code conditions, not independently reproduced exploits. CVSS 4.0 estimates are inherited from the baseline and have not been rescored. Additional current baseline rechecks are indexed below and in [DELTA.md](DELTA.md); historical descriptions are in [the prior analysis](../threat-model-20261114-173721/2-stride-analysis.md). F-048 remains unreviewed.

| ID | Component / Data Flow | Threat Type | Threat Description | Evidence | CVSS 4.0 | CWE | Status |
| --- | --- | --- | --- | --- | --- | --- | --- |
| F-001 | Auth Verifier sessions | Elevation of privilege | Cross-session reads and mutations lack owner checks. | `authentication/server/src/server/auth_verifier.rs:539-552`; `authentication/server/src/server/endpoints/sessions_endpoints.rs:17-144` | 9.3 | CWE-862 | Still present; static |
| F-002 | Google CSE privileged unwrap | Information disclosure | Authenticated request is decrypted as the default user without a separate authorization token. | `crate/server/src/routes/google_cse/operations.rs:777-810`; `crate/server/src/routes/google_cse/jwt.rs:312-328` | 8.2 | CWE-863 | Code path present; preconditions unverified |
| F-003 | Authentication fallback | Elevation of privilege | No configured auth injects the default identity. | `crate/server/src/middlewares/ensure_auth.rs:41-64`; `crate/server/src/config/command_line/http_config.rs:13` | 9.2 | CWE-1188 | Still present; configuration-dependent |
| F-008 | Split-key operations | Information disclosure | Reconstruction can create a key without the source security attributes. | `crate/server/src/core/operations/create_split_key.rs:70-76,133`; `crate/server/src/core/operations/join_split_key.rs:317-393,605-650` | 7.1 | CWE-424 | Still present; static |
| F-010 | Split-key operations | Denial of service | Full-size shares multiply memory by the requested part count. | `crate/server/src/core/operations/create_split_key.rs:112-133,209-219`; `crate/crypto/src/crypto/split_key/mod.rs:32-65` | 7.1 | CWE-770 | Amplification present; practical bounds unverified |
| F-014 | JWT identity | Spoofing | A nonempty email claim becomes the user identity without an `email_verified` check here. | `crate/server/src/middlewares/jwt/jwt_token_auth.rs:112-135` | 7.6 | CWE-290 | Code condition present; issuer behavior unverified |
| F-025 | CRL retrieval | Denial of service | An unknown-length response is buffered before the limit check; cache eviction is age-based. | `crate/server/src/core/operations/validate.rs:769-795` | 6.0 | CWE-770 | Code conditions present; reachability unverified |
| F-036 | Auth Verifier JWKS | Denial of service / spoofing | The verifier refreshes on an empty cache, not on a cached-key miss. | `crate/server/src/middlewares/auth_verifier/token.rs:201-280` | 2.3 | CWE-324 | Still present; static |
| F-049 | OPA request context | Elevation of privilege / abuse | Some non-KMIP routes do not establish the OPA context. | `crate/server/src/core/opa/context.rs:25-36`; `crate/server/src/routes/access.rs:164-181` | N/A | CWE-863 | Partly present; route-by-route effect unverified |
| F-052 | Multi-HSM instance authorization | Information disclosure / elevation of privilege | Administrator membership in any instance satisfies checks that do not compare the target instance prefix. | `crate/server/src/core/retrieve_object_utils.rs:456-465`; `crate/server/src/core/operations/locate.rs:84-107` | Not scored | CWE-863 | Newly identified static condition; not reproduced |
| F-053 | OPA and cryptographic operations | Information disclosure / elevation of privilege | Native ownership or grants authorize crypto operations without an OPA decision, including in exclusive mode. | `crate/server/src/core/operations/decrypt.rs:312-322`; `crate/server/src/core/operations/key_ops/crypto_op.rs:427-440,794-833` | Not scored | CWE-863 | Newly identified static condition; not reproduced |

### Additional baseline status matrix

| ID | Current status | Current evidence and qualification |
| --- | --- | --- |
| F-004 | still-present | Bootstrap administrator remains in `authentication/server/src/database/trait.rs:72-92,110-119`; bearer identity mapping is at `crate/server/src/middlewares/auth_verifier/token.rs:114-120,160-163`. Cookie realm checks are a partial mitigation; the checked-out submodule differs from the parent gitlink. |
| F-005 | still-present | XKS request body is folded before the verification semaphore (`crate/server/src/routes/aws_xks/sigv4_middleware.rs:159-167,189-190`); a reachable enabled XKS endpoint is required. |
| F-006 | still-present | The opt-in responder loops over requests up to its cap of 128 (`crate/server/src/routes/ocsp/handler.rs:341`); certificate lookups are in `crate/server/src/core/certificate/find.rs:83-100`. Actual resource impact was not measured. |
| F-007 | hypothesis | MySQL root configuration remains at `crate/server_database/src/stores/sql/mysql.rs:255-261`; whether the configured CA supplements built-in roots requires confirmation of driver behavior. The original trust-store claim is not verified. |
| F-009 | still-present | Derive length is checked after derivation; PBKDF2 has a 10-million iteration cap, RSA permits up to 16,384 bits, and FF1 is non-FIPS. CPU impact is unmeasured; review `crate/server/src/core/operations/derive_key.rs` and associated algorithm limits. |
| F-011 | still-present | HSM templates can make non-sensitive AES, RSA and EC keys extractable (`crate/interfaces/src/hsm/hsm_store.rs:338`); actual HSM behavior and configuration were not tested. |
| F-012 | resolved-verify-manually | The inspected workflows separate compile verification from credential-bearing publish (`.github/workflows/cargo-publish.yml:17-81`); generated-doc workflows and `.mise/tasks/docs/mdbook-build` separate the documented paths. The original exposure appears resolved in code, but external environment protections and actual token scopes require manual verification. |
| F-013 | still-present | Google CSE token validation and Azure EKM client-authentication opt-outs remain operator-configurable in their respective configuration paths. Deployment choices and compensating controls were not checked. |
| F-015 | still-present | The mTLS setup in `crate/server/src/tls_config.rs` verifies peers and CAs; no CRL or OCSP revocation check was found in the inspected setup. External termination may provide additional controls. |
| F-016 | resolved-verify-manually | The old host `id_rsa` mount and mutable container references were absent from the checked workflows; package upload uses a dedicated environment key (`.github/workflows/packaging.yml:34-65`). Manual verification of runner and environment protections is still required. |
| F-017 | still-present | CNG export behavior remains at `crate/clients/cng/src/provider.rs:354-357,1058-1061`; KMS authorization and exportability restrictions still constrain retrieval. |
| F-018 | still-present | `crate/server/src/start_kms_server.rs:591` logs server parameters, and proxy debug fields include password and custom auth header (`crate/server/src/config/params/proxy_params.rs:54-60`); the OPA URL debug value is now redacted. Actual logging exposure depends on configured values and sinks. |
| F-019 | still-present | Per-store lookup failures can become empty results (`crate/server_database/src/core/database_objects.rs:627-650,681-694`); CRL find-all uses this path (`crate/server/src/core/operations/generate_crl.rs:508`). Fault-injection impact has not been tested. |
| F-020 | still-present | The Auth Verifier rate limiter keys by connection IP (`authentication/server/src/middleware/login_rate_limit.rs:112-119`), so clients behind a shared proxy can share a bucket; deployment behavior is untested. |
| F-021 | still-present | The Kubernetes operator uses a shared KMS identity; confused-deputy impact depends on Kubernetes RBAC, object access and KMS grants. No live deployment was examined. |
| F-022 | hypothesis | An identity colliding with `default_username` remains a conditional mapping hypothesis; whether attacker-controlled identities can obtain the privileges required for exploitation is not established. |
| F-023 | still-present | The Kubernetes CSI provider uses a shared KMS identity; cross-tenant access depends on actual pod, provider and KMS permissions. No live deployment was examined. |
| F-024 | still-present | The sealed UI cookie now includes a server-checked expiry (`crate/server/src/middlewares/ui_session.rs:40-50,73-98,145-171`; `session_auth.rs:90-140`), fixing the original past-TTL claim. No per-session revocation or account-status recheck was found in the inspected path. |
| F-026 | still-present | `crate/server/src/start_kms_server.rs:1529-1558` uses permissive CORS for MS DKE. Unauthenticated fallback requires an unconfigured auth deployment; actual browser and private-network preflight behavior was not tested. |
| F-027 | still-present | Ceremony sealing binds to role but not row identity (`crate/server_database/src/ceremony_keys.rs:101-145`), and successfully unsealed payloads are accepted (`database_permissions.rs:240-241`). Requires a database writer; runtime key-substitution impact is unverified. |
| F-028 | still-present | Config, key-export and decrypt-output writers use default file modes (`crate/clients/ckms/src/config.rs:57-67`; `crate/clients/client/src/file_utils.rs:67-74`; `crate/clients/clap/src/actions/shared/export_key.rs:163-195`). Exposure needs a permissive umask and shared traversable host. |
| F-029 | still-present | 5xx bodies include internal error text (`crate/server/src/routes/mod.rs:99-116`). Plain text and nosniff are not secrecy controls; a reachable failing request is required and none was run. |
| F-030 | still-present | Audit remains opt-in (`crate/server/src/config/command_line/audit_config.rs:118-129`); HTTP coverage has expanded, but provider scopes such as MS DKE and mTLS socket transport are outside the inspected middleware coverage (`crate/server/src/start_kms_server.rs:1524-1558,1923,1953,2219-2224`). |
| F-031 | still-present | Undo restores complete snapshots (`crate/server/src/core/operations/batch_undo.rs:329-370`), potentially restoring usage counters. The separate concurrent reservation race is mitigated by version-conditional atomic updates and retries (`crate/server/src/core/operations/key_ops/crypto_op.rs:835-889`). |
| F-032 | still-present | The CRL URL guard rejects literal private addresses and known internal names but accepts domain names (`crate/server/src/core/certificate/mod.rs:95-115`); the redirect-disabled fetch does not pin DNS (`crate/server/src/core/operations/validate.rs:685-707`). An outbound/status oracle is possible; no probe was run. |
| F-033 | still-present | The configured-salt session key derives from the public URL (`crate/server/src/start_kms_server.rs:748-776`); an unset salt uses a random key (`:1311-1331`) and salt length is checked. Guessable configured salt and cookie forgery were not demonstrated. |
| F-034 | still-present | Vault URL parsing does not require HTTPS (`crate/server/src/config/params/server_params.rs:1031-1039`) and its shared client has no explicit timeout/redirect policy (`crate/server/src/start_kms_server.rs:1341-1364`); Auth Verifier login also lacks these (`crate/server/src/routes/ui_auth.rs:454-476`). OIDC exchange disables redirects and logout has a timeout. Endpoints are operator configured. |
| F-035 | still-present | CSE migration signs RS256 with a retrieved private RSA key after validating a Migrator token (`crate/server/src/routes/google_cse/operations.rs:994-1001,1057-1116`). The advisory-ignore rationale conflicts with this path; remote timing exploitability was not demonstrated. |
| F-037 | still-present | DeriveKey is separately granted (`crate/access/src/access.rs:143-169`); derivation checks base-object access and stores a new object for the caller (`crate/server/src/core/operations/derive_key.rs:198-205,696-706`). Whether this conflicts with intended Create policy needs a policy decision. |
| F-038 | still-present | Algorithm policy is applied at KMIP dispatch (`crate/server/src/core/operations/dispatch.rs:215-220`), whereas JOSE and SPIRE invoke key creation directly (`crate/server/src/routes/jose/keys.rs:320-370`; `crate/server/src/routes/spire/transit.rs:438-448,575-613`). Impact depends on intended cross-API policy scope. |
| F-039 | still-present | Unwrap distinguishes lookup, state, usage and permission errors (`crate/server/src/core/wrapping/unwrap.rs:200-204,245-279`); Import requires Create (`crate/server/src/core/operations/import.rs:88-90,232-234`). This is a conditional authenticated oracle, not a demonstrated exploit. |
| F-040 | still-present | The mTLS socket reserves its global 256 MiB budget from declared lengths before reading (`crate/server/src/socket_server.rs:35-42,528-570,615-623`), so slow valid clients may hold it until deadline. The permit is dropped before response writing; the original response-write starvation claim was not reproduced. |
| F-041 | still-present | Import with omitted State maps a `KmsError::Certificate` CRL failure to Compromised (`crate/server/src/core/operations/import.rs:115-152`); other transient errors proceed Active. Create permission is required and broader victim impact was not established. |
| F-042 | still-present | Unchecked CRL validity arithmetic persists (`crate/server/src/core/operations/generate_crl.rs:385-387,423`) for an `Option<u32>` input. The baseline debug/SQLite abort at 2,950,000 days was historical and was not reproduced on this worktree. |
| F-043 | still-present | The PKCS#11 module advertises non-extractable/sensitive attributes but returns `CKA_VALUE` (`crate/clients/pkcs11/module/src/core/object.rs:201-215,251-303`; `pkcs11.rs:1067-1070`). KMS export/get controls remain a separate boundary; bypass was not demonstrated. |
| F-044 | still-present | The Kubernetes KMS v2 plugin uses the request's `key_id` for Decrypt (`crate/clients/k8s/plugin/src/service.rs:133-149`); its socket is mode 0660 (`main.rs:96-102`) and KMS authorization still applies. Unauthorized use was not demonstrated; key selection also supports rotation. |
| F-045 | still-present | Changed CLI configuration is saved (`crate/clients/ckms/src/commands.rs:207-212`), so login/logout overrides can persist. The user must invoke an override; broader security impact is unverified. |
| F-046 | still-present | BFF OIDC callback configures audience and production issuer validation but does not require those claims to exist (`crate/server/src/routes/ui_auth.rs:284-300`); a validly signed token in the relevant flow is required and impact is untested. |
| F-047 | still-present | The checked-out Auth Verifier submodule still tracks the database and test certificate/key paths; contents were not read. Checkout `012d661...` differs from the parent gitlink, so the expected revision was not assessed. |
| F-048 | unreviewed | The current lockfile has `quinn-proto` 0.11.19, `quinn-udp` 0.5.16 and `rustix` 1.1.6. The cached RustSec scan reported no matches for these three crates, unlike the baseline scan. Feature reachability, VEX and the baseline process concern remain unverified. |
| F-050 | still-present | EST defaults to client certificates (`crate/server/src/config/command_line/est_config.rs:50-59`); optional Basic bootstrap and SCEP challenge are shared credentials with template-bounded enrollment. Credential compromise, enabled endpoints and deployment impact are unverified. |
| F-051 | still-present | Unchecked rotation arithmetic persists (`crate/server_database/src/stores/sql/locate_query.rs:710-730`; `crate/server/src/core/operations/auto_rotate.rs:347-363`); scheduling is opt-in. Baseline debug/SQLite reproduction is historical, not a current-worktree reproduction. |

| F-054 | Newly identified, unscored static condition | KV writes/deletes use native authorization, not OPA object decisions; first writes lack a separate OPA create decision (`crate/server/src/routes/kv/metadata.rs:422-433`; `crate/server/src/routes/kv/mod.rs:265-360`). |

## Threat Narrative

### F-001: Session ownership

**Attack scenario**: A holder of a valid Auth Verifier session addresses other sessions through the session API.

**Preconditions**: A live cookie, reachable API, and relevant session or realm identifiers where needed.

**Impact**: Session disclosure or mutation, depending on endpoint and stored state.

**Evidence**: The session scope checks the cookie but handlers do not compare the caller with the target. `SessionData` includes `cookie_string` (`authentication/client/src/models/base.rs:144-152`).

**Mitigations present**: `CookieAuthSameServer` validates a live session and its token.

**Gaps**: Ownership and realm authorization for session operations.

### F-002: Privileged CSE unwrap

**Attack scenario**: A caller supplies an accepted identity token and wrapped key to privileged unwrap.

**Preconditions**: Enabled CSE route, accepted token, target ciphertext and resource name; the actual allowed issuer and audience configuration must be reviewed.

**Impact**: Potential disclosure of the data encryption key.

**Evidence**: `privileged_unwrap` validates an authentication token, then unwraps as the mapped default user.

**Mitigations present**: Token validation and resource-name-associated data.

**Gaps**: No separate authorization token is processed on this path.

### F-003: Unauthenticated fallback

**Attack scenario**: A network caller accesses an instance started without an authentication method.

**Preconditions**: The unauthenticated listener is reachable and the deployment did not configure a protective boundary.

**Impact**: Operations run as the default identity.

**Evidence**: `ensure_auth.rs:49-64` and `http_config.rs:13`.

**Mitigations present**: Startup warning and optional authentication and TLS.

**Gaps**: No mandatory authentication for this configuration.

### F-008: Split and reconstruct

**Attack scenario**: A principal able to split a protected source and join all its shares creates a new object without the source protection flags.

**Preconditions**: Get access to the source and all shares, plus any applicable Create or Crypto Officer restrictions.

**Impact**: Potential plaintext disclosure contrary to source attributes.

**Evidence**: `create_split_key.rs:70-76,133`; `join_split_key.rs:317-393,605-650`.

**Mitigations present**: HSM sources are rejected and generated shares are marked sensitive.

**Gaps**: Source `Sensitive` and `Extractable` attributes are not propagated to the reconstructed object.

### F-010: Share amplification

**Attack scenario**: A caller splits a large managed object into many shares.

**Preconditions**: Permission to operate on an appropriately large source object; upstream size and request limits have not been established.

**Impact**: Memory and CPU consumption proportional to source size times share count.

**Evidence**: The handler permits up to 255 requested parts, and `xor_split` allocates one full-size buffer per share.

**Mitigations present**: A part-count ceiling and optional request rate limiting.

**Gaps**: No aggregate allocation budget is visible in the reviewed split path.

### F-014: Email identity

**Attack scenario**: An accepted identity provider issues a token with an attacker-selected email matching another user.

**Preconditions**: An issuer that permits such claims and a shared identity namespace.

**Impact**: Potential impersonation.

**Evidence**: `jwt_token_auth.rs:112-135`.

**Mitigations present**: JWT validation and reserved-identity rejection.

**Gaps**: No `email_verified` decision at the identity mapping point.

### F-052: Multi-HSM instance isolation

**Attack scenario**: An administrator of one configured HSM locates or requests a key belonging to another HSM without its own administrator role or grant.

**Preconditions**: Multiple HSM instances have different administrator lists; the request passes the relevant outer authentication and any role or OPA checks; the target key exists and its HSM is accessible.

**Impact**: Cross-instance key metadata disclosure; Get/Export can expose material only if the target key and export checks permit it. Other operations may have separate, stricter checks.

**Evidence**: `retrieve_object_utils.rs:456-465` checks any instance's administrator list without matching the key prefix; `locate.rs:84-107` applies an analogous global administrator check. `HsmStore::find_with_options` does not independently require administrator status when `user_must_be_owner` is false (`crate/interfaces/src/hsm/hsm_store.rs:604-625`).

**Mitigations present**: OPA enforcing mode can impose an additional decision; `Get` and `Export` check sensitivity and extractability. Standard cryptographic oracle selection separately checks target-store ownership or operation grants (`crate/server/src/core/operations/key_ops/crypto_op.rs:776-785,902-911`).

**Gaps**: The affected authorization paths do not bind administrator privileges to the target HSM instance. CVSS has not been independently calculated.

### F-053: OPA bypass by native key authorization

**Attack scenario**: A user retains a native Decrypt or Get grant on an eligible local key after an operator configures OPA to deny the operation, and decrypts with that key.

**Preconditions**: OPA exclusive or enforcing mode, a relevant native ownership or grant, an eligible key and valid ciphertext, plus permission through the separate operation-level role gate. Wrapped keys may encounter additional unwrapping checks.

**Impact**: Key use or plaintext disclosure contrary to the intended OPA policy; the native grant itself is still enforced.

**Evidence**: Decrypt dispatches to `perform_crypto_operation` (`decrypt.rs:312-322`), whose selection checks native ownership and grants (`crypto_op.rs:427-440,794-833,1115-1143`) rather than calling OPA. The configuration describes exclusive mode as OPA-only (`crate/server/src/config/command_line/opa_config.rs:22-29`), while the authorization guide documents this limitation (`documentation/docs/configuration/authorization/mode2.md:21`).

**Mitigations present**: Authentication, operation-level role checks, native ownership/grants, lifecycle and usage checks.

**Gaps**: Changing or disabling access in OPA alone is not authoritative for this path; the same native check was present in the baseline. CVSS and live exploitability are not established.

### F-054: KV authorization bypass

**Attack scenario**: A principal whose KV object access is denied by OPA writes or deletes an existing KV path using a native owner, crypto-officer or exact operation grant; first writes create managed objects without a separate OPA create decision.

**Preconditions**: The new KV API is enabled and reachable, authentication and operation-role checks pass, and the relevant native permission and ownership confirmation apply. Non-owner updates need the correct `expected_owner`.

**Impact**: Modification, deletion or creation contrary to the intended OPA policy; the native and role gates are not bypassed. No request was reproduced.

**Evidence**: `crate/server/src/routes/kv/metadata.rs:422-433`; `crate/server/src/core/kms/permissions.rs:334-374`; `crate/server/src/routes/kv/mod.rs:215-229,265-360`.

**Mitigations present**: Authentication, operation role checks, exact native grants, owner confirmation and compare-and-swap controls.

**Gaps**: No OPA object authorization on the affected write/delete paths and no separate OPA create decision for first writes. This route did not exist in the baseline. CVSS is not established.
