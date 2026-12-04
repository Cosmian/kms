# Incremental Threat Model Delta

## Snapshot

- Baseline: `threat-model-20261114-173721/`, commit `17926f40bf6f58d37dd7adfdcb986e21ee74ecaf`.
- Current parent: `0f085dd9177f02ff31d0c9b30674923738d06173` on `rbac_rego`, plus tracked local changes.
- Authentication checkout: `012d6613833876ef67b01cd47c234763d04ea703`; parent gitlink: `9d1159c76fd75899331fa46d0d084e72620552a4`.
- Baseline-to-worktree diff: 961 files, approximately 99,587 insertions and 45,746 deletions.
- The previous isolated `develop` merge still has 21 unresolved paths; it is not the subject of this update.

## Rechecked Baseline Findings

| ID | Status | Current evidence and qualification |
| --- | --- | --- |
| F-001 | Still present | Session scope and handlers lack target owner/realm checks; session-cookie authentication remains. |
| F-002 | Code path still present | Authentication-token-only privileged unwrap maps to the default user; issuer and token preconditions are unverified. |
| F-003 | Still present | No-auth fallback injects default identity; non-Windows listener defaults to all interfaces. |
| F-008 | Still present | Source attributes are not carried to the reconstructed object; generated shares remain sensitive. |
| F-010 | Still present in part | Source-size-times-part-count allocations persist; the maximum source size and practical impact were not established. |
| F-014 | Code condition still present | Email mapping does not check `email_verified`; issuer behavior is not established. |
| F-025 | Still present in part | A response with no known length is buffered before its size is checked; cache eviction is age-based. Caller reachability and practical impact were not reverified. |
| F-036 | Still present | The Auth Verifier key lookup only forces refresh for an empty cache. |
| F-049 | Still present in part | Default OPA context is empty; KMIP and `/access/create` establish a context, while route-wide coverage is unverified. |

### Additional baseline rechecks

| ID | Status | Current evidence and qualification |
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

Two candidate resolutions (F-012 and F-016) require manual verification; no resolution is verified. F-007 and F-022 remain hypotheses, and F-048 remains unreviewed. Baseline titles and historical evidence can overstate partially mitigated cases; current qualifications above take precedence. See [threat-inventory.json](threat-inventory.json).

## New Dependency Advisory Matches

`cargo audit` against RustSec advisory database commit `95ffa3a6ea9f8b8b614bc6c85eff2937f9cc758b` returned exit status 1 and two vulnerability matches. The lockfile contains `curve25519-dalek` 4.1.3 (`Cargo.lock:2195`) and `kube-client` 4.2.0 (`Cargo.lock:4107`).

| Advisory | Condition | Applicability |
| --- | --- | --- |
| [RUSTSEC-2026-0620](https://rustsec.org/advisories/RUSTSEC-2026-0620) | Affected AVX-512 backend; version 4.1.3 requires nightly and capable hardware. | Unknown for deployed builds; x25519-only multiplication is stated to be unaffected. |
| [RUSTSEC-2026-0600](https://rustsec.org/advisories/RUSTSEC-2026-0600) | `openssl-tls` connector with a configured cluster CA. | Unknown for deployed builds; Rustls is not the affected connector. |

The scan also reported yanked `pin-project-lite` 0.2.17. Attempts to inspect the full feature graph offline failed because some source packages were not cached. Advisory matches are not evidence that the affected paths are compiled or exploitable.

## Newly Identified Code Conditions

**F-052**: Multi-HSM administrator checks in `crate/server/src/core/retrieve_object_utils.rs:456-465` and `crate/server/src/core/operations/locate.rs:84-107` consider administrator membership in any instance instead of matching the target HSM prefix. This is newly identified, not a confirmed regression: the same broad check was present in the 2026-11-14 baseline. Scope and CVSS need further validation. See [3-findings.md](3-findings.md).

**F-053**: Some cryptographic key selection relies on native ownership or grants without querying OPA, including under exclusive or enforcing OPA modes (`crate/server/src/core/operations/key_ops/crypto_op.rs:427-440,794-833`). This is newly identified in the inventory, not newly introduced: the baseline had the same native check and current documentation acknowledges the limitation. See [3-findings.md](3-findings.md).

**F-054**: New KV write/delete routes use native authorization instead of an OPA object decision; initial writes create objects without a separate OPA create decision. This variant was introduced with the KV route since the baseline, but actual policy bypass has not been reproduced. See [3-findings.md](3-findings.md).

## Remaining Work

Resolve F-048 advisory applicability, manually verify F-012/F-016, investigate F-007/F-022, and review the remainder of the 961-file change set and unchecked boundaries. Reassess the merged code after its conflicts are resolved. No remediation was applied.
