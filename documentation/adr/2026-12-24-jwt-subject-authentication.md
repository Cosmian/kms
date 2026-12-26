---
title: "ADR-2026-12-24: Authenticate email-less JWTs by their `sub` claim behind the opt-in `--jwt-subject-auth` flag"
status: "Accepted"
date: "2026-12-24"
authors: "Architecture Team"
tags: ["architecture", "authentication", "jwt", "kubernetes"]
supersedes: ""
superseded_by: ""
---

# ADR-2026-12-24: Authenticate email-less JWTs by their `sub` claim behind the opt-in `--jwt-subject-auth` flag

## Status

Accepted

## Context

Workloads running in Kubernetes must authenticate to the KMS without a provisioned secret, using their projected
ServiceAccount token (issue #1817). Since #1486 the server refuses to start without authentication on a
non-loopback address, so from 5.30 on these workloads need a credential the KMS accepts.

A projected ServiceAccount token is a JWT signed by the API server: `iss` is the cluster issuer, `sub` is
`system:serviceaccount:<namespace>:<name>`, `aud` is the audience requested by the pod, and there is no `email`
claim. `resolve_authenticated_user` (`crate/server/src/middlewares/jwt/jwt_token_auth.rs`) only accepted a verified
`email`, or a `spiffe://` `sub` when `--jwt-svid-auth` is set (ADR-2026-09-19), and rejected every other token with
`No email in JWT`. `--force-default-username` acts later, in `KMS::get_user`, so it never sees these tokens.

## Decision

Add an opt-in server flag `--jwt-subject-auth` (env `KMS_JWT_SUBJECT_AUTH`, TOML `[idp_auth] jwt_subject_auth`),
the sibling of `--jwt-svid-auth`. For a token validated by a configured provider, the identity is resolved in order:

1. a verified `email`, unchanged (namespaced `#<issuer>` for secondary providers); an unverified email is
   rejected and never falls back to `sub`;
2. no `email`, `--jwt-svid-auth` set and `sub` is a SPIFFE ID: unchanged JWT-SVID path (`AuthMethod::JwtSvid`);
3. no `email` and `--jwt-subject-auth` set: the `sub` claim, which must be present, not blank and free of control
   characters, with a non-empty `aud` claim; suffixed `#<issuer>` for secondary providers; existing guards apply
   (`reject_reserved_service_identity`, `default_username` collision); new `AuthMethod::JwtSubject`;
4. otherwise the existing `No email in JWT` rejection.

The flag is global (every `--jwt-auth-provider`), like `--jwt-svid-auth`. The server refuses to start when the flag
is set and a provider has no audience, or two providers share an issuer (the `#<issuer>` suffix is the issuer
string, and subjects are only unique per issuer). `/ui/login_svid` stays SPIFFE-only: a ServiceAccount token can
never be exchanged for a browser session.

## Consequences

### Positive

- **POS-001**: Kubernetes workloads authenticate with no provisioned secret and no SPIRE deployment.
- **POS-002**: Each workload is a distinct KMS user, so access rights and audit logs are per workload.
- **POS-003**: `AuthMethod::JwtSubject` separates these logins from OIDC email logins in audit logs.
- **POS-004**: With the flag off, behavior is unchanged.

### Negative

- **NEG-001**: The flag is global: an email-less token from any configured provider (for example an OIDC
  client-credentials token) is then authenticated as its `sub`. Operators must enable it only when every
  provider's `sub` values can be trusted as user names; the documentation says so.
- **NEG-002**: An audience and a distinct issuer are mandatory on every provider when the flag is set (startup
  refusal); clusters left on the default Kubernetes issuer must be given their own issuer.
- **NEG-003**: User names such as `system:serviceaccount:velo:svc` enter the permission tables; they are opaque
  strings, no schema change.

## Alternatives Considered

### Accept email-less tokens under `--force-default-username`

- **ALT-001 Description**: With `--force-default-username`, accept any valid token without an email and run it as
  the default user.
- **ALT-002 Rejection Reason**: Every token the issuer signs for that audience would share one identity: no
  per-workload access rights, incompatible with Crypto Officer users and with the identity isolation of #1486
  (COSMIAN-2026-075).

### Free-form identity claim (`--jwt-identity-claim <claim>`)

- **ALT-003 Description**: Let the operator name any claim as the identity.
- **ALT-004 Rejection Reason**: Deferred: `sub` covers Kubernetes and SPIFFE; arbitrary claim extraction adds
  code nobody needs yet.

### Per-provider flag

- **ALT-005 Description**: Enable `sub` identities for selected `--jwt-auth-provider` entries only.
- **ALT-006 Rejection Reason**: Deferred: it needs a new provider-string syntax; the global flag mirrors
  `--jwt-svid-auth` and the risk is documented.

### Require SPIRE

- **ALT-007 Description**: Keep the KMS as is and deploy SPIRE with the Kubernetes workload attestor and
  `--jwt-svid-auth`.
- **ALT-008 Rejection Reason**: It stays available, but making SPIRE mandatory for every Kubernetes deployment is
  a heavy dependency.

## Implementation Notes

- **IMP-001**: `JwtConfig::accept_any_subject` carries the flag per validating configuration;
  `extract_user_claim` returns the validating `&JwtConfig` and `resolve_authenticated_user(claim, config)` applies
  its policy.
- **IMP-002**: `ensure_providers_have_audience(flag, providers)` enforces the audience for both flags at startup;
  `ensure_providers_have_distinct_issuers` enforces distinct issuers for `--jwt-subject-auth`.
- **IMP-003**: Test vector `test_vectors/access_control/jwt_subject_identity` grants rights to
  `system:serviceaccount:velo:svc` and checks a token without `sub` gets HTTP 401.

## References

- **REF-001**: `documentation/adr/2026-09-19-spiffe-jwt-svid-authentication.md` (#1206)
- **REF-002**: Issues #1817 and #1486
- **REF-003**: Kubernetes, [Configure Service Accounts for Pods](https://kubernetes.io/docs/tasks/configure-pod-container/configure-service-account/)
  (token projection, issuer discovery)
- **REF-004**: `crate/server/src/middlewares/jwt/jwt_token_auth.rs`, `crate/server/src/config/params/server_params.rs`
