# Architecture Overview — Eviden KMS

**Analysis date**: 2026-12-05
**Scope**: UI OIDC login, role/domain propagation, and OPA authorization at `089e9132c8a411801b0d665e1fda0aa52770d17d`
**Analyst**: Threat Model Analyst

## System Description

The KMS UI authenticates a browser through an operator-configured OIDC provider. It stores the authenticated identity and, when explicitly enabled, roles and domain in an encrypted session cookie; subsequent KMIP requests can use those values in OPA decisions.

## Component Inventory

| Component | Location | Purpose | Trust Level |
|-----------|----------|---------|-------------|
| Browser | External | Presents session cookie and KMIP requests | Untrusted |
| OIDC provider | External, configured by operator | Issues signed identity and authorization claims | Trusted for configured claims |
| UI login callback | `crate/server/src/routes/ui_auth.rs:180-420` | Exchanges authorization code and validates ID token | Authentication boundary |
| Cookie session middleware | `crate/server/src/start_kms_server.rs:1392-1402` | Encrypts and stores session state in browser cookie | Authentication boundary |
| Session authentication | `crate/server/src/middlewares/session_auth.rs:85-103` | Converts cookie state into request identity and claims | Trusted |
| KMIP handler | `crate/server/src/routes/kmip/handlers.rs:268-277` | Establishes task-local OPA context | Trusted |
| OPA decision adapter | `crate/server/src/core/retrieve_object_utils.rs:225-287` | Builds and submits policy input | Trusted policy boundary |
| Example policy | `test_data/opa/kms.rego:41-102` | Determines role and domain permissions | Operator-controlled |

## Asset Inventory

| Asset | Location | Sensitivity | Protection |
|-------|----------|-------------|-----------|
| Session cookie | Browser | Critical bearer credential | Encrypted and authenticated; HttpOnly; Secure when HTTPS configured |
| Identity and roles | ID token and session cookie | High | OIDC signature and claim checks at login; opt-in role trust |
| Key material and metadata | KMS objects and storage | Critical | KMS access checks and configured OPA policy |
| Session encryption key | KMS process | Critical | Random ephemeral key or secret-derived persistent key |
| OPA input and decisions | KMS and policy service | High | Policy evaluation; OPA errors deny |

## Trust Boundary Summary

- Browser to KMS: cookies and KMIP requests cross the client/server boundary; TLS is deployment-dependent.
- Provider to KMS: signed ID tokens convey identity and optionally administrator-controlled role/domain claims.
- KMS session to authorization: `SessionAuth` injects the saved identity and claims, which become OPA input.
- KMS to OPA: the policy service returns an authorization decision; the transport configuration is outside this focused review.
