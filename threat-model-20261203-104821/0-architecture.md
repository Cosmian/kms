# Architecture Overview — Eviden KMS

**Analysis date**: 2026-12-03

**Scope**: Incremental review of the current `rbac_rego` worktree; incomplete full-repository coverage.

## System Description

Eviden KMS provides KMIP and related cryptographic services over HTTP, with optional authentication, authorization, cloud integrations, storage backends, and HSMs. The checked-out branch also integrates an Authentication Server and an optional OPA policy decision service.

## Component Inventory

| Component | Location | Purpose | Trust boundary |
| --- | --- | --- | --- |
| HTTP and KMIP routes | `crate/server/src/routes/` | Accept requests and dispatch operations | External client to server |
| Auth middleware | `crate/server/src/middlewares/` | Validate configured identity mechanisms | External credentials to identity |
| Auth Verifier | `authentication/server/src/server/` | Authenticate users and manage sessions | Separate service and session store |
| OPA | `crate/server/src/core/opa/` | Optional external authorization decisions | KMS to policy service |
| KMIP operations | `crate/server/src/core/operations/` | Key and object operations | Authenticated request to protected objects |
| KV v2 routes | `crate/server/src/routes/kv/` | Store and retrieve versioned secret data | Authenticated client to managed secret objects; see F-054 |
| Database | `crate/server_database/src/` | Persistent objects and permissions | KMS process to storage |
| Cryptographic code | `crate/crypto/src/` | Cryptographic operations | In-process key handling |
| HSM | `crate/hsm/` | Optional PKCS#11 integration | Process to external hardware |
| Cloud routes | `crate/server/src/routes/` | Provider-specific interfaces | Provider-specific credentials and services |

## Asset Inventory

| Asset | Location | Sensitivity | Protection and qualification |
| --- | --- | --- | --- |
| Private keys and secret key material | Storage, process memory, or HSM | Critical | Access controls and optional server-side key wrapping; storage configuration matters. |
| KMIP attributes and permissions | Database | High | Operation and storage authorization; not comprehensively reverified. |
| Authentication tokens and session cookies | Client, Auth Verifier, KMS | Critical | Validation and session lookup; see F-001. |
| OPA roles, domains, and decisions | Request context and policy service | High | Task-local context and configured OPA mode; see F-049. |
| Audit records and configuration | Server and storage | High | Deployment-dependent; current integrity guarantees not determined. |

## Trust Boundary Summary

TLS and authentication are conditional on configuration, not universal guarantees. Auth Verifier and OPA are separate service trust boundaries; the OPA client times out and treats query errors as denial, although configured native Crypto Officer exceptions apply in enforcing mode (`crate/server/src/core/retrieve_object_utils.rs:299-313,367-425`).

The KV v2 route creates metadata and secret-version objects directly through the database atomic API. Reads and writes use different authorization paths: writes and deletes do not consult the OPA-aware object check; initial creation has no separate OPA create decision. Operation-role and native permission checks remain applicable; see F-054.

HSM integrations load a local PKCS#11 library; any subsequent device/network transport and its authentication are provider-specific and were not established (`crate/hsm/base_hsm/src/hsm_lib.rs:310-316`). The wizard masks PIN entry, but configuration and in-memory slot passwords use strings (`crate/server/src/config/wizard/hsm_wizard.rs:58-73`; `crate/hsm/base_hsm/src/base_hsm.rs:146-150`). Session and operation errors propagate through the HSM adapter (`crate/hsm/base_hsm/src/kms_hsm.rs:146-175`); no end-to-end outage or vendor audit test was performed. Multi-HSM authorization must distinguish instance prefixes; see F-052. Cloud authentication and the other storage controls were not comprehensively reverified.
