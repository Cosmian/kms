# AWS XKS

Specs: <https://github.com/aws/aws-kms-xksproxy-api-spec/blob/main/xks_proxy_api_spec.md>

Code loosely inspired from <https://github.com/aws-samples/aws-kms-xks-proxy/> (License Apache 2.0)

## Authorization model

The `Sigv4MWare` middleware authenticates every request from AWS KMS using the shared
SigV4 secret. That signature is the trust boundary — it matches AWS's model in which the
AWS key policy / IAM is the source of truth for which principals may use a key.

Every XKS operation (`encrypt`, `decrypt`, `metadata`) runs under a single reserved KMS
identity, `AWS_XKS_SERVICE_USER` (`[aws-xks-service]`, defined in `mod.rs`), so any
correctly-signed request works regardless of the caller ARN. The `awsPrincipalArn` in the
request body is used for audit logging only, never for authorization.

Keys are **owned by `default_username`**, exactly as before, so operators keep full
administrative control (list, revoke, destroy, export) and key creation still satisfies the
`privileged_users` policy. `CreateKey` grants the reserved identity exactly `Encrypt`,
`Decrypt`, and `GetAttributes` — it is a least-privilege delegate that can neither revoke,
destroy, nor export key material (`Get` is deliberately not granted).

Two consequences follow from the grant-based model:

- The XKS endpoints can only reach objects that carry this grant, i.e. XKS keys — never any
  other object owned by `default_username`.
- Because the identity is wrapped in square brackets, it cannot collide with any identity a
  client can authenticate as (JWT `email`/subject, TLS certificate CN, AWS principal ARN,
  API-token user), so it cannot be impersonated over the normal interfaces.

Keys created by `CreateKey` receive both the protected `_aws_xks` system tag and the
unprivileged `aws-xks` discovery alias (kept for compatibility with existing `Locate`
scripts). On startup, `migrate_aws_xks_key_access` (in `start_kms_server.rs`) backfills
`_aws_xks` onto AES-256 symmetric keys owned by `default_username` that already hold a direct
`[aws-xks-service]` grant without modifying or broadening their grants, and logs any
un-granted `aws-xks`-tagged
objects for explicit operator confirmation rather than modifying ACLs from a mutable user
tag.

## Monitoring and lifecycle management

AWS never calls back into the XKS proxy to list, rotate, revoke, or destroy key material —
the proxy spec only defines `GetKeyMetadata`/`Encrypt`/`Decrypt`/`GetHealthStatus`. This
means lifecycle management of `_aws_xks`-tagged keys (listing/monitoring, revocation,
destruction) is entirely an operator responsibility, exercised through the normal
`ckms` API-token authentication as `default_username` (the owner of every XKS key).
External identities, including TLS certificate CNs and JWT subjects/emails, must differ
from `default_username` and cannot be used to impersonate this owner.

**A Crypto Officer must be designated for this** (`crypto_officer.users` /
`privileged_users`), with the API token configured for owner access. Server startup logs
a warning when AWS XKS is enabled and no Crypto Officer is configured
(`validate_aws_xks_reserved_identity_config` in `start_kms_server.rs`).

**Do not rotate external-key-ID-addressed XKS keys in place with `ReKey`.** `ReKey` (manual
or via the auto-rotation scheduler) assigns a new internal unique identifier and deactivates
the old one — but AWS KMS calls the proxy back with the *original* external key id unless
keyset/tag resolution with `ciphertextMetadata` is used. To rotate the material behind an
external key ID, create a new external key (new CMK) in AWS KMS and destroy the old one once
it is no longer in use.

**Never** attempt to grant this responsibility to `AWS_XKS_SERVICE_USER` itself, or issue it
a real credential (TLS cert, OIDC account, etc.) — the `reject_reserved_service_identity`
guard exists specifically to keep that identity unreachable outside the SigV4-authenticated
proxy path. Doing so would let any holder of that credential call `Encrypt`/`Decrypt` on
every XKS key over plain KMIP/REST, bypassing AWS's SigV4 trust boundary entirely.

## Testing

Follow the instructions in `test_data/aws_xks/README.md` to run the AWS XKS tests.
