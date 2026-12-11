# HSM Support

The Eviden KMS can be configured to use HSMs to store and manage keys and create KMS keys
wrapped by the HSM keys.
This provides the best of both worlds: the security of an HSM at rest and the scalability of a KMS at runtime.

The Eviden KMS natively integrates with
the [Thales Luna Network HSM](../luna.md),
the [Proteccio](../proteccio.md),
the [Crypt2pay](../crypt2pay.md),
the [Utimaco general purpose](../utimaco.md),
the [Smartcard HSM](../sc_hsm.md),
the [Kryoptic PKCS#11 v3.0 software token](../kryoptic.md),
the [Idemia SPHERE](../idemia_sphere.md),
the [AWS CloudHSM](../aws_cloudhsm.md),
the [GCP Cloud HSM](../gcp_cloud_hsm.md),
the [Azure Cloud HSM](../azure_cloud_hsm.md),
and [any HSM that has a standard PKCS#11 interface](../other_hsms.md) such as [SoftHSMv2](../softhsm2.md).

![Applications use the scalable KMS; keys at rest stay wrapped by the HSM](diagrams/index_overview.svg)

## What the KMS does with an HSM

- **Connecting an HSM**: the setup page of your model (list above), the [algorithms supported by each HSM model](../algorithm_support.md), [PKCS#11 v2.40 and v3.0 compatibility](../hsm_pkcs11_compatibility.md) and [connecting several HSMs](../multi_hsm.md).
- **Keys stored in the HSM**: create, authorize, use, tag and rotate keys that never leave the HSM; see [Keys stored in the HSM](../hsm_operations.md).
- **Protecting KMS keys with an HSM key**: keep the keys of the KMS database wrapped by an HSM key; see [Protecting KMS keys with an HSM key](../hsm_wrapping.md).

## Integration Workflow

![Two KMS instances and three applications: the HSM wraps the KMS keys](diagrams/index_integration-workflow.svg)

## Main use case and benefits

Aside from providing a single interface to manage both KMS and HSM keys, the main use case for HSM support is to host keys in the KMS that
are [wrapped by keys stored in the HSM](../hsm_wrapping.md).

This combination provides the best of both worlds:

- the **scalability** and performance of the KMS **at runtime** to answer a large number of requests concurrently,
- and the **hardware security** of the HSM **at rest**, which may be a compliance requirement in some industries.

Typical use cases include:

- securing workplace applications such as [MS 365](https://www.microsoft.com/en-us/microsoft-365)
  or [Google Workspace](https://workspace.google.com),
  where concurrent requests from potentially a large number of users need to be processed quickly,
- securing big data applications such as
  Hadoop/Spark, [Snowflake](https://snowflake.com), [Databricks](https://databricks.com), where a large number of
  encryption and decryption requests need to be processed on the fly for each request.

### At Rest

KMS keys are stored in the KMS database in a wrapped form, and the wrapping key is stored in the HSM. This
provides an additional layer of security for the keys stored in the KMS, since the keys stored in the HSM are protected
by the HSM's hardware security mechanisms, and benefit from the HSM certifications.

### At Runtime

Encryption and decryption requests from applications are processed by the KMS, which first unwraps
the keys stored in the KMS database using the keys stored in the HSM. Contrary to the HSM, the KMS is a highly
scalable and performant system that can handle a large number of requests concurrently.
The unwrapped key is then cached in the KMS memory, so later requests skip the HSM until the cache entry expires
(see [The Unwrapped Objects Cache](../hsm_unwrapped_cache.md)).

![Runtime request: the KMS unwraps its key with the HSM key](diagrams/index_runtime-unwrap.svg)

## Unattended start and HSM custody

A KMS that restarts without an operator needs the HSM PIN, and must not weaken the HSM when it
does. Three controls cover this.

![Systemd supplies an HSM PIN and KMS checks KEK custody](diagrams/index_unattended-start.svg)

### PIN from a TPM-sealed credential

Do not write the PIN in `kms.toml`. Seal it with `systemd-creds` and reference it as
`hsm_password = ["secret://hsm-pin"]`: see
[systemd credentials](../../configuration/secret_backends.md#systemd-credentials-tpm-sealed).

### PIN retry guard

A wrong PIN consumes one of the token's login attempts each time the KMS opens a session, and a
locked token needs the security officer to unlock it. Before logging in, the KMS reads the token
flags (`C_GetTokenInfo`):

![Two KMS instances serialize the HSM PIN check and login through a shared lock](diagrams/index_pin-login.svg)

| Token flag | KMS behavior |
|---|---|
| `CKF_USER_PIN_COUNT_LOW` | Logs a warning and still logs in. |
| `CKF_USER_PIN_FINAL_TRY` | Refuses to log in and logs an error: the next failure would lock the token. |
| `CKF_USER_PIN_LOCKED` | Refuses to log in and logs an error. |

!!! warning
    This guard is best-effort: it depends on the token and PKCS#11 library reporting PIN warning
    flags accurately. If `C_GetTokenInfo` succeeds but suppresses those flags, KMS cannot detect
    the remaining attempts and a later login can still lock the token. Verify this behavior with
    the HSM vendor and do not rely on the guard as the only PIN-lock protection.

When KMS instances share a database and an HSM token, they serialize the token-flag check and `C_Login` per slot. An instance waiting for the lock retries for up to 305 seconds, then fails without attempting login. The lock is released before cryptographic operations. SQLite uses an operating-system file lock beside the database; its cross-host behavior depends on the filesystem. PostgreSQL and MySQL use committed, non-expiring lock rows; Redis-with-Findex uses a persistent owner-token key. If a process fails during `C_Login`, a database lock can remain stale and requires manual recovery after confirming no login is still in flight. Redis failover can lose a key. PostgreSQL HSM login locks survive a lost database session but are local to each database and are not replicated by Spock, so they do not coordinate PIN logins across active-active regions.

Older KMS instances do not take these locks; upgrade every instance before relying on the coordination.

In the last two cases the `/health` endpoint reports the HSM as down. Log in once with the correct
PIN using the HSM tooling to reset the counter (or have the security officer unlock the PIN),
then restart the KMS. If the HSM library does not export `C_GetTokenInfo`, the KMS refuses PIN
login because it cannot verify that an attempt will not lock the token.

### Key encryption key custody check

When `key_encryption_key` points to an HSM key, the KMS checks that it reports
`CKA_SENSITIVE=true`, `CKA_EXTRACTABLE=false` and `CKA_NEVER_EXTRACTABLE=true` at startup and
before using it to wrap stored objects. On SoftHSM2 it must also report `CKA_LOCAL=true`; other
HSMs are not asked for `CKA_LOCAL`, because it is not reliable on all of them. An attribute the
HSM does not return counts as a failure.

A key encryption key that does not exist yet is accepted at startup so it can be created by the
bootstrap flow. Its Create or CreateKeyPair request must explicitly set `Sensitive=true`; after
creation, the KMS checks the actual HSM attributes and rejects the key if it does not meet the
custody requirements. The rejected key is left in the HSM; an operator must remove it using the
HSM tooling before retrying.

A previously created KEK that is extractable, not sensitive, or has unreadable required attributes
stops the KMS at startup. SoftHSM2 also rejects imported KEKs because it reliably reports
`CKA_LOCAL=false` for them. Other HSMs are not checked for `CKA_LOCAL`, so an imported key can be
accepted if it reports the other required attributes. Create a compliant HSM key encryption key
and re-wrap the stored objects with it.
