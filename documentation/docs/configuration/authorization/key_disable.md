# Disabling a key (emergency kill-switch)

An administrator can freeze a key instantly and unfreeze it later. While a key is
**disabled**, every cryptographic use of it is refused. Nothing about the key changes: its
material, its lifecycle state (`Active`, `Deactivated`, ...) and its attributes stay as they
were, so `enable` restores the previous behaviour exactly.

This differs from the lifecycle operations: `Revoke` and `Destroy` are final, and a
`Deactivated` key can still decrypt (KMIP 2.1). Disable is the reversible block. How the flag
combines with the KMIP states and the Archive Date is described in the
[managed-object lifecycle](../../kmip_support/lifecycle.md).

![Disabling and enabling a key](diagrams/key_disable_sequence.svg)

## What is refused

While a key is disabled the server refuses: Encrypt, Decrypt, Sign, MAC, wrapping and
unwrapping with the key, key derivation, split-key creation and join (shares made before the
disable cannot rebuild the key either), Covercrypt user-key
creation, and Get / Export of the key material. The AWS XKS, Azure EKM, Google CSE and
Microsoft DKE endpoints go through the same checks: AWS XKS reports the key as `DISABLED`
and answers `InvalidStateException`, Azure EKM answers `KeyDisabled`.

Still available on a disabled key, so an officer can inspect and recover: GetAttributes,
attribute changes, Locate, Activate, Revoke and Destroy.

## Who can disable and enable

- When a [Crypto Officer](key_ceremony.md) is configured, only an active Crypto Officer.
- Otherwise the owner of the object, or a user holding the `revoke` right on it to **disable**; only the owner can **enable** (a delegate can freeze a key, never lift the freeze).

A disabled object cannot be replaced either: `Import` with `replace_existing` and `Certify` over its
identifier are refused, as a replacement would erase the flag. The KV secrets engine refuses a
disabled secret, API-token authentication refuses a disabled token key, and the OCSP responder
refuses to sign with a disabled responder or CA key.

Every call writes an `audit` log event (`KEY_DISABLE` / `KEY_ENABLE`). HSM-resident keys
cannot be disabled, because the HSM cannot store the flag: the request is refused. Revoke
them or restrict their access instead.

## How to use it

Disable or enable one key, or every key carrying a set of tags (bulk kill-switch):

```sh
ckms sym keys disable --key-id <KEY_ID>
ckms sym keys disable --tag project-x --tag prod      # every key with both tags
ckms sym keys enable  --key-id <KEY_ID>
```

The same `disable` and `enable` subcommands exist under `rsa keys`, `ec keys`, `pqc keys`
and, in non-FIPS builds, `cc keys`. In the Web UI, select the object in **Locate** and use
**Disable** or **Enable** in the **Lifecycle** tab (or from the row right-click menu). The REST API is `POST /keys/disable` and `POST /keys/enable`
with `{"unique_identifier": "..."}` or `{"tags": ["..."]}` (see the OpenAPI specification).

Disabled objects carry the `_disabled` system tag, so they can be listed with
`ckms locate --tag _disabled`. The state is stored in the database: it survives restarts
and is shared by every instance of a cluster.

!!! note "Key pairs and revocation lists"
    The two halves of a key pair are separate objects: disable both the private and the public key
    to block every use. A disabled CA key also stops CRL generation and OCSP signing until it is
    enabled; a disabled Covercrypt user key stops a master-key rekey until it is enabled. The
    public JWKS endpoint stops publishing a disabled public key until it is enabled.

!!! note "Clusters and multi-region"
    Every instance of a cluster refuses the key within about 2 seconds (the object-cache
    revalidation interval). With asynchronous multi-region replication, a region can keep using
    the key for the replication lag.

!!! warning "Do not downgrade with frozen keys"
    A server older than this feature does not know the flag and would use the keys again.
    Enable or revoke every disabled key before downgrading, or before a mixed-version rolling
    upgrade that relies on the kill-switch.
