# Deriving and distributing keys between HSMs

The KMS can distribute keys between several HSMs without ever holding the bytes of an HSM key. A master key (MK) is generated in a source HSM. Keys are derived from it **inside that HSM** with NIST SP 800-108r1 in Counter Mode, from a counter you supply. Each derived key (DK) leaves the HSM only wrapped under a distribution key (`KEK_S`) that your key ceremony provisioned on every HSM of the domain. The KMS stores and ships the wrapped blob, and each target HSM opens it with `C_UnwrapKey` under its own copy of `KEK_S`.

Everything goes through standard KMIP (Create, Derive Key, Export, Import, Re-Key), driven by `ckms` and the Web UI. No RSA is involved.

![Deriving a key in HSM A and importing it wrapped into HSM B](diagrams/hsm_key_derivation_distribution_overview.svg)

With one KMS per site, the JSON TTLV file goes from Export on the first KMS to Import on the second; the operations are the same.

## Before you start

- **A model that supports it.** Only models that declare support for `CKA_DERIVE_TEMPLATE` and `CKA_UNWRAP_TEMPLATE` take part. Every other model is refused with `HSM <prefix> does not support CKA_DERIVE_TEMPLATE/CKA_UNWRAP_TEMPLATE, required for hsm-bound key distribution`, instead of silently degrading. The HSM must also offer `CKM_SP800_108_COUNTER_KDF` (PKCS#11 v3.0), or the KMS answers `HSM <prefix> does not support CKM_SP800_108_COUNTER_KDF`.
- **The distribution key `KEK_S`, provisioned by your ceremony.** The KMS never creates, imports or exports it. It is an AES-256 key with the same value on every HSM of the domain, with `CKA_WRAP=TRUE`, `CKA_UNWRAP=TRUE`, `CKA_ENCRYPT=FALSE`, `CKA_DECRYPT=FALSE`, `CKA_EXTRACTABLE=FALSE`, `CKA_TRUSTED=TRUE` (set by the Security Officer), and a `CKA_UNWRAP_TEMPLATE` of `CKA_SENSITIVE=TRUE` and `CKA_EXTRACTABLE=FALSE`. Before every use the KMS reads these attributes and refuses on a mismatch (on a model that cannot store the templates or `CKA_TRUSTED`, such as Kryoptic, it checks and requires neither): `distribution KEK <uid> does not meet the requirements: <attribute> must be <value>`.
- **Permissions.** Derive Key on the master key and Encrypt on `KEK_S` (as for any wrapping with an HSM key). On the target HSM, Decrypt on the unwrapping `KEK_S`, and the caller must be an HSM admin: creating an HSM object cannot be delegated. `KEK_S` only wraps inside the HSM, through Derive Key: a key-wrap Encrypt, or wrapping an object, with it is refused.

## Create the master key

The master key is an AES-256 key whose only usage is Derive Key. A key with that usage and no other is derive-only: it cannot encrypt, decrypt, wrap or unwrap.

```shell
ckms sym keys create --algorithm aes --number-of-bits 256 --sensitive true \
  --key-usage derive-key hsm::proteccio::0::mk
```

In the Web UI, use **Create Symmetric Key** and choose `Derive key` in **Key usage**. Renew the master key with the usual [HSM key rotation](../kmip_support/key_rotation/hsm.md): the new generation is derive-only again, and new derivations use it.

## Derive a key in the HSM

```shell
ckms derive-key --key-id hsm::proteccio::0::mk --derivation-method nist800-108-c \
  --counter 42 --label payments --wrapping-key-id hsm::proteccio::0::kek-s \
  --derived-key-id dk-payments-42
```

In the Web UI, choose `NIST SP 800-108 (counter)` in **Derive Key**.

The derivation is fixed and identical on every HSM:

```text
K_OUT   = PRF(MK, [i]_32 || Label || 0x00 || Context || [L]_32)
PRF     = CMAC-AES-256
Label   = your label, UTF-8, 0 to 64 bytes, no 0x00 byte (default: empty)
Context = [counter]_32, big-endian, the counter you supply (0 to 4294967295)
L       = key length in bits, 128 or 256
```

`[i]_32` is SP 800-108's own iteration counter, not your counter. The derived key exists in the HSM only as a session object, wrapped under `KEK_S` with AES-KWP (RFC 5649) and destroyed right after. The KMS keeps the wrapped blob, marked `hsm-bound`, with its derivation metadata (`derivation-counter`, `derivation-label`, a link to the master key generation and the `_derived_from` tag, which lists a master key's derived keys in a Locate by tag). These are KMIP vendor attributes because the server must stamp them and refuse client rewrites, and no KMIP attribute is server-owned in that way; see [Vendor Attributes](../kmip_support/vendor_attributes.md).

A database key as the base derives in software instead (see [Key derivation](../certifications_and_compliance/cryptographic_algorithms/algorithms.md#key-derivation-kmip-derivekey)): the derived key is an ordinary database key, with no `hsm-bound` marking and no reservation. A software derivation with a distribution key is refused (`NIST800-108-C with a distribution key (wrapping_key_id) is only supported for HSM base keys`), because the KMS would hold the key in the clear.

### The counter and uniqueness

The counter is not secret, and the KMS keeps it with each derived key. The same master key generation, label, counter and length always give the same key material, whatever the owner or the `KEK_S` that wraps it. The KMS therefore reserves each (master key generation, label, length, counter) in the database before the HSM derives, across all owners and wrapping keys, and never releases it, not even when the derived key is destroyed or removed (Destroy with `remove`); see the [`derivation_reservations` table](../configuration/database/tables.md#derivation_reservations). A second derivation of a reserved tuple is refused with `Invalid_Field` (`DeriveKey: this label, counter and length are already reserved for this master key`), which names no existing key, owner or `KEK_S`. A derivation that fails after the reservation, for example on a non-conforming `KEK_S`, burns its counter. An explicit counter is used as given; it does not have to grow.

!!! note "Multi-region"
    The reservation is atomic for every KMS instance sharing one database. Between the regions of an asynchronous multi-region PostgreSQL deployment, two regions can reserve the same tuple within the replication lag and derive the same key once each: a duplicate of the same key, never a disclosure.

## Distribute the key

Export of an `hsm-bound` key returns the object **as stored**, wrapped under `KEK_S`, with its attributes. That file is the distribution artifact. Exporting it unwrapped, or wrapped under another key, is refused. The Not Extractable check is lifted only for an object stored wrapped under a distribution KEK; any other object carrying the `hsm-bound` marker gets the full check.

```shell
ckms sym keys export --key-id dk-payments-42 --key-format json-ttlv dk42.json
```

Import it into the target HSM. The file names the `KEK_S` of the source HSM, so `--unwrapping-key-id` replaces it with the copy on the target HSM, on the same slot as the new key:

```shell
ckms sym keys import --key-format json-ttlv --unwrap \
  --unwrapping-key-id hsm::kryoptic::0::kek-s dk42.json hsm::kryoptic::0::dk-payments-42
```

In the Web UI, check **Unwrap before import** in **Import Key** and fill **Unwrapping key ID**.

The target HSM runs `C_UnwrapKey` and creates a sensitive, non-extractable token key; the KMS never sees the bytes. Import refuses `Extractable=true` and `Replace Existing` for an `hsm::` target. Importing into a KMS database instead stores the blob as provided, still `hsm-bound`.

## What the KMS refuses

An `hsm-bound` key, and any key wrapped under a distribution key, can only be opened inside an HSM. The KMS refuses Decrypt or Encrypt with it, Export or Get unwrapped, database Import unwrapped, and software Re-Key. Its `hsm-bound` attribute cannot be changed, and `KEK_S` cannot be destroyed while stored keys are wrapped under it (this applies to any HSM key that wraps stored objects). Because imported keys are non-extractable, they are never pulled into the KMS by [`hsm_transport_key`](hsm_transport_key.md).

## Renew a derived key

Renewing a derived key is a new derivation. Derive again with the next counter, or run Re-Key on the derived key:

```shell
ckms sym keys re-key --key-id dk-payments-42
```

Re-Key derives from the latest generation of the master key, with the same label, length, usage and `KEK_S`, and the counter after the highest one reserved for that label and length on any generation of the master key, by any owner and under any `KEK_S`: the counter of a destroyed or removed key is never reused, by Re-Key or by DeriveKey. It checks the master key as DeriveKey does: Derive Key permission, Active state, process window, Derive Key usage and AES-256. The old key gets a replacement link and, if it was Active, becomes Deactivated. Distribute the new key as above, then retire the old copy on each HSM with Revoke and Destroy. Re-Key of an `hsm-bound` key without derivation metadata, such as an imported blob, is refused. Re-Key of an `hsm-bound` key refuses request `Attributes`; an `Offset` delays the new key's Activation Date, and the key stays Pre-Active until then.

## Guarantee levels

| Level | Holds when | What it guarantees |
|---|---|---|
| 1, KMS side | Every supported model | The KMS never asks an HSM for the plaintext of `hsm-bound` material. The master key and imported keys are sensitive and non-extractable, and the derived key is a sensitive session object. |
| 2, firmware | The HSM enforces `CKA_DERIVE_TEMPLATE` and `CKA_UNWRAP_TEMPLATE` | Even a compromised KMS process cannot obtain the bytes, because the HSM forces `CKA_SENSITIVE=TRUE` on derived and unwrapped keys. |

| Model | Takes part | Level |
|---|---|---|
| Kryoptic | Yes | 1. Kryoptic stores neither the templates nor `CKA_TRUSTED`/`CKA_WRAP_WITH_TRUSTED`, so the KMS omits them and neither requires nor reads them back. |
| Proteccio | Yes | 1. Proteccio refuses `CKA_DERIVE_TEMPLATE` on key generation, so the KMS sends no templates and does not rely on `CKA_TRUSTED`/`CKA_WRAP_WITH_TRUSTED`. |
| Every other model | No, refused | None. A model is enabled only once its template support and, for Level 2, its enforcement are proven on the hardware. |

A shared test run by every model's CI creates a key with an unwrap template, unwraps a key with `CKA_SENSITIVE=FALSE` and reads its value. It expects the read to fail if and only if the model declares that it enforces templates.
