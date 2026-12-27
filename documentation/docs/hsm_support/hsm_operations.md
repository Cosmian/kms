# Keys stored in the HSM

Besides the keys it stores in its own database, Eviden KMS can create, use and destroy keys that live in the HSM and never leave it. This page explains how these keys are named and who may create them; the pages below cover authorization, KMIP operations, labels, AES-GCM IVs, running HSM AES keys in the KMS, and rotation.

See [Algorithms supported by each HSM model](algorithm_support.md) for a per-vendor PKCS#11 algorithm and
capability comparison.

The HSM's slot-local object-handle and OAEP hash caches are documented in
[Cache mechanisms](../configuration/object-cache.md#hsm-slot-caches).

![HSM keys live in the HSM; KMS keys are stored wrapped by an HSM key](diagrams/hsm_operations_overview.svg)

## HSM keys

HSM keys are prefixed keys. They are created with a unique identifier that is prefixed by the `hsm` keyword and the
slot number in the form:

```shell
hsm::<slot_number>::<key_identifier>
```

For instance, the key `hsm::1::mykey` is stored in the HSM slot 1 with the identifier `mykey`. Technically, the identifier
is stored in the `LABEL` field of the key object in the HSM.

With HSMs configured in `[[hsm_instances]]` sections, the UID also names the instance: `hsm::<model>::<slot_number>::<key_identifier>` (for example `hsm::softhsm2::0::mykey`); see [Connecting several HSMs](multi_hsm.md).

!!! warning Labels must be unique within a slot
    The PKCS#11 standard does **not** enforce label uniqueness: multiple key objects can share the same `LABEL`
    in the same slot. Eviden KMS however uses the label as the sole key identifier within a slot, so it requires
    labels to be **unique per slot per key type**. If two objects of the same type share a label in the same slot,
    Eviden KMS will return an error when that label is referenced. Always verify that no existing object already
    uses a label before creating a new key with `pkcs11-tool --list-objects`.

!!! info CKA_ID is automatically set by Eviden KMS
    Eviden KMS sets both `CKA_LABEL` and `CKA_ID` (to the same bytes as the label) on every key it creates in
    the HSM.  This conforms to PKCS#11 v2.40 and prevents spurious warnings from tools such as
    `pkcs11-tool --list-objects`.  Keys provisioned externally (via `pkcs11-tool` or the HSM vendor software)
    should also have `CKA_ID` set to match the label bytes if they are intended to be used with Eviden KMS.

Non-prefixed keys are considered KMS keys and are stored in the KMS database.

## HSM admin

The KMS server maintains a list of **HSM admin** users that are allowed to create and destroy
objects directly in the HSM. This is configured with the `hsm_admin` key in `kms.toml`:

```toml
# One or more KMS usernames with HSM admin privileges
hsm_admin = ["alice@example.com", "bob@example.com"]

# Wildcard: any authenticated user becomes an HSM admin
hsm_admin = ["*"]
```

From the command line, pass one `--hsm-admin` flag per username (or a single comma-separated value):

```shell
# Two explicit admins
cosmian_kms --hsm-admin alice@example.com --hsm-admin bob@example.com ...

# Or via environment variable
KMS_HSM_ADMIN=alice@example.com,bob@example.com cosmian_kms ...
```

!!! note Authorization of HSM keys is still managed by the KMS
    Although key material is stored in the HSM, the KMS continues to enforce the standard
    ownership and access-rights model for all other operations (`Encrypt`, `Decrypt`, `Get`, etc.).
    An HSM admin can therefore `grant` these operations to ordinary users, who can then use the
    HSM key without themselves being HSM admins.
    See [HSM keys and authorization](../configuration/authorization.md#hsm-keys-and-authorization) for details.

An HSM admin creates a key that never leaves the HSM, uses it, and destroys it with `ckms`:

```shell
ckms sym keys create --sensitive true --algorithm aes --number-of-bits 256 hsm::0::k
ckms sym encrypt --key-id hsm::0::k --data-encryption-algorithm aes-gcm -o secret.enc secret.txt
ckms sym keys destroy --key-id hsm::0::k
```

## In this section

- [Who can manage and use HSM keys](hsm_authorization.md): who may create, destroy, grant and use HSM keys.
- [KMIP operations on HSM keys](hsm_kmip_operations.md): Create, Destroy, Get, Export, Encrypt, Decrypt and Sign.
- [HSM key labels and tags](tagging.md): how tags are stored in `CKA_LABEL` and found with Locate.
- [AES-GCM IVs with HSM keys](hsm_aes_gcm_iv.md): who generates the IV, by KMS build and HSM.
- [Running HSM AES keys in the KMS](hsm_transport_key.md): `hsm_transport_key`.
- [Rotating HSM keys](../kmip_support/key_rotation/hsm.md): rotate HSM keys with keysets.

To protect the keys stored in the KMS database with an HSM key, see [Protecting KMS keys with an HSM key](hsm_wrapping.md).
