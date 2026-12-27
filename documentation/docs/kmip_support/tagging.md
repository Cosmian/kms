# Objects Tagging

The Eviden KMS server supports the tagging of objects. Tags are arbitrary strings that can be attached to objects.
Tags can be used to group objects together, and to find objects for most operations, such as export, import, encrypt, decrypt, etc.

In addition, the KMS server will automatically add a system tag to objects based on the object type:

- `_sk`: for a private key
- `_pk`: for a public key
- `_kk`: for a symmetric key
- `_uk`: for a Covercrypt user decryption key
- `_cert`: for a X509 certificate
- `_sd`: for a secret data
- `_oo`: for an opaque object
- `_pgp`: for an OpenPGP key
- `_azure_ekm`: for a key bound to [Azure Managed HSM EKM](#azure-ekm-tag-_azure_ekm)
- `_aws_xks`: for a key created by the [AWS XKS proxy](../integrations/cloud_providers/aws/xks.md) (the `aws-xks` tag is kept as a discovery alias)
- `_vault_transit`, `_vault_transit:<name>`, `_vault_transit_version:<N>`: for keys of the Vault-compatible transit API (SPIRE, Vault auto-unseal); the `vault_transit:<name>` and `vault_transit_version:<N>` tags are kept as aliases
- `_kv`, `_kv::…`: for objects managed by the [Vault-compatible KV secret store](../configuration/secret_backends.md#vault-compatible-kv-secret-store) (see [KV store tags](#kv-store-tags))

Since there is no provision in the KMIP 2.1 specification for tagging (see [Vendor Attributes](vendor_attributes.md)). The Eviden KMS server implements tagging using the following KMIP 2.1 extensions:

1. When `Attributes` are passed as part of the KMIP operation, such as in the `Create`, `Create Key Pair`, `Locate`, `Certify` and `Import` operations,
the tags are passed as `VendorAttributes` with the server's configured vendor identification (default: `cosmian`, configurable via `--vendor-identification` / `KMS_VENDOR_IDENTIFICATION`) and attribute name `tag`.
The value is the serialization of the tags as a JSON array of strings.

2. When unique identifiers are passed as part of the KMIP operation, such as in the `Certify`, `Encrypt`, `Export`, `Decrypt`, `Get`, `Get Attributes`, `Revoke`, and `Destroy` operations,
the tags are in the unique identifier itself as a serialized JSON array e.g. `[ "tag1", "tag2" ]`.

![Tags travel as a VendorAttribute or in the identifier, the KMS adds system tags](diagrams/tagging_overview.svg)

## Example

Export the Symmetric key (tag `_kk`) with user tag `myTag`:

```json
{
  "tag": "Export",
  "type": "Structure",
  "value": [
    {
      "tag": "UniqueIdentifier",
      "type": "TextString",
      "value": "[\"_kk\",\"myTag\"]"
    },
    {
      "tag": "KeyFormatType",
      "type": "Enumeration",
      "value": "AsRegistered"
    }
  ]
}
```

## User tags and system tags

A tag starting with `_` is a system tag: only the server sets it. What happens to a `_`-prefixed tag supplied by a client depends on the operation:

|Operation|`_`-prefixed tag supplied by the client|
|---|---|
|`Create`, `Create Key Pair`, `Derive Key`, `Certify`|The request is refused (an empty tag too)|
|`Add Attribute`, `Set Attribute`, `Modify Attribute`|The request is refused (an empty tag too)|
|`Import`, `Register`, `Create Split Key`|The tag is dropped, the other tags are kept|

`Import` and `Register` drop system tags instead of refusing them so that an exported object, which carries its system tags, can be imported again. The server then recomputes the system tags of the imported object.

## Where tags are stored

The database keeps the tags of each object in a tag index (the `tags` table on the SQL backends). The index is authoritative: `Locate`, `Get Attributes`, `Export` and the server's own lookups read it.

The stored attributes of an object also hold a copy of its tags, in the `(vendor identification, "tag")` vendor attribute, so that a KMS of the previous version can still read them after a downgrade. Every tag change rewrites this copy from the index. A copy written by an older KMS can be stale or missing; the server does not use it, except for Redis-Findex records written before the index held tags.

## Certificate serial number tag: `_serial=<HEX>`

In addition to `_cert`, every X.509 certificate carries a system tag `_serial=<SERIAL_IN_UPPERCASE_HEX>`,
computed by the server from the certificate DER (the format of `openssl x509 -noout -serial`), for example `_serial=0A1B2C3D`.
It lets you locate a certificate by its serial number without any KMIP knowledge:

```bash
ckms locate --tag _serial=0A1B2C3D
```

- **When it is set**: on `Certify`, `ReCertify`, `Import` and `Register` of a certificate, including the leaf and chain certificates of a PKCS#12 import.
- **Client values never win**: a `_serial=` tag supplied on `Import`, `Register` or PKCS#12 import is dropped, and one supplied on `Certify` is rejected (user tags cannot start with `_`); the tag inherited by a renewed certificate (`ReCertify`) is replaced by the value computed from the new certificate.
- **Not unique**: a serial number is unique only per issuer. The same tag can match certificates issued by different CAs; combine it with other tags or attributes to narrow the result.
- **Unrelated to enrollment**: this tag is distinct from the internal `_enrolled_serial:<CA_UID>:<HEX>` tag used by certificate enrollment.

### Certificates created before this tag existed

On the first start after an upgrade, the server tags the existing certificates (those carrying `_cert`) once, on every database backend
(SQLite, PostgreSQL, MySQL/MariaDB and Redis-Findex). Existing tags are kept. Completion is recorded by the
`certificate_serial_tag_backfilled` marker (a row of the [`parameters` table](../configuration/database/tables.md) on the SQL backends,
a key on Redis-Findex), so the scan runs only once; an interrupted run is retried at the next start.

![First start after an upgrade: tag existing certificates with _serial](diagrams/tagging_serial-backfill.svg)

A certificate whose DER cannot be parsed is skipped and stays without a `_serial=` tag. On every backend a warning
is logged when the stored object cannot be deserialized (see the [log reference](../configuration/log-reference.md)).

The backfill runs once, at the first start of an upgraded server. During a rolling upgrade, upgrade every node before the first upgraded node starts; a certificate created by a not-yet-upgraded node after the marker is written stays untagged.

## Azure EKM tag: `_azure_ekm`

The server stamps `_azure_ekm` on a key when the Azure EKM endpoints `/metadata`, `/wrapkey` and `/unwrapkey` use it (on the private key of an RSA pair), and carries it to the keys that replace it on rotation. It is a protected system tag: clients cannot set it.

A key is also treated as bound to Azure EKM when it already holds an access grant for a `*.managedhsmclient.azure.net` client certificate, so keys registered before the tag existed need no migration.

A key bound to Azure EKM that was retired by rotation (deactivated, no revocation reason) cannot be destroyed until it is explicitly revoked, because data Azure wrapped under it can no longer be unwrapped once it is destroyed.

## KV store tags

The KV secret store marks the `SecretData` objects it manages with system tags in the `_kv` family. They are set by the server only: a `_`-prefixed tag supplied by a client is rejected on `Create` and stripped on `Import`, so a client cannot forge them.

|Tag|Set on|Purpose|
|---|---|---|
|`_kv`|every KV object (metadata and versions)|Marks the object as KV-managed|
|`_kv::metadata`|metadata objects|Lists the paths visible to a caller|
|`_kv::meta::<path>`|a path's metadata object|Finds the metadata object of `<path>`|
|`_kv::version::<path>::<version>`|a version object|Finds version `<version>` of `<path>`|
|`_kv::ttl-active::<hash>`|live versions with a TTL|Lets the TTL sweep visit only these versions. `<hash>` is derived from the server's [internal key](../configuration/secret_backends.md#internal-record-identifiers), so it cannot be guessed|

The longest tag must fit in a `VARCHAR(255)` column, which bounds the KV path length (the server refuses longer paths).
