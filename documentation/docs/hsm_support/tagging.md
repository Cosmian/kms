# HSM key labels and tags

Eviden KMS supports storing, discovering, and managing keys directly on Hardware Security Modules (HSMs) via PKCS#11.
To enable key organization, lifecycle management, and discovery across hardware tokens without relying on external databases,
Eviden KMS implements an inline **tag-based labeling** mechanism inside the PKCS#11 `CKA_LABEL` attribute.

This page explains how HSM keys encode application and system tags, how tag-based discovery works via KMIP `Locate`,
and how Eviden KMS maintains backward compatibility with plain PKCS#11 labels.

![ckms tags are stored in the CKA_LABEL of each HSM object and decoded by the KMS](diagrams/tagging_overview.svg)

## Overview

Unlike database-backed keys where metadata and tags are stored in dedicated tables, HSM keys reside entirely on hardware tokens.
PKCS#11 tokens natively expose a single `CKA_LABEL` string per object, but do not provide a native metadata dictionary or tag query API.

Eviden KMS solves this by serializing both the logical identifier and user/system tags into an envelope stored directly in `CKA_LABEL`.
When clients execute operations such as `Locate`, `Get Attributes`, or `Export`, the KMS inspects token objects,
decodes the tagged label, and evaluates tag-based filters.

![HSM tag lookup: Locate, C_FindObjects, label decoding and tag filter](diagrams/tagging_locate-flow.svg)

## Tagged label format

When an HSM key is created or imported with tags (or carries a rotation schedule), Eviden KMS stores in `CKA_LABEL` the prefix `CKTAG1:` followed by the hexadecimal encoding of a binary payload. For the identifier `key-id` and the tag `bench`:

```text
CKTAG1:434b54414731066b65792d6964010562656e6368
```

The payload holds, in order:

1. **Marker**: the bytes `CKTAG1`.
2. **Key identifier**: length-prefixed, the key's logical identifier within the slot.
3. **Tags**: the number of tags, then each tag length-prefixed.
4. **Rotation schedule** (optional): one ASCII string `version:interval_days:anchor:flags`, see [HSM keysets reference](../kmip_support/key_rotation/hsm_keysets_reference.md#cka_label-examples-by-scenario).

When the hex form exceeds the token's `CKA_LABEL` limit, the same payload is stored without hex (`CKTAG1` followed by the raw bytes) if it fits. Worked examples: [CKA_LABEL examples by scenario](../kmip_support/key_rotation/hsm_keysets_reference.md#cka_label-examples-by-scenario).

### Backward compatibility

Eviden KMS maintains strict backward compatibility with existing or externally-provisioned PKCS#11 objects:

- **Tagged labels**: a `CKTAG1:` label is decoded as above. The older JSON form
  `["cosmian-kms-tags-v1", ["tag1", "tag2"], "key_identifier"]` is still read, never written.
- **Legacy plain labels**: If `CKA_LABEL` does not match the marker or is not valid JSON,
  the KMS treats the entire raw byte sequence as a plain UTF-8 string identifier with an empty tag set (`HashSet::new()`).
- **Empty tags optimization**: When a key has neither tags nor a rotation schedule, Eviden KMS stores the raw identifier directly.

## System tags on HSM objects

When keypairs or symmetric keys are created on the HSM, Eviden KMS automatically attaches system tags to distinguish key types:

| System tag | Purpose | Description |
|---|---|---|
| `_kk` | Symmetric key | Automatically attached to AES keys |
| `_sk` | Private key | Automatically attached to asymmetric private keys (RSA, EC, Ed25519) |
| `_pk` | Public key | Automatically attached to asymmetric public keys |

!!! info Keypair generation and system tags
    When generating an asymmetric keypair via PKCS#11 (`C_GenerateKeyPair`), both the private and public key objects
    receive the shared application tags, along with their respective `_sk` and `_pk` system tags.
    This enables clients to independently discover either the private or public half using tag filters.

## Tag-based location (`Locate`)

The KMIP `Locate` operation queries objects based on search criteria.
For HSM stores, `Locate` inspects objects across all configured HSM slots:

1. **Slot enumeration**: The KMS retrieves the list of active slots (`get_available_slot_list`).
2. **Object enumeration**: For each slot, it lists candidate objects (`find(slot_id, HsmObjectFilter::Any)`).
3. **Metadata decoding**: It reads `CKA_LABEL` and decodes the tag set via `deserialize_tagged_label`.
4. **Subset matching**: A candidate matches if and only if **all** requested query tags are present in the object's tag set:

$$\text{requested\_tags} \subseteq \text{object\_tags}$$

If an object matches, its full KMS identifier is returned in the form:

```text
hsm::<slot_id>::<key_identifier>
```

### KMIP Locate example

To locate all HSM keys containing both the `bench` and `disk` tags:

=== "KMIP JSON-TTLV request"

    ```json
    {
      "tag": "Locate",
      "type": "Structure",
      "value": [
        {
          "tag": "Attributes",
          "type": "Structure",
          "value": [
            {
              "tag": "Attribute",
              "type": "Structure",
              "value": [
                {
                  "tag": "VendorIdentification",
                  "type": "TextString",
                  "value": "cosmian"
                },
                {
                  "tag": "AttributeName",
                  "type": "TextString",
                  "value": "tag"
                },
                {
                  "tag": "AttributeValue",
                  "type": "TextString",
                  "value": "[\"bench\",\"disk\"]"
                }
              ]
            }
          ]
        }
      ]
    }
    ```

=== "KMIP JSON-TTLV response"

    ```json
    {
      "tag": "LocateResponse",
      "type": "Structure",
      "value": [
        {
          "tag": "LocatedItems",
          "type": "Integer",
          "value": 1
        },
        {
          "tag": "UniqueIdentifier",
          "type": "TextString",
          "value": "hsm::7::matching"
        }
      ]
    }
    ```

## CLI usage (`ckms`)

The `ckms` command-line client transparently sets and queries tags on HSM objects using the `--tag` flag.

### Creating an HSM key with tags

```bash
# Create an AES-256 key in HSM slot 0 with tags 'bench' and 'disk'
ckms --url "http://127.0.0.1:9998" sym keys create \
    --algorithm aes \
    --number-of-bits 256 \
    --tag bench \
    --tag disk \
    hsm::0::my-tagged-key
```

Create an RSA and an EC key pair with a tag; the private keys also get `_sk` and the public keys `_pk`:

```bash
ckms rsa keys create --size_in_bits 4096 --tag bench hsm::0::my-rsa
ckms ec keys create --curve nist-p384 --tag bench hsm::0::my-ec
```

### Locating keys by tag

```bash
# Locate all keys tagged with 'bench'
ckms --url "http://127.0.0.1:9998" locate --tag bench
```

Locate only the private halves, or only the public halves, of the tagged pairs:

```bash
ckms locate --tag bench --tag _sk
ckms locate --tag bench --tag _pk
```

## Security considerations

- **Tag confidentiality**: Tags are stored in plaintext within the HSM token's `CKA_LABEL`.
  Do not include sensitive information (passwords, PII, secret parameters) in tag values.
- **Label size limits**: PKCS#11 tokens and HSM firmwares impose maximum byte lengths on `CKA_LABEL` (typically between 32 and 255 bytes).
  Keep tag names concise to avoid exceeding token label capacity.
- **Authorization**: Tag discovery respects KMS authorization. Non-admin users only receive identifiers for keys
  on which they have been explicitly granted permissions.
