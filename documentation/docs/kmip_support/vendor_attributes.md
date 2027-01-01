# Vendor Attributes (Eviden custom attributes)

A KMIP Vendor Attribute is a `(Vendor Identification, Attribute Name, Attribute Value)` triple
([KMIP 2.1 §4.60](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.html)).
The Eviden KMS uses vendor attributes for the data that KMIP 2.1 has no attribute for: some are
operation parameters the server consumes, others are stored on the object.

![Vendor attributes: consumed by operations or stored on objects](diagrams/vendor_attributes_overview.svg)

## Why the KMS needs vendor attributes

KMIP 2.1 defines a fixed set of attributes. Every piece of data the KMS needs outside that set
travels as a vendor attribute, for one of three reasons.

**1. Operation parameters KMIP has no field for.** `Certify` has no field for an X.509 extension
file or a requested validity (`x509-extension`, `requested_validity_days`). Covercrypt access
structures, access policies and rekey actions have none either (`cover_crypt_*`), nor do the OpenPGP
User ID (`pgp-user-id`) and the key that wraps a new object at creation (`wrapping_key_id`). Most of
these are read by the server during the operation and removed before the object is stored.

**2. Server bookkeeping that must travel with the object and that clients must not rewrite.** The
split-key source and share wrapping key, the database row binding (`x-cosmian-stored-uid`) and the
HSM distribution markers (`hsm-bound`, `derivation-counter`, `derivation-label`) are trusted by later
operations. KMIP's free-text attributes do not fit: Description (§4.19) and Comment (§4.9) are "used
for descriptive purposes only" and "not used for policy enforcement", and a client can modify them.
The KMS instead decides which vendor attributes are server-owned (see
[How operations treat vendor attributes](#how-operations-treat-vendor-attributes)).

**3. Searchable labels.** KMIP 2.1 has no tagging attribute, so tags are one vendor attribute
(`tag`) whose value is a JSON array of strings. See [Objects Tagging](tagging.md).

## Vendor identification

Most attributes use the server's configured vendor identification: `cosmian` by default, set with
`--vendor-identification`, the `KMS_VENDOR_IDENTIFICATION` environment variable or the
`vendor_identification` configuration field (see [Server CLI](../configuration/server_cli.md)).

!!! note "Attributes with a fixed vendor identification"
    `x-cosmian-crypto-officer-ceremony`, `x-cosmian-split-key-source`, `x-cosmian-share-wrapping-key`,
    `x-cosmian-stored-uid` and `x-cosmian-disabled` always use the vendor identification `cosmian`,
    whatever the configuration.

    The HSM distribution markers (`hsm-bound`, `derivation-counter`, `derivation-label`) use the
    configured vendor identification: only that one is server-owned. On a server configured with
    `acme`, `acme/hsm-bound` is refused on edit, and `cosmian/hsm-bound` is an ordinary client
    attribute that the server neither reads nor protects.

KMIP 2.1 §4.60 reserves the vendor identifications `x` and `y` for KMIP 1.x custom attributes. The
KMS stores the custom attributes of KMIP 1.4 requests (`x-` and `y-` names) under the vendor
identification `KMIP1`, with their full name.

## Reference

Columns:

- **Set by**: who puts the attribute in a request or on an object.
- **Stored on the object**: whether the attribute is kept after the operation.
- **Client may set**: whether a client request carrying it is accepted.
- **Build**: `all`, or `non-FIPS` when the feature exists only with `--features non-fips`.

### Tagging

| Attribute name | Value | Set by | Stored on the object | Client may set | Build | Why a vendor attribute | Details |
|---|---|---|---|---|---|---|---|
| `tag` | TextString, JSON array of strings | client (`--tag`); the server adds `_`-prefixed system tags | yes, in the `tags` table; returned by Get Attributes only when `tag` is requested explicitly | yes, except `_`-prefixed system tags | all | KMIP 2.1 has no tagging attribute. | [Objects Tagging](tagging.md) |

### Certificates

| Attribute name | Value | Set by | Stored on the object | Client may set | Build | Why a vendor attribute | Details |
|---|---|---|---|---|---|---|---|
| `x509-extension` | ByteString, OpenSSL configuration file with a `v3_ca` section | client (`ckms certificates certify --certificate-extensions`) | no, consumed by Certify | yes | all | Certify has no field for an X.509 extension file. | [Certify](_certify.md) |
| `requested_validity_days` | Integer, days; 365 when absent | client (`ckms certificates certify --days`) | no, consumed by Certify | yes | all | Certify has no field for a requested validity. | [Certify](_certify.md) |

### Wrapping

| Attribute name | Value | Set by | Stored on the object | Client may set | Build | Why a vendor attribute | Details |
|---|---|---|---|---|---|---|---|
| `wrapping_key_id` | TextString, wrapping key UID | client (`--wrapping-key-id`); Re-Key, for objects wrapped by the rotated key | no, consumed when the object is wrapped, and by NIST800-108-C Derive Key as the distribution key (refused when the base key is not an HSM key) | yes | all | Create has no field naming the key that wraps the new object. | [Creating and using wrapped keys](../hsm_support/hsm_wrapped_keys.md) |
| `aad` | ByteString, AES-GCM additional authenticated data | client library only (`Attributes::add_aad`, `Attributes::remove_aad` in `cosmian_kmip`) | no; the server never reads it | yes | all | KMIP 2.1 key wrapping data has no field for AES-GCM additional data. | — |
| `x-cosmian-stored-uid` (vendor `cosmian`) | TextString, database row UID | server only | inside the plaintext wrapped by the server key encryption key; removed on unwrap | no | all | The row binding must sit inside the wrapped key block, and KMIP has no attribute for it. | [Database tables](../configuration/database/tables.md) |

### OpenPGP

| Attribute name | Value | Set by | Stored on the object | Client may set | Build | Why a vendor attribute | Details |
|---|---|---|---|---|---|---|---|
| `pgp-user-id` | TextString, OpenPGP User ID | client (`ckms pgp keys create --user-id`) | yes | yes | non-FIPS | KMIP 2.1 has no OpenPGP User ID attribute. | [OpenPGP](../integrations/gnupg/openpgp.md) |

### HSM

| Attribute name | Value | Set by | Stored on the object | Client may set | Build | Why a vendor attribute | Details |
|---|---|---|---|---|---|---|---|
| `hsm-label` | TextString, PKCS#11 `CKA_LABEL` | server, from the HSM key metadata | no, built each time an HSM key is read | no effect (not stored) | all | KMIP 2.1 has no attribute for a PKCS#11 label. | [KMIP operations on HSM keys](../hsm_support/hsm_kmip_operations.md) |
| `hss-parameters` | TextString, HSS levels top to bottom, comma separated, each `<LMS type>/<LM-OTS type>` (e.g. `LMS_SHA256_M32_H5/LMOTS_SHA256_N32_W8`), 1 to 8 levels | client, in CreateKeyPair `HSS_LMS` on an `hsm::` private key id | no, consumed by CreateKeyPair (the HSM keeps the parameter set) | yes | non-FIPS | KMIP 2.1 has no attribute for an HSS/LMS parameter set. | [HSS/LMS](../certifications_and_compliance/cryptographic_algorithms/algorithms.md#hsslms--stateful-hash-based-signature-verification) |

### HSM key distribution

| Attribute name | Value | Set by | Stored on the object | Client may set | Build | Why a vendor attribute | Details |
|---|---|---|---|---|---|---|---|
| `hsm-bound` | Boolean `true` | server, on NIST800-108-C Derive Key; kept as sent on Create, Create Key Pair, Derive Key, Certify, Import and Register | yes | only at Create, Create Key Pair, Derive Key, Certify, Import and Register; Set, Add, Modify and Delete Attribute are refused | all | The server must stamp it and refuse client rewrites. | [HSM key derivation and distribution](../hsm_support/hsm_key_derivation_distribution.md) |
| `derivation-counter` | LongInteger | same as `hsm-bound` | yes | same as `hsm-bound` | all | The server must stamp it and refuse client rewrites. | same |
| `derivation-label` | ByteString, at most 64 bytes, no `0x00` byte | same as `hsm-bound` | yes | same as `hsm-bound` | all | The server must stamp it and refuse client rewrites. | same |

The client-rewrite protection of these three attributes holds with the default vendor
identification `cosmian`.

### Key ceremony

| Attribute name | Value | Set by | Stored on the object | Client may set | Build | Why a vendor attribute | Details |
|---|---|---|---|---|---|---|---|
| `x-cosmian-crypto-officer-ceremony` (vendor `cosmian`) | TextString `"true"` | client (`ckms sym keys create-split-key --ceremony`, `ckms access-rights crypto-officer create-split-key`); the server copies it to each share | yes | yes; it grants no privilege | all | KMIP 2.1 has no attribute marking a ceremony split. | [Key ceremony](../configuration/authorization/key_ceremony.md) |
| `x-cosmian-split-key-source` (vendor `cosmian`) | TextString, source key UID | server only, on each share | yes | no | all | JoinSplitKey must trust it, so clients cannot set it. | same |
| `x-cosmian-share-wrapping-key` (vendor `cosmian`) | TextString, ceremony wrapping key UID | server only, when `ceremony_wrapping_key_id` is configured | yes | no | all | JoinSplitKey must trust it, so clients cannot set it. | same |

### Key disable

| Attribute name | Value | Set by | Stored on the object | Client may set | Build | Why a vendor attribute | Details |
|---|---|---|---|---|---|---|---|
| `x-cosmian-disabled` (vendor `cosmian`) | Boolean `true` | server only: `POST /keys/disable` (`ckms sym keys disable`, likewise under `rsa`, `ec`, `pqc` and `cc`) sets it, `POST /keys/enable` (`ckms sym keys enable`) removes it | yes; the server also adds the `_disabled` system tag so Locate by tag finds disabled keys | no | all | The block must be reversible, and the KMIP 2.1 states it could reuse (Deactivated, Compromised) are not. | [Disabling a key](../configuration/authorization/key_disable.md) |

### Covercrypt

| Attribute name | Value | Set by | Stored on the object | Client may set | Build | Why a vendor attribute | Details |
|---|---|---|---|---|---|---|---|
| `cover_crypt_access_structure` | ByteString, JSON access structure | client (`ckms cc keys create-master-key-pair`) | no, removed before the master keys are stored | yes | non-FIPS | Create Key Pair has no field for a Covercrypt access structure. | [Attributes Extensions](attributes.md) |
| `cover_crypt_access_policy` | ByteString, UTF-8 boolean access policy | client (`ckms cc keys create-user-key`) | yes, on the user decryption key | yes | non-FIPS | KMIP 2.1 has no attribute for a Covercrypt access policy. | [Attributes Extensions](attributes.md) |
| `cover_crypt_attributes` | ByteString, JSON array of qualified attributes | client, in Locate requests for user decryption keys | no, Locate filter only | yes | non-FIPS | Locate has no field for Covercrypt attributes. | [Attributes Extensions](attributes.md) |
| `cover_crypt_rekey_action` | ByteString, JSON rekey action | client (`ckms cc keys rekey`, `ckms cc keys prune`) | no, Re-Key Key Pair parameter | yes | non-FIPS | Re-Key Key Pair has no field for a Covercrypt rekey action. | [Re-Key Key Pair](key_rotation/_re-key_key_pair.md) |

## How operations treat vendor attributes

- **Create, Create Key Pair, Derive Key, Certify, Import, Register** refuse server-owned vendor attributes
  with the error `the custom attribute <vendor>/<name> is server-owned and cannot be set by a client`.
  `hsm-bound`, `derivation-counter` and `derivation-label` are the exception: they are accepted and
  stored as sent, so that distribution artifacts can be imported.
- **Set Attribute, Add Attribute, Modify Attribute, Delete Attribute** refuse server-owned vendor
  attributes. Edits of `tag` keep the `_` system tags. Add Attribute refuses a second instance of
  the same `(vendor, name)`, except under the vendor identification `KMIP1`.
- **Delete Attribute of every vendor attribute** (attribute reference `VendorExtension`) removes the
  client vendor attributes and keeps the server-owned ones and `tag`. It succeeds when only those
  are left, and fails with `Attribute_Not_Found` only when the object carries no vendor attribute
  other than its `_` system tags.
- **Get Attributes** returns every vendor attribute except `tag`, which is returned only when it is
  requested explicitly.
- **Locate** filters on the vendor attributes of the request, with at most 32 tags per request.
- **KMIP 1.4 clients** send custom attributes, stored under the vendor identification `KMIP1`;
  `y-` names under `KMIP1` are server-owned. Certify reads `y-<vendor identification>::x509-extension`
  as `x509-extension` (see [Certify](_certify.md)). A KMIP 2.1 vendor attribute is returned to a KMIP 1.4
  client as the custom attribute `y-<vendor>::<name>`.
