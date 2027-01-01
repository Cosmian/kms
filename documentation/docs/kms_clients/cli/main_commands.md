
##  ckms

Command Line Interface used to manage the Cosmian KMS server.

If any assistance is needed, please either visit the Cosmian technical documentation at https://docs.cosmian.com
or contact the Cosmian support team on Discord https://discord.com/invite/7kPMNtHpnz


### Usage
`ckms <subcommand> [options]`
### Arguments
`--conf-path [-c] <CONF_PATH>` Configuration file location

`--url <URL>` The URL of the KMS

`--print-json <PRINT_JSON>` Output the KMS JSON KMIP request and response. This is useful to understand JSON POST requests and responses required to programmatically call the KMS on the `/kmip/2_1` endpoint

Possible values:  `"true", "false"`

`--accept-invalid-certs <ACCEPT_INVALID_CERTS>` Allow to connect using a self-signed cert or untrusted cert chain

Possible values:  `"true", "false"`

`--header [-H] <NAME: VALUE>` Add a custom HTTP header to every request sent to the KMS server.

`--proxy-url <PROXY_URL>` The proxy URL:

  - e.g., `https://secure.example` for an HTTP proxy
  - e.g., `socks5://192.168.1.1:9000` for a SOCKS proxy

`--proxy-basic-auth-username <PROXY_BASIC_AUTH_USERNAME>` Set the Proxy-Authorization header username using Basic auth.

`--proxy-basic-auth-password <PROXY_BASIC_AUTH_PASSWORD>` Set the Proxy-Authorization header password using Basic auth.

`--proxy-custom-auth-header <PROXY_CUSTOM_AUTH_HEADER>` Set the Proxy-Authorization header to a specified value.

`--proxy-exclusion-list <PROXY_EXCLUSION_LIST>` The No Proxy exclusion list to this Proxy


### Subcommands

**`audit`** [[1]](#1-ckms-audit)  Inspect and verify the tamper-evident KMS audit log

**`events`** [[2]](#2-ckms-events)  Manage key lifecycle event notifications (webhooks); Crypto Officers only

**`access-rights`** [[3]](#3-ckms-access-rights)  Manage the users' access rights to the cryptographic objects

**`attributes`** [[4]](#4-ckms-attributes)  Get/Set/Delete/Modify the KMIP object attributes

**`azure`** [[5]](#5-ckms-azure)  Support for Azure specific interactions

**`aws`** [[6]](#6-ckms-aws)  Support for AWS specific interactions

**`bench`** [[7]](#7-ckms-bench)  Run benchmarks using criterion for statistical analysis.

**`cc`** [[8]](#8-ckms-cc)  Manage Covercrypt keys and policies. Rotate attributes. Encrypt and decrypt data

**`fpe`** [[9]](#9-ckms-fpe)  Manage FPE keys and perform FPE encryption/decryption through KMIP Encrypt/Decrypt

**`pqc`** [[10]](#10-ckms-pqc)  Manage post-quantum keys (ML-KEM, ML-DSA, Hybrid KEM, SLH-DSA). Encrypt, decrypt, encapsulate, decapsulate, sign, and verify (also HSS/LMS signatures)

**`pgp`** [[11]](#11-ckms-pgp)  Create, import, export and use `OpenPGP` keys (non-FIPS builds only)

**`tokenize`** [[12]](#12-ckms-tokenize)  Anonymization utilities: hash, noise, word masking, pattern masking, aggregation, and scaling

**`certificates`** [[13]](#13-ckms-certificates)  Manage certificates. Create, import, destroy and revoke. Encrypt and decrypt data

**`cng`** [[14]](#14-ckms-cng)  Manage the Windows CNG Key Storage Provider (KSP)

**`derive-key`** [[15]](#15-ckms-derive-key)  Derive a new key from an existing key

**`ec`** [[16]](#16-ckms-ec)  Manage elliptic curve keys. Encrypt and decrypt data using ECIES

**`google`** [[17]](#17-ckms-google)  Manage google elements. Handle key pairs and identities from Gmail API

**`kv`** [[18]](#18-ckms-kv)  Read and write secrets in the Vault KV v2-compatible store

**`ssh`** [[19]](#19-ckms-ssh)  Sign OpenSSH user certificates with a KMS-managed SSH CA

**`password`** [[20]](#20-ckms-password)  Generate a random password using the KMS

**`locate`** [[21]](#21-ckms-locate)  Locate cryptographic objects inside the KMS

**`archive`** [[22]](#22-ckms-archive)  Archive an object (KMIP Archive): the server records an Archive Date

**`recover`** [[23]](#23-ckms-recover)  Recover an archived object (KMIP Recover): the server deletes its Archive Date

**`login`** [[24]](#24-ckms-login)  Login to the KMS server identity provider.

**`logout`** [[25]](#25-ckms-logout)  Logout from the Identity Provider

**`hash`** [[26]](#26-ckms-hash)  Hash arbitrary data.

**`inventory`** [[27]](#27-ckms-inventory)  Export the inventory of the keys and certificates managed by the KMS

**`mac`** [[28]](#28-ckms-mac)  MAC utilities: compute or verify a MAC value.

**`rng`** [[29]](#29-ckms-rng)  RNG utilities: retrieve random bytes or seed RNG

**`server`** [[30]](#30-ckms-server)  Server-related commands

**`rsa`** [[31]](#31-ckms-rsa)  Manage RSA keys. Encrypt and decrypt data using RSA keys

**`opaque-object`** [[32]](#32-ckms-opaque-object)  Create, import, export, revoke and destroy Opaque Objects

**`pkcs11`** [[33]](#33-ckms-pkcs11)  Verify PKCS#11 shared library integration

**`secret-data`** [[34]](#34-ckms-secret-data)  Create, import, export and destroy secret data

**`sym`** [[35]](#35-ckms-sym)  Manage symmetric keys. Encrypt and decrypt data

**`vault`** [[36]](#36-ckms-vault)  Vault-compatible `AppRole` identity management

**`tsp`** [[37]](#37-ckms-tsp)  Time-stamp data with the KMS Timestamping Authority (RFC 3161), or verify a time-stamp

**`cms`** [[38]](#38-ckms-cms)  Sign and verify CMS `SignedData`, envelope and open CMS `EnvelopedData` (RFC 5652)

**`markdown`** [[39]](#39-ckms-markdown)  Regenerate the CLI documentation in Markdown format

**`configure`** [[40]](#40-ckms-configure)  Configure the KMS CLI (create ckms.toml)

---

## 1 ckms audit

Inspect and verify the tamper-evident KMS audit log

### Usage
`ckms audit <subcommand>`

### Subcommands

**`export`** [[1.1]](#11-ckms-audit-export)  Export audit events to stdout (JSON lines or CEF v27 format)

**`verify`** [[1.2]](#12-ckms-audit-verify)  Verify the SHA-256 hash chain of the audit file

---

## 1.1 ckms audit export

Export audit events to stdout (JSON lines or CEF v27 format)

### Usage
`ckms audit export [options]`
### Arguments
`--path [-p] <PATH>` Path to a JSONL audit log file (`export`), or a file or directory (`verify`). Used only when no source argument is given: falls back to `KMS_AUDIT_FILE_PATH`

`--audit-postgres-url <AUDIT_POSTGRES_URL>` `PostgreSQL` connection URL for the audit database, as an alternative to `--path`. Used only when no source argument is given: falls back to `KMS_AUDIT_POSTGRES_URL`

`--audit-instance-id <AUDIT_INSTANCE_ID>` Restrict a `--audit-postgres-url` source to a single KMS instance's chain. Omit to read every instance present in the database

`--since <SINCE>` Only export events at or after this RFC 3339 timestamp (e.g. `2024-01-15T00:00:00Z`)

`--format <FORMAT>` Output format: `json` (default) or `cef`

Possible values:  `"json", "cef"` [default: `"json"`]

`--kms-version <KMS_VERSION>` KMS version string to embed in CEF headers (e.g. "5.0.0"). Defaults to the current binary version



---

## 1.2 ckms audit verify

Verify the SHA-256 hash chain of the audit file

### Usage
`ckms audit verify [options]`
### Arguments
`--path [-p] <PATH>` Path to a JSONL audit log file (`export`), or a file or directory (`verify`). Used only when no source argument is given: falls back to `KMS_AUDIT_FILE_PATH`

`--audit-postgres-url <AUDIT_POSTGRES_URL>` `PostgreSQL` connection URL for the audit database, as an alternative to `--path`. Used only when no source argument is given: falls back to `KMS_AUDIT_POSTGRES_URL`

`--audit-instance-id <AUDIT_INSTANCE_ID>` Restrict a `--audit-postgres-url` source to a single KMS instance's chain. Omit to read every instance present in the database

`--verbose <VERBOSE>` Print a summary line for every event even when the chain is valid

Possible values:  `"true", "false"` [default: `"false"`]

`--prev-hash <PREV_HASH>` `row_hash` (64 hex characters) of the last event of the preceding segment; seeds the
chain so a rotated file that does not start at the genesis can be verified.
Applies to a single `--path` file only.

`--checkpoint-key <CHECKPOINT_KEY>` PEM public key(s) of the checkpoint signing key (`--audit-signing-key` on the server).
Repeat the flag to accept every key used across signing-key rotations: a checkpoint is
valid if any key verifies it. Verifies every `audit:checkpoint` event: its signature,
the head it anchors, and its RFC 3161 token.

`--tsa-ca <TSA_CA>` PEM file with the trusted time-stamping authority CA certificate(s). Without it a
checkpoint's RFC 3161 token is only checked against the signature it covers, not
against a TSA identity.




---

## 2 ckms events

Manage key lifecycle event notifications (webhooks); Crypto Officers only

### Usage
`ckms events <subcommand>`

### Subcommands

**`subscribe`** [[2.1]](#21-ckms-events-subscribe)  Subscribe a webhook to key lifecycle events

**`list`** [[2.2]](#22-ckms-events-list)  List the subscriptions

**`unsubscribe`** [[2.3]](#23-ckms-events-unsubscribe)  Delete a subscription and its dead letters

**`dead-letters`** [[2.4]](#24-ckms-events-dead-letters)  Manage the events that could not be delivered

---

## 2.1 ckms events subscribe

Subscribe a webhook to key lifecycle events

### Usage
`ckms events subscribe [options]`
### Arguments
`--url <URL>` HTTPS URL receiving the signed `CloudEvents`

`--event-type <EVENT_TYPE>` Only these events (`created`, `activated`, `rotated`, `revoked`, `destroyed`, `expiring`). Default: all

`--object-type <OBJECT_TYPE>` Only objects of this KMIP type, e.g. `SymmetricKey` or `Certificate`. Default: all

`--tag [-t] <TAG>` Only objects carrying all these tags



---

## 2.2 ckms events list

List the subscriptions

### Usage
`ckms events list`


---

## 2.3 ckms events unsubscribe

Delete a subscription and its dead letters

### Usage
`ckms events unsubscribe [options] <ID>
`
### Arguments
` <ID>` The identifier, as shown by the `list` command



---

## 2.4 ckms events dead-letters

Manage the events that could not be delivered

### Usage
`ckms events dead-letters <subcommand>`

### Subcommands

**`list`** [[2.4.1]](#241-ckms-events-dead-letters-list)  List the undelivered events, newest first (at most the 1000 most recent)

**`delete`** [[2.4.2]](#242-ckms-events-dead-letters-delete)  Delete one undelivered event

---

## 2.4.1 ckms events dead-letters list

List the undelivered events, newest first (at most the 1000 most recent)

### Usage
`ckms events dead-letters list`


---

## 2.4.2 ckms events dead-letters delete

Delete one undelivered event

### Usage
`ckms events dead-letters delete [options] <ID>
`
### Arguments
` <ID>` The identifier, as shown by the `list` command





---

## 3 ckms access-rights

Manage the users' access rights to the cryptographic objects

### Usage
`ckms access-rights <subcommand>`

### Subcommands

**`grant`** [[3.1]](#31-ckms-access-rights-grant)  Grant another user one or multiple access rights to an object

**`revoke`** [[3.2]](#32-ckms-access-rights-revoke)  Revoke another user one or multiple access rights to an object

**`list`** [[3.3]](#33-ckms-access-rights-list)  List the access rights granted on an object to other users

**`owned`** [[3.4]](#34-ckms-access-rights-owned)  List the objects owned by the calling user

**`obtained`** [[3.5]](#35-ckms-access-rights-obtained)  List the access rights obtained by the calling user

**`crypto-officer`** [[3.6]](#36-ckms-access-rights-crypto-officer)  Query or manage the Crypto Officer role

---

## 3.1 ckms access-rights grant

Grant another user one or multiple access rights to an object

### Usage
`ckms access-rights grant [options] <USER>
 <OPERATIONS>...
`
### Arguments
` <USER>` The user identifier to allow

`--object-uid [-i] <OBJECT_UID>` The object unique identifier stored in the KMS

` <OPERATIONS>` The operations to grant (`create`, `get`, `encrypt`, `decrypt`, `import`, `revoke`, `locate`, `rekey`, `destroy`, `get_attributes`, `certify`)



---

## 3.2 ckms access-rights revoke

Revoke another user one or multiple access rights to an object

### Usage
`ckms access-rights revoke [options] <USER>
 <OPERATIONS>...
`
### Arguments
` <USER>` The user to revoke access to

`--object-uid [-i] <OBJECT_UID>` The object unique identifier stored in the KMS

` <OPERATIONS>` The operations to revoke (`create`, `get`, `encrypt`, `decrypt`, `import`, `revoke`, `locate`, `rekey`, `destroy`, `certify`)



---

## 3.3 ckms access-rights list

List the access rights granted on an object to other users

### Usage
`ckms access-rights list [options] <OBJECT_UID>
`
### Arguments
` <OBJECT_UID>` The object unique identifier



---

## 3.4 ckms access-rights owned

List the objects owned by the calling user

### Usage
`ckms access-rights owned`


---

## 3.5 ckms access-rights obtained

List the access rights obtained by the calling user

### Usage
`ckms access-rights obtained`


---

## 3.6 ckms access-rights crypto-officer

Query or manage the Crypto Officer role

### Usage
`ckms access-rights crypto-officer <subcommand>`

### Subcommands

**`status`** [[3.6.1]](#361-ckms-access-rights-crypto-officer-status)  Print the current Crypto Officer role configuration and ceremony activation status

**`create-split-key`** [[3.6.2]](#362-ckms-access-rights-crypto-officer-create-split-key)  Create a ceremony split key (one share per configured CO) and distribute shares

**`activate`** [[3.6.3]](#363-ckms-access-rights-crypto-officer-activate)  Activate the Crypto Officer role via a split-key ceremony

**`disable`** [[3.6.4]](#364-ckms-access-rights-crypto-officer-disable)  Disable an active Crypto Officer ceremony (requires active Crypto Officer privileges)

---

## 3.6.1 ckms access-rights crypto-officer status

Print the current Crypto Officer role configuration and ceremony activation status

### Usage
`ckms access-rights crypto-officer status`


---

## 3.6.2 ckms access-rights crypto-officer create-split-key

Create a ceremony split key (one share per configured CO) and distribute shares

### Usage
`ckms access-rights crypto-officer create-split-key [options]`
### Arguments
`--key-id [-k] <KEY_ID>` Optional custom base UID for the ceremony key. Shares will be named `<uid>#1`, `<uid>#2`, … for human-friendly lookup. If omitted, the server assigns a UUID automatically



---

## 3.6.3 ckms access-rights crypto-officer activate

Activate the Crypto Officer role via a split-key ceremony

### Usage
`ckms access-rights crypto-officer activate [options] <SHARE_IDS>...
`
### Arguments
` <SHARE_IDS>` UIDs of all n split-key shares (all shares from the ceremony key must be provided)



---

## 3.6.4 ckms access-rights crypto-officer disable

Disable an active Crypto Officer ceremony (requires active Crypto Officer privileges)

### Usage
`ckms access-rights crypto-officer disable [options]`
### Arguments
`--target-user <EMAIL>` The email of the active CO to revoke. If omitted, the caller self-revokes





---

## 4 ckms attributes

Get/Set/Delete/Modify the KMIP object attributes

### Usage
`ckms attributes <subcommand>`

### Subcommands

**`get`** [[4.1]](#41-ckms-attributes-get)  Get the KMIP object attributes and tags.

**`set`** [[4.2]](#42-ckms-attributes-set)  Set the KMIP object attributes.

**`delete`** [[4.3]](#43-ckms-attributes-delete)  Delete the KMIP object attributes.

**`modify`** [[4.4]](#44-ckms-attributes-modify)  Modify existing KMIP object attributes.

---

## 4.1 ckms attributes get

Get the KMIP object attributes and tags.

### Usage
`ckms attributes get [options]`
### Arguments
`--id [-i] <ID>` The unique identifier of the cryptographic object. If not specified, tags should be specified

`--tag [-t] <TAG>` Tag to use to retrieve the key when no key id is specified. To specify multiple tags, use the option multiple times

`--attribute [-a] <ATTRIBUTE>` The KMIP attribute to retrieve.
To specify multiple attributes, use the option multiple times.
If not specified, all possible attributes are returned.
To retrieve the tags, use `Tag` as an attribute value.

`--link-type [-l] <LINK_TYPE>` Filter on retrieved links. Only if KMIP tag `LinkType` is used in `attribute` parameter.
To specify multiple attributes, use the option multiple times.
If not specified, all possible link types are returned.

Possible values:  `"certificate", "public-key", "private-key", "derivation-base-object", "derived-key", "replacement-object", "replaced-object", "parent", "child", "previous", "next", "pkcs12-certificate", "pkcs12-password", "wrapping-key"`

`--output-file [-o] <OUTPUT_FILE>` An optional file where to export the attributes.
The attributes will be in JSON TTLV format.



---

## 4.2 ckms attributes set

Set the KMIP object attributes.

### Usage
`ckms attributes set [options]`
### Arguments
`--id [-i] <ID>` The unique identifier of the cryptographic object. If not specified, tags should be specified

`--tag [-t] <TAG>` Tag to use to retrieve the key when no key id is specified. To specify multiple tags, use the option multiple times

`--activation-date [-d] <ACTIVATION_DATE>` Set the activation date of the key. Unix time in seconds (UTC)

`--deactivation-date <DEACTIVATION_DATE>` Set the deactivation date of the key. Unix time in seconds (UTC). Once it has passed, the object becomes Deactivated and can no longer protect data

`--key-usage [-u] <KEY_USAGE>` The key usage. Add multiple times to specify multiple key usages

Possible values:  `"sign", "verify", "encrypt", "decrypt", "wrap-key", "unwrap-key", "mac-generate", "mac-verify", "derive-key", "key-agreement", "certificate-sign", "crl-sign", "authenticate", "unrestricted"`

`--public-key-id <PUBLIC_KEY_ID>` The link to the corresponding public key id if any

`--private-key-id <PRIVATE_KEY_ID>` The link to the corresponding private key id if any

`--certificate-id <CERTIFICATE_ID>` The link to the corresponding certificate id if any

`--p12-id <PKCS12_CERTIFICATE_ID>` The link to the corresponding PKCS12 certificate id if any

`--p12-pwd <PKCS12_PASSWORD_CERTIFICATE>` The link to the corresponding PKCS12 password certificate if any

`--parent-id <PARENT_ID>` The link to the corresponding parent id if any

`--child-id <CHILD_ID>` The link to the corresponding child id if any

`--name <NAME>` The name of the object (standard KMIP Name attribute). The name is stored as an `UninterpretedTextString` by default

`--sensitive <SENSITIVE>` The Sensitive attribute (True/False). When set to True the object value can only be retrieved wrapped. Setting it to False permanently clears the server-managed Always Sensitive attribute (KMIP 2.1 §4.3)

Possible values:  `"true", "false"`

`--vendor-identification [-v] <VENDOR_IDENTIFICATION>` The vendor identification

`--attribute-name [-n] <ATTRIBUTE_NAME>` The attribute name

`--attribute-value <ATTRIBUTE_VALUE>` The attribute value, in the format of `--attribute-type`

`--attribute-type <ATTRIBUTE_TYPE>` The attribute value type; the value is hex for `bytes` and Unix seconds for `date-time`

Possible values:  `"text", "integer", "long-integer", "big-integer", "bytes", "boolean", "date-time", "interval", "date-time-extended"` [default: `"bytes"`]

`--vendor-attribute <VENDOR:NAME=[TYPE:]VALUE>` A custom (vendor) attribute as `VENDOR:NAME=[TYPE:]VALUE`, the compact form of
`--vendor-identification`, `--attribute-name`, `--attribute-value` and `--attribute-type`.
`TYPE` is one of `text`, `integer`, `long-integer`, `big-integer`, `bytes`, `boolean`,
`date-time` (Unix seconds), `interval` or `date-time-extended`; without it the value is hex bytes.
To set several custom attributes, use the option multiple times.



---

## 4.3 ckms attributes delete

Delete the KMIP object attributes.

### Usage
`ckms attributes delete [options]`
### Arguments
`--id [-i] <ID>` The unique identifier of the cryptographic object. If not specified, tags should be specified

`--tag [-t] <TAG>` Tag to use to retrieve the key when no key id is specified. To specify multiple tags, use the option multiple times

`--activation-date [-d] <ACTIVATION_DATE>` Set the activation date of the key. Unix time in seconds (UTC)

`--deactivation-date <DEACTIVATION_DATE>` Set the deactivation date of the key. Unix time in seconds (UTC). Once it has passed, the object becomes Deactivated and can no longer protect data

`--key-usage [-u] <KEY_USAGE>` The key usage. Add multiple times to specify multiple key usages

Possible values:  `"sign", "verify", "encrypt", "decrypt", "wrap-key", "unwrap-key", "mac-generate", "mac-verify", "derive-key", "key-agreement", "certificate-sign", "crl-sign", "authenticate", "unrestricted"`

`--public-key-id <PUBLIC_KEY_ID>` The link to the corresponding public key id if any

`--private-key-id <PRIVATE_KEY_ID>` The link to the corresponding private key id if any

`--certificate-id <CERTIFICATE_ID>` The link to the corresponding certificate id if any

`--p12-id <PKCS12_CERTIFICATE_ID>` The link to the corresponding PKCS12 certificate id if any

`--p12-pwd <PKCS12_PASSWORD_CERTIFICATE>` The link to the corresponding PKCS12 password certificate if any

`--parent-id <PARENT_ID>` The link to the corresponding parent id if any

`--child-id <CHILD_ID>` The link to the corresponding child id if any

`--name <NAME>` The name of the object (standard KMIP Name attribute). The name is stored as an `UninterpretedTextString` by default

`--sensitive <SENSITIVE>` The Sensitive attribute (True/False). When set to True the object value can only be retrieved wrapped. Setting it to False permanently clears the server-managed Always Sensitive attribute (KMIP 2.1 §4.3)

Possible values:  `"true", "false"`

`--vendor-identification [-v] <VENDOR_IDENTIFICATION>` The vendor identification

`--attribute-name [-n] <ATTRIBUTE_NAME>` The attribute name

`--attribute-value <ATTRIBUTE_VALUE>` The attribute value, in the format of `--attribute-type`

`--attribute-type <ATTRIBUTE_TYPE>` The attribute value type; the value is hex for `bytes` and Unix seconds for `date-time`

Possible values:  `"text", "integer", "long-integer", "big-integer", "bytes", "boolean", "date-time", "interval", "date-time-extended"` [default: `"bytes"`]

`--vendor-attribute <VENDOR:NAME=[TYPE:]VALUE>` A custom (vendor) attribute as `VENDOR:NAME=[TYPE:]VALUE`, the compact form of
`--vendor-identification`, `--attribute-name`, `--attribute-value` and `--attribute-type`.
`TYPE` is one of `text`, `integer`, `long-integer`, `big-integer`, `bytes`, `boolean`,
`date-time` (Unix seconds), `interval` or `date-time-extended`; without it the value is hex bytes.
To set several custom attributes, use the option multiple times.

`--attribute <ATTRIBUTE>` The attributes or tags to retrieve.
To specify multiple attributes, use the option multiple times.



---

## 4.4 ckms attributes modify

Modify existing KMIP object attributes.

### Usage
`ckms attributes modify [options]`
### Arguments
`--id [-i] <ID>` The unique identifier of the cryptographic object. If not specified, tags should be specified

`--tag [-t] <TAG>` Tag to use to retrieve the key when no key id is specified. To specify multiple tags, use the option multiple times

`--activation-date [-d] <ACTIVATION_DATE>` Set the activation date of the key. Unix time in seconds (UTC)

`--deactivation-date <DEACTIVATION_DATE>` Set the deactivation date of the key. Unix time in seconds (UTC). Once it has passed, the object becomes Deactivated and can no longer protect data

`--key-usage [-u] <KEY_USAGE>` The key usage. Add multiple times to specify multiple key usages

Possible values:  `"sign", "verify", "encrypt", "decrypt", "wrap-key", "unwrap-key", "mac-generate", "mac-verify", "derive-key", "key-agreement", "certificate-sign", "crl-sign", "authenticate", "unrestricted"`

`--public-key-id <PUBLIC_KEY_ID>` The link to the corresponding public key id if any

`--private-key-id <PRIVATE_KEY_ID>` The link to the corresponding private key id if any

`--certificate-id <CERTIFICATE_ID>` The link to the corresponding certificate id if any

`--p12-id <PKCS12_CERTIFICATE_ID>` The link to the corresponding PKCS12 certificate id if any

`--p12-pwd <PKCS12_PASSWORD_CERTIFICATE>` The link to the corresponding PKCS12 password certificate if any

`--parent-id <PARENT_ID>` The link to the corresponding parent id if any

`--child-id <CHILD_ID>` The link to the corresponding child id if any

`--name <NAME>` The name of the object (standard KMIP Name attribute). The name is stored as an `UninterpretedTextString` by default

`--sensitive <SENSITIVE>` The Sensitive attribute (True/False). When set to True the object value can only be retrieved wrapped. Setting it to False permanently clears the server-managed Always Sensitive attribute (KMIP 2.1 §4.3)

Possible values:  `"true", "false"`

`--vendor-identification [-v] <VENDOR_IDENTIFICATION>` The vendor identification

`--attribute-name [-n] <ATTRIBUTE_NAME>` The attribute name

`--attribute-value <ATTRIBUTE_VALUE>` The attribute value, in the format of `--attribute-type`

`--attribute-type <ATTRIBUTE_TYPE>` The attribute value type; the value is hex for `bytes` and Unix seconds for `date-time`

Possible values:  `"text", "integer", "long-integer", "big-integer", "bytes", "boolean", "date-time", "interval", "date-time-extended"` [default: `"bytes"`]

`--vendor-attribute <VENDOR:NAME=[TYPE:]VALUE>` A custom (vendor) attribute as `VENDOR:NAME=[TYPE:]VALUE`, the compact form of
`--vendor-identification`, `--attribute-name`, `--attribute-value` and `--attribute-type`.
`TYPE` is one of `text`, `integer`, `long-integer`, `big-integer`, `bytes`, `boolean`,
`date-time` (Unix seconds), `interval` or `date-time-extended`; without it the value is hex bytes.
To set several custom attributes, use the option multiple times.




---

## 5 ckms azure

Support for Azure specific interactions

### Usage
`ckms azure <subcommand>`

### Subcommands

**`byok`** [[5.1]](#51-ckms-azure-byok)  Azure BYOK support. See: <https://learn.microsoft.com/en-us/azure/key-vault/keys/byok-specification>

---

## 5.1 ckms azure byok

Azure BYOK support. See: <https://learn.microsoft.com/en-us/azure/key-vault/keys/byok-specification>

### Usage
`ckms azure byok <subcommand>`

### Subcommands

**`import`** [[5.1.1]](#511-ckms-azure-byok-import)  Import into the KMS an RSA Key Encryption Key (KEK) generated on Azure Key Vault.
See: <https://learn.microsoft.com/en-us/azure/key-vault/keys/byok-specification#generate-kek>

**`export`** [[5.1.2]](#512-ckms-azure-byok-export)  Wrap a KMS key with an Azure Key Encryption Key (KEK),
previously imported using the `ckms azure byok import` command.
Generate the `.byok` file that can be used to import the KMS key into Azure Key Vault.
See: <https://learn.microsoft.com/en-us/azure/key-vault/keys/byok-specification>

---

## 5.1.1 ckms azure byok import

Import into the KMS an RSA Key Encryption Key (KEK) generated on Azure Key Vault.
See: <https://learn.microsoft.com/en-us/azure/key-vault/keys/byok-specification#generate-kek>

### Usage
`ckms azure byok import [options] <KEK_FILE>
 <KID>
 [KEY_ID]
`
### Arguments
` <KEK_FILE>` The RSA Key Encryption Key (KEK) file exported from the Azure Key Vault in PKCS#8 PEM format

` <KID>` The Azure Key ID (kid). It should be something like:
<https://mypremiumkeyvault.vault.azure.net/keys/KEK-BYOK/664f5aa2797a4075b8e36ca4500636d8>

` <KEY_ID>` The unique ID of the key in this KMS; a random UUID is generated if not specified



---

## 5.1.2 ckms azure byok export

Wrap a KMS key with an Azure Key Encryption Key (KEK),
previously imported using the `ckms azure byok import` command.
Generate the `.byok` file that can be used to import the KMS key into Azure Key Vault.
See: <https://learn.microsoft.com/en-us/azure/key-vault/keys/byok-specification>

### Usage
`ckms azure byok export [options] <WRAPPED_KEY_ID>
 <KEK_ID>
 [BYOK_FILE]
`
### Arguments
` <WRAPPED_KEY_ID>` The unique ID of the KMS private key that will be wrapped and then exported

` <KEK_ID>` The Azure KEK ID in this KMS

` <BYOK_FILE>` The file path to export the `.byok` file to. If not specified, the file will be called `<wrapped_key_id>.byok`





---

## 6 ckms aws

Support for AWS specific interactions

### Usage
`ckms aws <subcommand>`

### Subcommands

**`byok`** [[6.1]](#61-ckms-aws-byok)  AWS BYOK support. See: <https://docs.aws.amazon.com/kms/latest/developerguide/importing-keys-conceptual.html>

---

## 6.1 ckms aws byok

AWS BYOK support. See: <https://docs.aws.amazon.com/kms/latest/developerguide/importing-keys-conceptual.html>

### Usage
`ckms aws byok <subcommand>`

### Subcommands

**`import`** [[6.1.1]](#611-ckms-aws-byok-import)  Import an AWS Key Encryption Key (KEK) into the KMS.

**`export`** [[6.1.2]](#612-ckms-aws-byok-export)  Wrap a KMS key with an AWS Key Encryption Key (KEK).

---

## 6.1.1 ckms aws byok import

Import an AWS Key Encryption Key (KEK) into the KMS.

### Usage
`ckms aws byok import [options]`
### Arguments
`--kek-base64 [-b] <KEK_BASE64>` The RSA Key Encryption public key (the KEK) as a base64-encoded string

`--kek-file [-f] <KEK_FILE>` In case of KEK provided as a file blob

`--wrapping-algorithm [-w] <WRAPPING_ALGORITHM>`
Possible values:  `"RSAES_OAEP_SHA_1", "RSAES_OAEP_SHA_256", "RSA_AES_KEY_WRAP_SHA_1", "RSA_AES_KEY_WRAP_SHA_256"`

`--key-arn [-a] <KEY_ARN>` The Amazon Resource Name (key ARN) of the KMS key. It's recommended to provide it for an easier export later

`--key-id [-i] <KEY_ID>` The unique ID of the key in this KMS; a random UUID is generated if not specified



---

## 6.1.2 ckms aws byok export

Wrap a KMS key with an AWS Key Encryption Key (KEK).

### Usage
`ckms aws byok export [options] <KEY_ID>
 <KEK_ID>
 [TOKEN_FILE_PATH]
 [OUTPUT_FILE_PATH]
`
### Arguments
` <KEY_ID>` The unique ID of the KMS private key that will be wrapped and then exported

` <KEK_ID>` The AWS KEK ID in this KMS

` <TOKEN_FILE_PATH>` The file path containing the import token previously generated when importing the KEK. This file isn't read and neither used by the KMS, it's simply for providing copy-paste ready output for aws cli users upon a successful key material wrapping

` <OUTPUT_FILE_PATH>` If not specified, a base64 encoded blob containing the key material will be printed to stdout. Can be piped to desired file or command





---

## 7 ckms bench

Run benchmarks using criterion for statistical analysis.

### Usage
`ckms bench [options]`
### Arguments
`--mode [-m] <MODE>` Benchmark category (default: all)

Possible values:  `"all", "encrypt", "key-creation", "sign-verify", "batch"` [default: `"all"`]

`--algorithm [-a] <ALGORITHMS>` Filter benchmark algorithms by name substring (case-insensitive, comma-separated, e.g. "aes-gcm,rsa-pss,ecdsa")

`--key-size [-k] <KEY_SIZES>` Filter benchmark key sizes or curves by substring/number (comma-separated, e.g. "128,256,2048,p256")

`--protocol [-p] <PROTOCOL>` Protocol / transport to benchmark (default: all). - `ttlv-json`: KMIP over JSON TTLV (`POST /kmip/2_1`) - `ttlv-bytes`: KMIP over binary TTLV (`POST /kmip`) - `jose`: REST JOSE endpoints (`POST /v1/crypto/*`)

Possible values:  `"all", "ttlv-json", "ttlv-bytes", "jose"` [default: `"all"`]

`--format [-f] <FORMAT>` Output format

Possible values:  `"text", "json", "markdown", "compact", "html"` [default: `"text"`]

`--speed [-s] <SPEED>` Benchmark speed mode: normal (default), quick, or sanity. Sanity auto-selects --format compact when no explicit format is given

Possible values:  `"normal", "quick", "sanity"` [default: `"normal"`]

`--time [-t] <TIME>` Maximum measurement time per benchmark in seconds (default: 10). Caps how long criterion spends on each benchmark function. Ignored in quick and sanity speed modes

`--max-group-time <MAX_GROUP_TIME>` Maximum wall-clock time (in seconds) to spend per benchmark group. Once a group exceeds this budget, its remaining benchmarks are skipped (benchmarks already completed in the group are kept). Unset means no cap. Applies to the KMIP (ttlv-json / ttlv-bytes) benchmark groups

`--save-baseline <SAVE_BASELINE>` Save results under a named baseline in target/criterion/<bench>/<name>/. Use this to snapshot a run before a change. To compare, run again with --load-baseline <name> (or without any flag to diff against "base"). Example: --save-baseline before-my-change

`--load-baseline <LOAD_BASELINE>` Compare results against a previously saved baseline. Prints change% in console output for each benchmark. Example: --load-baseline before-my-change

`--version-label <VERSION_LABEL>` When emitting --format json, insert this label as the version column so that criterion-table renders versions as columns for proper comparison. Run baseline first, compare second, then combine: cat v5.12.json v5.17.json | criterion-table > diff.md

`--load <LOAD>` Run concurrent load tests instead of criterion statistical benchmarks. Measures throughput (req/s) and latency percentiles (p50/p95/p99) at increasing concurrency levels. Can be combined with --mode to focus on specific operations. Use --format html to produce a gnuplot HTML report

Possible values:  `"true", "false"` [default: `"false"`]

`--load-concurrency <LOAD_CONCURRENCY>` Comma-separated concurrency levels for load testing. Only used when --load is set

`--load-plaintext-size <LOAD_PLAINTEXT_SIZE>` Plaintext size in bytes for load-test encrypt ops (default 4096). Larger payloads make the op CPU-bound (crypto + serialization dominate the fixed HTTP/loopback overhead), which is what a capacity/scaling benchmark wants; the small default keeps the op network/latency-bound

`--warmup-time <WARMUP_TIME>` Warmup time in seconds before benchmarking starts. Sends requests for this duration to warm HTTP connection pools, TLS sessions, and server-side caches. Set to 0 to skip

`--cooldown-time <COOLDOWN_TIME>` Cooldown time in seconds between load-test concurrency levels. Lets the server drain TCP `TIME_WAIT` sockets, checkpoint `SQLite` WAL, and release memory before the next level starts fresh

`--hsm <HSM>` Benchmark cryptographic operations executed directly ON an HSM (PKCS#11), instead of in KMS software. Requires the KMS server to be started with the legacy flat HSM config (`hsm_model`/`hsm_slot`/ `hsm_admin`/`hsm_password` — see the `bench/load-hsm --delegated` mise task), which registers the `hsm::<slot>::<uuid>` unique-identifier prefix. Keys created under this prefix have both their generation and Encrypt/Sign routed to the HSM's `CryptoOracle`. Algorithm scope is limited to what the oracle supports: AES-GCM/CBC and RSA-OAEP/PKCS1v15 encrypt; RSA-PSS/PKCS1v15/SHA*`WithRSA` and ECDSA (prehashed) sign. `Verify` is not implemented for HSM-resident keys and is skipped. Composable with `--mode`/`--protocol`/`--load`. Only the `ttlv-json` protocol is benchmarked: `ttlv-bytes` is skipped (measuring it after `ttlv-json` against the same HSM-resident key/token would be contaminated by cumulative `SoftHSM2` load from the preceding run) and `jose` is unsupported (no way to request a caller-chosen `kid`)

Possible values:  `"true", "false"` [default: `"false"`]

`--hsm-slot <HSM_SLOT>` HSM slot id, used to build the `hsm::<slot>::` unique identifier prefix for `--hsm`. Must match the slot the server's legacy flat HSM config (`hsm_slot`) has registered

`--cek-switch <ENABLED>` Run the JOSE CEK-switch scenario instead of the criterion or load benchmarks: JWEs are sent at a fixed rate, each decrypted (RSA-OAEP CEK unwrap, kid --cek-switch-rsa-kid) then re-encrypted (`dir` + A256GCM, kid --cek-switch-aes-kid). All JWEs reuse one CEK and one `encrypted_key` until --cek-switch-at seconds into the measurement, then a second CEK. Uses --time (measurement seconds), --warmup-time and --load-plaintext-size

Possible values:  `"true", "false"` [default: `"false"`]

`--cek-switch-url <URL>` Additional KMS URL; messages are spread round-robin over --url and these (repeatable)

`--cek-switch-rsa-kid <RSA_KID>` Public key id of the RSA key pair wrapping the CEKs (required with --cek-switch)

`--cek-switch-aes-kid <AES_KID>` AES-256 key id used to re-encrypt each plaintext (required with --cek-switch)

`--cek-switch-alg <ALG>` JWE key-management algorithm

Possible values:  `"RSA-OAEP", "RSA-OAEP-256"` [default: `"RSA-OAEP"`]

`--cek-switch-rate <RATE>` Target messages per second (one message = one decrypt + one encrypt)

`--cek-switch-workers <WORKERS>` Concurrent senders; must cover rate × per-message latency

`--cek-switch-at <SWITCH_AT>` Seconds after the start of the measurement window at which the CEK changes



---

## 8 ckms cc

Manage Covercrypt keys and policies. Rotate attributes. Encrypt and decrypt data

### Usage
`ckms cc <subcommand>`

### Subcommands

**`keys`** [[8.1]](#81-ckms-cc-keys)  Create, destroy, import, export, and rekey `Covercrypt` master and user keys

**`access-structure`** [[8.2]](#82-ckms-cc-access-structure)  Extract, view, or edit policies of existing keys

**`encrypt`** [[8.3]](#83-ckms-cc-encrypt)  Encrypt a file using Covercrypt

**`decrypt`** [[8.4]](#84-ckms-cc-decrypt)  Decrypt a file using Covercrypt

---

## 8.1 ckms cc keys

Create, destroy, import, export, and rekey `Covercrypt` master and user keys

### Usage
`ckms cc keys <subcommand>`

### Subcommands

**`activate`** [[8.1.1]](#811-ckms-cc-keys-activate)  Activate a cryptographic object (key, certificate, etc.)

**`disable`** [[8.1.2]](#812-ckms-cc-keys-disable)  Disable (freeze) an object: every cryptographic use is refused until it is enabled again

**`enable`** [[8.1.3]](#813-ckms-cc-keys-enable)  Enable an object frozen by `disable`: it can be used again

**`create-master-key-pair`** [[8.1.4]](#814-ckms-cc-keys-create-master-key-pair)  Create a new master keypair for a given access structure and return the key
IDs.

**`create-user-key`** [[8.1.5]](#815-ckms-cc-keys-create-user-key)  Create a new user secret key for an access policy, and index it under some
(optional) tags, that can later be used to retrieve the key.

**`export`** [[8.1.6]](#816-ckms-cc-keys-export)  Export a key or secret data from the KMS

**`import`** [[8.1.7]](#817-ckms-cc-keys-import)  Import a secret data or a key in the KMS.

**`wrap`** [[8.1.8]](#818-ckms-cc-keys-wrap)  Locally wrap a secret data or key in KMIP JSON TTLV format.

**`unwrap`** [[8.1.9]](#819-ckms-cc-keys-unwrap)  Locally unwrap a secret data or key in KMIP JSON TTLV format.

**`revoke`** [[8.1.10]](#8110-ckms-cc-keys-revoke)  Revoke a Covercrypt master or user decryption key

**`destroy`** [[8.1.11]](#8111-ckms-cc-keys-destroy)  Destroy a Covercrypt master or user decryption key

**`rekey`** [[8.1.12]](#8112-ckms-cc-keys-rekey)  Rekey the given access policy.

**`prune`** [[8.1.13]](#8113-ckms-cc-keys-prune)  Prune all keys linked to an MSK w.r.t an given access policy.

---

## 8.1.1 ckms cc keys activate

Activate a cryptographic object (key, certificate, etc.)

### Usage
`ckms cc keys activate [options]`
### Arguments
`--key-id [-k] <KEY_ID>` The key unique identifier of the key to activate. If not specified, tags should be specified

`--tag [-t] <TAG>` Tag to use to retrieve the key when no key id is specified. To specify multiple tags, use the option multiple times



---

## 8.1.2 ckms cc keys disable

Disable (freeze) an object: every cryptographic use is refused until it is enabled again

### Usage
`ckms cc keys disable [options]`
### Arguments
`--key-id [-k] <KEY_ID>` The unique identifier of the object. If not specified, tags should be specified

`--tag [-t] <TAG>` Tag selecting every object to act on when no key id is specified (bulk). To specify multiple tags, use the option multiple times: all must match



---

## 8.1.3 ckms cc keys enable

Enable an object frozen by `disable`: it can be used again

### Usage
`ckms cc keys enable [options]`
### Arguments
`--key-id [-k] <KEY_ID>` The unique identifier of the object. If not specified, tags should be specified

`--tag [-t] <TAG>` Tag selecting every object to act on when no key id is specified (bulk). To specify multiple tags, use the option multiple times: all must match



---

## 8.1.4 ckms cc keys create-master-key-pair

Create a new master keypair for a given access structure and return the key
IDs.

### Usage
`ckms cc keys create-master-key-pair [options]`
### Arguments
`--specification [-s] <SPECIFICATION>` The JSON access structure specifications file to use to generate the keys. See the inline doc of the `create-master-key-pair` command for details

`--tag [-t] <TAG>` The tag to associate with the master key pair. To specify multiple tags, use the option multiple times

`--sensitive <SENSITIVE>` Sensitive: if set, the private key will not be exportable

Possible values:  `"true", "false"` [default: `"false"`]

`--wrapping-key-id [-w] <WRAPPING_KEY_ID>` The key encryption key (KEK) used to wrap the keypair with.
If the wrapping key is:

- a symmetric key, AES-GCM will be used
- a RSA key, RSA-OAEP will be used
- a EC key, ECIES will be used (salsa20poly1305 for X25519)

`--activation-date <ACTIVATION_DATE>` Activation date of the new object. Unix time in seconds (UTC). A date in the future creates the object in the Pre-Active state. Defaults to the creation time

`--deactivation-date <DEACTIVATION_DATE>` Deactivation date of the new object. Unix time in seconds (UTC). Once it has passed, the object becomes Deactivated and can no longer protect data

`--vendor-attribute <VENDOR:NAME=[TYPE:]VALUE>` Custom (vendor) attribute of the new object, as `VENDOR:NAME=[TYPE:]VALUE`.
`TYPE` is one of `text`, `integer`, `long-integer`, `big-integer`, `bytes`, `boolean`,
`date-time` (Unix seconds), `interval` or `date-time-extended`.
Without `TYPE` the value is hex bytes (the default of `ckms attributes set`).
To set several attributes, use the option multiple times.
On a key pair, both keys carry the attributes.



---

## 8.1.5 ckms cc keys create-user-key

Create a new user secret key for an access policy, and index it under some
(optional) tags, that can later be used to retrieve the key.

### Usage
`ckms cc keys create-user-key [options] <MASTER_SECRET_KEY_ID>
 <ACCESS_POLICY>
`
### Arguments
` <MASTER_SECRET_KEY_ID>` The master secret key unique identifier

` <ACCESS_POLICY>` The access policy should be expressed as a boolean expression of attributes. For example (provided the corresponding attributes are defined in the MSK):

`--tag [-t] <TAG>` The tag to associate with the user decryption key. To specify multiple tags, use the option multiple times

`--sensitive <SENSITIVE>` Sensitive: if set, the key will not be exportable

Possible values:  `"true", "false"` [default: `"false"`]

`--wrapping-key-id [-w] <WRAPPING_KEY_ID>` The key encryption key (KEK) used to wrap the keypair with.
If the wrapping key is:

- a symmetric key, AES-GCM will be used
- a RSA key, RSA-OAEP will be used
- a EC key, ECIES will be used (salsa20poly1305 for X25519)

`--activation-date <ACTIVATION_DATE>` Activation date of the new object. Unix time in seconds (UTC). A date in the future creates the object in the Pre-Active state. Defaults to the creation time

`--deactivation-date <DEACTIVATION_DATE>` Deactivation date of the new object. Unix time in seconds (UTC). Once it has passed, the object becomes Deactivated and can no longer protect data

`--vendor-attribute <VENDOR:NAME=[TYPE:]VALUE>` Custom (vendor) attribute of the new object, as `VENDOR:NAME=[TYPE:]VALUE`.
`TYPE` is one of `text`, `integer`, `long-integer`, `big-integer`, `bytes`, `boolean`,
`date-time` (Unix seconds), `interval` or `date-time-extended`.
Without `TYPE` the value is hex bytes (the default of `ckms attributes set`).
To set several attributes, use the option multiple times.
On a key pair, both keys carry the attributes.



---

## 8.1.6 ckms cc keys export

Export a key or secret data from the KMS

### Usage
`ckms cc keys export [options] <KEY_FILE>
`
### Arguments
` <KEY_FILE>` The file to export the key to

`--key-id [-k] <KEY_ID>` The key or secret data unique identifier stored in the KMS. If not specified, tags should be specified

`--tag [-t] <TAG>` Tag to use to retrieve the key when no key or secret data id is specified. To specify multiple tags, use the option multiple times

`--key-format [-f] <EXPORT_FORMAT>` The format of the key

 - `json-ttlv` [default]. It should be the format to use to later re-import the key
 - `sec1-pem` and `sec1-der` only apply to NIST EC private keys (not Curve25519 or X448)
 - `pkcs1-pem` and `pkcs1-der` only apply to RSA private and public keys
 - `pkcs8-pem` and `pkcs8-der` only apply to RSA and EC private keys
 - `pgp-secret` exports an ASCII-armored `OpenPGP` transferable secret key accepted by `GnuPG`
 - `pgp-public` exports an ASCII-armored `OpenPGP` transferable public key accepted by `GnuPG`
 - `pgp-secret-binary` and `pgp-public-binary` export binary `OpenPGP` transferable keys
 - `raw` returns the raw bytes of
      - symmetric keys
      - Covercrypt keys
      - wrapped keys
      - secret data

Possible values:  `"json-ttlv", "sec1-pem", "sec1-der", "pkcs1-pem", "pkcs1-der", "pkcs8-pem", "pkcs8-der", "base64", "raw", "pgp-secret", "pgp-public", "pgp-secret-binary", "pgp-public-binary"` [default: `"json-ttlv"`]

`--unwrap [-u] <UNWRAP>` Unwrap the key if it is wrapped before export

Possible values:  `"true", "false"` [default: `"false"`]

`--wrap-key-id [-w] <WRAP_KEY_ID>` The id of the key/certificate (a.k.a. Key Encryption Key - KEK) to use to wrap this key before export

`--allow-revoked [-i] <ALLOW_REVOKED>` Allow exporting destroyed keys (revoked keys are exported without this flag).
The user must be the owner of the key.
Destroyed keys have their key material removed.

Possible values:  `"true", "false"` [default: `"false"`]

`--wrapping-algorithm [-m] <WRAPPING_ALGORITHM>` Wrapping algorithm to use when exporting the key
The possible wrapping algorithms are

 - using a symmetric KEK:
    - `nist-key-wrap` (default - RFC 3394, `CKM_AES_KEY_WRAP`)
    - `aes-key-wrap-padding` (RFC 5649, `CKM_AES_KEY_WRAP_PAD`)
    - `aes-gcm`
 - using an RSA KEK:
    - `rsa-oaep` (default - CKM-RSA-OAEP)
    - `rsa-aes-key-wrap` (CKM-RSA-AES-KEY-WRP)
    - `rsa-pkcs-v15` (CKM-RSA v1.5)

Possible values:  `"aes-key-wrap-padding", "nist-key-wrap", "aes-gcm", "rsa-pkcs-v15-sha1", "rsa-pkcs-v15", "rsa-oaep-sha1", "rsa-oaep", "rsa-aes-key-wrap-sha1", "rsa-aes-key-wrap"`



---

## 8.1.7 ckms cc keys import

Import a secret data or a key in the KMS.

### Usage
`ckms cc keys import [options] <KEY_FILE>
 [KEY_ID]
`
### Arguments
` <KEY_FILE>` The file holding the key or secret data to import

` <KEY_ID>` The unique ID of the key; a random UUID is generated if not specified

`--key-format [-f] <KEY_FORMAT>` The input format. `pgp` accepts `GnuPG` transferable public or secret keys in binary or ASCII-armored form

Possible values:  `"json-ttlv", "pem", "sec1", "pkcs1-priv", "pkcs1-pub", "pkcs8-priv", "pkcs8-pub", "aes", "chacha20", "pgp", "hss-lms-pub"` [default: `"json-ttlv"`]

`--public-key-id [-p] <PUBLIC_KEY_ID>` For a private key: the corresponding KMS public key ID, if any

`--private-key-id [-k] <PRIVATE_KEY_ID>` For a public key: the corresponding KMS private key ID, if any

`--certificate-id [-c] <CERTIFICATE_ID>` For a public or private key: the corresponding certificate ID, if any

`--unwrap [-u] <UNWRAP>` In the case of a JSON TTLV key, unwrap the key if it is wrapped before storing it

Possible values:  `"true", "false"` [default: `"false"`]

`--replace [-r] <REPLACE_EXISTING>` Replace an existing key under the same ID

Possible values:  `"true", "false"` [default: `"false"`]

`--tag [-t] <TAG>` The tag to associate with the key. To specify multiple tags, use the option multiple times

`--key-usage <KEY_USAGE>` The cryptographic operations the key is allowed to perform

Possible values:  `"sign", "verify", "encrypt", "decrypt", "wrap-key", "unwrap-key", "mac-generate", "mac-verify", "derive-key", "key-agreement", "certificate-sign", "crl-sign", "authenticate", "unrestricted"`

`--unwrapping-key-id <UNWRAPPING_KEY_ID>` For a wrapped JSON TTLV key imported with `--unwrap` into an HSM (a unique identifier starting with `hsm::`): the unique identifier of the unwrapping key on the target HSM. It replaces the wrapping key named by the file, which is the key of the HSM that wrapped the key and is usually not the same identifier on the target

`--wrapping-key-id [-w] <WRAPPING_KEY_ID>` The key encryption key (KEK) used to wrap this imported key with.
If the wrapping key is:

- A symmetric key, AES-GCM will be used,
- An RSA key, RSA-OAEP with SHA-256 will be used,
- An EC key, ECIES will be used (salsa20poly1305 for X25519),



---

## 8.1.8 ckms cc keys wrap

Locally wrap a secret data or key in KMIP JSON TTLV format.

### Usage
`ckms cc keys wrap [options] <KEY_FILE_IN>
 [KEY_FILE_OUT]
`
### Arguments
` <KEY_FILE_IN>` The KMIP JSON TTLV input key file to wrap

` <KEY_FILE_OUT>` The KMIP JSON output file. When not specified, the input file is overwritten

`--wrap-password [-p] <WRAP_PASSWORD>` A password to wrap the imported key. This password will be derived into an AES-256 symmetric key. For security reasons, a fresh salt is internally generated by `cosmian` and handled, and this final AES symmetric key will be displayed only once

`--wrap-key-b64 [-k] <WRAP_KEY_B64>` A symmetric key as a base 64 string to wrap the imported key

`--wrap-key-id [-i] <WRAP_KEY_ID>` The ID of a wrapping key in the KMS that will be exported and used to wrap the key

`--wrap-key-file [-f] <WRAP_KEY_FILE>` A wrapping key in a KMIP JSON TTLV file used to wrap the key



---

## 8.1.9 ckms cc keys unwrap

Locally unwrap a secret data or key in KMIP JSON TTLV format.

### Usage
`ckms cc keys unwrap [options] <KEY_FILE_IN>
 [KEY_FILE_OUT]
`
### Arguments
` <KEY_FILE_IN>` The KMIP JSON TTLV input key file to unwrap

` <KEY_FILE_OUT>` The KMIP JSON output file. When not specified the input file is overwritten

`--unwrap-key-b64 [-k] <UNWRAP_KEY_B64>` A symmetric key as a base 64 string to unwrap the imported key

`--unwrap-key-id [-i] <UNWRAP_KEY_ID>` The id of an unwrapping key in the KMS that will be exported and used to unwrap the key

`--unwrap-key-file [-f] <UNWRAP_KEY_FILE>` An unwrapping key in a KMIP JSON TTLV file used to unwrap the key



---

## 8.1.10 ckms cc keys revoke

Revoke a Covercrypt master or user decryption key

### Usage
`ckms cc keys revoke [options] <REVOCATION_REASON>
`
### Arguments
` <REVOCATION_REASON>` The reason for the revocation as a string

`--reason-code [-r] <REASON_CODE>` The revocation reason code [default: unspecified]

`--key-id [-k] <KEY_ID>` The key unique identifier of the key to revoke. If not specified, tags should be specified

`--tag [-t] <TAG>` Tag to use to retrieve the key when no key id is specified. To specify multiple tags, use the option multiple times



---

## 8.1.11 ckms cc keys destroy

Destroy a Covercrypt master or user decryption key

### Usage
`ckms cc keys destroy [options]`
### Arguments
`--key-id [-k] <KEY_ID>` The key unique identifier. If not specified, tags should be specified

`--tag [-t] <TAG>` Tag to use to retrieve the key when no key id is specified. To specify multiple tags, use the option multiple times

`--remove <REMOVE>` If the key should be removed from the database
If not specified, the key will be destroyed
but its metadata will still be available in the database.
Please note that the KMIP specification does not support the removal of objects.

Possible values:  `"true", "false"` [default: `"false"`]



---

## 8.1.12 ckms cc keys rekey

Rekey the given access policy.

### Usage
`ckms cc keys rekey [options] <ACCESS_POLICY>
`
### Arguments
` <ACCESS_POLICY>` The access policy should be expressed as a boolean expression of attributes. For example (provided the corresponding attributes are defined in the MSK):

`--key-id [-k] <MSK_UID>` The MSK UID stored in the KMS. If not specified, tags should be specified

`--tag [-t] <TAG>` Tag to use to retrieve the MSK when no key id is specified. To specify multiple tags, use the option multiple times



---

## 8.1.13 ckms cc keys prune

Prune all keys linked to an MSK w.r.t an given access policy.

### Usage
`ckms cc keys prune [options] <ACCESS_POLICY>
`
### Arguments
` <ACCESS_POLICY>` The access policy should be expressed as a boolean expression of attributes. For example (provided the corresponding attributes are defined in the MSK):

`--key-id [-k] <MSK_UID>` The private master key unique identifier stored in the KMS. If not specified, tags should be specified

`--tag [-t] <TAG>` Tag to use to retrieve the key when no key id is specified. To specify multiple tags, use the option multiple times




---

## 8.2 ckms cc access-structure

Extract, view, or edit policies of existing keys

### Usage
`ckms cc access-structure <subcommand>`

### Subcommands

**`view`** [[8.2.1]](#821-ckms-cc-access-structure-view)  View the access structure of an existing public or private master key.

**`add-attribute`** [[8.2.2]](#822-ckms-cc-access-structure-add-attribute)  Add an attribute to the access structure of an existing private master key.

**`remove-attribute`** [[8.2.3]](#823-ckms-cc-access-structure-remove-attribute)  Remove an attribute from the access structure of an existing private master key.
Permanently removes the ability to use this attribute in both encryptions and decryptions.

**`disable-attribute`** [[8.2.4]](#824-ckms-cc-access-structure-disable-attribute)  Disable an attribute from the access structure of an existing private master
key.

**`rename-attribute`** [[8.2.5]](#825-ckms-cc-access-structure-rename-attribute)  Rename an attribute in the access structure of an existing private master key.

**`add-dimension`** [[8.2.6]](#826-ckms-cc-access-structure-add-dimension)  Add an anarchical dimension to the access structure of an existing private master key.

---

## 8.2.1 ckms cc access-structure view

View the access structure of an existing public or private master key.

### Usage
`ckms cc access-structure view [options]`
### Arguments
`--key-id [-i] <KEY_ID>` The public or private master key ID if the key is stored in the KMS

`--key-file [-f] <KEY_FILE>` If `key-id` is not provided, use `--key-file` to provide the file containing the public or private master key in TTLV format



---

## 8.2.2 ckms cc access-structure add-attribute

Add an attribute to the access structure of an existing private master key.

### Usage
`ckms cc access-structure add-attribute [options] <ATTRIBUTE>
`
### Arguments
` <ATTRIBUTE>` The name of the attribute to create. Example: `department::rnd`

`--hybridized <HYBRIDIZED>` Hybridize this qualified attribute

Possible values:  `"true", "false"` [default: `"false"`]

`--key-id [-k] <SECRET_KEY_ID>` The master secret key unique identifier stored in the KMS. If not specified, tags should be specified

`--tag [-t] <TAG>` Tag to use to retrieve the key when no key id is specified. To specify multiple tags, use the option multiple times



---

## 8.2.3 ckms cc access-structure remove-attribute

Remove an attribute from the access structure of an existing private master key.
Permanently removes the ability to use this attribute in both encryptions and decryptions.

### Usage
`ckms cc access-structure remove-attribute [options] <ATTRIBUTE>
`
### Arguments
` <ATTRIBUTE>` The name of the attribute to remove. Example: `department::marketing` Note: prevents ciphertexts only targeting this qualified attribute to be decrypted

`--key-id [-k] <MASTER_SECRET_KEY_ID>` The master secret key unique identifier stored in the KMS. If not specified, tags should be specified

`--tag [-t] <TAG>` Tag to use to retrieve the key when no key id is specified. To specify multiple tags, use the option multiple times



---

## 8.2.4 ckms cc access-structure disable-attribute

Disable an attribute from the access structure of an existing private master
key.

### Usage
`ckms cc access-structure disable-attribute [options] <ATTRIBUTE>
`
### Arguments
` <ATTRIBUTE>` The name of the attribute to disable. Example: `department::marketing`

`--key-id [-k] <MASTER_SECRET_KEY_ID>` The master secret key unique identifier stored in the KMS. If not specified, tags should be specified

`--tag [-t] <TAG>` Tag to use to retrieve the key when no key id is specified. To specify multiple tags, use the option multiple times



---

## 8.2.5 ckms cc access-structure rename-attribute

Rename an attribute in the access structure of an existing private master key.

### Usage
`ckms cc access-structure rename-attribute [options] <ATTRIBUTE>
 <NEW_NAME>
`
### Arguments
` <ATTRIBUTE>` The name of the attribute to rename. Example: `department::mkg`

` <NEW_NAME>` The new name for the attribute. Example: `marketing`

`--key-id [-k] <MASTER_SECRET_KEY_ID>` The master secret key unique identifier stored in the KMS. If not specified, tags should be specified

`--tag [-t] <TAG>` Tag to use to retrieve the key when no key id is specified. To specify multiple tags, use the option multiple times



---

## 8.2.6 ckms cc access-structure add-dimension

Add an anarchical dimension to the access structure of an existing private master key.

### Usage
`ckms cc access-structure add-dimension [options] <DIMENSION>
`
### Arguments
` <DIMENSION>` The name of the dimension to create

`--attributes <ATTRIBUTES>` The attributes of the new dimension, as a JSON array of `{"name": <string>, "hint": <bool>}` objects (`hint`: hybridized encryption). In case this dimension is hierarchical, the attributes are listed in increasing order

`--hierarchical <HIERARCHICAL>` Is this dimension hierarchical?

Possible values:  `"true", "false"` [default: `"false"`]

`--key-id [-k] <SECRET_KEY_ID>` The master secret key unique identifier stored in the KMS. If not specified, tags should be specified

`--tag [-t] <TAG>` Tag to use to retrieve the key when no key id is specified. To specify multiple tags, use the option multiple times




---

## 8.3 ckms cc encrypt

Encrypt a file using Covercrypt

### Usage
`ckms cc encrypt [options] <FILE>...
 <ENCRYPTION_POLICY>
`
### Arguments
` <FILE>` The files to encrypt

` <ENCRYPTION_POLICY>` The encryption policy to encrypt the file with Example: "`department::marketing` && `level::confidential`"

`--key-id [-k] <KEY_ID>` The public key unique identifier. If not specified, tags should be specified

`--tag [-t] <TAG>` Tag to use to retrieve the key when no key id is specified. To specify multiple tags, use the option multiple times

`--output-file [-o] <OUTPUT_FILE>` The encrypted output file path

`--authentication-data [-a] <AUTHENTICATION_DATA>` Optional authentication data. This data needs to be provided back for decryption



---

## 8.4 ckms cc decrypt

Decrypt a file using Covercrypt

### Usage
`ckms cc decrypt [options] <FILE>...
`
### Arguments
` <FILE>` The files to decrypt

`--key-id [-k] <KEY_ID>` The user key unique identifier If not specified, tags should be specified

`--tag [-t] <TAG>` Tag to use to retrieve the key when no key id is specified. To specify multiple tags, use the option multiple times

`--output-file [-o] <OUTPUT_FILE>` The encrypted output file path

`--authentication-data [-a] <AUTHENTICATION_DATA>` Optional authentication data that was supplied during encryption




---

## 9 ckms fpe

Manage FPE keys and perform FPE encryption/decryption through KMIP Encrypt/Decrypt

### Usage
`ckms fpe <subcommand>`

### Subcommands

**`keys`** [[9.1]](#91-ckms-fpe-keys)  Create, destroy, import, and export FPE keys

**`encrypt`** [[9.2]](#92-ckms-fpe-encrypt)  Encrypt data using AES-256 FF1 format-preserving encryption through KMIP

**`decrypt`** [[9.3]](#93-ckms-fpe-decrypt)  Decrypt data using AES-256 FF1 format-preserving encryption through KMIP

---

## 9.1 ckms fpe keys

Create, destroy, import, and export FPE keys

### Usage
`ckms fpe keys <subcommand>`

### Subcommands

**`create`** [[9.1.1]](#911-ckms-fpe-keys-create)  Create a new 256-bit FPE-FF1 key

**`export`** [[9.1.2]](#912-ckms-fpe-keys-export)  Export a key or secret data from the KMS

**`import`** [[9.1.3]](#913-ckms-fpe-keys-import)  Import a secret data or a key in the KMS.

**`wrap`** [[9.1.4]](#914-ckms-fpe-keys-wrap)  Locally wrap a secret data or key in KMIP JSON TTLV format.

**`unwrap`** [[9.1.5]](#915-ckms-fpe-keys-unwrap)  Locally unwrap a secret data or key in KMIP JSON TTLV format.

**`revoke`** [[9.1.6]](#916-ckms-fpe-keys-revoke)  Revoke an FPE key

**`destroy`** [[9.1.7]](#917-ckms-fpe-keys-destroy)  Destroy an FPE key

---

## 9.1.1 ckms fpe keys create

Create a new 256-bit FPE-FF1 key

### Usage
`ckms fpe keys create [options] [KEY_ID]
`
### Arguments
`--tag [-t] <TAG>` The tag to associate with the key. To specify multiple tags, use the option multiple times

` <KEY_ID>` The unique id of the key; a random uuid is generated if not specified

`--sensitive <SENSITIVE>` Sensitive: if set, the key will not be exportable

Possible values:  `"true", "false"` [default: `"false"`]

`--activation-date <ACTIVATION_DATE>` Activation date of the new object. Unix time in seconds (UTC). A date in the future creates the object in the Pre-Active state. Defaults to the creation time

`--deactivation-date <DEACTIVATION_DATE>` Deactivation date of the new object. Unix time in seconds (UTC). Once it has passed, the object becomes Deactivated and can no longer protect data

`--vendor-attribute <VENDOR:NAME=[TYPE:]VALUE>` Custom (vendor) attribute of the new object, as `VENDOR:NAME=[TYPE:]VALUE`.
`TYPE` is one of `text`, `integer`, `long-integer`, `big-integer`, `bytes`, `boolean`,
`date-time` (Unix seconds), `interval` or `date-time-extended`.
Without `TYPE` the value is hex bytes (the default of `ckms attributes set`).
To set several attributes, use the option multiple times.
On a key pair, both keys carry the attributes.



---

## 9.1.2 ckms fpe keys export

Export a key or secret data from the KMS

### Usage
`ckms fpe keys export [options] <KEY_FILE>
`
### Arguments
` <KEY_FILE>` The file to export the key to

`--key-id [-k] <KEY_ID>` The key or secret data unique identifier stored in the KMS. If not specified, tags should be specified

`--tag [-t] <TAG>` Tag to use to retrieve the key when no key or secret data id is specified. To specify multiple tags, use the option multiple times

`--key-format [-f] <EXPORT_FORMAT>` The format of the key

 - `json-ttlv` [default]. It should be the format to use to later re-import the key
 - `sec1-pem` and `sec1-der` only apply to NIST EC private keys (not Curve25519 or X448)
 - `pkcs1-pem` and `pkcs1-der` only apply to RSA private and public keys
 - `pkcs8-pem` and `pkcs8-der` only apply to RSA and EC private keys
 - `pgp-secret` exports an ASCII-armored `OpenPGP` transferable secret key accepted by `GnuPG`
 - `pgp-public` exports an ASCII-armored `OpenPGP` transferable public key accepted by `GnuPG`
 - `pgp-secret-binary` and `pgp-public-binary` export binary `OpenPGP` transferable keys
 - `raw` returns the raw bytes of
      - symmetric keys
      - Covercrypt keys
      - wrapped keys
      - secret data

Possible values:  `"json-ttlv", "sec1-pem", "sec1-der", "pkcs1-pem", "pkcs1-der", "pkcs8-pem", "pkcs8-der", "base64", "raw", "pgp-secret", "pgp-public", "pgp-secret-binary", "pgp-public-binary"` [default: `"json-ttlv"`]

`--unwrap [-u] <UNWRAP>` Unwrap the key if it is wrapped before export

Possible values:  `"true", "false"` [default: `"false"`]

`--wrap-key-id [-w] <WRAP_KEY_ID>` The id of the key/certificate (a.k.a. Key Encryption Key - KEK) to use to wrap this key before export

`--allow-revoked [-i] <ALLOW_REVOKED>` Allow exporting destroyed keys (revoked keys are exported without this flag).
The user must be the owner of the key.
Destroyed keys have their key material removed.

Possible values:  `"true", "false"` [default: `"false"`]

`--wrapping-algorithm [-m] <WRAPPING_ALGORITHM>` Wrapping algorithm to use when exporting the key
The possible wrapping algorithms are

 - using a symmetric KEK:
    - `nist-key-wrap` (default - RFC 3394, `CKM_AES_KEY_WRAP`)
    - `aes-key-wrap-padding` (RFC 5649, `CKM_AES_KEY_WRAP_PAD`)
    - `aes-gcm`
 - using an RSA KEK:
    - `rsa-oaep` (default - CKM-RSA-OAEP)
    - `rsa-aes-key-wrap` (CKM-RSA-AES-KEY-WRP)
    - `rsa-pkcs-v15` (CKM-RSA v1.5)

Possible values:  `"aes-key-wrap-padding", "nist-key-wrap", "aes-gcm", "rsa-pkcs-v15-sha1", "rsa-pkcs-v15", "rsa-oaep-sha1", "rsa-oaep", "rsa-aes-key-wrap-sha1", "rsa-aes-key-wrap"`



---

## 9.1.3 ckms fpe keys import

Import a secret data or a key in the KMS.

### Usage
`ckms fpe keys import [options] <KEY_FILE>
 [KEY_ID]
`
### Arguments
` <KEY_FILE>` The file holding the key or secret data to import

` <KEY_ID>` The unique ID of the key; a random UUID is generated if not specified

`--key-format [-f] <KEY_FORMAT>` The input format. `pgp` accepts `GnuPG` transferable public or secret keys in binary or ASCII-armored form

Possible values:  `"json-ttlv", "pem", "sec1", "pkcs1-priv", "pkcs1-pub", "pkcs8-priv", "pkcs8-pub", "aes", "chacha20", "pgp", "hss-lms-pub"` [default: `"json-ttlv"`]

`--public-key-id [-p] <PUBLIC_KEY_ID>` For a private key: the corresponding KMS public key ID, if any

`--private-key-id [-k] <PRIVATE_KEY_ID>` For a public key: the corresponding KMS private key ID, if any

`--certificate-id [-c] <CERTIFICATE_ID>` For a public or private key: the corresponding certificate ID, if any

`--unwrap [-u] <UNWRAP>` In the case of a JSON TTLV key, unwrap the key if it is wrapped before storing it

Possible values:  `"true", "false"` [default: `"false"`]

`--replace [-r] <REPLACE_EXISTING>` Replace an existing key under the same ID

Possible values:  `"true", "false"` [default: `"false"`]

`--tag [-t] <TAG>` The tag to associate with the key. To specify multiple tags, use the option multiple times

`--key-usage <KEY_USAGE>` The cryptographic operations the key is allowed to perform

Possible values:  `"sign", "verify", "encrypt", "decrypt", "wrap-key", "unwrap-key", "mac-generate", "mac-verify", "derive-key", "key-agreement", "certificate-sign", "crl-sign", "authenticate", "unrestricted"`

`--unwrapping-key-id <UNWRAPPING_KEY_ID>` For a wrapped JSON TTLV key imported with `--unwrap` into an HSM (a unique identifier starting with `hsm::`): the unique identifier of the unwrapping key on the target HSM. It replaces the wrapping key named by the file, which is the key of the HSM that wrapped the key and is usually not the same identifier on the target

`--wrapping-key-id [-w] <WRAPPING_KEY_ID>` The key encryption key (KEK) used to wrap this imported key with.
If the wrapping key is:

- A symmetric key, AES-GCM will be used,
- An RSA key, RSA-OAEP with SHA-256 will be used,
- An EC key, ECIES will be used (salsa20poly1305 for X25519),



---

## 9.1.4 ckms fpe keys wrap

Locally wrap a secret data or key in KMIP JSON TTLV format.

### Usage
`ckms fpe keys wrap [options] <KEY_FILE_IN>
 [KEY_FILE_OUT]
`
### Arguments
` <KEY_FILE_IN>` The KMIP JSON TTLV input key file to wrap

` <KEY_FILE_OUT>` The KMIP JSON output file. When not specified, the input file is overwritten

`--wrap-password [-p] <WRAP_PASSWORD>` A password to wrap the imported key. This password will be derived into an AES-256 symmetric key. For security reasons, a fresh salt is internally generated by `cosmian` and handled, and this final AES symmetric key will be displayed only once

`--wrap-key-b64 [-k] <WRAP_KEY_B64>` A symmetric key as a base 64 string to wrap the imported key

`--wrap-key-id [-i] <WRAP_KEY_ID>` The ID of a wrapping key in the KMS that will be exported and used to wrap the key

`--wrap-key-file [-f] <WRAP_KEY_FILE>` A wrapping key in a KMIP JSON TTLV file used to wrap the key



---

## 9.1.5 ckms fpe keys unwrap

Locally unwrap a secret data or key in KMIP JSON TTLV format.

### Usage
`ckms fpe keys unwrap [options] <KEY_FILE_IN>
 [KEY_FILE_OUT]
`
### Arguments
` <KEY_FILE_IN>` The KMIP JSON TTLV input key file to unwrap

` <KEY_FILE_OUT>` The KMIP JSON output file. When not specified the input file is overwritten

`--unwrap-key-b64 [-k] <UNWRAP_KEY_B64>` A symmetric key as a base 64 string to unwrap the imported key

`--unwrap-key-id [-i] <UNWRAP_KEY_ID>` The id of an unwrapping key in the KMS that will be exported and used to unwrap the key

`--unwrap-key-file [-f] <UNWRAP_KEY_FILE>` An unwrapping key in a KMIP JSON TTLV file used to unwrap the key



---

## 9.1.6 ckms fpe keys revoke

Revoke an FPE key

### Usage
`ckms fpe keys revoke [options] <REVOCATION_REASON>
`
### Arguments
` <REVOCATION_REASON>` The reason for the revocation as a string

`--reason-code [-r] <REASON_CODE>` The revocation reason code [default: unspecified]

`--key-id [-k] <KEY_ID>` The key unique identifier of the key to revoke. If not specified, tags should be specified

`--tag [-t] <TAG>` Tag to use to retrieve the key when no key id is specified. To specify multiple tags, use the option multiple times



---

## 9.1.7 ckms fpe keys destroy

Destroy an FPE key

### Usage
`ckms fpe keys destroy [options]`
### Arguments
`--key-id [-k] <KEY_ID>` The key unique identifier. If not specified, tags should be specified

`--tag [-t] <TAG>` Tag to use to retrieve the key when no key id is specified. To specify multiple tags, use the option multiple times

`--remove <REMOVE>` If the key should be removed from the database
If not specified, the key will be destroyed
but its metadata will still be available in the database.
Please note that the KMIP specification does not support the removal of objects.

Possible values:  `"true", "false"` [default: `"false"`]




---

## 9.2 ckms fpe encrypt

Encrypt data using AES-256 FF1 format-preserving encryption through KMIP

### Usage
`ckms fpe encrypt [options] [FILE]
`
### Arguments
`--key-id [-k] <KEY_ID>` The FPE key unique identifier

`--tag [-t] <TAG>` Tag to use to retrieve the key when no key id is specified. To specify multiple tags, use the option multiple times

`--type <DATA_TYPE>` The FPE data type

Possible values:  `"text", "integer", "float"` [default: `"text"`]

`--alphabet <ALPHABET>` The alphabet to use for encryption/decryption

`--tweak <TWEAK>` Optional tweak bytes as a hex string

` <FILE>` Input file to read from. If not specified, reads from stdin

`--output-file [-o] <OUTPUT_FILE>` Write the output to a file instead of stdout



---

## 9.3 ckms fpe decrypt

Decrypt data using AES-256 FF1 format-preserving encryption through KMIP

### Usage
`ckms fpe decrypt [options] [FILE]
`
### Arguments
`--key-id [-k] <KEY_ID>` The FPE key unique identifier

`--tag [-t] <TAG>` Tag to use to retrieve the key when no key id is specified. To specify multiple tags, use the option multiple times

`--type <DATA_TYPE>` The FPE data type

Possible values:  `"text", "integer", "float"` [default: `"text"`]

`--alphabet <ALPHABET>` The alphabet to use for encryption/decryption

`--tweak <TWEAK>` Optional tweak bytes as a hex string

` <FILE>` Input file to read from. If not specified, reads from stdin

`--output-file [-o] <OUTPUT_FILE>` Write the output to a file instead of stdout




---

## 10 ckms pqc

Manage post-quantum keys (ML-KEM, ML-DSA, Hybrid KEM, SLH-DSA). Encrypt, decrypt, encapsulate, decapsulate, sign, and verify (also HSS/LMS signatures)

### Usage
`ckms pqc <subcommand>`

### Subcommands

**`keys`** [[10.1]](#101-ckms-pqc-keys)  Manage post-quantum keys (ML-KEM, ML-DSA)

**`encrypt`** [[10.2]](#102-ckms-pqc-encrypt)  Encrypt a file with a PQC KEM public key (ML-KEM-512/768/1024, X25519MLKEM768, X448MLKEM1024, `ConfigurableKEM`): KEM encapsulation on the KMS, then AES-256-GCM locally

**`decrypt`** [[10.3]](#103-ckms-pqc-decrypt)  Decrypt a file produced by `ckms pqc encrypt` (or the Web UI) with the PQC KEM private key

**`encapsulate`** [[10.4]](#104-ckms-pqc-encapsulate)  Encapsulate using a PQC public key (ML-KEM-512/768/1024, X25519MLKEM768, X448MLKEM1024)

**`decapsulate`** [[10.5]](#105-ckms-pqc-decapsulate)  Decapsulate a KEM ciphertext using a private key (ML-KEM or Hybrid KEM)

**`sign`** [[10.6]](#106-ckms-pqc-sign)  Sign data using a PQC private key (ML-DSA-44/65/87 or SLH-DSA).

**`sign-verify`** [[10.7]](#107-ckms-pqc-sign-verify)  Verify a PQC signature (ML-DSA, SLH-DSA or HSS/LMS) for a given data file.

---

## 10.1 ckms pqc keys

Manage post-quantum keys (ML-KEM, ML-DSA)

### Usage
`ckms pqc keys <subcommand>`

### Subcommands

**`activate`** [[10.1.1]](#1011-ckms-pqc-keys-activate)  Activate a cryptographic object (key, certificate, etc.)

**`disable`** [[10.1.2]](#1012-ckms-pqc-keys-disable)  Disable (freeze) an object: every cryptographic use is refused until it is enabled again

**`enable`** [[10.1.3]](#1013-ckms-pqc-keys-enable)  Enable an object frozen by `disable`: it can be used again

**`create`** [[10.1.4]](#1014-ckms-pqc-keys-create)  Create a new post-quantum key pair (ML-KEM, ML-DSA, SLH-DSA, or HSS/LMS on an HSM).

**`export`** [[10.1.5]](#1015-ckms-pqc-keys-export)  Export a key or secret data from the KMS

**`import`** [[10.1.6]](#1016-ckms-pqc-keys-import)  Import a secret data or a key in the KMS.

**`wrap`** [[10.1.7]](#1017-ckms-pqc-keys-wrap)  Locally wrap a secret data or key in KMIP JSON TTLV format.

**`unwrap`** [[10.1.8]](#1018-ckms-pqc-keys-unwrap)  Locally unwrap a secret data or key in KMIP JSON TTLV format.

**`revoke`** [[10.1.9]](#1019-ckms-pqc-keys-revoke)  Revoke a PQC public or private key

**`destroy`** [[10.1.10]](#10110-ckms-pqc-keys-destroy)  Destroy a PQC public or private key

**`re-key`** [[10.1.11]](#10111-ckms-pqc-keys-re-key)  Rotate an existing asymmetric key pair, generating a new private/public key pair

**`set-rotation-policy`** [[10.1.12]](#10112-ckms-pqc-keys-set-rotation-policy)  Set the automatic rotation policy on a key or key pair.

**`get-rotation-policy`** [[10.1.13]](#10113-ckms-pqc-keys-get-rotation-policy)  Get the automatic rotation policy for a key or key pair.

---

## 10.1.1 ckms pqc keys activate

Activate a cryptographic object (key, certificate, etc.)

### Usage
`ckms pqc keys activate [options]`
### Arguments
`--key-id [-k] <KEY_ID>` The key unique identifier of the key to activate. If not specified, tags should be specified

`--tag [-t] <TAG>` Tag to use to retrieve the key when no key id is specified. To specify multiple tags, use the option multiple times



---

## 10.1.2 ckms pqc keys disable

Disable (freeze) an object: every cryptographic use is refused until it is enabled again

### Usage
`ckms pqc keys disable [options]`
### Arguments
`--key-id [-k] <KEY_ID>` The unique identifier of the object. If not specified, tags should be specified

`--tag [-t] <TAG>` Tag selecting every object to act on when no key id is specified (bulk). To specify multiple tags, use the option multiple times: all must match



---

## 10.1.3 ckms pqc keys enable

Enable an object frozen by `disable`: it can be used again

### Usage
`ckms pqc keys enable [options]`
### Arguments
`--key-id [-k] <KEY_ID>` The unique identifier of the object. If not specified, tags should be specified

`--tag [-t] <TAG>` Tag selecting every object to act on when no key id is specified (bulk). To specify multiple tags, use the option multiple times: all must match



---

## 10.1.4 ckms pqc keys create

Create a new post-quantum key pair (ML-KEM, ML-DSA, SLH-DSA, or HSS/LMS on an HSM).

### Usage
`ckms pqc keys create [options] [PRIVATE_KEY_ID]
`
### Arguments
`--algorithm [-a] <ALGORITHM>` The PQC algorithm to use

Possible values:  `"ml-kem-512", "ml-kem-768", "ml-kem-1024", "ml-dsa-44", "ml-dsa-65", "ml-dsa-87", "x25519-ml-kem-768", "x448-ml-kem-1024", "slh-dsa-sha2-128s", "slh-dsa-sha2-128f", "slh-dsa-sha2-192s", "slh-dsa-sha2-192f", "slh-dsa-sha2-256s", "slh-dsa-sha2-256f", "slh-dsa-shake-128s", "slh-dsa-shake-128f", "slh-dsa-shake-192s", "slh-dsa-shake-192f", "slh-dsa-shake-256s", "slh-dsa-shake-256f", "ml-kem-512-p256", "ml-kem-768-p256", "ml-kem-512-curve25519", "ml-kem-768-curve25519", "hss-lms"`

`--tag [-t] <TAG>` Tag to associate with the key pair. To specify multiple tags, use the option multiple times

`--sensitive <SENSITIVE>` Sensitive: if set, the private key will not be exportable

Possible values:  `"true", "false"` [default: `"false"`]

`--hss-parameters <LEVELS>` HSS/LMS parameter set, required with `hss-lms`: the levels from top to bottom, comma-separated, each `<LMS type>/<LM-OTS type>` (IANA names), e.g. `LMS_SHA256_M32_H10/LMOTS_SHA256_N32_W4,LMS_SHA256_M32_H5/LMOTS_SHA256_N32_W8`

` <PRIVATE_KEY_ID>` The HSM private key id `hsm::[<model>::]<slot>::<key id>`, required with `hss-lms` (HSS/LMS keys are only created on an HSM)

`--enroll-keyset [-n] <ENROLL_KEYSET>` Enroll this key in a keyset so it can be addressed via `name@latest`,
`name@first`, `name@N` syntax. The keyset name is set automatically to
the key's own ID returned by the server.

Possible values:  `"true", "false"` [default: `"false"`]

`--rotation-interval <ROTATE_INTERVAL>` Rotation interval in seconds. The key will be automatically re-keyed at this interval. Set to 0 to disable automatic rotation while preserving other policy fields

`--rotation-offset <ROTATE_OFFSET>` Offset in seconds of each automatic re-key: the new key is activated this long after the rotation and stays Pre-Active until then (KMIP Rotate Offset)

`--activation-date <ACTIVATION_DATE>` Activation date of the new object. Unix time in seconds (UTC). A date in the future creates the object in the Pre-Active state. Defaults to the creation time

`--deactivation-date <DEACTIVATION_DATE>` Deactivation date of the new object. Unix time in seconds (UTC). Once it has passed, the object becomes Deactivated and can no longer protect data

`--vendor-attribute <VENDOR:NAME=[TYPE:]VALUE>` Custom (vendor) attribute of the new object, as `VENDOR:NAME=[TYPE:]VALUE`.
`TYPE` is one of `text`, `integer`, `long-integer`, `big-integer`, `bytes`, `boolean`,
`date-time` (Unix seconds), `interval` or `date-time-extended`.
Without `TYPE` the value is hex bytes (the default of `ckms attributes set`).
To set several attributes, use the option multiple times.
On a key pair, both keys carry the attributes.



---

## 10.1.5 ckms pqc keys export

Export a key or secret data from the KMS

### Usage
`ckms pqc keys export [options] <KEY_FILE>
`
### Arguments
` <KEY_FILE>` The file to export the key to

`--key-id [-k] <KEY_ID>` The key or secret data unique identifier stored in the KMS. If not specified, tags should be specified

`--tag [-t] <TAG>` Tag to use to retrieve the key when no key or secret data id is specified. To specify multiple tags, use the option multiple times

`--key-format [-f] <EXPORT_FORMAT>` The format of the key

 - `json-ttlv` [default]. It should be the format to use to later re-import the key
 - `sec1-pem` and `sec1-der` only apply to NIST EC private keys (not Curve25519 or X448)
 - `pkcs1-pem` and `pkcs1-der` only apply to RSA private and public keys
 - `pkcs8-pem` and `pkcs8-der` only apply to RSA and EC private keys
 - `pgp-secret` exports an ASCII-armored `OpenPGP` transferable secret key accepted by `GnuPG`
 - `pgp-public` exports an ASCII-armored `OpenPGP` transferable public key accepted by `GnuPG`
 - `pgp-secret-binary` and `pgp-public-binary` export binary `OpenPGP` transferable keys
 - `raw` returns the raw bytes of
      - symmetric keys
      - Covercrypt keys
      - wrapped keys
      - secret data

Possible values:  `"json-ttlv", "sec1-pem", "sec1-der", "pkcs1-pem", "pkcs1-der", "pkcs8-pem", "pkcs8-der", "base64", "raw", "pgp-secret", "pgp-public", "pgp-secret-binary", "pgp-public-binary"` [default: `"json-ttlv"`]

`--unwrap [-u] <UNWRAP>` Unwrap the key if it is wrapped before export

Possible values:  `"true", "false"` [default: `"false"`]

`--wrap-key-id [-w] <WRAP_KEY_ID>` The id of the key/certificate (a.k.a. Key Encryption Key - KEK) to use to wrap this key before export

`--allow-revoked [-i] <ALLOW_REVOKED>` Allow exporting destroyed keys (revoked keys are exported without this flag).
The user must be the owner of the key.
Destroyed keys have their key material removed.

Possible values:  `"true", "false"` [default: `"false"`]

`--wrapping-algorithm [-m] <WRAPPING_ALGORITHM>` Wrapping algorithm to use when exporting the key
The possible wrapping algorithms are

 - using a symmetric KEK:
    - `nist-key-wrap` (default - RFC 3394, `CKM_AES_KEY_WRAP`)
    - `aes-key-wrap-padding` (RFC 5649, `CKM_AES_KEY_WRAP_PAD`)
    - `aes-gcm`
 - using an RSA KEK:
    - `rsa-oaep` (default - CKM-RSA-OAEP)
    - `rsa-aes-key-wrap` (CKM-RSA-AES-KEY-WRP)
    - `rsa-pkcs-v15` (CKM-RSA v1.5)

Possible values:  `"aes-key-wrap-padding", "nist-key-wrap", "aes-gcm", "rsa-pkcs-v15-sha1", "rsa-pkcs-v15", "rsa-oaep-sha1", "rsa-oaep", "rsa-aes-key-wrap-sha1", "rsa-aes-key-wrap"`



---

## 10.1.6 ckms pqc keys import

Import a secret data or a key in the KMS.

### Usage
`ckms pqc keys import [options] <KEY_FILE>
 [KEY_ID]
`
### Arguments
` <KEY_FILE>` The file holding the key or secret data to import

` <KEY_ID>` The unique ID of the key; a random UUID is generated if not specified

`--key-format [-f] <KEY_FORMAT>` The input format. `pgp` accepts `GnuPG` transferable public or secret keys in binary or ASCII-armored form

Possible values:  `"json-ttlv", "pem", "sec1", "pkcs1-priv", "pkcs1-pub", "pkcs8-priv", "pkcs8-pub", "aes", "chacha20", "pgp", "hss-lms-pub"` [default: `"json-ttlv"`]

`--public-key-id [-p] <PUBLIC_KEY_ID>` For a private key: the corresponding KMS public key ID, if any

`--private-key-id [-k] <PRIVATE_KEY_ID>` For a public key: the corresponding KMS private key ID, if any

`--certificate-id [-c] <CERTIFICATE_ID>` For a public or private key: the corresponding certificate ID, if any

`--unwrap [-u] <UNWRAP>` In the case of a JSON TTLV key, unwrap the key if it is wrapped before storing it

Possible values:  `"true", "false"` [default: `"false"`]

`--replace [-r] <REPLACE_EXISTING>` Replace an existing key under the same ID

Possible values:  `"true", "false"` [default: `"false"`]

`--tag [-t] <TAG>` The tag to associate with the key. To specify multiple tags, use the option multiple times

`--key-usage <KEY_USAGE>` The cryptographic operations the key is allowed to perform

Possible values:  `"sign", "verify", "encrypt", "decrypt", "wrap-key", "unwrap-key", "mac-generate", "mac-verify", "derive-key", "key-agreement", "certificate-sign", "crl-sign", "authenticate", "unrestricted"`

`--unwrapping-key-id <UNWRAPPING_KEY_ID>` For a wrapped JSON TTLV key imported with `--unwrap` into an HSM (a unique identifier starting with `hsm::`): the unique identifier of the unwrapping key on the target HSM. It replaces the wrapping key named by the file, which is the key of the HSM that wrapped the key and is usually not the same identifier on the target

`--wrapping-key-id [-w] <WRAPPING_KEY_ID>` The key encryption key (KEK) used to wrap this imported key with.
If the wrapping key is:

- A symmetric key, AES-GCM will be used,
- An RSA key, RSA-OAEP with SHA-256 will be used,
- An EC key, ECIES will be used (salsa20poly1305 for X25519),



---

## 10.1.7 ckms pqc keys wrap

Locally wrap a secret data or key in KMIP JSON TTLV format.

### Usage
`ckms pqc keys wrap [options] <KEY_FILE_IN>
 [KEY_FILE_OUT]
`
### Arguments
` <KEY_FILE_IN>` The KMIP JSON TTLV input key file to wrap

` <KEY_FILE_OUT>` The KMIP JSON output file. When not specified, the input file is overwritten

`--wrap-password [-p] <WRAP_PASSWORD>` A password to wrap the imported key. This password will be derived into an AES-256 symmetric key. For security reasons, a fresh salt is internally generated by `cosmian` and handled, and this final AES symmetric key will be displayed only once

`--wrap-key-b64 [-k] <WRAP_KEY_B64>` A symmetric key as a base 64 string to wrap the imported key

`--wrap-key-id [-i] <WRAP_KEY_ID>` The ID of a wrapping key in the KMS that will be exported and used to wrap the key

`--wrap-key-file [-f] <WRAP_KEY_FILE>` A wrapping key in a KMIP JSON TTLV file used to wrap the key



---

## 10.1.8 ckms pqc keys unwrap

Locally unwrap a secret data or key in KMIP JSON TTLV format.

### Usage
`ckms pqc keys unwrap [options] <KEY_FILE_IN>
 [KEY_FILE_OUT]
`
### Arguments
` <KEY_FILE_IN>` The KMIP JSON TTLV input key file to unwrap

` <KEY_FILE_OUT>` The KMIP JSON output file. When not specified the input file is overwritten

`--unwrap-key-b64 [-k] <UNWRAP_KEY_B64>` A symmetric key as a base 64 string to unwrap the imported key

`--unwrap-key-id [-i] <UNWRAP_KEY_ID>` The id of an unwrapping key in the KMS that will be exported and used to unwrap the key

`--unwrap-key-file [-f] <UNWRAP_KEY_FILE>` An unwrapping key in a KMIP JSON TTLV file used to unwrap the key



---

## 10.1.9 ckms pqc keys revoke

Revoke a PQC public or private key

### Usage
`ckms pqc keys revoke [options] <REVOCATION_REASON>
`
### Arguments
` <REVOCATION_REASON>` The reason for the revocation as a string

`--reason-code [-r] <REASON_CODE>` The revocation reason code [default: unspecified]

`--key-id [-k] <KEY_ID>` The key unique identifier of the key to revoke

`--tag [-t] <TAG>` Tag to use to retrieve the key when no key id is specified



---

## 10.1.10 ckms pqc keys destroy

Destroy a PQC public or private key

### Usage
`ckms pqc keys destroy [options]`
### Arguments
`--key-id [-k] <KEY_ID>` The key unique identifier of the key to destroy

`--tag [-t] <TAG>` Tag to use to retrieve the key when no key id is specified

`--remove <REMOVE>` Remove the key from the database entirely

Possible values:  `"true", "false"` [default: `"false"`]



---

## 10.1.11 ckms pqc keys re-key

Rotate an existing asymmetric key pair, generating a new private/public key pair

### Usage
`ckms pqc keys re-key [options]`
### Arguments
`--key-id [-k] <KEY_ID>` The unique identifier of the private key to re-key



---

## 10.1.12 ckms pqc keys set-rotation-policy

Set the automatic rotation policy on a key or key pair.

### Usage
`ckms pqc keys set-rotation-policy [options]`
### Arguments
`--key-id [-k] <KEY_ID>` The unique identifier of the key to set the rotation policy on

`--interval [-i] <INTERVAL_SECS>` Rotation interval in seconds. The key will be automatically re-keyed at this interval. Set to 0 to disable automatic rotation while preserving other policy fields

`--offset [-o] <OFFSET_SECS>` Offset in seconds of each automatic re-key: the new key is activated this long after the rotation and stays Pre-Active until then (KMIP Rotate Offset)

`--rotation-name [-n] <ROTATE_NAME>` A keyset name for addressing key generations via name@latest, name@first, name@N syntax. Must not contain the '@' character



---

## 10.1.13 ckms pqc keys get-rotation-policy

Get the automatic rotation policy for a key or key pair.

### Usage
`ckms pqc keys get-rotation-policy [options]`
### Arguments
`--key-id [-k] <KEY_ID>` The unique identifier of the key to get the rotation policy from




---

## 10.2 ckms pqc encrypt

Encrypt a file with a PQC KEM public key (ML-KEM-512/768/1024, X25519MLKEM768, X448MLKEM1024, `ConfigurableKEM`): KEM encapsulation on the KMS, then AES-256-GCM locally

### Usage
`ckms pqc encrypt [options] <FILE>
`
### Arguments
` <FILE>` The file to encrypt

`--key-id [-k] <KEY_ID>` The public key unique identifier. If not specified, tags should be specified

`--tag [-t] <TAG>` Tag to use to retrieve the key when no key id is specified. To specify multiple tags, use the option multiple times

`--output-file [-o] <OUTPUT_FILE>` The encrypted output file path (default: the input file with the `enc` extension)



---

## 10.3 ckms pqc decrypt

Decrypt a file produced by `ckms pqc encrypt` (or the Web UI) with the PQC KEM private key

### Usage
`ckms pqc decrypt [options] <FILE>
`
### Arguments
` <FILE>` The file to decrypt

`--key-id [-k] <KEY_ID>` The private key unique identifier. If not specified, tags should be specified

`--tag [-t] <TAG>` Tag to use to retrieve the key when no key id is specified. To specify multiple tags, use the option multiple times

`--output-file [-o] <OUTPUT_FILE>` The decrypted output file path (default: the input file with the `plain` extension)



---

## 10.4 ckms pqc encapsulate

Encapsulate using a PQC public key (ML-KEM-512/768/1024, X25519MLKEM768, X448MLKEM1024)

### Usage
`ckms pqc encapsulate [options]`
### Arguments
`--key-id [-k] <KEY_ID>` The public key unique identifier

`--tag [-t] <TAG>` Tag to use to retrieve the key when no key id is specified

`--output-file [-o] <OUTPUT_FILE>` The output file path for the encapsulation (ciphertext)



---

## 10.5 ckms pqc decapsulate

Decapsulate a KEM ciphertext using a private key (ML-KEM or Hybrid KEM)

### Usage
`ckms pqc decapsulate [options] <FILE>
`
### Arguments
` <FILE>` The encapsulation file to decapsulate

`--key-id [-k] <KEY_ID>` The private key unique identifier

`--tag [-t] <TAG>` Tag to use to retrieve the key when no key id is specified

`--output-file [-o] <OUTPUT_FILE>` The output file path for the shared secret



---

## 10.6 ckms pqc sign

Sign data using a PQC private key (ML-DSA-44/65/87 or SLH-DSA).

### Usage
`ckms pqc sign [options] <FILE>
`
### Arguments
` <FILE>` The file to sign

`--key-id [-k] <KEY_ID>` The private key unique identifier

`--tag [-t] <TAG>` Tag to use to retrieve the key when no key id is specified

`--output-file [-o] <OUTPUT_FILE>` The signature output file path



---

## 10.7 ckms pqc sign-verify

Verify a PQC signature (ML-DSA, SLH-DSA or HSS/LMS) for a given data file.

### Usage
`ckms pqc sign-verify [options] <FILE>
 <SIGNATURE_FILE>
`
### Arguments
` <FILE>` The data that was signed

` <SIGNATURE_FILE>` The signature file

`--key-id [-k] <KEY_ID>` The public key unique identifier

`--tag [-t] <TAG>` Tag to use to retrieve the key when no key id is specified




---

## 11 ckms pgp

Create, import, export and use `OpenPGP` keys (non-FIPS builds only)

### Usage
`ckms pgp <subcommand>`

### Subcommands

**`keys`** [[11.1]](#111-ckms-pgp-keys)  Create, revoke, and destroy `OpenPGP` keys

**`export`** [[11.2]](#112-ckms-pgp-export)  Export a key or secret data from the KMS

**`import`** [[11.3]](#113-ckms-pgp-import)  Import a secret data or a key in the KMS.

**`encrypt`** [[11.4]](#114-ckms-pgp-encrypt)  Encrypt a file to an `OpenPGP` key

**`decrypt`** [[11.5]](#115-ckms-pgp-decrypt)  Decrypt an `OpenPGP` message

**`sign`** [[11.6]](#116-ckms-pgp-sign)  Sign data with an `OpenPGP` key

**`sign-verify`** [[11.7]](#117-ckms-pgp-sign-verify)  Verify an `OpenPGP` detached signature for a given data file

---

## 11.1 ckms pgp keys

Create, revoke, and destroy `OpenPGP` keys

### Usage
`ckms pgp keys <subcommand>`

### Subcommands

**`create`** [[11.1.1]](#1111-ckms-pgp-keys-create)  Create a new `OpenPGP` key (v4 transferable secret key)

**`revoke`** [[11.1.2]](#1112-ckms-pgp-keys-revoke)  Revoke an `OpenPGP` key

**`destroy`** [[11.1.3]](#1113-ckms-pgp-keys-destroy)  Destroy an `OpenPGP` key

---

## 11.1.1 ckms pgp keys create

Create a new `OpenPGP` key (v4 transferable secret key)

### Usage
`ckms pgp keys create [options] [KEY_ID]
`
### Arguments
`--algorithm [-a] <ALGORITHM>` The `OpenPGP` key algorithm

Possible values:  `"ed25519", "rsa"` [default: `"ed25519"`]

`--size_in_bits [-s] <KEY_SIZE>` RSA modulus size in bits: 2048, 3072 or 4096. Ignored unless `--algorithm rsa`

`--user-id [-u] <USER_ID>` The `OpenPGP` User ID packet, e.g. "Alice <alice@example.com>"

`--tag [-t] <TAG>` The tag to associate with the key. Repeat for multiple tags

` <KEY_ID>` The unique id of the key; a random uuid is generated if not specified

`--sensitive <SENSITIVE>` Sensitive: if set, the key will not be exportable

Possible values:  `"true", "false"` [default: `"false"`]

`--wrapping-key-id [-w] <WRAPPING_KEY_ID>` The key encryption key (KEK) used to wrap this new key with. Note: a wrapped `OpenPGP` key cannot be unwrapped on export

`--activation-date <ACTIVATION_DATE>` Activation date of the new object. Unix time in seconds (UTC). A date in the future creates the object in the Pre-Active state. Defaults to the creation time

`--deactivation-date <DEACTIVATION_DATE>` Deactivation date of the new object. Unix time in seconds (UTC). Once it has passed, the object becomes Deactivated and can no longer protect data

`--vendor-attribute <VENDOR:NAME=[TYPE:]VALUE>` Custom (vendor) attribute of the new object, as `VENDOR:NAME=[TYPE:]VALUE`.
`TYPE` is one of `text`, `integer`, `long-integer`, `big-integer`, `bytes`, `boolean`,
`date-time` (Unix seconds), `interval` or `date-time-extended`.
Without `TYPE` the value is hex bytes (the default of `ckms attributes set`).
To set several attributes, use the option multiple times.
On a key pair, both keys carry the attributes.



---

## 11.1.2 ckms pgp keys revoke

Revoke an `OpenPGP` key

### Usage
`ckms pgp keys revoke [options] <REVOCATION_REASON>
`
### Arguments
` <REVOCATION_REASON>` The reason for the revocation as a string

`--reason-code [-r] <REASON_CODE>` The revocation reason code [default: unspecified]

`--key-id [-k] <KEY_ID>` The key unique identifier of the key to revoke. If not specified, tags should be specified

`--tag [-t] <TAG>` Tag to use to retrieve the key when no key id is specified. To specify multiple tags, use the option multiple times



---

## 11.1.3 ckms pgp keys destroy

Destroy an `OpenPGP` key

### Usage
`ckms pgp keys destroy [options]`
### Arguments
`--key-id [-k] <KEY_ID>` The key unique identifier of the key to destroy If not specified, tags should be specified

`--tag [-t] <TAG>` Tag to use to retrieve the key when no key id is specified. To specify multiple tags, use the option multiple times

`--remove <REMOVE>` If the key should be removed from the database
If not specified, the key will be destroyed
but its metadata will still be available in the database.

Possible values:  `"true", "false"` [default: `"false"`]




---

## 11.2 ckms pgp export

Export a key or secret data from the KMS

### Usage
`ckms pgp export [options] <KEY_FILE>
`
### Arguments
` <KEY_FILE>` The file to export the key to

`--key-id [-k] <KEY_ID>` The key or secret data unique identifier stored in the KMS. If not specified, tags should be specified

`--tag [-t] <TAG>` Tag to use to retrieve the key when no key or secret data id is specified. To specify multiple tags, use the option multiple times

`--key-format [-f] <EXPORT_FORMAT>` The format of the key

 - `json-ttlv` [default]. It should be the format to use to later re-import the key
 - `sec1-pem` and `sec1-der` only apply to NIST EC private keys (not Curve25519 or X448)
 - `pkcs1-pem` and `pkcs1-der` only apply to RSA private and public keys
 - `pkcs8-pem` and `pkcs8-der` only apply to RSA and EC private keys
 - `pgp-secret` exports an ASCII-armored `OpenPGP` transferable secret key accepted by `GnuPG`
 - `pgp-public` exports an ASCII-armored `OpenPGP` transferable public key accepted by `GnuPG`
 - `pgp-secret-binary` and `pgp-public-binary` export binary `OpenPGP` transferable keys
 - `raw` returns the raw bytes of
      - symmetric keys
      - Covercrypt keys
      - wrapped keys
      - secret data

Possible values:  `"json-ttlv", "sec1-pem", "sec1-der", "pkcs1-pem", "pkcs1-der", "pkcs8-pem", "pkcs8-der", "base64", "raw", "pgp-secret", "pgp-public", "pgp-secret-binary", "pgp-public-binary"` [default: `"json-ttlv"`]

`--unwrap [-u] <UNWRAP>` Unwrap the key if it is wrapped before export

Possible values:  `"true", "false"` [default: `"false"`]

`--wrap-key-id [-w] <WRAP_KEY_ID>` The id of the key/certificate (a.k.a. Key Encryption Key - KEK) to use to wrap this key before export

`--allow-revoked [-i] <ALLOW_REVOKED>` Allow exporting destroyed keys (revoked keys are exported without this flag).
The user must be the owner of the key.
Destroyed keys have their key material removed.

Possible values:  `"true", "false"` [default: `"false"`]

`--wrapping-algorithm [-m] <WRAPPING_ALGORITHM>` Wrapping algorithm to use when exporting the key
The possible wrapping algorithms are

 - using a symmetric KEK:
    - `nist-key-wrap` (default - RFC 3394, `CKM_AES_KEY_WRAP`)
    - `aes-key-wrap-padding` (RFC 5649, `CKM_AES_KEY_WRAP_PAD`)
    - `aes-gcm`
 - using an RSA KEK:
    - `rsa-oaep` (default - CKM-RSA-OAEP)
    - `rsa-aes-key-wrap` (CKM-RSA-AES-KEY-WRP)
    - `rsa-pkcs-v15` (CKM-RSA v1.5)

Possible values:  `"aes-key-wrap-padding", "nist-key-wrap", "aes-gcm", "rsa-pkcs-v15-sha1", "rsa-pkcs-v15", "rsa-oaep-sha1", "rsa-oaep", "rsa-aes-key-wrap-sha1", "rsa-aes-key-wrap"`



---

## 11.3 ckms pgp import

Import a secret data or a key in the KMS.

### Usage
`ckms pgp import [options] <KEY_FILE>
 [KEY_ID]
`
### Arguments
` <KEY_FILE>` The file holding the key or secret data to import

` <KEY_ID>` The unique ID of the key; a random UUID is generated if not specified

`--key-format [-f] <KEY_FORMAT>` The input format. `pgp` accepts `GnuPG` transferable public or secret keys in binary or ASCII-armored form

Possible values:  `"json-ttlv", "pem", "sec1", "pkcs1-priv", "pkcs1-pub", "pkcs8-priv", "pkcs8-pub", "aes", "chacha20", "pgp", "hss-lms-pub"` [default: `"json-ttlv"`]

`--public-key-id [-p] <PUBLIC_KEY_ID>` For a private key: the corresponding KMS public key ID, if any

`--private-key-id [-k] <PRIVATE_KEY_ID>` For a public key: the corresponding KMS private key ID, if any

`--certificate-id [-c] <CERTIFICATE_ID>` For a public or private key: the corresponding certificate ID, if any

`--unwrap [-u] <UNWRAP>` In the case of a JSON TTLV key, unwrap the key if it is wrapped before storing it

Possible values:  `"true", "false"` [default: `"false"`]

`--replace [-r] <REPLACE_EXISTING>` Replace an existing key under the same ID

Possible values:  `"true", "false"` [default: `"false"`]

`--tag [-t] <TAG>` The tag to associate with the key. To specify multiple tags, use the option multiple times

`--key-usage <KEY_USAGE>` The cryptographic operations the key is allowed to perform

Possible values:  `"sign", "verify", "encrypt", "decrypt", "wrap-key", "unwrap-key", "mac-generate", "mac-verify", "derive-key", "key-agreement", "certificate-sign", "crl-sign", "authenticate", "unrestricted"`

`--unwrapping-key-id <UNWRAPPING_KEY_ID>` For a wrapped JSON TTLV key imported with `--unwrap` into an HSM (a unique identifier starting with `hsm::`): the unique identifier of the unwrapping key on the target HSM. It replaces the wrapping key named by the file, which is the key of the HSM that wrapped the key and is usually not the same identifier on the target

`--wrapping-key-id [-w] <WRAPPING_KEY_ID>` The key encryption key (KEK) used to wrap this imported key with.
If the wrapping key is:

- A symmetric key, AES-GCM will be used,
- An RSA key, RSA-OAEP with SHA-256 will be used,
- An EC key, ECIES will be used (salsa20poly1305 for X25519),



---

## 11.4 ckms pgp encrypt

Encrypt a file to an `OpenPGP` key

### Usage
`ckms pgp encrypt [options] <FILE>
`
### Arguments
` <FILE>` The file to encrypt

`--key-id [-k] <KEY_ID>` The `OpenPGP` key unique identifier. If not specified, tags should be specified

`--tag [-t] <TAG>` Tag to use to retrieve the key when no key id is specified. Repeat for multiple tags

`--output-file [-o] <OUTPUT_FILE>` The encrypted output file path. Defaults to `<FILE>.gpg`



---

## 11.5 ckms pgp decrypt

Decrypt an `OpenPGP` message

### Usage
`ckms pgp decrypt [options] <FILE>
`
### Arguments
` <FILE>` The file to decrypt

`--key-id [-k] <KEY_ID>` The `OpenPGP` key unique identifier. If not specified, tags should be specified

`--tag [-t] <TAG>` Tag to use to retrieve the key when no key id is specified. Repeat for multiple tags

`--output-file [-o] <OUTPUT_FILE>` The decrypted output file path. Defaults to `<FILE>.plain`



---

## 11.6 ckms pgp sign

Sign data with an `OpenPGP` key

### Usage
`ckms pgp sign [options] <FILE>
`
### Arguments
` <FILE>` The file to sign

`--key-id [-k] <KEY_ID>` The `OpenPGP` key unique identifier If not specified, tags should be specified

`--tag [-t] <TAG>` Tag to use to retrieve the key when no key id is specified. To specify multiple tags, use the option multiple times

`--output-file [-o] <OUTPUT_FILE>` The signature output file path



---

## 11.7 ckms pgp sign-verify

Verify an `OpenPGP` detached signature for a given data file

### Usage
`ckms pgp sign-verify [options] <FILE>
 <SIGNATURE_FILE>
`
### Arguments
` <FILE>` The data that was signed

` <SIGNATURE_FILE>` The detached signature file (binary or ASCII-armored)

`--key-id [-k] <KEY_ID>` The `OpenPGP` key unique identifier If not specified, tags should be specified

`--tag [-t] <TAG>` Tag to use to retrieve the key when no key id is specified. To specify multiple tags, use the option multiple times




---

## 12 ckms tokenize

Anonymization utilities: hash, noise, word masking, pattern masking, aggregation, and scaling

### Usage
`ckms tokenize <subcommand>`

### Subcommands

**`hash`** [[12.1]](#121-ckms-tokenize-hash)  Hash a string with SHA2, SHA3, or Argon2

**`noise`** [[12.2]](#122-ckms-tokenize-noise)  Add statistical noise to a number or date

**`word-mask`** [[12.3]](#123-ckms-tokenize-word-mask)  Replace sensitive words with "XXXX"

**`word-tokenize`** [[12.4]](#124-ckms-tokenize-word-tokenize)  Replace sensitive words with consistent random hex tokens

**`word-pattern-mask`** [[12.5]](#125-ckms-tokenize-word-pattern-mask)  Replace regex-matched substrings with a replacement string

**`aggregate-number`** [[12.6]](#126-ckms-tokenize-aggregate-number)  Round a number to the nearest power of ten

**`aggregate-date`** [[12.7]](#127-ckms-tokenize-aggregate-date)  Truncate a date to a specified time unit

**`scale-number`** [[12.8]](#128-ckms-tokenize-scale-number)  Normalize and scale a number using z-score transformation

---

## 12.1 ckms tokenize hash

Hash a string with SHA2, SHA3, or Argon2

### Usage
`ckms tokenize hash [options]`
### Arguments
`--data [-d] <DATA>` Input string to hash

`--method [-m] <METHOD>` Hash algorithm: sha2, sha3, or argon2

`--salt <SALT>` Optional hex-encoded salt bytes



---

## 12.2 ckms tokenize noise

Add statistical noise to a number or date

### Usage
`ckms tokenize noise [options]`
### Arguments
`--data [-d] <DATA>` Input value (float, integer, or RFC3339 date string)

`--data-type [-t] <DATA_TYPE>` Data type: float, integer, or date

`--method [-m] <METHOD>` Noise distribution: Gaussian, Laplace, or Uniform

`--mean <MEAN>` Distribution mean (required for Gaussian/Laplace with parameters mode)

`--std-dev <STD_DEV>` Standard deviation (required for Gaussian/Laplace with parameters mode)

`--min-bound <MIN_BOUND>` Lower bound (required for bounds mode or Uniform)

`--max-bound <MAX_BOUND>` Upper bound (required for bounds mode or Uniform)



---

## 12.3 ckms tokenize word-mask

Replace sensitive words with "XXXX"

### Usage
`ckms tokenize word-mask [options]`
### Arguments
`--data [-d] <DATA>` Input text

`--word [-w] <WORDS>` Words to mask. Repeat for multiple: --word foo --word bar



---

## 12.4 ckms tokenize word-tokenize

Replace sensitive words with consistent random hex tokens

### Usage
`ckms tokenize word-tokenize [options]`
### Arguments
`--data [-d] <DATA>` Input text

`--word [-w] <WORDS>` Words to tokenize. Repeat for multiple: --word foo --word bar



---

## 12.5 ckms tokenize word-pattern-mask

Replace regex-matched substrings with a replacement string

### Usage
`ckms tokenize word-pattern-mask [options]`
### Arguments
`--data [-d] <DATA>` Input text

`--pattern [-p] <PATTERN>` Regular expression pattern (max 1024 chars)

`--replace [-r] <REPLACE>` Replacement string



---

## 12.6 ckms tokenize aggregate-number

Round a number to the nearest power of ten

### Usage
`ckms tokenize aggregate-number [options]`
### Arguments
`--data [-d] <DATA>` Number to round

`--data-type [-t] <DATA_TYPE>` Data type: float or integer

`--power-of-ten [-p] <POWER_OF_TEN>` Power of ten (e.g., 2 rounds to the nearest 100)



---

## 12.7 ckms tokenize aggregate-date

Truncate a date to a specified time unit

### Usage
`ckms tokenize aggregate-date [options]`
### Arguments
`--data [-d] <DATA>` RFC3339 date string (e.g. "2024-07-15T13:45:00Z")

`--time-unit [-u] <TIME_UNIT>` Time unit precision: Second, Minute, Hour, Day, Month, or Year



---

## 12.8 ckms tokenize scale-number

Normalize and scale a number using z-score transformation

### Usage
`ckms tokenize scale-number [options]`
### Arguments
`--data [-d] <DATA>` Number to scale

`--data-type [-t] <DATA_TYPE>` Data type: float or integer

`--mean <MEAN>` Mean of the original data distribution

`--std-deviation <STD_DEVIATION>` Standard deviation of the original data distribution (must be non-zero)

`--scale <SCALE>` Scaling factor

`--translate <TRANSLATE>` Translation factor




---

## 13 ckms certificates

Manage certificates. Create, import, destroy and revoke. Encrypt and decrypt data

### Usage
`ckms certificates <subcommand>`

### Subcommands

**`activate`** [[13.1]](#131-ckms-certificates-activate)  Activate a cryptographic object (key, certificate, etc.)

**`certify`** [[13.2]](#132-ckms-certificates-certify)  Issue or renew a X509 certificate

**`decrypt`** [[13.3]](#133-ckms-certificates-decrypt)  Decrypt a file using the private key of a certificate

**`encrypt`** [[13.4]](#134-ckms-certificates-encrypt)  Encrypt a file using the certificate public key

**`export`** [[13.5]](#135-ckms-certificates-export)  Export a certificate from the KMS

**`generate-crl`** [[13.6]](#136-ckms-certificates-generate-crl)  Generate a Certificate Revocation List (CRL) for a CA certificate.

**`generate-csr`** [[13.7]](#137-ckms-certificates-generate-csr)  Generate a PKCS#10 certificate signing request (CSR) for a private key held by the KMS.

**`import`** [[13.8]](#138-ckms-certificates-import)  Import one of the following:

- a certificate: formatted as a X509 PEM (pem), X509 DER (der) or JSON TTLV (json-ttlv)
- a certificate chain as a PEM-stack (chain)
- a PKCS12 file containing a certificate, a private key and possibly a chain (pkcs12)
- the Mozilla Common CA Database (CCADB - fetched by the CLI before import) (ccadb)

**`list-expiring`** [[13.9]](#139-ckms-certificates-list-expiring)  List the certificates that expire soon, soonest first: the certificates you own or hold a
grant on (all of them for a Crypto Officer). Already expired certificates are listed too.

**`revoke`** [[13.10]](#1310-ckms-certificates-revoke)  Revoke a certificate

**`destroy`** [[13.11]](#1311-ckms-certificates-destroy)  Destroy a certificate

**`set-rotation-policy`** [[13.12]](#1312-ckms-certificates-set-rotation-policy)  Set the automatic rotation policy on a certificate (interval, offset, keyset name)

**`validate`** [[13.13]](#1313-ckms-certificates-validate)  Validate a certificate

---

## 13.1 ckms certificates activate

Activate a cryptographic object (key, certificate, etc.)

### Usage
`ckms certificates activate [options]`
### Arguments
`--key-id [-k] <KEY_ID>` The key unique identifier of the key to activate. If not specified, tags should be specified

`--tag [-t] <TAG>` Tag to use to retrieve the key when no key id is specified. To specify multiple tags, use the option multiple times



---

## 13.2 ckms certificates certify

Issue or renew a X509 certificate

### Usage
`ckms certificates certify [options]`
### Arguments
`--certificate-id [-c] <CERTIFICATE_ID>` The unique identifier of the certificate to issue or renew. If not provided, a random one will be generated when issuing a certificate, or the original one will be used when renewing a certificate

`--certificate-signing-request [-r] <CERTIFICATE_SIGNING_REQUEST>` The path to a certificate signing request

`--certificate-signing-request-format [-f] <CERTIFICATE_SIGNING_REQUEST_FORMAT>` The format of the certificate signing request

Possible values:  `"pem", "der"` [default: `"pem"`]

`--public-key-id-to-certify [-p] <PUBLIC_KEY_ID_TO_CERTIFY>` The id of a public key to certify

`--certificate-id-to-re-certify [-n] <CERTIFICATE_ID_TO_RE_CERTIFY>` The id of a certificate to re-certify

`--generate-key-pair [-g] <GENERATE_KEY_PAIR>` Generate a keypair then sign the public key and generate a certificate

Possible values:  `"true", "false"`

`--subject-name [-s] <SUBJECT_NAME>` When certifying a public key, or generating a keypair,
the subject name to use.

`--algorithm [-a] <ALGORITHM>` The algorithm to use for the keypair generation

Possible values:  `"nist-p192", "nist-p224", "nist-p256", "nist-p384", "nist-p521", "ed25519", "ed448", "rsa1024", "rsa2048", "rsa3072", "rsa4096", "ml-dsa-44", "ml-dsa-65", "ml-dsa-87", "slh-dsa-sha2-128s", "slh-dsa-sha2-128f", "slh-dsa-sha2-192s", "slh-dsa-sha2-192f", "slh-dsa-sha2-256s", "slh-dsa-sha2-256f", "slh-dsa-shake-128s", "slh-dsa-shake-128f", "slh-dsa-shake-192s", "slh-dsa-shake-192f", "slh-dsa-shake-256s", "slh-dsa-shake-256f", "ml-kem-512", "ml-kem-768", "ml-kem-1024", "x25519-ml-kem-768", "x448-ml-kem-1024", "ml-kem-512-p256", "ml-kem-768-p256", "ml-kem-512-curve25519", "ml-kem-768-curve25519"` [default: `"rsa4096"`]

`--issuer-private-key-id [-k] <ISSUER_PRIVATE_KEY_ID>` The unique identifier of the private key of the issuer. A certificate must be linked to that private key if no issuer certificate id is provided

`--issuer-certificate-id [-i] <ISSUER_CERTIFICATE_ID>` The unique identifier of the certificate of the issuer. A private key must be linked to that certificate if no issuer private key id is provided

`--days [-d] <NUMBER_OF_DAYS>` The requested number of validity days The server may grant a different value

`--certificate-extensions [-e] <CERTIFICATE_EXTENSIONS>` The path to a X509 extension's file, containing a `v3_ca` paragraph
with the x509 extensions to use. For instance:

`--tag [-t] <TAG>` The tag to associate to the certificate. To specify multiple tags, use the option multiple times



---

## 13.3 ckms certificates decrypt

Decrypt a file using the private key of a certificate

### Usage
`ckms certificates decrypt [options] <FILE>
`
### Arguments
` <FILE>` The file to decrypt

`--key-id [-k] <PRIVATE_KEY_ID>` The private key unique identifier related to certificate If not specified, tags should be specified

`--tag [-t] <TAG>` Tag to use to retrieve the key when no key id is specified. To specify multiple tags, use the option multiple times

`--output-file [-o] <OUTPUT_FILE>` The encrypted output file path

`--authentication-data [-a] <AUTHENTICATION_DATA>` Optional authentication data that was supplied during encryption

`--encryption-algorithm [-e] <ENCRYPTION_ALGORITHM>` Optional encryption algorithm.
This is only available for RSA keys for now.
The default for RSA is `PKCS_OAEP`.

Possible values:  `"ckm-rsa-pkcs", "ckm-rsa-pkcs-oaep", "ckm-rsa-aes-key-wrap"`



---

## 13.4 ckms certificates encrypt

Encrypt a file using the certificate public key

### Usage
`ckms certificates encrypt [options] <FILE>
`
### Arguments
` <FILE>` The file to encrypt

`--certificate-id [-c] <CERTIFICATE_ID>` The certificate unique identifier. If not specified, tags should be specified

`--tag [-t] <TAG>` Tag to use to retrieve the key when no key id is specified. To specify multiple tags, use the option multiple times

`--output-file [-o] <OUTPUT_FILE>` The encrypted output file path

`--authentication-data [-a] <AUTHENTICATION_DATA>` Optional authentication data. This data needs to be provided back for decryption

`--encryption-algorithm [-e] <ENCRYPTION_ALGORITHM>` Optional encryption algorithm.
This is only available for RSA keys for now.
The default for RSA is `PKCS_OAEP`.

Possible values:  `"ckm-rsa-pkcs", "ckm-rsa-pkcs-oaep", "ckm-rsa-aes-key-wrap"`



---

## 13.5 ckms certificates export

Export a certificate from the KMS

### Usage
`ckms certificates export [options] <CERTIFICATE_FILE>
`
### Arguments
` <CERTIFICATE_FILE>` The file to export the certificate to

`--certificate-id [-c] <CERTIFICATE_ID>` The certificate unique identifier stored in the KMS; for PKCS#12, provide the private key id
If not specified, tags should be specified

`--tag [-t] <TAG>` Tag to use to retrieve the certificate/private key when no unique id is specified.
To specify multiple tags, use the option multiple times.

`--format [-f] <OUTPUT_FORMAT>` Export the certificate in the selected format

Possible values:  `"json-ttlv", "pem", "pkcs12", "pkcs12-legacy", "pkcs7"` [default: `"json-ttlv"`]

`--pkcs12-password [-p] <PKCS12_PASSWORD>` Password to use to protect the PKCS#12 file

`--allow-revoked [-r] <ALLOW_REVOKED>` Allow exporting destroyed certificates or private key (for PKCS#12);
revoked ones are exported without this flag.
The user must be the owner of the certificate.
Destroyed objects have their key material removed.

Possible values:  `"true", "false"` [default: `"false"`]



---

## 13.6 ckms certificates generate-crl

Generate a Certificate Revocation List (CRL) for a CA certificate.

### Usage
`ckms certificates generate-crl [options]`
### Arguments
`--certificate-id [-c] <ISSUER_CERTIFICATE_ID>` The unique identifier of the issuer (CA) certificate

`--validity-days [-d] <VALIDITY_DAYS>` CRL validity period in days (default: 7)

`--output-file [-o] <OUTPUT_FILE>` The output file path for the generated CRL

`--output-format [-f] <OUTPUT_FORMAT>` Output format: `der` (default) or `pem`



---

## 13.7 ckms certificates generate-csr

Generate a PKCS#10 certificate signing request (CSR) for a private key held by the KMS.

### Usage
`ckms certificates generate-csr [options]`
### Arguments
`--private-key-id [-k] <PRIVATE_KEY_ID>` The unique identifier of the private key that signs the CSR. With `--algorithm`, the identifier of the key pair to generate (`hsm::<slot>::<id>` generates it in the HSM); a random one is used when omitted

`--algorithm [-a] <ALGORITHM>` Generate the key pair with this algorithm before signing the CSR with its private key

Possible values:  `"nist-p192", "nist-p224", "nist-p256", "nist-p384", "nist-p521", "ed25519", "ed448", "rsa1024", "rsa2048", "rsa3072", "rsa4096", "ml-dsa-44", "ml-dsa-65", "ml-dsa-87", "slh-dsa-sha2-128s", "slh-dsa-sha2-128f", "slh-dsa-sha2-192s", "slh-dsa-sha2-192f", "slh-dsa-sha2-256s", "slh-dsa-sha2-256f", "slh-dsa-shake-128s", "slh-dsa-shake-128f", "slh-dsa-shake-192s", "slh-dsa-shake-192f", "slh-dsa-shake-256s", "slh-dsa-shake-256f", "ml-kem-512", "ml-kem-768", "ml-kem-1024", "x25519-ml-kem-768", "x448-ml-kem-1024", "ml-kem-512-p256", "ml-kem-768-p256", "ml-kem-512-curve25519", "ml-kem-768-curve25519"`

`--sensitive <SENSITIVE>` Make the generated private key non-extractable (required for an HSM key)

Possible values:  `"true", "false"` [default: `"false"`]

`--subject-name [-s] <SUBJECT_NAME>` The subject distinguished name, e.g. "C=FR, O=Acme, CN=Acme Sub CA". Escape a comma inside a value with a backslash

`--output-file [-o] <OUTPUT_FILE>` The output file for the PEM-encoded CSR



---

## 13.8 ckms certificates import

Import one of the following:

- a certificate: formatted as a X509 PEM (pem), X509 DER (der) or JSON TTLV (json-ttlv)
- a certificate chain as a PEM-stack (chain)
- a PKCS12 file containing a certificate, a private key and possibly a chain (pkcs12)
- the Mozilla Common CA Database (CCADB - fetched by the CLI before import) (ccadb)

### Usage
`ckms certificates import [options] [CERTIFICATE_FILE]
 [CERTIFICATE_ID]
`
### Arguments
` <CERTIFICATE_FILE>` The input file in PEM, KMIP-JSON-TTLV or PKCS#12 format

` <CERTIFICATE_ID>` The unique id of the leaf certificate; a unique id
based on the key material is generated if not specified.
When importing a PKCS12, the unique id will be that of the private key.

`--format [-f] <INPUT_FORMAT>` Import the certificate in the selected format

Possible values:  `"json-ttlv", "pem", "der", "chain", "pkcs12", "ccadb"` [default: `"json-ttlv"`]

`--private-key-id [-k] <PRIVATE_KEY_ID>` The corresponding private key id if any. Ignored for PKCS12 and CCADB formats

`--public-key-id [-q] <PUBLIC_KEY_ID>` The corresponding public key id if any. Ignored for PKCS12 and CCADB formats

`--issuer-certificate-id [-i] <ISSUER_CERTIFICATE_ID>` The issuer certificate id if any. Ignored for PKCS12 and CCADB formats

`--pkcs12-password [-p] <PKCS12_PASSWORD>` PKCS12 password: only available for PKCS12 format

`--replace [-r] <REPLACE_EXISTING>` Replace an existing certificate under the same id

Possible values:  `"true", "false"` [default: `"false"`]

`--tag [-t] <TAG>` The tag to associate with the certificate. To specify multiple tags, use the option multiple times

`--key-usage <KEY_USAGE>` For what operations should the certificate be used

Possible values:  `"sign", "verify", "encrypt", "decrypt", "wrap-key", "unwrap-key", "mac-generate", "mac-verify", "derive-key", "key-agreement", "certificate-sign", "crl-sign", "authenticate", "unrestricted"`



---

## 13.9 ckms certificates list-expiring

List the certificates that expire soon, soonest first: the certificates you own or hold a
grant on (all of them for a Crypto Officer). Already expired certificates are listed too.

### Usage
`ckms certificates list-expiring [options]`
### Arguments
`--days <DAYS>` List the certificates whose `notAfter` is within this number of days

`--issuer <ISSUER_UID>` Only the certificates issued by this CA certificate (its unique identifier)

`--subject-contains <TEXT>` Only the certificates whose subject contains this text (case-insensitive)

`--page <PAGE>` Page number, starting at 1

`--page-size <PAGE_SIZE>` Certificates per page (at most 1000)



---

## 13.10 ckms certificates revoke

Revoke a certificate

### Usage
`ckms certificates revoke [options] <REVOCATION_REASON>
`
### Arguments
` <REVOCATION_REASON>` The reason for the revocation as a string

`--reason-code [-r] <REASON_CODE>` The revocation reason code [default: unspecified]

`--certificate-id [-c] <CERTIFICATE_ID>` The certificate unique identifier of the certificate to revoke. If not specified, tags should be specified

`--tag [-t] <TAG>` Tag to use to retrieve the certificate when no certificate id is specified. To specify multiple tags, use the option multiple times



---

## 13.11 ckms certificates destroy

Destroy a certificate

### Usage
`ckms certificates destroy [options]`
### Arguments
`--certificate-id [-c] <CERTIFICATE_ID>` The certificate unique identifier. If not specified, tags should be specified

`--tag [-t] <TAG>` Tag to use to retrieve the certificate when no certificate id is specified. To specify multiple tags, use the option multiple times

`--remove <REMOVE>` If the certificate should be removed from the database
If not specified, the certificate will be destroyed
but its metadata will still be available in the database.
Please note that the KMIP specification does not support the removal of objects.

Possible values:  `"true", "false"` [default: `"false"`]



---

## 13.12 ckms certificates set-rotation-policy

Set the automatic rotation policy on a certificate (interval, offset, keyset name)

### Usage
`ckms certificates set-rotation-policy [options]`
### Arguments
`--key-id [-k] <KEY_ID>` The unique identifier of the key to set the rotation policy on

`--interval [-i] <INTERVAL_SECS>` Rotation interval in seconds. The key will be automatically re-keyed at this interval. Set to 0 to disable automatic rotation while preserving other policy fields

`--offset [-o] <OFFSET_SECS>` Offset in seconds of each automatic re-key: the new key is activated this long after the rotation and stays Pre-Active until then (KMIP Rotate Offset)

`--rotation-name [-n] <ROTATE_NAME>` A keyset name for addressing key generations via name@latest, name@first, name@N syntax. Must not contain the '@' character



---

## 13.13 ckms certificates validate

Validate a certificate

### Usage
`ckms certificates validate [options]`
### Arguments
`--certificate-id [-k] <CERTIFICATE_ID>` One or more Unique Identifiers of Certificate Objects

`--validity-time [-t] <VALIDITY_TIME>` A Date-Time object indicating when the certificate chain needs to be valid. If omitted, the current date and time SHALL be assumed




---

## 14 ckms cng

Manage the Windows CNG Key Storage Provider (KSP)

### Usage
`ckms cng <subcommand>`

### Subcommands

**`register`** [[14.1]](#141-ckms-cng-register)  Register the Cosmian KMS CNG Key Storage Provider DLL in the Windows Registry

**`unregister`** [[14.2]](#142-ckms-cng-unregister)  Unregister the Cosmian KMS CNG Key Storage Provider from the Windows Registry

**`status`** [[14.3]](#143-ckms-cng-status)  Show the CNG KSP registration status (is the provider registered?)

**`list-keys`** [[14.4]](#144-ckms-cng-list-keys)  List all private keys stored in Cosmian KMS that belong to this CNG KSP

**`verify`** [[14.5]](#145-ckms-cng-verify)  Load the CNG KSP DLL and exercise all `NCrypt` function-table entry points

---

## 14.1 ckms cng register

Register the Cosmian KMS CNG Key Storage Provider DLL in the Windows Registry

### Usage
`ckms cng register [options]`
### Arguments
`--dll [-d] <DLL>` Full path to the `cosmian_cng.dll` file



---

## 14.2 ckms cng unregister

Unregister the Cosmian KMS CNG Key Storage Provider from the Windows Registry

### Usage
`ckms cng unregister`


---

## 14.3 ckms cng status

Show the CNG KSP registration status (is the provider registered?)

### Usage
`ckms cng status`


---

## 14.4 ckms cng list-keys

List all private keys stored in Cosmian KMS that belong to this CNG KSP

### Usage
`ckms cng list-keys`


---

## 14.5 ckms cng verify

Load the CNG KSP DLL and exercise all `NCrypt` function-table entry points

### Usage
`ckms cng verify [options]`
### Arguments
`--dll [-d] <DLL>` Full path to the `cosmian_cng.dll` file to verify




---

## 15 ckms derive-key

Derive a new key from an existing key

### Usage
`ckms derive-key [options]`
### Arguments
`--key-id [-k] <KEY_ID>` The unique identifier of the base key to derive from Mutually exclusive with --password and --x25519

`--password [-p] <PASSWORD>` UTF-8 password to use as base material for key derivation Will create a `SecretData` of type Password internally Mutually exclusive with --key-id and --x25519

`--x25519 <X25519>` Perform an asymmetric X25519 ECDH key agreement instead of a symmetric (PBKDF2/HKDF) derivation. Requires --private-key-id and --peer-public-key-id. The result is always a non-extractable 256-bit `SecretData` object. Available in non-FIPS mode only. Mutually exclusive with --key-id and --password

Possible values:  `"true", "false"`

`--private-key-id <PRIVATE_KEY_ID>` The unique identifier of the local X25519 private key. Required (and only used) with --x25519

`--peer-public-key-id <PEER_PUBLIC_KEY_ID>` The unique identifier of the peer's X25519 public key. Required (and only used) with --x25519

`--derivation-method [-m] <DERIVATION_METHOD>` The derivation method to use: PBKDF2, HKDF, NIST800-108-C, NIST800-108-F (NIST SP 800-108 counter and feedback modes), and outside FIPS mode NIST800-108-DPI (double-pipeline iteration mode), ENCRYPT and AWS-SIGV4 (AWS Signature Version 4 signing key). Ignored with --x25519. NIST800-108-C with an HSM master key (`hsm::[<model>::]<slot>::<id>`), --counter, --label or --wrapping-key-id runs inside the HSM: --counter and --wrapping-key-id are required, and the derived key is returned wrapped by the distribution key and cannot be used in the KMS. Otherwise the KMS derives from the key with the --derivation-data

`--salt [-s] <SALT>` Salt for key derivation (in hex format). Required for PBKDF2 and HKDF (not used by the other methods or --x25519)

`--iteration-count [-i] <ITERATION_COUNT>` Number of iterations for PBKDF2 derivation

`--initialization-vector [-v] <INITIALIZATION_VECTOR>` Initialization vector for derivation (in hex format): K(0) of NIST800-108-F (empty when absent, else as long as the PRF output), the IV of ENCRYPT in CBC mode (zero when absent)

`--digest-algorithm [-d] <DIGEST_ALGORITHM>` Digest algorithm for derivation: PBKDF2, HKDF, and the HMAC PRF of the NIST800-108 methods (SHA-3 is not supported for derivation)

Possible values:  `"sha1", "sha224", "sha256", "sha384", "sha512"` [default: `"sha256"`]

`--cmac <CMAC>` NIST800-108-C, NIST800-108-F and NIST800-108-DPI: use CMAC-AES as the PRF (the base key is a 128, 192 or 256-bit AES key) instead of HMAC with --digest-algorithm

Possible values:  `"true", "false"`

`--block-cipher-mode <BLOCK_CIPHER_MODE>` ENCRYPT only (required): the AES block cipher mode

Possible values:  `"cbc", "ecb"`

`--info [-n] <INFO>` The derivation data (in hex format). Ignored for PBKDF2. HKDF: the context/info; two calls with the same base key, salt, and info produce the same derived key; defaults to empty (RFC 5869 permits an empty info). NIST800-108 methods (required): Label || 0x00 || Context. ENCRYPT (required): the data to encrypt (whole AES blocks). AWS-SIGV4 (required): Date/Region/Service, for example the hex of `20120215/us-east-1/iam`

`--algorithm [-a] <ALGORITHM>` The algorithm

Possible values:  `"chacha20", "aes", "sha3", "shake", "camellia", "aria", "sm4"` [default: `"aes"`]

`--length [-l] <CRYPTOGRAPHIC_LENGTH>` Length of the derived key in bits

`--derived-key-id <DERIVED_KEY_ID>` Optional unique identifier for the derived key

`--counter <COUNTER>` HSM NIST800-108-C only (selects the HSM path): the operator counter of the derived key (0 to 4294967295). Two derivations with the same master key generation, label, counter, length and wrapping key give the same key, so the KMS refuses a second one

`--label <LABEL>` HSM NIST800-108-C only (selects the HSM path): the label of the derived key, UTF-8, at most 64 bytes, no NUL byte. Empty by default. For a software derivation, put the label in --derivation-data instead

`--wrapping-key-id <WRAPPING_KEY_ID>` HSM NIST800-108-C only (selects the HSM path): the distribution key that wraps the derived key, on the same HSM slot as the master key (`hsm::[<model>::]<slot>::<id>`)



---

## 16 ckms ec

Manage elliptic curve keys. Encrypt and decrypt data using ECIES

### Usage
`ckms ec <subcommand>`

### Subcommands

**`keys`** [[16.1]](#161-ckms-ec-keys)  Create, destroy, import, and export elliptic curve key pairs

**`encrypt`** [[16.2]](#162-ckms-ec-encrypt)  Encrypt a file with the given public key using ECIES

**`decrypt`** [[16.3]](#163-ckms-ec-decrypt)  Decrypts a file with the given private key using ECIES

**`sign`** [[16.4]](#164-ckms-ec-sign)  Sign a file using elliptic curve digital signature algorithms (ECDSA)

**`sign-verify`** [[16.5]](#165-ckms-ec-sign-verify)  Verify an ECDSA signature for a given data file

---

## 16.1 ckms ec keys

Create, destroy, import, and export elliptic curve key pairs

### Usage
`ckms ec keys <subcommand>`

### Subcommands

**`activate`** [[16.1.1]](#1611-ckms-ec-keys-activate)  Activate a cryptographic object (key, certificate, etc.)

**`disable`** [[16.1.2]](#1612-ckms-ec-keys-disable)  Disable (freeze) an object: every cryptographic use is refused until it is enabled again

**`enable`** [[16.1.3]](#1613-ckms-ec-keys-enable)  Enable an object frozen by `disable`: it can be used again

**`create`** [[16.1.4]](#1614-ckms-ec-keys-create)  Create an elliptic curve key pair

**`export`** [[16.1.5]](#1615-ckms-ec-keys-export)  Export a key or secret data from the KMS

**`import`** [[16.1.6]](#1616-ckms-ec-keys-import)  Import a secret data or a key in the KMS.

**`wrap`** [[16.1.7]](#1617-ckms-ec-keys-wrap)  Locally wrap a secret data or key in KMIP JSON TTLV format.

**`unwrap`** [[16.1.8]](#1618-ckms-ec-keys-unwrap)  Locally unwrap a secret data or key in KMIP JSON TTLV format.

**`revoke`** [[16.1.9]](#1619-ckms-ec-keys-revoke)  Revoke a public or private key

**`destroy`** [[16.1.10]](#16110-ckms-ec-keys-destroy)  Destroy a public or private key

**`re-key`** [[16.1.11]](#16111-ckms-ec-keys-re-key)  Rotate an existing asymmetric key pair, generating a new private/public key pair

**`set-rotation-policy`** [[16.1.12]](#16112-ckms-ec-keys-set-rotation-policy)  Set the automatic rotation policy on a key or key pair.

**`get-rotation-policy`** [[16.1.13]](#16113-ckms-ec-keys-get-rotation-policy)  Get the automatic rotation policy for a key or key pair.

---

## 16.1.1 ckms ec keys activate

Activate a cryptographic object (key, certificate, etc.)

### Usage
`ckms ec keys activate [options]`
### Arguments
`--key-id [-k] <KEY_ID>` The key unique identifier of the key to activate. If not specified, tags should be specified

`--tag [-t] <TAG>` Tag to use to retrieve the key when no key id is specified. To specify multiple tags, use the option multiple times



---

## 16.1.2 ckms ec keys disable

Disable (freeze) an object: every cryptographic use is refused until it is enabled again

### Usage
`ckms ec keys disable [options]`
### Arguments
`--key-id [-k] <KEY_ID>` The unique identifier of the object. If not specified, tags should be specified

`--tag [-t] <TAG>` Tag selecting every object to act on when no key id is specified (bulk). To specify multiple tags, use the option multiple times: all must match



---

## 16.1.3 ckms ec keys enable

Enable an object frozen by `disable`: it can be used again

### Usage
`ckms ec keys enable [options]`
### Arguments
`--key-id [-k] <KEY_ID>` The unique identifier of the object. If not specified, tags should be specified

`--tag [-t] <TAG>` Tag selecting every object to act on when no key id is specified (bulk). To specify multiple tags, use the option multiple times: all must match



---

## 16.1.4 ckms ec keys create

Create an elliptic curve key pair

### Usage
`ckms ec keys create [options] [PRIVATE_KEY_ID]
`
### Arguments
`--curve [-c] <CURVE>` The elliptic curve

Possible values:  `"nist-p256", "nist-p384", "nist-p521", "x25519", "ed25519", "x448", "ed448", "secp256k1", "secp192k1", "secp224k1", "brainpool-p256r1", "brainpool-p384r1", "brainpool-p512r1"` [default: `"nist-p384"`]

`--usage <USAGE>` The intended use of the key pair. `key-agreement` on an HSM UID (`hsm::<slot>::<id>`) creates a derive-only key (`CKA_DERIVE`), e.g. an `ecdh-aes-key-wrap` key encryption key; `sign` and `sign-and-key-agreement` create sign-only HSM keys

Possible values:  `"sign", "key-agreement", "sign-and-key-agreement"` [default: `"sign-and-key-agreement"`]

`--tag [-t] <TAG>` The tag to associate with the master key pair. To specify multiple tags, use the option multiple times

` <PRIVATE_KEY_ID>` The unique id of the private key; a random uuid is generated if not specified

`--sensitive <SENSITIVE>` Sensitive: `--sensitive` (or `--sensitive true`) makes the private key non-exportable; omitting it or `--sensitive false` leaves it exportable, including on an HSM

Possible values:  `"true", "false"`

`--wrapping-key-id [-w] <WRAPPING_KEY_ID>` The key encryption key (KEK) used to wrap the keypair with.
If the wrapping key is:

- a symmetric key, AES-GCM will be used
- a RSA key, RSA-OAEP will be used
- a EC key, ECIES will be used (salsa20poly1305 for X25519)

`--enroll-keyset [-n] <ENROLL_KEYSET>` Enroll this key in a keyset so it can be addressed via `name@latest`,
`name@first`, `name@N` syntax. The keyset name is set automatically to
the key's own ID returned by the server.

Possible values:  `"true", "false"` [default: `"false"`]

`--rotation-interval <ROTATE_INTERVAL>` Rotation interval in seconds. The key will be automatically re-keyed at this interval. Set to 0 to disable automatic rotation while preserving other policy fields

`--rotation-offset <ROTATE_OFFSET>` Offset in seconds of each automatic re-key: the new key is activated this long after the rotation and stays Pre-Active until then (KMIP Rotate Offset)

`--activation-date <ACTIVATION_DATE>` Activation date of the new object. Unix time in seconds (UTC). A date in the future creates the object in the Pre-Active state. Defaults to the creation time

`--deactivation-date <DEACTIVATION_DATE>` Deactivation date of the new object. Unix time in seconds (UTC). Once it has passed, the object becomes Deactivated and can no longer protect data

`--vendor-attribute <VENDOR:NAME=[TYPE:]VALUE>` Custom (vendor) attribute of the new object, as `VENDOR:NAME=[TYPE:]VALUE`.
`TYPE` is one of `text`, `integer`, `long-integer`, `big-integer`, `bytes`, `boolean`,
`date-time` (Unix seconds), `interval` or `date-time-extended`.
Without `TYPE` the value is hex bytes (the default of `ckms attributes set`).
To set several attributes, use the option multiple times.
On a key pair, both keys carry the attributes.



---

## 16.1.5 ckms ec keys export

Export a key or secret data from the KMS

### Usage
`ckms ec keys export [options] <KEY_FILE>
`
### Arguments
` <KEY_FILE>` The file to export the key to

`--key-id [-k] <KEY_ID>` The key or secret data unique identifier stored in the KMS. If not specified, tags should be specified

`--tag [-t] <TAG>` Tag to use to retrieve the key when no key or secret data id is specified. To specify multiple tags, use the option multiple times

`--key-format [-f] <EXPORT_FORMAT>` The format of the key

 - `json-ttlv` [default]. It should be the format to use to later re-import the key
 - `sec1-pem` and `sec1-der` only apply to NIST EC private keys (not Curve25519 or X448)
 - `pkcs1-pem` and `pkcs1-der` only apply to RSA private and public keys
 - `pkcs8-pem` and `pkcs8-der` only apply to RSA and EC private keys
 - `pgp-secret` exports an ASCII-armored `OpenPGP` transferable secret key accepted by `GnuPG`
 - `pgp-public` exports an ASCII-armored `OpenPGP` transferable public key accepted by `GnuPG`
 - `pgp-secret-binary` and `pgp-public-binary` export binary `OpenPGP` transferable keys
 - `raw` returns the raw bytes of
      - symmetric keys
      - Covercrypt keys
      - wrapped keys
      - secret data

Possible values:  `"json-ttlv", "sec1-pem", "sec1-der", "pkcs1-pem", "pkcs1-der", "pkcs8-pem", "pkcs8-der", "base64", "raw", "pgp-secret", "pgp-public", "pgp-secret-binary", "pgp-public-binary"` [default: `"json-ttlv"`]

`--unwrap [-u] <UNWRAP>` Unwrap the key if it is wrapped before export

Possible values:  `"true", "false"` [default: `"false"`]

`--wrap-key-id [-w] <WRAP_KEY_ID>` The id of the key/certificate (a.k.a. Key Encryption Key - KEK) to use to wrap this key before export

`--allow-revoked [-i] <ALLOW_REVOKED>` Allow exporting destroyed keys (revoked keys are exported without this flag).
The user must be the owner of the key.
Destroyed keys have their key material removed.

Possible values:  `"true", "false"` [default: `"false"`]

`--wrapping-algorithm [-m] <WRAPPING_ALGORITHM>` Wrapping algorithm to use when exporting the key
The possible wrapping algorithms are

 - using a symmetric KEK:
    - `nist-key-wrap` (default - RFC 3394, `CKM_AES_KEY_WRAP`)
    - `aes-key-wrap-padding` (RFC 5649, `CKM_AES_KEY_WRAP_PAD`)
    - `aes-gcm`
 - using an RSA KEK:
    - `rsa-oaep` (default - CKM-RSA-OAEP)
    - `rsa-aes-key-wrap` (CKM-RSA-AES-KEY-WRP)
    - `rsa-pkcs-v15` (CKM-RSA v1.5)

Possible values:  `"aes-key-wrap-padding", "nist-key-wrap", "aes-gcm", "rsa-pkcs-v15-sha1", "rsa-pkcs-v15", "rsa-oaep-sha1", "rsa-oaep", "rsa-aes-key-wrap-sha1", "rsa-aes-key-wrap"`



---

## 16.1.6 ckms ec keys import

Import a secret data or a key in the KMS.

### Usage
`ckms ec keys import [options] <KEY_FILE>
 [KEY_ID]
`
### Arguments
` <KEY_FILE>` The file holding the key or secret data to import

` <KEY_ID>` The unique ID of the key; a random UUID is generated if not specified

`--key-format [-f] <KEY_FORMAT>` The input format. `pgp` accepts `GnuPG` transferable public or secret keys in binary or ASCII-armored form

Possible values:  `"json-ttlv", "pem", "sec1", "pkcs1-priv", "pkcs1-pub", "pkcs8-priv", "pkcs8-pub", "aes", "chacha20", "pgp", "hss-lms-pub"` [default: `"json-ttlv"`]

`--public-key-id [-p] <PUBLIC_KEY_ID>` For a private key: the corresponding KMS public key ID, if any

`--private-key-id [-k] <PRIVATE_KEY_ID>` For a public key: the corresponding KMS private key ID, if any

`--certificate-id [-c] <CERTIFICATE_ID>` For a public or private key: the corresponding certificate ID, if any

`--unwrap [-u] <UNWRAP>` In the case of a JSON TTLV key, unwrap the key if it is wrapped before storing it

Possible values:  `"true", "false"` [default: `"false"`]

`--replace [-r] <REPLACE_EXISTING>` Replace an existing key under the same ID

Possible values:  `"true", "false"` [default: `"false"`]

`--tag [-t] <TAG>` The tag to associate with the key. To specify multiple tags, use the option multiple times

`--key-usage <KEY_USAGE>` The cryptographic operations the key is allowed to perform

Possible values:  `"sign", "verify", "encrypt", "decrypt", "wrap-key", "unwrap-key", "mac-generate", "mac-verify", "derive-key", "key-agreement", "certificate-sign", "crl-sign", "authenticate", "unrestricted"`

`--unwrapping-key-id <UNWRAPPING_KEY_ID>` For a wrapped JSON TTLV key imported with `--unwrap` into an HSM (a unique identifier starting with `hsm::`): the unique identifier of the unwrapping key on the target HSM. It replaces the wrapping key named by the file, which is the key of the HSM that wrapped the key and is usually not the same identifier on the target

`--wrapping-key-id [-w] <WRAPPING_KEY_ID>` The key encryption key (KEK) used to wrap this imported key with.
If the wrapping key is:

- A symmetric key, AES-GCM will be used,
- An RSA key, RSA-OAEP with SHA-256 will be used,
- An EC key, ECIES will be used (salsa20poly1305 for X25519),



---

## 16.1.7 ckms ec keys wrap

Locally wrap a secret data or key in KMIP JSON TTLV format.

### Usage
`ckms ec keys wrap [options] <KEY_FILE_IN>
 [KEY_FILE_OUT]
`
### Arguments
` <KEY_FILE_IN>` The KMIP JSON TTLV input key file to wrap

` <KEY_FILE_OUT>` The KMIP JSON output file. When not specified, the input file is overwritten

`--wrap-password [-p] <WRAP_PASSWORD>` A password to wrap the imported key. This password will be derived into an AES-256 symmetric key. For security reasons, a fresh salt is internally generated by `cosmian` and handled, and this final AES symmetric key will be displayed only once

`--wrap-key-b64 [-k] <WRAP_KEY_B64>` A symmetric key as a base 64 string to wrap the imported key

`--wrap-key-id [-i] <WRAP_KEY_ID>` The ID of a wrapping key in the KMS that will be exported and used to wrap the key

`--wrap-key-file [-f] <WRAP_KEY_FILE>` A wrapping key in a KMIP JSON TTLV file used to wrap the key



---

## 16.1.8 ckms ec keys unwrap

Locally unwrap a secret data or key in KMIP JSON TTLV format.

### Usage
`ckms ec keys unwrap [options] <KEY_FILE_IN>
 [KEY_FILE_OUT]
`
### Arguments
` <KEY_FILE_IN>` The KMIP JSON TTLV input key file to unwrap

` <KEY_FILE_OUT>` The KMIP JSON output file. When not specified the input file is overwritten

`--unwrap-key-b64 [-k] <UNWRAP_KEY_B64>` A symmetric key as a base 64 string to unwrap the imported key

`--unwrap-key-id [-i] <UNWRAP_KEY_ID>` The id of an unwrapping key in the KMS that will be exported and used to unwrap the key

`--unwrap-key-file [-f] <UNWRAP_KEY_FILE>` An unwrapping key in a KMIP JSON TTLV file used to unwrap the key



---

## 16.1.9 ckms ec keys revoke

Revoke a public or private key

### Usage
`ckms ec keys revoke [options] <REVOCATION_REASON>
`
### Arguments
` <REVOCATION_REASON>` The reason for the revocation as a string

`--reason-code [-r] <REASON_CODE>` The revocation reason code [default: unspecified]

`--key-id [-k] <KEY_ID>` The key unique identifier of the key to revoke. If not specified, tags should be specified

`--tag [-t] <TAG>` Tag to use to retrieve the key when no key id is specified. To specify multiple tags, use the option multiple times



---

## 16.1.10 ckms ec keys destroy

Destroy a public or private key

### Usage
`ckms ec keys destroy [options]`
### Arguments
`--key-id [-k] <KEY_ID>` The key unique identifier of the key to destroy If not specified, tags should be specified

`--tag [-t] <TAG>` Tag to use to retrieve the key when no key id is specified. To specify multiple tags, use the option multiple times

`--remove <REMOVE>` If the key should be removed from the database
If not specified, the key will be destroyed
but its metadata will still be available in the database.
Please note that the KMIP specification does not support the removal of objects.

Possible values:  `"true", "false"` [default: `"false"`]



---

## 16.1.11 ckms ec keys re-key

Rotate an existing asymmetric key pair, generating a new private/public key pair

### Usage
`ckms ec keys re-key [options]`
### Arguments
`--key-id [-k] <KEY_ID>` The unique identifier of the private key to re-key



---

## 16.1.12 ckms ec keys set-rotation-policy

Set the automatic rotation policy on a key or key pair.

### Usage
`ckms ec keys set-rotation-policy [options]`
### Arguments
`--key-id [-k] <KEY_ID>` The unique identifier of the key to set the rotation policy on

`--interval [-i] <INTERVAL_SECS>` Rotation interval in seconds. The key will be automatically re-keyed at this interval. Set to 0 to disable automatic rotation while preserving other policy fields

`--offset [-o] <OFFSET_SECS>` Offset in seconds of each automatic re-key: the new key is activated this long after the rotation and stays Pre-Active until then (KMIP Rotate Offset)

`--rotation-name [-n] <ROTATE_NAME>` A keyset name for addressing key generations via name@latest, name@first, name@N syntax. Must not contain the '@' character



---

## 16.1.13 ckms ec keys get-rotation-policy

Get the automatic rotation policy for a key or key pair.

### Usage
`ckms ec keys get-rotation-policy [options]`
### Arguments
`--key-id [-k] <KEY_ID>` The unique identifier of the key to get the rotation policy from




---

## 16.2 ckms ec encrypt

Encrypt a file with the given public key using ECIES

### Usage
`ckms ec encrypt [options] <FILE>
`
### Arguments
` <FILE>` The file to encrypt

`--key-id [-k] <KEY_ID>` The public key unique identifier. If not specified, tags should be specified

`--tag [-t] <TAG>` Tag to use to retrieve the key when no key id is specified. To specify multiple tags, use the option multiple times

`--output-file [-o] <OUTPUT_FILE>` The encrypted output file path



---

## 16.3 ckms ec decrypt

Decrypts a file with the given private key using ECIES

### Usage
`ckms ec decrypt [options] <FILE>
`
### Arguments
` <FILE>` The file to decrypt

`--key-id [-k] <KEY_ID>` The private key unique identifier If not specified, tags should be specified

`--tag [-t] <TAG>` Tag to use to retrieve the key when no key id is specified. To specify multiple tags, use the option multiple times

`--output-file [-o] <OUTPUT_FILE>` The encrypted output file path



---

## 16.4 ckms ec sign

Sign a file using elliptic curve digital signature algorithms (ECDSA)

### Usage
`ckms ec sign [options] <FILE>
`
### Arguments
`--curve [-c] <CURVE>` The elliptic curve of the key, which selects the digest (P-256: SHA-256, P-384: SHA-384, P-521: SHA-512). When omitted, the server digest default applies, which matches `sign-verify` for any key curve

Possible values:  `"nist-p256", "nist-p384", "nist-p521", "x25519", "ed25519", "x448", "ed448", "secp256k1", "secp192k1", "secp224k1", "brainpool-p256r1", "brainpool-p384r1", "brainpool-p512r1"`

` <FILE>` The file to sign

`--key-id [-k] <KEY_ID>` The private key unique identifier If not specified, tags should be specified

`--tag [-t] <TAG>` Tag to use to retrieve the key when no key id is specified. To specify multiple tags, use the option multiple times

`--output-file [-o] <OUTPUT_FILE>` The signature output file path

`--digested <DIGESTED>` Treat input as already-digested data (pre-hash)

Possible values:  `"true", "false"`



---

## 16.5 ckms ec sign-verify

Verify an ECDSA signature for a given data file

### Usage
`ckms ec sign-verify [options] <FILE>
 <SIGNATURE_FILE>
`
### Arguments
` <FILE>` The data that was signed

` <SIGNATURE_FILE>` The signature file

`--key-id [-k] <KEY_ID>` The private key unique identifier If not specified, tags should be specified

`--tag [-t] <TAG>` Tag to use to retrieve the key when no key id is specified. To specify multiple tags, use the option multiple times

`--output-file [-o] <OUTPUT_FILE>` Optional output file path

`--digested <DIGESTED>` Treat data input as already-digested (pre-hash)

Possible values:  `"true", "false"`




---

## 17 ckms google

Manage google elements. Handle key pairs and identities from Gmail API

### Usage
`ckms google <subcommand>`

### Subcommands

**`key-pairs`** [[17.1]](#171-ckms-google-key-pairs)  Insert, get, list, enable, disabled and obliterate key pairs to Gmail API

**`identities`** [[17.2]](#172-ckms-google-identities)  Insert, get, list, patch and delete identities from Gmail API

---

## 17.1 ckms google key-pairs

Insert, get, list, enable, disabled and obliterate key pairs to Gmail API

### Usage
`ckms google key-pairs <subcommand>`

### Subcommands

**`get`** [[17.1.1]](#1711-ckms-google-key-pairs-get)  Retrieves an existing client-side encryption key pair.

**`list`** [[17.1.2]](#1712-ckms-google-key-pairs-list)  Lists client-side encryption key pairs for a user.

**`enable`** [[17.1.3]](#1713-ckms-google-key-pairs-enable)  Turns on a client-side encryption key pair that was turned off. The key pair becomes active
again for any associated client-side encryption identities.

**`disable`** [[17.1.4]](#1714-ckms-google-key-pairs-disable)  Turns off a client-side encryption key pair. The authenticated user can no longer use the key
pair to decrypt incoming CSE message texts or sign outgoing CSE mail. To regain access, use the
key pairs.enable to turn on the key pair. After 30 days, you can permanently delete the key pair
by using the key pairs.obliterate method.

**`obliterate`** [[17.1.5]](#1715-ckms-google-key-pairs-obliterate)  Deletes a client-side encryption key pair permanently and immediately. You can only permanently
delete key pairs that have been turned off for more than 30 days. To turn off a key pair, use
the key pairs disable method. Gmail can't restore or decrypt any messages that were encrypted by
an obliterated key. Authenticated users and Google Workspace administrators lose access to
reading the encrypted messages.

**`create`** [[17.1.6]](#1716-ckms-google-key-pairs-create)  Creates and uploads a client-side encryption S/MIME public key certificate chain and private key
metadata for a user.

---

## 17.1.1 ckms google key-pairs get

Retrieves an existing client-side encryption key pair.

### Usage
`ckms google key-pairs get [options] <KEY_PAIRS_ID>
`
### Arguments
` <KEY_PAIRS_ID>` The identifier of the key pair to retrieve

`--user-id [-u] <USER_ID>` The requester's primary email address



---

## 17.1.2 ckms google key-pairs list

Lists client-side encryption key pairs for a user.

### Usage
`ckms google key-pairs list [options] <USER_ID>
`
### Arguments
` <USER_ID>` The requester's primary email address



---

## 17.1.3 ckms google key-pairs enable

Turns on a client-side encryption key pair that was turned off. The key pair becomes active
again for any associated client-side encryption identities.

### Usage
`ckms google key-pairs enable [options] <KEY_PAIRS_ID>
`
### Arguments
` <KEY_PAIRS_ID>` The identifier of the key pair to enable

`--user-id [-u] <USER_ID>` The requester's primary email address



---

## 17.1.4 ckms google key-pairs disable

Turns off a client-side encryption key pair. The authenticated user can no longer use the key
pair to decrypt incoming CSE message texts or sign outgoing CSE mail. To regain access, use the
key pairs.enable to turn on the key pair. After 30 days, you can permanently delete the key pair
by using the key pairs.obliterate method.

### Usage
`ckms google key-pairs disable [options] <KEY_PAIRS_ID>
`
### Arguments
` <KEY_PAIRS_ID>` The identifier of the key pair to disable

`--user-id [-u] <USER_ID>` The requester's primary email address



---

## 17.1.5 ckms google key-pairs obliterate

Deletes a client-side encryption key pair permanently and immediately. You can only permanently
delete key pairs that have been turned off for more than 30 days. To turn off a key pair, use
the key pairs disable method. Gmail can't restore or decrypt any messages that were encrypted by
an obliterated key. Authenticated users and Google Workspace administrators lose access to
reading the encrypted messages.

### Usage
`ckms google key-pairs obliterate [options] <KEY_PAIRS_ID>
`
### Arguments
` <KEY_PAIRS_ID>` The identifier of the key pair to obliterate

`--user-id [-u] <USER_ID>` The requester's primary email address



---

## 17.1.6 ckms google key-pairs create

Creates and uploads a client-side encryption S/MIME public key certificate chain and private key
metadata for a user.

### Usage
`ckms google key-pairs create [options] <USER_ID>
`
### Arguments
` <USER_ID>` The requester's primary email address

`--cse-key-id <CSE_KEY_ID>` CSE key ID to wrap exported user private key

`--subject-name [-s] <SUBJECT_NAME>` When certifying a public key, or generating a keypair,
the subject name to use.
For instance: "CN=John Doe,OU=Org Unit,O=Org Name,L=City,ST=State,C=US"

`--rsa-private-key-id [-k] <RSA_PRIVATE_KEY_ID>` The existing private key id of an existing RSA keypair to use (optional - if no ID is provided, a RSA keypair will be created)

`--sensitive <SENSITIVE>` Sensitive: if set, the key will not be exportable

Possible values:  `"true", "false"` [default: `"false"`]

`--wrapping-key-id [-w] <WRAPPING_KEY_ID>` The key encryption key (KEK) used to wrap the keypair with.
If the wrapping key is:

- a symmetric key, AES-GCM will be used
- a RSA key, RSA-OAEP will be used
- a EC key, ECIES will be used (salsa20poly1305 for X25519)

`--issuer-private-key-id [-i] <ISSUER_PRIVATE_KEY_ID>` The issuer private key id - required when generating a new leaf certificate

`--leaf-certificate-extensions [-e] <LEAF_CERTIFICATE_EXTENSIONS>` Path to a file containing X.509 extensions, defined under a `[v3_ca]` section.
These extensions will be applied to the generated leaf certificate and must
comply with Google's S/MIME certificate requirements. For example:
```text
[ v3_ca ]
keyUsage=nonRepudiation,digitalSignature,dataEncipherment,keyEncipherment
extendedKeyUsage=emailProtection
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid:always,issuer
```
This parameter is ignored when using an existing leaf certificate.

`--leaf-certificate-id <LEAF_CERTIFICATE_ID>` The ID of an existing leaf certificate in KMS to use instead of generating a new one.
This certificate must be compatible with the private key being used.
Cannot be used together with --leaf-certificate-file.

`--leaf-certificate-pkcs12-file <LEAF_CERTIFICATE_PKCS12_FILE>` Path to a local leaf PKCS12 certificate file to use instead of generating a new one.
This PKCS12 certificate also holds the private key.
Cannot be used together with --leaf-certificate-id neither --leaf-certificate-extensions.

`--leaf-certificate-pkcs12-password <LEAF_CERTIFICATE_PKCS12_PASSWORD>` The password for the PKCS12 file containing the leaf certificate.

`--days [-d] <NUMBER_OF_DAYS>` The requested number of validity days The server may grant a different value

`--dry-run <DRY_RUN>` Dry run mode. If set, the action will not be executed

Possible values:  `"true", "false"` [default: `"false"`]




---

## 17.2 ckms google identities

Insert, get, list, patch and delete identities from Gmail API

### Usage
`ckms google identities <subcommand>`

### Subcommands

**`get`** [[17.2.1]](#1721-ckms-google-identities-get)  Retrieves a client-side encryption identity configuration.

**`list`** [[17.2.2]](#1722-ckms-google-identities-list)  Lists the client-side encrypted identities for an authenticated user.

**`insert`** [[17.2.3]](#1723-ckms-google-identities-insert)  Creates and configures a client-side encryption identity that's authorized to send mail from the
user account. Google publishes the S/MIME certificate to a shared domain-wide directory so that
people within a Google Workspace organization can encrypt and send mail to the identity.

**`delete`** [[17.2.4]](#1724-ckms-google-identities-delete)  Deletes a client-side encryption identity. The authenticated user can no longer use the identity
to send encrypted messages. You cannot restore the identity after you delete it. Instead, use
the identities.create method to create another identity with the same configuration.

**`patch`** [[17.2.5]](#1725-ckms-google-identities-patch)  Associates a different key pair with an existing client-side encryption identity. The updated
key pair must validate against Google's S/MIME certificate profiles.

---

## 17.2.1 ckms google identities get

Retrieves a client-side encryption identity configuration.

### Usage
`ckms google identities get [options] <USER_ID>
`
### Arguments
` <USER_ID>` The primary email address associated with the client-side encryption identity configuration that's retrieved



---

## 17.2.2 ckms google identities list

Lists the client-side encrypted identities for an authenticated user.

### Usage
`ckms google identities list [options] <USER_ID>
`
### Arguments
` <USER_ID>` The requester's primary email address



---

## 17.2.3 ckms google identities insert

Creates and configures a client-side encryption identity that's authorized to send mail from the
user account. Google publishes the S/MIME certificate to a shared domain-wide directory so that
people within a Google Workspace organization can encrypt and send mail to the identity.

### Usage
`ckms google identities insert [options] <KEY_PAIRS_ID>
`
### Arguments
` <KEY_PAIRS_ID>` The keypair id, associated with a given cert/key. You can get the by listing the keypairs associated with the user-id

`--user-id [-u] <USER_ID>` The primary email address associated with the client-side encryption identity configuration that's retrieved



---

## 17.2.4 ckms google identities delete

Deletes a client-side encryption identity. The authenticated user can no longer use the identity
to send encrypted messages. You cannot restore the identity after you delete it. Instead, use
the identities.create method to create another identity with the same configuration.

### Usage
`ckms google identities delete [options] <USER_ID>
`
### Arguments
` <USER_ID>` The primary email address associated with the client-side encryption identity configuration that's retrieved



---

## 17.2.5 ckms google identities patch

Associates a different key pair with an existing client-side encryption identity. The updated
key pair must validate against Google's S/MIME certificate profiles.

### Usage
`ckms google identities patch [options] <KEY_PAIRS_ID>
`
### Arguments
` <KEY_PAIRS_ID>` The key pair id, associated with a given cert/key. You can get the by listing the key pairs associated with the user-id

`--user-id [-u] <USER_ID>` The primary email address associated with the client-side encryption identity configuration that's retrieved





---

## 18 ckms kv

Read and write secrets in the Vault KV v2-compatible store

### Usage
`ckms kv <subcommand>`

### Subcommands

**`put`** [[18.1]](#181-ckms-kv-put)  Write a secret: creates a new version at `PATH`

**`get`** [[18.2]](#182-ckms-kv-get)  Read a secret (latest version unless `--version` is given)

**`list`** [[18.3]](#183-ckms-kv-list)  List the keys directly under a prefix. Nested paths end with `/`

**`delete`** [[18.4]](#184-ckms-kv-delete)  Delete a secret: soft-deletes the latest version, or with `--destroy` removes every version and the metadata

---

## 18.1 ckms kv put

Write a secret: creates a new version at `PATH`

### Usage
`ckms kv put [options] <PATH>
 [KEY=VALUE]...
`
### Arguments
`--mount <MOUNT>` Name of the KV mount configured on the server (`kv_mount`).

` <PATH>` Secret path, e.g. `database/app`

` <KEY=VALUE>` `KEY=VALUE` pairs forming the secret. Values are stored as strings

`--from-file <FILE>` Read the secret from a JSON object file instead of `KEY=VALUE` pairs.
Values keep their JSON type (strings, numbers, booleans, null, arrays, objects).

`--ttl <TTL>` Destroy this version automatically after the duration (e.g. `30s`, `5m`, `1h`, `2d`)

`--expected-owner <USER>` Owner the path must belong to. Required to write to a path another user owns and shared with you; the write is refused when the path has a different owner



---

## 18.2 ckms kv get

Read a secret (latest version unless `--version` is given)

### Usage
`ckms kv get [options] <PATH>
`
### Arguments
`--mount <MOUNT>` Name of the KV mount configured on the server (`kv_mount`).

` <PATH>` Secret path, e.g. `database/app`

`--version <VERSION>` Read this version instead of the latest

`--field <FIELD>` Print only the raw value of this key



---

## 18.3 ckms kv list

List the keys directly under a prefix. Nested paths end with `/`

### Usage
`ckms kv list [options] [PREFIX]
`
### Arguments
`--mount <MOUNT>` Name of the KV mount configured on the server (`kv_mount`).

` <PREFIX>` Path prefix; lists the root of the mount when omitted



---

## 18.4 ckms kv delete

Delete a secret: soft-deletes the latest version, or with `--destroy` removes every version and the metadata

### Usage
`ckms kv delete [options] <PATH>
`
### Arguments
`--mount <MOUNT>` Name of the KV mount configured on the server (`kv_mount`).

` <PATH>` Secret path, e.g. `database/app`

`--destroy <DESTROY>` Permanently destroy all versions and the metadata

Possible values:  `"true", "false"`




---

## 19 ckms ssh

Sign OpenSSH user certificates with a KMS-managed SSH CA

### Usage
`ckms ssh <subcommand>`

### Subcommands

**`ca`** [[19.1]](#191-ckms-ssh-ca)  Create or select the CA key, and read its public key

**`role`** [[19.2]](#192-ckms-ssh-role)  Define the signing roles (policies) users can request certificates with

**`sign`** [[19.3]](#193-ckms-ssh-sign)  Sign an OpenSSH user certificate with a configured KMS SSH CA

---

## 19.1 ckms ssh ca

Create or select the CA key, and read its public key

### Usage
`ckms ssh ca <subcommand>`

### Subcommands

**`create`** [[19.1.1]](#1911-ckms-ssh-ca-create)  Create a new CA key pair in the KMS and make it the SSH CA

**`set`** [[19.1.2]](#1912-ckms-ssh-ca-set)  Use an existing KMS key as the SSH CA

**`public-key`** [[19.1.3]](#1913-ckms-ssh-ca-public-key)  Print the CA public key in OpenSSH format, ready for `TrustedUserCAKeys` on SSH servers. Needs no authentication on the SSH endpoint beyond access to the KMS

---

## 19.1.1 ckms ssh ca create

Create a new CA key pair in the KMS and make it the SSH CA

### Usage
`ckms ssh ca create [options] [PRIVATE_KEY_ID]
`
### Arguments
`--curve [-c] <CURVE>` The elliptic curve of the CA key: an SSH CA accepts NIST P-256 (legacy), P-384 (default), P-521 and Ed25519

Possible values:  `"nist-p256", "nist-p384", "nist-p521", "x25519", "ed25519", "x448", "ed448", "secp256k1", "secp192k1", "secp224k1", "brainpool-p256r1", "brainpool-p384r1", "brainpool-p512r1"` [default: `"nist-p384"`]

`--tag [-t] <TAG>` Tag to associate with the CA key pair; repeat the option for several tags

` <PRIVATE_KEY_ID>` Unique id of the CA private key; a random uuid is generated if not specified

`--sensitive <SENSITIVE>` Sensitive: if set, the private key will not be exportable. Required for an HSM key (`hsm::` id)

Possible values:  `"true", "false"` [default: `"false"`]



---

## 19.1.2 ckms ssh ca set

Use an existing KMS key as the SSH CA

### Usage
`ckms ssh ca set [options] <KEY_ID>
`
### Arguments
` <KEY_ID>` Unique id of the CA private key



---

## 19.1.3 ckms ssh ca public-key

Print the CA public key in OpenSSH format, ready for `TrustedUserCAKeys` on SSH servers. Needs no authentication on the SSH endpoint beyond access to the KMS

### Usage
`ckms ssh ca public-key`



---

## 19.2 ckms ssh role

Define the signing roles (policies) users can request certificates with

### Usage
`ckms ssh role <subcommand>`

### Subcommands

**`put`** [[19.2.1]](#1921-ckms-ssh-role-put)  Create or replace a signing role

---

## 19.2.1 ckms ssh role put

Create or replace a signing role

### Usage
`ckms ssh role put [options] <NAME>
`
### Arguments
` <NAME>` Role name: 1 to 64 characters among letters, digits, `_`, `.` and `-`

`--allowed-principal <ALLOWED_PRINCIPALS>` Principal (e.g. a login name) certificates of this role may carry; repeatable

`--default-ttl <DEFAULT_TTL>` Certificate lifetime when `sign` gets no `--ttl`, such as `15m`

`--max-ttl <MAX_TTL>` Longest certificate lifetime a user may request, such as `1h`

`--allowed-user <ALLOWED_USERS>` KMS user allowed to request certificates with this role; repeatable. Without any, only Crypto Officers can use the role




---

## 19.3 ckms ssh sign

Sign an OpenSSH user certificate with a configured KMS SSH CA

### Usage
`ckms ssh sign [options] <ROLE>
 [PUBLIC_KEY]
`
### Arguments
` <ROLE>` SSH signing role (see `ckms ssh role put`)

` <PUBLIC_KEY>` OpenSSH public key to certify, as text (e.g. `"$(cat ~/.ssh/id_ed25519.pub)"`)

`--generate-key <PATH>` Generate a new key pair instead: writes the private key to PATH (mode 0600), the public key to PATH.pub and the certificate to PATH-cert.pub. Existing files are not overwritten

`--principal [-p] <VALID_PRINCIPALS>` Principal embedded in the certificate: the login name (or host name) it is valid for. Repeatable; every principal must be allowed by the role

`--ttl <TTL>` Certificate lifetime, such as `15m`; defaults to the role's default and cannot exceed its maximum




---

## 20 ckms password

Generate a random password using the KMS

### Usage
`ckms password`


---

## 21 ckms locate

Locate cryptographic objects inside the KMS

### Usage
`ckms locate [options]`
### Arguments
`--tag [-t] <TAG>` User tags or system tags to locate the object.
To specify multiple tags, use the option multiple times.

`--algorithm [-a] <CRYPTOGRAPHIC_ALGORITHM>` Cryptographic algorithm (case insensitive)

`--cryptographic-length [-l] <CRYPTOGRAPHIC_LENGTH>` Cryptographic length (e.g. key size) in bits

`--key-format-type [-f] <KEY_FORMAT_TYPE>` Key format type (case insensitive)

`--object-type [-o] <OBJECT_TYPE>` Object type (case insensitive)

`--public-key-id [-p] <PUBLIC_KEY_ID>` Locate an object which has a link to this public key id

`--private-key-id [-k] <PRIVATE_KEY_ID>` Locate an object which has a link to this private key id

`--certificate-id [-c] <CERTIFICATE_ID>` Locate an object which has a link to this certificate key id

`--vendor-attribute <VENDOR:NAME=[TYPE:]VALUE>` Locate objects carrying this custom (vendor) attribute, as `VENDOR:NAME=[TYPE:]VALUE`.
`TYPE` is one of `text`, `integer`, `long-integer`, `big-integer`, `bytes`, `boolean`,
`date-time` (Unix seconds), `interval` or `date-time-extended`.
Without `TYPE` the value is hex bytes (the default of `ckms attributes set`).
The type must be the stored one: an Integer attribute does not match as a long-integer.
To require several attributes, use the option multiple times:
every attribute must match.

`--date-range <NAME=START..END>` Locate objects whose Date attribute is in an inclusive range, as `NAME=START..END`
where the bounds are Unix timestamps in seconds.
`NAME` is a KMIP Date attribute, e.g. `ActivationDate`, `InitialDate`, `DeactivationDate`,
`LastChangeDate` or `RotateDate` (case insensitive).
To restrict several dates, use the option multiple times.

`--maximum-items <N>` Return at most this many identifiers (KMIP `MaximumItems`).
The server returns at most 1000 identifiers per request, whatever the value.
When more objects may match, a hint with the next `--offset-items` is printed on stderr.

`--offset-items <N>` Skip this many matching objects before the first returned one (KMIP `OffsetItems`).
Use it with `--maximum-items` to page through the results.



---

## 22 ckms archive

Archive an object (KMIP Archive): the server records an Archive Date

### Usage
`ckms archive [options]`
### Arguments
`--id [-i] <ID>` The unique identifier of the object (any object type). If not specified, tags should be specified

`--tag [-t] <TAG>` Tag to use to retrieve the object when no object id is specified. To specify multiple tags, use the option multiple times. The tags must select one object: when several match, the server acts on any one of them



---

## 23 ckms recover

Recover an archived object (KMIP Recover): the server deletes its Archive Date

### Usage
`ckms recover [options]`
### Arguments
`--id [-i] <ID>` The unique identifier of the object (any object type). If not specified, tags should be specified

`--tag [-t] <TAG>` Tag to use to retrieve the object when no object id is specified. To specify multiple tags, use the option multiple times. The tags must select one object: when several match, the server acts on any one of them



---

## 24 ckms login

Login to the KMS server identity provider.

### Usage
`ckms login <subcommand>`

### Subcommands

**`oauth`** [[24.1]](#241-ckms-login-oauth)  Login using the `OAuth2` authorization code flow

**`cosmian`** [[24.2]](#242-ckms-login-cosmian)  Login using Auth Verifier server (HTTP Basic credentials)

**`approle`** [[24.3]](#243-ckms-login-approle)  Login using a Vault-compatible `AppRole` identity

**`spire`** [[24.4]](#244-ckms-login-spire)  Fetch a SPIFFE JWT-SVID from the local SPIRE Agent's Workload API and use it as the KMS access token

---

## 24.1 ckms login oauth

Login using the `OAuth2` authorization code flow

### Usage
`ckms login oauth [options]`
### Arguments
`--refresh <REFRESH>` Skip the browser: exchange the `refresh_token` saved in `oauth2_conf` by a previous `ckms login oauth` (the identity provider returns one when `offline_access` is in `scopes`)

Possible values:  `"true", "false"`



---

## 24.2 ckms login cosmian

Login using Auth Verifier server (HTTP Basic credentials)

### Usage
`ckms login cosmian [options]`
### Arguments
`--username [-u] <USERNAME>` Username for HTTP Basic authentication

`--password [-p] <PASSWORD>` Password for HTTP Basic authentication



---

## 24.3 ckms login approle

Login using a Vault-compatible `AppRole` identity

### Usage
`ckms login approle [options]`
### Arguments
`--role-id <ROLE_ID>` The stable `role_id` of the `AppRole`

`--secret-id <SECRET_ID>` The `secret_id` credential. Omit for roles with `bind_secret_id = false`



---

## 24.4 ckms login spire

Fetch a SPIFFE JWT-SVID from the local SPIRE Agent's Workload API and use it as the KMS access token

### Usage
`ckms login spire [options]`
### Arguments
`--audience <AUDIENCE>` The JWT audience value, forwarded to the Workload API's JWT-SVID fetch call. Must match a `--jwt-auth-provider` audience configured on the KMS server

`--spiffe-id <SPIFFE_ID>` The SPIFFE ID of the JWT-SVID to request, when the local agent serves more than one identity to this workload (optional — omit to accept whichever identity the agent returns)

`--socket-path <SOCKET_PATH>` Local SPIRE Agent Workload API endpoint: an absolute socket path (e.g. `/tmp/spire-agent/public/api.sock`) or a `unix:///path` / `tcp://host:port` URI. When omitted, the `SPIFFE_ENDPOINT_SOCKET` environment variable is used




---

## 25 ckms logout

Logout from the Identity Provider

### Usage
`ckms logout`


---

## 26 ckms hash

Hash arbitrary data.

### Usage
`ckms hash [options]`
### Arguments
`--algorithm [-a] <ALGORITHM>` Hashing algorithm (case insensitive)

Possible values:  `"sha1", "sha224", "sha256", "sha384", "sha512", "sha3-224", "sha3-256", "sha3-384", "sha3-512"`

`--data [-d] <DATA>` The data to be hashed in hexadecimal format

`--correlation-value [-c] <CORRELATION_VALUE>` Specifies the existing stream or by-parts cryptographic operation (as returned from a previous call to this operation)

`--init-indicator [-i] <INIT_INDICATOR>` Initial operation as Boolean

Possible values:  `"true", "false"`

`--final-indicator [-f] <FINAL_INDICATOR>` Final operation as Boolean

Possible values:  `"true", "false"`



---

## 27 ckms inventory

Export the inventory of the keys and certificates managed by the KMS

### Usage
`ckms inventory <subcommand>`

### Subcommands

**`cbom`** [[27.1]](#271-ckms-inventory-cbom)  Export the keys and certificates the caller may see as a `CycloneDX` 1.6 CBOM

---

## 27.1 ckms inventory cbom

Export the keys and certificates the caller may see as a `CycloneDX` 1.6 CBOM

### Usage
`ckms inventory cbom [options]`
### Arguments
`--owner <OWNER>` Only the objects owned by this user (another owner than yourself requires the Crypto Officer role)

`--tag [-t] <TAGS>` Only the objects carrying this tag; repeat the option to require several tags

`--state <STATE>` Only the objects in this KMIP state (`PreActive`, `Active`, `Deactivated`, `Compromised`, `Destroyed`, `Destroyed_Compromised`). Destroyed objects are omitted otherwise. The filter matches the stored state: an object whose Activation or Deactivation Date has passed, but that nobody has used since, still matches its previous state while the document reports its effective state

`--output-file [-o] <OUTPUT_FILE>` Write the CBOM to this file instead of the standard output




---

## 28 ckms mac

MAC utilities: compute or verify a MAC value.

### Usage
`ckms mac <subcommand>`

### Subcommands

**`compute`** [[28.1]](#281-ckms-mac-compute)  Compute a MAC over data with a MAC key

**`verify`** [[28.2]](#282-ckms-mac-verify)  Verify a MAC over data with a MAC key

---

## 28.1 ckms mac compute

Compute a MAC over data with a MAC key

### Usage
`ckms mac compute [options]`
### Arguments
`--mac-key-id [-k] <MAC_KEY_ID>` Locate an object which has a link to this MAC key id

`--mode [-M] <MODE>` MAC mode: `hmac` (default, needs `--algorithm`), `cmac` (AES-CMAC) or `gmac` (AES-GMAC). The key must be an AES key with the MAC Generate / MAC Verify usage bits (keys from `sym keys create` do not have them; e.g. `ckms sym keys import -f aes key.bin --key-usage mac-generate --key-usage mac-verify`). A `cmac` MAC is the 16-byte tag; a `gmac` MAC is the IV (12 bytes) followed by the tag (16 bytes), hex encoded (56 characters)

Possible values:  `"hmac", "cmac", "gmac"` [default: `"hmac"`]

`--algorithm [-a] <ALGORITHM>` Hashing algorithm (case insensitive); required for `hmac`, forbidden for `cmac`/`gmac`.

Possible values:  `"sha1", "sha224", "sha256", "sha384", "sha512", "sha3-224", "sha3-256", "sha3-384", "sha3-512"`

`--data [-d] <DATA>` The data to be hashed in hexadecimal format. The data to be hashed in hexadecimal format

`--correlation-value [-c] <CORRELATION_VALUE>` Specifies the existing stream or by-parts cryptographic operation (as returned from a previous call to this operation). The correlation value is represented as a hexadecimal string

`--init-indicator [-i] <INIT_INDICATOR>` Initial operation as Boolean

Possible values:  `"true", "false"`

`--final-indicator [-f] <FINAL_INDICATOR>` Final operation as Boolean

Possible values:  `"true", "false"`



---

## 28.2 ckms mac verify

Verify a MAC over data with a MAC key

### Usage
`ckms mac verify [options]`
### Arguments
`--mac-key-id [-k] <MAC_KEY_ID>` Locate an object which has a link to this MAC key id

`--mode [-M] <MODE>` MAC mode: `hmac` (default, needs `--algorithm`), `cmac` (AES-CMAC) or `gmac` (AES-GMAC). For `gmac` the MAC to verify is the IV (12 bytes) followed by the tag (16 bytes), in hex. The key must be an AES key with the MAC Generate / MAC Verify usage bits (e.g. imported with `ckms sym keys import -f aes key.bin --key-usage mac-generate --key-usage mac-verify`)

Possible values:  `"hmac", "cmac", "gmac"` [default: `"hmac"`]

`--algorithm [-a] <ALGORITHM>` Hashing algorithm (case insensitive); required for `hmac`, forbidden for `cmac`/`gmac`.

Possible values:  `"sha1", "sha224", "sha256", "sha384", "sha512", "sha3-224", "sha3-256", "sha3-384", "sha3-512"`

`--data [-d] <DATA>` The data to verify in hexadecimal format

`--mac [-m] <MAC_HEX>` The MAC to verify in hexadecimal format




---

## 29 ckms rng

RNG utilities: retrieve random bytes or seed RNG

### Usage
`ckms rng <subcommand>`

### Subcommands

**`retrieve`** [[29.1]](#291-ckms-rng-retrieve)  Retrieve cryptographically secure random bytes from the server RNG

**`seed`** [[29.2]](#292-ckms-rng-seed)  Seed the server RNG with provided hex-encoded bytes

---

## 29.1 ckms rng retrieve

Retrieve cryptographically secure random bytes from the server RNG

### Usage
`ckms rng retrieve [options]`
### Arguments
`--length [-l] <LENGTH>` Number of bytes to retrieve



---

## 29.2 ckms rng seed

Seed the server RNG with provided hex-encoded bytes

### Usage
`ckms rng seed [options]`
### Arguments
`--data [-d] <DATA>` Seed data as hex string




---

## 30 ckms server

Server-related commands

### Usage
`ckms server <subcommand>`

### Subcommands

**`version`** [[30.1]](#301-ckms-server-version)  Show server version information

**`discover-versions`** [[30.2]](#302-ckms-server-discover-versions)  Discover KMIP protocol versions supported by the server

**`query`** [[30.3]](#303-ckms-server-query)  Query server capabilities and metadata (KMIP Query)

**`support-bundle`** [[30.4]](#304-ckms-server-support-bundle)  Download a redacted diagnostic archive for Eviden support

**`hsm-reload`** [[30.5]](#305-ckms-server-hsm-reload)  Reload the HSM configuration without restarting the server

---

## 30.1 ckms server version

Show server version information

### Usage
`ckms server version`


---

## 30.2 ckms server discover-versions

Discover KMIP protocol versions supported by the server

### Usage
`ckms server discover-versions`


---

## 30.3 ckms server query

Query server capabilities and metadata (KMIP Query)

### Usage
`ckms server query`


---

## 30.4 ckms server support-bundle

Download a redacted diagnostic archive for Eviden support

### Usage
`ckms server support-bundle [options]`
### Arguments
`--output [-o] <OUTPUT>` Path of the `.tar.gz` archive to write, readable by its owner only



---

## 30.5 ckms server hsm-reload

Reload the HSM configuration without restarting the server

### Usage
`ckms server hsm-reload`



---

## 31 ckms rsa

Manage RSA keys. Encrypt and decrypt data using RSA keys

### Usage
`ckms rsa <subcommand>`

### Subcommands

**`keys`** [[31.1]](#311-ckms-rsa-keys)  Create, destroy, import, and export RSA key pairs

**`encrypt`** [[31.2]](#312-ckms-rsa-encrypt)  Encrypt a file with the given public key using either

 - `CKM_RSA_PKCS` a.k.a PKCS #1 RSA V1.5 as specified in PKCS#11 v2.40
 - `CKM_RSA_PKCS_OAEP` a.k.a PKCS #1 RSA OAEP as specified in PKCS#11 v2.40
 - `CKM_RSA_AES_KEY_WRAP` as specified in PKCS#11 v2.40

**`decrypt`** [[31.3]](#313-ckms-rsa-decrypt)  Decrypt a file with the given private key using either

 - `CKM_RSA_PKCS` a.k.a PKCS #1 RSA V1.5 as specified in PKCS#11 v2.40
 - `CKM_RSA_PKCS_OAEP` a.k.a PKCS #1 RSA OAEP as specified in PKCS#11 v2.40
 - `CKM_RSA_AES_KEY_WRAP` as specified in PKCS#11 v2.40

**`sign`** [[31.4]](#314-ckms-rsa-sign)  Digital signature supported is RSASSA-PSS

**`sign-verify`** [[31.5]](#315-ckms-rsa-sign-verify)  Verify an RSASSA-PSS signature for a given data file

---

## 31.1 ckms rsa keys

Create, destroy, import, and export RSA key pairs

### Usage
`ckms rsa keys <subcommand>`

### Subcommands

**`activate`** [[31.1.1]](#3111-ckms-rsa-keys-activate)  Activate a cryptographic object (key, certificate, etc.)

**`disable`** [[31.1.2]](#3112-ckms-rsa-keys-disable)  Disable (freeze) an object: every cryptographic use is refused until it is enabled again

**`enable`** [[31.1.3]](#3113-ckms-rsa-keys-enable)  Enable an object frozen by `disable`: it can be used again

**`create`** [[31.1.4]](#3114-ckms-rsa-keys-create)  Create a new RSA key pair

**`export`** [[31.1.5]](#3115-ckms-rsa-keys-export)  Export a key or secret data from the KMS

**`import`** [[31.1.6]](#3116-ckms-rsa-keys-import)  Import a secret data or a key in the KMS.

**`wrap`** [[31.1.7]](#3117-ckms-rsa-keys-wrap)  Locally wrap a secret data or key in KMIP JSON TTLV format.

**`unwrap`** [[31.1.8]](#3118-ckms-rsa-keys-unwrap)  Locally unwrap a secret data or key in KMIP JSON TTLV format.

**`revoke`** [[31.1.9]](#3119-ckms-rsa-keys-revoke)  Revoke a public or private key

**`destroy`** [[31.1.10]](#31110-ckms-rsa-keys-destroy)  Destroy a public or private key

**`re-key`** [[31.1.11]](#31111-ckms-rsa-keys-re-key)  Rotate an existing asymmetric key pair, generating a new private/public key pair

**`set-rotation-policy`** [[31.1.12]](#31112-ckms-rsa-keys-set-rotation-policy)  Set the automatic rotation policy on a key or key pair.

**`get-rotation-policy`** [[31.1.13]](#31113-ckms-rsa-keys-get-rotation-policy)  Get the automatic rotation policy for a key or key pair.

---

## 31.1.1 ckms rsa keys activate

Activate a cryptographic object (key, certificate, etc.)

### Usage
`ckms rsa keys activate [options]`
### Arguments
`--key-id [-k] <KEY_ID>` The key unique identifier of the key to activate. If not specified, tags should be specified

`--tag [-t] <TAG>` Tag to use to retrieve the key when no key id is specified. To specify multiple tags, use the option multiple times



---

## 31.1.2 ckms rsa keys disable

Disable (freeze) an object: every cryptographic use is refused until it is enabled again

### Usage
`ckms rsa keys disable [options]`
### Arguments
`--key-id [-k] <KEY_ID>` The unique identifier of the object. If not specified, tags should be specified

`--tag [-t] <TAG>` Tag selecting every object to act on when no key id is specified (bulk). To specify multiple tags, use the option multiple times: all must match



---

## 31.1.3 ckms rsa keys enable

Enable an object frozen by `disable`: it can be used again

### Usage
`ckms rsa keys enable [options]`
### Arguments
`--key-id [-k] <KEY_ID>` The unique identifier of the object. If not specified, tags should be specified

`--tag [-t] <TAG>` Tag selecting every object to act on when no key id is specified (bulk). To specify multiple tags, use the option multiple times: all must match



---

## 31.1.4 ckms rsa keys create

Create a new RSA key pair

### Usage
`ckms rsa keys create [options] [PRIVATE_KEY_ID]
`
### Arguments
`--size_in_bits [-s] <SIZE_IN_BITS>` The expected size in bits

`--tag [-t] <TAG>` The tag to associate with the master key pair. To specify multiple tags, use the option multiple times

` <PRIVATE_KEY_ID>` The unique id of the private key; a random uuid is generated if not specified

`--sensitive <SENSITIVE>` Sensitive: `--sensitive` (or `--sensitive true`) makes the private key non-exportable; omitting it or `--sensitive false` leaves it exportable, including on an HSM

Possible values:  `"true", "false"`

`--wrapping-key-id [-w] <WRAPPING_KEY_ID>` The key encryption key (KEK) used to wrap the keypair with.
If the wrapping key is:

- a symmetric key, AES-GCM will be used
- a RSA key, RSA-OAEP will be used
- a EC key, ECIES will be used (salsa20poly1305 for X25519)

`--enroll-keyset [-n] <ENROLL_KEYSET>` Enroll this key in a keyset so it can be addressed via `name@latest`,
`name@first`, `name@N` syntax. The keyset name is set automatically to
the key's own ID returned by the server.

Possible values:  `"true", "false"` [default: `"false"`]

`--rotation-interval <ROTATE_INTERVAL>` Rotation interval in seconds. The key will be automatically re-keyed at this interval. Set to 0 to disable automatic rotation while preserving other policy fields

`--rotation-offset <ROTATE_OFFSET>` Offset in seconds of each automatic re-key: the new key is activated this long after the rotation and stays Pre-Active until then (KMIP Rotate Offset)

`--activation-date <ACTIVATION_DATE>` Activation date of the new object. Unix time in seconds (UTC). A date in the future creates the object in the Pre-Active state. Defaults to the creation time

`--deactivation-date <DEACTIVATION_DATE>` Deactivation date of the new object. Unix time in seconds (UTC). Once it has passed, the object becomes Deactivated and can no longer protect data

`--vendor-attribute <VENDOR:NAME=[TYPE:]VALUE>` Custom (vendor) attribute of the new object, as `VENDOR:NAME=[TYPE:]VALUE`.
`TYPE` is one of `text`, `integer`, `long-integer`, `big-integer`, `bytes`, `boolean`,
`date-time` (Unix seconds), `interval` or `date-time-extended`.
Without `TYPE` the value is hex bytes (the default of `ckms attributes set`).
To set several attributes, use the option multiple times.
On a key pair, both keys carry the attributes.



---

## 31.1.5 ckms rsa keys export

Export a key or secret data from the KMS

### Usage
`ckms rsa keys export [options] <KEY_FILE>
`
### Arguments
` <KEY_FILE>` The file to export the key to

`--key-id [-k] <KEY_ID>` The key or secret data unique identifier stored in the KMS. If not specified, tags should be specified

`--tag [-t] <TAG>` Tag to use to retrieve the key when no key or secret data id is specified. To specify multiple tags, use the option multiple times

`--key-format [-f] <EXPORT_FORMAT>` The format of the key

 - `json-ttlv` [default]. It should be the format to use to later re-import the key
 - `sec1-pem` and `sec1-der` only apply to NIST EC private keys (not Curve25519 or X448)
 - `pkcs1-pem` and `pkcs1-der` only apply to RSA private and public keys
 - `pkcs8-pem` and `pkcs8-der` only apply to RSA and EC private keys
 - `pgp-secret` exports an ASCII-armored `OpenPGP` transferable secret key accepted by `GnuPG`
 - `pgp-public` exports an ASCII-armored `OpenPGP` transferable public key accepted by `GnuPG`
 - `pgp-secret-binary` and `pgp-public-binary` export binary `OpenPGP` transferable keys
 - `raw` returns the raw bytes of
      - symmetric keys
      - Covercrypt keys
      - wrapped keys
      - secret data

Possible values:  `"json-ttlv", "sec1-pem", "sec1-der", "pkcs1-pem", "pkcs1-der", "pkcs8-pem", "pkcs8-der", "base64", "raw", "pgp-secret", "pgp-public", "pgp-secret-binary", "pgp-public-binary"` [default: `"json-ttlv"`]

`--unwrap [-u] <UNWRAP>` Unwrap the key if it is wrapped before export

Possible values:  `"true", "false"` [default: `"false"`]

`--wrap-key-id [-w] <WRAP_KEY_ID>` The id of the key/certificate (a.k.a. Key Encryption Key - KEK) to use to wrap this key before export

`--allow-revoked [-i] <ALLOW_REVOKED>` Allow exporting destroyed keys (revoked keys are exported without this flag).
The user must be the owner of the key.
Destroyed keys have their key material removed.

Possible values:  `"true", "false"` [default: `"false"`]

`--wrapping-algorithm [-m] <WRAPPING_ALGORITHM>` Wrapping algorithm to use when exporting the key
The possible wrapping algorithms are

 - using a symmetric KEK:
    - `nist-key-wrap` (default - RFC 3394, `CKM_AES_KEY_WRAP`)
    - `aes-key-wrap-padding` (RFC 5649, `CKM_AES_KEY_WRAP_PAD`)
    - `aes-gcm`
 - using an RSA KEK:
    - `rsa-oaep` (default - CKM-RSA-OAEP)
    - `rsa-aes-key-wrap` (CKM-RSA-AES-KEY-WRP)
    - `rsa-pkcs-v15` (CKM-RSA v1.5)

Possible values:  `"aes-key-wrap-padding", "nist-key-wrap", "aes-gcm", "rsa-pkcs-v15-sha1", "rsa-pkcs-v15", "rsa-oaep-sha1", "rsa-oaep", "rsa-aes-key-wrap-sha1", "rsa-aes-key-wrap"`



---

## 31.1.6 ckms rsa keys import

Import a secret data or a key in the KMS.

### Usage
`ckms rsa keys import [options] <KEY_FILE>
 [KEY_ID]
`
### Arguments
` <KEY_FILE>` The file holding the key or secret data to import

` <KEY_ID>` The unique ID of the key; a random UUID is generated if not specified

`--key-format [-f] <KEY_FORMAT>` The input format. `pgp` accepts `GnuPG` transferable public or secret keys in binary or ASCII-armored form

Possible values:  `"json-ttlv", "pem", "sec1", "pkcs1-priv", "pkcs1-pub", "pkcs8-priv", "pkcs8-pub", "aes", "chacha20", "pgp", "hss-lms-pub"` [default: `"json-ttlv"`]

`--public-key-id [-p] <PUBLIC_KEY_ID>` For a private key: the corresponding KMS public key ID, if any

`--private-key-id [-k] <PRIVATE_KEY_ID>` For a public key: the corresponding KMS private key ID, if any

`--certificate-id [-c] <CERTIFICATE_ID>` For a public or private key: the corresponding certificate ID, if any

`--unwrap [-u] <UNWRAP>` In the case of a JSON TTLV key, unwrap the key if it is wrapped before storing it

Possible values:  `"true", "false"` [default: `"false"`]

`--replace [-r] <REPLACE_EXISTING>` Replace an existing key under the same ID

Possible values:  `"true", "false"` [default: `"false"`]

`--tag [-t] <TAG>` The tag to associate with the key. To specify multiple tags, use the option multiple times

`--key-usage <KEY_USAGE>` The cryptographic operations the key is allowed to perform

Possible values:  `"sign", "verify", "encrypt", "decrypt", "wrap-key", "unwrap-key", "mac-generate", "mac-verify", "derive-key", "key-agreement", "certificate-sign", "crl-sign", "authenticate", "unrestricted"`

`--unwrapping-key-id <UNWRAPPING_KEY_ID>` For a wrapped JSON TTLV key imported with `--unwrap` into an HSM (a unique identifier starting with `hsm::`): the unique identifier of the unwrapping key on the target HSM. It replaces the wrapping key named by the file, which is the key of the HSM that wrapped the key and is usually not the same identifier on the target

`--wrapping-key-id [-w] <WRAPPING_KEY_ID>` The key encryption key (KEK) used to wrap this imported key with.
If the wrapping key is:

- A symmetric key, AES-GCM will be used,
- An RSA key, RSA-OAEP with SHA-256 will be used,
- An EC key, ECIES will be used (salsa20poly1305 for X25519),



---

## 31.1.7 ckms rsa keys wrap

Locally wrap a secret data or key in KMIP JSON TTLV format.

### Usage
`ckms rsa keys wrap [options] <KEY_FILE_IN>
 [KEY_FILE_OUT]
`
### Arguments
` <KEY_FILE_IN>` The KMIP JSON TTLV input key file to wrap

` <KEY_FILE_OUT>` The KMIP JSON output file. When not specified, the input file is overwritten

`--wrap-password [-p] <WRAP_PASSWORD>` A password to wrap the imported key. This password will be derived into an AES-256 symmetric key. For security reasons, a fresh salt is internally generated by `cosmian` and handled, and this final AES symmetric key will be displayed only once

`--wrap-key-b64 [-k] <WRAP_KEY_B64>` A symmetric key as a base 64 string to wrap the imported key

`--wrap-key-id [-i] <WRAP_KEY_ID>` The ID of a wrapping key in the KMS that will be exported and used to wrap the key

`--wrap-key-file [-f] <WRAP_KEY_FILE>` A wrapping key in a KMIP JSON TTLV file used to wrap the key



---

## 31.1.8 ckms rsa keys unwrap

Locally unwrap a secret data or key in KMIP JSON TTLV format.

### Usage
`ckms rsa keys unwrap [options] <KEY_FILE_IN>
 [KEY_FILE_OUT]
`
### Arguments
` <KEY_FILE_IN>` The KMIP JSON TTLV input key file to unwrap

` <KEY_FILE_OUT>` The KMIP JSON output file. When not specified the input file is overwritten

`--unwrap-key-b64 [-k] <UNWRAP_KEY_B64>` A symmetric key as a base 64 string to unwrap the imported key

`--unwrap-key-id [-i] <UNWRAP_KEY_ID>` The id of an unwrapping key in the KMS that will be exported and used to unwrap the key

`--unwrap-key-file [-f] <UNWRAP_KEY_FILE>` An unwrapping key in a KMIP JSON TTLV file used to unwrap the key



---

## 31.1.9 ckms rsa keys revoke

Revoke a public or private key

### Usage
`ckms rsa keys revoke [options] <REVOCATION_REASON>
`
### Arguments
` <REVOCATION_REASON>` The reason for the revocation as a string

`--reason-code [-r] <REASON_CODE>` The revocation reason code [default: unspecified]

`--key-id [-k] <KEY_ID>` The key unique identifier of the key to revoke. If not specified, tags should be specified

`--tag [-t] <TAG>` Tag to use to retrieve the key when no key id is specified. To specify multiple tags, use the option multiple times



---

## 31.1.10 ckms rsa keys destroy

Destroy a public or private key

### Usage
`ckms rsa keys destroy [options]`
### Arguments
`--key-id [-k] <KEY_ID>` The key unique identifier of the key to destroy If not specified, tags should be specified

`--tag [-t] <TAG>` Tag to use to retrieve the key when no key id is specified. To specify multiple tags, use the option multiple times

`--remove <REMOVE>` If the key should be removed from the database
If not specified, the key will be destroyed
but its metadata will still be available in the database.
Please note that the KMIP specification does not support the removal of objects.

Possible values:  `"true", "false"` [default: `"false"`]



---

## 31.1.11 ckms rsa keys re-key

Rotate an existing asymmetric key pair, generating a new private/public key pair

### Usage
`ckms rsa keys re-key [options]`
### Arguments
`--key-id [-k] <KEY_ID>` The unique identifier of the private key to re-key



---

## 31.1.12 ckms rsa keys set-rotation-policy

Set the automatic rotation policy on a key or key pair.

### Usage
`ckms rsa keys set-rotation-policy [options]`
### Arguments
`--key-id [-k] <KEY_ID>` The unique identifier of the key to set the rotation policy on

`--interval [-i] <INTERVAL_SECS>` Rotation interval in seconds. The key will be automatically re-keyed at this interval. Set to 0 to disable automatic rotation while preserving other policy fields

`--offset [-o] <OFFSET_SECS>` Offset in seconds of each automatic re-key: the new key is activated this long after the rotation and stays Pre-Active until then (KMIP Rotate Offset)

`--rotation-name [-n] <ROTATE_NAME>` A keyset name for addressing key generations via name@latest, name@first, name@N syntax. Must not contain the '@' character



---

## 31.1.13 ckms rsa keys get-rotation-policy

Get the automatic rotation policy for a key or key pair.

### Usage
`ckms rsa keys get-rotation-policy [options]`
### Arguments
`--key-id [-k] <KEY_ID>` The unique identifier of the key to get the rotation policy from




---

## 31.2 ckms rsa encrypt

Encrypt a file with the given public key using either

 - `CKM_RSA_PKCS` a.k.a PKCS #1 RSA V1.5 as specified in PKCS#11 v2.40
 - `CKM_RSA_PKCS_OAEP` a.k.a PKCS #1 RSA OAEP as specified in PKCS#11 v2.40
 - `CKM_RSA_AES_KEY_WRAP` as specified in PKCS#11 v2.40

### Usage
`ckms rsa encrypt [options] <FILE>
`
### Arguments
` <FILE>` The file to encrypt

`--key-id [-k] <KEY_ID>` The public key unique identifier. If not specified, tags should be specified

`--tag [-t] <TAG>` Tag to use to retrieve the key when no key id is specified. To specify multiple tags, use the option multiple times

`--encryption-algorithm [-e] <ENCRYPTION_ALGORITHM>` The encryption algorithm

Possible values:  `"ckm-rsa-pkcs", "ckm-rsa-pkcs-oaep", "ckm-rsa-aes-key-wrap"` [default: `"ckm-rsa-pkcs-oaep"`]

`--hashing-algorithm [-s] <HASH_FN>` The hashing algorithm

Possible values:  `"sha1", "sha224", "sha256", "sha384", "sha512", "sha3-224", "sha3-256", "sha3-384", "sha3-512"` [default: `"sha256"`]

`--output-file [-o] <OUTPUT_FILE>` The encrypted output file path



---

## 31.3 ckms rsa decrypt

Decrypt a file with the given private key using either

 - `CKM_RSA_PKCS` a.k.a PKCS #1 RSA V1.5 as specified in PKCS#11 v2.40
 - `CKM_RSA_PKCS_OAEP` a.k.a PKCS #1 RSA OAEP as specified in PKCS#11 v2.40
 - `CKM_RSA_AES_KEY_WRAP` as specified in PKCS#11 v2.40

### Usage
`ckms rsa decrypt [options] <FILE>
`
### Arguments
` <FILE>` The file to decrypt

`--key-id [-k] <KEY_ID>` The private key unique identifier If not specified, tags should be specified

`--tag [-t] <TAG>` Tag to use to retrieve the key when no key id is specified. To specify multiple tags, use the option multiple times

`--encryption-algorithm [-e] <ENCRYPTION_ALGORITHM>` The encryption algorithm

Possible values:  `"ckm-rsa-pkcs", "ckm-rsa-pkcs-oaep", "ckm-rsa-aes-key-wrap"` [default: `"ckm-rsa-pkcs-oaep"`]

`--hashing-algorithm [-s] <HASH_FN>` The hashing algorithm (for OAEP and AES key wrap)

Possible values:  `"sha1", "sha224", "sha256", "sha384", "sha512", "sha3-224", "sha3-256", "sha3-384", "sha3-512"` [default: `"sha256"`]

`--output-file [-o] <OUTPUT_FILE>` The encrypted output file path



---

## 31.4 ckms rsa sign

Digital signature supported is RSASSA-PSS

### Usage
`ckms rsa sign [options] <FILE>
`
### Arguments
` <FILE>` The file to sign

`--key-id [-k] <KEY_ID>` The private key unique identifier If not specified, tags should be specified

`--tag [-t] <TAG>` Tag to use to retrieve the key when no key id is specified. To specify multiple tags, use the option multiple times

`--output-file [-o] <OUTPUT_FILE>` The signature output file path

`--digested <DIGESTED>` Treat input as already-digested data (pre-hash)

Possible values:  `"true", "false"`



---

## 31.5 ckms rsa sign-verify

Verify an RSASSA-PSS signature for a given data file

### Usage
`ckms rsa sign-verify [options] <FILE>
 <SIGNATURE_FILE>
`
### Arguments
` <FILE>` The data that was signed

` <SIGNATURE_FILE>` The signature file

`--key-id [-k] <KEY_ID>` The private key unique identifier If not specified, tags should be specified

`--tag [-t] <TAG>` Tag to use to retrieve the key when no key id is specified. To specify multiple tags, use the option multiple times

`--output-file [-o] <OUTPUT_FILE>` Optional output file path

`--digested <DIGESTED>` Treat data input as already-digested (pre-hash)

Possible values:  `"true", "false"`




---

## 32 ckms opaque-object

Create, import, export, revoke and destroy Opaque Objects

### Usage
`ckms opaque-object <subcommand>`

### Subcommands

**`activate`** [[32.1]](#321-ckms-opaque-object-activate)  Activate a cryptographic object (key, certificate, etc.)

**`create`** [[32.2]](#322-ckms-opaque-object-create)  Create (register) an `OpaqueObject` by importing raw bytes.

**`export`** [[32.3]](#323-ckms-opaque-object-export)  Export a key or secret data from the KMS

**`import`** [[32.4]](#324-ckms-opaque-object-import)  Import a secret data or a key in the KMS.

**`revoke`** [[32.5]](#325-ckms-opaque-object-revoke)  Revoke an `OpaqueObject`

**`destroy`** [[32.6]](#326-ckms-opaque-object-destroy)  Destroy an `OpaqueObject`

---

## 32.1 ckms opaque-object activate

Activate a cryptographic object (key, certificate, etc.)

### Usage
`ckms opaque-object activate [options]`
### Arguments
`--key-id [-k] <KEY_ID>` The key unique identifier of the key to activate. If not specified, tags should be specified

`--tag [-t] <TAG>` Tag to use to retrieve the key when no key id is specified. To specify multiple tags, use the option multiple times



---

## 32.2 ckms opaque-object create

Create (register) an `OpaqueObject` by importing raw bytes.

### Usage
`ckms opaque-object create [options]`
### Arguments
`--file [-f] <FILE>` Optional file containing the opaque bytes to import

`--data [-d] <DATA>` Inline opaque data as a UTF-8 string. If provided, it's used instead of --file bytes

`--type <OPAQUE_TYPE>` Opaque data type (defaults to Vendor)

Possible values:  `"unknown", "vendor"` [default: `"vendor"`]

`--id <ID>` Optional object unique identifier to assign; otherwise server generates one

`--tag [-t] <TAG>` Tags to associate with the object. Repeat to add multiple tags

`--activation-date <ACTIVATION_DATE>` Activation date of the new object. Unix time in seconds (UTC). A date in the future creates the object in the Pre-Active state. Defaults to the creation time

`--deactivation-date <DEACTIVATION_DATE>` Deactivation date of the new object. Unix time in seconds (UTC). Once it has passed, the object becomes Deactivated and can no longer protect data

`--vendor-attribute <VENDOR:NAME=[TYPE:]VALUE>` Custom (vendor) attribute of the new object, as `VENDOR:NAME=[TYPE:]VALUE`.
`TYPE` is one of `text`, `integer`, `long-integer`, `big-integer`, `bytes`, `boolean`,
`date-time` (Unix seconds), `interval` or `date-time-extended`.
Without `TYPE` the value is hex bytes (the default of `ckms attributes set`).
To set several attributes, use the option multiple times.
On a key pair, both keys carry the attributes.



---

## 32.3 ckms opaque-object export

Export a key or secret data from the KMS

### Usage
`ckms opaque-object export [options] <KEY_FILE>
`
### Arguments
` <KEY_FILE>` The file to export the key to

`--key-id [-k] <KEY_ID>` The key or secret data unique identifier stored in the KMS. If not specified, tags should be specified

`--tag [-t] <TAG>` Tag to use to retrieve the key when no key or secret data id is specified. To specify multiple tags, use the option multiple times

`--key-format [-f] <EXPORT_FORMAT>` The format of the key

 - `json-ttlv` [default]. It should be the format to use to later re-import the key
 - `sec1-pem` and `sec1-der` only apply to NIST EC private keys (not Curve25519 or X448)
 - `pkcs1-pem` and `pkcs1-der` only apply to RSA private and public keys
 - `pkcs8-pem` and `pkcs8-der` only apply to RSA and EC private keys
 - `pgp-secret` exports an ASCII-armored `OpenPGP` transferable secret key accepted by `GnuPG`
 - `pgp-public` exports an ASCII-armored `OpenPGP` transferable public key accepted by `GnuPG`
 - `pgp-secret-binary` and `pgp-public-binary` export binary `OpenPGP` transferable keys
 - `raw` returns the raw bytes of
      - symmetric keys
      - Covercrypt keys
      - wrapped keys
      - secret data

Possible values:  `"json-ttlv", "sec1-pem", "sec1-der", "pkcs1-pem", "pkcs1-der", "pkcs8-pem", "pkcs8-der", "base64", "raw", "pgp-secret", "pgp-public", "pgp-secret-binary", "pgp-public-binary"` [default: `"json-ttlv"`]

`--unwrap [-u] <UNWRAP>` Unwrap the key if it is wrapped before export

Possible values:  `"true", "false"` [default: `"false"`]

`--wrap-key-id [-w] <WRAP_KEY_ID>` The id of the key/certificate (a.k.a. Key Encryption Key - KEK) to use to wrap this key before export

`--allow-revoked [-i] <ALLOW_REVOKED>` Allow exporting destroyed keys (revoked keys are exported without this flag).
The user must be the owner of the key.
Destroyed keys have their key material removed.

Possible values:  `"true", "false"` [default: `"false"`]

`--wrapping-algorithm [-m] <WRAPPING_ALGORITHM>` Wrapping algorithm to use when exporting the key
The possible wrapping algorithms are

 - using a symmetric KEK:
    - `nist-key-wrap` (default - RFC 3394, `CKM_AES_KEY_WRAP`)
    - `aes-key-wrap-padding` (RFC 5649, `CKM_AES_KEY_WRAP_PAD`)
    - `aes-gcm`
 - using an RSA KEK:
    - `rsa-oaep` (default - CKM-RSA-OAEP)
    - `rsa-aes-key-wrap` (CKM-RSA-AES-KEY-WRP)
    - `rsa-pkcs-v15` (CKM-RSA v1.5)

Possible values:  `"aes-key-wrap-padding", "nist-key-wrap", "aes-gcm", "rsa-pkcs-v15-sha1", "rsa-pkcs-v15", "rsa-oaep-sha1", "rsa-oaep", "rsa-aes-key-wrap-sha1", "rsa-aes-key-wrap"`



---

## 32.4 ckms opaque-object import

Import a secret data or a key in the KMS.

### Usage
`ckms opaque-object import [options] <KEY_FILE>
 [KEY_ID]
`
### Arguments
` <KEY_FILE>` The file holding the key or secret data to import

` <KEY_ID>` The unique ID of the key; a random UUID is generated if not specified

`--key-format [-f] <KEY_FORMAT>` The input format. `pgp` accepts `GnuPG` transferable public or secret keys in binary or ASCII-armored form

Possible values:  `"json-ttlv", "pem", "sec1", "pkcs1-priv", "pkcs1-pub", "pkcs8-priv", "pkcs8-pub", "aes", "chacha20", "pgp", "hss-lms-pub"` [default: `"json-ttlv"`]

`--public-key-id [-p] <PUBLIC_KEY_ID>` For a private key: the corresponding KMS public key ID, if any

`--private-key-id [-k] <PRIVATE_KEY_ID>` For a public key: the corresponding KMS private key ID, if any

`--certificate-id [-c] <CERTIFICATE_ID>` For a public or private key: the corresponding certificate ID, if any

`--unwrap [-u] <UNWRAP>` In the case of a JSON TTLV key, unwrap the key if it is wrapped before storing it

Possible values:  `"true", "false"` [default: `"false"`]

`--replace [-r] <REPLACE_EXISTING>` Replace an existing key under the same ID

Possible values:  `"true", "false"` [default: `"false"`]

`--tag [-t] <TAG>` The tag to associate with the key. To specify multiple tags, use the option multiple times

`--key-usage <KEY_USAGE>` The cryptographic operations the key is allowed to perform

Possible values:  `"sign", "verify", "encrypt", "decrypt", "wrap-key", "unwrap-key", "mac-generate", "mac-verify", "derive-key", "key-agreement", "certificate-sign", "crl-sign", "authenticate", "unrestricted"`

`--unwrapping-key-id <UNWRAPPING_KEY_ID>` For a wrapped JSON TTLV key imported with `--unwrap` into an HSM (a unique identifier starting with `hsm::`): the unique identifier of the unwrapping key on the target HSM. It replaces the wrapping key named by the file, which is the key of the HSM that wrapped the key and is usually not the same identifier on the target

`--wrapping-key-id [-w] <WRAPPING_KEY_ID>` The key encryption key (KEK) used to wrap this imported key with.
If the wrapping key is:

- A symmetric key, AES-GCM will be used,
- An RSA key, RSA-OAEP with SHA-256 will be used,
- An EC key, ECIES will be used (salsa20poly1305 for X25519),



---

## 32.5 ckms opaque-object revoke

Revoke an `OpaqueObject`

### Usage
`ckms opaque-object revoke [options] <REVOCATION_REASON>
`
### Arguments
` <REVOCATION_REASON>` The reason for the revocation as a string

`--reason-code [-r] <REASON_CODE>` The revocation reason code [default: unspecified]

`--key-id [-k] <OBJECT_ID>` The opaque object unique identifier to revoke. If not specified, tags should be specified

`--tag [-t] <TAG>` Tags to locate the object if id is not provided. Repeat to specify multiple tags



---

## 32.6 ckms opaque-object destroy

Destroy an `OpaqueObject`

### Usage
`ckms opaque-object destroy [options]`
### Arguments
`--key-id [-k] <OBJECT_ID>` The opaque object unique identifier. If not specified, tags should be specified

`--tag [-t] <TAG>` Tags to locate the object if id is not provided. Repeat to specify multiple tags

`--remove <REMOVE>` If the object should be removed from the database. If not specified, the object will be destroyed
but its metadata will still be available.

Possible values:  `"true", "false"` [default: `"false"`]




---

## 33 ckms pkcs11

Verify PKCS#11 shared library integration

### Usage
`ckms pkcs11 <subcommand>`

### Subcommands

**`verify`** [[33.1]](#331-ckms-pkcs11-verify)  Load the PKCS#11 shared library and exercise the standard v3.1 API sequence

**`capabilities`** [[33.2]](#332-ckms-pkcs11-capabilities)  Report on the full PKCS#11 v2/v3 surface: all 442 real `CKM_*` mechanisms and all 92 `C_*` functions, each marked ✅/❌/⏭️/⬛, every row printed individually

**`bench`** [[33.3]](#333-ckms-pkcs11-bench)  Benchmark the PKCS#11 provider's real Cryptoki C API: a concurrency-sweep load test, optional Criterion statistical micro-benchmarks, and an optional Ed25519 differential overhead ladder

---

## 33.1 ckms pkcs11 verify

Load the PKCS#11 shared library and exercise the standard v3.1 API sequence

### Usage
`ckms pkcs11 verify [options]`
### Arguments
`--dll <PATH>` Path to the PKCS#11 shared library (`libcosmian_pkcs11.so` / `.dylib` / `.dll`)

`--conf <PATH>` Explicit path to `ckms.toml`. When set, the `CKMS_CONF` environment variable is written before the library is loaded so that the provider picks up this configuration file

`--token <PIN>` Value passed as the `C_Login` PIN: a bearer token (OIDC/JWT), or `<user>:<password>` when `[http_config.cosmian_conf]` is set (Auth Verifier login). Required when `ckms.toml` has `pkcs11_use_pin_as_access_token = true`



---

## 33.2 ckms pkcs11 capabilities

Report on the full PKCS#11 v2/v3 surface: all 442 real `CKM_*` mechanisms and all 92 `C_*` functions, each marked ✅/❌/⏭️/⬛, every row printed individually

### Usage
`ckms pkcs11 capabilities [options]`
### Arguments
`--dll <PATH>` Path to the PKCS#11 shared library (`libcosmian_pkcs11.so` / `.dylib` / `.dll`)

`--conf <PATH>` Explicit path to `ckms.toml`. When set, the `CKMS_CONF` environment variable is written before the library is loaded so that the provider picks up this configuration file

`--token <PIN>` Value passed as the `C_Login` PIN: a bearer token (OIDC/JWT), or `<user>:<password>` when `[http_config.cosmian_conf]` is set (Auth Verifier login). Required when `ckms.toml` has `pkcs11_use_pin_as_access_token = true`

`--keep-keys <KEEP_KEYS>` Do not destroy the KMS test keys provisioned for this run

Possible values:  `"true", "false"` [default: `"false"`]



---

## 33.3 ckms pkcs11 bench

Benchmark the PKCS#11 provider's real Cryptoki C API: a concurrency-sweep load test, optional Criterion statistical micro-benchmarks, and an optional Ed25519 differential overhead ladder

### Usage
`ckms pkcs11 bench [options]`
### Arguments
`--dll <PATH>` Path to the PKCS#11 shared library (`libcosmian_pkcs11.so` / `.dylib` / `.dll`)

`--conf <PATH>` Explicit path to `ckms.toml`. When set, the `CKMS_CONF` environment variable is written before the library is loaded so that the provider picks up this configuration file

`--token <PIN>` Value passed as the `C_Login` PIN: a bearer token (OIDC/JWT), or `<user>:<password>` when `[http_config.cosmian_conf]` is set (Auth Verifier login). Required when `ckms.toml` has `pkcs11_use_pin_as_access_token = true`. Accepted for interface parity with other `ckms pkcs11` subcommands

`--mode <MODE>` Which operation family to benchmark

Possible values:  `"all", "encrypt", "key-creation", "sign-verify", "batch"` [default: `"all"`]

`--algorithm [-a] <ALGORITHMS>` Filter benchmark algorithms by name substring (case-insensitive, comma-separated, e.g. "aes-gcm,rsa-pss,ecdsa")

`--key-size [-k] <KEY_SIZES>` Filter benchmark key sizes or curves by substring/number (comma-separated, e.g. "128,256,2048,p256")

`--delegated [-d] <DELEGATED>` Benchmark crypto operations executed directly on the HSM (`CryptoOracle`) via HSM-resident keys (`hsm::<slot>::...`), instead of software keys

Possible values:  `"true", "false"`

`--hsm-slot <HSM_SLOT>` HSM slot ID used to build `hsm::<slot>::` unique identifiers with `--delegated`

`--concurrency <CONCURRENCY>` Comma-separated concurrency levels to sweep, e.g. "1,2,4,8,16"

`--time <TIME>` Measurement time per concurrency level, in seconds

`--warmup <WARMUP>` Warmup time before each concurrency level's measurement, in seconds

`--cooldown <COOLDOWN>` Cooldown time between concurrency levels, in seconds

`--sanity <SANITY>` Quick smoke test: 2s/level, concurrency=1,2, no warmup/cooldown, mode=encrypt (unless `--mode` was explicitly overridden)

Possible values:  `"true", "false"`

`--shared-session <SHARED_SESSION>` Force every concurrent worker thread to share a **single** Cryptoki session (the pre-fix behavior) instead of giving each thread its own dedicated session (the default). Since `crate/clients/pkcs11/module/src/sessions.rs` now locks each session independently rather than behind one process-wide lock, this flag exists purely to reproduce the old single-session-contention numbers for direct before/after comparison — it does not reflect how a well-behaved, high-concurrency PKCS#11 consumer would actually use the provider

Possible values:  `"true", "false"`

`--criterion <CRITERION>` Also run real `criterion`-crate single-operation micro-benchmarks, on top of the concurrency sweep that always runs — gives statistically rigorous per-call latency (mean/median/CI) in addition to the sweep's concurrent-load throughput/percentiles. Writes `criterion.json` alongside `load_pkcs11.json`, so the generated report gets both a "Load Tests" and a "Criterion Benchmarks" section from a single invocation

Possible values:  `"true", "false"`

`--speed <SPEED>` Criterion speed preset (only used with `--criterion`)

Possible values:  `"sanity", "quick", "normal"` [default: `"quick"`]




---

## 34 ckms secret-data

Create, import, export and destroy secret data

### Usage
`ckms secret-data <subcommand>`

### Subcommands

**`activate`** [[34.1]](#341-ckms-secret-data-activate)  Activate a cryptographic object (key, certificate, etc.)

**`create`** [[34.2]](#342-ckms-secret-data-create)  Create a new secret data

**`export`** [[34.3]](#343-ckms-secret-data-export)  Export a key or secret data from the KMS

**`import`** [[34.4]](#344-ckms-secret-data-import)  Import a secret data or a key in the KMS.

**`wrap`** [[34.5]](#345-ckms-secret-data-wrap)  Locally wrap a secret data or key in KMIP JSON TTLV format.

**`unwrap`** [[34.6]](#346-ckms-secret-data-unwrap)  Locally unwrap a secret data or key in KMIP JSON TTLV format.

**`revoke`** [[34.7]](#347-ckms-secret-data-revoke)  Revoke a secret data

**`destroy`** [[34.8]](#348-ckms-secret-data-destroy)  Destroy a secret data

---

## 34.1 ckms secret-data activate

Activate a cryptographic object (key, certificate, etc.)

### Usage
`ckms secret-data activate [options]`
### Arguments
`--key-id [-k] <KEY_ID>` The key unique identifier of the key to activate. If not specified, tags should be specified

`--tag [-t] <TAG>` Tag to use to retrieve the key when no key id is specified. To specify multiple tags, use the option multiple times



---

## 34.2 ckms secret-data create

Create a new secret data

### Usage
`ckms secret-data create [options] [SECRET_ID]
`
### Arguments
`--value [-v] <SECRET_VALUE>` Optional secret data string, UTF-8 encoded. If not provided, a random 32-byte seed will be generated

`--type <SECRET_TYPE>` The type of secret data. Defaults to a randomly generated Seed. To use a Password type, you must provide both this and a valid secret value

Possible values:  `"password", "seed"` [default: `"seed"`]

`--tag [-t] <TAG>` The tag to associate with the secret data. To specify multiple tags, use the option multiple times

` <SECRET_ID>` The unique id of the secret; a random uuid is generated if not specified

`--sensitive <SENSITIVE>` Sensitive: if set, the secret will not be exportable

Possible values:  `"true", "false"` [default: `"false"`]

`--wrapping-key-id [-w] <WRAPPING_KEY_ID>` The key encryption key (KEK) used to wrap this new secret data with.
If the wrapping key is:

- a symmetric key, AES-GCM will be used
- a RSA key, RSA-OAEP will be used
- a EC key, ECIES will be used (salsa20poly1305 for X25519)

`--activation-date <ACTIVATION_DATE>` Activation date of the new object. Unix time in seconds (UTC). A date in the future creates the object in the Pre-Active state. Defaults to the creation time

`--deactivation-date <DEACTIVATION_DATE>` Deactivation date of the new object. Unix time in seconds (UTC). Once it has passed, the object becomes Deactivated and can no longer protect data

`--vendor-attribute <VENDOR:NAME=[TYPE:]VALUE>` Custom (vendor) attribute of the new object, as `VENDOR:NAME=[TYPE:]VALUE`.
`TYPE` is one of `text`, `integer`, `long-integer`, `big-integer`, `bytes`, `boolean`,
`date-time` (Unix seconds), `interval` or `date-time-extended`.
Without `TYPE` the value is hex bytes (the default of `ckms attributes set`).
To set several attributes, use the option multiple times.
On a key pair, both keys carry the attributes.



---

## 34.3 ckms secret-data export

Export a key or secret data from the KMS

### Usage
`ckms secret-data export [options] <KEY_FILE>
`
### Arguments
` <KEY_FILE>` The file to export the key to

`--key-id [-k] <KEY_ID>` The key or secret data unique identifier stored in the KMS. If not specified, tags should be specified

`--tag [-t] <TAG>` Tag to use to retrieve the key when no key or secret data id is specified. To specify multiple tags, use the option multiple times

`--key-format [-f] <EXPORT_FORMAT>` The format of the key

 - `json-ttlv` [default]. It should be the format to use to later re-import the key
 - `sec1-pem` and `sec1-der` only apply to NIST EC private keys (not Curve25519 or X448)
 - `pkcs1-pem` and `pkcs1-der` only apply to RSA private and public keys
 - `pkcs8-pem` and `pkcs8-der` only apply to RSA and EC private keys
 - `pgp-secret` exports an ASCII-armored `OpenPGP` transferable secret key accepted by `GnuPG`
 - `pgp-public` exports an ASCII-armored `OpenPGP` transferable public key accepted by `GnuPG`
 - `pgp-secret-binary` and `pgp-public-binary` export binary `OpenPGP` transferable keys
 - `raw` returns the raw bytes of
      - symmetric keys
      - Covercrypt keys
      - wrapped keys
      - secret data

Possible values:  `"json-ttlv", "sec1-pem", "sec1-der", "pkcs1-pem", "pkcs1-der", "pkcs8-pem", "pkcs8-der", "base64", "raw", "pgp-secret", "pgp-public", "pgp-secret-binary", "pgp-public-binary"` [default: `"json-ttlv"`]

`--unwrap [-u] <UNWRAP>` Unwrap the key if it is wrapped before export

Possible values:  `"true", "false"` [default: `"false"`]

`--wrap-key-id [-w] <WRAP_KEY_ID>` The id of the key/certificate (a.k.a. Key Encryption Key - KEK) to use to wrap this key before export

`--allow-revoked [-i] <ALLOW_REVOKED>` Allow exporting destroyed keys (revoked keys are exported without this flag).
The user must be the owner of the key.
Destroyed keys have their key material removed.

Possible values:  `"true", "false"` [default: `"false"`]

`--wrapping-algorithm [-m] <WRAPPING_ALGORITHM>` Wrapping algorithm to use when exporting the key
The possible wrapping algorithms are

 - using a symmetric KEK:
    - `nist-key-wrap` (default - RFC 3394, `CKM_AES_KEY_WRAP`)
    - `aes-key-wrap-padding` (RFC 5649, `CKM_AES_KEY_WRAP_PAD`)
    - `aes-gcm`
 - using an RSA KEK:
    - `rsa-oaep` (default - CKM-RSA-OAEP)
    - `rsa-aes-key-wrap` (CKM-RSA-AES-KEY-WRP)
    - `rsa-pkcs-v15` (CKM-RSA v1.5)

Possible values:  `"aes-key-wrap-padding", "nist-key-wrap", "aes-gcm", "rsa-pkcs-v15-sha1", "rsa-pkcs-v15", "rsa-oaep-sha1", "rsa-oaep", "rsa-aes-key-wrap-sha1", "rsa-aes-key-wrap"`



---

## 34.4 ckms secret-data import

Import a secret data or a key in the KMS.

### Usage
`ckms secret-data import [options] <KEY_FILE>
 [KEY_ID]
`
### Arguments
` <KEY_FILE>` The file holding the key or secret data to import

` <KEY_ID>` The unique ID of the key; a random UUID is generated if not specified

`--key-format [-f] <KEY_FORMAT>` The input format. `pgp` accepts `GnuPG` transferable public or secret keys in binary or ASCII-armored form

Possible values:  `"json-ttlv", "pem", "sec1", "pkcs1-priv", "pkcs1-pub", "pkcs8-priv", "pkcs8-pub", "aes", "chacha20", "pgp", "hss-lms-pub"` [default: `"json-ttlv"`]

`--public-key-id [-p] <PUBLIC_KEY_ID>` For a private key: the corresponding KMS public key ID, if any

`--private-key-id [-k] <PRIVATE_KEY_ID>` For a public key: the corresponding KMS private key ID, if any

`--certificate-id [-c] <CERTIFICATE_ID>` For a public or private key: the corresponding certificate ID, if any

`--unwrap [-u] <UNWRAP>` In the case of a JSON TTLV key, unwrap the key if it is wrapped before storing it

Possible values:  `"true", "false"` [default: `"false"`]

`--replace [-r] <REPLACE_EXISTING>` Replace an existing key under the same ID

Possible values:  `"true", "false"` [default: `"false"`]

`--tag [-t] <TAG>` The tag to associate with the key. To specify multiple tags, use the option multiple times

`--key-usage <KEY_USAGE>` The cryptographic operations the key is allowed to perform

Possible values:  `"sign", "verify", "encrypt", "decrypt", "wrap-key", "unwrap-key", "mac-generate", "mac-verify", "derive-key", "key-agreement", "certificate-sign", "crl-sign", "authenticate", "unrestricted"`

`--unwrapping-key-id <UNWRAPPING_KEY_ID>` For a wrapped JSON TTLV key imported with `--unwrap` into an HSM (a unique identifier starting with `hsm::`): the unique identifier of the unwrapping key on the target HSM. It replaces the wrapping key named by the file, which is the key of the HSM that wrapped the key and is usually not the same identifier on the target

`--wrapping-key-id [-w] <WRAPPING_KEY_ID>` The key encryption key (KEK) used to wrap this imported key with.
If the wrapping key is:

- A symmetric key, AES-GCM will be used,
- An RSA key, RSA-OAEP with SHA-256 will be used,
- An EC key, ECIES will be used (salsa20poly1305 for X25519),



---

## 34.5 ckms secret-data wrap

Locally wrap a secret data or key in KMIP JSON TTLV format.

### Usage
`ckms secret-data wrap [options] <KEY_FILE_IN>
 [KEY_FILE_OUT]
`
### Arguments
` <KEY_FILE_IN>` The KMIP JSON TTLV input key file to wrap

` <KEY_FILE_OUT>` The KMIP JSON output file. When not specified, the input file is overwritten

`--wrap-password [-p] <WRAP_PASSWORD>` A password to wrap the imported key. This password will be derived into an AES-256 symmetric key. For security reasons, a fresh salt is internally generated by `cosmian` and handled, and this final AES symmetric key will be displayed only once

`--wrap-key-b64 [-k] <WRAP_KEY_B64>` A symmetric key as a base 64 string to wrap the imported key

`--wrap-key-id [-i] <WRAP_KEY_ID>` The ID of a wrapping key in the KMS that will be exported and used to wrap the key

`--wrap-key-file [-f] <WRAP_KEY_FILE>` A wrapping key in a KMIP JSON TTLV file used to wrap the key



---

## 34.6 ckms secret-data unwrap

Locally unwrap a secret data or key in KMIP JSON TTLV format.

### Usage
`ckms secret-data unwrap [options] <KEY_FILE_IN>
 [KEY_FILE_OUT]
`
### Arguments
` <KEY_FILE_IN>` The KMIP JSON TTLV input key file to unwrap

` <KEY_FILE_OUT>` The KMIP JSON output file. When not specified the input file is overwritten

`--unwrap-key-b64 [-k] <UNWRAP_KEY_B64>` A symmetric key as a base 64 string to unwrap the imported key

`--unwrap-key-id [-i] <UNWRAP_KEY_ID>` The id of an unwrapping key in the KMS that will be exported and used to unwrap the key

`--unwrap-key-file [-f] <UNWRAP_KEY_FILE>` An unwrapping key in a KMIP JSON TTLV file used to unwrap the key



---

## 34.7 ckms secret-data revoke

Revoke a secret data

### Usage
`ckms secret-data revoke [options] <REVOCATION_REASON>
`
### Arguments
` <REVOCATION_REASON>` The reason for the revocation as a string

`--reason-code [-r] <REASON_CODE>` The revocation reason code [default: unspecified]

`--secret-data-id [-s] <SECRET_ID>` The secret unique identifier of the secret to revoke. If not specified, tags should be specified

`--tag [-t] <TAG>` Tag to use to retrieve the secret data when no secret data id is specified. To specify multiple tags, use the option multiple times



---

## 34.8 ckms secret-data destroy

Destroy a secret data

### Usage
`ckms secret-data destroy [options]`
### Arguments
`--key-id [-s] <SECRET_ID>` The secret unique identifier. If not specified, tags should be specified

`--tag [-t] <TAG>` Tag to use to retrieve the secret when no secret id is specified. To specify multiple tags, use the option multiple times

`--remove <REMOVE>` If the secret should be removed from the database
If not specified, the key will be destroyed
but its metadata will still be available in the database.
Please note that the KMIP specification does not support the removal of objects.

Possible values:  `"true", "false"` [default: `"false"`]




---

## 35 ckms sym

Manage symmetric keys. Encrypt and decrypt data

### Usage
`ckms sym <subcommand>`

### Subcommands

**`keys`** [[35.1]](#351-ckms-sym-keys)  Create, destroy, import, export, split and join symmetric keys

**`encrypt`** [[35.2]](#352-ckms-sym-encrypt)  Encrypt a file using a symmetric cipher

**`decrypt`** [[35.3]](#353-ckms-sym-decrypt)  Decrypt a file using a symmetric key.

---

## 35.1 ckms sym keys

Create, destroy, import, export, split and join symmetric keys

### Usage
`ckms sym keys <subcommand>`

### Subcommands

**`activate`** [[35.1.1]](#3511-ckms-sym-keys-activate)  Activate a cryptographic object (key, certificate, etc.)

**`disable`** [[35.1.2]](#3512-ckms-sym-keys-disable)  Disable (freeze) an object: every cryptographic use is refused until it is enabled again

**`enable`** [[35.1.3]](#3513-ckms-sym-keys-enable)  Enable an object frozen by `disable`: it can be used again

**`create`** [[35.1.4]](#3514-ckms-sym-keys-create)  Create a new symmetric key

**`create-split-key`** [[35.1.5]](#3515-ckms-sym-keys-create-split-key)  Split an existing symmetric key into multiple shares using XOR-based split knowledge.

**`join-split-key`** [[35.1.6]](#3516-ckms-sym-keys-join-split-key)  Reconstruct a key from split-key shares using XOR-based split knowledge.

**`re-key`** [[35.1.7]](#3517-ckms-sym-keys-re-key)  Refresh an existing symmetric key

**`export`** [[35.1.8]](#3518-ckms-sym-keys-export)  Export a key or secret data from the KMS

**`import`** [[35.1.9]](#3519-ckms-sym-keys-import)  Import a secret data or a key in the KMS.

**`wrap`** [[35.1.10]](#35110-ckms-sym-keys-wrap)  Locally wrap a secret data or key in KMIP JSON TTLV format.

**`unwrap`** [[35.1.11]](#35111-ckms-sym-keys-unwrap)  Locally unwrap a secret data or key in KMIP JSON TTLV format.

**`revoke`** [[35.1.12]](#35112-ckms-sym-keys-revoke)  Revoke a symmetric key

**`destroy`** [[35.1.13]](#35113-ckms-sym-keys-destroy)  Destroy a symmetric key

**`set-rotation-policy`** [[35.1.14]](#35114-ckms-sym-keys-set-rotation-policy)  Set the automatic rotation policy on a key or key pair.

**`get-rotation-policy`** [[35.1.15]](#35115-ckms-sym-keys-get-rotation-policy)  Get the automatic rotation policy for a key or key pair.

---

## 35.1.1 ckms sym keys activate

Activate a cryptographic object (key, certificate, etc.)

### Usage
`ckms sym keys activate [options]`
### Arguments
`--key-id [-k] <KEY_ID>` The key unique identifier of the key to activate. If not specified, tags should be specified

`--tag [-t] <TAG>` Tag to use to retrieve the key when no key id is specified. To specify multiple tags, use the option multiple times



---

## 35.1.2 ckms sym keys disable

Disable (freeze) an object: every cryptographic use is refused until it is enabled again

### Usage
`ckms sym keys disable [options]`
### Arguments
`--key-id [-k] <KEY_ID>` The unique identifier of the object. If not specified, tags should be specified

`--tag [-t] <TAG>` Tag selecting every object to act on when no key id is specified (bulk). To specify multiple tags, use the option multiple times: all must match



---

## 35.1.3 ckms sym keys enable

Enable an object frozen by `disable`: it can be used again

### Usage
`ckms sym keys enable [options]`
### Arguments
`--key-id [-k] <KEY_ID>` The unique identifier of the object. If not specified, tags should be specified

`--tag [-t] <TAG>` Tag selecting every object to act on when no key id is specified (bulk). To specify multiple tags, use the option multiple times: all must match



---

## 35.1.4 ckms sym keys create

Create a new symmetric key

### Usage
`ckms sym keys create [options] [KEY_ID]
`
### Arguments
`--number-of-bits [-l] <NUMBER_OF_BITS>` The length of the generated random key or salt in bits. Defaults to 256 (128 for SM4, its only key size)

`--bytes-b64 [-k] <WRAP_KEY_B64>` The symmetric key bytes or salt as a base 64 string

`--algorithm [-a] <ALGORITHM>` The algorithm

Possible values:  `"chacha20", "aes", "sha3", "shake", "camellia", "aria", "sm4"` [default: `"aes"`]

`--tag [-t] <TAG>` The tag to associate with the key. To specify multiple tags, use the option multiple times

` <KEY_ID>` The unique id of the key; a random uuid is generated if not specified

`--sensitive <SENSITIVE>` Sensitive: `--sensitive` (or `--sensitive true`) makes the key non-exportable; omitting it or `--sensitive false` leaves it exportable, including on an HSM

Possible values:  `"true", "false"`

`--key-usage <KEY_USAGE>` The cryptographic operations the key is allowed to perform; repeat the option to combine several (for example `--key-usage derive-key`). The default is the usage of the algorithm. A key created with `derive-key` only is a master key for `ckms derive-key --derivation-method nist800-108-c` when it is created in an HSM. Not available with `--bytes-b64`

Possible values:  `"sign", "verify", "encrypt", "decrypt", "wrap-key", "unwrap-key", "mac-generate", "mac-verify", "derive-key", "key-agreement", "certificate-sign", "crl-sign", "authenticate", "unrestricted"`

`--wrapping-key-id [-w] <WRAPPING_KEY_ID>` The key encryption key (KEK) used to wrap this new key with.
If the wrapping key is:

- a symmetric key, AES-GCM will be used
- a RSA key, RSA-OAEP will be used
- a EC key, ECIES will be used (salsa20poly1305 for X25519)

`--enroll-keyset [-n] <ENROLL_KEYSET>` Enroll this key in a keyset so it can be addressed via `name@latest`,
`name@first`, `name@N` syntax. The keyset name is set automatically to
the key's own ID returned by the server.

Possible values:  `"true", "false"` [default: `"false"`]

`--rotation-interval <ROTATE_INTERVAL>` Rotation interval in seconds. The key will be automatically re-keyed at this interval. Set to 0 to disable automatic rotation while preserving other policy fields

`--rotation-offset <ROTATE_OFFSET>` Offset in seconds of each automatic re-key: the new key is activated this long after the rotation and stays Pre-Active until then (KMIP Rotate Offset)

`--activation-date <ACTIVATION_DATE>` Activation date of the new object. Unix time in seconds (UTC). A date in the future creates the object in the Pre-Active state. Defaults to the creation time

`--deactivation-date <DEACTIVATION_DATE>` Deactivation date of the new object. Unix time in seconds (UTC). Once it has passed, the object becomes Deactivated and can no longer protect data

`--vendor-attribute <VENDOR:NAME=[TYPE:]VALUE>` Custom (vendor) attribute of the new object, as `VENDOR:NAME=[TYPE:]VALUE`.
`TYPE` is one of `text`, `integer`, `long-integer`, `big-integer`, `bytes`, `boolean`,
`date-time` (Unix seconds), `interval` or `date-time-extended`.
Without `TYPE` the value is hex bytes (the default of `ckms attributes set`).
To set several attributes, use the option multiple times.
On a key pair, both keys carry the attributes.



---

## 35.1.5 ckms sym keys create-split-key

Split an existing symmetric key into multiple shares using XOR-based split knowledge.

### Usage
`ckms sym keys create-split-key [options]`
### Arguments
`--key-id [-k] <KEY_ID>` The unique identifier of the key to split

`--total-parts [-p] <TOTAL_PARTS>` Total number of share objects to create (n >= 2). All shares are required to reconstruct the key (XOR n-of-n, no configurable threshold). Ignored when ceremony mode is enabled for an eligible Crypto Officer candidate (or by the server's global `require_ceremony` setting); otherwise the requested count is used

`--method [-m] <METHOD>` The splitting method. Accepted value: `xor` (XOR n-of-n, all shares required)

Possible values:  `"xor"` [default: `"xor"`]

`--ceremony <CEREMONY>` Stamp the `x-cosmian-crypto-officer-ceremony` vendor attribute on the key before splitting. When ceremony mode is enabled for an eligible Crypto Officer candidate (or by the server's global `require_ceremony` setting), the server distributes shares to different Crypto Officer candidates; otherwise it creates an ordinary caller-owned split

Possible values:  `"true", "false"` [default: `"false"`]



---

## 35.1.6 ckms sym keys join-split-key

Reconstruct a key from split-key shares using XOR-based split knowledge.

### Usage
`ckms sym keys join-split-key [options] <SHARE_IDS> <SHARE_IDS>...
`
### Arguments
` <SHARE_IDS>` The unique identifiers of the split key shares to join. At least `threshold` shares must be specified

`--object-type [-o] <OBJECT_TYPE>` The type of object to reconstruct

Possible values:  `"symmetric-key", "secret-data"` [default: `"symmetric-key"`]



---

## 35.1.7 ckms sym keys re-key

Refresh an existing symmetric key

### Usage
`ckms sym keys re-key [options]`
### Arguments
`--key-id [-k] <KEY_ID>` The unique identifier of the symmetric key to re-key, or a keyset name (`name` or `name@latest` selects the latest generation)



---

## 35.1.8 ckms sym keys export

Export a key or secret data from the KMS

### Usage
`ckms sym keys export [options] <KEY_FILE>
`
### Arguments
` <KEY_FILE>` The file to export the key to

`--key-id [-k] <KEY_ID>` The key or secret data unique identifier stored in the KMS. If not specified, tags should be specified

`--tag [-t] <TAG>` Tag to use to retrieve the key when no key or secret data id is specified. To specify multiple tags, use the option multiple times

`--key-format [-f] <EXPORT_FORMAT>` The format of the key

 - `json-ttlv` [default]. It should be the format to use to later re-import the key
 - `sec1-pem` and `sec1-der` only apply to NIST EC private keys (not Curve25519 or X448)
 - `pkcs1-pem` and `pkcs1-der` only apply to RSA private and public keys
 - `pkcs8-pem` and `pkcs8-der` only apply to RSA and EC private keys
 - `pgp-secret` exports an ASCII-armored `OpenPGP` transferable secret key accepted by `GnuPG`
 - `pgp-public` exports an ASCII-armored `OpenPGP` transferable public key accepted by `GnuPG`
 - `pgp-secret-binary` and `pgp-public-binary` export binary `OpenPGP` transferable keys
 - `raw` returns the raw bytes of
      - symmetric keys
      - Covercrypt keys
      - wrapped keys
      - secret data

Possible values:  `"json-ttlv", "sec1-pem", "sec1-der", "pkcs1-pem", "pkcs1-der", "pkcs8-pem", "pkcs8-der", "base64", "raw", "pgp-secret", "pgp-public", "pgp-secret-binary", "pgp-public-binary"` [default: `"json-ttlv"`]

`--unwrap [-u] <UNWRAP>` Unwrap the key if it is wrapped before export

Possible values:  `"true", "false"` [default: `"false"`]

`--wrap-key-id [-w] <WRAP_KEY_ID>` The id of the key/certificate (a.k.a. Key Encryption Key - KEK) to use to wrap this key before export

`--allow-revoked [-i] <ALLOW_REVOKED>` Allow exporting destroyed keys (revoked keys are exported without this flag).
The user must be the owner of the key.
Destroyed keys have their key material removed.

Possible values:  `"true", "false"` [default: `"false"`]

`--wrapping-algorithm [-m] <WRAPPING_ALGORITHM>` Wrapping algorithm to use when exporting the key
The possible wrapping algorithms are

 - using a symmetric KEK:
    - `nist-key-wrap` (default - RFC 3394, `CKM_AES_KEY_WRAP`)
    - `aes-key-wrap-padding` (RFC 5649, `CKM_AES_KEY_WRAP_PAD`)
    - `aes-gcm`
 - using an RSA KEK:
    - `rsa-oaep` (default - CKM-RSA-OAEP)
    - `rsa-aes-key-wrap` (CKM-RSA-AES-KEY-WRP)
    - `rsa-pkcs-v15` (CKM-RSA v1.5)

Possible values:  `"aes-key-wrap-padding", "nist-key-wrap", "aes-gcm", "rsa-pkcs-v15-sha1", "rsa-pkcs-v15", "rsa-oaep-sha1", "rsa-oaep", "rsa-aes-key-wrap-sha1", "rsa-aes-key-wrap"`



---

## 35.1.9 ckms sym keys import

Import a secret data or a key in the KMS.

### Usage
`ckms sym keys import [options] <KEY_FILE>
 [KEY_ID]
`
### Arguments
` <KEY_FILE>` The file holding the key or secret data to import

` <KEY_ID>` The unique ID of the key; a random UUID is generated if not specified

`--key-format [-f] <KEY_FORMAT>` The input format. `pgp` accepts `GnuPG` transferable public or secret keys in binary or ASCII-armored form

Possible values:  `"json-ttlv", "pem", "sec1", "pkcs1-priv", "pkcs1-pub", "pkcs8-priv", "pkcs8-pub", "aes", "chacha20", "pgp", "hss-lms-pub"` [default: `"json-ttlv"`]

`--public-key-id [-p] <PUBLIC_KEY_ID>` For a private key: the corresponding KMS public key ID, if any

`--private-key-id [-k] <PRIVATE_KEY_ID>` For a public key: the corresponding KMS private key ID, if any

`--certificate-id [-c] <CERTIFICATE_ID>` For a public or private key: the corresponding certificate ID, if any

`--unwrap [-u] <UNWRAP>` In the case of a JSON TTLV key, unwrap the key if it is wrapped before storing it

Possible values:  `"true", "false"` [default: `"false"`]

`--replace [-r] <REPLACE_EXISTING>` Replace an existing key under the same ID

Possible values:  `"true", "false"` [default: `"false"`]

`--tag [-t] <TAG>` The tag to associate with the key. To specify multiple tags, use the option multiple times

`--key-usage <KEY_USAGE>` The cryptographic operations the key is allowed to perform

Possible values:  `"sign", "verify", "encrypt", "decrypt", "wrap-key", "unwrap-key", "mac-generate", "mac-verify", "derive-key", "key-agreement", "certificate-sign", "crl-sign", "authenticate", "unrestricted"`

`--unwrapping-key-id <UNWRAPPING_KEY_ID>` For a wrapped JSON TTLV key imported with `--unwrap` into an HSM (a unique identifier starting with `hsm::`): the unique identifier of the unwrapping key on the target HSM. It replaces the wrapping key named by the file, which is the key of the HSM that wrapped the key and is usually not the same identifier on the target

`--wrapping-key-id [-w] <WRAPPING_KEY_ID>` The key encryption key (KEK) used to wrap this imported key with.
If the wrapping key is:

- A symmetric key, AES-GCM will be used,
- An RSA key, RSA-OAEP with SHA-256 will be used,
- An EC key, ECIES will be used (salsa20poly1305 for X25519),



---

## 35.1.10 ckms sym keys wrap

Locally wrap a secret data or key in KMIP JSON TTLV format.

### Usage
`ckms sym keys wrap [options] <KEY_FILE_IN>
 [KEY_FILE_OUT]
`
### Arguments
` <KEY_FILE_IN>` The KMIP JSON TTLV input key file to wrap

` <KEY_FILE_OUT>` The KMIP JSON output file. When not specified, the input file is overwritten

`--wrap-password [-p] <WRAP_PASSWORD>` A password to wrap the imported key. This password will be derived into an AES-256 symmetric key. For security reasons, a fresh salt is internally generated by `cosmian` and handled, and this final AES symmetric key will be displayed only once

`--wrap-key-b64 [-k] <WRAP_KEY_B64>` A symmetric key as a base 64 string to wrap the imported key

`--wrap-key-id [-i] <WRAP_KEY_ID>` The ID of a wrapping key in the KMS that will be exported and used to wrap the key

`--wrap-key-file [-f] <WRAP_KEY_FILE>` A wrapping key in a KMIP JSON TTLV file used to wrap the key



---

## 35.1.11 ckms sym keys unwrap

Locally unwrap a secret data or key in KMIP JSON TTLV format.

### Usage
`ckms sym keys unwrap [options] <KEY_FILE_IN>
 [KEY_FILE_OUT]
`
### Arguments
` <KEY_FILE_IN>` The KMIP JSON TTLV input key file to unwrap

` <KEY_FILE_OUT>` The KMIP JSON output file. When not specified the input file is overwritten

`--unwrap-key-b64 [-k] <UNWRAP_KEY_B64>` A symmetric key as a base 64 string to unwrap the imported key

`--unwrap-key-id [-i] <UNWRAP_KEY_ID>` The id of an unwrapping key in the KMS that will be exported and used to unwrap the key

`--unwrap-key-file [-f] <UNWRAP_KEY_FILE>` An unwrapping key in a KMIP JSON TTLV file used to unwrap the key



---

## 35.1.12 ckms sym keys revoke

Revoke a symmetric key

### Usage
`ckms sym keys revoke [options] <REVOCATION_REASON>
`
### Arguments
` <REVOCATION_REASON>` The reason for the revocation as a string

`--reason-code [-r] <REASON_CODE>` The revocation reason code [default: unspecified]

`--key-id [-k] <KEY_ID>` The key unique identifier of the key to revoke. If not specified, tags should be specified

`--tag [-t] <TAG>` Tag to use to retrieve the key when no key id is specified. To specify multiple tags, use the option multiple times



---

## 35.1.13 ckms sym keys destroy

Destroy a symmetric key

### Usage
`ckms sym keys destroy [options]`
### Arguments
`--key-id [-k] <KEY_ID>` The key unique identifier. If not specified, tags should be specified

`--tag [-t] <TAG>` Tag to use to retrieve the key when no key id is specified. To specify multiple tags, use the option multiple times

`--remove <REMOVE>` If the key should be removed from the database
If not specified, the key will be destroyed
but its metadata will still be available in the database.
Please note that the KMIP specification does not support the removal of objects.

Possible values:  `"true", "false"` [default: `"false"`]



---

## 35.1.14 ckms sym keys set-rotation-policy

Set the automatic rotation policy on a key or key pair.

### Usage
`ckms sym keys set-rotation-policy [options]`
### Arguments
`--key-id [-k] <KEY_ID>` The unique identifier of the key to set the rotation policy on

`--interval [-i] <INTERVAL_SECS>` Rotation interval in seconds. The key will be automatically re-keyed at this interval. Set to 0 to disable automatic rotation while preserving other policy fields

`--offset [-o] <OFFSET_SECS>` Offset in seconds of each automatic re-key: the new key is activated this long after the rotation and stays Pre-Active until then (KMIP Rotate Offset)

`--rotation-name [-n] <ROTATE_NAME>` A keyset name for addressing key generations via name@latest, name@first, name@N syntax. Must not contain the '@' character



---

## 35.1.15 ckms sym keys get-rotation-policy

Get the automatic rotation policy for a key or key pair.

### Usage
`ckms sym keys get-rotation-policy [options]`
### Arguments
`--key-id [-k] <KEY_ID>` The unique identifier of the key to get the rotation policy from




---

## 35.2 ckms sym encrypt

Encrypt a file using a symmetric cipher

### Usage
`ckms sym encrypt [options] <FILE>
`
### Arguments
` <FILE>` The file to encrypt

`--key-id [-k] <KEY_ID>` The symmetric key unique identifier. If not specified, tags should be specified

`--data-encryption-algorithm [-d] <DATA_ENCRYPTION_ALGORITHM>` The data encryption algorithm. If not specified, `aes-gcm` is used

Possible values:  `"chacha20-poly1305", "aes-gcm", "aes-cbc", "aes-xts", "aes-gcm-siv", "aes-ctr", "aes-cfb", "aes-ofb", "aes-ccm", "camellia-cbc", "aria-cbc", "aria-gcm", "sm4-cbc"` [default: `"aes-gcm"`]

`--key-encryption-algorithm [-e] <KEY_ENCRYPTION_ALGORITHM>` The optional key encryption algorithm used to encrypt the data encryption key.

Possible values:  `"chacha20-poly1305", "aes-gcm", "aes-xts", "aes-gcm-siv", "rfc3394", "rfc5649"`

`--tag [-t] <TAG>` Tag to use to retrieve the key when no key id is specified. To specify multiple tags, use the option multiple times

`--output-file [-o] <OUTPUT_FILE>` The encrypted output file path

`--nonce [-n] <NONCE>` Optional nonce/IV (or tweak for XTS) as a hex string: 16 bytes for aes-ctr, aes-cfb and aes-ofb, 12 bytes for aes-ccm. If not provided, a random value is generated

`--authentication-data [-a] <AUTHENTICATION_DATA>` Optional additional authentication data as a hex string. This data needs to be provided back for decryption. This data is ignored with XTS, CBC, CTR, CFB and OFB



---

## 35.3 ckms sym decrypt

Decrypt a file using a symmetric key.

### Usage
`ckms sym decrypt [options] <FILE>
`
### Arguments
` <FILE>` The file to decrypt

`--key-id [-k] <KEY_ID>` The private key unique identifier If not specified, tags should be specified

`--tag [-t] <TAG>` Tag to use to retrieve the key when no key id is specified. To specify multiple tags, use the option multiple times

`--data-encryption-algorithm [-d] <DATA_ENCRYPTION_ALGORITHM>` The data encryption algorithm.
If not specified, aes-gcm is used.

Possible values:  `"chacha20-poly1305", "aes-gcm", "aes-cbc", "aes-xts", "aes-gcm-siv", "aes-ctr", "aes-cfb", "aes-ofb", "aes-ccm", "camellia-cbc", "aria-cbc", "aria-gcm", "sm4-cbc"` [default: `"aes-gcm"`]

`--key-encryption-algorithm [-e] <KEY_ENCRYPTION_ALGORITHM>` The optional key encryption algorithm used to decrypt the data encryption key.

Possible values:  `"chacha20-poly1305", "aes-gcm", "aes-xts", "aes-gcm-siv", "rfc3394", "rfc5649"`

`--output-file [-o] <OUTPUT_FILE>` The encrypted output file path

`--authentication-data [-a] <AUTHENTICATION_DATA>` Optional authentication data that was supplied during encryption as a hex string




---

## 36 ckms vault

Vault-compatible `AppRole` identity management

### Usage
`ckms vault <subcommand>`

### Subcommands

**`approle`** [[36.1]](#361-ckms-vault-approle)  Manage Vault `AppRole` authentication roles and credentials

---

## 36.1 ckms vault approle

Manage Vault `AppRole` authentication roles and credentials

### Usage
`ckms vault approle <subcommand>`

### Subcommands

**`create-role`** [[36.1.1]](#3611-ckms-vault-approle-create-role)  Create or update an `AppRole` role

**`list-roles`** [[36.1.2]](#3612-ckms-vault-approle-list-roles)  List all `AppRole` roles

**`get-role-id`** [[36.1.3]](#3613-ckms-vault-approle-get-role-id)  Retrieve the stable `role_id` for a role

**`generate-secret-id`** [[36.1.4]](#3614-ckms-vault-approle-generate-secret-id)  Generate a new secret ID for a role

**`destroy-secret-id`** [[36.1.5]](#3615-ckms-vault-approle-destroy-secret-id)  Destroy a secret ID by its accessor

**`delete-role`** [[36.1.6]](#3616-ckms-vault-approle-delete-role)  Permanently delete an `AppRole` role

---

## 36.1.1 ckms vault approle create-role

Create or update an `AppRole` role

### Usage
`ckms vault approle create-role [options] <ROLE_NAME>
`
### Arguments
`--auth-verifier-url <AUTH_VERIFIER_URL>` Base URL of the Auth Verifier (auth-verifier, reached directly)

`--admin-user <ADMIN_USER>` Admin username

`--admin-password <ADMIN_PASSWORD>` Admin password

`--auth-verifier-ca-cert <AUTH_VERIFIER_CA_CERT>` Path to a PEM CA certificate used to verify the auth-verifier's TLS certificate (e.g. a private/self-signed CA). Ignored when `--accept-invalid-certs` is set

`--accept-invalid-certs <ACCEPT_INVALID_CERTS>` Skip TLS certificate verification for the auth-verifier connection. Development/test only — never use against an untrusted network

Possible values:  `"true", "false"` [default: `"false"`]

` <ROLE_NAME>` Name of the role to create or update

`--token-ttl <TOKEN_TTL>` Token TTL in seconds (default: 3600)

`--secret-id-ttl <SECRET_ID_TTL>` Secret ID TTL in seconds (0 = no expiry; default: 0)

`--token-policies <TOKEN_POLICIES>` Comma-separated list of policies to attach to issued tokens

`--bind-secret-id <BIND_SECRET_ID>` Whether a `secret_id` is required for login (default: true)

Possible values:  `"true", "false"` [default: `"true"`]



---

## 36.1.2 ckms vault approle list-roles

List all `AppRole` roles

### Usage
`ckms vault approle list-roles [options]`
### Arguments
`--auth-verifier-url <AUTH_VERIFIER_URL>` Base URL of the Auth Verifier (auth-verifier, reached directly)

`--admin-user <ADMIN_USER>` Admin username

`--admin-password <ADMIN_PASSWORD>` Admin password

`--auth-verifier-ca-cert <AUTH_VERIFIER_CA_CERT>` Path to a PEM CA certificate used to verify the auth-verifier's TLS certificate (e.g. a private/self-signed CA). Ignored when `--accept-invalid-certs` is set

`--accept-invalid-certs <ACCEPT_INVALID_CERTS>` Skip TLS certificate verification for the auth-verifier connection. Development/test only — never use against an untrusted network

Possible values:  `"true", "false"` [default: `"false"`]



---

## 36.1.3 ckms vault approle get-role-id

Retrieve the stable `role_id` for a role

### Usage
`ckms vault approle get-role-id [options] <ROLE_NAME>
`
### Arguments
`--auth-verifier-url <AUTH_VERIFIER_URL>` Base URL of the Auth Verifier (auth-verifier, reached directly)

`--admin-user <ADMIN_USER>` Admin username

`--admin-password <ADMIN_PASSWORD>` Admin password

`--auth-verifier-ca-cert <AUTH_VERIFIER_CA_CERT>` Path to a PEM CA certificate used to verify the auth-verifier's TLS certificate (e.g. a private/self-signed CA). Ignored when `--accept-invalid-certs` is set

`--accept-invalid-certs <ACCEPT_INVALID_CERTS>` Skip TLS certificate verification for the auth-verifier connection. Development/test only — never use against an untrusted network

Possible values:  `"true", "false"` [default: `"false"`]

` <ROLE_NAME>` Name of the role



---

## 36.1.4 ckms vault approle generate-secret-id

Generate a new secret ID for a role

### Usage
`ckms vault approle generate-secret-id [options] <ROLE_NAME>
`
### Arguments
`--auth-verifier-url <AUTH_VERIFIER_URL>` Base URL of the Auth Verifier (auth-verifier, reached directly)

`--admin-user <ADMIN_USER>` Admin username

`--admin-password <ADMIN_PASSWORD>` Admin password

`--auth-verifier-ca-cert <AUTH_VERIFIER_CA_CERT>` Path to a PEM CA certificate used to verify the auth-verifier's TLS certificate (e.g. a private/self-signed CA). Ignored when `--accept-invalid-certs` is set

`--accept-invalid-certs <ACCEPT_INVALID_CERTS>` Skip TLS certificate verification for the auth-verifier connection. Development/test only — never use against an untrusted network

Possible values:  `"true", "false"` [default: `"false"`]

` <ROLE_NAME>` Name of the role

`--ttl <TTL>` TTL for this secret ID in seconds (0 = use role default)

`--num-uses <NUM_USES>` Maximum number of uses (0 = unlimited)



---

## 36.1.5 ckms vault approle destroy-secret-id

Destroy a secret ID by its accessor

### Usage
`ckms vault approle destroy-secret-id [options] <ROLE_NAME>
`
### Arguments
`--auth-verifier-url <AUTH_VERIFIER_URL>` Base URL of the Auth Verifier (auth-verifier, reached directly)

`--admin-user <ADMIN_USER>` Admin username

`--admin-password <ADMIN_PASSWORD>` Admin password

`--auth-verifier-ca-cert <AUTH_VERIFIER_CA_CERT>` Path to a PEM CA certificate used to verify the auth-verifier's TLS certificate (e.g. a private/self-signed CA). Ignored when `--accept-invalid-certs` is set

`--accept-invalid-certs <ACCEPT_INVALID_CERTS>` Skip TLS certificate verification for the auth-verifier connection. Development/test only — never use against an untrusted network

Possible values:  `"true", "false"` [default: `"false"`]

` <ROLE_NAME>` Name of the role

`--accessor <ACCESSOR>` Accessor string returned when the secret ID was generated



---

## 36.1.6 ckms vault approle delete-role

Permanently delete an `AppRole` role

### Usage
`ckms vault approle delete-role [options] <ROLE_NAME>
`
### Arguments
`--auth-verifier-url <AUTH_VERIFIER_URL>` Base URL of the Auth Verifier (auth-verifier, reached directly)

`--admin-user <ADMIN_USER>` Admin username

`--admin-password <ADMIN_PASSWORD>` Admin password

`--auth-verifier-ca-cert <AUTH_VERIFIER_CA_CERT>` Path to a PEM CA certificate used to verify the auth-verifier's TLS certificate (e.g. a private/self-signed CA). Ignored when `--accept-invalid-certs` is set

`--accept-invalid-certs <ACCEPT_INVALID_CERTS>` Skip TLS certificate verification for the auth-verifier connection. Development/test only — never use against an untrusted network

Possible values:  `"true", "false"` [default: `"false"`]

` <ROLE_NAME>` Name of the role to delete





---

## 37 ckms tsp

Time-stamp data with the KMS Timestamping Authority (RFC 3161), or verify a time-stamp

### Usage
`ckms tsp <subcommand>`

### Subcommands

**`timestamp`** [[37.1]](#371-ckms-tsp-timestamp)  Request a time-stamp for a file and save the DER `TimeStampResp`

**`verify`** [[37.2]](#372-ckms-tsp-verify)  Verify a time-stamp response against a file and the TSA CA certificate(s)

---

## 37.1 ckms tsp timestamp

Request a time-stamp for a file and save the DER `TimeStampResp`

### Usage
`ckms tsp timestamp [options]`
### Arguments
`--data-file <FILE>` The file to time-stamp; only its SHA-256 digest is sent to the server

`--out <FILE>` The file to write the DER `TimeStampResp` to (e.g. `myapp.jar.tsr`)



---

## 37.2 ckms tsp verify

Verify a time-stamp response against a file and the TSA CA certificate(s)

### Usage
`ckms tsp verify [options]`
### Arguments
`--data-file <FILE>` The file that was time-stamped

`--tsr <FILE>` The DER `TimeStampResp` to verify

`--ca-cert <FILE>` PEM file with the trusted TSA CA certificate(s). The TSA certificate chain is checked against them as of the time-stamp's `genTime`; revocation is not checked




---

## 38 ckms cms

Sign and verify CMS `SignedData`, envelope and open CMS `EnvelopedData` (RFC 5652)

### Usage
`ckms cms <subcommand>`

### Subcommands

**`sign`** [[38.1]](#381-ckms-cms-sign)  Sign a file with a KMS private key and save the DER `SignedData`

**`verify`** [[38.2]](#382-ckms-cms-verify)  Verify a `SignedData` against a trusted CA certificate of the KMS

**`envelope`** [[38.3]](#383-ckms-cms-envelope)  Encrypt a file for certificates of the KMS and save the DER `EnvelopedData`

**`open`** [[38.4]](#384-ckms-cms-open)  Open an `EnvelopedData` with a KMS RSA private key and save the content

---

## 38.1 ckms cms sign

Sign a file with a KMS private key and save the DER `SignedData`

### Usage
`ckms cms sign [options]`
### Arguments
`--key-id [-k] <KEY_ID>` The unique identifier of the signing private key; its certificate is embedded

`--in [-i] <FILE>` The file to sign

`--out [-o] <FILE>` The file to write the DER `SignedData` to (e.g. `document.pdf.p7s`)

`--detached <DETACHED>` Do not embed the content in the `SignedData`: it must then be supplied to verify

Possible values:  `"true", "false"` [default: `"false"`]

`--hash-algorithm <ALGORITHM>` The digest: `SHA-256` (default), `SHA-384` or `SHA-512`



---

## 38.2 ckms cms verify

Verify a `SignedData` against a trusted CA certificate of the KMS

### Usage
`ckms cms verify [options]`
### Arguments
`--cms <FILE>` The DER `SignedData` to verify

`--in [-i] <FILE>` The signed content; required for a detached signature

`--ca-certificate-id <CERTIFICATE_ID>` The unique identifier of the trusted CA certificate (a root, or an intermediate CA) in the KMS. The signer certificate chain is checked against it; revocation is not checked



---

## 38.3 ckms cms envelope

Encrypt a file for certificates of the KMS and save the DER `EnvelopedData`

### Usage
`ckms cms envelope [options]`
### Arguments
`--recipient-cert-id <CERTIFICATE_ID>` The unique identifier of a recipient certificate (repeat for several recipients)

`--in [-i] <FILE>` The file to encrypt

`--out [-o] <FILE>` The file to write the DER `EnvelopedData` to (e.g. `secret.p7m`)

`--content-encryption-algorithm <ALGORITHM>` The content encryption algorithm: `AES-256-CBC` (default), `AES-192-CBC` or `AES-128-CBC`



---

## 38.4 ckms cms open

Open an `EnvelopedData` with a KMS RSA private key and save the content

### Usage
`ckms cms open [options]`
### Arguments
`--key-id [-k] <KEY_ID>` The unique identifier of the recipient RSA private key

`--in [-i] <FILE>` The DER `EnvelopedData` to open

`--out [-o] <FILE>` The file to write the decrypted content to




---

## 39 ckms markdown

Regenerate the CLI documentation in Markdown format

### Usage
`ckms markdown [options] <MARKDOWN_FILE>
`
### Arguments
` <MARKDOWN_FILE>` The file to export the markdown to



---

## 40 ckms configure

Configure the KMS CLI (create ckms.toml)

### Usage
`ckms configure`



