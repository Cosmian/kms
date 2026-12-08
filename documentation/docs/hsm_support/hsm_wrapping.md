# Protecting KMS keys with an HSM key

An HSM key can protect the keys stored in the KMS database: the KMS wraps each key with it before writing, and unwraps it into a memory cache when needed. No clear-text key material is persisted. This page is the entry point: it compares the ways to do it, then describes what they share (the server key encryption key, the wrapping algorithms and the unwrapped objects cache). The authorization rules are on [Who can manage and use HSM keys](hsm_authorization.md).

![What the KMS exchanges with the HSM, by scenario](diagrams/hsm_wrapping_kek-scenarios.svg)

## Choosing how to wrap

| Need | Setting | What reaches the HSM (inside TLS) | Page |
| --- | --- | --- | --- |
| Wrap selected keys | `--wrapping-key-id hsm::<slot>::<id>` on each key | The key material, to be encrypted (`C_Encrypt`) and decrypted at each cache miss | [Creating and using wrapped keys](hsm_wrapped_keys.md) |
| Wrap every key of the server | `key_encryption_key` | As above | [The server key encryption key](#the-server-key-encryption-key) |
| Wrap every key of the server, key material never sent to the HSM | `key_encryption_key` (HSM RSA key) with `key_encryption_key_wrapping_algorithm = "rsa-aes-key-wrap"` | Only a random 32-byte value `T`, unwrapped inside the TLS channel | [RSA key encryption key](hsm_rsa_kek.md) |
| Wrap every key of the server, nothing secret in the PKCS#11 session, even inside TLS | `key_encryption_key` (HSM EC P-384 key) with `key_encryption_key_wrapping_algorithm = "ecdh-aes-key-wrap"` | Only `e_pk` and `eph_pk`; `T` returns AES-KW wrapped under an ECDH key | [EC key encryption key (ECDH)](hsm_ecdh_kek.md) |

Each step down the table sends less to the HSM and needs more of it: the last row needs ECDH key derivation and AES key wrap
([Algorithms supported by each HSM model](algorithm_support.md#key-wrapping-and-key-agreement)).

In every scenario the exchange with the HSM already runs inside the TLS channel that the vendor PKCS#11 library opens to the HSM (for example `ssl="on"` for [Trustway Crypt2pay](crypt2pay.md), `SSL=1` for [Trustway Proteccio](proteccio.md), NTLS for [Thales Luna](luna.md)): a key sent to the HSM is never exposed on the network. Enable TLS in that library configuration; a local token (SoftHSMv2, Kryoptic) has no network link. The rows above differ in what the PKCS#11 library and the HSM see once the TLS channel is opened, which is what the third column shows: the `rsa-aes-key-wrap` and `ecdh-aes-key-wrap` schemes keep the key material out of the HSM client library and the HSM session too.

## The server key encryption key

The KMS server can automatically wrap all KMS keys with a specific HSM key.
This is done by setting the `key_encryption_key` property in the TOML server configuration file
or using the corresponding command line switch.

When `key_encryption_key` is configured, all newly created and imported keys will be automatically wrapped
by the specified Key Encryption Key (KEK), typically an HSM key. Keys are stored wrapped in the KMS database,
ensuring no clear-text key material is persisted.

The server provides **selective automatic unwrapping** through the `default_unwrap_type` configuration parameter.
This controls which KMIP object types are automatically unwrapped when retrieved via Get or Export operations:

- Valid values: `["PrivateKey", "PublicKey", "SymmetricKey", "SecretData"]`
- Default: `[]` (no automatic unwrapping)
- When a `key_encryption_key` is set, it's common to configure `default_unwrap_type = ["SymmetricKey", "SecretData"]`

**Example configuration:**

```toml
# Force all keys to be wrapped by an HSM key
key_encryption_key = "hsm::4::master_kek"

# Automatically unwrap symmetric keys and secret data when retrieved
default_unwrap_type = ["SymmetricKey", "SecretData"]
```

When an object matching the configured types is retrieved, it is automatically unwrapped and cached
in the server's memory cache (see [The unwrapped objects cache](hsm_unwrapped_cache.md)).
This enables transparent encryption/decryption operations without storing clear-text keys in the database
while minimizing HSM calls through expiring caching.

## Choosing the wrapping algorithm

`key_encryption_key_wrapping_algorithm` selects the algorithm used to wrap keys at rest with the
`key_encryption_key`:

| Value | Algorithm |
| --- | --- |
| `aes-gcm` | AES-GCM (NIST SP 800-38D) — default for an HSM AES key encryption key |
| `aes-key-wrap` | AES-KW (NIST SP 800-38F, RFC 3394) |
| `aes-key-wrap-padding` | AES-KWP (NIST SP 800-38F, RFC 5649) — default for a software AES key encryption key |
| `rsa-oaep` | RSA-OAEP with SHA-256 — default for an HSM RSA key encryption key; required for a software one |
| `rsa-aes-key-wrap` | `CKM_RSA_AES_KEY_WRAP` (RSA-OAEP SHA-256 of an ephemeral AES-256 key, then AES-KWP) for any object size; opt-in |
| `ecdh-aes-key-wrap` | ECDH (P-384) + X9.63 SHA-256 KDF per object, then AES-KWP; HSM EC key only; opt-in |

The AES modes need an AES key encryption key, `rsa-oaep` and `rsa-aes-key-wrap` an RSA one, and `ecdh-aes-key-wrap` an HSM EC P-384 one. The startup check below
applies to HSM AES keys only; `ecdh-aes-key-wrap` has its own [startup round trip](hsm_ecdh_kek.md#set-it-up).

![An HSM key encryption key encrypts and decrypts each key](diagrams/hsm_wrapping_kek-aes.svg)

For AES-GCM with an HSM key, this KMS's FIPS build requires the HSM to generate the IV so IV generation remains inside the HSM's cryptographic boundary, consistent with FIPS 140-3 Implementation Guidance C.H. If the PKCS#11 v3.0 message API fails, the KMS retries with classic PKCS#11 AES-GCM; decryption does the same when the library refuses message-decrypt init as unsupported. Profiles without `supports_message` (for example Crypt2Pay, Luna, GCP Cloud HSM and SoftHSM2) never try the message API and depend only on the classic path; startup fails if that path needs an HSM-generated IV and the HSM returns none: always in the FIPS build, and in a non-FIPS build for profiles without `supports_caller_iv` (see [the matrix](hsm_aes_gcm_iv.md)). AES-KW and AES-KWP use no IV and are the usual FIPS key-wrap mechanisms:

```toml
key_encryption_key = "hsm::4::master_kek"
key_encryption_key_wrapping_algorithm = "aes-key-wrap-padding"
```

At startup the server checks that an AES HSM key encryption key can wrap with the selected
algorithm. AES-KW/KWP go through `C_WrapKey` on HSMs that do not offer them as single-part
encryption; this needs `CKA_WRAP`/`CKA_UNWRAP` on the key encryption key. HSM AES keys created by
this KMS version are created with both attributes enabled, so any of them can serve as a key
wrapping key. Keys created by earlier KMS versions lack them: on a slot that offers AES key wrap,
the server sets both attributes once and clears them again if wrapping still fails, then stops with an
error. Keys already wrapped with another algorithm are still unwrapped.

### AES-GCM IVs

Who generates the AES-GCM IV (the HSM or the KMS) depends on the KMS build and the HSM capability profile.
The decision order, the build/HSM matrix, sequence diagrams for every case and troubleshooting steps are on
[AES-GCM IVs with HSM keys](hsm_aes_gcm_iv.md).

### Migrating to `rsa-aes-key-wrap`

Objects wrapped with plain RSA-OAEP by the same key encryption key before `rsa-aes-key-wrap` was enabled are re-wrapped once, at the first start with the setting: each costs one last `C_Decrypt`, then is stored as `c || wk`. Startup fails if a row cannot be re-wrapped; the row keeps its old wrapping and the next start retries it. The previous release cannot read the re-wrapped rows of an HSM key encryption key: see [database tables](../configuration/database/tables.md) before downgrading.

## The unwrapped objects cache

Unwrapped objects, and the sensitive HSM AES keys fetched through `hsm_transport_key`, are kept in a memory cache: see [The unwrapped objects cache](hsm_unwrapped_cache.md) for its settings and its security trade-off. To run sensitive HSM AES keys in the KMS instead of the HSM, see [Running HSM AES keys in the KMS](hsm_transport_key.md).

## Pages in this section

- [Creating and using wrapped keys](hsm_wrapped_keys.md): create, use and unwrap a key wrapped by an HSM key, with the CLI and the Web UI.
- [RSA key encryption key](hsm_rsa_kek.md): `rsa-oaep` and `rsa-aes-key-wrap` with an HSM RSA key, and the migration between them.
- [EC key encryption key (ECDH)](hsm_ecdh_kek.md): keep both the key material and its wrapping value out of the PKCS#11 session, on top of the TLS channel, with an HSM EC key encryption key.
- [AES-GCM IVs with HSM keys](hsm_aes_gcm_iv.md): who generates the IV.
- [The unwrapped objects cache](hsm_unwrapped_cache.md): what is kept in memory, its settings and its security trade-off.
