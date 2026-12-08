# Protecting KMS keys with an HSM key

An HSM key can protect the keys stored in the KMS database: the KMS wraps each key with it before writing, and unwraps it into a memory cache when needed. No clear-text key material is persisted. This page is the entry point: it compares the ways to do it, then describes what they share (the server key encryption key, the wrapping algorithms and the unwrapped objects cache). The authorization rules are on [HSM key authorization model](hsm_authorization.md).

![What the KMS exchanges with the HSM, by scenario](diagrams/hsm_wrapping_kek-scenarios.svg)

## Choosing how to wrap

| Need | Setting | What reaches the HSM (inside TLS) | Page |
| --- | --- | --- | --- |
| Wrap selected keys | `--wrapping-key-id hsm::<slot>::<id>` on each key | The key material, to be encrypted (`C_Encrypt`) and decrypted at each cache miss | [Symmetric KEK](hsm_wrapped_keys.md) |
| Wrap every key of the server | `key_encryption_key` | As above | [The server key encryption key](#the-server-key-encryption-key) |
| Wrap every key of the server, key material never sent to the HSM | `key_encryption_key` (HSM RSA key) with `key_encryption_key_wrapping_algorithm = "rsa-aes-key-wrap"` | Only a random 32-byte value `T`, unwrapped inside the TLS channel | [RSA KEK](hsm_rsa_kek.md) |
| Wrap every key of the server, nothing secret in the PKCS#11 session, even inside TLS | `key_encryption_key` (HSM EC P-384 key) with `key_encryption_key_wrapping_algorithm = "ecdh-aes-key-wrap"` | Only `e_pk` and `eph_pk`; `T` returns AES-KW wrapped under an ECDH key | [ECDH KEK](hsm_ecdh_kek.md) |

Each step down the table sends less to the HSM and needs more of it: the last row needs ECDH key derivation and AES key wrap
([Algorithm support by model](algorithm_support.md#key-wrapping-and-key-agreement)).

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

### AES-GCM IVs, PKCS#11 versions and HSM FIPS mode

Who generates the AES-GCM IV (the HSM or the KMS) depends on the KMS build and the HSM capability profile.
The decision order, the build/HSM matrix, sequence diagrams for every case and troubleshooting steps are on
[AES-GCM IVs, PKCS#11 versions and HSM FIPS mode](hsm_aes_gcm_iv.md).

### Migrating to `rsa-aes-key-wrap`

Objects wrapped with plain RSA-OAEP by the same key encryption key before `rsa-aes-key-wrap` was enabled are re-wrapped once, at the first start with the setting: each costs one last `C_Decrypt`, then is stored as `c || wk`. Startup fails if a row cannot be re-wrapped; the row keeps its old wrapping and the next start retries it. The previous release cannot read the re-wrapped rows of an HSM key encryption key: see [database tables](../configuration/database/tables.md) before downgrading.

## The Unwrapped Objects Cache

Unwrapped objects, and the sensitive HSM AES keys fetched through `hsm_transport_key`, are kept in a memory cache: see [The unwrapped objects cache](hsm_unwrapped_cache.md) for its settings and its security trade-off.

## Using HSM AES keys in the KMS: `hsm_transport_key`

By default, Encrypt and Decrypt with an HSM AES key run in the HSM. With `hsm_transport_key` (`--hsm-transport-key`, `KMS_HSM_TRANSPORT_KEY`), the KMS fetches a sensitive HSM AES key once, runs the operation itself, and keeps the key in the [unwrapped objects cache](hsm_unwrapped_cache.md), in memory only. Nothing is added to the database.

`C_WrapKey` is never called by a client: the KMS triggers it itself. It happens when an Encrypt or Decrypt (and only those two operations) targets a sensitive AES key of the HSM (`hsm::<slot>::<id>`), `hsm_transport_key` is set, the caller is authorized on the HSM key, and the unwrapped objects cache holds no copy of that key. The KMS reads its transport key, asks the HSM to wrap the AES key under the HSM copy, unwraps the result, caches it and runs the operation. The next requests on that key hit the cache and do not call the HSM again until the entry expires. Sign, MAC, Verify, the server `key_encryption_key` and keys that are not sensitive AES keys never trigger it.

![How the KMS triggers C_WrapKey to use a sensitive HSM AES key](diagrams/hsm_wrapping_transport-key.svg)

The setting is the UID of one KMS key of which the HSM holds a copy, one of:

| `hsm_transport_key` | HSM copy (`CKA_ID` or `CKA_LABEL`) | `C_WrapKey` mechanism | Required usage of the KMS key |
|---|---|---|---|
| A certificate, or a private or public key, of an RSA pair | The public key of the pair (its UID in the KMS, e.g. `tk_pk`) | RSA-OAEP SHA-256 | `UnwrapKey` on the private key |
| A certificate, or a private or public key, of a NIST EC pair | The public key of the pair | `CKM_ECDH_AES_KEY_WRAP` (PKCS#11 3.0) | `KeyAgreement` on the private key (the default `--usage sign-and-key-agreement` qualifies, as does `key-agreement`) |
| An AES key | An AES key with the UID of the KMS key | `CKM_AES_KEY_WRAP` (RFC 3394) | `UnwrapKey`, AES algorithm |

The usage is read from the private (or AES) key, even when the setting names the certificate or the public key. The newest generation must be `Active` (a `PreActive` one whose activation date has passed counts as `Active`); the previous generation that stands in may also be `Deactivated`. The HSM copy needs `CKA_WRAP`.

Only sensitive (`CKA_SENSITIVE=true`) AES keys stored in the HSM are concerned, and only for Encrypt and Decrypt at a miss of the unwrapped objects cache. The server `key_encryption_key` and non-sensitive HSM keys (which the HSM store already exports in clear) never use the transport key.

```bash
cosmian_kms --hsm-transport-key tk_cert ...
# or KMS_HSM_TRANSPORT_KEY=tk_cert, or in the TOML file: hsm_transport_key = "tk_cert"
```

The value is trimmed; a blank value means unset. Startup rejects a list (`,`), an HSM UID, and the `key_encryption_key` (or its `_pk`).

### Rotation

Rotations of the KMS key are followed through `ReplacementObjectLink` (set by ReKey, ReKeyKeyPair, ReCertify and auto-rotation): at each cache miss the KMS walks the chain to the newest generation and wraps under it. Neither a configuration change nor a restart is needed.

1. Rotate the KMS key: ReKey (AES), ReKeyKeyPair (key pair, even when the setting names its certificate), ReCertify, or auto-rotation.
2. Load the copy of the new generation on every slot under its new UID: the new public-key UID for a key pair, the new AES key UID for an AES key. ReCertify needs nothing: the key pair, hence the HSM copy, does not change.
3. Until a slot holds the new copy, and while the new key is still PreActive (ReKey with an offset), the previous generation stands in. It may be `Deactivated`; a `Compromised` or `Destroyed` one is refused.
4. Keep the previous generation in the KMS (do not destroy it) until every slot holds the new copy: otherwise those slots fail with `… the previous generation … cannot stand in`.
5. The setting keeps the UID it was given. The walk is limited to 64 generations: after many rotations, set it to a recent generation.

The copy is loaded in the HSM (by the HSM provisioning tooling) under that identifier. The KMS then asks the HSM to wrap the AES key under the copy, opens the result with the private key (or the AES key) it holds, and caches it. A copy that is not the KMS key makes the unwrap fail: the request fails, it never falls back to the HSM. A key that the HSM refuses to wrap because it is not extractable is still used inside the HSM. The setting works with or without a `key_encryption_key`.

The copy of the newest generation, or of the previous one, must be on the slot of every sensitive HSM AES key used this way: a key whose slot holds neither fails with `the HSM slot holds no copy of …` instead of running in the HSM. With `disable_unwrapped_cache`, nothing is kept and every Encrypt or Decrypt costs one `C_WrapKey`. The transport key is subject to the server algorithm policy (`kmip_policy`) like any key the server uses.

At startup the server refuses to start when a slot of a configured HSM instance holds no copy of the generation of `hsm_transport_key` in use: the newest generation, or the previous one while the newest is still `PreActive`. The error reads `hsm_transport_key <uid>: the HSM has no key hsm::<slot>::<copy>, …`. Every slot of every HSM instance is checked, so after a rotation load the copy of the new generation before restarting.

The HSM key must be sensitive and extractable (`CKA_SENSITIVE=true`, `CKA_EXTRACTABLE=true`), which only the HSM provisioning tooling can create: an AES key created through KMIP with `--sensitive true` is not extractable, so it stays in the HSM.

Once the KMS runs the operation, the HSM's limits no longer apply: Encrypt accepts additional authenticated data, multi-part and bulk requests, and every AES mode the KMS offers under `kmip_policy`, whereas the HSM path refuses additional authenticated data and offers only its own mechanisms. Data protected that way (AES-GCM with additional authenticated data, or a mode the HSM lacks) cannot be decrypted in the HSM: it stays readable only while `hsm_transport_key` is set and the HSM copy of the transport key exists. Turning the setting off is not reversible for such data.

An AES transport key has to leave the KMS to reach the HSM provisioning: create it non-sensitive and export it (`ckms sym keys export --key-id tk_aes --key-format raw --unwrap true tk_aes.bin`, or wrapped under a key of the HSM with `--wrap-key-id`). The public-key variants only move public material. Replacing a key under the same HSM identifier keeps the old copy in the cache until `unwrapped_cache_max_age` expires: rotate the KMS key and load the copy of the new generation under its new identifier (see [Rotation](#rotation)). The AES-GCM invocation count of a transported key is not tracked by the KMS, and a key the HSM refuses to wrap is remembered as non-extractable for 15 minutes.

Bootstrap order: the server refuses to start with `hsm_transport_key` set until every slot holds the copy, so create the key on a KMS started without the setting, load its copy on every slot, then restart with the setting. For an AES key, `UnwrapKey` is the only usage the table requires; `re-key` rotates it:

```shell
ckms sym keys create --algorithm aes --number-of-bits 256 tk_aes
ckms attributes set --id tk_aes --key-usage unwrap-key
ckms sym keys re-key --key-id tk_aes
```

For an RSA pair, export the public key (`tk_pk`) for the HSM provisioning:

```shell
ckms rsa keys create tk
ckms rsa keys export --key-id tk_pk --key-format pkcs8-pem tk_pk.pem
```

For a NIST EC pair, create it with a key-agreement usage:

```shell
ckms ec keys create --curve nist-p384 --usage key-agreement tk
```

## Pages in this section

- [Symmetric KEK](hsm_wrapped_keys.md): create, use and unwrap a key wrapped by an HSM key, with the CLI and the Web UI.
- [RSA KEK](hsm_rsa_kek.md): `rsa-oaep` and `rsa-aes-key-wrap` with an HSM RSA key, and the migration between them.
- [ECDH KEK](hsm_ecdh_kek.md): keep both the key material and its wrapping value out of the PKCS#11 session, on top of the TLS channel, with an HSM EC key encryption key.
- [AES-GCM IVs and HSM FIPS mode](hsm_aes_gcm_iv.md): who generates the IV.
