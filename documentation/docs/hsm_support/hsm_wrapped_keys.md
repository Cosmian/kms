# Wrapping KMS keys with an HSM key

An HSM key can protect the keys stored in the KMS database: the KMS wraps each key with it before writing, and unwraps it into a memory cache when needed. This page covers creating and using wrapped keys, the wrapping algorithms and the unwrapped objects cache. The authorization rules are on [HSM key authorization model](hsm_authorization.md).

![What the KMS exchanges with the HSM, by scenario](diagrams/hsm_wrapped_keys_kek-scenarios.svg)

## Creating a KMS key wrapped by an HSM key

KMS Keys can be created wrapped by an HSM key, either manually or automatically.

### Manually using the CLI

To create a KMS key wrapped by an HSM key, the `--wrapping-key-id` argument must be used to specify the unique
identifier of the HSM key.

![Creating a KMS key wrapped by an HSM key](diagrams/hsm_wrapped_keys_create-wrapped.svg)

The user creating the key must be the [HSM admin](hsm_operations.md#hsm-admin) or have been granted the `Encrypt` operation on the HSM key.

!!! note Server-level `key_encryption_key` is accessible to all users
    When the server is configured with a `key_encryption_key` (see [Automatically using the server configuration](#automatically-using-the-server-configuration)),
    that KEK is a shared server resource and can be used as a wrapping key by **any authenticated user**, not just
    the HSM admin.  This allows non-admin users to create their own KMS keys wrapped by the server KEK.

For instance, the following command creates a 256-bit AES key wrapped by the HSM RSA (public) key
`hsm::4::my_rsa_key_pk`:

```shell
> ckms sym keys create --algorithm aes --number-of-bits 256 --sensitive \
  --wrapping-key-id hsm::4::my_rsa_key_pk my_sym_key
The symmetric key was successfully generated.
      Unique identifier: my_sym_key
```

The symmetric key is now stored in the database encrypted (wrapped) by the HSM key. The encryption happened in the HSM.

### Manually using the Web UI

In the web UI, fill in the `Wrapping Key ID` field with the unique identifier of the HSM key.
![ui-wrapping](../images/key-wrapping-create-ui.png)

### Automatically using the server configuration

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
in the server's memory cache (see [The Unwrapped Objects Cache](#the-unwrapped-objects-cache)).
This enables transparent encryption/decryption operations without storing clear-text keys in the database
while minimizing HSM calls through expiring caching.

#### Choosing the wrapping algorithm

`key_encryption_key_wrapping_algorithm` selects the algorithm used to wrap keys at rest with the
`key_encryption_key`:

| Value | Algorithm |
| --- | --- |
| `aes-gcm` | AES-GCM (NIST SP 800-38D) — default for an HSM AES key encryption key |
| `aes-key-wrap` | AES-KW (NIST SP 800-38F, RFC 3394) |
| `aes-key-wrap-padding` | AES-KWP (NIST SP 800-38F, RFC 5649) — default for a software AES key encryption key |
| `rsa-oaep` | RSA-OAEP with SHA-256 — default for an HSM RSA key encryption key; required for a software one |
| `rsa-aes-key-wrap` | `CKM_RSA_AES_KEY_WRAP` (RSA-OAEP SHA-256 of an ephemeral AES-256 key, then AES-KWP) for any object size; opt-in |

The AES modes need an AES key encryption key, `rsa-oaep` and `rsa-aes-key-wrap` an RSA one. The startup check below
applies to HSM AES keys only.

![An HSM key encryption key encrypts and decrypts each key](diagrams/hsm_wrapped_keys_kek-aes.svg)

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

#### AES-GCM IVs, PKCS#11 versions and HSM FIPS mode

Who generates the AES-GCM IV (the HSM or the KMS) depends on the KMS build and the HSM capability profile.
The decision order, the build/HSM matrix, sequence diagrams for every case and troubleshooting steps are on
[AES-GCM IVs, PKCS#11 versions and HSM FIPS mode](hsm_aes_gcm_iv.md).

## Using the wrapped KMS key

The symmetric key created above can now be used to encrypt and decrypt data, and the KMS will transparently unwrap the
key using the HSM key.

![First use of a key wrapped by an HSM key, then cached](diagrams/hsm_wrapped_keys_use-wrapped.svg)

This unwrapping will happen once, and the unwrapped symmetric key will be cached in memory for later operations; no
clear-text symmetric key will be stored in the KMS database.

### Small data: encrypting server-side

For example, to encrypt a message with the key `my_sym_key` server-side, the following command can be used:

```shell
> ckms sym encrypt --key-id my_sym_key /tmp/secret.txt
The encrypted file is available at "/tmp/secret.enc"
```

To decrypt a message with the key `my_sym_key`, the following command can be used:

```shell
> ckms sym decrypt --key-id my_sym_key --output-file /tmp/secret.recovered.txt /tmp/secret.enc
The decrypted file is available at "/tmp/secret.recovered.txt"
```

#### Large data: encrypting client side with key wrapping

To encrypt a large file with the key `my_sym_key` client side, the following command can be used:

```shell
>ckms sym encrypt --key-id my_sym_key_2 --data-encryption-algorithm aes-gcm \
--key-encryption-algorithm rfc5649 /tmp/large.bin
The encrypted file is available at "/tmp/large.enc"
```

In this case, an ephemeral symmetric key (the Data Encryption Key, DEK) is generated and used to encrypt the data.
The DEK is then encrypted/wrapped with RFC4659 (a.k.a NIST AES Key Wrap) with the key `my_sym_key`,
called the Key Encryption Key, KEK.
The wrapping of the DEK by the KEK is stored at the beginning of the encrypted file.
At rest, in the KMS database, `my_sym_key` is stored encrypted/wrapped with the HSM key `hsm::4::my_rsa_key_pk`.

To decrypt a large file with the KEK `my_sym_key` client side, the following command can be used:

```shell
> ckms sym decrypt --key-id my_sym_key_2 --data-encryption-algorithm aes-gcm \
  --key-encryption-algorithm rfc5649 --output-file /tmp/large.recovered.bin /tmp/large.enc
The decrypted file is available at "/tmp/large.recovered.bin"
```

### Unwrapping a KMS-wrapped key from a file

If a KMS key was exported in wrapped KMIP JSON TTLV format (for example, via `ckms sym keys export` without `--unwrap`),
it can later be unwrapped using `ckms sym keys unwrap`.

![Unwrapping an exported key with an HSM key, server-side](diagrams/hsm_wrapped_keys_unwrap-file.svg)

When the unwrapping key is an HSM key (identified by the `hsm::` prefix), the KMS performs the unwrap
**server-side** using its crypto oracle: the wrapped file is imported to the KMS with `key_wrap_type=NotWrapped`,
the server decrypts it using the HSM key, and the result is exported back to the output file.
This is transparent to the caller and works even when the HSM key is marked `sensitive` (non-extractable).

```shell
# Export a wrapped DEK to disk
ckms sym keys export --key-id my_sym_key /tmp/my_sym_key_wrapped.json

# Unwrap it using the HSM KEK — the KMS handles the decryption server-side
ckms sym keys unwrap --unwrap-key-id hsm::4::master_kek \
  /tmp/my_sym_key_wrapped.json /tmp/my_sym_key_unwrapped.json
```

## The Unwrapped Objects Cache

The unwrapped cache is a memory cache, and it is not persistent. The unwrapped cache is used to store unwrapped objects
that are fetched from the database.

When a wrapped object is fetched from the database, it is unwrapped and stored in the unwrapped cache.
Further calls to the same object will use the unwrapped object from the cache until the cache expires.

The time in minutes after an unused object is evicted from the cache is configurable
using the `unwrapped_cache_max_age` setting. The default is 15 minutes.

When HSM keys wrap objects, a long expiration time reduces the number of calls made to the HSM to unwrap the object.
However, increasing the cache time will increase the memory the KMS server uses and expose the key in clear text
in the memory for a longer time.

## Notes for developers

The Rust calls behind a creation with a plain HSM key encryption key, and behind the first use that follows:

![Creating a KMS key wrapped by an HSM key: the Rust calls](diagrams/hsm_wrapped_keys_create-wrapped-calls.svg)
