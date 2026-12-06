# KEK transport key

`key_encryption_key_transport_key` keeps the value that protects each stored key off the KMS-HSM channel. It applies to an
HSM RSA key encryption key (KEK) used with `key_encryption_key_wrapping_algorithm = "rsa-aes-key-wrap"`. The KEK itself is
described on [Wrapping KMS keys with an HSM key](hsm_wrapped_keys.md).

![Transport key: where each value lives and what crosses the KMS-HSM channel](diagrams/hsm_kek_transport_key_overview.svg)

## Why a transport key

With `rsa-aes-key-wrap`, the KMS wraps every object under a random 32-byte AES value `T` (AES-KWP) and stores `T`
encrypted by the HSM RSA KEK (RSA-OAEP): the database holds `c || wk`, where `c` is `T` encrypted and `wk` is the object
wrapped under `T`. The key material of the object never reaches the HSM.

`T` itself still crosses the KMS-HSM channel in clear, inside the PKCS#11 TLS channel: sent to the HSM for encryption at wrap,
returned by the HSM at each unwrap. The transport key removes both transits:

- **At wrap**, the KMS encrypts `T` itself with the KEK public key (`<kek>_pk`). It reads that public key from the HSM and sends
  nothing secret.
- **At a cache miss**, the HSM recreates `T` from `c` in a session object, derives a key `K` by ECDH between the transport key
  and an ephemeral key of the KMS, and returns `T` wrapped under `K`. Only the KMS, which holds the ephemeral private key,
  derives `K` again.

## Requirements

| Requirement | Detail |
| --- | --- |
| Key encryption key | An HSM RSA key (`key_encryption_key = "hsm::<slot>::<id>"`), with its public key `<id>_pk` |
| Wrapping algorithm | `key_encryption_key_wrapping_algorithm = "rsa-aes-key-wrap"`; the server refuses to start otherwise |
| Transport key | An HSM EC P-256 private key with `CKA_DERIVE`, public key `<id>_pk`, on **the same HSM slot** as the KEK |
| HSM mechanisms | `CKM_ECDH1_DERIVE` with `CKD_SHA256_KDF`, `CKM_AES_KEY_WRAP`, and RSA-OAEP `C_UnwrapKey` |

The mechanisms are the ones in [Algorithm support by model](algorithm_support.md#key-wrapping-and-key-agreement): an HSM
that rejects RSA-OAEP key wrap (SoftHSM2, GCP Cloud HSM, SmartCard HSM) cannot use a transport key. The Crypt2Pay simulator passes
the transport tests, in FIPS and non-FIPS builds.

## Set it up

The setup creates the two key pairs, then restarts the server with the settings:

![Setting up and checking the transport key](diagrams/hsm_kek_transport_key_setup.svg)

1. Start the KMS **without** `key_encryption_key` and create the key pairs as an HSM admin. `--usage key-agreement` sends a
   `CreateKeyPair` of KMIP algorithm `ECDH`: the HSM private key receives `CKA_DERIVE` instead of `CKA_SIGN`, which
   `C_DeriveKey` requires.

    ```shell
    ckms rsa keys create --size_in_bits 3072 --sensitive true hsm::<slot>::kek
    ckms ec keys create --curve nist-p256 --usage key-agreement --sensitive true hsm::<slot>::transport
    ```

2. Restart the KMS with the settings. The pairs created above are `kek` / `kek_pk` and `transport` / `transport_pk`, on the
   same slot:

    ```toml
    key_encryption_key = "hsm::<slot>::kek"
    key_encryption_key_wrapping_algorithm = "rsa-aes-key-wrap"
    key_encryption_key_transport_key = "hsm::<slot>::transport"
    ```

   The command-line flag is `--key-encryption-key-transport-key` and the environment variable
   `KMS_KEY_ENCRYPTION_KEY_TRANSPORT_KEY`; see [Server command line](../configuration/server_cli.md).

At startup the server checks the settings, then runs one full transport round trip through the HSM on a random value, and
refuses to start if it fails. A KEK that does not exist yet is not probed: the check is skipped and the first use fails.

## What happens at a cache miss

The values at wrap and at a cache miss:

![Transport key: the values at wrap and at a cache miss](diagrams/hsm_kek_transport_key_values.svg)

The sequence of one unwrap, when the unwrapped key is not in the memory cache:

![Transport key: the AES key never crosses the KMS-HSM channel in clear](diagrams/hsm_kek_transport_key_unwrap.svg)

The KDF is ANSI X9.63 with SHA-256 (`CKD_SHA256_KDF`). Its `SharedInfo` is the SHA-256 of the KEK UID and both public points,
a fixed 32 bytes because some HSMs cap the length of `SharedInfo`. Only a cache miss calls the HSM; operations on a cached key
are local. Keep the [unwrapped objects cache](hsm_wrapped_keys.md#the-unwrapped-objects-cache) enabled: without it every
request costs one HSM call.

## Failures

| Situation | Behavior |
| --- | --- |
| `rsa-aes-key-wrap` not configured | The server refuses to start: `key_encryption_key_transport_key requires key_encryption_key_wrapping_algorithm = "rsa-aes-key-wrap"` |
| Transport key and KEK on different slots, or not HSM keys | The server refuses to start: both must be keys of the same HSM slot |
| Transport key without `CKA_DERIVE`, wrong curve, missing mechanism | The startup round trip fails and the server refuses to start; the message lists what the transport key and the HSM must provide |
| The KEK is not an RSA key at wrap | The wrap fails; the KMS never falls back to sending the key material to the HSM |

## Security properties

| What an observer of the KMS-HSM channel sees | Can it recover the key? |
| --- | --- |
| `c`, the public keys and the ephemeral public point | No: `c` only opens with the KEK private key, which never leaves the HSM |
| `T` wrapped under `K` | No: `K` needs the ephemeral private key (KMS memory) or the transport private key (HSM) |
| A past capture of the channel, with the database | No, for the same reasons |

The protection is against someone who listens to the channel. It does not protect against someone who can modify the channel
and replaces the ephemeral public point by their own: they would receive `T` wrapped under a key they know. The TLS channel to
the HSM remains the protection against that attacker.

## Stored format and removal

The stored format `c || wk` does not change: objects wrapped with `rsa-aes-key-wrap` are unwrapped through the transport key
once it is set, and the setting can be removed again. Objects wrapped with plain RSA-OAEP before `rsa-aes-key-wrap` was enabled
are still unwrapped by `C_Decrypt`, which returns their key material in clear over the channel. A `ReKey` does not change them (the
old version keeps its wrapping): export them unwrapped and import them again to wrap the same key material with
`CKM_RSA_AES_KEY_WRAP`.

## Notes for developers

The Rust calls of a creation and of the first use that follows, with the HSM calls they trigger:

![Creating a KMS key that never transits in clear between HSM and KMS: the Rust calls](diagrams/hsm_kek_transport_key_create-calls.svg)

The PKCS#11 calls of the HSM re-wrap at a cache miss (`crate/hsm/base_hsm/src/session/ecdh_rewrap.rs`):

![PKCS#11 calls of the transport re-wrap](diagrams/hsm_kek_transport_key_pkcs11-calls.svg)
