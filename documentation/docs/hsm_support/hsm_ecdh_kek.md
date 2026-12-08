# EC key encryption key (ECDH)

`key_encryption_key_wrapping_algorithm = "ecdh-aes-key-wrap"` with an HSM EC P-384 key encryption key (KEK) keeps both the key material of each stored key and the value `T` that wraps it off the KMS-HSM channel: neither crosses it in clear. It replaces the C_Encrypt/C_Decrypt protection of [Protecting KMS keys with an HSM key](hsm_wrapping.md#choosing-the-wrapping-algorithm), where the key material, or an RSA-protected random value, travels to the HSM.

![ECDH key encryption key: where each value lives, what crosses the channel](diagrams/hsm_ecdh_kek_overview.svg)

## Why each object gets its own ECDH

One static-static ECDH between the KMS and the HSM cannot protect a KEK: the holder of either private key derives the same value alone, so a KMS that holds its static private key would derive the KEK without the HSM, and the KEK would be only a software secret. With an ephemeral KMS key the derived value changes at every start and cannot protect rows stored for years.

The KMS therefore uses a fresh ephemeral key `e` for each wrapped object: `T` is derived from `e` and the public key of the KEK, `e` is dropped, and only the HSM, which holds the KEK private key, re-derives `T` from the stored public point `e_pk`.

The key encryption key is the HSM key `kek` itself, so it is stable across KMS restarts: a restarted KMS holds no secret of its own, and each row carries the `e_pk` the HSM needs to re-derive its `T`. The KMS ephemeral keys `e` and `eph` are never needed again after their wrap or unwrap.

## Notation

The diagrams of this page write each output as the operation that produces it, with the key as a subscript:

| Notation | Operation | Where |
| --- | --- | --- |
| `KWP`<sub>`k`</sub>`(m)` | AES-KWP (RFC 5649) wrap of `m` under the AES key `k` | KMS, at wrap |
| `KW`<sub>`k`</sub>`(m)` | AES-KW (RFC 3394) wrap of `m` under the AES key `k` | HSM, `C_WrapKey` |
| `KWP`<sup>`-1`</sup>, `KW`<sup>`-1`</sup> | The matching unwrap | KMS |
| `KDF(ECDH(sk, pk))` | ECDH between a private key and a public key, then ANSI X9.63 SHA-256 | HSM `C_DeriveKey`; KMS in software |

With them, the two sides are equalities:

- At wrap, in the KMS alone: `T = KDF(ECDH(e, kek_pk))` and `wk = KWP`<sub>`T`</sub>`(object)`; the database holds `e_pk || wk`.
- At a cache miss, in the HSM: `T`<sub>`s`</sub>`= KDF(ECDH(kek, e_pk))`, `K = KDF(ECDH(kek, eph_pk))` and `r = KW`<sub>`K`</sub>`(T`<sub>`s`</sub>`)`.
- In the KMS: `K = KDF(ECDH(eph, kek_pk))`, the same `K`, then `T = KW`<sup>`-1`</sup><sub>`K`</sub>`(r)` and `object = KWP`<sup>`-1`</sup><sub>`T`</sub>`(wk)`.

The key names follow the [tagging convention](tagging.md): `kek` is the private key and `kek_pk` its public key. `e` and `e_pk` are the ephemeral pair of one wrap (`e` is dropped right after), `eph` and `eph_pk` the ephemeral pair of one cache miss. `T`<sub>`s`</sub> is the session copy of `T` inside the HSM: never read by the KMS.

## Requirements

| Requirement | Detail |
| --- | --- |
| Key encryption key | An HSM EC P-384 private key with `CKA_DERIVE` (`key_encryption_key = "hsm::<slot>::<id>"`), and its public key `<id>_pk` |
| Wrapping algorithm | `key_encryption_key_wrapping_algorithm = "ecdh-aes-key-wrap"`; the server refuses to start with a key encryption key that is not an HSM key |
| HSM mechanisms | `CKM_ECDH1_DERIVE` with `CKD_SHA256_KDF`, a derived AES key that may be extractable (`CKA_EXTRACTABLE` true), and `CKM_AES_KEY_WRAP` |

The mechanisms are the ones in [Algorithms supported by each HSM model](algorithm_support.md#key-wrapping-and-key-agreement): the scheme passes the tests on the real Crypt2Pay HSM (FIPS and non-FIPS builds) and on Kryoptic, and fails on SoftHSM2, whose `C_DeriveKey` returns `CKR_MECHANISM_PARAM_INVALID`. Other models are untested. The Crypt2Pay result was obtained with a P-256 key encryption key, before the move to P-384.

## Set it up

The setup creates the key pair, then restarts the server with the settings:

![Setting up and checking the ECDH key encryption key](diagrams/hsm_ecdh_kek_setup.svg)

1. Start the KMS **without** `key_encryption_key` and create the key pair as an HSM admin. `--usage key-agreement` sends a
   `CreateKeyPair` of KMIP algorithm `ECDH`: the HSM private key receives `CKA_DERIVE` instead of `CKA_SIGN`, which
   `C_DeriveKey` requires.

    ```shell
    ckms ec keys create --curve nist-p384 --usage key-agreement --sensitive true hsm::<slot>::kek
    ```

2. Restart the KMS with the settings. The pair created above is `kek` / `kek_pk`:

    ```toml
    key_encryption_key = "hsm::<slot>::kek"
    key_encryption_key_wrapping_algorithm = "ecdh-aes-key-wrap"
    ```

At startup the server checks the settings, then runs one wrap and one HSM unwrap on a random value, and refuses to start if
the round trip fails. A KEK that does not exist yet is not probed: the check is skipped and the first use fails.

## Migrate from another key encryption key

A server that already runs with a `key_encryption_key` (an HSM AES key with `aes-gcm`, for instance) moves to the ECDH KEK
without losing access to its keys. At the first start with the new settings, a startup pass re-wraps every object of the
previous key encryption key under the new one, bound to its row.

1. Run this version with the current configuration, so the database carries the `kek_row_bound` marker.
2. Create the EC key pair as described in [Set it up](#set-it-up).
3. Stop **every** replica: rolling upgrades are not supported, because a replica still on the old configuration cannot
   read rows re-wrapped under the new KEK.
4. Restart with the new settings. `previous_key_encryption_key` is optional when this version already ran on the
   database: the server then reads the previous KEK from `kek_row_bound`.

    ```toml
    key_encryption_key = "hsm::<slot>::kek"
    key_encryption_key_wrapping_algorithm = "ecdh-aes-key-wrap"
    previous_key_encryption_key = "hsm::<slot>::old_kek"
    ```

| Behavior | Detail |
| --- | --- |
| Readable meanwhile | Until a row is re-wrapped, any user reads it as before (it stays bound to its row); wrapping always uses the new KEK. Importing a key already wrapped by the previous KEK needs a `Decrypt` grant on it |
| One pass | The `migrate-key-encryption-key` cluster lock lets one replica run the scan; the `kek_migrated_from` marker records the previous KEK UID, so later starts skip it |
| Rows without a row binding | Refused on read as before, and left untouched by the pass when the previous KEK had completed its binding pass |
| A row that cannot be re-wrapped | Startup fails, the row keeps its old wrapping and the next start retries it. Keep the previous KEK available and fix the cause |
| The previous KEK no longer exists | Its objects cannot be read any more: remove `previous_key_encryption_key` and delete the `kek_row_bound` parameter to skip the migration |

Both KEKs must be usable by the server during the pass: the previous one to unwrap, the new one to wrap.

## Renew the key encryption key

Renewing the EC key is a migration to a new EC key. The new key must have a **new UID**: the KEK UID and public point are bound into every wrapped row, so a new key under the same UID makes every stored object unreadable.

1. Create the new pair as described in [Set it up](#set-it-up): `ckms ec keys create --curve nist-p384 --usage key-agreement --sensitive true hsm::<slot>::kek_2`.
2. Stop **every** replica.
3. Restart with `key_encryption_key = "hsm::<slot>::kek_2"`, keeping `key_encryption_key_wrapping_algorithm = "ecdh-aes-key-wrap"`. `previous_key_encryption_key = "hsm::<slot>::kek"` is optional once this version has run on the database.
4. After a start that logs `re-wrapped N stored objects from the previous key encryption key hsm::<slot>::kek (0 failed)`, the old pair (`kek`, `kek_pk`) is no longer used. Remove `previous_key_encryption_key` and destroy the old HSM keys.

Both pairs must stay in the HSM, with `CKA_DERIVE`, until that start succeeds. A failed row keeps the old wrapping and the next start retries it, as in the table above.

## What happens at a cache miss

The values at wrap and at a cache miss:

![ECDH key encryption key: the values at wrap and at a cache miss](diagrams/hsm_ecdh_kek_values.svg)

The sequence of one unwrap, when the unwrapped key is not in the memory cache:

![ECDH key encryption key: neither the key nor T crosses the channel in clear](diagrams/hsm_ecdh_kek_unwrap.svg)

The KDF is ANSI X9.63 with SHA-256 (`CKD_SHA256_KDF`). Each `SharedInfo` is the SHA-256 of a label, the KEK UID, the point of `kek_pk` and the ephemeral point, a fixed 32 bytes because some HSMs cap the length of `SharedInfo`:

- `SharedInfo`<sub>`w`</sub>`= SHA-256("cosmian-kms ecdh-kek wrap v1" || kek uid || kek_pk || e_pk)`
- `SharedInfo`<sub>`t`</sub>`= SHA-256("cosmian-kms ecdh-kek transport v1" || kek uid || kek_pk || eph_pk)`

Only a cache miss calls the HSM; operations on a cached key are local. Keep the [unwrapped objects cache](hsm_unwrapped_cache.md) enabled: without it every request costs one HSM call.

## Failures

| Situation | Behavior |
| --- | --- |
| `ecdh-aes-key-wrap` with a key encryption key that is not an HSM key | The server refuses to start: `requires an HSM EC P-384 key_encryption_key` |
| The key is not P-384, has no `CKA_DERIVE`, or the HSM lacks a mechanism | The startup round trip fails and the server refuses to start; the message lists what the key and the HSM must provide |
| A row wrapped by another KEK | The unwrap fails; the KMS never falls back to sending the key material to the HSM |
| JOSE decrypt (`RSA-OAEP`, `RSA-OAEP-256`) with an HSM RSA private key | The HSM recovers the JWE CEK with an RSA-OAEP `C_UnwrapKey` and returns it only AES-KW wrapped under an ECDH-derived key. The private key needs `CKA_UNWRAP` and must be on the slot and HSM instance of `key_encryption_key`; otherwise the request fails with `422 decryption_failed`, without a `C_Decrypt` fallback |

## Security properties

| What an observer of the KMS-HSM channel sees | Can it recover the key? |
| --- | --- |
| `e_pk`, `eph_pk` and the public key `kek_pk` | No: they are public points |
| `r`, that is `T` wrapped under `K` | No: `K` needs the ephemeral private key `eph` (KMS memory) or `kek` (HSM) |
| A past capture of the channel, with the database | No, for the same reasons |

The protection is against someone who listens to the channel. It does not protect against someone who can modify the channel
and replaces the ephemeral public point by their own: they would receive `T` wrapped under a key they know. The TLS channel to
the HSM remains the protection against that attacker.

## Stored format

The stored key value is `e_pk || wk`: the 97-byte uncompressed point, then the object wrapped with AES-KWP. The wrapping parameters of the stored row are the KEK UID with KMIP algorithm `ECDH` and hash `SHA256`. The previous release cannot read these rows. Rows wrapped by a previous key encryption key keep that KEK and are unwrapped with it.

## Notes for developers

The Rust calls of a creation and of the first use that follows, with the HSM calls they trigger:

![Creating a KMS key with an ECDH key encryption key: the Rust calls](diagrams/hsm_ecdh_kek_create-calls.svg)

The PKCS#11 calls of the HSM re-derivation at a cache miss (`crate/hsm/base_hsm/src/session/ecdh_rewrap.rs`):

![PKCS#11 calls of the ECDH re-wrap](diagrams/hsm_ecdh_kek_pkcs11-calls.svg)
