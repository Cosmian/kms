# Running HSM AES keys in the KMS

The `hsm_transport_key` setting (`--hsm-transport-key`, `KMS_HSM_TRANSPORT_KEY`) lets the KMS run Encrypt and Decrypt itself with a sensitive AES key stored in the HSM.

By default, Encrypt and Decrypt with an HSM AES key run in the HSM. With `hsm_transport_key` (`--hsm-transport-key`, `KMS_HSM_TRANSPORT_KEY`), the KMS fetches a sensitive HSM AES key once, runs the operation itself, and keeps the key in the [unwrapped objects cache](hsm_unwrapped_cache.md), in memory only. Nothing is added to the database.

`C_WrapKey` is never called by a client: the KMS triggers it itself. It happens when an Encrypt or Decrypt (and only those two operations) targets a sensitive AES key of the HSM (`hsm::<slot>::<id>`), `hsm_transport_key` is set, the caller is authorized on the HSM key, and the unwrapped objects cache holds no copy of that key. The KMS reads its transport key, asks the HSM to wrap the AES key under the HSM copy, unwraps the result, caches it and runs the operation. The next requests on that key hit the cache and do not call the HSM again until the entry expires. Sign, MAC, Verify, the server `key_encryption_key` and keys that are not sensitive AES keys never trigger it.

![How the KMS triggers C_WrapKey to use a sensitive HSM AES key](diagrams/hsm_transport_key_overview.svg)

## Choosing the transport key

The setting is the UID of one KMS key of which the HSM holds a copy, one of:

| `hsm_transport_key` | HSM copy (`CKA_ID` or `CKA_LABEL`) | `C_WrapKey` mechanism | Required usage of the KMS key |
|---|---|---|---|
| A certificate, or a private or public key, of an RSA pair | The public key of the pair (its UID in the KMS, e.g. `tk_pk`) | RSA-OAEP SHA-256 | `UnwrapKey` on the private key |
| A certificate, or a private or public key, of a NIST EC pair | The public key of the pair | `CKM_ECDH_AES_KEY_WRAP` (PKCS#11 3.0) | `KeyAgreement` on the private key (the default `--usage sign-and-key-agreement` qualifies, as does `key-agreement`) |
| An AES key | An AES key with the UID of the KMS key | `CKM_AES_KEY_WRAP` (RFC 3394) | `UnwrapKey`, AES algorithm |

The usage is read from the private (or AES) key, even when the setting names the certificate or the public key. The newest generation must be `Active` (a `PreActive` one whose activation date has passed counts as `Active`); the previous generation that stands in may also be `Deactivated`. The HSM copy needs `CKA_WRAP`.

## Which keys and operations it applies to

The caller is authorized first: an unauthorized request is denied before any HSM call. Then the KMS calls `C_WrapKey` on an HSM AES key only when **every** condition below holds. If one of conditions 1 to 7 fails, the operation runs in the HSM as usual; if condition 8 or 9 fails, or the HSM refuses the wrap for another reason, the request fails.

| # | Condition | Where it comes from |
|---|---|---|
| 1 | The operation is Encrypt or Decrypt, by UID or by keyset address. Sign, MAC, Verify and every other operation never trigger it. | The request |
| 2 | `hsm_transport_key` is set. | The server configuration |
| 3 | The key is stored in an HSM (`hsm::<slot>::<id>`), is a symmetric key and an AES key. RSA, EC and other key types never trigger it. | The HSM key type |
| 4 | The key is sensitive: `CKA_SENSITIVE=true`. A non-sensitive key is read in clear by the HSM store and needs no transport. | The HSM key attribute |
| 5 | The key is not the server `key_encryption_key`, nor the previous key encryption key. | The server configuration |
| 6 | The key is extractable: `CKA_EXTRACTABLE=true`. The KMS reads the attribute before wrapping: with `CKA_EXTRACTABLE=false` it skips the `C_WrapKey`, the operation runs in the HSM, and the KMS remembers this for 15 minutes so that it does not check again. If the HSM does not expose the attribute, the KMS tries the wrap and the HSM decides. | The HSM key attribute |
| 7 | The unwrapped objects cache holds no copy of the key (a miss, or `disable_unwrapped_cache`). | The cache |
| 8 | The slot of the key holds the HSM copy of the transport key (see the table above), with `CKA_WRAP=true`; if the key has `CKA_WRAP_WITH_TRUSTED=true`, the copy must also have `CKA_TRUSTED=true`, which the HSM enforces and which fails the request when it is not met. Without the copy the previous generation of the transport key stands in; if the slot holds neither, the request fails. | The HSM slot |
| 9 | The transport key is usable (see [Choosing the transport key](#choosing-the-transport-key)): its newest generation is `Active`, or the previous one is `Active` or `Deactivated`. | The KMS transport key |

Conditions 4 and 6 together mean that the key must be **sensitive and extractable** (`CKA_SENSITIVE=true`, `CKA_EXTRACTABLE=true`). Only the HSM provisioning tooling can create such a key: an AES key created through KMIP with `--sensitive true` is not extractable, so it stays in the HSM.

Once the nine conditions hold, any other failure of the `C_WrapKey` (a wrong HSM copy, a refused mechanism) fails the request: it never falls back to the HSM.

Once the KMS runs the operation, the HSM's limits no longer apply: Encrypt accepts additional authenticated data, multi-part and bulk requests, and every AES mode the KMS offers under `kmip_policy`, whereas the HSM path refuses additional authenticated data and offers only its own mechanisms. Data protected that way (AES-GCM with additional authenticated data, or a mode the HSM lacks) cannot be decrypted in the HSM: it stays readable only while `hsm_transport_key` is set and the HSM copy of the transport key exists. Turning the setting off is not reversible for such data.

## Setting it up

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

An AES transport key has to leave the KMS to reach the HSM provisioning: create it non-sensitive and export it (`ckms sym keys export --key-id tk_aes --key-format raw --unwrap true tk_aes.bin`, or wrapped under a key of the HSM with `--wrap-key-id`). The public-key variants only move public material. Replacing a key under the same HSM identifier keeps the old copy in the cache until `unwrapped_cache_max_age` expires: rotate the KMS key and load the copy of the new generation under its new identifier (see [Rotation](#rotation)). The KMS counts the AES-GCM invocations of a transported key in its database, like any other AES key, and refuses to encrypt past the cap (SP 800-38D §8.3). The transport key must be an RSA key of at least 2048 bits, an EC key on NIST P-256, P-384 or P-521, or an AES-128, AES-192 or AES-256 key. A key the HSM refuses to wrap is remembered as non-extractable for 15 minutes.

The copy is loaded in the HSM (by the HSM provisioning tooling) under that identifier. The KMS then asks the HSM to wrap the AES key under the copy, opens the result with the private key (or the AES key) it holds, and caches it. A copy that is not the KMS key makes the unwrap fail: the request fails, it never falls back to the HSM. A key that the HSM refuses to wrap because it is not extractable is still used inside the HSM. The setting works with or without a `key_encryption_key`.

```bash
cosmian_kms --hsm-transport-key tk_cert ...
# or KMS_HSM_TRANSPORT_KEY=tk_cert, or in the TOML file: hsm_transport_key = "tk_cert"
```

The value is trimmed; a blank value means unset. Startup rejects a list (`,`), an HSM UID, and the `key_encryption_key` (or its `_pk`).

At startup the server refuses to start when a slot of a configured HSM instance holds no copy of the generation of `hsm_transport_key` in use: the newest generation, or the previous one while the newest is still `PreActive`. The error reads `hsm_transport_key <uid>: the HSM has no key hsm::<slot>::<copy>, …`. Every slot of every HSM instance is checked, so after a rotation load the copy of the new generation before restarting.

## Rotation

Rotations of the KMS key are followed through `ReplacementObjectLink` (set by ReKey, ReKeyKeyPair, ReCertify and auto-rotation): at each cache miss the KMS walks the chain to the newest generation and wraps under it. Neither a configuration change nor a restart is needed.

1. Rotate the KMS key: ReKey (AES), ReKeyKeyPair (key pair, even when the setting names its certificate), ReCertify, or auto-rotation.
2. Load the copy of the new generation on every slot under its new UID: the new public-key UID for a key pair, the new AES key UID for an AES key. ReCertify needs nothing: the key pair, hence the HSM copy, does not change.
3. Until a slot holds the new copy, and while the new key is still PreActive (ReKey with an offset), the previous generation stands in. It may be `Deactivated`; a `Compromised` or `Destroyed` one is refused.
4. Keep the previous generation in the KMS (do not destroy it) until every slot holds the new copy: otherwise those slots fail with `… the previous generation … cannot stand in`.
5. The setting keeps the UID it was given. The walk is limited to 64 generations: after many rotations, set it to a recent generation.

The copy of the newest generation, or of the previous one, must be on the slot of every sensitive HSM AES key used this way: a key whose slot holds neither fails with `the HSM slot holds no copy of …` instead of running in the HSM. With `disable_unwrapped_cache`, nothing is kept and every Encrypt or Decrypt costs one `C_WrapKey`. The transport key is subject to the server algorithm policy (`kmip_policy`) like any key the server uses.
