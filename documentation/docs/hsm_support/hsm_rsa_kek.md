# RSA key encryption key

An HSM RSA key can be the server key encryption key (KEK): every key the KMS stores is wrapped by it before it is written to the database. Two wrapping algorithms apply to an RSA KEK, `rsa-oaep` (the default) and `rsa-aes-key-wrap` (opt-in). This page explains what each sends to the HSM, how to configure them and how to move from one to the other. The settings shared by every KEK (the server key encryption key, the cache) are on [Protecting KMS keys with an HSM key](hsm_wrapping.md).

![RSA KEK with rsa-aes-key-wrap: the HSM only sees an AES key](diagrams/hsm_rsa_kek_overview.svg)

## Choosing between `rsa-oaep` and `rsa-aes-key-wrap`

| | `rsa-oaep` (default) | `rsa-aes-key-wrap` (opt-in) |
| --- | --- | --- |
| Mechanism | RSA-OAEP with SHA-256 | `CKM_RSA_AES_KEY_WRAP`: RSA-OAEP SHA-256 of an ephemeral AES-256 key, then AES-KWP of the object under it |
| Object that fits one RSA-OAEP block (an AES-256 key with its row binding, for instance) | Encrypted by the HSM (`C_Encrypt`), and returned in clear by `C_Decrypt` at each cache miss | Never sent to the HSM: the HSM only receives a random 32-byte AES key |
| Larger object (long UID, RSA private key) | Wrapped with `CKM_RSA_AES_KEY_WRAP` | Same |
| Stored value | One RSA block | `c ‖ wk`: the RSA block `c` holding the 32-byte transport value `T`, then the AES-KWP wrapped object `wk` |
| Previous release | Reads it | Cannot read it from an HSM KEK |

Neither algorithm protects the value `T`: it is returned in clear by the HSM at a cache miss, inside the PKCS#11 channel. To keep every secret off the KMS-HSM channel, use an [EC key encryption key (ECDH)](hsm_ecdh_kek.md).

## Set it up

| Item | Value |
| --- | --- |
| KEK | An HSM RSA key, `key_encryption_key = "hsm::<slot>::<id>"` |
| Wrapping algorithm | `key_encryption_key_wrapping_algorithm = "rsa-oaep"` or `"rsa-aes-key-wrap"` |
| HSM mechanisms | RSA-OAEP; for `rsa-aes-key-wrap` also the RSA key wrap mechanism (see [Algorithms supported by each HSM model](algorithm_support.md#key-wrapping-and-key-agreement)) |

```toml
key_encryption_key = "hsm::4::master_rsa_kek"
key_encryption_key_wrapping_algorithm = "rsa-aes-key-wrap"
```

The same setting is available as `--key-encryption-key-wrapping-algorithm rsa-aes-key-wrap` on the command line and as the `KMS_KEY_ENCRYPTION_KEY_WRAPPING_ALGORITHM` variable.

`rsa-oaep` and `rsa-aes-key-wrap` need an RSA KEK. A software (KMS database) RSA KEK always wraps with `CKM_RSA_AES_KEY_WRAP`, which the previous release reads.

An HSM admin creates the RSA key pair on the slot (the public key is `hsm::4::master_rsa_kek_pk`) before setting `key_encryption_key`:

```shell
ckms rsa keys create --size_in_bits 4096 --sensitive true hsm::4::master_rsa_kek
```

## Migrating to `rsa-aes-key-wrap`

Objects wrapped with plain RSA-OAEP by the same KEK before `rsa-aes-key-wrap` was enabled are re-wrapped once, at the first start with the setting:

- each costs one last `C_Decrypt`, then is stored as `c ‖ wk`;
- a cluster lock (`rewrap-rsa-aes-key-wrap`) lets one replica run the pass while the others wait;
- a marker (`kek_rsa_aes_rewrapped`) records the KEK UID, so later starts skip the scan;
- startup fails if a row cannot be re-wrapped: the row keeps its old wrapping and the next start retries it;
- a row that carries no row binding is left as it is: it stays refused on read until the operator deletes `kek_row_bound` and restarts (see [database tables](../configuration/database/tables.md#objects)).

Switching back to `rsa-oaep` clears the marker, so a later switch runs the pass again.

!!! warning
    The previous release cannot read the re-wrapped rows of an HSM RSA KEK. Read [database tables](../configuration/database/tables.md#objects) before downgrading: a downgrade needs the backup taken before the upgrade when such rows exist.

## Other uses of an HSM RSA key

An HSM RSA private key can also open a client JWE for a public key published by `/.well-known/jwks.json`. With an [EC key encryption key (ECDH)](hsm_ecdh_kek.md), the HSM recovers the CEK with an RSA-OAEP `C_UnwrapKey` and returns it only wrapped, so the CEK does not cross the channel in clear. That RSA key needs `CKA_UNWRAP` and must be on the slot and HSM instance of `key_encryption_key`.

## See also

- [Protecting KMS keys with an HSM key](hsm_wrapping.md): the server KEK, all wrapping algorithms, the unwrapped objects cache.
- [EC key encryption key (ECDH)](hsm_ecdh_kek.md): keep the key material and the wrapping value off the KMS-HSM channel.
- [Algorithms supported by each HSM model](algorithm_support.md): which HSM models offer RSA-OAEP key wrap.
