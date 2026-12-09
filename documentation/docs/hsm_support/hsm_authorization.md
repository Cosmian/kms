# Who can manage and use HSM keys

HSM keys follow a stricter permission model than regular KMS keys. The key principles are:

- **HSM admins** are the only users who can **create** and **destroy** HSM keys.
- **All HSM admins share ownership** of all HSM keys (any admin can grant, revoke, or destroy any HSM key).
- **Non-admin users** can only use HSM keys they have been **explicitly granted** operations on.
- The `Get` permission does **not** act as a wildcard for HSM keys — each operation must be granted individually.
- **Locate** only returns HSM keys the user is authorized to see (all keys for admins, granted keys for non-admins).
- The server **KEK** (Key Encryption Key) is a shared wrapping resource: it wraps and unwraps every user's keys at rest. Using it to unwrap a caller-supplied key (`Import` with `key_wrap_type = NotWrapped`) or for direct cryptographic operations requires an explicit grant.
- Keys **already wrapped by the server KEK** (its uid, its `_pk` alias, or any public key or certificate whose `PrivateKeyLink` points at the KEK) can only be imported or registered as-is by users allowed to decrypt with the KEK (HSM admins, or users with an explicit `decrypt` grant on it; for a database KEK, its owner or users with a `decrypt`/`get` grant): storing such a key block amounts to having the server decrypt it. Other users get `Invalid_Request` and must import the key unwrapped, or wrapped by another key. Newly imported plain keys are still wrapped by the KEK at rest.
- At rest, the KEK unwraps a stored key for any user only when the key block names the KEK itself (uid or `_pk` alias). A key wrapped by a public key or certificate is unwrapped with the private key that its `PrivateKeyLink` points to, which must be a private key on which the user holds the usual rights (owner, or a `decrypt`/`get` grant), even when that private key is the KEK.
- **Unwrapping** with an HSM key (`Import` with `key_wrap_type = NotWrapped`, or any use of a stored key wrapped by an HSM key, whether or not it is served from the unwrapped cache) is a decryption: it requires HSM admin rights or an explicit `decrypt` grant on that HSM key.
- **Wrapping** with an HSM key (creating, importing or exporting a key wrapped by it) is an encryption: it requires HSM admin rights or an explicit `encrypt` grant on that HSM key (`get` is not enough). To later use a key wrapped by an HSM key, also hold `decrypt` on the HSM key.
- An HSM key addressed by **keyset** (bare base UID, `@latest`, `@first`, `@N`) resolves to the generation given by [HSM keyset addressing](../kmip_support/key_rotation/hsm_keysets_reference.md#addressing); the caller must hold the operation's grant on the selected generation. An unauthorized caller gets "not found".

![The KMS checks every operation on an HSM key against the HSM admin list and the grants](diagrams/hsm_authorization_overview.svg)

![The three kinds of user of an HSM key](diagrams/hsm_authorization_roles.svg)

![How the KMS authorizes an operation on an HSM key](diagrams/hsm_authorization_decision.svg)

## Operations by role

| Operation                                                       | HSM Admin         | Non-admin (granted)       | Non-admin (no grant) |
| --------------------------------------------------------------- | ----------------- | ------------------------- | -------------------- |
| Create / CreateKeyPair                                          | ✅                 | ❌                         | ❌                    |
| Destroy                                                         | ✅                 | ❌ (cannot be granted)     | ❌                    |
| Locate                                                          | All HSM keys      | Granted keys only         | None                 |
| Grant / Revoke (access rights)                                  | ✅ (any HSM key)   | ❌                         | ❌                    |
| Encrypt                                                         | ✅                 | ✅                         | ❌                    |
| Decrypt                                                         | ✅                 | ✅                         | ❌                    |
| Sign                                                            | ✅                 | ✅                         | ❌                    |
| SignatureVerify                                                 | ✅                 | ✅                         | ❌                    |
| MAC                                                             | ✅                 | ✅                         | ❌                    |
| Get / Export                                                    | ✅                 | ✅ (metadata if sensitive) | ❌                    |
| GetAttributes                                                   | ✅                 | ✅                         | ❌                    |
| SetAttribute / ModifyAttribute / AddAttribute / DeleteAttribute | ✅                 | ✅                         | ❌                    |
| Revoke (lifecycle state)                                        | ❌ (not supported) | ❌                         | ❌                    |

![An HSM admin grants an operation, the user then uses the key](diagrams/hsm_authorization_grant.svg)

An HSM admin grants, lists and revokes operations of a user on the HSM key `hsm::0::k` (the system tag `_kk` marks symmetric keys):

```shell
ckms access-rights grant user@example.com -i hsm::0::k encrypt decrypt
ckms locate --tag _kk
ckms access-rights revoke user@example.com -i hsm::0::k encrypt
```

## Grantable operations on HSM keys

| Operation          | Can be granted? | Notes                                                    |
| ------------------ | --------------- | -------------------------------------------------------- |
| `encrypt`          | ✅               | Symmetric (AES) and asymmetric (RSA)                     |
| `decrypt`          | ✅               | Symmetric (AES) and asymmetric (RSA)                     |
| `sign`             | ✅               | RSA private keys only                                    |
| `signature_verify` | ✅               | RSA public keys only                                     |
| `mac`              | ✅               | Compute a Message Authentication Code using the HSM key  |
| `get`              | ✅               | Retrieve key material or metadata; also implies `export` |
| `export`           | ✅               | Export key; also implies `get`                           |
| `get_attributes`   | ✅               | Read KMS metadata                                        |
| `locate`           | ✅               | Search visibility for this key                           |
| `set_attribute`    | ✅               | Modify KMS metadata (see note below table)               |
| `modify_attribute` | ✅               | Modify KMS metadata — does not access HSM hardware       |
| `add_attribute`    | ✅               | Modify KMS metadata — does not access HSM hardware       |
| `delete_attribute` | ✅               | Modify KMS metadata — does not access HSM hardware       |
| `destroy`          | ❌               | Admin-only — irreversible hardware operation             |
| `revoke`           | ❌               | HSM keys do not support KMIP lifecycle state changes     |
| `create`           | ❌               | Admin-only — not a per-key grant                         |

Setting the rotation attributes of an HSM key (`RotateName`, `RotateInterval`) does write to the HSM: it updates `CKA_LABEL` or the key dates, see [HSM keysets: attribute support](../kmip_support/key_rotation/hsm_keysets_reference.md#attribute-support).

!!! warning Get is not a wildcard for HSM keys
    Unlike regular KMS keys, granting `Get` on an HSM key does **not** implicitly grant all other operations.
    Each operation (`Encrypt`, `Decrypt`, `Sign`, etc.) must be granted individually.

![Rights needed to wrap and unwrap with an HSM key](diagrams/hsm_authorization_wrapping.svg)
