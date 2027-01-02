# Key hierarchy and envelope encryption

The Eviden KMS protects keys in layers: an HSM key can wrap the keys stored in the KMS, and a KMS key wraps the data keys that encrypt your files.

![Key hierarchy: HSM key, KMS keys, data encryption keys, data](diagrams/key_hierarchy_overview.svg)

## Layers

| Layer | Where the key material lives | What it protects | Source |
| --- | --- | --- | --- |
| HSM key | In the HSM, under an identifier `hsm::<slot_number>::<key_identifier>`. An HSM key never leaves the HSM | With `key_encryption_key` set, every key created in or imported into the KMS | [Keys stored in the HSM](../hsm_support/hsm_operations.md), [Protecting KMS keys with an HSM key](../hsm_support/hsm_wrapping.md) |
| KMS key (key encryption key, KEK) | In the KMS database, wrapped by the HSM key when one is configured: no clear-text key material is persisted. The KMS unwraps it into a memory cache when needed; the cache expiration delay is configurable | The data encryption keys of client-side encryption, or the data itself when the KMS encrypts | [Protecting KMS keys with an HSM key](../hsm_support/hsm_wrapping.md), [Encrypting and decrypting at scale](../use_cases/encrypting_and_decrypting_at_scale.md) |
| Data encryption key (DEK) | Generated at random on the client for each file; stored only wrapped, at the start of the encrypted file | The content of one file | [Client-side and application-level encryption](../use_cases/client_side_and_application_level_encryption.md#client-side-encryption-and-decryption) |

HSM keys stay under the access rights of the KMS: an HSM admin can grant `Encrypt`, `Decrypt` or `Get` on an HSM key to users who are not HSM admins ([Keys stored in the HSM](../hsm_support/hsm_operations.md#hsm-admin)).

## Envelope encryption: encrypt

Client-side encryption with the `ckms` CLI is envelope encryption: the file is encrypted locally with a random key, and only that key goes to the KMS ([Client-side and application-level encryption](../use_cases/client_side_and_application_level_encryption.md#client-side-encryption-and-decryption)).

1. `ckms` generates a random data encryption key (DEK). It is 256 bits long, or 512 bits for AES, to provide 256 bits of classic security and 128 bits of post-quantum security.
2. The DEK encrypts the file content locally, with the `--data-encryption-algorithm` (for example `aes-gcm`).
3. The KMS wraps the DEK with the key encryption key named by `--key-id`, using the `--key-encryption-algorithm` (for example `rfc5649`, the NIST key wrap).
4. The encrypted file is `encapsulation length || encapsulation || DEM IV || Ciphertext || DEM MAC`: the wrapped DEK travels with the ciphertext.

## Decrypt

1. `ckms sym decrypt`, with the same `--key-id`, `--key-encryption-algorithm` and `--data-encryption-algorithm`, reads the encapsulation at the start of the encrypted file.
2. The KMS unwraps the DEK with the key encryption key. If that key is itself wrapped by an HSM key, the KMS first unwraps it into its memory cache ([The server key encryption key](../hsm_support/hsm_wrapping.md#the-server-key-encryption-key)).
3. The DEK decrypts the ciphertext locally, and the DEM MAC authenticates it.

## When to call Encrypt on the KMS and when to encrypt locally

| Situation | Use | From |
| --- | --- | --- |
| Small or medium files, or a direct encryption scheme is required | Server-side encryption: the file data is sent to the KMS `Encrypt` operation (`ckms sym encrypt` without `--key-encryption-algorithm`) | [Server-side encryption and decryption](../use_cases/client_side_and_application_level_encryption.md#server-side-encryption-and-decryption) |
| Any type of file, including large ones, with high performance | Client-side (envelope) encryption: specify both `--key-encryption-algorithm` and `--data-encryption-algorithm` | [Client-side encryption and decryption](../use_cases/client_side_and_application_level_encryption.md#client-side-encryption-and-decryption) |
| Many small messages from an application | One `Encrypt` or `Decrypt` call carrying a `BulkData` array. For 64-byte items, batches of about 100,000 items: 5 million messages on a 10-core machine take about 8 seconds, excluding network latency | [Efficient batching](../use_cases/client_side_and_application_level_encryption.md#efficient-batching) |

Network latency is a key factor of overall performance: place KMS instances as close as possible to the applications they serve ([Encrypting and decrypting at scale](../use_cases/encrypting_and_decrypting_at_scale.md#deployment-architecture)).

## Related

- [Choosing where keys are protected](choosing_key_protection.md)
- [Protecting KMS keys with an HSM key](../hsm_support/hsm_wrapping.md)
- [Keys stored in the HSM](../hsm_support/hsm_operations.md)
- [Client-side and application-level encryption](../use_cases/client_side_and_application_level_encryption.md)
- [Encrypting and decrypting at scale](../use_cases/encrypting_and_decrypting_at_scale.md)
