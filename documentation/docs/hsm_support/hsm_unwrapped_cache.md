# The unwrapped objects cache

The KMS keeps the clear form of the objects it had to unwrap in a memory cache, so that later requests on the same object do not call the HSM again. The cache is in memory only: nothing in it is persisted, and an entry that is not used for a while is evicted. This page explains what it holds, what it costs in security, and how to size, bound or disable it.

![The unwrapped objects cache spares the HSM an unwrap on every request](diagrams/hsm_unwrapped_cache_overview.svg)

## What the cache holds

- **Objects stored wrapped in the database.** When a wrapped object is fetched from the database (an object wrapped with `--wrapping-key-id`, or with the server [`key_encryption_key`](hsm_wrapping.md#the-server-key-encryption-key)), it is unwrapped and stored in the cache. Further requests on the same object use the clear object from the cache until its entry expires. With an HSM key as wrapping key, a hit avoids one HSM call (`C_Decrypt` or the unwrap of the [RSA](hsm_rsa_kek.md) and [ECDH](hsm_ecdh_kek.md) key encryption keys).
- **Sensitive HSM AES keys fetched through `hsm_transport_key`.** When [`hsm_transport_key`](hsm_wrapping.md#using-hsm-aes-keys-in-the-kms-hsm_transport_key) is set, the KMS asks the HSM for a wrapped copy of a sensitive AES key once, unwraps it and keeps the clear key here, in memory only. The next Encrypt and Decrypt on that key run in the KMS without calling the HSM. Nothing is added to the database.

Each entry is tied to a fingerprint of the wrapped object it comes from: when the wrapped object changes in the database, the entry is no longer served. When an entry is evicted, its key material is zeroized.

## Settings

In the TOML configuration file, these keys belong to the `[db]` section.

| TOML key | Command line / environment | Default | Effect |
| --- | --- | --- | --- |
| `unwrapped_cache_max_age` | `--unwrapped-cache-max-age`, `KMS_UNWRAPPED_CACHE_MAX_AGE` | 15 (minutes) | An entry is evicted when it has not been used for this time. About two thirds of the entries are evicted after this time; the others after at most 150% of it. Must be greater than 0. |
| `unwrapped_cache_max_size` | `--unwrapped-cache-max-size`, `KMS_UNWRAPPED_CACHE_MAX_SIZE` | 1000 | Maximum number of entries; the least recently used one is evicted when the cache is full. Set it above the number of distinct wrapped keys you use, to avoid evicting keys that are still in use. Must be greater than 0. |
| `unwrapped_cache_max_ttl` | `--unwrapped-cache-max-ttl`, `KMS_UNWRAPPED_CACHE_MAX_TTL` | not set | Absolute lifetime in minutes, counted from the insertion: an entry is evicted at most this long after it was cached, however often it is used. Must be greater than or equal to `unwrapped_cache_max_age`. |
| `disable_unwrapped_cache` | `--disable-unwrapped-cache`, `KMS_DISABLE_UNWRAPPED_CACHE` | `false` | No object is cached. |

## The security trade-off

When HSM keys wrap objects, a long idle time reduces the number of HSM calls made to unwrap them. It also increases the memory the KMS server uses, and exposes the keys in clear text in the memory of the server for a longer time.

- A key that is used continuously never becomes idle. Without `unwrapped_cache_max_ttl`, it can stay in memory for as long as the server runs. Set `unwrapped_cache_max_ttl` when a policy requires a hard upper bound on the residency of clear key material.
- With `disable_unwrapped_cache`, no clear key material persists in the memory of the server beyond a single operation. The price is one unwrap, and therefore one HSM call, for every request that needs a wrapped object, or one `C_WrapKey` for every Encrypt or Decrypt when `hsm_transport_key` is set. Expect a significant increase of the CPU and HSM load.
