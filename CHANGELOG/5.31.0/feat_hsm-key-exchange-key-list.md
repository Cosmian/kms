## Features

### HSM

- Check `hsm_transport_key` at startup: the server refuses to start when a slot of a configured HSM instance holds no copy of the generation in use of the transport key (the newest one, or the previous one while the newest is still `PreActive`). Until now the first Encrypt or Decrypt on a sensitive HSM key of that slot failed instead. **Upgrade action:** load the copy of the transport key (AES key, or public key of the RSA/EC pair) on every configured slot before restarting, and create the transport key on a KMS started without `hsm_transport_key`.

## Documentation

### HSM

- HSM Support: "Protecting KMS keys with an HSM key" is now a direct entry of the section; new page "The unwrapped objects cache" (settings `unwrapped_cache_max_age`, `unwrapped_cache_max_size`, `unwrapped_cache_max_ttl`, `disable_unwrapped_cache`, security trade-off, use by `hsm_transport_key`); overview diagram on "HSM key authorization"; `ckms` command examples on the HSM key, authorization, KEK, tagging, multi-HSM and vendor pages.
- HSM Support regrouped in three themes (connecting an HSM, keys stored in the HSM, protecting KMS keys with an HSM key) with clearer page titles; new page "Running HSM AES keys in the KMS" listing every condition that triggers `C_WrapKey` for `hsm_transport_key`; multi-HSM prefixes, the unwrapped cache units (minutes) and the `hsm_transport_key` example corrected; unsupported `object_cache_*` settings removed from the cache page.
