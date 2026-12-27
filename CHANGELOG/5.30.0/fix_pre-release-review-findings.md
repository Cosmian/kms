## Bug Fixes

### KMIP

- With the `Undo` Batch Error Continuation Option, an item the server cannot revert (`Destroy` with remove, `CreateSplitKey`,
  `JoinSplitKey`, `RNG Seed`, tag or keyset handles, HSM creations) is refused with `Operation_Not_Supported` before it runs
  (KMIP 2.1 Table 434), which undoes the earlier items. It no longer stays applied with a `Success` status when a later item
  fails.

### HSM

- A key or key pair created on an HSM without the `Sensitive` attribute is not sensitive (`CKA_SENSITIVE=false`), as in 5.29.0
  and as KMIP 2.1 §4.55 requires. This supersedes the "sensitive by default" behaviour announced in
  [fix_enforce-sensitive-extractable-split-hsm-1490](fix_enforce-sensitive-extractable-split-hsm-1490.md); send `Sensitive=true`
  (`ckms ... --sensitive`) to keep a key non-exportable.

### Server

- Objects wrapped at rest by an RSA key encryption key use `CKM_RSA_AES_KEY_WRAP` (a software KEK; an HSM RSA KEK builds it from the
  HSM RSA-OAEP when the object does not fit one RSA-OAEP block), so the stored-key UID is no longer limited to about 58 characters
  with an RSA-2048 KEK and an RSA private key can be wrapped.
- Startup fails with a summary when a KEK-wrapped row cannot be bound to its row (the marker stays unset, so the next start retries).

## Testing

### Server

- Fix the audit checkpoint unit tests after `create_ec_key_pair_request` gained a key-usage parameter.
