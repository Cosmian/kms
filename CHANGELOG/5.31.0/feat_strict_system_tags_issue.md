## Security

- Reject `_`-prefixed user tags and tag edits by users holding only a `Get` grant across all operations that set tags (COSMIAN-2026-086).

## Bug Fixes

### KMIP

- Harden the `_`-prefixed system-tag boundary across object creation (`Create`, `CreateKeyPair`, `DeriveKey`, `CreateSplitKey`, `JoinSplitKey`), certificate issuance/renewal (`Certify`, `ReCertify`), replace-mode `Import`, and duplicate `(vendor_id, "tag")` vendor attributes ([#1544](https://github.com/Cosmian/kms/issues/1544)).
- Route KMIP `AddAttribute`, `SetAttribute`, `ModifyAttribute`, and `DeleteAttribute` edits on `(vendor_id, "tag")` through optimistic version-checked DB tag updates, keeping valid user-tag edits backward-compatible while sealing `_`-prefixed system tags, rejecting `Get`-only grantees, and using version-checked writes on REST `/v1/crypto/keys/{kid}/tags` ([#1544](https://github.com/Cosmian/kms/issues/1544)).
- Add protected `_split_key_*` system markers alongside legacy split-key discovery tags and index database tags consistently on split-key creation/join, key derivation, and KV deletion ([#1544](https://github.com/Cosmian/kms/issues/1544)).
