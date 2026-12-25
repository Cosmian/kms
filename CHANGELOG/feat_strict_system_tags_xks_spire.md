## Bug Fixes

### AWS XKS

- Hardening: XKS `CreateKey` stamps the protected `_aws_xks` system tag on new keys; the `aws-xks` tag is kept as an unprivileged discovery alias. A `CreateKey` retry on an existing key no longer re-grants operations an operator revoked from `[aws-xks-service]`, and refuses an existing key that is not an AES-256 key owned by `default_username` carrying `_aws_xks` or a direct `[aws-xks-service]` grant ([#1544](https://github.com/Cosmian/kms/issues/1544)).
- Hardening: the AWS XKS startup reconciliation no longer grants `[aws-xks-service]` access from the user-editable `aws-xks` tag. It runs at every start, adds `_aws_xks` to AES-256 keys owned by `default_username` that already hold a direct `[aws-xks-service]` grant without changing their grants, and logs a warning listing the `aws-xks`-tagged objects that have no such grant ([#1544](https://github.com/Cosmian/kms/issues/1544)).
- **Upgrade action:** when upgrading a database last used by KMS 5.27.0 or earlier with AWS XKS enabled, XKS keys are no longer granted to `[aws-xks-service]` automatically. After the first start, read the `AWS XKS: found N object(s) with mutable legacy tag` warning and, for each genuine XKS key, grant it as its owner: `ckms access-rights grant '[aws-xks-service]' -i <uid> encrypt decrypt get_attributes` ([#1544](https://github.com/Cosmian/kms/issues/1544)).

### Vault transit (SPIRE, auto-unseal)

- Hardening: transit keys are created with the protected system tags `_vault_transit`, `_vault_transit:<name>` and, for `aes256-gcm96` versions, `_vault_transit_version:<N>`; the `vault_transit:<name>` and `vault_transit_version:<N>` tags are kept as aliases. Lookups prefer the protected tags and fall back to the aliases for keys created by KMS 5.31.0 or earlier, reading names and versions from the tag index ([#1544](https://github.com/Cosmian/kms/issues/1544)).
- Several keys of the same owner carrying the protected tag of one transit name (or version) resolve to an Active key, then a revoked one, then a destroyed one, then to the lowest UID; decrypting a `vault:vN:` ciphertext tries every live protected key of version N, so data encrypted during two concurrent rotations stays readable. Several keys carrying only the `vault_transit:` aliases are refused with `500` (ambiguous). `DELETE /keys/{name}` destroys every owned key tagged `_vault_transit:<name>` or `vault_transit:<name>` and removes the ones already destroyed without `remove`, so no duplicate or legacy key comes back under the deleted name and the name can be created again. `POST /keys/{name}` refuses a name longer than 240 bytes with `400` ([#1544](https://github.com/Cosmian/kms/issues/1544)).

### Tags

- `Certify` validates the client attributes with the same check as `Create`, `Create Key Pair` and `Derive Key`: besides `_`-prefixed and empty tags (already refused), it now refuses server-owned custom attributes such as `x-cosmian-split-key-source` ([#1784](https://github.com/Cosmian/kms/issues/1784)).
- The CBOM inventory reports the tags of the database tag index instead of the tag copy in the stored attributes, which can be stale on objects written by older KMS versions ([#1784](https://github.com/Cosmian/kms/issues/1784)).
- Certificates issued by `Certify` (EST/SCEP included), disabling or enabling a key, the Azure EKM `_azure_ekm` marker, the EST/SCEP serial index and the batch undo now write the tag copy in the stored attributes from the tag index, as the other tag changes already did ([#1784](https://github.com/Cosmian/kms/issues/1784)).

## Documentation

- AWS XKS: `ReKey` is not refused on XKS keys; the guide now tells operators not to rotate external-key-ID-addressed XKS keys in place.
- Tagging: which operations refuse and which drop `_`-prefixed tags, and how the tag index and the tag copy in the attributes relate ([#1784](https://github.com/Cosmian/kms/issues/1784)).

---

Refs #1544
Fixes #1784
