## Bug Fixes

### KMIP
- `ReKey` and `ReKeyKeyPair` move the user tags of the rotated key to its replacement, like KMIP does for the Name attribute: a key tagged `fpe-ff1` lost the tag on rotation and was no longer found by a Locate on that tag, and a Locate on a tag now finds the replacement only. The replaced key stays reachable by its Unique Identifier. System tags (`_` prefix) and the Vault transit tags `vault_transit:<name>` / `vault_transit_version:<N>` are neither inherited nor moved, so a transit key version keeps resolving to a single key. The `jwks` tag is copied, not moved: the replaced public key stays in the JWKS endpoint (as Deactivated) so that tokens signed before the rotation remain verifiable. Keys stored in an HSM (`hsm::…`) are not concerned: their tags are set when the key is created ([#1632](https://github.com/Cosmian/kms/issues/1632))
- **Upgrade action:** a key identifier made of tags (for example `["fpe-ff1"]`) resolves to the replacement key after `ReKey` / `ReKeyKeyPair`, for every operation (Decrypt, MAC verify, Revoke, Destroy included). To decrypt, unwrap, verify, revoke or destroy the replaced key, address it by its Unique Identifier ([#1632](https://github.com/Cosmian/kms/issues/1632))
- Creating a Covercrypt user decryption key, or re-keying a Covercrypt master key pair, no longer resets the tags of the master keys and user keys to the copy held in their stored attributes: tags added or removed since an object was written by an earlier version are kept ([#1632](https://github.com/Cosmian/kms/issues/1632))

### API
- `POST` and `DELETE /v1/crypto/keys/{kid}/tags` on an HSM key (`hsm::…`) return `422 Unprocessable Entity` instead of `200 OK`: the tags of an HSM key are set when the key is created, and the edit was never saved. KMIP `AddAttribute` / `DeleteAttribute` already refused it ([#1632](https://github.com/Cosmian/kms/issues/1632))

### DB
- The KV store (version reads, TTL expiry and path listings) and the Redis-findex administrator listing read object tags from the tag index instead of the JSON copy in the stored attributes, which can be stale for objects written by earlier versions. A KV record with no indexed tags falls back to that copy, as before ([#1632](https://github.com/Cosmian/kms/issues/1632))

---

Refs #1632
