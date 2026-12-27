## Features

### Security

- Reversible key disable (emergency kill-switch): `POST /keys/disable` and `POST /keys/enable` freeze and unfreeze one object by unique identifier, or every object carrying a set of tags (bulk). A disabled object is refused by every cryptographic use — Encrypt, Decrypt, Sign, MAC, wrap/unwrap (as wrapping key), key derivation, split-key creation/join, Covercrypt user-key creation, and Get/Export of key material — and by the AWS XKS, Azure EKM, Google CSE and MS DKE proxies, which report it as `DISABLED` / `KeyDisabled` / `InvalidStateException`. Key material and lifecycle state are never touched: `Enable` restores the previous behaviour. Attribute reads and writes, Activate, Revoke and Destroy stay available so an officer can still inspect, revoke or destroy a frozen object. HSM-resident keys cannot be disabled (the HSM cannot store the flag) and are rejected. ([#1363](https://github.com/Cosmian/kms/issues/1363))
- Authorization: when `crypto_officer_users` is configured only an active Crypto Officer may disable or enable; otherwise the object owner or a holder of the `Revoke` right may disable, and only the owner may enable. A disabled object cannot be replaced by `Import` (`replace_existing`) or `Certify`, cannot be rebuilt by `JoinSplitKey` from shares made before the disable, is withdrawn from the `/.well-known/jwks.json` key set, is refused by the KV secrets engine, API-token authentication and the OCSP responder, and the flag reaches every cluster node within the object-cache revalidation interval (2 s). Every disable/enable emits an `audit` event. The server owns the flag: it is stored as the `x-cosmian-disabled` vendor attribute, mirrored by the `_disabled` system tag (`Locate` by tag lists frozen objects), survives restarts, and clients cannot set it through `SetAttribute`/`AddAttribute`/`ModifyAttribute`.

- **Upgrade action:** a server older than this version does not know the `x-cosmian-disabled` attribute and ignores it: a key disabled here is usable again once the database is opened by an older server (or by an older instance of a mixed-version cluster). Enable all frozen keys, or revoke them, before downgrading or before running a mixed-version rolling upgrade that relies on the kill-switch. No schema change: no migration step, upgrade needs no action.

### CLI

- `ckms sym|rsa|ec|pqc|cc keys disable` and `keys enable` freeze and unfreeze one key (`--key-id`/`-k`) or every key carrying the given tags (`--tag`/`-t`, repeatable).

### Web UI

- Disable and Enable pages in the Keys menu of every key family, like `ckms ... keys disable|enable`.

## Testing

- Server tests assert that a disabled key is refused by Encrypt, Decrypt, MAC, Sign, wrap, unwrap, Export, Get and JoinSplitKey, is withdrawn from the JWKS, is still listed by Locate and readable through GetAttributes, survives a round trip, and works again after enable; plus bulk-by-tag, authorization (owner, Crypto Officer), HSM rejection and client write protection; and one test per cloud proxy (AWS XKS, Azure EKM, Google CSE, MS DKE).

---

Closes #1363
