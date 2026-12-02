## Features

### Azure EKM

- Keep a key rotated with `ReKey`, `ReKeyKeyPair` or auto-rotation Active for 25 hours when it is bound to Azure EKM, so that Azure services keep wrapping with the previous key version until they pick up the new one. Microsoft publishes no single switch-over time (services take "from one hour to 24 hours or more"); 25 hours is one hour more than the 24 hours Azure Storage documents. The key is then Deactivated and can only unwrap. Set its `DeactivationDate` to end the period earlier or later ([#1540](https://github.com/Cosmian/kms/issues/1540))
- Mark keys bound to Azure EKM with the protected `_azure_ekm` system tag, set on `/metadata`, `/wrapkey` and `/unwrapkey` and carried to rotated keys. Keys that already hold a `*.managedhsmclient.azure.net` grant are recognised without any migration
- Refuse to destroy an Azure EKM key that was not explicitly revoked, since destroying it makes every Azure request for it fail with `KeyNotFound`. Revoking a key retired by rotation now records its revocation reason, which lifts the refusal
- Document the rotation procedure in the Azure EKM guide

## Bug Fixes

### Azure EKM

- Give a rotated Azure EKM key a UUID identifier instead of `name@N`, which Azure Managed HSM rejects (`^[A-Za-z0-9-]{1,64}$`). The keyset keeps resolving through `name@latest`
- Copy the access grants of the previous key (and of its public key for RSA) to the replacement key, so the Managed HSM identity keeps working after a rotation without a manual `ckms access-rights grant`
- Keep `unwrapkey` working on a key retired by rotation; a revoked key still returns `403 KeyDisabled`
- Serve `sensitive` and non-extractable AES-256 and RSA keys on `/metadata`, `/wrapkey` and `/unwrapkey`: the key material is no longer read through the KMIP `Get` operation, and a keyset name no longer resolves to another generation
- Return `403 KeyDisabled` on `/metadata` for a `PreActive`, `Compromised` or revoked key, which used to answer `200` or `500`
- Return `404 KeyNotFound` instead of `401` when the caller holds no grant on the key, so that the route does not reveal which keys exist. `/wrapkey` accepts an `Encrypt` or `Get` grant, `/unwrapkey` a `Decrypt` or `Get` grant and `/metadata` a `GetAttributes` or `Get` grant

---

Closes #1540
