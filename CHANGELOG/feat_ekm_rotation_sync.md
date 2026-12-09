## Features

### Azure EKM

- Keep a key bound to Azure EKM Active for 25 hours after it is rotated with `ReKey`, `ReKeyKeyPair` or auto-rotation, instead of deactivating it at once, then deactivate it. Microsoft publishes no single switch-over time (services take "from one hour to 24 hours or more"); 25 hours is one hour more than the 24 hours Azure Storage documents. Set the `DeactivationDate` of the old key to end the period earlier or later ([#1540](https://github.com/Cosmian/kms/issues/1540))
- Mark keys bound to Azure EKM with the protected `_azure_ekm` system tag, set on `/metadata`, `/wrapkey` and `/unwrapkey` and carried to rotated keys. Keys that already hold a `*.managedhsmclient.azure.net` grant are recognised without any migration
- Refuse to destroy an Azure EKM key that was not explicitly revoked, since destroying it makes every Azure request for it fail with `KeyNotFound`. Revoking a key retired by rotation now records its revocation reason, which lifts the refusal
- Document the Azure EKM rotation behaviour in the Azure EKM guide

## Bug Fixes

### Azure EKM

- Give a rotated Azure EKM key a UUID identifier instead of `name@N`, which Azure Managed HSM rejects (`^[A-Za-z0-9-]{1,64}$`). The keyset keeps resolving through `name@latest`
- Serve `sensitive` and non-extractable AES-256 and RSA keys on `/metadata`: the key material is no longer read through the KMIP `Get` operation, which refuses them
- Return `403 KeyDisabled` on `/metadata` for a `PreActive`, `Compromised` or revoked key, which used to answer `200` or `500`

---

Closes #1540
