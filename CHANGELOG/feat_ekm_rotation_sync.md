## Features

### Azure EKM

- Mark keys bound to Azure EKM with the protected `_azure_ekm` system tag, set on `/metadata`, `/wrapkey` and `/unwrapkey` and carried to rotated keys. Keys that already hold a `*.managedhsmclient.azure.net` grant are recognised without any migration ([#1540](https://github.com/Cosmian/kms/issues/1540))
- Refuse to destroy an Azure EKM key that was not explicitly revoked, since data that Azure wrapped under it can no longer be unwrapped once it is destroyed. Revoking a key retired by rotation now records its revocation reason, which lifts the refusal
- Document the Azure EKM rotation behaviour (replacement key identifiers, access grants and destruction) in the Azure EKM guide

## Bug Fixes

### Azure EKM

- Give a rotated Azure EKM key a UUID identifier instead of `name@N`, which Azure Managed HSM rejects (`^[A-Za-z0-9-]{1,64}$`). The keyset keeps resolving through `name@latest`
- Serve `sensitive` and non-extractable AES-256 and RSA keys on `/metadata`: the key material is no longer read through the KMIP `Get` operation, which refuses them. A Deactivated or Destroyed key now gets `403 KeyDisabled` instead of a server error

---

Closes #1540
