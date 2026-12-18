## Bug Fixes

### Server
- Locate on HSM keys no longer ignores the attributes an HSM key cannot carry (for example `Extractable`, `KeyFormatType`, `CryptographicParameters`): such a filter now matches no HSM key instead of returning every one (KMIP 2.1 §6.1.28, #1680). `Sensitive`, `CryptographicUsageMask`, `ActivationDate`, `DeactivationDate`, the rotation attributes and the `hsm-label` vendor attribute are compared with the HSM key metadata.
- Locate resolves a Unique Identifier filter given as an Integer or an Enumeration (ID Placeholder, …) against the earlier items of its batch; outside a batch it is refused with `Feature_Not_Supported`, instead of being ignored and returning every object (#1680).
- Locate refuses an attribute sent with no value in it (an empty structure) with `Invalid_Field`, instead of returning every object (#1680).
