## Bug Fixes

### Server
- Locate on HSM keys no longer ignores the attributes an HSM key cannot carry (for example `Sensitive`, `Extractable`, `ActivationDate`, `DeactivationDate`, `KeyFormatType`, `CryptographicParameters`): such a filter now matches no HSM key instead of returning every one (KMIP 2.1 §6.1.28, #1680). HSM keys are still found by Unique Identifier, State, Object Type, Cryptographic Algorithm, Cryptographic Length, Rotate Name and tags.
- Locate refuses a Unique Identifier filter given as an Integer or an Enumeration (ID Placeholder, …) with `Feature_Not_Supported`, instead of ignoring it and returning every object (#1680).
