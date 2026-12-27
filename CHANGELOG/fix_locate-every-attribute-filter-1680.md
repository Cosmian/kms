## Bug Fixes

### Server
- Locate on HSM keys no longer ignores the attributes an HSM key cannot carry (for example `Extractable`, `InitialDate`, `CryptographicParameters`): such a filter now matches no HSM key instead of returning every one (KMIP 2.1 §6.1.28, #1680). `Sensitive`, `CryptographicUsageMask`, `KeyFormatType`, `ActivationDate`, `DeactivationDate`, the rotation attributes and the `hsm-label` vendor attribute are compared with the HSM key metadata.
- Locate resolves a Unique Identifier filter given as an Integer or an Enumeration (ID Placeholder, …) against the earlier items of its batch; outside a batch it is refused with `Feature_Not_Supported`, instead of being ignored and returning every object (#1680).
- Locate refuses an attribute sent with no value in it (an empty structure) with `Invalid_Field`, instead of returning every object (#1680).
- Locate matches attribute values exactly: a value shaped like the index digest of a long value (`#` and 64 hex digits) no longer matches that long value; a Vendor Attribute no longer matches another whose vendor and name only differ by where a `:` falls (vendor `x:y`, name `z` versus vendor `x`, name `y:z`); and on MySQL and MariaDB a value or a Vendor Attribute name no longer matches another that only differs by trailing spaces (`a` versus `a `) (#1680).
- Locate refuses a filter on an attribute name that is not a KMIP attribute (an unknown JSON name, or an unknown extension tag in binary TTLV) with `Invalid_Attribute`, instead of dropping it and returning every object (#1680).
