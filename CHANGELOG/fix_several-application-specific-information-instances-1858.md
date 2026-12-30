## Bug Fixes

### KMIP

- Application Specific Information accepts several instances (KMIP 2.1 §4.4). A Create, Register or Create Key Pair carrying two instances used to fail with `duplicate field 'ApplicationSpecificInformation'`; every instance is now stored, returned by Get Attributes, kept by Re-key and indexed for Locate (each requested instance must match one stored instance). Add Attribute adds an instance; Set Attribute replaces the single instance and returns `Multi_Valued_Attribute` with several; Modify Attribute selects the instance by Current Attribute (`Invalid_Field` with several and none given); Delete Attribute with a Current Attribute removes that instance and with an Attribute Reference removes all. KMIP 1.x requests convert every instance. The `cosmian_kmip` field `Attributes::application_specific_information` is now a list ([#1858](https://github.com/Cosmian/kms/issues/1858)).

### Database

- Downgrade is DEGRADED for objects holding two or more Application Specific Information instances: they are stored as a JSON array, which releases up to 5.31.0 cannot read. Objects with zero or one instance are stored as before. **Upgrade action:** before a downgrade, list those objects with the queries of the `objects` table page and reduce each to one instance with Delete Attribute ([#1858](https://github.com/Cosmian/kms/issues/1858)).
