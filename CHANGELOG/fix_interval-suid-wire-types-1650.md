## Bug Fixes

### KMIP
- Protection Period, Rotate Interval and Rotate Offset are returned on the TTLV wire (binary, `/kmip/2_1` and `/kmip` JSON) as `Interval` (type `0x0A`, KMIP 2.1 §4.43, §4.51, §4.54) instead of `LongInteger`; JSON TTLV responses now carry them as a number of seconds instead of a `0x…` hex string. A value stored by an earlier release outside `0..4294967295` is still returned, as `LongInteger` ([#1650](https://github.com/Cosmian/kms/issues/1650)).
- Short Unique Identifier is returned as a 32-byte `Byte String` (KMIP 2.1 §4.56) instead of a `Text String` of hex digits ([#1650](https://github.com/Cosmian/kms/issues/1650)).
- Create, Create Key Pair, Register, Import, Derive Key, Certify, Re-Certify, Create Split Key, Join Split Key, ReKey and ReKey Key Pair refuse a Protection Period, Rotate Interval or Rotate Offset outside `0..4294967295` seconds with `Invalid_Attribute_Value`, as Add, Set and Modify Attribute already did for Rotate Interval and Rotate Offset; those three operations now also bound Protection Period.

Stored objects are unchanged: the database JSON of these attributes is byte-identical.
