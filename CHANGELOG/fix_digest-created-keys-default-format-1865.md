## Bug Fixes

### KMIP

- Create, Create Key Pair, Import, Re-key, Derive Key and Certify now set the mandatory Digest (KMIP 2.1 §4.21) on the key in its default Key Format Type (§4.26 Table 81: Raw for a Symmetric Key, PKCS#1 for RSA, Transparent EC for EC), as Register does; Register of a Transparent Symmetric Key now gets the Raw-format Digest too. A key created on one server and registered on another now has the same Digest. Keys already stored keep their Digest ([#1865](https://github.com/Cosmian/kms/issues/1865)).
