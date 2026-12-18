## Bug Fixes

### KMIP

- JSON TTLV requests accept the KMIP Profiles 2.1 §5.5.1.1 normalized enumeration names (`SHA_256`, `PKCS_1`, `P_256`, `DES3`, `PKCS1V1_5`, `ML_KEM_768`, …) as well as the existing names, integers and hex values. The names the server stores and returns are unchanged ([#1681](https://github.com/Cosmian/kms/issues/1681)).
- JSON TTLV tags sent as `0x` plus 3 hex bytes (`"0x540001"`, `"0x420108"`) and the normalized tags `PKCS_12FriendlyName`, `X_509Certificate*` and `PKCS_11*` are recognised; previously they were rejected or the attribute was silently dropped ([#1681](https://github.com/Cosmian/kms/issues/1681)).
- A JSON TTLV object whose `value` comes before its `type` is decoded ([#1681](https://github.com/Cosmian/kms/issues/1681)).
- A Unique Identifier sent as an Enumeration (`IDPlaceholder`, `Create`, …) or as a batch-relative Integer (KMIP 2.1 §4.58, negative values included) designates the object returned earlier in the batch, instead of being read as a text identifier or refused. An Integer, in an operation or in a Linked Object Identifier, is the nth Unique Identifier of the response, counting those of every earlier item (Get, Activate, GetAttributes, …), not only created objects ([#1681](https://github.com/Cosmian/kms/issues/1681)).

### Server

- The audit log records normalized enumeration names under the server's names (for example `DES3` as `THREE_DES`).
