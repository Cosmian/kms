## Bug Fixes

### KMIP

- JSON responses of `POST /kmip` name enumerations with the KMIP Profiles 2.1 §5.5.1.1 normalized names (`PKCS1V1_5`, `SHA_256`, `UnsupportedProtocolVersion`, …) instead of the server's internal names (`PKCS1v15`, `SHA256`, `Unsupported_Protocol_Version`). Cosmian extension values (`0x80000000`–`0x8FFFFFFF`) are sent as hex, for example the Ed25519 Recommended Curve as `0x80000001` and the OpenPGP secret key format as `0x88800007`. `POST /kmip/2_1` (used by `ckms` and the Web UI) and binary TTLV responses are unchanged. The Rust client's `KmsClient::message` (PKCS#11 provider batch export) posts to `/kmip` and decodes either form ([#1687](https://github.com/Cosmian/kms/issues/1687)).
