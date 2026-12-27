## Breaking Changes

### KMIP

- `POST /kmip` JSON-TTLV responses now use the KMIP Profiles 2.1 §5.5.1.1 normalized tag and enumeration names by default (for example `PKCS1V1_5`, `SHA_256`, `PKCS_12FriendlyName`, `InvalidAttribute`) and send extension values (`0x80000000`–`0x8FFFFFFF`) as hex (for example `0x80000001` for the Ed25519 Recommended Curve or an `Unknown` Opaque Data Type, `0x88800007` for an OpenPGP secret key format): `[kmip] json_spec_names` (`--kmip-json-spec-names`, `KMS_KMIP_JSON_SPEC_NAMES`) is now `true` by default. `/kmip/2_1` and binary TTLV responses, and stored objects, are unchanged ([#1687](https://github.com/Cosmian/kms/issues/1687))
- **Upgrade action:** if JSON clients up to 5.31 (for example the PKCS#11 provider) or third-party JSON clients post to `/kmip` and decode the server names (`PKCS1v15`, `CURVEED25519`, `Invalid_Attribute`), set `json_spec_names = false` under `[kmip]` (or `--kmip-json-spec-names false`, `KMS_KMIP_JSON_SPEC_NAMES=false`), or move those clients to `/kmip/2_1`

---

Fixes #1687
