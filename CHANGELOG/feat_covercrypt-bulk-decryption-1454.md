## Features

### Covercrypt

- Bulk decryption opens the Covercrypt encapsulation once per request instead of once per item. Items sharing the encapsulation of the previous item (as produced by a bulk encryption) reuse its derived key; an item with a different encapsulation opens its own. Each ciphertext still carries its encapsulation and decrypts on its own. ([#1454](https://github.com/Cosmian/kms/issues/1454))
- Covercrypt bulk now uses the generic `BulkData` format (`0x8787` prefix) on the wire, like every other key type: a Covercrypt `Encrypt` whose plaintext is a serialized `BulkData` returns a `BulkData` of ciphertexts, and `Decrypt` takes a `BulkData` of ciphertexts.

## Bug Fixes

- A single `Encrypt` or `Decrypt` payload that only starts with a valid `BulkData` encoding (`0x8787` prefix) followed by more bytes, or that encodes a count or length with an overlong LEB128, is no longer taken as a `BulkData`: it is processed as one item instead of silently losing bytes.

## Breaking Changes

### KMIP

- The `CoverCryptBulk` cryptographic algorithm (vendor value `0x8880_0005`) is removed; the value is left free, and a request that names it is refused. `ckms cover-crypt encrypt` / `decrypt` with several files now send `CoverCrypt` with a `BulkData` payload. **Upgrade action:** use a `ckms` of the same version as the server; a `ckms` and a server of different versions cannot exchange multi-file Covercrypt requests. A KMIP client that sends `CoverCryptBulk` must send `CoverCrypt` with a `BulkData` payload instead. Nothing is persisted with this algorithm, so no data migration or database change is needed; single-file encryption and ciphertexts produced by earlier versions are unchanged and still decrypt.

## Refactor

- `read_bytes_from_files_to_bulk`, `write_bulk_encrypted_data` and `write_bulk_decrypted_data` (`cosmian_kms_client`) now use `BulkData` instead of the bare LEB128 list.

## Testing

- Unit tests assert a single decapsulation per bulk request (one per distinct encapsulation), per-item decryption, rights and AAD failures and truncated items; a server test covers the Encrypt/Decrypt bulk round trip.
- Test vector `non-fips/covercrypt_bulk_encrypt_decrypt`: bulk round trip, empty item, truncated item rejected, and single plaintexts with a `BulkData` prefix or an overlong LEB128 count that round-trip whole.
