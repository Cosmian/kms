# Changelog — feat/kmip-version-traits

## Features

- Add KMIP version-generic trait system (`KmipVersion`, `KmipOps`, 26 per-operation trait pairs) in `crate/kmip/src/kmip_traits/`
- Add KMIP operation support tables per protocol version (1.0–3.0) with minor-version gating (`is_operation_supported`, not yet enforced by the server: the tables lack develop's newer operations)
- Add versioned JSON routes for all supported versions: `/kmip/1_0` through `/kmip/3_0`
- Implement `KmipVersion` and `KmipOps` for `Kmip1`, `Kmip2`, and `Kmip3` version structs
- Implement all 26 operation traits on `kmip_2_1` wire types (`impl_operations_v2.rs`)
- Implement `KmipAttributes` trait on `kmip_2_1::Attributes` and `kmip_1_4::TemplateAttribute`
- Implement `KmipObject` trait on `kmip_2_1::Object`
- Add cross-version `UniqueIdentifier` conversions (`kmip_0` ↔ `kmip_2_1`)
- Add `impl_kmip_ops!` and `impl_kmip_version!` macros to eliminate repetitive trait impls
- Add `kmip_versioned_route!` macro for route handler generation
- Add `KmipOperationMeta` trait for compile-time version lifecycle annotations
- Add `#[derive(KmipOperation)]` proc macro with `#[kmip(name, since, removed_in)]` attributes
- Add `--kmip-version` CLI flag and `CKMS_KMIP_VERSION` env var to select the target KMIP endpoint
- Add `kmip_version` field to `KmsClientConfig` for client-side version routing
- Annotate all 31 KMIP operation request structs with `#[derive(KmipOperation)]` and version lifecycle metadata

## Bug Fixes

- Fix `ConfigurableKEMSecretKey`/`ConfigurableKEMPublicKey` format types missing from ByteString deserialization dispatch in `KeyMaterialDeserializer` — caused hybrid PQC KEM keys to fail TTLV round-trip during database storage (both KMIP 2.1 and 3.0)
- Fix empty `Vec<Name>` TTLV serialization producing invalid structure — `name: Some(vec![])` after `DeleteAttribute` caused "missing field 'NameValue'" error during object persistence; added `skip_serializing_if` guards on `name`, `link`, and `vendor_attributes` fields
- Fix KMIP 3.0 binary TTLV: use the KMIP 3.0 tag table (`NextLink`, `PreviousLink`, `CredentialLink`, `GroupLink`, `ObjectClass` codes from kmip-spec-v3.0-csd01) instead of the 2.1 table, so 3.0-only attributes encode
- Restore the KMIP 3.0 ID Placeholder for 3.0 request items only (the TTLV conversion turned the enumeration into text)

## Refactor

- Port the KMIP 3.0 data model to the `kmip_2_1` changes of develop (boxed variants, `Interval`, `Vec<Digest>`, rotation fields, `RNGParameters` serde names, `DRBGAlgorithm`...) so 2.1 ↔ 3.0 conversion is lossless; add a 2.1→3.0→2.1 round-trip test
- Objects and attributes stay stored as `kmip_2_1` JSON: `KMIP3:`-prefixed rows written by earlier previews are still read, nothing is written through the 3.0 types (the conversion cannot carry 2.1-only fields such as `RotateAutomatic`)

## Testing

- Run the KMIP 3.0 XML vectors through develop's checked runner (`run_vectors_checked`, dedicated 3.0 server) with `-30` entries in `deviations.rs` mirroring the 2.1 ones
- `test_integration_kmip_3_0_asymmetric` is non-FIPS only: its ECDH key uses the KeyAgreement mask, refused in FIPS mode

## Rebase notes

- Dropped in the rebase onto develop: `versioned.rs` and `versioned_dispatch!` (dead code that clippy-all forbids; still in the stash `pre-rebase-wip`), the live use of `dispatch_versioned` (the support tables lack many operations and have wrong `since` values, so gating the live path rejected CreateSplitKey/JoinSplitKey), and the stale docs-script/mkdocs/`start_kms_server.rs` edits
- Open 3.0 interop issue: the Cosmian rotate tags of the 2.1 `Tag` enum (0x42016A–0x420170) are tags the 3.0 spec assigns to other items; over 3.0 binary they need vendor-range codes
- 3.0 binary uses the 3.0 `Tag` table only: tags develop added to the 2.1 table (vendor, ticket, constraint, sensitivity tags) are not in it yet
- The 3.0 column of the KMIP support tables marks as ❌ the operations the 3.0 types do not model (Create/Join Split Key, Re-certify, Login, Logout, Get/Set Constraints); `update_readme_kmip.py` would show ✅ for them
