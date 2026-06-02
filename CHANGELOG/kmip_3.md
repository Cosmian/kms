# KMIP 3.0 support

## Features

### KMIP 3.0 protocol

- Add full KMIP 3.0 type layer (`crate/kmip/src/kmip_3_0/`) with protocol types, operations,
  attributes, objects, and messages mirroring the KMIP 2.1 structure
- Add KMIP 3.0 XML test vector parsing: all 95 mandatory and 7 optional test vectors now parse
  successfully (`cargo test -p cosmian_kmip -- test_parse_all_kmip_3_0`)
- Add KMIP 3.0 new `OperationEnumeration` values: `Obliterate`, `Deactivate`, `CreateUser`,
  `CreateGroup`, `CreateCredential` (codes `0x003C`–`0x0040`)
- Add KMIP 3.0 new `ObjectType` variants: `DeviceCredential`, `PasswordCredential`, `Group`,
  `User`, `HashedPasswordCredential`, `OneTimePasswordCredential`
- Add KMIP 3.0 new `Tag` enum entries for new attribute tags (`ObjectGroups`, `ObjectTypes`,
  `Constraints`, `Rotate*`, link-shorthand tags, `ObjectClass`)
- Add KMIP 3.0 `ObjectClassEnum` type (`User`, `System`)
- Add KMIP 3.0 link-shorthand `Attribute` enum variants: `NextLink`, `PreviousLink`,
  `CredentialLink`, `GroupLink`, `ObjectClass`
- Add KMIP 3.0 operation structs: `Obliterate`/`ObliterateResponse`, `CreateCredential`/
  `CreateCredentialResponse`, `CreateGroup`/`CreateGroupResponse`, `CreateUser`/`CreateUserResponse`
- Add KMIP 3.0 XML `Name` shorthand transform: `<Name type="TextString" value="X"/>` is
  normalised to a full `Name` structure before parsing
- Add `ProtocolVersion::V30` variant; `extract_items_data` handles KMIP 3.0 messages
- Add bidirectional conversions between `kmip_3_0` and `kmip_2_1` types using TTLV round-trip
  (`crate/kmip/src/kmip_3_0/conversions.rs`)
- Add `KmipFlavor::Kmip3` variant to TTLV binary codec; KMIP 3.0 uses the same binary tag
  table as KMIP 2.1 (`crate/kmip/src/ttlv/ttlv_struct.rs`)
- Add KMIP 3.0 request dispatch in server socket/HTTP message handler: `V30` batch items are
  converted to KMIP 2.1 for processing and converted back in the response
  (`crate/server/src/core/operations/message.rs`)
- Add KMIP 3.0 to the supported protocol versions list returned by `DiscoverVersions`
  (`crate/server/src/core/operations/discover_versions.rs`)
- Add KMIP 3.0 version acceptance in the HTTP/socket route layer
  (`crate/server/src/routes/kmip.rs`)
- Add KMIP 3.0 JSON support on `/kmip` endpoint (Content-Type: `application/json`):
  the endpoint now accepts full `RequestMessage` payloads with protocol version 3.0
- Refactor `handle_ttlv_2_1()` and `handle_ttlv_1_4()` into a single version-generic
  `handle_ttlv_json()` handler parameterized by `(major, minor)`, eliminating duplication
- Add KMIP 3.0 branch to `invalid_response_message()` returning `V30` batch items
- Make `kmip_json()` error fallback version-aware: extracts the KMIP version from the
  request body before dispatching, so error responses match the requested protocol version

## Testing

- Add `test_parse_all_kmip_3_0_mandatory_vectors` — parses all 95 mandatory KMIP 3.0 XML
  interoperability test vectors
- Add `test_parse_all_kmip_3_0_optional_vectors` — parses all 7 optional KMIP 3.0 XML
  interoperability test vectors
- All existing KMIP 1.0, 1.4, and 2.1 XML test vector suites continue to pass (no regressions)
- Add `test_create_get_3_0` — end-to-end integration test: Create (AES-256 symmetric key) +
  Get round-trip using KMIP 3.0 protocol version over the socket server
  (`crate/server/src/tests/ttlv_tests/create_get_3_0.rs`)
- Add `test_create_get_3_0_json` — end-to-end integration test: Create + Get round-trip
  using KMIP 3.0 protocol version over the `/kmip` JSON endpoint
  (`crate/server/src/tests/json_3_0_test.rs`)
- Add `error_response_message_v30` unit test validating V30 error response construction
- Add 7 KMIP 3.0 non-regression test vectors (binary wire format, `kmip_version = [3, 0]`):
  `kmip_3_0_symmetric`, `kmip_3_0_asymmetric`, `kmip_3_0_mac`, `kmip_3_0_hash`,
  `kmip_3_0_discover_versions`, `kmip_3_0_query`, `kmip_3_0_locate_get`
  (`test_data/vectors/fips/integrations/`)
- Add 2 batch-request non-regression test vectors covering `BatchCount > 1` requests:
  `batch_create_get` (JSON, `BatchCount=2`: Create + Query) and `batch_hash_query`
  (binary, `BatchCount=3`: Hash×2 + Query with `BatchOrderOption=true`)
  (`test_data/vectors/fips/kmip_operations/`)
- Remove 3 duplicate test functions (`test_vec_synology_dsm`, `test_vec_veeam`,
  `test_vec_vmware_vcenter`) that were redundant with `test_integration_*` counterparts
- Rewrite `crate/test_kms_server/README.md` with accurate vector counts (220+), full
  directory paths, and new sections for KMIP 3.0 integration vectors and batch vectors

## Bug Fixes

- Fix binary TTLV serialization of `DigitalSignatureAlgorithm`: add `k0::DigitalSignatureAlgorithm`
  to forward and reverse enum lookup tables in `crate/kmip/src/ttlv/enum_lookup.rs` — previously
  the field serialized as integer value `0`, causing Sign operations to fail over binary TTLV

## Refactor

- Make `log_insert` and `store_next_uid` generic over `UniqueIdentifierAccess` trait to support
  both V21 and V30 UID types in XML test helpers
- Convert closures to nested `fn` declarations in `fallback_substitute_with_last_uid*` functions
  to support `impl Trait` parameters (closures cannot use `impl Trait`)
- Move nested `fn` items before statements in enclosing functions (clippy `items_after_statements`)
- Merge `(None, None)` and `(None, Some(_))` match arms in `compare.rs` link comparison
  (clippy `match_same_arms` / `unnested_or_patterns`)
- Add dedicated V30 XML test server (`start_default_test_kms_server_for_v30_xml`) with separate
  sqlite database to avoid object collisions between V21 and V30 test suites
- Add V30 arm to `substitute_locate_response_from_actual` for Locate response UID adoption
- Remove bogus `test_vec_revoke_key` referencing non-existent path
  `test_data/vectors/fips/access_control/revoke`; add missing access_control tests from develop:
  `revoke_key_lifecycle`, `privilege_escalation_self_grant`,
  `privilege_escalation_non_owner_grant`, `privilege_escalation_destroy_without_permission`
- Rebase onto `origin/develop` (incorporates fortigate tests, HSM+KEK, privilege escalation
  vectors, batch vectors, and other develop changes)

## Testing

- Update `rekey_keypair_ec` and `rekey_keypair_rsa` test vectors from negative (expecting failure)
  to positive (expecting success) — `ReKeyKeyPair` is now supported for EC and RSA key pairs
- Add 52 KMIP spec error coverage test vectors (`test_data/vectors/negative/`) covering
  error conditions documented in KMIP v1.0–v3.0 specifications: Item_Not_Found, Object_Not_Found,
  Invalid_Message, Wrong_Key_Lifecycle_State, Invalid_Attribute, Read_Only_Attribute,
  Invalid_Object_Type, Key_Format_Type_Not_Supported across 25 KMIP operations
- Add Python tooling (`scripts/extract_kmip_errors.py`, `scripts/compare_kmip_errors.py`,
  `scripts/generate_error_vectors.py`) for automated KMIP spec error extraction and
  test vector generation
- Fix `sign_with_encrypt_key` and `sign_with_public_key` test vectors: update
  `assert_error_contains` from "no valid private key" to "no valid key" (server message changed)
- Update `crate/test_kms_server/README.md` with new KMIP spec error coverage vectors (366 total)
- Register all 366 test vectors in `vector_runner.rs` — 73 previously unreachable vectors are
  now exercised (KMIP 3.0 integrations, batch requests, recertify, negative spec errors,
  rekey-with-offset-state, HSM resident keys, non-FIPS Covercrypt rekey)
- Remove stale `fips/access_control/revoke` test reference (directory no longer exists)
- Fix 11 negative manifests missing `assert_error_contains` assertions
- Update 7 ReCertify vector manifests to expect "unsupported operation" until ReCertify is
  implemented (positive tests use `allow_failure` for dependent steps)

### Database serialization migration to KMIP 3.0

- Rewrite `crate/server_database/src/versioned_object.rs` with version-tagged serialization:
  objects stored with `KMIP3:` prefix (3.0 JSON), attributes stored as raw 3.0 JSON (no prefix,
  required for SQLite/MySQL `json_extract()` Locate queries)
- Add dual-read deserialization path: legacy 2.1 records read transparently alongside new 3.0
  records (lazy migration — no schema change needed)
- Add `FPE_FF1` to shared `kmip_0::CryptographicAlgorithm` enum so Cosmian FPE extension
  objects serialize correctly through the 2.1→3.0 conversion path
- Add 5 serialization round-trip test vectors (`test_data/vectors/fips/serialization/`):
  create+locate, create+encrypt+decrypt, RSA sign+verify, attributes preservation,
  import+destroy+reimport lifecycle

### XML test infrastructure consolidation

- Remove `crate/clients/clap/src/tests/xml/kmip_1_4/`, `kmip_2_1/`, `kmip_3_0/` directories
  in favor of a unified `versioned/` module with per-version submodules (`kmip_1_4.rs`,
  `kmip_2_1.rs`, `kmip_3_0.rs`)
- Consolidate version-dispatched response comparison into `versioned/compare.rs` with
  `compare_versioned_batch_item()` handling all three KMIP versions via macros
- Consolidate version-dispatched artifact extraction into `versioned/request.rs` with
  `update_cached_artifacts_versioned()` using generic `update_artifacts_from_payload!` macro
- Simplify top-level `xml/compare.rs` and `xml/request.rs` to delegate to the versioned module
- Delete orphaned `xml/kmip.rs` (superseded by per-version test files in `versioned/`)
