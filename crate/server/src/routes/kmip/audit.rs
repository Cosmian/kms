//! Audit-context extraction for KMIP route handlers.
//!
//! These functions peek at the raw TTLV *before* full deserialization and inject
//! `KmipOperationName`, `KmipObjectUid`, and `KmipAlgorithm` into the Actix
//! request extensions so the audit middleware can record them after dispatch.

// Note: Infallibility
//
// All functions in this module are infallible: no `unwrap`, no `expect`, no `?`.
// Missing or unexpected TTLV structure always yields `None` or a fallback string —
// never a panic. A failure here affects only the audit record, not the KMIP response.

use std::borrow::Cow;

use actix_web::{HttpMessage, HttpRequest};
use cosmian_kms_access::audit::AuditResult;
use cosmian_kms_server_database::reexport::cosmian_kmip::{
    kmip_0::kmip_types::{BlockCipherMode, ErrorReason, ResultStatusEnumeration},
    kmip_2_1::kmip_types::{CryptographicAlgorithm, OperationEnumeration},
    ttlv::{TTLV, TTLValue, enum_lookup::lookup_enum_code_for_tag},
};
use cosmian_logger::debug;

use crate::middlewares::{
    BatchItemAuditContext, KmipAlgorithm, KmipBatchOperations, KmipObjectUid, KmipOperationName,
    UserId,
};

/// Reads the variant name of an enumeration field, tolerant of both TTLV wire encodings.
///
/// JSON-decoded TTLVs carry the variant name in `KmipEnumerationVariant::name`, but
/// binary-decoded TTLVs carry only the numeric `value` (the name is empty — the wire
/// format never transmits it). In the binary case the code is resolved through the
/// field's *typed* enum via `resolve` (e.g. `OperationEnumeration::from_repr`). This is
/// unambiguous because the caller statically knows which enum the field holds, so there
/// is no cross-enum code collision (unlike a global reverse table where, e.g., `Create`
/// and `Certificate` share code `0x01`).
fn enum_field_name<'a>(
    fields: &'a [TTLV],
    tag: &str,
    resolve: impl Fn(u32) -> Option<&'static str>,
) -> Option<Cow<'a, str>> {
    let variant = fields.iter().find(|f| f.tag == tag).and_then(|f| {
        if let TTLValue::Enumeration(ev) = &f.value {
            Some(ev)
        } else {
            None
        }
    })?;
    if variant.name.is_empty() {
        resolve(variant.value).map(Cow::Borrowed)
    } else {
        Some(canonical_name(&variant.name, tag))
    }
}

/// The Rust variant name of an enumeration sent by name, so a KMIP Profiles normalized
/// spelling (`SHA_256`, `DES3`) is logged as the name the server uses; an unknown name is
/// logged as sent.
fn canonical_name<'a>(name: &'a str, tag: &str) -> Cow<'a, str> {
    lookup_enum_code_for_tag(name, tag).map_or(Cow::Borrowed(name), |(_, canonical)| {
        Cow::Borrowed(canonical)
    })
}

/// Extracts the specific KMIP operation name from a TTLV for audit purposes.
///
/// * Single-operation requests (e.g. `"Encrypt"`, `"Create"`): returns `ttlv.tag`.
/// * `RequestMessage` (batch): returns `"RequestMessage"` — callers that need
///   per-item operation names should use `extract_batch_audit_contexts` instead.
pub(super) fn extract_kmip_op_from_ttlv(ttlv: &TTLV) -> &str {
    &ttlv.tag
}

/// Extracts per-`BatchItem` audit context from a `RequestMessage` TTLV.
///
/// For each `BatchItem` in the message, extracts:
/// * `operation` — the KMIP operation enum name (e.g. `"Create"`, `"Locate"`)
/// * `object_uid` — `UniqueIdentifier` direct child (absent for Create/CreateKeyPair)
/// * `algorithm` — `CryptographicAlgorithm` from `Attributes` or `CryptographicParameters`
///
/// Infallible: missing or unexpected structure yields `None` fields, never a panic.
/// `result` is `None` until backfilled by `inject_batch_response_contexts`.
pub(super) fn extract_batch_audit_contexts(ttlv: &TTLV) -> Vec<BatchItemAuditContext> {
    batch_items(ttlv)
        .map(|(op_name, payload)| {
            let object_uid = payload
                .and_then(|p| extract_object_uid(p, &op_name, false))
                .map(str::to_owned);
            let algorithm = payload
                .and_then(|p| extract_algorithm(p, &op_name))
                .map(Cow::into_owned);
            BatchItemAuditContext {
                operation: op_name.into_owned(),
                object_uid,
                algorithm,
                result: None,
            }
        })
        .collect()
}

/// The `BatchItem`s of a `RequestMessage` TTLV as (operation name, `RequestPayload`).
///
/// In a batch item the operation fields live under `RequestPayload`, so UID/algorithm
/// extraction must descend into it rather than search the `BatchItem` directly (a single-op
/// TTLV has them as direct children). Items without a readable operation are skipped.
fn batch_items(ttlv: &TTLV) -> impl Iterator<Item = (Cow<'_, str>, Option<&TTLV>)> {
    let items: &[TTLV] = match &ttlv.value {
        TTLValue::Structure(items) => items,
        _ => &[],
    };
    items
        .iter()
        .filter(|item| item.tag == "BatchItem")
        .filter_map(|item| {
            let TTLValue::Structure(fields) = &item.value else {
                return None;
            };
            let op_name = enum_field_name(fields, "Operation", |code| {
                OperationEnumeration::from_repr(code).map(Into::into)
            })?;
            Some((op_name, fields.iter().find(|f| f.tag == "RequestPayload")))
        })
}

/// Operations of one request logged by [`log_request_details`]: a batch is capped so a huge
/// message cannot flood the log.
const MAX_LOGGED_OPERATIONS: usize = 10;

/// The non-secret fields of one request operation, as shown by the debug log.
///
/// This is an allowlist: only the fields below are ever read, by tag name, from the payload.
/// Everything else (data, IV, nonce, AAD, key material, credentials, a field added to KMIP
/// tomorrow, ...) is never looked at, so it cannot reach the log.
struct RequestDetails<'a> {
    operation: Cow<'a, str>,
    unique_identifier: Option<&'a str>,
    algorithm: Option<Cow<'a, str>>,
    block_cipher_mode: Option<Cow<'a, str>>,
}

impl<'a> RequestDetails<'a> {
    fn new(operation: Cow<'a, str>, payload: Option<&'a TTLV>) -> Self {
        Self {
            unique_identifier: payload.and_then(|p| extract_object_uid(p, &operation, false)),
            algorithm: payload.and_then(|p| extract_algorithm(p, &operation)),
            block_cipher_mode: payload.and_then(extract_block_cipher_mode),
            operation,
        }
    }
}

/// `CryptographicParameters → BlockCipherMode` of an operation payload (Encrypt, Decrypt, MAC,
/// Sign, ...), tolerant of both TTLV wire encodings like [`enum_field_name`].
fn extract_block_cipher_mode(payload: &TTLV) -> Option<Cow<'_, str>> {
    let TTLValue::Structure(children) = &payload.value else {
        return None;
    };
    let parameters = children
        .iter()
        .find(|c| c.tag == "CryptographicParameters")?;
    let TTLValue::Structure(fields) = &parameters.value else {
        return None;
    };
    enum_field_name(fields, "BlockCipherMode", |code| {
        BlockCipherMode::from_repr(code).map(Into::into)
    })
}

/// The operations of a request TTLV: every `BatchItem` of a `RequestMessage`, or the single
/// operation itself.
fn request_details(ttlv: &TTLV) -> Vec<RequestDetails<'_>> {
    if ttlv.tag == "RequestMessage" {
        batch_items(ttlv)
            .take(MAX_LOGGED_OPERATIONS)
            .map(|(operation, payload)| RequestDetails::new(operation, payload))
            .collect()
    } else {
        vec![RequestDetails::new(Cow::Borrowed(&*ttlv.tag), Some(ttlv))]
    }
}

/// Longest client-supplied value (characters) kept in a log line.
const MAX_LOGGED_VALUE_CHARS: usize = 128;

/// A client-supplied string made safe to put in a log line: truncated, with every control
/// character, quote, backslash, non-ASCII character and space escaped, so it can neither forge
/// a log line (`\n`) nor split into several tokens.
fn loggable(value: &str) -> String {
    value
        .chars()
        .take(MAX_LOGGED_VALUE_CHARS)
        .flat_map(|c| {
            if c == ' ' {
                "\\x20".chars().collect::<Vec<_>>()
            } else {
                c.escape_default().collect()
            }
        })
        .collect()
}

/// [`loggable`] of an optional value, `None` when absent.
fn loggable_opt(value: Option<&str>) -> String {
    value.map_or_else(|| "None".to_owned(), loggable)
}

/// Debug-logs what a client asked for, one line per operation: the protocol version, the target
/// key, the algorithm and the block cipher mode. Lets a test prove them without a network tap.
/// Only the [`RequestDetails`] allowlist is read: never the data, IV, nonce or any key material.
/// The values come from the unvalidated request, so each one goes through [`loggable`].
pub(super) fn log_request_details(ttlv: &TTLV, user: &UserId, major: i32, minor: i32) {
    if !tracing::enabled!(tracing::Level::DEBUG) {
        return;
    }
    for details in request_details(ttlv) {
        debug!(
            user = user.as_str(),
            "KMIP request [{}] protocol_version={major}.{minor} unique_identifier={} \
             cryptographic_algorithm={} block_cipher_mode={}",
            loggable(&details.operation),
            loggable_opt(details.unique_identifier),
            loggable_opt(details.algorithm.as_deref()),
            loggable_opt(details.block_cipher_mode.as_deref()),
        );
    }
}

/// Depth-first search for the first `TTLV` node with the given tag.
/// Used for response-side extraction where the layout is well-defined.
fn find_ttlv_recursive<'a>(ttlv: &'a TTLV, tag: &str) -> Option<&'a TTLV> {
    if ttlv.tag == tag {
        return Some(ttlv);
    }
    if let TTLValue::Structure(children) = &ttlv.value {
        for child in children {
            if let Some(found) = find_ttlv_recursive(child, tag) {
                return Some(found);
            }
        }
    }
    None
}

/// Extracts the `UniqueIdentifier` for audit purposes from a single-operation TTLV.
///
/// * `is_response = false` — looks for `UniqueIdentifier` as a **direct child** of
///   the operation node (avoids picking up nested UIDs from `Link` structures).
/// * `is_response = true` — used for Create/CreateKeyPair where the server-generated
///   UID only appears in the response TTLV; performs a recursive search.
///
/// Returns `None` for batch (`RequestMessage`) TTLVs; the caller must not pass those.
fn extract_object_uid<'a>(ttlv: &'a TTLV, op_name: &str, is_response: bool) -> Option<&'a str> {
    let text_string = |t: &'a TTLV| {
        if let TTLValue::TextString(s) = &t.value {
            Some(s.as_str())
        } else {
            None
        }
    };
    match op_name {
        op if op.contains('+') => None,
        "Create" if is_response => {
            find_ttlv_recursive(ttlv, "UniqueIdentifier").and_then(text_string)
        }
        "CreateKeyPair" if is_response => find_ttlv_recursive(ttlv, "PrivateKeyUniqueIdentifier")
            .or_else(|| find_ttlv_recursive(ttlv, "UniqueIdentifier"))
            .or_else(|| find_ttlv_recursive(ttlv, "PublicKeyUniqueIdentifier"))
            .and_then(text_string),
        "Create" | "CreateKeyPair" => None,
        _ => {
            if let TTLValue::Structure(children) = &ttlv.value {
                children
                    .iter()
                    .find(|c| c.tag == "UniqueIdentifier")
                    .and_then(text_string)
            } else {
                None
            }
        }
    }
}

/// Extracts the `CryptographicAlgorithm` for audit purposes from a single-operation TTLV.
///
/// * Create / `CreateKeyPair` / Register: algorithm is in `Attributes → CryptographicAlgorithm`.
/// * Encrypt / Decrypt / MAC / Sign / Verify / `SignatureVerify`: algorithm is in
///   `CryptographicParameters → CryptographicAlgorithm`.
///
/// Returns `None` for operations that carry no algorithm information or for batch TTLVs.
fn extract_algorithm<'a>(ttlv: &'a TTLV, op_name: &str) -> Option<Cow<'a, str>> {
    let enum_name = |t: &'a TTLV| {
        if let TTLValue::Enumeration(ev) = &t.value {
            if ev.name.is_empty() {
                // Binary TTLV carries only the numeric code; resolve via the typed enum.
                CryptographicAlgorithm::from_repr(ev.value)
                    .map(|a| Cow::Borrowed(<&'static str>::from(a)))
            } else {
                Some(canonical_name(&ev.name, "CryptographicAlgorithm"))
            }
        } else {
            None
        }
    };
    let child_algo = |parent: &'a TTLV| -> Option<Cow<'a, str>> {
        if let TTLValue::Structure(c) = &parent.value {
            c.iter()
                .find(|t| t.tag == "CryptographicAlgorithm")
                .and_then(enum_name)
        } else {
            None
        }
    };

    match op_name {
        op if op.contains('+') => None,
        "Create" | "Register" => {
            if let TTLValue::Structure(children) = &ttlv.value {
                children
                    .iter()
                    .find(|c| c.tag == "Attributes")
                    .and_then(child_algo)
            } else {
                None
            }
        }
        "CreateKeyPair" => {
            if let TTLValue::Structure(children) = &ttlv.value {
                // KMIP 2.1 uses CommonAttributes / PrivateKeyAttributes / PublicKeyAttributes;
                // KMIP 1.4 uses CommonTemplateAttribute / PrivateKeyTemplateAttribute / PublicKeyTemplateAttribute.
                // In both versions, the algorithm is inside one of these attribute containers.
                children
                    .iter()
                    .find(|c| {
                        matches!(
                            &*c.tag,
                            "CommonAttributes"
                                | "CommonTemplateAttribute"
                                | "PrivateKeyAttributes"
                                | "PrivateKeyTemplateAttribute"
                                | "PublicKeyAttributes"
                                | "PublicKeyTemplateAttribute"
                                | "Attributes"
                        )
                    })
                    .and_then(child_algo)
            } else {
                None
            }
        }
        "Encrypt" | "Decrypt" | "MAC" | "Sign" | "Verify" | "SignatureVerify" => {
            if let TTLValue::Structure(children) = &ttlv.value {
                children
                    .iter()
                    .find(|c| c.tag == "CryptographicParameters")
                    .and_then(child_algo)
            } else {
                None
            }
        }
        _ => None,
    }
}

/// Injects audit extensions into the request.
///
/// * **Batch** (`RequestMessage`): injects `KmipBatchOperations` with one entry per
///   `BatchItem`. The middleware fans these out into separate `AuditEventDraft`s.
/// * **Single-op**: injects `KmipOperationName`, `KmipObjectUid`, `KmipAlgorithm` as before.
///
/// Returns the operation name (tag) for use by `inject_response_uid`.
/// `RefMut` is dropped on return — safe to call before `.await`.
pub(super) fn inject_audit_request(req: &HttpRequest, ttlv: &TTLV) -> String {
    if ttlv.tag == "RequestMessage" {
        let contexts = extract_batch_audit_contexts(ttlv);
        req.extensions_mut().insert(KmipBatchOperations(contexts));
        return "RequestMessage".to_owned();
    }
    let op_name = extract_kmip_op_from_ttlv(ttlv);
    let mut ext = req.extensions_mut();
    ext.insert(KmipOperationName(op_name.to_owned()));
    if let Some(uid) = extract_object_uid(ttlv, op_name, false) {
        ext.insert(KmipObjectUid(uid.to_owned()));
    }
    if let Some(algo) = extract_algorithm(ttlv, op_name) {
        ext.insert(KmipAlgorithm(algo.into_owned()));
    }
    op_name.to_owned()
}

/// Iterates the `BatchItem` children of a `ResponseMessage` and per-item backfills:
/// * `object_uid` for `Create`/`CreateKeyPair` items (server-generated UID)
/// * `result` from the item's `ResultStatus`/`ResultReason`
///
/// Correlation is by position (index). When `BatchErrorContinuationOption` is used,
/// the server may omit failed items from the response — in that case trailing items
/// will not be backfilled. `UniqueBatchItemID` correlation is a future improvement.
pub(super) fn backfill_batch_results(items: &mut [BatchItemAuditContext], response_ttlv: &TTLV) {
    let TTLValue::Structure(children) = &response_ttlv.value else {
        return;
    };
    let response_items = children.iter().filter(|c| c.tag == "BatchItem");
    for (ctx, resp_item) in items.iter_mut().zip(response_items) {
        let TTLValue::Structure(fields) = &resp_item.value else {
            continue;
        };
        // Backfill UID for Create/CreateKeyPair from response
        if ctx.object_uid.is_none() {
            if ctx.operation == "Create" {
                ctx.object_uid = find_ttlv_recursive(resp_item, "UniqueIdentifier").and_then(|t| {
                    if let TTLValue::TextString(s) = &t.value {
                        Some(s.clone())
                    } else {
                        None
                    }
                });
            } else if ctx.operation == "CreateKeyPair" {
                ctx.object_uid = find_ttlv_recursive(resp_item, "PrivateKeyUniqueIdentifier")
                    .or_else(|| find_ttlv_recursive(resp_item, "UniqueIdentifier"))
                    .or_else(|| find_ttlv_recursive(resp_item, "PublicKeyUniqueIdentifier"))
                    .and_then(|t| {
                        if let TTLValue::TextString(s) = &t.value {
                            Some(s.clone())
                        } else {
                            None
                        }
                    });
            }
        }
        // Backfill per-item result from ResultStatus/ResultReason
        let result_status = enum_field_name(fields, "ResultStatus", |code| {
            ResultStatusEnumeration::from_repr(code).map(Into::into)
        });
        ctx.result = match result_status.as_deref() {
            Some("Success" | "OperationPending" | "OperationUndone") => Some(AuditResult::Success),
            Some(status) => {
                let reason = enum_field_name(fields, "ResultReason", |code| {
                    ErrorReason::from_repr(code).map(Into::into)
                })
                .map(Cow::into_owned)
                .or_else(|| {
                    fields
                        .iter()
                        .find(|f| f.tag == "ResultMessage")
                        .and_then(|f| {
                            if let TTLValue::TextString(s) = &f.value {
                                Some(s.clone())
                            } else {
                                None
                            }
                        })
                })
                .unwrap_or_else(|| status.to_owned());
                Some(AuditResult::Failure(reason))
            }
            None => None,
        };
    }
}

/// Backfills `KmipObjectUid` from the response TTLV for `Create` / `CreateKeyPair`,
/// where the UID is server-generated and absent from the request.
///
/// For **batch** requests (`KmipBatchOperations` present), see [`backfill_batch_results`].
pub(super) fn inject_response_uid(req: &HttpRequest, response_ttlv: &TTLV, op_name: &str) {
    // Batch path
    if op_name == "RequestMessage" {
        let mut ext = req.extensions_mut();
        let Some(batch_ops) = ext.get_mut::<KmipBatchOperations>() else {
            return;
        };
        backfill_batch_results(&mut batch_ops.0, response_ttlv);
        return;
    }

    // Single-op path — backfill UID for Create/CreateKeyPair
    if (op_name == "Create" || op_name == "CreateKeyPair")
        && req.extensions().get::<KmipObjectUid>().is_none()
        && let Some(uid) = extract_object_uid(response_ttlv, op_name, true)
    {
        req.extensions_mut().insert(KmipObjectUid(uid.to_owned()));
    }
}
#[cfg(test)]
mod extraction_tests {
    use cosmian_kms_server_database::reexport::cosmian_kmip::ttlv::{
        KmipEnumerationVariant, TTLV, TTLValue,
    };

    use super::{
        MAX_LOGGED_OPERATIONS, MAX_LOGGED_VALUE_CHARS, extract_algorithm, extract_object_uid,
        find_ttlv_recursive, loggable, loggable_opt, request_details,
    };

    fn text(tag: &str, value: &str) -> TTLV {
        TTLV {
            tag: tag.to_owned().into(),
            value: TTLValue::TextString(value.to_owned()),
        }
    }

    fn enumv(tag: &str, name: &str) -> TTLV {
        TTLV {
            tag: tag.to_owned().into(),
            value: TTLValue::Enumeration(KmipEnumerationVariant {
                value: 0,
                name: name.to_owned().into(),
            }),
        }
    }

    fn structure(tag: &str, children: Vec<TTLV>) -> TTLV {
        TTLV {
            tag: tag.to_owned().into(),
            value: TTLValue::Structure(children),
        }
    }

    /// Create request: no UID in request, algorithm extracted from Attributes.
    #[test]
    fn create_request_no_uid_has_algorithm() {
        let ttlv = structure(
            "Create",
            vec![
                enumv("ObjectType", "SymmetricKey"),
                structure("Attributes", vec![enumv("CryptographicAlgorithm", "AES")]),
            ],
        );
        assert_eq!(extract_object_uid(&ttlv, "Create", false), None);
        assert_eq!(extract_algorithm(&ttlv, "Create").as_deref(), Some("AES"));
    }

    /// Encrypt request: UID from direct child, algorithm from `CryptographicParameters`.
    #[test]
    fn encrypt_request_extracts_uid_and_algorithm() {
        let ttlv = structure(
            "Encrypt",
            vec![
                text("UniqueIdentifier", "my-key-id"),
                structure(
                    "CryptographicParameters",
                    vec![enumv("CryptographicAlgorithm", "AES")],
                ),
            ],
        );
        assert_eq!(
            extract_object_uid(&ttlv, "Encrypt", false),
            Some("my-key-id")
        );
        assert_eq!(extract_algorithm(&ttlv, "Encrypt").as_deref(), Some("AES"));
    }

    /// Get request: UID from direct child, no algorithm.
    #[test]
    fn get_request_extracts_uid_no_algorithm() {
        let ttlv = structure("Get", vec![text("UniqueIdentifier", "key-abc")]);
        assert_eq!(extract_object_uid(&ttlv, "Get", false), Some("key-abc"));
        assert_eq!(extract_algorithm(&ttlv, "Get"), None);
    }
    /// Create response: recursive search finds the server-generated UID.
    #[test]
    fn create_response_extracts_uid_recursively() {
        let ttlv = structure(
            "CreateResponse",
            vec![
                text("UniqueIdentifier", "server-gen-uid"),
                enumv("ObjectType", "SymmetricKey"),
            ],
        );
        assert_eq!(
            extract_object_uid(&ttlv, "Create", true),
            Some("server-gen-uid")
        );
    }

    /// Batch op names ('+'-joined): both extractors return None.
    #[test]
    fn batch_op_name_returns_none() {
        let ttlv = structure("RequestMessage", vec![text("UniqueIdentifier", "some-id")]);
        assert_eq!(extract_object_uid(&ttlv, "Create+Encrypt", false), None);
        assert_eq!(extract_algorithm(&ttlv, "Create+Encrypt"), None);
    }
    /// Regression: a UID nested inside a Link structure must NOT be returned
    /// for a direct-child-only search (e.g. on a Get response containing a link).
    #[test]
    fn nested_link_uid_not_leaked() {
        let ttlv = structure(
            "GetResponse",
            vec![structure(
                "Attributes",
                vec![structure(
                    "Link",
                    vec![text("UniqueIdentifier", "linked-key-id")],
                )],
            )],
        );
        assert_eq!(extract_object_uid(&ttlv, "GetResponse", false), None);
    }

    /// `find_ttlv_recursive`: basic depth-first traversal.
    #[test]
    fn recursive_find_traverses_deeply() {
        let ttlv = structure(
            "Root",
            vec![structure(
                "Level1",
                vec![structure("Level2", vec![text("Target", "found")])],
            )],
        );
        let found = find_ttlv_recursive(&ttlv, "Target");
        assert!(matches!(found, Some(node) if node.tag == "Target"));
    }

    /// Batch with two items → two contexts with correct operation names.
    #[test]
    fn extract_batch_contexts_two_items() {
        use super::extract_batch_audit_contexts;
        let batch = structure(
            "RequestMessage",
            vec![
                structure(
                    "BatchItem",
                    vec![
                        enumv("Operation", "Create"),
                        structure("Attributes", vec![]),
                    ],
                ),
                structure("BatchItem", vec![enumv("Operation", "Locate")]),
            ],
        );
        let contexts = extract_batch_audit_contexts(&batch);
        assert_eq!(contexts.len(), 2);
        assert_eq!(contexts[0].operation, "Create");
        assert_eq!(contexts[1].operation, "Locate");
    }

    /// `BatchItem` with a `UniqueIdentifier` under `RequestPayload` → context has `object_uid`.
    #[test]
    fn extract_batch_contexts_includes_uid() {
        use super::extract_batch_audit_contexts;
        let batch = structure(
            "RequestMessage",
            vec![structure(
                "BatchItem",
                vec![
                    enumv("Operation", "Encrypt"),
                    structure("RequestPayload", vec![text("UniqueIdentifier", "key-abc")]),
                ],
            )],
        );
        let contexts = extract_batch_audit_contexts(&batch);
        assert_eq!(contexts.len(), 1);
        assert_eq!(contexts[0].object_uid.as_deref(), Some("key-abc"));
    }

    /// KMIP Profiles JSON input (hex tags, normalized enumeration names) is logged with the
    /// names the server uses.
    #[test]
    fn extract_batch_contexts_from_profiles_json() {
        use super::extract_batch_audit_contexts;
        let batch: TTLV = serde_json::from_value(serde_json::json!({
            "tag": "RequestMessage", "value": [{"tag": "0x42000F", "value": [
                {"tag": "0x42005C", "type": "Enumeration", "value": "Create"},
                {"tag": "RequestPayload", "value": [
                    {"tag": "ObjectType", "type": "Enumeration", "value": "SymmetricKey"},
                    {"tag": "Attributes", "value": [
                        {"tag": "0x420028", "type": "Enumeration", "value": "DES3"}
                    ]}
                ]}
            ]}]
        }))
        .unwrap();
        let contexts = extract_batch_audit_contexts(&batch);
        assert_eq!(contexts.len(), 1);
        assert_eq!(contexts[0].operation, "Create");
        assert_eq!(contexts[0].algorithm.as_deref(), Some("THREE_DES"));
    }

    /// `RequestMessage` with no `BatchItem` children → empty vec.
    #[test]
    fn extract_batch_contexts_empty_batch() {
        use super::extract_batch_audit_contexts;
        let batch = structure("RequestMessage", vec![]);
        assert!(extract_batch_audit_contexts(&batch).is_empty());
    }

    /// An Encrypt batch item as the binary decoder produces it: enumerations carry only their
    /// numeric code (AES = 3, GCM = 9), the key id is a direct child of the payload.
    fn binary_encrypt_item(key_id: &str) -> TTLV {
        let coded = |tag: &str, value: u32| TTLV {
            tag: tag.to_owned().into(),
            value: TTLValue::Enumeration(KmipEnumerationVariant {
                value,
                name: String::new().into(),
            }),
        };
        structure(
            "BatchItem",
            vec![
                coded("Operation", 0x1F),
                structure(
                    "RequestPayload",
                    vec![
                        text("UniqueIdentifier", key_id),
                        structure(
                            "CryptographicParameters",
                            vec![
                                coded("CryptographicAlgorithm", 3),
                                coded("BlockCipherMode", 9),
                            ],
                        ),
                    ],
                ),
            ],
        )
    }

    /// The debug log shows the key, the algorithm and the mode of every operation, for named
    /// (JSON) and numeric (binary) enumerations alike.
    #[test]
    fn request_details_report_key_algorithm_and_mode() {
        let batch = structure("RequestMessage", vec![binary_encrypt_item("wrapping-key")]);
        let details = request_details(&batch);
        assert_eq!(details.len(), 1);
        assert_eq!(details[0].operation, "Encrypt");
        assert_eq!(details[0].unique_identifier, Some("wrapping-key"));
        assert_eq!(details[0].algorithm.as_deref(), Some("AES"));
        assert_eq!(details[0].block_cipher_mode.as_deref(), Some("GCM"));

        let single = structure(
            "Decrypt",
            vec![
                text("UniqueIdentifier", "k2"),
                structure(
                    "CryptographicParameters",
                    vec![
                        enumv("CryptographicAlgorithm", "AES"),
                        enumv("BlockCipherMode", "CBC"),
                    ],
                ),
            ],
        );
        let details = request_details(&single);
        assert_eq!(details[0].operation, "Decrypt");
        assert_eq!(details[0].unique_identifier, Some("k2"));
        assert_eq!(details[0].block_cipher_mode.as_deref(), Some("CBC"));
    }

    /// A batch is capped so one message cannot flood the log.
    #[test]
    fn request_details_are_capped() {
        let items = (0..MAX_LOGGED_OPERATIONS + 5)
            .map(|_| binary_encrypt_item("k"))
            .collect();
        assert_eq!(
            request_details(&structure("RequestMessage", items)).len(),
            MAX_LOGGED_OPERATIONS
        );
    }

    /// A client-chosen key id or enum name must not forge a log line or split a token.
    #[test]
    fn loggable_escapes_line_breaks_quotes_and_spaces() {
        let forged = "k\nKMIP request [Encrypt] user=\"openbao\"\r\t";
        let shown = loggable(forged);
        assert!(!shown.contains(['\n', '\r', '\t', ' ']), "{shown}");
        assert_eq!(
            shown,
            "k\\nKMIP\\x20request\\x20[Encrypt]\\x20user=\\\"openbao\\\"\\r\\t"
        );
        assert_eq!(loggable("AES"), "AES");
        assert_eq!(loggable_opt(None), "None");
    }

    /// A huge client-supplied value is truncated.
    #[test]
    fn loggable_truncates_long_values() {
        assert_eq!(
            loggable(&"a".repeat(MAX_LOGGED_VALUE_CHARS * 100)).len(),
            MAX_LOGGED_VALUE_CHARS
        );
    }
}
