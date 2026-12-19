use std::path::PathBuf;

use actix_web::{
    http::StatusCode,
    test::{self as actix_test, call_service},
};
use cosmian_kms_access::audit::{AuditResult, to_cef_line, verify_chain_link, verify_event};
use cosmian_kms_server_database::reexport::cosmian_kmip::{
    kmip_0::{
        kmip_messages::{
            RequestMessage, RequestMessageBatchItemVersioned, RequestMessageHeader,
            ResponseMessage, ResponseMessageBatchItemVersioned,
        },
        kmip_types::{BlockCipherMode, ProtocolVersion, ResultStatusEnumeration},
    },
    kmip_2_1::{
        extra::tagging::{EMPTY_TAGS, VENDOR_ID_COSMIAN},
        kmip_messages::RequestMessageBatchItem,
        kmip_operations::{Decrypt, Encrypt, Operation},
        kmip_types::{CryptographicAlgorithm, CryptographicParameters, UniqueIdentifier},
        requests::symmetric_key_create_request,
    },
    ttlv::{KmipFlavor, to_ttlv},
};
use cosmian_logger::log_init;

use crate::{
    config::AuditFailureMode,
    core::{ObjectHandle, audit::AuditStore},
    result::KResult,
    tests::test_utils::{self, post_2_1, post_kmip_binary, post_kmip_json},
};

fn temp_path(label: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "kms_audit_e2e_{}_{label}.jsonl",
        std::process::id()
    ))
}

/// End-to-end audit chain test.
///
/// Sends five KMIP operations through a live in-process KMS with `AuditMiddleware`
/// wired in, then reads the resulting JSONL file and verifies:
///  * Six events were recorded:
///    [0] Create, [1] Encrypt, [2] Decrypt-failure,
///    [3] batch-Create, [4] batch-Locate  ← two events from one `RequestMessage`
///    [5] standalone-Locate
///  * Per-item operation names, results, and `object_uid` are correct.
///  * Events [3] and [4] share the same `request_id` (same batch).
///  * Event [3]'s `request_id` differs from event [0]'s (different HTTP requests).
///  * All single-op events carry a `request_id`.
///  * The hash chain is intact (`verify_event` + `verify_chain_link`).
///  * Every event produces a well-formed CEF line (`to_cef_line`).
#[tokio::test]
async fn audit_records_create_encrypt_failure_and_batch() -> KResult<()> {
    log_init(option_env!("RUST_LOG"));

    let path = temp_path("e2e_chain");
    let store = AuditStore::start(&path, 128).expect("cannot start audit store");
    let (app, _kms) =
        test_utils::test_app_with_audit(store.clone(), AuditFailureMode::default()).await;
    let fut = async {
        // 1. Create AES-256-GCM key (FIPS-approved)
        let create_request = symmetric_key_create_request(
            VENDOR_ID_COSMIAN,
            None,
            256,
            CryptographicAlgorithm::AES,
            EMPTY_TAGS,
            false,
            None,
        )?;
        let create_response: cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::kmip_operations::CreateResponse =
            post_2_1(&app, create_request).await?;
        let uid = create_response.unique_identifier;

        // 2. Encrypt with the created key (AES-GCM)
        let encrypt_request = Encrypt {
            unique_identifier: Some(uid.clone()),
            cryptographic_parameters: Some(CryptographicParameters {
                cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
                block_cipher_mode: Some(BlockCipherMode::GCM),
                ..CryptographicParameters::default()
            }),
            data: Some(b"hello audit".to_vec().into()),
            ..Default::default()
        };
        let _enc_resp: cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::kmip_operations::EncryptResponse =
            post_2_1(&app, encrypt_request).await?;

        // 3. Decrypt with a non-existent key → OperationFailed (Failure event)
        let bad_uid =
            UniqueIdentifier::TextString("00000000-0000-0000-0000-000000000000".to_owned());
        let decrypt_request = cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::kmip_operations::Decrypt {
            unique_identifier: Some(bad_uid),
            data: Some(b"ciphertext".to_vec()),
            ..Default::default()
        };
        // Failure is expected; ignore the Err
        drop(
            post_2_1::<_, _, cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::kmip_operations::DecryptResponse, _>(
                &app,
                decrypt_request,
            )
            .await,
        );

        // 4. Batch: Create + Locate in one RequestMessage
        let batch_create = symmetric_key_create_request(
            VENDOR_ID_COSMIAN,
            None,
            256,
            CryptographicAlgorithm::AES,
            EMPTY_TAGS,
            false,
            None,
        )?;
        let batch_request = RequestMessage {
            request_header: RequestMessageHeader {
                protocol_version: ProtocolVersion {
                    protocol_version_major: 2,
                    protocol_version_minor: 1,
                },
                maximum_response_size: Some(9999),
                batch_count: 2,
                ..Default::default()
            },
            batch_item: vec![
                RequestMessageBatchItemVersioned::V21(Box::new(RequestMessageBatchItem::new(
                    Operation::Create(Box::new(batch_create)),
                ))),
                RequestMessageBatchItemVersioned::V21(Box::new(RequestMessageBatchItem::new(
                    Operation::Locate(Box::default()),
                ))),
            ],
        };
        let _batch_resp = post_kmip_json(&app, &batch_request).await?;

        // 5. Standalone Locate → ensures a single-op "Locate" operation also appears
        //    in the audit log (not just as part of a batch "Create+Locate").
        let locate_request =
            cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::kmip_operations::Locate::default();
        let _locate_resp: cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::kmip_operations::LocateResponse =
            post_2_1(&app, locate_request).await?;

        Ok::<UniqueIdentifier, crate::error::KmsError>(uid)
    };

    let uid = Box::pin(fut).await?;

    // Deterministic drain barrier instead of a fixed sleep: once flush()
    // returns, every enqueued event has been written (and synced).
    store.flush().await;

    // Parse and validate the audit log
    let file = std::fs::File::open(&path).expect("audit file not created");
    let events: Vec<cosmian_kms_access::audit::AuditEvent> =
        std::io::BufRead::lines(std::io::BufReader::new(file))
            .filter_map(|l| {
                let l = l.unwrap();
                if l.trim().is_empty() {
                    None
                } else {
                    Some(serde_json::from_str(&l).unwrap())
                }
            })
            .collect();

    assert_eq!(
        events.len(),
        6,
        "expected 6 audit events, got {}",
        events.len()
    );

    // Operation names
    assert_eq!(events[0].operation, "Create", "event 0");
    assert_eq!(events[1].operation, "Encrypt", "event 1");
    assert_eq!(events[2].operation, "Decrypt", "event 2");
    assert_eq!(events[3].operation, "Create", "event 3 (batch-Create)");
    assert_eq!(events[4].operation, "Locate", "event 4 (batch-Locate)");
    assert_eq!(events[5].operation, "Locate", "event 5 (standalone)");

    // Results
    assert_eq!(
        events[0].result,
        AuditResult::Success,
        "event 0 should be Success"
    );
    assert_eq!(
        events[1].result,
        AuditResult::Success,
        "event 1 should be Success"
    );
    assert!(
        matches!(&events[2].result, AuditResult::Failure(_)),
        "event 2 should be Failure, got {:?}",
        events[2].result
    );
    assert_eq!(
        events[3].result,
        AuditResult::Success,
        "event 3 should be Success"
    );
    assert_eq!(
        events[4].result,
        AuditResult::Success,
        "event 4 should be Success"
    );
    assert_eq!(
        events[5].result,
        AuditResult::Success,
        "event 5 (standalone Locate) should be Success"
    );

    // Object UIDs: Create fills it from the response; Encrypt/Decrypt read it from the request
    let uid_str = uid.to_string();
    assert_eq!(
        events[0].object_uid.as_deref(),
        Some(uid_str.as_str()),
        "event 0 uid"
    );
    assert_eq!(
        events[1].object_uid.as_deref(),
        Some(uid_str.as_str()),
        "event 1 uid"
    );
    assert_eq!(
        events[2].object_uid.as_deref(),
        Some("00000000-0000-0000-0000-000000000000"),
        "event 2 uid"
    );
    // batch-Create: UID backfilled from the response
    assert!(
        events[3].object_uid.is_some(),
        "event 3 (batch-Create) should have a uid"
    );

    // request_id: batch items [3] and [4] share the same request_id
    assert!(
        events[3].request_id.is_some(),
        "event 3 must have request_id"
    );
    assert!(
        events[4].request_id.is_some(),
        "event 4 must have request_id"
    );
    assert_eq!(
        events[3].request_id, events[4].request_id,
        "batch items share the same request_id"
    );
    assert_ne!(
        events[3].request_id, events[0].request_id,
        "different HTTP requests must have different request_ids"
    );
    // All single-op events carry a request_id
    for (i, ev) in events.iter().enumerate() {
        assert!(
            ev.request_id.is_some(),
            "event {i} should have a request_id"
        );
    }

    // Hash chain integrity
    let mut prev = None;
    for ev in &events {
        assert!(
            verify_event(ev),
            "hash integrity failed for event id={}",
            ev.id
        );
        assert!(
            verify_chain_link(ev, prev),
            "chain link broken at event id={}",
            ev.id
        );
        prev = Some(ev);
    }

    // Client IP is None under actix_web::test (no real TCP peer).
    // This documents the test-harness limitation: `peer_addr()` returns None,
    // so `extract_client_ip` falls back to None. Real deployments with TLS/TCP
    // will populate this field. This assertion locks in the current behaviour
    // so a future refactor doesn't claim to test client_ip capture without it actually working.
    for ev in &events {
        assert!(
            ev.client_ip.is_none(),
            "actix_web::test has no peer_addr; client_ip must be None for event id={}",
            ev.id
        );
    }

    // CEF output sanity — every event must produce a valid CEF line
    for ev in &events {
        let cef = to_cef_line(ev, "test");
        assert!(
            cef.starts_with("CEF:0|Cosmian|KMS|test|"),
            "unexpected CEF header for event id={}: {cef}",
            ev.id
        );
        // Events with request_id must include devicePayloadId (standard CEF key)
        if ev.request_id.is_some() {
            assert!(
                cef.contains("devicePayloadId="),
                "CEF missing devicePayloadId for event id={}: {cef}",
                ev.id
            );
        }
    }

    Ok(())
}

/// Wraps a single KMIP `Operation` in a `RequestMessage`.
///
/// Binary TTLV requests always deserialize as a `RequestMessage` server-side
/// (`handle_ttlv_bytes_inner` calls `from_ttlv::<RequestMessage>` unconditionally),
/// unlike `/kmip/2_1` which accepts a bare operation TTLV. So every binary request
/// in this test, even a "single" one, has to go through this wrapper.
fn single_op_message(op: Operation) -> RequestMessage {
    RequestMessage {
        request_header: RequestMessageHeader {
            protocol_version: ProtocolVersion {
                protocol_version_major: 2,
                protocol_version_minor: 1,
            },
            batch_count: 1,
            ..Default::default()
        },
        batch_item: vec![RequestMessageBatchItemVersioned::V21(Box::new(
            RequestMessageBatchItem::new(op),
        ))],
    }
}

/// Extracts the `unique_identifier` from a `CreateResponse` in the first batch item.
fn created_uid(response: &ResponseMessage) -> UniqueIdentifier {
    let ResponseMessageBatchItemVersioned::V21(item) = &response.batch_item[0] else {
        panic!("expected a V21 response batch item");
    };
    let Some(Operation::CreateResponse(create_response)) = &item.response_payload else {
        panic!(
            "expected a CreateResponse payload, got {:?}",
            item.response_payload
        );
    };
    create_response.unique_identifier.clone()
}

/// End-to-end audit test over the binary TTLV wire format (`application/octet-stream`),
/// the encoding used by native KMIP clients (HSMs, other vendors' libraries) rather
/// than the JSON convenience endpoints. Mirrors
/// `audit_records_create_encrypt_failure_and_batch` step for step, so `SEC-01`
/// (binary responses never reached `inject_response_uid`) is covered for both
/// single-op and batch object UIDs.
///
/// Every binary KMIP request is wire-tagged `RequestMessage` (even a "single" op),
/// so it always goes through the batch fan-out path in `AuditMiddleware`. That path
/// derives each item's `AuditResult` from the KMIP response's `ResultStatus`, not
/// from the (always-200) HTTP status of `kmip_binary`. Before the `SEC-01` fix,
/// `inject_response_uid` was never called for binary, so that per-item result was
/// never backfilled and every binary event silently fell back to the generic
/// HTTP-200-derived `Success`, even for a request whose KMIP payload failed. The
/// `events[2]` assertion below (`Decrypt` with a bogus UID) is what would have
/// caught that: the result must be `Failure`, not `Success`.
#[tokio::test]
async fn audit_records_binary_create_encrypt_failure_and_batch() -> KResult<()> {
    log_init(option_env!("RUST_LOG"));

    let path = temp_path("e2e_chain_binary");
    let store = AuditStore::start(&path, 128).expect("cannot start audit store");
    let (app, _kms) =
        test_utils::test_app_with_audit(store.clone(), AuditFailureMode::default()).await;
    let fut = async {
        // 1. Create AES-256-GCM key (FIPS-approved), sent as binary TTLV.
        let create_request = symmetric_key_create_request(
            VENDOR_ID_COSMIAN,
            None,
            256,
            CryptographicAlgorithm::AES,
            EMPTY_TAGS,
            false,
            None,
        )?;
        let create_response = post_kmip_binary(
            &app,
            &single_op_message(Operation::Create(Box::new(create_request))),
            KmipFlavor::Kmip2,
        )
        .await?;
        let uid = created_uid(&create_response);

        // 2. Encrypt with the created key (AES-GCM)
        let encrypt_request = Encrypt {
            unique_identifier: Some(uid.clone()),
            cryptographic_parameters: Some(CryptographicParameters {
                cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
                block_cipher_mode: Some(BlockCipherMode::GCM),
                ..CryptographicParameters::default()
            }),
            data: Some(b"hello audit binary".to_vec().into()),
            ..Default::default()
        };
        let _encrypt_response = post_kmip_binary(
            &app,
            &single_op_message(Operation::Encrypt(Box::new(encrypt_request))),
            KmipFlavor::Kmip2,
        )
        .await?;

        // 3. Decrypt with a non-existent key → the response batch item carries
        //    ResultStatus = OperationFailed, but the HTTP status is still 200.
        let bad_uid =
            UniqueIdentifier::TextString("00000000-0000-0000-0000-000000000000".to_owned());
        let decrypt_request = Decrypt {
            unique_identifier: Some(bad_uid),
            data: Some(b"ciphertext".to_vec()),
            ..Default::default()
        };
        let decrypt_response = post_kmip_binary(
            &app,
            &single_op_message(Operation::Decrypt(Box::new(decrypt_request))),
            KmipFlavor::Kmip2,
        )
        .await?;
        let ResponseMessageBatchItemVersioned::V21(decrypt_item) = &decrypt_response.batch_item[0]
        else {
            panic!("expected a V21 response batch item");
        };
        assert_ne!(
            decrypt_item.result_status,
            ResultStatusEnumeration::Success,
            "decrypting with a bogus uid should fail at the KMIP level"
        );

        // 4. Batch: Create + Locate in one RequestMessage
        let batch_create = symmetric_key_create_request(
            VENDOR_ID_COSMIAN,
            None,
            256,
            CryptographicAlgorithm::AES,
            EMPTY_TAGS,
            false,
            None,
        )?;
        let batch_request = RequestMessage {
            request_header: RequestMessageHeader {
                protocol_version: ProtocolVersion {
                    protocol_version_major: 2,
                    protocol_version_minor: 1,
                },
                maximum_response_size: Some(9999),
                batch_count: 2,
                ..Default::default()
            },
            batch_item: vec![
                RequestMessageBatchItemVersioned::V21(Box::new(RequestMessageBatchItem::new(
                    Operation::Create(Box::new(batch_create)),
                ))),
                RequestMessageBatchItemVersioned::V21(Box::new(RequestMessageBatchItem::new(
                    Operation::Locate(Box::default()),
                ))),
            ],
        };
        let _batch_resp = post_kmip_binary(&app, &batch_request, KmipFlavor::Kmip2).await?;

        // 5. Standalone Locate → ensures a single-op "Locate" operation also appears
        //    in the audit log (not just as part of a batch "Create+Locate").
        let _locate_resp = post_kmip_binary(
            &app,
            &single_op_message(Operation::Locate(Box::default())),
            KmipFlavor::Kmip2,
        )
        .await?;

        Ok::<UniqueIdentifier, crate::error::KmsError>(uid)
    };

    let uid = Box::pin(fut).await?;

    // Deterministic drain barrier instead of a fixed sleep.
    store.flush().await;

    let file = std::fs::File::open(&path).expect("audit file not created");
    let events: Vec<cosmian_kms_access::audit::AuditEvent> =
        std::io::BufRead::lines(std::io::BufReader::new(file))
            .filter_map(|l| {
                let l = l.unwrap();
                if l.trim().is_empty() {
                    None
                } else {
                    Some(serde_json::from_str(&l).unwrap())
                }
            })
            .collect();

    assert_eq!(
        events.len(),
        6,
        "expected 6 audit events, got {}",
        events.len()
    );

    assert_eq!(events[0].operation, "Create", "event 0");
    assert_eq!(events[1].operation, "Encrypt", "event 1");
    assert_eq!(events[2].operation, "Decrypt", "event 2");
    assert_eq!(events[3].operation, "Create", "event 3 (batch-Create)");
    assert_eq!(events[4].operation, "Locate", "event 4 (batch-Locate)");
    assert_eq!(events[5].operation, "Locate", "event 5 (standalone)");

    assert_eq!(events[0].result, AuditResult::Success, "event 0");
    assert_eq!(events[1].result, AuditResult::Success, "event 1");
    assert!(
        matches!(&events[2].result, AuditResult::Failure(_)),
        "event 2 should be Failure (this is the assertion SEC-01 broke silently \
         for binary requests), got {:?}",
        events[2].result
    );
    assert_eq!(events[3].result, AuditResult::Success, "event 3");
    assert_eq!(events[4].result, AuditResult::Success, "event 4");
    assert_eq!(events[5].result, AuditResult::Success, "event 5");

    // Object UIDs: the whole point of SEC-01 — binary responses now populate this too.
    let uid_str = uid.to_string();
    assert_eq!(
        events[0].object_uid.as_deref(),
        Some(uid_str.as_str()),
        "event 0 uid"
    );
    assert_eq!(
        events[1].object_uid.as_deref(),
        Some(uid_str.as_str()),
        "event 1 uid"
    );
    assert_eq!(
        events[2].object_uid.as_deref(),
        Some("00000000-0000-0000-0000-000000000000"),
        "event 2 uid"
    );
    assert!(
        events[3].object_uid.is_some(),
        "event 3 (batch-Create) should have a uid"
    );

    // Hash chain integrity holds regardless of wire format.
    let mut prev = None;
    for ev in &events {
        assert!(
            verify_event(ev),
            "hash integrity failed for event id={}",
            ev.id
        );
        assert!(
            verify_chain_link(ev, prev),
            "chain link broken at event id={}",
            ev.id
        );
        prev = Some(ev);
    }

    Ok(())
}

/// CQ-05a: an unauthenticated request must still produce an audit event.
///
/// `AuditMiddleware` is wrapped outside `ensure_auth_middleware` in production
/// (`start_kms_server.rs`), specifically so it can record requests that never
/// reach a handler because auth rejected them first. `test_app_with_audit_and_auth`
/// replicates that relative wrap order with no upstream JWT/API-token/cert
/// middleware, so `ensure_auth_middleware` always returns 401.
#[tokio::test]
async fn audit_records_401_unauthenticated() -> KResult<()> {
    log_init(option_env!("RUST_LOG"));

    let path = temp_path("e2e_401");
    let (app, store) = test_utils::test_app_with_audit_and_auth(&path).await;
    let fut = async {
        let create_request = symmetric_key_create_request(
            VENDOR_ID_COSMIAN,
            None,
            256,
            CryptographicAlgorithm::AES,
            EMPTY_TAGS,
            false,
            None,
        )?;
        let req = actix_test::TestRequest::post()
            .uri("/kmip/2_1")
            .set_json(to_ttlv(&create_request)?)
            .to_request();
        let res = call_service(&app, req).await;
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED, "expected 401");

        Ok::<(), crate::error::KmsError>(())
    };

    Box::pin(fut).await?;

    // Deterministic drain barrier instead of a fixed sleep.
    store.flush().await;

    let file = std::fs::File::open(&path).expect("audit file not created");
    let events: Vec<cosmian_kms_access::audit::AuditEvent> =
        std::io::BufRead::lines(std::io::BufReader::new(file))
            .filter_map(|l| {
                let l = l.unwrap();
                if l.trim().is_empty() {
                    None
                } else {
                    Some(serde_json::from_str(&l).unwrap())
                }
            })
            .collect();

    assert_eq!(
        events.len(),
        1,
        "expected exactly 1 audit event, got {}",
        events.len()
    );
    assert!(
        matches!(&events[0].result, AuditResult::Failure(reason) if reason == "401 Unauthorized"),
        "expected a 401 Unauthorized failure event, got {:?}",
        events[0].result
    );
    assert_eq!(
        events[0].user, "unauthenticated",
        "unauthenticated request must be attributed to the unauthenticated user"
    );

    Ok(())
}

// ── Reject mode tests ─────────────────────────────────────────────────────────

/// In `reject` mode, when `enqueue()` fails (dead writer), the middleware must
/// return HTTP 503 instead of the normal KMIP response.
///
/// `reject` mode is a **post-operation** failure signal, not a pre-commit gate:
/// `AuditService::call` awaits the inner KMIP handler — which already persisted
/// the key — before the audit enqueue is even attempted, so the 503 only means
/// "this outcome was not recorded", not "this operation did not happen". This
/// test asserts that persisted side effect directly against the database
/// (bypassing HTTP, since every further request would also be rejected by this
/// permanently-disconnected store) so the distinction cannot silently regress.
///
/// Uses `AuditStore::new_disconnected()` so `try_send` always returns
/// `TrySendError::Closed` — no race with a live writer draining the channel.
#[tokio::test]
async fn reject_mode_returns_503_when_audit_unavailable() -> KResult<()> {
    const TAG: &str = "reject-mode-persisted-check";

    log_init(option_env!("RUST_LOG"));

    let store = AuditStore::new_disconnected();
    let (app, kms) = test_utils::test_app_with_audit(store, AuditFailureMode::Reject).await;

    let create_req = symmetric_key_create_request(
        VENDOR_ID_COSMIAN,
        None,
        256,
        CryptographicAlgorithm::AES,
        [TAG],
        false,
        None,
    )?;
    let req = actix_test::TestRequest::post()
        .uri("/kmip/2_1")
        .set_json(to_ttlv(&create_req)?)
        .to_request();
    let res = call_service(&app, req).await;

    assert_eq!(
        res.status(),
        StatusCode::SERVICE_UNAVAILABLE,
        "reject mode must return 503 when audit event cannot be queued"
    );
    let body = actix_web::test::read_body(res).await;
    assert_eq!(body.as_ref(), b"Service unavailable");

    let persisted = kms
        .database
        .retrieve_objects(ObjectHandle::Tags(&format!(r#"["{TAG}"]"#)))
        .await?;
    assert_eq!(
        persisted.len(),
        1,
        "the key must still be created even though the response was replaced with 503 — \
         reject mode does not prevent the operation, it only fails to record it"
    );

    Ok(())
}

/// In `continue` mode, the same dead-writer condition must NOT cause 503.
/// The KMIP operation completes normally (200) and the dropped event is logged.
#[tokio::test]
async fn continue_mode_succeeds_when_audit_unavailable() -> KResult<()> {
    log_init(option_env!("RUST_LOG"));

    let store = AuditStore::new_disconnected();
    let (app, _kms) = test_utils::test_app_with_audit(store, AuditFailureMode::Continue).await;

    let create_req = symmetric_key_create_request(
        VENDOR_ID_COSMIAN,
        None,
        256,
        CryptographicAlgorithm::AES,
        EMPTY_TAGS,
        false,
        None,
    )?;
    let req = actix_test::TestRequest::post()
        .uri("/kmip/2_1")
        .set_json(to_ttlv(&create_req)?)
        .to_request();
    let res = call_service(&app, req).await;

    assert_eq!(
        res.status(),
        StatusCode::OK,
        "continue mode must not block the request even when audit event is dropped"
    );

    Ok(())
}

/// In `reject` mode with a working audit store, requests must succeed normally (200)
/// and the event must be written to the audit file.
#[tokio::test]
async fn reject_mode_passes_through_when_audit_works() -> KResult<()> {
    log_init(option_env!("RUST_LOG"));

    let path = temp_path("reject_passthrough");
    let store = AuditStore::start(&path, 128).expect("cannot start audit store");
    let (app, _kms) =
        test_utils::test_app_with_audit(store.clone(), AuditFailureMode::Reject).await;

    let create_req = symmetric_key_create_request(
        VENDOR_ID_COSMIAN,
        None,
        256,
        CryptographicAlgorithm::AES,
        EMPTY_TAGS,
        false,
        None,
    )?;
    let req = actix_test::TestRequest::post()
        .uri("/kmip/2_1")
        .set_json(to_ttlv(&create_req)?)
        .to_request();
    let res = call_service(&app, req).await;
    assert_eq!(
        res.status(),
        StatusCode::OK,
        "reject mode must not interfere when audit event is queued successfully"
    );

    store.flush().await;

    let file = std::fs::File::open(&path).expect("audit file must exist");
    let events: Vec<cosmian_kms_access::audit::AuditEvent> =
        std::io::BufRead::lines(std::io::BufReader::new(file))
            .filter_map(|l| {
                let l = l.unwrap();
                if l.trim().is_empty() {
                    None
                } else {
                    Some(serde_json::from_str(&l).unwrap())
                }
            })
            .collect();

    assert_eq!(events.len(), 1, "exactly one event must be written");
    assert_eq!(events[0].result, AuditResult::Success);
    assert_eq!(events[0].operation, "Create");

    std::fs::remove_file(&path).ok();
    Ok(())
}

// ── max_size_bytes write-stop cap ──────────────────────────────────────────

/// In `reject` mode, the request that triggers the size cap completes because it was
/// queued, but its audit row is replaced by a terminal sentinel. The next request fails
/// with HTTP 503.
#[tokio::test]
async fn reject_mode_returns_503_after_size_cap_reached() -> KResult<()> {
    log_init(option_env!("RUST_LOG"));

    let path = temp_path("reject_size_cap");
    // A 1-byte cap: the very first audit event already exceeds it once written.
    let store =
        AuditStore::start_with_max_size(&path, 128, Some(1)).expect("cannot start audit store");
    let (app, _kms) =
        test_utils::test_app_with_audit(store.clone(), AuditFailureMode::Reject).await;

    let create_req = || {
        symmetric_key_create_request(
            VENDOR_ID_COSMIAN,
            None,
            256,
            CryptographicAlgorithm::AES,
            EMPTY_TAGS,
            false,
            None,
        )
    };

    // First request is queued before the writer detects the cap.
    let req1 = actix_test::TestRequest::post()
        .uri("/kmip/2_1")
        .set_json(to_ttlv(&create_req()?)?)
        .to_request();
    let res1 = call_service(&app, req1).await;
    assert_eq!(
        res1.status(),
        StatusCode::OK,
        "the request that triggers the cap was queued successfully"
    );

    // Synchronize on the writer having processed that event (and observed the cap)
    // before sending the second request.
    store.flush().await;

    // Second request: the writer is now capped, so its event cannot be enqueued.
    let req2 = actix_test::TestRequest::post()
        .uri("/kmip/2_1")
        .set_json(to_ttlv(&create_req()?)?)
        .to_request();
    let res2 = call_service(&app, req2).await;
    assert_eq!(
        res2.status(),
        StatusCode::SERVICE_UNAVAILABLE,
        "reject mode must return 503 once the audit file size cap is reached"
    );

    let file = std::fs::File::open(&path).expect("audit file must exist");
    let events: Vec<cosmian_kms_access::audit::AuditEvent> =
        std::io::BufRead::lines(std::io::BufReader::new(file))
            .filter_map(|l| {
                let l = l.unwrap();
                if l.trim().is_empty() {
                    None
                } else {
                    Some(serde_json::from_str::<cosmian_kms_access::audit::AuditEvent>(&l).unwrap())
                }
            })
            .collect();
    assert_eq!(
        events.len(),
        1,
        "the rejected request must not add another audit row"
    );
    assert_eq!(events[0].operation, "audit:size-cap-reached");

    std::fs::remove_file(&path).ok();
    Ok(())
}

/// In `continue` mode, once the size cap is reached, the request still succeeds
/// (200) — audit failures never block traffic in this mode — but no new audit
/// row is added for it.
#[tokio::test]
async fn continue_mode_succeeds_after_size_cap_reached_without_new_audit_row() -> KResult<()> {
    log_init(option_env!("RUST_LOG"));

    let path = temp_path("continue_size_cap");
    let store =
        AuditStore::start_with_max_size(&path, 128, Some(1)).expect("cannot start audit store");
    let (app, _kms) =
        test_utils::test_app_with_audit(store.clone(), AuditFailureMode::Continue).await;

    let create_req = || {
        symmetric_key_create_request(
            VENDOR_ID_COSMIAN,
            None,
            256,
            CryptographicAlgorithm::AES,
            EMPTY_TAGS,
            false,
            None,
        )
    };

    let req1 = actix_test::TestRequest::post()
        .uri("/kmip/2_1")
        .set_json(to_ttlv(&create_req()?)?)
        .to_request();
    let res1 = call_service(&app, req1).await;
    assert_eq!(res1.status(), StatusCode::OK);

    store.flush().await;

    let req2 = actix_test::TestRequest::post()
        .uri("/kmip/2_1")
        .set_json(to_ttlv(&create_req()?)?)
        .to_request();
    let res2 = call_service(&app, req2).await;
    assert_eq!(
        res2.status(),
        StatusCode::OK,
        "continue mode must not block the request even once the size cap is reached"
    );

    let file = std::fs::File::open(&path).expect("audit file must exist");
    let events: Vec<cosmian_kms_access::audit::AuditEvent> =
        std::io::BufRead::lines(std::io::BufReader::new(file))
            .filter_map(|l| {
                let l = l.unwrap();
                if l.trim().is_empty() {
                    None
                } else {
                    Some(serde_json::from_str::<cosmian_kms_access::audit::AuditEvent>(&l).unwrap())
                }
            })
            .collect();
    assert_eq!(
        events.len(),
        1,
        "the second request must not add a new audit row once the cap is reached"
    );
    assert_eq!(events[0].operation, "audit:size-cap-reached");

    std::fs::remove_file(&path).ok();
    Ok(())
}

/// Regression (gate #2 F4): `/v1/crypto` requests are audited with their route as the
/// operation, the key they act on as `object_uid`, and their outcome.
#[tokio::test]
async fn audit_records_crypto_api_operations() -> KResult<()> {
    log_init(option_env!("RUST_LOG"));

    let path = temp_path("crypto_api");
    let store = AuditStore::start(&path, 128).expect("cannot start audit store");
    let (app, _kms) =
        test_utils::test_app_with_audit(store.clone(), AuditFailureMode::default()).await;

    let created: serde_json::Value = test_utils::post_json_with_uri(
        &app,
        serde_json::json!({"kty": "oct", "alg": "A256GCM"}),
        "/v1/crypto/keys",
    )
    .await?;
    let kid = created["kid"].as_str().unwrap().to_owned();
    let _jwe: serde_json::Value = test_utils::post_json_with_uri(
        &app,
        serde_json::json!({"kid": kid, "alg": "dir", "enc": "A256GCM", "data": "aGVsbG8"}),
        "/v1/crypto/encrypt",
    )
    .await?;
    let res = call_service(
        &app,
        actix_test::TestRequest::delete()
            .uri("/v1/crypto/keys/no-such-key")
            .to_request(),
    )
    .await;
    assert!(!res.status().is_success());

    store.flush().await;
    let file = std::fs::File::open(&path).expect("audit file not created");
    let events: Vec<cosmian_kms_access::audit::AuditEvent> =
        std::io::BufRead::lines(std::io::BufReader::new(file))
            .map(|l| serde_json::from_str(&l.unwrap()).unwrap())
            .collect();
    let summary: Vec<_> = events
        .iter()
        .map(|e| {
            (
                e.operation.as_str(),
                e.object_uid.as_deref(),
                e.result == AuditResult::Success,
            )
        })
        .collect();
    // The route pattern `/v1/crypto/keys/{kid}`, built so that it is not read as a format string.
    let delete_route = format!("DELETE /v1/crypto/keys/{{{}}}", "kid");
    assert_eq!(
        summary,
        [
            ("POST /v1/crypto/keys", Some(kid.as_str()), true),
            ("POST /v1/crypto/encrypt", Some(kid.as_str()), true),
            (delete_route.as_str(), Some("no-such-key"), false),
        ]
    );

    std::fs::remove_file(&path).ok();
    Ok(())
}

/// Reads back every event of a JSONL audit file.
fn read_audit_events(path: &std::path::Path) -> Vec<cosmian_kms_access::audit::AuditEvent> {
    let file = std::fs::File::open(path).expect("audit file not created");
    std::io::BufRead::lines(std::io::BufReader::new(file))
        .map(|l| serde_json::from_str(&l.unwrap()).unwrap())
        .collect()
}

/// Regression (#1494 F-030): requests that name no KMIP operation (provider routes) are
/// recorded as `METHOD /route/pattern`, with the key taken from the path.
#[tokio::test]
async fn audit_records_provider_route_pattern_and_key() -> KResult<()> {
    let path = temp_path("provider_route");
    std::fs::remove_file(&path).ok();
    let store = AuditStore::start(&path, 128).expect("cannot start audit store");
    let app = actix_test::init_service(
        actix_web::App::new()
            .wrap(crate::middlewares::AuditMiddleware::new(
                Some(store.clone()),
                vec![],
                AuditFailureMode::Continue,
                false,
            ))
            .service(
                actix_web::web::resource("/ms_dke/{key_name}/decrypt")
                    .route(actix_web::web::post().to(actix_web::HttpResponse::Ok)),
            ),
    )
    .await;
    let res = call_service(
        &app,
        actix_test::TestRequest::post()
            .uri("/ms_dke/k1/decrypt")
            .to_request(),
    )
    .await;
    assert_eq!(res.status(), StatusCode::OK);

    store.flush().await;
    let events = read_audit_events(&path);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].operation, "POST /ms_dke/{key_name}/decrypt");
    assert_eq!(events[0].object_uid.as_deref(), Some("k1"));
    assert_eq!(events[0].result, AuditResult::Success);

    std::fs::remove_file(&path).ok();
    Ok(())
}

/// Regression (#1494 F-030): a request refused by the `SigV4` middleware (an `Err`, not a
/// response) is still audited, as the unauthenticated principal.
#[tokio::test]
async fn audit_records_rejected_sigv4_request() -> KResult<()> {
    use crate::routes::aws_xks::{self, AwsXksConfig};

    let path = temp_path("sigv4_rejected");
    std::fs::remove_file(&path).ok();
    let store = AuditStore::start(&path, 128).expect("cannot start audit store");

    let mut config = test_utils::https_clap_config();
    config.aws_xks_config = AwsXksConfig {
        enable: true,
        region: Some("us-east-1".to_owned()),
        service: Some("kms-xks-proxy".to_owned()),
        sigv4_access_key_id: Some("AKIDEXAMPLE".to_owned()),
        sigv4_secret_access_key: Some("secret".to_owned()),
    };
    let kms = test_utils::test_kms_with_config(config).await?;
    let app = actix_test::init_service(
        actix_web::App::new()
            .app_data(actix_web::web::Data::from(kms.clone()))
            .wrap(crate::middlewares::AuditMiddleware::new(
                Some(store.clone()),
                vec![],
                AuditFailureMode::Continue,
                false,
            ))
            .service(
                actix_web::web::scope("/aws")
                    .wrap(aws_xks::Sigv4MWare::new(kms.clone()))
                    .service(aws_xks::get_health_status),
            ),
    )
    .await;
    let res = actix_test::try_call_service(
        &app,
        actix_test::TestRequest::post()
            .uri("/aws/kms/xks/v1/health")
            .set_json(serde_json::json!({}))
            .to_request(),
    )
    .await;
    let status = match res {
        Ok(res) => res.status(),
        Err(e) => e.as_response_error().status_code(),
    };
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    store.flush().await;
    let events = read_audit_events(&path);
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0].user, "unauthenticated");
    assert_eq!(events[0].operation, "POST /aws/kms/xks/v1/health");
    assert_eq!(
        events[0].result,
        AuditResult::Failure("401 Unauthorized".to_owned())
    );

    std::fs::remove_file(&path).ok();
    Ok(())
}

/// Regression (#1494 F-030): Google CSE validates its tokens inside the operations, so the
/// operations record the user for the audit middleware.
#[tokio::test]
async fn audit_records_google_cse_principal() -> KResult<()> {
    let path = temp_path("google_cse_principal");
    std::fs::remove_file(&path).ok();
    let store = AuditStore::start(&path, 128).expect("cannot start audit store");
    let (app, _kms) =
        test_utils::test_app_with_audit(store.clone(), AuditFailureMode::default()).await;

    let _res = call_service(
        &app,
        actix_test::TestRequest::post()
            .uri("/google_cse/wrap")
            .set_json(serde_json::json!({
                "authentication": "x",
                "authorization": "x",
                "key": "wHrlNOTI9mU6PBdqiq7EQA==",
                "reason": ""
            }))
            .to_request(),
    )
    .await;

    store.flush().await;
    let events = read_audit_events(&path);
    assert_eq!(events.len(), 1, "{events:?}");
    // Token validation is disabled in the test configuration: the default user is recorded.
    assert_eq!(events[0].user, "admin");
    assert_eq!(events[0].operation, "POST /google_cse/wrap");

    std::fs::remove_file(&path).ok();
    Ok(())
}

/// Regression (#1494 F-030): requests served by the KMIP socket server are audited too,
/// with the client IP, and an undecodable request is recorded as a failed `RequestMessage`.
#[tokio::test]
async fn socket_requests_are_audited() -> KResult<()> {
    use cosmian_kms_server_database::reexport::cosmian_kmip::ttlv::TTLV;

    use crate::middlewares::UserId;

    let path = temp_path("socket");
    std::fs::remove_file(&path).ok();
    let mut config = test_utils::https_clap_config();
    config.audit.audit_enable = true;
    config.audit.audit_channel_capacity = 128;
    config.audit.file.audit_file_path = Some(path.clone());
    config.audit.audit_max_backlog = 64;
    let kms = test_utils::test_kms_with_config(config).await?;

    let create_request = symmetric_key_create_request(
        VENDOR_ID_COSMIAN,
        None,
        256,
        CryptographicAlgorithm::AES,
        EMPTY_TAGS,
        false,
        None,
    )?;
    let ttlv = to_ttlv(&single_op_message(Operation::Create(Box::new(
        create_request,
    ))))?;
    let bytes = TTLV::to_bytes(&ttlv, KmipFlavor::Kmip2)?;
    let user = UserId::from("alice");

    let response =
        crate::routes::kmip::handle_ttlv_bytes(&user, Some("10.1.2.3"), &bytes, &kms).await;
    assert_ne!(response.len(), 0);
    let _undecodable =
        crate::routes::kmip::handle_ttlv_bytes(&user, Some("10.1.2.3"), b"not ttlv", &kms).await;

    kms.audit_store
        .as_ref()
        .expect("audit is enabled")
        .flush()
        .await;
    let events = read_audit_events(&path);
    assert_eq!(events.len(), 2, "{events:?}");
    assert_eq!(events[0].operation, "Create");
    assert_eq!(events[0].user, "alice");
    assert_eq!(events[0].client_ip.as_deref(), Some("10.1.2.3"));
    assert_eq!(events[0].result, AuditResult::Success);
    assert!(events[0].object_uid.is_some());
    assert_eq!(events[1].operation, "RequestMessage");
    assert!(matches!(events[1].result, AuditResult::Failure(_)));

    std::fs::remove_file(&path).ok();
    Ok(())
}

// ── fail-closed audit (#1382) ───────────────────────────────────────────────

fn fail_closed_create(tag: &str) -> KResult<actix_test::TestRequest> {
    let create_req = symmetric_key_create_request(
        VENDOR_ID_COSMIAN,
        None,
        256,
        CryptographicAlgorithm::AES,
        [tag],
        false,
        None,
    )?;
    Ok(actix_test::TestRequest::post()
        .uri("/kmip/2_1")
        .set_json(to_ttlv(&create_req)?))
}

async fn objects_with_tag(kms: &crate::core::KMS, tag: &str) -> KResult<usize> {
    Ok(kms
        .database
        .retrieve_objects(ObjectHandle::Tags(&format!(r#"["{tag}"]"#)))
        .await?
        .len())
}

/// A saturated writer channel refuses the request before the handler runs.
#[tokio::test]
async fn fail_closed_refuses_and_does_not_execute_when_channel_saturated() -> KResult<()> {
    const TAG: &str = "fail-closed-saturated";
    let (store, _rx) = AuditStore::new_stalled(1);
    assert!(
        store.enqueue(std::iter::once(crate::middlewares::intent_draft(
            "kmip",
            None,
            None,
            uuid::Uuid::new_v4()
        )))
    );
    let (app, kms) =
        test_utils::test_app_with_audit_mode(store, AuditFailureMode::Continue, true).await;

    let res = call_service(&app, fail_closed_create(TAG)?.to_request()).await;

    assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        actix_web::test::read_body(res).await.as_ref(),
        b"Service unavailable"
    );
    assert_eq!(objects_with_tag(&kms, TAG).await?, 0);
    Ok(())
}

/// A stopped writer refuses the request before the handler runs.
#[tokio::test]
async fn fail_closed_returns_503_and_does_not_execute_when_writer_stopped() -> KResult<()> {
    const TAG: &str = "fail-closed-stopped";
    let (app, kms) = test_utils::test_app_with_audit_mode(
        AuditStore::new_disconnected(),
        AuditFailureMode::Continue,
        true,
    )
    .await;

    let res = call_service(&app, fail_closed_create(TAG)?.to_request()).await;

    assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(objects_with_tag(&kms, TAG).await?, 0);
    Ok(())
}

/// Once the writer drains again, requests are accepted and executed.
#[tokio::test]
async fn fail_closed_accepts_again_after_recovery() -> KResult<()> {
    use crate::core::audit::WriterMsg;

    let (store, mut rx) = AuditStore::new_stalled(1);
    assert!(
        store.enqueue(std::iter::once(crate::middlewares::intent_draft(
            "kmip",
            None,
            None,
            uuid::Uuid::new_v4()
        )))
    );
    let (app, kms) =
        test_utils::test_app_with_audit_mode(store, AuditFailureMode::Continue, true).await;

    let refused = call_service(&app, fail_closed_create("fail-closed-before")?.to_request()).await;
    assert_eq!(refused.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(objects_with_tag(&kms, "fail-closed-before").await?, 0);

    // The writer comes back: drain the backlog and acknowledge every durable write.
    tokio::spawn(async move {
        while let Some(msg) = rx.recv().await {
            if let WriterMsg::Durable { ack, .. } = msg {
                let _ = ack.send(true);
            }
        }
    });
    // Let the drain task empty the channel before the next request tries to queue its intent.
    tokio::task::yield_now().await;
    let accepted = call_service(&app, fail_closed_create("fail-closed-after")?.to_request()).await;
    assert_eq!(accepted.status(), StatusCode::OK);
    assert_eq!(objects_with_tag(&kms, "fail-closed-after").await?, 1);
    Ok(())
}

/// The intent record precedes the outcome record, both carry the same `request_id`, and
/// the chain stays valid.
#[tokio::test]
async fn fail_closed_writes_intent_then_outcome_with_same_request_id() -> KResult<()> {
    let path = temp_path("fail_closed_intent");
    std::fs::remove_file(&path).ok();
    let store = AuditStore::start(&path, 16).expect("cannot start audit store");
    let (app, _kms) =
        test_utils::test_app_with_audit_mode(store.clone(), AuditFailureMode::Continue, true).await;

    let res = call_service(&app, fail_closed_create("fail-closed-intent")?.to_request()).await;
    assert_eq!(res.status(), StatusCode::OK);

    store.flush().await;
    let events = read_audit_events(&path);
    assert_eq!(events.len(), 2, "{events:?}");
    assert_eq!(events[0].operation, "audit:intent");
    assert_eq!(events[0].user, "pending-authentication");
    assert!(
        events[0]
            .details
            .as_deref()
            .is_some_and(|d| d.contains("endpoint")),
        "{events:?}"
    );
    assert_eq!(events[1].operation, "Create");
    assert!(events[0].request_id.is_some());
    assert_eq!(events[0].request_id, events[1].request_id);
    let mut prev = None;
    for ev in &events {
        assert!(verify_event(ev));
        assert!(verify_chain_link(ev, prev));
        prev = Some(ev);
    }

    std::fs::remove_file(&path).ok();
    Ok(())
}

/// The socket server refuses a request whose intent cannot be stored (here the 1-byte
/// size cap rejects every row), answers a KMIP error and creates nothing.
#[tokio::test]
async fn socket_fail_closed_refuses_without_executing() -> KResult<()> {
    use cosmian_kms_server_database::reexport::cosmian_kmip::ttlv::TTLV;

    use crate::middlewares::UserId;

    const TAG: &str = "fail-closed-socket";
    let path = temp_path("fail_closed_socket");
    std::fs::remove_file(&path).ok();
    let mut config = test_utils::https_clap_config();
    config.audit.audit_enable = true;
    config.audit.audit_fail_closed = true;
    config.audit.audit_channel_capacity = 16;
    config.audit.audit_max_backlog = 8;
    config.audit.file.audit_file_path = Some(path.clone());
    config.audit.file.audit_file_max_size_bytes = Some(1);
    let kms = test_utils::test_kms_with_config(config).await?;

    let create_request = symmetric_key_create_request(
        VENDOR_ID_COSMIAN,
        None,
        256,
        CryptographicAlgorithm::AES,
        [TAG],
        false,
        None,
    )?;
    let ttlv = to_ttlv(&single_op_message(Operation::Create(Box::new(
        create_request,
    ))))?;
    let bytes = TTLV::to_bytes(&ttlv, KmipFlavor::Kmip2)?;

    let response_bytes =
        crate::routes::kmip::handle_ttlv_bytes(&UserId::from("alice"), None, &bytes, &kms).await;

    let response: ResponseMessage =
        cosmian_kms_server_database::reexport::cosmian_kmip::ttlv::from_ttlv(&TTLV::from_bytes(
            &response_bytes,
            KmipFlavor::Kmip2,
        )?)?;
    assert!(matches!(
        response.batch_item.first(),
        Some(ResponseMessageBatchItemVersioned::V21(item))
            if item.result_status == ResultStatusEnumeration::OperationFailed
    ));
    assert_eq!(objects_with_tag(&kms, TAG).await?, 0);

    std::fs::remove_file(&path).ok();
    Ok(())
}
