use cosmian_kms_server_database::reexport::cosmian_kmip::{
    kmip_0::{
        kmip_messages::{
            RequestMessage, RequestMessageBatchItemVersioned, RequestMessageHeader,
            ResponseMessage, ResponseMessageBatchItemVersioned,
        },
        kmip_types::{CryptographicUsageMask, ProtocolVersion, ResultStatusEnumeration},
    },
    kmip_3_0::{
        kmip_attributes::Attributes,
        kmip_messages::RequestMessageBatchItem,
        kmip_objects::ObjectType,
        kmip_operations::{Create, Get, Operation},
        kmip_types::{CryptographicAlgorithm, OperationEnumeration, UniqueIdentifier},
    },
    ttlv::KmipFlavor,
};
use cosmian_logger::log_init;

use crate::tests::ttlv_tests::get_client;

/// KMIP 3.0 Create (AES-256 symmetric key) + Get round-trip over the socket server.
///
/// This test verifies the full dispatch path:
/// 1. A KMIP 3.0 `Create` request is serialised with `KmipFlavor::Kmip3`.
/// 2. The server deserialises it as a `V30` batch item, converts it to KMIP 2.1,
///    executes the operation, converts the response back to KMIP 3.0, and returns
///    a `V30` response batch item.
/// 3. A KMIP 3.0 `Get` request retrieves the created key.
#[test]
fn test_create_get_3_0() {
    log_init(option_env!("RUST_LOG"));

    let client = get_client();

    // ── 1. Create an AES-256 symmetric key ──────────────────────────────────
    let create_request = RequestMessage {
        request_header: RequestMessageHeader {
            protocol_version: ProtocolVersion {
                protocol_version_major: 3,
                protocol_version_minor: 0,
            },
            batch_count: 1,
            ..Default::default()
        },
        batch_item: vec![RequestMessageBatchItemVersioned::V30(Box::new(
            RequestMessageBatchItem {
                operation: OperationEnumeration::Create,
                ephemeral: None,
                unique_batch_item_id: Some(b"kmip30-create".to_vec()),
                request_payload: Operation::Create(Box::new(Create {
                    object_type: ObjectType::SymmetricKey,
                    attributes: Attributes {
                        cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
                        cryptographic_usage_mask: Some(
                            CryptographicUsageMask::Encrypt | CryptographicUsageMask::Decrypt,
                        ),
                        cryptographic_length: Some(256),
                        ..Default::default()
                    },
                    protection_storage_masks: None,
                })),
                message_extension: None,
            },
        ))],
    };

    let create_response = client
        .send_request::<RequestMessage, ResponseMessage>(KmipFlavor::Kmip3, &create_request)
        .expect("KMIP 3.0 Create request failed");

    assert_eq!(
        create_response.response_header.protocol_version,
        ProtocolVersion {
            protocol_version_major: 3,
            protocol_version_minor: 0,
        },
        "Response protocol version should be 3.0"
    );
    assert_eq!(create_response.batch_item.len(), 1);

    let ResponseMessageBatchItemVersioned::V30(create_batch) = &create_response.batch_item[0]
    else {
        panic!("Expected KMIP 3.0 (V30) response batch item");
    };

    assert_eq!(
        create_batch.result_status,
        ResultStatusEnumeration::Success,
        "Create failed: {:?} {:?}",
        create_batch.result_reason,
        create_batch.result_message
    );
    assert_eq!(
        create_batch.unique_batch_item_id,
        Some(b"kmip30-create".to_vec())
    );

    let Operation::CreateResponse(cr) = create_batch
        .response_payload
        .as_ref()
        .expect("Missing CreateResponse payload")
    else {
        panic!("Expected CreateResponse payload");
    };

    assert_eq!(cr.object_type, ObjectType::SymmetricKey);
    let uid = cr.unique_identifier.to_string();
    assert!(!uid.is_empty(), "Unique identifier must not be empty");

    // ── 2. Get the created key back ──────────────────────────────────────────
    let get_request = RequestMessage {
        request_header: RequestMessageHeader {
            protocol_version: ProtocolVersion {
                protocol_version_major: 3,
                protocol_version_minor: 0,
            },
            batch_count: 1,
            ..Default::default()
        },
        batch_item: vec![RequestMessageBatchItemVersioned::V30(Box::new(
            RequestMessageBatchItem {
                operation: OperationEnumeration::Get,
                ephemeral: None,
                unique_batch_item_id: Some(b"kmip30-get".to_vec()),
                request_payload: Operation::Get(Get {
                    unique_identifier: Some(UniqueIdentifier::TextString(uid.clone())),
                    key_format_type: None,
                    key_compression_type: None,
                    key_wrap_type: None,
                    key_wrapping_specification: None,
                }),
                message_extension: None,
            },
        ))],
    };

    let get_response = client
        .send_request::<RequestMessage, ResponseMessage>(KmipFlavor::Kmip3, &get_request)
        .expect("KMIP 3.0 Get request failed");

    assert_eq!(
        get_response.response_header.protocol_version,
        ProtocolVersion {
            protocol_version_major: 3,
            protocol_version_minor: 0,
        },
        "Get response protocol version should be 3.0"
    );

    let ResponseMessageBatchItemVersioned::V30(get_batch) = &get_response.batch_item[0] else {
        panic!("Expected KMIP 3.0 (V30) Get response batch item");
    };

    assert_eq!(
        get_batch.result_status,
        ResultStatusEnumeration::Success,
        "Get failed: {:?} {:?}",
        get_batch.result_reason,
        get_batch.result_message
    );

    let Operation::GetResponse(gr) = get_batch
        .response_payload
        .as_ref()
        .expect("Missing GetResponse payload")
    else {
        panic!("Expected GetResponse payload");
    };

    assert_eq!(gr.object_type, ObjectType::SymmetricKey);
    assert_eq!(
        gr.unique_identifier.to_string(),
        uid,
        "Returned UID must match the created key UID"
    );
}
