use cosmian_kms_server_database::reexport::cosmian_kmip::{
    kmip_0::{
        kmip_messages::{
            RequestMessage, RequestMessageBatchItemVersioned, RequestMessageHeader,
            ResponseMessage, ResponseMessageBatchItemVersioned,
        },
        kmip_types::{
            CryptographicUsageMask, ErrorReason, ProtocolVersion, ResultStatusEnumeration,
        },
    },
    kmip_2_1::{
        kmip_attributes::Attributes,
        kmip_messages::RequestMessageBatchItem,
        kmip_objects::ObjectType,
        kmip_operations::{Check, Create, Operation},
        kmip_types::{CryptographicAlgorithm, OperationEnumeration, ProtectionStorageMasks},
    },
    ttlv::KmipFlavor,
};
use cosmian_logger::log_init;

use crate::tests::ttlv_tests::get_client;

#[test]
fn test_create_2_1() {
    // log_init(Some("debug"));
    log_init(option_env!("RUST_LOG"));

    let client = get_client();

    let request_message = RequestMessage {
        request_header: RequestMessageHeader {
            protocol_version: ProtocolVersion {
                protocol_version_major: 2,
                protocol_version_minor: 1,
            },
            batch_count: 1,
            ..Default::default()
        },
        batch_item: vec![RequestMessageBatchItemVersioned::V21(Box::new(
            RequestMessageBatchItem {
                operation: OperationEnumeration::Create,
                ephemeral: None,
                unique_batch_item_id: Some(b"12345".to_vec()),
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

    let response = client
        .send_request::<RequestMessage, ResponseMessage>(KmipFlavor::Kmip2, &request_message)
        .expect("Failed to send request");

    assert_eq!(
        response.response_header.protocol_version,
        ProtocolVersion {
            protocol_version_major: 2,
            protocol_version_minor: 1,
        }
    );
    assert_eq!(response.batch_item.len(), 1);

    let Some(response_batch_item) = response.batch_item.first() else {
        panic!("Expected response batch item");
    };

    let ResponseMessageBatchItemVersioned::V21(batch_item) = response_batch_item else {
        panic!("Expected V21 response message");
    };

    assert_eq!(batch_item.result_status, ResultStatusEnumeration::Success);
    assert_eq!(batch_item.unique_batch_item_id, Some(b"12345".to_vec()));

    let Some(Operation::CreateResponse(create_response)) = &batch_item.response_payload else {
        panic!("Expected CreateResponse");
    };

    assert_eq!(create_response.object_type, ObjectType::SymmetricKey);
    assert_ne!(create_response.unique_identifier.to_string().len(), 0);
}

#[test]
fn test_create_then_check_uses_id_placeholder() {
    log_init(option_env!("RUST_LOG"));
    let client = get_client();
    let request_message = RequestMessage {
        request_header: RequestMessageHeader {
            protocol_version: ProtocolVersion {
                protocol_version_major: 2,
                protocol_version_minor: 1,
            },
            batch_count: 2,
            ..Default::default()
        },
        batch_item: vec![
            RequestMessageBatchItemVersioned::V21(Box::new(RequestMessageBatchItem {
                operation: OperationEnumeration::Create,
                ephemeral: None,
                unique_batch_item_id: None,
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
            })),
            RequestMessageBatchItemVersioned::V21(Box::new(RequestMessageBatchItem {
                operation: OperationEnumeration::Check,
                ephemeral: None,
                unique_batch_item_id: None,
                request_payload: Operation::Check(Check {
                    unique_identifier: None,
                    usage_limits_count: None,
                    cryptographic_usage_mask: None,
                    lease_time: None,
                }),
                message_extension: None,
            })),
        ],
    };

    let response = client
        .send_request::<RequestMessage, ResponseMessage>(KmipFlavor::Kmip2, &request_message)
        .expect("Failed to send request");
    assert_eq!(response.batch_item.len(), 2);

    let ResponseMessageBatchItemVersioned::V21(create_item) = &response.batch_item[0] else {
        panic!("Expected KMIP 2.1 response message");
    };
    let Some(Operation::CreateResponse(create_response)) = &create_item.response_payload else {
        panic!("Expected CreateResponse");
    };
    let ResponseMessageBatchItemVersioned::V21(check_item) = &response.batch_item[1] else {
        panic!("Expected KMIP 2.1 response message");
    };
    assert_eq!(check_item.result_status, ResultStatusEnumeration::Success);
    let Some(Operation::CheckResponse(check_response)) = &check_item.response_payload else {
        panic!("Expected CheckResponse");
    };
    assert_eq!(
        check_response.unique_identifier.as_ref(),
        Some(&create_response.unique_identifier)
    );
}

#[test]
fn test_create_2_1_protection_storage_masks_feature_not_supported() {
    log_init(option_env!("RUST_LOG"));
    let client = get_client();
    let request_message = RequestMessage {
        request_header: RequestMessageHeader {
            protocol_version: ProtocolVersion {
                protocol_version_major: 2,
                protocol_version_minor: 1,
            },
            batch_count: 1,
            ..Default::default()
        },
        batch_item: vec![RequestMessageBatchItemVersioned::V21(Box::new(
            RequestMessageBatchItem {
                operation: OperationEnumeration::Create,
                ephemeral: None,
                unique_batch_item_id: None,
                request_payload: Operation::Create(Box::new(Create {
                    object_type: ObjectType::SymmetricKey,
                    attributes: Attributes {
                        cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
                        cryptographic_length: Some(256),
                        ..Default::default()
                    },
                    protection_storage_masks: Some(ProtectionStorageMasks::Software),
                })),
                message_extension: None,
            },
        ))],
    };

    let response = client
        .send_request::<RequestMessage, ResponseMessage>(KmipFlavor::Kmip2, &request_message)
        .expect("Failed to send request");
    let ResponseMessageBatchItemVersioned::V21(batch_item) = &response.batch_item[0] else {
        panic!("Expected KMIP 2.1 response message");
    };
    assert_eq!(
        batch_item.result_status,
        ResultStatusEnumeration::OperationFailed
    );
    assert_eq!(
        batch_item.result_reason,
        Some(ErrorReason::Feature_Not_Supported)
    );
    assert!(
        batch_item
            .result_message
            .as_deref()
            .is_some_and(|message| message.contains("protection masks"))
    );
}

#[test]
fn test_create_key_pair_ec_256_without_curve_produces_signable_p256() {
    use cosmian_kms_server_database::reexport::cosmian_kmip::{
        kmip_2_1::{
            kmip_operations::{Activate, GetAttributes, Sign},
            kmip_types::{CryptographicParameters, RecommendedCurve, UniqueIdentifier},
        },
        ttlv::{KmipFlavor, TTLV, from_ttlv},
    };

    log_init(option_env!("RUST_LOG"));
    let client = get_client();

    // Exact captured request from #1685 (EC, length 256, no RecommendedCurve, Sign/Verify).
    let req_bytes = hex::decode(
        "42007801000001584200770100000038420069010000002042006a0200000004000000020000000042006b0200\
         000004000000010000000042000d0200000004000000010000000042000f010000011042005c05000000040000\
         00020000000042007901000000f8420126010000002042002805000000040000001a0000000042002a02000000\
         04000001000000000042012701000000604200530100000048420055070000002b6b6d69706b69742d696e7465\
         726f702d3532333938302d323154544c56544c532d33312d707269766174650000000000420054050000000400\
         0000010000000042002c0200000004000000010000000042012801000000604200530100000048420055070000\
         002a6b6d69706b69742d696e7465726f702d3532333938302d323154544c56544c532d33312d7075626c696300\
         00000000004200540500000004000000010000000042002c02000000040000000200000000",
    )
    .expect("valid hex");
    let resp_bytes = client
        .send_raw_request(&req_bytes)
        .expect("send #1685 request");
    let resp: ResponseMessage =
        from_ttlv(&TTLV::from_bytes(&resp_bytes, KmipFlavor::Kmip2).expect("parse TTLV"))
            .expect("decode ResponseMessage");
    let ResponseMessageBatchItemVersioned::V21(item) = &resp.batch_item[0] else {
        panic!("expected V21 batch item");
    };
    assert_eq!(item.result_status, ResultStatusEnumeration::Success);
    let Some(Operation::CreateKeyPairResponse(ckp)) = &item.response_payload else {
        panic!("expected CreateKeyPairResponse");
    };
    let sk_uid = ckp.private_key_unique_identifier.clone();

    let follow = RequestMessage {
        request_header: RequestMessageHeader {
            protocol_version: ProtocolVersion {
                protocol_version_major: 2,
                protocol_version_minor: 1,
            },
            batch_count: 3,
            ..Default::default()
        },
        batch_item: vec![
            RequestMessageBatchItemVersioned::V21(Box::new(RequestMessageBatchItem::new(
                Operation::GetAttributes(GetAttributes {
                    unique_identifier: Some(sk_uid.clone()),
                    attribute_reference: None,
                }),
            ))),
            RequestMessageBatchItemVersioned::V21(Box::new(RequestMessageBatchItem::new(
                Operation::Activate(Activate {
                    unique_identifier: UniqueIdentifier::TextString(sk_uid.to_string()),
                }),
            ))),
            RequestMessageBatchItemVersioned::V21(Box::new(RequestMessageBatchItem::new(
                Operation::Sign(Sign {
                    unique_identifier: Some(sk_uid),
                    cryptographic_parameters: Some(CryptographicParameters {
                        cryptographic_algorithm: Some(CryptographicAlgorithm::ECDSA),
                        ..Default::default()
                    }),
                    data: Some(b"hello #1685".to_vec().into()),
                    ..Default::default()
                }),
            ))),
        ],
    };
    let follow_resp: ResponseMessage = client
        .send_request(KmipFlavor::Kmip2, &follow)
        .expect("follow-up request failed");
    let ResponseMessageBatchItemVersioned::V21(ga_item) = &follow_resp.batch_item[0] else {
        panic!("expected V21 GetAttributes");
    };
    let Some(Operation::GetAttributesResponse(ga)) = &ga_item.response_payload else {
        panic!("expected GetAttributesResponse");
    };
    assert_eq!(
        ga.attributes
            .cryptographic_domain_parameters
            .and_then(|d| d.recommended_curve),
        Some(RecommendedCurve::P256)
    );
    let ResponseMessageBatchItemVersioned::V21(sign_item) = &follow_resp.batch_item[2] else {
        panic!("expected V21 Sign");
    };
    assert_eq!(
        sign_item.result_status,
        ResultStatusEnumeration::Success,
        "Sign failed: {:?} {:?}",
        sign_item.result_reason,
        sign_item.result_message
    );
}
