use cosmian_kms_server_database::reexport::cosmian_kmip::{
    kmip_0::{
        kmip_messages::{
            RequestMessage, RequestMessageBatchItemVersioned, RequestMessageHeader,
            ResponseMessage, ResponseMessageBatchItemVersioned,
        },
        kmip_types::{ProtocolVersion, ResultStatusEnumeration},
    },
    kmip_1_4, kmip_2_1,
    ttlv::KmipFlavor,
};
use cosmian_logger::{info, log_init};

use crate::tests::ttlv_tests::get_client;

#[test]
fn test_query() {
    log_init(option_env!("RUST_LOG"));
    test_query_(1, 2);
    info!("Test KMIP 1 ==> OK");
    test_query_(2, 1);
    info!("Test KMIP 2 ==> OK");
}
fn test_query_(major: i32, minor: i32) {
    let client = get_client();

    let mut request_message = RequestMessage {
        request_header: RequestMessageHeader {
            protocol_version: ProtocolVersion {
                protocol_version_major: major,
                protocol_version_minor: minor,
            },
            batch_count: 1,
            ..Default::default()
        },
        batch_item: vec![],
    };
    if major == 1 {
        request_message
            .batch_item
            .push(RequestMessageBatchItemVersioned::V14(Box::new(
                kmip_1_4::kmip_messages::RequestMessageBatchItem {
                    operation: kmip_1_4::kmip_types::OperationEnumeration::Query,
                    ephemeral: None,
                    unique_batch_item_id: None,
                    request_payload: kmip_1_4::kmip_operations::Operation::Query(
                        kmip_1_4::kmip_operations::Query {
                            query_function: Some(vec![
                                kmip_1_4::kmip_types::QueryFunction::QueryOperations,
                                kmip_1_4::kmip_types::QueryFunction::QueryObjects,
                                kmip_1_4::kmip_types::QueryFunction::QueryServerInformation,
                            ]),
                        },
                    ),
                    message_extension: None,
                },
            )));
    } else {
        request_message
            .batch_item
            .push(RequestMessageBatchItemVersioned::V21(Box::new(
                kmip_2_1::kmip_messages::RequestMessageBatchItem {
                    operation: kmip_2_1::kmip_types::OperationEnumeration::Query,
                    ephemeral: None,
                    unique_batch_item_id: None,
                    request_payload: kmip_2_1::kmip_operations::Operation::Query(
                        kmip_2_1::kmip_operations::Query {
                            query_function: Some(vec![
                                kmip_2_1::kmip_types::QueryFunction::QueryOperations,
                                kmip_2_1::kmip_types::QueryFunction::QueryObjects,
                                kmip_2_1::kmip_types::QueryFunction::QueryServerInformation,
                                kmip_2_1::kmip_types::QueryFunction::QueryStorageProtectionMasks,
                            ]),
                            ..Default::default()
                        },
                    ),
                    message_extension: None,
                },
            )));
    }

    let response = client
        .send_request::<RequestMessage, ResponseMessage>(
            if major == 1 {
                KmipFlavor::Kmip1
            } else {
                KmipFlavor::Kmip2
            },
            &request_message,
        )
        .expect("Failed to send request");
    assert_eq!(
        response.response_header.protocol_version,
        ProtocolVersion {
            protocol_version_major: major,
            protocol_version_minor: minor,
        }
    );
    assert_eq!(response.batch_item.len(), 1);
    let Some(response_batch_item) = response.batch_item.first() else {
        panic!("Expected response batch item");
    };
    if major == 1 {
        let ResponseMessageBatchItemVersioned::V14(batch_item) = response_batch_item else {
            panic!("Expected V14 request message");
        };
        let Some(kmip_1_4::kmip_operations::Operation::QueryResponse(query_response)) =
            &batch_item.response_payload
        else {
            panic!("Expected QueryResponse");
        };
        let Some(operations) = &query_response.operation else {
            panic!("Expected operations");
        };
        assert_ne!(operations.as_slice(), []);
        let Some(object_types) = &query_response.object_type else {
            panic!("Expected object types");
        };
        assert_ne!(object_types.as_slice(), []);
        let Some(vendor_identification) = &query_response.vendor_identification else {
            panic!("Expected vendor identification");
        };
        assert_ne!(vendor_identification.len(), 0);
    } else {
        let ResponseMessageBatchItemVersioned::V21(batch_item) = response_batch_item else {
            panic!("Expected V14 request message");
        };
        let Some(kmip_2_1::kmip_operations::Operation::QueryResponse(query_response)) =
            &batch_item.response_payload
        else {
            panic!("Expected QueryResponse");
        };
        let Some(operations) = &query_response.operation else {
            panic!("Expected operations");
        };
        assert_ne!(operations.as_slice(), []);
        let Some(object_types) = &query_response.object_type else {
            panic!("Expected object types");
        };
        assert_ne!(object_types.as_slice(), []);
        let Some(vendor_identification) = &query_response.vendor_identification else {
            panic!("Expected vendor identification");
        };
        assert_ne!(vendor_identification.len(), 0);
        assert_eq!(
            query_response.protection_storage_masks,
            Some(kmip_2_1::kmip_data_structures::SupportedProtectionStorageMasks::default())
        );
    }
}

/// Binary TTLV KMIP 2.`minor` Query with the given Query Functions.
fn query_2_x(
    minor: i32,
    query_function: Vec<kmip_2_1::kmip_types::QueryFunction>,
) -> kmip_2_1::kmip_operations::QueryResponse {
    let request_message = RequestMessage {
        request_header: RequestMessageHeader {
            protocol_version: ProtocolVersion {
                protocol_version_major: 2,
                protocol_version_minor: minor,
            },
            batch_count: 1,
            ..Default::default()
        },
        batch_item: vec![RequestMessageBatchItemVersioned::V21(Box::new(
            kmip_2_1::kmip_messages::RequestMessageBatchItem {
                operation: kmip_2_1::kmip_types::OperationEnumeration::Query,
                ephemeral: None,
                unique_batch_item_id: None,
                request_payload: kmip_2_1::kmip_operations::Operation::Query(
                    kmip_2_1::kmip_operations::Query {
                        query_function: Some(query_function),
                        ..Default::default()
                    },
                ),
                message_extension: None,
            },
        ))],
    };
    let response = get_client()
        .send_request::<RequestMessage, ResponseMessage>(KmipFlavor::Kmip2, &request_message)
        .expect("Failed to send request");
    let Some(ResponseMessageBatchItemVersioned::V21(batch_item)) =
        response.batch_item.into_iter().next()
    else {
        panic!("Expected a V21 response batch item");
    };
    let Some(kmip_2_1::kmip_operations::Operation::QueryResponse(query_response)) =
        batch_item.response_payload
    else {
        panic!("Expected QueryResponse");
    };
    *query_response
}

/// Operations listed by a KMIP 2.`minor` `QueryOperations` request.
fn query_operations_2_x(minor: i32) -> Vec<kmip_2_1::kmip_types::OperationEnumeration> {
    query_2_x(
        minor,
        vec![kmip_2_1::kmip_types::QueryFunction::QueryOperations],
    )
    .operation
    .expect("Expected operations")
}

/// KMIP 2.0 and 2.1 Query Profiles return the Baseline Server profile; a non-FIPS build
/// returns no Validation Information.
#[test]
fn test_query_profiles_and_validations_2_x_binary() {
    use kmip_2_1::kmip_types::{ProfileName, QueryFunction};
    log_init(option_env!("RUST_LOG"));
    for minor in [0, 1] {
        let response = query_2_x(
            minor,
            vec![
                QueryFunction::QueryProfiles,
                QueryFunction::QueryValidations,
            ],
        );
        let profiles = response.profiles_information.expect("Profile Information");
        let names: Vec<_> = profiles.iter().map(|p| p.profile_name).collect();
        assert_eq!(names, [ProfileName::BaselineServer], "KMIP 2.{minor}");
        assert!(response.validation_information.is_none(), "KMIP 2.{minor}");
    }
}

/// Profile and Validation Information appear in KMIP 1.3: a KMIP 1.2 client (Synology DSM
/// sends Query Profiles over 1.2) gets neither, but 1.3 still gets the profile.
#[test]
fn test_query_profiles_and_validations_1_x_binary() {
    use kmip_1_4::kmip_types::QueryFunction;
    log_init(option_env!("RUST_LOG"));
    for minor in [2, 3] {
        let request_message = RequestMessage {
            request_header: RequestMessageHeader {
                protocol_version: ProtocolVersion {
                    protocol_version_major: 1,
                    protocol_version_minor: minor,
                },
                batch_count: 1,
                ..Default::default()
            },
            batch_item: vec![RequestMessageBatchItemVersioned::V14(Box::new(
                kmip_1_4::kmip_messages::RequestMessageBatchItem {
                    operation: kmip_1_4::kmip_types::OperationEnumeration::Query,
                    ephemeral: None,
                    unique_batch_item_id: None,
                    request_payload: kmip_1_4::kmip_operations::Operation::Query(
                        kmip_1_4::kmip_operations::Query {
                            query_function: Some(vec![
                                QueryFunction::QueryProfiles,
                                QueryFunction::QueryValidations,
                            ]),
                        },
                    ),
                    message_extension: None,
                },
            ))],
        };
        let response = get_client()
            .send_request::<RequestMessage, ResponseMessage>(KmipFlavor::Kmip1, &request_message)
            .expect("Failed to send request");
        let Some(ResponseMessageBatchItemVersioned::V14(batch_item)) =
            response.batch_item.into_iter().next()
        else {
            panic!("Expected a V14 response batch item");
        };
        let Some(kmip_1_4::kmip_operations::Operation::QueryResponse(query_response)) =
            batch_item.response_payload
        else {
            panic!("Expected QueryResponse");
        };
        assert_eq!(
            query_response.profiles_information.is_some(),
            minor >= 3,
            "KMIP 1.{minor}"
        );
        if minor < 3 {
            assert!(
                query_response.validation_information.is_none(),
                "KMIP 1.{minor}"
            );
        }
    }
}

/// Ping, Set Constraints, Get Constraints and Set Defaults are KMIP 2.1 operations: they do not
/// occur in the KMIP 2.0 specification, so a 2.0 Query must not list them (Login and Adjust
/// Attribute stay: they are in 2.0).
#[test]
fn test_query_operations_2_0_omits_2_1_only_operations() {
    use kmip_2_1::kmip_types::OperationEnumeration as Op;
    log_init(option_env!("RUST_LOG"));
    let operations_2_0 = query_operations_2_x(0);
    for op in [
        Op::Ping,
        Op::SetConstraints,
        Op::GetConstraints,
        Op::SetDefaults,
    ] {
        assert!(!operations_2_0.contains(&op), "{op} listed for KMIP 2.0");
    }
    for op in [
        Op::Login,
        Op::AdjustAttribute,
        Op::Archive,
        Op::Recover,
        Op::GetUsageAllocation,
    ] {
        assert!(operations_2_0.contains(&op), "{op} missing for KMIP 2.0");
    }

    let operations_2_1 = query_operations_2_x(1);
    for op in [
        Op::Ping,
        Op::SetConstraints,
        Op::GetConstraints,
        Op::Login,
        Op::AdjustAttribute,
        Op::Archive,
        Op::Recover,
        Op::GetUsageAllocation,
        Op::SetDefaults,
    ] {
        assert!(operations_2_1.contains(&op), "{op} missing for KMIP 2.1");
    }
}

#[test]
fn test_query_rngs_and_server_information_2_1_binary() {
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
            kmip_2_1::kmip_messages::RequestMessageBatchItem {
                operation: kmip_2_1::kmip_types::OperationEnumeration::Query,
                ephemeral: None,
                unique_batch_item_id: None,
                request_payload: kmip_2_1::kmip_operations::Operation::Query(
                    kmip_2_1::kmip_operations::Query {
                        query_function: Some(vec![
                            kmip_2_1::kmip_types::QueryFunction::QueryRNGs,
                            kmip_2_1::kmip_types::QueryFunction::QueryServerInformation,
                        ]),
                        ..Default::default()
                    },
                ),
                message_extension: None,
            },
        ))],
    };

    let response = client
        .send_request::<RequestMessage, ResponseMessage>(KmipFlavor::Kmip2, &request_message)
        .expect("Failed to send Query request");

    assert_eq!(response.batch_item.len(), 1);
    let ResponseMessageBatchItemVersioned::V21(batch_item) = &response.batch_item[0] else {
        panic!("Expected KMIP 2.1 response");
    };
    assert_eq!(batch_item.result_status, ResultStatusEnumeration::Success);
    let Some(kmip_2_1::kmip_operations::Operation::QueryResponse(query_response)) =
        &batch_item.response_payload
    else {
        panic!("Expected QueryResponse");
    };
    assert_eq!(
        query_response.rng_parameters.as_ref().map(Vec::len),
        Some(1)
    );
}
