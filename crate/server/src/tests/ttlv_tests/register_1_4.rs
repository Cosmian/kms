use cosmian_kms_server_database::reexport::cosmian_kmip::{
    SafeBigInt,
    kmip_0::{
        kmip_messages::{
            RequestMessage, RequestMessageBatchItemVersioned, RequestMessageHeader,
            ResponseMessage, ResponseMessageBatchItemVersioned,
        },
        kmip_types::{CryptographicUsageMask, ProtocolVersion, ResultStatusEnumeration},
    },
    kmip_1_4::{
        kmip_attributes::Attribute,
        kmip_data_structures::{KeyBlock, KeyMaterial, KeyValue, TemplateAttribute},
        kmip_messages::RequestMessageBatchItem,
        kmip_objects::{Object, PrivateKey, PublicKey, SymmetricKey},
        kmip_operations::{Get, Operation, Register},
        kmip_types::{CryptographicAlgorithm, KeyFormatType, ObjectType, OperationEnumeration},
    },
    ttlv::KmipFlavor,
};
use cosmian_logger::log_init;
use num_bigint_dig::{BigInt, Sign};

use super::socket_client::SocketClient;
use crate::tests::ttlv_tests::get_client;

#[test]
fn test_register_1_4() {
    log_init(option_env!("RUST_LOG"));

    let client = get_client();

    // register a symmetric key
    register_symmetric_key(&client);
}

pub(super) fn register_symmetric_key(client: &SocketClient) -> String {
    let object = Object::SymmetricKey(SymmetricKey {
        key_block: KeyBlock {
            key_format_type: KeyFormatType::Raw,
            key_value: Some(KeyValue::ByteString(vec![1, 2, 3, 4].into())),
            key_compression_type: None,
            cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
            cryptographic_length: Some(256),
            key_wrapping_data: None,
        },
    });

    let request_message = RequestMessage {
        request_header: RequestMessageHeader {
            protocol_version: ProtocolVersion {
                protocol_version_major: 1,
                protocol_version_minor: 4,
            },
            batch_count: 1,

            ..Default::default()
        },
        batch_item: vec![RequestMessageBatchItemVersioned::V14(Box::new(
            RequestMessageBatchItem {
                operation: OperationEnumeration::Register,
                ephemeral: None,
                unique_batch_item_id: Some(b"12345".to_vec()),
                request_payload: Operation::Register(Register {
                    object,
                    object_type: ObjectType::SymmetricKey,
                    template_attribute: TemplateAttribute {
                        attribute: Some(vec![
                            Attribute::CryptographicAlgorithm(CryptographicAlgorithm::AES),
                            Attribute::CryptographicUsageMask(
                                CryptographicUsageMask::Encrypt | CryptographicUsageMask::Decrypt,
                            ),
                            Attribute::CryptographicLength(256),
                        ]),
                    },
                }),
                message_extension: None,
            },
        ))],
    };

    let response = client
        .send_request::<RequestMessage, ResponseMessage>(KmipFlavor::Kmip1, &request_message)
        .expect("Failed to send request");

    assert_eq!(
        response.response_header.protocol_version,
        ProtocolVersion {
            protocol_version_major: 1,
            protocol_version_minor: 4,
        }
    );
    assert_eq!(response.batch_item.len(), 1);

    let Some(response_batch_item) = response.batch_item.first() else {
        panic!("Expected response batch item");
    };

    let ResponseMessageBatchItemVersioned::V14(batch_item) = response_batch_item else {
        panic!("Expected V14 response message");
    };

    assert_eq!(batch_item.result_status, ResultStatusEnumeration::Success);
    assert_eq!(batch_item.unique_batch_item_id, Some(b"12345".to_vec()));

    let Some(Operation::RegisterResponse(register_response)) = &batch_item.response_payload else {
        panic!("Expected Register");
    };

    assert_ne!(register_response.unique_identifier.len(), 0);
    assert!(register_response.template_attribute.is_none());
    register_response.unique_identifier.clone()
}

/// Sends one KMIP 1.4 request and returns its successful response payload.
fn send_1_4(
    client: &SocketClient,
    operation: OperationEnumeration,
    payload: Operation,
) -> Operation {
    let request_message = RequestMessage {
        request_header: RequestMessageHeader {
            protocol_version: ProtocolVersion {
                protocol_version_major: 1,
                protocol_version_minor: 4,
            },
            batch_count: 1,
            ..Default::default()
        },
        batch_item: vec![RequestMessageBatchItemVersioned::V14(Box::new(
            RequestMessageBatchItem {
                operation,
                ephemeral: None,
                unique_batch_item_id: None,
                request_payload: payload,
                message_extension: None,
            },
        ))],
    };
    let response = client
        .send_request::<RequestMessage, ResponseMessage>(KmipFlavor::Kmip1, &request_message)
        .expect("Failed to send request");
    let [ResponseMessageBatchItemVersioned::V14(batch_item)] = response.batch_item.as_slice()
    else {
        panic!("Expected one KMIP 1.4 response batch item");
    };
    assert_eq!(
        batch_item.result_status,
        ResultStatusEnumeration::Success,
        "{:?}",
        batch_item.result_message
    );
    batch_item
        .response_payload
        .clone()
        .expect("Expected a response payload")
}

/// KMIP 1.4 Register of Transparent DH private and public keys (RFC 5114 §2.3 group, Q set,
/// J absent), then Get without a Key Format Type returns the same structure.
#[test]
fn test_register_get_transparent_dh_keys_1_4() {
    log_init(option_env!("RUST_LOG"));
    let client = get_client();

    let dh = openssl::dh::Dh::get_2048_256()
        .and_then(openssl::dh::Dh::generate_key)
        .expect("DH key generation");
    let int = |n: &openssl::bn::BigNumRef| Box::new(BigInt::from_bytes_be(Sign::Plus, &n.to_vec()));
    let (p, q, g) = (
        int(dh.prime_p()),
        dh.prime_q().map(int),
        int(dh.generator()),
    );
    let private = KeyMaterial::TransparentDHPrivateKey {
        p: p.clone(),
        q: q.clone(),
        g: g.clone(),
        j: None,
        x: Box::new(SafeBigInt::from(*int(dh.private_key()))),
    };
    let public = KeyMaterial::TransparentDHPublicKey {
        p,
        q,
        g,
        j: None,
        y: int(dh.public_key()),
    };

    for (object_type, key_format_type, material) in [
        (
            ObjectType::PrivateKey,
            KeyFormatType::TransparentDHPrivateKey,
            private,
        ),
        (
            ObjectType::PublicKey,
            KeyFormatType::TransparentDHPublicKey,
            public,
        ),
    ] {
        let key_block = KeyBlock {
            key_format_type,
            key_compression_type: None,
            key_value: Some(KeyValue::Structure {
                key_material: material.clone(),
                attribute: None,
            }),
            cryptographic_algorithm: Some(CryptographicAlgorithm::DH),
            cryptographic_length: Some(2048),
            key_wrapping_data: None,
        };
        let object = if object_type == ObjectType::PrivateKey {
            Object::PrivateKey(PrivateKey { key_block })
        } else {
            Object::PublicKey(PublicKey { key_block })
        };
        let Operation::RegisterResponse(registered) = send_1_4(
            &client,
            OperationEnumeration::Register,
            Operation::Register(Register {
                object_type,
                template_attribute: TemplateAttribute {
                    attribute: Some(vec![
                        Attribute::CryptographicAlgorithm(CryptographicAlgorithm::DH),
                        Attribute::CryptographicLength(2048),
                        Attribute::CryptographicUsageMask(CryptographicUsageMask::KeyAgreement),
                    ]),
                },
                object,
            }),
        ) else {
            panic!("Expected RegisterResponse");
        };

        let Operation::GetResponse(got) = send_1_4(
            &client,
            OperationEnumeration::Get,
            Operation::Get(Get {
                unique_identifier: Some(registered.unique_identifier),
                key_format_type: None,
                key_wrap_type: None,
                key_compression_type: None,
                key_wrapping_specification: None,
            }),
        ) else {
            panic!("Expected GetResponse");
        };
        let (Object::PrivateKey(PrivateKey { key_block })
        | Object::PublicKey(PublicKey { key_block })) = got.object
        else {
            panic!("Expected a private or public key");
        };
        assert_eq!(key_block.key_format_type, key_format_type);
        let Some(KeyValue::Structure { key_material, .. }) = key_block.key_value else {
            panic!("Expected a key value structure");
        };
        assert_eq!(key_material, material);
    }
}
