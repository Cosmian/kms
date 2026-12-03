//! Dell SAN (KTP) client sequence over the KMIP TCP socket (port 5696).
//!
//! The requests are the `raw_request` files of the `dell_san_ktp` test vector, so the Username and
//! Password credentials in the `RequestHeader` reach the socket server exactly as KTP sends them.
//! Derived from Dell documentation, not from a wire capture.
use std::path::PathBuf;

use cosmian_kms_client_utils::reexport::cosmian_kmip::ttlv::{TTLV, from_ttlv};
use cosmian_kms_server_database::reexport::cosmian_kmip::{
    kmip_0::{
        kmip_messages::{ResponseMessage, ResponseMessageBatchItemVersioned},
        kmip_types::ResultStatusEnumeration,
    },
    ttlv::KmipFlavor,
};

use crate::tests::ttlv_tests::{get_client, socket_client::SocketClient};

fn send_vector_step(client: &SocketClient, file: &str) {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../test_data/vectors/fips/integrations/dell_san_ktp")
        .join(file);
    let json = std::fs::read_to_string(&path).expect("read vector request");
    let mut request: TTLV = serde_json::from_str(&json).expect("parse request JSON");
    request.resolve_enumeration_values();
    let bytes = request
        .to_bytes(KmipFlavor::Kmip1)
        .expect("serialize request");

    let response = client.send_raw_request(&bytes).expect("send request");
    let response: ResponseMessage =
        from_ttlv(&TTLV::from_bytes(&response, KmipFlavor::Kmip1).expect("parse TTLV response"))
            .expect("parse response message");

    assert_eq!(response.batch_item.len(), 1, "{file}");
    let Some(ResponseMessageBatchItemVersioned::V14(item)) = response.batch_item.first() else {
        panic!("{file}: expected a V14 response batch item");
    };
    assert_eq!(
        item.result_status,
        ResultStatusEnumeration::Success,
        "{file}"
    );
}

#[test]
fn test_dell_san_ktp_over_socket() {
    let client = get_client();
    // Query server information, push the KEK, create a per-drive DEK: each request carries
    // `Authentication` with Username and Password credentials.
    send_vector_step(&client, "step01_query_vendor.json");
    send_vector_step(&client, "step02_register_kek.json");
    send_vector_step(&client, "step06_create_drive_dek.json");
}
