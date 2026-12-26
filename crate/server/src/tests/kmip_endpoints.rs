#[cfg(feature = "non-fips")]
use cosmian_kms_server_database::reexport::cosmian_kmip::{
    kmip_0::{
        kmip_messages::{RequestMessage, RequestMessageBatchItemVersioned, RequestMessageHeader},
        kmip_types::ProtocolVersion,
    },
    kmip_2_1::{
        kmip_messages::RequestMessageBatchItem,
        kmip_operations::{Operation, Query},
        kmip_types::{OperationEnumeration, QueryFunction},
    },
    ttlv::{TTLV, to_ttlv},
};
#[cfg(feature = "non-fips")]
use cosmian_logger::log_init;

#[cfg(feature = "non-fips")]
use crate::{error::KmsError, result::KResult, tests::test_utils};

/// Build a minimal KMIP Query request message with the given protocol version.
#[cfg(feature = "non-fips")]
fn build_query_request(major: i32, minor: i32) -> RequestMessage {
    RequestMessage {
        request_header: RequestMessageHeader {
            protocol_version: ProtocolVersion {
                protocol_version_major: major,
                protocol_version_minor: minor,
            },
            maximum_response_size: Some(256),
            batch_count: 1,
            ..Default::default()
        },
        batch_item: vec![RequestMessageBatchItemVersioned::V21(Box::new(
            RequestMessageBatchItem {
                operation: OperationEnumeration::Query,
                ephemeral: None,
                unique_batch_item_id: None,
                request_payload: Operation::Query(Query {
                    query_function: Some(vec![QueryFunction::QueryOperations]),
                    ..Default::default()
                }),
                message_extension: None,
            },
        ))],
    }
}

#[cfg(feature = "non-fips")]
#[tokio::test]
async fn test_kmip_endpoints() -> KResult<()> {
    log_init(option_env!("RUST_LOG"));
    // log_init(Some("debug,hyper=info,actix_web=info"));
    let request_message = build_query_request(2, 1);

    let fut = async {
        let app = test_utils::test_app(None).await;
        let _ttlv: TTLV =
            test_utils::post_json_with_uri(&app, to_ttlv(&request_message)?, "/kmip").await?;
        Ok::<(), KmsError>(())
    };
    // There are many futures called in the test, and they will be stacked
    // leading to a stack overflow. We need to use Box::pin to send them to the heap and avoid this.
    Box::pin(fut).await?;
    Ok(())
}

/// Tests that the JSON `/kmip` endpoint accepts every minor version of the majors advertised
/// by Discover Versions (same major, different minor: process normally, KMIP 1.4 §11.1) and
/// rejects other majors with Unsupported Protocol Version.
#[cfg(feature = "non-fips")]
#[tokio::test]
async fn test_kmip_json_version_gate() -> KResult<()> {
    log_init(option_env!("RUST_LOG"));

    let fut = async {
        let app = test_utils::test_app(None).await;

        // Majors not advertised by Discover Versions are rejected
        let rejected_versions = [(0, 9), (3, 0)];

        for (major, minor) in rejected_versions {
            let request_message = build_query_request(major, minor);
            let response_ttlv: TTLV =
                test_utils::post_json_with_uri(&app, to_ttlv(&request_message)?, "/kmip").await?;

            // The response is always HTTP 200 but contains OperationFailed in the TTLV
            let response_json = serde_json::to_string(&response_ttlv)?;
            assert!(
                response_json.contains("OperationFailed"),
                "KMIP {major}.{minor} should be rejected by /kmip JSON endpoint, got: {response_json}"
            );
            assert!(
                response_json.contains("only accepts KMIP"),
                "KMIP {major}.{minor} rejection should mention accepted versions, got: {response_json}"
            );
            assert!(
                response_json.contains("UnsupportedProtocolVersion"),
                "KMIP {major}.{minor} rejection should carry UnsupportedProtocolVersion, got: \
                 {response_json}"
            );
        }

        // Every minor of an advertised major must be accepted
        let accepted_versions = [
            (1, 0),
            (1, 1),
            (1, 2),
            (1, 3),
            (1, 4),
            (1, 5),
            (2, 0),
            (2, 1),
            (2, 2),
            (2, 3),
        ];

        for (major, minor) in accepted_versions {
            let request_message = build_query_request(major, minor);
            let response_ttlv: TTLV =
                test_utils::post_json_with_uri(&app, to_ttlv(&request_message)?, "/kmip").await?;

            let response_json = serde_json::to_string(&response_ttlv)?;
            assert!(
                !response_json.contains("only accepts KMIP"),
                "KMIP {major}.{minor} should be accepted by /kmip JSON endpoint, got: {response_json}"
            );
            assert!(
                !response_json.contains("UnsupportedProtocolVersion"),
                "KMIP {major}.{minor} should be accepted by /kmip JSON endpoint, got: {response_json}"
            );
        }

        Ok::<(), KmsError>(())
    };

    Box::pin(fut).await?;
    Ok(())
}

/// JSON-TTLV `RequestMessage` of a KMIP 2.1 batch: `operation` with `payload`, then `then`
/// (`GetAttributes`, `Get`) on the object it created (ID Placeholder).
#[cfg(feature = "non-fips")]
fn create_then(operation: &str, payload: &serde_json::Value, then: &str) -> serde_json::Value {
    serde_json::json!({"tag": "RequestMessage", "value": [
        {"tag": "RequestHeader", "value": [
            {"tag": "ProtocolVersion", "value": [
                {"tag": "ProtocolVersionMajor", "type": "Integer", "value": 2},
                {"tag": "ProtocolVersionMinor", "type": "Integer", "value": 1}]},
            {"tag": "BatchCount", "type": "Integer", "value": 2}]},
        {"tag": "BatchItem", "value": [
            {"tag": "Operation", "type": "Enumeration", "value": operation},
            {"tag": "RequestPayload", "value": payload}]},
        {"tag": "BatchItem", "value": [
            {"tag": "Operation", "type": "Enumeration", "value": then},
            {"tag": "RequestPayload", "value": []}]}]})
}

/// By default (`[kmip] json_spec_names = true`), `/kmip` JSON responses, errors included, name
/// enumerations by their KMIP Profiles 2.1 §5.5.1.1 normalized names and send extension values
/// (`0x8000_0000..=0x8FFF_FFFF`) as hex, on KMIP 2.0 and 2.1 (#1687). With the option set to
/// `false`, `/kmip` keeps the server names clients up to 5.31 decode; `/kmip/2_1` keeps them
/// either way.
#[cfg(feature = "non-fips")]
#[tokio::test]
async fn test_kmip_json_normalized_response_enums() -> KResult<()> {
    use actix_web::test::{TestRequest, call_and_read_body};
    use serde_json::json;

    log_init(option_env!("RUST_LOG"));
    let e = |tag: &str, value: &str| json!({"tag": tag, "type": "Enumeration", "value": value});
    let keypair = |algorithm: &str, common: Vec<serde_json::Value>| {
        let mut common_attributes = vec![e("CryptographicAlgorithm", algorithm)];
        common_attributes.extend(common);
        json!([
            {"tag": "CommonAttributes", "value": common_attributes},
            {"tag": "PrivateKeyAttributes", "value": [
                {"tag": "CryptographicUsageMask", "type": "Integer", "value": 1}]},
            {"tag": "PublicKeyAttributes", "value": [
                {"tag": "CryptographicUsageMask", "type": "Integer", "value": 2}]}])
    };
    let rsa = create_then(
        "CreateKeyPair",
        &keypair(
            "RSA",
            vec![
                json!({"tag": "CryptographicLength", "type": "Integer", "value": 2048}),
                json!({"tag": "CryptographicParameters", "value": [
                e("PaddingMethod", "PKCS1v15"),
                e("HashingAlgorithm", "SHA256")]}),
            ],
        ),
        "GetAttributes",
    );
    // the same batch with a KMIP 2.0 header
    let mut rsa_2_0 = rsa.clone();
    rsa_2_0["value"][0]["value"][0]["value"][1]["value"] = json!(0);
    let ed25519 = create_then(
        "CreateKeyPair",
        &keypair("Ed25519", vec![]),
        "GetAttributes",
    );
    let pgp = create_then(
        "Create",
        &json!([e("ObjectType", "PGPKey"), {"tag": "Attributes", "value": [
            e("CryptographicAlgorithm", "Ed25519")]}]),
        "GetAttributes",
    );
    let opaque = create_then(
        "Register",
        &json!([e("ObjectType", "OpaqueObject"),
            {"tag": "Attributes", "value": [e("ObjectType", "OpaqueObject")]},
            {"tag": "OpaqueObject", "value": [
                e("OpaqueDataType", "Unknown"),
                {"tag": "OpaqueDataValue", "type": "ByteString", "value": "48656C6C6F"}]}]),
        "Get",
    );

    let unsupported_version = to_ttlv(&build_query_request(3, 0))?;
    // golden: the names develop sends and clients up to 5.31 decode
    let server_names = [
        ("PaddingMethod", "PKCS1v15"),
        ("HashingAlgorithm", "SHA256"),
        ("RecommendedCurve", "CURVEED25519"),
        ("KeyFormatType", "OpenPgpSecretKey"),
        ("OpaqueDataType", "Unknown"),
    ];
    let spec_names = [
        ("PaddingMethod", "PKCS1V1_5"),
        ("HashingAlgorithm", "SHA_256"),
        ("RecommendedCurve", "0x80000001"),
        ("KeyFormatType", "0x88800007"),
        ("OpaqueDataType", "0x80000001"),
    ];

    let fut = async {
        // `None`: the default configuration
        for (option, uri, expected, absent) in [
            (None, "/kmip", spec_names, server_names),
            (Some(false), "/kmip", server_names, spec_names),
            (None, "/kmip/2_1", server_names, spec_names),
        ] {
            let mut clap_config = test_utils::https_clap_config();
            if let Some(option) = option {
                clap_config.kmip_policy.json_spec_names = option;
            }
            let app = test_utils::test_app_with_clap_config(clap_config).await;
            let mut body = String::new();
            for request in [&rsa, &rsa_2_0, &ed25519, &pgp, &opaque] {
                let req = TestRequest::post().uri(uri).set_json(request).to_request();
                body.push_str(&String::from_utf8_lossy(
                    &call_and_read_body(&app, req).await,
                ));
            }
            assert!(
                !body.contains("OperationFailed"),
                "{option:?} {uri}: {body}"
            );
            let field = |tag: &str, value: &str| {
                format!(r#""tag":"{tag}","type":"Enumeration","value":"{value}""#)
            };
            for (tag, value) in expected {
                let item = field(tag, value);
                assert!(
                    body.contains(&item),
                    "{option:?} {uri}: {item} not in {body}"
                );
            }
            for (tag, value) in absent {
                let item = field(tag, value);
                assert!(!body.contains(&item), "{option:?} {uri}: {item} in {body}");
            }
            // error responses follow the option too (`/kmip/2_1` has no version gate)
            if uri == "/kmip" {
                let req = TestRequest::post()
                    .uri(uri)
                    .set_json(&unsupported_version)
                    .to_request();
                let error =
                    String::from_utf8_lossy(&call_and_read_body(&app, req).await).into_owned();
                let reason = if option.unwrap_or(true) {
                    "UnsupportedProtocolVersion"
                } else {
                    "Unsupported_Protocol_Version"
                };
                assert!(
                    error.contains(reason),
                    "{option:?}: {reason} not in {error}"
                );
            }
        }
        Ok::<(), KmsError>(())
    };
    Box::pin(fut).await
}

/// The `value` of the first JSON-TTLV item tagged `tag`, at any depth.
#[cfg(feature = "non-fips")]
fn find_tag<'a>(json: &'a serde_json::Value, tag: &str) -> Option<&'a serde_json::Value> {
    if json["tag"] == tag {
        return Some(&json["value"]);
    }
    json["value"]
        .as_array()?
        .iter()
        .find_map(|child| find_tag(child, tag))
}

/// With `[kmip] json_spec_names = true` (the default), `/kmip` JSON responses name tags by their
/// KMIP Profiles 2.1 §5.5.1.1 normalized names (`PKCS_12FriendlyName`) and decode back with the
/// server's own decoder. With the option set to `false`, `/kmip` keeps the server names and
/// answers byte for byte like `/kmip/2_1`, which is untouched (#1687).
#[cfg(feature = "non-fips")]
#[tokio::test]
async fn test_kmip_json_spec_tag_names() -> KResult<()> {
    use actix_web::test::{TestRequest, call_and_read_body};
    use cosmian_kms_server_database::reexport::cosmian_kmip::{
        kmip_0::kmip_messages::{ResponseMessage, ResponseMessageBatchItemVersioned},
        ttlv::from_ttlv,
    };
    use serde_json::{Value, json};

    log_init(option_env!("RUST_LOG"));
    let request = create_then(
        "Create",
        &json!([
            {"tag": "ObjectType", "type": "Enumeration", "value": "SymmetricKey"},
            {"tag": "Attributes", "value": [
                {"tag": "CryptographicAlgorithm", "type": "Enumeration", "value": "AES"},
                {"tag": "CryptographicLength", "type": "Integer", "value": 256},
                {"tag": "CryptographicUsageMask", "type": "Integer", "value": 12},
                {"tag": "PKCS12FriendlyName", "type": "TextString", "value": "alice"}]}]),
        "GetAttributes",
    );
    let field = |tag: &str| format!(r#""tag":"{tag}","type":"TextString","value":"alice""#);

    let fut = async {
        for (option, present, absent) in [
            (true, "PKCS_12FriendlyName", "PKCS12FriendlyName"),
            (false, "PKCS12FriendlyName", "PKCS_12FriendlyName"),
        ] {
            let mut clap_config = test_utils::https_clap_config();
            clap_config.kmip_policy.json_spec_names = option;
            let app = test_utils::test_app_with_clap_config(clap_config).await;
            let req = TestRequest::post()
                .uri("/kmip")
                .set_json(&request)
                .to_request();
            let body = call_and_read_body(&app, req).await;
            let text = String::from_utf8_lossy(&body);
            assert!(text.contains(&field(present)), "{option}: {text}");
            assert!(!text.contains(&field(absent)), "{option}: {text}");

            // round trip through the server's own JSON-TTLV decoder
            let response: ResponseMessage = from_ttlv(&serde_json::from_slice(&body)?)?;
            let Some(ResponseMessageBatchItemVersioned::V21(item)) = response.batch_item.get(1)
            else {
                panic!("{option}: no KMIP 2.1 GetAttributes item: {text}");
            };
            let Some(Operation::GetAttributesResponse(get)) = &item.response_payload else {
                panic!("{option}: not a GetAttributes response: {text}");
            };
            assert_eq!(
                get.attributes.pkcs_12_friendly_name.as_deref(),
                Some("alice")
            );

            if !option {
                // `/kmip` with the option off answers like `/kmip/2_1`, but for the time stamp
                let uid = find_tag(&serde_json::from_slice(&body)?, "UniqueIdentifier")
                    .cloned()
                    .unwrap_or_default();
                let get_attributes = json!({"tag": "RequestMessage", "value": [
                    {"tag": "RequestHeader", "value": [
                        request["value"][0]["value"][0],
                        {"tag": "BatchCount", "type": "Integer", "value": 1}]},
                    {"tag": "BatchItem", "value": [
                        {"tag": "Operation", "type": "Enumeration", "value": "GetAttributes"},
                        {"tag": "RequestPayload", "value": [
                            {"tag": "UniqueIdentifier", "type": "TextString", "value": uid}]}]}]});
                let mut bodies = Vec::with_capacity(2);
                for uri in ["/kmip", "/kmip/2_1"] {
                    let req = TestRequest::post()
                        .uri(uri)
                        .set_json(&get_attributes)
                        .to_request();
                    let body = call_and_read_body(&app, req).await;
                    let mut json: Value = serde_json::from_slice(&body)?;
                    if let Some(header) = json["value"][0]["value"].as_array_mut() {
                        header.retain(|item| item["tag"] != "TimeStamp");
                    }
                    bodies.push(serde_json::to_string(&json)?);
                }
                assert!(
                    bodies[0].contains(&field("PKCS12FriendlyName")),
                    "{}",
                    bodies[0]
                );
                assert_eq!(bodies[0], bodies[1]);
            }
        }
        Ok::<(), KmsError>(())
    };
    Box::pin(fut).await
}
