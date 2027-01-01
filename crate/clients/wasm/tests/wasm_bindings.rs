#![cfg(target_arch = "wasm32")]

use cosmian_kms_client_wasm::wasm as w;
use wasm_bindgen::JsValue;
use wasm_bindgen_test::wasm_bindgen_test;

// Configure test runner:
// - When compiled with `--cfg wasm_test_browser`, run in browser.
// - Otherwise, default to Node (wasm-pack --node).
#[cfg(wasm_test_browser)]
wasm_bindgen_test::wasm_bindgen_test_configure!(run_in_browser);

// Helper to convert Vec<u8> -> Uint8Array (when needed)

// The goal of these tests is to ensure all exported wasm_bindgen functions
// are linkable and minimally invocable under wasm32. For complex KMIP inputs,
// we use harmless placeholders and only assert the call returns a Result.

#[wasm_bindgen_test]
fn test_init_panic_hook() {
    w::init_panic_hook();
}

/// A JS caller passing `undefined` for a `bool`/`Vec` option must get the default, not an error.
#[wasm_bindgen_test]
fn test_certify_options_accept_undefined_fields() {
    let options = js_sys::Object::new();
    js_sys::Reflect::set(&options, &"generate_key_pair".into(), &JsValue::UNDEFINED).unwrap();
    js_sys::Reflect::set(&options, &"tags".into(), &JsValue::UNDEFINED).unwrap();
    js_sys::Reflect::set(&options, &"public_key_id_to_certify".into(), &"pk-1".into()).unwrap();
    js_sys::Reflect::set(&options, &"subject_name".into(), &"CN=test".into()).unwrap();
    js_sys::Reflect::set(&options, &"number_of_days".into(), &30.into()).unwrap();
    let result = w::certify_ttlv_request(None, None, options.into());
    assert!(result.is_ok(), "{:?}", result.err());
}

/// Form inputs give numeric strings and unset numbers are `undefined`; both used to be coerced.
#[wasm_bindgen_test]
fn test_numeric_options_accept_strings_and_undefined() {
    let locate = js_sys::Object::new();
    js_sys::Reflect::set(&locate, &"cryptographic_length".into(), &"256".into()).unwrap();
    let result = w::locate_ttlv_request(locate.into());
    assert!(result.is_ok(), "{:?}", result.err());

    let derive = js_sys::Object::new();
    for (key, value) in [
        ("base_key_id", JsValue::from("key-1")),
        ("derivation_method", "HKDF".into()),
        ("hashing_algorithm", "SHA256".into()),
        ("symmetric_algorithm", "Aes".into()),
        ("cryptographic_length", "256".into()),
        ("iteration_count", JsValue::UNDEFINED),
    ] {
        js_sys::Reflect::set(&derive, &key.into(), &value).unwrap();
    }
    let result = w::derive_key_ttlv_request(&[1, 2, 3], None, derive.into());
    assert!(result.is_ok(), "{:?}", result.err());
}

fn js_options(entries: &[(&str, JsValue)]) -> JsValue {
    let object = js_sys::Object::new();
    for (key, value) in entries {
        js_sys::Reflect::set(&object, &(*key).into(), value).unwrap();
    }
    object.into()
}

/// NIST800-108-C needs the counter and the wrapping key, and sends no salt or digest.
#[wasm_bindgen_test]
fn test_derive_key_nist800_108c_options() {
    let entries = |extra: &[(&'static str, JsValue)]| {
        let mut entries = vec![
            ("base_key_id", JsValue::from("hsm::kryoptic::1::mk")),
            ("derivation_method", "NIST800-108-C".into()),
            ("hashing_algorithm", "SHA256".into()),
            ("symmetric_algorithm", "Aes".into()),
            ("cryptographic_length", 256.into()),
        ];
        entries.extend(extra.iter().cloned());
        js_options(&entries)
    };
    let full = [
        ("counter", JsValue::from(42)),
        ("label", "payments".into()),
        ("wrapping_key_id", "hsm::kryoptic::1::kek".into()),
    ];
    assert!(w::derive_key_ttlv_request(&[], None, entries(&full)).is_ok());
    let err = w::derive_key_ttlv_request(&[], None, entries(&full[1..]))
        .expect_err("the counter is required");
    assert!(err.as_string().unwrap().contains("counter"));
    let err = w::derive_key_ttlv_request(&[], None, entries(&full[..2]))
        .expect_err("the wrapping key is required");
    assert!(err.as_string().unwrap().contains("wrapping_key_id"));
    let mut bad_label = full.to_vec();
    bad_label[1] = ("label", "a\0b".into());
    assert!(w::derive_key_ttlv_request(&[], None, entries(&bad_label)).is_err());
}

/// A software derivation sends the derivation data (a `Uint8Array`), the CMAC PRF and the
/// ENCRYPT block cipher mode; NIST800-108-C without HSM flags is a software derivation.
#[wasm_bindgen_test]
fn test_derive_key_software_options() {
    let request = |method: &str, extra: &[(&'static str, JsValue)]| {
        let mut entries = vec![
            ("base_key_id", JsValue::from("db-key")),
            // No hashing_algorithm: hidden form fields are absent, SHA256 is the default
            ("derivation_method", method.into()),
            ("symmetric_algorithm", "Aes".into()),
            ("cryptographic_length", 256.into()),
            (
                "derivation_data",
                js_sys::Uint8Array::from(&[0xAB_u8; 32][..]).into(),
            ),
        ];
        entries.extend(extra.iter().cloned());
        w::derive_key_ttlv_request(&[], None, js_options(&entries))
    };
    let ttlv = |r: Result<JsValue, JsValue>| {
        js_sys::JSON::stringify(&r.expect("request"))
            .unwrap()
            .as_string()
            .unwrap()
    };
    let counter = ttlv(request("NIST800-108-C", &[("cmac", true.into())]));
    // Software: the CMAC PRF travels in the Cryptographic Parameters, no distribution key.
    assert!(counter.contains("CryptographicParameters"), "{counter}");
    assert!(counter.contains("DerivationData"), "{counter}");
    assert!(!counter.contains("wrapping_key_id"), "{counter}");
    assert!(ttlv(request("HKDF", &[])).contains("DerivationData"));
    assert!(request("NIST800-108-F", &[]).is_ok());
    assert!(request("NIST800-108-DPI", &[]).is_ok());
    assert!(request("AWS-SIGV4", &[]).is_ok());
    assert!(request("ENCRYPT", &[("block_cipher_mode", "ECB".into())]).is_ok());
    let err = request("ENCRYPT", &[]).expect_err("ENCRYPT needs a block cipher mode");
    assert!(err.as_string().unwrap().contains("block cipher mode"));
    assert!(request("ENCRYPT", &[("block_cipher_mode", "ctr".into())]).is_err());
    assert!(request("SCRYPT", &[]).is_err());
}

#[wasm_bindgen_test]
fn test_sym_key_create_key_usage_and_import_unwrapping_key() {
    let create = |usage: JsValue| {
        w::create_sym_key_ttlv_request(
            None,
            vec![],
            Some(256),
            "Aes",
            true,
            None,
            js_options(&[("key_usage", usage)]),
        )
    };
    let ok = create(js_sys::Array::of1(&"DeriveKey".into()).into());
    assert!(ok.is_ok(), "{:?}", ok.err());
    assert!(create(js_sys::Array::of1(&"no-such-usage".into()).into()).is_err());
    // an unwrapping key only makes sense when unwrapping
    let err = w::import_ttlv_request(
        b"{}",
        js_options(&[
            ("key_format", "json-ttlv".into()),
            ("unwrapping_key_id", "hsm::kryoptic::2::kek".into()),
        ]),
    )
    .expect_err("unwrapping_key_id requires unwrap");
    assert!(
        err.as_string()
            .is_some_and(|m| m.contains("requires unwrap")),
        "{err:?}"
    );
}

#[wasm_bindgen_test]
fn test_locate_ttlv_request() {
    let r = w::locate_ttlv_request(
        serde_wasm_bindgen::to_value(&w::LocateTtlvRequestOptions {
            tags: None,
            cryptographic_algorithm: None,
            cryptographic_length: None,
            key_format_type: None,
            object_type: None,
            public_key_id: None,
            private_key_id: None,
            certificate_id: None,
            vendor_attributes: vec!["acme:env=text:prod".to_owned()],
            date_ranges: Vec::new(),
            maximum_items: None,
            offset_items: None,
        })
        .unwrap(),
    );
    assert!(r.is_ok(), "{:?}", r.err());
}

/// Paging options accept numbers and numeric strings, and reach the TTLV request.
#[wasm_bindgen_test]
fn test_locate_ttlv_request_paging() {
    let locate = |maximum_items: JsValue, offset_items: JsValue| {
        let options = js_sys::Object::new();
        js_sys::Reflect::set(&options, &"maximum_items".into(), &maximum_items).unwrap();
        js_sys::Reflect::set(&options, &"offset_items".into(), &offset_items).unwrap();
        w::locate_ttlv_request(options.into())
            .map(|ttlv| js_sys::JSON::stringify(&ttlv).unwrap().as_string().unwrap())
    };
    let paged = locate("2".into(), 4.into()).unwrap();
    assert!(
        paged.contains("\"MaximumItems\",\"type\":\"Integer\",\"value\":2")
            && paged.contains("\"OffsetItems\",\"type\":\"Integer\",\"value\":4"),
        "{paged}"
    );
    for (maximum_items, offset_items) in [
        (JsValue::UNDEFINED, JsValue::UNDEFINED),
        (JsValue::from(""), JsValue::from(" ")),
    ] {
        let unpaged = locate(maximum_items, offset_items).unwrap();
        assert!(
            !unpaged.contains("MaximumItems") && !unpaged.contains("OffsetItems"),
            "{unpaged}"
        );
    }
    for bad in [JsValue::from("abc"), JsValue::from(3_000_000_000_f64)] {
        let err = locate(bad, JsValue::UNDEFINED).unwrap_err();
        assert!(
            err.as_string()
                .is_some_and(|m| m.starts_with("Invalid options:")),
            "{err:?}"
        );
    }
}

#[wasm_bindgen_test]
fn test_parse_locate_ttlv_response() {
    let r = w::parse_locate_ttlv_response("{\"type\":\"Structure\",\"value\":[]}");
    assert!(r.is_ok() || r.is_err());
}

#[wasm_bindgen_test]
fn test_create_rsa_key_pair_ttlv_request() {
    let r = w::create_rsa_key_pair_ttlv_request(None, vec![], 2048, false, JsValue::UNDEFINED);
    assert!(r.is_ok() || r.is_err());
}

#[wasm_bindgen_test]
fn test_create_ec_key_pair_ttlv_request() {
    let r = w::create_ec_key_pair_ttlv_request(
        None,
        vec![],
        "secp256r1",
        "sign-and-key-agreement",
        false,
        JsValue::UNDEFINED,
    );
    assert!(r.is_ok() || r.is_err());
}

#[wasm_bindgen_test]
fn test_parse_create_keypair_ttlv_response() {
    let r = w::parse_create_keypair_ttlv_response("{\"type\":\"Structure\",\"value\":[]}");
    assert!(r.is_ok() || r.is_err());
}

#[wasm_bindgen_test]
fn test_create_sym_key_ttlv_request() {
    let r = w::create_sym_key_ttlv_request(
        None,
        vec![],
        Some(256),
        "Aes",
        false,
        None,
        JsValue::UNDEFINED,
    );
    assert!(r.is_ok() || r.is_err());
}

#[wasm_bindgen_test]
fn test_create_secret_data_ttlv_request() {
    let r = w::create_secret_data_ttlv_request(
        "Password",
        Some("dummy".to_string()),
        None,
        vec![],
        false,
        JsValue::UNDEFINED,
    );
    assert!(r.is_ok() || r.is_err());
}

#[wasm_bindgen_test]
fn test_create_opaque_object_ttlv_request() {
    // value required for opaque object
    let r = w::create_opaque_object_ttlv_request(
        Some("opaque".to_string()),
        None,
        vec![],
        false,
        JsValue::UNDEFINED,
    );
    assert!(r.is_ok() || r.is_err());
}

#[wasm_bindgen_test]
fn test_parse_create_ttlv_response() {
    let r = w::parse_create_ttlv_response("{\"type\":\"Structure\",\"value\":[]}");
    assert!(r.is_ok() || r.is_err());
}

#[wasm_bindgen_test]
fn test_decrypt_sym_ttlv_request() {
    let alg = JsValue::from_str("{}"); // placeholder; parsed inside
    let r = w::decrypt_sym_ttlv_request("kid", vec![0u8; 16], None, alg);
    assert!(r.is_ok() || r.is_err());
}

#[wasm_bindgen_test]
fn test_decrypt_rsa_ttlv_request() {
    let r = w::decrypt_rsa_ttlv_request(
        "kid",
        vec![0u8; 16],
        JsValue::from_str("{}"),
        JsValue::from_str("{}"),
    );
    assert!(r.is_ok() || r.is_err());
}

#[wasm_bindgen_test]
fn test_decrypt_ec_ttlv_request() {
    let r = w::decrypt_ec_ttlv_request("kid", vec![0u8; 16]);
    assert!(r.is_ok() || r.is_err());
}

#[wasm_bindgen_test]
fn test_parse_decrypt_ttlv_response() {
    let r = w::parse_decrypt_ttlv_response("{\"type\":\"Structure\",\"value\":[]}");
    assert!(r.is_ok() || r.is_err());
}

#[wasm_bindgen_test]
fn test_destroy_ttlv_request() {
    let r = w::destroy_ttlv_request("kid".to_string(), false);
    assert!(r.is_ok() || r.is_err());
}

#[wasm_bindgen_test]
fn test_parse_destroy_ttlv_response() {
    let r = w::parse_destroy_ttlv_response("{\"type\":\"Structure\",\"value\":[]}");
    assert!(r.is_ok() || r.is_err());
}

#[wasm_bindgen_test]
fn test_encrypt_sym_ttlv_request() {
    let r = w::encrypt_sym_ttlv_request(
        "kid",
        None,
        vec![1, 2, 3],
        None,
        None,
        JsValue::from_str("{}"),
    );
    assert!(r.is_ok() || r.is_err());
}

#[wasm_bindgen_test]
fn test_encrypt_rsa_ttlv_request() {
    let r = w::encrypt_rsa_ttlv_request(
        "kid",
        vec![1, 2, 3],
        JsValue::from_str("{}"),
        JsValue::from_str("{}"),
    );
    assert!(r.is_ok() || r.is_err());
}

#[wasm_bindgen_test]
fn test_encrypt_ec_ttlv_request() {
    let r = w::encrypt_ec_ttlv_request("kid", vec![1, 2, 3]);
    assert!(r.is_ok() || r.is_err());
}

#[wasm_bindgen_test]
fn test_parse_encrypt_ttlv_response() {
    let r = w::parse_encrypt_ttlv_response("{\"type\":\"Structure\",\"value\":[]}");
    assert!(r.is_ok() || r.is_err());
}

#[wasm_bindgen_test]
fn test_export_ttlv_request() {
    let r = w::export_ttlv_request("kid", false, "JsonTtlv", None, None, false);
    assert!(r.is_ok() || r.is_err());
}

#[wasm_bindgen_test]
fn test_parse_export_ttlv_response() {
    let r = w::parse_export_ttlv_response("{\"type\":\"Structure\",\"value\":[]}", "JsonTtlv");
    assert!(r.is_ok() || r.is_err());
}

/// Base64 is case sensitive: the exported string must keep the encoder's upper-case letters.
#[wasm_bindgen_test]
fn test_parse_export_base64_preserves_case() {
    use cosmian_kms_client_utils::reexport::cosmian_kmip::{
        kmip_2_1::{
            kmip_attributes::Attributes,
            kmip_objects::ObjectType,
            kmip_operations::ExportResponse,
            kmip_types::{CryptographicAlgorithm, UniqueIdentifier},
            requests::create_symmetric_key_kmip_object,
        },
        ttlv::to_ttlv,
    };
    // Base64 of bytes 0..32; contains upper-case letters
    const B64: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
    let object = create_symmetric_key_kmip_object(
        "cosmian",
        &(0_u8..32).collect::<Vec<_>>(),
        &Attributes {
            cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
            ..Default::default()
        },
    )
    .unwrap();
    let response = ExportResponse {
        object_type: ObjectType::SymmetricKey,
        unique_identifier: UniqueIdentifier::TextString("kid".to_owned()),
        attributes: Attributes::default(),
        object,
    };
    let json = serde_json::to_string(&to_ttlv(&response).unwrap()).unwrap();
    let r = w::parse_export_ttlv_response(&json, "base64").unwrap();
    assert_eq!(r.as_string().as_deref(), Some(B64));
}

/// A base64 export cannot carry Key Wrapping Data: an AES-GCM IV/Counter/Nonce goes in front
/// of the wrapped bytes (KMIP 2.1 §3.3 keeps it in the Key Wrapping Data).
#[wasm_bindgen_test]
fn test_parse_export_base64_prepends_gcm_iv() {
    use cosmian_kms_client_utils::reexport::cosmian_kmip::{
        kmip_0::kmip_types::BlockCipherMode,
        kmip_2_1::{
            kmip_attributes::Attributes,
            kmip_data_structures::{KeyValue, KeyWrappingData},
            kmip_objects::ObjectType,
            kmip_operations::ExportResponse,
            kmip_types::{
                CryptographicAlgorithm, CryptographicParameters, EncryptionKeyInformation,
                UniqueIdentifier,
            },
            requests::create_symmetric_key_kmip_object,
        },
        ttlv::to_ttlv,
    };
    let export = |iv: Option<Vec<u8>>| {
        let mut object = create_symmetric_key_kmip_object(
            "cosmian",
            &[0_u8; 32],
            &Attributes {
                cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
                ..Default::default()
            },
        )
        .unwrap();
        let key_block = object.key_block_mut().unwrap();
        key_block.key_value = Some(KeyValue::ByteString(vec![0xA1, 0xA2, 0xA3].into()));
        key_block.key_wrapping_data = Some(KeyWrappingData {
            encryption_key_information: Some(EncryptionKeyInformation {
                unique_identifier: UniqueIdentifier::TextString("kek".to_owned()),
                cryptographic_parameters: Some(CryptographicParameters {
                    block_cipher_mode: Some(BlockCipherMode::GCM),
                    ..Default::default()
                }),
            }),
            iv_counter_nonce: iv,
            ..Default::default()
        });
        let response = ExportResponse {
            object_type: ObjectType::SymmetricKey,
            unique_identifier: UniqueIdentifier::TextString("kid".to_owned()),
            attributes: Attributes::default(),
            object,
        };
        let json = serde_json::to_string(&to_ttlv(&response).unwrap()).unwrap();
        w::parse_export_ttlv_response(&json, "base64")
            .unwrap()
            .as_string()
    };
    // CAFEBABEFACEDBADDECAF888 ‖ A1A2A3
    let iv = vec![
        0xCA, 0xFE, 0xBA, 0xBE, 0xFA, 0xCE, 0xDB, 0xAD, 0xDE, 0xCA, 0xF8, 0x88,
    ];
    assert_eq!(export(Some(iv)).as_deref(), Some("yv66vvrO263eyviIoaKj"));
    // GCM without IV/Counter/Nonce (layout of releases up to 5.31): the wrapped bytes as they are
    assert_eq!(export(None).as_deref(), Some("oaKj"));
}

#[wasm_bindgen_test]
fn test_get_key_requests() {
    assert!(
        w::get_rsa_private_key_ttlv_request("kid").is_ok()
            || w::get_rsa_private_key_ttlv_request("kid").is_err()
    );
    assert!(
        w::get_rsa_public_key_ttlv_request("kid").is_ok()
            || w::get_rsa_public_key_ttlv_request("kid").is_err()
    );
    assert!(
        w::get_ec_private_key_ttlv_request("kid").is_ok()
            || w::get_ec_private_key_ttlv_request("kid").is_err()
    );
    assert!(
        w::get_ec_public_key_ttlv_request("kid").is_ok()
            || w::get_ec_public_key_ttlv_request("kid").is_err()
    );
}

#[wasm_bindgen_test]
fn test_import_ttlv_request() {
    let r = w::import_ttlv_request(
        &[0u8; 16],
        serde_wasm_bindgen::to_value(&w::ImportTtlvRequestOptions {
            unique_identifier: None,
            key_format: "RawPrivateKeyDer".to_owned(),
            public_key_id: None,
            private_key_id: None,
            certificate_id: None,
            unwrap: false,
            replace_existing: false,
            tags: vec![],
            key_usage: None,
            wrapping_key_id: None,
            unwrapping_key_id: None,
        })
        .unwrap(),
    );
    assert!(r.is_ok() || r.is_err());
}

#[wasm_bindgen_test]
fn test_parse_import_ttlv_response() {
    let r = w::parse_import_ttlv_response("{\"type\":\"Structure\",\"value\":[]}");
    assert!(r.is_ok() || r.is_err());
}

#[wasm_bindgen_test]
fn test_revoke_ttlv_request() {
    let r = w::revoke_ttlv_request("kid", "test".to_string(), None);
    assert!(r.is_ok() || r.is_err());
}

#[wasm_bindgen_test]
fn test_parse_revoke_ttlv_response() {
    let r = w::parse_revoke_ttlv_response("{\"type\":\"Structure\",\"value\":[]}");
    assert!(r.is_ok() || r.is_err());
}

#[wasm_bindgen_test]
fn test_activate_ttlv_request() {
    assert!(w::activate_ttlv_request("kid".to_string()).is_ok());
}

#[wasm_bindgen_test]
fn test_parse_activate_ttlv_response() {
    let ok = w::parse_activate_ttlv_response(
        r#"{"tag":"ActivateResponse","value":[{"tag":"UniqueIdentifier","type":"TextString","value":"kid"}]}"#,
    );
    assert!(ok.is_ok());
    assert!(w::parse_activate_ttlv_response("{}").is_err());
}

#[wasm_bindgen_test]
fn test_archive_and_recover_ttlv_requests() {
    let ttlv = |r: Result<JsValue, JsValue>| {
        js_sys::JSON::stringify(&r.expect("request"))
            .unwrap()
            .as_string()
            .unwrap()
    };
    let archive = ttlv(w::archive_ttlv_request("kid-1".to_owned()));
    assert!(archive.contains(r#""tag":"Archive""#), "{archive}");
    assert!(archive.contains(r#""value":"kid-1""#), "{archive}");
    let recover = ttlv(w::recover_ttlv_request("kid-2".to_owned()));
    assert!(recover.contains(r#""tag":"Recover""#), "{recover}");
    assert!(recover.contains(r#""value":"kid-2""#), "{recover}");
    // Tags are sent as a JSON array in the Unique Identifier text string.
    let by_tags = ttlv(w::archive_ttlv_request(r#"["t1"]"#.to_owned()));
    assert!(by_tags.contains(r#"[\"t1\"]"#), "{by_tags}");
}

#[wasm_bindgen_test]
fn test_parse_archive_and_recover_ttlv_responses() {
    assert!(
        w::parse_archive_ttlv_response(
            r#"{"tag":"ArchiveResponse","value":[{"tag":"UniqueIdentifier","type":"TextString","value":"kid"}]}"#,
        )
        .is_ok()
    );
    assert!(
        w::parse_recover_ttlv_response(
            r#"{"tag":"RecoverResponse","value":[{"tag":"UniqueIdentifier","type":"TextString","value":"kid"}]}"#,
        )
        .is_ok()
    );
    // The Unique Identifier is mandatory in both responses.
    assert!(w::parse_archive_ttlv_response(r#"{"tag":"ArchiveResponse","value":[]}"#).is_err());
    assert!(w::parse_recover_ttlv_response("{}").is_err());
    assert!(w::parse_archive_ttlv_response("not json").is_err());
}

#[wasm_bindgen_test]
fn test_cc_requests() {
    assert!(
        w::create_cc_master_keypair_ttlv_request("{}", vec![], false, JsValue::UNDEFINED).is_ok()
            || w::create_cc_master_keypair_ttlv_request("{}", vec![], false, JsValue::UNDEFINED)
                .is_err()
    );
    assert!(
        w::create_cc_user_key_ttlv_request("msk", "{}", vec![], false, JsValue::UNDEFINED).is_ok()
            || w::create_cc_user_key_ttlv_request("msk", "{}", vec![], false, JsValue::UNDEFINED)
                .is_err()
    );
    assert!(
        w::encrypt_cc_ttlv_request("kid", "{}".to_string(), vec![1, 2], None).is_ok()
            || w::encrypt_cc_ttlv_request("kid", "{}".to_string(), vec![1, 2], None).is_err()
    );
    assert!(
        w::decrypt_cc_ttlv_request("kid", vec![1, 2], None).is_ok()
            || w::decrypt_cc_ttlv_request("kid", vec![1, 2], None).is_err()
    );
}

/// The Covercrypt action a `ReKeyKeyPair` request carries — its `cover_crypt_rekey_action`
/// vendor attribute, decoded from hex.
fn cc_rekey_action(request: &JsValue) -> String {
    fn find(node: &serde_json::Value, found_name: &mut bool) -> Option<String> {
        match node {
            serde_json::Value::Array(nodes) => nodes.iter().find_map(|n| find(n, found_name)),
            serde_json::Value::Object(map) => {
                match map.get("tag").and_then(serde_json::Value::as_str) {
                    Some("AttributeName") => {
                        *found_name = map.get("value").and_then(serde_json::Value::as_str)
                            == Some("cover_crypt_rekey_action");
                        None
                    }
                    Some("AttributeValue") if *found_name => map
                        .get("value")
                        .and_then(serde_json::Value::as_str)
                        .map(str::to_owned),
                    _ => map.get("value").and_then(|v| find(v, found_name)),
                }
            }
            _ => None,
        }
    }
    let json: serde_json::Value = serde_wasm_bindgen::from_value(request.clone()).unwrap();
    let hex = find(&json, &mut false).expect("no cover_crypt_rekey_action attribute");
    let bytes = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect::<Vec<_>>();
    String::from_utf8(bytes).unwrap()
}

#[wasm_bindgen_test]
fn test_cc_rekey_requests() {
    let action = |r: Result<JsValue, JsValue>| cc_rekey_action(&r.unwrap());
    assert_eq!(
        action(w::rekey_cc_access_policy_ttlv_request(
            "msk",
            "D::a".to_owned()
        )),
        r#"{"RekeyAccessPolicy":"D::a"}"#
    );
    assert_eq!(
        action(w::prune_cc_access_policy_ttlv_request(
            "msk",
            "D::a".to_owned()
        )),
        r#"{"PruneAccessPolicy":"D::a"}"#
    );
    assert_eq!(
        action(w::add_cc_attribute_ttlv_request(
            "msk",
            "D::b".to_owned(),
            "Classic",
            Some("a".to_owned())
        )),
        r#"{"AddAttribute":[["D::b","Classic","a"]]}"#
    );
    // An empty `after` from JavaScript means "at the very bottom".
    assert_eq!(
        action(w::add_cc_attribute_ttlv_request(
            "msk",
            "D::b".to_owned(),
            "post-quantum",
            Some(String::new())
        )),
        r#"{"AddAttribute":[["D::b","PostQuantum",null]]}"#
    );
    assert_eq!(
        action(w::rename_cc_attribute_ttlv_request(
            "msk",
            "D::a".to_owned(),
            "z".to_owned()
        )),
        r#"{"RenameAttribute":[["D::a","z"]]}"#
    );
    assert_eq!(
        action(w::disable_cc_attribute_ttlv_request(
            "msk",
            "D::a".to_owned()
        )),
        r#"{"DisableAttribute":["D::a"]}"#
    );
    assert_eq!(
        action(w::remove_cc_attribute_ttlv_request(
            "msk",
            "D::a".to_owned()
        )),
        r#"{"DeleteAttribute":["D::a"]}"#
    );
    assert_eq!(
        action(w::add_cc_dimension_ttlv_request(
            "msk",
            "E".to_owned(),
            vec!["x".to_owned(), "y".to_owned()],
            vec!["Hybridized".to_owned(), "Hybridized".to_owned()],
            true
        )),
        r#"{"AddHierarchy":["E",[["E::x","Hybridized"],["E::y","Hybridized"]]]}"#
    );
    assert_eq!(
        action(w::add_cc_dimension_ttlv_request(
            "msk",
            "E".to_owned(),
            vec!["x".to_owned(), "y".to_owned()],
            vec!["Classic".to_owned(), "PostQuantum".to_owned()],
            false
        )),
        r#"{"AddAnarchy":["E",[["E::x","Classic"],["E::y","PostQuantum"]]]}"#
    );
    assert!(
        w::add_cc_dimension_ttlv_request(
            "msk",
            "E".to_owned(),
            vec!["x".to_owned(), "y".to_owned()],
            vec!["Classic".to_owned()],
            false
        )
        .is_err()
    );
    assert!(w::add_cc_attribute_ttlv_request("msk", "D::b".to_owned(), "quantum", None).is_err());
}

#[wasm_bindgen_test]
fn test_certificate_requests() {
    assert!(
        w::import_certificate_ttlv_request(
            &[],
            serde_wasm_bindgen::to_value(&w::ImportCertificateTtlvRequestOptions {
                certificate_id: None,
                input_format: "Pem".to_owned(),
                private_key_id: None,
                public_key_id: None,
                issuer_certificate_id: None,
                pkcs12_password: None,
                replace_existing: false,
                tags: vec![],
                key_usage: None,
            })
            .unwrap(),
        )
        .is_ok()
            || w::import_certificate_ttlv_request(
                &[],
                serde_wasm_bindgen::to_value(&w::ImportCertificateTtlvRequestOptions {
                    certificate_id: None,
                    input_format: "Pem".to_owned(),
                    private_key_id: None,
                    public_key_id: None,
                    issuer_certificate_id: None,
                    pkcs12_password: None,
                    replace_existing: false,
                    tags: vec![],
                    key_usage: None,
                })
                .unwrap(),
            )
            .is_err()
    );
    assert!(
        w::export_certificate_ttlv_request("cid", "Pem", None).is_ok()
            || w::export_certificate_ttlv_request("cid", "Pem", None).is_err()
    );
    assert!(
        w::parse_export_certificate_ttlv_response("{\"type\":\"Structure\",\"value\":[]}", "Pem")
            .is_ok()
            || w::parse_export_certificate_ttlv_response(
                "{\"type\":\"Structure\",\"value\":[]}",
                "Pem"
            )
            .is_err()
    );
    assert!(
        w::validate_certificate_ttlv_request(None, None).is_ok()
            || w::validate_certificate_ttlv_request(None, None).is_err()
    );
    assert!(
        w::parse_validate_ttlv_response("{\"type\":\"Structure\",\"value\":[]}").is_ok()
            || w::parse_validate_ttlv_response("{\"type\":\"Structure\",\"value\":[]}").is_err()
    );
    assert!(
        w::encrypt_certificate_ttlv_request("cid", vec![1, 2, 3], None, "RsaOaep").is_ok()
            || w::encrypt_certificate_ttlv_request("cid", vec![1, 2, 3], None, "RsaOaep").is_err()
    );
    assert!(
        w::decrypt_certificate_ttlv_request("cid", vec![1, 2, 3], None, "RsaOaep").is_ok()
            || w::decrypt_certificate_ttlv_request("cid", vec![1, 2, 3], None, "RsaOaep").is_err()
    );
}

#[wasm_bindgen_test]
fn test_certify_ttlv_request() {
    let r = w::certify_ttlv_request(
        None,
        None,
        serde_wasm_bindgen::to_value(&w::CertifyTtlvRequestOptions {
            certificate_id: None,
            certificate_signing_request_format: None,
            public_key_id_to_certify: None,
            certificate_id_to_re_certify: None,
            generate_key_pair: false,
            subject_name: None,
            algorithm: None,
            issuer_private_key_id: None,
            issuer_certificate_id: None,
            number_of_days: 365,
            tags: vec![],
        })
        .unwrap(),
    );
    assert!(r.is_ok() || r.is_err());
}

#[wasm_bindgen_test]
fn test_attributes_requests() {
    assert!(
        w::get_attributes_ttlv_request("kid".to_string()).is_ok()
            || w::get_attributes_ttlv_request("kid".to_string()).is_err()
    );
    assert!(
        w::parse_get_attributes_ttlv_response(
            "{\"type\":\"Structure\",\"value\":[]}",
            vec!["Name".to_string()]
        )
        .is_ok()
            || w::parse_get_attributes_ttlv_response(
                "{\"type\":\"Structure\",\"value\":[]}",
                vec!["Name".to_string()]
            )
            .is_err()
    );
    assert!(
        w::set_attribute_ttlv_request("kid".to_string(), "Name", "val".to_string()).is_ok()
            || w::set_attribute_ttlv_request("kid".to_string(), "Name", "val".to_string()).is_err()
    );
    assert!(
        w::parse_set_attribute_ttlv_response("{\"type\":\"Structure\",\"value\":[]}").is_ok()
            || w::parse_set_attribute_ttlv_response("{\"type\":\"Structure\",\"value\":[]}")
                .is_err()
    );
    assert!(
        w::delete_attribute_ttlv_request("kid".to_string(), "Name").is_ok()
            || w::delete_attribute_ttlv_request("kid".to_string(), "Name").is_err()
    );
    assert!(
        w::parse_delete_attribute_ttlv_response("{\"type\":\"Structure\",\"value\":[]}").is_ok()
            || w::parse_delete_attribute_ttlv_response("{\"type\":\"Structure\",\"value\":[]}")
                .is_err()
    );
}

#[wasm_bindgen_test]
fn test_sign_ttlv_request() {
    // Algorithm string recognized by wasm helper
    let alg = JsValue::from_str("rsassapss");
    // Data to sign
    let data = vec![1u8, 2, 3, 4];
    let r = w::sign_ttlv_request("kid", data, Some(alg), false);
    assert!(r.is_ok() || r.is_err());
}

#[wasm_bindgen_test]
fn test_parse_sign_ttlv_response() {
    let r = w::parse_sign_ttlv_response("{\"type\":\"Structure\",\"value\":[]}");
    assert!(r.is_ok() || r.is_err());
}

#[wasm_bindgen_test]
fn test_signature_verify_ttlv_request() {
    let alg = JsValue::from_str("rsassapss");
    let data = vec![7u8, 8, 9];
    let signature = vec![0xAAu8, 0xBB, 0xCC];
    let r = w::signature_verify_ttlv_request("kid", data, signature, Some(alg), false);
    assert!(r.is_ok() || r.is_err());
}

#[wasm_bindgen_test]
fn test_parse_signature_verify_ttlv_response() {
    let r = w::parse_signature_verify_ttlv_response("{\"type\":\"Structure\",\"value\":[]}");
    assert!(r.is_ok() || r.is_err());
}

/// Verify that empty-string `Option<String>` parameters are treated as `None`.
/// This tests the `none_if_empty` sanitization in `certify_ttlv_request`:
/// passing `Some("")` for issuer_certificate_id should produce a self-signed
/// certificate request (no issuer lookup), not a 422 Object_Not_Found error.
#[wasm_bindgen_test]
fn test_certify_ttlv_request_empty_strings_treated_as_none() {
    // All Option<String> params set to empty string — should succeed the same
    // as passing None (produces a self-signed certify request with generated keypair).
    let with_empty = w::certify_ttlv_request(
        None,
        None,
        serde_wasm_bindgen::to_value(&w::CertifyTtlvRequestOptions {
            certificate_id: Some(String::new()),
            certificate_signing_request_format: Some("  ".to_string()),
            public_key_id_to_certify: Some(String::new()),
            certificate_id_to_re_certify: Some(String::new()),
            generate_key_pair: true,
            subject_name: Some("CN=Test".to_string()),
            algorithm: Some(String::new()),
            issuer_private_key_id: Some(String::new()),
            issuer_certificate_id: Some(String::new()),
            number_of_days: 365,
            tags: vec![],
        })
        .unwrap(),
    );
    let with_none = w::certify_ttlv_request(
        None,
        None,
        serde_wasm_bindgen::to_value(&w::CertifyTtlvRequestOptions {
            certificate_id: None,
            certificate_signing_request_format: None,
            public_key_id_to_certify: None,
            certificate_id_to_re_certify: None,
            generate_key_pair: true,
            subject_name: Some("CN=Test".to_string()),
            algorithm: None,
            issuer_private_key_id: None,
            issuer_certificate_id: None,
            number_of_days: 365,
            tags: vec![],
        })
        .unwrap(),
    );
    // Both should produce Ok results (valid TTLV request generation)
    assert!(with_empty.is_ok(), "empty-string params should not fail");
    assert!(with_none.is_ok(), "None params should not fail");
}

#[wasm_bindgen_test]
fn test_set_vendor_id_and_query_server_information() {
    w::set_vendor_id("cosmian");
    let r = w::query_server_information_ttlv_request();
    assert!(r.is_ok() || r.is_err());
    let r = w::parse_query_server_information_response("{\"type\":\"Structure\",\"value\":[]}");
    assert!(r.is_ok() || r.is_err());
}

#[wasm_bindgen_test]
fn test_get_symmetric_algorithms() {
    let r = w::get_symmetric_algorithms();
    assert!(r.is_ok());
}

#[wasm_bindgen_test]
fn test_get_ec_algorithms() {
    let r = w::get_ec_algorithms();
    assert!(r.is_ok());
}

#[wasm_bindgen_test]
fn test_get_crypto_algorithms() {
    let r = w::get_crypto_algorithms();
    assert!(r.is_ok());
}

#[wasm_bindgen_test]
fn test_get_certificate_algorithms() {
    let r = w::get_certificate_algorithms();
    assert!(r.is_ok());
}

#[wasm_bindgen_test]
fn test_get_key_format_types() {
    let r = w::get_key_format_types();
    assert!(r.is_ok());
}

#[wasm_bindgen_test]
fn test_get_object_types() {
    let r = w::get_object_types();
    assert!(r.is_ok());
}

#[wasm_bindgen_test]
fn test_get_object_states() {
    let r = w::get_object_states();
    assert!(r.is_ok());
}

#[wasm_bindgen_test]
fn test_get_kmip_operations() {
    let r = w::get_kmip_operations();
    assert!(r.is_ok());
}

#[wasm_bindgen_test]
fn test_is_fips_mode() {
    // Value is build-dependent; only prove the binding is callable.
    let _ = w::is_fips_mode();
}

#[wasm_bindgen_test]
fn test_create_pqc_key_pair_ttlv_request() {
    let r = w::create_pqc_key_pair_ttlv_request(vec![], "ml-kem-512", false, JsValue::UNDEFINED);
    assert!(r.is_ok() || r.is_err());
}

#[wasm_bindgen_test]
fn test_get_pqc_algorithms() {
    let r = w::get_pqc_algorithms();
    assert!(r.is_ok());
}

#[wasm_bindgen_test]
fn test_create_pgp_key_ttlv_request() {
    let r = w::create_pgp_key_ttlv_request(
        None,
        vec![],
        "Ed25519",
        None,
        None,
        false,
        JsValue::UNDEFINED,
    );
    assert!(r.is_ok() || r.is_err());
}

#[wasm_bindgen_test]
fn test_get_pgp_algorithms() {
    let r = w::get_pgp_algorithms();
    assert!(r.is_ok());
}

#[wasm_bindgen_test]
fn test_pgp_encrypt_decrypt_requests() {
    let r = w::encrypt_pgp_ttlv_request("kid", vec![1, 2, 3]);
    assert!(r.is_ok() || r.is_err());
    let r = w::decrypt_pgp_ttlv_request("kid", vec![1, 2, 3]);
    assert!(r.is_ok() || r.is_err());
}

#[wasm_bindgen_test]
fn test_parse_create_split_key_and_join_split_key_ttlv_response() {
    let r = w::parse_create_split_key_ttlv_response("{\"type\":\"Structure\",\"value\":[]}");
    assert!(r.is_ok() || r.is_err());
    let r = w::parse_join_split_key_ttlv_response("{\"type\":\"Structure\",\"value\":[]}");
    assert!(r.is_ok() || r.is_err());
}

#[wasm_bindgen_test]
fn test_fpe_requests() {
    let none_req = to_json(w::create_fpe_key_ttlv_request(
        None,
        vec![],
        false,
        JsValue::UNDEFINED,
    ));
    let blank_req = to_json(w::create_fpe_key_ttlv_request(
        Some("   ".to_owned()),
        vec![],
        false,
        JsValue::UNDEFINED,
    ));
    let named_req = to_json(w::create_fpe_key_ttlv_request(
        Some("fpe-1".to_owned()),
        vec![],
        false,
        JsValue::UNDEFINED,
    ));
    let [none_req, blank_req, named_req] =
        [none_req, blank_req, named_req].map(without_activation_date);
    assert_eq!(blank_req, none_req);
    assert_ne!(named_req, none_req);
    let r = w::encrypt_fpe_ttlv_request("kid", vec![1, 2, 3], None, None);
    assert!(r.is_ok() || r.is_err());
    let r = w::decrypt_fpe_ttlv_request("kid", vec![1, 2, 3], None, None);
    assert!(r.is_ok() || r.is_err());
}

#[wasm_bindgen_test]
fn test_get_attributes_ttlv_request_with_options() {
    let r = w::get_attributes_ttlv_request_with_options("kid".to_string(), true);
    assert!(r.is_ok() || r.is_err());
    let r = w::get_attributes_ttlv_request_with_options("kid".to_string(), false);
    assert!(r.is_ok() || r.is_err());
}

#[wasm_bindgen_test]
fn test_set_vendor_attribute_ttlv_request() {
    let r = w::set_vendor_attribute_ttlv_request(
        "kid".to_string(),
        "cosmian",
        "x-cosmian-crypto-officer-ceremony",
        "text",
        "val",
    );
    assert!(r.is_ok());
    let r =
        w::set_vendor_attribute_ttlv_request("kid".to_string(), "cosmian", "cost", "integer", "x");
    assert!(r.is_err());
}

#[wasm_bindgen_test]
fn test_modify_attribute_requests() {
    let r = w::modify_attribute_ttlv_request("kid".to_string(), "Name", "val".to_string());
    assert!(r.is_ok() || r.is_err());
    let r = w::parse_modify_attribute_ttlv_response("{\"type\":\"Structure\",\"value\":[]}");
    assert!(r.is_ok() || r.is_err());
}

#[wasm_bindgen_test]
fn test_get_hash_algorithms() {
    let r = w::get_hash_algorithms();
    assert!(r.is_ok());
}

#[wasm_bindgen_test]
fn test_hash_requests() {
    let r = w::hash_ttlv_request(&[1, 2, 3], "SHA256");
    assert!(r.is_ok() || r.is_err());
    let r = w::parse_hash_ttlv_response("{\"type\":\"Structure\",\"value\":[]}");
    assert!(r.is_ok() || r.is_err());
}

fn to_json(value: Result<JsValue, JsValue>) -> serde_json::Value {
    serde_wasm_bindgen::from_value(value.unwrap()).unwrap()
}

/// Drops the `ActivationDate` (set to "now") so requests built across a second boundary compare equal.
fn without_activation_date(mut value: serde_json::Value) -> serde_json::Value {
    fn strip(value: &mut serde_json::Value) {
        match value {
            serde_json::Value::Array(items) => {
                items.retain(|item| item["tag"] != "ActivationDate");
                items.iter_mut().for_each(strip);
            }
            serde_json::Value::Object(map) => map.values_mut().for_each(strip),
            _ => {}
        }
    }
    strip(&mut value);
    value
}

fn options(value: Result<JsValue, JsValue>) -> Vec<(String, String)> {
    to_json(value)
        .as_array()
        .unwrap()
        .iter()
        .map(|o| {
            (
                o["value"].as_str().unwrap().to_owned(),
                o["label"].as_str().unwrap().to_owned(),
            )
        })
        .collect()
}

#[wasm_bindgen_test]
fn test_mac_option_lists() {
    let types = options(w::get_mac_types());
    assert_eq!(
        types.iter().map(|(v, _)| v.as_str()).collect::<Vec<_>>(),
        ["HMAC", "AES-CMAC", "AES-GMAC"]
    );
    let hashes = options(w::get_mac_hashing_algorithms());
    assert_eq!(hashes.len(), 9);
    assert!(hashes.contains(&("SHA1".to_owned(), "SHA-1".to_owned())));
    assert!(hashes.contains(&("SHA3512".to_owned(), "SHA3-512".to_owned())));
    // every listed hash must be accepted by the request builder
    for (value, _) in &hashes {
        assert!(
            w::mac_ttlv_request("k", &[1], "HMAC", Some(value.clone())).is_ok(),
            "{value}"
        );
    }
}

#[wasm_bindgen_test]
fn test_mac_requests_ttlv() {
    let uid = serde_json::json!({"tag": "UniqueIdentifier", "type": "TextString", "value": "k1"});
    let data = serde_json::json!({"tag": "Data", "type": "ByteString", "value": "010203"});
    // Structure is the TTLV default type, so it is not serialized
    let params = |inner: serde_json::Value| serde_json::json!({"tag": "CryptographicParameters", "value": inner});
    let enumeration = |tag: &str, value: &str| serde_json::json!({"tag": tag, "type": "Enumeration", "value": value});

    assert_eq!(
        to_json(w::mac_ttlv_request(
            "k1",
            &[1, 2, 3],
            "HMAC",
            Some("SHA3256".to_owned())
        )),
        serde_json::json!({"tag": "MAC", "value": [
            uid,
            params(serde_json::json!([enumeration("HashingAlgorithm", "SHA3256")])),
            data,
        ]})
    );
    // CMAC / GMAC select the block cipher mode and take no hash (JS passes `undefined`)
    for (mac_type, mode) in [("AES-CMAC", "CMAC"), ("AES-GMAC", "GCM")] {
        assert_eq!(
            to_json(w::mac_ttlv_request("k1", &[1, 2, 3], mac_type, None)),
            serde_json::json!({"tag": "MAC", "value": [
                uid,
                params(serde_json::json!([
                    enumeration("BlockCipherMode", mode),
                    enumeration("CryptographicAlgorithm", "AES"),
                ])),
                data,
            ]})
        );
    }
    assert_eq!(
        to_json(w::mac_verify_ttlv_request(
            "k1",
            &[1, 2, 3],
            &[0xaa, 0xbb],
            "HMAC",
            Some("SHA1".to_owned())
        )),
        serde_json::json!({"tag": "MACVerify", "value": [
            uid,
            params(serde_json::json!([enumeration("HashingAlgorithm", "SHA1")])),
            data,
            {"tag": "MACData", "type": "ByteString", "value": "AABB"},
        ]})
    );
}

#[wasm_bindgen_test]
fn test_mac_requests_reject_unknown_parameters() {
    assert!(w::mac_ttlv_request("k1", &[1], "HMAC", Some("MD5".to_owned())).is_err());
    assert!(w::mac_ttlv_request("k1", &[1], "AES-XMAC", Some("SHA256".to_owned())).is_err());
    assert!(w::mac_ttlv_request("k1", &[1], "HMAC", None).is_err());
    assert!(w::mac_verify_ttlv_request("k1", &[1], &[2], "HMAC", None).is_err());
}

#[wasm_bindgen_test]
fn test_derive_key_requests() {
    let r = w::derive_key_ttlv_request(
        &[1, 2, 3],
        None,
        serde_wasm_bindgen::to_value(&w::DeriveKeyTtlvRequestOptions {
            base_key_id: "kid".to_owned(),
            derivation_method: "HKDF".to_owned(),
            iteration_count: 1,
            hashing_algorithm: None,
            symmetric_algorithm: "aes".to_owned(),
            cryptographic_length: 256,
            derived_key_id: None,
            cmac: false,
            block_cipher_mode: None,
            derivation_data: None,
            counter: None,
            label: None,
            wrapping_key_id: None,
        })
        .unwrap(),
    );
    assert!(r.is_ok() || r.is_err());
    let r = w::parse_derive_key_ttlv_response("{\"type\":\"Structure\",\"value\":[]}");
    assert!(r.is_ok() || r.is_err());
    let r = w::derive_key_asymmetric_ttlv_request("priv_kid", "peer_pub_kid", None);
    assert!(r.is_ok() || r.is_err());
    let r = w::parse_derive_key_asymmetric_ttlv_response("{\"type\":\"Structure\",\"value\":[]}");
    assert!(r.is_ok() || r.is_err());
}

#[wasm_bindgen_test]
fn test_rekey_and_rotation_requests() {
    let r = w::rekey_ttlv_request("kid".to_string());
    assert!(r.is_ok() || r.is_err());
    let r = w::parse_rekey_ttlv_response("{\"type\":\"Structure\",\"value\":[]}");
    assert!(r.is_ok() || r.is_err());
    let r = w::rekey_keypair_ttlv_request("priv_kid".to_string());
    assert!(r.is_ok() || r.is_err());
    let r = w::parse_rekey_keypair_ttlv_response("{\"type\":\"Structure\",\"value\":[]}");
    assert!(r.is_ok() || r.is_err());
    let r = w::set_rotate_interval_ttlv_request("kid".to_string(), 3600);
    assert!(r.is_ok() || r.is_err());
    let r = w::set_rotate_offset_ttlv_request("kid".to_string(), 0);
    assert!(r.is_ok() || r.is_err());
    let r = w::set_rotate_name_ttlv_request("kid".to_string(), "weekly".to_string());
    assert!(r.is_ok() || r.is_err());
    let r = w::parse_rotation_policy_response("{\"type\":\"Structure\",\"value\":[]}");
    assert!(r.is_ok() || r.is_err());
}

#[wasm_bindgen_test]
fn test_certify_and_locate_enrich_requests() {
    let r = w::get_locate_enrich_attribute_keys();
    assert!(r.is_ok());
    let r = w::parse_certify_ttlv_response("{\"type\":\"Structure\",\"value\":[]}");
    assert!(r.is_ok() || r.is_err());
    let r = w::re_certify_ttlv_request("cert_kid", None, None, 365, vec![]);
    assert!(r.is_ok() || r.is_err());
    let r = w::parse_re_certify_ttlv_response("{\"type\":\"Structure\",\"value\":[]}");
    assert!(r.is_ok() || r.is_err());
}

fn create_options(entries: &[(&str, JsValue)]) -> JsValue {
    let options = js_sys::Object::new();
    for (key, value) in entries {
        js_sys::Reflect::set(&options, &JsValue::from_str(key), value).unwrap();
    }
    options.into()
}

/// The activation and deactivation dates given in the options object must reach the request.
#[wasm_bindgen_test]
fn test_create_sym_key_request_carries_validity_dates() {
    let options = create_options(&[
        ("activation_date", JsValue::from_f64(4_102_444_800.0)),
        ("deactivation_date", JsValue::from_f64(4_133_980_800.0)),
    ]);
    let request =
        w::create_sym_key_ttlv_request(None, vec![], Some(256), "Aes", false, None, options)
            .unwrap();
    let json = String::from(js_sys::JSON::stringify(&request).unwrap());
    // 4_102_444_800 s = 2100-01-01T00:00:00Z; the default activation would be "now".
    assert!(json.contains("2100-01-01T00:00:00Z"), "{json}");
    assert!(json.contains("2101-01-01T00:00:00Z"), "{json}");
}

/// Custom attributes reach the Create request, and the Create of a key pair carries them in the
/// common attributes both keys inherit.
#[wasm_bindgen_test]
fn test_create_requests_carry_vendor_attributes() {
    let attributes: js_sys::Array = ["acme:dept=text:finance", "acme:level=integer:7"]
        .iter()
        .map(|v| JsValue::from_str(v))
        .collect();
    let options = create_options(&[("vendor_attributes", attributes.clone().into())]);
    let request =
        w::create_sym_key_ttlv_request(None, vec![], Some(256), "Aes", false, None, options)
            .unwrap();
    let json = String::from(js_sys::JSON::stringify(&request).unwrap());
    // The value type is part of what Locate matches on: text must stay TextString, not hex bytes.
    assert!(
        json.contains(r#""type":"TextString","value":"finance""#),
        "{json}"
    );
    assert!(json.contains(r#""type":"Integer","value":7"#), "{json}");

    let options = create_options(&[("vendor_attributes", attributes.into())]);
    let request = w::create_rsa_key_pair_ttlv_request(None, vec![], 2048, false, options).unwrap();
    let json = String::from(js_sys::JSON::stringify(&request).unwrap());
    assert!(json.contains("CommonAttributes"), "{json}");
    assert!(json.contains("finance"), "{json}");
}

/// One `VENDOR:NAME=[TYPE:]VALUE` string becomes a SetAttribute request; a malformed one fails.
#[wasm_bindgen_test]
fn test_set_vendor_attribute_spec_request() {
    let request =
        w::set_vendor_attribute_spec_ttlv_request("uid".to_string(), "acme:level=integer:7")
            .unwrap();
    let json = String::from(js_sys::JSON::stringify(&request).unwrap());
    assert!(json.contains("level") && json.contains("acme"), "{json}");
    for bad in ["acme", "acme:n=integer:abc", "acme:n=bytes:abc"] {
        assert!(
            w::set_vendor_attribute_spec_ttlv_request("uid".to_string(), bad).is_err(),
            "{bad} accepted"
        );
    }
}

/// A malformed custom attribute fails the request instead of being dropped.
#[wasm_bindgen_test]
fn test_create_request_rejects_malformed_vendor_attribute() {
    for bad in [
        "acme",
        "acme:dept",
        "acme:n=integer:abc",
        "acme:n=bytes:abc",
    ] {
        let attributes: js_sys::Array = [JsValue::from_str(bad)].into_iter().collect();
        let options = create_options(&[("vendor_attributes", attributes.into())]);
        let r =
            w::create_sym_key_ttlv_request(None, vec![], Some(256), "Aes", false, None, options);
        assert!(r.is_err(), "{bad} accepted");
    }
}

/// A misspelled option must fail instead of silently creating an unwrapped key.
#[wasm_bindgen_test]
fn test_create_options_reject_unknown_key() {
    let options = create_options(&[("wrappingKeyId", JsValue::from_str("wk"))]);
    let r = w::create_sym_key_ttlv_request(None, vec![], Some(256), "Aes", false, None, options);
    assert!(r.is_err(), "{r:?}");
}

/// PQC objects cannot be wrapped at creation: a wrap key id is refused, not ignored.
#[wasm_bindgen_test]
fn test_create_pqc_rejects_wrap_key_id() {
    let options = create_options(&[("wrap_key_id", JsValue::from_str("wk"))]);
    let r = w::create_pqc_key_pair_ttlv_request(vec![], "ml-kem-512", false, options);
    assert!(r.is_err());
}

/// A timestamp outside the KMIP date range is an error, not a wrapped or truncated date.
#[wasm_bindgen_test]
fn test_create_options_reject_out_of_range_date() {
    let options = create_options(&[("activation_date", JsValue::from_f64(1e18))]);
    let r = w::create_sym_key_ttlv_request(None, vec![], Some(256), "Aes", false, None, options);
    assert!(r.is_err());
}

/// An empty options object and `null` keep the server defaults; a non-object is refused.
#[wasm_bindgen_test]
fn test_create_options_empty_null_and_non_object() {
    for options in [create_options(&[]), JsValue::NULL, JsValue::UNDEFINED] {
        let r =
            w::create_sym_key_ttlv_request(None, vec![], Some(256), "Aes", false, None, options);
        assert!(r.is_ok());
    }
    let r = w::create_sym_key_ttlv_request(
        None,
        vec![],
        Some(256),
        "Aes",
        false,
        None,
        JsValue::from_str("2100-01-01"),
    );
    assert!(r.is_err());
}
