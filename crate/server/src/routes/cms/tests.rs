//! Tests of the CMS (RFC 5652) REST endpoints.
//!
//! The endpoints run in an in-process actix application backed by a real `KMS` (temporary
//! `SQLite` database) whose signer certificates are created with KMIP `Certify`. Structures are
//! produced and checked with the `openssl cms` command, an implementation independent of the
//! server's own.

#![expect(
    clippy::panic_in_result_fn,
    reason = "Result-returning tests assert with assert!/assert_eq!"
)]

use std::{path::Path, process::Command, sync::Arc};

use actix_web::{
    App,
    dev::Service,
    http::StatusCode,
    test,
    web::{self, Data},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use cosmian_kms_access::access::Access;
use cosmian_kms_server_database::reexport::{
    cosmian_kmip::{
        kmip_0::kmip_types::CryptographicUsageMask,
        kmip_2_1::{
            KmipOperation,
            kmip_attributes::Attributes,
            kmip_operations::{Certify, CreateKeyPair},
            kmip_types::{CertificateAttributes, CryptographicAlgorithm, UniqueIdentifier},
        },
        time_normalize,
    },
    cosmian_kms_crypto::openssl::kmip_private_key_to_openssl,
    cosmian_kms_interfaces::ObjectHandle,
};
use openssl::hash::MessageDigest;
use serde_json::{Value, json};

use super::{envelope, json_config, open, sign, verify};
use crate::{
    config::{ClapConfig, TspConfig},
    core::{
        KMS,
        certificate::retrieve_issuer_private_key_and_certificate,
        operations::{
            cms::{cms_open, cms_sign},
            disable_key::{KeyDisableRequest, set_keys_disabled},
        },
    },
    middlewares::UserId,
    result::KResult,
    tests::test_utils::{https_clap_config, test_kms_with_config},
};

const SIGNER: &str = "cms-signer";
const OTHER: &str = "cms-other";

fn config(tsa_uid: Option<&str>) -> ClapConfig {
    let mut conf = https_clap_config();
    if let Some(uid) = tsa_uid {
        conf.tsp = TspConfig {
            enabled: true,
            signing_key_uid: Some(uid.to_owned()),
            policy_oid: Some("1.3.6.1.4.1.99999.1".to_owned()),
            accuracy_seconds: 1,
            include_tsa_name: true,
        };
    }
    conf
}

/// Create a self-signed RSA 2048 certificate `uid` and its key for the default user.
async fn certify(kms: &KMS, uid: &str, owner: &UserId) -> KResult<()> {
    let attributes = Attributes {
        unique_identifier: Some(UniqueIdentifier::TextString(uid.to_owned())),
        cryptographic_algorithm: Some(CryptographicAlgorithm::RSA),
        cryptographic_length: Some(2048),
        activation_date: Some(time_normalize()?),
        cryptographic_usage_mask: Some(
            CryptographicUsageMask::Sign | CryptographicUsageMask::Decrypt,
        ),
        certificate_attributes: Some(CertificateAttributes::parse_subject_line(&format!(
            "C=FR, O=KMS Test, CN={uid}"
        ))?),
        ..Attributes::default()
    };
    kms.certify(
        Certify {
            attributes: Some(attributes),
            ..Certify::default()
        },
        owner,
    )
    .await?;
    Ok(())
}

/// A KMS with the self-signed certificates `cms-signer` and `cms-other` (default user).
async fn make_kms(tsa_uid: Option<&str>) -> KResult<Arc<KMS>> {
    cosmian_logger::log_init(None);
    let kms = Box::pin(test_kms_with_config(config(tsa_uid))).await?;
    let owner = UserId::from(kms.params.default_username.as_str());
    certify(&kms, SIGNER, &owner).await?;
    certify(&kms, OTHER, &owner).await?;
    Ok(kms)
}

fn owner(kms: &KMS) -> UserId {
    UserId::from(kms.params.default_username.as_str())
}

/// The private key UID of the certificate `uid`.
async fn key_uid(kms: &KMS, uid: &str) -> KResult<String> {
    let (key, _) = Box::pin(retrieve_issuer_private_key_and_certificate(
        None,
        Some(ObjectHandle::from(uid)),
        kms,
        &owner(kms),
    ))
    .await?;
    Ok(key.id().to_owned())
}

macro_rules! app {
    ($kms:expr) => {
        test::init_service(
            App::new().app_data(Data::new($kms.clone())).service(
                web::scope("/v1/cms")
                    .app_data(json_config())
                    .service(sign)
                    .service(verify)
                    .service(envelope)
                    .service(open),
            ),
        )
        .await
    };
}

fn b64(data: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(data)
}

fn unb64(value: &Value, field: &str) -> Vec<u8> {
    URL_SAFE_NO_PAD
        .decode(value[field].as_str().unwrap_or_else(|| panic!("{value}")))
        .unwrap()
}

/// POST `body` as JSON to `uri`: the status and the JSON answer.
async fn post<S, B>(app: &S, uri: &str, body: &Value) -> (StatusCode, Value)
where
    S: Service<
            actix_http::Request,
            Response = actix_web::dev::ServiceResponse<B>,
            Error = actix_web::Error,
        >,
    B: actix_web::body::MessageBody,
{
    post_raw(app, uri, "application/json", body.to_string().into_bytes()).await
}

async fn post_raw<S, B>(
    app: &S,
    uri: &str,
    content_type: &str,
    body: Vec<u8>,
) -> (StatusCode, Value)
where
    S: Service<
            actix_http::Request,
            Response = actix_web::dev::ServiceResponse<B>,
            Error = actix_web::Error,
        >,
    B: actix_web::body::MessageBody,
{
    let response = test::call_service(
        app,
        test::TestRequest::post()
            .uri(uri)
            .insert_header(("Content-Type", content_type))
            .set_payload(body)
            .to_request(),
    )
    .await;
    let status = response.status();
    let body = test::read_body(response).await;
    (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
}

/// Run `openssl <args>` in `dir`: whether it succeeded, and its output.
fn openssl(dir: &Path, args: &[&str]) -> (bool, String) {
    let output = Command::new("openssl")
        .args(args)
        .current_dir(dir)
        .output()
        .expect("the `openssl` command is required by the CMS tests");
    (
        output.status.success(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        ),
    )
}

/// A directory holding `<uid>.pem` (certificate) and `<uid>.key` (private key, taken from the
/// KMS for the sake of the test) for each of `uids`.
async fn workdir(kms: &KMS, uids: &[&str]) -> KResult<tempfile::TempDir> {
    let dir = tempfile::tempdir().unwrap();
    for uid in uids {
        let (key, cert) = Box::pin(retrieve_issuer_private_key_and_certificate(
            None,
            Some(ObjectHandle::from(*uid)),
            kms,
            &owner(kms),
        ))
        .await?;
        let cert = cosmian_kms_server_database::reexport::cosmian_kms_crypto::openssl::kmip_certificate_to_openssl(cert.object())?;
        std::fs::write(dir.path().join(format!("{uid}.pem")), cert.to_pem()?).unwrap();
        let key = kmip_private_key_to_openssl(key.object())?;
        std::fs::write(
            dir.path().join(format!("{uid}.key")),
            key.private_key_to_pem_pkcs8()?,
        )
        .unwrap();
    }
    Ok(dir)
}

#[tokio::test]
async fn openssl_verifies_what_the_endpoint_signs_attached_and_detached() -> KResult<()> {
    let kms = make_kms(None).await?;
    let app = app!(kms);
    let dir = workdir(&kms, &[SIGNER]).await?;
    let key = key_uid(&kms, SIGNER).await?;
    let content = b"the document to sign\n\x00\xff binary";
    std::fs::write(dir.path().join("data.bin"), content).unwrap();
    for (detached, hash) in [
        (false, None),
        (true, Some("SHA-384")),
        (true, Some("sha-512")),
    ] {
        let (status, body) = post(
            &app,
            "/v1/cms/sign",
            &json!({"signing_key_id": key, "data": b64(content), "detached": detached,
                    "hash_algorithm": hash}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        std::fs::write(dir.path().join("sig.der"), unb64(&body, "cms")).unwrap();
        let mut args = vec!["cms", "-verify", "-inform", "DER", "-in", "sig.der"];
        args.extend(["-binary", "-CAfile", "cms-signer.pem", "-purpose", "any"]);
        args.extend(["-out", "out.bin"]);
        if detached {
            args.extend(["-content", "data.bin"]);
        }
        let (ok, text) = openssl(dir.path(), &args);
        assert!(ok && text.contains("Verification successful"), "{text}");
        assert_eq!(std::fs::read(dir.path().join("out.bin")).unwrap(), content);
        // the embedded content is present iff not detached
        let embedded = unb64(&body, "cms")
            .windows(content.len())
            .any(|w| w == content);
        assert_eq!(embedded, !detached);
    }
    Ok(())
}

#[tokio::test]
async fn the_endpoint_verifies_what_openssl_signs_and_detects_tampering() -> KResult<()> {
    let kms = make_kms(None).await?;
    let app = app!(kms);
    let dir = workdir(&kms, &[SIGNER, OTHER]).await?;
    let content = b"signed by the openssl command";
    std::fs::write(dir.path().join("data.bin"), content).unwrap();
    let (ok, text) = openssl(
        dir.path(),
        &[
            "cms",
            "-sign",
            "-nodetach",
            "-binary",
            "-in",
            "data.bin",
            "-signer",
            "cms-signer.pem",
            "-inkey",
            "cms-signer.key",
            "-outform",
            "DER",
            "-out",
            "sig.der",
            "-md",
            "sha256",
        ],
    );
    assert!(ok, "{text}");
    let sig = std::fs::read(dir.path().join("sig.der")).unwrap();
    let ca = SIGNER;
    let (status, body) = post(
        &app,
        "/v1/cms/verify",
        &json!({"cms": b64(&sig), "ca_certificate_id": ca}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["valid"], true, "{body}");
    assert!(
        body["signer_subject"]
            .as_str()
            .is_some_and(|s| s.contains("CN=cms-signer")),
        "{body}"
    );
    assert!(
        body["signing_time"]
            .as_str()
            .is_some_and(|t| t.ends_with('Z'))
    );

    // tampered signature, tampered content, wrong trust anchor: valid=false
    let mut tampered = sig.clone();
    let at = tampered
        .windows(content.len())
        .position(|w| w == content)
        .unwrap();
    tampered[at] ^= 1;
    for (cms, data, ca) in [
        (b64(&tampered), None, ca),
        (b64(&sig), Some(b64(b"other content")), ca),
        (b64(&sig), None, OTHER),
    ] {
        let (status, body) = post(
            &app,
            "/v1/cms/verify",
            &json!({"cms": cms, "data": data, "ca_certificate_id": ca}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["valid"], false, "{body}");
        assert!(body.get("signer_subject").is_none());
    }
    Ok(())
}

#[tokio::test]
async fn sign_with_the_endpoint_then_verify_with_the_endpoint() -> KResult<()> {
    let kms = make_kms(None).await?;
    let app = app!(kms);
    let key = key_uid(&kms, SIGNER).await?;
    let (_, signed) = post(
        &app,
        "/v1/cms/sign",
        &json!({"signing_key_id": key, "data": b64(b"payload"), "detached": true}),
    )
    .await;
    let cms = signed["cms"].as_str().unwrap();
    // a detached signature needs the data
    let (status, body) = post(
        &app,
        "/v1/cms/verify",
        &json!({"cms": cms, "ca_certificate_id": SIGNER}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let (status, body) = post(
        &app,
        "/v1/cms/verify",
        &json!({"cms": cms, "data": b64(b"payload"), "ca_certificate_id": SIGNER}),
    )
    .await;
    assert_eq!((status, &body["valid"]), (StatusCode::OK, &json!(true)));
    Ok(())
}

#[tokio::test]
async fn openssl_decrypts_what_the_endpoint_envelopes_and_the_endpoint_opens_openssl() -> KResult<()>
{
    let kms = make_kms(None).await?;
    let app = app!(kms);
    let dir = workdir(&kms, &[SIGNER, OTHER]).await?;
    // no newline: `openssl cms -decrypt` writes `-out` in text mode on Windows, which turns `\n` into
    // `\r\n`
    let content = b"a secret for two recipients\x00\x01";
    let signer_key = key_uid(&kms, SIGNER).await?;
    let other_key = key_uid(&kms, OTHER).await?;

    for algorithm in [None, Some("AES-128-CBC"), Some("aes-192-cbc")] {
        let (status, body) = post(
            &app,
            "/v1/cms/envelope",
            &json!({"recipient_certificate_ids": [SIGNER, OTHER], "data": b64(content),
                    "content_encryption_algorithm": algorithm}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let der = unb64(&body, "cms");
        std::fs::write(dir.path().join("env.der"), &der).unwrap();
        for uid in [SIGNER, OTHER] {
            let (ok, text) = openssl(
                dir.path(),
                &[
                    "cms",
                    "-decrypt",
                    "-inform",
                    "DER",
                    "-in",
                    "env.der",
                    "-recip",
                    &format!("{uid}.pem"),
                    "-inkey",
                    &format!("{uid}.key"),
                    "-out",
                    "plain.bin",
                ],
            );
            assert!(ok, "{text}");
            assert_eq!(
                std::fs::read(dir.path().join("plain.bin")).unwrap(),
                content
            );
        }
        // and the endpoint opens it, with either key
        for key in [&signer_key, &other_key] {
            let (status, opened) = post(
                &app,
                "/v1/cms/open",
                &json!({"recipient_private_key_id": key, "cms": b64(&der)}),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{opened}");
            assert_eq!(unb64(&opened, "data"), content);
        }
    }

    // an EnvelopedData made by the openssl command (RSAES-OAEP, AES-256-CBC)
    std::fs::write(dir.path().join("data.bin"), content).unwrap();
    let (ok, text) = openssl(
        dir.path(),
        &[
            "cms",
            "-encrypt",
            "-binary",
            "-aes-256-cbc",
            "-in",
            "data.bin",
            "-outform",
            "DER",
            "-out",
            "theirs.der",
            "-recip",
            "cms-signer.pem",
            "-keyopt",
            "rsa_padding_mode:oaep",
            "-keyopt",
            "rsa_oaep_md:sha256",
        ],
    );
    assert!(ok, "{text}");
    let (status, opened) = post(
        &app,
        "/v1/cms/open",
        &json!({"recipient_private_key_id": signer_key,
                "cms": b64(&std::fs::read(dir.path().join("theirs.der")).unwrap())}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{opened}");
    assert_eq!(unb64(&opened, "data"), content);
    Ok(())
}

#[tokio::test]
async fn a_wrong_key_or_a_tampered_envelope_gets_one_uniform_error() -> KResult<()> {
    let kms = make_kms(None).await?;
    let app = app!(kms);
    let (_, env) = post(
        &app,
        "/v1/cms/envelope",
        &json!({"recipient_certificate_ids": [SIGNER], "data": b64(b"for the signer only")}),
    )
    .await;
    let der = unb64(&env, "cms");
    let wrong_key = key_uid(&kms, OTHER).await?;
    let right_key = key_uid(&kms, SIGNER).await?;
    // The last 32 bytes are the two blocks of the encrypted content. CBC: flipping the last bit
    // of the next-to-last block's last byte flips the last bit of the padding byte, which is
    // then never a valid padding (a random damage is valid about once in 256 attempts).
    let mut tampered = der.clone();
    let at = tampered.len() - 17;
    tampered[at] ^= 0x01;
    let mut answers = Vec::new();
    for (key, cms) in [(&wrong_key, &der), (&right_key, &tampered)] {
        let (status, body) = post(
            &app,
            "/v1/cms/open",
            &json!({"recipient_private_key_id": key, "cms": b64(cms)}),
        )
        .await;
        answers.push((status, body));
    }
    for (status, body) in &answers {
        assert_eq!(*status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        assert_eq!(body["error"], "decryption_failed", "{body}");
    }
    assert_eq!(answers[0], answers[1]);
    Ok(())
}

#[tokio::test]
async fn a_key_that_is_not_a_recipient_never_opens_the_message() -> KResult<()> {
    let kms = make_kms(None).await?;
    let owner = owner(&kms);
    let wrong_key = key_uid(&kms, OTHER).await?;
    let sealed = crate::core::operations::cms::cms_envelope(
        &kms,
        &[SIGNER.to_owned()],
        b"for the signer only",
        openssl::symm::Cipher::aes_256_cbc(),
        &owner,
    )
    .await?;
    // OpenSSL alone would answer garbage about once in 256 attempts (random content key)
    for _ in 0..512 {
        Box::pin(cms_open(&kms, &wrong_key, sealed.clone(), &owner))
            .await
            .unwrap_err();
    }
    Ok(())
}

#[tokio::test]
async fn a_key_without_a_linked_certificate_cannot_open_a_message() -> KResult<()> {
    let kms = make_kms(None).await?;
    let owner = owner(&kms);
    let pair = kms
        .create_key_pair(
            CreateKeyPair {
                common_attributes: Some(Attributes {
                    cryptographic_algorithm: Some(CryptographicAlgorithm::RSA),
                    cryptographic_length: Some(2048),
                    ..Attributes::default()
                }),
                private_key_attributes: Some(Attributes {
                    cryptographic_usage_mask: Some(CryptographicUsageMask::Decrypt),
                    ..Attributes::default()
                }),
                public_key_attributes: Some(Attributes {
                    cryptographic_usage_mask: Some(CryptographicUsageMask::Encrypt),
                    ..Attributes::default()
                }),
                common_protection_storage_masks: None,
                private_protection_storage_masks: None,
                public_protection_storage_masks: None,
            },
            &owner,
        )
        .await?;
    let sealed = crate::core::operations::cms::cms_envelope(
        &kms,
        &[SIGNER.to_owned()],
        b"x",
        openssl::symm::Cipher::aes_256_cbc(),
        &owner,
    )
    .await?;
    let error = Box::pin(cms_open(
        &kms,
        &pair.private_key_unique_identifier.to_string(),
        sealed,
        &owner,
    ))
    .await
    .unwrap_err()
    .to_string();
    assert!(error.contains("no linked certificate"), "{error}");
    Ok(())
}

#[tokio::test]
async fn the_sign_and_decrypt_rights_on_the_key_are_needed() -> KResult<()> {
    let kms = make_kms(None).await?;
    let owner = owner(&kms);
    let mallory = UserId::from("mallory@example.com");
    let key = key_uid(&kms, SIGNER).await?;
    let digest = MessageDigest::sha256();
    Box::pin(cms_sign(&kms, &key, b"x".to_vec(), false, digest, &mallory))
        .await
        .unwrap_err();
    let der = Box::pin(cms_sign(&kms, &key, b"x".to_vec(), false, digest, &owner)).await?;
    let sealed = crate::core::operations::cms::cms_envelope(
        &kms,
        &[SIGNER.to_owned()],
        b"x",
        openssl::symm::Cipher::aes_256_cbc(),
        &owner,
    )
    .await?;
    Box::pin(cms_open(&kms, &key, sealed.clone(), &mallory))
        .await
        .unwrap_err();
    drop(der);

    // a Sign grant (not Decrypt) lets mallory sign, but not open; the certificate is found for
    // the owner, mallory needs no right on it
    kms.grant_access(
        &Access {
            unique_identifier: Some(UniqueIdentifier::TextString(key.clone())),
            user_id: mallory.to_string(),
            operation_types: vec![KmipOperation::Sign],
        },
        &owner,
    )
    .await?;
    Box::pin(cms_sign(&kms, &key, b"x".to_vec(), false, digest, &mallory)).await?;
    Box::pin(cms_open(&kms, &key, sealed.clone(), &mallory))
        .await
        .unwrap_err();
    kms.grant_access(
        &Access {
            unique_identifier: Some(UniqueIdentifier::TextString(key.clone())),
            user_id: mallory.to_string(),
            operation_types: vec![KmipOperation::Decrypt],
        },
        &owner,
    )
    .await?;
    assert_eq!(
        Box::pin(cms_open(&kms, &key, sealed, &mallory))
            .await?
            .as_slice(),
        b"x"
    );
    Ok(())
}

#[tokio::test]
async fn a_disabled_key_is_refused_by_sign_and_open_and_works_again_once_enabled() -> KResult<()> {
    let kms = make_kms(None).await?;
    let app = app!(kms);
    let key = key_uid(&kms, SIGNER).await?;
    let (_, env) = post(
        &app,
        "/v1/cms/envelope",
        &json!({"recipient_certificate_ids": [SIGNER], "data": b64(b"secret")}),
    )
    .await;
    let officer = owner(&kms);
    let toggle = |disabled| {
        set_keys_disabled(
            &kms,
            KeyDisableRequest {
                unique_identifier: Some(key.clone()),
                tags: None,
            },
            disabled,
            &officer,
        )
    };
    toggle(true).await?;
    let (status, body) = post(
        &app,
        "/v1/cms/sign",
        &json!({"signing_key_id": key, "data": b64(b"x")}),
    )
    .await;
    assert_ne!(status, StatusCode::OK, "{body}");
    assert!(body.to_string().contains("disabled"), "{body}");
    let (status, body) = post(
        &app,
        "/v1/cms/open",
        &json!({"recipient_private_key_id": key, "cms": env["cms"]}),
    )
    .await;
    assert_ne!(status, StatusCode::OK, "{body}");
    assert!(body.to_string().contains("disabled"), "{body}");
    toggle(false).await?;
    let (status, body) = post(
        &app,
        "/v1/cms/sign",
        &json!({"signing_key_id": key, "data": b64(b"x")}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = post(
        &app,
        "/v1/cms/open",
        &json!({"recipient_private_key_id": key, "cms": env["cms"]}),
    )
    .await;
    assert_eq!(
        (status, unb64(&body, "data")),
        (StatusCode::OK, b"secret".to_vec())
    );
    Ok(())
}

/// The key reserved by `[tsp]` signs time-stamp tokens only: CMS must not turn it into a signing
/// (or RSA decryption) oracle for the holder of a `Sign`/`Decrypt` right.
#[tokio::test]
async fn the_key_reserved_for_the_timestamping_authority_is_refused() -> KResult<()> {
    let kms = make_kms(Some(SIGNER)).await?;
    let app = app!(kms);
    let key = key_uid(&kms, SIGNER).await?;
    let (_, env) = post(
        &app,
        "/v1/cms/envelope",
        &json!({"recipient_certificate_ids": [SIGNER], "data": b64(b"secret")}),
    )
    .await;
    for (uri, body) in [
        (
            "/v1/cms/sign",
            json!({"signing_key_id": key, "data": b64(b"x")}),
        ),
        (
            "/v1/cms/open",
            json!({"recipient_private_key_id": key, "cms": env["cms"]}),
        ),
    ] {
        let (status, answer) = post(&app, uri, &body).await;
        assert_ne!(status, StatusCode::OK, "{answer}");
        assert!(
            answer
                .to_string()
                .contains("reserved for the Timestamping Authority"),
            "{answer}"
        );
    }
    // the other key is an ordinary key
    let other = key_uid(&kms, OTHER).await?;
    let (status, body) = post(
        &app,
        "/v1/cms/sign",
        &json!({"signing_key_id": other, "data": b64(b"x")}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    Ok(())
}

#[tokio::test]
async fn malformed_requests_are_rejected() -> KResult<()> {
    let kms = make_kms(None).await?;
    let app = app!(kms);
    let key = key_uid(&kms, SIGNER).await?;
    let good_data = b64(b"x");
    let garbage = b64(b"\x30\x84\xff\xff\xff\xff not cms");
    let not_signed_data = {
        let (_, env) = post(
            &app,
            "/v1/cms/envelope",
            &json!({"recipient_certificate_ids": [SIGNER], "data": good_data}),
        )
        .await;
        env["cms"].as_str().unwrap().to_owned()
    };
    for (uri, body) in [
        (
            "/v1/cms/sign",
            json!({"signing_key_id": key, "data": "***"}),
        ),
        ("/v1/cms/sign", json!({"signing_key_id": key})),
        (
            "/v1/cms/sign",
            json!({"signing_key_id": key, "data": good_data, "extra": 1}),
        ),
        (
            "/v1/cms/sign",
            json!({"signing_key_id": SIGNER, "data": good_data}),
        ),
        (
            "/v1/cms/verify",
            json!({"cms": garbage, "ca_certificate_id": SIGNER}),
        ),
        (
            "/v1/cms/verify",
            json!({"cms": "", "ca_certificate_id": SIGNER}),
        ),
        (
            "/v1/cms/verify",
            json!({"cms": not_signed_data, "ca_certificate_id": SIGNER}),
        ),
        (
            "/v1/cms/verify",
            json!({"cms": not_signed_data, "ca_certificate_id": key}),
        ),
        (
            "/v1/cms/envelope",
            json!({"recipient_certificate_ids": [], "data": good_data}),
        ),
        (
            "/v1/cms/envelope",
            json!({"recipient_certificate_ids": [key], "data": good_data}),
        ),
        (
            "/v1/cms/envelope",
            json!({"recipient_certificate_ids": ["nope"], "data": good_data}),
        ),
        (
            "/v1/cms/open",
            json!({"recipient_private_key_id": key, "cms": garbage}),
        ),
        (
            "/v1/cms/open",
            json!({"recipient_private_key_id": key, "cms": ""}),
        ),
        // tags are ambiguous: only unique identifiers are accepted
        (
            "/v1/cms/sign",
            json!({"signing_key_id": "[\"tag\"]", "data": good_data}),
        ),
        (
            "/v1/cms/envelope",
            json!({"recipient_certificate_ids": ["[\"tag\"]"], "data": good_data}),
        ),
        (
            "/v1/cms/open",
            json!({"recipient_private_key_id": "[\"tag\"]", "cms": not_signed_data}),
        ),
        // more recipients than the cap
        (
            "/v1/cms/envelope",
            json!({"recipient_certificate_ids": vec![SIGNER; 65], "data": good_data}),
        ),
    ] {
        let (status, answer) = post(&app, uri, &body).await;
        assert!(
            status.is_client_error(),
            "{uri} {body} gave {status} {answer}"
        );
        assert!(answer["error"].is_string(), "{uri} {body}: {answer}");
    }
    // unsupported algorithms
    for (uri, body) in [
        (
            "/v1/cms/sign",
            json!({"signing_key_id": key, "data": good_data, "hash_algorithm": "SHA-1"}),
        ),
        (
            "/v1/cms/envelope",
            json!({"recipient_certificate_ids": [SIGNER], "data": good_data,
            "content_encryption_algorithm": "DES-EDE3-CBC"}),
        ),
    ] {
        let (status, answer) = post(&app, uri, &body).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{answer}");
    }
    // not JSON, wrong content type, too large
    let (status, _) = post_raw(&app, "/v1/cms/sign", "text/plain", b"{}".to_vec()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = post_raw(&app, "/v1/cms/sign", "application/json", b"{".to_vec()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = post_raw(
        &app,
        "/v1/cms/sign",
        "application/json",
        vec![b' '; super::MAX_JSON_BODY + 1],
    )
    .await;
    assert!(status.is_client_error(), "{status}");
    Ok(())
}
