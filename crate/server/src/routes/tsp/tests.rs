//! Tests of the RFC 3161 Timestamping Authority endpoint.
//!
//! The endpoint runs in an in-process actix application backed by a real `KMS` (temporary
//! `SQLite` database) whose TSA certificate is created with KMIP `Certify`; requests are built
//! and replies checked with the `openssl ts` command, an implementation independent of the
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
use cosmian_kms_access::access::Access;
use cosmian_kms_server_database::reexport::{
    cosmian_kmip::{
        kmip_0::kmip_types::{CryptographicUsageMask, RevocationReason, RevocationReasonCode},
        kmip_2_1::{
            KmipOperation,
            extra::{VENDOR_ATTR_X509_EXTENSION, tagging::VENDOR_ID_COSMIAN},
            kmip_attributes::Attributes,
            kmip_operations::{Certify, Decrypt, DeleteAttribute, Revoke, Sign},
            kmip_types::{
                AttributeReference, CertificateAttributes, CryptographicAlgorithm, Tag,
                UniqueIdentifier, VendorAttribute, VendorAttributeValue,
            },
        },
        time_normalize,
    },
    cosmian_kms_interfaces::ObjectHandle,
};

use super::{next_serial, signer::load_tsa_signer, tsp_post};
use crate::{
    config::{ClapConfig, ServerParams, TspConfig},
    core::{
        KMS, certificate::retrieve_issuer_private_key_and_certificate,
        operations::generate_csr::generate_csr,
    },
    middlewares::UserId,
    result::KResult,
    routes::{enrollment::load_ca_chain, jose::sign_handler},
    tests::test_utils::{https_clap_config, test_kms_with_config},
};

const TSA_UID: &str = "tsp-test-tsa";
const POLICY: &str = "1.3.6.1.4.1.99999.1";
const TSA_EXT: &[u8] = b"[v3_ca]
extendedKeyUsage = critical, timeStamping
basicConstraints = critical, CA:FALSE
";
/// A TLS-server certificate: not a TSA certificate.
const SERVER_EXT: &[u8] = b"[v3_ca]
extendedKeyUsage = critical, serverAuth
basicConstraints = critical, CA:FALSE
";

fn config(enabled: bool) -> ClapConfig {
    let mut conf = https_clap_config();
    conf.tsp = TspConfig {
        enabled,
        signing_key_uid: Some(TSA_UID.to_owned()),
        policy_oid: Some(POLICY.to_owned()),
        accuracy_seconds: 1,
        include_tsa_name: true,
    };
    conf
}

/// A KMS with a TSA certificate (self-signed, RSA 2048) and its key created by the default user.
async fn make_kms(enabled: bool, extensions: &[u8]) -> KResult<Arc<KMS>> {
    cosmian_logger::log_init(None);
    let kms = Box::pin(test_kms_with_config(config(enabled))).await?;
    let owner = UserId::from(kms.params.default_username.as_str());
    let attributes = Attributes {
        unique_identifier: Some(UniqueIdentifier::TextString(TSA_UID.to_owned())),
        cryptographic_algorithm: Some(CryptographicAlgorithm::RSA),
        cryptographic_length: Some(2048),
        activation_date: Some(time_normalize()?),
        // non-FIPS builds leave the mask unset otherwise, and KMIP `Sign`/`Decrypt` would be
        // refused for the mask before reaching the TSA reservation
        cryptographic_usage_mask: Some(
            CryptographicUsageMask::Sign | CryptographicUsageMask::Decrypt,
        ),
        certificate_attributes: Some(CertificateAttributes::parse_subject_line(
            "C=FR, O=KMS Test, CN=Test TSA",
        )?),
        vendor_attributes: Some(vec![VendorAttribute {
            vendor_identification: VENDOR_ID_COSMIAN.to_owned(),
            attribute_name: VENDOR_ATTR_X509_EXTENSION.to_owned(),
            attribute_value: VendorAttributeValue::ByteString(extensions.to_vec()),
        }]),
        ..Attributes::default()
    };
    kms.certify(
        Certify {
            attributes: Some(attributes),
            ..Certify::default()
        },
        &owner,
    )
    .await?;
    Ok(kms)
}

macro_rules! app {
    ($kms:expr) => {
        test::init_service(
            App::new()
                .app_data(Data::new($kms.clone()))
                .service(tsp_post),
        )
        .await
    };
}

/// Run `openssl <args>` in `dir`; its stdout and stderr, and whether it succeeded.
fn openssl(dir: &Path, args: &[&str]) -> (bool, String) {
    let output = Command::new("openssl")
        .args(args)
        .current_dir(dir)
        .output()
        .expect("the `openssl` command is required by the TSA tests");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    (output.status.success(), text)
}

/// `openssl ts -query` over the file `data` in `dir`, with `extra` options.
fn query(dir: &Path, extra: &[&str]) -> Vec<u8> {
    let mut args = vec!["ts", "-query", "-data", "data.bin", "-out", "req.tsq"];
    args.extend_from_slice(extra);
    let (ok, text) = openssl(dir, &args);
    assert!(ok, "openssl ts -query: {text}");
    std::fs::read(dir.join("req.tsq")).unwrap()
}

/// POST `body` to `/tsp`; the HTTP status, the content type and the body of the answer.
async fn post<S, B>(app: &S, content_type: &str, body: Vec<u8>) -> (StatusCode, String, Vec<u8>)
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
            .uri("/tsp")
            .insert_header(("Content-Type", content_type))
            .set_payload(body)
            .to_request(),
    )
    .await;
    let status = response.status();
    let content_type = response
        .headers()
        .get("Content-Type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_owned();
    let body = test::read_body(response).await.to_vec();
    (status, content_type, body)
}

/// A temporary directory holding `data.bin` and the TSA certificate `tsa.pem`.
async fn workdir(kms: &KMS) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("data.bin"), b"time-stamp this document").unwrap();
    let chain = load_ca_chain(kms, TSA_UID).await.unwrap();
    std::fs::write(dir.path().join("tsa.pem"), chain[0].to_pem().unwrap()).unwrap();
    dir
}

/// `openssl ts -reply -text` of `reply`: whether it is a granted response, and the text.
fn reply_text(dir: &Path, reply: &[u8]) -> (bool, String) {
    std::fs::write(dir.join("resp.tsr"), reply).unwrap();
    let (_, text) = openssl(dir, &["ts", "-reply", "-in", "resp.tsr", "-text"]);
    (text.contains("Status: Granted"), text)
}

fn line_of<'a>(text: &'a str, prefix: &str) -> &'a str {
    text.lines()
        .find(|l| l.trim_start().starts_with(prefix))
        .unwrap_or_else(|| panic!("no `{prefix}` in:\n{text}"))
        .trim()
}

#[tokio::test]
async fn openssl_ts_verifies_a_token_issued_by_the_endpoint() -> KResult<()> {
    let kms = make_kms(true, TSA_EXT).await?;
    let app = app!(kms);
    let dir = workdir(&kms).await;
    let request = query(dir.path(), &["-sha256", "-cert"]);

    let (status, content_type, reply) =
        post(&app, "application/timestamp-query", request.clone()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(content_type, "application/timestamp-reply");

    let (granted, text) = reply_text(dir.path(), &reply);
    assert!(granted, "{text}");
    assert_eq!(
        line_of(&text, "Policy OID:"),
        format!("Policy OID: {POLICY}")
    );
    assert_eq!(line_of(&text, "Hash Algorithm:"), "Hash Algorithm: sha256");
    // OpenSSL 3 prints `1 seconds`, OpenSSL 4 `0x01 seconds`.
    let accuracy = line_of(&text, "Accuracy:");
    assert!(
        accuracy.starts_with("Accuracy: 1 seconds")
            || accuracy.starts_with("Accuracy: 0x01 seconds"),
        "{text}"
    );
    assert!(line_of(&text, "TSA:").contains("Test TSA"), "{text}");
    // The nonce of the request is echoed.
    let (_, query_text) = openssl(dir.path(), &["ts", "-query", "-in", "req.tsq", "-text"]);
    assert_eq!(
        line_of(&text, "Nonce:"),
        line_of(&query_text, "Nonce:"),
        "{text}"
    );

    // Verified against the TSA certificate, from the data and from the request.
    for verify in [["-data", "data.bin"], ["-queryfile", "req.tsq"]] {
        let mut args = vec!["ts", "-verify", "-in", "resp.tsr", "-CAfile", "tsa.pem"];
        args.extend(verify);
        let (ok, text) = openssl(dir.path(), &args);
        assert!(ok && text.contains("Verification: OK"), "{text}");
    }
    // Another document does not verify.
    std::fs::write(dir.path().join("other.bin"), b"another document").unwrap();
    let (ok, _) = openssl(
        dir.path(),
        &[
            "ts",
            "-verify",
            "-in",
            "resp.tsr",
            "-CAfile",
            "tsa.pem",
            "-data",
            "other.bin",
        ],
    );
    assert!(!ok);
    Ok(())
}

#[tokio::test]
async fn serial_numbers_are_unique_and_increase() -> KResult<()> {
    let kms = make_kms(true, TSA_EXT).await?;
    let app = app!(kms);
    let dir = workdir(&kms).await;
    let request = query(dir.path(), &["-sha256", "-cert"]);
    let mut serials = Vec::new();
    for _ in 0..3 {
        let (_, _, reply) = post(&app, "application/timestamp-query", request.clone()).await;
        let (granted, text) = reply_text(dir.path(), &reply);
        assert!(granted, "{text}");
        serials.push(line_of(&text, "Serial number:").to_owned());
    }
    let mut sorted = serials.clone();
    sorted.sort();
    sorted.dedup();
    assert_eq!(sorted, serials, "serials must be unique and increasing");

    let mut last = next_serial()?;
    for _ in 0..1000 {
        let serial = next_serial()?;
        assert!(serial[..8] > last[..8], "{serial:x?} after {last:x?}");
        last = serial;
    }
    Ok(())
}

#[tokio::test]
async fn hash_algorithms_and_policy_are_checked() -> KResult<()> {
    let kms = make_kms(true, TSA_EXT).await?;
    let app = app!(kms);
    let dir = workdir(&kms).await;
    for (extra, granted) in [
        (vec!["-sha384"], true),
        (vec!["-sha512"], true),
        (vec!["-sha1"], false),
        (vec!["-sha256", "-tspolicy", POLICY], true),
        (vec!["-sha256", "-tspolicy", "1.2.3.4.5"], false),
    ] {
        let request = query(dir.path(), &extra);
        let (status, _, reply) = post(&app, "application/timestamp-query", request).await;
        assert_eq!(status, StatusCode::OK, "{extra:?}");
        let (is_granted, text) = reply_text(dir.path(), &reply);
        assert_eq!(is_granted, granted, "{extra:?}: {text}");
        if !granted {
            assert!(text.contains("Status: Rejected"), "{extra:?}: {text}");
        }
    }
    Ok(())
}

#[tokio::test]
async fn malformed_requests_are_rejected() -> KResult<()> {
    let kms = make_kms(true, TSA_EXT).await?;
    let app = app!(kms);
    let dir = workdir(&kms).await;
    let request = query(dir.path(), &["-sha256"]);
    for body in [
        b"not a time-stamp request".to_vec(),
        Vec::new(),
        request[..request.len() - 3].to_vec(),
    ] {
        let (status, content_type, reply) = post(&app, "application/timestamp-query", body).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(content_type, "application/timestamp-reply");
        let (granted, text) = reply_text(dir.path(), &reply);
        assert!(!granted && text.contains("Status: Rejected"), "{text}");
    }
    let (status, _, _) = post(&app, "application/json", b"{}".to_vec()).await;
    assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
    let (status, _, _) = post(&app, "application/timestamp-query", vec![0; 70_000]).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    Ok(())
}

#[tokio::test]
async fn disabled_endpoint_returns_404() -> KResult<()> {
    let kms = make_kms(false, TSA_EXT).await?;
    let app = app!(kms);
    let (status, _, _) = post(&app, "application/timestamp-query", vec![0x30, 0]).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    Ok(())
}

#[tokio::test]
async fn signing_needs_the_sign_right_on_the_tsa_key() -> KResult<()> {
    let kms = make_kms(true, TSA_EXT).await?;
    let owner = UserId::from(kms.params.default_username.as_str());
    let mallory = UserId::from("mallory@example.com");
    load_tsa_signer(&kms, TSA_UID, &owner).await?;
    assert!(load_tsa_signer(&kms, TSA_UID, &mallory).await.is_err());

    let (key, _) = Box::pin(retrieve_issuer_private_key_and_certificate(
        None,
        Some(ObjectHandle::from(TSA_UID)),
        &kms,
        &owner,
    ))
    .await?;
    let grant = Access {
        unique_identifier: Some(UniqueIdentifier::TextString(key.id().to_owned())),
        user_id: mallory.to_string(),
        operation_types: vec![KmipOperation::Sign],
    };
    kms.grant_access(&grant, &owner).await?;
    // The private key itself is accepted as the configured UID, too.
    load_tsa_signer(&kms, key.id(), &mallory).await?;
    load_tsa_signer(&kms, TSA_UID, &mallory).await?;
    Ok(())
}

/// RFC 3161 §2.1: the TSA key signs time-stamp tokens only. Without this, a holder of the
/// `sign` right could use KMIP `Sign` (or `Decrypt`, the RSA private-key operation) to produce
/// a token with any `genTime`.
#[tokio::test]
async fn the_tsa_key_is_refused_to_every_other_signing_operation() -> KResult<()> {
    let kms = make_kms(true, TSA_EXT).await?;
    let owner = UserId::from(kms.params.default_username.as_str());
    let mallory = UserId::from("mallory@example.com");
    let (key, _) = Box::pin(retrieve_issuer_private_key_and_certificate(
        None,
        Some(ObjectHandle::from(TSA_UID)),
        &kms,
        &owner,
    ))
    .await?;
    kms.grant_access(
        &Access {
            unique_identifier: Some(UniqueIdentifier::TextString(key.id().to_owned())),
            user_id: mallory.to_string(),
            operation_types: vec![KmipOperation::Sign, KmipOperation::Decrypt],
        },
        &owner,
    )
    .await?;
    // The configured UID is the certificate: the private key behind it is reserved too.
    let uid = key.id();
    for user in [&owner, &mallory] {
        let sign = Sign {
            unique_identifier: Some(UniqueIdentifier::TextString(uid.to_owned())),
            data: Some(b"forged".to_vec().into()),
            ..Sign::default()
        };
        let err = Box::pin(kms.sign(sign, user))
            .await
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("reserved for the Timestamping Authority"),
            "{err}"
        );
        let decrypt = Decrypt {
            unique_identifier: Some(UniqueIdentifier::TextString(uid.to_owned())),
            data: Some(vec![0_u8; 256]),
            ..Decrypt::default()
        };
        let err = Box::pin(kms.decrypt(decrypt, user))
            .await
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("reserved for the Timestamping Authority"),
            "{err}"
        );
    }
    // The TSA itself still signs
    load_tsa_signer(&kms, TSA_UID, &owner).await?;
    Ok(())
}

/// With the TSA disabled the key is an ordinary key.
#[tokio::test]
async fn the_key_is_not_reserved_when_the_tsa_is_disabled() -> KResult<()> {
    let kms = make_kms(false, TSA_EXT).await?;
    let owner = UserId::from(kms.params.default_username.as_str());
    let (key, _) = Box::pin(retrieve_issuer_private_key_and_certificate(
        None,
        Some(ObjectHandle::from(TSA_UID)),
        &kms,
        &owner,
    ))
    .await?;
    let sign = Sign {
        unique_identifier: Some(UniqueIdentifier::TextString(key.id().to_owned())),
        data: Some(b"ordinary".to_vec().into()),
        ..Sign::default()
    };
    Box::pin(kms.sign(sign, &owner)).await?;
    Ok(())
}

/// The reservation follows the TSA certificate's `PrivateKeyLink`, not the key's
/// `CertificateLink`, which a renewal rewrites and an owner can delete.
#[tokio::test]
async fn the_reservation_survives_the_loss_of_the_key_to_certificate_link() -> KResult<()> {
    let kms = make_kms(true, TSA_EXT).await?;
    let owner = UserId::from(kms.params.default_username.as_str());
    let (key, _) = Box::pin(retrieve_issuer_private_key_and_certificate(
        None,
        Some(ObjectHandle::from(TSA_UID)),
        &kms,
        &owner,
    ))
    .await?;
    kms.delete_attribute(
        DeleteAttribute {
            unique_identifier: Some(UniqueIdentifier::TextString(key.id().to_owned())),
            current_attribute: None,
            attribute_references: Some(vec![AttributeReference::Standard(Tag::Link)]),
        },
        &owner,
    )
    .await?;
    let sign = Sign {
        unique_identifier: Some(UniqueIdentifier::TextString(key.id().to_owned())),
        data: Some(b"forged".to_vec().into()),
        ..Sign::default()
    };
    let err = Box::pin(kms.sign(sign, &owner))
        .await
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("reserved for the Timestamping Authority"),
        "{err}"
    );
    Ok(())
}

/// RFC 3161 §4: a revoked TSA certificate stops the TSA.
#[tokio::test]
async fn a_revoked_tsa_certificate_stops_issuing_tokens() -> KResult<()> {
    let kms = make_kms(true, TSA_EXT).await?;
    let owner = UserId::from(kms.params.default_username.as_str());
    load_tsa_signer(&kms, TSA_UID, &owner).await?;
    kms.revoke(
        Revoke {
            unique_identifier: Some(UniqueIdentifier::TextString(TSA_UID.to_owned())),
            revocation_reason: RevocationReason {
                revocation_reason_code: RevocationReasonCode::CessationOfOperation,
                revocation_message: None,
            },
            compromise_occurrence_date: None,
            cascade: false,
        },
        &owner,
    )
    .await?;
    let err = load_tsa_signer(&kms, TSA_UID, &owner).await.err();
    assert!(err.is_some(), "a revoked TSA certificate must not sign");
    Ok(())
}

/// The TSA key is refused to the CSR generator and to JOSE sign as well (the key reached through
/// the TSA certificate's `PrivateKeyLink`), for the owner and for a `Sign` grantee.
#[tokio::test]
async fn csr_and_jose_sign_are_refused_on_the_tsa_key() -> KResult<()> {
    let kms = make_kms(true, TSA_EXT).await?;
    let owner = UserId::from(kms.params.default_username.as_str());
    let mallory = UserId::from("mallory@example.com");
    let (key, _) = Box::pin(retrieve_issuer_private_key_and_certificate(
        None,
        Some(ObjectHandle::from(TSA_UID)),
        &kms,
        &owner,
    ))
    .await?;
    kms.grant_access(
        &Access {
            unique_identifier: Some(UniqueIdentifier::TextString(key.id().to_owned())),
            user_id: mallory.to_string(),
            operation_types: vec![KmipOperation::Sign],
        },
        &owner,
    )
    .await?;
    for user in [&owner, &mallory] {
        let err = Box::pin(generate_csr(&kms, key.id(), "CN=forged", user))
            .await
            .err()
            .expect("the TSA key must not sign a CSR")
            .to_string();
        assert!(
            err.contains("reserved for the Timestamping Authority"),
            "{err}"
        );
    }

    // JOSE `sign` runs as the default user (no authentication in this test server)
    let app = test::init_service(
        App::new()
            .app_data(Data::new(kms.clone()))
            .service(web::scope("/v1/crypto").service(sign_handler)),
    )
    .await;
    let response = test::call_service(
        &app,
        test::TestRequest::post()
            .uri("/v1/crypto/sign")
            .set_json(serde_json::json!({"kid": key.id(), "alg": "RS256", "data": "Zm9yZ2Vk"}))
            .to_request(),
    )
    .await;
    assert!(!response.status().is_success(), "{}", response.status());
    let body = String::from_utf8(test::read_body(response).await.to_vec()).unwrap_or_default();
    assert!(
        body.contains("reserved for the Timestamping Authority"),
        "{body}"
    );
    Ok(())
}

#[tokio::test]
async fn a_certificate_without_the_time_stamping_usage_is_refused() -> KResult<()> {
    let kms = make_kms(true, SERVER_EXT).await?;
    let owner = UserId::from(kms.params.default_username.as_str());
    let error = load_tsa_signer(&kms, TSA_UID, &owner)
        .await
        .err()
        .expect("a serverAuth certificate is not a TSA certificate")
        .to_string();
    assert!(error.contains("timeStamping"), "{error}");
    Ok(())
}

#[tokio::test]
async fn startup_requires_a_key_and_a_dotted_policy() {
    type Tweak = fn(&mut TspConfig);
    crate::openssl_providers::init_openssl_providers_for_tests();
    let cases: [(&str, Tweak); 5] = [
        ("no key", |c| c.signing_key_uid = None),
        ("empty key", |c| c.signing_key_uid = Some(String::new())),
        ("no policy", |c| c.policy_oid = None),
        ("named policy", |c| c.policy_oid = Some("sha256".to_owned())),
        ("single arc", |c| c.policy_oid = Some("1".to_owned())),
    ];
    for (name, tweak) in cases {
        let mut conf = config(true);
        tweak(&mut conf.tsp);
        assert!(
            ServerParams::try_from(conf).is_err(),
            "{name} must be refused"
        );
    }
    ServerParams::try_from(config(true)).unwrap();
    // Nothing is checked while the endpoint is disabled.
    let mut conf = config(false);
    conf.tsp.policy_oid = None;
    ServerParams::try_from(conf).unwrap();
}
