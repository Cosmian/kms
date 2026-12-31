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
        kmip_0::kmip_types::{
            BlockCipherMode, CryptographicUsageMask, HashingAlgorithm, MaskGenerator, PaddingMethod,
        },
        kmip_2_1::{
            KmipOperation,
            kmip_attributes::{Attribute, Attributes},
            kmip_operations::{Certify, CreateKeyPair, Import, SetAttribute},
            kmip_types::{
                CertificateAttributes, CryptographicAlgorithm, DigitalSignatureAlgorithm, Link,
                LinkType, LinkedObjectIdentifier, RecommendedCurve, UniqueIdentifier,
            },
        },
        time_normalize,
    },
    cosmian_kms_crypto::openssl::{
        cms as crypto_cms, kmip_certificate_to_openssl, kmip_private_key_to_openssl,
        openssl_certificate_to_kmip,
    },
    cosmian_kms_interfaces::ObjectHandle,
};
use openssl::{
    hash::MessageDigest,
    pkey::{PKey, Private},
    symm::Cipher,
    x509::X509,
};
use serde_json::{Value, json};

use super::{envelope, json_config, open, sign, verify};
use crate::{
    config::{AesKeySize, ClapConfig, RsaKeySize, TspConfig},
    core::{
        KMS,
        certificate::retrieve_issuer_private_key_and_certificate,
        operations::{
            cms::{cms_envelope, cms_open, cms_sign, cms_verify},
            disable_key::{KeyDisableRequest, set_keys_disabled},
        },
    },
    error::KmsError,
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
        certificate_attributes: Some(Box::new(CertificateAttributes::parse_subject_line(
            &format!("C=FR, O=KMS Test, CN={uid}"),
        )?)),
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
    make_kms_with_config(config(tsa_uid)).await
}

/// [`make_kms`] with the configuration `conf`.
async fn make_kms_with_config(conf: ClapConfig) -> KResult<Arc<KMS>> {
    let kms = bare_kms(conf).await?;
    let owner = UserId::from(kms.params.default_username.as_str());
    certify(&kms, SIGNER, &owner).await?;
    certify(&kms, OTHER, &owner).await?;
    Ok(kms)
}

/// A KMS with the configuration `conf` and no object.
async fn bare_kms(conf: ClapConfig) -> KResult<Arc<KMS>> {
    cosmian_logger::log_init(None);
    Box::pin(test_kms_with_config(conf)).await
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
            App::new().app_data(Data::from($kms.clone())).service(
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
    // a detached signature needs the data, and the answer says so
    let (status, body) = post(
        &app,
        "/v1/cms/verify",
        &json!({"cms": cms, "ca_certificate_id": SIGNER}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(body.to_string().contains("detached"), "{body}");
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

/// A key without a linked certificate, or linked to the certificate of another key, cannot open
/// a message: both answer 400, before any decryption.
#[tokio::test]
async fn a_key_without_its_own_linked_certificate_cannot_open_a_message() -> KResult<()> {
    let kms = make_kms(None).await?;
    let owner = owner(&kms);
    let pair = kms
        .create_key_pair(
            CreateKeyPair {
                common_attributes: Some(Attributes {
                    cryptographic_algorithm: Some(CryptographicAlgorithm::RSA),
                    cryptographic_length: Some(2048),
                    activation_date: Some(time_normalize()?),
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
    let key = pair.private_key_unique_identifier.to_string();
    let error = Box::pin(cms_open(&kms, &key, sealed.clone(), &owner))
        .await
        .unwrap_err();
    assert!(matches!(error, KmsError::InvalidRequest(_)), "{error}");
    assert!(
        error.to_string().contains("no linked certificate"),
        "{error}"
    );

    kms.set_attribute(
        SetAttribute {
            unique_identifier: Some(pair.private_key_unique_identifier.clone()),
            new_attribute: Attribute::Link(Link {
                link_type: LinkType::CertificateLink,
                linked_object_identifier: LinkedObjectIdentifier::TextString(SIGNER.to_owned()),
            }),
        },
        &owner,
    )
    .await?;
    let error = Box::pin(cms_open(&kms, &key, sealed, &owner))
        .await
        .unwrap_err();
    assert!(matches!(error, KmsError::InvalidRequest(_)), "{error}");
    assert!(error.to_string().contains("does not match"), "{error}");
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
        if body.to_string().contains(r#"[\"tag\"]"#) {
            assert!(
                answer["description"]
                    .as_str()
                    .is_some_and(|e| e.contains("tags are not accepted")),
                "{uri} {body}: {answer}"
            );
        }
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

// --- KMIP algorithm policy on every CMS operation ---------------------------------------------

/// A policy that restricts one parameter family of a `CUSTOM` KMIP policy.
type Policy = fn(&mut crate::config::KmipPolicyConfig);

/// The operations a policy refuses.
#[derive(Debug, PartialEq, Eq)]
struct Refused {
    sign: bool,
    verify: bool,
    envelope: bool,
    open: bool,
}

/// The certificate and private key of the KMS object `uid`.
async fn material(kms: &KMS, uid: &str) -> KResult<(X509, PKey<Private>)> {
    let (key, cert) = Box::pin(retrieve_issuer_private_key_and_certificate(
        None,
        Some(ObjectHandle::from(uid)),
        kms,
        &owner(kms),
    ))
    .await?;
    Ok((
        kmip_certificate_to_openssl(cert.object())?,
        kmip_private_key_to_openssl(key.object())?,
    ))
}

/// Which of the four operations `policy` refuses, with messages built outside the policy
/// (RSASSA-PKCS1-v1_5 with SHA-256, and RSAES-OAEP SHA-256 with AES-256-CBC).
async fn refused_by(policy: Option<Policy>) -> KResult<Refused> {
    let mut conf = config(None);
    if let Some(policy) = policy {
        conf.kmip_policy.policy_id = Some("CUSTOM".to_owned());
        policy(&mut conf.kmip_policy);
    }
    let kms = make_kms_with_config(conf).await?;
    let owner = owner(&kms);
    let key = key_uid(&kms, SIGNER).await?;
    let (cert, private_key) = material(&kms, SIGNER).await?;
    let signed = crypto_cms::sign(&cert, &private_key, b"x", false, MessageDigest::sha256())?;
    let sealed = crypto_cms::envelope(std::slice::from_ref(&cert), b"x", Cipher::aes_256_cbc())?;
    let digest = MessageDigest::sha256();
    Ok(Refused {
        sign: Box::pin(cms_sign(&kms, &key, b"x".to_vec(), false, digest, &owner))
            .await
            .is_err(),
        verify: cms_verify(&kms, &signed, None, SIGNER, &owner)
            .await
            .is_err(),
        envelope: cms_envelope(
            &kms,
            &[SIGNER.to_owned()],
            b"x",
            Cipher::aes_256_cbc(),
            &owner,
        )
        .await
        .is_err(),
        open: Box::pin(cms_open(&kms, &key, sealed, &owner))
            .await
            .is_err(),
    })
}

const fn works() -> Refused {
    Refused {
        sign: false,
        verify: false,
        envelope: false,
        open: false,
    }
}

#[tokio::test]
async fn without_a_policy_and_with_a_policy_allowing_the_algorithms_everything_works() -> KResult<()>
{
    assert_eq!(refused_by(None).await?, works());
    assert_eq!(
        refused_by(Some(|policy| {
            let list = &mut policy.allowlists;
            list.hashes = Some(vec![HashingAlgorithm::SHA256]);
            list.mgf_hashes = Some(vec![HashingAlgorithm::SHA256]);
            list.mask_generators = Some(vec![MaskGenerator::MFG1]);
            list.block_cipher_modes = Some(vec![BlockCipherMode::CBC]);
            list.aes_key_sizes = Some(vec![AesKeySize::Aes256]);
            list.padding_methods = Some(vec![
                PaddingMethod::PKCS1v15,
                PaddingMethod::OAEP,
                PaddingMethod::PKCS5,
            ]);
            list.signature_algorithms =
                Some(vec![DigitalSignatureAlgorithm::SHA256WithRSAEncryption]);
        }))
        .await?,
        works()
    );
    Ok(())
}

#[tokio::test]
async fn a_policy_without_pkcs1v15_refuses_the_pkcs1v15_signature_scheme() -> KResult<()> {
    assert_eq!(
        refused_by(Some(|policy| {
            policy.allowlists.padding_methods =
                Some(vec![PaddingMethod::OAEP, PaddingMethod::PKCS5]);
        }))
        .await?,
        Refused {
            sign: true,
            verify: true,
            ..works()
        }
    );
    Ok(())
}

#[tokio::test]
async fn a_policy_without_oaep_refuses_the_key_transport() -> KResult<()> {
    assert_eq!(
        refused_by(Some(|policy| {
            policy.allowlists.padding_methods =
                Some(vec![PaddingMethod::PKCS1v15, PaddingMethod::PKCS5]);
        }))
        .await?,
        Refused {
            envelope: true,
            open: true,
            ..works()
        }
    );
    Ok(())
}

#[tokio::test]
async fn a_policy_without_cbc_refuses_the_content_cipher() -> KResult<()> {
    assert_eq!(
        refused_by(Some(|policy| {
            policy.allowlists.block_cipher_modes = Some(vec![BlockCipherMode::GCM]);
        }))
        .await?,
        Refused {
            envelope: true,
            open: true,
            ..works()
        }
    );
    Ok(())
}

#[tokio::test]
async fn a_policy_without_the_aes_key_size_refuses_the_content_cipher() -> KResult<()> {
    assert_eq!(
        refused_by(Some(|policy| {
            policy.allowlists.aes_key_sizes = Some(vec![AesKeySize::Aes128]);
        }))
        .await?,
        Refused {
            envelope: true,
            open: true,
            ..works()
        }
    );
    // AES-128-CBC, requested or declared by the message, under an AES-256-only policy
    let mut conf = config(None);
    conf.kmip_policy.policy_id = Some("CUSTOM".to_owned());
    conf.kmip_policy.allowlists.aes_key_sizes = Some(vec![AesKeySize::Aes256]);
    let kms = make_kms_with_config(conf).await?;
    let owner = owner(&kms);
    let key = key_uid(&kms, SIGNER).await?;
    let (cert, _) = material(&kms, SIGNER).await?;
    let error = cms_envelope(
        &kms,
        &[SIGNER.to_owned()],
        b"x",
        Cipher::aes_128_cbc(),
        &owner,
    )
    .await
    .err()
    .ok_or_else(|| KmsError::ServerError("AES-128-CBC envelope accepted".to_owned()))?;
    assert!(error.to_string().contains("AES key size"), "{error}");
    let sealed = crypto_cms::envelope(std::slice::from_ref(&cert), b"x", Cipher::aes_128_cbc())?;
    let error = Box::pin(cms_open(&kms, &key, sealed, &owner))
        .await
        .err()
        .ok_or_else(|| KmsError::ServerError("AES-128-CBC message opened".to_owned()))?;
    assert!(error.to_string().contains("AES key size"), "{error}");
    Ok(())
}

#[tokio::test]
async fn a_policy_without_sha256_refuses_every_operation_using_it() -> KResult<()> {
    assert_eq!(
        refused_by(Some(|policy| {
            policy.allowlists.hashes =
                Some(vec![HashingAlgorithm::SHA384, HashingAlgorithm::SHA512]);
        }))
        .await?,
        Refused {
            sign: true,
            verify: true,
            envelope: true,
            open: true
        }
    );
    Ok(())
}

#[tokio::test]
async fn a_policy_without_the_mgf1_hash_refuses_the_key_transport() -> KResult<()> {
    assert_eq!(
        refused_by(Some(|policy| {
            policy.allowlists.mgf_hashes = Some(vec![HashingAlgorithm::SHA512]);
        }))
        .await?,
        Refused {
            envelope: true,
            open: true,
            ..works()
        }
    );
    Ok(())
}

#[tokio::test]
async fn a_policy_without_the_signature_algorithm_refuses_signing_and_verifying() -> KResult<()> {
    assert_eq!(
        refused_by(Some(|policy| {
            policy.allowlists.signature_algorithms =
                Some(vec![DigitalSignatureAlgorithm::SHA384WithRSAEncryption]);
        }))
        .await?,
        Refused {
            sign: true,
            verify: true,
            ..works()
        }
    );
    Ok(())
}

#[tokio::test]
async fn the_endpoint_answers_422_when_the_policy_refuses() -> KResult<()> {
    let mut conf = config(None);
    conf.kmip_policy.policy_id = Some("CUSTOM".to_owned());
    conf.kmip_policy.allowlists.padding_methods = Some(vec![PaddingMethod::OAEP]);
    let kms = make_kms_with_config(conf).await?;
    let app = app!(kms);
    let key = key_uid(&kms, SIGNER).await?;
    let (status, body) = post(
        &app,
        "/v1/cms/sign",
        &json!({"signing_key_id": key, "data": b64(b"x")}),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    Ok(())
}

/// The RSASSA-PSS signature of the `openssl` command is verified by default and refused by a
/// policy that does not allow PSS.
#[tokio::test]
async fn an_rsa_pss_signature_is_refused_by_a_policy_without_pss() -> KResult<()> {
    let verify_with = |policy: Option<Policy>| async move {
        let mut conf = config(None);
        if let Some(policy) = policy {
            conf.kmip_policy.policy_id = Some("CUSTOM".to_owned());
            policy(&mut conf.kmip_policy);
        }
        let kms = make_kms_with_config(conf).await?;
        let dir = workdir(&kms, &[SIGNER]).await?;
        std::fs::write(dir.path().join("data.bin"), b"x").unwrap();
        let (ok, text) = openssl(
            dir.path(),
            &[
                "cms",
                "-sign",
                "-binary",
                "-nodetach",
                "-in",
                "data.bin",
                "-outform",
                "DER",
                "-out",
                "pss.der",
                "-signer",
                "cms-signer.pem",
                "-inkey",
                "cms-signer.key",
                // FIPS (SP 800-131A, FIPS 186-5): the salt is at most the digest length (SHA-256: 32)
                "-keyopt",
                "rsa_padding_mode:pss",
                "-keyopt",
                "rsa_pss_saltlen:32",
            ],
        );
        assert!(ok, "{text}");
        let der = std::fs::read(dir.path().join("pss.der")).unwrap();
        KResult::Ok(cms_verify(&kms, &der, None, SIGNER, &owner(&kms)).await)
    };
    let default = verify_with(None).await?;
    default?.unwrap();
    let refused = verify_with(Some(|policy| {
        policy.allowlists.padding_methods = Some(vec![
            PaddingMethod::PKCS1v15,
            PaddingMethod::OAEP,
            PaddingMethod::PKCS5,
        ]);
    }))
    .await?;
    refused.unwrap_err();
    Ok(())
}

/// A `SignedData` of the `openssl` command signed by a certificate whose key is `id-RSASSA-PSS`
/// (RFC 4055), which only makes RSASSA-PSS signatures, verifies, also under an algorithm policy
/// (its key is checked as an RSA key).
#[tokio::test]
async fn a_signer_with_an_rsassa_pss_key_verifies() -> KResult<()> {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("data.bin"), b"x").unwrap();
    for args in [
        &[
            "genpkey",
            "-algorithm",
            "RSA-PSS",
            "-pkeyopt",
            "rsa_keygen_bits:2048",
            "-out",
            "pss.key",
        ][..],
        &[
            "req",
            "-x509",
            "-new",
            "-key",
            "pss.key",
            "-subj",
            "/CN=pss",
            "-days",
            "30",
            "-addext",
            "keyUsage=critical,digitalSignature",
            "-out",
            "pss.pem",
        ],
        &[
            "cms",
            "-sign",
            "-binary",
            "-nodetach",
            "-in",
            "data.bin",
            "-outform",
            "DER",
            "-out",
            "pss.der",
            "-signer",
            "pss.pem",
            "-inkey",
            "pss.key",
            // FIPS (SP 800-131A, FIPS 186-5): the salt is at most the digest length (SHA-256: 32)
            "-keyopt",
            "rsa_pss_saltlen:32",
        ],
    ] {
        let (ok, text) = openssl(dir.path(), args);
        assert!(ok, "{text}");
    }
    let certificate = X509::from_pem(&std::fs::read(dir.path().join("pss.pem")).unwrap())?;
    assert_eq!(certificate.public_key()?.id(), openssl::pkey::Id::RSA_PSS);
    let der = std::fs::read(dir.path().join("pss.der")).unwrap();
    let mut with_policy = config(None);
    with_policy.kmip_policy.policy_id = Some("CUSTOM".to_owned());
    for conf in [config(None), with_policy] {
        let kms = bare_kms(conf).await?;
        import_certificate(&kms, "pss", &certificate).await?;
        let verified = cms_verify(&kms, &der, None, "pss", &owner(&kms)).await?;
        assert!(verified.is_ok(), "{verified:?}");
    }
    Ok(())
}

/// An RSASSA-PSS signature with MGF1-SHA-1 (the digest is SHA-256) is refused by a policy that
/// does not allow SHA-1 as a mask generation hash, and accepted without that policy.
#[tokio::test]
async fn an_rsa_pss_signature_with_a_refused_mgf1_hash_is_refused() -> KResult<()> {
    let verify_with = |policy: Option<Policy>| async move {
        let mut conf = config(None);
        if let Some(policy) = policy {
            conf.kmip_policy.policy_id = Some("CUSTOM".to_owned());
            policy(&mut conf.kmip_policy);
        }
        let kms = make_kms_with_config(conf).await?;
        let dir = workdir(&kms, &[SIGNER]).await?;
        std::fs::write(dir.path().join("data.bin"), b"x").unwrap();
        let (ok, text) = openssl(
            dir.path(),
            &[
                "cms",
                "-sign",
                "-binary",
                "-nodetach",
                "-in",
                "data.bin",
                "-outform",
                "DER",
                "-out",
                "pss.der",
                "-signer",
                "cms-signer.pem",
                "-inkey",
                "cms-signer.key",
                "-keyopt",
                "rsa_padding_mode:pss",
                "-keyopt",
                "rsa_pss_saltlen:32",
                "-keyopt",
                "rsa_mgf1_md:sha1",
            ],
        );
        assert!(ok, "{text}");
        let der = std::fs::read(dir.path().join("pss.der")).unwrap();
        KResult::Ok(cms_verify(&kms, &der, None, SIGNER, &owner(&kms)).await)
    };
    verify_with(None).await??.unwrap();
    let refused = verify_with(Some(|policy| {
        policy.allowlists.mgf_hashes = Some(vec![HashingAlgorithm::SHA256]);
    }))
    .await?;
    refused.unwrap_err();
    Ok(())
}

/// The PKCS#1 v1.5 key transport that OpenSSL chooses by default is opened only when the policy
/// allows it (non-FIPS builds only: FIPS builds never accept it).
#[cfg(feature = "non-fips")]
#[tokio::test]
async fn a_pkcs1v15_key_transport_is_refused_by_a_policy_without_pkcs1v15() -> KResult<()> {
    let open_with = |policy: Option<Policy>| async move {
        let mut conf = config(None);
        if let Some(policy) = policy {
            conf.kmip_policy.policy_id = Some("CUSTOM".to_owned());
            policy(&mut conf.kmip_policy);
        }
        let kms = make_kms_with_config(conf).await?;
        let (cert, _) = material(&kms, SIGNER).await?;
        let mut certs = openssl::stack::Stack::<X509>::new().unwrap();
        certs.push(cert).unwrap();
        let sealed = openssl::cms::CmsContentInfo::encrypt(
            &certs,
            b"x",
            Cipher::aes_256_cbc(),
            openssl::cms::CMSOptions::BINARY,
        )
        .unwrap()
        .to_der()
        .unwrap();
        let key = key_uid(&kms, SIGNER).await?;
        KResult::Ok(Box::pin(cms_open(&kms, &key, sealed, &owner(&kms))).await)
    };
    assert_eq!(open_with(None).await??.as_slice(), b"x");
    let refused = open_with(Some(|policy| {
        policy.allowlists.padding_methods = Some(vec![PaddingMethod::OAEP, PaddingMethod::PKCS5]);
    }))
    .await?;
    refused.unwrap_err();
    Ok(())
}

// --- public-key policy on recipients and signers ----------------------------------------------

/// A self-signed certificate of `key` that may sign and encrypt.
fn self_signed(key: &PKey<Private>) -> X509 {
    use openssl::asn1::Asn1Time;
    self_signed_between(
        key,
        &Asn1Time::days_from_now(0).unwrap(),
        &Asn1Time::days_from_now(30).unwrap(),
    )
}

fn self_signed_between(
    key: &PKey<Private>,
    not_before: &openssl::asn1::Asn1TimeRef,
    not_after: &openssl::asn1::Asn1TimeRef,
) -> X509 {
    use openssl::{
        bn::BigNum,
        x509::{X509Name, extension::KeyUsage},
    };
    let mut name = X509Name::builder().unwrap();
    name.append_entry_by_text("CN", "inline").unwrap();
    let name = name.build();
    let mut builder = X509::builder().unwrap();
    builder.set_version(2).unwrap();
    let serial = BigNum::from_u32(7).unwrap().to_asn1_integer().unwrap();
    builder.set_serial_number(&serial).unwrap();
    builder.set_subject_name(&name).unwrap();
    builder.set_issuer_name(&name).unwrap();
    builder.set_pubkey(key).unwrap();
    builder.set_not_before(not_before).unwrap();
    builder.set_not_after(not_after).unwrap();
    let usage = KeyUsage::new()
        .critical()
        .digital_signature()
        .key_encipherment()
        .build()
        .unwrap();
    builder.append_extension(usage).unwrap();
    builder.sign(key, MessageDigest::sha256()).unwrap();
    builder.build()
}

/// A certificate that is not a KMS object is imported as `uid`: a policy on key sizes or curves
/// would refuse to create it in the KMS.
async fn import_certificate(kms: &KMS, uid: &str, certificate: &X509) -> KResult<()> {
    kms.import(
        Import {
            unique_identifier: UniqueIdentifier::TextString(uid.to_owned()),
            object_type: cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::kmip_objects::ObjectType::Certificate,
            replace_existing: None,
            key_wrap_type: None,
            attributes: Attributes {
                activation_date: Some(time_normalize()?),
                ..Attributes::default()
            },
            object: openssl_certificate_to_kmip(certificate)?,
        },
        &UserId::from(kms.params.default_username.as_str()),
    )
    .await?;
    Ok(())
}

/// A recipient or signer key that the policy refuses is refused by the envelope and the verify
/// endpoints, and accepted without that policy: the check is on the key of the certificate.
async fn assert_certificate_key_policy(
    key: PKey<Private>,
    policy: fn(&mut crate::config::KmipPolicyConfig),
) -> KResult<()> {
    let certificate = self_signed(&key);
    let signed = crypto_cms::sign(&certificate, &key, b"x", false, MessageDigest::sha256())?;
    for refused in [false, true] {
        let mut conf = config(None);
        if refused {
            conf.kmip_policy.policy_id = Some("CUSTOM".to_owned());
            policy(&mut conf.kmip_policy);
        }
        let kms = bare_kms(conf).await?;
        import_certificate(&kms, "inline", &certificate).await?;
        let owner = owner(&kms);
        let recipient = [String::from("inline")];
        let sealed = cms_envelope(&kms, &recipient, b"x", Cipher::aes_256_cbc(), &owner).await;
        let verified = cms_verify(&kms, &signed, None, "inline", &owner).await;
        if refused {
            sealed.unwrap_err();
            verified.unwrap_err();
        } else {
            sealed?;
            verified?.unwrap();
        }
    }
    Ok(())
}

#[tokio::test]
async fn a_policy_on_rsa_key_sizes_refuses_recipient_and_signer_certificates() -> KResult<()> {
    assert_certificate_key_policy(
        PKey::from_rsa(openssl::rsa::Rsa::generate(2048).unwrap()).unwrap(),
        |policy| {
            policy.allowlists.rsa_key_sizes = Some(vec![RsaKeySize::Rsa3072]);
        },
    )
    .await
}

#[tokio::test]
async fn a_policy_on_curves_refuses_the_signer_certificate() -> KResult<()> {
    use openssl::{
        ec::{EcGroup, EcKey},
        nid::Nid,
    };
    let group = EcGroup::from_curve_name(Nid::SECP384R1).unwrap();
    let key = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
    let certificate = self_signed(&key);
    let signed = crypto_cms::sign(&certificate, &key, b"x", false, MessageDigest::sha256())?;
    for refused in [false, true] {
        let mut conf = config(None);
        if refused {
            conf.kmip_policy.policy_id = Some("CUSTOM".to_owned());
            conf.kmip_policy.allowlists.curves = Some(vec![RecommendedCurve::P256]);
        }
        let kms = bare_kms(conf).await?;
        import_certificate(&kms, "inline", &certificate).await?;
        let verified = cms_verify(&kms, &signed, None, "inline", &owner(&kms)).await;
        if refused {
            verified.unwrap_err();
        } else {
            verified?.unwrap();
        }
    }
    Ok(())
}

/// A recipient certificate must be Active and within its validity period: the envelope is
/// refused with a 400 otherwise.
#[tokio::test]
async fn an_expired_or_not_yet_active_recipient_certificate_is_refused() -> KResult<()> {
    use openssl::{asn1::Asn1Time, rsa::Rsa};
    let kms = bare_kms(config(None)).await?;
    let app = app!(kms);
    let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
    let now = time_normalize()?.unix_timestamp();
    let expired = self_signed_between(
        &key,
        &Asn1Time::from_unix(now - 2 * 86_400).unwrap(),
        &Asn1Time::from_unix(now - 86_400).unwrap(),
    );
    import_certificate(&kms, "expired", &expired).await?;
    kms.import(
        Import {
            unique_identifier: UniqueIdentifier::TextString("pre-active".to_owned()),
            object_type: cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::kmip_objects::ObjectType::Certificate,
            replace_existing: None,
            key_wrap_type: None,
            attributes: Attributes {
                activation_date: Some(time_normalize()? + time::Duration::days(1)),
                ..Attributes::default()
            },
            object: openssl_certificate_to_kmip(&self_signed(&key))?,
        },
        &owner(&kms),
    )
    .await?;
    for (uid, reason) in [
        ("expired", "not valid at this time"),
        ("pre-active", "not Active"),
    ] {
        let (status, body) = post(
            &app,
            "/v1/cms/envelope",
            &json!({"recipient_certificate_ids": [uid], "data": b64(b"x")}),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{uid}: {body}");
        assert!(body.to_string().contains(reason), "{uid}: {body}");
    }
    Ok(())
}
