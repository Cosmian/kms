//! HTTP-level tests of the `/azureekm` scope: routing, validation, JSON error bodies, status
//! mapping and the authentication stack, driven in-process against the production scope.

use std::{collections::HashSet, sync::Arc};

use actix_http::Request;
use actix_web::{
    App, HttpMessage,
    body::{BoxBody, MessageBody},
    dev::{Service, ServiceRequest, ServiceResponse},
    http::StatusCode,
    middleware::{Next, from_fn},
    test::{TestRequest, call_service, init_service, read_body},
    web::Data,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use cosmian_kms_client_utils::reexport::cosmian_kmip::{
    kmip_0::kmip_types::{
        BlockCipherMode, HashingAlgorithm, PaddingMethod, RevocationReason, RevocationReasonCode,
    },
    kmip_2_1::{
        extra::tagging::EMPTY_TAGS,
        kmip_operations::{Decrypt, ReKey, ReKeyKeyPair, Revoke},
        kmip_types::{CryptographicAlgorithm, CryptographicParameters, UniqueIdentifier},
        requests::{create_rsa_key_pair_request, symmetric_key_create_request},
    },
};
use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::{
    KmipOperation, extra::tagging::VENDOR_ID_COSMIAN,
};
use serde_json::{Value, json};

use crate::{
    config::{AuditFailureMode, AzureEkmConfig, ClapConfig},
    core::KMS,
    middlewares::{AuditMiddleware, AuthMethod, AuthenticatedUser, UserId},
    result::KResult,
    tests::test_utils::{https_clap_config, test_kms, test_kms_with_config},
};

const API: &str = "api-version=0.1-preview";
/// CN of `test_data/certificates/azure_ekm_test_data/client_cert.pem`, which the mTLS
/// middleware maps to this user name.
const AZURE_IDENTITY: &str = "Azure Managed HSM";
const OWNER: &str = "ekm_owner";

/// Stands in for the mTLS middleware: injects the `AuthenticatedUser` registered as app data,
/// which is the state a verified client certificate produces.
async fn inject_user<B: MessageBody + 'static>(
    req: ServiceRequest,
    next: Next<B>,
) -> Result<ServiceResponse<BoxBody>, actix_web::Error> {
    let user = req
        .app_data::<Data<AuthenticatedUser>>()
        .map(|user| user.get_ref().clone());
    if let Some(user) = user {
        req.extensions_mut().insert(user);
    }
    next.call(req)
        .await
        .map(ServiceResponse::map_into_boxed_body)
}

/// The production `/azureekm` scope; `user` is the identity a client certificate would give
/// (`None`: no certificate).
async fn ekm_app(
    kms: &Arc<KMS>,
    user: Option<&str>,
) -> impl Service<Request, Response = ServiceResponse<BoxBody>, Error = actix_web::Error> {
    let mut app = App::new().app_data(Data::from(kms.clone()));
    if let Some(user) = user {
        app = app.app_data(Data::new(AuthenticatedUser {
            username: UserId::from(user),
            roles: Vec::new(),
            domain: None,
            auth_method: AuthMethod::Mtls,
        }));
    }
    init_service(
        // App-level wraps run before the scope's: the identity is there when `ensure_auth` looks.
        app.wrap(from_fn(inject_user))
            .service(crate::routes::azure_ekm::scope(
                kms,
                true,
                AuditMiddleware::new(None, Vec::new(), AuditFailureMode::Continue, false),
            )),
    )
    .await
}

/// Status and body of a POST; a non-JSON body (the `text/plain` 401) comes back as a string.
async fn post(
    app: &impl Service<Request, Response = ServiceResponse<BoxBody>, Error = actix_web::Error>,
    path: &str,
    body: Value,
) -> (StatusCode, Value) {
    let resp = call_service(
        app,
        TestRequest::post().uri(path).set_json(body).to_request(),
    )
    .await;
    let status = resp.status();
    let bytes = read_body(resp).await;
    let json = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()));
    (status, json)
}

fn ctx() -> Value {
    json!({"request_id": "rt", "correlation_id": "rt-corr", "pool_name": "rt-pool"})
}

fn meta_body() -> Value {
    json!({"request_context": ctx()})
}

fn wrap_body(alg: &str, plaintext: &[u8]) -> Value {
    json!({"request_context": ctx(), "alg": alg, "value": URL_SAFE_NO_PAD.encode(plaintext)})
}

fn unwrap_body(alg: &str, wrapped: &str) -> Value {
    json!({"request_context": ctx(), "alg": alg, "value": wrapped})
}

fn url(key: &str, op: &str) -> String {
    format!("/azureekm/{key}/{op}?{API}")
}

fn assert_err((status, body): (StatusCode, Value), expected: StatusCode, code: &str) {
    assert_eq!(status, expected, "body: {body}");
    assert_eq!(body["code"], code, "body: {body}");
}

async fn metadata(
    app: &impl Service<Request, Response = ServiceResponse<BoxBody>, Error = actix_web::Error>,
    key: &str,
) -> (StatusCode, Value) {
    post(app, &url(key, "metadata"), meta_body()).await
}

async fn wrap(
    app: &impl Service<Request, Response = ServiceResponse<BoxBody>, Error = actix_web::Error>,
    key: &str,
    alg: &str,
    dek: &[u8],
) -> (StatusCode, Value) {
    post(app, &url(key, "wrapkey"), wrap_body(alg, dek)).await
}

async fn unwrap(
    app: &impl Service<Request, Response = ServiceResponse<BoxBody>, Error = actix_web::Error>,
    key: &str,
    alg: &str,
    wrapped: &str,
) -> (StatusCode, Value) {
    post(app, &url(key, "unwrapkey"), unwrap_body(alg, wrapped)).await
}

/// Wraps `dek` through `key`, expects 200 and returns the base64url wrapped value.
async fn wrap_ok(
    app: &impl Service<Request, Response = ServiceResponse<BoxBody>, Error = actix_web::Error>,
    key: &str,
    alg: &str,
    dek: &[u8],
) -> String {
    let (status, body) = wrap(app, key, alg, dek).await;
    assert_eq!(status, StatusCode::OK, "wrap: {body}");
    body["value"].as_str().expect("wrapped value").to_owned()
}

/// Unwraps through `key`, expects 200 and the `expected` DEK.
async fn unwrap_ok(
    app: &impl Service<Request, Response = ServiceResponse<BoxBody>, Error = actix_web::Error>,
    key: &str,
    alg: &str,
    wrapped: &str,
    expected: &[u8],
) {
    let (status, body) = unwrap(app, key, alg, wrapped).await;
    assert_eq!(status, StatusCode::OK, "unwrap: {body}");
    let value = body["value"].as_str().expect("unwrapped value");
    assert_eq!(URL_SAFE_NO_PAD.decode(value).expect("base64url"), expected);
}

async fn create_aes(kms: &Arc<KMS>, bits: usize) -> KResult<String> {
    Ok(kms
        .create(
            symmetric_key_create_request(
                VENDOR_ID_COSMIAN,
                None,
                bits,
                CryptographicAlgorithm::AES,
                EMPTY_TAGS,
                false,
                None,
            )?,
            &UserId::from(OWNER),
        )
        .await?
        .unique_identifier
        .to_string())
}

async fn create_rsa(kms: &Arc<KMS>) -> KResult<String> {
    Ok(kms
        .create_key_pair(
            create_rsa_key_pair_request(
                VENDOR_ID_COSMIAN,
                None,
                Vec::<String>::new(),
                2048,
                false,
                None,
            )?,
            &UserId::from(OWNER),
        )
        .await?
        .private_key_unique_identifier
        .to_string())
}

async fn grant(kms: &Arc<KMS>, uid: &str, user: &str, ops: &[KmipOperation]) -> KResult<()> {
    kms.database
        .grant_operations(
            uid,
            &UserId::from(user),
            ops.iter().copied().collect::<HashSet<_>>(),
        )
        .await?;
    Ok(())
}

/// Asserts that `key` itself (a previous generation) cannot open `wrapped`.
async fn assert_cannot_decrypt(
    kms: &Arc<KMS>,
    key: &str,
    params: CryptographicParameters,
    wrapped: &str,
) -> KResult<()> {
    let res = kms
        .decrypt(
            Decrypt {
                unique_identifier: Some(UniqueIdentifier::TextString(key.to_owned())),
                cryptographic_parameters: Some(params),
                data: Some(URL_SAFE_NO_PAD.decode(wrapped)?),
                ..Decrypt::default()
            },
            &UserId::from(OWNER),
        )
        .await;
    // A key mismatch (not a lifecycle-state refusal): the previous generation is deactivated,
    // yet the failure is the cipher's integrity check.
    let err = res.expect_err("the previous generation must not open the new wrap");
    assert!(
        err.to_string().contains("Cryptographic_Failure"),
        "unexpected error: {err}"
    );
    Ok(())
}

async fn rekey(kms: &Arc<KMS>, uid: &str) -> KResult<String> {
    Ok(kms
        .rekey(
            ReKey {
                unique_identifier: Some(UniqueIdentifier::TextString(uid.to_owned())),
                ..ReKey::default()
            },
            &UserId::from(OWNER),
        )
        .await?
        .unique_identifier
        .to_string())
}

#[actix_web::test]
async fn route_info_reports_config_and_rejects_unknown_api_version() -> KResult<()> {
    let kms = test_kms_with_config(ClapConfig {
        azure_ekm_config: AzureEkmConfig {
            proxy_vendor: "Cosmian".into(),
            proxy_name: "EKM Proxy Service".into(),
            ekm_vendor: "Cosmian".into(),
            ekm_product: "Cosmian KMS".into(),
            ..AzureEkmConfig::default()
        },
        ..https_clap_config()
    })
    .await?;
    let app = ekm_app(&kms, Some(AZURE_IDENTITY)).await;

    let (status, body) = post(&app, &format!("/azureekm/info?{API}"), meta_body()).await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    assert_eq!(
        body,
        json!({
            "api_version": "0.1-preview",
            "proxy_vendor": "Cosmian",
            "proxy_name": "EKM Proxy Service",
            "ekm_vendor": "Cosmian",
            "ekm_product": "Cosmian KMS",
        })
    );

    assert_err(
        post(&app, "/azureekm/info?api-version=9.9", meta_body()).await,
        StatusCode::BAD_REQUEST,
        "UnsupportedApiVersion",
    );
    Ok(())
}

#[actix_web::test]
async fn route_requires_authenticated_identity() -> KResult<()> {
    let kms = test_kms().await?;
    let app = ekm_app(&kms, None).await;
    let (status, _) = post(&app, &format!("/azureekm/info?{API}"), meta_body()).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    Ok(())
}

#[actix_web::test]
async fn route_path_prefix() -> KResult<()> {
    let kms = test_kms_with_config(ClapConfig {
        azure_ekm_config: AzureEkmConfig {
            path_prefix: Some("cosmian0".to_owned()),
            ..AzureEkmConfig::default()
        },
        ..https_clap_config()
    })
    .await?;
    let app = ekm_app(&kms, Some(AZURE_IDENTITY)).await;

    let (status, body) = post(&app, &format!("/azureekm/cosmian0/info?{API}"), meta_body()).await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    let (status, _) = post(&app, &format!("/azureekm/info?{API}"), meta_body()).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    Ok(())
}

#[actix_web::test]
async fn route_rejects_invalid_key_names() -> KResult<()> {
    let kms = test_kms().await?;
    let app = ekm_app(&kms, Some(AZURE_IDENTITY)).await;

    assert_err(
        metadata(&app, "bad_name").await,
        StatusCode::BAD_REQUEST,
        "InvalidRequest",
    );
    assert_err(
        metadata(&app, &"a".repeat(65)).await,
        StatusCode::BAD_REQUEST,
        "InvalidRequest",
    );
    // The api-version is checked before the key name.
    assert_err(
        post(
            &app,
            "/azureekm/some-key/metadata?api-version=9.9",
            meta_body(),
        )
        .await,
        StatusCode::BAD_REQUEST,
        "UnsupportedApiVersion",
    );
    Ok(())
}

#[actix_web::test]
async fn route_malformed_json_returns_proxy_error() -> KResult<()> {
    let kms = test_kms().await?;
    let app = ekm_app(&kms, Some(AZURE_IDENTITY)).await;
    // The JSON error handler answers with the `{code, message}` body, not `text/plain`.
    assert_err(
        post(
            &app,
            &url("k1", "wrapkey"),
            json!({"request_context": ctx(), "alg": "UNKNOWN-ALG", "value": "dGVzdA"}),
        )
        .await,
        StatusCode::BAD_REQUEST,
        "InvalidRequest",
    );
    Ok(())
}

#[actix_web::test]
async fn route_unknown_key_is_not_found() -> KResult<()> {
    let kms = test_kms().await?;
    let app = ekm_app(&kms, Some(OWNER)).await;
    let key = "does-not-exist";

    assert_err(
        metadata(&app, key).await,
        StatusCode::NOT_FOUND,
        "KeyNotFound",
    );
    assert_err(
        wrap(&app, key, "A256KW", &[0_u8; 16]).await,
        StatusCode::NOT_FOUND,
        "KeyNotFound",
    );
    assert_err(
        unwrap(&app, key, "A256KW", &URL_SAFE_NO_PAD.encode([0_u8; 24])).await,
        StatusCode::NOT_FOUND,
        "KeyNotFound",
    );
    Ok(())
}

#[actix_web::test]
async fn route_aes_metadata_and_roundtrip() -> KResult<()> {
    let kms = test_kms().await?;
    let app = ekm_app(&kms, Some(OWNER)).await;
    let key = create_aes(&kms, 256).await?;

    let (status, body) = metadata(&app, &key).await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    assert_eq!(
        body,
        json!({"key_type": "oct", "key_size": 256, "key_ops": ["wrapKey", "unwrapKey"]})
    );

    for (alg, dek) in [
        ("A256KW", vec![0x11_u8; 16]),
        ("A256KWP", vec![0x22_u8; 20]),
    ] {
        let wrapped = wrap_ok(&app, &key, alg, &dek).await;
        unwrap_ok(&app, &key, alg, &wrapped, &dek).await;
    }

    assert_err(
        wrap(&app, &key, "RSA-OAEP-256", &[0x33_u8; 32]).await,
        StatusCode::BAD_REQUEST,
        "UnsupportedAlgorithm",
    );

    let aes128 = create_aes(&kms, 128).await?;
    assert_err(
        metadata(&app, &aes128).await,
        StatusCode::FORBIDDEN,
        "OperationNotAllowed",
    );
    Ok(())
}

#[actix_web::test]
async fn route_rsa_metadata_and_roundtrip() -> KResult<()> {
    let kms = test_kms().await?;
    let app = ekm_app(&kms, Some(OWNER)).await;
    let key = create_rsa(&kms).await?;

    let (status, body) = metadata(&app, &key).await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    assert_eq!(body["key_type"], "RSA");
    assert_eq!(body["key_size"], 2048);
    assert_ne!(body["n"].as_str().unwrap_or_default(), "");
    assert_ne!(body["e"].as_str().unwrap_or_default(), "");

    let dek = [0x44_u8; 32];
    let wrapped = wrap_ok(&app, &key, "RSA-OAEP-256", &dek).await;
    unwrap_ok(&app, &key, "RSA-OAEP-256", &wrapped, &dek).await;

    assert_err(
        wrap(&app, &key, "A256KW", &[0x55_u8; 16]).await,
        StatusCode::BAD_REQUEST,
        "UnsupportedAlgorithm",
    );
    Ok(())
}

#[actix_web::test]
async fn route_revoked_key_is_disabled() -> KResult<()> {
    let kms = test_kms().await?;
    let app = ekm_app(&kms, Some(OWNER)).await;
    let kek = create_aes(&kms, 256).await?;
    let wrapped = wrap_ok(&app, &kek, "A256KW", &[0x11_u8; 16]).await;

    kms.revoke(
        Revoke {
            unique_identifier: Some(UniqueIdentifier::TextString(kek.clone())),
            revocation_reason: RevocationReason {
                revocation_reason_code: RevocationReasonCode::CessationOfOperation,
                revocation_message: None,
            },
            compromise_occurrence_date: None,
            cascade: false,
        },
        &UserId::from(OWNER),
    )
    .await?;

    assert_err(
        wrap(&app, &kek, "A256KW", &[0x11_u8; 16]).await,
        StatusCode::FORBIDDEN,
        "KeyDisabled",
    );
    assert_err(
        unwrap(&app, &kek, "A256KW", &wrapped).await,
        StatusCode::FORBIDDEN,
        "KeyDisabled",
    );
    Ok(())
}

#[actix_web::test]
async fn route_grant_split() -> KResult<()> {
    let kms = test_kms().await?;
    let app = ekm_app(&kms, Some(AZURE_IDENTITY)).await;
    let key = create_aes(&kms, 256).await?;
    let dek = [0x11_u8; 16];

    // No grant at all: the key's existence is not leaked.
    assert_err(
        wrap(&app, &key, "A256KW", &dek).await,
        StatusCode::NOT_FOUND,
        "KeyNotFound",
    );
    // Wrap needs `Get` too (a `Get` grant is a wildcard for the other operations).
    grant(&kms, &key, AZURE_IDENTITY, &[KmipOperation::Encrypt]).await?;
    assert_err(
        wrap(&app, &key, "A256KW", &dek).await,
        StatusCode::UNAUTHORIZED,
        "Unauthorized",
    );
    grant(&kms, &key, AZURE_IDENTITY, &[KmipOperation::Get]).await?;
    wrap_ok(&app, &key, "A256KW", &dek).await;
    Ok(())
}

/// Azure keeps calling the id it registered and must get the newest KEK generation for wrap,
/// while older wraps still open.
#[actix_web::test]
async fn route_rekey_aes_azure_uses_latest_kek_generation() -> KResult<()> {
    let kms = test_kms().await?;
    let owner_app = ekm_app(&kms, Some(OWNER)).await;
    let azure_app = ekm_app(&kms, Some(AZURE_IDENTITY)).await;
    let kek = create_aes(&kms, 256).await?;
    grant(
        &kms,
        &kek,
        AZURE_IDENTITY,
        &[
            KmipOperation::Get,
            KmipOperation::Encrypt,
            KmipOperation::Decrypt,
        ],
    )
    .await?;
    let kw = || CryptographicParameters {
        block_cipher_mode: Some(BlockCipherMode::NISTKeyWrap),
        ..CryptographicParameters::default()
    };
    let (dek1, dek2, dek3) = ([0x11_u8; 16], [0x22_u8; 16], [0x33_u8; 16]);

    let w1 = wrap_ok(&azure_app, &kek, "A256KW", &dek1).await;

    let gen1 = rekey(&kms, &kek).await?;
    assert_ne!(gen1, kek);

    let (status, body) = metadata(&azure_app, &kek).await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    assert_eq!(body["key_type"], "oct");

    let w2 = wrap_ok(&azure_app, &kek, "A256KW", &dek2).await;
    // Newest generation wrapped DEK2: it opens it, the previous one does not.
    unwrap_ok(&owner_app, &gen1, "A256KW", &w2, &dek2).await;
    assert_cannot_decrypt(&kms, &kek, kw(), &w2).await?;

    let gen2 = rekey(&kms, &gen1).await?;
    unwrap_ok(&azure_app, &kek, "A256KW", &w1, &dek1).await;
    unwrap_ok(&azure_app, &kek, "A256KW", &w2, &dek2).await;

    let w3 = wrap_ok(&azure_app, &kek, "A256KW", &dek3).await;
    unwrap_ok(&owner_app, &gen2, "A256KW", &w3, &dek3).await;
    assert_cannot_decrypt(&kms, &gen1, kw(), &w3).await?;

    // Azure's grant is on the registered id only: successors are reachable through it alone.
    assert_err(
        wrap(&azure_app, &gen2, "A256KW", &dek3).await,
        StatusCode::NOT_FOUND,
        "KeyNotFound",
    );
    Ok(())
}

#[actix_web::test]
async fn route_rekey_rsa_azure_metadata_and_wrap_use_latest_key_pair() -> KResult<()> {
    let kms = test_kms().await?;
    let owner_app = ekm_app(&kms, Some(OWNER)).await;
    let azure_app = ekm_app(&kms, Some(AZURE_IDENTITY)).await;
    let kek = create_rsa(&kms).await?;
    grant(
        &kms,
        &kek,
        AZURE_IDENTITY,
        &[
            KmipOperation::Get,
            KmipOperation::Encrypt,
            KmipOperation::Decrypt,
        ],
    )
    .await?;
    let (dek1, dek2) = ([0x44_u8; 32], [0x55_u8; 32]);
    let alg = "RSA-OAEP-256";
    let modulus = |(status, body): (StatusCode, Value)| {
        assert_eq!(status, StatusCode::OK, "body: {body}");
        body["n"].as_str().expect("modulus").to_owned()
    };

    let n0 = modulus(metadata(&azure_app, &kek).await);
    let w1 = wrap_ok(&azure_app, &kek, alg, &dek1).await;

    let gen1 = kms
        .rekey_keypair(
            ReKeyKeyPair {
                private_key_unique_identifier: Some(UniqueIdentifier::TextString(kek.clone())),
                ..ReKeyKeyPair::default()
            },
            &UserId::from(OWNER),
        )
        .await?
        .private_key_unique_identifier
        .to_string();

    let n1 = modulus(metadata(&azure_app, &kek).await);
    assert_ne!(n1, n0, "the registered id must report the rotated modulus");
    assert_eq!(modulus(metadata(&owner_app, &gen1).await), n1);

    let w2 = wrap_ok(&azure_app, &kek, alg, &dek2).await;
    unwrap_ok(&owner_app, &gen1, alg, &w2, &dek2).await;
    assert_cannot_decrypt(
        &kms,
        &kek,
        CryptographicParameters {
            cryptographic_algorithm: Some(CryptographicAlgorithm::RSA),
            padding_method: Some(PaddingMethod::OAEP),
            hashing_algorithm: Some(HashingAlgorithm::SHA256),
            ..CryptographicParameters::default()
        },
        &w2,
    )
    .await?;

    unwrap_ok(&azure_app, &kek, alg, &w1, &dek1).await;
    unwrap_ok(&azure_app, &kek, alg, &w2, &dek2).await;
    Ok(())
}
