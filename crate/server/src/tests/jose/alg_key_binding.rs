//! JOSE `alg`/`enc` ↔ stored key binding (#1886) and AKP ML-DSA-44 keys (RFC 9964).

use actix_http::Request;
use actix_web::{
    dev::{Service, ServiceResponse},
    http::StatusCode,
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::{
    extra::tagging::{EMPTY_TAGS, VENDOR_ID_COSMIAN},
    kmip_operations::CreateKeyPairResponse,
    kmip_types::CryptographicAlgorithm,
    requests::create_pqc_key_pair_request,
};
use cosmian_logger::log_init;
use serde_json::{Value, json};

use crate::{result::KResult, tests::test_utils};

/// ML-DSA-44 sizes (FIPS 204 Table 2).
const ML_DSA_44_PUBLIC_KEY_BYTES: usize = 1312;
const ML_DSA_44_SIGNATURE_BYTES: usize = 2420;

/// Create a key through `POST /v1/crypto/keys`; returns `(kid, kid_public or kid)`.
async fn create_key<S, B>(app: &S, body: Value) -> KResult<(String, String)>
where
    S: Service<Request, Response = ServiceResponse<B>, Error = actix_web::Error>,
    B: actix_web::body::MessageBody,
{
    let resp: Value = test_utils::post_json_with_uri(app, &body, "/v1/crypto/keys").await?;
    let kid = resp["kid"].as_str().expect("kid").to_owned();
    let kid_public = resp["kid_public"].as_str().unwrap_or(&kid).to_owned();
    Ok((kid, kid_public))
}

/// Assert `body` posted to `uri` is refused with 400 `bad_request`.
async fn assert_bad_request<S, B>(app: &S, body: Value, uri: &str)
where
    S: Service<Request, Response = ServiceResponse<B>, Error = actix_web::Error>,
    B: actix_web::body::MessageBody,
{
    let (status, reply) = test_utils::post_json_raw(app, &body, uri).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{uri} {body}: {reply}");
    assert_eq!(reply["error"], "bad_request", "{uri} {body}: {reply}");
}

/// RFC 9964 §4: `POST /v1/crypto/keys {kty: AKP, alg: ML-DSA-44}` creates a genuine ML-DSA-44
/// pair, published in the JWKS with the same `pub`, whose signatures verify.
#[tokio::test]
async fn test_akp_ml_dsa_44_key_creation() -> KResult<()> {
    log_init(None);
    let app = test_utils::test_app(None).await;

    let created: Value = test_utils::post_json_with_uri(
        &app,
        json!({"kty": "AKP", "alg": "ML-DSA-44"}),
        "/v1/crypto/keys",
    )
    .await?;
    assert_eq!(created["kty"], "AKP", "{created}");
    assert_eq!(created["alg"], "ML-DSA-44", "{created}");
    assert_eq!(created["key_ops"], json!(["sign", "verify"]), "{created}");
    for absent in ["crv", "x", "y", "n", "e", "priv", "d"] {
        assert!(created.get(absent).is_none(), "{absent} in {created}");
    }
    let pub_b64 = created["pub"].as_str().expect("pub").to_owned();
    assert_eq!(
        URL_SAFE_NO_PAD.decode(&pub_b64)?.len(),
        ML_DSA_44_PUBLIC_KEY_BYTES
    );
    let kid = created["kid"].as_str().expect("kid").to_owned();
    let kid_public = created["kid_public"]
        .as_str()
        .expect("kid_public")
        .to_owned();

    let jwks: Value = test_utils::get_json_with_uri(&app, "/.well-known/jwks.json").await?;
    let jwk = jwks["keys"]
        .as_array()
        .expect("jwks keys")
        .iter()
        .find(|k| k["kid"].as_str() == Some(kid_public.as_str()))
        .unwrap_or_else(|| panic!("{kid_public} not in the JWKS: {jwks}"));
    assert_eq!(
        jwk,
        &json!({"kty": "AKP", "alg": "ML-DSA-44", "use": "sig", "kid": kid_public, "pub": pub_b64})
    );

    let sign_resp: Value = test_utils::post_json_with_uri(
        &app,
        json!({"kid": kid, "alg": "ML-DSA-44", "data": "ZGF0YQ"}),
        "/v1/crypto/sign",
    )
    .await?;
    let signature = sign_resp["signature"].as_str().expect("signature");
    assert_eq!(
        URL_SAFE_NO_PAD.decode(signature)?.len(),
        ML_DSA_44_SIGNATURE_BYTES
    );
    super::common::sign_verify_round_trip(&app, "ML-DSA-44", &kid, &kid_public).await
}

/// AKP keys need `alg: ML-DSA-44`, take no `crv`, and cannot be imported.
#[tokio::test]
async fn test_akp_key_creation_errors() -> KResult<()> {
    log_init(None);
    let app = test_utils::test_app(None).await;
    for body in [
        json!({"kty": "AKP"}),
        json!({"kty": "AKP", "alg": "MLDSA44"}),
        json!({"kty": "AKP", "alg": "ML-DSA-65"}),
        json!({"kty": "AKP", "alg": "EdDSA"}),
        json!({"kty": "AKP", "alg": "ML-DSA-44", "crv": "Ed25519"}),
        json!({"kty": "AKP", "alg": "ML-DSA-44", "priv": URL_SAFE_NO_PAD.encode([7_u8; 32])}),
        json!({"kty": "AKP", "alg": "ML-DSA-44", "pub": URL_SAFE_NO_PAD.encode([7_u8; 32])}),
        // #1886: these created Ed25519 keys.
        json!({"kty": "OKP", "alg": "MLDSA44"}),
        json!({"kty": "OKP", "crv": "Ed25519", "alg": "MLDSA44"}),
        json!({"kty": "OKP", "alg": "ML-DSA-44"}),
        json!({"kty": "EC", "crv": "P-256", "alg": "MLDSA44"}),
    ] {
        assert_bad_request(&app, body, "/v1/crypto/keys").await;
    }
    Ok(())
}

/// Sign and verify refuse an `alg` that does not name the stored key's scheme.
#[tokio::test]
async fn test_sign_verify_reject_alg_key_mismatch() -> KResult<()> {
    log_init(None);
    let app = test_utils::test_app(None).await;

    let ed25519 = create_key(&app, json!({"kty": "OKP", "crv": "Ed25519"})).await?;
    let rsa = create_key(&app, json!({"kty": "RSA", "alg": "RS256"})).await?;
    let p256 = create_key(&app, json!({"kty": "EC", "crv": "P-256"})).await?;
    let p384 = create_key(&app, json!({"kty": "EC", "crv": "P-384", "alg": "ES384"})).await?;
    let ml_dsa_44 = create_key(&app, json!({"kty": "AKP", "alg": "ML-DSA-44"})).await?;
    let ml_dsa_65: CreateKeyPairResponse = test_utils::post_2_1(
        &app,
        create_pqc_key_pair_request(
            VENDOR_ID_COSMIAN,
            EMPTY_TAGS,
            CryptographicAlgorithm::MLDSA_65,
            false,
        )?,
    )
    .await?;
    let ml_dsa_65 = (
        ml_dsa_65.private_key_unique_identifier.to_string(),
        ml_dsa_65.public_key_unique_identifier.to_string(),
    );
    let hs256 = create_key(&app, json!({"kty": "oct", "alg": "HS256"})).await?;

    for ((kid, kid_public), algs) in [
        (
            &ed25519,
            &["ML-DSA-44", "MLDSA44", "RS256", "PS256", "ES256"][..],
        ),
        (&rsa, &["EdDSA", "ML-DSA-44", "ES256", "HS256"][..]),
        (
            &p256,
            &["EdDSA", "ML-DSA-44", "RS256", "ES384", "ES512"][..],
        ),
        (&p384, &["ES256", "ES512"][..]),
        (&ml_dsa_44, &["EdDSA", "RS256", "ES256"][..]),
        (&ml_dsa_65, &["ML-DSA-44", "EdDSA"][..]),
        (&hs256, &["HS384", "RS256"][..]),
    ] {
        for alg in algs {
            assert_bad_request(
                &app,
                json!({"kid": kid, "alg": alg, "data": "ZGF0YQ"}),
                "/v1/crypto/sign",
            )
            .await;
            let protected =
                URL_SAFE_NO_PAD.encode(json!({"alg": alg, "kid": kid_public}).to_string());
            assert_bad_request(
                &app,
                json!({"protected": protected, "data": "ZGF0YQ", "signature": URL_SAFE_NO_PAD.encode([1_u8; 64])}),
                "/v1/crypto/verify",
            )
            .await;
        }
    }

    // A key created without `alg` (KMIP algorithm `EC`) signs with the `ES*` of its curve.
    super::common::sign_verify_round_trip(&app, "ES256", &p256.0, &p256.1).await
}

/// `dir` refuses a key that is not the AES key of the size `enc` names (RFC 7518 §5.3).
#[tokio::test]
async fn test_dir_rejects_enc_key_mismatch() -> KResult<()> {
    log_init(None);
    let app = test_utils::test_app(None).await;

    let aes_128 = create_key(&app, json!({"kty": "oct", "alg": "A128GCM"}))
        .await?
        .0;
    let aes_256 = create_key(&app, json!({"kty": "oct", "alg": "A256GCM"}))
        .await?
        .0;
    let hs256 = create_key(&app, json!({"kty": "oct", "alg": "HS256"}))
        .await?
        .0;
    for (kid, enc) in [
        (&aes_256, "A128GCM"),
        (&aes_256, "A192GCM"),
        (&aes_128, "A256GCM"),
        (&hs256, "A256GCM"),
    ] {
        assert_bad_request(
            &app,
            json!({"kid": kid, "alg": "dir", "enc": enc, "data": "ZGF0YQ"}),
            "/v1/crypto/encrypt",
        )
        .await;
        let protected =
            URL_SAFE_NO_PAD.encode(json!({"alg": "dir", "enc": enc, "kid": kid}).to_string());
        assert_bad_request(
            &app,
            json!({
                "protected": protected,
                "iv": URL_SAFE_NO_PAD.encode([0_u8; 12]),
                "ciphertext": "ZGF0YQ",
                "tag": URL_SAFE_NO_PAD.encode([0_u8; 16]),
            }),
            "/v1/crypto/decrypt",
        )
        .await;
    }
    Ok(())
}
