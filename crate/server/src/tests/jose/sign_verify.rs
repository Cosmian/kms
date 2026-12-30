//! RS256, ES256 and ML-DSA-44 sign/verify round-trip tests.

use actix_http::Request;
use actix_web::dev::{Service, ServiceResponse};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::{
    extra::tagging::{EMPTY_TAGS, VENDOR_ID_COSMIAN},
    kmip_operations::{CreateKeyPairResponse, Sign, SignResponse},
    kmip_types::{
        CryptographicAlgorithm, CryptographicParameters, RecommendedCurve, UniqueIdentifier,
    },
    requests::{
        EcKeyUsage, create_ec_key_pair_request, create_pqc_key_pair_request,
        create_rsa_key_pair_request,
    },
};
use cosmian_logger::log_init;
use serde_json::{Value, json};

use crate::{result::KResult, tests::test_utils};

#[tokio::test]
async fn test_rs256_round_trip() -> KResult<()> {
    log_init(None);
    let app = test_utils::test_app(None).await;

    let kp_req =
        create_rsa_key_pair_request(VENDOR_ID_COSMIAN, None, EMPTY_TAGS, 2048, false, None)?;
    let kp_resp: CreateKeyPairResponse = test_utils::post_2_1(&app, kp_req).await?;
    let private_kid = kp_resp.private_key_unique_identifier.to_string();
    let public_kid = kp_resp.public_key_unique_identifier.to_string();

    super::common::sign_verify_round_trip(&app, "RS256", &private_kid, &public_kid).await
}

#[tokio::test]
async fn test_es256_round_trip() -> KResult<()> {
    log_init(None);
    let app = test_utils::test_app(None).await;

    let kp_req = create_ec_key_pair_request(
        VENDOR_ID_COSMIAN,
        None,
        EMPTY_TAGS,
        RecommendedCurve::P256,
        EcKeyUsage::SignAndKeyAgreement,
        false,
        None,
    )?;
    let kp_resp: CreateKeyPairResponse = test_utils::post_2_1(&app, kp_req).await?;
    let private_kid = kp_resp.private_key_unique_identifier.to_string();
    let public_kid = kp_resp.public_key_unique_identifier.to_string();

    super::common::sign_verify_round_trip(&app, "ES256", &private_kid, &public_kid).await
}

/// Create an ML-DSA-44 key pair through KMIP; returns `(private_kid, public_kid)`.
async fn create_ml_dsa_44_key_pair<S, B>(app: &S) -> KResult<(String, String)>
where
    S: Service<Request, Response = ServiceResponse<B>, Error = actix_web::Error>,
    B: actix_web::body::MessageBody,
{
    let kp_req = create_pqc_key_pair_request(
        VENDOR_ID_COSMIAN,
        EMPTY_TAGS,
        CryptographicAlgorithm::MLDSA_44,
        false,
    )?;
    let kp_resp: CreateKeyPairResponse = test_utils::post_2_1(app, kp_req).await?;
    Ok((
        kp_resp.private_key_unique_identifier.to_string(),
        kp_resp.public_key_unique_identifier.to_string(),
    ))
}

/// RFC 9964 §5: ML-DSA-44 uses the registered JOSE name `ML-DSA-44`, both in the request and in
/// the protected header. The legacy name `MLDSA44` is accepted on input but `ML-DSA-44` is emitted.
#[tokio::test]
async fn test_ml_dsa_44_round_trip() -> KResult<()> {
    log_init(None);
    let app = test_utils::test_app(None).await;
    let (private_kid, public_kid) = create_ml_dsa_44_key_pair(&app).await?;

    super::common::sign_verify_round_trip(&app, "ML-DSA-44", &private_kid, &public_kid).await?;

    for alg in ["ML-DSA-44", "MLDSA44"] {
        let sign_resp: Value = test_utils::post_json_with_uri(
            &app,
            json!({"kid": private_kid, "alg": alg, "data": "ZGF0YQ"}),
            "/v1/crypto/sign",
        )
        .await?;
        let header: Value = serde_json::from_slice(
            &URL_SAFE_NO_PAD
                .decode(sign_resp["protected"].as_str().expect("missing protected"))
                .expect("base64url protected header"),
        )
        .expect("protected header JSON");
        assert_eq!(
            header,
            json!({"alg": "ML-DSA-44", "kid": public_kid}),
            "sign alg {alg}"
        );
    }
    Ok(())
}

/// A JWS whose protected header carries the legacy `MLDSA44` name (emitted by KMS ≤ 5.31) still
/// verifies.
#[tokio::test]
async fn test_ml_dsa_44_legacy_header_verifies() -> KResult<()> {
    log_init(None);
    let app = test_utils::test_app(None).await;
    let (private_kid, public_kid) = create_ml_dsa_44_key_pair(&app).await?;

    let protected = URL_SAFE_NO_PAD.encode(format!(r#"{{"alg":"MLDSA44","kid":"{public_kid}"}}"#));
    let data = URL_SAFE_NO_PAD.encode(b"legacy payload");
    let sign_resp: SignResponse = test_utils::post_2_1(
        &app,
        Sign {
            unique_identifier: Some(UniqueIdentifier::TextString(private_kid)),
            cryptographic_parameters: Some(CryptographicParameters {
                cryptographic_algorithm: Some(CryptographicAlgorithm::MLDSA_44),
                ..Default::default()
            }),
            data: Some(format!("{protected}.{data}").into_bytes().into()),
            ..Default::default()
        },
    )
    .await?;
    let signature = URL_SAFE_NO_PAD.encode(sign_resp.signature_data.expect("signature_data"));

    let verify_resp: Value = test_utils::post_json_with_uri(
        &app,
        json!({"protected": protected, "data": data, "signature": signature}),
        "/v1/crypto/verify",
    )
    .await?;
    assert_eq!(verify_resp, json!({"kid": public_kid, "valid": true}));
    Ok(())
}

/// `POST /v1/crypto/keys` must return the public JWK members of the generated
/// pair, identical to those published at `/.well-known/jwks.json`.
#[tokio::test]
async fn test_create_key_returns_public_jwk_members() -> KResult<()> {
    log_init(None);
    let app = test_utils::test_app(None).await;

    for (body, members) in [
        (json!({"kty": "EC", "crv": "P-256"}), &["x", "y"][..]),
        (json!({"kty": "RSA", "bits": 2048}), &["n", "e"][..]),
        (json!({"kty": "OKP", "crv": "Ed25519"}), &["x"][..]),
    ] {
        let created: Value = test_utils::post_json_with_uri(&app, &body, "/v1/crypto/keys").await?;
        let kid_public = created["kid_public"]
            .as_str()
            .expect("kid_public")
            .to_owned();

        let jwks: Value = test_utils::get_json_with_uri(&app, "/.well-known/jwks.json").await?;
        let jwk = jwks["keys"]
            .as_array()
            .expect("jwks 'keys' must be an array")
            .iter()
            .find(|k| k["kid"].as_str() == Some(kid_public.as_str()))
            .unwrap_or_else(|| panic!("public key {kid_public} not found in JWKS"));

        for member in members {
            let value = created[*member]
                .as_str()
                .unwrap_or_else(|| panic!("{body}: create response lacks '{member}': {created}"));
            assert_eq!(
                Some(value),
                jwk[*member].as_str(),
                "{body}: '{member}' mismatch"
            );
        }
    }
    Ok(())
}
