//! RS256 and ES256 sign/verify round-trip tests.

use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::{
    extra::tagging::{EMPTY_TAGS, VENDOR_ID_COSMIAN},
    kmip_operations::CreateKeyPairResponse,
    kmip_types::RecommendedCurve,
    requests::{EcKeyUsage, create_ec_key_pair_request, create_rsa_key_pair_request},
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
