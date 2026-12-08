//! BPCE JOSE scenarios 1 and 2 over REST, shared by the fake-HSM and the real-HSM tests of the
//! `ecdh-aes-key-wrap` key encryption key.
//!
//! - Scenario 1: an imported external RSA public key `Kpub_Estreem` receives a KMS AES key `Ksym`
//!   as JWE CEK (`POST /v1/crypto/encrypt` with `cek_kid`).
//! - Scenario 2: `POST /v1/crypto/decrypt` opens a JWE built for the public key `Kpub_id` that is
//!   published by `/.well-known/jwks.json` and linked to an HSM RSA private key.

use actix_web::{
    body::MessageBody,
    dev::{Service, ServiceResponse},
    http::StatusCode,
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use cosmian_kms_server_database::reexport::cosmian_kmip::{
    kmip_0::kmip_types::KeyWrapType,
    kmip_2_1::{kmip_operations::Export, kmip_types::UniqueIdentifier},
};
use openssl::{
    encrypt::{Decrypter, Encrypter},
    hash::MessageDigest,
    pkey::{PKey, Public},
    rsa::{Padding, Rsa},
    symm::{Cipher, decrypt_aead, encrypt_aead},
};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::{
    core::KMS,
    error::KmsError,
    middlewares::UserId,
    result::KResult,
    tests::test_utils::{get_json_with_uri, post_json_raw, post_json_with_uri},
};

const PLAINTEXT: &[u8] = b"BPCE JOSE scenarios plaintext";

fn field(v: &Value, name: &str) -> KResult<Vec<u8>> {
    let s = v[name]
        .as_str()
        .ok_or_else(|| KmsError::Default(format!("missing '{name}' in {v}")))?;
    B64.decode(s)
        .map_err(|e| KmsError::Default(format!("bad base64url in '{name}': {e}")))
}

/// Scenario 1: import `Kpub_Estreem`, create `Ksym`, `encrypt` with `cek_kid`, and check that the
/// recipient recovers exactly `Ksym` and that the data decrypts with it. Returns the `kid` of the
/// imported public key, so the caller can check how it is stored.
pub(super) async fn scenario_1<S, B>(app: &S, kms: &KMS, user: &str) -> KResult<String>
where
    S: Service<actix_http::Request, Response = ServiceResponse<B>, Error = actix_web::Error>,
    B: MessageBody,
{
    let recipient = Rsa::generate(2048)?;
    let estreem_kid = format!("estreem-{}", Uuid::new_v4());
    let imported: Value = post_json_with_uri(
        app,
        json!({
            "kty": "RSA",
            "kid": estreem_kid,
            "n": B64.encode(recipient.n().to_vec()),
            "e": B64.encode(recipient.e().to_vec()),
            "key_ops": ["encrypt", "wrapKey"],
        }),
        "/v1/crypto/keys",
    )
    .await?;
    assert_eq!(imported["kid"], estreem_kid.as_str());
    let created: Value = post_json_with_uri(
        app,
        json!({"kty": "oct", "alg": "A256GCM"}),
        "/v1/crypto/keys",
    )
    .await?;
    let cek_kid = created["kid"]
        .as_str()
        .ok_or_else(|| KmsError::Default(format!("missing kid in {created}")))?
        .to_owned();
    let jwe: Value = post_json_with_uri(
        app,
        json!({
            "kid": estreem_kid,
            "alg": "RSA-OAEP-256",
            "enc": "A256GCM",
            "data": B64.encode(PLAINTEXT),
            "cek_kid": cek_kid,
        }),
        "/v1/crypto/encrypt",
    )
    .await?;

    let recipient_key = PKey::from_rsa(recipient)?;
    let mut decrypter = Decrypter::new(&recipient_key)?;
    decrypter.set_rsa_padding(Padding::PKCS1_OAEP)?;
    decrypter.set_rsa_oaep_md(MessageDigest::sha256())?;
    decrypter.set_rsa_mgf1_md(MessageDigest::sha256())?;
    let encrypted_key = field(&jwe, "encrypted_key")?;
    let mut cek = vec![0_u8; decrypter.decrypt_len(&encrypted_key)?];
    let len = decrypter.decrypt(&encrypted_key, &mut cek)?;
    cek.truncate(len);
    let export = Export {
        unique_identifier: Some(UniqueIdentifier::TextString(cek_kid)),
        key_wrap_type: Some(KeyWrapType::NotWrapped),
        ..Export::default()
    };
    let ksym = kms
        .export(export, &UserId::from(user))
        .await?
        .object
        .key_block()?
        .key_bytes()?
        .to_vec();
    assert_eq!(cek, ksym, "the recipient must recover exactly Ksym");

    let protected = jwe["protected"]
        .as_str()
        .ok_or_else(|| KmsError::Default(format!("missing protected in {jwe}")))?;
    let plaintext = decrypt_aead(
        Cipher::aes_256_gcm(),
        &cek,
        Some(&field(&jwe, "iv")?),
        protected.as_bytes(),
        &field(&jwe, "ciphertext")?,
        &field(&jwe, "tag")?,
    )?;
    assert_eq!(plaintext, PLAINTEXT);
    Ok(estreem_kid)
}

/// Scenario 2: `kpub_id` is published by the JWKS endpoint with the modulus and exponent of
/// `public_key`; a client-built JWE for it decrypts through `POST /v1/crypto/decrypt`, and a
/// flipped tag byte is refused with `422`.
pub(super) async fn scenario_2<S, B>(
    app: &S,
    kms: &KMS,
    kpub_id: &str,
    public_key: &PKey<Public>,
) -> KResult<()>
where
    S: Service<actix_http::Request, Response = ServiceResponse<B>, Error = actix_web::Error>,
    B: MessageBody,
{
    let jwks: Value = get_json_with_uri(app, "/.well-known/jwks.json").await?;
    let jwk = jwks["keys"]
        .as_array()
        .and_then(|keys| keys.iter().find(|k| k["kid"] == kpub_id))
        .ok_or_else(|| KmsError::Default(format!("{kpub_id} not in JWKS: {jwks}")))?;
    let rsa_public = public_key.rsa()?;
    assert_eq!(field(jwk, "n")?, rsa_public.n().to_vec());
    assert_eq!(field(jwk, "e")?, rsa_public.e().to_vec());

    // the client side: a JWE (RSA-OAEP-256 + A256GCM) built with OpenSSL only
    let mut cek = vec![0_u8; 32];
    kms.rng
        .fill_bytes(&mut cek)
        .map_err(|e| KmsError::Default(e.to_string()))?;
    let mut iv = vec![0_u8; 12];
    kms.rng
        .fill_bytes(&mut iv)
        .map_err(|e| KmsError::Default(e.to_string()))?;
    let protected = B64.encode(format!(
        r#"{{"alg":"RSA-OAEP-256","enc":"A256GCM","kid":"{kpub_id}"}}"#
    ));
    let mut wrapper = Encrypter::new(public_key)?;
    wrapper.set_rsa_padding(Padding::PKCS1_OAEP)?;
    wrapper.set_rsa_oaep_md(MessageDigest::sha256())?;
    wrapper.set_rsa_mgf1_md(MessageDigest::sha256())?;
    let mut encrypted_key = vec![0_u8; wrapper.encrypt_len(&cek)?];
    let len = wrapper.encrypt(&cek, &mut encrypted_key)?;
    encrypted_key.truncate(len);
    let mut tag = vec![0_u8; 16];
    let ciphertext = encrypt_aead(
        Cipher::aes_256_gcm(),
        &cek,
        Some(&iv),
        protected.as_bytes(),
        PLAINTEXT,
        &mut tag,
    )?;
    let jwe = |tag: &[u8]| {
        json!({
            "protected": protected,
            "encrypted_key": B64.encode(&encrypted_key),
            "iv": B64.encode(&iv),
            "ciphertext": B64.encode(&ciphertext),
            "tag": B64.encode(tag),
        })
    };
    let resp: Value = post_json_with_uri(app, jwe(&tag), "/v1/crypto/decrypt").await?;
    assert_eq!(field(&resp, "data")?, PLAINTEXT);

    let mut bad_tag = tag.clone();
    if let Some(b) = bad_tag.first_mut() {
        *b ^= 0x01;
    }
    let (status, body) = post_json_raw(app, jwe(&bad_tag), "/v1/crypto/decrypt").await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    Ok(())
}
