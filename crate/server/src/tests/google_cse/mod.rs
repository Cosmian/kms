// Base imports used by all tests
// Imports for Google CSE tests
use std::{
    collections::HashMap,
    fs::File,
    io::Read,
    path::{Path, PathBuf},
    sync::{Arc, RwLock},
};

use actix_http::{Request, body::MessageBody};
use actix_web::dev::{Service, ServiceResponse};
use base64::{Engine, engine::general_purpose};
use cosmian_kms_access::access::{Access, SuccessResponse};
use cosmian_kms_client_utils::reexport::cosmian_kmip::time_normalize;
use cosmian_kms_server_database::reexport::{
    cosmian_kmip::{
        kmip_0::kmip_types::KeyWrapType,
        kmip_2_1::{
            KmipOperation,
            kmip_data_structures::{KeyMaterial, KeyValue},
            kmip_objects::{Object, ObjectType},
            kmip_operations::{Get, GetResponse, Import, ImportResponse},
            kmip_types::{KeyFormatType, UniqueIdentifier},
        },
        ttlv::{TTLV, from_ttlv},
    },
    cosmian_kms_crypto::crypto::{is_fips_build, symmetric::rfc5649::rfc5649_wrap},
};
use cosmian_logger::{debug, log_init};
use hex::{FromHex, ToHex};
use jsonwebtoken::jwk::JwkSet;
use openssl::{
    hash::MessageDigest,
    md::Md,
    pkey::{PKey, Private, Public},
    pkey_ctx::PkeyCtx,
    rsa::{Padding, Rsa},
    sign::{Signer, Verifier},
    x509::X509,
};

#[cfg(feature = "non-fips")]
use crate::routes::google_cse::operations::StatusResponse;
use crate::{
    error::KmsError,
    middlewares::{JwksManager, JwtConfig},
    result::{KResult, KResultHelper},
    routes::google_cse::{
        GoogleCseConfig, PrivilegedCaller,
        operations::{
            GOOGLE_CSE_ID, PrivateKeyDecryptRequest, PrivateKeyDecryptResponse,
            PrivateKeySignRequest, PrivateKeySignResponse, PrivilegedPrivateKeyDecryptRequest,
            PrivilegedPrivateKeyDecryptResponse, PrivilegedUnwrapRequest, PrivilegedUnwrapResponse,
            PrivilegedWrapRequest, PrivilegedWrapResponse, UnwrapRequest, UnwrapResponse,
            WrapRequest, WrapResponse, compute_resource_key_hash, create_jwt,
        },
        validate_cse_privileged_token,
    },
    tests::test_utils::{self, https_clap_config_opts, post_2_1, test_app_with_google_cse},
};

mod crypto_paths;
#[cfg(feature = "non-fips")]
mod pkcs12_certify;
mod server_setup;
mod token_validation;
pub(crate) mod utils;

/// Placeholder token, never checked: `test_app` disables Google CSE token validation, and test
/// builds do not verify authentication-token signatures. It is a structurally valid JWT
/// (`{"aud":"unchecked","email":"user@example.com","iss":"unchecked"}`) because
/// `privilegedwrap` and `privilegedprivatekeydecrypt` always decode the authentication token
/// and read its `aud` and `email` claims.
pub(crate) const DUMMY_TOKEN: &str = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.\
     eyJhdWQiOiJ1bmNoZWNrZWQiLCJlbWFpbCI6InVzZXJAZXhhbXBsZS5jb20iLCJpc3MiOiJ1bmNoZWNrZWQifQ.\
     dW5jaGVja2Vk";

/// The privileged user of [`DUMMY_TOKEN`].
const DUMMY_TOKEN_USER: &str = "user@example.com";

/// A test application whose `google_cse_privileged_users` lists the user of [`DUMMY_TOKEN`].
pub(crate) async fn privileged_test_app()
-> impl Service<Request, Response = ServiceResponse<impl MessageBody>, Error = actix_web::Error> {
    let mut clap_config = https_clap_config_opts(Some("http://127.0.0.1/".to_owned()));
    clap_config.google_cse_config.privileged_users = Some(vec![DUMMY_TOKEN_USER.to_owned()]);
    let google_cse_config = utils::google_cse_auth(None)
        .await
        .expect("cannot setup Google CSE auth");
    Box::pin(test_app_with_google_cse(
        clap_config,
        Some(google_cse_config),
    ))
    .await
}

/// Read all bytes from a file
pub(crate) fn read_bytes_from_file(file: &impl AsRef<Path>) -> KResult<Vec<u8>> {
    let mut buffer = Vec::new();
    File::open(file)
        .with_context(|| format!("could not open the file {}", file.as_ref().display()))?
        .read_to_end(&mut buffer)
        .with_context(|| format!("could not read the file {}", file.as_ref().display()))?;

    Ok(buffer)
}

/// Read an object from KMIP JSON TTLV bytes slice
pub(crate) fn read_object_from_json_ttlv_bytes(bytes: &[u8]) -> KResult<Object> {
    // Read the object from the file
    let ttlv = serde_json::from_slice::<TTLV>(bytes)
        .with_context(|| "failed parsing the object from the json file".to_owned())?;
    // Deserialize the object
    let object: Object = from_ttlv(&ttlv)?;
    Ok(object)
}

/// The `google_cse` key of the default test apps (and of KMS-A in the two-KACLS tests).
pub(crate) const GOOGLE_CSE_KEY_FILE: &str =
    "../../documentation/docs/google_cse/17fd53a2-a753-4ec4-800b-ccc68bc70480.demo.key.json";

/// The `google_cse` key of KMS-B, the original KACLS of the two-KACLS tests.
pub(crate) const ORIGINAL_KMS_CSE_KEY_FILE: &str =
    "../../documentation/docs/google_cse/original_kms_cse_key.demo.key.json";

/// A 34-byte Google DEK: protobuf field `0x1a 0x20` then 32 key bytes.
pub(crate) const GOOGLE_DEK: &str = "GiBtiozOv+COIrEPxPUYH9gFKw1tY9kBzHaW/gSi7u9ZLA==";

/// Wrap `dek` as KMS <= 4.18 did: RFC 5649 under the symmetric key of `key_file`, base64.
pub(crate) fn legacy_wrapped_key(dek: &[u8], key_file: &str) -> KResult<String> {
    let object = read_object_from_json_ttlv_bytes(&read_bytes_from_file(&key_file)?)?;
    let kek = object.key_block()?.key_bytes()?;
    Ok(general_purpose::STANDARD.encode(rfc5649_wrap(dek, &kek)?))
}

pub(crate) async fn import_google_cse_symmetric_key_with_access<B, S>(app: &S) -> KResult<()>
where
    S: Service<Request, Response = ServiceResponse<B>, Error = actix_web::Error>,
    B: MessageBody,
{
    import_google_cse_key_file_with_access(app, GOOGLE_CSE_KEY_FILE).await
}

/// Import the KMIP JSON TTLV symmetric key stored in `key_file` as the `google_cse` key and
/// grant everyone the operations the CSE endpoints need.
pub(crate) async fn import_google_cse_key_file_with_access<B, S>(
    app: &S,
    key_file: &str,
) -> KResult<()>
where
    S: Service<Request, Response = ServiceResponse<B>, Error = actix_web::Error>,
    B: MessageBody,
{
    let symmetric_key = read_bytes_from_file(&PathBuf::from(key_file))?;

    let object = read_object_from_json_ttlv_bytes(&symmetric_key)?;

    // Set activation_date to current time to ensure key is immediately active
    let mut attributes = object.attributes().cloned().unwrap_or_default();
    attributes.activation_date = Some(time_normalize()?);

    let import_request = Import {
        unique_identifier: UniqueIdentifier::TextString(GOOGLE_CSE_ID.to_owned()),
        object_type: object.object_type(),
        replace_existing: Some(true),
        key_wrap_type: None,
        attributes,
        object,
    };

    debug!("import request: {import_request}");
    let response: ImportResponse = test_utils::post_2_1(app, import_request).await?;
    debug!("import response: {}", response);

    let access = Access {
        unique_identifier: Some(UniqueIdentifier::TextString(GOOGLE_CSE_ID.to_owned())),
        user_id: "*".to_owned(),
        operation_types: vec![
            KmipOperation::Create,
            KmipOperation::Destroy,
            KmipOperation::Get,
            KmipOperation::Encrypt,
            KmipOperation::Decrypt,
        ],
    };

    let access_response: SuccessResponse =
        test_utils::post_json_with_uri(app, access, "/access/grant").await?;
    debug!("grant response post: {:?}", access_response);

    Ok(())
}

#[test]
fn test_ossl_sign_verify() -> KResult<()> {
    log_init(option_env!("RUST_LOG"));

    //-------------------------------------------------------------------------
    // Signature
    //-------------------------------------------------------------------------
    let digest =
        general_purpose::STANDARD.decode("9lb4w0UM8hTxaEWSRKbu1sMVxE4KD2Y4m7n7DvFlHW4=")?;
    // The RSA blue private key
    let blue_private_key = read_bytes_from_file(&PathBuf::from(
        "../../test_data/certificates/gmail_cse/blue.key",
    ))?;

    let rsa_private_key = Rsa::<Private>::private_key_from_pem(&blue_private_key)?;
    let private_key = PKey::from_rsa(rsa_private_key)?;
    let mut signer = Signer::new(MessageDigest::sha256(), &private_key)?;

    debug!("padding method: {:?}", signer.rsa_padding());

    signer.update(&digest)?;
    let signature = signer.sign_to_vec()?;

    debug!(
        "signature: {}",
        general_purpose::STANDARD.encode(signature.clone())
    );

    //-------------------------------------------------------------------------
    // Verify
    //-------------------------------------------------------------------------
    // The RSA blue public key
    let blue_public_key = read_bytes_from_file(&PathBuf::from(
        "../../test_data/certificates/gmail_cse/blue.pem",
    ))?;
    let rsa_public_key = X509::from_pem(&blue_public_key)?;
    let public_key = rsa_public_key.public_key()?;
    // Verify the signature
    let mut verifier = Verifier::new(MessageDigest::sha256(), &public_key)?;
    verifier.update(&digest)?;

    assert!(verifier.verify(&signature)?);

    Ok(())
}

/// Test resource key hash computing, from Google official documentation examples
/// Run OpenSSL in command line to verify the results:
/// echo -n "<ResourceKeyDigest://googleapis.com/testcase/hJB0PzRI7nl79LC18qaV8WMDCBALBSs9BREcq79MfVw>:" | openssl sha256 -mac HMAC -macopt hexkey:6a68079290123ed8f23c845cc8bda91cd961c0246b79446662919e336920cbef -binary | xxd -p -c 256
/// echo -n "<ResourceKeyDigest://googleapis.com/testcase/od8yfZiS5ZF2RN27X4ClalsV6LobL2FwKRk4qOJxWdE:perimeter1>" | openssl sha256 -mac HMAC -macopt hexkey:05b62b91cb66f19e27789fb69eb680fac113a70a120178d6cfa6b1b4cb11bb95 -binary | xxd -p -c 256
#[tokio::test]
async fn test_google_cse_resource_key_hash() -> KResult<()> {
    let dek = "6a68079290123ed8f23c845cc8bda91cd961c0246b79446662919e336920cbef";
    let dek_data = Vec::from_hex(dek).unwrap();

    let resource_name: String =
        "//googleapis.com/testcase/hJB0PzRI7nl79LC18qaV8WMDCBALBSs9BREcq79MfVw".to_owned();

    let base64_digest = compute_resource_key_hash(&resource_name, "", &dek_data.into()).unwrap();
    let bytes = general_purpose::STANDARD.decode(base64_digest).unwrap();
    let hex_digest = bytes.encode_hex::<String>();

    let expected_digest = "4d9aafeb06cd0e812d0f3c10f18573a5aee4c86300a104fad9b258f0b71bd813";

    assert_eq!(hex_digest, expected_digest);

    let dek_bis = "05b62b91cb66f19e27789fb69eb680fac113a70a120178d6cfa6b1b4cb11bb95";

    let dek_data_bis = Vec::from_hex(dek_bis).unwrap();

    let resource_name_bis: String =
        "//googleapis.com/testcase/od8yfZiS5ZF2RN27X4ClalsV6LobL2FwKRk4qOJxWdE".to_owned();

    let perimeter = "perimeter1";

    let base64_digest_bis =
        compute_resource_key_hash(&resource_name_bis, perimeter, &dek_data_bis.into()).unwrap();
    let bytes_bis = general_purpose::STANDARD.decode(base64_digest_bis).unwrap();
    let hex_digest_bis = bytes_bis.encode_hex::<String>();

    let expected_digest_bis = "1b6231a171bc10ef99dd3b08f0742620811a59191570284d32b674c531cc2da5";

    assert_eq!(hex_digest_bis, expected_digest_bis);

    Ok(())
}

#[cfg(feature = "non-fips")]
#[tokio::test]
async fn test_google_cse_status() -> KResult<()> {
    log_init(option_env!("RUST_LOG"));

    let app = test_utils::test_app(Some("http://127.0.0.1/".to_owned())).await;

    let response: StatusResponse =
        test_utils::get_json_with_uri(&app, "/google_cse/status").await?;
    debug!("status_request sent");

    assert_eq!(response.server_type, "KACLS");
    assert_eq!(response.vendor_id, "Cosmian");

    Ok(())
}

#[tokio::test]
async fn test_google_cse_private_key_sign() -> KResult<()> {
    log_init(None);

    let app = test_utils::test_app(Some("http://127.0.0.1/".to_owned())).await;

    // Import google CSE key
    import_google_cse_symmetric_key_with_access(&app).await?;

    let wrapped_private_key =
        include_str!("../../../../../documentation/docs/google_cse/test_wrapped_private_key");
    let digest = "gXIjp2D7tR4WvHJBXaINWLekf5k5AeKRw4zkySYDDYs=";

    let token: String = DUMMY_TOKEN.to_owned();

    let pksr = PrivateKeySignRequest {
        authentication: token.clone(),
        authorization: token.clone(),
        algorithm: "SHA256withRSA".to_owned(),
        digest: digest.to_owned(),
        rsa_pss_salt_length: None,
        reason: "Gmail".to_owned(),
        wrapped_private_key: wrapped_private_key.to_owned(),
    };

    debug!("private key sign request post");
    let pksr_response: PrivateKeySignResponse =
        test_utils::post_json_with_uri(&app, pksr, "/google_cse/privatekeysign").await?;
    debug!("private key sign response post: {pksr_response:?}");

    let user_public_key_pem_pkcs1 = read_bytes_from_file(&PathBuf::from(
        "../../test_data/certificates/gmail_cse/test_public_key",
    ))?;

    // Load the public key from bytes
    let rsa_public_key = Rsa::public_key_from_pem_pkcs1(&user_public_key_pem_pkcs1)?;

    // Convert the RSA public key into a PKey<Public>
    let public_key = PKey::from_rsa(rsa_public_key)?;

    // The server signs the digest with `SHA256withRSA`: PKCS#1 v1.5 with a SHA-256 `DigestInfo`
    let mut ctx = PkeyCtx::new(&public_key)?;
    ctx.verify_init()?;
    ctx.set_rsa_padding(Padding::PKCS1)?;
    ctx.set_signature_md(openssl::md::Md::sha256())?;
    assert!(
        ctx.verify(
            &general_purpose::STANDARD.decode(digest)?,
            &general_purpose::STANDARD.decode(pksr_response.signature)?,
        )?,
        "the private key signature does not verify"
    );

    Ok(())
}

/// Algorithm of the test DEK encryption: the FIPS provider refuses PKCS#1 v1.5 encryption, so a
/// FIPS build uses OAEP-SHA-256.
fn dek_algorithm() -> &'static str {
    if is_fips_build() {
        "RSA/ECB/OAEPwithSHA-256andMGF1Padding"
    } else {
        "RSA/ECB/PKCS1Padding"
    }
}

// RSA encryption of the DEK with the scheme of `dek_algorithm`
fn rsa_encrypt(rsa_public_key: Rsa<Public>, dek: &[u8]) -> KResult<String> {
    // Convert the RSA public key into a PKey<Public>
    let public_key = PKey::from_rsa(rsa_public_key)?;

    let mut ctx = PkeyCtx::new(&public_key)?;
    ctx.encrypt_init()?;
    if is_fips_build() {
        ctx.set_rsa_padding(Padding::PKCS1_OAEP)?;
        ctx.set_rsa_oaep_md(Md::sha256())?;
        ctx.set_rsa_mgf1_md(Md::sha256())?;
    } else {
        ctx.set_rsa_padding(Padding::PKCS1)?;
    }

    let encrypt_size = ctx.encrypt(dek, None)?;

    let mut encrypted_data_encryption_key = vec![0_u8; encrypt_size];
    ctx.encrypt(dek, Some(&mut *encrypted_data_encryption_key))?;

    debug!("rsa pkcs1: dek={dek:?}\nencrypted_dek={encrypted_data_encryption_key:?}");
    Ok(general_purpose::STANDARD.encode(encrypted_data_encryption_key))
}

async fn test_cse_private_key_decrypt(
    encrypted_data_encryption_key: &str,
    wrapped_private_key: &str,
) -> KResult<String> {
    let app = test_utils::test_app(Some("http://127.0.0.1/".to_owned())).await;
    // Import google CSE key
    import_google_cse_symmetric_key_with_access(&app).await?;

    let token: String = DUMMY_TOKEN.to_owned();

    let request = PrivateKeyDecryptRequest {
        authentication: token.clone(),
        authorization: token.clone(),
        algorithm: dek_algorithm().to_owned(),
        encrypted_data_encryption_key: encrypted_data_encryption_key.to_owned(),
        rsa_oaep_label: None,
        reason: "Gmail".to_owned(),
        wrapped_private_key: wrapped_private_key.to_owned(),
    };

    debug!("===> private key decrypt request post");
    let response: PrivateKeyDecryptResponse =
        test_utils::post_json_with_uri(&app, request, "/google_cse/privatekeydecrypt").await?;
    debug!("===> private key decrypt response post: {response:?}");

    Ok(response.data_encryption_key)
}

#[tokio::test]
async fn test_google_cse_encrypt_and_private_key_decrypt() -> KResult<()> {
    log_init(None);

    let app = test_utils::test_app(Some("http://127.0.0.1/".to_owned())).await;
    // Import google CSE key
    import_google_cse_symmetric_key_with_access(&app).await?;

    let dek = vec![1_u8; 32];

    let pub_key_pem = read_bytes_from_file(&PathBuf::from(
        "../../test_data/certificates/gmail_cse/test_public_key",
    ))?;
    let rsa_public_key = Rsa::public_key_from_pem_pkcs1(&pub_key_pem)?;
    let encrypted_data_encryption_key = rsa_encrypt(rsa_public_key, &dek)?;

    let wrapped_private_key =
        include_str!("../../../../../documentation/docs/google_cse/test_wrapped_private_key");

    let data_encryption_key =
        test_cse_private_key_decrypt(&encrypted_data_encryption_key, wrapped_private_key).await?;

    assert_eq!(general_purpose::STANDARD.encode(dek), data_encryption_key);

    Ok(())
}

#[tokio::test]
async fn test_google_cse_wrap_unwrap_key() -> KResult<()> {
    log_init(None);

    let app = test_utils::test_app(Some("http://127.0.0.1/".to_owned())).await;

    // Import google CSE key
    import_google_cse_symmetric_key_with_access(&app).await?;

    let dek = "wHrlNOTI9mU6PBdqiq7EQA==";

    let token: String = DUMMY_TOKEN.to_owned();

    let wrap_request = WrapRequest {
        authentication: token.clone(),
        authorization: token.clone(),
        key: dek.to_owned(),
        reason: String::new(),
    };

    debug!("wrapping key request post");
    let wrap_response: WrapResponse =
        test_utils::post_json_with_uri(&app, wrap_request, "/google_cse/wrap").await?;
    debug!("wrapping key response post: {wrap_response:?}");

    let wrapped_key = wrap_response.wrapped_key;

    let unwrap_request: UnwrapRequest = UnwrapRequest {
        authentication: token.clone(),
        authorization: token.clone(),
        wrapped_key,
        reason: String::new(),
    };

    debug!("unwrapping key request post");
    let unwrap_response: UnwrapResponse =
        test_utils::post_json_with_uri(&app, unwrap_request, "/google_cse/unwrap").await?;
    debug!("unwrapping key response post: {unwrap_response:?}");

    assert_eq!(dek, unwrap_response.key);

    Ok(())
}

#[tokio::test]
async fn test_google_cse_privileged_wrap_unwrap_key() -> KResult<()> {
    log_init(None);

    let app = privileged_test_app().await;

    // Import google CSE key
    import_google_cse_symmetric_key_with_access(&app).await?;

    let dek = "wHrlNOTI9mU6PBdqiq7EQA==";

    let token: String = DUMMY_TOKEN.to_owned();

    let wrap_request = PrivilegedWrapRequest {
        authentication: token.clone(),
        key: dek.to_owned(),
        perimeter_id: String::new(),
        resource_name: "resource_name_test".to_owned(),
        reason: String::new(),
    };

    debug!("privileged wrapping key request post");
    let wrap_response: PrivilegedWrapResponse =
        test_utils::post_json_with_uri(&app, wrap_request, "/google_cse/privilegedwrap").await?;
    debug!("privileged wrapping key response post: {wrap_response:?}");

    let wrapped_key = wrap_response.wrapped_key;

    let unwrap_request = PrivilegedUnwrapRequest {
        authentication: token.clone(),
        resource_name: "resource_name_test".to_owned(),
        wrapped_key,
        reason: String::new(),
    };

    debug!("privileged unwrapping key request post");
    let unwrap_response: PrivilegedUnwrapResponse =
        test_utils::post_json_with_uri(&app, unwrap_request, "/google_cse/privilegedunwrap")
            .await?;

    assert_eq!(dek, unwrap_response.key);

    Ok(())
}

#[tokio::test]
async fn test_google_cse_privileged_private_key_decrypt() -> KResult<()> {
    log_init(None);

    let app = privileged_test_app().await;

    let path = std::env::current_dir()?;
    println!("The current directory is {}", path.display());

    let user_public_key_pem_pkcs1 = read_bytes_from_file(&PathBuf::from(
        "../../test_data/certificates/gmail_cse/test_public_key",
    ))
    .unwrap();

    // Load the public key from bytes
    let rsa_public_key = Rsa::public_key_from_pem_pkcs1(&user_public_key_pem_pkcs1)?;

    // Convert the RSA public key into a PKey<Public>
    let public_key = PKey::from_rsa(rsa_public_key)?;
    let user_spki_hash =
        openssl::hash::hash(MessageDigest::sha256(), &public_key.public_key_to_der()?)?;

    let dek = vec![1_u8; 32];
    let encrypted_data_encryption_key = rsa_encrypt(
        Rsa::public_key_from_pem_pkcs1(&user_public_key_pem_pkcs1)?,
        &dek,
    )?;

    // Import google CSE key
    import_google_cse_symmetric_key_with_access(&app).await?;

    let wrapped_private_key =
        include_str!("../../../../../documentation/docs/google_cse/test_wrapped_private_key");

    let token: String = DUMMY_TOKEN.to_owned();

    let private_key_decrypt_request = PrivilegedPrivateKeyDecryptRequest {
        authentication: token.clone(),
        algorithm: dek_algorithm().to_owned(),
        encrypted_data_encryption_key,
        rsa_oaep_label: None,
        reason: "Gmail".to_owned(),
        wrapped_private_key: wrapped_private_key.to_owned(),
        spki_hash: general_purpose::STANDARD.encode(user_spki_hash),
        spki_hash_algorithm: "SHA-256".to_owned(),
    };

    debug!("privileged private key decrypt request post");
    let private_key_decrypt_response: PrivilegedPrivateKeyDecryptResponse =
        test_utils::post_json_with_uri(
            &app,
            private_key_decrypt_request,
            "/google_cse/privilegedprivatekeydecrypt",
        )
        .await?;
    debug!("privileged private key decrypt response post: {private_key_decrypt_response:?}");

    assert_eq!(
        general_purpose::STANDARD.encode(dek),
        private_key_decrypt_response.data_encryption_key
    );

    Ok(())
}

#[tokio::test]
async fn test_google_cse_custom_jwt() -> KResult<()> {
    log_init(None);

    let app = test_utils::test_app(Some("https://127.0.0.1:9998".to_owned())).await;

    let resource_name = "resource_name_test".to_owned();
    let kacls_url = "https://127.0.0.1:9998/google_cse";

    // --- Retrieve RSA Private Key from KMS ---
    let get_request = Get {
        unique_identifier: Some(UniqueIdentifier::TextString(format!("{GOOGLE_CSE_ID}_rsa"))),
        key_format_type: Some(KeyFormatType::PKCS1),
        key_wrap_type: Some(KeyWrapType::NotWrapped),
        key_compression_type: None,
        key_wrapping_specification: None,
    };

    let response: GetResponse = post_2_1(&app, get_request).await?;

    let private_key_bytes = match response.object_type {
        ObjectType::PrivateKey => match &response.object.key_block()?.key_value {
            Some(KeyValue::Structure {
                key_material: KeyMaterial::ByteString(bytes),
                ..
            }) => bytes,
            _ => {
                return Err(KmsError::InvalidRequest(
                    "Expected ByteString key material for RSA private key.".to_owned(),
                ));
            }
        },
        _ => {
            return Err(KmsError::InvalidRequest(
                "Provided ID is not an RSA private key.".to_owned(),
            ));
        }
    };

    // Generate custom JWT
    let jwt_token = create_jwt(private_key_bytes, kacls_url, kacls_url, &resource_name)
        .expect("Failed to create JWT");
    assert!(!jwt_token.is_empty(), "JWT should not be empty");

    // Retrieve JWKS inner exposed
    let jwks: JwkSet = test_utils::get_json_with_uri(&app, "/google_cse/certs")
        .await
        .expect("Failed to fetch JWKS from server");

    // Prepare JWKS Manager
    let mut jwks_map = HashMap::new();
    jwks_map.insert(kacls_url.to_owned(), jwks);

    let jwks_manager = JwksManager {
        uris: vec![kacls_url.to_owned()],
        jwks: RwLock::new(jwks_map),
        last_update: RwLock::new(None),
        last_force_refresh: RwLock::new(None),
        proxy_params: None,
        accept_invalid_certs: false,
    };

    let cse_config = GoogleCseConfig {
        authentication: Arc::new(vec![]),
        migration_authentication: Arc::new(vec![JwtConfig {
            jwt_issuer_uri: kacls_url.to_owned(),
            issuer_namespace: None,
            jwt_audience: Some(vec!["kacls-migration".to_owned()]),
            jwks: Arc::new(jwks_manager),
            accept_spiffe_subject: false,
            trust_authorization_claims: false,
            accept_any_subject: false,
        }]),
        authorization: HashMap::new(),
    };

    // Validate custom JWT: a KACLS migration token for this KACLS and resource
    let result = validate_cse_privileged_token(
        &jwt_token,
        &Some(cse_config),
        kacls_url,
        &[],
        Some(&resource_name),
    )
    .await;

    assert_eq!(
        result.unwrap(),
        PrivilegedCaller::Migration,
        "Expected a KACLS migration caller"
    );

    Ok(())
}

#[tokio::test]
async fn test_google_cse_custom_jwt_multi_audience_match() -> KResult<()> {
    log_init(None);

    let app = test_utils::test_app(Some("https://127.0.0.1:9998".to_owned())).await;

    // a Drive resource: the authentication audience is only checked for Drive resources
    let resource_name = "//googleapis.com/drive/files/resource_name_test".to_owned();
    let kacls_url = "https://127.0.0.1:9998/google_cse";

    // Retrieve RSA Private Key
    let get_request = Get {
        unique_identifier: Some(UniqueIdentifier::TextString(format!("{GOOGLE_CSE_ID}_rsa"))),
        key_format_type: Some(KeyFormatType::PKCS1),
        key_wrap_type: Some(KeyWrapType::NotWrapped),
        key_compression_type: None,
        key_wrapping_specification: None,
    };
    let response: GetResponse = post_2_1(&app, get_request).await?;
    let private_key_bytes = match response.object_type {
        ObjectType::PrivateKey => match &response.object.key_block()?.key_value {
            Some(KeyValue::Structure {
                key_material: KeyMaterial::ByteString(bytes),
                ..
            }) => bytes,
            _ => {
                return Err(KmsError::InvalidRequest(
                    "Expected ByteString key material for RSA private key.".to_owned(),
                ));
            }
        },
        _ => {
            return Err(KmsError::InvalidRequest(
                "Provided ID is not an RSA private key.".to_owned(),
            ));
        }
    };

    // Generate JWT with aud = "kacls-migration"
    let jwt_token = create_jwt(private_key_bytes, kacls_url, kacls_url, &resource_name)
        .expect("Failed to create JWT");

    // Retrieve JWKS inner exposed
    let jwks: JwkSet = test_utils::get_json_with_uri(&app, "/google_cse/certs").await?;

    // Prepare JWKS Manager
    let mut jwks_map = HashMap::new();
    jwks_map.insert(kacls_url.to_owned(), jwks);
    let jwks_manager = JwksManager {
        uris: vec![kacls_url.to_owned()],
        jwks: RwLock::new(jwks_map),
        last_update: RwLock::new(None),
        last_force_refresh: RwLock::new(None),
        proxy_params: None,
        accept_invalid_certs: false,
    };

    // Configure multiple allowed audiences, including the correct one
    let cse_config = GoogleCseConfig {
        authentication: Arc::new(vec![]),
        migration_authentication: Arc::new(vec![JwtConfig {
            jwt_issuer_uri: kacls_url.to_owned(),
            issuer_namespace: None,
            jwt_audience: Some(vec!["wrong-aud".to_owned(), "kacls-migration".to_owned()]),
            jwks: Arc::new(jwks_manager),
            accept_spiffe_subject: false,
            trust_authorization_claims: false,
            accept_any_subject: false,
        }]),
        authorization: HashMap::new(),
    };

    // Validate custom JWT: a KACLS migration token for this KACLS and resource
    let result = validate_cse_privileged_token(
        &jwt_token,
        &Some(cse_config),
        kacls_url,
        &[],
        Some(&resource_name),
    )
    .await;

    assert_eq!(
        result.unwrap(),
        PrivilegedCaller::Migration,
        "Expected a KACLS migration caller"
    );

    Ok(())
}

#[tokio::test]
#[cfg(not(feature = "insecure"))]
async fn test_google_cse_custom_jwt_multi_audience_nomatch() -> KResult<()> {
    log_init(None);

    let app = test_utils::test_app(Some("https://127.0.0.1:9998".to_owned())).await;
    // a Drive resource: the authentication audience is only checked for Drive resources
    let resource_name = "//googleapis.com/drive/files/resource_name_test".to_owned();
    let kacls_url = "https://127.0.0.1:9998/google_cse";

    // Retrieve RSA Private Key
    let get_request = Get {
        unique_identifier: Some(UniqueIdentifier::TextString(format!("{GOOGLE_CSE_ID}_rsa"))),
        key_format_type: Some(KeyFormatType::PKCS1),
        key_wrap_type: Some(KeyWrapType::NotWrapped),
        key_compression_type: None,
        key_wrapping_specification: None,
    };
    let response: GetResponse = post_2_1(&app, get_request).await?;
    let private_key_bytes = match response.object_type {
        ObjectType::PrivateKey => match &response.object.key_block()?.key_value {
            Some(KeyValue::Structure {
                key_material: KeyMaterial::ByteString(bytes),
                ..
            }) => bytes,
            _ => {
                return Err(KmsError::InvalidRequest(
                    "Expected ByteString key material for RSA private key.".to_owned(),
                ));
            }
        },
        _ => {
            return Err(KmsError::InvalidRequest(
                "Provided ID is not an RSA private key.".to_owned(),
            ));
        }
    };

    // Generate JWT with aud = "kacls-migration"
    let jwt_token = create_jwt(private_key_bytes, kacls_url, kacls_url, &resource_name)
        .expect("Failed to create JWT");

    // Retrieve JWKS inner exposed
    let jwks: JwkSet = test_utils::get_json_with_uri(&app, "/google_cse/certs").await?;

    // Prepare JWKS Manager
    let mut jwks_map = HashMap::new();
    jwks_map.insert(kacls_url.to_owned(), jwks);
    let jwks_manager = JwksManager {
        uris: vec![kacls_url.to_owned()],
        jwks: RwLock::new(jwks_map),
        last_update: RwLock::new(None),
        last_force_refresh: RwLock::new(None),
        proxy_params: None,
        accept_invalid_certs: false,
    };

    // A config whose audiences do not include the token's is refused by the production
    // (signed) validation: authentication-token validation skips it in test builds.
    let wrong_audience_config = JwtConfig {
        jwt_issuer_uri: kacls_url.to_owned(),
        issuer_namespace: None,
        jwt_audience: Some(vec!["wrong1".to_owned(), "wrong2".to_owned()]),
        jwks: Arc::new(jwks_manager),
        accept_spiffe_subject: false,
        trust_authorization_claims: false,
        accept_any_subject: false,
    };

    wrong_audience_config
        .validate_signed_token(&jwt_token, false)
        .unwrap_err();
    Ok(())
}

/// Issue #1363: a key disabled by the kill-switch is refused by the CSE `wrap` and `unwrap`
/// endpoints, and works again once enabled.
#[tokio::test]
async fn test_google_cse_refuses_disabled_key_until_enabled() -> KResult<()> {
    use crate::core::operations::disable_key::{KeyDisableRequest, KeyDisableResponse};

    log_init(None);
    let app = test_utils::test_app(Some("http://127.0.0.1/".to_owned())).await;
    import_google_cse_symmetric_key_with_access(&app).await?;

    let token = DUMMY_TOKEN.to_owned();
    let wrap_request = || WrapRequest {
        authentication: token.clone(),
        authorization: token.clone(),
        key: "wHrlNOTI9mU6PBdqiq7EQA==".to_owned(),
        reason: String::new(),
    };
    let toggle = || KeyDisableRequest {
        unique_identifier: Some(GOOGLE_CSE_ID.to_owned()),
        tags: None,
    };
    let wrapped: WrapResponse =
        test_utils::post_json_with_uri(&app, wrap_request(), "/google_cse/wrap").await?;

    let disabled: KeyDisableResponse =
        test_utils::post_json_with_uri(&app, toggle(), "/keys/disable").await?;
    assert_eq!(disabled.unique_identifiers, [GOOGLE_CSE_ID]);
    let refused: KResult<WrapResponse> =
        test_utils::post_json_with_uri(&app, wrap_request(), "/google_cse/wrap").await;
    assert!(refused.is_err(), "a disabled key must not wrap");
    let refused: KResult<UnwrapResponse> = test_utils::post_json_with_uri(
        &app,
        UnwrapRequest {
            authentication: token.clone(),
            authorization: token.clone(),
            wrapped_key: wrapped.wrapped_key.clone(),
            reason: String::new(),
        },
        "/google_cse/unwrap",
    )
    .await;
    assert!(refused.is_err(), "a disabled key must not unwrap");

    let enabled: KeyDisableResponse =
        test_utils::post_json_with_uri(&app, toggle(), "/keys/enable").await?;
    assert_eq!(enabled.unique_identifiers, [GOOGLE_CSE_ID]);
    let unwrapped: UnwrapResponse = test_utils::post_json_with_uri(
        &app,
        UnwrapRequest {
            authentication: token.clone(),
            authorization: token.clone(),
            wrapped_key: wrapped.wrapped_key,
            reason: String::new(),
        },
        "/google_cse/unwrap",
    )
    .await?;
    assert_eq!(unwrapped.key, "wHrlNOTI9mU6PBdqiq7EQA==");
    Ok(())
}
