use std::path::PathBuf;

use base64::Engine;
use cosmian_kmip::{
    kmip_0::kmip_types::BlockCipherMode,
    kmip_2_1::{
        kmip_objects::Object,
        kmip_types::{CryptographicAlgorithm, CryptographicParameters},
    },
};
use cosmian_kms_client::{
    ExportObjectParams, export_object,
    reexport::cosmian_kms_client_utils::import_utils::ImportKeyFormat,
};
use cosmian_logger::{info, log_init};
use openssl::x509::X509;
use test_kms_server::{
    TestsContext, mock_gmail,
    reexport::cosmian_kms_server::routes::google_cse::operations::PrivateKeySignRequest,
    start_default_test_kms_server,
};

use crate::{
    actions::{
        attributes::GetAttributesAction, google::key_pairs::create::CreateKeyPairsAction,
        rsa::keys::create_key_pair::CreateKeyPairAction, shared::ImportSecretDataOrKeyAction,
        symmetric::keys::create_key::CreateKeyAction,
    },
    error::result::KmsCliResult,
    tests::certificates::certify::import_root_and_intermediate,
};

#[tokio::test]
async fn create_google_key_pair() -> KmsCliResult<()> {
    log_init(None);
    let ctx = start_default_test_kms_server().await;

    // Create the Google CSE key
    let cse_key_id = CreateKeyAction::default()
        .run(ctx.get_owner_client())
        .await?;

    // import signers
    let (_root_id, _intermediate_id, issuer_private_key_id) =
        Box::pin(import_root_and_intermediate(ctx)).await.unwrap();

    // Create key pair without certificate extensions (must fail)
    let action = CreateKeyPairsAction {
        user_id: "john.doe@acme.com".to_owned(),
        cse_key_id: cse_key_id.to_string(),
        subject_name: "CN=John Doe,OU=Org Unit,O=Org Name,L=City,ST=State,C=US".to_owned(),
        dry_run: true,
        ..Default::default()
    };
    action.run(ctx.get_owner_client()).await.unwrap_err();

    // Create key pair with certificate extensions (must succeed)
    let action = CreateKeyPairsAction {
        issuer_private_key_id: Some(issuer_private_key_id.clone()),
        leaf_certificate_extensions: Some(PathBuf::from(
            "../../../test_data/certificates/openssl/ext_leaf.cnf",
        )),
        ..action
    };
    let certificate_1 = action.run(ctx.get_owner_client()).await.unwrap();

    // Create key pair with certificate id (must succeed)
    let action = CreateKeyPairsAction {
        issuer_private_key_id: None,
        leaf_certificate_extensions: None,
        leaf_certificate_id: Some(certificate_1.to_string()),
        ..action
    };
    let _certificate_2 = action.run(ctx.get_owner_client()).await.unwrap();

    // Create key pair using a certificate file (must succeed)
    let action = CreateKeyPairsAction {
        user_id: "john.barry@acme.com".to_owned(),
        leaf_certificate_id: None,
        issuer_private_key_id: None,
        leaf_certificate_extensions: None,
        leaf_certificate_pkcs12_file: Some(PathBuf::from(
            "../../../test_data/certificates/csr/leaf.p12",
        )),
        leaf_certificate_pkcs12_password: Some("secret".to_owned()),
        ..action
    };
    let _certificate_3 = action.run(ctx.get_owner_client()).await.unwrap();

    Ok(())
}

#[tokio::test]
async fn create_google_key_pair_and_sign_with_private_key() -> KmsCliResult<()> {
    log_init(None);
    let ctx = start_default_test_kms_server().await;

    // Create the Google CSE key if does not exist
    let resp = GetAttributesAction {
        id: Some("google_cse".to_owned()),
        ..Default::default()
    }
    .run(ctx.get_owner_client())
    .await;

    if resp.is_err() {
        let _cse_key_id = CreateKeyAction {
            key_id: Some("google_cse".to_owned()),
            ..Default::default()
        }
        .run(ctx.get_owner_client())
        .await?;
    }

    // import signers
    let (_root_id, _intermediate_id, issuer_private_key_id) =
        Box::pin(import_root_and_intermediate(ctx)).await.unwrap();

    // Create key pair without certificate extensions (must fail)
    let action = CreateKeyPairsAction {
        user_id: "marta.doe@acme.com".to_owned(),
        cse_key_id: "google_cse".to_owned(),
        issuer_private_key_id: Some(issuer_private_key_id.clone()),
        subject_name: "CN=Marta Doe,OU=Org Unit,O=Org Name,L=City,ST=State,C=US".to_owned(),
        leaf_certificate_extensions: Some(PathBuf::from(
            "../../../test_data/certificates/openssl/ext_leaf.cnf",
        )),
        number_of_days: 10,
        dry_run: true,
        ..Default::default()
    };
    let cert_id = action.run(ctx.get_owner_client()).await?;
    info!("Created certificate ID: {cert_id}");

    // ========================================================================
    // Verify that the certificate expiration date matches the requested number_of_days
    // ========================================================================
    let owner_client = ctx.get_owner_client();
    let (_, cert_object, _) = export_object(
        &owner_client,
        &cert_id.to_string(),
        ExportObjectParams {
            key_format_type: None,
            ..ExportObjectParams::default()
        },
    )
    .await?;

    // Extract the certificate value from the object and parse it with OpenSSL
    if let Object::Certificate(certificate) = cert_object {
        let cert_x509 = X509::from_der(&certificate.certificate_value)
            .expect("Failed to parse certificate from DER");

        // Get not_before and not_after dates from the X509 certificate
        let not_before = cert_x509.not_before();
        let not_after = cert_x509.not_after();

        // Calculate the actual validity period in days
        let diff = not_before
            .diff(not_after)
            .expect("Failed to calculate date difference");
        let actual_days = diff.days.abs();

        info!(
            "Certificate validity: {} days (requested: {} days)",
            actual_days, action.number_of_days
        );
        info!("Not Before: {}", not_before);
        info!("Not After: {}", not_after);

        // Verify that the actual certificate validity period exactly matches the requested number_of_days
        assert_eq!(
            actual_days,
            i32::try_from(action.number_of_days).unwrap(),
            "Certificate validity ({} days) does not match requested validity ({} days)",
            actual_days,
            action.number_of_days
        );
    } else {
        panic!("Expected Certificate object, got something else");
    }

    // ========================================================================
    // Double check on RSA private key: export and verify signature capability
    // ========================================================================
    // Resolve the private key id from the certificate via GetAttributes
    let owner_client = ctx.get_owner_client();
    let attrs = owner_client
        .get_attributes(cosmian_kmip::kmip_2_1::kmip_operations::GetAttributes {
            unique_identifier: Some(
                cosmian_kmip::kmip_2_1::kmip_types::UniqueIdentifier::TextString(
                    cert_id.to_string(),
                ),
            ),
            attribute_reference: None,
        })
        .await?
        .attributes;
    let private_key_id = attrs
        .get_link(cosmian_kmip::kmip_2_1::kmip_types::LinkType::PrivateKeyLink)
        .expect("Certificate should be linked to a private key")
        .to_string();
    info!("Resolved private key ID: {private_key_id}");

    let (_, wrapped_private_key, _attributes) = export_object(
        &ctx.get_owner_client(),
        &private_key_id,
        ExportObjectParams {
            wrapping_key_id: Some("google_cse"),
            wrapping_cryptographic_parameters: Some(CryptographicParameters {
                cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
                block_cipher_mode: Some(BlockCipherMode::GCM),
                ..CryptographicParameters::default()
            }),
            // When wrapping, the server requires the default key format (unspecified)
            key_format_type: None,
            ..ExportObjectParams::default()
        },
    )
    .await?;

    let pkcs1_b64 = base64::engine::general_purpose::STANDARD.encode(
        wrapped_private_key
            .key_block()
            .unwrap()
            .wrapped_key_bytes_with_iv()
            .unwrap(),
    );
    info!(
        "Exported private key in PKCS#8 DER (base64): {}",
        &pkcs1_b64
    );

    // Provide a valid SHA-256 digest (base64, padded). Here we use SHA-256("")
    // which equals 47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=
    let digest_b64 = "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=".to_owned();
    // In tests, token validation is disabled (see server test utils), so any non-empty strings will do
    let req = PrivateKeySignRequest {
        authentication: "test".to_owned(),
        authorization: "test".to_owned(),
        algorithm: "SHA256withRSA".to_owned(),
        digest: digest_b64,
        rsa_pss_salt_length: None,
        reason: "CLI test".to_owned(),
        wrapped_private_key: pkcs1_b64,
    };

    // Use raw post_no_ttlv to send JSON to /google_cse/privatekeysign and expect an error
    owner_client
        .post_no_ttlv::<_, serde_json::Value>("/google_cse/privatekeysign", Some(&req))
        .await?;

    Ok(())
}

/// A `create` action using a fresh CSE key and an issuer, ready to certify with `ext_leaf.cnf`.
async fn extension_action(
    ctx: &TestsContext,
    user_id: &str,
    dry_run: bool,
) -> CreateKeyPairsAction {
    let cse_key_id = CreateKeyAction::default()
        .run(ctx.get_owner_client())
        .await
        .unwrap();
    let (_root_id, _intermediate_id, issuer_private_key_id) =
        Box::pin(import_root_and_intermediate(ctx)).await.unwrap();
    CreateKeyPairsAction {
        user_id: user_id.to_owned(),
        cse_key_id: cse_key_id.to_string(),
        issuer_private_key_id: Some(issuer_private_key_id),
        subject_name: "CN=John Doe,OU=Org Unit,O=Org Name,L=City,ST=State,C=US".to_owned(),
        leaf_certificate_extensions: Some(PathBuf::from(
            "../../../test_data/certificates/openssl/ext_leaf.cnf",
        )),
        dry_run,
        ..Default::default()
    }
}

/// The owner client of `ctx`, with the Gmail API redirected to `mock`.
fn client_with_mock(
    ctx: &TestsContext,
    mock: &mock_gmail::MockGoogle,
) -> cosmian_kms_client::KmsClient {
    let mut client = ctx.get_owner_client();
    client.config.gmail_api_conf = Some(mock_gmail::gmail_api_conf(&mock.base, "/token"));
    client
}

#[tokio::test]
async fn create_pushes_to_gmail() {
    log_init(None);
    let ctx = start_default_test_kms_server().await;
    let mock = mock_gmail::start();
    let action = extension_action(ctx, "john.doe@acme.com", false).await;
    action.run(client_with_mock(ctx, &mock)).await.unwrap();

    let kacls_url = ctx
        .get_owner_client()
        .google_cse_status()
        .await
        .unwrap()
        .kacls_url;
    let requests = mock.requests.lock().unwrap().clone();
    assert_eq!(requests.len(), 2, "{requests:?}");
    assert_eq!(requests[0].path, "/token");
    let push = &requests[1];
    assert_eq!(push.method, "POST");
    assert_eq!(
        push.path.replace("%40", "@"),
        "/gmail/v1/users/john.doe@acme.com/settings/cse/keypairs/"
    );
    assert_eq!(push.authorization.as_deref(), Some("Bearer mock-token"));
    let body: serde_json::Value = serde_json::from_str(&push.body).unwrap();
    assert!(
        body["pkcs7"]
            .as_str()
            .unwrap()
            .starts_with("-----BEGIN PKCS7-----")
    );
    let metadata = &body["privateKeyMetadata"][0]["kaclsKeyMetadata"];
    assert_eq!(metadata["kaclsUri"].as_str().unwrap(), kacls_url);
    assert_ne!(metadata["kaclsData"].as_str().unwrap(), "");
}

#[tokio::test]
async fn create_gmail_error_propagates() {
    log_init(None);
    let ctx = start_default_test_kms_server().await;
    let mock = mock_gmail::start();
    let action = extension_action(ctx, "fail@example.com", false).await;
    let err = action.run(client_with_mock(ctx, &mock)).await.unwrap_err();
    assert!(err.to_string().contains("mock failure"), "{err}");
}

#[tokio::test]
async fn create_reuses_existing_rsa_key() {
    log_init(None);
    let ctx = start_default_test_kms_server().await;
    let (private_key_id, _public_key_id) = CreateKeyPairAction::default()
        .run(ctx.get_owner_client())
        .await
        .unwrap();
    let action = CreateKeyPairsAction {
        rsa_private_key_id: Some(private_key_id.to_string()),
        ..extension_action(ctx, "john.doe@acme.com", true).await
    };
    action.run(ctx.get_owner_client()).await.unwrap();
}

#[tokio::test]
async fn create_rejects_non_private_key_id() {
    log_init(None);
    let ctx = start_default_test_kms_server().await;
    let action = extension_action(ctx, "john.doe@acme.com", true).await;
    let action = CreateKeyPairsAction {
        rsa_private_key_id: Some(action.cse_key_id.clone()),
        ..action
    };
    let err = action.run(ctx.get_owner_client()).await.unwrap_err();
    assert!(
        err.to_string().contains("must be of PrivateKey type"),
        "{err}"
    );
}

#[tokio::test]
async fn create_rejects_private_key_without_public_link() {
    log_init(None);
    let ctx = start_default_test_kms_server().await;
    let bare_private_key_id = ImportSecretDataOrKeyAction {
        key_file: PathBuf::from("../../../test_data/certificates/gmail_cse/test_private_key"),
        key_format: ImportKeyFormat::Pem,
        ..Default::default()
    }
    .run(ctx.get_owner_client())
    .await
    .unwrap();
    let action = CreateKeyPairsAction {
        rsa_private_key_id: Some(bare_private_key_id.to_string()),
        ..extension_action(ctx, "john.doe@acme.com", true).await
    };
    let err = action.run(ctx.get_owner_client()).await.unwrap_err();
    assert!(
        err.to_string().contains("no linked public key found"),
        "{err}"
    );
}

/// The wrapped private key `create` sends to Gmail is IV(12) ‖ ciphertext ‖ tag(16), the layout
/// Google CSE reads: it decrypts under the CSE key.
#[tokio::test]
async fn create_wraps_the_private_key_with_its_gcm_iv() {
    log_init(None);
    let ctx = start_default_test_kms_server().await;
    let action = extension_action(ctx, "john.doe@acme.com", true).await;
    let client = ctx.get_owner_client();
    let (_, _, wrapped) = action
        .resolve_key_pair(&client, "john.doe@acme.com")
        .await
        .unwrap();

    let (_, cse_key, _) = export_object(&client, &action.cse_key_id, ExportObjectParams::default())
        .await
        .unwrap();
    let key = cse_key.key_block().unwrap().key_bytes().unwrap();
    assert!(wrapped.len() > 12 + 16, "{}", wrapped.len());
    let (iv, rest) = wrapped.split_at(12);
    let (ciphertext, tag) = rest.split_at(rest.len() - 16);
    let private_key = openssl::symm::decrypt_aead(
        openssl::symm::Cipher::aes_256_gcm(),
        &key,
        Some(iv),
        &[],
        ciphertext,
        tag,
    )
    .unwrap();
    // a DER-encoded private key (SEQUENCE)
    assert_eq!(private_key.first(), Some(&0x30));
}
