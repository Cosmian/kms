use std::path::PathBuf;

use cosmian_kms_cli_actions::actions::google::key_pairs::create::CreateKeyPairsAction;
use cosmian_logger::log_init;
use test_kms_server::start_default_test_kms_server;

use crate::{
    config::CKMS_CONF_ENV,
    error::{CosmianError, result::CosmianResult},
    tests::{
        certificates::certify::import_root_and_intermediate,
        rsa::create_key_pair::{RsaKeyPairOptions, create_rsa_key_pair},
        shared::revoke,
        symmetric::create_key::create_symmetric_key,
        utils::{ckms_bin, extract_uids::extract_certificate_id, owner_config, recover_cmd_logs},
    },
};

fn create_keypairs(
    cli_conf_path: &str,
    action: CreateKeyPairsAction,
) -> Result<String, CosmianError> {
    // Create keypairs
    let mut args: Vec<String> = [
        "create".to_owned(),
        "--cse-key-id".to_owned(),
        action.cse_key_id.clone(),
        "--subject-name".to_owned(),
        action.subject_name.clone(),
    ]
    .iter()
    .map(std::string::ToString::to_string)
    .collect();

    if let Some(issuer_private_key_id) = action.issuer_private_key_id {
        args.push("--issuer-private-key-id".to_owned());
        args.push(issuer_private_key_id);
    }
    if let Some(rsa_private_key_id) = action.rsa_private_key_id {
        args.push("--rsa-private-key-id".to_owned());
        args.push(rsa_private_key_id);
    }
    if let Some(wrapping_key_id) = action.wrapping_key_id {
        args.push("--wrapping-key-id".to_owned());
        args.push(wrapping_key_id);
    }
    if let Some(leaf_certificate_extensions) = action.leaf_certificate_extensions {
        args.push("--leaf-certificate-extensions".to_owned());
        args.push(leaf_certificate_extensions.to_str().unwrap().to_owned());
    }
    if let Some(leaf_certificate_id) = action.leaf_certificate_id {
        args.push("--leaf-certificate-id".to_owned());
        args.push(leaf_certificate_id);
    }
    if let Some(leaf_certificate_pkcs12_file) = action.leaf_certificate_pkcs12_file {
        args.push("--leaf-certificate-pkcs12-file".to_owned());
        args.push(leaf_certificate_pkcs12_file.to_str().unwrap().to_owned());
    }
    if let Some(leaf_certificate_pkcs12_password) = action.leaf_certificate_pkcs12_password {
        args.push("--leaf-certificate-pkcs12-password".to_owned());
        args.push(leaf_certificate_pkcs12_password);
    }
    if action.dry_run {
        args.push("--dry-run".to_owned());
    }
    if action.sensitive {
        args.push("--sensitive".to_owned());
    }

    // Finish with user id
    args.push(action.user_id);

    let mut cmd = ckms_bin();
    cmd.env(CKMS_CONF_ENV, cli_conf_path);
    cmd.arg("google").arg("key-pairs").args(args);
    let output = recover_cmd_logs(&mut cmd);
    if output.status.success() {
        let stdout = std::str::from_utf8(&output.stdout)?;
        let certificate_id = extract_certificate_id(stdout)
            .ok_or_else(|| {
                CosmianError::Default("failed extracting the certificate id".to_owned())
            })?
            .to_owned();

        // Extract the certificate ID from the output or return a placeholder
        Ok(certificate_id)
    } else {
        Err(CosmianError::Default(
            std::str::from_utf8(&output.stderr)?.to_owned(),
        ))
    }
}

#[tokio::test]
async fn cli_create_google_key_pair() -> CosmianResult<()> {
    log_init(None);
    let ctx = start_default_test_kms_server().await;
    let owner_client_conf_path = owner_config(ctx);

    // Create the Google CSE key
    let cse_key_id = create_symmetric_key(&owner_client_conf_path, &[])?;

    // import signers
    let (_root_id, _intermediate_id, issuer_private_key_id) =
        import_root_and_intermediate(&owner_client_conf_path)?;

    // Create key pair without certificate extensions (must fail)
    let action = CreateKeyPairsAction {
        user_id: "john.doe@acme.com".to_owned(),
        cse_key_id,
        subject_name: "CN=John Doe,OU=Org Unit,O=Org Name,L=City,ST=State,C=US".to_owned(),
        number_of_days: 20,
        dry_run: true,
        ..Default::default()
    };
    create_keypairs(&owner_client_conf_path, action.clone()).unwrap_err();

    // Create key pair with certificate extensions (must succeed)
    let action = CreateKeyPairsAction {
        issuer_private_key_id: Some(issuer_private_key_id),
        leaf_certificate_extensions: Some(PathBuf::from(
            "../../../test_data/certificates/openssl/ext_leaf.cnf",
        )),
        ..action
    };
    let certificate_1 = create_keypairs(&owner_client_conf_path, action.clone()).unwrap();
    println!("Created key pair with certificate ID: {certificate_1}");

    // Create key pair with certificate id (must succeed)
    let action = CreateKeyPairsAction {
        user_id: "john.williams@acme.com".to_owned(),
        issuer_private_key_id: None,
        leaf_certificate_extensions: None,
        leaf_certificate_id: Some(certificate_1),
        ..action
    };
    let _certificate_2 = create_keypairs(&owner_client_conf_path, action.clone()).unwrap();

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
    let _certificate_3 = create_keypairs(&owner_client_conf_path, action).unwrap();

    Ok(())
}

/// KMIP 2.1 §4.57: `--rsa-private-key-id` uploads the key wrapped to Google CSE, where it
/// protects new mail: an Active key is used, a revoked one is refused.
#[tokio::test]
async fn cli_create_google_key_pair_refuses_a_revoked_rsa_key() -> CosmianResult<()> {
    log_init(None);
    let ctx = start_default_test_kms_server().await;
    let owner_client_conf_path = owner_config(ctx);

    let cse_key_id = create_symmetric_key(&owner_client_conf_path, &[])?;
    let (_root_id, _intermediate_id, issuer_private_key_id) =
        import_root_and_intermediate(&owner_client_conf_path)?;
    let (rsa_private_key_id, _rsa_public_key_id) = create_rsa_key_pair(
        &owner_client_conf_path,
        &RsaKeyPairOptions {
            number_of_bits: Some(2048),
            ..Default::default()
        },
    )?;
    let action = CreateKeyPairsAction {
        user_id: "jane.doe@acme.com".to_owned(),
        cse_key_id,
        subject_name: "CN=Jane Doe,OU=Org Unit,O=Org Name,L=City,ST=State,C=US".to_owned(),
        number_of_days: 20,
        dry_run: true,
        issuer_private_key_id: Some(issuer_private_key_id),
        leaf_certificate_extensions: Some(PathBuf::from(
            "../../../test_data/certificates/openssl/ext_leaf.cnf",
        )),
        rsa_private_key_id: Some(rsa_private_key_id.clone()),
        ..Default::default()
    };
    create_keypairs(&owner_client_conf_path, action.clone())?;

    revoke(&owner_client_conf_path, "rsa", &rsa_private_key_id, "test")?;
    let err = create_keypairs(&owner_client_conf_path, action).unwrap_err();
    assert!(err.to_string().contains("is not Active"), "{err}");
    Ok(())
}
