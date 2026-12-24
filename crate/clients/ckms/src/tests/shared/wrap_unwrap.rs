use std::path::{Path, PathBuf};

use base64::{Engine as _, engine::general_purpose};
use cosmian_kms_cli_actions::reexport::{
    cosmian_kms_client::{
        cosmian_kmip::kmip_2_1::kmip_types::{EncodingOption, WrappingMethod},
        read_object_from_json_ttlv_file,
    },
    cosmian_kms_crypto::{
        crypto::KmsRng, reexport::cosmian_crypto_core::reexport::rand_core::RngCore,
    },
};
use cosmian_logger::log_init;
use tempfile::TempDir;
use test_kms_server::start_default_test_kms_server;

use super::ExportKeyParams;
use crate::{
    config::CKMS_CONF_ENV,
    error::{CosmianError, result::CosmianResult},
    tests::{
        cover_crypt::master_key_pair::create_cc_master_key_pair,
        elliptic_curve::create_key_pair::create_ec_key_pair,
        shared::{export::export_key, revoke},
        symmetric::create_key::create_symmetric_key,
        utils::{ckms_bin, extract_uids::extract_wrapping_key, owner_config, recover_cmd_logs},
    },
};
pub(crate) struct WrapArgs<'a> {
    pub(crate) cli_conf_path: &'a str,
    pub(crate) sub_command: &'a str,
    pub(crate) key_file_in: &'a Path,
    pub(crate) key_file_out: Option<&'a PathBuf>,
    pub(crate) wrap_password: Option<String>,
    pub(crate) wrap_key_b64: Option<String>,
    pub(crate) wrap_key_id: Option<String>,
    pub(crate) wrap_key_file: Option<PathBuf>,
}

pub(crate) fn wrap(args: WrapArgs<'_>) -> CosmianResult<String> {
    let WrapArgs {
        cli_conf_path,
        sub_command,
        key_file_in,
        key_file_out,
        wrap_password,
        wrap_key_b64,
        wrap_key_id,
        wrap_key_file,
    } = args;
    let mut cmd = ckms_bin();
    cmd.env(CKMS_CONF_ENV, cli_conf_path);

    let mut args: Vec<String> = vec![
        "keys".to_owned(),
        "wrap".to_owned(),
        key_file_in.to_str().unwrap().to_owned(),
    ];

    if let Some(key_file_out) = key_file_out {
        args.push(key_file_out.to_str().unwrap().to_owned());
    }

    if let Some(wrap_password) = wrap_password {
        args.push("-p".to_owned());
        args.push(wrap_password);
    } else if let Some(wrap_key_b64) = wrap_key_b64 {
        args.push("-k".to_owned());
        args.push(wrap_key_b64);
    } else if let Some(wrap_key_id) = wrap_key_id {
        args.push("-i".to_owned());
        args.push(wrap_key_id);
    } else if let Some(wrap_key_file) = wrap_key_file {
        args.push("-f".to_owned());
        args.push(wrap_key_file.to_str().unwrap().to_owned());
    }

    cmd.arg(sub_command).args(args);
    let output = recover_cmd_logs(&mut cmd);
    if output.status.success() {
        let wrap_output = std::str::from_utf8(&output.stdout)?;
        let b64_wrapping_key = extract_wrapping_key(wrap_output)
            .unwrap_or_default()
            .to_owned();
        return Ok(b64_wrapping_key);
    }
    Err(CosmianError::Default(
        std::str::from_utf8(&output.stderr)?.to_owned(),
    ))
}
pub(crate) struct UnwrapArgs<'a> {
    pub(crate) cli_conf_path: &'a str,
    pub(crate) sub_command: &'a str,
    pub(crate) key_file_in: &'a Path,
    pub(crate) key_file_out: Option<&'a PathBuf>,
    pub(crate) unwrap_password: Option<String>,
    pub(crate) unwrap_key_b64: Option<String>,
    pub(crate) unwrap_key_id: Option<String>,
    pub(crate) unwrap_key_file: Option<PathBuf>,
}

pub(crate) fn unwrap(args: UnwrapArgs<'_>) -> CosmianResult<()> {
    let UnwrapArgs {
        cli_conf_path,
        sub_command,
        key_file_in,
        key_file_out,
        unwrap_password,
        unwrap_key_b64,
        unwrap_key_id,
        unwrap_key_file,
    } = args;
    let mut cmd = ckms_bin();
    cmd.env(CKMS_CONF_ENV, cli_conf_path);

    let mut args: Vec<String> = vec![
        "keys".to_owned(),
        "unwrap".to_owned(),
        key_file_in.to_str().unwrap().to_owned(),
    ];

    if let Some(key_file_out) = key_file_out {
        args.push(key_file_out.to_str().unwrap().to_owned());
    }

    if let Some(unwrap_password) = unwrap_password {
        args.push("-p".to_owned());
        args.push(unwrap_password);
    } else if let Some(unwrap_key_b64) = unwrap_key_b64 {
        args.push("-k".to_owned());
        args.push(unwrap_key_b64);
    } else if let Some(unwrap_key_id) = unwrap_key_id {
        args.push("-i".to_owned());
        args.push(unwrap_key_id);
    } else if let Some(unwrap_key_file) = unwrap_key_file {
        args.push("-f".to_owned());
        args.push(unwrap_key_file.to_str().unwrap().to_owned());
    }
    cmd.arg(sub_command).args(args);
    let output = recover_cmd_logs(&mut cmd);
    if output.status.success() {
        return Ok(());
    }
    Err(CosmianError::Default(
        std::str::from_utf8(&output.stderr)?.to_owned(),
    ))
}

/// KMIP 2.1 §4.57: a revoked (Deactivated) key unwraps what it wrapped, but `keys wrap
/// --wrap-key-id` refuses to wrap anything new with it.
#[tokio::test]
async fn test_wrap_refuses_a_revoked_wrapping_key() -> CosmianResult<()> {
    log_init(None);
    let ctx = start_default_test_kms_server().await;
    let owner_client_conf_path = owner_config(ctx);
    let temp_dir = TempDir::new()?;
    let key_file = temp_dir.path().join("key.json");

    let key_id = create_symmetric_key(&owner_client_conf_path, &[])?;
    let wrapping_key_id = create_symmetric_key(&owner_client_conf_path, &[])?;
    export_key(ExportKeyParams {
        cli_conf_path: owner_client_conf_path.clone(),
        sub_command: "sym".to_owned(),
        key_id,
        key_file: key_file.to_str().unwrap().to_owned(),
        ..Default::default()
    })?;
    let wrap_with_key_id = || {
        wrap(WrapArgs {
            cli_conf_path: &owner_client_conf_path,
            sub_command: "sym",
            key_file_in: &key_file,
            key_file_out: None,
            wrap_password: None,
            wrap_key_b64: None,
            wrap_key_id: Some(wrapping_key_id.clone()),
            wrap_key_file: None,
        })
    };
    wrap_with_key_id()?;

    revoke(&owner_client_conf_path, "sym", &wrapping_key_id, "test")?;
    unwrap(UnwrapArgs {
        cli_conf_path: &owner_client_conf_path,
        sub_command: "sym",
        key_file_in: &key_file,
        key_file_out: None,
        unwrap_password: None,
        unwrap_key_b64: None,
        unwrap_key_id: Some(wrapping_key_id.clone()),
        unwrap_key_file: None,
    })?;
    assert!(
        read_object_from_json_ttlv_file(&key_file)?
            .key_wrapping_data()
            .is_none()
    );

    let err = wrap_with_key_id().unwrap_err();
    assert!(err.to_string().contains("is not Active"), "{err}");
    Ok(())
}

#[tokio::test]
pub(crate) async fn test_password_wrap_import() -> CosmianResult<()> {
    log_init(None);
    let ctx = start_default_test_kms_server().await;
    let owner_client_conf_path = owner_config(ctx);

    // CC
    let (private_key_id, _public_key_id) = create_cc_master_key_pair(
        &owner_client_conf_path,
        "--specification",
        "../../../test_data/access_structure_specifications.json",
        &[],
        false,
    )?;
    password_wrap_import_test(&owner_client_conf_path, "cc", &private_key_id)?;

    // EC
    let (private_key_id, _public_key_id) =
        create_ec_key_pair(&owner_client_conf_path, "nist-p256", &[], false)?;
    password_wrap_import_test(&owner_client_conf_path, "ec", &private_key_id)?;

    // sym
    let key_id = create_symmetric_key(&owner_client_conf_path, &[])?;
    password_wrap_import_test(&owner_client_conf_path, "sym", &key_id)?;

    Ok(())
}

pub(crate) fn password_wrap_import_test(
    owner_client_conf_path: &str,
    sub_command: &str,
    private_key_id: &str,
) -> CosmianResult<()> {
    let temp_dir = TempDir::new()?;

    // Export
    let key_file = temp_dir.path().join("master_private.key");
    export_key(ExportKeyParams {
        cli_conf_path: owner_client_conf_path.to_owned(),
        sub_command: sub_command.to_owned(),
        key_id: private_key_id.to_owned(),
        key_file: key_file.to_str().unwrap().to_owned(),
        ..Default::default()
    })?;

    let object = read_object_from_json_ttlv_file(&key_file)?;
    let key_bytes = if sub_command == "ec" {
        object.key_block()?.ec_raw_bytes()?
    } else if sub_command == "cc" {
        object.key_block()?.covercrypt_key_bytes()?
    } else {
        object.key_block()?.key_bytes()?
    };

    // wrap and unwrap using a password
    {
        let b64_wrapping_key = wrap(WrapArgs {
            cli_conf_path: owner_client_conf_path,
            sub_command,
            key_file_in: &key_file,
            key_file_out: None,
            wrap_password: Some("password".to_owned()),
            wrap_key_b64: None,
            wrap_key_id: None,
            wrap_key_file: None,
        })?;
        let wrapped_object = read_object_from_json_ttlv_file(&key_file)?;
        assert!(wrapped_object.key_wrapping_data().is_some());
        assert_eq!(
            wrapped_object.key_wrapping_data().unwrap().wrapping_method,
            WrappingMethod::Encrypt
        );
        assert_eq!(
            wrapped_object.key_wrapping_data().unwrap().encoding_option,
            Some(EncodingOption::TTLVEncoding)
        );
        assert_ne!(wrapped_object.key_block()?.wrapped_key_bytes()?, key_bytes);
        unwrap(UnwrapArgs {
            cli_conf_path: owner_client_conf_path,
            sub_command,
            key_file_in: &key_file,
            key_file_out: None,
            unwrap_password: None,
            unwrap_key_b64: Some(b64_wrapping_key),
            unwrap_key_id: None,
            unwrap_key_file: None,
        })?;
        let unwrapped_object = read_object_from_json_ttlv_file(&key_file)?;
        assert!(unwrapped_object.key_wrapping_data().is_none());
        assert_eq!(
            if sub_command == "ec" {
                unwrapped_object.key_block()?.ec_raw_bytes()?
            } else if sub_command == "cc" {
                unwrapped_object.key_block()?.covercrypt_key_bytes()?
            } else {
                unwrapped_object.key_block()?.key_bytes()?
            },
            key_bytes
        );
    }

    // wrap and unwrap using a base64 key
    {
        let mut rng = KmsRng::new().seeded_csrng()?;
        let mut key = vec![0_u8; 32];
        rng.fill_bytes(&mut key);
        let key_b64 = general_purpose::STANDARD.encode(&key);
        wrap(WrapArgs {
            cli_conf_path: owner_client_conf_path,
            sub_command,
            key_file_in: &key_file,
            key_file_out: None,
            wrap_password: None,
            wrap_key_b64: Some(key_b64.clone()),
            wrap_key_id: None,
            wrap_key_file: None,
        })?;
        let wrapped_object = read_object_from_json_ttlv_file(&key_file)?;
        assert!(wrapped_object.key_wrapping_data().is_some());
        assert_eq!(
            wrapped_object.key_wrapping_data().unwrap().wrapping_method,
            WrappingMethod::Encrypt
        );

        assert_eq!(
            wrapped_object.key_wrapping_data().unwrap().encoding_option,
            Some(EncodingOption::TTLVEncoding)
        );
        assert_ne!(wrapped_object.key_block()?.wrapped_key_bytes()?, key_bytes);
        unwrap(UnwrapArgs {
            cli_conf_path: owner_client_conf_path,
            sub_command,
            key_file_in: &key_file,
            key_file_out: None,
            unwrap_password: None,
            unwrap_key_b64: Some(key_b64),
            unwrap_key_id: None,
            unwrap_key_file: None,
        })?;
        let unwrapped_object = read_object_from_json_ttlv_file(&key_file)?;
        assert!(unwrapped_object.key_wrapping_data().is_none());
        assert_eq!(
            if sub_command == "ec" {
                unwrapped_object.key_block()?.ec_raw_bytes()?
            } else if sub_command == "cc" {
                unwrapped_object.key_block()?.covercrypt_key_bytes()?
            } else {
                unwrapped_object.key_block()?.key_bytes()?
            },
            key_bytes
        );
    }

    // other wrap unwrap scenarios are covered by tests in utils/wrap_unwrap

    Ok(())
}
