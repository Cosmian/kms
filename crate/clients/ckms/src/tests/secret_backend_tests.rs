//! `secret://` values in `ckms.toml`, resolved from another Cosmian KMS (`CKMS_SECRET_BACKEND`).

use std::{env, fs, path::Path};

use cosmian_config_utils::ConfigUtils;
use cosmian_kms_cli_actions::actions::secret_data::create_secret::CreateSecretDataAction;
use test_kms_server::{
    AUTH0_TOKEN, TestsContext, start_default_test_kms_server,
    start_default_test_kms_server_with_jwt_auth,
};

use crate::{
    config::{CKMS_CONF_ENV, CKMS_SECRET_BACKEND_ENV, ClientConfig},
    error::result::CosmianResult,
    tests::{
        secret_data::create_secret::create_secret_data,
        utils::{ckms_bin, load_client_config, owner_config, recover_cmd_logs},
    },
};

/// Store the JWT accepted by the JWT-authenticated server as a secret object of the plain
/// server, and return the path of a client config for the JWT server whose `access_token`
/// is only the `secret://` reference to it.
pub(crate) async fn jwt_conf_with_token_in_secret_store() -> CosmianResult<String> {
    let store: &TestsContext = start_default_test_kms_server().await;
    let target: &TestsContext = start_default_test_kms_server_with_jwt_auth().await;

    let secret_id = create_secret_data(
        &owner_config(store),
        &CreateSecretDataAction {
            secret_value: Some(AUTH0_TOKEN.to_owned()),
            ..Default::default()
        },
    )?;

    let template = load_client_config("jwt.toml", target);
    let mut conf = ClientConfig::from_toml(&template)?;
    // The fixture URL host is 0.0.0.0, which Windows refuses to connect to (os error 10049).
    conf.kms_config.http_config.server_url = format!("http://localhost:{}", target.server_port);
    conf.kms_config.http_config.access_token = Some(format!(
        "secret://localhost:{}/{secret_id}",
        store.server_port
    ));
    let path = env::temp_dir()
        .join(format!(
            "ckms_secret_backend_{}_{}.toml",
            target.server_port,
            std::process::id()
        ))
        .to_string_lossy()
        .into_owned();
    conf.to_toml(&path)?;
    Ok(path)
}

#[tokio::test]
async fn test_ckms_access_token_from_cosmian_kms_secret_backend() -> CosmianResult<()> {
    let conf_path = jwt_conf_with_token_in_secret_store().await?;

    let run = |with_backend: bool| {
        let mut cmd = ckms_bin();
        cmd.env(CKMS_CONF_ENV, &conf_path)
            .args(["sym", "keys", "create"]);
        if with_backend {
            cmd.env(CKMS_SECRET_BACKEND_ENV, "cosmian-kms");
        } else {
            cmd.env_remove(CKMS_SECRET_BACKEND_ENV);
        }
        recover_cmd_logs(&mut cmd)
    };

    let with_backend = run(true);
    assert!(
        with_backend.status.success(),
        "with the backend: {}",
        String::from_utf8_lossy(&with_backend.stderr)
    );
    let without_backend = run(false);
    assert!(
        !without_backend.status.success(),
        "the unresolved secret:// reference must not authenticate"
    );
    Ok(())
}

/// The `systemd-creds` backend reads `secret://<name>` from `$CREDENTIALS_DIRECTORY/<name>`,
/// where systemd puts the credentials it decrypted with the TPM.
#[tokio::test]
async fn test_ckms_access_token_from_systemd_creds_secret_backend() -> CosmianResult<()> {
    let target: &TestsContext = start_default_test_kms_server_with_jwt_auth().await;

    let dir = env::temp_dir().join(format!("ckms_systemd_creds_{}", std::process::id()));
    fs::create_dir_all(&dir)?;
    fs::write(dir.join("kms-token"), format!("{AUTH0_TOKEN}\n"))?;

    let template = load_client_config("jwt.toml", target);
    let mut conf = ClientConfig::from_toml(&template)?;
    // The fixture URL host is 0.0.0.0, which Windows refuses to connect to (os error 10049).
    conf.kms_config.http_config.server_url = format!("http://localhost:{}", target.server_port);
    conf.kms_config.http_config.access_token = Some("secret://kms-token".to_owned());
    let conf_path = dir.join("ckms.toml").to_string_lossy().into_owned();
    conf.to_toml(&conf_path)?;

    let run = |credentials_directory: Option<&Path>| {
        let mut cmd = ckms_bin();
        cmd.env(CKMS_CONF_ENV, &conf_path)
            .env(CKMS_SECRET_BACKEND_ENV, "systemd-creds")
            .args(["sym", "keys", "create"]);
        match credentials_directory {
            Some(path) => cmd.env("CREDENTIALS_DIRECTORY", path),
            None => cmd.env_remove("CREDENTIALS_DIRECTORY"),
        };
        recover_cmd_logs(&mut cmd)
    };

    let with_credentials = run(Some(&dir));
    assert!(
        with_credentials.status.success(),
        "with the credential: {}",
        String::from_utf8_lossy(&with_credentials.stderr)
    );
    let without_directory = run(None);
    assert!(
        !without_directory.status.success(),
        "a missing CREDENTIALS_DIRECTORY must not authenticate"
    );
    assert!(
        String::from_utf8_lossy(&without_directory.stderr).contains("kms-token"),
        "the error must name the credential: {}",
        String::from_utf8_lossy(&without_directory.stderr)
    );
    fs::remove_dir_all(&dir)?;
    Ok(())
}
