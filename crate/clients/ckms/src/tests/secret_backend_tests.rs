//! `secret://` values in `ckms.toml`, resolved from another Cosmian KMS (`CKMS_SECRET_BACKEND`).

use std::env;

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
