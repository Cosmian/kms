use test_kms_server::start_default_test_kms_server_with_multi_crypto_officer_users;

use crate::{
    error::result::CosmianResult,
    tests::utils::{load_client_config, run_ckms, run_ckms_expect_error},
};

#[tokio::test]
async fn test_hsm_reload() -> CosmianResult<()> {
    let ctx = start_default_test_kms_server_with_multi_crypto_officer_users().await;
    // `cert_owner` is a configured Crypto Officer, `cert_user` is not.
    let owner = load_client_config("cert_owner.toml", ctx);
    let user = load_client_config("cert_user.toml", ctx);

    // The server re-reads its configuration fixture: no HSM before, none after.
    let stdout = run_ckms(&owner, &["server", "hsm-reload"])?;
    assert!(
        stdout.contains("The HSM configuration is unchanged."),
        "{stdout}"
    );

    let stderr = run_ckms_expect_error(&user, &["server", "hsm-reload"])?;
    assert!(stderr.contains("Crypto Officer"), "{stderr}");

    // the command takes no argument
    let stderr = run_ckms_expect_error(&owner, &["server", "hsm-reload", "now"])?;
    assert!(stderr.contains("unexpected argument"), "{stderr}");
    Ok(())
}
