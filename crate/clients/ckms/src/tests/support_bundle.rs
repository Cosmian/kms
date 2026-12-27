use test_kms_server::start_default_test_kms_server_with_multi_crypto_officer_users;

use crate::{
    error::result::CosmianResult,
    tests::utils::{load_client_config, run_ckms, run_ckms_expect_error},
};

#[cfg(unix)]
fn assert_owner_only(path: &std::path::Path) -> CosmianResult<()> {
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(std::fs::metadata(path)?.permissions().mode() & 0o777, 0o600);
    Ok(())
}

#[cfg(not(unix))]
#[expect(clippy::unnecessary_wraps, reason = "same signature as the Unix check")]
const fn assert_owner_only(_path: &std::path::Path) -> CosmianResult<()> {
    Ok(())
}

#[tokio::test]
async fn test_support_bundle() -> CosmianResult<()> {
    let ctx = start_default_test_kms_server_with_multi_crypto_officer_users().await;
    // `cert_owner` is a configured Crypto Officer, `cert_user` is not.
    let owner = load_client_config("cert_owner.toml", ctx);
    let user = load_client_config("cert_user.toml", ctx);
    let dir = tempfile::tempdir()?;
    let bundle = dir.path().join("bundle.tar.gz");
    let denied = dir.path().join("denied.tar.gz");

    let stdout = run_ckms(
        &owner,
        &[
            "server",
            "support-bundle",
            "--output",
            &bundle.to_string_lossy(),
        ],
    )?;
    assert!(stdout.contains("Support bundle written to"), "{stdout}");
    // gzip magic number
    assert_eq!(std::fs::read(&bundle)?.get(..2), Some(&[0x1f_u8, 0x8b][..]));
    // The bundle holds logs and configuration: owner-only, an existing file included.
    assert_owner_only(&bundle)?;

    let stderr = run_ckms_expect_error(
        &user,
        &["server", "support-bundle", "-o", &denied.to_string_lossy()],
    )?;
    assert!(stderr.contains("Crypto Officer"), "{stderr}");
    assert!(!denied.exists());
    Ok(())
}
