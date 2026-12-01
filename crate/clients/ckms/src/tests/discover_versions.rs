use test_kms_server::start_default_test_kms_server;

use crate::{
    error::result::CosmianResult,
    tests::utils::{owner_config, run_ckms, run_ckms_expect_error},
};

#[tokio::test]
async fn test_discover_versions() -> CosmianResult<()> {
    let ctx = start_default_test_kms_server().await;
    let conf = owner_config(ctx);

    let stdout = run_ckms(&conf, &["server", "discover-versions"])?;
    assert!(
        stdout.contains("1.") || stdout.contains("2."),
        "Expected version numbers in output, got: {stdout}"
    );

    Ok(())
}

#[tokio::test]
async fn test_discover_versions_over_each_kmip_endpoint() -> CosmianResult<()> {
    let ctx = start_default_test_kms_server().await;
    let conf = owner_config(ctx);

    for version in ["2_1", "3_0"] {
        let stdout = run_ckms(
            &conf,
            &["--kmip-version", version, "server", "discover-versions"],
        )?;
        assert!(
            stdout.contains("2.") || stdout.contains("3."),
            "--kmip-version {version}: expected version numbers, got: {stdout}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn test_unknown_kmip_version_is_rejected() -> CosmianResult<()> {
    let ctx = start_default_test_kms_server().await;
    let conf = owner_config(ctx);

    let stderr = run_ckms_expect_error(
        &conf,
        &["--kmip-version", "9_9", "server", "discover-versions"],
    )?;
    assert!(
        stderr.contains("invalid value '9_9'"),
        "expected a clap value error, got: {stderr}"
    );
    Ok(())
}
