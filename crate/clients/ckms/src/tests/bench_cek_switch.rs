use cosmian_kms_cli_actions::reexport::cosmian_kms_client::jose::JoseKeyReq;
use tempfile::TempDir;
use test_kms_server::start_default_test_kms_server;

use crate::{
    config::CKMS_CONF_ENV,
    error::result::CosmianResult,
    tests::utils::{ckms_bin, owner_config, recover_cmd_logs},
};

/// `ckms bench --cek-switch` flags that never change between the runs below.
const FAST_FLAGS: [&str; 10] = [
    "--cek-switch-rate",
    "50",
    "--cek-switch-workers",
    "4",
    "--time",
    "3",
    "--warmup-time",
    "1",
    "--load-plaintext-size",
    "64",
];

/// Run `ckms bench --cek-switch <extra> <FAST_FLAGS>` with its report files in `criterion_home`.
fn bench_cek_switch(
    cli_conf_path: &str,
    criterion_home: &TempDir,
    extra: &[&str],
) -> std::process::Output {
    let mut cmd = ckms_bin();
    cmd.env(CKMS_CONF_ENV, cli_conf_path)
        .env("CRITERION_HOME", criterion_home.path())
        .args(["bench", "--cek-switch"])
        .args(extra)
        .args(FAST_FLAGS);
    recover_cmd_logs(&mut cmd)
}

/// A CEK-switch run through the binary sends JWEs over the extra `--cek-switch-url` as well,
/// switches CEK at `--cek-switch-at` and reports no error; the flags are validated first.
#[tokio::test]
async fn test_bench_cek_switch() -> CosmianResult<()> {
    let ctx = start_default_test_kms_server().await;
    let owner_client_conf_path = owner_config(ctx);
    let owner = ctx.get_owner_client();
    let rsa = owner
        .jose_create_key(JoseKeyReq {
            kty: "RSA",
            alg: Some("RSA-OAEP-256"),
            crv: None,
            bits: Some(2048),
        })
        .await?;
    let aes = owner
        .jose_create_key(JoseKeyReq {
            kty: "oct",
            alg: Some("A256GCM"),
            crv: None,
            bits: None,
        })
        .await?;
    let rsa_kid = rsa.kid_public.expect("an RSA JOSE key has a public kid");
    let url = owner.config.http_config.server_url.clone();
    let criterion_home = TempDir::new()?;

    // The two key ids are required with --cek-switch
    let output = bench_cek_switch(
        &owner_client_conf_path,
        &criterion_home,
        &["--cek-switch-at", "1"],
    );
    assert!(!output.status.success());
    assert!(
        String::from_utf8(output.stderr)?
            .contains("--cek-switch requires --cek-switch-rsa-kid and --cek-switch-aes-kid")
    );

    // The CEK switch must happen inside the measurement window (--time 3)
    for at in ["0", "3"] {
        let output = bench_cek_switch(
            &owner_client_conf_path,
            &criterion_home,
            &[
                "--cek-switch-rsa-kid",
                &rsa_kid,
                "--cek-switch-aes-kid",
                &aes.kid,
                "--cek-switch-at",
                at,
            ],
        );
        assert!(!output.status.success(), "--cek-switch-at {at}");
        assert!(
            String::from_utf8(output.stderr)?.contains("--cek-switch-at must be in 1..--time"),
            "--cek-switch-at {at}"
        );
    }

    let output = bench_cek_switch(
        &owner_client_conf_path,
        &criterion_home,
        &[
            "--cek-switch-rsa-kid",
            &rsa_kid,
            "--cek-switch-aes-kid",
            &aes.kid,
            "--cek-switch-alg",
            "RSA-OAEP-256",
            "--cek-switch-url",
            &url,
            "--cek-switch-at",
            "1",
        ],
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let summary: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(
        criterion_home.path().join("cek_switch_summary.json"),
    )?)
    .map_err(|e| crate::error::CosmianError::Default(e.to_string()))?;
    assert_eq!(summary["alg"], "RSA-OAEP-256");
    assert_eq!(summary["rate_target"], 50);
    assert_eq!(summary["switch_at_s"], 1);
    let per_server = summary["per_server"]
        .as_array()
        .expect("per_server is an array");
    // all, then one group per URL: the client's own and --cek-switch-url
    assert_eq!(per_server.len(), 3);
    assert_eq!(per_server[0]["errors"], 0);
    assert!(per_server[0]["samples"].as_u64().unwrap_or(0) >= 100);
    Ok(())
}
