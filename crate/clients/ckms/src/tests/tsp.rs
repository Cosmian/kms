//! Integration tests of `ckms tsp` against a server with the Timestamping Authority enabled.

use cosmian_kms_cli_actions::reexport::cosmian_kms_client::reexport::cosmian_kms_client_utils::{
    certificate_utils::Algorithm, export_utils::CertificateExportFormat,
};
use serial_test::serial;
use tempfile::TempDir;
use test_kms_server::{
    TestClientOptions, TestsContext, start_default_test_kms_server, start_test_server_with_patch,
    test_config_path,
};

use crate::{
    error::result::CosmianResult,
    tests::{
        certificates::{
            certify::{CertifyOp, certify},
            export::export_certificate,
        },
        utils::{owner_config, run_ckms, run_ckms_expect_error},
    },
};

const TSA_UID: &str = "ckms-test-tsa";

/// A plain-HTTP server with the TSA enabled on `TSA_UID`, whose self-signed TSA certificate is
/// created through the CLI. Returns the server, the owner's client configuration and the TSA
/// certificate (PEM) path inside `dir`.
async fn start_tsa_server(dir: &TempDir) -> CosmianResult<(TestsContext, String, String)> {
    // The shared server initializes the database; the TSA server reuses it without clearing it.
    let _shared = start_default_test_kms_server().await;
    let owner = format!("tsp-cli-{}", uuid::Uuid::new_v4());
    let ctx = start_test_server_with_patch(
        &test_config_path("auth/plain.toml"),
        |config| {
            config.db.clear_database = false;
            config.default_username.clone_from(&owner);
            config.google_cse_config.enable = false;
            config.tsp.enabled = true;
            config.tsp.signing_key_uid = Some(TSA_UID.to_owned());
            config.tsp.policy_oid = Some("1.3.6.1.4.1.99999.1".to_owned());
        },
        TestClientOptions::default(),
    )
    .await?;
    let conf = owner_config(&ctx);

    let extensions = dir.path().join("tsa_ext.cnf");
    std::fs::write(
        &extensions,
        "[v3_ca]\nextendedKeyUsage = critical, timeStamping\nbasicConstraints = critical, CA:FALSE\n",
    )?;
    certify(
        &conf,
        CertifyOp {
            generate_keypair: true,
            subject_name: Some("C=FR, O=KMS Test, CN=ckms TSA".to_owned()),
            algorithm: Some(Algorithm::RSA2048),
            certificate_id: Some(TSA_UID.to_owned()),
            certificate_extensions: Some(extensions),
            ..Default::default()
        },
    )?;
    let ca_pem = dir.path().join("tsa.pem").to_string_lossy().into_owned();
    export_certificate(
        &conf,
        TSA_UID,
        &ca_pem,
        Some(CertificateExportFormat::Pem),
        None,
        false,
    )?;
    Ok((ctx, conf, ca_pem))
}

#[tokio::test]
#[serial]
async fn test_tsp_timestamp_and_verify() -> CosmianResult<()> {
    let dir = TempDir::new()?;
    let (ctx, conf, ca_pem) = start_tsa_server(&dir).await?;
    let data = dir.path().join("data.bin");
    let tsr = dir.path().join("data.tsr");
    let (data, tsr) = (data.to_str().unwrap(), tsr.to_str().unwrap());
    std::fs::write(data, b"the document to time-stamp")?;

    run_ckms(
        &conf,
        &["tsp", "timestamp", "--data-file", data, "--out", tsr],
    )?;
    let out = run_ckms(
        &conf,
        &[
            "tsp",
            "verify",
            "--data-file",
            data,
            "--tsr",
            tsr,
            "--ca-cert",
            &ca_pem,
        ],
    )?;
    assert!(out.contains("Time-stamp verified: genTime"), "{out}");

    // Another file is not covered by the time-stamp.
    let other = dir.path().join("other.bin");
    std::fs::write(&other, b"another document")?;
    let err = run_ckms_expect_error(
        &conf,
        &[
            "tsp",
            "verify",
            "--data-file",
            other.to_str().unwrap(),
            "--tsr",
            tsr,
            "--ca-cert",
            &ca_pem,
        ],
    )?;
    assert!(!err.contains("Time-stamp verified"), "{err}");

    // A --ca-cert that holds no PEM certificate is refused before any verification.
    let not_pem = dir.path().join("not_a_certificate.pem");
    std::fs::write(&not_pem, b"not a certificate")?;
    let err = run_ckms_expect_error(
        &conf,
        &[
            "tsp",
            "verify",
            "--data-file",
            data,
            "--tsr",
            tsr,
            "--ca-cert",
            not_pem.to_str().unwrap(),
        ],
    )?;
    assert!(err.contains("no certificate found"), "{err}");

    // A TSA certificate that did not sign the token is not trusted.
    let (other_ctx, other_conf, other_ca_pem) = {
        let other_dir = TempDir::new()?;
        let started = start_tsa_server(&other_dir).await?;
        std::fs::copy(&started.2, dir.path().join("other_tsa.pem"))?;
        started
    };
    let err = run_ckms_expect_error(
        &conf,
        &[
            "tsp",
            "verify",
            "--data-file",
            data,
            "--tsr",
            tsr,
            "--ca-cert",
            dir.path().join("other_tsa.pem").to_str().unwrap(),
        ],
    )?;
    assert!(!err.contains("Time-stamp verified"), "{err}");
    drop((other_conf, other_ca_pem));
    other_ctx.stop_server().await?;
    ctx.stop_server().await?;
    Ok(())
}

#[tokio::test]
#[serial]
async fn test_tsp_timestamp_fails_when_the_tsa_is_disabled() -> CosmianResult<()> {
    let ctx = start_default_test_kms_server().await;
    let conf = owner_config(ctx);
    let dir = TempDir::new()?;
    let data = dir.path().join("data.bin");
    std::fs::write(&data, b"data")?;
    let err = run_ckms_expect_error(
        &conf,
        &[
            "tsp",
            "timestamp",
            "--data-file",
            data.to_str().unwrap(),
            "--out",
            dir.path().join("data.tsr").to_str().unwrap(),
        ],
    )?;
    assert!(err.contains("does not exist"), "{err}");
    Ok(())
}
