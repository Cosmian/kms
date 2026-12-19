//! Opaque Object CRUD tests (CLI-level).
//!
//! Exercises the full lifecycle of an opaque object via the ckms binary:
//!   1. Create with inline data
//!   2. Export as JSON-TTLV
//!   3. Export as raw bytes
//!   4. Revoke
//!   5. Destroy

use test_kms_server::start_default_test_kms_server;

use crate::{
    config::CKMS_CONF_ENV,
    error::result::CosmianResult,
    tests::utils::{
        ckms_bin, extract_uids::extract_uid, owner_config, recover_cmd_logs, run_ckms,
        run_ckms_expect_error,
    },
};

/// Full CRUD lifecycle for an opaque object via the CLI.
#[tokio::test]
async fn test_opaque_object_crud() -> CosmianResult<()> {
    let ctx = start_default_test_kms_server().await;
    let conf = owner_config(ctx);

    // 1. Create opaque object with inline data
    let output = run_ckms(
        &conf,
        &["opaque-object", "create", "--data", "opaque-bytes"],
    )?;
    let uid = extract_uid(&output, "Unique identifier").expect("Expected UID in create output");
    assert!(!uid.is_empty(), "Expected a non-empty UID from create");

    // 2. Export as JSON-TTLV
    let tmp_dir = tempfile::tempdir()?;
    let json_path = tmp_dir.path().join("opaque.json");
    run_ckms(
        &conf,
        &[
            "opaque-object",
            "export",
            json_path.to_str().unwrap(),
            "--key-id",
            uid,
            "--key-format",
            "json-ttlv",
        ],
    )?;
    assert!(json_path.exists(), "JSON-TTLV export file must exist");
    let json_content = std::fs::read_to_string(&json_path)?;
    assert!(
        json_content.contains("OpaqueObject") || json_content.contains("Opaque"),
        "Exported JSON should describe an OpaqueObject"
    );

    // 3. Export as raw bytes
    let raw_path = tmp_dir.path().join("opaque.raw");
    run_ckms(
        &conf,
        &[
            "opaque-object",
            "export",
            raw_path.to_str().unwrap(),
            "--key-id",
            uid,
            "--key-format",
            "raw",
        ],
    )?;
    let raw = std::fs::read(&raw_path)?;
    assert_eq!(
        raw, b"opaque-bytes",
        "Raw export should match original data"
    );

    // 4. Revoke
    run_ckms(
        &conf,
        &["opaque-object", "revoke", "test-revoke", "--key-id", uid],
    )?;

    // 5. Destroy
    run_ckms(&conf, &["opaque-object", "destroy", "--key-id", uid])?;

    Ok(())
}

/// `--type` accepts its values case-insensitively and rejects the others; the
/// `COSMIAN_KMS_CLI_FORMAT` environment variable selects the output format.
#[tokio::test]
async fn test_opaque_object_type_and_output_format() -> CosmianResult<()> {
    let ctx = start_default_test_kms_server().await;
    let conf = owner_config(ctx);

    for opaque_type in ["vendor", "VENDOR", "unknown", "Unknown"] {
        let output = run_ckms(
            &conf,
            &[
                "opaque-object",
                "create",
                "--data",
                "x",
                "--type",
                opaque_type,
            ],
        )?;
        assert!(
            extract_uid(&output, "Unique identifier").is_some(),
            "--type {opaque_type}: {output}"
        );
    }
    let stderr = run_ckms_expect_error(
        &conf,
        &["opaque-object", "create", "--data", "x", "--type", "bogus"],
    )?;
    assert!(stderr.contains("invalid value 'bogus'"), "{stderr}");

    let mut json = ckms_bin();
    json.env(CKMS_CONF_ENV, &conf)
        .env("COSMIAN_KMS_CLI_FORMAT", "JSON")
        .args(["opaque-object", "create", "--data", "x"]);
    let output = recover_cmd_logs(&mut json);
    assert!(output.status.success());
    assert!(
        std::str::from_utf8(&output.stdout)?.trim().starts_with('{'),
        "JSON output expected"
    );

    let mut xml = ckms_bin();
    xml.env(CKMS_CONF_ENV, &conf)
        .env("COSMIAN_KMS_CLI_FORMAT", "xml")
        .args(["opaque-object", "create", "--data", "x"]);
    let output = recover_cmd_logs(&mut xml);
    assert!(!output.status.success());
    assert!(
        std::str::from_utf8(&output.stderr)?
            .contains("Invalid output format: xml. Supported values are: json, text, quiet")
    );
    Ok(())
}
