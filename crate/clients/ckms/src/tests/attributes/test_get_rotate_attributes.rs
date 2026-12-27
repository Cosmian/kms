//! `ckms attributes get` reports the Rotate* attributes of a key (KMIP 2.1 §4.49-§4.54).
use tempfile::NamedTempFile;
use test_kms_server::start_default_test_kms_server;

use super::SUB_COMMAND;
use crate::{
    config::CKMS_CONF_ENV,
    error::{CosmianError, result::CosmianResult},
    tests::{
        symmetric::create_key::create_symmetric_key,
        utils::{ckms_bin, owner_config, recover_cmd_logs, run_ckms},
    },
};

/// Run `ckms attributes get --id <key_id> [--attribute <attr>]...` and return the JSON output file.
fn get_attributes(
    cli_conf_path: &str,
    key_id: &str,
    attributes: &[&str],
) -> CosmianResult<serde_json::Value> {
    let output_file = NamedTempFile::new()?.into_temp_path();
    let output_path = output_file.to_string_lossy().to_string();
    let mut cmd = ckms_bin();
    cmd.env(CKMS_CONF_ENV, cli_conf_path);
    cmd.arg(SUB_COMMAND)
        .args(["get", "--id", key_id, "--output-file", &output_path]);
    for attribute in attributes {
        cmd.args(["--attribute", attribute]);
    }
    let output = recover_cmd_logs(&mut cmd);
    if !output.status.success() {
        return Err(CosmianError::Default(
            std::str::from_utf8(&output.stderr)?.to_owned(),
        ));
    }
    Ok(serde_json::from_str(&std::fs::read_to_string(
        &output_file,
    )?)?)
}

/// The interval, offset and keyset name set on a key are returned by `attributes get`,
/// both when selected explicitly and when no attribute is selected.
#[tokio::test]
async fn test_get_reports_rotate_attributes() -> CosmianResult<()> {
    let ctx = start_default_test_kms_server().await;
    let conf = owner_config(ctx);

    let key_id = create_symmetric_key(&conf, &["rotate-attrs-key"])?;
    run_ckms(
        &conf,
        &[
            "sym",
            "keys",
            "set-rotation-policy",
            "--key-id",
            &key_id,
            "--interval",
            "86400",
            "--offset",
            "30",
            "--rotation-name",
            &key_id,
        ],
    )?;

    for selection in [&["RotateInterval", "RotateOffset", "RotateName"][..], &[]] {
        let json = get_attributes(&conf, &key_id, selection)?;
        assert_eq!(json["RotateInterval"], 86400, "{selection:?}: {json}");
        assert_eq!(json["RotateOffset"], 30, "{selection:?}: {json}");
        assert!(
            json["RotateName"].to_string().contains(&key_id),
            "{selection:?}: {json}"
        );
    }

    // a key without a rotation policy reports none of them
    let plain_id = create_symmetric_key(&conf, &[])?;
    let json = get_attributes(&conf, &plain_id, &["RotateInterval", "RotateName"])?;
    assert!(json.get("RotateInterval").is_none(), "{json}");
    assert!(json.get("RotateName").is_none(), "{json}");
    Ok(())
}
