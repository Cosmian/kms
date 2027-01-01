//! `ckms certificates list-expiring`: window, issuer and subject filters, paging errors.

use cosmian_kms_cli_actions::reexport::cosmian_kms_client::reexport::cosmian_kms_client_utils::certificate_utils::Algorithm;
use serde_json::Value;
use test_kms_server::start_default_test_kms_server;

use crate::{
    config::CKMS_CONF_ENV,
    error::result::CosmianResult,
    tests::{
        certificates::certify::{CertifyOp, certify},
        utils::{ckms_bin, owner_config, recover_cmd_logs},
    },
};

/// Run `ckms certificates list-expiring <args>`: the JSON output, or the error text.
fn list_expiring(conf: &str, args: &[&str]) -> Result<Value, String> {
    let mut cmd = ckms_bin();
    cmd.env(CKMS_CONF_ENV, conf)
        .args(["certificates", "list-expiring"])
        .args(args);
    let output = recover_cmd_logs(&mut cmd);
    if output.status.success() {
        let stdout = String::from_utf8_lossy(&output.stdout);
        // the JSON document starts at the first brace (log lines may precede it)
        let json = &stdout[stdout.find('{').ok_or("no JSON document in the output")?..];
        serde_json::from_str(json).map_err(|e| e.to_string())
    } else {
        Err(String::from_utf8_lossy(&output.stderr).into_owned())
    }
}

fn uids(page: &Value) -> Vec<&str> {
    page["certificates"]
        .as_array()
        .expect("certificates")
        .iter()
        .map(|c| c["uid"].as_str().expect("uid"))
        .collect()
}

fn certify_leaf(conf: &str, subject: &str, days: u32) -> CosmianResult<String> {
    certify(
        conf,
        CertifyOp {
            generate_keypair: true,
            algorithm: Some(Algorithm::NistP256),
            subject_name: Some(subject.to_owned()),
            days: Some(days),
            ..Default::default()
        },
    )
}

#[tokio::test]
async fn test_list_expiring_filters_by_window_and_subject() -> CosmianResult<()> {
    let ctx = start_default_test_kms_server().await;
    let conf = owner_config(ctx);
    let soon = certify_leaf(&conf, "CN=list-expiring-soon", 10)?;
    let later = certify_leaf(&conf, "CN=list-expiring-later", 200)?;

    let page = list_expiring(
        &conf,
        &["--days", "30", "--subject-contains", "list-expiring"],
    )
    .expect("list");
    assert_eq!(uids(&page), vec![soon.as_str()]);
    assert_eq!(page["total"], 1);
    assert_eq!(page["certificates"][0]["state"], "Active");
    assert_eq!(page["certificates"][0]["days_remaining"], 9);
    assert!(page.to_string().contains("CN=list-expiring-soon"));

    let page = list_expiring(
        &conf,
        &["--days", "365", "--subject-contains", "LIST-EXPIRING"],
    )
    .expect("list");
    assert_eq!(uids(&page), vec![soon.as_str(), later.as_str()]);

    let page = list_expiring(
        &conf,
        &[
            "--days",
            "365",
            "--subject-contains",
            "list-expiring",
            "--page-size",
            "1",
            "--page",
            "2",
        ],
    )
    .expect("list");
    assert_eq!(uids(&page), vec![later.as_str()]);
    assert_eq!(page["total"], 2);

    let page = list_expiring(&conf, &["--days", "365", "--issuer", "no-such-ca"]).expect("list");
    assert_eq!(page["total"], 0);
    Ok(())
}

#[tokio::test]
async fn test_list_expiring_rejects_invalid_paging() {
    let ctx = start_default_test_kms_server().await;
    let conf = owner_config(ctx);
    for args in [
        ["--page-size", "0"],
        ["--page", "0"],
        ["--page-size", "1001"],
    ] {
        let err = list_expiring(&conf, &args).unwrap_err();
        assert!(
            err.contains("page starts at 1 and page_size is between 1 and"),
            "{args:?}: {err}"
        );
    }
    let err = list_expiring(&conf, &["--days", "4294967295"]).unwrap_err();
    assert!(err.contains("out of range"), "{err}");
}
