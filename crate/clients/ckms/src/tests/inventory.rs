use std::time::{SystemTime, UNIX_EPOCH};

use tempfile::TempDir;
use test_kms_server::start_default_test_kms_server;
#[cfg(feature = "non-fips")]
use test_kms_server::start_default_test_kms_server_with_multi_crypto_officer_users;

#[cfg(feature = "non-fips")]
use crate::tests::utils::load_client_config;
use crate::{
    error::result::CosmianResult,
    tests::{
        symmetric::create_key::create_symmetric_key,
        utils::{owner_config, run_ckms, run_ckms_expect_error},
    },
};

fn unique_tag(prefix: &str) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    format!("{prefix}-{nanos}")
}

/// The `cryptographic-asset` components that are keys or certificates, not algorithms.
fn assets(cbom: &serde_json::Value) -> Vec<&serde_json::Value> {
    cbom["components"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|c| c["cryptoProperties"]["assetType"] != "algorithm")
        .collect()
}

fn property<'a>(component: &'a serde_json::Value, name: &str) -> Option<&'a str> {
    component["properties"]
        .as_array()?
        .iter()
        .find(|p| p["name"] == name)
        .and_then(|p| p["value"].as_str())
}

#[tokio::test]
async fn test_inventory_cbom_refuses_comma_in_tag() -> CosmianResult<()> {
    let ctx = start_default_test_kms_server().await;
    let conf = owner_config(ctx);
    let err = run_ckms_expect_error(&conf, &["inventory", "cbom", "--tag", "a,b"])?;
    assert!(err.contains("cannot contain a comma"), "{err}");
    Ok(())
}

#[tokio::test]
async fn test_inventory_cbom_follows_pages() -> CosmianResult<()> {
    use cosmian_kms_cli_actions::reexport::cosmian_kms_client::CbomRequest;

    let ctx = start_default_test_kms_server().await;
    let conf = owner_config(ctx);
    let tag = unique_tag("cbom-pages");
    for _ in 0..3 {
        create_symmetric_key(&conf, &["--tag", &tag])?;
    }
    let cbom = ctx
        .get_owner_client()
        .cbom(&CbomRequest {
            tags: Some(tag),
            limit: Some(1),
            ..CbomRequest::default()
        })
        .await?;
    assert_eq!(assets(&cbom).len(), 3, "{cbom}");
    let properties = cbom["metadata"]["properties"].to_string();
    assert!(
        !properties.contains("cosmian:cbom-next-offset"),
        "{properties}"
    );
    Ok(())
}

#[tokio::test]
async fn test_inventory_cbom_flags_and_filters() -> CosmianResult<()> {
    let ctx = start_default_test_kms_server().await;
    let conf = owner_config(ctx);
    let tag = unique_tag("cbom");
    let aes_128 = create_symmetric_key(&conf, &["--number-of-bits", "128", "--tag", &tag])?;
    let aes_256 = create_symmetric_key(&conf, &["--number-of-bits", "256", "--tag", &tag])?;

    let stdout = run_ckms(&conf, &["inventory", "cbom", "--tag", &tag])?;
    let cbom: serde_json::Value = serde_json::from_str(&stdout)?;
    assert_eq!(cbom["bomFormat"], "CycloneDX");
    assert_eq!(cbom["specVersion"], "1.6");
    let listed = assets(&cbom);
    assert_eq!(listed.len(), 2, "{stdout}");
    for (uid, flagged) in [(&aes_128, "true"), (&aes_256, "false")] {
        let asset = listed
            .iter()
            .find(|a| a["bom-ref"] == format!("asset-{uid}"))
            .unwrap_or_else(|| panic!("{uid} is missing from the CBOM"));
        assert_eq!(property(asset, "cosmian:quantum-vulnerable"), Some(flagged));
        assert_eq!(property(asset, "cosmian:tag"), Some(tag.as_str()));
        assert_eq!(property(asset, "cosmian:hsm-resident"), Some("false"));
    }
    assert!(!stdout.contains("keyMaterial") && !stdout.contains("KeyMaterial"));

    // a state filter that matches nothing, then the file output
    let none = run_ckms(
        &conf,
        &["inventory", "cbom", "--tag", &tag, "--state", "Destroyed"],
    )?;
    assert_eq!(assets(&serde_json::from_str(&none)?).len(), 0);
    let dir = TempDir::new()?;
    let path = dir.path().join("cbom.json");
    let path_str = path.to_string_lossy().into_owned();
    run_ckms(
        &conf,
        &[
            "inventory",
            "cbom",
            "--tag",
            &tag,
            "--output-file",
            &path_str,
        ],
    )?;
    let written: serde_json::Value = serde_json::from_slice(&std::fs::read(&path)?)?;
    assert_eq!(assets(&written).len(), 2);

    // --owner: another owner is refused to a caller that is not a Crypto Officer
    let stderr = run_ckms_expect_error(
        &conf,
        &["inventory", "cbom", "--owner", "somebody.else@acme.com"],
    )?;
    assert!(stderr.contains("Crypto Officer"), "{stderr}");

    let stderr = run_ckms_expect_error(&conf, &["inventory", "cbom", "--state", "Bogus"])?;
    assert!(stderr.contains("unknown state"), "{stderr}");
    Ok(())
}

#[cfg(feature = "non-fips")]
#[tokio::test]
async fn test_inventory_cbom_requires_the_crypto_officer_role() -> CosmianResult<()> {
    let ctx = start_default_test_kms_server_with_multi_crypto_officer_users().await;
    let officer = load_client_config("cert_owner.toml", ctx);
    let user = load_client_config("cert_user.toml", ctx);

    let stderr = run_ckms_expect_error(&user, &["inventory", "cbom"])?;
    assert!(stderr.contains("Crypto Officer"), "{stderr}");
    let cbom: serde_json::Value =
        serde_json::from_str(&run_ckms(&officer, &["inventory", "cbom"])?)?;
    assert_eq!(cbom["bomFormat"], "CycloneDX");

    // --owner narrows the officer's export to one owner's objects
    let nobody = run_ckms(
        &officer,
        &["inventory", "cbom", "--owner", "nobody@example.com"],
    )?;
    assert_eq!(assets(&serde_json::from_str(&nobody)?).len(), 0);
    Ok(())
}
