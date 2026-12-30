use cosmian_kms_cli_actions::reexport::cosmian_kmip::kmip_2_1::extra::tagging::SYSTEM_TAG_SYMMETRIC_KEY;
// CoverCrypt and EC key tests are non-FIPS.
#[cfg(feature = "non-fips")]
use cosmian_kms_cli_actions::reexport::cosmian_kmip::kmip_2_1::extra::tagging::{
    SYSTEM_TAG_COVER_CRYPT_USER_KEY, SYSTEM_TAG_PRIVATE_KEY, SYSTEM_TAG_PUBLIC_KEY,
};
#[cfg(feature = "non-fips")]
use cosmian_logger::log_init;
use test_kms_server::start_default_test_kms_server_with_cert_auth;
use uuid::Uuid;

#[cfg(feature = "non-fips")]
use crate::tests::elliptic_curve::create_key_pair::create_ec_key_pair;
#[cfg(feature = "non-fips")]
use crate::tests::{
    access::{grant_access, revoke_access},
    cover_crypt::{
        master_key_pair::create_cc_master_key_pair,
        user_decryption_keys::create_user_decryption_key,
    },
};
use crate::{
    config::CKMS_CONF_ENV,
    error::{CosmianError, result::CosmianResult},
    tests::{
        symmetric::create_key::create_symmetric_key,
        utils::{
            ckms_bin, extract_uids::extract_locate_uids, load_client_config, recover_cmd_logs,
            run_ckms_expect_error,
        },
    },
};

pub(crate) fn locate(
    cli_conf_path: &str,
    tags: Option<&[&str]>,
    algorithm: Option<&str>,
    cryptographic_length: Option<usize>,
    key_format_type: Option<&str>,
) -> CosmianResult<Vec<String>> {
    let mut args: Vec<String> = vec![];
    if let Some(tags) = tags {
        for tag in tags {
            args.push("--tag".to_owned());
            args.push((*tag).to_owned());
        }
    }
    if let Some(algorithm) = algorithm {
        args.push("--algorithm".to_owned());
        args.push(algorithm.to_owned());
    }
    if let Some(cryptographic_length) = cryptographic_length {
        args.push("--cryptographic-length".to_owned());
        args.push(cryptographic_length.to_string());
    }
    if let Some(key_format_type) = key_format_type {
        args.push("--key-format-type".to_owned());
        args.push(key_format_type.to_owned());
    }

    let mut cmd = ckms_bin();
    cmd.env(CKMS_CONF_ENV, cli_conf_path);

    cmd.arg("locate").args(args);
    let output = recover_cmd_logs(&mut cmd);
    if output.status.success() {
        let uids = extract_locate_uids(std::str::from_utf8(&output.stdout)?);
        return Ok(uids.unwrap_or_default());
    }
    Err(CosmianError::Default(
        std::str::from_utf8(&output.stderr)?.to_owned(),
    ))
}

#[cfg(feature = "non-fips")]
#[tokio::test]
pub(crate) async fn test_locate_cover_crypt() -> CosmianResult<()> {
    log_init(option_env!("RUST_LOG"));

    // init the test server
    let ctx = start_default_test_kms_server_with_cert_auth().await;
    let owner_client_conf_path = load_client_config("cert_owner.toml", ctx);

    // generate a new master key pair
    let (master_private_key_id, master_public_key_id) = create_cc_master_key_pair(
        &owner_client_conf_path,
        "--specification",
        "../../../test_data/access_structure_specifications.json",
        &["test_cc"],
        false,
    )?;

    // Locate with Tags
    let ids = locate(
        &owner_client_conf_path,
        Some(&["test_cc"]),
        None,
        None,
        None,
    )?;
    assert_eq!(ids.len(), 2);
    assert!(ids.contains(&master_private_key_id));
    assert!(ids.contains(&master_public_key_id));

    // Locate with cryptographic algorithm (CLI expects lowercase names)
    let ids = locate(
        &owner_client_conf_path,
        Some(&["test_cc"]),
        Some("coVerCRypt"),
        None,
        None,
    )?;
    assert_eq!(ids.len(), 2);
    assert!(ids.contains(&master_private_key_id));
    assert!(ids.contains(&master_public_key_id));

    // locate using the key format type
    let ids = locate(
        &owner_client_conf_path,
        Some(&["test_cc"]),
        None,
        None,
        Some("CoverCryptSecretKey"),
    )?;
    assert_eq!(ids.len(), 1);
    assert!(ids.contains(&master_private_key_id));
    let ids = locate(
        &owner_client_conf_path,
        Some(&["test_cc"]),
        None,
        None,
        Some("CoverCRyptPUBLIcKey"),
    )?;
    assert_eq!(ids.len(), 1);
    assert!(ids.contains(&master_public_key_id));

    // locate using tags and cryptographic algorithm and key format type
    let ids = locate(
        &owner_client_conf_path,
        Some(&["test_cc"]),
        Some("CoverCrypt"),
        None,
        Some("CoverCryptSecretKey"),
    )?;
    assert_eq!(ids.len(), 1);
    assert!(ids.contains(&master_private_key_id));

    // generate a user key
    let user_key_id = create_user_decryption_key(
        &owner_client_conf_path,
        &master_private_key_id,
        "(Department::MKG || Department::FIN) && Security Level::Top Secret",
        &["test_cc", "another_tag"],
        false,
    )?;
    // Locate with Tags
    let ids = locate(
        &owner_client_conf_path,
        Some(&["test_cc"]),
        None,
        None,
        None,
    )?;
    assert_eq!(ids.len(), 3);
    assert!(ids.contains(&master_private_key_id));
    assert!(ids.contains(&master_public_key_id));
    assert!(ids.contains(&user_key_id));

    // locate using tags and cryptographic algorithm and key format type
    let ids = locate(
        &owner_client_conf_path,
        Some(&["test_cc"]),
        Some("CoverCrypt"),
        None,
        Some("CoverCryptSecretKey"),
    )?;
    assert_eq!(ids.len(), 2);
    assert!(ids.contains(&master_private_key_id));
    assert!(ids.contains(&user_key_id));
    let ids = locate(
        &owner_client_conf_path,
        Some(&["test_cc", "another_tag"]),
        Some("CoverCrypt"),
        None,
        Some("CoverCryptSecretKey"),
    )?;
    assert_eq!(ids.len(), 1);
    assert!(ids.contains(&user_key_id));

    // test using system Tags
    let ids = locate(
        &owner_client_conf_path,
        Some(&["test_cc", SYSTEM_TAG_COVER_CRYPT_USER_KEY]),
        None,
        None,
        None,
    )?;
    assert_eq!(ids.len(), 1);
    assert!(ids.contains(&user_key_id));
    let ids = locate(
        &owner_client_conf_path,
        Some(&["test_cc", SYSTEM_TAG_PRIVATE_KEY]),
        None,
        None,
        None,
    )?;
    assert_eq!(ids.len(), 1);
    assert!(ids.contains(&master_private_key_id));
    let ids = locate(
        &owner_client_conf_path,
        Some(&["test_cc", SYSTEM_TAG_PUBLIC_KEY]),
        None,
        None,
        None,
    )?;
    assert_eq!(ids.len(), 1);
    assert!(ids.contains(&master_public_key_id));

    Ok(())
}

#[cfg(feature = "non-fips")]
#[tokio::test]
pub(crate) async fn test_locate_elliptic_curve() -> CosmianResult<()> {
    log_init(option_env!("RUST_LOG"));
    // init the test server
    let ctx = start_default_test_kms_server_with_cert_auth().await;
    let owner_client_conf_path = load_client_config("cert_owner.toml", ctx);

    // generate a new key pair
    let (private_key_id, public_key_id) =
        create_ec_key_pair(&owner_client_conf_path, "nist-p256", &["test_ec"], false)?;

    // Locate with Tags
    let ids = locate(
        &owner_client_conf_path,
        Some(&["test_ec"]),
        None,
        None,
        None,
    )?;
    assert_eq!(ids.len(), 2);
    assert!(ids.contains(&private_key_id));
    assert!(ids.contains(&public_key_id));

    // Locate with cryptographic algorithm
    // this should be case insensitive
    let ids = locate(
        &owner_client_conf_path,
        Some(&["test_ec"]),
        Some("EC"),
        None,
        None,
    )?;
    assert_eq!(ids.len(), 2);
    assert!(ids.contains(&private_key_id));
    assert!(ids.contains(&public_key_id));

    // locate using the key format type
    let ids = locate(
        &owner_client_conf_path,
        Some(&["test_ec"]),
        None,
        None,
        Some("TransparentECPrivateKey"),
    )?;
    assert_eq!(ids.len(), 1);
    assert!(ids.contains(&private_key_id));
    let ids = locate(
        &owner_client_conf_path,
        Some(&["test_ec"]),
        None,
        None,
        Some("TransparentECPublicKey"),
    )?;
    assert_eq!(ids.len(), 1);
    assert!(ids.contains(&public_key_id));

    // locate using tags and cryptographic algorithm and key format type
    let ids = locate(
        &owner_client_conf_path,
        Some(&["test_ec"]),
        Some("eC"),
        None,
        Some("TransparentECPrivateKey"),
    )?;
    assert_eq!(ids.len(), 1);
    assert!(ids.contains(&private_key_id));

    // test using system Tags
    let ids = locate(
        &owner_client_conf_path,
        Some(&["test_ec", SYSTEM_TAG_PRIVATE_KEY]),
        None,
        None,
        None,
    )?;
    assert_eq!(ids.len(), 1);
    assert!(ids.contains(&private_key_id));
    let ids = locate(
        &owner_client_conf_path,
        Some(&["test_ec", SYSTEM_TAG_PUBLIC_KEY]),
        None,
        None,
        None,
    )?;
    assert_eq!(ids.len(), 1);
    assert!(ids.contains(&public_key_id));

    Ok(())
}

#[tokio::test]
pub(crate) async fn test_locate_symmetric_key() -> CosmianResult<()> {
    // init the test server
    let ctx = start_default_test_kms_server_with_cert_auth().await;
    let owner_client_conf_path = load_client_config("cert_owner.toml", ctx);

    // generate a new key
    let key_id = create_symmetric_key(&owner_client_conf_path, &["--tag", "test_sym"])?;

    // Locate with Tags
    let ids = locate(
        &owner_client_conf_path,
        Some(&["test_sym"]),
        None,
        None,
        None,
    )?;
    assert_eq!(ids.len(), 1);
    assert!(ids.contains(&key_id));

    // Locate with cryptographic algorithm
    // this should be case insensitive
    let ids = locate(
        &owner_client_conf_path,
        Some(&["test_sym"]),
        Some("aes"),
        None,
        None,
    )?;
    assert_eq!(ids.len(), 1);
    assert!(ids.contains(&key_id));

    // locate using the key format type
    let ids = locate(
        &owner_client_conf_path,
        Some(&["test_sym"]),
        None,
        None,
        Some("TransparentSymmetricKey"),
    )?;
    assert_eq!(ids.len(), 1);
    assert!(ids.contains(&key_id));

    // locate using tags and cryptographic algorithm and key format type
    let ids = locate(
        &owner_client_conf_path,
        Some(&["test_sym"]),
        Some("aes"),
        None,
        Some("TransparentSymmetricKey"),
    )?;
    assert_eq!(ids.len(), 1);
    assert!(ids.contains(&key_id));

    // test using system Tags
    let ids = locate(
        &owner_client_conf_path,
        Some(&["test_sym", SYSTEM_TAG_SYMMETRIC_KEY]),
        None,
        None,
        None,
    )?;
    assert_eq!(ids.len(), 1);
    assert!(ids.contains(&key_id));

    Ok(())
}

/// Run `ckms locate <args>` and return the located UIDs and the stderr text.
fn locate_page(cli_conf_path: &str, args: &[&str]) -> CosmianResult<(Vec<String>, String)> {
    let mut cmd = ckms_bin();
    cmd.env(CKMS_CONF_ENV, cli_conf_path)
        .arg("locate")
        .args(args);
    let output = recover_cmd_logs(&mut cmd);
    let stderr = std::str::from_utf8(&output.stderr)?.to_owned();
    if !output.status.success() {
        return Err(CosmianError::Default(stderr));
    }
    let uids = extract_locate_uids(std::str::from_utf8(&output.stdout)?).unwrap_or_default();
    Ok((uids, stderr))
}

#[tokio::test]
pub(crate) async fn test_locate_maximum_and_offset_items() -> CosmianResult<()> {
    const HINT: &str = "More objects may match";
    let ctx = start_default_test_kms_server_with_cert_auth().await;
    let conf = load_client_config("cert_owner.toml", ctx);
    // a tag unique to this test: the server is shared with other tests
    let tag = format!("paging-{}", Uuid::new_v4().simple());
    let mut keys = vec![
        create_symmetric_key(&conf, &["--tag", &tag])?,
        create_symmetric_key(&conf, &["--tag", &tag])?,
        create_symmetric_key(&conf, &["--tag", &tag])?,
    ];
    keys.sort();

    // first page: full, and no total from the server, so the next offset is suggested
    let (first, stderr) = locate_page(&conf, &["--tag", &tag, "--maximum-items", "2"])?;
    assert_eq!(first.len(), 2, "{first:?}");
    assert!(
        stderr.contains(HINT) && stderr.contains("--offset-items 2"),
        "{stderr}"
    );

    // second page: the remaining key, no hint
    let (second, stderr) = locate_page(
        &conf,
        &["--tag", &tag, "--maximum-items", "2", "--offset-items", "2"],
    )?;
    assert_eq!(second.len(), 1, "{second:?}");
    assert!(!stderr.contains(HINT), "{stderr}");
    let mut union = [first, second].concat();
    union.sort();
    assert_eq!(union, keys, "pages must be disjoint and cover every key");

    // an offset at the end of the matches finds nothing
    let (past_end, stderr) = locate_page(&conf, &["--tag", &tag, "--offset-items", "3"])?;
    assert!(past_end.is_empty(), "{past_end:?}");
    assert!(!stderr.contains(HINT), "{stderr}");

    // no paging flag, or a limit above the server cap: every key and the server total, no hint
    for args in [
        vec!["--tag", &tag],
        vec!["--tag", &tag, "--maximum-items", "5000"],
    ] {
        let (mut all, stderr) = locate_page(&conf, &args)?;
        all.sort();
        assert_eq!(all, keys, "{args:?}");
        assert!(!stderr.contains(HINT), "{args:?}: {stderr}");
    }

    // a page holding exactly the remaining keys still gets the hint: the server sends no total
    let (exact, stderr) = locate_page(&conf, &["--tag", &tag, "--maximum-items", "3"])?;
    assert_eq!(exact.len(), 3, "{exact:?}");
    assert!(stderr.contains("--offset-items 3"), "{stderr}");

    // values the client rejects before sending anything
    for (flag, value) in [
        ("--maximum-items", "0"),
        ("--maximum-items", "-1"),
        ("--maximum-items", "abc"),
        ("--maximum-items", "2147483648"),
        ("--offset-items", "-1"),
    ] {
        let flag_value = format!("{flag}={value}");
        let err = run_ckms_expect_error(&conf, &["locate", "--tag", &tag, &flag_value])?;
        assert!(err.contains(flag), "{flag_value}: {err}");
    }

    // the server bounds the offset and its error reaches the user
    let err = run_ckms_expect_error(
        &conf,
        &["locate", "--tag", &tag, "--offset-items", "1000001"],
    )?;
    assert!(err.contains("OffsetItems exceeds"), "{err}");

    Ok(())
}

#[cfg(feature = "non-fips")]
#[tokio::test]
pub(crate) async fn test_locate_grant() -> CosmianResult<()> {
    // init the test server
    let ctx = start_default_test_kms_server_with_cert_auth().await;
    let owner_client_conf_path = load_client_config("cert_owner.toml", ctx);
    let user_client_conf_path = load_client_config("cert_user.toml", ctx);

    // generate a new master key pair
    let (master_private_key_id, master_public_key_id) = create_cc_master_key_pair(
        &owner_client_conf_path,
        "--specification",
        "../../../test_data/access_structure_specifications.json",
        &["test_grant"],
        false,
    )?;

    // Locate with Tags
    let ids = locate(
        &owner_client_conf_path,
        Some(&["test_grant"]),
        None,
        None,
        None,
    )?;
    assert_eq!(ids.len(), 2);
    assert!(ids.contains(&master_private_key_id));
    assert!(ids.contains(&master_public_key_id));

    // Locate with cryptographic algorithm
    // this should be case insensitive
    let ids = locate(
        &owner_client_conf_path,
        Some(&["test_grant"]),
        Some("coVerCRypt"),
        None,
        None,
    )?;
    assert_eq!(ids.len(), 2);
    assert!(ids.contains(&master_private_key_id));
    assert!(ids.contains(&master_public_key_id));

    // generate a user key
    let user_key_id = create_user_decryption_key(
        &owner_client_conf_path,
        &master_private_key_id,
        "(Department::MKG || Department::FIN) && Security Level::Top Secret",
        &["test_grant", "another_tag"],
        false,
    )?;
    // Locate with Tags
    let ids = locate(
        &owner_client_conf_path,
        Some(&["test_grant"]),
        None,
        None,
        None,
    )?;
    assert_eq!(ids.len(), 3);
    assert!(ids.contains(&master_private_key_id));
    assert!(ids.contains(&master_public_key_id));
    assert!(ids.contains(&user_key_id));

    // the user should not be able to locate anything
    let ids = locate(
        &user_client_conf_path,
        Some(&["test_grant"]),
        None,
        None,
        None,
    )?;
    assert_eq!(ids.len(), 0);

    // Grant access to the user decryption key
    grant_access(
        &owner_client_conf_path,
        Some(&user_key_id),
        "user.client@acme.com",
        &["encrypt"],
    )?;

    // The user should be able to locate the user key and only that one
    let ids = locate(
        &user_client_conf_path,
        Some(&["test_grant"]),
        None,
        None,
        None,
    )?;
    assert_eq!(ids.len(), 1);
    assert!(ids.contains(&user_key_id));

    // revoke the access
    revoke_access(
        &owner_client_conf_path,
        Some(&user_key_id),
        "user.client@acme.com",
        &["encrypt"],
    )?;

    // the user should no more be able to locate the key
    let ids = locate(
        &user_client_conf_path,
        Some(&["test_grant"]),
        None,
        None,
        None,
    )?;
    assert_eq!(ids.len(), 0);

    Ok(())
}
