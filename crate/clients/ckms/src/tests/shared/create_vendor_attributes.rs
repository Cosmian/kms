//! `--vendor-attribute` on the create commands and on `ckms attributes set`.

use test_kms_server::start_default_test_kms_server;
use uuid::Uuid;

use crate::{
    error::result::CosmianResult,
    tests::{
        symmetric::create_key::create_symmetric_key,
        utils::{
            extract_uids::{extract_locate_uids, extract_private_key},
            owner_config, run_ckms, run_ckms_expect_error,
        },
    },
};

/// An attribute name no other test of the shared server uses.
fn unique(prefix: &str) -> String {
    format!("{prefix}-{}", Uuid::new_v4().simple())
}

fn locate_with(conf: &str, filters: &[&str]) -> CosmianResult<Vec<String>> {
    let mut args = vec!["locate"];
    for filter in filters {
        args.extend(["--vendor-attribute", filter]);
    }
    Ok(extract_locate_uids(&run_ckms(conf, &args)?).unwrap_or_default())
}

#[tokio::test]
async fn test_create_symmetric_key_with_vendor_attributes() -> CosmianResult<()> {
    let ctx = start_default_test_kms_server().await;
    let conf = owner_config(ctx);
    let (text, integer, bytes) = (unique("dept"), unique("cost"), unique("raw"));
    let text_attr = format!("acme:{text}=text:finance");
    let integer_attr = format!("acme:{integer}=integer:7");
    let bytes_attr = format!("acme:{bytes}={}", hex::encode("raw"));

    let id = create_symmetric_key(
        &conf,
        &[
            "--vendor-attribute",
            &text_attr,
            "--vendor-attribute",
            &integer_attr,
            "--vendor-attribute",
            &bytes_attr,
        ],
    )?;
    let other = create_symmetric_key(&conf, &[])?;

    // each attribute is on the key, with its type, in the creation request itself
    for filter in [&text_attr, &integer_attr, &bytes_attr] {
        assert_eq!(locate_with(&conf, &[filter])?, vec![id.clone()], "{filter}");
    }
    assert_eq!(
        locate_with(&conf, &[&text_attr, &integer_attr, &bytes_attr])?,
        vec![id]
    );
    // the type is part of the match, and a key created without the flag carries none
    let wrong_type = format!("acme:{integer}=long-integer:7");
    assert_eq!(locate_with(&conf, &[&wrong_type])?, Vec::<String>::new());
    assert!(!locate_with(&conf, &[&text_attr])?.contains(&other));
    Ok(())
}

#[tokio::test]
async fn test_create_symmetric_key_from_bytes_with_vendor_attributes() -> CosmianResult<()> {
    let ctx = start_default_test_kms_server().await;
    let conf = owner_config(ctx);
    let name = unique("origin");
    let attr = format!("acme:{name}=text:imported");
    // `--bytes-b64` creates the key through Import, a different request than Create
    let id = create_symmetric_key(
        &conf,
        &[
            "--bytes-b64",
            "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
            "--vendor-attribute",
            &attr,
        ],
    )?;
    assert_eq!(locate_with(&conf, &[&attr])?, vec![id]);
    Ok(())
}

#[tokio::test]
async fn test_create_rsa_key_pair_with_vendor_attributes() -> CosmianResult<()> {
    let ctx = start_default_test_kms_server().await;
    let conf = owner_config(ctx);
    let name = unique("owner");
    let attr = format!("acme:{name}=text:alice");
    run_ckms(
        &conf,
        &["rsa", "keys", "create", "--vendor-attribute", &attr],
    )?;
    // both keys of the pair carry the attribute
    assert_eq!(locate_with(&conf, &[&attr])?.len(), 2);
    Ok(())
}

#[tokio::test]
async fn test_create_secret_data_with_vendor_attributes() -> CosmianResult<()> {
    let ctx = start_default_test_kms_server().await;
    let conf = owner_config(ctx);
    let name = unique("ticket");
    let attr = format!("acme:{name}=integer:42");
    run_ckms(
        &conf,
        &["secret-data", "create", "--vendor-attribute", &attr],
    )?;
    assert_eq!(locate_with(&conf, &[&attr])?.len(), 1);
    Ok(())
}

#[tokio::test]
async fn test_create_ec_key_pair_and_opaque_object_with_vendor_attributes() -> CosmianResult<()> {
    let ctx = start_default_test_kms_server().await;
    let conf = owner_config(ctx);
    let ec = format!("acme:{}=text:ec", unique("kind"));
    run_ckms(&conf, &["ec", "keys", "create", "--vendor-attribute", &ec])?;
    assert_eq!(locate_with(&conf, &[&ec])?.len(), 2);

    let opaque = format!("acme:{}=text:blob", unique("kind"));
    run_ckms(
        &conf,
        &[
            "opaque-object",
            "create",
            "--data",
            "opaque-bytes",
            "--vendor-attribute",
            &opaque,
        ],
    )?;
    assert_eq!(locate_with(&conf, &[&opaque])?.len(), 1);
    Ok(())
}

#[tokio::test]
async fn test_create_pqc_key_pair_with_vendor_attributes() -> CosmianResult<()> {
    let ctx = start_default_test_kms_server().await;
    let conf = owner_config(ctx);
    let attr = format!("acme:{}=text:pqc", unique("kind"));
    run_ckms(
        &conf,
        &[
            "pqc",
            "keys",
            "create",
            "--algorithm",
            "ml-kem-512",
            "--vendor-attribute",
            &attr,
        ],
    )?;
    assert_eq!(locate_with(&conf, &[&attr])?.len(), 2);
    Ok(())
}

#[cfg(feature = "non-fips")]
#[tokio::test]
async fn test_create_covercrypt_keys_with_vendor_attributes() -> CosmianResult<()> {
    let ctx = start_default_test_kms_server().await;
    let conf = owner_config(ctx);
    let pair_attr = format!("acme:{}=text:master", unique("kind"));
    let stdout = run_ckms(
        &conf,
        &[
            "cc",
            "keys",
            "create-master-key-pair",
            "--specification",
            "../../../test_data/access_structure_specifications.json",
            "--vendor-attribute",
            &pair_attr,
        ],
    )?;
    assert_eq!(locate_with(&conf, &[&pair_attr])?.len(), 2);

    let master_private = extract_private_key(&stdout)
        .ok_or_else(|| crate::error::CosmianError::Default("missing private key id".to_owned()))?;
    let user_attr = format!("acme:{}=text:user", unique("kind"));
    run_ckms(
        &conf,
        &[
            "cc",
            "keys",
            "create-user-key",
            master_private,
            "(Department::MKG || Department::FIN) && Security Level::Top Secret",
            "--vendor-attribute",
            &user_attr,
        ],
    )?;
    // only the user key carries it, not the master key it derives from
    assert_eq!(locate_with(&conf, &[&user_attr])?.len(), 1);
    Ok(())
}

#[cfg(feature = "non-fips")]
#[tokio::test]
async fn test_create_fpe_key_with_vendor_attributes() -> CosmianResult<()> {
    let ctx = start_default_test_kms_server().await;
    let conf = owner_config(ctx);
    let attr = format!("acme:{}=text:fpe", unique("kind"));
    run_ckms(
        &conf,
        &["fpe", "keys", "create", "--vendor-attribute", &attr],
    )?;
    assert_eq!(locate_with(&conf, &[&attr])?.len(), 1);
    Ok(())
}

#[cfg(all(feature = "non-fips", not(target_os = "windows")))]
#[tokio::test]
async fn test_create_pgp_key_with_vendor_attributes() -> CosmianResult<()> {
    let ctx = start_default_test_kms_server().await;
    let conf = owner_config(ctx);
    let attr = format!("acme:{}=text:pgp", unique("kind"));
    run_ckms(
        &conf,
        &[
            "pgp",
            "keys",
            "create",
            "--algorithm",
            "ed25519",
            "--vendor-attribute",
            &attr,
        ],
    )?;
    assert_eq!(locate_with(&conf, &[&attr])?.len(), 1);
    Ok(())
}

#[tokio::test]
async fn test_modify_and_delete_vendor_attributes() -> CosmianResult<()> {
    let ctx = start_default_test_kms_server().await;
    let conf = owner_config(ctx);
    let name = unique("stage");
    let (one, two) = (
        format!("acme:{name}=text:one"),
        format!("acme:{name}=text:two"),
    );
    let id = create_symmetric_key(&conf, &["--vendor-attribute", &one])?;

    run_ckms(
        &conf,
        &[
            "attributes",
            "modify",
            "--id",
            &id,
            "--vendor-attribute",
            &two,
        ],
    )?;
    assert_eq!(locate_with(&conf, &[&two])?, vec![id.clone()]);
    assert_eq!(locate_with(&conf, &[&one])?, Vec::<String>::new());

    run_ckms(
        &conf,
        &[
            "attributes",
            "delete",
            "--id",
            &id,
            "--vendor-attribute",
            &two,
        ],
    )?;
    assert_eq!(locate_with(&conf, &[&two])?, Vec::<String>::new());
    Ok(())
}

#[tokio::test]
async fn test_set_several_vendor_attributes_in_one_call() -> CosmianResult<()> {
    let ctx = start_default_test_kms_server().await;
    let conf = owner_config(ctx);
    let (first, second, legacy) = (unique("a"), unique("b"), unique("c"));
    let first_attr = format!("acme:{first}=text:one");
    let second_attr = format!("acme:{second}=boolean:true");
    let id = create_symmetric_key(&conf, &[])?;
    run_ckms(
        &conf,
        &[
            "attributes",
            "set",
            "--id",
            &id,
            "--vendor-attribute",
            &first_attr,
            "--vendor-attribute",
            &second_attr,
            // the long form still works in the same call
            "--vendor-identification",
            "acme",
            "-n",
            &legacy,
            "--attribute-type",
            "integer",
            "--attribute-value",
            "3",
        ],
    )?;
    let legacy_attr = format!("acme:{legacy}=integer:3");
    assert_eq!(
        locate_with(&conf, &[&first_attr, &second_attr, &legacy_attr])?,
        vec![id]
    );
    Ok(())
}

#[tokio::test]
async fn test_vendor_attribute_flag_errors() -> CosmianResult<()> {
    let ctx = start_default_test_kms_server().await;
    let conf = owner_config(ctx);
    let id = create_symmetric_key(&conf, &[])?;

    // malformed values are refused by the CLI, on every command that takes the flag
    for (attr, expected) in [
        ("acme:x", "expected VENDOR:NAME=[TYPE:]VALUE"),
        (":x=text:1", "expected VENDOR:NAME=[TYPE:]VALUE"),
        ("acme:x=nope:1", "nope"),
        ("acme:x=integer:abc", "not a valid integer value"),
        ("acme:x=integer:2147483648", "integer"),
        ("acme:x=abc", "not a valid bytes value"),
    ] {
        for args in [
            vec!["sym", "keys", "create", "--vendor-attribute", attr],
            vec!["attributes", "set", "--id", &id, "--vendor-attribute", attr],
        ] {
            let stderr = run_ckms_expect_error(&conf, &args)?;
            assert!(stderr.contains(expected), "{args:?}: {stderr}");
        }
    }

    // the server owns the `y` vendor and refuses it in a creation request
    let stderr = run_ckms_expect_error(
        &conf,
        &["sym", "keys", "create", "--vendor-attribute", "y:id=text:1"],
    )?;
    assert!(stderr.contains("server-owned"), "{stderr}");
    Ok(())
}
