//! `ckms locate --vendor-attribute` and `--date-range`.

use test_kms_server::start_default_test_kms_server;
use uuid::Uuid;

use crate::{
    error::result::CosmianResult,
    tests::{
        symmetric::create_key::create_symmetric_key,
        utils::{extract_uids::extract_locate_uids, owner_config, run_ckms, run_ckms_expect_error},
    },
};

fn locate_with(conf: &str, args: &[&str]) -> CosmianResult<Vec<String>> {
    let mut all = vec!["locate"];
    all.extend_from_slice(args);
    Ok(extract_locate_uids(&run_ckms(conf, &all)?).unwrap_or_default())
}

fn set_vendor_attribute(
    conf: &str,
    id: &str,
    name: &str,
    attribute_type: &str,
    value: &str,
) -> CosmianResult<()> {
    run_ckms(
        conf,
        &[
            "attributes",
            "set",
            "--id",
            id,
            "--vendor-identification",
            "acme",
            "-n",
            name,
            "--attribute-type",
            attribute_type,
            "--attribute-value",
            value,
        ],
    )?;
    Ok(())
}

#[tokio::test]
async fn test_locate_by_vendor_attributes() -> CosmianResult<()> {
    let ctx = start_default_test_kms_server().await;
    let conf = owner_config(ctx);
    // names unique to this test: the server is shared with other tests
    let name = format!("env-{}", Uuid::new_v4().simple());
    let other = format!("team-{}", Uuid::new_v4().simple());

    let prod_blue = create_symmetric_key(&conf, &[])?;
    set_vendor_attribute(&conf, &prod_blue, &name, "bytes", &hex::encode("prod"))?;
    set_vendor_attribute(&conf, &prod_blue, &other, "bytes", &hex::encode("blue"))?;
    let prod_red = create_symmetric_key(&conf, &[])?;
    set_vendor_attribute(&conf, &prod_red, &name, "bytes", &hex::encode("prod"))?;
    set_vendor_attribute(&conf, &prod_red, &other, "bytes", &hex::encode("red"))?;
    let dev = create_symmetric_key(&conf, &[])?;
    set_vendor_attribute(&conf, &dev, &name, "bytes", &hex::encode("dev"))?;

    let prod = format!("acme:{name}={}", hex::encode("prod"));
    let mut ids = locate_with(&conf, &["--vendor-attribute", &prod])?;
    ids.sort();
    let mut expected = vec![prod_blue.clone(), prod_red];
    expected.sort();
    assert_eq!(ids, expected);

    // every requested attribute must match
    let blue = format!("acme:{other}={}", hex::encode("blue"));
    assert_eq!(
        locate_with(
            &conf,
            &["--vendor-attribute", &prod, "--vendor-attribute", &blue]
        )?,
        vec![prod_blue]
    );

    // a value nobody carries
    let absent = format!("acme:{name}={}", hex::encode("staging"));
    assert_eq!(
        locate_with(&conf, &["--vendor-attribute", &absent])?,
        Vec::<String>::new()
    );
    Ok(())
}

/// The value type is part of the match: a text or integer attribute is only found with its type.
#[tokio::test]
async fn test_locate_by_typed_vendor_attributes() -> CosmianResult<()> {
    let ctx = start_default_test_kms_server().await;
    let conf = owner_config(ctx);
    let name = format!("env-{}", Uuid::new_v4().simple());
    let cost = format!("cost-{}", Uuid::new_v4().simple());

    let a = create_symmetric_key(&conf, &[])?;
    set_vendor_attribute(&conf, &a, &name, "text", "prod")?;
    set_vendor_attribute(&conf, &a, &cost, "integer", "45")?;
    let b = create_symmetric_key(&conf, &[])?;
    set_vendor_attribute(&conf, &b, &name, "text", "dev")?;

    for (filters, expected) in [
        (vec![format!("acme:{name}=text:prod")], vec![a.clone()]),
        (vec![format!("acme:{name}=TEXT:prod")], vec![a.clone()]),
        (vec![format!("acme:{cost}=integer:45")], vec![a.clone()]),
        (vec![format!("acme:{cost}=long-integer:45")], vec![]),
        (vec![format!("acme:{name}={}", hex::encode("prod"))], vec![]),
        (
            vec![
                format!("acme:{name}=text:prod"),
                format!("acme:{cost}=integer:45"),
            ],
            vec![a.clone()],
        ),
    ] {
        let mut args = Vec::new();
        for filter in &filters {
            args.extend(["--vendor-attribute", filter.as_str()]);
        }
        assert_eq!(locate_with(&conf, &args)?, expected, "{filters:?}");
    }

    // an empty byte string is a valid value that must survive the JSON TTLV round trip
    let empty = format!("empty-{}", Uuid::new_v4().simple());
    set_vendor_attribute(&conf, &b, &empty, "bytes", "")?;
    for filter in [format!("acme:{empty}="), format!("acme:{empty}=bytes:")] {
        assert_eq!(
            locate_with(&conf, &["--vendor-attribute", &filter])?,
            vec![b.clone()],
            "{filter}"
        );
    }

    for (attribute_type, value, expected) in [
        ("integer", "abc", "is not a valid integer value"),
        ("float", "1", "float"),
    ] {
        let stderr = run_ckms_expect_error(
            &conf,
            &[
                "attributes",
                "set",
                "--id",
                &a,
                "-v",
                "acme",
                "-n",
                &format!("{cost}2"),
                "--attribute-type",
                attribute_type,
                "--attribute-value",
                value,
            ],
        )?;
        assert!(
            stderr.contains(expected),
            "{attribute_type}={value}: expected '{expected}' in: {stderr}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn test_locate_by_date_range() -> CosmianResult<()> {
    let ctx = start_default_test_kms_server().await;
    let conf = owner_config(ctx);
    // a distinctive activation date no other test uses (year 2100)
    let activation = 4_102_444_800_i64 + i64::from(Uuid::new_v4().as_fields().0 % 1_000_000);
    let key = create_symmetric_key(&conf, &["--activation-date", &activation.to_string()])?;
    let _other = create_symmetric_key(&conf, &["--activation-date", "4000000000"])?;

    let around = format!("activationdate={}..{}", activation - 5, activation + 5);
    assert_eq!(
        locate_with(&conf, &["--date-range", &around])?,
        vec![key.clone()]
    );

    // neither bound is guaranteed to be the smaller one
    let reversed = format!("ActivationDate={}..{}", activation + 5, activation - 5);
    assert_eq!(
        locate_with(&conf, &["--date-range", &reversed])?,
        vec![key.clone()]
    );

    // bounds are inclusive
    let exact = format!("ActivationDate={activation}..{activation}");
    assert_eq!(locate_with(&conf, &["--date-range", &exact])?, vec![key]);

    let before = format!("ActivationDate={}..{}", activation - 100, activation - 1);
    assert_eq!(
        locate_with(&conf, &["--date-range", &before])?,
        Vec::<String>::new()
    );
    Ok(())
}

#[tokio::test]
async fn test_locate_rejects_malformed_attribute_filters() -> CosmianResult<()> {
    let ctx = start_default_test_kms_server().await;
    let conf = owner_config(ctx);
    for (flag, value, expected) in [
        (
            "--vendor-attribute",
            "acme:name",
            "VENDOR:NAME=[TYPE:]VALUE",
        ),
        ("--vendor-attribute", "acme=00", "VENDOR:NAME=[TYPE:]VALUE"),
        (
            "--vendor-attribute",
            "acme:name=zz",
            "is not a valid bytes value",
        ),
        (
            "--vendor-attribute",
            "acme:name=float:1",
            "unknown attribute type",
        ),
        (
            "--vendor-attribute",
            "acme:name=integer:x",
            "is not a valid integer value",
        ),
        ("--date-range", "ActivationDate=1", "NAME=START..END"),
        ("--date-range", "Birthday=1..2", "unknown Date attribute"),
        (
            "--date-range",
            "ActivationDate=a..2",
            "not a Unix timestamp",
        ),
    ] {
        let stderr = run_ckms_expect_error(&conf, &["locate", flag, value])?;
        assert!(
            stderr.contains(expected),
            "{flag} {value}: expected '{expected}' in: {stderr}"
        );
    }
    Ok(())
}
