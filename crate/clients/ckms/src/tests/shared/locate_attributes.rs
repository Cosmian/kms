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

fn set_vendor_attribute(conf: &str, id: &str, name: &str, value: &str) -> CosmianResult<()> {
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
            "--attribute-value",
            &hex::encode(value),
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
    set_vendor_attribute(&conf, &prod_blue, &name, "prod")?;
    set_vendor_attribute(&conf, &prod_blue, &other, "blue")?;
    let prod_red = create_symmetric_key(&conf, &[])?;
    set_vendor_attribute(&conf, &prod_red, &name, "prod")?;
    set_vendor_attribute(&conf, &prod_red, &other, "red")?;
    let dev = create_symmetric_key(&conf, &[])?;
    set_vendor_attribute(&conf, &dev, &name, "dev")?;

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
        ("--vendor-attribute", "acme:name", "VENDOR:NAME=HEX"),
        ("--vendor-attribute", "acme=00", "VENDOR:NAME=HEX"),
        ("--vendor-attribute", "acme:name=zz", "not valid hex"),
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
