//! Certificate expiry warnings (thresholds, once-only, injected clock) and the discovery
//! (`GET /certificates`: filters, paging, ACL, no secrets).

use std::{collections::HashSet, sync::Arc};

use cosmian_kms_access::certificates::{CertificatePage, ListCertificatesQuery};
use cosmian_kms_server_database::reexport::cosmian_kmip::{
    kmip_0::kmip_types::RevocationReasonCode,
    kmip_2_1::{
        KmipOperation,
        extra::{VENDOR_ATTR_X509_EXTENSION, tagging::VENDOR_ID_COSMIAN},
        kmip_attributes::Attributes,
        kmip_operations::Certify,
        kmip_types::{
            CertificateAttributes, CryptographicAlgorithm, VendorAttribute, VendorAttributeValue,
        },
    },
};
use time::{Duration, OffsetDateTime, format_description::well_known::Rfc3339};

use crate::{
    config::{ClapConfig, EventsConfig},
    core::{
        KMS,
        operations::certificate_expiry::{
            ExpiryWarning, list_certificates, scan_certificate_expiry,
        },
    },
    error::KmsError,
    middlewares::UserId,
    result::KResult,
    tests::{
        crl_tests::{CA_EXT, LEAF_EXT, certify, revoke_cert},
        test_utils::{https_clap_config, test_kms, test_kms_with_config},
    },
};

pub(crate) fn events_enabled_config() -> ClapConfig {
    let mut conf = https_clap_config();
    conf.events = EventsConfig {
        events_enable: true,
        events_signing_secret: Some("ab".repeat(32)),
        ..EventsConfig::default()
    };
    conf
}

/// A self-signed certificate valid `days` days.
pub(crate) async fn certify_valid_days(
    kms: &Arc<KMS>,
    owner: &UserId,
    cn: &str,
    days: i32,
) -> KResult<String> {
    certify_deactivated_at(kms, owner, cn, days, None).await
}

/// A self-signed certificate valid `days` days, with a Deactivation Date.
async fn certify_deactivated_at(
    kms: &Arc<KMS>,
    owner: &UserId,
    cn: &str,
    days: i32,
    deactivation_date: Option<OffsetDateTime>,
) -> KResult<String> {
    let mut attributes = Attributes {
        cryptographic_algorithm: Some(CryptographicAlgorithm::RSA),
        cryptographic_length: Some(2048),
        activation_date: Some(OffsetDateTime::now_utc()),
        deactivation_date,
        certificate_attributes: Some(Box::new(CertificateAttributes::parse_subject_line(
            &format!("C=FR, O=KMS Test, CN={cn}"),
        )?)),
        vendor_attributes: Some(vec![VendorAttribute {
            vendor_identification: VENDOR_ID_COSMIAN.to_owned(),
            attribute_name: VENDOR_ATTR_X509_EXTENSION.to_owned(),
            attribute_value: VendorAttributeValue::ByteString(CA_EXT.to_vec()),
        }]),
        ..Attributes::default()
    };
    attributes.set_requested_validity_days(VENDOR_ID_COSMIAN, days);
    Ok(kms
        .certify(
            Certify {
                attributes: Some(attributes),
                ..Certify::default()
            },
            owner,
        )
        .await?
        .unique_identifier
        .to_string())
}

async fn list(kms: &KMS, user: &UserId, query: &ListCertificatesQuery) -> KResult<CertificatePage> {
    list_certificates(kms, user, query, OffsetDateTime::now_utc()).await
}

fn uids(page: &CertificatePage) -> HashSet<&str> {
    page.certificates.iter().map(|c| c.uid.as_str()).collect()
}

fn thresholds(warnings: &[ExpiryWarning]) -> Vec<u32> {
    warnings.iter().map(|w| w.threshold_days).collect()
}

/// Each default threshold (30, 7, 1 days) fires once per certificate as the clock advances.
#[tokio::test]
async fn each_threshold_fires_once_per_certificate() -> KResult<()> {
    let kms = test_kms_with_config(events_enabled_config()).await?;
    let owner = UserId::from("expiry_owner");
    let uid = certify_valid_days(&kms, &owner, "device-1", 90).await?;
    let page = list(&kms, &owner, &ListCertificatesQuery::default()).await?;
    let expiry = OffsetDateTime::parse(&page.certificates[0].expiry, &Rfc3339).expect("RFC 3339");

    // first scan, 60 days before expiry: outside every window
    assert_eq!(
        thresholds(&scan_certificate_expiry(&kms, expiry - Duration::days(60)).await?),
        Vec::<u32>::new()
    );
    let at = |days: i64, hours: i64| expiry - Duration::days(days) - Duration::hours(hours);
    let w = scan_certificate_expiry(&kms, at(29, 0)).await?;
    assert_eq!(thresholds(&w), vec![30]);
    assert_eq!(w[0].certificate.uid, uid);
    assert_eq!(w[0].certificate.subject, "CN=device-1,C=FR,O=KMS Test");
    // the same window again, then a rescan: nothing
    assert_eq!(
        thresholds(&scan_certificate_expiry(&kms, at(28, 0)).await?),
        Vec::<u32>::new()
    );
    assert_eq!(
        thresholds(&scan_certificate_expiry(&kms, at(28, 0)).await?),
        Vec::<u32>::new()
    );
    assert_eq!(
        thresholds(&scan_certificate_expiry(&kms, at(6, 0)).await?),
        vec![7]
    );
    assert_eq!(
        thresholds(&scan_certificate_expiry(&kms, at(0, 12)).await?),
        vec![1]
    );
    assert_eq!(
        thresholds(&scan_certificate_expiry(&kms, at(0, 6)).await?),
        Vec::<u32>::new()
    );
    // expired: no warning
    assert_eq!(
        thresholds(&scan_certificate_expiry(&kms, expiry + Duration::days(1)).await?),
        Vec::<u32>::new()
    );
    Ok(())
}

/// A deactivated certificate is not warned about, and nothing is scanned without events.
#[tokio::test]
async fn revoked_certificates_and_disabled_events_give_no_warning() -> KResult<()> {
    let kms = test_kms_with_config(events_enabled_config()).await?;
    let owner = UserId::from("expiry_owner");
    let uid = certify_valid_days(&kms, &owner, "revoked", 10).await?;
    revoke_cert(
        &kms,
        &owner,
        &uid,
        RevocationReasonCode::CessationOfOperation,
    )
    .await?;
    assert_eq!(
        thresholds(&scan_certificate_expiry(&kms, OffsetDateTime::now_utc()).await?),
        Vec::<u32>::new()
    );

    let kms = test_kms().await?;
    certify_valid_days(&kms, &owner, "no-events", 10).await?;
    assert_eq!(
        thresholds(&scan_certificate_expiry(&kms, OffsetDateTime::now_utc()).await?),
        Vec::<u32>::new()
    );
    Ok(())
}

/// A certificate past its Deactivation Date gives no warning, though its stored state still
/// says Active because nothing has read it since (lazy transition, as in Locate).
#[tokio::test]
async fn a_certificate_past_its_deactivation_date_gives_no_warning() -> KResult<()> {
    let kms = test_kms_with_config(events_enabled_config()).await?;
    let owner = UserId::from("expiry_owner");
    let soon = OffsetDateTime::now_utc() + Duration::seconds(2);
    certify_deactivated_at(&kms, &owner, "deactivating", 10, Some(soon)).await?;
    tokio::time::sleep(std::time::Duration::from_secs(3)).await;
    assert_eq!(
        thresholds(&scan_certificate_expiry(&kms, OffsetDateTime::now_utc()).await?),
        Vec::<u32>::new()
    );
    Ok(())
}

/// The listing reports the effective state, not the stored one that lags behind a passed
/// Deactivation Date.
#[tokio::test]
async fn discovery_reports_the_effective_state() -> KResult<()> {
    let kms = test_kms().await?;
    let owner = UserId::from("expiry_owner");
    let soon = OffsetDateTime::now_utc() + Duration::seconds(2);
    certify_deactivated_at(&kms, &owner, "deactivating", 10, Some(soon)).await?;
    tokio::time::sleep(std::time::Duration::from_secs(3)).await;
    let page = list(&kms, &owner, &ListCertificatesQuery::default()).await?;
    assert_eq!(page.certificates[0].state, "Deactivated");
    Ok(())
}

/// A certificate created since the previous scan is warned about at the next scan, even when the
/// previous scan time was already inside its window: with no later window it would otherwise
/// expire without any warning.
#[tokio::test]
async fn a_certificate_created_since_the_previous_scan_is_warned_about() -> KResult<()> {
    let mut conf = events_enabled_config();
    conf.events.events_certificate_expiry_warning_days = vec![30];
    let kms = test_kms_with_config(conf).await?;
    let now = OffsetDateTime::now_utc();
    // the previous scan, an hour ago, before the certificate existed
    assert_eq!(
        thresholds(&scan_certificate_expiry(&kms, now - Duration::hours(1)).await?),
        Vec::<u32>::new()
    );
    certify_valid_days(&kms, &UserId::from("expiry_owner"), "late-comer", 10).await?;
    assert_eq!(
        thresholds(&scan_certificate_expiry(&kms, now).await?),
        vec![30]
    );
    Ok(())
}

/// Discovery shows the owned and granted certificates only, without any key material.
#[tokio::test]
async fn discovery_is_filtered_by_acl_and_exposes_no_secret() -> KResult<()> {
    let kms = test_kms().await?;
    let (alice, bob) = (UserId::from("alice"), UserId::from("bob"));
    let a = certify_valid_days(&kms, &alice, "alice-device", 30).await?;
    let b = certify_valid_days(&kms, &bob, "bob-device", 60).await?;
    let all = ListCertificatesQuery::default();

    let page = list(&kms, &alice, &all).await?;
    assert_eq!(uids(&page), HashSet::from([a.as_str()]));
    assert_eq!(list(&kms, &bob, &all).await?.total, 1);
    assert_eq!(list(&kms, &UserId::from("eve"), &all).await?.total, 0);

    kms.database
        .grant_operations(&b, &alice, HashSet::from([KmipOperation::Get]))
        .await?;
    let page = list(&kms, &alice, &all).await?;
    assert_eq!(page.total, 2);
    // soonest expiry first
    assert_eq!(page.certificates[0].uid, a);
    assert_eq!(page.certificates[1].uid, b);

    let json = serde_json::to_value(&page)?;
    let keys: HashSet<&str> = json["certificates"][0]
        .as_object()
        .expect("object")
        .keys()
        .map(String::as_str)
        .collect();
    assert!(
        keys.is_subset(&HashSet::from([
            "uid",
            "subject",
            "expiry",
            "days_remaining",
            "issuer_uid",
            "state"
        ])),
        "{keys:?}"
    );
    let text = json.to_string();
    assert!(!text.contains("PRIVATE") && !text.contains("BEGIN"));
    Ok(())
}

/// Window, subject and issuer filters, paging and input validation.
#[tokio::test]
async fn discovery_filters_and_pages() -> KResult<()> {
    let kms = test_kms().await?;
    let owner = UserId::from("expiry_owner");
    let (ca, ca_sk) = certify(&kms, &owner, "Issuing CA", None, None, CA_EXT).await?;
    let (leaf, _) = certify(&kms, &owner, "device-9", Some(&ca), Some(&ca_sk), LEAF_EXT).await?;
    let short = certify_valid_days(&kms, &owner, "device-short", 5).await?;

    let query = |f: &dyn Fn(&mut ListCertificatesQuery)| {
        let mut q = ListCertificatesQuery::default();
        f(&mut q);
        q
    };
    assert_eq!(
        list(&kms, &owner, &ListCertificatesQuery::default())
            .await?
            .total,
        3
    );

    let soon = (OffsetDateTime::now_utc() + Duration::days(30))
        .format(&Rfc3339)
        .expect("RFC 3339");
    let page = list(
        &kms,
        &owner,
        &query(&|q| q.expiring_before = Some(soon.clone())),
    )
    .await?;
    assert_eq!(uids(&page), HashSet::from([short.as_str()]), "{page:?}");
    assert_eq!(page.certificates[0].days_remaining, 4);

    let page = list(&kms, &owner, &query(&|q| q.issuer = Some(ca.clone()))).await?;
    // a self-signed CA is its own issuer
    assert_eq!(uids(&page), HashSet::from([ca.as_str(), leaf.as_str()]));
    assert!(
        page.certificates
            .iter()
            .all(|c| c.issuer_uid.as_deref() == Some(ca.as_str()))
    );

    let page = list(
        &kms,
        &owner,
        &query(&|q| q.subject_contains = Some("DEVICE".to_owned())),
    )
    .await?;
    assert_eq!(page.total, 2);

    // paging: 2 per page, soonest first; the page count does not change `total`
    let second = list(
        &kms,
        &owner,
        &query(&|q| (q.page, q.page_size) = (Some(2), Some(2))),
    )
    .await?;
    assert_eq!((second.total, second.certificates.len()), (3, 1));

    for bad in [
        query(&|q| q.expiring_before = Some("tomorrow".to_owned())),
        query(&|q| q.page = Some(0)),
        query(&|q| q.page_size = Some(0)),
        query(&|q| q.page_size = Some(1001)),
    ] {
        let err = list(&kms, &owner, &bad).await.unwrap_err();
        assert!(
            matches!(err, KmsError::InvalidRequest(_)),
            "{bad:?}: {err:?}"
        );
    }
    Ok(())
}
