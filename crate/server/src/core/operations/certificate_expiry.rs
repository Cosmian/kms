//! Certificate expiry: the discovery of the certificates by expiry window
//! (`GET /certificates`) and the scheduled `expiring` warnings.
//!
//! The scan publishes through the event bus of [`crate::core::events`]; it has no delivery
//! path of its own. To warn once per certificate and threshold, even across restarts and on
//! every node of a cluster, the only state is the time of the previous scan (a server
//! parameter): a threshold fires when the certificate entered its window since that time.

use std::collections::HashSet;

use cosmian_kms_access::{
    certificates::{
        CertificateExpiry, CertificatePage, DEFAULT_PAGE_SIZE, ListCertificatesQuery, MAX_PAGE_SIZE,
    },
    events::EventType,
};
use cosmian_kms_server_database::reexport::cosmian_kmip::{
    kmip_0::kmip_types::State,
    kmip_2_1::{
        kmip_attributes::Attributes,
        kmip_objects::{Certificate, Object, ObjectType},
        kmip_operations::Locate,
        kmip_types::LinkType,
    },
};
use cosmian_logger::{debug, info, warn};
use openssl::{
    asn1::{Asn1Time, Asn1TimeRef},
    nid::Nid,
    x509::X509,
};
use time::{Duration, OffsetDateTime, format_description::well_known::Rfc3339};

use crate::{
    core::{
        KMS,
        operations::{locate, locate::MAX_LOCATE_ITEMS},
        retrieve_object_utils::lifecycle_transition,
    },
    error::KmsError,
    middlewares::UserId,
    result::KResult,
};

/// Server parameter holding the time (RFC 3339) of the last expiry scan.
const LAST_SCAN_PARAM: &str = "certificate_expiry_last_scan";

/// A warning to publish: `uid` entered the `threshold_days` window.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct ExpiryWarning {
    pub(crate) certificate: CertificateExpiry,
    pub(crate) threshold_days: u32,
}

/// A certificate with its parsed `notAfter`.
struct Described {
    entry: CertificateExpiry,
    not_after: OffsetDateTime,
}

fn to_offset_date_time(time: &Asn1TimeRef) -> Option<OffsetDateTime> {
    let diff = Asn1Time::from_unix(0).ok()?.diff(time).ok()?;
    OffsetDateTime::UNIX_EPOCH
        .checked_add(Duration::days(i64::from(diff.days)) + Duration::seconds(i64::from(diff.secs)))
}

/// `C=FR,O=Cosmian,CN=device-1`: the name entries in certificate order.
fn subject_dn(x509: &X509) -> String {
    x509.subject_name()
        .entries()
        .map(|entry| {
            // unknown attribute types (NID_undef, short name "UNDEF") keep their dotted OID
            let key = match entry.object().nid() {
                Nid::UNDEF => entry.object().to_string(),
                nid => nid
                    .short_name()
                    .map_or_else(|_| entry.object().to_string(), str::to_owned),
            };
            // to_string decodes BMPString / UniversalString; lossy raw bytes only if that fails
            let value = entry
                .data()
                .to_string()
                .unwrap_or_else(|_| String::from_utf8_lossy(entry.data().as_slice()).into_owned());
            format!("{key}={value}")
        })
        .collect::<Vec<_>>()
        .join(",")
}

/// Read certificate `uid`; `None` when it is gone or is not a parsable X.509 certificate (the
/// latter logged at warn level).
///
/// # Errors
/// Database errors only.
async fn describe(kms: &KMS, uid: String, now: OffsetDateTime) -> KResult<Option<Described>> {
    let Some(owm) = kms.database.retrieve_object_arc(&uid).await? else {
        debug!("[certificate-expiry] skipping '{uid}': gone or not a certificate");
        return Ok(None);
    };
    let Object::Certificate(Certificate {
        certificate_value, ..
    }) = owm.object()
    else {
        debug!("[certificate-expiry] skipping '{uid}': gone or not a certificate");
        return Ok(None);
    };
    let x509 = match X509::from_der(certificate_value) {
        Ok(x509) => x509,
        Err(e) => {
            warn!("[certificate-expiry] skipping '{uid}': not a parsable X.509 certificate: {e}");
            return Ok(None);
        }
    };
    let Some(not_after) = to_offset_date_time(x509.not_after()) else {
        warn!(
            "[certificate-expiry] skipping '{uid}': notAfter `{}` is out of range",
            x509.not_after()
        );
        return Ok(None);
    };
    let expiry = match not_after.format(&Rfc3339) {
        Ok(expiry) => expiry,
        Err(e) => {
            warn!("[certificate-expiry] skipping '{uid}': cannot format notAfter: {e}");
            return Ok(None);
        }
    };
    // Like Locate: the stored state lags behind a passed Activation / Deactivation Date.
    let state = lifecycle_transition(
        owm.state(),
        owm.attributes().activation_date,
        owm.attributes().deactivation_date,
    )?
    .unwrap_or_else(|| owm.state());
    Ok(Some(Described {
        entry: CertificateExpiry {
            uid,
            subject: subject_dn(&x509),
            expiry,
            days_remaining: (not_after - now).whole_days(),
            issuer_uid: owm
                .attributes()
                .get_link(LinkType::CertificateLink)
                .map(|link| link.to_string()),
            state: state.to_string(),
        },
        not_after,
    }))
}

/// The smallest threshold (days) whose window contains `at`: `0 < notAfter - at <= threshold`.
fn window(not_after: OffsetDateTime, at: OffsetDateTime, thresholds: &[u32]) -> Option<u32> {
    let remaining = not_after - at;
    if remaining <= Duration::ZERO {
        return None;
    }
    thresholds
        .iter()
        .copied()
        .filter(|days| remaining <= Duration::days(i64::from(*days)))
        .min()
}

/// The threshold to warn about at `now`, or `None` when the certificate is not in a window or
/// was already in the same window at `previous` (the time of the previous scan; `None` on the
/// first scan, which warns about every certificate already in a window). A certificate
/// `created` since the previous scan was in no window then, so it is warned about at once:
/// otherwise one created inside the smallest window would expire without any warning.
fn threshold_to_warn(
    not_after: OffsetDateTime,
    now: OffsetDateTime,
    previous: Option<OffsetDateTime>,
    created: Option<OffsetDateTime>,
    thresholds: &[u32],
) -> Option<u32> {
    let current = window(not_after, now, thresholds)?;
    let previous = previous.filter(|p| created.is_none_or(|c| c <= *p));
    (previous.and_then(|p| window(not_after, p, thresholds)) != Some(current)).then_some(current)
}

/// Active and pre-active certificates entering an expiry window since the previous scan.
/// Records `now` as the time of the last scan; nothing is returned when events are disabled.
///
/// # Errors
/// Fails when the database cannot be read or the scan time cannot be stored. In the latter
/// case no warning is returned, so a scan that cannot be recorded never repeats warnings.
pub(crate) async fn scan_certificate_expiry(
    kms: &KMS,
    now: OffsetDateTime,
) -> KResult<Vec<ExpiryWarning>> {
    let Some(events) = &kms.params.events else {
        return Ok(Vec::new());
    };
    let thresholds = &events.certificate_expiry_warning_days;
    let search = Attributes {
        object_type: Some(ObjectType::Certificate),
        ..Attributes::default()
    };
    let (previous, candidates) = tokio::try_join!(
        kms.database.get_parameter(LAST_SCAN_PARAM),
        kms.database.find_all(Some(&search), None, kms.vendor_id()),
    )?;
    let previous = previous.and_then(|t| {
        OffsetDateTime::parse(&t, &Rfc3339)
            .inspect_err(|e| {
                warn!(
                    "[certificate-expiry] unparsable {LAST_SCAN_PARAM} `{t}` ({e}): scanning as a \
                     first scan"
                );
            })
            .ok()
    });
    let mut warnings = Vec::new();
    for (uid, state, attributes) in candidates {
        // Like Locate: the stored state lags behind a passed Activation / Deactivation Date.
        let state = lifecycle_transition(
            state,
            attributes.activation_date,
            attributes.deactivation_date,
        )?
        .unwrap_or(state);
        if !matches!(state, State::Active | State::PreActive) {
            continue;
        }
        let Some(described) = describe(kms, uid, now).await? else {
            continue;
        };
        if let Some(threshold_days) = threshold_to_warn(
            described.not_after,
            now,
            previous,
            attributes.initial_date,
            thresholds,
        ) {
            warnings.push(ExpiryWarning {
                certificate: described.entry,
                threshold_days,
            });
        }
    }
    let scanned_at = now
        .format(&Rfc3339)
        .map_err(|e| KmsError::ServerError(format!("cannot format the scan time: {e}")))?;
    kms.database
        .set_parameter(LAST_SCAN_PARAM, &scanned_at)
        .await?;
    Ok(warnings)
}

/// One run of the scheduled scan: publish an `expiring` event (and a log line, for the SIEM
/// export) per warning.
pub(crate) async fn run_certificate_expiry_scan(kms: &KMS) {
    let warnings = match scan_certificate_expiry(kms, OffsetDateTime::now_utc()).await {
        Ok(warnings) => warnings,
        Err(e) => {
            warn!("[certificate-expiry] scan failed: {e}");
            return;
        }
    };
    let actor = UserId::from(kms.params.default_username.as_str());
    for ExpiryWarning {
        certificate,
        threshold_days,
    } in warnings
    {
        info!(
            certificate_uid = certificate.uid,
            subject = certificate.subject,
            expiry = certificate.expiry,
            days_remaining = certificate.days_remaining,
            "certificate.expiry.warning: {} expires within {threshold_days} day(s)",
            certificate.uid
        );
        let mut details = vec![
            ("days_remaining", certificate.days_remaining.to_string()),
            ("threshold_days", threshold_days.to_string()),
            ("subject", certificate.subject),
            ("expiry", certificate.expiry),
        ];
        if let Some(issuer_uid) = certificate.issuer_uid {
            details.push(("issuer_uid", issuer_uid));
        }
        kms.publish_event(EventType::Expiring, &certificate.uid, &actor, &details)
            .await;
    }
}

/// The certificates `user` can see, soonest expiry first, filtered and paged by `query`.
/// Visibility is that of `Locate`: owned or granted certificates, everything for a Crypto
/// Officer.
///
/// shortcut: every visible certificate is read and parsed per request; add an indexed
/// `notAfter` when inventories grow beyond tens of thousands of certificates.
///
/// # Errors
/// `InvalidRequest` for an unparsable date or an out-of-range page; database errors.
pub(crate) async fn list_certificates(
    kms: &KMS,
    user: &UserId,
    query: &ListCertificatesQuery,
    now: OffsetDateTime,
) -> KResult<CertificatePage> {
    let before = query
        .expiring_before
        .as_deref()
        .map(|t| OffsetDateTime::parse(t, &Rfc3339))
        .transpose()
        .map_err(|e| {
            KmsError::InvalidRequest(format!("expiring_before must be an RFC 3339 date: {e}"))
        })?;
    let page = query.page.unwrap_or(1);
    let page_size = query.page_size.unwrap_or(DEFAULT_PAGE_SIZE);
    if page == 0 || page_size == 0 || page_size > MAX_PAGE_SIZE {
        return Err(KmsError::InvalidRequest(format!(
            "page starts at 1 and page_size is between 1 and {MAX_PAGE_SIZE}"
        )));
    }
    let needle = query.subject_contains.as_deref().map(str::to_lowercase);

    // Locate pages by offset over a list that may change between pages: collect the uids
    // first (pages read back to back) and drop the ones a shifted page repeats.
    // shortcut: a certificate created or deleted between pages can still be missed; replace
    // the paged Locate with one unpaged visibility query if that matters.
    let mut seen = HashSet::new();
    let mut offset = 0_i32;
    loop {
        let located = locate(
            kms,
            Locate {
                attributes: Attributes {
                    object_type: Some(ObjectType::Certificate),
                    ..Attributes::default()
                },
                maximum_items: Some(MAX_LOCATE_ITEMS),
                offset_items: Some(offset),
                ..Locate::default()
            },
            None,
            user,
        )
        .await?;
        let uids = located.unique_identifier.unwrap_or_default();
        let fetched = uids.len();
        seen.extend(uids.iter().map(ToString::to_string));
        // Locate never returns more than its cap: a shorter page is the last one
        if fetched < usize::try_from(MAX_LOCATE_ITEMS)? {
            break;
        }
        offset = offset.saturating_add(MAX_LOCATE_ITEMS);
    }
    let mut found = Vec::new();
    for uid in seen {
        let Some(described) = describe(kms, uid, now).await? else {
            continue;
        };
        let entry = &described.entry;
        if before.is_some_and(|b| described.not_after > b)
            || query
                .issuer
                .as_ref()
                .is_some_and(|i| entry.issuer_uid.as_ref() != Some(i))
            || needle
                .as_ref()
                .is_some_and(|n| !entry.subject.to_lowercase().contains(n))
        {
            continue;
        }
        found.push(described);
    }
    found.sort_by(|a, b| {
        a.not_after
            .cmp(&b.not_after)
            .then_with(|| a.entry.uid.cmp(&b.entry.uid))
    });
    Ok(CertificatePage {
        total: found.len(),
        certificates: found
            .into_iter()
            .skip((page - 1).saturating_mul(page_size))
            .take(page_size)
            .map(|d| d.entry)
            .collect(),
    })
}

#[cfg(test)]
mod tests {
    use openssl::{
        asn1::Asn1Type,
        nid::Nid,
        x509::{X509, X509NameBuilder},
    };
    use time::macros::datetime;

    use super::{subject_dn, threshold_to_warn, window};

    const THRESHOLDS: [u32; 3] = [1, 7, 30];

    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "tests: a panic is the failure signal"
    )]
    fn subject_dn_decodes_bmp_strings() -> Result<(), openssl::error::ErrorStack> {
        let mut name = X509NameBuilder::new()?;
        name.append_entry_by_nid(Nid::COUNTRYNAME, "FR")?;
        // "dev" as UTF-16BE bytes, the BMPString encoding
        name.append_entry_by_nid_with_type(Nid::COMMONNAME, "\0d\0e\0v", Asn1Type::BMPSTRING)?;
        let mut x509 = X509::builder()?;
        x509.set_subject_name(&name.build())?;
        assert_eq!(subject_dn(&x509.build()), "C=FR,CN=dev");

        // an attribute type OpenSSL has no name for keeps its dotted OID
        let mut name = X509NameBuilder::new()?;
        name.append_entry_by_text("1.3.6.1.4.1.99999.1", "x")?;
        let mut x509 = X509::builder()?;
        x509.set_subject_name(&name.build())?;
        assert_eq!(subject_dn(&x509.build()), "1.3.6.1.4.1.99999.1=x");
        Ok(())
    }

    #[test]
    fn window_is_the_smallest_threshold_containing_the_time() {
        let not_after = datetime!(2030-01-31 00:00 UTC);
        assert_eq!(
            window(not_after, datetime!(2029-12-01 00:00 UTC), &THRESHOLDS),
            None
        );
        assert_eq!(
            window(not_after, datetime!(2030-01-01 00:00 UTC), &THRESHOLDS),
            Some(30)
        );
        assert_eq!(
            window(not_after, datetime!(2030-01-24 00:00 UTC), &THRESHOLDS),
            Some(7)
        );
        assert_eq!(
            window(not_after, datetime!(2030-01-30 12:00 UTC), &THRESHOLDS),
            Some(1)
        );
        // expired: no window
        assert_eq!(window(not_after, not_after, &THRESHOLDS), None);
    }

    #[test]
    fn each_threshold_fires_once_as_the_clock_advances() {
        let not_after = datetime!(2030-01-31 00:00 UTC);
        let mut previous = None;
        let mut fired = Vec::new();
        // a daily scan from 40 days before expiry until expiry
        for day in 0..=40 {
            let now = not_after - time::Duration::days(40 - day);
            if let Some(threshold) = threshold_to_warn(not_after, now, previous, None, &THRESHOLDS)
            {
                fired.push(threshold);
            }
            previous = Some(now);
        }
        assert_eq!(fired, vec![30, 7, 1]);
    }

    #[test]
    fn a_skipped_window_still_fires_once_and_the_first_scan_catches_up() {
        let not_after = datetime!(2030-01-31 00:00 UTC);
        // server down from 40 days to 2 days before expiry: one warning, the most urgent
        // window reached
        assert_eq!(
            threshold_to_warn(
                not_after,
                datetime!(2030-01-29 00:00 UTC),
                Some(datetime!(2029-12-22 00:00 UTC)),
                None,
                &THRESHOLDS
            ),
            Some(7)
        );
        // first scan ever, certificate already in the 7 days window
        assert_eq!(
            threshold_to_warn(
                not_after,
                datetime!(2030-01-29 00:00 UTC),
                None,
                None,
                &THRESHOLDS
            ),
            Some(7)
        );
        // same window as the previous scan, or not in a window: nothing
        assert_eq!(
            threshold_to_warn(
                not_after,
                datetime!(2030-01-29 12:00 UTC),
                Some(datetime!(2030-01-29 00:00 UTC)),
                Some(datetime!(2030-01-28 00:00 UTC)),
                &THRESHOLDS
            ),
            None
        );
        assert_eq!(
            threshold_to_warn(
                not_after,
                datetime!(2029-06-01 00:00 UTC),
                None,
                None,
                &THRESHOLDS
            ),
            None
        );
    }

    #[test]
    fn a_certificate_created_since_the_previous_scan_is_warned_at_once() {
        let not_after = datetime!(2030-01-31 00:00 UTC);
        let (previous, now) = (
            datetime!(2030-01-30 04:00 UTC),
            datetime!(2030-01-30 10:00 UTC),
        );
        // created at 06:00 with 18 hours left: the previous scan time is in the same (and
        // smallest) window, yet the certificate did not exist then
        let created = Some(datetime!(2030-01-30 06:00 UTC));
        assert_eq!(
            threshold_to_warn(not_after, now, Some(previous), created, &THRESHOLDS),
            Some(1)
        );
        // created before the previous scan: already warned about then
        let created = Some(datetime!(2030-01-30 03:00 UTC));
        assert_eq!(
            threshold_to_warn(not_after, now, Some(previous), created, &THRESHOLDS),
            None
        );
    }
}
