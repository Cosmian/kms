use clap::Parser;
use cosmian_kms_client::{
    KmsClient,
    reexport::cosmian_kms_access::certificates::{DEFAULT_PAGE_SIZE, ListCertificatesQuery},
};
use time::{Duration, OffsetDateTime, format_description::well_known::Rfc3339};

use crate::{
    actions::console,
    error::result::{KmsCliResult, KmsCliResultHelper},
};

/// List the certificates that expire soon, soonest first: the certificates you own or hold a
/// grant on (all of them for a Crypto Officer). Already expired certificates are listed too.
///
/// Prints a JSON document with the `total` and one entry per certificate (`uid`, `subject`,
/// `expiry`, `days_remaining`, `issuer_uid`, `state`); never the certificate itself.
#[derive(Parser, Debug)]
#[clap(verbatim_doc_comment)]
pub struct ListExpiringAction {
    /// List the certificates whose `notAfter` is within this number of days.
    #[clap(long, value_name = "DAYS", default_value = "30")]
    pub days: u32,

    /// Only the certificates issued by this CA certificate (its unique identifier).
    #[clap(long, value_name = "ISSUER_UID")]
    pub issuer: Option<String>,

    /// Only the certificates whose subject contains this text (case-insensitive).
    #[clap(long, value_name = "TEXT")]
    pub subject_contains: Option<String>,

    /// Page number, starting at 1.
    #[clap(long, default_value = "1")]
    pub page: usize,

    /// Certificates per page (at most 1000).
    #[clap(long, default_value_t = DEFAULT_PAGE_SIZE)]
    pub page_size: usize,
}

impl ListExpiringAction {
    /// List the certificates expiring within `--days` days.
    ///
    /// # Errors
    /// If the server refuses the request or the date cannot be computed.
    pub async fn run(&self, kms_rest_client: KmsClient) -> KmsCliResult<()> {
        let expiring_before = OffsetDateTime::now_utc()
            .checked_add(Duration::days(i64::from(self.days)))
            .context("--days is out of range")?
            .format(&Rfc3339)
            .context("Can't format the date")?;
        let page = kms_rest_client
            .list_certificates(&ListCertificatesQuery {
                expiring_before: Some(expiring_before),
                issuer: self.issuer.clone(),
                subject_contains: self.subject_contains.clone(),
                page: Some(self.page),
                page_size: Some(self.page_size),
            })
            .await
            .context("Can't list the certificates")?;
        let out = serde_json::to_string_pretty(&page).context("Can't format the result")?;
        console::Stdout::new(&out).write()?;
        Ok(())
    }
}
