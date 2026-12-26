//! REST types of the certificate discovery endpoint (`GET /certificates`).

use serde::{Deserialize, Serialize};

/// Page size used when `page_size` is omitted.
pub const DEFAULT_PAGE_SIZE: usize = 50;
/// Largest accepted `page_size`.
pub const MAX_PAGE_SIZE: usize = 1000;

/// Filters of `GET /certificates`. Every filter is optional.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListCertificatesQuery {
    /// RFC 3339 date: only the certificates whose `notAfter` is not later (already expired
    /// ones included).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expiring_before: Option<String>,
    /// UID of the issuing CA certificate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    /// Case-insensitive text the subject must contain.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject_contains: Option<String>,
    /// 1-based page number; 1 when omitted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub page: Option<usize>,
    /// Certificates per page; [`DEFAULT_PAGE_SIZE`] when omitted, at most [`MAX_PAGE_SIZE`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub page_size: Option<usize>,
}

/// A certificate of the inventory. Never carries the certificate or any key material.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertificateExpiry {
    /// UID of the certificate object.
    pub uid: String,
    /// Subject DN, e.g. `C=FR,O=Cosmian,CN=device-1`.
    pub subject: String,
    /// `notAfter`, RFC 3339 (UTC).
    pub expiry: String,
    /// Whole days until `expiry`; negative once expired.
    pub days_remaining: i64,
    /// UID of the issuing CA certificate, when linked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer_uid: Option<String>,
    /// KMIP state, e.g. `Active`.
    pub state: String,
}

/// Answer of `GET /certificates`: one page, soonest expiry first.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertificatePage {
    /// Certificates matching the filters, over all pages.
    pub total: usize,
    /// The requested page.
    pub certificates: Vec<CertificateExpiry>,
}
