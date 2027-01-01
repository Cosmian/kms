use std::fmt;

use clap::Args;
use serde::{Deserialize, Serialize};

/// Key lifecycle event notifications: `CloudEvents` posted to HTTPS webhooks.
///
/// In `kms.toml`, these keys live under the `[events]` section.
#[derive(Args, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct EventsConfig {
    /// Publish key and certificate lifecycle events (created, activated, rotated, revoked,
    /// destroyed, expiring) to webhooks. Requires `--events-signing-secret`.
    #[clap(
        long = "events-enable",
        env = "KMS_EVENTS_ENABLE",
        default_value = "false",
        verbatim_doc_comment
    )]
    #[serde(rename = "enabled")]
    pub events_enable: bool,

    /// Hex-encoded secret of at least 32 bytes that signs the webhook payloads
    /// (HMAC-SHA256, `X-KMS-Signature` header). The signing key of an API subscription is
    /// derived from it, so no signing key is stored in the database. Generate with
    /// `openssl rand -hex 32`.
    #[clap(
        long = "events-signing-secret",
        env = "KMS_EVENTS_SIGNING_SECRET",
        verbatim_doc_comment
    )]
    #[serde(rename = "signing_secret")]
    pub events_signing_secret: Option<String>,

    /// Webhook URLs that receive every event, in addition to the subscriptions created
    /// through the API. The `n`-th URL (from 0) is signed with the key derived from the signing
    /// secret by NIST SP 800-108r1 counter mode (HMAC-SHA256, label `cosmian-kms-events-v1`,
    /// context `config:<n>`, 256 bits). The flag and the environment variable split on `,`:
    /// set a URL containing `,` in the TOML `webhook_urls` array instead.
    #[clap(
        long = "events-webhook-url",
        env = "KMS_EVENTS_WEBHOOK_URL",
        value_delimiter = ',',
        verbatim_doc_comment
    )]
    #[serde(rename = "webhook_urls")]
    pub events_webhook_urls: Vec<String>,

    /// Allow `http://` webhooks and webhooks on private, loopback, link-local or internal host
    /// names (also checked at delivery time).
    /// Off by default: a webhook is a server-side request and must not reach internal services.
    #[clap(
        long = "events-allow-insecure-targets",
        env = "KMS_EVENTS_ALLOW_INSECURE_TARGETS",
        default_value = "false",
        verbatim_doc_comment
    )]
    #[serde(rename = "allow_insecure_targets")]
    pub events_allow_insecure_targets: bool,

    /// Delivery attempts per event and webhook before the event is dead-lettered.
    #[clap(
        long = "events-max-attempts",
        env = "KMS_EVENTS_MAX_ATTEMPTS",
        default_value = "5",
        verbatim_doc_comment
    )]
    #[serde(rename = "max_attempts")]
    pub events_max_attempts: u32,

    /// Delay before the first retry (milliseconds); it doubles on every retry, up to 5 minutes.
    #[clap(
        long = "events-retry-initial-delay-ms",
        env = "KMS_EVENTS_RETRY_INITIAL_DELAY_MS",
        default_value = "1000",
        verbatim_doc_comment
    )]
    #[serde(rename = "retry_initial_delay_ms")]
    pub events_retry_initial_delay_ms: u64,

    /// Timeout of one delivery attempt (seconds).
    #[clap(
        long = "events-request-timeout-seconds",
        env = "KMS_EVENTS_REQUEST_TIMEOUT_SECONDS",
        default_value = "10",
        verbatim_doc_comment
    )]
    #[serde(rename = "request_timeout_seconds")]
    pub events_request_timeout_seconds: u64,

    /// Days a dead letter is kept in the database.
    #[clap(
        long = "events-dead-letter-retention-days",
        env = "KMS_EVENTS_DEAD_LETTER_RETENTION_DAYS",
        default_value = "30",
        verbatim_doc_comment
    )]
    #[serde(rename = "dead_letter_retention_days")]
    pub events_dead_letter_retention_days: u32,

    /// Warn this many days (comma-separated, each a threshold) before an active or pre-active
    /// certificate expires: one `expiring` event per certificate and threshold, published by the
    /// certificate expiry scan.
    #[clap(
        long = "events-certificate-expiry-warning-days",
        env = "KMS_EVENTS_CERTIFICATE_EXPIRY_WARNING_DAYS",
        value_delimiter = ',',
        default_value = "30,7,1",
        verbatim_doc_comment
    )]
    #[serde(rename = "certificate_expiry_warning_days")]
    pub events_certificate_expiry_warning_days: Vec<u32>,

    /// Hours between two certificate expiry scans; 0 disables the scan (the discovery
    /// endpoint `GET /certificates` stays available).
    #[clap(
        long = "events-certificate-expiry-scan-hours",
        env = "KMS_EVENTS_CERTIFICATE_EXPIRY_SCAN_HOURS",
        default_value = "24",
        verbatim_doc_comment
    )]
    #[serde(rename = "certificate_expiry_scan_hours")]
    pub events_certificate_expiry_scan_hours: u32,
}

impl Default for EventsConfig {
    fn default() -> Self {
        Self {
            events_enable: false,
            events_signing_secret: None,
            events_webhook_urls: Vec::new(),
            events_allow_insecure_targets: false,
            events_max_attempts: 5,
            events_retry_initial_delay_ms: 1000,
            events_request_timeout_seconds: 10,
            events_dead_letter_retention_days: 30,
            events_certificate_expiry_warning_days: vec![30, 7, 1],
            events_certificate_expiry_scan_hours: 24,
        }
    }
}

impl fmt::Debug for EventsConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EventsConfig")
            .field("enable", &self.events_enable)
            .field(
                "signing_secret",
                &self.events_signing_secret.as_ref().map(|_| "<redacted>"),
            )
            // Only the number: a webhook URL may carry a token in its query string.
            .field("webhook_urls", &self.events_webhook_urls.len())
            .field(
                "allow_insecure_targets",
                &self.events_allow_insecure_targets,
            )
            .field("max_attempts", &self.events_max_attempts)
            .finish_non_exhaustive()
    }
}
