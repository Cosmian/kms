//! Webhook URL validation, payload signing and one delivery attempt.

use std::net::SocketAddr;

use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_0::kmip_types::HashingAlgorithm;
use url::{Host, Url};
use zeroize::Zeroizing;

use crate::{
    core::{
        certificate::{is_blocked_hostname, is_blocked_ip},
        operations::compute_hmac,
    },
    error::KmsError,
    result::KResult,
};

/// Validate a webhook URL: `https` (or `http` when `allow_insecure`), a host, no credentials,
/// and, unless `allow_insecure`, no private, loopback, link-local or internal-name target.
///
/// A host name is resolved at delivery time (see [`post`]), where the answer is checked again.
///
/// # Errors
/// `InvalidRequest` describing the violated rule; the URL itself is never echoed (it may carry
/// a token).
pub(crate) fn validate_webhook_url(url: &str, allow_insecure: bool) -> KResult<Url> {
    let invalid = |why: &str| KmsError::InvalidRequest(format!("invalid webhook URL: {why}"));
    let parsed = Url::parse(url).map_err(|_e| invalid("not a valid URL"))?;
    match parsed.scheme() {
        "https" => {}
        "http" if allow_insecure => {}
        _ => return Err(invalid("the scheme must be https")),
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(invalid("credentials in the URL are not allowed"));
    }
    let host = parsed.host().ok_or_else(|| invalid("a host is required"))?;
    if !allow_insecure {
        let blocked = match host {
            Host::Ipv4(ip) => is_blocked_ip(ip.into()),
            Host::Ipv6(ip) => is_blocked_ip(ip.into()),
            Host::Domain(name) => is_blocked_hostname(name),
        };
        if blocked {
            return Err(invalid(
                "the host is private, loopback, link-local or internal",
            ));
        }
    }
    Ok(parsed)
}

/// Signing key of a subscription: `HMAC-SHA256(secret, "cosmian-kms-events-v1:" || id)`.
///
/// # Errors
/// If the HMAC computation fails.
pub(crate) fn derive_subscription_secret(
    secret: &[u8],
    subscription_id: &str,
) -> KResult<Zeroizing<Vec<u8>>> {
    let data = format!("cosmian-kms-events-v1:{subscription_id}");
    Ok(Zeroizing::new(compute_hmac(
        secret,
        data.as_bytes(),
        HashingAlgorithm::SHA256,
    )?))
}

/// Hex HMAC-SHA256 of `"{timestamp}.{body}"`: the `X-KMS-Signature` value is `sha256=<this>`.
pub(crate) fn sign(key: &[u8], timestamp: i64, body: &[u8]) -> KResult<String> {
    let mut data = format!("{timestamp}.").into_bytes();
    data.extend_from_slice(body);
    Ok(hex::encode(compute_hmac(
        key,
        &data,
        HashingAlgorithm::SHA256,
    )?))
}

/// A failed delivery attempt.
pub(super) struct DeliveryError {
    /// Worth retrying (network error, timeout, 5xx, 429, 408).
    pub(super) retryable: bool,
    /// Never contains the URL.
    pub(super) message: String,
}

/// One signed `POST` of `body`. Redirects are never followed and proxies are ignored, so the
/// connection goes only to the addresses checked here.
pub(super) async fn post(
    url: &Url,
    body: &[u8],
    headers: &[(&'static str, String)],
    allow_insecure: bool,
    timeout: std::time::Duration,
) -> Result<(), DeliveryError> {
    let permanent = |message: String| DeliveryError {
        retryable: false,
        message,
    };
    let mut builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .timeout(timeout);
    if let Some(Host::Domain(name)) = url.host() {
        let port = url
            .port_or_known_default()
            .ok_or_else(|| permanent("the URL has no port".to_owned()))?;
        let addrs: Vec<SocketAddr> = tokio::net::lookup_host((name, port))
            .await
            .map_err(|e| DeliveryError {
                retryable: true,
                message: format!("cannot resolve the webhook host: {e}"),
            })?
            .collect();
        if addrs.is_empty() || (!allow_insecure && addrs.iter().any(|a| is_blocked_ip(a.ip()))) {
            return Err(permanent(
                "the webhook host resolves to a forbidden address".to_owned(),
            ));
        }
        builder = builder.resolve_to_addrs(name, &addrs);
    }
    let client = builder
        .build()
        .map_err(|e| permanent(format!("cannot build the HTTP client: {}", e.without_url())))?;
    let mut request = client
        .post(url.clone())
        .header(
            "Content-Type",
            "application/cloudevents+json; charset=utf-8",
        )
        .body(body.to_vec());
    for (name, value) in headers {
        request = request.header(*name, value);
    }
    let response = request.send().await.map_err(|e| DeliveryError {
        retryable: true,
        message: format!("request failed: {}", e.without_url()),
    })?;
    let status = response.status();
    if status.is_success() {
        return Ok(());
    }
    Err(DeliveryError {
        retryable: status.is_server_error() || matches!(status.as_u16(), 408 | 429),
        message: format!("HTTP {}", status.as_u16()),
    })
}
