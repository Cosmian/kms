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

/// Label of the NIST SP 800-108r1 derivation of the webhook signing keys.
const SUBSCRIPTION_KEY_LABEL: &[u8] = b"cosmian-kms-events-v1";

/// Signing key of a subscription (`config:<n>` for the `n`-th configured webhook): NIST SP
/// 800-108r1 KDF in counter mode, PRF HMAC-SHA256, `Label = "cosmian-kms-events-v1"`,
/// `Context = id`, 32-bit counter and length, 256-bit output. That output is a single PRF block,
/// so the KDF is one HMAC of `[1]_32 || Label || 0x00 || Context || [256]_32` (the same as
/// OpenSSL `KBKDF` with `salt` = label and `info` = context).
///
/// # Errors
/// If the HMAC computation fails.
pub(crate) fn derive_subscription_secret(
    secret: &[u8],
    subscription_id: &str,
) -> KResult<Zeroizing<Vec<u8>>> {
    let mut data = 1_u32.to_be_bytes().to_vec();
    data.extend_from_slice(SUBSCRIPTION_KEY_LABEL);
    data.push(0);
    data.extend_from_slice(subscription_id.as_bytes());
    data.extend_from_slice(&256_u32.to_be_bytes());
    Ok(Zeroizing::new(compute_hmac(
        secret,
        &data,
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

impl DeliveryError {
    pub(super) const fn permanent(message: String) -> Self {
        Self {
            retryable: false,
            message,
        }
    }

    pub(super) const fn retryable(message: String) -> Self {
        Self {
            retryable: true,
            message,
        }
    }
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
    let mut builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .timeout(timeout);
    if let Some(Host::Domain(name)) = url.host() {
        let port = url
            .port_or_known_default()
            .ok_or_else(|| DeliveryError::permanent("the URL has no port".to_owned()))?;
        let addrs: Vec<SocketAddr> = tokio::net::lookup_host((name, port))
            .await
            .map_err(|e| DeliveryError::retryable(format!("cannot resolve the webhook host: {e}")))?
            .collect();
        if addrs.is_empty() || (!allow_insecure && addrs.iter().any(|a| is_blocked_ip(a.ip()))) {
            return Err(DeliveryError::permanent(
                "the webhook host resolves to a forbidden address".to_owned(),
            ));
        }
        builder = builder.resolve_to_addrs(name, &addrs);
    }
    let client = builder.build().map_err(|e| {
        DeliveryError::permanent(format!("cannot build the HTTP client: {}", e.without_url()))
    })?;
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
    let response = request
        .send()
        .await
        .map_err(|e| DeliveryError::retryable(format!("request failed: {}", e.without_url())))?;
    let status = response.status();
    if status.is_success() {
        return Ok(());
    }
    Err(DeliveryError {
        retryable: status.is_server_error() || matches!(status.as_u16(), 408 | 429),
        message: format!("HTTP {}", status.as_u16()),
    })
}

#[cfg(test)]
mod tests {
    use super::{derive_subscription_secret, post};

    /// Known answer from OpenSSL `KBKDF` (`openssl kdf -keylen 32 -kdfopt mac:HMAC -kdfopt
    /// digest:SHA256 -kdfopt hexkey:<key> -kdfopt salt:cosmian-kms-events-v1 -kdfopt
    /// info:config:0 KBKDF`), so receivers can derive the key with any SP 800-108 library.
    #[test]
    fn subscription_key_is_sp800_108_counter_mode() {
        let key: Vec<u8> = (0..32).collect();
        let derived = derive_subscription_secret(&key, "config:0").expect("HMAC-SHA256");
        assert_eq!(
            hex::encode(derived.as_slice()),
            "d2f951089c9e38d4a75dff9ecc4fb88504931ae5416c9d8e0842cd2d4b0467fa"
        );
    }

    /// A host name that resolves to a loopback address at delivery time (DNS rebinding) is
    /// refused for good, without connecting.
    #[tokio::test]
    async fn host_resolving_to_a_forbidden_address_is_refused() {
        let url = url::Url::parse("https://localhost:9/hook").expect("URL");
        let error = post(&url, b"{}", &[], false, std::time::Duration::from_secs(1))
            .await
            .expect_err("loopback must be refused");
        assert!(!error.retryable);
        assert!(
            error.message.contains("forbidden address"),
            "{}",
            error.message
        );
    }
}
