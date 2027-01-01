//! OPA (Open Policy Agent) CLI configuration.

use clap::Parser;
use serde::{Deserialize, Serialize};

fn default_opa_mode() -> String {
    "disabled".to_owned()
}

/// OPA sidecar integration configuration.
#[derive(Parser, Serialize, Deserialize, Clone, Debug)]
pub struct OpaConfig {
    /// OPA sidecar base URL (`http://` or `https://`). Requires `--opa-mode exclusive` or
    /// `--opa-mode enforcing`: a URL combined with the default `disabled` mode is refused at
    /// startup. The KMS has no OPA-specific authentication (no bearer token, no client
    /// certificate) and trusts the answers it gets, so keep OPA on the loopback interface or a
    /// trusted private network, or reach it through a TLS-terminating proxy that authenticates
    /// callers. A cleartext `http://` URL to a host other than the loopback interface is refused
    /// unless `--opa-allow-cleartext-http` is set.
    /// Example: `http://localhost:8181`
    #[clap(long, env = "KMS_OPA_URL")]
    pub opa_url: Option<String>,

    /// Accept a cleartext `http://` `--opa-url` to a host other than the loopback interface,
    /// such as a Compose service name. Authorization decisions then travel unencrypted and
    /// unauthenticated: set it only when the network between the KMS and OPA is private and
    /// trusted.
    #[clap(long, env = "KMS_OPA_ALLOW_CLEARTEXT_HTTP")]
    #[serde(default)]
    pub opa_allow_cleartext_http: bool,

    /// OPA evaluation mode: `"disabled"` (default; OPA is not consulted), `"exclusive"` (OPA
    /// only) or `"enforcing"` (OPA is authoritative: an OPA allow is sufficient, with no
    /// ownership or DB grant check, and an OPA denial, error or timeout is final). In
    /// `"enforcing"` mode the KMS permission logic still applies to native Crypto Officers (and
    /// the candidates listed in `[roles] crypto_officer_users`) on non-HSM objects, who skip OPA, and to
    /// HSM-backed objects, which must also pass it after OPA allows. `"exclusive"` and
    /// `"enforcing"` require `--opa-url`.
    #[clap(long, env = "KMS_OPA_MODE", default_value = "disabled")]
    #[serde(default = "default_opa_mode")]
    pub opa_mode: String,
}

impl Default for OpaConfig {
    fn default() -> Self {
        Self {
            opa_url: None,
            opa_allow_cleartext_http: false,
            opa_mode: "disabled".to_owned(),
        }
    }
}

/// `true` for an `http://` URL whose host is not the loopback interface (`localhost`,
/// `127.0.0.0/8`, `::1`): its OPA decisions could be read or forged on the network.
pub(crate) fn is_cleartext_non_loopback(url: &url::Url) -> bool {
    let loopback = match url.host() {
        Some(url::Host::Domain(domain)) => domain.eq_ignore_ascii_case("localhost"),
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    };
    url.scheme() == "http" && !loopback
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::opa::OpaMode;

    // ── OpaConfig::default ──────────────────────────────────────────────────

    /// Default config must have no OPA URL (OPA disabled) and mode string
    /// `"disabled"` — guarantees backward compatibility for operators who
    /// do not configure OPA.
    #[test]
    fn test_opa_config_default_has_no_url_and_disabled_mode() {
        let cfg = OpaConfig::default();
        assert!(
            cfg.opa_url.is_none(),
            "default OPA URL must be None (OPA disabled)"
        );
        assert_eq!(
            cfg.opa_mode, "disabled",
            "default OPA mode must be 'disabled'"
        );
    }

    /// The default mode string must parse as `OpaMode::Disabled`.
    #[test]
    fn test_opa_config_default_mode_string_parses_as_disabled() {
        let cfg = OpaConfig::default();
        let mode: OpaMode = cfg.opa_mode.parse().expect("default mode must be valid");
        assert_eq!(mode, OpaMode::Disabled);
    }
}
