//! OPA client configuration types.

use std::{fmt, str::FromStr};

use serde::{Deserialize, Serialize};

/// The OPA evaluation mode for the KMS permission layer.
///
/// An active mode covers every authorization gate: object access (`Get`, `Locate`…), the
/// `Create` gate, the crypto operations (Encrypt, Decrypt, Sign, MAC…) and the lifecycle
/// operations (Destroy, Revoke, Rekey, attribute changes…). Ownership and database grants
/// never bypass it (see `Enforcing` for the native Crypto Officer exception).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub(crate) enum OpaMode {
    /// OPA is not consulted; existing KMS permission logic runs unchanged.
    #[default]
    Disabled,
    /// OPA is the sole decision maker; KMS permission logic is skipped entirely.
    Exclusive,
    /// OPA is authoritative and fails closed: a denial (or an error/timeout) is final, and an
    /// allow is sufficient, with no ownership or grant check.
    /// The KMS permission logic still applies in two cases: native Crypto Officers (and the
    /// ceremony candidates listed in `[roles] crypto_officer_users`) acting on non-HSM objects skip OPA
    /// and use it alone, and HSM-backed objects must pass it after OPA allows.
    Enforcing,
}

impl fmt::Display for OpaMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Disabled => write!(f, "disabled"),
            Self::Exclusive => write!(f, "exclusive"),
            Self::Enforcing => write!(f, "enforcing"),
        }
    }
}

impl FromStr for OpaMode {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_lowercase().as_str() {
            "disabled" => Ok(Self::Disabled),
            "exclusive" => Ok(Self::Exclusive),
            "enforcing" => Ok(Self::Enforcing),
            other => Err(format!(
                "invalid OPA mode '{other}': expected 'disabled', 'exclusive', or 'enforcing'"
            )),
        }
    }
}

/// Configuration for the OPA sidecar integration.
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct OpaParams {
    /// Base URL of the OPA server (e.g. `http://localhost:8181`).
    pub url: String,
    /// Evaluation mode.
    pub mode: OpaMode,
}

impl fmt::Debug for OpaParams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpaParams")
            .field("url", &"<redacted>")
            .field("mode", &self.mode)
            .finish()
    }
}

/// Render an OPA URL for logs and `Debug` output without the credentials it may embed
/// (`reqwest` sends URL userinfo as HTTP Basic, so `--opa-url` can carry a password).
pub(crate) fn redact_url_credentials(raw: &str) -> String {
    url::Url::parse(raw).map_or_else(
        |_e| "<unparsable URL>".to_owned(),
        |mut url| {
            if !url.username().is_empty() || url.password().is_some() {
                // Both setters only fail for cannot-be-a-base URLs, which carry no userinfo.
                let _ignored_user = url.set_username("***");
                let _ignored_password = url.set_password(None);
            }
            url.to_string()
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Credentials embedded in the OPA URL never reach the configuration logged at startup.
    #[test]
    fn test_redact_url_credentials_hides_userinfo() {
        let redacted = redact_url_credentials("https://kms:hunter2@opa.example.org:8181/base");
        assert!(!redacted.contains("hunter2"), "{redacted}");
        assert!(!redacted.contains("kms:"), "{redacted}");
        assert_eq!(redacted, "https://***@opa.example.org:8181/base");
        assert_eq!(
            redact_url_credentials("http://127.0.0.1:8181"),
            "http://127.0.0.1:8181/"
        );
        assert_eq!(redact_url_credentials("not a url"), "<unparsable URL>");
    }

    // ── OpaMode::from_str ────────────────────────────────────────────────────

    /// All three valid mode strings parse to the correct variant.
    #[test]
    fn test_opa_mode_from_str_all_valid_values() {
        assert_eq!("disabled".parse::<OpaMode>().unwrap(), OpaMode::Disabled);
        assert_eq!("exclusive".parse::<OpaMode>().unwrap(), OpaMode::Exclusive);
        assert_eq!("enforcing".parse::<OpaMode>().unwrap(), OpaMode::Enforcing);
    }

    /// Parsing is case-insensitive (`"EXCLUSIVE"`, `"Enforcing"` etc. are accepted).
    #[test]
    fn test_opa_mode_from_str_case_insensitive() {
        assert_eq!("DISABLED".parse::<OpaMode>().unwrap(), OpaMode::Disabled);
        assert_eq!("EXCLUSIVE".parse::<OpaMode>().unwrap(), OpaMode::Exclusive);
        assert_eq!("Enforcing".parse::<OpaMode>().unwrap(), OpaMode::Enforcing);
    }

    /// An unrecognised string returns an `Err` with a helpful message.
    #[test]
    fn test_opa_mode_from_str_invalid_returns_error() {
        let err = "permissive".parse::<OpaMode>().unwrap_err();
        assert!(
            err.contains("invalid OPA mode"),
            "error message should mention 'invalid OPA mode', got: {err}"
        );
        assert!(err.contains("permissive"));
    }

    // ── OpaMode::Display ─────────────────────────────────────────────────────

    /// Each variant formats to the expected lowercase string used in config and logs.
    #[test]
    fn test_opa_mode_display() {
        assert_eq!(OpaMode::Disabled.to_string(), "disabled");
        assert_eq!(OpaMode::Exclusive.to_string(), "exclusive");
        assert_eq!(OpaMode::Enforcing.to_string(), "enforcing");
    }

    // ── OpaMode::Default ─────────────────────────────────────────────────────

    /// `OpaMode::default()` must be `Disabled` so that servers without OPA config
    /// behave identically to pre-OPA deployments (backward-compatibility invariant).
    #[test]
    fn test_opa_mode_default_is_disabled() {
        assert_eq!(OpaMode::default(), OpaMode::Disabled);
    }

    // ── round-trip ───────────────────────────────────────────────────────────

    /// `Display` → `from_str` round-trip is identity for every variant.
    #[test]
    fn test_opa_mode_display_from_str_round_trip() {
        for mode in [OpaMode::Disabled, OpaMode::Exclusive, OpaMode::Enforcing] {
            let s = mode.to_string();
            let parsed: OpaMode = s.parse().expect("round-trip parse must succeed");
            assert_eq!(parsed, mode, "round-trip failed for {mode}");
        }
    }

    #[test]
    fn test_opa_params_debug_redacts_url_credentials() {
        let params = OpaParams {
            url: "http://test-user:test-password@localhost:8181".to_owned(),
            mode: OpaMode::Enforcing,
        };

        let debug = format!("{params:?}");

        assert!(debug.contains("<redacted>"));
        assert!(!debug.contains("test-user"));
        assert!(!debug.contains("test-password"));
    }
}
