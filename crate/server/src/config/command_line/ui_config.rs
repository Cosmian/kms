use std::{fmt, sync::Arc};

use clap::Args;
use serde::{Deserialize, Serialize};

/// Default UI distribution folder path on Linux.
#[cfg(target_os = "linux")]
const LINUX_UI_DIST_PATH: &str = "/usr/local/cosmian/ui/dist/";

#[cfg(target_os = "windows")]
#[must_use]
pub fn get_default_ui_dist_path() -> String {
    if let Some(path) = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(|p| p.join("ui")))
        && path.join("index.html").exists()
    {
        return path.to_string_lossy().into_owned();
    }
    super::clap_config::windows_install_dir()
        .join("ui")
        .to_string_lossy()
        .into_owned()
}

#[cfg(target_os = "linux")]
#[must_use]
pub fn get_default_ui_dist_path() -> String {
    LINUX_UI_DIST_PATH.to_owned()
}

#[cfg(target_os = "macos")]
#[must_use]
pub fn get_default_ui_dist_path() -> String {
    "/Applications/Cosmian KMS Server.app/Contents/Resources/ui/".to_owned()
}

#[derive(Default, Debug, Args, Deserialize, Serialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct UiConfig {
    /// Disable the embedded web UI. When set to false, the UI HTML assets are
    /// not served and all `/ui/` routes return 404.
    #[arg(long, env = "KMS_UI_ENABLE", default_value = "true")]
    #[serde(default = "default_true")]
    pub enable: bool,

    /// The UI distribution folder
    #[arg(
        short = 'u',
        env = "COSMIAN_UI_DIST_PATH",
        long = "ui-index-html-folder",
        id = "ui_index_html_folder",
        value_name = "UI_INDEX_HTML_FOLDER"
    )]
    #[serde(rename = "ui_index_html_folder")]
    pub index_html_folder: Option<String>,

    /// A secret salt used to derive the session cookie encryption key.
    /// It must be random: at least 32 bytes encoded as hex or base64
    /// (generate one with `openssl rand -hex 32`); passphrases are rejected at startup.
    /// This MUST be identical across all KMS instances behind the same load balancer.
    /// This should only be provided when `ui_index_html_folder` is explicitly defined.
    #[clap(
        verbatim_doc_comment,
        long = "ui-session-salt",
        id = "ui_session_salt",
        value_name = "UI_SESSION_SALT",
        env = "KMS_SESSION_SALT"
    )]
    #[serde(rename = "ui_session_salt")]
    pub session_salt: Option<String>,

    // `#[command(flatten)]` inlines the CLI flags of `OidcConfig`; the TOML layout is the
    // `[ui_config.ui_oidc_auth]` sub-table.
    #[command(flatten)]
    #[serde(rename = "ui_oidc_auth")]
    pub oidc_auth: OidcConfig,
}

impl UiConfig {
    /// Get the UI distribution folder path, resolving the default if not set
    pub fn get_ui_index_html_folder(&self) -> String {
        self.index_html_folder
            .clone()
            .unwrap_or_else(get_default_ui_dist_path)
    }
}

const fn default_true() -> bool {
    true
}

#[derive(Default, Args, Deserialize, Serialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct OidcConfig {
    /// The client ID of the configured OIDC tenant for UI Auth
    #[clap(
        long = "ui-oidc-client-id",
        id = "ui_oidc_client_id",
        value_name = "UI_OIDC_CLIENT_ID",
        env = "UI_OIDC_CLIENT_ID"
    )]
    #[serde(rename = "ui_oidc_client_id")]
    pub client_id: Option<String>,

    /// The client secret of the configured OIDC tenant for UI Auth
    #[clap(
        long = "ui-oidc-client-secret",
        id = "ui_oidc_client_secret",
        value_name = "UI_OIDC_CLIENT_SECRET",
        env = "UI_OIDC_CLIENT_SECRET"
    )]
    #[serde(rename = "ui_oidc_client_secret")]
    pub client_secret: Option<String>,

    /// The issuer URI of the configured OIDC tenant for UI Auth
    #[clap(
        long = "ui-oidc-issuer-url",
        id = "ui_oidc_issuer_url",
        value_name = "UI_OIDC_ISSUER_URL",
        env = "UI_OIDC_ISSUER_URL"
    )]
    #[serde(rename = "ui_oidc_issuer_url")]
    pub issuer_url: Option<String>,

    /// The logout URI of the configured OIDC tenant for UI Auth
    #[clap(
        long = "ui-oidc-logout-url",
        id = "ui_oidc_logout_url",
        value_name = "UI_OIDC_LOGOUT_URL",
        env = "UI_OIDC_LOGOUT_URL"
    )]
    #[serde(rename = "ui_oidc_logout_url")]
    pub logout_url: Option<String>,

    /// Trust administrator-controlled roles and realm claims in this issuer's ID tokens.
    #[clap(
        long = "ui-oidc-trust-authorization-claims",
        id = "ui_oidc_trust_authorization_claims",
        env = "UI_OIDC_TRUST_AUTHORIZATION_CLAIMS"
    )]
    #[serde(rename = "ui_oidc_trust_authorization_claims")]
    pub trust_authorization_claims: bool,
}

/// OIDC endpoints discovered at server startup from the `IdP`'s
/// `.well-known/openid-configuration` document.
///
/// WARNING: `authorization_endpoint` and `token_endpoint` are cached at startup.
/// Changes to the `IdP` configuration (issuer URL, endpoint URLs) require a
/// **server restart** to take effect. The signing keys held by `jwks_manager`
/// are *not* frozen at startup: the UI OIDC callback refreshes them on demand
/// (refresh-on-miss) whenever an unknown `kid` is encountered, so `IdP` signing
/// key rotation does **not** require a restart.
#[derive(Clone, Debug)]
pub struct OidcDiscoveredEndpoints {
    /// The `IdP`'s authorization endpoint URL.
    pub authorization_endpoint: String,
    /// The `IdP`'s token exchange endpoint URL.
    pub token_endpoint: String,
    /// The `JwksManager` pre-loaded with the `IdP`'s signing keys. Refreshed
    /// on demand (refresh-on-miss) when the UI OIDC callback encounters an
    /// unknown `kid`; see `crate::routes::ui_auth::callback`.
    pub jwks_manager: Arc<crate::middlewares::JwksManager>,
}

/// Runtime OIDC configuration combining the static `OidcConfig` with endpoints
/// discovered from the `IdP` at startup.
#[derive(Clone, Debug)]
pub struct OidcRuntimeConfig {
    /// The static OIDC configuration (client ID, secret, issuer URL, logout URL).
    pub config: OidcConfig,
    /// Populated when `ui_oidc_issuer_url` is configured; `None` otherwise.
    pub discovered: Option<OidcDiscoveredEndpoints>,
    /// Issuer of the first JWT identity provider; UI identities from any other issuer are
    /// namespaced `email#issuer`. `None` when no JWT provider is configured.
    pub primary_jwt_issuer: Option<String>,
}

/// Runtime configuration for the Web UI's Auth Verifier server (BFF) login.
///
/// Injected as `app_data` on the `/ui` scope so `crate::routes::ui_auth::login_as` can
/// proxy the browser's username/password (+ optional TOTP) login to the configured
/// Auth Verifier server and validate the JWT it returns.
///
/// `auth_verifier` is the *same* validator built for the bearer-token `AuthVerifier`
/// middleware (see `prepare_kms_server`) — no second JWKS fetch, one session cache.
/// Its embedded JWKS manager is shared with the UI login and SAML session checks.
#[derive(Clone, Debug, Default)]
pub struct AuthVerifierRuntimeConfig {
    /// The static Auth Verifier configuration (server URL, realm, TLS options).
    pub config: crate::config::AuthVerifierConfig,
    /// `Some` when the Auth Verifier server is configured; `None` otherwise, in which
    /// case `login_as` responds with an error indicating it is not configured.
    pub auth_verifier: Option<Arc<crate::middlewares::AuthVerifierValidator>>,
}

impl fmt::Debug for OidcConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut debug_struct = f.debug_struct("OidcConfig");

        if let Some(ui_oidc_client_id) = &self.client_id {
            debug_struct.field("ui_oidc_client_id", ui_oidc_client_id);
        }

        if self.client_secret.is_some() {
            debug_struct.field("ui_oidc_client_secret", &"****");
        }

        if let Some(ui_oidc_issuer_url) = &self.issuer_url {
            debug_struct.field("ui_oidc_issuer_url", ui_oidc_issuer_url);
        }
        if let Some(ui_oidc_logout_url) = &self.logout_url {
            debug_struct.field("ui_oidc_logout_url", ui_oidc_logout_url);
        }
        debug_struct.field(
            "ui_oidc_trust_authorization_claims",
            &self.trust_authorization_claims,
        );

        debug_struct.finish()
    }
}

#[cfg(test)]
mod tests {
    use clap::Parser;

    use super::*;

    #[derive(Parser)]
    struct TestArgs {
        #[command(flatten)]
        oidc: OidcConfig,
    }

    #[test]
    fn oidc_claim_trust_is_explicitly_opt_in() {
        let default: OidcConfig = serde_json::from_value(serde_json::json!({})).expect("config");
        assert!(!default.trust_authorization_claims);
        let enabled: OidcConfig =
            serde_json::from_value(serde_json::json!({"ui_oidc_trust_authorization_claims": true}))
                .expect("config");
        assert!(enabled.trust_authorization_claims);
        assert!(
            !TestArgs::parse_from(["kms"])
                .oidc
                .trust_authorization_claims
        );
        assert!(
            TestArgs::parse_from(["kms", "--ui-oidc-trust-authorization-claims"])
                .oidc
                .trust_authorization_claims
        );
    }
}
