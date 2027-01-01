use clap::Args;
use serde::{Deserialize, Deserializer, Serialize, de};

/// Deserialize `auth_verifier_realm` accepting both a single string and a list.
///
/// ```toml
/// auth_verifier_realm = "acme.com"                    # still works
/// auth_verifier_realm = ["acme.com", "partner.com"]   # new multi-realm form
/// ```
fn deserialize_realm_list<'de, D>(deserializer: D) -> Result<Option<Vec<String>>, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum StringOrList {
        One(String),
        Many(Vec<String>),
    }

    let opt: Option<StringOrList> = Option::deserialize(deserializer)?;
    match opt {
        None => Ok(None),
        Some(StringOrList::One(s)) if s.is_empty() => {
            Err(de::Error::custom("auth_verifier_realm must not be empty"))
        }
        Some(StringOrList::One(s)) => Ok(Some(vec![s])),
        Some(StringOrList::Many(v)) if v.is_empty() => Err(de::Error::custom(
            "auth_verifier_realm list must not be empty",
        )),
        Some(StringOrList::Many(v)) => Ok(Some(v)),
    }
}

/// Configuration for the Auth Verifier server (server-side).
///
/// When configured, the KMS server validates bearer tokens issued by the Cosmian
/// authentication server.  These tokens use `sub` as the user identity (not `email`)
/// and may not carry a `kid` header field.
///
/// Provide the address of the Auth Verifier server:
/// ```toml
/// [auth_verifier]
/// auth_verifier_url           = "https://localhost:8443"
/// auth_verifier_accept_invalid_certs = false   # set true only for dev/test
/// # Required in addition to the above to enable the Web UI login form:
/// auth_verifier_realm                = "kms"
/// # Optional: enable Web UI SAML single sign-on for this realm:
/// auth_verifier_saml_realm           = "kms-saml"
/// ```
///
/// The JWKS endpoint is derived automatically from `auth_verifier_url` as
/// `{auth_verifier_url}/.well-known/jwks.json` unless overridden via
/// `auth_verifier_jwks_uri`.
///
/// TOML-only: `ClapConfig` skips this section (`#[clap(skip)]`), so the `--auth-verifier-*`
/// flags and `KMS_AUTH_VERIFIER_*` variables named below only document the keys; they are
/// not read.
#[derive(Args, Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct AuthVerifierConfig {
    /// Base URL of the Auth Verifier server (e.g. `https://auth.example.com`).
    ///
    /// When set, the KMS validates bearer tokens and session cookies against the JWKS
    /// published by this server, and checks that the session is still live with
    /// `GET {auth_verifier_url}/whoami` (result cached 30 s). The server must therefore be
    /// reachable at runtime: requests are rejected while it is unreachable.
    /// The `sub` claim is used as the user identity.
    #[clap(long, env = "KMS_AUTH_VERIFIER_URL", verbatim_doc_comment)]
    pub auth_verifier_url: Option<String>,

    /// JWKS URI of the Auth Verifier server.
    ///
    /// Defaults to `{auth_verifier_url}/.well-known/jwks.json` when not set.
    #[clap(long, env = "KMS_AUTH_VERIFIER_JWKS_URI", verbatim_doc_comment)]
    pub auth_verifier_jwks_uri: Option<String>,

    /// Realm(s) for Auth Verifier Web UI login and bearer tokens.
    ///
    /// Required to enable the Web UI login form (`POST /ui/login_as`).
    /// When set, bearer tokens must also have been issued for one of these realms.
    /// Tokens from the admin realm are always rejected. When unset, the UI
    /// falls back to another configured authentication method (OIDC/JWT or client certificate).
    ///
    /// Accepts a single realm name or a list:
    ///
    /// ```toml
    /// auth_verifier_realm = "acme.com"                    # single realm
    /// auth_verifier_realm = ["acme.com", "partner.com"]   # multi-realm
    /// ```
    ///
    /// When multiple realms are configured the Web UI shows a realm selector before
    /// the username/password form. Users of the second and later realms are identified
    /// as `sub#<realm>`; users of the first realm keep their bare `sub`.
    #[clap(
        long,
        env = "KMS_AUTH_VERIFIER_REALM",
        value_delimiter = ',',
        verbatim_doc_comment
    )]
    #[serde(
        default,
        deserialize_with = "deserialize_realm_list",
        skip_serializing_if = "Option::is_none"
    )]
    pub auth_verifier_realm: Option<Vec<String>>,

    /// Auth Verifier realm configured for SAML 2.0 single sign-on in the Web UI.
    ///
    /// When set, the Web UI offers SAML sign-in and the KMS accepts the Auth
    /// Verifier `_ea_` session cookie, but only for tokens issued for this realm.
    /// The Auth Verifier `/saml/` routes must be served from the KMS public origin
    /// (reverse proxy) so the browser sends the cookie to the KMS, and
    /// `kms_public_url` must use `https://`.
    #[clap(long, env = "KMS_AUTH_VERIFIER_SAML_REALM", verbatim_doc_comment)]
    pub auth_verifier_saml_realm: Option<String>,

    /// Accept invalid or self-signed TLS certificates when fetching the JWKS.
    ///
    /// **Development and testing only.** Never set this in production.
    #[clap(
        long,
        env = "KMS_AUTH_VERIFIER_ACCEPT_INVALID_CERTS",
        default_value = "false",
        verbatim_doc_comment
    )]
    pub auth_verifier_accept_invalid_certs: bool,
}

impl AuthVerifierConfig {
    /// Returns `true` if the Auth Verifier server is configured (i.e. a server URL is set).
    #[must_use]
    pub const fn is_enabled(&self) -> bool {
        self.auth_verifier_url.is_some()
    }

    /// Returns `true` if the Web UI login form for the Auth Verifier server
    /// should be enabled, i.e. both `auth_verifier_url` and at least one realm
    /// are configured.
    #[must_use]
    pub fn ui_login_enabled(&self) -> bool {
        self.auth_verifier_url.is_some()
            && self
                .auth_verifier_realm
                .as_ref()
                .is_some_and(|v| !v.is_empty())
    }

    /// Returns the list of configured realms, or an empty slice when none are set.
    #[must_use]
    pub fn realms(&self) -> &[String] {
        self.auth_verifier_realm.as_deref().unwrap_or(&[])
    }

    /// Returns the SAML realm whose `_ea_` session cookies the KMS accepts, or `None`
    /// when SAML single sign-on is disabled (no server URL or no SAML realm).
    #[must_use]
    pub fn saml_session_realm(&self) -> Option<&str> {
        self.auth_verifier_url
            .as_ref()
            .and(self.auth_verifier_saml_realm.as_deref())
    }

    /// Checks `auth_verifier_realm`: the Auth Verifier admin realm (`_`) is always rejected
    /// at login and for bearer tokens, so configuring it would only fail at runtime.
    ///
    /// # Errors
    /// Returns the reason when one of the `auth_verifier_realm` entries is blank or the admin
    /// realm `_`.
    pub fn validate_realm(&self) -> Result<(), String> {
        if self.realms().iter().any(|realm| realm.trim().is_empty()) {
            return Err("auth_verifier_realm: realm entries must not be empty".to_owned());
        }
        if self.realms().iter().any(|realm| realm == "_") {
            return Err(
                "auth_verifier_realm: the admin realm `_` cannot be used for KMS authentication; create a dedicated realm"
                    .to_owned(),
            );
        }
        Ok(())
    }

    /// Checks that OPA only receives the `roles` and `as_rid` of realms the operator listed.
    ///
    /// Without `auth_verifier_realm`, bearer tokens of every non-admin realm of the Auth
    /// Verifier are accepted, so with OPA active the administrator of any realm (another
    /// application's, for instance) could give its users OPA roles such as `SuperAdmin`.
    ///
    /// # Errors
    /// Returns the reason when OPA is active, the Auth Verifier is enabled and no realm is listed.
    pub fn validate_realms_with_opa(&self, opa_active: bool) -> Result<(), String> {
        if opa_active && self.is_enabled() && self.realms().is_empty() {
            return Err(
                "auth_verifier_realm must list the realms whose tokens the KMS accepts when OPA \
                 is enabled (opa_mode exclusive or enforcing): otherwise the roles and domain of \
                 a token of any realm of the Auth Verifier reach OPA"
                    .to_owned(),
            );
        }
        Ok(())
    }

    /// Checks the SAML settings: the realm must not be empty or the Auth Verifier admin
    /// realm (`_`), whose password-login sessions would otherwise be accepted as KMS
    /// users, and `auth_verifier_url` must use `https://` because the session cookie, a
    /// bearer credential, is sent to it on logout.
    ///
    /// # Errors
    /// Returns the reason when `auth_verifier_saml_realm` is set and a setting is unsafe.
    pub fn validate_saml(&self) -> Result<(), String> {
        let Some(realm) = self.auth_verifier_saml_realm.as_deref() else {
            return Ok(());
        };
        if realm.trim().is_empty() || realm == "_" {
            return Err(
                "auth_verifier_saml_realm must be a regular realm: not empty and not the admin realm `_`"
                    .to_owned(),
            );
        }
        let https = self
            .auth_verifier_url
            .as_deref()
            .is_some_and(|url| url::Url::parse(url).is_ok_and(|parsed| parsed.scheme() == "https"));
        if self.auth_verifier_url.is_some() && !https {
            return Err(
                "auth_verifier_saml_realm requires auth_verifier_url to use https://".to_owned(),
            );
        }
        Ok(())
    }

    /// Returns the effective JWKS URI:
    /// - `auth_verifier_jwks_uri` if explicitly set, or
    /// - `{auth_verifier_url}/.well-known/jwks.json` otherwise.
    ///
    /// Returns `None` when `auth_verifier_url` is not configured.
    #[must_use]
    pub fn jwks_uri(&self) -> Option<String> {
        self.auth_verifier_url.as_ref().map(|url| {
            self.auth_verifier_jwks_uri
                .clone()
                .unwrap_or_else(|| format!("{}/.well-known/jwks.json", url.trim_end_matches('/')))
        })
    }
}

#[cfg(test)]
#[expect(
    clippy::panic_in_result_fn,
    reason = "Result-returning tests assert with assert!/assert_eq!"
)]
mod tests {
    use super::AuthVerifierConfig;

    fn saml_config(url: &str, realm: &str) -> AuthVerifierConfig {
        AuthVerifierConfig {
            auth_verifier_url: Some(url.to_owned()),
            auth_verifier_saml_realm: Some(realm.to_owned()),
            ..AuthVerifierConfig::default()
        }
    }

    #[test]
    fn test_validate_saml_accepts_https_url_and_regular_realm() {
        assert_eq!(
            saml_config("https://auth.example.com", "kms-saml").validate_saml(),
            Ok(())
        );
        assert_eq!(AuthVerifierConfig::default().validate_saml(), Ok(()));
    }

    #[test]
    fn test_validate_realm_rejects_admin_realm() {
        let with_realm = |realm: Option<&str>| AuthVerifierConfig {
            auth_verifier_realm: realm.map(|realm| vec![realm.to_owned()]),
            ..AuthVerifierConfig::default()
        };
        assert!(with_realm(Some("_")).validate_realm().is_err());
        let mixed = AuthVerifierConfig {
            auth_verifier_realm: Some(vec!["kms".to_owned(), "_".to_owned()]),
            ..AuthVerifierConfig::default()
        };
        assert!(mixed.validate_realm().is_err());
        assert_eq!(with_realm(Some("kms")).validate_realm(), Ok(()));
        assert_eq!(with_realm(None).validate_realm(), Ok(()));
    }

    #[test]
    fn test_validate_realms_with_opa_requires_a_realm_list() {
        let enabled = |realm: Option<&str>| AuthVerifierConfig {
            auth_verifier_url: Some("https://auth.example.com".to_owned()),
            auth_verifier_realm: realm.map(|realm| vec![realm.to_owned()]),
            ..AuthVerifierConfig::default()
        };
        assert!(enabled(None).validate_realms_with_opa(true).is_err());
        assert_eq!(enabled(Some("kms")).validate_realms_with_opa(true), Ok(()));
        // Without OPA, an unset list keeps accepting every non-admin realm.
        assert_eq!(enabled(None).validate_realms_with_opa(false), Ok(()));
        // A disabled Auth Verifier contributes no token.
        assert_eq!(
            AuthVerifierConfig::default().validate_realms_with_opa(true),
            Ok(())
        );
    }

    #[test]
    fn test_validate_realm_rejects_blank_entry() {
        for realms in [vec![""], vec!["kms", " "]] {
            let cfg = AuthVerifierConfig {
                auth_verifier_realm: Some(realms.iter().map(|r| (*r).to_owned()).collect()),
                ..AuthVerifierConfig::default()
            };
            assert!(cfg.validate_realm().is_err(), "{realms:?}");
        }
    }

    #[test]
    fn test_validate_saml_rejects_empty_and_admin_realm() {
        for realm in ["", "  ", "_"] {
            assert!(
                saml_config("https://auth.example.com", realm)
                    .validate_saml()
                    .is_err(),
                "realm {realm:?} must be rejected"
            );
        }
    }

    #[test]
    fn test_validate_saml_rejects_non_https_server_url() {
        for url in ["http://auth.example.com", "auth.example.com", ""] {
            assert!(
                saml_config(url, "kms-saml").validate_saml().is_err(),
                "url {url:?} must be rejected"
            );
        }
    }

    #[test]
    fn test_jwks_uri_default() {
        let cfg = AuthVerifierConfig {
            auth_verifier_url: Some("https://auth.example.com".to_owned()),
            ..AuthVerifierConfig::default()
        };
        assert_eq!(
            cfg.jwks_uri(),
            Some("https://auth.example.com/.well-known/jwks.json".to_owned())
        );
    }

    #[test]
    fn test_jwks_uri_explicit() {
        let cfg = AuthVerifierConfig {
            auth_verifier_url: Some("https://auth.example.com".to_owned()),
            auth_verifier_jwks_uri: Some("https://auth.example.com/custom/jwks".to_owned()),
            ..AuthVerifierConfig::default()
        };
        assert_eq!(
            cfg.jwks_uri(),
            Some("https://auth.example.com/custom/jwks".to_owned())
        );
    }

    #[test]
    fn test_jwks_uri_trailing_slash_stripped() {
        let cfg = AuthVerifierConfig {
            auth_verifier_url: Some("https://auth.example.com/".to_owned()),
            ..AuthVerifierConfig::default()
        };
        assert_eq!(
            cfg.jwks_uri(),
            Some("https://auth.example.com/.well-known/jwks.json".to_owned())
        );
    }

    #[test]
    fn test_not_enabled_without_url() {
        let cfg = AuthVerifierConfig::default();
        assert!(!cfg.is_enabled());
        assert_eq!(cfg.jwks_uri(), None);
    }

    #[test]
    fn test_ui_login_enabled_requires_both_url_and_realm() {
        let mut cfg = AuthVerifierConfig::default();
        assert!(!cfg.ui_login_enabled());

        cfg.auth_verifier_url = Some("https://auth.example.com".to_owned());
        assert!(!cfg.ui_login_enabled());

        // Single realm via vec
        cfg.auth_verifier_realm = Some(vec!["kms".to_owned()]);
        assert!(cfg.ui_login_enabled());
        assert_eq!(cfg.realms(), &["kms"]);

        // Multiple realms
        cfg.auth_verifier_realm = Some(vec!["acme.com".to_owned(), "partner.com".to_owned()]);
        assert!(cfg.ui_login_enabled());
        assert_eq!(cfg.realms(), &["acme.com", "partner.com"]);
        assert_eq!(cfg.realms().first().map(String::as_str), Some("acme.com"));
    }

    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "test assertions report deserialization failures directly"
    )]
    fn test_realm_deserializes_single_string() -> Result<(), Box<dyn std::error::Error>> {
        let toml = r#"
            auth_verifier_url = "https://auth.example.com"
            auth_verifier_realm = "acme.com"
        "#;
        let cfg: AuthVerifierConfig = toml::from_str(toml)?;
        assert_eq!(cfg.realms(), &["acme.com"]);
        assert!(cfg.ui_login_enabled());
        Ok(())
    }

    #[test]
    fn test_realm_rejects_empty_string_and_empty_list() {
        for value in [r#""""#, "[]"] {
            let toml = format!(
                "auth_verifier_url = \"https://auth.example.com\"\nauth_verifier_realm = {value}"
            );
            let err = toml::from_str::<AuthVerifierConfig>(&toml)
                .err()
                .map(|e| e.to_string())
                .unwrap_or_default();
            assert!(err.contains("must not be empty"), "{value}: {err}");
        }
    }

    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "test assertions report deserialization failures directly"
    )]
    fn test_realm_deserializes_list() -> Result<(), Box<dyn std::error::Error>> {
        let toml = r#"
            auth_verifier_url = "https://auth.example.com"
            auth_verifier_realm = ["acme.com", "partner.com"]
        "#;
        let cfg: AuthVerifierConfig = toml::from_str(toml)?;
        assert_eq!(cfg.realms(), &["acme.com", "partner.com"]);
        assert_eq!(cfg.realms().first().map(String::as_str), Some("acme.com"));
        assert!(cfg.ui_login_enabled());
        Ok(())
    }

    #[test]
    fn test_saml_session_realm_requires_both_url_and_saml_realm() {
        let mut cfg = AuthVerifierConfig {
            auth_verifier_saml_realm: Some("kms-saml".to_owned()),
            ..AuthVerifierConfig::default()
        };
        assert_eq!(cfg.saml_session_realm(), None);

        cfg.auth_verifier_url = Some("https://auth.example.com".to_owned());
        assert_eq!(cfg.saml_session_realm(), Some("kms-saml"));

        cfg.auth_verifier_saml_realm = None;
        cfg.auth_verifier_realm = Some(vec!["kms".to_owned()]);
        assert_eq!(cfg.saml_session_realm(), None);
    }

    /// Verify that the canonical `[auth_verifier]` section parses correctly and
    /// enables both bearer-token validation and the Web UI login form.
    #[test]
    fn test_auth_verifier_toml_config_parses() -> Result<(), Box<dyn std::error::Error>> {
        let config_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../test_configs/server/auth/verifier.toml");
        let toml_content = std::fs::read_to_string(&config_path)
            .map_err(|e| format!("failed to read {}: {e}", config_path.display()))?;

        // Extract just the [auth_verifier] section and parse it.
        let parsed: toml::Value = toml::from_str(&toml_content)?;
        let auth_section = parsed
            .get("auth_verifier")
            .ok_or("missing [auth_verifier] section")?;

        let cfg: AuthVerifierConfig = auth_section.clone().try_into()?;

        assert!(cfg.is_enabled(), "auth_verifier_url must be set");
        assert!(
            cfg.ui_login_enabled(),
            "both URL and realm must be set for UI login"
        );
        assert_eq!(
            cfg.auth_verifier_url.as_deref(),
            Some("https://localhost:8443")
        );
        assert_eq!(cfg.realms(), ["kms"]);
        assert!(cfg.auth_verifier_accept_invalid_certs);
        assert_eq!(
            cfg.jwks_uri().as_deref(),
            Some("https://localhost:8443/.well-known/jwks.json")
        );
        Ok(())
    }
}
