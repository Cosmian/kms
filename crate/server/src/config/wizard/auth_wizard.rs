//! Authentication configuration step of the KMS configuration wizard.
//!
//! Covers: API key, JWT / OIDC, client certificate (mTLS), OPA authorization, default
//! username and UI OIDC settings.

use std::io::Write as _;

use dialoguer::{Confirm, Input, MultiSelect, Select, theme::ColorfulTheme};

use super::PromptResultExt;
use crate::{
    config::{
        AuthVerifierConfig, HttpConfig, IdpAuthConfig, OidcConfig, OpaConfig, UiConfig,
        is_cleartext_non_loopback,
    },
    result::KResult,
};

/// `--opa-mode` values offered when OPA is enabled (`disabled` is the "no" answer).
pub(super) const OPA_MODES: [&str; 2] = ["exclusive", "enforcing"];

/// Wizard-side check of `--opa-url`: the server refuses to start unless it is an `http(s)` URL,
/// so catch the mistake at the prompt rather than in the written config.
pub(super) fn check_opa_url(input: &str) -> Result<(), &'static str> {
    match url::Url::parse(input.trim()) {
        Ok(url) if matches!(url.scheme(), "http" | "https") => Ok(()),
        Ok(_) => Err("The OPA URL must use http:// or https://"),
        Err(_) => Err("Not a valid URL (e.g. http://localhost:8181)"),
    }
}

/// `true` when a `ISSUER_URI[,JWKS_URI[,AUDIENCE...]]` provider string has a non-empty audience.
fn provider_has_audience(provider: &str) -> bool {
    provider
        .split(',')
        .skip(2)
        .any(|audience| !audience.trim().is_empty())
}

/// Issuer URI (first field) of a `ISSUER_URI[,JWKS_URI[,AUDIENCE...]]` provider string: the
/// value `jwt_trust_authorization_claims` must repeat to trust that provider's claims.
fn provider_issuer(provider: &str) -> &str {
    provider.split(',').next().unwrap_or_default().trim()
}

/// Append `audience` to a provider string that has none, keeping the (possibly empty) JWKS URI.
fn with_audience(provider: &str, audience: &str) -> String {
    let issuer = provider_issuer(provider);
    let jwks_uri = provider.split(',').nth(1).unwrap_or_default().trim();
    format!("{issuer},{jwks_uri},{audience}")
}

pub(crate) struct AuthWizardResult {
    pub(crate) idp_auth: IdpAuthConfig,
    /// Auth Verifier server configuration to wire into `ClapConfig.auth_verifier`.
    pub(crate) auth_verifier: AuthVerifierConfig,
    /// OPA authorization sidecar configuration to wire into `ClapConfig.opa`.
    pub(crate) opa: OpaConfig,
    pub(crate) default_username: String,
    pub(crate) force_default_username: bool,
}

pub(crate) fn configure_auth(
    http: &mut HttpConfig,
    ui: &mut UiConfig,
) -> KResult<AuthWizardResult> {
    let theme = ColorfulTheme::default();

    let auth_choices = &[
        "API Key (static token)",
        "JWT / OIDC (for programmatic clients)",
        "Auth Verifier server",
        "Client Certificate (mTLS – configure in TLS section)",
    ];

    let selected = MultiSelect::with_theme(&theme)
        .with_prompt(
            "Select authentication method(s) to enable \
             (space to toggle, enter to confirm)",
        )
        .items(auth_choices)
        .interact()
        .prompt_err()?;

    if selected.is_empty() {
        http.insecure_allow_unauthenticated = Confirm::with_theme(&theme)
            .with_prompt(
                "Allow a non-loopback bind without authentication? Development only; otherwise bind loopback",
            )
            .default(false)
            .interact()
            .prompt_err()?;
    }

    // API key
    let api_token_id: Option<String> = if selected.contains(&0) {
        let token: String = Input::with_theme(&theme)
            .with_prompt("API token value (will be stored in config; keep it secret)")
            .interact_text()
            .prompt_err()?;
        Some(token)
    } else {
        None
    };
    http.api_token_id = api_token_id;

    // JWT / OIDC
    let mut jwt_providers: Vec<String> = Vec::new();
    let mut jwt_trusted_issuers: Vec<String> = Vec::new();
    let mut jwt_svid_auth = false;
    let mut jwt_subject_auth = false;
    let mut ui_oidc = OidcConfig::default();
    let mut auth_verifier = AuthVerifierConfig::default();

    if selected.contains(&1) {
        writeln!(std::io::stdout().lock(), "  Configure JWT/OIDC providers.")?;
        writeln!(
            std::io::stdout().lock(),
            "  Format: ISSUER_URI[,JWKS_URI[,AUDIENCE1,AUDIENCE2,...]]"
        )?;
        loop {
            let provider: String = Input::with_theme(&theme)
                .with_prompt("Provider config string (leave blank to stop)")
                .allow_empty(true)
                .interact_text()
                .prompt_err()?;
            if provider.trim().is_empty() {
                break;
            }
            // Without this, the server ignores the provider's `roles` / `as_rid` claims: only
            // an IdP whose administrators control those claims may feed OPA authorization.
            let trust_claims = Confirm::with_theme(&theme)
                .with_prompt(
                    "Trust this provider's `roles` and `as_rid` claims for authorization (OPA)?",
                )
                .default(false)
                .interact()
                .prompt_err()?;
            if trust_claims {
                jwt_trusted_issuers.push(provider_issuer(&provider).to_owned());
            }
            jwt_providers.push(provider);
            let add_more = Confirm::with_theme(&theme)
                .with_prompt("Add another JWT/OIDC provider?")
                .default(false)
                .interact()
                .prompt_err()?;
            if !add_more {
                break;
            }
        }

        jwt_svid_auth = Confirm::with_theme(&theme)
            .with_prompt(
                "Do these provider(s) issue SPIFFE JWT-SVIDs (tokens with no 'email' claim, \
                 identified by a 'sub' claim shaped as spiffe://<trust-domain>/...), e.g. a \
                 SPIRE OIDC Discovery Provider?",
            )
            .default(false)
            .interact()
            .prompt_err()?;

        jwt_subject_auth = Confirm::with_theme(&theme)
            .with_prompt(
                "Do these provider(s) issue tokens with no 'email' claim to be identified by \
                 their 'sub' claim (e.g. Kubernetes ServiceAccount tokens)?",
            )
            .default(false)
            .interact()
            .prompt_err()?;

        // The server refuses to start with `jwt_svid_auth` or `jwt_subject_auth` unless every
        // provider has an audience: ask for the missing ones rather than writing a config
        // that cannot start.
        if jwt_svid_auth || jwt_subject_auth {
            for provider in &mut jwt_providers {
                if provider_has_audience(provider) {
                    continue;
                }
                let audience: String = Input::with_theme(&theme)
                    .with_prompt(format!(
                        "Audience required for tokens identified by their 'sub' claim, \
                         provider `{provider}`"
                    ))
                    .interact_text()
                    .prompt_err()?;
                *provider = with_audience(provider, audience.trim());
            }
        }

        // UI OIDC
        let configure_ui_oidc = Confirm::with_theme(&theme)
            .with_prompt("Configure OIDC for the web UI?")
            .default(false)
            .interact()
            .prompt_err()?;

        if configure_ui_oidc {
            let client_id: String = Input::with_theme(&theme)
                .with_prompt("UI OIDC client ID")
                .interact_text()
                .prompt_err()?;
            let client_secret: String = dialoguer::Password::with_theme(&theme)
                .with_prompt("UI OIDC client secret")
                .interact()
                .prompt_err()?;
            let issuer_url: String = Input::with_theme(&theme)
                .with_prompt("UI OIDC issuer URL")
                .interact_text()
                .prompt_err()?;
            let logout_url: String = Input::with_theme(&theme)
                .with_prompt("UI OIDC logout URL (optional, leave blank to skip)")
                .allow_empty(true)
                .interact_text()
                .prompt_err()?;
            let trust_authorization_claims = Confirm::with_theme(&theme)
                .with_prompt("Trust administrator-controlled UI OIDC ID-token roles and realm for authorization?")
                .default(false)
                .interact()
                .prompt_err()?;

            ui_oidc = OidcConfig {
                client_id: Some(client_id),
                client_secret: Some(client_secret),
                issuer_url: Some(issuer_url),
                trust_authorization_claims,
                logout_url: if logout_url.trim().is_empty() {
                    None
                } else {
                    Some(logout_url)
                },
            };
        }
    }

    if selected.contains(&2) {
        writeln!(
            std::io::stdout().lock(),
            "  Configure the Auth Verifier server."
        )?;
        let server_url: String = Input::with_theme(&theme)
            .with_prompt("Auth Verifier server URL (e.g. https://auth.example.com)")
            .validate_with(|input: &String| -> Result<(), &str> {
                if input.trim().is_empty() {
                    Err("The Auth Verifier server URL cannot be blank")
                } else {
                    Ok(())
                }
            })
            .interact_text()
            .prompt_err()?;
        let server_url = server_url.trim().to_owned();
        let jwks_uri: String = Input::with_theme(&theme)
            .with_prompt("JWKS URI (leave blank to use <server_url>/.well-known/jwks.json)")
            .allow_empty(true)
            .interact_text()
            .prompt_err()?;
        let accept_invalid_certs: bool = Confirm::with_theme(&theme)
            .with_prompt("Accept invalid TLS certificates when fetching the JWKS? (dev/test only)")
            .default(false)
            .interact()
            .prompt_err()?;
        let enable_ui_login: bool = Confirm::with_theme(&theme)
            .with_prompt("Enable the Web UI login form for the Auth Verifier server?")
            .default(false)
            .interact()
            .prompt_err()?;
        let realm: Option<Vec<String>> = if enable_ui_login {
            let realm: String = Input::with_theme(&theme)
                .with_prompt(
                    "Realm(s) to authenticate the Web UI against (comma-separated for multiple)",
                )
                .interact_text()
                .prompt_err()?;
            let realms: Vec<String> = realm
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect();
            if realms.is_empty() {
                None
            } else {
                Some(realms)
            }
        } else {
            None
        };
        let enable_saml_login: bool = Confirm::with_theme(&theme)
            .with_prompt(
                "Enable Web UI SAML single sign-on through the Auth Verifier server? \
                 (its /saml/ routes must be reverse-proxied on the KMS public HTTPS origin)",
            )
            .default(false)
            .interact()
            .prompt_err()?;
        let saml_realm: Option<String> = if enable_saml_login {
            let saml_realm: String = Input::with_theme(&theme)
                .with_prompt("Auth Verifier realm configured for SAML")
                .interact_text()
                .prompt_err()?;
            Some(saml_realm)
        } else {
            None
        };
        auth_verifier = AuthVerifierConfig {
            auth_verifier_url: Some(server_url),
            auth_verifier_jwks_uri: if jwks_uri.trim().is_empty() {
                None
            } else {
                Some(jwks_uri)
            },
            auth_verifier_realm: realm,
            auth_verifier_saml_realm: saml_realm,
            auth_verifier_accept_invalid_certs: accept_invalid_certs,
        };
    }

    if selected.contains(&3) {
        writeln!(
            std::io::stdout().lock(),
            "  Client certificate (mTLS) authentication is controlled by the \
             '--clients-ca-cert-file' option configured in the TLS section."
        )?;
    }

    let opa = configure_opa(&theme)?;
    if auth_verifier
        .validate_realms_with_opa(opa.opa_url.is_some())
        .is_err()
    {
        let realms: String = Input::with_theme(&theme)
            .with_prompt(
                "Auth Verifier realm(s) whose tokens the KMS accepts, required with OPA \
                 (comma-separated; also enables the Web UI login form)",
            )
            .validate_with(|input: &String| {
                if input.split(',').any(|realm| !realm.trim().is_empty()) {
                    Ok(())
                } else {
                    Err("At least one realm is required when OPA is enabled")
                }
            })
            .interact_text()
            .prompt_err()?;
        auth_verifier.auth_verifier_realm = Some(
            realms
                .split(',')
                .map(str::trim)
                .filter(|realm| !realm.is_empty())
                .map(str::to_owned)
                .collect(),
        );
    }

    // Default username
    let default_username: String = Input::with_theme(&theme)
        .with_prompt("Default username (used when no auth method resolves a user)")
        .default("admin".to_owned())
        .interact_text()
        .prompt_err()?;

    let force_default_username: bool = Confirm::with_theme(&theme)
        .with_prompt("Force the default username even when an authentication method is provided?")
        .default(false)
        .interact()
        .prompt_err()?;

    ui.oidc_auth = ui_oidc;

    Ok(AuthWizardResult {
        idp_auth: IdpAuthConfig {
            jwt_auth_provider: if jwt_providers.is_empty() {
                None
            } else {
                Some(jwt_providers)
            },
            jwt_svid_auth,
            trust_authorization_claims: if jwt_trusted_issuers.is_empty() {
                None
            } else {
                Some(jwt_trusted_issuers)
            },
            subject_auth: jwt_subject_auth,
        },
        auth_verifier,
        opa,
        default_username,
        force_default_username,
    })
}

/// OPA authorization step: enabled → mode → URL. Declining keeps the `disabled` default.
fn configure_opa(theme: &ColorfulTheme) -> KResult<OpaConfig> {
    let enable = Confirm::with_theme(theme)
        .with_prompt(
            "Delegate authorization to an OPA (Open Policy Agent) sidecar, using the roles and \
             domain of trusted tokens?",
        )
        .default(false)
        .interact()
        .prompt_err()?;
    if !enable {
        return Ok(OpaConfig::default());
    }
    let mode = Select::with_theme(theme)
        .with_prompt(
            "OPA mode: exclusive (OPA only) or enforcing (OPA authoritative; Crypto Officers \
             and HSM objects keep the KMS checks)",
        )
        .items(&OPA_MODES)
        .default(0)
        .interact()
        .prompt_err()?;
    // Ask again for a cleartext non-loopback URL whose opt-in is declined: the server refuses it.
    let (opa_url, opa_allow_cleartext_http) = loop {
        let opa_url: String = Input::with_theme(theme)
            .with_prompt(
                "OPA base URL (keep it on loopback or a trusted network, e.g. \
                 http://localhost:8181)",
            )
            .validate_with(|input: &String| check_opa_url(input))
            .interact_text()
            .prompt_err()?;
        let opa_url = opa_url.trim().to_owned();
        if !url::Url::parse(&opa_url).is_ok_and(|url| is_cleartext_non_loopback(&url)) {
            break (opa_url, false);
        }
        if Confirm::with_theme(theme)
            .with_prompt(
                "This http:// URL is not on the loopback interface: authorization decisions \
                 would travel in clear text. Allow it (trusted private network only)?",
            )
            .default(false)
            .interact()
            .prompt_err()?
        {
            break (opa_url, true);
        }
    };
    Ok(OpaConfig {
        opa_url: Some(opa_url),
        opa_allow_cleartext_http,
        opa_mode: OPA_MODES
            .get(mode)
            .copied()
            .unwrap_or("enforcing")
            .to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use super::{OPA_MODES, check_opa_url, provider_has_audience, provider_issuer, with_audience};
    use crate::core::opa::OpaMode;

    #[test]
    fn opa_url_check_accepts_http_urls_only() {
        assert_eq!(check_opa_url("http://localhost:8181"), Ok(()));
        assert_eq!(check_opa_url(" https://opa.example.org:8181/ "), Ok(()));
        for bad in ["", "localhost:8181", "ftp://opa.example.org", "not a url"] {
            assert!(check_opa_url(bad).is_err(), "{bad:?} must be refused");
        }
    }

    /// Every offered mode is an active mode the server parses: the wizard can neither write
    /// a mode the server refuses nor a `disabled` mode alongside a URL.
    #[test]
    fn offered_opa_modes_are_active_server_modes() {
        let modes: Vec<OpaMode> = OPA_MODES
            .iter()
            .map(|m| m.parse().expect("valid mode"))
            .collect();
        assert_eq!(modes, [OpaMode::Exclusive, OpaMode::Enforcing]);
    }

    #[test]
    fn provider_issuer_is_the_trimmed_first_field() {
        assert_eq!(provider_issuer(" https://issuer "), "https://issuer");
        assert_eq!(
            provider_issuer("https://issuer,https://issuer/jwks,aud"),
            "https://issuer"
        );
        assert_ne!(provider_issuer(",https://issuer"), "https://issuer");
    }

    #[test]
    fn detects_missing_audience() {
        assert!(!provider_has_audience("https://issuer"));
        assert!(!provider_has_audience("https://issuer,https://issuer/jwks"));
        assert!(!provider_has_audience(
            "https://issuer,https://issuer/jwks, ,"
        ));
        assert!(provider_has_audience("https://issuer,,cosmian-kms"));
    }

    #[test]
    fn with_audience_keeps_issuer_and_jwks_uri() {
        assert_eq!(
            with_audience("https://issuer", "aud"),
            "https://issuer,,aud"
        );
        assert_eq!(
            with_audience("https://issuer,https://issuer/jwks", "aud"),
            "https://issuer,https://issuer/jwks,aud"
        );
    }
}
