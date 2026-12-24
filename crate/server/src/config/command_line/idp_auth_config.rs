use std::collections::HashSet;

use clap::Args;
use clap_config_fallback::ConfigArgs;
use serde::{Deserialize, Serialize};

use crate::{config::IdpConfig as IdpConfigStruct, error::KmsError};

// Support for JWT token inspired by the doc at : https://cloud.google.com/api-gateway/docs/authenticating-users-jwt
// and following pages

#[derive(Debug, Default, Args, ConfigArgs, Deserialize, Serialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct IdpAuthConfig {
    /// JWT authentication provider configuration.
    ///
    /// The expected argument is --jwt-auth-provider="`PROVIDER_CONFIG_1`" --jwt-auth-provider="`PROVIDER_CONFIG_2`" ...
    /// where each `PROVIDER_CONFIG_N` defines one identity provider configuration.
    ///
    /// Each provider configuration `PROVIDER_CONFIG_N` should be in the format: "`JWT_ISSUER_URI,JWKS_URI,JWT_AUDIENCE_1,JWT_AUDIENCE_2,...`"
    /// where:
    /// - `JWT_ISSUER_URI`: The issuer URI of the JWT token (required)
    /// - `JWKS_URI`: The JWKS (JSON Web Key Set) URI (optional, defaults to <JWT_ISSUER_URI>/.well-known/jwks.json)
    /// - `JWT_AUDIENCE_1..N`: One or more audience values for the JWT token (optional)
    ///
    /// Examples:
    /// --jwt-auth-provider="https://accounts.google.com,https://www.googleapis.com/oauth2/v3/certs, kacls-migration, another-audience"
    /// --jwt-auth-provider="https://login.microsoftonline.com/612da4de-35c0-42de-ba56-174b69062c96/v2.0,https://login.microsoftonline.com/612da4de-35c0-42de-ba56-174b69062c96/discovery/v2.0/keys"
    /// --jwt-auth-provider="https://<your-tenant>.<region>.auth0.com/""
    //
    /// This argument can be repeated to configure multiple identity providers.
    #[clap(verbatim_doc_comment, long, env = "KMS_JWT_AUTH_PROVIDER", action = clap::ArgAction::Append)]
    pub jwt_auth_provider: Option<Vec<String>>,

    /// Accept SPIFFE JWT-SVIDs from the configured `--jwt-auth-provider` issuers.
    ///
    /// A SPIFFE JWT-SVID carries no `email` claim, only a `sub` claim shaped as
    /// `spiffe://<trust-domain>/<workload-path>`. When this flag is enabled, a JWT that
    /// validates successfully (signature, issuer, audience, expiry) against a configured
    /// issuer but has no `email` claim is authenticated using its `sub` claim **only if**
    /// `sub` starts with `spiffe://`; every other JWT still requires `email` as before.
    ///
    /// The flag is global: it applies to every `--jwt-auth-provider`. Every provider MUST
    /// specify an audience (`issuer,jwks_uri,audience`), and the SVID MUST carry a matching
    /// `aud` claim; otherwise the server refuses to start, since an SVID minted for another
    /// service could be replayed against the KMS.
    ///
    /// Disabled by default: enabling it only makes sense when the configured issuer(s) are
    /// a SPIFFE-aware JWKS source (e.g. a SPIRE OIDC Discovery Provider).
    #[clap(long, env = "KMS_JWT_SVID_AUTH")]
    pub jwt_svid_auth: bool,

    /// Accept JWTs with no `email` claim from the configured `--jwt-auth-provider` issuers,
    /// identified by their `sub` claim (e.g. Kubernetes projected service account tokens,
    /// whose `sub` is `system:serviceaccount:<namespace>:<name>`).
    ///
    /// A token that validates successfully (signature, issuer, audience, expiry) and has no
    /// `email` claim is authenticated as its `sub`, suffixed `#<issuer>` for every provider
    /// but the first one. A verified `email` still takes priority, and SPIFFE subjects keep
    /// the JWT-SVID path when `--jwt-svid-auth` is also set. The token MUST carry a non-empty
    /// `aud` claim and a non-blank `sub`.
    ///
    /// The flag is global: it applies to every `--jwt-auth-provider`, so enable it only when
    /// every provider's `sub` values can be trusted as KMS user ids. Every provider MUST
    /// specify an audience (`issuer,jwks_uri,audience`), since a token minted for another
    /// service could otherwise be replayed against the KMS, and a distinct issuer, since
    /// subjects are only unique per issuer; otherwise the server refuses to start.
    #[clap(
        long = "jwt-subject-auth",
        id = "jwt_subject_auth",
        env = "KMS_JWT_SUBJECT_AUTH"
    )]
    #[serde(rename = "jwt_subject_auth")]
    pub subject_auth: bool,
}

impl IdpAuthConfig {
    /// Build a JWKS URI using `jwt_issuer_uri` and an optional `jwks_uri`.
    pub(crate) fn uri(jwt_issuer_uri: &str, jwks_uri: Option<&str>) -> String {
        jwks_uri.as_ref().map_or_else(
            || {
                format!(
                    "{}/.well-known/jwks.json",
                    jwt_issuer_uri.trim_end_matches('/')
                )
            },
            std::string::ToString::to_string,
        )
    }

    /// Parse this configuration into one identity provider configuration per JWT authentication provider.
    ///
    /// Each provider configuration string is parsed in the format: "`JWT_ISSUER_URI,JWKS_URI,JWT_AUDIENCE_1,JWT_AUDIENCE_2,...`"
    /// where `JWKS_URI` and `JWT_AUDIENCE_*` are optional and can be empty.
    ///
    /// Duplicate configurations (same JWT issuer URI, JWKS URI, and audience list) are automatically
    /// deduplicated, keeping the position of the first occurrence; the first provider is the one
    /// whose users keep the bare `email` identity. The entire audience list is compared
    /// for equality when determining duplicates.
    pub(crate) fn extract_idp_configs(self) -> Result<Option<Vec<IdpConfigStruct>>, KmsError> {
        self.jwt_auth_provider
            .map(|provider_configs| {
                // Exact duplicates (same full triple) are dropped; order is the configuration order
                type IdpKey = (String, Option<String>, Option<Vec<String>>);
                let mut seen: HashSet<IdpKey> = HashSet::new();
                let mut configs: Vec<IdpConfigStruct> = Vec::new();

                for provider_config in provider_configs {
                    let parts: Vec<&str> = provider_config.split(',').collect();

                    // Extract the issuer URI (first part, required)
                    let jwt_issuer_uri = match parts.first() {
                        Some(issuer) if !issuer.trim().is_empty() => issuer.trim().to_owned(),
                        _ => {
                            return Err(KmsError::InvalidRequest(
                                "JWT provider configuration must contain at least a non-empty \
                                 issuer URI"
                                    .to_owned(),
                            ));
                        }
                    };

                    // Extract JWKS URI (second part, optional)
                    let jwks_uri = parts
                        .get(1)
                        .filter(|s| !s.trim().is_empty())
                        .map(|s| s.trim().to_owned());

                    // Extract JWT audiences (third and subsequent parts, optional)
                    let jwt_audience = parts.get(2..).and_then(|slice| {
                        let audiences: Vec<String> = slice
                            .iter()
                            .map(|s| s.trim().to_owned())
                            .filter(|s| !s.is_empty())
                            .collect();
                        (!audiences.is_empty()).then_some(audiences)
                    });

                    let idp_config = IdpConfigStruct {
                        jwt_issuer_uri: jwt_issuer_uri.clone(),
                        jwks_uri: jwks_uri.clone(),
                        jwt_audience: jwt_audience.clone(),
                    };

                    // Duplicates are identical triples: keeping the first occurrence is equivalent
                    let key = (jwt_issuer_uri, jwks_uri, jwt_audience);
                    if seen.insert(key) {
                        configs.push(idp_config);
                    }
                }

                Ok(configs)
            })
            .transpose()
    }
}

#[cfg(test)]
mod tests {
    use cosmian_logger::{info, log_init};

    use crate::config::IdpAuthConfig;

    #[test]
    fn test_idp_extraction() {
        log_init(None);
        let idp_list = IdpAuthConfig {
            jwt_auth_provider: Some(vec![
                "https://issuer1.com,https://jwks1.com,key1,key2".to_owned(),
                "https://issuer2.com,,key3".to_owned(),
                "https://issuer1.com,https://jwks1.com,key1,key2".to_owned(), // Duplicate
                "https://issuer3.com,,".to_owned(),
            ]),
            jwt_svid_auth: false,
            subject_auth: false,
        };
        let extracted = idp_list.extract_idp_configs().unwrap().unwrap();
        assert_eq!(extracted.len(), 3); // One duplicate should be removed
        info!("Extracted IDP Configs: {:#?}", extracted);
    }

    /// The first provider keeps the bare `email` identity: the order must be stable across restarts.
    #[test]
    fn extract_idp_configs_keeps_configuration_order() {
        let mut providers: Vec<String> = (0..8).map(|i| format!("https://issuer{i}.com")).collect();
        providers.push("https://issuer0.com".to_owned()); // duplicate of the first
        let extracted = IdpAuthConfig {
            jwt_auth_provider: Some(providers),
            jwt_svid_auth: false,
            subject_auth: false,
        }
        .extract_idp_configs()
        .unwrap()
        .unwrap();
        let issuers: Vec<&str> = extracted
            .iter()
            .map(|c| c.jwt_issuer_uri.as_str())
            .collect();
        let expected: Vec<String> = (0..8).map(|i| format!("https://issuer{i}.com")).collect();
        assert_eq!(issuers, expected);
    }

    #[test]
    fn jwt_svid_auth_defaults_to_false() {
        let idp_auth_config = IdpAuthConfig::default();
        assert!(!idp_auth_config.jwt_svid_auth);
    }

    /// `--jwt-subject-auth` is opt-in: absent from the TOML file it stays off, and
    /// `jwt_subject_auth = true` turns it on.
    #[test]
    fn jwt_subject_auth_defaults_to_false_and_parses_from_toml() {
        assert!(!IdpAuthConfig::default().subject_auth);
        let parsed: IdpAuthConfig =
            toml::from_str(r#"jwt_auth_provider = ["https://issuer1.com,,kms"]"#).unwrap();
        assert!(!parsed.subject_auth);
        let parsed: IdpAuthConfig = toml::from_str("jwt_subject_auth = true").unwrap();
        assert!(parsed.subject_auth);
        toml::from_str::<IdpAuthConfig>(r#"jwt_subject_auth = "yes""#)
            .expect_err("a non-boolean value must be refused");
    }

    /// `jwt_svid_auth` is a server-wide opt-in flag; it must not influence how
    /// `--jwt-auth-provider` entries are parsed/deduplicated (non-regression).
    #[test]
    fn jwt_svid_auth_does_not_affect_provider_extraction() {
        let idp_list = IdpAuthConfig {
            jwt_auth_provider: Some(vec![
                "https://issuer1.com,https://jwks1.com,key1".to_owned(),
            ]),
            jwt_svid_auth: true,
            subject_auth: true,
        };
        let extracted = idp_list.extract_idp_configs().unwrap().unwrap();
        assert_eq!(extracted.len(), 1);
    }
}
