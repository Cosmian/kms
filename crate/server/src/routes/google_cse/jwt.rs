use std::{collections::HashMap, sync::Arc};

use cosmian_logger::{debug, trace};
use jsonwebtoken::{DecodingKey, Validation, decode, decode_header};

use super::operations::Role;
use crate::{
    config::ProxyParams,
    core::KMS,
    error::KmsError,
    kms_ensure,
    middlewares::{
        JwksManager, JwtConfig, JwtTokenHeaders, UserClaim, UserId, refresh_jwks_for_token,
        reject_reserved_service_identity,
    },
    result::KResult,
    routes::google_cse::build_google_cse_url,
};

// Default JWT issuer URI
#[cfg(test)]
const JWT_ISSUER_URI: &str = "https://accounts.google.com";

// Default JWT Set URI
#[cfg(test)]
const JWKS_URI: &str = "https://www.googleapis.com/oauth2/v3/certs";

static APPLICATIONS: &[&str; 6] = &[
    "meet",
    "drive",
    "gmail",
    "calendar",
    "migration",
    "gmail-sta",
];

fn get_jwks_uri(application: &str) -> String {
    if application == "migration" {
        "https://www.googleapis.com/service_accounts/v1/jwk/apps-security-cse-kaclscommunication@system.gserviceaccount.com".to_owned()
    } else {
        std::env::var(format!(
            "KMS_GOOGLE_CSE_{}_JWKS_URI",
            application.to_uppercase()
        ))
        .unwrap_or_else(|_| {
            format!(
                "https://www.googleapis.com/service_accounts/v1/jwk/gsuitecse-tokenissuer-{application}@system.gserviceaccount.com"
            )
        })
    }
}

/// List the possible JWKS URI for all the supported application
#[must_use]
pub fn list_jwks_uri(url_whitelist: Option<Vec<String>>) -> Vec<String> {
    let mut uris = APPLICATIONS
        .iter()
        .map(|app| get_jwks_uri(app))
        .collect::<Vec<_>>();

    if let Some(whitelist) = url_whitelist {
        uris.extend(whitelist.into_iter().map(|uri| format!("{uri}/certs")));
    }

    uris
}

/// Build one `JwtConfig` per whitelisted external KACLS, each verified only
/// against the keys published at its own `{url}/certs`.
pub async fn list_jwt_configurations(
    url_whitelist: &[String],
    proxy_params: Option<&ProxyParams>,
) -> KResult<Vec<JwtConfig>> {
    let mut configurations = Vec::with_capacity(url_whitelist.len());
    for url in url_whitelist {
        configurations.push(JwtConfig {
            jwt_issuer_uri: url.clone(),
            // Namespaced like a secondary provider: a whitelisted KACLS token carrying a verified
            // `email` never resolves to a bare (primary-provider) identity.
            issuer_namespace: Some(url.clone()),
            jwks: Arc::new(JwksManager::new(vec![format!("{url}/certs")], proxy_params).await?),
            // KACLS-to-KACLS migration tokens always carry `aud: "kacls-migration"`.
            // Setting the expected audience here ensures `validate_authentication_token`
            // calls `Validation::set_audience`, which makes jsonwebtoken 10.x accept
            // the token instead of rejecting it with InvalidAudience.
            jwt_audience: Some(vec!["kacls-migration".to_owned()]),
            accept_spiffe_subject: false,
            trust_authorization_claims: false,
            accept_any_subject: false,
        });
    }
    Ok(configurations)
}

/// Fetch the JWT authorization configuration for Google CSE 'drive' or 'meet'
fn jwt_authorization_config_application(
    application: &str,
    jwks_manager: Arc<JwksManager>,
) -> Arc<JwtConfig> {
    let jwt_issuer_uri = if application == "migration" {
        "apps-security-cse-kaclscommunication@system.gserviceaccount.com".to_owned()
    } else {
        std::env::var(format!(
            "KMS_GOOGLE_CSE_{}_JWT_ISSUER",
            application.to_uppercase()
        ))
        .unwrap_or_else(|_| {
            format!("gsuitecse-tokenissuer-{application}@system.gserviceaccount.com")
        })
    };

    let jwt_audience = Some(vec![
        std::env::var("KMS_GOOGLE_CSE_AUDIENCE").unwrap_or_else(|_| "cse-authorization".to_owned()),
    ]);

    Arc::new(JwtConfig {
        jwt_issuer_uri,
        issuer_namespace: None,
        jwks: jwks_manager,
        jwt_audience,
        accept_spiffe_subject: false,
        trust_authorization_claims: false,
        accept_any_subject: false,
    })
}

/// Fetch the JWT authorization configuration for Google CSE 'drive' and 'meet'
pub fn jwt_authorization_config(
    jwks_manager: &Arc<JwksManager>,
) -> HashMap<String, Arc<JwtConfig>> {
    APPLICATIONS
        .iter()
        .map(|app| {
            (
                (*app).to_owned(),
                jwt_authorization_config_application(app, jwks_manager.clone()),
            )
        })
        .collect::<HashMap<_, _>>()
}

/// Decode a json web token (JWT) used for Google CSE
pub(super) fn decode_jwt_authorization_token(
    jwt_config: &Arc<JwtConfig>,
    token: &str,
) -> KResult<(UserClaim, JwtTokenHeaders)> {
    kms_ensure!(
        !token.is_empty(),
        KmsError::Unauthorized("authorization token is empty".to_owned())
    );
    trace!(
        "validating CSE authorization token, expected issuer : {}",
        &jwt_config.jwt_issuer_uri
    );

    let header = decode_header(token)
        .map_err(|e| KmsError::Unauthorized(format!("Failed to decode token header: {e}")))?;

    let kid = header
        .kid
        .ok_or_else(|| KmsError::Unauthorized("No 'kid' claim present in token".to_owned()))?;

    let jwt_headers = JwtTokenHeaders::from_token(token)?;
    jwt_headers.validate()?;

    let issuer_uri = jwt_config.jwt_issuer_uri.clone();

    trace!("Try to validate token from issuer: {issuer_uri:?}");

    let jwk = &jwt_config.jwks.find(&kid)?.ok_or_else(|| {
        // Only log JWKS on error
        KmsError::Unauthorized(format!(
            "[Google CSE auth] Specified key not found in set. Looking for kid `{kid}` in \
             JWKS:\n{:?}",
            jwt_config.jwks
        ))
    })?;
    trace!("JWK has been found:\n{jwk:?}");

    let decoding_key = DecodingKey::from_jwk(jwk)
        .map_err(|e| KmsError::Unauthorized(format!("Failed to build decoding key: {e}")))?;

    let mut validation = Validation::new(header.alg);
    // Allow tokens to omit some standard claims (e.g., iat, nbf), but handle exp explicitly.
    validation.required_spec_claims.clear();
    validation.set_issuer(&[&jwt_config.jwt_issuer_uri]);

    // jsonwebtoken 10.x defaults to validate_aud = true and rejects tokens that
    // carry an `aud` claim when no expected audience is configured. Set the
    // expected audience from the JwtConfig so the library accepts the token.
    if let Some(ref jwt_audience) = jwt_config.jwt_audience {
        validation.set_audience(jwt_audience.as_slice());
    } else {
        validation.validate_aud = false;
    }

    #[cfg(all(not(test), not(feature = "insecure")))]
    {
        validation.validate_exp = true;
    }

    #[cfg(any(test, feature = "insecure"))]
    {
        validation.validate_exp = false;
    }

    // Keep `exp` required whenever expiration validation is enabled.
    if validation.validate_exp {
        validation.required_spec_claims.insert("exp".to_owned());
    } else {
        validation.required_spec_claims.remove("exp");
    }

    let token_data = decode::<UserClaim>(token, &decoding_key, &validation)
        .map_err(|e| KmsError::Unauthorized(format!("Cannot validate token: {e}")))?;

    let user_claims = token_data.claims;

    trace!("valid_jwt user claims: {:?}", user_claims);

    // Audience post-check in non-test, non-insecure builds
    #[cfg(all(not(test), not(feature = "insecure")))]
    check_authorization_audience(jwt_config.jwt_audience.as_ref(), user_claims.aud.as_ref())?;

    Ok((user_claims, jwt_headers))
}

/// Audience carried by every KACLS-to-KACLS migration token.
const MIGRATION_AUDIENCE: &str = "kacls-migration";

/// The configuration for Google CSE:
///  - JWT authentication and authorization configurations
#[derive(Debug, Clone)]
pub struct GoogleCseConfig {
    /// Identity providers authenticating end users.
    pub authentication: Arc<Vec<JwtConfig>>,
    /// Whitelisted external KACLS issuers: only accepted as KACLS migration tokens on
    /// `privilegedunwrap`. Never used to authenticate an end user or the KMIP API.
    pub migration_authentication: Arc<Vec<JwtConfig>>,
    pub authorization: HashMap<String, Arc<JwtConfig>>,
}

/// The caller of a privileged Google CSE endpoint, once its authentication token is validated.
#[derive(Debug, PartialEq, Eq)]
pub enum PrivilegedCaller {
    /// A whitelisted KACLS presenting a migration token (no user identity).
    Migration,
    /// An identity-provider user listed in `google_cse_privileged_users` (its email).
    User(String),
}

fn cse_config_or_error(cse_config: &Option<GoogleCseConfig>) -> KResult<&GoogleCseConfig> {
    cse_config.as_ref().ok_or_else(|| {
        KmsError::ServerError(
            "JWT authentication and authorization configurations for Google CSE are not set"
                .to_owned(),
        )
    })
}

/// Validate `token` against the first of `configs` accepting it. When none does, refresh the
/// JWKS of the token's issuer and retry once: the KACLS `/certs` key may have been rotated, or
/// evicted during a periodic refresh failure (the `JwksManager` replaces the whole map on each
/// refresh).
async fn decode_with_refresh<'a>(
    configs: &'a [JwtConfig],
    token: &str,
) -> KResult<Option<(UserClaim, &'a JwtConfig)>> {
    let try_decode = || {
        configs.iter().find_map(|config| {
            config
                .validate_authentication_token(token, false)
                .ok()
                .map(|claims| (claims, config))
        })
    };
    if let Some(found) = try_decode() {
        return Ok(Some(found));
    }
    refresh_jwks_for_token(configs.iter(), token).await?;
    Ok(try_decode())
}

/// Validate an end-user authentication token against the identity providers and return its
/// claims. `resource_name` is set on the privileged endpoints: a Google Drive resource then
/// also requires the token audience to be one of the configured audiences.
async fn validate_idp_token(
    authentication_token: &str,
    cse_config: &GoogleCseConfig,
    google_cse_kacls_url: &str,
    resource_name: Option<&str>,
) -> KResult<UserClaim> {
    trace!("validate token: KACLS URL {google_cse_kacls_url}");

    let (claims, jwt_config) =
        decode_with_refresh(&cse_config.authentication, authentication_token)
            .await?
            .ok_or_else(|| {
                KmsError::Unauthorized(
                    "Fail to decode authentication token with the given config".to_owned(),
                )
            })?;
    #[cfg(all(not(test), not(feature = "insecure")))]
    check_authentication_kacls_url(claims.kacls_url.as_deref(), google_cse_kacls_url)?;

    // Post-validation audience membership check under Google Drive resources only
    if let Some(resource_name) = resource_name
        && resource_name.to_lowercase().contains("/drive/")
        && let Some(allowed_audiences) = &jwt_config.jwt_audience
    {
        let token_audiences = claims.aud.clone().unwrap_or_default();
        let matches_any = token_audiences
            .iter()
            .any(|aud| allowed_audiences.iter().any(|a| a == aud));
        let expected = format!("{allowed_audiences:?}");
        let got = if token_audiences.is_empty() {
            "<empty>".to_owned()
        } else {
            format!("{token_audiences:?}")
        };
        kms_ensure!(
            matches_any,
            KmsError::Unauthorized(format!(
                "Authentication token audience not allowed. expected one of: {expected}, got: {got}"
            ))
        );
    }
    Ok(claims)
}

/// The email of an authentication token.
///
/// When the token contains the optional `google_email` claim, it is the one compared (case
/// insensitively) against the email claim of the authorization token; the `email` claim is only
/// used when `google_email` is absent. (Google Documentation)
fn authentication_email(claims: UserClaim) -> KResult<String> {
    claims.google_email.or(claims.email).ok_or_else(|| {
        KmsError::Unauthorized(
            "Authentication token should contain a google_email or an email".to_owned(),
        )
    })
}

/// Validate the authentication token and return the calling user
/// See [doc](https://developers.google.com/workspace/cse/guides/encrypt-and-decrypt-data?hl=en)
/// # Errors
/// Returns an error if the authentication token is invalid, if the configuration is missing
pub async fn validate_cse_authentication_token(
    authentication_token: &str,
    cse_config: &Option<GoogleCseConfig>,
    google_cse_kacls_url: &str,
) -> KResult<String> {
    trace!("entering");
    let cse_config = cse_config_or_error(cse_config)?;
    let claims =
        validate_idp_token(authentication_token, cse_config, google_cse_kacls_url, None).await?;
    let email = authentication_email(claims)?;
    reject_reserved_cse_user(&email)?;
    trace!("authentication token validated for {email}");
    Ok(email)
}

/// Check the claims of a validated KACLS migration token against this request.
fn check_migration_claims(
    claims: &UserClaim,
    google_cse_kacls_url: &str,
    resource_name: Option<&str>,
) -> KResult<()> {
    // Unlike `check_authentication_kacls_url`, the claim is required and always enforced:
    // a migration token is only valid for the KACLS it was minted for.
    let kacls_url = claims.kacls_url.as_deref().ok_or_else(|| {
        KmsError::Unauthorized("KACLS migration token should contain a kacls_url".to_owned())
    })?;
    kms_ensure!(
        kacls_url == google_cse_kacls_url,
        KmsError::Unauthorized(format!(
            "KACLS URLs should match: expected: {google_cse_kacls_url}, got: {kacls_url} "
        ))
    );
    if let Some(resource_name) = resource_name {
        kms_ensure!(
            claims.resource_name.as_deref() == Some(resource_name),
            KmsError::Unauthorized(
                "Authentication token resource_name does not match request resource_name"
                    .to_owned()
            )
        );
    }
    Ok(())
}

/// Validate the authentication token of a privileged endpoint
/// (`privilegedwrap`, `privilegedunwrap`, `privilegedprivatekeydecrypt`).
///
/// Accepted callers, in order:
/// 1. a whitelisted KACLS presenting a migration token (`aud` contains `kacls-migration`)
///    minted for this KACLS and, when `resource_name` is set, for that resource;
/// 2. an identity-provider user whose email is in `privileged_users` (case insensitive).
///
/// # Errors
/// Returns `Unauthorized` when the token is invalid or its caller is neither of the above.
pub async fn validate_cse_privileged_token(
    token: &str,
    cse_config: &Option<GoogleCseConfig>,
    google_cse_kacls_url: &str,
    privileged_users: &[String],
    resource_name: Option<&str>,
) -> KResult<PrivilegedCaller> {
    trace!("entering");
    let cse_config = cse_config_or_error(cse_config)?;

    // The whitelisted KACLS keys can only verify migration tokens: a token that none of them
    // validates (a user token, a refresh failure) falls through to the identity providers.
    match decode_with_refresh(&cse_config.migration_authentication, token).await {
        Ok(Some((claims, _)))
            if claims
                .aud
                .as_deref()
                .unwrap_or_default()
                .iter()
                .any(|aud| aud == MIGRATION_AUDIENCE) =>
        {
            check_migration_claims(&claims, google_cse_kacls_url, resource_name)?;
            return Ok(PrivilegedCaller::Migration);
        }
        Ok(_) => {}
        Err(e) => debug!("KACLS migration token validation skipped: {e}"),
    }

    let claims = validate_idp_token(token, cse_config, google_cse_kacls_url, resource_name).await?;
    if let Ok(email) = authentication_email(claims) {
        reject_reserved_cse_user(&email)?;
        if privileged_users
            .iter()
            .any(|user| !user.is_empty() && user.eq_ignore_ascii_case(&email))
        {
            return Ok(PrivilegedCaller::User(email));
        }
    }
    Err(privileged_denied())
}

/// The error of a caller that may not use a privileged endpoint.
pub(super) fn privileged_denied() -> KmsError {
    KmsError::Unauthorized(
        "Google CSE privileged operations require a whitelisted KACLS migration token or a \
         google_cse_privileged_users identity"
            .to_owned(),
    )
}

/// Validate the authorization token and return the calling user
/// See [doc](https://developers.google.com/workspace/cse/guides/encrypt-and-decrypt-data?hl=en)
pub(super) async fn validate_cse_authorization_token(
    authorization_token: &str,
    google_cse_kacls_url: &str,
    cse_config: &Option<GoogleCseConfig>,
    roles: Option<&[Role]>,
) -> KResult<UserClaim> {
    debug!("entering");

    trace!("validate_cse_authorization_token: KACLS URL {google_cse_kacls_url}");

    let cse_config = cse_config.as_ref().ok_or_else(|| {
        KmsError::ServerError(
            "JWT authentication and authorization configurations for Google CSE are not set"
                .to_owned(),
        )
    })?;

    // Try all JWT configs in the authorization map until one successfully decodes the token
    let try_decode = || {
        cse_config
            .authorization
            .iter()
            .find_map(|(app_name, jwt_config)| {
                let decoded = decode_jwt_authorization_token(jwt_config, authorization_token).ok();
                if decoded.is_some() {
                    trace!("token decoded with {app_name} jwt config");
                }
                decoded
            })
    };
    let mut decoded_token = try_decode();

    // If no config matched, the token issuer may have rotated its signing key, or the
    // startup fetch may have failed: refresh (throttled) its key set and retry once.
    if decoded_token.is_none() {
        refresh_jwks_for_token(
            cse_config.authorization.values().map(Arc::as_ref),
            authorization_token,
        )
        .await?;
        decoded_token = try_decode();
    }

    let (authorization_token, _jwt_headers) = decoded_token.ok_or_else(|| {
        KmsError::Unauthorized(
            "Failed to decode authorization token with any configured JWT authorization config"
                .to_owned(),
        )
    })?;

    trace!("authorization token validated successfully");

    enforce_authorization_claims(&authorization_token, google_cse_kacls_url, roles)?;

    match &authorization_token.email {
        Some(email) => reject_reserved_cse_user(email)?,
        None => {
            return Err(KmsError::Unauthorized(
                "Authorization token should contain an email".to_owned(),
            ));
        }
    }

    Ok(authorization_token)
}

pub(super) struct TokenExtractedContent {
    pub user: String,
    pub resource_name: Option<Vec<u8>>,
}

/// A Google CSE token must not name a reserved service identity (such as the AWS XKS one):
/// the email becomes the KMS user that owns or is granted the keys.
fn reject_reserved_cse_user(email: &str) -> KResult<()> {
    reject_reserved_service_identity(&UserId::from(email))
}

/// Validate the authentication and the authorization tokens and return the calling user
/// See [doc](https://developers.google.com/workspace/cse/guides/encrypt-and-decrypt-data?hl=en)
pub(super) async fn validate_tokens(
    authentication_token: &str,
    authorization_token: &str,
    kms: &KMS,
    cse_config: &Option<GoogleCseConfig>,
    roles: Option<&[Role]>,
) -> KResult<TokenExtractedContent> {
    let google_cse_kacls_url = build_google_cse_url(kms.params.kms_public_url.as_deref())?;

    let authentication_email =
        validate_cse_authentication_token(authentication_token, cse_config, &google_cse_kacls_url)
            .await?;

    let authorization_token = validate_cse_authorization_token(
        authorization_token,
        &google_cse_kacls_url,
        cse_config,
        roles,
    )
    .await?;
    let authorization_email = authorization_token.email.ok_or_else(|| {
        KmsError::Unauthorized("Authorization token should contain an email".to_owned())
    })?;

    // The emails should match (case insensitive)
    kms_ensure!(
        authorization_email.to_lowercase() == authentication_email.to_lowercase(),
        KmsError::Unauthorized(
            "Authentication and authorization emails in tokens do not match".to_owned()
        )
    );

    debug!("Google CSE request authorized for user {authentication_email}");

    let resource_name = authorization_token.resource_name.unwrap_or(String::new());

    Ok(TokenExtractedContent {
        user: authentication_email,
        resource_name: Some(resource_name.into_bytes()),
    })
}

/// Check the audience of a decoded authorization token against the configured audiences.
///
/// Compiled out of `insecure` builds, but kept in test builds so it can be unit-tested.
#[cfg(any(test, not(feature = "insecure")))]
fn check_authorization_audience(
    configured: Option<&Vec<String>>,
    token_aud: Option<&Vec<String>>,
) -> KResult<()> {
    let configured = configured.ok_or_else(|| {
        KmsError::ServerError(
            "JWT audience should be configured with Google Workspace client-side encryption"
                .to_owned(),
        )
    })?;
    if !configured.is_empty() {
        let token_audiences = token_aud.cloned().unwrap_or_default();
        let matches_any = token_audiences
            .iter()
            .any(|aud| configured.iter().any(|allowed| allowed == aud));
        if !matches_any {
            let expected = format!("{configured:?}");
            let got = if token_audiences.is_empty() {
                "<empty>".to_owned()
            } else {
                format!("{token_audiences:?}")
            };
            return Err(KmsError::Unauthorized(format!(
                "Authorization token audience not allowed. expected one of: {expected}, got: {got}"
            )));
        }
    }
    Ok(())
}

/// Check that the KACLS URL of an authentication token, when present, is this server's one.
///
/// Compiled out of `insecure` builds, but kept in test builds so it can be unit-tested.
#[cfg(any(test, not(feature = "insecure")))]
fn check_authentication_kacls_url(
    kacls_url: Option<&str>,
    google_cse_kacls_url: &str,
) -> KResult<()> {
    if let Some(kacls_url) = kacls_url {
        kms_ensure!(
            kacls_url == google_cse_kacls_url,
            KmsError::Unauthorized(format!(
                "KACLS URLs should match: expected: {google_cse_kacls_url}, got: {kacls_url} "
            ))
        );
    }
    Ok(())
}

/// Whether authorization claims are enforced: production builds only (tests and `insecure` skip it).
#[cfg(all(not(test), not(feature = "insecure")))]
const ENFORCE_AUTHORIZATION_CLAIMS: bool = true;
/// Whether authorization claims are enforced: production builds only (tests and `insecure` skip it).
#[cfg(any(test, feature = "insecure"))]
const ENFORCE_AUTHORIZATION_CLAIMS: bool = false;

/// Run [`check_authorization_claims`] when [`ENFORCE_AUTHORIZATION_CLAIMS`] is set.
fn enforce_authorization_claims(
    token: &UserClaim,
    google_cse_kacls_url: &str,
    roles: Option<&[Role]>,
) -> KResult<()> {
    if ENFORCE_AUTHORIZATION_CLAIMS {
        check_authorization_claims(token, google_cse_kacls_url, roles)
    } else {
        Ok(())
    }
}

/// Check the role, resource name and KACLS URL claims of an authorization token.
fn check_authorization_claims(
    token: &UserClaim,
    google_cse_kacls_url: &str,
    roles: Option<&[Role]>,
) -> KResult<()> {
    if let Some(roles) = roles {
        let role = token.role.as_ref().ok_or_else(|| {
            KmsError::Unauthorized("Authorization token should contain a role".to_owned())
        })?;
        let roles_str: Vec<&str> = roles.iter().map(Role::str).collect();
        kms_ensure!(
            roles_str.contains(&role.as_str()),
            KmsError::Unauthorized(format!(
                "Authorization token should contain a role of {}",
                roles_str.join(" ")
            ))
        );
    }

    if token.resource_name.is_none() {
        return Err(KmsError::Unauthorized(
            "Authorization token should contain an resource_name".to_owned(),
        ));
    }
    if let Some(kacls_url) = token.kacls_url.as_deref() {
        kms_ensure!(
            kacls_url == google_cse_kacls_url,
            KmsError::Unauthorized(format!(
                "KACLS URLs should match: expected: {google_cse_kacls_url}, got: {kacls_url} "
            ))
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::{collections::HashMap, sync::Arc};

    use base64::{Engine, engine::general_purpose};
    use cosmian_logger::{debug, info, log_init, trace};
    use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
    use openssl::rsa::Rsa;
    use serde::Serialize;

    use crate::{
        config::IdpAuthConfig,
        middlewares::{JwksManager, JwtConfig, UserClaim},
        routes::google_cse::{
            self,
            jwt::{
                JWKS_URI, JWT_ISSUER_URI, PrivilegedCaller, check_authentication_kacls_url,
                check_authorization_audience, check_authorization_claims,
                decode_jwt_authorization_token, jwt_authorization_config,
                validate_cse_authentication_token, validate_cse_authorization_token,
                validate_cse_privileged_token,
            },
            operations::{Role, WrapRequest},
        },
        tests::google_cse::utils::{
            build_jwks_manager_with_key, generate_google_jwt, sign_test_jwt,
        },
    };

    /// Claims structure matching a real Google CSE authorization token (Gmail).
    #[derive(Serialize)]
    struct GoogleCseAuthzClaims {
        iss: String,
        aud: String,
        email: String,
        resource_name: String,
        role: String,
        kacls_url: String,
        perimeter_id: String,
        iat: usize,
        exp: usize,
        message_id: String,
        spki_hash: String,
        spki_hash_algorithm: String,
        kacls_owner_domain: String,
    }

    /// Minimal claims for negative tests.
    #[derive(Serialize)]
    struct MinimalClaims {
        iss: String,
        aud: String,
        email: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        role: Option<String>,
        iat: usize,
        exp: usize,
    }

    fn now_usize() -> usize {
        usize::try_from(time::OffsetDateTime::now_utc().unix_timestamp()).unwrap()
    }

    /// Non-regression test for the Google CSE authorization token audience
    /// validation bug (jsonwebtoken 10.x). Tokens with `aud: "cse-authorization"`
    /// must be accepted when the configured audience matches.
    ///
    /// This reproduces the exact token structure from the issue report: a Google
    /// Gmail CSE authorization token with standard fields like `role`, `kacls_url`,
    /// `resource_name`, `spki_hash`, `kacls_owner_domain`, etc.
    #[test]
    fn test_cse_authorization_token_with_audience_is_accepted() {
        log_init(option_env!("RUST_LOG"));

        let kid = "test-kid-001";
        let issuer = "gsuitecse-tokenissuer-gmail@system.gserviceaccount.com";

        let rsa = Rsa::generate(2048).unwrap();
        let jwks_manager = build_jwks_manager_with_key(kid, &rsa);

        let jwt_config = Arc::new(JwtConfig {
            jwt_issuer_uri: issuer.to_owned(),
            issuer_namespace: None,
            jwks: jwks_manager,
            jwt_audience: Some(vec!["cse-authorization".to_owned()]),
            accept_spiffe_subject: false,
            trust_authorization_claims: false,
            accept_any_subject: false,
        });

        let now = now_usize();
        let claims = GoogleCseAuthzClaims {
            iss: issuer.to_owned(),
            aud: "cse-authorization".to_owned(),
            email: "user@example.com".to_owned(),
            resource_name:
                "//gmail.googleapis.com/gmail/users/user%40example.com/settings/cse/keypairs/abc123"
                    .to_owned(),
            role: "decrypter".to_owned(),
            kacls_url: "https://kms.example.com/google_cse".to_owned(),
            perimeter_id: String::new(),
            iat: now,
            exp: now + 3600,
            message_id: "msg-id-12345".to_owned(),
            spki_hash: "dGVzdC1zcGtpLWhhc2g".to_owned(),
            spki_hash_algorithm: "SHA-256".to_owned(),
            kacls_owner_domain: "example.com".to_owned(),
        };

        let token = sign_test_jwt(kid, &claims, &rsa);

        // This was failing before the fix with:
        // "Cannot validate token: InvalidAudience"
        let result = decode_jwt_authorization_token(&jwt_config, &token);
        assert!(
            result.is_ok(),
            "decode_jwt_authorization_token should accept a token with aud matching the configured audience, got: {:?}",
            result.err()
        );

        let (user_claim, _headers) = result.unwrap();
        assert_eq!(user_claim.email.as_deref(), Some("user@example.com"));
        assert_eq!(user_claim.aud, Some(vec!["cse-authorization".to_owned()]));
        assert_eq!(user_claim.role.as_deref(), Some("decrypter"));
        assert_eq!(
            user_claim.kacls_url.as_deref(),
            Some("https://kms.example.com/google_cse")
        );
        assert_eq!(
            user_claim.resource_name.as_deref(),
            Some(
                "//gmail.googleapis.com/gmail/users/user%40example.com/settings/cse/keypairs/abc123"
            )
        );
        assert_eq!(user_claim.spki_hash.as_deref(), Some("dGVzdC1zcGtpLWhhc2g"));
        assert_eq!(user_claim.spki_hash_algorithm.as_deref(), Some("SHA-256"));
    }

    /// Verify that a token with a *wrong* audience is rejected.
    #[test]
    fn test_cse_authorization_token_wrong_audience_rejected() {
        log_init(option_env!("RUST_LOG"));

        let kid = "test-kid-002";
        let issuer = "gsuitecse-tokenissuer-gmail@system.gserviceaccount.com";

        let rsa = Rsa::generate(2048).unwrap();
        let jwks_manager = build_jwks_manager_with_key(kid, &rsa);

        let jwt_config = Arc::new(JwtConfig {
            jwt_issuer_uri: issuer.to_owned(),
            issuer_namespace: None,
            jwks: jwks_manager,
            jwt_audience: Some(vec!["cse-authorization".to_owned()]),
            accept_spiffe_subject: false,
            trust_authorization_claims: false,
            accept_any_subject: false,
        });

        let now = now_usize();
        let claims = MinimalClaims {
            iss: issuer.to_owned(),
            aud: "wrong-audience".to_owned(),
            email: "user@example.com".to_owned(),
            role: Some("decrypter".to_owned()),
            iat: now,
            exp: now + 3600,
        };

        let token = sign_test_jwt(kid, &claims, &rsa);

        let result = decode_jwt_authorization_token(&jwt_config, &token);
        assert!(
            result.is_err(),
            "should reject a token whose audience does not match the configured one"
        );
    }

    /// Verify that tokens work when no audience is configured (`validate_aud` disabled).
    #[test]
    fn test_cse_authorization_token_no_configured_audience() {
        log_init(option_env!("RUST_LOG"));

        let kid = "test-kid-003";
        let issuer = "gsuitecse-tokenissuer-drive@system.gserviceaccount.com";

        let rsa = Rsa::generate(2048).unwrap();
        let jwks_manager = build_jwks_manager_with_key(kid, &rsa);

        let jwt_config = Arc::new(JwtConfig {
            jwt_issuer_uri: issuer.to_owned(),
            issuer_namespace: None,
            jwks: jwks_manager,
            jwt_audience: None,
            accept_spiffe_subject: false,
            trust_authorization_claims: false,
            accept_any_subject: false,
        });

        let now = now_usize();
        let claims = MinimalClaims {
            iss: issuer.to_owned(),
            aud: "any-audience".to_owned(),
            email: "user@example.com".to_owned(),
            role: Some("reader".to_owned()),
            iat: now,
            exp: now + 3600,
        };

        let token = sign_test_jwt(kid, &claims, &rsa);

        let result = decode_jwt_authorization_token(&jwt_config, &token);
        assert!(
            result.is_ok(),
            "should accept a token when no audience is configured, got: {:?}",
            result.err()
        );
    }

    /// Verify that wrong issuer is rejected.
    #[test]
    fn test_cse_authorization_token_wrong_issuer_rejected() {
        log_init(option_env!("RUST_LOG"));

        let kid = "test-kid-004";
        let expected_issuer = "gsuitecse-tokenissuer-gmail@system.gserviceaccount.com";

        let rsa = Rsa::generate(2048).unwrap();
        let jwks_manager = build_jwks_manager_with_key(kid, &rsa);

        let jwt_config = Arc::new(JwtConfig {
            jwt_issuer_uri: expected_issuer.to_owned(),
            issuer_namespace: None,
            jwks: jwks_manager,
            jwt_audience: Some(vec!["cse-authorization".to_owned()]),
            accept_spiffe_subject: false,
            trust_authorization_claims: false,
            accept_any_subject: false,
        });

        let now = now_usize();
        let claims = MinimalClaims {
            iss: "wrong-issuer@system.gserviceaccount.com".to_owned(),
            aud: "cse-authorization".to_owned(),
            email: "user@example.com".to_owned(),
            role: None,
            iat: now,
            exp: now + 3600,
        };

        let token = sign_test_jwt(kid, &claims, &rsa);

        let result = decode_jwt_authorization_token(&jwt_config, &token);
        assert!(result.is_err(), "should reject a token with a wrong issuer");
    }

    /// Build a `JwtConfig` + RSA key pair + valid claims for the decode-path tests below.
    fn header_test_setup(
        kid: &str,
    ) -> (Arc<JwtConfig>, Rsa<openssl::pkey::Private>, MinimalClaims) {
        let issuer = "gsuitecse-tokenissuer-gmail@system.gserviceaccount.com";
        let rsa = Rsa::generate(2048).unwrap();
        let jwt_config = Arc::new(JwtConfig {
            jwt_issuer_uri: issuer.to_owned(),
            issuer_namespace: None,
            jwks: build_jwks_manager_with_key(kid, &rsa),
            jwt_audience: Some(vec!["cse-authorization".to_owned()]),
            accept_spiffe_subject: false,
            trust_authorization_claims: false,
            accept_any_subject: false,
        });
        let now = now_usize();
        let claims = MinimalClaims {
            iss: issuer.to_owned(),
            aud: "cse-authorization".to_owned(),
            email: "user@example.com".to_owned(),
            role: Some("reader".to_owned()),
            iat: now,
            exp: now + 3600,
        };
        (jwt_config, rsa, claims)
    }

    /// Sign `claims` with the given, fully caller-controlled JOSE header.
    fn sign_with_header(
        header: &Header,
        claims: &MinimalClaims,
        rsa: &Rsa<openssl::pkey::Private>,
    ) -> String {
        let encoding_key = EncodingKey::from_rsa_der(&rsa.private_key_to_der().unwrap());
        encode(header, claims, &encoding_key).unwrap()
    }

    /// A valid token yields both the claims and the parsed JOSE headers.
    #[test]
    fn test_decode_returns_headers_for_valid_token() {
        let (jwt_config, rsa, claims) = header_test_setup("hdr-kid-001");
        let token = sign_test_jwt("hdr-kid-001", &claims, &rsa);

        let (user_claim, headers) = decode_jwt_authorization_token(&jwt_config, &token).unwrap();
        assert_eq!(user_claim.email.as_deref(), Some("user@example.com"));
        let dbg = format!("{headers:?}");
        assert!(dbg.contains("alg: Some(\"RS256\")"), "{dbg}");
        assert!(dbg.contains("kid: Some(\"hdr-kid-001\")"), "{dbg}");
        assert!(dbg.contains("typ: Some(\"JWT\")"), "{dbg}");
    }

    /// A token without `kid` is rejected before any key lookup.
    #[test]
    fn test_decode_rejects_missing_kid() {
        let (jwt_config, rsa, claims) = header_test_setup("hdr-kid-002");
        let token = sign_with_header(&Header::new(Algorithm::RS256), &claims, &rsa);

        let err = decode_jwt_authorization_token(&jwt_config, &token).unwrap_err();
        assert!(err.to_string().contains("kid"), "unexpected error: {err}");
    }

    /// A token signed by a key that is not the JWKS one is rejected.
    #[test]
    fn test_decode_rejects_bad_signature() {
        let (jwt_config, _rsa, claims) = header_test_setup("hdr-kid-003");
        let other_key = Rsa::generate(2048).unwrap();
        let token = sign_test_jwt("hdr-kid-003", &claims, &other_key);

        let err = decode_jwt_authorization_token(&jwt_config, &token).unwrap_err();
        assert!(
            err.to_string().contains("Cannot validate token"),
            "unexpected error: {err}"
        );
    }

    /// A `kid` absent from the JWKS is rejected.
    #[test]
    fn test_decode_rejects_unknown_kid() {
        let (jwt_config, rsa, claims) = header_test_setup("hdr-kid-004");
        let token = sign_test_jwt("some-other-kid", &claims, &rsa);

        let err = decode_jwt_authorization_token(&jwt_config, &token).unwrap_err();
        assert!(
            err.to_string().contains("some-other-kid"),
            "unexpected error: {err}"
        );
    }

    /// A token carrying `crit` (RFC 7515 §4.1.11) is rejected: no critical extension is
    /// implemented. `jsonwebtoken::Header` parses `crit` but never enforces it, and the
    /// test builds the header segment by hand so it can be forged; the rejection
    /// happens before the signature is checked.
    #[test]
    fn test_decode_rejects_crit_header() {
        let (jwt_config, rsa, claims) = header_test_setup("hdr-kid-005");
        let token = sign_test_jwt("hdr-kid-005", &claims, &rsa);
        let forged_header = general_purpose::URL_SAFE_NO_PAD
            .encode(br#"{"alg":"RS256","typ":"JWT","kid":"hdr-kid-005","crit":["b64"]}"#);
        let forged = format!(
            "{forged_header}.{}",
            token.split_once('.').map(|(_, rest)| rest).unwrap()
        );

        let result = decode_jwt_authorization_token(&jwt_config, &forged);
        assert!(result.is_err(), "a token with `crit` must be rejected");
    }

    /// Nested JWTs (`cty: JWT`) are rejected.
    #[test]
    fn test_decode_rejects_nested_jwt() {
        let (jwt_config, rsa, claims) = header_test_setup("hdr-kid-006");
        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some("hdr-kid-006".to_owned());
        header.cty = Some("JWT".to_owned());
        let token = sign_with_header(&header, &claims, &rsa);

        let err = decode_jwt_authorization_token(&jwt_config, &token).unwrap_err();
        assert!(
            err.to_string().contains("Nested"),
            "unexpected error: {err}"
        );
    }

    /// Embedded key material (`x5u`, `x5c`, `x5t`) is ignored: the token still
    /// validates against the JWKS key, and is not validated against the embedded one.
    #[test]
    fn test_decode_ignores_embedded_key_material() {
        let (jwt_config, rsa, claims) = header_test_setup("hdr-kid-007");
        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some("hdr-kid-007".to_owned());
        header.x5u = Some("https://attacker.example.com/cert.pem".to_owned());
        header.x5c = Some(vec!["QUJD".to_owned()]);
        header.x5t = Some("thumbprint".to_owned());
        let token = sign_with_header(&header, &claims, &rsa);
        let (user_claim, _headers) = decode_jwt_authorization_token(&jwt_config, &token).unwrap();
        assert_eq!(user_claim.email.as_deref(), Some("user@example.com"));

        // same header, signed by an attacker key: rejected despite the embedded material
        let attacker = Rsa::generate(2048).unwrap();
        let forged = sign_with_header(&header, &claims, &attacker);
        let result = decode_jwt_authorization_token(&jwt_config, &forged);
        assert!(result.is_err(), "a forged signature must be rejected");
    }

    /// Claims matching a KACLS-to-KACLS migration JWT created by `create_jwt`.
    #[derive(Serialize)]
    struct KaclsMigrationClaims {
        iss: String,
        aud: String,
        exp: usize,
        iat: usize,
        kacls_url: String,
        resource_name: String,
    }

    const KMS_A_URL: &str = "https://kms-a.example.com/google_cse";
    const KMS_B_URL: &str = "https://kms-b.example.com/google_cse";
    const MIGRATED_RESOURCE: &str = "//googleapis.com/drive/files/test-file-id";

    /// KMS-B's configuration: KMS-A is whitelisted, `kid` is its migration key.
    fn migration_cse_config(
        kid: &str,
        rsa: &Rsa<openssl::pkey::Private>,
    ) -> super::GoogleCseConfig {
        super::GoogleCseConfig {
            authentication: Arc::new(vec![]),
            // As built by `list_jwt_configurations` for a whitelisted KACLS
            migration_authentication: Arc::new(vec![JwtConfig {
                jwt_issuer_uri: KMS_A_URL.to_owned(),
                issuer_namespace: None,
                jwks: build_jwks_manager_with_key(kid, rsa),
                jwt_audience: Some(vec!["kacls-migration".to_owned()]),
                accept_spiffe_subject: false,
                trust_authorization_claims: false,
                accept_any_subject: false,
            }]),
            authorization: HashMap::new(),
        }
    }

    fn migration_token(
        kid: &str,
        rsa: &Rsa<openssl::pkey::Private>,
        aud: &str,
        kacls_url: &str,
        resource_name: &str,
    ) -> String {
        let now = now_usize();
        sign_test_jwt(
            kid,
            &KaclsMigrationClaims {
                iss: KMS_A_URL.to_owned(),
                aud: aud.to_owned(),
                exp: now + 3600,
                iat: now,
                kacls_url: kacls_url.to_owned(),
                resource_name: resource_name.to_owned(),
            },
            rsa,
        )
    }

    /// Non-regression test for the KACLS-to-KACLS migration authentication flow
    /// (issue #947). When KMS-A calls `privilegedunwrap` on KMS-B, the JWT sent
    /// by KMS-A must be accepted by `validate_cse_privileged_token` on KMS-B.
    ///
    /// The token has `aud: "kacls-migration"` and is signed by KMS-A's migration
    /// RSA key. KMS-B's whitelist config must have a matching expected audience.
    #[tokio::test]
    async fn test_kacls_migration_authentication_token_accepted() {
        log_init(option_env!("RUST_LOG"));
        let kid = "kacls-migration-kid-001";
        let rsa = Rsa::generate(2048).unwrap();
        let cse_config = Some(migration_cse_config(kid, &rsa));
        let token = migration_token(kid, &rsa, "kacls-migration", KMS_B_URL, MIGRATED_RESOURCE);

        let caller = validate_cse_privileged_token(
            &token,
            &cse_config,
            KMS_B_URL,
            &[],
            Some(MIGRATED_RESOURCE),
        )
        .await
        .unwrap();
        assert_eq!(caller, PrivilegedCaller::Migration);
    }

    /// A migration token minted for another KACLS, for another resource, or with a wrong
    /// audience is refused.
    #[tokio::test]
    async fn test_kacls_migration_token_negatives() {
        log_init(option_env!("RUST_LOG"));
        let kid = "kacls-migration-kid-002";
        let rsa = Rsa::generate(2048).unwrap();
        let cse_config = Some(migration_cse_config(kid, &rsa));
        let check = |token: String, resource_name: Option<&'static str>| {
            let cse_config = cse_config.clone();
            async move {
                validate_cse_privileged_token(&token, &cse_config, KMS_B_URL, &[], resource_name)
                    .await
                    .unwrap_err()
                    .to_string()
            }
        };

        let wrong_url = migration_token(
            kid,
            &rsa,
            "kacls-migration",
            "https://kms-c.example.com/google_cse",
            MIGRATED_RESOURCE,
        );
        assert!(
            check(wrong_url, Some(MIGRATED_RESOURCE))
                .await
                .contains("KACLS URLs should match")
        );

        let other_resource = migration_token(
            kid,
            &rsa,
            "kacls-migration",
            KMS_B_URL,
            "//googleapis.com/drive/files/other",
        );
        assert!(
            check(other_resource, Some(MIGRATED_RESOURCE))
                .await
                .contains("resource_name does not match request resource_name")
        );

        // A wrong audience is not a migration token, and no identity provider accepts it
        let wrong_aud = migration_token(kid, &rsa, "wrong-audience", KMS_B_URL, MIGRATED_RESOURCE);
        assert!(
            check(wrong_aud, Some(MIGRATED_RESOURCE))
                .await
                .contains("Fail to decode")
        );
    }

    /// Whitelisted KACLS keys never authenticate an end user on the ordinary endpoints.
    #[tokio::test]
    async fn test_kacls_migration_token_refused_as_user_token() {
        let kid = "kacls-migration-kid-003";
        let rsa = Rsa::generate(2048).unwrap();
        let cse_config = Some(migration_cse_config(kid, &rsa));
        let token = migration_token(kid, &rsa, "kacls-migration", KMS_B_URL, MIGRATED_RESOURCE);
        let err = validate_cse_authentication_token(&token, &cse_config, KMS_B_URL)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("Fail to decode"), "{err}");
    }

    #[ignore = "Requires Google CSE credentials; not available in CI"]
    #[tokio::test]
    #[expect(
        unsafe_code,
        reason = "std::env::set_var is unsafe in edition 2024; test sets process env before any thread reads it"
    )]
    async fn test_wrap_auth() {
        log_init(option_env!("RUST_LOG"));

        let jwt = generate_google_jwt().await.unwrap();

        let wrap_request = format!(
            r#"
        {{
            "authentication": "{jwt}",
            "authorization": "{jwt}",
            "key": "GiBtiozOv+COIrEPxPUYH9gFKw1tY9kBzHaW/gSi7u9ZLA==",
            "reason": ""
        }}
        "#
        );
        debug!("{wrap_request:?}");
        let wrap_request: WrapRequest = serde_json::from_str(&wrap_request).unwrap();

        let uris = {
            let mut uris = google_cse::list_jwks_uri(None);
            uris.push(IdpAuthConfig::uri(JWT_ISSUER_URI, Some(JWKS_URI)));
            uris
        };
        let jwks_manager = Arc::new(JwksManager::new(uris, None).await.unwrap());
        jwks_manager.refresh().await.unwrap();

        let client_id = std::env::var("TEST_GOOGLE_OAUTH_CLIENT_ID").unwrap();
        // Test authentication
        let jwt_authentication_config = IdpAuthConfig {
            jwt_auth_provider: Some(vec![format!(
                "{},{},{}",
                JWT_ISSUER_URI, JWKS_URI, client_id
            )]),
            ..IdpAuthConfig::default()
        };
        let idp_configs = jwt_authentication_config
            .extract_idp_configs()
            .unwrap()
            .unwrap();
        let jwt_authentication_config = JwtConfig {
            jwt_issuer_uri: idp_configs[0].jwt_issuer_uri.clone(),
            issuer_namespace: None,
            jwks: jwks_manager.clone(),
            jwt_audience: idp_configs[0].jwt_audience.clone(),
            accept_spiffe_subject: false,
            trust_authorization_claims: false,
            accept_any_subject: false,
        };

        let authentication_token = jwt_authentication_config
            .validate_authentication_token(&wrap_request.authentication, true)
            .unwrap();
        info!("AUTHENTICATION token: {:?}", authentication_token);
        assert_eq!(
            authentication_token.iss,
            Some("https://accounts.google.com".to_owned())
        );
        assert_eq!(
            authentication_token.email,
            Some("blue@cosmian.com".to_owned())
        );
        assert_eq!(
            authentication_token.aud,
            Some(vec![
                "764086051850-6qr4p6gpi6hn506pt8ejuq83di341hur.apps.googleusercontent.com"
                    .to_owned()
            ])
        );

        // Test authorization
        // we fake the URLs and use authentication tokens,
        // because we don't know the URL of the Google Drive authorization token API.
        // SAFETY: the test mutates the environment before spawning any code that reads it.
        unsafe {
            std::env::set_var("KMS_GOOGLE_CSE_DRIVE_JWKS_URI", JWKS_URI);
            std::env::set_var("KMS_GOOGLE_CSE_DRIVE_JWT_ISSUER", JWT_ISSUER_URI);
            std::env::set_var("KMS_GOOGLE_CSE_AUDIENCE", client_id);
            // the token has been issued by Google Accounts (post request)
        };
        let jwt_authorization_config = jwt_authorization_config(&jwks_manager);
        trace!("{jwt_authorization_config:#?}");

        let (authorization_token, jwt_headers) = decode_jwt_authorization_token(
            &jwt_authorization_config["drive"],
            &wrap_request.authorization,
        )
        .unwrap();
        info!("AUTHORIZATION token: {:?}", authorization_token);
        info!("AUTHORIZATION token headers: {:?}", jwt_headers);

        assert_eq!(
            authorization_token.email,
            Some("blue@cosmian.com".to_owned())
        );
        // prev: Some("cse-authorization".to_owned())
        assert_eq!(
            authorization_token.aud,
            Some(vec![
                "764086051850-6qr4p6gpi6hn506pt8ejuq83di341hur.apps.googleusercontent.com"
                    .to_owned()
            ])
        );
    }

    fn claim(extra: serde_json::Value) -> UserClaim {
        let extra: serde_json::Map<String, serde_json::Value> =
            serde_json::from_value(extra).unwrap();
        // `aud` has no serde default: it must be present in the JSON
        let mut base = serde_json::json!({ "aud": null });
        base.as_object_mut().unwrap().extend(extra);
        serde_json::from_value(base).unwrap()
    }

    #[test]
    fn authorization_claims_checks() {
        let url = "https://kms.test/google_cse";
        let valid = serde_json::json!({
            "role": "writer", "resource_name": "r", "kacls_url": url
        });

        // role not in the allowed list
        let err = check_authorization_claims(
            &claim(serde_json::json!({"role": "reader", "resource_name": "r"})),
            url,
            Some(&[Role::Writer, Role::Upgrader]),
        )
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("Authorization token should contain a role of writer upgrader"),
            "{err}"
        );

        // no role while roles are required
        let err = check_authorization_claims(
            &claim(serde_json::json!({"resource_name": "r"})),
            url,
            Some(&[Role::Writer]),
        )
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("Authorization token should contain a role"),
            "{err}"
        );

        // roles `None`: role not checked
        check_authorization_claims(&claim(serde_json::json!({"resource_name": "r"})), url, None)
            .unwrap();

        // no resource_name
        let err = check_authorization_claims(&claim(serde_json::json!({})), url, None).unwrap_err();
        assert!(
            err.to_string()
                .contains("Authorization token should contain an resource_name"),
            "{err}"
        );

        // kacls_url mismatch
        let err = check_authorization_claims(
            &claim(serde_json::json!({
                "resource_name": "r", "kacls_url": "https://other/google_cse"
            })),
            url,
            None,
        )
        .unwrap_err();
        assert!(err.to_string().contains("KACLS URLs should match"), "{err}");

        // no kacls_url: accepted
        check_authorization_claims(&claim(serde_json::json!({"resource_name": "r"})), url, None)
            .unwrap();

        // everything valid
        check_authorization_claims(&claim(valid), url, Some(&[Role::Writer])).unwrap();
    }

    #[test]
    fn authentication_kacls_url_checks() {
        let err =
            check_authentication_kacls_url(Some("https://other"), "https://mine").unwrap_err();
        assert!(err.to_string().contains("KACLS URLs should match"), "{err}");
        check_authentication_kacls_url(None, "https://mine").unwrap();
        check_authentication_kacls_url(Some("https://mine"), "https://mine").unwrap();
    }

    #[test]
    fn authorization_audience_checks() {
        let err = check_authorization_audience(None, None).unwrap_err();
        assert!(
            err.to_string()
                .contains("JWT audience should be configured"),
            "{err}"
        );

        check_authorization_audience(Some(&vec![]), None).unwrap();

        let configured = vec!["a".to_owned(), "b".to_owned()];
        check_authorization_audience(Some(&configured), Some(&vec!["b".to_owned()])).unwrap();

        let err = check_authorization_audience(Some(&vec!["a".to_owned()]), None).unwrap_err();
        assert!(err.to_string().contains("got: <empty>"), "{err}");

        let err =
            check_authorization_audience(Some(&vec!["a".to_owned()]), Some(&vec!["z".to_owned()]))
                .unwrap_err();
        assert!(err.to_string().contains(r#"got: ["z"]"#), "{err}");
    }

    #[test]
    fn decode_rejects_empty_token() {
        let (jwt_config, _rsa, _claims) = header_test_setup("empty-kid");
        let err = decode_jwt_authorization_token(&jwt_config, "").unwrap_err();
        assert!(
            err.to_string().contains("authorization token is empty"),
            "{err}"
        );
    }

    #[test]
    fn decode_rejects_malformed_header() {
        let (jwt_config, _rsa, _claims) = header_test_setup("malformed-kid");
        let err = decode_jwt_authorization_token(&jwt_config, "not-a-jwt").unwrap_err();
        assert!(
            err.to_string().contains("Failed to decode token header"),
            "{err}"
        );
    }

    #[tokio::test]
    async fn cse_config_none() {
        let err = validate_cse_authentication_token("x", &None, "https://k")
            .await
            .unwrap_err();
        assert!(
            err.to_string()
                .contains("configurations for Google CSE are not set"),
            "{err}"
        );
        let err = validate_cse_authorization_token("x", "https://k", &None, None)
            .await
            .unwrap_err();
        assert!(
            err.to_string()
                .contains("configurations for Google CSE are not set"),
            "{err}"
        );
    }

    /// The JWKS refresh-and-retry path: with no URI to refresh from, the retry
    /// cannot succeed and the authentication still fails cleanly.
    #[tokio::test]
    async fn authentication_refresh_retry_still_fails() {
        let rsa = Rsa::generate(2048).unwrap();
        let jwks = build_jwks_manager_with_key("retry-kid", &rsa);
        assert_eq!(jwks.uris.len(), 0);
        jwks.refresh().await.unwrap();
        let cse_config = super::GoogleCseConfig {
            authentication: vec![JwtConfig {
                jwt_issuer_uri: "https://idp".to_owned(),
                issuer_namespace: None,
                jwks,
                jwt_audience: None,
                accept_spiffe_subject: false,
                trust_authorization_claims: false,
                accept_any_subject: false,
            }]
            .into(),
            migration_authentication: Arc::new(vec![]),
            authorization: HashMap::new(),
        };
        let err = validate_cse_authentication_token("garbage", &Some(cse_config), "https://k")
            .await
            .unwrap_err();
        assert!(
            err.to_string()
                .contains("Fail to decode authentication token with the given config"),
            "{err}"
        );
    }

    /// Regression (gate #2 F1): the authorization key set is refreshed on a `kid` miss, so a
    /// token signed with a key rotated in after startup is accepted without a restart.
    #[tokio::test]
    async fn authorization_refresh_picks_up_rotated_key() {
        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            net::TcpListener,
        };

        // The issuer publishes only the rotated key.
        let rotated = Rsa::generate(2048).unwrap();
        let jwk = build_jwks_manager_with_key("rotated-kid", &rotated)
            .find("rotated-kid")
            .unwrap()
            .unwrap();
        let body = serde_json::to_string(&jsonwebtoken::jwk::JwkSet { keys: vec![jwk] }).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut buf = vec![0_u8; 4096];
                let _ = stream.read(&mut buf).await.unwrap();
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                stream.write_all(response.as_bytes()).await.unwrap();
            }
        });

        // The cached key set still holds the old key, and the refresh throttle is lifted.
        let old = Rsa::generate(2048).unwrap();
        let cached = build_jwks_manager_with_key("old-kid", &old);
        let jwks = Arc::new(JwksManager {
            uris: vec![format!("http://127.0.0.1:{port}/certs")],
            jwks: std::sync::RwLock::new(cached.jwks.read().unwrap().clone()),
            last_update: std::sync::RwLock::new(None),
            last_force_refresh: std::sync::RwLock::new(None),
            proxy_params: None,
            accept_invalid_certs: false,
        });
        let issuer = "gsuitecse-tokenissuer-drive@system.gserviceaccount.com";
        let cse_config = super::GoogleCseConfig {
            authentication: Arc::new(vec![]),
            migration_authentication: Arc::new(vec![]),
            authorization: HashMap::from([(
                "drive".to_owned(),
                Arc::new(JwtConfig {
                    jwt_issuer_uri: issuer.to_owned(),
                    issuer_namespace: None,
                    jwks,
                    jwt_audience: Some(vec!["cse-authorization".to_owned()]),
                    accept_spiffe_subject: false,
                    trust_authorization_claims: false,
                    accept_any_subject: false,
                }),
            )]),
        };
        let now = now_usize();
        let token = sign_test_jwt(
            "rotated-kid",
            &MinimalClaims {
                iss: issuer.to_owned(),
                aud: "cse-authorization".to_owned(),
                email: "user@example.com".to_owned(),
                role: Some("writer".to_owned()),
                iat: now,
                exp: now + 3600,
            },
            &rotated,
        );

        let claims = validate_cse_authorization_token(&token, "https://k", &Some(cse_config), None)
            .await
            .unwrap();
        assert_eq!(claims.email.as_deref(), Some("user@example.com"));
    }

    #[test]
    fn cse_tokens_cannot_name_a_reserved_service_identity() {
        use crate::routes::aws_xks::AWS_XKS_SERVICE_USER;

        assert!(matches!(
            super::reject_reserved_cse_user(AWS_XKS_SERVICE_USER),
            Err(crate::error::KmsError::Unauthorized(_))
        ));
        assert!(matches!(
            super::reject_reserved_cse_user("user@example.com"),
            Ok(())
        ));
    }
}
