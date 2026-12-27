//! JWT Authentication Middleware
//!
//! This module handles JWT-based authentication for the KMS server.
//! It extracts and validates JWT tokens from the Authorization header,
//! then processes the claims to authenticate users.

use std::sync::Arc;

use actix_web::{dev::ServiceRequest, http::header};
use cosmian_logger::{debug, trace, warn};

use super::UserClaim;
use crate::{
    error::KmsError,
    middlewares::{
        AuthMethod, AuthenticatedUser, UserId,
        jwt::{JwtConfig, refresh_jwks_for_token},
        reject_reserved_service_identity,
    },
    result::KResult,
};

/// URI scheme prefix identifying a SPIFFE ID (e.g. `spiffe://example.org/ns/foo/sa/bar`),
/// as carried by the `sub` claim of a SPIFFE JWT-SVID.
const SPIFFE_ID_PREFIX: &str = "spiffe://";

/// `true` when `sub` is a SPIFFE ID: the `spiffe://` scheme followed by a non-empty trust
/// domain (a bare `spiffe://` or `spiffe:///path` never names a workload).
fn is_spiffe_id(sub: &str) -> bool {
    sub.strip_prefix(SPIFFE_ID_PREFIX)
        .and_then(|rest| rest.split('/').next())
        .is_some_and(|trust_domain| !trust_domain.is_empty())
}

/// Attempts to extract and validate a user claim from a JWT token
///
/// Tries each provided JWT configuration until one successfully validates the token or all configurations fail.
///
/// # Parameters
/// * `configs` - List of JWT configurations to try
/// * `token` - The JWT token string
///
/// # Returns
/// * `Ok((UserClaim, &JwtConfig))` - Successfully validated user claim and the configuration
///   that validated it (its identity policy applies to the claim)
/// * `Err(Vec<KmsError>)` - List of errors from failed validation attempts
fn extract_user_claim<'a>(
    configs: &'a [JwtConfig],
    token: &str,
) -> Result<(UserClaim, &'a JwtConfig), Vec<KmsError>> {
    let mut jwt_log_errors = Vec::new();

    // Try each JWT configuration until one succeeds
    for idp_config in configs {
        match idp_config.decode_bearer_header(token) {
            Ok(user_claim) => return Ok((user_claim, idp_config)),
            Err(error) => {
                jwt_log_errors.push(error);
            }
        }
    }

    // If all configurations failed, return the collected errors
    Err(jwt_log_errors)
}

/// OPA roles (`roles`) and object domain (`as_rid`) taken from a validated claim set.
///
/// Only issuers listed in `--jwt-trust-authorization-claims` are trusted with them: any
/// other `--jwt-auth-provider` (e.g. a public `IdP` whose users edit their own claims)
/// could otherwise grant itself OPA roles or another tenant's domain. Untrusted issuers
/// still authenticate, with no roles and no domain.
fn authorization_claims(
    user_claim: &UserClaim,
    trust_authorization_claims: bool,
) -> (Vec<String>, Option<String>) {
    if trust_authorization_claims {
        return (
            user_claim.roles.clone().unwrap_or_default(),
            user_claim.domain.clone(),
        );
    }
    if user_claim.roles.is_some() || user_claim.domain.is_some() {
        debug!(
            "ignoring authorization claims from an issuer not listed in \
             --jwt-trust-authorization-claims: roles={:?} domain={:?}",
            user_claim.roles, user_claim.domain
        );
    }
    (Vec::new(), None)
}

/// `true` when the claim set names at least one non-empty audience. `jsonwebtoken` only
/// compares `aud` with the expected audience when the claim is present, so a token without
/// any audience would otherwise pass audience validation; tokens identified by their `sub`
/// alone must prove they were minted for the KMS.
fn has_audience(user_claim: &UserClaim) -> bool {
    user_claim
        .aud
        .as_ref()
        .is_some_and(|aud| aud.iter().any(|audience| !audience.is_empty()))
}

/// The KMS user for `id` (an email or a subject): suffixed `#<issuer>` for secondary identity
/// providers, so a secondary provider cannot assert a primary-provider user.
fn namespaced_user_id(id: &str, issuer_namespace: Option<&str>) -> UserId {
    issuer_namespace.map_or_else(
        || UserId::from(id),
        |issuer| UserId::from(format!("{id}#{issuer}")),
    )
}

/// Build the [`AuthenticatedUser`] for a validated SPIFFE JWT-SVID claim set.
///
/// Requirements, on top of the signature/issuer/expiry/audience checks already done by
/// [`JwtConfig::validate_authentication_token`]:
/// * `sub` MUST be a SPIFFE ID (`spiffe://...`);
/// * `aud` MUST be present and non-empty. `jsonwebtoken` only compares `aud` when the claim
///   is present, so without this check an SVID minted for *another* service (or one without
///   any audience) could be replayed against the KMS. The SPIFFE JWT-SVID specification
///   requires validators to reject SVIDs whose audience does not include their own.
///
/// `roles`/`as_rid` are kept only when `trust_authorization_claims` (see [`authorization_claims`]).
fn spiffe_authenticated_user(
    user_claim: &UserClaim,
    trust_authorization_claims: bool,
) -> KResult<AuthenticatedUser> {
    let sub = user_claim
        .sub
        .as_deref()
        .filter(|sub| is_spiffe_id(sub))
        .ok_or_else(|| {
            KmsError::InvalidRequest("JWT-SVID subject must be a spiffe:// ID".to_owned())
        })?;
    if !has_audience(user_claim) {
        warn!("JWT-SVID for {sub:?} rejected: missing or empty 'aud' claim");
        return Err(KmsError::InvalidRequest(
            "JWT-SVID must carry a non-empty 'aud' claim".to_owned(),
        ));
    }
    debug!("JWT-SVID access granted to {sub:?}!");
    let username = UserId::from(sub);
    reject_reserved_service_identity(&username)?;
    let (roles, domain) = authorization_claims(user_claim, trust_authorization_claims);
    Ok(AuthenticatedUser {
        username,
        auth_method: AuthMethod::JwtSvid,
        roles,
        domain,
    })
}

/// Build the [`AuthenticatedUser`] for a validated claim set with no `email`, identified by
/// its `sub` claim (`--jwt-subject-auth`, e.g. a Kubernetes service account token).
///
/// Requirements, on top of the signature/issuer/expiry/audience checks already done by
/// [`JwtConfig::validate_authentication_token`]:
/// * `sub` MUST be present, not blank, not the `*` wildcard user of access grants (refused
///   for certificate CNs too) and free of control characters (it becomes a database user id
///   and is written to logs);
/// * `aud` MUST be present and non-empty (see [`has_audience`]).
///
/// Like an email, the subject is suffixed `#<issuer>` for secondary identity providers:
/// subjects such as `system:serviceaccount:<ns>:<name>` are not unique across issuers.
///
/// `roles`/`as_rid` are kept only when `trust_authorization_claims` (see [`authorization_claims`]).
fn subject_authenticated_user(
    user_claim: &UserClaim,
    issuer_namespace: Option<&str>,
    trust_authorization_claims: bool,
) -> KResult<AuthenticatedUser> {
    let sub = user_claim
        .sub
        .as_deref()
        .filter(|sub| !matches!(sub.trim(), "" | "*") && !sub.chars().any(char::is_control))
        .ok_or_else(|| {
            KmsError::InvalidRequest(
                "JWT 'sub' claim must be present, not blank, not '*' and without control \
                 characters"
                    .to_owned(),
            )
        })?;
    if !has_audience(user_claim) {
        warn!("JWT for subject {sub} rejected: missing or empty 'aud' claim");
        return Err(KmsError::InvalidRequest(
            "JWT identified by its 'sub' claim must carry a non-empty 'aud' claim".to_owned(),
        ));
    }
    let username = namespaced_user_id(sub, issuer_namespace);
    reject_reserved_service_identity(&username)?;
    debug!("JWT subject access granted to {sub}");
    let (roles, domain) = authorization_claims(user_claim, trust_authorization_claims);
    Ok(AuthenticatedUser {
        username,
        auth_method: AuthMethod::JwtSubject,
        roles,
        domain,
    })
}

/// Resolve an [`AuthenticatedUser`] from a claim set validated by `config`.
///
/// In order:
/// 1. a verified `email` takes priority when present (a blank `email` counts as absent) and
///    is namespaced for secondary identity providers; an unverified email is rejected, never
///    replaced by `sub`;
/// 2. no `email`, `config.accept_spiffe_subject` (`--jwt-svid-auth`) and `sub` is a SPIFFE ID:
///    SPIFFE JWT-SVID (see [`spiffe_authenticated_user`]);
/// 3. no `email` and `config.accept_any_subject` (`--jwt-subject-auth`): the `sub` claim (see
///    [`subject_authenticated_user`]);
/// 4. otherwise the pre-existing "no email in JWT" rejection.
///
/// `roles`/`as_rid` are kept only when the validating issuer is listed in
/// `--jwt-trust-authorization-claims` (`config.trust_authorization_claims`, see
/// [`authorization_claims`]).
fn resolve_authenticated_user(
    user_claim: &UserClaim,
    config: &JwtConfig,
) -> KResult<AuthenticatedUser> {
    let issuer_namespace = config.issuer_namespace.as_deref();
    let trust_authorization_claims = config.trust_authorization_claims;
    if let Some(email) = user_claim
        .email
        .as_deref()
        .filter(|email| !email.trim().is_empty())
    {
        if user_claim.email_verified != Some(true) {
            return Err(KmsError::Unauthorized(
                "JWT email is not verified (email_verified must be true)".to_owned(),
            ));
        }
        // Claims are attacker-influenced text: log them escaped (`{:?}`), never raw.
        debug!("JWT Access granted to {email:?}!");
        let username = namespaced_user_id(email, issuer_namespace);
        reject_reserved_service_identity(&username)?;
        let (roles, domain) = authorization_claims(user_claim, trust_authorization_claims);
        return Ok(AuthenticatedUser {
            username,
            auth_method: AuthMethod::OidcJwt,
            roles,
            domain,
        });
    }
    if config.accept_spiffe_subject && user_claim.sub.as_deref().is_some_and(is_spiffe_id) {
        // SPIFFE JWT-SVID: no email claim, but a validated spiffe:// subject and the
        // issuer's config explicitly opted in via `--jwt-svid-auth`.
        return spiffe_authenticated_user(user_claim, trust_authorization_claims);
    }
    if config.accept_any_subject {
        return subject_authenticated_user(user_claim, issuer_namespace, trust_authorization_claims);
    }
    // JWT is valid but missing the required email claim, and no subject-based
    // identity (`--jwt-svid-auth` / `--jwt-subject-auth`) applies
    warn!("no email in JWT");
    Err(KmsError::InvalidRequest("No email in JWT".to_owned()))
}

/// Validate `token` against every SPIFFE-enabled configuration, returning the first
/// successfully validated claim set, with the `trust_authorization_claims` flag of the
/// configuration that validated it, or the collected validation errors.
fn extract_svid_claim(
    spiffe_configs: &[&JwtConfig],
    token: &str,
) -> Result<(UserClaim, bool), Vec<KmsError>> {
    let mut errors = Vec::new();
    for config in spiffe_configs {
        match config.validate_authentication_token(token, true) {
            Ok(claim) => return Ok((claim, config.trust_authorization_claims)),
            Err(error) => errors.push(error),
        }
    }
    Err(errors)
}

/// Validate a raw JWT-SVID token (no "Bearer " prefix, no `Authorization` header)
/// against the SPIFFE-JWT-SVID-enabled issuers and resolve an `AuthenticatedUser`.
///
/// Used by the Web UI's `/ui/login_svid` endpoint so a browser session can be established
/// with a SPIRE-issued JWT-SVID, reusing the same issuer/JWKS validation as the bearer-token
/// path (`handle_jwt`) without requiring the Authorization header framing.
///
/// Unlike the bearer path this endpoint only ever accepts SPIFFE subjects: a token that
/// merely carries an `email` claim is rejected, so `/ui/login_svid` cannot be used to turn an
/// ordinary OIDC bearer token into a 24h browser session.
///
/// When validation fails, the JWKS of the token's issuer is refreshed once (throttled) and
/// validation retried, so a SPIRE signing-key rotation, or a JWKS endpoint that was
/// unreachable at startup, does not break the login until the next restart.
pub(crate) async fn validate_jwt_svid(
    configs: &[JwtConfig],
    token: &str,
) -> KResult<AuthenticatedUser> {
    let spiffe_configs: Vec<&JwtConfig> = configs
        .iter()
        .filter(|config| config.accept_spiffe_subject)
        .collect();

    let mut claim = extract_svid_claim(&spiffe_configs, token);
    if claim.is_err() {
        if let Err(error) = refresh_jwks_for_token(spiffe_configs.iter().copied(), token).await {
            warn!("JWKS refresh failed while validating a JWT-SVID: {error:?}");
        }
        claim = extract_svid_claim(&spiffe_configs, token);
    }

    match claim {
        Ok((user_claim, trust_authorization_claims)) => {
            spiffe_authenticated_user(&user_claim, trust_authorization_claims)
        }
        Err(errors) => {
            for error in &errors {
                warn!("{error:?}");
            }
            Err(KmsError::InvalidRequest("bad JWT-SVID".to_owned()))
        }
    }
}

/// Core JWT authentication logic
///
/// Extracts the JWT token from the request, validates it, and resolves the identity
/// (see [`resolve_authenticated_user`]).
///
/// # Parameters
/// * `configs` - JWT configurations for validating tokens
/// * `req` - The incoming HTTP request
///
/// # Returns
/// * `Ok(AuthenticatedUser)` - Authentication successful
/// * `Err(KmsError)` - Authentication failed
pub(super) async fn handle_jwt(
    configs: Arc<Vec<JwtConfig>>,
    req: &ServiceRequest,
) -> KResult<AuthenticatedUser> {
    trace!("JWT Authentication...");

    // The identity is the bearer token of the Authorization header
    let identity: &str = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        .unwrap_or_default();
    // Try to extract and validate the user claim
    let mut private_claim = extract_user_claim(&configs, identity);

    // If no configuration could get the claim, refresh the JWKS of the token's issuer
    // (a key rotation or a failed startup fetch) and extract the user claim again
    if private_claim.is_err() {
        refresh_jwks_for_token(configs.iter(), identity).await?;
        private_claim = extract_user_claim(&configs, identity);
    }

    match private_claim {
        Ok((user_claim, config)) => {
            resolve_authenticated_user(&user_claim, config).inspect_err(|error| {
                warn!(
                    "{:?} {} 401 unauthorized: {error}",
                    req.method(),
                    req.path()
                );
            })
        }
        Err(jwt_log_errors) => {
            // JWT validation failed — log at WARN so auth failures appear in production logs
            for error in &jwt_log_errors {
                warn!("{error:?}");
            }
            warn!(
                "{:?} {} 401 unauthorized: bad JWT",
                req.method(),
                req.path(),
            );
            Err(KmsError::InvalidRequest("bad JWT".to_owned()))
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use actix_web::http::header::AUTHORIZATION;
    use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
    use serde_json::{Value, json};

    use super::{
        AuthMethod, JwtConfig, UserClaim, extract_user_claim, handle_jwt,
        resolve_authenticated_user, validate_jwt_svid,
    };
    use crate::{
        error::KmsError,
        middlewares::{RESERVED_SERVICE_IDENTITIES, UserId, jwt::JwksManager},
    };

    const SPIFFE_ID: &str = "spiffe://example.org/ns/foo/sa/bar";
    /// `sub` of a Kubernetes projected service account token.
    const K8S_SUB: &str = "system:serviceaccount:velo:svc";
    /// Issuer of the second (secondary) provider configuration.
    const ISSUER_1: &str = "https://issuer1.example.com";

    fn claim(sub: Option<&str>, email: Option<&str>) -> UserClaim {
        UserClaim {
            email: email.map(str::to_owned),
            iss: None,
            email_verified: Some(true),
            sub: sub.map(str::to_owned),
            aud: None,
            iat: None,
            exp: None,
            nbf: None,
            jti: None,
            roles: None,
            domain: None,
            role: None,
            resource_name: None,
            perimeter_id: None,
            kacls_url: None,
            spki_hash: None,
            spki_hash_algorithm: None,
            message_id: None,
            email_type: None,
            google_email: None,
        }
    }

    /// A claim set with no `email`, the given `sub` and an audience (a SPIFFE JWT-SVID or a
    /// Kubernetes service account token, depending on `sub`).
    fn subject_claim(sub: &str) -> UserClaim {
        UserClaim {
            aud: Some(vec!["cosmian-kms".to_owned()]),
            ..claim(Some(sub), None)
        }
    }

    /// A verified OIDC email takes priority regardless of the subject opt-ins.
    #[tokio::test]
    async fn email_claim_is_accepted_and_takes_priority() {
        let user_claim = claim(Some(SPIFFE_ID), Some("a@b.com"));
        let user =
            resolve_authenticated_user(&user_claim, &config(true).await).expect("must be accepted");
        assert_eq!(user.username, UserId::from("a@b.com"));
        assert_eq!(user.auth_method, AuthMethod::OidcJwt);
    }

    #[tokio::test]
    async fn blank_email_does_not_override_an_opted_in_spiffe_subject() {
        let config = config(true).await;
        for email in ["", "   "] {
            let mut user_claim = subject_claim(SPIFFE_ID);
            user_claim.email = Some(email.to_owned());
            let user = resolve_authenticated_user(&user_claim, &config)
                .expect("blank email must fall back to the opted-in SPIFFE subject");
            assert_eq!(user.username, UserId::from(SPIFFE_ID));
            assert_eq!(user.auth_method, AuthMethod::JwtSvid);
        }
    }

    #[tokio::test]
    async fn blank_email_without_an_opted_in_spiffe_subject_is_rejected() {
        let config = config(false).await;
        for email in ["", "   "] {
            let user_claim = claim(Some("user@example.com"), Some(email));
            let error = resolve_authenticated_user(&user_claim, &config)
                .expect_err("blank email must not become an authenticated identity");
            assert!(error.to_string().contains("No email in JWT"), "{error}");
        }
    }

    #[test]
    fn only_auth_server_domain_claim_names_populate_rbac_domain() {
        let bare_domain: UserClaim = serde_json::from_value(serde_json::json!({
            "domain": "untrusted.example",
        }))
        .expect("valid claims");
        assert!(bare_domain.domain.is_none());

        let auth_server_domain: UserClaim = serde_json::from_value(serde_json::json!({
            "as_rid": "trusted.example",
        }))
        .expect("valid claims");
        assert_eq!(
            auth_server_domain.domain.as_deref(),
            Some("trusted.example")
        );
    }

    #[tokio::test]
    async fn reserved_service_identity_is_rejected_as_jwt_subject() {
        let user_claim = claim(Some(crate::routes::aws_xks::AWS_XKS_SERVICE_USER), None);
        let error = resolve_authenticated_user(&user_claim, &config(true).await)
            .expect_err("reserved service identity must not be accepted as a JWT subject");
        assert!(error.to_string().contains("No email in JWT"));
    }

    /// A claim set carrying OPA roles and an `as_rid` domain.
    fn authorization_claim(sub: Option<&str>, email: Option<&str>) -> UserClaim {
        UserClaim {
            roles: Some(vec!["Admin".to_owned()]),
            domain: Some("example".to_owned()),
            aud: Some(vec!["cosmian-kms".to_owned()]),
            ..claim(sub, email)
        }
    }

    /// One claim set per identity path (email, SPIFFE subject, `--jwt-subject-auth` subject),
    /// each with the configuration that accepts it and the expected username.
    async fn authorization_cases() -> [(UserClaim, JwtConfig, &'static str); 3] {
        [
            (
                authorization_claim(None, Some("a@b.com")),
                config(false).await,
                "a@b.com",
            ),
            (
                authorization_claim(Some(SPIFFE_ID), None),
                config(true).await,
                SPIFFE_ID,
            ),
            (
                authorization_claim(Some(K8S_SUB), None),
                subject_config(None).await,
                K8S_SUB,
            ),
        ]
    }

    /// Issuers listed in `--jwt-trust-authorization-claims` keep their roles and domain.
    #[tokio::test]
    async fn trusted_issuer_roles_and_domain_are_preserved_for_opa() {
        for (user_claim, config, _) in authorization_cases().await {
            let config = JwtConfig {
                trust_authorization_claims: true,
                ..config
            };
            let user = resolve_authenticated_user(&user_claim, &config).expect("must be accepted");
            assert_eq!(user.roles, ["Admin"]);
            assert_eq!(user.domain.as_deref(), Some("example"));
        }
    }

    /// S3: by default an issuer is not trusted with `roles`/`as_rid`: the user still
    /// authenticates, but with no roles and no domain, so it cannot grant itself OPA roles.
    #[tokio::test]
    async fn untrusted_issuer_roles_and_domain_are_ignored() {
        for (user_claim, config, expected) in authorization_cases().await {
            let user = resolve_authenticated_user(&user_claim, &config)
                .expect("an untrusted issuer must still authenticate");
            assert_eq!(user.username, UserId::from(expected));
            assert_eq!(user.roles, Vec::<String>::new());
            assert_eq!(user.domain, None);
        }
    }

    /// The trust flag is read from the configuration that validated the bearer token.
    #[tokio::test]
    async fn handle_jwt_uses_the_validating_issuer_trust_flag() {
        for trust_authorization_claims in [false, true] {
            let configs = Arc::new(vec![JwtConfig {
                trust_authorization_claims,
                ..config(false).await
            }]);
            let request = actix_web::test::TestRequest::default()
                .insert_header((
                    AUTHORIZATION,
                    format!(
                        "Bearer {}",
                        sign_test_jwt(&authorization_claim(None, Some("a@x")))
                    ),
                ))
                .to_srv_request();
            let user = handle_jwt(configs, &request).await.expect("verified email");
            assert_eq!(!user.roles.is_empty(), trust_authorization_claims);
            assert_eq!(user.domain.is_some(), trust_authorization_claims);
        }
    }

    /// `/ui/login_svid` applies the trust flag of the SPIFFE configuration that validated the SVID.
    #[tokio::test]
    async fn validate_jwt_svid_uses_the_validating_issuer_trust_flag() {
        let token = sign_test_jwt(&authorization_claim(Some(SPIFFE_ID), None));
        for trust_authorization_claims in [false, true] {
            let configs = vec![JwtConfig {
                trust_authorization_claims,
                ..config(true).await
            }];
            let user = validate_jwt_svid(&configs, &token)
                .await
                .expect("SPIFFE subject must be accepted");
            assert_eq!(!user.roles.is_empty(), trust_authorization_claims);
            assert_eq!(user.domain.is_some(), trust_authorization_claims);
        }
    }

    /// A SPIFFE JWT-SVID (`sub = spiffe://...`, no `email`) is accepted only when
    /// `accept_spiffe_subject` is enabled — this is the `--jwt-svid-auth` opt-in flag.
    #[tokio::test]
    async fn spiffe_subject_accepted_when_flag_enabled() {
        let user = resolve_authenticated_user(&subject_claim(SPIFFE_ID), &config(true).await)
            .expect("SPIFFE sub must be accepted");
        assert_eq!(user.username, UserId::from(SPIFFE_ID));
        assert_eq!(user.auth_method, AuthMethod::JwtSvid);
    }

    /// Non-regression: the exact same token must still be rejected when the operator has
    /// not enabled `--jwt-svid-auth` for this issuer.
    #[tokio::test]
    async fn spiffe_subject_rejected_when_flag_disabled() {
        let error = resolve_authenticated_user(&subject_claim(SPIFFE_ID), &config(false).await)
            .expect_err("must be rejected when accept_spiffe_subject is false");
        assert!(error.to_string().contains("No email in JWT"));
    }

    /// A `sub` that is not a SPIFFE ID must never be accepted as a username, even when the
    /// flag is enabled — the fallback is strictly scoped to `spiffe://` subjects.
    #[tokio::test]
    async fn non_spiffe_subject_rejected_even_when_flag_enabled() {
        let config = config(true).await;
        for sub in ["not-a-spiffe-id", "spiffe://", "spiffe:///no-trust-domain"] {
            let error = resolve_authenticated_user(&subject_claim(sub), &config)
                .expect_err("non-spiffe sub must never be accepted as a username");
            assert!(error.to_string().contains("No email in JWT"), "{sub}");
        }
    }

    /// No `sub` and no `email` must be rejected regardless of the flag.
    #[tokio::test]
    async fn no_subject_no_email_rejected() {
        let error = resolve_authenticated_user(&claim(None, None), &config(true).await)
            .expect_err("must be rejected without email or sub");
        assert!(error.to_string().contains("No email in JWT"));
    }

    /// An SVID without an `aud` claim (or with only empty audiences) is never a valid KMS
    /// credential: `jsonwebtoken` skips audience matching when the claim is absent, so this is
    /// the only check preventing replay of an SVID minted for another service.
    #[tokio::test]
    async fn spiffe_subject_without_audience_rejected() {
        let config = config(true).await;
        for aud in [None, Some(vec![]), Some(vec![String::new()])] {
            let user_claim = UserClaim {
                aud,
                ..claim(Some(SPIFFE_ID), None)
            };
            let error = resolve_authenticated_user(&user_claim, &config)
                .expect_err("SVID without a usable audience must be rejected");
            assert!(error.to_string().contains("'aud'"), "{error}");
        }
    }

    /// An OIDC claim set for `a@x` with the given `email_verified` claim.
    fn email_claim(email_verified: Option<bool>) -> UserClaim {
        UserClaim {
            email_verified,
            ..claim(Some("oidc-subject"), Some("a@x"))
        }
    }

    /// F-014: an `email` the `IdP` has not verified (`email_verified` false or absent) must
    /// never become the KMS identity, whatever the subject opt-ins: in particular it never
    /// falls back to `sub` under `--jwt-subject-auth`.
    #[tokio::test]
    async fn unverified_email_claim_is_rejected() {
        let configs = [
            config(false).await,
            config(true).await,
            subject_config(None).await,
        ];
        for email_verified in [Some(false), None] {
            for config in &configs {
                let error = resolve_authenticated_user(&email_claim(email_verified), config)
                    .expect_err("an unverified email must be rejected");
                assert!(
                    error.to_string().contains("email_verified"),
                    "{email_verified:?}: {error}"
                );
            }
        }
        let user = resolve_authenticated_user(&email_claim(Some(true)), &configs[0])
            .expect("a verified email must be accepted");
        assert_eq!(user.username, UserId::from("a@x"));
        assert_eq!(user.auth_method, AuthMethod::OidcJwt);
    }

    /// F-014: `email_verified` is read from the token as a JSON boolean or the strings
    /// `"true"`/`"false"` (some `IdP`s emit strings); only `true` authenticates, and an absent
    /// or `null` claim decodes (the token is well-formed) but is rejected.
    #[tokio::test]
    async fn email_verified_claim_accepts_bool_or_string_and_requires_true() {
        let configs = vec![config(false).await];
        let cases = [
            (Some(json!(true)), true),
            (Some(json!("true")), true),
            (Some(json!(false)), false),
            (Some(json!("false")), false),
            (Some(Value::Null), false),
            (None, false),
        ];
        for (email_verified, accepted) in cases {
            let mut claims =
                json!({ "sub": "oidc-subject", "email": "a@x", "aud": ["cosmian-kms"] });
            if let Some(value) = email_verified.clone() {
                claims["email_verified"] = value;
            }
            let (user_claim, config) =
                extract_user_claim(&configs, &format!("Bearer {}", sign_test_jwt(&claims)))
                    .expect("the token must decode whatever its email_verified claim");
            let result = resolve_authenticated_user(&user_claim, config);
            assert_eq!(
                result.is_ok(),
                accepted,
                "email_verified={email_verified:?}"
            );
        }
    }

    /// F-014: the same email asserted by the primary provider and by a secondary one must
    /// resolve to two distinct KMS identities, so a secondary `IdP` cannot impersonate a
    /// primary-`IdP` user. SPIFFE IDs are never namespaced.
    #[tokio::test]
    async fn same_email_from_a_secondary_issuer_is_namespaced() {
        let user_claim = email_claim(Some(true));

        let primary =
            resolve_authenticated_user(&user_claim, &config(false).await).expect("primary");
        assert_eq!(primary.username, UserId::from("a@x"));

        let secondary_config = JwtConfig {
            issuer_namespace: Some(ISSUER_1.to_owned()),
            ..config(true).await
        };
        let secondary =
            resolve_authenticated_user(&user_claim, &secondary_config).expect("secondary");
        assert_eq!(secondary.username.as_str(), format!("a@x#{ISSUER_1}"));
        assert_eq!(secondary.auth_method, AuthMethod::OidcJwt);

        let svid = resolve_authenticated_user(&subject_claim(SPIFFE_ID), &secondary_config)
            .expect("SPIFFE subject from a secondary issuer");
        assert_eq!(svid.username, UserId::from(SPIFFE_ID));
    }

    /// `--jwt-subject-auth`: a Kubernetes service account token (no `email`) is identified by
    /// its `sub`, kept verbatim (`:` separators included) for the primary provider.
    #[tokio::test]
    async fn k8s_subject_accepted_with_flag() {
        let user = resolve_authenticated_user(&subject_claim(K8S_SUB), &subject_config(None).await)
            .expect("ServiceAccount subject must be accepted");
        assert_eq!(user.username, UserId::from(K8S_SUB));
        assert_eq!(user.auth_method, AuthMethod::JwtSubject);
    }

    /// Subjects are not unique across clusters: a secondary provider's subject is suffixed
    /// `#<issuer>` exactly like an email.
    #[tokio::test]
    async fn k8s_subject_namespaced_for_secondary_issuer() {
        let user = resolve_authenticated_user(
            &subject_claim(K8S_SUB),
            &subject_config(Some(ISSUER_1)).await,
        )
        .expect("ServiceAccount subject must be accepted");
        assert_eq!(user.username.as_str(), format!("{K8S_SUB}#{ISSUER_1}"));
        assert_eq!(user.auth_method, AuthMethod::JwtSubject);
    }

    /// Non-regression: without `--jwt-subject-auth` (with or without `--jwt-svid-auth`) the
    /// same token is still rejected with "No email in JWT".
    #[tokio::test]
    async fn k8s_subject_rejected_without_flag() {
        for config in [config(false).await, config(true).await] {
            let error = resolve_authenticated_user(&subject_claim(K8S_SUB), &config)
                .expect_err("must be rejected without --jwt-subject-auth");
            assert!(error.to_string().contains("No email in JWT"), "{error}");
        }
    }

    /// A missing, blank, wildcard or control-character `sub` never becomes a username.
    #[tokio::test]
    async fn subject_without_usable_sub_rejected() {
        let config = subject_config(None).await;
        let mut claims = vec![UserClaim {
            aud: Some(vec!["cosmian-kms".to_owned()]),
            ..claim(None, None)
        }];
        for sub in [
            "",
            "   ",
            "\t",
            "*",
            " * ",
            "svc\0admin",
            "svc\nadmin",
            "svc\u{85}",
        ] {
            claims.push(subject_claim(sub));
        }
        for user_claim in claims {
            let error = resolve_authenticated_user(&user_claim, &config)
                .expect_err("unusable sub must be rejected");
            assert!(
                error.to_string().contains("'sub'"),
                "{:?}: {error}",
                user_claim.sub
            );
        }
    }

    /// `jsonwebtoken` skips audience matching when `aud` is absent: a subject token without a
    /// usable audience is refused; one non-empty audience among others is enough.
    #[tokio::test]
    async fn subject_without_audience_rejected() {
        let config = subject_config(None).await;
        for aud in [None, Some(vec![]), Some(vec![String::new()])] {
            let user_claim = UserClaim {
                aud,
                ..claim(Some(K8S_SUB), None)
            };
            let error = resolve_authenticated_user(&user_claim, &config)
                .expect_err("subject token without a usable audience must be rejected");
            assert!(error.to_string().contains("'aud'"), "{error}");
        }
        let user_claim = UserClaim {
            aud: Some(vec![String::new(), "cosmian-kms".to_owned()]),
            ..claim(Some(K8S_SUB), None)
        };
        resolve_authenticated_user(&user_claim, &config).expect("one non-empty audience");
    }

    /// A subject naming an internal service identity is refused.
    #[tokio::test]
    async fn subject_naming_a_reserved_identity_rejected() {
        let config = subject_config(None).await;
        for reserved in RESERVED_SERVICE_IDENTITIES {
            let error = resolve_authenticated_user(&subject_claim(reserved), &config)
                .expect_err("reserved identity must be rejected");
            assert!(
                matches!(error, KmsError::Unauthorized(_)),
                "{reserved}: {error}"
            );
        }
    }

    /// With `--jwt-subject-auth`, a verified email still wins over `sub`.
    #[tokio::test]
    async fn email_takes_priority_with_subject_flag() {
        let user = resolve_authenticated_user(
            &claim(Some(K8S_SUB), Some("a@b.com")),
            &subject_config(None).await,
        )
        .expect("verified email");
        assert_eq!(user.username, UserId::from("a@b.com"));
        assert_eq!(user.auth_method, AuthMethod::OidcJwt);
    }

    /// With both flags, a SPIFFE subject keeps the JWT-SVID path (not namespaced); a bare
    /// `spiffe://` is not a SPIFFE ID and takes the subject path.
    #[tokio::test]
    async fn spiffe_subject_keeps_jwt_svid_with_both_flags() {
        let config = JwtConfig {
            issuer_namespace: Some(ISSUER_1.to_owned()),
            accept_any_subject: true,
            ..config(true).await
        };
        let user = resolve_authenticated_user(&subject_claim(SPIFFE_ID), &config).expect("SVID");
        assert_eq!(user.username, UserId::from(SPIFFE_ID));
        assert_eq!(user.auth_method, AuthMethod::JwtSvid);

        let user =
            resolve_authenticated_user(&subject_claim("spiffe://"), &config).expect("subject");
        assert_eq!(user.username.as_str(), format!("spiffe://#{ISSUER_1}"));
        assert_eq!(user.auth_method, AuthMethod::JwtSubject);
    }

    /// Without `--jwt-svid-auth`, a SPIFFE subject is an ordinary subject.
    #[tokio::test]
    async fn spiffe_subject_without_svid_flag_uses_subject_path() {
        let user =
            resolve_authenticated_user(&subject_claim(SPIFFE_ID), &subject_config(None).await)
                .expect("subject");
        assert_eq!(user.username, UserId::from(SPIFFE_ID));
        assert_eq!(user.auth_method, AuthMethod::JwtSubject);
    }

    /// Through the middleware: a service account token with `aud` as a single string is
    /// accepted, and the policy is the one of the config that validated the token (in
    /// test mode the first config always validates), not of any other config.
    #[tokio::test]
    async fn handle_jwt_applies_the_validating_config_policy() {
        let token = sign_test_jwt(&json!({ "sub": K8S_SUB, "aud": "cosmian-kms" }));
        let request = || {
            actix_web::test::TestRequest::default()
                .insert_header((AUTHORIZATION, format!("Bearer {token}")))
                .to_srv_request()
        };

        let user = handle_jwt(Arc::new(vec![subject_config(None).await]), &request())
            .await
            .expect("ServiceAccount token must be accepted");
        assert_eq!(user.username, UserId::from(K8S_SUB));
        assert_eq!(user.auth_method, AuthMethod::JwtSubject);

        let configs = Arc::new(vec![
            config(false).await,
            subject_config(Some(ISSUER_1)).await,
        ]);
        let error = handle_jwt(configs, &request())
            .await
            .expect_err("the validating config has no --jwt-subject-auth");
        assert!(error.to_string().contains("No email in JWT"), "{error}");
    }

    /// F-014 through the middleware entry point: a token validated by the first provider
    /// keeps the bare email, and an unverified email is refused.
    #[tokio::test]
    async fn handle_jwt_requires_a_verified_email() {
        let configs = Arc::new(vec![
            config(false).await,
            JwtConfig {
                jwt_issuer_uri: ISSUER_1.to_owned(),
                ..config(false).await
            },
        ]);
        let request = |token: String| {
            actix_web::test::TestRequest::default()
                .insert_header((AUTHORIZATION, format!("Bearer {token}")))
                .to_srv_request()
        };

        let user = handle_jwt(
            configs.clone(),
            &request(sign_test_jwt(&email_claim(Some(true)))),
        )
        .await
        .expect("a verified email must be accepted");
        assert_eq!(user.username, UserId::from("a@x"));

        for email_verified in [Some(false), None] {
            handle_jwt(
                configs.clone(),
                &request(sign_test_jwt(&email_claim(email_verified))),
            )
            .await
            .expect_err("an unverified email must be rejected");
        }
    }

    /// Namespace selection belongs to the validating configuration, not its list index.
    #[tokio::test]
    async fn handle_jwt_uses_the_configured_issuer_namespace() {
        for (namespace, expected) in [
            (None, "a@x".to_owned()),
            (Some(ISSUER_1.to_owned()), format!("a@x#{ISSUER_1}")),
        ] {
            let configs = Arc::new(vec![JwtConfig {
                issuer_namespace: namespace,
                ..config(false).await
            }]);
            let request = actix_web::test::TestRequest::default()
                .insert_header((
                    AUTHORIZATION,
                    format!("Bearer {}", sign_test_jwt(&email_claim(Some(true)))),
                ))
                .to_srv_request();
            let user = handle_jwt(configs, &request).await.expect("verified email");
            assert_eq!(user.username.as_str(), expected);
        }
    }

    fn sign_test_jwt(claims: &impl serde::Serialize) -> String {
        let mut header = Header::new(Algorithm::HS256);
        header.kid = Some("test-kid".to_owned());
        encode(&header, claims, &EncodingKey::from_secret(b"test-secret"))
            .expect("failed to sign test JWT")
    }

    async fn empty_jwks_manager() -> JwksManager {
        JwksManager::new(vec![], None)
            .await
            .expect("empty JwksManager must build without network access")
    }

    async fn config(accept_spiffe_subject: bool) -> JwtConfig {
        JwtConfig {
            jwt_issuer_uri: "https://issuer.example.com".to_owned(),
            jwt_audience: Some(vec!["cosmian-kms".to_owned()]),
            issuer_namespace: None,
            jwks: Arc::new(empty_jwks_manager().await),
            accept_spiffe_subject,
            trust_authorization_claims: false,
            accept_any_subject: false,
        }
    }

    /// A `--jwt-subject-auth` config (no `--jwt-svid-auth`) with the given issuer namespace.
    async fn subject_config(issuer_namespace: Option<&str>) -> JwtConfig {
        JwtConfig {
            issuer_namespace: issuer_namespace.map(str::to_owned),
            accept_any_subject: true,
            ..config(false).await
        }
    }

    /// `extract_user_claim` returns the configuration that validated the token, so
    /// `handle_jwt` applies that issuer's identity policy.
    #[tokio::test]
    async fn extract_user_claim_returns_the_matching_config() {
        let configs = vec![config(true).await];
        let token = sign_test_jwt(&subject_claim(SPIFFE_ID));

        let (user_claim, config) = extract_user_claim(&configs, &format!("Bearer {token}"))
            .expect("token must be decoded in test/insecure mode");

        assert!(std::ptr::eq(config, &raw const configs[0]));
        assert_eq!(user_claim.sub.as_deref(), Some(SPIFFE_ID));
    }

    /// `/ui/login_svid` only trusts issuers that opted in through `--jwt-svid-auth`.
    #[tokio::test]
    async fn validate_jwt_svid_ignores_configs_without_spiffe_opt_in() {
        let configs = vec![config(false).await];
        let token = sign_test_jwt(&subject_claim(SPIFFE_ID));
        validate_jwt_svid(&configs, &token)
            .await
            .expect_err("issuer without accept_spiffe_subject must not validate SVIDs");
    }

    /// The SVID login is not a generic bearer-to-session exchange: a token that only carries
    /// an `email` (ordinary OIDC token) must be rejected even though the issuer validates it.
    #[tokio::test]
    async fn validate_jwt_svid_rejects_email_tokens_without_spiffe_subject() {
        let configs = vec![config(true).await];
        let token = sign_test_jwt(&UserClaim {
            aud: Some(vec!["cosmian-kms".to_owned()]),
            ..claim(Some("oidc-subject"), Some("user@example.com"))
        });
        validate_jwt_svid(&configs, &token)
            .await
            .expect_err("email-only tokens must not be exchangeable for an SVID session");

        // Even an `email` alongside a SPIFFE subject is resolved as a SPIFFE identity.
        let token = sign_test_jwt(&UserClaim {
            aud: Some(vec!["cosmian-kms".to_owned()]),
            ..claim(Some(SPIFFE_ID), Some("user@example.com"))
        });
        let user = validate_jwt_svid(&configs, &token)
            .await
            .expect("SPIFFE subject must be accepted");
        assert_eq!(user.username, UserId::from(SPIFFE_ID));
        assert_eq!(user.auth_method, AuthMethod::JwtSvid);
    }

    /// `--jwt-subject-auth` never opens `/ui/login_svid`: a service account token cannot be
    /// exchanged for a browser session, and neither can a SPIFFE subject without the SVID flag.
    #[tokio::test]
    async fn validate_jwt_svid_rejects_subject_tokens() {
        let configs = vec![subject_config(None).await];
        for sub in [K8S_SUB, SPIFFE_ID] {
            let error = validate_jwt_svid(&configs, &sign_test_jwt(&subject_claim(sub)))
                .await
                .expect_err("subject-only configs must not validate SVID logins");
            assert!(error.to_string().contains("bad JWT-SVID"), "{sub}: {error}");
        }
    }

    #[tokio::test]
    async fn validate_jwt_svid_rejects_svid_without_audience() {
        let configs = vec![config(true).await];
        let token = sign_test_jwt(&claim(Some(SPIFFE_ID), None));
        validate_jwt_svid(&configs, &token)
            .await
            .expect_err("SVID without aud must be rejected");
    }
}

/// Tests that run the real signature/issuer/audience/expiry validation
/// ([`JwtConfig::validate_signed_token`]). Every other test in this crate goes through
/// `insecure_decode` (`cfg(test)`), so this module is what actually covers the production
/// validation path for SPIFFE JWT-SVIDs.
#[cfg(test)]
#[cfg(not(feature = "insecure"))]
mod real_validation {
    use std::{collections::HashMap, sync::Arc};

    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use jsonwebtoken::{Algorithm, EncodingKey, Header, encode, jwk::JwkSet};
    use openssl::{
        bn::{BigNum, BigNumContext},
        ec::{EcGroup, EcKey},
        nid::Nid,
        pkey::PKey,
        rsa::Rsa,
    };
    use serde_json::{Value, json};

    use super::{AuthMethod, JwtConfig, resolve_authenticated_user, spiffe_authenticated_user};
    use crate::middlewares::jwt::JwksManager;

    const ISSUER: &str = "https://spire.example.org";
    const AUDIENCE: &str = "cosmian-kms";
    const SPIFFE_ID: &str = "spiffe://example.org/ns/foo/sa/bar";
    const KID: &str = "svid-key-1";

    /// An ES256 signing key together with its public JWK.
    struct TestKey {
        encoding_key: EncodingKey,
        jwk: Value,
    }

    fn generate_key() -> TestKey {
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).expect("P-256 group");
        let ec_key = EcKey::generate(&group).expect("EC key generation");
        let mut ctx = BigNumContext::new().expect("bn ctx");
        let (mut x, mut y) = (BigNum::new().expect("bn"), BigNum::new().expect("bn"));
        ec_key
            .public_key()
            .affine_coordinates(&group, &mut x, &mut y, &mut ctx)
            .expect("affine coordinates");
        let pem = PKey::from_ec_key(ec_key)
            .expect("pkey")
            .private_key_to_pem_pkcs8()
            .expect("PKCS#8 PEM");
        TestKey {
            encoding_key: EncodingKey::from_ec_pem(&pem).expect("encoding key"),
            jwk: json!({
                "kty": "EC",
                "crv": "P-256",
                "alg": "ES256",
                "use": "sig",
                "kid": KID,
                "x": URL_SAFE_NO_PAD.encode(x.to_vec_padded(32).expect("x")),
                "y": URL_SAFE_NO_PAD.encode(y.to_vec_padded(32).expect("y")),
            }),
        }
    }

    /// A `JwtConfig` trusting `trusted` for `KID`, issuer `ISSUER`, audience `AUDIENCE`.
    async fn config(trusted: &TestKey) -> JwtConfig {
        let jwks = JwksManager::new(vec![], None)
            .await
            .expect("empty JwksManager must build without network access");
        let jwk_set: JwkSet =
            serde_json::from_value(json!({ "keys": [trusted.jwk.clone()] })).expect("JWK set");
        *jwks.jwks.write().expect("jwks lock") = HashMap::from([("test".to_owned(), jwk_set)]);
        JwtConfig {
            jwt_issuer_uri: ISSUER.to_owned(),
            jwt_audience: Some(vec![AUDIENCE.to_owned()]),
            issuer_namespace: None,
            jwks: Arc::new(jwks),
            accept_spiffe_subject: true,
            trust_authorization_claims: false,
            accept_any_subject: true,
        }
    }

    /// An RS256 signing key (the Kubernetes API server default) with its public JWK.
    fn generate_rsa_key() -> TestKey {
        let rsa = Rsa::generate(2048).expect("RSA key generation");
        let jwk = json!({
            "kty": "RSA",
            "alg": "RS256",
            "use": "sig",
            "kid": KID,
            "n": URL_SAFE_NO_PAD.encode(rsa.n().to_vec()),
            "e": URL_SAFE_NO_PAD.encode(rsa.e().to_vec()),
        });
        let pem = PKey::from_rsa(rsa)
            .expect("pkey")
            .private_key_to_pem_pkcs8()
            .expect("PKCS#8 PEM");
        TestKey {
            encoding_key: EncodingKey::from_rsa_pem(&pem).expect("encoding key"),
            jwk,
        }
    }

    /// Claims of a projected Kubernetes service account token: no `email`, `aud` as a single
    /// string (the JSON shape is up to the issuer).
    fn serviceaccount_claims() -> Value {
        json!({
            "iss": ISSUER,
            "sub": "system:serviceaccount:velo:svc",
            "aud": AUDIENCE,
            "iat": now(),
            "exp": now() + 3600,
            "kubernetes.io": { "namespace": "velo", "serviceaccount": { "name": "svc" } },
        })
    }

    /// RS256 token with a `kid` and no `typ` header, as the Kubernetes API server emits.
    fn sign_serviceaccount(key: &TestKey, claims: &Value) -> String {
        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some(KID.to_owned());
        header.typ = None;
        encode(&header, claims, &key.encoding_key).expect("sign JWT")
    }

    /// Full bearer decision: production validation, then identity resolution.
    fn accept_bearer(
        config: &JwtConfig,
        token: &str,
    ) -> crate::result::KResult<super::AuthenticatedUser> {
        let claim = config.validate_signed_token(token, true)?;
        resolve_authenticated_user(&claim, config)
    }

    #[tokio::test]
    async fn valid_serviceaccount_token_is_accepted() {
        let key = generate_rsa_key();
        let config = config(&key).await;
        let mut claims = serviceaccount_claims();
        for aud in [json!(AUDIENCE), json!([AUDIENCE])] {
            set_claim(&mut claims, "aud", aud);
            let user = accept_bearer(&config, &sign_serviceaccount(&key, &claims))
                .expect("valid ServiceAccount token must be accepted");
            assert_eq!(user.username.as_str(), "system:serviceaccount:velo:svc");
            assert_eq!(user.auth_method, AuthMethod::JwtSubject);
        }
    }

    /// The API server's default audience (or any other service's) is not the KMS.
    #[tokio::test]
    async fn serviceaccount_token_for_another_audience_is_rejected() {
        let key = generate_rsa_key();
        let config = config(&key).await;
        let mut claims = serviceaccount_claims();
        set_claim(
            &mut claims,
            "aud",
            json!(["https://kubernetes.default.svc.cluster.local"]),
        );
        accept_bearer(&config, &sign_serviceaccount(&key, &claims))
            .expect_err("wrong audience must be rejected");
    }

    #[tokio::test]
    async fn serviceaccount_token_without_audience_is_rejected() {
        let key = generate_rsa_key();
        let config = config(&key).await;
        let mut claims = serviceaccount_claims();
        claims.as_object_mut().expect("object").remove("aud");
        accept_bearer(&config, &sign_serviceaccount(&key, &claims))
            .expect_err("missing audience must be rejected");
    }

    #[tokio::test]
    async fn serviceaccount_token_expired_is_rejected() {
        let key = generate_rsa_key();
        let config = config(&key).await;
        let mut claims = serviceaccount_claims();
        set_claim(&mut claims, "exp", json!(now() - 3600));
        accept_bearer(&config, &sign_serviceaccount(&key, &claims))
            .expect_err("expired token must be rejected");
    }

    /// Legacy secret-based service account tokens never expire and use another issuer.
    #[tokio::test]
    async fn legacy_secret_serviceaccount_token_is_rejected() {
        let key = generate_rsa_key();
        let config = config(&key).await;
        let mut claims = serviceaccount_claims();
        claims.as_object_mut().expect("object").remove("exp");
        accept_bearer(&config, &sign_serviceaccount(&key, &claims))
            .expect_err("token without exp must be rejected");

        let mut claims = serviceaccount_claims();
        set_claim(&mut claims, "iss", json!("kubernetes/serviceaccount"));
        accept_bearer(&config, &sign_serviceaccount(&key, &claims))
            .expect_err("token from another issuer must be rejected");
    }

    fn now() -> i64 {
        time::OffsetDateTime::now_utc().unix_timestamp()
    }

    fn valid_claims() -> Value {
        json!({
            "iss": ISSUER,
            "sub": SPIFFE_ID,
            "aud": [AUDIENCE],
            "iat": now(),
            "exp": now() + 3600,
        })
    }

    /// Overwrite one claim of a claim set built by [`valid_claims`].
    fn set_claim(claims: &mut Value, name: &str, value: Value) {
        claims
            .as_object_mut()
            .expect("object")
            .insert(name.to_owned(), value);
    }

    fn sign(key: &TestKey, kid: &str, alg: Algorithm, claims: &Value) -> String {
        let mut header = Header::new(alg);
        header.kid = Some(kid.to_owned());
        encode(&header, claims, &key.encoding_key).expect("sign JWT")
    }

    /// Full SVID acceptance decision: signature/issuer/audience/expiry, then the
    /// SPIFFE-specific subject and audience requirements.
    fn accept(config: &JwtConfig, token: &str) -> crate::result::KResult<super::AuthenticatedUser> {
        let claim = config.validate_signed_token(token, true)?;
        spiffe_authenticated_user(&claim, false)
    }

    #[tokio::test]
    async fn token_without_issuer_is_rejected_for_non_spiffe_auth() {
        let key = generate_key();
        let mut config = config(&key).await;
        config.accept_spiffe_subject = false;
        let mut claims = valid_claims();
        claims.as_object_mut().expect("object").remove("iss");
        let token = sign(&key, KID, Algorithm::ES256, &claims);

        config
            .validate_signed_token(&token, true)
            .expect_err("non-SPIFFE tokens must carry the configured issuer");
    }

    #[tokio::test]
    async fn token_without_configured_audience_is_rejected() {
        let key = generate_key();
        let config = config(&key).await;
        let mut claims = valid_claims();
        claims.as_object_mut().expect("object").remove("aud");
        let token = sign(&key, KID, Algorithm::ES256, &claims);

        config
            .validate_signed_token(&token, true)
            .expect_err("tokens must carry the configured audience");
    }

    #[tokio::test]
    async fn valid_svid_is_accepted() {
        let key = generate_key();
        let config = config(&key).await;
        let token = sign(&key, KID, Algorithm::ES256, &valid_claims());
        let user = accept(&config, &token).expect("valid SVID must be accepted");
        assert_eq!(user.username.as_str(), SPIFFE_ID);
        assert_eq!(user.auth_method, AuthMethod::JwtSvid);
    }

    /// SVID minted for another service (cross-service replay).
    #[tokio::test]
    async fn svid_for_another_audience_is_rejected() {
        let key = generate_key();
        let config = config(&key).await;
        let mut claims = valid_claims();
        set_claim(&mut claims, "aud", json!(["some-other-service"]));
        let token = sign(&key, KID, Algorithm::ES256, &claims);
        accept(&config, &token).expect_err("wrong audience must be rejected");
    }

    /// `jsonwebtoken` only compares `aud` when the claim is present; the SVID acceptance
    /// path must still refuse a token with no audience at all.
    #[tokio::test]
    async fn svid_without_audience_is_rejected() {
        let key = generate_key();
        let config = config(&key).await;
        let mut claims = valid_claims();
        claims.as_object_mut().expect("object").remove("aud");
        let token = sign(&key, KID, Algorithm::ES256, &claims);
        accept(&config, &token).expect_err("missing audience must be rejected");
    }

    /// `jsonwebtoken` parses but never enforces `crit` (RFC 7515 §4.1.11): the production
    /// path must refuse such a token itself. The header segment is forged by hand, and the
    /// error message proves the refusal comes from the `crit` check, not the signature.
    #[tokio::test]
    async fn token_with_crit_header_is_rejected() {
        let key = generate_key();
        let config = config(&key).await;
        let token = sign(&key, KID, Algorithm::ES256, &valid_claims());
        let forged_header = URL_SAFE_NO_PAD
            .encode(json!({"alg": "ES256", "kid": KID, "crit": ["b64"]}).to_string());
        let forged = format!(
            "{forged_header}.{}",
            token.split_once('.').expect("compact JWT").1
        );
        let err = config
            .validate_signed_token(&forged, true)
            .expect_err("a token with `crit` must be rejected");
        assert!(err.to_string().contains("critical"), "{err}");
    }

    /// A correctly signed nested JWT (`cty: JWT`) is refused: it is not supported.
    #[tokio::test]
    async fn nested_jwt_is_rejected() {
        let key = generate_key();
        let config = config(&key).await;
        let mut header = Header::new(Algorithm::ES256);
        header.kid = Some(KID.to_owned());
        header.cty = Some("JWT".to_owned());
        let token = encode(&header, &valid_claims(), &key.encoding_key).expect("sign JWT");
        let err = config
            .validate_signed_token(&token, true)
            .expect_err("a nested JWT must be rejected");
        assert!(err.to_string().contains("Nested"), "{err}");
    }

    #[tokio::test]
    async fn expired_svid_is_rejected() {
        let key = generate_key();
        let config = config(&key).await;
        let mut claims = valid_claims();
        set_claim(&mut claims, "exp", json!(now() - 3600));
        let token = sign(&key, KID, Algorithm::ES256, &claims);
        accept(&config, &token).expect_err("expired SVID must be rejected");
    }

    #[tokio::test]
    async fn svid_from_another_issuer_is_rejected() {
        let key = generate_key();
        let config = config(&key).await;
        let mut claims = valid_claims();
        set_claim(&mut claims, "iss", json!("https://evil.example.org"));
        let token = sign(&key, KID, Algorithm::ES256, &claims);
        accept(&config, &token).expect_err("wrong issuer must be rejected");
    }

    /// Token claiming the trusted `kid` but signed with a different private key.
    #[tokio::test]
    async fn svid_with_forged_signature_is_rejected() {
        let trusted = generate_key();
        let attacker = generate_key();
        let config = config(&trusted).await;
        let token = sign(&attacker, KID, Algorithm::ES256, &valid_claims());
        accept(&config, &token).expect_err("forged signature must be rejected");
    }

    #[tokio::test]
    async fn svid_with_unknown_kid_is_rejected() {
        let key = generate_key();
        let config = config(&key).await;
        let token = sign(&key, "unknown-kid", Algorithm::ES256, &valid_claims());
        accept(&config, &token).expect_err("unknown kid must be rejected");
    }

    /// Algorithm-confusion guard: symmetric algorithms are never accepted.
    #[tokio::test]
    async fn hs256_svid_is_rejected() {
        let key = generate_key();
        let config = config(&key).await;
        let mut header = Header::new(Algorithm::HS256);
        header.kid = Some(KID.to_owned());
        let token = encode(
            &header,
            &valid_claims(),
            &EncodingKey::from_secret(b"any-secret"),
        )
        .expect("sign HS256 JWT");
        accept(&config, &token).expect_err("HS256 must be rejected");
    }
}
