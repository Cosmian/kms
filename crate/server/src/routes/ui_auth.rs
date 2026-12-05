use std::{collections::HashMap, sync::Arc, time::Duration};

use actix_session::{Session, SessionInsertError};
use actix_web::{
    HttpRequest, HttpResponse,
    cookie::{Cookie, SameSite},
    get,
    http::header,
    post, web,
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use cosmian_kms_server_database::reexport::cosmian_kms_crypto::crypto::KmsRng;
use cosmian_logger::{debug, warn};
use jsonwebtoken::{DecodingKey, Validation, decode, decode_header};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use url::Url;

use crate::{
    config::{AuthVerifierRuntimeConfig, OidcRuntimeConfig},
    core::KMS,
    middlewares::{
        AUTH_VERIFIER_SESSION_COOKIE, JwtConfig, JwtTokenHeaders, UserId,
        authenticate_auth_verifier_session_cookie, reject_reserved_service_identity,
        validate_jwt_svid,
    },
};

fn random_b64url(rng: &KmsRng, len_bytes: usize) -> Result<String, ()> {
    let mut buf = vec![0_u8; len_bytes];
    rng.fill_bytes(&mut buf).map_err(|_e| ())?;
    Ok(URL_SAFE_NO_PAD.encode(&buf))
}

fn pkce_challenge_from_verifier(verifier: &str) -> String {
    let digest = openssl::sha::sha256(verifier.as_bytes());
    URL_SAFE_NO_PAD.encode(digest)
}

/// Start a fresh authenticated browser session for `user_id`.
///
/// The previous session state is discarded and the session key renewed, so neither a
/// session planted before authentication (session fixation) nor the `roles` / `domain` of an
/// earlier login that used the same cookie can be inherited by the new identity. Those two
/// values feed the OPA input via `SessionAuth`, so a stale `domain` or `CryptoOfficer` role
/// would silently grant the new user someone else's authorizations.
///
/// `roles` is always written (empty when the identity has none); `domain` is written only
/// when present, `clear` having already removed any previous one.
fn establish_session(
    session: &Session,
    user_id: &UserId,
    roles: &[String],
    domain: Option<&str>,
) -> Result<(), SessionInsertError> {
    session.clear();
    session.renew();
    session.insert("user_id", user_id)?;
    session.insert("roles", roles)?;
    if let Some(domain) = domain {
        session.insert("domain", domain)?;
    }
    Ok(())
}

/// Invalid or ambiguous authorization claims never contribute privileges.
fn oidc_authorization_claims(claims: &Value) -> (Vec<String>, Option<String>) {
    let roles = match claims.get("roles") {
        None => Vec::new(),
        Some(Value::Array(values)) => {
            let parsed = values
                .iter()
                .map(|value| {
                    value
                        .as_str()
                        .filter(|role| !role.trim().is_empty())
                        .map(str::to_owned)
                })
                .collect::<Option<Vec<_>>>();
            match parsed {
                Some(parsed) => parsed,
                None => return (Vec::new(), None),
            }
        }
        Some(_) => return (Vec::new(), None),
    };

    let domain = match (claims.get("as_rid"), claims.get("as_domain")) {
        (None, None) => None,
        (Some(value), None) | (None, Some(value)) => {
            match value.as_str().filter(|domain| !domain.trim().is_empty()) {
                Some(domain) => Some(domain.to_owned()),
                None => return (Vec::new(), None),
            }
        }
        (Some(_), Some(_)) => return (Vec::new(), None),
    };
    (roles, domain)
}

#[cfg(all(not(test), not(feature = "insecure")))]
fn configure_oidc_token_validation(validation: &mut Validation, issuer: &str) {
    validation.set_issuer(&[issuer]);
    validation.validate_exp = true;
}

#[cfg(any(test, feature = "insecure"))]
const fn configure_oidc_token_validation(validation: &mut Validation, _issuer: &str) {
    validation.validate_exp = false;
}

#[get("/login_flow")]
pub(crate) async fn login(
    session: Session,
    oidc_runtime: web::Data<OidcRuntimeConfig>,
    kms_url: web::Data<String>,
    kms: web::Data<Arc<KMS>>,
) -> HttpResponse {
    let Some(ref discovered) = oidc_runtime.discovered else {
        return HttpResponse::InternalServerError()
            .body("OIDC is not configured or discovery failed at startup");
    };

    let client_id = match &oidc_runtime.config.client_id {
        Some(id) => id.clone(),
        None => return HttpResponse::InternalServerError().body("Client ID is missing"),
    };

    let redirect_url = format!("{}/ui/callback", kms_url.as_str());

    let Ok(pkce_verifier) = random_b64url(&kms.rng, 32) else {
        return HttpResponse::InternalServerError().body("Failed to create PKCE verifier");
    };
    let pkce_challenge = pkce_challenge_from_verifier(&pkce_verifier);
    let Ok(csrf_token) = random_b64url(&kms.rng, 16) else {
        return HttpResponse::InternalServerError().body("Failed to create CSRF token");
    };
    let Ok(nonce) = random_b64url(&kms.rng, 16) else {
        return HttpResponse::InternalServerError().body("Failed to create nonce");
    };

    let mut auth_url = match Url::parse(&discovered.authorization_endpoint) {
        Ok(u) => u,
        Err(e) => {
            return HttpResponse::InternalServerError()
                .body(format!("Invalid authorization endpoint: {e}"));
        }
    };

    auth_url
        .query_pairs_mut()
        .append_pair("response_type", "code")
        .append_pair("client_id", &client_id)
        .append_pair("redirect_uri", &redirect_url)
        .append_pair("scope", "openid email")
        .append_pair("state", &csrf_token)
        .append_pair("code_challenge_method", "S256")
        .append_pair("code_challenge", &pkce_challenge)
        .append_pair("nonce", &nonce);

    if let Err(e) = session.insert("pkce_verifier", &pkce_verifier) {
        return HttpResponse::InternalServerError()
            .body(format!("Failed to insert pkce_verifier: {e:?}"));
    }
    if let Err(e) = session.insert("csrf_token", &csrf_token) {
        return HttpResponse::InternalServerError()
            .body(format!("Failed to insert csrf_token: {e:?}"));
    }
    if let Err(e) = session.insert("nonce", &nonce) {
        return HttpResponse::InternalServerError().body(format!("Failed to insert nonce: {e:?}"));
    }

    HttpResponse::Found()
        .append_header(("Location", auth_url.to_string()))
        .finish()
}

#[get("/callback")]
pub(crate) async fn callback(
    req: HttpRequest,
    session: Session,
    oidc_runtime: web::Data<OidcRuntimeConfig>,
    kms_url: web::Data<String>,
) -> HttpResponse {
    let Some(ref discovered) = oidc_runtime.discovered else {
        return HttpResponse::InternalServerError()
            .body("OIDC is not configured or discovery failed at startup");
    };

    let Ok(query) = web::Query::<HashMap<String, String>>::from_query(req.query_string()) else {
        return HttpResponse::BadRequest().body("Invalid query parameters");
    };

    // Retrieve stored values.
    // PKCE is mandatory for the UI login flow: the login_flow handler always generates
    // and stores a verifier, so Ok(None) here means the session was lost or tampered.
    let pkce_verifier = match session.get::<String>("pkce_verifier") {
        Ok(Some(v)) => v,
        Ok(None) => return HttpResponse::BadRequest().body("Missing PKCE verifier"),
        Err(e) => {
            return HttpResponse::InternalServerError()
                .body(format!("Failed to retrieve PKCE verifier: {e}"));
        }
    };

    let stored_csrf_token = match session.get::<String>("csrf_token") {
        Ok(Some(csrf_token)) => Some(csrf_token),
        Ok(None) => return HttpResponse::BadRequest().body("Missing CSRF token"),
        Err(e) => {
            return HttpResponse::InternalServerError()
                .body(format!("Failed to retrieve CSRF token: {e}"));
        }
    };

    let stored_nonce = match session.get::<String>("nonce") {
        Ok(Some(nonce)) => nonce,
        Ok(None) => return HttpResponse::BadRequest().body("Missing nonce"),
        Err(e) => {
            return HttpResponse::InternalServerError()
                .body(format!("Failed to retrieve nonce: {e}"));
        }
    };

    // Validate CSRF token
    let Some(received_csrf_token) = query.get("state") else {
        return HttpResponse::BadRequest().body("Missing state parameter");
    };
    if Some(received_csrf_token) != stored_csrf_token.as_ref() {
        return HttpResponse::BadRequest().body("CSRF token mismatch");
    }

    // Extract authorization code
    let auth_code = match query.get("code") {
        Some(code) => code.to_owned(),
        None => return HttpResponse::BadRequest().body("Missing authorization code"),
    };

    let client_id = match &oidc_runtime.config.client_id {
        Some(id) => id.clone(),
        None => return HttpResponse::InternalServerError().body("Client ID is missing"),
    };

    let issuer = match &oidc_runtime.config.issuer_url {
        Some(url) => url.clone(),
        None => return HttpResponse::InternalServerError().body("Issuer URL is missing"),
    };

    let redirect_url = format!("{}/ui/callback", kms_url.as_str());

    // Disable redirect following to prevent SSRF via crafted 3xx responses (A10-3).
    let Ok(client) = Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
    else {
        return HttpResponse::InternalServerError().body("Failed to build HTTP client");
    };

    // Exchange code for tokens using the cached token endpoint (no discovery fetch needed).
    let mut form: Vec<(String, String)> = vec![
        ("grant_type".to_owned(), "authorization_code".to_owned()),
        ("code".to_owned(), auth_code),
        ("redirect_uri".to_owned(), redirect_url),
        ("client_id".to_owned(), client_id.clone()),
        ("code_verifier".to_owned(), pkce_verifier),
    ];
    if let Some(secret) = oidc_runtime.config.client_secret.clone() {
        form.push(("client_secret".to_owned(), secret));
    }

    let resp = match client
        .post(&discovered.token_endpoint)
        .form(&form)
        .send()
        .await
    {
        Ok(r) => r,
        Err(e) => {
            return HttpResponse::InternalServerError()
                .body(format!("Failed to exchange auth code: {e}"));
        }
    };

    let json: Value = match resp.json().await {
        Ok(v) => v,
        Err(e) => {
            return HttpResponse::InternalServerError()
                .body(format!("Failed to parse token response: {e}"));
        }
    };

    let Some(id_token_str) = json.get("id_token").and_then(|v| v.as_str()) else {
        // Surface any error Auth0 returned to make debugging easier.
        let auth0_error = json
            .get("error")
            .and_then(|v| v.as_str())
            .unwrap_or("(none)");
        let auth0_desc = json
            .get("error_description")
            .and_then(|v| v.as_str())
            .unwrap_or("(none)");
        return HttpResponse::InternalServerError().json(serde_json::json!({
            "error": "No id_token in response",
            "auth0_error": auth0_error,
            "auth0_error_description": auth0_desc,
        }));
    };

    // Validate the id_token using the JwksManager. The authorization_endpoint and
    // token_endpoint were discovered and cached once at startup, but the signing
    // keys themselves are looked up dynamically here: if the `kid` isn't found in
    // the cached JWKS (e.g. the IdP rotated its signing keys since startup), force
    // a refresh and retry once before failing. `JwksManager::refresh()` is
    // internally throttled (60s) so this is safe even under repeated invalid-kid
    // probing. Mirrors the retry pattern used by the Auth Verifier middleware
    // (`auth_verifier/token.rs`).
    let header = match decode_header(id_token_str) {
        Ok(h) => h,
        Err(e) => {
            return HttpResponse::Unauthorized().json(
                serde_json::json!({ "error": format!("Failed to decode token header: {e}") }),
            );
        }
    };

    // RFC 7515 §4.1.11: `jsonwebtoken` ignores `crit`, so enforce it here.
    if let Err(e) =
        JwtTokenHeaders::from_token(id_token_str).and_then(|h| h.reject_unsupported_extensions())
    {
        return HttpResponse::Unauthorized().json(serde_json::json!({ "error": e.to_string() }));
    }

    let Some(kid) = header.kid else {
        return HttpResponse::Unauthorized()
            .json(serde_json::json!({ "error": "No kid in id_token" }));
    };

    let jwk = match discovered.jwks_manager.find(&kid) {
        Ok(Some(k)) => Some(k),
        Ok(None) => {
            // Key unknown: the IdP may have rotated its signing keys since startup.
            // Force a refresh (throttled to 60s) and retry once.
            if let Err(e) = discovered.jwks_manager.refresh().await {
                return HttpResponse::InternalServerError()
                    .json(serde_json::json!({ "error": format!("JWKS refresh failed: {e}") }));
            }
            match discovered.jwks_manager.find(&kid) {
                Ok(k) => k,
                Err(e) => {
                    return HttpResponse::InternalServerError()
                        .json(serde_json::json!({ "error": format!("JWKS lookup failed: {e}") }));
                }
            }
        }
        Err(e) => {
            return HttpResponse::InternalServerError()
                .json(serde_json::json!({ "error": format!("JWKS lookup failed: {e}") }));
        }
    };
    let Some(jwk) = jwk else {
        return HttpResponse::Unauthorized()
            .json(serde_json::json!({ "error": "Key not found in JWKS" }));
    };

    let decoding_key = match DecodingKey::from_jwk(&jwk) {
        Ok(key) => key,
        Err(e) => {
            let msg = format!("Failed to build decoding key: {e}");
            return HttpResponse::Unauthorized().json(serde_json::json!({ "error": msg }));
        }
    };

    let mut validation = Validation::new(header.alg);
    validation.algorithms = vec![header.alg];
    validation.set_audience(&[&client_id]);
    configure_oidc_token_validation(&mut validation, &issuer);

    let claims = match decode::<Value>(id_token_str, &decoding_key, &validation) {
        Ok(v) => v.claims,
        Err(e) => {
            return HttpResponse::Unauthorized()
                .json(serde_json::json!({ "error": format!("Token validation failed: {e}") }));
        }
    };

    // Validate nonce to prevent authorization code injection.
    let nonce_claim = claims.get("nonce").and_then(|v| v.as_str());
    if nonce_claim != Some(stored_nonce.as_str()) {
        return HttpResponse::BadRequest().json(serde_json::json!({ "error": "Nonce mismatch" }));
    }

    // Extract the user identity (email claim). The id_token is intentionally not
    // stored in the session — the BFF pattern requires only the user_id to be kept.
    // All subsequent API requests from the UI are authenticated via the session cookie.
    let Some(user_id) = claims
        .get("email")
        .and_then(|v| v.as_str())
        .map(str::to_owned)
    else {
        return HttpResponse::InternalServerError()
            .json(serde_json::json!({ "error": "Missing email claim in id_token" }));
    };
    let Ok(user_id) = UserId::try_new(user_id.as_str()) else {
        return HttpResponse::Unauthorized()
            .json(serde_json::json!({ "error": "Empty email claim in id_token" }));
    };
    if let Err(error) = reject_reserved_service_identity(&user_id) {
        return HttpResponse::Unauthorized()
            .json(serde_json::json!({ "error": format!("Forbidden user identity: {error}") }));
    }

    // A brand-new session: only this login's explicitly trusted claims are carried forward.
    let (roles, domain) = if oidc_runtime.config.trust_authorization_claims {
        oidc_authorization_claims(&claims)
    } else {
        (Vec::new(), None)
    };
    if establish_session(&session, &user_id, &roles, domain.as_deref()).is_err() {
        return HttpResponse::InternalServerError()
            .json(serde_json::json!({ "error": "Failed to store user_id in session" }));
    }

    HttpResponse::Found()
        .append_header(("Location", "/ui/locate"))
        .finish()
}

/// Request body for `POST /ui/login_as`.
#[derive(Debug, Deserialize)]
pub(crate) struct AuthVerifierLoginRequest {
    username: String,
    password: String,
    #[serde(default)]
    totp_code: Option<String>,
    /// Realm to authenticate against. Required when multiple realms are configured;
    /// when omitted the first configured realm is used.
    #[serde(default)]
    realm: Option<String>,
}

/// Request body for `POST /ui/login_svid`.
#[derive(Debug, Deserialize)]
pub(crate) struct JwtSvidLoginRequest {
    jwt_svid: String,
}

/// Mirrors the Auth Verifier server's `AuthenticationResult` shape
/// (see `authentication/client/src/models/login.rs`). Duplicated here — rather than
/// depending on the `authentication` crate — the same way `ckms login cosmian`
/// (`kms/crate/clients/client/src/http_client/login.rs`) already does.
#[derive(Debug, Deserialize)]
struct AuthVerifierAuthenticationResult {
    next_step: AuthVerifierAuthenticationNextStep,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
enum AuthVerifierAuthenticationNextStep {
    Authenticated,
    TotpRequired,
    ChangePassword,
}

/// Response body for `POST /ui/login_as`. Mirrors the AS's `next_step` values so the
/// frontend can reuse the same state machine as `ckms login cosmian`'s TOTP handling.
#[derive(Debug, Serialize)]
struct AuthVerifierLoginResponse {
    next_step: &'static str,
}

/// BFF proxy login for the Auth Verifier server ("AS" / "SA").
///
/// The browser posts `{ username, password, totp_code? }`; this handler replays the
/// login as HTTP Basic auth against `{auth_verifier_url}/login?realm={realm}` —
/// mirroring `auth_verifier_login()` in `kms/crate/clients/client/src/http_client/login.rs` —
/// then validates the JWT the AS returns via `Set-Cookie: _ea_=<jwt>` using the same
/// JWKS-backed trust logic as the bearer-token `AuthVerifier` middleware
/// (`verify_auth_verifier_jwt`). The resulting `sub` (username), `roles`, and `domain`
/// are stored in the server-side session so subsequent browser requests carry the full
/// OPA context via `SessionAuth`; the JWT itself never reaches the browser.
#[post("/login_as")]
pub(crate) async fn login_as(
    session: Session,
    body: web::Json<AuthVerifierLoginRequest>,
    auth_verifier_runtime: web::Data<AuthVerifierRuntimeConfig>,
) -> HttpResponse {
    let config = &auth_verifier_runtime.config;
    if !config.ui_login_enabled() {
        return HttpResponse::InternalServerError().json(
            serde_json::json!({ "error": "The Auth Verifier server is not configured for the Web UI" }),
        );
    }
    let Some(auth_verifier) = &auth_verifier_runtime.auth_verifier else {
        return HttpResponse::InternalServerError().json(
            serde_json::json!({ "error": "The Auth Verifier server validator is not available" }),
        );
    };
    // Guaranteed non-empty by `ui_login_enabled()`.
    let Some(server_url) = config.auth_verifier_url.as_deref() else {
        return HttpResponse::InternalServerError().json(
            serde_json::json!({ "error": "The Auth Verifier server is not configured for the Web UI" }),
        );
    };

    // Resolve the realm: use the one from the request body (if provided and allowed),
    // otherwise fall back to the first configured realm.
    let configured_realms = config.realms();
    let realm = match body.realm.as_deref() {
        Some(r) if configured_realms.contains(&r.to_owned()) => r,
        Some(r) => {
            return HttpResponse::BadRequest().json(
                serde_json::json!({ "error": format!("Realm '{r}' is not configured on this server") }),
            );
        }
        None => match config.primary_realm() {
            Some(r) => r,
            None => {
                return HttpResponse::InternalServerError()
                    .json(serde_json::json!({ "error": "No realm configured for the Web UI" }));
            }
        },
    };

    let Ok(mut url) = Url::parse(server_url.trim_end_matches('/')) else {
        return HttpResponse::InternalServerError()
            .json(serde_json::json!({ "error": "Invalid Auth Verifier server URL" }));
    };
    {
        let Ok(mut segments) = url.path_segments_mut() else {
            return HttpResponse::InternalServerError().json(
                serde_json::json!({ "error": "Invalid Auth Verifier server URL: cannot be a base" }),
            );
        };
        segments.push("login");
    }
    url.query_pairs_mut().append_pair("realm", realm);

    let client = match Client::builder()
        .danger_accept_invalid_certs(config.auth_verifier_accept_invalid_certs)
        .build()
    {
        Ok(c) => c,
        Err(e) => {
            return HttpResponse::InternalServerError()
                .json(serde_json::json!({ "error": format!("Failed to build HTTP client: {e}") }));
        }
    };

    let request_body = body.totp_code.as_deref().map_or_else(
        || "{}".to_owned(),
        |code| serde_json::json!({ "totp_code": code }).to_string(),
    );

    let response = match client
        .post(url)
        .basic_auth(&body.username, Some(&body.password))
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(request_body)
        .send()
        .await
    {
        Ok(r) => r,
        Err(e) => {
            return HttpResponse::BadGateway().json(
                serde_json::json!({ "error": format!("Failed to reach the Auth Verifier server: {e}") }),
            );
        }
    };

    if !response.status().is_success() {
        let status = response.status();
        return HttpResponse::Unauthorized().json(
            serde_json::json!({ "error": format!("Auth Verifier server rejected the login ({status})") }),
        );
    }

    // Extract the session JWT from Set-Cookie before consuming the body.
    let session_token = response
        .headers()
        .get_all(reqwest::header::SET_COOKIE)
        .iter()
        .find_map(|value| {
            let raw = value.to_str().ok()?;
            let (name, cookie_value) = raw.split(';').next()?.split_once('=')?;
            (name.trim() == AUTH_VERIFIER_SESSION_COOKIE).then(|| cookie_value.trim().to_owned())
        });

    let body_bytes = match response.bytes().await {
        Ok(b) => b,
        Err(e) => {
            return HttpResponse::InternalServerError().json(
                serde_json::json!({ "error": format!("Failed to read login response: {e}") }),
            );
        }
    };
    let result: AuthVerifierAuthenticationResult = match serde_json::from_slice(&body_bytes) {
        Ok(r) => r,
        Err(e) => {
            return HttpResponse::InternalServerError().json(
                serde_json::json!({ "error": format!("Failed to parse login response: {e}") }),
            );
        }
    };

    match result.next_step {
        AuthVerifierAuthenticationNextStep::TotpRequired => HttpResponse::Ok().json(AuthVerifierLoginResponse {
            next_step: "TotpRequired",
        }),
        AuthVerifierAuthenticationNextStep::ChangePassword => HttpResponse::Forbidden().json(
            serde_json::json!({ "error": "Your password has expired. Please change it via the Auth Verifier server before logging in." }),
        ),
        AuthVerifierAuthenticationNextStep::Authenticated => {
            let Some(token) = session_token else {
                return HttpResponse::InternalServerError().json(
                    serde_json::json!({ "error": format!("Auth Verifier server did not set the `{AUTH_VERIFIER_SESSION_COOKIE}` session cookie") }),
                );
            };

            let claims =
                match crate::middlewares::verify_auth_verifier_jwt(&auth_verifier.jwks, &token)
                    .await
                {
                    Ok(c) => c,
                    Err(e) => {
                        return HttpResponse::Unauthorized().json(
                            serde_json::json!({ "error": format!("Failed to validate the Auth Verifier server token: {e}") }),
                        );
                    }
                };
            if let Err(e) = auth_verifier.ensure_live_session(&token).await {
                return HttpResponse::Unauthorized().json(
                    serde_json::json!({ "error": format!("Failed to validate the Auth Verifier session: {e}") }),
                );
            }

            let Ok(user_id) = UserId::try_new(claims.sub.as_str()) else {
                return HttpResponse::Unauthorized().json(
                    serde_json::json!({ "error": "Empty subject claim in Auth Verifier token" }),
                );
            };
            if let Err(error) = reject_reserved_service_identity(&user_id) {
                return HttpResponse::Unauthorized().json(
                    serde_json::json!({ "error": format!("Forbidden user identity: {error}") }),
                );
            }

            // Store username, roles, and domain in the server-side session so that
            // subsequent browser requests (via SessionAuth) carry the full OPA context.
            if establish_session(&session, &user_id, &claims.roles, claims.domain.as_deref())
                .is_err()
            {
                return HttpResponse::InternalServerError()
                    .json(serde_json::json!({ "error": "Failed to store session data" }));
            }

            HttpResponse::Ok().json(AuthVerifierLoginResponse {
                next_step: "Authenticated",
            })
        }
    }
}

/// SPIFFE JWT-SVID session login, meant for a gateway / BFF in front of the Web UI.
///
/// The caller posts `{ "jwt_svid": "<token>" }` with a JWT-SVID minted by SPIRE (Workload
/// API or `spire-server jwt mint`). The token is validated against the SPIFFE-enabled JWT
/// issuers configured via `--jwt-auth-provider` + `--jwt-svid-auth` — the same
/// configuration used for bearer-token API/KMIP authentication — and its `sub` MUST be a
/// `spiffe://` ID (a token that only carries an `email` claim is rejected). On success the
/// `sub` claim (`spiffe://<trust-domain>/<path>`) becomes the session's `user_id`, exactly
/// like the OIDC `callback` and Auth Verifier `login_as` flows above.
#[post("/login_svid")]
pub(crate) async fn login_svid(
    session: Session,
    body: web::Json<JwtSvidLoginRequest>,
    jwt_configurations: web::Data<Arc<Vec<JwtConfig>>>,
) -> HttpResponse {
    if !jwt_configurations.iter().any(|c| c.accept_spiffe_subject) {
        return HttpResponse::InternalServerError().json(
            serde_json::json!({ "error": "SPIFFE JWT-SVID login is not enabled on this server" }),
        );
    }

    let authenticated = match validate_jwt_svid(&jwt_configurations, body.jwt_svid.trim()).await {
        Ok(user) => user,
        Err(e) => {
            return HttpResponse::Unauthorized()
                .json(serde_json::json!({ "error": format!("{e}") }));
        }
    };

    // Fresh session ID and state: a session ID planted before authentication (session
    // fixation) never becomes an authenticated session, and the `roles`/`domain` of an earlier
    // login are not inherited. The SVID's own `roles`/`domain` claims are kept in the session
    // so that `SessionAuth` rebuilds the same OPA context as bearer-token authentication.
    if establish_session(
        &session,
        &authenticated.username,
        &authenticated.roles,
        authenticated.domain.as_deref(),
    )
    .is_err()
    {
        return HttpResponse::InternalServerError()
            .json(serde_json::json!({ "error": "Failed to store session data" }));
    }

    HttpResponse::Ok().json(serde_json::json!({ "next_step": "Authenticated" }))
}

#[get("/whoami")]
pub(crate) async fn whoami(
    req: HttpRequest,
    session: Session,
    auth_verifier_runtime: web::Data<AuthVerifierRuntimeConfig>,
) -> HttpResponse {
    // Same precedence as the API middlewares: the Auth Verifier cookie wins over the KMS session.
    if let Some(user_id) = auth_verifier_session_user(&req, &auth_verifier_runtime).await {
        return HttpResponse::Ok().json(serde_json::json!({ "user_id": user_id }));
    }
    match session.get::<String>("user_id") {
        Ok(Some(user_id)) => HttpResponse::Ok().json(serde_json::json!({ "user_id": user_id })),
        Ok(None) => {
            HttpResponse::Unauthorized().json(serde_json::json!({ "error": "No active session" }))
        }
        Err(_) => HttpResponse::InternalServerError()
            .json(serde_json::json!({ "error": "Failed to read session" })),
    }
}

/// The user of a valid Auth Verifier SAML session cookie, when SAML sign-on is enabled.
async fn auth_verifier_session_user(
    req: &HttpRequest,
    auth_verifier_runtime: &AuthVerifierRuntimeConfig,
) -> Option<UserId> {
    let realm = auth_verifier_runtime.config.saml_session_realm()?;
    let auth_verifier = auth_verifier_runtime.auth_verifier.as_ref()?;
    let cookie = req.cookie(AUTH_VERIFIER_SESSION_COOKIE)?;
    authenticate_auth_verifier_session_cookie(auth_verifier, cookie.value(), realm)
        .await
        .inspect_err(|e| debug!("Auth Verifier session cookie rejected: {e}"))
        .ok()
        .map(|user| user.username)
}

/// Start SAML single sign-on through the Auth Verifier server.
///
/// Redirects the browser to the Auth Verifier SAML login of the configured realm, which
/// must be reverse-proxied on the KMS public origin so that the `_ea_` session cookie it
/// sets is sent back to the KMS. After sign-in the browser returns to the Web UI.
#[get("/login_saml")]
pub(crate) async fn login_saml(
    session: Session,
    auth_verifier_runtime: web::Data<AuthVerifierRuntimeConfig>,
    kms_url: web::Data<String>,
) -> HttpResponse {
    let Some(realm) = auth_verifier_runtime.config.saml_session_realm() else {
        return HttpResponse::InternalServerError().json(
            serde_json::json!({ "error": "SAML single sign-on is not configured on this server" }),
        );
    };
    match saml_login_url(kms_url.as_str(), realm) {
        Ok(url) => {
            // Drop any previous KMS session so it cannot outlive the SAML identity switch.
            session.purge();
            HttpResponse::Found()
                .insert_header((header::LOCATION, url.as_str()))
                .insert_header((header::CACHE_CONTROL, "no-store"))
                .finish()
        }
        Err(e) => HttpResponse::InternalServerError().json(serde_json::json!({ "error": e })),
    }
}

/// `{origin}/saml/{realm}/login?return_to={kms_public_url}/ui/locate`.
///
/// The Auth Verifier binds its SAML login cookie to the `/saml/` path, so the SAML
/// routes live at the root of the KMS origin even when `kms_public_url` has a path.
fn saml_login_url(kms_public_url: &str, realm: &str) -> Result<Url, String> {
    let return_to = format!("{}/ui/locate", kms_public_url.trim_end_matches('/'));
    let mut url = Url::parse(kms_public_url).map_err(|e| format!("Invalid KMS public URL: {e}"))?;
    url.set_query(None);
    url.set_fragment(None);
    url.path_segments_mut()
        .map_err(|()| "Invalid KMS public URL: cannot be a base".to_owned())?
        .clear()
        .extend(["saml", realm, "login"]);
    url.query_pairs_mut().append_pair("return_to", &return_to);
    Ok(url)
}

#[get("/logout")]
pub(crate) async fn logout(
    req: HttpRequest,
    session: Session,
    oidc_runtime: web::Data<OidcRuntimeConfig>,
    auth_verifier_runtime: web::Data<AuthVerifierRuntimeConfig>,
    kms_url: web::Data<String>,
) -> HttpResponse {
    session.purge();

    let mut response = HttpResponse::Found();
    if end_auth_verifier_session(&req, &auth_verifier_runtime).await {
        response.cookie(expired_auth_verifier_session_cookie());
    }

    // When no OIDC logout URL is configured (e.g. the session was established via the
    // Auth Verifier server, or OIDC simply isn't set up), there is no external
    // IdP session to terminate: just drop the local session (done above) and send the
    // browser back to the login page.
    let Some(url) = &oidc_runtime.config.logout_url else {
        return response.append_header(("Location", "/ui/login")).finish();
    };
    let mut logout_url = match Url::parse(url) {
        Ok(parsed_url) => parsed_url,
        Err(e) => {
            return HttpResponse::InternalServerError().body(format!("Invalid logout URL: {e}"));
        }
    };

    let client_id = match &oidc_runtime.config.client_id {
        Some(id) => id.clone(),
        None => return HttpResponse::InternalServerError().body("Client ID is missing"),
    };
    let redirect_url = format!("{}/ui/login", kms_url.as_str());

    logout_url
        .query_pairs_mut()
        .append_pair("client_id", &client_id)
        .append_pair("returnTo", &redirect_url);

    response
        .append_header(("Location", logout_url.to_string()))
        .finish()
}

/// Revoke the browser's Auth Verifier SAML session, if any, on the Auth Verifier.
///
/// Returns `true` when the browser holds a valid session of the SAML realm, so the caller
/// expires the `_ea_` cookie. Any other cookie (garbage, another realm of the same Auth
/// Verifier) is neither forwarded to the Auth Verifier nor expired. Revocation is best
/// effort: logout still succeeds locally if the Auth Verifier cannot be reached.
async fn end_auth_verifier_session(
    req: &HttpRequest,
    auth_verifier_runtime: &AuthVerifierRuntimeConfig,
) -> bool {
    let Some(server_url) = auth_verifier_runtime.config.auth_verifier_url.as_deref() else {
        return false;
    };
    if auth_verifier_session_user(req, auth_verifier_runtime)
        .await
        .is_none()
    {
        return false;
    }
    let Some(cookie) = req.cookie(AUTH_VERIFIER_SESSION_COOKIE) else {
        return false;
    };
    if let Err(e) = revoke_auth_verifier_session(
        server_url,
        auth_verifier_runtime
            .config
            .auth_verifier_accept_invalid_certs,
        cookie.value(),
    )
    .await
    {
        warn!("Logout: failed to revoke the Auth Verifier session: {e}");
    }
    // The session is gone (or the Auth Verifier unreachable): stop trusting it at once here.
    if let Some(auth_verifier) = &auth_verifier_runtime.auth_verifier {
        auth_verifier.forget_session(cookie.value());
    }
    true
}

/// `DELETE {auth_verifier_url}/sessions`, authenticated by the session cookie itself.
/// The Auth Verifier identifies a session by the SHA-256 of its cookie value.
async fn revoke_auth_verifier_session(
    server_url: &str,
    accept_invalid_certs: bool,
    token: &str,
) -> Result<(), String> {
    let mut url = Url::parse(server_url.trim_end_matches('/'))
        .map_err(|e| format!("invalid Auth Verifier server URL: {e}"))?;
    url.path_segments_mut()
        .map_err(|()| "invalid Auth Verifier server URL: cannot be a base".to_owned())?
        .push("sessions");
    let session_id = hex::encode(openssl::sha::sha256(token.as_bytes()));

    let response = Client::builder()
        .danger_accept_invalid_certs(accept_invalid_certs)
        .timeout(Duration::from_secs(10))
        .build()
        .map_err(|e| format!("failed to build HTTP client: {e}"))?
        .delete(url)
        .header(
            reqwest::header::COOKIE,
            format!("{AUTH_VERIFIER_SESSION_COOKIE}={token}"),
        )
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(serde_json::json!({ "session_ids": [session_id] }).to_string())
        .send()
        .await
        .map_err(|e| format!("request failed: {e}"))?;
    if !response.status().is_success() {
        return Err(format!("Auth Verifier answered {}", response.status()));
    }
    Ok(())
}

/// Removal cookie for the Auth Verifier session; must match the name and path it was set with.
fn expired_auth_verifier_session_cookie() -> Cookie<'static> {
    let mut cookie = Cookie::build(AUTH_VERIFIER_SESSION_COOKIE, "")
        .path("/")
        .secure(true)
        .http_only(true)
        .same_site(SameSite::Strict)
        .finish();
    cookie.make_removal();
    cookie
}

#[get("/auth_method")]
pub(crate) async fn get_auth_method(
    auth_methods: web::Data<Vec<String>>,
    auth_verifier_runtime: web::Data<AuthVerifierRuntimeConfig>,
) -> HttpResponse {
    let methods = auth_methods.get_ref();
    // The singular `auth_method` is kept for backward compatibility: it is the
    // highest-priority configured method (`auth_methods[0]`), or `"None"` when no
    // method is configured. New clients read the ordered `auth_methods` array to
    // render the multi-method login page (primary + secondary actions).
    let primary = methods
        .first()
        .cloned()
        .unwrap_or_else(|| "None".to_owned());

    // When multiple realms are configured the UI shows a realm selector before
    // the username/password form. Always include the list so the UI can avoid a
    // second round-trip.
    let realms: &[String] = auth_verifier_runtime.config.realms();

    HttpResponse::Ok().json(serde_json::json!({
        "auth_method": primary,
        "auth_methods": methods,
        "auth_verifier_realms": realms,
    }))
}

// Function to register all auth routes
pub fn configure_auth_routes(cfg: &mut web::ServiceConfig) {
    cfg.service(login)
        .service(callback)
        .service(login_as)
        .service(login_saml)
        .service(login_svid)
        .service(whoami)
        .service(logout)
        .service(get_auth_method);
}

#[cfg(test)]
mod tests {
    use actix_session::Session;
    use actix_web::{
        App, FromRequest,
        cookie::Cookie,
        http::{StatusCode, header},
        test, web,
    };

    use super::{establish_session, get_auth_method, login_saml, logout, saml_login_url, whoami};
    use crate::{
        config::{AuthVerifierConfig, AuthVerifierRuntimeConfig, OidcConfig, OidcRuntimeConfig},
        middlewares::{
            AUTH_VERIFIER_SESSION_COOKIE, UserId,
            auth_verifier_test_helpers::{auth_verifier_token, live_auth_verifier},
        },
    };

    fn no_auth_verifier() -> web::Data<AuthVerifierRuntimeConfig> {
        web::Data::new(AuthVerifierRuntimeConfig::default())
    }

    const KMS_URL: &str = "https://kms.example.com";

    /// A second login on the same cookie must not inherit the `roles` / `domain` of the first:
    /// they feed the OPA input, so a stale `CryptoOfficer` role or domain would hand the new
    /// identity someone else's authorizations.
    #[actix_web::test]
    async fn establish_session_drops_the_roles_and_domain_of_a_previous_login() {
        let req = test::TestRequest::default().to_http_request();
        let session = Session::extract(&req).await.expect("session extractor");

        establish_session(
            &session,
            &UserId::from("officer@acme.com"),
            &["CryptoOfficer".to_owned()],
            Some("acme.com"),
        )
        .expect("first login");
        assert_eq!(
            session.get::<Vec<String>>("roles").expect("roles"),
            Some(vec!["CryptoOfficer".to_owned()])
        );
        assert_eq!(
            session.get::<String>("domain").expect("domain").as_deref(),
            Some("acme.com")
        );

        establish_session(&session, &UserId::from("bob@other.org"), &[], None)
            .expect("second login");
        assert_eq!(
            session
                .get::<String>("user_id")
                .expect("user_id")
                .as_deref(),
            Some("bob@other.org")
        );
        assert_eq!(
            session.get::<Vec<String>>("roles").expect("roles"),
            Some(Vec::new()),
            "roles of the previous login must not survive"
        );
        assert_eq!(
            session.get::<String>("domain").expect("domain"),
            None,
            "domain of the previous login must not survive"
        );
        assert_eq!(
            session.status(),
            actix_session::SessionStatus::Renewed,
            "the session key must be renewed on login"
        );
    }

    // Test setup must fail loudly if the ephemeral loopback listener cannot be created.
    async fn saml_runtime(saml_realm: Option<&str>) -> AuthVerifierRuntimeConfig {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind an unused local port");
        let port = listener.local_addr().expect("local address").port();
        drop(listener);
        AuthVerifierRuntimeConfig {
            config: AuthVerifierConfig {
                // Unroutable: logout revocation must stay best effort.
                auth_verifier_url: Some(format!("http://127.0.0.1:{port}")),
                auth_verifier_saml_realm: saml_realm.map(str::to_owned),
                ..AuthVerifierConfig::default()
            },
            auth_verifier: Some(live_auth_verifier().await),
        }
    }

    #[actix_web::test]
    async fn saml_login_url_targets_origin_root_and_returns_to_ui() {
        assert_eq!(
            saml_login_url("https://kms.example.com/kms/", "my realm/x").map(String::from),
            Ok("https://kms.example.com/saml/my%20realm%2Fx/login?return_to=https%3A%2F%2Fkms.example.com%2Fkms%2Fui%2Flocate".to_owned())
        );
    }

    #[actix_web::test]
    async fn login_saml_redirects_to_auth_verifier_saml_login() {
        let app = test::init_service(
            App::new()
                .app_data(web::Data::new(saml_runtime(Some("kms-saml")).await))
                .app_data(web::Data::new(KMS_URL.to_owned()))
                .service(login_saml),
        )
        .await;
        let resp = test::call_service(
            &app,
            test::TestRequest::get().uri("/login_saml").to_request(),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::FOUND);
        assert_eq!(
            resp.headers()
                .get(header::LOCATION)
                .and_then(|v| v.to_str().ok()),
            Some(
                "https://kms.example.com/saml/kms-saml/login?return_to=https%3A%2F%2Fkms.example.com%2Fui%2Flocate"
            )
        );
    }

    #[actix_web::test]
    async fn login_saml_fails_when_not_configured() {
        let app = test::init_service(
            App::new()
                .app_data(web::Data::new(saml_runtime(None).await))
                .app_data(web::Data::new(KMS_URL.to_owned()))
                .service(login_saml),
        )
        .await;
        let resp = test::call_service(
            &app,
            test::TestRequest::get().uri("/login_saml").to_request(),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
    }

    async fn whoami_status(
        saml_realm: Option<&str>,
        token: &str,
    ) -> (StatusCode, serde_json::Value) {
        let app = test::init_service(
            App::new()
                .app_data(web::Data::new(saml_runtime(saml_realm).await))
                .service(whoami),
        )
        .await;
        let req = test::TestRequest::get()
            .uri("/whoami")
            .cookie(Cookie::new(AUTH_VERIFIER_SESSION_COOKIE, token.to_owned()))
            .to_request();
        let resp = test::call_service(&app, req).await;
        let status = resp.status();
        (status, test::read_body_json(resp).await)
    }

    #[actix_web::test]
    async fn whoami_resolves_user_from_auth_verifier_session_cookie() {
        let token = auth_verifier_token("alice@example.com", Some("kms-saml"));
        let (status, body) = whoami_status(Some("kms-saml"), &token).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            body.get("user_id").and_then(|v| v.as_str()),
            Some("alice@example.com")
        );
    }

    #[actix_web::test]
    async fn whoami_rejects_cookie_of_another_realm_or_when_saml_disabled() {
        let other_realm = auth_verifier_token("alice@example.com", Some("other-app"));
        assert_eq!(
            whoami_status(Some("kms-saml"), &other_realm).await.0,
            StatusCode::UNAUTHORIZED
        );
        let token = auth_verifier_token("alice@example.com", Some("kms-saml"));
        assert_eq!(
            whoami_status(None, &token).await.0,
            StatusCode::UNAUTHORIZED
        );
    }

    /// The `_ea_` removal cookie set by `GET /logout` for a request carrying `token`, if any.
    async fn logout_removal_cookie(
        token: String,
    ) -> Option<(
        String,
        Option<String>,
        Option<actix_web::cookie::time::Duration>,
    )> {
        let app = test::init_service(
            App::new()
                .app_data(web::Data::new(saml_runtime(Some("kms-saml")).await))
                .app_data(web::Data::new(OidcRuntimeConfig {
                    config: OidcConfig::default(),
                    discovered: None,
                }))
                .app_data(web::Data::new(KMS_URL.to_owned()))
                .service(logout),
        )
        .await;
        let req = test::TestRequest::get()
            .uri("/logout")
            .cookie(Cookie::new(AUTH_VERIFIER_SESSION_COOKIE, token))
            .to_request();
        let resp = test::call_service(&app, req).await;
        assert_eq!(resp.status(), StatusCode::FOUND);
        resp.response()
            .cookies()
            .find(|c| c.name() == AUTH_VERIFIER_SESSION_COOKIE)
            .map(|c| {
                (
                    c.value().to_owned(),
                    c.path().map(str::to_owned),
                    c.max_age(),
                )
            })
    }

    #[actix_web::test]
    async fn logout_expires_auth_verifier_session_cookie() {
        let token = auth_verifier_token("alice@example.com", Some("kms-saml"));
        assert_eq!(
            logout_removal_cookie(token).await,
            Some((
                String::new(),
                Some("/".to_owned()),
                Some(actix_web::cookie::time::Duration::ZERO)
            )),
            "logout must expire the Auth Verifier session cookie"
        );
    }

    /// Logout must neither call the Auth Verifier nor expire cookies it cannot attribute to
    /// a valid session of the SAML realm (other realm, or garbage).
    #[actix_web::test]
    async fn logout_ignores_cookie_that_is_not_a_valid_saml_realm_session() {
        let other_realm = auth_verifier_token("alice@example.com", Some("other-app"));
        assert_eq!(logout_removal_cookie(other_realm).await, None);
        assert_eq!(logout_removal_cookie("not-a-jwt".to_owned()).await, None);
    }

    #[actix_web::test]
    async fn test_auth_method_returns_cosmian_when_configured() {
        let auth_methods: Vec<String> = vec!["AUTH_VERIFIER".to_owned()];
        let app = test::init_service(
            App::new()
                .app_data(web::Data::new(auth_methods))
                .app_data(no_auth_verifier())
                .service(get_auth_method),
        )
        .await;

        let req = test::TestRequest::get().uri("/auth_method").to_request();
        let resp = test::call_service(&app, req).await;
        assert!(resp.status().is_success());

        let body: serde_json::Value = test::read_body_json(resp).await;
        assert_eq!(
            body.get("auth_method").and_then(|v| v.as_str()),
            Some("AUTH_VERIFIER")
        );
        assert_eq!(
            body.get("auth_methods")
                .and_then(|v| v.as_array())
                .map(|a| a.iter().filter_map(|v| v.as_str()).collect::<Vec<_>>()),
            Some(vec!["AUTH_VERIFIER"])
        );
        // No realms when auth_verifier not fully configured.
        assert_eq!(
            body.get("auth_verifier_realms").and_then(|v| v.as_array()),
            Some(&vec![])
        );
    }

    #[actix_web::test]
    async fn test_auth_method_returns_none_when_not_configured() {
        let auth_methods: Vec<String> = Vec::new();
        let app = test::init_service(
            App::new()
                .app_data(web::Data::new(auth_methods))
                .app_data(no_auth_verifier())
                .service(get_auth_method),
        )
        .await;

        let req = test::TestRequest::get().uri("/auth_method").to_request();
        let resp = test::call_service(&app, req).await;
        assert!(resp.status().is_success());

        let body: serde_json::Value = test::read_body_json(resp).await;
        assert_eq!(
            body.get("auth_method").and_then(|v| v.as_str()),
            Some("None")
        );
        assert_eq!(
            body.get("auth_methods").and_then(|v| v.as_array()),
            Some(&vec![])
        );
    }

    #[actix_web::test]
    async fn test_auth_method_returns_ordered_list_when_multiple_configured() {
        // Priority order is JWT > AUTH_VERIFIER > CERT. The singular `auth_method`
        // must equal the first (primary) entry.
        let auth_methods: Vec<String> = vec![
            "JWT".to_owned(),
            "AUTH_VERIFIER".to_owned(),
            "CERT".to_owned(),
        ];
        let app = test::init_service(
            App::new()
                .app_data(web::Data::new(auth_methods))
                .app_data(no_auth_verifier())
                .service(get_auth_method),
        )
        .await;

        let req = test::TestRequest::get().uri("/auth_method").to_request();
        let resp = test::call_service(&app, req).await;
        assert!(resp.status().is_success());

        let body: serde_json::Value = test::read_body_json(resp).await;
        assert_eq!(
            body.get("auth_method").and_then(|v| v.as_str()),
            Some("JWT")
        );
        assert_eq!(
            body.get("auth_methods")
                .and_then(|v| v.as_array())
                .map(|a| a.iter().filter_map(|v| v.as_str()).collect::<Vec<_>>()),
            Some(vec!["JWT", "AUTH_VERIFIER", "CERT"])
        );
    }

    #[actix_web::test]
    async fn test_auth_method_returns_realms_for_multi_realm_config() {
        use crate::config::AuthVerifierConfig;

        let auth_methods: Vec<String> = vec!["AUTH_VERIFIER".to_owned()];
        let av_config = AuthVerifierRuntimeConfig {
            config: AuthVerifierConfig {
                auth_verifier_url: Some("https://auth.example.com".to_owned()),
                auth_verifier_realm: Some(vec!["acme.com".to_owned(), "partner.com".to_owned()]),
                ..Default::default()
            },
            ..Default::default()
        };
        let app = test::init_service(
            App::new()
                .app_data(web::Data::new(auth_methods))
                .app_data(web::Data::new(av_config))
                .service(get_auth_method),
        )
        .await;

        let req = test::TestRequest::get().uri("/auth_method").to_request();
        let resp = test::call_service(&app, req).await;
        assert!(resp.status().is_success());

        let body: serde_json::Value = test::read_body_json(resp).await;
        let realms: Vec<&str> = body
            .get("auth_verifier_realms")
            .and_then(|v| v.as_array())
            .map(|a| a.iter().filter_map(|v| v.as_str()).collect())
            .unwrap_or_default();
        assert_eq!(realms, vec!["acme.com", "partner.com"]);
    }
}
