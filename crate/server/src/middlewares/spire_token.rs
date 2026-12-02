//! SPIRE app-token validation middleware for the KMS SPIRE-compatible API.
//!
//! Reads `X-Vault-Token` from the request header (wire protocol header used by
//! the SPIRE vault plugin), computes `SHA-256(token)`, and checks a 30-second
//! in-memory cache.  On a cache miss, calls
//! `GET /v1/auth/token/lookup-self` on the auth-verifier instance and
//! caches the result.  Injects both [`SpireAuthenticatedUser`] and
//! [`AuthenticatedUser`] into request extensions so that the KMS permission
//! system correctly attributes requests to the caller instead of falling back
//! to `default_username`.

use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use actix_web::{
    Error, HttpMessage,
    body::{BoxBody, MessageBody},
    dev::{Service, ServiceRequest, ServiceResponse, Transform},
    middleware::{Next, from_fn},
};
use cosmian_logger::{debug, trace, warn};
use dashmap::DashMap;
use serde::Deserialize;
use url::Url;

use super::{AuthMethod, AuthenticatedUser, UserId, reject_reserved_service_identity};

/// The `X-Vault-Token` header name (wire protocol used by the SPIRE vault plugin).
pub(crate) const VAULT_TOKEN_HEADER: &str = "X-Vault-Token";

/// Authenticated user info extracted from a SPIRE app token.
#[derive(Debug, Clone)]
pub(crate) struct SpireAuthenticatedUser {
    pub(crate) entity: String,
    /// Policies attached to the token by the auth-verifier (`lookup-self`).
    /// Logged on every successful authentication for auditability; access control
    /// is enforced by the KMS permission system, not by these policies.
    pub(crate) policies: Vec<String>,
}

/// Single entry in the token validation cache.
#[derive(Clone)]
struct CacheEntry {
    user: SpireAuthenticatedUser,
    expires_at: Instant,
}

/// Shared cache of validated SPIRE app tokens.
///
/// Key: SHA-256 of the raw token bytes (32 bytes → stored as `[u8; 32]`).
/// Value: cached lookup result + expiry time.
pub(crate) struct SpireTokenCache {
    inner: DashMap<[u8; 32], CacheEntry>,
    ttl: Duration,
    max_entries: usize,
}

/// Number of cached entries that triggers an opportunistic sweep of expired
/// entries on `insert`. This bounds resident memory to roughly the number of
/// *unexpired* tokens rather than every token ever validated, without needing a
/// background sweeper task.
const DEFAULT_MAX_ENTRIES: usize = 100_000;

impl SpireTokenCache {
    pub(crate) fn new(ttl_secs: u64) -> Arc<Self> {
        Self::with_max_entries(ttl_secs, DEFAULT_MAX_ENTRIES)
    }

    fn with_max_entries(ttl_secs: u64, max_entries: usize) -> Arc<Self> {
        Arc::new(Self {
            inner: DashMap::new(),
            ttl: Duration::from_secs(ttl_secs),
            max_entries,
        })
    }

    /// Remove every expired entry from the cache.
    ///
    /// Called opportunistically from `insert` once the cache grows past
    /// `max_entries`, so a token that validates once and is never presented
    /// again (client crash, superseded login, revoked token) cannot linger past
    /// its TTL. Failed validations are never cached, so only genuine expiries
    /// are swept here.
    fn evict_expired(&self) {
        let now = Instant::now();
        self.inner.retain(|_, entry| entry.expires_at > now);
    }

    pub(super) fn lookup(&self, hash: &[u8; 32]) -> Option<SpireAuthenticatedUser> {
        if let Some(entry) = self.inner.get(hash)
            && entry.expires_at > Instant::now()
        {
            return Some(entry.user.clone());
        }
        // Expired — remove
        self.inner.remove(hash);
        None
    }

    pub(super) fn insert(&self, hash: [u8; 32], user: SpireAuthenticatedUser) {
        // Opportunistically bound memory: purge accumulated expired entries
        // before the map can grow without limit.
        if self.inner.len() >= self.max_entries {
            self.evict_expired();
        }
        self.inner.insert(
            hash,
            CacheEntry {
                user,
                expires_at: Instant::now() + self.ttl,
            },
        );
    }
}

/// Minimal response shape from `GET /v1/auth/token/lookup-self`.
#[derive(Deserialize)]
struct LookupSelfResponse {
    data: LookupSelfData,
}

#[derive(Deserialize)]
struct LookupSelfData {
    entity_id: String,
    #[serde(default)]
    policies: Vec<String>,
}

/// Validate a raw token against the auth-verifier and return the entity info.
async fn validate_against_auth_verifier(
    token: &str,
    auth_verifier_url: &Url,
    client: &reqwest::Client,
    default_username: &str,
) -> Result<SpireAuthenticatedUser, String> {
    // Plain concatenation (not `Url::join`) keeps any base path, e.g. `https://host/vault`.
    let url = format!(
        "{}/v1/auth/token/lookup-self",
        auth_verifier_url.as_str().trim_end_matches('/')
    );

    let resp = client
        .get(url)
        .header(VAULT_TOKEN_HEADER, token)
        .send()
        .await
        .map_err(|e| format!("auth-verifier lookup-self HTTP error: {e}"))?;

    if !resp.status().is_success() {
        return Err(format!(
            "auth-verifier lookup-self returned HTTP {}",
            resp.status()
        ));
    }

    let body: LookupSelfResponse = resp
        .json()
        .await
        .map_err(|e| format!("auth-verifier lookup-self parse error: {e}"))?;

    Ok(SpireAuthenticatedUser {
        entity: validated_entity(&body.data.entity_id, default_username)?,
        policies: body.data.policies,
    })
}

/// Prefix applied to every SPIRE entity ID to namespace-separate it from native
/// KMS usernames.
///
/// Without this prefix, a SPIRE `entity_id` (e.g. `"alice"`) would collide with
/// a natively-authenticated KMS user of the same name, inheriting all of that
/// user's permissions via the KMS access-control system. The prefix ensures
/// SPIRE identities live in a disjoint namespace (`spire:alice` ≠ `alice`).
pub(crate) const SPIRE_ENTITY_PREFIX: &str = "spire:";

/// Reject an empty/blank `entity_id`, or one colliding with the KMS `default_username`.
///
/// The `entity_id` becomes the KMS owner identity for every transit/PKI object
/// created or accessed through a SPIRE token (via `get_user`). An empty owner
/// string would collapse *all* SPIRE clients onto a single shared owner,
/// defeating per-tenant isolation: any token could then read, sign with, or
/// delete another tenant's transit keys. We therefore fail closed rather than
/// map a token to an ambiguous, shared identity.
///
/// `entity_id` is an operator-chosen AppRole/role name on the auth-verifier
/// side, not a generated identifier — an `AppRole` named after the KMS
/// `default_username` (e.g. `"admin"`) would otherwise inherit that shared
/// identity's ownership of every object it created outside SPIRE.
///
/// On success the entity ID is prefixed with [`SPIRE_ENTITY_PREFIX`] to
/// namespace-separate SPIRE identities from native KMS usernames.
fn validated_entity(entity_id: &str, default_username: &str) -> Result<String, String> {
    if entity_id.trim().is_empty() {
        return Err(
            "auth-verifier lookup-self returned an empty entity_id; refusing to map the token \
             to a shared owner identity"
                .to_owned(),
        );
    }
    if entity_id == default_username {
        return Err(format!(
            "auth-verifier lookup-self returned entity_id '{entity_id}' which collides with the \
             KMS default_username; refusing to map the token to a shared owner identity"
        ));
    }
    Ok(format!("{SPIRE_ENTITY_PREFIX}{entity_id}"))
}

/// Outcome of reading and validating the `X-Vault-Token` header.
enum VaultTokenResult {
    /// Header was present and the token validated successfully.
    Valid(SpireAuthenticatedUser),
    /// Header was absent.
    Absent,
    /// Header was present but non-ASCII — reject immediately.
    InvalidEncoding,
    /// Header was present but the auth-verifier rejected the token.
    Invalid(String),
}

/// Extract and validate the `X-Vault-Token` header from an incoming request.
///
/// Returns:
/// - [`VaultTokenResult::Valid`] — header present, token accepted by auth-verifier
/// - [`VaultTokenResult::Absent`] — header not present
/// - [`VaultTokenResult::InvalidEncoding`] — header present but non-ASCII
/// - [`VaultTokenResult::Invalid`] — header present but rejected by auth-verifier
async fn check_vault_token(
    req: &ServiceRequest,
    cache: &SpireTokenCache,
    auth_verifier_url: &Url,
    client: &reqwest::Client,
    default_username: &str,
) -> VaultTokenResult {
    let raw_token = match req.headers().get(VAULT_TOKEN_HEADER) {
        None => return VaultTokenResult::Absent,
        Some(v) => match v.to_str() {
            Ok(s) => s.to_owned(),
            Err(_) => return VaultTokenResult::InvalidEncoding,
        },
    };

    let hash_bytes: [u8; 32] = openssl::sha::sha256(raw_token.as_bytes());

    if let Some(user) = cache.lookup(&hash_bytes) {
        return VaultTokenResult::Valid(user);
    }

    match validate_against_auth_verifier(&raw_token, auth_verifier_url, client, default_username)
        .await
    {
        Ok(user) => {
            cache.insert(hash_bytes, user.clone());
            VaultTokenResult::Valid(user)
        }
        Err(e) => VaultTokenResult::Invalid(e),
    }
}

/// Build a `403 Forbidden` JSON response with a single-element error array.
fn forbidden_json(msg: &str) -> actix_web::HttpResponse {
    actix_web::HttpResponse::Forbidden().json(serde_json::json!({"errors": [msg]}))
}

/// Whether an absent `X-Vault-Token` header should reject the request or pass through.
enum AbsentMode {
    /// Return `403 Forbidden` — used by strict middleware on SPIRE-only scopes.
    Reject,
    /// Pass through to the next middleware — used by optional middleware on native-auth scopes.
    PassThrough,
}

/// Arguments of [`process_vault_token`] other than the request and the next service.
struct VaultTokenParams<'a> {
    cache: &'a SpireTokenCache,
    auth_verifier_url: &'a Url,
    client: &'a reqwest::Client,
    default_username: &'a str,
    absent_mode: AbsentMode,
    log_prefix: &'a str,
}

/// Shared vault-token processing extracted from [`spire_token_middleware`] and
/// [`vault_token_optional_middleware`].  The two wrappers differ only in how they
/// handle the *absent* header case; `Valid`, `InvalidEncoding`, and `Invalid` are
/// identical.
async fn process_vault_token<B>(
    req: ServiceRequest,
    next: Next<B>,
    params: &VaultTokenParams<'_>,
) -> Result<ServiceResponse<BoxBody>, Error>
where
    B: MessageBody + 'static,
{
    let VaultTokenParams {
        cache,
        auth_verifier_url,
        client,
        default_username,
        absent_mode,
        log_prefix,
    } = params;
    match check_vault_token(&req, cache, auth_verifier_url, client, default_username).await {
        VaultTokenResult::Valid(user) => {
            debug!(
                "{log_prefix}: validated entity={} policies={:?}",
                user.entity, user.policies
            );
            let username: UserId = user.entity.as_str().into();
            if let Err(error) = reject_reserved_service_identity(&username) {
                warn!(
                    "{log_prefix}: rejecting reserved service identity in SPIRE auth: \
                     {error}"
                );
                return Ok(req
                    .into_response(forbidden_json("permission denied"))
                    .map_into_boxed_body());
            }
            req.extensions_mut().insert(AuthenticatedUser {
                username,
                auth_method: AuthMethod::SpireToken,
            });
            req.extensions_mut().insert(user);
            next.call(req)
                .await
                .map(ServiceResponse::map_into_boxed_body)
        }
        VaultTokenResult::Absent => match absent_mode {
            AbsentMode::Reject => {
                trace!("{log_prefix}: missing X-Vault-Token header");
                Ok(req
                    .into_response(forbidden_json("missing X-Vault-Token"))
                    .map_into_boxed_body())
            }
            AbsentMode::PassThrough => {
                trace!("{log_prefix}: no X-Vault-Token; deferring to native auth");
                next.call(req)
                    .await
                    .map(ServiceResponse::map_into_boxed_body)
            }
        },
        VaultTokenResult::InvalidEncoding => {
            debug!("{log_prefix}: non-ASCII X-Vault-Token header; rejecting");
            Ok(req
                .into_response(forbidden_json("invalid token"))
                .map_into_boxed_body())
        }
        VaultTokenResult::Invalid(e) => {
            warn!("{log_prefix}: validation failed: {e}; rejecting request");
            Ok(req
                .into_response(forbidden_json("permission denied"))
                .map_into_boxed_body())
        }
    }
}

/// Creates the SPIRE app-token authentication middleware for KMS SPIRE-compatible scopes.
///
/// Middleware order (last `.wrap()` runs first):
/// - Reads `X-Vault-Token` (wire protocol header used by the SPIRE vault plugin)
/// - Checks/updates the 30-second in-memory cache
/// - On miss: calls auth-verifier `GET /v1/auth/token/lookup-self`
/// - Injects both [`SpireAuthenticatedUser`] and [`AuthenticatedUser`] into extensions
///
/// Returns `403 Forbidden` when the header is absent or the token is invalid.
/// Use [`vault_token_optional_middleware`] when the header is optional (e.g. for scopes
/// that also accept native KMS auth).
pub(crate) fn spire_token_middleware<S, B>(
    cache: Arc<SpireTokenCache>,
    auth_verifier_url: Url,
    client: Arc<reqwest::Client>,
    default_username: Arc<str>,
) -> impl Transform<S, ServiceRequest, Response = ServiceResponse<BoxBody>, Error = Error, InitError = ()>
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = Error> + 'static,
    B: MessageBody + 'static,
{
    from_fn(move |req: ServiceRequest, next: Next<B>| {
        let cache = cache.clone();
        let auth_verifier_url = auth_verifier_url.clone();
        let client = client.clone();
        let default_username = default_username.clone();

        async move {
            process_vault_token(
                req,
                next,
                &VaultTokenParams {
                    cache: &cache,
                    auth_verifier_url: &auth_verifier_url,
                    client: &client,
                    default_username: &default_username,
                    absent_mode: AbsentMode::Reject,
                    log_prefix: "spire_token_middleware",
                },
            )
            .await
        }
    })
}

/// Optional vault-token middleware for scopes that also accept native KMS authentication.
///
/// This middleware allows AppRole/SPIRE clients that hold a valid `X-Vault-Token` to access
/// **any** KMS endpoint without also needing native KMS credentials (TLS client cert, JWT,
/// or API token). It is intended to be added to the KMIP default scope, `/v1/crypto`, MS-DKE,
/// and tokenize scopes when `vault_api_enabled = true`, so that `AppRole` clients authenticate
/// exactly once rather than twice.
///
/// Behaviour:
/// - **Header absent** → pass through to the next middleware (native auth takes over). When
///   no other method authenticates the request, the scope's `ensure_auth` answers `401`.
/// - **Header present, token valid** → inject [`AuthenticatedUser`]; subsequent native-auth
///   middlewares detect the already-present extension and skip their own checks.
/// - **Header present, token invalid** → `403 Forbidden` (fail closed — do not fall through
///   to native auth with a tampered/expired token).
/// - **Header present, non-ASCII value** → `403 Forbidden`.
///
/// Apply as the **outermost** `.wrap()` on each scope so it runs before native-auth
/// middlewares (actix-web evaluates `.wrap()` calls in LIFO order).
pub(crate) fn vault_token_optional_middleware<S, B>(
    cache: Arc<SpireTokenCache>,
    auth_verifier_url: Url,
    client: Arc<reqwest::Client>,
    default_username: Arc<str>,
) -> impl Transform<S, ServiceRequest, Response = ServiceResponse<BoxBody>, Error = Error, InitError = ()>
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = Error> + 'static,
    B: MessageBody + 'static,
{
    from_fn(move |req: ServiceRequest, next: Next<B>| {
        let cache = cache.clone();
        let auth_verifier_url = auth_verifier_url.clone();
        let client = client.clone();
        let default_username = default_username.clone();

        async move {
            process_vault_token(
                req,
                next,
                &VaultTokenParams {
                    cache: &cache,
                    auth_verifier_url: &auth_verifier_url,
                    client: &client,
                    default_username: &default_username,
                    absent_mode: AbsentMode::PassThrough,
                    log_prefix: "vault_token_optional_middleware",
                },
            )
            .await
        }
    })
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use actix_web::{App, HttpMessage, HttpResponse, web};

    use super::*;

    // ── helpers ──────────────────────────────────────────────────────────

    fn compute_hash(token: &str) -> [u8; 32] {
        openssl::sha::sha256(token.as_bytes())
    }

    fn make_cache_with_user(entity: &str) -> (Arc<SpireTokenCache>, [u8; 32], String) {
        let cache = SpireTokenCache::new(30);
        let token = format!("test-token-{entity}");
        let hash = compute_hash(&token);
        cache.insert(
            hash,
            SpireAuthenticatedUser {
                entity: entity.to_owned(),
                policies: vec!["default".into()],
            },
        );
        (cache, hash, token)
    }

    // ── Cache unit tests ─────────────────────────────────────────────────

    /// A non-empty entity id is accepted and returned with the `spire:` prefix.
    #[test]
    fn validated_entity_accepts_non_empty() {
        assert_eq!(
            validated_entity("entity-abc", "admin").unwrap(),
            "spire:entity-abc"
        );
    }

    /// An empty or whitespace-only entity id is rejected (fail closed) so that
    /// SPIRE tokens without a distinct identity cannot collapse onto a shared
    /// KMS owner and cross tenant boundaries.
    #[test]
    fn validated_entity_rejects_empty_or_blank() {
        validated_entity("", "admin").unwrap_err();
        validated_entity("   ", "admin").unwrap_err();
        validated_entity("\t\n", "admin").unwrap_err();
    }

    /// An `entity_id` colliding with the KMS `default_username` is rejected: an
    /// operator-chosen `AppRole` name (e.g. `"admin"`) must not inherit the
    /// default local account's ownership of pre-existing objects.
    #[test]
    fn validated_entity_rejects_default_username_collision() {
        validated_entity("admin", "admin").unwrap_err();
        validated_entity("operator", "operator").unwrap_err();
        // Distinct from default_username: accepted (with spire: prefix).
        assert_eq!(
            validated_entity("spire-role", "admin").unwrap(),
            "spire:spire-role"
        );
    }

    /// Insert → lookup returns the user.
    #[test]
    fn cache_insert_then_lookup() {
        let (cache, hash, _token) = make_cache_with_user("entity-001");
        let found = cache.lookup(&hash).expect("should find inserted user");
        assert_eq!(found.entity, "entity-001");
        assert_eq!(found.policies, vec!["default"]);
    }

    /// Lookup for an unknown hash returns None.
    #[test]
    fn cache_lookup_miss_returns_none() {
        let cache = SpireTokenCache::new(30);
        let unknown_hash = compute_hash("no-such-token");
        assert!(cache.lookup(&unknown_hash).is_none());
    }

    /// A second lookup after the TTL has passed returns None.
    #[test]
    fn cache_entry_expires_after_ttl() {
        let cache = SpireTokenCache::new(1); // 1-second TTL
        let hash = compute_hash("expire-me");
        cache.insert(
            hash,
            SpireAuthenticatedUser {
                entity: "ephemeral".into(),
                policies: vec![],
            },
        );
        assert!(
            cache.lookup(&hash).is_some(),
            "should be found before expiry"
        );
        std::thread::sleep(Duration::from_secs(2));
        assert!(cache.lookup(&hash).is_none(), "should be expired after TTL");
    }

    /// An expired token can be inserted again and is served from the cache with the new value.
    #[test]
    fn cache_entry_can_be_reinserted_after_expiry() {
        let cache = SpireTokenCache::new(1);
        let hash = compute_hash("reinsert-me");
        let user = |policies: Vec<String>| SpireAuthenticatedUser {
            entity: "again".into(),
            policies,
        };
        cache.insert(hash, user(vec![]));
        std::thread::sleep(Duration::from_millis(1500));
        assert!(cache.lookup(&hash).is_none(), "expired after TTL");
        cache.insert(hash, user(vec!["p".into()]));
        let found = cache.lookup(&hash).expect("served after re-insert");
        assert_eq!(found.entity, "again");
        assert_eq!(found.policies, vec!["p"]);
    }

    /// Insert, then lookup with a different hash returns None.
    #[test]
    fn cache_lookup_wrong_hash_returns_none() {
        let (cache, _hash, _token) = make_cache_with_user("alice");
        let wrong_hash = compute_hash("bob-token");
        assert!(cache.lookup(&wrong_hash).is_none());
    }

    /// Once the cache grows past `max_entries`, the next insert sweeps expired
    /// entries so tokens that were never looked up again cannot linger forever.
    #[test]
    fn cache_evicts_expired_entries_when_over_capacity() {
        // ttl = 0 → every inserted entry is immediately expired; cap = 3.
        let cache = SpireTokenCache::with_max_entries(0, 3);
        for i in 0..3 {
            cache.insert(
                compute_hash(&format!("stale-{i}")),
                SpireAuthenticatedUser {
                    entity: format!("e{i}"),
                    policies: vec![],
                },
            );
        }
        assert_eq!(cache.inner.len(), 3, "cap reached with stale entries");

        // The 4th insert trips the sweep, purging the 3 expired entries first.
        cache.insert(
            compute_hash("stale-3"),
            SpireAuthenticatedUser {
                entity: "e3".into(),
                policies: vec![],
            },
        );
        assert_eq!(
            cache.inner.len(),
            1,
            "expired entries swept, only the newest insert remains"
        );
    }

    // ── auth-verifier lookup-self ────────────────────────────────────────

    /// Start a local auth-verifier answering `GET /v1/auth/token/lookup-self` with `body`
    /// for token `good-token` only (HTTP 403 otherwise). Returns its base URL.
    fn spawn_mock_auth_verifier(prefix: &str, body: serde_json::Value) -> Url {
        let route = format!("{prefix}/v1/auth/token/lookup-self");
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = actix_web::HttpServer::new(move || {
            let body = body.clone();
            let route = route.clone();
            App::new().route(
                &route,
                web::get().to(move |req: actix_web::HttpRequest| {
                    let body = body.clone();
                    async move {
                        if req
                            .headers()
                            .get(VAULT_TOKEN_HEADER)
                            .and_then(|v| v.to_str().ok())
                            == Some("good-token")
                        {
                            HttpResponse::Ok().json(body)
                        } else {
                            HttpResponse::Forbidden().finish()
                        }
                    }
                }),
            )
        })
        .listen(listener)
        .unwrap()
        .run();
        actix_web::rt::spawn(server);
        Url::parse(&format!("http://127.0.0.1:{port}")).unwrap()
    }

    /// A base path in `vault_auth_verifier_url` is preserved.
    #[actix_web::test]
    async fn lookup_self_keeps_base_path() {
        let url = spawn_mock_auth_verifier(
            "/prefix",
            serde_json::json!({"data": {"entity_id": "alice"}}),
        );
        let url = Url::parse(&format!("{url}prefix/")).unwrap();
        let user =
            validate_against_auth_verifier("good-token", &url, &reqwest::Client::new(), "admin")
                .await
                .unwrap();
        assert_eq!(user.entity, "spire:alice");
    }

    /// The `policies` returned by `lookup-self` are surfaced on the authenticated user.
    #[actix_web::test]
    async fn lookup_self_surfaces_policies() {
        let url = spawn_mock_auth_verifier(
            "",
            serde_json::json!({
                "data": {"entity_id": "alice", "policies": ["default", "kms-admin"], "ttl": 60}
            }),
        );
        let user =
            validate_against_auth_verifier("good-token", &url, &reqwest::Client::new(), "admin")
                .await
                .unwrap();
        assert_eq!(user.entity, "spire:alice");
        assert_eq!(user.policies, vec!["default", "kms-admin"]);
    }

    /// A `lookup-self` payload without `policies` still authenticates (empty policy list).
    #[actix_web::test]
    async fn lookup_self_without_policies_defaults_to_empty() {
        let url = spawn_mock_auth_verifier("", serde_json::json!({"data": {"entity_id": "bob"}}));
        let user =
            validate_against_auth_verifier("good-token", &url, &reqwest::Client::new(), "admin")
                .await
                .unwrap();
        assert_eq!(user.entity, "spire:bob");
        assert_eq!(user.policies.len(), 0);
    }

    /// An auth-verifier rejection is an error, never an empty-policy user.
    #[actix_web::test]
    async fn lookup_self_rejected_token_is_an_error() {
        let url = spawn_mock_auth_verifier(
            "",
            serde_json::json!({
                "data": {"entity_id": "alice", "policies": ["default"]}
            }),
        );
        let err =
            validate_against_auth_verifier("bad-token", &url, &reqwest::Client::new(), "admin")
                .await
                .unwrap_err();
        assert!(err.contains("403"), "unexpected error: {err}");
    }

    /// End to end: on a cache miss the middleware validates against the auth-verifier,
    /// injects the `SpireAuthenticatedUser` with its policies, and caches it.
    #[actix_web::test]
    async fn middleware_cache_miss_injects_policies_and_caches() {
        let url = spawn_mock_auth_verifier(
            "",
            serde_json::json!({
                "data": {"entity_id": "carol", "policies": ["p1", "p2"]}
            }),
        );
        let cache = SpireTokenCache::new(30);
        let app = actix_web::test::init_service(
            App::new()
                .wrap(spire_token_middleware(
                    cache.clone(),
                    url,
                    Arc::new(reqwest::Client::new()),
                    Arc::from("admin"),
                ))
                .route(
                    "/policies",
                    web::get().to(|req: actix_web::HttpRequest| async move {
                        let extensions = req.extensions();
                        let spire = extensions.get::<SpireAuthenticatedUser>().unwrap();
                        HttpResponse::Ok().body(spire.policies.join(","))
                    }),
                ),
        )
        .await;

        let req = actix_web::test::TestRequest::get()
            .uri("/policies")
            .insert_header((VAULT_TOKEN_HEADER, "good-token"))
            .to_request();
        let body = actix_web::test::call_and_read_body(&app, req).await;
        assert_eq!(body, &b"p1,p2"[..]);

        let cached = cache
            .lookup(&compute_hash("good-token"))
            .expect("validated user must be cached");
        assert_eq!(cached.entity, "spire:carol");
        assert_eq!(cached.policies, vec!["p1", "p2"]);
    }

    // ── Middleware unit tests ────────────────────────────────────────────

    /// Cache-hit path: the middleware injects **both** [`SpireAuthenticatedUser`]
    /// and [`AuthenticatedUser`] into request extensions.
    #[actix_web::test]
    async fn middleware_cache_hit_injects_both_user_types() {
        let (cache, _hash, token) = make_cache_with_user("spire-entity-42");

        // Dummy URL and client — won't be used on cache hit.
        let dummy_url = url::Url::parse("http://127.0.0.1:1").unwrap();
        let client = Arc::new(reqwest::Client::new());

        let app = actix_web::test::init_service(
            App::new()
                .wrap(spire_token_middleware(
                    cache.clone(),
                    dummy_url,
                    client.clone(),
                    Arc::from("admin"),
                ))
                .route(
                    "/test",
                    web::get().to(|req: actix_web::HttpRequest| async move {
                        let extensions = req.extensions();
                        let spire = extensions
                            .get::<SpireAuthenticatedUser>()
                            .expect("SpireAuthenticatedUser missing");
                        let auth = extensions
                            .get::<AuthenticatedUser>()
                            .expect("AuthenticatedUser missing");
                        assert_eq!(spire.entity, "spire-entity-42");
                        assert_eq!(auth.username.as_str(), "spire-entity-42");
                        HttpResponse::Ok().body("ok")
                    }),
                ),
        )
        .await;

        let req = actix_web::test::TestRequest::get()
            .uri("/test")
            .insert_header((VAULT_TOKEN_HEADER, token.as_str()))
            .to_request();
        let resp = actix_web::test::call_service(&app, req).await;
        assert_eq!(resp.status().as_u16(), 200);
    }

    /// Requests without the `X-Vault-Token` header are rejected with 403.
    #[actix_web::test]
    async fn middleware_missing_header_returns_403() {
        let cache = SpireTokenCache::new(30);
        let dummy_url = url::Url::parse("http://127.0.0.1:1").unwrap();
        let client = Arc::new(reqwest::Client::new());

        let app = actix_web::test::init_service(
            App::new()
                .wrap(spire_token_middleware(
                    cache.clone(),
                    dummy_url,
                    client.clone(),
                    Arc::from("admin"),
                ))
                .route("/test", web::get().to(|| async { "should not reach" })),
        )
        .await;

        let req = actix_web::test::TestRequest::get()
            .uri("/test")
            .to_request();
        let resp = actix_web::test::call_service(&app, req).await;
        assert_eq!(resp.status().as_u16(), 403);
    }

    /// Requests with unknown tokens that miss the cache AND the auth-verifier
    /// are rejected with 403 (cache-miss + unreachable auth-verifier).
    #[actix_web::test]
    async fn middleware_cache_miss_unreachable_auth_verifier_returns_403() {
        let cache = SpireTokenCache::new(30);
        // Use a non-routable address so the HTTP call fails fast.
        let bad_url = url::Url::parse("http://127.0.0.1:1").unwrap();
        let client = Arc::new(
            reqwest::Client::builder()
                .timeout(Duration::from_millis(100))
                .build()
                .unwrap(),
        );

        let app = actix_web::test::init_service(
            App::new()
                .wrap(spire_token_middleware(
                    cache.clone(),
                    bad_url,
                    client.clone(),
                    Arc::from("admin"),
                ))
                .route("/test", web::get().to(|| async { "should not reach" })),
        )
        .await;

        let req = actix_web::test::TestRequest::get()
            .uri("/test")
            .insert_header((VAULT_TOKEN_HEADER, "unknown-token-not-in-cache"))
            .to_request();
        let resp = actix_web::test::call_service(&app, req).await;
        assert_eq!(resp.status().as_u16(), 403);
    }

    /// Multiple cache hits with different tokens inject the correct,
    /// per-token entity IDs — verifying no cross-contamination between
    /// cached entries.
    #[actix_web::test]
    async fn middleware_two_different_tokens_get_correct_users() {
        let (cache, _hash1, token1) = make_cache_with_user("alice");
        let token2 = "bob-token".to_owned();
        let hash2 = compute_hash(&token2);
        cache.insert(
            hash2,
            SpireAuthenticatedUser {
                entity: "bob".into(),
                policies: vec!["admin".into()],
            },
        );

        let dummy_url = url::Url::parse("http://127.0.0.1:1").unwrap();
        let client = Arc::new(reqwest::Client::new());

        let app = actix_web::test::init_service(
            App::new()
                .wrap(spire_token_middleware(
                    cache.clone(),
                    dummy_url,
                    client.clone(),
                    Arc::from("admin"),
                ))
                .route(
                    "/whoami",
                    web::get().to(|req: actix_web::HttpRequest| async move {
                        let extensions = req.extensions();
                        let auth = extensions.get::<AuthenticatedUser>().unwrap();
                        HttpResponse::Ok().body(auth.username.to_string())
                    }),
                ),
        )
        .await;

        // Alice
        let req = actix_web::test::TestRequest::get()
            .uri("/whoami")
            .insert_header((VAULT_TOKEN_HEADER, token1.as_str()))
            .to_request();
        let body = actix_web::test::call_and_read_body(&app, req).await;
        assert_eq!(body, &b"alice"[..]);

        // Bob
        let req = actix_web::test::TestRequest::get()
            .uri("/whoami")
            .insert_header((VAULT_TOKEN_HEADER, token2.as_str()))
            .to_request();
        let body = actix_web::test::call_and_read_body(&app, req).await;
        assert_eq!(body, &b"bob"[..]);
    }

    // ── vault_token_optional_middleware tests ────────────────────────────

    /// When `X-Vault-Token` is absent the optional middleware passes through
    /// without injecting `AuthenticatedUser`, allowing a downstream middleware
    /// (or the handler itself) to handle auth.
    #[actix_web::test]
    async fn optional_middleware_absent_header_passes_through() {
        let cache = SpireTokenCache::new(30);
        let dummy_url = url::Url::parse("http://127.0.0.1:1").unwrap();
        let client = Arc::new(reqwest::Client::new());

        let app = actix_web::test::init_service(
            App::new()
                .wrap(vault_token_optional_middleware(
                    cache.clone(),
                    dummy_url,
                    client.clone(),
                    Arc::from("admin"),
                ))
                .route(
                    "/test",
                    web::get().to(|req: actix_web::HttpRequest| async move {
                        // Optional middleware must NOT inject AuthenticatedUser when header is absent.
                        let has_user = req.extensions().get::<AuthenticatedUser>().is_some();
                        if has_user {
                            HttpResponse::InternalServerError().body("unexpected user injection")
                        } else {
                            HttpResponse::Ok().body("no-user")
                        }
                    }),
                ),
        )
        .await;

        let req = actix_web::test::TestRequest::get()
            .uri("/test")
            .to_request();
        let resp = actix_web::test::call_service(&app, req).await;
        // Handler reached (not blocked) and no user was injected.
        assert_eq!(resp.status().as_u16(), 200);
        let body = actix_web::test::read_body(resp).await;
        assert_eq!(body, &b"no-user"[..]);
    }

    /// When `X-Vault-Token` is present and valid (cache hit), the optional
    /// middleware injects `AuthenticatedUser` and passes through to the handler.
    #[actix_web::test]
    async fn optional_middleware_valid_token_injects_user() {
        let (cache, _hash, token) = make_cache_with_user("spire-opt-42");

        let dummy_url = url::Url::parse("http://127.0.0.1:1").unwrap();
        let client = Arc::new(reqwest::Client::new());

        let app = actix_web::test::init_service(
            App::new()
                .wrap(vault_token_optional_middleware(
                    cache.clone(),
                    dummy_url,
                    client.clone(),
                    Arc::from("admin"),
                ))
                .route(
                    "/whoami",
                    web::get().to(|req: actix_web::HttpRequest| async move {
                        let username = req
                            .extensions()
                            .get::<AuthenticatedUser>()
                            .map_or_else(|| "none".to_owned(), |u| u.username.to_string());
                        HttpResponse::Ok().body(username)
                    }),
                ),
        )
        .await;

        let req = actix_web::test::TestRequest::get()
            .uri("/whoami")
            .insert_header((VAULT_TOKEN_HEADER, token.as_str()))
            .to_request();
        let resp = actix_web::test::call_service(&app, req).await;
        assert_eq!(resp.status().as_u16(), 200);
        let body = actix_web::test::read_body(resp).await;
        assert_eq!(body, &b"spire-opt-42"[..]);
    }

    /// When `X-Vault-Token` is present but invalid (cache miss + auth-verifier
    /// unreachable), the optional middleware rejects with 403 rather than falling
    /// through to a downstream auth handler.  This prevents a tampered or expired
    /// token from being "retried" with a different identity.
    #[actix_web::test]
    async fn optional_middleware_invalid_token_returns_403_not_passthrough() {
        let cache = SpireTokenCache::new(30);
        // Non-routable address: the auth-verifier call will fail fast.
        let bad_url = url::Url::parse("http://127.0.0.1:1").unwrap();
        let client = Arc::new(
            reqwest::Client::builder()
                .timeout(Duration::from_millis(100))
                .build()
                .unwrap(),
        );

        let app = actix_web::test::init_service(
            App::new()
                .wrap(vault_token_optional_middleware(
                    cache.clone(),
                    bad_url,
                    client.clone(),
                    Arc::from("admin"),
                ))
                .route(
                    "/secret",
                    web::get().to(|| async { HttpResponse::Ok().body("leaked") }),
                ),
        )
        .await;

        let req = actix_web::test::TestRequest::get()
            .uri("/secret")
            .insert_header((VAULT_TOKEN_HEADER, "bad-or-expired-token"))
            .to_request();
        let resp = actix_web::test::call_service(&app, req).await;
        // Must be forbidden, not 200 — the invalid token must not fall through.
        assert_eq!(resp.status().as_u16(), 403);
    }
}
