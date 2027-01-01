//! Auth Verifier Middleware
//!
//! Actix-web transformer + service that wraps the core token validation logic
//! in `token`.  The pattern mirrors `ApiTokenMiddleware`.

use std::{
    pin::Pin,
    rc::Rc,
    sync::Arc,
    task::{Context, Poll},
};

use actix_web::{
    Error, HttpMessage,
    body::{BoxBody, EitherBody},
    dev::{Service, ServiceRequest, ServiceResponse, Transform},
};
use cosmian_logger::debug;
use futures::{
    Future,
    future::{Ready, ok},
};

use super::{AuthVerifierValidator, token::handle_auth_verifier};
use crate::middlewares::AuthenticatedUser;

/// Transformer — registered once during app startup.
#[derive(Clone)]
pub(crate) struct AuthVerifier {
    validator: Option<Arc<AuthVerifierValidator>>,
    session_cookie_realm: Option<Arc<str>>,
    expected_realms: Arc<[String]>,
}

impl AuthVerifier {
    /// Create a new `AuthVerifier` transformer.
    /// When `auth_verifier` is `None`, the middleware is a no-op (used with `Condition::new(false, …)`).
    /// When `session_cookie_realm` is set, requests without a bearer token may authenticate
    /// with an Auth Verifier `_ea_` session cookie issued for that realm.
    /// When `expected_realms` is not empty, bearer tokens must be issued for one of those realms.
    #[must_use]
    pub(crate) const fn new(
        auth_verifier: Option<Arc<AuthVerifierValidator>>,
        session_cookie_realm: Option<Arc<str>>,
        expected_realms: Arc<[String]>,
    ) -> Self {
        Self {
            validator: auth_verifier,
            session_cookie_realm,
            expected_realms,
        }
    }
}

impl<S, B> Transform<S, ServiceRequest> for AuthVerifier
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = Error> + 'static,
    S::Future: 'static,
{
    type Error = Error;
    type Future = Ready<Result<Self::Transform, Self::InitError>>;
    type InitError = ();
    type Response = ServiceResponse<EitherBody<B, BoxBody>>;
    type Transform = AuthVerifierMiddleware<S>;

    fn new_transform(&self, service: S) -> Self::Future {
        ok(AuthVerifierMiddleware {
            service: Rc::new(service),
            auth_verifier: self.validator.clone(),
            session_cookie_realm: self.session_cookie_realm.clone(),
            expected_realms: self.expected_realms.clone(),
        })
    }
}

/// Middleware service — processes each request.
pub(crate) struct AuthVerifierMiddleware<S> {
    service: Rc<S>,
    auth_verifier: Option<Arc<AuthVerifierValidator>>,
    session_cookie_realm: Option<Arc<str>>,
    expected_realms: Arc<[String]>,
}

impl<S, B> Service<ServiceRequest> for AuthVerifierMiddleware<S>
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = Error> + 'static,
    S::Future: 'static,
{
    type Error = Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>>>>;
    type Response = ServiceResponse<EitherBody<B, BoxBody>>;

    fn poll_ready(&self, ctx: &mut Context) -> Poll<Result<(), Self::Error>> {
        self.service.poll_ready(ctx)
    }

    fn call(&self, req: ServiceRequest) -> Self::Future {
        let service = self.service.clone();
        let auth_verifier = self.auth_verifier.clone();
        let session_cookie_realm = self.session_cookie_realm.clone();
        let expected_realms = self.expected_realms.clone();

        Box::pin(async move {
            // Skip if a previous middleware already authenticated this request.
            if req.extensions().contains::<AuthenticatedUser>() {
                debug!(
                    "AuthVerifier Middleware: an authenticated user was already found; skipping."
                );
            } else if let Some(auth_verifier) = &auth_verifier {
                match handle_auth_verifier(
                    auth_verifier,
                    &req,
                    session_cookie_realm.as_deref(),
                    &expected_realms,
                )
                .await
                {
                    Ok(user) => {
                        debug!(
                            "AuthVerifier Middleware: authenticated user `{}`",
                            user.username
                        );
                        req.extensions_mut().insert(user);
                    }
                    Err(e) => {
                        debug!("AuthVerifier Middleware: authentication failed: {e:?}");
                    }
                }
            }
            let res = service.call(req).await?;
            Ok(res.map_into_left_body())
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };

    use actix_web::{
        App, HttpMessage, HttpRequest, HttpResponse,
        http::{StatusCode, header},
        test, web,
    };

    use super::{AuthVerifier, AuthVerifierValidator};
    use crate::middlewares::{
        AUTH_VERIFIER_SESSION_COOKIE, AuthMethod, AuthenticatedUser,
        auth_verifier_test_helpers::{auth_verifier_token, live_auth_verifier, mock_auth_verifier},
    };

    /// Echoes `<auth method>:<username>`, or 401 when no middleware authenticated the request.
    async fn identity(req: HttpRequest) -> HttpResponse {
        req.extensions().get::<AuthenticatedUser>().map_or_else(
            || HttpResponse::Unauthorized().finish(),
            |user| HttpResponse::Ok().body(format!("{:?}:{}", user.auth_method, user.username)),
        )
    }

    async fn call(realm: Option<&str>, request: test::TestRequest) -> (StatusCode, String) {
        call_with(live_auth_verifier().await, realm, request).await
    }

    async fn call_with(
        auth_verifier: Arc<AuthVerifierValidator>,
        realm: Option<&str>,
        request: test::TestRequest,
    ) -> (StatusCode, String) {
        let app = test::init_service(
            App::new()
                .wrap(AuthVerifier::new(
                    Some(auth_verifier),
                    realm.map(Arc::from),
                    Arc::from([]),
                ))
                .route("/", web::route().to(identity)),
        )
        .await;
        let response = test::call_service(&app, request.to_request()).await;
        let status = response.status();
        let body = test::read_body(response).await;
        (status, String::from_utf8_lossy(&body).into_owned())
    }

    fn with_cookie(token: &str) -> test::TestRequest {
        test::TestRequest::get().insert_header((
            header::COOKIE,
            format!("{AUTH_VERIFIER_SESSION_COOKIE}={token}"),
        ))
    }

    #[actix_web::test]
    async fn session_cookie_authenticates_when_saml_realm_configured() {
        let token = auth_verifier_token("alice@example.com", Some("kms-saml"));
        let (status, body) = call(Some("kms-saml"), with_cookie(&token)).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            body,
            format!("{:?}:alice@example.com", AuthMethod::AuthVerifierSession)
        );
    }

    /// Regression (logout replay): once the Auth Verifier session is ended (logout, admin
    /// revocation, idle timeout), a captured `_ea_` value no longer authenticates, neither
    /// as the cookie nor replayed as a bearer token.
    #[actix_web::test]
    async fn token_of_ended_session_does_not_authenticate() {
        let live = Arc::new(AtomicBool::new(true));
        let auth_verifier = mock_auth_verifier(live.clone()).await;
        let token = auth_verifier_token("alice@example.com", Some("kms-saml"));
        let bearer = || {
            test::TestRequest::get()
                .insert_header((header::AUTHORIZATION, format!("Bearer {token}")))
        };
        let (status, _) = call_with(auth_verifier.clone(), Some("kms-saml"), bearer()).await;
        assert_eq!(status, StatusCode::OK, "live session");

        live.store(false, Ordering::SeqCst);
        // Logout on this KMS drops the cached session; revocations elsewhere expire with it.
        auth_verifier.forget_session(&token);
        let (status, _) =
            call_with(auth_verifier.clone(), Some("kms-saml"), with_cookie(&token)).await;
        assert_eq!(
            status,
            StatusCode::UNAUTHORIZED,
            "cookie of an ended session"
        );
        let (status, _) = call_with(auth_verifier, Some("kms-saml"), bearer()).await;
        assert_eq!(
            status,
            StatusCode::UNAUTHORIZED,
            "bearer of an ended session"
        );
    }

    /// CSRF: a state-changing request must carry a Content-Type that forces a CORS preflight.
    #[actix_web::test]
    async fn session_cookie_post_requires_non_safelisted_content_type() {
        let token = auth_verifier_token("alice@example.com", Some("kms-saml"));
        let post = |content_type: Option<&str>| {
            let request = test::TestRequest::post().insert_header((
                header::COOKIE,
                format!("{AUTH_VERIFIER_SESSION_COOKIE}={token}"),
            ));
            match content_type {
                Some(value) => request.insert_header((header::CONTENT_TYPE, value)),
                None => request,
            }
        };
        for forgeable in [
            None,
            Some("text/plain"),
            Some("text/plain;charset=UTF-8"),
            Some("application/x-www-form-urlencoded"),
            Some("multipart/form-data; boundary=x"),
        ] {
            let (status, _) = call(Some("kms-saml"), post(forgeable)).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{forgeable:?}");
        }
        for accepted in [
            "application/json",
            "Application/JSON; charset=utf-8",
            "application/octet-stream",
        ] {
            let (status, _) = call(Some("kms-saml"), post(Some(accepted))).await;
            assert_eq!(status, StatusCode::OK, "{accepted}");
        }
    }

    /// Non-regression: without an `auth_verifier_saml_realm`, the `_ea_` cookie is ignored.
    #[actix_web::test]
    async fn session_cookie_ignored_when_saml_realm_not_configured() {
        let token = auth_verifier_token("alice@example.com", Some("kms-saml"));
        let (status, _) = call(None, with_cookie(&token)).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    #[actix_web::test]
    async fn session_cookie_of_another_realm_does_not_authenticate() {
        let token = auth_verifier_token("alice@example.com", Some("other-app"));
        let (status, _) = call(Some("kms-saml"), with_cookie(&token)).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    /// Security (SEC-S2-01): with several `auth_verifier_realm` entries, the same `sub` in
    /// two realms is two KMS users. Users of the second and later realms are `sub#<realm>`,
    /// whether they authenticate with a bearer token or the SAML session cookie; a `sub`
    /// containing `#` is refused since it could spell such a name.
    #[actix_web::test]
    async fn users_of_secondary_realms_are_namespaced() {
        let app = test::init_service(
            App::new()
                .wrap(AuthVerifier::new(
                    Some(live_auth_verifier().await),
                    Some(Arc::from("partner")),
                    Arc::from(["kms".to_owned(), "partner".to_owned()]),
                ))
                .route("/", web::route().to(identity)),
        )
        .await;
        let bearer = |sub: &str, realm: &str| {
            test::TestRequest::get().insert_header((
                header::AUTHORIZATION,
                format!("Bearer {}", auth_verifier_token(sub, Some(realm))),
            ))
        };
        for (request, expected) in [
            (
                bearer("alice", "kms"),
                format!("{:?}:alice", AuthMethod::AuthVerifierJwt),
            ),
            (
                bearer("alice", "partner"),
                format!("{:?}:alice#partner", AuthMethod::AuthVerifierJwt),
            ),
            (
                with_cookie(&auth_verifier_token("alice", Some("partner"))),
                format!("{:?}:alice#partner", AuthMethod::AuthVerifierSession),
            ),
        ] {
            let response = test::call_service(&app, request.to_request()).await;
            assert_eq!(response.status(), StatusCode::OK, "{expected}");
            let body = test::read_body(response).await;
            assert_eq!(String::from_utf8_lossy(&body), expected);
        }
        for request in [
            bearer("alice#partner", "kms"),
            with_cookie(&auth_verifier_token("bob#kms", Some("partner"))),
        ] {
            let response = test::call_service(&app, request.to_request()).await;
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        }
    }

    /// An explicit bearer token takes precedence over an ambient session cookie.
    #[actix_web::test]
    async fn bearer_token_takes_precedence_over_session_cookie() {
        let cookie_token = auth_verifier_token("alice@example.com", Some("kms-saml"));
        let bearer_token = auth_verifier_token("bob@example.com", Some("cli-realm"));
        let request = with_cookie(&cookie_token)
            .insert_header((header::AUTHORIZATION, format!("Bearer {bearer_token}")));
        let (status, body) = call(Some("kms-saml"), request).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            body,
            format!("{:?}:bob@example.com", AuthMethod::AuthVerifierJwt)
        );
    }
}
