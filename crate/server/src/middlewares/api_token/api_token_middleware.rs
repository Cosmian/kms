//! API Token Authentication Middleware
//!
//! This module contains the middleware implementation for API token-based authentication.
//! It provides a separate authentication pipeline that can be used independently of
//! other authentication methods.

use std::sync::Arc;

use actix_web::{
    Error, HttpMessage, HttpResponse,
    body::{EitherBody, MessageBody},
    dev::{Service, ServiceRequest, ServiceResponse, Transform},
    middleware::{Next, from_fn},
};
use cosmian_logger::{debug, error};

use crate::{
    core::KMS,
    error::KmsError,
    middlewares::{
        AuthMethod, AuthenticatedUser, UserId, api_token::api_token_auth::handle_api_token,
    },
};

/// Creates the API token authentication middleware.
///
/// Validates API tokens on each request and injects [`AuthenticatedUser`] into the request
/// extensions on success. Skips authentication if a user was already injected by an earlier
/// middleware in the chain.
///
/// When the API token key cannot be read from the database, answers `503 Service Unavailable`
/// without trying the next authentication method: an outage must not look like bad credentials,
/// so that clients and load balancers fail over. Any other failure falls through.
pub(crate) fn api_token_middleware<S, B>(
    kms_server: Arc<KMS>,
) -> impl Transform<
    S,
    ServiceRequest,
    Response = ServiceResponse<EitherBody<B>>,
    Error = Error,
    InitError = (),
>
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = Error> + 'static,
    B: MessageBody + 'static,
{
    from_fn(move |req: ServiceRequest, next: Next<B>| {
        let kms_server = kms_server.clone();
        async move {
            if req.extensions().contains::<AuthenticatedUser>() {
                debug!(
                    "API Token Middleware: An authenticated user was found; there is no need to \
                     authenticate twice..."
                );
            } else {
                match handle_api_token(&kms_server, &req).await {
                    Ok(()) => {
                        req.extensions_mut().insert(AuthenticatedUser {
                            username: UserId::from(kms_server.params.default_username.as_str()),
                            auth_method: AuthMethod::ApiToken,
                            roles: Vec::new(),
                            domain: None,
                        });
                    }
                    Err(KmsError::Database(e)) => {
                        error!(
                            "API token authentication: the API token key could not be read from \
                             the database: {e}"
                        );
                        return Ok(req
                            .into_response(
                                HttpResponse::ServiceUnavailable().body("Service unavailable"),
                            )
                            .map_into_right_body());
                    }
                    Err(e) => {
                        debug!("API token authentication failed: {e:?}");
                    }
                }
            }
            next.call(req)
                .await
                .map(ServiceResponse::map_into_left_body)
        }
    })
}

#[cfg(test)]
#[expect(
    clippy::panic_in_result_fn,
    reason = "Result-returning tests assert with assert!/assert_eq!"
)]
mod tests {
    use std::{collections::HashSet, sync::Arc};

    use actix_web::{
        App, HttpMessage, HttpResponse,
        body::{BoxBody, MessageBody},
        dev::{ServiceRequest, ServiceResponse},
        http::StatusCode,
        middleware::{Condition, Next, from_fn},
        test::{TestRequest, call_service, init_service, read_body},
        web,
    };
    use async_trait::async_trait;
    use base64::Engine;
    use cosmian_kms_server_database::reexport::{
        cosmian_kmip::{
            kmip_0::kmip_types::State,
            kmip_2_1::{
                extra::tagging::{EMPTY_TAGS, VENDOR_ID_COSMIAN},
                kmip_attributes::Attributes,
                kmip_objects::Object,
                kmip_types::{CryptographicAlgorithm, UniqueIdentifier},
                requests::symmetric_key_create_request,
            },
        },
        cosmian_kms_interfaces::{
            AtomicOperation, InterfaceError, InterfaceResult, ObjectWithMetadata, ObjectsStore,
        },
    };
    use time::OffsetDateTime;
    use uuid::Uuid;

    use super::api_token_middleware;
    use crate::{
        core::{
            KMS,
            operations::disable_key::{KeyDisableRequest, set_keys_disabled},
        },
        error::KmsError,
        middlewares::{AuthMethod, AuthenticatedUser, UserId, ensure_auth_middleware},
        result::KResult,
        tests::test_utils::{https_clap_config, test_kms_with_config},
    };

    /// A store whose backend is down: every call fails like `pg_retry!` does on an outage,
    /// with a transient error (`transient == true`) or a plain database error.
    struct DownStore {
        transient: bool,
    }

    impl DownStore {
        fn fail<T>(&self) -> InterfaceResult<T> {
            let msg = "connection refused".to_owned();
            Err(if self.transient {
                InterfaceError::Transient(msg)
            } else {
                InterfaceError::Db(msg)
            })
        }
    }

    #[async_trait(?Send)]
    impl ObjectsStore for DownStore {
        async fn create(
            &self,
            _: Option<String>,
            _: &UserId,
            _: &Object,
            _: &Attributes,
            _: &HashSet<String>,
            _: &str,
        ) -> InterfaceResult<String> {
            self.fail()
        }

        async fn retrieve(&self, _: &str) -> InterfaceResult<Option<ObjectWithMetadata>> {
            self.fail()
        }

        async fn retrieve_tags(&self, _: &str) -> InterfaceResult<HashSet<String>> {
            self.fail()
        }

        async fn update_object(
            &self,
            _: &str,
            _: &Object,
            _: &Attributes,
            _: Option<&HashSet<String>>,
        ) -> InterfaceResult<()> {
            self.fail()
        }

        async fn update_state(&self, _: &str, _: State) -> InterfaceResult<()> {
            self.fail()
        }

        async fn delete(&self, _: &str) -> InterfaceResult<()> {
            self.fail()
        }

        async fn atomic(&self, _: &UserId, _: &[AtomicOperation]) -> InterfaceResult<Vec<String>> {
            self.fail()
        }

        async fn is_object_owned_by(&self, _: &str, _: &UserId) -> InterfaceResult<bool> {
            self.fail()
        }

        async fn list_uids_for_tags(
            &self,
            _: &HashSet<String>,
        ) -> InterfaceResult<HashSet<String>> {
            self.fail()
        }

        async fn find(
            &self,
            _: Option<&Attributes>,
            _: Option<State>,
            _: &UserId,
            _: bool,
            _: &str,
        ) -> InterfaceResult<Vec<(String, State, Attributes)>> {
            self.fail()
        }

        async fn find_wrapped_by(
            &self,
            _: &str,
            _: &UserId,
        ) -> InterfaceResult<Vec<(String, State, Attributes)>> {
            self.fail()
        }

        async fn find_due_for_rotation(
            &self,
            _: OffsetDateTime,
        ) -> InterfaceResult<Vec<(String, String)>> {
            self.fail()
        }

        async fn find_by_rotate_name(
            &self,
            _: &str,
            _: Option<i32>,
            _: &UserId,
        ) -> InterfaceResult<Vec<(String, Attributes)>> {
            self.fail()
        }

        async fn find_all(
            &self,
            _: Option<&Attributes>,
            _: Option<State>,
            _: &str,
        ) -> InterfaceResult<Vec<(String, State, Attributes)>> {
            self.fail()
        }
    }

    /// A KMS whose API token key lives in a store that is down.
    async fn down_kms(transient: bool) -> KResult<Arc<KMS>> {
        let mut config = https_clap_config();
        config.http.api_token_id = Some("down::api-token".to_owned());
        let kms = test_kms_with_config(config).await?;
        kms.database
            .register_objects_store("down", Arc::new(DownStore { transient }))
            .await;
        Ok(kms)
    }

    /// A KMS with a working database and an AES API token key; returns the matching bearer.
    async fn healthy_kms() -> KResult<(Arc<KMS>, String)> {
        let api_token_id = format!("api-token-{}", Uuid::new_v4());
        let mut config = https_clap_config();
        config.http.api_token_id = Some(api_token_id.clone());
        let kms = test_kms_with_config(config).await?;
        let owner = UserId::from(kms.params.default_username.as_str());
        let request = symmetric_key_create_request(
            VENDOR_ID_COSMIAN,
            Some(UniqueIdentifier::TextString(api_token_id.clone())),
            256,
            CryptographicAlgorithm::AES,
            EMPTY_TAGS,
            false,
            None,
        )?;
        kms.create(request, &owner).await?;
        let owm = kms
            .database
            .retrieve_object_arc(&api_token_id)
            .await?
            .ok_or_else(|| KmsError::Default("API token key not stored".to_owned()))?;
        let bearer = base64::engine::general_purpose::STANDARD
            .encode(owm.object().key_block()?.key_bytes_ref()?);
        Ok((kms, bearer))
    }

    /// Stands in for an earlier authentication middleware (mTLS, JWT…).
    async fn inject_user<B: MessageBody + 'static>(
        req: ServiceRequest,
        next: Next<B>,
    ) -> Result<ServiceResponse<BoxBody>, actix_web::Error> {
        req.extensions_mut().insert(AuthenticatedUser {
            username: UserId::from("alice"),
            roles: Vec::new(),
            domain: None,
            auth_method: AuthMethod::OidcJwt,
        });
        next.call(req)
            .await
            .map(ServiceResponse::map_into_boxed_body)
    }

    /// Status and body of a GET carrying `authorization`, behind the API token and
    /// `ensure_auth` middlewares of `kms`; `pre_authenticated` adds an earlier auth method.
    async fn call(
        kms: &Arc<KMS>,
        authorization: Option<&str>,
        pre_authenticated: bool,
    ) -> (StatusCode, String) {
        let app = init_service(
            App::new()
                // `wrap` order: the last one runs first.
                .wrap(ensure_auth_middleware(kms.clone(), true))
                .wrap(api_token_middleware(kms.clone()))
                .wrap(Condition::new(pre_authenticated, from_fn(inject_user)))
                .route("/", web::get().to(|| async { HttpResponse::Ok().finish() })),
        )
        .await;
        let mut request = TestRequest::get().uri("/");
        if let Some(value) = authorization {
            request = request.insert_header(("Authorization", value));
        }
        let resp = call_service(&app, request.to_request()).await;
        let status = resp.status();
        let body = String::from_utf8_lossy(&read_body(resp).await).into_owned();
        (status, body)
    }

    /// #1759: an unreachable token store is an outage, not bad credentials: 503 with a
    /// generic body, for both error shapes `pg_retry!` returns.
    #[actix_web::test]
    async fn database_error_answers_503() -> KResult<()> {
        for transient in [true, false] {
            let kms = down_kms(transient).await?;
            let (status, body) = call(&kms, Some("Bearer abc"), false).await;
            assert_eq!(
                status,
                StatusCode::SERVICE_UNAVAILABLE,
                "{transient}: {body}"
            );
            assert_eq!(body, "Service unavailable");
        }
        Ok(())
    }

    /// Without a bearer token the key is never read, so a database outage still gives 401.
    #[actix_web::test]
    async fn missing_token_answers_401_even_when_database_is_down() -> KResult<()> {
        let kms = down_kms(true).await?;
        for authorization in [None, Some("Basic eA==")] {
            let (status, body) = call(&kms, authorization, false).await;
            assert_eq!(
                status,
                StatusCode::UNAUTHORIZED,
                "{authorization:?}: {body}"
            );
        }
        Ok(())
    }

    /// A request authenticated by an earlier method skips the token lookup.
    #[actix_web::test]
    async fn authenticated_request_skips_lookup_when_database_is_down() -> KResult<()> {
        let kms = down_kms(true).await?;
        let (status, body) = call(&kms, Some("Bearer abc"), true).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        Ok(())
    }

    /// With a working database: the right token passes, a wrong one gets 401.
    #[actix_web::test]
    async fn healthy_database_checks_the_token() -> KResult<()> {
        let (kms, bearer) = healthy_kms().await?;
        let (status, body) = call(&kms, Some(&format!("Bearer {bearer}")), false).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let (status, body) = call(&kms, Some("Bearer wrong"), false).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
        Ok(())
    }

    /// Kill-switch: a disabled API token key stops authenticating (401); re-enabling restores it.
    #[actix_web::test]
    async fn disabled_token_key_answers_401() -> KResult<()> {
        let (kms, bearer) = healthy_kms().await?;
        let owner = UserId::from(kms.params.default_username.as_str());
        let Some(api_token_id) = kms.params.api_token_id.clone() else {
            return Err(KmsError::Default("API token id not configured".to_owned()));
        };
        let request = || KeyDisableRequest {
            unique_identifier: Some(api_token_id.clone()),
            tags: None,
        };
        let authorization = format!("Bearer {bearer}");

        set_keys_disabled(&kms, request(), true, &owner).await?;
        let (status, body) = call(&kms, Some(&authorization), false).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");

        set_keys_disabled(&kms, request(), false, &owner).await?;
        let (status, body) = call(&kms, Some(&authorization), false).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        Ok(())
    }

    /// A configured token id with no stored key is a misconfiguration, not an outage: 401.
    #[actix_web::test]
    async fn unknown_token_id_answers_401() -> KResult<()> {
        let mut config = https_clap_config();
        config.http.api_token_id = Some("no-such-api-token-key".to_owned());
        let kms = test_kms_with_config(config).await?;
        let (status, body) = call(&kms, Some("Bearer abc"), false).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
        Ok(())
    }
}
