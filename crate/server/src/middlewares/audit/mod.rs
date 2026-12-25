//! Audit middleware — intercepts every KMIP request and enqueues an
//! `AuditEventDraft` to the background writer task after the inner service
//! has produced its response.
//!
//! Design decisions
//! ================
//! * When `store` is `None` (audit disabled) the middleware is a transparent
//!   pass-through: no overhead beyond a single `Option` check.
//! * The middleware is registered **just before** `.wrap(cors)` so it runs
//!   *inside* CORS but *outside* all authentication middlewares.  This means:
//!   - 401 responses from `EnsureAuth`, `JwtAuth`, `TlsAuth` are audited.
//!   - CORS `OPTIONS` preflight requests are **not** audited (they bypass the
//!     audit wrapper because CORS handles them first).
//! * Operation name extraction: the path `/kmip/2_1` → "KMIP", enterprise
//!   paths `/google_cse/…` → `"GoogleCSE"`, etc.  For KMIP requests the
//!   route handler injects a `KmipOperationName` extension with the exact
//!   operation (e.g. `"Encrypt"`, `"Create"`), which overrides the coarse
//!   path-derived name.
//! * User identity: read from `AuthenticatedUser` in request extensions.  If
//!   absent (401 path) we record `"unauthenticated"`.
//! * Duration: measured as wall-clock elapsed from the moment the inner
//!   service `Future` is polled to completion.

mod client_ip;
mod extensions;

use std::{
    pin::Pin,
    rc::Rc,
    task::{Context, Poll},
    time::Instant,
};

use actix_web::{
    Error, HttpMessage, HttpResponse,
    body::{BoxBody, EitherBody},
    dev::{Service, ServiceRequest, ServiceResponse, Transform},
};
use client_ip::{extract_client_ip, extract_operation};
pub(crate) use client_ip::{forwarded_for, resolve_client_ip};
use cosmian_kms_access::audit::{
    AuditEventDraft, AuditResult, OperationAuditContext, RequestAuditContext, audit_now,
};
use cosmian_logger::error;
pub(crate) use extensions::{
    BatchItemAuditContext, KmipAlgorithm, KmipBatchOperations, KmipObjectUid, KmipOperationName,
};
use futures::{
    Future,
    future::{Ready, ok},
};
use ipnet::IpNet;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{
    config::AuditFailureMode,
    core::{
        KMS,
        audit::{AuditStore, INTENT_OPERATION},
    },
    middlewares::AuthenticatedUser,
};

const UNAUTHENTICATED: &str = "unauthenticated";

/// User recorded on an `audit:intent` record: the caller is authenticated after the intent
/// is written, so the real identity is only known on the outcome record.
pub(crate) const PENDING_AUTHENTICATION: &str = "pending-authentication";

#[derive(Clone)]
pub(crate) struct AuditMiddleware {
    store: Option<AuditStore>,
    failure_mode: AuditFailureMode,
    fail_closed: bool,
    /// Only used when parsing `X-Forwarded-For`. Empty means always use peer address.
    trusted_proxies: Vec<IpNet>,
}

impl AuditMiddleware {
    /// Creates a new `AuditMiddleware`.
    ///
    /// When `store` is `None` the middleware is a no-op pass-through.
    /// `trusted_proxies` is the list of CIDR ranges whose `X-Forwarded-For` headers
    /// are trusted; an empty list disables XFF processing entirely.
    #[must_use]
    pub(crate) const fn new(
        store: Option<AuditStore>,
        trusted_proxies: Vec<IpNet>,
        failure_mode: AuditFailureMode,
        fail_closed: bool,
    ) -> Self {
        Self {
            store,
            failure_mode,
            fail_closed,
            trusted_proxies,
        }
    }
}

impl<S, B> Transform<S, ServiceRequest> for AuditMiddleware
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = Error> + 'static,
    S::Future: 'static,
    B: 'static,
{
    type Error = Error;
    type Future = Ready<Result<Self::Transform, Self::InitError>>;
    type InitError = ();
    type Response = ServiceResponse<EitherBody<B, BoxBody>>;
    type Transform = AuditService<S>;

    fn new_transform(&self, service: S) -> Self::Future {
        ok(AuditService {
            service: Rc::new(service),
            store: self.store.clone(),
            trusted_proxies: self.trusted_proxies.clone(),
            failure_mode: self.failure_mode.clone(),
            fail_closed: self.fail_closed,
        })
    }
}

pub(crate) struct AuditService<S> {
    service: Rc<S>,
    store: Option<AuditStore>,
    trusted_proxies: Vec<IpNet>,
    failure_mode: AuditFailureMode,
    fail_closed: bool,
}

impl<S, B> Service<ServiceRequest> for AuditService<S>
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = Error> + 'static,
    S::Future: 'static,
    B: 'static,
{
    type Error = Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>>>>;
    type Response = ServiceResponse<EitherBody<B, BoxBody>>;

    fn poll_ready(&self, ctx: &mut Context) -> Poll<Result<(), Self::Error>> {
        self.service.poll_ready(ctx)
    }

    fn call(&self, req: ServiceRequest) -> Self::Future {
        let store = match &self.store {
            None => {
                let svc = self.service.clone();
                return Box::pin(async move {
                    let res = svc.call(req).await?;
                    Ok(res.map_into_left_body())
                });
            }
            Some(s) => s.clone(),
        };

        let default_operation = extract_operation(req.path()).to_owned();
        let client_ip = extract_client_ip(&req, &self.trusted_proxies);
        let failure_mode = self.failure_mode.clone();
        let fail_closed = self.fail_closed;
        let start = Instant::now();
        let timestamp = audit_now();
        let svc = self.service.clone();
        let request_id = Uuid::new_v4();

        Box::pin(async move {
            // Write-ahead: the request only runs once its intent record is durable.
            if fail_closed {
                let intent = intent_draft(&default_operation, None, client_ip.clone(), request_id);
                if !store.persist(vec![intent], false).await {
                    error!("audit: intent record not persisted — refusing request (fail-closed)");
                    return Ok(req
                        .into_response(
                            HttpResponse::ServiceUnavailable().body("Service unavailable"),
                        )
                        .map_into_right_body());
                }
            }

            let res = match svc.call(req).await {
                Ok(res) => res,
                Err(e) => {
                    // The intent is already durable: close it with a failure outcome so it
                    // is never left dangling (best effort - the request fails anyway).
                    if fail_closed {
                        let status = e.as_response_error().status_code();
                        let req_ctx = RequestAuditContext {
                            timestamp,
                            user: UNAUTHENTICATED.to_owned(),
                            client_ip,
                            duration_ms: u64::try_from(start.elapsed().as_millis())
                                .unwrap_or(u64::MAX),
                            request_id: Some(request_id),
                        };
                        let op_ctx = OperationAuditContext {
                            operation: default_operation,
                            object_uid: None,
                            algorithm: None,
                        };
                        let result = AuditResult::Failure(format!(
                            "{} {}",
                            status.as_u16(),
                            status.canonical_reason().unwrap_or("Unknown")
                        ));
                        let draft = AuditEventDraft::build(&req_ctx, op_ctx, result);
                        let _ = store.persist(vec![draft], true).await;
                    }
                    return Err(e);
                }
            };

            let duration_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
            let status = res.status();

            // AuditMiddleware runs outside the auth middlewares, so the user is only
            // available in the request extensions after `svc.call` returns.
            let final_user = res
                .request()
                .extensions()
                .get::<AuthenticatedUser>()
                .map_or_else(|| UNAUTHENTICATED.to_owned(), |u| u.username.to_string());

            let req_ctx = RequestAuditContext {
                timestamp,
                user: final_user,
                client_ip,
                duration_ms,
                request_id: Some(request_id),
            };

            // Batch path: fan out one draft per BatchItem, all sharing `req_ctx`.
            let batch_drafts: Option<Vec<AuditEventDraft>> = res
                .request()
                .extensions_mut()
                .remove::<KmipBatchOperations>()
                .map(|batch_ops| {
                    batch_item_drafts(&req_ctx, batch_ops.0, &missing_batch_item_result(status))
                });

            if let Some(drafts) = batch_drafts {
                let recorded = record(&store, drafts, fail_closed).await;
                if !recorded && (fail_closed || failure_mode == AuditFailureMode::Reject) {
                    error!("audit: event(s) not recorded — rejecting response");
                    let req = res.request().clone();
                    return Ok(ServiceResponse::new(
                        req,
                        HttpResponse::ServiceUnavailable().body("Service unavailable"),
                    )
                    .map_into_right_body());
                }
                return Ok(res.map_into_left_body());
            }

            // Single-op path
            // Route-pattern fallback names provider routes (`POST /ms_dke/{key_name}/decrypt`)
            // and recovers the key from the path, like `jose::audit`.
            let pattern_op = res
                .request()
                .match_pattern()
                .map(|p| format!("{} {p}", res.request().method()));
            let path_uid = {
                let info = res.request().match_info();
                info.get("key_id")
                    .or_else(|| info.get("key_name"))
                    .map(str::to_owned)
            };
            let (final_operation, object_uid, algorithm) = {
                let mut ext = res.request().extensions_mut();
                (
                    ext.remove::<KmipOperationName>()
                        .map(|k| k.0)
                        .or(pattern_op)
                        .unwrap_or(default_operation),
                    ext.remove::<KmipObjectUid>().map(|k| k.0).or(path_uid),
                    ext.remove::<KmipAlgorithm>().map(|k| k.0),
                )
            };

            let op_ctx = OperationAuditContext {
                operation: final_operation,
                object_uid,
                algorithm,
            };
            let result = if status.is_success() || status.is_redirection() {
                AuditResult::Success
            } else {
                AuditResult::Failure(format!(
                    "{} {}",
                    status.as_u16(),
                    status.canonical_reason().unwrap_or("Unknown")
                ))
            };
            let draft = AuditEventDraft::build(&req_ctx, op_ctx, result);

            let recorded = record(&store, vec![draft], fail_closed).await;
            if !recorded && (fail_closed || failure_mode == AuditFailureMode::Reject) {
                error!("audit: event not recorded — rejecting response");
                let req = res.request().clone();
                return Ok(ServiceResponse::new(
                    req,
                    HttpResponse::ServiceUnavailable().body("Service unavailable"),
                )
                .map_into_right_body());
            }

            Ok(res.map_into_left_body())
        })
    }
}

/// One draft per KMIP batch item, all sharing `req_ctx`; items never backfilled get `missing`.
fn batch_item_drafts(
    req_ctx: &RequestAuditContext,
    items: Vec<BatchItemAuditContext>,
    missing: &AuditResult,
) -> Vec<AuditEventDraft> {
    items
        .into_iter()
        .map(|ctx| {
            AuditEventDraft::build(
                req_ctx,
                OperationAuditContext {
                    operation: ctx.operation,
                    object_uid: ctx.object_uid,
                    algorithm: ctx.algorithm,
                },
                ctx.result.unwrap_or_else(|| missing.clone()),
            )
        })
        .collect()
}

/// Builds the `audit:intent` draft persisted before a request runs in fail-closed mode.
/// `user` is `None` while the caller is not authenticated yet.
pub(crate) fn intent_draft(
    endpoint: &str,
    user: Option<&str>,
    client_ip: Option<String>,
    request_id: Uuid,
) -> AuditEventDraft {
    AuditEventDraft {
        timestamp: audit_now(),
        operation: INTENT_OPERATION.to_owned(),
        user: user.unwrap_or(PENDING_AUTHENTICATION).to_owned(),
        object_uid: None,
        algorithm: None,
        client_ip,
        result: AuditResult::Success,
        duration_ms: 0,
        request_id: Some(request_id),
        details: Some(serde_json::json!({ "endpoint": endpoint }).to_string()),
    }
}

/// Persists `drafts` and returns whether they were recorded: awaited durably when
/// `fail_closed`, otherwise queued without blocking.
async fn record(store: &AuditStore, drafts: Vec<AuditEventDraft>, fail_closed: bool) -> bool {
    if fail_closed {
        store.persist(drafts, true).await
    } else {
        store.enqueue(drafts)
    }
}

/// One draft per KMIP batch item of a socket-server request, all sharing `request_id`.
/// `user` is `None` when the client was not authenticated.
pub(crate) fn socket_drafts(
    user: Option<&str>,
    client_ip: Option<&str>,
    timestamp: OffsetDateTime,
    start: Instant,
    request_id: Uuid,
    items: Vec<BatchItemAuditContext>,
) -> Vec<AuditEventDraft> {
    let req_ctx = RequestAuditContext {
        timestamp,
        user: user.unwrap_or(UNAUTHENTICATED).to_owned(),
        client_ip: client_ip.map(str::to_owned),
        duration_ms: u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX),
        request_id: Some(request_id),
    };
    batch_item_drafts(
        &req_ctx,
        items,
        &AuditResult::Failure("item not present in response".to_owned()),
    )
}

/// Queues one event per KMIP batch item of a socket-server request (no Actix middleware runs
/// there). `user` is `None` when the client was not authenticated. Returns `false` when
/// `--audit-failure-mode reject` requires refusing the response; `true` when audit is disabled.
pub(crate) fn enqueue_socket_events(
    kms: &KMS,
    user: Option<&str>,
    client_ip: Option<&str>,
    timestamp: OffsetDateTime,
    start: Instant,
    items: Vec<BatchItemAuditContext>,
) -> bool {
    let Some(store) = &kms.audit_store else {
        return true;
    };
    let queued = store.enqueue(socket_drafts(
        user,
        client_ip,
        timestamp,
        start,
        Uuid::new_v4(),
        items,
    ));
    queued || kms.params.audit_failure_mode != AuditFailureMode::Reject
}

/// Determines the audit result for a batch item that `inject_response_uid` never
/// backfilled (`ctx.result` still `None` once the inner service has responded).
///
/// Always `Failure`, never `Success`: an unbackfilled item's outcome was never actually
/// confirmed — whether because the response carried fewer batch items than the request
/// (e.g. a `BatchErrorContinuationOption::Stop` early exit) or the response body could
/// not be correlated at all. KMIP-over-HTTP wraps virtually every outcome, including
/// partial in-batch failures, in an HTTP 200 — so the wrapping status is reported here
/// only as diagnostic context, never treated as a stand-in verdict for the item.
fn missing_batch_item_result(status: actix_web::http::StatusCode) -> AuditResult {
    AuditResult::Failure(format!(
        "item not present in response (wrapping HTTP status {} {})",
        status.as_u16(),
        status.canonical_reason().unwrap_or("Unknown")
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An unbackfilled batch item must never be reported as `Success`, even when the
    /// wrapping HTTP status is 200 — which is the common case for KMIP-over-HTTP, since
    /// partial in-batch failures do not change the outer HTTP status.
    #[test]
    fn missing_batch_item_result_is_always_failure() {
        assert!(matches!(
            missing_batch_item_result(actix_web::http::StatusCode::OK),
            AuditResult::Failure(_)
        ));
        assert!(matches!(
            missing_batch_item_result(actix_web::http::StatusCode::INTERNAL_SERVER_ERROR),
            AuditResult::Failure(_)
        ));
    }

    #[test]
    fn build_success_draft_all_attributes() {
        use cosmian_kms_access::audit::{AuditResult, OperationAuditContext, RequestAuditContext};
        use time::OffsetDateTime;

        let req = RequestAuditContext {
            timestamp: OffsetDateTime::now_utc(),
            user: "alice".to_owned(),
            client_ip: Some("192.168.1.1".to_owned()),
            duration_ms: 42,
            request_id: None,
        };
        let draft = AuditEventDraft::build(
            &req,
            OperationAuditContext {
                operation: "Encrypt".to_owned(),
                object_uid: Some("key-42".to_owned()),
                algorithm: Some("AES-256".to_owned()),
            },
            AuditResult::Success,
        );
        assert_eq!(draft.timestamp, req.timestamp);
        assert_eq!(draft.operation, "Encrypt");
        assert_eq!(draft.user, "alice");
        assert_eq!(draft.object_uid.as_deref(), Some("key-42"));
        assert_eq!(draft.algorithm.as_deref(), Some("AES-256"));
        assert_eq!(draft.client_ip.as_deref(), Some("192.168.1.1"));
        assert_eq!(draft.duration_ms, 42);
        assert!(matches!(draft.result, AuditResult::Success));

        let draft = AuditEventDraft::build(
            &RequestAuditContext {
                user: "bob".to_owned(),
                client_ip: None,
                ..req
            },
            OperationAuditContext {
                operation: "Get".to_owned(),
                ..Default::default()
            },
            AuditResult::Success,
        );
        assert_eq!(draft.operation, "Get");
        assert_eq!(draft.user, "bob");
        assert!(draft.object_uid.is_none());
        assert!(draft.algorithm.is_none());
        assert!(draft.client_ip.is_none());
        assert!(matches!(draft.result, AuditResult::Success));
    }

    #[test]
    fn build_failure_draft_all_attributes() {
        use cosmian_kms_access::audit::{AuditResult, OperationAuditContext, RequestAuditContext};
        use time::OffsetDateTime;

        let req = RequestAuditContext {
            timestamp: OffsetDateTime::now_utc(),
            user: "charlie".to_owned(),
            client_ip: Some("10.0.0.5".to_owned()),
            duration_ms: 123,
            request_id: None,
        };
        let draft = AuditEventDraft::build(
            &req,
            OperationAuditContext {
                operation: "Decrypt".to_owned(),
                object_uid: Some("obj-99".to_owned()),
                algorithm: Some("RSA-3072".to_owned()),
            },
            AuditResult::Failure("403 Forbidden".to_owned()),
        );
        assert_eq!(draft.timestamp, req.timestamp);
        assert_eq!(draft.operation, "Decrypt");
        assert_eq!(draft.user, "charlie");
        assert_eq!(draft.object_uid.as_deref(), Some("obj-99"));
        assert_eq!(draft.algorithm.as_deref(), Some("RSA-3072"));
        assert_eq!(draft.client_ip.as_deref(), Some("10.0.0.5"));
        assert_eq!(draft.duration_ms, 123);
        assert!(matches!(
            &draft.result,
            AuditResult::Failure(reason) if reason == "403 Forbidden"
        ));

        let draft = AuditEventDraft::build(
            &RequestAuditContext {
                user: "dave".to_owned(),
                client_ip: None,
                duration_ms: 15,
                ..req
            },
            OperationAuditContext {
                operation: "Create".to_owned(),
                ..Default::default()
            },
            AuditResult::Failure("401 Unauthorized".to_owned()),
        );
        assert_eq!(draft.operation, "Create");
        assert_eq!(draft.user, "dave");
        assert!(draft.object_uid.is_none());
        assert!(draft.algorithm.is_none());
        assert!(draft.client_ip.is_none());
        assert_eq!(draft.duration_ms, 15);
        assert!(matches!(
            &draft.result,
            AuditResult::Failure(reason) if reason == "401 Unauthorized"
        ));
    }
}
