use std::sync::Arc;

use actix_cors::Cors;
use actix_web::{
    HttpRequest, HttpResponse,
    dev::HttpServiceFactory,
    middleware::{Condition, from_fn},
    post,
    web::{self, Data, Json, JsonConfig, Path, Query},
};
use cosmian_logger::{info, trace, warn};
use serde::Deserialize;

use crate::{
    core::KMS,
    middlewares::{AuditMiddleware, ensure_auth_middleware, tls_auth_fn},
    routes::azure_ekm::{
        error::AzureEkmErrorReply,
        handlers::{get_key_metadata_handler, unwrap_key_handler, wrap_key_handler},
        models::{
            KeyMetadataRequest, ProxyInfoRequest, ProxyInfoResponse, UnwrapKeyRequest,
            WrapKeyRequest,
        },
    },
};

pub(crate) mod error;
pub(crate) mod handlers;
pub(crate) mod models;

/// List of API versions supported by this implementation
pub(crate) const SUPPORTED_API_VERSIONS: [&str; 1] = [
    "0.1-preview",
    // Add future versions here, in order.
];

/// Validate API version for all requests
fn validate_api_version(version: &str) -> Result<(), AzureEkmErrorReply> {
    if !SUPPORTED_API_VERSIONS.contains(&version) {
        return Err(AzureEkmErrorReply::unsupported_api_version(version));
    }
    Ok(())
}

fn validate_key_name(key_name: &str) -> Result<(), AzureEkmErrorReply> {
    if key_name.is_empty() || key_name.len() > 64 {
        return Err(AzureEkmErrorReply::invalid_request(
            "Key name length must be between 1 and 64 characters",
        ));
    }

    // Only a-z, A-Z, 0-9, - allowed
    if !key_name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-')
    {
        return Err(AzureEkmErrorReply::invalid_request(
            "Key name contains illegal characters. Only a-z, A-Z, 0-9, and '-' are allowed.",
        ));
    }

    Ok(())
}

/// Validate the API version, then the key name, of a per-key EKM request.
fn validate_key_request(api_version: &str, key_name: &str) -> Result<(), AzureEkmErrorReply> {
    validate_api_version(api_version)?;
    validate_key_name(key_name)
}

#[derive(Debug, Deserialize)]
struct AzureEkmQueryParams {
    #[serde(rename = "api-version")]
    pub(crate) api_version: String,
}

/// A scope-level JSON extractor error handler for Azure EKM routes.
///
/// The global `JsonConfig` error handler returns `text/plain`. Azure EKM routes must
/// always return the spec-mandated `ProxyError` JSON structure, even on deserialization
/// failures. This handler replaces the global one for the `/azureekm` scope.
pub(crate) fn azure_ekm_json_error_handler(
    err: actix_web::error::JsonPayloadError,
    _req: &HttpRequest,
) -> actix_web::Error {
    warn!("Azure EKM JSON deserialization error: {err}");
    let reply = AzureEkmErrorReply::invalid_request(err.to_string());
    let response = HttpResponse::from(reply);
    actix_web::error::InternalError::from_response(err, response).into()
}

/// Returns a [`JsonConfig`] pre-wired with [`azure_ekm_json_error_handler`].
/// Register this on the `/azureekm` scope via `.app_data(azure_ekm::ekm_json_config())`.
pub(crate) fn ekm_json_config() -> JsonConfig {
    JsonConfig::default().error_handler(azure_ekm_json_error_handler)
}

/// The `/azureekm[/<path_prefix>]` scope with its production middleware stack.
///
/// Shared by the HTTP server and the route tests, so the tests exercise the same order:
/// CORS (deny cross-origin), audit, mTLS user extraction, then `ensure_auth`.
pub(crate) fn scope(
    kms: &Arc<KMS>,
    use_cert_auth: bool,
    audit_middleware: AuditMiddleware,
) -> impl HttpServiceFactory + use<> {
    let disable_client_auth = kms.params.azure_ekm.disable_client_auth;
    if disable_client_auth {
        warn!(
            "Azure EKM client authentication is disabled, this should only be done in tests, and won't work for production environments."
        );
    }

    let base_path = kms.params.azure_ekm.path_prefix.as_ref().map_or_else(
        // for unknown reasons, an "azure-ekm" base path will get compiled to "azure_ekm" in the binary, but underscores go against the path specs.
        || "/azureekm".to_owned(),
        |prefix| format!("/azureekm/{prefix}"),
    );

    info!("azure EKM API enabled at {}", base_path);

    web::scope(&base_path)
        .app_data(ekm_json_config())
        .wrap(Condition::new(
            !disable_client_auth,
            ensure_auth_middleware(kms.clone(), use_cert_auth),
        ))
        .wrap(Condition::new(
            !disable_client_auth && use_cert_auth,
            from_fn(tls_auth_fn),
        ))
        .wrap(audit_middleware)
        .wrap(
            // EKM is a server-to-server mTLS API: deny all browser cross-origin requests.
            Cors::default(),
        )
        .service(get_proxy_info)
        .service(get_key_metadata)
        .service(wrap_key)
        .service(unwrap_key)
}

// Post request handlers below. The request being trivial, it also directly handles its request.
#[post("/info")]
pub(crate) async fn get_proxy_info(
    http_req: HttpRequest,
    query: Query<AzureEkmQueryParams>,
    body: Json<ProxyInfoRequest>,
    kms: Data<Arc<KMS>>,
) -> HttpResponse {
    info!(
        "POST /ekm/info api-version={} user={}",
        query.api_version,
        kms.get_user(&http_req)
    );
    trace!("Request: {:?}", body.into_inner());

    if let Err(e) = validate_api_version(&query.api_version) {
        return e.into();
    }
    let conf = kms.params.azure_ekm.clone();

    HttpResponse::Ok().json(ProxyInfoResponse {
        api_version: query.api_version.clone(),
        proxy_vendor: conf.proxy_vendor,
        proxy_name: conf.proxy_name,
        ekm_vendor: conf.ekm_vendor,
        ekm_product: conf.ekm_product,
    })
}

const SUPPORTED_RSA_LENGTHS: [i32; 3] = [2048, 3072, 4096]; // the KMS key lengths are i32

#[post("/{key_name}/metadata")]
pub(crate) async fn get_key_metadata(
    http_req: HttpRequest,
    key_name: Path<String>,
    query: Query<AzureEkmQueryParams>,
    body: Json<KeyMetadataRequest>,
    kms: Data<Arc<KMS>>,
) -> HttpResponse {
    let key_name = key_name.into_inner();
    let user = kms.get_user(&http_req);

    info!(
        "POST /ekm/{}/metadata api-version={} user={}",
        key_name, query.api_version, user,
    );
    trace!("Request: {:?}", body.0);

    if let Err(e) = validate_key_request(&query.api_version, &key_name) {
        return e.into();
    }

    match get_key_metadata_handler(key_name, user, kms).await {
        Ok(response) => response,
        Err(e) => AzureEkmErrorReply::from(e).into(),
    }
}

#[post("/{key_name}/wrapkey")]
pub(crate) async fn wrap_key(
    http_req: HttpRequest,
    key_name: Path<String>,
    query: Query<AzureEkmQueryParams>,
    body: Json<WrapKeyRequest>,
    kms: Data<Arc<KMS>>,
) -> HttpResponse {
    let key_name = key_name.into_inner();
    let user = kms.get_user(&http_req);

    info!(
        "POST /ekm/{}/wrapkey alg={:?} api-version={} user={}",
        key_name, body.alg, query.api_version, user
    );
    trace!(
        "Request: request_context={:?} alg={:?} value_len={}",
        body.request_context,
        body.alg,
        body.value.len()
    );

    if let Err(e) = validate_key_request(&query.api_version, &key_name) {
        return e.into();
    }

    match wrap_key_handler(&kms, &key_name, &user, body.into_inner()).await {
        Ok(response) => HttpResponse::Ok().json(response),
        Err(e) => e.into(),
    }
}

#[post("/{key_name}/unwrapkey")]
pub(crate) async fn unwrap_key(
    http_req: HttpRequest,
    key_name: Path<String>,
    query: Query<AzureEkmQueryParams>,
    body: Json<UnwrapKeyRequest>,
    kms: Data<Arc<KMS>>,
) -> HttpResponse {
    let key_name = key_name.into_inner();
    let user = kms.get_user(&http_req);

    info!(
        "POST /ekm/{}/unwrapkey alg={:?} api-version={} user={}",
        key_name, body.alg, query.api_version, user
    );
    trace!(
        "Request: request_context={:?} alg={:?} value_len={}",
        body.request_context,
        body.alg,
        body.value.len()
    );

    if let Err(e) = validate_key_request(&query.api_version, &key_name) {
        return e.into();
    }

    match unwrap_key_handler(&kms, &key_name, &user, body.into_inner()).await {
        Ok(response) => HttpResponse::Ok().json(response),
        Err(e) => e.into(),
    }
}
