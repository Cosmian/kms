use std::sync::Arc;

use actix_cors::Cors;
use actix_web::{
    HttpRequest, HttpResponse,
    dev::HttpServiceFactory,
    middleware::{Condition, from_fn},
    post,
    web::{self, Data, Json, JsonConfig, Path, Query},
};
use cosmian_kms_server_database::reexport::{
    cosmian_kmip::kmip_2_1::extra::tagging::{
        SYSTEM_TAG_AZURE_EKM as AZURE_EKM_SYSTEM_TAG_KMIP, SYSTEM_TAG_PUBLIC_KEY,
    },
    cosmian_kms_interfaces::AtomicOperation,
};
use cosmian_logger::{info, trace, warn};
use serde::Deserialize;

use crate::{
    core::KMS,
    error::KmsError,
    middlewares::{AuditMiddleware, UserId, ensure_auth_middleware, tls_auth_fn},
    result::KResult,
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

/// System tag stamped on keys bound to Azure Managed HSM EKM.
pub(crate) const AZURE_EKM_SYSTEM_TAG: &str = AZURE_EKM_SYSTEM_TAG_KMIP;
/// Managed HSM mTLS client-certificate Subject CN suffix (public Azure regions).
const AZURE_MHSM_CLIENT_CN_SUFFIX: &str = ".managedhsmclient.azure.net";

impl KMS {
    /// Stamp the registered key and the generation that served the request. After a Re-Key
    /// Azure's data sits in a successor, which holds no Managed HSM grant and, when it was
    /// rotated before the tag existed, no tag either.
    pub(crate) async fn stamp_azure_ekm_lineage_best_effort(&self, registered: &str, served: &str) {
        self.stamp_azure_ekm_tag_best_effort(registered).await;
        if served != registered {
            self.stamp_azure_ekm_tag_best_effort(served).await;
        }
    }

    /// Ensure `key_name` carries [`AZURE_EKM_SYSTEM_TAG`] in the database tags set,
    /// logging a warning rather than failing a live EKM call on transient DB errors.
    async fn stamp_azure_ekm_tag_best_effort(&self, key_name: &str) {
        if let Err(e) = self.stamp_azure_ekm_tag(key_name).await {
            warn!("Azure EKM: failed to stamp {AZURE_EKM_SYSTEM_TAG} on '{key_name}': {e}");
        }
    }

    async fn stamp_azure_ekm_tag(&self, key_name: &str) -> KResult<()> {
        // Match `is_azure_ekm_key`: tags live on the private key of an RSA pair.
        let key_name = key_name
            .strip_suffix(SYSTEM_TAG_PUBLIC_KEY)
            .unwrap_or(key_name);
        let mut tags = self.database.retrieve_tags(key_name).await?;
        if !tags.insert(AZURE_EKM_SYSTEM_TAG.to_owned()) {
            return Ok(());
        }
        let Some(owm) = self.database.retrieve_object_arc(key_name).await? else {
            return Ok(());
        };
        let owner = UserId::from(owm.owner());
        // Keep the tag copy in the attributes in step with the index.
        let mut attributes = owm.attributes().clone();
        attributes.set_tags(self.vendor_id(), &tags)?;
        let mut object = owm.object().clone();
        if let Ok(object_attributes) = object.attributes_mut() {
            object_attributes.set_tags(self.vendor_id(), &tags)?;
        }
        let op = match owm.version() {
            Some(version) => AtomicOperation::UpdateObjectIfVersion((
                owm.id().to_owned(),
                object,
                attributes,
                Some(tags),
                version,
            )),
            None => {
                AtomicOperation::UpdateObject((owm.id().to_owned(), object, attributes, Some(tags)))
            }
        };
        match self
            .database
            .atomic(&owner, &[op])
            .await
            .map_err(KmsError::from)
        {
            Ok(_) | Err(KmsError::Conflict(_)) => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// Return `true` when `uid` is bound to Azure EKM (via [`AZURE_EKM_SYSTEM_TAG`] or a
    /// pre-existing `*.managedhsmclient.azure.net` mTLS ACL grant).
    pub(crate) async fn is_azure_ekm_key(&self, uid: &str) -> KResult<bool> {
        // Tags and Managed HSM grants live on the private key of an RSA pair.
        let uid = uid.strip_suffix(SYSTEM_TAG_PUBLIC_KEY).unwrap_or(uid);
        if self
            .database
            .retrieve_tags(uid)
            .await?
            .contains(AZURE_EKM_SYSTEM_TAG)
        {
            return Ok(true);
        }
        Ok(self
            .database
            .list_object_operations_granted(uid)
            .await?
            .keys()
            .any(|grantee| grantee.ends_with(AZURE_MHSM_CLIENT_CN_SUFFIX)))
    }
}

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

pub(crate) fn validate_key_name(key_name: &str) -> Result<(), AzureEkmErrorReply> {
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
    kms: Data<KMS>,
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
    kms: Data<KMS>,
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
    kms: Data<KMS>,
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
    kms: Data<KMS>,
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
