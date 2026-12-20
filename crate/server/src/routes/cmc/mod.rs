//! CMC (Certificate Management over CMS, RFC 5272) endpoint.
//!
//! ```text
//! POST /cmc
//! Content-Type: application/pkcs7-mime; smime-type=CMC-request     (a DER SignedData)
//!
//! 200 OK
//! Content-Type: application/pkcs7-mime; smime-type=CMC-response    (a DER SignedData)
//! ```
//!
//! The HTTP binding is RFC 5273 §4: the body is the binary DER of the CMS message. A request
//! whose parts the CA refuses (failed proof of possession, unsupported control, revocation of
//! an unknown certificate, ...) is answered with a Full PKI Response whose status says so, still
//! with HTTP 200, so that a client can read the failure; a message that cannot be read at all
//! (not a CMC request, a signature that does not verify, a malformed `PKIData`) is a `400`.
//!
//! The endpoint sits in the default scope: callers authenticate like for any KMS request and
//! need the `certify` right on the CA certificate (`cmc_ca_uid`) and its private key. The route
//! answers 404 unless `cmc_enabled = true`. The cryptography and the issuance are in
//! [`crate::core::operations::cmc`].

#[cfg(test)]
mod tests;

use std::sync::Arc;

use actix_web::{
    HttpMessage, HttpRequest, HttpResponse, post,
    web::{Data, Payload},
};
use cosmian_logger::{debug, info};

use crate::{
    core::{
        KMS,
        operations::cmc::{CmcOutcome, cmc_process},
    },
    result::KResult,
    routes::enrollment::read_limited_body,
};

const REQUEST_MEDIA_TYPE: &str = "application/pkcs7-mime";
const REQUEST_SMIME_TYPE: &str = "CMC-request";
const FULL_RESPONSE_CONTENT_TYPE: &str = "application/pkcs7-mime; smime-type=CMC-response";
const SIMPLE_RESPONSE_CONTENT_TYPE: &str = "application/pkcs7-mime; smime-type=certs-only";

/// Whether the `Content-Type` of the request is `application/pkcs7-mime`, with, when present,
/// `smime-type=CMC-request` (RFC 5273 §3, Table 1; both are case-insensitive).
fn is_cmc_request(req: &HttpRequest) -> bool {
    if !req.content_type().eq_ignore_ascii_case(REQUEST_MEDIA_TYPE) {
        return false;
    }
    let header = req
        .headers()
        .get(actix_web::http::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();
    header
        .split(';')
        .skip(1)
        .filter_map(|parameter| parameter.split_once('='))
        .filter(|(name, _)| name.trim().eq_ignore_ascii_case("smime-type"))
        .all(|(_, value)| {
            value
                .trim()
                .trim_matches('"')
                .eq_ignore_ascii_case(REQUEST_SMIME_TYPE)
        })
}

/// Handle `POST /cmc`.
#[post("/cmc")]
pub(crate) async fn cmc_post(
    req: HttpRequest,
    kms: Data<Arc<KMS>>,
    payload: Payload,
) -> KResult<HttpResponse> {
    let cmc = &kms.params.cmc;
    let (true, Some(ca_uid)) = (cmc.enabled, cmc.ca_uid.as_deref()) else {
        return Ok(HttpResponse::NotFound().finish());
    };
    if !is_cmc_request(&req) {
        return Ok(HttpResponse::UnsupportedMediaType().finish());
    }
    let body = match read_limited_body(payload).await {
        Ok(body) => body,
        Err(response) => return Ok(*response),
    };
    let user = kms.get_user(&req);
    debug!("POST /cmc from {user}: {} byte request", body.len());

    let outcome = Box::pin(cmc_process(&kms, ca_uid, &body, &user)).await?;
    let (der, content_type) = match outcome {
        CmcOutcome::Malformed => {
            return Ok(HttpResponse::BadRequest()
                .insert_header((actix_web::http::header::CACHE_CONTROL, "no-store"))
                .finish());
        }
        CmcOutcome::Response { der, simple: false } => (der, FULL_RESPONSE_CONTENT_TYPE),
        CmcOutcome::Response { der, simple: true } => (der, SIMPLE_RESPONSE_CONTENT_TYPE),
    };
    info!("POST /cmc: response for {user}: {} bytes", der.len());
    Ok(HttpResponse::Ok()
        .content_type(content_type)
        .insert_header((actix_web::http::header::CACHE_CONTROL, "no-store"))
        .insert_header((actix_web::http::header::X_CONTENT_TYPE_OPTIONS, "nosniff"))
        .body(der))
}
