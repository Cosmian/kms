//! CMC (Certificate Management over CMS, RFC 5272) endpoint.
//!
//! ```text
//! POST /cmc
//! Content-Type: application/pkcs7-mime; smime-type=CMC-request     (a DER SignedData)
//!            or application/pkcs10                                 (a DER PKCS#10 request)
//!
//! 200 OK
//! Content-Type: application/pkcs7-mime; smime-type=CMC-response    (a DER SignedData)
//!            or application/pkcs7-mime; smime-type=certs-only      (a Simple PKI Response)
//! ```
//!
//! The HTTP binding is RFC 5273 §4: the body is the binary DER of the CMS message, or of the
//! bare PKCS#10 request of a Simple PKI Request (`application/pkcs10`). A request
//! whose parts the CA refuses (failed proof of possession, unsupported control, revocation of
//! an unknown certificate, ...) is answered with a Full PKI Response whose status says so, still
//! with HTTP 200, so that a client can read the failure; a message that cannot be read at all
//! (not a CMC request, a signature that does not verify, a malformed `PKIData`, a bare PKCS#10
//! body that is not one DER `SEQUENCE`) is a `400`. RFC
//! 5272 §3.2.1.3.4 asks for a `badMessageCheck` Full PKI Response to a signature that does not
//! verify: answering `400` is a deliberate deviation.
//!
//! The endpoint sits in the default scope: callers authenticate like for any KMS request and
//! need the `certify` right on the CA certificate (`cmc_ca_uid`) and its private key; requests
//! are issued under the `cmc_template` policy. The route answers 404 unless
//! `cmc_enabled = true`. The cryptography and the issuance are in
//! [`crate::core::operations::cmc`].

#[cfg(test)]
mod tests;

use actix_web::{
    HttpMessage, HttpRequest, HttpResponse, post,
    web::{Data, Payload},
};
use cosmian_logger::{debug, info};

use crate::{
    core::{
        KMS,
        operations::cmc::{CmcBody, CmcOutcome, cmc_process},
    },
    result::KResult,
    routes::enrollment::read_limited_body,
};

const REQUEST_MEDIA_TYPE: &str = "application/pkcs7-mime";
/// A Simple PKI Request sent as a bare PKCS#10 request (RFC 5273 §3, Table 1).
const PKCS10_MEDIA_TYPE: &str = "application/pkcs10";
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
    kms: Data<KMS>,
    payload: Payload,
) -> KResult<HttpResponse> {
    let cmc = &kms.params.cmc;
    let (true, Some(ca_uid), Some(template)) =
        (cmc.enabled, cmc.ca_uid.as_deref(), cmc.template.as_ref())
    else {
        return Ok(HttpResponse::NotFound().finish());
    };
    let pkcs10 = req.content_type().eq_ignore_ascii_case(PKCS10_MEDIA_TYPE);
    if !pkcs10 && !is_cmc_request(&req) {
        return Ok(HttpResponse::UnsupportedMediaType().finish());
    }
    let body = match read_limited_body(payload).await {
        Ok(body) => body,
        Err(response) => return Ok(*response),
    };
    let user = kms.get_user(&req);
    debug!("POST /cmc from {user}: {} byte request", body.len());

    let request = if pkcs10 {
        CmcBody::Pkcs10(&body)
    } else {
        CmcBody::SignedData(&body)
    };
    let outcome = Box::pin(cmc_process(&kms, ca_uid, template, request, &user)).await?;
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
