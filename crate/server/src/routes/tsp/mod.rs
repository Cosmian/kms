//! TSP (Time-Stamp Protocol, RFC 3161) Timestamping Authority endpoint.
//!
//! ```text
//! POST /tsp
//! Content-Type: application/timestamp-query      (a DER TimeStampReq)
//!
//! 200 OK
//! Content-Type: application/timestamp-reply      (a DER TimeStampResp)
//! ```
//!
//! The HTTP binding is RFC 3161 §3.4, "Time-Stamp Protocol via HTTP". A request the TSA refuses
//! (malformed, unaccepted hash algorithm or policy) is answered with a `TimeStampResp` whose
//! status is `rejection`, still with HTTP 200, so that a client can read the failure.
//!
//! The endpoint sits in the default scope: callers authenticate like for any KMS request and
//! need the `sign` right on the TSA private key (`tsp_signing_key_uid`). The route answers 404
//! unless `tsp_enabled = true`.

mod signer;

use std::{
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

use actix_web::{
    HttpMessage, HttpRequest, HttpResponse, post,
    web::{Data, Payload},
};
use cosmian_kms_server_database::reexport::cosmian_kms_crypto::{
    crypto::KmsRng,
    openssl::tsa::{ResponderSettings, respond_with},
};
use cosmian_logger::{debug, info};

use self::signer::load_tsa_signer;
use crate::{core::KMS, error::KmsError, result::KResult, routes::enrollment::read_limited_body};

const QUERY_CONTENT_TYPE: &str = "application/timestamp-query";
const REPLY_CONTENT_TYPE: &str = "application/timestamp-reply";

/// The last serial number time component handed out by this process.
static LAST_SERIAL_NANOS: AtomicU64 = AtomicU64::new(0);

/// A serial number unique within the TSA (RFC 3161 §2.4.2): 8 octets of nanoseconds since the
/// Unix epoch, strictly increasing within the process, then 8 random octets so that several
/// KMS instances sharing one TSA key never issue the same serial.
///
/// shortcut: serial numbers increase per instance and across restarts (while the clock does
/// not go back) but are not a gap-free, database-wide counter; add a counter table to every
/// store backend if a strictly sequential serial is ever required.
fn next_serial() -> KResult<[u8; 16]> {
    let clock_error = |e: &dyn std::fmt::Display| KmsError::ServerError(format!("TSP clock: {e}"));
    let elapsed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| clock_error(&e))?;
    let now = u64::try_from(elapsed.as_nanos()).map_err(|e| clock_error(&e))?;
    let mut last = LAST_SERIAL_NANOS.load(Ordering::SeqCst);
    let nanos = loop {
        let candidate = now.max(last.saturating_add(1));
        match LAST_SERIAL_NANOS.compare_exchange_weak(
            last,
            candidate,
            Ordering::SeqCst,
            Ordering::SeqCst,
        ) {
            Ok(_) => break candidate,
            Err(current) => last = current,
        }
    };
    let mut serial = [0_u8; 16];
    serial[..8].copy_from_slice(&nanos.to_be_bytes());
    KmsRng::new().fill_public_bytes(&mut serial[8..])?;
    Ok(serial)
}

/// Handle `POST /tsp`.
#[post("/tsp")]
pub(crate) async fn tsp_post(
    req: HttpRequest,
    kms: Data<KMS>,
    payload: Payload,
) -> KResult<HttpResponse> {
    let tsp = &kms.params.tsp;
    let (true, Some(key_uid), Some(policy_oid)) = (
        tsp.enabled,
        tsp.signing_key_uid.as_deref(),
        tsp.policy_oid.as_deref(),
    ) else {
        return Ok(HttpResponse::NotFound().finish());
    };
    if !req.content_type().eq_ignore_ascii_case(QUERY_CONTENT_TYPE) {
        return Ok(HttpResponse::UnsupportedMediaType().finish());
    }
    let body = match read_limited_body(payload).await {
        Ok(body) => body,
        Err(response) => return Ok(*response),
    };
    let user = kms.get_user(&req);
    debug!("POST /tsp from {user}: {} byte request", body.len());

    let signer = Box::pin(load_tsa_signer(&kms, key_uid, &user)).await?;
    let serial = next_serial()?;
    let request_len = body.len();
    let policy_oid = policy_oid.to_owned();
    let (accuracy_seconds, include_tsa_name) = (tsp.accuracy_seconds, tsp.include_tsa_name);
    // the RSA/ECDSA signature must not stall the async worker
    let response = tokio::task::spawn_blocking(move || {
        respond_with(
            &body,
            &signer.certificate,
            &signer.key,
            &ResponderSettings {
                policy_oid: &policy_oid,
                serial: Some(&serial),
                accuracy_seconds,
                include_tsa_name,
            },
        )
    })
    .await
    .map_err(|e| KmsError::ServerError(format!("TSP signing task: {e}")))??;
    info!(
        "POST /tsp: time-stamp response issued for {user}: serial {}, {} byte request",
        hex::encode(serial),
        request_len
    );
    Ok(HttpResponse::Ok()
        .content_type(REPLY_CONTENT_TYPE)
        .insert_header((actix_web::http::header::CACHE_CONTROL, "no-store"))
        .insert_header((actix_web::http::header::X_CONTENT_TYPE_OPTIONS, "nosniff"))
        .body(response))
}

#[cfg(test)]
mod tests;
