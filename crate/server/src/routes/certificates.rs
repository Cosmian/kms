//! Certificate discovery: `GET /certificates`.

use std::sync::Arc;

use actix_web::{
    HttpRequest, get,
    web::{Data, Json, Query},
};
use cosmian_kms_access::certificates::{CertificatePage, ListCertificatesQuery};
use cosmian_logger::info;
use time::OffsetDateTime;

use crate::{core::KMS, core::operations::certificate_expiry::list_certificates, result::KResult};

/// The certificates the caller can see, soonest expiry first. Never returns key material.
#[get("/certificates")]
pub(crate) async fn list(
    req: HttpRequest,
    query: Query<ListCertificatesQuery>,
    kms: Data<Arc<KMS>>,
) -> KResult<Json<CertificatePage>> {
    let user = kms.get_user(&req);
    info!(user = user.as_str(), "GET /certificates");
    Ok(Json(
        list_certificates(&kms, &user, &query, OffsetDateTime::now_utc()).await?,
    ))
}
