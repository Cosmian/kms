//! Reversible key disable / emergency kill-switch (issue #1363).
//!
//! `POST /keys/disable` and `POST /keys/enable` freeze and unfreeze one object by unique
//! identifier, or every object carrying a set of tags. See
//! [`crate::core::operations::disable_key`] for the semantics and the authorization rules.

use std::sync::Arc;

use actix_web::{
    HttpMessage, HttpRequest, post,
    web::{Data, Json},
};
use cosmian_logger::info;

use crate::{
    core::{
        KMS,
        operations::disable_key::{KeyDisableRequest, KeyDisableResponse, set_keys_disabled},
    },
    middlewares::{KmipObjectUid, KmipOperationName},
    result::KResult,
};

/// Name the request in the audit log and, when it targets one object, that object.
fn audit(req: &HttpRequest, operation: &str, body: &KeyDisableRequest) {
    let mut extensions = req.extensions_mut();
    extensions.insert(KmipOperationName(operation.to_owned()));
    let target = body.unique_identifier.clone().or_else(|| {
        body.tags
            .as_ref()
            .map(|tags| format!("tags:{}", tags.join(",")))
    });
    if let Some(target) = target {
        extensions.insert(KmipObjectUid(target));
    }
}

/// Disable one object or every object carrying all the given tags.
///
/// A disabled object keeps its key material and lifecycle state but is refused by every
/// cryptographic use, including the cloud proxies, until it is enabled again.
#[post("/keys/disable")]
pub(crate) async fn disable_keys(
    req: HttpRequest,
    body: Json<KeyDisableRequest>,
    kms: Data<Arc<KMS>>,
) -> KResult<Json<KeyDisableResponse>> {
    let user = kms.get_user(&req);
    info!(user = %user, "POST /keys/disable");
    let body = body.into_inner();
    audit(&req, "DisableKey", &body);
    Ok(Json(set_keys_disabled(&kms, body, true, &user).await?))
}

/// Enable (undo [`disable_keys`]) one object or every object carrying all the given tags.
#[post("/keys/enable")]
pub(crate) async fn enable_keys(
    req: HttpRequest,
    body: Json<KeyDisableRequest>,
    kms: Data<Arc<KMS>>,
) -> KResult<Json<KeyDisableResponse>> {
    let user = kms.get_user(&req);
    info!(user = %user, "POST /keys/enable");
    let body = body.into_inner();
    audit(&req, "EnableKey", &body);
    Ok(Json(set_keys_disabled(&kms, body, false, &user).await?))
}
