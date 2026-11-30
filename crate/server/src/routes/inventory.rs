use std::sync::Arc;

use actix_web::{
    HttpRequest, get,
    web::{Data, Json, Query},
};
use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_0::kmip_types::State;
use cosmian_logger::info;
use serde::Deserialize;
use serde_json::Value;

use crate::{
    core::{
        KMS,
        inventory::{CbomQuery, MAX_CBOM_PAGE, cbom},
    },
    error::KmsError,
    result::KResult,
};

/// Query string of `GET /v1/inventory/cbom`.
#[derive(Deserialize)]
pub(crate) struct CbomParams {
    /// Only objects owned by this user.
    owner: Option<String>,
    /// Comma-separated tags; the objects must carry all of them.
    tags: Option<String>,
    /// Only objects in this KMIP state (`PreActive`, `Active`, `Deactivated`, `Compromised`,
    /// `Destroyed`, `Destroyed_Compromised`).
    state: Option<String>,
    #[serde(default)]
    offset: usize,
    #[serde(default = "default_limit")]
    limit: usize,
}

const fn default_limit() -> usize {
    MAX_CBOM_PAGE
}

/// Export one page of the cryptographic inventory as a `CycloneDX` 1.6 CBOM.
///
/// Lists the keys and certificates the caller may see (all of them for an active Crypto
/// Officer, who is the only role allowed when a Crypto Officer role is configured), with a
/// quantum-vulnerability flag per asset. Never contains key material. The page is described by
/// the `cosmian:cbom-*` metadata properties; `cosmian:cbom-next-offset` is present while more
/// assets follow.
#[get("/v1/inventory/cbom")]
pub(crate) async fn get_cbom(
    req: HttpRequest,
    params: Query<CbomParams>,
    kms: Data<Arc<KMS>>,
) -> KResult<Json<Value>> {
    let user = kms.get_user(&req);
    info!(user = user.as_str(), "GET /v1/inventory/cbom {user}");
    let params = params.into_inner();
    let query = CbomQuery {
        owner: params.owner.filter(|owner| !owner.is_empty()),
        tags: params
            .tags
            .iter()
            .flat_map(|tags| tags.split(','))
            .map(str::trim)
            .filter(|tag| !tag.is_empty())
            .map(str::to_owned)
            .collect(),
        state: params
            .state
            .filter(|state| !state.is_empty())
            .map(|state| {
                State::try_from(state.as_str())
                    .map_err(|_e| KmsError::InvalidRequest(format!("unknown state: {state}")))
            })
            .transpose()?,
        offset: params.offset,
        limit: params.limit,
    };
    Ok(Json(cbom(&kms, &user, &query).await?))
}
