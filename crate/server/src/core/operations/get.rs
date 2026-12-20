use cosmian_kms_server_database::reexport::cosmian_kmip::{
    kmip_0::kmip_types::ProtocolVersion,
    kmip_2_1::{
        KmipOperation,
        kmip_operations::{Get, GetResponse},
    },
};
use cosmian_logger::trace;

use crate::{
    core::{KMS, operations::export_get_with_protocol_version},
    middlewares::UserId,
    result::KResult,
};

/// Get an object
///
/// If the request contains a `KeyWrappingData`, the key will be wrapped.
/// If the request contains a `KeyWrapType`, the key will be unwrapped.
/// If both are present, the key will be wrapped.
/// If none are present, the key will be returned as is.
#[cfg(all(test, feature = "non-fips"))]
pub(crate) async fn get(kms: &KMS, request: Get, user: &UserId) -> KResult<GetResponse> {
    get_with_protocol_version(kms, request, user, None).await
}

pub(crate) async fn get_with_protocol_version(
    kms: &KMS,
    request: Get,
    user: &UserId,
    protocol_version: Option<ProtocolVersion>,
) -> KResult<GetResponse> {
    trace!("Get request");
    // Box::pin :: see https://rust-lang.github.io/rust-clippy/master/index.html#large_futures
    let response = Box::pin(export_get_with_protocol_version(
        kms,
        request,
        KmipOperation::Get,
        user,
        protocol_version,
    ))
    .await
    .map(Into::into)?;
    Ok(response)
}
