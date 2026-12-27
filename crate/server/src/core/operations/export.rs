use cosmian_kms_server_database::reexport::cosmian_kmip::{
    kmip_0::kmip_types::ProtocolVersion,
    kmip_2_1::{
        KmipOperation,
        kmip_operations::{Export, ExportResponse},
    },
};
use cosmian_logger::trace;

use crate::{
    core::{KMS, operations::export_get_with_protocol_version},
    middlewares::UserId,
    result::KResult,
};

/// Export an object
///
/// If the request contains a `KeyWrappingData`, the key will be wrapped.
/// If the request contains a `KeyWrapType`, the key will be unwrapped.
/// If both are present, the key will be wrapped.
/// If none are present, the key will be returned as is.
pub(crate) async fn export_with_protocol_version(
    kms: &KMS,
    request: Export,
    user: &UserId,
    protocol_version: Option<ProtocolVersion>,
) -> KResult<ExportResponse> {
    trace!("Export request");
    Box::pin(export_get_with_protocol_version(
        kms,
        request,
        KmipOperation::Export,
        user,
        protocol_version,
    ))
    .await
}
