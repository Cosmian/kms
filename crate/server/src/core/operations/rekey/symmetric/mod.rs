//! KMIP `ReKey` for symmetric keys — dispatcher.
//!
//! Routes the request to either the SQL-backed pipeline ([`sql::SqlSymmetricRekeyer`]) or
//! the HSM PKCS#11 rotation path ([`super::hsm`] module) based on the UID prefix.

mod sql;

use cosmian_kms_server_database::reexport::cosmian_kmip::{
    kmip_0::kmip_types::ErrorReason,
    kmip_2_1::{
        kmip_operations::{ReKey, ReKeyResponse},
        kmip_types::UniqueIdentifier,
    },
};
use cosmian_logger::trace;

use self::sql::SqlSymmetricRekeyer;
use super::{common::execute_rekey, hsm::conceal_hsm_rekey_error};
use crate::{
    core::{
        KMS,
        uid_utils::{ObjectHandle, addresses_one_generation, from_request, resolve_uid_or_keyset},
    },
    error::KmsError,
    middlewares::UserId,
    result::KResult,
};

/// KMIP `ReKey` operation for symmetric keys (KMIP 2.1 §6.1.46).
///
/// - For regular (SQL) keys: generates fresh key material, handles wrapping, links generations.
/// - For HSM-resident keys (UID starts with `hsm::`): calls `C_GenerateKey` on the same HSM
///   slot, assigns a generation-suffix UID (`original::N+1`), and updates `CKA_LABEL` /
///   `CKA_START_DATE` / `CKA_END_DATE` on both the old and new keys.
pub(crate) async fn rekey(kms: &KMS, request: ReKey, owner: &UserId) -> KResult<ReKeyResponse> {
    trace!("ReKey request");
    if let Some(attrs) = &request.attributes {
        crate::core::operations::attributes::policy::check_attributes_rotate_name_type(
            "ReKey", attrs,
        )?;
    }
    let requested = from_request(request.unique_identifier.as_ref(), "ReKey")?;
    let uid = requested.as_str().to_owned();

    // Resolve keyset references (`name@latest`, `name@first`, `name@N`, bare name) to a
    // concrete UID before routing. This allows `re-key --key-id my-keyset@latest` to work
    // transparently for both SQL and HSM-backed keysets.
    let pinned = addresses_one_generation(&uid);
    let uid = if let Some(resolved) =
        resolve_uid_or_keyset(ObjectHandle::from(&uid), "ReKey", kms, owner)
            .await
            .map_err(|error| {
                if requested.is_hsm() {
                    conceal_hsm_rekey_error(error, requested.as_str())
                } else {
                    error
                }
            })? {
        trace!("ReKey: resolved keyset ref '{}' → '{}'", uid, resolved);
        resolved
    } else {
        uid
    };

    // Route HSM-resident keys through the dedicated PKCS#11 rotation path.
    // The general RekeyOperation pipeline is designed for SQL-backed keys and
    // is not applicable to non-extractable HSM key material.
    if ObjectHandle::from(&uid).is_hsm() {
        // The HSM rotation path regenerates the key in place on the HSM: it cannot apply
        // an Offset, desired Attributes or Protection Storage Masks.
        if request.offset.is_some()
            || request.attributes.is_some()
            || request.protection_storage_masks.is_some()
        {
            return Err(KmsError::Kmip21Error(
                ErrorReason::Feature_Not_Supported,
                "ReKey: Offset, Attributes and Protection Storage Masks are not supported for \
                 HSM-resident keys"
                    .to_owned(),
            ));
        }
        return Box::pin(kms.rekey_hsm_symmetric(&uid, owner, pinned))
            .await
            .map_err(|error| conceal_hsm_rekey_error(error, requested.as_str()));
    }

    let request = ReKey {
        unique_identifier: Some(UniqueIdentifier::TextString(uid)),
        ..request
    };
    Box::pin(execute_rekey(
        &SqlSymmetricRekeyer {
            offset: request.offset,
            attributes: request.attributes.clone(),
        },
        kms,
        &request,
        owner,
    ))
    .await
}
