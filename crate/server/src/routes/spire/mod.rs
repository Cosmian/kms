//! SPIRE-compatible API routes.
//!
//! Implements a subset of the auth protocol used by SPIRE/SPIFFE plugins:
//! - Transit engine (`/v1/{transit_mount}/`) — key creation, signing
//! - PKI engine (`/v1/{pki_mount}/`) — sign-intermediate (CSR signing)
//!
//! Authentication is handled by [`crate::middlewares::spire_token_middleware`]
//! which validates `X-Vault-Token` headers against the auth-verifier instance.

pub(crate) mod auth_proxy;
pub(crate) mod error;
pub(crate) mod pki;
pub(crate) mod transit;
pub(crate) mod transit_encryption;

use cosmian_kms_interfaces::UserId;
use cosmian_kms_server_database::reexport::cosmian_kmip::{
    kmip_0::kmip_types::State,
    kmip_2_1::{kmip_attributes::Attributes, kmip_objects::ObjectType},
};

use crate::{
    core::KMS,
    routes::spire::error::{SpireApiError, SpireResult},
};

/// The objects of `object_type` owned by `user` and tagged `tag`: the per-request key lookup of
/// the transit and PKI engines. The type is checked here, not in the Locate filter: a tag-only
/// Locate is served by the tags table, so on SQLite an encrypt or sign never waits for the
/// attribute index rows of keys being created at the same time.
pub(crate) async fn find_owned_tagged(
    kms: &KMS,
    user: &UserId,
    tag: &str,
    object_type: ObjectType,
) -> SpireResult<Vec<(String, State, Attributes)>> {
    let mut filter = Attributes::default();
    filter
        .set_tags(kms.vendor_id(), [tag])
        .map_err(|e| SpireApiError::InternalError(format!("failed to build tag filter: {e}")))?;
    let mut found = kms
        .database
        .find(Some(&filter), None, user, true, kms.vendor_id())
        .await
        .map_err(|e| SpireApiError::InternalError(e.to_string()))?;
    found.retain(|(_, _, attributes)| attributes.object_type == Some(object_type));
    Ok(found)
}
