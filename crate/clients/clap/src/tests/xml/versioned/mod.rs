//! Version-specific KMIP response handling via traits.
//!
//! This module consolidates the formerly separate `kmip_1_4/`, `kmip_2_1/`,
//! and `kmip_3_0/` sub-modules into a single place with version-dispatched
//! comparison and artifact extraction. The KMIP 1.x/2.x vectors run from `../kmip.rs`.

mod compare;
mod request;

// KMIP 3.0 test vectors (dedicated server)
mod kmip_3_0;

pub(crate) use compare::compare_versioned_batch_item;
pub(crate) use request::update_cached_artifacts_versioned;
