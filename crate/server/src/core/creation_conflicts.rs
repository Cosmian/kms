//! Publication of the creations that multi-region replication discarded (#1906).
//!
//! In a split brain, two regions can create the same UID independently: automatic rotation names
//! successors deterministically (`<rotate_name>@<generation>`), so two leaders rotating one key
//! create the same successor UID with different key material. Replication keeps one row
//! everywhere, which would make the data encrypted under the other row's key undecryptable.
//!
//! The `PostgreSQL` derive trigger stages the discarded row in `object_creation_conflicts` (see
//! `pgsql_object_state_events.sql`). This module publishes each staged row as a new object built
//! by [`StagedCreationConflict::copy`]: same key material, under the UID of the discarded
//! creation, Deactivated so that it can still decrypt and verify but never protect new data, and
//! out of every name and keyset lookup. Staging is local to the region whose row lost (the
//! staging table is not replicated), so every region runs the publication. Publishing deletes the
//! staged row: the key material then lives in the copy only.

use cosmian_kms_server_database::StagedCreationConflict;
use cosmian_logger::{debug, error, warn};

use crate::{core::KMS, result::KResult};

/// Staged rows published per run; the next run takes the rest.
const PUBLICATION_BATCH: i64 = 100;

/// Publish every staged discarded creation, logging each published copy at error level (the
/// operator must re-encrypt the data that depends on it) and counting it in
/// `kms.region.creation_conflicts.total`. A staged row that another node of the region published
/// since it was listed, or whose copy already exists, is dropped without a log or a count.
///
/// Errors are logged and the row is retried on the next run: the job must not stop the
/// heartbeat loop that runs it.
pub(crate) async fn publish_creation_conflict_copies(kms: &KMS) {
    let staged = match kms
        .database
        .list_unpublished_creation_conflicts(PUBLICATION_BATCH)
        .await
    {
        Ok(staged) => staged,
        Err(e) => {
            warn!("[creation-conflict] failed to list the staged creation conflicts: {e}");
            return;
        }
    };
    for conflict in &staged {
        match publish_one(kms, conflict).await {
            Ok(true) => {
                error!(
                    "[creation-conflict] the UID `{}` was created in two regions with different \
                     content; replication kept one of them. The discarded one is kept as the \
                     Deactivated object `{}`: decrypt the data it protects with this UID, \
                     re-encrypt it, then destroy that object (see multi_region.md)",
                    conflict.object_id, conflict.copy_uid
                );
                if let Some(metrics) = &kms.metrics {
                    metrics.record_creation_conflict();
                }
            }
            Ok(false) => debug!(
                "[creation-conflict] copy `{}` of `{}` already published: nothing written",
                conflict.copy_uid, conflict.object_id
            ),
            Err(e) => warn!(
                "[creation-conflict] failed to publish the copy `{}` of `{}`: {e}",
                conflict.copy_uid, conflict.object_id
            ),
        }
    }
}

async fn publish_one(kms: &KMS, conflict: &StagedCreationConflict) -> KResult<bool> {
    let (object, attributes, state) = conflict.copy(kms.vendor_id())?;
    Ok(kms
        .database
        .publish_creation_conflict_copy(conflict, &object, &attributes, state)
        .await?)
}
