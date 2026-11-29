mod checkpoint;
mod file_sink;
mod recovery;
mod store;
mod writer;

const SIZE_CAP_SENTINEL_OPERATION: &str = "audit:size-cap-reached";

/// Operation name of the write-ahead record persisted before each request in fail-closed mode.
pub(crate) const INTENT_OPERATION: &str = "audit:intent";

pub(crate) use checkpoint::{run_audit_checkpoints, validate_signing_key};
pub(crate) use store::AuditStore;
#[cfg(test)]
pub(crate) use store::WriterMsg;
