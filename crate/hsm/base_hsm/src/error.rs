//! Copyright 2024 Cosmian Tech SAS

use cosmian_kms_interfaces::InterfaceError;
use thiserror::Error;

pub type HResult<T> = Result<T, HError>;

#[derive(Error, Debug)]
pub enum HError {
    #[error("{0}")]
    Default(String),

    /// An initialized PKCS#11 operation could not be finalized; discard its session.
    #[error("{0}")]
    OperationCleanup(String),

    /// A message-API init was refused as unsupported before any data was processed, so the
    /// classic API can safely be tried instead.
    #[error("{0}")]
    MessageUnsupported(String),

    /// The key cannot leave the HSM (e.g. `CKA_EXTRACTABLE=false`); reaches the server as a KMIP
    /// `Sensitive` error.
    #[error("{0}")]
    Sensitive(String),

    /// A stateful HSS/LMS key has no one-time signature left (`CKR_KEY_EXHAUSTED`).
    #[error("{0}")]
    KeyExhausted(String),

    /// No object of the slot has this `CKA_ID` or `CKA_LABEL`.
    #[error("Object not found: no HSM object with CKA_ID or CKA_LABEL '{0}'")]
    ObjectNotFound(String),

    #[error("Error loading the library: {0}")]
    LibLoading(#[from] libloading::Error),

    /// The token refused the configured PIN (wrong, locked, expired, ...). Retrying the same PIN
    /// only burns the token's retry counter, so the slot latches this error until restart.
    #[error("{0}")]
    LoginRejected(String),

    #[error("PKCS#11 Error: {0}")]
    Pkcs11(String),

    #[error("HSM Error: {0}")]
    Hsm(String),

    #[error(transparent)]
    TryFromIntError(#[from] std::num::TryFromIntError),
}

impl From<InterfaceError> for HError {
    fn from(e: InterfaceError) -> Self {
        Self::Hsm(e.to_string())
    }
}

impl From<HError> for InterfaceError {
    fn from(e: HError) -> Self {
        match e {
            HError::Sensitive(message) => Self::Sensitive(message),
            HError::KeyExhausted(message) => Self::KeyExhausted(message),
            not_found @ HError::ObjectNotFound(_) => Self::ItemNotFound(not_found.to_string()),
            other => Self::Default(other.to_string()),
        }
    }
}

#[cfg(test)]
mod tests {
    use cosmian_kms_interfaces::InterfaceError;

    use super::HError;

    /// A missing HSM object is a client-visible `ItemNotFound` (HTTP 422) naming the id, not an
    /// opaque server error.
    #[test]
    fn object_not_found_names_the_id_and_is_an_item_not_found() {
        let error = InterfaceError::from(HError::ObjectNotFound("owner".to_owned()));
        assert!(
            matches!(&error, InterfaceError::ItemNotFound(msg) if msg.contains("'owner'")),
            "unexpected error: {error:?}"
        );
    }
}
