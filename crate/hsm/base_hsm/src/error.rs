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

    /// No object of the slot has this `CKA_ID` or `CKA_LABEL`.
    #[error("Object not found")]
    ObjectNotFound,

    #[error("Error loading the library: {0}")]
    LibLoading(#[from] libloading::Error),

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
            other => Self::Default(other.to_string()),
        }
    }
}
