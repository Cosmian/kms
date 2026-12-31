//! Copyright 2024 Cosmian Tech SAS

use thiserror::Error;

pub type InterfaceResult<T> = Result<T, InterfaceError>;

#[derive(Error, Debug)]
pub enum InterfaceError {
    #[error("{0}")]
    Default(String),

    /// Wraps a `std::io::Error` with context, keeping `.kind()` inspectable — unlike
    /// `Default`, which only keeps the rendered message.
    #[error("{context}: {source}")]
    Io {
        context: String,
        #[source]
        source: std::io::Error,
    },

    #[error("Invalid Request: {0}")]
    InvalidRequest(String),

    #[error("Item not found: {0}")]
    ItemNotFound(String),

    #[error("Not Supported: {0}")]
    NotSupported(String),

    #[error("Unauthorized: {0}")]
    Unauthorized(String),

    #[error("HSM Error: {0}")]
    Hsm(String),

    #[error("Database Error: {0}")]
    Db(String),

    /// An object creation request reused an existing unique identifier.
    #[error("Object already exists: {0}")]
    ObjectAlreadyExists(String),

    /// An optimistic-lock check failed: the object was modified concurrently.
    #[error("Conflict: {0}")]
    Conflict(String),

    /// A transient SQL failure (deadlock, serialization failure, lost or refused connection):
    /// retrying with a fresh connection or transaction can succeed. Displays like `Db`.
    #[error("Database Error: Sql error: {0}")]
    Transient(String),

    /// The key cannot leave the HSM in the requested form (e.g. `CKA_EXTRACTABLE=false`): the
    /// server reports it as a KMIP `Sensitive` error.
    #[error("Sensitive: {0}")]
    Sensitive(String),

    /// A stateful hash-based signing key (HSS/LMS) has no one-time key left
    /// (`CKA_HSS_KEYS_REMAINING = 0` or `CKR_KEY_EXHAUSTED`): the server reports it as a KMIP
    /// `Permission_Denied` error, as for exhausted Usage Limits.
    #[error("Key exhausted: {0}")]
    KeyExhausted(String),
}

impl InterfaceError {
    /// `true` when retrying the operation on a fresh connection or transaction can succeed.
    #[must_use]
    pub const fn is_transient(&self) -> bool {
        matches!(self, Self::Transient(_))
    }
}
