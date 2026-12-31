use std::array::TryFromSliceError;

#[cfg(feature = "non-fips")]
use cosmian_findex::Error as FindexError;
use cosmian_kmip::{
    KmipError, kmip_0::kmip_types::ErrorReason, kmip_1_4::kmip_types::ResultReason,
};
use cosmian_kms_crypto::{CryptoError, reexport::cosmian_crypto_core::CryptoCoreError};
use cosmian_kms_interfaces::InterfaceError;
use cosmian_logger::reexport::tracing;
#[cfg(feature = "non-fips")]
use cosmian_sse_memories::{ADDRESS_LENGTH, Address, RedisMemoryError};
use deadpool_postgres::PoolError;
use thiserror::Error;
use tokio_postgres::error::SqlState;

use crate::DbError::CryptographicError;

// Each error type must have a corresponding HTTP status code (see `kmip_endpoint.rs`)
#[derive(Error, Debug)]
pub enum DbError {
    // Error related to X509 Certificate
    #[error("Certificate error: {0}")]
    Certificate(String),

    // Any actions of the user that is not allowed
    #[error("REST client connection error: {0}")]
    ClientConnectionError(String),

    // Most conversion errors (UUID, UTF-8, ...). Refer to ['ConversionError'].
    #[error("Conversion Error: {0}")]
    ConversionError(#[from] ConversionDbError),

    // A failure originating from one of the cryptographic algorithms
    #[error("Cryptographic error: {0}")]
    CryptographicError(String),

    // Any errors related to a bad behavior of the DB but not related to the user input
    #[error("Database Error: {0}")]
    DatabaseError(String),

    // Default error
    #[error("{0}")]
    Default(String),

    // When a user requests something, which is nonsense
    #[error("Inconsistent operation: {0}")]
    InconsistentOperation(String),

    // An optimistic-lock check failed: the object was modified concurrently
    #[error("Conflict: {0}")]
    Conflict(String),

    // Missing arguments in the request
    #[error("Invalid Request: {0}")]
    InvalidRequest(String),

    // When a user requests an item which does not exist
    #[error("Item not found: {0}")]
    ItemNotFound(String),

    // Any errors on KMIP format due to mistake of the user
    #[error("{0}: {1}")]
    Kmip14Error(ResultReason, String),

    // Any errors on KMIP format due to mistake of the user
    #[error("{0}: {1}")]
    Kmip21Error(ErrorReason, String),

    // When a user requests something not supported by the server
    #[error("Not Supported: {0}")]
    NotSupported(String),

    #[error("Proteccio error: {0}")]
    Proteccio(String),

    #[cfg(feature = "non-fips")]
    #[error("Redis Error: {0}")]
    Redis(#[from] redis::RedisError),

    // When a user requests an endpoint which does not exist
    #[error("Route not supported: {0}")]
    RouteNotFound(String),

    // Any errors related to a bad behavior of the server but not related to the user input
    #[error("Unexpected server error: {0}")]
    ServerError(String),

    #[error("Ext. store error: {0}")]
    Store(String),

    // Any actions of the user which is not allowed
    #[error("Access denied: {0}")]
    Unauthorized(String),

    // When a user requests with protection masks arg.
    #[error("This KMIP server does not yet support protection masks")]
    UnsupportedProtectionMasks,

    #[error("Invalid URL: {0}")]
    UrlError(String),

    // SQL database errors (PostgreSQL, MySQL, SQLite)
    #[error("Sql error: {0}")]
    SqlError(String),

    // A transient PostgreSQL failure (deadlock, serialization failure, lost or refused
    // connection): retrying on a fresh connection or transaction can succeed.
    // See `InterfaceError::Transient`.
    #[error("Sql error: {0}")]
    Transient(String),

    // When a the UnwrappedCache (LRU cache) returns an error
    #[error("Unwrapped cache error: {0}")]
    UnwrappedCache(String),

    // When the Findex's algorithm returns a non-memory related error
    #[cfg(feature = "non-fips")]
    #[error("Findex internal error: {0}")]
    Findex(#[from] FindexError<Address<ADDRESS_LENGTH>>),

    // Error related to the Redis-Memory (used underneath Findex)
    #[cfg(feature = "non-fips")]
    #[error("Redis-Memory error: {0}")]
    RedisMemory(#[from] RedisMemoryError),

    #[error("Crypto-core error: {0}")]
    CryptoCoreError(#[from] CryptoCoreError),
}

impl DbError {
    /// `true` when the failure is transient and the operation may be retried.
    pub(crate) const fn is_transient(&self) -> bool {
        matches!(self, Self::Transient(_))
    }
}

/// SQLSTATEs that a retry on a fresh connection or transaction can cure: deadlock,
/// serialization failure, and the connection failures seen during a failover or restart.
const TRANSIENT_SQLSTATES: [SqlState; 9] = [
    SqlState::T_R_DEADLOCK_DETECTED,
    SqlState::T_R_SERIALIZATION_FAILURE,
    SqlState::SQLCLIENT_UNABLE_TO_ESTABLISH_SQLCONNECTION,
    SqlState::CONNECTION_DOES_NOT_EXIST,
    SqlState::SQLSERVER_REJECTED_ESTABLISHMENT_OF_SQLCONNECTION,
    SqlState::CONNECTION_FAILURE,
    SqlState::ADMIN_SHUTDOWN,
    SqlState::CRASH_SHUTDOWN,
    SqlState::CANNOT_CONNECT_NOW,
];

/// Whether `e` is a transient failure: a transient SQLSTATE, a closed connection, or a
/// refused/reset/broken socket anywhere in the error's source chain.
fn is_transient_pg_error(e: &tokio_postgres::Error) -> bool {
    e.code()
        .is_some_and(|code| TRANSIENT_SQLSTATES.contains(code))
        || e.is_closed()
        || std::iter::successors(std::error::Error::source(e), |s| s.source())
            .filter_map(|s| s.downcast_ref::<std::io::Error>())
            .any(|io| {
                matches!(
                    io.kind(),
                    std::io::ErrorKind::ConnectionRefused
                        | std::io::ErrorKind::ConnectionReset
                        | std::io::ErrorKind::BrokenPipe
                )
            })
}

#[derive(Error, Debug)]
pub enum ConversionDbError {
    #[error("UUID conversion error: {0}")]
    Uuid(#[from] uuid::Error),

    #[error("UTF-8 conversion error: {0}")]
    FromUtf8(#[from] std::string::FromUtf8Error),

    #[error("TryFromIntError conversion error: {0}")]
    TryFromInt(#[from] std::num::TryFromIntError),

    #[error("TryFromSliceError conversion error: {0}")]
    TryFromSlice(#[from] TryFromSliceError),

    #[error("JSON serialization error: {0}")]
    SerdeJson(#[from] serde_json::Error),

    #[error("Conversion error: {0}")]
    Other(String),
}

impl From<uuid::Error> for DbError {
    fn from(e: uuid::Error) -> Self {
        Self::ConversionError(ConversionDbError::Uuid(e))
    }
}

impl From<std::string::FromUtf8Error> for DbError {
    fn from(e: std::string::FromUtf8Error) -> Self {
        Self::ConversionError(ConversionDbError::FromUtf8(e))
    }
}

impl From<std::num::TryFromIntError> for DbError {
    fn from(e: std::num::TryFromIntError) -> Self {
        Self::ConversionError(ConversionDbError::TryFromInt(e))
    }
}

impl From<TryFromSliceError> for DbError {
    fn from(e: TryFromSliceError) -> Self {
        Self::ConversionError(ConversionDbError::TryFromSlice(e))
    }
}

impl From<String> for ConversionDbError {
    fn from(e: String) -> Self {
        Self::Other(e)
    }
}

impl From<std::io::Error> for DbError {
    fn from(e: std::io::Error) -> Self {
        Self::ServerError(e.to_string())
    }
}

// SQL driver error conversions (sqlx-free)
impl From<rusqlite::Error> for DbError {
    fn from(e: rusqlite::Error) -> Self {
        let msg = e.to_string();
        // Some SQLite API misuses surface as "Query is not read-only"; in our context, this
        // most commonly happens on duplicate imports. Map to a clearer, user-facing message.
        if msg.contains("Query is not read-only") {
            Self::Kmip21Error(
                ErrorReason::Object_Already_Exists,
                "one or more objects already exist".to_owned(),
            )
        } else {
            Self::SqlError(msg)
        }
    }
}

impl From<tokio_postgres::Error> for DbError {
    fn from(e: tokio_postgres::Error) -> Self {
        let transient = is_transient_pg_error(&e);
        let message = if let Some(db_err) = e.as_db_error() {
            // Normalize common constraint violations to user-friendly messages
            if *db_err.code() == SqlState::UNIQUE_VIOLATION {
                return Self::Kmip21Error(
                    ErrorReason::Object_Already_Exists,
                    "one or more objects already exist".to_owned(),
                );
            }
            // Display collapses this to "db error"; keep the SQLSTATE, but log the message
            // (may name tables/constraints) instead of returning it, since `SqlError` can
            // reach the client.
            tracing::debug!(code = %db_err.code().code(), message = %db_err.message(), "PostgreSQL error");
            db_err.code().code().to_owned()
        } else {
            e.to_string()
        };
        if transient {
            Self::Transient(message)
        } else {
            Self::SqlError(message)
        }
    }
}

impl From<deadpool_postgres::PoolError> for DbError {
    fn from(e: deadpool_postgres::PoolError) -> Self {
        if matches!(&e, PoolError::Backend(pg) if is_transient_pg_error(pg)) {
            Self::Transient(e.to_string())
        } else {
            Self::SqlError(e.to_string())
        }
    }
}

impl From<mysql_async::Error> for DbError {
    fn from(e: mysql_async::Error) -> Self {
        match e {
            mysql_async::Error::Server(ref se) => {
                // 1062 ER_DUP_ENTRY: Duplicate entry for key (unique/primary key violation)
                if se.code == 1062 {
                    return Self::Kmip21Error(
                        ErrorReason::Object_Already_Exists,
                        "one or more objects already exist".to_owned(),
                    );
                }
                Self::SqlError(se.to_string())
            }
            other => Self::SqlError(other.to_string()),
        }
    }
}

impl From<serde_json::Error> for DbError {
    fn from(e: serde_json::Error) -> Self {
        Self::InvalidRequest(e.to_string())
    }
}

impl From<mysql_async::UrlError> for DbError {
    fn from(e: mysql_async::UrlError) -> Self {
        Self::UrlError(e.to_string())
    }
}

impl From<strum::ParseError> for DbError {
    fn from(e: strum::ParseError) -> Self {
        Self::ConversionError(ConversionDbError::Other(e.to_string()))
    }
}

impl From<tracing::dispatcher::SetGlobalDefaultError> for DbError {
    fn from(e: tracing::dispatcher::SetGlobalDefaultError) -> Self {
        Self::ServerError(e.to_string())
    }
}

impl From<InterfaceError> for DbError {
    fn from(value: InterfaceError) -> Self {
        match value {
            InterfaceError::Db(s) => Self::Store(s),
            InterfaceError::ItemNotFound(s) => Self::ItemNotFound(s),
            InterfaceError::ObjectAlreadyExists(s) => {
                Self::Kmip21Error(ErrorReason::Object_Already_Exists, s)
            }
            InterfaceError::Unauthorized(s) => Self::Unauthorized(s),
            InterfaceError::InvalidRequest(s) => Self::InvalidRequest(s),
            InterfaceError::Conflict(s) => Self::Conflict(s),
            InterfaceError::Transient(s) => Self::Transient(s),
            InterfaceError::NotSupported(s) => Self::NotSupported(s),
            InterfaceError::Sensitive(s) => Self::Kmip21Error(ErrorReason::Sensitive, s),
            InterfaceError::KeyExhausted(s) => Self::Kmip21Error(ErrorReason::Permission_Denied, s),
            x @ (InterfaceError::Default(_)
            | InterfaceError::Hsm(_)
            | InterfaceError::Io { .. }) => Self::Store(x.to_string()),
        }
    }
}

impl From<CryptoError> for DbError {
    fn from(e: CryptoError) -> Self {
        match e {
            CryptoError::Kmip(s) => Self::Kmip21Error(ErrorReason::Codec_Error, s),
            CryptoError::BadCryptographicParameters(s) => {
                Self::Kmip21Error(ErrorReason::Bad_Cryptographic_Parameters, s)
            }
            CryptoError::InvalidSize(s)
            | CryptoError::InvalidTag(s)
            | CryptoError::Derivation(s)
            | CryptoError::IndexingSlicing(s) => Self::InvalidRequest(s),
            CryptoError::ObjectNotFound(s) => Self::ItemNotFound(s),
            CryptoError::ConversionError(e)
            | CryptoError::Default(e)
            | CryptoError::NotSupported(e)
            | CryptoError::OpenSSL(e) => CryptographicError(e),
            CryptoError::Io(e) => CryptographicError(e.to_string()),
            CryptoError::SerdeJsonError(e) => CryptographicError(e.to_string()),
            #[cfg(feature = "non-fips")]
            CryptoError::Covercrypt(e) => CryptographicError(e.to_string()),
            #[cfg(feature = "non-fips")]
            CryptoError::OpenPgpFormat(e) => CryptographicError(e.to_string()),
            CryptoError::TryFromSliceError(e) => CryptographicError(e.to_string()),
        }
    }
}

impl From<KmipError> for DbError {
    fn from(e: KmipError) -> Self {
        match e {
            KmipError::InvalidKmip21Value(r, s)
            | KmipError::InvalidKmip21Object(r, s)
            | KmipError::Kmip21(r, s) => Self::Kmip21Error(r, s),
            KmipError::Kmip21NotSupported(_, s)
            | KmipError::NotSupported(s)
            | KmipError::Default(s)
            | KmipError::InvalidSize(s)
            | KmipError::InvalidTag(s)
            | KmipError::Derivation(s)
            | KmipError::ConversionError(s)
            | KmipError::IndexingSlicing(s)
            | KmipError::ObjectNotFound(s) => Self::NotSupported(s),
            KmipError::TryFromSliceError(e) => {
                Self::ConversionError(ConversionDbError::TryFromSlice(e))
            }
            KmipError::RegexError(s) => Self::Default(s.to_string()),
            KmipError::SerdeJsonError(e) => Self::ConversionError(ConversionDbError::SerdeJson(e)),
            KmipError::Deserialization(e) | KmipError::Serialization(e) => {
                Self::Kmip21Error(ErrorReason::Codec_Error, e)
            }
            KmipError::DeserializationSize(expected, actual) => Self::Kmip21Error(
                ErrorReason::Codec_Error,
                format!("Deserialization: invalid size: {actual}, expected: {expected}"),
            ),
            KmipError::InvalidKmip14Value(result_reason, e)
            | KmipError::InvalidKmip14Object(result_reason, e)
            | KmipError::Kmip14(result_reason, e) => Self::Kmip14Error(result_reason, e),
        }
    }
}

impl From<DbError> for InterfaceError {
    fn from(value: DbError) -> Self {
        match value {
            DbError::Kmip21Error(ErrorReason::Object_Already_Exists, msg) => {
                Self::ObjectAlreadyExists(msg)
            }
            DbError::Unauthorized(msg) => Self::Unauthorized(msg),
            DbError::InvalidRequest(msg) => Self::InvalidRequest(msg),
            DbError::NotSupported(msg) => Self::NotSupported(msg),
            DbError::Conflict(msg) => Self::Conflict(msg),
            DbError::Transient(msg) => Self::Transient(msg),
            other => Self::Db(other.to_string()),
        }
    }
}

#[cfg(test)]
#[expect(
    clippy::panic_in_result_fn,
    reason = "Result-returning tests assert with assert!/assert_eq!"
)]
mod characterization_tests {
    use cosmian_kms_interfaces::InterfaceError;
    use deadpool_postgres::PoolError;

    use super::DbError;
    use crate::stores::{PG_MAX_RETRIES, pg_retry_backoff_ms};

    /// Whether the retry loops of `pgsql.rs` treat `e` as transient, from both the `DbError`
    /// and the `InterfaceError` it is converted to.
    fn retryable(e: DbError) -> bool {
        let db = e.is_transient();
        assert_eq!(db, InterfaceError::from(e).is_transient());
        db
    }

    #[test]
    fn backoff_doubles_up_to_the_retry_cap() {
        let delays: Vec<u64> = (0..=PG_MAX_RETRIES).map(pg_retry_backoff_ms).collect();
        assert_eq!(delays, [50, 100, 200, 400, 800, 1600, 3200]);
    }

    /// A refused connection reaches the retry loops through `pool.get()`. The driver error
    /// displays as "error connecting to server" without its `io::Error` cause, which the old
    /// text-based classifier missed; the typed classification reads the cause.
    #[tokio::test]
    async fn refused_connection_is_retryable() -> Result<(), Box<dyn std::error::Error>> {
        let cfg = deadpool_postgres::Config {
            url: Some("postgresql://kms:kms@127.0.0.1:1/kms".to_owned()),
            ..Default::default()
        };
        let pool = cfg.create_pool(
            Some(deadpool_postgres::Runtime::Tokio1),
            tokio_postgres::NoTls,
        )?;
        let Err(pool_err) = pool.get().await else {
            return Err("a connection to 127.0.0.1:1 must be refused".into());
        };
        assert!(retryable(DbError::from(pool_err)));
        let Err(PoolError::Backend(pg)) = pool.get().await else {
            return Err("expected PoolError::Backend".into());
        };
        assert!(retryable(DbError::from(pg)));
        Ok(())
    }

    #[ignore = "Requires a running PostgreSQL instance"]
    #[tokio::test]
    async fn transient_and_permanent_sqlstates() -> Result<(), Box<dyn std::error::Error>> {
        let url =
            option_env!("KMS_POSTGRES_URL").unwrap_or("postgresql://kms:kms@127.0.0.1:5432/kms");
        let (client, connection) = tokio_postgres::connect(url, tokio_postgres::NoTls).await?;
        tokio::spawn(connection);
        for (code, expected) in [
            ("40P01", true),
            ("40001", true),
            ("08001", true),
            ("08003", true),
            ("08004", true),
            ("08006", true),
            ("57P01", true),
            ("57P02", true),
            ("57P03", true),
            ("42601", false),
            ("22012", false),
            ("23505", false),
        ] {
            let Err(err) = client
                .batch_execute(&format!(
                    "DO $$ BEGIN RAISE EXCEPTION 'x' USING ERRCODE = '{code}'; END $$;"
                ))
                .await
            else {
                return Err(format!("SQLSTATE {code} must raise an error").into());
            };
            assert_eq!(retryable(DbError::from(err)), expected, "SQLSTATE {code}");
        }
        Ok(())
    }

    #[ignore = "Requires a running PostgreSQL instance"]
    #[tokio::test]
    async fn terminated_backend_is_retryable() -> Result<(), Box<dyn std::error::Error>> {
        let url =
            option_env!("KMS_POSTGRES_URL").unwrap_or("postgresql://kms:kms@127.0.0.1:5432/kms");
        let (client, connection) = tokio_postgres::connect(url, tokio_postgres::NoTls).await?;
        tokio::spawn(connection);
        let first = client
            .batch_execute("SELECT pg_terminate_backend(pg_backend_pid())")
            .await;
        let second = client.batch_execute("SELECT 1").await;
        let mut errors = 0;
        for result in [first, second] {
            if let Err(err) = result {
                errors += 1;
                assert!(retryable(DbError::from(err)));
            }
        }
        assert!(errors > 0, "the terminated session must report an error");
        Ok(())
    }
}
