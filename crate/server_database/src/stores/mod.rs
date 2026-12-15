#[cfg(feature = "audit-postgres")]
mod audit;
/// Shared startup migration contracts, including the scenario-test target versions.
pub(crate) mod migrate;
#[cfg(feature = "non-fips")]
pub(crate) mod redis;
mod sql;

use std::sync::OnceLock;

#[cfg(feature = "audit-postgres")]
pub use audit::{PgAuditReader, PgAuditSink};
#[cfg(all(test, any(feature = "db-postgres", feature = "audit-postgres")))]
pub(crate) use pgsql_common::{PG_MAX_RETRIES, pg_retry_backoff_ms};
use rawsql::Loader;
#[cfg(all(test, feature = "non-fips"))]
pub(crate) use redis::additional_redis_findex_tests;
#[cfg(feature = "non-fips")]
pub use redis::redis_master_key_from_password;
#[cfg(feature = "non-fips")]
pub(crate) use redis::{REDIS_WITH_FINDEX_MASTER_KEY_LENGTH, RedisWithFindex};
#[cfg(feature = "db-mysql")]
pub(crate) use sql::MySqlPool;
#[cfg(feature = "db-postgres")]
pub(crate) use sql::PgPool;
#[cfg(feature = "db-sqlite")]
pub(crate) use sql::SqlitePool;
#[cfg(all(test, feature = "db-mysql"))]
pub(crate) use sql::get_lock_refused;
#[cfg(any(feature = "db-postgres", feature = "audit-postgres"))]
pub(crate) mod pgsql_common;

#[cfg(any(feature = "db-postgres", feature = "db-sqlite"))]
const PGSQL_FILE_QUERIES: &str = include_str!("sql/query.sql");
#[cfg(feature = "db-mysql")]
const MYSQL_FILE_QUERIES: &str = include_str!("sql/query_mysql.sql");
#[cfg(feature = "db-sqlite")]
const SQLITE_FILE_QUERIES: &str = include_str!("sql/query_sqlite.sql");

/// Parse an embedded SQL bundle once and cache it.
fn load_queries(
    cell: &'static OnceLock<Loader>,
    file: &'static str,
) -> crate::error::DbResult<&'static Loader> {
    if let Some(loader) = cell.get() {
        return Ok(loader);
    }
    let loader = Loader::get_queries_from(file).map_err(|e| {
        crate::error::DbError::DatabaseError(format!("Can't parse the SQL file: {e}"))
    })?;
    Ok(cell.get_or_init(|| loader))
}

#[cfg(any(feature = "db-postgres", feature = "db-sqlite"))]
pub(crate) fn pgsql_queries() -> crate::error::DbResult<&'static Loader> {
    static CELL: OnceLock<Loader> = OnceLock::new();
    load_queries(&CELL, PGSQL_FILE_QUERIES)
}

#[cfg(feature = "db-mysql")]
pub(crate) fn mysql_queries() -> crate::error::DbResult<&'static Loader> {
    static CELL: OnceLock<Loader> = OnceLock::new();
    load_queries(&CELL, MYSQL_FILE_QUERIES)
}

/// SQLite-specific query overrides.  Loaded before `pgsql_queries` so that
/// SQLite-divergent SQL (e.g. JSON functions) takes precedence.
#[cfg(feature = "db-sqlite")]
pub(crate) fn sqlite_queries() -> crate::error::DbResult<&'static Loader> {
    static CELL: OnceLock<Loader> = OnceLock::new();
    load_queries(&CELL, SQLITE_FILE_QUERIES)
}

#[cfg(test)]
mod characterization_tests {
    //! Characterization tests pinning that the embedded SQL bundles parse and expose the queries.

    #[cfg(feature = "db-mysql")]
    use super::mysql_queries;
    #[cfg(any(feature = "db-postgres", feature = "db-sqlite"))]
    use super::pgsql_queries;
    #[cfg(feature = "db-sqlite")]
    use super::sqlite_queries;

    #[test]
    fn characterization_embedded_sql_bundles_parse_and_expose_queries() {
        for name in ["select-parameter", "has-row-objects"] {
            #[cfg(any(feature = "db-postgres", feature = "db-sqlite"))]
            assert_ne!(pgsql_queries().unwrap().get(name).unwrap().trim().len(), 0);
            #[cfg(feature = "db-mysql")]
            assert_ne!(mysql_queries().unwrap().get(name).unwrap().trim().len(), 0);
        }
        #[cfg(feature = "db-sqlite")]
        assert_ne!(
            sqlite_queries()
                .unwrap()
                .get("count-non-destroyed-keys")
                .unwrap()
                .trim()
                .len(),
            0
        );
    }

    #[test]
    fn characterization_embedded_sql_unknown_query_is_absent() {
        #[cfg(any(feature = "db-postgres", feature = "db-sqlite"))]
        assert!(pgsql_queries().unwrap().get("no-such-query").is_none());
        #[cfg(feature = "db-mysql")]
        assert!(mysql_queries().unwrap().get("no-such-query").is_none());
        #[cfg(feature = "db-sqlite")]
        assert!(sqlite_queries().unwrap().get("no-such-query").is_none());
    }
}
