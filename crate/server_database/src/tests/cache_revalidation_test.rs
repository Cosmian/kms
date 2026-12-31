//! Cross-node revalidation of the object cache (#1954): a cached object whose stored content
//! another node rewrote, keeping its state, is refetched after the revalidation interval, while
//! an untouched entry keeps being served from the cache.

use std::{
    collections::{HashMap, HashSet},
    num::NonZeroUsize,
    sync::Arc,
    time::Duration,
};

use cosmian_kmip::kmip_2_1::{
    extra::VENDOR_ID_COSMIAN, kmip_attributes::Attributes, kmip_objects::Object,
    kmip_types::CryptographicAlgorithm, requests::create_symmetric_key_kmip_object,
};
use cosmian_kms_interfaces::{ObjectWithMetadata, UserId};
use url::Url;
use uuid::Uuid;

use crate::{
    CacheParams, Database, MainDbParams,
    core::DEFAULT_REVALIDATION_INTERVAL,
    error::{DbError, DbResult},
    stores::PgPool,
};

/// An AES key whose 32 bytes of key material are all `byte`.
pub(super) fn aes_key(byte: u8) -> DbResult<Object> {
    create_symmetric_key_kmip_object(
        VENDOR_ID_COSMIAN,
        &[byte; 32],
        &Attributes {
            cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
            ..Default::default()
        },
    )
    .map_err(|e| DbError::DatabaseError(e.to_string()))
}

/// The first byte of the key material, which tells the test keys apart.
pub(super) fn key_byte(owm: &ObjectWithMetadata) -> DbResult<u8> {
    let bytes = owm
        .object()
        .key_block()
        .map_err(|e| DbError::DatabaseError(e.to_string()))?
        .key_bytes()
        .map_err(|e| DbError::DatabaseError(e.to_string()))?;
    bytes
        .first()
        .copied()
        .ok_or_else(|| DbError::DatabaseError("empty key material".to_owned()))
}

/// Two `Database` instances on one store, each with its own object cache: two KMS nodes.
pub(super) async fn two_nodes(params: &MainDbParams) -> DbResult<(Database, Database)> {
    let node = || async {
        Database::instantiate(
            params,
            false,
            HashMap::new(),
            CacheParams {
                max_age: Duration::from_mins(15),
                max_size: NonZeroUsize::new(100)
                    .ok_or_else(|| DbError::DatabaseError("zero cache size".to_owned()))?,
                max_ttl: None,
                disabled: false,
            },
            None,
            None,
        )
        .await
    };
    Ok((node().await?, node().await?))
}

/// Node B's cached read of `uid`, after the revalidation interval has elapsed.
pub(super) async fn read_after_interval(
    node: &Database,
    uid: &str,
) -> DbResult<Option<Arc<ObjectWithMetadata>>> {
    tokio::time::sleep(DEFAULT_REVALIDATION_INTERVAL).await;
    node.retrieve_object_arc(uid).await
}

/// The checks every SQL store passes: a content rewrite is seen, an untouched entry stays cached,
/// a deleted row is no longer served.
pub(super) async fn cache_content_revalidation_test(params: &MainDbParams) -> DbResult<()> {
    let (node_a, node_b) = two_nodes(params).await?;
    let owner = UserId::from("cache_revalidation_test_user");
    let key = aes_key(0)?;
    let attributes = key
        .attributes()
        .map_err(|e| DbError::DatabaseError(e.to_string()))?
        .clone();

    // Positive: node A replaces the key material, the state and attributes stay the same.
    let uid = node_a
        .create(None, &owner, &key, &attributes, &HashSet::new(), "")
        .await?;
    let warm = node_b
        .retrieve_object_arc(&uid)
        .await?
        .ok_or_else(|| DbError::DatabaseError("a: key missing on node B".to_owned()))?;
    if key_byte(&warm)? != 0 {
        return Err(DbError::DatabaseError(
            "a: unexpected initial key".to_owned(),
        ));
    }
    node_a
        .update_object(&uid, &aes_key(1)?, &attributes, None)
        .await?;
    let after = read_after_interval(&node_b, &uid)
        .await?
        .ok_or_else(|| DbError::DatabaseError("a: key missing after rewrite".to_owned()))?;
    if after.state() != warm.state() {
        return Err(DbError::DatabaseError(
            "a: the rewrite was expected to keep the state".to_owned(),
        ));
    }
    if key_byte(&after)? != 1 {
        return Err(DbError::DatabaseError(
            "a: node B still serves the content node A replaced".to_owned(),
        ));
    }

    // Negative: nothing rewrote the row, so the revalidated entry is the cached one (no refetch).
    let again = read_after_interval(&node_b, &uid)
        .await?
        .ok_or_else(|| DbError::DatabaseError("b: key missing".to_owned()))?;
    if !Arc::ptr_eq(&after, &again) {
        return Err(DbError::DatabaseError(
            "b: an unchanged entry was refetched instead of served from the cache".to_owned(),
        ));
    }

    // Edge: the row is deleted by node A, node B no longer serves it.
    node_a.delete(&uid).await?;
    if read_after_interval(&node_b, &uid).await?.is_some() {
        return Err(DbError::DatabaseError(
            "c: node B still serves an object node A deleted".to_owned(),
        ));
    }
    Ok(())
}

#[tokio::test]
async fn test_db_sqlite_cache_content_revalidation() -> DbResult<()> {
    let dir = tempfile::TempDir::new()?;
    cache_content_revalidation_test(&MainDbParams::Sqlite(dir.path().to_path_buf(), None)).await
}

/// Runs in a private database: the other PostgreSQL tests clear the shared one (`get_pgsql`),
/// which would remove this test's object during its revalidation waits.
#[ignore = "Requires a running PostgreSQL instance"]
#[tokio::test]
async fn test_db_postgresql_cache_content_revalidation() -> DbResult<()> {
    let admin_url = super::pgsql_url();
    let database = format!("kms_cache_{}", Uuid::new_v4().simple());
    super::sql_migration_tests::postgres_client(admin_url)
        .await?
        .batch_execute(&format!("CREATE DATABASE {database}"))
        .await?;
    let mut url = Url::parse(admin_url)
        .map_err(|e| DbError::DatabaseError(format!("invalid PostgreSQL URL: {e}")))?;
    url.set_path(&format!("/{database}"));
    let url = url.to_string();

    let result = async {
        cache_content_revalidation_test(&MainDbParams::Postgres(url.clone(), None)).await?;
        replicated_rewrite_with_same_version_test(&url).await
    }
    .await;

    let dropped = super::sql_migration_tests::postgres_client(admin_url)
        .await?
        .batch_execute(&format!("DROP DATABASE {database} WITH (FORCE)"))
        .await
        .map_err(DbError::from);
    result.and(dropped)
}

/// Edge, PostgreSQL only: a replicated rewrite carries the row's `version` from the other region,
/// which can equal the version node B cached; the `written_at` stamp still tells them apart.
async fn replicated_rewrite_with_same_version_test(url: &str) -> DbResult<()> {
    let (node_a, node_b) = two_nodes(&MainDbParams::Postgres(url.to_owned(), None)).await?;
    let pg = PgPool::instantiate(url, false, None).await?;
    let owner = UserId::from("cache_revalidation_test_user");
    let key = aes_key(0)?;
    let attributes = key
        .attributes()
        .map_err(|e| DbError::DatabaseError(e.to_string()))?
        .clone();
    let uid = node_a
        .create(None, &owner, &key, &attributes, &HashSet::new(), "")
        .await?;
    let warm = node_b
        .retrieve_object_arc(&uid)
        .await?
        .ok_or_else(|| DbError::DatabaseError("d: key missing on node B".to_owned()))?;
    let version_before = warm.version();

    let replacement = serde_json::to_string(&aes_key(2)?)?;
    super::exec_as_replica(
        &pg,
        "UPDATE objects SET object=$1, \
         written_at = COALESCE(written_at, clock_timestamp()) + interval '1 millisecond' \
         WHERE id=$2",
        &[&replacement, &uid],
    )
    .await?;

    let after = read_after_interval(&node_b, &uid)
        .await?
        .ok_or_else(|| DbError::DatabaseError("d: key missing after rewrite".to_owned()))?;
    if after.version() != version_before {
        return Err(DbError::DatabaseError(
            "d: the replicated rewrite was expected to keep the version".to_owned(),
        ));
    }
    if key_byte(&after)? != 2 {
        return Err(DbError::DatabaseError(
            "d: node B still serves the content replaced with the same version".to_owned(),
        ));
    }
    Ok(())
}
