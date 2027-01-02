use std::path::Path;

use cosmian_logger::{log_init, reexport::tracing};
use tempfile::TempDir;

use self::{
    database_tests::{crud, get_or_insert_parameter, tx_and_list, upsert},
    domain_migration_test::{
        atomic_operations_stamp_domain, mysql_domain_column_upgrade, pgsql_domain_column_upgrade,
        sqlite_domain_column_upgrade,
    },
    find_attributes_test::find_attributes,
    json_access_test::json_access,
    locate_index_test::{
        attribute_index_reconcile_test, concurrent_creates_are_all_located, locate_each_attribute,
        locate_index,
    },
    owner_test::owner,
    permissions_test::permissions,
    tagging_tests::tags,
};
#[cfg(feature = "non-fips")]
use crate::stores::RedisWithFindex;
#[cfg(feature = "non-fips")]
use crate::stores::additional_redis_findex_tests::{
    issue_940_repro::test_issue_940, test_active_key_count_counter,
    test_certificate_serial_tag_backfill, test_corner_case, test_live_count_counter,
    test_object_domain, test_objects_db, test_permissions_db, test_protected_parameters,
    test_wrapped_by_backfill,
};
use crate::{
    error::{DbError, DbResult},
    stores::{MySqlPool, PgPool, SqlitePool},
    tests::{
        database_tests::{
            atomic, block_cipher_mode_migration_after_json_deserialization, compare_and_swap_test,
            count_non_destroyed_keys_test, create_duplicate_uid_test, derivation_reservations_test,
            event_notifications_test, find_all_uses_stored_tags_test, find_due_for_rotation_test,
            find_with_options_test, gcm_invocations_orphan_purge_test, gcm_invocations_test,
            key_inventory_test, lifecycle_state_contract_test, ui_session_revocation_test,
            update_if_version_test, wrapping_key_link_test,
        },
        list_uids_for_tags_test::list_uids_for_tags_test,
    },
};

mod database_tests;
mod domain_migration_test;
mod find_attributes_test;
mod json_access_test;
mod list_uids_for_tags_test;
mod locate_index_test;
mod owner_test;
mod permissions_test;
#[cfg(feature = "non-fips")]
mod redis_kdf_salt_tests;
#[cfg(feature = "non-fips")]
mod redis_migration_tests;
mod sql_migration_tests;
mod sqlite_migration_tests;
mod tagging_tests;

#[cfg(feature = "non-fips")]
pub(crate) fn get_redis_url() -> String {
    std::env::var("REDIS_HOST").map_or_else(
        |_| "redis://localhost:6379".to_owned(),
        |var_env| format!("redis://{var_env}:6379"),
    )
}

async fn get_sqlite(db_file: &Path) -> DbResult<SqlitePool> {
    SqlitePool::instantiate(db_file, true, None).await
}

fn pgsql_url() -> &'static str {
    option_env!("KMS_POSTGRES_URL").unwrap_or("postgresql://kms:kms@127.0.0.1:5432/kms")
}

// To run local tests with a Postgres in Docker, run
// docker run --name postgres -e POSTGRES_USER=kms -e POSTGRES_PASSWORD=kms -e POSTGRES_DB=kms -p 5432:5432  -d postgres
async fn get_pgsql() -> DbResult<PgPool> {
    let pg = PgPool::instantiate(pgsql_url(), true, None).await?;
    Ok(pg)
}

fn mysql_url() -> &'static str {
    option_env!("KMS_MYSQL_URL").unwrap_or("mysql://kms:kms@localhost:3306/kms")
}

// To run local tests with a MariaDB in Docker, run
// docker run --name mariadb --env MARIADB_DATABASE=kms  --env MARIADB_USER=kms --env MARIADB_PASSWORD=kms --env MARIADB_ROOT_PASSWORD=cosmian -p 3306:3306 -d mariadb
// docker run --name mysql --env MYSQL_DATABASE=kms  --env MYSQL_USER=kms --env MYSQL_PASSWORD=kms --env MYSQL_ROOT_PASSWORD=cosmian -p 3306:3306 -d mysql:8.0.42
async fn get_mysql() -> DbResult<MySqlPool> {
    let my_sql = MySqlPool::instantiate(mysql_url(), true, None).await?;
    Ok(my_sql)
}

// To run local tests with a Redis in Docker (and local storage - needed for transactions), run
// docker run --name redis -p 6379:6379 -d redis redis-server --save 60 1 --loglevel verbose
#[cfg(feature = "non-fips")]
async fn get_redis_with_findex() -> DbResult<RedisWithFindex> {
    use cosmian_kms_crypto::{crypto::KmsRng, reexport::cosmian_crypto_core::Secret};

    use crate::stores::REDIS_WITH_FINDEX_MASTER_KEY_LENGTH;
    let mut rng = KmsRng::new().seeded_csrng()?;

    let redis_url = get_redis_url();
    let redis_url = option_env!("KMS_REDIS_URL").unwrap_or(&redis_url);
    let master_key = Secret::<REDIS_WITH_FINDEX_MASTER_KEY_LENGTH>::random(&mut rng);
    let redis_findex = RedisWithFindex::instantiate(redis_url, master_key, true).await?;
    Ok(redis_findex)
}

/// Same Redis as `get_redis_with_findex` but with a fixed master key, so a second instance can
/// reopen the database written by the first one.
#[cfg(feature = "non-fips")]
async fn get_redis_fixed_key(clear_database: bool) -> DbResult<RedisWithFindex> {
    use cosmian_kms_crypto::reexport::cosmian_crypto_core::Secret;

    use crate::stores::REDIS_WITH_FINDEX_MASTER_KEY_LENGTH;
    let redis_url = get_redis_url();
    let redis_url = option_env!("KMS_REDIS_URL").unwrap_or(&redis_url);
    let master_key = Secret::<REDIS_WITH_FINDEX_MASTER_KEY_LENGTH>::from_unprotected_bytes(
        &mut [7_u8; REDIS_WITH_FINDEX_MASTER_KEY_LENGTH],
    );
    RedisWithFindex::instantiate(redis_url, master_key, clear_database).await
}

#[ignore = "Requires a running Redis instance"]
#[cfg(feature = "non-fips")]
#[tokio::test]
pub(crate) async fn test_db_redis_with_findex() -> DbResult<()> {
    log_init(option_env!("RUST_LOG"));
    test_objects_db().await?;
    test_object_domain().await?;
    test_permissions_db().await?;
    test_corner_case().await?;
    test_live_count_counter().await?;
    test_active_key_count_counter().await?;
    test_wrapped_by_backfill().await?;
    test_certificate_serial_tag_backfill().await?;
    Box::pin(test_issue_940()).await?;
    test_protected_parameters().await?;
    Box::pin(json_access(&get_redis_with_findex().await?)).await?;
    atomic_operations_stamp_domain(&get_redis_with_findex().await?).await?;
    Box::pin(find_attributes(&get_redis_with_findex().await?)).await?;
    locate_index(&get_redis_with_findex().await?).await?;
    locate_each_attribute(&get_redis_with_findex().await?).await?;
    concurrent_creates_are_all_located(&get_redis_with_findex().await?).await?;
    owner(&get_redis_with_findex().await?).await?;
    permissions(&get_redis_with_findex().await?).await?;
    Box::pin(tags(&get_redis_with_findex().await?, false)).await?;
    tx_and_list(&get_redis_with_findex().await?).await?;
    Box::pin(atomic(&get_redis_with_findex().await?)).await?;
    Box::pin(compare_and_swap_test(&get_redis_with_findex().await?)).await?;
    upsert(&get_redis_with_findex().await?).await?;
    crud(&get_redis_with_findex().await?).await?;
    get_or_insert_parameter(&get_redis_with_findex().await?).await?;
    list_uids_for_tags_test(&get_redis_with_findex().await?).await?;
    block_cipher_mode_migration_after_json_deserialization(&get_redis_with_findex().await?).await?;
    find_due_for_rotation_test(&get_redis_with_findex().await?).await?;
    key_inventory_test(&get_redis_with_findex().await?).await?;
    find_with_options_test(&get_redis_with_findex().await?).await?;
    find_all_uses_stored_tags_test(&get_redis_with_findex().await?).await?;
    Box::pin(wrapping_key_link_test(&get_redis_with_findex().await?)).await?;
    Box::pin(update_if_version_test(&get_redis_with_findex().await?)).await?;
    gcm_invocations_test(&get_redis_with_findex().await?).await?;
    ui_session_revocation_test(&get_redis_with_findex().await?).await?;
    event_notifications_test(&get_redis_with_findex().await?).await?;
    gcm_invocations_orphan_purge_test(&get_redis_fixed_key(true).await?, || {
        get_redis_fixed_key(false)
    })
    .await?;
    derivation_reservations_test(&get_redis_fixed_key(true).await?, || {
        get_redis_fixed_key(false)
    })
    .await?;
    let redis = get_redis_fixed_key(true).await?;
    attribute_index_reconcile_test(
        &redis,
        |uid| {
            let redis = &redis;
            async move { redis.drop_attribute_keywords(&uid).await }
        },
        // what `Database::instantiate` runs at every start
        || async {
            let reopened = get_redis_fixed_key(false).await?;
            reopened.backfill_attribute_index().await?;
            Ok(reopened)
        },
    )
    .await?;
    crate::stores::redis::redis_with_findex::tests::test_db_redis_revoked_ceremony_record_is_tombstoned()
        .await?;
    crate::stores::redis::redis_with_findex::tests::test_db_redis_event_values_are_sealed().await?;
    crate::stores::redis::redis_with_findex::tests::test_db_redis_stale_expiry_warning_claimed_once().await?;
    redis_kdf_salt_tests::test_redis_fresh_db_uses_random_salt().await?;
    redis_kdf_salt_tests::test_redis_legacy_db_keeps_legacy_salt().await?;
    redis_kdf_salt_tests::test_redis_clear_keeps_salt().await?;
    redis_kdf_salt_tests::test_redis_non_empty_db_without_salt_uses_legacy_salt().await?;
    redis_kdf_salt_tests::test_redis_concurrent_instantiate_converges().await?;
    Box::pin(redis_migration_tests::redis_migration_scenarios()).await?;
    Ok(())
}

/// Run the tests with a `SQLite` database.
/// For additional logging, run the tests with
/// ```Rust
/// log_init(Some(
///     "info,cosmian_kms_server=trace,cosmian_kms_server_database=trace,\
///      cosmian_kms_interfaces=trace",
/// ));
/// ```
#[tokio::test]
pub(crate) async fn test_db_sqlite() -> DbResult<()> {
    // log_init(option_env!("RUST_LOG"));
    log_init(Some("info"));
    let dir = TempDir::new()?;
    let db_file = dir.path().join("test_sqlite.db");
    if db_file.exists() {
        std::fs::remove_file(&db_file)?;
    }
    Box::pin(json_access(&get_sqlite(&db_file).await?)).await?;
    atomic_operations_stamp_domain(&get_sqlite(&db_file).await?).await?;
    Box::pin(find_attributes(&get_sqlite(&db_file).await?)).await?;
    locate_index(&get_sqlite(&db_file).await?).await?;
    locate_each_attribute(&get_sqlite(&db_file).await?).await?;
    concurrent_creates_are_all_located(&get_sqlite(&db_file).await?).await?;
    owner(&get_sqlite(&db_file).await?).await?;
    permissions(&get_sqlite(&db_file).await?).await?;
    Box::pin(tags(&get_sqlite(&db_file).await?, true)).await?;
    tx_and_list(&get_sqlite(&db_file).await?).await?;
    Box::pin(atomic(&get_sqlite(&db_file).await?)).await?;
    Box::pin(compare_and_swap_test(&get_sqlite(&db_file).await?)).await?;
    upsert(&get_sqlite(&db_file).await?).await?;
    crud(&get_sqlite(&db_file).await?).await?;
    get_or_insert_parameter(&get_sqlite(&db_file).await?).await?;
    create_duplicate_uid_test(&get_sqlite(&db_file).await?).await?;
    list_uids_for_tags_test(&get_sqlite(&db_file).await?).await?;
    block_cipher_mode_migration_after_json_deserialization(&get_sqlite(&db_file).await?).await?;
    find_due_for_rotation_test(&get_sqlite(&db_file).await?).await?;
    count_non_destroyed_keys_test(&get_sqlite(&db_file).await?).await?;
    key_inventory_test(&get_sqlite(&db_file).await?).await?;
    find_with_options_test(&get_sqlite(&db_file).await?).await?;
    find_all_uses_stored_tags_test(&get_sqlite(&db_file).await?).await?;
    Box::pin(wrapping_key_link_test(&get_sqlite(&db_file).await?)).await?;
    Box::pin(update_if_version_test(&get_sqlite(&db_file).await?)).await?;
    gcm_invocations_test(&get_sqlite(&db_file).await?).await?;
    ui_session_revocation_test(&get_sqlite(&db_file).await?).await?;
    event_notifications_test(&get_sqlite(&db_file).await?).await?;
    gcm_invocations_orphan_purge_test(&get_sqlite(&db_file).await?, || {
        SqlitePool::instantiate(&db_file, false, None)
    })
    .await?;
    derivation_reservations_test(&get_sqlite(&db_file).await?, || {
        SqlitePool::instantiate(&db_file, false, None)
    })
    .await?;
    attribute_index_reconcile_test(
        &get_sqlite(&db_file).await?,
        |uid| async {
            let uid = uid;
            rusqlite::Connection::open(&db_file)?.execute_batch(&format!(
                "DELETE FROM object_attributes WHERE id = '{uid}'; \
                 INSERT INTO object_attributes (id, name, inst, value) \
                 VALUES ('orphan-{uid}', 'ObjectType', 0, 'x')"
            ))?;
            Ok(())
        },
        || SqlitePool::instantiate(&db_file, false, None),
    )
    .await?;
    Ok(())
}

/// A certificate object with serial `0ABBCC` (hex).
#[cfg(feature = "non-fips")]
pub(crate) fn legacy_certificate_object() -> cosmian_kmip::kmip_2_1::kmip_objects::Object {
    use cosmian_kmip::{
        kmip_0::kmip_types::CertificateType,
        kmip_2_1::kmip_objects::{Certificate, Object},
    };
    use openssl::{
        asn1::{Asn1Integer, Asn1Time},
        bn::BigNum,
        hash::MessageDigest,
        pkey::PKey,
        rsa::Rsa,
        x509::X509Builder,
    };

    let mut builder = X509Builder::new().unwrap();
    let pkey = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
    builder.set_pubkey(&pkey).unwrap();
    builder
        .set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    builder
        .set_not_after(&Asn1Time::days_from_now(1).unwrap())
        .unwrap();
    let serial = Asn1Integer::from_bn(&BigNum::from_slice(&[0x0A, 0xBB, 0xCC]).unwrap()).unwrap();
    builder.set_serial_number(&serial).unwrap();
    builder.sign(&pkey, MessageDigest::sha256()).unwrap();
    Object::Certificate(Certificate {
        certificate_type: CertificateType::X509,
        certificate_value: builder.build().to_der().unwrap(),
    })
}

#[ignore = "Requires a running PostgreSQL instance"]
#[tokio::test]
pub(crate) async fn test_db_postgresql() -> DbResult<()> {
    log_init(option_env!("RUST_LOG"));
    // log_init(Some("trace"));
    // This drops a column in the shared test database, so run before the other DB tests.
    pgsql_domain_column_upgrade(pgsql_url()).await?;
    Box::pin(json_access(&get_pgsql().await?)).await?;
    atomic_operations_stamp_domain(&get_pgsql().await?).await?;
    Box::pin(find_attributes(&get_pgsql().await?)).await?;
    locate_index(&get_pgsql().await?).await?;
    locate_each_attribute(&get_pgsql().await?).await?;
    concurrent_creates_are_all_located(&get_pgsql().await?).await?;
    owner(&get_pgsql().await?).await?;
    permissions(&get_pgsql().await?).await?;
    Box::pin(tags(&get_pgsql().await?, true)).await?;
    tx_and_list(&get_pgsql().await?).await?;
    Box::pin(atomic(&get_pgsql().await?)).await?;
    Box::pin(compare_and_swap_test(&get_pgsql().await?)).await?;
    upsert(&get_pgsql().await?).await?;
    crud(&get_pgsql().await?).await?;
    get_or_insert_parameter(&get_pgsql().await?).await?;
    list_uids_for_tags_test(&get_pgsql().await?).await?;
    block_cipher_mode_migration_after_json_deserialization(&get_pgsql().await?).await?;
    find_due_for_rotation_test(&get_pgsql().await?).await?;
    count_non_destroyed_keys_test(&get_pgsql().await?).await?;
    key_inventory_test(&get_pgsql().await?).await?;
    find_with_options_test(&get_pgsql().await?).await?;
    find_all_uses_stored_tags_test(&get_pgsql().await?).await?;
    Box::pin(wrapping_key_link_test(&get_pgsql().await?)).await?;
    Box::pin(update_if_version_test(&get_pgsql().await?)).await?;
    gcm_invocations_test(&get_pgsql().await?).await?;
    ui_session_revocation_test(&get_pgsql().await?).await?;
    event_notifications_test(&get_pgsql().await?).await?;
    lifecycle_state_contract_test(&get_pgsql().await?).await?;
    gcm_invocations_orphan_purge_test(&get_pgsql().await?, || async {
        PgPool::instantiate(
            option_env!("KMS_POSTGRES_URL").unwrap_or("postgresql://kms:kms@127.0.0.1:5432/kms"),
            false,
            None,
        )
        .await
    })
    .await?;
    gcm_invocations_purge_plan_test(&get_pgsql().await?).await?;
    derivation_reservations_test(&get_pgsql().await?, || async {
        PgPool::instantiate(
            option_env!("KMS_POSTGRES_URL").unwrap_or("postgresql://kms:kms@127.0.0.1:5432/kms"),
            false,
            None,
        )
        .await
    })
    .await?;
    let pg_url =
        option_env!("KMS_POSTGRES_URL").unwrap_or("postgresql://kms:kms@127.0.0.1:5432/kms");
    attribute_index_reconcile_test(
        &get_pgsql().await?,
        |uid| async move {
            sql_migration_tests::postgres_client(pg_url)
                .await?
                .batch_execute(&format!(
                    "DELETE FROM object_attributes WHERE id = '{uid}'; \
                     INSERT INTO object_attributes (id, name, inst, value) \
                     VALUES ('orphan-{uid}', 'ObjectType', 0, 'x')"
                ))
                .await?;
            Ok(())
        },
        || PgPool::instantiate(pg_url, false, None),
    )
    .await?;
    Ok(())
}

/// The startup purge of orphan AES-GCM counters must stay an anti-join when `objects` does not fit
/// in `work_mem` (issue #1758): PostgreSQL runs `NOT IN (subquery)` as a per-row `SubPlan` there,
/// which made startup quadratic in the object count.
async fn gcm_invocations_purge_plan_test(pg: &PgPool) -> DbResult<()> {
    let purge = crate::stores::pgsql_queries()?
        .get("purge-orphan-gcm-invocations")
        .ok_or_else(|| DbError::DatabaseError("purge-orphan-gcm-invocations missing".to_owned()))?;
    let mut client = pg.raw_pool().get().await.map_err(DbError::from)?;
    let tx = client.transaction().await.map_err(DbError::from)?;
    tx.batch_execute("SET LOCAL work_mem = '64kB'")
        .await
        .map_err(DbError::from)?;
    let plan = tx
        .query(&format!("EXPLAIN {purge}"), &[])
        .await
        .map_err(DbError::from)?
        .iter()
        .map(|row| row.try_get::<_, String>(0))
        .collect::<Result<Vec<_>, _>>()
        .map_err(DbError::from)?
        .join("\n");
    tx.rollback().await.map_err(DbError::from)?;
    if !plan.contains("Anti Join") || plan.contains("SubPlan") {
        return Err(DbError::ServerError(format!(
            "purge-orphan-gcm-invocations is not an anti-join:\n{plan}"
        )));
    }
    Ok(())
}

/// MySQL/MariaDB flavour of [`gcm_invocations_purge_plan_test`]: the converted ids cannot use the
/// `objects` primary key, so `objects` must never be read inside a dependent subquery, which
/// MariaDB re-executes for every counter row (issue #1758).
async fn gcm_invocations_purge_plan_test_mysql(url: &str) -> DbResult<()> {
    use mysql_async::prelude::Queryable;

    let purge = crate::stores::mysql_queries()?
        .get("purge-orphan-gcm-invocations")
        .ok_or_else(|| DbError::DatabaseError("purge-orphan-gcm-invocations missing".to_owned()))?;
    let mut conn = mysql_async::Conn::new(mysql_async::Opts::from_url(url)?).await?;
    let plan: Vec<mysql_async::Row> = conn.query(format!("EXPLAIN {purge}")).await?;
    conn.disconnect().await?;
    let column = |row: &mysql_async::Row, name: &str| -> DbResult<String> {
        row.get_opt::<Option<String>, _>(name)
            .ok_or_else(|| DbError::DatabaseError(format!("EXPLAIN has no {name} column")))?
            .map(Option::unwrap_or_default)
            .map_err(|e| DbError::DatabaseError(format!("EXPLAIN {name}: {e}")))
    };
    let steps = plan
        .iter()
        .map(|row| Ok((column(row, "select_type")?, column(row, "table")?)))
        .collect::<DbResult<Vec<_>>>()?;
    let rescans_objects = steps.iter().any(|(select_type, table)| {
        select_type.starts_with("DEPENDENT") && matches!(table.as_str(), "objects" | "o")
    });
    if rescans_objects {
        return Err(DbError::ServerError(format!(
            "purge-orphan-gcm-invocations rescans objects per counter row: {steps:?}"
        )));
    }
    Ok(())
}

/// A SQLite database created before the RBAC `domain` attribute has no
/// `objects.domain` column: opening it must add the column and keep the data.
#[tokio::test]
async fn test_sqlite_domain_column_migration() -> DbResult<()> {
    log_init(Some("info"));
    let dir = TempDir::new()?;
    sqlite_domain_column_upgrade(&dir.path().join("test_domain_migration.db")).await
}

// Multi-host PostgreSQL tests — require two running PostgreSQL instances:
//   Port 5432: docker run --name pg1 -e POSTGRES_USER=kms -e POSTGRES_PASSWORD=kms -e POSTGRES_DB=kms -p 5432:5432 -d postgres
//   Port 5433: docker run --name pg2 -e POSTGRES_USER=kms -e POSTGRES_PASSWORD=kms -e POSTGRES_DB=kms -p 5433:5432 -d postgres
async fn get_pgsql_multihost() -> DbResult<PgPool> {
    let url = option_env!("KMS_POSTGRES_MULTIHOST_URL").unwrap_or(
        "postgresql://kms:kms@127.0.0.1:5432,127.0.0.1:5433/kms?target_session_attrs=read-write",
    );
    PgPool::instantiate(url, true, None).await
}

#[ignore = "Requires two running PostgreSQL instances on ports 5432 and 5433. \
             Must not run concurrently with test_db_postgresql (shared DB on port 5432)."]
#[tokio::test]
pub(crate) async fn test_db_postgresql_multihost() -> DbResult<()> {
    log_init(option_env!("RUST_LOG"));
    // Verify that a multi-host connection string with target_session_attrs works
    let pg = get_pgsql_multihost().await?;
    crud(&pg).await?;
    Box::pin(atomic(&pg)).await?;
    upsert(&pg).await?;
    Ok(())
}

/// Runs `sql` in a session that simulates a logical replication apply session.
async fn exec_as_replica(
    pg: &PgPool,
    sql: &str,
    params: &[&(dyn tokio_postgres::types::ToSql + Sync)],
) -> DbResult<()> {
    let client = pg.raw_pool().get().await.map_err(DbError::from)?;
    client
        .batch_execute("SET session_replication_role = 'replica';")
        .await
        .map_err(DbError::from)?;
    let done = client.execute(sql, params).await;
    client
        .batch_execute("SET session_replication_role = 'origin';")
        .await
        .map_err(DbError::from)?;
    done.map_err(DbError::from)?;
    Ok(())
}

/// What a Destroy leaves behind: the same object with empty key material.
fn zeroized_copy(
    object: &cosmian_kmip::kmip_2_1::kmip_objects::Object,
) -> DbResult<cosmian_kmip::kmip_2_1::kmip_objects::Object> {
    use cosmian_kmip::kmip_2_1::{
        kmip_data_structures::{KeyMaterial, KeyValue},
        kmip_types::KeyFormatType,
    };
    let mut zeroized = object.clone();
    let key_block = zeroized
        .key_block_mut()
        .map_err(|e| DbError::DatabaseError(e.to_string()))?;
    key_block.key_format_type = KeyFormatType::Raw;
    key_block.key_value = Some(KeyValue::Structure {
        key_material: KeyMaterial::ByteString(cosmian_kmip::SensitiveBytes::default()),
        attributes: None,
    });
    Ok(zeroized)
}

/// `objects.creation_id` of `uid`, or `None` when the row is missing or the column is NULL.
async fn creation_id_of(pg: &PgPool, uid: &str) -> DbResult<Option<String>> {
    Ok(pg
        .raw_pool()
        .get()
        .await
        .map_err(DbError::from)?
        .query_opt("SELECT creation_id FROM objects WHERE id = $1;", &[&uid])
        .await
        .map_err(DbError::from)?
        .and_then(|row| row.get(0)))
}

/// The staged discarded creations of the contested `uid`, as `(copy_uid, creation_id, object)`.
async fn staged_conflicts(pg: &PgPool, uid: &str) -> DbResult<Vec<(String, String, String)>> {
    Ok(pg
        .raw_pool()
        .get()
        .await
        .map_err(DbError::from)?
        .query(
            "SELECT copy_uid, creation_id, object FROM object_creation_conflicts \
             WHERE object_id = $1 ORDER BY copy_uid;",
            &[&uid],
        )
        .await
        .map_err(DbError::from)?
        .iter()
        .map(|row| (row.get(0), row.get(1), row.get(2)))
        .collect())
}

/// Whether `object_creation_conflicts` of `pg` holds a staged row for `copy_uid`.
async fn is_staged(pg: &PgPool, copy_uid: &str) -> DbResult<bool> {
    Ok(pg
        .raw_pool()
        .get()
        .await
        .map_err(DbError::from)?
        .query_one(
            "SELECT EXISTS (SELECT 1 FROM object_creation_conflicts WHERE copy_uid = $1);",
            &[&copy_uid],
        )
        .await
        .map_err(DbError::from)?
        .get(0))
}

/// Stage `object_json` as a discarded creation of `object_id` under `copy_uid`, in an ordinary
/// session (as if the derive trigger had staged it).
async fn stage_row(
    pg: &PgPool,
    copy_uid: &str,
    object_id: &str,
    object_json: &str,
) -> DbResult<()> {
    pg.raw_pool()
        .get()
        .await
        .map_err(DbError::from)?
        .execute(
            "INSERT INTO object_creation_conflicts (copy_uid, object_id, creation_id, object, \
             attributes, owner) VALUES ($1, $2, $1, $3, '{}'::jsonb, 'creation_conflict_test_user')",
            &[&copy_uid, &object_id, &object_json],
        )
        .await
        .map_err(DbError::from)?;
    Ok(())
}

/// Creation identity and discarded-creation staging of the derive trigger (#1906), on a single
/// `PostgreSQL`: a replication apply session is simulated with `session_replication_role`.
#[ignore = "Requires a running PostgreSQL instance"]
#[tokio::test]
pub(crate) async fn test_db_postgresql_creation_conflicts() -> DbResult<()> {
    use std::collections::HashSet;

    use cosmian_kmip::{
        kmip_0::kmip_types::State,
        kmip_2_1::{
            extra::tagging::VENDOR_ID_COSMIAN, kmip_attributes::Attributes,
            kmip_types::CryptographicAlgorithm, requests::create_symmetric_key_kmip_object,
        },
    };
    use cosmian_kms_interfaces::{AtomicOperation, ObjectsStore, UserId};
    use uuid::Uuid;

    log_init(option_env!("RUST_LOG"));
    let pg = get_pgsql().await?;
    let owner = UserId::from("creation_conflict_test_user");
    let symmetric_key = |byte: u8| {
        create_symmetric_key_kmip_object(
            VENDOR_ID_COSMIAN,
            &[byte; 32],
            &Attributes {
                cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
                ..Default::default()
            },
        )
        .map_err(|e| DbError::DatabaseError(e.to_string()))
    };
    let (key_obj, other_key) = (symmetric_key(0)?, symmetric_key(1)?);
    let (key_json, other_json) = (
        serde_json::to_string(&key_obj)?,
        serde_json::to_string(&other_key)?,
    );
    let attrs = Attributes::default();
    let fail = |msg: String| DbError::ServerError(msg);
    let creation_id = |uid: String| {
        let pg = &pg;
        async move {
            creation_id_of(pg, &uid)
                .await?
                .ok_or_else(|| DbError::ServerError(format!("{uid}: no creation_id")))
        }
    };

    // A local insert draws a creation_id (a UUID), different for every creation.
    let uid = pg
        .create(None, &owner, &key_obj, &attrs, &HashSet::new(), "")
        .await?;
    let cid = creation_id(uid.clone()).await?;
    Uuid::parse_str(&cid).map_err(|e| fail(format!("creation_id {cid} is not a UUID: {e}")))?;
    let other_uid = pg
        .create(None, &owner, &key_obj, &attrs, &HashSet::new(), "")
        .await?;
    if creation_id(other_uid.clone()).await? == cid {
        return Err(fail("two creations share a creation_id".to_owned()));
    }

    // Every local update keeps it: object, state, versioned update and upsert.
    pg.update_object(&uid, &other_key, &attrs, None).await?;
    pg.update_state(&uid, State::Active).await?;
    pg.atomic(
        &owner,
        &[AtomicOperation::Upsert((
            uid.clone(),
            key_obj.clone(),
            attrs.clone(),
            None,
            State::Active,
            String::new(),
        ))],
    )
    .await?;
    if creation_id(uid.clone()).await? != cid {
        return Err(fail("a local update changed the creation_id".to_owned()));
    }

    // A replicated update of the same creation stages nothing.
    exec_as_replica(
        &pg,
        "UPDATE objects SET owner = owner, written_at = clock_timestamp() WHERE id = $1",
        &[&uid],
    )
    .await?;
    if !staged_conflicts(&pg, &uid).await?.is_empty() {
        return Err(fail(
            "a replicated update of the same creation was staged".to_owned(),
        ));
    }

    // A replicated row of another creation that wins (newer write) stages the local row.
    let incoming = Uuid::new_v4().to_string();
    for _ in 0..2 {
        exec_as_replica(
            &pg,
            "UPDATE objects SET creation_id = $2, object = $3, written_at = clock_timestamp() \
             WHERE id = $1",
            &[&uid, &incoming, &other_json],
        )
        .await?;
    }
    let staged = staged_conflicts(&pg, &uid).await?;
    // The second update is of the same creation as the row it replaced: one staged row only.
    if staged.len() != 1
        || staged.first().map(|(copy, cid_staged, object)| {
            (copy.as_str(), cid_staged.as_str(), object == &key_json)
        }) != Some((cid.as_str(), cid.as_str(), true))
    {
        return Err(fail(format!(
            "expected the local creation {cid} staged once, got {} row(s)",
            staged.len()
        )));
    }
    if creation_id(uid.clone()).await? != incoming {
        return Err(fail("the incoming creation was not applied".to_owned()));
    }

    // A replicated row that loses to a local rewrite of the same transaction (`NEW := OLD`)
    // is the discarded one.
    let rewritten_uid = pg
        .create(None, &owner, &key_obj, &attrs, &HashSet::new(), "")
        .await?;
    let rewritten_cid = creation_id(rewritten_uid.clone()).await?;
    let losing = Uuid::new_v4().to_string();
    {
        let mut client = pg.raw_pool().get().await.map_err(DbError::from)?;
        let tx = client.transaction().await.map_err(DbError::from)?;
        tx.execute(
            "UPDATE objects SET owner = owner WHERE id = $1",
            &[&rewritten_uid],
        )
        .await
        .map_err(DbError::from)?;
        tx.batch_execute("SET LOCAL session_replication_role = 'replica';")
            .await
            .map_err(DbError::from)?;
        tx.execute(
            "UPDATE objects SET creation_id = $2, object = $3, \
             written_at = written_at - interval '1 hour' WHERE id = $1",
            &[&rewritten_uid, &losing, &other_json],
        )
        .await
        .map_err(DbError::from)?;
        tx.commit().await.map_err(DbError::from)?;
    }
    let staged = staged_conflicts(&pg, &rewritten_uid).await?;
    if staged.len() != 1
        || staged
            .first()
            .map(|(copy, _, object)| (copy.as_str(), object == &other_json))
            != Some((losing.as_str(), true))
        || creation_id(rewritten_uid.clone()).await? != rewritten_cid
    {
        return Err(fail(
            "a replicated row discarded by a local rewrite was not the staged one".to_owned(),
        ));
    }

    // A NULL creation_id on either side (row from before the column, or an older release)
    // stages nothing.
    let null_local = pg
        .create(None, &owner, &key_obj, &attrs, &HashSet::new(), "")
        .await?;
    pg.raw_pool()
        .get()
        .await
        .map_err(DbError::from)?
        .execute(
            "UPDATE objects SET creation_id = NULL WHERE id = $1",
            &[&null_local],
        )
        .await
        .map_err(DbError::from)?;
    exec_as_replica(
        &pg,
        "UPDATE objects SET creation_id = $2, written_at = clock_timestamp() WHERE id = $1",
        &[&null_local, &Uuid::new_v4().to_string()],
    )
    .await?;
    exec_as_replica(
        &pg,
        "UPDATE objects SET creation_id = NULL, written_at = clock_timestamp() WHERE id = $1",
        &[&other_uid],
    )
    .await?;
    for uid in [&null_local, &other_uid] {
        if !staged_conflicts(&pg, uid).await?.is_empty() {
            return Err(fail(format!("{uid}: a NULL creation_id was staged")));
        }
    }

    // A replicated insert (no local row) keeps the creation_id it carries.
    let replicated_uid = Uuid::new_v4().to_string();
    let replicated_cid = Uuid::new_v4().to_string();
    exec_as_replica(
        &pg,
        "INSERT INTO objects (id, object, attributes, state, owner, domain, creation_id) \
         VALUES ($1, $2, '{}'::jsonb, 'PreActive', 'creation_conflict_test_user', '', $3)",
        &[&replicated_uid, &key_json, &replicated_cid],
    )
    .await?;
    if creation_id(replicated_uid.clone()).await? != replicated_cid {
        return Err(fail(
            "a replicated insert got another creation_id".to_owned(),
        ));
    }

    // A staged row that cannot be decoded (an object of a newer release, for example) is
    // skipped: it does not block the listing of the others.
    pg.raw_pool()
        .get()
        .await
        .map_err(DbError::from)?
        .execute(
            "INSERT INTO object_creation_conflicts \
             (copy_uid, object_id, creation_id, object, attributes, detected_at) \
             VALUES ($1, $2, $1, 'not a KMIP object', '{}'::jsonb, \
                     clock_timestamp() - interval '1 day')",
            &[&Uuid::new_v4().to_string(), &uid],
        )
        .await
        .map_err(DbError::from)?;

    // Publication writes the copy once, with the discarded creation_id, and deletes the staged
    // row in the same transaction: the key material then lives in the copy only.
    let unpublished = pg.list_unpublished_creation_conflicts(100).await?;
    if unpublished.len() != 2 {
        return Err(fail(format!(
            "expected 2 unpublished staged creations, got {}",
            unpublished.len()
        )));
    }
    let staged = unpublished
        .iter()
        .find(|c| c.object_id == uid)
        .ok_or_else(|| fail(format!("staged creation of {uid} not listed")))?;
    if staged.copy_uid != cid
        || staged.creation_id != cid
        || serde_json::to_string(&staged.object)? != key_json
        || staged.owner != owner.as_str()
    {
        return Err(fail(
            "the listed staged creation differs from the stored one".to_owned(),
        ));
    }
    let copy_attrs = Attributes {
        state: Some(State::Deactivated),
        ..Default::default()
    };
    if !pg
        .publish_creation_conflict_copy(staged, &staged.object, &copy_attrs, State::Deactivated)
        .await?
    {
        return Err(fail("the copy was not written".to_owned()));
    }
    if is_staged(&pg, &cid).await? {
        return Err(fail("the published staged row was kept".to_owned()));
    }
    // Idempotent: a second publication (another node of the region) writes nothing.
    if pg
        .publish_creation_conflict_copy(staged, &staged.object, &copy_attrs, State::Deactivated)
        .await?
    {
        return Err(fail("the copy was written twice".to_owned()));
    }
    // A staged row whose copy already exists is deleted without touching the copy.
    stage_row(&pg, &cid, &uid, &other_json).await?;
    if pg
        .publish_creation_conflict_copy(staged, &other_key, &copy_attrs, State::Active)
        .await?
        || is_staged(&pg, &cid).await?
    {
        return Err(fail(
            "a staged row whose copy exists was published or kept".to_owned(),
        ));
    }
    let copy = pg
        .retrieve(&cid)
        .await?
        .ok_or_else(|| fail("copy missing".to_owned()))?;
    if copy.state() != State::Deactivated
        || serde_json::to_string(copy.object())? != key_json
        || copy.owner() != owner.as_str()
        || creation_id(cid.clone()).await? != cid
    {
        return Err(fail("the copy differs from the staged creation".to_owned()));
    }
    if object_attribute_rows(&pg, &cid).await?.is_empty() {
        return Err(fail("the copy has no attribute index".to_owned()));
    }
    // The copy's lifecycle event belongs to the copy's creation (#1956).
    if event_creations(&pg, &cid).await? != vec![Some(cid.clone())] {
        return Err(fail(
            "the copy's event does not carry the copy's creation_id".to_owned(),
        ));
    }
    let left: Vec<String> = pg
        .list_unpublished_creation_conflicts(100)
        .await?
        .into_iter()
        .map(|c| c.copy_uid)
        .collect();
    if left != vec![losing.clone()] {
        return Err(fail(format!(
            "unexpected unpublished copies left: {left:?}"
        )));
    }
    // A copy removed for good (`Destroy` with remove) is not published again, not even by a
    // node of the region that listed the staged row before another node published it.
    pg.delete(&cid).await?;
    if pg
        .list_unpublished_creation_conflicts(100)
        .await?
        .iter()
        .any(|c| c.copy_uid == cid)
        || pg.retrieve(&cid).await?.is_some()
    {
        return Err(fail(
            "a removed copy is listed for publication again".to_owned(),
        ));
    }
    if pg
        .publish_creation_conflict_copy(staged, &staged.object, &copy_attrs, State::Deactivated)
        .await?
        || pg.retrieve(&cid).await?.is_some()
    {
        return Err(fail(
            "a stale listing published a removed copy again".to_owned(),
        ));
    }
    // An empty batch lists nothing.
    if !pg.list_unpublished_creation_conflicts(0).await?.is_empty() {
        return Err(fail("a zero limit listed staged creations".to_owned()));
    }

    // Lifecycle events belong to the creation that held the row when they were written, and
    // only those (plus the NULL ones of older releases) are derived onto it (#1956).
    let replica_event =
        |uid: String, state: &'static str, object: Option<String>, creation: Option<String>| {
            let pg = &pg;
            async move {
                exec_as_replica(
                    pg,
                    "INSERT INTO object_state_events (event_id, object_id, state, object, \
                 creation_id) VALUES (gen_random_uuid(), $1, $2, $3, $4)",
                    &[&uid, &state, &object, &creation],
                )
                .await
            }
        };
    let stored = |uid: String| {
        let pg = &pg;
        async move {
            let owm = pg
                .retrieve(&uid)
                .await?
                .ok_or_else(|| DbError::ServerError(format!("{uid}: object missing")))?;
            Ok::<_, DbError>((owm.state(), serde_json::to_string(owm.object())?))
        }
    };
    // Every local event carries the row's creation_id.
    let scoped = pg
        .create(None, &owner, &key_obj, &attrs, &HashSet::new(), "")
        .await?;
    let scoped_cid = creation_id(scoped.clone()).await?;
    pg.update_state(&scoped, State::Active).await?;
    let events = event_creations(&pg, &scoped).await?;
    if events.len() < 2 || events.iter().any(|c| c.as_ref() != Some(&scoped_cid)) {
        return Err(fail(
            "a local event does not carry the row's creation_id".to_owned(),
        ));
    }
    // Events of another creation (a discarded one) change neither the state nor the object.
    let foreign = Some(Uuid::new_v4().to_string());
    replica_event(scoped.clone(), "Compromised", None, foreign.clone()).await?;
    replica_event(
        scoped.clone(),
        "Destroyed",
        Some(other_json.clone()),
        foreign.clone(),
    )
    .await?;
    if stored(scoped.clone()).await? != (State::Active, key_json.clone()) {
        return Err(fail(
            "an event of another creation changed the row".to_owned(),
        ));
    }
    // An event without creation_id (an older release) still applies, payload included.
    replica_event(scoped.clone(), "Destroyed", Some(other_json.clone()), None).await?;
    if stored(scoped.clone()).await? != (State::Destroyed, other_json.clone()) {
        return Err(fail(
            "an event without creation_id did not apply".to_owned(),
        ));
    }
    // A row without creation_id (written before the column) joins the events of every creation.
    let legacy = pg
        .create(None, &owner, &key_obj, &attrs, &HashSet::new(), "")
        .await?;
    pg.raw_pool()
        .get()
        .await
        .map_err(DbError::from)?
        .execute(
            "UPDATE objects SET creation_id = NULL WHERE id = $1",
            &[&legacy],
        )
        .await
        .map_err(DbError::from)?;
    replica_event(legacy.clone(), "Compromised", None, foreign.clone()).await?;
    if state_on(&pg, &legacy).await? != Some(State::Compromised) {
        return Err(fail(
            "a row without creation_id ignored an event of a creation".to_owned(),
        ));
    }
    // The attribute merge ignores the end-of-life snapshot of another creation: with the row's
    // creation there is no deciding Compromised event, with NULL (legacy) there is one.
    let merge_uid = pg
        .create(None, &owner, &key_obj, &attrs, &HashSet::new(), "")
        .await?;
    let merge_cid = Some(creation_id(merge_uid.clone()).await?);
    for (state, date, creation) in [
        ("Deactivated", "DeactivationDate", &merge_cid),
        ("Compromised", "CompromiseDate", &foreign),
    ] {
        exec_as_replica(
            &pg,
            "INSERT INTO object_state_events (event_id, object_id, state, attributes, \
             creation_id) VALUES (gen_random_uuid(), $1, $2::text, \
             jsonb_build_object('State', $2::text, $3::text, '2026-01-01T00:00:00Z'), $4)",
            &[&merge_uid, &state, &date, creation],
        )
        .await?;
    }
    let merges = |creation: Option<String>| {
        let (pg, merge_uid) = (&pg, &merge_uid);
        async move {
            Ok::<bool, DbError>(
                pg.raw_pool()
                    .get()
                    .await
                    .map_err(DbError::from)?
                    .query_one(
                        "SELECT kms_merged_attributes($1, $2, 'Compromised', \
                         '{\"State\": \"Deactivated\"}'::jsonb) IS NOT NULL;",
                        &[merge_uid, &creation],
                    )
                    .await
                    .map_err(DbError::from)?
                    .get(0),
            )
        }
    };
    if merges(merge_cid.clone()).await? || !merges(None).await? {
        return Err(fail(
            "the attribute merge did not keep to the row's creation".to_owned(),
        ));
    }
    // The startup backfill gives a row whose live events all belong to another creation a
    // baseline event of its own creation.
    let orphan = pg
        .create(None, &owner, &key_obj, &attrs, &HashSet::new(), "")
        .await?;
    let orphan_cid = creation_id(orphan.clone()).await?;
    pg.raw_pool()
        .get()
        .await
        .map_err(DbError::from)?
        .execute(
            "INSERT INTO object_state_event_tombstones (event_id) \
             SELECT event_id FROM object_state_events WHERE object_id = $1",
            &[&orphan],
        )
        .await
        .map_err(DbError::from)?;
    replica_event(orphan.clone(), "Active", None, foreign).await?;
    drop(PgPool::instantiate(pgsql_url(), false, None).await?);
    let own_events = event_creations(&pg, &orphan).await?;
    if own_events
        .iter()
        .filter(|c| c.as_ref() == Some(&orphan_cid))
        .count()
        != 1
    {
        return Err(fail(
            "the backfill did not add a baseline event of the row's creation".to_owned(),
        ));
    }
    Ok(())
}

/// `object_state_events.creation_id` of every live (not tombstoned) event of `uid`, oldest first.
async fn event_creations(pg: &PgPool, uid: &str) -> DbResult<Vec<Option<String>>> {
    Ok(pg
        .raw_pool()
        .get()
        .await
        .map_err(DbError::from)?
        .query(
            "SELECT e.creation_id FROM object_state_events e WHERE e.object_id = $1 \
             AND NOT EXISTS (SELECT 1 FROM object_state_event_tombstones t \
                             WHERE t.event_id = e.event_id) \
             ORDER BY e.recorded_at, e.event_id;",
            &[&uid],
        )
        .await
        .map_err(DbError::from)?
        .iter()
        .map(|row| row.get(0))
        .collect())
}

#[ignore = "Requires a running PostgreSQL instance"]
#[tokio::test]
pub(crate) async fn test_db_postgresql_state_event_merge() -> DbResult<()> {
    use std::collections::HashSet;

    use cosmian_kmip::{
        kmip_0::kmip_types::State,
        kmip_2_1::{
            extra::tagging::VENDOR_ID_COSMIAN, kmip_attributes::Attributes,
            kmip_types::CryptographicAlgorithm, requests::create_symmetric_key_kmip_object,
        },
    };
    use cosmian_kms_interfaces::{ObjectsStore, UserId};
    use uuid::Uuid;

    log_init(option_env!("RUST_LOG"));
    let pg = get_pgsql().await?;
    let owner = UserId::from("state_merge_test_user");
    let key_obj = create_symmetric_key_kmip_object(
        VENDOR_ID_COSMIAN,
        &[0_u8; 32],
        &Attributes {
            cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
            ..Default::default()
        },
    )
    .map_err(|e| DbError::DatabaseError(e.to_string()))?;
    let key_json = serde_json::to_string(&key_obj)?;
    let zeroized_json = serde_json::to_string(&zeroized_copy(&key_obj)?)?;
    let attrs = Attributes::default();

    let new_object = || async {
        pg.create(None, &owner, &key_obj, &attrs, &HashSet::new(), "")
            .await
    };
    let expect_state = |label: &str, got: Option<State>, want: State| {
        if got == Some(want) {
            Ok(())
        } else {
            Err(DbError::ServerError(format!(
                "{label}: expected {want:?}, got {got:?}"
            )))
        }
    };
    let state_of = |uid: String| {
        let pg = &pg;
        async move { state_on(pg, &uid).await }
    };
    let stored_json = |uid: String| {
        let pg = &pg;
        async move {
            let owm = pg
                .retrieve(&uid)
                .await?
                .ok_or_else(|| DbError::ServerError(format!("{uid}: object missing")))?;
            Ok::<_, DbError>(serde_json::to_string(owm.object())?)
        }
    };
    // Simulates a lifecycle event arriving through logical replication.
    let replica_event = |uid: String, state: &'static str, object: Option<String>| {
        let pg = &pg;
        async move {
            exec_as_replica(
                pg,
                "INSERT INTO object_state_events (event_id, object_id, state, object, \
                 wrapping_key_id) VALUES (gen_random_uuid(), $1, $2, $3, NULL)",
                &[&uid, &state, &object],
            )
            .await
        }
    };
    // (xmin, version, written_at, state): xmin changes on every rewrite of the row.
    let row_meta = |uid: String| {
        let pg = &pg;
        async move {
            let row = pg
                .raw_pool()
                .get()
                .await
                .map_err(DbError::from)?
                .query_one(
                    "SELECT xmin::text, version, written_at::text, state FROM objects WHERE id = $1",
                    &[&uid],
                )
                .await
                .map_err(DbError::from)?;
            Ok::<_, DbError>((
                row.try_get::<_, String>(0).map_err(DbError::from)?,
                row.try_get::<_, i64>(1).map_err(DbError::from)?,
                row.try_get::<_, Option<String>>(2).map_err(DbError::from)?,
                row.try_get::<_, String>(3).map_err(DbError::from)?,
            ))
        }
    };

    // a) a replicated Destroyed event wins over a local Deactivated.
    let uid = new_object().await?;
    pg.update_state(&uid, State::Deactivated).await?;
    replica_event(uid.clone(), "Destroyed", None).await?;
    expect_state("a", state_of(uid).await?, State::Destroyed)?;

    // c) an explicit downgrade replaces the observed state.
    let uid = new_object().await?;
    pg.update_state(&uid, State::Active).await?;
    pg.update_state_allow_downgrade(&uid, State::PreActive)
        .await?;
    expect_state("c", state_of(uid.clone()).await?, State::PreActive)?;

    // d) a replicated Destroyed event carries its zeroized payload onto the row.
    replica_event(uid.clone(), "Destroyed", Some(zeroized_json.clone())).await?;
    expect_state("d", state_of(uid.clone()).await?, State::Destroyed)?;
    if stored_json(uid.clone()).await? != zeroized_json {
        return Err(DbError::ServerError("d: payload not zeroized".to_owned()));
    }

    // e) a later payload write cannot bring the key material back.
    pg.update_object(&uid, &key_obj, &attrs, None).await?;
    if stored_json(uid.clone()).await? != zeroized_json {
        return Err(DbError::ServerError("e: key material survived".to_owned()));
    }

    // f) Batch Undo order: reset the state, then restore the payload.
    pg.update_state_allow_downgrade(&uid, State::Active).await?;
    pg.update_object(&uid, &key_obj, &attrs, None).await?;
    expect_state("f", state_of(uid.clone()).await?, State::Active)?;
    if stored_json(uid).await? != key_json {
        return Err(DbError::ServerError("f: payload not restored".to_owned()));
    }

    // g) startup reconcile: an event-less object gets one event, orphan events are purged.
    let uid = Uuid::new_v4().to_string();
    let orphan = Uuid::new_v4().to_string();
    let url = option_env!("KMS_POSTGRES_URL").unwrap_or("postgresql://kms:kms@127.0.0.1:5432/kms");
    {
        let client = pg.raw_pool().get().await.map_err(DbError::from)?;
        client
            .execute(
                "INSERT INTO objects (id, object, attributes, state, owner) \
                 VALUES ($1, $2, '{}'::jsonb, 'Active', 'backfill_owner')",
                &[&uid, &key_json],
            )
            .await
            .map_err(DbError::from)?;
        client
            .execute(
                "INSERT INTO object_state_events (event_id, object_id, state) \
                 VALUES (gen_random_uuid(), $1, 'Active')",
                &[&orphan],
            )
            .await
            .map_err(DbError::from)?;
    }
    let pg_again = PgPool::instantiate(url, false, None).await?;
    let client = pg_again.raw_pool().get().await.map_err(DbError::from)?;
    let count_events = |id: String| {
        let client = &client;
        async move {
            let n: i64 = client
                .query_one(
                    "SELECT count(*) FROM object_state_events WHERE object_id = $1",
                    &[&id],
                )
                .await
                .map_err(DbError::from)?
                .get(0);
            DbResult::Ok(n)
        }
    };
    let events = count_events(uid).await?;
    let orphans = count_events(orphan).await?;
    if events != 1 || orphans != 0 {
        return Err(DbError::ServerError(format!(
            "g: expected 1 baseline event and 0 orphan events, got {events} and {orphans}"
        )));
    }

    // g2) an older KMS ran without the derive trigger: preserve its Destroyed state and payload.
    let older = Uuid::new_v4().to_string();
    {
        let mut legacy_client = pg.raw_pool().get().await.map_err(DbError::from)?;
        let tx = legacy_client.transaction().await.map_err(DbError::from)?;
        tx.execute(
            "INSERT INTO objects (id, object, attributes, state, owner) \
             VALUES ($1, $2, '{}'::jsonb, 'Active', 'backfill_owner')",
            &[&older, &key_json],
        )
        .await
        .map_err(DbError::from)?;
        tx.execute(
            "INSERT INTO object_state_events (event_id, object_id, state) \
             VALUES (gen_random_uuid(), $1, 'Active')",
            &[&older],
        )
        .await
        .map_err(DbError::from)?;
        // Transactional DDL restores the trigger even if the simulated legacy write fails.
        tx.batch_execute("ALTER TABLE objects DISABLE TRIGGER trg_objects_state_derive")
            .await
            .map_err(DbError::from)?;
        tx.execute(
            "UPDATE objects SET state = 'Destroyed', object = $2 WHERE id = $1",
            &[&older, &zeroized_json],
        )
        .await
        .map_err(DbError::from)?;
        tx.batch_execute("ALTER TABLE objects ENABLE ALWAYS TRIGGER trg_objects_state_derive")
            .await
            .map_err(DbError::from)?;
        tx.commit().await.map_err(DbError::from)?;
    }
    let reconciled = PgPool::instantiate(url, false, None).await?;
    // A stale lifecycle write and payload update must not undo the reconciled destruction.
    reconciled.update_state(&older, State::Active).await?;
    reconciled
        .update_object(&older, &key_obj, &attrs, None)
        .await?;
    expect_state("g2", state_of(older.clone()).await?, State::Destroyed)?;
    if stored_json(older.clone()).await? != zeroized_json {
        return Err(DbError::ServerError(
            "g2: reconciled Destroyed payload was overwritten".to_owned(),
        ));
    }
    let events_before = count_events(older.clone()).await?;
    let _reopened = PgPool::instantiate(url, false, None).await?;
    if count_events(older).await? != events_before {
        return Err(DbError::ServerError(
            "g2: repeated startup must not append redundant events".to_owned(),
        ));
    }

    // g3) the set-based reconcile appends what the per-object join appended (issue #1758).
    let derive_trigger = || async {
        let row = client
            .query_opt(
                "SELECT t.oid::bigint, t.tgenabled::text, obj_description(t.oid, 'pg_trigger') \
                 FROM pg_trigger t \
                 WHERE t.tgrelid = 'objects'::regclass AND t.tgname = 'trg_objects_state_derive'",
                &[],
            )
            .await
            .map_err(DbError::from)?
            .ok_or_else(|| DbError::ServerError("trg_objects_state_derive missing".to_owned()))?;
        Ok::<_, DbError>((
            row.try_get::<_, i64>(0).map_err(DbError::from)?,
            row.try_get::<_, String>(1).map_err(DbError::from)?,
            row.try_get::<_, Option<String>>(2).map_err(DbError::from)?,
        ))
    };
    let (installed_oid, _, fingerprint) = derive_trigger().await?;
    if !fingerprint
        .as_deref()
        .is_some_and(|f| f.len() == 64 && f.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Err(DbError::ServerError(format!(
            "g3: trigger not marked with the batch fingerprint: {fingerprint:?}"
        )));
    }
    let raised = Uuid::new_v4().to_string();
    let lowered = Uuid::new_v4().to_string();
    let all_tombstoned = Uuid::new_v4().to_string();
    let stateless = Uuid::new_v4().to_string();
    {
        let mut legacy_client = pg.raw_pool().get().await.map_err(DbError::from)?;
        let tx = legacy_client.transaction().await.map_err(DbError::from)?;
        for (id, state) in [
            (&raised, Some("Active")),
            (&lowered, Some("Active")),
            (&all_tombstoned, Some("Active")),
            (&stateless, None),
        ] {
            tx.execute(
                "INSERT INTO objects (id, object, attributes, state, owner) \
                 VALUES ($1, $2, '{}'::jsonb, $3, 'backfill_owner')",
                &[id, &key_json, &state],
            )
            .await
            .map_err(DbError::from)?;
        }
        for (id, state) in [
            (&raised, "Active"),
            (&raised, "Deactivated"),
            (&lowered, "Destroyed"),
            (&all_tombstoned, "Active"),
        ] {
            tx.execute(
                "INSERT INTO object_state_events (event_id, object_id, state) \
                 VALUES (gen_random_uuid(), $1, $2)",
                &[id, &state],
            )
            .await
            .map_err(DbError::from)?;
        }
        tx.execute(
            "INSERT INTO object_state_event_tombstones (event_id) \
             SELECT event_id FROM object_state_events WHERE object_id = $1",
            &[&all_tombstoned],
        )
        .await
        .map_err(DbError::from)?;
        // An older KMS wrote Compromised over Deactivated events, and Active over Destroyed ones.
        tx.batch_execute("ALTER TABLE objects DISABLE TRIGGER trg_objects_state_derive")
            .await
            .map_err(DbError::from)?;
        tx.execute(
            "UPDATE objects SET state = CASE WHEN id = $1 THEN 'Compromised' ELSE 'Active' END \
             WHERE id IN ($1, $2)",
            &[&raised, &lowered],
        )
        .await
        .map_err(DbError::from)?;
        tx.batch_execute("ALTER TABLE objects ENABLE ALWAYS TRIGGER trg_objects_state_derive")
            .await
            .map_err(DbError::from)?;
        tx.commit().await.map_err(DbError::from)?;
    }
    let _reopened = PgPool::instantiate(url, false, None).await?;
    let compromised_events: i64 = client
        .query_one(
            "SELECT count(*) FROM object_state_events WHERE object_id = $1 AND state = \
             'Compromised'",
            &[&raised],
        )
        .await
        .map_err(DbError::from)?
        .try_get(0)
        .map_err(DbError::from)?;
    let counts = (
        count_events(raised.clone()).await?,
        compromised_events,
        count_events(lowered).await?,
        count_events(all_tombstoned).await?,
        count_events(stateless).await?,
    );
    if counts != (3, 1, 1, 2, 0) {
        return Err(DbError::ServerError(format!(
            "g3: expected (raised 3 events, 1 Compromised, lowered 1, all-tombstoned 2, stateless \
             0), got {counts:?}"
        )));
    }
    expect_state("g3", state_of(raised).await?, State::Compromised)?;

    // g4) an unchanged, enabled event log is not re-installed (no lock on `objects` at startup).
    if derive_trigger().await?.0 != installed_oid {
        return Err(DbError::ServerError(
            "g4: startup re-created an up-to-date trigger".to_owned(),
        ));
    }

    // g5) a dropped, disabled, foreign (stale fingerprint) or legacy-guarded install is repaired.
    let mut oid = installed_oid;
    for (label, ddl) in [
        (
            "dropped",
            "DROP TRIGGER trg_objects_state_derive ON objects",
        ),
        (
            "disabled",
            "ALTER TABLE objects DISABLE TRIGGER trg_objects_state_derive",
        ),
        (
            "stale",
            "COMMENT ON TRIGGER trg_objects_state_derive ON objects IS 'stale'",
        ),
        (
            "legacy guard",
            "CREATE FUNCTION objects_state_monotonic_guard() RETURNS trigger LANGUAGE plpgsql \
             AS $$BEGIN RETURN NEW; END$$",
        ),
    ] {
        client.batch_execute(ddl).await.map_err(DbError::from)?;
        let _reopened = PgPool::instantiate(url, false, None).await?;
        let (new_oid, enabled, comment) = derive_trigger().await?;
        let legacy_guard: bool = client
            .query_one(
                "SELECT to_regprocedure('objects_state_monotonic_guard()') IS NOT NULL",
                &[],
            )
            .await
            .map_err(DbError::from)?
            .try_get(0)
            .map_err(DbError::from)?;
        if new_oid == oid || enabled != "A" || comment != fingerprint || legacy_guard {
            return Err(DbError::ServerError(format!(
                "g5 {label}: not repaired (re-created {}, tgenabled {enabled}, comment \
                 {comment:?}, legacy guard {legacy_guard})",
                new_oid != oid
            )));
        }
        oid = new_oid;
    }

    // h) a UID with stale events (late replicated event, older-node delete) can be created again:
    // the new object starts PreActive with its own payload.
    let reused = Uuid::new_v4().to_string();
    replica_event(reused.clone(), "Destroyed", Some(zeroized_json.clone())).await?;
    pg.create(
        Some(reused.clone()),
        &owner,
        &key_obj,
        &attrs,
        &HashSet::new(),
        "",
    )
    .await?;
    expect_state("h", state_of(reused.clone()).await?, State::PreActive)?;
    if stored_json(reused).await? != key_json {
        return Err(DbError::ServerError(
            "h: stale Destroyed event zeroized a new object".to_owned(),
        ));
    }

    // h2) same through `AtomicOperation::Create` (the Import path), which has its own tombstone call.
    let reused_atomic = Uuid::new_v4().to_string();
    replica_event(
        reused_atomic.clone(),
        "Destroyed",
        Some(zeroized_json.clone()),
    )
    .await?;
    pg.atomic(
        &owner,
        &[cosmian_kms_interfaces::AtomicOperation::Create((
            reused_atomic.clone(),
            owner.clone(),
            key_obj.clone(),
            attrs.clone(),
            HashSet::new(),
            String::new(),
        ))],
    )
    .await?;
    expect_state(
        "h2",
        state_of(reused_atomic.clone()).await?,
        State::PreActive,
    )?;
    if stored_json(reused_atomic).await? != key_json {
        return Err(DbError::ServerError(
            "h2: stale Destroyed event zeroized a new object".to_owned(),
        ));
    }

    // i) an apply session rewrites the row only when the derived state changes, and never moves
    // its version or write clock (#1799).
    let uid = new_object().await?;
    pg.update_state(&uid, State::Active).await?;
    let before = row_meta(uid.clone()).await?;
    if before.2.is_none() {
        return Err(DbError::ServerError(
            "i: a local write left written_at NULL".to_owned(),
        ));
    }
    // i1) a replicated event that keeps the state.
    replica_event(uid.clone(), "Active", None).await?;
    if row_meta(uid.clone()).await? != before {
        return Err(DbError::ServerError(
            "i1: an event that keeps the state rewrote the row".to_owned(),
        ));
    }
    // i2) a replicated tombstone that keeps the state.
    exec_as_replica(
        &pg,
        "INSERT INTO object_state_event_tombstones (event_id) SELECT event_id \
         FROM object_state_events WHERE object_id = $1 AND state = 'PreActive'",
        &[&uid],
    )
    .await?;
    if row_meta(uid.clone()).await? != before {
        return Err(DbError::ServerError(
            "i2: a tombstone that keeps the state rewrote the row".to_owned(),
        ));
    }
    // i3) a replicated event that changes the state.
    replica_event(uid.clone(), "Deactivated", None).await?;
    let after = row_meta(uid).await?;
    if after.3 != "Deactivated" || after.1 != before.1 || after.2 != before.2 {
        return Err(DbError::ServerError(format!(
            "i3: expected Deactivated with version {} and the same written_at, got {} with \
             version {}",
            before.1, after.3, after.1
        )));
    }
    // i4) an older write later in the same apply transaction (a replicated transaction updating
    // the row twice) keeps the row; i5) a NULL write clock (row of an older release) is not compared.
    for (label, first_clock, want_owner) in [
        ("i4", "now() + interval '1 hour'", "state_merge_test_user"),
        ("i5", "NULL", "stale_writer"),
    ] {
        let uid = new_object().await?;
        exec_as_replica(
            &pg,
            &format!(
                "DO $$ BEGIN \
                 UPDATE objects SET written_at = {first_clock} WHERE id = '{uid}'; \
                 UPDATE objects SET owner = 'stale_writer', written_at = now() WHERE id = '{uid}'; \
                 END $$"
            ),
            &[],
        )
        .await?;
        let stored = pg
            .retrieve(&uid)
            .await?
            .ok_or_else(|| DbError::ServerError(format!("{label}: object missing")))?;
        if stored.owner() != want_owner {
            return Err(DbError::ServerError(format!(
                "{label}: owner is {}, expected {want_owner}",
                stored.owner()
            )));
        }
    }

    Ok(())
}

/// Rules of `kms_merged_attributes` (#1933), called directly on hand-written lifecycle events:
/// the merge only rebuilds the attributes of an end-of-life row whose `State` attribute names the
/// consistent snapshot of another live event (the region whose state lost), and leaves every other
/// row to last-update-wins.
#[ignore = "Requires a running PostgreSQL instance"]
#[tokio::test]
pub(crate) async fn test_db_postgresql_attribute_merge_rules() -> DbResult<()> {
    use std::collections::HashSet;

    use cosmian_kmip::kmip_2_1::{
        extra::tagging::VENDOR_ID_COSMIAN, kmip_attributes::Attributes,
        kmip_types::CryptographicAlgorithm, requests::create_symmetric_key_kmip_object,
    };
    use cosmian_kms_interfaces::{ObjectsStore, UserId};
    use serde_json::{Value, json};

    // A lifecycle event: (state, snapshot, seconds after now, tombstoned).
    type Event = (&'static str, Option<Value>, i32, bool);
    // A merge case: (label, events, effective state, row attributes).
    type MergeCase = (&'static str, Vec<Event>, &'static str, Value);

    log_init(option_env!("RUST_LOG"));
    let pg = get_pgsql().await?;
    let owner = UserId::from("attribute_merge_test_user");
    let key_obj = create_symmetric_key_kmip_object(
        VENDOR_ID_COSMIAN,
        &[0_u8; 32],
        &Attributes {
            cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
            ..Default::default()
        },
    )
    .map_err(|e| DbError::DatabaseError(e.to_string()))?;
    let client = pg.raw_pool().get().await.map_err(DbError::from)?;

    // A fresh object with the given events.
    let object_with = |events: Vec<Event>| {
        let (pg, owner, key_obj, client) = (&pg, &owner, &key_obj, &client);
        async move {
            let uid = pg
                .create(
                    None,
                    owner,
                    key_obj,
                    &Attributes::default(),
                    &HashSet::new(),
                    "",
                )
                .await?;
            for (state, snapshot, offset, tombstoned) in events {
                let snapshot = snapshot.map(|s| s.to_string());
                let event_id: uuid::Uuid = client
                    .query_one(
                        "INSERT INTO object_state_events \
                         (event_id, object_id, state, object, attributes, recorded_at) \
                         VALUES (gen_random_uuid(), $1, $2::varchar, \
                         CASE WHEN $2::varchar LIKE 'Destroyed%' THEN '{}' END, \
                         $3::text::jsonb, now() + make_interval(secs => $4)) RETURNING event_id;",
                        &[&uid, &state, &snapshot, &f64::from(offset)],
                    )
                    .await
                    .map_err(DbError::from)?
                    .get(0);
                if tombstoned {
                    client
                        .execute(
                            "INSERT INTO object_state_event_tombstones (event_id) VALUES ($1);",
                            &[&event_id],
                        )
                        .await
                        .map_err(DbError::from)?;
                }
            }
            Ok::<_, DbError>(uid)
        }
    };
    let merge = |uid: String, eff: &'static str, cur: Value| {
        let client = &client;
        async move {
            let merged: Option<String> = client
                .query_one(
                    "SELECT kms_merged_attributes($1, NULL, $2, $3::text::jsonb)::text;",
                    &[&uid, &eff, &cur.to_string()],
                )
                .await
                .map_err(DbError::from)?
                .get(0);
            merged
                .map(|m| serde_json::from_str::<Value>(&m))
                .transpose()
                .map_err(DbError::from)
        }
    };
    let deactivated =
        json!({"State": "Deactivated", "DeactivationDate": "d1", "RevocationReason": "cessation"});
    let compromised = json!({"State": "Compromised", "CompromiseDate": "c1", "RevocationReason": "key-compromise"});
    let destroyed =
        json!({"State": "Destroyed", "DestroyDate": "x1", "RevocationReason": "cessation"});

    // Positive: Destroy in one region, Revoke in the other, the row kept the Revoke attributes.
    let uid = object_with(vec![
        ("Deactivated", Some(deactivated.clone()), 0, false),
        ("Destroyed", Some(destroyed.clone()), 1, false),
    ])
    .await?;
    let cur = json!({"State": "Deactivated", "DeactivationDate": "d1", "RevocationReason": "cessation", "Name": "later"});
    let merged = merge(uid, "Destroyed", cur).await?;
    if merged
        != Some(
            json!({"State": "Destroyed", "DeactivationDate": "d1", "DestroyDate": "x1",
            "RevocationReason": "cessation", "Name": "later"}),
        )
    {
        return Err(DbError::ServerError(format!(
            "Destroyed merge: got {merged:?}"
        )));
    }

    // Positive: a merged Destroyed_Compromised keeps the destroy date and the compromise, and the
    // compromise reason wins over the reason the Destroy snapshot carried.
    let uid = object_with(vec![
        ("Destroyed", Some(destroyed.clone()), 0, false),
        ("Compromised", Some(compromised.clone()), 1, false),
    ])
    .await?;
    let merged = merge(uid, "Destroyed_Compromised", compromised.clone()).await?;
    if merged
        != Some(
            json!({"State": "Destroyed_Compromised", "DestroyDate": "x1", "CompromiseDate": "c1",
            "RevocationReason": "key-compromise"}),
        )
    {
        return Err(DbError::ServerError(format!(
            "Destroyed_Compromised merge: got {merged:?}"
        )));
    }

    // The deciding snapshot does not revert the other region's later edits: its Name, set at
    // Destroy time, loses to the row's; its owned DestroyDate still applies (#1933).
    let uid = object_with(vec![
        ("Deactivated", Some(deactivated.clone()), 0, false),
        (
            "Destroyed",
            Some(json!({"State": "Destroyed", "DestroyDate": "x1", "Name": "at-destroy"})),
            1,
            false,
        ),
    ])
    .await?;
    let cur = json!({"State": "Deactivated", "DeactivationDate": "d1",
        "RevocationReason": "cessation", "Name": "renamed"});
    let merged = merge(uid, "Destroyed", cur).await?;
    if merged
        != Some(
            json!({"State": "Destroyed", "DeactivationDate": "d1", "DestroyDate": "x1",
            "RevocationReason": "cessation", "Name": "renamed"}),
        )
    {
        return Err(DbError::ServerError(format!(
            "later edit of the losing region: got {merged:?}"
        )));
    }

    // Positive: Revoke (cessation) in one region, Revoke (compromise) in the other, the row kept
    // the cessation attributes: the merged Compromised takes the compromise reason and date.
    let uid = object_with(vec![
        ("Deactivated", Some(deactivated.clone()), 1, false),
        ("Compromised", Some(compromised.clone()), 0, false),
    ])
    .await?;
    let merged = merge(uid, "Compromised", deactivated.clone()).await?;
    if merged
        != Some(
            json!({"State": "Compromised", "DeactivationDate": "d1", "CompromiseDate": "c1",
            "RevocationReason": "key-compromise"}),
        )
    {
        return Err(DbError::ServerError(format!(
            "Compromised merge: got {merged:?}"
        )));
    }

    // Negative and edge cases: each returns NULL (last-update-wins row kept).
    let cases: Vec<MergeCase> = vec![
        (
            "row already in the merged state",
            vec![
                ("Deactivated", Some(deactivated.clone()), 0, false),
                ("Destroyed", Some(destroyed.clone()), 1, false),
            ],
            "Destroyed",
            destroyed.clone(),
        ),
        (
            "row without a State attribute",
            vec![
                ("Deactivated", Some(deactivated.clone()), 0, false),
                ("Destroyed", Some(destroyed.clone()), 1, false),
            ],
            "Destroyed",
            json!({"DeactivationDate": "d1"}),
        ),
        (
            "state before end of life",
            vec![("Active", None, 0, false)],
            "Active",
            json!({"State": "PreActive"}),
        ),
        (
            "deciding event without snapshot (older KMS)",
            vec![
                ("Deactivated", Some(deactivated.clone()), 0, false),
                ("Destroyed", None, 1, false),
            ],
            "Destroyed",
            deactivated.clone(),
        ),
        (
            "deciding event from a state-only write",
            vec![
                ("Deactivated", Some(deactivated.clone()), 0, false),
                ("Destroyed", Some(deactivated.clone()), 1, false),
            ],
            "Destroyed",
            deactivated.clone(),
        ),
        (
            "row State not recorded by another event (state-only drift)",
            vec![("Destroyed", Some(destroyed.clone()), 0, false)],
            "Destroyed_Compromised",
            destroyed.clone(),
        ),
        (
            "sequential Revoke then Destroy in one region, then a state-only compromise",
            vec![
                ("Deactivated", Some(deactivated.clone()), 0, false),
                (
                    "Destroyed",
                    Some(
                        json!({"State": "Destroyed", "DestroyDate": "x1", "DeactivationDate": "d1",
                        "RevocationReason": "cessation"}),
                    ),
                    1,
                    false,
                ),
                ("Destroyed_Compromised", Some(destroyed.clone()), 2, false),
            ],
            "Destroyed_Compromised",
            json!({"State": "Destroyed", "DestroyDate": "x1", "DeactivationDate": "d1",
                "RevocationReason": "cessation"}),
        ),
        (
            "tombstoned deciding event",
            vec![
                ("Deactivated", Some(deactivated.clone()), 0, false),
                ("Destroyed", Some(destroyed.clone()), 1, true),
            ],
            "Destroyed",
            deactivated.clone(),
        ),
        (
            "empty attributes",
            vec![
                ("Deactivated", Some(deactivated.clone()), 0, false),
                ("Destroyed", Some(destroyed.clone()), 1, false),
            ],
            "Destroyed",
            json!({}),
        ),
    ];
    for (label, events, eff, cur) in cases {
        let uid = object_with(events).await?;
        let merged = merge(uid, eff, cur).await?;
        if merged.is_some() {
            return Err(DbError::ServerError(format!(
                "{label}: expected no merge, got {merged:?}"
            )));
        }
    }
    Ok(())
}

/// `PostgreSQL` failover retry test.
///
/// Verifies that when one node in a multi-host `PostgreSQL` cluster goes down, the
/// `pg_retry!` and `pg_retry_tx!` macros detect the connection-level error,
/// **discard** the stale pool connection, and successfully complete the operation
/// via the surviving node.
///
/// # Setup
/// This test is orchestrated by the MISE task `test:db:psql`.  Run it with:
/// ```bash
/// mise run test:db:psql
/// ```
/// The MISE task starts the `pg-failover` Docker Compose profile (containers
/// **pg1** on port 5434 and **pg2** on port 5435), then coordinates the pg1
/// stop/restart via two signal files whose paths it exports as:
/// - `KMS_PG_FAILOVER_READY_FILE` — the test writes this when the pool is warm
/// - `KMS_PG_FAILOVER_STOP_FILE`  — the MISE task writes this after stopping pg1
///
/// If neither env var is set the test returns `Ok(())` immediately (silently
/// skipped when running under `check_and_test_db`).
///
/// # How the test works
/// 1. Initialises the schema on both nodes independently (simulates streaming
///    replication in a real HA setup).
/// 2. Opens a dual-host pool and runs `crud()` while both nodes are up.
/// 3. Signals readiness → waits for the external stop signal.
/// 4. Re-runs `crud()` + `tx_and_list()` through the same pool.  The pool
///    holds stale connections to pg1; the retry macros must detect the IO error,
///    discard the stale connections, and reconnect to pg2.
/// 5. Asserts success within a reasonable elapsed time.
///
/// The test uses `target_session_attrs=any` so two completely independent
/// (non-replicated) `PostgreSQL` instances satisfy the connection requirements.
#[ignore = "Orchestrated by `mise run test:db:psql` (requires the pg-failover \
             Docker Compose profile and the KMS_PG_FAILOVER_* signal-file env vars)."]
#[tokio::test]
pub(crate) async fn test_db_postgresql_failover() -> DbResult<()> {
    log_init(Some("warn,cosmian_kms_server_database=warn"));

    // ── Guard: skip unless orchestrated by the MISE task ─────────────────────
    // The MISE psql task sets KMS_PG_FAILOVER_READY_FILE before running this
    // test.  When absent (e.g. called by check_and_test_db with only the
    // standard test_db_postgresql filter), we return Ok to avoid hanging.
    let ready_file = {
        let Ok(p) = std::env::var("KMS_PG_FAILOVER_READY_FILE") else {
            tracing::info!(
                "test_db_postgresql_failover: KMS_PG_FAILOVER_READY_FILE not set — skipped"
            );
            return Ok(());
        };
        p
    };
    let stop_file = std::env::var("KMS_PG_FAILOVER_STOP_FILE")
        .map_err(|e| DbError::ServerError(format!("KMS_PG_FAILOVER_STOP_FILE must be set: {e}")))?;

    // ── URL configuration ─────────────────────────────────────────────────────
    // Default ports match the docker-compose pg-failover profile (5434/5435).
    let pg1_url = option_env!("KMS_PG_FAILOVER_PRIMARY_URL")
        .unwrap_or("postgresql://kms:kms@127.0.0.1:5434/kms");
    let pg2_url = option_env!("KMS_PG_FAILOVER_SECONDARY_URL")
        .unwrap_or("postgresql://kms:kms@127.0.0.1:5435/kms");
    let multihost_url = option_env!("KMS_PG_FAILOVER_MULTIHOST_URL").unwrap_or(
        "postgresql://kms:kms@127.0.0.1:5434,127.0.0.1:5435/kms?target_session_attrs=any",
    );

    // ── Schema initialisation ─────────────────────────────────────────────────
    // pg1 (port 5434) — will be stopped to simulate a primary failure.
    PgPool::instantiate(pg1_url, true, None).await?;
    // pg2 (port 5435) — the surviving node the pool must fail over to.
    PgPool::instantiate(pg2_url, true, None).await?;

    // ── Pool setup ────────────────────────────────────────────────────────────
    let pg = PgPool::instantiate(multihost_url, false, None).await?;

    // ── Baseline: both nodes up ───────────────────────────────────────────────
    // Warm up the pool: creates a connection to pg1 (first host in the URL).
    crud(&pg).await?;

    // ── Signal readiness to the MISE orchestrator ─────────────────────────────
    std::fs::write(&ready_file, b"")
        .map_err(|e| DbError::ServerError(format!("write ready-file {ready_file}: {e}")))?;

    // ── Wait for the MISE orchestrator to stop pg1 ────────────────────────────
    // The orchestrator runs `docker stop pg1` then writes to stop_file.
    // We poll using spawn_blocking to avoid blocking the async runtime.
    let stop_file_clone = stop_file.clone();
    tokio::task::spawn_blocking(move || -> Result<(), String> {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        while !Path::new(&stop_file_clone).exists() {
            if std::time::Instant::now() >= deadline {
                return Err(format!(
                    "Timed out (60s) waiting for stop signal at {stop_file_clone}"
                ));
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        Ok(())
    })
    .await
    .map_err(|e| DbError::ServerError(format!("spawn_blocking join: {e}")))?
    .map_err(DbError::ServerError)?;

    // No grace period: RecyclingMethod::Verified detects dead connections during
    // pool.get() itself (via simple_query("")) — no sleep needed before the
    // failover operations.

    // ── Failover: operations MUST succeed via pg2 ─────────────────────────────
    let before = std::time::Instant::now();

    // create() → pg_retry_tx! (transactional retry path)
    crud(&pg).await?;
    // retrieve() / find() → pg_retry! (non-transactional retry path)
    Box::pin(tx_and_list(&pg)).await?;

    let elapsed = before.elapsed();

    // ── Assertions ────────────────────────────────────────────────────────────
    if elapsed >= std::time::Duration::from_secs(5) {
        return Err(DbError::ServerError(format!(
            "Expected failover to complete within 5s but took {elapsed:?}"
        )));
    }

    Ok(())
}

/// Enable or disable both Spock subscriptions of the two-node test cluster.
async fn set_replication(pg1: &PgPool, pg2: &PgPool, enabled: bool) -> DbResult<()> {
    let func = if enabled { "sub_enable" } else { "sub_disable" };
    for (pg, sub) in [(pg1, "sub_n1_n2"), (pg2, "sub_n2_n1")] {
        let client = pg.raw_pool().get().await.map_err(DbError::from)?;
        client
            .batch_execute(&format!("SELECT spock.{func}('{sub}', true);"))
            .await
            .map_err(DbError::from)?;
    }
    Ok(())
}

/// Block until everything committed so far on each node has been applied on the other.
async fn sync_both(pg1: &PgPool, pg2: &PgPool) -> DbResult<()> {
    for (provider, subscriber, origin) in [(pg1, pg2, "n1"), (pg2, pg1, "n2")] {
        let lsn: String = provider
            .raw_pool()
            .get()
            .await
            .map_err(DbError::from)?
            .query_one("SELECT spock.sync_event()::text;", &[])
            .await
            .map_err(DbError::from)?
            .get(0);
        let applied: bool = subscriber
            .raw_pool()
            .get()
            .await
            .map_err(DbError::from)?
            .query_one(
                "CALL spock.wait_for_sync_event(NULL, $1::name, $2::text::pg_lsn, 60);",
                &[&origin, &lsn],
            )
            .await
            .map_err(DbError::from)?
            .get("result");
        if !applied {
            return Err(DbError::ServerError(format!(
                "replication from {origin} did not apply sync event {lsn} within 60s"
            )));
        }
    }
    Ok(())
}

async fn state_on(
    db: &impl cosmian_kms_interfaces::ObjectsStore,
    uid: &str,
) -> DbResult<Option<cosmian_kmip::kmip_0::kmip_types::State>> {
    Ok(db.retrieve_state(uid).await?.map(|(state, _)| state))
}

/// The whole `objects` row of `uid`, as JSON text.
async fn objects_row(pg: &PgPool, uid: &str) -> DbResult<Option<String>> {
    Ok(pg
        .raw_pool()
        .get()
        .await
        .map_err(DbError::from)?
        .query_opt(
            "SELECT row_to_json(o)::text FROM objects o WHERE id = $1;",
            &[&uid],
        )
        .await
        .map_err(DbError::from)?
        .map(|row| row.get(0)))
}

/// Fail unless both nodes hold one identical `objects` row for `uid` (#1761 invariant): a
/// cross-region checksum of `objects` must not report a row that the merge left different.
/// The row holds key material, so the error names only the columns that differ.
async fn expect_identical_objects_row(
    label: &str,
    pg1: &PgPool,
    pg2: &PgPool,
    uid: &str,
) -> DbResult<()> {
    let (Some(row1), Some(row2)) = (objects_row(pg1, uid).await?, objects_row(pg2, uid).await?)
    else {
        return Err(DbError::ServerError(format!(
            "{label}: objects row of {uid} is missing on a node"
        )));
    };
    let (row1, row2): (serde_json::Value, serde_json::Value) =
        (serde_json::from_str(&row1)?, serde_json::from_str(&row2)?);
    let (Some(cols1), Some(cols2)) = (row1.as_object(), row2.as_object()) else {
        return Err(DbError::ServerError(format!(
            "{label}: objects row of {uid} is not a JSON object"
        )));
    };
    let differing: Vec<&str> = cols1
        .keys()
        .chain(cols2.keys().filter(|column| !cols1.contains_key(*column)))
        .filter(|column| cols1.get(*column) != cols2.get(*column))
        .map(String::as_str)
        .collect();
    if differing.is_empty() {
        Ok(())
    } else {
        Err(DbError::ServerError(format!(
            "{label}: objects row of {uid} differs between pg1 and pg2 in column(s) {}",
            differing.join(", ")
        )))
    }
}

/// Fail unless the stored `attributes` of `uid` on `pg` agree with the merged end-of-life state
/// (#1933): their `State` is `merged`, a destroyed object carries its `DestroyDate` and a
/// compromised one its `CompromiseDate`. Last-update-wins alone keeps the attributes of one
/// region, which can be those of the state that lost.
async fn expect_merged_attributes(
    label: &str,
    pg: &PgPool,
    uid: &str,
    merged: cosmian_kmip::kmip_0::kmip_types::State,
) -> DbResult<()> {
    let row = pg
        .raw_pool()
        .get()
        .await
        .map_err(DbError::from)?
        .query_one(
            "SELECT attributes ->> 'State', attributes ? 'DestroyDate', \
             attributes ? 'CompromiseDate' FROM objects WHERE id = $1;",
            &[&uid],
        )
        .await
        .map_err(DbError::from)?;
    let (state, has_destroy_date, has_compromise_date): (Option<String>, bool, bool) =
        (row.get(0), row.get(1), row.get(2));
    let destroyed = matches!(
        merged,
        cosmian_kmip::kmip_0::kmip_types::State::Destroyed
            | cosmian_kmip::kmip_0::kmip_types::State::Destroyed_Compromised
    );
    let compromised = matches!(
        merged,
        cosmian_kmip::kmip_0::kmip_types::State::Compromised
            | cosmian_kmip::kmip_0::kmip_types::State::Destroyed_Compromised
    );
    if state.as_deref() != Some(merged.to_string().as_str())
        || (destroyed && !has_destroy_date)
        || (compromised && !has_compromise_date)
    {
        return Err(DbError::ServerError(format!(
            "{label}: attributes of {uid} disagree with the merged state {merged}: State \
             {state:?}, DestroyDate {has_destroy_date}, CompromiseDate {has_compromise_date}"
        )));
    }
    Ok(())
}

/// The stored `attributes -> name` of `uid` on `pg`, as JSON.
async fn stored_attribute(
    pg: &PgPool,
    uid: &str,
    name: &str,
) -> DbResult<Option<serde_json::Value>> {
    let value: Option<String> = pg
        .raw_pool()
        .get()
        .await
        .map_err(DbError::from)?
        .query_one(
            "SELECT (attributes::jsonb -> $2)::text FROM objects WHERE id = $1;",
            &[&uid, &name],
        )
        .await
        .map_err(DbError::from)?
        .get(0);
    value
        .map(|v| serde_json::from_str(&v))
        .transpose()
        .map_err(DbError::from)
}

/// Fail unless `name` is indexed in `object_attributes` for `uid` on `pg`.
async fn expect_indexed(label: &str, pg: &PgPool, uid: &str, name: &str) -> DbResult<()> {
    if object_attribute_rows(pg, uid)
        .await?
        .iter()
        .any(|(indexed, _, _)| indexed == name)
    {
        Ok(())
    } else {
        Err(DbError::ServerError(format!(
            "{label}: {name} of {uid} is not indexed"
        )))
    }
}

/// The `object_attributes` rows of `uid` as sorted `(name, inst, value)` triples.
async fn object_attribute_rows(pg: &PgPool, uid: &str) -> DbResult<Vec<(String, i32, String)>> {
    Ok(pg
        .raw_pool()
        .get()
        .await
        .map_err(DbError::from)?
        .query(
            "SELECT name, inst, value FROM object_attributes WHERE id = $1 \
             ORDER BY name, inst, value;",
            &[&uid],
        )
        .await
        .map_err(DbError::from)?
        .iter()
        .map(|row| (row.get(0), row.get(1), row.get(2)))
        .collect())
}

/// Fail unless both nodes hold the same `object_attributes` rows for `uid`: an object rewrite
/// deletes and reinserts them, so two concurrent rewrites could leave the union of both sets.
/// The error names only the attributes that differ, not their values.
async fn expect_identical_object_attributes(
    label: &str,
    pg1: &PgPool,
    pg2: &PgPool,
    uid: &str,
) -> DbResult<()> {
    let (rows1, rows2) = (
        object_attribute_rows(pg1, uid).await?,
        object_attribute_rows(pg2, uid).await?,
    );
    let mut differing: Vec<&str> = rows1
        .iter()
        .filter(|row| !rows2.contains(row))
        .chain(rows2.iter().filter(|row| !rows1.contains(row)))
        .map(|(name, _, _)| name.as_str())
        .collect();
    differing.sort_unstable();
    differing.dedup();
    if differing.is_empty() {
        Ok(())
    } else {
        Err(DbError::ServerError(format!(
            "{label}: object_attributes of {uid} differ between pg1 and pg2 for {}",
            differing.join(", ")
        )))
    }
}

/// How many rows of `uid` every table that keys rows by an object identifier holds.
async fn uid_rows(pg: &PgPool, uid: &str) -> DbResult<i64> {
    pg.raw_pool()
        .get()
        .await
        .map_err(DbError::from)?
        .query_one(
            "SELECT (SELECT count(*) FROM objects WHERE id = $1) \
                  + (SELECT count(*) FROM tags WHERE id = $1) \
                  + (SELECT count(*) FROM read_access WHERE id = $1) \
                  + (SELECT count(*) FROM object_attributes WHERE id = $1) \
                  + (SELECT count(*) FROM object_state_events WHERE object_id = $1);",
            &[&uid],
        )
        .await
        .map_err(DbError::from)
        .map(|row| row.get(0))
}

/// The documented operator repair of a deleted UID that was created in both regions (see
/// `multi_region.md`, "Client-chosen unique identifiers"): the same statements as `delete`.
async fn repair_deleted_uid(pg: &PgPool, uid: &str) -> DbResult<()> {
    let mut client = pg.raw_pool().get().await.map_err(DbError::from)?;
    let tx = client.transaction().await.map_err(DbError::from)?;
    for statement in [
        "DELETE FROM object_state_event_tombstones WHERE event_id IN \
         (SELECT event_id FROM object_state_events WHERE object_id = $1)",
        "DELETE FROM object_state_events WHERE object_id = $1",
        "DELETE FROM objects WHERE id = $1",
        "DELETE FROM tags WHERE id = $1",
        "DELETE FROM object_attributes WHERE id = $1",
        "DELETE FROM read_access WHERE id = $1",
    ] {
        tx.execute(statement, &[&uid])
            .await
            .map_err(DbError::from)?;
    }
    tx.commit().await.map_err(DbError::from)?;
    Ok(())
}

#[ignore = "Orchestrated by `mise run test:db:pgedge` (requires the pgedge Docker Compose profile)."]
#[tokio::test]
pub(crate) async fn test_db_pgedge_active_active() -> DbResult<()> {
    use std::collections::HashSet;

    use cosmian_kmip::{
        kmip_0::kmip_types::{RevocationReason, RevocationReasonCode, State},
        kmip_2_1::{
            KmipOperation, extra::tagging::VENDOR_ID_COSMIAN, kmip_attributes::Attributes,
            kmip_data_structures::KeyValue, kmip_types::CryptographicAlgorithm,
            requests::create_symmetric_key_kmip_object,
        },
    };
    use cosmian_kms_interfaces::{
        AtomicOperation, EventDeadLetterRow, EventSubscriptionRow, ObjectsStore, PermissionsStore,
        UserId,
    };
    use uuid::Uuid;

    log_init(option_env!("RUST_LOG"));

    let url1 = std::env::var("KMS_PGEDGE_1_URL")
        .unwrap_or_else(|_| "postgresql://kms:kms@127.0.0.1:6432/kms".to_owned());
    let url2 = std::env::var("KMS_PGEDGE_2_URL")
        .unwrap_or_else(|_| "postgresql://kms:kms@127.0.0.1:6433/kms".to_owned());

    // Instantiate PgPool on both nodes: creates KMS schema, PK migrations, and monotonic trigger
    let pg1 = PgPool::instantiate(&url1, true, None).await?;
    let pg2 = PgPool::instantiate(&url2, true, None).await?;

    // Wire Spock logical multi-master replication on both nodes (idempotent setup)
    {
        let c1 = pg1.raw_pool().get().await.map_err(DbError::from)?;
        c1.batch_execute("CREATE EXTENSION IF NOT EXISTS spock;")
            .await
            .map_err(DbError::from)?;
        let n1_exists: bool = c1
            .query_one(
                "SELECT EXISTS(SELECT 1 FROM spock.node WHERE node_name = 'n1');",
                &[],
            )
            .await
            .map_err(DbError::from)?
            .get(0);
        if !n1_exists {
            c1.batch_execute(
                "SELECT spock.node_create(node_name := 'n1', dsn := 'host=pgedge1 port=5432 dbname=kms user=kms password=kms');",
            )
            .await
            .map_err(DbError::from)?;
        }
        c1.batch_execute(
            "SELECT spock.repset_add_all_tables('default', ARRAY['public']); \
SELECT spock.repset_remove_table('default', 'cluster_nodes'); \
SELECT spock.repset_remove_table('default', 'object_creation_conflicts'); \
ALTER TABLE gcm_invocations ALTER COLUMN count SET (log_old_value = true, delta_apply_function = spock.delta_apply);",
        )
            .await
            .map_err(DbError::from)?;
    }

    {
        let c2 = pg2.raw_pool().get().await.map_err(DbError::from)?;
        c2.batch_execute("CREATE EXTENSION IF NOT EXISTS spock;")
            .await
            .map_err(DbError::from)?;
        let n2_exists: bool = c2
            .query_one(
                "SELECT EXISTS(SELECT 1 FROM spock.node WHERE node_name = 'n2');",
                &[],
            )
            .await
            .map_err(DbError::from)?
            .get(0);
        if !n2_exists {
            c2.batch_execute(
                "SELECT spock.node_create(node_name := 'n2', dsn := 'host=pgedge2 port=5432 dbname=kms user=kms password=kms');",
            )
            .await
            .map_err(DbError::from)?;
        }
        c2.batch_execute(
            "SELECT spock.repset_add_all_tables('default', ARRAY['public']); \
SELECT spock.repset_remove_table('default', 'cluster_nodes'); \
SELECT spock.repset_remove_table('default', 'object_creation_conflicts'); \
ALTER TABLE gcm_invocations ALTER COLUMN count SET (log_old_value = true, delta_apply_function = spock.delta_apply);",
        )
            .await
            .map_err(DbError::from)?;
    }

    // Create subscriptions and wait for initial sync
    {
        let c1 = pg1.raw_pool().get().await.map_err(DbError::from)?;
        let sub1_exists: bool = c1
            .query_one(
                "SELECT EXISTS(SELECT 1 FROM spock.subscription WHERE sub_name = 'sub_n1_n2');",
                &[],
            )
            .await
            .map_err(DbError::from)?
            .get(0);
        if !sub1_exists {
            c1.batch_execute(
                "SELECT spock.sub_create(subscription_name := 'sub_n1_n2', provider_dsn := 'host=pgedge2 port=5432 dbname=kms user=kms password=kms');",
            )
            .await
            .map_err(DbError::from)?;
        }
        c1.batch_execute("SELECT spock.sub_wait_for_sync('sub_n1_n2');")
            .await
            .map_err(DbError::from)?;
    }

    {
        let c2 = pg2.raw_pool().get().await.map_err(DbError::from)?;
        let sub2_exists: bool = c2
            .query_one(
                "SELECT EXISTS(SELECT 1 FROM spock.subscription WHERE sub_name = 'sub_n2_n1');",
                &[],
            )
            .await
            .map_err(DbError::from)?
            .get(0);
        if !sub2_exists {
            c2.batch_execute(
                "SELECT spock.sub_create(subscription_name := 'sub_n2_n1', provider_dsn := 'host=pgedge1 port=5432 dbname=kms user=kms password=kms');",
            )
            .await
            .map_err(DbError::from)?;
        }
        c2.batch_execute("SELECT spock.sub_wait_for_sync('sub_n2_n1');")
            .await
            .map_err(DbError::from)?;
    }

    // Prepare test objects
    let owner = UserId::from("pgedge_test_user");
    let key_obj = create_symmetric_key_kmip_object(
        VENDOR_ID_COSMIAN,
        &[0_u8; 32],
        &Attributes {
            cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
            ..Default::default()
        },
    )
    .map_err(|e| DbError::DatabaseError(e.to_string()))?;
    let zeroized_object = zeroized_copy(&key_obj)?;
    let attrs = Attributes::default();

    // Creates an object on pg1 (optionally `Active`) and waits until both nodes have it.
    let new_object = |active: bool| {
        let (pg1, pg2, owner, key_obj) = (&pg1, &pg2, &owner, &key_obj);
        async move {
            let uid = Uuid::new_v4().to_string();
            pg1.atomic(
                owner,
                &[AtomicOperation::Create((
                    uid.clone(),
                    owner.clone(),
                    key_obj.clone(),
                    Attributes::default(),
                    HashSet::new(),
                    String::new(),
                ))],
            )
            .await?;
            if active {
                pg1.update_state(&uid, State::Active).await?;
            }
            sync_both(pg1, pg2).await?;
            Ok::<_, DbError>(uid)
        }
    };
    let expect = |label: &str, got: Option<State>, want: State| {
        if got == Some(want) {
            Ok(())
        } else {
            Err(DbError::ServerError(format!(
                "{label}: expected {want:?}, got {got:?}"
            )))
        }
    };

    // S1: pg1 Destroyed vs pg2 Deactivated.
    let uid = new_object(false).await?;
    set_replication(&pg1, &pg2, false).await?;
    pg1.update_state(&uid, State::Destroyed).await?;
    pg2.update_state(&uid, State::Deactivated).await?;
    expect(
        "S1 isolated pg1",
        state_on(&pg1, &uid).await?,
        State::Destroyed,
    )?;
    expect(
        "S1 isolated pg2",
        state_on(&pg2, &uid).await?,
        State::Deactivated,
    )?;
    set_replication(&pg1, &pg2, true).await?;
    sync_both(&pg1, &pg2).await?;
    expect("S1 pg1", state_on(&pg1, &uid).await?, State::Destroyed)?;
    expect("S1 pg2", state_on(&pg2, &uid).await?, State::Destroyed)?;
    expect_identical_objects_row("S1", &pg1, &pg2, &uid).await?;

    // S2: pg2 Destroyed vs pg1 Deactivated (the later commit is the lower state).
    let uid = new_object(false).await?;
    set_replication(&pg1, &pg2, false).await?;
    pg2.update_state(&uid, State::Destroyed).await?;
    pg1.update_state(&uid, State::Deactivated).await?;
    expect(
        "S2 isolated pg1",
        state_on(&pg1, &uid).await?,
        State::Deactivated,
    )?;
    expect(
        "S2 isolated pg2",
        state_on(&pg2, &uid).await?,
        State::Destroyed,
    )?;
    set_replication(&pg1, &pg2, true).await?;
    sync_both(&pg1, &pg2).await?;
    expect("S2 pg1", state_on(&pg1, &uid).await?, State::Destroyed)?;
    expect("S2 pg2", state_on(&pg2, &uid).await?, State::Destroyed)?;
    expect_identical_objects_row("S2", &pg1, &pg2, &uid).await?;

    // S3: Compromised on one node, Destroyed on the other.
    let uid = new_object(false).await?;
    set_replication(&pg1, &pg2, false).await?;
    pg1.update_state(&uid, State::Compromised).await?;
    pg2.update_state(&uid, State::Destroyed).await?;
    expect(
        "S3 isolated pg1",
        state_on(&pg1, &uid).await?,
        State::Compromised,
    )?;
    expect(
        "S3 isolated pg2",
        state_on(&pg2, &uid).await?,
        State::Destroyed,
    )?;
    set_replication(&pg1, &pg2, true).await?;
    sync_both(&pg1, &pg2).await?;
    expect(
        "S3 pg1",
        state_on(&pg1, &uid).await?,
        State::Destroyed_Compromised,
    )?;
    expect(
        "S3 pg2",
        state_on(&pg2, &uid).await?,
        State::Destroyed_Compromised,
    )?;
    expect_identical_objects_row("S3", &pg1, &pg2, &uid).await?;

    // S17: the same conflicts as S1–S3, with the payloads the server's Destroy and Revoke write
    // (#1908): one transaction that rewrites the object, its embedded attributes and its stored
    // attributes (state, dates, revocation reason), then the state. Each region writes different
    // attributes; after the merge the whole `objects` row and the `object_attributes` rows must
    // be identical in both regions, not only the state. The objects start `Active`, the state a
    // Revoke moves to Deactivated; the Destroy payload is written directly (the server would
    // revoke first), since only the payload matters to the merge.
    let now = time::OffsetDateTime::now_utc();
    let lifecycle_write = |state: State, offset_secs: i64| -> DbResult<_> {
        let at = now + time::Duration::seconds(offset_secs);
        // destroy.rs: the destroyed attributes start from the embedded ones and are embedded
        // in the zeroized object; revoke.rs: the same update applies to the embedded and the
        // stored attributes.
        let mut attributes = key_obj
            .attributes()
            .map_err(|e| DbError::DatabaseError(e.to_string()))?
            .clone();
        attributes.state = Some(state);
        match state {
            State::Destroyed => attributes.destroy_date = Some(at),
            State::Compromised => attributes.compromise_date = Some(at),
            _ => attributes.deactivation_date = Some(at),
        }
        if state != State::Destroyed {
            attributes.revocation_reason = Some(RevocationReason {
                revocation_reason_code: if state == State::Compromised {
                    RevocationReasonCode::KeyCompromise
                } else {
                    RevocationReasonCode::CessationOfOperation
                },
                revocation_message: None,
            });
        }
        let mut object = if state == State::Destroyed {
            zeroized_object.clone()
        } else {
            key_obj.clone()
        };
        let key_block = object
            .key_block_mut()
            .map_err(|e| DbError::DatabaseError(e.to_string()))?;
        if let Some(KeyValue::Structure {
            attributes: embedded,
            ..
        }) = key_block.key_value.as_mut()
        {
            *embedded = Some(Box::new(attributes.clone()));
        }
        Ok((object, attributes))
    };
    for (label, (node_a, state_a), (node_b, state_b), merged) in [
        (
            "S17a",
            (&pg1, State::Destroyed),
            (&pg2, State::Deactivated),
            State::Destroyed,
        ),
        (
            "S17b",
            (&pg2, State::Destroyed),
            (&pg1, State::Deactivated),
            State::Destroyed,
        ),
        (
            "S17c",
            (&pg1, State::Compromised),
            (&pg2, State::Destroyed),
            State::Destroyed_Compromised,
        ),
        (
            "S17d",
            (&pg1, State::Destroyed),
            (&pg2, State::Compromised),
            State::Destroyed_Compromised,
        ),
        (
            "S17f",
            (&pg1, State::Compromised),
            (&pg2, State::Deactivated),
            State::Compromised,
        ),
    ] {
        let uid = new_object(true).await?;
        set_replication(&pg1, &pg2, false).await?;
        let mut compromise_reason = None;
        for (offset_secs, (node, state)) in [(0, (node_a, state_a)), (1, (node_b, state_b))] {
            let (object, attributes) = lifecycle_write(state, offset_secs)?;
            if state == State::Compromised {
                compromise_reason = serde_json::to_value(&attributes)?
                    .get("RevocationReason")
                    .cloned();
            }
            node.atomic(
                &owner,
                &[
                    AtomicOperation::UpdateObject((uid.clone(), object, attributes, None)),
                    AtomicOperation::UpdateState((uid.clone(), state)),
                ],
            )
            .await?;
        }
        // While partitioned the rows differ: proves the comparison detects a difference and
        // names the attributes column.
        match expect_identical_objects_row(label, &pg1, &pg2, &uid).await {
            Err(DbError::ServerError(message)) if message.contains("attributes") => {}
            other => {
                return Err(DbError::ServerError(format!(
                    "{label}: partitioned rows must differ in `attributes`, got {other:?}"
                )));
            }
        }
        // The dates are indexed, so the `object_attributes` rows differ as well.
        if expect_identical_object_attributes(label, &pg1, &pg2, &uid)
            .await
            .is_ok()
        {
            return Err(DbError::ServerError(format!(
                "{label}: partitioned object_attributes rows must differ"
            )));
        }
        set_replication(&pg1, &pg2, true).await?;
        sync_both(&pg1, &pg2).await?;
        expect(label, state_on(&pg1, &uid).await?, merged)?;
        expect(label, state_on(&pg2, &uid).await?, merged)?;
        expect_identical_objects_row(label, &pg1, &pg2, &uid).await?;
        expect_identical_object_attributes(label, &pg1, &pg2, &uid).await?;
        // #1933: the converged attributes describe the merged state, not the losing region's.
        expect_merged_attributes(label, &pg1, &uid, merged).await?;
        expect_merged_attributes(label, &pg2, &uid, merged).await?;
        // A merged compromise keeps the compromise reason, not the one the Destroy carried.
        if compromise_reason.is_some() {
            for pg in [&pg1, &pg2] {
                let stored = stored_attribute(pg, &uid, "RevocationReason").await?;
                if stored != compromise_reason {
                    return Err(DbError::ServerError(format!(
                        "{label}: RevocationReason {stored:?}, expected {compromise_reason:?}"
                    )));
                }
            }
        }
        // The merge marks the attribute index stale; the reindex at the next start rebuilds it
        // from the merged attributes, in both regions.
        pg1.reconcile_attribute_index().await?;
        sync_both(&pg1, &pg2).await?;
        pg2.reconcile_attribute_index().await?;
        sync_both(&pg1, &pg2).await?;
        expect_identical_object_attributes(label, &pg1, &pg2, &uid).await?;
        let indexed_date = if matches!(merged, State::Compromised) {
            "CompromiseDate"
        } else {
            "DestroyDate"
        };
        expect_indexed(label, &pg1, &uid, indexed_date).await?;
        expect_indexed(label, &pg2, &uid, indexed_date).await?;
    }

    // S17e: the region whose state lost writes the object again (attribute change, no state
    // event) after its Revoke. Replicating that write must not bring its attributes back on the
    // region that already merged: both regions re-merge and keep the later DeactivationDate.
    let uid = new_object(true).await?;
    set_replication(&pg1, &pg2, false).await?;
    for (node, state, offset_secs) in [(&pg1, State::Destroyed, 0), (&pg2, State::Deactivated, 1)] {
        let (object, attributes) = lifecycle_write(state, offset_secs)?;
        node.atomic(
            &owner,
            &[
                AtomicOperation::UpdateObject((uid.clone(), object, attributes, None)),
                AtomicOperation::UpdateState((uid.clone(), state)),
            ],
        )
        .await?;
    }
    let (object, attributes) = lifecycle_write(State::Deactivated, 2)?;
    pg2.update_object(&uid, &object, &attributes, None).await?;
    let later_deactivation = serde_json::to_value(&attributes)?
        .get("DeactivationDate")
        .cloned();
    set_replication(&pg1, &pg2, true).await?;
    sync_both(&pg1, &pg2).await?;
    for (name, pg) in [("pg1", &pg1), ("pg2", &pg2)] {
        let label = format!("S17e {name}");
        expect(&label, state_on(pg, &uid).await?, State::Destroyed)?;
        expect_merged_attributes(&label, pg, &uid, State::Destroyed).await?;
        let stored = stored_attribute(pg, &uid, "DeactivationDate").await?;
        if stored != later_deactivation || stored.is_none() {
            return Err(DbError::ServerError(format!(
                "{label}: DeactivationDate {stored:?}, expected {later_deactivation:?}"
            )));
        }
    }
    expect_identical_objects_row("S17e", &pg1, &pg2, &uid).await?;

    // S18: a state-only write (destroy after use, expiry) leaves the stored attributes as they
    // were, in every region: it is not a conflict, so nothing is merged and the rows stay equal.
    let uid = new_object(true).await?;
    let (object, attributes) = lifecycle_write(State::Destroyed, 0)?;
    pg1.atomic(
        &owner,
        &[
            AtomicOperation::UpdateObject((uid.clone(), object, attributes, None)),
            AtomicOperation::UpdateState((uid.clone(), State::Destroyed)),
        ],
    )
    .await?;
    sync_both(&pg1, &pg2).await?;
    pg1.update_state(&uid, State::Destroyed_Compromised).await?;
    sync_both(&pg1, &pg2).await?;
    for (name, pg) in [("pg1", &pg1), ("pg2", &pg2)] {
        let label = format!("S18 {name}");
        expect(
            &label,
            state_on(pg, &uid).await?,
            State::Destroyed_Compromised,
        )?;
        let stored = stored_attribute(pg, &uid, "State").await?;
        if stored != Some(serde_json::json!("Destroyed")) {
            return Err(DbError::ServerError(format!(
                "{label}: a state-only write must keep the stored State, got {stored:?}"
            )));
        }
    }
    expect_identical_objects_row("S18", &pg1, &pg2, &uid).await?;

    // S19: a replicated write without conflict is left as written: a Revoke, then a later
    // attribute change of the same region, reach the other region unchanged.
    let uid = new_object(true).await?;
    let (object, attributes) = lifecycle_write(State::Deactivated, 0)?;
    pg1.atomic(
        &owner,
        &[
            AtomicOperation::UpdateObject((uid.clone(), object, attributes, None)),
            AtomicOperation::UpdateState((uid.clone(), State::Deactivated)),
        ],
    )
    .await?;
    sync_both(&pg1, &pg2).await?;
    let (object, attributes) = lifecycle_write(State::Deactivated, 3)?;
    pg1.update_object(&uid, &object, &attributes, None).await?;
    let written = serde_json::to_value(&attributes)?;
    sync_both(&pg1, &pg2).await?;
    for (name, pg) in [("pg1", &pg1), ("pg2", &pg2)] {
        for key in ["State", "DeactivationDate", "RevocationReason"] {
            let stored = stored_attribute(pg, &uid, key).await?;
            if stored.as_ref() != written.get(key) {
                return Err(DbError::ServerError(format!(
                    "S19 {name}: {key} {stored:?}, written {:?}",
                    written.get(key)
                )));
            }
        }
    }
    expect_identical_objects_row("S19", &pg1, &pg2, &uid).await?;

    // S4: a concurrent payload write must not bring key material back on a Destroyed row.
    let uid = new_object(false).await?;
    set_replication(&pg1, &pg2, false).await?;
    pg1.atomic(
        &owner,
        &[
            AtomicOperation::UpdateObject((
                uid.clone(),
                zeroized_object.clone(),
                attrs.clone(),
                None,
            )),
            AtomicOperation::UpdateState((uid.clone(), State::Destroyed)),
        ],
    )
    .await?;
    pg2.update_object(&uid, &key_obj, &attrs, None).await?;
    expect(
        "S4 isolated pg1",
        state_on(&pg1, &uid).await?,
        State::Destroyed,
    )?;
    if state_on(&pg2, &uid).await? == Some(State::Destroyed) {
        return Err(DbError::ServerError(
            "S4: partition did not hold".to_owned(),
        ));
    }
    set_replication(&pg1, &pg2, true).await?;
    sync_both(&pg1, &pg2).await?;
    let zeroized_json = serde_json::to_string(&zeroized_object)?;
    for (name, pg) in [("pg1", &pg1), ("pg2", &pg2)] {
        expect(
            &format!("S4 {name}"),
            state_on(pg, &uid).await?,
            State::Destroyed,
        )?;
        let stored = pg
            .retrieve(&uid)
            .await?
            .ok_or_else(|| DbError::ServerError(format!("S4 {name}: object missing")))?;
        if serde_json::to_string(stored.object())? != zeroized_json {
            return Err(DbError::ServerError(format!(
                "S4 {name}: key material survived Destroy"
            )));
        }
    }

    // S5: a downgrade removes only the events its node observed.
    let uid = new_object(true).await?;
    set_replication(&pg1, &pg2, false).await?;
    pg1.update_state_allow_downgrade(&uid, State::PreActive)
        .await?;
    pg2.update_state(&uid, State::Destroyed).await?;
    expect(
        "S5 isolated pg1",
        state_on(&pg1, &uid).await?,
        State::PreActive,
    )?;
    expect(
        "S5 isolated pg2",
        state_on(&pg2, &uid).await?,
        State::Destroyed,
    )?;
    set_replication(&pg1, &pg2, true).await?;
    sync_both(&pg1, &pg2).await?;
    expect("S5 pg1", state_on(&pg1, &uid).await?, State::Destroyed)?;
    expect("S5 pg2", state_on(&pg2, &uid).await?, State::Destroyed)?;

    // S6: a downgrade replicates without concurrency.
    let uid = new_object(true).await?;
    pg1.update_state_allow_downgrade(&uid, State::PreActive)
        .await?;
    sync_both(&pg1, &pg2).await?;
    expect("S6 pg1", state_on(&pg1, &uid).await?, State::PreActive)?;
    expect("S6 pg2", state_on(&pg2, &uid).await?, State::PreActive)?;

    // S7: AES-GCM invocation counters of the two regions add up (Spock delta-apply on
    // `gcm_invocations.count`); whole-row last-update-wins would keep only one of them. The
    // first reservation is concurrent too, so the row's initial insert conflicts.
    let gcm_uid = Uuid::new_v4().to_string();
    set_replication(&pg1, &pg2, false).await?;
    pg1.reserve_gcm_invocations(&gcm_uid, 3).await?;
    pg2.reserve_gcm_invocations(&gcm_uid, 4).await?;
    set_replication(&pg1, &pg2, true).await?;
    sync_both(&pg1, &pg2).await?;
    pg1.reserve_gcm_invocations(&gcm_uid, 10).await?;
    pg2.reserve_gcm_invocations(&gcm_uid, 20).await?;
    sync_both(&pg1, &pg2).await?;
    for (name, pg) in [("pg1", &pg1), ("pg2", &pg2)] {
        let total = pg.reserve_gcm_invocations(&gcm_uid, 0).await?;
        if total != Some(37) {
            return Err(DbError::ServerError(format!(
                "S7 {name}: GCM invocation total is {total:?}, expected 37"
            )));
        }
    }

    // S8: heartbeats are per region: `cluster_nodes` is outside the replication set, so one
    // region's nodes and its elected leader never appear in (or get overwritten by) the other's.
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    pg1.record_cluster_heartbeat("region-1-node", "test", now, true, 0)
        .await?;
    sync_both(&pg1, &pg2).await?;
    if !pg2.list_cluster_nodes(0).await?.is_empty() {
        return Err(DbError::ServerError(
            "S8: cluster_nodes was replicated to the other region".to_owned(),
        ));
    }

    // S9: `ui_session_revocations` replicates, so a Web UI logout in one region is honoured by
    // the others, even when both regions revoke the same session while partitioned.
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let sid = Uuid::new_v4().to_string();
    pg1.revoke_ui_session(&sid, now + 3600, now).await?;
    sync_both(&pg1, &pg2).await?;
    if !pg2.is_ui_session_revoked(&sid).await? {
        return Err(DbError::ServerError(
            "S9: ui_session_revocations was not replicated".to_owned(),
        ));
    }
    let sid = Uuid::new_v4().to_string();
    set_replication(&pg1, &pg2, false).await?;
    pg1.revoke_ui_session(&sid, now + 3600, now).await?;
    pg2.revoke_ui_session(&sid, now + 3600, now).await?;
    set_replication(&pg1, &pg2, true).await?;
    sync_both(&pg1, &pg2).await?;
    for (name, pg) in [("pg1", &pg1), ("pg2", &pg2)] {
        if !pg.is_ui_session_revoked(&sid).await? {
            return Err(DbError::ServerError(format!(
                "S9 {name}: concurrent revocation of one session was lost"
            )));
        }
    }

    // S10: `derivation_reservations` replicates, so a derivation reserved in one region is
    // refused in the other. While partitioned, both regions can reserve the same tuple (the lag
    // window); the identical rows then converge.
    let keyset = format!("hsm::softhsm2::1::{}", Uuid::new_v4());
    let master = format!("{keyset}@1");
    let digest = "c".repeat(64);
    if !pg1
        .reserve_derivation(&master, &keyset, &digest, 256, 1)
        .await?
    {
        return Err(DbError::ServerError(
            "S10 pg1: a fresh derivation tuple was refused".to_owned(),
        ));
    }
    sync_both(&pg1, &pg2).await?;
    if pg2
        .reserve_derivation(&master, &keyset, &digest, 256, 1)
        .await?
    {
        return Err(DbError::ServerError(
            "S10: derivation_reservations was not replicated".to_owned(),
        ));
    }
    set_replication(&pg1, &pg2, false).await?;
    pg1.reserve_derivation(&master, &keyset, &digest, 256, 2)
        .await?;
    pg2.reserve_derivation(&master, &keyset, &digest, 256, 2)
        .await?;
    set_replication(&pg1, &pg2, true).await?;
    sync_both(&pg1, &pg2).await?;
    for (name, pg) in [("pg1", &pg1), ("pg2", &pg2)] {
        let max = pg.max_derivation_counter(&keyset, &digest, 256).await?;
        if max != Some(2)
            || pg
                .reserve_derivation(&master, &keyset, &digest, 256, 2)
                .await?
        {
            return Err(DbError::ServerError(format!(
                "S10 {name}: concurrent reservations did not converge (max {max:?})"
            )));
        }
    }

    // S11: `object_attributes` replicates, so Locate on a custom attribute finds an object
    // written in the other region, and two objects created concurrently while partitioned are
    // both found everywhere.
    let value = Uuid::new_v4().to_string();
    let uid = locate_index_test::create_with_custom_attribute(&pg1, &value).await?;
    sync_both(&pg1, &pg2).await?;
    if locate_index_test::locate_by_custom_attribute(&pg2, &value).await? != HashSet::from([uid]) {
        return Err(DbError::ServerError(
            "S11: object_attributes was not replicated".to_owned(),
        ));
    }
    let value = Uuid::new_v4().to_string();
    set_replication(&pg1, &pg2, false).await?;
    let a = locate_index_test::create_with_custom_attribute(&pg1, &value).await?;
    let b = locate_index_test::create_with_custom_attribute(&pg2, &value).await?;
    set_replication(&pg1, &pg2, true).await?;
    sync_both(&pg1, &pg2).await?;
    for (name, pg) in [("pg1", &pg1), ("pg2", &pg2)] {
        if locate_index_test::locate_by_custom_attribute(pg, &value).await?
            != HashSet::from([a.clone(), b.clone()])
        {
            return Err(DbError::ServerError(format!(
                "S11 {name}: concurrent objects with one custom attribute value were not both found"
            )));
        }
    }

    // S13: one UID created in both regions while partitioned (a client retrying a `Create` on
    // the other region) must end with one identical `objects` row on both nodes, whichever
    // region commits last.
    let other_key = create_symmetric_key_kmip_object(
        VENDOR_ID_COSMIAN,
        &[1_u8; 32],
        &Attributes {
            cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
            ..Default::default()
        },
    )
    .map_err(|e| DbError::DatabaseError(e.to_string()))?;
    for (first, second) in [(&pg1, &pg2), (&pg2, &pg1)] {
        let uid = Uuid::new_v4().to_string();
        set_replication(&pg1, &pg2, false).await?;
        for (pg, object) in [(first, &key_obj), (second, &other_key)] {
            pg.create(
                Some(uid.clone()),
                &owner,
                object,
                &attrs,
                &HashSet::new(),
                "",
            )
            .await?;
        }
        set_replication(&pg1, &pg2, true).await?;
        sync_both(&pg1, &pg2).await?;
        let (row1, row2) = (
            objects_row(&pg1, &uid).await?,
            objects_row(&pg2, &uid).await?,
        );
        // The rows hold key material: report only which check failed.
        if row1.is_none() || row1 != row2 {
            return Err(DbError::ServerError(format!(
                "S13: objects row of {uid} is missing or differs between pg1 and pg2"
            )));
        }
    }

    // S14: as S13, but a region writes the UID again before replication settles (#1799):
    // a) the earlier region updates it, b) the earlier region destroys it, c) the later region
    // updates it, d) the earlier region activates then updates it. The rows must be identical,
    // holding the later create's object: the earlier region's Destroy (b, e) belongs to the
    // discarded creation and no longer reaches it (#1956). (d) needs the `written_at` check: the
    // Activate event rewrites the later region's row in the apply session.
    // e) the earlier region activates then destroys it: Destroy updates the row twice in one
    // transaction.
    let other_json = serde_json::to_string(&other_key)?;
    let updated_attrs = Attributes {
        cryptographic_length: Some(256),
        ..Default::default()
    };
    // Every case runs before failing, so one report shows which cases diverge.
    let mut s14_failures = Vec::new();
    for case in ["a", "b", "c", "d", "e"] {
        for (order, first, second) in [("pg1 first", &pg1, &pg2), ("pg2 first", &pg2, &pg1)] {
            let uid = Uuid::new_v4().to_string();
            set_replication(&pg1, &pg2, false).await?;
            first
                .create(
                    Some(uid.clone()),
                    &owner,
                    &key_obj,
                    &attrs,
                    &HashSet::new(),
                    "",
                )
                .await?;
            match case {
                "a" => {
                    first
                        .update_object(&uid, &key_obj, &updated_attrs, None)
                        .await?;
                }
                "b" => {
                    first
                        .atomic(
                            &owner,
                            &[
                                AtomicOperation::UpdateObject((
                                    uid.clone(),
                                    zeroized_object.clone(),
                                    attrs.clone(),
                                    None,
                                )),
                                AtomicOperation::UpdateState((uid.clone(), State::Destroyed)),
                            ],
                        )
                        .await?;
                }
                "e" => {
                    first.update_state(&uid, State::Active).await?;
                    first
                        .atomic(
                            &owner,
                            &[
                                AtomicOperation::UpdateObject((
                                    uid.clone(),
                                    zeroized_object.clone(),
                                    updated_attrs.clone(),
                                    None,
                                )),
                                AtomicOperation::UpdateState((uid.clone(), State::Destroyed)),
                            ],
                        )
                        .await?;
                }
                "d" => {
                    first.update_state(&uid, State::Active).await?;
                    first
                        .update_object(&uid, &key_obj, &updated_attrs, None)
                        .await?;
                }
                _ => {}
            }
            second
                .create(
                    Some(uid.clone()),
                    &owner,
                    &other_key,
                    &attrs,
                    &HashSet::new(),
                    "",
                )
                .await?;
            if case == "c" {
                second
                    .update_object(&uid, &other_key, &updated_attrs, None)
                    .await?;
            }
            set_replication(&pg1, &pg2, true).await?;
            sync_both(&pg1, &pg2).await?;
            let (row1, row2) = (
                objects_row(&pg1, &uid).await?,
                objects_row(&pg2, &uid).await?,
            );
            // The rows hold key material: report only which check failed.
            if row1.is_none() || row1 != row2 {
                s14_failures.push(format!("{case} ({order}): rows missing or different"));
                continue;
            }
            let stored = pg1
                .retrieve(&uid)
                .await?
                .ok_or_else(|| DbError::ServerError(format!("S14 {case}: object missing")))?;
            let kept = stored.state() != State::Destroyed
                && serde_json::to_string(stored.object())? == other_json;
            if !kept {
                s14_failures.push(format!("{case} ({order}): later create's object not kept"));
            }
        }
    }
    if !s14_failures.is_empty() {
        return Err(DbError::ServerError(format!(
            "S14: {}",
            s14_failures.join("; ")
        )));
    }

    // S16: a UID created in both regions while partitioned, then deleted in one of them, ends
    // with the object in one region only (Spock replicates a delete by primary key and has no
    // tombstone, so the other region's insert resurrects the row on the deleting node). Running
    // the documented repair (`repair_deleted_uid`) on every node that still holds the UID must
    // leave no row of it on either node.
    for ((first, second), deleter_is_first) in [
        ((&pg1, &pg2), true),
        ((&pg1, &pg2), false),
        ((&pg2, &pg1), true),
        ((&pg2, &pg1), false),
    ] {
        let uid = Uuid::new_v4().to_string();
        let tags = HashSet::from(["s16".to_owned()]);
        set_replication(&pg1, &pg2, false).await?;
        first
            .create(Some(uid.clone()), &owner, &key_obj, &attrs, &tags, "")
            .await?;
        second
            .create(Some(uid.clone()), &owner, &other_key, &attrs, &tags, "")
            .await?;
        let deleter = if deleter_is_first { first } else { second };
        deleter.delete(&uid).await?;
        set_replication(&pg1, &pg2, true).await?;
        sync_both(&pg1, &pg2).await?;
        for pg in [&pg1, &pg2] {
            if objects_row(pg, &uid).await?.is_some() {
                repair_deleted_uid(pg, &uid).await?;
            }
        }
        sync_both(&pg1, &pg2).await?;
        for (name, pg) in [("pg1", &pg1), ("pg2", &pg2)] {
            let left = uid_rows(pg, &uid).await?;
            if left != 0 {
                return Err(DbError::ServerError(format!(
                    "S16 {name}: {left} rows of {uid} remain after the repair (deleter first: \
                     {deleter_is_first})"
                )));
            }
            // The repair is idempotent: a node that no longer holds the UID deletes it as a no-op.
            pg.delete(&uid).await?;
        }
    }

    // S20: one UID created in both regions while partitioned, as two leaders rotating one key
    // to the same `<name>@<generation>` do (#1906). As in S13, one identical row remains; the
    // discarded creation is staged exactly once, by the region whose row lost, with its key
    // material. Its publication, run by both regions while partitioned, ends with one identical
    // Deactivated copy holding that material on both nodes, out of the keyset lookups, and the
    // two copies' conflict is not staged as a new creation conflict (no chain). The publication
    // deletes the staged row, is idempotent, and a copy removed afterwards is not published
    // again. The staging table is node-local: a row written by an ordinary session on one node
    // never reaches the other.
    {
        use cosmian_kmip::kmip_2_1::kmip_types::{
            LinkType, LinkedObjectIdentifier, Name, NameType, RotateName,
        };

        let key_json = serde_json::to_string(&key_obj)?;
        let rotated_attrs = Attributes {
            cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
            name: Some(vec![Name {
                name_value: "s20".to_owned(),
                name_type: NameType::UninterpretedTextString,
            }]),
            rotate_name: Some(RotateName::text("s20")),
            rotate_generation: Some(1),
            rotate_interval: Some(3600),
            rotate_automatic: Some(true),
            ..Default::default()
        };
        let s20 = |msg: String| DbError::ServerError(format!("S20: {msg}"));
        for (order, first, second) in [("pg1 first", &pg1, &pg2), ("pg2 first", &pg2, &pg1)] {
            let uid = Uuid::new_v4().to_string();
            set_replication(&pg1, &pg2, false).await?;
            for (pg, object) in [(first, &key_obj), (second, &other_key)] {
                pg.create(
                    Some(uid.clone()),
                    &owner,
                    object,
                    &rotated_attrs,
                    &HashSet::new(),
                    "",
                )
                .await?;
            }
            let (Some(first_cid), Some(second_cid)) = (
                creation_id_of(first, &uid).await?,
                creation_id_of(second, &uid).await?,
            ) else {
                return Err(s20(format!("{order}: a creation has no creation_id")));
            };
            set_replication(&pg1, &pg2, true).await?;
            sync_both(&pg1, &pg2).await?;
            expect_identical_objects_row(&format!("S20 {order}"), &pg1, &pg2, &uid).await?;
            let kept = creation_id_of(&pg1, &uid).await?;
            let (discarded_cid, discarded_json) = if kept.as_ref() == Some(&first_cid) {
                (second_cid, &other_json)
            } else if kept.as_ref() == Some(&second_cid) {
                (first_cid, &key_json)
            } else {
                return Err(s20(format!("{order}: the row holds neither creation")));
            };

            // Exactly one staged row across the two nodes, for the discarded creation.
            let mut staged = Vec::new();
            for (pg, other) in [(&pg1, &pg2), (&pg2, &pg1)] {
                for row in staged_conflicts(pg, &uid).await? {
                    staged.push((pg, other, row));
                }
            }
            let [(holder, other, (copy_uid, staged_cid, staged_object))] = staged.as_slice() else {
                return Err(s20(format!(
                    "{order}: {} staged rows, expected 1",
                    staged.len()
                )));
            };
            // The rows hold key material: report only which check failed.
            if *copy_uid != discarded_cid
                || *staged_cid != discarded_cid
                || staged_object != discarded_json
            {
                return Err(s20(format!(
                    "{order}: the staged row is not the discarded creation"
                )));
            }

            // Both regions publish the copy while partitioned. Only the region whose row lost
            // stages it, so stage it on the other node too to cover two regions writing the
            // same copy (the publication writes a copy only when it deletes a staged row).
            stage_row(other, copy_uid, &uid, discarded_json).await?;
            let conflict = holder
                .list_unpublished_creation_conflicts(1000)
                .await?
                .into_iter()
                .find(|c| c.object_id == uid)
                .ok_or_else(|| s20(format!("{order}: the staged row is not listed")))?;
            let (object, attributes, state) = conflict.copy(VENDOR_ID_COSMIAN)?;
            set_replication(&pg1, &pg2, false).await?;
            for pg in [&pg1, &pg2] {
                if !pg
                    .publish_creation_conflict_copy(&conflict, &object, &attributes, state)
                    .await?
                {
                    return Err(s20(format!("{order}: a partitioned node did not publish")));
                }
            }
            set_replication(&pg1, &pg2, true).await?;
            sync_both(&pg1, &pg2).await?;
            expect_identical_objects_row(&format!("S20 {order} copy"), &pg1, &pg2, copy_uid)
                .await?;
            let copy = pg1
                .retrieve(copy_uid)
                .await?
                .ok_or_else(|| s20(format!("{order}: copy missing")))?;
            let discarded_key = conflict
                .object
                .key_block()
                .and_then(cosmian_kmip::kmip_2_1::kmip_data_structures::KeyBlock::key_bytes)
                .map_err(|e| s20(e.to_string()))?;
            let copy_key = copy
                .object()
                .key_block()
                .and_then(cosmian_kmip::kmip_2_1::kmip_data_structures::KeyBlock::key_bytes)
                .map_err(|e| s20(e.to_string()))?;
            if copy.state() != State::Deactivated
                || copy.attributes().name.is_some()
                || copy.attributes().rotate_name.is_some()
                || copy.attributes().get_link(LinkType::ReplacementObjectLink)
                    != Some(LinkedObjectIdentifier::TextString(uid.clone()))
                || copy.owner() != owner.as_str()
                || copy_key != discarded_key
            {
                return Err(s20(format!(
                    "{order}: the copy is not a Deactivated, unnamed, linked copy of the \
                     discarded key"
                )));
            }
            for (name, pg) in [("pg1", &pg1), ("pg2", &pg2)] {
                if !staged_conflicts(pg, copy_uid).await?.is_empty() {
                    return Err(s20(format!("{order}: {name} staged the copy (chain)")));
                }
                if pg
                    .list_unpublished_creation_conflicts(1000)
                    .await?
                    .iter()
                    .any(|c| c.object_id == uid)
                {
                    return Err(s20(format!("{order}: {name} still has a copy to publish")));
                }
                if pg
                    .find_by_rotate_name("s20", None, &owner)
                    .await?
                    .iter()
                    .any(|(found, _)| found == copy_uid)
                {
                    return Err(s20(format!("{order}: {name} keyset lookup finds the copy")));
                }
            }
            let staged_after = staged_conflicts(&pg1, &uid).await?.len()
                + staged_conflicts(&pg2, &uid).await?.len();
            if staged_after != 0 {
                return Err(s20(format!(
                    "{order}: {staged_after} staged rows after publication, expected 0"
                )));
            }
            // Idempotent: publishing again on the node that staged the row writes nothing.
            if holder
                .publish_creation_conflict_copy(&conflict, &object, &attributes, state)
                .await?
            {
                return Err(s20(format!("{order}: the copy was published twice")));
            }
            // A copy removed for good is not published again, on either node.
            holder.delete(copy_uid).await?;
            sync_both(&pg1, &pg2).await?;
            for (name, pg) in [("pg1", &pg1), ("pg2", &pg2)] {
                if pg
                    .list_unpublished_creation_conflicts(1000)
                    .await?
                    .iter()
                    .any(|c| c.copy_uid == *copy_uid)
                    || pg.retrieve(copy_uid).await?.is_some()
                {
                    return Err(s20(format!(
                        "{order}: {name} would publish the removed copy again"
                    )));
                }
            }
        }

        // The staging table is out of the replication set: a row staged by an ordinary session
        // (which Spock would forward from a replicated table) stays on its node.
        let local_copy = Uuid::new_v4().to_string();
        stage_row(&pg1, &local_copy, "s20-local", &other_json).await?;
        sync_both(&pg1, &pg2).await?;
        if !is_staged(&pg1, &local_copy).await? || is_staged(&pg2, &local_copy).await? {
            return Err(s20(
                "a staged row reached the other node: object_creation_conflicts is replicated"
                    .to_owned(),
            ));
        }
        pg1.raw_pool()
            .get()
            .await
            .map_err(DbError::from)?
            .execute(
                "DELETE FROM object_creation_conflicts WHERE copy_uid = $1",
                &[&local_copy],
            )
            .await
            .map_err(DbError::from)?;

        // A replicated update of an object created in the other region stages nothing.
        let uid = new_object(false).await?;
        pg2.update_object(&uid, &key_obj, &updated_attrs, None)
            .await?;
        sync_both(&pg1, &pg2).await?;
        // Rows written before the upgrade, or by an older release, have no creation_id: a
        // concurrent creation of such rows is converged as before and stages nothing.
        let null_uid = Uuid::new_v4().to_string();
        set_replication(&pg1, &pg2, false).await?;
        for (pg, object) in [(&pg1, &key_obj), (&pg2, &other_key)] {
            pg.create(
                Some(null_uid.clone()),
                &owner,
                object,
                &attrs,
                &HashSet::new(),
                "",
            )
            .await?;
        }
        for pg in [&pg1, &pg2] {
            pg.raw_pool()
                .get()
                .await
                .map_err(DbError::from)?
                .execute(
                    "UPDATE objects SET creation_id = NULL WHERE id = $1",
                    &[&null_uid],
                )
                .await
                .map_err(DbError::from)?;
        }
        set_replication(&pg1, &pg2, true).await?;
        sync_both(&pg1, &pg2).await?;
        expect_identical_objects_row("S20 NULL creation_id", &pg1, &pg2, &null_uid).await?;
        for (name, pg) in [("pg1", &pg1), ("pg2", &pg2)] {
            for (case, uid) in [("replicated update", &uid), ("NULL creation_id", &null_uid)] {
                if !staged_conflicts(pg, uid).await?.is_empty() {
                    return Err(s20(format!("{name}: {case} was staged")));
                }
            }
        }
    }

    // S21: as S20, but the region whose creation is discarded revokes or destroys it while
    // partitioned, before the other region writes its own creation again (#1956). That lifecycle
    // event belongs to the discarded creation: on both nodes the kept row keeps its creation,
    // state and key material, and the published copy keeps the state the discarded creation
    // reached.
    {
        use cosmian_kmip::kmip_2_1::{kmip_data_structures::KeyBlock, kmip_objects::Object};

        let s21 = |msg: String| DbError::ServerError(format!("S21: {msg}"));
        let key_bytes = |object: &Object| {
            object
                .key_block()
                .and_then(KeyBlock::key_bytes)
                .map_err(|e| s21(e.to_string()))
        };
        let kept_key = key_bytes(&other_key)?;
        for state in [State::Destroyed, State::Compromised, State::Deactivated] {
            for (order, ender, keeper) in [("pg1 ends", &pg1, &pg2), ("pg2 ends", &pg2, &pg1)] {
                let label = format!("{state:?} {order}");
                let uid = Uuid::new_v4().to_string();
                set_replication(&pg1, &pg2, false).await?;
                for (pg, object) in [(ender, &key_obj), (keeper, &other_key)] {
                    pg.create(
                        Some(uid.clone()),
                        &owner,
                        object,
                        &attrs,
                        &HashSet::new(),
                        "",
                    )
                    .await?;
                }
                // The shape of destroy.rs / revoke.rs: one transaction, object then state.
                let (object, attributes) = lifecycle_write(state, 0)?;
                ender
                    .atomic(
                        &owner,
                        &[
                            AtomicOperation::UpdateObject((uid.clone(), object, attributes, None)),
                            AtomicOperation::UpdateState((uid.clone(), state)),
                        ],
                    )
                    .await?;
                // The last write: last-update-wins keeps the keeper's creation.
                keeper
                    .update_object(&uid, &other_key, &updated_attrs, None)
                    .await?;
                let (kept_state, kept_cid) = (
                    state_on(keeper, &uid).await?,
                    creation_id_of(keeper, &uid).await?,
                );
                set_replication(&pg1, &pg2, true).await?;
                sync_both(&pg1, &pg2).await?;
                expect_identical_objects_row(&format!("S21 {label}"), &pg1, &pg2, &uid).await?;
                for (name, pg) in [("pg1", &pg1), ("pg2", &pg2)] {
                    let stored = pg
                        .retrieve(&uid)
                        .await?
                        .ok_or_else(|| s21(format!("{label}: {name} lost the row")))?;
                    // The row holds key material: report only which check failed.
                    if creation_id_of(pg, &uid).await? != kept_cid
                        || Some(stored.state()) != kept_state
                        || key_bytes(stored.object())? != kept_key
                    {
                        return Err(s21(format!(
                            "{label}: {name} kept row changed by the discarded creation's event"
                        )));
                    }
                }
                let conflict = ender
                    .list_unpublished_creation_conflicts(1000)
                    .await?
                    .into_iter()
                    .find(|c| c.object_id == uid)
                    .ok_or_else(|| s21(format!("{label}: the discarded creation is not staged")))?;
                let (object, attributes, copy_state) = conflict.copy(VENDOR_ID_COSMIAN)?;
                if !ender
                    .publish_creation_conflict_copy(&conflict, &object, &attributes, copy_state)
                    .await?
                {
                    return Err(s21(format!("{label}: the copy was not published")));
                }
                sync_both(&pg1, &pg2).await?;
                expect_identical_objects_row(
                    &format!("S21 {label} copy"),
                    &pg1,
                    &pg2,
                    &conflict.copy_uid,
                )
                .await?;
                for (name, pg) in [("pg1", &pg1), ("pg2", &pg2)] {
                    expect(
                        &format!("S21 {label} {name} copy"),
                        state_on(pg, &conflict.copy_uid).await?,
                        state,
                    )?;
                }
            }
        }
    }

    // S15: a node whose clock stepped back still replicates its updates: the `written_at` check
    // only settles rows a re-derivation rewrote, not rows replicated as written.
    let uid = new_object(false).await?;
    exec_as_replica(
        &pg1,
        "UPDATE objects SET owner = 's15_owner', written_at = written_at - interval '1 hour' \
         WHERE id = $1",
        &[&uid],
    )
    .await?;
    sync_both(&pg1, &pg2).await?;
    let got = pg2
        .retrieve(&uid)
        .await?
        .ok_or_else(|| DbError::ServerError("S15: object missing on pg2".to_owned()))?;
    if got.owner() != "s15_owner" {
        return Err(DbError::ServerError(format!(
            "S15: pg2 kept owner {}, the update with an older clock was dropped",
            got.owner()
        )));
    }

    // S12: Crypto Officer activation rows written in different regions never collide (#1762).
    // Each node has its own identity sequence and Spock does not replicate sequences, so a
    // region promoted to leader must still activate a ceremony after rows replicated from the
    // former leader, and activations written on both sides of a partition must all survive.
    let [alice, bob, carol, dave] =
        ["alice", "bob", "carol", "dave"].map(|u| format!("s12-{u}-{}", Uuid::new_v4()));
    pg1.activate_crypto_officer_ceremony("sealed-a", &alice, &alice)
        .await?;
    sync_both(&pg1, &pg2).await?;
    pg2.activate_crypto_officer_ceremony("sealed-b", &bob, &bob)
        .await?;
    set_replication(&pg1, &pg2, false).await?;
    pg1.activate_crypto_officer_ceremony("sealed-c", &carol, &carol)
        .await?;
    pg2.activate_crypto_officer_ceremony("sealed-d", &dave, &dave)
        .await?;
    set_replication(&pg1, &pg2, true).await?;
    sync_both(&pg1, &pg2).await?;
    for (name, pg) in [("pg1", &pg1), ("pg2", &pg2)] {
        for (user, sealed) in [
            (&alice, "sealed-a"),
            (&bob, "sealed-b"),
            (&carol, "sealed-c"),
            (&dave, "sealed-d"),
        ] {
            let got = pg.get_crypto_officer_activation_by(user).await?;
            if got.as_deref() != Some(sealed) {
                return Err(DbError::ServerError(format!(
                    "S12 {name}: activation of {user} is {got:?}, expected {sealed}"
                )));
            }
        }
    }

    // S13: the event tables replicate: a subscription made in one region applies in the other,
    // a dead letter is listed and deleted from either region, and a rotation warning claimed in
    // one region is not sent again by the other once replicated. While partitioned, both regions
    // can claim the same warning (the lag window); the identical rows then converge.
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let id = Uuid::new_v4().to_string();
    let subscription = EventSubscriptionRow {
        id: id.clone(),
        owner: "alice".to_owned(),
        definition: r#"{"url":"https://example.com/hook"}"#.to_owned(),
        created_at: now,
    };
    pg1.insert_event_subscription(&subscription).await?;
    let letter = EventDeadLetterRow {
        id: id.clone(),
        subscription_id: id.clone(),
        event: r#"{"id":"1"}"#.to_owned(),
        attempts: 1,
        last_error: "HTTP 503".to_owned(),
        failed_at: now,
    };
    pg2.insert_event_dead_letter(&letter, 0).await?;
    if !pg1.claim_expiry_warning(&id, 30, now, 0).await? {
        return Err(DbError::ServerError(
            "S13 pg1: a fresh expiry warning was refused".to_owned(),
        ));
    }
    sync_both(&pg1, &pg2).await?;
    if !pg2
        .list_event_subscriptions()
        .await?
        .contains(&subscription)
    {
        return Err(DbError::ServerError(
            "S13: event_subscriptions was not replicated".to_owned(),
        ));
    }
    if !pg1.delete_event_dead_letter(&id).await? {
        return Err(DbError::ServerError(
            "S13: event_dead_letters was not replicated".to_owned(),
        ));
    }
    if pg2.claim_expiry_warning(&id, 30, now, 0).await? {
        return Err(DbError::ServerError(
            "S13: event_expiry_warnings was not replicated".to_owned(),
        ));
    }
    set_replication(&pg1, &pg2, false).await?;
    pg1.claim_expiry_warning(&id, 7, now, 0).await?;
    pg2.claim_expiry_warning(&id, 7, now, 0).await?;
    set_replication(&pg1, &pg2, true).await?;
    sync_both(&pg1, &pg2).await?;
    for (name, pg) in [("pg1", &pg1), ("pg2", &pg2)] {
        if !pg
            .list_event_dead_letters(u32::MAX)
            .await?
            .iter()
            .all(|l| l.id != id)
            || pg.claim_expiry_warning(&id, 7, now, 0).await?
        {
            return Err(DbError::ServerError(format!(
                "S13 {name}: event tables did not converge"
            )));
        }
    }
    pg1.delete_event_subscription(&id).await?;

    // Grants: whole-row last-update-wins is the accepted contract; the nodes must agree and
    // the row is either gone or holds both operations.
    let uid = new_object(false).await?;
    let alice = UserId::from("alice");
    pg1.grant_operations(&uid, &alice, HashSet::from([KmipOperation::Get]))
        .await?;
    sync_both(&pg1, &pg2).await?;
    set_replication(&pg1, &pg2, false).await?;
    pg2.remove_operations(&uid, &alice, HashSet::from([KmipOperation::Get]))
        .await?;
    pg1.grant_operations(&uid, &alice, HashSet::from([KmipOperation::Encrypt]))
        .await?;
    set_replication(&pg1, &pg2, true).await?;
    sync_both(&pg1, &pg2).await?;
    let perm1 = pg1
        .list_user_operations_on_object(&uid, &alice, false)
        .await?;
    let perm2 = pg2
        .list_user_operations_on_object(&uid, &alice, false)
        .await?;
    if perm1 != perm2
        || !(perm1.is_empty()
            || perm1 == HashSet::from([KmipOperation::Get, KmipOperation::Encrypt]))
    {
        return Err(DbError::ServerError(format!(
            "read_access did not converge: pg1={perm1:?}, pg2={perm2:?}"
        )));
    }

    Ok(())
}

#[ignore = "Requires a running MySQL or MariaDB instance"]
#[tokio::test]
pub(crate) async fn test_db_mysql() -> DbResult<()> {
    log_init(option_env!("RUST_LOG"));
    // This drops a column in the shared test database, so run before the other DB tests.
    mysql_domain_column_upgrade(mysql_url()).await?;
    Box::pin(json_access(&get_mysql().await?)).await?;
    atomic_operations_stamp_domain(&get_mysql().await?).await?;
    Box::pin(find_attributes(&get_mysql().await?)).await?;
    locate_index(&get_mysql().await?).await?;
    locate_each_attribute(&get_mysql().await?).await?;
    concurrent_creates_are_all_located(&get_mysql().await?).await?;
    owner(&get_mysql().await?).await?;
    permissions(&get_mysql().await?).await?;
    Box::pin(tags(&get_mysql().await?, true)).await?;
    tx_and_list(&get_mysql().await?).await?;
    Box::pin(atomic(&get_mysql().await?)).await?;
    Box::pin(compare_and_swap_test(&get_mysql().await?)).await?;
    upsert(&get_mysql().await?).await?;
    crud(&get_mysql().await?).await?;
    get_or_insert_parameter(&get_mysql().await?).await?;
    list_uids_for_tags_test(&get_mysql().await?).await?;
    find_with_options_test(&get_mysql().await?).await?;
    find_all_uses_stored_tags_test(&get_mysql().await?).await?;
    block_cipher_mode_migration_after_json_deserialization(&get_mysql().await?).await?;
    find_due_for_rotation_test(&get_mysql().await?).await?;
    count_non_destroyed_keys_test(&get_mysql().await?).await?;
    key_inventory_test(&get_mysql().await?).await?;
    Box::pin(wrapping_key_link_test(&get_mysql().await?)).await?;
    Box::pin(update_if_version_test(&get_mysql().await?)).await?;
    gcm_invocations_test(&get_mysql().await?).await?;
    ui_session_revocation_test(&get_mysql().await?).await?;
    event_notifications_test(&get_mysql().await?).await?;
    lifecycle_state_contract_test(&get_mysql().await?).await?;
    gcm_invocations_orphan_purge_test(&get_mysql().await?, || async {
        MySqlPool::instantiate(
            option_env!("KMS_MYSQL_URL").unwrap_or("mysql://kms:kms@localhost:3306/kms"),
            false,
            None,
        )
        .await
    })
    .await?;
    gcm_invocations_purge_plan_test_mysql(
        option_env!("KMS_MYSQL_URL").unwrap_or("mysql://kms:kms@localhost:3306/kms"),
    )
    .await?;
    derivation_reservations_test(&get_mysql().await?, || async {
        MySqlPool::instantiate(
            option_env!("KMS_MYSQL_URL").unwrap_or("mysql://kms:kms@localhost:3306/kms"),
            false,
            None,
        )
        .await
    })
    .await?;
    let mysql_url = option_env!("KMS_MYSQL_URL").unwrap_or("mysql://kms:kms@localhost:3306/kms");
    attribute_index_reconcile_test(
        &get_mysql().await?,
        |uid| async move {
            let mut conn = mysql_async::Conn::new(mysql_async::Opts::from_url(mysql_url)?).await?;
            mysql_async::prelude::Queryable::query_drop(
                &mut conn,
                format!(
                    "DELETE FROM object_attributes WHERE id = '{uid}'; \
                     INSERT INTO object_attributes (id, name, inst, value) \
                     VALUES ('orphan-{uid}', 'ObjectType', 0, 'x')"
                ),
            )
            .await?;
            conn.disconnect().await?;
            Ok(())
        },
        || MySqlPool::instantiate(mysql_url, false, None),
    )
    .await?;
    // The reopen ran `purge-orphan-object-attributes` (rewritten for mismatched collations): the
    // planted orphan row must be gone.
    let mut conn = mysql_async::Conn::new(mysql_async::Opts::from_url(mysql_url)?).await?;
    let orphans: Option<u64> = mysql_async::prelude::Queryable::query_first(
        &mut conn,
        "SELECT COUNT(*) FROM object_attributes WHERE id LIKE 'orphan-%'",
    )
    .await?;
    conn.disconnect().await?;
    if orphans != Some(0) {
        return Err(DbError::DatabaseError(format!(
            "orphan object_attributes rows not purged: {orphans:?}"
        )));
    }
    Box::pin(sql_migration_tests::mysql_migration_scenarios()).await?;
    Ok(())
}

#[ignore = "Orchestrated by `mise run test:db:galera` (requires the galera Docker Compose profile)."]
#[tokio::test]
pub(crate) async fn test_db_galera_active_active() -> DbResult<()> {
    use std::collections::HashSet;

    use cosmian_kmip::{
        kmip_0::kmip_types::State,
        kmip_2_1::{
            KmipOperation, extra::tagging::VENDOR_ID_COSMIAN, kmip_attributes::Attributes,
            kmip_types::CryptographicAlgorithm, requests::create_symmetric_key_kmip_object,
        },
    };
    use cosmian_kms_interfaces::{
        AtomicOperation, EventDeadLetterRow, EventSubscriptionRow, ObjectsStore, PermissionsStore,
        UserId,
    };
    use uuid::Uuid;

    use crate::core::MainDbParams;

    log_init(option_env!("RUST_LOG"));

    let url1 = std::env::var("KMS_GALERA_1_URL")
        .unwrap_or_else(|_| "mysql://kms:kms@127.0.0.1:3310/kms".to_owned());
    let url2 = std::env::var("KMS_GALERA_2_URL")
        .unwrap_or_else(|_| "mysql://kms:kms@127.0.0.1:3311/kms".to_owned());
    // The clear on node 1 replicates.
    let my1 = MySqlPool::instantiate(&url1, true, None).await?;
    let my2 = MySqlPool::instantiate(&url2, false, None).await?;

    let owner = UserId::from("galera_test_user");
    let key_obj = create_symmetric_key_kmip_object(
        VENDOR_ID_COSMIAN,
        &[0_u8; 32],
        &Attributes {
            cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
            ..Default::default()
        },
    )
    .map_err(|e| DbError::DatabaseError(e.to_string()))?;
    let zeroized_object = zeroized_copy(&key_obj)?;
    let zeroized_json = serde_json::to_string(&zeroized_object)?;
    let attrs = Attributes::default();

    // Creates an object on node 1 (optionally `Active`); node 2 sees it (causal reads).
    let new_object = |active: bool| {
        let (my1, owner, key_obj) = (&my1, &owner, &key_obj);
        async move {
            let uid = Uuid::new_v4().to_string();
            my1.atomic(
                owner,
                &[AtomicOperation::Create((
                    uid.clone(),
                    owner.clone(),
                    key_obj.clone(),
                    Attributes::default(),
                    HashSet::new(),
                    String::new(),
                ))],
            )
            .await?;
            if active {
                my1.update_state(&uid, State::Active).await?;
            }
            Ok::<_, DbError>(uid)
        }
    };
    let expect = |label: &str, got: Option<State>, want: State| {
        if got == Some(want) {
            Ok(())
        } else {
            Err(DbError::ServerError(format!(
                "{label}: expected {want:?}, got {got:?}"
            )))
        }
    };

    // G1: Destroyed on node 1, then a stale Deactivated from node 2.
    let uid = new_object(false).await?;
    my1.update_state(&uid, State::Destroyed).await?;
    my2.update_state(&uid, State::Deactivated).await?;
    expect("G1 my1", state_on(&my1, &uid).await?, State::Destroyed)?;
    expect("G1 my2", state_on(&my2, &uid).await?, State::Destroyed)?;

    // G2: Compromised on node 1, then Destroyed on node 2.
    let uid = new_object(false).await?;
    my1.update_state(&uid, State::Compromised).await?;
    my2.update_state(&uid, State::Destroyed).await?;
    expect(
        "G2 my1",
        state_on(&my1, &uid).await?,
        State::Destroyed_Compromised,
    )?;
    expect(
        "G2 my2",
        state_on(&my2, &uid).await?,
        State::Destroyed_Compromised,
    )?;

    // G3: a payload write from the other node must not bring key material back.
    let uid = new_object(false).await?;
    my1.atomic(
        &owner,
        &[
            AtomicOperation::UpdateObject((
                uid.clone(),
                zeroized_object.clone(),
                attrs.clone(),
                None,
            )),
            AtomicOperation::UpdateState((uid.clone(), State::Destroyed)),
        ],
    )
    .await?;
    my2.update_object(&uid, &key_obj, &attrs, None).await?;
    for (name, my) in [("my1", &my1), ("my2", &my2)] {
        expect(
            &format!("G3 {name}"),
            state_on(my, &uid).await?,
            State::Destroyed,
        )?;
        let stored = my
            .retrieve(&uid)
            .await?
            .ok_or_else(|| DbError::ServerError(format!("G3 {name}: object missing")))?;
        if serde_json::to_string(stored.object())? != zeroized_json {
            return Err(DbError::ServerError(format!(
                "G3 {name}: key material survived Destroy"
            )));
        }
    }

    // G4: concurrent Destroyed and Deactivated from the two nodes both succeed (certification
    // aborts are retried) and converge on Destroyed.
    let uid = new_object(false).await?;
    let (r1, r2) = tokio::join!(
        my1.update_state(&uid, State::Destroyed),
        my2.update_state(&uid, State::Deactivated)
    );
    r1?;
    r2?;
    expect("G4 my1", state_on(&my1, &uid).await?, State::Destroyed)?;
    expect("G4 my2", state_on(&my2, &uid).await?, State::Destroyed)?;

    // G5: an explicit downgrade replicates.
    let uid = new_object(true).await?;
    my1.update_state_allow_downgrade(&uid, State::PreActive)
        .await?;
    expect("G5 my1", state_on(&my1, &uid).await?, State::PreActive)?;
    expect("G5 my2", state_on(&my2, &uid).await?, State::PreActive)?;

    // G6: concurrent AES-GCM invocation reservations add up exactly.
    let gcm_uid = Uuid::new_v4().to_string();
    for (a, b) in [(3, 4), (10, 20)] {
        let (r1, r2) = tokio::join!(
            my1.reserve_gcm_invocations(&gcm_uid, a),
            my2.reserve_gcm_invocations(&gcm_uid, b)
        );
        r1?;
        r2?;
    }
    for (name, my) in [("my1", &my1), ("my2", &my2)] {
        let total = my.reserve_gcm_invocations(&gcm_uid, 0).await?;
        if total != Some(37) {
            return Err(DbError::ServerError(format!(
                "G6 {name}: GCM invocation total is {total:?}, expected 37"
            )));
        }
    }

    // G7: Galera cannot exclude a table: `cluster_nodes` is a global view across regions.
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    my1.record_cluster_heartbeat("region-1-node", "test", now, true, 0)
        .await?;
    if !my2
        .list_cluster_nodes(0)
        .await?
        .iter()
        .any(|n| n.node_id == "region-1-node")
    {
        return Err(DbError::ServerError(
            "G7: cluster_nodes was not replicated".to_owned(),
        ));
    }

    // G7b: a Web UI session revoked by a logout on one node is refused on the other.
    let sid = Uuid::new_v4().to_string();
    my1.revoke_ui_session(&sid, now + 3600, now).await?;
    if !my2.is_ui_session_revoked(&sid).await? {
        return Err(DbError::ServerError(
            "G7b: ui_session_revocations was not replicated".to_owned(),
        ));
    }

    // G7c: a derivation tuple reserved on one node is refused on the other, and a concurrent
    // reservation of the same tuple on both nodes is won by exactly one (certification).
    let keyset = format!("hsm::softhsm2::1::{}", Uuid::new_v4());
    let master = format!("{keyset}@1");
    let digest = "c".repeat(64);
    if !my1
        .reserve_derivation(&master, &keyset, &digest, 256, 1)
        .await?
        || my2
            .reserve_derivation(&master, &keyset, &digest, 256, 1)
            .await?
    {
        return Err(DbError::ServerError(
            "G7c: derivation_reservations was not replicated".to_owned(),
        ));
    }
    let (r1, r2) = tokio::join!(
        my1.reserve_derivation(&master, &keyset, &digest, 256, 2),
        my2.reserve_derivation(&master, &keyset, &digest, 256, 2)
    );
    if !(r1? ^ r2?) {
        return Err(DbError::ServerError(
            "G7c: a concurrent derivation reservation was not won by exactly one node".to_owned(),
        ));
    }

    // G8: grants: read-modify-write can lose one side (as on PostgreSQL), but the nodes agree.
    let uid = new_object(false).await?;
    let alice = UserId::from("alice");
    my1.grant_operations(&uid, &alice, HashSet::from([KmipOperation::Get]))
        .await?;
    let (r1, r2) = tokio::join!(
        my2.remove_operations(&uid, &alice, HashSet::from([KmipOperation::Get])),
        my1.grant_operations(&uid, &alice, HashSet::from([KmipOperation::Encrypt]))
    );
    r1?;
    r2?;
    let perm1 = my1
        .list_user_operations_on_object(&uid, &alice, false)
        .await?;
    let perm2 = my2
        .list_user_operations_on_object(&uid, &alice, false)
        .await?;
    if perm1 != perm2
        || !(perm1.is_empty()
            || perm1 == HashSet::from([KmipOperation::Encrypt])
            || perm1 == HashSet::from([KmipOperation::Get, KmipOperation::Encrypt]))
    {
        return Err(DbError::ServerError(format!(
            "read_access did not converge: my1={perm1:?}, my2={perm2:?}"
        )));
    }

    // G10: `object_attributes` replicates synchronously: an object written on one node is found
    // by its custom attribute on the other, and objects created concurrently on both are all found.
    let value = Uuid::new_v4().to_string();
    let (a, b) = tokio::join!(
        locate_index_test::create_with_custom_attribute(&my1, &value),
        locate_index_test::create_with_custom_attribute(&my2, &value)
    );
    let both = HashSet::from([a?, b?]);
    for (name, my) in [("my1", &my1), ("my2", &my2)] {
        if locate_index_test::locate_by_custom_attribute(my, &value).await? != both {
            return Err(DbError::ServerError(format!(
                "G10 {name}: object_attributes did not replicate"
            )));
        }
    }

    // G11: concurrent CRLs for one issuer on the two nodes: the higher CRL Number is stored on
    // both, and a lower one written afterwards is refused (RFC 5280 §5.2.3, #1801).
    let issuer = Uuid::new_v4().to_string();
    let (t, n) = ("2026-02-01T00:00:00Z", "2026-03-01T00:00:00Z");
    let (high, low) = tokio::join!(
        my1.upsert_crl(&issuer, &[5], 105, t, n),
        my2.upsert_crl(&issuer, &[3], 103, t, n)
    );
    if !high? {
        return Err(DbError::ServerError(
            "G11: the higher CRL Number must be stored".to_owned(),
        ));
    }
    low?;
    for (name, my) in [("my1", &my1), ("my2", &my2)] {
        if my.get_crl(&issuer).await?.map(|(der, _)| der) != Some(vec![5]) {
            return Err(DbError::ServerError(format!(
                "G11 {name}: the stored CRL must be the one with CRL Number 105"
            )));
        }
    }
    if my2.upsert_crl(&issuer, &[4], 104, t, n).await? {
        return Err(DbError::ServerError(
            "G11: a lower CRL Number must not replace the stored CRL".to_owned(),
        ));
    }

    // G12: the event tables replicate synchronously: a subscription made on node 1 is listed on
    // node 2, a dead letter written on node 2 is deleted from node 1, and a rotation warning is
    // claimed by exactly one node, also when both claim it at once (certification).
    let id = Uuid::new_v4().to_string();
    let subscription = EventSubscriptionRow {
        id: id.clone(),
        owner: "alice".to_owned(),
        definition: r#"{"url":"https://example.com/hook"}"#.to_owned(),
        created_at: now,
    };
    my1.insert_event_subscription(&subscription).await?;
    if !my2
        .list_event_subscriptions()
        .await?
        .contains(&subscription)
    {
        return Err(DbError::ServerError(
            "G12: event_subscriptions was not replicated".to_owned(),
        ));
    }
    let letter = EventDeadLetterRow {
        id: id.clone(),
        subscription_id: id.clone(),
        event: r#"{"id":"1"}"#.to_owned(),
        attempts: 1,
        last_error: "HTTP 503".to_owned(),
        failed_at: now,
    };
    my2.insert_event_dead_letter(&letter, 0).await?;
    if !my1.delete_event_dead_letter(&id).await? {
        return Err(DbError::ServerError(
            "G12: event_dead_letters was not replicated".to_owned(),
        ));
    }
    if !my1.claim_expiry_warning(&id, 30, now, 0).await?
        || my2.claim_expiry_warning(&id, 30, now, 0).await?
    {
        return Err(DbError::ServerError(
            "G12: event_expiry_warnings was not replicated".to_owned(),
        ));
    }
    let (r1, r2) = tokio::join!(
        my1.claim_expiry_warning(&id, 7, now, 0),
        my2.claim_expiry_warning(&id, 7, now, 0)
    );
    if !(r1? ^ r2?) {
        return Err(DbError::ServerError(
            "G12: a concurrent expiry warning was not claimed by exactly one node".to_owned(),
        ));
    }
    my1.delete_event_subscription(&id).await?;

    // G9: scheduled jobs are mutually exclusive across the two Galera nodes.
    let params = |url: &str| MainDbParams::Mysql(url.parse().expect("valid Galera URL"), None);
    crate::core::tests::assert_cron_lock_exclusion(&params(&url1), &params(&url2), false).await;
    // A lease whose holder vanished (dropped guard) stays held until it expires, on both nodes.
    let lease = format!("lease-{}", Uuid::new_v4());
    let guard = my1
        .try_acquire_cron_lock(&lease)
        .await?
        .ok_or_else(|| DbError::ServerError("G9: node 1 must get the lease".to_owned()))?;
    if my2.try_acquire_cron_lock(&lease).await?.is_some() {
        return Err(DbError::ServerError(
            "G9: node 2 got a lease held by node 1".to_owned(),
        ));
    }
    drop(guard);
    if my2.try_acquire_cron_lock(&lease).await?.is_some() {
        return Err(DbError::ServerError(
            "G9: a dropped lease must stay held until it expires".to_owned(),
        ));
    }
    my1.expire_cron_lease(&lease).await?;
    my2.try_acquire_cron_lock(&lease)
        .await?
        .ok_or_else(|| {
            DbError::ServerError("G9: node 2 must take over an expired lease".to_owned())
        })?
        .release()
        .await?;

    Ok(())
}
