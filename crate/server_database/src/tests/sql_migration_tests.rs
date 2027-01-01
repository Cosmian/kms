use std::{fs, path::Path, time::Duration};

use async_trait::async_trait;
use cosmian_kms_interfaces::{ObjectsStore, PermissionsStore, UserId};
use mysql_async::{Conn, Opts, Row, prelude::Queryable};
use tokio_postgres::{Client, NoTls, SimpleQueryMessage};
use url::Url;
use uuid::Uuid;

use super::sqlite_migration_tests::{
    assert_markers, assert_ready, assert_serial_tag, assert_state_synced,
    assert_store_objects_and_grants, assert_wrapped_key_found, expect_steps,
};
use crate::{
    db_ensure, db_error,
    error::DbResult,
    stores::{
        MySqlPool, PgPool,
        migrate::{
            MIGRATION_STEPS, Migrate,
            MigrationStep::{
                self, CertificateSerialTagBackfill, StoredStateSync, WrappingKeyIdBackfill,
            },
        },
    },
};

const TARGET: &str = "5.29.0";
const BOTH_STEPS: [MigrationStep; 2] = [WrappingKeyIdBackfill, CertificateSerialTagBackfill];
const POSTGRES_URL: &str = match option_env!("KMS_POSTGRES_URL") {
    Some(url) => url,
    None => concat!("postgresql://kms:", "kms@127.0.0.1:5432/kms"),
};
const MYSQL_URL: &str = match option_env!("KMS_MYSQL_URL") {
    Some(url) => url,
    None => concat!("mysql://kms:", "kms@localhost:3306/kms"),
};
type TableRows = Vec<Vec<Option<String>>>;

pub(super) async fn postgres_client(url: &str) -> DbResult<Client> {
    let (client, connection) = tokio_postgres::connect(url, NoTls).await?;
    tokio::spawn(async move {
        if let Err(error) = connection.await {
            cosmian_logger::error!("PostgreSQL migration-test connection failed: {error}");
        }
    });
    Ok(client)
}

#[async_trait(?Send)]
trait MigrationFixture {
    type Pool: Migrate + ObjectsStore + PermissionsStore;

    const DUMP_DIR: &'static str;
    const ATTRIBUTES_TEXT: &'static str;

    async fn open(
        &self,
        clear_database: bool,
        max_connections: Option<u32>,
        target: &str,
    ) -> DbResult<(Self::Pool, Vec<MigrationStep>)>;

    async fn execute(&self, sql: &str) -> DbResult<()>;

    async fn rows(&self, sql: &str) -> DbResult<TableRows>;

    async fn reset(&self) -> DbResult<()> {
        self.execute(
            "DROP TABLE IF EXISTS read_access; \
             DROP TABLE IF EXISTS tags; \
             DROP TABLE IF EXISTS objects; \
             DROP TABLE IF EXISTS parameters; \
             DROP TABLE IF EXISTS crypto_officer_activations; \
             DROP TABLE IF EXISTS object_state_event_tombstones; \
             DROP TABLE IF EXISTS object_state_events; \
             DROP TABLE IF EXISTS object_creation_conflicts; \
             DROP TABLE IF EXISTS crls; \
             DROP TABLE IF EXISTS gcm_invocations; \
             DROP TABLE IF EXISTS derivation_reservations; \
             DROP TABLE IF EXISTS cluster_nodes;",
        )
        .await
    }

    async fn restore(&self, version: &str) -> DbResult<()> {
        self.reset().await?;
        let path = Path::new(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../test_data/db_migration"
        ))
        .join(version)
        .join(Self::DUMP_DIR)
        .join("dump.sql");
        let dump = fs::read_to_string(path)?;
        self.execute(&dump).await
    }

    async fn seed_parameters(&self, parameters: &[(&str, &str)]) -> DbResult<()> {
        for (name, value) in parameters {
            let sql = format!(
                "DELETE FROM parameters WHERE name = '{name}'; \
                 INSERT INTO parameters (name, value) VALUES ('{name}', '{value}');"
            );
            self.execute(&sql).await?;
        }
        Ok(())
    }

    async fn preserved_data(&self) -> DbResult<[TableRows; 3]> {
        Ok([
            self.rows(&format!(
                "SELECT id, object, {}, state, owner FROM objects ORDER BY id",
                Self::ATTRIBUTES_TEXT
            ))
            .await?,
            self.rows("SELECT id, tag FROM tags WHERE tag NOT LIKE '_serial=%' ORDER BY id, tag")
                .await?,
            self.rows("SELECT id, userid, permissions FROM read_access ORDER BY id, userid")
                .await?,
        ])
    }

    async fn complete_data(&self) -> DbResult<[TableRows; 4]> {
        Ok([
            self.rows(&format!(
                "SELECT id, object, {}, state, owner, wrapping_key_id \
                 FROM objects ORDER BY id",
                Self::ATTRIBUTES_TEXT
            ))
            .await?,
            self.rows("SELECT id, tag FROM tags ORDER BY id, tag")
                .await?,
            self.rows("SELECT id, userid, permissions FROM read_access ORDER BY id, userid")
                .await?,
            self.rows("SELECT name, value FROM parameters ORDER BY name")
                .await?,
        ])
    }

    async fn schema_signature(&self) -> DbResult<TableRows>;
}

struct PostgresFixture {
    url: String,
}

#[async_trait(?Send)]
impl MigrationFixture for PostgresFixture {
    type Pool = PgPool;

    const ATTRIBUTES_TEXT: &'static str = "attributes::text";
    const DUMP_DIR: &'static str = "postgresql";

    async fn open(
        &self,
        clear_database: bool,
        max_connections: Option<u32>,
        target: &str,
    ) -> DbResult<(Self::Pool, Vec<MigrationStep>)> {
        PgPool::instantiate_at_version(&self.url, clear_database, max_connections, target).await
    }

    async fn execute(&self, sql: &str) -> DbResult<()> {
        postgres_client(&self.url).await?.batch_execute(sql).await?;
        Ok(())
    }

    async fn rows(&self, sql: &str) -> DbResult<TableRows> {
        let messages = postgres_client(&self.url).await?.simple_query(sql).await?;
        let mut rows = Vec::new();
        for message in messages {
            if let SimpleQueryMessage::Row(row) = message {
                rows.push(
                    (0..row.len())
                        .map(|column| row.get(column).map(str::to_owned))
                        .collect(),
                );
            }
        }
        Ok(rows)
    }

    async fn schema_signature(&self) -> DbResult<TableRows> {
        self.rows(
            "SELECT table_name, column_name, data_type \
             FROM information_schema.columns \
             WHERE table_schema = current_schema() \
             ORDER BY table_name, ordinal_position",
        )
        .await
    }
}

struct MySqlFixture {
    url: &'static str,
}

#[async_trait(?Send)]
impl MigrationFixture for MySqlFixture {
    type Pool = MySqlPool;

    const ATTRIBUTES_TEXT: &'static str = "CAST(attributes AS CHAR)";
    const DUMP_DIR: &'static str = "mysql";

    async fn open(
        &self,
        clear_database: bool,
        max_connections: Option<u32>,
        target: &str,
    ) -> DbResult<(Self::Pool, Vec<MigrationStep>)> {
        MySqlPool::instantiate_at_version(self.url, clear_database, max_connections, target).await
    }

    async fn execute(&self, sql: &str) -> DbResult<()> {
        let opts = Opts::from_url(self.url)?;
        let mut conn = Conn::new(opts).await?;
        conn.query_drop(sql).await?;
        conn.disconnect().await?;
        Ok(())
    }

    async fn rows(&self, sql: &str) -> DbResult<TableRows> {
        let opts = Opts::from_url(self.url)?;
        let mut conn = Conn::new(opts).await?;
        let query_rows: Vec<Row> = conn.query(sql).await?;
        let mut rows = Vec::with_capacity(query_rows.len());
        for mut row in query_rows {
            let mut values = Vec::with_capacity(row.len());
            for column in 0..row.len() {
                let value = row
                    .take_opt::<Option<String>, _>(column)
                    .ok_or_else(|| db_error!("Missing MySQL result column {column}"))?
                    .map_err(|error| db_error!("Invalid MySQL result value: {error}"))?;
                values.push(value);
            }
            rows.push(values);
        }
        conn.disconnect().await?;
        Ok(rows)
    }

    async fn schema_signature(&self) -> DbResult<TableRows> {
        self.rows(
            "SELECT table_name, column_name, data_type \
             FROM information_schema.columns \
             WHERE table_schema = DATABASE() AND table_name <> 'kms_migration_lock' \
             ORDER BY table_name, ordinal_position",
        )
        .await
    }
}

async fn assert_fixture_preserved<F: MigrationFixture>(
    fixture: &F,
    pool: &F::Pool,
    original: &[TableRows; 3],
) -> DbResult<()> {
    db_ensure!(
        &fixture.preserved_data().await? == original,
        "Object payloads, states, original tags, or permissions changed"
    );
    let rows = fixture
        .rows("SELECT id, state FROM objects ORDER BY id")
        .await?;
    let mut objects = Vec::with_capacity(rows.len());
    for row in rows {
        let id = row
            .first()
            .and_then(Option::as_deref)
            .ok_or_else(|| db_error!("Fixture object row has no identifier"))?
            .to_owned();
        let state = row
            .get(1)
            .and_then(Option::as_deref)
            .ok_or_else(|| db_error!("Fixture object {id} has no state"))?
            .to_owned();
        objects.push((id, state));
    }
    assert_store_objects_and_grants(pool, &objects, false).await
}

/// A new database is stamped at once; an empty schema that lost its version is stamped again.
async fn empty_database_is_stamped<F: MigrationFixture>(fixture: &F) -> DbResult<()> {
    fixture.reset().await?;
    let (pool, applied) = fixture
        .open(false, Some(1), env!("CARGO_PKG_VERSION"))
        .await?;
    expect_steps(&applied, &[])?;
    db_ensure!(
        !pool.has_data().await?,
        "A fresh database must have no objects"
    );
    assert_ready(&pool, env!("CARGO_PKG_VERSION")).await?;
    assert_markers(&pool, &[]).await?;
    drop(pool);

    fixture
        .execute("DELETE FROM parameters WHERE name = 'db_version'")
        .await?;
    let (pool, applied) = fixture.open(false, Some(1), TARGET).await?;
    expect_steps(&applied, &[])?;
    db_ensure!(
        !pool.has_data().await?,
        "Schema-only database must remain empty"
    );
    assert_ready(&pool, TARGET).await?;
    assert_markers(&pool, &[]).await
}

/// One 5.20.0 database, migrated step by step and directly, must end identical; reopening is a
/// no-op.
async fn step_by_step_matches_direct_and_reopens_clean<F: MigrationFixture>(
    fixture: &F,
) -> DbResult<()> {
    fixture.restore("5.20.0").await?;
    let original = fixture.preserved_data().await?;
    let (pool, applied) = fixture.open(false, Some(1), "5.24.0").await?;
    expect_steps(&applied, &[])?;
    assert_ready(&pool, "5.24.0").await?;
    assert_markers(&pool, &[]).await?;
    db_ensure!(
        pool.find_wrapped_by("mig_kek", &UserId::from("admin"))
            .await?
            .is_empty(),
        "The wrapping-key backfill must not run before 5.25.0"
    );
    assert_serial_tag(&pool, false, false).await?;

    expect_steps(
        &pool.bootstrap(false, "5.25.0").await?,
        &[WrappingKeyIdBackfill],
    )?;
    assert_ready(&pool, "5.25.0").await?;
    assert_markers(&pool, &[WrappingKeyIdBackfill]).await?;
    assert_wrapped_key_found(&pool).await?;
    assert_serial_tag(&pool, false, false).await?;

    expect_steps(
        &pool.bootstrap(false, TARGET).await?,
        &[CertificateSerialTagBackfill],
    )?;
    assert_ready(&pool, TARGET).await?;
    assert_markers(&pool, &BOTH_STEPS).await?;
    assert_serial_tag(&pool, true, false).await?;
    assert_fixture_preserved(fixture, &pool, &original).await?;
    let stepwise = fixture.complete_data().await?;
    drop(pool);

    fixture.restore("5.20.0").await?;
    let (pool, applied) = fixture.open(false, Some(1), TARGET).await?;
    expect_steps(&applied, &BOTH_STEPS)?;
    let migrated = fixture.complete_data().await?;
    db_ensure!(
        migrated == stepwise,
        "Step-by-step and direct upgrades produced different rows"
    );
    assert_ready(&pool, TARGET).await?;
    assert_markers(&pool, &BOTH_STEPS).await?;
    assert_wrapped_key_found(&pool).await?;
    assert_serial_tag(&pool, true, false).await?;
    assert_fixture_preserved(fixture, &pool, &original).await?;

    drop(pool);
    let (pool, applied) = fixture.open(false, Some(1), TARGET).await?;
    expect_steps(&applied, &[])?;
    db_ensure!(
        fixture.complete_data().await? == migrated,
        "Reopening changed migrated rows"
    );
    assert_ready(&pool, TARGET).await?;
    assert_fixture_preserved(fixture, &pool, &original).await
}

/// Released databases migrate to the target. The 5.14.0-recorded row offers every step — hitting
/// MySQL's `AttributesJsonb` arm and PostgreSQL's conversion on an already-jsonb column.
async fn released_fixtures<F: MigrationFixture>(fixture: &F) -> DbResult<()> {
    let cases: [(&str, Option<&str>, &[MigrationStep]); 3] = [
        ("5.24.0", None, &BOTH_STEPS),
        ("5.28.0", None, &[CertificateSerialTagBackfill]),
        ("5.20.0", Some("5.14.0"), &MIGRATION_STEPS[..3]),
    ];
    for (version, recorded, expected) in cases {
        fixture.restore(version).await?;
        let original = fixture.preserved_data().await?;
        if let Some(recorded) = recorded {
            fixture.seed_parameters(&[("db_version", recorded)]).await?;
        }
        let (pool, applied) = fixture.open(false, Some(1), TARGET).await?;
        expect_steps(&applied, expected)
            .map_err(|error| db_error!("Fixture {version} recorded {recorded:?}: {error}"))?;
        assert_ready(&pool, TARGET).await?;
        let markers: &[MigrationStep] = if recorded.is_some() {
            &MIGRATION_STEPS[..3]
        } else {
            &BOTH_STEPS
        };
        assert_markers(&pool, markers).await?;
        assert_wrapped_key_found(&pool).await?;
        assert_serial_tag(&pool, true, false).await?;
        assert_fixture_preserved(fixture, &pool, &original).await?;
    }
    Ok(())
}

async fn newer_database_is_refused<F: MigrationFixture>(fixture: &F) -> DbResult<()> {
    let cases = [
        (
            "99.0.0",
            "Database Error: Database version 99.0.0 is newer than this KMS server version \
             5.29.0: refusing to start. Upgrade the KMS server to 99.0.0 or later.",
        ),
        (
            "4.20.0",
            "Database Error: Legacy database: recorded version 4.20.0 is older than the minimum \
             supported version 5.0.0 (pre-5.0.0 data is unsupported; export and re-import).",
        ),
    ];
    for (recorded, expected_error) in cases {
        fixture.restore("5.20.0").await?;
        let original = fixture.preserved_data().await?;
        fixture.seed_parameters(&[("db_version", recorded)]).await?;
        let schema = fixture.schema_signature().await?;
        let error = fixture
            .open(false, Some(1), TARGET)
            .await
            .err()
            .ok_or_else(|| db_error!("Version {recorded} must be refused"))?;
        db_ensure!(
            error.to_string() == expected_error,
            "Unexpected error for {recorded}: {error}"
        );
        db_ensure!(
            fixture.schema_signature().await? == schema,
            "Refusing {recorded} changed the schema"
        );
        db_ensure!(
            fixture.preserved_data().await? == original,
            "Refusing {recorded} changed fixture data"
        );
    }
    Ok(())
}

async fn clear_database<F: MigrationFixture>(fixture: &F) -> DbResult<()> {
    fixture.restore("5.20.0").await?;
    fixture.seed_parameters(&[("db_version", "99.0.0")]).await?;
    let (pool, applied) = fixture.open(true, Some(1), TARGET).await?;
    expect_steps(&applied, &[])?;
    db_ensure!(!pool.has_data().await?, "Clear left stored objects");
    db_ensure!(
        fixture.rows("SELECT id FROM objects").await?.is_empty(),
        "Clear left objects"
    );
    db_ensure!(
        fixture.rows("SELECT id FROM tags").await?.is_empty(),
        "Clear left tags"
    );
    db_ensure!(
        fixture.rows("SELECT id FROM read_access").await?.is_empty(),
        "Clear left grants"
    );
    assert_ready(&pool, TARGET).await
}

/// Two racing instances apply the steps once; a held lock blocks a second pool until released.
async fn lock_serializes_instances<F: MigrationFixture>(fixture: &F) -> DbResult<()> {
    fixture.restore("5.20.0").await?;
    let original = fixture.preserved_data().await?;
    let (first, second) = tokio::join!(
        fixture.open(false, Some(1), TARGET),
        fixture.open(false, Some(1), TARGET)
    );
    let (first, first_applied) = first?;
    let (second, second_applied) = second?;
    db_ensure!(
        (first_applied == BOTH_STEPS && second_applied.is_empty())
            || (second_applied == BOTH_STEPS && first_applied.is_empty()),
        "Exactly one pool must apply both steps: {first_applied:?}, {second_applied:?}"
    );
    assert_ready(&first, TARGET).await?;
    assert_ready(&second, TARGET).await?;
    assert_markers(&first, &BOTH_STEPS).await?;
    assert_markers(&second, &BOTH_STEPS).await?;
    assert_wrapped_key_found(&first).await?;
    assert_serial_tag(&second, true, false).await?;
    assert_fixture_preserved(fixture, &first, &original).await?;
    assert_fixture_preserved(fixture, &second, &original).await?;

    let held = first.acquire_migration_lock().await?;
    let error = tokio::time::timeout(Duration::from_secs(2), second.bootstrap(false, "5.30.0"))
        .await
        .err()
        .ok_or_else(|| db_error!("A second pool must wait for the migration lock"))?;
    db_ensure!(
        error.to_string().contains("deadline has elapsed"),
        "Unexpected lock timeout: {error}"
    );
    drop(held);
    expect_steps(
        &second.bootstrap(false, "5.30.0").await?,
        &[StoredStateSync],
    )?;
    assert_ready(&second, "5.30.0").await
}

async fn shared_migration_scenarios<F: MigrationFixture>(fixture: &F) -> DbResult<()> {
    empty_database_is_stamped(fixture).await?;
    step_by_step_matches_direct_and_reopens_clean(fixture).await?;
    released_fixtures(fixture).await?;
    stored_state_sync(fixture).await?;
    newer_database_is_refused(fixture).await?;
    clear_database(fixture).await?;
    lock_serializes_instances(fixture).await
}

fn first_value(rows: &TableRows, description: &str) -> DbResult<String> {
    rows.first()
        .and_then(|row| row.first())
        .and_then(Option::as_ref)
        .cloned()
        .ok_or_else(|| db_error!("Missing {description}"))
}

async fn postgresql_5_14_fixture(fixture: &PostgresFixture) -> DbResult<()> {
    fixture.restore("5.14.0").await?;
    let original = fixture.preserved_data().await?;
    let before = fixture
        .rows(
            "SELECT data_type FROM information_schema.columns \
             WHERE table_schema = current_schema() AND table_name = 'objects' \
             AND column_name = 'attributes'",
        )
        .await?;
    db_ensure!(
        first_value(&before, "PostgreSQL attributes type")? == "json",
        "The 5.14.0 fixture must start with a json attributes column"
    );
    let (pool, applied) = fixture.open(false, Some(1), TARGET).await?;
    expect_steps(&applied, &MIGRATION_STEPS[..3])?;
    let after = fixture
        .rows(
            "SELECT data_type FROM information_schema.columns \
             WHERE table_schema = current_schema() AND table_name = 'objects' \
             AND column_name = 'attributes'",
        )
        .await?;
    db_ensure!(
        first_value(&after, "PostgreSQL converted attributes type")? == "jsonb",
        "The 5.14.0 fixture attributes column was not converted to jsonb"
    );
    assert_ready(&pool, TARGET).await?;
    assert_markers(&pool, &MIGRATION_STEPS[..3]).await?;
    assert_wrapped_key_found(&pool).await?;
    assert_serial_tag(&pool, true, false).await?;
    assert_fixture_preserved(fixture, &pool, &original).await
}

fn cell(row: &[Option<String>], index: usize) -> DbResult<&str> {
    row.get(index)
        .and_then(Option::as_deref)
        .ok_or_else(|| db_error!("Missing column {index} in a state-sync row"))
}

/// `StoredStateSync` on a database recorded at 5.29.0: exactly that step runs, only `State`
/// values change, and a reopen applies nothing.
async fn stored_state_sync<F: MigrationFixture>(fixture: &F) -> DbResult<()> {
    const SYNC_TARGET: &str = "5.30.0";
    let select = format!(
        "SELECT id, state, object, {} FROM objects ORDER BY id",
        F::ATTRIBUTES_TEXT
    );
    fixture.restore("5.28.0").await?;
    let (pool, applied) = fixture.open(false, Some(1), TARGET).await?;
    expect_steps(&applied, &[CertificateSerialTagBackfill])?;
    drop(pool);
    let before = fixture.rows(&select).await?;
    let original = fixture.preserved_data().await?;

    let (pool, applied) = fixture.open(false, Some(1), SYNC_TARGET).await?;
    expect_steps(&applied, &[StoredStateSync])?;
    assert_ready(&pool, SYNC_TARGET).await?;
    assert_markers(
        &pool,
        &[
            WrappingKeyIdBackfill,
            CertificateSerialTagBackfill,
            StoredStateSync,
        ],
    )
    .await?;
    let after = fixture.rows(&select).await?;
    db_ensure!(
        before.len() == after.len(),
        "The sync changed the row count"
    );
    let mut changed = 0;
    for (old, new) in before.iter().zip(&after) {
        let id = cell(old, 0)?;
        db_ensure!(
            id == cell(new, 0)? && cell(old, 1)? == cell(new, 1)?,
            "Row {id} changed id or state column"
        );
        assert_state_synced(
            id,
            cell(old, 1)?,
            (cell(old, 2)?, cell(old, 3)?),
            (cell(new, 2)?, cell(new, 3)?),
        )?;
        changed += usize::from(old != new);
    }
    db_ensure!(changed > 0, "The 5.28.0 fixture has no drifted row to sync");
    let destroyed = after
        .iter()
        .find(|row| cell(row, 0).is_ok_and(|id| id == "bulk_destroyed"))
        .ok_or_else(|| db_error!("The fixture lost bulk_destroyed"))?;
    db_ensure!(
        serde_json::from_str::<serde_json::Value>(cell(destroyed, 3)?)?.get("State")
            == Some(&serde_json::json!("Destroyed")),
        "bulk_destroyed attributes must now say Destroyed"
    );
    let [_, tags, access] = fixture.preserved_data().await?;
    db_ensure!(
        tags == original[1] && access == original[2],
        "Tags or permissions changed"
    );
    let mut objects = Vec::with_capacity(after.len());
    for row in &after {
        objects.push((cell(row, 0)?.to_owned(), cell(row, 1)?.to_owned()));
    }
    assert_store_objects_and_grants(&pool, &objects, false).await?;

    let migrated = fixture.complete_data().await?;
    drop(pool);
    let (pool, applied) = fixture.open(false, Some(1), SYNC_TARGET).await?;
    expect_steps(&applied, &[])?;
    db_ensure!(
        fixture.complete_data().await? == migrated,
        "Reopening changed migrated rows"
    );
    assert_ready(&pool, SYNC_TARGET).await
}

async fn postgresql_reopen_does_not_rebuild_index(fixture: &PostgresFixture) -> DbResult<()> {
    fixture.restore("5.20.0").await?;
    let (pool, applied) = fixture.open(false, Some(1), TARGET).await?;
    expect_steps(&applied, &BOTH_STEPS)?;
    let before = fixture
        .rows("SELECT pg_relation_filenode('idx_objects_type_state'::regclass)::text")
        .await?;
    expect_steps(&pool.bootstrap(false, TARGET).await?, &[])?;
    let after = fixture
        .rows("SELECT pg_relation_filenode('idx_objects_type_state'::regclass)::text")
        .await?;
    db_ensure!(
        first_value(&before, "PostgreSQL index filenode before reopen")?
            == first_value(&after, "PostgreSQL index filenode after reopen")?,
        "Reopening rebuilt idx_objects_type_state"
    );
    Ok(())
}

#[ignore = "Requires a running PostgreSQL instance"]
#[tokio::test]
async fn test_db_postgresql_migration() -> DbResult<()> {
    cosmian_logger::log_init(option_env!("RUST_LOG"));
    let database = format!("kms_mig_{}", Uuid::new_v4().simple());
    let admin = postgres_client(POSTGRES_URL).await?;
    admin
        .batch_execute(&format!("CREATE DATABASE {database}"))
        .await?;
    drop(admin);

    let mut url = Url::parse(POSTGRES_URL)
        .map_err(|error| db_error!("Invalid PostgreSQL migration-test URL: {error}"))?;
    url.set_path(&format!("/{database}"));
    let fixture = PostgresFixture {
        url: url.to_string(),
    };
    let result = async {
        shared_migration_scenarios(&fixture).await?;
        postgresql_5_14_fixture(&fixture).await?;
        postgresql_reopen_does_not_rebuild_index(&fixture).await
    }
    .await;

    let admin = postgres_client(POSTGRES_URL).await?;
    let dropped = admin
        .batch_execute(&format!("DROP DATABASE {database} WITH (FORCE)"))
        .await
        .map_err(Into::into);
    result.and(dropped)
}

pub(super) async fn mysql_migration_scenarios() -> DbResult<()> {
    let fixture = MySqlFixture { url: MYSQL_URL };
    let result = shared_migration_scenarios(&fixture).await;
    let cleanup = MySqlPool::instantiate(MYSQL_URL, true, None)
        .await
        .map(drop);
    result.and(cleanup)
}
