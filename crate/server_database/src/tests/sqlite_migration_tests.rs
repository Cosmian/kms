use std::{
    collections::HashSet,
    fs,
    path::{Path, PathBuf},
    time::Duration,
};

use cosmian_kmip::{
    kmip_0::kmip_types::State,
    kmip_2_1::{KmipOperation, kmip_objects::Object},
};
use cosmian_kms_interfaces::{ObjectWithMetadata, ObjectsStore, PermissionsStore, UserId};
use openssl::x509::X509;
use rusqlite::{Connection, types::Value};
use tempfile::TempDir;

use crate::{
    db_ensure, db_error,
    error::DbResult,
    stores::{
        SqlitePool,
        migrate::{
            DbParameters, DbState, MIGRATION_STEPS, Migrate,
            MigrationStep::{
                self, CertificateSerialTagBackfill, StoredStateSync, WrappingKeyIdBackfill,
            },
        },
    },
};

const TARGET: &str = "5.29.0";
const BOTH_STEPS: [MigrationStep; 2] = [WrappingKeyIdBackfill, CertificateSerialTagBackfill];
type TableRows = Vec<Vec<Value>>;

fn copy_fixture(version: &str) -> DbResult<(TempDir, PathBuf)> {
    cosmian_logger::log_init(option_env!("RUST_LOG"));
    let directory = TempDir::new()?;
    let path = directory.path().join("kms.db");
    let source = Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../test_data/db_migration"
    ))
    .join(version)
    .join("sqlite/kms.db");
    fs::copy(source, &path)?;
    Ok((directory, path))
}

fn query_rows(path: &Path, sql: &str) -> DbResult<TableRows> {
    let connection = Connection::open(path)?;
    let mut statement = connection.prepare(sql)?;
    let columns = statement.column_count();
    let rows = statement.query_map([], |row| {
        (0..columns).map(|column| row.get(column)).collect()
    })?;
    Ok(rows.collect::<Result<_, _>>()?)
}

fn preserved_data(path: &Path) -> DbResult<[TableRows; 3]> {
    Ok([
        query_rows(
            path,
            "SELECT id, object, attributes, state, owner FROM objects ORDER BY id",
        )?,
        query_rows(
            path,
            "SELECT id, tag FROM tags WHERE tag NOT GLOB '_serial=*' ORDER BY id, tag",
        )?,
        query_rows(
            path,
            "SELECT id, userid, permissions FROM read_access ORDER BY id, userid",
        )?,
    ])
}

fn complete_data(path: &Path) -> DbResult<[TableRows; 4]> {
    Ok([
        query_rows(
            path,
            "SELECT id, object, attributes, state, owner, wrapping_key_id \
             FROM objects ORDER BY id",
        )?,
        query_rows(path, "SELECT * FROM tags ORDER BY id, tag")?,
        query_rows(path, "SELECT * FROM read_access ORDER BY id, userid")?,
        query_rows(path, "SELECT * FROM parameters ORDER BY name")?,
    ])
}

fn seed_parameters(path: &Path, parameters: &[(&str, &str)]) -> DbResult<()> {
    let connection = Connection::open(path)?;
    for (name, value) in parameters {
        connection.execute(
            "INSERT INTO parameters (name, value) VALUES (?1, ?2) \
             ON CONFLICT(name) DO UPDATE SET value = excluded.value",
            [name, value],
        )?;
    }
    Ok(())
}

pub(super) async fn assert_ready<P: DbParameters>(pool: &P, target: &str) -> DbResult<()> {
    let version = pool.get_db_version().await?;
    db_ensure!(
        version.as_deref() == Some(target),
        "Expected version {target}, got {version:?}"
    );
    let state = pool.get_db_state().await?;
    db_ensure!(
        state == Some(DbState::Ready),
        "Expected ready state, got {state:?}"
    );
    Ok(())
}

pub(super) fn expect_steps(actual: &[MigrationStep], expected: &[MigrationStep]) -> DbResult<()> {
    db_ensure!(
        actual == expected,
        "Expected applied steps {expected:?}, got {actual:?}"
    );
    Ok(())
}

pub(super) async fn assert_markers<P: DbParameters>(
    pool: &P,
    completed: &[MigrationStep],
) -> DbResult<()> {
    for step in MIGRATION_STEPS {
        let actual = pool.get_parameter(step.marker()).await?;
        let expected = completed.contains(&step).then_some("true");
        db_ensure!(
            actual.as_deref() == expected,
            "Marker {}: expected {expected:?}, got {actual:?}",
            step.marker()
        );
    }
    Ok(())
}

fn assert_lock_released(path: &Path) -> DbResult<()> {
    let file = fs::File::options()
        .write(true)
        .open(path.with_file_name("kms.db.migration.lock"))?;
    file.try_lock().map_err(std::io::Error::from)?;
    Ok(())
}

fn expected_state(id: &str) -> State {
    match id {
        "mig_revoked" => State::Deactivated,
        "bulk_preactive" => State::PreActive,
        "bulk_compromised" => State::Compromised,
        "bulk_destroyed" => State::Destroyed,
        _ => State::Active,
    }
}

pub(super) async fn assert_store_objects_and_grants<P: ObjectsStore + PermissionsStore>(
    pool: &P,
    objects: &[(String, String)],
    tags_in_object_blob: bool,
) -> DbResult<()> {
    db_ensure!(
        objects.len() == 32,
        "Expected 32 fixture objects, got {}",
        objects.len()
    );
    for (id, state) in objects {
        let want_state = expected_state(id);
        db_ensure!(
            *state == want_state.to_string(),
            "Unexpected stored state for {id}: {state}"
        );
        if id == "junk_bad_json" || id == "junk_wrong_shape_json" {
            db_ensure!(
                pool.retrieve(id).await.is_err(),
                "Corrupt fixture object {id} unexpectedly deserialized"
            );
            if !tags_in_object_blob {
                let tags = pool.retrieve_tags(id).await?;
                db_ensure!(tags.contains("junk"), "Junk object {id} lost its junk tag");
            }
            continue;
        }
        let tags = pool.retrieve_tags(id).await?;
        let object = pool
            .retrieve(id)
            .await?
            .ok_or_else(|| db_error!("Fixture object {id} could not be retrieved"))?;
        db_ensure!(
            object.owner() == "admin",
            "Fixture object {id} changed owner"
        );
        db_ensure!(
            object.state() == want_state,
            "Unexpected retrieved state for {id}: {:?}",
            object.state()
        );
        let expected_tag = if id.starts_with("junk_") {
            "junk"
        } else if id.starts_with("mig_") {
            "mig"
        } else if id.starts_with("bulk_") {
            "bulk"
        } else if tags.contains("mig") {
            "mig"
        } else {
            "bulk"
        };
        db_ensure!(
            tags.contains(expected_tag),
            "Fixture object {id} lost its {expected_tag} tag"
        );
    }
    let aes_256_tags = pool.retrieve_tags("bulk_aes_256").await?;
    for tag in ["bulk", "env:prod/eu", "émoji-🔐"] {
        db_ensure!(
            aes_256_tags.contains(tag),
            "bulk_aes_256 lost tag {tag}: {aes_256_tags:?}"
        );
    }
    let orphan_tags = pool.retrieve_tags("junk_orphan_object").await?;
    if tags_in_object_blob {
        db_ensure!(
            orphan_tags.is_empty(),
            "Deleted Redis object junk_orphan_object returned tags: {orphan_tags:?}"
        );
    } else {
        db_ensure!(
            orphan_tags.contains("junk_orphan_tag"),
            "Orphan tag row for junk_orphan_object was lost"
        );
    }
    let expected = HashSet::from([
        KmipOperation::Get,
        KmipOperation::Encrypt,
        KmipOperation::Decrypt,
    ]);
    let grants = pool.list_object_operations_granted("mig_kek").await?;
    db_ensure!(
        grants.get("mig_user") == Some(&expected),
        "The mig_user permission grant changed"
    );
    let bulk_grants = pool.list_object_operations_granted("bulk_aes_256").await?;
    db_ensure!(
        bulk_grants.get("mig_user")
            == Some(&HashSet::from([
                KmipOperation::Encrypt,
                KmipOperation::Decrypt,
            ])),
        "The mig_user grant on bulk_aes_256 changed"
    );
    db_ensure!(
        bulk_grants.get("bulk_auditor")
            == Some(&HashSet::from([KmipOperation::Get, KmipOperation::Locate])),
        "The bulk_auditor grant on bulk_aes_256 changed"
    );
    let orphan_grants = pool
        .list_object_operations_granted("junk_orphan_object")
        .await?;
    db_ensure!(
        orphan_grants.get("mig_user") == Some(&HashSet::from([KmipOperation::Get])),
        "The orphan grant on junk_orphan_object changed"
    );
    Ok(())
}

async fn assert_fixture_preserved(
    pool: &SqlitePool,
    path: &Path,
    original: &[TableRows; 3],
) -> DbResult<()> {
    assert_lock_released(path)?;
    db_ensure!(
        &preserved_data(path)? == original,
        "Object payloads, states, original tags, or permissions changed"
    );
    let objects: Vec<(String, String)> = {
        let connection = Connection::open(path)?;
        let mut statement = connection.prepare("SELECT id, state FROM objects ORDER BY id")?;
        statement
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
            .collect::<Result<_, _>>()?
    };
    assert_store_objects_and_grants(pool, &objects, false).await
}

pub(super) async fn assert_wrapped_key_found<P: ObjectsStore>(pool: &P) -> DbResult<()> {
    for (kek, expected) in [
        ("mig_kek", &["bulk_sym_wrapped", "mig_wrapped"][..]),
        ("bulk_aes_256", &["bulk_wrapped_2"][..]),
        ("junk_missing_kek", &["junk_dangling_wrapped"][..]),
    ] {
        let found = pool.find_wrapped_by(kek, &UserId::from("admin")).await?;
        let mut ids: Vec<_> = found.iter().map(|(id, _, _)| id.as_str()).collect();
        ids.sort_unstable();
        db_ensure!(
            ids == expected,
            "For {kek}: expected {expected:?}, got {ids:?}"
        );
    }
    Ok(())
}

pub(super) async fn assert_serial_tag<P: ObjectsStore>(
    pool: &P,
    present: bool,
    tags_in_object_blob: bool,
) -> DbResult<()> {
    let mut seen_serials = HashSet::new();
    for cert_id in ["mig_cert", "bulk_cert_2"] {
        let cert = pool
            .retrieve(cert_id)
            .await?
            .ok_or_else(|| db_error!("Missing fixture certificate {cert_id}"))?;
        let Object::Certificate(certificate) = cert.object() else {
            return Err(db_error!("Fixture object {cert_id} is not a certificate"));
        };
        let raw_hex = X509::from_der(&certificate.certificate_value)
            .map_err(|error| db_error!("Invalid fixture X.509 DER for {cert_id}: {error}"))?
            .serial_number()
            .to_bn()
            .and_then(|bn| bn.to_hex_str())
            .map_err(|error| db_error!("Invalid fixture X.509 serial for {cert_id}: {error}"))?
            .to_string();
        let expected_tag = format!("_serial={raw_hex}");
        let tags = pool.retrieve_tags(cert_id).await?;
        let serial_tags: Vec<_> = tags
            .iter()
            .filter(|tag| tag.starts_with("_serial="))
            .map(String::as_str)
            .collect();
        let expected: &[&str] = if present {
            &[expected_tag.as_str()]
        } else {
            &[]
        };
        db_ensure!(
            serial_tags == expected,
            "For {cert_id}: expected serial tags {expected:?}, got {serial_tags:?}"
        );
        if present {
            db_ensure!(
                seen_serials.insert(expected_tag),
                "Duplicate certificate serial tag across fixture certificates for {cert_id}"
            );
        }
    }
    for junk_cert in [
        "junk_bad_json",
        "junk_bad_cert_der",
        "junk_non_cert_tagged_cert",
    ] {
        if tags_in_object_blob && junk_cert == "junk_bad_json" {
            continue;
        }
        let tags = pool.retrieve_tags(junk_cert).await?;
        db_ensure!(
            !tags.iter().any(|tag| tag.starts_with("_serial=")),
            "Junk row {junk_cert} must not receive a _serial= tag: {tags:?}"
        );
    }
    Ok(())
}

/// A new database is stamped at once; an empty schema that lost its version is stamped again.
#[tokio::test]
async fn test_sqlite_migration_empty_database_is_stamped() -> DbResult<()> {
    let directory = TempDir::new()?;
    let path = directory.path().join("kms.db");
    let (pool, applied) =
        SqlitePool::instantiate_at_version(&path, false, Some(1), env!("CARGO_PKG_VERSION"))
            .await?;
    expect_steps(&applied, &[])?;
    db_ensure!(
        !pool.has_data().await?,
        "A fresh database must have no objects"
    );
    assert_lock_released(&path)?;
    assert_ready(&pool, env!("CARGO_PKG_VERSION")).await?;
    assert_markers(&pool, &[]).await?;

    drop(pool);
    Connection::open(&path)?.execute("DELETE FROM parameters WHERE name = 'db_version'", [])?;
    let (pool, applied) = SqlitePool::instantiate_at_version(&path, false, Some(1), TARGET).await?;
    expect_steps(&applied, &[])?;
    db_ensure!(
        !pool.has_data().await?,
        "Schema-only database must remain empty"
    );
    assert_markers(&pool, &[]).await?;
    assert_ready(&pool, TARGET).await
}

/// One 5.20.0 database, migrated step by step and directly, must end identical; reopening is a no-op.
#[tokio::test]
async fn test_sqlite_migration_5_20_step_by_step_matches_direct_and_reopens_clean() -> DbResult<()>
{
    let (_step_directory, step_path) = copy_fixture("5.20.0")?;
    let (_direct_directory, direct_path) = copy_fixture("5.20.0")?;
    let original = preserved_data(&step_path)?;

    let (step, applied) =
        SqlitePool::instantiate_at_version(&step_path, false, Some(1), "5.24.0").await?;
    expect_steps(&applied, &[])?;
    assert_ready(&step, "5.24.0").await?;
    assert_markers(&step, &[]).await?;
    db_ensure!(
        step.find_wrapped_by("mig_kek", &UserId::from("admin"))
            .await?
            .is_empty(),
        "The wrapping-key backfill must not run before 5.25.0"
    );
    assert_serial_tag(&step, false, false).await?;
    assert_fixture_preserved(&step, &step_path, &original).await?;

    expect_steps(
        &step.bootstrap(false, "5.25.0").await?,
        &[WrappingKeyIdBackfill],
    )?;
    assert_ready(&step, "5.25.0").await?;
    assert_markers(&step, &[WrappingKeyIdBackfill]).await?;
    assert_wrapped_key_found(&step).await?;
    assert_serial_tag(&step, false, false).await?;
    assert_fixture_preserved(&step, &step_path, &original).await?;

    expect_steps(
        &step.bootstrap(false, TARGET).await?,
        &[CertificateSerialTagBackfill],
    )?;
    assert_ready(&step, TARGET).await?;
    assert_markers(&step, &BOTH_STEPS).await?;
    assert_serial_tag(&step, true, false).await?;
    assert_fixture_preserved(&step, &step_path, &original).await?;

    let (direct, applied) =
        SqlitePool::instantiate_at_version(&direct_path, false, Some(1), TARGET).await?;
    expect_steps(&applied, &BOTH_STEPS)?;
    assert_ready(&direct, TARGET).await?;
    assert_markers(&direct, &BOTH_STEPS).await?;
    assert_wrapped_key_found(&direct).await?;
    assert_serial_tag(&direct, true, false).await?;
    assert_fixture_preserved(&direct, &direct_path, &original).await?;
    let migrated = complete_data(&direct_path)?;
    db_ensure!(
        complete_data(&step_path)? == migrated,
        "Every row in objects, tags, read_access, and parameters must match"
    );

    drop(direct);
    let (direct, applied) =
        SqlitePool::instantiate_at_version(&direct_path, false, Some(1), TARGET).await?;
    expect_steps(&applied, &[])?;
    db_ensure!(
        migrated == complete_data(&direct_path)?,
        "Reopening changed migrated rows"
    );
    assert_ready(&direct, TARGET).await?;
    assert_fixture_preserved(&direct, &direct_path, &original).await
}

/// The later released databases migrate to the target, or are left alone when already there.
#[tokio::test]
async fn test_sqlite_migration_released_fixtures() -> DbResult<()> {
    const MIGRATION_PARAMETERS: &str = "SELECT name, value FROM parameters \
         WHERE name NOT IN ('db_version', 'db_state', 'min_compatible_version') ORDER BY name";
    // A 5.0–5.14 database recorded its creation version, so 5.14.0 offers every step and
    // `AttributesJsonb` completes as a no-op on SQLite.
    let fixtures: [(&str, Option<&str>, &[MigrationStep]); 4] = [
        ("5.24.0", None, &BOTH_STEPS),
        ("5.28.0", None, &[CertificateSerialTagBackfill]),
        ("5.29.0", None, &[]),
        ("5.20.0", Some("5.14.0"), &MIGRATION_STEPS[..3]),
    ];
    for (fixture, recorded, expected) in fixtures {
        let version = recorded.map_or_else(
            || fixture.to_owned(),
            |recorded| format!("{fixture} recorded as {recorded}"),
        );
        let (_directory, path) = copy_fixture(fixture)?;
        if let Some(recorded) = recorded {
            seed_parameters(&path, &[("db_version", recorded)])?;
        }
        let original = preserved_data(&path)?;
        // Only a database already at the target has the final schema to snapshot before opening.
        let before = if expected.is_empty() {
            Some((
                complete_data(&path)?,
                query_rows(&path, MIGRATION_PARAMETERS)?,
            ))
        } else {
            None
        };
        let (pool, applied) =
            SqlitePool::instantiate_at_version(&path, false, Some(1), TARGET).await?;
        expect_steps(&applied, expected)
            .map_err(|error| db_error!("Fixture {version}: {error}"))?;
        assert_ready(&pool, TARGET).await?;
        let markers: &[MigrationStep] = if recorded.is_some() {
            &MIGRATION_STEPS[..3]
        } else {
            &BOTH_STEPS
        };
        assert_markers(&pool, markers).await?;
        assert_wrapped_key_found(&pool).await?;
        assert_serial_tag(&pool, true, false).await?;
        assert_fixture_preserved(&pool, &path, &original).await?;
        if let Some((rows, parameters)) = before {
            let [objects, tags, access, _] = rows;
            let [after_objects, after_tags, after_access, _] = complete_data(&path)?;
            db_ensure!(
                objects == after_objects && tags == after_tags && access == after_access,
                "Opening a {version} fixture already at the target changed object, tag, or permission data"
            );
            db_ensure!(
                parameters == query_rows(&path, MIGRATION_PARAMETERS)?,
                "Opening a {version} fixture already at the target changed migration parameters"
            );
        }
    }
    Ok(())
}

/// A database that cannot be opened safely is refused without a single byte written.
#[tokio::test]
async fn test_sqlite_migration_refuses_newer_or_invalid_version_untouched() -> DbResult<()> {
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
        ("not-a-version", "not-a-version"),
    ];
    for (recorded, expected_error) in cases {
        let (_directory, path) = copy_fixture("5.20.0")?;
        seed_parameters(&path, &[("db_version", recorded)])?;
        let original_file = fs::read(&path)?;
        let wal = path.with_file_name("kms.db-wal");
        let shm = path.with_file_name("kms.db-shm");
        let error = SqlitePool::instantiate_at_version(&path, false, Some(1), TARGET)
            .await
            .err()
            .ok_or_else(|| db_error!("Version {recorded} must be refused"))?;
        db_ensure!(
            error.to_string().contains(expected_error),
            "Unexpected error for {recorded}: {error}"
        );
        // Identical bytes and no sidecars leave no way for schema or data to have changed.
        db_ensure!(
            fs::read(&path)? == original_file,
            "Refusing {recorded} changed the database file"
        );
        db_ensure!(
            !wal.try_exists()? && !shm.try_exists()?,
            "Refusing {recorded} created WAL sidecars"
        );
        assert_lock_released(&path)?;
    }
    Ok(())
}

/// `--clear-database` overrides the newer-version refusal and wipes object data.
#[tokio::test]
async fn test_sqlite_migration_clear_database() -> DbResult<()> {
    let (_directory, path) = copy_fixture("5.20.0")?;
    seed_parameters(&path, &[("db_version", "99.0.0")])?;
    let (pool, applied) = SqlitePool::instantiate_at_version(&path, true, Some(1), TARGET).await?;
    expect_steps(&applied, &[])?;
    db_ensure!(!pool.has_data().await?, "Clear left stored objects");
    db_ensure!(
        query_rows(&path, "SELECT * FROM objects")?.is_empty(),
        "Clear left objects"
    );
    db_ensure!(
        query_rows(&path, "SELECT * FROM tags")?.is_empty(),
        "Clear left tags"
    );
    db_ensure!(
        query_rows(&path, "SELECT * FROM read_access")?.is_empty(),
        "Clear left grants"
    );
    assert_ready(&pool, TARGET).await
}

/// A second instance waits for the held lock, then exactly one of two racing instances migrates.
#[tokio::test]
async fn test_sqlite_migration_lock_serializes_instances() -> DbResult<()> {
    let (_directory, path) = copy_fixture("5.20.0")?;
    let original = preserved_data(&path)?;
    let (first, first_applied) =
        SqlitePool::instantiate_at_version(&path, false, Some(1), "5.24.0").await?;
    let (second, second_applied) =
        SqlitePool::instantiate_at_version(&path, false, Some(1), "5.24.0").await?;
    expect_steps(&first_applied, &[])?;
    expect_steps(&second_applied, &[])?;
    let held = first.acquire_migration_lock().await?;
    // Real elapsed time: the lock is polled every 500 ms, so 100 ms proves the wait without a race.
    let error = tokio::time::timeout(Duration::from_millis(100), second.bootstrap(false, TARGET))
        .await
        .err()
        .ok_or_else(|| db_error!("A second pool must wait for the migration lock"))?;
    db_ensure!(
        error.to_string().contains("deadline has elapsed"),
        "Unexpected lock timeout: {error}"
    );
    drop(held);
    let (first_applied, second_applied) = tokio::join!(
        first.bootstrap(false, TARGET),
        second.bootstrap(false, TARGET)
    );
    let (first_applied, second_applied) = (first_applied?, second_applied?);
    db_ensure!(
        (first_applied == BOTH_STEPS && second_applied.is_empty())
            || (second_applied == BOTH_STEPS && first_applied.is_empty()),
        "Exactly one pool must apply both steps: {first_applied:?}, {second_applied:?}"
    );
    for pool in [&first, &second] {
        assert_ready(pool, TARGET).await?;
        assert_markers(pool, &BOTH_STEPS).await?;
    }
    assert_wrapped_key_found(&first).await?;
    assert_serial_tag(&second, true, false).await?;
    assert_fixture_preserved(&first, &path, &original).await?;
    assert_fixture_preserved(&second, &path, &original).await
}

const SYNC_TARGET: &str = "5.30.0";

fn state_rows(path: &Path) -> DbResult<Vec<[String; 4]>> {
    let connection = Connection::open(path)?;
    let mut statement =
        connection.prepare("SELECT id, state, object, attributes FROM objects ORDER BY id")?;
    let rows = statement.query_map([], |row| {
        Ok([row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?])
    })?;
    Ok(rows.collect::<Result<_, _>>()?)
}

/// One entry per key-block embedded attribute map of `object`: its `State`, if any.
fn embedded_states(object: &serde_json::Value) -> Vec<Option<&serde_json::Value>> {
    object
        .as_object()
        .into_iter()
        .flat_map(|variant| variant.values())
        .filter_map(|value| value.pointer("/KeyBlock/KeyValue/Attributes"))
        .map(|attributes| attributes.get("State"))
        .collect()
}

fn remove_states(object: &mut serde_json::Value, attributes: &mut serde_json::Value) {
    if let Some(attributes) = attributes.as_object_mut() {
        attributes.remove("State");
    }
    for value in object
        .as_object_mut()
        .into_iter()
        .flat_map(|m| m.values_mut())
    {
        if let Some(embedded) = value
            .pointer_mut("/KeyBlock/KeyValue/Attributes")
            .and_then(serde_json::Value::as_object_mut)
        {
            embedded.remove("State");
        }
    }
}

/// The 5.30.0 `StoredStateSync` contract for one `(object, attributes)` row: the attributes carry the
/// state the read path reports, the embedded attributes too (except a destroyed object's payload),
/// and nothing but `State` values differs. A row whose JSON does not parse is left untouched.
pub(super) fn assert_state_synced(
    id: &str,
    column: &str,
    before: (&str, &str),
    after: (&str, &str),
) -> DbResult<()> {
    let parse = |(object, attributes): (&str, &str)| {
        Some((
            serde_json::from_str::<serde_json::Value>(object).ok()?,
            serde_json::from_str::<serde_json::Value>(attributes).ok()?,
        ))
    };
    let (
        Some((mut before_object, mut before_attributes)),
        Some((mut after_object, mut after_attributes)),
    ) = (parse(before), parse(after))
    else {
        db_ensure!(
            before == after,
            "Row {id} with unparsable JSON was modified"
        );
        return Ok(());
    };
    let column = State::try_from(column).map_err(|error| db_error!("Row {id}: {error}"))?;
    let attributes_state = before_attributes
        .get("State")
        .and_then(|state| serde_json::from_value::<State>(state.clone()).ok());
    let expected = serde_json::to_value(ObjectWithMetadata::stored_state_precedence(
        column,
        attributes_state,
    ))?;
    db_ensure!(
        after_attributes.get("State") == Some(&expected),
        "Row {id}: attributes State must be {expected}, got {:?}",
        after_attributes.get("State")
    );
    let before_embedded = embedded_states(&before_object);
    let after_embedded = embedded_states(&after_object);
    if matches!(column, State::Destroyed | State::Destroyed_Compromised) {
        db_ensure!(
            before_embedded == after_embedded,
            "Row {id}: a destroyed object payload must keep its embedded State"
        );
    } else {
        db_ensure!(
            before_embedded.len() == after_embedded.len()
                && after_embedded.iter().all(|state| *state == Some(&expected)),
            "Row {id}: embedded State must be {expected}, got {after_embedded:?}"
        );
    }
    remove_states(&mut before_object, &mut before_attributes);
    remove_states(&mut after_object, &mut after_attributes);
    db_ensure!(
        before_object == after_object && before_attributes == after_attributes,
        "Row {id}: something other than State changed (object {}, attributes {})",
        before_object != after_object,
        before_attributes != after_attributes
    );
    Ok(())
}

/// `StoredStateSync` rewrites only `State` values, runs once, and leaves every other column alone.
#[tokio::test]
async fn test_sqlite_migration_stored_state_sync() -> DbResult<()> {
    let fixtures: [(&str, &[MigrationStep]); 2] = [
        ("5.28.0", &[CertificateSerialTagBackfill, StoredStateSync]),
        ("5.29.0", &[StoredStateSync]),
    ];
    for (fixture, expected) in fixtures {
        let (_directory, path) = copy_fixture(fixture)?;
        let before = state_rows(&path)?;
        let original = preserved_data(&path)?;
        let (pool, applied) =
            SqlitePool::instantiate_at_version(&path, false, Some(1), SYNC_TARGET).await?;
        expect_steps(&applied, expected)
            .map_err(|error| db_error!("Fixture {fixture}: {error}"))?;
        assert_ready(&pool, SYNC_TARGET).await?;

        let after = state_rows(&path)?;
        db_ensure!(
            before.len() == after.len(),
            "Fixture {fixture} changed its row count"
        );
        let mut changed = 0;
        for (old, new) in before.iter().zip(&after) {
            db_ensure!(
                old[0] == new[0] && old[1] == new[1],
                "Fixture {fixture}: row {} changed id or state column",
                old[0]
            );
            assert_state_synced(&old[0], &old[1], (&old[2], &old[3]), (&new[2], &new[3]))
                .map_err(|error| db_error!("Fixture {fixture}: {error}"))?;
            changed += usize::from(old != new);
        }
        db_ensure!(changed > 0, "Fixture {fixture} has no drifted row to sync");
        let destroyed = after
            .iter()
            .find(|row| row[0] == "bulk_destroyed")
            .ok_or_else(|| db_error!("Fixture {fixture} lost bulk_destroyed"))?;
        db_ensure!(
            serde_json::from_str::<serde_json::Value>(&destroyed[3])?.get("State")
                == Some(&serde_json::json!("Destroyed")),
            "Fixture {fixture}: bulk_destroyed attributes must now say Destroyed"
        );
        let [_, tags, access] = preserved_data(&path)?;
        db_ensure!(
            tags == original[1] && access == original[2],
            "Fixture {fixture}: tags or permissions changed"
        );
        let objects: Vec<(String, String)> = after
            .iter()
            .map(|row| (row[0].clone(), row[1].clone()))
            .collect();
        assert_store_objects_and_grants(&pool, &objects, false).await?;

        let migrated = complete_data(&path)?;
        drop(pool);
        let (pool, applied) =
            SqlitePool::instantiate_at_version(&path, false, Some(1), SYNC_TARGET).await?;
        expect_steps(&applied, &[])?;
        db_ensure!(
            migrated == complete_data(&path)?,
            "Fixture {fixture}: reopening changed migrated rows"
        );
        assert_ready(&pool, SYNC_TARGET).await?;
    }
    Ok(())
}

/// A patch rollback on a compatible database starts, keeps `db_version` at the newer writer and
/// leaves `min_compatible_version` unchanged.
#[tokio::test]
async fn test_sqlite_compatible_rollback_keeps_newer_db_version() -> DbResult<()> {
    let (_directory, path) = copy_fixture("5.20.0")?;
    let (pool, _) = SqlitePool::instantiate_at_version(&path, false, Some(1), "5.30.1").await?;
    drop(pool);

    let (pool, applied) =
        SqlitePool::instantiate_at_version(&path, false, Some(1), "5.30.0").await?;
    expect_steps(&applied, &[])?;
    assert_ready(&pool, "5.30.1").await?;
    let min_compatible = DbParameters::get_parameter(&pool, "min_compatible_version").await?;
    db_ensure!(
        min_compatible.as_deref() == Some("5.30.0"),
        "Unexpected min_compatible_version: {min_compatible:?}"
    );
    Ok(())
}

/// A crashed newer upgrade (`db_version` absent on an unversioned 5.29.0 database or still at
/// 5.30.0, `upgrading_to = 5.31.0`) is refused untouched by 5.30.0, then resumed by 5.31.0.
#[tokio::test]
async fn test_sqlite_crashed_newer_upgrade_refused_until_resumed() -> DbResult<()> {
    // 1. Unversioned 5.29.0 fixture (`db_version` absent) left mid-upgrade by 5.31.0.
    let (_unver_dir, unver_path) = copy_fixture("5.29.0")?;
    seed_parameters(
        &unver_path,
        &[("db_state", "\"upgrading\""), ("upgrading_to", "5.31.0")],
    )?;
    let before_unver = fs::read(&unver_path)?;
    let unver_err = SqlitePool::instantiate_at_version(&unver_path, false, Some(1), "5.30.0")
        .await
        .err()
        .ok_or_else(|| db_error!("5.30.0 must refuse crashed 5.31.0 upgrade on unversioned DB"))?;
    db_ensure!(
        unver_err.to_string().contains("5.31.0") && unver_err.to_string().contains("mid-migration"),
        "Unexpected error: {unver_err}"
    );
    db_ensure!(
        fs::read(&unver_path)? == before_unver,
        "Refusing an unversioned crashed upgrade modified the SQLite file"
    );

    // 2. Versioned 5.30.0 database left mid-upgrade by 5.31.0.
    let (_directory, path) = copy_fixture("5.29.0")?;
    let (pool, _) = SqlitePool::instantiate_at_version(&path, false, Some(1), "5.30.0").await?;
    drop(pool);

    seed_parameters(
        &path,
        &[("db_state", "\"upgrading\""), ("upgrading_to", "5.31.0")],
    )?;
    let before_refusal = fs::read(&path)?;
    let error = SqlitePool::instantiate_at_version(&path, false, Some(1), "5.30.0")
        .await
        .err()
        .ok_or_else(|| db_error!("5.30.0 must refuse a crashed 5.31.0 upgrade"))?;
    db_ensure!(
        error.to_string().contains("5.31.0") && error.to_string().contains("mid-migration"),
        "Unexpected error: {error}"
    );
    db_ensure!(
        fs::read(&path)? == before_refusal,
        "Refusing a crashed 5.31.0 upgrade modified the SQLite file"
    );

    let (pool, applied) =
        SqlitePool::instantiate_at_version(&path, false, Some(1), "5.31.0").await?;
    expect_steps(&applied, &[])?;
    assert_ready(&pool, "5.31.0").await?;
    db_ensure!(
        DbParameters::get_parameter(&pool, "upgrading_to")
            .await?
            .is_none(),
        "Resuming 5.31.0 must delete upgrading_to"
    );
    drop(pool);

    let (pool, _) = SqlitePool::instantiate_at_version(&path, false, Some(1), "5.30.0").await?;
    assert_ready(&pool, "5.31.0").await
}
