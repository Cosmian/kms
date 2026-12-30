use std::{
    env, fs,
    future::Future,
    net::TcpListener,
    path::{Path, PathBuf},
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
        mpsc,
    },
    thread::{self, JoinHandle},
    time::Duration,
    vec,
};

/// Global counter ensuring unique temp directories even when multiple tests
/// start within the same clock tick (macOS `SystemTime` resolution = 1 µs).
static TEST_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

use actix_server::ServerHandle;
use cosmian_kms_client::{
    GmailApiConf, KmsClient, KmsClientConfig, KmsClientError,
    cosmian_kmip::{
        KmipResultHelper, SensitiveString, kmip_2_1::extra::tagging::VENDOR_ID_COSMIAN,
    },
    kmip_0::kmip_types::CryptographicUsageMask,
    kmip_2_1::{
        kmip_attributes::Attributes,
        kmip_objects::ObjectType,
        kmip_operations::{Create, Destroy, Locate},
        kmip_types::{CryptographicAlgorithm, UniqueIdentifier},
    },
    kms_client_bail, kms_client_error,
    reexport::cosmian_http_client::HttpClientConfig,
};
use cosmian_kms_server::{
    config::{ClapConfig, ServerParams},
    error::KmsError,
    start_kms_server::start_kms_server,
};
use cosmian_logger::{error, info, trace, warn};
use tokio::sync::OnceCell;

use crate::test_jwt::{AUTH0_TOKEN, AUTH0_TOKEN_USER};

/// To run most tests in parallel,
/// We use that to avoid trying to start N KMS servers (one per test)
/// with a default configuration.
/// Otherwise, we get: "Address already in use (os error 98)"
/// for N-1 tests.
pub(crate) static ONCE: OnceCell<TestsContext> = OnceCell::const_new();
pub(crate) static ONCE_SERVER_WITH_AUTH: OnceCell<TestsContext> = OnceCell::const_new();
pub(crate) static ONCE_SERVER_WITH_JWT_AUTH: OnceCell<TestsContext> = OnceCell::const_new();
pub(crate) static ONCE_SERVER_WITH_NON_REVOCABLE_KEY: OnceCell<TestsContext> =
    OnceCell::const_new();
pub(crate) static ONCE_SERVER_WITH_HSM: OnceCell<TestsContext> = OnceCell::const_new();
pub(crate) static ONCE_SERVER_WITH_KEK: OnceCell<TestsContext> = OnceCell::const_new();
/// Dedicated cell for the three-SoftHSM2 multi-instance test server.
/// Uses `hsm:` (old single config on slot 1) + two `[[hsm_instances]]` entries
/// (new config on slots 2 and 3).  Slot IDs are read from `HSM_SLOT_ID_1/2/3`.
pub(crate) static ONCE_SERVER_WITH_THREE_SOFTHSM2: OnceCell<TestsContext> = OnceCell::const_new();
pub(crate) static ONCE_SERVER_WITH_CRYPTO_OFFICER_USERS: OnceCell<TestsContext> =
    OnceCell::const_new();
/// Dedicated cell for the `test_crypto_officer_users` test which needs both the owner
/// *and* a second privileged identity (`user.privileged@acme.com`) in the list.
/// A separate cell prevents the race with `privilege_bypass` tests that share
/// `ONCE_SERVER_WITH_CRYPTO_OFFICER_USERS` but only register the owner.
pub(crate) static ONCE_SERVER_WITH_MULTI_CRYPTO_OFFICER_USERS: OnceCell<TestsContext> =
    OnceCell::const_new();
/// Dedicated cell for the key lifecycle event notification tests.
pub(crate) static ONCE_SERVER_WITH_EVENTS: OnceCell<TestsContext> = OnceCell::const_new();
/// Dedicated cell for ceremony-mode tests (`require_ceremony = true`).
/// Loaded from `test_configs/server/rbac/crypto_officers.toml`.
pub(crate) static ONCE_SERVER_CEREMONY: OnceCell<TestsContext> = OnceCell::const_new();
#[cfg(feature = "non-fips")]
pub(crate) static ONCE_PQC_TLS: OnceCell<TestsContext> = OnceCell::const_new();

/// Ensure localhost bypasses any corporate proxy for tests.
/// When `HTTP_PROXY`/`HTTPS_PROXY` are set, add standard loopback hosts
/// to `NO_PROXY` so local test servers are reachable.
#[expect(unsafe_code, reason = "std::env::set_var is unsafe in edition 2024")]
fn ensure_no_proxy_for_localhost() {
    let has_http_proxy = env::var_os("HTTP_PROXY").is_some()
        || env::var_os("http_proxy").is_some()
        || env::var_os("HTTPS_PROXY").is_some()
        || env::var_os("https_proxy").is_some();

    if !has_http_proxy {
        return;
    }

    // Existing NO_PROXY entries, normalized to a comma-separated list
    let existing = env::var("NO_PROXY")
        .ok()
        .or_else(|| env::var("no_proxy").ok())
        .unwrap_or_default();

    // Always include common loopback hosts
    let required = ["localhost", "127.0.0.1", "::1"];

    // Build a normalized set
    let mut parts: Vec<String> = existing
        .split(',')
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .collect();

    for &r in &required {
        if !parts.iter().any(|p| p.eq_ignore_ascii_case(r)) {
            parts.push(r.to_owned());
        }
    }

    let updated = parts.join(",");
    // Set both uppercase and lowercase to cover different libraries' expectations
    unsafe {
        env::set_var("NO_PROXY", &updated);
        env::set_var("no_proxy", &updated);
    }
    trace!("Ensured NO_PROXY for localhost: {}", updated);
}

/// As a last resort for reliability, clear proxy env vars for the test process
/// so localhost traffic is never sent through a corporate proxy.
#[expect(unsafe_code, reason = "std::env::remove_var is unsafe in edition 2024")]
fn disable_proxies_for_tests() {
    // Only clear if a proxy is set; keep environment untouched otherwise.
    let has_proxy = env::var_os("HTTP_PROXY").is_some()
        || env::var_os("http_proxy").is_some()
        || env::var_os("HTTPS_PROXY").is_some()
        || env::var_os("https_proxy").is_some();
    if !has_proxy {
        return;
    }
    // Remove all common proxy variables to avoid library-specific behaviors.
    unsafe {
        env::remove_var("HTTP_PROXY");
        env::remove_var("http_proxy");
        env::remove_var("HTTPS_PROXY");
        env::remove_var("https_proxy");
    }
    trace!("Disabled HTTP(S)_PROXY for test run to protect localhost");
}

// Small utilities to reduce repetition
#[inline]
fn root_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// Returns the absolute path to a test server TOML configuration file.
///
/// `name` should be a path relative to `test_configs/server` (e.g. `"auth/plain.toml"`).
/// This resolves correctly regardless of which crate is calling it.
#[must_use]
pub fn test_config_path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../test_configs/server")
        .join(name)
}

/// Like [`test_config_path`] but resolves paths under the `hsm/` sub-directory.
#[must_use]
pub fn hsm_config_path(name: &str) -> PathBuf {
    test_config_path("hsm").join(name)
}

fn path_to_string(p: &Path) -> Result<String, KmsClientError> {
    p.to_str()
        .map(str::to_owned)
        .ok_or_else(|| KmsClientError::Default("Can't convert path to string".to_owned()))
}

/// Start a test KMS server in a thread with the default options:
/// No TLS, no certificate authentication
/// # Panics
/// - if the server fails to start
pub async fn start_test_kms_server_with_config(mut config: ClapConfig) -> &'static TestsContext {
    trace!("Starting test server with config : {:#?}", config);
    ONCE.get_or_try_init(|| {
        Box::pin(async move {
            // Allocate a dynamic port to avoid conflicts with other test servers.
            // The returned listener is kept alive and passed to the server so
            // the port is never released between allocation and bind.
            let listeners = allocate_dynamic_port(&mut config)?;
            let server_params = ServerParams::try_from(config).context(
                "Failed to create ServerParams from ClapConfig in start_default_test_kms_server",
            )?;
            start_from_server_params(server_params, listeners).await
        })
    })
    .await
    .unwrap_or_else(|e| {
        error!("failed to start default test server: {e}");
        std::process::abort();
    })
}

/// Override the database backend used by `start_default_test_kms_server` via the
/// `KMS_TEST_DB` environment variable.
///
/// | `KMS_TEST_DB` value              | Backend        | Required env var(s)                          |
/// |----------------------------------|----------------|----------------------------------------------|
/// | unset / `sqlite`                 | SQLite         | —                                            |
/// | `postgresql` / `postgres`        | PostgreSQL     | `KMS_POSTGRES_URL` (falls back to localhost) |
/// | `mysql` / `mariadb`              | MySQL/MariaDB  | `KMS_MYSQL_URL` (falls back to localhost)    |
/// | `redis-findex` / `redis` (non-FIPS only) | Redis-findex | `KMS_REDIS_URL` or `REDIS_HOST`      |
fn apply_test_db_override(config: &mut ClapConfig) {
    let Ok(db) = env::var("KMS_TEST_DB") else {
        return; // default: SQLite, no override needed
    };
    match db.to_lowercase().as_str() {
        "postgresql" | "postgres" => {
            let url = env::var("KMS_POSTGRES_URL")
                .unwrap_or_else(|_| "postgresql://kms:kms@127.0.0.1:5432/kms".to_owned());
            config.db.database_type = Some("postgresql".to_owned());
            config.db.database_url = Some(url);
        }
        "mysql" | "mariadb" => {
            let url = env::var("KMS_MYSQL_URL")
                .unwrap_or_else(|_| "mysql://kms:kms@127.0.0.1:3306/kms".to_owned());
            config.db.database_type = Some("mysql".to_owned());
            config.db.database_url = Some(url);
        }
        #[cfg(feature = "non-fips")]
        "redis-findex" | "redis" => {
            let url = env::var("KMS_REDIS_URL")
                .or_else(|_| env::var("REDIS_HOST").map(|h| format!("redis://{h}:6379")))
                .unwrap_or_else(|_| "redis://127.0.0.1:6379".to_owned());
            config.db.database_type = Some("redis-findex".to_owned());
            config.db.database_url = Some(url);
            config.db.redis_master_password = Some(
                env::var("KMS_REDIS_MASTER_PASSWORD")
                    .unwrap_or_else(|_| "master_password".to_owned()),
            );
        }
        _ => {} // unrecognized or non-FIPS redis: fall back to SQLite
    }
}

/// RAII guard that finalises the shared-database "clear" coordination once
/// the winning process finishes instantiating its server: it creates the
/// permanent-for-this-run "already cleared" marker (see
/// [`acquire_shared_test_db_clear_lock`]) and removes the transient
/// in-progress lock file, signalling every waiting process that the clear +
/// bootstrap step completed and it is now safe for them to connect (without
/// re-clearing) even if instantiation failed.
struct DbClearLockGuard {
    lock_path: PathBuf,
    marker_path: PathBuf,
}

impl Drop for DbClearLockGuard {
    fn drop(&mut self) {
        drop(fs::write(&self.marker_path, b""));
        drop(fs::remove_file(&self.lock_path));
    }
}

/// In-process latch: only the *first* test-server flavor to instantiate
/// within this process is allowed to actually clear a given shared external
/// database; every other flavor (plain, cert-auth, JWT-auth,
/// multi-crypto-officer, …) started later **in the same process** must
/// leave already-inserted rows alone, even though each flavor's own TOML
/// config independently sets `clear_database = true`.
static DB_CLEARED_IN_PROCESS: std::sync::OnceLock<()> = std::sync::OnceLock::new();

/// Cross-process **and** cross-task coordination for the shared external
/// test databases (`PostgreSQL`, `MySQL`, Redis) selected via `KMS_TEST_DB`.
///
/// This crate exposes more than a dozen distinct test-server "flavors"
/// (plain, cert-auth, JWT-auth, multi-crypto-officer, …), each behind its
/// own `OnceCell` and each loaded from a TOML config that independently
/// sets `clear_database = true` (every flavor expects a pristine database
/// the first time *it* starts). Left unguarded this causes two distinct
/// problems:
/// - Under `cargo nextest`, every test executes in its own OS process, so
///   each process's lazily-initialized test server independently tries to
///   clear the exact same shared external database, racing with sibling
///   processes' in-flight tests ("object already exists" / vanished-object
///   failures).
/// - Even under `cargo test` (single process), a *later* flavor — first
///   requested only when its first test runs, potentially long after
///   *another* flavor already bootstrapped and other tests are relying on
///   rows it inserted — would otherwise truncate the shared tables out from
///   under those already-running tests.
///
/// Coordination protocol (scoped to one shared DB kind, e.g. `postgresql`):
/// 1. An in-process [`DB_CLEARED_IN_PROCESS`] latch ensures only the first
///    flavor instantiated in this process is even a *candidate* to clear;
///    every later flavor in the same process is forced to
///    `clear_database = false` immediately, with no file I/O involved
///    (this alone is sufficient for `cargo test`, which is single-process).
/// 2. For cross-process coordination (`cargo nextest`, scoped to one
///    `NEXTEST_RUN_ID`), the surviving candidate then checks a permanent
///    "already cleared this run" marker file; if present, some sibling
///    process already did the clearing, so it backs off to
///    `clear_database = false`.
/// 3. Otherwise it races other sibling processes for a transient
///    "in-progress" lock file (atomic `create_new`). The winner keeps
///    `clear_database = true` and proceeds; the returned guard writes the
///    permanent marker and removes the lock once instantiation finishes
///    (success or failure). Losers wait for either the marker to appear or
///    the lock to disappear (winner crashed), then connect with
///    `clear_database` forced to `false`.
/// 4. A lock file older than the wait timeout is treated as an orphan left
///    behind by a process that crashed before cleaning up, and is removed
///    so a fresh run isn't blocked forever by a stale marker.
///
/// Deliberately synchronous (blocking `std::thread::sleep`, not
/// `tokio::time::sleep`): this only ever blocks a "loser" process, once,
/// right at test-server startup, and keeping it out of `.await` avoids
/// forcing the (large) `ClapConfig` to be captured across a yield point in
/// every caller's generated future — which otherwise trips Clippy's
/// `large_futures` lint workspace-wide.
fn acquire_shared_test_db_clear_lock(config: &mut ClapConfig) -> Option<DbClearLockGuard> {
    const WAIT_TIMEOUT: Duration = Duration::from_secs(120);

    if !config.db.clear_database {
        return None;
    }
    let db_kind = config.db.database_type.clone().unwrap_or_default();
    if db_kind.is_empty() || db_kind == "sqlite" {
        return None; // SQLite: each process already gets its own unique file/tempdir.
    }

    // Step 1: only the first flavor instantiated in this process is even a
    // candidate to clear; every subsequent one (any flavor) backs off
    // immediately, with no file I/O.
    if DB_CLEARED_IN_PROCESS.set(()).is_err() {
        config.db.clear_database = false;
        return None;
    }

    // `cargo test`: single process, the in-process latch above is enough.
    let Ok(run_id) = env::var("NEXTEST_RUN_ID") else {
        return None;
    };

    // Step 2/3: cross-process coordination, scoped to this nextest run.
    let marker_path =
        env::temp_dir().join(format!("kms-test-db-cleared-{db_kind}-{run_id}.marker"));
    if marker_path.exists() {
        // A sibling process already cleared this backend for this run.
        config.db.clear_database = false;
        return None;
    }
    let lock_path = env::temp_dir().join(format!("kms-test-db-clear-{db_kind}-{run_id}.lock"));

    // Best-effort clean-up of an orphaned lock from a process that crashed
    // before removing it: if it is older than the wait timeout, nobody
    // could still legitimately be holding it.
    if let Ok(metadata) = fs::metadata(&lock_path)
        && let Ok(age) = metadata
            .modified()
            .and_then(|m| m.elapsed().map_err(std::io::Error::other))
        && age > WAIT_TIMEOUT
    {
        drop(fs::remove_file(&lock_path));
    }

    if let Ok(_lock_file) = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&lock_path)
    {
        // We are the first process this run: keep `clear_database` as
        // configured (true) and let the caller instantiate normally.
        Some(DbClearLockGuard {
            lock_path,
            marker_path,
        })
    } else {
        // Another process already won the race. Wait for either the
        // permanent marker to appear (clear + bootstrap completed) or the
        // lock to disappear without a marker (winner crashed before
        // finishing) — then connect without clearing ourselves.
        let start = std::time::Instant::now();
        while !marker_path.exists() && lock_path.exists() {
            if start.elapsed() > WAIT_TIMEOUT {
                // Give up waiting rather than hang forever if the
                // winning process crashed before removing the lock.
                break;
            }
            thread::sleep(Duration::from_millis(100));
        }
        config.db.clear_database = false;
        None
    }
}

/// Start a test KMS server in a thread with the default options:
/// No TLS, no certificate authentication.
///
/// Configuration is loaded from `test_configs/server/auth/plain.toml` by default.
/// Set `KMS_TEST_DB` to `postgresql`, `mysql`, or `redis-findex` (non-FIPS only) to run
/// the full test suite against a different database backend transparently.
/// Set `KMS_HSM_KEK` (any value) to run against the `SoftHSM2` + KEK server instead (requires
/// `HSM_SLOT_ID`; see [`start_default_test_kms_server_plain_with_hsm_and_kek`]).
///
/// # Panics
/// - if the server fails to start
pub async fn start_default_test_kms_server() -> &'static TestsContext {
    trace!("Starting default test server");
    ensure_no_proxy_for_localhost();
    disable_proxies_for_tests();
    if env::var_os("KMS_HSM_KEK").is_some() {
        return start_default_test_kms_server_plain_with_hsm_and_kek().await;
    }
    start_plain_default_test_kms_server().await
}

/// The default plain test server, whatever `KMS_HSM_KEK` says.
///
/// The vector runner picks its server per vector (`server_type`) and several vectors assert
/// the wrapped state of keys, which the unwrap-everything KEK server would hide.
pub(crate) async fn start_plain_default_test_kms_server() -> &'static TestsContext {
    start_singleton_from_toml(
        &ONCE,
        test_config_path("auth/plain.toml"),
        |_| {},
        "default",
    )
    .await
}

/// Start a fresh plain server for one owner on the backend selected by `KMS_TEST_DB`.
///
/// The shared server initializes external databases first; this server never clears them.
///
/// # Errors
/// Returns an error if the fixture cannot be loaded or the server cannot start.
pub async fn start_isolated_test_kms_server(owner: &str) -> Result<TestsContext, KmsClientError> {
    let _shared = start_default_test_kms_server().await;
    start_test_server_with_patch(
        &test_config_path("auth/plain.toml"),
        |config| {
            apply_test_db_override(config);
            config.db.clear_database = false;
            owner.clone_into(&mut config.default_username);
            // The shared server owns the Google CSE keypair; another owner cannot recreate it.
            config.google_cse_config.enable = false;
        },
        TestClientOptions::default(),
    )
    .await
}

/// TLS + certificate authentication.
///
/// Configuration is loaded from `test_configs/server/auth/cert.toml`.
pub async fn start_default_test_kms_server_with_cert_auth() -> &'static TestsContext {
    crate::init_openssl_providers_for_tests();
    trace!("Starting test server with cert auth");
    start_singleton_from_toml(
        &ONCE_SERVER_WITH_AUTH,
        test_config_path("auth/cert.toml"),
        |_| {},
        "cert auth",
    )
    .await
}

/// Plain-HTTP server with JWT authentication enabled (Auth0 `IdP`).
///
/// Configuration is loaded from `test_configs/server/auth/plain_jwt.toml`.
pub async fn start_default_test_kms_server_with_jwt_auth() -> &'static TestsContext {
    crate::init_openssl_providers_for_tests();
    trace!("Starting test server with JWT auth");
    start_singleton_from_toml(
        &ONCE_SERVER_WITH_JWT_AUTH,
        test_config_path("auth/plain_jwt.toml"),
        |_| {},
        "JWT auth",
    )
    .await
}

/// Non-revocable key IDs.
///
/// Base configuration is loaded from `test_configs/server/test/non_revocable.toml`;
/// the `non_revocable_key_id` field is injected from the argument.
pub async fn start_default_test_kms_server_with_non_revocable_key_ids(
    non_revocable_key_id: Option<Vec<String>>,
) -> &'static TestsContext {
    trace!("Starting test server with non-revocable key ids");
    start_singleton_from_toml(
        &ONCE_SERVER_WITH_NON_REVOCABLE_KEY,
        test_config_path("test/non_revocable.toml"),
        |config| config.non_revocable_key_id = non_revocable_key_id,
        "non-revocable key ids",
    )
    .await
}

/// With Utimaco HSM
pub async fn start_default_test_kms_server_with_utimaco_hsm() -> &'static TestsContext {
    trace!("Starting test server with Utimaco HSM");
    start_singleton_from_toml(
        &ONCE_SERVER_WITH_HSM,
        hsm_config_path("hsm_test.toml"),
        |_| {},
        "Utimaco HSM",
    )
    .await
}

// Create a KEK in the HSM before running server with `key_encryption_key` arg
async fn create_kek_in_db() -> Result<(PathBuf, String), KmsClientError> {
    // Use a unique path per CI job to avoid conflicts when multiple CI runners
    // share the same /tmp directory. Include the process ID to prevent collisions
    // when multiple test binaries run concurrently via `cargo test --workspace`.
    let workspace_dir = std::env::temp_dir().join(format!(
        "kms_test_kek_{}_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos(),
        TEST_DIR_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let kek_id = "hsm::0::kek";

    let workspace_clone = workspace_dir.clone();
    let ctx = start_test_server_with_patch(
        &hsm_config_path("hsm_jwt.toml"),
        move |config| {
            config.db.sqlite_path = workspace_clone.join("sqlite-data");
            config.workspace.root_data_path = workspace_clone.join("workspace");
            config.workspace.tmp_path = workspace_clone.join("tmp");
        },
        TestClientOptions {
            send_jwt: true,
            ..Default::default()
        },
    )
    .await?;

    // Create the KEK in the HSM (idempotent: ignore "already exists").
    let create_request = Create {
        object_type: ObjectType::SymmetricKey,
        attributes: Attributes {
            cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
            cryptographic_length: Some(256),
            cryptographic_usage_mask: Some(
                CryptographicUsageMask::Encrypt
                    | CryptographicUsageMask::Decrypt
                    | CryptographicUsageMask::WrapKey
                    | CryptographicUsageMask::UnwrapKey,
            ),
            sensitive: Some(true),
            object_type: Some(ObjectType::SymmetricKey),
            unique_identifier: Some(UniqueIdentifier::TextString(kek_id.to_owned())),
            ..Default::default()
        },
        protection_storage_masks: None,
    };
    match ctx.get_owner_client().create(create_request).await {
        Ok(_) => trace!("KEK created in HSM"),
        Err(e) if e.to_string().to_lowercase().contains("already exist") => {
            trace!("KEK already exists in HSM, reusing");
        }
        Err(e) => return Err(e),
    }

    ctx.stop_server().await?;

    Ok((workspace_dir, kek_id.to_owned()))
}

/// With Utimaco HSM
///
/// # Panics
/// - if the `workspace_dir` does not exist
/// - if the `kek_id` is empty
pub async fn start_default_test_kms_server_with_utimaco_and_kek() -> &'static TestsContext {
    trace!("Starting test server with Utimaco HSM and KEK");
    Box::pin(ONCE_SERVER_WITH_KEK.get_or_try_init(|| async move {
        let (workspace_dir, kek_id) = Box::pin(create_kek_in_db()).await?;
        trace!(
            "Key encryption key created: {kek_id} in workspace {}",
            workspace_dir.display()
        );
        assert!(
            workspace_dir.exists() && !kek_id.is_empty(),
            "workspace_dir must exist and kek_id must be non-empty"
        );

        let config_path = hsm_config_path("hsm_kek.toml");
        let (mut config, listeners) = load_test_config_from_toml(&config_path)?;
        config.db.sqlite_path = workspace_dir.join("sqlite-data");
        config.db.clear_database = false;
        config.workspace.root_data_path = workspace_dir.join("workspace");
        config.workspace.tmp_path = workspace_dir.join("tmp");
        config.key_encryption_key = Some(kek_id);
        apply_test_db_override(&mut config);
        start_server_from_config(config, &config_path, listeners).await
    }))
    .await
    .unwrap_or_else(|e| {
        error!("failed to start test server with utimaco hsm: {e}");
        std::process::abort();
    })
}

// ---------------------------------------------------------------------------
// HSM + KEK
// ---------------------------------------------------------------------------

pub(crate) static ONCE_SERVER_WITH_HSM_KEK: OnceCell<TestsContext> = OnceCell::const_new();

/// Read a slot id from the environment variable `name`.
fn env_slot_id(name: &str) -> Result<usize, KmsClientError> {
    let raw = env::var(name).map_err(|e| {
        KmsClientError::UnexpectedError(format!("{name} must be set to run HSM tests: {e}"))
    })?;
    raw.parse::<usize>().map_err(|e| {
        KmsClientError::UnexpectedError(format!("{name} '{raw}' is not a valid usize: {e}"))
    })
}

/// Read the HSM slot id from the `HSM_SLOT_ID` environment variable.
fn get_hsm_slot_id() -> Result<usize, KmsClientError> {
    env_slot_id("HSM_SLOT_ID")
}

fn get_hsm_model() -> String {
    env::var("HSM_MODEL").unwrap_or_else(|_| "softhsm2".to_owned())
}

fn get_hsm_password() -> String {
    env::var("HSM_USER_PASSWORD").unwrap_or_else(|_| "12345678".to_owned())
}

/// Set the HSM key encryption key of a test server.
fn set_hsm_kek(config: &mut ClapConfig, kek_id: String) {
    config.key_encryption_key_wrapping_algorithm =
        fips_kek_wrapping_algorithm(&config.hsm.hsm_model);
    config.key_encryption_key = Some(kek_id);
}

/// A FIPS build refuses AES-GCM key wrapping on an HSM that does not generate the IV (FIPS 140-3
/// IG C.H); the development tokens `SoftHSM2` and Kryoptic do not, so the KEK wraps with
/// RFC 5649 key wrap with padding (NIST SP 800-38F) there.
#[cfg(not(feature = "non-fips"))]
fn fips_kek_wrapping_algorithm(hsm_model: &str) -> Option<String> {
    matches!(hsm_model, "softhsm2" | "kryoptic").then(|| "aes-key-wrap-padding".to_owned())
}

/// A non-FIPS build wraps with the default algorithm, AES-GCM.
#[cfg(feature = "non-fips")]
const fn fips_kek_wrapping_algorithm(_hsm_model: &str) -> Option<String> {
    None
}

/// Bootstrap a KEK inside the HSM.
///
/// Mirrors [`create_kek_in_db`] but uses generic HSM configuration and reads
/// the slot from `HSM_SLOT_ID`.
async fn create_hsm_kek_in_db() -> Result<(PathBuf, String), KmsClientError> {
    let slot = get_hsm_slot_id()?;
    let model = get_hsm_model();
    let password = get_hsm_password();
    let workspace_dir = std::env::temp_dir().join(format!(
        "kms_test_hsm_kek_{}_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos(),
        TEST_DIR_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let kek_id = format!("hsm::{slot}::kek");

    let workspace_clone = workspace_dir.clone();
    let ctx = start_test_server_with_patch(
        &hsm_config_path("hsm_jwt.toml"),
        move |config| {
            config.hsm.hsm_model = model;
            config.hsm.hsm_slot = vec![slot];
            config.hsm.hsm_password = vec![password.into()];
            config.db.sqlite_path = workspace_clone.join("sqlite-data");
            config.workspace.root_data_path = workspace_clone.join("workspace");
            config.workspace.tmp_path = workspace_clone.join("tmp");
            // Switch DB backend to match KMS_TEST_DB (postgresql/mysql/redis).
            // Falls back to the TOML default (SQLite) when KMS_TEST_DB is unset.
            apply_test_db_override(config);
        },
        TestClientOptions {
            send_jwt: true,
            ..Default::default()
        },
    )
    .await?;
    // Create the KEK in the HSM (idempotent: ignore "already exists").
    let create_request = Create {
        object_type: ObjectType::SymmetricKey,
        attributes: Attributes {
            cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
            cryptographic_length: Some(256),
            cryptographic_usage_mask: Some(
                CryptographicUsageMask::Encrypt
                    | CryptographicUsageMask::Decrypt
                    | CryptographicUsageMask::WrapKey
                    | CryptographicUsageMask::UnwrapKey,
            ),
            sensitive: Some(true),
            object_type: Some(ObjectType::SymmetricKey),
            unique_identifier: Some(UniqueIdentifier::TextString(kek_id.clone())),
            ..Default::default()
        },
        protection_storage_masks: None,
    };
    match ctx.get_owner_client().create(create_request).await {
        Ok(_) => trace!("KEK created in HSM"),
        Err(e) if e.to_string().to_lowercase().contains("already exist") => {
            trace!("KEK already exists in HSM, reusing");
        }
        Err(e) => return Err(e),
    }

    ctx.stop_server().await?;

    Ok((workspace_dir, kek_id))
}

/// With HSM + KEK
///
/// # Panics
/// - if `HSM_SLOT_ID` is not set
/// - if the `workspace_dir` does not exist
/// - if the `kek_id` is empty
pub async fn start_default_test_kms_server_with_hsm_and_kek() -> &'static TestsContext {
    trace!("Starting test server with HSM and KEK");
    let model = get_hsm_model();
    let password = get_hsm_password();
    Box::pin(ONCE_SERVER_WITH_HSM_KEK.get_or_try_init(|| async move {
        let slot = get_hsm_slot_id()?;
        let (workspace_dir, kek_id) = Box::pin(create_hsm_kek_in_db()).await?;
        trace!(
            "HSM key encryption key created: {kek_id} in workspace {}",
            workspace_dir.display()
        );
        assert!(
            workspace_dir.exists() && !kek_id.is_empty(),
            "workspace_dir must exist and kek_id must be non-empty"
        );

        let config_path = hsm_config_path("hsm_kek.toml");
        let (mut config, http_listener) = load_test_config_from_toml(&config_path)?;
        config.hsm.hsm_model = model;
        config.hsm.hsm_slot = vec![slot];
        config.hsm.hsm_password = vec![password.into()];
        config.db.sqlite_path = workspace_dir.join("sqlite-data");
        config.db.clear_database = false;
        config.workspace.root_data_path = workspace_dir.join("workspace");
        config.workspace.tmp_path = workspace_dir.join("tmp");
        set_hsm_kek(&mut config, kek_id);
        // Switch DB backend to match KMS_TEST_DB (postgresql/mysql/redis).
        // `clear_database = false` above ensures the KEK persists for non-SQLite.
        apply_test_db_override(&mut config);
        start_server_from_config(config, &config_path, http_listener).await
    }))
    .await
    .unwrap_or_else(|e| {
        error!("failed to start test server with hsm: {e}");
        std::process::abort();
    })
}

pub(crate) static ONCE_DEFAULT_PLAIN_HSM_KEK: OnceCell<TestsContext> = OnceCell::const_new();

/// The default (plain HTTP, no authentication) test server with its storage encrypted by an
/// HSM-held KEK.
///
/// Same transport as [`start_default_test_kms_server`] (`auth/plain.toml`), so the tests that
/// hard-code `http://` or write plain-HTTP client configs keep working; only the storage layer
/// differs from [`start_default_test_kms_server_with_hsm_and_kek`], which brings TLS, a client CA
/// and JWT. Selected by `KMS_HSM_KEK`; needs `HSM_SLOT_ID`.
pub(crate) async fn start_default_test_kms_server_plain_with_hsm_and_kek() -> &'static TestsContext
{
    trace!("Starting default plain test server with HSM and KEK");
    let model = get_hsm_model();
    let password = get_hsm_password();
    Box::pin(ONCE_DEFAULT_PLAIN_HSM_KEK.get_or_try_init(|| async move {
        let slot = get_hsm_slot_id()?;
        let (workspace_dir, kek_id) = Box::pin(create_hsm_kek_in_db()).await?;
        let config_path = test_config_path("auth/plain.toml");
        let (mut config, http_listener) = load_test_config_from_toml(&config_path)?;
        config.hsm.hsm_model = model;
        config.hsm.hsm_slot = vec![slot];
        config.hsm.hsm_password = vec![password.into()];
        config.hsm.hsm_admin = vec![config.default_username.clone()];
        config.db.sqlite_path = workspace_dir.join("sqlite-data");
        // The KEK was created in this database: it must survive the start.
        config.db.clear_database = false;
        config.workspace.root_data_path = workspace_dir.join("workspace");
        config.workspace.tmp_path = workspace_dir.join("tmp");
        set_hsm_kek(&mut config, kek_id);
        // Keys are KEK-wrapped at rest; without this, Export returns them still wrapped, which
        // the suites written for the plain server do not expect.
        config.default_unwrap_type = Some(vec!["All".to_owned()]);
        apply_test_db_override(&mut config);
        start_server_from_config(config, &config_path, http_listener).await
    }))
    .await
    .unwrap_or_else(|e| {
        error!("failed to start default plain test server with hsm and kek: {e}");
        std::process::abort();
    })
}

/// Start an HSM + KEK test server for use by the vector runner.
///
/// Unlike [`start_default_test_kms_server_with_hsm_and_kek`], this function
/// returns a `Result` and does not use a global `OnceCell` — the vector runner
/// manages its own singleton cell (`ONCE_VECTOR_HSM_KEK`).
///
/// # Errors
/// Returns an error if the server fails to start.
///
/// # Panics
/// Panics if `workspace_dir` does not exist, or if `kek_id` is empty after bootstrap.
pub async fn start_default_test_kms_server_with_hsm_and_kek_for_vectors()
-> Result<TestsContext, KmsClientError> {
    let slot = get_hsm_slot_id()?;
    let model = get_hsm_model();
    let password = get_hsm_password();
    let (workspace_dir, kek_id) = Box::pin(create_hsm_kek_in_db()).await?;
    trace!(
        "HSM KEK (vectors): {kek_id} in workspace {}",
        workspace_dir.display()
    );
    assert!(
        workspace_dir.exists() && !kek_id.is_empty(),
        "workspace_dir must exist and kek_id must be non-empty"
    );

    let config_path = hsm_config_path("hsm_kek.toml");
    let (mut config, listeners) = load_test_config_from_toml(&config_path)?;
    config.hsm.hsm_model = model;
    config.hsm.hsm_slot = vec![slot];
    config.hsm.hsm_password = vec![password.into()];
    config.db.sqlite_path = workspace_dir.join("sqlite-data");
    config.db.clear_database = false;
    config.workspace.root_data_path = workspace_dir.join("workspace");
    config.workspace.tmp_path = workspace_dir.join("tmp");
    set_hsm_kek(&mut config, kek_id);
    config.default_unwrap_type = Some(vec!["SecretData".to_owned(), "SymmetricKey".to_owned()]);
    apply_test_db_override(&mut config);
    start_server_from_config(config, &config_path, listeners).await
}
/// Remove all test-vector objects (`vec_…` keys) from the active HSM slot
/// before test steps execute.
///
/// Orphaned keys from a previous test run accumulate in the `SoftHSM2` token
/// across `cargo test` invocations.  When `find(slot, Any)` is called (e.g.
/// from `is_keyset_latest`), it pre-populates the
/// [`ObjectHandlesCache`][cosmian_kms_base_hsm::ObjectHandlesCache] with a
/// handle for every object in the slot.  If a handle belonging to an orphaned
/// object gets associated with a newly created key ID, the subsequent
/// `C_SetAttributeValue` call receives a stale handle and fails with
/// `CKR_OBJECT_HANDLE_INVALID` (return code 130).
///
/// Only keys whose KMIP UID contains a `::vec_` segment are destroyed —
/// this avoids touching KEKs or other non-test objects that share the slot.
///
/// Errors are silently swallowed: if an object is already absent or requires
/// revocation first, the deletion attempt is simply skipped.
///
/// **Must be called while the slot-level mutex is held** (see
/// `HSM_SLOT_MUTEX` in `vector_runner.rs`) to prevent deleting keys that a
/// concurrently-running `hsm_kek` test has just created on the same slot.
pub(crate) async fn cleanup_hsm_slot_objects(client: &KmsClient) {
    let locate = Locate {
        attributes: Attributes::default(),
        ..Default::default()
    };
    let ids = match client.locate(locate).await {
        Ok(resp) => resp.unique_identifier.unwrap_or_default(),
        Err(e) => {
            trace!("HSM slot pre-cleanup: locate failed: {e}");
            return;
        }
    };
    // Only target test-vector keys (key_id starts with "vec_") to avoid
    // destroying KEKs or other non-test objects on the shared slot.
    let test_ids: Vec<_> = ids
        .into_iter()
        .filter(|uid| {
            let s = uid.to_string();
            // KMIP UID format: "hsm::<slot>::<key_id>" — keep only vec_ keys.
            s.split("::")
                .nth(2)
                .is_some_and(|key_id| key_id.starts_with("vec_"))
        })
        .collect();
    trace!(
        "HSM slot pre-cleanup: found {} test-vector object(s) to destroy",
        test_ids.len()
    );
    for uid in test_ids {
        let req = Destroy {
            unique_identifier: Some(uid.clone()),
            remove: true,
            ..Default::default()
        };
        if let Err(e) = client.destroy(req).await {
            trace!("HSM slot pre-cleanup: could not destroy {uid}: {e}");
        }
    }
}

/// Start an HSM test server **without** a Key Encryption Key.
///
/// Used for test vectors that exercise HSM-resident key operations (keyset
/// addressing, re-key guards, chain-walk semantics) without any KEK wrapping
/// layer. The server otherwise has identical TLS and auth configuration to
/// [`start_default_test_kms_server_with_hsm_and_kek_for_vectors`].
///
/// The vector runner owns the singleton; this function returns a fresh
/// `TestsContext` each call.
///
/// # Errors
/// Returns an error if the server fails to start or `HSM_SLOT_ID` is missing or invalid.
pub async fn start_default_test_kms_server_with_hsm_for_vectors()
-> Result<TestsContext, KmsClientError> {
    start_hsm_server_without_kek(vec![get_hsm_slot_id()?]).await
}

/// Like [`start_default_test_kms_server_with_hsm_for_vectors`], with the HSM slots `HSM_SLOT_ID`
/// and `HSM_SLOT_ID_2` of the same model, for key distribution between two HSMs.
///
/// # Errors
/// Returns an error if the server fails to start or a slot variable is missing or invalid.
pub async fn start_test_kms_server_with_two_hsm_slots() -> Result<TestsContext, KmsClientError> {
    start_hsm_server_without_kek(vec![get_hsm_slot_id()?, env_slot_id("HSM_SLOT_ID_2")?]).await
}

async fn start_hsm_server_without_kek(slots: Vec<usize>) -> Result<TestsContext, KmsClientError> {
    let model = get_hsm_model();
    let password = get_hsm_password();
    // Use a unique directory for workspace/tmp (certs, temp files) but a
    // **stable** path for the SQLite database.  A stable DB path means that
    // records for keys created by a previous (possibly failed) test run are
    // still present on the next invocation.  `cleanup_hsm_slot_objects` can
    // then call `locate()` + `destroy()` to remove both the DB record and the
    // still-resident HSM object — fixing the "A secret key with this id already
    // exists" error that arises when the HSM outlives the ephemeral DB.
    let workspace_dir = std::env::temp_dir().join(format!(
        "kms_test_hsm_no_kek_{}_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos(),
        TEST_DIR_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    // Stable across runs — cleaned up by `cleanup_hsm_slot_objects` at startup.
    let stable_db_path = std::env::temp_dir().join("kms_test_hsm_vec_no_kek_sqlite");

    let config_path = hsm_config_path("hsm_kek.toml");
    let (mut config, listeners) = load_test_config_from_toml(&config_path)?;
    config.hsm.hsm_model = model;
    config.hsm.hsm_password = vec![SensitiveString::from(password); slots.len()];
    config.hsm.hsm_slot = slots;
    config.db.sqlite_path = stable_db_path;
    config.db.clear_database = false;
    config.workspace.root_data_path = workspace_dir.join("workspace");
    config.workspace.tmp_path = workspace_dir.join("tmp");
    // No key_encryption_key — this is the plain HSM server (no KEK wrapping).
    config.google_cse_config.enable = false;
    let ctx = start_server_from_config(config, &config_path, listeners).await?;
    Ok(ctx)
}

/// Start an HSM + KEK test server where the KEK has **not** been pre-created.
///
/// This server type is used to reproduce the self-wrap regression (PR #968):
/// `wrap_and_cache` must not attempt to wrap an HSM-resident key with the
/// server-wide KEK, even when the key being created IS the KEK itself.
///
/// Concretely, `key_encryption_key` is set to `"hsm::{slot}::kek_bootstrap"`
/// before the server starts.  The first vector step creates that exact HSM key,
/// which would have triggered the self-wrap error prior to the fix.
///
/// # Errors
/// Returns an error if the server fails to start or `HSM_SLOT_ID` is missing or invalid.
pub async fn start_default_test_kms_server_with_hsm_kek_uncreated_for_vectors()
-> Result<TestsContext, KmsClientError> {
    let slot = get_hsm_slot_id()?;
    let model = get_hsm_model();
    let password = get_hsm_password();
    let run_nonce = format!(
        "{}_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos(),
        TEST_DIR_COUNTER.fetch_add(1, Ordering::Relaxed)
    );
    let workspace_dir =
        std::env::temp_dir().join(format!("kms_test_hsm_kek_bootstrap_{run_nonce}"));
    let kek_id = format!("hsm::{slot}::kek_bootstrap_{run_nonce}");
    // Export for {{$HSM_BOOTSTRAP_KEK_ID}} substitution in vector steps.
    // Called once inside OnceCell initialisation before any vector steps run.
    crate::test_env::set("HSM_BOOTSTRAP_KEK_ID", &kek_id);

    let config_path = hsm_config_path("hsm_kek.toml");
    let (mut config, listeners) = load_test_config_from_toml(&config_path)?;
    config.hsm.hsm_model = model;
    config.hsm.hsm_slot = vec![slot];
    config.hsm.hsm_password = vec![password.into()];
    config.db.sqlite_path = workspace_dir.join("sqlite-data");
    config.workspace.root_data_path = workspace_dir.join("workspace");
    config.workspace.tmp_path = workspace_dir.join("tmp");
    set_hsm_kek(&mut config, kek_id);
    config.default_unwrap_type = Some(vec!["SecretData".to_owned(), "SymmetricKey".to_owned()]);
    // Disable Google CSE: starting with an empty workspace means no Google CSE
    // RSA keypair exists yet, and this test does not need that feature.
    config.google_cse_config.enable = false;
    start_server_from_config(config, &config_path, listeners).await
}

/// Start a test KMS server with three `SoftHSM2` instances:
///
/// - Slot 1 (`HSM_SLOT_ID_1`): legacy single-HSM config (`hsm:` top-level fields).
///   Keys are addressed with `"hsm::<slot>::<key_id>"`.
/// - Slot 2 (`HSM_SLOT_ID_2`): first `[[hsm_instances]]` entry.
///   Keys are addressed with `"hsm::softhsm2::<slot>::<key_id>"`.
/// - Slot 3 (`HSM_SLOT_ID_3`): second `[[hsm_instances]]` entry (same model,
///   disambiguated as `softhsm2_1`).
///   Keys are addressed with `"hsm::softhsm2_1::<slot>::<key_id>"`.
///
/// Slot IDs are read from `HSM_SLOT_ID_1`, `HSM_SLOT_ID_2`, `HSM_SLOT_ID_3`
/// environment variables (set by `test_hsm_softhsm2.sh`).
///
/// # Panics
/// Aborts the process if any of the slot ID environment variables are missing or not valid integers.
pub async fn start_default_test_kms_server_with_three_softhsm2() -> &'static TestsContext {
    trace!("Starting test server with three SoftHSM2 instances");
    start_singleton_from_toml(
        &ONCE_SERVER_WITH_THREE_SOFTHSM2,
        hsm_config_path("three_softhsm2.toml"),
        |config| {
            let slot = |name| {
                env_slot_id(name).unwrap_or_else(|e| {
                    error!("{e}");
                    std::process::abort();
                })
            };
            let (slot1, slot2, slot3) = (
                slot("HSM_SLOT_ID_1"),
                slot("HSM_SLOT_ID_2"),
                slot("HSM_SLOT_ID_3"),
            );

            let password = env::var("HSM_USER_PASSWORD").unwrap_or_else(|_| "12345678".to_owned());
            let password = SensitiveString::from(password);

            // Patch legacy single-HSM with slot 1
            config.hsm.hsm_slot = vec![slot1];
            config.hsm.hsm_password = vec![password.clone()];

            // Patch [[hsm_instances]] with slots 2 and 3
            if let [first, second, ..] = config.hsm_instances.as_mut_slice() {
                first.hsm_slot = vec![slot2];
                first.hsm_password = vec![password.clone()];
                second.hsm_slot = vec![slot3];
                second.hsm_password = vec![password];
            }
        },
        "three SoftHSM2",
    )
    .await
}

/// Privileged users — two distinct identities in the list.
///
/// Base configuration is loaded from `test_configs/server/rbac/crypto_officer_users.toml`;
/// the `crypto_officer_users` field is hardcoded to `["owner.client@acme.com", "user.privileged@acme.com"]`.
///
/// Uses a dedicated [`ONCE_SERVER_WITH_MULTI_CRYPTO_OFFICER_USERS`] cell so that
/// tests requiring both the owner *and* `user.privileged@acme.com` never share
/// state with tests that only register the owner (e.g. `privilege_bypass`).
pub async fn start_default_test_kms_server_with_multi_crypto_officer_users() -> &'static TestsContext
{
    trace!("Starting test server with multi privileged users");
    start_singleton_from_toml(
        &ONCE_SERVER_WITH_MULTI_CRYPTO_OFFICER_USERS,
        test_config_path("rbac/crypto_officer_users.toml"),
        |config| {
            config.roles.crypto_officer_users = Some(vec![
                "owner.client@acme.com".to_owned(),
                "user.privileged@acme.com".to_owned(),
            ]);
        },
        "multi crypto officer users",
    )
    .await
}

/// Privileged users.
///
/// Base configuration is loaded from `test_configs/server/rbac/crypto_officer_users.toml`;
/// the `crypto_officer_users` field is injected from the argument.
pub async fn start_default_test_kms_server_with_crypto_officer_users(
    crypto_officer_users: Vec<String>,
) -> &'static TestsContext {
    trace!("Starting test server with privileged users");
    start_singleton_from_toml(
        &ONCE_SERVER_WITH_CRYPTO_OFFICER_USERS,
        test_config_path("rbac/crypto_officer_users.toml"),
        |config| config.roles.crypto_officer_users = Some(crypto_officer_users),
        "crypto officer users",
    )
    .await
}

/// Test server with the event notifications enabled (`owner.client@acme.com` is the only
/// Crypto Officer). Webhooks must be HTTPS and public: nothing is ever delivered to them in
/// the CLI tests, which only manage the subscriptions.
///
/// Configuration: `test_configs/server/rbac/events.toml`.
pub async fn start_default_test_kms_server_with_events() -> &'static TestsContext {
    trace!("Starting test server with event notifications");
    start_singleton_from_toml(
        &ONCE_SERVER_WITH_EVENTS,
        test_config_path("rbac/events.toml"),
        |_| {},
        "events",
    )
    .await
}

/// Ceremony-mode test server.
///
/// Loads configuration from `test_configs/server/rbac/crypto_officers.toml`
/// (`require_ceremony = true`, CO users: `owner.client@acme.com` and
/// `user.client@acme.com`).  The ceremony secret is embedded in the config file.
///
/// Use this server for split-key ceremony CLI integration tests.
pub async fn start_ceremony_test_kms_server() -> &'static TestsContext {
    trace!("Starting ceremony-mode test KMS server");
    start_singleton_from_toml(
        &ONCE_SERVER_CEREMONY,
        test_config_path("rbac/crypto_officers.toml"),
        |_| {},
        "ceremony",
    )
    .await
}

/// PQC TLS server — uses an ML-DSA-44 certificate for its HTTPS endpoint.
///
/// Configuration is loaded from `test_configs/server/tls/pqc_tls.toml`.
/// The test that uses this is `#[ignore]` because most TLS clients (native-tls
/// on macOS, etc.) do not yet support PQC signature schemes in the TLS handshake.
///
/// The standard [`start_test_server_from_toml`] / [`wait_for_server_to_start`] path
/// works here because `KmsClient` now uses the OpenSSL-backed transport (hyper +
/// hyper-openssl) which natively supports ML-DSA-44 TLS handshakes.
#[cfg(feature = "non-fips")]
pub async fn start_test_kms_server_with_pqc_tls() -> &'static TestsContext {
    crate::init_openssl_providers_for_tests();
    trace!("Starting test server with PQC (ML-DSA-44) TLS certificate");
    start_singleton_from_toml(
        &ONCE_PQC_TLS,
        test_config_path("tls/pqc_tls.toml"),
        |_| {},
        "PQC TLS",
    )
    .await
}

#[derive(Debug)]
pub struct TestsContext {
    pub server_port: u16,
    pub owner_client_config: KmsClientConfig,
    pub user_client_config: KmsClientConfig,
    pub server_handle: ServerHandle,
    pub thread_handle: JoinHandle<Result<(), KmsClientError>>,
}

impl TestsContext {
    #[must_use]
    pub fn get_owner_client(&self) -> KmsClient {
        KmsClient::new_with_config(self.owner_client_config.clone()).unwrap_or_else(|e| {
            error!("Can't create a KMS owner client: {e}");
            std::process::abort();
        })
    }

    #[must_use]
    pub fn get_user_client(&self) -> KmsClient {
        KmsClient::new_with_config(self.user_client_config.clone()).unwrap_or_else(|e| {
            error!("Can't create a KMS user client: {e}");
            std::process::abort();
        })
    }

    pub async fn stop_server(self) -> Result<(), KmsClientError> {
        self.server_handle.stop(false).await;
        self.thread_handle
            .join()
            .map_err(|_e| kms_client_error!("failed joining the stop thread"))?
    }
}

/// Start a test KMS server with the given config in a separate thread
fn start_test_kms_server(
    server_params: ServerParams,
    listeners: TestServerListeners,
) -> Result<(ServerHandle, JoinHandle<Result<(), KmsClientError>>), KmsClientError> {
    let (tx, rx) = mpsc::channel::<ServerHandle>();

    let thread_handle = thread::spawn(move || {
        // allow others `spawn` to happen within the KMS Server in the future
        let parallelism = std::thread::available_parallelism().map_or(1, usize::from);
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(parallelism)
            .enable_all()
            .build()
            .map_err(|e| {
                error!("Error building tokio runtime: {e:?}");
                KmsClientError::UnexpectedError(e.to_string())
            })?;

        runtime
            .block_on(start_kms_server(
                Arc::new(server_params),
                Some(tx),
                Some(listeners.http),
                listeners.socket,
            ))
            .map_err(|e| {
                error!("Error starting the KMS server: {e:?}");
                KmsClientError::UnexpectedError(e.to_string())
            })
    });
    trace!("Waiting for test KMS server to start...");
    // Each test-spawned server gets its own multi-threaded Tokio runtime
    // (`available_parallelism()` workers). When many tests run concurrently
    // (e.g. the full workspace test suite, or `test_kms_all_authentications`
    // which starts ~18 servers sequentially), the host can be heavily
    // oversubscribed and an individual server startup can take longer than a
    // tight timeout would allow. 60s gives enough headroom under contention
    // while still failing fast on a genuinely stuck server.
    let server_handle = match rx.recv_timeout(Duration::from_secs(60)) {
        Ok(server_handle) => server_handle,
        Err(mpsc::RecvTimeoutError::Disconnected) => {
            return match thread_handle.join() {
                Ok(Err(error)) => Err(error),
                Ok(Ok(())) => Err(KmsClientError::UnexpectedError(
                    "test KMS server exited before providing a server handle".to_owned(),
                )),
                Err(_) => Err(KmsClientError::UnexpectedError(
                    "test KMS server thread panicked before providing a server handle".to_owned(),
                )),
            };
        }
        Err(error) => {
            return Err(KmsClientError::UnexpectedError(format!(
                "Error getting test KMS server handle: {error}"
            )));
        }
    };
    trace!("... got handle ...");
    Ok((server_handle, thread_handle))
}

/// Wait for the server to start by reading the version
async fn wait_for_server_to_start(
    kms_client_config: &KmsClientConfig,
) -> Result<(), KmsClientError> {
    // Depending on the running environment, the server could take a bit of time to start
    // We try to query it with a dummy request until we are sure it is started.
    let kms_client = KmsClient::new_with_config(kms_client_config.clone())?;
    let mut retry = true;
    let mut timeout = 2;
    let mut waiting = 1;
    while retry {
        info!("...checking if the server is up...");
        let result = kms_client.version().await;
        if let Err(KmsClientError::Unauthorized(e)) = result {
            // The server is up with authentication problems
            warn!("Server is up but with authentication problems! Unauthorized: {e}");
            break;
        }
        if result.is_err() {
            timeout -= 1;
            retry = timeout >= 0;
            if retry {
                info!("The server is not up yet, retrying in {waiting}s... ({result:?}) ",);
                tokio::time::sleep(Duration::from_secs(waiting)).await;
                waiting *= 2;
            } else {
                info!("The server is still not up, stop trying.");
                kms_client_bail!("Can't start the kms server to run tests: {result:?}");
            }
        } else {
            info!("UP!");
            retry = false;
        }
    }
    Ok(())
}

/// Common finalization once the server parameters are fully constructed
async fn start_from_server_params(
    server_params: ServerParams,
    listeners: TestServerListeners,
) -> Result<TestsContext, KmsClientError> {
    // Protect local test connections from corporate proxies
    ensure_no_proxy_for_localhost();
    disable_proxies_for_tests();

    let opts = TestClientOptions::default();
    let owner_client_config = generate_owner_conf_from_opts(&server_params, &opts)?;

    info!(" -- Test KMS server configuration: {:#?}", server_params);
    info!(
        " -- Test KMS owner client configuration: {:#?}",
        owner_client_config
    );

    let use_jwt_token = server_params.identity_provider_configurations.is_some();
    let user_client_config =
        generate_user_conf_from_opts(&owner_client_config, use_jwt_token, &opts)?;
    let server_port = server_params.http_port;

    let (server_handle, thread_handle) = start_test_kms_server(server_params, listeners)?;

    wait_for_server_to_start(&owner_client_config)
        .await
        .map_err(|e| {
            error!("Error waiting for server to start: {e:?}");
            KmsClientError::UnexpectedError(e.to_string())
        })?;

    Ok(TestsContext {
        server_port,
        owner_client_config,
        user_client_config,
        server_handle,
        thread_handle,
    })
}

fn set_access_token(
    use_jwt_token: bool,
    use_api_token: bool,
    access_token: Option<String>,
    api_token: Option<String>,
) -> Option<String> {
    if use_jwt_token {
        trace!("Setting access token for JWT: {access_token:?}");
        access_token
    } else if use_api_token {
        trace!("Setting access token for API: {api_token:?}");
        api_token
    } else {
        None
    }
}

/// Load a TOML configuration file into [`ClapConfig`], allocating a free port
/// and setting unique temp paths for `SQLite` and workspace.
///
/// This is the shared logic used by both [`start_test_server_from_toml`] and
/// the singleton wrappers that need to patch the config before starting.
/// Allocate a dynamic port for the HTTP server (and socket server if enabled)
/// to avoid conflicts when multiple test servers run in parallel.
/// Allocate an OS-assigned free port and return the pre-bound `TcpListener`.
///
/// The caller **must** keep the returned listener alive and pass it directly to
/// [`start_kms_server`] via [`start_server_from_config`].  Keeping the socket
/// open eliminates the TOCTOU race that arises when a port is probed, released,
/// and then re-bound: another process could claim the port in the gap between
/// `drop` and `bind`, causing a spurious `EADDRINUSE` failure on a loaded CI
/// runner (e.g., macOS with many parallel test binaries).
///
/// Bundles the pre-bound HTTP listener with an optional pre-bound socket-server
/// listener so both can be handed directly to [`start_kms_server`] without
/// ever probing-then-releasing a port (see [`allocate_dynamic_port`]).
pub(crate) struct TestServerListeners {
    pub(crate) http: std::net::TcpListener,
    pub(crate) socket: Option<std::net::TcpListener>,
}

fn allocate_dynamic_port(config: &mut ClapConfig) -> Result<TestServerListeners, KmsClientError> {
    // Bind to the configured hostname so that the pre-bound listener covers
    // the same interface(s) as the actual server.  Using "0.0.0.0" (the
    // common default) means the server accepts connections on every
    // interface, which is required for forward-proxy tests that reach the
    // KMS via the runner's LAN IP rather than loopback.
    let hostname = config.http.hostname.as_str();
    let http = TcpListener::bind((hostname, 0)).map_err(|e| {
        KmsClientError::UnexpectedError(format!("Failed to allocate port for test server: {e}"))
    })?;
    let port = http
        .local_addr()
        .map_err(|e| {
            KmsClientError::UnexpectedError(format!("Failed to read port from listener: {e}"))
        })?
        .port();
    // Store the port so ServerParams knows what port to advertise.
    // The listener itself is returned and must NOT be dropped until the server
    // has taken ownership (via HttpServer::listen / listen_openssl).
    config.http.port = port;

    // Same TOCTOU concern as the HTTP listener above: keep the socket-server
    // listener bound and hand it directly to `start_kms_server` instead of
    // probing a free port, dropping it, and re-binding by port number later.
    let socket = if config.socket_server.start {
        let socket_listener = TcpListener::bind(("127.0.0.1", 0)).map_err(|e| {
            KmsClientError::UnexpectedError(format!(
                "Failed to allocate socket server port for test server: {e}"
            ))
        })?;
        let socket_port = socket_listener
            .local_addr()
            .map_err(|e| {
                KmsClientError::UnexpectedError(format!(
                    "Failed to read socket server port from listener: {e}"
                ))
            })?
            .port();
        config.socket_server.port = socket_port;
        Some(socket_listener)
    } else {
        None
    };
    Ok(TestServerListeners { http, socket })
}

fn load_test_config_from_toml(
    config_path: &Path,
) -> Result<(ClapConfig, TestServerListeners), KmsClientError> {
    let toml_content = std::fs::read_to_string(config_path).map_err(|e| {
        KmsClientError::UnexpectedError(format!(
            "Cannot read test server config at {}: {e}",
            config_path.display()
        ))
    })?;
    let mut config: ClapConfig = toml::from_str(&toml_content).map_err(|e| {
        KmsClientError::UnexpectedError(format!(
            "Cannot parse test server config at {}: {e}",
            config_path.display()
        ))
    })?;

    // Allocate a guaranteed-unique port for safe parallel test execution.
    // The returned listener keeps the port reserved until the server takes
    // ownership, eliminating the TOCTOU race on loaded macOS/Linux CI runners.
    let listeners = allocate_dynamic_port(&mut config)?;

    // Use a unique temp directory for SQLite and workspace to avoid collisions.
    // Include the process ID so that concurrent test binaries (e.g. `ckms` and
    // `cosmian_kms_cli_actions` running in parallel via `cargo test --workspace`)
    // never hash-collide even when their per-process atomic counters both start
    // at 0 within the same clock tick.
    let tmp_dir = std::env::temp_dir().join(format!(
        "kms_test_toml_{}_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos(),
        TEST_DIR_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    config.db.sqlite_path = tmp_dir.join("sqlite-data");
    // Give each test its own isolated database space so that parallel tests
    // with fixed UIDs (KAT / regression vectors) never conflict with each other.
    // • SQLite: unique file path (set above) — always safe to clear.
    // • Other backends (PostgreSQL, MySQL, Redis): vector tests use singleton
    //   servers (one per backend) with `clear_database = true` at startup,
    //   avoiding parallel schema/table conflicts.
    let db_type = config.db.database_type.as_deref().unwrap_or("sqlite");
    if db_type == "sqlite" {
        config.db.clear_database = true;
    }
    config.workspace.root_data_path = tmp_dir.join("workspace");
    config.workspace.tmp_path = tmp_dir.join("tmp");

    // Resolve any relative TLS cert paths relative to the repo root so that
    // test servers launched from any crate (e.g. ckms) find the files correctly
    // regardless of the process working directory.
    let repo_root = root_dir().join("../../");
    let abs = |p: Option<PathBuf>| {
        p.map(|x| {
            if x.is_relative() {
                repo_root.join(x)
            } else {
                x
            }
        })
    };
    config.tls.tls_cert_file = abs(config.tls.tls_cert_file);
    config.tls.tls_key_file = abs(config.tls.tls_key_file);
    config.tls.tls_chain_file = abs(config.tls.tls_chain_file);
    config.tls.clients_ca_cert_file = abs(config.tls.clients_ca_cert_file);

    Ok((config, listeners))
}

/// Start a server from a pre-loaded (and optionally patched) [`ClapConfig`].
///
/// Returns a boxed future rather than being declared `async fn`: this
/// function's body captures the whole (large) `ClapConfig` alongside the
/// synchronous `acquire_shared_test_db_clear_lock` guard, which otherwise
/// inflates every one of this function's ~15 direct/indirect callers past
/// Clippy's `large_futures` size threshold. Boxing here caps the size each
/// caller's own generated future has to store to a single pointer.
fn start_server_from_config(
    mut config: ClapConfig,
    config_path: &Path,
    listeners: TestServerListeners,
) -> Pin<Box<dyn Future<Output = Result<TestsContext, KmsClientError>> + Send + '_>> {
    Box::pin(async move {
        ensure_no_proxy_for_localhost();
        disable_proxies_for_tests();

        // See `acquire_shared_test_db_clear_lock`: guards against every
        // nextest process racing to clear the same shared external test
        // database. The guard (if any) is held until this function
        // returns, releasing the lock only once this process's own
        // instantiation attempt is done.
        let _db_clear_lock = acquire_shared_test_db_clear_lock(&mut config);

        let mut server_params = ServerParams::try_from(config).map_err(|e| {
            KmsClientError::UnexpectedError(format!(
                "Failed to create ServerParams from TOML config {}: {e}",
                config_path.display()
            ))
        })?;
        // `POST /hsm/reload` reads the fixture again (only its HSM part is applied)
        let fixture = config_path.to_path_buf();
        server_params.config_loader = Some(Arc::new(move || {
            load_test_config_from_toml(&fixture)
                .map(|(config, _listeners)| config)
                .map_err(|e| KmsError::ServerError(e.to_string()))
        }));

        start_from_server_params(server_params, listeners).await
    })
}

/// Start (once per `cell`) a test server from a TOML fixture after applying `patch`.
async fn start_singleton_from_toml(
    cell: &'static OnceCell<TestsContext>,
    config_path: PathBuf,
    patch: impl FnOnce(&mut ClapConfig) + Send,
    label: &str,
) -> &'static TestsContext {
    Box::pin(cell.get_or_try_init(|| async move {
        let (mut config, listeners) = load_test_config_from_toml(&config_path)?;
        patch(&mut config);
        apply_test_db_override(&mut config);
        start_server_from_config(config, &config_path, listeners).await
    }))
    .await
    .unwrap_or_else(|e| {
        error!("failed to start {label} test server: {e}");
        std::process::abort();
    })
}

/// Start an isolated test KMS server from a TOML configuration file.
///
/// The TOML file is loaded into [`ClapConfig`], the HTTP port is overridden to a
/// free port for safe parallel test execution, and the `SQLite` path and workspace
/// directory are set to unique temp paths to avoid cross-test interference.
///
/// Each call starts a **new** server instance — there is no `OnceCell` caching.
/// The caller is responsible for stopping the server when done (via
/// [`TestsContext::stop_server()`]).
///
/// # Arguments
/// * `config_path` — Path to a TOML file that can be deserialized into `ClapConfig`
///   (e.g. `test_configs/server/auth/plain.toml`).
///
/// # Errors
/// Returns an error if the file cannot be read/parsed, or if the server fails to start.
pub async fn start_test_server_from_toml(
    config_path: &Path,
) -> Result<TestsContext, KmsClientError> {
    let (config, listeners) = load_test_config_from_toml(config_path)?;
    start_server_from_config(config, config_path, listeners).await
}

// ─── New TOML-driven API (replaces build_server_params_full) ─────────────────

/// Simplified client authentication options for test scenarios.
///
/// Controls what credentials the test client sends to the server.
/// Replaces the former `ClientAuthOptions` + `JwtPolicy` + `ClientCertPolicy` + `ApiTokenPolicy`.
#[derive(Clone, Debug)]
pub struct TestClientOptions {
    /// Extra HTTP client configuration (e.g. explicit cert paths, access tokens).
    pub http: HttpClientConfig,
    /// Whether the client should send a JWT token (when the server has an `IdP` configured).
    pub send_jwt: bool,
    /// Whether the client should present a TLS client certificate.
    pub send_client_cert: bool,
    /// Whether the client should send an API token (from `http.access_token`).
    pub send_api_token: bool,
}

impl Default for TestClientOptions {
    fn default() -> Self {
        Self {
            http: HttpClientConfig::default(),
            send_jwt: true,
            send_client_cert: true,
            send_api_token: true,
        }
    }
}

/// Start a test server from a TOML config file with default client options.
///
/// The server is started in a dedicated thread with dynamic port allocation.
/// Returns a [`TestsContext`] for interacting with the running server.
///
/// # Arguments
/// * `config_path` — Path to a TOML config file (relative to repo root or absolute).
pub async fn start_test_server(
    config_path: &Path,
    client_opts: TestClientOptions,
) -> Result<TestsContext, KmsClientError> {
    start_test_server_with_patch(config_path, |_| {}, client_opts).await
}

/// Start a test server from a TOML config file, applying a runtime patch to the config.
///
/// Use this when you need to inject runtime-determined values (e.g. `api_token_id`,
/// `crypto_officer_users`, `key_encryption_key`) that cannot be known at TOML authoring time.
///
/// # Arguments
/// * `config_path` — Path to a TOML config file.
/// * `patch` — A closure that mutates the loaded [`ClapConfig`] before starting the server.
/// * `client_opts` — Controls what credentials the test client sends.
pub async fn start_test_server_with_patch(
    config_path: &Path,
    patch: impl FnOnce(&mut ClapConfig),
    client_opts: TestClientOptions,
) -> Result<TestsContext, KmsClientError> {
    ensure_no_proxy_for_localhost();
    disable_proxies_for_tests();

    let (mut config, listeners) = load_test_config_from_toml(config_path)?;
    patch(&mut config);

    let server_params = ServerParams::try_from(config).map_err(|e| {
        KmsClientError::UnexpectedError(format!(
            "Failed to create ServerParams from TOML config {}: {e}",
            config_path.display()
        ))
    })?;

    // Build client configurations
    let owner_client_config = generate_owner_conf_from_opts(&server_params, &client_opts)?;

    info!(" -- Test KMS server configuration: {:#?}", server_params);
    info!(
        " -- Test KMS owner client configuration: {:#?}",
        owner_client_config
    );

    let use_jwt_token = server_params.identity_provider_configurations.is_some();
    let user_client_config =
        generate_user_conf_from_opts(&owner_client_config, use_jwt_token, &client_opts)?;
    let server_port = server_params.http_port;

    let (server_handle, thread_handle) = start_test_kms_server(server_params, listeners)?;

    wait_for_server_to_start(&owner_client_config)
        .await
        .map_err(|e| {
            error!("Error waiting for server to start: {e:?}");
            KmsClientError::UnexpectedError(e.to_string())
        })?;

    Ok(TestsContext {
        server_port,
        owner_client_config,
        user_client_config,
        server_handle,
        thread_handle,
    })
}

/// Generate owner client config from the new [`TestClientOptions`].
fn generate_owner_conf_from_opts(
    server_params: &ServerParams,
    opts: &TestClientOptions,
) -> Result<KmsClientConfig, KmsClientError> {
    let root_path = root_dir();

    let gmail_api_conf: Option<GmailApiConf> = env::var("TEST_GMAIL_API_CONF")
        .ok()
        .and_then(|config| serde_json::from_str(&config).ok());

    let server_requests_client_cert = server_params
        .tls_params
        .as_ref()
        .and_then(|tls| tls.clients_ca_cert_pem.as_ref())
        .is_some();
    let use_client_cert = server_requests_client_cert && opts.send_client_cert;

    let use_jwt_token = opts.send_jwt
        && server_params.identity_provider_configurations.is_some()
        && opts.http.access_token.is_none();

    let use_api_token = opts.send_api_token && opts.http.access_token.is_some();

    let mut http_conf = opts.http.clone();
    http_conf.server_url = if server_params.tls_params.is_some() {
        format!("https://localhost:{}", server_params.http_port)
    } else {
        format!("http://localhost:{}", server_params.http_port)
    };
    http_conf.accept_invalid_certs = true;
    http_conf.access_token = set_access_token(
        use_jwt_token,
        use_api_token,
        Some(AUTH0_TOKEN.to_owned()),
        if use_api_token {
            opts.http.access_token.clone()
        } else {
            None
        },
    );

    if use_client_cert {
        // Use PEM (→ rustls) in all feature modes to avoid macOS native-tls concurrency issues.
        // When two cert-auth servers start simultaneously, concurrent SecPKCS12Import calls via
        // the macOS Security framework can fail with OSStatus -26276. PEM with rustls is
        // thread-safe and avoids any keychain interaction.  build_identity_clients also uses PEM.
        {
            let has_pem = http_conf.tls_client_pem_cert_path.is_some()
                && http_conf.tls_client_pem_key_path.is_some();
            let has_pkcs12 = http_conf.tls_client_pkcs12_path.is_some();
            if !has_pem && !has_pkcs12 {
                let cert_p = root_path.join(
                    "../../test_data/certificates/client_server/owner/owner.client.acme.com.crt",
                );
                let key_p = root_path.join(
                    "../../test_data/certificates/client_server/owner/owner.client.acme.com.key",
                );
                http_conf.tls_client_pem_cert_path = Some(path_to_string(&cert_p)?);
                http_conf.tls_client_pem_key_path = Some(path_to_string(&key_p)?);
            }
            // Prefer PEM over PKCS#12 when both are set — only clear PKCS#12 if PEM is now set.
            if http_conf.tls_client_pem_cert_path.is_some()
                && http_conf.tls_client_pem_key_path.is_some()
            {
                http_conf.tls_client_pkcs12_path = None;
                http_conf.tls_client_pkcs12_password = None;
            }
        }
    } else {
        http_conf.tls_client_pkcs12_path = None;
        http_conf.tls_client_pkcs12_password = None;
        http_conf.tls_client_pem_cert_path = None;
        http_conf.tls_client_pem_key_path = None;
    }

    Ok(KmsClientConfig {
        http_config: http_conf,
        gmail_api_conf,
        print_json: None,
        vendor_id: VENDOR_ID_COSMIAN.to_owned(),
        pkcs11_use_pin_as_access_token: None,
    })
}

/// Generate user client config from the new [`TestClientOptions`].
fn generate_user_conf_from_opts(
    owner_client_conf: &KmsClientConfig,
    use_jwt_token: bool,
    opts: &TestClientOptions,
) -> Result<KmsClientConfig, KmsClientError> {
    let root_dir = root_dir();
    let mut conf = owner_client_conf.clone();
    let is_https = conf.http_config.server_url.starts_with("https://");

    if is_https {
        // Use PEM (→ rustls) in all modes to avoid macOS native-tls concurrency issues —
        // concurrent SecPKCS12Import via the Security framework fails with OSStatus -26276
        // when multiple cert-auth servers start simultaneously.
        let cert_p = root_dir
            .join("../../test_data/certificates/client_server/user/user.client.acme.com.crt");
        let key_p = root_dir
            .join("../../test_data/certificates/client_server/user/user.client.acme.com.key");
        conf.http_config.tls_client_pem_cert_path = Some(path_to_string(&cert_p)?);
        conf.http_config.tls_client_pem_key_path = Some(path_to_string(&key_p)?);
        conf.http_config.tls_client_pkcs12_path = None;
        conf.http_config.tls_client_pkcs12_password = None;
    } else {
        conf.http_config.tls_client_pkcs12_path = None;
        conf.http_config.tls_client_pkcs12_password = None;
        conf.http_config.tls_client_pem_cert_path = None;
        conf.http_config.tls_client_pem_key_path = None;
    }

    let should_send_jwt = opts.send_jwt && use_jwt_token;
    let should_send_api = opts.send_api_token && conf.http_config.access_token.is_some();
    conf.http_config.access_token = set_access_token(
        should_send_jwt,
        should_send_api,
        Some(AUTH0_TOKEN_USER.to_owned()),
        None,
    );

    Ok(conf)
}

#[cfg(test)]
#[cfg(feature = "non-fips")]
#[tokio::test]
async fn test_start_server() -> Result<(), KmsClientError> {
    let context = start_test_server(
        &test_config_path("auth/plain.toml"),
        TestClientOptions::default(),
    )
    .await?;
    context.stop_server().await
}

#[cfg(test)]
#[cfg(feature = "non-fips")]
#[expect(
    clippy::panic_in_result_fn,
    reason = "Result-returning tests assert with assert!/assert_eq!"
)]
#[tokio::test]
async fn test_start_server_from_toml() -> Result<(), KmsClientError> {
    let config_path = Path::new("../../test_configs/server/auth/plain.toml");
    let context = start_test_server_from_toml(config_path).await?;
    assert!(context.server_port > 0, "Server should be assigned a port");
    // Verify the server is responding
    let client = context.get_owner_client();
    let version = client.version().await?;
    assert!(!version.is_empty(), "Server should return a version");
    context.stop_server().await
}

#[cfg(test)]
mod characterization_tests {
    //! Characterization tests for the `HSM_SLOT_ID*` environment parsing of the test server.
    //!
    //! The production code reads the real process environment, and mutating it in-process would
    //! need `unsafe` (denied workspace-wide). Each scenario therefore re-executes this test binary
    //! as a child process with the desired environment; the child probe runs the code under test
    //! and prints either `RESULT:<value>` or `ERROR:<message>` on stdout.

    use std::process::{Command, Output};

    use super::{env_slot_id, get_hsm_slot_id, start_default_test_kms_server_with_three_softhsm2};

    const MODE_VAR: &str = "KMS_CHARACTERIZATION_CHILD_MODE";
    const HSM_VARS: [&str; 4] = [
        "HSM_SLOT_ID",
        "HSM_SLOT_ID_1",
        "HSM_SLOT_ID_2",
        "HSM_SLOT_ID_3",
    ];
    const PROBE: &str = "test_server::characterization_tests::characterization_env_child_probe";

    fn render(result: Result<usize, impl std::fmt::Display>) -> String {
        match result {
            Ok(value) => format!("RESULT:{value}"),
            Err(e) => format!("ERROR:{e}"),
        }
    }

    /// Runs inside the child process only; a no-op in a normal test run.
    #[test]
    fn characterization_env_child_probe() {
        let Ok(mode) = std::env::var(MODE_VAR) else {
            return;
        };
        let line = if mode == "slot_id" {
            render(get_hsm_slot_id())
        } else if let Some(name) = mode.strip_prefix("env_slot_id:") {
            render(env_slot_id(name))
        } else if mode == "three_softhsm2" {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .build()
                .unwrap();
            runtime.block_on(start_default_test_kms_server_with_three_softhsm2());
            "RESULT:UNEXPECTEDLY_STARTED".to_owned()
        } else {
            format!("RESULT:UNKNOWN_MODE:{mode}")
        };
        println!("{line}");
    }

    /// Re-execute this test binary running only the probe, with exactly `envs` set among the
    /// `HSM_SLOT_ID*` variables.
    fn run_child_output(mode: &str, envs: &[(&str, &str)]) -> Output {
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args([PROBE, "--exact", "--nocapture", "--test-threads=1"])
            .env(MODE_VAR, mode);
        for var in HSM_VARS {
            command.env_remove(var);
        }
        for (key, value) in envs {
            command.env(key, value);
        }
        command.output().unwrap()
    }

    /// The single `RESULT:`/`ERROR:` line the child printed.
    fn run_child(mode: &str, envs: &[(&str, &str)]) -> String {
        let output = run_child_output(mode, envs);
        let stdout = String::from_utf8(output.stdout.clone()).unwrap();
        stdout
            .lines()
            .find_map(|line| {
                line.find("RESULT:")
                    .or_else(|| line.find("ERROR:"))
                    .and_then(|idx| line.get(idx..))
            })
            .map_or_else(
                || {
                    let stderr = String::from_utf8_lossy(&output.stderr);
                    format!(
                        "NO_OUTPUT status={:?} stdout={stdout} stderr={stderr}",
                        output.status
                    )
                },
                str::to_owned,
            )
    }

    #[test]
    fn characterization_get_hsm_slot_id_valid_value() {
        assert_eq!(run_child("slot_id", &[("HSM_SLOT_ID", "7")]), "RESULT:7");
        assert_eq!(run_child("slot_id", &[("HSM_SLOT_ID", "0")]), "RESULT:0");
        assert_eq!(
            run_child("slot_id", &[("HSM_SLOT_ID", "18446744073709551615")]),
            "RESULT:18446744073709551615"
        );
    }

    #[test]
    fn characterization_get_hsm_slot_id_missing_is_an_error() {
        assert_eq!(
            run_child("slot_id", &[]),
            "ERROR:Unexpected Error: HSM_SLOT_ID must be set to run HSM tests: environment variable not found"
        );
    }

    #[test]
    fn characterization_get_hsm_slot_id_not_numeric_is_an_error() {
        for (raw, reason) in [
            ("abc", "invalid digit found in string"),
            ("", "cannot parse integer from empty string"),
            ("-1", "invalid digit found in string"),
            (
                "18446744073709551616",
                "number too large to fit in target type",
            ),
            (" 7", "invalid digit found in string"),
        ] {
            assert_eq!(
                run_child("slot_id", &[("HSM_SLOT_ID", raw)]),
                format!(
                    "ERROR:Unexpected Error: HSM_SLOT_ID '{raw}' is not a valid usize: {reason}"
                )
            );
        }
    }

    #[test]
    fn characterization_env_slot_id_messages_for_the_three_softhsm2_variables() {
        for var in ["HSM_SLOT_ID_1", "HSM_SLOT_ID_2", "HSM_SLOT_ID_3"] {
            let mode = format!("env_slot_id:{var}");
            assert_eq!(run_child(&mode, &[(var, "5")]), "RESULT:5");
            assert_eq!(
                run_child(&mode, &[]),
                format!(
                    "ERROR:Unexpected Error: {var} must be set to run HSM tests: environment variable not found"
                )
            );
            assert_eq!(
                run_child(&mode, &[(var, "x")]),
                format!(
                    "ERROR:Unexpected Error: {var} 'x' is not a valid usize: invalid digit found in string"
                )
            );
            assert_eq!(
                run_child(&mode, &[(var, "")]),
                format!(
                    "ERROR:Unexpected Error: {var} '' is not a valid usize: cannot parse integer from empty string"
                )
            );
        }
    }

    /// The three-SoftHSM2 starter reports a missing or invalid slot id by logging and aborting the
    /// whole test process; it must never start a server in that case.
    #[test]
    fn characterization_three_softhsm2_missing_or_invalid_slot_ids_abort_the_process() {
        let invalid_third: &[(&str, &str)] = &[
            ("HSM_SLOT_ID_1", "1"),
            ("HSM_SLOT_ID_2", "2"),
            ("HSM_SLOT_ID_3", "-3"),
        ];
        let cases: [&[(&str, &str)]; 5] = [
            &[],
            &[("HSM_SLOT_ID_1", "1")],
            &[("HSM_SLOT_ID_1", "1"), ("HSM_SLOT_ID_2", "2")],
            &[("HSM_SLOT_ID_1", "x")],
            invalid_third,
        ];
        for envs in cases {
            let output = run_child_output("three_softhsm2", envs);
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(
                !output.status.success()
                    && !stdout.contains("RESULT:")
                    && !stdout.contains("ERROR:"),
                "expected an abort for {envs:?}, got status {:?} stdout {stdout}",
                output.status
            );
        }
    }
}
