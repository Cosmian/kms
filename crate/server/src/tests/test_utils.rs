use std::{
    path::{Path, PathBuf},
    sync::Arc,
};

use actix_http::Request;
use actix_web::{
    App,
    body::MessageBody,
    dev::{Service, ServiceResponse},
    http::StatusCode,
    test::{self, call_service, read_body},
    web::{self, Data},
};
use cosmian_kms_server_database::reexport::cosmian_kmip::{
    kmip_0::kmip_messages::{RequestMessage, ResponseMessage},
    kmip_2_1::{kmip_operations::LocateResponse, kmip_types::UniqueIdentifier},
    ttlv::{KmipFlavor, TTLV, from_ttlv, to_ttlv},
};
use cosmian_logger::info;
use serde::{Serialize, de::DeserializeOwned};
use time::{OffsetDateTime, format_description::well_known::Iso8601};

use super::google_cse::utils::google_cse_auth;
use crate::{
    config::{
        AuditFailureMode, ClapConfig, GoogleCseConfig, HttpConfig, MainDBConfig, ServerParams,
        SocketServerConfig, TlsConfig,
    },
    core::{KMS, audit::AuditStore},
    kms_bail,
    middlewares::{AuditMiddleware, ensure_auth_middleware},
    result::KResult,
    routes,
    start_kms_server::handle_google_cse_rsa_keypair,
};

pub(crate) fn https_clap_config() -> ClapConfig {
    https_clap_config_opts(None)
}

/// `https_clap_config` without the settings that the startup checks (`check_startup_params`)
/// refuse: an HSM configuration reload runs these checks on the new configuration.
pub(crate) fn startup_checked_clap_config() -> ClapConfig {
    let mut config = https_clap_config();
    config.google_cse_config.enable = false;
    config.http.hostname = "127.0.0.1".to_owned();
    config
}

/// Enable the file audit backend of `config`, writing to `path`.
pub(crate) fn enable_file_audit(config: &mut ClapConfig, path: &std::path::Path) {
    config.audit.audit_enable = true;
    config.audit.audit_channel_capacity = 128;
    config.audit.audit_max_backlog = 64;
    config.audit.file.audit_file_path = Some(path.to_path_buf());
}

/// Create an in-process test KMS from `clap_config` (start from `https_clap_config()` and patch fields).
pub(crate) async fn test_kms_with_config(clap_config: ClapConfig) -> KResult<Arc<KMS>> {
    crate::openssl_providers::init_openssl_providers_for_tests();
    Ok(Arc::new(
        KMS::instantiate(Arc::new(ServerParams::try_from(clap_config)?)).await?,
    ))
}

/// Like `test_kms_with_config`, but the KMS records its OpenTelemetry metrics in `metrics`, so
/// that a test can read them from the provider `metrics` was built on.
pub(crate) async fn test_kms_with_metrics(
    clap_config: ClapConfig,
    metrics: crate::core::otel_metrics::OtelMetrics,
) -> KResult<Arc<KMS>> {
    crate::openssl_providers::init_openssl_providers_for_tests();
    let mut kms = KMS::instantiate(Arc::new(ServerParams::try_from(clap_config)?)).await?;
    kms.metrics = Some(Arc::new(metrics));
    Ok(Arc::new(kms))
}

/// Like `test_kms_with_config`, but the node runs as a `region_role = follower`. `SQLite` stands
/// in for a replicated database; `ServerParams::try_from` rejects a follower on `SQLite`.
pub(crate) async fn test_kms_follower(clap_config: ClapConfig) -> KResult<Arc<KMS>> {
    crate::openssl_providers::init_openssl_providers_for_tests();
    let mut params = ServerParams::try_from(clap_config)?;
    params.region_role = crate::config::RegionRole::Follower;
    Ok(Arc::new(KMS::instantiate(Arc::new(params)).await?))
}

/// Like `test_kms_with_config`, but a reload of the HSM configuration reads `config_loader`.
pub(crate) async fn test_kms_with_config_loader(
    clap_config: ClapConfig,
    config_loader: crate::config::ConfigLoader,
) -> KResult<Arc<KMS>> {
    crate::openssl_providers::init_openssl_providers_for_tests();
    let mut params = ServerParams::try_from(clap_config)?;
    params.config_loader = Some(config_loader);
    Ok(Arc::new(KMS::instantiate(Arc::new(params)).await?))
}

/// Create a test KMS instance from the default HTTPS config.
pub(crate) async fn test_kms() -> KResult<Arc<KMS>> {
    test_kms_with_config(https_clap_config()).await
}

/// Start a stand-in OPA server on a loopback port and return its base URL. Every decision query
/// is answered `{"result": allow(operation)}`, `operation` being the queried KMIP operation name
/// (e.g. `"get_attributes"`).
pub(crate) async fn opa_stub(allow: fn(&str) -> bool) -> KResult<String> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("http://{}", listener.local_addr()?);
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                // read the whole request (headers and `Content-Length` body) before answering
                let mut request = Vec::new();
                let mut chunk = [0_u8; 4096];
                let body = loop {
                    let read = stream.read(&mut chunk).await.unwrap_or(0);
                    let Some(bytes) = chunk.get(..read).filter(|bytes| !bytes.is_empty()) else {
                        return;
                    };
                    request.extend_from_slice(bytes);
                    let text = String::from_utf8_lossy(&request);
                    if let Some((head, body)) = text.split_once("\r\n\r\n") {
                        let announced = head
                            .lines()
                            .filter_map(|line| line.split_once(':'))
                            .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
                            .and_then(|(_, value)| value.trim().parse::<usize>().ok())
                            .unwrap_or(0);
                        if body.len() >= announced {
                            break body.to_owned();
                        }
                    }
                };
                let operation = serde_json::from_str::<serde_json::Value>(&body)
                    .ok()
                    .and_then(|query| {
                        query
                            .pointer("/input/operation")
                            .and_then(serde_json::Value::as_str)
                            .map(str::to_owned)
                    })
                    .unwrap_or_default();
                let decision = format!("{{\"result\":{}}}", allow(&operation));
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: \
                     {}\r\nConnection: close\r\n\r\n{decision}",
                    decision.len()
                );
                stream.write_all(response.as_bytes()).await.ok();
            });
        }
    });
    Ok(url)
}

/// Create a test KMS whose `key_encryption_key` is an AES-256 key created beforehand, by
/// `kek_owner`, on the same database. `make_config` is called twice and must return a fresh
/// config each time. Returns the KMS and the UID of the KEK.
pub(crate) async fn test_kms_with_kek(
    kek_owner: &str,
    make_config: impl Fn() -> ClapConfig,
) -> KResult<(Arc<KMS>, String)> {
    use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::{
        extra::tagging::{EMPTY_TAGS, VENDOR_ID_COSMIAN},
        kmip_types::CryptographicAlgorithm,
        requests::symmetric_key_create_request,
    };

    let first = make_config();
    let sqlite_path = first.db.sqlite_path.clone();
    // Boxed: the inner futures hold a whole `ClapConfig` and would push this one past
    // `clippy::large_futures` at every caller.
    let kms = Box::pin(test_kms_with_config(first)).await?;
    let request = symmetric_key_create_request(
        VENDOR_ID_COSMIAN,
        None,
        256,
        CryptographicAlgorithm::AES,
        EMPTY_TAGS,
        false,
        None,
    )
    .map_err(|e| crate::error::KmsError::InvalidRequest(e.to_string()))?;
    let kek_id = kms
        .create(request, &crate::middlewares::UserId::from(kek_owner))
        .await?
        .unique_identifier
        .to_string();
    drop(kms);

    let mut second = make_config();
    second.db.sqlite_path = sqlite_path;
    second.key_encryption_key = Some(kek_id.clone());
    Ok((Box::pin(test_kms_with_config(second)).await?, kek_id))
}

/// Assert that `uid` is stored wrapped by `kek_id`: the object is wrapped and its stored
/// attributes carry the Wrapping Key Link.
pub(crate) async fn assert_stored_wrapped_by_kek(kms: &KMS, uid: &str, kek_id: &str) {
    use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::kmip_types::LinkType;

    let owm = kms
        .database
        .retrieve_object(uid)
        .await
        .expect("retrieve stored object")
        .unwrap_or_else(|| panic!("{uid} must exist"));
    assert!(owm.object().is_wrapped(), "{uid} must be stored wrapped");
    assert_eq!(
        owm.attributes()
            .get_link(LinkType::WrappingKeyLink)
            .map(|link| link.to_string())
            .as_deref(),
        Some(kek_id),
        "{uid} must point at the KEK"
    );
}

/// Key material of `uid` as the server unwraps it from its stored (possibly KEK-wrapped) form.
pub(crate) async fn unwrapped_key_bytes(
    kms: &KMS,
    uid: &str,
    user: &crate::middlewares::UserId,
) -> KResult<zeroize::Zeroizing<Vec<u8>>> {
    let stored = kms
        .database
        .retrieve_object(uid)
        .await?
        .unwrap_or_else(|| panic!("{uid} must exist"));
    kms.get_unwrapped(uid, stored.object(), user)
        .await?
        .key_block()
        .and_then(cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::kmip_data_structures::KeyBlock::key_bytes)
        .map_err(|e| crate::error::KmsError::InvalidRequest(e.to_string()))
}

pub(crate) fn https_clap_config_opts(kms_public_url: Option<String>) -> ClapConfig {
    // Ensure local test traffic bypasses any corporate proxy
    ensure_no_proxy_for_localhost();
    disable_proxies_for_tests();
    let sqlite_path = get_tmp_sqlite_path();

    // In FIPS mode, disable TLS with P12 certificates since PKCS12KDF is not FIPS-approved
    #[cfg(not(feature = "non-fips"))]
    let tls_config = TlsConfig::default();

    #[cfg(feature = "non-fips")]
    let tls_config = TlsConfig {
        tls_p12_file: Some(PathBuf::from(
            "../../test_data/certificates/client_server/server/kmserver.acme.com.p12",
        )),
        tls_p12_password: Some("password".to_owned()),
        clients_ca_cert_file: Some(PathBuf::from(
            "../../test_data/certificates/client_server/ca/ca.crt",
        )),
        tls_cipher_suites: None,
        ..Default::default()
    };

    ClapConfig {
        socket_server: SocketServerConfig {
            start: true,
            ..Default::default()
        },
        tls: tls_config,
        db: MainDBConfig {
            database_type: Some("sqlite".to_owned()),
            database_url: None,
            sqlite_path,
            clear_database: false,
            ..Default::default()
        },
        kms_public_url,
        google_cse_config: GoogleCseConfig {
            enable: true,
            disable_tokens_validation: true,
            ..Default::default()
        },
        http: HttpConfig::default(),
        jwks_endpoint: crate::config::JwksEndpointConfig {
            enabled: true,
            ..Default::default()
        },
        ..Default::default()
    }
}

/// Ensure localhost bypasses any corporate proxy for tests.
#[expect(
    unsafe_code,
    reason = "std::env::set_var is unsafe in edition 2024; test setup"
)]
fn ensure_no_proxy_for_localhost() {
    let has_http_proxy = std::env::var_os("HTTP_PROXY").is_some()
        || std::env::var_os("http_proxy").is_some()
        || std::env::var_os("HTTPS_PROXY").is_some()
        || std::env::var_os("https_proxy").is_some();

    if !has_http_proxy {
        return;
    }

    let existing = std::env::var("NO_PROXY")
        .ok()
        .or_else(|| std::env::var("no_proxy").ok())
        .unwrap_or_default();

    let required = ["localhost", "127.0.0.1", "::1"];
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
    // SAFETY: test setup runs before the server threads read these variables.
    unsafe {
        std::env::set_var("NO_PROXY", &updated);
        std::env::set_var("no_proxy", &updated);
    }
}

/// Clear proxy env vars for the test process so localhost traffic is never proxied.
#[expect(
    unsafe_code,
    reason = "std::env::remove_var is unsafe in edition 2024; test setup"
)]
fn disable_proxies_for_tests() {
    let has_proxy = std::env::var_os("HTTP_PROXY").is_some()
        || std::env::var_os("http_proxy").is_some()
        || std::env::var_os("HTTPS_PROXY").is_some()
        || std::env::var_os("https_proxy").is_some();
    if !has_proxy {
        return;
    }
    // SAFETY: test setup runs before the server threads read these variables.
    unsafe {
        std::env::remove_var("HTTP_PROXY");
        std::env::remove_var("http_proxy");
        std::env::remove_var("HTTPS_PROXY");
        std::env::remove_var("https_proxy");
    }
}

/// Number of scheduler turns a probe task must get while an operation is pending for that
/// operation to count as not blocking the runtime.
pub(crate) const MIN_RUNTIME_TURNS_DURING_OFFLOADED_WORK: usize = 100;

/// Runs `op` on the current-thread test runtime next to a probe that yields in a loop, and
/// returns the output of `op` with the number of turns the probe got before `op` finished.
///
/// Work done inline in `op` (no await point) leaves the probe at most one turn; work moved
/// to the blocking pool leaves it a very large number. No wall-clock threshold is involved,
/// so the result does not depend on machine load. `op` must not park on anything else before
/// its heavy work (e.g. a database call): those turns would be counted too.
pub(crate) async fn runtime_turns_during<F: Future>(op: F) -> (F::Output, usize) {
    use std::sync::atomic::{AtomicBool, Ordering};

    let done = AtomicBool::new(false);
    let (output, turns) = tokio::join!(
        async {
            let output = op.await;
            done.store(true, Ordering::SeqCst);
            output
        },
        async {
            let mut turns = 0_usize;
            while !done.load(Ordering::SeqCst) {
                tokio::task::yield_now().await;
                turns += 1;
            }
            turns
        }
    );
    (output, turns)
}

pub(crate) fn get_tmp_sqlite_path() -> PathBuf {
    // Set the absolute path of the project directory
    let project_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("Cannot get parent directory of CARGO_MANIFEST_DIR")
        .parent()
        .expect("Cannot get parent of parent directory of CARGO_MANIFEST_DIR")
        .join(Path::new("test_data").join("sqlite"));

    // Create the directory if it doesn't exist
    if !project_dir.exists() {
        std::fs::create_dir_all(&project_dir).expect("Failed to create test_data/sqlite directory");
    }

    // get the current date and time as an ISO 8601 string using OffsetDateTime
    let now = OffsetDateTime::now_utc().format(&Iso8601::DEFAULT).unwrap();
    // replace the ":" with "-" to make it a valid filename
    let name = now.replace(':', "-");

    // Add thread ID to ensure uniqueness when tests run in parallel
    let thread_id = std::thread::current().id();

    project_dir.join(format!("{name}_{thread_id:?}.sqlite"))
}

/// `log_init(None)` + `test_app` combo — cuts 2-line boilerplate to 1 per test.
pub(crate) async fn setup_app(
    kms_public_url: Option<String>,
) -> impl Service<Request, Response = ServiceResponse<impl MessageBody>, Error = actix_web::Error> {
    cosmian_logger::log_init(None);
    test_app(kms_public_url).await
}

/// Creates a test application instance with KMIP and Google CSE capabilities.
///
/// # Arguments
///
/// * `kms_public_url` - Optional public URL for the KMS server
///
/// # Google CSE Support
///
/// The test app includes Google Client-Side Encryption (CSE) endpoints
///
/// The app automatically generates and manages RSA keypairs for JWT authentication:
/// - Private key stored as `google_cse_rsa`
/// - Public key stored as  `google_cse_rsa_pk` and exposed via `/google_cse/certs`
pub(crate) async fn test_app(
    kms_public_url: Option<String>,
) -> impl Service<Request, Response = ServiceResponse<impl MessageBody>, Error = actix_web::Error> {
    let clap_config = https_clap_config_opts(kms_public_url);

    let server_params =
        Arc::new(ServerParams::try_from(clap_config).expect("cannot create server params"));

    let kms_server = Arc::new(
        KMS::instantiate(server_params.clone())
            .await
            .expect("cannot instantiate KMS server"),
    );

    // This in-process app starts no KMIP socket server: a stand-in task keeps `/health` from
    // reporting the enabled socket server as stopped.
    if server_params.start_socket_server {
        drop(
            kms_server
                .socket_server_task
                .set(tokio::spawn(std::future::pending::<()>())),
        );
    }

    // Handle Google RSA Keypair for CSE Kacls migration
    if server_params.google_cse.enable {
        handle_google_cse_rsa_keypair(&kms_server, &server_params)
            .await
            .expect("start KMS server: failed managing Google CSE RSA Keypair");
    }

    let mut app = App::new()
        .app_data(Data::from(kms_server.clone()))
        .service(routes::root_redirect::root_redirect_to_ui)
        .service(crate::start_kms_server::public_endpoints(&[]))
        .service(routes::cluster::get_cluster_status)
        .service(web::scope("/.well-known").service(routes::jwks::get_jwks))
        .service(routes::kmip::kmip_2_1_json)
        .service(routes::kmip::kmip)
        .service(routes::access::list_owned_objects)
        .service(routes::access::list_access_rights_obtained)
        .service(routes::access::list_accesses)
        .service(routes::access::grant_access)
        .service(routes::access::revoke_access)
        .service(routes::access::get_create_access)
        .service(routes::access::get_privileged_access)
        .service(routes::key_disable::disable_keys)
        .service(routes::key_disable::enable_keys);

    let google_cse_jwt_config = google_cse_auth(None)
        .await
        .expect("cannot setup Google CSE auth");

    // The scope for the Google Client-Side Encryption endpoints served from /google_cse
    let google_cse_scope = web::scope("/google_cse")
        .app_data(Data::new(Some(google_cse_jwt_config)))
        .service(routes::google_cse::get_status)
        .service(routes::google_cse::wrap)
        .service(routes::google_cse::unwrap)
        .service(routes::google_cse::private_key_sign)
        .service(routes::google_cse::private_key_decrypt)
        .service(routes::google_cse::privileged_wrap)
        .service(routes::google_cse::privileged_unwrap)
        .service(routes::google_cse::privileged_private_key_decrypt)
        .service(routes::google_cse::digest)
        .service(routes::google_cse::certs)
        .service(routes::google_cse::rewrap)
        .service(routes::google_cse::delegate);

    app = app.service(google_cse_scope);

    let crypto_scope = web::scope("/v1/crypto")
        .service(routes::jose::encrypt_handler)
        .service(routes::jose::decrypt_handler)
        .service(routes::jose::sign_handler)
        .service(routes::jose::verify_handler)
        .service(routes::jose::mac_handler)
        .service(routes::jose::create_key_handler)
        .service(routes::jose::delete_key_handler)
        .service(routes::jose::unwrap_key_handler)
        .service(routes::jose::add_tags_handler)
        .service(routes::jose::remove_tags_handler)
        .service(routes::jose::list_tags_handler);
    app = app.service(crypto_scope);

    test::init_service(app).await
}

/// Creates a test application instance using an explicit `ClapConfig`.
///
/// This is useful for end-to-end KMIP policy tests that need to tune allowlists
/// and enforcement settings and then validate behavior through the HTTP stack.
#[cfg(feature = "non-fips")]
pub(crate) async fn test_app_with_clap_config(
    clap_config: ClapConfig,
) -> impl Service<Request, Response = ServiceResponse<impl MessageBody>, Error = actix_web::Error> {
    let google_cse_config = google_cse_auth(None)
        .await
        .expect("cannot setup Google CSE auth");
    Box::pin(test_app_with_google_cse(
        clap_config,
        Some(google_cse_config),
    ))
    .await
}

/// Creates a test application instance using an explicit `ClapConfig` and an explicit
/// Google CSE token-validation configuration.
///
/// Combined with `google_cse_disable_tokens_validation = false`, a locally built
/// `GoogleCseConfig` lets the tests exercise the real validation code without any
/// access to Google.
pub(crate) async fn test_app_with_google_cse(
    clap_config: ClapConfig,
    google_cse_config: Option<routes::google_cse::GoogleCseConfig>,
) -> impl Service<Request, Response = ServiceResponse<impl MessageBody>, Error = actix_web::Error> {
    let kms_server = Box::pin(test_kms_with_google_cse(clap_config)).await;
    test_app_with_kms(kms_server, google_cse_config).await
}

/// Instantiate a KMS from `clap_config`, creating the Google CSE migration key pair when
/// Google CSE is enabled.
pub(crate) async fn test_kms_with_google_cse(clap_config: ClapConfig) -> Arc<KMS> {
    let server_params =
        Arc::new(ServerParams::try_from(clap_config).expect("cannot create server params"));

    let kms_server = Arc::new(
        KMS::instantiate(server_params.clone())
            .await
            .expect("cannot instantiate KMS server"),
    );

    if server_params.google_cse.enable {
        handle_google_cse_rsa_keypair(&kms_server, &server_params)
            .await
            .expect("start KMS server: failed managing Google CSE RSA Keypair");
    }
    kms_server
}

/// The in-process test application served by an already instantiated KMS.
pub(crate) async fn test_app_with_kms(
    kms_server: Arc<KMS>,
    google_cse_config: Option<routes::google_cse::GoogleCseConfig>,
) -> impl Service<Request, Response = ServiceResponse<impl MessageBody>, Error = actix_web::Error> {
    let mut app = App::new()
        .app_data(Data::from(kms_server.clone()))
        .service(routes::root_redirect::root_redirect_to_ui)
        .service(crate::start_kms_server::public_endpoints(&[]))
        .service(routes::cluster::get_cluster_status)
        .service(web::scope("/.well-known").service(routes::jwks::get_jwks))
        .service(routes::kmip::kmip_2_1_json)
        .service(routes::kmip::kmip)
        .service(routes::access::list_owned_objects)
        .service(routes::access::list_access_rights_obtained)
        .service(routes::access::list_accesses)
        .service(routes::access::grant_access)
        .service(routes::access::revoke_access)
        .service(routes::access::get_create_access)
        .service(routes::access::get_privileged_access)
        .service(routes::key_disable::disable_keys)
        .service(routes::key_disable::enable_keys);

    let google_cse_scope = web::scope("/google_cse")
        .app_data(Data::new(google_cse_config))
        .service(routes::google_cse::get_status)
        .service(routes::google_cse::wrap)
        .service(routes::google_cse::unwrap)
        .service(routes::google_cse::private_key_sign)
        .service(routes::google_cse::private_key_decrypt)
        .service(routes::google_cse::privileged_wrap)
        .service(routes::google_cse::privileged_unwrap)
        .service(routes::google_cse::privileged_private_key_decrypt)
        .service(routes::google_cse::digest)
        .service(routes::google_cse::certs)
        .service(routes::google_cse::rewrap)
        .service(routes::google_cse::delegate);

    app = app.service(google_cse_scope);

    let crypto_scope = web::scope("/v1/crypto")
        .service(routes::jose::encrypt_handler)
        .service(routes::jose::decrypt_handler)
        .service(routes::jose::sign_handler)
        .service(routes::jose::verify_handler)
        .service(routes::jose::mac_handler)
        .service(routes::jose::create_key_handler)
        .service(routes::jose::delete_key_handler)
        .service(routes::jose::unwrap_key_handler)
        .service(routes::jose::add_tags_handler)
        .service(routes::jose::remove_tags_handler)
        .service(routes::jose::list_tags_handler);
    app = app.service(crypto_scope);

    test::init_service(app).await
}

/// Serve the `privilegedunwrap` endpoint of `kms` on the loopback HTTP `listener` and return
/// its KACLS URL (`http://127.0.0.1:<port>/google_cse`), which must be `kms`'s public URL
/// plus `/google_cse`. `privilegedunwrap` is the only call
/// an original KACLS receives during a migration. Must run inside an actix runtime
/// (`#[actix_web::test]`).
pub(crate) fn spawn_google_cse_http_server(
    kms: Arc<KMS>,
    google_cse_config: Option<routes::google_cse::GoogleCseConfig>,
    listener: std::net::TcpListener,
) -> String {
    let port = listener.local_addr().expect("no local address").port();
    let server = actix_web::HttpServer::new(move || {
        App::new().app_data(Data::from(kms.clone())).service(
            web::scope("/google_cse")
                .app_data(Data::new(google_cse_config.clone()))
                .service(routes::google_cse::privileged_unwrap),
        )
    })
    .workers(1)
    .listen(listener)
    .expect("cannot listen on loopback port")
    .run();
    actix_web::rt::spawn(server);
    format!("http://127.0.0.1:{port}/google_cse")
}

/// Creates a test application that records every KMIP request to an audit file.
///
/// Pass `AuditStore::start(path, 128)` for normal operation or
/// `AuditStore::new_disconnected()` to exercise failure paths without a
/// file on disk. `failure_mode` controls the middleware's response when
/// `enqueue` fails; existing tests pass `Default::default()` for `Continue`.
///
/// Also returns the underlying `Arc<KMS>` so tests can assert on persisted
/// state directly (bypassing HTTP), e.g. to confirm an operation's side
/// effect landed even when the middleware replaced the response with a 503.
pub(crate) async fn test_app_with_audit(
    store: AuditStore,
    failure_mode: AuditFailureMode,
) -> (
    impl Service<Request, Response = ServiceResponse<impl MessageBody>, Error = actix_web::Error>,
    Arc<KMS>,
) {
    test_app_with_audit_mode(store, failure_mode, false).await
}

/// [`test_app_with_audit`] with explicit `--audit-fail-closed` behaviour of the middleware.
pub(crate) async fn test_app_with_audit_mode(
    store: AuditStore,
    failure_mode: AuditFailureMode,
    fail_closed: bool,
) -> (
    impl Service<Request, Response = ServiceResponse<impl MessageBody>, Error = actix_web::Error>,
    Arc<KMS>,
) {
    let clap_config = https_clap_config();
    let server_params =
        Arc::new(ServerParams::try_from(clap_config).expect("cannot create server params"));

    let kms_server = Arc::new(
        KMS::instantiate(server_params.clone())
            .await
            .expect("cannot instantiate KMS server"),
    );

    if server_params.google_cse.enable {
        handle_google_cse_rsa_keypair(&kms_server, &server_params)
            .await
            .expect("start KMS server: failed managing Google CSE RSA Keypair");
    }

    let mut app = App::new()
        .app_data(Data::from(kms_server.clone()))
        .wrap(AuditMiddleware::new(
            Some(store),
            vec![],
            failure_mode,
            fail_closed,
        ))
        .service(routes::root_redirect::root_redirect_to_ui)
        .service(crate::start_kms_server::public_endpoints(&[]))
        .service(web::scope("/.well-known").service(routes::jwks::get_jwks))
        .service(routes::kmip::kmip_2_1_json)
        .service(routes::kmip::kmip)
        .service(routes::access::list_owned_objects)
        .service(routes::access::list_access_rights_obtained)
        .service(routes::access::list_accesses)
        .service(routes::access::grant_access)
        .service(routes::access::revoke_access)
        .service(routes::access::get_create_access)
        .service(routes::access::get_privileged_access)
        .service(routes::key_disable::disable_keys)
        .service(routes::key_disable::enable_keys);

    let google_cse_jwt_config = google_cse_auth(None)
        .await
        .expect("cannot setup Google CSE auth");

    let google_cse_scope = web::scope("/google_cse")
        .app_data(Data::new(Some(google_cse_jwt_config)))
        .service(routes::google_cse::get_status)
        .service(routes::google_cse::wrap)
        .service(routes::google_cse::unwrap)
        .service(routes::google_cse::private_key_sign)
        .service(routes::google_cse::private_key_decrypt)
        .service(routes::google_cse::privileged_wrap)
        .service(routes::google_cse::privileged_unwrap)
        .service(routes::google_cse::privileged_private_key_decrypt)
        .service(routes::google_cse::digest)
        .service(routes::google_cse::certs)
        .service(routes::google_cse::rewrap)
        .service(routes::google_cse::delegate);

    app = app.service(google_cse_scope);

    let crypto_scope = web::scope("/v1/crypto")
        .service(routes::jose::encrypt_handler)
        .service(routes::jose::decrypt_handler)
        .service(routes::jose::sign_handler)
        .service(routes::jose::verify_handler)
        .service(routes::jose::mac_handler)
        .service(routes::jose::create_key_handler)
        .service(routes::jose::delete_key_handler)
        .service(routes::jose::unwrap_key_handler)
        .service(routes::jose::add_tags_handler)
        .service(routes::jose::remove_tags_handler)
        .service(routes::jose::list_tags_handler);
    app = app.service(crypto_scope);

    (test::init_service(app).await, kms_server)
}

/// Creates a test application that records every KMIP request to an audit file,
/// with `ensure_auth_middleware` enforcing authentication (`auth_is_configured = true`).
/// No JWT/API-token/cert middleware is wired in, so every request lacks an
/// `AuthenticatedUser` and is rejected with 401 — used to test that `AuditMiddleware`
/// (wrapped outside `ensure_auth_middleware`, mirroring the production order in
/// `start_kms_server.rs`) still records the failed attempt.
pub(crate) async fn test_app_with_audit_and_auth(
    audit_path: &std::path::Path,
) -> (
    impl Service<Request, Response = ServiceResponse<impl MessageBody>, Error = actix_web::Error>,
    AuditStore,
) {
    let clap_config = https_clap_config();
    let server_params =
        Arc::new(ServerParams::try_from(clap_config).expect("cannot create server params"));

    let kms_server = Arc::new(
        KMS::instantiate(server_params.clone())
            .await
            .expect("cannot instantiate KMS server"),
    );

    let store = AuditStore::start(audit_path, 128).expect("cannot start audit store");

    let app = App::new()
        .app_data(Data::from(kms_server.clone()))
        .service(routes::kmip::kmip_2_1_json)
        .service(routes::kmip::kmip)
        .wrap(ensure_auth_middleware(kms_server.clone(), true))
        .wrap(AuditMiddleware::new(
            Some(store.clone()),
            vec![],
            AuditFailureMode::default(),
            false,
        ));

    (test::init_service(app).await, store)
}

pub(crate) async fn post_2_1<B, O, R, S>(app: &S, operation: O) -> KResult<R>
where
    O: Serialize,
    R: DeserializeOwned + 'static,
    S: Service<Request, Response = ServiceResponse<B>, Error = actix_web::Error>,
    B: MessageBody,
{
    let req = test::TestRequest::post()
        .uri("/kmip/2_1")
        // .insert_header(("Authorization", format!("Bearer {AUTH0_TOKEN}")))
        .set_json(to_ttlv(&operation)?)
        .to_request();
    let res = call_service(app, req).await;
    if res.status() != StatusCode::OK {
        kms_bail!(
            "{}",
            String::from_utf8(read_body(res).await.to_vec()).unwrap_or_else(|_| "[N/A".to_owned())
        );
    }
    let body = read_body(res).await;
    let ttlv: TTLV = serde_json::from_slice(&body)?;

    // Some KMIP operations (e.g., Locate) return a structured response payload.
    // Tests historically deserialize `LocateResponse` directly into `Vec<UniqueIdentifier>`.
    // Prefer decoding the proper response type and extracting the list.
    if std::any::TypeId::of::<R>() == std::any::TypeId::of::<Vec<UniqueIdentifier>>() {
        let locate: LocateResponse = from_ttlv(&ttlv)?;
        // Safety: guarded by TypeId check.
        let v: Vec<UniqueIdentifier> = locate.unique_identifier.unwrap_or_default();
        // Convert Vec<UniqueIdentifier> -> R without requiring R: From<_>
        let boxed: Box<dyn std::any::Any> = Box::new(v);
        return Ok(*boxed.downcast::<R>().expect("TypeId matched"));
    }

    Ok(from_ttlv(&ttlv)?)
}

/// Post a full `RequestMessage` as JSON to `/kmip` and return the parsed `ResponseMessage`.
/// This exercises the version-aware JSON handler (supports KMIP 1.4, 2.1, and 3.0).
pub(crate) async fn post_kmip_json<B, S>(
    app: &S,
    request_message: &RequestMessage,
) -> KResult<ResponseMessage>
where
    S: Service<Request, Response = ServiceResponse<B>, Error = actix_web::Error>,
    B: MessageBody,
{
    let ttlv = to_ttlv(request_message)?;
    let req = test::TestRequest::post()
        .uri("/kmip")
        .insert_header(("Content-Type", "application/json"))
        .set_json(&ttlv)
        .to_request();
    let res = call_service(app, req).await;
    if res.status() != StatusCode::OK {
        kms_bail!(
            "{}",
            String::from_utf8(read_body(res).await.to_vec()).unwrap_or_else(|_| "[N/A".to_owned())
        );
    }
    let body = read_body(res).await;
    let ttlv: TTLV = serde_json::from_slice(&body)?;
    Ok(from_ttlv(&ttlv)?)
}

/// Post a full `RequestMessage` as binary TTLV (`application/octet-stream`) to `/kmip`
/// and return the parsed `ResponseMessage`. Exercises `kmip_binary`, the wire format
/// used by native KMIP clients (HSMs, other vendors' libraries), as opposed to
/// `post_kmip_json`'s JSON transport.
pub(crate) async fn post_kmip_binary<B, S>(
    app: &S,
    request_message: &RequestMessage,
    flavor: KmipFlavor,
) -> KResult<ResponseMessage>
where
    S: Service<Request, Response = ServiceResponse<B>, Error = actix_web::Error>,
    B: MessageBody,
{
    let ttlv = to_ttlv(request_message)?;
    let request_bytes = ttlv.to_bytes(flavor)?;
    let req = test::TestRequest::post()
        .uri("/kmip")
        .insert_header(("Content-Type", "application/octet-stream"))
        .set_payload(request_bytes)
        .to_request();
    let res = call_service(app, req).await;
    if res.status() != StatusCode::OK {
        kms_bail!(
            "{}",
            String::from_utf8(read_body(res).await.to_vec()).unwrap_or_else(|_| "[N/A".to_owned())
        );
    }
    let body = read_body(res).await;
    let ttlv = TTLV::from_bytes(&body, flavor)?;
    Ok(from_ttlv(&ttlv)?)
}

pub(crate) async fn post_json_with_uri<B, O, R, S>(app: &S, operation: O, uri: &str) -> KResult<R>
where
    O: Serialize,
    R: DeserializeOwned,
    S: Service<Request, Response = ServiceResponse<B>, Error = actix_web::Error>,
    B: MessageBody,
{
    let req = test::TestRequest::post()
        .uri(uri)
        // .insert_header(("Authorization", format!("Bearer {AUTH0_TOKEN}")))
        .set_json(&operation)
        .to_request();
    let res = call_service(app, req).await;
    if res.status() != StatusCode::OK {
        kms_bail!(
            "{}",
            String::from_utf8(read_body(res).await.to_vec()).unwrap_or_else(|_| "[N/A".to_owned())
        );
    }
    info!("Response: {:?}", res.status());
    let body = read_body(res).await;
    Ok(serde_json::from_slice(&body)?)
}

pub(crate) async fn get_json_with_uri<B, R, S>(app: &S, uri: &str) -> KResult<R>
where
    R: DeserializeOwned,
    S: Service<Request, Response = ServiceResponse<B>, Error = actix_web::Error>,
    B: MessageBody,
{
    let req = test::TestRequest::get().uri(uri).to_request();
    let res = call_service(app, req).await;
    if res.status() != StatusCode::OK {
        kms_bail!(
            "{}",
            String::from_utf8(read_body(res).await.to_vec()).unwrap_or_else(|_| "[N/A".to_owned())
        );
    }
    let body = read_body(res).await;
    Ok(serde_json::from_slice(&body)?)
}

/// Post `body` as JSON to `uri` and return the HTTP status together with the parsed JSON
/// reply (`Value::Null` if the reply is empty or not JSON), whatever the status.
pub(crate) async fn post_json_raw<B, O, S>(
    app: &S,
    body: O,
    uri: &str,
) -> (StatusCode, serde_json::Value)
where
    O: Serialize,
    S: Service<Request, Response = ServiceResponse<B>, Error = actix_web::Error>,
    B: MessageBody,
{
    let req = test::TestRequest::post()
        .uri(uri)
        .set_json(&body)
        .to_request();
    let res = call_service(app, req).await;
    let status = res.status();
    let body = read_body(res).await;
    (
        status,
        serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null),
    )
}

/// GET `uri` and return the HTTP status together with the parsed JSON reply
/// (`Value::Null` if the reply is empty or not JSON), whatever the status.
pub(crate) async fn get_json_raw<B, S>(app: &S, uri: &str) -> (StatusCode, serde_json::Value)
where
    S: Service<Request, Response = ServiceResponse<B>, Error = actix_web::Error>,
    B: MessageBody,
{
    let req = test::TestRequest::get().uri(uri).to_request();
    let res = call_service(app, req).await;
    let status = res.status();
    let body = read_body(res).await;
    (
        status,
        serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null),
    )
}

/// Direct admin connection to a pgEdge node; the connection task is spawned and logged on error.
pub(crate) async fn pgedge_admin_client(url: &str) -> KResult<tokio_postgres::Client> {
    let (client, connection) = tokio_postgres::connect(url, tokio_postgres::NoTls)
        .await
        .map_err(|e| {
            crate::error::KmsError::ServerError(format!("pgedge admin connect failed: {e}"))
        })?;
    tokio::spawn(async move {
        if let Err(e) = connection.await {
            cosmian_logger::warn!("pgedge admin connection error: {e}");
        }
    });
    Ok(client)
}

/// Wire bidirectional Spock logical replication between two pgEdge `PostgreSQL` nodes, for
/// live 2-node multi-region integration tests. Idempotent (checks `IF NOT EXISTS` before every
/// create) — safe to call on every test run against long-lived containers. Mirrors the exact SQL
/// sequence already proven by
/// `cosmian_kms_server_database`'s `test_db_pgedge_active_active`
/// (`crate/server_database/src/tests/mod.rs`), using a direct `tokio_postgres` connection instead
/// of a `PgPool`, since this crate does not have access to that crate's private `PgPool` type.
///
/// `url1`/`url2` are the connection URLs this test process uses to reach each node (typically
/// `127.0.0.1:<mapped-port>`); the Spock node DSNs registered on each side use the Docker Compose
/// service hostnames (`pgedge1`/`pgedge2`) since that is how the two Postgres containers reach
/// each other for replication traffic.
pub(crate) async fn wire_spock_bidirectional(url1: &str, url2: &str) -> KResult<()> {
    let c1 = pgedge_admin_client(url1).await?;
    let c2 = pgedge_admin_client(url2).await?;

    // Node + repset setup on n1 (pgedge1).
    c1.batch_execute("CREATE EXTENSION IF NOT EXISTS spock;")
        .await
        .map_err(|e| crate::error::KmsError::ServerError(e.to_string()))?;
    let n1_exists: bool = c1
        .query_one(
            "SELECT EXISTS(SELECT 1 FROM spock.node WHERE node_name = 'n1');",
            &[],
        )
        .await
        .map_err(|e| crate::error::KmsError::ServerError(e.to_string()))?
        .get(0);
    if !n1_exists {
        c1.batch_execute(
            "SELECT spock.node_create(node_name := 'n1', dsn := 'host=pgedge1 port=5432 dbname=kms user=kms password=kms');",
        )
        .await
        .map_err(|e| crate::error::KmsError::ServerError(e.to_string()))?;
    }
    c1.batch_execute(
            "SELECT spock.repset_add_all_tables('default', ARRAY['public']); \
SELECT spock.repset_remove_table('default', 'cluster_nodes'); \
SELECT spock.repset_remove_table('default', 'object_creation_conflicts'); \
ALTER TABLE gcm_invocations ALTER COLUMN count SET (log_old_value = true, delta_apply_function = spock.delta_apply);",
        )
        .await
        .map_err(|e| crate::error::KmsError::ServerError(e.to_string()))?;

    // Node + repset setup on n2 (pgedge2).
    c2.batch_execute("CREATE EXTENSION IF NOT EXISTS spock;")
        .await
        .map_err(|e| crate::error::KmsError::ServerError(e.to_string()))?;
    let n2_exists: bool = c2
        .query_one(
            "SELECT EXISTS(SELECT 1 FROM spock.node WHERE node_name = 'n2');",
            &[],
        )
        .await
        .map_err(|e| crate::error::KmsError::ServerError(e.to_string()))?
        .get(0);
    if !n2_exists {
        c2.batch_execute(
            "SELECT spock.node_create(node_name := 'n2', dsn := 'host=pgedge2 port=5432 dbname=kms user=kms password=kms');",
        )
        .await
        .map_err(|e| crate::error::KmsError::ServerError(e.to_string()))?;
    }
    c2.batch_execute(
            "SELECT spock.repset_add_all_tables('default', ARRAY['public']); \
SELECT spock.repset_remove_table('default', 'cluster_nodes'); \
SELECT spock.repset_remove_table('default', 'object_creation_conflicts'); \
ALTER TABLE gcm_invocations ALTER COLUMN count SET (log_old_value = true, delta_apply_function = spock.delta_apply);",
        )
        .await
        .map_err(|e| crate::error::KmsError::ServerError(e.to_string()))?;

    // Subscriptions both directions, then wait for initial sync.
    let sub1_exists: bool = c1
        .query_one(
            "SELECT EXISTS(SELECT 1 FROM spock.subscription WHERE sub_name = 'sub_n1_n2');",
            &[],
        )
        .await
        .map_err(|e| crate::error::KmsError::ServerError(e.to_string()))?
        .get(0);
    if !sub1_exists {
        c1.batch_execute(
            "SELECT spock.sub_create(subscription_name := 'sub_n1_n2', provider_dsn := 'host=pgedge2 port=5432 dbname=kms user=kms password=kms');",
        )
        .await
        .map_err(|e| crate::error::KmsError::ServerError(e.to_string()))?;
    }
    c1.batch_execute("SELECT spock.sub_wait_for_sync('sub_n1_n2');")
        .await
        .map_err(|e| crate::error::KmsError::ServerError(e.to_string()))?;

    let sub2_exists: bool = c2
        .query_one(
            "SELECT EXISTS(SELECT 1 FROM spock.subscription WHERE sub_name = 'sub_n2_n1');",
            &[],
        )
        .await
        .map_err(|e| crate::error::KmsError::ServerError(e.to_string()))?
        .get(0);
    if !sub2_exists {
        c2.batch_execute(
            "SELECT spock.sub_create(subscription_name := 'sub_n2_n1', provider_dsn := 'host=pgedge1 port=5432 dbname=kms user=kms password=kms');",
        )
        .await
        .map_err(|e| crate::error::KmsError::ServerError(e.to_string()))?;
    }
    c2.batch_execute("SELECT spock.sub_wait_for_sync('sub_n2_n1');")
        .await
        .map_err(|e| crate::error::KmsError::ServerError(e.to_string()))?;

    Ok(())
}

/// Enable or disable one Spock subscription (`sub_n1_n2` on node 1 pulls B→A, `sub_n2_n1` on
/// node 2 pulls A→B): the replication link of a partition. Same call as `set_replication` of
/// `cosmian_kms_server_database`'s tests.
pub(crate) async fn set_spock_link(
    client: &tokio_postgres::Client,
    sub: &str,
    enabled: bool,
) -> KResult<()> {
    let func = if enabled { "sub_enable" } else { "sub_disable" };
    client
        .batch_execute(&format!("SELECT spock.{func}('{sub}', true);"))
        .await
        .map_err(|e| crate::error::KmsError::ServerError(e.to_string()))
}

/// Block until everything committed so far on `provider` has been applied on `subscriber`.
/// `origin` is the Spock node name of `provider` (`n1` or `n2`).
pub(crate) async fn sync_spock_one(
    provider: &tokio_postgres::Client,
    subscriber: &tokio_postgres::Client,
    origin: &str,
) -> KResult<()> {
    let lsn: String = provider
        .query_one("SELECT spock.sync_event()::text;", &[])
        .await
        .map_err(|e| crate::error::KmsError::ServerError(e.to_string()))?
        .get(0);
    let applied: bool = subscriber
        .query_one(
            "CALL spock.wait_for_sync_event(NULL, $1::name, $2::text::pg_lsn, 60);",
            &[&origin, &lsn],
        )
        .await
        .map_err(|e| crate::error::KmsError::ServerError(e.to_string()))?
        .get("result");
    if applied {
        Ok(())
    } else {
        Err(crate::error::KmsError::ServerError(format!(
            "replication from {origin} did not apply sync event {lsn} within 60s"
        )))
    }
}

/// Block until everything committed so far on each node has been applied on the other.
pub(crate) async fn sync_spock_both(
    c1: &tokio_postgres::Client,
    c2: &tokio_postgres::Client,
) -> KResult<()> {
    sync_spock_one(c1, c2, "n1").await?;
    sync_spock_one(c2, c1, "n2").await
}

/// Poll until every subscription of the node reports `replicating`, so a heal or restart never
/// leaves a subscription silently down.
pub(crate) async fn wait_spock_replicating(client: &tokio_postgres::Client) -> KResult<()> {
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(60);
    loop {
        let not_ready: i64 = client
            .query_one(
                "SELECT count(*) FROM spock.sub_show_status() WHERE status <> 'replicating'",
                &[],
            )
            .await
            .map_err(|e| crate::error::KmsError::ServerError(e.to_string()))?
            .get(0);
        if not_ready == 0 {
            return Ok(());
        }
        if tokio::time::Instant::now() >= deadline {
            let rows = client
                .query(
                    "SELECT subscription_name::text, status::text FROM spock.sub_show_status()",
                    &[],
                )
                .await
                .map_err(|e| crate::error::KmsError::ServerError(e.to_string()))?;
            let listing: Vec<String> = rows
                .iter()
                .map(|r| format!("{}={}", r.get::<_, String>(0), r.get::<_, String>(1)))
                .collect();
            return Err(crate::error::KmsError::ServerError(format!(
                "Spock subscriptions not replicating after 60s: {}",
                listing.join(", ")
            )));
        }
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
}
