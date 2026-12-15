use opentelemetry_otlp::WithExportConfig;
use opentelemetry_sdk::{Resource, metrics::PeriodicReader};
mod kmip;
mod other_kms_methods;
pub(crate) mod permissions;

use std::{
    collections::HashMap,
    num::NonZeroUsize,
    sync::{Arc, OnceLock, atomic::AtomicU64},
};

// AWS CloudHSM's PKCS#11 client (Client SDK 5) supports Linux x86_64 and arm64, but not macOS.
#[cfg(all(feature = "hsm-aws-cloudhsm", target_os = "linux"))]
use aws_cloudhsm_pkcs11_loader::{AWS_CLOUDHSM_PKCS11_LIB, AwsCloudhsm};
// Azure Cloud HSM's client SDK is Linux x86_64 only.
#[cfg(all(
    feature = "hsm-azure-cloud-hsm",
    target_os = "linux",
    target_arch = "x86_64"
))]
use azure_cloud_hsm_pkcs11_loader::{AZURE_CLOUD_HSM_PKCS11_LIB, AzureCloudHsm};
use cosmian_kms_server_database::{
    CEREMONY_SECRET_LENGTH, CacheParams, CeremonyKeys, Database, DbMetricsRecorder,
    reexport::{
        cosmian_kmip::kmip_2_1::kmip_objects::Object,
        cosmian_kms_crypto::crypto::KmsRng,
        cosmian_kms_interfaces::{CryptoOracle, HSM, HsmStore, ObjectsStore},
    },
};
use cosmian_logger::trace;
// Proprietary HSMs (Proteccio, Utimaco, Crypt2pay) ship Linux x86_64-only PKCS#11 libs.
#[cfg(all(feature = "hsm-crypt2pay", target_os = "linux", target_arch = "x86_64"))]
use crypt2pay_pkcs11_loader::{CRYPT2PAY_PKCS11_LIB, Crypt2pay};
#[cfg(all(feature = "hsm-gcp-cloud-hsm", target_os = "linux"))]
use gcp_cloud_hsm_pkcs11_loader::{GCP_CLOUD_HSM_PKCS11_LIB, GcpCloudHsm};
// The Idemia SPHERE HSM simulator is a Windows DLL; the real HSM client library is
// configured through `IDEMIA_SPHERE_PKCS11_LIB` on Linux and macOS.
#[cfg(all(
    feature = "hsm-idemia-sphere",
    any(target_os = "linux", target_os = "macos", target_os = "windows")
))]
use idemia_sphere_pkcs11_loader::{IDEMIA_SPHERE_PKCS11_LIB, IdemiaSphere};
// SoftHSM2 and SmartCardHSM are cross-platform (Linux x86_64, Linux aarch64, and macOS).
#[cfg(all(
    feature = "hsm-kryoptic",
    any(target_os = "linux", target_os = "macos")
))]
use kryoptic_pkcs11_loader::{KRYOPTIC_PKCS11_LIB, Kryoptic};
#[cfg(all(feature = "hsm-luna", target_os = "linux", target_arch = "x86_64"))]
use luna_pkcs11_loader::{LUNA_PKCS11_LIB, Luna};
#[cfg(all(feature = "hsm-proteccio", target_os = "linux", target_arch = "x86_64"))]
use proteccio_pkcs11_loader::{PROTECCIO_PKCS11_LIB, Proteccio};
#[cfg(all(
    feature = "hsm-smartcardhsm",
    any(target_os = "linux", target_os = "macos")
))]
use smartcardhsm_pkcs11_loader::{SMARTCARDHSM_PKCS11_LIB, Smartcardhsm};
#[cfg(all(
    feature = "hsm-softhsm2",
    any(target_os = "linux", target_os = "macos", target_os = "windows")
))]
use softhsm2_pkcs11_loader::{OtherHsm, SOFTHSM2_PKCS11_LIB, Softhsm2};
use tokio::{
    sync::{OnceCell, RwLock},
    task::JoinHandle,
};
#[cfg(all(feature = "hsm-utimaco", target_os = "linux", target_arch = "x86_64"))]
use utimaco_pkcs11_loader::{UTIMACO_PKCS11_LIB, Utimaco};
use zeroize::Zeroizing;

/// Database parameter holding the internal UID key; the KV-era name keeps existing KV UIDs.
const INTERNAL_UID_KEY_PARAM: &str = "kv_metadata_uid_key";
/// Length in bytes of the internal UID key.
const INTERNAL_UID_KEY_LENGTH: usize = 32;

#[cfg(all(feature = "hsm-softhsm2", target_os = "linux"))]
const OTHER_HSM_PKCS11_LIB: &str = "/lib/libkmshsm.so";
#[cfg(all(feature = "hsm-softhsm2", target_os = "macos"))]
const OTHER_HSM_PKCS11_LIB: &str = "/usr/local/lib/libkmshsm.dylib";
#[cfg(all(feature = "hsm-softhsm2", target_os = "windows"))]
const OTHER_HSM_PKCS11_LIB: &str = "libkmshsm.dll";

// Reuse HSM instances across multiple test servers (e.g. Utimaco) to
// avoid re-initialization failures when starting several KMS instances in the
// same process for CLI tests exercising privileged & non-privileged endpoints.
// Each element is `Arc<dyn HSM>` for one configured HSM instance, in the same
// order as `ServerParams::hsm_instances`.
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
static GLOBAL_HSMS: OnceCell<Vec<Arc<dyn HSM + Send + Sync>>> = OnceCell::const_new();

use crate::{
    config::{AuditBackendParams, OpenTelemetryConfig, RegionRole, ServerParams},
    core::{
        OtelMetrics,
        audit::AuditStore,
        operations::{
            constraints::ConstraintStore, key_ops::multi_part::MultiPartStore, login::TicketStore,
        },
    },
    error::KmsError,
    kms_bail,
    result::KResult,
    routes::{enrollment_guard::EnrollmentGuard, health::HsmProbes},
};

/// Macro to instantiate an HSM with support for environment variable override.
/// Returns an `Arc<dyn HSM + Send + Sync>` without touching any global state.
#[cfg(all(
    any(
        feature = "hsm-aws-cloudhsm",
        feature = "hsm-azure-cloud-hsm",
        feature = "hsm-crypt2pay",
        feature = "hsm-gcp-cloud-hsm",
        feature = "hsm-idemia-sphere",
        feature = "hsm-kryoptic",
        feature = "hsm-luna",
        feature = "hsm-proteccio",
        feature = "hsm-smartcardhsm",
        feature = "hsm-softhsm2",
        feature = "hsm-utimaco"
    ),
    any(target_os = "linux", target_os = "macos", target_os = "windows")
))]
macro_rules! instantiate_hsm_with_env {
    ($hsm_type:ty, $env_var:expr, $default_lib:expr, $hsm_name:expr, $slot_passwords:expr) => {{
        let lib_path = std::env::var($env_var).unwrap_or_else(|_| $default_lib.to_owned());
        if lib_path.is_empty() {
            return Err(KmsError::InvalidRequest(format!(
                "The {} HSM has no default PKCS#11 library on this platform: set {}",
                $hsm_name, $env_var
            )));
        }
        let hsm: Arc<dyn HSM + Send + Sync> = Arc::new(
            <$hsm_type>::instantiate(&lib_path, $slot_passwords).map_err(|e| {
                KmsError::InvalidRequest(format!(
                    "Failed to instantiate the {} HSM (lib: {lib_path}): {e}",
                    $hsm_name
                ))
            })?,
        );
        hsm
    }};
}

/// A Key Management System that partially implements KMIP 1.x and 2.1
///
/// `https://www.oasis-open.org/committees/tc_home.php?wg_abbrev=kmip`
/// and other operations not part of KMIP, such as Google CSE or Microsoft DKE.
pub struct KMS {
    /// Process-specific identifier used by the cluster heartbeat.
    pub(crate) node_id: String,

    /// Probe state of the HSM slots checked by `GET /health`.
    pub(crate) hsm_probes: HsmProbes,

    /// Task running the KMIP socket server, set once it started (only when it is enabled).
    /// `GET /health` reports the node `DEGRADED` when this task has ended.
    pub(crate) socket_server_task: OnceLock<JoinHandle<()>>,

    /// Key encryption key being migrated from, set once by `migrate_from_previous_kek` before its
    /// scan: objects it wraps are read like those of the server KEK (any user, bound to their row).
    pub(crate) previous_kek: OnceLock<String>,

    /// The server parameters are built from the configuration file or command line arguments.
    pub(crate) params: Arc<ServerParams>,

    /// The database is made of two parts:
    /// - The objects' store that stores the cryptographic objects.
    ///   The Object store may be backed by multiple databases or HSMs
    ///   and store the cryptographic objects and their attributes.
    ///   Objects are spread across the underlying stores based on their ID prefix.
    /// - The permissions store that stores the permissions granted to users on the objects.
    pub(crate) database: Database,

    /// Crypto Oracles are used to encrypt/decrypt/sign data using keys with specific prefixes.
    /// A typical use case is delegating cryptographic operations to an HSM.
    /// This is a map of key prefixes to crypto oracles.
    pub(crate) crypto_oracles: RwLock<HashMap<String, Box<dyn CryptoOracle + Sync + Send>>>,

    /// OTLP metrics collector (if enabled)
    pub(crate) metrics: Option<Arc<OtelMetrics>>,

    /// Audit file store (if audit logging is enabled)
    pub(crate) audit_store: Option<AuditStore>,

    /// Optional HSM instance for PKCS#11 operations.
    /// This is used for KMIP PKCS#11 operations like `C_Initialize`, `C_GetInfo`, `C_Finalize`.
    pub(crate) hsm: Option<Arc<dyn HSM + Send + Sync>>,

    /// All configured HSM instances, in the same order as `params.hsm_instances`.
    pub(crate) hsm_instances: Vec<Arc<dyn HSM + Send + Sync>>,

    /// Monotonically increasing CRL sequence counter (RFC 5280 §5.2.3).
    ///
    /// Seeded on startup from `max(unix_timestamp, db_max_crl_number + 1)` so
    /// that CRL Numbers are strictly greater than any previously issued number
    /// across server restarts.  The `fetch_add` ensures uniqueness even when
    /// two CRLs are generated within the same second.
    pub(crate) crl_counter: Arc<AtomicU64>,

    /// Unified cryptographic RNG for all KMS operations.
    pub(crate) rng: Arc<KmsRng>,

    /// Abuse controls (lockout, replay cache, concurrency cap) of the EST / SCEP endpoints.
    pub(crate) enrollment_guard: EnrollmentGuard,

    /// HSM keys that the HSM refused to wrap because they are not extractable (see
    /// `hsm_transport_key`), so that their operations go straight to the HSM. The
    /// `CKA_EXTRACTABLE` flag can only be cleared, never set: the entries only expire because
    /// a key can be replaced under the same identifier.
    pub(crate) hsm_not_extractable: moka::sync::Cache<String, ()>,

    /// State of in-progress multi-part (streaming) cryptographic operations.
    pub(crate) multi_part: MultiPartStore,

    /// Tickets issued by the KMIP Login operation (in memory only).
    pub(crate) tickets: TicketStore,

    /// Constraints set by the KMIP Set Constraints operation (in memory only).
    pub(crate) constraints: ConstraintStore,

    /// Server-wide key deriving internal, unguessable object UIDs; see [`KMS::internal_uid_key`].
    internal_uid_key: OnceCell<Zeroizing<Vec<u8>>>,
}

impl KMS {
    /// Returns the vendor identification string used for KMIP `VendorAttribute` operations.
    pub(crate) fn vendor_id(&self) -> &str {
        &self.params.vendor_identification
    }

    /// The server-wide secret key from which internal records derive their UIDs (HMAC key).
    ///
    /// The leader region initializes it before serving; followers only read the replicated
    /// parameter and can retry if it has not arrived yet. The first stored value wins across
    /// leader instances sharing a database. Only a valid key is cached; later calls do no
    /// database or RNG work. No KMIP operation can read or write this parameter.
    ///
    /// # Errors
    /// Fails if the key has not replicated, the RNG or database fails, or the value is corrupt.
    pub(crate) async fn internal_uid_key(&self) -> KResult<&Zeroizing<Vec<u8>>> {
        self.internal_uid_key
            .get_or_try_init(|| async {
                let stored = match self.database.get_parameter(INTERNAL_UID_KEY_PARAM).await? {
                    Some(stored) => Zeroizing::new(stored),
                    None if self.params.region_role == RegionRole::Follower => {
                        return Err(KmsError::ServerError(
                            "internal UID key is not available in this follower region; \
                             initialize the leader region and retry after replication"
                                .to_owned(),
                        ));
                    }
                    None => {
                        let mut candidate = Zeroizing::new([0_u8; INTERNAL_UID_KEY_LENGTH]);
                        self.rng
                            .fill_bytes(&mut candidate[..])
                            .map_err(|e| KmsError::ServerError(format!("KMS RNG failed: {e}")))?;
                        let candidate_hex = Zeroizing::new(hex::encode(&candidate[..]));
                        Zeroizing::new(
                            self.database
                                .get_or_insert_parameter(INTERNAL_UID_KEY_PARAM, &candidate_hex)
                                .await?,
                        )
                    }
                };
                let mut key = Zeroizing::new(vec![0_u8; INTERNAL_UID_KEY_LENGTH]);
                hex::decode_to_slice(stored.as_str(), key.as_mut_slice()).map_err(|_e| {
                    KmsError::ServerError(
                        "corrupt internal UID key parameter: expected 32-byte hex key".to_owned(),
                    )
                })?;
                Ok::<_, KmsError>(key)
            })
            .await
    }

    /// Instantiate a new KMS instance with the given server parameters.
    /// # Arguments
    /// * `server_params` - The server parameters built from the configuration file or command line arguments.
    /// # Returns
    /// A new KMS instance.
    pub(crate) async fn instantiate(server_params: Arc<ServerParams>) -> KResult<Self> {
        trace!("params: {server_params:?}");

        // Instantiate all configured HSMs.
        let hsm_instances = Self::instantiate_hsms(&server_params)?;

        // Build object-store and crypto-oracle maps, one entry per HSM instance.
        let mut object_stores: HashMap<String, Arc<dyn ObjectsStore + Sync + Send>> =
            HashMap::new();
        let mut crypto_oracles: HashMap<String, Box<dyn CryptoOracle + Sync + Send>> =
            HashMap::new();
        for (idx, hsm_arc) in hsm_instances.iter().enumerate() {
            let inst = server_params.hsm_instances.get(idx).ok_or_else(|| {
                KmsError::InvalidRequest(format!(
                    "HSM instance index {idx} out of range (config has {} instances)",
                    server_params.hsm_instances.len()
                ))
            })?;
            if inst.admin.iter().any(|a| a == "*") {
                cosmian_logger::warn!(
                    "HSM instance '{}': hsm_admin \"*\" grants HSM administration to every \
                     authenticated user",
                    inst.prefix
                );
            }
            let hsm_store = HsmStore::new(
                hsm_arc.clone(),
                &inst.admin,
                &server_params.vendor_identification,
                &inst.prefix,
            );
            object_stores.insert(inst.prefix.clone(), Arc::new(hsm_store.clone()));
            crypto_oracles.insert(inst.prefix.clone(), Box::new(hsm_store));
        }

        // Instantiate the main database
        let main_db_params = server_params.main_db_params.as_ref().ok_or_else(|| {
            KmsError::InvalidRequest("The main database parameters are not specified".to_owned())
        })?;

        let metrics = Self::create_otel_metrics(&server_params)?;
        let db_otel_recorder: Option<Arc<dyn DbMetricsRecorder>> =
            metrics.as_ref().map(|m| -> Arc<dyn DbMetricsRecorder> {
                m.clone() // Arc clones are cheap
            });

        let cache_max_size =
            NonZeroUsize::new(server_params.unwrapped_cache_max_size).ok_or_else(|| {
                KmsError::InvalidRequest(
                    "unwrapped_cache_max_size must be greater than 0".to_owned(),
                )
            })?;
        let mut database = Database::instantiate(
            main_db_params,
            server_params.clear_db_on_start,
            object_stores,
            CacheParams {
                max_age: server_params.unwrapped_cache_max_age,
                max_size: cache_max_size,
                max_ttl: server_params.unwrapped_cache_max_ttl,
                disabled: server_params.disable_unwrapped_cache,
            },
            db_otel_recorder,
            server_params.ceremony_keys.clone(),
        )
        .await?;

        // Resolve ceremony_key_id: fetch the AES-256 key from the object store and derive
        // CeremonyKeys from its raw bytes. This takes precedence over ceremony_secret when set.
        if let Some(ref key_id) = server_params.ceremony_key_id {
            let owm = database
                .retrieve_object_arc(key_id)
                .await
                .map_err(|e| {
                    KmsError::ServerError(format!(
                        "ceremony_key_id '{key_id}': failed to retrieve from database: {e}"
                    ))
                })?
                .ok_or_else(|| {
                    KmsError::ServerError(format!(
                        "ceremony_key_id '{key_id}' not found in the database. \
                         Create the sealing key before enabling ceremony mode: \
                         ckms sym keys create --id {key_id} --number-of-bits 256"
                    ))
                })?;

            let raw_bytes = match owm.object() {
                Object::SymmetricKey(sk) => sk.key_block.key_bytes().map_err(|e| {
                    KmsError::ServerError(format!(
                        "ceremony_key_id '{key_id}': failed to extract key bytes: {e}"
                    ))
                })?,
                other => {
                    return Err(KmsError::ServerError(format!(
                        "ceremony_key_id '{key_id}' must be a SymmetricKey (AES-256), \
                         got {:?}",
                        other.object_type()
                    )));
                }
            };

            if raw_bytes.len() != CEREMONY_SECRET_LENGTH {
                return Err(KmsError::ServerError(format!(
                    "ceremony_key_id '{key_id}' must be an AES-256 key ({} bytes), \
                     got {} bytes",
                    CEREMONY_SECRET_LENGTH,
                    raw_bytes.len(),
                )));
            }

            let mut secret = [0_u8; CEREMONY_SECRET_LENGTH];
            secret.copy_from_slice(&raw_bytes);
            let keys = CeremonyKeys::derive(&secret);
            secret.fill(0);
            let keys = Arc::new(keys?);
            database.set_ceremony_keys(keys);
            tracing::info!(
                ceremony_key_id = %key_id,
                "ceremony sealing key loaded from object store"
            );
        }

        // Seed the kms.objects.total gauge from the real DB count on startup.
        //
        // This ensures the metric starts at the correct absolute value rather
        // than 0.  Without this seed, the gauge would only reach the right count
        // after the first periodic cron sync (within one `metrics_count_interval_secs`
        // period), giving a misleading reading immediately after server restart.
        // Skipped when `metrics_count_interval_secs == 0` (COUNT queries disabled).
        if let Some(m) = metrics
            .as_ref()
            .filter(|_| server_params.metrics_count_interval_secs > 0)
        {
            match database.count_all_non_destroyed_objects().await {
                Ok(count) => {
                    m.update_objects_total(i64::try_from(count).unwrap_or(i64::MAX));
                }
                Err(e) => {
                    // Non-fatal: the cron will correct the value within one
                    // `metrics_count_interval_secs` period.
                    cosmian_logger::debug!("[kms-init] Failed to seed kms.objects.total: {e}");
                }
            }
            // Seed the key inventory and expiry gauges on startup; the cron
            // corrects any failure within one `metrics_count_interval_secs` period.
            m.sync_key_gauges(&database).await;
        }

        // Seed the CRL sequence counter (RFC 5280 §5.2.3 — monotonically increasing).
        //
        // The counter must be strictly greater than any CRL Number previously stored in the
        // DB, so that relying-party caches never see a CRL with a lower sequence number
        // after a server restart.  The seed is max(unix_timestamp, db_max + 1).
        let crl_counter = {
            let ts_seed =
                u64::try_from(time::OffsetDateTime::now_utc().unix_timestamp()).unwrap_or(1);
            let db_max = match database.get_max_crl_number().await {
                Ok(Some(max)) => max,
                Ok(None) => 0,
                Err(e) => {
                    // Non-fatal: fall back to timestamp seed only.
                    cosmian_logger::debug!(
                        "[kms-init] Failed to read max CRL number from DB: {e}; \
                         using unix timestamp as CRL counter seed"
                    );
                    0
                }
            };
            Arc::new(AtomicU64::new(ts_seed.max(db_max + 1)))
        };

        // Instantiate the unified KMS RNG.
        let rng = Arc::new(KmsRng::new());

        let kms = Self {
            node_id: uuid::Uuid::new_v4().to_string(),
            hsm_probes: HsmProbes::default(),
            socket_server_task: OnceLock::new(),
            previous_kek: OnceLock::new(),
            params: server_params.clone(),
            database,
            crypto_oracles: RwLock::new(crypto_oracles),
            // Keep a reference to the first HSM for PKCS#11 C_Initialize / C_GetInfo operations.
            hsm: hsm_instances.first().cloned(),
            hsm_instances,
            metrics,
            crl_counter,
            audit_store: Self::create_audit_store(&server_params).await?,
            rng,
            enrollment_guard: EnrollmentGuard::default(),
            hsm_not_extractable: moka::sync::Cache::builder()
                .max_capacity(1000)
                .time_to_live(std::time::Duration::from_mins(15))
                .build(),
            multi_part: MultiPartStore::default(),
            tickets: TicketStore::default(),
            constraints: ConstraintStore::default(),
            internal_uid_key: OnceCell::new(),
        };
        if kms.params.region_role == RegionRole::Leader {
            kms.internal_uid_key().await?;
        }
        Ok(kms)
    }

    /// Validate that the OTLP URL is not using plaintext HTTP unless explicitly allowed.
    /// This prevents accidental exposure of telemetry data over unencrypted channels.
    pub fn validate_otlp_url(
        otlp_url: &str,
        otel_params: &Option<OpenTelemetryConfig>,
    ) -> KResult<()> {
        let allow_insecure = otel_params
            .as_ref()
            .is_some_and(|otel| otel.otlp_allow_insecure);
        if otlp_url.starts_with("https://") {
            return Err(KmsError::InvalidRequest(
                "OTLP over TLS is not supported by this build: use an http:// endpoint on a \
                 local or sidecar OpenTelemetry Collector together with --otlp-allow-insecure, \
                 and let the collector forward over TLS"
                    .to_owned(),
            ));
        }
        if otlp_url.starts_with("http://") && !allow_insecure {
            return Err(KmsError::InvalidRequest(
                "OTLP endpoint uses plaintext HTTP which exposes telemetry data \
                 (including encryption operation metadata) over an unencrypted channel. \
                 Set --otlp-allow-insecure / KMS_OTLP_ALLOW_INSECURE=true if you accept this \
                 risk (https:// endpoints are not supported by this build)."
                    .to_owned(),
            ));
        }
        Ok(())
    }

    /// Create OTLP metrics if OTLP logging is configured
    fn create_otel_metrics(server_params: &ServerParams) -> KResult<Option<Arc<OtelMetrics>>> {
        // Only create metrics if OTLP is configured in logging
        // We reuse the OTLP endpoint from the logging configuration
        if let Some(otlp_url) = &server_params
            .otel_params
            .as_ref()
            .and_then(|otel| otel.otlp_url.as_ref())
        {
            // Reject plaintext HTTP unless explicitly allowed
            Self::validate_otlp_url(otlp_url, &server_params.otel_params)?;

            // Create OTLP metrics exporter
            let exporter = opentelemetry_otlp::MetricExporter::builder()
                .with_tonic()
                .with_endpoint((*otlp_url).clone())
                .build()
                .map_err(|e| {
                    KmsError::ServerError(format!("Failed to create OTLP metrics exporter: {e}"))
                })?;

            // Create periodic reader that sends metrics every 30 seconds.
            // otel_sdk 0.29: builder takes only the exporter (no runtime arg);
            // export timeout is configured on the exporter, not the reader.
            let reader = PeriodicReader::builder(exporter)
                .with_interval(std::time::Duration::from_secs(30))
                .build();

            // Create meter provider
            let mut resource_kvs = vec![
                opentelemetry::KeyValue::new("service.name", "cosmian_kms"),
                opentelemetry::KeyValue::new(
                    "service.version",
                    option_env!("CARGO_PKG_VERSION").unwrap_or("unknown"),
                ),
            ];
            if let Some(env) = server_params
                .otel_params
                .as_ref()
                .and_then(|otel| otel.environment.as_ref())
            {
                resource_kvs.push(opentelemetry::KeyValue::new(
                    "deployment.environment",
                    env.clone(),
                ));
            }

            let meter_provider = opentelemetry_sdk::metrics::SdkMeterProvider::builder()
                .with_resource(Resource::builder().with_attributes(resource_kvs).build())
                .with_reader(reader)
                .build();

            Ok(Some(Arc::new(OtelMetrics::new(meter_provider)?)))
        } else {
            Ok(None)
        }
    }

    /// Starts the audit store for the configured backend, if audit logging is enabled.
    ///
    /// For the `PostgreSQL` backend, a connection failure at startup still aborts the
    /// server — it is not a runtime fallback to the file backend, even if
    /// `--audit-file-path` is also set (see `AuditBackendParams::Postgres`).
    async fn create_audit_store(server_params: &ServerParams) -> KResult<Option<AuditStore>> {
        match server_params.audit_backend.as_ref() {
            Some(AuditBackendParams::File {
                path,
                max_size_bytes,
            }) => {
                let store = if server_params.audit_fail_closed() {
                    AuditStore::start_file_fail_closed(
                        path,
                        server_params.audit_channel_capacity,
                        *max_size_bytes,
                    )
                    .await?
                } else {
                    AuditStore::start_with_max_size(
                        path,
                        server_params.audit_channel_capacity,
                        *max_size_bytes,
                    )?
                };
                Ok(Some(store))
            }
            Some(AuditBackendParams::Postgres {
                url,
                instance_id,
                ignored_file_path,
            }) => {
                let result = AuditStore::start_postgres(
                    url,
                    instance_id,
                    server_params.audit_channel_capacity,
                    server_params.audit_fail_closed(),
                )
                .await;
                if let Some(path) = ignored_file_path {
                    match &result {
                        Ok(_) => tracing::warn!(
                            "Connected to the PostgreSQL audit backend; ignoring \
                             --audit-file-path ({}) since both were set",
                            path.display()
                        ),
                        Err(e) => tracing::warn!(
                            "PostgreSQL audit backend unavailable ({e}); \
                             --audit-file-path ({}) is set but is NOT used as a runtime \
                             fallback — startup aborts",
                            path.display()
                        ),
                    }
                }
                Ok(Some(result?))
            }
            None => Ok(None),
        }
    }

    /// Instantiate all configured HSM instances and return them in order.
    /// On platforms without HSM support, returns an empty Vec (or an error if HSMs were configured).
    fn instantiate_hsms(
        server_params: &ServerParams,
    ) -> Result<Vec<Arc<dyn HSM + Send + Sync>>, KmsError> {
        if server_params.hsm_instances.is_empty() {
            return Ok(vec![]);
        }

        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
        kms_bail!("Fatal: HSMs are not supported on this platform");

        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
        {
            // Reuse pre-existing global instances when available (test-server reuse pattern).
            if let Some(existing) = GLOBAL_HSMS.get() {
                return Ok(existing.clone());
            }
            let mut hsm_arcs: Vec<Arc<dyn HSM + Send + Sync>> = Vec::new();
            for inst in &server_params.hsm_instances {
                let hsm = Self::instantiate_one_hsm(&inst.model, inst.slot_passwords.clone())?;
                hsm_arcs.push(hsm);
            }

            GLOBAL_HSMS.set(hsm_arcs.clone()).ok();
            Ok(hsm_arcs)
        }
    }

    /// Instantiate a single HSM by model name.
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    fn instantiate_one_hsm(
        model: &str,
        slot_passwords: std::collections::HashMap<usize, Option<String>>,
    ) -> Result<Arc<dyn HSM + Send + Sync>, KmsError> {
        match model {
            #[cfg(all(feature = "hsm-crypt2pay", target_os = "linux", target_arch = "x86_64"))]
            "crypt2pay" => Ok(instantiate_hsm_with_env!(
                Crypt2pay,
                "CRYPT2PAY_PKCS11_LIB",
                CRYPT2PAY_PKCS11_LIB,
                "Crypt2pay",
                slot_passwords
            )),
            #[cfg(all(feature = "hsm-proteccio", target_os = "linux", target_arch = "x86_64"))]
            "proteccio" => Ok(instantiate_hsm_with_env!(
                Proteccio,
                "PROTECCIO_PKCS11_LIB",
                PROTECCIO_PKCS11_LIB,
                "Proteccio",
                slot_passwords
            )),
            #[cfg(all(feature = "hsm-utimaco", target_os = "linux", target_arch = "x86_64"))]
            "utimaco" => Ok(instantiate_hsm_with_env!(
                Utimaco,
                "UTIMACO_PKCS11_LIB",
                UTIMACO_PKCS11_LIB,
                "Utimaco",
                slot_passwords
            )),
            #[cfg(all(
                feature = "hsm-softhsm2",
                any(target_os = "linux", target_os = "macos", target_os = "windows")
            ))]
            "softhsm2" => Ok(instantiate_hsm_with_env!(
                Softhsm2,
                "SOFTHSM2_PKCS11_LIB",
                SOFTHSM2_PKCS11_LIB,
                "Softhsm2",
                slot_passwords
            )),
            #[cfg(all(
                feature = "hsm-kryoptic",
                any(target_os = "linux", target_os = "macos")
            ))]
            "kryoptic" => Ok(instantiate_hsm_with_env!(
                Kryoptic,
                "KRYOPTIC_PKCS11_LIB",
                KRYOPTIC_PKCS11_LIB,
                "Kryoptic",
                slot_passwords
            )),
            #[cfg(all(
                feature = "hsm-smartcardhsm",
                any(target_os = "linux", target_os = "macos")
            ))]
            "smartcardhsm" => Ok(instantiate_hsm_with_env!(
                Smartcardhsm,
                "SMARTCARDHSM_PKCS11_LIB",
                SMARTCARDHSM_PKCS11_LIB,
                "Smartcardhsm",
                slot_passwords
            )),
            #[cfg(all(feature = "hsm-aws-cloudhsm", target_os = "linux"))]
            "aws_cloudhsm" => Ok(instantiate_hsm_with_env!(
                AwsCloudhsm,
                "AWS_CLOUDHSM_PKCS11_LIB",
                AWS_CLOUDHSM_PKCS11_LIB,
                "AwsCloudhsm",
                slot_passwords
            )),
            #[cfg(all(
                feature = "hsm-azure-cloud-hsm",
                target_os = "linux",
                target_arch = "x86_64"
            ))]
            "azure_cloud_hsm" => Ok(instantiate_hsm_with_env!(
                AzureCloudHsm,
                "AZURE_CLOUD_HSM_PKCS11_LIB",
                AZURE_CLOUD_HSM_PKCS11_LIB,
                "Azure Cloud HSM",
                slot_passwords
            )),
            #[cfg(all(feature = "hsm-gcp-cloud-hsm", target_os = "linux"))]
            "gcp_cloud_hsm" => Ok(instantiate_hsm_with_env!(
                GcpCloudHsm,
                "GCP_CLOUD_HSM_PKCS11_LIB",
                GCP_CLOUD_HSM_PKCS11_LIB,
                "GCP Cloud HSM",
                slot_passwords
            )),
            #[cfg(all(feature = "hsm-luna", target_os = "linux", target_arch = "x86_64"))]
            "luna" => Ok(instantiate_hsm_with_env!(
                Luna,
                "LUNA_PKCS11_LIB",
                LUNA_PKCS11_LIB,
                "Luna",
                slot_passwords
            )),
            #[cfg(all(
                feature = "hsm-softhsm2",
                any(target_os = "linux", target_os = "macos", target_os = "windows")
            ))]
            "other" => Ok(instantiate_hsm_with_env!(
                OtherHsm,
                "OTHER_HSM_PKCS11_LIB",
                OTHER_HSM_PKCS11_LIB,
                "Other",
                slot_passwords
            )),
            #[cfg(all(
                feature = "hsm-idemia-sphere",
                any(target_os = "linux", target_os = "macos", target_os = "windows")
            ))]
            "idemia_sphere" => Ok(instantiate_hsm_with_env!(
                IdemiaSphere,
                "IDEMIA_SPHERE_PKCS11_LIB",
                IDEMIA_SPHERE_PKCS11_LIB,
                "Idemia SPHERE",
                slot_passwords
            )),
            #[cfg(not(feature = "hsm-crypt2pay"))]
            "crypt2pay" => kms_bail!(
                "HSM model 'crypt2pay' is unavailable in this build; enable the `hsm-crypt2pay` Cargo feature"
            ),
            #[cfg(not(feature = "hsm-proteccio"))]
            "proteccio" => kms_bail!(
                "HSM model 'proteccio' is unavailable in this build; enable the `hsm-proteccio` Cargo feature"
            ),
            #[cfg(not(feature = "hsm-utimaco"))]
            "utimaco" => kms_bail!(
                "HSM model 'utimaco' is unavailable in this build; enable the `hsm-utimaco` Cargo feature"
            ),
            #[cfg(not(feature = "hsm-softhsm2"))]
            "softhsm2" | "other" => kms_bail!(
                "HSM model '{model}' is unavailable in this build; enable the `hsm-softhsm2` Cargo feature"
            ),
            #[cfg(not(feature = "hsm-kryoptic"))]
            "kryoptic" => kms_bail!(
                "HSM model 'kryoptic' is unavailable in this build; enable the `hsm-kryoptic` Cargo feature"
            ),
            #[cfg(not(feature = "hsm-smartcardhsm"))]
            "smartcardhsm" => kms_bail!(
                "HSM model 'smartcardhsm' is unavailable in this build; enable the `hsm-smartcardhsm` Cargo feature"
            ),
            #[cfg(not(feature = "hsm-aws-cloudhsm"))]
            "aws_cloudhsm" => kms_bail!(
                "HSM model 'aws_cloudhsm' is unavailable in this build; enable the `hsm-aws-cloudhsm` Cargo feature"
            ),
            #[cfg(not(feature = "hsm-azure-cloud-hsm"))]
            "azure_cloud_hsm" => kms_bail!(
                "HSM model 'azure_cloud_hsm' is unavailable in this build; enable the `hsm-azure-cloud-hsm` Cargo feature"
            ),
            #[cfg(not(feature = "hsm-gcp-cloud-hsm"))]
            "gcp_cloud_hsm" => kms_bail!(
                "HSM model 'gcp_cloud_hsm' is unavailable in this build; enable the `hsm-gcp-cloud-hsm` Cargo feature"
            ),
            #[cfg(not(feature = "hsm-luna"))]
            "luna" => kms_bail!(
                "HSM model 'luna' is unavailable in this build; enable the `hsm-luna` Cargo feature"
            ),
            #[cfg(not(feature = "hsm-idemia-sphere"))]
            "idemia_sphere" => kms_bail!(
                "HSM model 'idemia_sphere' is unavailable in this build; enable the `hsm-idemia-sphere` Cargo feature"
            ),
            _ => {
                drop(slot_passwords);
                kms_bail!(
                    "Unsupported HSM model: {model}. Supported values: \
                     luna, proteccio, crypt2pay, smartcardhsm, aws_cloudhsm, azure_cloud_hsm, \
                     gcp_cloud_hsm, softhsm2, utimaco, kryoptic, idemia_sphere, other"
                )
            }
        }
    }
}

#[cfg(test)]
#[expect(
    clippy::panic_in_result_fn,
    reason = "Result-returning tests assert with assert!/assert_eq!"
)]
mod tests {
    use super::*;
    use crate::{
        config::OpenTelemetryConfig,
        error::KmsError,
        result::KResult,
        tests::test_utils::{test_kms, test_kms_follower, test_kms_with_config},
    };

    #[cfg(all(
        not(any(
            feature = "hsm-aws-cloudhsm",
            feature = "hsm-azure-cloud-hsm",
            feature = "hsm-crypt2pay",
            feature = "hsm-gcp-cloud-hsm",
            feature = "hsm-idemia-sphere",
            feature = "hsm-kryoptic",
            feature = "hsm-luna",
            feature = "hsm-proteccio",
            feature = "hsm-smartcardhsm",
            feature = "hsm-softhsm2",
            feature = "hsm-utimaco"
        )),
        any(target_os = "linux", target_os = "macos", target_os = "windows")
    ))]
    #[test]
    fn compiled_out_hsm_models_report_the_required_feature() {
        let models = [
            ("crypt2pay", "hsm-crypt2pay"),
            ("proteccio", "hsm-proteccio"),
            ("utimaco", "hsm-utimaco"),
            ("softhsm2", "hsm-softhsm2"),
            ("other", "hsm-softhsm2"),
            ("kryoptic", "hsm-kryoptic"),
            ("smartcardhsm", "hsm-smartcardhsm"),
            ("aws_cloudhsm", "hsm-aws-cloudhsm"),
            ("azure_cloud_hsm", "hsm-azure-cloud-hsm"),
            ("gcp_cloud_hsm", "hsm-gcp-cloud-hsm"),
            ("luna", "hsm-luna"),
            ("idemia_sphere", "hsm-idemia-sphere"),
        ];

        for (model, feature) in models {
            let result = KMS::instantiate_one_hsm(model, HashMap::new());
            let Err(error) = result else {
                panic!("compiled-out HSM model '{model}' unexpectedly instantiated");
            };
            assert!(
                error.to_string().contains(feature),
                "disabled HSM model '{model}' should name '{feature}', got: {error}"
            );
        }

        let Err(error) = KMS::instantiate_one_hsm("unknown", HashMap::new()) else {
            panic!("unknown HSM model unexpectedly instantiated");
        };
        assert!(
            error.to_string().contains("Unsupported HSM model: unknown"),
            "unknown HSM models should retain the unsupported-model error, got: {error}"
        );
    }

    /// Regression test for COSMIAN-2026-004: OTLP plaintext HTTP must be rejected
    /// unless explicitly allowed via `otlp_allow_insecure`.
    #[test]
    fn test_otlp_plaintext_http_rejected() {
        let otel_params = Some(OpenTelemetryConfig {
            otlp_url: Some("http://attacker.example.com:4317".to_owned()),
            otlp_allow_insecure: false,
            enable_metering: true,
            environment: Some("test".to_owned()),
        });

        let result = KMS::validate_otlp_url("http://attacker.example.com:4317", &otel_params);
        assert!(result.is_err());
        let err = result.unwrap_err();
        match &err {
            KmsError::InvalidRequest(msg) => {
                assert!(
                    msg.contains("plaintext HTTP"),
                    "Error should mention plaintext HTTP, got: {msg}"
                );
                assert!(
                    msg.contains("otlp-allow-insecure"),
                    "Error should mention the flag, got: {msg}"
                );
            }
            _ => panic!("Expected InvalidRequest error, got: {err:?}"),
        }
    }

    /// R-01: the build has no OTLP TLS transport, so an https endpoint must fail at startup.
    #[test]
    fn test_otlp_https_rejected_tls_not_compiled() {
        let result = KMS::validate_otlp_url("https://collector:4317", &None);
        assert!(
            matches!(&result, Err(KmsError::InvalidRequest(msg)) if msg.contains("not supported")),
            "https OTLP must be rejected, got: {result:?}"
        );
    }

    /// Regression test: OTLP plaintext HTTP is accepted when `allow_insecure` is true.
    #[test]
    fn test_otlp_plaintext_http_accepted_when_allowed() {
        let otel_params = Some(OpenTelemetryConfig {
            otlp_url: Some("http://localhost:4317".to_owned()),
            otlp_allow_insecure: true,
            enable_metering: true,
            environment: Some("test".to_owned()),
        });

        let result = KMS::validate_otlp_url("http://localhost:4317", &otel_params);
        assert!(
            result.is_ok(),
            "http OTLP with allow_insecure=true should be accepted"
        );
    }

    /// Regression test: no OTLP params means `allow_insecure` defaults to false,
    /// so plaintext HTTP is rejected.
    #[test]
    fn test_otlp_no_params_rejects_plaintext_http() {
        // With None otel_params, allow_insecure defaults to false
        let result = KMS::validate_otlp_url("http://localhost:4317", &None);
        assert!(
            result.is_err(),
            "http without otel_params should be rejected"
        );
    }

    /// The `PostgreSQL` audit backend has no runtime fallback to the file backend: a
    /// connection failure at startup must abort `KMS::instantiate`, even when
    /// `--audit-file-path` is also set. Uses a connection-refused address (no live
    /// database needed) so this test runs everywhere, unlike the `#[ignore]`-gated live
    /// `PostgreSQL` tests.
    #[tokio::test]
    async fn postgres_audit_connection_failure_aborts_startup_without_file_fallback() -> KResult<()>
    {
        let mut conf = crate::tests::test_utils::https_clap_config();
        conf.audit.audit_enable = true;
        // `https_clap_config()` builds via `Default`, which does not apply clap's
        // `default_value_t` — must set explicitly or `AuditStore::start_postgres`
        // rejects it before ever attempting the connection.
        conf.audit.audit_channel_capacity = 1;
        conf.audit.audit_max_backlog = 1;
        conf.audit.postgres.audit_postgres_url =
            Some("postgresql://kms:kms@127.0.0.1:1/audit?sslmode=disable".to_owned());
        conf.audit.postgres.audit_instance_id = Some("startup-abort-test".to_owned());

        let file_path = std::env::temp_dir().join(format!(
            "kms-audit-fallback-probe-{}.jsonl",
            uuid::Uuid::new_v4()
        ));
        conf.audit.file.audit_file_path = Some(file_path.clone());

        let server_params = ServerParams::try_from(conf)?;
        let result = KMS::instantiate(Arc::new(server_params)).await;
        let Err(err) = result else {
            panic!("a PostgreSQL connection failure at startup must abort instantiate()");
        };
        assert!(
            err.to_string().contains("PostgreSQL"),
            "error should name the PostgreSQL audit backend: {err}"
        );
        assert!(
            !file_path.exists(),
            "the file backend must never be used as a fallback"
        );
        Ok(())
    }

    /// Test config whose `SQLite` database is the file `sqlite_path`.
    fn config_with_sqlite(sqlite_path: &std::path::Path) -> crate::config::ClapConfig {
        let mut conf = crate::tests::test_utils::https_clap_config();
        conf.db.sqlite_path = sqlite_path.to_path_buf();
        conf
    }

    /// The internal UID key is a 32-byte secret, initialised once per instance even under
    /// concurrent first use, converges across instances sharing a database (replicas), survives
    /// a restart and differs between databases.
    #[tokio::test]
    async fn internal_uid_key_is_stable_per_database() -> KResult<()> {
        let dir = tempfile::TempDir::new().expect("temporary directory");
        let path = dir.path().join("kms.sqlite");
        let first = test_kms_with_config(config_with_sqlite(&path)).await?;
        let replica = test_kms_with_config(config_with_sqlite(&path)).await?;

        let key = {
            let (a, b, c, r) = tokio::try_join!(
                first.internal_uid_key(),
                first.internal_uid_key(),
                first.internal_uid_key(),
                replica.internal_uid_key(),
            )?;
            assert_eq!(a.len(), INTERNAL_UID_KEY_LENGTH);
            assert!(
                a.iter().any(|byte| *byte != 0),
                "the key must come from the RNG"
            );
            assert!(
                std::ptr::eq(a, b) && std::ptr::eq(a, c),
                "one instance must hold a single cached key"
            );
            assert!(
                openssl::memcmp::eq(a.as_slice(), r.as_slice()),
                "replicas must converge on one key"
            );
            assert!(std::ptr::eq(a, first.internal_uid_key().await?));
            Zeroizing::new(a.to_vec())
        };
        drop(first);
        drop(replica);

        let restarted = test_kms_with_config(config_with_sqlite(&path)).await?;
        assert!(
            openssl::memcmp::eq(
                restarted.internal_uid_key().await?.as_slice(),
                key.as_slice()
            ),
            "a restart must keep the key, or every derived UID would change"
        );
        let other_database = test_kms().await?;
        assert!(
            !openssl::memcmp::eq(
                other_database.internal_uid_key().await?.as_slice(),
                key.as_slice()
            ),
            "each database must have its own key"
        );
        Ok(())
    }

    /// A follower cannot mint a conflicting key while waiting for leader bootstrap.
    #[tokio::test]
    async fn internal_uid_key_follower_retries_after_leader_bootstrap() -> KResult<()> {
        let dir = tempfile::TempDir::new()?;
        let path = dir.path().join("kms.sqlite");
        let follower_config = config_with_sqlite(&path);
        let follower = test_kms_follower(follower_config).await?;
        assert!(
            follower
                .database
                .get_parameter(INTERNAL_UID_KEY_PARAM)
                .await?
                .is_none(),
            "follower startup must not insert a key"
        );
        let error = follower
            .internal_uid_key()
            .await
            .expect_err("key is not replicated");
        assert!(error.to_string().contains("retry after replication"));
        assert!(follower.internal_uid_key.get().is_none());
        assert!(
            follower
                .database
                .get_parameter(INTERNAL_UID_KEY_PARAM)
                .await?
                .is_none(),
            "failed lookup must not insert a key"
        );

        let leader = test_kms_with_config(config_with_sqlite(&path)).await?;
        let key = leader
            .internal_uid_key
            .get()
            .expect("leader initializes before serving");
        assert_eq!(key.len(), INTERNAL_UID_KEY_LENGTH);
        let stored = Zeroizing::new(
            leader
                .database
                .get_parameter(INTERNAL_UID_KEY_PARAM)
                .await?
                .expect("leader persists the key before serving"),
        );
        let encoded = Zeroizing::new(hex::encode(key.as_slice()));
        assert!(openssl::memcmp::eq(stored.as_bytes(), encoded.as_bytes()));
        let replicated = follower.internal_uid_key().await?;
        assert!(openssl::memcmp::eq(key.as_slice(), replicated.as_slice()));
        assert!(std::ptr::eq(replicated, follower.internal_uid_key().await?));
        let key = Zeroizing::new(key.to_vec());
        drop(leader);
        drop(follower);

        let follower_config = config_with_sqlite(&path);
        let restarted_follower = test_kms_follower(follower_config).await?;
        assert!(openssl::memcmp::eq(
            restarted_follower.internal_uid_key().await?.as_slice(),
            key.as_slice(),
        ));
        let restarted_leader = test_kms_with_config(config_with_sqlite(&path)).await?;
        assert!(openssl::memcmp::eq(
            restarted_leader.internal_uid_key().await?.as_slice(),
            key.as_slice(),
        ));
        Ok(())
    }

    /// Malformed replicated parameters fail closed without being cached or replaced.
    #[tokio::test]
    async fn internal_uid_key_rejects_corrupt_parameters() -> KResult<()> {
        for corrupt in [
            &"zz".repeat(INTERNAL_UID_KEY_LENGTH),
            "00",
            &"ab".repeat(INTERNAL_UID_KEY_LENGTH + 1),
        ] {
            let dir = tempfile::TempDir::new()?;
            let path = dir.path().join("kms.sqlite");
            let config = config_with_sqlite(&path);
            let follower = test_kms_follower(config).await?;
            let stored = Zeroizing::new(
                follower
                    .database
                    .get_or_insert_parameter(INTERNAL_UID_KEY_PARAM, corrupt)
                    .await?,
            );
            for _ in 0..2 {
                let error = follower
                    .internal_uid_key()
                    .await
                    .expect_err("corrupt key rejected");
                assert!(
                    error
                        .to_string()
                        .contains("corrupt internal UID key parameter")
                );
                assert!(follower.internal_uid_key.get().is_none());
            }
            let error = test_kms_with_config(config_with_sqlite(&path))
                .await
                .err()
                .expect("leader startup rejects a corrupt key");
            assert!(
                error
                    .to_string()
                    .contains("corrupt internal UID key parameter")
            );
            let unchanged = Zeroizing::new(
                follower
                    .database
                    .get_parameter(INTERNAL_UID_KEY_PARAM)
                    .await?
                    .expect("corrupt parameter is not removed"),
            );
            assert!(openssl::memcmp::eq(stored.as_bytes(), unchanged.as_bytes()));
        }
        Ok(())
    }

    /// Regression test: off Windows `idemia_sphere` has no default PKCS#11 library, so an unset
    /// `IDEMIA_SPHERE_PKCS11_LIB` must be refused with a message naming the variable (not a raw
    /// `dlopen` error).
    #[cfg(not(target_os = "windows"))]
    #[expect(
        unsafe_code,
        reason = "std::env::remove_var is unsafe in edition 2024; only this test touches this variable"
    )]
    #[test]
    fn idemia_sphere_without_lib_path_names_the_env_var() {
        // SAFETY: no other test reads or writes `IDEMIA_SPHERE_PKCS11_LIB`.
        unsafe {
            std::env::remove_var("IDEMIA_SPHERE_PKCS11_LIB");
        }
        let error = KMS::instantiate_one_hsm("idemia_sphere", std::collections::HashMap::new())
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default();
        assert!(
            error.contains("set IDEMIA_SPHERE_PKCS11_LIB"),
            "unexpected error: {error}"
        );
    }
}
