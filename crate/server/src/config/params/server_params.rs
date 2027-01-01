use std::{
    collections::{HashMap, HashSet},
    fmt,
    path::PathBuf,
    str::FromStr,
    sync::Arc,
    time::Duration,
};

use cosmian_kms_access::access::CryptoOfficerConfig;
use cosmian_kms_server_database::{
    CeremonyKeys, MainDbParams,
    reexport::{
        cosmian_kmip::{
            SensitiveBytes,
            kmip_0::kmip_types::{BlockCipherMode, HashingAlgorithm, PaddingMethod},
            kmip_2_1::{
                extra::tagging::SYSTEM_TAG_PUBLIC_KEY,
                kmip_objects::ObjectType,
                kmip_types::{CryptographicAlgorithm, CryptographicParameters},
            },
        },
        cosmian_kms_interfaces::ObjectHandle,
    },
};
use cosmian_logger::{debug, warn};
use ipnet::IpNet;
use strum::VariantArray as _;
use zeroize::Zeroizing;

use super::{KmipPolicyParams, TlsParams};
use crate::{
    config::{
        AuditConfig, AuditFailureMode, AuthVerifierConfig, AzureEkmConfig, ClapConfig,
        GoogleCseConfig, IdpConfig, JwksEndpointConfig, OidcConfig, OpaConfig, RegionRole,
        WorkspaceConfig, is_cleartext_non_loopback,
        params::{
            OpenTelemetryConfig, kmip_policy_params::KmipAllowlistsParams,
            proxy_params::ProxyParams,
        },
        validate_tsa_url,
    },
    core::{
        opa::{OpaMode, OpaParams},
        operations::certify::{pki_mount::PkiMountPolicy, template::CertTemplate},
    },
    error::KmsError,
    result::{KResult, KResultHelper},
    routes::aws_xks::AwsXksParams,
};

/// Shortest accepted EST bootstrap password / SCEP challenge, in characters.
const MIN_ENROLLMENT_SECRET_LEN: usize = 8;

/// Resolved parameters for a single HSM instance, derived from either
/// the CLI `--hsm-*` flags (single instance) or a TOML `[[hsm]]` entry.
#[derive(Clone)]
pub struct HsmInstanceParams {
    /// HSM model string (e.g. `"softhsm2"`, `"utimaco"`).
    pub model: String,
    /// KMS usernames with admin access to this HSM instance.
    pub admin: Vec<String>,
    /// Slot-number → optional PIN mapping passed to `BaseHsm::instantiate`.
    pub slot_passwords: HashMap<usize, Option<String>>,
    /// Routing prefix for object UIDs managed by this instance.
    /// Format: `"hsm::<model>"` (e.g. `"hsm::softhsm2"`, `"hsm::utimaco"`).
    pub prefix: String,
}

/// The slot PINs never reach a `Debug` output: only whether a slot has one.
impl fmt::Debug for HsmInstanceParams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut slots: Vec<(usize, Option<&str>)> = self
            .slot_passwords
            .iter()
            .map(|(slot, pin)| (*slot, pin.as_ref().map(|_| "[****]")))
            .collect();
        slots.sort_unstable_by_key(|(slot, _)| *slot);
        f.debug_struct("HsmInstanceParams")
            .field("model", &self.model)
            .field("admin", &self.admin)
            .field("slot_passwords", &slots)
            .field("prefix", &self.prefix)
            .finish()
    }
}

/// Web UI parameters.
#[derive(Clone, Debug, Default)]
pub struct UiParams {
    /// The UI distribution folder
    pub index_html_folder: PathBuf,

    /// Whether the embedded web UI is enabled
    pub enable: bool,

    /// A secret salt used to derive the session cookie encryption key.
    /// This MUST be identical across all KMS instances behind the same load balancer.
    /// This is mandatory only if the UI is configured.
    pub session_salt: Option<String>,

    /// The OIDC config used to handle login from the UI
    pub oidc_auth: OidcConfig,
}

/// Vault KV v2-compatible secret store parameters.
#[derive(Clone, Debug, Default)]
pub struct KvParams {
    /// When `true`, the `/<kv_mount>/data/*` and `/<kv_mount>/metadata/*` scopes
    /// are registered at startup. Defaults to `false`.
    pub enabled: bool,

    /// KV mount name. Defaults to `"kv"`.
    pub mount: String,

    /// Interval, in seconds, between KV TTL-expiry sweeps. `0` disables the sweep.
    pub ttl_check_interval_secs: u64,
}

/// Vault-compatible API parameters.
#[derive(Clone, Debug, Default)]
pub struct VaultParams {
    /// When `true`, the Vault-compatible `/v1/transit/` and `/v1/<pki_mount>/` scopes
    /// are registered at startup.  Defaults to `false`.
    pub api_enabled: bool,

    /// Base URL of the auth-verifier server used for token validation.
    ///
    /// Required when `api_enabled = true`.
    /// Example: `"https://auth.example.com"`
    pub auth_verifier_url: Option<url::Url>,

    /// Path to a PEM-encoded CA certificate for verifying the auth-verifier's TLS cert.
    ///
    /// When set, the reqwest client used by `spire_token_middleware` will trust this CA.
    pub auth_verifier_ca_cert: Option<std::path::PathBuf>,

    /// When `true`, TLS certificate verification is disabled for auth-verifier connections.
    ///
    /// **Security warning**: only use in test/dev environments.
    pub auth_verifier_accept_invalid_certs: bool,

    /// Vault transit mount name.  Defaults to `"transit"`.
    /// Transit keys are served at `/v1/<transit_mount>/keys/<name>`.
    pub transit_mount: String,

    /// Vault PKI mount name.  Defaults to `"pki"`.
    /// PKI sign-intermediate is served at `/v1/<pki_mount>/root/sign-intermediate`.
    pub pki_mount: String,

    /// KMIP Label of the KMS key to use as the intermediate CA signing key.
    /// The key must already exist in the KMS (create it with `ckms ec create` or similar).
    pub pki_ca_key_label: String,

    /// PKI mounts actually served: the `[[vault_pki.mounts]]` entries, or the single
    /// unconstrained mount made of `pki_mount` and `pki_ca_key_label` when there are none.
    pub pki_mounts: Vec<PkiMountPolicy>,

    /// Lifetime of vault token validation cache entries in seconds.
    /// The KMS caches successful `lookup-self` responses for this duration
    /// to avoid a round-trip to auth-verifier on every transit/PKI request.
    /// Defaults to `30`.
    pub token_cache_ttl_secs: u64,
}

/// OCSP responder parameters.
#[derive(Clone, Debug, Default)]
pub struct OcspParams {
    /// Enable the OCSP responder at `GET/POST /ocsp/`.
    pub enabled: bool,

    /// UID of the CA certificate used for issuer hash verification and status lookup.
    pub ca_uid: Option<String>,

    /// UID of the delegated OCSP signing certificate (RFC 6960 §4.2.2.2).
    ///
    /// When set, responses are signed with this key; when `None` the CA key is used.
    pub responder_cert_uid: Option<String>,

    /// Response validity period in seconds (`thisUpdate` → `nextUpdate`).
    pub cache_ttl_secs: u64,

    /// Nonce handling policy (RFC 9654 §3): optional / required / ignore.
    pub nonce_policy: crate::config::command_line::NoncePolicyConfig,

    /// Include the signing certificate chain in `BasicResponse`s.
    pub include_cert_chain: bool,

    /// Archive-cutoff extension retention in seconds (0 = disabled, RFC 6960 §4.4.4).
    pub archive_cutoff_secs: u64,
}

/// EST (RFC 7030) parameters.
#[derive(Clone, Default)]
pub struct EstParams {
    /// Enable the EST endpoints under `/.well-known/est/`.
    pub enabled: bool,

    /// UID of the CA certificate that signs EST-enrolled certificates.
    pub ca_uid: Option<String>,

    /// Require TLS client-certificate authentication for `/simpleenroll`.
    pub require_client_cert: bool,

    /// HTTP Basic bootstrap username for `/simpleenroll`.
    pub bootstrap_username: Option<String>,

    /// HTTP Basic bootstrap password for `/simpleenroll`.
    pub bootstrap_password: Option<String>,

    /// Validated certificate template applied to EST enrollments.
    pub template: Option<CertTemplate>,
}

// Manual impl: `bootstrap_password` must never reach a log line.
impl fmt::Debug for EstParams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EstParams")
            .field("enabled", &self.enabled)
            .field("ca_uid", &self.ca_uid)
            .field("require_client_cert", &self.require_client_cert)
            .field("bootstrap_username", &self.bootstrap_username)
            .field(
                "bootstrap_password",
                &self.bootstrap_password.as_ref().map(|_| "[****]"),
            )
            .field("template", &self.template)
            .finish()
    }
}

/// SCEP (RFC 8894) parameters.
#[derive(Clone, Default)]
pub struct ScepParams {
    /// Enable the SCEP endpoint at `/scep`.
    pub enabled: bool,

    /// UID of the CA certificate that signs SCEP-enrolled certificates.
    pub ca_uid: Option<String>,

    /// Shared challenge password for initial SCEP enrollments.
    pub challenge_password: Option<String>,

    /// Accept `RenewalReq` without the challenge password.
    pub allow_renewal_without_challenge: bool,

    /// Validated certificate template applied to SCEP enrollments.
    pub template: Option<CertTemplate>,
}

// Manual impl: `challenge_password` must never reach a log line.
impl fmt::Debug for ScepParams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScepParams")
            .field("enabled", &self.enabled)
            .field("ca_uid", &self.ca_uid)
            .field(
                "challenge_password",
                &self.challenge_password.as_ref().map(|_| "[****]"),
            )
            .field(
                "allow_renewal_without_challenge",
                &self.allow_renewal_without_challenge,
            )
            .field("template", &self.template)
            .finish()
    }
}

/// TSP (RFC 3161) Timestamping Authority parameters.
#[derive(Debug, Clone, Default)]
pub struct TspParams {
    /// Enable the TSA endpoint at `POST /tsp`.
    pub enabled: bool,

    /// UID of the TSA private key.
    pub signing_key_uid: Option<String>,

    /// TSA policy OID, in dotted form (validated at startup).
    pub policy_oid: Option<String>,

    /// `accuracy.seconds` of the tokens; 0 leaves the field out.
    pub accuracy_seconds: u16,

    /// Put the TSA certificate subject in the tokens.
    pub include_tsa_name: bool,
}

/// CMC (RFC 5272) endpoint parameters.
#[derive(Debug, Clone, Default)]
pub struct CmcParams {
    /// Enable the CMC endpoint at `POST /cmc`.
    pub enabled: bool,

    /// UID of the CA certificate that issues the certificates and signs the responses.
    pub ca_uid: Option<String>,

    /// Validated certificate template applied to every CMC certification request.
    pub template: Option<CertTemplate>,
}

/// Where a server with no authentication method may bind.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum UnauthenticatedBind {
    /// Refuse to start on a non-loopback address (default).
    #[default]
    LoopbackOnly,
    /// Development opt-in (`insecure_allow_unauthenticated`): any address.
    AllowAny,
}

/// Loads the server configuration from its sources; see `ServerParams::config_loader`.
pub type ConfigLoader = Arc<dyn Fn() -> KResult<ClapConfig> + Send + Sync>;

/// The server-wide opt-ins that authenticate JWTs with no `email` claim by their `sub`
/// claim; copied into every `JwtConfig` built from `--jwt-auth-provider`.
#[derive(Debug, Default, Clone, Copy)]
pub struct JwtSubjectAuth {
    /// `sub` starting with `spiffe://` (SPIFFE JWT-SVID). See `IdpAuthConfig::jwt_svid_auth`.
    pub spiffe: bool,
    /// Any `sub`, e.g. Kubernetes service account tokens. See `IdpAuthConfig::subject_auth`.
    pub any: bool,
}

/// This structure is the context used by the server
/// while it is running. There is a singleton instance
/// shared between all threads.
#[derive(Default)]
pub struct ServerParams {
    /// The JWT Config if Auth is enabled
    pub identity_provider_configurations: Option<Vec<IdpConfig>>,

    /// Which JWTs with no `email` claim from `identity_provider_configurations` issuers are
    /// authenticated using their `sub` claim.
    pub jwt_subject_auth: JwtSubjectAuth,

    /// Web UI parameters.
    pub ui: UiParams,

    /// The Google CSE config
    pub google_cse: GoogleCseConfig,

    /// The vendor identification string reported in KMIP `QueryServerInformation` responses
    pub vendor_identification: String,

    /// The username to use if no authentication method is provided
    pub default_username: String,

    /// When an authentication method is provided, perform the authentication
    /// but always use the default username instead of the one provided by the authentication method
    pub force_default_username: bool,
    /// The topological role of this KMS node's region in a multi-region active-active deployment
    pub region_role: RegionRole,
    /// Identifier of this node's region; enables the second-leader check (leader claim) when set
    pub region_id: Option<String>,
    /// Validity, in minutes, of the leader claim written by a leader region
    pub region_leader_claim_ttl_minutes: u32,

    /// The DB parameters may be supplied on the command line
    pub main_db_params: Option<MainDbParams>,

    /// Whether to clear the database on start
    pub clear_db_on_start: bool,

    /// The maximum age of unwrapped objects in the cache
    pub unwrapped_cache_max_age: Duration,

    /// The maximum number of entries in the unwrapped key cache
    pub unwrapped_cache_max_size: usize,

    /// Absolute time-to-live for unwrapped cache entries (`None` = no ceiling)
    pub unwrapped_cache_max_ttl: Option<Duration>,

    /// When `true`, the unwrapped cache is bypassed: every unwrap is performed live
    pub disable_unwrapped_cache: bool,

    /// Whether the socket server should be started
    pub start_socket_server: bool,

    /// The socket server hostname
    pub socket_server_hostname: String,

    /// The socket server port
    pub socket_server_port: u16,

    /// The TLS parameters of the server
    pub tls_params: Option<TlsParams>,

    /// The (forward) proxy parameters, if any
    pub proxy_params: Option<ProxyParams>,

    /// The exposed URL of the KMS - this is required if Google CSE configuration is activated.
    /// If this server is running on the domain `cse.my_domain.com` with this public URL,
    /// The configured URL from Google admin  should be something like <https://cse.my_domain.com/google_cse>
    pub kms_public_url: Option<String>,

    /// The hostname of the HTTP server
    pub http_hostname: String,

    /// The port of the HTTP server
    pub http_port: u16,

    /// The API authentication token is used on both the server and client sides
    pub api_token_id: Option<String>,

    /// This setting enables the Microsoft Double Key Encryption service feature of this server.
    ///
    /// It should contain the external URL of this server as configured in
    /// App Registrations of Azure as the DKE Service.
    /// Check this link: <https://learn.microsoft.com/en-us/purview/double-key-encryption-setup#register-your-key-store>
    ///
    /// The URL should be something like <https://cse.my_domain.com/ms_dke>
    pub ms_dke_service_url: Option<String>,

    /// HSM instances configured at startup (zero, one, or many): the legacy `[hsm]` keys use
    /// prefix `"hsm"`, each `[[hsm_instances]]` entry `"hsm::<model>[_<n>]"`.
    /// A reload of the HSM configuration does not change this value: read the configuration in
    /// force with `KMS::hsm_runtime`.
    pub hsm_instances: Vec<HsmInstanceParams>,

    /// Reads the configuration sources of the server again (same arguments, environment and
    /// configuration file as at startup) when the HSM configuration is reloaded (`SIGHUP` or
    /// `POST /hsm/reload`). `None` disables the reload.
    pub config_loader: Option<ConfigLoader>,

    /// The Key Wrapping Key, if any
    pub key_wrapping_key: Option<String>,

    /// Wrapping parameters for `key_wrapping_key`; `None` = per-KEK default
    pub key_wrapping_algorithm: Option<CryptographicParameters>,

    /// The key encryption key replaced by `key_wrapping_key`, whose stored objects are
    /// re-wrapped at startup (see `migrate_from_previous_kek`); `None` = read from the database
    pub previous_key_wrapping_key: Option<String>,

    /// KMS keys whose HSM copy receives HSM keys wrapped by `C_WrapKey`, tried in order (see
    /// `ClapConfig::hsm_transport_key`); unset = Encrypt and Decrypt run in the HSM
    pub hsm_transport_key: Option<String>,

    /// Specifies which KMIP object types should be automatically unwrapped when retrieved
    ///
    /// Each entry must be a KMIP `ObjectType`, for example:
    /// `[ObjectType::SecretData, ObjectType::SymmetricKey]`.
    ///
    /// If `None`, no automatic unwrapping will be performed.
    pub default_unwrap_types: Option<Vec<ObjectType>>,

    /// Open Telemetry configuration
    pub otel_params: Option<OpenTelemetryConfig>,

    /// Daily rolling log directory and file name prefix (`<name>.YYYY-MM-DD`), when file logging
    /// is configured. Read by the support bundle; `None` means logs only go to stdout/syslog/OTLP.
    pub rolling_log: Option<(PathBuf, String)>,

    /// The non-revocable key ID used for demo purposes
    pub non_revocable_key_id: Option<Vec<String>>,

    /// OPA (Open Policy Agent) RBAC evaluation parameters.
    /// When set, the KMS calls OPA before (or instead of) its internal permission check.
    pub(crate) opa_params: Option<crate::core::opa::OpaParams>,

    /// Crypto Officer role configuration (role-based access control).
    pub crypto_officer: CryptoOfficerConfig,

    /// Ceremony record encryption keys.
    ///
    /// Derived from `ceremony_secret` at startup, or resolved from the object
    /// store when `ceremony_key_id` is set. `None` when no role requires a ceremony.
    /// When `Some`, all ceremony activation records are AES-256-GCM sealed before storage
    /// and verified on read — preventing forgery and protecting participant identities.
    pub ceremony_keys: Option<Arc<CeremonyKeys>>,
    /// UID of a KMS symmetric key used to derive ceremony sealing keys at startup.
    ///
    /// When set, this takes precedence over `ceremony_secret`; raw key bytes are fetched
    /// from the object store and converted into [`CeremonyKeys`].
    pub ceremony_key_id: Option<String>,

    /// AWS XKS parameters, if any
    pub aws_xks_params: Option<AwsXksParams>,

    /// KMIP algorithm policy.
    pub kmip_policy: KmipPolicyParams,

    pub azure_ekm: AzureEkmConfig,

    /// Steady-state requests per second allowed per source IP address.
    /// Burst is set to 3× this value. `None` disables rate limiting (default for tests and
    /// embedded deployments; production should set this to a positive value such as 100).
    pub rate_limit_per_second: Option<u32>,

    /// Whether the server may run without authentication on a non-loopback address.
    pub unauthenticated_bind: UnauthenticatedBind,

    /// Number of actix-web HTTP worker threads. `None` means actix-web default
    /// (uses `std::thread::available_parallelism`).
    pub http_workers: Option<usize>,

    /// Extra origins allowed to make cross-origin requests to the KMIP API.
    /// Empty in production (same-origin only). Set to `["http://127.0.0.1:5173"]`
    /// in UI E2E tests where the Vite dev server runs on port 5173.
    pub cors_allowed_origins: Vec<String>,

    /// Maximum number of objects returned by a single Locate operation.
    /// Client-supplied `MaximumItems` is clamped to this value; when absent the cap is
    /// applied automatically. Prevents unbounded DB queries and large response payloads.
    pub max_locate_items: u32,

    /// Interval in seconds between background auto-rotation checks.
    /// 0 means disabled.
    pub auto_rotation_check_interval_secs: u64,

    /// Interval in seconds between metrics COUNT refreshes; 0 disables them.
    pub metrics_count_interval_secs: u64,

    /// Interval in seconds between expiry alert checks; 0 disables them.
    pub expiry_alert_check_interval_secs: u64,

    /// Look-ahead window, in days, of the expiry alert check.
    pub expiry_alert_horizon_days: u32,

    /// Depth at which a successful keyset chain decryption triggers a warning.
    /// Keyset chain traversal is unbounded (stopped only by cycle detection); this
    /// threshold lets operators know when a ciphertext required walking many
    /// generations to decrypt — a hint that re-encryption with the latest key may
    /// be beneficial.
    pub keyset_warn_depth: u32,

    /// Configuration for the `GET /.well-known/jwks.json` public-key-discovery endpoint.
    pub jwks_endpoint: JwksEndpointConfig,

    /// Vault-compatible API parameters.
    pub vault: VaultParams,

    /// Vault KV v2-compatible secret store parameters.
    pub kv: KvParams,

    /// Configuration for the Auth Verifier server.
    /// When set, the KMS validates bearer tokens issued by the Auth Verifier server.
    /// The `sub` claim is used as the user identity.
    pub auth_verifier_config: Option<AuthVerifierConfig>,

    /// Resolved audit storage backend selection. `None` means audit logging is disabled
    /// (the default, `--audit-enable=false`).
    pub audit_backend: Option<AuditBackendParams>,

    /// Capacity of the bounded in-memory channel between request threads and the
    /// audit writer task.  Propagated from `--audit-channel-capacity` /
    /// `KMS_AUDIT_CHANNEL_CAPACITY`.  Must be ≥ 1.
    pub audit_channel_capacity: usize,

    /// Trusted reverse-proxy CIDR blocks.  `X-Forwarded-For` is only used when
    /// the direct TCP peer address falls within one of these ranges.
    pub audit_trusted_proxy_cidrs: Vec<IpNet>,

    /// What to do when an audit event cannot be queued; `FailClosed` when `--audit-fail-closed`
    /// is set.
    pub audit_failure_mode: AuditFailureMode,

    /// `/health` backlog limit (`--audit-max-backlog`).
    pub audit_max_backlog: usize,

    /// Signed checkpoint settings; `None` when no signing key is configured.
    pub audit_checkpoint: Option<AuditCheckpointParams>,

    /// Key lifecycle event notifications; `None` when `--events-enable` is not set.
    pub events: Option<Arc<EventsParams>>,

    // ── CRL lifecycle ─────────────────────────────────────────────────────────
    /// Default CRL validity period in days.
    ///
    /// Applied when a CRL is generated without an explicit `validity_days` override.
    /// Valid range: 1–365. Default: 7.
    pub crl_default_validity_days: u32,

    /// Background CRL refresh check interval in hours. 0 = disabled.
    ///
    /// When non-zero, the CRL scheduler wakes up every N hours and regenerates any
    /// stored CRL whose `nextUpdate` is within `crl_refresh_overlap_hours` of the
    /// current time.
    pub crl_refresh_check_hours: u32,

    /// CRL overlap window in hours.
    ///
    /// The scheduler pre-generates a new CRL this many hours before the current one
    /// expires, preventing relying parties from seeing a stale CRL.
    pub crl_refresh_overlap_hours: u32,

    /// Interval in minutes of the scheduler's check that each stored CRL lists the
    /// certificates revoked now; also the delay before the scheduler's first run.
    /// 0 = no such check and a first run at startup. Resolved from the configured value,
    /// or from [`default_crl_revocation_check_minutes`] when unset.
    pub crl_revocation_check_minutes: u32,

    /// OCSP responder parameters.
    pub ocsp: OcspParams,

    /// EST (RFC 7030) parameters.
    pub est: EstParams,

    /// SCEP (RFC 8894) parameters.
    pub scep: ScepParams,

    /// TSP (RFC 3161) Timestamping Authority parameters.
    pub tsp: TspParams,

    /// CMC (RFC 5272) Certificate Management over CMS parameters.
    pub cmc: CmcParams,
    /// Issuance profiles by issuer key / certificate tag (`[issuer_profiles]` and the CA key
    /// labels of the Vault PKI mounts): every `Certify` / `ReCertify` signed by an issuer
    /// carrying one of these tags is checked against the profile.
    pub issuer_profiles: HashMap<String, Arc<CertTemplate>>,
}

/// Resolved settings for signed audit checkpoints (validated by [`ServerParams::try_from`]).
#[derive(Debug, Clone)]
pub struct AuditCheckpointParams {
    /// UID or keyset name of the signing private key.
    pub signing_key: String,
    /// Write a checkpoint after this many events.
    pub every_events: u64,
    /// Write a checkpoint at least this often when new events exist.
    pub every: std::time::Duration,
    /// Optional RFC 3161 TSA URL.
    pub tsa_url: Option<String>,
}

/// Resolved settings of the event notifications (validated by `core::events::resolve_params`).
pub struct EventsParams {
    /// Key of the webhook signatures (see `--events-signing-secret`).
    pub signing_secret: SensitiveBytes,
    /// Webhooks of the configuration file, receiving every event.
    pub webhook_urls: Vec<String>,
    /// `http://` and private-address webhooks are allowed.
    pub allow_insecure_targets: bool,
    /// Delivery attempts per event and webhook.
    pub max_attempts: u32,
    /// Delay before the first retry; doubles on each retry.
    pub retry_initial_delay: Duration,
    /// Timeout of one delivery attempt.
    pub request_timeout: Duration,
    /// How long a dead letter is kept.
    pub dead_letter_retention: Duration,
    /// Days before expiry at which a certificate warning is published, ascending.
    pub certificate_expiry_warning_days: Vec<u32>,
    /// Interval of the certificate expiry scan; zero disables it.
    pub certificate_expiry_scan_interval: Duration,
}

impl fmt::Debug for EventsParams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The signing secret is never printed.
        f.debug_struct("EventsParams")
            .field("webhooks", &self.webhook_urls.len())
            .field("allow_insecure_targets", &self.allow_insecure_targets)
            .field("max_attempts", &self.max_attempts)
            .finish_non_exhaustive()
    }
}

/// Resolved audit storage backend — one variant per backend, all values already
/// validated by [`ServerParams::try_from`], so nothing downstream re-checks the config.
#[derive(Clone)]
pub enum AuditBackendParams {
    File {
        path: PathBuf,
        /// `None` (the default) is unlimited. Always `> 0` when `Some` — validated at
        /// resolution time regardless of whether audit logging ends up enabled.
        max_size_bytes: Option<u64>,
    },
    Postgres {
        url: String,
        instance_id: String,
        /// `Some(path)` when `--audit-file-path` was also explicitly set — purely so
        /// `create_audit_store` can warn that it's unused (`PostgreSQL` takes precedence;
        /// it is NOT a runtime fallback — a connectivity failure still aborts startup).
        ignored_file_path: Option<PathBuf>,
    },
}

impl fmt::Debug for AuditBackendParams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::File {
                path,
                max_size_bytes,
            } => write!(
                f,
                "file: {}, max_size_bytes: {max_size_bytes:?}",
                path.display()
            ),
            Self::Postgres {
                url, instance_id, ..
            } => write!(
                f,
                "postgres: {}, instance_id: {instance_id}",
                cosmian_kms_server_database::redact_connection_string(url)
            ),
        }
    }
}

/// Extracts `host:port,.../dbname` (ignoring credentials and query params) so two
/// `PostgreSQL` URLs pointing at the same database can be compared even when one carries
/// different credentials or extra `?sslmode=...` parameters.
///
/// This is a best-effort operator-mistake guard, not a security boundary: it does not
/// resolve DNS, normalize case, or default an omitted port — an operator who genuinely
/// wants to point both databases at the same server, using different-looking but
/// equivalent connection strings, can still do so.
fn normalized_pg_authority(url: &str) -> String {
    let without_scheme = url.split("://").nth(1).unwrap_or(url);
    let without_query = without_scheme.split('?').next().unwrap_or(without_scheme);
    without_query
        .rsplit_once('@')
        .map_or(without_query, |(_, rest)| rest)
        .to_owned()
}

/// Represents the server parameters.
impl ServerParams {
    /// Whether `--audit-fail-closed` is set: operations whose audit record cannot be durably
    /// stored are refused.
    pub(crate) fn audit_fail_closed(&self) -> bool {
        self.audit_failure_mode == AuditFailureMode::FailClosed
    }

    /// Whether the HTTP server mounts the Google CSE routes.
    pub(crate) const fn google_cse_routes_enabled(&self) -> bool {
        self.google_cse.enable && self.kms_public_url.is_some()
    }

    /// Resolves the audit backend selection from the raw config.
    ///
    /// Backend selection is config-time only: `--audit-postgres-url` set → `PostgreSQL`;
    /// otherwise → the JSONL file (path defaulting to `<root-data-path>/audit.jsonl`).
    /// There is no runtime fallback between the two: a `PostgreSQL` connectivity failure
    /// still aborts startup (see `AuditStore::start_postgres`). If `--audit-file-path` is
    /// also set, `create_audit_store` only uses it to log a warning that it's ignored —
    /// see `AuditBackendParams::Postgres::ignored_file_path`.
    ///
    /// # Errors
    /// Returns an error if:
    /// - `audit_file_max_size_bytes` is `Some(0)` — validated even when audit logging is
    ///   disabled, so a nonsensical value fails config validation immediately rather than
    ///   silently doing nothing until the operator later sets `--audit-enable`.
    /// - `--audit-postgres-url` is set but does not start with `postgresql://` or
    ///   `postgres://`.
    /// - the resolved audit `PostgreSQL` URL targets the same host/port/database as the
    ///   main object-storage database, when that database is also `PostgreSQL`.
    /// - `--audit-postgres-url` is set without `--audit-instance-id`: unlike the file
    ///   backend, the `PostgreSQL` backend has no safe default here — a wrong guess (e.g.
    ///   from an ephemeral container hostname) risks two instances silently sharing a
    ///   chain, so it must be set explicitly.
    /// - the resolved `--audit-instance-id` is empty or exceeds 255 characters.
    fn resolve_audit_backend(
        audit: &AuditConfig,
        workspace: &WorkspaceConfig,
        main_db_params: Option<&MainDbParams>,
    ) -> KResult<Option<AuditBackendParams>> {
        if audit.file.audit_file_max_size_bytes == Some(0) {
            return Err(KmsError::NotSupported(
                "audit_file_max_size_bytes must be greater than 0 when set".to_owned(),
            ));
        }

        if !audit.audit_enable {
            return Ok(None);
        }

        let file_path = audit
            .file
            .audit_file_path
            .clone()
            .unwrap_or_else(|| workspace.root_data_path.join("audit.jsonl"));

        if let Some(url) = audit.postgres.audit_postgres_url.as_deref() {
            if !url.starts_with("postgresql://") && !url.starts_with("postgres://") {
                return Err(KmsError::InvalidRequest(
                    "--audit-postgres-url must be a URI-style DSN starting with \
                     'postgresql://' or 'postgres://'; keyword/value DSN syntax \
                     (e.g. 'host=... user=...') is not supported here."
                        .to_owned(),
                ));
            }
            if let Some(MainDbParams::Postgres(main_url, _)) = main_db_params
                && normalized_pg_authority(url) == normalized_pg_authority(main_url)
            {
                return Err(KmsError::InvalidRequest(
                    "The audit database (--audit-postgres-url) must be a different \
                         database than the main object-storage database (--database-url)."
                        .to_owned(),
                ));
            }

            let instance_id = audit.postgres.audit_instance_id.clone().ok_or_else(|| {
                KmsError::InvalidRequest(
                    "--audit-instance-id is required when using the PostgreSQL audit \
                     backend (--audit-postgres-url) — it must be stable across restarts \
                     and unique per KMS instance sharing the audit database. There is no \
                     hostname-based default: an incorrect guess here risks two instances \
                     silently sharing a chain."
                        .to_owned(),
                )
            })?;
            if instance_id.is_empty() || instance_id.chars().count() > 255 {
                return Err(KmsError::InvalidRequest(format!(
                    "--audit-instance-id must be non-empty and at most 255 characters, \
                     got {} characters",
                    instance_id.chars().count()
                )));
            }

            Ok(Some(AuditBackendParams::Postgres {
                url: url.to_owned(),
                instance_id,
                ignored_file_path: audit.file.audit_file_path.clone(),
            }))
        } else {
            Ok(Some(AuditBackendParams::File {
                path: file_path,
                max_size_bytes: audit.file.audit_file_max_size_bytes,
            }))
        }
    }

    /// Validates the audit fail-closed and checkpoint settings (only when audit is enabled).
    ///
    /// # Errors
    /// Returns an error if `--audit-max-backlog` exceeds `--audit-channel-capacity`,
    /// a TSA URL is set without a signing key, is not `http(s)://` or embeds credentials,
    /// a checkpoint interval is 0, or fail-closed/checkpoint settings are set while audit
    /// is disabled.
    fn resolve_audit_checkpoint(audit: &AuditConfig) -> KResult<Option<AuditCheckpointParams>> {
        if !audit.audit_enable {
            // These settings would otherwise be silently inert.
            if audit.audit_fail_closed
                || audit.checkpoint.audit_signing_key.is_some()
                || audit.checkpoint.audit_tsa_url.is_some()
            {
                return Err(KmsError::InvalidRequest(
                    "--audit-fail-closed, --audit-signing-key and --audit-tsa-url require \
                     --audit-enable"
                        .to_owned(),
                ));
            }
            return Ok(None);
        }
        if audit.audit_max_backlog > audit.audit_channel_capacity {
            return Err(KmsError::InvalidRequest(
                "--audit-max-backlog must not exceed --audit-channel-capacity".to_owned(),
            ));
        }
        let cp = &audit.checkpoint;
        let Some(signing_key) = cp.audit_signing_key.clone() else {
            if cp.audit_tsa_url.is_some() {
                return Err(KmsError::InvalidRequest(
                    "--audit-tsa-url requires --audit-signing-key".to_owned(),
                ));
            }
            return Ok(None);
        };
        if cp.audit_checkpoint_events == 0 || cp.audit_checkpoint_seconds == 0 {
            return Err(KmsError::InvalidRequest(
                "--audit-checkpoint-events and --audit-checkpoint-seconds must be greater than 0"
                    .to_owned(),
            ));
        }
        if let Some(url) = cp.audit_tsa_url.as_deref() {
            validate_tsa_url(url)
                .map_err(|e| KmsError::InvalidRequest(format!("--audit-tsa-url {e}")))?;
        }
        Ok(Some(AuditCheckpointParams {
            signing_key,
            every_events: cp.audit_checkpoint_events,
            every: std::time::Duration::from_secs(cp.audit_checkpoint_seconds),
            tsa_url: cp.audit_tsa_url.clone(),
        }))
    }

    /// Tries to create a `ServerParams` instance from `ClapConfig`.
    ///
    /// # Arguments
    ///
    /// * `conf` - The `ClapConfig` object containing the configuration parameters.
    ///
    /// # Returns
    ///
    /// Returns a `KResult` containing the `ServerParams` instance if successful, or an error if the conversion fails.
    ///
    /// # Errors
    ///
    /// Returns an error if the conversion from `ClapConfig` to `ServerParams` fails.
    pub fn try_from(conf: ClapConfig) -> KResult<Self> {
        debug!("{conf:#?}");

        #[cfg(target_os = "windows")]
        let mut ui_index_html_folder: PathBuf = conf.ui_config.get_ui_index_html_folder().into();
        #[cfg(not(target_os = "windows"))]
        let ui_index_html_folder: PathBuf = conf.ui_config.get_ui_index_html_folder().into();
        debug!("{ui_index_html_folder:#?}");

        // On Windows, some configs may still carry the Linux default path. Fallback to the install directory default.
        #[cfg(target_os = "windows")]
        {
            use crate::config::get_default_ui_dist_path;
            if ui_index_html_folder.to_string_lossy() == "/usr/local/cosmian/ui/dist/"
                || !ui_index_html_folder.join("index.html").exists()
            {
                let fallback = PathBuf::from(get_default_ui_dist_path());
                if fallback.join("index.html").exists() {
                    warn!(
                        "UI folder invalid or Linux default detected, falling back to: {fallback:#?}"
                    );
                    ui_index_html_folder = fallback;
                }
            }
        }

        if ui_index_html_folder.join("index.html").exists() {
            debug!("{ui_index_html_folder:#?}");
        } else {
            warn!(
                "The UI index HTML folder does not contain an index.html file: \
                 {ui_index_html_folder:#?}"
            );
        }

        // Validate session_salt: it should only be provided when ui_index_html_folder is explicitly defined
        if conf.ui_config.session_salt.is_some() && conf.ui_config.index_html_folder.is_none() {
            return Err(KmsError::ServerError(
                "ui_session_salt should only be provided when ui_index_html_folder is configured. \
                 Please either provide --ui-index-html-folder or remove --session-salt."
                    .to_owned(),
            ));
        }

        let tls_params = TlsParams::try_from(&conf.tls).context("failed to create TLS params")?;

        let hsm_instances = build_hsm_instances(&conf);

        let (kmip_policy_id, kmip_allowlists) = parse_kmip_policy(&conf)?;

        let cors_scheme = if conf.tls.is_tls_enabled() {
            "https"
        } else {
            "http"
        };

        // Capture kms_public_url before the struct literal moves it, so we can also
        // include it in the CORS allow-list when cors_allowed_origins is not configured.
        let public_url_for_cors = conf.kms_public_url.clone();

        // Capture before `conf.idp_auth` is consumed by `extract_idp_configs` below.
        let jwt_subject_auth = JwtSubjectAuth {
            spiffe: conf.idp_auth.jwt_svid_auth,
            any: conf.idp_auth.subject_auth,
        };

        // Try the new IdpAuthConfig first, then fall back to the deprecated JwtAuthConfig
        let identity_provider_configurations = conf
            .idp_auth
            .extract_idp_configs()
            .context("failed initializing IdPs from idp_auth")?;

        if jwt_subject_auth.spiffe {
            ensure_providers_have_audience(
                "jwt_svid_auth",
                identity_provider_configurations.as_deref(),
            )?;
        }
        if jwt_subject_auth.any {
            ensure_providers_have_audience(
                "jwt_subject_auth",
                identity_provider_configurations.as_deref(),
            )?;
            ensure_providers_have_distinct_issuers(identity_provider_configurations.as_deref())?;
        }
        for issuer in issuers_without_audience(identity_provider_configurations.as_deref()) {
            warn!(
                "JWT provider `{issuer}` has no audience: any token it issued for another \
                 application is accepted. Append the expected audience to `jwt_auth_provider` \
                 (`issuer,jwks_uri,audience`)."
            );
        }

        // Determine whether CO users will come from the deprecated `privileged_users` path.
        // Used after `res` is built to preserve v5.26.0 behaviour: if the operator had
        // `force_default_username = true` AND `privileged_users = [...]` (nonsensical but
        // tolerated before), only warn instead of hard-erroring.
        let co_from_deprecated_path =
            conf.roles.crypto_officer_users.is_none() && conf.privileged_users.is_some();

        // Hoisted so `resolve_audit_backend`'s "must differ from the main DB" guard can
        // read it by reference before it moves into the struct literal below.
        let main_db_params = Some(
            conf.db
                .init(&conf.workspace.init().context("failed to init workspace")?)
                .context("failed to init DB")?,
        );
        if conf.region_role == RegionRole::Follower
            && let Some(db) = main_db_params
                .as_ref()
                .filter(|db| !db.supports_multi_region())
        {
            return Err(KmsError::NotSupported(format!(
                "region_role = follower requires a multi-region database (PostgreSQL with \
                 logical multi-master replication, or a MySQL Galera cluster); {} cannot \
                 replicate across regions",
                db.db_name()
            )));
        }
        let region_id = conf.region_id;
        if let Some(region_id) = region_id.as_deref() {
            crate::core::region_leader::validate_region_id(region_id)?;
        }
        let crl_revocation_check_minutes =
            conf.crl.crl_revocation_check_minutes.unwrap_or_else(|| {
                default_crl_revocation_check_minutes(conf.region_role, region_id.is_some())
            });
        // A config file bypasses the clap range: a TTL of 0 would turn the second-leader check off.
        crate::core::region_leader::validate_claim_ttl_minutes(
            conf.region_leader_claim_ttl_minutes,
        )?;
        let audit_backend =
            Self::resolve_audit_backend(&conf.audit, &conf.workspace, main_db_params.as_ref())?;
        let audit_checkpoint = Self::resolve_audit_checkpoint(&conf.audit)?;
        let events = crate::core::events::resolve_params(&conf.events)?.map(Arc::new);
        let kv_mount = resolve_kv_mount(
            conf.kv.enabled,
            &conf.kv.mount,
            &conf.vault.transit_mount,
            &conf.vault.pki_mount,
        )?;

        let mut reserved_mounts = vec![conf.vault.transit_mount.as_str()];
        if conf.kv.enabled {
            reserved_mounts.push(kv_mount.as_str());
        }
        let pki_mounts = PkiMountPolicy::resolve_all(
            &conf.vault_pki,
            &conf.vault.pki_mount,
            &conf.vault.pki_ca_key_label,
            &reserved_mounts,
        )?;

        // EST / SCEP enrollment: resolve and validate the referenced certificate templates.
        let resolve_template =
            |cfg_key: &str, name: Option<&str>| -> KResult<Option<CertTemplate>> {
                let Some(name) = name else {
                    return Ok(None);
                };
                let mut template = conf.templates.get(name).cloned().ok_or_else(|| {
                    KmsError::ServerError(format!(
                        "{cfg_key} = \"{name}\" does not match any [templates.{name}] section"
                    ))
                })?;
                name.clone_into(&mut template.name);
                template
                    .validate()
                    .map_err(|e| KmsError::ServerError(format!("[templates.{name}]: {e}")))?;
                Ok(Some(template))
            };
        let est_template = resolve_template("est_template", conf.est.template.as_deref())?;
        let scep_template = resolve_template("scep_template", conf.scep.template.as_deref())?;
        let cmc_template = resolve_template("cmc_template", conf.cmc.template.as_deref())?;
        let mut issuer_profiles = HashMap::new();
        for (tag, name) in &conf.issuer_profiles {
            // A padded tag would load but never match: the profile would silently not apply.
            if tag.is_empty() || tag.trim() != tag {
                return Err(KmsError::ServerError(format!(
                    "[issuer_profiles]: the issuer tag \"{tag}\" must not be empty or start or end \
                     with whitespace"
                )));
            }
            if let Some(template) =
                resolve_template(&format!("issuer_profiles.\"{tag}\""), Some(name))?
            {
                issuer_profiles.insert(tag.clone(), Arc::new(template));
            }
        }
        for mount in &pki_mounts {
            if let Some(profile) = &mount.profile
                && issuer_profiles
                    .insert(mount.ca_key_label.clone(), Arc::new(profile.clone()))
                    .is_some()
            {
                return Err(KmsError::ServerError(format!(
                    "the CA key label `{}` of vault PKI mount `{}` is also bound in \
                     [issuer_profiles]: a CA key has one issuance profile",
                    mount.ca_key_label, mount.name
                )));
            }
        }
        // A shared enrollment secret is an online-guessable credential: refuse empty or very
        // short ones (lockout and the optional rate limiter slow guessing down, they do not
        // make a weak secret safe).
        let is_weak = |secret: &Option<String>| {
            secret
                .as_deref()
                .is_none_or(|s| s.trim().chars().count() < MIN_ENROLLMENT_SECRET_LEN)
        };
        let is_blank =
            |secret: &Option<String>| secret.as_deref().is_none_or(|s| s.trim().is_empty());
        if (conf.est.enabled || conf.scep.enabled) && conf.http.rate_limit_per_second.is_none() {
            warn!(
                "SECURITY: EST/SCEP is enabled but rate_limit_per_second is not set. The \
                 enrollment endpoints are reachable before authentication; set \
                 rate_limit_per_second in the server configuration for production deployments \
                 (failed authentications are also locked out per client address)."
            );
        }
        if conf.est.enabled {
            if conf.est.ca_uid.is_none() {
                return Err(KmsError::ServerError(
                    "est_enabled = true requires est_ca_uid".to_owned(),
                ));
            }
            if est_template.is_none() {
                return Err(KmsError::ServerError(
                    "est_enabled = true requires est_template: a [templates.<name>] section that \
                     sets subject_cn_regex (or allow_any_identity = true)"
                        .to_owned(),
                ));
            }
            if !conf.est.require_client_cert {
                if is_blank(&conf.est.bootstrap_username) || is_weak(&conf.est.bootstrap_password) {
                    return Err(KmsError::ServerError(format!(
                        "est_require_client_cert = false requires a non-empty \
                         est_bootstrap_username and an est_bootstrap_password of at least \
                         {MIN_ENROLLMENT_SECRET_LEN} characters"
                    )));
                }
                if conf
                    .est
                    .bootstrap_username
                    .as_deref()
                    .is_some_and(|u| u.contains(':'))
                {
                    return Err(KmsError::ServerError(
                        "est_bootstrap_username must not contain ':' (HTTP Basic)".to_owned(),
                    ));
                }
                if !conf.tls.is_tls_enabled() {
                    return Err(KmsError::ServerError(
                        "est_require_client_cert = false (HTTP Basic bootstrap) requires TLS: the \
                         credentials would travel in clear text (RFC 7030 §3.3)"
                            .to_owned(),
                    ));
                }
            } else if !conf.tls.is_tls_enabled() || conf.tls.clients_ca_cert_file.is_none() {
                return Err(KmsError::ServerError(
                    "est_require_client_cert = true requires TLS and clients_ca_cert_file"
                        .to_owned(),
                ));
            }
        }
        if conf.scep.enabled {
            if conf.scep.ca_uid.is_none() || is_weak(&conf.scep.challenge_password) {
                return Err(KmsError::ServerError(format!(
                    "scep_enabled = true requires scep_ca_uid and a scep_challenge_password of \
                     at least {MIN_ENROLLMENT_SECRET_LEN} characters"
                )));
            }
            if scep_template.is_none() {
                return Err(KmsError::ServerError(
                    "scep_enabled = true requires scep_template: a [templates.<name>] section \
                     that sets subject_cn_regex (or allow_any_identity = true)"
                        .to_owned(),
                ));
            }
            if !conf.tls.is_tls_enabled() {
                // RFC 8894 does not require TLS (the CMS envelope protects the request) but
                // GetCACert is then served without integrity protection, so a network attacker
                // can substitute the CA, and the envelope is only AES-CBC without a MAC.
                warn!(
                    "SECURITY: SCEP is enabled without TLS. A network attacker can substitute \
                     the CA certificate returned by GetCACert and observe or replay requests. \
                     Enable TLS, or have devices verify the CA fingerprint out of band."
                );
            }
        }

        if conf.tsp.enabled {
            let policy_is_dotted_oid = conf.tsp.policy_oid.as_deref().is_some_and(|oid| {
                oid.split('.').count() >= 2
                    && oid
                        .split('.')
                        .all(|arc| !arc.is_empty() && arc.bytes().all(|b| b.is_ascii_digit()))
                    && openssl::asn1::Asn1Object::from_str(oid).is_ok()
            });
            if conf
                .tsp
                .signing_key_uid
                .as_deref()
                .is_none_or(|uid| uid.trim().is_empty())
                || !policy_is_dotted_oid
            {
                return Err(KmsError::ServerError(
                    "tsp_enabled = true requires tsp_signing_key_uid and tsp_policy_oid (a dotted \
                     OID such as 1.3.6.1.4.1.99999.1)"
                        .to_owned(),
                ));
            }
        }

        if conf.cmc.enabled && conf.cmc.ca_uid.as_deref().is_none_or(str::is_empty) {
            return Err(KmsError::ServerError(
                "cmc_enabled = true requires cmc_ca_uid (the CA certificate that issues the \
                 certificates)"
                    .to_owned(),
            ));
        }
        if conf.cmc.enabled && cmc_template.is_none() {
            return Err(KmsError::ServerError(
                "cmc_enabled = true requires cmc_template: a [templates.<name>] section that \
                 sets subject_cn_regex (or allow_any_identity = true)"
                    .to_owned(),
            ));
        }

        let key_wrapping_algorithm = parse_kek_wrapping_algorithm(
            conf.key_encryption_key_wrapping_algorithm.as_deref(),
            conf.key_encryption_key.as_deref(),
        )?;

        let previous_key_wrapping_key = parse_previous_kek(
            conf.previous_key_encryption_key,
            conf.key_encryption_key.as_deref(),
        )?;

        let hsm_transport_key =
            parse_hsm_transport_key(conf.hsm_transport_key, conf.key_encryption_key.as_deref())?;
        let certify_default_ca_uid =
            parse_certify_default_ca_uid(conf.kmip_policy.certify_default_ca_uid)?;

        let res = Self {
            identity_provider_configurations,
            jwt_subject_auth,
            ui: UiParams {
                index_html_folder: ui_index_html_folder,
                enable: conf.ui_config.enable,
                session_salt: conf.ui_config.session_salt,
                oidc_auth: conf.ui_config.oidc_auth,
            },
            main_db_params,
            clear_db_on_start: conf.db.clear_database,
            unwrapped_cache_max_age: if conf.db.unwrapped_cache_max_age == 0 {
                return Err(KmsError::NotSupported(
                    "unwrapped_cache_max_age must be greater than 0".to_owned(),
                ));
            } else {
                Duration::from_secs(conf.db.unwrapped_cache_max_age * 60)
            },
            unwrapped_cache_max_size: if conf.db.unwrapped_cache_max_size == 0 {
                return Err(KmsError::NotSupported(
                    "unwrapped_cache_max_size must be greater than 0".to_owned(),
                ));
            } else {
                conf.db.unwrapped_cache_max_size
            },
            unwrapped_cache_max_ttl: match conf.db.unwrapped_cache_max_ttl {
                None => None,
                Some(0) => {
                    return Err(KmsError::NotSupported(
                        "unwrapped_cache_max_ttl must be greater than 0 when set".to_owned(),
                    ));
                }
                Some(ttl_min) => {
                    let ttl = Duration::from_secs(ttl_min * 60);
                    let tti = Duration::from_secs(conf.db.unwrapped_cache_max_age * 60);
                    if ttl < tti {
                        return Err(KmsError::NotSupported(
                            "unwrapped_cache_max_ttl must be >= unwrapped_cache_max_age".to_owned(),
                        ));
                    }
                    Some(ttl)
                }
            },
            disable_unwrapped_cache: conf.db.disable_unwrapped_cache,
            start_socket_server: conf.socket_server.start,
            socket_server_hostname: conf.socket_server.hostname,
            socket_server_port: conf.socket_server.port,
            http_hostname: conf.http.hostname,
            http_port: conf.http.port,
            tls_params,
            kms_public_url: conf.kms_public_url,
            vendor_identification: conf.vendor_identification,
            default_username: conf.default_username,
            force_default_username: conf.force_default_username,
            region_role: conf.region_role,
            region_id,
            region_leader_claim_ttl_minutes: conf.region_leader_claim_ttl_minutes,
            api_token_id: conf.http.api_token_id,
            google_cse: conf.google_cse_config,
            ms_dke_service_url: conf.ms_dke_service_url,
            hsm_instances,
            config_loader: None,
            key_wrapping_algorithm,
            previous_key_wrapping_key,
            hsm_transport_key,

            key_wrapping_key: conf.key_encryption_key,
            default_unwrap_types: parse_default_unwrap_types(conf.default_unwrap_type)?,
            rolling_log: conf.logging.rolling_log_target(),
            otel_params: if conf.logging.otlp.is_some()
                || conf.logging.enable_metering
                || conf.logging.environment.is_some()
            {
                Some(OpenTelemetryConfig {
                    otlp_url: conf.logging.otlp,
                    otlp_allow_insecure: conf.logging.otlp_allow_insecure,
                    enable_metering: conf.logging.enable_metering,
                    environment: conf.logging.environment,
                })
            } else {
                None
            },
            non_revocable_key_id: conf.non_revocable_key_id,
            opa_params: resolve_opa_params(conf.opa)?,
            crypto_officer: {
                // Backward compat: if the deprecated `privileged_users` field is set and
                // `[roles] crypto_officer_users` is not configured, promote those users to
                // the CryptoOfficer role automatically.
                let co_users = match (conf.roles.crypto_officer_users, conf.privileged_users) {
                    (Some(co), _) => co,
                    (None, Some(priv_users)) => {
                        tracing::warn!(
                            "`privileged_users` is deprecated; please migrate to \
                             `[roles] crypto_officer_users` in kms.toml"
                        );
                        priv_users
                    }
                    (None, None) => vec![],
                };
                let co = CryptoOfficerConfig {
                    users: co_users,
                    require_ceremony: conf.roles.crypto_officer_require_ceremony,
                    ceremony_wrapping_key_id: conf.roles.ceremony_wrapping_key_id,
                };
                co.validate()
                    .map_err(|e| KmsError::ServerError(format!("Role configuration error: {e}")))?;
                // Warn operators that config-only CO mode is permanent super-admin —
                // there is no runtime gate, so a config compromise equals privilege escalation.
                if !co.users.is_empty() && !co.require_ceremony {
                    tracing::warn!(
                        "SECURITY: Crypto Officer is active in config-only mode \
                         (require_ceremony = false). Any user listed in \
                         `crypto_officer_users` is a permanent super-admin with no \
                         runtime activation gate. Consider enabling \
                         `crypto_officer_require_ceremony = true` in production \
                         deployments."
                    );
                }
                co
            },
            ceremony_keys: derive_ceremony_keys(
                conf.roles.ceremony_key_id.as_deref(),
                conf.roles.ceremony_secret.as_deref(),
                conf.roles.crypto_officer_require_ceremony,
            )?,
            ceremony_key_id: conf.roles.ceremony_key_id,
            proxy_params: ProxyParams::try_from(&conf.proxy)
                .context("failed to create ProxyParams")?,
            aws_xks_params: if conf.aws_xks_config.enable {
                Some(conf.aws_xks_config.try_into()?)
            } else {
                None
            },
            kmip_policy: KmipPolicyParams {
                policy_id: kmip_policy_id,
                json_spec_names: conf.kmip_policy.json_spec_names,
                certify_default_ca_uid,
                allowlists: KmipAllowlistsParams {
                    algorithms: kmip_allowlists.algorithms,
                    hashes: kmip_allowlists.hashes,
                    signature_algorithms: kmip_allowlists.signature_algorithms,
                    curves: kmip_allowlists.curves,
                    block_cipher_modes: kmip_allowlists.block_cipher_modes,
                    padding_methods: kmip_allowlists.padding_methods,
                    mgf_hashes: kmip_allowlists.mgf_hashes,
                    mask_generators: kmip_allowlists.mask_generators,
                    rsa_key_sizes: kmip_allowlists.rsa_key_sizes,
                    aes_key_sizes: kmip_allowlists.aes_key_sizes,
                },
            },
            azure_ekm: conf.azure_ekm_config,
            // Use the value from the HTTP config; None means rate limiting is disabled.
            // Set KMS_RATE_LIMIT_PER_SECOND or `rate_limit_per_second` in the config file
            // to enable rate limiting in production deployments.
            rate_limit_per_second: conf.http.rate_limit_per_second,
            unauthenticated_bind: if conf.http.insecure_allow_unauthenticated {
                UnauthenticatedBind::AllowAny
            } else {
                UnauthenticatedBind::LoopbackOnly
            },
            http_workers: conf.http.http_workers,
            cors_allowed_origins: conf.http.cors_allowed_origins.unwrap_or_else(|| {
                let mut origins = crate::config::default_cors_origins(cors_scheme, conf.http.port);
                // When kms_public_url is set and cors_allowed_origins was not explicitly
                // configured, include the public URL automatically so that browsers
                // accessing the KMS via its canonical address can reach the API without
                // an explicit cors_allowed_origins configuration entry.
                if let Some(ref url) = public_url_for_cors
                    && !origins.iter().any(|o| o == url)
                {
                    origins.push(url.clone());
                }
                origins
            }),
            max_locate_items: 1000,
            auto_rotation_check_interval_secs: {
                let v = conf.auto_rotation_check_interval_secs;
                // 0 means disabled; any non-zero value must be at least 60 seconds to avoid
                // hammering the database with high-frequency key-rotation scans.
                if v > 0 && v < 60 {
                    return Err(KmsError::ServerError(format!(
                        "auto_rotation_check_interval_secs must be 0 (disabled) or at least 60 \
                         seconds; {v} is too small and would cause excessive database churn"
                    )));
                }
                v
            },
            keyset_warn_depth: conf.keyset_warn_depth,
            metrics_count_interval_secs: conf.metrics_count_interval_secs,
            expiry_alert_check_interval_secs: {
                let v = conf.expiry_alert_check_interval_secs;
                // 0 means disabled; any non-zero value must be at least 60 seconds.
                if v > 0 && v < 60 {
                    return Err(KmsError::ServerError(format!(
                        "expiry_alert_check_interval_secs must be 0 (disabled) or at least 60 \
                         seconds; {v} is too small"
                    )));
                }
                v
            },
            expiry_alert_horizon_days: {
                let v = conf.expiry_alert_horizon_days;
                // `now + horizon` panics once past year 9999; 100 years is far beyond any use.
                if v > 36_500 {
                    return Err(KmsError::ServerError(format!(
                        "expiry_alert_horizon_days must be at most 36500 days; {v} is too large"
                    )));
                }
                v
            },
            jwks_endpoint: conf.jwks_endpoint,
            // Vault-compatible API — opt-in via config file or CLI flags.
            vault: VaultParams {
                api_enabled: conf.vault.api_enabled,
                auth_verifier_url: conf
                    .vault
                    .auth_verifier_url
                    .as_deref()
                    .map(url::Url::parse)
                    .transpose()
                    .map_err(|e| {
                        KmsError::InvalidRequest(format!("invalid vault_auth_verifier_url: {e}"))
                    })?,
                auth_verifier_ca_cert: conf
                    .vault
                    .auth_verifier_ca_cert
                    .map(std::path::PathBuf::from),
                auth_verifier_accept_invalid_certs: conf.vault.auth_verifier_accept_invalid_certs,
                transit_mount: conf.vault.transit_mount,
                pki_mount: conf.vault.pki_mount,
                pki_ca_key_label: conf.vault.pki_ca_key_label,
                pki_mounts,
                token_cache_ttl_secs: conf.vault.token_cache_ttl_secs,
            },
            kv: KvParams {
                enabled: conf.kv.enabled,
                mount: kv_mount,
                ttl_check_interval_secs: conf.kv.ttl_check_interval_secs,
            },
            auth_verifier_config: Some(conf.auth_verifier).filter(AuthVerifierConfig::is_enabled),
            audit_backend,
            audit_channel_capacity: conf.audit.audit_channel_capacity,
            audit_trusted_proxy_cidrs: conf.audit.audit_trusted_proxy_cidrs,
            audit_failure_mode: if conf.audit.audit_fail_closed {
                AuditFailureMode::FailClosed
            } else {
                conf.audit.audit_failure_mode
            },
            audit_max_backlog: if conf.audit.audit_max_backlog == 0 {
                conf.audit.audit_channel_capacity
            } else {
                conf.audit.audit_max_backlog
            },
            audit_checkpoint,
            events,
            crl_default_validity_days: conf.crl.crl_default_validity_days,
            crl_refresh_check_hours: conf.crl.crl_refresh_check_hours,
            crl_refresh_overlap_hours: conf.crl.crl_refresh_overlap_hours,
            crl_revocation_check_minutes,
            ocsp: OcspParams {
                enabled: conf.ocsp.ocsp_enabled,
                ca_uid: conf.ocsp.ocsp_ca_uid,
                responder_cert_uid: conf.ocsp.ocsp_responder_cert_uid,
                cache_ttl_secs: conf.ocsp.ocsp_cache_ttl_secs,
                nonce_policy: conf.ocsp.ocsp_nonce_policy,
                include_cert_chain: conf.ocsp.ocsp_include_cert_chain,
                archive_cutoff_secs: conf.ocsp.ocsp_archive_cutoff_secs,
            },
            est: EstParams {
                enabled: conf.est.enabled,
                ca_uid: conf.est.ca_uid,
                require_client_cert: conf.est.require_client_cert,
                bootstrap_username: conf.est.bootstrap_username,
                bootstrap_password: conf.est.bootstrap_password,
                template: est_template,
            },
            scep: ScepParams {
                enabled: conf.scep.enabled,
                ca_uid: conf.scep.ca_uid,
                challenge_password: conf.scep.challenge_password,
                allow_renewal_without_challenge: conf.scep.allow_renewal_without_challenge,
                template: scep_template,
            },
            tsp: TspParams {
                enabled: conf.tsp.enabled,
                signing_key_uid: conf.tsp.signing_key_uid,
                policy_oid: conf.tsp.policy_oid,
                accuracy_seconds: conf.tsp.accuracy_seconds,
                include_tsa_name: conf.tsp.include_tsa_name,
            },
            cmc: CmcParams {
                enabled: conf.cmc.enabled,
                ca_uid: conf.cmc.ca_uid,
                template: cmc_template,
            },
            issuer_profiles,
        };

        // Cross-field validation: force_default_username=true collapses all identities to a
        // single user, defeating the Crypto Officer dual-control guarantee.
        //
        // When CO users came from the new `[roles] crypto_officer_users` key, reject at startup.
        // When they came only from the deprecated `privileged_users` key, preserve the v5.26.0
        // behaviour (silently tolerated, though meaningless) and warn instead, so existing
        // configurations upgrading from v5.26.0 are not broken.
        if res.force_default_username && !res.crypto_officer.users.is_empty() {
            if co_from_deprecated_path {
                tracing::warn!(
                    "`force_default_username = true` combined with `privileged_users` is \
                     deprecated and will become an error in a future release. All requests run \
                     under the same identity, making Crypto Officer dual-control meaningless. \
                     Please migrate to `[roles] crypto_officer_users` and remove \
                     `force_default_username`."
                );
            } else {
                return Err(KmsError::ServerError(
                    "`force_default_username = true` is incompatible with `crypto_officer_users`. \
                     All requests would run under the same identity, making Crypto Officer \
                     dual-control and ceremony audit logs meaningless. \
                     Disable `force_default_username` or remove `crypto_officer_users`."
                        .to_owned(),
                ));
            }
        }

        // EST/SCEP issue certificates as the reserved enrollment service identity: no
        // configured principal may share its name.
        if res.est.enabled || res.scep.enabled {
            let reserved = crate::routes::enrollment::ENROLLMENT_SERVICE_USER;
            let is_reserved =
                |name: &str| crate::middlewares::names_reserved_identity(name, reserved);
            if is_reserved(&res.default_username)
                || res.crypto_officer.users.iter().any(|u| is_reserved(u))
            {
                return Err(KmsError::ServerError(format!(
                    "EST/SCEP is enabled: `default_username` and `crypto_officer_users` must not \
                     use the reserved enrollment service identity `{reserved}`"
                )));
            }
        }

        debug!("{res:#?}");

        Ok(res)
    }
}

/// Build the list of `HsmInstanceParams` from the CLI configuration.
///
/// Merges the legacy flat HSM config (prefix `"hsm"`) with the new TOML
/// `[[hsm]]` array (prefix `"hsm::<model>"`), disambiguating duplicate model
/// names with a numeric suffix.
fn build_hsm_instances(conf: &ClapConfig) -> Vec<HsmInstanceParams> {
    let mut instances = Vec::new();

    // Legacy flat config → prefix "hsm" (old UID format: hsm::<slot>::<key>)
    if !conf.hsm.hsm_slot.is_empty() {
        instances.push(HsmInstanceParams {
            model: conf.hsm.hsm_model.clone(),
            admin: conf.hsm.hsm_admin.clone(),
            slot_passwords: conf.hsm.slot_passwords(),
            prefix: "hsm".to_owned(),
        });
    }

    // New TOML array → prefix "hsm::<model>" (new UID format: hsm::<model>::<slot>::<key>)
    let mut model_counts: HashMap<String, usize> = HashMap::new();
    for inst in conf.hsm_instances.iter().filter(|i| !i.hsm_slot.is_empty()) {
        let model_lower = inst.hsm_model.to_lowercase();
        let count = model_counts.entry(model_lower.clone()).or_insert(0);
        let prefix = if *count == 0 {
            format!("hsm::{model_lower}")
        } else {
            format!("hsm::{model_lower}_{count}")
        };
        *count += 1;
        instances.push(HsmInstanceParams {
            model: inst.hsm_model.clone(),
            admin: inst.hsm_admin.clone(),
            slot_passwords: inst.slot_passwords(),
            prefix,
        });
    }

    instances
}

/// Validate and normalise the KMIP policy ID, then return the corresponding allowlists.
///
/// Returns `(policy_id, allowlists)`.
fn parse_kmip_policy(
    conf: &ClapConfig,
) -> KResult<(Option<String>, crate::config::KmipAllowlistsConfig)> {
    use crate::config::KmipPolicyId;

    let Some(raw) = conf.kmip_policy.policy_id.as_deref() else {
        return Ok((None, conf.kmip_policy.allowlists.clone()));
    };
    let normalized = raw.trim().to_ascii_uppercase();
    let Some(id) = KmipPolicyId::VARIANTS
        .iter()
        .copied()
        .find(|v| v.as_str() == normalized)
    else {
        return Err(KmsError::ServerError(format!(
            "Invalid kmip.policy_id: '{raw}'. Valid values are: {}",
            KmipPolicyId::VARIANTS
                .iter()
                .map(|v| v.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        )));
    };

    // DEFAULT and PQC enforce a built-in allowlist; CUSTOM uses the configured one.
    let allowlists = match id {
        KmipPolicyId::Default => crate::config::KmipAllowlistsConfig::conservative(),
        KmipPolicyId::Pqc => crate::config::KmipAllowlistsConfig::pqc(),
        KmipPolicyId::Custom => conf.kmip_policy.allowlists.clone(),
    };

    Ok((Some(normalized), allowlists))
}

/// Parse the `--default-unwrap-type` CLI list into a typed `Vec<ObjectType>`.
///
/// Accepts the special value `"All"` (case-insensitive) to mean every object type.
fn parse_default_unwrap_types(types: Option<Vec<String>>) -> KResult<Option<Vec<ObjectType>>> {
    types
        .map(|ts| {
            if ts.iter().any(|s| s.eq_ignore_ascii_case("All")) {
                Ok(vec![
                    ObjectType::Certificate,
                    ObjectType::CertificateRequest,
                    ObjectType::OpaqueObject,
                    ObjectType::PGPKey,
                    ObjectType::PrivateKey,
                    ObjectType::PublicKey,
                    ObjectType::SecretData,
                    ObjectType::SplitKey,
                    ObjectType::SymmetricKey,
                ])
            } else {
                ts.into_iter()
                    .map(|s| {
                        ObjectType::from_str(&s).map_err(|e| {
                            KmsError::ServerError(format!(
                                "Invalid ObjectType: '{s}'. Valid values are: All, Certificate, \
                                 CertificateRequest, OpaqueObject, PGPKey, PrivateKey, PublicKey, \
                                 SecretData, SplitKey, SymmetricKey. Error: {e}"
                            ))
                        })
                    })
                    .collect()
            }
        })
        .transpose()
}

/// Value of `crl_revocation_check_minutes` when the configuration leaves it unset.
///
/// The check only matters when another region can write revocations or CRLs to the same
/// database, so it is on (5 minutes) for a region with a `region_id` or a `follower` region (ready
/// if it is promoted), and off otherwise: a single-region server keeps its CRL run at startup and its hourly schedule.
/// A leader of a multi-region deployment without `region_id` must set the value explicitly.
const fn default_crl_revocation_check_minutes(role: RegionRole, has_region_id: bool) -> u32 {
    if has_region_id || matches!(role, RegionRole::Follower) {
        5
    } else {
        0
    }
}

/// Resolve the KV mount name. An empty value (what a TOML generated from `Default` contains)
/// means the documented default `kv`. Collisions are only an error when KV is enabled.
fn resolve_kv_mount(
    kv_enabled: bool,
    kv_mount: &str,
    transit_mount: &str,
    pki_mount: &str,
) -> KResult<String> {
    let mount = kv_mount.trim().trim_matches('/');
    let mount = if mount.is_empty() { "kv" } else { mount };
    if !kv_enabled {
        return Ok(mount.to_owned());
    }
    if mount.contains('/') {
        return Err(KmsError::ServerError(format!(
            "`kv_mount` must be a single path segment, got `{mount}`"
        )));
    }
    if mount == transit_mount || mount == pki_mount {
        return Err(KmsError::ServerError(format!(
            "`kv_mount = {mount}` collides with `vault_transit_mount` or `vault_pki_mount`: pick \
             another mount name"
        )));
    }
    Ok(mount.to_owned())
}

/// Validate `previous_key_encryption_key` against `key_encryption_key`.
fn parse_previous_kek(previous: Option<String>, kek: Option<&str>) -> KResult<Option<String>> {
    let Some(p) = previous else {
        return Ok(None);
    };
    if kek.is_none() {
        return Err(KmsError::ServerError(
            "previous_key_encryption_key requires key_encryption_key".to_owned(),
        ));
    }
    if kek == Some(p.as_str()) {
        return Err(KmsError::ServerError(
            "previous_key_encryption_key must differ from key_encryption_key".to_owned(),
        ));
    }
    Ok(Some(p))
}

/// Validate `[kmip] certify_default_ca_uid`: a padded or empty UID loads but never matches an
/// object, so every CSR without issuer would fail at request time instead of at startup.
fn parse_certify_default_ca_uid(value: Option<String>) -> KResult<Option<String>> {
    if let Some(uid) = &value
        && (uid.is_empty() || uid.trim() != uid)
    {
        return Err(KmsError::ServerError(format!(
            "[kmip] certify_default_ca_uid \"{uid}\" must not be empty or start or end with \
             whitespace"
        )));
    }
    Ok(value)
}

/// Validate `hsm_transport_key`: the UID of one key or certificate of the KMS database, not the
/// server key encryption key (the KEK never leaves the HSM, it cannot also be a transport key).
/// The value is trimmed and a blank one means unset, as the wizard's "leave blank". A `,` is
/// refused: a list left over from an earlier configuration would otherwise only fail at the
/// first Encrypt.
fn parse_hsm_transport_key(value: Option<String>, kek: Option<&str>) -> KResult<Option<String>> {
    let Some(value) = value.map(|v| v.trim().to_owned()).filter(|v| !v.is_empty()) else {
        return Ok(None);
    };
    if value.contains(',') {
        return Err(KmsError::ServerError(
            "hsm_transport_key is a single key UID, not a list".to_owned(),
        ));
    }
    if ObjectHandle::from(value.as_str()).is_hsm() {
        return Err(KmsError::ServerError(
            "hsm_transport_key must be the UID of a key or certificate in the KMS \
             database, not an HSM object"
                .to_owned(),
        ));
    }
    if kek.is_some_and(|kek| kek == value || value.strip_suffix(SYSTEM_TAG_PUBLIC_KEY) == Some(kek))
    {
        return Err(KmsError::ServerError(
            "hsm_transport_key must differ from key_encryption_key".to_owned(),
        ));
    }
    Ok(Some(value))
}

/// Parse `key_encryption_key_wrapping_algorithm` (TOML values bypass clap's `value_parser`).
fn parse_kek_wrapping_algorithm(
    value: Option<&str>,
    kek: Option<&str>,
) -> KResult<Option<CryptographicParameters>> {
    let Some(value) = value else {
        return Ok(None);
    };
    if kek.is_none() {
        return Err(KmsError::ServerError(
            "key_encryption_key_wrapping_algorithm requires key_encryption_key".to_owned(),
        ));
    }
    let aes = |mode| CryptographicParameters {
        cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
        block_cipher_mode: Some(mode),
        ..Default::default()
    };
    Ok(Some(match value {
        "aes-gcm" => aes(BlockCipherMode::GCM),
        "aes-key-wrap" => aes(BlockCipherMode::NISTKeyWrap),
        "aes-key-wrap-padding" => aes(BlockCipherMode::AESKeyWrapPadding),
        "rsa-oaep" => CryptographicParameters {
            cryptographic_algorithm: Some(CryptographicAlgorithm::RSA),
            padding_method: Some(PaddingMethod::OAEP),
            hashing_algorithm: Some(HashingAlgorithm::SHA256),
            ..Default::default()
        },
        "rsa-aes-key-wrap" => CryptographicParameters {
            cryptographic_algorithm: Some(CryptographicAlgorithm::RSA),
            padding_method: Some(PaddingMethod::None),
            hashing_algorithm: Some(HashingAlgorithm::SHA256),
            ..Default::default()
        },
        "ecdh-aes-key-wrap" => {
            if !kek.is_some_and(|kek| ObjectHandle::from(kek).is_hsm()) {
                return Err(KmsError::ServerError(
                    "key_encryption_key_wrapping_algorithm = \"ecdh-aes-key-wrap\" requires an \
                     HSM EC P-384 key_encryption_key"
                        .to_owned(),
                ));
            }
            CryptographicParameters {
                cryptographic_algorithm: Some(CryptographicAlgorithm::ECDH),
                hashing_algorithm: Some(HashingAlgorithm::SHA256),
                ..Default::default()
            }
        }
        other => {
            return Err(KmsError::ServerError(format!(
                "invalid key_encryption_key_wrapping_algorithm: {other}"
            )));
        }
    }))
}

/// Issuers of the providers that accept a token whatever its `aud` claim.
fn issuers_without_audience(providers: Option<&[IdpConfig]>) -> impl Iterator<Item = &str> {
    providers
        .into_iter()
        .flatten()
        .filter(|idp| idp.jwt_audience.is_none())
        .map(|idp| idp.jwt_issuer_uri.as_str())
}

/// `--jwt-svid-auth` and `--jwt-subject-auth` (named by `flag`) are global: they make EVERY
/// `--jwt-auth-provider` issuer accept tokens identified by their `sub` claim alone. Such a
/// token (a JWT-SVID, a Kubernetes service account token) is minted for a specific audience
/// and workloads hold tokens for many services, so without an expected audience any token
/// issued for another service could be replayed against the KMS. Refuse to start rather
/// than silently accept them.
fn ensure_providers_have_audience(flag: &str, providers: Option<&[IdpConfig]>) -> KResult<()> {
    let Some(providers) = providers else {
        return Err(KmsError::ServerError(format!(
            "`{flag}` is enabled but no `jwt_auth_provider` is configured"
        )));
    };
    if let Some(provider) = providers.iter().find(|idp| idp.jwt_audience.is_none()) {
        return Err(KmsError::ServerError(format!(
            "`{flag}` requires an audience on every `jwt_auth_provider`, but the provider for \
             issuer `{}` has none. Append the expected audience (`issuer,jwks_uri,audience`) \
             so tokens minted for other services are rejected.",
            provider.jwt_issuer_uri
        )));
    }
    Ok(())
}

/// With `--jwt-subject-auth`, users are `sub` or `sub#<issuer>`, and subjects such as
/// `system:serviceaccount:<ns>:<name>` are only unique per issuer: two providers sharing an
/// issuer (e.g. two clusters on the default Kubernetes issuer) would map their workloads to
/// the same KMS user. Refuse to start rather than merge them.
fn ensure_providers_have_distinct_issuers(providers: Option<&[IdpConfig]>) -> KResult<()> {
    let mut issuers = HashSet::new();
    if let Some(provider) = providers
        .into_iter()
        .flatten()
        .find(|idp| !issuers.insert(idp.jwt_issuer_uri.as_str()))
    {
        return Err(KmsError::ServerError(format!(
            "`jwt_subject_auth` requires a distinct issuer on every `jwt_auth_provider`, but \
             issuer `{}` is configured twice: subjects of both providers would map to the same \
             KMS users. Give each cluster its own service account issuer.",
            provider.jwt_issuer_uri
        )));
    }
    Ok(())
}

/// Resolve the OPA sidecar settings, refusing combinations that would leave the operator
/// believing OPA enforces authorization when it does not.
///
/// `--opa-mode` defaults to `disabled`, so a URL given without a mode would start a server
/// that never consults OPA and authorizes with the native KMS permission logic alone: a silent
/// fail-open misconfiguration. It is rejected instead of ignored.
fn resolve_opa_params(opa: OpaConfig) -> KResult<Option<OpaParams>> {
    let OpaConfig {
        opa_url: url,
        opa_allow_cleartext_http,
        opa_mode,
    } = opa;
    let mode = opa_mode.parse::<OpaMode>().map_err(|_e| {
        KmsError::InvalidRequest(
            "invalid `opa_mode` value; expected one of: disabled, exclusive, enforcing".to_owned(),
        )
    })?;
    match (url, mode) {
        (None, OpaMode::Disabled) => Ok(None),
        (None, active_mode) => Err(KmsError::InvalidRequest(format!(
            "`--opa-mode {active_mode}` requires `--opa-url` to be set; \
             OPA cannot be active without a server URL"
        ))),
        (Some(_), OpaMode::Disabled) => Err(KmsError::InvalidRequest(
            "`--opa-url` is set but `--opa-mode` is `disabled`: OPA would never be consulted and \
             requests would be authorized by the native KMS permission logic alone. Set \
             `--opa-mode` to `exclusive` or `enforcing`, or remove `--opa-url`"
                .to_owned(),
        )),
        (Some(url), mode) => {
            validate_opa_url(&url, opa_allow_cleartext_http)?;
            Ok(Some(OpaParams { url, mode }))
        }
    }
}

/// Check that the OPA URL is an `http(s)` URL, and refuse cleartext `http://` beyond the local
/// host unless `allow_cleartext_http` is set (then only warn).
///
/// The OPA client has no authentication of its own beyond credentials embedded in the URL
/// (`reqwest` sends them as HTTP Basic), so unless the network or a proxy protects the
/// endpoint, whoever can reach or impersonate it decides who is authorized.
fn validate_opa_url(url: &str, allow_cleartext_http: bool) -> KResult<()> {
    // The URL is deliberately not echoed back: it may embed credentials.
    let parsed = url::Url::parse(url)
        .map_err(|e| KmsError::InvalidRequest(format!("invalid `--opa-url`: {e}")))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(KmsError::InvalidRequest(format!(
            "`--opa-url` must be an http:// or https:// URL, got the scheme `{}`",
            parsed.scheme()
        )));
    }
    if is_cleartext_non_loopback(&parsed) {
        if !allow_cleartext_http {
            return Err(KmsError::InvalidRequest(
                "`--opa-url` uses cleartext http:// to a non-loopback host: authorization \
                 decisions would travel unauthenticated and unencrypted. Use https://, keep OPA \
                 on the loopback interface, or set `--opa-allow-cleartext-http` for a trusted \
                 private network"
                    .to_owned(),
            ));
        }
        warn!(
            "SECURITY: `--opa-url` uses cleartext http:// to a non-loopback host. Authorization \
             decisions travel unauthenticated and unencrypted: keep OPA on the KMS host's \
             loopback or a trusted private network, or put it behind a TLS-terminating proxy \
             and use https://."
        );
    }
    Ok(())
}

/// Derive the ceremony record sealing keys that do not need the database.
///
/// `ceremony_key_id` takes precedence over `ceremony_secret`: its key material lives in the
/// object store and is only resolved once the database is initialised (see `KMS::instantiate`),
/// so nothing is derived here and the key id alone satisfies `require_ceremony`. Otherwise the
/// keys are derived from the hex `ceremony_secret`; the decoded bytes and the fixed-size copy
/// are wiped on drop. An invalid secret is never echoed in the error.
fn derive_ceremony_keys(
    key_id: Option<&str>,
    hex_secret: Option<&str>,
    ceremony_required: bool,
) -> KResult<Option<Arc<CeremonyKeys>>> {
    match (key_id, hex_secret, ceremony_required) {
        (Some(_), _, _) | (None, None, false) => Ok(None),
        (None, Some(hex_secret), _) => {
            let bytes = Zeroizing::new(hex::decode(hex_secret).map_err(|_e| {
                KmsError::ServerError("ceremony_secret: invalid hex encoding".to_owned())
            })?);
            if bytes.len() != cosmian_kms_server_database::CEREMONY_SECRET_LENGTH {
                return Err(KmsError::ServerError(format!(
                    "ceremony_secret must be exactly {} bytes ({} hex chars), got {} bytes",
                    cosmian_kms_server_database::CEREMONY_SECRET_LENGTH,
                    cosmian_kms_server_database::CEREMONY_SECRET_LENGTH * 2,
                    bytes.len(),
                )));
            }
            let mut secret =
                Zeroizing::new([0_u8; cosmian_kms_server_database::CEREMONY_SECRET_LENGTH]);
            secret.copy_from_slice(&bytes);
            let keys = CeremonyKeys::derive(&secret)?;
            tracing::warn!(
                "ceremony_secret loaded — ensure the KMS_CEREMONY_SECRET environment \
                 variable is used in production to avoid persisting the secret to disk. \
                 If loaded from a config file, ensure it has restrictive permissions \
                 (0600) and is not committed to version control."
            );
            Ok(Some(Arc::new(keys)))
        }
        (None, None, true) => Err(KmsError::ServerError(
            "ceremony_secret or ceremony_key_id is required when any role has \
             require_ceremony = true. Set ceremony_key_id to an existing AES-256 \
             symmetric key UID, or generate a secret with: openssl rand -hex 32"
                .to_owned(),
        )),
    }
}

impl fmt::Debug for ServerParams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut debug_struct = f.debug_struct("ServerParams");

        // Add optional fields only if they are Some
        if let Some(ref idp_configs) = self.identity_provider_configurations {
            debug_struct.field("identity_provider_configurations", idp_configs);
        }
        debug_struct.field("jwt_subject_auth", &self.jwt_subject_auth);

        // Always show these non-optional fields
        debug_struct
            .field("default_username", &self.default_username)
            .field("force_default_username", &self.force_default_username)
            .field("region_role", &self.region_role)
            .field("region_id", &self.region_id)
            .field("vendor_identification", &self.vendor_identification);

        if let Some(ref db_params) = self.main_db_params {
            debug_struct.field("main_db_params", db_params);
        }

        debug_struct
            .field("clear_db_on_start", &self.clear_db_on_start)
            .field("unwrapped_cache_max_age", &self.unwrapped_cache_max_age)
            .field("unwrapped_cache_max_size", &self.unwrapped_cache_max_size)
            .field("unwrapped_cache_max_ttl", &self.unwrapped_cache_max_ttl)
            .field("disable_unwrapped_cache", &self.disable_unwrapped_cache);

        if let Some(ref otel_params) = self.otel_params {
            debug_struct.field("otel_params", otel_params);
        }

        if let Some(ref key_id) = self.non_revocable_key_id {
            debug_struct.field("non_revocable_key_id", key_id);
        }

        if let Some(ref unwrap_types) = self.default_unwrap_types {
            debug_struct.field("default_unwrap_types", unwrap_types);
        }

        if !self.kmip_policy.json_spec_names {
            debug_struct.field("kmip_json_spec_names", &false);
        }
        if let Some(uid) = &self.kmip_policy.certify_default_ca_uid {
            debug_struct.field("kmip_certify_default_ca_uid", uid);
        }
        debug_struct.field("kmip_policy_id", &self.kmip_policy.policy_id);
        if self.kmip_policy.policy_id.is_none() {
            debug_struct.field(
                "kmip_algorithm_policy",
                &"no restrictions — all supported algorithms are allowed",
            );
        } else {
            if let Some(ref wl) = self.kmip_policy.allowlists.algorithms {
                debug_struct.field("kmip_allowed_algorithms", wl);
            }
            if let Some(ref wl) = self.kmip_policy.allowlists.hashes {
                debug_struct.field("kmip_allowed_hashes", wl);
            }
            if let Some(ref wl) = self.kmip_policy.allowlists.signature_algorithms {
                debug_struct.field("kmip_allowed_signature_algorithms", wl);
            }
            if let Some(ref wl) = self.kmip_policy.allowlists.curves {
                debug_struct.field("kmip_allowed_curves", wl);
            }
            if let Some(ref wl) = self.kmip_policy.allowlists.block_cipher_modes {
                debug_struct.field("kmip_allowed_block_cipher_modes", wl);
            }
            if let Some(ref wl) = self.kmip_policy.allowlists.padding_methods {
                debug_struct.field("kmip_allowed_padding_methods", wl);
            }
            if let Some(ref wl) = self.kmip_policy.allowlists.mgf_hashes {
                debug_struct.field("kmip_allowed_mgf_hashes", wl);
            }
            if let Some(ref wl) = self.kmip_policy.allowlists.rsa_key_sizes {
                debug_struct.field("kmip_allowed_rsa_key_sizes", wl);
            }
            if let Some(ref wl) = self.kmip_policy.allowlists.aes_key_sizes {
                debug_struct.field("kmip_allowed_aes_key_sizes", wl);
            }
        }

        if self.start_socket_server {
            debug_struct
                .field("socket_server_hostname", &self.socket_server_hostname)
                .field("socket_server_port", &self.socket_server_port);
        } else {
            debug_struct.field("socket_server", &"disabled");
        }

        if let Some(ref tls) = self.tls_params {
            debug_struct.field("tls_params", tls);
        }

        if self.api_token_id.is_some() {
            debug_struct.field("api_token_id", &self.api_token_id);
        }

        if let Some(ref dke_url) = self.ms_dke_service_url {
            debug_struct.field("ms_dke_service_url", dke_url);
        }

        if self.google_cse.enable {
            debug_struct
                .field("google_cse_enable", &self.google_cse.enable)
                .field(
                    "google_cse_disable_tokens_validation",
                    &self.google_cse.disable_tokens_validation,
                )
                .field(
                    "google_cse_incoming_url_whitelist",
                    &self.google_cse.incoming_url_whitelist,
                )
                .field(
                    "google_cse_migration_key",
                    &self
                        .google_cse
                        .migration_key
                        .as_ref()
                        .map(|_| "[PEM key provided]"),
                )
                .field(
                    "google_cse_privileged_users",
                    &self.google_cse.privileged_users,
                );
        } else {
            debug_struct.field("google_cse_enable", &self.google_cse.enable);
        }

        if let Some(aws_xks_params) = &self.aws_xks_params {
            debug_struct
                .field("aws_xks_params", &"configured")
                .field("aws_xks_region", &aws_xks_params.region)
                .field("aws_xks_service", &aws_xks_params.service)
                .field(
                    "aws_xks_sigv4_access_key_id",
                    &aws_xks_params.sigv4_access_key_id,
                );
        } else {
            debug_struct.field("aws_xks_params", &"not configured");
        }

        // Azure EKM configuration
        if self.azure_ekm.enable {
            debug_struct
                .field("azure_ekm_enable", &self.azure_ekm.enable)
                .field("azure_ekm_path_prefix", &self.azure_ekm.path_prefix)
                .field(
                    "azure_ekm_disable_client_auth",
                    &self.azure_ekm.disable_client_auth,
                )
                .field("azure_ekm_proxy_vendor", &self.azure_ekm.proxy_vendor)
                .field("azure_ekm_proxy_name", &self.azure_ekm.proxy_name)
                .field("azure_ekm_ekm_vendor", &self.azure_ekm.ekm_vendor)
                .field("azure_ekm_ekm_product", &self.azure_ekm.ekm_product);
        } else {
            debug_struct.field("azure_ekm_enable", &self.azure_ekm.enable);
        }

        if self.hsm_instances.is_empty() {
            debug_struct.field("hsm_instances", &"no HSM configured");
        } else {
            for inst in &self.hsm_instances {
                debug_struct
                    .field(&format!("[{}] model", inst.prefix), &inst.model)
                    .field(&format!("[{}] admin", inst.prefix), &inst.admin);
                for (slot, password) in &inst.slot_passwords {
                    let masked = if password.is_some() {
                        "***"
                    } else {
                        "<NO_LOGIN>"
                    };
                    debug_struct.field(&format!("[{}] slot_{slot}", inst.prefix), &masked);
                }
            }
        }

        if self.key_wrapping_key.is_some() {
            debug_struct.field("key_wrapping_key", &"[configured]");
        }
        if self.previous_key_wrapping_key.is_some() {
            debug_struct.field("previous_key_wrapping_key", &"[configured]");
        }
        if self.hsm_transport_key.is_some() {
            debug_struct.field("hsm_transport_key", &"[configured]");
        }
        if let Some(a) = &self.key_wrapping_algorithm {
            debug_struct.field("key_wrapping_algorithm", a);
        }

        if let Some(ref proxy) = self.proxy_params {
            debug_struct.field("proxy_params", proxy);
        }

        if let Some(ref public_url) = self.kms_public_url {
            debug_struct.field("kms_public_url", public_url);
        }

        debug_struct.field(
            "kms_url",
            &format!(
                "http{}://{}:{}",
                if self.tls_params.is_some() { "s" } else { "" },
                self.http_hostname,
                self.http_port
            ),
        );

        if !self.crypto_officer.users.is_empty() {
            debug_struct.field("crypto_officer_users", &self.crypto_officer.users);
        }

        // Mask the session salt for security (it's a secret)
        if self.ui.session_salt.is_some() {
            debug_struct.field("ui_session_salt", &"***");
        }

        // if one of these UI fields is some, add debug information
        if self.ui.oidc_auth.client_id.is_some()
            || self.ui.oidc_auth.client_secret.is_some()
            || self.ui.oidc_auth.issuer_url.is_some()
            || self.ui.oidc_auth.logout_url.is_some()
        {
            debug_struct.field("ui_oidc_auth", &self.ui.oidc_auth);
        }

        debug_struct.field("ui_index_html_folder", &self.ui.index_html_folder);
        debug_struct.field("ui_enable", &self.ui.enable);
        debug_struct.field("rate_limit_per_second", &self.rate_limit_per_second);
        debug_struct.field("unauthenticated_bind", &self.unauthenticated_bind);
        debug_struct.field("http_workers", &self.http_workers);
        debug_struct.field("cors_allowed_origins", &self.cors_allowed_origins);
        debug_struct.field("max_locate_items", &self.max_locate_items);
        debug_struct.field(
            "auto_rotation_check_interval_secs",
            &self.auto_rotation_check_interval_secs,
        );
        debug_struct.field(
            "metrics_count_interval_secs",
            &self.metrics_count_interval_secs,
        );
        debug_struct.field(
            "expiry_alert_check_interval_secs",
            &self.expiry_alert_check_interval_secs,
        );
        debug_struct.field("expiry_alert_horizon_days", &self.expiry_alert_horizon_days);
        debug_struct.field("keyset_warn_depth", &self.keyset_warn_depth);
        if self.jwks_endpoint.enabled {
            debug_struct
                .field("jwks_endpoint_enabled", &self.jwks_endpoint.enabled)
                .field("jwks_endpoint_max_keys", &self.jwks_endpoint.max_keys)
                .field("jwks_endpoint_auto_tag", &self.jwks_endpoint.auto_tag);
        } else {
            debug_struct.field("jwks_endpoint_enabled", &self.jwks_endpoint.enabled);
        }
        debug_struct.field("audit_backend", &self.audit_backend);
        debug_struct.field("audit_channel_capacity", &self.audit_channel_capacity);
        debug_struct.field("audit_trusted_proxy_cidrs", &self.audit_trusted_proxy_cidrs);
        debug_struct.field("audit_failure_mode", &self.audit_failure_mode);
        debug_struct.field("audit_max_backlog", &self.audit_max_backlog);
        debug_struct.field("audit_checkpoint", &self.audit_checkpoint);
        debug_struct.field("events_enabled", &self.events.is_some());

        // Vault API fields
        debug_struct.field("vault_api_enabled", &self.vault.api_enabled);
        if self.vault.api_enabled {
            debug_struct
                .field("vault_auth_verifier_url", &self.vault.auth_verifier_url)
                .field(
                    "vault_auth_verifier_ca_cert",
                    &self.vault.auth_verifier_ca_cert,
                )
                .field(
                    "vault_auth_verifier_accept_invalid_certs",
                    &self.vault.auth_verifier_accept_invalid_certs,
                )
                .field("vault_transit_mount", &self.vault.transit_mount)
                .field("vault_pki_mount", &self.vault.pki_mount)
                .field("vault_pki_ca_key_label", &self.vault.pki_ca_key_label)
                .field(
                    "vault_pki_mounts",
                    &self
                        .vault
                        .pki_mounts
                        .iter()
                        .map(|m| (&m.name, &m.ca_key_label))
                        .collect::<Vec<_>>(),
                )
                .field(
                    "vault_token_cache_ttl_secs",
                    &self.vault.token_cache_ttl_secs,
                );
        }

        // KV v2-compatible secret store fields
        debug_struct.field("kv_enabled", &self.kv.enabled);
        if self.kv.enabled {
            debug_struct.field("kv_mount", &self.kv.mount);
            debug_struct.field(
                "kv_ttl_check_interval_secs",
                &self.kv.ttl_check_interval_secs,
            );
        }

        if let Some(ref auth_verifier) = self.auth_verifier_config
            && auth_verifier.is_enabled()
        {
            debug_struct.field("auth_verifier_url", &auth_verifier.auth_verifier_url);
        }

        debug_struct.field(
            "ceremony_keys",
            &self.ceremony_keys.as_ref().map(|_| "<configured>"),
        );
        debug_struct.field("opa_params", &self.opa_params);
        debug_struct.field("ceremony_key_id", &self.ceremony_key_id);

        debug_struct.field("crl_default_validity_days", &self.crl_default_validity_days);
        if self.crl_refresh_check_hours > 0 {
            debug_struct.field("crl_refresh_check_hours", &self.crl_refresh_check_hours);
            debug_struct.field("crl_refresh_overlap_hours", &self.crl_refresh_overlap_hours);
            debug_struct.field(
                "crl_revocation_check_minutes",
                &self.crl_revocation_check_minutes,
            );
        }

        debug_struct.finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::{
        AuditBackendParams, BlockCipherMode, CertTemplate, CryptographicAlgorithm,
        HashingAlgorithm, OpaMode, PaddingMethod, ServerParams,
        default_crl_revocation_check_minutes, derive_ceremony_keys, ensure_providers_have_audience,
        issuers_without_audience, normalized_pg_authority, parse_hsm_transport_key,
        parse_kek_wrapping_algorithm, parse_previous_kek, resolve_kv_mount, resolve_opa_params,
    };
    use crate::{
        config::{
            ClapConfig, HttpConfig, IdpAuthConfig, IdpConfig, OpaConfig, command_line::MainDBConfig,
        },
        tests::test_utils::https_clap_config,
    };

    fn provider(issuer: &str, audience: Option<&str>) -> IdpConfig {
        IdpConfig {
            jwt_issuer_uri: issuer.to_owned(),
            jwks_uri: None,
            jwt_audience: audience.map(|a| vec![a.to_owned()]),
            trust_authorization_claims: false,
        }
    }

    #[test]
    fn providers_without_audience_are_reported() {
        let providers = [
            provider("https://with", Some("kms")),
            provider("https://without", None),
        ];
        assert_eq!(
            issuers_without_audience(Some(&providers)).collect::<Vec<_>>(),
            ["https://without"]
        );
        assert_eq!(issuers_without_audience(None).count(), 0);
    }

    /// `--jwt-svid-auth` is global, so a single provider without an audience would let
    /// SVIDs minted for other services through: startup must be refused and name the issuer.
    #[test]
    fn jwt_svid_auth_requires_audience_on_every_provider() {
        let providers = [
            provider("https://with-aud.example.org", Some("cosmian-kms")),
            provider("https://no-aud.example.org", None),
        ];
        let error = ensure_providers_have_audience("jwt_svid_auth", Some(&providers))
            .expect_err("provider without audience must be refused");
        assert!(error.to_string().contains("https://no-aud.example.org"));

        ensure_providers_have_audience("jwt_svid_auth", Some(&providers[..1]))
            .expect("all providers have an audience");
        ensure_providers_have_audience("jwt_svid_auth", None)
            .expect_err("jwt_svid_auth without any provider must be refused");
    }

    /// `minimal_config` with the given `[idp_auth]` providers and flags.
    fn idp_config(
        tmp_dir: &TempDir,
        providers: Option<&[&str]>,
        jwt_svid_auth: bool,
        jwt_subject_auth: bool,
    ) -> ClapConfig {
        ClapConfig {
            idp_auth: IdpAuthConfig {
                jwt_auth_provider: providers
                    .map(|providers| providers.iter().map(|p| (*p).to_owned()).collect()),
                jwt_svid_auth,
                trust_authorization_claims: None,
                subject_auth: jwt_subject_auth,
            },
            ..minimal_config(tmp_dir)
        }
    }

    const WITH_AUD: &str = "https://k8s.example.org,https://k8s.example.org/jwks,cosmian-kms";
    const NO_AUD: &str = "https://no-aud.example.org,https://no-aud.example.org/jwks";

    /// `--jwt-subject-auth` starts when every provider has an audience and is carried to the
    /// runtime parameters.
    #[test]
    fn jwt_subject_auth_starts_when_every_provider_has_an_audience() {
        let tmp = TempDir::new().unwrap();
        let params =
            ServerParams::try_from(idp_config(&tmp, Some(&[WITH_AUD]), false, true)).unwrap();
        assert!(params.jwt_subject_auth.any);
        assert!(!params.jwt_subject_auth.spiffe);
    }

    /// `--jwt-subject-auth` refuses to start with a provider without audience, naming it and
    /// the flag, or without any provider; with both flags one refusal is enough.
    #[test]
    fn jwt_subject_auth_requires_audience_on_every_provider() {
        let tmp = TempDir::new().unwrap();
        let error =
            ServerParams::try_from(idp_config(&tmp, Some(&[WITH_AUD, NO_AUD]), false, true))
                .expect_err("provider without audience must be refused");
        let message = error.to_string();
        assert!(message.contains("https://no-aud.example.org"), "{message}");
        assert!(message.contains("jwt_subject_auth"), "{message}");

        let error = ServerParams::try_from(idp_config(&tmp, None, false, true))
            .expect_err("jwt_subject_auth without any provider must be refused");
        assert!(error.to_string().contains("jwt_subject_auth"), "{error}");

        let error = ServerParams::try_from(idp_config(&tmp, Some(&[NO_AUD]), true, true))
            .expect_err("both flags without audience must be refused");
        assert!(error.to_string().contains("jwt_svid_auth"), "{error}");
    }

    /// Subjects are unique per issuer only: two providers sharing an issuer would merge the
    /// workloads of two clusters into the same KMS users, so `--jwt-subject-auth` refuses it.
    #[test]
    fn jwt_subject_auth_requires_distinct_issuers() {
        const SAME_ISSUER_OTHER_JWKS: &str =
            "https://k8s.example.org,https://other-cluster.example.org/jwks,cosmian-kms";
        const OTHER_ISSUER: &str = "https://oidc.example.org,,cosmian-kms";
        let tmp = TempDir::new().unwrap();
        let providers = [OTHER_ISSUER, WITH_AUD, SAME_ISSUER_OTHER_JWKS];
        let error = ServerParams::try_from(idp_config(&tmp, Some(&providers), false, true))
            .expect_err("two providers with the same issuer must be refused");
        assert!(
            error
                .to_string()
                .contains("issuer `https://k8s.example.org` is configured twice"),
            "{error}"
        );

        // Without the flag, the same providers still start (identities are email-based).
        ServerParams::try_from(idp_config(
            &tmp,
            Some(&[WITH_AUD, SAME_ISSUER_OTHER_JWKS]),
            false,
            false,
        ))
        .expect("unchanged without --jwt-subject-auth");
    }

    /// Flag off: a provider without audience still starts (warning only, unchanged).
    #[test]
    fn provider_without_audience_starts_without_subject_flags() {
        let tmp = TempDir::new().unwrap();
        let params =
            ServerParams::try_from(idp_config(&tmp, Some(&[NO_AUD]), false, false)).unwrap();
        assert!(!params.jwt_subject_auth.any);
    }

    /// Build a minimal [`ClapConfig`] that uses a `SQLite` database in `tmp_dir`.
    fn minimal_config(tmp_dir: &TempDir) -> ClapConfig {
        ClapConfig {
            db: MainDBConfig {
                sqlite_path: tmp_dir.path().to_path_buf(),
                ..MainDBConfig::default()
            },
            http: HttpConfig {
                cors_allowed_origins: None,
                ..HttpConfig::default()
            },
            ..ClapConfig::default()
        }
    }

    /// `SQLite` cannot replicate across regions: a follower on it is refused at startup.
    #[test]
    fn follower_region_role_rejected_on_sqlite() {
        let tmp = TempDir::new().unwrap();
        let mut conf = minimal_config(&tmp);
        conf.region_role = crate::config::RegionRole::Follower;
        let err = ServerParams::try_from(conf).expect_err("a follower on SQLite must be refused");
        assert!(
            err.to_string()
                .contains("region_role = follower requires a multi-region database"),
            "{err}"
        );
    }

    /// Unset `crl_revocation_check_minutes` turns the revocation check on only when another
    /// region can write to the database: a single-region server keeps its startup run and hourly
    /// schedule (value 0), a region with a `region_id` checks every 5 minutes.
    #[test]
    fn crl_revocation_check_defaults_to_multi_region_only() {
        let tmp = TempDir::new().expect("temp dir");
        let single = ServerParams::try_from(minimal_config(&tmp)).expect("single region starts");
        assert_eq!(single.crl_revocation_check_minutes, 0);

        let mut conf = minimal_config(&tmp);
        conf.region_id = Some("eu-west".to_owned());
        let multi = ServerParams::try_from(conf).expect("leader with region_id starts");
        assert_eq!(multi.crl_revocation_check_minutes, 5);

        // A follower region is multi-region even without `region_id` (it needs a replicated
        // database, so it is checked on the resolver directly).
        assert_eq!(
            default_crl_revocation_check_minutes(crate::config::RegionRole::Follower, false),
            5
        );
        assert_eq!(
            default_crl_revocation_check_minutes(crate::config::RegionRole::Leader, false),
            0
        );
        assert_eq!(
            default_crl_revocation_check_minutes(crate::config::RegionRole::Leader, true),
            5
        );
    }

    /// An explicit `crl_revocation_check_minutes` wins over the default, in both directions:
    /// a single-region server can opt in, a multi-region one can opt out with 0, and the upper
    /// bound 1440 is kept as given.
    #[test]
    fn crl_revocation_check_explicit_value_is_kept() {
        let tmp = TempDir::new().expect("temp dir");
        for (region_id, configured) in [
            (None, 7),
            (None, 1440),
            (Some("eu-west"), 0),
            (Some("eu-west"), 30),
        ] {
            let mut conf = minimal_config(&tmp);
            conf.region_id = region_id.map(str::to_owned);
            conf.crl.crl_revocation_check_minutes = Some(configured);
            let params = ServerParams::try_from(conf).expect("server starts");
            assert_eq!(
                params.crl_revocation_check_minutes, configured,
                "region_id {region_id:?}"
            );
        }
    }

    /// `cmc_enabled = true` needs the issuing CA and an existing issuance template: an absent
    /// or empty `cmc_ca_uid`, an absent `cmc_template` or one naming no section is refused.
    #[test]
    fn cmc_enabled_requires_a_ca_uid_and_a_template() {
        let cmc_conf = |tmp: &TempDir, ca_uid: Option<String>, template: Option<&str>| {
            let mut conf = minimal_config(tmp);
            conf.templates.insert(
                "cmc".to_owned(),
                CertTemplate {
                    allow_any_identity: true,
                    ..CertTemplate::default()
                },
            );
            conf.cmc = crate::config::CmcConfig {
                enabled: true,
                ca_uid,
                template: template.map(str::to_owned),
            };
            conf
        };
        for (ca_uid, template, expected) in [
            (None, Some("cmc"), "cmc_enabled = true requires cmc_ca_uid"),
            (
                Some(String::new()),
                Some("cmc"),
                "cmc_enabled = true requires cmc_ca_uid",
            ),
            (
                Some("ca".to_owned()),
                None,
                "cmc_enabled = true requires cmc_template",
            ),
            (
                Some("ca".to_owned()),
                Some("other"),
                "cmc_template = \"other\" does not match any [templates.other] section",
            ),
            (
                Some("ca".to_owned()),
                Some(""),
                "cmc_template = \"\" does not match any [templates.] section",
            ),
            (
                Some("ca".to_owned()),
                Some("CMC"),
                "cmc_template = \"CMC\" does not match any [templates.CMC] section",
            ),
        ] {
            let tmp = TempDir::new().unwrap();
            let err = ServerParams::try_from(cmc_conf(&tmp, ca_uid, template))
                .expect_err("an incomplete CMC configuration must be refused");
            assert!(err.to_string().contains(expected), "{err}");
        }
        let tmp = TempDir::new().unwrap();
        let params = ServerParams::try_from(cmc_conf(&tmp, Some("ca".to_owned()), Some("cmc")))
            .expect("a CA uid and a template are enough");
        assert!(params.cmc.enabled);
        assert_eq!(params.cmc.ca_uid.as_deref(), Some("ca"));
        assert_eq!(
            params.cmc.template.map(|template| template.name).as_deref(),
            Some("cmc")
        );
    }

    /// When `kms_public_url` is set and `cors_allowed_origins` is absent, the
    /// resolved `ServerParams::cors_allowed_origins` must include `kms_public_url`.
    #[test]
    fn cors_includes_public_url_when_not_explicitly_configured() {
        let tmp = TempDir::new().unwrap();
        let mut conf = minimal_config(&tmp);
        conf.kms_public_url = Some("https://kms.example.com".to_owned());

        let params = super::ServerParams::try_from(conf).unwrap();

        assert!(
            params
                .cors_allowed_origins
                .contains(&"https://kms.example.com".to_owned()),
            "cors_allowed_origins should contain kms_public_url when not explicitly set; got: {:?}",
            params.cors_allowed_origins
        );
    }

    /// When `cors_allowed_origins` is explicitly set, `kms_public_url` must
    /// **not** be injected — the explicit list is used verbatim.
    #[test]
    fn cors_explicit_list_not_augmented_with_public_url() {
        let tmp = TempDir::new().unwrap();
        let mut conf = minimal_config(&tmp);
        conf.kms_public_url = Some("https://kms.example.com".to_owned());
        conf.http.cors_allowed_origins = Some(vec!["https://explicit.example.com".to_owned()]);

        let params = super::ServerParams::try_from(conf).unwrap();

        assert_eq!(
            params.cors_allowed_origins,
            vec!["https://explicit.example.com".to_owned()],
            "explicit cors_allowed_origins must be used verbatim; kms_public_url must not be appended"
        );
    }

    /// When `kms_public_url` is absent and `cors_allowed_origins` is unset, the
    /// defaults must be the standard loopback origins only (no phantom entry).
    #[test]
    fn cors_defaults_when_no_public_url() {
        let tmp = TempDir::new().unwrap();
        let conf = minimal_config(&tmp);

        let params = super::ServerParams::try_from(conf).unwrap();

        // No kms_public_url → defaults should not contain any non-loopback origin.
        for origin in &params.cors_allowed_origins {
            assert!(
                origin.contains("localhost")
                    || origin.contains("127.0.0.1")
                    || origin.contains("0.0.0.0")
                    || origin.contains("[::1]")
                    || origin.contains("[::]"),
                "default cors_allowed_origins should only contain loopback addresses; found unexpected: {origin}"
            );
        }
    }

    /// `kms_public_url` that already appears in the explicit list must not be
    /// duplicated (dedup guard inside the `unwrap_or_else` closure).
    #[test]
    fn cors_public_url_not_duplicated_in_defaults() {
        let tmp = TempDir::new().unwrap();
        let mut conf = minimal_config(&tmp);
        conf.kms_public_url = Some("https://kms.example.com".to_owned());
        // Do NOT set cors_allowed_origins — rely on the auto-default path

        let params = super::ServerParams::try_from(conf).unwrap();

        let count = params
            .cors_allowed_origins
            .iter()
            .filter(|o| o.as_str() == "https://kms.example.com")
            .count();
        assert_eq!(
            count, 1,
            "kms_public_url must appear exactly once; got: {:?}",
            params.cors_allowed_origins
        );
    }

    /// `max_size_bytes = 0` is a configuration mistake (it would mean either
    /// "unlimited" or "block everything", ambiguously), so it must be rejected
    /// at config/parameter construction time rather than silently accepted —
    /// even when audit logging itself is disabled.
    #[test]
    fn audit_file_max_size_bytes_zero_is_rejected() {
        let mut conf = https_clap_config();
        conf.audit.file.audit_file_max_size_bytes = Some(0);

        let err = ServerParams::try_from(conf).expect_err("max_size_bytes = 0 must be rejected");
        assert!(
            err.to_string()
                .contains("audit_file_max_size_bytes must be greater than 0"),
            "unexpected error message: {err}"
        );
    }

    /// `None` (unset) and any positive value must both build successfully and resolve to
    /// the file backend when audit logging is enabled with no `--audit-postgres-url`.
    #[test]
    fn audit_file_max_size_bytes_none_or_positive_is_accepted() {
        let mut conf = https_clap_config();
        conf.audit.audit_enable = true;
        conf.audit.audit_channel_capacity = 16;
        conf.audit.audit_max_backlog = 8;
        conf.audit.file.audit_file_max_size_bytes = None;
        let params = ServerParams::try_from(conf).expect("None must be accepted");
        assert!(matches!(
            params.audit_backend,
            Some(AuditBackendParams::File {
                max_size_bytes: None,
                ..
            })
        ));

        let mut conf = https_clap_config();
        conf.audit.audit_enable = true;
        conf.audit.audit_channel_capacity = 16;
        conf.audit.audit_max_backlog = 8;
        conf.audit.file.audit_file_max_size_bytes = Some(1_073_741_824);
        let params = ServerParams::try_from(conf).expect("a positive value must be accepted");
        assert!(matches!(
            params.audit_backend,
            Some(AuditBackendParams::File {
                max_size_bytes: Some(1_073_741_824),
                ..
            })
        ));
    }

    /// `--audit-postgres-url` selects the `PostgreSQL` backend and requires an explicit
    /// `--audit-instance-id` — there is no hostname-based default.
    #[test]
    fn audit_postgres_requires_instance_id() {
        let mut conf = https_clap_config();
        conf.audit.audit_enable = true;
        conf.audit.postgres.audit_postgres_url =
            Some("postgresql://user:pass@localhost/audit_db".to_owned());

        let err = ServerParams::try_from(conf).expect_err("missing instance_id must be rejected");
        assert!(
            err.to_string().contains("--audit-instance-id is required"),
            "unexpected error message: {err}"
        );
    }

    /// A valid `--audit-postgres-url` + `--audit-instance-id` resolves to the `PostgreSQL`
    /// backend, distinct from the main `SQLite` test database (no collision guard fires).
    #[test]
    fn audit_postgres_resolves_with_instance_id() {
        let mut conf = https_clap_config();
        conf.audit.audit_enable = true;
        conf.audit.audit_channel_capacity = 16;
        conf.audit.audit_max_backlog = 8;
        conf.audit.postgres.audit_postgres_url =
            Some("postgresql://user:pass@localhost/audit_db".to_owned());
        conf.audit.postgres.audit_instance_id = Some("kms-test-1".to_owned());

        let params = ServerParams::try_from(conf).expect("must resolve successfully");
        assert!(matches!(
            params.audit_backend,
            Some(AuditBackendParams::Postgres { instance_id, .. }) if instance_id == "kms-test-1"
        ));
    }

    /// The audit `PostgreSQL` URL must not target the same database as the main
    /// object-storage database — sharing one would let the KMS's own object-store role
    /// bypass the audit database's append-only grants.
    #[test]
    fn audit_postgres_rejects_same_database_as_main_db() {
        let mut conf = https_clap_config();
        conf.db.database_type = Some("postgresql".to_owned());
        conf.db.database_url = Some("postgresql://user:pass@localhost:5432/main_db".to_owned());
        conf.audit.audit_enable = true;
        conf.audit.postgres.audit_postgres_url =
            Some("postgresql://other:creds@localhost:5432/main_db?sslmode=require".to_owned());
        conf.audit.postgres.audit_instance_id = Some("kms-test-1".to_owned());

        let err =
            ServerParams::try_from(conf).expect_err("same-database audit URL must be rejected");
        assert!(
            err.to_string()
                .contains("must be a different database than the main object-storage database"),
            "unexpected error message: {err}"
        );
    }

    fn audit_conf() -> ClapConfig {
        let mut conf = https_clap_config();
        conf.audit.audit_enable = true;
        conf.audit.audit_channel_capacity = 16;
        conf.audit.audit_max_backlog = 8;
        conf
    }

    #[test]
    fn audit_max_backlog_must_be_within_channel_capacity() {
        let mut conf = audit_conf();
        conf.audit.audit_max_backlog = 17;
        let err = ServerParams::try_from(conf).expect_err("must be rejected");
        assert!(err.to_string().contains("--audit-max-backlog"), "{err}");
    }

    #[test]
    fn audit_max_backlog_zero_defaults_to_channel_capacity() {
        let mut conf = audit_conf();
        conf.audit.audit_max_backlog = 0;
        let params = ServerParams::try_from(conf).expect("small capacity must still start");
        assert_eq!(params.audit_max_backlog, 16);
    }

    #[test]
    fn audit_checkpoint_settings_are_validated() {
        let mut conf = audit_conf();
        conf.audit.checkpoint.audit_tsa_url = Some("http://tsa.example".to_owned());
        let err = ServerParams::try_from(conf).expect_err("TSA URL without key");
        assert!(
            err.to_string().contains("requires --audit-signing-key"),
            "{err}"
        );

        let mut conf = audit_conf();
        conf.audit.checkpoint.audit_signing_key = Some("audit-key".to_owned());
        conf.audit.checkpoint.audit_tsa_url = Some("ftp://tsa.example".to_owned());
        let err = ServerParams::try_from(conf).expect_err("ftp TSA URL");
        assert!(err.to_string().contains("http:// or https://"), "{err}");

        let mut conf = audit_conf();
        conf.audit.checkpoint.audit_signing_key = Some("audit-key".to_owned());
        conf.audit.checkpoint.audit_tsa_url = Some("https://user:pw@tsa.example/ts".to_owned());
        let err = ServerParams::try_from(conf).expect_err("TSA URL with credentials");
        assert!(err.to_string().contains("credentials"), "{err}");

        for set in [
            |c: &mut ClapConfig| c.audit.audit_fail_closed = true,
            |c: &mut ClapConfig| c.audit.checkpoint.audit_signing_key = Some("k".to_owned()),
        ] {
            let mut conf = audit_conf();
            conf.audit.audit_enable = false;
            set(&mut conf);
            let err = ServerParams::try_from(conf).expect_err("inert without --audit-enable");
            assert!(err.to_string().contains("require"), "{err}");
        }

        let mut conf = audit_conf();
        conf.audit.checkpoint.audit_signing_key = Some("audit-key".to_owned());
        conf.audit.checkpoint.audit_checkpoint_events = 0;
        ServerParams::try_from(conf).unwrap_err();

        let mut conf = audit_conf();
        conf.audit.checkpoint.audit_signing_key = Some("audit-key".to_owned());
        let params = ServerParams::try_from(conf).expect("valid checkpoint settings");
        let checkpoint = params.audit_checkpoint.expect("checkpoints enabled");
        assert_eq!(checkpoint.every, std::time::Duration::from_secs(300));
        assert_eq!(checkpoint.every_events, 1000);
    }

    #[test]
    fn normalized_authority_ignores_credentials() {
        assert_eq!(
            normalized_pg_authority("postgresql://u:p@host:5432/db"),
            normalized_pg_authority("postgresql://other:pw@host:5432/db")
        );
    }

    #[test]
    fn normalized_authority_ignores_query_params() {
        assert_eq!(
            normalized_pg_authority("postgresql://u:p@host:5432/db?sslmode=require"),
            normalized_pg_authority("postgresql://u:p@host:5432/db")
        );
    }

    #[test]
    fn normalized_authority_differs_on_database_name() {
        assert_ne!(
            normalized_pg_authority("postgresql://u:p@host:5432/db_audit"),
            normalized_pg_authority("postgresql://u:p@host:5432/db_objects")
        );
    }

    /// An empty `kv_mount` (what a TOML generated from `Default` holds) falls back to `kv`.
    #[test]
    fn kv_mount_empty_defaults_to_kv() {
        assert_eq!(
            resolve_kv_mount(true, "", "transit", "pki").unwrap(),
            "kv".to_owned()
        );
        assert_eq!(
            resolve_kv_mount(false, " / ", "transit", "pki").unwrap(),
            "kv".to_owned()
        );
    }

    /// Surrounding slashes are tolerated; a custom mount name is kept.
    #[test]
    fn kv_mount_is_normalized() {
        assert_eq!(
            resolve_kv_mount(true, "/secret/", "transit", "pki").unwrap(),
            "secret".to_owned()
        );
    }

    /// A mount equal to the configured Transit or PKI mount is refused at startup. Other scope
    /// names are accepted: the KV scopes only claim their own `data/`/`metadata/` routes.
    #[test]
    fn kv_mount_rejects_collisions_when_enabled() {
        for reserved in ["transit", "custom-pki"] {
            let err = resolve_kv_mount(true, reserved, "transit", "custom-pki")
                .expect_err("colliding mount must be rejected");
            assert!(err.to_string().contains("collides"), "{err}");
        }
        for other_scope in ["health", "crypto", "access"] {
            resolve_kv_mount(true, other_scope, "transit", "custom-pki")
                .expect("another scope's name is a valid mount");
        }
        resolve_kv_mount(true, "a/b", "transit", "pki").expect_err("nested mount must be rejected");
    }

    #[test]
    fn kv_mount_default_rejects_transit_and_pki_collisions() {
        for (input, transit, pki) in [("", "kv", "pki"), (" / ", "transit", "kv")] {
            let error = resolve_kv_mount(true, input, transit, pki)
                .expect_err("the default KV mount must not shadow another scope");
            assert!(error.to_string().contains("collides"), "{error}");
            assert_eq!(resolve_kv_mount(false, input, transit, pki).unwrap(), "kv");
        }
    }

    /// A disabled KV store must never prevent startup because of its mount name.
    #[test]
    fn kv_mount_collisions_are_ignored_when_disabled() {
        assert_eq!(
            resolve_kv_mount(false, "transit", "transit", "pki").unwrap(),
            "transit".to_owned()
        );
    }

    #[test]
    fn parse_kek_wrapping_algorithm_values() {
        let kek = Some("hsm::0::kek");
        for (value, mode) in [
            ("aes-gcm", BlockCipherMode::GCM),
            ("aes-key-wrap", BlockCipherMode::NISTKeyWrap),
            ("aes-key-wrap-padding", BlockCipherMode::AESKeyWrapPadding),
        ] {
            let p = parse_kek_wrapping_algorithm(Some(value), kek)
                .expect("a supported algorithm parses")
                .expect("a configured algorithm yields parameters");
            assert_eq!(p.cryptographic_algorithm, Some(CryptographicAlgorithm::AES));
            assert_eq!(p.block_cipher_mode, Some(mode), "{value}");
        }
        let p = parse_kek_wrapping_algorithm(Some("rsa-oaep"), kek)
            .expect("rsa-oaep parses")
            .expect("rsa-oaep yields parameters");
        assert_eq!(p.cryptographic_algorithm, Some(CryptographicAlgorithm::RSA));
        assert_eq!(p.padding_method, Some(PaddingMethod::OAEP));
        let p = parse_kek_wrapping_algorithm(Some("rsa-aes-key-wrap"), kek)
            .expect("rsa-aes-key-wrap parses")
            .expect("rsa-aes-key-wrap yields parameters");
        assert_eq!(p.cryptographic_algorithm, Some(CryptographicAlgorithm::RSA));
        assert_eq!(p.padding_method, Some(PaddingMethod::None));
        assert_eq!(p.hashing_algorithm, Some(HashingAlgorithm::SHA256));
        let p = parse_kek_wrapping_algorithm(Some("ecdh-aes-key-wrap"), kek)
            .expect("ecdh-aes-key-wrap parses")
            .expect("ecdh-aes-key-wrap yields parameters");
        assert_eq!(
            p.cryptographic_algorithm,
            Some(CryptographicAlgorithm::ECDH)
        );
        assert_eq!(p.hashing_algorithm, Some(HashingAlgorithm::SHA256));
        assert!(
            parse_kek_wrapping_algorithm(None, None)
                .expect("an unset algorithm is valid")
                .is_none()
        );

        let err = parse_kek_wrapping_algorithm(Some("aes-ctr"), kek)
            .expect_err("an unknown algorithm is rejected");
        assert!(
            err.to_string()
                .contains("invalid key_encryption_key_wrapping_algorithm: aes-ctr")
        );
        let err = parse_kek_wrapping_algorithm(Some("aes-gcm"), None)
            .expect_err("an algorithm without a KEK is rejected");
        assert!(err.to_string().contains("requires key_encryption_key"));
        let err = parse_kek_wrapping_algorithm(Some("ecdh-aes-key-wrap"), Some("kek"))
            .expect_err("ecdh-aes-key-wrap needs an HSM key");
        assert!(err.to_string().contains("requires an HSM EC P-384"));
    }

    #[test]
    fn parse_previous_kek_validation() {
        let err = parse_previous_kek(Some("a".into()), None).expect_err("needs a KEK");
        assert!(err.to_string().contains("requires key_encryption_key"));
        let err = parse_previous_kek(Some("a".into()), Some("a")).expect_err("must differ");
        assert!(err.to_string().contains("must differ"));
        assert_eq!(
            parse_previous_kek(Some("a".into()), Some("b")).expect("valid"),
            Some("a".to_owned())
        );
        assert_eq!(parse_previous_kek(None, Some("b")).expect("valid"), None);
    }

    #[test]
    fn parse_hsm_transport_key_validation() {
        let parse = |value: &str, kek| parse_hsm_transport_key(Some(value.to_owned()), kek);
        for (value, kek) in [
            ("hsm::0::c", None),
            ("kek", Some("kek")),
            ("kek_pk", Some("kek")),
            ("tk_v2,tk_cert", None),
        ] {
            parse(value, kek).expect_err(value);
        }
        assert_eq!(
            parse(" tk_cert ", Some("kek")).expect("valid"),
            Some("tk_cert".to_owned())
        );
        assert_eq!(parse("  ", Some("kek")).expect("valid"), None);
        assert_eq!(
            parse_hsm_transport_key(None, Some("kek")).expect("valid"),
            None
        );
    }

    /// A URL without an active mode must not start a server that silently skips OPA: the
    /// mode defaults to `disabled`, so this is the exact shape of a forgotten `opa_mode`.
    #[test]
    fn opa_url_with_disabled_mode_is_rejected() {
        let error = resolve_opa_params(opa(Some("http://127.0.0.1:8181"), "disabled", false))
            .expect_err("`opa_url` with `opa_mode = disabled` must be refused");
        let message = error.to_string();
        assert!(message.contains("--opa-url"), "{message}");
        assert!(message.contains("--opa-mode"), "{message}");

        let tmp = TempDir::new().unwrap();
        let mut conf = minimal_config(&tmp);
        conf.opa.opa_url = Some("http://127.0.0.1:8181".to_owned());
        // `opa_mode` keeps its default value: `disabled`.
        ServerParams::try_from(conf)
            .expect_err("startup must refuse `opa_url` without an active `opa_mode`");
    }

    /// The other half of the contract: an active mode needs a URL, an unknown mode is refused,
    /// and the valid combinations resolve unchanged.
    #[test]
    fn opa_params_resolve_valid_combinations_only() {
        assert!(
            resolve_opa_params(opa(None, "disabled", false))
                .expect("no URL and disabled is the default")
                .is_none()
        );
        resolve_opa_params(opa(None, "enforcing", false))
            .expect_err("an active mode requires a URL");
        resolve_opa_params(opa(Some("http://127.0.0.1:8181"), "permissive", false))
            .expect_err("an unknown mode is refused");

        for (raw_mode, mode) in [
            ("exclusive", OpaMode::Exclusive),
            ("Enforcing", OpaMode::Enforcing),
        ] {
            let params =
                resolve_opa_params(opa(Some("https://opa.example.org:8181"), raw_mode, false))
                    .expect("an active mode with a URL is valid")
                    .expect("an active mode yields parameters");
            assert_eq!(params.mode, mode);
            assert_eq!(params.url, "https://opa.example.org:8181");
        }
    }

    /// The OPA URL must be a well-formed `http(s)` URL, and a rejected URL is never echoed in
    /// the error because it may embed credentials.
    #[test]
    fn opa_url_must_be_http_or_https() {
        for bad in [
            "",
            "localhost:8181",
            "ftp://opa.example.org",
            "opa.example.org",
        ] {
            resolve_opa_params(opa(Some(bad), "enforcing", true))
                .expect_err("a non-http(s) OPA URL must be refused");
        }
        let error = resolve_opa_params(opa(
            Some("ftp://user:hunter2@opa.example.org"),
            "enforcing",
            false,
        ))
        .expect_err("a non-http(s) OPA URL must be refused");
        assert!(
            !error.to_string().contains("hunter2"),
            "the error must not echo the URL credentials: {error}"
        );
    }

    fn opa(url: Option<&str>, mode: &str, allow_cleartext_http: bool) -> OpaConfig {
        OpaConfig {
            opa_url: url.map(str::to_owned),
            opa_allow_cleartext_http: allow_cleartext_http,
            opa_mode: mode.to_owned(),
        }
    }

    /// TM-S2-03: in `exclusive`/`enforcing` mode the OPA answer is the authorization decision,
    /// so cleartext `http://` beyond the loopback interface is refused unless explicitly
    /// allowed; loopback `http://` and any `https://` URL need no opt-in. The refusal never
    /// echoes URL credentials.
    #[test]
    fn opa_cleartext_url_beyond_loopback_needs_the_opt_in() {
        for remote in [
            "http://opa:8181",
            "http://10.0.0.5:8181",
            "http://[fd00::1]:8181",
            "http://kms:hunter2@opa.internal:8181",
        ] {
            let error = resolve_opa_params(opa(Some(remote), "enforcing", false))
                .expect_err("cleartext OPA beyond loopback must be refused");
            assert!(
                error.to_string().contains("--opa-allow-cleartext-http"),
                "{error}"
            );
            assert!(!error.to_string().contains("hunter2"), "{error}");
            resolve_opa_params(opa(Some(remote), "exclusive", true))
                .expect("the opt-in accepts a private-network OPA");
        }
        for local in [
            "http://localhost:8181",
            "http://LOCALHOST:8181",
            "http://127.0.0.1:8181",
            "http://127.1.2.3:8181",
            "http://[::1]:8181",
            "https://opa.example.org:8181",
        ] {
            resolve_opa_params(opa(Some(local), "enforcing", false))
                .expect("loopback http and https need no opt-in");
        }
    }

    /// `ceremony_key_id` is resolved from the object store after the database is initialised,
    /// so it alone must satisfy `crypto_officer_require_ceremony`: no `ceremony_secret` is
    /// needed and nothing is derived at startup. A regression refused to start in this setup,
    /// which made the documented `ceremony_key_id` bootstrap flow impossible.
    #[test]
    fn ceremony_key_id_alone_satisfies_require_ceremony() {
        let tmp = TempDir::new().unwrap();
        let mut conf = minimal_config(&tmp);
        conf.roles.crypto_officer_users = Some(vec![
            "co1@example.org".to_owned(),
            "co2@example.org".to_owned(),
            "co3@example.org".to_owned(),
        ]);
        conf.roles.crypto_officer_require_ceremony = true;
        conf.roles.ceremony_key_id = Some("ceremony-seal-2026".to_owned());

        let params = ServerParams::try_from(conf)
            .expect("`ceremony_key_id` must satisfy `require_ceremony` without `ceremony_secret`");
        assert!(params.ceremony_keys.is_none());
        assert_eq!(
            params.ceremony_key_id.as_deref(),
            Some("ceremony-seal-2026")
        );
    }

    /// The source of the ceremony sealing keys: the key id wins, a valid secret is derived,
    /// and a missing, malformed or wrong-length secret is refused without echoing it.
    #[test]
    fn ceremony_keys_come_from_key_id_or_a_valid_secret() {
        // `CeremonyKeys` holds secrets and has no `Debug`: report only whether keys were derived.
        fn derived(
            key_id: Option<&str>,
            secret: Option<&str>,
            required: bool,
        ) -> Result<bool, String> {
            derive_ceremony_keys(key_id, secret, required)
                .map(|keys| keys.is_some())
                .map_err(|e| e.to_string())
        }

        let secret = "11".repeat(32);

        assert_eq!(derived(Some("seal"), Some(&secret), true), Ok(false));
        assert_eq!(derived(None, None, false), Ok(false));
        assert_eq!(derived(None, Some(&secret), false), Ok(true));

        let missing = derived(None, None, true).expect_err("a required ceremony needs a source");
        assert!(missing.contains("ceremony_secret"), "{missing}");
        assert!(missing.contains("ceremony_key_id"), "{missing}");

        let not_hex = derived(None, Some("not-a-hex-secret"), false)
            .expect_err("a secret that is not hex is refused");
        assert!(!not_hex.contains("not-a-hex-secret"), "{not_hex}");
        derived(None, Some("abcd"), false).expect_err("a secret of the wrong length is refused");
    }
}

#[cfg(test)]
mod hsm_debug_tests {
    use std::collections::HashMap;

    use super::HsmInstanceParams;

    #[test]
    fn hsm_instance_params_debug_redacts_slot_passwords() {
        let params = HsmInstanceParams {
            model: "softhsm2".to_owned(),
            admin: vec!["admin".to_owned()],
            slot_passwords: HashMap::from([(1, Some("pin-secret".to_owned())), (2, None)]),
            prefix: "hsm::softhsm2".to_owned(),
        };
        let debug = format!("{params:?} {params:#?}");
        assert!(!debug.contains("pin-secret"), "{debug}");
        assert!(debug.contains("[****]"), "{debug}");
    }
}

#[cfg(test)]
mod kmip_policy_id_tests {
    use super::{parse_certify_default_ca_uid, parse_kmip_policy};
    use crate::config::ClapConfig;

    fn conf(policy_id: &str) -> ClapConfig {
        let mut conf = ClapConfig::default();
        conf.kmip_policy.policy_id = Some(policy_id.to_owned());
        conf
    }

    /// `PQC` selects the built-in post-quantum allowlists, whatever the case or padding.
    #[test]
    fn pqc_policy_id_is_normalized_and_selects_the_pqc_allowlists() {
        let (id, allowlists) = parse_kmip_policy(&conf(" pqc ")).unwrap();
        assert_eq!(id.as_deref(), Some("PQC"));
        assert_eq!(
            allowlists.aes_key_sizes,
            Some(vec![crate::config::AesKeySize::Aes256])
        );
    }

    /// An unknown policy id fails and names the valid values, including `PQC`.
    #[test]
    fn unknown_policy_id_is_rejected() {
        let err = parse_kmip_policy(&conf("POST-QUANTUM"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("DEFAULT, CUSTOM, PQC"), "{err}");
    }

    /// An empty or padded default CA UID would never match an object: refused at startup.
    #[test]
    fn certify_default_ca_uid_is_validated() {
        for invalid in ["", "   ", " ca", "ca ", "\tca"] {
            let err = parse_certify_default_ca_uid(Some(invalid.to_owned()))
                .expect_err(invalid)
                .to_string();
            assert!(err.contains("certify_default_ca_uid"), "{err}");
        }
        assert_eq!(
            parse_certify_default_ca_uid(Some("ca".to_owned())).expect("valid"),
            Some("ca".to_owned())
        );
        assert_eq!(parse_certify_default_ca_uid(None).expect("unset"), None);
    }
}
