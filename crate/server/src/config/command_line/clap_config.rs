use std::{collections::HashMap, fmt, io::Write as _, path::PathBuf};

use clap::{CommandFactory, Parser, ValueEnum};
use cosmian_kms_secret_backends::SecretBackendConfig;
use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::extra::tagging::VENDOR_ID_COSMIAN;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use super::{
    AuditConfig, AuthVerifierConfig, CmcConfig, CrlConfig, EstConfig, EventsConfig,
    GoogleCseConfig, HsmConfig, HttpConfig, IdpAuthConfig, JwksEndpointConfig, KmipPolicyConfig,
    MainDBConfig, OcspConfig, OpaConfig, RolesConfig, ScepConfig, TspConfig, WorkspaceConfig,
    kv_config::KvConfig,
    logging::LoggingConfig,
    ui_config::UiConfig,
    vault_config::{VaultConfig, VaultPkiConfig},
};
use crate::{
    config::{AzureEkmConfig, ProxyConfig, SocketServerConfig, TlsConfig},
    core::{opa::redact_url_credentials, operations::certify::template::CertTemplate},
    error::KmsError,
    result::KResult,
    routes::aws_xks::AwsXksConfig,
};

struct ZeroizingTomlValueOnDrop<'a>(&'a mut toml::Value);

impl Drop for ZeroizingTomlValueOnDrop<'_> {
    fn drop(&mut self) {
        zeroize_toml_value(&mut *self.0);
    }
}

fn zeroize_toml_value(value: &mut toml::Value) {
    match value {
        toml::Value::String(value) => value.zeroize(),
        toml::Value::Array(values) => {
            for value in values {
                zeroize_toml_value(value);
            }
        }
        toml::Value::Table(values) => {
            for (_, value) in values.iter_mut() {
                zeroize_toml_value(value);
            }
        }
        _ => {}
    }
}

#[cfg(not(target_os = "windows"))]
pub const DEFAULT_COSMIAN_KMS_CONF: &str = "/etc/cosmian/kms.toml";

/// Environment variable name allowing unit tests to point the "default config
/// path" precedence check to a private, per-process temp path instead of the
/// real system path (`/etc/cosmian/kms.toml` or its Windows equivalent).
///
/// This is only consulted in `#[cfg(test)]` builds — the branch reading it is
/// compiled out entirely in release/production binaries, so it can never
/// affect production behaviour. Without this override, tests writing to the
/// real default path would race with each other, since `cargo-nextest` runs
/// every test in its own process and that shared file lives outside any
/// single process's control.
#[cfg(test)]
const TEST_DEFAULT_CONF_PATH_ENV_VAR: &str = "COSMIAN_KMS_TEST_DEFAULT_CONF_PATH";

/// Directory of the Windows server installer: `%ProgramFiles%\Cosmian KMS Server`. The service
/// runs as `LocalSystem`, whose `%LOCALAPPDATA%` is a system profile directory, so the installer
/// does not use it.
#[cfg(target_os = "windows")]
#[must_use]
pub fn windows_install_dir() -> PathBuf {
    std::env::var_os("ProgramFiles")
        .map_or_else(|| PathBuf::from(r"C:\Program Files"), PathBuf::from)
        .join("Cosmian KMS Server")
}

// On Windows, resolve the default configuration file at runtime. The installer puts
// `kms.toml` next to `cosmian_kms.exe` and the service is started with `-c` pointing at it;
// looking there first lets a console run of the installed binary find the same file, and the
// install directory is the fallback for a binary run from elsewhere.
#[cfg(target_os = "windows")]
#[must_use]
pub fn get_default_config_path() -> String {
    #[cfg(test)]
    if let Ok(overridden) = std::env::var(TEST_DEFAULT_CONF_PATH_ENV_VAR) {
        return overridden;
    }
    if let Some(path) = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(|dir| dir.join("kms.toml")))
        .filter(|path| path.is_file())
    {
        return path.to_string_lossy().into_owned();
    }
    windows_install_dir()
        .join("kms.toml")
        .to_string_lossy()
        .into_owned()
}

#[cfg(not(target_os = "windows"))]
#[must_use]
pub fn get_default_config_path() -> String {
    #[cfg(test)]
    if let Ok(overridden) = std::env::var(TEST_DEFAULT_CONF_PATH_ENV_VAR) {
        return overridden;
    }
    DEFAULT_COSMIAN_KMS_CONF.to_owned()
}

/// The topological role of this KMS node's region in a multi-region active-active
/// deployment: `PostgreSQL` with logical multi-master replication (Spock/BDR/pgEdge-class) or a
/// `MySQL` Galera cluster (Percona `XtraDB` Cluster, MariaDB Galera). A follower on `SQLite` or
/// Redis-with-Findex is rejected at startup. Exactly one region across the whole deployment
/// should be `leader`; every other region is `follower`. This is a static, operator-set value
/// — the KMS performs no election or consensus.
///
/// The leader is the only region allowed to generate/regenerate X.509 CRLs (RFC 5280
/// §5.2.3 requires strict per-issuer CRL number monotonicity, incompatible with
/// uncoordinated multi-writer issuance) and to activate or revoke a Crypto Officer
/// ceremony (quorum-sensitive; correctness matters more than availability there). Every
/// other KMIP/REST operation is unaffected and continues to work locally in every region.
///
/// Single-region deployments should leave this at the default (`leader`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum RegionRole {
    /// The single region allowed to generate CRLs and activate/revoke Crypto Officer
    /// ceremonies. Default; correct for single-region deployments.
    #[default]
    Leader,
    /// A non-leader region. CRL generation and Crypto Officer ceremony
    /// activation/revocation are rejected with a clear error naming the restriction.
    Follower,
}

const DEFAULT_USERNAME: &str = "admin";

/// Default validity, in minutes, of a leader-region claim.
const DEFAULT_REGION_LEADER_CLAIM_TTL_MINUTES: u32 = 5;

impl Default for ClapConfig {
    fn default() -> Self {
        Self {
            config_path: None,
            db: MainDBConfig::default(),
            socket_server: SocketServerConfig::default(),
            tls: TlsConfig::default(),
            http: HttpConfig::default(),
            proxy: ProxyConfig::default(),
            kms_public_url: None,
            idp_auth: IdpAuthConfig::default(),
            auth_verifier: AuthVerifierConfig::default(),
            ui_config: UiConfig::default(),
            google_cse_config: GoogleCseConfig::default(),
            workspace: WorkspaceConfig::default(),
            vendor_identification: VENDOR_ID_COSMIAN.to_owned(),
            default_username: DEFAULT_USERNAME.to_owned(),
            force_default_username: false,
            region_role: RegionRole::default(),
            region_id: None,
            region_leader_claim_ttl_minutes: DEFAULT_REGION_LEADER_CLAIM_TTL_MINUTES,
            ms_dke_service_url: None,
            logging: LoggingConfig::default(),
            info: false,
            print_default_config: false,
            support_bundle: false,
            hsm: HsmConfig::default(),
            hsm_instances: vec![],
            key_encryption_key: None,
            key_encryption_key_wrapping_algorithm: None,
            previous_key_encryption_key: None,
            hsm_transport_key: None,
            default_unwrap_type: None,
            non_revocable_key_id: None,
            roles: RolesConfig::default(),
            privileged_users: None,
            aws_xks_config: AwsXksConfig::default(),
            opa: OpaConfig::default(),
            kmip_policy: KmipPolicyConfig::default(),
            azure_ekm_config: AzureEkmConfig::default(),
            auto_rotation_check_interval_secs: 0,
            metrics_count_interval_secs: 30,
            expiry_alert_check_interval_secs: 86400,
            expiry_alert_horizon_days: 30,
            keyset_warn_depth: 5,
            jwks_endpoint: JwksEndpointConfig::default(),
            secret_backends: SecretBackendConfig::default(),
            vault: VaultConfig::default(),
            kv: KvConfig::default(),
            audit: AuditConfig::default(),
            crl: CrlConfig::default(),
            events: EventsConfig::default(),
            ocsp: OcspConfig::default(),
            est: EstConfig::default(),
            scep: ScepConfig::default(),
            tsp: TspConfig::default(),
            cmc: CmcConfig::default(),
            templates: HashMap::new(),
            issuer_profiles: HashMap::new(),
            vault_pki: VaultPkiConfig::default(),
        }
    }
}

#[derive(Parser, Serialize, Deserialize)]
#[clap(version, about, long_about = None)]
#[serde(default)]
pub struct ClapConfig {
    /// Explicit configuration file path provided via -c / --config.
    /// When set, this file takes precedence over the `COSMIAN_KMS_CONF` environment variable
    /// and the default system path. All other command line arguments (except `--help` / `--version`)
    /// and environment variables are ignored once the configuration file is loaded.
    #[clap(short = 'c', long = "config", value_name = "COSMIAN_KMS_CONF")]
    pub config_path: Option<PathBuf>,

    /// The vendor identification string reported in KMIP `QueryServerInformation` responses
    #[clap(long, env = "KMS_VENDOR_IDENTIFICATION", default_value = VENDOR_ID_COSMIAN)]
    pub vendor_identification: String,

    /// The default username to use when no authentication method is provided
    #[clap(long, env = "KMS_DEFAULT_USERNAME", default_value = DEFAULT_USERNAME)]
    pub default_username: String,

    /// When an authentication method is provided, perform the authentication
    /// but always use the default username instead of the one provided by the authentication method
    #[clap(long, env = "KMS_FORCE_DEFAULT_USERNAME", verbatim_doc_comment)]
    pub force_default_username: bool,

    /// Role of this node's region in a multi-region active-active deployment:
    /// `leader` (default) or `follower`. Exactly one region of the deployment is the leader;
    /// a single-region deployment keeps `leader`.
    /// Only the leader generates CRLs and activates or revokes Crypto Officer ceremonies.
    /// A follower requires `PostgreSQL` with logical multi-master replication
    /// or a `MySQL` Galera cluster.
    #[clap(
        long = "region-role",
        env = "KMS_REGION_ROLE",
        default_value = "leader",
        verbatim_doc_comment
    )]
    pub region_role: RegionRole,

    /// Identifier of this node's region in a multi-region active-active deployment (letters,
    /// digits, `.`, `_` and `-`, at most 64 characters). When set on a `leader` region, the
    /// leader writes a claim to the replicated `parameters` table and refuses to start while
    /// another region holds a claim younger than `region_leader_claim_ttl_minutes`: this
    /// detects a second leader. Unset disables the check.
    #[clap(long = "region-id", env = "KMS_REGION_ID", verbatim_doc_comment)]
    pub region_id: Option<String>,

    /// How long, in minutes, the leader claim of another region blocks the start of a leader
    /// in this region. The running leader refreshes its claim, so after a leader is lost the
    /// claim expires this long after its last refresh. Only used when `region_id` is set.
    #[clap(
        long = "region-leader-claim-ttl-minutes",
        env = "KMS_REGION_LEADER_CLAIM_TTL_MINUTES",
        default_value_t = DEFAULT_REGION_LEADER_CLAIM_TTL_MINUTES,
        value_parser = clap::value_parser!(u32).range(crate::core::region_leader::CLAIM_TTL_MINUTES_RANGE),
        verbatim_doc_comment
    )]
    pub region_leader_claim_ttl_minutes: u32,

    /// This setting enables the Microsoft Double Key Encryption service feature of this server.
    ///
    /// It should contain the external URL of this server as configured in Azure App Registrations
    /// as the DKE Service (<https://learn.microsoft.com/en-us/purview/double-key-encryption-setup#register-your-key-store>)
    ///
    /// The URL should be something like <https://cse.my_domain.com/ms_dke>
    #[clap(verbatim_doc_comment, long, env = "KMS_MS_DKE_SERVICE_URL")]
    pub ms_dke_service_url: Option<String>,

    /// Print the server configuration information and exit
    #[clap(long, default_value = "false")]
    pub info: bool,

    /// Serialize the default server configuration as TOML to stdout and exit.
    /// This is used to keep the documentation in sync with the Rust struct.
    #[clap(long, default_value = "false")]
    #[serde(skip)]
    pub print_default_config: bool,

    /// Write a redacted diagnostic archive for Eviden support to
    /// ./kms-support-bundle-<UTC timestamp>.tar.gz and exit. Uses this host's configuration
    /// and log files; does not start the server, open the database or HSMs, or require a
    /// Crypto Officer. Usage: `cosmian_kms [-c kms.toml] --support-bundle`
    #[clap(long, default_value = "false", verbatim_doc_comment)]
    #[serde(skip)]
    pub support_bundle: bool,

    /// Legacy single-HSM configuration (flat CLI flags / top-level TOML fields).
    /// Keys use the old prefix convention: `hsm::<slot_id>::<key_id>`.
    /// Kept for backward compatibility; prefer `[[hsm_instances]]` for new deployments.
    #[clap(flatten)]
    #[serde(flatten)]
    pub hsm: HsmConfig,

    /// HSM instances, configured via the TOML `[[hsm_instances]]` array.
    /// Each entry uses the fields: `hsm_model`, `hsm_admin`, `hsm_slot`, `hsm_password`.
    /// Keys use the new prefix convention: `hsm::<model>::<slot_id>::<key_id>`.
    #[clap(skip)]
    #[serde(default, rename = "hsm_instances")]
    pub hsm_instances: Vec<HsmConfig>,

    /// Force all keys imported or created in the KMS, which are not protected by a key encryption key,
    /// to be wrapped by the specified key encryption key (KEK)
    pub key_encryption_key: Option<String>,

    /// Algorithm used to wrap keys at rest with `key_encryption_key`:
    /// `aes-gcm`, `aes-key-wrap` (NIST SP 800-38F KW, RFC 3394), `aes-key-wrap-padding`
    /// (NIST SP 800-38F KWP, RFC 5649) or `rsa-oaep` (SHA-256). The AES modes need an AES key
    /// encryption key, `rsa-oaep` an RSA one. Unset: AES-GCM for an HSM AES key, RSA-OAEP
    /// (SHA-256) for an HSM RSA key, AES-KWP for a software AES key, `CKM_RSA_AES_KEY_WRAP` (as
    /// `rsa-oaep`) for a software RSA key. Startup probing covers HSM AES keys and `ecdh-aes-key-wrap`.
    /// `rsa-aes-key-wrap` (`CKM_RSA_AES_KEY_WRAP`: RSA-OAEP SHA-256 of an ephemeral AES-256 key,
    /// then AES-KWP) needs an RSA key; with an HSM RSA key, the HSM receives only the ephemeral
    /// key, never the wrapped key material.
    /// `ecdh-aes-key-wrap` needs an HSM EC P-384 key (`CKA_DERIVE`): each object is AES-KWP wrapped
    /// under a key derived by ECDH between an ephemeral server key and the KEK; the HSM
    /// re-derives it at unwrap and returns it only AES-KW wrapped under a second ECDH key, so
    /// neither the key material nor the wrapping key crosses the KMS-HSM channel in clear.
    #[clap(
        verbatim_doc_comment,
        long,
        env = "KMS_KEY_ENCRYPTION_KEY_WRAPPING_ALGORITHM",
        value_parser([
            "aes-gcm",
            "aes-key-wrap",
            "aes-key-wrap-padding",
            "rsa-oaep",
            "rsa-aes-key-wrap",
            "ecdh-aes-key-wrap"
        ])
    )]
    pub key_encryption_key_wrapping_algorithm: Option<String>,

    /// UID of the key encryption key that `key_encryption_key` replaces. At startup, every
    /// object it still wraps is re-wrapped once under `key_encryption_key`, bound to its row,
    /// and stays readable as before until then. Unset: the previous key encryption key is read
    /// from the database (`kek_row_bound`) when it names another key. Startup fails while an
    /// object cannot be re-wrapped.
    #[clap(long, env = "KMS_PREVIOUS_KEY_ENCRYPTION_KEY", verbatim_doc_comment)]
    pub previous_key_encryption_key: Option<String>,

    /// UID of the KMS key (a certificate, an RSA or NIST EC private or public key, or an AES
    /// key) of which the HSM holds a copy, that receives the HSM symmetric keys before they are
    /// used in the KMS: for a certificate or a key, the HSM copy is the public key, its `CKA_ID`
    /// or `CKA_LABEL` being the UID of the public key in the KMS; for an AES key, the HSM copy is
    /// an AES key whose `CKA_ID` or `CKA_LABEL` is this UID. When set, Encrypt and Decrypt with a
    /// sensitive HSM AES key run in the KMS: at a miss of the unwrapped objects cache the HSM
    /// wraps the key under that copy (`C_WrapKey`: RSA-OAEP SHA-256, `CKM_ECDH_AES_KEY_WRAP`, or
    /// AES key wrap RFC 3394), the KMS unwraps it and caches it in memory only. A key the HSM
    /// refuses to wrap because it is not extractable is still used inside the HSM.
    /// Rotations (`ReKey`, `ReKeyKeyPair`, `ReCertify`, auto-rotation) are followed through
    /// `ReplacementObjectLink`: the newest generation is used, and the previous one while a slot
    /// has no copy of the newest yet. The setting keeps the UID it was given.
    ///   `--hsm-transport-key tk_cert`
    ///   or set `KMS_HSM_TRANSPORT_KEY=tk_cert`
    #[clap(long, env = "KMS_HSM_TRANSPORT_KEY", verbatim_doc_comment)]
    pub hsm_transport_key: Option<String>,

    /// Specifies which KMIP object types should be automatically unwrapped when retrieved.
    /// Repeat this option to specify multiple object types
    /// e.g.
    /// ```sh
    ///   --default-unwrap-type SecretData \
    ///   --default-unwrap-type SymmetricKey
    /// ```
    #[clap(verbatim_doc_comment,
        long,
        value_parser(["All", "Certificate", "CertificateRequest", "OpaqueObject", "PGPKey", "PrivateKey", "PublicKey", "SecretData", "SplitKey", "SymmetricKey"])
    )]
    pub default_unwrap_type: Option<Vec<String>>,

    /// The exposed URL of the KMS - this is required if Google CSE configuration is activated.
    /// If this server is running on the domain `cse.my_domain.com` with this public URL,
    /// The configured URL from Google admin  should be something like <https://cse.my_domain.com/google_cse>
    /// The URL is also used during the authentication flow initiated from the KMS UI.
    #[clap(verbatim_doc_comment, long, env = "KMS_PUBLIC_URL")]
    pub kms_public_url: Option<String>,

    #[clap(flatten)]
    pub db: MainDBConfig,

    #[clap(flatten)]
    pub socket_server: SocketServerConfig,

    #[clap(flatten)]
    pub tls: TlsConfig,

    #[clap(flatten)]
    pub http: HttpConfig,

    #[clap(flatten)]
    pub proxy: ProxyConfig,

    #[clap(flatten)]
    pub idp_auth: IdpAuthConfig,

    /// Auth Verifier server configuration (`[auth_verifier]` TOML section).
    ///
    /// When configured, the KMS validates bearer tokens issued by the Cosmian
    /// Authentication Verifier server. The Web UI login form is enabled when both
    /// `auth_verifier_url` and `auth_verifier_realm` are set.
    ///
    /// See `AuthVerifierConfig` for available fields.
    #[clap(skip)]
    #[serde(default, rename = "auth_verifier")]
    pub auth_verifier: AuthVerifierConfig,

    #[clap(flatten)]
    pub ui_config: UiConfig,

    #[clap(flatten)]
    pub google_cse_config: GoogleCseConfig,

    #[clap(flatten)]
    pub azure_ekm_config: AzureEkmConfig,

    #[clap(flatten)]
    pub workspace: WorkspaceConfig,

    #[clap(flatten)]
    pub logging: LoggingConfig,

    /// The non-revocable key ID used for demo purposes
    #[clap(long, hide = true)]
    pub non_revocable_key_id: Option<Vec<String>>,

    /// **Deprecated** — use `--crypto-officer-users` (under `[roles]`) instead.
    ///
    /// List of users who have the right to create and import objects and grant
    /// the `Create` access right to other users. Kept for backward compatibility;
    /// if set and `[roles] crypto_officer_users` is not configured, these users
    /// are promoted to the `CryptoOfficer` role automatically on startup.
    #[clap(long, hide = true, verbatim_doc_comment)]
    pub privileged_users: Option<Vec<String>>,

    /// RBAC role assignments (`CryptoOfficer`).
    /// Users not listed in any role default to `Operator` (minimum privilege).
    /// In TOML these fields live under the `[roles]` section.
    #[clap(flatten)]
    #[serde(default, rename = "roles")]
    pub roles: RolesConfig,

    #[clap(flatten)]
    pub aws_xks_config: AwsXksConfig,

    #[clap(flatten)]
    pub opa: OpaConfig,

    /// KMIP algorithm policy.
    ///
    /// This policy is configured via parameter-specific allowlists under `[kmip.allowlists]`.
    ///
    /// Policy selection is controlled by `kmip.policy_id` (accepted values: `DEFAULT`, `CUSTOM`, `PQC`).
    ///
    /// If `kmip.policy_id` is unset, the KMIP policy layer is disabled.
    ///
    /// The `DEFAULT` policy enforces built-in conservative allowlists (aligned with ANSSI/NIST/FIPS
    /// recommendations).
    #[clap(flatten)]
    #[serde(rename = "kmip")]
    pub kmip_policy: KmipPolicyConfig,

    /// Interval in seconds between background auto-rotation checks.
    /// Set to 0 (default) to disable the auto-rotation background task.
    /// When enabled, must be at least 60 seconds to avoid excessive database churn.
    #[clap(long, default_value = "0", verbatim_doc_comment)]
    pub auto_rotation_check_interval_secs: u64,

    /// Interval in seconds between background refreshes of the `kms.objects.total`
    /// and `kms.keys.active.count` metrics. Each refresh runs a full COUNT over the
    /// objects table, which is expensive on very large databases.
    /// Set to 0 to disable both the startup seed and the periodic refresh.
    /// Default: 30.
    #[clap(long, default_value = "30", verbatim_doc_comment)]
    pub metrics_count_interval_secs: u64,

    /// Interval in seconds between background checks for objects about to expire.
    /// Each check logs one WARN line per object (any type with a Deactivation Date,
    /// and certificates by their X.509 notAfter) expiring within `expiry_alert_horizon_days`.
    /// The first check runs at startup. Set to 0 to disable; otherwise at least 60.
    /// Default: 86400 (daily).
    #[clap(long, default_value = "86400", verbatim_doc_comment)]
    pub expiry_alert_check_interval_secs: u64,

    /// Look-ahead window, in days, of the expiry alert check. At most 36500. Default: 30.
    #[clap(long, default_value = "30", verbatim_doc_comment)]
    pub expiry_alert_horizon_days: u32,

    /// Depth at which a successful keyset chain decryption triggers a server-side warning.
    /// Keyset chain traversal is unbounded (stopped only by cycle detection);
    /// this threshold emits a warning log so operators can flag stale ciphertexts.
    /// Default: 5.
    #[clap(long, default_value = "5", verbatim_doc_comment)]
    pub keyset_warn_depth: u32,

    /// Authentication credentials for secret URI resolution backends.
    ///
    /// These are provided via CLI flags or environment variables only —
    /// never stored in the TOML config file.
    #[clap(flatten)]
    #[serde(skip)]
    pub secret_backends: SecretBackendConfig,

    #[command(flatten)]
    pub jwks_endpoint: JwksEndpointConfig,

    /// Configuration for the Vault-compatible REST API (`/v1/transit/` and `/v1/<pki_mount>/`).
    #[command(flatten)]
    #[serde(default)]
    pub vault: VaultConfig,

    /// Configuration for the Vault KV v2-compatible secret store (`/<kv_mount>/` scope).
    #[command(flatten)]
    #[serde(default)]
    pub kv: KvConfig,

    #[clap(flatten)]
    #[serde(rename = "audit")]
    pub audit: AuditConfig,

    /// Key lifecycle event notifications (webhooks).
    #[clap(flatten)]
    #[serde(rename = "events")]
    pub events: EventsConfig,

    /// CRL (Certificate Revocation List) lifecycle settings.
    #[command(flatten)]
    #[serde(default)]
    pub crl: CrlConfig,

    /// OCSP (Online Certificate Status Protocol) responder settings.
    #[command(flatten)]
    #[serde(default)]
    pub ocsp: OcspConfig,

    /// EST (RFC 7030) enrollment endpoint settings.
    #[command(flatten)]
    #[serde(default)]
    pub est: EstConfig,

    /// SCEP (RFC 8894) enrollment endpoint settings.
    #[command(flatten)]
    #[serde(default)]
    pub scep: ScepConfig,

    /// TSP (RFC 3161) Timestamping Authority endpoint settings.
    #[command(flatten)]
    #[serde(default)]
    pub tsp: TspConfig,

    /// CMC (RFC 5272) Certificate Management over CMS endpoint settings.
    #[command(flatten)]
    #[serde(default)]
    pub cmc: CmcConfig,

    /// Certificate templates (`[templates.<name>]`) selectable by `est_template`,
    /// `scep_template` and `cmc_template`. TOML-only: nested map configuration has no flat CLI surface.
    #[clap(skip)]
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub templates: HashMap<String, CertTemplate>,

    /// Certificate issuance profiles bound to issuers (`[issuer_profiles]`): maps the tag of
    /// a CA private key or certificate to the name of a `[templates.<name>]` section, enforced
    /// on every `Certify` / `ReCertify` it signs. TOML-only: nested map configuration has no
    /// flat CLI surface.
    #[clap(skip)]
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub issuer_profiles: HashMap<String, String>,

    /// Vault PKI mounts (`[[vault_pki.mounts]]`), each with its own CA key and issuance policy.
    /// TOML-only: nested tables have no flat CLI surface.
    #[clap(skip)]
    #[serde(default, skip_serializing_if = "VaultPkiConfig::is_empty")]
    pub vault_pki: VaultPkiConfig,
}

impl ClapConfig {
    /// Serialize the default configuration as TOML with comments extracted from
    /// the clap help strings. Each field is preceded by its `///` doc comment as
    /// TOML `# …` lines, making the output directly useful as a reference config file.
    ///
    /// # Errors
    /// Returns an error if TOML serialization of the default config fails.
    pub fn default_config_with_comments() -> KResult<String> {
        use std::fmt::Write as _;

        let cmd = Self::command();

        // Build a map: toml_key (underscore form) → help text.
        // Prefer long_help (full /// doc comment) over short help (first line only).
        let help_map: HashMap<String, String> = cmd
            .get_arguments()
            .filter_map(|arg| {
                let long = arg.get_long()?;
                let help = arg
                    .get_long_help()
                    .or_else(|| arg.get_help())
                    .map(ToString::to_string)?;
                // Clap uses --long-flag-name; TOML serialization uses field_name.
                Some((long.replace('-', "_"), help))
            })
            .collect();

        // Use kms_template.toml as the structural template (lives at the crate root so
        // it is included in the published tarball).
        // It documents ALL known fields — including optional ones shown as "# key = value".
        // For each field, the clap help string replaces the manual comment when available.
        let template = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/kms_template.toml"));

        // Collect the section headers present in the template so Phase 2 can detect gaps.
        let template_sections: std::collections::HashSet<&str> =
            template.lines().filter(|l| l.starts_with('[')).collect();

        let mut output = String::new();
        // Accumulate consecutive comment lines until a field or section header is reached.
        let mut pending_comments: Vec<&str> = Vec::new();
        // Skip the very first line (template file header: "## Cosmian KMS configuration file").
        let mut first_line = true;

        // ── Phase 1: process the template ──────────────────────────────────────────
        for line in template.lines() {
            if first_line {
                first_line = false;
                continue;
            }

            // Detect field lines:
            //   "# key = …" where key is a valid identifier → optional field (commented-out)
            //   "key = …"    → active field (not starting with '#', '[', or blank)
            //
            // Distinguishing "# key = val" (optional field) from "# plain comment" is done by
            // checking that the token before '=' consists only of lowercase ASCII, digits and '_'.
            let key_opt: Option<&str> = line.strip_prefix("# ").map_or_else(
                || {
                    if !line.starts_with('#') && !line.starts_with('[') && !line.trim().is_empty() {
                        line.split('=')
                            .next()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                    } else {
                        None
                    }
                },
                |rest| {
                    let before_eq = rest.split('=').next().map_or("", str::trim);
                    if !before_eq.is_empty()
                        && rest.contains('=')
                        && before_eq
                            .chars()
                            .all(|c| c.is_ascii_lowercase() || c == '_' || c.is_ascii_digit())
                    {
                        Some(before_eq)
                    } else {
                        None
                    }
                },
            );

            if let Some(key) = key_opt {
                // Emit comments: prefer clap help when available, else use manual comments.
                if let Some(help) = help_map.get(key) {
                    for help_line in help.lines() {
                        if help_line.is_empty() {
                            let _ = writeln!(output, "#");
                        } else {
                            let _ = writeln!(output, "# {help_line}");
                        }
                    }
                } else {
                    for comment in &pending_comments {
                        let _ = writeln!(output, "{comment}");
                    }
                }
                pending_comments.clear();
                // Emit the field line as-is: already "# key = val" or "key = val".
                let _ = writeln!(output, "{line}");
            } else if line.starts_with('[') {
                // Section header: flush accumulated comments before it.
                for comment in &pending_comments {
                    let _ = writeln!(output, "{comment}");
                }
                pending_comments.clear();
                let _ = writeln!(output, "{line}");
            } else if line.starts_with('#') {
                // Comment line: accumulate until the associated field is found.
                pending_comments.push(line);
            } else {
                // Empty line or other content: flush pending comments then emit.
                for comment in &pending_comments {
                    let _ = writeln!(output, "{comment}");
                }
                pending_comments.clear();
                let _ = writeln!(output, "{line}");
            }
        }
        // Flush any remaining accumulated comments.
        for comment in &pending_comments {
            let _ = writeln!(output, "{comment}");
        }

        // ── Phase 2: append sections missing from the template ─────────────────────
        // `toml::to_string_pretty` covers every section in the struct (e.g. [aws_xks_config],
        // [azure_ekm_config], [kmip], …) but omits Option<None> fields.
        // We emit only sections not already covered by the template, using clap help comments.
        let plain = toml::to_string_pretty(&Self::default())
            .map_err(|e| KmsError::ServerError(e.to_string()))?;

        let mut in_missing_section = false;
        for line in plain.lines() {
            if line.starts_with('[') {
                in_missing_section = !template_sections.contains(line);
                if in_missing_section {
                    let _ = writeln!(output, "\n{line}");
                }
            } else if in_missing_section {
                if !line.starts_with('#') && !line.trim().is_empty() {
                    // Key = value: prepend clap help if available.
                    if let Some(key) = line.split('=').next().map(str::trim)
                        && let Some(help) = help_map.get(key)
                    {
                        for help_line in help.lines() {
                            if help_line.is_empty() {
                                let _ = writeln!(output, "#");
                            } else {
                                let _ = writeln!(output, "# {help_line}");
                            }
                        }
                    }
                }
                let _ = writeln!(output, "{line}");
            }
        }

        Ok(output)
    }

    /// Load the configuration from the default configuration file
    ///
    /// # Errors
    /// Fails if the configuration file is not found,
    /// or if the configuration file is not valid,
    /// or if the configuration file cannot be read,
    /// or if the configuration file cannot be parsed,
    /// or if the configuration file is not a valid TOML file.
    pub fn load_configuration() -> KResult<Self> {
        Self::load_from_args(std::env::args())
    }

    /// Load configuration using a custom iterator of arguments (testable entry point).
    pub fn load_from_args<I, T>(args: I) -> KResult<Self>
    where
        I: IntoIterator<Item = T>,
        T: Into<std::ffi::OsString> + Clone,
    {
        // Collect args so we can re-use for parse + messages
        let args_vec: Vec<T> = args.into_iter().collect();
        // Remember whether any CLI arguments beyond the binary name were supplied,
        // before args_vec is consumed by parse_from.
        let has_extra_args = args_vec.len() > 1;
        // Parse preliminarily to capture the optional config path (this also handles --help / --version)
        let preliminary = Self::parse_from(args_vec);
        // Meta flag: absent from the TOML file, so it survives the file load below.
        let support_bundle = preliminary.support_bundle;

        // --print-default-config is a meta flag: it must bypass any config file so that
        // it always outputs the built-in defaults regardless of what is on disk.
        if preliminary.print_default_config {
            return Ok(preliminary);
        }

        // Determine configuration file path precedence:
        // 1. Command line -c/--config
        // 2. COSMIAN_KMS_CONF environment variable (if exists and path exists)
        // 3. Default system path (if exists)
        // 4. Fall back to command line arguments & env vars (no file)

        let explicit = preliminary.config_path.clone();
        let env_path = std::env::var("COSMIAN_KMS_CONF").ok().map(PathBuf::from);
        let default_path = PathBuf::from(get_default_config_path());

        // Helper to load a TOML file into ClapConfig.
        //
        // Steps:
        //  1. Read the file.
        //  2. Parse into a `toml::Value`.
        //  3. Resolve `secret://` URIs in string leaves via the selected backend.
        //  4. Deserialize into `ClapConfig`, collecting any unknown fields as errors.
        //     `serde_ignored` wraps the deserializer and calls the callback for every
        //     field the target type does not recognize — including fields that bubble up
        //     via `#[serde(flatten)]` (e.g. `HsmConfig`), where `deny_unknown_fields`
        //     would conflict with the flatten and cannot be used directly.
        let load_file = |p: &PathBuf| -> KResult<Self> {
            let conf_content = Zeroizing::new(std::fs::read_to_string(p).map_err(|e| {
                KmsError::ServerError(format!(
                    "Cannot read KMS server config at: {} - {e:?}",
                    p.display()
                ))
            })?);
            // Never `{e:?}`: the debug form of a TOML error holds the whole file, secrets
            // included, and an HSM configuration reload logs this error.
            let mut config_value: toml::Value = toml::from_str(&conf_content).map_err(|e| {
                let line = e
                    .span()
                    .and_then(|span| conf_content.get(..span.start))
                    .map_or(0, |before| before.matches('\n').count() + 1);
                KmsError::ServerError(format!(
                    "Cannot parse kms server config at: {} - line {line}: {}",
                    p.display(),
                    redact_quoted(e.message())
                ))
            })?;
            let config_value = ZeroizingTomlValueOnDrop(&mut config_value);
            cosmian_kms_secret_backends::resolve_server_config(
                config_value.0,
                &preliminary.secret_backends,
            )
            .map_err(|e| KmsError::ServerError(e.to_string()))?;
            let resolved_config =
                Zeroizing::new(toml::to_string(&*config_value.0).map_err(|e| {
                    KmsError::ServerError(format!(
                        "Cannot serialize resolved KMS server config: {e:?}"
                    ))
                })?);
            drop(config_value);

            let mut unknown_fields: Vec<String> = Vec::new();
            let deserializer = toml::de::Deserializer::parse(&resolved_config).map_err(|e| {
                KmsError::ServerError(format!(
                    "Cannot parse resolved KMS server config at: {} - {}",
                    p.display(),
                    redact_quoted(e.message())
                ))
            })?;
            let config: Self = serde_ignored::deserialize(deserializer, |path| {
                unknown_fields.push(path.to_string());
            })
            .map_err(|e| {
                KmsError::ServerError(format!(
                    "Cannot deserialize KMS server config at: {} - {}",
                    p.display(),
                    redact_quoted(e.message())
                ))
            })?;

            if !unknown_fields.is_empty() {
                return Err(KmsError::ServerError(format!(
                    "Unknown key(s) in KMS configuration file: {}. Check for typos or remove \
                     obsolete fields.",
                    unknown_fields.join(", ")
                )));
            }

            Ok(config)
        };

        if let Some(path) = explicit {
            if path.is_file() {
                writeln!(
                    std::io::stdout().lock(),
                    "Configuration file {} found (via -c/--config). Command line arguments and \
                     env variables are ignored.",
                    path.display()
                )?;
                let mut config = load_file(&path)?;
                config.support_bundle = support_bundle;
                return Ok(config);
            }
            if path.exists() {
                return Err(KmsError::ServerError(format!(
                    "Configuration file specified with -c/--config is not a regular file: {}",
                    path.display()
                )));
            }
            return Err(KmsError::ServerError(format!(
                "Configuration file specified with -c/--config not found: {}",
                path.display()
            )));
        }

        if let Some(env_path) = env_path {
            if env_path.is_file() {
                writeln!(
                    std::io::stdout().lock(),
                    "Configuration file {} found (via COSMIAN_KMS_CONF). Command line arguments \
                     and env variables are ignored.",
                    env_path.display()
                )?;
                let mut config = load_file(&env_path)?;
                config.support_bundle = support_bundle;
                return Ok(config);
            }
            if env_path.exists() {
                writeln!(
                    std::io::stdout().lock(),
                    "WARNING: COSMIAN_KMS_CONF path {} exists but is not a regular file (e.g. a \
                     directory). Ignoring and falling back.",
                    env_path.display()
                )?;
            } else {
                writeln!(
                    std::io::stdout().lock(),
                    "WARNING: Configuration file {} (COSMIAN_KMS_CONF) not found. Falling back.",
                    env_path.display()
                )?;
            }
        }

        if default_path.is_file() {
            // --info is an informational meta-flag: allow it even when the default
            // config file is present (it loads the file then prints info and exits).
            let info_only = preliminary.info;

            // If the user also passed CLI arguments (beyond the binary name itself) they
            // would silently be ignored because the file takes precedence.  This is almost
            // certainly a mistake, so fail fast with a clear message.
            if has_extra_args && !info_only && !support_bundle {
                return Err(KmsError::ServerError(format!(
                    "Configuration file found at the default path ({}) but extra command-line \
                     arguments were also provided. When a configuration file is present, all \
                     command-line arguments and environment variables are ignored.\n\
                     Either:\n\
                     • Remove the extra arguments and edit {} directly, or\n\
                     • Point to a different file with -c/--config <path>.",
                    default_path.display(),
                    default_path.display(),
                )));
            }
            writeln!(
                std::io::stdout().lock(),
                "Configuration file {} found (default path).",
                default_path.display()
            )?;
            let mut config = load_file(&default_path)?;
            // Preserve the --info flag from the command line (it is not in the TOML file)
            if info_only {
                config.info = true;
            }
            config.support_bundle = support_bundle;
            return Ok(config);
        }

        eprintln!(
            "No configuration file found (-c/--config, COSMIAN_KMS_CONF, default path). Using \
             command line arguments and environment variables."
        );
        Ok(preliminary)
    }
}

// `secret_backends` is intentionally excluded to avoid leaking credentials in logs.
impl fmt::Debug for ClapConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut x = f.debug_struct("");
        let x = x.field("config_path", &self.config_path);
        let x = x.field("print_default_config", &self.print_default_config);
        let x = x.field("db", &self.db);
        let x = if self.idp_auth.jwt_auth_provider.is_some() {
            x.field("idp_auth", &self.idp_auth)
        } else {
            x
        };
        let x = x.field("proxy", &self.proxy);
        let x = x.field("socket server", &self.socket_server);
        let x = x.field("TLS", &self.tls);
        let x = if self.socket_server.start {
            x.field("socket server", &self.socket_server)
        } else {
            x
        };
        let x = x.field(
            "ui_index_html_folder",
            &self.ui_config.get_ui_index_html_folder(),
        );
        let x = if self.ui_config.oidc_auth.client_id.is_some() {
            x.field("ui_oidc_auth", &self.ui_config.oidc_auth)
        } else {
            x
        };
        let kms_url = format!("{}://{}", self.http.scheme(&self.tls), self.http);
        let x = x.field("KMS http", &kms_url);
        let x = x.field("KMS public URL", &self.kms_public_url);

        let x = x.field("workspace", &self.workspace);
        let x = x.field("vendor identification", &self.vendor_identification);
        let x = x.field("default username", &self.default_username);
        let x = x.field("force default username", &self.force_default_username);
        let x = x.field("region_role", &self.region_role);
        let x = x.field("region_id", &self.region_id);
        let x = if self.google_cse_config.enable {
            x.field("google_cse_enable", &self.google_cse_config.enable)
                .field(
                    "google_cse_disable_tokens_validation",
                    &self.google_cse_config.disable_tokens_validation,
                )
                .field(
                    "google_cse_incoming_url_whitelist",
                    &self.google_cse_config.incoming_url_whitelist,
                )
                .field(
                    "google_cse_migration_key",
                    &self
                        .google_cse_config
                        .migration_key
                        .as_ref()
                        .map(|_| "[****]"),
                )
                .field(
                    "google_cse_privileged_users",
                    &self.google_cse_config.privileged_users,
                )
        } else {
            x.field("google_cse_enable", &self.google_cse_config.enable)
        };
        let x = if self.azure_ekm_config.enable {
            x.field("azure_ekm_enable", &self.azure_ekm_config.enable)
                .field("azure_ekm_path_prefix", &self.azure_ekm_config.path_prefix)
                .field(
                    "azure_ekm_disable_client_auth",
                    &self.azure_ekm_config.disable_client_auth,
                )
                .field(
                    "azure_ekm_proxy_vendor",
                    &self.azure_ekm_config.proxy_vendor,
                )
                .field("azure_ekm_proxy_name", &self.azure_ekm_config.proxy_name)
                .field("azure_ekm_ekm_vendor", &self.azure_ekm_config.ekm_vendor)
                .field("azure_ekm_ekm_product", &self.azure_ekm_config.ekm_product)
        } else {
            x.field("azure_ekm_enable", &self.azure_ekm_config.enable)
        };
        let x = x.field(
            "Microsoft Double Key Encryption URL",
            &self.ms_dke_service_url,
        );
        let x = x.field("telemetry", &self.logging);
        let x = x.field("info", &self.info);
        let x = if self.hsm.hsm_slot.is_empty() {
            x.field("hsm (legacy)", &"not configured")
        } else {
            x.field("hsm_model (legacy)", &self.hsm.hsm_model)
                .field("hsm_admin (legacy)", &self.hsm.hsm_admin)
                .field("hsm_slots (legacy)", &self.hsm.hsm_slot)
                .field(
                    "hsm_passwords (legacy)",
                    &self
                        .hsm
                        .hsm_password
                        .iter()
                        .map(|_| "********")
                        .collect::<Vec<_>>(),
                )
        };
        let x = x.field("hsm_instances count", &self.hsm_instances.len());
        let x = x.field("key wrapping key", &self.key_encryption_key);
        let x = x.field(
            "key encryption key wrapping algorithm",
            &self.key_encryption_key_wrapping_algorithm,
        );
        let x = x.field(
            "previous key wrapping key",
            &self.previous_key_encryption_key,
        );
        let x = x.field("hsm transport key", &self.hsm_transport_key);
        let x = x.field("default unwrap type", &self.default_unwrap_type);
        let x = x.field("non_revocable_key_id", &self.non_revocable_key_id);
        let x = x.field("privileged_users (deprecated)", &self.privileged_users);
        let x = x.field("roles", &self.roles);

        let x = if self.aws_xks_config.enable {
            x.field("aws_xks_enable", &self.aws_xks_config.enable)
                .field("aws_xks_region", &self.aws_xks_config.region)
                .field("aws_xks_service", &self.aws_xks_config.service)
                .field(
                    "aws_xks_sigv4_access_key_id",
                    &self.aws_xks_config.sigv4_access_key_id,
                )
                .field(
                    "aws_xks_sigv4_secret_access_key",
                    &self
                        .aws_xks_config
                        .sigv4_secret_access_key
                        .as_ref()
                        .map(|_| "********"),
                )
        } else {
            x.field("aws_xks_enable", &self.aws_xks_config.enable)
        };
        let x = x.field("kmip", &self.kmip_policy);
        let x = x.field(
            "auto_rotation_check_interval_secs",
            &self.auto_rotation_check_interval_secs,
        );
        let x = x.field(
            "metrics_count_interval_secs",
            &self.metrics_count_interval_secs,
        );
        let x = x.field(
            "expiry_alert_check_interval_secs",
            &self.expiry_alert_check_interval_secs,
        );
        let x = x.field("expiry_alert_horizon_days", &self.expiry_alert_horizon_days);
        let x = x.field("keyset_warn_depth", &self.keyset_warn_depth);
        let x = x.field(
            "opa_url",
            &self.opa.opa_url.as_deref().map(redact_url_credentials),
        );
        let x = x.field("opa_mode", &self.opa.opa_mode);
        let x = if self.auth_verifier.is_enabled() {
            x.field("auth_verifier_url", &self.auth_verifier.auth_verifier_url)
        } else {
            x
        };
        let x = x.field("audit", &self.audit);
        let x = x.field("events", &self.events);

        x.finish_non_exhaustive()
    }
}

/// Command-line flags that carry a secret; the same value is available from the matching
/// `KMS_*` environment variable and from the configuration file, which `ps` does not show.
const SECRET_FLAGS: [&str; 12] = [
    "--events-signing-secret",
    "--hsm-password",
    "--ceremony-secret",
    "--proxy-basic-auth-password",
    "--proxy-custom-auth-header",
    "--redis-master-password",
    "--est-bootstrap-password",
    "--scep-challenge-password",
    "--tls-p12-password",
    "--ui-session-salt",
    "--ui-oidc-client-secret",
    "--google-cse-migration-key",
];

/// Command-line flags whose value is a connection string, secret only when it holds credentials.
const CONNECTION_STRING_FLAGS: [&str; 2] = ["--database-url", "--audit-postgres-url"];

/// The secret-bearing flags (see [`SECRET_FLAGS`]) present in `args`, as `--flag value` or
/// `--flag=value`, plus the connection-string flags whose value embeds credentials. Values are
/// never returned, so the result can be logged.
pub fn secret_flags_on_command_line(
    args: impl IntoIterator<Item = std::ffi::OsString>,
) -> Vec<&'static str> {
    let args: Vec<String> = args
        .into_iter()
        .map(|arg| arg.to_string_lossy().into_owned())
        .collect();
    let mut found = Vec::new();
    for (index, arg) in args.iter().enumerate() {
        let (flag, inline_value) = arg
            .split_once('=')
            .map_or((arg.as_str(), None), |(flag, value)| (flag, Some(value)));
        if let Some(secret_flag) = SECRET_FLAGS.iter().find(|secret| **secret == flag) {
            found.push(*secret_flag);
        } else if let Some(url_flag) = CONNECTION_STRING_FLAGS.iter().find(|url| **url == flag) {
            let value = inline_value.or_else(|| args.get(index + 1).map(String::as_str));
            if value.is_some_and(|v| cosmian_kms_server_database::redact_connection_string(v) != v)
            {
                found.push(*url_flag);
            }
        }
    }
    found
}

/// `message` with every quoted value replaced by `***`: TOML and serde errors quote the offending
/// value, which can be a PIN or a password, and these errors are logged when an HSM configuration
/// reload reads the file. Values are quoted with `"…"` or `'…'`, or with backticks after their
/// serde type (`` integer `1234` ``); other backtick runs are key names and stay.
fn redact_quoted(message: &str) -> String {
    const VALUE_TYPES: [&str; 4] = ["integer ", "floating point ", "character ", "boolean "];
    let mut redacted = String::with_capacity(message.len());
    let mut quote = None;
    for c in message.chars() {
        match quote {
            Some(open) if c == open => {
                redacted.push_str("***");
                redacted.push(c);
                quote = None;
            }
            Some(_) => {}
            None => {
                let opens_value = matches!(c, '"' | '\'')
                    || (c == '`' && VALUE_TYPES.iter().any(|t| redacted.ends_with(t)));
                redacted.push(c);
                if opens_value {
                    quote = Some(c);
                }
            }
        }
    }
    if quote.is_some() {
        redacted.push_str("***");
    }
    redacted
}

#[cfg(test)]
mod tests {
    //! Configuration precedence tests
    //!
    //! These tests validate the configuration loading precedence:
    //! 1. Command line -c/--config (highest precedence)
    //! 2. `COSMIAN_KMS_CONF` environment variable
    //! 3. Default system path
    //! 4. Command line arguments and environment variables (lowest precedence)
    //!
    //! Each test runs through [`with_clean_env`], which clears `COSMIAN_KMS_CONF`
    //! and points `get_default_config_path()` (via `TEST_DEFAULT_CONF_PATH_ENV_VAR`,
    //! a `#[cfg(test)]`-only override) at a private, unique-per-call temp path
    //! instead of the real system path. This keeps tests independent of one
    //! another and safe to run in parallel, including under `cargo-nextest`,
    //! which runs every test in its own process.

    use std::{
        fs,
        path::{Path, PathBuf},
        sync::Mutex,
        time::{SystemTime, UNIX_EPOCH},
    };

    use cosmian_logger::debug;

    use super::{ClapConfig, ZeroizingTomlValueOnDrop};

    #[test]
    fn config_toml_values_are_zeroized_on_drop() {
        let mut value: toml::Value = toml::from_str(
            r#"pin = "literal-pin"
                            nested = ["resolved-pin"]"#,
        )
        .expect("test TOML parses");

        {
            let _guard = ZeroizingTomlValueOnDrop(&mut value);
        }

        assert_eq!(value["pin"].as_str(), Some(""));
        assert_eq!(value["nested"][0].as_str(), Some(""));
    }

    /// The Windows installer ships `pkg/kms.toml` and the service loads it as is: it must
    /// deserialize on every OS, without unknown keys (a Windows-only cfg gate on a config
    /// field makes the service fail at startup).
    #[test]
    fn packaged_kms_toml_is_accepted() {
        let value: toml::Value = toml::from_str(include_str!("../../../../../pkg/kms.toml"))
            .expect("pkg/kms.toml is valid TOML");
        let mut unknown_fields: Vec<String> = Vec::new();
        serde_ignored::deserialize::<_, _, ClapConfig>(value, |path| {
            unknown_fields.push(path.to_string());
        })
        .expect("pkg/kms.toml deserializes into ClapConfig");
        assert!(
            unknown_fields.is_empty(),
            "unknown keys: {unknown_fields:?}"
        );
    }

    // Global mutex to serialize environment variable access across all tests
    static ENV_MUTEX: Mutex<()> = Mutex::new(());

    fn write_temp(contents: &str) -> PathBuf {
        let mut p = std::env::temp_dir();
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let thread_id = std::thread::current().id();
        let pid = std::process::id();
        let fname = format!("kms_test_conf_{pid}_{ts}_{thread_id:?}.toml");
        p.push(fname);
        fs::write(&p, contents).expect("write temp toml");
        p
    }

    fn cleanup_temp(path: &PathBuf) {
        drop(std::fs::remove_file(path));
    }

    /// Generates a unique temp file path, without creating the file.
    /// Used as the private "default config path" override for a single test
    /// call: the path must start out non-existent so `default_path_exists()`
    /// reports `false` until a test explicitly writes to it.
    fn write_temp_path_only() -> PathBuf {
        let mut p = std::env::temp_dir();
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let thread_id = std::thread::current().id();
        let pid = std::process::id();
        let fname = format!("kms_test_default_conf_{pid}_{ts}_{thread_id:?}.toml");
        p.push(fname);
        p
    }

    #[expect(
        unsafe_code,
        reason = "std::env::set_var/remove_var are unsafe in edition 2024; callers serialise on ENV_MUTEX"
    )]
    fn with_clean_env<F, R>(f: F) -> R
    where
        F: FnOnce() -> R,
    {
        // Acquire mutex to serialize environment variable access.
        // Use unwrap_or_else to recover from a poisoned mutex (caused by a
        // previous test panicking while holding the lock) so that one test
        // failure does not cascade into all subsequent tests.
        let _guard = ENV_MUTEX
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        // Save current env state
        let original_env = std::env::var("COSMIAN_KMS_CONF").ok();
        let original_default_override = std::env::var(super::TEST_DEFAULT_CONF_PATH_ENV_VAR).ok();

        // Clear env
        // SAFETY: `ENV_MUTEX` is held, so no other test thread reads or writes the environment.
        unsafe {
            std::env::remove_var("COSMIAN_KMS_CONF");
        }

        // Point the "default config path" at a private, unique-per-call temp
        // path instead of the real system path (`/etc/cosmian/kms.toml`).
        // This is what makes these tests safe under `cargo-nextest`, which
        // runs every test in its own process: each call gets its own path,
        // so there is no shared file for concurrent test processes to race
        // on, and no dependency on write access to the real system path.
        let default_override_path = write_temp_path_only();
        // SAFETY: `ENV_MUTEX` is still held, see above.
        unsafe {
            std::env::set_var(
                super::TEST_DEFAULT_CONF_PATH_ENV_VAR,
                default_override_path.display().to_string(),
            );
        }

        // Run test
        let result = f();

        // Restore original env state
        // SAFETY: `ENV_MUTEX` is still held, see above.
        match original_env {
            Some(val) => unsafe { std::env::set_var("COSMIAN_KMS_CONF", val) },
            None => unsafe { std::env::remove_var("COSMIAN_KMS_CONF") },
        }
        // SAFETY: `ENV_MUTEX` is still held, see above.
        match original_default_override {
            Some(val) => unsafe {
                std::env::set_var(super::TEST_DEFAULT_CONF_PATH_ENV_VAR, val);
            },
            None => unsafe { std::env::remove_var(super::TEST_DEFAULT_CONF_PATH_ENV_VAR) },
        }
        cleanup_temp(&default_override_path);

        result
        // Mutex is automatically released when _guard goes out of scope
    }

    #[expect(
        unsafe_code,
        reason = "std::env::set_var/remove_var are unsafe in edition 2024; callers serialise on ENV_MUTEX"
    )]
    fn set_var(key: &str, value: &Path) {
        // SAFETY: callers hold `ENV_MUTEX`, so no other thread reads or writes the environment.
        unsafe {
            std::env::set_var(key, value.display().to_string());
        }
    }

    fn default_path_exists() -> bool {
        std::path::Path::new(&super::get_default_config_path()).exists()
    }

    #[test]
    fn precedence_cli_config_over_env_and_default() {
        with_clean_env(|| {
            let cli_file = write_temp("[http]\nport=12345\n");
            let env_file = write_temp("[http]\nport=54321\n");
            set_var("COSMIAN_KMS_CONF", &env_file);
            // Command line args like --port are completely ignored when -c config file is used
            let args = vec!["kms", "-c", cli_file.to_str().unwrap(), "--port", "9999"];
            let cfg = ClapConfig::load_from_args(args).expect("load from args");
            assert_eq!(
                cfg.http.port, 12345,
                "-c config file takes precedence and ignores all other args"
            );
            cleanup_temp(&cli_file);
            cleanup_temp(&env_file);
        });
    }

    /// `--support-bundle` is not a TOML key: it must survive loading the `-c` file.
    #[test]
    fn support_bundle_flag_survives_config_file_load() {
        with_clean_env(|| {
            let file = write_temp("[http]\nport=12345\n");
            let path = file.to_str().unwrap();
            let with_flag = ClapConfig::load_from_args(["kms", "-c", path, "--support-bundle"])
                .expect("load with flag");
            assert!(with_flag.support_bundle);
            assert_eq!(with_flag.http.port, 12345);
            let without = ClapConfig::load_from_args(["kms", "-c", path]).expect("load");
            assert!(!without.support_bundle);
            cleanup_temp(&file);
        });
    }

    #[test]
    fn precedence_env_config_over_default() {
        with_clean_env(|| {
            // Create a unique temp file to simulate the COSMIAN_KMS_CONF file
            let env_file = write_temp("[http]\nport=23456\n");
            set_var("COSMIAN_KMS_CONF", &env_file);

            // Command line args are completely ignored when env config file exists
            let args = vec!["kms", "--port", "1111"];
            let cfg = ClapConfig::load_from_args(args).expect("load from args");
            assert_eq!(
                cfg.http.port, 23456,
                "env config file ignores all command line args"
            );

            cleanup_temp(&env_file);
        });
    }

    /// RAII guard that removes a file when dropped, ensuring cleanup even on panic.
    struct RemoveOnDrop(PathBuf);
    impl Drop for RemoveOnDrop {
        fn drop(&mut self) {
            drop(std::fs::remove_file(&self.0));
        }
    }

    #[test]
    fn precedence_default_config_loads_without_args() {
        with_clean_env(|| {
            if default_path_exists() {
                eprintln!(
                    "Skipping precedence_default_config_loads_without_args: default config \
                     already exists"
                );
                return;
            }
            let default_content = "[http]\nport=34567\n";
            let default_path = PathBuf::from(super::get_default_config_path());
            if let Some(parent) = default_path.parent() {
                drop(std::fs::create_dir_all(parent));
            }
            if std::fs::write(&default_path, default_content).is_ok() {
                let _cleanup = RemoveOnDrop(default_path);
                // No extra args beyond the binary name → config file is loaded
                let args = vec!["kms"];
                let cfg = ClapConfig::load_from_args(args).expect("load from args");
                assert_eq!(
                    cfg.http.port, 34567,
                    "default config file should be loaded when no extra args are given"
                );
            } else {
                eprintln!(
                    "Skipping precedence_default_config_loads_without_args: cannot write to \
                     default path"
                );
            }
        });
    }

    #[test]
    fn default_config_with_extra_args_is_error() {
        with_clean_env(|| {
            if default_path_exists() {
                eprintln!(
                    "Skipping default_config_with_extra_args_is_error: default config already \
                     exists"
                );
                return;
            }
            let default_content = "[http]\nport=34567\n";
            let default_path = PathBuf::from(super::get_default_config_path());
            if let Some(parent) = default_path.parent() {
                drop(std::fs::create_dir_all(parent));
            }
            if std::fs::write(&default_path, default_content).is_ok() {
                let _cleanup = RemoveOnDrop(default_path);
                // Extra CLI args when a default config exists should be rejected
                let args = vec!["kms", "--port", "2222"];
                let res = ClapConfig::load_from_args(args);
                assert!(
                    res.is_err(),
                    "should error when default config exists and extra args are given"
                );
                let err_msg = res.unwrap_err().to_string();
                assert!(
                    err_msg.contains("extra command-line arguments were also provided"),
                    "error message should mention extra args conflict: {err_msg}"
                );
            } else {
                eprintln!(
                    "Skipping default_config_with_extra_args_is_error: cannot write to default \
                     path"
                );
            }
        });
    }

    /// `sudo cosmian_kms --support-bundle` with the default config file present must not be
    /// rejected as "extra command-line arguments", and must keep the flag.
    #[test]
    fn default_config_accepts_support_bundle_flag() {
        with_clean_env(|| {
            if default_path_exists() {
                eprintln!(
                    "Skipping default_config_accepts_support_bundle_flag: default config \
                     already exists"
                );
                return;
            }
            let default_path = PathBuf::from(super::get_default_config_path());
            if let Some(parent) = default_path.parent() {
                drop(std::fs::create_dir_all(parent));
            }
            if std::fs::write(&default_path, "[http]\nport=34567\n").is_ok() {
                let _cleanup = RemoveOnDrop(default_path);
                let cfg = ClapConfig::load_from_args(["kms", "--support-bundle"])
                    .expect("--support-bundle is allowed with a default config file");
                assert!(cfg.support_bundle);
                assert_eq!(cfg.http.port, 34567);
            } else {
                eprintln!(
                    "Skipping default_config_accepts_support_bundle_flag: cannot write to \
                     default path"
                );
            }
        });
    }

    #[test]
    fn env_config_nonexistent_falls_back_to_args() {
        with_clean_env(|| {
            set_var(
                "COSMIAN_KMS_CONF",
                &PathBuf::from("/nonexistent/config.toml"),
            );
            if default_path_exists() {
                eprintln!(
                    "Skipping env_config_nonexistent_falls_back_to_args: default config exists"
                );
                return;
            }
            let args = vec!["kms", "--port", "5555"];
            let cfg = ClapConfig::load_from_args(args).expect("load from args");
            assert_eq!(
                cfg.http.port, 5555,
                "nonexistent env config should fall back to args"
            );
        });
    }

    #[test]
    fn uses_args_when_no_files() {
        with_clean_env(|| {
            if default_path_exists() {
                // Avoid false negative if a real default file is present on dev box
                eprintln!("Skipping uses_args_when_no_files: default config path exists");
                return;
            }
            let args = vec!["kms", "--port", "7777"]; // should be honored
            let cfg = ClapConfig::load_from_args(args).expect("load from args");
            assert_eq!(cfg.http.port, 7777);
        });
    }

    #[test]
    fn error_when_cli_file_missing() {
        with_clean_env(|| {
            let args = vec!["kms", "-c", "/non/existent/xxxx__nope.toml"];
            let res = ClapConfig::load_from_args(args);
            assert!(res.is_err(), "should error for missing -c file");
            let err_msg = res.unwrap_err().to_string();
            assert!(err_msg.contains("Configuration file specified with -c/--config not found"));
        });
    }

    #[test]
    fn error_when_cli_file_invalid_toml() {
        with_clean_env(|| {
            let invalid_file = write_temp("invalid toml content [[[");
            let args = vec!["kms", "-c", invalid_file.to_str().unwrap()];
            let res = ClapConfig::load_from_args(args);
            assert!(res.is_err(), "should error for invalid toml file");
            let err_msg = res.unwrap_err().to_string();
            assert!(err_msg.contains("Cannot parse kms server config"));
            cleanup_temp(&invalid_file);
        });
    }

    /// A parse error names the line, never the file content: an HSM configuration reload logs
    /// it, and the file holds secrets.
    #[test]
    fn invalid_toml_error_does_not_quote_the_file() {
        with_clean_env(|| {
            let invalid_file = write_temp(
                "hsm_model = \"softhsm2\"\nhsm_password = [\"secret-pin-1794\"]\n[[[broken\n",
            );
            let args = vec!["kms", "-c", invalid_file.to_str().unwrap()];
            let err_msg = ClapConfig::load_from_args(args).unwrap_err().to_string();
            cleanup_temp(&invalid_file);
            assert!(err_msg.contains("line 3"), "{err_msg}");
            assert!(!err_msg.contains("secret-pin-1794"), "{err_msg}");
        });
    }

    /// A type error names the expected type, never the value it found.
    #[test]
    fn type_error_does_not_quote_the_value() {
        with_clean_env(|| {
            let file = write_temp(
                "hsm_model = \"softhsm2\"\nhsm_slot = [1]\nhsm_password = \"secret-pin-1794\"\n",
            );
            let args = vec!["kms", "-c", file.to_str().unwrap()];
            let err_msg = ClapConfig::load_from_args(args).unwrap_err().to_string();
            cleanup_temp(&file);
            assert!(err_msg.contains("Cannot deserialize"), "{err_msg}");
            assert!(!err_msg.contains("secret-pin-1794"), "{err_msg}");
        });
    }

    #[test]
    fn quoted_runs_are_redacted() {
        assert_eq!(
            super::redact_quoted(r#"invalid type: string "1234", expected `a sequence`"#),
            r#"invalid type: string "***", expected `a sequence`"#
        );
        assert_eq!(
            super::redact_quoted("invalid type: integer `12345678`, expected a string"),
            "invalid type: integer `***`, expected a string"
        );
        assert_eq!(
            super::redact_quoted("unknown field `hsm_password`, expected `hsm_password`"),
            "unknown field `hsm_password`, expected `hsm_password`"
        );
        assert_eq!(super::redact_quoted("no quote"), "no quote");
        assert_eq!(
            super::redact_quoted("unterminated 'abc"),
            "unterminated '***"
        );
        assert_eq!(super::redact_quoted(""), "");
    }

    #[test]
    #[expect(
        unsafe_code,
        reason = "std::env::set_var/remove_var are unsafe in edition 2024; callers serialise on ENV_MUTEX"
    )]
    fn complete_precedence_chain() {
        with_clean_env(|| {
            // Test the complete precedence: -c > COSMIAN_KMS_CONF > default > args
            let cli_file = write_temp("[http]\nport=11111\n");
            let env_file = write_temp("[http]\nport=22222\n");

            // 1. CLI config wins over everything
            set_var("COSMIAN_KMS_CONF", &env_file);
            let args = vec!["kms", "-c", cli_file.to_str().unwrap(), "--port", "9999"];
            let cfg = ClapConfig::load_from_args(args).expect("load from args");
            assert_eq!(cfg.http.port, 11111, "CLI config should win");

            // 2. Test env config in a separate isolated scope
            cleanup_temp(&cli_file);

            let args = vec!["kms", "--port", "8888"];
            let cfg = ClapConfig::load_from_args(args).expect("load from args");
            assert_eq!(
                cfg.http.port, 22222,
                "Env config should win when no CLI config"
            );

            cleanup_temp(&env_file);

            // 3. Clear env var and test args win when no config files
            // SAFETY: called inside `with_clean_env`, which holds `ENV_MUTEX`; no other test thread touches the environment.
            unsafe {
                std::env::remove_var("COSMIAN_KMS_CONF");
            }
            if !default_path_exists() {
                let args = vec!["kms", "--port", "7777"];
                let cfg = ClapConfig::load_from_args(args).expect("load from args");
                assert_eq!(cfg.http.port, 7777, "Args should win when no config files");
            }
        });
    }

    #[test]
    fn test_server_configuration_file() {
        let conf = ClapConfig::default();
        let conf_str = toml::to_string_pretty(&conf).unwrap();
        debug!("Configuration TOML: {conf_str}");
    }

    /// The startup log prints `ClapConfig` with `{:?}`: credentials embedded in `--opa-url`
    /// must not appear in it.
    #[test]
    fn test_debug_redacts_opa_url_credentials() {
        let mut conf = ClapConfig::default();
        conf.opa.opa_url = Some("https://kms:hunter2@opa.example.org:8181".to_owned());
        let debug = format!("{conf:?}");
        assert!(!debug.contains("hunter2"), "{debug}");
        assert!(
            debug.contains("https://***@opa.example.org:8181/"),
            "{debug}"
        );
    }

    #[test]
    fn test_server_idp() {
        let mut conf = ClapConfig::default();
        conf.idp_auth.jwt_auth_provider = Some(vec![
            "https://issuer1.example.com,jwks_uri_1,audience1,audience2".to_owned(),
            "https://issuer2.example.com,,audience3".to_owned(),
            "https://issuer3.example.com".to_owned(),
        ]);
        let conf_str = toml::to_string_pretty(&conf).unwrap();
        debug!("Configuration TOML: {conf_str}");
    }

    // ── Strict TOML parsing tests ──────────────────────────────────────────────────

    /// An unknown top-level key must be rejected when loading from a config file.
    #[test]
    fn unknown_top_level_key_is_rejected() {
        with_clean_env(|| {
            // "typo_database" is not a valid ClapConfig key
            let bad_file = write_temp("[http]\nport = 9998\n\ntypo_database = \"sqlite\"\n");
            let args = vec!["kms", "-c", bad_file.to_str().unwrap()];
            let res = ClapConfig::load_from_args(args);
            assert!(
                res.is_err(),
                "unknown top-level key must cause a parse error"
            );
            let err_msg = res.unwrap_err().to_string();
            assert!(
                err_msg.contains("Unknown key(s)") || err_msg.contains("typo_database"),
                "error message must identify the unknown key; got: {err_msg}"
            );
            cleanup_temp(&bad_file);
        });
    }

    /// An unknown key inside a nested table (`[http]`) must be rejected.
    #[test]
    fn unknown_nested_key_is_rejected() {
        with_clean_env(|| {
            // "typo_port" is not a valid field inside [http]
            let bad_file = write_temp("[http]\nport = 9998\ntypo_port = 1234\n");
            let args = vec!["kms", "-c", bad_file.to_str().unwrap()];
            let res = ClapConfig::load_from_args(args);
            assert!(
                res.is_err(),
                "unknown key inside [http] section must cause a parse error"
            );
            let err_msg = res.unwrap_err().to_string();
            assert!(
                err_msg.contains("typo_port") || err_msg.contains("unknown field"),
                "error message must identify the unknown nested key; got: {err_msg}"
            );
            cleanup_temp(&bad_file);
        });
    }

    /// A valid minimal config must still load successfully (regression guard).
    #[test]
    fn valid_minimal_config_loads_ok() {
        with_clean_env(|| {
            let good_file = write_temp("[http]\nport = 9998\n");
            let args = vec!["kms", "-c", good_file.to_str().unwrap()];
            let res = ClapConfig::load_from_args(args);
            assert!(
                res.is_ok(),
                "valid config must still load successfully: {:?}",
                res.err()
            );
            cleanup_temp(&good_file);
        });
    }

    /// `main.rs` (at `info`) and `ServerParams::try_from` (at `debug`) log `ClapConfig` with
    /// `{:#?}`: the XKS secret must not appear.
    #[test]
    fn debug_masks_aws_xks_secret_access_key() {
        let mut conf = ClapConfig::default();
        conf.aws_xks_config.enable = true;
        conf.aws_xks_config.sigv4_secret_access_key = Some("xks-secret-value".to_owned());
        let debug = format!("{conf:#?}");
        assert!(!debug.contains("xks-secret-value"), "{debug}");
        assert!(debug.contains("aws_xks_sigv4_secret_access_key"), "{debug}");
    }

    #[test]
    fn secret_flags_on_command_line_detects_flags() {
        let args = |v: &[&str]| v.iter().map(std::ffi::OsString::from).collect::<Vec<_>>();
        assert_eq!(
            super::secret_flags_on_command_line(args(&[
                "kms",
                "--hsm-password=x",
                "--ceremony-secret",
                "y",
                "--port",
                "1"
            ])),
            ["--hsm-password", "--ceremony-secret"]
        );
        // Connection strings are flagged only when they embed credentials.
        assert_eq!(
            super::secret_flags_on_command_line(args(&[
                "kms",
                "--database-url",
                "postgresql://kms:pw@db:5432/kms"
            ])),
            ["--database-url"]
        );
        assert_eq!(
            super::secret_flags_on_command_line(args(&[
                "kms",
                "--database-url=postgresql://db:5432/kms"
            ])),
            Vec::<&str>::new()
        );
    }

    #[test]
    fn hsm_transport_key_parses_a_single_uid() {
        let cli = ClapConfig::load_from_args([
            "cosmian_kms",
            "--print-default-config",
            "--hsm-transport-key",
            "tk_cert",
        ])
        .expect("cli");
        assert_eq!(cli.hsm_transport_key.as_deref(), Some("tk_cert"));

        let dir = tempfile::tempdir().expect("tmp");
        let path = dir.path().join("kms.toml");
        let load = |toml: &str| {
            std::fs::write(&path, toml).expect("write");
            ClapConfig::load_from_args([
                "cosmian_kms".to_owned(),
                "-c".to_owned(),
                path.display().to_string(),
            ])
        };
        assert_eq!(
            load("hsm_transport_key = \"tk_cert\"\n")
                .expect("toml")
                .hsm_transport_key
                .as_deref(),
            Some("tk_cert")
        );
        load("hsm_transport_key = [\"a\", \"b\"]\n").expect_err("a list is not a single UID");
    }

    /// `[kmip] certify_default_ca_uid` is read from the TOML file and the command line, and is
    /// unset by default.
    #[test]
    fn kmip_certify_default_ca_uid_parses() {
        with_clean_env(|| {
            let uid = |args: &[&str]| {
                ClapConfig::load_from_args(args.iter().copied())
                    .expect("load from args")
                    .kmip_policy
                    .certify_default_ca_uid
            };
            assert_eq!(uid(&["kms"]), None);
            assert_eq!(
                uid(&["kms", "--kmip-certify-default-ca-uid", "ca"]).as_deref(),
                Some("ca")
            );

            let dir = tempfile::tempdir().expect("tmp");
            let path = dir.path().join("kms.toml");
            std::fs::write(&path, "[kmip]\ncertify_default_ca_uid = \"ca\"\n").expect("write");
            let path = path.display().to_string();
            assert_eq!(uid(&["kms", "-c", &path]).as_deref(), Some("ca"));
        });
    }

    /// `json_spec_names` is on by default (#1687): `false` turns it off from the command line,
    /// and the bare flag accepted by 5.32 still means `true`. `KMS_KMIP_JSON_SPEC_NAMES` goes
    /// through the same value parser; it is not set here because tests outside `ENV_MUTEX` also
    /// parse the environment.
    #[test]
    fn kmip_json_spec_names_command_line() {
        with_clean_env(|| {
            let parse = |args: &[&str]| {
                ClapConfig::load_from_args(args.iter().copied())
                    .expect("load from args")
                    .kmip_policy
                    .json_spec_names
            };
            assert!(parse(&["kms"]));
            assert!(parse(&["kms", "--kmip-json-spec-names"]));
            assert!(parse(&["kms", "--kmip-json-spec-names", "--port", "1"]));
            assert!(parse(&["kms", "--kmip-json-spec-names", "true"]));
            assert!(!parse(&["kms", "--kmip-json-spec-names", "false"]));
            assert!(!parse(&["kms", "--kmip-json-spec-names=false"]));
            for invalid in ["maybe", "False", ""] {
                let error = <ClapConfig as clap::Parser>::try_parse_from([
                    "kms",
                    "--kmip-json-spec-names",
                    invalid,
                ])
                .map(|_| ())
                .expect_err(invalid);
                assert_eq!(
                    error.kind(),
                    clap::error::ErrorKind::InvalidValue,
                    "{invalid}"
                );
            }
        });
    }
}
