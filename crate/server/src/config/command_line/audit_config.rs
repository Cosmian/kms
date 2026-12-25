use std::path::PathBuf;

use clap::{Args, ValueEnum};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};

/// Default capacity of the bounded in-memory channel between request threads and
/// the audit writer task.
///
/// 4 096 events × ~500 B/event ≈ 2 MiB peak.  This absorbs ~4 seconds of
/// sustained load at 1 000 req/s on `NVMe` storage (one `fsync` ≈ 1 ms).
pub(crate) const DEFAULT_AUDIT_CHANNEL_CAPACITY: usize = 4_096;

/// Default number of events between two signed checkpoints.
pub(crate) const DEFAULT_AUDIT_CHECKPOINT_EVENTS: u64 = 1_000;

/// Default maximum delay (seconds) between two signed checkpoints.
pub(crate) const DEFAULT_AUDIT_CHECKPOINT_SECONDS: u64 = 300;

/// Configuration for the file-based audit log sub-section.
#[derive(Debug, Default, Args, Deserialize, Serialize, Clone)]
#[serde(default)]
pub struct AuditFileConfig {
    /// Path to the JSONL audit log file.
    ///
    /// When `--audit-enable` is set and this option is omitted, the file
    /// defaults to `<root-data-path>/audit.jsonl`.
    #[clap(
        long = "audit-file-path",
        env = "KMS_AUDIT_FILE_PATH",
        verbatim_doc_comment
    )]
    #[serde(rename = "path")]
    pub audit_file_path: Option<PathBuf>,

    /// Stops all further writes once the audit file reaches this many bytes.
    ///
    /// The event that would reach this size is replaced by a final
    /// `audit:size-cap-reached` event. Later events are dropped according to
    /// `--audit-failure-mode` until the log is remediated and the KMS is restarted.
    ///
    /// Omitted (the default) means unlimited. Must be > 0 when set.
    #[clap(
        long = "audit-file-max-size-bytes",
        env = "KMS_AUDIT_FILE_MAX_SIZE_BYTES",
        verbatim_doc_comment
    )]
    #[serde(rename = "max_size_bytes")]
    pub audit_file_max_size_bytes: Option<u64>,
}

/// Configuration for the `PostgreSQL` audit log sub-section.
#[derive(Default, Args, Deserialize, Serialize, Clone)]
#[serde(default)]
pub struct AuditPostgresConfig {
    /// `PostgreSQL` connection URL for the audit database.
    ///
    /// When set, audit events are written to this `PostgreSQL` database instead of the
    /// JSONL file — backend selection is config-time only, based solely on whether this
    /// is set; there is no runtime fallback between the two: a connectivity failure at
    /// startup still aborts the server. If `--audit-file-path` is also set, it is only
    /// used to log a warning that it's ignored (or, on connection failure, that it is
    /// NOT used as a fallback). This database MUST be a different database than the
    /// main object-storage database (`--database-url`) when that database is also
    /// `PostgreSQL` — the server refuses to start otherwise, since sharing one database
    /// would let the KMS's own object-store role bypass the audit database's
    /// append-only grants.
    #[clap(
        long = "audit-postgres-url",
        env = "KMS_AUDIT_POSTGRES_URL",
        verbatim_doc_comment
    )]
    #[serde(rename = "url")]
    pub audit_postgres_url: Option<String>,

    /// Identifies this KMS instance's audit hash chain when using the `PostgreSQL`
    /// backend.
    ///
    /// Must be STABLE across restarts and UNIQUE per KMS instance sharing the same audit
    /// database — a second instance reusing an `instance_id` is rejected at startup by an
    /// advisory-lock check, before any event is written. Required (no default) when
    /// `--audit-postgres-url` is set. Kubernetes deployments should set this from the
    /// `StatefulSet` ordinal or the downward API, not an ephemeral pod hostname.
    #[clap(
        long = "audit-instance-id",
        env = "KMS_AUDIT_INSTANCE_ID",
        verbatim_doc_comment
    )]
    #[serde(rename = "instance_id")]
    pub audit_instance_id: Option<String>,
}

// Manual impl so `audit_postgres_url` is never printed in plaintext: keep this in sync
// with `AuditBackendParams`'s own redacted `Debug` impl.
impl std::fmt::Debug for AuditPostgresConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditPostgresConfig")
            .field(
                "audit_postgres_url",
                &self
                    .audit_postgres_url
                    .as_deref()
                    .map(cosmian_kms_server_database::redact_connection_string),
            )
            .field("audit_instance_id", &self.audit_instance_id)
            .finish()
    }
}

/// Configuration for the structured audit event pipeline.
///
/// Audit logging is **disabled by default**.  Enable it with `--audit-enable`
/// or by setting the environment variable `KMS_AUDIT_ENABLE=true`.
///
/// When enabled, every KMIP operation (including authentication failures) is
/// appended as a tamper-evident JSON line to the audit file, and each entry
/// carries a SHA-256 hash chain so the log can be verified offline with
/// `ckms audit verify --path <file>`.
///
/// Compliance: PCI-DSS Req. 10, HIPAA §164.312(b), NIST SP 800-66r2.
#[derive(Debug, Default, Args, Deserialize, Serialize, Clone)]
#[serde(default)]
pub struct AuditConfig {
    /// Enable the structured audit event pipeline.
    ///
    /// When disabled (the default) no audit file is created and no background
    /// writer task is spawned.  The value can also be toggled at config-file
    /// level (`[audit] enable = true`).
    #[clap(
        long = "audit-enable",
        env = "KMS_AUDIT_ENABLE",
        default_value = "false"
    )]
    #[serde(rename = "enabled", alias = "enable")]
    pub audit_enable: bool,

    #[clap(flatten)]
    #[serde(rename = "file")]
    pub file: AuditFileConfig,

    #[clap(flatten)]
    #[serde(rename = "postgres")]
    pub postgres: AuditPostgresConfig,

    /// Capacity of the bounded in-memory channel between request threads and the
    /// audit writer task.
    ///
    /// When the channel is full, incoming events are dropped (non-blocking) and
    /// an `error!` is logged.  Each event is ≈500 B, so the default (4 096 × 500 B
    /// ≈ 2 MiB) absorbs short bursts without blocking request threads.
    ///
    /// Must be ≥ 1.  Raise this value if you see `"AuditFileStore: channel full"`
    /// in the server log under sustained high load.
    #[clap(
        long = "audit-channel-capacity",
        env = "KMS_AUDIT_CHANNEL_CAPACITY",
        default_value_t = DEFAULT_AUDIT_CHANNEL_CAPACITY,
        verbatim_doc_comment
    )]
    #[serde(rename = "channel_capacity", default = "default_channel_capacity")]
    pub audit_channel_capacity: usize,

    /// Only set this if the KMS sits behind a reverse proxy or load balancer.
    ///
    /// When set, `X-Forwarded-For` is trusted only if the direct TCP peer is one of the
    /// proxy addresses listed here; the client address is then the rightmost entry that is
    /// not itself a listed proxy. It is recorded as the audit `client_ip` and keys the EST/SCEP
    /// failed-authentication lockout. This must be scoped to your proxy's own address(es) —
    /// trusting it from any peer lets a remote attacker forge `client_ip` in the audit trail.
    ///
    /// Format: comma-separated IP addresses or CIDR blocks, e.g.
    /// `"10.0.0.0/8,172.16.0.0/12"`. Single IPs can be expressed as `/32` (IPv4)
    /// or `/128` (IPv6).
    #[clap(
        long = "audit-trusted-proxy-cidrs",
        env = "KMS_AUDIT_TRUSTED_PROXY_CIDRS",
        value_delimiter = ',',
        verbatim_doc_comment
    )]
    #[serde(rename = "trusted_proxy_cidrs", default)]
    pub audit_trusted_proxy_cidrs: Vec<IpNet>,

    /// What to do when an audit event cannot be queued (channel full or writer dead).
    ///
    /// `continue` (default): log the error, keep serving normally.
    /// `reject`: return HTTP 503 to the client. The KMIP operation has already
    /// executed at this point — this signals that its outcome was not recorded,
    /// it does not prevent the operation from completing.
    #[clap(
        long = "audit-failure-mode",
        env = "KMS_AUDIT_FAILURE_MODE",
        default_value = "continue",
        verbatim_doc_comment
    )]
    #[serde(rename = "failure_mode", default)]
    pub audit_failure_mode: AuditFailureMode,

    /// Fail-closed audit: refuse any operation whose audit record cannot be stored.
    ///
    /// When set, every request first writes an `audit:intent` record and waits for it
    /// to be durably stored (file `fsync` / PostgreSQL commit). If that fails, the server
    /// returns HTTP 503 / KMIP `OperationFailed` and runs nothing. The outcome record is
    /// then awaited too. The server refuses to start on a broken audit hash chain.
    /// This supersedes `--audit-failure-mode`.
    #[clap(
        long = "audit-fail-closed",
        env = "KMS_AUDIT_FAIL_CLOSED",
        default_value = "false",
        verbatim_doc_comment
    )]
    #[serde(rename = "fail_closed", default)]
    pub audit_fail_closed: bool,

    /// Audit backlog (queued writer messages) at which `/health` reports the audit
    /// pipeline as down.
    ///
    /// `0` (the default) means the full `--audit-channel-capacity`. Otherwise it must be
    /// between 1 and `--audit-channel-capacity`.
    #[clap(
        long = "audit-max-backlog",
        env = "KMS_AUDIT_MAX_BACKLOG",
        default_value_t = 0,
        verbatim_doc_comment
    )]
    #[serde(rename = "max_backlog")]
    pub audit_max_backlog: usize,

    #[clap(flatten)]
    #[serde(rename = "checkpoint")]
    pub checkpoint: AuditCheckpointConfig,
}

/// Configuration for periodic signed (and optionally timestamped) audit checkpoints.
#[derive(Args, Deserialize, Serialize, Clone)]
#[serde(default)]
pub struct AuditCheckpointConfig {
    /// UID of the private key that signs checkpoints (EC, RSA, Ed25519 or ML-DSA).
    ///
    /// EC keys sign with ECDSA over SHA-256; ML-DSA keys (FIPS 204) sign the raw message.
    /// Setting it enables checkpoints. The key must be usable for Sign by the server's
    /// default username (`--default-username`). Verify with `ckms audit verify
    /// --checkpoint-key <public key PEM>`.
    #[clap(
        long = "audit-signing-key",
        env = "KMS_AUDIT_SIGNING_KEY",
        verbatim_doc_comment
    )]
    #[serde(rename = "signing_key")]
    pub audit_signing_key: Option<String>,

    /// Write a checkpoint after this many audit events.
    #[clap(
        long = "audit-checkpoint-events",
        env = "KMS_AUDIT_CHECKPOINT_EVENTS",
        default_value_t = DEFAULT_AUDIT_CHECKPOINT_EVENTS,
        verbatim_doc_comment
    )]
    #[serde(rename = "every_events")]
    pub audit_checkpoint_events: u64,

    /// Write a checkpoint at least this often (seconds) when new events exist.
    #[clap(
        long = "audit-checkpoint-seconds",
        env = "KMS_AUDIT_CHECKPOINT_SECONDS",
        default_value_t = DEFAULT_AUDIT_CHECKPOINT_SECONDS,
        verbatim_doc_comment
    )]
    #[serde(rename = "every_seconds")]
    pub audit_checkpoint_seconds: u64,

    /// URL of an RFC 3161 time-stamping authority; each checkpoint signature is
    /// timestamped through it. Requires `--audit-signing-key`.
    #[clap(
        long = "audit-tsa-url",
        env = "KMS_AUDIT_TSA_URL",
        verbatim_doc_comment
    )]
    #[serde(rename = "tsa_url")]
    pub audit_tsa_url: Option<String>,
}

// Manual impl: a TSA URL may carry `user:password@` (rejected at validation, but the raw
// config is debug-logged before that), so it must never be printed in plaintext.
impl std::fmt::Debug for AuditCheckpointConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditCheckpointConfig")
            .field("audit_signing_key", &self.audit_signing_key)
            .field("audit_checkpoint_events", &self.audit_checkpoint_events)
            .field("audit_checkpoint_seconds", &self.audit_checkpoint_seconds)
            .field(
                "audit_tsa_url",
                &self.audit_tsa_url.as_deref().map(redact_url_userinfo),
            )
            .finish()
    }
}

/// Checks a TSA URL: `http(s)://` only, and no `user:password@` (credentials would leak into
/// logs, `Debug` output and the audit chain). Shared by the server and the configuration wizard.
pub fn validate_tsa_url(url: &str) -> Result<(), &'static str> {
    let rest = url
        .strip_prefix("http://")
        .or_else(|| url.strip_prefix("https://"))
        .ok_or("must be an http:// or https:// URL")?;
    if rest
        .split(['/', '?', '#'])
        .next()
        .is_some_and(|a| a.contains('@'))
    {
        return Err("must not contain credentials (user:password@)");
    }
    Ok(())
}

/// Replaces the `user:password@` part of a URL authority with `***@`.
fn redact_url_userinfo(url: &str) -> String {
    let Some((scheme, rest)) = url.split_once("://") else {
        return url.to_owned();
    };
    let (authority, tail) = rest.split_at(rest.find(['/', '?', '#']).unwrap_or(rest.len()));
    match authority.rsplit_once('@') {
        Some((_, host)) => format!("{scheme}://***@{host}{tail}"),
        None => url.to_owned(),
    }
}

impl Default for AuditCheckpointConfig {
    fn default() -> Self {
        Self {
            audit_signing_key: None,
            audit_checkpoint_events: DEFAULT_AUDIT_CHECKPOINT_EVENTS,
            audit_checkpoint_seconds: DEFAULT_AUDIT_CHECKPOINT_SECONDS,
            audit_tsa_url: None,
        }
    }
}

/// Controls what the KMS does when an audit event cannot be queued.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum AuditFailureMode {
    /// Log the error and keep serving — no service disruption (default).
    #[default]
    Continue,
    /// Return 503 to the client when the event could not be queued.
    Reject,
    /// Set by `--audit-fail-closed`; never a `--audit-failure-mode` value.
    #[value(skip)]
    #[serde(skip)]
    FailClosed,
}

/// Serde default helper for `AuditConfig::audit_channel_capacity`.
const fn default_channel_capacity() -> usize {
    DEFAULT_AUDIT_CHANNEL_CAPACITY
}

#[cfg(test)]
mod tests {
    use super::{AuditCheckpointConfig, AuditFileConfig};

    /// `max_size_bytes` must round-trip through TOML and only appear when set —
    /// `None` (the default, unlimited) is omitted like every other `Option` field
    /// in this config (see `ClapConfig`'s own serialization test for the pattern).
    #[test]
    fn max_size_bytes_appears_in_toml_only_when_set() {
        let unset = AuditFileConfig::default();
        let unset_toml = toml::to_string_pretty(&unset).expect("must serialize");
        assert!(
            !unset_toml.contains("max_size_bytes"),
            "unset max_size_bytes must be omitted, got:\n{unset_toml}"
        );

        let set = AuditFileConfig {
            audit_file_max_size_bytes: Some(1_073_741_824),
            ..AuditFileConfig::default()
        };
        let set_toml = toml::to_string_pretty(&set).expect("must serialize");
        assert!(
            set_toml.contains("max_size_bytes = 1073741824"),
            "set max_size_bytes must appear in TOML, got:\n{set_toml}"
        );

        let parsed: AuditFileConfig = toml::from_str(&set_toml).expect("must round-trip");
        assert_eq!(parsed.audit_file_max_size_bytes, Some(1_073_741_824));
    }

    #[test]
    fn tsa_url_credentials_are_never_debug_printed() {
        let config = AuditCheckpointConfig {
            audit_tsa_url: Some("https://user:secret@tsa.example:8443/ts?x=1".to_owned()),
            ..AuditCheckpointConfig::default()
        };
        let printed = format!("{config:?}");
        assert!(!printed.contains("secret"), "{printed}");
        assert!(
            printed.contains("https://***@tsa.example:8443/ts?x=1"),
            "{printed}"
        );
    }
}
