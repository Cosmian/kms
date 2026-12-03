//! `ckms audit` subcommands — read the audit trail directly from its storage backend,
//! no KMS server connection required.
//!
//! These commands bypass the normal `ClientConfig::load()` bootstrap so they
//! can be used offline (e.g. on an isolated audit workstation that has access to the
//! audit file or `PostgreSQL` database but not to the KMS server itself).
//!
//! Exactly one source: `--path` (the JSONL file) or `--audit-postgres-url` (connects
//! directly to the audit database). There is no UI equivalent for either — this is an
//! offline/operator utility operating on raw storage, not a KMS API the Web UI could call.
//!
//! Subcommands
//! ===========
//! * `export` — writes events to stdout (JSON or CEF v27)
//! * `verify` — validates the SHA-256 hash chain; exits non-zero if broken

use std::{
    collections::HashMap,
    ffi::OsString,
    io::{BufRead, BufReader, Write},
    path::{Path, PathBuf},
};

use clap::{Parser, Subcommand, ValueEnum};
use cosmian_kms_client::reexport::cosmian_kms_access::audit::{
    AuditEvent, AuditResult, CHECKPOINT_OPERATION, CheckpointDetails, checkpoint_message,
    sha256_file, timestamp_imprint, to_cef_line, to_cef_line_with_source, verify_chain_link,
    verify_event,
};
use cosmian_kms_crypto::openssl::tsa;
use cosmian_kms_server_database::{DbError, PgAuditReader};
use openssl::{
    hash::MessageDigest,
    pkey::{Id, PKey, PKeyRef, Public},
    rsa::Padding,
    sign::{RsaPssSaltlen, Verifier},
    x509::X509,
};

use crate::error::result::KmsCliResult;

/// Commands for managing and inspecting the KMS audit log.
///
/// These commands read the audit file directly — no running KMS server is
/// required.
#[derive(Subcommand, Debug)]
pub enum AuditCommands {
    /// Export audit events to stdout (JSON lines or CEF v27 format).
    Export(ExportAuditAction),
    /// Verify the SHA-256 hash chain of the audit file.
    Verify(VerifyAuditAction),
}

impl AuditCommands {
    /// Dispatch to the matching subcommand.
    ///
    /// # Errors
    /// Returns an error if the audit file cannot be read or if I/O fails.
    pub fn process(&self) -> KmsCliResult<()> {
        match self {
            Self::Export(action) => action.run(),
            Self::Verify(action) => action.run(),
        }
    }
}

/// Output format for `ckms audit export`.
#[derive(Debug, Clone, Copy, ValueEnum, Default)]
pub enum ExportFormat {
    /// Output each event as a JSON object (default — same as the stored format).
    #[default]
    Json,
    /// Output each event as a CEF v27 syslog line.
    Cef,
}

/// Selects exactly one audit source: the JSONL file or a `PostgreSQL` database.
/// Shared by `export` and `verify` so both commands accept the same flags.
#[derive(Parser, Debug, Default)]
pub struct AuditSourceArgs {
    /// Path to a JSONL audit log file (`export`), or a file or directory (`verify`).
    /// Used only when no source argument is given: falls back to `KMS_AUDIT_FILE_PATH`.
    #[clap(long, short = 'p')]
    pub path: Option<PathBuf>,

    /// `PostgreSQL` connection URL for the audit database, as an alternative to `--path`.
    /// Used only when no source argument is given: falls back to `KMS_AUDIT_POSTGRES_URL`.
    #[clap(long)]
    pub audit_postgres_url: Option<String>,

    /// Restrict a `--audit-postgres-url` source to a single KMS instance's chain.
    /// Omit to read every instance present in the database.
    // No `env`: KMS_AUDIT_INSTANCE_ID names the server's own chain and would silently narrow the command.
    #[clap(long)]
    pub audit_instance_id: Option<String>,
}

/// Source fallbacks, used only when no source option is given.
const ENV_FILE_PATH: &str = "KMS_AUDIT_FILE_PATH";
const ENV_POSTGRES_URL: &str = "KMS_AUDIT_POSTGRES_URL";

/// Resolved, exactly-one-of audit source.
#[derive(Debug)]
enum AuditSource {
    File(PathBuf),
    Postgres {
        url: String,
        /// `None` means every instance in the database.
        instance_id: Option<String>,
    },
}

impl AuditSourceArgs {
    /// Resolves the audit source from the options. Any of `--path`, `--audit-postgres-url`
    /// or `--audit-instance-id` disables the environment fallback; otherwise
    /// `KMS_AUDIT_POSTGRES_URL` wins over `KMS_AUDIT_FILE_PATH`, as on the server.
    /// Empty values count as unset.
    ///
    /// # Errors
    /// Returns an error unless exactly one source resolves, or if `--audit-instance-id` is
    /// empty or combined with a file source.
    fn resolve(&self) -> KmsCliResult<AuditSource> {
        self.resolve_with_env(|name| std::env::var_os(name))
    }

    /// [`Self::resolve`] with an injectable environment lookup, so tests need not mutate
    /// the process environment.
    fn resolve_with_env(
        &self,
        env: impl Fn(&str) -> Option<OsString>,
    ) -> KmsCliResult<AuditSource> {
        if self.audit_instance_id.as_deref() == Some("") {
            return Err(crate::error::KmsCliError::InvalidRequest(
                "--audit-instance-id must not be empty".to_owned(),
            ));
        }
        let arg_path = self
            .path
            .clone()
            .filter(|path| !path.as_os_str().is_empty());
        let arg_url = self
            .audit_postgres_url
            .clone()
            .filter(|url| !url.is_empty());

        let (path, url) =
            if arg_path.is_some() || arg_url.is_some() || self.audit_instance_id.is_some() {
                (arg_path, arg_url)
            } else {
                let env_path = env(ENV_FILE_PATH)
                    .filter(|path| !path.is_empty())
                    .map(PathBuf::from);
                let env_url = env(ENV_POSTGRES_URL)
                    .and_then(|url| url.into_string().ok())
                    .filter(|url| !url.is_empty());
                if env_url.is_some() {
                    (None, env_url)
                } else {
                    (env_path, None)
                }
            };

        match (path, url) {
            (Some(_), None) if self.audit_instance_id.is_some() => {
                Err(crate::error::KmsCliError::InvalidRequest(
                    "--audit-instance-id is only valid with --audit-postgres-url".to_owned(),
                ))
            }
            (Some(path), None) => Ok(AuditSource::File(path)),
            (None, Some(url)) => Ok(AuditSource::Postgres {
                url,
                instance_id: self.audit_instance_id.clone(),
            }),
            (Some(_), Some(_)) => Err(crate::error::KmsCliError::InvalidRequest(
                "--path and --audit-postgres-url are mutually exclusive — specify exactly one"
                    .to_owned(),
            )),
            (None, None) => Err(crate::error::KmsCliError::InvalidRequest(
                "one of --path or --audit-postgres-url is required".to_owned(),
            )),
        }
    }
}

/// Export audit events to stdout.
///
/// Each event is printed on its own line.  Use `--since` to filter by time and
/// `--format` to choose between JSON (default) and CEF v27 output.
///
/// # Examples
///
/// ```sh
/// # Print all events as JSON, from the file
/// ckms audit export --path /data/kms/audit.jsonl
///
/// # Print events since 2024-01-01 in CEF format, from the file
/// ckms audit export --path /data/kms/audit.jsonl \
///     --since 2024-01-01T00:00:00Z --format cef
///
/// # Print every instance's events from a PostgreSQL audit database
/// ckms audit export --audit-postgres-url postgresql://user:pass@host/audit_db
/// ```
#[derive(Parser, Debug)]
#[clap(verbatim_doc_comment)]
pub struct ExportAuditAction {
    #[clap(flatten)]
    pub source: AuditSourceArgs,

    /// Only export events at or after this RFC 3339 timestamp
    /// (e.g. `2024-01-15T00:00:00Z`).
    #[clap(long, env = "KMS_AUDIT_SINCE")]
    pub since: Option<String>,

    /// Output format: `json` (default) or `cef`.
    #[clap(long, env = "KMS_AUDIT_FORMAT", default_value = "json")]
    pub format: ExportFormat,

    /// KMS version string to embed in CEF headers (e.g. "5.0.0").
    /// Defaults to the current binary version.
    #[clap(long, default_value = env!("CARGO_PKG_VERSION"))]
    pub kms_version: String,
}

#[derive(serde::Serialize)]
struct PostgresExportEvent<'event> {
    instance_id: &'event str,
    chain_generation: i64,
    #[serde(flatten)]
    event: &'event AuditEvent,
}

impl ExportAuditAction {
    /// Run the export, writing output to `stdout`.
    ///
    /// # Errors
    /// Returns an error if the source cannot be read.
    pub fn run(&self) -> KmsCliResult<()> {
        self.run_with_writer(&mut std::io::stdout().lock())
    }

    /// Run the export, writing output to the provided writer.
    ///
    /// For stdout call `run_with_writer(&mut std::io::stdout().lock())`.
    /// For tests pass `&mut Vec::new()` and inspect the captured bytes.
    ///
    /// # Errors
    /// Returns an error if the source cannot be opened/connected to, read, or a line/row
    /// cannot be decoded.
    pub(crate) fn run_with_writer<W: Write>(&self, out: &mut W) -> KmsCliResult<()> {
        let since = self.parse_since()?;
        match self.source.resolve()? {
            AuditSource::File(path) => self.export_file(&path, since, out),
            AuditSource::Postgres { url, instance_id } => block_on_audit_source(
                self.export_postgres(&url, instance_id.as_deref(), since, out),
            ),
        }
    }

    fn parse_since(&self) -> KmsCliResult<Option<time::OffsetDateTime>> {
        self.since
            .as_deref()
            .map(|s| {
                time::OffsetDateTime::parse(s, &time::format_description::well_known::Rfc3339)
                    .map_err(|e| {
                        crate::error::KmsCliError::InvalidRequest(format!(
                            "--since must be an RFC 3339 timestamp: {e}"
                        ))
                    })
            })
            .transpose()
    }

    fn export_file<W: Write>(
        &self,
        path: &Path,
        since: Option<time::OffsetDateTime>,
        out: &mut W,
    ) -> KmsCliResult<()> {
        let file = std::fs::File::open(path).map_err(crate::error::KmsCliError::IoError)?;
        let reader = BufReader::new(file);

        for (line_no, line) in reader.lines().enumerate() {
            let line = line.map_err(crate::error::KmsCliError::IoError)?;
            if line.trim().is_empty() {
                continue;
            }

            let event: AuditEvent = serde_json::from_str(&line).map_err(|e| {
                crate::error::KmsCliError::InvalidRequest(format!(
                    "line {}: malformed audit event: {e}",
                    line_no + 1
                ))
            })?;

            if let Some(ts) = since
                && event.timestamp < ts
            {
                continue;
            }

            let output_line = match self.format {
                ExportFormat::Json => line,
                ExportFormat::Cef => to_cef_line(&event, &self.kms_version),
            };

            writeln!(out, "{output_line}").map_err(crate::error::KmsCliError::IoError)?;
        }

        Ok(())
    }

    /// Exports events from a `PostgreSQL` audit database, one instance at a time, paging
    /// through each chain rather than materializing it entirely in memory.
    async fn export_postgres<W: Write>(
        &self,
        url: &str,
        instance_id: Option<&str>,
        since: Option<time::OffsetDateTime>,
        out: &mut W,
    ) -> KmsCliResult<()> {
        let reader = PgAuditReader::connect(url)
            .await
            .map_err(|e| crate::error::KmsCliError::Default(e.to_string()))?;

        let instances = match instance_id {
            Some(id) => vec![id.to_owned()],
            None => reader
                .list_instances()
                .await
                .map_err(|e| crate::error::KmsCliError::Default(e.to_string()))?,
        };

        for instance in &instances {
            let generations = reader
                .list_generations(instance)
                .await
                .map_err(|e| crate::error::KmsCliError::Default(e.to_string()))?;
            // An explicit filter matching nothing is a typo or a stale ID. Exporting zero
            // lines with exit 0 would look like a quiet period to a SIEM pipeline.
            if instance_id.is_some() && generations.is_empty() {
                return Err(crate::error::KmsCliError::InvalidRequest(format!(
                    "no audit events found for instance_id={instance}"
                )));
            }
            for generation in generations {
                let mut after_id = -1_i64;
                loop {
                    let page = reader
                        .events_page(instance, generation, after_id)
                        .await
                        .map_err(|e| crate::error::KmsCliError::Default(e.to_string()))?;
                    if page.is_empty() {
                        break;
                    }
                    for event in &page {
                        after_id = event.id;
                        if let Some(ts) = since
                            && event.timestamp < ts
                        {
                            continue;
                        }
                        let output_line = match self.format {
                            ExportFormat::Json => serde_json::to_string(&PostgresExportEvent {
                                instance_id: instance,
                                chain_generation: generation,
                                event,
                            })
                            .map_err(|e| {
                                crate::error::KmsCliError::Default(format!(
                                    "cannot serialize event id={}: {e}",
                                    event.id
                                ))
                            })?,
                            ExportFormat::Cef => to_cef_line_with_source(
                                event,
                                &self.kms_version,
                                Some((instance, generation)),
                            ),
                        };
                        writeln!(out, "{output_line}")
                            .map_err(crate::error::KmsCliError::IoError)?;
                    }
                }
            }
        }

        Ok(())
    }
}

/// Verify the SHA-256 hash chain of the audit trail.
///
/// Checks that:
/// 1. Each event's `row_hash` matches a freshly computed hash of its fields.
/// 2. Each event's `prev_hash` matches the `row_hash` of the previous event
///    (or is all-zeros for the first event).
/// 3. (File source only) every `audit:reanchor` event's sealed evidence file still
///    exists next to the log and its SHA-256 still matches the digest recorded in the
///    event. The `PostgreSQL` backend also seals and reanchors on content corruption
///    (using immutable chain generations instead of renamed files), but this command
///    does not yet cross-check a Postgres reanchor's recorded evidence digest against
///    its sealed generation — see the audit operator guide for the manual `psql`
///    reproduction recipe in the meantime.
///
/// `--path` may be a single file or a directory. A directory is scanned for every
/// `*.jsonl` file, each verified as its own **independent** chain. `--audit-postgres-url`
/// verifies every instance's every generation in the database (or just
/// `--audit-instance-id` if given), each generation again as its own independent chain.
///
/// Exits with code **0** when every chain is intact, or **1** when a broken
/// link, tampered event, or altered/missing sealed-evidence file is detected
/// (the first failure is printed).
///
/// # Example
///
/// ```sh
/// ckms audit verify --path /data/kms/audit.jsonl
/// ckms audit verify --path /data/kms/audit-logs/
/// ckms audit verify --audit-postgres-url postgresql://user:pass@host/audit_db
/// ckms audit verify --path /data/kms/audit.1.jsonl --prev-hash <row_hash of the last event of audit.0.jsonl>
/// ```
///
/// With `--prev-hash`, the first event of the file must chain to that hash (any `id`),
/// so a rotated segment can be verified without its predecessor.
#[derive(Parser, Debug)]
#[clap(verbatim_doc_comment)]
pub struct VerifyAuditAction {
    #[clap(flatten)]
    pub source: AuditSourceArgs,

    /// Print a summary line for every event even when the chain is valid.
    #[clap(long, default_value = "false")]
    pub verbose: bool,

    /// `row_hash` (64 hex characters) of the last event of the preceding segment; seeds the
    /// chain so a rotated file that does not start at the genesis can be verified.
    /// Applies to a single `--path` file only.
    #[clap(long, value_parser = parse_prev_hash, verbatim_doc_comment)]
    pub prev_hash: Option<[u8; 32]>,

    /// PEM public key(s) of the checkpoint signing key (`--audit-signing-key` on the server).
    /// Repeat the flag to accept every key used across signing-key rotations: a checkpoint is
    /// valid if any key verifies it. Verifies every `audit:checkpoint` event: its signature,
    /// the head it anchors, and its RFC 3161 token.
    #[clap(long, verbatim_doc_comment)]
    pub checkpoint_key: Vec<PathBuf>,

    /// PEM file with the trusted time-stamping authority CA certificate(s). Without it a
    /// checkpoint's RFC 3161 token is only checked against the signature it covers, not
    /// against a TSA identity.
    #[clap(long, requires = "checkpoint_key", verbatim_doc_comment)]
    pub tsa_ca: Option<PathBuf>,
}

impl VerifyAuditAction {
    /// Loads `--checkpoint-key` / `--tsa-ca`, when given.
    fn checkpoint_policy(&self) -> KmsCliResult<Option<CheckpointPolicy>> {
        if self.checkpoint_key.is_empty() {
            return Ok(None);
        }
        let keys = self
            .checkpoint_key
            .iter()
            .map(|key_path| {
                PKey::public_key_from_pem(&read_trust_file(key_path)?).map_err(|e| {
                    crate::error::KmsCliError::InvalidRequest(format!(
                        "--checkpoint-key {}: not a PEM public key: {e}",
                        key_path.display()
                    ))
                })
            })
            .collect::<KmsCliResult<Vec<_>>>()?;
        let tsa_cas = match &self.tsa_ca {
            Some(path) => {
                let cas = X509::stack_from_pem(&read_trust_file(path)?).map_err(|e| {
                    crate::error::KmsCliError::InvalidRequest(format!(
                        "--tsa-ca {}: not PEM certificates: {e}",
                        path.display()
                    ))
                })?;
                if cas.is_empty() {
                    return Err(crate::error::KmsCliError::InvalidRequest(format!(
                        "--tsa-ca {}: no PEM certificate found",
                        path.display()
                    )));
                }
                cas
            }
            None => Vec::new(),
        };
        Ok(Some(CheckpointPolicy { keys, tsa_cas }))
    }

    /// Run the verification, printing the summary to `stdout`.
    ///
    /// # Errors
    /// Returns an error if the source cannot be opened/connected to or read, if a
    /// broken hash-chain link is detected, or if sealed reanchor evidence is
    /// missing/altered (exit code 1).
    pub fn run(&self) -> KmsCliResult<()> {
        self.run_with_writer(&mut std::io::stdout().lock())
    }

    /// Run the verification, writing the summary to the provided writer.
    ///
    /// # Errors
    /// Returns an error if the source cannot be opened/connected to, read, or a
    /// chain/evidence check fails.
    pub(crate) fn run_with_writer<W: Write>(&self, out: &mut W) -> KmsCliResult<()> {
        let source = self.source.resolve()?;
        if self.prev_hash.is_some() && !matches!(&source, AuditSource::File(path) if !path.is_dir())
        {
            return Err(crate::error::KmsCliError::InvalidRequest(
                "--prev-hash applies to a single --path file only".to_owned(),
            ));
        }
        match source {
            AuditSource::File(path) => self.verify_file_source(&path, out),
            AuditSource::Postgres { url, instance_id } => {
                block_on_audit_source(self.verify_postgres(&url, instance_id.as_deref(), out))
            }
        }
    }

    /// When `path` is a directory, every `*.jsonl` file in it is verified as its own
    /// independent chain. Returns `Err` containing the human-readable diagnosis on the
    /// first broken link, tampered event, or altered/missing sealed-evidence file.
    fn verify_file_source<W: Write>(&self, path: &Path, out: &mut W) -> KmsCliResult<()> {
        if path.is_dir() {
            let mut files: Vec<PathBuf> = std::fs::read_dir(path)
                .map_err(crate::error::KmsCliError::IoError)?
                .collect::<std::io::Result<Vec<_>>>()
                .map_err(crate::error::KmsCliError::IoError)?
                .into_iter()
                .map(|entry| entry.path())
                .filter(|p| {
                    p.extension().and_then(|e| e.to_str()) == Some("jsonl")
                        && !is_sealed_audit_evidence_file(p)
                })
                .collect();
            files.sort();

            if files.is_empty() {
                return Err(crate::error::KmsCliError::InvalidRequest(format!(
                    "no *.jsonl audit files found in {}",
                    path.display()
                )));
            }

            for file in &files {
                writeln!(out, "== {} ==", file.display())
                    .map_err(crate::error::KmsCliError::IoError)?;
                self.verify_one_file(file, out)?;
            }
            Ok(())
        } else {
            self.verify_one_file(path, out)
        }
    }

    /// Verifies a single JSONL file as one independent hash chain.
    fn verify_one_file<W: Write>(&self, path: &Path, out: &mut W) -> KmsCliResult<()> {
        let file = std::fs::File::open(path).map_err(crate::error::KmsCliError::IoError)?;

        let reader = BufReader::new(file);
        let mut prev: Option<AuditEvent> = None;
        let mut total: u64 = 0;
        let policy = self.checkpoint_policy()?;
        let mut tracker = policy
            .as_ref()
            .map(|policy| CheckpointTracker::new(policy, self.prev_hash));
        let label = path.display().to_string();

        for (line_no, line) in reader.lines().enumerate() {
            let line = line.map_err(crate::error::KmsCliError::IoError)?;
            if line.trim().is_empty() {
                continue;
            }

            let event: AuditEvent = serde_json::from_str(&line).map_err(|e| {
                crate::error::KmsCliError::InvalidRequest(format!(
                    "{}: line {}: malformed audit event: {e}",
                    path.display(),
                    line_no + 1
                ))
            })?;

            if !verify_event(&event) {
                return Err(crate::error::KmsCliError::InvalidRequest(format!(
                    "TAMPERED: {} event id={} (line {}) has an invalid row_hash",
                    path.display(),
                    event.id,
                    line_no + 1
                )));
            }

            let link_ok = match (&prev, self.prev_hash) {
                (None, Some(seed)) => event.prev_hash == seed,
                _ => verify_chain_link(&event, prev.as_ref()),
            };
            if !link_ok {
                return Err(crate::error::KmsCliError::InvalidRequest(
                    if prev.is_none() {
                        format!(
                            "CHAIN BROKEN: {} event id={} (line {}) prev_hash does not match \
                         --prev-hash",
                            path.display(),
                            event.id,
                            line_no + 1
                        )
                    } else {
                        format!(
                            "CHAIN BROKEN: {} event id={} (line {}) prev_hash does not match \
                         the row_hash of event id={}",
                            path.display(),
                            event.id,
                            line_no + 1,
                            prev.as_ref().map_or(-1, |p| p.id)
                        )
                    },
                ));
            }

            if event.operation == "audit:reanchor" {
                Self::verify_reanchor_evidence(path, &event)?;
                eprintln!(
                    "WARNING: {} id={} is a reanchor record — the chain was reset here \
                     after sealing corrupted evidence aside; see its `details` field",
                    path.display(),
                    event.id
                );
            } else if event.operation == "audit:torn-write-recovered" && self.verbose {
                eprintln!(
                    "INFO: {} id={} recovered from a torn (interrupted) write",
                    path.display(),
                    event.id
                );
            }

            if self.verbose {
                let status = match &event.result {
                    AuditResult::Success => "ok",
                    AuditResult::Failure(_) => "fail",
                };
                eprintln!(
                    "id={:>6}  {}  {}  {}  chain=ok",
                    event.id,
                    event
                        .timestamp
                        .format(&time::format_description::well_known::Rfc3339)
                        .unwrap_or_default(),
                    event.operation,
                    status
                );
            }

            if let Some(tracker) = &mut tracker {
                tracker
                    .observe(&label, &event)
                    .map_err(crate::error::KmsCliError::InvalidRequest)?;
            }

            total += 1;
            prev = Some(event);
        }

        if let Some(tracker) = &tracker
            && tracker.checkpoints == 0
            && total > 0
        {
            return Err(crate::error::KmsCliError::InvalidRequest(format!(
                "NO CHECKPOINT: {} has no audit:checkpoint event to verify with --checkpoint-key \
                 (checkpoints may have been removed)",
                path.display()
            )));
        }
        if let Some(tracker) = &tracker
            && tracker.tokens > 0
            && tracker.policy.tsa_cas.is_empty()
        {
            eprintln!(
                "WARNING: {}: {} timestamp token(s) were not authenticated: pass --tsa-ca \
                 to verify the time-stamping authority",
                path.display(),
                tracker.tokens
            );
        }
        writeln!(
            out,
            "{}: chain OK: {total} event{} verified",
            path.display(),
            if total == 1 { "" } else { "s" }
        )
        .map_err(crate::error::KmsCliError::IoError)?;
        if let Some(tracker) = &tracker {
            writeln!(
                out,
                "{}: {} checkpoint{} verified",
                path.display(),
                tracker.checkpoints,
                if tracker.checkpoints == 1 { "" } else { "s" }
            )
            .map_err(crate::error::KmsCliError::IoError)?;
            if let (Some(last), Some(covered)) =
                (prev.as_ref().map(|p| p.id), tracker.covered_up_to)
            {
                writeln!(
                    out,
                    "{}: signed up to event id={covered}; events id={}..={last} are not covered \
                     by a signature",
                    path.display(),
                    covered + 1
                )
                .map_err(crate::error::KmsCliError::IoError)?;
            }
        }
        Ok(())
    }

    /// Verifies every instance in a `PostgreSQL` audit database (or just `instance_id`,
    /// if given), each as its own independent chain. A failing instance does not stop the
    /// remaining ones from being checked; every failure is reported together at the end.
    async fn verify_postgres<W: Write>(
        &self,
        url: &str,
        instance_id: Option<&str>,
        out: &mut W,
    ) -> KmsCliResult<()> {
        let policy = self.checkpoint_policy()?;
        let reader = PgAuditReader::connect(url)
            .await
            .map_err(|e| crate::error::KmsCliError::Default(e.to_string()))?;

        let instances = match instance_id {
            Some(id) => vec![id.to_owned()],
            None => reader
                .list_instances()
                .await
                .map_err(|e| crate::error::KmsCliError::Default(e.to_string()))?,
        };
        if instances.is_empty() {
            return Err(crate::error::KmsCliError::InvalidRequest(
                "no audit instances found in the PostgreSQL database".to_owned(),
            ));
        }

        let mut failures = Vec::new();
        for instance in &instances {
            writeln!(out, "== instance_id: {instance} ==")
                .map_err(crate::error::KmsCliError::IoError)?;
            if let Some(failure) = self
                .verify_one_postgres_instance(&reader, instance, policy.as_ref(), out)
                .await?
            {
                failures.push(failure);
            }
        }
        if failures.is_empty() {
            Ok(())
        } else {
            Err(crate::error::KmsCliError::InvalidRequest(
                failures.join("\n"),
            ))
        }
    }

    /// Verifies one instance's generations in order, each as its own independent chain (a
    /// fresh genesis after a seal-and-roll recovery). A failing generation does not stop
    /// later ones from being checked: a sealed generation stays corrupted forever, and the
    /// active generation after it must still be verifiable.
    ///
    /// Returns `None` once the `chain OK` line is written to `out`, or `Some` report naming
    /// every failing generation and the ones that verified clean.
    async fn verify_one_postgres_instance<W: Write>(
        &self,
        reader: &PgAuditReader,
        instance_id: &str,
        policy: Option<&CheckpointPolicy>,
        out: &mut W,
    ) -> KmsCliResult<Option<String>> {
        let generations = reader
            .list_generations(instance_id)
            .await
            .map_err(|e| crate::error::KmsCliError::Default(e.to_string()))?;

        let mut failures = Vec::new();
        let mut clean_generations = Vec::new();
        let mut total: u64 = 0;
        let mut checkpoints: u64 = 0;
        let mut tokens: u64 = 0;
        let mut last = GenerationSummary::default();
        for &generation in &generations {
            match self
                .verify_postgres_generation(reader, instance_id, generation, policy)
                .await?
            {
                Ok(summary) => {
                    total += summary.events;
                    checkpoints += summary.checkpoints;
                    tokens += summary.tokens;
                    clean_generations.push(generation.to_string());
                    last = summary;
                }
                Err(failure) => failures.push(failure),
            }
        }

        if !failures.is_empty() {
            let clean = if clean_generations.is_empty() {
                "no generation verified OK".to_owned()
            } else {
                format!(
                    "generation(s) {} verified OK ({total} event{})",
                    clean_generations.join(", "),
                    if total == 1 { "" } else { "s" }
                )
            };
            let summary = format!(
                "instance_id={instance_id}: {} of {} generations failed verification; {clean}",
                failures.len(),
                generations.len()
            );
            failures.push(summary);
            return Ok(Some(failures.join("\n")));
        }
        if total == 0 {
            return Ok(Some(format!(
                "no audit events found for instance_id={instance_id}"
            )));
        }

        // Per instance, not per generation: a freshly rolled generation has none yet.
        if let Some(policy) = policy {
            if checkpoints == 0 {
                return Ok(Some(format!(
                    "NO CHECKPOINT: instance_id={instance_id} has no audit:checkpoint event to \
                     verify with --checkpoint-key (checkpoints may have been removed)"
                )));
            }
            if tokens > 0 && policy.tsa_cas.is_empty() {
                eprintln!(
                    "WARNING: instance_id={instance_id}: {tokens} timestamp token(s) were not \
                     authenticated: pass --tsa-ca to verify the time-stamping authority"
                );
            }
        }
        writeln!(
            out,
            "instance_id={instance_id}: chain OK: {total} event{} verified",
            if total == 1 { "" } else { "s" }
        )
        .map_err(crate::error::KmsCliError::IoError)?;
        if policy.is_some() {
            writeln!(
                out,
                "instance_id={instance_id}: {checkpoints} checkpoint{} verified",
                if checkpoints == 1 { "" } else { "s" }
            )
            .map_err(crate::error::KmsCliError::IoError)?;
            // Ids restart at 0 in each generation, so the report names the newest one.
            let generation = last.generation;
            let uncovered = match (last.covered_up_to, last.first_id, last.last_id) {
                (Some(covered), _, Some(last_id)) if last_id > covered => writeln!(
                    out,
                    "instance_id={instance_id} generation={generation}: signed up to event \
                     id={covered}; events id={}..={last_id} are not covered by a signature",
                    covered + 1
                ),
                (None, Some(first_id), Some(last_id)) => writeln!(
                    out,
                    "instance_id={instance_id} generation={generation}: no checkpoint yet; \
                     events id={first_id}..={last_id} are not covered by a signature"
                ),
                _ => Ok(()),
            };
            uncovered.map_err(crate::error::KmsCliError::IoError)?;
        }
        Ok(None)
    }

    /// Pages through one generation in `id` order, verifying every row's hash and chain
    /// link (and every checkpoint, with a `policy`) one page at a time; with a `policy` it
    /// keeps one `row_hash` per event so a checkpoint can name any earlier head. Returns
    /// what was verified, or the first failure: rows after a break only repeat it.
    async fn verify_postgres_generation(
        &self,
        reader: &PgAuditReader,
        instance_id: &str,
        generation: i64,
        policy: Option<&CheckpointPolicy>,
    ) -> KmsCliResult<Result<GenerationSummary, String>> {
        let mut prev: Option<AuditEvent> = None;
        let mut after_id = -1_i64;
        let mut count: u64 = 0;
        let mut tracker = policy.map(|policy| CheckpointTracker::new(policy, None));
        let label = format!("instance_id={instance_id} generation={generation}");

        loop {
            let page = match reader.events_page(instance_id, generation, after_id).await {
                Ok(page) => page,
                Err(DbError::ConversionError(error)) => {
                    return Ok(Err(format!(
                        "UNPARSABLE: instance_id={instance_id} generation={generation}: {error}"
                    )));
                }
                Err(error) => return Err(crate::error::KmsCliError::Default(error.to_string())),
            };
            if page.is_empty() {
                return Ok(Ok(GenerationSummary {
                    generation,
                    events: count,
                    checkpoints: tracker.as_ref().map_or(0, |t| t.checkpoints),
                    tokens: tracker.as_ref().map_or(0, |t| t.tokens),
                    covered_up_to: tracker.as_ref().and_then(|t| t.covered_up_to),
                    first_id: tracker.as_ref().and_then(|t| t.first_id),
                    last_id: prev.as_ref().map(|p| p.id),
                }));
            }

            for event in page {
                after_id = event.id;

                if !verify_event(&event) {
                    return Ok(Err(format!(
                        "TAMPERED: instance_id={instance_id} generation={generation} event \
                         id={} has an invalid row_hash",
                        event.id
                    )));
                }
                if !verify_chain_link(&event, prev.as_ref()) {
                    return Ok(Err(format!(
                        "CHAIN BROKEN: instance_id={instance_id} generation={generation} event \
                         id={} prev_hash does not match the row_hash of event id={}",
                        event.id,
                        prev.as_ref().map_or(-1, |p| p.id)
                    )));
                }

                if let Some(tracker) = &mut tracker
                    && let Err(failure) = tracker.observe(&label, &event)
                {
                    return Ok(Err(failure));
                }

                if self.verbose {
                    let status = match &event.result {
                        AuditResult::Success => "ok",
                        AuditResult::Failure(_) => "fail",
                    };
                    eprintln!(
                        "generation={generation}  id={:>6}  {}  {}  {}  chain=ok",
                        event.id,
                        event
                            .timestamp
                            .format(&time::format_description::well_known::Rfc3339)
                            .unwrap_or_default(),
                        event.operation,
                        status
                    );
                }

                count += 1;
                prev = Some(event);
            }
        }
    }

    /// Confirms a reanchor event's sealed-evidence file still exists next to `path` and
    /// its SHA-256 still matches the digest recorded in the event's `details` field —
    /// this is what makes deleting or altering sealed evidence after the fact detectable.
    fn verify_reanchor_evidence(path: &Path, event: &AuditEvent) -> KmsCliResult<()> {
        let details = event.details.as_deref().ok_or_else(|| {
            crate::error::KmsCliError::InvalidRequest(format!(
                "{}: reanchor event id={} is missing its `details` payload",
                path.display(),
                event.id
            ))
        })?;
        let parsed: serde_json::Value = serde_json::from_str(details).map_err(|e| {
            crate::error::KmsCliError::InvalidRequest(format!(
                "{}: reanchor event id={}: malformed details JSON: {e}",
                path.display(),
                event.id
            ))
        })?;
        let malformed = || {
            crate::error::KmsCliError::InvalidRequest(format!(
                "{}: reanchor event id={} details is missing `sealed_file` or `sha256`",
                path.display(),
                event.id
            ))
        };
        let sealed_file = parsed
            .get("sealed_file")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(malformed)?;
        let expected_sha256 = parsed
            .get("sha256")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(malformed)?;

        // `sealed_file` comes from the untrusted log's `details` payload. Reject anything
        // with a parent component ("../", an absolute path) before joining it onto the log's
        // directory — otherwise a forged reanchor row could make this hash (and disclose the
        // SHA-256 of) an arbitrary file on disk.
        let sealed_name = Path::new(sealed_file);
        if sealed_name
            .parent()
            .is_some_and(|p| !p.as_os_str().is_empty())
            || !is_sealed_audit_evidence_file(sealed_name)
        {
            return Err(crate::error::KmsCliError::InvalidRequest(format!(
                "{}: reanchor event id={} contains an invalid sealed_file path: {sealed_file}",
                path.display(),
                event.id
            )));
        }

        let sealed_path = path.parent().map_or_else(
            || PathBuf::from(sealed_name),
            |parent| parent.join(sealed_name),
        );

        if !sealed_path.exists() {
            return Err(crate::error::KmsCliError::InvalidRequest(format!(
                "MISSING EVIDENCE: {}: reanchor event id={} references sealed file {} \
                 which no longer exists",
                path.display(),
                event.id,
                sealed_path.display()
            )));
        }

        let (actual_sha256, _size) =
            sha256_file(&sealed_path).map_err(crate::error::KmsCliError::IoError)?;
        if actual_sha256 != expected_sha256 {
            return Err(crate::error::KmsCliError::InvalidRequest(format!(
                "TAMPERED EVIDENCE: {}: reanchor event id={}: sealed file {} SHA-256 \
                 mismatch (expected {expected_sha256}, got {actual_sha256})",
                path.display(),
                event.id,
                sealed_path.display()
            )));
        }

        Ok(())
    }
}

/// Trust anchors for `--checkpoint-key` / `--tsa-ca`.
struct CheckpointPolicy {
    /// Every accepted signing key: a checkpoint is valid if any of them verifies it.
    keys: Vec<PKey<Public>>,
    tsa_cas: Vec<X509>,
}

/// What one verified PostgreSQL generation contributes to its instance's report.
#[derive(Default)]
struct GenerationSummary {
    generation: i64,
    events: u64,
    checkpoints: u64,
    tokens: u64,
    covered_up_to: Option<i64>,
    first_id: Option<i64>,
    last_id: Option<i64>,
}

/// Checkpoint bookkeeping of one hash chain: a file, or one PostgreSQL generation.
struct CheckpointTracker<'a> {
    policy: &'a CheckpointPolicy,
    /// `--prev-hash` seed of a rotated file.
    seed: Option<[u8; 32]>,
    seen: HashMap<i64, [u8; 32]>,
    first_id: Option<i64>,
    checkpoints: u64,
    tokens: u64,
    /// Head id of the last verified checkpoint: everything up to it is covered by a signature.
    covered_up_to: Option<i64>,
}

impl<'a> CheckpointTracker<'a> {
    fn new(policy: &'a CheckpointPolicy, seed: Option<[u8; 32]>) -> Self {
        Self {
            policy,
            seed,
            seen: HashMap::new(),
            first_id: None,
            checkpoints: 0,
            tokens: 0,
            covered_up_to: None,
        }
    }

    /// Feeds the next (already chain-verified) event; verifies it when it is a checkpoint.
    fn observe(&mut self, label: &str, event: &AuditEvent) -> Result<(), String> {
        self.first_id.get_or_insert(event.id);
        if event.operation == CHECKPOINT_OPERATION {
            let (head_id, has_token) = verify_checkpoint(
                label,
                event,
                &self.seen,
                self.first_id,
                self.policy,
                self.seed,
            )?;
            self.checkpoints += 1;
            self.tokens += u64::from(has_token);
            self.covered_up_to = self.covered_up_to.max(Some(head_id));
        }
        // shortcut: one map entry per event, fine up to ~10^7 events; upgrade by
        // keeping only the ids a later checkpoint can name.
        self.seen.insert(event.id, event.row_hash);
        Ok(())
    }
}

fn read_trust_file(path: &Path) -> KmsCliResult<Vec<u8>> {
    std::fs::read(path)
        .map_err(|e| crate::error::KmsCliError::InvalidRequest(format!("{}: {e}", path.display())))
}

/// Whether `signature` is a valid SHA-256 signature of `message` under `key`. RSA keys are
/// accepted with PKCS#1 v1.5 or PSS padding, since the KMS key attributes pick the scheme.
fn checkpoint_signature_is_valid(key: &PKeyRef<Public>, message: &[u8], signature: &[u8]) -> bool {
    // EC and RSA sign the SHA-256 digest; ML-DSA and EdDSA (the other key types the server
    // can sign with) sign the raw message.
    if !matches!(key.id(), Id::EC | Id::RSA) {
        return Verifier::new_without_digest(key)
            .and_then(|mut verifier| verifier.verify_oneshot(signature, message))
            .unwrap_or(false);
    }
    let digest = MessageDigest::sha256();
    let plain = Verifier::new(digest, key)
        .and_then(|mut verifier| verifier.verify_oneshot(signature, message))
        .unwrap_or(false);
    if plain || key.id() != Id::RSA {
        return plain;
    }
    Verifier::new(digest, key)
        .and_then(|mut verifier| {
            verifier.set_rsa_padding(Padding::PKCS1_PSS)?;
            verifier.set_rsa_pss_saltlen(RsaPssSaltlen::DIGEST_LENGTH)?;
            verifier.verify_oneshot(signature, message)
        })
        .unwrap_or(false)
}

/// Verifies one `audit:checkpoint` event: its anchored head (when that event is in the
/// chain), the signature, and the RFC 3161 token if there is one. Returns the anchored
/// head id and whether a token was present. `label` names the chain in messages.
fn verify_checkpoint(
    label: &str,
    event: &AuditEvent,
    seen: &HashMap<i64, [u8; 32]>,
    first_id: Option<i64>,
    policy: &CheckpointPolicy,
    seed: Option<[u8; 32]>,
) -> Result<(i64, bool), String> {
    let invalid = |reason: String| {
        format!(
            "CHECKPOINT INVALID: {label} event id={}: {reason}",
            event.id
        )
    };
    let details: CheckpointDetails = serde_json::from_str(event.details.as_deref().unwrap_or(""))
        .map_err(|e| invalid(format!("malformed `details`: {e}")))?;
    if details.head_id >= event.id {
        return Err(invalid(format!(
            "anchored head id={} is not before the checkpoint",
            details.head_id
        )));
    }
    match seen.get(&details.head_id) {
        Some(actual) if *actual != details.head_hash => {
            return Err(invalid(format!(
                "anchored head id={} has a different row_hash in the log: the log was rewritten \
                 after the checkpoint",
                details.head_id
            )));
        }
        // Only a head rotated out of this file (before its first event) may be absent, and
        // the one right before the first event must be the `--prev-hash` seed.
        None if first_id.is_some_and(|first| details.head_id + 1 == first)
            && seed.is_some_and(|seed| seed != details.head_hash) =>
        {
            return Err(invalid(format!(
                "anchored head id={} does not match --prev-hash",
                details.head_id
            )));
        }
        None if first_id.is_none_or(|first| details.head_id >= first) => {
            return Err(invalid(format!(
                "anchored head id={} is missing from the log: it was removed or never existed",
                details.head_id
            )));
        }
        _ => {}
    }
    let message = checkpoint_message(details.head_id, &details.head_hash);
    if !policy
        .keys
        .iter()
        .any(|key| checkpoint_signature_is_valid(key, &message, &details.signature))
    {
        return Err(invalid(
            "the signature does not match any --checkpoint-key".to_owned(),
        ));
    }
    if let Some(error) = &details.timestamp_error {
        eprintln!("WARNING: {label} id={} has no timestamp: {error}", event.id);
    }
    let Some(token) = &details.timestamp_token else {
        // `timestamp_error` sits outside the signature: anyone rewriting the log could strip
        // a token and add one, so with a trusted TSA a missing token is always an error.
        if !policy.tsa_cas.is_empty() {
            return Err(invalid(format!(
                "no timestamp token although --tsa-ca is set{}",
                details
                    .timestamp_error
                    .as_deref()
                    .map(|e| format!(" (TSA failure recorded: {e})"))
                    .unwrap_or_default()
            )));
        }
        return Ok((details.head_id, false));
    };
    let der = hex::decode(token).map_err(|e| invalid(format!("timestamp token: {e}")))?;
    tsa::verify_token(
        &der,
        &timestamp_imprint(&details.signature),
        &policy.tsa_cas,
    )
    .map_err(|e| invalid(format!("timestamp token: {e}")))?;
    Ok((details.head_id, true))
}

/// Returns whether `path` follows the seal-and-roll evidence naming convention.
///
/// Sealed files are intentionally not required to form valid chains themselves: their
/// corruption is the reason they were preserved. `ckms audit verify` validates their
/// integrity through the live log's `audit:reanchor` SHA-256 reference instead.
fn is_sealed_audit_evidence_file(path: &Path) -> bool {
    path.file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.contains(".corrupt."))
}

/// Parses a 64-hex-character SHA-256 `row_hash` into its 32 bytes.
fn parse_prev_hash(value: &str) -> Result<[u8; 32], String> {
    hex::decode(value)
        .map_err(|e| format!("not valid hex: {e}"))?
        .try_into()
        .map_err(|_wrong_length| "must be exactly 64 hex characters (32 bytes)".to_owned())
}

/// Runs `fut` to completion, reusing the ambient tokio runtime if one is already driving
/// the current thread (e.g. `ckms`'s own multi-threaded runtime), or spinning up a
/// throwaway one otherwise (e.g. a plain, non-async `#[test]`).
///
/// A bare `Runtime::new().block_on(fut)` panics with "Cannot start a runtime from within
/// a runtime" when `ckms`'s own binary — which already runs everything inside a
/// multi-threaded tokio runtime — calls into this sync CLI action.
fn block_on_audit_source<F: std::future::Future<Output = KmsCliResult<()>>>(
    fut: F,
) -> KmsCliResult<()> {
    match tokio::runtime::Handle::try_current() {
        Ok(handle) => tokio::task::block_in_place(|| handle.block_on(fut)),
        Err(_) => match tokio::runtime::Runtime::new() {
            Ok(rt) => rt.block_on(fut),
            Err(e) => Err(crate::error::KmsCliError::Default(format!(
                "cannot start async runtime: {e}"
            ))),
        },
    }
}

#[cfg(test)]
mod tests {
    use std::{ffi::OsString, io::Write as _, path::PathBuf};

    use cosmian_kms_client::reexport::cosmian_kms_access::audit::{
        AuditEvent, AuditResult, CHECKPOINT_OPERATION, CheckpointDetails, audit_now,
        checkpoint_message, compute_row_hash,
    };
    use openssl::{
        asn1::{Asn1Integer, Asn1Time},
        bn::BigNum,
        ec::{EcGroup, EcKey},
        hash::MessageDigest,
        nid::Nid,
        pkey::{Id, PKey, Private},
        sign::Signer,
        x509::{
            X509, X509Builder, X509NameBuilder,
            extension::{BasicConstraints, ExtendedKeyUsage, KeyUsage},
        },
    };
    use sha2::{Digest, Sha256};
    use time::OffsetDateTime;

    use super::{
        AuditSource, AuditSourceArgs, ENV_FILE_PATH, ENV_POSTGRES_URL, ExportAuditAction,
        ExportFormat, VerifyAuditAction, timestamp_imprint, tsa,
    };

    fn temp_path(label: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "kms_cli_audit_test_{}_{label}.jsonl",
            std::process::id()
        ))
    }

    /// Build a valid N-event hash chain, writing to `path` and returning the events.
    fn make_chain(n: u64, path: &PathBuf) -> Vec<AuditEvent> {
        let mut events: Vec<AuditEvent> = Vec::new();
        let mut file = std::fs::File::create(path).unwrap();

        for i in 0..n {
            let prev_hash = events
                .last()
                .map_or([0_u8; 32], |e: &AuditEvent| e.row_hash);
            let mut event = AuditEvent {
                id: i64::try_from(i).unwrap(),
                timestamp: OffsetDateTime::now_utc(),
                operation: format!("Op{i}"),
                user: "test-user".to_owned(),
                object_uid: Some(format!("uid-{i}")),
                algorithm: Some("AES-256-GCM".to_owned()),
                client_ip: Some("127.0.0.1".to_owned()),
                result: AuditResult::Success,
                duration_ms: 1,
                request_id: None,
                details: None,
                prev_hash,
                row_hash: [0_u8; 32],
            };
            event.row_hash = compute_row_hash(&event);
            writeln!(file, "{}", serde_json::to_string(&event).unwrap()).unwrap();
            events.push(event);
        }
        events
    }

    fn verify_action(path: PathBuf) -> VerifyAuditAction {
        VerifyAuditAction {
            source: AuditSourceArgs {
                path: Some(path),
                ..Default::default()
            },
            verbose: false,
            prev_hash: None,
            checkpoint_key: vec![],
            tsa_ca: None,
        }
    }

    fn export_action(path: PathBuf, format: ExportFormat) -> ExportAuditAction {
        ExportAuditAction {
            source: AuditSourceArgs {
                path: Some(path),
                ..Default::default()
            },
            since: None,
            format,
            kms_version: "test".to_owned(),
        }
    }

    // ── VerifyAuditAction ──────────────────────────────────────────────────────

    #[test]
    fn verify_ok_reports_n_events_verified() {
        let path = temp_path("verify_ok");
        make_chain(3, &path);
        let mut out = Vec::new();
        verify_action(path).run_with_writer(&mut out).unwrap();
        let msg = String::from_utf8(out).unwrap();
        assert!(msg.contains("chain OK: 3 events verified"), "{msg}");
    }

    /// A rotated segment (second half of a chain) only verifies with the right `--prev-hash`.
    #[test]
    fn verify_prev_hash_seeds_rotated_segment() {
        let full = temp_path("prev_hash_full");
        let events = make_chain(4, &full);
        let segment = temp_path("prev_hash_segment");
        let mut file = std::fs::File::create(&segment).unwrap();
        for event in &events[2..] {
            writeln!(file, "{}", serde_json::to_string(event).unwrap()).unwrap();
        }

        let mut action = verify_action(segment);
        assert!(action.run_with_writer(&mut Vec::new()).is_err());

        action.prev_hash = Some(events[1].row_hash);
        let mut out = Vec::new();
        action.run_with_writer(&mut out).unwrap();
        assert!(
            String::from_utf8(out)
                .unwrap()
                .contains("chain OK: 2 events")
        );

        action.prev_hash = Some([7_u8; 32]);
        assert!(action.run_with_writer(&mut Vec::new()).is_err());
    }

    /// Appends a checkpoint event (id and `prev_hash` chained to `tail`) anchoring
    /// `(head_id, head_hash)`, signed by `signer`, with an optional RFC 3161 token.
    fn append_checkpoint_event(
        path: &PathBuf,
        tail: &AuditEvent,
        head: (i64, [u8; 32]),
        signer: &PKey<Private>,
        tsa: Option<(&X509, &PKey<Private>)>,
    ) {
        append_checkpoint_event_with_error(path, tail, head, signer, tsa, None);
    }

    /// Signs a checkpoint message the way the server does for `signer`'s key type.
    fn sign_checkpoint(head_id: i64, head_hash: &[u8; 32], signer: &PKey<Private>) -> Vec<u8> {
        let message = checkpoint_message(head_id, head_hash);
        if matches!(signer.id(), Id::EC | Id::RSA) {
            Signer::new(MessageDigest::sha256(), signer)
                .unwrap()
                .sign_oneshot_to_vec(&message)
        } else {
            Signer::new_without_digest(signer).and_then(|mut s| s.sign_oneshot_to_vec(&message))
        }
        .unwrap()
    }

    /// Like [`append_checkpoint_event`], recording `timestamp_error` in the details.
    fn append_checkpoint_event_with_error(
        path: &PathBuf,
        tail: &AuditEvent,
        (head_id, head_hash): (i64, [u8; 32]),
        signer: &PKey<Private>,
        tsa: Option<(&X509, &PKey<Private>)>,
        timestamp_error: Option<&str>,
    ) {
        let signature = sign_checkpoint(head_id, &head_hash, signer);
        // ECDSA signatures are randomized: the token must stamp this very signature.
        let timestamp_token = tsa.map(|(cert, key)| {
            let request = tsa::request_der(&timestamp_imprint(&signature), &[1; 8]).unwrap();
            let response = tsa::respond(&request, cert, key, "1.2.3.4.1").unwrap();
            hex::encode(tsa::token_from_response(&response, &request).unwrap())
        });
        let details = CheckpointDetails {
            version: 1,
            head_id,
            head_hash,
            signature,
            timestamp_token,
            timestamp_error: timestamp_error.map(str::to_owned),
        };
        let mut event = AuditEvent {
            id: tail.id + 1,
            timestamp: audit_now(),
            operation: CHECKPOINT_OPERATION.to_owned(),
            user: "system:audit-checkpoint".to_owned(),
            object_uid: None,
            algorithm: None,
            client_ip: None,
            result: AuditResult::Success,
            duration_ms: 0,
            request_id: None,
            details: Some(serde_json::to_string(&details).unwrap()),
            prev_hash: tail.row_hash,
            row_hash: [0_u8; 32],
        };
        event.row_hash = compute_row_hash(&event);
        let mut file = std::fs::OpenOptions::new().append(true).open(path).unwrap();
        writeln!(file, "{}", serde_json::to_string(&event).unwrap()).unwrap();
    }

    /// Appends a checkpoint for `head` (the chain's last event) signed by `signer`, claiming
    /// `claimed_hash` as the head's hash.
    fn append_checkpoint(
        path: &PathBuf,
        head: &AuditEvent,
        claimed_hash: [u8; 32],
        signer: &PKey<Private>,
    ) {
        append_checkpoint_event(path, head, (head.id, claimed_hash), signer, None);
    }

    fn ec_key() -> PKey<Private> {
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap()
    }

    /// A checkpoint is valid if any `--checkpoint-key` verifies it, so a log that lived
    /// through a signing-key rotation verifies with both keys and not with the old one only.
    #[test]
    fn verify_checkpoint_accepts_any_rotated_key() {
        let (key_a, key_b) = (ec_key(), ec_key());
        let (path_a, path_b) = (temp_path("cp_key_a"), temp_path("cp_key_b"));
        std::fs::write(&path_a, key_a.public_key_to_pem().unwrap()).unwrap();
        std::fs::write(&path_b, key_b.public_key_to_pem().unwrap()).unwrap();

        let log = temp_path("cp_rotated");
        let events = make_chain(3, &log);
        append_checkpoint(&log, &events[2], events[2].row_hash, &key_a);
        let first_checkpoint: AuditEvent = serde_json::from_str(
            std::fs::read_to_string(&log)
                .unwrap()
                .lines()
                .last()
                .unwrap(),
        )
        .unwrap();
        append_checkpoint(&log, &first_checkpoint, first_checkpoint.row_hash, &key_b);

        let mut action = verify_action(log);
        action.checkpoint_key = vec![path_a.clone(), path_b];
        let mut out = Vec::new();
        action.run_with_writer(&mut out).unwrap();
        let out = String::from_utf8(out).unwrap();
        assert!(out.contains("2 checkpoints verified"), "{out}");

        action.checkpoint_key = vec![path_a];
        let err = action
            .run_with_writer(&mut Vec::new())
            .unwrap_err()
            .to_string();
        assert!(err.contains("does not match any --checkpoint-key"), "{err}");
    }

    /// A `--tsa-ca` file without any PEM certificate must fail loudly: an empty trust list
    /// would silently turn the timestamp authority check off.
    #[test]
    fn verify_tsa_ca_without_a_pem_certificate_is_rejected() {
        let key_path = temp_path("cp_tsa_no_pem_key");
        std::fs::write(&key_path, ec_key().public_key_to_pem().unwrap()).unwrap();
        let not_a_ca = temp_path("cp_tsa_not_pem");
        std::fs::write(&not_a_ca, b"not a certificate").unwrap();
        let log = temp_path("cp_tsa_log");
        make_chain(1, &log);
        let mut action = verify_action(log);
        action.checkpoint_key = vec![key_path];
        action.tsa_ca = Some(not_a_ca);
        let err = action
            .run_with_writer(&mut Vec::new())
            .unwrap_err()
            .to_string();
        assert!(err.contains("no PEM certificate found"), "{err}");
    }

    /// `--checkpoint-key` accepts a genuine checkpoint and rejects a forged signature and a
    /// checkpoint anchoring a head hash the log does not contain.
    #[test]
    fn verify_checkpoint_accepts_genuine_and_rejects_forged_or_rewritten() {
        let key = ec_key();
        let key_path = temp_path("cp_key");
        std::fs::write(&key_path, key.public_key_to_pem().unwrap()).unwrap();

        let genuine = temp_path("cp_genuine");
        let events = make_chain(3, &genuine);
        append_checkpoint(&genuine, &events[2], events[2].row_hash, &key);
        let mut action = verify_action(genuine);
        action.checkpoint_key = vec![key_path];
        let mut out = Vec::new();
        action.run_with_writer(&mut out).unwrap();
        let out = String::from_utf8(out).unwrap();
        assert!(out.contains("chain OK: 4 events"), "{out}");
        assert!(out.contains("1 checkpoint verified"), "{out}");

        let forged = temp_path("cp_forged");
        let events = make_chain(3, &forged);
        append_checkpoint(&forged, &events[2], events[2].row_hash, &ec_key());
        action.source.path = Some(forged);
        let err = action
            .run_with_writer(&mut Vec::new())
            .unwrap_err()
            .to_string();
        assert!(err.contains("signature does not match"), "{err}");

        let rewritten = temp_path("cp_rewritten");
        let events = make_chain(3, &rewritten);
        append_checkpoint(&rewritten, &events[2], [9_u8; 32], &key);
        action.source.path = Some(rewritten);
        let err = action
            .run_with_writer(&mut Vec::new())
            .unwrap_err()
            .to_string();
        assert!(err.contains("rewritten"), "{err}");
    }

    /// An ML-DSA-65 checkpoint (the FIPS 204 driver of #1373) verifies through the auditor's
    /// path with the ML-DSA public key PEM, and a key of another type does not match it.
    #[test]
    fn verify_checkpoint_accepts_an_ml_dsa_key() {
        use cosmian_kms_crypto::{
            crypto::{KeyPairIdentity, pqc::ml_dsa::create_ml_dsa_key_pair},
            openssl::kmip_private_key_to_openssl,
        };

        let pair = create_ml_dsa_key_pair(
            cosmian_kmip::kmip_2_1::kmip_types::CryptographicAlgorithm::MLDSA_65,
            KeyPairIdentity {
                vendor_id: "cosmian",
                private_key_uid: "sk",
                public_key_uid: "pk",
                common_attributes: cosmian_kmip::kmip_2_1::kmip_attributes::Attributes::default(),
                private_key_attributes: None,
                public_key_attributes: None,
            },
            None,
        )
        .unwrap();
        let key = kmip_private_key_to_openssl(pair.private_key()).unwrap();
        let key_path = temp_path("cp_mldsa_key");
        std::fs::write(&key_path, key.public_key_to_pem().unwrap()).unwrap();
        let other_path = temp_path("cp_mldsa_other");
        std::fs::write(&other_path, ec_key().public_key_to_pem().unwrap()).unwrap();

        let path = temp_path("cp_mldsa");
        let events = make_chain(3, &path);
        append_checkpoint(&path, &events[2], events[2].row_hash, &key);
        let mut action = verify_action(path);
        action.checkpoint_key = vec![key_path];
        let mut out = Vec::new();
        action.run_with_writer(&mut out).unwrap();
        assert!(
            String::from_utf8(out)
                .unwrap()
                .contains("1 checkpoint verified")
        );

        action.checkpoint_key = vec![other_path];
        let err = action
            .run_with_writer(&mut Vec::new())
            .unwrap_err()
            .to_string();
        assert!(err.contains("does not match any --checkpoint-key"), "{err}");
    }

    /// ML-DSA and `EdDSA` checkpoints are signed over the raw message, not a digest.
    #[test]
    fn verify_checkpoint_accepts_a_digestless_signature_key() {
        let key = PKey::generate_ed25519().unwrap();
        let key_path = temp_path("cp_ed_key");
        std::fs::write(&key_path, key.public_key_to_pem().unwrap()).unwrap();
        let path = temp_path("cp_ed");
        let events = make_chain(3, &path);
        append_checkpoint(&path, &events[2], events[2].row_hash, &key);
        let mut action = verify_action(path);
        action.checkpoint_key = vec![key_path];
        let mut out = Vec::new();
        action.run_with_writer(&mut out).unwrap();
        assert!(
            String::from_utf8(out)
                .unwrap()
                .contains("1 checkpoint verified")
        );
    }

    /// A head before the file's first event was rotated out and is accepted; a head that is
    /// not before the checkpoint itself is a forgery.
    #[test]
    fn verify_checkpoint_anchor_rules() {
        let key = ec_key();
        let key_path = temp_path("cp_anchor_key");
        std::fs::write(&key_path, key.public_key_to_pem().unwrap()).unwrap();

        let full = temp_path("cp_anchor_full");
        let events = make_chain(4, &full);
        let segment = temp_path("cp_anchor_segment");
        let mut file = std::fs::File::create(&segment).unwrap();
        for event in &events[2..] {
            writeln!(file, "{}", serde_json::to_string(event).unwrap()).unwrap();
        }
        drop(file);
        append_checkpoint_event(&segment, &events[3], (1, events[1].row_hash), &key, None);
        let mut action = verify_action(segment);
        action.prev_hash = Some(events[1].row_hash);
        action.checkpoint_key = vec![key_path];
        action.run_with_writer(&mut Vec::new()).unwrap();

        let future = temp_path("cp_anchor_future");
        let events = make_chain(3, &future);
        append_checkpoint_event(&future, &events[2], (50, [1_u8; 32]), &key, None);
        action.prev_hash = None;
        action.source.path = Some(future);
        let err = action
            .run_with_writer(&mut Vec::new())
            .unwrap_err()
            .to_string();
        assert!(err.contains("not before the checkpoint"), "{err}");
    }

    /// The RFC 3161 token of a checkpoint is checked against `--tsa-ca`.
    #[test]
    fn verify_checkpoint_checks_the_timestamp_token_against_the_tsa_ca() {
        fn certificate(
            cn: &str,
            key: &PKey<Private>,
            issuer: Option<(&X509, &PKey<Private>)>,
        ) -> X509 {
            let mut name = X509NameBuilder::new().unwrap();
            name.append_entry_by_nid(Nid::COMMONNAME, cn).unwrap();
            let name = name.build();
            let mut b = X509Builder::new().unwrap();
            b.set_version(2).unwrap();
            b.set_serial_number(&Asn1Integer::from_bn(&BigNum::from_u32(1).unwrap()).unwrap())
                .unwrap();
            b.set_subject_name(&name).unwrap();
            b.set_issuer_name(issuer.map_or(&name, |(ca, _)| ca.subject_name()))
                .unwrap();
            b.set_pubkey(key).unwrap();
            b.set_not_before(&Asn1Time::days_from_now(0).unwrap())
                .unwrap();
            b.set_not_after(&Asn1Time::days_from_now(1).unwrap())
                .unwrap();
            if issuer.is_none() {
                b.append_extension(BasicConstraints::new().critical().ca().build().unwrap())
                    .unwrap();
                b.append_extension(KeyUsage::new().key_cert_sign().build().unwrap())
                    .unwrap();
            } else {
                b.append_extension(
                    ExtendedKeyUsage::new()
                        .critical()
                        .time_stamping()
                        .build()
                        .unwrap(),
                )
                .unwrap();
            }
            b.sign(issuer.map_or(key, |(_, k)| k), MessageDigest::sha256())
                .unwrap();
            b.build()
        }
        let ca_key = ec_key();
        let ca = certificate("CA", &ca_key, None);
        let tsa_key = ec_key();
        let tsa_cert = certificate("TSA", &tsa_key, Some((&ca, &ca_key)));
        let other_key = ec_key();
        let other_ca = certificate("other CA", &other_key, None);

        let key = ec_key();
        let key_path = temp_path("cp_tsa_key");
        std::fs::write(&key_path, key.public_key_to_pem().unwrap()).unwrap();
        let path = temp_path("cp_tsa");
        let events = make_chain(3, &path);
        append_checkpoint_event(
            &path,
            &events[2],
            (events[2].id, events[2].row_hash),
            &key,
            Some((&tsa_cert, &tsa_key)),
        );

        let ca_path = temp_path("cp_tsa_ca");
        std::fs::write(&ca_path, ca.to_pem().unwrap()).unwrap();
        let other_path = temp_path("cp_tsa_other_ca");
        std::fs::write(&other_path, other_ca.to_pem().unwrap()).unwrap();
        let mut action = verify_action(path);
        action.checkpoint_key = vec![key_path];
        action.tsa_ca = Some(ca_path);
        action.run_with_writer(&mut Vec::new()).unwrap();

        action.tsa_ca = Some(other_path);
        let err = action
            .run_with_writer(&mut Vec::new())
            .unwrap_err()
            .to_string();
        assert!(err.contains("timestamp token"), "{err}");
    }

    /// A log whose checkpoints were all deleted must not pass `--checkpoint-key`, and the
    /// uncovered tail after the last signed head is reported.
    #[test]
    fn verify_checkpoint_key_requires_a_checkpoint_and_reports_the_tail() {
        let key = ec_key();
        let key_path = temp_path("cp_req_key");
        std::fs::write(&key_path, key.public_key_to_pem().unwrap()).unwrap();

        let bare = temp_path("cp_req_bare");
        make_chain(3, &bare);
        let mut action = verify_action(bare);
        action.checkpoint_key = vec![key_path];
        let err = action
            .run_with_writer(&mut Vec::new())
            .unwrap_err()
            .to_string();
        assert!(err.contains("NO CHECKPOINT"), "{err}");

        // Checkpoint of id 1 appended after id 2: id 2 and the checkpoint row are unsigned.
        let late = temp_path("cp_req_late");
        let events = make_chain(3, &late);
        append_checkpoint_event(&late, &events[2], (1, events[1].row_hash), &key, None);
        action.source.path = Some(late);
        let mut out = Vec::new();
        action.run_with_writer(&mut out).unwrap();
        let out = String::from_utf8(out).unwrap();
        assert!(
            out.contains("signed up to event id=1; events id=2..=3 "),
            "{out}"
        );
    }

    /// A rotated segment may start with a checkpoint whose head is in the previous file.
    #[test]
    fn verify_checkpoint_first_in_a_rotated_segment() {
        let key = ec_key();
        let key_path = temp_path("cp_first_key");
        std::fs::write(&key_path, key.public_key_to_pem().unwrap()).unwrap();
        let events = make_chain(4, &temp_path("cp_first_full"));
        let segment = temp_path("cp_first_segment");
        std::fs::File::create(&segment).unwrap();
        append_checkpoint_event(&segment, &events[3], (3, events[3].row_hash), &key, None);
        let mut action = verify_action(segment);
        action.prev_hash = Some(events[3].row_hash);
        action.checkpoint_key = vec![key_path];
        action.run_with_writer(&mut Vec::new()).unwrap();
    }

    /// A checkpoint naming the head right before a rotated segment must match `--prev-hash`.
    #[test]
    fn verify_checkpoint_head_before_a_segment_must_match_the_seed() {
        let key = ec_key();
        let key_path = temp_path("cp_seed_key");
        std::fs::write(&key_path, key.public_key_to_pem().unwrap()).unwrap();
        let events = make_chain(4, &temp_path("cp_seed_full"));
        let segment = temp_path("cp_seed_segment");
        std::fs::File::create(&segment).unwrap();
        // Signed, but claims a head hash that is not the seed's.
        append_checkpoint_event(&segment, &events[3], (3, [9_u8; 32]), &key, None);
        let mut action = verify_action(segment);
        action.prev_hash = Some(events[3].row_hash);
        action.checkpoint_key = vec![key_path];
        let err = action
            .run_with_writer(&mut Vec::new())
            .unwrap_err()
            .to_string();
        assert!(err.contains("does not match --prev-hash"), "{err}");
    }

    /// With `--tsa-ca`, a checkpoint without a token is rejected even if it records a TSA
    /// failure: that field is unsigned, so the token may have been stripped.
    #[test]
    fn verify_checkpoint_without_token_is_rejected_when_a_tsa_ca_is_given() {
        let key = ec_key();
        let key_path = temp_path("cp_notoken_key");
        std::fs::write(&key_path, key.public_key_to_pem().unwrap()).unwrap();
        let ca_key = ec_key();
        let ca_path = temp_path("cp_notoken_ca");
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_nid(Nid::COMMONNAME, "CA").unwrap();
        let name = name.build();
        let mut b = X509Builder::new().unwrap();
        b.set_subject_name(&name).unwrap();
        b.set_issuer_name(&name).unwrap();
        b.set_pubkey(&ca_key).unwrap();
        b.set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        b.set_not_after(&Asn1Time::days_from_now(1).unwrap())
            .unwrap();
        b.sign(&ca_key, MessageDigest::sha256()).unwrap();
        std::fs::write(&ca_path, b.build().to_pem().unwrap()).unwrap();

        for (label, timestamp_error) in [("plain", None), ("tsa_error", Some("TSA unreachable"))] {
            let path = temp_path(&format!("cp_notoken_{label}"));
            let events = make_chain(3, &path);
            append_checkpoint_event_with_error(
                &path,
                &events[2],
                (events[2].id, events[2].row_hash),
                &key,
                None,
                timestamp_error,
            );
            let mut action = verify_action(path);
            action.checkpoint_key = vec![key_path.clone()];
            action.tsa_ca = Some(ca_path.clone());
            let err = action
                .run_with_writer(&mut Vec::new())
                .unwrap_err()
                .to_string();
            assert!(err.contains("no timestamp token"), "{label}: {err}");
        }
    }

    #[test]
    fn verify_empty_file_is_ok() {
        let path = temp_path("verify_empty");
        std::fs::File::create(&path).unwrap();
        let mut out = Vec::new();
        verify_action(path).run_with_writer(&mut out).unwrap();
        let msg = String::from_utf8(out).unwrap();
        assert!(msg.contains("chain OK: 0 events verified"), "{msg}");
    }

    #[test]
    fn verify_detects_tampered_row_hash() {
        let path = temp_path("verify_tampered");
        let mut events = make_chain(3, &path);

        // Corrupt event id=1
        events[1].row_hash[0] ^= 0xff;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(&path)
            .unwrap();
        for ev in &events {
            writeln!(file, "{}", serde_json::to_string(ev).unwrap()).unwrap();
        }

        let err = verify_action(path)
            .run_with_writer(&mut Vec::new())
            .unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("TAMPERED") && msg.contains("event id=1"),
            "{msg}"
        );
    }

    #[test]
    fn verify_detects_broken_chain_link() {
        let path = temp_path("verify_chain");
        let mut events = make_chain(3, &path);

        // Break the link: corrupt prev_hash of event id=2 (chain link from id=1)
        events[2].prev_hash[0] ^= 0xff;
        // Recompute row_hash so the TAMPERED check passes; only chain check fails
        events[2].row_hash = compute_row_hash(&events[2]);
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(&path)
            .unwrap();
        for ev in &events {
            writeln!(file, "{}", serde_json::to_string(ev).unwrap()).unwrap();
        }

        let err = verify_action(path)
            .run_with_writer(&mut Vec::new())
            .unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("CHAIN BROKEN") && msg.contains("event id=2"),
            "{msg}"
        );
    }

    // ── Directory mode ───────────────────────────────────────────────────────

    #[test]
    fn verify_directory_checks_each_jsonl_as_independent_chain() {
        let dir =
            std::env::temp_dir().join(format!("kms_cli_audit_test_{}_dir", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        make_chain(2, &dir.join("a.jsonl"));
        make_chain(3, &dir.join("b.jsonl"));
        std::fs::write(dir.join("not_jsonl.txt"), b"ignored").unwrap();

        let mut out = Vec::new();
        verify_action(dir.clone())
            .run_with_writer(&mut out)
            .unwrap();
        let msg = String::from_utf8(out).unwrap();
        assert!(msg.contains("a.jsonl"), "{msg}");
        assert!(msg.contains("b.jsonl"), "{msg}");
        assert!(msg.contains("chain OK: 2 events verified"), "{msg}");
        assert!(msg.contains("chain OK: 3 events verified"), "{msg}");

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn verify_directory_checks_reanchor_evidence_without_verifying_it_as_a_chain() {
        let dir = std::env::temp_dir().join(format!(
            "kms_cli_audit_test_{}_reanchor_dir",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let live_path = dir.join("audit.jsonl");
        std::fs::File::create(&live_path).unwrap();
        let sealed_path = append_reanchor(&live_path, b"intentionally malformed evidence", false);

        let mut out = Vec::new();
        verify_action(dir.clone())
            .run_with_writer(&mut out)
            .unwrap();
        let msg = String::from_utf8(out).unwrap();
        assert!(
            msg.contains("audit.jsonl: chain OK: 1 event verified"),
            "{msg}"
        );
        assert!(
            !msg.contains(&sealed_path.display().to_string()),
            "sealed evidence must be digest-checked via its reanchor, not verified as a chain: {msg}"
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn verify_directory_rejects_empty_directory() {
        let dir = std::env::temp_dir().join(format!(
            "kms_cli_audit_test_{}_empty_dir",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let err = verify_action(dir.clone())
            .run_with_writer(&mut Vec::new())
            .unwrap_err();
        assert!(err.to_string().contains("no *.jsonl audit files found"));

        std::fs::remove_dir_all(&dir).ok();
    }

    // ── Reanchor sealed-evidence cross-check ─────────────────────────────────

    /// Appends a synthetic `audit:reanchor` row (as produced by `seal_and_roll`) to
    /// `path`'s chain, referencing a sealed evidence file. Writes the sealed file with
    /// `sealed_content` and records its true SHA-256/size in the reanchor's `details`
    /// unless `corrupt_digest` overrides the recorded SHA-256 with a wrong one.
    ///
    /// The sealed filename is derived from `path`'s own stem (not a fixed constant) so
    /// concurrently-running tests never race on the same file in the shared temp dir.
    fn append_reanchor(path: &PathBuf, sealed_content: &[u8], corrupt_digest: bool) -> PathBuf {
        let stem = path.file_stem().unwrap().to_string_lossy().into_owned();
        let sealed_path =
            path.with_file_name(format!("{stem}.20260814T000000Z.deadbeef.corrupt.jsonl"));
        std::fs::write(&sealed_path, sealed_content).unwrap();

        let mut hasher = Sha256::new();
        std::io::copy(&mut std::io::Cursor::new(sealed_content), &mut hasher).unwrap();
        let real_sha256 = hex::encode(hasher.finalize());
        let recorded_sha256 = if corrupt_digest {
            "0".repeat(64)
        } else {
            real_sha256
        };

        let details = format!(
            "{{\"sealed_file\":\"{}\",\"sha256\":\"{recorded_sha256}\",\"size\":{},\
             \"claimed_last_id\":0,\"failure_offset\":0,\"reason\":\"unparsable\"}}",
            sealed_path.file_name().unwrap().to_string_lossy(),
            sealed_content.len()
        );

        let mut event = AuditEvent {
            id: 0,
            timestamp: OffsetDateTime::now_utc(),
            operation: "audit:reanchor".to_owned(),
            user: "server".to_owned(),
            object_uid: None,
            algorithm: None,
            client_ip: None,
            result: AuditResult::Success,
            duration_ms: 0,
            request_id: None,
            details: Some(details),
            prev_hash: [0_u8; 32],
            row_hash: [0_u8; 32],
        };
        event.row_hash = compute_row_hash(&event);

        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .unwrap();
        writeln!(file, "{}", serde_json::to_string(&event).unwrap()).unwrap();
        sealed_path
    }

    #[test]
    fn verify_accepts_reanchor_with_matching_sealed_evidence() {
        let path = temp_path("reanchor_ok");
        std::fs::File::create(&path).unwrap();
        let sealed_path = append_reanchor(&path, b"some sealed corrupted content", false);

        let mut out = Vec::new();
        verify_action(path.clone())
            .run_with_writer(&mut out)
            .unwrap();
        let msg = String::from_utf8(out).unwrap();
        assert!(msg.contains("chain OK: 1 event verified"), "{msg}");

        std::fs::remove_file(&path).ok();
        std::fs::remove_file(&sealed_path).ok();
    }

    #[test]
    fn verify_rejects_reanchor_with_missing_sealed_file() {
        let path = temp_path("reanchor_missing");
        std::fs::File::create(&path).unwrap();
        let sealed_path = append_reanchor(&path, b"content", false);
        // Delete the sealed file right after creating the reanchor record.
        std::fs::remove_file(&sealed_path).unwrap();

        let err = verify_action(path.clone())
            .run_with_writer(&mut Vec::new())
            .unwrap_err();
        assert!(err.to_string().contains("MISSING EVIDENCE"), "{err}");

        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn verify_rejects_reanchor_with_tampered_sealed_file_digest() {
        let path = temp_path("reanchor_tampered");
        std::fs::File::create(&path).unwrap();
        let sealed_path = append_reanchor(&path, b"original content", true);

        let err = verify_action(path.clone())
            .run_with_writer(&mut Vec::new())
            .unwrap_err();
        assert!(err.to_string().contains("TAMPERED EVIDENCE"), "{err}");

        std::fs::remove_file(&path).ok();
        std::fs::remove_file(&sealed_path).ok();
    }

    // ── ExportAuditAction ──────────────────────────────────────────────────────

    #[test]
    fn export_json_outputs_parseable_lines() {
        let path = temp_path("export_json");
        make_chain(3, &path);
        let mut out = Vec::new();
        export_action(path, ExportFormat::Json)
            .run_with_writer(&mut out)
            .unwrap();
        let text = String::from_utf8(out).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 3);
        for line in &lines {
            drop(serde_json::from_str::<AuditEvent>(line).unwrap());
        }
    }

    #[test]
    fn export_cef_lines_have_cef_prefix() {
        let path = temp_path("export_cef");
        make_chain(3, &path);
        let mut out = Vec::new();
        export_action(path, ExportFormat::Cef)
            .run_with_writer(&mut out)
            .unwrap();
        let text = String::from_utf8(out).unwrap();
        for line in text.lines() {
            assert!(line.starts_with("CEF:0|"), "{line}");
        }
    }

    #[test]
    fn export_since_filter_drops_earlier_events() {
        let path = temp_path("export_since");
        // Build chain with a known timestamp split
        let before = OffsetDateTime::now_utc();
        std::thread::sleep(std::time::Duration::from_millis(10));
        let cutoff = OffsetDateTime::now_utc();
        std::thread::sleep(std::time::Duration::from_millis(10));
        let after = OffsetDateTime::now_utc();

        // Write 3 events: one before, one at cutoff, one after
        let mut file = std::fs::File::create(&path).unwrap();
        let timestamps = [before, cutoff, after];
        let mut prev_hash = [0_u8; 32];
        for (i, ts) in timestamps.iter().enumerate() {
            let mut ev = AuditEvent {
                id: i64::try_from(i).unwrap(),
                timestamp: *ts,
                operation: "Encrypt".to_owned(),
                user: "u".to_owned(),
                object_uid: None,
                algorithm: None,
                client_ip: None,
                result: AuditResult::Success,
                duration_ms: 1,
                request_id: None,
                details: None,
                prev_hash,
                row_hash: [0_u8; 32],
            };
            ev.row_hash = compute_row_hash(&ev);
            prev_hash = ev.row_hash;
            writeln!(file, "{}", serde_json::to_string(&ev).unwrap()).unwrap();
        }

        let since_str = cutoff
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap();
        let action = ExportAuditAction {
            source: AuditSourceArgs {
                path: Some(path),
                ..Default::default()
            },
            since: Some(since_str),
            format: ExportFormat::Json,
            kms_version: "test".to_owned(),
        };
        let mut out = Vec::new();
        action.run_with_writer(&mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        // Events at cutoff and after should appear; event before cutoff should be dropped
        assert_eq!(
            lines.len(),
            2,
            "expected 2 lines (cutoff + after), got:\n{text}"
        );
        let ev0: AuditEvent = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(ev0.id, 1, "first kept event should have id=1 (cutoff)");
    }

    // ── AuditSourceArgs::resolve() ───────────────────────────────────────────

    /// Builds an environment lookup from `(name, value)` pairs.
    fn env_of<'a>(vars: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<OsString> + 'a {
        move |name| {
            vars.iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| OsString::from(value))
        }
    }

    /// Rows 1-11: every argument combination, with and without the environment.
    /// Rows 12-14: blank values count as unset.
    #[test]
    fn source_resolve_matrix() {
        const PATH: &str = "arg.jsonl";
        const URL: &str = "pg-arg";
        const ID: &str = "kms-1";
        const NO_ENV: &[(&str, &str)] = &[];
        const ENV_FILE: &[(&str, &str)] = &[(ENV_FILE_PATH, "env.jsonl")];
        const ENV_URL: &[(&str, &str)] = &[(ENV_POSTGRES_URL, "pg-env")];
        const ENV: &[(&str, &str)] = &[(ENV_FILE_PATH, "env.jsonl"), (ENV_POSTGRES_URL, "pg-env")];
        const BLANK_ENV: &[(&str, &str)] = &[(ENV_FILE_PATH, ""), (ENV_POSTGRES_URL, "")];

        let cases = [
            (None, None, None, NO_ENV, "one of --path"),
            (None, None, None, ENV_FILE, "file env.jsonl"),
            (None, None, None, ENV_URL, "pg pg-env all"),
            (None, None, None, ENV, "pg pg-env all"),
            (Some(PATH), None, None, ENV, "file arg.jsonl"),
            (None, Some(URL), None, ENV, "pg pg-arg all"),
            (None, None, Some(ID), ENV, "one of --path"),
            (Some(PATH), Some(URL), None, ENV, "mutually exclusive"),
            (Some(PATH), None, Some(ID), ENV, "only valid with"),
            (None, Some(URL), Some(ID), ENV, "pg pg-arg kms-1"),
            (Some(PATH), Some(URL), Some(ID), ENV, "mutually exclusive"),
            (None, Some(URL), Some(""), NO_ENV, "must not be empty"),
            (Some(PATH), Some(""), None, NO_ENV, "file arg.jsonl"),
            (None, None, None, BLANK_ENV, "one of --path"),
        ];
        for (row, (path, url, instance_id, env, expected)) in cases.into_iter().enumerate() {
            let args = AuditSourceArgs {
                path: path.map(PathBuf::from),
                audit_postgres_url: url.map(str::to_owned),
                audit_instance_id: instance_id.map(str::to_owned),
            };
            let outcome = match args.resolve_with_env(env_of(env)) {
                Ok(AuditSource::File(path)) => format!("file {}", path.display()),
                Ok(AuditSource::Postgres { url, instance_id }) => {
                    format!("pg {url} {}", instance_id.as_deref().unwrap_or("all"))
                }
                Err(error) => error.to_string(),
            };
            assert!(outcome.contains(expected), "row {}: {outcome}", row + 1);
        }
    }

    #[test]
    fn postgres_export_json_preserves_event_and_source() {
        let mut event = build_test_event(0, [0_u8; 32]);
        event.row_hash = compute_row_hash(&event);
        let line = serde_json::to_string(&super::PostgresExportEvent {
            instance_id: "kms-a",
            chain_generation: 1,
            event: &event,
        })
        .expect("serialize source-tagged event");
        let fields: serde_json::Value = serde_json::from_str(&line).expect("parse export");
        assert_eq!(fields["instance_id"], "kms-a");
        assert_eq!(fields["chain_generation"], 1);
        let restored: AuditEvent = serde_json::from_str(&line).expect("parse audit event");
        assert!(super::verify_event(&restored));
    }

    // ── PostgreSQL source (requires a live database) ─────────────────────────

    fn audit_pg_url() -> String {
        option_env!("KMS_AUDIT_POSTGRES_URL")
            .unwrap_or("postgresql://kms_audit:kms_audit@127.0.0.1:5436/kms_audit?sslmode=disable")
            .to_owned()
    }

    /// Builds a would-be-valid event for `id` chained onto `prev_hash`, with `row_hash`
    /// left zeroed \u2014 callers compute it (and may then corrupt any field) before writing.
    fn build_test_event(id: i64, prev_hash: [u8; 32]) -> AuditEvent {
        AuditEvent {
            id,
            timestamp: audit_now(),
            operation: format!("Op{id}"),
            user: "cli-test-user".to_owned(),
            object_uid: Some(format!("uid-{id}")),
            algorithm: Some("AES-256-GCM".to_owned()),
            client_ip: Some("127.0.0.1".to_owned()),
            result: AuditResult::Success,
            duration_ms: 1,
            request_id: None,
            details: None,
            prev_hash,
            row_hash: [0_u8; 32],
        }
    }

    /// Seeds a fresh instance with `n` events via `PgAuditSink`, returning its
    /// `instance_id`. `mutate` runs on each event just before it is written, letting a
    /// caller deliberately corrupt one event (see the tamper/broken-link tests below)
    /// while reusing the same well-formed chain construction as the happy-path tests.
    async fn seed_postgres_chain_with(
        url: &str,
        n: i64,
        mut mutate: impl FnMut(i64, &mut AuditEvent),
    ) -> String {
        use cosmian_kms_server_database::{
            PgAuditSink, reexport::cosmian_kms_interfaces::AuditSink as _,
        };

        let instance_id = format!("cli-test-{}", uuid::Uuid::new_v4());
        let mut sink = PgAuditSink::connect(url, &instance_id).await.unwrap();
        sink.resume().await.unwrap();

        let mut prev_hash = [0_u8; 32];
        for i in 0..n {
            let mut event = build_test_event(i, prev_hash);
            event.row_hash = compute_row_hash(&event);
            mutate(i, &mut event);
            sink.write_event_atomic(&event).await.unwrap();
            prev_hash = event.row_hash;
        }
        instance_id
    }

    async fn seed_postgres_chain(url: &str, n: i64) -> String {
        seed_postgres_chain_with(url, n, |_, _| {}).await
    }

    /// Seeds a fresh instance whose generation 0 ends with a tampered event, reconnects to
    /// trigger the automatic seal-and-roll recovery (sealing generation 0, starting
    /// generation 1 with its reanchor event), then writes `extra_gen1_events` further
    /// events into generation 1, running `mutate` on each \u2014 letting a caller leave the
    /// recovered generation healthy or corrupt it too. Returns the `instance_id`.
    async fn seed_postgres_sealed_instance(
        url: &str,
        extra_gen1_events: i64,
        mut mutate: impl FnMut(i64, &mut AuditEvent),
    ) -> String {
        use cosmian_kms_server_database::{
            PgAuditSink, reexport::cosmian_kms_interfaces::AuditSink as _,
        };

        let instance_id = seed_postgres_chain_with(url, 3, |i, event| {
            if i == 2 {
                event.row_hash = [0xCC_u8; 32];
            }
        })
        .await;

        let mut sink = PgAuditSink::connect(url, &instance_id).await.unwrap();
        let head = sink.resume().await.unwrap();

        let mut prev_hash = head.prev_hash;
        for i in 0..extra_gen1_events {
            let id = head.next_id + i;
            let mut event = build_test_event(id, prev_hash);
            event.row_hash = compute_row_hash(&event);
            mutate(i, &mut event);
            sink.write_event_atomic(&event).await.unwrap();
            prev_hash = event.row_hash;
        }
        instance_id
    }

    /// Turns a seeded event into a checkpoint that anchors the event before it, signed by
    /// `signer`.
    fn make_checkpoint(event: &mut AuditEvent, signer: &PKey<Private>) {
        let (head_id, head_hash) = (event.id - 1, event.prev_hash);
        let details = CheckpointDetails {
            version: 1,
            head_id,
            head_hash,
            signature: sign_checkpoint(head_id, &head_hash, signer),
            timestamp_token: None,
            timestamp_error: None,
        };
        event.operation = CHECKPOINT_OPERATION.to_owned();
        event.details = Some(serde_json::to_string(&details).unwrap());
        event.row_hash = compute_row_hash(event);
    }

    #[test]
    #[ignore = "Requires a running PostgreSQL instance (KMS_AUDIT_POSTGRES_URL)"]
    fn verify_postgres_checkpoint_ok_and_forged() {
        let url = audit_pg_url();
        let rt = tokio::runtime::Runtime::new().unwrap();
        let key = ec_key();
        let key_path = temp_path("pg_cp_key");
        std::fs::write(&key_path, key.public_key_to_pem().unwrap()).unwrap();
        let instance_id = rt.block_on(seed_postgres_chain_with(&url, 4, |i, event| {
            if i == 3 {
                make_checkpoint(event, &key);
            }
        }));

        let mut action = VerifyAuditAction {
            source: AuditSourceArgs {
                audit_postgres_url: Some(url.clone()),
                audit_instance_id: Some(instance_id),
                ..Default::default()
            },
            verbose: false,
            prev_hash: None,
            checkpoint_key: vec![key_path.clone()],
            tsa_ca: None,
        };
        let mut out = Vec::new();
        action.run_with_writer(&mut out).unwrap();
        let out = String::from_utf8(out).unwrap();
        assert!(out.contains("1 checkpoint verified"), "{out}");
        assert!(
            out.contains("generation=0: signed up to event id=2; events id=3..=3 are not covered"),
            "{out}"
        );

        let other_path = temp_path("pg_cp_other");
        std::fs::write(&other_path, ec_key().public_key_to_pem().unwrap()).unwrap();
        action.checkpoint_key = vec![other_path];
        let err = action
            .run_with_writer(&mut Vec::new())
            .unwrap_err()
            .to_string();
        assert!(err.contains("CHECKPOINT INVALID"), "{err}");
        assert!(err.contains("generation=0"), "{err}");

        action.checkpoint_key = vec![key_path];
        action.source.audit_instance_id = Some(rt.block_on(seed_postgres_chain(&url, 3)));
        let err = action
            .run_with_writer(&mut Vec::new())
            .unwrap_err()
            .to_string();
        assert!(err.contains("NO CHECKPOINT"), "{err}");
    }

    #[test]
    #[ignore = "Requires a running PostgreSQL instance (KMS_AUDIT_POSTGRES_URL)"]
    fn verify_postgres_source_detects_tampered_row() {
        let url = audit_pg_url();
        let rt = tokio::runtime::Runtime::new().unwrap();
        // Event 1's own row_hash no longer matches its content — a self-consistency
        // failure, independent of its neighbors.
        let instance_id = rt.block_on(seed_postgres_chain_with(&url, 3, |i, event| {
            if i == 1 {
                event.row_hash = [0xAA_u8; 32];
            }
        }));

        let action = VerifyAuditAction {
            source: AuditSourceArgs {
                audit_postgres_url: Some(url),
                audit_instance_id: Some(instance_id.clone()),
                ..Default::default()
            },
            verbose: false,
            prev_hash: None,
            checkpoint_key: vec![],
            tsa_ca: None,
        };
        let mut out = Vec::new();
        let err = action.run_with_writer(&mut out).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("TAMPERED"), "{msg}");
        assert!(msg.contains(&instance_id), "{msg}");
        assert!(msg.contains("generation=0"), "{msg}");
        assert!(msg.contains("id=1"), "{msg}");
    }

    #[test]
    #[ignore = "Requires a running PostgreSQL instance (KMS_AUDIT_POSTGRES_URL)"]
    fn verify_postgres_source_detects_broken_link() {
        let url = audit_pg_url();
        let rt = tokio::runtime::Runtime::new().unwrap();
        // Event 1's own hash still matches its (now-wrong) prev_hash — it verifies on
        // its own, but no longer chains onto event 0.
        let instance_id = rt.block_on(seed_postgres_chain_with(&url, 3, |i, event| {
            if i == 1 {
                event.prev_hash = [0xBB_u8; 32];
                event.row_hash = compute_row_hash(event);
            }
        }));

        let action = VerifyAuditAction {
            source: AuditSourceArgs {
                audit_postgres_url: Some(url),
                audit_instance_id: Some(instance_id.clone()),
                ..Default::default()
            },
            verbose: false,
            prev_hash: None,
            checkpoint_key: vec![],
            tsa_ca: None,
        };
        let mut out = Vec::new();
        let err = action.run_with_writer(&mut out).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("CHAIN BROKEN"), "{msg}");
        assert!(msg.contains(&instance_id), "{msg}");
        assert!(msg.contains("id=1"), "{msg}");
    }

    #[test]
    #[ignore = "Requires a running PostgreSQL instance (KMS_AUDIT_POSTGRES_URL)"]
    fn verify_postgres_source_reports_every_failing_generation() {
        let url = audit_pg_url();
        let rt = tokio::runtime::Runtime::new().unwrap();
        // Generation 0 is sealed by its own tampered event; generation 1, the recovered
        // active generation, is deliberately corrupted too — a failing generation must
        // not stop the next one from being checked and reported as its own failure.
        let instance_id = rt.block_on(seed_postgres_sealed_instance(&url, 2, |i, event| {
            if i == 1 {
                event.row_hash = [0xDD_u8; 32];
            }
        }));

        let action = VerifyAuditAction {
            source: AuditSourceArgs {
                audit_postgres_url: Some(url),
                audit_instance_id: Some(instance_id.clone()),
                ..Default::default()
            },
            verbose: false,
            prev_hash: None,
            checkpoint_key: vec![],
            tsa_ca: None,
        };
        let mut out = Vec::new();
        let err = action.run_with_writer(&mut out).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("generation=0"), "{msg}");
        assert!(msg.contains("generation=1"), "{msg}");
        assert!(
            msg.contains(&format!(
                "instance_id={instance_id}: 2 of 2 generations failed verification; no \
                 generation verified OK"
            )),
            "{msg}"
        );
    }

    #[test]
    #[ignore = "Requires a running PostgreSQL instance (KMS_AUDIT_POSTGRES_URL)"]
    fn verify_postgres_reports_one_sealed_instance_among_healthy_ones() {
        let url = audit_pg_url();
        let rt = tokio::runtime::Runtime::new().unwrap();
        let instance_a = rt.block_on(seed_postgres_chain(&url, 2));
        // Generation 1 stays healthy after the automatic recovery: only generation 0,
        // sealed forever by design, must be reported as failing for this instance.
        let instance_b = rt.block_on(seed_postgres_sealed_instance(&url, 2, |_, _| {}));
        let instance_c = rt.block_on(seed_postgres_chain(&url, 2));

        let action = VerifyAuditAction {
            source: AuditSourceArgs {
                audit_postgres_url: Some(url),
                audit_instance_id: None,
                ..Default::default()
            },
            verbose: false,
            prev_hash: None,
            checkpoint_key: vec![],
            tsa_ca: None,
        };
        let mut out = Vec::new();
        let err = action.run_with_writer(&mut out).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains(&format!(
                "instance_id={instance_b}: 1 of 2 generations failed verification"
            )),
            "{msg}"
        );
        assert!(msg.contains("generation=0"), "{msg}");
        assert!(msg.contains("generation(s) 1 verified OK"), "{msg}");

        let printed = String::from_utf8(out).unwrap();
        assert!(
            printed.contains(&format!("== instance_id: {instance_a} ==")),
            "{printed}"
        );
        assert!(
            printed.contains(&format!("== instance_id: {instance_c} ==")),
            "{printed}"
        );
    }

    #[test]
    #[ignore = "Requires a running PostgreSQL instance (KMS_AUDIT_POSTGRES_URL)"]
    fn verify_postgres_source_rejects_unknown_instance() {
        let url = audit_pg_url();
        let rt = tokio::runtime::Runtime::new().unwrap();
        // Seed a real instance so the database is non-empty, then ask for a different,
        // never-seeded instance_id — must not report a vacuously verified empty chain.
        rt.block_on(seed_postgres_chain(&url, 1));
        let unknown_instance_id = format!("cli-test-unknown-{}", uuid::Uuid::new_v4());

        let action = VerifyAuditAction {
            source: AuditSourceArgs {
                audit_postgres_url: Some(url),
                audit_instance_id: Some(unknown_instance_id.clone()),
                ..Default::default()
            },
            verbose: false,
            prev_hash: None,
            checkpoint_key: vec![],
            tsa_ca: None,
        };
        let mut out = Vec::new();
        let err = action.run_with_writer(&mut out).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("no audit events found"), "{msg}");
        assert!(msg.contains(&unknown_instance_id), "{msg}");
    }

    #[test]
    #[ignore = "Requires a running PostgreSQL instance (KMS_AUDIT_POSTGRES_URL)"]
    fn verify_postgres_source_reports_chain_ok() {
        let url = audit_pg_url();
        let rt = tokio::runtime::Runtime::new().unwrap();
        let instance_id = rt.block_on(seed_postgres_chain(&url, 3));

        let action = VerifyAuditAction {
            source: AuditSourceArgs {
                audit_postgres_url: Some(url),
                audit_instance_id: Some(instance_id.clone()),
                ..Default::default()
            },
            verbose: false,
            prev_hash: None,
            checkpoint_key: vec![],
            tsa_ca: None,
        };
        let mut out = Vec::new();
        action.run_with_writer(&mut out).unwrap();
        let msg = String::from_utf8(out).unwrap();
        assert!(msg.contains("chain OK: 3 events verified"), "{msg}");
        assert!(msg.contains(&instance_id), "{msg}");
    }

    #[test]
    #[ignore = "Requires a running PostgreSQL instance (KMS_AUDIT_POSTGRES_URL)"]
    fn export_postgres_source_outputs_parseable_lines() {
        let url = audit_pg_url();
        let rt = tokio::runtime::Runtime::new().unwrap();
        let instance_id = rt.block_on(seed_postgres_chain(&url, 2));

        let mut action = ExportAuditAction {
            source: AuditSourceArgs {
                audit_postgres_url: Some(url),
                audit_instance_id: Some(instance_id.clone()),
                ..Default::default()
            },
            since: None,
            format: ExportFormat::Json,
            kms_version: "test".to_owned(),
        };
        for format in [ExportFormat::Json, ExportFormat::Cef] {
            action.format = format;
            let mut out = Vec::new();
            action
                .run_with_writer(&mut out)
                .expect("export PostgreSQL events");
            let text = String::from_utf8(out).expect("UTF-8 export");
            let lines: Vec<&str> = text.lines().collect();
            assert_eq!(lines.len(), 2, "got:\n{text}");
            for line in &lines {
                match format {
                    ExportFormat::Json => {
                        let event: AuditEvent = serde_json::from_str(line).expect("parse event");
                        assert!(super::verify_event(&event));
                    }
                    ExportFormat::Cef => {
                        let source = format!(
                            "deviceExternalId={instance_id} cn2=0 cn2Label=chainGeneration \
                             externalId=0:"
                        );
                        assert!(line.contains(&source), "{line}");
                    }
                }
            }
        }
    }

    #[test]
    #[ignore = "Requires a running PostgreSQL instance (KMS_AUDIT_POSTGRES_URL)"]
    fn export_postgres_source_tags_instances_and_generations() {
        let url = audit_pg_url();
        let runtime = tokio::runtime::Runtime::new().expect("create runtime");
        let instance_a = runtime.block_on(seed_postgres_chain(&url, 2));
        let instance_b = runtime.block_on(seed_postgres_sealed_instance(&url, 1, |_, _| {}));
        let action = ExportAuditAction {
            source: AuditSourceArgs {
                audit_postgres_url: Some(url),
                ..Default::default()
            },
            since: None,
            format: ExportFormat::Json,
            kms_version: "test".to_owned(),
        };
        let mut out = Vec::new();
        action
            .run_with_writer(&mut out)
            .expect("export every instance");
        let text = String::from_utf8(out).expect("UTF-8 export");
        let mut seen = std::collections::HashSet::new();
        for line in text.lines() {
            let fields: serde_json::Value = serde_json::from_str(line).expect("parse export");
            let instance = fields["instance_id"].as_str().expect("instance metadata");
            if instance != instance_a && instance != instance_b {
                continue;
            }
            let generation = fields["chain_generation"]
                .as_i64()
                .expect("generation metadata");
            let id = fields["id"].as_i64().expect("event ID");
            assert!(
                seen.insert((instance.to_owned(), generation, id)),
                "duplicate source identity"
            );
        }
        for source in [(instance_a, 0), (instance_b.clone(), 0), (instance_b, 1)] {
            assert!(
                seen.contains(&(source.0, source.1, 0)),
                "missing source's first event"
            );
        }
    }

    /// A mistyped instance filter must fail, not export zero lines with exit 0.
    #[test]
    #[ignore = "Requires a running PostgreSQL instance (KMS_AUDIT_POSTGRES_URL)"]
    fn export_postgres_source_rejects_unknown_instance() {
        let unknown = format!("cli-test-unknown-{}", uuid::Uuid::new_v4());
        let action = ExportAuditAction {
            source: AuditSourceArgs {
                audit_postgres_url: Some(audit_pg_url()),
                audit_instance_id: Some(unknown.clone()),
                ..Default::default()
            },
            since: None,
            format: ExportFormat::Json,
            kms_version: "test".to_owned(),
        };
        let mut out = Vec::new();
        let err = action
            .run_with_writer(&mut out)
            .expect_err("an unknown instance must be an error");
        let msg = err.to_string();
        assert!(
            msg.contains(&format!("no audit events found for instance_id={unknown}")),
            "{msg}"
        );
        assert!(out.is_empty(), "nothing may be exported");
    }
}
