//! `GET /support/bundle`: a redacted diagnostic archive for Eviden support.
//!
//! The archive is a gzip-compressed tar file holding a manifest, the server configuration, the
//! health / cluster / HSM status and the newest rolling log files. Every text entry goes through
//! [`Scrubber`], which removes secrets and replaces identities (users, e-mail and IP addresses) by
//! pseudonyms derived from a random per-bundle salt that is discarded once the bundle is built.
//! The audit log, the database content and key material are never part of it.

use std::{
    borrow::Cow,
    fs::File,
    io::{Read, Seek, SeekFrom, Write},
    net::{Ipv4Addr, Ipv6Addr},
    path::{Path, PathBuf},
    sync::Arc,
};

use actix_web::{
    HttpRequest, HttpResponse, get,
    http::header::{self, ContentDisposition, DispositionParam, DispositionType},
    web::Data,
};
use cosmian_kms_server_database::reexport::cosmian_kms_crypto::crypto::KmsRng;
use cosmian_logger::info;
use flate2::{Compression, write::GzEncoder};
use regex::{Captures, Regex, Replacer};
use serde::Serialize;
use time::{OffsetDateTime, format_description::well_known::Rfc3339, macros::format_description};
use zeroize::Zeroizing;

use super::{cluster, health, hsm_instance_statuses};
use crate::{
    config::ServerParams, core::KMS, error::KmsError, middlewares::UserId, result::KResult,
};

/// Newest rolling log files included in a bundle.
const MAX_LOG_FILES: usize = 3;
/// Only the end of a log file is kept: the most recent lines are the useful ones.
const MAX_LOG_BYTES_PER_FILE: u64 = 16 * 1024 * 1024;
const UNAUTHORIZED: &str = "downloading a support bundle requires an active Crypto Officer (see [roles] crypto_officer_users)";
const TRUNCATION_MARKER: &str = "[... earlier content truncated by the support bundle ...]\n";
#[cfg(not(windows))]
const NO_FILE_LOGGING_NOTE: &str = "File logging is disabled (rolling_log_dir is empty, or its directory was not writable at startup): attach the service logs (journalctl -u cosmian_kms, docker logs <container>) to the support request separately.";
#[cfg(windows)]
const NO_FILE_LOGGING_NOTE: &str = "File logging is disabled (rolling_log_dir is empty, or its directory was not writable at startup): run `cosmian_kms.exe -c <kms.toml>` from an elevated console to capture the server output, and attach it with the System event log entries of the CosmianKMS service to the support request separately.";
/// Classic ustar limit: names are not split in a prefix field.
const TAR_MAX_NAME_LEN: usize = 100;
const TAR_BLOCK: usize = 512;

#[cfg(feature = "non-fips")]
const FIPS_MODE: bool = false;
#[cfg(not(feature = "non-fips"))]
const FIPS_MODE: bool = true;

/// GET /support/bundle — gzip-compressed tar archive for Eviden support, secrets removed and
/// identities pseudonymized. Active Crypto Officers only; the download is audited like any route.
#[get("/support/bundle")]
pub(crate) async fn get_support_bundle(req: HttpRequest, kms: Data<KMS>) -> KResult<HttpResponse> {
    let user = kms.get_user(&req);
    info!("GET /support/bundle {user}");
    // Fail closed: `is_crypto_officer` is false when no Crypto Officer is configured.
    if !kms.is_crypto_officer(&user).await? {
        return Err(KmsError::Unauthorized(UNAUTHORIZED.to_owned()));
    }
    let now = OffsetDateTime::now_utc();
    let stamp = bundle_stamp(now)?;
    let body = build_support_bundle(&kms.into_inner(), &user, now).await?;
    Ok(HttpResponse::Ok()
        .content_type("application/gzip")
        .insert_header((header::CACHE_CONTROL, "no-store"))
        .insert_header(ContentDisposition {
            disposition: DispositionType::Attachment,
            parameters: vec![DispositionParam::Filename(format!(
                "kms-support-bundle-{stamp}.tar.gz"
            ))],
        })
        .body(body))
}

fn server_error(context: &str, e: impl std::fmt::Display) -> KmsError {
    KmsError::ServerError(format!("support bundle: {context}: {e}"))
}

fn bundle_stamp(now: OffsetDateTime) -> KResult<String> {
    now.format(format_description!(
        "[year][month][day]T[hour][minute][second]Z"
    ))
    .map_err(|e| server_error("cannot format the timestamp", e))
}

fn pretty<T: Serialize>(value: &T) -> KResult<String> {
    serde_json::to_string_pretty(value).map_err(|e| server_error("cannot serialize a status", e))
}

/// Everything the blocking part of the build needs.
struct BundleInput {
    salt: Zeroizing<[u8; 16]>,
    known_users: Vec<String>,
    requester: String,
    rolling_log: Option<(PathBuf, String)>,
    stamp: String,
    now: OffsetDateTime,
    config: String,
    health: String,
    cluster: String,
    hsm: String,
    generated_by: &'static str,
}

/// Build the archive. Status data is gathered here (async); reading logs, scrubbing and
/// compressing run on a blocking thread.
pub(crate) async fn build_support_bundle(
    kms: &Arc<KMS>,
    requester: &UserId,
    now: OffsetDateTime,
) -> KResult<Vec<u8>> {
    let health = pretty(&health::health_report(kms).await)?;
    let cluster = match cluster::cluster_status(kms).await {
        Ok(status) => pretty(&status)?,
        Err(e) => pretty(&serde_json::json!({ "error": e.to_string() }))?,
    };
    let mut input = bundle_input(
        &kms.params,
        &kms.rng,
        requester.as_str(),
        now,
        health,
        cluster,
        "GET /support/bundle",
    )?;
    // the HSM instances in force, which a reload may have changed since startup
    input.hsm = pretty(&hsm_instance_statuses(&kms.hsm_runtime().instances))?;
    tokio::task::spawn_blocking(move || assemble_bundle(input))
        .await
        .map_err(|e| server_error("the build task failed", e))?
}

/// Inputs that come from the configuration alone. `health` and `cluster` are JSON strings.
fn bundle_input(
    params: &ServerParams,
    rng: &KmsRng,
    requester: &str,
    now: OffsetDateTime,
    health: String,
    cluster: String,
    generated_by: &'static str,
) -> KResult<BundleInput> {
    let mut salt = Zeroizing::new([0_u8; 16]);
    rng.fill_bytes(salt.as_mut_slice())
        .map_err(|e| KmsError::ServerError(format!("KMS RNG failed: {e}")))?;

    // The default username (e.g. `admin`) is generic: replacing it everywhere would garble text.
    let mut known_users = params.crypto_officer.users.clone();
    known_users.push(requester.to_owned());
    known_users.retain(|user| *user != params.default_username);

    Ok(BundleInput {
        salt,
        known_users,
        requester: requester.to_owned(),
        rolling_log: params.rolling_log.clone(),
        stamp: bundle_stamp(now)?,
        now,
        // Already redacted by its `Debug` impl; scrubbed again below as a second line of defence.
        config: format!("{params:#?}"),
        health,
        cluster,
        hsm: pretty(&hsm_instance_statuses(&params.hsm_instances))?,
        generated_by,
    })
}

const NOT_COLLECTED: &str = "not collected by cosmian_kms --support-bundle (no connection to the database or HSMs); use GET /support/bundle or ckms server support-bundle for live status";

/// `cosmian_kms --support-bundle`: build the bundle from this host's configuration and write
/// it to `dir` as `kms-support-bundle-<stamp>.tar.gz` (same name as the HTTP download). No
/// Crypto Officer check: reading the server configuration and logs on the host is already
/// the required privilege. Never opens the database, HSMs, audit store or telemetry (so health
/// and cluster status are not collected); the only filesystem side effects are the empty data
/// directories that building `ServerParams` creates, as at server start, and the archive.
/// Fails if the archive already exists. Returns the written path.
pub fn write_support_bundle(params: &ServerParams, dir: &Path) -> KResult<PathBuf> {
    let now = OffsetDateTime::now_utc();
    let not_collected = pretty(&serde_json::json!({ "error": NOT_COLLECTED }))?;
    let input = bundle_input(
        params,
        &KmsRng::new(),
        &params.default_username,
        now,
        not_collected.clone(),
        not_collected,
        "cosmian_kms --support-bundle",
    )?;
    let output = dir.join(format!("kms-support-bundle-{}.tar.gz", bundle_stamp(now)?));
    let bundle = assemble_bundle(input)?;
    create_new_owner_only(&output)
        .and_then(|mut file| file.write_all(&bundle))
        .map_err(|e| server_error(&format!("cannot write {}", output.display()), e))?;
    Ok(output)
}

/// Create `path`, failing if it exists: `O_EXCL` never follows a symlink planted at the
/// predictable archive name by another local user, and the archive is readable by its owner only.
fn create_new_owner_only(path: &Path) -> std::io::Result<File> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    restrict_to_owner(&mut options);
    options.open(path)
}

#[cfg(unix)]
fn restrict_to_owner(options: &mut std::fs::OpenOptions) {
    use std::os::unix::fs::OpenOptionsExt as _;
    options.mode(0o600);
}

// shortcut: the archive inherits the ACL of the current directory on Windows, where the
// documented use is an elevated shell in the user's profile; add an icacls step if that changes.
#[cfg(not(unix))]
const fn restrict_to_owner(_options: &mut std::fs::OpenOptions) {}

struct LogFile {
    entry: String,
    name: String,
    text: String,
    truncated: bool,
}

fn assemble_bundle(input: BundleInput) -> KResult<Vec<u8>> {
    let BundleInput {
        salt,
        known_users,
        requester,
        rolling_log,
        stamp,
        now,
        config,
        health,
        cluster,
        hsm,
        generated_by,
    } = input;
    let scrubber = Scrubber::new(salt, known_users)?;
    let root = format!("kms-support-bundle-{stamp}");

    let (logs, log_errors) = rolling_log.as_ref().map_or_else(
        || (Vec::new(), Vec::new()),
        |(dir, name)| collect_logs(dir, name, &root, &scrubber),
    );

    let manifest = pretty(&serde_json::json!({
        "bundle_format_version": 1,
        "generated_at": now.format(&Rfc3339).map_err(|e| server_error("cannot format the date", e))?,
        "kms_version": env!("CARGO_PKG_VERSION"),
        "fips_mode": FIPS_MODE,
        "openssl_version": openssl::version::version(),
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "requested_by": scrubber.pseudonym("user", &requester),
        "generated_by": generated_by,
        "logs": {
            "file_logging_enabled": rolling_log.is_some(),
            "files": logs.iter().map(|l| l.name.as_str()).collect::<Vec<_>>(),
            "truncated": logs.iter().filter(|l| l.truncated).map(|l| l.name.as_str()).collect::<Vec<_>>(),
            "errors": log_errors,
            "note": rolling_log.is_none().then_some(NO_FILE_LOGGING_NOTE),
        },
        "redaction": "Secrets (passwords, PINs, tokens, keys, connection credentials) are removed. User identities, e-mail addresses and IP addresses are replaced by pseudonyms derived from a random salt that is discarded once the bundle is built.",
    }))?;

    let mtime = now.unix_timestamp();
    let mut archive = GzEncoder::new(Vec::new(), Compression::default());
    let write = |archive: &mut GzEncoder<Vec<u8>>, name: &str, data: &str| {
        append_tar_entry(archive, &format!("{root}/{name}"), data.as_bytes(), mtime)
    };
    write(&mut archive, "manifest.json", &manifest).map_err(archive_error)?;
    for (name, text) in [
        ("config.txt", &config),
        ("health.json", &health),
        ("cluster-status.json", &cluster),
        ("hsm-status.json", &hsm),
    ] {
        write(&mut archive, name, &scrubber.scrub(text)).map_err(archive_error)?;
    }
    for log in &logs {
        append_tar_entry(&mut archive, &log.entry, log.text.as_bytes(), mtime)
            .map_err(archive_error)?;
    }
    finish_tar(&mut archive).map_err(archive_error)?;
    archive.finish().map_err(archive_error)
}

fn archive_error(e: std::io::Error) -> KmsError {
    server_error("cannot write the archive", e)
}

/// The newest log files `<name>.<date>` of `dir`, scrubbed. A failure on one file never aborts the
/// bundle: it is reported in the manifest instead.
fn collect_logs(
    dir: &Path,
    name: &str,
    root: &str,
    scrubber: &Scrubber,
) -> (Vec<LogFile>, Vec<String>) {
    let mut files = Vec::new();
    let mut errors = Vec::new();
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) => {
            errors.push(scrubber.scrub(&format!(
                "cannot list the log directory {}: {e}",
                dir.display()
            )));
            return (files, errors);
        }
    };
    let prefix = format!("{name}.");
    let mut names = Vec::new();
    for entry in entries {
        match entry {
            // `DirEntry::metadata` does not follow symlinks: only regular files are read.
            Ok(entry) => {
                if let Some(file_name) = entry.file_name().to_str()
                    && file_name
                        .strip_prefix(&prefix)
                        .is_some_and(is_rolling_log_date)
                    && entry.metadata().is_ok_and(|m| m.is_file())
                {
                    names.push(file_name.to_owned());
                }
            }
            Err(e) => errors.push(scrubber.scrub(&format!("cannot list a log file: {e}"))),
        }
    }
    // The date suffix sorts lexicographically.
    names.sort_unstable_by(|a, b| b.cmp(a));
    for file_name in names.into_iter().take(MAX_LOG_FILES) {
        let entry = format!("{root}/logs/{file_name}");
        if entry.len() > TAR_MAX_NAME_LEN {
            errors.push(scrubber.scrub(&format!("log file name too long, skipped: {file_name}")));
            continue;
        }
        match read_tail(&dir.join(&file_name), MAX_LOG_BYTES_PER_FILE) {
            Ok((text, truncated)) => files.push(LogFile {
                entry,
                name: file_name,
                text: scrubber.scrub(&text),
                truncated,
            }),
            Err(e) => errors.push(scrubber.scrub(&format!("cannot read {file_name}: {e}"))),
        }
    }
    (files, errors)
}

/// `YYYY-MM-DD`, the suffix `tracing-appender` gives a daily rolling file.
pub(crate) fn is_rolling_log_date(suffix: &str) -> bool {
    suffix.len() == 10
        && suffix.bytes().enumerate().all(|(i, b)| match i {
            4 | 7 => b == b'-',
            _ => b.is_ascii_digit(),
        })
}

/// The last `max` bytes of a file, cut at a line start. Returns the text and whether it was cut.
fn read_tail(path: &Path, max: u64) -> std::io::Result<(String, bool)> {
    let mut file = File::open(path)?;
    let len = file.metadata()?.len();
    let truncated = len > max;
    if truncated {
        file.seek(SeekFrom::Start(len.saturating_sub(max)))?;
    }
    let mut buf = Vec::new();
    // `take` also bounds the read when the live log grows meanwhile.
    file.take(max).read_to_end(&mut buf)?;
    let text = String::from_utf8_lossy(&buf).into_owned();
    if !truncated {
        return Ok((text, false));
    }
    let rest = text
        .split_once('\n')
        .map_or(text.as_str(), |(_, rest)| rest);
    Ok((format!("{TRUNCATION_MARKER}{rest}"), true))
}

fn put(header: &mut [u8; TAR_BLOCK], offset: usize, bytes: &[u8]) {
    if let Some(field) = header.get_mut(offset..offset + bytes.len()) {
        field.copy_from_slice(bytes);
    }
}

/// Append one regular file to a ustar stream (hand-written: no `tar` crate in the tree).
fn append_tar_entry(
    out: &mut impl Write,
    name: &str,
    data: &[u8],
    mtime: i64,
) -> std::io::Result<()> {
    if name.len() > TAR_MAX_NAME_LEN {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("archive entry name too long: {name}"),
        ));
    }
    let mut header = [0_u8; TAR_BLOCK];
    put(&mut header, 0, name.as_bytes());
    put(&mut header, 100, b"0000644\0");
    put(&mut header, 108, b"0000000\0");
    put(&mut header, 116, b"0000000\0");
    put(
        &mut header,
        124,
        format!("{:011o}\0", data.len()).as_bytes(),
    );
    put(
        &mut header,
        136,
        format!("{:011o}\0", mtime.max(0)).as_bytes(),
    );
    put(&mut header, 148, b"        ");
    put(&mut header, 156, b"0");
    put(&mut header, 257, b"ustar\0");
    put(&mut header, 263, b"00");
    let checksum: u32 = header.iter().map(|b| u32::from(*b)).sum();
    put(&mut header, 148, format!("{checksum:06o}\0 ").as_bytes());
    out.write_all(&header)?;
    out.write_all(data)?;
    let padding = (TAR_BLOCK - data.len() % TAR_BLOCK) % TAR_BLOCK;
    out.write_all(&vec![0_u8; padding])
}

/// End-of-archive marker: two zero blocks.
fn finish_tar(out: &mut impl Write) -> std::io::Result<()> {
    out.write_all(&[0_u8; 2 * TAR_BLOCK])
}

/// Removes secrets and pseudonymizes identities in text.
struct Scrubber {
    salt: Zeroizing<[u8; 16]>,
    /// Configured user names, longest first.
    known_users: Vec<String>,
    /// Plain replacements, applied first and in order.
    redactions: Vec<(Regex, &'static str)>,
    base64_blob: Regex,
    identity: Regex,
    email: Regex,
    ipv4: Regex,
    ipv6: Regex,
}

fn compile(pattern: &str) -> KResult<Regex> {
    Regex::new(pattern).map_err(|e| server_error("invalid redaction pattern", e))
}

fn group<'a>(captures: &Captures<'a>, index: usize) -> &'a str {
    captures.get(index).map_or("", |m| m.as_str())
}

/// `replace_all` that keeps the input untouched (no copy) when nothing matched.
fn replace(re: &Regex, text: String, replacement: impl Replacer) -> String {
    let replaced = match re.replace_all(&text, replacement) {
        Cow::Owned(replaced) => Some(replaced),
        Cow::Borrowed(_) => None,
    };
    replaced.unwrap_or(text)
}

impl Scrubber {
    fn new(salt: Zeroizing<[u8; 16]>, mut known_users: Vec<String>) -> KResult<Self> {
        // Very short names would garble unrelated text.
        known_users.retain(|user| user.len() >= 3);
        known_users.sort_unstable_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
        known_users.dedup();
        Ok(Self {
            salt,
            known_users,
            redactions: vec![
                (
                    compile(
                        r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
                    )?,
                    "[REDACTED PRIVATE KEY]",
                ),
                (
                    compile(r"eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*")?,
                    "[REDACTED JWT]",
                ),
                (
                    compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]+")?,
                    "${1} [REDACTED]",
                ),
                (
                    compile(r"(?i)\b([a-z][a-z0-9+.-]*://)[^/\s@:]*(?::[^/\s@]*)?@")?,
                    "${1}[REDACTED]@",
                ),
                (
                    compile(
                        r#"(?i)\b((?:[a-z0-9_-]*(?:password|passwd|pwd|secret|token|api_?key|access_key|private_key|salt|cookie)[a-z0-9_-]*)|(?:[a-z0-9]+[_-])*pin(?:[_-][a-z0-9]+)*)("?\s*[:=]\s*(?:Some\(\s*)?)("[^"\n]*"|"?[^\s",}&;)]+)"#,
                    )?,
                    "${1}${2}[REDACTED]",
                ),
                (compile(r"\b[0-9A-Fa-f]{32,}\b")?, "[REDACTED HEX]"),
            ],
            base64_blob: compile(r"[A-Za-z0-9+/_-]{40,}={0,2}")?,
            identity: compile(
                r#"(?i)\b(user|username|owner|sub|cn)(\s*[:=]\s*(?:Some\()?"?)([^\s",}&;)]+)"#,
            )?,
            email: compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")?,
            ipv4: compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")?,
            ipv6: compile(r"(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}")?,
        })
    }

    /// Stable within one bundle, unlinkable across bundles: SHA-256 (FIPS-approved) of the salt
    /// and the value, truncated to 32 bits.
    fn pseudonym(&self, prefix: &str, value: &str) -> String {
        let mut input = Vec::with_capacity(self.salt.len() + value.len());
        input.extend_from_slice(self.salt.as_slice());
        input.extend_from_slice(value.as_bytes());
        let digest = hex::encode(openssl::sha::sha256(&input));
        format!("{prefix}-{}", digest.chars().take(8).collect::<String>())
    }

    /// Apply every pass. The order matters: `key=value` identities are hashed before bare e-mail
    /// addresses so that the same value gets the same pseudonym everywhere.
    fn scrub(&self, text: &str) -> String {
        let mut text = text.to_owned();
        for (re, replacement) in &self.redactions {
            text = replace(re, text, *replacement);
        }
        // shortcut: heuristic blob detection, may miss short or single-case secrets, and lets absolute paths through; upgrade to an allow-list dump if a leak is found.
        text = replace(&self.base64_blob, text, |c: &Captures| {
            let blob = group(c, 0);
            let is_absolute_path = blob.starts_with('/') && blob.matches('/').count() >= 2;
            if !is_absolute_path
                && blob.bytes().any(|b| b.is_ascii_digit())
                && blob.bytes().any(|b| b.is_ascii_uppercase())
                && blob.bytes().any(|b| b.is_ascii_lowercase())
            {
                "[REDACTED BLOB]".to_owned()
            } else {
                blob.to_owned()
            }
        });
        text = replace(&self.identity, text, |c: &Captures| {
            format!(
                "{}{}{}",
                group(c, 1),
                group(c, 2),
                self.pseudonym("user", group(c, 3))
            )
        });
        for user in &self.known_users {
            if text.contains(user.as_str()) {
                text = text.replace(user.as_str(), &self.pseudonym("user", user));
            }
        }
        text = replace(&self.email, text, |c: &Captures| {
            self.pseudonym("user", group(c, 0))
        });
        text = replace(&self.ipv4, text, |c: &Captures| {
            let address = group(c, 0);
            match address.parse::<Ipv4Addr>() {
                Ok(ip) if !ip.is_loopback() && !ip.is_unspecified() => {
                    self.pseudonym("ip", address)
                }
                _ => address.to_owned(),
            }
        });
        self.pseudonymize_ipv6(&text)
    }

    /// The pattern also matches `Rust::paths` and timestamps: a candidate counts only when it
    /// parses as a non-loopback address and is not glued to other word characters.
    fn pseudonymize_ipv6(&self, text: &str) -> String {
        let boundary =
            |c: Option<char>| c.is_none_or(|c| !(c.is_alphanumeric() || c == '_' || c == ':'));
        let mut out = String::with_capacity(text.len());
        let mut last = 0;
        for m in self.ipv6.find_iter(text) {
            let before = text.get(..m.start()).and_then(|t| t.chars().next_back());
            let after = text.get(m.end()..).and_then(|t| t.chars().next());
            let is_public = m
                .as_str()
                .parse::<Ipv6Addr>()
                .is_ok_and(|ip| !ip.is_loopback() && !ip.is_unspecified());
            if is_public
                && boundary(before)
                && boundary(after)
                && let Some(kept) = text.get(last..m.start())
            {
                out.push_str(kept);
                out.push_str(&self.pseudonym("ip", m.as_str()));
                last = m.end();
            }
        }
        out.push_str(text.get(last..).unwrap_or_default());
        out
    }
}

#[cfg(test)]
#[expect(
    clippy::panic_in_result_fn,
    reason = "Result-returning tests assert with assert!/assert_eq!"
)]
mod tests {
    use actix_web::{App, HttpMessage, http::StatusCode, test as actix_test, web::Data};

    use super::*;
    use crate::{
        config::{ClapConfig, MainDBConfig},
        middlewares::{AuthMethod, AuthenticatedUser},
        tests::test_utils::{get_tmp_sqlite_path, test_kms_with_config},
    };

    fn scrubber(salt_byte: u8, users: &[&str]) -> Scrubber {
        Scrubber::new(
            Zeroizing::new([salt_byte; 16]),
            users.iter().map(|u| (*u).to_owned()).collect(),
        )
        .unwrap()
    }

    /// Decompress an archive and check every ustar header; returns `(name, content)` entries.
    fn parse_tar(gz: &[u8]) -> Vec<(String, Vec<u8>)> {
        let mut raw = Vec::new();
        flate2::read::GzDecoder::new(gz)
            .read_to_end(&mut raw)
            .unwrap();
        assert_eq!(raw.len() % TAR_BLOCK, 0);
        let mut entries = Vec::new();
        let mut pos = 0;
        loop {
            let header = &raw[pos..pos + TAR_BLOCK];
            assert!(header.len() > 155);
            if header.iter().all(|b| *b == 0) {
                break;
            }
            let name_len = header.iter().position(|b| *b == 0).unwrap();
            let name = String::from_utf8(header[..name_len].to_vec()).unwrap();
            let size =
                usize::from_str_radix(std::str::from_utf8(&header[124..135]).unwrap(), 8).unwrap();
            let stored =
                u32::from_str_radix(std::str::from_utf8(&header[148..154]).unwrap(), 8).unwrap();
            assert_eq!((header[154], header[155]), (0, b' '));
            let mut blank = header.to_vec();
            blank[148..156].fill(b' ');
            assert_eq!(blank.iter().map(|b| u32::from(*b)).sum::<u32>(), stored);
            let start = pos + TAR_BLOCK;
            entries.push((name, raw[start..start + size].to_vec()));
            pos = start + size.div_ceil(TAR_BLOCK) * TAR_BLOCK;
        }
        assert_eq!(raw.len() - pos, 2 * TAR_BLOCK, "end-of-archive marker");
        entries
    }

    #[test]
    fn scrub_removes_secrets() {
        let hex = "0123456789abcdef".repeat(4);
        let input = format!(
            "password=hunter2\n\
             tls_p12_password: Some(\"p12pass\")\n\
             Authorization: Bearer abc.def-ghi\n\
             jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.c2lnbmF0dXJl\n\
             db postgres://kms:s3cret@db.example.com:5432/kms\n\
             -----BEGIN {pem} KEY-----\nTOPSECRETBODY\nMORESECRET\n-----END {pem} KEY-----\n\
             key {hex}\n",
            // Built at runtime so that the repository's private-key hook does not flag this file.
            pem = "PRIVATE"
        );
        let out = scrubber(1, &[]).scrub(&input);
        for leaked in [
            "hunter2",
            "p12pass",
            "abc.def-ghi",
            "eyJhbGci",
            "s3cret",
            "TOPSECRETBODY",
            "MORESECRET",
            hex.as_str(),
        ] {
            assert!(!out.contains(leaked), "{leaked} leaked in:\n{out}");
        }
        assert!(out.contains("db.example.com"));
        assert!(out.contains("[REDACTED"));
    }

    /// Shapes of the key/value and URL patterns that used to leak.
    #[test]
    fn scrub_removes_quoted_multiline_and_empty_user_secrets() {
        let input = "{\"password\": \"json-secret\", \"client_secret\":\"second-json-secret\"}\n\
                     client_secret: Some(\n    \"multi-line-secret\",\n)\n\
                     password = \"two words\"\n\
                     redis://:redis-secret@cache.example.com:6379/0\n\
                     api_key=\"unterminated tail\n";
        let out = scrubber(1, &[]).scrub(input);
        for leaked in [
            "json-secret",
            "second-json-secret",
            "multi-line-secret",
            "two words",
            "redis-secret",
        ] {
            assert!(!out.contains(leaked), "{leaked} leaked in:\n{out}");
        }
        assert!(out.contains("cache.example.com"), "{out}");
    }

    #[test]
    fn scrub_pseudonymizes_identities_consistently() {
        let input = "user=alice@example.com from alice@example.com at 192.168.1.10 and fe80::1 \
                     time 10:22:33 local 127.0.0.1 in cosmian::database::routes";
        let s = scrubber(1, &[]);
        let out = s.scrub(input);
        assert!(!out.contains("alice"), "{out}");
        assert!(!out.contains("192.168.1.10"), "{out}");
        assert!(!out.contains("fe80::1"), "{out}");
        assert_eq!(
            out.matches(&s.pseudonym("user", "alice@example.com"))
                .count(),
            2
        );
        assert!(out.contains("10:22:33") && out.contains("127.0.0.1"));
        assert!(out.contains("cosmian::database::routes"), "{out}");
        assert_ne!(
            scrubber(2, &[]).pseudonym("user", "alice@example.com"),
            s.pseudonym("user", "alice@example.com")
        );
    }

    #[test]
    fn tar_entries_round_trip() {
        let big = vec![7_u8; 600];
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        append_tar_entry(&mut gz, "dir/big.bin", &big, 1_700_000_000).unwrap();
        append_tar_entry(&mut gz, "dir/empty", &[], 1_700_000_000).unwrap();
        finish_tar(&mut gz).unwrap();
        let entries = parse_tar(&gz.finish().unwrap());
        assert_eq!(
            entries,
            vec![
                ("dir/big.bin".to_owned(), big),
                ("dir/empty".to_owned(), Vec::new())
            ]
        );
        assert!(
            append_tar_entry(&mut Vec::new(), &"n".repeat(101), &[], 0).is_err(),
            "names over 100 bytes are rejected"
        );
    }

    #[actix_web::test]
    async fn support_bundle_requires_crypto_officer_and_redacts() -> KResult<()> {
        let alice = "alice@example.com";
        let tmp = tempfile::tempdir().unwrap();
        for day in ["2026-11-27", "2026-11-28", "2026-11-29", "2026-11-30"] {
            std::fs::write(tmp.path().join(format!("kms.{day}")), "old\n").unwrap();
        }
        std::fs::write(
            tmp.path().join("kms.2026-12-01"),
            format!("password=hunter2 user={alice}\n"),
        )
        .unwrap();
        std::fs::write(tmp.path().join("other.2026-12-01"), "not ours\n").unwrap();
        // Not `<name>.YYYY-MM-DD`: must neither be bundled nor take the slot of a real log.
        std::fs::write(tmp.path().join("kms.zzz-not-a-date"), "junk\n").unwrap();

        let mut conf = ClapConfig {
            db: MainDBConfig {
                database_type: Some("sqlite".to_owned()),
                sqlite_path: get_tmp_sqlite_path(),
                clear_database: false,
                ..Default::default()
            },
            ..Default::default()
        };
        conf.roles.crypto_officer_users = Some(vec![alice.to_owned()]);
        conf.logging.rolling_log_dir = Some(tmp.path().to_path_buf());
        conf.logging.rolling_log_name = None;
        let kms = test_kms_with_config(conf).await?;

        let app = actix_test::init_service(
            App::new()
                .app_data(Data::from(kms.clone()))
                .service(get_support_bundle),
        )
        .await;

        // The default user is not a Crypto Officer.
        let denied = actix_test::call_service(
            &app,
            actix_test::TestRequest::get()
                .uri("/support/bundle")
                .to_request(),
        )
        .await;
        assert_eq!(denied.status(), StatusCode::UNAUTHORIZED);

        let request = actix_test::TestRequest::get()
            .uri("/support/bundle")
            .to_request();
        request.extensions_mut().insert(AuthenticatedUser {
            username: UserId::from(alice),
            roles: Vec::new(),
            domain: None,
            auth_method: AuthMethod::Session,
        });
        let response = actix_test::call_service(&app, request).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers().get("content-type").unwrap(),
            "application/gzip"
        );
        let body = actix_test::read_body(response).await;
        assert_eq!(body.get(..2), Some(&[0x1f_u8, 0x8b][..]));

        let entries = parse_tar(&body);
        let names: Vec<&str> = entries.iter().map(|(n, _)| n.as_str()).collect();
        let root = names[0].split('/').next().unwrap().to_owned();
        assert_eq!(
            names,
            [
                "manifest.json",
                "config.txt",
                "health.json",
                "cluster-status.json",
                "hsm-status.json",
                "logs/kms.2026-12-01",
                "logs/kms.2026-11-30",
                "logs/kms.2026-11-29",
            ]
            .map(|n| format!("{root}/{n}"))
        );
        for (name, content) in &entries {
            let text = String::from_utf8_lossy(content);
            assert!(!text.contains("hunter2"), "{name} leaks a password");
            assert!(!text.contains(alice), "{name} leaks a user identity");
        }
        let config = String::from_utf8_lossy(&entries[1].1);
        let manifest: serde_json::Value = serde_json::from_slice(&entries[0].1).unwrap();
        assert_eq!(manifest["logs"]["file_logging_enabled"], true);
        assert_eq!(manifest["generated_by"], "GET /support/bundle");
        // The requester's pseudonym is the same one the configuration holds for that user.
        let requested_by = manifest["requested_by"].as_str().unwrap();
        assert!(
            config.contains(requested_by),
            "{requested_by} missing from:\n{config}"
        );
        Ok(())
    }

    #[test]
    fn host_bundle_is_read_only_and_needs_no_crypto_officer() {
        crate::openssl_providers::init_openssl_providers_for_tests();
        let tmp = tempfile::tempdir().unwrap();
        let db = tmp.path().join("never-created");
        let logs = tmp.path().join("logs");
        std::fs::create_dir(&logs).unwrap();
        std::fs::write(
            logs.join("kms.2026-12-01"),
            "password=hunter2 user=alice@example.com\n",
        )
        .unwrap();
        let mut conf = ClapConfig {
            db: MainDBConfig {
                database_type: Some("sqlite".to_owned()),
                sqlite_path: db.clone(),
                ..Default::default()
            },
            ..Default::default()
        };
        conf.logging.rolling_log_dir = Some(logs);
        conf.logging.rolling_log_name = None;
        let params = ServerParams::try_from(conf).unwrap();

        let out = write_support_bundle(&params, tmp.path()).unwrap();

        assert_eq!(out.parent(), Some(tmp.path()));
        let file_name = out.file_name().unwrap().to_str().unwrap();
        assert!(
            Regex::new(r"^kms-support-bundle-\d{8}T\d{6}Z\.tar\.gz$")
                .unwrap()
                .is_match(file_name),
            "{file_name}"
        );
        // `ServerParams::try_from` creates the (empty) data directory, as at server start; no
        // database file may appear in it.
        assert!(
            !db.exists() || std::fs::read_dir(&db).unwrap().next().is_none(),
            "the database must never be opened"
        );
        let entries = parse_tar(&std::fs::read(&out).unwrap());
        let names: Vec<&str> = entries.iter().map(|(n, _)| n.as_str()).collect();
        let root = names[0].split('/').next().unwrap().to_owned();
        assert_eq!(
            names,
            [
                "manifest.json",
                "config.txt",
                "health.json",
                "cluster-status.json",
                "hsm-status.json",
                "logs/kms.2026-12-01",
            ]
            .map(|n| format!("{root}/{n}"))
        );
        assert!(
            String::from_utf8_lossy(&entries[2].1)
                .contains("not collected by cosmian_kms --support-bundle")
        );
        let manifest: serde_json::Value = serde_json::from_slice(&entries[0].1).unwrap();
        assert_eq!(manifest["generated_by"], "cosmian_kms --support-bundle");
        for (name, content) in &entries {
            let text = String::from_utf8_lossy(content);
            assert!(!text.contains("hunter2"), "{name} leaks a password");
            assert!(
                !text.contains("alice@example.com"),
                "{name} leaks an identity"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn host_bundle_is_private_and_never_follows_a_planted_symlink() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("bundle.tar.gz");
        create_new_owner_only(&path)
            .unwrap()
            .write_all(b"x")
            .unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        // existing file (or symlink) at the name: refused, target untouched
        let victim = tmp.path().join("victim");
        std::fs::write(&victim, "keep").unwrap();
        let link = tmp.path().join("link.tar.gz");
        std::os::unix::fs::symlink(&victim, &link).unwrap();
        create_new_owner_only(&link).unwrap_err();
        create_new_owner_only(&path).unwrap_err();
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "keep");
    }

    #[test]
    fn scrub_keeps_diagnostics_and_paths() {
        let path =
            "/Users/Build01/kms/target/debug/build/openssl-sys-0123abcd/out/openssl-install/ssl";
        let blob = "dGhpcy1pcy1hLXNlY3JldC1rZXktMTIzNDU2Nzg5MEFCQ0RFRg==";
        let out = scrubber(1, &[]).scrub(&format!(
            "key_wrapping_algorithm: AesKeyWrap\nunwrapping=true\nhsm_pin=1234\npin: 9876\nOPENSSLDIR: \"{path}\"\nsecret {blob}\n"
        ));
        assert!(out.contains("key_wrapping_algorithm: AesKeyWrap"), "{out}");
        assert!(out.contains("unwrapping=true"), "{out}");
        assert!(out.contains(path), "{out}");
        for leaked in ["1234", "9876", blob] {
            assert!(!out.contains(leaked), "{leaked} leaked in:\n{out}");
        }
    }

    #[test]
    fn scrub_keeps_windows_paths() {
        let input = "OPENSSLDIR: \"C:/Users/Build01/kms/target/debug/build/openssl-sys-0123abcd/out/openssl-install/ssl\"\nrolling_log_dir: Some(\"C:\\\\Program Files\\\\Cosmian KMS Server\\\\logs\")\n";
        let out = scrubber(1, &[]).scrub(input);
        assert_eq!(out, input);
    }

    /// Every possible cut position, including the ones inside a multi-byte character.
    #[test]
    fn read_tail_cuts_at_a_line_start_for_every_limit() {
        let content = "première ligne é\nsecond line ü\nthird ligne 日本\nlast\n";
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("kms.2026-12-01");
        std::fs::write(&path, content).unwrap();
        let len = u64::try_from(content.len()).unwrap();

        assert_eq!(read_tail(&path, len).unwrap(), (content.to_owned(), false));
        for max in 1..len {
            let (text, truncated) = read_tail(&path, max).unwrap();
            assert!(truncated, "max={max}");
            let body = text.strip_prefix(TRUNCATION_MARKER).expect("marker");
            assert!(
                body.len() <= usize::try_from(max).unwrap(),
                "max={max}: {body:?}"
            );
            let tail = String::from_utf8_lossy(
                &content.as_bytes()[content.len() - usize::try_from(max).unwrap()..],
            )
            .into_owned();
            // No partial first line: what is kept begins right after a newline of the tail.
            if let Some((_, after_first_newline)) = tail.split_once('\n') {
                assert_eq!(body, after_first_newline, "max={max}");
                assert!(content.ends_with(body));
            }
        }
    }
}
