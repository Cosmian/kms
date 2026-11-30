//! Audit log configuration step of the KMS configuration wizard.

use std::path::PathBuf;

use dialoguer::{Confirm, Input, Select, theme::ColorfulTheme};

use super::PromptResultExt;
use crate::{
    config::{AuditCheckpointConfig, AuditConfig, AuditFileConfig, AuditPostgresConfig},
    result::KResult,
};

/// Where the audit events are written.
pub(super) enum AuditBackend {
    /// JSONL file; `None` keeps the server default `<root-data-path>/audit.jsonl`.
    File(Option<PathBuf>),
    /// `PostgreSQL` audit database.
    Postgres { url: String, instance_id: String },
}

/// Signed (and optionally timestamped) checkpoints.
pub(super) struct AuditCheckpointAnswers {
    pub signing_key: String,
    pub every_events: u64,
    pub every_seconds: u64,
    pub tsa_url: Option<String>,
}

/// Builds the `[audit]` section from the wizard answers.
pub(super) fn build_audit_config(
    backend: AuditBackend,
    checkpoint: Option<AuditCheckpointAnswers>,
) -> AuditConfig {
    let (file, postgres) = match backend {
        AuditBackend::File(path) => (
            AuditFileConfig {
                audit_file_path: path,
                ..AuditFileConfig::default()
            },
            AuditPostgresConfig::default(),
        ),
        AuditBackend::Postgres { url, instance_id } => (
            AuditFileConfig::default(),
            AuditPostgresConfig {
                audit_postgres_url: Some(url),
                audit_instance_id: Some(instance_id),
            },
        ),
    };
    AuditConfig {
        audit_enable: true,
        file,
        postgres,
        checkpoint: checkpoint.map_or_else(AuditCheckpointConfig::default, |c| {
            AuditCheckpointConfig {
                audit_signing_key: Some(c.signing_key),
                audit_checkpoint_events: c.every_events,
                audit_checkpoint_seconds: c.every_seconds,
                audit_tsa_url: c.tsa_url,
            }
        }),
        ..AuditConfig::default()
    }
}

/// Same rule as the server (`resolve_audit_checkpoint`): `http(s)://`, no credentials.
pub(super) fn validate_tsa_url(url: &str) -> Result<(), String> {
    let rest = url
        .strip_prefix("http://")
        .or_else(|| url.strip_prefix("https://"))
        .ok_or("the TSA URL must be an http:// or https:// URL")?;
    if rest
        .split(['/', '?', '#'])
        .next()
        .is_some_and(|a| a.contains('@'))
    {
        return Err("the TSA URL must not contain credentials (user:password@)".to_owned());
    }
    Ok(())
}

fn non_blank(s: &str) -> Option<String> {
    let s = s.trim();
    (!s.is_empty()).then(|| s.to_owned())
}

pub(crate) fn configure_audit() -> KResult<AuditConfig> {
    let theme = ColorfulTheme::default();

    let enable: bool = Confirm::with_theme(&theme)
        .with_prompt("Enable the tamper-evident audit log?")
        .default(false)
        .interact()
        .prompt_err()?;
    if !enable {
        return Ok(AuditConfig::default());
    }

    let backend = if Select::with_theme(&theme)
        .with_prompt("Audit backend")
        .items(&["JSONL file", "PostgreSQL database (fleet of instances)"])
        .default(0)
        .interact()
        .prompt_err()?
        == 0
    {
        let path: String = Input::with_theme(&theme)
            .with_prompt("Audit file path (leave blank for <root-data-path>/audit.jsonl)")
            .allow_empty(true)
            .interact_text()
            .prompt_err()?;
        AuditBackend::File(non_blank(&path).map(PathBuf::from))
    } else {
        let url: String = Input::with_theme(&theme)
            .with_prompt(
                "Audit PostgreSQL URL (must differ from the object-store database; \
                 e.g. postgresql://kms_audit:password@host:5432/kms_audit)",
            )
            .interact_text()
            .prompt_err()?;
        let instance_id: String = Input::with_theme(&theme)
            .with_prompt("Audit instance id (stable across restarts, unique per KMS instance)")
            .interact_text()
            .prompt_err()?;
        AuditBackend::Postgres { url, instance_id }
    };

    let sign: bool = Confirm::with_theme(&theme)
        .with_prompt("Anchor the audit chain with signed checkpoints?")
        .default(false)
        .interact()
        .prompt_err()?;
    let checkpoint = if sign {
        let defaults = AuditCheckpointConfig::default();
        let signing_key: String = Input::with_theme(&theme)
            .with_prompt("UID of the EC private key that signs checkpoints")
            .interact_text()
            .prompt_err()?;
        let every_events: u64 = Input::with_theme(&theme)
            .with_prompt("Checkpoint after this many events")
            .default(defaults.audit_checkpoint_events)
            .validate_with(|v: &u64| (*v > 0).then_some(()).ok_or("must be greater than 0"))
            .interact_text()
            .prompt_err()?;
        let every_seconds: u64 = Input::with_theme(&theme)
            .with_prompt("Checkpoint at least every N seconds")
            .default(defaults.audit_checkpoint_seconds)
            .validate_with(|v: &u64| (*v > 0).then_some(()).ok_or("must be greater than 0"))
            .interact_text()
            .prompt_err()?;
        let tsa_url: String = Input::with_theme(&theme)
            .with_prompt("RFC 3161 TSA URL (leave blank for no timestamp)")
            .allow_empty(true)
            .validate_with(|v: &String| {
                if v.trim().is_empty() {
                    Ok(())
                } else {
                    validate_tsa_url(v.trim())
                }
            })
            .interact_text()
            .prompt_err()?;
        Some(AuditCheckpointAnswers {
            signing_key: signing_key.trim().to_owned(),
            every_events,
            every_seconds,
            tsa_url: non_blank(&tsa_url),
        })
    } else {
        None
    };

    Ok(build_audit_config(backend, checkpoint))
}
