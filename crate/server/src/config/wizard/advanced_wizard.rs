//! Advanced / miscellaneous configuration step of the KMS configuration wizard.
//!
//! Covers: workspace paths, key management, vendor identification, Microsoft
//! DKE, KMS public URL, KMIP policy, Google CSE, Azure EKM, AWS XKS, Vault KV,
//! Vault API (transit and PKI mounts),
//! and UI settings.

#![expect(
    unreachable_pub,
    reason = "wizard items are pub for sibling modules; narrowing deferred"
)]

use std::{
    collections::HashMap,
    io::Write as _,
    path::{Path, PathBuf},
};

use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::{
    extra::tagging::VENDOR_ID_COSMIAN, kmip_objects::ObjectType,
};
use dialoguer::{Confirm, Input, MultiSelect, Select, theme::ColorfulTheme};
use strum::{IntoEnumIterator, VariantArray as _};

use super::PromptResultExt;
use crate::{
    config::{
        AzureEkmConfig, CmcConfig, EstConfig, EventsConfig, GoogleCseConfig, KmipPolicyConfig,
        KmipPolicyId, KvConfig, PkiMountConfig, ScepConfig, TlsConfig, TspConfig, UiConfig,
        VaultConfig, VaultPkiConfig, WorkspaceConfig,
    },
    core::{
        events::{
            MAX_EXPIRY_WARNING_DAYS, resolve_params as resolve_events_params, validate_webhook_url,
        },
        operations::certify::template::CertTemplate,
    },
    error::KmsError,
    result::KResult,
    routes::aws_xks::AwsXksConfig,
};

/// Name of the certificate template the wizard generates for EST / SCEP.
const ENROLLMENT_TEMPLATE: &str = "enrollment";
/// Name of the certificate template the wizard generates for CMC.
const CMC_TEMPLATE: &str = "cmc";

/// Whether `r`, alone and anchored, is a valid template regular expression.
fn valid_regex(r: &str) -> Result<(), String> {
    regex::Regex::new(r.trim())
        .and_then(|_| regex::Regex::new(&format!("^(?:{})$", r.trim())))
        .map(|_| ())
        .map_err(|e| e.to_string())
}

pub struct AdvancedConfig {
    pub workspace: WorkspaceConfig,
    pub vendor_identification: String,
    pub key_encryption_key: Option<String>,
    pub key_encryption_key_wrapping_algorithm: Option<String>,
    pub previous_key_encryption_key: Option<String>,
    pub hsm_transport_key: Option<String>,
    pub default_unwrap_type: Option<Vec<String>>,
    pub crypto_officer_users: Option<Vec<String>>,
    pub crypto_officer_require_ceremony: bool,
    pub ms_dke_service_url: Option<String>,
    pub kms_public_url: Option<String>,
    pub kmip_policy: KmipPolicyConfig,
    pub google_cse_config: GoogleCseConfig,
    pub azure_ekm_config: AzureEkmConfig,
    pub aws_xks_config: AwsXksConfig,
    pub kv_config: KvConfig,
    pub events: EventsConfig,
    pub vault: VaultConfig,
    pub vault_pki: VaultPkiConfig,
    pub est: EstConfig,
    pub scep: ScepConfig,
    pub tsp: TspConfig,
    pub cmc: CmcConfig,
    pub templates: HashMap<String, CertTemplate>,
    pub issuer_profiles: HashMap<String, String>,
    pub ui_config: UiConfig,
}

pub fn configure_advanced(mut ui: UiConfig, tls: &TlsConfig) -> KResult<AdvancedConfig> {
    let theme = ColorfulTheme::default();

    // ── Workspace ─────────────────────────────────────────────────────────────
    let root_data_path: String = Input::with_theme(&theme)
        .with_prompt("KMS data root directory")
        .default("./cosmian-kms".to_owned())
        .interact_text()
        .prompt_err()?;

    // Create the root data directory immediately for early validation.
    let root_data_pb = PathBuf::from(&root_data_path);
    std::fs::create_dir_all(&root_data_pb).map_err(|e| {
        KmsError::ServerError(format!(
            "Cannot create root data directory '{}': {e}",
            root_data_pb.display()
        ))
    })?;

    let default_tmp = default_tmp_path(&root_data_pb);

    let tmp_path: String = Input::with_theme(&theme)
        .with_prompt("Temporary data directory")
        .default(default_tmp)
        .interact_text()
        .prompt_err()?;

    // Create the temporary directory immediately for early validation.
    let tmp_pb = PathBuf::from(&tmp_path);
    std::fs::create_dir_all(&tmp_pb).map_err(|e| {
        KmsError::ServerError(format!(
            "Cannot create temporary directory '{}': {e}",
            tmp_pb.display()
        ))
    })?;

    let workspace = WorkspaceConfig {
        root_data_path: PathBuf::from(root_data_path),
        tmp_path: PathBuf::from(tmp_path),
    };

    // ── Vendor Identification ─────────────────────────────────────────────────
    let vendor_identification: String = Input::with_theme(&theme)
        .with_prompt(
            "Vendor identification string (reported in KMIP QueryServerInformation; \
             leave blank to use the default 'cosmian')",
        )
        .default(VENDOR_ID_COSMIAN.to_owned())
        .interact_text()
        .prompt_err()?;

    // ── Key Management ────────────────────────────────────────────────────────
    let kek: String = Input::with_theme(&theme)
        .with_prompt(
            "Key Encryption Key (KEK) ID to wrap all keys at rest \
             (leave blank to disable)",
        )
        .allow_empty(true)
        .interact_text()
        .prompt_err()?;
    let key_encryption_key = if kek.trim().is_empty() {
        None
    } else {
        Some(kek)
    };
    let key_encryption_key_wrapping_algorithm = if key_encryption_key.is_some() {
        let items = [
            "default (HSM: AES-GCM or RSA-OAEP; software: AES-KWP or CKM_RSA_AES_KEY_WRAP)",
            "aes-gcm",
            "aes-key-wrap",
            "aes-key-wrap-padding",
            "rsa-oaep",
            "rsa-aes-key-wrap",
            "ecdh-aes-key-wrap",
        ];
        let idx = Select::with_theme(&theme)
            .with_prompt("Algorithm used to wrap keys at rest with the KEK")
            .items(&items)
            .default(0)
            .interact()
            .prompt_err()?;
        (idx > 0)
            .then(|| items.get(idx).map(|s| (*s).to_owned()))
            .flatten()
    } else {
        None
    };

    let previous_key_encryption_key = if key_encryption_key.is_some() {
        let previous: String = Input::with_theme(&theme)
            .with_prompt(
                "UID of the previous KEK this one replaces: objects it still wraps are \
                 re-wrapped once at startup (leave blank if none)",
            )
            .allow_empty(true)
            .interact_text()
            .prompt_err()?;
        Some(previous.trim().to_owned()).filter(|s| !s.is_empty())
    } else {
        None
    };

    let hsm_transport_key: String = Input::with_theme(&theme)
        .with_prompt(
            "HSM transport key UID (certificate, key pair or AES key in the KMS): HSM symmetric \
             keys are wrapped by the HSM under its copy and used in the KMS (leave blank to \
             disable)",
        )
        .allow_empty(true)
        .interact_text()
        .prompt_err()?;
    let hsm_transport_key = Some(hsm_transport_key.trim().to_owned()).filter(|s| !s.is_empty());

    let mut unwrap_type_labels: Vec<&str> = vec!["All"];
    unwrap_type_labels.extend(ObjectType::iter().map(|t| -> &'static str { t.into() }));
    let selected_unwrap = MultiSelect::with_theme(&theme)
        .with_prompt(
            "Object types to auto-unwrap when retrieved \
             (space to toggle, enter to confirm; select none to disable)",
        )
        .items(&unwrap_type_labels)
        .interact()
        .prompt_err()?;
    let default_unwrap_type = if selected_unwrap.is_empty() {
        None
    } else {
        Some(
            selected_unwrap
                .iter()
                .filter_map(|&i| unwrap_type_labels.get(i).copied())
                .map(ToOwned::to_owned)
                .collect(),
        )
    };

    let crypto_officer_str: String = Input::with_theme(&theme)
        .with_prompt(
            "Crypto Officer users who can create/import/certify objects \
             (comma-separated, leave blank to skip — formerly 'privileged_users')",
        )
        .allow_empty(true)
        .interact_text()
        .prompt_err()?;
    let crypto_officer_users = if crypto_officer_str.trim().is_empty() {
        None
    } else {
        Some(
            crypto_officer_str
                .split(',')
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .collect(),
        )
    };

    // ── Ceremony mode ─────────────────────────────────────────────────────────
    // Prompt only when CO users were actually configured. Without ceremony mode
    // every CO candidate is permanently active (security warning logged at startup).
    let crypto_officer_require_ceremony = if crypto_officer_users.is_some() {
        Confirm::with_theme(&theme)
            .with_prompt(
                "Require a split-key ceremony to activate the Crypto Officer role?\n  \
                 (Recommended: yes — prevents permanent super-admin without runtime activation)\n  \
                 Ceremony requires `ceremony_secret` or `ceremony_key_id` in kms.toml.",
            )
            .default(true)
            .interact()
            .prompt_err()?
    } else {
        false
    };

    // ── Microsoft DKE & Public URL ────────────────────────────────────────────
    let ms_dke: String = Input::with_theme(&theme)
        .with_prompt(
            "Microsoft DKE service URL (leave blank to disable, \
             e.g. https://cse.my_domain.com/ms_dke)",
        )
        .allow_empty(true)
        .interact_text()
        .prompt_err()?;
    let ms_dke_service_url = if ms_dke.trim().is_empty() {
        None
    } else {
        Some(ms_dke)
    };

    let public_url: String = Input::with_theme(&theme)
        .with_prompt(
            "KMS public URL (required for Google CSE / UI auth flows; leave blank to skip)",
        )
        .allow_empty(true)
        .interact_text()
        .prompt_err()?;
    let kms_public_url = if public_url.trim().is_empty() {
        None
    } else {
        Some(public_url)
    };

    // ── KMIP Policy ───────────────────────────────────────────────────────────
    let mut policy_items: Vec<&str> = vec!["(disabled)"];
    policy_items.extend(KmipPolicyId::VARIANTS.iter().map(|v| v.as_str()));
    let policy_idx = Select::with_theme(&theme)
        .with_prompt("KMIP algorithm policy")
        .items(&policy_items)
        .default(0)
        .interact()
        .prompt_err()?;
    let json_spec_names: bool = Confirm::with_theme(&theme)
        .with_prompt(
            "Use KMIP Profiles 2.1 tag and enumeration names in /kmip JSON responses? (turn off only for clients up to 5.31 that post JSON to /kmip)",
        )
        .default(true)
        .interact()
        .prompt_err()?;
    let certify_default_ca_uid: String = Input::with_theme(&theme)
        .with_prompt(
            "Default CA certificate UID for Certify of a PKCS#10 request without issuer (leave \
             blank for none)",
        )
        .allow_empty(true)
        .interact_text()
        .prompt_err()?;
    let certify_default_ca_uid =
        Some(certify_default_ca_uid.trim().to_owned()).filter(|s| !s.is_empty());
    let kmip_policy = KmipPolicyConfig {
        policy_id: if policy_idx == 0 {
            None
        } else {
            KmipPolicyId::VARIANTS
                .get(policy_idx - 1)
                .map(|v| v.as_str().to_owned())
        },
        allowlists: KmipPolicyConfig::unrestricted_allowlists(),
        json_spec_names,
        certify_default_ca_uid,
    };

    // ── Google CSE ────────────────────────────────────────────────────────────
    let google_cse_config = configure_google_cse(&theme)?;

    // ── Azure EKM ─────────────────────────────────────────────────────────────
    let azure_ekm_config = configure_azure_ekm(&theme)?;

    // ── AWS XKS ───────────────────────────────────────────────────────────────
    let aws_xks_config = configure_aws_xks(&theme)?;

    // ── Vault KV ──────────────────────────────────────────────────────────────
    let kv_config = configure_kv(&theme)?;
    let tsp = configure_tsp(&theme)?;
    let (cmc, cmc_template) = configure_cmc(&theme)?;

    // ── Key lifecycle events ──────────────────────────────────────────────────
    let events = configure_events(&theme)?;

    // ── Vault-compatible API (transit + PKI mounts) ──────────────────────────
    let (vault, vault_pki) = configure_vault(&theme)?;

    // ── UI dist path ──────────────────────────────────────────────────────────
    let ui_dist: String = Input::with_theme(&theme)
        .with_prompt("UI distribution folder path")
        .default(crate::config::get_default_ui_dist_path())
        .interact_text()
        .prompt_err()?;
    ui.index_html_folder = Some(ui_dist);

    let session_salt: String = Input::with_theme(&theme)
        .with_prompt(
            "Session cookie salt: >=32 random bytes as hex or base64, e.g. \
             `openssl rand -hex 32` (leave blank to auto-generate; \
             must match across load-balanced instances)",
        )
        .allow_empty(true)
        .interact_text()
        .prompt_err()?;
    ui.session_salt = if session_salt.trim().is_empty() {
        None
    } else {
        Some(session_salt)
    };
    ui.enable = true;

    // ── EST / SCEP enrollment ─────────────────────────────────────────────────
    let (est, scep, mut templates) = configure_enrollment(&theme, tls)?;
    templates.extend(cmc_template);
    let issuer_profiles = configure_issuer_profiles(&theme, &mut templates)?;

    Ok(AdvancedConfig {
        workspace,
        vendor_identification,
        key_encryption_key,
        key_encryption_key_wrapping_algorithm,
        previous_key_encryption_key,
        hsm_transport_key,
        default_unwrap_type,
        crypto_officer_users,
        crypto_officer_require_ceremony,
        ms_dke_service_url,
        kms_public_url,
        kmip_policy,
        google_cse_config,
        azure_ekm_config,
        aws_xks_config,
        kv_config,
        events,
        vault,
        vault_pki,
        est,
        scep,
        tsp,
        cmc,
        templates,
        issuer_profiles,
        ui_config: ui,
    })
}

fn configure_events(theme: &ColorfulTheme) -> KResult<EventsConfig> {
    let enabled = Confirm::with_theme(theme)
        .with_prompt("Push key lifecycle events (CloudEvents) to HTTPS webhooks?")
        .default(false)
        .interact()
        .prompt_err()?;

    if !enabled {
        return Ok(EventsConfig::default());
    }

    let secret: String = dialoguer::Password::with_theme(theme)
        .with_prompt("Events signing secret: >=32 random bytes as hex, e.g. `openssl rand -hex 32`")
        .validate_with(|secret: &String| check_signing_secret(secret))
        .interact()
        .prompt_err()?;
    let webhook: String = Input::with_theme(theme)
        .with_prompt("Webhook URL receiving every event (blank: use `ckms events` subscriptions)")
        .allow_empty(true)
        .validate_with(|url: &String| check_webhook_url(url))
        .interact_text()
        .prompt_err()?;
    let webhook = webhook.trim();
    let defaults = EventsConfig::default();
    let warning_days: String = Input::with_theme(theme)
        .with_prompt("Days before expiry at which a certificate warning is sent (comma-separated)")
        .default(
            defaults
                .events_certificate_expiry_warning_days
                .iter()
                .map(u32::to_string)
                .collect::<Vec<_>>()
                .join(","),
        )
        .validate_with(|days: &String| parse_warning_days(days).map(drop))
        .interact_text()
        .prompt_err()?;
    let scan_hours: u32 = Input::with_theme(theme)
        .with_prompt("Hours between two certificate expiry scans (0 disables the scan)")
        .default(defaults.events_certificate_expiry_scan_hours)
        .interact_text()
        .prompt_err()?;

    Ok(EventsConfig {
        events_enable: true,
        events_signing_secret: Some(secret.trim().to_owned()),
        events_webhook_urls: if webhook.is_empty() {
            Vec::new()
        } else {
            vec![webhook.to_owned()]
        },
        events_certificate_expiry_warning_days: parse_warning_days(&warning_days)
            .map_err(KmsError::InvalidRequest)?,
        events_certificate_expiry_scan_hours: scan_hours,
        ..defaults
    })
}

/// Check the signing secret with the server's own startup rule.
fn check_signing_secret(secret: &str) -> Result<(), String> {
    resolve_events_params(&EventsConfig {
        events_enable: true,
        events_signing_secret: Some(secret.trim().to_owned()),
        ..EventsConfig::default()
    })
    .map(drop)
    .map_err(|e| e.to_string())
}

/// Check a webhook URL (blank: none) with the server's own startup rule.
fn check_webhook_url(url: &str) -> Result<(), String> {
    let url = url.trim();
    if url.is_empty() {
        return Ok(());
    }
    validate_webhook_url(url, false)
        .map(drop)
        .map_err(|e| e.to_string())
}

/// Parse the comma-separated certificate expiry thresholds, each a number of days the server
/// accepts, so the wizard never writes a configuration the server refuses at startup.
fn parse_warning_days(days: &str) -> Result<Vec<u32>, String> {
    days.split(',')
        .map(|d| match d.trim().parse::<u32>() {
            Ok(d) if (1..=MAX_EXPIRY_WARNING_DAYS).contains(&d) => Ok(d),
            _ => Err(format!(
                "expected whole days between 1 and {MAX_EXPIRY_WARNING_DAYS}, comma-separated"
            )),
        })
        .collect()
}

/// Bind certificate issuance profiles to CA key tags: every `Certify` / `ReCertify` signed by an
/// issuer carrying the tag is checked against the profile (one `[templates.<name>]` section per
/// binding). The server re-validates every value at startup.
fn configure_issuer_profiles(
    theme: &ColorfulTheme,
    templates: &mut HashMap<String, CertTemplate>,
) -> KResult<HashMap<String, String>> {
    let mut issuer_profiles = HashMap::new();
    while Confirm::with_theme(theme)
        .with_prompt(if issuer_profiles.is_empty() {
            "Bind a certificate issuance profile to a CA key tag (enforced on every Certify)?"
        } else {
            "Bind another issuance profile?"
        })
        .default(false)
        .interact()
        .prompt_err()?
    {
        let tag: String = Input::with_theme(theme)
            .with_prompt("Tag of the CA private key or certificate")
            .interact_text()
            .prompt_err()?;
        let tag = tag.trim().to_owned();
        let ekus = prompt_list(
            theme,
            "Allowed Extended Key Usages, comma-separated (empty = clientAuth)",
        )?;
        let max_validity: u32 = Input::with_theme(theme)
            .with_prompt("Maximum certificate validity in days")
            .default(365)
            .interact_text()
            .prompt_err()?;
        let cn_regex: String = Input::with_theme(theme)
            .with_prompt("Regular expression every subject CN must match, anchored (`.*` = any)")
            .interact_text()
            .prompt_err()?;
        let san_dns_regex: String = Input::with_theme(theme)
            .with_prompt(
                "Regular expression every DNS SAN must match, anchored (empty = refuse DNS SANs)",
            )
            .allow_empty(true)
            .interact_text()
            .prompt_err()?;
        let allow_ca = Confirm::with_theme(theme)
            .with_prompt("Let this issuer sign CA certificates (CA:TRUE)?")
            .default(false)
            .interact()
            .prompt_err()?;
        // named after the tag: binding a tag again replaces its template instead of orphaning it
        let name = format!("issuer_{tag}");
        let defaults = CertTemplate::default();
        templates.insert(
            name.clone(),
            CertTemplate {
                name: name.clone(),
                allowed_ekus: if ekus.is_empty() {
                    defaults.allowed_ekus
                } else {
                    ekus
                },
                max_validity_days: max_validity,
                default_validity_days: max_validity.min(defaults.default_validity_days),
                subject_cn_regex: Some(cn_regex.trim().to_owned()),
                san_dns_regex: Some(san_dns_regex.trim().to_owned()).filter(|r| !r.is_empty()),
                allow_ca,
                ..CertTemplate::default()
            },
        );
        issuer_profiles.insert(tag, name);
    }
    Ok(issuer_profiles)
}

/// Comma-separated prompt, empty answer = empty list.
fn prompt_list(theme: &ColorfulTheme, prompt: &str) -> KResult<Vec<String>> {
    let answer: String = Input::with_theme(theme)
        .with_prompt(prompt)
        .allow_empty(true)
        .interact_text()
        .prompt_err()?;
    Ok(answer
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect())
}

fn configure_vault(theme: &ColorfulTheme) -> KResult<(VaultConfig, VaultPkiConfig)> {
    let enabled = Confirm::with_theme(theme)
        .with_prompt("Enable the Vault-compatible API (SPIRE transit and PKI engines)?")
        .default(false)
        .interact()
        .prompt_err()?;
    if !enabled {
        return Ok((VaultConfig::default(), VaultPkiConfig::default()));
    }

    let auth_verifier_url: String = Input::with_theme(theme)
        .with_prompt("Token verifier base URL (Cosmian Auth Verifier or OpenBao/Vault)")
        .interact_text()
        .prompt_err()?;
    let mut vault = VaultConfig {
        api_enabled: true,
        auth_verifier_url: Some(auth_verifier_url),
        transit_mount: "transit".to_owned(),
        pki_mount: "pki".to_owned(),
        pki_ca_key_label: "vault_pki_ca".to_owned(),
        token_cache_ttl_secs: 30,
        ..VaultConfig::default()
    };

    let per_mount = Confirm::with_theme(theme)
        .with_prompt("Serve several PKI mounts, each with its own CA key and issuance policy?")
        .default(false)
        .interact()
        .prompt_err()?;
    let mut vault_pki = VaultPkiConfig::default();
    if !per_mount {
        vault.pki_ca_key_label = Input::with_theme(theme)
            .with_prompt("Tag of the PKI CA private key (mount `pki`)")
            .default(vault.pki_ca_key_label)
            .interact_text()
            .prompt_err()?;
        return Ok((vault, vault_pki));
    }

    loop {
        let name: String = Input::with_theme(theme)
            .with_prompt("PKI mount name (URL path segment)")
            .interact_text()
            .prompt_err()?;
        let ca_key_label: String = Input::with_theme(theme)
            .with_prompt("Tag of the CA private key of this mount")
            .interact_text()
            .prompt_err()?;
        let allowed_trust_domains = prompt_list(
            theme,
            "Allowed SPIFFE trust domains (comma-separated, empty = any)",
        )?;
        let uri_san_patterns = prompt_list(
            theme,
            "Allowed URI SAN regular expressions (comma-separated, empty = any)",
        )?;
        let max_ttl: String = Input::with_theme(theme)
            .with_prompt("Maximum certificate validity in days (0 = unlimited)")
            .default("0".to_owned())
            .interact_text()
            .prompt_err()?;
        let max_ttl_days = max_ttl
            .trim()
            .parse::<u32>()
            .map_err(|e| KmsError::ServerError(format!("invalid maximum validity: {e}")))?;
        let allowed_algorithms = prompt_list(
            theme,
            "Allowed CSR key algorithms: rsa, prime256v1, secp384r1, secp521r1, ed25519 (empty = any)",
        )?;
        let name_constraints = !allowed_trust_domains.is_empty()
            && Confirm::with_theme(theme)
                .with_prompt(
                    "Constrain the issued intermediate to these trust domains (nameConstraints)?",
                )
                .default(false)
                .interact()
                .prompt_err()?;
        vault_pki.mounts.push(PkiMountConfig {
            name,
            ca_key_label,
            allowed_trust_domains,
            uri_san_patterns,
            max_ttl_days: (max_ttl_days > 0).then_some(max_ttl_days),
            allowed_algorithms,
            name_constraints,
        });
        let more = Confirm::with_theme(theme)
            .with_prompt("Add another PKI mount?")
            .default(false)
            .interact()
            .prompt_err()?;
        if !more {
            return Ok((vault, vault_pki));
        }
    }
}

fn configure_kv(theme: &ColorfulTheme) -> KResult<KvConfig> {
    let enabled = Confirm::with_theme(theme)
        .with_prompt("Enable the Vault KV v2-compatible secret store?")
        .default(false)
        .interact()
        .prompt_err()?;

    if !enabled {
        return Ok(KvConfig::default());
    }

    let mount: String = Input::with_theme(theme)
        .with_prompt("Vault KV mount name")
        .default("kv".to_owned())
        .interact_text()
        .prompt_err()?;
    let ttl_check_interval_secs: u64 = Input::with_theme(theme)
        .with_prompt("KV TTL-expiry sweep interval in seconds (0 disables the sweep)")
        .default(30)
        .interact_text()
        .prompt_err()?;

    Ok(KvConfig {
        enabled,
        mount,
        ttl_check_interval_secs,
    })
}

/// RFC 3161 Timestamping Authority. The TSA key and its `timeStamping` certificate must
/// already exist in the KMS (see the TSP documentation).
fn configure_tsp(theme: &ColorfulTheme) -> KResult<TspConfig> {
    let enabled = Confirm::with_theme(theme)
        .with_prompt("Enable the RFC 3161 Timestamping Authority endpoint (POST /tsp)?")
        .default(false)
        .interact()
        .prompt_err()?;
    if !enabled {
        return Ok(TspConfig::default());
    }
    let signing_key_uid: String = Input::with_theme(theme)
        .with_prompt(
            "TSA: unique identifier of the TSA private key (linked to a timeStamping certificate)",
        )
        .interact_text()
        .prompt_err()?;
    let policy_oid: String = Input::with_theme(theme)
        .with_prompt("TSA: policy OID put in every token (dotted form, from an arc you own)")
        .interact_text()
        .prompt_err()?;
    Ok(TspConfig {
        enabled,
        signing_key_uid: Some(signing_key_uid.trim().to_owned()),
        policy_oid: Some(policy_oid.trim().to_owned()),
        ..TspConfig::default()
    })
}

/// RFC 5272 Certificate Management over CMS, and the issuance template it requires. The CA
/// certificate and its private key must already exist in the KMS (see the CMC documentation).
fn configure_cmc(theme: &ColorfulTheme) -> KResult<(CmcConfig, Option<(String, CertTemplate)>)> {
    let enabled = Confirm::with_theme(theme)
        .with_prompt("Enable the RFC 5272 CMC endpoint (POST /cmc)?")
        .default(false)
        .interact()
        .prompt_err()?;
    if !enabled {
        return Ok((CmcConfig::default(), None));
    }
    let ca_uid: String = Input::with_theme(theme)
        .with_prompt("CMC: unique identifier of the CA certificate that issues the certificates")
        .interact_text()
        .prompt_err()?;
    let cn_regex: String = Input::with_theme(theme)
        .with_prompt(
            "CMC: regular expression every subject CN must match, anchored (`.*` accepts any CN)",
        )
        .default(".*".to_owned())
        .validate_with(|r: &String| valid_regex(r))
        .interact_text()
        .prompt_err()?;
    let template = CertTemplate {
        name: CMC_TEMPLATE.to_owned(),
        subject_cn_regex: Some(cn_regex.trim().to_owned()),
        ..CertTemplate::default()
    };
    Ok((
        CmcConfig {
            enabled,
            ca_uid: Some(ca_uid.trim().to_owned()),
            template: Some(CMC_TEMPLATE.to_owned()),
        },
        Some((CMC_TEMPLATE.to_owned(), template)),
    ))
}

fn configure_google_cse(theme: &ColorfulTheme) -> KResult<GoogleCseConfig> {
    let enable: bool = Confirm::with_theme(theme)
        .with_prompt("Enable Google Client-Side Encryption (CSE) endpoints?")
        .default(false)
        .interact()
        .prompt_err()?;

    if !enable {
        return Ok(GoogleCseConfig::default());
    }

    let disable_validation: bool = Confirm::with_theme(theme)
        .with_prompt("Disable Google CSE token validation? (not recommended for production)")
        .default(false)
        .interact()
        .prompt_err()?;

    let whitelist_str: String = Input::with_theme(theme)
        .with_prompt(
            "CSE incoming URL whitelist for migration (comma-separated; leave blank to skip)",
        )
        .allow_empty(true)
        .interact_text()
        .prompt_err()?;
    let google_cse_incoming_url_whitelist = if whitelist_str.trim().is_empty() {
        None
    } else {
        Some(
            whitelist_str
                .split(',')
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .collect(),
        )
    };

    let migration_key: String = Input::with_theme(theme)
        .with_prompt("CSE migration key (PEM PKCS#8 RSA key; leave blank to auto-generate)")
        .allow_empty(true)
        .interact_text()
        .prompt_err()?;

    let privileged_users_str: String = Input::with_theme(theme)
        .with_prompt(
            "CSE privileged users: emails allowed to call the privileged endpoints \
             (comma-separated; leave blank for migration tokens only)",
        )
        .allow_empty(true)
        .interact_text()
        .prompt_err()?;
    let google_cse_privileged_users = if privileged_users_str.trim().is_empty() {
        None
    } else {
        Some(
            privileged_users_str
                .split(',')
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .collect(),
        )
    };

    Ok(GoogleCseConfig {
        enable: true,
        disable_tokens_validation: disable_validation,
        incoming_url_whitelist: google_cse_incoming_url_whitelist,
        migration_key: if migration_key.trim().is_empty() {
            None
        } else {
            Some(migration_key)
        },
        privileged_users: google_cse_privileged_users,
    })
}

/// EST / SCEP device enrollment. The CA must already exist in the KMS (create it with
/// `ckms certificates certify`, then delegate it to `[enrollment-service]`, see the PKI
/// enrollment guide); the server re-validates every value at startup.
fn configure_enrollment(
    theme: &ColorfulTheme,
    tls: &TlsConfig,
) -> KResult<(EstConfig, ScepConfig, HashMap<String, CertTemplate>)> {
    let mut est = EstConfig::default();
    let mut scep = ScepConfig::default();
    let mut templates = HashMap::new();

    est.enabled = Confirm::with_theme(theme)
        .with_prompt("Enable EST (RFC 7030) device enrollment endpoints?")
        .default(false)
        .interact()
        .prompt_err()?;
    scep.enabled = Confirm::with_theme(theme)
        .with_prompt("Enable SCEP (RFC 8894) device enrollment endpoint?")
        .default(false)
        .interact()
        .prompt_err()?;
    if est.enabled && !tls.is_tls_enabled() {
        writeln!(
            std::io::stdout().lock(),
            "  ⚠  EST requires TLS (RFC 7030 §3.3) but no TLS certificate is configured: \
             EST is left disabled. Configure TLS, then enable it in the config file."
        )?;
        est.enabled = false;
    }
    if !est.enabled && !scep.enabled {
        return Ok((est, scep, templates));
    }
    if est.enabled {
        let ca: String = Input::with_theme(theme)
            .with_prompt(
                "EST: unique identifier of the CA certificate that signs enrolled certificates",
            )
            .interact_text()
            .prompt_err()?;
        est.ca_uid = Some(ca.trim().to_owned());
        // Mutual TLS needs a client CA to validate the presented certificate.
        if tls.clients_ca_cert_file.is_some() {
            est.require_client_cert = Confirm::with_theme(theme)
                .with_prompt(
                    "EST: require a TLS client certificate for initial enrollment? \
                     (no = HTTP Basic bootstrap credentials)",
                )
                .default(true)
                .interact()
                .prompt_err()?;
        } else {
            writeln!(
                std::io::stdout().lock(),
                "  ℹ  No clients CA certificate is configured: EST uses HTTP Basic bootstrap credentials."
            )?;
            est.require_client_cert = false;
        }
        if !est.require_client_cert {
            let user: String = Input::with_theme(theme)
                .with_prompt("EST: bootstrap username (must not contain ':')")
                .validate_with(|u: &String| -> Result<(), &str> {
                    if u.trim().is_empty() || u.contains(':') {
                        Err("must be non-empty and must not contain ':'")
                    } else {
                        Ok(())
                    }
                })
                .interact_text()
                .prompt_err()?;
            let password: String = dialoguer::Password::with_theme(theme)
                .with_prompt("EST: bootstrap password (at least 8 characters)")
                .with_confirmation("Confirm password", "Passwords do not match")
                .validate_with(|p: &String| -> Result<(), &str> {
                    if p.trim().chars().count() < 8 {
                        Err("at least 8 characters are required")
                    } else {
                        Ok(())
                    }
                })
                .interact()
                .prompt_err()?;
            est.bootstrap_username = Some(user.trim().to_owned());
            est.bootstrap_password = Some(password);
        }
    }
    if scep.enabled {
        let ca: String = Input::with_theme(theme)
            .with_prompt("SCEP: unique identifier of the RSA CA certificate that signs enrolled certificates")
            .interact_text().prompt_err()?;
        scep.ca_uid = Some(ca.trim().to_owned());
        let challenge: String = dialoguer::Password::with_theme(theme)
            .with_prompt("SCEP: challenge password devices must present (at least 8 characters)")
            .with_confirmation("Confirm password", "Passwords do not match")
            .validate_with(|p: &String| -> Result<(), &str> {
                if p.trim().chars().count() < 8 {
                    Err("at least 8 characters are required")
                } else {
                    Ok(())
                }
            })
            .interact()
            .prompt_err()?;
        scep.challenge_password = Some(challenge);
    }

    // The enrollment secret authenticates a class of devices, not the name a device asks for:
    // the template must constrain the subject CN (`.*` explicitly accepts any CN).
    let cn_regex: String = Input::with_theme(theme)
        .with_prompt(
            "Regular expression every enrolled subject CN must match, anchored \
             (required; `.*` accepts any CN)",
        )
        .validate_with(|r: &String| valid_regex(r))
        .interact_text()
        .prompt_err()?;
    // SANs are default-deny: without a pattern, CSRs carrying DNS SANs are refused.
    let san_dns_regex: String = Input::with_theme(theme)
        .with_prompt(
            "Regular expression every DNS subject alternative name must match, anchored \
             (leave blank to refuse CSRs with DNS SANs)",
        )
        .allow_empty(true)
        .validate_with(|r: &String| valid_regex(r))
        .interact_text()
        .prompt_err()?;
    templates.insert(
        ENROLLMENT_TEMPLATE.to_owned(),
        CertTemplate {
            name: ENROLLMENT_TEMPLATE.to_owned(),
            subject_cn_regex: Some(cn_regex.trim().to_owned()),
            san_dns_regex: Some(san_dns_regex.trim().to_owned()).filter(|r| !r.is_empty()),
            ..CertTemplate::default()
        },
    );
    if est.enabled {
        est.template = Some(ENROLLMENT_TEMPLATE.to_owned());
    }
    if scep.enabled {
        scep.template = Some(ENROLLMENT_TEMPLATE.to_owned());
    }
    writeln!(
        std::io::stdout().lock(),
        "  ℹ  The enrollment endpoints are reachable before authentication: set \
         rate_limit_per_second in the configuration file for production. The file is written \
         readable by its owner only because it contains the enrollment secrets."
    )?;
    writeln!(
        std::io::stdout().lock(),
        "  Next: grant the CA to the enrollment service identity:\n    \
         ckms access-rights grant \"[enrollment-service]\" -i <ca uid> certify\n  \
         (and the same for the CA private key; plus `create` when Crypto Officers are \
         configured)."
    )?;
    Ok((est, scep, templates))
}

fn configure_azure_ekm(theme: &ColorfulTheme) -> KResult<AzureEkmConfig> {
    let enable: bool = Confirm::with_theme(theme)
        .with_prompt("Enable Azure EKM proxy endpoints?")
        .default(false)
        .interact()
        .prompt_err()?;

    if !enable {
        return Ok(AzureEkmConfig::default());
    }

    let path_prefix: String = Input::with_theme(theme)
        .with_prompt("Azure EKM path prefix (leave blank to skip)")
        .allow_empty(true)
        .interact_text()
        .prompt_err()?;

    let disable_client_auth: bool = Confirm::with_theme(theme)
        .with_prompt("⚠  Disable mTLS client auth? (testing only)")
        .default(false)
        .interact()
        .prompt_err()?;

    let proxy_vendor: String = Input::with_theme(theme)
        .with_prompt("EKM proxy vendor name")
        .default("Cosmian".to_owned())
        .interact_text()
        .prompt_err()?;

    let proxy_name: String = Input::with_theme(theme)
        .with_prompt("EKM proxy name")
        .default("EKM Proxy Service".to_owned())
        .interact_text()
        .prompt_err()?;

    let ekm_vendor: String = Input::with_theme(theme)
        .with_prompt("EKMS vendor name")
        .default("Cosmian".to_owned())
        .interact_text()
        .prompt_err()?;

    let ekm_product: String = Input::with_theme(theme)
        .with_prompt("EKMS product name and version")
        .default(format!("Cosmian KMS v{}", env!("CARGO_PKG_VERSION")))
        .interact_text()
        .prompt_err()?;

    Ok(AzureEkmConfig {
        enable: true,
        path_prefix: if path_prefix.trim().is_empty() {
            None
        } else {
            Some(path_prefix)
        },
        disable_client_auth,
        proxy_vendor,
        proxy_name,
        ekm_vendor,
        ekm_product,
    })
}

fn configure_aws_xks(theme: &ColorfulTheme) -> KResult<AwsXksConfig> {
    let enable: bool = Confirm::with_theme(theme)
        .with_prompt("Enable AWS External Key Store (XKS) endpoints?")
        .default(false)
        .interact()
        .prompt_err()?;

    if !enable {
        return Ok(AwsXksConfig::default());
    }

    let region: String = Input::with_theme(theme)
        .with_prompt("AWS region (for SigV4 signing)")
        .interact_text()
        .prompt_err()?;

    let service: String = Input::with_theme(theme)
        .with_prompt("AWS service name (for SigV4 signing)")
        .default("kms".to_owned())
        .interact_text()
        .prompt_err()?;

    let access_key_id: String = Input::with_theme(theme)
        .with_prompt("AWS XKS SigV4 access key ID")
        .interact_text()
        .prompt_err()?;

    let secret_access_key: String = dialoguer::Password::with_theme(theme)
        .with_prompt("AWS XKS SigV4 secret access key")
        .interact()
        .prompt_err()?;

    Ok(AwsXksConfig {
        enable: true,
        region: Some(region),
        service: Some(service),
        sigv4_access_key_id: Some(access_key_id),
        sigv4_secret_access_key: Some(secret_access_key),
    })
}

/// Default temporary directory offered by the wizard.
#[cfg(not(windows))]
fn default_tmp_path(_root: &Path) -> String {
    "/tmp".to_owned()
}

/// Default temporary directory offered by the wizard: under the (ACL'd) data root.
#[cfg(windows)]
fn default_tmp_path(root: &Path) -> String {
    root.join("tmp").display().to_string()
}

#[cfg(test)]
mod tests {
    use super::{
        MAX_EXPIRY_WARNING_DAYS, check_signing_secret, check_webhook_url, parse_warning_days,
    };

    /// Regression: the wizard refused nothing here and could write an `[events]` section the
    /// server refuses at startup.
    #[test]
    fn events_secret_and_webhook_accept_only_what_the_server_accepts() {
        assert_eq!(check_signing_secret(&"ab".repeat(32)), Ok(()));
        for bad in ["", "not hex", &"ab".repeat(31)] {
            assert!(
                check_signing_secret(bad).is_err(),
                "{bad:?} must be refused"
            );
        }
        for good in ["", " ", "https://example.com/hook"] {
            assert!(check_webhook_url(good).is_ok(), "{good:?} must be accepted");
        }
        for bad in [
            "http://example.com/hook",
            "https://127.0.0.1/hook",
            "https://user:pw@example.com/hook",
            "not a url",
        ] {
            assert!(check_webhook_url(bad).is_err(), "{bad:?} must be refused");
        }
    }

    #[test]
    fn warning_days_accept_only_what_the_server_accepts() {
        assert_eq!(parse_warning_days(" 30, 7,1"), Ok(vec![30, 7, 1]));
        assert_eq!(
            parse_warning_days(&MAX_EXPIRY_WARNING_DAYS.to_string()),
            Ok(vec![MAX_EXPIRY_WARNING_DAYS])
        );
        for bad in ["", "30,,7", "0", "30,0", "-1", "7d", "3651"] {
            assert!(parse_warning_days(bad).is_err(), "{bad:?} must be refused");
        }
    }
}
