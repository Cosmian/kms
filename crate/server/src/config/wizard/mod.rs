//! Interactive configuration wizard for the Cosmian KMS server.
//!
//! Invoked via `cosmian_kms configure`.  Walks the user through every
//! configuration section in sequence and writes the result to the
//! platform-specific default configuration path.
//!
//! The wizard covers:
//! 1. Deployment profile (decision tree of the high-availability guide)
//! 2. Database
//! 3. HTTP server
//! 4. TLS / certificates  (optionally generates a self-signed PKI)
//! 5. KMIP socket server
//! 6. Authentication (API key, JWT/OIDC, client certificates)
//! 7. HSM
//! 8. Logging and audit log
//! 9. Proxy
//! 10. Advanced (workspace, key management, MS DKE, KMIP policy, Google CSE,
//!     Azure EKM, AWS XKS, UI)

use std::io::Write as _;

mod advanced_wizard;
mod audit_wizard;
mod auth_wizard;
mod cert_gen;
mod db_wizard;
mod hsm_wizard;
mod http_wizard;
mod logging_wizard;
mod profile_wizard;
mod proxy_wizard;
mod socket_wizard;
#[cfg(test)]
mod tests;
mod tls_wizard;

/// Write `content` to `path`, readable by the owner only: the file can hold the EST bootstrap
/// password, the SCEP challenge and other secrets.
#[cfg(unix)]
fn write_owner_only(path: &std::path::Path, content: &[u8]) -> std::io::Result<()> {
    use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};

    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true).mode(0o600);
    // `mode` only applies to a file that is created: tighten an existing one as well.
    if path.exists() {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    options.open(path)?.write_all(content)
}

/// Write `content` to `path`, accessible only by SYSTEM, Administrators and the owner (the ACEs
/// of the installer's `kms.toml`): the file can hold the EST bootstrap password, the SCEP
/// challenge and other secrets, and would otherwise inherit the ACL of its parent directory.
///
/// Fails closed: nothing is written if the ACL cannot be tightened.
#[cfg(windows)]
fn write_owner_only(path: &std::path::Path, content: &[u8]) -> std::io::Result<()> {
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(path)?;
    let system_root = std::env::var_os("SystemRoot")
        .map_or_else(|| std::path::PathBuf::from(r"C:\Windows"), Into::into);
    // SIDs: SYSTEM, BUILTIN\Administrators, OWNER RIGHTS (locale-neutral).
    let output = std::process::Command::new(system_root.join("System32").join("icacls.exe"))
        .arg(path)
        .args([
            "/inheritance:r",
            "/grant:r",
            "*S-1-5-18:F",
            "*S-1-5-32-544:F",
            "*S-1-3-4:F",
        ])
        .output()?;
    if !output.status.success() {
        return Err(std::io::Error::other(format!(
            "icacls failed on {}: {}",
            path.display(),
            String::from_utf8_lossy(&output.stderr)
        )));
    }
    file.write_all(content)
}

use dialoguer::{Input, theme::ColorfulTheme};

use crate::{
    config::{ClapConfig, UiConfig, get_default_config_path},
    error::KmsError,
    result::KResult,
};

/// Maps a failed `dialoguer` prompt to the wizard's `KmsError`.
trait PromptResultExt<T> {
    /// Converts the prompt error into `KmsError::ServerError("Prompt error: …")`.
    fn prompt_err(self) -> KResult<T>;
}

impl<T> PromptResultExt<T> for Result<T, dialoguer::Error> {
    fn prompt_err(self) -> KResult<T> {
        self.map_err(|e| KmsError::ServerError(format!("Prompt error: {e}")))
    }
}

/// Run the interactive configuration wizard and write the configuration file.
///
/// # Errors
/// Returns an error if any prompt fails, certificate generation fails, or the
/// resulting TOML cannot be serialized / written to disk.
pub fn run_configure_wizard() -> KResult<()> {
    let output_path = get_default_config_path();

    // Handle --help / -h early
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--help" || a == "-h") {
        writeln!(
            std::io::stdout().lock(),
            "cosmian_kms configure\n\n\
             Interactive configuration wizard for the Cosmian KMS server.\n\n\
             USAGE:\n    cosmian_kms configure [OPTIONS]\n\n\
             OPTIONS:\n    -h, --help    Print this help message\n\n\
             The wizard guides you through all server configuration options and\n\
             writes the result to {output_path}.\n"
        )?;
        return Ok(());
    }

    writeln!(std::io::stdout().lock())?;
    writeln!(
        std::io::stdout().lock(),
        "╔══════════════════════════════════════════════════════════════╗"
    )?;
    writeln!(
        std::io::stdout().lock(),
        "║         Cosmian KMS — Interactive Configuration Wizard       ║"
    )?;
    writeln!(
        std::io::stdout().lock(),
        "╚══════════════════════════════════════════════════════════════╝"
    )?;
    writeln!(std::io::stdout().lock())?;
    writeln!(
        std::io::stdout().lock(),
        "This wizard will guide you through all server configuration options."
    )?;
    writeln!(
        std::io::stdout().lock(),
        "The resulting configuration will be written to: {output_path}"
    )?;
    writeln!(std::io::stdout().lock())?;

    // ── [1/10] Deployment profile ─────────────────────────────────────────────
    writeln!(std::io::stdout().lock(), "[1/10] Deployment profile")?;
    writeln!(std::io::stdout().lock(), "──────────────────────────")?;
    let (profile, region_role) = profile_wizard::configure_profile()?;
    let region_id = profile_wizard::configure_region_id(profile, region_role)?;
    writeln!(std::io::stdout().lock())?;

    // ── [2/10] Database ───────────────────────────────────────────────────────
    writeln!(std::io::stdout().lock(), "[2/10] Database configuration")?;
    writeln!(std::io::stdout().lock(), "──────────────────────────────")?;
    let db = db_wizard::configure_db(profile)?;
    writeln!(std::io::stdout().lock())?;

    // ── [3/10] HTTP server ────────────────────────────────────────────────────
    writeln!(std::io::stdout().lock(), "[3/10] HTTP server configuration")?;
    writeln!(std::io::stdout().lock(), "──────────────────────────────")?;
    let mut http = http_wizard::configure_http(profile.is_multi_node())?;
    writeln!(std::io::stdout().lock())?;

    // ── [4/10] TLS / certificates ─────────────────────────────────────────────
    writeln!(
        std::io::stdout().lock(),
        "[4/10] TLS / Certificate configuration"
    )?;
    writeln!(
        std::io::stdout().lock(),
        "──────────────────────────────────────"
    )?;
    let tls_result = tls_wizard::configure_tls()?;
    let mut tls = tls_result.tls;
    let has_clients_ca = tls.clients_ca_cert_file.is_some();
    // Build default CORS origins now that TLS is known (determines scheme).
    let scheme = http.scheme(&tls);
    http.cors_allowed_origins = Some(http_wizard::default_cors_origins(scheme, http.port));
    writeln!(std::io::stdout().lock())?;

    // ── [5/10] KMIP socket server ─────────────────────────────────────────────
    writeln!(
        std::io::stdout().lock(),
        "[5/10] KMIP socket server configuration"
    )?;
    writeln!(
        std::io::stdout().lock(),
        "───────────────────────────────────────"
    )?;
    let socket_server =
        socket_wizard::configure_socket_server(has_clients_ca, profile.is_multi_node())?;

    // The KMIP socket server authenticates clients exclusively via mTLS.
    // If it was just enabled but `clients_ca_cert_file` is not set, fix that now.
    if socket_server.start && tls.clients_ca_cert_file.is_none() {
        if let Some(ca_cert) = tls_result.generated_ca_cert {
            writeln!(
                std::io::stdout().lock(),
                "  ℹ  KMIP socket server requires mTLS — enabling it automatically."
            )?;
            writeln!(
                std::io::stdout().lock(),
                "     clients_ca_cert_file = {}",
                ca_cert.display()
            )?;
            tls.clients_ca_cert_file = Some(ca_cert);
        } else {
            writeln!(
                std::io::stdout().lock(),
                "  ⚠  The KMIP socket server requires mutual TLS (mTLS)."
            )?;
            writeln!(
                std::io::stdout().lock(),
                "     Please provide the CA certificate that will be used to validate client certificates."
            )?;
            let ca: String = Input::with_theme(&ColorfulTheme::default())
                .with_prompt("Clients CA certificate file path (--clients-ca-cert-file)")
                .interact_text()
                .prompt_err()?;
            tls.clients_ca_cert_file = Some(std::path::PathBuf::from(ca));
        }
    }
    writeln!(std::io::stdout().lock())?;

    // ── [6/10] Authentication ─────────────────────────────────────────────────
    writeln!(
        std::io::stdout().lock(),
        "[6/10] Authentication configuration"
    )?;
    writeln!(
        std::io::stdout().lock(),
        "───────────────────────────────────"
    )?;
    let mut ui_config = UiConfig::default();
    let auth_result = auth_wizard::configure_auth(&mut http, &mut ui_config)?;
    writeln!(std::io::stdout().lock())?;

    // ── [7/10] HSM ────────────────────────────────────────────────────────────
    writeln!(
        std::io::stdout().lock(),
        "[7/10] Hardware Security Module (HSM) configuration"
    )?;
    writeln!(
        std::io::stdout().lock(),
        "───────────────────────────────────────────────────"
    )?;
    let hsm = hsm_wizard::configure_hsm()?;
    writeln!(std::io::stdout().lock())?;

    // ── [8/10] Logging ────────────────────────────────────────────────────────
    writeln!(
        std::io::stdout().lock(),
        "[8/10] Logging and audit configuration"
    )?;
    writeln!(
        std::io::stdout().lock(),
        "───────────────────────────────────────"
    )?;
    let logging = logging_wizard::configure_logging()?;
    let audit = audit_wizard::configure_audit()?;
    writeln!(std::io::stdout().lock())?;

    // ── [9/10] Proxy ──────────────────────────────────────────────────────────
    writeln!(std::io::stdout().lock(), "[9/10] Proxy configuration")?;
    writeln!(std::io::stdout().lock(), "──────────────────────────")?;
    let proxy = proxy_wizard::configure_proxy()?;
    writeln!(std::io::stdout().lock())?;

    // ── [10/10] Advanced ──────────────────────────────────────────────────────
    writeln!(
        std::io::stdout().lock(),
        "[10/10] Advanced / miscellaneous configuration"
    )?;
    writeln!(
        std::io::stdout().lock(),
        "─────────────────────────────────────────────"
    )?;
    let advanced = advanced_wizard::configure_advanced(ui_config, &tls)?;
    writeln!(std::io::stdout().lock())?;

    // Prepend kms_public_url to CORS origins if it was set and is not already present.
    if let Some(ref public_url) = advanced.kms_public_url {
        let origins = http.cors_allowed_origins.get_or_insert_with(Vec::new);
        if !origins.iter().any(|o| o == public_url) {
            origins.insert(0, public_url.clone());
        }
    }

    // Assemble the final ClapConfig using struct-update syntax so that any
    // field added to ClapConfig in the future is automatically included with
    // its default value, keeping the wizard in sync without requiring changes
    // here.
    let config = ClapConfig {
        db,
        http,
        tls,
        socket_server,
        idp_auth: auth_result.idp_auth,
        auth_verifier: auth_result.auth_verifier,
        opa: auth_result.opa,
        ui_config: advanced.ui_config,
        hsm,
        logging,
        audit,
        proxy,
        workspace: advanced.workspace,
        vendor_identification: advanced.vendor_identification,
        key_encryption_key: advanced.key_encryption_key,
        key_encryption_key_wrapping_algorithm: advanced.key_encryption_key_wrapping_algorithm,
        previous_key_encryption_key: advanced.previous_key_encryption_key,
        hsm_transport_key: advanced.hsm_transport_key,
        default_unwrap_type: advanced.default_unwrap_type,
        roles: crate::config::RolesConfig {
            crypto_officer_users: advanced.crypto_officer_users,
            crypto_officer_require_ceremony: advanced.crypto_officer_require_ceremony,
            ..Default::default()
        },
        ms_dke_service_url: advanced.ms_dke_service_url,
        kms_public_url: advanced.kms_public_url,
        kmip_policy: advanced.kmip_policy,
        google_cse_config: advanced.google_cse_config,
        azure_ekm_config: advanced.azure_ekm_config,
        aws_xks_config: advanced.aws_xks_config,
        kv: advanced.kv_config,
        events: advanced.events,
        vault: advanced.vault,
        vault_pki: advanced.vault_pki,
        est: advanced.est,
        scep: advanced.scep,
        tsp: advanced.tsp,
        cmc: advanced.cmc,
        templates: advanced.templates,
        issuer_profiles: advanced.issuer_profiles,
        default_username: auth_result.default_username,
        force_default_username: auth_result.force_default_username,
        region_role,
        region_id,
        ..ClapConfig::default()
    };

    // Serialize to TOML
    let toml_content = toml::to_string_pretty(&config)
        .map_err(|e| KmsError::ServerError(format!("Failed to serialize configuration: {e}")))?;

    // Write to output path (create parent directory if needed)
    let output_file = std::path::Path::new(&output_path);
    if let Some(parent) = output_file.parent() {
        std::fs::create_dir_all(parent).map_err(|e| {
            KmsError::ServerError(format!("Cannot create directory {}: {e}", parent.display()))
        })?;
    }
    write_owner_only(output_file, toml_content.as_bytes())
        .map_err(|e| KmsError::ServerError(format!("Cannot write {output_path}: {e}")))?;

    writeln!(
        std::io::stdout().lock(),
        "╔══════════════════════════════════════════════════════════════╗"
    )?;
    writeln!(
        std::io::stdout().lock(),
        "║                  Configuration complete!                     ║"
    )?;
    writeln!(
        std::io::stdout().lock(),
        "╚══════════════════════════════════════════════════════════════╝"
    )?;
    writeln!(std::io::stdout().lock())?;
    writeln!(
        std::io::stdout().lock(),
        "Configuration written to: {output_path}"
    )?;
    writeln!(std::io::stdout().lock())?;

    if let Some(client_cert) = tls_result.generated_client_cert {
        writeln!(
            std::io::stdout().lock(),
            "  Self-signed client certificate: {}",
            client_cert.display()
        )?;
        if let Some(client_key) = tls_result.generated_client_key {
            writeln!(
                std::io::stdout().lock(),
                "  Matching client private key:    {}",
                client_key.display()
            )?;
        }
        writeln!(
            std::io::stdout().lock(),
            "  Distribute this certificate (and its private key, securely) to clients that need \
             to authenticate via mTLS.\n"
        )?;
    }

    for note in profile_wizard::profile_notes(profile, region_role) {
        writeln!(std::io::stdout().lock(), "  ℹ  {note}")?;
    }
    writeln!(std::io::stdout().lock())?;

    writeln!(std::io::stdout().lock(), "Start the server with:")?;
    writeln!(std::io::stdout().lock(), "  cosmian_kms -c {output_path}")?;
    writeln!(std::io::stdout().lock())?;

    Ok(())
}
