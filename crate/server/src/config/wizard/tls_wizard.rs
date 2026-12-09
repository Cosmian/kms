//! TLS configuration step of the KMS configuration wizard.
//!
//! Optionally generates a self-signed PKI or accepts manual PEM paths.

use std::{io::Write as _, path::PathBuf};

use dialoguer::{Confirm, Input, theme::ColorfulTheme};

use super::{
    PromptResultExt,
    cert_gen::{CertGenOptions, generate_self_signed_pki},
};
use crate::{config::TlsConfig, result::KResult};

pub(crate) struct TlsWizardResult {
    pub(crate) tls: TlsConfig,
    /// CA certificate path when a self-signed PKI was generated.
    /// Available regardless of whether mTLS was enabled, so that the socket
    /// server step can enable `clients_ca_cert_file` automatically.
    pub(crate) generated_ca_cert: Option<PathBuf>,
    /// Populated when self-signed certs were generated; clients need the CA
    /// cert to authenticate the server.
    pub(crate) generated_client_cert: Option<PathBuf>,
    /// Private key matching `generated_client_cert`; the client needs both to
    /// authenticate via mTLS. Populated together with `generated_client_cert`.
    pub(crate) generated_client_key: Option<PathBuf>,
}

pub(crate) fn configure_tls() -> KResult<TlsWizardResult> {
    let theme = ColorfulTheme::default();

    let enable_tls: bool = Confirm::with_theme(&theme)
        .with_prompt("Enable TLS?")
        .default(true)
        .interact()
        .prompt_err()?;

    if !enable_tls {
        return Ok(TlsWizardResult {
            tls: TlsConfig::default(),
            generated_ca_cert: None,
            generated_client_cert: None,
            generated_client_key: None,
        });
    }

    let generate_certs: bool = Confirm::with_theme(&theme)
        .with_prompt(
            "Generate self-signed certificates (CA → server + client)? \
             (Answer 'no' to provide your own paths)",
        )
        .default(true)
        .interact()
        .prompt_err()?;

    if generate_certs {
        #[cfg(not(target_os = "windows"))]
        let default_certs_dir = "/etc/cosmian".to_owned();
        #[cfg(target_os = "windows")]
        let default_certs_dir = std::env::var("LOCALAPPDATA").map_or_else(
            |_| String::from("C:\\ProgramData\\cosmian\\certs"),
            |localappdata| format!("{localappdata}\\Cosmian KMS Server\\certs"),
        );

        let certs_dir: String = Input::with_theme(&theme)
            .with_prompt("Directory to write certificate files")
            .default(default_certs_dir)
            .interact_text()
            .prompt_err()?;

        let ca_cn: String = Input::with_theme(&theme)
            .with_prompt("CA Common Name (CN)")
            .default("Cosmian KMS CA".to_owned())
            .interact_text()
            .prompt_err()?;

        let server_cn: String = Input::with_theme(&theme)
            .with_prompt("Server certificate Common Name (CN)")
            .default("Cosmian KMS Server".to_owned())
            .interact_text()
            .prompt_err()?;

        let client_cn: String = Input::with_theme(&theme)
            .with_prompt("Client certificate Common Name (CN)")
            .default("Cosmian KMS Client".to_owned())
            .interact_text()
            .prompt_err()?;

        let ca_validity_days: u32 = Input::with_theme(&theme)
            .with_prompt("CA certificate validity (days)")
            .default(3650_u32)
            .interact_text()
            .prompt_err()?;

        let server_validity_days: u32 = Input::with_theme(&theme)
            .with_prompt("Server certificate validity (days)")
            .default(365_u32)
            .interact_text()
            .prompt_err()?;

        let client_validity_days: u32 = Input::with_theme(&theme)
            .with_prompt("Client certificate validity (days)")
            .default(365_u32)
            .interact_text()
            .prompt_err()?;

        let opts = CertGenOptions {
            output_dir: PathBuf::from(&certs_dir),
            ca_cn,
            server_cn,
            client_cn,
            ca_validity_days,
            server_validity_days,
            client_validity_days,
        };

        writeln!(std::io::stdout().lock(), "  Generating self-signed PKI…")?;
        let paths = generate_self_signed_pki(&opts)?;

        let cipher_suites = prompt_cipher_suites(&theme)?;
        let groups = prompt_tls_groups(&theme)?;

        let enable_mtls: bool = Confirm::with_theme(&theme)
            .with_prompt(
                "Enable mutual TLS (mTLS)? \
                 (clients must present a certificate to authenticate)",
            )
            .default(false)
            .interact()
            .prompt_err()?;

        return Ok(TlsWizardResult {
            tls: TlsConfig {
                tls_cert_file: Some(paths.server_cert),
                tls_key_file: Some(paths.server_key),
                tls_chain_file: None,
                clients_ca_cert_file: if enable_mtls {
                    Some(paths.ca_cert.clone())
                } else {
                    None
                },
                clients_crl_dir: None,
                tls_cipher_suites: cipher_suites,
                tls_groups: groups,
                #[cfg(feature = "non-fips")]
                tls_p12_file: None,
                #[cfg(feature = "non-fips")]
                tls_p12_password: None,
            },
            generated_ca_cert: Some(paths.ca_cert),
            generated_client_cert: if enable_mtls {
                Some(paths.client_cert)
            } else {
                None
            },
            generated_client_key: if enable_mtls {
                Some(paths.client_key)
            } else {
                None
            },
        });
    }

    // Manual path entry
    #[cfg(feature = "non-fips")]
    {
        let use_p12: bool = Confirm::with_theme(&theme)
            .with_prompt("Use a PKCS#12 (.p12) file instead of separate PEM files?")
            .default(false)
            .interact()
            .prompt_err()?;

        if use_p12 {
            let p12_path: String = Input::with_theme(&theme)
                .with_prompt("Path to PKCS#12 file")
                .interact_text()
                .prompt_err()?;

            let p12_password: String = dialoguer::Password::with_theme(&theme)
                .with_prompt("PKCS#12 password")
                .interact()
                .prompt_err()?;

            let ca_cert: String = Input::with_theme(&theme)
                .with_prompt("Clients CA certificate file (for mTLS, leave blank to skip)")
                .allow_empty(true)
                .interact_text()
                .prompt_err()?;

            let clients_crl_dir = prompt_clients_crl_dir(&theme, !ca_cert.trim().is_empty())?;
            let cipher_suites = prompt_cipher_suites(&theme)?;
            let groups = prompt_tls_groups(&theme)?;

            return Ok(TlsWizardResult {
                tls: TlsConfig {
                    tls_p12_file: Some(PathBuf::from(p12_path)),
                    tls_p12_password: Some(p12_password),
                    tls_cert_file: None,
                    tls_key_file: None,
                    tls_chain_file: None,
                    clients_ca_cert_file: if ca_cert.trim().is_empty() {
                        None
                    } else {
                        Some(PathBuf::from(ca_cert))
                    },
                    clients_crl_dir,
                    tls_cipher_suites: cipher_suites,
                    tls_groups: groups,
                },
                generated_ca_cert: None,
                generated_client_cert: None,
                generated_client_key: None,
            });
        }
    }

    // PEM manual entry
    let cert_file: String = Input::with_theme(&theme)
        .with_prompt("Path to server certificate PEM file (--tls-cert-file)")
        .interact_text()
        .prompt_err()?;

    let key_file: String = Input::with_theme(&theme)
        .with_prompt("Path to server private key PEM file (--tls-key-file)")
        .interact_text()
        .prompt_err()?;

    let chain_file: String = Input::with_theme(&theme)
        .with_prompt("Path to certificate chain PEM file (optional, leave blank to skip)")
        .allow_empty(true)
        .interact_text()
        .prompt_err()?;

    let ca_cert_file: String = Input::with_theme(&theme)
        .with_prompt("Clients CA certificate file for mTLS (optional, leave blank to skip)")
        .allow_empty(true)
        .interact_text()
        .prompt_err()?;

    let clients_crl_dir = prompt_clients_crl_dir(&theme, !ca_cert_file.trim().is_empty())?;
    let cipher_suites = prompt_cipher_suites(&theme)?;
    let groups = prompt_tls_groups(&theme)?;

    Ok(TlsWizardResult {
        tls: TlsConfig {
            tls_cert_file: Some(PathBuf::from(cert_file)),
            tls_key_file: Some(PathBuf::from(key_file)),
            tls_chain_file: if chain_file.trim().is_empty() {
                None
            } else {
                Some(PathBuf::from(chain_file))
            },
            clients_ca_cert_file: if ca_cert_file.trim().is_empty() {
                None
            } else {
                Some(PathBuf::from(ca_cert_file))
            },
            clients_crl_dir,
            tls_cipher_suites: cipher_suites,
            tls_groups: groups,
            #[cfg(feature = "non-fips")]
            tls_p12_file: None,
            #[cfg(feature = "non-fips")]
            tls_p12_password: None,
        },
        generated_ca_cert: None,
        generated_client_cert: None,
        generated_client_key: None,
    })
}

fn prompt_tls_groups(theme: &ColorfulTheme) -> KResult<Option<String>> {
    let groups: String = Input::with_theme(theme)
        .with_prompt(
            "TLS key-exchange groups (colon-separated, e.g. X25519MLKEM768:SecP256r1MLKEM768, leave blank for OpenSSL defaults)",
        )
        .allow_empty(true)
        .interact_text()
        .prompt_err()?;
    Ok(if groups.trim().is_empty() {
        None
    } else {
        Some(groups)
    })
}

fn prompt_cipher_suites(theme: &ColorfulTheme) -> KResult<Option<String>> {
    let cipher_suites: String = Input::with_theme(theme)
        .with_prompt("TLS cipher suites (colon-separated OpenSSL string, leave blank for defaults)")
        .allow_empty(true)
        .interact_text()
        .prompt_err()?;
    Ok(if cipher_suites.trim().is_empty() {
        None
    } else {
        Some(cipher_suites)
    })
}

/// Optional CRL directory (hashed, `openssl rehash`) revoking mTLS client certificates;
/// only asked when a clients CA certificate is configured.
fn prompt_clients_crl_dir(theme: &ColorfulTheme, has_clients_ca: bool) -> KResult<Option<PathBuf>> {
    if !has_clients_ca {
        return Ok(None);
    }
    let dir: String = Input::with_theme(theme)
        .with_prompt(
            "Directory of client certificate CRLs, in `openssl rehash` format \
             (optional, leave blank to skip)",
        )
        .allow_empty(true)
        .interact_text()
        .prompt_err()?;
    Ok(if dir.trim().is_empty() {
        None
    } else {
        Some(PathBuf::from(dir))
    })
}
