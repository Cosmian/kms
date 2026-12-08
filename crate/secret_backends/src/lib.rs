//! Secret URI backends — Clap credential structs, resolution logic, and
//! per-backend implementations.
//!
//! The TOML walker replaces every `secret://` value using the selected backend.
//! Credentials are passed via `SecretBackendConfig` (populated by clap/env).
//! Zero `std::env::var` calls in production code.

mod aws;
mod azure;
mod common;
mod cosmian_kms;
mod systemd_creds;
mod vault;

use clap::{Args, ValueEnum, builder::TypedValueParser};
use cosmian_kmip::SensitiveString;

/// Error raised while resolving a `secret://` URI.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct SecretBackendError(pub String);

/// Result type of the secret backends.
pub type SecretResult<T> = Result<T, SecretBackendError>;

// ─── Clap structs ───────────────────────────────────────────────────────────

/// Selects which backend resolves `secret://` URIs in the KMS config file.
///
/// Pass via `--secret-backend <KIND>` or the `KMS_SECRET_BACKEND` env var.
/// The TOML config uses the neutral `secret://` scheme; which backend is
/// actually used is **never** revealed in the config file itself.
#[derive(Clone, Default, ValueEnum, Debug)]
pub enum SecretBackendKind {
    /// `HashiCorp` Vault KV-v2.
    /// Path format: `secret://<mount>/<path>[#<field>]`
    #[default]
    #[value(name = "vault")]
    Vault,
    /// AWS Systems Manager Parameter Store.
    /// Path format: `secret://<region>/<parameter-name>`
    #[value(name = "aws-ssm")]
    AwsSsm,
    /// Azure Key Vault.
    /// Path format: `secret://<vault-name>/secrets/<name>[/<version>]`
    #[value(name = "azure-kv")]
    AzureKv,
    /// Another Cosmian KMS server (KMIP Get).
    /// Path format: `secret://<host>[:<port>]/<object-id>`
    #[value(name = "cosmian-kms")]
    CosmianKms,
    /// systemd credentials (`LoadCredentialEncrypted=`, optionally sealed to the TPM2).
    /// Path format: `secret://<credential-name>`
    #[value(name = "systemd-creds")]
    SystemdCreds,
}

/// Credentials for the `HashiCorp` Vault KV-v2 backend.
#[derive(Args, Clone, Default)]
pub struct VaultBackendConfig {
    #[clap(long, env = "VAULT_ADDR", default_value = "http://127.0.0.1:8200")]
    pub vault_addr: String,
    #[clap(
        long,
        env = "VAULT_TOKEN",
        default_value = "",
        value_parser = clap::builder::StringValueParser::new().map(SensitiveString::from)
    )]
    pub vault_token: SensitiveString,
}

/// Credentials for the AWS Systems Manager Parameter Store backend.
#[derive(Args, Clone, Default)]
pub struct AwsSsmBackendConfig {
    #[clap(
        long,
        env = "AWS_ACCESS_KEY_ID",
        default_value = "",
        value_parser = clap::builder::StringValueParser::new().map(SensitiveString::from)
    )]
    pub aws_access_key_id: SensitiveString,
    #[clap(
        long,
        env = "AWS_SECRET_ACCESS_KEY",
        default_value = "",
        value_parser = clap::builder::StringValueParser::new().map(SensitiveString::from)
    )]
    pub aws_secret_access_key: SensitiveString,
    #[clap(
        long,
        env = "AWS_SESSION_TOKEN",
        value_parser = clap::builder::StringValueParser::new().map(SensitiveString::from)
    )]
    pub aws_session_token: Option<SensitiveString>,
}

/// Credentials for the Azure Key Vault backend.
#[derive(Args, Clone, Default)]
pub struct AzureKvBackendConfig {
    #[clap(long, env = "AZURE_TENANT_ID", default_value = "")]
    pub azure_tenant_id: String,
    #[clap(long, env = "AZURE_CLIENT_ID", default_value = "")]
    pub azure_client_id: String,
    #[clap(
        long,
        env = "AZURE_CLIENT_SECRET",
        default_value = "",
        value_parser = clap::builder::StringValueParser::new().map(SensitiveString::from)
    )]
    pub azure_client_secret: SensitiveString,
}

/// Credentials for the Cosmian KMS secret backend.
#[derive(Args, Clone, Default)]
pub struct CosmianKmsSecretConfig {
    #[clap(
        long,
        env = "COSMIAN_KMS_SECRET_TOKEN",
        value_parser = clap::builder::StringValueParser::new().map(SensitiveString::from)
    )]
    pub cosmian_kms_secret_token: Option<SensitiveString>,
    #[clap(long, env = "COSMIAN_KMS_INSECURE_CERTS")]
    pub cosmian_kms_insecure_certs: bool,
}

/// Location of the credentials decrypted by the service manager.
#[derive(Args, Clone, Default)]
pub struct SystemdCredsBackendConfig {
    /// Directory holding the credentials loaded with `LoadCredential=` or
    /// `LoadCredentialEncrypted=`; systemd sets it for every service that declares one.
    #[clap(long, env = "CREDENTIALS_DIRECTORY")]
    pub credentials_directory: Option<String>,
}

/// Authentication credentials and backend selection for secret URI resolution.
#[derive(Args, Clone, Default)]
pub struct SecretBackendConfig {
    #[clap(long, env = "KMS_SECRET_BACKEND", value_enum)]
    pub backend: Option<SecretBackendKind>,
    #[command(flatten)]
    pub vault: VaultBackendConfig,
    #[command(flatten)]
    pub aws: AwsSsmBackendConfig,
    #[command(flatten)]
    pub azure: AzureKvBackendConfig,
    #[command(flatten)]
    pub cosmian_kms: CosmianKmsSecretConfig,
    #[command(flatten)]
    pub systemd_creds: SystemdCredsBackendConfig,
}

// ─── Trait ──────────────────────────────────────────────────────────────────

/// Each secret backend implements this single method.
pub(crate) trait SecretBackend {
    fn resolve(&self, uri: &str) -> SecretResult<String>;
}

// ─── TOML walker ────────────────────────────────────────────────────────────

/// Replace every TOML string starting with `secret://` using the active backend.
fn resolve_secret_uris(value: &mut toml::Value, backend: &dyn SecretBackend) -> SecretResult<()> {
    match value {
        toml::Value::String(s) => {
            if s.starts_with("secret://") {
                *s = backend.resolve(s)?;
            }
        }
        toml::Value::Table(map) => {
            for (_, v) in map.iter_mut() {
                resolve_secret_uris(v, backend)?;
            }
        }
        toml::Value::Array(arr) => {
            for v in arr {
                resolve_secret_uris(v, backend)?;
            }
        }
        _ => {}
    }
    Ok(())
}

/// Entry point: replace every `secret://` string in `value` using the selected backend.
/// Does nothing when `config.backend` is `None`.
pub fn resolve_config(value: &mut toml::Value, config: &SecretBackendConfig) -> SecretResult<()> {
    match &config.backend {
        None => Ok(()),
        Some(SecretBackendKind::Vault) => {
            resolve_secret_uris(value, &vault::VaultBackend::new(&config.vault))
        }
        Some(SecretBackendKind::AwsSsm) => {
            resolve_secret_uris(value, &aws::AwsSsmBackend::new(&config.aws))
        }
        Some(SecretBackendKind::AzureKv) => {
            resolve_secret_uris(value, &azure::AzureKvBackend::new(&config.azure))
        }
        Some(SecretBackendKind::CosmianKms) => resolve_secret_uris(
            value,
            &cosmian_kms::CosmianKmsBackend::new(&config.cosmian_kms),
        ),
        Some(SecretBackendKind::SystemdCreds) => resolve_secret_uris(
            value,
            &systemd_creds::SystemdCredsBackend::new(&config.systemd_creds),
        ),
    }
}

/// Resolve secret URIs in a KMS server configuration.
///
/// Unlike client configuration, a server configuration cannot use unresolved `secret://`
/// references as literal values because they may be credentials such as HSM PINs.
///
/// # Errors
/// Returns an error if resolution fails or if the server has no selected backend while the
/// configuration still contains a `secret://` reference.
pub fn resolve_server_config(
    value: &mut toml::Value,
    config: &SecretBackendConfig,
) -> SecretResult<()> {
    resolve_config(value, config)?;
    if config.backend.is_none() && has_secret_uri(value) {
        return Err(SecretBackendError(
            "KMS configuration contains an unresolved secret:// reference; select a backend with \
             KMS_SECRET_BACKEND"
                .to_owned(),
        ));
    }
    Ok(())
}

fn has_secret_uri(value: &toml::Value) -> bool {
    match value {
        toml::Value::String(value) => value.starts_with("secret://"),
        toml::Value::Table(table) => table.values().any(has_secret_uri),
        toml::Value::Array(values) => values.iter().any(has_secret_uri),
        _ => false,
    }
}

// ─── Integration tests ──────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    /// Helper: wrap a URI in a minimal TOML table and resolve it.
    fn resolve_single_uri(uri: &str, config: &SecretBackendConfig) -> SecretResult<String> {
        let mut value = toml::Value::Table(toml::map::Map::from_iter([(
            "test_field".to_owned(),
            toml::Value::String(uri.to_owned()),
        )]));
        resolve_config(&mut value, config)?;
        value
            .get("test_field")
            .and_then(toml::Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| SecretBackendError("test_field missing after resolve".to_owned()))
    }

    #[test]
    fn client_resolution_without_backend_preserves_secret_uris() {
        let config = SecretBackendConfig::default();
        let resolved = resolve_single_uri("secret://hsm-pin", &config).expect("resolve URI");
        assert_eq!(resolved, "secret://hsm-pin");
    }

    #[test]
    fn server_resolution_without_backend_rejects_nested_secret_uris() {
        let mut value = toml::Value::Table(toml::map::Map::from_iter([(
            "credentials".to_owned(),
            toml::Value::Array(vec![toml::Value::String("secret://hsm-pin".to_owned())]),
        )]));
        let error = resolve_server_config(&mut value, &SecretBackendConfig::default())
            .expect_err("server must reject unresolved secret references");
        assert!(error.0.contains("KMS_SECRET_BACKEND"), "{error}");
    }

    #[test]
    fn server_resolution_without_secret_uris_succeeds_without_backend() {
        let mut value = toml::Value::String("plain value".to_owned());
        resolve_server_config(&mut value, &SecretBackendConfig::default())
            .expect("server config without secret references");
    }

    #[test]
    #[ignore = "Requires a running HashiCorp Vault and VAULT_ADDR/VAULT_TOKEN env vars"]
    fn test_secret_vault() {
        let uri = std::env::var("KMS_TEST_VAULT_URI")
            .expect("KMS_TEST_VAULT_URI must be set (e.g. vault://secret/kms-ci/db#password)");
        let expected =
            std::env::var("KMS_TEST_VAULT_EXPECTED").expect("KMS_TEST_VAULT_EXPECTED must be set");
        let vault_addr =
            std::env::var("VAULT_ADDR").unwrap_or_else(|_| "http://127.0.0.1:8200".to_owned());
        let vault_token = std::env::var("VAULT_TOKEN").expect("VAULT_TOKEN must be set");

        // The bash script passes URIs as "vault://mount/path#field" but resolve_config
        // expects the neutral "secret://" scheme.
        let secret_uri = uri.replacen("vault://", "secret://", 1);

        let config = SecretBackendConfig {
            backend: Some(SecretBackendKind::Vault),
            vault: VaultBackendConfig {
                vault_addr,
                vault_token: SensitiveString::new(vault_token),
            },
            ..Default::default()
        };

        let resolved = resolve_single_uri(&secret_uri, &config)
            .expect("resolve_config should succeed for vault");
        assert_eq!(resolved, expected, "Vault secret mismatch");
    }

    #[test]
    #[ignore = "Requires AWS credentials and a SSM parameter created by CI"]
    fn test_secret_aws_ssm() {
        let uri = std::env::var("KMS_TEST_AWS_SSM_URI")
            .expect("KMS_TEST_AWS_SSM_URI must be set (e.g. aws-ssm://eu-west-1/kms/ci/test)");
        let expected = std::env::var("KMS_TEST_AWS_SSM_EXPECTED")
            .expect("KMS_TEST_AWS_SSM_EXPECTED must be set");
        let access_key_id =
            std::env::var("AWS_ACCESS_KEY_ID").expect("AWS_ACCESS_KEY_ID must be set");
        let secret_access_key =
            std::env::var("AWS_SECRET_ACCESS_KEY").expect("AWS_SECRET_ACCESS_KEY must be set");
        let session_token = std::env::var("AWS_SESSION_TOKEN").ok();

        // The bash script passes URIs as "aws-ssm://region/param" but resolve_config
        // expects the neutral "secret://" scheme.
        let secret_uri = uri.replacen("aws-ssm://", "secret://", 1);

        let config = SecretBackendConfig {
            backend: Some(SecretBackendKind::AwsSsm),
            aws: AwsSsmBackendConfig {
                aws_access_key_id: SensitiveString::new(access_key_id),
                aws_secret_access_key: SensitiveString::new(secret_access_key),
                aws_session_token: session_token.map(SensitiveString::new),
            },
            ..Default::default()
        };

        let resolved = resolve_single_uri(&secret_uri, &config)
            .expect("resolve_config should succeed for aws-ssm");
        assert_eq!(resolved, expected, "AWS SSM secret mismatch");
    }

    #[test]
    #[ignore = "Requires Azure AD credentials and a Key Vault secret created by CI"]
    fn test_secret_azure_kv() {
        let uri = std::env::var("KMS_TEST_AZURE_KV_URI")
            .expect("KMS_TEST_AZURE_KV_URI must be set (e.g. azure-kv://myvault/secrets/myname)");
        let expected = std::env::var("KMS_TEST_AZURE_KV_EXPECTED")
            .expect("KMS_TEST_AZURE_KV_EXPECTED must be set");
        let tenant_id = std::env::var("AZURE_TENANT_ID").expect("AZURE_TENANT_ID must be set");
        let client_id = std::env::var("AZURE_CLIENT_ID").expect("AZURE_CLIENT_ID must be set");
        let client_secret =
            std::env::var("AZURE_CLIENT_SECRET").expect("AZURE_CLIENT_SECRET must be set");

        // The bash script passes URIs as "azure-kv://vault/secrets/name" but
        // resolve_config expects the neutral "secret://" scheme.
        let secret_uri = uri.replacen("azure-kv://", "secret://", 1);

        let config = SecretBackendConfig {
            backend: Some(SecretBackendKind::AzureKv),
            azure: AzureKvBackendConfig {
                azure_tenant_id: tenant_id,
                azure_client_id: client_id,
                azure_client_secret: SensitiveString::new(client_secret),
            },
            ..Default::default()
        };

        let resolved = resolve_single_uri(&secret_uri, &config)
            .expect("resolve_config should succeed for azure-kv");
        assert_eq!(resolved, expected, "Azure KV secret mismatch");
    }

    #[test]
    #[ignore = "Requires a running Cosmian KMS server with a registered SecretData object"]
    fn test_secret_cosmian_kms() {
        let uri = std::env::var("KMS_TEST_COSMIAN_KMS_URI").expect(
            "KMS_TEST_COSMIAN_KMS_URI must be set (e.g. cosmian-kms://localhost:9998/<id>)",
        );
        let expected = std::env::var("KMS_TEST_COSMIAN_KMS_EXPECTED")
            .expect("KMS_TEST_COSMIAN_KMS_EXPECTED must be set");
        let token = std::env::var("COSMIAN_KMS_SECRET_TOKEN").ok();
        let insecure =
            std::env::var("COSMIAN_KMS_INSECURE_CERTS").is_ok_and(|v| v == "true" || v == "1");

        // The bash script passes URIs as "cosmian-kms://host:port/id" but
        // resolve_config expects the neutral "secret://" scheme.
        let secret_uri = uri.replacen("cosmian-kms://", "secret://", 1);

        let config = SecretBackendConfig {
            backend: Some(SecretBackendKind::CosmianKms),
            cosmian_kms: CosmianKmsSecretConfig {
                cosmian_kms_secret_token: token.map(SensitiveString::new),
                cosmian_kms_insecure_certs: insecure,
            },
            ..Default::default()
        };

        let resolved = resolve_single_uri(&secret_uri, &config)
            .expect("resolve_config should succeed for cosmian-kms");
        assert_eq!(resolved, expected, "Cosmian KMS secret mismatch");
    }
}
