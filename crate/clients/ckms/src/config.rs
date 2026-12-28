use std::{
    fs,
    io::Write as _,
    path::{Path, PathBuf},
};

use clap::Parser;
use cosmian_config_utils::{ConfigUtils, location};
use cosmian_kms_cli_actions::reexport::{
    cosmian_kmip::SensitiveString,
    cosmian_kms_client::{KmsClientConfig, restrict_to_owner},
};
use cosmian_kms_secret_backends::{
    AwsSsmBackendConfig, AzureKvBackendConfig, CosmianKmsSecretConfig, SecretBackendConfig,
    SecretBackendKind, SystemdCredsBackendConfig, VaultBackendConfig, resolve_config,
};
use cosmian_logger::debug;
use serde::{Deserialize, Serialize};

use crate::error::CosmianError;

struct ZeroizingTomlValue(toml::Value);

impl ZeroizingTomlValue {
    fn zeroize(&mut self) {
        zeroize_toml_value(&mut self.0);
    }
}

impl Drop for ZeroizingTomlValue {
    fn drop(&mut self) {
        self.zeroize();
    }
}

fn zeroize_toml_value(value: &mut toml::Value) {
    match value {
        toml::Value::String(value) => drop(SensitiveString::new(std::mem::take(value))),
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

/// Selects the backend that resolves `secret://` values of `ckms.toml`.
pub const CKMS_SECRET_BACKEND_ENV: &str = "CKMS_SECRET_BACKEND";

pub const CKMS_CONF_ENV: &str = "CKMS_CONF";
pub(crate) const CKMS_CONF_DEFAULT_SYSTEM_PATH: &str = "/etc/cosmian/ckms.toml";
pub(crate) const CKMS_CONF_PATH: &str = ".cosmian/ckms.toml";

#[derive(Serialize, Deserialize, Eq, PartialEq, Debug, Clone, Default)]
pub struct ClientConfig {
    #[serde(flatten)]
    pub kms_config: KmsClientConfig,
}

impl ClientConfig {
    /// Load the default location of the configuration file.
    ///
    /// # Errors
    /// Return an error if the configuration file is not found or if the file is
    /// not a valid toml file.
    pub fn location(conf: Option<PathBuf>) -> Result<PathBuf, CosmianError> {
        Ok(location(
            conf,
            CKMS_CONF_ENV,
            CKMS_CONF_PATH,
            CKMS_CONF_DEFAULT_SYSTEM_PATH,
        )?)
    }

    /// Load the configuration from a toml file.
    /// # Errors
    /// Return an error if the configuration file is not found or if the file is
    /// not a valid toml file.
    pub fn load(conf_path: Option<PathBuf>) -> Result<Self, CosmianError> {
        let conf_path_buf = Self::location(conf_path)?;
        debug!("Loading configuration from: {conf_path_buf:?}");

        Ok(Self::from_toml(conf_path_buf.to_str().ok_or_else(
            || {
                CosmianError::Default(
                    "Unable to convert the configuration path to a string".to_owned(),
                )
            },
        )?)?)
    }

    /// Save the configuration to a toml file.
    ///
    /// # Errors
    /// Return an error if the configuration file is not found or if the file is
    /// not a valid toml file.
    pub fn save(&self, conf_path: Option<PathBuf>) -> Result<(), CosmianError> {
        let conf_path_buf = Self::location(conf_path)?;
        writeln!(
            std::io::stdout().lock(),
            "Saving configuration to: {}",
            conf_path_buf.display()
        )?;
        self.save_to(&conf_path_buf)
    }

    /// Write the configuration to `path`, readable by its owner only (0600 on Unix).
    ///
    /// The TOML is written to an owner-only temporary file next to `path`, then renamed over it:
    /// the file is never truncated, left empty or briefly readable by others, and the previous
    /// content survives any failure.
    ///
    /// # Errors
    /// Return an error if the configuration cannot be serialized or written.
    pub(crate) fn save_to(&self, path: &Path) -> Result<(), CosmianError> {
        let mut tmp_name = path
            .file_name()
            .map(std::ffi::OsString::from)
            .ok_or_else(|| {
                CosmianError::Default(format!("Invalid configuration path: {}", path.display()))
            })?;
        tmp_name.push(format!(".{}.tmp", std::process::id()));
        let tmp = path.with_file_name(tmp_name);
        let tmp_str = tmp.to_str().ok_or_else(|| {
            CosmianError::Default("Unable to convert the configuration path to a string".to_owned())
        })?;
        // `to_toml` truncates in place, so the temporary file keeps this owner-only mode;
        // `create_new` refuses a file or symlink planted at the temporary path after the removal
        // of a leftover of an interrupted save.
        drop(fs::remove_file(&tmp));
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        restrict_to_owner(&mut options, true);
        drop(options.open(&tmp).map_err(|e| {
            CosmianError::Default(format!(
                "Unable to create the temporary configuration file {}: {e}",
                tmp.display()
            ))
        })?);
        let written = self
            .to_toml(tmp_str)
            .map_err(CosmianError::from)
            .and_then(|()| {
                fs::rename(&tmp, path).map_err(|e| {
                    CosmianError::Default(format!(
                        "Unable to replace the configuration file {}: {e}",
                        path.display()
                    ))
                })
            });
        if written.is_err() {
            drop(fs::remove_file(&tmp));
        }
        written
    }

    /// Return a copy of this configuration where every `secret://` string is replaced by the
    /// value fetched from the backend selected with the `CKMS_SECRET_BACKEND` environment
    /// variable (credentials come from the same env vars as the server: `VAULT_ADDR`,
    /// `VAULT_TOKEN`, `AWS_*`, `AZURE_*`, `COSMIAN_KMS_SECRET_TOKEN`, `CREDENTIALS_DIRECTORY`, ...).
    /// Without a selected backend the configuration is returned unchanged.
    ///
    /// # Errors
    /// Return an error if the environment is invalid or a secret cannot be fetched.
    pub fn resolve_secrets(&self) -> Result<Self, CosmianError> {
        let env = ClientSecretEnv::try_parse_from(["ckms"])
            .map_err(|e| CosmianError::Configuration(e.to_string()))?;
        self.resolve_secrets_with(&SecretBackendConfig {
            backend: env.backend,
            vault: env.vault,
            aws: env.aws,
            azure: env.azure,
            cosmian_kms: env.cosmian_kms,
            systemd_creds: env.systemd_creds,
        })
    }

    /// Same as [`Self::resolve_secrets`] with explicit backend settings.
    ///
    /// # Errors
    /// Return an error if a secret cannot be fetched or the resolved TOML is not a valid config.
    pub fn resolve_secrets_with(
        &self,
        backends: &SecretBackendConfig,
    ) -> Result<Self, CosmianError> {
        if backends.backend.is_none() {
            return Ok(self.clone());
        }
        let mut value =
            ZeroizingTomlValue(toml::Value::try_from(self).map_err(|e| {
                CosmianError::Configuration(format!("Cannot serialize config: {e}"))
            })?);
        resolve_config(&mut value.0, backends)
            .map_err(|e| CosmianError::Configuration(e.to_string()))?;
        let serialized = toml::to_string(&value.0).map_err(|e| {
            CosmianError::Configuration(format!("Cannot serialize resolved config: {e}"))
        })?;
        let serialized = SensitiveString::new(serialized);
        value.zeroize();
        toml::from_str(serialized.as_str()).map_err(|e| {
            CosmianError::Configuration(format!("Invalid config after secret resolution: {e}"))
        })
    }
}

/// Environment-only parser for the secret backend settings of the client.
#[derive(Parser)]
struct ClientSecretEnv {
    #[clap(long, env = CKMS_SECRET_BACKEND_ENV, value_enum)]
    backend: Option<SecretBackendKind>,
    #[command(flatten)]
    vault: VaultBackendConfig,
    #[command(flatten)]
    aws: AwsSsmBackendConfig,
    #[command(flatten)]
    azure: AzureKvBackendConfig,
    #[command(flatten)]
    cosmian_kms: CosmianKmsSecretConfig,
    #[command(flatten)]
    systemd_creds: SystemdCredsBackendConfig,
}

impl ConfigUtils for ClientConfig {}

#[cfg(test)]
mod tests {
    use std::{env, fs, path::PathBuf};

    use cosmian_config_utils::{ConfigUtils, get_default_conf_path};
    use cosmian_logger::log_init;

    use super::{ClientConfig, SensitiveString, ZeroizingTomlValue};
    use crate::config::{CKMS_CONF_ENV, CKMS_CONF_PATH};

    #[test]
    fn test_toml_roundtrip() {
        let config = ClientConfig::default();
        let tmp_path = std::env::temp_dir().join("ckms_roundtrip_test.toml");
        let tmp_str = tmp_path.to_str().expect("valid path");
        // Write the config to TOML
        config
            .to_toml(tmp_str)
            .expect("Failed to serialize ClientConfig to TOML");
        // Read back the TOML content
        let toml_str = std::fs::read_to_string(tmp_str).expect("Failed to read TOML file");
        println!("Serialized ClientConfig (default):\n{toml_str}");
        assert!(!toml_str.is_empty(), "Serialized TOML should not be empty");
        assert!(
            toml_str.contains("http_config"),
            "Serialized TOML should contain http_config section"
        );
        // Also check that we can deserialize it back
        let restored =
            ClientConfig::from_toml(tmp_str).expect("Failed to deserialize ClientConfig from TOML");
        assert_eq!(config, restored, "Round-trip should preserve the config");
        drop(std::fs::remove_file(tmp_str));
    }

    #[test]
    fn test_toml_roundtrip_with_cert_auth() {
        use cosmian_kms_cli_actions::reexport::cosmian_kms_client::{
            KmsClientConfig, reexport::cosmian_http_client::HttpClientConfig,
        };

        // Simulate a cert-auth config like the test server would create
        let http_config = HttpClientConfig {
            server_url: "https://localhost:9999".to_owned(),
            accept_invalid_certs: true,
            tls_client_pkcs12_path: Some("/path/to/owner.client.p12".to_owned()),
            tls_client_pkcs12_password: Some("password".to_owned()),
            ..HttpClientConfig::default()
        };
        let config = ClientConfig {
            kms_config: KmsClientConfig {
                http_config,
                print_json: Some(false),
                ..KmsClientConfig::default()
            },
        };
        let tmp_path = std::env::temp_dir().join("ckms_roundtrip_cert_auth_test.toml");
        let tmp_str = tmp_path.to_str().expect("valid path");
        // Write the config to TOML
        config
            .to_toml(tmp_str)
            .expect("Failed to serialize cert-auth ClientConfig to TOML");
        // Read back the TOML content
        let toml_str = std::fs::read_to_string(tmp_str).expect("Failed to read TOML file");
        println!("Serialized ClientConfig (cert auth):\n{toml_str}");
        assert!(!toml_str.is_empty(), "Serialized TOML should not be empty");
        assert!(
            toml_str.contains("http_config"),
            "Serialized TOML should contain http_config section"
        );
        assert!(
            toml_str.contains("https://localhost:9999"),
            "Serialized TOML should contain server URL"
        );
        // Also check that we can deserialize it back
        let restored = ClientConfig::from_toml(tmp_str)
            .expect("Failed to deserialize cert-auth ClientConfig from TOML");
        assert_eq!(
            config, restored,
            "Round-trip should preserve the cert-auth config"
        );
        drop(std::fs::remove_file(tmp_str));
    }

    #[expect(unsafe_code, reason = "std::env::set_var is unsafe in edition 2024")]
    #[test]
    pub(crate) fn test_load() {
        log_init(None);
        // valid conf
        unsafe {
            env::set_var(CKMS_CONF_ENV, "../../../test_configs/client/default.toml");
        }
        ClientConfig::load(None).unwrap();

        // another valid conf
        unsafe {
            env::set_var(CKMS_CONF_ENV, "../../../test_configs/client/partial.toml");
        }
        ClientConfig::load(None).unwrap();

        // Default conf file
        unsafe {
            env::remove_var(CKMS_CONF_ENV);
        }
        let default_conf = get_default_conf_path(CKMS_CONF_PATH).unwrap();
        drop(fs::remove_file(&default_conf));
        ClientConfig::load(None).unwrap();
        let resolved_conf = ClientConfig::location(None).unwrap();
        assert!(resolved_conf.exists());
        if resolved_conf == default_conf {
            assert!(default_conf.exists());
        }

        // invalid conf
        unsafe {
            env::set_var(CKMS_CONF_ENV, "../../../test_configs/client/bad.toml");
        }
        let e = ClientConfig::load(None).err().unwrap().to_string();
        assert!(e.contains("missing field `server_url`"));

        // with a file
        unsafe {
            env::remove_var(CKMS_CONF_ENV);
        }
        let conf_path = ClientConfig::location(Some(PathBuf::from(
            "../../../test_configs/client/default.toml",
        )))
        .unwrap();

        ClientConfig::from_toml(conf_path.to_str().unwrap()).unwrap();
    }

    /// An unknown key in the client TOML config must be rejected.
    #[test]
    fn unknown_key_in_client_toml_is_rejected() {
        use cosmian_config_utils::ConfigUtils;
        let bad_toml = "[http_config]\nserver_url = \"http://localhost:9998\"\n\nunknown_option \
                        = true\n";
        let tmp_path = std::env::temp_dir().join("ckms_bad_unknown_key.toml");
        let tmp_str = tmp_path.to_str().expect("valid path");
        std::fs::write(tmp_str, bad_toml).expect("write temp toml");
        let result = ClientConfig::from_toml(tmp_str);
        assert!(
            result.is_err(),
            "unknown key in client config must be rejected"
        );
        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains("unknown_option") || err_msg.contains("unknown field"),
            "error message must identify the unknown key; got: {err_msg}"
        );
        drop(std::fs::remove_file(tmp_str));
    }

    /// An unknown key inside `[http_config]` must be rejected.
    ///
    /// Note: the `toml` v0.8 crate does not propagate the unknown-field name into
    /// the error message for nested struct deserialisation (it reports a generic
    /// "TOML parse error at line N, column M" instead of naming the offending key).
    /// The important guarantee is that the load is rejected — not the exact message.
    #[test]
    fn unknown_key_in_http_config_is_rejected() {
        use cosmian_config_utils::ConfigUtils;
        let bad_toml =
            "[http_config]\nserver_url = \"http://localhost:9998\"\ntypo_url = \"wrong\"\n";
        let tmp_path = std::env::temp_dir().join("ckms_bad_nested_key.toml");
        let tmp_str = tmp_path.to_str().expect("valid path");
        std::fs::write(tmp_str, bad_toml).expect("write temp toml");
        let result = ClientConfig::from_toml(tmp_str);
        assert!(
            result.is_err(),
            "unknown key in [http_config] must be rejected"
        );
        drop(std::fs::remove_file(tmp_str));
    }

    #[test]
    fn resolve_secrets_without_backend_is_identity() {
        use cosmian_kms_secret_backends::SecretBackendConfig;

        let mut config = ClientConfig::default();
        config.kms_config.http_config.access_token = Some("secret://secret/kms/token".to_owned());
        let resolved = config
            .resolve_secrets_with(&SecretBackendConfig::default())
            .expect("resolve");
        assert_eq!(resolved, config);
    }

    #[test]
    fn resolve_secrets_with_vault_backend() {
        use std::{
            io::{Read as _, Write as _},
            net::TcpListener,
        };

        use cosmian_kms_secret_backends::{
            SecretBackendConfig, SecretBackendKind, VaultBackendConfig,
        };

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let vault_addr = format!("http://{}", listener.local_addr().expect("local addr"));
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut buf = [0_u8; 4096];
            let read = stream.read(&mut buf).expect("read");
            let body = r#"{"data":{"data":{"value":"resolved-token"}}}"#;
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
                 Connection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(response.as_bytes()).expect("write");
            String::from_utf8_lossy(&buf[..read]).into_owned()
        });

        let mut config = ClientConfig::default();
        config.kms_config.http_config.access_token = Some("secret://secret/kms/token".to_owned());
        let backends = SecretBackendConfig {
            backend: Some(SecretBackendKind::Vault),
            vault: VaultBackendConfig {
                vault_addr,
                vault_token: SensitiveString::from("t"),
            },
            ..SecretBackendConfig::default()
        };

        let resolved = config.resolve_secrets_with(&backends).expect("resolve");
        assert_eq!(
            resolved.kms_config.http_config.access_token.as_deref(),
            Some("resolved-token")
        );
        // the source configuration keeps its reference
        assert_eq!(
            config.kms_config.http_config.access_token.as_deref(),
            Some("secret://secret/kms/token")
        );
        let request = server.join().expect("mock server");
        assert!(
            request.starts_with("GET /v1/secret/data/kms/token "),
            "{request}"
        );
        assert!(
            request.to_ascii_lowercase().contains("x-vault-token: t"),
            "{request}"
        );
    }

    #[test]
    fn zeroizing_toml_value_clears_nested_strings() {
        let mut value = ZeroizingTomlValue(
            toml::from_str(
                r#"token = "secret-token"
nested = [{ password = "secret-password" }]"#,
            )
            .expect("valid TOML"),
        );

        value.zeroize();

        assert_eq!(value.0["token"].as_str(), Some(""));
        assert_eq!(value.0["nested"][0]["password"].as_str(), Some(""));
    }

    #[cfg(unix)]
    #[test]
    fn test_save_to_is_owner_only_and_leaves_no_temp_file() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ckms.toml");
        fs::write(&path, "old").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();

        let config = ClientConfig::default();
        config.save_to(&path).unwrap();

        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            ClientConfig::from_toml(path.to_str().unwrap()).unwrap(),
            config
        );
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn test_save_to_failure_keeps_target_and_removes_temp_file() {
        let dir = tempfile::tempdir().unwrap();
        // a directory cannot be replaced by a file: the rename fails
        let path = dir.path().join("ckms.toml");
        fs::create_dir(&path).unwrap();

        assert!(ClientConfig::default().save_to(&path).is_err());
        assert!(path.is_dir());
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }
}
