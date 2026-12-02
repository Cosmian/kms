//! `HashiCorp` Vault KV-v2 backend.

use std::collections::HashMap;

use serde::Deserialize;

use super::{
    SecretBackend, SecretBackendError, SecretResult, VaultBackendConfig,
    common::{http_json, parse_uri, require_non_empty, resolve_async},
};

/// The part of the KV-v2 read response that is read: `data.data` holds the secret fields
/// (it is `null` for a deleted version).
#[derive(Deserialize)]
struct KvV2Response {
    data: Option<KvV2Data>,
}

#[derive(Deserialize)]
struct KvV2Data {
    data: Option<HashMap<String, serde_json::Value>>,
}

pub(super) struct VaultBackend {
    addr: String,
    token: String,
}

impl VaultBackend {
    pub(super) fn new(cfg: &VaultBackendConfig) -> Self {
        Self {
            addr: cfg.vault_addr.clone(),
            token: cfg.vault_token.clone(),
        }
    }
}

impl SecretBackend for VaultBackend {
    fn resolve(&self, uri: &str) -> SecretResult<String> {
        require_non_empty(&self.token, "VAULT_TOKEN", "vault")?;

        let (first, remainder) = parse_uri(uri, "vault", "secret://<mount>/<path>[#<field>]")?;
        let (path_part, field) = format!("{first}/{remainder}").split_once('#').map_or_else(
            || (format!("{first}/{remainder}"), "value".to_owned()),
            |(p, f)| (p.to_owned(), f.to_owned()),
        );
        let (mount, secret_path) = path_part.split_once('/').ok_or_else(|| {
            SecretBackendError(format!("vault URI must have mount/path, got: {uri}"))
        })?;
        let url = format!(
            "{}/v1/{mount}/data/{secret_path}",
            self.addr.trim_end_matches('/')
        );
        let token = self.token.clone();
        let uri_owned = uri.to_owned();

        resolve_async(async move {
            let response: KvV2Response = http_json(
                reqwest::Client::new()
                    .get(&url)
                    .header("X-Vault-Token", &token),
                &uri_owned,
                "Vault",
            )
            .await?;

            response
                .data
                .and_then(|d| d.data)
                .and_then(|fields| {
                    fields
                        .get(&field)
                        .and_then(serde_json::Value::as_str)
                        .map(str::to_owned)
                })
                .ok_or_else(|| {
                    SecretBackendError(format!(
                        "Field '{field}' not found in Vault secret at {uri_owned}"
                    ))
                })
        })
    }
}
