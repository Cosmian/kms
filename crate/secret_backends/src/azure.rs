//! Azure Key Vault backend.

use serde::Deserialize;
use zeroize::Zeroizing;

use super::{
    AzureKvBackendConfig, SecretBackend, SecretBackendError, SecretResult,
    common::{http_json, http_json_auth, parse_uri, require_non_empty, resolve_async},
};

/// The part of the Azure AD token response that is read.
#[derive(Deserialize)]
struct TokenResponse {
    access_token: Option<String>,
}

/// The part of the Key Vault secret response that is read.
#[derive(Deserialize)]
struct SecretResponse {
    value: Option<String>,
}

pub(super) struct AzureKvBackend {
    tenant_id: String,
    client_id: String,
    client_secret: Zeroizing<String>,
}

impl AzureKvBackend {
    pub(super) fn new(cfg: &AzureKvBackendConfig) -> Self {
        Self {
            tenant_id: cfg.azure_tenant_id.clone(),
            client_id: cfg.azure_client_id.clone(),
            client_secret: cfg.azure_client_secret.to_zeroizing(),
        }
    }

    /// Obtain an `OAuth2` access token from Azure AD using client credentials.
    async fn acquire_token(&self, uri: &str) -> SecretResult<String> {
        let token_url = format!(
            "https://login.microsoftonline.com/{}/oauth2/v2.0/token",
            self.tenant_id
        );
        let response: TokenResponse = http_json_auth(
            reqwest::Client::new().post(&token_url).form(&[
                ("grant_type", "client_credentials"),
                ("client_id", self.client_id.as_str()),
                ("client_secret", self.client_secret.as_str()),
                ("scope", "https://vault.azure.net/.default"),
            ]),
            uri,
            "Azure AD",
        )
        .await?;

        response
            .access_token
            .ok_or_else(|| SecretBackendError("No access_token in Azure AD response".to_owned()))
    }
}

impl SecretBackend for AzureKvBackend {
    fn resolve(&self, uri: &str) -> SecretResult<String> {
        require_non_empty(&self.tenant_id, "AZURE_TENANT_ID", "azure-kv")?;
        require_non_empty(&self.client_id, "AZURE_CLIENT_ID", "azure-kv")?;
        require_non_empty(
            self.client_secret.as_str(),
            "AZURE_CLIENT_SECRET",
            "azure-kv",
        )?;

        let (vault_name, secret_path) =
            parse_uri(uri, "azure-kv", "secret://<vault>/secrets/<name>")?;
        let kv_url = format!("https://{vault_name}.vault.azure.net/{secret_path}?api-version=7.4");
        let uri_owned = uri.to_owned();
        // Clone self for the 'static async block
        let backend = Self {
            tenant_id: self.tenant_id.clone(),
            client_id: self.client_id.clone(),
            client_secret: self.client_secret.clone(),
        };

        resolve_async(async move {
            let token = backend.acquire_token(&uri_owned).await?;

            let response: SecretResponse = http_json(
                reqwest::Client::new().get(&kv_url).bearer_auth(&token),
                &uri_owned,
                "Azure KV",
            )
            .await?;

            response.value.ok_or_else(|| {
                SecretBackendError(format!(
                    "Field 'value' not found in Azure KV secret at {uri_owned}"
                ))
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{SecretResponse, TokenResponse};

    /// Azure AD client-credentials token response.
    #[test]
    fn token_response_exposes_access_token() {
        let body = r#"{"token_type":"Bearer","expires_in":3599,"ext_expires_in":3599,"access_token":"tok"}"#;
        let response: TokenResponse = serde_json::from_str(body).unwrap();
        assert_eq!(response.access_token.as_deref(), Some("tok"));
    }

    /// Key Vault `GET /secrets/{name}` response (REST API reference).
    #[test]
    fn secret_response_exposes_value() {
        let body = r#"{"value":"s3cr3t","id":"https://v.vault.azure.net/secrets/db/abc",
            "attributes":{"enabled":true,"created":1493938410,"updated":1493938410}}"#;
        let response: SecretResponse = serde_json::from_str(body).unwrap();
        assert_eq!(response.value.as_deref(), Some("s3cr3t"));
    }
}
