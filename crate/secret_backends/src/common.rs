//! Shared helper functions for all secret backends.

#[cfg(any(
    feature = "aws-ssm",
    feature = "azure-key-vault",
    feature = "vault-kv2"
))]
use serde::de::DeserializeOwned;

use crate::{SecretBackendError, SecretResult};

/// Run an async future on a dedicated thread with a fresh single-threaded
/// tokio runtime. Required because config loading runs before the main runtime.
pub(super) fn resolve_async<F>(future: F) -> SecretResult<String>
where
    F: Future<Output = SecretResult<String>> + Send + 'static,
{
    std::thread::spawn(move || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| SecretBackendError(format!("tokio runtime: {e}")))?
            .block_on(future)
    })
    .join()
    .map_err(|e| SecretBackendError(format!("Secret resolution thread panicked: {e:?}")))?
}

/// Strip the `secret://` prefix and split at the first `/`.
/// Returns `(first_segment, remainder)`.
pub(super) fn parse_uri<'a>(
    uri: &'a str,
    backend_name: &str,
    format_hint: &str,
) -> SecretResult<(&'a str, &'a str)> {
    let rest = uri
        .strip_prefix("secret://")
        .ok_or_else(|| SecretBackendError(format!("Invalid secret URI: {uri}")))?;
    let slash = rest.find('/').ok_or_else(|| {
        SecretBackendError(format!(
            "{backend_name} URI must be {format_hint}, got: {uri}"
        ))
    })?;
    Ok((&rest[..slash], &rest[slash + 1..]))
}

/// Check that a required credential is non-empty.
#[cfg(any(
    feature = "aws-ssm",
    feature = "azure-key-vault",
    feature = "vault-kv2"
))]
pub(super) fn require_non_empty(value: &str, name: &str, backend: &str) -> SecretResult<()> {
    if value.is_empty() {
        return Err(SecretBackendError(format!(
            "{name} is not set; required for {backend} secret backend"
        )));
    }
    Ok(())
}

/// Send an HTTP request and return the JSON body deserialized as `T`,
/// or a descriptive error including the URI and backend name.
#[cfg(any(
    feature = "aws-ssm",
    feature = "azure-key-vault",
    feature = "vault-kv2"
))]
pub(super) async fn http_json<T: DeserializeOwned>(
    req: reqwest::RequestBuilder,
    uri: &str,
    backend: &str,
) -> SecretResult<T> {
    let resp = req
        .send()
        .await
        .map_err(|e| SecretBackendError(format!("{backend} request failed for {uri}: {e}")))?;
    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        return Err(SecretBackendError(format!(
            "{backend} returned HTTP {status} for {uri}: {body}"
        )));
    }
    resp.json()
        .await
        .map_err(|e| SecretBackendError(format!("{backend} response parse error for {uri}: {e}")))
}
