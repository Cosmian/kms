//! Shared helper functions for all secret backends.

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
pub(super) fn require_non_empty(value: &str, name: &str, backend: &str) -> SecretResult<()> {
    if value.is_empty() {
        return Err(SecretBackendError(format!(
            "{name} is not set; required for {backend} secret backend"
        )));
    }
    Ok(())
}

/// Most bytes of a failing backend's response body copied into an error (errors reach the logs).
const ERROR_BODY_MAX: usize = 512;

/// Send an HTTP request and return the JSON body deserialized as `T`,
/// or a descriptive error including the URI, backend name and the (truncated) error body.
pub(super) async fn http_json<T: DeserializeOwned>(
    req: reqwest::RequestBuilder,
    uri: &str,
    backend: &str,
) -> SecretResult<T> {
    http_json_with_body_limit(req, uri, backend, ERROR_BODY_MAX).await
}

/// [`http_json`] for an authentication endpoint: the error never carries the response body.
pub(super) async fn http_json_auth<T: DeserializeOwned>(
    req: reqwest::RequestBuilder,
    uri: &str,
    backend: &str,
) -> SecretResult<T> {
    http_json_with_body_limit(req, uri, backend, 0).await
}

/// `body` cut to at most `max` bytes on a character boundary.
fn truncate_body(body: &str, max: usize) -> &str {
    let mut end = max.min(body.len());
    while !body.is_char_boundary(end) {
        end -= 1;
    }
    &body[..end]
}

async fn http_json_with_body_limit<T: DeserializeOwned>(
    req: reqwest::RequestBuilder,
    uri: &str,
    backend: &str,
    body_max: usize,
) -> SecretResult<T> {
    let resp = req
        .send()
        .await
        .map_err(|e| SecretBackendError(format!("{backend} request failed for {uri}: {e}")))?;
    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        let excerpt = truncate_body(&body, body_max);
        let ellipsis = if excerpt.len() < body.len() {
            "..."
        } else {
            ""
        };
        let detail = if body_max == 0 {
            String::new()
        } else {
            format!(": {excerpt}{ellipsis}")
        };
        return Err(SecretBackendError(format!(
            "{backend} returned HTTP {status} for {uri}{detail}"
        )));
    }
    resp.json()
        .await
        .map_err(|e| SecretBackendError(format!("{backend} response parse error for {uri}: {e}")))
}

#[cfg(test)]
mod tests {
    use super::{ERROR_BODY_MAX, truncate_body};

    #[test]
    fn body_is_cut_on_a_char_boundary() {
        let body = "é".repeat(ERROR_BODY_MAX);
        let cut = truncate_body(&body, ERROR_BODY_MAX);
        assert_eq!(cut.len(), ERROR_BODY_MAX);
        assert_eq!(truncate_body("aé", 2), "a");
        assert_eq!(truncate_body("abc", 10), "abc");
        assert_eq!(truncate_body("abc", 0), "");
    }
}
