//! `HashiCorp` Vault KV-v2 backend.

use std::{collections::HashMap, net::IpAddr};

use serde::Deserialize;
use zeroize::Zeroizing;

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
    token: Zeroizing<String>,
}

impl VaultBackend {
    pub(super) fn new(cfg: &VaultBackendConfig) -> Self {
        Self {
            addr: cfg.vault_addr.clone(),
            token: cfg.vault_token.to_zeroizing(),
        }
    }
}

impl SecretBackend for VaultBackend {
    fn resolve(&self, uri: &str) -> SecretResult<String> {
        validate_vault_addr(&self.addr)?;
        require_non_empty(self.token.as_str(), "VAULT_TOKEN", "vault")?;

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
        let client = vault_http_client()?;

        resolve_async(async move {
            let mut token_header =
                reqwest::header::HeaderValue::from_str(token.as_str()).map_err(|error| {
                    SecretBackendError(format!(
                        "VAULT_TOKEN contains invalid HTTP header characters: {error}"
                    ))
                })?;
            token_header.set_sensitive(true);

            let response: KvV2Response = http_json(
                client.get(&url).header("X-Vault-Token", token_header),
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

fn vault_http_client() -> SecretResult<reqwest::Client> {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|error| SecretBackendError(format!("Failed to create Vault HTTP client: {error}")))
}

fn validate_vault_addr(addr: &str) -> SecretResult<()> {
    let url = reqwest::Url::parse(addr).map_err(|error| {
        SecretBackendError(format!("VAULT_ADDR must be a valid absolute URL: {error}"))
    })?;
    let is_secure = url.scheme() == "https"
        || (url.scheme() == "http" && url.host_str().is_some_and(is_loopback_host));

    if is_secure {
        Ok(())
    } else {
        Err(SecretBackendError(
            "VAULT_ADDR must use HTTPS; HTTP is allowed only for a loopback address".into(),
        ))
    }
}

fn is_loopback_host(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }

    let host = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host);
    host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

#[cfg(test)]
mod tests {
    use std::{
        io::{Read, Write},
        net::TcpListener,
    };

    use super::{
        KvV2Response, SecretBackendError, resolve_async, validate_vault_addr, vault_http_client,
    };

    #[test]
    fn vault_addr_requires_https_except_for_loopback() {
        validate_vault_addr("https://vault.example").expect("allow HTTPS Vault address");
        validate_vault_addr("http://127.0.0.1:8200").expect("allow IPv4 loopback");
        validate_vault_addr("http://[::1]:8200").expect("allow IPv6 loopback");
        validate_vault_addr("http://localhost:8200").expect("allow localhost");
        let error =
            validate_vault_addr("http://vault.example:8200").expect_err("reject remote HTTP");
        assert!(error.0.contains("must use HTTPS"));
        let error = validate_vault_addr("ftp://vault.example").expect_err("reject FTP");
        assert!(error.0.contains("must use HTTPS"));
    }

    #[test]
    fn vault_client_does_not_follow_redirects() {
        let redirect_target = TcpListener::bind("127.0.0.1:0").expect("bind redirect target");
        redirect_target
            .set_nonblocking(true)
            .expect("set redirect target nonblocking");
        let redirect_target_addr = redirect_target
            .local_addr()
            .expect("redirect target address");
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind redirect source");
        let listener_addr = listener.local_addr().expect("redirect source address");
        let redirect_thread = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept redirect source request");
            let mut request = [0; 1024];
            let request_len = stream
                .read(&mut request)
                .expect("read redirect source request");
            assert_ne!(request_len, 0);
            let response = format!(
                "HTTP/1.1 302 Found\r\nLocation: http://{redirect_target_addr}/redirected\r\n\
                 Content-Length: 0\r\nConnection: close\r\n\r\n"
            );
            stream
                .write_all(response.as_bytes())
                .expect("send redirect response");
        });

        let client = vault_http_client().expect("build Vault HTTP client");
        let response_status = resolve_async(async move {
            let mut token_header = reqwest::header::HeaderValue::from_static("test-vault-token");
            token_header.set_sensitive(true);
            let response = client
                .get(format!("http://{listener_addr}/"))
                .header("X-Vault-Token", token_header)
                .send()
                .await
                .map_err(|error| SecretBackendError(error.to_string()))?;
            Ok(response.status().to_string())
        })
        .expect("send request to redirect source");

        redirect_thread.join().expect("join redirect source thread");
        assert_eq!(response_status, "302 Found");
        assert!(matches!(
            redirect_target.accept(),
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock
        ));
    }

    /// Response shape of `GET /v1/<mount>/data/<path>` (Vault KV v2 API docs).
    #[test]
    fn kv_v2_read_response_exposes_secret_fields() {
        let body = r#"{"request_id":"a","lease_id":"","renewable":false,"lease_duration":0,
            "data":{"data":{"value":"s3cr3t","port":5432},"metadata":{"version":2,"deletion_time":""}}}"#;
        let response: KvV2Response = serde_json::from_str(body).unwrap();
        let fields = response.data.unwrap().data.unwrap();
        assert_eq!(fields["value"].as_str(), Some("s3cr3t"));
        assert_eq!(fields["port"].as_str(), None);
    }

    /// A deleted version has `data.data: null`.
    #[test]
    fn kv_v2_deleted_version_has_no_fields() {
        let body = r#"{"data":{"data":null,"metadata":{"version":3}}}"#;
        let response: KvV2Response = serde_json::from_str(body).unwrap();
        assert!(response.data.unwrap().data.is_none());
    }
}
