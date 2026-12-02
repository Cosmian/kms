//! Smart connector for `hyper` that supports direct connections and HTTP
//! CONNECT proxy tunneling.
//!
//! [`SmartConnector`] implements `tower::Service<Uri>` and returns a
//! `TokioIo<TcpStream>` regardless of whether it connects directly or
//! tunnels through a forward proxy. This makes it a drop-in replacement
//! for `hyper_util::client::legacy::connect::HttpConnector`.

use std::{
    fmt::Write,
    future::Future,
    io,
    pin::Pin,
    task::{Context, Poll},
};

use hyper::Uri;
use hyper_util::{client::legacy::connect::HttpConnector, rt::TokioIo};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};
use tower_service::Service;
use tracing::debug;

use super::ProxyParams;

/// A connector that either connects directly or tunnels through an HTTP
/// CONNECT proxy, depending on the target host and the exclusion list.
///
/// Always returns `TokioIo<TcpStream>`, making it compatible with
/// `hyper_openssl::client::legacy::HttpsConnector<SmartConnector>`.
#[derive(Clone)]
pub(crate) struct SmartConnector {
    proxy_params: Option<ProxyParams>,
    direct: HttpConnector,
}

impl SmartConnector {
    /// Create a connector that always connects directly (no proxy).
    pub(crate) fn direct() -> Self {
        Self::new(None)
    }

    /// Create a connector that tunnels through the given proxy.
    pub(crate) fn with_proxy(proxy_params: ProxyParams) -> Self {
        Self::new(Some(proxy_params))
    }

    fn new(proxy_params: Option<ProxyParams>) -> Self {
        let mut direct = HttpConnector::new();
        // TLS is layered on top by the caller, so the URI scheme is not necessarily `http`.
        direct.enforce_http(false);
        Self {
            proxy_params,
            direct,
        }
    }

    /// Check if the given host should bypass the proxy (direct connect).
    fn should_bypass(&self, host: &str) -> bool {
        let Some(ref params) = self.proxy_params else {
            return true; // No proxy configured → always direct
        };
        params.exclusion_list.iter().any(|pattern| {
            if pattern.starts_with('.') {
                // Suffix match: ".example.com" matches "foo.example.com"
                host.ends_with(pattern) || host == &pattern[1..]
            } else {
                host == pattern
            }
        })
    }
}

impl Service<Uri> for SmartConnector {
    type Error = Box<dyn std::error::Error + Send + Sync>;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;
    type Response = TokioIo<TcpStream>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: Uri) -> Self::Future {
        let host = req.host().unwrap_or("localhost").to_owned();
        let port = req.port_u16().unwrap_or_else(|| {
            if req.scheme_str() == Some("https") {
                443
            } else {
                80
            }
        });

        if self.should_bypass(&host) {
            // Direct connection. `HttpConnector` races IPv6/IPv4 (happy eyeballs); a plain
            // `TcpStream::connect("localhost:port")` waits ~2 s per `::1` attempt on Windows
            // when the server only listens on IPv4.
            let mut direct = self.direct.clone();
            return Box::pin(async move { Ok(direct.call(req).await?) });
        }

        // CONNECT tunnel through proxy
        // `should_bypass` returns true when proxy_params is None,
        // so if we reach here proxy_params is always Some.
        let Some(proxy_params) = self.proxy_params.clone() else {
            return Box::pin(async move {
                let stream = TcpStream::connect(format!("{host}:{port}")).await?;
                Ok(TokioIo::new(stream))
            });
        };
        Box::pin(async move {
            let tunnel = establish_connect_tunnel(&proxy_params, &host, port).await?;
            Ok(TokioIo::new(tunnel))
        })
    }
}

/// Establish an HTTP CONNECT tunnel through the proxy.
///
/// Connects to the proxy, sends `CONNECT host:port HTTP/1.1`, reads the
/// response, and returns the raw `TcpStream` ready for TLS upgrade.
async fn establish_connect_tunnel(
    proxy_params: &ProxyParams,
    target_host: &str,
    target_port: u16,
) -> Result<TcpStream, Box<dyn std::error::Error + Send + Sync>> {
    let proxy_host = proxy_params
        .url
        .host_str()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "proxy URL has no host"))?;
    let proxy_port = proxy_params.url.port_or_known_default().unwrap_or(8080);
    let proxy_addr = format!("{proxy_host}:{proxy_port}");

    debug!("CONNECT tunnel: {proxy_addr} → {target_host}:{target_port}");

    // Connect to the proxy
    let mut stream = TcpStream::connect(&proxy_addr).await.map_err(|e| {
        Box::<dyn std::error::Error + Send + Sync>::from(format!(
            "Failed to connect to proxy {proxy_addr}: {e}"
        ))
    })?;

    // Build CONNECT request
    let mut request = format!(
        "CONNECT {target_host}:{target_port} HTTP/1.1\r\n\
         Host: {target_host}:{target_port}\r\n"
    );

    // Add proxy authentication
    if let Some(ref username) = proxy_params.basic_auth_username {
        use base64::Engine;
        let password = proxy_params.basic_auth_password.as_deref().unwrap_or("");
        let credentials =
            base64::engine::general_purpose::STANDARD.encode(format!("{username}:{password}"));
        let _ = write!(request, "Proxy-Authorization: Basic {credentials}\r\n");
    } else if let Some(ref auth_value) = proxy_params.custom_auth_header {
        let _ = write!(request, "Proxy-Authorization: {auth_value}\r\n");
    }

    request.push_str("\r\n");

    // Send CONNECT request
    stream.write_all(request.as_bytes()).await?;

    // Read response headers byte-by-byte until \r\n\r\n
    let mut header_buf = Vec::with_capacity(512);
    let mut tmp = [0_u8; 1];
    loop {
        stream.read_exact(&mut tmp).await.map_err(|e| {
            Box::<dyn std::error::Error + Send + Sync>::from(format!(
                "Proxy closed connection during CONNECT response: {e}"
            ))
        })?;
        header_buf.push(tmp[0]);
        if header_buf.len() >= 4
            && header_buf.get(header_buf.len() - 4..) == Some(b"\r\n\r\n".as_slice())
        {
            break;
        }
        if header_buf.len() > 8_192 {
            return Err(Box::new(io::Error::new(
                io::ErrorKind::InvalidData,
                "Proxy CONNECT response headers too large (>8KB)",
            )));
        }
    }

    // Parse status code from first line
    let response_str = String::from_utf8_lossy(&header_buf);
    let status_code: u16 = response_str
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);

    if status_code != 200 {
        return Err(Box::new(io::Error::other(format!(
            "Proxy CONNECT to {target_host}:{target_port} failed with status {status_code}: {}",
            response_str.lines().next().unwrap_or("unknown")
        ))));
    }

    debug!("CONNECT tunnel established: {target_host}:{target_port}");
    Ok(stream)
}

#[cfg(test)]
mod characterization_tests {
    use hyper::Uri;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
        task::JoinHandle,
    };
    use tower_service::Service;
    use url::Url;

    use super::{ProxyParams, SmartConnector};

    const OK_REPLY: &str = "HTTP/1.1 200 Connection established\r\n\r\n";

    fn params(port: u16) -> ProxyParams {
        ProxyParams {
            url: Url::parse(&format!("http://127.0.0.1:{port}")).unwrap(),
            basic_auth_username: None,
            basic_auth_password: None,
            custom_auth_header: None,
            exclusion_list: vec![],
        }
    }

    /// Accept one connection, read the request up to the blank line, write `reply` and return
    /// the request bytes.
    async fn fake_proxy(reply: &'static str) -> (u16, JoinHandle<Vec<u8>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            let mut byte = [0_u8; 1];
            while !request.ends_with(b"\r\n\r\n") {
                stream.read_exact(&mut byte).await.unwrap();
                request.push(byte[0]);
            }
            stream.write_all(reply.as_bytes()).await.unwrap();
            request
        });
        (port, handle)
    }

    async fn connect(params: ProxyParams, target: &str) -> Result<(), String> {
        let uri: Uri = target.parse().unwrap();
        SmartConnector::with_proxy(params)
            .call(uri)
            .await
            .map(drop)
            .map_err(|e| e.to_string())
    }

    #[test]
    fn bypass_rules() {
        assert!(SmartConnector::direct().should_bypass("any.host"));
        let mut proxied = params(1);
        proxied.exclusion_list = vec!["localhost".to_owned(), ".example.com".to_owned()];
        let connector = SmartConnector::with_proxy(proxied);
        for host in ["localhost", "example.com", "a.example.com"] {
            assert!(connector.should_bypass(host), "{host}");
        }
        for host in ["notexample.com", "LOCALHOST", "other.host"] {
            assert!(!connector.should_bypass(host), "{host}");
        }
    }

    #[tokio::test]
    async fn connect_request_without_auth() {
        let (port, request) = fake_proxy(OK_REPLY).await;
        connect(params(port), "https://target.kms:9998/")
            .await
            .unwrap();
        assert_eq!(
            request.await.unwrap(),
            b"CONNECT target.kms:9998 HTTP/1.1\r\nHost: target.kms:9998\r\n\r\n"
        );
    }

    #[tokio::test]
    async fn connect_request_with_basic_auth() {
        let (port, request) = fake_proxy(OK_REPLY).await;
        let mut with_auth = params(port);
        with_auth.basic_auth_username = Some("user".to_owned());
        with_auth.basic_auth_password = Some("pass".to_owned());
        connect(with_auth, "https://target.kms:9998/")
            .await
            .unwrap();
        assert_eq!(
            request.await.unwrap(),
            b"CONNECT target.kms:9998 HTTP/1.1\r\nHost: target.kms:9998\r\n\
              Proxy-Authorization: Basic dXNlcjpwYXNz\r\n\r\n"
        );
    }

    #[tokio::test]
    async fn connect_request_with_custom_auth_header() {
        let (port, request) = fake_proxy(OK_REPLY).await;
        let mut with_auth = params(port);
        with_auth.custom_auth_header = Some("Bearer token123".to_owned());
        connect(with_auth, "https://target.kms:9998/")
            .await
            .unwrap();
        assert_eq!(
            request.await.unwrap(),
            b"CONNECT target.kms:9998 HTTP/1.1\r\nHost: target.kms:9998\r\n\
              Proxy-Authorization: Bearer token123\r\n\r\n"
        );
    }

    #[tokio::test]
    async fn default_ports_follow_the_scheme() {
        for (target, connect_line) in [
            ("https://target.kms/", "CONNECT target.kms:443 HTTP/1.1"),
            ("http://target.kms/", "CONNECT target.kms:80 HTTP/1.1"),
        ] {
            let (port, request) = fake_proxy(OK_REPLY).await;
            connect(params(port), target).await.unwrap();
            let request = String::from_utf8(request.await.unwrap()).unwrap();
            assert_eq!(request.lines().next(), Some(connect_line), "{target}");
        }
    }

    #[tokio::test]
    async fn unsuccessful_replies_are_errors() {
        for reply in [
            "HTTP/1.1 407 Proxy Authentication Required\r\n\r\n",
            "HTTP/1.1 403 Forbidden\r\n\r\n",
        ] {
            let (port, _request) = fake_proxy(reply).await;
            connect(params(port), "https://target.kms:9998/")
                .await
                .unwrap_err();
        }
    }
}
