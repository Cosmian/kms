//! Tests of the `C_Login` PIN handling: bearer token or `<user>:<password>` (Auth Verifier).

use std::{
    io::{Read as _, Write as _},
    net::TcpListener,
    thread::JoinHandle,
};

use ckms::reexport::cosmian_kms_cli_actions::reexport::cosmian_kms_client::reexport::cosmian_http_client::{
    AuthVerifierLoginConfig, HttpClientConfig,
};
use cosmian_pkcs11_module::ModuleError;

use crate::pin_to_access_token;

/// One-shot HTTP server on a loopback port: answers the first request with `status_line` and
/// the Auth Verifier "authenticated" JSON body plus the `_ea_` cookie, and returns the raw
/// request it received.
fn mock_auth_verifier(status_line: &'static str) -> (String, JoinHandle<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let url = format!("http://{}", listener.local_addr().expect("local addr"));
    let handle = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        let mut request = Vec::new();
        let mut chunk = [0_u8; 1024];
        loop {
            let read = stream.read(&mut chunk).expect("read");
            request.extend_from_slice(&chunk[..read]);
            let text = String::from_utf8_lossy(&request).into_owned();
            if let Some((head, body)) = text.split_once("\r\n\r\n") {
                let length: usize = head
                    .lines()
                    .find_map(|l| {
                        l.to_ascii_lowercase()
                            .strip_prefix("content-length:")
                            .map(str::to_owned)
                    })
                    .map_or(0, |v| v.trim().parse().expect("content-length"));
                if body.len() >= length {
                    break;
                }
            }
            assert!(
                read > 0,
                "connection closed before the request was complete"
            );
        }
        let body = r#"{"next_step":"Authenticated"}"#;
        let response = format!(
            "{status_line}\r\nContent-Type: application/json\r\n\
             Set-Cookie: _ea_=test-jwt; Path=/; HttpOnly\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(response.as_bytes()).expect("write");
        String::from_utf8_lossy(&request).into_owned()
    });
    (url, handle)
}

fn http_config(server_url: String) -> HttpClientConfig {
    HttpClientConfig {
        cosmian_conf: Some(AuthVerifierLoginConfig {
            server_url,
            realm: "kms".to_owned(),
        }),
        ..HttpClientConfig::default()
    }
}

#[test]
fn pin_jwt_is_passed_verbatim() {
    assert_eq!(
        pin_to_access_token(&HttpClientConfig::default(), "a.b.c").expect("token"),
        "a.b.c"
    );
}

#[test]
fn pin_user_password_requires_cosmian_conf() {
    assert!(matches!(
        pin_to_access_token(&HttpClientConfig::default(), "alice:pw"),
        Err(ModuleError::PinRequired)
    ));
}

#[test]
fn pin_user_password_logs_in_to_auth_verifier() {
    let (url, request) = mock_auth_verifier("HTTP/1.1 200 OK");
    // Only the first `:` separates user and password.
    let token = pin_to_access_token(&http_config(url), "alice:pa:ss").expect("token");
    assert_eq!(token, "test-jwt");
    let request = request.join().expect("mock server");
    assert!(request.starts_with("POST /login?realm=kms"), "{request}");
    // base64("alice:pa:ss"); the header name is case-insensitive, the value is not.
    let authorization = request
        .lines()
        .find(|l| l.to_ascii_lowercase().starts_with("authorization:"))
        .expect("authorization header");
    assert_eq!(
        authorization.split_once(':').expect("header").1.trim(),
        "Basic YWxpY2U6cGE6c3M=",
        "{request}"
    );
}

#[test]
fn pin_user_password_rejected_by_auth_verifier() {
    let (url, request) = mock_auth_verifier("HTTP/1.1 401 Unauthorized");
    assert!(matches!(
        pin_to_access_token(&http_config(url), "alice:wrong"),
        Err(ModuleError::PinRequired)
    ));
    request.join().expect("mock server");
}
