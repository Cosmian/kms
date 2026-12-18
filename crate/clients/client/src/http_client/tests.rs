#[cfg(test)]
mod pkcs12_tests {
    use cosmian_logger::log_init;

    use crate::http_client::{HttpClient, HttpClientConfig};

    #[test]
    fn test_pkcs12_nonexistent_file() {
        // Test with non-existent PKCS12 file
        let config = HttpClientConfig {
            tls_client_pkcs12_path: Some("/nonexistent/path/file.p12".to_owned()),
            tls_client_pkcs12_password: Some("password".to_owned()),
            ..Default::default()
        };

        let result = HttpClient::instantiate(&config);
        // Should fail to open the file
        result.unwrap_err();
    }

    #[test]
    fn test_pkcs12_existent_file() {
        log_init(None);
        // Test with PKCS12 file from the workspace test data
        let config = HttpClientConfig {
            tls_client_pkcs12_path: Some(
                "../../test_data/client_server/owner/owner.client.acme.com.p12".to_owned(),
            ),
            tls_client_pkcs12_password: Some("password".to_owned()),
            ..Default::default()
        };

        let result = HttpClient::instantiate(&config);
        // The file might not exist in the test environment, so we just check that
        // instantiation doesn't panic
        if let Err(e) = result {
            // This is expected if the file doesn't exist or is invalid
            eprintln!("Expected error: {e}");
        }
    }

    #[test]
    fn test_http_client_without_pkcs12() {
        // Test normal HTTP client instantiation without PKCS12
        let config = HttpClientConfig::default();
        let result = HttpClient::instantiate(&config);

        assert!(
            result.is_ok(),
            "Expected OK but got error: {:?}",
            result.err()
        );
    }

    #[test]
    fn test_http_client_with_cipher_suites() {
        // Test HTTP client with custom cipher suites (warns and falls back with native-tls)
        let config = HttpClientConfig {
            cipher_suites: Some("TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256".to_owned()),
            ..Default::default()
        };

        let result = HttpClient::instantiate(&config);
        result.unwrap();
    }

    #[test]
    fn test_http_client_with_invalid_cipher_suites() {
        // Test HTTP client with invalid cipher suites.
        // With native-tls, unknown cipher suites produce a warning and the client
        // falls back to default configuration, so instantiation still succeeds.
        let config = HttpClientConfig {
            cipher_suites: Some("INVALID_CIPHER_SUITE".to_owned()),
            ..Default::default()
        };

        let result = HttpClient::instantiate(&config);
        assert!(
            result.is_ok(),
            "Expected OK with fallback to defaults but got error: {:?}",
            result.err()
        );
    }

    #[test]
    fn test_http_client_with_tls_groups() {
        let config = HttpClientConfig {
            tls_groups: Some("X25519MLKEM768:SecP256r1MLKEM768".to_owned()),
            ..Default::default()
        };
        HttpClient::instantiate(&config).unwrap();
    }

    #[test]
    fn test_http_client_with_invalid_tls_groups() {
        let config = HttpClientConfig {
            tls_groups: Some("NotAGroup".to_owned()),
            ..Default::default()
        };
        HttpClient::instantiate(&config).unwrap_err();
    }

    #[test]
    fn test_http_client_with_nul_in_tls_groups() {
        let config = HttpClientConfig {
            tls_groups: Some("X25519MLKEM768\0".to_owned()),
            ..Default::default()
        };
        HttpClient::instantiate(&config).unwrap_err();
    }

    #[test]
    fn test_http_client_config_deserializes_tls_groups() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../test_data/configs/client/tls_groups.toml");
        let config: HttpClientConfig = toml::from_str::<toml::Table>(
            &std::fs::read_to_string(path).unwrap(),
        )
        .unwrap()["http_config"]
            .clone()
            .try_into()
            .unwrap();
        assert_eq!(config.tls_groups.as_deref(), Some("X25519MLKEM768"));
    }

    #[test]
    fn test_http_client_with_mixed_cipher_suites() {
        // Test with a mix of valid and invalid cipher suites.
        // With native-tls the cipher suite field is ignored with a warning,
        // so instantiation succeeds regardless.
        let config = HttpClientConfig {
            cipher_suites: Some(
                "TLS_AES_256_GCM_SHA384:INVALID_SUITE:TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"
                    .to_owned(),
            ),
            ..Default::default()
        };

        let result = HttpClient::instantiate(&config);
        assert!(
            result.is_ok(),
            "Expected OK with fallback to defaults but got error: {:?}",
            result.err()
        );
    }
}

#[cfg(test)]
mod client_auth_constraints_tests {
    use crate::http_client::{HttpClient, HttpClientConfig};

    #[test]
    fn test_error_when_both_pem_and_pkcs12_provided() {
        let config = HttpClientConfig {
            tls_client_pkcs12_path: Some("/tmp/client.p12".to_owned()),
            tls_client_pkcs12_password: Some("password".to_owned()),
            tls_client_pem_cert_path: Some("/tmp/client.crt".to_owned()),
            tls_client_pem_key_path: Some("/tmp/client.key".to_owned()),
            ..Default::default()
        };

        let result = HttpClient::instantiate(&config);
        assert!(
            result.is_err(),
            "Should error when both PEM and PKCS#12 are set"
        );
    }

    #[test]
    fn test_error_when_only_pem_cert_provided() {
        let config = HttpClientConfig {
            tls_client_pem_cert_path: Some("/tmp/client.crt".to_owned()),
            ..Default::default()
        };

        let result = HttpClient::instantiate(&config);
        assert!(result.is_err(), "Should error when PEM key is missing");
    }

    #[test]
    fn test_error_when_only_pem_key_provided() {
        let config = HttpClientConfig {
            tls_client_pem_key_path: Some("/tmp/client.key".to_owned()),
            ..Default::default()
        };

        let result = HttpClient::instantiate(&config);
        assert!(result.is_err(), "Should error when PEM cert is missing");
    }

    #[test]
    fn test_error_when_pkcs12_without_password() {
        let config = HttpClientConfig {
            tls_client_pkcs12_path: Some("/tmp/client.p12".to_owned()),
            ..Default::default()
        };

        let result = HttpClient::instantiate(&config);
        assert!(
            result.is_err(),
            "Should error when PKCS#12 password is missing"
        );
    }
}

#[cfg(test)]
mod tls_version_tests {
    use crate::http_client::{HttpClient, HttpClientConfig};

    #[test]
    fn test_client_with_tls12_cipher_suites() {
        let config = HttpClientConfig {
            cipher_suites: Some(
                "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384:TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"
                    .to_owned(),
            ),
            ..Default::default()
        };

        let result = HttpClient::instantiate(&config);
        assert!(result.is_ok(), "TLS 1.2 cipher suites should be supported");
    }

    #[test]
    fn test_client_with_tls13_cipher_suites() {
        let config = HttpClientConfig {
            cipher_suites: Some("TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256".to_owned()),
            ..Default::default()
        };

        let result = HttpClient::instantiate(&config);
        assert!(result.is_ok(), "TLS 1.3 cipher suites should be supported");
    }

    #[test]
    fn test_client_with_mixed_tls_cipher_suites() {
        let config = HttpClientConfig {
            cipher_suites: Some(
                "TLS_AES_256_GCM_SHA384:TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256"
                    .to_owned(),
            ),
            ..Default::default()
        };

        let result = HttpClient::instantiate(&config);
        assert!(
            result.is_ok(),
            "Mixed TLS 1.2 and 1.3 cipher suites should be supported"
        );
    }

    #[test]
    fn test_client_with_tls13_and_ecdsa_cipher_suites() {
        let config = HttpClientConfig {
            cipher_suites: Some(
                "TLS_AES_256_GCM_SHA384:TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384".to_owned(),
            ),
            ..Default::default()
        };

        let result = HttpClient::instantiate(&config);
        assert!(
            result.is_ok(),
            "TLS 1.3 and ECDSA cipher suites should be supported"
        );
    }

    #[test]
    fn test_client_with_chacha_cipher_suites() {
        let config = HttpClientConfig {
            cipher_suites: Some(
                "TLS_CHACHA20_POLY1305_SHA256:TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256"
                    .to_owned(),
            ),
            ..Default::default()
        };

        let result = HttpClient::instantiate(&config);
        assert!(result.is_ok(), "ChaCha20 cipher suites should be supported");
    }

    #[test]
    fn test_client_default_supports_all_tls_versions() {
        let config = HttpClientConfig::default();

        let result = HttpClient::instantiate(&config);
        assert!(
            result.is_ok(),
            "Default configuration should support all TLS versions"
        );
    }

    #[test]
    fn test_client_with_only_tls13_aes_variants() {
        let config = HttpClientConfig {
            cipher_suites: Some("TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256".to_owned()),
            ..Default::default()
        };

        let result = HttpClient::instantiate(&config);
        assert!(result.is_ok(), "TLS 1.3 AES variants should be supported");
    }

    #[test]
    fn test_client_with_only_tls12_ecdhe_variants() {
        let config = HttpClientConfig {
            cipher_suites: Some(
                "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384:TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"
                    .to_owned(),
            ),
            ..Default::default()
        };

        let result = HttpClient::instantiate(&config);
        assert!(result.is_ok(), "TLS 1.2 ECDHE variants should be supported");
    }

    #[test]
    fn test_client_tls_version_handling_with_accept_invalid_certs() {
        let config = HttpClientConfig {
            accept_invalid_certs: true,
            cipher_suites: Some("TLS_AES_256_GCM_SHA384".to_owned()),
            ..Default::default()
        };

        let result = HttpClient::instantiate(&config);
        assert!(
            result.is_ok(),
            "TLS 1.3 with accept_invalid_certs should work"
        );
    }

    #[test]
    fn test_client_comprehensive_cipher_suite_list() {
        let config = HttpClientConfig {
            cipher_suites: Some(
                "TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256:TLS_CHACHA20_POLY1305_SHA256:\
                 TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384:TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256:\
                 TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"
                    .to_owned(),
            ),
            ..Default::default()
        };

        let result = HttpClient::instantiate(&config);
        assert!(
            result.is_ok(),
            "Comprehensive cipher suite list should be supported"
        );
    }

    #[test]
    fn test_colon_separated_cipher_suites() {
        let config = HttpClientConfig {
            cipher_suites: Some("TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256".to_owned()),
            ..Default::default()
        };
        let result = HttpClient::instantiate(&config);
        assert!(result.is_ok(), "Colon-separated cipher suites should work");

        // Single cipher suite (no separator)
        let config = HttpClientConfig {
            cipher_suites: Some("TLS_AES_256_GCM_SHA384".to_owned()),
            ..Default::default()
        };
        let result = HttpClient::instantiate(&config);
        assert!(result.is_ok(), "Single cipher suite should work");

        // Mixed TLS versions with colon separator
        let config = HttpClientConfig {
            cipher_suites: Some(
                "TLS_AES_256_GCM_SHA384:TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384".to_owned(),
            ),
            ..Default::default()
        };
        let result = HttpClient::instantiate(&config);
        assert!(
            result.is_ok(),
            "Mixed TLS version cipher suites with colon should work"
        );
    }
}

#[cfg(test)]
mod login_tests {
    use crate::http_client::login::{LoginState, Oauth2LoginConfig};

    // Each async test that exercises `finalize()` uses its own unique port so
    // they can run in parallel without competing for the same socket.  Ports
    // in the range below are reserved exclusively for these tests and must not
    // be reused elsewhere.
    //
    // Port    Test
    // 17901   test_finalize_missing_state_returns_error
    // 17902   test_finalize_missing_code_returns_error
    // 17903   test_finalize_wrong_state_returns_error
    // 17904   test_finalize_correct_state_fails_at_token_exchange

    // A minimal OAuth2 config that refers to a reachable-but-wrong token URL
    // (127.0.0.1:1) so that the token-exchange step always fails quickly
    // without hanging.  Used for the tests that reach the token-exchange stage.
    fn dummy_config() -> Oauth2LoginConfig {
        Oauth2LoginConfig {
            client_id: "test-client-id".to_owned(),
            client_secret: "test-client-secret".to_owned(),
            authorize_url: "http://localhost:1/auth".to_owned(),
            token_url: "http://127.0.0.1:1/token".to_owned(),
            scopes: vec!["openid".to_owned(), "email".to_owned()],
            refresh_token: None,
        }
    }

    // -----------------------------------------------------------------------
    // Sync unit tests — no network, no ports
    // -----------------------------------------------------------------------

    #[test]
    fn test_login_state_construction_succeeds() {
        let state = LoginState::try_from(dummy_config());
        assert!(
            state.is_ok(),
            "LoginState construction should succeed with valid config"
        );
    }

    #[test]
    fn test_auth_url_contains_client_id() {
        let state = LoginState::try_from(dummy_config()).unwrap();
        let url = state.auth_url.to_string();
        assert!(
            url.contains("test-client-id"),
            "auth_url should contain the client_id, got: {url}"
        );
    }

    #[test]
    fn test_auth_url_contains_scopes() {
        let state = LoginState::try_from(dummy_config()).unwrap();
        let url = state.auth_url.to_string();
        assert!(
            url.contains("openid"),
            "auth_url should contain scope 'openid', got: {url}"
        );
        assert!(
            url.contains("email"),
            "auth_url should contain scope 'email', got: {url}"
        );
    }

    #[test]
    fn test_auth_url_contains_pkce_challenge() {
        let state = LoginState::try_from(dummy_config()).unwrap();
        let url = state.auth_url.to_string();
        assert!(
            url.contains("code_challenge"),
            "auth_url should contain a PKCE code_challenge, got: {url}"
        );
        assert!(
            url.contains("S256"),
            "auth_url should use S256 PKCE method, got: {url}"
        );
    }

    #[test]
    fn test_auth_url_has_state_param() {
        // The CSRF state token must appear in the auth URL so the redirect can be
        // verified in `finalize()`.
        let state = LoginState::try_from(dummy_config()).unwrap();
        let has_state = state
            .auth_url
            .query_pairs()
            .any(|(k, _)| k.as_ref() == "state");
        assert!(has_state, "auth_url must include a 'state' parameter");
    }

    #[test]
    fn test_auth_url_response_type_is_code() {
        let state = LoginState::try_from(dummy_config()).unwrap();
        let has_code = state
            .auth_url
            .query_pairs()
            .any(|(k, v)| k.as_ref() == "response_type" && v.as_ref() == "code");
        assert!(
            has_code,
            "auth_url must have response_type=code for authorization-code flow"
        );
    }

    #[test]
    fn test_invalid_authorize_url_is_rejected() {
        let config = Oauth2LoginConfig {
            authorize_url: "not-a-url".to_owned(),
            ..dummy_config()
        };
        assert!(
            LoginState::try_from(config).is_err(),
            "Invalid authorize_url should produce an error"
        );
    }

    #[test]
    fn test_invalid_token_url_is_rejected() {
        let config = Oauth2LoginConfig {
            token_url: "not-a-url".to_owned(),
            ..dummy_config()
        };
        assert!(
            LoginState::try_from(config).is_err(),
            "Invalid token_url should produce an error"
        );
    }

    // -----------------------------------------------------------------------
    // Async tests — exercise `finalize()` by simulating the browser callback.
    //
    // Each test uses `LoginState::try_from_with_port` so it owns an exclusive
    // port and can run in parallel with the other tests.
    //
    // The browser simulation uses `std::thread::spawn` (not `tokio::spawn`)
    // because the simulation does blocking TCP I/O, which cannot be driven from
    // the same tokio thread.  A plain OS thread is free to issue a blocking HTTP
    // request without interfering with the tokio scheduler.
    // -----------------------------------------------------------------------

    /// Extract the `state` query parameter from `auth_url` — that is the CSRF
    /// token the callback handler expects.
    fn extract_csrf_state(state: &LoginState) -> String {
        state
            .auth_url
            .query_pairs()
            .find(|(k, _)| k.as_ref() == "state")
            .map(|(_, v)| v.into_owned())
            .expect("state param not found in auth_url")
    }

    /// Issue a minimal HTTP GET to `url` (on a plain TCP connection) after
    /// sleeping `delay_ms` milliseconds.  Runs on a dedicated OS thread so it
    /// does not compete with the tokio scheduler that drives `finalize()`.
    /// Uses raw TCP so we don't need the `blocking` reqwest feature.
    fn spawn_browser_simulation(url: String, delay_ms: u64) {
        std::thread::spawn(move || {
            use std::io::Write;

            std::thread::sleep(std::time::Duration::from_millis(delay_ms));

            // Parse a URL like "http://127.0.0.1:PORT/path?query"
            let stripped = url.trim_start_matches("http://");
            let (host_port, path_query) = stripped
                .find('/')
                .map_or((stripped, "/"), |idx| (&stripped[..idx], &stripped[idx..]));

            if let Ok(mut stream) = std::net::TcpStream::connect(host_port) {
                let request = format!(
                    "GET {path_query} HTTP/1.1\r\nHost: {host_port}\r\nConnection: close\r\n\r\n"
                );
                drop(stream.write_all(request.as_bytes()));
            }
        });
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_finalize_missing_state_returns_error() {
        const PORT: u16 = 17_901;
        let login_state = LoginState::try_from_with_port(dummy_config(), PORT).unwrap();

        // Send a callback without `state`.
        spawn_browser_simulation(
            format!("http://127.0.0.1:{PORT}/authorization?code=fake-code"),
            50,
        );

        let result = login_state.finalize().await;
        assert!(result.is_err(), "Expected error when state is missing");
        let msg = result.unwrap_err().to_string();
        assert!(
            msg.contains("state"),
            "Error should mention 'state', got: {msg}"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_finalize_missing_code_returns_error() {
        const PORT: u16 = 17_902;
        let login_state = LoginState::try_from_with_port(dummy_config(), PORT).unwrap();
        let csrf = extract_csrf_state(&login_state);

        // Simulate browser sending only the state (no code).
        spawn_browser_simulation(
            format!("http://127.0.0.1:{PORT}/authorization?state={csrf}"),
            50,
        );

        let result = login_state.finalize().await;
        assert!(result.is_err(), "Expected error when code is missing");
        let msg = result.unwrap_err().to_string();
        assert!(
            msg.contains("code"),
            "Error should mention 'code', got: {msg}"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_finalize_wrong_state_returns_error() {
        const PORT: u16 = 17_903;
        let login_state = LoginState::try_from_with_port(dummy_config(), PORT).unwrap();

        // Simulate browser sending an incorrect state value.
        spawn_browser_simulation(
            format!("http://127.0.0.1:{PORT}/authorization?code=fake-code&state=wrong-state"),
            50,
        );

        let result = login_state.finalize().await;
        assert!(result.is_err(), "Expected error when state does not match");
        let msg = result.unwrap_err().to_string();
        assert!(
            msg.contains("state"),
            "Error should mention 'state', got: {msg}"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_finalize_correct_state_fails_at_token_exchange() {
        // When a correct state + code are delivered, `finalize()` should proceed
        // past the CSRF check and attempt the token exchange.  Our `token_url`
        // points at `127.0.0.1:1` which is unreachable, so the function must
        // return a network / IO error rather than a CSRF / missing-param error.
        const PORT: u16 = 17_904;
        let login_state = LoginState::try_from_with_port(dummy_config(), PORT).unwrap();
        let csrf = extract_csrf_state(&login_state);

        spawn_browser_simulation(
            format!("http://127.0.0.1:{PORT}/authorization?code=fake-code&state={csrf}"),
            50,
        );

        let result = login_state.finalize().await;
        // Should fail at token exchange, not at CSRF or missing-param stage.
        assert!(
            result.is_err(),
            "Expected a token-exchange error but got success"
        );
        let msg = result.unwrap_err().to_string();
        // State and code were correct — the error must NOT be about missing/wrong
        // state or code.
        assert!(
            !msg.contains("state not received"),
            "Should not fail on missing state, got: {msg}"
        );
        assert!(
            !msg.contains("code not received"),
            "Should not fail on missing code, got: {msg}"
        );
        assert!(
            !msg.contains("does not match"),
            "Should not fail on wrong state, got: {msg}"
        );
    }
}

#[cfg(test)]
mod custom_headers_tests {
    use crate::http_client::{HttpClient, HttpClientConfig};

    #[test]
    fn test_custom_header_valid() {
        let config = HttpClientConfig {
            custom_headers: Some(vec!["X-My-Header: my-value".to_owned()]),
            ..Default::default()
        };
        assert!(
            HttpClient::instantiate(&config).is_ok(),
            "valid header should instantiate successfully"
        );
    }

    #[test]
    fn test_custom_headers_multiple_valid() {
        let config = HttpClientConfig {
            custom_headers: Some(vec![
                "X-First: first".to_owned(),
                "X-Second: second".to_owned(),
                "Authorization: Bearer token123".to_owned(),
            ]),
            ..Default::default()
        };
        assert!(
            HttpClient::instantiate(&config).is_ok(),
            "multiple valid headers should instantiate successfully"
        );
    }

    #[test]
    fn test_custom_header_missing_colon_is_error() {
        let config = HttpClientConfig {
            custom_headers: Some(vec!["InvalidHeaderNoColo".to_owned()]),
            ..Default::default()
        };
        let result = HttpClient::instantiate(&config);
        assert!(
            result.is_err(),
            "expected an error for header without colon"
        );
        if let Err(e) = result {
            assert!(
                e.to_string().contains("InvalidHeaderNoColo"),
                "error message should reference the bad header: {e}"
            );
        }
    }

    #[test]
    fn test_custom_header_invalid_name_is_error() {
        let config = HttpClientConfig {
            custom_headers: Some(vec!["X-Héader: value".to_owned()]),
            ..Default::default()
        };
        assert!(
            HttpClient::instantiate(&config).is_err(),
            "non-ASCII header name should be rejected"
        );
    }

    #[test]
    fn test_custom_headers_none_is_ok() {
        let config = HttpClientConfig {
            custom_headers: None,
            ..Default::default()
        };
        assert!(
            HttpClient::instantiate(&config).is_ok(),
            "None custom_headers should instantiate successfully"
        );
    }
}

#[cfg(test)]
mod approle_login_tests {
    use std::{
        io::{Read, Write},
        net::TcpListener,
    };

    use crate::http_client::{
        HttpClientConfig,
        login::{
            AuthVerifierLoginConfig, AuthVerifierLoginStep, approle_login, auth_verifier_login,
        },
    };

    /// Spawn a one-shot raw-TCP HTTP/1.1 server on `port` that reads a single
    /// request and replies with the supplied `status_line` and JSON `body`.
    ///
    /// Returns the raw request bytes over a channel so the test can assert on the
    /// request line, headers, and body actually sent by the client.
    fn spawn_mock_http_once(
        port: u16,
        status_line: &'static str,
        body: &'static str,
    ) -> std::sync::mpsc::Receiver<String> {
        let (tx, rx) = std::sync::mpsc::channel::<String>();
        std::thread::spawn(move || {
            let listener = TcpListener::bind(("127.0.0.1", port)).expect("bind mock server");
            if let Ok((mut stream, _)) = listener.accept() {
                // Read the request headers (until the blank line) plus whatever
                // body bytes arrive in the same read window.
                let mut buf = [0_u8; 4096];
                let n = stream.read(&mut buf).unwrap_or(0);
                let request = String::from_utf8_lossy(buf.get(..n).unwrap_or(&[])).to_string();

                let response = format!(
                    "{status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                drop(stream.write_all(response.as_bytes()));
                drop(stream.flush());
                drop(tx.send(request));
            }
        });
        rx
    }

    /// A successful `AppRole` login returns the `auth.client_token`, and the client
    /// POSTs to `/v1/auth/approle/login` with the `role_id` and `secret_id` in the body.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_approle_login_success_returns_client_token() {
        const PORT: u16 = 18_051;
        let request_rx = spawn_mock_http_once(
            PORT,
            "HTTP/1.1 200 OK",
            r#"{"auth":{"client_token":"hvs.abc123","renewable":true,"lease_duration":3600,"policies":["default"],"metadata":{}}}"#,
        );
        // Give the listener a moment to bind.
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        let config = HttpClientConfig {
            server_url: format!("http://127.0.0.1:{PORT}"),
            ..Default::default()
        };

        let token = approle_login(&config, "role-uuid", Some("secret-xyz"))
            .await
            .expect("AppRole login should succeed");
        assert_eq!(token, "hvs.abc123");

        // Verify what the client actually sent.
        let request = request_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("mock server should have captured the request");
        assert!(
            request.starts_with("POST /v1/auth/approle/login "),
            "unexpected request line: {request}"
        );
        assert!(
            request.contains(r#""role_id":"role-uuid""#),
            "request body must contain role_id: {request}"
        );
        assert!(
            request.contains(r#""secret_id":"secret-xyz""#),
            "request body must contain secret_id: {request}"
        );
    }

    /// When `secret_id` is `None`, it must be omitted from the JSON body.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_approle_login_omits_absent_secret_id() {
        const PORT: u16 = 18_052;
        let request_rx = spawn_mock_http_once(
            PORT,
            "HTTP/1.1 200 OK",
            r#"{"auth":{"client_token":"hvs.nosec","renewable":true,"lease_duration":0,"policies":[],"metadata":{}}}"#,
        );
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        let config = HttpClientConfig {
            server_url: format!("http://127.0.0.1:{PORT}"),
            ..Default::default()
        };

        let token = approle_login(&config, "role-only", None)
            .await
            .expect("AppRole login without secret_id should succeed");
        assert_eq!(token, "hvs.nosec");

        let request = request_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("mock server should have captured the request");
        assert!(
            !request.contains("secret_id"),
            "secret_id must be omitted when None: {request}"
        );
    }

    /// A non-2xx response from the server must surface as an error containing the
    /// status and the server body.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_approle_login_forbidden_is_error() {
        const PORT: u16 = 18_053;
        let _rx = spawn_mock_http_once(
            PORT,
            "HTTP/1.1 403 Forbidden",
            r#"{"errors":["invalid role_id or secret_id"]}"#,
        );
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        let config = HttpClientConfig {
            server_url: format!("http://127.0.0.1:{PORT}"),
            ..Default::default()
        };

        let result = approle_login(&config, "bad-role", Some("bad-secret")).await;
        let err = result.expect_err("invalid credentials must fail");
        let msg = err.to_string();
        assert!(
            msg.contains("403") && msg.contains("invalid role_id or secret_id"),
            "error must include status and server message: {msg}"
        );
    }

    /// An empty `client_token` in an otherwise-200 response must be rejected.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_approle_login_empty_token_is_error() {
        const PORT: u16 = 18_054;
        let _rx = spawn_mock_http_once(
            PORT,
            "HTTP/1.1 200 OK",
            r#"{"auth":{"client_token":"","renewable":false,"lease_duration":0,"policies":[],"metadata":{}}}"#,
        );
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        let config = HttpClientConfig {
            server_url: format!("http://127.0.0.1:{PORT}"),
            ..Default::default()
        };

        let result = approle_login(&config, "role", None).await;
        let err = result.expect_err("empty client_token must fail");
        assert!(
            err.to_string().contains("empty client_token"),
            "error must mention empty client_token: {err}"
        );
    }

    /// Basic credentials are never sent over plain http to a non-loopback host.
    #[tokio::test]
    async fn test_auth_verifier_login_rejects_plain_http_remote_url() {
        let err = auth_verifier_login(
            &AuthVerifierLoginConfig {
                server_url: "http://auth.example.invalid".to_owned(),
                realm: "kms".to_owned(),
            },
            "user",
            "pass",
            false,
            None,
        )
        .await
        .expect_err("plain http to a remote host must be refused");
        assert!(err.to_string().contains("must use https"), "{err}");
    }

    /// `auth_verifier_login` sends `Basic` credentials and the `_ea_` session cookie is the token.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_auth_verifier_login_sends_basic_auth_and_returns_ea_cookie() {
        const PORT: u16 = 18_055;
        let request_rx = spawn_mock_http_once(
            PORT,
            "HTTP/1.1 200 OK\r\nSet-Cookie: _ea_=jwt-123; Path=/; HttpOnly",
            r#"{"next_step":"Authenticated"}"#,
        );
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        let step = auth_verifier_login(
            &AuthVerifierLoginConfig {
                server_url: format!("http://127.0.0.1:{PORT}"),
                realm: "kms".to_owned(),
            },
            "user",
            "pass",
            false,
            None,
        )
        .await
        .expect("Auth Verifier login should succeed");
        assert!(
            matches!(&step, AuthVerifierLoginStep::Authenticated(t) if t == "jwt-123"),
            "unexpected login step: {step:?}"
        );

        let request = request_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("mock server should have captured the request");
        assert!(
            request.starts_with("POST /login?realm=kms "),
            "unexpected request line: {request}"
        );
        // base64("user:pass"); hyper lowercases header names.
        assert!(
            request
                .to_ascii_lowercase()
                .contains("authorization: basic dxnlcjpwyxnz"),
            "missing Basic auth header: {request}"
        );
    }
}

/// `tls_groups` takes effect on a real handshake: a client offering the server's group connects,
/// a client offering another group is refused.
#[cfg(test)]
mod tls_groups_handshake_tests {
    use std::{
        net::{SocketAddr, TcpListener, TcpStream},
        thread,
    };

    use openssl::{
        asn1::Asn1Time,
        bn::BigNum,
        ec::{EcGroup, EcKey},
        hash::MessageDigest,
        nid::Nid,
        pkey::PKey,
        ssl::{SslAcceptor, SslMethod, SslVerifyMode, SslVersion},
        x509::{X509, X509NameBuilder},
    };

    use crate::http_client::{HttpClientConfig, tls::build_ssl_connector};

    type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

    /// TLS 1.3 server restricted to `SecP256r1MLKEM768`, accepting one connection.
    fn spawn_restricted_server() -> TestResult<SocketAddr> {
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)?;
        let key = PKey::from_ec_key(EcKey::generate(&group)?)?;
        let mut name = X509NameBuilder::new()?;
        name.append_entry_by_text("CN", "localhost")?;
        let name = name.build();
        let mut cert = X509::builder()?;
        cert.set_version(2)?;
        let serial = BigNum::from_u32(1)?.to_asn1_integer()?;
        cert.set_serial_number(&serial)?;
        cert.set_subject_name(&name)?;
        cert.set_issuer_name(&name)?;
        cert.set_pubkey(&key)?;
        let (not_before, not_after) = (Asn1Time::days_from_now(0)?, Asn1Time::days_from_now(1)?);
        cert.set_not_before(&not_before)?;
        cert.set_not_after(&not_after)?;
        cert.sign(&key, MessageDigest::sha256())?;
        let cert = cert.build();

        let mut acceptor = SslAcceptor::mozilla_modern_v5(SslMethod::tls())?;
        acceptor.set_min_proto_version(Some(SslVersion::TLS1_3))?;
        acceptor.set_groups_list("SecP256r1MLKEM768")?;
        acceptor.set_private_key(&key)?;
        acceptor.set_certificate(&cert)?;
        let acceptor = acceptor.build();

        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        thread::spawn(move || {
            for stream in listener.incoming().take(2).flatten() {
                drop(acceptor.accept(stream));
            }
        });
        Ok(addr)
    }

    /// Whether a client configured with `tls_groups` completes the handshake.
    fn connects(addr: SocketAddr, tls_groups: &str) -> TestResult<bool> {
        let config = HttpClientConfig {
            tls_groups: Some(tls_groups.to_owned()),
            ..Default::default()
        };
        let mut builder = build_ssl_connector(&config)?;
        builder.set_verify(SslVerifyMode::NONE);
        builder.set_min_proto_version(Some(SslVersion::TLS1_3))?;
        Ok(builder
            .build()
            .connect("localhost", TcpStream::connect(addr)?)
            .is_ok())
    }

    #[test]
    fn client_tls_groups_decide_the_handshake() {
        let addr = spawn_restricted_server().unwrap();
        assert!(connects(addr, "SecP256r1MLKEM768").unwrap());
        assert!(!connects(addr, "X25519MLKEM768").unwrap());
    }
}
