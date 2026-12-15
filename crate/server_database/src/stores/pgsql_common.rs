//! Connection helpers shared by the PostgreSQL object store and audit store.

use std::collections::HashMap;

use openssl::{
    ssl::{SslConnector, SslFiletype, SslMethod, SslVerifyMode},
    x509::{
        X509,
        store::{X509Store, X509StoreBuilder},
    },
};
use postgres_openssl::MakeTlsConnector;

use crate::error::{DbError, DbResult};

pub(crate) const PG_MAX_RETRIES: u32 = 6;

pub(crate) fn pg_retry_backoff_ms(attempt: u32) -> u64 {
    let cap = attempt.min(PG_MAX_RETRIES);
    50_u64 * (1_u64 << cap)
}

fn decode_pg_ssl_file_query_value(value: &str) -> String {
    if !value.as_bytes().iter().any(|b| *b == b'%' || *b == b'+') {
        return value.to_owned();
    }

    let encoded = format!("v={value}");
    url::form_urlencoded::parse(encoded.as_bytes())
        .find_map(|(k, v)| (k == "v").then(|| v.into_owned()))
        .unwrap_or_else(|| value.to_owned())
}

fn pinned_ca_store(path: &str) -> DbResult<X509Store> {
    let load_err =
        |e: &dyn std::fmt::Display| DbError::DatabaseError(format!("Failed to load CA: {e}"));
    let pem = std::fs::read(path).map_err(|e| load_err(&e))?;
    let certs = X509::stack_from_pem(&pem).map_err(|e| load_err(&e))?;
    let mut store = X509StoreBuilder::new().map_err(|e| load_err(&e))?;
    for cert in certs {
        store.add_cert(cert).map_err(|e| load_err(&e))?;
    }
    Ok(store.build())
}

fn pg_tls_policy(query_params: &HashMap<String, String>) -> DbResult<(&'static str, bool, bool)> {
    let sslmode = query_params.get("sslmode").map_or("prefer", String::as_str);
    Ok(match sslmode {
        "disable" => ("disable", false, false),
        "allow" | "prefer" => ("prefer", false, false),
        "require" => ("require", query_params.contains_key("sslrootcert"), false),
        "verify-ca" if !query_params.contains_key("sslrootcert") => {
            return Err(DbError::DatabaseError(
                "PostgreSQL sslmode=verify-ca requires sslrootcert=<ca.pem>: it skips the \
                 hostname check, so the server must chain to a pinned CA (or use \
                 sslmode=verify-full)"
                    .to_owned(),
            ));
        }
        "verify-ca" => ("require", true, false),
        "verify-full" => ("require", true, true),
        other => {
            return Err(DbError::DatabaseError(format!(
                "invalid PostgreSQL sslmode '{other}': expected one of disable, allow, prefer, \
                 require, verify-ca, verify-full"
            )));
        }
    })
}

/// Whether connecting with this URL authenticates the server certificate.
#[cfg(any(feature = "audit-postgres", test))]
pub(crate) fn pg_url_verifies_server_cert(url: &str) -> bool {
    pg_tls_policy(&extract_query_params(url)).is_ok_and(|(_, verify_chain, _)| verify_chain)
}

/// Turns a libpq-style PostgreSQL URL into a URL and TLS connector that
/// `tokio-postgres` can enforce.
pub(crate) fn prepare_pg_connection(url: &str) -> DbResult<(String, MakeTlsConnector)> {
    let query_params = extract_query_params(url);
    let (wire_mode, verify_chain, verify_hostname) = pg_tls_policy(&query_params)?;

    let mut builder = SslConnector::builder(SslMethod::tls())
        .map_err(|e| DbError::DatabaseError(format!("TLS setup failed: {e}")))?;
    builder.set_verify(if verify_chain {
        SslVerifyMode::PEER
    } else {
        SslVerifyMode::NONE
    });

    if wire_mode != "disable" {
        if let Some(ca_file) = query_params.get("sslrootcert") {
            let ca_file = decode_pg_ssl_file_query_value(ca_file.as_ref());
            builder.set_cert_store(pinned_ca_store(&ca_file)?);
        }
        if let Some(cert_file) = query_params.get("sslcert") {
            let cert_file = decode_pg_ssl_file_query_value(cert_file.as_ref());
            builder
                .set_certificate_file(cert_file.as_str(), SslFiletype::PEM)
                .map_err(|e| DbError::DatabaseError(format!("Failed to load client cert: {e}")))?;
        }
        if let Some(key_file) = query_params.get("sslkey") {
            let key_file = decode_pg_ssl_file_query_value(key_file.as_ref());
            builder
                .set_private_key_file(key_file.as_str(), SslFiletype::PEM)
                .map_err(|e| DbError::DatabaseError(format!("Failed to load client key: {e}")))?;
        }
    }

    let mut connector = MakeTlsConnector::new(builder.build());
    if !verify_hostname {
        connector.set_callback(|config, _domain| {
            config.set_verify_hostname(false);
            Ok(())
        });
    }

    let clean_url = rebuild_url_without_ssl_params(url, &query_params);
    let sep = if clean_url.contains('?') { '&' } else { '?' };
    Ok((format!("{clean_url}{sep}sslmode={wire_mode}"), connector))
}

const SSL_PARAMS: &[&str] = &["sslmode", "sslrootcert", "sslcert", "sslkey"];

/// Extracts query parameters without parsing multi-host PostgreSQL URLs.
pub(crate) fn extract_query_params(url: &str) -> HashMap<String, String> {
    let mut params = HashMap::new();
    if let Some(query_start) = url.find('?') {
        let query = &url[query_start + 1..];
        for pair in query.split('&') {
            if let Some((key, value)) = pair.split_once('=') {
                params.insert(key.to_owned(), value.to_owned());
            }
        }
    }
    params
}

/// Rebuilds the URL after removing the SSL parameters handled by OpenSSL.
pub(crate) fn rebuild_url_without_ssl_params(
    url: &str,
    params: &HashMap<String, String>,
) -> String {
    let base = url.split('?').next().unwrap_or(url);
    let non_ssl_params: Vec<String> = params
        .iter()
        .filter(|(k, _)| !SSL_PARAMS.contains(&k.as_str()))
        .map(|(k, v)| format!("{k}={v}"))
        .collect();
    if non_ssl_params.is_empty() {
        base.to_owned()
    } else {
        format!("{}?{}", base, non_ssl_params.join("&"))
    }
}
