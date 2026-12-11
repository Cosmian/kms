//! AWS Systems Manager Parameter Store backend.

use openssl::{hash::MessageDigest, pkey::PKey, sign::Signer};
use serde::Deserialize;
use time::{OffsetDateTime, macros::format_description};
use zeroize::Zeroizing;

use super::{
    AwsSsmBackendConfig, SecretBackend, SecretBackendError, SecretResult, SensitiveString,
    common::{http_json, parse_uri, require_non_empty, resolve_async},
};

/// The part of the SSM `GetParameter` response that is read.
#[derive(Deserialize)]
struct GetParameterResponse {
    #[serde(rename = "Parameter")]
    parameter: Option<SsmParameter>,
}

#[derive(Deserialize)]
struct SsmParameter {
    #[serde(rename = "Value")]
    value: Option<String>,
}

pub(super) struct AwsSsmBackend {
    access_key_id: Zeroizing<String>,
    secret_access_key: Zeroizing<String>,
    session_token: Option<Zeroizing<String>>,
}

impl AwsSsmBackend {
    pub(super) fn new(cfg: &AwsSsmBackendConfig) -> Self {
        Self {
            access_key_id: cfg.aws_access_key_id.to_zeroizing(),
            secret_access_key: cfg.aws_secret_access_key.to_zeroizing(),
            session_token: cfg
                .aws_session_token
                .as_ref()
                .map(SensitiveString::to_zeroizing),
        }
    }

    /// Build a SigV4-signed request and call the SSM `GetParameter` API.
    async fn call_ssm(
        &self,
        region: &str,
        param: &str,
        uri: &str,
    ) -> SecretResult<GetParameterResponse> {
        let now = OffsetDateTime::now_utc();
        let dt = now
            .format(format_description!(
                "[year][month][day]T[hour][minute][second]Z"
            ))
            .map_err(|e| SecretBackendError(format!("AWS SSM: cannot format date: {e}")))?;
        let date = now
            .format(format_description!("[year][month][day]"))
            .map_err(|e| SecretBackendError(format!("AWS SSM: cannot format date: {e}")))?;
        let host = format!("ssm.{region}.amazonaws.com");
        let body = serde_json::json!({"Name": param, "WithDecryption": true}).to_string();
        let payload_hash = sha256_hex(body.as_bytes())?;

        let (canon_hdrs, signed_hdrs) = Self::canonical_headers(
            &host,
            &dt,
            self.session_token.as_ref().map(|token| token.as_str()),
        );
        let canon_req = format!("POST\n/\n\n{canon_hdrs}\n{signed_hdrs}\n{payload_hash}");
        let scope = format!("{date}/{region}/ssm/aws4_request");
        let sts = format!(
            "AWS4-HMAC-SHA256\n{dt}\n{scope}\n{}",
            sha256_hex(canon_req.as_bytes())?
        );
        let key = signing_key(self.secret_access_key.as_str(), &date, region, "ssm")?;
        let sig = hex::encode(&hmac_sha256(&key, sts.as_bytes())?);
        let auth = format!(
            "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed_hdrs}, Signature={sig}",
            self.access_key_id.as_str()
        );

        let mut req = reqwest::Client::new()
            .post(format!("https://{host}/"))
            .header("Content-Type", "application/x-amz-json-1.1")
            .header("X-Amz-Date", &dt)
            .header("X-Amz-Target", "AmazonSSM.GetParameter")
            .header("Authorization", &auth);
        if let Some(t) = &self.session_token {
            req = req.header("X-Amz-Security-Token", t.as_str());
        }

        http_json(req.body(body), uri, "AWS SSM").await
    }

    fn canonical_headers(host: &str, dt: &str, token: Option<&str>) -> (String, String) {
        token.map_or_else(
            || (
                format!("content-type:application/x-amz-json-1.1\nhost:{host}\nx-amz-date:{dt}\nx-amz-target:AmazonSSM.GetParameter\n"),
                "content-type;host;x-amz-date;x-amz-target".to_owned(),
            ),
            |t| (
                format!("content-type:application/x-amz-json-1.1\nhost:{host}\nx-amz-date:{dt}\nx-amz-security-token:{t}\nx-amz-target:AmazonSSM.GetParameter\n"),
                "content-type;host;x-amz-date;x-amz-security-token;x-amz-target".to_owned(),
            ),
        )
    }
}

// ─── SigV4 helpers (using OpenSSL) ───────────────────────────────────────────

fn sha256_hex(data: &[u8]) -> SecretResult<String> {
    let digest = openssl::hash::hash(MessageDigest::sha256(), data)
        .map_err(|e| SecretBackendError(format!("SHA-256 error: {e}")))?;
    Ok(hex::encode(digest))
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> SecretResult<Vec<u8>> {
    let pkey = PKey::hmac(key).map_err(|e| SecretBackendError(format!("HMAC key error: {e}")))?;
    let mut signer = Signer::new(MessageDigest::sha256(), &pkey)
        .map_err(|e| SecretBackendError(format!("HMAC signer init error: {e}")))?;
    signer
        .update(data)
        .map_err(|e| SecretBackendError(format!("HMAC update error: {e}")))?;
    signer
        .sign_to_vec()
        .map_err(|e| SecretBackendError(format!("HMAC finalize error: {e}")))
}

fn signing_key(secret: &str, date: &str, region: &str, service: &str) -> SecretResult<Vec<u8>> {
    let k = hmac_sha256(format!("AWS4{secret}").as_bytes(), date.as_bytes())?;
    let k = hmac_sha256(&k, region.as_bytes())?;
    let k = hmac_sha256(&k, service.as_bytes())?;
    hmac_sha256(&k, b"aws4_request")
}

// ─── SecretBackend impl ─────────────────────────────────────────────────────

impl SecretBackend for AwsSsmBackend {
    fn resolve(&self, uri: &str) -> SecretResult<String> {
        require_non_empty(self.access_key_id.as_str(), "AWS_ACCESS_KEY_ID", "aws-ssm")?;
        require_non_empty(
            self.secret_access_key.as_str(),
            "AWS_SECRET_ACCESS_KEY",
            "aws-ssm",
        )?;

        let (region, param_with_slash) = parse_uri(uri, "aws-ssm", "secret://<region>/<param>")?;
        let param_name = format!("/{param_with_slash}");
        let region = region.to_owned();
        let uri_owned = uri.to_owned();
        // Clone self fields for the 'static async block
        let backend = Self {
            access_key_id: self.access_key_id.clone(),
            secret_access_key: self.secret_access_key.clone(),
            session_token: self.session_token.clone(),
        };

        resolve_async(async move {
            let response = backend.call_ssm(&region, &param_name, &uri_owned).await?;

            response.parameter.and_then(|p| p.value).ok_or_else(|| {
                SecretBackendError(format!("AWS SSM missing Parameter.Value for {uri_owned}"))
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::GetParameterResponse;

    /// Response shape of SSM `GetParameter` (AWS API reference).
    #[test]
    fn get_parameter_response_exposes_value() {
        let body = r#"{"Parameter":{"ARN":"arn:aws:ssm:eu-west-1:1:parameter/db","DataType":"text",
            "LastModifiedDate":1.6e9,"Name":"/db","Type":"SecureString","Value":"s3cr3t","Version":1}}"#;
        let response: GetParameterResponse = serde_json::from_str(body).unwrap();
        assert_eq!(
            response.parameter.and_then(|p| p.value).as_deref(),
            Some("s3cr3t")
        );
    }

    #[test]
    fn get_parameter_response_without_parameter_has_no_value() {
        let response: GetParameterResponse = serde_json::from_str("{}").unwrap();
        assert!(response.parameter.is_none());
    }
}
