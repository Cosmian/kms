//! `ckms cms`: Cryptographic Message Syntax (RFC 5652) operations with KMS-held keys.
//!
//! The keys never leave the server; the content is sent to it (base64url in JSON) and the DER
//! structure is saved to a file.

use std::path::{Path, PathBuf};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use clap::{Parser, Subcommand};
use cosmian_kms_client::KmsClient;
use serde_json::{Value, json};

use crate::{
    actions::console,
    error::{KmsCliError, result::KmsCliResult},
};

/// Create and verify CMS `SignedData`, create and open CMS `EnvelopedData`.
#[derive(Subcommand, Debug)]
pub enum CmsCommands {
    /// Sign a file with a KMS private key and save the DER `SignedData`.
    Sign(SignAction),
    /// Verify a `SignedData` against a trusted CA certificate of the KMS.
    Verify(VerifyAction),
    /// Encrypt a file for certificates of the KMS and save the DER `EnvelopedData`.
    Envelope(EnvelopeAction),
    /// Open an `EnvelopedData` with a KMS RSA private key and save the content.
    Open(OpenAction),
}

impl CmsCommands {
    /// Run the subcommand.
    ///
    /// # Errors
    /// Returns an error if a file cannot be read or written, the server refuses the request,
    /// or a signature does not verify.
    pub async fn process(&self, kms_rest_client: KmsClient) -> KmsCliResult<()> {
        match self {
            Self::Sign(action) => action.run(&kms_rest_client).await,
            Self::Verify(action) => action.run(&kms_rest_client).await,
            Self::Envelope(action) => action.run(&kms_rest_client).await,
            Self::Open(action) => action.run(&kms_rest_client).await,
        }
    }
}

fn read(path: &Path) -> KmsCliResult<Vec<u8>> {
    std::fs::read(path).map_err(|e| KmsCliError::Default(format!("{}: {e}", path.display())))
}

fn write(path: &Path, bytes: &[u8]) -> KmsCliResult<()> {
    std::fs::write(path, bytes)
        .map_err(|e| KmsCliError::Default(format!("{}: {e}", path.display())))
}

/// POST `body` to `/v1/cms/<operation>` and return the JSON answer.
async fn post(kms_rest_client: &KmsClient, operation: &str, body: &Value) -> KmsCliResult<Value> {
    Ok(kms_rest_client
        .post_no_ttlv::<Value, Value>(&format!("/v1/cms/{operation}"), Some(body))
        .await?)
}

/// The base64url field `field` of the answer, decoded.
fn decode_field(answer: &Value, field: &str) -> KmsCliResult<Vec<u8>> {
    let encoded = answer
        .get(field)
        .and_then(Value::as_str)
        .ok_or_else(|| KmsCliError::Default(format!("the server answer has no `{field}`")))?;
    URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|e| KmsCliError::Default(format!("the server answer is not base64url: {e}")))
}

/// Sign a file.
#[derive(Parser, Debug)]
#[clap(verbatim_doc_comment)]
pub struct SignAction {
    /// The unique identifier of the signing private key; its certificate is embedded.
    #[clap(long, short = 'k', value_name = "KEY_ID")]
    pub key_id: String,

    /// The file to sign.
    #[clap(long = "in", short = 'i', value_name = "FILE")]
    pub input_file: PathBuf,

    /// The file to write the DER `SignedData` to (e.g. `document.pdf.p7s`).
    #[clap(long, short = 'o', value_name = "FILE")]
    pub out: PathBuf,

    /// Do not embed the content in the `SignedData`: it must then be supplied to verify.
    #[clap(long, default_value = "false")]
    pub detached: bool,

    /// The digest: `SHA-256` (default), `SHA-384` or `SHA-512`.
    #[clap(long, value_name = "ALGORITHM")]
    pub hash_algorithm: Option<String>,
}

impl SignAction {
    async fn run(&self, kms_rest_client: &KmsClient) -> KmsCliResult<()> {
        let body = json!({
            "signing_key_id": self.key_id,
            "data": URL_SAFE_NO_PAD.encode(read(&self.input_file)?),
            "detached": self.detached,
            "hash_algorithm": self.hash_algorithm,
        });
        let answer = post(kms_rest_client, "sign", &body).await?;
        write(&self.out, &decode_field(&answer, "cms")?)?;
        console::Stdout::new(&format!(
            "SignedData saved to {}. Check it with `ckms cms verify` or `openssl cms -verify`.",
            self.out.display()
        ))
        .write()
    }
}

/// Verify a `SignedData`.
#[derive(Parser, Debug)]
#[clap(verbatim_doc_comment)]
pub struct VerifyAction {
    /// The DER `SignedData` to verify.
    #[clap(long, value_name = "FILE")]
    pub cms: PathBuf,

    /// The signed content; required for a detached signature.
    #[clap(long = "in", short = 'i', value_name = "FILE")]
    pub input_file: Option<PathBuf>,

    /// The unique identifier of the trusted CA certificate (a root, or an intermediate CA) in the
    /// KMS. The signer certificate chain is checked against it; revocation is not checked.
    #[clap(long, value_name = "CERTIFICATE_ID")]
    pub ca_certificate_id: String,
}

impl VerifyAction {
    async fn run(&self, kms_rest_client: &KmsClient) -> KmsCliResult<()> {
        let data = self
            .input_file
            .as_deref()
            .map(|path| read(path).map(|bytes| URL_SAFE_NO_PAD.encode(bytes)))
            .transpose()?;
        let body = json!({
            "cms": URL_SAFE_NO_PAD.encode(read(&self.cms)?),
            "data": data,
            "ca_certificate_id": self.ca_certificate_id,
        });
        let answer = post(kms_rest_client, "verify", &body).await?;
        if answer.get("valid") != Some(&Value::Bool(true)) {
            return Err(KmsCliError::Default(
                "the signature is not valid or its signer is not trusted".to_owned(),
            ));
        }
        let field = |name: &str| answer.get(name).and_then(Value::as_str).unwrap_or("-");
        console::Stdout::new(&format!(
            "Signature verified: signer {}, signing time {}",
            field("signer_subject"),
            field("signing_time")
        ))
        .write()
    }
}

/// Encrypt a file for certificates.
#[derive(Parser, Debug)]
#[clap(verbatim_doc_comment)]
pub struct EnvelopeAction {
    /// The unique identifier of a recipient certificate (repeat for several recipients).
    #[clap(long, required = true, value_name = "CERTIFICATE_ID")]
    pub recipient_cert_id: Vec<String>,

    /// The file to encrypt.
    #[clap(long = "in", short = 'i', value_name = "FILE")]
    pub input_file: PathBuf,

    /// The file to write the DER `EnvelopedData` to (e.g. `secret.p7m`).
    #[clap(long, short = 'o', value_name = "FILE")]
    pub out: PathBuf,

    /// The content encryption algorithm: `AES-256-CBC` (default), `AES-192-CBC` or `AES-128-CBC`.
    #[clap(long, value_name = "ALGORITHM")]
    pub content_encryption_algorithm: Option<String>,
}

impl EnvelopeAction {
    async fn run(&self, kms_rest_client: &KmsClient) -> KmsCliResult<()> {
        let body = json!({
            "recipient_certificate_ids": self.recipient_cert_id,
            "data": URL_SAFE_NO_PAD.encode(read(&self.input_file)?),
            "content_encryption_algorithm": self.content_encryption_algorithm,
        });
        let answer = post(kms_rest_client, "envelope", &body).await?;
        write(&self.out, &decode_field(&answer, "cms")?)?;
        console::Stdout::new(&format!(
            "EnvelopedData saved to {}. Open it with `ckms cms open` or `openssl cms -decrypt`.",
            self.out.display()
        ))
        .write()
    }
}

/// Open an `EnvelopedData`.
#[derive(Parser, Debug)]
#[clap(verbatim_doc_comment)]
pub struct OpenAction {
    /// The unique identifier of the recipient RSA private key.
    #[clap(long, short = 'k', value_name = "KEY_ID")]
    pub key_id: String,

    /// The DER `EnvelopedData` to open.
    #[clap(long = "in", short = 'i', value_name = "FILE")]
    pub input_file: PathBuf,

    /// The file to write the decrypted content to.
    #[clap(long, short = 'o', value_name = "FILE")]
    pub out: PathBuf,
}

impl OpenAction {
    async fn run(&self, kms_rest_client: &KmsClient) -> KmsCliResult<()> {
        let body = json!({
            "recipient_private_key_id": self.key_id,
            "cms": URL_SAFE_NO_PAD.encode(read(&self.input_file)?),
        });
        let answer = post(kms_rest_client, "open", &body).await?;
        write(&self.out, &decode_field(&answer, "data")?)?;
        console::Stdout::new(&format!("Content saved to {}.", self.out.display())).write()
    }
}
