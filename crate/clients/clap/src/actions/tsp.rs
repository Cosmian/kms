//! `ckms tsp`: request and verify RFC 3161 time-stamps from the KMS Timestamping Authority.
//!
//! Only the SHA-256 digest of the data file is sent to the server, never the file.

use std::path::{Path, PathBuf};

use clap::{Parser, Subcommand};
use cosmian_kms_client::KmsClient;
use cosmian_kms_crypto::{crypto::KmsRng, openssl::tsa};
use openssl::x509::X509;

use crate::{
    actions::console,
    error::{KmsCliError, result::KmsCliResult},
};

/// Time-stamp data with the KMS Timestamping Authority (RFC 3161), or verify a time-stamp.
#[derive(Subcommand, Debug)]
pub enum TspCommands {
    /// Request a time-stamp for a file and save the DER `TimeStampResp`.
    Timestamp(TimestampAction),
    /// Verify a time-stamp response against a file and the TSA CA certificate(s).
    Verify(VerifyTimestampAction),
}

impl TspCommands {
    /// Run the subcommand.
    ///
    /// # Errors
    /// Returns an error if a file cannot be read or written, the request fails, or the
    /// time-stamp is refused or invalid.
    pub async fn process(&self, kms_rest_client: KmsClient) -> KmsCliResult<()> {
        match self {
            Self::Timestamp(action) => action.run(&kms_rest_client).await,
            Self::Verify(action) => action.run(),
        }
    }
}

/// SHA-256 of the file at `path`.
fn file_imprint(path: &Path) -> KmsCliResult<[u8; 32]> {
    let (hex_digest, _) =
        cosmian_kms_client::reexport::cosmian_kms_access::audit::sha256_file(path)
            .map_err(|e| KmsCliError::Default(format!("{}: {e}", path.display())))?;
    let mut imprint = [0_u8; 32];
    hex::decode_to_slice(hex_digest, &mut imprint)
        .map_err(|e| KmsCliError::Default(format!("unexpected digest: {e}")))?;
    Ok(imprint)
}

/// Request a time-stamp for a file.
#[derive(Parser, Debug)]
#[clap(verbatim_doc_comment)]
pub struct TimestampAction {
    /// The file to time-stamp; only its SHA-256 digest is sent to the server.
    #[clap(long, value_name = "FILE")]
    pub data_file: PathBuf,

    /// The file to write the DER `TimeStampResp` to (e.g. `myapp.jar.tsr`).
    #[clap(long, value_name = "FILE")]
    pub out: PathBuf,
}

impl TimestampAction {
    async fn run(&self, kms_rest_client: &KmsClient) -> KmsCliResult<()> {
        let imprint = file_imprint(&self.data_file)?;
        let mut nonce = [0_u8; 8];
        KmsRng::new().fill_public_bytes(&mut nonce)?;
        let request = tsa::request_der(&imprint, &nonce)?;
        let response = kms_rest_client.timestamp(request.clone()).await?;
        // Refuse a response that was rejected or does not answer this request (status,
        // imprint, nonce) before saving it.
        tsa::token_from_response(&response, &request)?;
        std::fs::write(&self.out, &response)
            .map_err(|e| KmsCliError::Default(format!("{}: {e}", self.out.display())))?;
        console::Stdout::new(&format!(
            "Time-stamp response saved to {}. Check it with `ckms tsp verify`.",
            self.out.display()
        ))
        .write()
    }
}

/// Verify a time-stamp response.
#[derive(Parser, Debug)]
#[clap(verbatim_doc_comment)]
pub struct VerifyTimestampAction {
    /// The file that was time-stamped.
    #[clap(long, value_name = "FILE")]
    pub data_file: PathBuf,

    /// The DER `TimeStampResp` to verify.
    #[clap(long, value_name = "FILE")]
    pub tsr: PathBuf,

    /// PEM file with the trusted TSA CA certificate(s). The TSA certificate chain is checked
    /// against them as of the time-stamp's `genTime`; revocation is not checked.
    #[clap(long, value_name = "FILE")]
    pub ca_cert: PathBuf,
}

impl VerifyTimestampAction {
    fn run(&self) -> KmsCliResult<()> {
        let read = |path: &Path| {
            std::fs::read(path)
                .map_err(|e| KmsCliError::Default(format!("{}: {e}", path.display())))
        };
        let cas = X509::stack_from_pem(&read(&self.ca_cert)?).map_err(|e| {
            KmsCliError::InvalidRequest(format!(
                "--ca-cert {}: not PEM certificates: {e}",
                self.ca_cert.display()
            ))
        })?;
        if cas.is_empty() {
            return Err(KmsCliError::InvalidRequest(format!(
                "--ca-cert {}: no certificate found",
                self.ca_cert.display()
            )));
        }
        let gen_time =
            tsa::verify_response(&read(&self.tsr)?, &file_imprint(&self.data_file)?, &cas)?;
        console::Stdout::new(&format!("Time-stamp verified: genTime {gen_time}")).write()
    }
}
