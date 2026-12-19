use std::path::PathBuf;

use clap::Parser;
use cosmian_kms_client::{KmsClient, write_private_bytes_to_file};

use super::console;
use crate::error::result::{KmsCliResult, KmsCliResultHelper};

/// Download a diagnostic archive for Eviden support (redacted configuration, health, logs).
///
/// Secrets are removed and user identities, e-mail and IP addresses are pseudonymized.
/// Requires an active Crypto Officer.
#[derive(Parser, Debug)]
#[clap(verbatim_doc_comment)]
pub struct SupportBundleAction {
    /// Path of the `.tar.gz` archive to write, readable by its owner only.
    #[clap(long, short = 'o', default_value = "kms-support-bundle.tar.gz")]
    output: PathBuf,
}

impl SupportBundleAction {
    /// Download the support bundle and write it to `--output`.
    ///
    /// # Errors
    ///
    /// Returns an error if the caller is not an active Crypto Officer, if the download fails, or
    /// if the archive cannot be written.
    pub async fn process(&self, kms_rest_client: KmsClient) -> KmsCliResult<()> {
        let bundle = kms_rest_client
            .support_bundle()
            .await
            .with_context(|| "Can't download the support bundle")?;
        write_private_bytes_to_file(&bundle, &self.output)?;
        console::Stdout::new(&format!(
            "Support bundle written to {}",
            self.output.display()
        ))
        .write()?;
        Ok(())
    }
}
