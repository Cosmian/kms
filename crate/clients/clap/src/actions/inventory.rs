//! `ckms inventory` — export the cryptographic inventory of the KMS.

use std::{io::Write, path::PathBuf};

use clap::{Parser, Subcommand};
use cosmian_kms_client::{CbomRequest, KmsClient, write_bytes_to_file};

use crate::{
    actions::console,
    cli_bail,
    error::result::{KmsCliResult, KmsCliResultHelper},
};

/// Inventory of the cryptographic assets managed by the KMS.
#[derive(Subcommand)]
pub enum InventoryCommands {
    Cbom(CbomAction),
}

impl InventoryCommands {
    /// Run the inventory command.
    ///
    /// # Errors
    /// Returns an error if the server refuses the request or the output cannot be written.
    pub async fn process(&self, kms_rest_client: KmsClient) -> KmsCliResult<()> {
        match self {
            Self::Cbom(action) => action.run(kms_rest_client).await,
        }
    }
}

/// Export the keys and certificates the caller may see as a `CycloneDX` 1.6 CBOM.
///
/// Each asset carries its algorithm, size or curve, state, dates, tags, HSM residency and a
/// quantum-vulnerability flag (`cosmian:quantum-safety`: `vulnerable`, `at-risk`, `safe` or
/// `unknown`, per NIST IR 8547 for public-key algorithms and NSA CNSA 2.0 for symmetric keys;
/// `cosmian:quantum-vulnerable` is `true` for the first two).
/// Key material is never exported. When the server has a Crypto Officer role configured, only
/// an active Crypto Officer may run this command. The command follows the server pagination
/// and writes a single document.
#[derive(Parser, Debug, Default)]
pub struct CbomAction {
    /// Only the objects owned by this user (another owner than yourself requires the Crypto
    /// Officer role).
    #[clap(long)]
    pub owner: Option<String>,

    /// Only the objects carrying this tag; repeat the option to require several tags.
    #[clap(long = "tag", short = 't')]
    pub tags: Vec<String>,

    /// Only the objects in this KMIP state (`PreActive`, `Active`, `Deactivated`,
    /// `Compromised`, `Destroyed`, `Destroyed_Compromised`). Destroyed objects are omitted
    /// otherwise. The filter matches the stored state: an object whose Activation or
    /// Deactivation Date has passed, but that nobody has used since, still matches its previous
    /// state while the document reports its effective state.
    #[clap(long)]
    pub state: Option<String>,

    /// Write the CBOM to this file instead of the standard output.
    #[clap(long, short = 'o')]
    pub output_file: Option<PathBuf>,
}

impl CbomAction {
    /// Fetch the CBOM and write it.
    ///
    /// # Errors
    /// Returns an error if the server refuses the request or the output cannot be written.
    pub async fn run(&self, kms_rest_client: KmsClient) -> KmsCliResult<()> {
        // the server splits the tag filter on commas
        if let Some(tag) = self.tags.iter().find(|tag| tag.contains(',')) {
            cli_bail!("--tag {tag}: a tag filter cannot contain a comma");
        }
        let request = CbomRequest {
            owner: self.owner.clone(),
            tags: (!self.tags.is_empty()).then(|| self.tags.join(",")),
            state: self.state.clone(),
            ..CbomRequest::default()
        };
        let cbom = kms_rest_client
            .cbom(&request)
            .await
            .with_context(|| "Can't export the cryptographic inventory from the KMS server")?;
        let json = serde_json::to_vec_pretty(&cbom)?;
        if let Some(path) = &self.output_file {
            write_bytes_to_file(&json, path)?;
            console::Stdout::new(&format!(
                "The cryptographic inventory was written to {}",
                path.display()
            ))
            .write()?;
        } else {
            let mut out = std::io::stdout().lock();
            out.write_all(&json)?;
            writeln!(out)?;
        }
        Ok(())
    }
}
