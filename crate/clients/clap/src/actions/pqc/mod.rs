use std::path::Path;

use clap::Parser;
use cosmian_kms_client::KmsClient;

use crate::{cli_bail, error::result::KmsCliResult};

pub(crate) mod decapsulate;
pub(crate) mod decrypt;
pub(crate) mod encapsulate;
pub(crate) mod encrypt;
pub(crate) mod keys;
pub(crate) mod sign;
pub(crate) mod signature_verify;

/// Manage post-quantum keys (ML-KEM, ML-DSA, Hybrid KEM, SLH-DSA). Encrypt, decrypt, encapsulate, decapsulate, sign, and verify (also HSS/LMS signatures).
#[derive(Parser)]
pub enum PqcCommands {
    #[command(subcommand)]
    Keys(keys::KeysCommands),
    Encrypt(encrypt::EncryptAction),
    Decrypt(decrypt::DecryptAction),
    Encapsulate(encapsulate::EncapsulateAction),
    Decapsulate(decapsulate::DecapsulateAction),
    Sign(sign::SignAction),
    SignVerify(signature_verify::SignatureVerifyAction),
}

/// Refuse an output path that is the input file: the output is not written atomically, so a
/// failed write would destroy the input.
fn ensure_output_is_not_input(input: &Path, output: &Path) -> KmsCliResult<()> {
    if let (Ok(input), Ok(output)) = (input.canonicalize(), output.canonicalize())
        && input == output
    {
        cli_bail!(
            "the output file {} is the input file; choose another one with -o",
            output.display()
        );
    }
    Ok(())
}

impl PqcCommands {
    pub async fn process(&self, kms_rest_client: KmsClient) -> KmsCliResult<()> {
        match self {
            Self::Keys(action) => Box::pin(action.process(kms_rest_client)).await?,
            Self::Encrypt(action) => action.run(kms_rest_client).await?,
            Self::Decrypt(action) => action.run(kms_rest_client).await?,
            Self::Encapsulate(action) => action.run(kms_rest_client).await?,
            Self::Decapsulate(action) => action.run(kms_rest_client).await?,
            Self::Sign(action) => action.run(kms_rest_client).await?,
            Self::SignVerify(action) => {
                action.run(kms_rest_client).await?;
            }
        }
        Ok(())
    }
}
