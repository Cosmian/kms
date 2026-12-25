use std::path::PathBuf;

use clap::Parser;
use cosmian_kms_client::{
    KmsClient, kmip_2_1::requests::decrypt_request, read_bytes_from_file,
    write_private_bytes_to_file,
};
use cosmian_kms_crypto::crypto::pqc::kem_dem::KemDemCiphertext;

use super::ensure_output_is_not_input;
use crate::{
    actions::{console, labels::KEY_ID, shared::get_key_uid},
    error::result::{KmsCliResult, KmsCliResultHelper},
};

/// Decrypt a file produced by `ckms pqc encrypt` (or the Web UI) with the PQC KEM private key.
///
/// The encapsulation is decapsulated on the KMS; the AES-256-GCM decryption runs locally.
///
/// Note: this is not a streaming call: the file is entirely loaded in memory.
#[derive(Parser, Debug)]
pub struct DecryptAction {
    /// The file to decrypt
    #[clap(required = true, name = "FILE")]
    pub(crate) input_file: PathBuf,

    /// The private key unique identifier.
    /// If not specified, tags should be specified
    #[clap(long = KEY_ID, short = 'k', group = "key-tags")]
    pub(crate) key_id: Option<String>,

    /// Tag to use to retrieve the key when no key id is specified.
    /// To specify multiple tags, use the option multiple times.
    #[clap(long = "tag", short = 't', value_name = "TAG", group = "key-tags")]
    pub(crate) tags: Option<Vec<String>>,

    /// The decrypted output file path (default: the input file with the `plain` extension)
    #[clap(required = false, long, short = 'o')]
    pub(crate) output_file: Option<PathBuf>,
}

impl DecryptAction {
    pub async fn run(&self, kms_rest_client: KmsClient) -> KmsCliResult<()> {
        let encrypted = read_bytes_from_file(&self.input_file)
            .with_context(|| "Cannot read bytes from the file to decrypt")?;
        // Refuse a malformed file or an output over the input before any KMS call
        let ciphertext = KemDemCiphertext::parse(&encrypted)?;
        let output_file = self
            .output_file
            .clone()
            .unwrap_or_else(|| self.input_file.with_extension("plain"));
        ensure_output_is_not_input(&self.input_file, &output_file)?;

        let request = decrypt_request(
            &get_key_uid(self.key_id.as_ref(), self.tags.as_ref(), KEY_ID)?,
            None,
            ciphertext.encapsulation().to_vec(),
            None,
            None,
            None,
        );
        let response = kms_rest_client
            .decrypt(request)
            .await
            .with_context(|| "KEM decapsulation failed")?;
        let shared_secret = response.data.context("shared secret is empty")?;
        let plaintext = ciphertext.decrypt(&shared_secret)?;
        write_private_bytes_to_file(&plaintext, &output_file)?;

        let stdout = format!(
            "The decrypted file is available at {}",
            output_file.display()
        );
        let mut stdout = console::Stdout::new(&stdout);
        stdout.set_tags(self.tags.as_ref());
        stdout.write()?;

        Ok(())
    }
}
