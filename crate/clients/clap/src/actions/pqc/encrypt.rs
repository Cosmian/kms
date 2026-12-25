use std::path::PathBuf;

use clap::Parser;
use cosmian_kms_client::{
    KmsClient, kmip_2_1::requests::encrypt_request, read_bytes_from_file, write_bytes_to_file,
};
use cosmian_kms_crypto::crypto::pqc::{kem_dem::kem_dem_encrypt, unpack_kem_encapsulation};

use super::ensure_output_is_not_input;
use crate::{
    actions::{console, labels::KEY_ID, shared::get_key_uid},
    error::result::{KmsCliResult, KmsCliResultHelper},
};

/// Encrypt a file with a PQC KEM public key (ML-KEM-512/768/1024, X25519MLKEM768,
/// X448MLKEM1024, `ConfigurableKEM`): KEM encapsulation on the KMS, then AES-256-GCM locally.
///
/// The KMS returns a shared secret and its encapsulation; the AES-256-GCM key is derived from
/// the shared secret with HKDF-SHA256. The output file holds a format version byte, the
/// length-prefixed encapsulation, the nonce, the ciphertext and the tag. Decrypt it with
/// `ckms pqc decrypt` or the Web UI.
///
/// Note: this is not a streaming call: the file is entirely loaded in memory.
#[derive(Parser, Debug)]
pub struct EncryptAction {
    /// The file to encrypt
    #[clap(required = true, name = "FILE")]
    pub(crate) input_file: PathBuf,

    /// The public key unique identifier.
    /// If not specified, tags should be specified
    #[clap(long = KEY_ID, short = 'k', group = "key-tags")]
    pub(crate) key_id: Option<String>,

    /// Tag to use to retrieve the key when no key id is specified.
    /// To specify multiple tags, use the option multiple times.
    #[clap(long = "tag", short = 't', value_name = "TAG", group = "key-tags")]
    pub(crate) tags: Option<Vec<String>>,

    /// The encrypted output file path (default: the input file with the `enc` extension)
    #[clap(required = false, long, short = 'o')]
    pub(crate) output_file: Option<PathBuf>,
}

impl EncryptAction {
    pub async fn run(&self, kms_rest_client: KmsClient) -> KmsCliResult<()> {
        let plaintext = read_bytes_from_file(&self.input_file)
            .with_context(|| "Cannot read bytes from the file to encrypt")?;
        let output_file = self
            .output_file
            .clone()
            .unwrap_or_else(|| self.input_file.with_extension("enc"));
        ensure_output_is_not_input(&self.input_file, &output_file)?;

        // An empty plaintext asks a KEM key for an encapsulation
        let request = encrypt_request(
            &get_key_uid(self.key_id.as_ref(), self.tags.as_ref(), KEY_ID)?,
            None,
            Vec::new(),
            None,
            None,
            None,
        )?;
        let response = kms_rest_client
            .encrypt(request)
            .await
            .with_context(|| "KEM encapsulation failed")?;
        let data = response.data.context("encrypted data is empty")?;
        let encrypted = kem_dem_encrypt(&unpack_kem_encapsulation(&data)?, &plaintext)?;
        write_bytes_to_file(&encrypted, &output_file)?;

        let stdout = format!(
            "The encrypted file is available at {}",
            output_file.display()
        );
        let mut stdout = console::Stdout::new(&stdout);
        stdout.set_tags(self.tags.as_ref());
        stdout.write()?;

        Ok(())
    }
}
