use std::path::PathBuf;

use clap::Parser;
use cosmian_kms_client::{
    KmsClient, kmip_2_1::requests::encrypt_request, write_bytes_to_file,
    write_private_bytes_to_file,
};
use cosmian_kms_crypto::crypto::pqc::unpack_kem_encapsulation;

use crate::{
    actions::{console, labels::KEY_ID, shared::get_key_uid},
    error::result::{KmsCliResult, KmsCliResultHelper},
};

/// Encapsulate using a PQC public key (ML-KEM-512/768/1024, X25519MLKEM768,
/// X448MLKEM1024).
///
/// Produces a shared secret and a ciphertext (encapsulation).
/// The shared secret is written to `<output>.key` and the ciphertext to `<output>`.
#[derive(Parser, Debug)]
pub struct EncapsulateAction {
    /// The public key unique identifier.
    #[clap(long = KEY_ID, short = 'k', group = "key-tags")]
    pub(crate) key_id: Option<String>,

    /// Tag to use to retrieve the key when no key id is specified.
    #[clap(long = "tag", short = 't', value_name = "TAG", group = "key-tags")]
    pub(crate) tags: Option<Vec<String>>,

    /// The output file path for the encapsulation (ciphertext)
    #[clap(required = false, long, short = 'o')]
    pub(crate) output_file: Option<PathBuf>,
}

impl EncapsulateAction {
    pub async fn run(&self, kms_rest_client: KmsClient) -> KmsCliResult<()> {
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

        // Every KEM packs `(shared secret, encapsulation)` in `data`; `iv_counter_nonce` is empty
        let data = response.data.context("encrypted data is empty")?;
        let (shared_secret, ciphertext) = unpack_kem_encapsulation(&data)?;

        let output_file = self
            .output_file
            .clone()
            .unwrap_or_else(|| PathBuf::from("output.enc"));

        write_bytes_to_file(&ciphertext, &output_file)?;

        let session_key_file = output_file.with_extension("key");
        write_private_bytes_to_file(&shared_secret, &session_key_file)?;

        let stdout = format!(
            "The encapsulation is available at {}\nThe shared secret is available at {}",
            output_file.display(),
            session_key_file.display()
        );
        let mut stdout = console::Stdout::new(&stdout);
        stdout.set_tags(self.tags.as_ref());
        stdout.write()?;

        Ok(())
    }
}
