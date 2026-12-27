use std::{io::Write as _, path::PathBuf};

use base64::Engine;
use clap::Parser;
use cosmian_kmip::{
    kmip_0::kmip_types::{HashingAlgorithm, PaddingMethod},
    kmip_2_1::{
        kmip_data_structures::KeyValue,
        kmip_types::{CryptographicAlgorithm, CryptographicParameters, KeyFormatType, Tag},
    },
};
use cosmian_kms_client::{ExportObjectParams, KmsClient, export_object, write_bytes_to_file};

use crate::{
    actions::{
        attributes::{ensure_active, get_attributes},
        aws::byok::wrapping_algorithms::AwsKmsWrappingAlgorithm,
        console,
    },
    cli_bail,
    error::{
        KmsCliError,
        result::{KmsCliResult, KmsCliResultHelper},
    },
};

/// Wrap a KMS key with an AWS Key Encryption Key (KEK).
#[derive(Parser)]
#[clap(verbatim_doc_comment)]
pub struct ExportByokAction {
    /// The unique ID of the KMS private key that will be wrapped and then exported
    #[clap(required = true)]
    pub(crate) key_id: String,

    /// The AWS KEK ID in this KMS.
    #[clap(required = true)]
    pub(crate) kek_id: String,

    /// The file path containing the import token previously generated when importing the KEK.
    /// This file isn't read and neither used by the KMS, it's simply for providing copy-paste ready output for
    /// aws cli users upon a successful key material wrapping
    #[clap(required = false)]
    pub(crate) token_file_path: Option<PathBuf>,

    /// If not specified, a base64 encoded blob containing the key material will be printed to stdout. Can be piped to desired file or command.
    #[clap(required = false)]
    pub(crate) output_file_path: Option<PathBuf>,
}

impl ExportByokAction {
    pub async fn run(&self, kms_client: KmsClient) -> KmsCliResult<String> {
        let (wrapping_cryptographic_parameters, key_arn) =
            self.resolve_kek_wrapping_params(&kms_client).await?;

        // AWS requires asymmetric key material as PKCS#8 (RFC 5208): a private key stored in
        // another format (e.g. PKCS#1) is wrapped as it is stored unless converted.
        let (_, key_attributes) = get_attributes(
            &kms_client,
            &self.key_id,
            &[Tag::ObjectType, Tag::State],
            &[],
        )
        .await?;
        ensure_active(
            &self.key_id,
            key_attributes.get("State").and_then(|v| v.as_str()),
        )?;
        let key_format_type = (key_attributes.get("ObjectType").and_then(|v| v.as_str())
            == Some("PrivateKey"))
        .then_some(KeyFormatType::PKCS8);

        // Export the key wrapped with the KEK
        let export_params = ExportObjectParams {
            wrapping_key_id: Some(&self.kek_id),
            key_format_type,
            wrapping_cryptographic_parameters,
            ..Default::default()
        };

        let (_, object, _) = export_object(&kms_client, &self.key_id, export_params).await?;

        // Recover the wrapped bytes from the KeyBlock
        let key_block = object.key_block()?;
        let Some(KeyValue::ByteString(wrapped_key)) = &key_block.key_value else {
            cli_bail!("The wrapped key should be a byte string");
        };
        let b64_key = base64::engine::general_purpose::STANDARD.encode(wrapped_key);

        if let Some(file_path) = &self.output_file_path {
            write_bytes_to_file(wrapped_key, file_path)?;

            // Print all formatting and instructions to stderr to not interfere with pipes. THIS IS NOT A MISTAKE, THIS WAS INTENTIONAL, and editing the lines below might break all the bash automated byok scripts, so be mindful of that if ever you will change this code.
            eprint!("The encrypted key material was successfully written to ");
            write!(std::io::stdout().lock(), "{}", file_path.display())?;
            eprintln!(
                "{} for key {}.\n\n\
         To import into AWS KMS using the API, run:\n\
         aws kms import-key-material \\\n\
             --key-id {} \\\n\
             --encrypted-key-material fileb://{} \\\n\
             --import-token fileb://{} \\\n\
             --expiration-model KEY_MATERIAL_DOES_NOT_EXPIRE",
                wrapped_key.len(),
                self.key_id,
                key_arn.as_deref().unwrap_or("<AWS_KEY_ARN>"),
                file_path.display(),
                self.token_file_path.as_ref().map_or_else(
                    || "<IMPORT_TOKEN_FILE>".to_owned(),
                    |p| { p.display().to_string() }
                )
            );
        } else {
            // Same as above: descriptive info to stderr...
            eprintln!("Wrapped key material (base64-encoded):");
            // And raw output goes to stdout (can be piped)
            let stdout = console::Stdout::new(&b64_key);
            stdout.write()?;
        }
        Ok(b64_key)
    }

    /// Resolve the KEK wrapping parameters by reading the KEK's tags from the KMS.
    /// Returns the cryptographic parameters for wrapping and the optional AWS key ARN.
    async fn resolve_kek_wrapping_params(
        &self,
        kms_client: &KmsClient,
    ) -> KmsCliResult<(Option<CryptographicParameters>, Option<String>)> {
        let (_kek_id, kek_attributes) =
            get_attributes(kms_client, &self.kek_id, &[Tag::Tag], &[]).await?;
        let kek_tag_error = |msg: &str| -> String {
            format!(
                "The KEK is not an AWS Key Encryption Key: {msg}. Import it using the \
                 `cosmian kms aws byok import` command."
            )
        };

        let tags: Vec<String> = serde_json::from_value(
            kek_attributes
                .get("Tag")
                .context(&kek_tag_error("no tags"))?
                .clone(),
        )?;

        if !tags.contains(&"aws".to_owned()) {
            return Err(KmsCliError::InconsistentOperation(kek_tag_error(
                "missing `aws` tag",
            )));
        }

        let key_arn = tags
            .iter()
            .find_map(|t| t.strip_prefix("key_arn:"))
            .map(String::from);

        let wrapping_algorithm = tags
            .iter()
            .find(|t| t.starts_with("wrapping_algorithm:"))
            .context(&kek_tag_error("wrapping algorithm not found"))?
            .strip_prefix("wrapping_algorithm:")
            .ok_or_else(|| KmsCliError::Default(kek_tag_error("invalid wrapping algorithm tag")))?
            .parse::<AwsKmsWrappingAlgorithm>()
            .context(&kek_tag_error("invalid wrapping algorithm tag"))?;

        let params = match wrapping_algorithm {
            AwsKmsWrappingAlgorithm::RsaesOaepSha1 => CryptographicParameters {
                cryptographic_algorithm: Some(CryptographicAlgorithm::RSA),
                padding_method: Some(PaddingMethod::OAEP),
                hashing_algorithm: Some(HashingAlgorithm::SHA1),
                ..CryptographicParameters::default()
            },
            AwsKmsWrappingAlgorithm::RsaesOaepSha256 => CryptographicParameters {
                cryptographic_algorithm: Some(CryptographicAlgorithm::RSA),
                padding_method: Some(PaddingMethod::OAEP),
                hashing_algorithm: Some(HashingAlgorithm::SHA256),
                ..CryptographicParameters::default()
            },
            AwsKmsWrappingAlgorithm::RsaAesKeyWrapSha1 => CryptographicParameters {
                cryptographic_algorithm: Some(CryptographicAlgorithm::RSA),
                padding_method: Some(PaddingMethod::None),
                hashing_algorithm: Some(HashingAlgorithm::SHA1),
                ..CryptographicParameters::default()
            },
            AwsKmsWrappingAlgorithm::RsaAesKeyWrapSha256 => CryptographicParameters {
                cryptographic_algorithm: Some(CryptographicAlgorithm::RSA),
                padding_method: Some(PaddingMethod::None),
                hashing_algorithm: Some(HashingAlgorithm::SHA256),
                ..CryptographicParameters::default()
            },
        };

        Ok((Some(params), key_arn))
    }
}
