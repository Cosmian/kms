use clap::Parser;
use cosmian_kms_client::{
    KmsClient,
    kmip_2_1::{
        kmip_operations::{Archive, Recover},
        kmip_types::UniqueIdentifier,
    },
};

use crate::{
    actions::{console, labels::ATTRIBUTE_ID, shared::get_key_uid},
    error::result::{KmsCliResult, KmsCliResultHelper},
};

/// The object to archive or recover: its unique identifier, or tags that select one object.
#[derive(Parser, Default, Debug)]
pub struct ArchiveTargetArgs {
    /// The unique identifier of the object (any object type).
    /// If not specified, tags should be specified
    #[clap(long = ATTRIBUTE_ID, short = 'i', group = "id-tags")]
    pub id: Option<String>,

    /// Tag to use to retrieve the object when no object id is specified.
    /// To specify multiple tags, use the option multiple times.
    /// The tags must select one object: when several match, the server acts on any one of them.
    #[clap(long = "tag", short = 't', value_name = "TAG", group = "id-tags")]
    pub tags: Option<Vec<String>>,
}

impl ArchiveTargetArgs {
    fn unique_identifier(&self) -> KmsCliResult<UniqueIdentifier> {
        get_key_uid(self.id.as_ref(), self.tags.as_ref(), ATTRIBUTE_ID)
            .map(UniqueIdentifier::TextString)
    }
}

/// Archive an object (KMIP Archive): the server records an Archive Date.
///
/// Archive is not a lifecycle State: the State is unchanged and the object stays on-line
/// and usable (Get, Locate and cryptographic operations still work). Only the owner or a
/// Crypto Officer may archive; archiving an archived object fails with `Object_Archived`.
/// Undo it with `recover`.
#[derive(Parser, Default, Debug)]
pub struct ArchiveAction {
    #[clap(flatten)]
    pub target: ArchiveTargetArgs,
}

impl ArchiveAction {
    /// Run the Archive operation and print the unique identifier of the archived object.
    ///
    /// # Errors
    ///
    /// Fails when neither `--id` nor `--tag` is given, or when the server refuses the request
    /// (unknown or destroyed object, not the owner nor a Crypto Officer, already archived).
    pub async fn run(&self, kms_rest_client: KmsClient) -> KmsCliResult<UniqueIdentifier> {
        let uid = self.target.unique_identifier()?;
        let response = kms_rest_client
            .archive(Archive {
                unique_identifier: Some(uid.clone()),
            })
            .await
            .with_context(|| format!("archive of object {uid} failed"))?;
        let mut stdout = console::Stdout::new("Successfully archived the object.");
        stdout.set_unique_identifier(&response.unique_identifier);
        stdout.write()?;
        Ok(response.unique_identifier)
    }
}

/// Recover an archived object (KMIP Recover): the server deletes its Archive Date.
///
/// Succeeds without change on an object that is not archived. Same authorization as
/// `archive`: the owner or a Crypto Officer.
#[derive(Parser, Default, Debug)]
pub struct RecoverAction {
    #[clap(flatten)]
    pub target: ArchiveTargetArgs,
}

impl RecoverAction {
    /// Run the Recover operation and print the unique identifier of the recovered object.
    ///
    /// # Errors
    ///
    /// Fails when neither `--id` nor `--tag` is given, or when the server refuses the request
    /// (unknown or destroyed object, not the owner nor a Crypto Officer).
    pub async fn run(&self, kms_rest_client: KmsClient) -> KmsCliResult<UniqueIdentifier> {
        let uid = self.target.unique_identifier()?;
        let response = kms_rest_client
            .recover(Recover {
                unique_identifier: Some(uid.clone()),
            })
            .await
            .with_context(|| format!("recover of object {uid} failed"))?;
        let mut stdout = console::Stdout::new("Successfully recovered the object.");
        stdout.set_unique_identifier(&response.unique_identifier);
        stdout.write()?;
        Ok(response.unique_identifier)
    }
}
