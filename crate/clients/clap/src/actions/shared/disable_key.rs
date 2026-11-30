use clap::Parser;
use cosmian_kms_client::KmsClient;

use crate::{
    actions::{console, labels::KEY_ID},
    cli_bail,
    error::result::{KmsCliResult, KmsCliResultHelper},
};

/// The object(s) to disable or enable: one unique identifier, or every object carrying
/// all the given tags (bulk kill-switch).
#[derive(Parser, Default, Debug)]
pub(crate) struct DisableTargetArgs {
    /// The unique identifier of the object.
    /// If not specified, tags should be specified
    #[clap(long = KEY_ID, short = 'k', group = "key-tags")]
    pub(crate) key_id: Option<String>,

    /// Tag selecting every object to act on when no key id is specified (bulk).
    /// To specify multiple tags, use the option multiple times: all must match.
    #[clap(long = "tag", short = 't', value_name = "TAG", group = "key-tags")]
    pub(crate) tags: Option<Vec<String>>,
}

impl DisableTargetArgs {
    async fn set_disabled(&self, kms_rest_client: &KmsClient, disabled: bool) -> KmsCliResult<()> {
        let action = if disabled { "disable" } else { "enable" };
        if self.key_id.is_none() && self.tags.is_none() {
            cli_bail!("Either --{KEY_ID} or one or more --tag must be specified");
        }
        let uids = kms_rest_client
            .set_keys_disabled(disabled, self.key_id.as_deref(), self.tags.as_deref())
            .await
            .with_context(|| format!("failed to {action} the object(s)"))?;
        console::Stdout::new(&format!(
            "Successfully {action}d {} object(s): {}",
            uids.len(),
            uids.join(", ")
        ))
        .write()?;
        Ok(())
    }
}

/// Disable (freeze) an object: every cryptographic use is refused until it is enabled again.
///
/// Reversible kill-switch: the key material and the lifecycle state are untouched, only the
/// server-owned disabled flag is set. With a Crypto Officer configured, only an active
/// Crypto Officer may run this command. Use `--tag` to freeze every object carrying the tags.
#[derive(Parser, Default, Debug)]
pub struct DisableKeyAction {
    #[clap(flatten)]
    pub(crate) target: DisableTargetArgs,
}

impl DisableKeyAction {
    /// Run the disable action.
    ///
    /// # Errors
    ///
    /// Returns an error if no target is given or the server refuses the request.
    pub async fn run(&self, kms_rest_client: KmsClient) -> KmsCliResult<()> {
        self.target.set_disabled(&kms_rest_client, true).await
    }
}

/// Enable an object frozen by `disable`: it can be used again.
///
/// With a Crypto Officer configured, only an active Crypto Officer may run this command.
#[derive(Parser, Default, Debug)]
pub struct EnableKeyAction {
    #[clap(flatten)]
    pub(crate) target: DisableTargetArgs,
}

impl EnableKeyAction {
    /// Run the enable action.
    ///
    /// # Errors
    ///
    /// Returns an error if no target is given or the server refuses the request.
    pub async fn run(&self, kms_rest_client: KmsClient) -> KmsCliResult<()> {
        self.target.set_disabled(&kms_rest_client, false).await
    }
}
