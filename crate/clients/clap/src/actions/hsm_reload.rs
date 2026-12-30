use clap::Parser;
use cosmian_kms_client::KmsClient;

use super::console;
use crate::error::result::{KmsCliResult, KmsCliResultHelper};

/// Reload the HSM configuration of the server without restarting it.
///
/// The server reads its configuration sources again (same arguments, environment and
/// configuration file as at startup) and applies the `[hsm]` keys and `[[hsm_instances]]`:
/// PIN changes, slots and HSM instances added or removed, HSM admins. Every other setting keeps
/// its startup value. A refused reload keeps the previous HSM configuration.
/// Sending SIGHUP to the server process does the same. Requires an active Crypto Officer.
#[derive(Parser, Debug)]
#[clap(verbatim_doc_comment)]
pub struct HsmReloadAction;

impl HsmReloadAction {
    /// Ask the server to reload its HSM configuration and print what changed.
    ///
    /// # Errors
    ///
    /// Returns an error if the caller is not an active Crypto Officer, or if the server refuses
    /// the new configuration (it then keeps the previous one).
    pub async fn process(&self, kms_rest_client: KmsClient) -> KmsCliResult<()> {
        let changes = kms_rest_client
            .hsm_reload()
            .await
            .with_context(|| "Can't reload the HSM configuration")?;
        let unchanged = ["added", "removed", "changed"].iter().all(|key| {
            changes
                .get(key)
                .and_then(serde_json::Value::as_array)
                .is_none_or(Vec::is_empty)
        });
        let message = if unchanged {
            "The HSM configuration is unchanged.".to_owned()
        } else {
            format!(
                "HSM configuration reloaded:\n{}",
                serde_json::to_string_pretty(&changes)?
            )
        };
        console::Stdout::new(&message).write()?;
        Ok(())
    }
}
