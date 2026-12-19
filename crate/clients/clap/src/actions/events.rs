//! `ckms events` — manage the key lifecycle event notifications (webhooks).
//!
//! Reserved to Crypto Officers. The server must run with `--events-enable`.

use clap::{Parser, Subcommand};
use cosmian_kms_client::{
    KmsClient,
    reexport::cosmian_kms_access::events::{CreateEventSubscription, EventType},
};

use crate::{
    actions::console,
    error::result::{KmsCliResult, KmsCliResultHelper},
};

/// Manage the key lifecycle event subscriptions and the undelivered events.
#[derive(Subcommand, Debug)]
pub enum EventsCommands {
    /// Subscribe a webhook to key lifecycle events.
    Subscribe(SubscribeAction),
    /// List the subscriptions.
    List,
    /// Delete a subscription and its dead letters.
    Unsubscribe(IdArgs),
    /// Manage the events that could not be delivered.
    #[command(subcommand)]
    DeadLetters(DeadLettersCommands),
}

/// Subcommands of `ckms events dead-letters`.
#[derive(Subcommand, Debug)]
pub enum DeadLettersCommands {
    /// List the undelivered events, newest first.
    List,
    /// Delete one undelivered event.
    Delete(IdArgs),
}

/// An identifier.
#[derive(Parser, Debug)]
pub struct IdArgs {
    /// The identifier, as shown by the `list` command.
    pub id: String,
}

/// Subscribe a webhook to key lifecycle events.
#[derive(Parser, Debug)]
pub struct SubscribeAction {
    /// HTTPS URL receiving the signed `CloudEvents`.
    #[clap(long)]
    pub url: String,

    /// Only these events (`created`, `activated`, `rotated`, `revoked`, `destroyed`, `expiring`).
    /// Default: all.
    #[clap(long = "event-type", value_name = "EVENT_TYPE")]
    pub event_types: Vec<EventType>,

    /// Only objects of this KMIP type, e.g. `SymmetricKey` or `Certificate`. Default: all.
    #[clap(long = "object-type", value_name = "OBJECT_TYPE")]
    pub object_types: Vec<String>,

    /// Only objects carrying all these tags.
    #[clap(long = "tag", short = 't', value_name = "TAG")]
    pub tags: Vec<String>,
}

impl EventsCommands {
    /// Run the subcommand.
    ///
    /// # Errors
    /// If the server refuses the request (not a Crypto Officer, events disabled, bad URL).
    pub async fn process(&self, kms_rest_client: KmsClient) -> KmsCliResult<()> {
        let out = match self {
            Self::Subscribe(a) => {
                let created = kms_rest_client
                    .create_event_subscription(&CreateEventSubscription {
                        url: a.url.clone(),
                        event_types: a.event_types.iter().map(ToString::to_string).collect(),
                        object_types: a.object_types.clone(),
                        tags: a.tags.clone(),
                    })
                    .await
                    .context("Can't create the subscription")?;
                format!(
                    "Subscription {} created.\nSigning secret (hex, shown once): {}",
                    created.subscription.id, created.signing_secret
                )
            }
            Self::List => {
                let subscriptions = kms_rest_client
                    .list_event_subscriptions()
                    .await
                    .context("Can't list the subscriptions")?;
                to_json(&subscriptions)?
            }
            Self::Unsubscribe(a) => {
                kms_rest_client
                    .delete_event_subscription(&a.id)
                    .await
                    .context("Can't delete the subscription")?
                    .success
            }
            Self::DeadLetters(DeadLettersCommands::List) => {
                let letters = kms_rest_client
                    .list_event_dead_letters()
                    .await
                    .context("Can't list the dead letters")?;
                to_json(&letters)?
            }
            Self::DeadLetters(DeadLettersCommands::Delete(a)) => {
                kms_rest_client
                    .delete_event_dead_letter(&a.id)
                    .await
                    .context("Can't delete the dead letter")?
                    .success
            }
        };
        console::Stdout::new(&out).write()?;
        Ok(())
    }
}

fn to_json<T: serde::Serialize>(value: &T) -> KmsCliResult<String> {
    serde_json::to_string_pretty(value).context("Can't format the result")
}
