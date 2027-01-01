//! `ckms events` — manage the key lifecycle event notifications (webhooks).
//!
//! Reserved to Crypto Officers. The server must run with `--events-enable`.

use clap::{Parser, Subcommand};
use cosmian_kms_client::{
    KmsClient,
    kmip_2_1::kmip_objects::ObjectType,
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
    /// List the undelivered events, newest first (at most the 1000 most recent).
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
    #[clap(long = "object-type", value_name = "OBJECT_TYPE", value_parser = parse_object_type)]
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
                    created.subscription.id,
                    created.signing_secret.as_str()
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
                if letters.len() >= DEAD_LETTER_LIST_LIMIT {
                    eprintln!(
                        "Showing the {DEAD_LETTER_LIST_LIMIT} most recent dead letters; older ones \
                         exist."
                    );
                }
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

/// Rows returned by the server's `GET /events/dead_letters` (`DEAD_LETTER_LIST_LIMIT` there).
const DEAD_LETTER_LIST_LIMIT: usize = 1000;

fn to_json<T: serde::Serialize>(value: &T) -> KmsCliResult<String> {
    serde_json::to_string_pretty(value).context("Can't format the result")
}

/// A KMIP object type name, as the server matches it; a misspelled name would never match.
fn parse_object_type(s: &str) -> Result<String, String> {
    ObjectType::try_from(s)
        .map(|t| format!("{t:?}"))
        .map_err(|_e| format!("unknown KMIP object type: {s}"))
}

#[cfg(test)]
mod tests {
    use super::parse_object_type;

    #[test]
    fn object_type_is_a_kmip_name() {
        assert_eq!(
            parse_object_type("SymmetricKey").as_deref(),
            Ok("SymmetricKey")
        );
        parse_object_type("SymmetricKeyz").unwrap_err();
        parse_object_type("").unwrap_err();
    }
}
