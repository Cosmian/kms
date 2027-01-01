//! The dispatcher task: matches queued events against the webhooks and delivers them.

use std::{
    collections::HashMap,
    sync::{Arc, Weak},
    time::{Duration, Instant},
};

use cosmian_kms_access::events::CreateEventSubscription;
use cosmian_kms_server_database::reexport::{
    cosmian_kmip::SensitiveBytes, cosmian_kms_interfaces::EventDeadLetterRow,
};
use cosmian_logger::{debug, error, warn};
use serde_json::{Value, json};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use tokio::sync::{Semaphore, mpsc};
use uuid::Uuid;

use super::{EventDraft, Msg, delivery, derive_subscription_secret, matches};
use crate::{config::EventsParams, core::KMS, kms_error, result::KResult};

/// Deliveries running at the same time to one webhook. An event for a webhook that already has
/// this many in flight (a slow or hanging receiver) is dead-lettered at once, so one webhook
/// never delays the others.
const MAX_CONCURRENT_DELIVERIES_PER_TARGET: usize = 8;
/// `last_error` of an event dead-lettered because its webhook was saturated.
const SATURATED: &str = "not attempted: too many deliveries in flight to this webhook";
/// Upper bound of the delay between two attempts.
const MAX_RETRY_DELAY: Duration = Duration::from_secs(300);
/// The stored subscriptions are reloaded at least this often (changes made on another node).
const SUBSCRIPTIONS_TTL: Duration = Duration::from_secs(30);
/// `CloudEvents` `source`.
const SOURCE: &str = "urn:cosmian:kms";

/// A webhook that receives the events matching its filter.
struct Target {
    /// Subscription id, or `config:<n>` for a webhook of the configuration file.
    id: String,
    filter: CreateEventSubscription,
    key: Arc<SensitiveBytes>,
    /// Deliveries in flight to this webhook; kept across subscription reloads.
    in_flight: Arc<Semaphore>,
}

pub(super) async fn run(kms: Weak<KMS>, params: Arc<EventsParams>, mut rx: mpsc::Receiver<Msg>) {
    let mut stored: Vec<Target> = Vec::new();
    let mut loaded_at: Option<Instant> = None;
    let mut stale = true;
    let config_targets = match config_targets(&params) {
        Ok(t) => t,
        Err(e) => {
            warn!("[events] cannot derive the signing keys, events are NOT delivered: {e}");
            return;
        }
    };
    while let Some(msg) = rx.recv().await {
        let draft = match msg {
            Msg::Refresh => {
                stale = true;
                continue;
            }
            Msg::Event(draft) => *draft,
        };
        let Some(kms) = kms.upgrade() else {
            return;
        };
        if stale || loaded_at.is_none_or(|t| t.elapsed() > SUBSCRIPTIONS_TTL) {
            match load_subscriptions(&kms, &params, &stored).await {
                Ok(t) => {
                    stored = t;
                    loaded_at = Some(Instant::now());
                    stale = false;
                }
                // Keep the previously loaded subscriptions (none before a first successful
                // load): this event reaches only them and the configured webhooks.
                Err(e) => warn!(
                    uid = draft.uid,
                    "[events] cannot load the subscriptions, the {} event of {} reaches only \
                     the {} previously loaded subscription(s): {e}",
                    draft.event_type.as_str(),
                    draft.uid,
                    stored.len()
                ),
            }
        }
        let (event_type, draft_uid) = (draft.event_type, draft.uid.clone());
        let BuiltEvent {
            object_type,
            tags,
            id,
            body,
        } = match build_event(&kms, draft).await {
            Ok(r) => r,
            Err(e) => {
                warn!(
                    uid = draft_uid,
                    "[events] cannot build the {} event of {draft_uid}: {e}",
                    event_type.as_str()
                );
                continue;
            }
        };
        let body = Arc::new(body);
        for target in config_targets.iter().chain(&stored) {
            if !matches(&target.filter, event_type, object_type.as_deref(), &tags) {
                continue;
            }
            let permit = target.in_flight.clone().try_acquire_owned();
            let job = Job {
                kms: kms.clone(),
                params: Arc::clone(&params),
                subscription_id: target.id.clone(),
                url: target.filter.url.clone(),
                key: target.key.clone(),
                event_id: id.clone(),
                body: body.clone(),
            };
            tokio::task::spawn_local(async move {
                if let Ok(_permit) = permit {
                    job.deliver().await;
                } else {
                    warn!(
                        "[events] event {} not delivered to {}: {SATURATED}",
                        job.event_id, job.subscription_id
                    );
                    job.dead_letter(0, SATURATED.to_owned()).await;
                }
            });
        }
    }
}

fn config_targets(params: &EventsParams) -> KResult<Vec<Target>> {
    params
        .webhook_urls
        .iter()
        .enumerate()
        .map(|(n, url)| {
            let id = format!("config:{n}");
            Ok(Target {
                key: Arc::new(derive_subscription_secret(&params.signing_secret, &id)?.into()),
                filter: CreateEventSubscription {
                    url: url.clone(),
                    ..CreateEventSubscription::default()
                },
                id,
                in_flight: Arc::new(Semaphore::new(MAX_CONCURRENT_DELIVERIES_PER_TARGET)),
            })
        })
        .collect()
}

/// Load the stored subscriptions; a subscription already in `previous` keeps its in-flight
/// count.
async fn load_subscriptions(
    kms: &KMS,
    params: &EventsParams,
    previous: &[Target],
) -> KResult<Vec<Target>> {
    let in_flight: HashMap<&str, &Arc<Semaphore>> = previous
        .iter()
        .map(|t| (t.id.as_str(), &t.in_flight))
        .collect();
    let mut targets = Vec::new();
    for row in kms.database.list_event_subscriptions().await? {
        let filter: CreateEventSubscription = match serde_json::from_str(&row.definition) {
            Ok(f) => f,
            Err(e) => {
                warn!(
                    "[events] ignoring subscription {}: bad definition: {e}",
                    row.id
                );
                continue;
            }
        };
        targets.push(Target {
            key: Arc::new(derive_subscription_secret(&params.signing_secret, &row.id)?.into()),
            in_flight: in_flight.get(row.id.as_str()).map_or_else(
                || Arc::new(Semaphore::new(MAX_CONCURRENT_DELIVERIES_PER_TARGET)),
                |s| Arc::clone(s),
            ),
            id: row.id,
            filter,
        });
    }
    Ok(targets)
}

/// A `CloudEvents` document ready to deliver, with what the filters match on.
struct BuiltEvent {
    object_type: Option<String>,
    /// User tags only.
    tags: Vec<String>,
    /// `CloudEvents` `id`.
    id: String,
    body: Vec<u8>,
}

/// Complete the draft from the database and build the `CloudEvents` JSON document.
async fn build_event(kms: &KMS, draft: EventDraft) -> KResult<BuiltEvent> {
    let (mut object_type, mut algorithm, mut tags) =
        (draft.object_type, draft.algorithm, draft.tags);
    // The enrichment is optional: a failed read leaves the fields out rather than drop the event.
    if (object_type.is_none() || algorithm.is_none())
        && let Some((_state, attributes)) = kms
            .database
            .retrieve_state(&draft.uid)
            .await
            .unwrap_or_else(|e| {
                warn!(uid = draft.uid, "[events] cannot read the state: {e}");
                None
            })
    {
        object_type = object_type.or_else(|| attributes.object_type.map(|t| format!("{t:?}")));
        algorithm =
            algorithm.or_else(|| attributes.cryptographic_algorithm.map(|a| format!("{a:?}")));
    }
    let tags: Vec<String> = match tags.take() {
        Some(t) => t,
        None => kms
            .database
            .retrieve_tags(&draft.uid)
            .await
            .unwrap_or_else(|e| {
                warn!(uid = draft.uid, "[events] cannot read the tags: {e}");
                std::collections::HashSet::default()
            })
            .into_iter()
            .collect(),
    }
    .into_iter()
    // System tags (`_kk`, `_serial=...`) are internal.
    .filter(|t| !t.starts_with('_'))
    .collect();
    let now = OffsetDateTime::now_utc();
    let id = Uuid::new_v4().to_string();
    // The details first: a detail named like a reserved member never overwrites it.
    let mut data = draft.details;
    data.insert("uid".to_owned(), draft.uid.clone().into());
    data.insert("event".to_owned(), draft.event_type.as_str().into());
    data.insert("object_type".to_owned(), json!(object_type));
    data.insert("algorithm".to_owned(), json!(algorithm));
    data.insert("tags".to_owned(), json!(tags));
    data.insert("actor".to_owned(), json!(draft.actor));
    let event: Value = json!({
        "specversion": "1.0",
        "id": id,
        "source": SOURCE,
        "type": draft.event_type.cloudevents_type(),
        "subject": draft.uid,
        "time": now.format(&Rfc3339).map_err(|e| kms_error!("cannot format the event time: {e}"))?,
        "datacontenttype": "application/json",
        "data": data,
    });
    Ok(BuiltEvent {
        object_type,
        tags,
        id,
        body: serde_json::to_vec(&event)
            .map_err(|e| kms_error!("cannot serialize the event: {e}"))?,
    })
}

/// One event to one webhook.
struct Job {
    kms: Arc<KMS>,
    params: Arc<EventsParams>,
    subscription_id: String,
    url: String,
    key: Arc<SensitiveBytes>,
    event_id: String,
    body: Arc<Vec<u8>>,
}

impl Job {
    /// Try up to `max_attempts` times with exponential backoff, then store a dead letter.
    async fn deliver(&self) {
        let mut attempts = 0_u32;
        let mut delay = self.params.retry_initial_delay;
        let last_error = loop {
            attempts += 1;
            let error = match self.attempt().await {
                Ok(()) => {
                    debug!(
                        "[events] {} delivered to {}",
                        self.event_id, self.subscription_id
                    );
                    return;
                }
                Err(e) => e,
            };
            if !error.retryable || attempts >= self.params.max_attempts {
                break error.message;
            }
            tokio::time::sleep(delay).await;
            // shortcut: no jitter, a burst of events retries in lockstep; add jitter if a
            // receiver is overloaded by it.
            delay = (delay * 2).min(MAX_RETRY_DELAY);
        };
        warn!(
            "[events] event {} not delivered to {} after {attempts} attempt(s): {last_error}",
            self.event_id, self.subscription_id
        );
        self.dead_letter(attempts, last_error).await;
    }

    async fn attempt(&self) -> Result<(), delivery::DeliveryError> {
        // Validated again: the target may have been stored by an older configuration.
        let url = delivery::validate_webhook_url(&self.url, self.params.allow_insecure_targets)
            .map_err(|e| delivery::DeliveryError::permanent(e.to_string()))?;
        let timestamp = OffsetDateTime::now_utc().unix_timestamp();
        let signature = delivery::sign(&self.key, timestamp, &self.body)
            .map_err(|e| delivery::DeliveryError::permanent(e.to_string()))?;
        let (signature, timestamp) = (format!("sha256={signature}"), timestamp.to_string());
        let headers = [
            ("X-KMS-Signature", signature.as_str()),
            ("X-KMS-Timestamp", timestamp.as_str()),
            ("X-KMS-Event-Id", self.event_id.as_str()),
            ("X-KMS-Subscription-Id", self.subscription_id.as_str()),
        ];
        delivery::post(
            &url,
            &self.body,
            &headers,
            self.params.allow_insecure_targets,
            self.params.request_timeout,
        )
        .await
    }

    async fn dead_letter(&self, attempts: u32, last_error: String) {
        let now = OffsetDateTime::now_utc().unix_timestamp();
        let retention =
            i64::try_from(self.params.dead_letter_retention.as_secs()).unwrap_or(i64::MAX);
        let row = EventDeadLetterRow {
            id: Uuid::new_v4().to_string(),
            subscription_id: self.subscription_id.clone(),
            event: String::from_utf8_lossy(&self.body).into_owned(),
            attempts: i64::from(attempts),
            last_error,
            failed_at: now,
        };
        if let Err(e) = self
            .kms
            .database
            .insert_event_dead_letter(&row, now.saturating_sub(retention))
            .await
        {
            error!(
                event_id = self.event_id,
                subscription_id = self.subscription_id,
                "[events] event {} to {} lost after {} attempt(s) ({}): cannot store its dead \
                 letter: {e}",
                self.event_id,
                self.subscription_id,
                row.attempts,
                row.last_error
            );
        }
    }
}
