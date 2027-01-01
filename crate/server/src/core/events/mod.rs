//! Key lifecycle event notifications.
//!
//! Operations call [`KMS::publish_event`]: it reads the object type, algorithm and tags (two
//! metadata reads), then queues the event without waiting for its delivery; it never fails the
//! operation. A dispatcher task matches the event against the webhooks of the
//! configuration file and the subscriptions stored in the database, and delivers a signed
//! `CloudEvents` document to each of them with retries; an event that cannot be delivered is
//! stored as a dead letter. Other modules (certificate expiry, ...) reuse the bus by publishing
//! an [`EventDraft`].

mod delivery;
mod dispatcher;

use std::{
    fmt,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicU64, Ordering},
    },
};

use cosmian_kms_access::events::{CreateEventSubscription, EventType};
use cosmian_kms_server_database::reexport::{
    cosmian_kmip::kmip_2_1::{
        extra::tagging::SYSTEM_TAG_PUBLIC_KEY, kmip_operations::ReKeyKeyPairResponse,
        kmip_types::LinkType,
    },
    cosmian_kms_interfaces::ObjectWithMetadata,
};
use cosmian_logger::{error, warn};
#[cfg(test)]
pub(crate) use delivery::sign;
pub(crate) use delivery::{derive_subscription_secret, validate_webhook_url};
use serde_json::{Map, Value};
use tokio::sync::mpsc;
use zeroize::Zeroizing;

use crate::{
    config::{EventsConfig, EventsParams},
    core::{KMS, uid_utils::ObjectHandle},
    error::KmsError,
    middlewares::UserId,
    result::KResult,
};

/// Events queued between the operations and the dispatcher; the excess is dropped.
const QUEUE_CAPACITY: usize = 4096;

/// Minimal length of `--events-signing-secret`, in bytes.
const MIN_SIGNING_SECRET_BYTES: usize = 32;

/// Largest `--events-certificate-expiry-warning-days` threshold.
pub(crate) const MAX_EXPIRY_WARNING_DAYS: u32 = 3650;

/// An event to publish. Fields left `None` are filled from the database by the dispatcher.
pub(crate) struct EventDraft {
    pub(crate) event_type: EventType,
    pub(crate) uid: String,
    /// The user whose request caused the event.
    pub(crate) actor: Option<String>,
    /// KMIP object type name, read when the event is published; `None` if that read failed
    /// (the dispatcher retries it).
    pub(crate) object_type: Option<String>,
    pub(crate) algorithm: Option<String>,
    /// Tags of the object, system tags included.
    pub(crate) tags: Option<Vec<String>>,
    /// Extra `data` members (`state`, `replaces`, ...). Never key material.
    pub(crate) details: Map<String, Value>,
}

pub(crate) enum Msg {
    Event(Box<EventDraft>),
    /// The subscriptions changed: reload them before the next event.
    Refresh,
}

/// Queue of the events to publish.
pub(crate) struct EventBus {
    tx: mpsc::Sender<Msg>,
    dropped: AtomicU64,
}

impl EventBus {
    fn publish(&self, draft: EventDraft) {
        if let Err(e) = self.tx.try_send(Msg::Event(Box::new(draft))) {
            let dropped = self.dropped.fetch_add(1, Ordering::Relaxed);
            if dropped.is_multiple_of(1000) {
                if matches!(e, mpsc::error::TrySendError::Closed(_)) {
                    // The dispatcher failed to start or stopped: no event is delivered at all.
                    error!(
                        "[events] dispatcher not running: {} event(s) dropped so far",
                        dropped + 1
                    );
                } else {
                    warn!(
                        "[events] queue full: {} event(s) dropped so far",
                        dropped + 1
                    );
                }
            }
        }
    }

    /// Reload the subscriptions on the next event.
    pub(crate) fn refresh(&self) {
        // A full queue already makes the dispatcher reload soon enough (cache TTL).
        drop(self.tx.try_send(Msg::Refresh));
    }
}

impl KMS {
    /// Queue a lifecycle event of object `uid`; a no-op when events are disabled.
    /// `details` are extra `data` members and must never hold key material.
    ///
    /// The object type, algorithm and tags are read here, before the operation returns, so that a
    /// later `Destroy --remove` cannot erase them. A failed read leaves them to the dispatcher.
    pub(crate) async fn publish_event(
        &self,
        event_type: EventType,
        uid: &impl fmt::Display,
        actor: &UserId,
        details: &[(&str, String)],
    ) {
        let draft = self.capture_event(event_type, uid, actor, details).await;
        self.publish_prepared(draft);
    }

    /// Read the object type, algorithm and tags of `uid` now, for an event queued later with
    /// [`KMS::publish_prepared`], e.g. once the object is deleted and they are unreadable.
    /// `None` when events are disabled.
    pub(crate) async fn capture_event(
        &self,
        event_type: EventType,
        uid: &impl fmt::Display,
        actor: &UserId,
        details: &[(&str, String)],
    ) -> Option<EventDraft> {
        self.events.get()?;
        let uid = uid.to_string();
        // Two independent reads on the operation's response path: run them together.
        let (state, tags) = tokio::join!(
            self.database.retrieve_state(&uid),
            self.database.retrieve_tags(&uid)
        );
        let (object_type, algorithm) = match state {
            Ok(Some((_state, attributes))) => (
                attributes.object_type.map(|t| format!("{t:?}")),
                attributes.cryptographic_algorithm.map(|a| format!("{a:?}")),
            ),
            Ok(None) => (None, None),
            Err(e) => {
                warn!(uid = uid, "[events] cannot read the state of {uid}: {e}");
                (None, None)
            }
        };
        let tags = tags
            .inspect_err(|e| warn!(uid = uid, "[events] cannot read the tags of {uid}: {e}"))
            .ok()
            .map(|tags| tags.into_iter().collect());
        Some(EventDraft {
            event_type,
            uid,
            actor: Some(actor.to_string()),
            object_type,
            algorithm,
            tags,
            details: details
                .iter()
                .map(|(k, v)| ((*k).to_owned(), Value::from(v.as_str())))
                .collect(),
        })
    }
}

impl KMS {
    /// Capture what the dispatcher could not read after the operation (the object type and
    /// the tags of an object that Destroy removes). `None` when events are disabled.
    pub(crate) async fn prepare_event(
        &self,
        event_type: EventType,
        owm: &ObjectWithMetadata,
        actor: &UserId,
    ) -> Option<EventDraft> {
        self.events.get()?;
        // A failed tag read must not drop the event: the dispatcher leaves `tags` out.
        let tags = self
            .database
            .retrieve_tags(owm.id())
            .await
            .ok()
            .map(|tags| tags.into_iter().collect());
        Some(EventDraft {
            event_type,
            uid: owm.id().to_owned(),
            actor: Some(actor.to_string()),
            object_type: Some(format!("{:?}", owm.object().object_type())),
            algorithm: owm
                .attributes()
                .cryptographic_algorithm
                .map(|a| format!("{a:?}")),
            tags,
            details: Map::new(),
        })
    }

    /// Queue `rotated` for both keys of a re-keyed pair, each with `replaces` set to the key it
    /// replaces: the `ReplacedObjectLink` of the new key or, for an HSM pair (no stored links),
    /// `replaced_private` and its public key `<uid>_pk`. `details` are added to both events.
    pub(crate) async fn publish_keypair_rotated(
        &self,
        response: &ReKeyKeyPairResponse,
        replaced_private: Option<&str>,
        user: &UserId,
        details: &[(&str, String)],
    ) {
        if self.events.get().is_none() {
            return;
        }
        let hsm_public = replaced_private
            .filter(|uid| ObjectHandle::from(*uid).is_hsm())
            .map(|uid| format!("{uid}{SYSTEM_TAG_PUBLIC_KEY}"));
        for (new_uid, fallback) in [
            (
                &response.private_key_unique_identifier,
                replaced_private.map(str::to_owned),
            ),
            (&response.public_key_unique_identifier, hsm_public),
        ] {
            self.publish_rotated(new_uid, fallback, user, details).await;
        }
    }

    /// Queue `rotated` for `new_uid` with `replaces` set to its `ReplacedObjectLink` (the
    /// resolved replaced object, never a `name@latest` request handle), else to `fallback`.
    pub(crate) async fn publish_rotated(
        &self,
        new_uid: &impl fmt::Display,
        fallback: Option<String>,
        user: &UserId,
        details: &[(&str, String)],
    ) {
        if self.events.get().is_none() {
            return;
        }
        let new_uid = new_uid.to_string();
        let replaces = match self.database.retrieve_state(&new_uid).await {
            Ok(Some((_state, attributes))) => attributes
                .get_link(LinkType::ReplacedObjectLink)
                .map(|link| link.to_string()),
            Ok(None) => None,
            Err(e) => {
                warn!(
                    uid = new_uid,
                    "[events] cannot read the replaced key of {new_uid}: {e}"
                );
                None
            }
        }
        .or(fallback);
        let mut all = details.to_vec();
        all.extend(replaces.map(|uid| ("replaces", uid)));
        self.publish_event(EventType::Rotated, &new_uid, user, &all)
            .await;
    }

    /// Queue an event captured by [`KMS::prepare_event`] or [`KMS::capture_event`]. Inside
    /// [`hold`], the event is kept until the batch outcome is known.
    pub(crate) fn publish_prepared(&self, draft: Option<EventDraft>) {
        let (Some(bus), Some(draft)) = (self.events.get(), draft) else {
            return;
        };
        match HELD.try_with(Arc::clone) {
            Ok(held) => held
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(draft),
            Err(_) => bus.publish(draft),
        }
    }

    /// Queue the events kept by [`hold`].
    pub(crate) fn release_held_events(&self, held: &HeldEvents) {
        let drafts = std::mem::take(&mut *held.lock().unwrap_or_else(PoisonError::into_inner));
        if let Some(bus) = self.events.get() {
            for draft in drafts {
                bus.publish(draft);
            }
        }
    }
}

/// Events kept back while one item of an Undo batch runs.
pub(crate) type HeldEvents = Arc<Mutex<Vec<EventDraft>>>;

tokio::task_local! {
    static HELD: HeldEvents;
}

/// Run `future` keeping its events in `held` instead of queuing them: the caller queues them
/// with [`KMS::release_held_events`] only if the operation is not undone.
pub(crate) async fn hold<F: Future>(held: HeldEvents, future: F) -> F::Output {
    HELD.scope(held, future).await
}

/// Start the dispatcher when events are enabled. Called once, after the KMS is shared.
pub(crate) fn start(kms: &Arc<KMS>) {
    let Some(params) = kms.params.events.as_ref().map(Arc::clone) else {
        return;
    };
    let (tx, rx) = mpsc::channel(QUEUE_CAPACITY);
    if kms
        .events
        .set(EventBus {
            tx,
            dropped: AtomicU64::new(0),
        })
        .is_ok()
    {
        // Database futures are not `Send`: run on a dedicated thread, like the cron jobs.
        let kms = Arc::downgrade(kms);
        std::thread::spawn(move || {
            let rt = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(e) => {
                    warn!("[events] cannot build the runtime, events are NOT delivered: {e}");
                    return;
                }
            };
            tokio::task::LocalSet::new().block_on(&rt, dispatcher::run(kms, params, rx));
        });
    }
}

/// Validate the `[events]` configuration. `Ok(None)` when events are disabled.
///
/// # Errors
/// `InvalidRequest` when the signing secret is missing, not hex or too short, a numeric
/// setting is 0, or a configured webhook URL is unsafe.
pub(crate) fn resolve_params(conf: &EventsConfig) -> KResult<Option<EventsParams>> {
    if !conf.events_enable {
        if conf.events_signing_secret.is_some() || !conf.events_webhook_urls.is_empty() {
            return Err(KmsError::InvalidRequest(
                "--events-signing-secret and --events-webhook-url require --events-enable"
                    .to_owned(),
            ));
        }
        return Ok(None);
    }
    let secret = conf.events_signing_secret.as_deref().ok_or_else(|| {
        KmsError::InvalidRequest("--events-enable requires --events-signing-secret".to_owned())
    })?;
    let signing_secret = Zeroizing::new(hex::decode(secret).map_err(|_e| {
        KmsError::InvalidRequest("--events-signing-secret must be hex-encoded".to_owned())
    })?);
    if signing_secret.len() < MIN_SIGNING_SECRET_BYTES {
        return Err(KmsError::InvalidRequest(format!(
            "--events-signing-secret must be at least {MIN_SIGNING_SECRET_BYTES} bytes \
             ({} hex characters)",
            2 * MIN_SIGNING_SECRET_BYTES
        )));
    }
    if conf.events_max_attempts == 0
        || conf.events_retry_initial_delay_ms == 0
        || conf.events_request_timeout_seconds == 0
        || conf.events_dead_letter_retention_days == 0
    {
        return Err(KmsError::InvalidRequest(
            "--events-max-attempts, --events-retry-initial-delay-ms, \
             --events-request-timeout-seconds and --events-dead-letter-retention-days must be \
             greater than 0"
                .to_owned(),
        ));
    }
    for url in &conf.events_webhook_urls {
        validate_webhook_url(url, conf.events_allow_insecure_targets)?;
    }
    // Fail at startup, not in the dispatcher thread where the failure would only be logged.
    derive_subscription_secret(&signing_secret, "config:0")?;
    let mut warning_days = conf.events_certificate_expiry_warning_days.clone();
    warning_days.sort_unstable();
    warning_days.dedup();
    if conf.events_certificate_expiry_scan_hours > 0
        && (warning_days.is_empty()
            || warning_days
                .iter()
                .any(|d| !(1..=MAX_EXPIRY_WARNING_DAYS).contains(d)))
    {
        return Err(KmsError::InvalidRequest(format!(
            "--events-certificate-expiry-warning-days needs at least one threshold, each between 1 \
             and {MAX_EXPIRY_WARNING_DAYS} days"
        )));
    }
    Ok(Some(EventsParams {
        signing_secret: signing_secret.into(),
        webhook_urls: conf.events_webhook_urls.clone(),
        allow_insecure_targets: conf.events_allow_insecure_targets,
        max_attempts: conf.events_max_attempts,
        retry_initial_delay: std::time::Duration::from_millis(conf.events_retry_initial_delay_ms),
        request_timeout: std::time::Duration::from_secs(conf.events_request_timeout_seconds),
        dead_letter_retention: std::time::Duration::from_secs(
            u64::from(conf.events_dead_letter_retention_days) * 86_400,
        ),
        certificate_expiry_warning_days: warning_days,
        certificate_expiry_scan_interval: std::time::Duration::from_secs(
            u64::from(conf.events_certificate_expiry_scan_hours) * 3600,
        ),
    }))
}

/// Whether an event matches a subscription: every filter list is empty (matches all) or
/// contains the event's value; all the subscription tags must be on the object.
pub(crate) fn matches(
    filter: &CreateEventSubscription,
    event_type: EventType,
    object_type: Option<&str>,
    tags: &[String],
) -> bool {
    (filter.event_types.is_empty() || filter.event_types.iter().any(|t| t == event_type.as_str()))
        && (filter.object_types.is_empty()
            || object_type.is_some_and(|o| {
                filter
                    .object_types
                    .iter()
                    .any(|f| f.eq_ignore_ascii_case(o))
            }))
        && filter.tags.iter().all(|t| tags.contains(t))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn filter(
        event_types: &[&str],
        object_types: &[&str],
        tags: &[&str],
    ) -> CreateEventSubscription {
        let own = |v: &[&str]| v.iter().map(|s| (*s).to_owned()).collect();
        CreateEventSubscription {
            url: "https://example.com".to_owned(),
            event_types: own(event_types),
            object_types: own(object_types),
            tags: own(tags),
        }
    }

    #[test]
    fn filters_match_on_type_object_type_and_all_tags() {
        let tags = vec!["prod".to_owned(), "db".to_owned()];
        let t = EventType::Revoked;
        assert!(matches(&filter(&[], &[], &[]), t, None, &[]));
        assert!(matches(
            &filter(&["revoked"], &["symmetrickey"], &["prod"]),
            t,
            Some("SymmetricKey"),
            &tags
        ));
        assert!(!matches(&filter(&["created"], &[], &[]), t, None, &tags));
        assert!(!matches(
            &filter(&[], &["Certificate"], &[]),
            t,
            Some("SymmetricKey"),
            &tags
        ));
        assert!(!matches(
            &filter(&[], &["Certificate"], &[]),
            t,
            None,
            &tags
        ));
        assert!(!matches(&filter(&[], &[], &["prod", "eu"]), t, None, &tags));
    }

    #[test]
    fn config_validation() {
        let valid = EventsConfig {
            events_enable: true,
            events_signing_secret: Some("ab".repeat(32)),
            ..EventsConfig::default()
        };
        assert!(resolve_params(&valid).unwrap().is_some());
        assert!(resolve_params(&EventsConfig::default()).unwrap().is_none());
        // Each rejection must be for the expected reason, not any error.
        let bad = |expected: &str, f: &dyn Fn(&mut EventsConfig)| {
            let mut c = valid.clone();
            f(&mut c);
            let e = resolve_params(&c).unwrap_err();
            assert!(
                matches!(&e, KmsError::InvalidRequest(m) if m.contains(expected)),
                "expected `{expected}`, got {e}"
            );
        };
        bad("requires --events-signing-secret", &|c| {
            c.events_signing_secret = None;
        });
        bad("at least", &|c| {
            c.events_signing_secret = Some("ab".repeat(8));
        });
        bad("hex-encoded", &|c| {
            c.events_signing_secret = Some("zz".repeat(32));
        });
        bad("require --events-enable", &|c| c.events_enable = false);
        bad("require --events-enable", &|c| {
            c.events_enable = false;
            c.events_signing_secret = None;
            c.events_webhook_urls = vec!["https://example.com/hook".to_owned()];
        });
        bad("greater than 0", &|c| c.events_max_attempts = 0);
        bad("greater than 0", &|c| c.events_retry_initial_delay_ms = 0);
        bad("greater than 0", &|c| c.events_request_timeout_seconds = 0);
        bad("greater than 0", &|c| {
            c.events_dead_letter_retention_days = 0;
        });
        bad("at least one threshold", &|c| {
            c.events_certificate_expiry_warning_days = vec![];
        });
        bad("at least one threshold", &|c| {
            c.events_certificate_expiry_warning_days = vec![30, 0];
        });
        bad("at least one threshold", &|c| {
            c.events_certificate_expiry_warning_days = vec![MAX_EXPIRY_WARNING_DAYS + 1];
        });
        let mut unordered = valid.clone();
        unordered.events_certificate_expiry_warning_days = vec![7, 30, 7, 1];
        assert_eq!(
            resolve_params(&unordered)
                .unwrap()
                .unwrap()
                .certificate_expiry_warning_days,
            vec![1, 7, 30]
        );
        let mut no_scan = valid.clone();
        no_scan.events_certificate_expiry_warning_days = vec![];
        no_scan.events_certificate_expiry_scan_hours = 0;
        assert!(resolve_params(&no_scan).unwrap().is_some());
        bad("the scheme must be https", &|c| {
            c.events_webhook_urls = vec!["http://example.com/hook".to_owned()];
        });
        bad("invalid webhook URL", &|c| {
            c.events_webhook_urls = vec!["https://169.254.169.254/latest".to_owned()];
        });
        bad("credentials in the URL", &|c| {
            c.events_webhook_urls = vec!["https://user:pw@example.com/hook".to_owned()];
        });
        let mut insecure = valid;
        insecure.events_allow_insecure_targets = true;
        insecure.events_webhook_urls = vec!["http://127.0.0.1:9/hook".to_owned()];
        assert!(resolve_params(&insecure).unwrap().is_some());
    }
}
