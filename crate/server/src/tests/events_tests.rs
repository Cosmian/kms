//! Key lifecycle event notifications: delivery to an in-process mock receiver, retry,
//! non-blocking, dead letters, subscription filters, payload content and authorization.

use std::{
    collections::{BTreeSet, HashMap},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use actix_web::{test::TestRequest, web::Data};
use cosmian_kms_access::events::{
    CreateEventSubscription, CreatedEventSubscription, EventSubscription,
};
use cosmian_kms_interfaces::{EventDeadLetterRow, EventSubscriptionRow};
use cosmian_kms_server_database::reexport::cosmian_kmip::{
    kmip_0::kmip_types::{RevocationReason, RevocationReasonCode},
    kmip_2_1::{
        extra::tagging::VENDOR_ID_COSMIAN,
        kmip_operations::{Activate, Destroy, ReKey, Revoke},
        kmip_types::{CryptographicAlgorithm, UniqueIdentifier},
        requests::symmetric_key_create_request,
    },
};
use serde_json::Value;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};

use crate::{
    config::{ClapConfig, EventsConfig},
    core::{
        KMS,
        events::{self, derive_subscription_secret, sign},
        operations::certificate_expiry::run_certificate_expiry_scan,
    },
    middlewares::UserId,
    result::KResult,
    routes::events as routes,
    tests::{
        certificate_expiry_tests::certify_valid_days,
        test_utils::{https_clap_config, test_kms_with_config},
    },
};

const SECRET_HEX: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

struct Received {
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

/// A webhook receiver answering `status(n)` to its `n`-th request after `delay`.
struct MockReceiver {
    url: String,
    received: Arc<Mutex<Vec<Received>>>,
    responded: Arc<AtomicUsize>,
}

impl MockReceiver {
    async fn start(status: impl Fn(usize) -> u16 + Send + Sync + 'static, delay: Duration) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let url = format!("http://{}/hook", listener.local_addr().expect("addr"));
        let received = Arc::new(Mutex::new(Vec::new()));
        let responded = Arc::new(AtomicUsize::new(0));
        let status = Arc::new(status);
        let (r, d) = (received.clone(), responded.clone());
        tokio::spawn(async move {
            let counter = Arc::new(AtomicUsize::new(0));
            while let Ok((mut socket, _)) = listener.accept().await {
                let (r, d, status, counter) =
                    (r.clone(), d.clone(), status.clone(), counter.clone());
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut chunk = [0_u8; 4096];
                    let (head_len, content_length) = loop {
                        let n = socket.read(&mut chunk).await.unwrap_or(0);
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&chunk[..n]);
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            let head = String::from_utf8_lossy(&buf[..pos]).to_lowercase();
                            let len = head
                                .lines()
                                .find_map(|l| l.strip_prefix("content-length:"))
                                .and_then(|v| v.trim().parse::<usize>().ok())
                                .unwrap_or(0);
                            break (pos + 4, len);
                        }
                    };
                    while buf.len() < head_len + content_length {
                        let n = socket.read(&mut chunk).await.unwrap_or(0);
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&chunk[..n]);
                    }
                    let headers = String::from_utf8_lossy(&buf[..head_len])
                        .lines()
                        .filter_map(|l| l.split_once(": "))
                        .map(|(k, v)| (k.to_lowercase(), v.to_owned()))
                        .collect();
                    r.lock().expect("lock").push(Received {
                        headers,
                        body: buf[head_len..head_len + content_length].to_vec(),
                    });
                    let n = counter.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(delay).await;
                    let code = status(n);
                    let reply = format!(
                        "HTTP/1.1 {code} X\r\nContent-Length: 0\r\nConnection: close\r\n\
                         Location: http://127.0.0.1:1/redirected\r\n\r\n"
                    );
                    drop(socket.write_all(reply.as_bytes()).await);
                    d.fetch_add(1, Ordering::SeqCst);
                });
            }
        });
        Self {
            url,
            received,
            responded,
        }
    }

    fn count(&self) -> usize {
        self.received.lock().expect("lock").len()
    }

    /// The JSON events received, with their headers.
    fn events(&self) -> Vec<(HashMap<String, String>, Value, Vec<u8>)> {
        self.received
            .lock()
            .expect("lock")
            .iter()
            .map(|r| {
                (
                    r.headers.clone(),
                    serde_json::from_slice(&r.body).expect("JSON body"),
                    r.body.clone(),
                )
            })
            .collect()
    }
}

async fn wait_for(what: &str, cond: impl Fn() -> bool) {
    for _ in 0..500 {
        if cond() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("timeout waiting for {what}");
}

fn events_config(webhook: Option<&str>) -> ClapConfig {
    let mut conf = https_clap_config();
    conf.events = EventsConfig {
        events_enable: true,
        events_signing_secret: Some(SECRET_HEX.to_owned()),
        events_webhook_urls: webhook.map(str::to_owned).into_iter().collect(),
        events_allow_insecure_targets: true,
        events_max_attempts: 3,
        events_retry_initial_delay_ms: 10,
        events_request_timeout_seconds: 5,
        events_dead_letter_retention_days: 1,
        ..EventsConfig::default()
    };
    conf
}

async fn events_kms(conf: ClapConfig) -> KResult<Arc<KMS>> {
    let kms = test_kms_with_config(conf).await?;
    events::start(&kms);
    Ok(kms)
}

async fn create_key(kms: &KMS, owner: &UserId, tag: &str) -> KResult<UniqueIdentifier> {
    let mut request = symmetric_key_create_request(
        VENDOR_ID_COSMIAN,
        None,
        256,
        CryptographicAlgorithm::AES,
        [tag],
        false,
        None,
    )?;
    // Pre-Active, so that Activate has something to do.
    request.attributes.activation_date = None;
    Ok(kms.create(request, owner).await?.unique_identifier)
}

async fn activate(kms: &KMS, owner: &UserId, uid: &UniqueIdentifier) -> KResult<()> {
    kms.activate(
        Activate {
            unique_identifier: uid.clone(),
        },
        owner,
    )
    .await?;
    Ok(())
}

async fn revoke(kms: &KMS, owner: &UserId, uid: &UniqueIdentifier) -> KResult<()> {
    kms.revoke(
        Revoke {
            unique_identifier: Some(uid.clone()),
            revocation_reason: RevocationReason {
                revocation_reason_code: RevocationReasonCode::Unspecified,
                revocation_message: Some("a free text that stays on the server".to_owned()),
            },
            compromise_occurrence_date: None,
            cascade: false,
        },
        owner,
    )
    .await?;
    Ok(())
}

fn event_types(events: &[(HashMap<String, String>, Value, Vec<u8>)]) -> BTreeSet<String> {
    events
        .iter()
        .map(|(_, e, _)| e["type"].as_str().expect("type").to_owned())
        .collect()
}

/// Every lifecycle operation is delivered once, signed, as a `CloudEvent` without secrets.
#[tokio::test]
async fn lifecycle_events_are_delivered_signed_and_without_secrets() -> KResult<()> {
    let receiver = MockReceiver::start(|_| 200, Duration::ZERO).await;
    let kms = events_kms(events_config(Some(&receiver.url))).await?;
    let owner = UserId::from("events_owner@example.com");

    let uid = create_key(&kms, &owner, "prod").await?;
    activate(&kms, &owner, &uid).await?;
    let new_uid = kms
        .rekey(
            ReKey {
                unique_identifier: Some(uid.clone()),
                offset: None,
                attributes: None,
                protection_storage_masks: None,
            },
            &owner,
        )
        .await?
        .unique_identifier;
    revoke(&kms, &owner, &new_uid).await?;
    // Events are completed from the database asynchronously: let them be built before `remove` deletes the row.
    wait_for("4 events", || receiver.count() >= 4).await;
    kms.destroy(
        Destroy {
            unique_identifier: Some(new_uid.clone()),
            remove: true,
            cascade: false,
            expected_object_type: None,
        },
        &owner,
    )
    .await?;

    wait_for("5 events", || receiver.count() >= 5).await;
    let events = receiver.events();
    assert_eq!(receiver.count(), 5, "exactly one delivery per operation");
    let expected: BTreeSet<String> = ["created", "activated", "rotated", "revoked", "destroyed"]
        .iter()
        .map(|t| format!("com.cosmian.kms.object.{t}"))
        .collect();
    assert_eq!(event_types(&events), expected);

    let key = derive_subscription_secret(&hex::decode(SECRET_HEX).expect("hex"), "config:0")?;
    let allowed: BTreeSet<&str> = [
        "uid",
        "event",
        "object_type",
        "algorithm",
        "tags",
        "actor",
        "replaces",
        "reason_code",
    ]
    .into_iter()
    .collect();
    for (headers, event, body) in &events {
        assert_eq!(event["specversion"], "1.0");
        assert!(event["id"].is_string() && event["time"].is_string());
        assert_eq!(event["data"]["actor"], "events_owner@example.com");
        // The Destroy `remove` deletes the row: the type and tags were captured beforehand.
        assert_eq!(event["data"]["object_type"], "SymmetricKey");
        // The replacement key made by Re-key does not inherit the tags.
        if event["subject"] == uid.to_string() {
            assert_eq!(event["data"]["tags"], serde_json::json!(["prod"]));
        } else {
            assert!(event["data"]["tags"].is_array());
        }
        let keys: BTreeSet<&str> = event["data"]
            .as_object()
            .expect("data")
            .keys()
            .map(String::as_str)
            .collect();
        assert!(
            keys.is_subset(&allowed),
            "unexpected data members: {keys:?}"
        );
        // Signature over `timestamp.body`.
        let timestamp: i64 = headers["x-kms-timestamp"].parse().expect("timestamp");
        assert_eq!(
            headers["x-kms-signature"],
            format!("sha256={}", sign(&key, timestamp, body)?)
        );
        assert_eq!(headers["x-kms-event-id"], event["id"].as_str().expect("id"));
        // No secret, revocation message or URL in the payload.
        let text = String::from_utf8_lossy(body);
        for secret in [SECRET_HEX, "a free text", "/hook"] {
            assert!(!text.contains(secret), "payload leaks `{secret}`");
        }
    }
    let revoked = events
        .iter()
        .find(|(_, e, _)| e["type"].as_str().is_some_and(|t| t.ends_with(".revoked")))
        .expect("revoked");
    assert_eq!(revoked.1["data"]["reason_code"], "Unspecified");
    let rotated = events
        .iter()
        .find(|(_, e, _)| e["type"].as_str().is_some_and(|t| t.ends_with(".rotated")))
        .expect("rotated");
    assert_eq!(rotated.1["data"]["replaces"], uid.to_string());
    Ok(())
}

/// A 5xx is retried with the same event id; the operation is not affected.
#[tokio::test]
async fn delivery_is_retried_on_server_errors() -> KResult<()> {
    let receiver = MockReceiver::start(|n| if n < 2 { 503 } else { 200 }, Duration::ZERO).await;
    let kms = events_kms(events_config(Some(&receiver.url))).await?;
    create_key(&kms, &UserId::from("retry@example.com"), "t").await?;

    wait_for("3 attempts", || {
        receiver.responded.load(Ordering::SeqCst) >= 3
    })
    .await;
    let events = receiver.events();
    assert_eq!(events.len(), 3);
    assert!(
        events
            .iter()
            .all(|(h, _, _)| h["x-kms-event-id"] == events[0].0["x-kms-event-id"])
    );
    assert_eq!(kms.database.list_event_dead_letters(10).await?.len(), 0);
    Ok(())
}

/// A receiver that answers slowly never delays the operation.
#[tokio::test]
async fn slow_receiver_does_not_block_the_operation() -> KResult<()> {
    let receiver = MockReceiver::start(|_| 200, Duration::from_secs(5)).await;
    let kms = events_kms(events_config(Some(&receiver.url))).await?;
    let owner = UserId::from("slow@example.com");

    let uid = create_key(&kms, &owner, "t").await?;
    activate(&kms, &owner, &uid).await?;
    assert_eq!(
        receiver.responded.load(Ordering::SeqCst),
        0,
        "the operations returned before the receiver answered"
    );
    wait_for("the deliveries", || receiver.count() >= 2).await;
    Ok(())
}

/// After the last attempt the event is stored as a dead letter, without the URL.
#[tokio::test]
async fn undeliverable_event_becomes_a_dead_letter() -> KResult<()> {
    let receiver = MockReceiver::start(|_| 500, Duration::ZERO).await;
    let kms = events_kms(events_config(Some(&receiver.url))).await?;
    let uid = create_key(&kms, &UserId::from("dead@example.com"), "t").await?;

    let mut letters = Vec::new();
    for _ in 0..500 {
        letters = kms.database.list_event_dead_letters(10).await?;
        if !letters.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(letters.len(), 1);
    assert_eq!(letters[0].attempts, 3);
    assert_eq!(letters[0].subscription_id, "config:0");
    assert_eq!(letters[0].last_error, "HTTP 500");
    assert!(letters[0].event.contains(&uid.to_string()));
    assert_eq!(receiver.count(), 3);
    Ok(())
}

/// A redirect is a failure: it is never followed (the receiver is hit once).
#[tokio::test]
async fn redirects_are_not_followed() -> KResult<()> {
    let receiver = MockReceiver::start(|_| 307, Duration::ZERO).await;
    let kms = events_kms(events_config(Some(&receiver.url))).await?;
    create_key(&kms, &UserId::from("redirect@example.com"), "t").await?;

    wait_for("a dead letter", || {
        // `list_event_dead_letters` is async; the receiver count is the sync signal.
        receiver.responded.load(Ordering::SeqCst) >= 1
    })
    .await;
    let mut letters = Vec::new();
    for _ in 0..500 {
        letters = kms.database.list_event_dead_letters(10).await?;
        if !letters.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(letters.len(), 1);
    assert_eq!(letters[0].last_error, "HTTP 307");
    assert_eq!(letters[0].attempts, 1, "a redirect is not retried");
    assert_eq!(receiver.count(), 1);
    Ok(())
}

/// A stored target that is no longer allowed (stored under `allow_insecure_targets`, which was
/// then turned off) is refused at delivery: one dead letter, no request.
#[tokio::test]
async fn stored_target_is_revalidated_at_delivery() -> KResult<()> {
    let receiver = MockReceiver::start(|_| 200, Duration::ZERO).await;
    let mut conf = events_config(None);
    conf.events.events_allow_insecure_targets = false;
    let kms = events_kms(conf).await?;
    let row = EventSubscriptionRow {
        id: "sub-loopback".to_owned(),
        owner: "co".to_owned(),
        definition: serde_json::to_string(&CreateEventSubscription {
            url: receiver.url.clone(),
            event_types: Vec::new(),
            object_types: Vec::new(),
            tags: Vec::new(),
        })?,
        created_at: 0,
    };
    kms.database.insert_event_subscription(&row).await?;
    kms.events.get().expect("events").refresh();
    create_key(&kms, &UserId::from("revalidate@example.com"), "t").await?;

    let mut letters = Vec::new();
    for _ in 0..500 {
        letters = kms.database.list_event_dead_letters(10).await?;
        if !letters.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(letters.len(), 1);
    assert_eq!(letters[0].subscription_id, "sub-loopback");
    assert_eq!(letters[0].attempts, 1, "a forbidden target is not retried");
    assert!(
        letters[0].last_error.contains("invalid webhook URL"),
        "{}",
        letters[0].last_error
    );
    assert_eq!(receiver.count(), 0);
    Ok(())
}

/// A stored subscription only receives the events of its filter, signed with its own key.
#[tokio::test]
async fn subscription_filters_event_type_and_tags() -> KResult<()> {
    let receiver = MockReceiver::start(|_| 200, Duration::ZERO).await;
    let kms = events_kms(events_config(None)).await?;
    let owner = UserId::from("filter@example.com");
    let row = EventSubscriptionRow {
        id: "sub-1".to_owned(),
        owner: "co".to_owned(),
        definition: serde_json::to_string(&CreateEventSubscription {
            url: receiver.url.clone(),
            event_types: vec!["revoked".to_owned()],
            object_types: vec!["SymmetricKey".to_owned()],
            tags: vec!["prod".to_owned()],
        })?,
        created_at: 0,
    };
    kms.database.insert_event_subscription(&row).await?;
    kms.events.get().expect("events").refresh();

    let prod = create_key(&kms, &owner, "prod").await?;
    let dev = create_key(&kms, &owner, "dev").await?;
    for uid in [&prod, &dev] {
        activate(&kms, &owner, uid).await?;
        revoke(&kms, &owner, uid).await?;
    }
    wait_for("the matching event", || receiver.count() >= 1).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    let events = receiver.events();
    assert_eq!(
        events.len(),
        1,
        "only the revocation of the `prod` key matches"
    );
    assert_eq!(events[0].1["subject"], prod.to_string());
    let key = derive_subscription_secret(&hex::decode(SECRET_HEX).expect("hex"), "sub-1")?;
    let timestamp: i64 = events[0].0["x-kms-timestamp"].parse().expect("timestamp");
    assert_eq!(
        events[0].0["x-kms-signature"],
        format!("sha256={}", sign(&key, timestamp, &events[0].2)?)
    );
    Ok(())
}

/// Subscriptions are reserved to Crypto Officers; unsafe URLs are refused.
#[tokio::test]
async fn subscription_api_is_reserved_to_crypto_officers() -> KResult<()> {
    macro_rules! app {
        ($kms:expr) => {
            actix_web::test::init_service(
                actix_web::App::new()
                    .app_data(Data::from($kms.clone()))
                    .service(routes::create_subscription)
                    .service(routes::list_subscriptions)
                    .service(routes::delete_subscription)
                    .service(routes::list_dead_letters)
                    .service(routes::delete_dead_letter),
            )
            .await
        };
    }
    let post = |url: &str| {
        TestRequest::post()
            .uri("/events/subscriptions")
            .set_json(CreateEventSubscription {
                url: url.to_owned(),
                ..CreateEventSubscription::default()
            })
            .to_request()
    };

    // Events disabled: refused before the role check.
    let kms = Box::pin(test_kms_with_config(https_clap_config())).await?;
    let app = app!(kms);
    let response = actix_web::test::call_service(
        &app,
        TestRequest::get().uri("/events/subscriptions").to_request(),
    )
    .await;
    assert_eq!(
        response.status(),
        actix_web::http::StatusCode::UNPROCESSABLE_ENTITY
    );
    let body = actix_web::test::read_body(response).await;
    assert!(
        String::from_utf8_lossy(&body).contains("not enabled"),
        "{body:?}"
    );

    // Not a Crypto Officer.
    let mut conf = events_config(None);
    conf.events.events_allow_insecure_targets = false;
    let kms = events_kms(conf).await?;
    kms.database
        .insert_event_subscription(&EventSubscriptionRow {
            id: "seeded".to_owned(),
            owner: "co@example.com".to_owned(),
            definition: serde_json::to_string(&CreateEventSubscription {
                url: "https://example.com/hook".to_owned(),
                ..CreateEventSubscription::default()
            })?,
            created_at: 1,
        })
        .await?;
    kms.database
        .insert_event_dead_letter(
            &EventDeadLetterRow {
                id: "seeded-dead-letter".to_owned(),
                subscription_id: "config:0".to_owned(),
                event: "{}".to_owned(),
                attempts: 3,
                last_error: "timeout".to_owned(),
                failed_at: 1,
            },
            0,
        )
        .await?;
    let app = app!(kms);
    for request in [
        TestRequest::get().uri("/events/subscriptions"),
        TestRequest::post()
            .uri("/events/subscriptions")
            .set_json(CreateEventSubscription {
                url: "https://example.com/hook".to_owned(),
                ..CreateEventSubscription::default()
            }),
        TestRequest::delete().uri("/events/subscriptions/seeded"),
        TestRequest::get().uri("/events/dead_letters"),
        TestRequest::delete().uri("/events/dead_letters/seeded-dead-letter"),
    ] {
        let request = request.to_request();
        let uri = request.uri().to_string();
        let response = actix_web::test::call_service(&app, request).await;
        assert_eq!(
            response.status(),
            actix_web::http::StatusCode::UNAUTHORIZED,
            "{uri}"
        );
    }
    let subscriptions = kms.database.list_event_subscriptions().await?;
    assert_eq!(subscriptions.len(), 1, "a non-CO must not create or delete");
    assert_eq!(kms.database.list_event_dead_letters(10).await?.len(), 1);

    // Crypto Officer.
    let mut conf = events_config(None);
    conf.events.events_allow_insecure_targets = false;
    conf.default_username = "co@example.com".to_owned();
    conf.roles.crypto_officer_users = Some(vec!["co@example.com".to_owned()]);
    let kms = events_kms(conf).await?;
    let app = app!(kms);
    for bad in [
        "http://example.com/hook",
        "https://169.254.169.254/latest",
        "https://user:pw@example.com/hook",
        "ftp://example.com/hook",
    ] {
        let response = actix_web::test::call_service(&app, post(bad)).await;
        assert_eq!(
            response.status(),
            actix_web::http::StatusCode::UNPROCESSABLE_ENTITY,
            "{bad}"
        );
    }
    // An object type that names no KMIP object type would never match: refused.
    let response = actix_web::test::call_service(
        &app,
        TestRequest::post()
            .uri("/events/subscriptions")
            .set_json(CreateEventSubscription {
                url: "https://example.com/hook".to_owned(),
                object_types: vec!["NotAnObjectType".to_owned()],
                ..CreateEventSubscription::default()
            })
            .to_request(),
    )
    .await;
    assert_eq!(
        response.status(),
        actix_web::http::StatusCode::UNPROCESSABLE_ENTITY
    );
    let created: CreatedEventSubscription =
        actix_web::test::call_and_read_body_json(&app, post("https://example.com/hook")).await;
    assert_eq!(created.signing_secret.len(), 64);
    let listed: Vec<EventSubscription> = actix_web::test::call_and_read_body_json(
        &app,
        TestRequest::get().uri("/events/subscriptions").to_request(),
    )
    .await;
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].id, created.subscription.id);
    let delete = || {
        TestRequest::delete()
            .uri(&format!(
                "/events/subscriptions/{}",
                created.subscription.id
            ))
            .to_request()
    };
    assert!(
        actix_web::test::call_service(&app, delete())
            .await
            .status()
            .is_success()
    );
    assert_eq!(
        actix_web::test::call_service(&app, delete()).await.status(),
        actix_web::http::StatusCode::UNPROCESSABLE_ENTITY
    );

    // A dead letter is deleted once.
    kms.database
        .insert_event_dead_letter(
            &EventDeadLetterRow {
                id: "dead-letter-1".to_owned(),
                subscription_id: "config:0".to_owned(),
                event: "{}".to_owned(),
                attempts: 3,
                last_error: "timeout".to_owned(),
                failed_at: 1,
            },
            0,
        )
        .await?;
    let delete_dead_letter = || {
        TestRequest::delete()
            .uri("/events/dead_letters/dead-letter-1")
            .to_request()
    };
    // Deleting an unknown subscription (a config webhook has no row) keeps its dead letters.
    assert_eq!(
        actix_web::test::call_service(
            &app,
            TestRequest::delete()
                .uri("/events/subscriptions/config:0")
                .to_request()
        )
        .await
        .status(),
        actix_web::http::StatusCode::UNPROCESSABLE_ENTITY
    );
    assert!(
        actix_web::test::call_service(&app, delete_dead_letter())
            .await
            .status()
            .is_success()
    );
    assert_eq!(
        actix_web::test::call_service(&app, delete_dead_letter())
            .await
            .status(),
        actix_web::http::StatusCode::UNPROCESSABLE_ENTITY
    );
    Ok(())
}

/// Two instances share one database: a subscription made through the database is seen by both,
/// and an operation is delivered once, by the instance that handled it (no duplicate).
#[tokio::test]
async fn instances_sharing_a_database_deliver_their_own_operations_once() -> KResult<()> {
    let receiver = MockReceiver::start(|_| 200, Duration::ZERO).await;
    let conf_a = events_config(None);
    let mut conf_b = events_config(None);
    conf_b.db.sqlite_path.clone_from(&conf_a.db.sqlite_path);
    let kms_a = events_kms(conf_a).await?;
    let kms_b = events_kms(conf_b).await?;
    let row = EventSubscriptionRow {
        id: "shared-subscription".to_owned(),
        owner: "co@example.com".to_owned(),
        definition: serde_json::to_string(&CreateEventSubscription {
            url: receiver.url.clone(),
            ..CreateEventSubscription::default()
        })?,
        created_at: 0,
    };
    kms_a.database.insert_event_subscription(&row).await?;
    let owner = UserId::from("shared@example.com");

    create_key(&kms_a, &owner, "a").await?;
    wait_for("the event of instance A", || receiver.count() >= 1).await;
    create_key(&kms_b, &owner, "b").await?;
    wait_for("the event of instance B", || receiver.count() >= 2).await;
    // Neither instance forwards the operation of the other one.
    tokio::time::sleep(Duration::from_millis(300)).await;
    let events = receiver.events();
    assert_eq!(events.len(), 2, "one delivery per operation");
    let key = derive_subscription_secret(&hex::decode(SECRET_HEX).expect("hex"), &row.id)?;
    let tags: BTreeSet<String> = events
        .iter()
        .map(|(headers, event, body)| {
            let timestamp: i64 = headers["x-kms-timestamp"].parse().expect("timestamp");
            assert_eq!(
                headers["x-kms-signature"],
                format!("sha256={}", sign(&key, timestamp, body).expect("sign"))
            );
            event["data"]["tags"][0].as_str().expect("tag").to_owned()
        })
        .collect();
    assert_eq!(tags, BTreeSet::from(["a".to_owned(), "b".to_owned()]));
    Ok(())
}

/// The object type and the tags of an event survive a `Destroy --remove` that follows at once.
#[tokio::test]
async fn event_keeps_its_object_type_and_tags_when_the_object_is_removed_at_once() -> KResult<()> {
    let receiver = MockReceiver::start(|_| 200, Duration::from_millis(50)).await;
    let kms = events_kms(events_config(Some(&receiver.url))).await?;
    let owner = UserId::from("race@example.com");
    let uid = create_key(&kms, &owner, "raced").await?;
    activate(&kms, &owner, &uid).await?;
    revoke(&kms, &owner, &uid).await?;
    kms.destroy(
        Destroy {
            unique_identifier: Some(uid.clone()),
            remove: true,
            cascade: false,
            expected_object_type: None,
        },
        &owner,
    )
    .await?;
    wait_for("4 events", || receiver.count() >= 4).await;
    for (_, event, _) in receiver.events() {
        assert_eq!(event["data"]["object_type"], "SymmetricKey", "{event}");
        assert_eq!(
            event["data"]["tags"],
            serde_json::json!(["raced"]),
            "{event}"
        );
    }
    Ok(())
}

/// The certificate expiry scan publishes one signed `expiring` event per certificate and
/// window, through the webhooks of the lifecycle events, and none on the next scan.
#[tokio::test]
async fn certificate_expiry_scan_publishes_one_expiring_event() -> KResult<()> {
    let receiver = MockReceiver::start(|_| 200, Duration::ZERO).await;
    let kms = events_kms(events_config(Some(&receiver.url))).await?;
    let owner = UserId::from("events_owner@example.com");
    let uid = certify_valid_days(&kms, &owner, "device-1", 20).await?;

    run_certificate_expiry_scan(&kms).await;
    run_certificate_expiry_scan(&kms).await;
    let expiring = || {
        receiver
            .events()
            .into_iter()
            .filter(|(_, e, _)| e["type"] == "com.cosmian.kms.object.expiring")
            .collect::<Vec<_>>()
    };
    wait_for("expiring", || !expiring().is_empty()).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let events = expiring();
    assert_eq!(
        events.len(),
        1,
        "one warning, not repeated by the second scan"
    );
    let (_, event, _) = &events[0];
    assert_eq!(event["subject"], uid.clone());
    assert_eq!(event["data"]["threshold_days"], "30");
    assert_eq!(event["data"]["subject"], "CN=device-1,C=FR,O=KMS Test");
    assert!(event["data"]["expiry"].is_string());
    Ok(())
}

/// A webhook with too many deliveries in flight gets dead letters at once instead of
/// queuing behind them.
#[tokio::test]
async fn saturated_webhook_events_become_dead_letters_at_once() -> KResult<()> {
    let receiver = MockReceiver::start(|_| 200, Duration::from_secs(10)).await;
    let kms = events_kms(events_config(Some(&receiver.url))).await?;
    let owner = UserId::from("saturated@example.com");
    for _ in 0..10 {
        create_key(&kms, &owner, "t").await?;
    }
    let mut letters = Vec::new();
    for _ in 0..500 {
        letters = kms.database.list_event_dead_letters(10).await?;
        if letters.len() >= 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(letters.len(), 2, "8 in flight, the other 2 dead-lettered");
    for letter in &letters {
        assert_eq!(letter.attempts, 0);
        assert!(
            letter.last_error.contains("too many deliveries"),
            "{letter:?}"
        );
    }
    assert!(receiver.count() <= 8);
    Ok(())
}

/// The events of an Undo batch are sent only for the items the batch did not undo.
#[tokio::test]
async fn undone_batch_items_send_no_event() -> KResult<()> {
    use cosmian_kms_server_database::reexport::cosmian_kmip::{
        kmip_0::{
            kmip_messages::{
                RequestMessage, RequestMessageBatchItemVersioned, RequestMessageHeader,
            },
            kmip_types::{BatchErrorContinuationOption, ProtocolVersion},
        },
        kmip_2_1::{kmip_messages::RequestMessageBatchItem, kmip_operations::Operation},
    };

    let receiver = MockReceiver::start(|_| 200, Duration::ZERO).await;
    let kms = events_kms(events_config(Some(&receiver.url))).await?;
    let owner = UserId::from("undo_events@example.com");
    let create = || -> KResult<Operation> {
        Ok(Operation::Create(Box::new(symmetric_key_create_request(
            VENDOR_ID_COSMIAN,
            None,
            256,
            CryptographicAlgorithm::AES,
            ["undo"],
            false,
            None,
        )?)))
    };
    let undo_batch = |items: Vec<Operation>| RequestMessage {
        request_header: RequestMessageHeader {
            protocol_version: ProtocolVersion {
                protocol_version_major: 2,
                protocol_version_minor: 1,
            },
            batch_count: i32::try_from(items.len()).unwrap_or(0),
            batch_error_continuation_option: Some(BatchErrorContinuationOption::Undo),
            ..Default::default()
        },
        batch_item: items
            .into_iter()
            .map(|operation| {
                RequestMessageBatchItemVersioned::V21(Box::new(RequestMessageBatchItem::new(
                    operation,
                )))
            })
            .collect(),
    };

    // The Activate of an unknown object fails: the Create before it is undone.
    let failed = undo_batch(vec![
        create()?,
        Operation::Activate(Activate {
            unique_identifier: UniqueIdentifier::TextString("no-such-key".to_owned()),
        }),
    ]);
    kms.message(failed, &owner).await?;
    let succeeded = kms.message(undo_batch(vec![create()?]), &owner).await?;
    let created = format!("{succeeded:?}");

    wait_for("the event of the kept item", || receiver.count() >= 1).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let events = receiver.events();
    assert_eq!(events.len(), 1, "only the kept item is notified");
    let uid = events[0].1["data"]["uid"].as_str().expect("uid");
    assert!(created.contains(uid), "{uid} is the kept key");
    Ok(())
}

/// Both keys of a re-keyed pair are notified, each replacing its own predecessor.
#[tokio::test]
async fn rekeyed_pair_events_replace_their_own_keys() -> KResult<()> {
    use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::{
        kmip_operations::ReKeyKeyPair, requests::create_rsa_key_pair_request,
    };

    let receiver = MockReceiver::start(|_| 200, Duration::ZERO).await;
    let kms = events_kms(events_config(Some(&receiver.url))).await?;
    let owner = UserId::from("rekey_pair_events@example.com");
    let pair = kms
        .create_key_pair(
            create_rsa_key_pair_request(VENDOR_ID_COSMIAN, None, ["pair"], 2048, false, None)?,
            &owner,
        )
        .await?;
    let rekeyed = kms
        .rekey_keypair(
            ReKeyKeyPair {
                private_key_unique_identifier: Some(pair.private_key_unique_identifier.clone()),
                ..ReKeyKeyPair::default()
            },
            &owner,
        )
        .await?;

    wait_for("2 created and 2 rotated events", || receiver.count() >= 4).await;
    let rotated: HashMap<String, String> = receiver
        .events()
        .into_iter()
        .filter(|(_, e, _)| e["data"]["event"] == "rotated")
        .map(|(_, e, _)| {
            (
                e["data"]["uid"].as_str().expect("uid").to_owned(),
                e["data"]["replaces"].as_str().expect("replaces").to_owned(),
            )
        })
        .collect();
    assert_eq!(
        rotated.get(&rekeyed.private_key_unique_identifier.to_string()),
        Some(&pair.private_key_unique_identifier.to_string())
    );
    assert_eq!(
        rotated.get(&rekeyed.public_key_unique_identifier.to_string()),
        Some(&pair.public_key_unique_identifier.to_string())
    );
    Ok(())
}

/// Regression: the audit trail names the subscription or dead letter a request created or
/// deleted.
#[tokio::test]
async fn event_api_requests_are_audited_with_their_target() -> KResult<()> {
    let path = std::env::temp_dir().join(format!("kms_events_audit_{}.jsonl", std::process::id()));
    std::fs::remove_file(&path).ok();
    let store = crate::core::audit::AuditStore::start(&path, 128)?;
    let mut conf = events_config(None);
    conf.default_username = "co@example.com".to_owned();
    conf.roles.crypto_officer_users = Some(vec!["co@example.com".to_owned()]);
    let kms = events_kms(conf).await?;
    kms.database
        .insert_event_dead_letter(
            &EventDeadLetterRow {
                id: "audited-dead-letter".to_owned(),
                subscription_id: "config:0".to_owned(),
                event: "{}".to_owned(),
                attempts: 3,
                last_error: "timeout".to_owned(),
                failed_at: 1,
            },
            0,
        )
        .await?;
    let app = actix_web::test::init_service(
        actix_web::App::new()
            .wrap(crate::middlewares::AuditMiddleware::new(
                Some(store.clone()),
                vec![],
                crate::config::AuditFailureMode::Continue,
                false,
            ))
            .app_data(Data::from(kms.clone()))
            .service(routes::create_subscription)
            .service(routes::delete_subscription)
            .service(routes::delete_dead_letter),
    )
    .await;
    let created: CreatedEventSubscription = actix_web::test::call_and_read_body_json(
        &app,
        TestRequest::post()
            .uri("/events/subscriptions")
            .set_json(CreateEventSubscription {
                url: "https://example.com/hook".to_owned(),
                ..CreateEventSubscription::default()
            })
            .to_request(),
    )
    .await;
    let id = created.subscription.id;
    for uri in [
        format!("/events/subscriptions/{id}"),
        "/events/dead_letters/audited-dead-letter".to_owned(),
    ] {
        let response =
            actix_web::test::call_service(&app, TestRequest::delete().uri(&uri).to_request()).await;
        assert!(response.status().is_success(), "{uri}");
    }

    store.flush().await;
    let file = std::fs::File::open(&path)?;
    let uids = std::io::BufRead::lines(std::io::BufReader::new(file))
        .map(|line| {
            let event: cosmian_kms_access::audit::AuditEvent = serde_json::from_str(&line?)?;
            Ok(event.object_uid)
        })
        .collect::<KResult<Vec<_>>>()?;
    std::fs::remove_file(&path).ok();
    assert_eq!(
        uids,
        vec![
            Some(id.clone()),
            Some(id),
            Some("audited-dead-letter".to_owned())
        ]
    );
    Ok(())
}

/// Subscription filters are bounded: 64 values and 2048-byte fields are accepted, one more is
/// refused, and so is an empty tag.
#[tokio::test]
async fn subscription_filters_are_bounded() -> KResult<()> {
    let mut conf = events_config(None);
    conf.events.events_allow_insecure_targets = false;
    conf.default_username = "co@example.com".to_owned();
    conf.roles.crypto_officer_users = Some(vec!["co@example.com".to_owned()]);
    let kms = events_kms(conf).await?;
    let app = actix_web::test::init_service(
        actix_web::App::new()
            .app_data(Data::from(kms.clone()))
            .service(routes::create_subscription),
    )
    .await;
    let tags = |n: usize| (0..n).map(|i| format!("t{i}")).collect::<Vec<_>>();
    let long_url = |len: usize| {
        let base = "https://example.com/";
        format!("{base}{}", "a".repeat(len - base.len()))
    };
    let cases = [
        (tags(64), Vec::new(), long_url(2048), true),
        (tags(65), Vec::new(), long_url(20), false),
        (vec![String::new()], Vec::new(), long_url(20), false),
        (vec!["a".repeat(2048)], Vec::new(), long_url(20), true),
        (vec!["a".repeat(2049)], Vec::new(), long_url(20), false),
        (Vec::new(), vec!["a".repeat(2049)], long_url(20), false),
        (Vec::new(), Vec::new(), long_url(2049), false),
    ];
    for (tags, object_types, url, accepted) in cases {
        let what = format!(
            "{} tags (first of {} bytes), object type of {} bytes, URL of {} bytes",
            tags.len(),
            tags.first().map_or(0, String::len),
            object_types.first().map_or(0, String::len),
            url.len()
        );
        let response = actix_web::test::call_service(
            &app,
            TestRequest::post()
                .uri("/events/subscriptions")
                .set_json(CreateEventSubscription {
                    url,
                    tags,
                    object_types,
                    ..CreateEventSubscription::default()
                })
                .to_request(),
        )
        .await;
        if accepted {
            assert!(response.status().is_success(), "{what}");
        } else {
            assert_eq!(
                response.status(),
                actix_web::http::StatusCode::UNPROCESSABLE_ENTITY,
                "{what}"
            );
        }
    }
    Ok(())
}

/// A cascading Revoke notifies every revoked object, not only the requested one.
#[tokio::test]
async fn cascading_revoke_notifies_each_revoked_key() -> KResult<()> {
    use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::requests::create_rsa_key_pair_request;

    let receiver = MockReceiver::start(|_| 200, Duration::ZERO).await;
    let kms = events_kms(events_config(Some(&receiver.url))).await?;
    let owner = UserId::from("cascade_events@example.com");
    let pair = kms
        .create_key_pair(
            create_rsa_key_pair_request(VENDOR_ID_COSMIAN, None, ["cascade"], 2048, false, None)?,
            &owner,
        )
        .await?;
    kms.revoke(
        Revoke {
            unique_identifier: Some(pair.private_key_unique_identifier.clone()),
            revocation_reason: RevocationReason {
                revocation_reason_code: RevocationReasonCode::KeyCompromise,
                revocation_message: None,
            },
            compromise_occurrence_date: None,
            cascade: true,
        },
        &owner,
    )
    .await?;

    wait_for("2 created and 2 revoked events", || receiver.count() >= 4).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let revoked: BTreeSet<String> = receiver
        .events()
        .into_iter()
        .filter(|(_, e, _)| e["data"]["event"] == "revoked")
        .map(|(_, e, _)| e["subject"].as_str().expect("subject").to_owned())
        .collect();
    assert_eq!(
        revoked,
        BTreeSet::from([
            pair.private_key_unique_identifier.to_string(),
            pair.public_key_unique_identifier.to_string(),
        ])
    );
    Ok(())
}

/// A re-key addressed by `name@latest` reports the resolved replaced key, not the handle.
#[tokio::test]
async fn rekey_by_keyset_reference_reports_the_replaced_key() -> KResult<()> {
    let receiver = MockReceiver::start(|_| 200, Duration::ZERO).await;
    let kms = events_kms(events_config(Some(&receiver.url))).await?;
    let owner = UserId::from("rekey_keyset_events@example.com");
    let mut request = symmetric_key_create_request(
        VENDOR_ID_COSMIAN,
        None,
        256,
        CryptographicAlgorithm::AES,
        ["keyset"],
        false,
        None,
    )?;
    request.attributes.unique_identifier = Some("events-keyset".to_owned().into());
    request.attributes.rotate_name = Some("events-keyset".to_owned().into());
    let uid = kms.create(request, &owner).await?.unique_identifier;
    kms.rekey(
        ReKey {
            unique_identifier: Some(UniqueIdentifier::TextString(
                "events-keyset@latest".to_owned(),
            )),
            offset: None,
            attributes: None,
            protection_storage_masks: None,
        },
        &owner,
    )
    .await?;

    wait_for("created and rotated events", || receiver.count() >= 2).await;
    let rotated: Vec<Value> = receiver
        .events()
        .into_iter()
        .filter(|(_, e, _)| e["data"]["event"] == "rotated")
        .map(|(_, e, _)| e["data"]["replaces"].clone())
        .collect();
    assert_eq!(rotated, vec![Value::from(uid.to_string())]);
    Ok(())
}
