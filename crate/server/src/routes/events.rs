//! REST API of the key lifecycle event notifications. Reserved to Crypto Officers.

use std::str::FromStr;

use actix_web::{
    HttpMessage, HttpRequest, delete, get, post,
    web::{Data, Json, Path},
};
use cosmian_kms_access::{
    access::SuccessResponse,
    events::{
        CreateEventSubscription, CreatedEventSubscription, EventDeadLetter, EventSubscription,
        EventType,
    },
};
use cosmian_kms_server_database::reexport::{
    cosmian_kmip::kmip_2_1::kmip_objects::ObjectType, cosmian_kms_interfaces::EventSubscriptionRow,
};
use cosmian_logger::info;
use strum::IntoEnumIterator as _;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{
    config::EventsParams,
    core::{
        KMS,
        events::{derive_subscription_secret, validate_webhook_url},
    },
    error::KmsError,
    middlewares::KmipObjectUid,
    result::KResult,
};

/// Dead letters returned by `GET /events/dead_letters`.
const DEAD_LETTER_LIST_LIMIT: u32 = 1000;
/// Bound of a stored subscription definition.
const MAX_FILTER_ITEMS: usize = 64;
const MAX_FIELD_LEN: usize = 2048;

/// Events must be enabled and the caller must hold the Crypto Officer role.
async fn authorize<'a>(req: &HttpRequest, kms: &'a KMS) -> KResult<&'a EventsParams> {
    let user = kms.get_user(req);
    let Some(events) = kms.params.events.as_ref() else {
        return Err(KmsError::InvalidRequest(
            "event notifications are not enabled (see --events-enable)".to_owned(),
        ));
    };
    if !kms.is_crypto_officer(&user).await? {
        return Err(KmsError::Unauthorized(
            "event subscriptions are reserved to Crypto Officers".to_owned(),
        ));
    }
    Ok(events)
}

fn validate(events: &EventsParams, definition: &CreateEventSubscription) -> KResult<()> {
    let invalid = |m: &str| Err(KmsError::InvalidRequest(m.to_owned()));
    let allow_insecure = events.allow_insecure_targets;
    if definition.url.len() > MAX_FIELD_LEN {
        return invalid("the webhook URL is too long");
    }
    validate_webhook_url(&definition.url, allow_insecure)?;
    if definition.event_types.len() > MAX_FILTER_ITEMS
        || definition.object_types.len() > MAX_FILTER_ITEMS
        || definition.tags.len() > MAX_FILTER_ITEMS
        || definition
            .object_types
            .iter()
            .chain(&definition.tags)
            .any(|s| s.is_empty() || s.len() > MAX_FIELD_LEN)
    {
        return invalid("too many or invalid filter values");
    }
    for event_type in &definition.event_types {
        EventType::from_str(event_type).map_err(KmsError::InvalidRequest)?;
    }
    // Events carry the object type as its `Debug` name; any other value never matches.
    if let Some(unknown) = definition
        .object_types
        .iter()
        .find(|s| !ObjectType::iter().any(|t| format!("{t:?}").eq_ignore_ascii_case(s)))
    {
        let known = ObjectType::iter()
            .map(|t| format!("{t:?}"))
            .collect::<Vec<_>>()
            .join(", ");
        return Err(KmsError::InvalidRequest(format!(
            "unknown object type {unknown}: expected one of {known}"
        )));
    }
    Ok(())
}

fn to_subscription(row: EventSubscriptionRow) -> KResult<EventSubscription> {
    Ok(EventSubscription {
        definition: serde_json::from_str(&row.definition).map_err(|e| {
            KmsError::ServerError(format!(
                "stored event subscription {} cannot be decoded: {e}",
                row.id
            ))
        })?,
        id: row.id,
        owner: row.owner,
        created_at: row.created_at,
    })
}

/// Create a subscription. The response carries the key that signs its deliveries.
#[post("/events/subscriptions")]
pub(crate) async fn create_subscription(
    req: HttpRequest,
    body: Json<CreateEventSubscription>,
    kms: Data<KMS>,
) -> KResult<Json<CreatedEventSubscription>> {
    let events = authorize(&req, &kms).await?;
    let definition = body.into_inner();
    validate(events, &definition)?;
    let row = EventSubscriptionRow {
        id: Uuid::new_v4().to_string(),
        owner: kms.get_user(&req).into_string(),
        definition: serde_json::to_string(&definition)?,
        created_at: OffsetDateTime::now_utc().unix_timestamp(),
    };
    let secret = derive_subscription_secret(&events.signing_secret, &row.id)?;
    kms.database.insert_event_subscription(&row).await?;
    req.extensions_mut().insert(KmipObjectUid(row.id.clone()));
    if let Some(bus) = kms.events.get() {
        bus.refresh();
    }
    info!(id = row.id, owner = row.owner, "POST /events/subscriptions");
    Ok(Json(CreatedEventSubscription {
        subscription: EventSubscription {
            id: row.id,
            owner: row.owner,
            created_at: row.created_at,
            definition,
        },
        signing_secret: cosmian_kms_server_database::reexport::cosmian_kmip::SensitiveString::from(
            hex::encode(&*secret),
        ),
    }))
}

/// List the subscriptions.
#[get("/events/subscriptions")]
pub(crate) async fn list_subscriptions(
    req: HttpRequest,
    kms: Data<KMS>,
) -> KResult<Json<Vec<EventSubscription>>> {
    authorize(&req, &kms).await?;
    let rows = kms.database.list_event_subscriptions().await?;
    Ok(Json(
        rows.into_iter()
            .map(to_subscription)
            .collect::<KResult<_>>()?,
    ))
}

/// Delete a subscription and its dead letters.
#[delete("/events/subscriptions/{id}")]
pub(crate) async fn delete_subscription(
    req: HttpRequest,
    id: Path<String>,
    kms: Data<KMS>,
) -> KResult<Json<SuccessResponse>> {
    authorize(&req, &kms).await?;
    req.extensions_mut().insert(KmipObjectUid(id.to_string()));
    if !kms.database.delete_event_subscription(&id).await? {
        return Err(KmsError::ItemNotFound(format!("subscription {id}")));
    }
    if let Some(bus) = kms.events.get() {
        bus.refresh();
    }
    info!(id = id.as_str(), "DELETE /events/subscriptions");
    Ok(Json(SuccessResponse {
        success: format!("subscription {id} deleted"),
    }))
}

/// List the events that could not be delivered, newest first.
#[get("/events/dead_letters")]
pub(crate) async fn list_dead_letters(
    req: HttpRequest,
    kms: Data<KMS>,
) -> KResult<Json<Vec<EventDeadLetter>>> {
    authorize(&req, &kms).await?;
    let rows = kms
        .database
        .list_event_dead_letters(DEAD_LETTER_LIST_LIMIT)
        .await?;
    Ok(Json(
        rows.into_iter()
            .map(|r| {
                Ok(EventDeadLetter {
                    event: serde_json::from_str(&r.event).map_err(|e| {
                        KmsError::ServerError(format!(
                            "stored event dead letter {} cannot be decoded: {e}",
                            r.id
                        ))
                    })?,
                    id: r.id,
                    subscription_id: r.subscription_id,
                    attempts: r.attempts,
                    last_error: r.last_error,
                    failed_at: r.failed_at,
                })
            })
            .collect::<KResult<_>>()?,
    ))
}

/// Delete one dead letter.
#[delete("/events/dead_letters/{id}")]
pub(crate) async fn delete_dead_letter(
    req: HttpRequest,
    id: Path<String>,
    kms: Data<KMS>,
) -> KResult<Json<SuccessResponse>> {
    authorize(&req, &kms).await?;
    req.extensions_mut().insert(KmipObjectUid(id.to_string()));
    if !kms.database.delete_event_dead_letter(&id).await? {
        return Err(KmsError::ItemNotFound(format!("dead letter {id}")));
    }
    Ok(Json(SuccessResponse {
        success: format!("dead letter {id} deleted"),
    }))
}
