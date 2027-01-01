//! REST types of the key lifecycle event notifications (`/events/...`).

use std::{fmt, str::FromStr};

use serde::{Deserialize, Serialize};

/// Prefix of the `CloudEvents` `type` of every lifecycle event.
pub const EVENT_TYPE_PREFIX: &str = "com.cosmian.kms.object.";

/// A lifecycle event published by the server.
///
/// A non-compromise `Revoke` moves the object to `Deactivated` (the KMIP way to disable a key)
/// and is reported as [`EventType::Revoked`]; `data.reason_code` is the name of the KMIP
/// Revocation Reason Code, e.g. `KeyCompromise`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventType {
    /// An object was created, imported, registered, derived or certified.
    Created,
    /// An object became `Active`.
    Activated,
    /// An object was replaced by a new version (`ReKey`, auto-rotation).
    Rotated,
    /// An object was revoked (`data.reason_code` is the name of the KMIP Revocation Reason
    /// Code, e.g. `KeyCompromise`).
    Revoked,
    /// An object was destroyed.
    Destroyed,
    /// An object is close to its expiry or rotation date.
    Expiring,
}

impl EventType {
    /// Every event type, in lifecycle order.
    pub const ALL: [Self; 6] = [
        Self::Created,
        Self::Activated,
        Self::Rotated,
        Self::Revoked,
        Self::Destroyed,
        Self::Expiring,
    ];

    /// Short name used in subscription filters.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Created => "created",
            Self::Activated => "activated",
            Self::Rotated => "rotated",
            Self::Revoked => "revoked",
            Self::Destroyed => "destroyed",
            Self::Expiring => "expiring",
        }
    }

    /// The `CloudEvents` `type` attribute.
    #[must_use]
    pub fn cloudevents_type(self) -> String {
        format!("{EVENT_TYPE_PREFIX}{}", self.as_str())
    }
}

impl fmt::Display for EventType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for EventType {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|t| t.as_str() == s)
            .ok_or_else(|| {
                let all: Vec<_> = Self::ALL.iter().map(|t| t.as_str()).collect();
                format!(
                    "unknown event type '{s}', expected one of: {}",
                    all.join(", ")
                )
            })
    }
}

/// Request body of `POST /events/subscriptions`.
///
/// An empty filter list matches everything; `tags` must all be present on the object.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateEventSubscription {
    /// Webhook URL (`https`).
    pub url: String,
    /// Event types, see [`EventType`].
    #[serde(default)]
    pub event_types: Vec<String>,
    /// KMIP object types (`SymmetricKey`, `PrivateKey`, `Certificate`, ...), case-insensitive.
    #[serde(default)]
    pub object_types: Vec<String>,
    /// User tags the object must carry.
    #[serde(default)]
    pub tags: Vec<String>,
}

/// A stored event subscription.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventSubscription {
    /// Subscription identifier.
    pub id: String,
    /// User that created it.
    pub owner: String,
    /// Creation time, Unix seconds.
    pub created_at: i64,
    /// Webhook URL, filters.
    #[serde(flatten)]
    pub definition: CreateEventSubscription,
}

/// Response of `POST /events/subscriptions`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreatedEventSubscription {
    /// The new subscription.
    #[serde(flatten)]
    pub subscription: EventSubscription,
    /// Hex HMAC-SHA256 key of the `X-KMS-Signature` header. Shown once, never stored.
    pub signing_secret: cosmian_kmip::SensitiveString,
}

/// An event whose delivery failed after all retries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventDeadLetter {
    /// Dead letter identifier.
    pub id: String,
    /// The subscription (`config:<n>` for a webhook of the server configuration).
    pub subscription_id: String,
    /// The undelivered `CloudEvents` document.
    pub event: serde_json::Value,
    /// Delivery attempts made.
    pub attempts: i64,
    /// Last delivery error.
    pub last_error: String,
    /// Time of the last failure, Unix seconds.
    pub failed_at: i64,
}

#[cfg(test)]
mod tests {
    use super::CreatedEventSubscription;

    /// The signing secret keeps its JSON form but never shows in `Debug`.
    #[test]
    fn test_created_subscription_redacts_the_signing_secret() {
        let json = r#"{"id":"s","owner":"o","created_at":1,"url":"https://h","event_types":[],"object_types":[],"tags":[],"signing_secret":"c0ffee"}"#;
        let created: CreatedEventSubscription =
            serde_json::from_str(json).expect("parse the response");
        assert_eq!(created.signing_secret.as_str(), "c0ffee");
        assert!(!format!("{created:?}").contains("c0ffee"));
        assert_eq!(
            serde_json::to_value(&created).expect("serialize"),
            serde_json::from_str::<serde_json::Value>(json).expect("parse")
        );
    }
}
