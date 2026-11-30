//! Format of the signed (and optionally timestamped) audit checkpoint records.
//!
//! A checkpoint is an ordinary chained audit event whose `operation` is
//! [`CHECKPOINT_OPERATION`] and whose `details` hold a JSON-encoded
//! [`CheckpointDetails`]. It anchors the chain head at `head_id` with a signature made by a
//! KMS-held key; the UID of that key is the event's `object_uid`. The signature covers
//! [`checkpoint_message`]. An optional RFC 3161 token timestamps `SHA-256(signature)`
//! ([`timestamp_imprint`]).

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

/// `operation` of a checkpoint event.
pub const CHECKPOINT_OPERATION: &str = "audit:checkpoint";

/// Domain separator prefixed to every signed checkpoint message.
pub const CHECKPOINT_DOMAIN: &[u8] = b"cosmian-kms-audit-checkpoint-v1\0";

/// JSON payload of a checkpoint event's `details`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckpointDetails {
    /// Format version, always 1.
    pub version: u8,
    /// `id` of the anchored event (the chain head when the checkpoint was made).
    pub head_id: i64,
    /// `row_hash` of the anchored event.
    #[serde(with = "hex::serde")]
    pub head_hash: [u8; 32],
    /// Signature over [`checkpoint_message`].
    #[serde(with = "hex::serde")]
    pub signature: Vec<u8>,
    /// Hex DER `TimeStampToken` over [`timestamp_imprint`] of the signature.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp_token: Option<String>,
    /// Why no timestamp token could be obtained, when a TSA is configured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp_error: Option<String>,
}

/// The exact bytes a checkpoint signature covers: `domain || head_id (be) || head_hash`.
#[must_use]
pub fn checkpoint_message(head_id: i64, head_hash: &[u8; 32]) -> Vec<u8> {
    let mut message = Vec::with_capacity(CHECKPOINT_DOMAIN.len() + 8 + 32);
    message.extend_from_slice(CHECKPOINT_DOMAIN);
    message.extend_from_slice(&head_id.to_be_bytes());
    message.extend_from_slice(head_hash);
    message
}

/// The message imprint sent to the time-stamping authority: `SHA-256(signature)`.
#[must_use]
pub fn timestamp_imprint(signature: &[u8]) -> [u8; 32] {
    Sha256::digest(signature).into()
}

#[cfg(test)]
mod tests {
    use super::{CHECKPOINT_DOMAIN, CheckpointDetails, checkpoint_message, timestamp_imprint};

    #[test]
    fn message_is_domain_then_big_endian_id_then_hash() {
        let message = checkpoint_message(7, &[0xAB; 32]);
        let mut expected = CHECKPOINT_DOMAIN.to_vec();
        expected.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 7]);
        expected.extend_from_slice(&[0xAB; 32]);
        assert_eq!(message, expected);
    }

    #[test]
    fn imprint_is_sha256_of_the_signature() {
        // SHA-256("abc")
        assert_eq!(
            hex::encode(timestamp_imprint(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn details_round_trip_and_omit_absent_token() {
        let details = CheckpointDetails {
            version: 1,
            head_id: 41,
            head_hash: [0x11; 32],
            signature: vec![1, 2, 3],
            timestamp_token: None,
            timestamp_error: None,
        };
        let json = serde_json::to_string(&details).unwrap();
        assert!(!json.contains("timestamp"), "{json}");
        assert_eq!(
            serde_json::from_str::<CheckpointDetails>(&json).unwrap(),
            details
        );
    }
}
