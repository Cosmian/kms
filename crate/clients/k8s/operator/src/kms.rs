use cosmian_kmip::kmip_2_1::kmip_objects::Object;
use cosmian_kms_client::{KmsClient, KmsClientConfig, get_unrevoked_object};
use tracing::debug;

use crate::error::OperatorError;

/// Thin wrapper around [`KmsClient`] for operator use cases.
pub struct KmsClientWrapper {
    client: KmsClient,
}

impl KmsClientWrapper {
    /// Create a new wrapper from config.
    pub fn new(config: KmsClientConfig) -> Result<Self, OperatorError> {
        let client = KmsClient::new_with_config(config)
            .map_err(|e| OperatorError::Config(format!("failed to build KMS client: {e}")))?;
        Ok(Self { client })
    }

    /// Retrieve the raw secret bytes for a KMS object UID.
    ///
    /// Supports `SecretData`, `SymmetricKey`, and any object whose `KeyBlock`
    /// exposes `key_bytes()`.  The bytes are returned as-is — the caller is
    /// responsible for interpreting the encoding (UTF-8, binary, …). A revoked
    /// (Deactivated or Compromised) object is refused, so revoking a secret stops its sync.
    pub async fn get_secret_bytes(&self, uid: &str) -> Result<Vec<u8>, OperatorError> {
        debug!(uid, "fetching secret from KMS");

        let object = get_unrevoked_object(&self.client, uid, None).await?;
        extract_bytes(uid, &object)
    }
}

/// Extract raw bytes from any KMIP object that carries a `KeyBlock`.
fn extract_bytes(uid: &str, object: &Object) -> Result<Vec<u8>, OperatorError> {
    Ok(object
        .key_block()
        .map_err(|e| OperatorError::UnexpectedObjectType {
            uid: uid.to_owned(),
            got: format!("{:?}", object.object_type()),
            cause: e.to_string(),
        })?
        .key_bytes()
        .map_err(|e| OperatorError::Config(format!("cannot extract bytes for uid {uid}: {e}")))?
        .to_vec())
}

#[cfg(test)]
mod tests {
    //! KMIP Get returns revoked objects, so the operator itself must stop syncing them.

    use cosmian_kmip::{
        kmip_0::kmip_types::{ErrorReason, RevocationReason, RevocationReasonCode, State},
        kmip_2_1::{
            extra::VENDOR_ID_COSMIAN,
            kmip_operations::{GetAttributes, Revoke},
            kmip_types::{AttributeReference, CryptographicAlgorithm, Tag, UniqueIdentifier},
            requests::symmetric_key_create_request,
        },
    };
    use cosmian_kms_client::{KmsClient, KmsClientError};
    use test_kms_server::start_default_test_kms_server;
    use time::{Duration, OffsetDateTime};

    use super::KmsClientWrapper;
    use crate::error::OperatorError;

    /// Create an AES key, Pre-Active when `activation_date` is in the future.
    async fn create_key(
        client: &KmsClient,
        activation_date: Option<OffsetDateTime>,
    ) -> Result<String, OperatorError> {
        let mut request = symmetric_key_create_request(
            VENDOR_ID_COSMIAN,
            None,
            256,
            CryptographicAlgorithm::AES,
            ["operator-revoked-test"],
            false,
            None,
        )
        .map_err(KmsClientError::from)?;
        if activation_date.is_some() {
            request.attributes.activation_date = activation_date;
        }
        Ok(client.create(request).await?.unique_identifier.to_string())
    }

    #[tokio::test]
    #[expect(clippy::panic_in_result_fn, reason = "assertions in a test")]
    async fn get_secret_bytes_delivers_a_pre_active_object() -> Result<(), OperatorError> {
        let client = start_default_test_kms_server().await.get_owner_client();
        let uid = create_key(&client, Some(OffsetDateTime::now_utc() + Duration::days(1))).await?;
        let state = client
            .get_attributes(GetAttributes {
                unique_identifier: Some(UniqueIdentifier::TextString(uid.clone())),
                attribute_reference: Some(vec![AttributeReference::Standard(Tag::State)]),
            })
            .await?
            .attributes
            .state;
        assert_eq!(state, Some(State::PreActive));
        let kms = KmsClientWrapper { client };
        assert_eq!(kms.get_secret_bytes(&uid).await?.len(), 32);
        Ok(())
    }

    #[tokio::test]
    #[expect(clippy::panic_in_result_fn, reason = "assertions in a test")]
    async fn get_secret_bytes_refuses_a_revoked_object() -> Result<(), OperatorError> {
        let client = start_default_test_kms_server().await.get_owner_client();
        let uid = create_key(&client, None).await?;
        let kms = KmsClientWrapper { client };

        assert_eq!(kms.get_secret_bytes(&uid).await?.len(), 32);

        kms.client
            .revoke(Revoke {
                unique_identifier: Some(UniqueIdentifier::TextString(uid.clone())),
                revocation_reason: RevocationReason {
                    revocation_reason_code: RevocationReasonCode::CessationOfOperation,
                    revocation_message: None,
                },
                compromise_occurrence_date: None,
                cascade: false,
            })
            .await?;
        let result = kms.get_secret_bytes(&uid).await;
        assert!(
            matches!(
                result,
                Err(OperatorError::KmsClient(KmsClientError::KmipError(
                    ErrorReason::Wrong_Key_Lifecycle_State,
                    _
                )))
            ),
            "a revoked key must not be synced, got {result:?}"
        );
        Ok(())
    }
}
