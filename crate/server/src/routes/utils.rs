//! Shared utility functions for route handlers
use cosmian_kms_server_database::reexport::cosmian_kmip::{
    kmip_0::kmip_types::{ErrorReason, KeyWrapType, State},
    kmip_2_1::{
        kmip_data_structures::KeyMaterial,
        kmip_operations::Get,
        kmip_types::{KeyFormatType, UniqueIdentifier},
    },
};
use cosmian_logger::trace;

use crate::{core::KMS, error::KmsError, middlewares::UserId, result::KResult};

/// Extract RSA public key metadata (modulus and exponent)
pub(crate) async fn get_rsa_key_metadata_from_public_key(
    kms: &KMS,
    key_name: &str,
    user: &UserId,
) -> KResult<(Box<num_bigint_dig::BigInt>, Box<num_bigint_dig::BigInt>)> {
    let public_key_name = format!("{key_name}_pk");
    trace!(
        "Fetching public key: {public_key_name} and attempting to extract RSA modulus and public exponent from key material"
    );
    let public_key_response = kms
        .get(
            Get {
                unique_identifier: Some(UniqueIdentifier::TextString(public_key_name.clone())),
                key_format_type: Some(KeyFormatType::TransparentRSAPublicKey),
                key_wrap_type: Some(KeyWrapType::NotWrapped),
                ..Default::default()
            },
            user,
        )
        .await
        .map_err(|e| {
            KmsError::ServerError(format!(
                "Failed to retrieve public key {public_key_name}: {e}"
            ))
        })?;

    // MS DKE clients encrypt with the key published here.
    ensure_active(
        kms,
        &public_key_response.unique_identifier.to_string(),
        &public_key_name,
    )
    .await?;

    let pub_key_block = public_key_response.object.key_block()?;
    let key_material = pub_key_block.key_material()?;

    match key_material {
        KeyMaterial::TransparentRSAPublicKey {
            modulus,
            public_exponent,
        } => Ok((modulus.clone(), public_exponent.clone())), /* no escape from this clone if we want to refactor */
        _ => Err(KmsError::ServerError(
            "Public key does not contain RSA public key material".to_owned(),
        )),
    }
}

/// KMIP Get returns a key that is not Active (Deactivated, Compromised, §6.1.19), but only an
/// Active key may protect new data (§4.57): a route that applies protection (encrypting with
/// it, signing with it) refuses any other state.
pub(crate) async fn ensure_active(kms: &KMS, uid: &str, name: &str) -> KResult<()> {
    if let Some(owm) = kms.database.retrieve_object(uid).await? {
        let state = owm.effective_state();
        if state != State::Active {
            return Err(KmsError::Kmip21Error(
                ErrorReason::Wrong_Key_Lifecycle_State,
                format!("key {name} is {state:?}, not Active"),
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use cosmian_kms_server_database::reexport::cosmian_kmip::{
        kmip_0::kmip_types::{ErrorReason, RevocationReason, RevocationReasonCode},
        kmip_2_1::{
            extra::tagging::{EMPTY_TAGS, VENDOR_ID_COSMIAN},
            kmip_operations::Revoke,
            kmip_types::UniqueIdentifier,
            requests::create_rsa_key_pair_request,
        },
    };

    use super::get_rsa_key_metadata_from_public_key;
    use crate::{
        error::KmsError, middlewares::UserId, result::KResult, tests::test_utils::test_kms,
    };

    /// MS DKE publishes this public key for clients to encrypt with: a Deactivated one is
    /// refused even though KMIP Get returns it.
    #[tokio::test]
    async fn test_rsa_key_metadata_refuses_deactivated_key() -> KResult<()> {
        let kms = test_kms().await?;
        let owner = UserId::from("rsa_key_metadata_deactivated");
        let key_name = "rsa-key-metadata-deactivated";
        kms.create_key_pair(
            create_rsa_key_pair_request(
                VENDOR_ID_COSMIAN,
                Some(UniqueIdentifier::TextString(key_name.to_owned())),
                EMPTY_TAGS,
                2048,
                false,
                None,
            )?,
            &owner,
        )
        .await?;
        get_rsa_key_metadata_from_public_key(&kms, key_name, &owner).await?;
        kms.revoke(
            Revoke {
                unique_identifier: Some(UniqueIdentifier::TextString(key_name.to_owned())),
                revocation_reason: RevocationReason {
                    revocation_reason_code: RevocationReasonCode::Unspecified,
                    revocation_message: None,
                },
                compromise_occurrence_date: None,
                cascade: true,
            },
            &owner,
        )
        .await?;
        match get_rsa_key_metadata_from_public_key(&kms, key_name, &owner).await {
            Err(KmsError::Kmip21Error(ErrorReason::Wrong_Key_Lifecycle_State, _)) => Ok(()),
            other => Err(KmsError::Default(format!(
                "a Deactivated public key must not be published: {other:?}"
            ))),
        }
    }

    /// A Compromised public key is refused too: only an Active key may protect new data.
    #[tokio::test]
    async fn test_rsa_key_metadata_refuses_compromised_key() -> KResult<()> {
        let kms = test_kms().await?;
        let owner = UserId::from("rsa_key_metadata_compromised");
        let key_name = "rsa-key-metadata-compromised";
        kms.create_key_pair(
            create_rsa_key_pair_request(
                VENDOR_ID_COSMIAN,
                Some(UniqueIdentifier::TextString(key_name.to_owned())),
                EMPTY_TAGS,
                2048,
                false,
                None,
            )?,
            &owner,
        )
        .await?;
        kms.revoke(
            Revoke {
                unique_identifier: Some(UniqueIdentifier::TextString(key_name.to_owned())),
                revocation_reason: RevocationReason {
                    revocation_reason_code: RevocationReasonCode::KeyCompromise,
                    revocation_message: None,
                },
                compromise_occurrence_date: Some(time::OffsetDateTime::now_utc()),
                cascade: true,
            },
            &owner,
        )
        .await?;
        match get_rsa_key_metadata_from_public_key(&kms, key_name, &owner).await {
            Err(KmsError::Kmip21Error(ErrorReason::Wrong_Key_Lifecycle_State, _)) => Ok(()),
            other => Err(KmsError::Default(format!(
                "a Compromised public key must not be published: {other:?}"
            ))),
        }
    }

    /// A `PreActive` public key (activation date in the future) is refused too.
    #[tokio::test]
    async fn test_rsa_key_metadata_refuses_pre_active_key() -> KResult<()> {
        let kms = test_kms().await?;
        let owner = UserId::from("rsa_key_metadata_pre_active");
        let key_name = "rsa-key-metadata-pre-active";
        let mut request = create_rsa_key_pair_request(
            VENDOR_ID_COSMIAN,
            Some(UniqueIdentifier::TextString(key_name.to_owned())),
            EMPTY_TAGS,
            2048,
            false,
            None,
        )?;
        let tomorrow = time::OffsetDateTime::now_utc() + time::Duration::days(1);
        for attributes in [
            &mut request.common_attributes,
            &mut request.private_key_attributes,
            &mut request.public_key_attributes,
        ] {
            attributes
                .get_or_insert_with(Default::default)
                .activation_date = Some(tomorrow);
        }
        kms.create_key_pair(request, &owner).await?;
        match get_rsa_key_metadata_from_public_key(&kms, key_name, &owner).await {
            Err(KmsError::Kmip21Error(ErrorReason::Wrong_Key_Lifecycle_State, _)) => Ok(()),
            other => Err(KmsError::Default(format!(
                "a PreActive public key must not be published: {other:?}"
            ))),
        }
    }
}
