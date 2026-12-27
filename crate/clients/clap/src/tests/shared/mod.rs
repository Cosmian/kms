pub(super) mod openssl_utils;

use cosmian_kms_client::{KmsClient, cosmian_kmip::kmip_0::kmip_types::RevocationReasonCode};

use crate::{
    actions::shared::{RevokeKeyAction, RevokeReasonArgs},
    error::result::KmsCliResult,
};

/// Revoke `key_id`: it becomes Deactivated.
pub(super) async fn revoke_key(kms_client: KmsClient, key_id: &str) -> KmsCliResult<()> {
    RevokeKeyAction {
        reason: RevokeReasonArgs {
            revocation_reason: "test revoke".to_owned(),
            reason_code: RevocationReasonCode::Unspecified,
        },
        key_id: Some(key_id.to_owned()),
        tags: None,
    }
    .run(kms_client)
    .await?;
    Ok(())
}
