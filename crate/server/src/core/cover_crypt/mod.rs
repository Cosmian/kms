use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::kmip_attributes::Attributes;

use super::KMS;
use crate::result::KResult;

mod create_user_decryption_key;
mod destroy_user_decryption_keys;
mod locate_user_decryption_keys;
mod rekey_keys;
mod revoke_user_decryption_keys;

pub(crate) use create_user_decryption_key::create_user_decryption_key;
pub(crate) use destroy_user_decryption_keys::destroy_user_decryption_keys;
pub(crate) use locate_user_decryption_keys::locate_usk;
pub(crate) use rekey_keys::rekey_keypair_cover_crypt;
pub(crate) use revoke_user_decryption_keys::revoke_user_decryption_keys;

/// Replace the tag copy in `attributes` with the tag set the database indexes for `uid`.
///
/// The Covercrypt key updates store the new key with a replace-mode `Import`, which takes the
/// request tags as the object's new tag set. Their attributes come from the stored object,
/// whose JSON tag copy can be stale (objects written before Cosmian/kms#1544): sending it
/// would overwrite the indexed tags, so user tags added or removed since would be undone.
async fn with_indexed_tags(
    kms: &KMS,
    uid: &str,
    mut attributes: Attributes,
) -> KResult<Attributes> {
    let tags = kms.database.retrieve_tags(uid).await?;
    attributes.set_tags(kms.vendor_id(), &tags)?;
    Ok(attributes)
}
