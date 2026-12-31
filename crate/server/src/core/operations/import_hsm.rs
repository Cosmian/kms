//! KMIP `Import` of a wrapped key into an HSM (issue #1715).
//!
//! `Unique Identifier = hsm::<prefix>::<slot>::<id>` with `Key Wrap Type = Not Wrapped` unwraps
//! the blob inside the HSM (`C_UnwrapKey`, AES-KWP) under the distribution KEK named by the
//! object's wrapping data. The result is a sensitive, non-extractable token key: the KMS never
//! sees the plaintext.

use cosmian_kms_server_database::reexport::{
    cosmian_kmip::{
        kmip_0::kmip_types::{BlockCipherMode, CryptographicUsageMask, ErrorReason, KeyWrapType},
        kmip_2_1::{
            kmip_data_structures::KeyValue,
            kmip_objects::ObjectType,
            kmip_operations::{Import, ImportResponse},
            kmip_types::{EncodingOption, UniqueIdentifier},
        },
    },
    cosmian_kms_interfaces::KeyUsageFlags,
};
use cosmian_logger::debug;

use super::import::recover_tags;
use crate::{
    core::{
        KMS,
        uid_utils::ObjectHandle,
        wrapping::{UnwrapPurpose, authorize_oracle_unwrap},
    },
    error::KmsError,
    kms_bail,
    middlewares::UserId,
    result::KResult,
};

/// The HSM key usage flags of a KMIP usage mask.
fn usage_flags(mask: CryptographicUsageMask) -> KeyUsageFlags {
    [
        (CryptographicUsageMask::Encrypt, KeyUsageFlags::ENCRYPT),
        (CryptographicUsageMask::Decrypt, KeyUsageFlags::DECRYPT),
        (CryptographicUsageMask::WrapKey, KeyUsageFlags::WRAP),
        (CryptographicUsageMask::UnwrapKey, KeyUsageFlags::UNWRAP),
        (CryptographicUsageMask::DeriveKey, KeyUsageFlags::DERIVE),
        (CryptographicUsageMask::MACGenerate, KeyUsageFlags::SIGN),
        (CryptographicUsageMask::MACVerify, KeyUsageFlags::VERIFY),
    ]
    .into_iter()
    .filter(|(kmip, _)| mask.contains(*kmip))
    .fold(KeyUsageFlags::empty(), |flags, (_, hsm)| flags | hsm)
}

/// Import the wrapped symmetric key of `request` into the HSM key `request.unique_identifier`.
pub(crate) async fn import_into_hsm(
    kms: &KMS,
    request: Import,
    user: &UserId,
) -> KResult<ImportResponse> {
    let uid = request.unique_identifier.to_string();
    let prefix = ObjectHandle::from(uid.as_str()).hsm_parts()?.prefix;
    if request.object_type != ObjectType::SymmetricKey {
        kms_bail!(KmsError::Kmip21Error(
            ErrorReason::Invalid_Object_Type,
            "Import into an HSM supports wrapped AES symmetric keys only".to_owned()
        ));
    }
    if request.key_wrap_type != Some(KeyWrapType::NotWrapped) {
        kms_bail!(KmsError::InvalidRequest(
            "Import into an HSM requires Key Wrap Type = Not Wrapped: the HSM unwraps the key"
                .to_owned()
        ));
    }
    if request.replace_existing.unwrap_or(false) {
        kms_bail!(KmsError::InvalidRequest(
            "Replace Existing is not supported for an HSM target".to_owned()
        ));
    }
    // Like the creation of any other HSM object, and unlike the Decrypt grant on the unwrapping
    // key below, this cannot be delegated: it decides which identifiers (such as `mk@N+1`) exist.
    if !kms.database.is_object_owned_by(&uid, user).await? {
        kms_bail!(KmsError::Unauthorized(
            "Only the HSM Admin can create HSM objects".to_owned()
        ));
    }
    let object_attributes = request.object.attributes().ok();
    if request.attributes.extractable == Some(true)
        || object_attributes.is_some_and(|attributes| attributes.extractable == Some(true))
    {
        kms_bail!(KmsError::InvalidRequest(
            "Import into an HSM: the key is imported non-extractable, Extractable=true is refused"
                .to_owned()
        ));
    }

    let key_block = request.object.key_block()?;
    let wrapping_data = key_block.key_wrapping_data.as_ref().ok_or_else(|| {
        KmsError::InvalidRequest(
            "Import into an HSM: the object is not wrapped, there is nothing to unwrap".to_owned(),
        )
    })?;
    let Some(encryption) = wrapping_data.encryption_key_information.as_ref() else {
        kms_bail!(KmsError::InvalidRequest(
            "Import into an HSM: the wrapping data names no unwrapping key".to_owned()
        ));
    };
    let unwrapping_uid = encryption.unique_identifier.to_string();
    // Only a raw AES-KWP blob (what `DeriveKey` NIST800-108-C stores) is unwrapped by the HSM.
    let is_kwp = encryption
        .cryptographic_parameters
        .as_ref()
        .is_none_or(|params| {
            matches!(
                params.block_cipher_mode,
                None | Some(BlockCipherMode::AESKeyWrapPadding)
            )
        });
    if !is_kwp || wrapping_data.encoding_option != Some(EncodingOption::NoEncoding) {
        kms_bail!(KmsError::InvalidRequest(
            "Import into an HSM unwraps AES-KWP blobs with No Encoding only".to_owned()
        ));
    }
    let Some(KeyValue::ByteString(wrapped)) = key_block.key_value.as_ref() else {
        kms_bail!(KmsError::InvalidRequest(
            "Import into an HSM: the wrapped key value must be a byte string".to_owned()
        ));
    };

    // The HSM opens the blob with the unwrapping key: same explicit `Decrypt` grant as a direct
    // KMIP Decrypt with that key.
    authorize_oracle_unwrap(kms, user, &unwrapping_uid, UnwrapPurpose::CallerData).await?;

    let usage = usage_flags(
        request
            .attributes
            .cryptographic_usage_mask
            .or_else(|| object_attributes.and_then(|a| a.cryptographic_usage_mask))
            .unwrap_or(CryptographicUsageMask::Encrypt | CryptographicUsageMask::Decrypt),
    );
    if usage.is_empty() {
        kms_bail!(KmsError::InvalidRequest(
            "Import into an HSM: the usage mask maps to no HSM key usage (Encrypt, Decrypt, \
             WrapKey, UnwrapKey, DeriveKey, MACGenerate or MACVerify is required)"
                .to_owned()
        ));
    }
    let tags = recover_tags(kms.vendor_id(), &request.attributes, &request.object);

    let oracles = kms.crypto_oracles.read().await;
    let oracle = oracles.get(&prefix).ok_or_else(|| {
        KmsError::InvalidRequest(format!("Import: unknown crypto oracle prefix: {prefix}"))
    })?;
    oracle
        .unwrap_key(&uid, &unwrapping_uid, wrapped, usage, &tags)
        .await?;
    debug!("Imported the wrapped key into the HSM as {uid}");
    Ok(ImportResponse {
        unique_identifier: UniqueIdentifier::TextString(uid),
    })
}
