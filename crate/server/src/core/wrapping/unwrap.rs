use std::sync::Arc;

use cosmian_kms_server_database::reexport::{
    cosmian_kmip::{
        kmip_0::kmip_types::{CryptographicUsageMask, PaddingMethod, State},
        kmip_2_1::{
            KmipOperation,
            extra::tagging::SYSTEM_TAG_PUBLIC_KEY,
            kmip_data_structures::{KeyBlock, KeyValue},
            kmip_objects::{Object, ObjectType},
            kmip_types::{CryptographicAlgorithm, LinkType},
        },
    },
    cosmian_kms_crypto::crypto::{
        symmetric::rfc5649::rfc5649_unwrap,
        wrap::{decode_unwrapped_key, unwrap_key_block},
    },
    cosmian_kms_interfaces::{CryptoOracle, InterfaceError, ObjectWithMetadata},
};
use cosmian_logger::{debug, warn};

use crate::{
    core::{
        KMS,
        operations::disable_key::ensure_enabled,
        otel_metrics::outcome_label,
        retrieve_object_utils::ensure_not_reserved_for_tsa,
        uid_utils::ObjectHandle,
        wrapping::{
            ecdh_kek::{ecdh_kek_unwrap, is_ecdh_kek},
            is_stored_object_kek, take_row_binding,
            wrap::requested_hsm_algorithm,
        },
    },
    error::KmsError,
    kms_bail,
    middlewares::UserId,
    result::{KResult, KResultHelper},
};

/// Unwrap a caller-supplied Object (e.g. `Import` with `KeyWrapType::NotWrapped`).
///
/// The ciphertext is attacker-controlled, so the caller must be allowed to decrypt with the
/// unwrapping key, the server KEK included: otherwise the unwrap is a decryption oracle.
///
/// # Arguments
/// * `object` - the object to unwrap
/// * `kms` - the KMS
/// * `user` - the user accessing the unwrapping key
///
/// # Returns
/// * `KResult<()>` - the result of the operation
pub(crate) async fn unwrap_object(object: &mut Object, kms: &KMS, user: &UserId) -> KResult<()> {
    unwrap(object, kms, user, false).await
}

/// Unwrap an Object read from the server's own storage.
///
/// Same as [`unwrap_object`], except that the server `key_encryption_key`, when the key block
/// names it literally, is usable by every user: it wrapped the object at rest on their behalf
/// (mirrors `wrap_and_cache`).
///
/// `uid` is the database row the object was read from. An object wrapped by the server KEK must
/// carry that UID in its wrapped plaintext (see [`bind_to_row`](super::bind_to_row)), otherwise
/// it was moved from another row, or never bound, and is refused.
pub(crate) async fn unwrap_stored_object(
    object: &mut Object,
    uid: &str,
    kms: &KMS,
    user: &UserId,
) -> KResult<()> {
    let wrapping_uid = object.wrapping_key_uid();
    let kek_wrapped = wrapping_uid
        .as_deref()
        .is_some_and(|uid| is_stored_object_kek(kms, uid));
    if !kek_wrapped && wrapping_uid.is_some_and(|w| ObjectHandle::from(w.as_str()).is_hsm()) {
        refuse_hsm_bound(uid, kms).await?;
    }
    unwrap(object, kms, user, true).await?;
    if kek_wrapped && take_row_binding(object).as_deref() != Some(uid) {
        return Err(KmsError::ServerError(format!(
            "stored object {uid}: key material is not bound to this row"
        )));
    }
    Ok(())
}

/// Check that `user` may unwrap the stored `object`, without unwrapping it.
///
/// Makes the same decision as [`unwrap_stored_object`], recursively for unwrapping keys that
/// are themselves wrapped, so that serving an unwrapped-cache hit is authorized exactly like a
/// cache miss, whoever warmed the cache.
pub(crate) async fn authorize_stored_unwrap(
    object: &Object,
    kms: &KMS,
    user: &UserId,
) -> KResult<()> {
    if !object.is_wrapped() {
        return Ok(());
    }
    let key_block = object.key_block().map_err(|e| {
        KmsError::InvalidRequest(format!(
            "unwrap_object: not key block to unwrap in object: {e}",
        ))
    })?;
    authorize_unwrapping_key(kms, user, &unwrapping_key_uid(key_block)?, true).await
}

/// Check that `user` may unwrap caller-supplied data with the key `unwrapping_key_uid`, the
/// server KEK included: the same decision as [`unwrap_object`], without unwrapping anything.
pub(crate) async fn authorize_unwrap_with(
    kms: &KMS,
    user: &UserId,
    unwrapping_key_uid: &str,
) -> KResult<()> {
    authorize_unwrapping_key(kms, user, unwrapping_key_uid, false).await
}

async fn authorize_unwrapping_key(
    kms: &KMS,
    user: &UserId,
    unwrapping_key_uid: &str,
    allow_server_kek: bool,
) -> KResult<()> {
    if ObjectHandle::from(unwrapping_key_uid).is_hsm() {
        authorize_oracle_unwrap(
            kms,
            user,
            unwrapping_key_uid,
            UnwrapPurpose::from_allow_server_kek(allow_server_kek),
        )
        .await?;
    } else {
        let unwrapping_key =
            authorized_kms_unwrapping_key(kms, user, unwrapping_key_uid, allow_server_kek).await?;
        // the unwrapping key is itself a stored object
        if unwrapping_key.object().is_wrapped() {
            Box::pin(authorize_stored_unwrap(unwrapping_key.object(), kms, user)).await?;
        }
    }
    Ok(())
}

pub(super) async fn unwrap(
    object: &mut Object,
    kms: &KMS,
    user: &UserId,
    allow_server_kek: bool,
) -> KResult<()> {
    if !object.is_wrapped() {
        debug!("object is not wrapped, no need to unwrap");
        return Ok(());
    }
    let object_key_block = object.key_block_mut().map_err(|e| {
        KmsError::InvalidRequest(format!(
            "unwrap_object: not key block to unwrap in object: {e}",
        ))
    })?;
    let unwrapping_key_uid = unwrapping_key_uid(object_key_block)?;

    if let ObjectHandle::Hsm { prefix, .. } = ObjectHandle::from(&unwrapping_key_uid) {
        debug!(
            "...unwrapping the key block with key uid: {unwrapping_key_uid} using an encryption \
             oracle, user: {user}"
        );
        let oracle_key_uid = authorize_oracle_unwrap(
            kms,
            user,
            &unwrapping_key_uid,
            UnwrapPurpose::from_allow_server_kek(allow_server_kek),
        )
        .await?;
        unwrap_using_crypto_oracle(object_key_block, kms, &oracle_key_uid, prefix).await?;
    } else {
        debug!(
            "...unwrapping the key block with key uid: {unwrapping_key_uid} using the KMS, user: \
             {user}"
        );
        let unwrapping_key =
            authorized_kms_unwrapping_key(kms, user, &unwrapping_key_uid, allow_server_kek).await?;
        Box::pin(unwrap_using_kms(
            object_key_block,
            kms,
            user,
            &unwrapping_key,
        ))
        .await?;
    }
    debug!(
        "Key successfully unwrapped with wrapping key: {}",
        unwrapping_key_uid
    );

    Ok(())
}

/// The unique identifier of the key that wrapped `key_block`.
fn unwrapping_key_uid(key_block: &KeyBlock) -> KResult<String> {
    let key_wrapping_data = key_block.key_wrapping_data.as_ref().ok_or_else(|| {
        KmsError::InvalidRequest("unwrap_object: key wrapping data is missing".to_owned())
    })?;
    Ok(key_wrapping_data
        .encryption_key_information
        .as_ref()
        .ok_or_else(|| {
            KmsError::InvalidRequest(
                "unwrap_object: encryption key information is missing".to_owned(),
            )
        })?
        .unique_identifier
        .to_string())
}

/// Refuse a stored object marked `hsm-bound` that sits under a non-server HSM key.
///
/// Secondary to the key-side [`refuse_distribution_kek`]: it gives a clearer error, and also
/// covers an `hsm-bound` object wrapped by an ordinary HSM key. The attributes are not in the
/// wrapped `Object`, so this reads the row: only paid for objects wrapped by a non-server HSM key.
async fn refuse_hsm_bound(uid: &str, kms: &KMS) -> KResult<()> {
    let hsm_bound = kms
        .database
        .retrieve_object(uid)
        .await?
        .is_some_and(|owm| owm.attributes().is_hsm_bound(kms.vendor_id()));
    if hsm_bound {
        return Err(KmsError::NotSupported(format!(
            "object {uid} is hsm-bound: it can only be unwrapped inside an HSM (Import with an \
             hsm:: unique identifier)"
        )));
    }
    Ok(())
}

/// Refuse to wrap or open any plaintext under the HSM key `uid` when it is a distribution KEK
/// (a key with a `CKA_UNWRAP_TEMPLATE`).
///
/// Such a key must only wrap and unwrap inside an HSM. The check is key-side on purpose: an
/// exported wrapped key carries no `hsm-bound` marker, and unwrapping it through the KMS would
/// otherwise read `CKA_VALUE`, which a mere `CKA_UNWRAP` allows. Fails closed: a key whose
/// template cannot be read is refused.
pub(crate) async fn refuse_distribution_kek(
    crypto_oracle: &dyn CryptoOracle,
    uid: &str,
) -> KResult<()> {
    match crypto_oracle.is_distribution_kek(uid).await {
        Ok(false) => Ok(()),
        Ok(true) => Err(KmsError::NotSupported(format!(
            "key {uid} is a distribution KEK: it can only be used inside an HSM (DeriveKey, or \
             Import with an hsm:: unique identifier)"
        ))),
        // a missing key keeps its own error
        Err(e @ InterfaceError::ItemNotFound(_)) => Err(e.into()),
        Err(e) => Err(KmsError::NotSupported(format!(
            "key {uid}: cannot tell whether it is a distribution KEK, refusing: {e}"
        ))),
    }
}

/// Is `uid`, the wrapping key UID recorded in a stored key block, the server
/// `key_encryption_key` (or its `_pk` public key), usable by every user (stored objects only)?
///
/// Literal match only: the key a UID resolves to through a link is never exempt, since the
/// link of a user-made public key or certificate is caller-controlled.
fn is_exempt_server_kek(kms: &KMS, allow_server_kek: bool, uid: &str) -> bool {
    allow_server_kek && is_stored_object_kek(kms, uid)
}

/// Fetch the database key `unwrapping_key_uid` (the private key for a public key or
/// certificate) and check `user` may unwrap with it: owner, default user, or `Decrypt`/`Get`
/// grant, then active and `UnwrapKey` usage — except for the server KEK on stored objects.
async fn authorized_kms_unwrapping_key(
    kms: &KMS,
    user: &UserId,
    unwrapping_key_uid: &str,
    allow_server_kek: bool,
) -> KResult<Arc<ObjectWithMetadata>> {
    // Every failure before the permission check returns the same error, so an unauthorized
    // caller cannot tell a missing key from another user's key.
    let not_accessible = || {
        KmsError::Unauthorized(format!(
            "The unwrapping key {unwrapping_key_uid} does not exist or is not accessible"
        ))
    };
    let unwrapping_key = kms
        .database
        .retrieve_object_arc(unwrapping_key_uid)
        .await
        .context("wrap using KMS")?
        .ok_or_else(not_accessible)?;
    // In the case the key is a PublicKey or Certificate, we need to fetch the corresponding private key
    let object_type = unwrapping_key.object().object_type();
    let unwrapping_key = match object_type {
        ObjectType::PrivateKey | ObjectType::SymmetricKey => unwrapping_key,
        ObjectType::PublicKey | ObjectType::Certificate => {
            // seek if we have a link to a private key
            let private_key_uid = unwrapping_key
                .attributes()
                .get_link(LinkType::PrivateKeyLink);
            let sk_id = if let Some(private_key_uid) = private_key_uid {
                private_key_uid.to_string()
            } else if let Some(stripped) = unwrapping_key_uid.strip_suffix(SYSTEM_TAG_PUBLIC_KEY) {
                stripped.to_owned()
            } else {
                return Err(not_accessible());
            };
            let private_key = kms
                .database
                .retrieve_object_arc(&sk_id)
                .await
                .context("wrap using KMS")?
                .ok_or_else(not_accessible)?;
            if private_key.object().object_type() != ObjectType::PrivateKey {
                return Err(not_accessible());
            }
            private_key
        }
        // the type of another user's object is not revealed either
        _ if unwrapping_key.owner() != user => return Err(not_accessible()),
        _ => kms_bail!("unwrap_key: unsupported object type: {}", object_type),
    };
    // check user permissions on the resolved key first: state and usage errors would otherwise
    // reveal another user's key; the server KEK wrapped stored objects on behalf of every user
    // (mirrors `wrap_using_kms`)
    if !is_exempt_server_kek(kms, allow_server_kek, unwrapping_key_uid)
        && unwrapping_key.owner() != user
        && user != kms.params.default_username.as_str()
    {
        let ops = kms
            .database
            .list_user_operations_on_object(unwrapping_key.id(), user, false)
            .await?;
        if !ops
            .iter()
            .any(|p| [KmipOperation::Decrypt, KmipOperation::Get].contains(p))
        {
            return Err(not_accessible());
        }
    }
    ensure_enabled(&unwrapping_key)?;
    ensure_not_reserved_for_tsa(kms, &unwrapping_key, KmipOperation::Decrypt).await?;
    // check active state
    if unwrapping_key.state() != State::Active {
        return Err(KmsError::NotSupported(format!(
            "The unwrapping key {unwrapping_key_uid} is not active"
        )));
    }
    // check authorized usage: the stored attributes are authoritative, the ones embedded in the
    // key value are absent when the unwrapping key is itself wrapped (mirrors `wrap_using_kms`)
    if !unwrapping_key
        .attributes()
        .is_usage_authorized_for(CryptographicUsageMask::UnwrapKey)?
    {
        return Err(KmsError::NotSupported(format!(
            "The key: {unwrapping_key_uid}, is not meant to unwrap keys"
        )));
    }
    Ok(unwrapping_key)
}

/// Unwrap a key block with an authorized database key (see [`authorized_kms_unwrapping_key`]).
async fn unwrap_using_kms(
    object_key_block: &mut KeyBlock,
    kms: &KMS,
    user: &UserId,
    unwrapping_key: &ObjectWithMetadata,
) -> KResult<()> {
    // If the unwrapping key is itself wrapped (e.g. by the server KEK), unwrap it first
    let unwrapping_key_object = if unwrapping_key.object().is_wrapped() {
        debug!(
            "The unwrapping key {} is itself wrapped, unwrapping it first",
            unwrapping_key.id()
        );
        let mut object = unwrapping_key.object().clone();
        Box::pin(unwrap_stored_object(
            &mut object,
            unwrapping_key.id(),
            kms,
            user,
        ))
        .await?;
        // the unwrapped key value carries no attributes: reattach the stored ones, which the
        // crypto layer reads to check the usage mask
        if let Some(KeyValue::Structure { attributes, .. }) = object
            .key_block_mut()
            .ok()
            .and_then(|key_block| key_block.key_value.as_mut())
            && attributes.is_none()
        {
            *attributes = Some(Box::new(unwrapping_key.attributes().clone()));
        }
        object
    } else {
        unwrapping_key.object().clone()
    };
    // ok => unwrap
    unwrap_key_block(object_key_block, &unwrapping_key_object)?;
    Ok(())
}

/// What an unwrap decrypts, which decides whether the server KEK exemption applies.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum UnwrapPurpose {
    /// A stored object wrapped by the server: the server KEK is usable by every user.
    StoredObject,
    /// Data supplied by the caller: no exemption.
    CallerData,
}

impl UnwrapPurpose {
    const fn from_allow_server_kek(allow_server_kek: bool) -> Self {
        if allow_server_kek {
            Self::StoredObject
        } else {
            Self::CallerData
        }
    }
}

/// Check `user` may unwrap with the HSM key `unwrapping_key_uid` and return the key to
/// decrypt with (a public key UID is stripped of its `_pk` suffix).
///
/// Unwrapping decrypts with the HSM key: it requires the same explicit `Decrypt` grant (or HSM
/// ownership) as a direct KMIP Decrypt, except for the server KEK on stored objects.
pub(crate) async fn authorize_oracle_unwrap(
    kms: &KMS,
    user: &UserId,
    unwrapping_key_uid: &str,
    purpose: UnwrapPurpose,
) -> KResult<String> {
    let allow_server_kek = purpose == UnwrapPurpose::StoredObject;
    let oracle_key_uid = unwrapping_key_uid
        .strip_suffix(SYSTEM_TAG_PUBLIC_KEY)
        .unwrap_or(unwrapping_key_uid);
    if !is_exempt_server_kek(kms, allow_server_kek, unwrapping_key_uid)
        && !kms
            .is_user_authorized_with_get_wildcard(oracle_key_uid, user, KmipOperation::Decrypt)
            .await?
    {
        return Err(KmsError::Unauthorized(format!(
            "The user {user} does not have the permission to unwrap with the key \
             {oracle_key_uid}"
        )));
    }
    Ok(oracle_key_uid.to_owned())
}

/// Unwrap a key block with the authorized HSM key `unwrapping_key_uid` (see
/// [`authorize_oracle_unwrap`]) using the crypto oracle registered for `prefix`.
async fn unwrap_using_crypto_oracle(
    object_key_block: &mut KeyBlock,
    kms: &KMS,
    unwrapping_key_uid: &str,
    prefix: &str,
) -> KResult<()> {
    // fetch the key wrapping data
    let key_wrapping_data = object_key_block.key_wrapping_data.as_ref().ok_or_else(|| {
        KmsError::InvalidRequest("unwrap_key: key wrapping data is missing".to_owned())
    })?;

    // recover the wrapped key
    let Some(KeyValue::ByteString(wrapped_key)) = object_key_block.key_value.as_ref() else {
        kms_bail!("unable to unwrap key: key value is not a byte string")
    };

    // decrypt the wrapped key
    let params = key_wrapping_data
        .encryption_key_information
        .as_ref()
        .and_then(|e| e.cryptographic_parameters.as_ref());
    // CKM_RSA_AES_KEY_WRAP (RSA, padding None): `c ‖ wk`, see `wrap_using_crypto_oracle`
    let hybrid = params.filter(|p| {
        p.cryptographic_algorithm == Some(CryptographicAlgorithm::RSA)
            && p.padding_method == Some(PaddingMethod::None)
    });
    // ECDH wrapping selects no HSM algorithm: `requested_hsm_algorithm` would refuse it
    let requested = if is_ecdh_kek(params) {
        None
    } else {
        requested_hsm_algorithm(params)?
    };
    let lock = kms.crypto_oracles.read().await;
    let crypto_oracle = lock.get(prefix).ok_or_else(|| {
        KmsError::InvalidRequest(format!("Encrypt: unknown crypto oracle prefix: {prefix}"))
    })?;
    // The server KEK unwraps stored objects through the oracle: exempt, and no extra HSM call.
    if !is_stored_object_kek(kms, unwrapping_key_uid) {
        refuse_distribution_kek(crypto_oracle.as_ref(), unwrapping_key_uid).await?;
    }
    let (wrapped_key, wk) = if hybrid.is_some() {
        let bits = crypto_oracle
            .get_key_metadata(unwrapping_key_uid)
            .await?
            .ok_or_else(|| {
                KmsError::InvalidRequest(format!("unwrap: HSM key {unwrapping_key_uid} not found"))
            })?
            .key_length_in_bits;
        wrapped_key.split_at_checked(bits / 8).ok_or_else(|| {
            KmsError::InvalidRequest("unwrap: CKM_RSA_AES_KEY_WRAP ciphertext too short".to_owned())
        })?
    } else {
        (wrapped_key.as_slice(), [].as_slice())
    };
    let plaintext: KResult<_> = if is_ecdh_kek(params) {
        // `e_pk ‖ wk`: the HSM re-derives the wrapping value, which comes back only wrapped
        // under an ECDH key
        ecdh_kek_unwrap(kms, crypto_oracle.as_ref(), unwrapping_key_uid, wrapped_key).await
    } else {
        match crypto_oracle
            .decrypt(unwrapping_key_uid, wrapped_key, requested.clone(), None)
            .await
        {
            Ok(plaintext) => Ok(plaintext),
            Err(e) if requested.is_some() => {
                // GCM tags, the KW/KWP integrity check and OAEP all fail closed on the wrong mode.
                warn!(
                    "unwrap: declared {requested:?} failed for key wrapped by \
                     {unwrapping_key_uid} ({e}); retrying with the HSM default for objects \
                     wrapped before HSM wrapping honoured the requested mode"
                );
                crypto_oracle
                    .decrypt(unwrapping_key_uid, wrapped_key, None, None)
                    .await
                    .map_err(|_retry_error| e.into())
            }
            Err(e) => Err(e.into()),
        }
    };
    if let Some(metrics) = &kms.metrics {
        let runtime = kms.hsm_runtime();
        let model = crate::core::uid_utils::hsm_model_from_prefix(&runtime.instances, prefix);
        metrics.record_hsm_operation("Unwrap", model, outcome_label(&plaintext));
    }
    let plaintext = plaintext?;
    let plaintext = if hybrid.is_some() {
        rfc5649_unwrap(wk, &plaintext)?
    } else {
        plaintext
    };

    // decode the unwrapped key
    let key_value = decode_unwrapped_key(
        key_wrapping_data.get_encoding(),
        object_key_block.key_format_type,
        plaintext,
    )?;

    // update the key block with the unwrapped key
    object_key_block.key_value = Some(key_value);
    object_key_block.key_wrapping_data = None;

    Ok(())
}
