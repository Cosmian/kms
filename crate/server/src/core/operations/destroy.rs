use std::collections::HashSet;

use async_recursion::async_recursion;
use cosmian_kms_access::events::EventType;
use cosmian_kms_server_database::reexport::{
    cosmian_kmip::{
        SensitiveBytes,
        kmip_0::kmip_types::{ErrorReason, State},
        kmip_2_1::{
            KmipOperation,
            kmip_attributes::Attributes,
            kmip_data_structures::{KeyMaterial, KeyValue},
            kmip_objects::{Object, ObjectType},
            kmip_operations::{Destroy, DestroyResponse},
            kmip_types::{KeyFormatType, LinkType, UniqueIdentifier},
        },
        time_normalize,
    },
    cosmian_kms_interfaces::{AtomicOperation, CryptoOracle, KeyType, ObjectWithMetadata},
};
use cosmian_logger::{debug, info, trace};

#[cfg(feature = "non-fips")]
use crate::core::cover_crypt::destroy_user_decryption_keys;
use crate::{
    core::{
        KMS,
        otel_metrics::outcome_label,
        uid_utils::{ObjectHandle, resolve_uids},
    },
    error::KmsError,
    kms_bail,
    middlewares::UserId,
    result::{KResult, KResultHelper},
};

/// Destroy a KMIP Object
pub(crate) async fn destroy_operation(
    kms: &KMS,
    mut request: Destroy,
    user: &UserId,
) -> KResult<DestroyResponse> {
    trace!("Destroy request");
    // there must be an identifier
    let unique_identifier = request
        .unique_identifier
        .take()
        .ok_or(KmsError::UnsupportedPlaceholder)?;
    let object_handle = ObjectHandle::try_from(&unique_identifier)?;

    // Issue #763: for HSM keys, validate the key type via a PKCS#11 roundtrip
    // before committing to destroy. This prevents accidentally destroying an AES
    // key with `rsa keys destroy` (or vice versa) when both share the same label.
    if let Some(expected_type) = &request.expected_object_type
        && let ObjectHandle::Hsm { prefix, .. } = object_handle
    {
        let oracles = kms.crypto_oracles.read().await;
        if let Some(oracle) = oracles.get(prefix) {
            guard_hsm_key_type(object_handle, expected_type, oracle.as_ref()).await?;
        }
    }

    recursively_destroy_object(
        &unique_identifier,
        request.remove,
        request.cascade,
        kms,
        user,
        HashSet::new(),
    )
    .await?;

    Ok(DestroyResponse { unique_identifier })
}

/// Refuse to destroy the HSM key `uid` while stored objects are wrapped by it: their wrapped
/// key material could never be opened again.
///
/// Looks across all owners (`find_all_wrapped_by`): an HSM key is administered by the HSM
/// admins, and a hidden dependant of another user is exactly what must not be lost. Objects
/// already destroyed hold no key material and do not count.
async fn refuse_destroying_wrapping_key(kms: &KMS, uid: &str) -> KResult<()> {
    let mut live = Vec::new();
    for dependant in kms.database.find_all_wrapped_by(uid).await? {
        if let Some(owm) = kms.database.retrieve_object(&dependant).await?
            && !matches!(
                owm.effective_state(),
                State::Destroyed | State::Destroyed_Compromised
            )
        {
            live.push(dependant);
        }
    }
    if let Some(first) = live.first() {
        return Err(KmsError::Kmip21Error(
            ErrorReason::Permission_Denied,
            format!(
                "key {uid} wraps {} object(s) (e.g. {first}): destroying it would make them \
                 unreadable",
                live.len()
            ),
        ));
    }
    Ok(())
}

/// This function is called recursively to destroy all the objects
/// that are linked to the object being destroyed
#[async_recursion(?Send)]
pub(crate) async fn recursively_destroy_object(
    unique_identifier: &UniqueIdentifier,
    remove: bool,
    cascade: bool,
    kms: &KMS,
    user: &UserId,
    // keys that should be skipped
    mut ids_to_skip: HashSet<String>,
) -> KResult<()> {
    trace!(
        "uid={} remove={} cascade={}",
        unique_identifier, remove, cascade
    );
    let handle = ObjectHandle::try_from(unique_identifier)?;
    // Tags match every object carrying them, e.g. both keys of a key pair: destroying the
    // private key cascades to the public key, which the loop then reaches already destroyed.
    let by_tags = matches!(handle, ObjectHandle::Tags(_));
    let uids = resolve_uids(handle, kms).await.context("Destroy")?;
    let op_start = std::time::Instant::now();

    let mut count = 0;
    let mut already_destroyed = None;
    for uid in uids {
        // If the object has a prefix (external object store),
        // destroy all the objects with this prefix
        if let ObjectHandle::Hsm {
            prefix: _prefix, ..
        } = ObjectHandle::from(&uid)
        {
            // HSM keys: only HSM admins can destroy — Destroy cannot be delegated
            if !kms.database.is_object_owned_by(&uid, user).await? {
                kms_bail!(KmsError::Unauthorized(format!(
                    "Only HSM admins can destroy HSM key `{uid}`"
                )));
            }
            refuse_destroying_wrapping_key(kms, &uid).await?;
            // Captured before the delete (a metadata read, no export): the object type and
            // tags are unreadable afterwards.
            let destroyed_event = kms
                .capture_event(EventType::Destroyed, &uid, user, &[])
                .await;
            kms.database.delete(&uid).await?;
            kms.publish_prepared(destroyed_event);
            count += 1;
            info!(uid = uid, user = user.as_str(), "Destroyed object");
            continue;
        }

        // Default database: retrieve the object
        let Some(mut owm) = kms.database.retrieve_object(&uid).await? else {
            continue;
        };

        // Check ownership/grants, including the CryptoOfficer ownership bypass.
        // `user_can_perform_operation` returns `true` for active COs on non-HSM objects.
        // On failure we `continue` (skip silently) rather than returning `Unauthorized`,
        // which means Destroy returns 200 with the object absent from the result — as
        // opposed to Revoke which returns an error. This is intentional KMIP batch
        // semantics: Destroy is best-effort on a set of UIDs.
        if !kms
            .user_can_perform_operation(&owm, user, &KmipOperation::Destroy)
            .await?
        {
            continue;
        }

        // KMIP 2.1 §6.1.15 / §4.57 (transitions 2, 7, 9): objects SHALL only be destroyed
        // in the Pre-Active, Deactivated or Compromised state.
        let effective_state = owm.effective_state();
        let object_type = owm.object().object_type();
        if matches!(
            effective_state,
            State::Destroyed | State::Destroyed_Compromised
        ) {
            let error = KmsError::Kmip21Error(
                ErrorReason::Object_Destroyed,
                format!("object {} has already been destroyed", owm.id()),
            );
            if !by_tags {
                return Err(error);
            }
            already_destroyed = Some(error);
            continue;
        }
        if object_type == ObjectType::CertificateRequest {
            continue;
        }
        trace!(
            "[destroy] uid={} type={:?} state={:?} remove={}",
            owm.id(),
            object_type,
            effective_state,
            remove
        );
        if effective_state == State::Active {
            return Err(KmsError::Kmip21Error(
                ErrorReason::Wrong_Key_Lifecycle_State,
                "DENIED".to_owned(),
            ));
        }
        // A rotation-retired Azure EKM key may still protect Azure data: it must be revoked
        // explicitly (after its Managed HSM reference is gone) before it can be destroyed.
        if effective_state == State::Deactivated
            && owm.attributes().revocation_reason.is_none()
            && kms.is_azure_ekm_key(owm.id()).await?
        {
            return Err(KmsError::Kmip21Error(
                ErrorReason::Permission_Denied,
                format!(
                    "Destroy: key {} is bound to Azure EKM; revoke it explicitly once no Azure \
                     data is wrapped under it",
                    owm.id()
                ),
            ));
        }

        // perform the chain of destroy operations depending on the type of object
        count += 1;
        let destroyed_event = kms.prepare_event(EventType::Destroyed, &owm, user).await;

        match object_type {
            ObjectType::SymmetricKey
            | ObjectType::PGPKey
            | ObjectType::Certificate
            | ObjectType::SecretData
            | ObjectType::OpaqueObject
            | ObjectType::SplitKey => {
                // destroy the key
                let id = owm.id().to_owned();
                let state = effective_state;
                destroy_core(
                    ObjectHandle::from(&id),
                    remove,
                    owm.object_mut(),
                    state,
                    kms,
                    user,
                )
                .await?;
            }
            ObjectType::PrivateKey => {
                // add this key to the ids to skip
                ids_to_skip.insert(owm.id().to_owned());
                // for Covercrypt, if that is a master secret key, destroy the user decryption keys
                if cascade {
                    destroy_user_keys_of_master_key(&owm, remove, kms, user, &ids_to_skip).await?;
                }
                // When cascading, destroy any linked public key
                if cascade
                    && let Some(public_key_id) = owm
                        .object()
                        .attributes()
                        .unwrap_or_else(|_| owm.attributes())
                        .get_link(LinkType::PublicKeyLink)
                        .map(|l| l.to_string())
                    && !ids_to_skip.contains(&public_key_id)
                {
                    match recursively_destroy_object(
                        &UniqueIdentifier::TextString(public_key_id),
                        remove,
                        cascade,
                        kms,
                        user,
                        ids_to_skip.clone(),
                    )
                    .await
                    {
                        // the linked key may already be destroyed
                        Err(KmsError::Kmip21Error(ErrorReason::Object_Destroyed, _)) => {}
                        other => other?,
                    }
                    kms.record_cascading_metrics("Destroy", op_start, user, "success");
                }

                // destroy the private key
                let id = owm.id().to_owned();
                let state = effective_state;
                destroy_core(
                    ObjectHandle::from(&id),
                    remove,
                    owm.object_mut(),
                    state,
                    kms,
                    user,
                )
                .await?;
            }
            ObjectType::PublicKey => {
                ids_to_skip.insert(owm.id().to_owned());
                // For CoverCrypt, if the linked private key is a master secret key, destroy the user decryption keys
                if cascade
                    && let Some(private_key_id) = owm
                        .object()
                        .attributes()
                        .unwrap_or_else(|_| owm.attributes())
                        .get_link(LinkType::PrivateKeyLink)
                        .map(|l| l.to_string())
                {
                    destroy_user_keys_of_linked_master_key(
                        &private_key_id,
                        remove,
                        kms,
                        user,
                        &ids_to_skip,
                    )
                    .await?;
                    // Try to destroy the linked private key, but don't fail if it's not allowed
                    // This allows destroying a PreActive public key even if its linked private key is Active
                    if !ids_to_skip.contains(&private_key_id) {
                        let private_key_id_clone = private_key_id.clone();
                        let result = recursively_destroy_object(
                            &UniqueIdentifier::TextString(private_key_id),
                            remove,
                            cascade,
                            kms,
                            user,
                            ids_to_skip.clone(),
                        )
                        .await;
                        if let Err(e) = &result {
                            // Log the error but continue with public key destruction
                            trace!(
                                "[destroy] Failed to destroy linked private key {}: {:?}. Continuing with public key destruction.",
                                private_key_id_clone, e
                            );
                        }
                        kms.record_cascading_metrics(
                            "Destroy",
                            op_start,
                            user,
                            outcome_label(&result),
                        );
                    }
                }
                // Destroy the public key
                let id = owm.id().to_owned();
                let state = effective_state;
                destroy_core(
                    ObjectHandle::from(&id),
                    remove,
                    owm.object_mut(),
                    state,
                    kms,
                    user,
                )
                .await?;
            }
            x @ ObjectType::CertificateRequest => kms_bail!(KmsError::NotSupported(format!(
                "destroy operation is not supported for object type {x:?}"
            ))),
        }

        kms.publish_prepared(destroyed_event);
        debug!(
            "Object type: {}, with unique identifier: {}, destroyed by user {}",
            owm.object().object_type(),
            owm.id(),
            user
        );
    }

    if count == 0 {
        // by tags: nothing left to destroy, but something was already destroyed
        if let Some(error) = already_destroyed {
            return Err(error);
        }
        return Err(KmsError::Kmip21Error(
            ErrorReason::Object_Not_Found,
            unique_identifier.to_string(),
        ));
    }

    Ok(())
}

/// Destroy the Covercrypt user decryption keys of a master secret key (always cascading).
#[cfg(feature = "non-fips")]
async fn destroy_user_keys_of_master_key(
    owm: &ObjectWithMetadata,
    remove: bool,
    kms: &KMS,
    user: &UserId,
    ids_to_skip: &HashSet<String>,
) -> KResult<()> {
    if owm.object().key_block()?.key_format_type == KeyFormatType::CoverCryptSecretKey {
        destroy_user_decryption_keys(owm.id(), remove, true, kms, user, ids_to_skip.clone())
            .await?;
    }
    Ok(())
}

/// Covercrypt is not available in FIPS mode: there are no user decryption keys.
#[cfg(not(feature = "non-fips"))]
fn destroy_user_keys_of_master_key(
    _owm: &ObjectWithMetadata,
    _remove: bool,
    _kms: &KMS,
    _user: &UserId,
    _ids_to_skip: &HashSet<String>,
) -> std::future::Ready<KResult<()>> {
    std::future::ready(Ok(()))
}

/// Like [`destroy_user_keys_of_master_key`], for the private key linked to a public key:
/// a missing private key or one that is not a Covercrypt master key is skipped; a read error fails.
#[cfg(feature = "non-fips")]
async fn destroy_user_keys_of_linked_master_key(
    private_key_id: &str,
    remove: bool,
    kms: &KMS,
    user: &UserId,
    ids_to_skip: &HashSet<String>,
) -> KResult<()> {
    if let Some(private_owm) = kms.database.retrieve_object(private_key_id).await?
        && let Ok(key_block) = private_owm.object().key_block()
        && key_block.key_format_type == KeyFormatType::CoverCryptSecretKey
    {
        destroy_user_decryption_keys(private_key_id, remove, true, kms, user, ids_to_skip.clone())
            .await?;
    }
    Ok(())
}

/// Covercrypt is not available in FIPS mode: there are no user decryption keys.
#[cfg(not(feature = "non-fips"))]
fn destroy_user_keys_of_linked_master_key(
    _private_key_id: &str,
    _remove: bool,
    _kms: &KMS,
    _user: &UserId,
    _ids_to_skip: &HashSet<String>,
) -> std::future::Ready<KResult<()>> {
    std::future::ready(Ok(()))
}

/// Destroy an Object, knowing the object and state
async fn destroy_core(
    handle: ObjectHandle<'_>,
    remove: bool,
    object: &mut Object,
    state: State,
    kms: &KMS,
    user: &UserId,
) -> KResult<()> {
    if remove {
        remove_from_database(handle, state, kms).await?;
    } else {
        update_as_destroyed(handle, object, state, kms, user).await?;
    }
    // The key schedules of open multi-part operations must not outlive the key.
    kms.multi_part.purge_key(handle.as_str());
    Ok(())
}

/// Remove an Object from the database
/// This is a Cosmian specific operation
async fn remove_from_database(handle: ObjectHandle<'_>, state: State, kms: &KMS) -> KResult<()> {
    if state == State::Active {
        return Err(KmsError::Kmip21Error(
            ErrorReason::Wrong_Key_Lifecycle_State,
            format!("Object with unique identifier: {handle} is active. It must be revoked first"),
        ));
    }
    kms.database.delete(handle.as_str()).await?;
    Ok(())
}

/// Destroy an Object, knowing the object and state
/// This is the standard KMIP Destroy operation
async fn update_as_destroyed(
    handle: ObjectHandle<'_>,
    object: &mut Object,
    state: State,
    kms: &KMS,
    user: &UserId,
) -> KResult<()> {
    // Active objects were rejected by the caller (KMIP 2.1 §6.1.15).
    let new_state = match state {
        State::Active | State::PreActive | State::Deactivated => State::Destroyed,
        State::Compromised => State::Destroyed_Compromised,
        State::Destroyed | State::Destroyed_Compromised => return Ok(()),
    };
    // KMIP 2.1 §4.20: the server sets the Destroy Date when the object is destroyed.
    let now = time_normalize()?;
    let mark_destroyed = |mut attributes: Attributes| {
        attributes.state = Some(new_state);
        attributes.destroy_date = Some(now);
        attributes
    };

    // The KMIP specs mandates that KeyMaterial be destroyed. For objects lacking a Key Block
    // (OpaqueObject) we instead zero the opaque_data_value. Certificates are handled by clearing
    // attributes to defaults.
    trace!(
        "[destroy-core] uid={handle} type={:?} pre-state={:?}",
        object.object_type(),
        state
    );
    let attributes = match object {
        Object::Certificate { .. } => {
            trace!("[destroy-core] certificate zeroization uid={handle}");
            // Keep only what revocation checking needs: RFC 5280 §3.3 requires a revoked
            // certificate to stay on its issuer's CRL until it expires, and CRL/OCSP find
            // it through the issuer `CertificateLink` and read the revocation details.
            // Wiping these made a revoked-then-destroyed certificate vanish from the CRL
            // and OCSP report it `unknown`.
            let previous = kms.database.retrieve_object(handle.as_str()).await?;
            mark_destroyed(previous.map_or_else(Attributes::default, |owm| {
                retained_certificate_attributes(owm.attributes())
            }))
        }
        Object::OpaqueObject(_) => {
            if let Object::OpaqueObject(inner) = object {
                trace!(
                    "[destroy-core] opaque object zeroization uid={handle} len={} ",
                    inner.opaque_data_value.len()
                );
                inner.opaque_data_value.clear();
            }
            // OpaqueObject has no embedded attributes; use default container
            mark_destroyed(Attributes::default())
        }
        _ => {
            // A key wrapped at rest (server KEK) exposes no embedded attributes: fall back to the
            // stored ones, otherwise the destroyed object loses its digest, dates, algorithm, ...
            let embedded = object.key_block()?.attributes().ok().cloned();
            let base = match embedded {
                Some(attributes) => attributes,
                None => kms
                    .database
                    .retrieve_object(handle.as_str())
                    .await?
                    .map_or_else(Attributes::default, |owm| owm.attributes().clone()),
            };
            let key_block = object.key_block_mut()?;
            let attributes = mark_destroyed(base);
            // Empty the Key Material
            key_block.key_format_type = KeyFormatType::Raw;
            key_block.key_value = Some(KeyValue::Structure {
                key_material: KeyMaterial::ByteString(SensitiveBytes::default()),
                attributes: Some(Box::new(attributes.clone())),
            });
            attributes
        }
    };

    // One transaction: the destroyed lifecycle event snapshots the zeroized payload.
    kms.database
        .atomic(
            user,
            &[
                AtomicOperation::UpdateObject((
                    handle.as_str().to_owned(),
                    object.clone(),
                    attributes,
                    None,
                )),
                AtomicOperation::UpdateState((handle.as_str().to_owned(), new_state)),
            ],
        )
        .await?;

    debug!("Object with unique identifier: {handle} destroyed");

    Ok(())
}

/// The subset of a certificate's attributes kept after Destroy: the issuer link
/// and the revocation details used by CRL generation and the OCSP responder.
fn retained_certificate_attributes(previous: &Attributes) -> Attributes {
    let mut retained = Attributes {
        object_type: Some(ObjectType::Certificate),
        revocation_reason: previous.revocation_reason.clone(),
        deactivation_date: previous.deactivation_date,
        compromise_date: previous.compromise_date,
        compromise_occurrence_date: previous.compromise_occurrence_date,
        ..Attributes::default()
    };
    if let Some(issuer) = previous.get_link(LinkType::CertificateLink) {
        retained.set_link(LinkType::CertificateLink, issuer);
    }
    retained
}

/// Issue #763 — Guard an HSM destroy against a key-type mismatch.
///
/// Performs a single PKCS#11 `get_key_type` call on the HSM oracle and checks
/// the result against `expected_type`.  If the types differ the destroy is
/// rejected before any key material is touched.
///
/// Errors from the PKCS#11 call itself are logged as a trace warning and do
/// **not** block the destroy; the subsequent `delete` will fail gracefully if
/// the key is unreachable.  A missing key (`Ok(None)`) is also allowed through
/// for the same reason.
async fn guard_hsm_key_type(
    handle: ObjectHandle<'_>,
    expected_type: &ObjectType,
    oracle: &dyn CryptoOracle,
) -> KResult<()> {
    match oracle.get_key_type(handle.as_str()).await {
        Ok(Some(actual_key_type)) => {
            let actual_object_type = match actual_key_type {
                KeyType::AesKey => ObjectType::SymmetricKey,
                KeyType::RsaPrivateKey | KeyType::EcPrivateKey => ObjectType::PrivateKey,
                KeyType::RsaPublicKey | KeyType::EcPublicKey => ObjectType::PublicKey,
                #[cfg(feature = "non-fips")]
                KeyType::HssPrivateKey => ObjectType::PrivateKey,
                #[cfg(feature = "non-fips")]
                KeyType::HssPublicKey => ObjectType::PublicKey,
            };
            if actual_object_type != *expected_type {
                return Err(KmsError::Kmip21Error(
                    ErrorReason::Invalid_Object_Type,
                    format!(
                        "HSM key type mismatch for '{handle}': PKCS#11 reports this key is \
                         {actual_object_type:?}, but the destroy command expected \
                         {expected_type:?}. Use the correct subcommand to destroy this key."
                    ),
                ));
            }
            Ok(())
        }
        Ok(None) => Ok(()), // key not found in HSM — let the delete handle it
        Err(e) => {
            trace!("HSM get_key_type probe for '{handle}' failed: {e}; proceeding with destroy");
            Ok(()) // don't block on PKCS#11 probe errors
        }
    }
}
