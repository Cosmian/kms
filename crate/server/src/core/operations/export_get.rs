use std::{collections::HashSet, sync::Arc};

use cosmian_kms_server_database::reexport::{
    cosmian_kmip::{
        KmipError, SensitiveBytes,
        kmip_0::kmip_types::{
            CertificateType, CryptographicUsageMask, ErrorReason, KeyWrapType, ProtocolVersion,
            State,
        },
        kmip_2_1::{
            KmipOperation,
            kmip_attributes::Attributes,
            kmip_data_structures::{KeyBlock, KeyMaterial, KeyValue, KeyWrappingSpecification},
            kmip_objects::{Certificate, Object, ObjectType, PrivateKey},
            kmip_operations::{Export, ExportResponse},
            kmip_types::{
                CryptographicAlgorithm, EncodingOption, KeyCompressionType, KeyFormatType,
                LinkType, UniqueIdentifier,
            },
        },
    },
    cosmian_kms_crypto::{
        crypto::pqc::{pqc_private_key_pkcs8_to_raw, pqc_public_key_spki_to_raw},
        openssl::{
            kmip_certificate_to_openssl, kmip_private_key_to_openssl, kmip_public_key_to_openssl,
            openssl_private_key_to_kmip, openssl_public_key_to_kmip,
        },
    },
    cosmian_kms_interfaces::{AtomicOperation, ObjectWithMetadata},
};
use cosmian_logger::{debug, info, trace, warn};
#[cfg(feature = "non-fips")]
use openssl::{hash::MessageDigest, nid::Nid};
use openssl::{
    pkcs7::Pkcs7,
    pkcs12::Pkcs12Builder,
    pkey::{Id, PKey, Private, Public},
    stack::Stack,
    x509::X509,
};
use zeroize::Zeroizing;

use super::{attributes::collect_attributes, import::keep_supplied_ec_algorithm, pgp_ops};
use crate::{
    core::{
        KMS,
        certificate::{
            linked_id_str, retrieve_certificate_for_private_key,
            retrieve_private_key_for_certificate,
        },
        retrieve_object_utils::{ensure_tsa_key_is_not_exported, retrieve_object_for_operation},
        uid_utils::{ObjectHandle, from_request},
        wrapping::{ensure_wrapping_method_supported, wrap_object, wrap_sensitive_hsm_key},
    },
    error::KmsError,
    kms_bail,
    middlewares::UserId,
    result::{KResult, KResultHelper},
};

/// A sensitive HSM symmetric key requested with a wrapping specification leaves the HSM only
/// through `C_WrapKey` (see `wrap_sensitive_hsm_key`), not through a read of its value: under a
/// KMS RSA public key held in the HSM as a trusted copy, or under an HSM key of the same slot.
/// Only secret keys: PKCS#11 OAEP and AES-KW/KWP wrap secret keys, and exporting HSM private keys
/// is not offered.
fn is_hsm_side_wrap(
    owm: &ObjectWithMetadata,
    key_wrapping_specification: &Option<KeyWrappingSpecification>,
) -> bool {
    ObjectHandle::from(owm.id()).is_hsm()
        && owm.attributes().sensitive == Some(true)
        && owm.object().object_type() == ObjectType::SymmetricKey
        && key_wrapping_specification.is_some()
}

/// Validate that the object may be exported/retrieved given its Sensitive,
/// Extractable, and `NeverExtractable` attributes.
///
/// Per KMIP 1.4 §3.48 / 2.1 §4.54 (Sensitive): sensitive objects cannot leave in plaintext.
/// Per KMIP 1.4 §3.50 / 2.1 §4.23 (Extractable): non-extractable keys cannot be exported
/// in any form (plaintext or encrypted).
pub(crate) fn check_extractable_and_sensitive(
    owm: &ObjectWithMetadata,
    key_wrapping_specification: &Option<KeyWrappingSpecification>,
    is_pkcs12: bool,
) -> KResult<()> {
    // Extractable=false or NeverExtractable=true (defensive latch check) forbids export completely.
    if owm.attributes().extractable == Some(false)
        || owm.attributes().never_extractable == Some(true)
    {
        return Err(KmsError::Kmip21Error(
            ErrorReason::Not_Extractable,
            "DENIED".to_owned(),
        ));
    }

    // Sensitive objects cannot be returned without wrapping.
    // For PKCS#12 export, the password is recovered from the key wrapping spec's
    // encryption_key_information. A dummy wrapping spec with no password would yield
    // an empty password and return sensitive key material unprotected.
    // The export path never wraps PGP keys or Opaque Objects, so a wrapping specification does
    // not protect them.
    let unwrappable = matches!(
        owm.object().object_type(),
        ObjectType::PGPKey | ObjectType::OpaqueObject
    );
    let is_wrapped = if is_pkcs12 {
        key_wrapping_specification
            .as_ref()
            .and_then(|kws| kws.encryption_key_information.as_ref())
            .is_some_and(|eki| !eki.unique_identifier.to_string().is_empty())
    } else {
        key_wrapping_specification.is_some() && !unwrappable
    };

    // A sensitive HSM key is never readable by the KMS (the HSM refuses CKA_VALUE and the object
    // is an empty stub): it leaves the HSM only through `wrap_sensitive_hsm_key`
    // (C_WrapKey), handled in `export_get` after the state checks.
    let is_hsm = ObjectHandle::from(owm.id()).is_hsm();
    let trusted_wrap = !is_pkcs12 && is_hsm_side_wrap(owm, key_wrapping_specification);
    if owm.attributes().sensitive == Some(true) && !trusted_wrap && (!is_wrapped || is_hsm) {
        return Err(KmsError::Kmip21Error(
            ErrorReason::Sensitive,
            "DENIED".to_owned(),
        ));
    }

    // Refuse rather than silently return plaintext when wrapping was requested.
    if unwrappable && key_wrapping_specification.is_some() {
        return Err(KmsError::Kmip21Error(
            ErrorReason::Key_Wrap_Type_Not_Supported,
            format!(
                "export: key wrapping is not supported for objects of type {}",
                owm.object().object_type()
            ),
        ));
    }

    Ok(())
}

/// An `hsm-bound` object (an HSM-derived key wrapped under a distribution KEK) leaves the KMS
/// only as stored: that wrapped file is the distribution artifact. Opening or re-wrapping it
/// would put its plaintext in KMS memory.
fn check_hsm_bound(owm: &ObjectWithMetadata, request: &Export, vendor_id: &str) -> KResult<()> {
    if owm.attributes().is_hsm_bound(vendor_id)
        && (request.key_wrapping_specification.is_some()
            || request.key_wrap_type == Some(KeyWrapType::NotWrapped))
    {
        return Err(KmsError::NotSupported(format!(
            "object {} is hsm-bound: it cannot be exported unwrapped or re-wrapped, only as \
             stored; it can only be unwrapped inside an HSM (Import with an hsm:: unique \
             identifier)",
            owm.id()
        )));
    }
    Ok(())
}

/// The `hsm-bound` marker is client-settable on Import/Register/Create, so it exempts an object
/// from the extractable check only when the object is stored wrapped under a distribution KEK,
/// which no KMS path can open. Fails closed: an unreadable KEK template means no exemption.
async fn is_distribution_artifact(kms: &KMS, owm: &ObjectWithMetadata) -> bool {
    if !owm.attributes().is_hsm_bound(kms.vendor_id()) {
        return false;
    }
    let Some(kek_uid) = owm.object().wrapping_key_uid() else {
        return false;
    };
    let ObjectHandle::Hsm { prefix, .. } = ObjectHandle::from(kek_uid.as_str()) else {
        return false;
    };
    let oracles = kms.crypto_oracles.read().await;
    match oracles.get(prefix) {
        Some(oracle) => oracle
            .is_distribution_kek(&kek_uid)
            .await
            .unwrap_or_else(|e| {
                warn!("distribution KEK check on {kek_uid} failed: {e}");
                false
            }),
        None => false,
    }
}

/// Export an object
///
/// This function is used by the KMIP Export and Get operations
pub(crate) async fn export_get_with_protocol_version(
    kms: &KMS,
    request: impl Into<Export>,
    operation_type: KmipOperation,
    user: &UserId,
    protocol_version: Option<ProtocolVersion>,
) -> KResult<ExportResponse> {
    let strip_kmip2_0_rotate = matches!(
        protocol_version,
        Some(ProtocolVersion {
            protocol_version_major: 2,
            protocol_version_minor: 0,
        })
    );
    let request: Export = request.into();
    if request
        .key_compression_type
        .is_some_and(|compression| compression != KeyCompressionType::ECPublicKeyTypeUncompressed)
    {
        return Err(KmsError::Kmip21Error(
            ErrorReason::Key_Compression_Type_Not_Supported,
            "Key Compression Type is not supported".to_owned(),
        ));
    }

    // before any path that could return the object as stored and ignore the specification
    if let Some(kws) = &request.key_wrapping_specification {
        ensure_wrapping_method_supported(kws)?;
    }
    let object_handle = from_request(request.unique_identifier.as_ref(), "Export")?;
    let owm = Box::pin(retrieve_object_for_operation(
        object_handle,
        operation_type,
        kms,
        user,
    ))
    .await?;
    let mut owm = Arc::unwrap_or_clone(owm);

    // Log basic object metadata before any processing
    trace!(target: "kmip", "retrieved object uid={} type={:?} state={:?} key_fmt={:?}",
        owm.id(), owm.object().object_type(), owm.state(), owm.object().key_block().ok().map(|kb| kb.key_format_type));
    check_hsm_bound(&owm, &request, kms.vendor_id())?;
    // An `hsm-bound` key is Sensitive and not Extractable (its plaintext never leaves the HSM), yet
    // its stored, KEK-wrapped file is the distribution artifact: `check_hsm_bound` restricted the
    // request to that file.
    if !is_distribution_artifact(kms, &owm).await {
        check_extractable_and_sensitive(&owm, &request.key_wrapping_specification, false)?;
    }

    let object_type = owm.object().object_type();
    let export = operation_type == KmipOperation::Export;

    // KMIP 2.1 §6.1.18: Export of a Destroyed object succeeds but returns no key material (handled
    // per object type below). Get of a Destroyed object fails with Object_Destroyed
    // (BL-M-8-21 expects ResultReason=ObjectDestroyed, message DENIED).
    if !export && matches!(owm.state(), State::Destroyed | State::Destroyed_Compromised) {
        return Err(KmsError::Kmip21Error(
            ErrorReason::Object_Destroyed,
            "DENIED".to_owned(),
        ));
    }

    // KMIP 2.1 §6.1.18: the Export response carries "All of the object's Attributes": the set
    // Get Attributes reports (derived Digest, Short Unique Identifier, Sensitive/Extractable
    // defaults, ...), as it stood before this request served the object (Fresh).
    let export_attributes = if export {
        let mut collected = Box::pin(collect_attributes(kms, &owm, Vec::new())).await?;
        // Get Attributes leaves the tags out unless asked for; Export has always carried them
        // (the client's `--allow-revoked` export and TTLV export/import round-trip rely on it).
        let tags = kms.database.retrieve_tags(owm.id()).await?;
        collected.set_tags(kms.vendor_id(), tags)?;
        Some((owm.id().to_owned(), collected))
    } else {
        None
    };
    // The collected set describes the requested object; a PKCS#12 export of a certificate
    // returns its private key instead, with that key's attributes.
    let build_response = |uid: String, mut object: Object, attributes: Attributes| {
        let mut attrs = match export_attributes {
            Some((id, collected)) if id == uid => collected,
            _ => attributes,
        };
        if strip_kmip2_0_rotate {
            super::message::clear_kmip2_1_only_attributes(&mut attrs);
            super::message::clear_object_kv_kmip2_1_only_attributes(&mut object);
        }
        ExportResponse {
            object_type: object.object_type(),
            attributes: attrs,
            unique_identifier: UniqueIdentifier::TextString(uid),
            object,
        }
    };

    // A sensitive HSM key leaves the HSM only through C_WrapKey (under the HSM copy of a KMS
    // public key or an HSM key of the same slot); the state checks above apply as for any other key
    if let ObjectHandle::Hsm { prefix, .. } = ObjectHandle::from(owm.id())
        && is_hsm_side_wrap(&owm, &request.key_wrapping_specification)
        && let Some(kws) = &request.key_wrapping_specification
    {
        let object = Box::pin(wrap_sensitive_hsm_key(
            kms,
            user,
            owm.id(),
            prefix,
            owm.attributes(),
            kws,
        ))
        .await?;
        let (uid, _, attributes) = owm.into_parts();
        return Ok(build_response(uid, object, attributes));
    }

    // KMIP 2.1 §4.27-§4.28: an object registered without its Key Value (Key Value Present
    // false) is returned as registered; there is no key material to convert or wrap.
    if owm
        .object()
        .key_block()
        .is_ok_and(|key_block| key_block.key_value.is_none())
    {
        if request.key_format_type.is_some() || request.key_wrapping_specification.is_some() {
            return Err(KmsError::Kmip21Error(
                ErrorReason::Key_Value_Not_Present,
                "the object was registered without its Key Value".to_owned(),
            ));
        }
        let (uid, object, attributes) = owm.into_parts();
        return Ok(build_response(uid, object, attributes));
    }

    // Snapshot the original DB-form object before any response-oriented processing.
    // Notice `owm` returned by `retrieve_object_for_operation` may have already been
    // auto-unwrapped if `default_unwrap_types` is configured, so we fetch the raw DB form
    // (from database / cache, which is an Arc peek) to guarantee that any Fresh writeback
    // never accidentally persists an unwrapped plaintext key to storage (COSMIAN-2026-031 / COSMIAN-2026-015).
    let mut original_object: Option<Arc<ObjectWithMetadata>> = if owm.attributes().fresh
        != Some(false)
        && matches!(
            object_type,
            ObjectType::PrivateKey | ObjectType::SymmetricKey
        ) {
        kms.database.retrieve_object_arc(owm.id()).await?
    } else {
        None
    };
    // export based on the Object type
    match object_type {
        ObjectType::PrivateKey => {
            Box::pin(post_process_private_key(
                kms,
                operation_type,
                user,
                &request,
                &mut owm,
                strip_kmip2_0_rotate,
            ))
            .await?;
            // KMIP Fresh semantics: once the private key material has been returned unwrapped,
            // Fresh should flip to false. Persist this so a subsequent GetAttributes shows false
            // (BL-M-13-21 step 5).
            if owm.attributes().fresh == Some(true)
                && let Ok(kb) = owm.object().key_block()
                && kb.key_wrapping_data.is_none()
            {
                persist_fresh_false(kms, user, &mut owm, original_object.take()).await?;
            }
        }
        ObjectType::PublicKey => {
            // according to the KMIP specs the KeyMaterial is not returned if the object is destroyed
            if export
                && (owm.state() == State::Destroyed || owm.state() == State::Destroyed_Compromised)
            {
                let key_block = owm.object_mut().key_block_mut()?;
                key_block.key_value = Some(KeyValue::Structure {
                    key_material: KeyMaterial::ByteString(SensitiveBytes::default()),
                    attributes: None,
                });
                key_block.key_format_type = KeyFormatType::Opaque;
            } else {
                Box::pin(process_public_key(
                    &mut owm,
                    &request.key_format_type,
                    &request.key_wrap_type,
                    &request.key_wrapping_specification,
                    kms,
                    user,
                    strip_kmip2_0_rotate,
                ))
                .await?;
            }
        }
        ObjectType::SymmetricKey => {
            // according to the KMIP specs the KeyMaterial is not returned if the object is destroyed
            if export
                && (owm.state() == State::Destroyed || owm.state() == State::Destroyed_Compromised)
            {
                let key_block = owm.object_mut().key_block_mut()?;
                key_block.key_value = Some(KeyValue::Structure {
                    key_material: KeyMaterial::ByteString(SensitiveBytes::default()),
                    attributes: None,
                });
                key_block.key_format_type = KeyFormatType::Opaque;
            } else {
                trace!(target: "kmip", "processing symmetric key uid={} state={:?} requested_format={:?}", owm.id(), owm.state(), request.key_format_type);
                Box::pin(process_symmetric_key(
                    &mut owm,
                    &request.key_format_type,
                    &request.key_wrap_type,
                    &request.key_wrapping_specification,
                    kms,
                    user,
                    strip_kmip2_0_rotate,
                ))
                .await?;
                trace!(target: "kmip", "post-process symmetric key uid={} final_format={:?}", owm.id(), owm.object().key_block().ok().map(|kb| kb.key_format_type));

                // KMIP Fresh semantics for symmetric keys: once the key material has been
                // returned unwrapped, Fresh should flip to false and be persisted so that
                // subsequent GetAttributes reflects it (e.g., TL-M-3-14 request[0] then request[2]).
                // Note: Get responses may omit Attributes, so key-block inner attributes may be absent.
                if owm.attributes().fresh != Some(false) {
                    let key_returned_unwrapped = request
                        .key_wrap_type
                        .is_none_or(|kwt| kwt == KeyWrapType::NotWrapped)
                        && request.key_wrapping_specification.is_none();
                    if key_returned_unwrapped {
                        persist_fresh_false(kms, user, &mut owm, original_object.take()).await?;
                    }
                }
            }
        }
        ObjectType::Certificate => {
            if let Some(key_format_type) = &request.key_format_type {
                let is_pkcs12 =
                    *key_format_type == KeyFormatType::PKCS12 || is_legacy_pkcs12(*key_format_type);
                if is_pkcs12 {
                    // retrieve the private key
                    owm = retrieve_private_key_for_certificate(
                        object_handle,
                        operation_type,
                        kms,
                        user,
                    )
                    .await?;
                    check_extractable_and_sensitive(
                        &owm,
                        &request.key_wrapping_specification,
                        true,
                    )?;
                    Box::pin(post_process_private_key(
                        kms,
                        operation_type,
                        user,
                        &Export {
                            unique_identifier: Some(UniqueIdentifier::TextString(
                                owm.id().to_owned(),
                            )),
                            key_format_type: Some(*key_format_type),
                            key_wrap_type: Some(KeyWrapType::NotWrapped),
                            key_compression_type: request.key_compression_type,
                            key_wrapping_specification: request.key_wrapping_specification.clone(),
                        },
                        &mut owm,
                        strip_kmip2_0_rotate,
                    ))
                    .await?;
                } else if *key_format_type == KeyFormatType::PKCS7 {
                    owm = Box::pin(post_process_pkcs7(kms, operation_type, user, owm)).await?;
                }

                let is_wrong_format = *key_format_type != KeyFormatType::X509
                    && *key_format_type != KeyFormatType::PKCS7
                    && *key_format_type != KeyFormatType::PKCS12
                    && !is_legacy_pkcs12(*key_format_type);
                if is_wrong_format {
                    return Err(KmsError::Kmip21Error(
                        ErrorReason::Key_Format_Type_Not_Supported,
                        format!(
                            "export: unsupported Key Format Type for a certificate: {key_format_type:?}"
                        ),
                    ));
                }
            }
        }
        ObjectType::SecretData => {
            // according to the KMIP specs the KeyMaterial is not returned if the object is destroyed
            if export
                && (owm.state() == State::Destroyed || owm.state() == State::Destroyed_Compromised)
            {
                let key_block = owm.object_mut().key_block_mut()?;
                key_block.key_value = Some(KeyValue::Structure {
                    key_material: KeyMaterial::ByteString(SensitiveBytes::default()),
                    attributes: None,
                });
                key_block.key_format_type = KeyFormatType::Opaque;
            } else {
                Box::pin(process_secret_data(
                    &mut owm,
                    &request.key_format_type,
                    &request.key_wrap_type,
                    &request.key_wrapping_specification,
                    kms,
                    user,
                    strip_kmip2_0_rotate,
                ))
                .await?;
            }
        }
        ObjectType::PGPKey => {
            Box::pin(unwrap_if_requested(
                &mut owm,
                &request.key_wrap_type,
                kms,
                user,
                ObjectType::PGPKey,
            ))
            .await?;
            pgp_ops::pgp_export_convert(&mut owm, request.key_format_type)?;
        }
        ObjectType::OpaqueObject => {
            // Opaque Objects are returned as-is. KMIP does not define alternate export formats
            // for this type; no wrapping/unwrapping semantics apply.
        }
        ObjectType::SplitKey => {
            // Shares are stored wrapped by the server KEK: honour `NotWrapped` like other keys.
            Box::pin(unwrap_if_requested(
                &mut owm,
                &request.key_wrap_type,
                kms,
                user,
                ObjectType::SplitKey,
            ))
            .await?;
            // KMIP 2.1 §4.55: a Sensitive share leaves only wrapped, like a symmetric key
            if let Some(kws) = &request.key_wrapping_specification {
                if owm.object().is_wrapped() {
                    let unwrapped =
                        Box::pin(kms.get_unwrapped(owm.id(), owm.object(), user)).await?;
                    set_unwrapped_object(&mut owm, unwrapped);
                }
                wrap_export_object(owm.object_mut(), kws, kms, user, strip_kmip2_0_rotate).await?;
            }
        }
        ObjectType::CertificateRequest => {
            kms_bail!(
                "export: unsupported object type: {:?}",
                owm.object().object_type()
            )
        }
    }

    info!(
        uid = owm.id(),
        user = user.as_str(),
        "Exported object of type: {}",
        owm.object().object_type()
    );

    let state = owm.state();
    let (uid, mut object, attributes) = owm.into_parts();
    if let Ok(key_block_attributes) = object.attributes_mut() {
        refresh_lifecycle_attributes(key_block_attributes, &attributes, state);
    }
    Ok(build_response(uid, object, attributes))
}

/// Replace the object by its unwrapped form, with its lifecycle attributes refreshed first: a
/// re-wrap encodes the whole Key Value (`TTLVEncoding`), so it must not carry the values the
/// object was stored wrapped with.
fn set_unwrapped_object(owm: &mut ObjectWithMetadata, mut unwrapped: Object) {
    if let Ok(key_block_attributes) = unwrapped.attributes_mut() {
        refresh_lifecycle_attributes(key_block_attributes, owm.attributes(), owm.state());
    }
    owm.set_object(unwrapped);
}

/// Overwrite the lifecycle attributes the server maintains (State, and the dates and reason set
/// by Activate and Revoke) in the returned key block with the object's current ones: a key
/// block stored wrapped (e.g. under the server KEK) still carries the values it was wrapped with.
fn refresh_lifecycle_attributes(key_block: &mut Attributes, current: &Attributes, state: State) {
    key_block.state = Some(state);
    key_block.activation_date = current.activation_date.or(key_block.activation_date);
    key_block.deactivation_date = current.deactivation_date.or(key_block.deactivation_date);
    key_block.compromise_date = current.compromise_date.or(key_block.compromise_date);
    key_block.compromise_occurrence_date = current
        .compromise_occurrence_date
        .or(key_block.compromise_occurrence_date);
    if current.revocation_reason.is_some() {
        key_block
            .revocation_reason
            .clone_from(&current.revocation_reason);
    }
}
/// Post-process a private key
///
/// Wrap `object` for a `Get` or `Export` response, clearing KMIP 2.1-only rotation
/// attributes first when serving KMIP 2.0 so wrapped `TTLVEncoding` blobs never leak them.
async fn wrap_export_object(
    object: &mut Object,
    key_wrapping_specification: &KeyWrappingSpecification,
    kms: &KMS,
    user: &UserId,
    strip_kmip2_0_rotate: bool,
) -> KResult<()> {
    if strip_kmip2_0_rotate {
        super::message::clear_object_kv_kmip2_1_only_attributes(object);
    }
    Box::pin(wrap_object(object, key_wrapping_specification, kms, user)).await
}

/// This function is used to export a private key
/// It will wrap or unwrap the key if necessary and convert it to the requested format.
async fn post_process_private_key(
    kms: &KMS,
    operation_type: KmipOperation,
    user: &UserId,
    request: &Export,
    owm: &mut ObjectWithMetadata,
    strip_kmip2_0_rotate: bool,
) -> Result<(), KmsError> {
    trace!(
        "export_get_private_key: {} for operation: {}",
        owm.id(),
        operation_type
    );
    // Both the plain and the PKCS#12 export of a private key come through here.
    ensure_tsa_key_is_not_exported(kms, owm).await?;
    // determine if the user wants a PKCS#12
    let is_pkcs12 = request
        .key_format_type
        .is_some_and(|kft| kft == KeyFormatType::PKCS12 || is_legacy_pkcs12(kft));
    if is_pkcs12 {
        check_extractable_and_sensitive(owm, &request.key_wrapping_specification, true)?;
    }
    // according to the KMIP specs the KeyMaterial is not returned if the object is destroyed
    trace!("post_process_private_key: operation type: {operation_type:?}");
    if (operation_type == KmipOperation::Export)
        && (owm.state() == State::Destroyed || owm.state() == State::Destroyed_Compromised)
    {
        let key_block = owm.object_mut().key_block_mut()?;
        let attributes = key_block.attributes().ok().cloned();
        key_block.key_value = Some(KeyValue::Structure {
            key_material: KeyMaterial::ByteString(SensitiveBytes::default()),
            attributes: attributes.map(Box::new),
        });
        key_block.key_format_type = KeyFormatType::Opaque;
    } else {
        Box::pin(post_process_active_private_key(
            owm,
            &request.key_format_type,
            &request.key_wrap_type,
            if is_pkcs12 {
                // the key wrapping specifications supplied are to encrypt the PKCS#12,
                // not the private key
                &None
            } else {
                &request.key_wrapping_specification
            },
            kms,
            user,
            strip_kmip2_0_rotate,
        ))
        .await?;
    }
    // in the case of a PKCS#12, the private key must be packaged with the certificate
    if is_pkcs12 {
        Box::pin(build_pkcs12_for_private_key(
            kms,
            operation_type,
            user,
            request,
            owm,
        ))
        .await?;
    }
    Ok(())
}

/// Post-process an active private key
///
/// This function is used to export a private key
/// It will wrap or unwrap the key if necessary and convert it to the requested format.
async fn post_process_active_private_key(
    object_with_metadata: &mut ObjectWithMetadata,
    key_format_type: &Option<KeyFormatType>,
    key_wrap_type: &Option<KeyWrapType>,
    key_wrapping_specification: &Option<KeyWrappingSpecification>,
    kms: &KMS,
    user: &UserId,
    strip_kmip2_0_rotate: bool,
) -> KResult<()> {
    trace!("key_format_type: {key_format_type:?}",);
    // First perform any necessary unwrapping to the expected type
    Box::pin(unwrap_if_requested(
        object_with_metadata,
        key_wrap_type,
        kms,
        user,
        ObjectType::PrivateKey,
    ))
    .await?;

    let owm_attributes = object_with_metadata.attributes().clone();

    // If the key is still wrapped, check constraints and optionally unwrap for re-wrapping.
    if object_with_metadata.object().is_wrapped() {
        if key_format_type.is_some() {
            kms_bail!(
                "export: unable to export a wrapped key with a requested Key Format Type. It must \
                 be the default"
            )
        }
        if key_wrapping_specification.is_none() {
            // No re-wrapping requested: export the key as-is (still wrapped)
            return Ok(());
        }
        // A re-wrapping specification is present (e.g. CSE key): unwrap the
        // current wrapping (KEK) first so the key can be re-wrapped below.
        let unwrapped = Box::pin(kms.get_unwrapped(
            object_with_metadata.id(),
            object_with_metadata.object(),
            user,
        ))
        .await?;
        set_unwrapped_object(object_with_metadata, unwrapped);
    }

    let object = object_with_metadata.object_mut();
    let key_block = object.key_block_mut()?;

    // Covercrypt keys cannot be post-processed, process them here
    if key_block.cryptographic_algorithm == Some(CryptographicAlgorithm::CoverCrypt) {
        return Box::pin(process_covercrypt_key(
            object,
            key_wrapping_specification,
            key_format_type,
            kms,
            user,
            strip_kmip2_0_rotate,
        ))
        .await;
    }

    // PQC keys are stored as PKCS#8 (ML-KEM, ML-DSA, SLH-DSA) or Raw
    // (hybrid KEMs) and do not support an OpenSSL round-trip.
    // PKCS#8 → Raw conversion is supported; return as-is otherwise.
    if is_pqc_algorithm(key_block.cryptographic_algorithm) {
        let stored_fmt = key_block.key_format_type;
        // Convert PKCS#8 → Raw when requested; any other format must be the stored one
        // (these keys have no OpenSSL round-trip)
        if let Some(requested) = key_format_type {
            if *requested == KeyFormatType::Raw && stored_fmt == KeyFormatType::PKCS8 {
                let key_bytes = key_block.key_bytes()?;
                let raw_bytes = pqc_private_key_pkcs8_to_raw(&key_bytes).map_err(|e| {
                    KmsError::CryptographicError(format!(
                        "export: failed to convert PQC private key from PKCS#8 to Raw: {e}"
                    ))
                })?;
                key_block.key_format_type = KeyFormatType::Raw;
                if let Some(KeyValue::Structure {
                    ref mut key_material,
                    ..
                }) = key_block.key_value
                {
                    *key_material = KeyMaterial::ByteString(raw_bytes.into());
                }
            } else if *requested != stored_fmt {
                kms_bail!(
                    "export: PQC key stored as {stored_fmt:?} cannot be converted to \
                     {requested:?}"
                )
            }
        }
        if let Some(kws) = key_wrapping_specification {
            let mut cloned = object_with_metadata.object().clone();
            wrap_export_object(&mut cloned, kws, kms, user, strip_kmip2_0_rotate).await?;
            *object_with_metadata.object_mut() = cloned;
        }
        return Ok(());
    }

    // Take the existing attributes from the Object and merge them with the object attributes
    let mut attributes = match key_block.attributes() {
        Ok(attrs) => {
            let mut attributes = attrs.clone();
            attributes.merge(&owm_attributes, false);
            attributes
        }
        Err(_) => {
            // if the attributes are not present, we use the existing attributes
            owm_attributes
        }
    };
    // The OpenSSL conversion below labels every EC key ECDH: keep the stored algorithm.
    let stored_algorithm = attributes
        .cryptographic_algorithm
        .or(key_block.cryptographic_algorithm);
    // Strip WrappingKeyLink: it belongs to the server-side metadata (tracking the stored
    // wrapping relationship), not to the exported key material. Without this, a key that
    // was imported-as-wrapped and later exported-with-unwrap would carry a stale
    // WrappingKeyLink in its embedded key_value.attributes.
    attributes.remove_link(LinkType::WrappingKeyLink);

    // Special-case TransparentDSAPrivateKey: we do not need (nor want) an OpenSSL round-trip
    // if the caller either requested no specific format OR explicitly requested the same
    // TransparentDSAPrivateKey format. This preserves the original key material as registered
    // or created (test vectors BL-M-13-21 style) and avoids unsupported conversions.
    let is_transparent_dsa = matches!(
        object.key_block(),
        Ok(KeyBlock {
            key_format_type: KeyFormatType::TransparentDSAPrivateKey,
            ..
        })
    );
    let requesting_same_transparent = matches!(
        key_format_type,
        Some(KeyFormatType::TransparentDSAPrivateKey) | None
    );
    if is_transparent_dsa && requesting_same_transparent {
        // Still honor wrapping if specified
        if let Some(kws) = key_wrapping_specification {
            if !matches!(
                key_format_type,
                None | Some(KeyFormatType::TransparentDSAPrivateKey)
            ) {
                kms_bail!("export: incompatible key format request for TransparentDSAPrivateKey")
            }
            // Wrap the existing object in-place
            Box::pin(unwrap_if_requested(
                object_with_metadata,
                key_wrap_type,
                kms,
                user,
                ObjectType::PrivateKey,
            ))
            .await?; // ensure unwrapped first
            let mut cloned = object_with_metadata.object().clone();
            wrap_export_object(&mut cloned, kws, kms, user, strip_kmip2_0_rotate).await?;
            *object_with_metadata.object_mut() = cloned;
        } else {
            // Just ensure unwrapped if requested (normal path); no format conversion applied
            Box::pin(unwrap_if_requested(
                object_with_metadata,
                key_wrap_type,
                kms,
                user,
                ObjectType::PrivateKey,
            ))
            .await?;
        }
        return Ok(());
    }
    // If it's a TransparentDSAPrivateKey and a different format was requested, return NotSupported explicitly.
    if is_transparent_dsa && !requesting_same_transparent {
        return Err(KmsError::Kmip21Error(
            ErrorReason::Operation_Not_Supported,
            "DSA format conversion not supported".to_owned(),
        ));
    }

    // parse the key to an openssl object for all other private key formats
    let openssl_key = kmip_private_key_to_openssl(object)
        .context("export: unable to parse the private key to openssl")?;

    // Sanity check: verify RSA private key integrity if it's an RSA key
    if openssl_key.id() == openssl::pkey::Id::RSA {
        openssl_key
            .rsa()
            .context("export: failed to extract RSA key for validation")?
            .check_key()
            .context("export: RSA private key validation failed - key is mathematically invalid")?;
    }

    if let Some(key_wrapping_specification) = key_wrapping_specification {
        // The Key Format Type designates the format of the key before it is wrapped
        // (KMIP 2.1 §6.1.19: wrapped keys may be returned in any supported format)
        // An RSA key wrapped without a requested format is wrapped as PKCS#8 / SPKI, which is
        // what deployed clients (e.g. the AWS and Azure BYOK imports) expect.
        let wrapped_format = key_format_type.or_else(|| {
            (openssl_key.id() == openssl::pkey::Id::RSA).then_some(KeyFormatType::PKCS8)
        });
        let mut object = private_key_object(
            &openssl_key,
            wrapped_format,
            attributes.cryptographic_usage_mask,
        )?;

        // Merge the correct cryptographic attributes in the attributes if present
        if let Ok(obj_attrs) = object.attributes() {
            attributes.merge(obj_attrs, true);
        }

        // Get the key block
        let key_block = object.key_block_mut()?;
        keep_supplied_ec_algorithm(
            openssl_key.id(),
            stored_algorithm,
            key_block,
            &mut attributes,
        );
        // add the attributes back; handle missing attribute container gracefully
        match key_block.key_value.as_mut() {
            Some(KeyValue::Structure {
                attributes: attrs, ..
            }) => {
                *attrs = Some(Box::new(attributes.clone()));
            }
            Some(KeyValue::ByteString(bytes)) => {
                // Preserve existing key material and create a structured KeyValue with attributes
                let km = KeyMaterial::ByteString(bytes.clone());
                key_block.key_value = Some(KeyValue::Structure {
                    key_material: km,
                    attributes: Some(Box::new(attributes.clone())),
                });
            }
            None => {
                // No key value present: create an empty structure with attributes
                key_block.key_value = Some(KeyValue::Structure {
                    key_material: KeyMaterial::ByteString(SensitiveBytes::default()),
                    attributes: Some(Box::new(attributes.clone())),
                });
            }
        }

        // wrap the key
        wrap_export_object(
            &mut object,
            key_wrapping_specification,
            kms,
            user,
            strip_kmip2_0_rotate,
        )
        .await?;
        // reassign the wrapped key
        object_with_metadata.set_object(object);
        return Ok(());
    }

    // No wrapping requested: export the private key to the requested format
    object_with_metadata.set_object(private_key_object(
        &openssl_key,
        *key_format_type,
        attributes.cryptographic_usage_mask,
    )?);
    // Get the key block
    let key_block = object_with_metadata.object_mut().key_block_mut()?;

    // Merge the correct cryptographic attributes in the attributes
    if let Ok(key_block_attributes) = key_block.attributes() {
        attributes.merge(key_block_attributes, true);
    }
    keep_supplied_ec_algorithm(
        openssl_key.id(),
        stored_algorithm,
        key_block,
        &mut attributes,
    );

    // add the attributes back; handle missing attribute container gracefully
    match key_block.key_value.as_mut() {
        Some(KeyValue::Structure {
            attributes: attrs, ..
        }) => {
            *attrs = Some(Box::new(attributes.clone()));
        }
        Some(KeyValue::ByteString(bytes)) => {
            let km = KeyMaterial::ByteString(bytes.clone());
            key_block.key_value = Some(KeyValue::Structure {
                key_material: km,
                attributes: Some(Box::new(attributes.clone())),
            });
        }
        None => {
            key_block.key_value = Some(KeyValue::Structure {
                key_material: KeyMaterial::ByteString(SensitiveBytes::default()),
                attributes: Some(Box::new(attributes.clone())),
            });
        }
    }

    Ok(())
}

async fn process_public_key(
    object_with_metadata: &mut ObjectWithMetadata,
    key_format_type: &Option<KeyFormatType>,
    key_wrap_type: &Option<KeyWrapType>,
    key_wrapping_specification: &Option<KeyWrappingSpecification>,
    kms: &KMS,
    user: &UserId,
    strip_kmip2_0_rotate: bool,
) -> KResult<()> {
    // perform any necessary unwrapping
    Box::pin(unwrap_if_requested(
        object_with_metadata,
        key_wrap_type,
        kms,
        user,
        ObjectType::PublicKey,
    ))
    .await?;

    // make a copy of the existing attributes
    let owm_attributes = object_with_metadata.attributes().clone();
    {
        let key_block = object_with_metadata.object().key_block()?;

        // If the key is still wrapped, then the exported `KeyFormatType` must be the default (`None`)
        if key_block.key_wrapping_data.is_some() {
            if key_format_type.is_some() {
                kms_bail!(
                    "export: unable to export a wrapped key with a requested Key Format Type. It \
                     must be the default"
                )
            }
            // If the key is wrapped and the Key Format Type is the default (none), the key is exported as such
            return Ok(());
        }

        // process Covercrypt keys
        if key_block.cryptographic_algorithm == Some(CryptographicAlgorithm::CoverCrypt) {
            let object = object_with_metadata.object_mut();
            return Box::pin(process_covercrypt_key(
                object,
                key_wrapping_specification,
                key_format_type,
                kms,
                user,
                strip_kmip2_0_rotate,
            ))
            .await;
        }

        // PQC public keys: skip the OpenSSL round-trip, same rationale as private keys.
        if is_pqc_algorithm(key_block.cryptographic_algorithm) {
            let stored_fmt = key_block.key_format_type;
            // Convert SPKI (stored as PKCS8 format type) → Raw when requested; any other format
            // must be the stored one (these keys have no OpenSSL round-trip)
            if let Some(requested) = key_format_type {
                if *requested == KeyFormatType::Raw && stored_fmt == KeyFormatType::PKCS8 {
                    let key_bytes = key_block.key_bytes()?;
                    let raw_bytes = pqc_public_key_spki_to_raw(&key_bytes).map_err(|e| {
                        KmsError::CryptographicError(format!(
                            "export: failed to convert PQC public key from SPKI to Raw: {e}"
                        ))
                    })?;
                    // Drop immutable borrow, re-acquire mutably
                    let key_block_mut = object_with_metadata.object_mut().key_block_mut()?;
                    key_block_mut.key_format_type = KeyFormatType::Raw;
                    if let Some(KeyValue::Structure {
                        ref mut key_material,
                        ..
                    }) = key_block_mut.key_value
                    {
                        *key_material = KeyMaterial::ByteString(raw_bytes.into());
                    }
                } else if *requested == KeyFormatType::X509 && stored_fmt == KeyFormatType::PKCS8 {
                    let key_block_mut = object_with_metadata.object_mut().key_block_mut()?;
                    key_block_mut.key_format_type = KeyFormatType::X509;
                    if let Ok(attrs) = key_block_mut.attributes_mut() {
                        attrs.key_format_type = Some(KeyFormatType::X509);
                    }
                } else if *requested != stored_fmt {
                    kms_bail!(
                        "export: PQC key stored as {stored_fmt:?} cannot be converted to \
                         {requested:?}"
                    )
                }
            }
            if let Some(kws) = key_wrapping_specification {
                let mut cloned = object_with_metadata.object().clone();
                wrap_export_object(&mut cloned, kws, kms, user, strip_kmip2_0_rotate).await?;
                *object_with_metadata.object_mut() = cloned;
            }
            return Ok(());
        }
    }

    // Take the existing attributes from the Object and merge them with the object attributes
    let mut attributes = match object_with_metadata.object().key_block()?.attributes() {
        Ok(attrs) => {
            let mut attributes = attrs.clone();
            attributes.merge(&owm_attributes, false);
            attributes
        }
        Err(_) => {
            // if the attributes are not present, we use the existing attributes
            owm_attributes
        }
    };
    // Strip WrappingKeyLink from the exported public key attributes (same rationale as
    // post_process_active_private_key: server-side metadata, not part of exported material).
    attributes.remove_link(LinkType::WrappingKeyLink);
    // The OpenSSL conversion below labels every EC key ECDH: keep the stored algorithm.
    let stored_algorithm = attributes.cryptographic_algorithm.or(object_with_metadata
        .object()
        .key_block()?
        .cryptographic_algorithm);

    // parse the key to an openssl object
    let openssl_key = kmip_public_key_to_openssl(object_with_metadata.object())
        .context("export: unable to parse the private key to openssl")?;

    if let Some(key_wrapping_specification) = key_wrapping_specification {
        let no_encoding = key_wrapping_specification.get_encoding() == EncodingOption::NoEncoding;
        if no_encoding && *key_format_type == Some(KeyFormatType::TransparentDSAPublicKey) {
            return Err(KmsError::Kmip21Error(
                ErrorReason::Key_Format_Type_Not_Supported,
                "export: TransparentDSAPublicKey cannot be wrapped with NoEncoding".to_owned(),
            ));
        }
        // The Key Format Type designates the format of the key before it is wrapped.
        // An RSA key wrapped without a requested format is wrapped as PKCS#8 / SPKI, which is
        // what deployed clients (e.g. the AWS and Azure BYOK imports) expect. For NoEncoding,
        // a DSA or DH public key also defaults to PKCS#8 / SPKI because transparent structures cannot
        // be unwrapped without TTLV encoding.
        let wrapped_format = key_format_type.or_else(|| {
            (openssl_key.id() == Id::RSA
                || (matches!(openssl_key.id(), Id::DSA | Id::DH | Id::DHX) && no_encoding))
                .then_some(KeyFormatType::PKCS8)
        });
        let mut object = public_key_object(
            &openssl_key,
            wrapped_format,
            attributes.cryptographic_usage_mask,
        )?;
        // add the attributes back, keeping the converted format on embedded attributes
        let mut new_attributes = attributes;
        let key_block = object.key_block_mut()?;
        keep_supplied_ec_algorithm(
            openssl_key.id(),
            stored_algorithm,
            key_block,
            &mut new_attributes,
        );
        new_attributes.key_format_type = Some(key_block.key_format_type);
        if let Some(&mut KeyValue::Structure {
            ref mut attributes, ..
        }) = key_block.key_value.as_mut()
        {
            *attributes = Some(Box::new(new_attributes));
        }

        // wrap the key
        wrap_export_object(
            &mut object,
            key_wrapping_specification,
            kms,
            user,
            strip_kmip2_0_rotate,
        )
        .await?;
        // reassign the wrapped key
        *object_with_metadata.object_mut() = object;
        return Ok(());
    }

    // No wrapping requested: export the public key to the requested format
    object_with_metadata.set_object(public_key_object(
        &openssl_key,
        *key_format_type,
        attributes.cryptographic_usage_mask,
    )?);

    // Merge the correct cryptographic attributes in the attributes
    if let Ok(key_block_attributes) = object_with_metadata.object().attributes() {
        attributes.merge(key_block_attributes, true);
    }
    keep_supplied_ec_algorithm(
        openssl_key.id(),
        stored_algorithm,
        object_with_metadata.object_mut().key_block_mut()?,
        &mut attributes,
    );

    // set the attributes back
    if let Ok(attrs) = object_with_metadata
        .object_mut()
        .key_block_mut()?
        .attributes_mut()
    {
        *attrs = attributes;
    }

    Ok(())
}

/// Whether the format is the non-standard legacy PKCS#12 (non-FIPS builds only).
#[cfg(feature = "non-fips")]
const fn is_legacy_pkcs12(key_format_type: KeyFormatType) -> bool {
    matches!(key_format_type, KeyFormatType::Pkcs12Legacy)
}

/// The legacy PKCS#12 format does not exist in FIPS builds.
#[cfg(not(feature = "non-fips"))]
const fn is_legacy_pkcs12(_key_format_type: KeyFormatType) -> bool {
    false
}

/// Old PKCS#12 algorithms (RC2-40 / 3DES / SHA-1 MAC) read by legacy consumers.
#[cfg(feature = "non-fips")]
fn set_legacy_pkcs12_algorithms(pkcs12_builder: &mut Pkcs12Builder) {
    pkcs12_builder
        .cert_algorithm(Nid::PBE_WITHSHA1AND40BITRC2_CBC)
        .key_algorithm(Nid::PBE_WITHSHA1AND3_KEY_TRIPLEDES_CBC)
        .mac_md(MessageDigest::sha1());
}

/// Never called: `is_legacy_pkcs12` is always false in FIPS builds.
#[cfg(not(feature = "non-fips"))]
const fn set_legacy_pkcs12_algorithms(_pkcs12_builder: &mut Pkcs12Builder) {}

/// Whether `key_format_type` is the Transparent private key format of a DSA or DH key (non-FIPS).
#[cfg(feature = "non-fips")]
const fn is_ffc_transparent_private_format(id: Id, key_format_type: KeyFormatType) -> bool {
    matches!(
        (id, key_format_type),
        (Id::DSA, KeyFormatType::TransparentDSAPrivateKey)
            | (Id::DH | Id::DHX, KeyFormatType::TransparentDHPrivateKey)
    )
}

/// DSA and DH private keys cannot be exported to a Transparent format in FIPS builds.
#[cfg(not(feature = "non-fips"))]
const fn is_ffc_transparent_private_format(_id: Id, _key_format_type: KeyFormatType) -> bool {
    false
}

/// The private key in the requested Key Format Type, the default format when none is requested.
fn private_key_object(
    openssl_key: &PKey<Private>,
    key_format_type: Option<KeyFormatType>,
    cryptographic_usage_mask: Option<CryptographicUsageMask>,
) -> KResult<Object> {
    let Some(key_format_type) = key_format_type else {
        return openssl_private_key_to_kmip_default_format(openssl_key, cryptographic_usage_mask);
    };
    debug!("exporting private key with format: {:?}", key_format_type);
    let supported = matches!(
        key_format_type,
        KeyFormatType::PKCS1
            | KeyFormatType::PKCS8
            | KeyFormatType::TransparentECPrivateKey
            | KeyFormatType::TransparentRSAPrivateKey
            | KeyFormatType::ECPrivateKey
            | KeyFormatType::PKCS12
    ) || is_legacy_pkcs12(key_format_type)
        || is_ffc_transparent_private_format(openssl_key.id(), key_format_type);
    if !supported {
        return Err(KmsError::Kmip21Error(
            ErrorReason::Key_Format_Type_Not_Supported,
            format!("export: unsupported Key Format Type: {key_format_type:?} for a private key"),
        ));
    }
    Ok(openssl_private_key_to_kmip(
        openssl_key,
        key_format_type,
        cryptographic_usage_mask,
    )?)
}

/// The public key in the requested Key Format Type, the default format when none is requested.
fn public_key_object(
    openssl_key: &PKey<Public>,
    key_format_type: Option<KeyFormatType>,
    cryptographic_usage_mask: Option<CryptographicUsageMask>,
) -> KResult<Object> {
    let Some(key_format_type) = key_format_type else {
        return openssl_public_key_to_kmip_default_format(openssl_key, cryptographic_usage_mask);
    };
    // SPKI (`PKCS8` or `X509`) suits every key type; the other formats are type specific.
    let supported = matches!(key_format_type, KeyFormatType::PKCS8 | KeyFormatType::X509)
        || match openssl_key.id() {
            Id::RSA => matches!(
                key_format_type,
                KeyFormatType::PKCS1 | KeyFormatType::TransparentRSAPublicKey
            ),
            Id::EC | Id::ED25519 | Id::X25519 | Id::ED448 | Id::X448 => {
                key_format_type == KeyFormatType::TransparentECPublicKey
            }
            Id::DSA => key_format_type == KeyFormatType::TransparentDSAPublicKey,
            #[cfg(feature = "non-fips")]
            Id::DH | Id::DHX => key_format_type == KeyFormatType::TransparentDHPublicKey,
            _ => false,
        };
    if !supported {
        return Err(KmsError::Kmip21Error(
            ErrorReason::Key_Format_Type_Not_Supported,
            format!("export: unsupported Key Format Type: {key_format_type:?}"),
        ));
    }
    Ok(openssl_public_key_to_kmip(
        openssl_key,
        key_format_type,
        cryptographic_usage_mask,
    )?)
}

async fn unwrap_if_requested(
    object_with_metadata: &mut ObjectWithMetadata,
    key_wrap_type: &Option<KeyWrapType>,
    kms: &KMS,
    user: &UserId,

    object_type: ObjectType,
) -> Result<(), KmsError> {
    let mut key_wrap_type = *key_wrap_type;
    if key_wrap_type.is_none()
        && let Some(defaults) = &kms.params.default_unwrap_types
        && defaults.contains(&object_type)
        // An hsm-bound object can only be unwrapped inside an HSM: the default never applies.
        && !object_with_metadata.attributes().is_hsm_bound(kms.vendor_id())
    {
        key_wrap_type = Some(KeyWrapType::NotWrapped);
        debug!("Setting key_wrap_type to NotWrapped due to default_unwrap_types");
    }
    debug!("Key wrap type: {:?}", key_wrap_type);
    if let Some(key_wrap_type) = key_wrap_type
        && key_wrap_type == KeyWrapType::NotWrapped
    {
        let mut object = Box::pin(kms.get_unwrapped(
            object_with_metadata.id(),
            object_with_metadata.object(),
            user,
        ))
        .await?;
        // If we have lost attributes on the unwrapped object, we need to restore them
        if let Ok(key_block) = object.key_block_mut()
            && let Some(KeyValue::Structure { attributes, .. }) = key_block.key_value.as_mut()
            && attributes.is_none()
        {
            // if the attributes are None, we need to set them to the existing
            // attributes
            *attributes = Some(Box::new(object_with_metadata.attributes().clone()));
        }
        set_unwrapped_object(object_with_metadata, object);
    }
    Ok(())
}

async fn process_covercrypt_key(
    covercrypt_key: &mut Object,
    key_wrapping_specification: &Option<KeyWrappingSpecification>,
    key_format_type: &Option<KeyFormatType>,
    kms: &KMS,
    user: &UserId,
    strip_kmip2_0_rotate: bool,
) -> KResult<()> {
    // Wrapping is only available for KeyFormatType being the default (i.e. None)
    if let Some(key_wrapping_specification) = key_wrapping_specification {
        if key_format_type.is_some() {
            kms_bail!(
                "export: unable to wrap a Covercrypt key with a specified Key Format Type. It \
                 must be the default"
            )
        }
        // wrap the key
        wrap_export_object(
            covercrypt_key,
            key_wrapping_specification,
            kms,
            user,
            strip_kmip2_0_rotate,
        )
        .await?;
    }
    Ok(())
}

/// Returns `true` for algorithms whose keys have no OpenSSL representation and must skip the
/// OpenSSL round-trip on export: PQC (ML-KEM, ML-DSA, Hybrid KEM, SLH-DSA) and `ConfigurableKEM`.
const fn is_pqc_algorithm(algo: Option<CryptographicAlgorithm>) -> bool {
    matches!(
        algo,
        Some(
            CryptographicAlgorithm::MLKEM_512
                | CryptographicAlgorithm::MLKEM_768
                | CryptographicAlgorithm::MLKEM_1024
                | CryptographicAlgorithm::MLDSA_44
                | CryptographicAlgorithm::MLDSA_65
                | CryptographicAlgorithm::MLDSA_87
                | CryptographicAlgorithm::ConfigurableKEM
                | CryptographicAlgorithm::X25519MLKEM768
                | CryptographicAlgorithm::X448MLKEM1024
                | CryptographicAlgorithm::HSS_LMS
                | CryptographicAlgorithm::SLHDSA_SHA2_128s
                | CryptographicAlgorithm::SLHDSA_SHA2_128f
                | CryptographicAlgorithm::SLHDSA_SHA2_192s
                | CryptographicAlgorithm::SLHDSA_SHA2_192f
                | CryptographicAlgorithm::SLHDSA_SHA2_256s
                | CryptographicAlgorithm::SLHDSA_SHA2_256f
                | CryptographicAlgorithm::SLHDSA_SHAKE_128s
                | CryptographicAlgorithm::SLHDSA_SHAKE_128f
                | CryptographicAlgorithm::SLHDSA_SHAKE_192s
                | CryptographicAlgorithm::SLHDSA_SHAKE_192f
                | CryptographicAlgorithm::SLHDSA_SHAKE_256s
                | CryptographicAlgorithm::SLHDSA_SHAKE_256f
        )
    )
}

pub(super) fn openssl_private_key_to_kmip_default_format(
    key: &PKey<Private>,
    cryptographic_usage_mask: Option<CryptographicUsageMask>,
) -> KResult<Object> {
    let key_type_id = key.id();
    let object = match key_type_id {
        Id::RSA => {
            // The default for RSA is `PKCS#1`
            openssl_private_key_to_kmip(key, KeyFormatType::PKCS1, cryptographic_usage_mask)?
        }
        Id::EC | Id::ED25519 | Id::X448 | Id::X25519 => {
            // The default for EC is `TransparentECPrivateKey`
            openssl_private_key_to_kmip(
                key,
                KeyFormatType::TransparentECPrivateKey,
                cryptographic_usage_mask,
            )?
        }
        #[cfg(feature = "non-fips")]
        Id::DSA => openssl_private_key_to_kmip(
            key,
            KeyFormatType::TransparentDSAPrivateKey,
            cryptographic_usage_mask,
        )?,
        #[cfg(feature = "non-fips")]
        Id::DH | Id::DHX => openssl_private_key_to_kmip(
            key,
            KeyFormatType::TransparentDHPrivateKey,
            cryptographic_usage_mask,
        )?,
        x => kms_bail!("Private Keys of type: {x:?}, are not supported"),
    };
    Ok(object)
}

pub(super) fn openssl_public_key_to_kmip_default_format(
    key: &PKey<Public>,
    cryptographic_usage_mask: Option<CryptographicUsageMask>,
) -> KResult<Object> {
    let key_type_id = key.id();
    let object = match key_type_id {
        Id::RSA => {
            // The default for RSA is `PKCS#1`
            openssl_public_key_to_kmip(key, KeyFormatType::PKCS1, cryptographic_usage_mask)?
        }
        Id::EC | Id::ED25519 | Id::X448 | Id::X25519 => {
            // The default for EC is `TransparentECPublicKey`
            openssl_public_key_to_kmip(
                key,
                KeyFormatType::TransparentECPublicKey,
                cryptographic_usage_mask,
            )?
        }
        Id::DSA => openssl_public_key_to_kmip(
            key,
            KeyFormatType::TransparentDSAPublicKey,
            cryptographic_usage_mask,
        )?,
        #[cfg(feature = "non-fips")]
        Id::DH | Id::DHX => openssl_public_key_to_kmip(
            key,
            KeyFormatType::TransparentDHPublicKey,
            cryptographic_usage_mask,
        )?,
        x => {
            return Err(KmsError::Kmip21Error(
                ErrorReason::Key_Format_Type_Not_Supported,
                format!("Public Keys of type: {x:?}, are not supported"),
            ));
        }
    };
    Ok(object)
}

async fn process_symmetric_key(
    object_with_metadata: &mut ObjectWithMetadata,
    key_format_type: &Option<KeyFormatType>,
    key_wrap_type: &Option<KeyWrapType>,
    key_wrapping_specification: &Option<KeyWrappingSpecification>,
    kms: &KMS,
    user: &UserId,
    strip_kmip2_0_rotate: bool,
) -> KResult<()> {
    trace!(target: "kmip", "process_symmetric_key enter uid={} requested_format={:?} wrap_type={:?}",
        object_with_metadata.id(), key_format_type, key_wrap_type);

    // First check is any unwrapping needs to be done
    Box::pin(unwrap_if_requested(
        object_with_metadata,
        key_wrap_type,
        kms,
        user,
        ObjectType::SymmetricKey,
    ))
    .await?;

    // Capture id early to avoid borrow checker conflicts in trace statements
    let obj_id = object_with_metadata.id().to_owned();
    // let object = object_with_metadata.object_mut();
    // let key_block = object.key_block_mut()?;
    // Check whether the stored object is wrapped without taking a mutable borrow.
    let is_wrapped = object_with_metadata
        .object()
        .key_block()?
        .key_wrapping_data
        .is_some();

    // trace!(target: "kmip", "process_symmetric_key key_block initial format={:?} wrapped={} uid={}", key_block.key_format_type, key_block.key_wrapping_data.is_some(), obj_id);

    // If the key is still wrapped then historically we rejected any requested KeyFormatType.
    // Allow the client to request `Raw` but, in order to provide actual raw key bytes (so the
    // KEK can be used to wrap another object), attempt to obtain the unwrapped key from the
    // KMS before returning. If the request explicitly asks for other formats, keep rejecting
    // them for wrapped objects.
    if is_wrapped {
        if let Some(req_fmt) = key_format_type {
            if matches!(req_fmt, KeyFormatType::Raw) {
                // Try to unwrap the stored wrapped key so callers requesting Raw actually get the
                // underlying key bytes. This mirrors the behavior expected when the key must be
                // unwrapped to be used as a KEK to wrap another key.
                let mut unwrapped = Box::pin(kms.get_unwrapped(
                    object_with_metadata.id(),
                    object_with_metadata.object(),
                    user,
                ))
                .await?;

                // If the unwrapped object lost attributes in the KeyValue::Structure, restore
                // them from the object metadata so downstream attribute accessors succeed.
                if let Ok(kb) = unwrapped.key_block_mut()
                    && let Some(KeyValue::Structure {
                        attributes: attrs, ..
                    }) = kb.key_value.as_mut()
                    && attrs.is_none()
                {
                    *attrs = Some(Box::new(object_with_metadata.attributes().clone()));
                }

                // Replace the object with the unwrapped representation and continue processing
                // as an unwrapped symmetric key (so the normal export flow will return raw
                // key bytes).
                set_unwrapped_object(object_with_metadata, unwrapped);
            } else {
                return Err(KmsError::Kmip21Error(
                    ErrorReason::Key_Format_Type_Not_Supported,
                    "export: a wrapped symmetric key requires the default or Raw Key Format Type"
                        .to_owned(),
                ));
            }
        } else {
            // No specific KeyFormatType requested — export the wrapped object as registered
            return Ok(());
        }
    }

    // we have an unwrapped key, convert it to the pivotal format first,
    // which is getting the key bytes

    // Obtain mutable access to the (now guaranteed unwrapped) object and key block.
    let object = object_with_metadata.object_mut();
    let key_block = object.key_block_mut()?;

    // We have an unwrapped key, collect the key bytes and a copy of nested attributes.
    // Use take() since key_value is unconditionally overwritten below.
    let (key_bytes, mut nested_attrs) = if let Some(KeyValue::Structure {
        key_material,
        attributes,
    }) = key_block.key_value.take()
    {
        match key_material {
            KeyMaterial::ByteString(b) => (b, attributes),
            KeyMaterial::TransparentSymmetricKey { key } => (key, attributes),
            _ => kms_bail!("export: unsupported key material"),
        }
    } else {
        trace!(target: "kmip", "process_symmetric_key missing key_value structure uid={}", object_with_metadata.id());
        return Err(KmsError::Default(
            "process_symmetric_key: key value not found in key".to_owned(),
        ));
    };
    // Wrapping is only available for KeyFormatType being the default (i.e. None)
    if let Some(key_wrapping_specification) = key_wrapping_specification {
        if key_format_type.is_some() {
            return Err(KmsError::Kmip21Error(
                ErrorReason::Key_Format_Type_Not_Supported,
                "export: a wrapped symmetric key requires the default Key Format Type".to_owned(),
            ));
        }
        // generate a key block in the default format, which is Raw
        key_block.key_value = Some(KeyValue::Structure {
            key_material: KeyMaterial::ByteString(key_bytes),
            attributes: nested_attrs.clone(),
        });
        key_block.key_format_type = KeyFormatType::Raw;
        if let Some(inner) = nested_attrs.as_mut() {
            inner.key_format_type = Some(KeyFormatType::Raw);
        }
        // wrap the key
        wrap_export_object(
            object,
            key_wrapping_specification,
            kms,
            user,
            strip_kmip2_0_rotate,
        )
        .await?;
        return Ok(());
    }

    // The key  is not wrapped => export to desired format
    match key_format_type {
        Some(KeyFormatType::TransparentSymmetricKey) => {
            key_block.key_value = Some(KeyValue::Structure {
                key_material: KeyMaterial::TransparentSymmetricKey { key: key_bytes },
                attributes: nested_attrs.clone(),
            });
            key_block.key_format_type = KeyFormatType::TransparentSymmetricKey;
            trace!(target: "kmip", "process_symmetric_key set TransparentSymmetricKey uid={}", obj_id);
        }
        None | Some(KeyFormatType::Raw) => {
            key_block.key_value = Some(KeyValue::Structure {
                key_material: KeyMaterial::ByteString(key_bytes),
                attributes: nested_attrs.clone(),
            });
            key_block.key_format_type = KeyFormatType::Raw;
            if let Some(inner) = nested_attrs.as_mut() {
                inner.key_format_type = Some(KeyFormatType::Raw);
            }
            trace!(target: "kmip", "process_symmetric_key set Raw uid={}", obj_id);
        }
        _ => {
            return Err(KmsError::Kmip21Error(
                ErrorReason::Key_Format_Type_Not_Supported,
                format!(
                    "export: unsupported requested Key Format Type for a symmetric key: {key_format_type:?}"
                ),
            ));
        }
    }

    trace!(target: "kmip", "process_symmetric_key exit uid={} final_format={:?}", obj_id, key_block.key_format_type);

    Ok(())
}

async fn build_pkcs12_for_private_key(
    kms: &KMS,
    operation_type: KmipOperation,
    user: &UserId,

    request: &Export,
    private_key_owm: &mut ObjectWithMetadata,
) -> Result<(), KmsError> {
    trace!(
        "build_pkcs12_for_private_key: {} with format: {:?}",
        private_key_owm.id(),
        request.key_format_type
    );

    let mut cert_owm =
        retrieve_certificate_for_private_key(private_key_owm, operation_type, kms, user).await?;
    let certificate = kmip_certificate_to_openssl(cert_owm.object())?;

    trace!("building chain from leaf certificate:  {}", cert_owm.id());

    let mut chain: Stack<X509> = Stack::new()?;
    append_certificate_chain(&mut cert_owm, &mut chain, operation_type, kms, user).await?;

    // recover the password: the Key Wrapping Specification designates it, else the
    // PKCS#12 Password Link of the private key (KMIP 2.1 §6.1.19)
    let password_id = request
        .key_wrapping_specification
        .as_ref()
        .and_then(|kws| kws.encryption_key_information.as_ref())
        .map(|eki| eki.unique_identifier.to_string())
        .or_else(|| {
            private_key_owm
                .attributes()
                .get_link(LinkType::PKCS12PasswordLink)
                .map(|link| link.to_string())
        });
    let password = match password_id {
        Some(id) => resolve_pkcs12_password(kms, user, &id).await?,
        None => Zeroizing::new(String::new()),
    };
    // convert the Private Key to openssl
    trace!(
        "converting the private key {} to openssl pkey",
        private_key_owm.id()
    );
    let private_key = kmip_private_key_to_openssl(private_key_owm.object())
        .context("export: unable to parse the private key to openssl")?;

    // Create the PKCS12
    trace!("building the PKCS12");
    let mut pkcs12_builder = openssl::pkcs12::Pkcs12::builder();
    pkcs12_builder
        .pkey(&private_key)
        .cert(&certificate)
        .ca(chain);
    if request.key_format_type.is_some_and(is_legacy_pkcs12) {
        set_legacy_pkcs12_algorithms(&mut pkcs12_builder);
    }
    let pkcs12 = pkcs12_builder
        .build2(&password)
        .context("export: unable to build the PKCS12")?;

    // add the certificate to the private key
    private_key_owm.set_object(Object::PrivateKey(PrivateKey {
        key_block: KeyBlock {
            key_format_type: KeyFormatType::PKCS12,
            key_compression_type: None,
            key_value: Some(KeyValue::Structure {
                key_material: KeyMaterial::ByteString(pkcs12.to_der()?.into()),
                // attributes are added later
                attributes: None,
            }),
            cryptographic_algorithm: None,
            cryptographic_length: None,
            key_wrapping_data: None,
        },
    }));
    Ok(())
}

/// The password of a PKCS#12 container designated by `identifier`.
///
/// KMIP 2.1 §6.1.19: the container is protected by the Secret Data object designated by the
/// PKCS#12 Password Link; `Bad Password` (Table 'Result Reason') when that object is not an
/// Active Secret Data. An identifier that designates no accessible object is taken as the
/// literal password, the historical Cosmian convention.
pub(crate) async fn resolve_pkcs12_password(
    kms: &KMS,
    user: &UserId,
    identifier: &str,
) -> KResult<Zeroizing<String>> {
    let bad_password = |reason: &str| {
        KmsError::Kmip21Error(
            ErrorReason::Bad_Password,
            format!("PKCS#12 password object {identifier}: {reason}"),
        )
    };
    // `Uid`: a password is never a tag query nor an HSM identifier
    let owm = match retrieve_object_for_operation(
        ObjectHandle::Uid(identifier),
        KmipOperation::Get,
        kms,
        user,
    )
    .await
    {
        Ok(owm) => owm,
        Err(KmsError::Kmip21Error(ErrorReason::Object_Not_Found, _)) => {
            return Ok(Zeroizing::new(identifier.to_owned()));
        }
        Err(e) => return Err(e),
    };
    let Object::SecretData(secret_data) = owm.object() else {
        return Err(bad_password("not a Secret Data object"));
    };
    if owm.effective_state() != State::Active {
        return Err(bad_password("not Active"));
    }
    let bytes = secret_data.key_block.key_bytes()?;
    String::from_utf8(bytes.to_vec())
        .map(Zeroizing::new)
        .map_err(|_e| bad_password("not a UTF-8 password"))
}

/// Upper bound for a certificate chain, including its leaf certificate.
const MAX_CERTIFICATE_CHAIN_CERTIFICATES: usize = 100;

/// Record the next certificate chain link and reject cyclic or oversized chains.
fn register_certificate_chain_parent(
    certificate_ids: &mut HashSet<String>,
    certificate_id: &str,
    parent_id: &str,
) -> KResult<bool> {
    if parent_id == certificate_id {
        return Ok(false);
    }
    if !certificate_ids.insert(parent_id.to_owned()) {
        return Err(KmsError::Kmip21Error(
            ErrorReason::Invalid_Field,
            "certificate chain contains a cycle".to_owned(),
        ));
    }
    if certificate_ids.len() > MAX_CERTIFICATE_CHAIN_CERTIFICATES {
        return Err(KmsError::Kmip21Error(
            ErrorReason::Invalid_Field,
            format!("certificate chain exceeds {MAX_CERTIFICATE_CHAIN_CERTIFICATES} certificates"),
        ));
    }
    Ok(true)
}

/// Retrieve each parent certificate once, rejecting cyclic and oversized chains.
async fn append_certificate_chain(
    certificate: &mut ObjectWithMetadata,
    chain: &mut Stack<X509>,
    operation_type: KmipOperation,
    kms: &KMS,
    user: &UserId,
) -> KResult<()> {
    let mut certificate_ids = HashSet::from([certificate.id().to_owned()]);
    while let Some(parent_id) = certificate.attributes().get_link(LinkType::CertificateLink) {
        let parent_id = linked_id_str(&parent_id);
        if !register_certificate_chain_parent(
            &mut certificate_ids,
            certificate.id(),
            parent_id.as_ref(),
        )? {
            break;
        }
        trace!("certificate parent id is: {parent_id}");
        let parent_certificate = Box::pin(retrieve_object_for_operation(
            ObjectHandle::from(&*parent_id),
            operation_type,
            kms,
            user,
        ))
        .await?;
        *certificate = Arc::unwrap_or_clone(parent_certificate);
        chain.push(kmip_certificate_to_openssl(certificate.object())?)?;
    }
    Ok(())
}

async fn post_process_pkcs7(
    kms: &KMS,
    operation_type: KmipOperation,
    user: &UserId,
    owm: ObjectWithMetadata,
) -> KResult<ObjectWithMetadata> {
    // convert the cert to openssl
    let certificate = kmip_certificate_to_openssl(owm.object())
        .context("export: unable to parse the certificate to openssl")?;

    let mut cert_owm = owm.clone();

    let leaf_cert = certificate.clone();
    let public_key_id = cert_owm
        .attributes()
        .get_link(LinkType::PublicKeyLink)
        .ok_or_else(|| {
            KmipError::Default("No Public Key found in the leaf certificate".to_owned())
        })?;
    let public_key_id_str = linked_id_str(&public_key_id);
    let public_key_owm = Box::pin(retrieve_object_for_operation(
        ObjectHandle::from(&*public_key_id_str),
        operation_type,
        kms,
        user,
    ))
    .await?;
    let private_key_id = public_key_owm
        .attributes()
        .get_link(LinkType::PrivateKeyLink);
    if let Some(private_key_id) = private_key_id {
        let private_key_id_str = linked_id_str(&private_key_id);
        let private_key_owm = Box::pin(retrieve_object_for_operation(
            ObjectHandle::from(&*private_key_id_str),
            operation_type,
            kms,
            user,
        ))
        .await?;
        // The PKCS#7 is signed with the private key: not with the reserved TSA key
        ensure_tsa_key_is_not_exported(kms, &private_key_owm).await?;
        let private_key_object = if private_key_owm.object().is_wrapped() {
            Box::pin(kms.get_unwrapped(private_key_owm.id(), private_key_owm.object(), user))
                .await
                .context("export pkcs7: unable to unwrap the private key")?
        } else {
            private_key_owm.object().clone()
        };
        let pkey = kmip_private_key_to_openssl(&private_key_object)
            .context("export: unable to parse the private key to openssl")?;

        // Create the PKCS7 structure
        let mut chain: Stack<X509> = Stack::new()?;

        append_certificate_chain(&mut cert_owm, &mut chain, operation_type, kms, user).await?;

        // Build PKCS7
        let pkcs7 = Pkcs7::sign(
            &leaf_cert,
            &pkey,
            &chain,
            &[],
            openssl::pkcs7::Pkcs7Flags::empty(),
        )?;

        // Modify initial owm
        cert_owm.set_object(Object::Certificate(Certificate {
            certificate_type: CertificateType::PKCS7,
            certificate_value: pkcs7.to_der()?,
        }));
    }

    Ok(cert_owm)
}

async fn process_secret_data(
    object_with_metadata: &mut ObjectWithMetadata,
    key_format_type: &Option<KeyFormatType>,
    key_wrap_type: &Option<KeyWrapType>,
    key_wrapping_specification: &Option<KeyWrappingSpecification>,
    kms: &KMS,
    user: &UserId,
    strip_kmip2_0_rotate: bool,
) -> KResult<()> {
    // First check is any unwrapping needs to be done
    Box::pin(unwrap_if_requested(
        object_with_metadata,
        key_wrap_type,
        kms,
        user,
        ObjectType::SecretData,
    ))
    .await?;

    let object = object_with_metadata.object_mut();
    let key_block = object.key_block_mut()?;

    // If the key is still wrapped the export KeyFormatType must be the default (none)
    if key_block.key_wrapping_data.is_some() {
        if key_format_type.is_some() {
            return Err(KmsError::Kmip21Error(
                ErrorReason::Key_Format_Type_Not_Supported,
                "export: a wrapped secret data requires the default Key Format Type".to_owned(),
            ));
        }
        // The key is wrapped and as expected the requested Key Format Type is the default (none)
        // => The key is exported as such
        return Ok(());
    }

    // we have an unwrapped key, convert it to the pivotal format first,
    // which is getting the key bytes and a copy of nested attributes.
    // Use take() since key_value is unconditionally overwritten below.
    let (key_bytes, mut nested_attrs) = match key_block.key_value.take() {
        Some(KeyValue::Structure {
            key_material,
            attributes,
        }) => match key_material {
            KeyMaterial::ByteString(b) => (b, attributes),
            _ => kms_bail!("export: unsupported key material"),
        },
        _ => {
            return Err(KmsError::Default(
                "process_secret_data: key value not found in key".to_owned(),
            ));
        }
    };

    if let Some(key_wrapping_specification) = key_wrapping_specification {
        if key_format_type.is_some() {
            return Err(KmsError::Kmip21Error(
                ErrorReason::Key_Format_Type_Not_Supported,
                "export: a wrapped secret data requires the default Key Format Type".to_owned(),
            ));
        }
        // generate a key block in the default format, which is Raw
        key_block.key_value = Some(KeyValue::Structure {
            key_material: KeyMaterial::ByteString(key_bytes),
            attributes: nested_attrs.clone(),
        });
        key_block.key_format_type = KeyFormatType::Raw;
        if let Some(inner) = nested_attrs.as_mut() {
            inner.key_format_type = Some(KeyFormatType::Raw);
        }
        // wrap the key
        wrap_export_object(
            object,
            key_wrapping_specification,
            kms,
            user,
            strip_kmip2_0_rotate,
        )
        .await?;
        return Ok(());
    }

    // The key is not wrapped => export to desired format
    match key_format_type {
        // No explicit format requested: preserve the stored KeyFormatType (e.g., Opaque vs Raw)
        None => {
            // Ensure nested Attributes reflect the current KeyBlock format for consistency
            let current_fmt = key_block.key_format_type;
            if let Some(inner) = nested_attrs.as_mut() {
                inner.key_format_type = Some(current_fmt);
            }
            // Keep existing key_material as-is (already ByteString) and do not rewrite format
            key_block.key_value = Some(KeyValue::Structure {
                key_material: KeyMaterial::ByteString(key_bytes),
                attributes: nested_attrs.clone(),
            });
        }
        Some(KeyFormatType::Raw) => {
            key_block.key_value = Some(KeyValue::Structure {
                key_material: KeyMaterial::ByteString(key_bytes),
                attributes: nested_attrs.clone(),
            });
            key_block.key_format_type = KeyFormatType::Raw;
            if let Some(inner) = nested_attrs.as_mut() {
                inner.key_format_type = Some(KeyFormatType::Raw);
            }
        }
        // Support explicit Opaque for SecretData (SASED vectors expect Opaque to be retained)
        Some(KeyFormatType::Opaque) => {
            key_block.key_value = Some(KeyValue::Structure {
                key_material: KeyMaterial::ByteString(key_bytes),
                attributes: nested_attrs.clone(),
            });
            key_block.key_format_type = KeyFormatType::Opaque;
            if let Some(inner) = nested_attrs.as_mut() {
                inner.key_format_type = Some(KeyFormatType::Opaque);
            }
        }
        _ => {
            return Err(KmsError::Kmip21Error(
                ErrorReason::Key_Format_Type_Not_Supported,
                format!(
                    "export: unsupported requested Key Format Type for a secret data: {key_format_type:?}"
                ),
            ));
        }
    }
    Ok(())
}

/// Flip `Fresh = false` in storage and in-memory while preserving key wrapping (COSMIAN-2026-031).
/// Fails closed if the original DB object snapshot is missing to prevent persisting auto-unwrapped keys.
async fn persist_fresh_false(
    kms: &KMS,
    user: &UserId,
    owm: &mut ObjectWithMetadata,
    original_object: Option<Arc<ObjectWithMetadata>>,
) -> KResult<()> {
    let mut updated_attrs = owm.attributes().clone();
    updated_attrs.fresh = Some(false);
    let uid = owm.id().to_owned();

    // Fail closed: require original stored DB snapshot so unwrapped keys are never persisted.
    let original = original_object.ok_or_else(|| {
        KmsError::ServerError(format!(
            "Missing original DB snapshot for object {uid} during Fresh write-back"
        ))
    })?;
    let mut obj = original.object().clone();

    if let Ok(kb_mut) = obj.key_block_mut()
        && let Some(KeyValue::Structure { attributes, .. }) = kb_mut.key_value.as_mut()
        && let Some(inner) = attributes.as_mut()
    {
        inner.fresh = Some(false);
    }

    kms.database
        .atomic(
            user,
            &[AtomicOperation::UpdateObject((
                uid,
                obj,
                updated_attrs,
                None,
            ))],
        )
        .await?;

    let attrs_mut = owm.attributes_mut();
    attrs_mut.fresh = Some(false);
    if let Ok(kb_mut) = owm.object_mut().key_block_mut()
        && let Some(KeyValue::Structure { attributes, .. }) = kb_mut.key_value.as_mut()
        && let Some(inner) = attributes.as_mut()
    {
        inner.fresh = Some(false);
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use cosmian_kms_server_database::reexport::cosmian_kmip::{
        kmip_0::kmip_types::ErrorReason,
        kmip_2_1::{
            kmip_operations::Get,
            kmip_types::{KeyCompressionType, UniqueIdentifier},
        },
    };

    use super::register_certificate_chain_parent;
    use crate::{
        error::KmsError, middlewares::UserId, result::KResult, tests::test_utils::test_kms,
    };

    #[tokio::test]
    async fn rejects_requested_key_compression() -> KResult<()> {
        let kms = test_kms().await?;
        let Err(error) = kms
            .get(
                Get {
                    unique_identifier: Some(UniqueIdentifier::TextString("unused".to_owned())),
                    key_compression_type: Some(
                        KeyCompressionType::ECPublicKeyTypeX962CompressedPrime,
                    ),
                    ..Get::default()
                },
                &UserId::from("compression@example.com"),
            )
            .await
        else {
            return Err(KmsError::Default(
                "key compression request unexpectedly succeeded".to_owned(),
            ));
        };

        if !matches!(
            error,
            KmsError::Kmip21Error(ErrorReason::Key_Compression_Type_Not_Supported, _)
        ) {
            return Err(KmsError::Default(
                "key compression request returned the wrong KMIP error reason".to_owned(),
            ));
        }
        Ok(())
    }

    #[tokio::test]
    async fn accepts_uncompressed_key_compression() -> KResult<()> {
        let kms = test_kms().await?;
        let result = kms
            .get(
                Get {
                    unique_identifier: Some(UniqueIdentifier::TextString("unused".to_owned())),
                    key_compression_type: Some(KeyCompressionType::ECPublicKeyTypeUncompressed),
                    ..Get::default()
                },
                &UserId::from("compression@example.com"),
            )
            .await;
        if !matches!(
            result,
            Err(KmsError::Kmip21Error(ErrorReason::Object_Not_Found, _))
        ) {
            return Err(KmsError::Default(
                "uncompressed Key Compression Type was rejected before object lookup".to_owned(),
            ));
        }
        Ok(())
    }

    #[test]
    fn certificate_chain_cycle_is_rejected() -> KResult<()> {
        let mut certificate_ids = HashSet::from(["leaf".to_owned()]);
        if !register_certificate_chain_parent(&mut certificate_ids, "leaf", "issuer")? {
            return Err(KmsError::Default(
                "issuer link unexpectedly ended the certificate chain".to_owned(),
            ));
        }
        let cycle = register_certificate_chain_parent(&mut certificate_ids, "issuer", "leaf");
        if !matches!(
            cycle,
            Err(KmsError::Kmip21Error(ErrorReason::Invalid_Field, _))
        ) {
            return Err(KmsError::Default(
                "certificate chain cycle was not rejected".to_owned(),
            ));
        }
        if register_certificate_chain_parent(&mut certificate_ids, "issuer", "issuer")? {
            return Err(KmsError::Default(
                "self-signed certificate link did not end the chain".to_owned(),
            ));
        }
        Ok(())
    }

    /// KMIP 2.1 §6.1.19: the PKCS#12 password is the Active Secret Data designated by the link;
    /// an identifier that designates nothing is the literal password (historical convention).
    #[tokio::test]
    async fn pkcs12_password_is_the_linked_active_secret_data() -> KResult<()> {
        use cosmian_kms_server_database::reexport::cosmian_kmip::{
            SensitiveBytes,
            kmip_0::kmip_types::SecretDataType,
            kmip_2_1::{
                kmip_attributes::Attributes,
                kmip_data_structures::{KeyBlock, KeyMaterial, KeyValue},
                kmip_objects::{Object, ObjectType, SecretData},
                kmip_operations::{Activate, Register},
                kmip_types::KeyFormatType,
            },
        };

        use super::resolve_pkcs12_password;

        let kms = test_kms().await?;
        let user = UserId::from("pkcs12-password@example.com");
        if resolve_pkcs12_password(&kms, &user, "[literal")
            .await?
            .as_str()
            != "[literal"
        {
            return Err(KmsError::Default("literal password was altered".to_owned()));
        }

        let uid = kms
            .register(
                Register {
                    object_type: ObjectType::SecretData,
                    attributes: Attributes::default(),
                    object: Object::SecretData(SecretData {
                        secret_data_type: SecretDataType::Password,
                        key_block: KeyBlock {
                            key_format_type: KeyFormatType::Raw,
                            key_compression_type: None,
                            key_value: Some(KeyValue::Structure {
                                key_material: KeyMaterial::ByteString(SensitiveBytes::from(
                                    b"s3cret".to_vec(),
                                )),
                                attributes: None,
                            }),
                            cryptographic_algorithm: None,
                            cryptographic_length: None,
                            key_wrapping_data: None,
                        },
                    }),
                    protection_storage_masks: None,
                },
                &user,
            )
            .await?
            .unique_identifier
            .to_string();

        let pre_active = resolve_pkcs12_password(&kms, &user, &uid).await;
        if !matches!(
            pre_active,
            Err(KmsError::Kmip21Error(ErrorReason::Bad_Password, _))
        ) {
            return Err(KmsError::Default(
                "a Pre-Active Secret Data was accepted as PKCS#12 password".to_owned(),
            ));
        }

        kms.activate(
            Activate {
                unique_identifier: UniqueIdentifier::TextString(uid.clone()),
            },
            &user,
        )
        .await?;
        if resolve_pkcs12_password(&kms, &user, &uid).await?.as_str() != "s3cret" {
            return Err(KmsError::Default(
                "linked Secret Data was not used as the password".to_owned(),
            ));
        }
        Ok(())
    }

    /// KMIP 2.1 §6.1.19: a key registered in a format is returned in it, possibly wrapped: the
    /// Key Format Type is the format of the key before wrapping.
    #[tokio::test]
    async fn export_wraps_keys_in_the_requested_key_format() -> KResult<()> {
        use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::{
            extra::tagging::{EMPTY_TAGS, VENDOR_ID_COSMIAN},
            kmip_data_structures::KeyWrappingSpecification,
            kmip_operations::Export,
            kmip_types::{
                CryptographicAlgorithm, EncodingOption, EncryptionKeyInformation, KeyFormatType,
                RecommendedCurve, WrappingMethod,
            },
            requests::{EcKeyUsage, create_ec_key_pair_request, symmetric_key_create_request},
        };

        let kms = test_kms().await?;
        let user = UserId::from("wrap-format@example.com");
        let wrapping_key = kms
            .create(
                symmetric_key_create_request(
                    VENDOR_ID_COSMIAN,
                    None,
                    256,
                    CryptographicAlgorithm::AES,
                    EMPTY_TAGS,
                    false,
                    None,
                )?,
                &user,
            )
            .await?
            .unique_identifier;
        let pair = kms
            .create_key_pair(
                create_ec_key_pair_request(
                    VENDOR_ID_COSMIAN,
                    None,
                    EMPTY_TAGS,
                    RecommendedCurve::P256,
                    EcKeyUsage::SignAndKeyAgreement,
                    false,
                    None,
                )?,
                &user,
            )
            .await?;
        for uid in [
            pair.private_key_unique_identifier,
            pair.public_key_unique_identifier,
        ] {
            let exported = kms
                .export(
                    Export::new(
                        uid,
                        false,
                        Some(KeyWrappingSpecification {
                            wrapping_method: WrappingMethod::Encrypt,
                            encryption_key_information: Some(EncryptionKeyInformation {
                                unique_identifier: wrapping_key.clone(),
                                cryptographic_parameters: None,
                            }),
                            encoding_option: Some(EncodingOption::TTLVEncoding),
                            ..KeyWrappingSpecification::default()
                        }),
                        Some(KeyFormatType::PKCS8),
                    ),
                    &user,
                )
                .await?;
            let key_block = exported.object.key_block()?;
            if !exported.object.is_wrapped() || key_block.key_format_type != KeyFormatType::PKCS8 {
                return Err(KmsError::Default(format!(
                    "expected a wrapped PKCS#8 key, got {:?} wrapped={}",
                    key_block.key_format_type,
                    exported.object.is_wrapped()
                )));
            }
        }
        Ok(())
    }

    /// KMIP 2.1 §4.23 / §4.55: Sensitive and Extractable are independent. A key that is both
    /// leaves only wrapped; its plaintext export is refused with `Sensitive`.
    #[tokio::test]
    async fn sensitive_extractable_key_exports_wrapped_only() -> KResult<()> {
        use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::{
            extra::tagging::{EMPTY_TAGS, VENDOR_ID_COSMIAN},
            kmip_data_structures::KeyWrappingSpecification,
            kmip_operations::Export,
            kmip_types::{
                CryptographicAlgorithm, EncodingOption, EncryptionKeyInformation, WrappingMethod,
            },
            requests::symmetric_key_create_request,
        };

        let kms = test_kms().await?;
        let user = UserId::from("sensitive-extractable@example.com");
        let mut request = symmetric_key_create_request(
            VENDOR_ID_COSMIAN,
            None,
            256,
            CryptographicAlgorithm::AES,
            EMPTY_TAGS,
            false,
            None,
        )?;
        let wrapping_key = kms.create(request.clone(), &user).await?.unique_identifier;
        request.attributes.sensitive = Some(true);
        request.attributes.extractable = Some(true);
        let key = kms.create(request, &user).await?.unique_identifier;

        let plain = kms
            .export(Export::new(key.clone(), false, None, None), &user)
            .await;
        if !matches!(plain, Err(KmsError::Kmip21Error(ErrorReason::Sensitive, _))) {
            return Err(KmsError::Default(format!(
                "plaintext export of a sensitive key was not refused: {:?}",
                plain.map(|_| ())
            )));
        }

        let wrapped = kms
            .export(
                Export::new(
                    key,
                    false,
                    Some(KeyWrappingSpecification {
                        wrapping_method: WrappingMethod::Encrypt,
                        encryption_key_information: Some(EncryptionKeyInformation {
                            unique_identifier: wrapping_key,
                            cryptographic_parameters: None,
                        }),
                        encoding_option: Some(EncodingOption::TTLVEncoding),
                        ..KeyWrappingSpecification::default()
                    }),
                    None,
                ),
                &user,
            )
            .await?;
        if !wrapped.object.is_wrapped() {
            return Err(KmsError::Default(
                "sensitive + extractable key was exported unwrapped".to_owned(),
            ));
        }
        Ok(())
    }

    /// A P-256 key pair created for `usage`: (private key, public key).
    async fn create_p256_pair(
        kms: &crate::core::KMS,
        user: &UserId,
        usage: cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::requests::EcKeyUsage,
    ) -> KResult<(UniqueIdentifier, UniqueIdentifier)> {
        use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::{
            extra::tagging::{EMPTY_TAGS, VENDOR_ID_COSMIAN},
            kmip_types::RecommendedCurve,
            requests::create_ec_key_pair_request,
        };
        let pair = kms
            .create_key_pair(
                create_ec_key_pair_request(
                    VENDOR_ID_COSMIAN,
                    None,
                    EMPTY_TAGS,
                    RecommendedCurve::P256,
                    usage,
                    false,
                    None,
                )?,
                user,
            )
            .await?;
        Ok((
            pair.private_key_unique_identifier,
            pair.public_key_unique_identifier,
        ))
    }

    /// KMIP 2.1 §4.13: Get and Export return the stored Cryptographic Algorithm of an EC key
    /// (here ECDSA or EC, from Create Key Pair) in the Key Block and in its embedded attributes,
    /// in every Key Format Type (#1934).
    #[tokio::test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "Result-returning test asserts with assert!/assert_eq!"
    )]
    async fn get_and_export_return_the_stored_ec_algorithm() -> KResult<()> {
        use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::{
            kmip_operations::Export,
            kmip_types::{CryptographicAlgorithm, KeyFormatType},
            requests::EcKeyUsage,
        };
        let kms = test_kms().await?;
        let user = UserId::from("ec-get-algorithm@example.com");
        for (usage, algorithm) in [
            (EcKeyUsage::Sign, CryptographicAlgorithm::ECDSA),
            (EcKeyUsage::SignAndKeyAgreement, CryptographicAlgorithm::EC),
        ] {
            let (private, public) = create_p256_pair(&kms, &user, usage).await?;
            for (uid, formats) in [
                (
                    &private,
                    [
                        None,
                        Some(KeyFormatType::PKCS8),
                        Some(KeyFormatType::TransparentECPrivateKey),
                        Some(KeyFormatType::ECPrivateKey),
                    ],
                ),
                (
                    &public,
                    [
                        None,
                        Some(KeyFormatType::PKCS8),
                        Some(KeyFormatType::TransparentECPublicKey),
                        Some(KeyFormatType::X509),
                    ],
                ),
            ] {
                for format in formats {
                    let got = kms
                        .get(Get::new(uid.clone(), false, None, format), &user)
                        .await?
                        .object;
                    let exported = kms
                        .export(Export::new(uid.clone(), false, None, format), &user)
                        .await?
                        .object;
                    for object in [got, exported] {
                        let key_block = object.key_block()?;
                        assert_eq!(
                            key_block.cryptographic_algorithm,
                            Some(algorithm),
                            "{uid} {format:?}"
                        );
                        assert_eq!(
                            key_block.attributes()?.cryptographic_algorithm,
                            Some(algorithm),
                            "{uid} {format:?}"
                        );
                    }
                }
            }
        }
        Ok(())
    }

    /// An EC key wrapped on export carries its stored algorithm, and keeps it once unwrapped
    /// by an Import.
    #[tokio::test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "Result-returning test asserts with assert!/assert_eq!"
    )]
    async fn export_wrapped_ec_key_keeps_the_stored_algorithm() -> KResult<()> {
        use cosmian_kms_server_database::reexport::cosmian_kmip::{
            kmip_0::kmip_types::KeyWrapType,
            kmip_2_1::{
                extra::tagging::{EMPTY_TAGS, VENDOR_ID_COSMIAN},
                kmip_attributes::Attributes,
                kmip_data_structures::KeyWrappingSpecification,
                kmip_objects::ObjectType,
                kmip_operations::{Export, GetAttributes, Import},
                kmip_types::{
                    CryptographicAlgorithm, EncodingOption, EncryptionKeyInformation,
                    WrappingMethod,
                },
                requests::{EcKeyUsage, symmetric_key_create_request},
            },
        };
        let kms = test_kms().await?;
        let user = UserId::from("ec-wrap-algorithm@example.com");
        let wrapping_key = kms
            .create(
                symmetric_key_create_request(
                    VENDOR_ID_COSMIAN,
                    None,
                    256,
                    CryptographicAlgorithm::AES,
                    EMPTY_TAGS,
                    false,
                    None,
                )?,
                &user,
            )
            .await?
            .unique_identifier;
        let (private, public) = create_p256_pair(&kms, &user, EcKeyUsage::Sign).await?;
        for (uid, object_type) in [
            (private, ObjectType::PrivateKey),
            (public, ObjectType::PublicKey),
        ] {
            let exported = kms
                .export(
                    Export::new(
                        uid,
                        false,
                        Some(KeyWrappingSpecification {
                            wrapping_method: WrappingMethod::Encrypt,
                            encryption_key_information: Some(EncryptionKeyInformation {
                                unique_identifier: wrapping_key.clone(),
                                cryptographic_parameters: None,
                            }),
                            encoding_option: Some(EncodingOption::TTLVEncoding),
                            ..KeyWrappingSpecification::default()
                        }),
                        None,
                    ),
                    &user,
                )
                .await?
                .object;
            assert!(exported.is_wrapped());
            assert_eq!(
                exported.key_block()?.cryptographic_algorithm,
                Some(CryptographicAlgorithm::ECDSA)
            );
            let imported = kms
                .import(
                    Import {
                        unique_identifier: UniqueIdentifier::TextString(String::new()),
                        object_type,
                        replace_existing: None,
                        key_wrap_type: Some(KeyWrapType::NotWrapped),
                        attributes: Attributes::default(),
                        object: exported,
                    },
                    &user,
                )
                .await?
                .unique_identifier;
            let stored = kms
                .get_attributes(GetAttributes::from(imported.to_string()), &user)
                .await?
                .attributes;
            assert_eq!(
                stored.cryptographic_algorithm,
                Some(CryptographicAlgorithm::ECDSA)
            );
        }
        Ok(())
    }
}

#[cfg(all(test, feature = "non-fips"))]
#[expect(
    clippy::panic_in_result_fn,
    reason = "tests: a panic is the failure signal"
)]
mod pgp_export_tests {
    use cosmian_kms_server_database::reexport::cosmian_kmip::{
        kmip_0::kmip_types::ErrorReason,
        kmip_2_1::{
            kmip_attributes::Attributes,
            kmip_data_structures::KeyWrappingSpecification,
            kmip_objects::ObjectType,
            kmip_operations::{Create, Get},
            kmip_types::{
                CryptographicAlgorithm, EncryptionKeyInformation, UniqueIdentifier, WrappingMethod,
            },
        },
    };

    use crate::{
        error::KmsError, middlewares::UserId, result::KResult, tests::test_utils::test_kms,
    };

    fn get_request(uid: &str, key_wrapping_specification: Option<KeyWrappingSpecification>) -> Get {
        Get {
            unique_identifier: Some(UniqueIdentifier::TextString(uid.to_owned())),
            key_wrapping_specification,
            ..Default::default()
        }
    }

    /// A wrapping specification is not protection when the export path never wraps the object:
    /// a Sensitive PGP key must not leave in plaintext with a dummy wrapping specification.
    #[tokio::test]
    async fn test_sensitive_pgp_key_export_ignores_dummy_wrapping() -> KResult<()> {
        let kms = test_kms().await?;
        let owner = UserId::from("pgp_export_owner");
        let dummy_wrapping = KeyWrappingSpecification {
            wrapping_method: WrappingMethod::Encrypt,
            encryption_key_information: Some(EncryptionKeyInformation {
                unique_identifier: UniqueIdentifier::TextString("does-not-exist".to_owned()),
                cryptographic_parameters: None,
            }),
            ..KeyWrappingSpecification::default()
        };

        for sensitive in [true, false] {
            let create = Create {
                object_type: ObjectType::PGPKey,
                attributes: Attributes {
                    object_type: Some(ObjectType::PGPKey),
                    cryptographic_algorithm: Some(CryptographicAlgorithm::Ed25519),
                    sensitive: Some(sensitive),
                    ..Attributes::default()
                },
                protection_storage_masks: None,
            };
            let uid = kms
                .create(create, &owner)
                .await?
                .unique_identifier
                .to_string();

            let dummy_wrapped = kms
                .get(get_request(&uid, Some(dummy_wrapping.clone())), &owner)
                .await;
            let expected = if sensitive {
                ErrorReason::Sensitive
            } else {
                ErrorReason::Key_Wrap_Type_Not_Supported
            };
            assert!(
                matches!(&dummy_wrapped, Err(KmsError::Kmip21Error(reason, _)) if *reason == expected),
                "sensitive={sensitive}: {dummy_wrapped:?}"
            );

            let plain = kms.get(get_request(&uid, None), &owner).await;
            if sensitive {
                assert!(matches!(
                    plain,
                    Err(KmsError::Kmip21Error(ErrorReason::Sensitive, _))
                ));
            } else {
                plain?;
            }
        }
        Ok(())
    }
}
