use std::{collections::HashSet, sync::Arc};

use cosmian_kms_server_database::{
    DbError,
    reexport::{
        cosmian_kmip::{
            kmip_0::kmip_types::ErrorReason,
            kmip_2_1::{
                KmipOperation,
                extra::tagging::VENDOR_ATTR_TAG,
                kmip_attributes::{Attribute, Attributes},
                kmip_operations::{DeleteAttribute, DeleteAttributeResponse},
                kmip_types::{
                    AttributeReference, LinkedObjectIdentifier, Tag, UniqueIdentifier,
                    VendorAttribute, VendorAttributeValue,
                },
            },
            time_normalize,
        },
        cosmian_kms_interfaces::AtomicOperation,
    },
};
use cosmian_logger::trace;

use super::policy::{
    apply_kmip_tag_edit, chacha20_iv_length_pin, check_chacha20_iv_length_unchanged, check_grant,
    check_read_only, check_tag_edit_permission, check_vendor_attribute,
    is_protected_attribute_edit, is_server_vendor_attribute, is_tag_vendor_attribute,
    parse_kmip_user_tags, read_only_error, remove_instances,
};
use crate::{
    core::{KMS, retrieve_object_utils::retrieve_object_for_operation, uid_utils::from_request},
    error::KmsError,
    middlewares::UserId,
    result::KResult,
};

pub(crate) async fn delete_attribute(
    kms: &KMS,
    request: DeleteAttribute,
    user: &UserId,
) -> KResult<DeleteAttributeResponse> {
    trace!("DeleteAttribute request");

    // there must be an identifier
    let object_handle = from_request(request.unique_identifier.as_ref(), "Delete Attribute")?;

    // Read-only guards — server-managed attributes cannot be deleted by the user.
    let mut current_tag_delete: Option<HashSet<String>> = None;
    if let Some(attribute) = &request.current_attribute {
        check_read_only(attribute.tag(), KmipOperation::DeleteAttribute)?;
        check_vendor_attribute(kms.vendor_id(), attribute, KmipOperation::DeleteAttribute)?;
        if let Some(tags) =
            parse_kmip_user_tags(kms.vendor_id(), attribute, KmipOperation::DeleteAttribute)?
        {
            if tags.is_empty() {
                return Err(KmsError::Kmip21Error(
                    ErrorReason::Invalid_Field,
                    "DeleteAttribute: tag list cannot be empty".to_owned(),
                ));
            }
            current_tag_delete = Some(tags);
        }
    }
    let mut has_tag_ref = false;
    let mut has_other_ref = false;
    for reference in request.attribute_references.iter().flatten() {
        match reference {
            AttributeReference::Standard(tag) => {
                check_read_only(Some(*tag), KmipOperation::DeleteAttribute)?;
                has_other_ref = true;
            }
            AttributeReference::Vendor(vendor_ref) => {
                if is_server_vendor_attribute(
                    kms.vendor_id(),
                    &vendor_ref.vendor_identification,
                    &vendor_ref.attribute_name,
                ) {
                    return Err(read_only_error(KmipOperation::DeleteAttribute));
                }
                if is_tag_vendor_attribute(
                    kms.vendor_id(),
                    &vendor_ref.vendor_identification,
                    &vendor_ref.attribute_name,
                ) {
                    has_tag_ref = true;
                } else {
                    has_other_ref = true;
                }
            }
        }
    }

    let owm = Box::pin(retrieve_object_for_operation(
        object_handle,
        KmipOperation::DeleteAttribute,
        kms,
        user,
    ))
    .await?;

    // Pure user-tag deletion: route through the version-checked CAS tag updater so system
    // `_` tags always survive and concurrent tag writes are never clobbered.
    if (current_tag_delete.is_some() || has_tag_ref) && !has_other_ref {
        let mut removed_user_tags: Vec<String> = Vec::new();
        apply_kmip_tag_edit(kms, &owm, user, KmipOperation::DeleteAttribute, |tags| {
            let has_any_user_tag = tags.iter().any(|t| !t.starts_with('_'));
            if let Some(to_remove) = &current_tag_delete
                && !to_remove.iter().all(|t| tags.contains(t))
            {
                let reason = if has_any_user_tag {
                    ErrorReason::Attribute_Instance_Not_Found
                } else {
                    ErrorReason::Attribute_Not_Found
                };
                return Err(KmsError::Kmip21Error(
                    reason,
                    "DeleteAttribute: requested user tag(s) not set on the object".to_owned(),
                ));
            }
            if has_tag_ref {
                removed_user_tags = tags
                    .iter()
                    .filter(|t| !t.starts_with('_'))
                    .cloned()
                    .collect();
                if removed_user_tags.is_empty() {
                    return Err(KmsError::Kmip21Error(
                        ErrorReason::Attribute_Not_Found,
                        "DeleteAttribute: no user tags are set on the object".to_owned(),
                    ));
                }
                tags.retain(|t| t.starts_with('_'));
            } else if let Some(to_remove) = &current_tag_delete {
                removed_user_tags = to_remove.iter().cloned().collect();
                tags.retain(|t| !to_remove.contains(t));
            }
            removed_user_tags.sort_unstable();
            Ok(true)
        })
        .await?;
        let echoed_attribute = Some(Attribute::VendorAttribute(VendorAttribute {
            vendor_identification: kms.vendor_id().to_owned(),
            attribute_name: VENDOR_ATTR_TAG.to_owned(),
            attribute_value: VendorAttributeValue::TextString(serde_json::to_string(
                &removed_user_tags,
            )?),
        }));
        return Ok(DeleteAttributeResponse {
            unique_identifier: UniqueIdentifier::TextString(owm.id().to_owned()),
            echoed_attribute,
        });
    }

    if current_tag_delete.is_some() || has_tag_ref {
        check_tag_edit_permission(kms, &owm, user, KmipOperation::DeleteAttribute).await?;
    }
    let deleted_tags =
        request
            .current_attribute
            .as_ref()
            .map(Attribute::tag)
            .into_iter()
            .chain(request.attribute_references.iter().flatten().map(
                |reference| match reference {
                    AttributeReference::Standard(tag) => Some(*tag),
                    AttributeReference::Vendor(_) => None,
                },
            ));
    for tag in deleted_tags {
        check_grant(kms, &owm, user, KmipOperation::DeleteAttribute, tag).await?;
    }
    let owm_version = owm.version();
    let owm_owner = owm.owner_id().clone();
    let (id, mut object, mut attributes) = Arc::unwrap_or_clone(owm).into_parts();
    trace!("Retrieved object for DeleteAttribute");

    // Snapshot the attribute set so the response can echo the attribute that was
    // actually removed: KMIP 1.4 §4.16 Table 205 requires the deleted `Attribute`
    // in the response payload (KMIP 2.1 §6.1.13 Table 203 requires only the UID).
    let attributes_before = attributes.clone();
    let mut removed_attribute: Option<Attribute> = None;

    let mut updated_db_tags: Option<HashSet<String>> = None;
    let mut removed_user_tags: HashSet<String> = HashSet::new();
    let mut tags_modified = false;
    let mut deletes_every_custom_attribute = false;
    if let Some(to_remove) = current_tag_delete {
        let mut db_tags = kms.database.retrieve_tags(&id).await?;
        let has_any_user_tag = db_tags.iter().any(|t| !t.starts_with('_'));
        if !to_remove.iter().all(|t| db_tags.contains(t)) {
            let reason = if has_any_user_tag {
                ErrorReason::Attribute_Instance_Not_Found
            } else {
                ErrorReason::Attribute_Not_Found
            };
            return Err(KmsError::Kmip21Error(
                reason,
                "DeleteAttribute: requested user tag(s) not set on the object".to_owned(),
            ));
        }
        removed_user_tags.extend(to_remove.iter().cloned());
        db_tags.retain(|t| !to_remove.contains(t));
        attributes.set_tags(kms.vendor_id(), &db_tags)?;
        updated_db_tags = Some(db_tags);
        tags_modified = true;
    } else if let Some(attribute) = request.current_attribute.clone() {
        with_common_simple_attributes! {
            match_delete_attribute! { attribute, attributes, }
            simple {
                ActivationDate => activation_date,
                Description => description,
                Extractable => extractable,
                NeverExtractable => never_extractable,
                Sensitive => sensitive,
                State => state,
            }
            custom {
                Attribute::AlwaysSensitive(_)
                | Attribute::CryptographicLength(_)
                | Attribute::Digest(_) => {
                    // Defensive: already refused by `check_read_only`.
                    return Err(read_only_error(KmipOperation::DeleteAttribute));
                }
                Attribute::Link(requested_link) => {
                    if let Some(links) = attributes.link.as_mut() {
                        // An empty identifier (sent by the Web UI) selects every link of that type.
                        let any_target = matches!(
                            &requested_link.linked_object_identifier,
                            LinkedObjectIdentifier::TextString(s) if s.is_empty()
                        );
                        links.retain(|l| {
                            !(l.link_type == requested_link.link_type
                                && (any_target
                                    || l.linked_object_identifier
                                        == requested_link.linked_object_identifier))
                        });
                        if links.is_empty() {
                            attributes.link = None;
                        }
                    }
                }
                Attribute::Name(name) => remove_instances(&mut attributes.name, &name),
                Attribute::ApplicationSpecificInformation(asi) => {
                    remove_instances(&mut attributes.application_specific_information, &asi);
                }
                Attribute::VendorAttribute(vendor_attribute) => {
                    attributes.remove_vendor_attribute(
                        &vendor_attribute.vendor_identification,
                        &vendor_attribute.attribute_name,
                    );
                }
            }
        }
    }
    if request.current_attribute.is_some() && !tags_modified && attributes == attributes_before {
        // KMIP 2.1 §6.1.13: a Current Attribute matching no instance is an error.
        let reason = if Vec::<Attribute>::from(attributes_before)
            .iter()
            .any(|a| a.tag() == request.current_attribute.as_ref().and_then(Attribute::tag))
        {
            ErrorReason::Attribute_Instance_Not_Found
        } else {
            ErrorReason::Attribute_Not_Found
        };
        return Err(KmsError::Kmip21Error(
            reason,
            "DeleteAttribute: no matching attribute to delete".to_owned(),
        ));
    }
    if let Some(attribute_references) = request.attribute_references {
        for attribute_reference in attribute_references {
            match attribute_reference {
                AttributeReference::Standard(tag) => {
                    match_delete_attribute_by_tag! {
                        tag, attributes,
                        simple {
                            ActivationDate => activation_date,
                            AlternativeName => alternative_name,
                            ApplicationSpecificInformation => application_specific_information,
                            ArchiveDate => archive_date,
                            CertificateAttributes => certificate_attributes,
                            CertificateType => certificate_type,
                            Comment => comment,
                            CompromiseDate => compromise_date,
                            CompromiseOccurrenceDate => compromise_occurrence_date,
                            ContactInformation => contact_information,
                            CryptographicAlgorithm => cryptographic_algorithm,
                            CryptographicDomainParameters => cryptographic_domain_parameters,
                            CryptographicParameters => cryptographic_parameters,
                            CryptographicUsageMask => cryptographic_usage_mask,
                            DeactivationDate => deactivation_date,
                            Description => description,
                            DestroyDate => destroy_date,
                            DigitalSignatureAlgorithm => digital_signature_algorithm,
                            Extractable => extractable,
                            KeyFormatType => key_format_type,
                            KeyValueLocation => key_value_location,
                            KeyValuePresent => key_value_present,
                            LeaseTime => lease_time,
                            NISTKeyType => nist_key_type,
                            ObjectGroup => object_group,
                            ObjectGroupMember => object_group_member,
                            OpaqueDataType => opaque_data_type,
                            PKCS12FriendlyName => pkcs_12_friendly_name,
                            ProcessStartDate => process_start_date,
                            ProtectStopDate => protect_stop_date,
                            ProtectionLevel => protection_level,
                            ProtectionPeriod => protection_period,
                            ProtectionStorageMask => protection_storage_masks,
                            QuantumSafe => quantum_safe,
                            RandomNumberGenerator => random_number_generator,
                            RevocationReason => revocation_reason,
                            RotateInterval => rotate_interval,
                            RotateName => rotate_name,
                            RotateOffset => rotate_offset,
                            Sensitive => sensitive,
                            ShortUniqueIdentifier => short_unique_identifier,
                            UsageLimits => usage_limits,
                            X509CertificateIdentifier => x_509_certificate_identifier,
                            X509CertificateIssuer => x_509_certificate_issuer,
                            X509CertificateSubject => x_509_certificate_subject,
                        }
                        custom {
                            Tag::LinkType | Tag::Link => {
                                attributes.link = None;
                            }
                            Tag::Name => {
                                attributes.name = None;
                            }
                            Tag::VendorExtension => {
                                deletes_every_custom_attribute = true;
                                // Server-owned custom attributes and KMS tags survive a wipe of the others
                                if let Some(vendor_attributes) = attributes.vendor_attributes.as_mut() {
                                    vendor_attributes.retain(|va| {
                                        is_protected_attribute_edit(
                                            kms.vendor_id(),
                                            &va.vendor_identification,
                                            &va.attribute_name,
                                        )
                                    });
                                    if vendor_attributes.is_empty() {
                                        attributes.vendor_attributes = None;
                                    }
                                }
                            }
                            unsupported => {
                                return Err(KmsError::Kmip21Error(
                                    ErrorReason::Invalid_Field,
                                    format!(
                                        "DeleteAttribute: unsupported attribute {unsupported:?}"
                                    ),
                                ));
                            }
                        }
                    }
                }
                AttributeReference::Vendor(vendor_ref) => {
                    if is_tag_vendor_attribute(
                        kms.vendor_id(),
                        &vendor_ref.vendor_identification,
                        &vendor_ref.attribute_name,
                    ) {
                        let mut db_tags = match updated_db_tags.take() {
                            Some(t) => t,
                            None => kms.database.retrieve_tags(&id).await?,
                        };
                        let extra_removed: Vec<String> = db_tags
                            .iter()
                            .filter(|t| !t.starts_with('_'))
                            .cloned()
                            .collect();
                        if !extra_removed.is_empty() {
                            removed_user_tags.extend(extra_removed);
                            db_tags.retain(|t| t.starts_with('_'));
                            attributes.set_tags(kms.vendor_id(), &db_tags)?;
                            tags_modified = true;
                        }
                        if tags_modified {
                            updated_db_tags = Some(db_tags);
                        }
                    } else if let Some(vendor_attributes) = attributes.vendor_attributes.as_mut() {
                        if let Some(found) = vendor_attributes.iter().find(|va| {
                            va.vendor_identification == vendor_ref.vendor_identification
                                && va.attribute_name == vendor_ref.attribute_name
                        }) {
                            removed_attribute = Some(Attribute::VendorAttribute(found.clone()));
                        }
                        vendor_attributes.retain(|va| {
                            !(va.vendor_identification == vendor_ref.vendor_identification
                                && va.attribute_name == vendor_ref.attribute_name)
                        });
                        if vendor_attributes.is_empty() {
                            attributes.vendor_attributes = None;
                        }
                    }
                }
            }
        }
    }

    // Deletions only remove fields, so an unchanged set means nothing was deleted at all.
    if !tags_modified && attributes == attributes_before {
        // Deleting every custom attribute is satisfied when the only ones left are protected:
        // nothing the client may delete remains, so the object is left as it is.
        if deletes_every_custom_attribute
            && keeps_protected_custom_attribute(kms, &id, &attributes).await?
        {
            return Ok(DeleteAttributeResponse {
                unique_identifier: UniqueIdentifier::TextString(id),
                echoed_attribute: None,
            });
        }
        return Err(KmsError::Kmip21Error(
            ErrorReason::Attribute_Not_Found,
            "DeleteAttribute: the attribute is not set on the object".to_owned(),
        ));
    }
    check_chacha20_iv_length_unchanged(
        chacha20_iv_length_pin(&object, &attributes_before),
        &object,
        &attributes,
    )?;
    if !removed_user_tags.is_empty() && removed_attribute.is_none() {
        let mut sorted: Vec<String> = removed_user_tags.into_iter().collect();
        sorted.sort_unstable();
        removed_attribute = Some(Attribute::VendorAttribute(VendorAttribute {
            vendor_identification: kms.vendor_id().to_owned(),
            attribute_name: VENDOR_ATTR_TAG.to_owned(),
            attribute_value: VendorAttributeValue::TextString(serde_json::to_string(&sorted)?),
        }));
    }
    let echoed_attribute =
        removed_attribute.or_else(|| deleted_attribute(attributes_before, &attributes));
    attributes.last_change_date = Some(time_normalize()?);

    if let Ok(object_attributes) = object.attributes_mut() {
        object_attributes.clone_from(&attributes);
    }

    if let (Some(db_tags), Some(version)) = (updated_db_tags.as_ref(), owm_version) {
        kms.database
            .atomic(
                &owm_owner,
                &[AtomicOperation::UpdateObjectIfVersion((
                    id.clone(),
                    object,
                    attributes,
                    Some(db_tags.clone()),
                    version,
                ))],
            )
            .await
            .map_err(|e| match e {
                DbError::Conflict(msg) => KmsError::Conflict(msg),
                other => other.into(),
            })?;
    } else {
        kms.database
            .update_object(&id, &object, &attributes, updated_db_tags.as_ref())
            .await?;
    }

    Ok(DeleteAttributeResponse {
        unique_identifier: UniqueIdentifier::TextString(id),
        echoed_attribute,
    })
}

/// Whether the object carries a protected custom attribute a client can see: a server-owned
/// one, or the KMS `tag` attribute holding at least one user tag.
///
/// Called once a wildcard deletion of the custom attributes left `attributes` unchanged, so
/// every custom attribute still in `attributes` is protected. The `_` system tags do not count:
/// a client never sets them, and almost every object carries some. The tags are read from the
/// tags table, which is authoritative, rather than from the copy kept in the attributes.
async fn keeps_protected_custom_attribute(
    kms: &KMS,
    uid: &str,
    attributes: &Attributes,
) -> KResult<bool> {
    let keeps_server_owned = attributes.vendor_attributes.iter().flatten().any(|va| {
        !is_tag_vendor_attribute(
            kms.vendor_id(),
            &va.vendor_identification,
            &va.attribute_name,
        )
    });
    if keeps_server_owned {
        return Ok(true);
    }
    Ok(kms
        .database
        .retrieve_tags(uid)
        .await?
        .iter()
        .any(|tag| !tag.starts_with('_')))
}

/// Returns the attribute that `after` no longer carries but `before` did.
///
/// KMIP 1.4 §4.16 Table 205 requires a Delete Attribute response to name the
/// deleted attribute. Diffing the two attribute sets keeps this generic: no
/// per-tag bookkeeping is needed and it stays correct as new attributes are added.
fn deleted_attribute(before: Attributes, after: &Attributes) -> Option<Attribute> {
    // Only convert before into attributes list, check after field-by-field or contains
    let after_attributes: Vec<Attribute> = after.clone().into();
    Vec::<Attribute>::from(before)
        .into_iter()
        .find(|candidate| !after_attributes.contains(candidate))
}
