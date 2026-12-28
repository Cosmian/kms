use std::{collections::HashSet, sync::Arc};

use cosmian_kms_server_database::reexport::{
    cosmian_kmip::{
        kmip_0::kmip_types::{ErrorReason, State},
        kmip_2_1::{
            KmipOperation,
            kmip_attributes::{Attribute, Attributes},
            kmip_objects::{Object, ObjectType},
            kmip_operations::{SetAttribute, SetAttributeResponse},
            kmip_types::UniqueIdentifier,
        },
        time_normalize,
    },
    cosmian_kms_interfaces::{ObjectWithMetadata, SECS_PER_DAY},
};
use cosmian_logger::{debug, trace};

/// `SECS_PER_DAY - 1`, used for ceiling integer division of seconds into whole days.
const SECS_PER_DAY_MINUS_ONE: i64 = SECS_PER_DAY - 1;

use super::policy::{
    apply_hsm_validity_date, apply_kmip_tag_edit, chacha20_iv_length_pin,
    check_chacha20_iv_length_unchanged, check_deactivation_date_state, check_grant,
    check_read_only, check_rotation_attribute, check_sql_rotate_name, check_vendor_attribute,
    parse_kmip_user_tags, read_only_error, validity_date_attribute,
};
use crate::{
    core::{
        KMS,
        retrieve_object_utils::retrieve_object_for_operation,
        uid_utils::{ObjectHandle, from_request},
    },
    error::KmsError,
    middlewares::UserId,
    result::KResult,
};

/// Extract the PKCS#11 `key_id` from an HSM UID of the form
/// `hsm::<model>::<slot_id>::<key_id>`.
///
/// Returns `None` if the UID cannot be parsed.
fn extract_hsm_key_id(uid: &str) -> Option<&str> {
    let ObjectHandle::Hsm { .. } = ObjectHandle::from(uid) else {
        return None;
    };
    // key_id is always the last "::"-delimited segment of an HSM UID.
    uid.rsplit("::").next()
}

/// Compute the full base UID for an HSM key: `hsm::<prefix>::<slot>::<key_id_without_@N>`.
///
/// This is the canonical `rotate_name` for HSM-resident keys — it embeds the slot ID
/// and is therefore unique across HSM slots.
fn hsm_base_uid(uid: &str) -> Option<String> {
    ObjectHandle::from(uid)
        .hsm_parts()
        .ok()
        .map(|p| p.full_base_uid())
}

pub(crate) async fn set_attribute(
    kms: &KMS,
    mut request: SetAttribute,
    user: &UserId,
) -> KResult<SetAttributeResponse> {
    debug!("SetAttribute request");

    // there must be an identifier
    let object_handle = from_request(request.unique_identifier.as_ref(), "Set Attribute")?;

    // Read-only guard — must be checked before the DB round-trip.
    check_read_only(request.new_attribute.tag(), KmipOperation::SetAttribute)?;
    check_rotation_attribute(&request.new_attribute, "SetAttribute")?;
    check_vendor_attribute(
        kms.vendor_id(),
        &request.new_attribute,
        KmipOperation::SetAttribute,
    )?;
    let kmip_user_tags = parse_kmip_user_tags(
        kms.vendor_id(),
        &request.new_attribute,
        KmipOperation::SetAttribute,
    )?;
    // KMIP 2.1 §4.59: clients set Total and Unit only; the server owns the Count.
    if let Attribute::UsageLimits(limits) = &mut request.new_attribute {
        limits.reset_count();
    }

    let owm = Box::pin(retrieve_object_for_operation(
        object_handle,
        KmipOperation::SetAttribute,
        kms,
        user,
    ))
    .await?;
    let owm = Arc::unwrap_or_clone(owm);
    trace!("Set Attribute: Retrieved target object");

    if let Some(new_user_tags) = kmip_user_tags {
        apply_kmip_tag_edit(kms, &owm, user, KmipOperation::SetAttribute, |tags| {
            let mut next: HashSet<String> = tags
                .iter()
                .filter(|t| t.starts_with('_'))
                .cloned()
                .collect();
            next.extend(new_user_tags.iter().cloned());
            if next == *tags {
                Ok(false)
            } else {
                *tags = next;
                Ok(true)
            }
        })
        .await?;
        return Ok(SetAttributeResponse {
            unique_identifier: UniqueIdentifier::TextString(owm.id().to_owned()),
        });
    }

    let (id, object, attributes) = set_on_object(kms, owm, request.new_attribute, user).await?;
    debug!("Set object attribute");
    kms.database
        .update_object(&id, &object, &attributes, None)
        .await?;

    Ok(SetAttributeResponse {
        unique_identifier: UniqueIdentifier::TextString(id),
    })
}

/// Applies `new_attribute` to the retrieved object `owm` with every Set Attribute rule (grant,
/// lifecycle, one-way and rotation rules, HSM label and validity writes) and returns the
/// object id, object and attributes to persist. The caller persists them, so Adjust Attribute
/// can write them conditionally on the version it read.
pub(super) async fn set_on_object(
    kms: &KMS,
    owm: ObjectWithMetadata,
    new_attribute: Attribute,
    user: &UserId,
) -> KResult<(String, Object, Attributes)> {
    // The body matches on `request.new_attribute`, as `set_attribute` did before the split.
    let request = SetAttribute {
        unique_identifier: None,
        new_attribute,
    };
    check_sql_rotate_name(owm.id(), &request.new_attribute, "SetAttribute", "object")?;

    // For HSM keys: rotate_name must be the key's full base UID (hsm::slot::key_id without
    // any @N suffix).  The slot ID in the UID guarantees uniqueness across HSM slots,
    // preventing keyset name collisions when multiple slots host keys with the same name.
    if ObjectHandle::from(owm.id()).is_hsm()
        && let Attribute::RotateName(name) = &request.new_attribute
    {
        let expected = hsm_base_uid(owm.id()).ok_or_else(|| {
            KmsError::InvalidRequest(format!(
                "SetAttribute: cannot derive base UID from HSM key '{}'",
                owm.id()
            ))
        })?;
        if name.value() != Some(expected.as_str()) {
            return Err(KmsError::InvalidRequest(format!(
                "SetAttribute: for HSM keys, rotate_name must be the key's base UID \
                     ('{expected}'), not '{name}'"
            )));
        }
    }

    // Capture rotation values before the `match_set_attribute!` macro may
    // partially move `request.new_attribute`.
    let is_sql = !ObjectHandle::from(owm.id()).is_hsm();
    let is_setting_rotate_name_on_sql =
        is_sql && matches!(&request.new_attribute, Attribute::RotateName(_));
    let is_setting_positive_rotate_interval_on_sql =
        is_sql && matches!(&request.new_attribute, Attribute::RotateInterval(n) if *n > 0);

    let (hsm_rotate_name, hsm_rotate_interval_secs) = if is_sql {
        (None, None)
    } else {
        match &request.new_attribute {
            Attribute::RotateOffset(_) => {
                return Err(KmsError::NotSupported(
                    "SetAttribute: rotate_offset is not supported for HSM keys".to_owned(),
                ));
            }
            // The HSM cannot store the flag: the schedule written by RotateInterval in the
            // label is the only scheduling signal.
            Attribute::RotateAutomatic(_) => {
                return Err(KmsError::NotSupported(
                    "SetAttribute: rotate_automatic is not supported for HSM keys; set \
                     RotateInterval > 0 to arm auto-rotation and RotateInterval 0 to disarm it"
                        .to_owned(),
                ));
            }
            Attribute::RotateName(n) => (n.rotate_name_value.clone(), None::<i64>),
            Attribute::RotateInterval(n)
                if *n > 0 && owm.object().object_type() == ObjectType::PublicKey =>
            {
                return Err(KmsError::InvalidRequest(format!(
                    "SetAttribute: set RotateInterval on the private key of HSM key pair '{}', \
                     not on its public key",
                    owm.id()
                )));
            }
            Attribute::RotateInterval(n) => (None::<String>, Some(*n)),
            _ => (None, None),
        }
    };
    check_grant(
        kms,
        &owm,
        user,
        KmipOperation::SetAttribute,
        request.new_attribute.tag(),
    )
    .await?;

    // KMIP 2.1 §4.1: Activation Date is client-settable only while Pre-Active.
    if matches!(&request.new_attribute, Attribute::ActivationDate(_))
        && owm.state() != State::PreActive
    {
        return Err(KmsError::Kmip21Error(
            ErrorReason::Wrong_Key_Lifecycle_State,
            format!(
                "SetAttribute: ActivationDate can only be set on a Pre-Active object (current \
                 state: {:?})",
                owm.state()
            ),
        ));
    }

    check_deactivation_date_state("SetAttribute", &request.new_attribute, owm.state())?;

    let validity_attribute = validity_date_attribute(&request.new_attribute);
    let (id, mut object, mut attributes) = owm.into_parts();
    let iv_length_pin = chacha20_iv_length_pin(&object, &attributes);
    // Check if the attribute is allowed to be set
    with_common_simple_attributes! {
        match_set_attribute! { "SetAttribute", request.new_attribute, attributes, }
        simple {
            ActivationDate => activation_date,
            CryptographicLength => cryptographic_length,
            Description => description,
        }
        custom {
            Attribute::AlwaysSensitive(_)
            | Attribute::NeverExtractable(_)
            | Attribute::State(_)
            | Attribute::Digest(_) => {
                // Defensive: already refused by `check_read_only`.
                return Err(read_only_error(KmipOperation::SetAttribute));
            }
            Attribute::Sensitive(sensitive) => {
                // Setting Sensitive also (re)computes the server-managed
                // AlwaysSensitive attribute (KMIP 2.1 §4.3).
                trace!("Set Attribute: Sensitive: {:?}", sensitive);
                attributes.apply_sensitive(sensitive);
            }
            Attribute::Extractable(extractable) => {
                trace!("Set Attribute: Extractable: {:?}", extractable);
                attributes.apply_extractable(extractable);
            }
            Attribute::Link(link) => {
                trace!("Set Attribute: Link: {}", link.linked_object_identifier);
                attributes.set_link(link.link_type, link.linked_object_identifier);
            }
            Attribute::VendorAttribute(vendor_attribute) => {
                trace!("Set Attribute: Vendor Attribute: {}", vendor_attribute);
                attributes.set_vendor_attribute(
                    &vendor_attribute.vendor_identification,
                    &vendor_attribute.attribute_name,
                    vendor_attribute.attribute_value,
                );
            }
            Attribute::Name(name) => {
                trace!("Set Attribute: Name: {}", name);
                let names = attributes.name.get_or_insert(vec![]);
                match names.len() {
                    0 => names.push(name),
                    1 => {
                        if let Some(first) = names.first_mut() {
                            *first = name;
                        }
                    }
                    _ => {
                        return Err(KmsError::Kmip21Error(
                            ErrorReason::Multi_Valued_Attribute,
                            "SetAttribute: Name has several instances; use ModifyAttribute with a \
                             Current Attribute or DeleteAttribute"
                                .to_owned(),
                        ));
                    }
                }
            }
        }
    }

    check_chacha20_iv_length_unchanged(iv_length_pin, &object, &attributes)?;
    attributes.last_change_date = Some(time_normalize()?);

    // For SQL keys: initialise keyset metadata when rotate_name is first set.
    // rotate_generation and rotate_latest are server-managed (read-only guard above),
    // so they can only be initialised here, not by the user directly.
    if is_setting_rotate_name_on_sql {
        if attributes.rotate_generation.is_none() {
            attributes.rotate_generation = Some(0);
        }
        if attributes.rotate_latest.is_none() {
            attributes.rotate_latest = Some(true);
        }
    }

    // When the client sets RotateInterval > 0 on a SQL key without also setting
    // RotateAutomatic, implicitly enable auto-rotation.  The scheduler's
    // `find_due_for_rotation` query filters on `rotate_automatic = true`, so a key
    // that only has an interval set would otherwise never be rotated.
    // An explicit `rotate_automatic = Some(false)` is respected and not overridden.
    if is_setting_positive_rotate_interval_on_sql && attributes.rotate_automatic.is_none() {
        debug!(
            "SetAttribute: implicitly enabling rotate_automatic for key '{id}' (RotateInterval > 0 with no explicit RotateAutomatic)"
        );
        attributes.rotate_automatic = Some(true);
    }
    // `HsmStore::update_object` is a no-op for attributes (the HSM has no
    // generic KV attribute storage), so we must explicitly write the CKA_LABEL (keyset
    // membership and rotation schedule) when the caller sets rotation metadata.
    if let Some(rotate_name) = hsm_rotate_name {
        // Register key in a keyset by writing CKA_LABEL at generation 0.
        let key_id = extract_hsm_key_id(&id).ok_or_else(|| {
            KmsError::InvalidRequest(format!(
                "SetAttribute: cannot parse key_id from HSM UID '{id}'"
            ))
        })?;
        let label = format!("{rotate_name}::0::{key_id}@latest");
        trace!("SetAttribute: writing CKA_LABEL '{label}' on HSM key '{id}'");
        kms.database.set_key_label(&id, &label).await?;
        kms.database.invalidate_rotate_name_cache(&rotate_name);
    } else if let Some(interval_secs) = hsm_rotate_interval_secs {
        // The schedule lives in the tagged CKA_LABEL (day granularity), which every HSM
        // supports; it is what HsmStore::find_due_for_rotation reads. CKA_START_DATE /
        // CKA_END_DATE hold the KMIP validity period instead.
        if interval_secs == 0 {
            // RotateInterval = 0 disables auto-rotation.
            trace!("SetAttribute: disabling rotation schedule on HSM key '{id}'");
            kms.database.set_key_rotation_schedule(&id, 0).await?;
        } else if interval_secs < SECS_PER_DAY {
            // The schedule has day granularity only. A sub-day interval would map to 0 whole
            // days, causing the key to be immediately due for rotation on every scheduler
            // tick. Reject it explicitly so callers get a clear error instead.
            return Err(KmsError::InvalidRequest(format!(
                "SetAttribute: RotateInterval for HSM key '{id}' must be at least 86400 seconds \
                 (1 day) because the HSM rotation schedule has day granularity only. Got \
                 {interval_secs} s."
            )));
        } else {
            // Ceiling-divide so that an interval that is not an exact multiple of
            // SECS_PER_DAY (86 400) does not round down to a shorter schedule.
            let days = u32::try_from((interval_secs + SECS_PER_DAY_MINUS_ONE) / SECS_PER_DAY)
                .map_err(|_overflow| {
                    KmsError::InvalidRequest(format!(
                        "SetAttribute: RotateInterval for HSM key '{id}' is too large"
                    ))
                })?;
            trace!("SetAttribute: writing a {days}-day rotation schedule on HSM key '{id}'");
            kms.database.set_key_rotation_schedule(&id, days).await?;
            // The schedule alone can belong to a key that is not KMS-managed. Mark this
            // explicit scheduling request as KMS-managed, after the schedule was written.
            if attributes.rotate_name.is_none() {
                let parsed = ObjectHandle::from(id.as_str()).hsm_parts()?;
                let name = parsed.full_base_uid();
                let label = format!("{name}::{}::{}@latest", parsed.generation, parsed.base_id);
                kms.database.set_key_label(&id, &label).await?;
                kms.database.invalidate_rotate_name_cache(&name);
            }
        }
    }

    match object.object_type() {
        ObjectType::PublicKey
        | ObjectType::PrivateKey
        | ObjectType::SplitKey
        | ObjectType::SecretData
        | ObjectType::PGPKey
        | ObjectType::SymmetricKey => {
            // For wrapped keys, `attributes_mut()` returns an error because the key
            // block holds a ByteString (ciphertext), not a Structure. In that case,
            // skip the embedded key-block update; the attribute is persisted in the
            // metadata column by `update_object` below.
            if let Ok(object_attributes) = object.attributes_mut() {
                object_attributes.clone_from(&attributes);
                debug!("Synchronized embedded object attributes");
            }
        }
        _ => {
            trace!(
                "Set Attribute: Object type {:?} does not have attributes (nor key block)",
                object.object_type()
            );
        }
    }

    if let Some(attribute) = &validity_attribute {
        apply_hsm_validity_date(kms, &id, attribute, "SetAttribute").await?;
    }
    Ok((id, object, attributes))
}
