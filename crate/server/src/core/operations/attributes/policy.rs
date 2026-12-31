use std::collections::HashSet;

use cosmian_kms_interfaces::{HSM_ACTIVATION_CLOCK_SKEW, ObjectWithMetadata};
use cosmian_kms_server_database::reexport::cosmian_kmip::{
    kmip_0::kmip_types::{ErrorReason, State},
    kmip_2_1::{
        KmipOperation,
        attribute_policy::AttributeEditPolicy,
        extra::{
            VENDOR_ATTR_DISABLED,
            sp800_108::{
                VENDOR_ATTR_DERIVATION_COUNTER, VENDOR_ATTR_DERIVATION_LABEL, VENDOR_ATTR_HSM_BOUND,
            },
            tagging::{VENDOR_ATTR_TAG, VENDOR_ID_COSMIAN},
        },
        kmip_attributes::{Attribute, Attributes},
        kmip_objects::Object,
        kmip_types::{RotateName, RotateNameType, Tag, VendorAttributeValue},
    },
};

use crate::{
    core::{KMS, uid_utils::ObjectHandle},
    error::KmsError,
    middlewares::UserId,
    result::KResult,
};

/// Error for an attribute the server manages for this operation.
///
/// KMIP 2.1 names two result reasons: Add and Set Attribute return `Read Only Attribute`
/// (§6.1.2.1 Table 169, §6.1.51.1 Table 324); Modify and Delete Attribute return
/// `Attribute Read Only` (§6.1.34.1 Table 267, §6.1.13.1 Table 204).
pub(crate) fn read_only_error(operation: KmipOperation) -> KmsError {
    let (verb, reason) = match operation {
        KmipOperation::AddAttribute => ("added", ErrorReason::Read_Only_Attribute),
        KmipOperation::SetAttribute => ("set", ErrorReason::Read_Only_Attribute),
        KmipOperation::DeleteAttribute => ("deleted", ErrorReason::Attribute_Read_Only),
        _ => ("modified", ErrorReason::Attribute_Read_Only),
    };
    KmsError::Kmip21Error(
        reason,
        format!("DENIED: this attribute is read-only and cannot be {verb} by a client"),
    )
}

/// Algorithm of a key's material: its key block's, else its attributes'. The key block is
/// authoritative: a Register that names the algorithm only in the key block gets AES in its
/// attributes, while Encrypt and Decrypt use the key block's.
#[cfg(feature = "non-fips")]
pub(crate) fn key_material_algorithm(
    object: &Object,
    attributes: &Attributes,
) -> Option<cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::kmip_types::CryptographicAlgorithm>
{
    object
        .key_block()
        .ok()
        .and_then(|key_block| key_block.cryptographic_algorithm().copied())
        .or(attributes.cryptographic_algorithm)
}

/// Nonce mode of a key: whether it is a `ChaCha20` key, and its stored `IV Length` in bits.
#[cfg(feature = "non-fips")]
pub(crate) fn chacha20_iv_length_pin(
    object: &Object,
    attributes: &Attributes,
) -> (bool, Option<i32>) {
    use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::kmip_types::CryptographicAlgorithm;

    (
        key_material_algorithm(object, attributes) == Some(CryptographicAlgorithm::ChaCha20),
        attributes
            .cryptographic_parameters
            .as_ref()
            .and_then(|cp| cp.iv_length),
    )
}

/// Pure `ChaCha20` keys do not exist in a FIPS build.
#[cfg(not(feature = "non-fips"))]
pub(crate) const fn chacha20_iv_length_pin(
    _object: &Object,
    _attributes: &Attributes,
) -> (bool, Option<i32>) {
    (false, None)
}

/// The nonce mode of a `ChaCha20` key is fixed at creation: an 8-byte nonce `N8` and the
/// 12-byte `0⁴ ‖ N8` share one keystream, and only an unchanging `IV Length` keeps them apart.
/// `before` is [`chacha20_iv_length_pin`] of the attributes before the edit.
pub(crate) fn check_chacha20_iv_length_unchanged(
    before: (bool, Option<i32>),
    object: &Object,
    after: &Attributes,
) -> KResult<()> {
    if before.0 && before != chacha20_iv_length_pin(object, after) {
        return Err(KmsError::Kmip21Error(
            ErrorReason::Invalid_Attribute_Value,
            "the IV Length of a ChaCha20 key is fixed at creation".to_owned(),
        ));
    }
    Ok(())
}

/// A new `ChaCha20` key's `IV Length` must name a nonce mode (64 or 96 bits): any other value
/// would fail every Encrypt, and [`check_chacha20_iv_length_unchanged`] forbids fixing it later.
pub(crate) fn check_chacha20_iv_length_valid(
    object: &Object,
    attributes: &Attributes,
) -> KResult<()> {
    match chacha20_iv_length_pin(object, attributes) {
        (true, Some(bits)) if bits != 64 && bits != 96 => Err(KmsError::Kmip21Error(
            ErrorReason::Invalid_Attribute_Value,
            format!("the IV Length of a ChaCha20 key must be 64 or 96 bits, got {bits}"),
        )),
        _ => Ok(()),
    }
}

/// Reject rotation attributes in an HSM `Create` / `CreateKeyPair` request.
///
/// HSM keys get keyset membership and a rotation schedule only through `SetAttribute`
/// after creation (`CKA_LABEL`, `CKA_START_DATE`/`CKA_END_DATE`); a creation request
/// carrying them would otherwise be accepted and silently ignored.
pub(crate) fn reject_hsm_rotation_attributes(
    operation: &str,
    attributes: &Attributes,
) -> KResult<()> {
    if attributes.rotate_name.is_some()
        || attributes.rotate_interval.is_some()
        || attributes.rotate_offset.is_some()
        || attributes.rotate_automatic.is_some()
    {
        return Err(KmsError::Kmip21Error(
            ErrorReason::Feature_Not_Supported,
            format!(
                "{operation}: rotation attributes are not supported when creating an HSM key; \
                 set the rotation policy with SetAttribute after creation"
            ),
        ));
    }
    Ok(())
}

/// The attribute itself when it is an Activation or Deactivation Date, so callers can keep it
/// past the macro that consumes `new_attribute`.
pub(crate) fn validity_date_attribute(attribute: &Attribute) -> Option<Attribute> {
    matches!(
        attribute,
        Attribute::ActivationDate(_) | Attribute::DeactivationDate(_)
    )
    .then(|| attribute.clone())
}

/// KMIP 2.1 §4.18: a Deactivation Date can only be changed while the object is Pre-Active or
/// Active. `state` is the state the KMS reports for the object (derived from the dates for HSM
/// keys), so a Deactivated key cannot be revived by moving its end date.
pub(crate) fn check_deactivation_date_state(
    operation: &str,
    attribute: &Attribute,
    state: State,
) -> KResult<()> {
    if matches!(attribute, Attribute::DeactivationDate(_))
        && !matches!(state, State::PreActive | State::Active)
    {
        return Err(KmsError::Kmip21Error(
            ErrorReason::Wrong_Key_Lifecycle_State,
            format!(
                "{operation}: DeactivationDate can only be changed on a Pre-Active or Active \
                 object (current state: {state:?})"
            ),
        ));
    }
    Ok(())
}

fn hsm_dates_unsupported(operation: &str, what: &str) -> KmsError {
    KmsError::Kmip21Error(
        ErrorReason::Feature_Not_Supported,
        format!(
            "{operation}: this HSM cannot store CKA_START_DATE/CKA_END_DATE, so {what} on HSM keys"
        ),
    )
}

/// Store an Activation / Deactivation Date set on an HSM key in `CKA_START_DATE` /
/// `CKA_END_DATE`. Other attributes and non-HSM uids are left alone.
///
/// Only the attribute being set is written; the other date is left unchanged. Fails with
/// `Feature_Not_Supported` when the HSM cannot store the dates, so a date is never accepted
/// and silently ignored.
pub(crate) async fn apply_hsm_validity_date(
    kms: &KMS,
    uid: &str,
    attribute: &Attribute,
    operation: &str,
) -> KResult<()> {
    if !ObjectHandle::from(uid).is_hsm() {
        return Ok(());
    }
    let (name, activation, deactivation) = match attribute {
        Attribute::ActivationDate(date) => ("ActivationDate", Some(*date), None),
        Attribute::DeactivationDate(date) => ("DeactivationDate", None, Some(*date)),
        _ => return Ok(()),
    };
    if !kms.database.supports_key_validity_dates(uid).await? {
        return Err(hsm_dates_unsupported(
            operation,
            &format!("{name} cannot be set"),
        ));
    }
    kms.database
        .set_key_validity_dates(uid, activation, deactivation)
        .await?;
    Ok(())
}

/// Check that an HSM `Create` / `CreateKeyPair` can honour the requested validity period.
///
/// An HSM able to store `CKA_START_DATE`/`CKA_END_DATE` receives the dates after generation.
/// Any other HSM can only create an Active key: a `DeactivationDate` or an `ActivationDate`
/// beyond the clock-skew window is refused. The PKCS#11 provider and CNG send
/// `activation_date = now` on every key creation, which that grace window keeps working.
pub(crate) async fn check_hsm_creation_dates(
    kms: &KMS,
    operation: &str,
    uid: &str,
    activation: Option<time::OffsetDateTime>,
    deactivation: Option<time::OffsetDateTime>,
) -> KResult<()> {
    if kms.database.supports_key_validity_dates(uid).await? {
        return Ok(());
    }
    if deactivation.is_some()
        || activation
            .is_some_and(|d| d > time::OffsetDateTime::now_utc() + HSM_ACTIVATION_CLOCK_SKEW)
    {
        return Err(hsm_dates_unsupported(
            operation,
            "a future ActivationDate or a DeactivationDate cannot be set",
        ));
    }
    Ok(())
}

/// Error for adding a second instance of a single-valued attribute (KMIP 2.1 §6.1.2).
pub(crate) fn single_valued(message: &str) -> KmsError {
    KmsError::Kmip21Error(ErrorReason::Attribute_Single_Valued, message.to_owned())
}

/// Set Attribute on a multi-instance attribute (KMIP 2.1 §6.1.51): creates the first instance or
/// replaces the only one; several instances are `Multi_Valued_Attribute`.
pub(crate) fn set_single_instance<T>(
    instances: &mut Option<Vec<T>>,
    value: T,
    attribute: &str,
) -> KResult<()> {
    let instances = instances.get_or_insert_with(Vec::new);
    match instances.as_mut_slice() {
        [] => instances.push(value),
        [only] => *only = value,
        _ => {
            return Err(KmsError::Kmip21Error(
                ErrorReason::Multi_Valued_Attribute,
                format!(
                    "SetAttribute: {attribute} has several instances; use ModifyAttribute with a \
                     Current Attribute or DeleteAttribute"
                ),
            ));
        }
    }
    Ok(())
}

/// Delete Attribute with a Current Attribute on a multi-instance attribute (KMIP 2.1 §6.1.13):
/// removes the matching instances; the attribute is absent once the last one goes.
pub(crate) fn remove_instances<T: PartialEq>(instances: &mut Option<Vec<T>>, value: &T) {
    if let Some(list) = instances {
        list.retain(|v| v != value);
        if list.is_empty() {
            *instances = None;
        }
    }
}

/// Whether a custom attribute is server-owned: KMIP 1.x `y-` names (KMIP 2.1 §4.46), Vendor
/// Identification `y` (KMIP 2.1 §4.60: server-created, never client-written), the Cosmian
/// split-key bookkeeping that `JoinSplitKey` trusts, and the HSM key distribution markers (see
/// [`is_hsm_distribution_attribute`]). The ceremony marker
/// (`x-cosmian-crypto-officer-ceremony`) stays client-settable: the CLI `--ceremony` flag sets it.
///
/// `kms_vendor_id` is the server's configured vendor identification. The split-key bookkeeping
/// and `x-cosmian-disabled` always live under `cosmian`; the HSM markers live under
/// `kms_vendor_id`.
pub(crate) fn is_server_vendor_attribute(
    kms_vendor_id: &str,
    vendor_identification: &str,
    attribute_name: &str,
) -> bool {
    (vendor_identification == "KMIP1" && attribute_name.starts_with("y-"))
        || vendor_identification == "y"
        || (vendor_identification == VENDOR_ID_COSMIAN
            && matches!(
                attribute_name,
                "x-cosmian-split-key-source"
                    | "x-cosmian-share-wrapping-key"
                    | VENDOR_ATTR_DISABLED
            ))
        || is_hsm_distribution_attribute(kms_vendor_id, vendor_identification, attribute_name)
}

/// The attributes only the server stamps on a key it derived for HSM distribution (`hsm-bound`
/// and the derivation counter and label): a client rewriting them could lift the `hsm-bound`
/// guards or forge the re-derivation parameters. Import, Register and Create requests may still
/// carry them (they are stored as sent), so [`reject_server_vendor_attributes`] skips them.
///
/// The server stamps and reads them under its configured vendor identification
/// (`kms_vendor_id`), so only that identification is protected: the same names under another
/// identification are never read by this server.
fn is_hsm_distribution_attribute(
    kms_vendor_id: &str,
    vendor_identification: &str,
    attribute_name: &str,
) -> bool {
    vendor_identification == kms_vendor_id
        && matches!(
            attribute_name,
            VENDOR_ATTR_HSM_BOUND | VENDOR_ATTR_DERIVATION_COUNTER | VENDOR_ATTR_DERIVATION_LABEL
        )
}

/// Rejects server-owned custom attributes in the attributes a client supplies when creating,
/// importing or registering an object.
pub(crate) fn reject_server_vendor_attributes(
    kms_vendor_id: &str,
    attributes: &Attributes,
) -> KResult<()> {
    if let Some(va) = attributes.vendor_attributes.iter().flatten().find(|va| {
        is_server_vendor_attribute(kms_vendor_id, &va.vendor_identification, &va.attribute_name)
            && !is_hsm_distribution_attribute(
                kms_vendor_id,
                &va.vendor_identification,
                &va.attribute_name,
            )
    }) {
        return Err(KmsError::InvalidRequest(format!(
            "the custom attribute {}/{} is server-owned and cannot be set by a client",
            va.vendor_identification, va.attribute_name
        )));
    }
    Ok(())
}

/// Validate the attributes a client supplies to an operation that generates an object
/// (`Create`, `CreateKeyPair`, `DeriveKey`, `Certify`): server-owned custom attributes and invalid
/// user tags (empty, or starting with `_`, the prefix reserved to system tags) are refused.
///
/// This is the one place these operations validate client tags. It runs in the operations, not
/// in the KMIP dispatcher, because the REST routes call the operations without the dispatcher.
/// Server code that must stamp `_` tags passes them outside the request attributes (for example
/// [`crate::core::KMS::create_with_system_tags`]).
///
/// `Import`, `Register` and `CreateSplitKey` do not call it: they drop `_` tags instead of
/// refusing them, a behaviour existing clients rely on (an exported key carries its system tags).
pub(crate) fn check_generation_attributes(vendor_id: &str, attributes: &Attributes) -> KResult<()> {
    reject_server_vendor_attributes(vendor_id, attributes)?;
    Attributes::check_user_tags(&attributes.get_tags(vendor_id))?;
    Ok(())
}

/// Whether a custom attribute is the KMS tag storage attribute (`(kms_vendor_id, "tag")`).
pub(crate) fn is_tag_vendor_attribute(
    kms_vendor_id: &str,
    vendor_identification: &str,
    attribute_name: &str,
) -> bool {
    vendor_identification == kms_vendor_id && attribute_name == VENDOR_ATTR_TAG
}

/// Whether a custom attribute survives a wildcard `DeleteAttribute(Tag::VendorExtension)`.
pub(crate) fn is_protected_attribute_edit(
    kms_vendor_id: &str,
    vendor_identification: &str,
    attribute_name: &str,
) -> bool {
    is_server_vendor_attribute(kms_vendor_id, vendor_identification, attribute_name)
        || is_tag_vendor_attribute(kms_vendor_id, vendor_identification, attribute_name)
}

/// Rejects client writes to server-owned custom attributes.
///
/// The KMS `(kms_vendor_id, "tag")` attribute is handled separately by [`parse_kmip_user_tags`]
/// and [`apply_kmip_tag_edit`] so valid user-tag edits stay backward-compatible while `_` system
/// tags remain server-owned and DB-indexed.
pub(crate) fn check_vendor_attribute(
    kms_vendor_id: &str,
    attribute: &Attribute,
    operation: KmipOperation,
) -> KResult<()> {
    match attribute {
        Attribute::VendorAttribute(va)
            if is_server_vendor_attribute(
                kms_vendor_id,
                &va.vendor_identification,
                &va.attribute_name,
            ) =>
        {
            Err(read_only_error(operation))
        }
        _ => Ok(()),
    }
}

/// Parse and validate a client-supplied `(kms_vendor_id, "tag")` vendor attribute.
///
/// Returns `Ok(None)` for any other attribute, `Ok(Some(user_tags))` for a valid JSON array of
/// non-empty, non-`_`-prefixed user tags, and a KMIP error for malformed values or reserved `_`
/// system tags.
pub(crate) fn parse_kmip_user_tags(
    kms_vendor_id: &str,
    attribute: &Attribute,
    operation: KmipOperation,
) -> KResult<Option<HashSet<String>>> {
    let Attribute::VendorAttribute(va) = attribute else {
        return Ok(None);
    };
    if !is_tag_vendor_attribute(kms_vendor_id, &va.vendor_identification, &va.attribute_name) {
        return Ok(None);
    }
    let reason = if operation == KmipOperation::SetAttribute {
        ErrorReason::Invalid_Attribute_Value
    } else {
        ErrorReason::Invalid_Field
    };
    let VendorAttributeValue::TextString(raw) = &va.attribute_value else {
        return Err(KmsError::Kmip21Error(
            reason,
            "KMS tag vendor attribute value must be a JSON string array".to_owned(),
        ));
    };
    let tags: HashSet<String> = serde_json::from_str(raw).map_err(|e| {
        KmsError::Kmip21Error(
            reason,
            format!("KMS tag vendor attribute must be a JSON string array: {e}"),
        )
    })?;
    Attributes::check_user_tags(&tags).map_err(|e| KmsError::Kmip21Error(reason, e.to_string()))?;
    Ok(Some(tags))
}

/// Require ownership or an explicit attribute-edit grant (never a bare `Get` wildcard) and reject
/// HSM objects (whose store cannot persist KMIP tag updates).
pub(crate) async fn check_tag_edit_permission(
    kms: &KMS,
    owm: &ObjectWithMetadata,
    user: &UserId,
    operation: KmipOperation,
) -> KResult<()> {
    if ObjectHandle::from(owm.id()).is_hsm() {
        return Err(KmsError::NotSupported(format!(
            "{operation:?}: editing tags on HSM objects is not supported"
        )));
    }
    if kms
        .user_can_perform_operation(owm, user, &operation)
        .await?
    {
        return Ok(());
    }
    Err(KmsError::Kmip21Error(
        ErrorReason::Permission_Denied,
        format!("DENIED: editing tags requires ownership or explicit {operation:?} grant"),
    ))
}

/// Apply a KMIP user-tag mutation through [`KMS::try_update_tags`], re-checking object identity
/// and lifecycle state on every CAS retry so concurrent delete/replace/state changes cannot slip
/// past authorization.
pub(crate) async fn apply_kmip_tag_edit<F>(
    kms: &KMS,
    owm: &ObjectWithMetadata,
    user: &UserId,
    operation: KmipOperation,
    mut edit: F,
) -> KResult<HashSet<String>>
where
    F: FnMut(&mut HashSet<String>) -> KResult<bool>,
{
    check_tag_edit_permission(kms, owm, user, operation).await?;
    let expected_owner = owm.owner().to_owned();
    let expected_state = owm.state();
    kms.try_update_tags(owm.id(), |fresh, tags| {
        if fresh.owner() != expected_owner || fresh.state() != expected_state {
            return Err(KmsError::Conflict(format!(
                "object {} changed state or ownership during tag update; retry",
                fresh.id()
            )));
        }
        edit(tags)
    })
    .await?
    .ok_or_else(|| {
        KmsError::Kmip21Error(
            ErrorReason::Item_Not_Found,
            format!("object {} not found", owm.id()),
        )
    })
}

/// Rejects attributes the server manages for this operation.
pub(crate) fn check_read_only(tag: Option<Tag>, operation: KmipOperation) -> KResult<()> {
    if tag.map(|tag| tag.edit_policy(operation)) == Some(AttributeEditPolicy::ServerManaged) {
        return Err(read_only_error(operation));
    }
    Ok(())
}

/// Rejects, in an `Attributes` set supplied when creating, importing, or registering an object,
/// a `RotateName` without a value (only valid as a `Locate` filter, KMIP 2.1 §6.1.28),
/// unsupported `RotateNameType` values (such as `URI`, tracked in #1650), and Interval
/// attributes (Protection Period, Rotate Interval, Rotate Offset) outside 0..=`u32::MAX`
/// seconds (see [`check_rotation_attribute`]).
pub(crate) fn check_attributes_rotate_name_type(
    operation: &str,
    attributes: &Attributes,
) -> KResult<()> {
    if let Some(rn) = &attributes.rotate_name {
        check_rotate_name(rn, operation)?;
    }
    let intervals = [
        attributes
            .protection_period
            .map(Attribute::ProtectionPeriod),
        attributes.rotate_interval.map(Attribute::RotateInterval),
        attributes.rotate_offset.map(Attribute::RotateOffset),
    ];
    for attribute in intervals.iter().flatten() {
        check_rotation_attribute(attribute, operation)?;
    }
    Ok(())
}

/// Validates a client-written `RotateName`: the value is required (§4.53, Table 135) and the type
/// must be `UninterpretedTextString`.
fn check_rotate_name(rn: &RotateName, operation: &str) -> KResult<()> {
    if rn.value().is_none() {
        return Err(KmsError::Kmip21Error(
            ErrorReason::Invalid_Attribute_Value,
            format!("{operation}: RotateNameValue is required"),
        ));
    }
    if rn.rotate_name_type != RotateNameType::UninterpretedTextString {
        return Err(KmsError::Kmip21Error(
            ErrorReason::Feature_Not_Supported,
            format!(
                "{operation}: RotateNameType '{}' is not supported; only UninterpretedTextString \
                 is supported",
                rn.rotate_name_type
            ),
        ));
    }
    Ok(())
}

/// Validates client-written rotation attributes: `rotate_name` must use
/// `RotateNameType::UninterpretedTextString` and must not contain `@` (reserved for keyset
/// versioning); Protection Period / Rotate Interval / Rotate Offset are KMIP Interval values
/// (unsigned 32-bit seconds, `ttlv::Interval(u32)`, KMIP 2.1 §10.1.2): larger or negative values
/// do not fit the wire type and overflow the auto-rotation date arithmetic.
pub(crate) fn check_rotation_attribute(attribute: &Attribute, operation: &str) -> KResult<()> {
    match attribute {
        Attribute::RotateName(name) => {
            check_rotate_name(name, operation)?;
            if name.value().is_some_and(|value| value.contains('@')) {
                Err(KmsError::InvalidRequest(format!(
                    "{operation}: rotate_name must not contain '@' (reserved for keyset versioning)"
                )))
            } else {
                Ok(())
            }
        }
        Attribute::ProtectionPeriod(secs)
        | Attribute::RotateInterval(secs)
        | Attribute::RotateOffset(secs)
            if u32::try_from(*secs).is_err() =>
        {
            Err(KmsError::Kmip21Error(
                ErrorReason::Invalid_Attribute_Value,
                format!(
                    "{operation}: {attribute} must be between 0 and {} seconds, got {secs}",
                    u32::MAX
                ),
            ))
        }
        _ => Ok(()),
    }
}

/// For SQL (non-HSM) objects, requires `rotate_name` to equal the object's UID.
///
/// This enforces the gen-0 UID = keyset name invariant for deterministic `@N` addressing.
/// `noun` names the object in the error ("key" or "object").
pub(crate) fn check_sql_rotate_name(
    uid: &str,
    attribute: &Attribute,
    operation: &str,
    noun: &str,
) -> KResult<()> {
    match attribute {
        Attribute::RotateName(name)
            if !ObjectHandle::from(uid).is_hsm() && name.value() != Some(uid) =>
        {
            Err(KmsError::InvalidRequest(format!(
                "{operation}: rotate_name ('{name}') must equal the {noun}'s UID ('{uid}') — \
                 create the {noun} with the keyset name as its ID"
            )))
        }
        _ => Ok(()),
    }
}

/// Requires ownership or an explicit grant for attributes the policy marks `RequiresGrant`.
pub(crate) async fn check_grant(
    kms: &KMS,
    owm: &ObjectWithMetadata,
    user: &UserId,
    operation: KmipOperation,
    tag: Option<Tag>,
) -> KResult<()> {
    let Some(tag) =
        tag.filter(|tag| tag.edit_policy(operation) == AttributeEditPolicy::RequiresGrant)
    else {
        return Ok(());
    };
    if kms
        .user_can_perform_operation(owm, user, &operation)
        .await?
    {
        return Ok(());
    }
    let (verb, operation_name) = match operation {
        KmipOperation::AddAttribute => ("adding", "AddAttribute"),
        KmipOperation::SetAttribute => ("modifying", "SetAttribute"),
        KmipOperation::DeleteAttribute => ("deleting", "DeleteAttribute"),
        _ => ("modifying", "ModifyAttribute"),
    };
    Err(KmsError::Kmip21Error(
        ErrorReason::Permission_Denied,
        format!(
            "DENIED: {verb} {tag} attribute requires ownership or explicit {operation_name} grant"
        ),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deactivation_date_change_requires_pre_active_or_active() {
        let date = Attribute::DeactivationDate(time::OffsetDateTime::UNIX_EPOCH);
        for state in [State::PreActive, State::Active] {
            check_deactivation_date_state("SetAttribute", &date, state).unwrap();
        }
        for state in [State::Deactivated, State::Compromised, State::Destroyed] {
            let err = check_deactivation_date_state("SetAttribute", &date, state).unwrap_err();
            assert!(matches!(
                err,
                KmsError::Kmip21Error(ErrorReason::Wrong_Key_Lifecycle_State, _)
            ));
        }
        // other attributes are untouched by the guard
        check_deactivation_date_state(
            "SetAttribute",
            &Attribute::Sensitive(true),
            State::Deactivated,
        )
        .unwrap();
    }

    #[test]
    fn vendor_identification_y_is_server_owned() {
        assert!(is_server_vendor_attribute(
            VENDOR_ID_COSMIAN,
            "y",
            "anything"
        ));
        assert!(!is_server_vendor_attribute(
            VENDOR_ID_COSMIAN,
            "x",
            "anything"
        ));
        assert!(!is_server_vendor_attribute(VENDOR_ID_COSMIAN, "acme", "y"));
    }

    #[test]
    fn attribute_labels_exclude_values() {
        for (attribute, expected) in [
            (Attribute::Sensitive(true), "Sensitive"),
            (Attribute::Extractable(false), "Extractable"),
            (Attribute::Comment("private value".to_owned()), "Comment"),
        ] {
            assert_eq!(attribute.to_string(), expected);
        }
    }

    #[test]
    fn hsm_distribution_attributes_are_read_only_but_importable() {
        use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::kmip_types::{
            VendorAttribute, VendorAttributeValue,
        };

        for name in [
            VENDOR_ATTR_HSM_BOUND,
            VENDOR_ATTR_DERIVATION_COUNTER,
            VENDOR_ATTR_DERIVATION_LABEL,
        ] {
            let attribute = Attribute::VendorAttribute(VendorAttribute {
                vendor_identification: VENDOR_ID_COSMIAN.to_owned(),
                attribute_name: name.to_owned(),
                attribute_value: VendorAttributeValue::Boolean(false),
            });
            for operation in [
                KmipOperation::AddAttribute,
                KmipOperation::SetAttribute,
                KmipOperation::ModifyAttribute,
                KmipOperation::DeleteAttribute,
            ] {
                assert!(
                    matches!(
                        check_vendor_attribute(VENDOR_ID_COSMIAN, &attribute, operation),
                        Err(KmsError::Kmip21Error(..))
                    ),
                    "{name} {operation:?}"
                );
            }
        }
        // a request may still carry them: they are stored as sent
        let mut attributes = Attributes::default();
        attributes.set_hsm_bound(VENDOR_ID_COSMIAN);
        attributes.set_derivation(VENDOR_ID_COSMIAN, b"payments", 42);
        reject_server_vendor_attributes(VENDOR_ID_COSMIAN, &attributes).unwrap();
        // another vendor namespace is not ours
        assert!(!is_server_vendor_attribute(
            VENDOR_ID_COSMIAN,
            "other",
            VENDOR_ATTR_HSM_BOUND
        ));
    }

    /// #1920: the HSM markers follow the server's vendor identification, while the split-key
    /// bookkeeping and `x-cosmian-disabled` stay under `cosmian` whatever the configuration.
    #[test]
    fn hsm_distribution_attributes_follow_server_vendor_identification() {
        use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::kmip_types::{
            VendorAttribute, VendorAttributeValue,
        };

        const SERVER: &str = "acme";
        let marker = |vendor: &str, name: &str| {
            Attribute::VendorAttribute(VendorAttribute {
                vendor_identification: vendor.to_owned(),
                attribute_name: name.to_owned(),
                attribute_value: VendorAttributeValue::Boolean(false),
            })
        };

        for name in [
            VENDOR_ATTR_HSM_BOUND,
            VENDOR_ATTR_DERIVATION_COUNTER,
            VENDOR_ATTR_DERIVATION_LABEL,
        ] {
            // positive: protected under the server's identification
            assert!(is_server_vendor_attribute(SERVER, SERVER, name), "{name}");
            assert!(is_protected_attribute_edit(SERVER, SERVER, name), "{name}");
            for operation in [
                KmipOperation::AddAttribute,
                KmipOperation::SetAttribute,
                KmipOperation::ModifyAttribute,
                KmipOperation::DeleteAttribute,
            ] {
                assert!(
                    matches!(
                        check_vendor_attribute(SERVER, &marker(SERVER, name), operation),
                        Err(KmsError::Kmip21Error(..))
                    ),
                    "{name} {operation:?}"
                );
            }
            // negative: the default identification, a different case and an empty one are not
            // this server's markers
            for other in [VENDOR_ID_COSMIAN, "ACME", ""] {
                assert!(
                    !is_server_vendor_attribute(SERVER, other, name),
                    "{other}/{name}"
                );
                check_vendor_attribute(SERVER, &marker(other, name), KmipOperation::SetAttribute)
                    .unwrap();
            }
        }

        // a request may still carry them under the server's identification: stored as sent
        let mut attributes = Attributes::default();
        attributes.set_hsm_bound(SERVER);
        attributes.set_derivation(SERVER, b"payments", 42);
        reject_server_vendor_attributes(SERVER, &attributes).unwrap();
        check_generation_attributes(SERVER, &attributes).unwrap();

        // edge: an empty server identification only protects the empty identification
        assert!(is_server_vendor_attribute("", "", VENDOR_ATTR_HSM_BOUND));
        assert!(!is_server_vendor_attribute(
            "",
            VENDOR_ID_COSMIAN,
            VENDOR_ATTR_HSM_BOUND
        ));

        // the fixed `cosmian` attributes stay server-owned under `cosmian` only
        for name in [
            "x-cosmian-split-key-source",
            "x-cosmian-share-wrapping-key",
            VENDOR_ATTR_DISABLED,
        ] {
            assert!(
                is_server_vendor_attribute(SERVER, VENDOR_ID_COSMIAN, name),
                "{name}"
            );
            assert!(!is_server_vendor_attribute(SERVER, SERVER, name), "{name}");
            assert!(
                reject_server_vendor_attributes(SERVER, &{
                    let mut a = Attributes::default();
                    a.set_vendor_attribute(
                        VENDOR_ID_COSMIAN,
                        name,
                        VendorAttributeValue::Boolean(true),
                    );
                    a
                })
                .is_err(),
                "{name}"
            );
        }
    }

    #[test]
    fn read_only_reason_follows_operation() {
        for (operation, expected) in [
            (
                KmipOperation::AddAttribute,
                ErrorReason::Read_Only_Attribute,
            ),
            (
                KmipOperation::SetAttribute,
                ErrorReason::Read_Only_Attribute,
            ),
            (
                KmipOperation::ModifyAttribute,
                ErrorReason::Attribute_Read_Only,
            ),
            (
                KmipOperation::DeleteAttribute,
                ErrorReason::Attribute_Read_Only,
            ),
        ] {
            assert!(
                matches!(read_only_error(operation), KmsError::Kmip21Error(reason, _) if reason == expected),
                "{operation:?}"
            );
        }
    }

    #[test]
    fn rotation_interval_and_offset_are_kmip_intervals() {
        for attribute in [
            Attribute::RotateInterval(i64::MAX),
            Attribute::RotateInterval(-1),
            Attribute::RotateOffset(i64::MIN),
            Attribute::RotateOffset(i64::from(u32::MAX) + 1),
            Attribute::ProtectionPeriod(-1),
        ] {
            assert!(
                matches!(
                    check_rotation_attribute(&attribute, "SetAttribute"),
                    Err(KmsError::Kmip21Error(
                        ErrorReason::Invalid_Attribute_Value,
                        _
                    ))
                ),
                "{attribute:?}"
            );
        }
        for attribute in [
            Attribute::RotateInterval(0),
            Attribute::RotateInterval(i64::from(u32::MAX)),
            Attribute::RotateOffset(0),
            Attribute::ProtectionPeriod(i64::from(u32::MAX)),
        ] {
            assert!(
                check_rotation_attribute(&attribute, "SetAttribute").is_ok(),
                "{attribute:?}"
            );
        }
        // Every attribute-bearing operation (Import, DeriveKey, Certify, ...) bounds them too.
        let attrs = Attributes {
            protection_period: Some(i64::from(u32::MAX) + 1),
            ..Attributes::default()
        };
        assert!(matches!(
            check_attributes_rotate_name_type("Import", &attrs),
            Err(KmsError::Kmip21Error(
                ErrorReason::Invalid_Attribute_Value,
                _
            ))
        ));
    }

    #[test]
    fn rotate_name_uri_type_is_rejected_with_feature_not_supported() {
        use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::kmip_types::RotateName;

        let uri_attr =
            Attribute::RotateName(RotateName::new("urn:example:keyset", RotateNameType::URI));
        assert!(matches!(
            check_rotation_attribute(&uri_attr, "SetAttribute"),
            Err(KmsError::Kmip21Error(ErrorReason::Feature_Not_Supported, _))
        ));

        let uri_attrs = Attributes {
            rotate_name: Some(RotateName::new("urn:example:keyset", RotateNameType::URI)),
            ..Attributes::default()
        };
        assert!(matches!(
            check_attributes_rotate_name_type("Create", &uri_attrs),
            Err(KmsError::Kmip21Error(ErrorReason::Feature_Not_Supported, _))
        ));

        let text_attr = Attribute::RotateName(RotateName::text("valid-keyset"));
        check_rotation_attribute(&text_attr, "SetAttribute").unwrap();
    }

    #[test]
    fn rotate_name_without_value_is_only_a_locate_filter() {
        let type_only = RotateName::type_only(RotateNameType::UninterpretedTextString);
        assert!(matches!(
            check_rotation_attribute(&Attribute::RotateName(type_only.clone()), "SetAttribute"),
            Err(KmsError::Kmip21Error(
                ErrorReason::Invalid_Attribute_Value,
                _
            ))
        ));
        let attrs = Attributes {
            rotate_name: Some(type_only),
            ..Attributes::default()
        };
        assert!(matches!(
            check_attributes_rotate_name_type("Create", &attrs),
            Err(KmsError::Kmip21Error(
                ErrorReason::Invalid_Attribute_Value,
                _
            ))
        ));
    }
}
