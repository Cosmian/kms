//! KMIP Adjust Attribute (2.0 / 2.1 §6.1.3): increments, decrements or negates the value of a
//! single-instance attribute.
//!
//! Supported attributes:
//! - intervals (Protection Period, Rotate Interval, Rotate Offset): Increment and Decrement by
//!   the Adjustment Value (default 1); an absent value starts at 0 (§6.1.3); the result must
//!   stay within 0..=`u32::MAX` seconds, else `Numeric_Range`. Lease Time is read-only for
//!   clients (§4.30) and refused with `Read_Only_Attribute`;
//! - dates (Activation, Deactivation, Process Start and Protect Stop Date): Increment and
//!   Decrement by the Adjustment Value in seconds (default 1); an absent date is
//!   `Item_Not_Found`, as §6.1.3 assumes 0 only for numeric types and intervals;
//! - booleans (Sensitive, Extractable, Quantum Safe, Rotate Automatic): Negate only; an absent
//!   value counts as false.
//!
//! Any other adjustment is `Invalid_Data_Type`, a read-only attribute is `Read_Only_Attribute`
//! and a vendor attribute is `Feature_Not_Supported`, as is an HSM object. The adjusted value
//! goes through the Set Attribute rules, so its authorization (owner, Crypto Officer or Set
//! Attribute grant) and all its attribute rules apply unchanged.

use cosmian_kms_server_database::reexport::cosmian_kmip::{
    kmip_0::kmip_types::ErrorReason,
    kmip_2_1::{
        KmipOperation,
        kmip_attributes::{Attribute, Attributes},
        kmip_operations::{AdjustAttribute, AdjustAttributeResponse},
        kmip_types::{AdjustmentType, AdjustmentValue, AttributeReference, Tag, UniqueIdentifier},
    },
};
use time::{Duration, OffsetDateTime};

use super::{
    policy::{check_read_only, read_only_error},
    set::set_on_object,
};
use crate::{
    core::{
        KMS,
        operations::{
            key_ops::crypto_op::VERSIONED_UPDATE_MAX_ATTEMPTS,
            rekey::{reject_hsm_uid, versioned_update_op},
        },
        retrieve_object_utils::retrieve_object_for_operation,
        uid_utils::from_request,
    },
    error::KmsError,
    middlewares::UserId,
    result::KResult,
};

const OP_NAME: &str = "AdjustAttribute";

/// Executes Adjust Attribute. The value is read, adjusted and written conditionally on the
/// version read, and the cycle is retried on a `Conflict`: concurrent adjustments are never
/// lost.
pub(crate) async fn adjust_attribute(
    kms: &KMS,
    request: AdjustAttribute,
    user: &UserId,
) -> KResult<AdjustAttributeResponse> {
    let tag = standard_tag(&request.attribute_reference)?;
    check_read_only(Some(tag), KmipOperation::SetAttribute)?;
    let handle = from_request(request.unique_identifier.as_ref(), OP_NAME)?;
    // HSM objects keep no attribute store to adjust conditionally.
    reject_hsm_uid(handle, OP_NAME)?;
    for _ in 0..VERSIONED_UPDATE_MAX_ATTEMPTS {
        // `Database::atomic` invalidates the cache on `Conflict`, so a re-read is fresh.
        let snapshot = Box::pin(retrieve_object_for_operation(
            handle,
            KmipOperation::SetAttribute,
            kms,
            user,
        ))
        .await?;
        let new_attribute = adjusted(&request, snapshot.attributes())?;
        let (id, object, attributes) =
            set_on_object(kms, (*snapshot).clone(), new_attribute, user).await?;
        match kms
            .database
            .atomic(user, &[versioned_update_op(&snapshot, object, attributes)])
            .await
            .map_err(KmsError::from)
        {
            Ok(_) => {
                return Ok(AdjustAttributeResponse {
                    unique_identifier: UniqueIdentifier::TextString(id),
                });
            }
            Err(KmsError::Conflict(_)) => {}
            Err(e) => return Err(e),
        }
    }
    Err(KmsError::Conflict(format!(
        "{OP_NAME}: the attribute changed concurrently, retry the request"
    )))
}

fn standard_tag(reference: &AttributeReference) -> KResult<Tag> {
    match reference {
        AttributeReference::Standard(tag) => Ok(*tag),
        AttributeReference::Vendor(_) => Err(KmsError::NotSupported(format!(
            "{OP_NAME}: vendor attributes cannot be adjusted"
        ))),
    }
}

fn invalid_data_type(request: &AdjustAttribute) -> KmsError {
    KmsError::Kmip21Error(
        ErrorReason::Invalid_Data_Type,
        format!(
            "{OP_NAME}: {:?} does not apply to {}",
            request.adjustment_type, request.attribute_reference
        ),
    )
}

fn numeric_range(request: &AdjustAttribute) -> KmsError {
    KmsError::Kmip21Error(
        ErrorReason::Numeric_Range,
        format!(
            "{OP_NAME}: adjusting {} leaves its range",
            request.attribute_reference
        ),
    )
}

/// The signed amount of an Increment or Decrement (default 1).
fn amount(request: &AdjustAttribute) -> KResult<i64> {
    let value = match request.adjustment_value {
        None => 1,
        Some(AdjustmentValue::Integer(v)) => i64::from(v),
        Some(AdjustmentValue::LongInteger(v)) => v,
        Some(AdjustmentValue::Interval(v)) => i64::from(v),
    };
    match request.adjustment_type {
        AdjustmentType::Increment => Ok(value),
        AdjustmentType::Decrement => value.checked_neg().ok_or_else(|| numeric_range(request)),
        AdjustmentType::Negate => Err(invalid_data_type(request)),
    }
}

/// An interval (absent: 0) adjusted by the request, kept within 0..=`u32::MAX` seconds.
fn adjusted_interval(request: &AdjustAttribute, current: Option<i64>) -> KResult<i64> {
    current
        .unwrap_or(0)
        .checked_add(amount(request)?)
        .filter(|secs| u32::try_from(*secs).is_ok())
        .ok_or_else(|| numeric_range(request))
}

fn adjusted_date(
    request: &AdjustAttribute,
    current: Option<OffsetDateTime>,
) -> KResult<OffsetDateTime> {
    let secs = amount(request)?;
    let current = current.ok_or_else(|| {
        KmsError::Kmip21Error(
            ErrorReason::Item_Not_Found,
            format!(
                "{OP_NAME}: {} is not set on the object",
                request.attribute_reference
            ),
        )
    })?;
    current
        .checked_add(Duration::seconds(secs))
        .ok_or_else(|| numeric_range(request))
}

fn negated(request: &AdjustAttribute, current: Option<bool>) -> KResult<bool> {
    if request.adjustment_type == AdjustmentType::Negate {
        Ok(!current.unwrap_or(false))
    } else {
        Err(invalid_data_type(request))
    }
}

/// The new value of the attribute `request` adjusts, given the object's `current` attributes.
pub(super) fn adjusted(request: &AdjustAttribute, current: &Attributes) -> KResult<Attribute> {
    let tag = standard_tag(&request.attribute_reference)?;
    Ok(match tag {
        Tag::ProtectionPeriod => {
            Attribute::ProtectionPeriod(adjusted_interval(request, current.protection_period)?)
        }
        Tag::RotateInterval => {
            Attribute::RotateInterval(adjusted_interval(request, current.rotate_interval)?)
        }
        Tag::RotateOffset => {
            Attribute::RotateOffset(adjusted_interval(request, current.rotate_offset)?)
        }
        // KMIP 2.1 §4.30: "Modifiable by client: No"
        Tag::LeaseTime => return Err(read_only_error(KmipOperation::SetAttribute)),
        Tag::ActivationDate => {
            Attribute::ActivationDate(adjusted_date(request, current.activation_date)?)
        }
        Tag::DeactivationDate => {
            Attribute::DeactivationDate(adjusted_date(request, current.deactivation_date)?)
        }
        Tag::ProcessStartDate => {
            Attribute::ProcessStartDate(adjusted_date(request, current.process_start_date)?)
        }
        Tag::ProtectStopDate => {
            Attribute::ProtectStopDate(adjusted_date(request, current.protect_stop_date)?)
        }
        Tag::Sensitive => Attribute::Sensitive(negated(request, current.sensitive)?),
        Tag::Extractable => Attribute::Extractable(negated(request, current.extractable)?),
        Tag::QuantumSafe => Attribute::QuantumSafe(negated(request, current.quantum_safe)?),
        Tag::RotateAutomatic => {
            Attribute::RotateAutomatic(negated(request, current.rotate_automatic)?)
        }
        _ => return Err(invalid_data_type(request)),
    })
}

#[cfg(test)]
#[expect(
    clippy::panic_in_result_fn,
    reason = "Result-returning tests assert with assert!/assert_eq!"
)]
mod tests {
    use std::collections::HashSet;

    use cosmian_kms_server_database::reexport::cosmian_kmip::{
        kmip_0::kmip_types::ErrorReason,
        kmip_2_1::{
            KmipOperation,
            extra::tagging::{EMPTY_TAGS, VENDOR_ID_COSMIAN},
            kmip_attributes::{Attribute, Attributes},
            kmip_operations::AdjustAttribute,
            kmip_types::{
                AdjustmentType, AdjustmentValue, AttributeReference, CryptographicAlgorithm, Tag,
                UniqueIdentifier, VendorAttributeReference,
            },
            requests::symmetric_key_create_request,
        },
        time_normalize,
    };
    use time::Duration;

    use super::adjust_attribute;
    use crate::{
        core::KMS, error::KmsError, middlewares::UserId, result::KResult,
        tests::test_utils::test_kms,
    };

    fn request(
        tag: Tag,
        adjustment_type: AdjustmentType,
        value: Option<AdjustmentValue>,
    ) -> AdjustAttribute {
        AdjustAttribute {
            unique_identifier: None,
            attribute_reference: AttributeReference::Standard(tag),
            adjustment_type,
            adjustment_value: value,
        }
    }

    /// [`super::adjusted`] on an object carrying only `current` (or no attribute).
    fn adjust(request: &AdjustAttribute, current: Option<Attribute>) -> KResult<Attribute> {
        let attributes = current.map_or_else(Attributes::default, |a| Attributes::from(vec![a]));
        super::adjusted(request, &attributes)
    }

    fn reason(result: KResult<Attribute>) -> Option<ErrorReason> {
        match result.err()? {
            KmsError::Kmip21Error(reason, _) => Some(reason),
            _ => None,
        }
    }

    #[test]
    fn adjusts_intervals() -> KResult<()> {
        use AdjustmentType::{Decrement, Increment};
        // KMIPKit: Protection Period 100 + Interval 5 = 105.
        assert_eq!(
            adjust(
                &request(
                    Tag::ProtectionPeriod,
                    Increment,
                    Some(AdjustmentValue::Interval(5))
                ),
                Some(Attribute::ProtectionPeriod(100)),
            )?,
            Attribute::ProtectionPeriod(105)
        );
        assert_eq!(
            adjust(
                &request(
                    Tag::RotateInterval,
                    Increment,
                    Some(AdjustmentValue::Integer(7))
                ),
                Some(Attribute::RotateInterval(3)),
            )?,
            Attribute::RotateInterval(10)
        );
        assert_eq!(
            adjust(
                &request(
                    Tag::RotateOffset,
                    Decrement,
                    Some(AdjustmentValue::LongInteger(3))
                ),
                Some(Attribute::RotateOffset(10)),
            )?,
            Attribute::RotateOffset(7)
        );
        // Default amount 1; an absent value starts at 0.
        assert_eq!(
            adjust(&request(Tag::RotateOffset, Increment, None), None)?,
            Attribute::RotateOffset(1)
        );
        // Lease Time is read-only for clients.
        assert_eq!(
            reason(adjust(&request(Tag::LeaseTime, Increment, None), None)),
            Some(ErrorReason::Read_Only_Attribute)
        );
        assert_eq!(
            adjust(
                &request(Tag::ProtectionPeriod, Decrement, None),
                Some(Attribute::ProtectionPeriod(1))
            )?,
            Attribute::ProtectionPeriod(0)
        );
        // An interval never goes below 0 nor above u32::MAX.
        assert_eq!(
            reason(adjust(
                &request(Tag::ProtectionPeriod, Decrement, None),
                None
            )),
            Some(ErrorReason::Numeric_Range)
        );
        assert_eq!(
            reason(adjust(
                &request(Tag::ProtectionPeriod, Increment, None),
                Some(Attribute::ProtectionPeriod(i64::from(u32::MAX))),
            )),
            Some(ErrorReason::Numeric_Range)
        );
        assert_eq!(
            reason(adjust(
                &request(
                    Tag::RotateInterval,
                    Decrement,
                    Some(AdjustmentValue::LongInteger(i64::MIN))
                ),
                None,
            )),
            Some(ErrorReason::Numeric_Range)
        );
        Ok(())
    }

    #[test]
    fn adjusts_dates_and_booleans() -> KResult<()> {
        let now = time_normalize()?;
        assert_eq!(
            adjust(
                &request(
                    Tag::DeactivationDate,
                    AdjustmentType::Increment,
                    Some(AdjustmentValue::Interval(60))
                ),
                Some(Attribute::DeactivationDate(now)),
            )?,
            Attribute::DeactivationDate(now + Duration::seconds(60))
        );
        assert_eq!(
            adjust(
                &request(Tag::ProtectStopDate, AdjustmentType::Decrement, None),
                Some(Attribute::ProtectStopDate(now)),
            )?,
            Attribute::ProtectStopDate(now - Duration::seconds(1))
        );
        assert_eq!(
            reason(adjust(
                &request(Tag::ActivationDate, AdjustmentType::Increment, None),
                None
            )),
            Some(ErrorReason::Item_Not_Found)
        );
        assert_eq!(
            adjust(&request(Tag::Sensitive, AdjustmentType::Negate, None), None)?,
            Attribute::Sensitive(true)
        );
        assert_eq!(
            adjust(
                &request(Tag::RotateAutomatic, AdjustmentType::Negate, None),
                Some(Attribute::RotateAutomatic(true)),
            )?,
            Attribute::RotateAutomatic(false)
        );
        Ok(())
    }

    #[test]
    fn refuses_mismatched_adjustments() {
        for (tag, adjustment_type) in [
            (Tag::ProtectionPeriod, AdjustmentType::Negate),
            (Tag::ActivationDate, AdjustmentType::Negate),
            (Tag::Sensitive, AdjustmentType::Increment),
            (Tag::Name, AdjustmentType::Increment),
            (Tag::Comment, AdjustmentType::Negate),
        ] {
            assert_eq!(
                reason(adjust(&request(tag, adjustment_type, None), None)),
                Some(ErrorReason::Invalid_Data_Type),
                "{tag:?} {adjustment_type:?}"
            );
        }
        let vendor = AdjustAttribute {
            attribute_reference: AttributeReference::Vendor(VendorAttributeReference {
                vendor_identification: "x".to_owned(),
                attribute_name: "y".to_owned(),
            }),
            ..request(Tag::ProtectionPeriod, AdjustmentType::Increment, None)
        };
        assert!(matches!(
            adjust(&vendor, None),
            Err(KmsError::NotSupported(_))
        ));
    }

    async fn create_key(kms: &KMS, user: &UserId) -> KResult<UniqueIdentifier> {
        let mut request = symmetric_key_create_request(
            VENDOR_ID_COSMIAN,
            None,
            256,
            CryptographicAlgorithm::AES,
            EMPTY_TAGS,
            false,
            None,
        )?;
        request.attributes.protection_period = Some(100);
        Ok(kms.create(request, user).await?.unique_identifier)
    }

    #[tokio::test]
    async fn adjust_attribute_writes_through_set_attribute() -> KResult<()> {
        let kms = test_kms().await?;
        let owner = UserId::from("adjust_owner@example.com");
        let uid = create_key(&kms, &owner).await?;
        let with_uid = |tag, adjustment_type, value| AdjustAttribute {
            unique_identifier: Some(uid.clone()),
            ..request(tag, adjustment_type, value)
        };

        let response = adjust_attribute(
            &kms,
            with_uid(
                Tag::ProtectionPeriod,
                AdjustmentType::Increment,
                Some(AdjustmentValue::Interval(5)),
            ),
            &owner,
        )
        .await?;
        assert_eq!(response.unique_identifier, uid);
        let owm = kms
            .database
            .retrieve_object(&uid.to_string())
            .await?
            .expect("key");
        assert_eq!(owm.attributes().protection_period, Some(105));
        assert!(owm.attributes().last_change_date.is_some());

        // Read-only attributes are refused before anything is read.
        let result = adjust_attribute(
            &kms,
            with_uid(Tag::CryptographicLength, AdjustmentType::Increment, None),
            &owner,
        )
        .await;
        assert!(
            matches!(
                result,
                Err(KmsError::Kmip21Error(ErrorReason::Read_Only_Attribute, _))
            ),
            "{result:?}"
        );

        // Negate flips a Boolean, absent counting as false, with the Set Attribute rules.
        adjust_attribute(
            &kms,
            with_uid(Tag::Sensitive, AdjustmentType::Negate, None),
            &owner,
        )
        .await?;
        let owm = kms
            .database
            .retrieve_object(&uid.to_string())
            .await?
            .expect("key");
        assert_eq!(owm.attributes().sensitive, Some(true));

        // Without a Set Attribute grant, another user cannot adjust the key.
        let other = UserId::from("adjust_other@example.com");
        kms.database
            .grant_operations(
                &uid.to_string(),
                &other,
                HashSet::from([KmipOperation::GetAttributes]),
            )
            .await?;
        let result = adjust_attribute(
            &kms,
            with_uid(Tag::ProtectionPeriod, AdjustmentType::Increment, None),
            &other,
        )
        .await;
        assert!(
            matches!(
                result,
                Err(KmsError::Kmip21Error(ErrorReason::Object_Not_Found, _))
            ),
            "{result:?}"
        );
        let owm = kms
            .database
            .retrieve_object(&uid.to_string())
            .await?
            .expect("key");
        assert_eq!(owm.attributes().protection_period, Some(105));
        Ok(())
    }

    /// Two concurrent Increments both apply: neither overwrites the other.
    #[tokio::test]
    async fn concurrent_adjustments_are_not_lost() -> KResult<()> {
        let kms = test_kms().await?;
        let owner = UserId::from("adjust_race@example.com");
        let uid = create_key(&kms, &owner).await?;
        let increment = || AdjustAttribute {
            unique_identifier: Some(uid.clone()),
            ..request(
                Tag::ProtectionPeriod,
                AdjustmentType::Increment,
                Some(AdjustmentValue::Interval(5)),
            )
        };
        let (a, b) = tokio::join!(
            adjust_attribute(&kms, increment(), &owner),
            adjust_attribute(&kms, increment(), &owner)
        );
        a?;
        b?;
        let owm = kms
            .database
            .retrieve_object(&uid.to_string())
            .await?
            .expect("key");
        assert_eq!(owm.attributes().protection_period, Some(110));
        Ok(())
    }
}
