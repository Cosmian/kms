//! KMIP Get Usage Allocation (2.1 §6.1.23; 1.4 §4.18).
//!
//! The client obtains the right to use a key for `Usage Limits Count` units of protection it
//! performs itself. The server draws the allocation on the same Usage Limits Count as the
//! Encrypt, Sign and MAC it performs, with the same version-conditional update, so concurrent
//! allocations and operations can never overrun the Usage Limits Total.
//!
//! Authorization: the protecting operation of the key (Encrypt or MAC for a symmetric key, Sign
//! for a private key, Encrypt for a public key), decided by `user_has_permission` like the
//! cryptographic operations: the owner, an active Crypto Officer or a grantee (a `Get` grant
//! implies them) without OPA; the OPA policy when OPA is active.

use cosmian_kms_server_database::reexport::cosmian_kmip::{
    kmip_0::kmip_types::{CryptographicUsageMask, ErrorReason, State},
    kmip_2_1::{
        KmipOperation,
        kmip_objects::ObjectType,
        kmip_operations::{GetUsageAllocation, GetUsageAllocationResponse},
        kmip_types::UniqueIdentifier,
    },
    time_normalize,
};

use super::disable_key::ensure_enabled;
use crate::{
    core::{
        KMS,
        operations::rekey::reject_hsm_uid,
        retrieve_object_utils::{retrieve_object_for_operation, user_has_permission},
        uid_utils::from_request,
    },
    error::KmsError,
    middlewares::UserId,
    result::KResult,
};

const OP_NAME: &str = "GetUsageAllocation";

/// Executes Get Usage Allocation: consumes `usage_limits_count` units from the key's Usage
/// Limits Count, or fails with `Usage_Limit_Exceeded` when fewer remain.
pub(crate) async fn get_usage_allocation(
    kms: &KMS,
    request: GetUsageAllocation,
    user: &UserId,
) -> KResult<GetUsageAllocationResponse> {
    let count = request.usage_limits_count;
    if count <= 0 {
        return Err(KmsError::Kmip21Error(
            ErrorReason::Invalid_Field,
            format!("{OP_NAME}: the Usage Limits Count must be positive, got {count}"),
        ));
    }
    let handle = from_request(request.unique_identifier.as_ref(), OP_NAME)?;
    reject_hsm_uid(handle, OP_NAME)?;
    let owm = Box::pin(retrieve_object_for_operation(
        handle,
        KmipOperation::GetAttributes,
        kms,
        user,
    ))
    .await?;

    let protecting_operations: &[KmipOperation] = match owm.object().object_type() {
        ObjectType::SymmetricKey => &[KmipOperation::Encrypt, KmipOperation::MAC],
        ObjectType::PrivateKey => &[KmipOperation::Sign],
        ObjectType::PublicKey => &[KmipOperation::Encrypt],
        other => {
            return Err(KmsError::Kmip21Error(
                ErrorReason::Invalid_Object_Type,
                format!("{OP_NAME}: a {other} protects no data"),
            ));
        }
    };
    if !owm.has_usage_mask(
        CryptographicUsageMask::Encrypt
            | CryptographicUsageMask::Sign
            | CryptographicUsageMask::MACGenerate
            | CryptographicUsageMask::WrapKey,
        false,
    ) {
        return Err(KmsError::Kmip21Error(
            ErrorReason::Invalid_Object_Type,
            format!(
                "{OP_NAME}: the usage mask of {} allows no protecting operation",
                owm.id()
            ),
        ));
    }
    let mut authorized = false;
    for operation in protecting_operations {
        authorized = user_has_permission(user, Some(&owm), operation, kms).await?;
        if authorized {
            break;
        }
    }
    if !authorized {
        return Err(KmsError::Unauthorized(format!(
            "{OP_NAME}: user {user} may not use {} to protect data",
            owm.id()
        )));
    }

    if owm.effective_state() != State::Active {
        return Err(KmsError::Kmip21Error(
            ErrorReason::Wrong_Key_Lifecycle_State,
            format!("{OP_NAME}: {} is not Active", owm.id()),
        ));
    }
    // KMIP 2.1 §6.1.23: allocations are allowed after the Activation Date and before the
    // Protect Stop Date (the Process Start Date only bounds processing).
    let now = time_normalize()?;
    if owm
        .attributes()
        .protect_stop_date
        .is_some_and(|stop| now > stop)
    {
        return Err(KmsError::Kmip21Error(
            ErrorReason::Wrong_Key_Lifecycle_State,
            format!("{OP_NAME}: {} is past its Protect Stop Date", owm.id()),
        ));
    }
    kms.update_attributes_versioned(&owm, user, OP_NAME, |current, target| {
        // The conflict may come from a concurrent disable or limit change: re-check.
        ensure_enabled(current)?;
        let mut limits = current.attributes().usage_limits.clone().ok_or_else(|| {
            KmsError::Kmip21Error(
                ErrorReason::Attribute_Not_Found,
                format!("{OP_NAME}: {} has no Usage Limits", current.id()),
            )
        })?;
        if count > limits.remaining() {
            return Err(KmsError::Kmip21Error(
                ErrorReason::Usage_Limit_Exceeded,
                format!(
                    "{OP_NAME}: {count} units requested, {} remain",
                    limits.remaining()
                ),
            ));
        }
        limits.consume_units(count);
        target.usage_limits = Some(limits);
        target.last_change_date = Some(now);
        Ok(())
    })
    .await?;
    Ok(GetUsageAllocationResponse {
        unique_identifier: UniqueIdentifier::TextString(owm.id().to_owned()),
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
        kmip_0::kmip_types::{CryptographicUsageMask, ErrorReason},
        kmip_2_1::{
            KmipOperation,
            extra::tagging::{EMPTY_TAGS, VENDOR_ID_COSMIAN},
            kmip_operations::{Encrypt, GetUsageAllocation},
            kmip_types::{CryptographicAlgorithm, UniqueIdentifier, UsageLimits, UsageLimitsUnit},
            requests::symmetric_key_create_request,
        },
        time_normalize,
    };

    use super::get_usage_allocation;
    use crate::{
        core::KMS,
        error::KmsError,
        middlewares::UserId,
        result::KResult,
        tests::test_utils::{https_clap_config, opa_stub, test_kms, test_kms_with_config},
    };

    async fn create_key(
        kms: &KMS,
        user: &UserId,
        total: Option<i64>,
        mask: CryptographicUsageMask,
    ) -> KResult<UniqueIdentifier> {
        let mut request = symmetric_key_create_request(
            VENDOR_ID_COSMIAN,
            None,
            256,
            CryptographicAlgorithm::AES,
            EMPTY_TAGS,
            false,
            None,
        )?;
        request.attributes.cryptographic_usage_mask = Some(mask);
        request.attributes.usage_limits = total.map(|total| UsageLimits {
            usage_limits_unit: UsageLimitsUnit::Object,
            usage_limits_count: None,
            usage_limits_total: total,
        });
        Ok(kms.create(request, user).await?.unique_identifier)
    }

    fn allocate(uid: &UniqueIdentifier, count: i64) -> GetUsageAllocation {
        GetUsageAllocation {
            unique_identifier: Some(uid.clone()),
            usage_limits_count: count,
        }
    }

    async fn remaining(kms: &KMS, uid: &UniqueIdentifier) -> KResult<Option<i64>> {
        let owm = kms
            .database
            .retrieve_object(&uid.to_string())
            .await?
            .expect("key");
        assert_eq!(
            owm.object()
                .attributes()?
                .usage_limits
                .as_ref()
                .and_then(|l| l.usage_limits_count),
            owm.attributes()
                .usage_limits
                .as_ref()
                .and_then(|l| l.usage_limits_count),
            "the key-block copy must stay in step"
        );
        Ok(owm
            .attributes()
            .usage_limits
            .as_ref()
            .and_then(|l| l.usage_limits_count))
    }

    fn encrypt_mask() -> CryptographicUsageMask {
        CryptographicUsageMask::Encrypt | CryptographicUsageMask::Decrypt
    }

    #[tokio::test]
    async fn allocation_consumes_units_shared_with_encrypt() -> KResult<()> {
        let kms = test_kms().await?;
        let user = UserId::from("allocation_owner@example.com");
        let uid = create_key(&kms, &user, Some(1000), encrypt_mask()).await?;
        let before = time_normalize()?;

        get_usage_allocation(&kms, allocate(&uid, 10), &user).await?;
        assert_eq!(remaining(&kms, &uid).await?, Some(990));
        let owm = kms
            .database
            .retrieve_object(&uid.to_string())
            .await?
            .expect("key");
        assert!(
            owm.attributes()
                .last_change_date
                .is_some_and(|d| d >= before)
        );

        // Encrypt draws on the same Count.
        kms.encrypt(
            Encrypt {
                unique_identifier: Some(uid.clone()),
                data: Some(b"one object".to_vec().into()),
                ..Encrypt::default()
            },
            &user,
        )
        .await?;
        assert_eq!(remaining(&kms, &uid).await?, Some(989));

        // More than remains is refused and consumes nothing; exactly what remains is allowed.
        let result = get_usage_allocation(&kms, allocate(&uid, 990), &user).await;
        assert!(
            matches!(
                result,
                Err(KmsError::Kmip21Error(ErrorReason::Usage_Limit_Exceeded, _))
            ),
            "{result:?}"
        );
        assert_eq!(remaining(&kms, &uid).await?, Some(989));
        get_usage_allocation(&kms, allocate(&uid, 989), &user).await?;
        assert_eq!(remaining(&kms, &uid).await?, Some(0));
        Ok(())
    }

    #[tokio::test]
    async fn concurrent_allocations_never_overrun_the_total() -> KResult<()> {
        let kms = test_kms().await?;
        let user = UserId::from("allocation_race@example.com");
        let uid = create_key(&kms, &user, Some(1000), encrypt_mask()).await?;
        let (a, b) = tokio::join!(
            get_usage_allocation(&kms, allocate(&uid, 600), &user),
            get_usage_allocation(&kms, allocate(&uid, 600), &user)
        );
        assert!(a.is_ok() != b.is_ok(), "exactly one succeeds: {a:?} {b:?}");
        assert_eq!(remaining(&kms, &uid).await?, Some(400));
        Ok(())
    }

    #[tokio::test]
    async fn allocation_refusals() -> KResult<()> {
        let kms = test_kms().await?;
        let owner = UserId::from("allocation_refusals@example.com");
        let uid = create_key(&kms, &owner, Some(1000), encrypt_mask()).await?;

        for count in [0, -1] {
            let result = get_usage_allocation(&kms, allocate(&uid, count), &owner).await;
            assert!(
                matches!(
                    result,
                    Err(KmsError::Kmip21Error(ErrorReason::Invalid_Field, _))
                ),
                "{count}: {result:?}"
            );
        }

        let unlimited = create_key(&kms, &owner, None, encrypt_mask()).await?;
        let result = get_usage_allocation(&kms, allocate(&unlimited, 1), &owner).await;
        assert!(
            matches!(
                result,
                Err(KmsError::Kmip21Error(ErrorReason::Attribute_Not_Found, _))
            ),
            "{result:?}"
        );

        let decrypt_only =
            create_key(&kms, &owner, Some(10), CryptographicUsageMask::Decrypt).await?;
        let result = get_usage_allocation(&kms, allocate(&decrypt_only, 1), &owner).await;
        assert!(
            matches!(
                result,
                Err(KmsError::Kmip21Error(ErrorReason::Invalid_Object_Type, _))
            ),
            "{result:?}"
        );

        // A user granted only GetAttributes may read the key, not allocate its usage.
        let reader = UserId::from("allocation_reader@example.com");
        kms.database
            .grant_operations(
                &uid.to_string(),
                &reader,
                HashSet::from([KmipOperation::GetAttributes]),
            )
            .await?;
        let result = get_usage_allocation(&kms, allocate(&uid, 1), &reader).await;
        assert!(
            matches!(result, Err(KmsError::Unauthorized(_))),
            "{result:?}"
        );
        // An Encrypt grant is enough.
        let encryptor = UserId::from("allocation_encrypter@example.com");
        kms.database
            .grant_operations(
                &uid.to_string(),
                &encryptor,
                HashSet::from([KmipOperation::Encrypt, KmipOperation::GetAttributes]),
            )
            .await?;
        get_usage_allocation(&kms, allocate(&uid, 1), &encryptor).await?;
        assert_eq!(remaining(&kms, &uid).await?, Some(999));
        Ok(())
    }

    /// With OPA active, the policy decides the protecting operation: ownership does not bypass
    /// a denial, and an allow of any one protecting operation is enough without a grant.
    #[tokio::test]
    async fn opa_decides_the_protecting_operation() -> KResult<()> {
        for allowed in [false, true] {
            let allow: fn(&str) -> bool = if allowed {
                |op| matches!(op, "create" | "get_attributes" | "mac")
            } else {
                |op| matches!(op, "create" | "get_attributes")
            };
            let mut config = https_clap_config();
            config.opa.opa_url = Some(opa_stub(allow).await?);
            config.opa.opa_mode = "exclusive".to_owned();
            let kms = test_kms_with_config(config).await?;
            let owner = UserId::from("allocation_opa_owner@example.com");
            let stranger = UserId::from("allocation_opa_stranger@example.com");
            let uid = create_key(&kms, &owner, Some(100), encrypt_mask()).await?;
            for user in [&owner, &stranger] {
                let result = get_usage_allocation(&kms, allocate(&uid, 1), user).await;
                if allowed {
                    result?;
                } else {
                    assert!(
                        matches!(result, Err(KmsError::Unauthorized(_))),
                        "{user}: {result:?}"
                    );
                }
            }
            let expected = if allowed { 98 } else { 100 };
            assert_eq!(remaining(&kms, &uid).await?, Some(expected));
        }
        Ok(())
    }

    #[tokio::test]
    async fn allocation_requires_an_active_key() -> KResult<()> {
        let kms = test_kms().await?;
        let user = UserId::from("allocation_state@example.com");
        let mut request = symmetric_key_create_request(
            VENDOR_ID_COSMIAN,
            None,
            256,
            CryptographicAlgorithm::AES,
            EMPTY_TAGS,
            false,
            None,
        )?;
        request.attributes.activation_date = Some(time_normalize()? + time::Duration::hours(1));
        request.attributes.usage_limits = Some(UsageLimits {
            usage_limits_unit: UsageLimitsUnit::Object,
            usage_limits_count: None,
            usage_limits_total: 10,
        });
        let uid = kms.create(request, &user).await?.unique_identifier;
        let result = get_usage_allocation(&kms, allocate(&uid, 1), &user).await;
        assert!(
            matches!(
                result,
                Err(KmsError::Kmip21Error(
                    ErrorReason::Wrong_Key_Lifecycle_State,
                    _
                ))
            ),
            "{result:?}"
        );
        Ok(())
    }

    /// KMIP 2.1 §6.1.23: no allocation after the Protect Stop Date; a Process Start Date in the
    /// future does not prevent one.
    #[tokio::test]
    async fn allocation_is_bounded_by_the_protect_stop_date_only() -> KResult<()> {
        let kms = test_kms().await?;
        let user = UserId::from("allocation_protect_stop@example.com");
        let now = time_normalize()?;
        let limited_key = |protect_stop_date, process_start_date| -> KResult<_> {
            let mut request = symmetric_key_create_request(
                VENDOR_ID_COSMIAN,
                None,
                256,
                CryptographicAlgorithm::AES,
                EMPTY_TAGS,
                false,
                None,
            )?;
            request.attributes.cryptographic_usage_mask = Some(encrypt_mask());
            request.attributes.protect_stop_date = protect_stop_date;
            request.attributes.process_start_date = process_start_date;
            request.attributes.usage_limits = Some(UsageLimits {
                usage_limits_unit: UsageLimitsUnit::Object,
                usage_limits_count: None,
                usage_limits_total: 10,
            });
            Ok(request)
        };

        let expired = kms
            .create(
                limited_key(Some(now - time::Duration::hours(1)), None)?,
                &user,
            )
            .await?
            .unique_identifier;
        let result = get_usage_allocation(&kms, allocate(&expired, 1), &user).await;
        assert!(
            matches!(
                result,
                Err(KmsError::Kmip21Error(
                    ErrorReason::Wrong_Key_Lifecycle_State,
                    _
                ))
            ),
            "{result:?}"
        );

        let not_started = kms
            .create(
                limited_key(None, Some(now + time::Duration::hours(1)))?,
                &user,
            )
            .await?
            .unique_identifier;
        get_usage_allocation(&kms, allocate(&not_started, 1), &user).await?;
        assert_eq!(remaining(&kms, &not_started).await?, Some(9));
        Ok(())
    }
}
