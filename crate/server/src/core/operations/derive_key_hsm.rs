//! KMIP `DeriveKey` with the `NIST800_108C` method (issue #1715).
//!
//! The base key is a derive-only AES-256 master key (MK) that lives in an HSM. The HSM derives
//! the key with NIST SP 800-108r1 counter mode and wraps it under a distribution KEK (`KEK_S`)
//! before it leaves: the KMS stores the wrapped blob as an `hsm-bound` object and never holds the
//! plaintext. The same derivation is replayed by Re-Key with the next counter
//! (see [`derive_hsm_bound_key`]).

use std::collections::HashSet;

use cosmian_kms_server_database::reexport::{
    cosmian_kmip::{
        kmip_0::kmip_types::{CryptographicUsageMask, ErrorReason, State},
        kmip_2_1::{
            KmipOperation,
            extra::sp800_108::{derived_from_tag, parse_derivation_data},
            kmip_attributes::Attributes,
            kmip_data_structures::{KeyBlock, KeyValue, KeyWrappingData},
            kmip_objects::{Object, ObjectType, SymmetricKey},
            kmip_operations::{DeriveKey, DeriveKeyResponse},
            kmip_types::{
                CryptographicAlgorithm, EncodingOption, EncryptionKeyInformation, KeyFormatType,
                LinkType, LinkedObjectIdentifier, UniqueIdentifier, WrappingMethod,
            },
        },
    },
    cosmian_kms_interfaces::{CryptoAlgorithm, Sp800108Derivation},
};
use cosmian_logger::debug;
use time::OffsetDateTime;

use super::derive_key::requested_derived_object_id;
use crate::{
    core::{
        KMS,
        retrieve_object_utils::user_has_permission,
        uid_utils::{ObjectHandle, resolve_uid_or_keyset},
    },
    error::KmsError,
    kms_bail,
    middlewares::UserId,
    result::KResult,
};

/// A derivation to run in an HSM and store as an `hsm-bound` wrapped key.
pub(crate) struct HsmDerivation<'a> {
    /// The master key generation to derive from (`hsm::<prefix>::<slot>::<id>[@N]`).
    pub base_uid: &'a str,
    /// The distribution KEK (`KEK_S`), on the same HSM slot as the master key.
    pub kek_uid: &'a str,
    pub label: &'a [u8],
    pub counter: u32,
    pub length_in_bits: usize,
}

/// The derived key as it is stored: wrapped under `KEK_S`, tagged `hsm-bound`.
pub(crate) struct HsmDerivedKey {
    pub object: Object,
    pub attributes: Attributes,
    pub tags: HashSet<String>,
}

/// `DeriveKey` with `NIST800_108C`: derive in the HSM, store the key wrapped under `KEK_S`.
pub(crate) async fn derive_key_nist800_108c(
    kms: &KMS,
    request: DeriveKey,
    user: &UserId,
) -> KResult<DeriveKeyResponse> {
    let [base_identifier] = request.object_unique_identifier.as_slice() else {
        kms_bail!(KmsError::InvalidRequest(
            "DeriveKey: exactly one base object identifier is required for NIST800-108-C"
                .to_owned()
        ));
    };
    let base_handle = ObjectHandle::try_from(base_identifier)?;
    if !base_handle.is_hsm() {
        kms_bail!(KmsError::Kmip21Error(
            ErrorReason::Feature_Not_Supported,
            "NIST800-108-C is only supported for HSM base keys".to_owned()
        ));
    }

    let params = &request.derivation_parameters;
    if params.salt.is_some()
        || params.initialization_vector.is_some()
        || params.iteration_count.is_some()
        || params.cryptographic_parameters.is_some()
    {
        kms_bail!(KmsError::Kmip21Error(
            ErrorReason::Invalid_Field,
            "DeriveKey: NIST800-108-C takes only the Derivation Data (Label || 0x00 || \
             [counter]_32); Salt, IV, Iteration Count and Cryptographic Parameters must be absent"
                .to_owned()
        ));
    }
    let derivation_data = params.derivation_data.as_deref().ok_or_else(|| {
        KmsError::Kmip21Error(
            ErrorReason::Invalid_Field,
            "DeriveKey: NIST800-108-C requires the Derivation Data (Label || 0x00 || [counter]_32)"
                .to_owned(),
        )
    })?;
    let (label, counter) = parse_derivation_data(derivation_data)
        .map_err(|e| KmsError::Kmip21Error(ErrorReason::Invalid_Field, e.to_string()))?;

    if request.object_type != ObjectType::SymmetricKey {
        kms_bail!(KmsError::Kmip21Error(
            ErrorReason::Invalid_Object_Type,
            "DeriveKey: NIST800-108-C derives a SymmetricKey".to_owned()
        ));
    }
    let mut attributes = request.attributes.clone();
    if attributes
        .cryptographic_algorithm
        .is_some_and(|algorithm| algorithm != CryptographicAlgorithm::AES)
    {
        kms_bail!(KmsError::Kmip21Error(
            ErrorReason::Invalid_Attribute_Value,
            "DeriveKey: NIST800-108-C derives AES keys".to_owned()
        ));
    }
    let length_in_bits = match attributes.cryptographic_length {
        Some(bits @ (128 | 256)) => usize::try_from(bits)?,
        _ => kms_bail!(KmsError::Kmip21Error(
            ErrorReason::Invalid_Attribute_Value,
            "DeriveKey: NIST800-108-C needs a Cryptographic Length of 128 or 256 bits".to_owned()
        )),
    };
    let kek_uid = attributes
        .remove_wrapping_key_id(kms.vendor_id())
        .ok_or_else(|| {
            KmsError::Kmip21Error(
                ErrorReason::Missing_Data,
                "DeriveKey: NIST800-108-C requires the wrapping_key_id vendor attribute (the \
                 distribution KEK on the master key's HSM slot)"
                    .to_owned(),
            )
        })?;
    let usage_mask = attributes
        .cryptographic_usage_mask
        .unwrap_or(CryptographicUsageMask::Encrypt | CryptographicUsageMask::Decrypt);

    // Resolve the keyset head (`hsm::A::0::mk` is the latest generation) or `@N`.
    let base_uid = resolve_uid_or_keyset(base_handle, "DeriveKey", kms, user)
        .await?
        .unwrap_or_else(|| base_handle.as_str().to_owned());
    check_master_key(kms, user, &base_uid).await?;

    let keyset_base = ObjectHandle::from(base_uid.as_str())
        .hsm_parts()?
        .full_base_uid();
    let family = derived_family(kms, user, &keyset_base).await?;
    if let Some((existing_uid, _)) = family.iter().find(|(_, existing)| {
        existing.derivation_counter(kms.vendor_id()) == Some(counter)
            && existing.derivation_label(kms.vendor_id()) == Some(label)
            && existing.cryptographic_length == attributes.cryptographic_length
            && existing.get_link(LinkType::DerivationBaseObjectLink)
                == Some(LinkedObjectIdentifier::TextString(base_uid.clone()))
            && wrapping_kek(existing).as_deref() == Some(kek_uid.as_str())
    }) {
        kms_bail!(KmsError::Kmip21Error(
            ErrorReason::Invalid_Field,
            format!(
                "DeriveKey: {existing_uid} already holds the key derived from {base_uid} with \
                 this label, counter, length and wrapping key"
            )
        ));
    }

    let uid = requested_derived_object_id(&request.attributes);
    // An `hsm::` identifier would route the create to the HSM, which would ignore the wrapped
    // blob and generate an unrelated random key: the derived key is stored in the database.
    if ObjectHandle::from(uid.as_str()).is_hsm() {
        kms_bail!(KmsError::Kmip21Error(
            ErrorReason::Invalid_Field,
            "DeriveKey: the derived key is stored in the database; its identifier cannot be an \
             hsm:: identifier (import it into an HSM instead)"
                .to_owned()
        ));
    }
    let mut derived = derive_hsm_bound_key(
        kms,
        user,
        &HsmDerivation {
            base_uid: &base_uid,
            kek_uid: &kek_uid,
            label,
            counter,
            length_in_bits,
        },
        usage_mask,
    )
    .await?;
    // Keep the requested names and tags next to the system `_derived_from` tag.
    derived.attributes.name = attributes.name.take();
    // `_`-prefixed tags are system tags: a user-supplied `_derived_from` would pollute a family.
    let user_tags = attributes.get_tags(kms.vendor_id());
    Attributes::check_user_tags(&user_tags)?;
    derived.tags.extend(user_tags);
    derived
        .attributes
        .set_tags(kms.vendor_id(), &derived.tags)?;
    kms.constraints
        .check(ObjectType::SymmetricKey, &derived.attributes)?;
    let uid = kms
        .database
        .create(
            Some(uid),
            user,
            &derived.object,
            &derived.attributes,
            &derived.tags,
        )
        .await
        .map_err(|e| {
            KmsError::InvalidRequest(format!("DeriveKey: failed to store derived object: {e}"))
        })?;
    debug!("DeriveKey NIST800-108-C stored {uid}");
    Ok(DeriveKeyResponse {
        unique_identifier: UniqueIdentifier::TextString(uid),
    })
}

/// The checks every derivation from a master key passes, `DeriveKey` and the re-derivation of
/// Re-Key alike: the caller holds `DeriveKey` on it (an unauthorized caller gets the answer of a
/// missing object), and it is Active, inside its process window, usable for `DeriveKey` and an
/// AES-256 symmetric key.
async fn check_master_key(kms: &KMS, user: &UserId, base_uid: &str) -> KResult<()> {
    let Some(base) = kms.database.retrieve_object(base_uid).await? else {
        kms_bail!(KmsError::Kmip21Error(
            ErrorReason::Object_Not_Found,
            format!("object not found for identifier {base_uid}")
        ))
    };
    if !user_has_permission(user, Some(&base), &KmipOperation::DeriveKey, kms).await? {
        // Same answer as for a missing object: an unauthorized caller learns nothing.
        kms_bail!(KmsError::Kmip21Error(
            ErrorReason::Object_Not_Found,
            format!("object not found for identifier {base_uid}")
        ));
    }
    // Level 1 of the guarantees: the master key bytes must stay unreadable from the HSM. An
    // exportable HSM key carries no Sensitive attribute: anything but `true` is refused.
    if base.attributes().sensitive != Some(true) {
        kms_bail!(KmsError::Kmip21Error(
            ErrorReason::Invalid_Object_Type,
            "DeriveKey: the NIST800-108-C master key must be sensitive".to_owned()
        ));
    }
    base.check_process_window()?;
    let base_state = base.effective_state();
    if base_state != State::Active {
        kms_bail!(KmsError::Kmip21Error(
            ErrorReason::Wrong_Key_Lifecycle_State,
            format!("DeriveKey: base object state {base_state:?} is not accepted (must be Active)")
        ));
    }
    if !base
        .attributes()
        .is_usage_authorized_for(CryptographicUsageMask::DeriveKey)?
    {
        kms_bail!(KmsError::Kmip21Error(
            ErrorReason::Incompatible_Cryptographic_Usage_Mask,
            "DeriveKey: base object does not have DeriveKey usage mask".to_owned()
        ));
    }
    if base.object().object_type() != ObjectType::SymmetricKey
        || base
            .attributes()
            .cryptographic_length
            .is_some_and(|bits| bits != 256)
    {
        kms_bail!(KmsError::Kmip21Error(
            ErrorReason::Invalid_Object_Type,
            "DeriveKey: the NIST800-108-C master key must be an AES-256 symmetric key".to_owned()
        ));
    }
    Ok(())
}

/// The KEK a stored wrapped key names, if any.
fn wrapping_kek(attributes: &Attributes) -> Option<String> {
    match attributes.get_link(LinkType::WrappingKeyLink)? {
        LinkedObjectIdentifier::TextString(uid) => Some(uid),
        _ => None,
    }
}

/// Run the derivation in the HSM that holds `derivation.base_uid` and build the `hsm-bound`
/// object that stores the result wrapped under `derivation.kek_uid`.
///
/// The caller must hold `Encrypt` on the KEK (the same grant as any wrapping with an HSM key).
/// The returned attributes carry the lifecycle state, the derivation metadata, the
/// `DerivationBaseObjectLink` and the `_derived_from` tag.
pub(crate) async fn derive_hsm_bound_key(
    kms: &KMS,
    user: &UserId,
    derivation: &HsmDerivation<'_>,
    usage_mask: CryptographicUsageMask,
) -> KResult<HsmDerivedKey> {
    let HsmDerivation {
        base_uid,
        kek_uid,
        label,
        counter,
        length_in_bits,
    } = *derivation;
    if !kms
        .is_user_authorized_with_get_wildcard(kek_uid, user, KmipOperation::Encrypt)
        .await?
    {
        return Err(KmsError::Unauthorized(format!(
            "The user {user} does not have the permission to wrap with the key {kek_uid}"
        )));
    }
    let base_parts = ObjectHandle::from(base_uid).hsm_parts()?;
    let wrapped = {
        let oracles = kms.crypto_oracles.read().await;
        let oracle = oracles.get(&base_parts.prefix).ok_or_else(|| {
            KmsError::InvalidRequest(format!(
                "DeriveKey: unknown crypto oracle prefix: {}",
                base_parts.prefix
            ))
        })?;
        oracle
            .derive_and_wrap(
                base_uid,
                kek_uid,
                Sp800108Derivation {
                    label,
                    counter,
                    length_in_bits,
                },
            )
            .await?
    };

    let vendor_id = kms.vendor_id();
    let now = OffsetDateTime::now_utc()
        .replace_millisecond(0)
        .map_err(|e| KmsError::InvalidRequest(e.to_string()))?;
    let length = i32::try_from(length_in_bits)?;
    let mut attributes = Attributes {
        object_type: Some(ObjectType::SymmetricKey),
        cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
        cryptographic_length: Some(length),
        cryptographic_usage_mask: Some(usage_mask),
        sensitive: Some(true),
        extractable: Some(false),
        state: Some(State::Active),
        initial_date: Some(now),
        original_creation_date: Some(now),
        last_change_date: Some(now),
        activation_date: Some(now),
        ..Attributes::default()
    };
    attributes.set_hsm_bound(vendor_id);
    attributes.set_derivation(vendor_id, label, counter);
    attributes.set_link(
        LinkType::DerivationBaseObjectLink,
        LinkedObjectIdentifier::TextString(base_uid.to_owned()),
    );
    attributes.set_link(
        LinkType::WrappingKeyLink,
        LinkedObjectIdentifier::TextString(kek_uid.to_owned()),
    );
    let tags = HashSet::from([derived_from_tag(&base_parts.full_base_uid())]);
    attributes.set_tags(vendor_id, &tags)?;

    let object = Object::SymmetricKey(SymmetricKey {
        key_block: KeyBlock {
            key_format_type: KeyFormatType::Raw,
            key_compression_type: None,
            key_value: Some(KeyValue::ByteString(wrapped.into())),
            cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
            cryptographic_length: Some(length),
            key_wrapping_data: Some(KeyWrappingData {
                wrapping_method: WrappingMethod::Encrypt,
                encryption_key_information: Some(EncryptionKeyInformation {
                    unique_identifier: UniqueIdentifier::TextString(kek_uid.to_owned()),
                    cryptographic_parameters: Some(CryptoAlgorithm::AesKeyWrapPad.to_kmip()),
                }),
                mac_signature_key_information: None,
                mac_signature: None,
                iv_counter_nonce: None,
                encoding_option: Some(EncodingOption::NoEncoding),
            }),
        },
    });
    Ok(HsmDerivedKey {
        object,
        attributes,
        tags,
    })
}

/// Every `hsm-bound` key of `user` derived from the master keyset `keyset_base`
/// (`hsm::<prefix>::<slot>::<id>`, no generation), with their attributes.
///
/// Destroyed keys are included: their counters stay taken, so neither `DeriveKey` nor Re-Key can
/// re-derive (resurrect) a destroyed key's material. A key removed from the database (Destroy
/// with `remove`) loses that protection.
///
/// Known limitation: the scan is per owner. Two users deriving the same (master key, label,
/// counter, length, `KEK_S`) are not told apart, and Re-Key picks the next counter among the
/// caller's own keys. The result is a duplicate of the same key, never a disclosure; the
/// uniqueness check is best-effort, as it already is across cluster nodes.
pub(crate) async fn derived_family(
    kms: &KMS,
    user: &UserId,
    keyset_base: &str,
) -> KResult<Vec<(String, Attributes)>> {
    let tags = HashSet::from([derived_from_tag(keyset_base)]);
    let mut family = Vec::new();
    // `_derived_from` tags exist only on database rows.
    for uid in kms.database.list_main_store_uids_for_tags(&tags).await? {
        let Some(owm) = kms.database.retrieve_object(&uid).await? else {
            continue;
        };
        if owm.owner() == user {
            family.push((uid, owm.attributes().clone()));
        }
    }
    Ok(family)
}

/// What Re-Key needs to repeat a derivation: read from the stored `hsm-bound` key.
struct DerivationSource {
    label: Vec<u8>,
    counter: u32,
    kek_uid: String,
    /// `hsm::<prefix>::<slot>::<id>` of the master key keyset (no generation).
    keyset_base: String,
    length_in_bits: usize,
    usage_mask: CryptographicUsageMask,
}

impl DerivationSource {
    fn of(kms: &KMS, object: &Object, attributes: &Attributes) -> KResult<Self> {
        let vendor_id = kms.vendor_id();
        let refused = |what: &str| {
            KmsError::InvalidRequest(format!(
                "ReKey: the hsm-bound object has no {what}: only a key derived with NIST800-108-C \
                 can be re-keyed"
            ))
        };
        let label = attributes
            .derivation_label(vendor_id)
            .ok_or_else(|| refused("derivation label"))?
            .to_vec();
        let counter = attributes
            .derivation_counter(vendor_id)
            .ok_or_else(|| refused("derivation counter"))?;
        let kek_uid = object
            .wrapping_key_uid()
            .ok_or_else(|| refused("wrapping key"))?;
        let Some(LinkedObjectIdentifier::TextString(base_uid)) =
            attributes.get_link(LinkType::DerivationBaseObjectLink)
        else {
            return Err(refused("derivation base object link"));
        };
        let length_in_bits = attributes
            .cryptographic_length
            .and_then(|bits| usize::try_from(bits).ok())
            .ok_or_else(|| refused("cryptographic length"))?;
        Ok(Self {
            label,
            counter,
            kek_uid,
            keyset_base: ObjectHandle::from(base_uid.as_str())
                .hsm_parts()?
                .full_base_uid(),
            length_in_bits,
            usage_mask: attributes
                .cryptographic_usage_mask
                .unwrap_or(CryptographicUsageMask::Encrypt | CryptographicUsageMask::Decrypt),
        })
    }
}

/// Fail unless the `hsm-bound` key can be re-derived by [`rederive_hsm_bound_key`].
pub(crate) fn check_rederivable(
    kms: &KMS,
    object: &Object,
    attributes: &Attributes,
) -> KResult<()> {
    DerivationSource::of(kms, object, attributes).map(|_| ())
}

/// Re-Key of an `hsm-bound` derived key: derive again, with the same label, length, usage and
/// `KEK_S`, from the latest generation of the master key keyset and with the counter after the
/// highest one the family already uses.
pub(crate) async fn rederive_hsm_bound_key(
    kms: &KMS,
    user: &UserId,
    object: &Object,
    attributes: &Attributes,
) -> KResult<HsmDerivedKey> {
    let source = DerivationSource::of(kms, object, attributes)?;
    let vendor_id = kms.vendor_id();
    let latest = resolve_uid_or_keyset(
        ObjectHandle::from(source.keyset_base.as_str()),
        "ReKey",
        kms,
        user,
    )
    .await?
    .unwrap_or_else(|| source.keyset_base.clone());
    check_master_key(kms, user, &latest).await?;
    let highest = derived_family(kms, user, &source.keyset_base)
        .await?
        .iter()
        .filter(|(_, family)| {
            family.derivation_label(vendor_id) == Some(source.label.as_slice())
                && wrapping_kek(family).as_deref() == Some(source.kek_uid.as_str())
        })
        .filter_map(|(_, family)| family.derivation_counter(vendor_id))
        .fold(source.counter, u32::max);
    let counter = highest.checked_add(1).ok_or_else(|| {
        KmsError::InvalidRequest(
            "ReKey: the derivation counter space (u32) of this key family is exhausted".to_owned(),
        )
    })?;
    let mut derived = derive_hsm_bound_key(
        kms,
        user,
        &HsmDerivation {
            base_uid: &latest,
            kek_uid: &source.kek_uid,
            label: &source.label,
            counter,
            length_in_bits: source.length_in_bits,
        },
        source.usage_mask,
    )
    .await?;
    derived.tags.extend(attributes.get_tags(vendor_id));
    derived.attributes.set_tags(vendor_id, &derived.tags)?;
    Ok(derived)
}

#[cfg(test)]
#[expect(
    clippy::panic_in_result_fn,
    reason = "Result-returning tests assert with assert!/assert_eq!"
)]
mod tests {
    use cosmian_kms_server_database::reexport::cosmian_kmip::{
        kmip_0::kmip_types::ErrorReason,
        kmip_2_1::{
            extra::sp800_108::encode_derivation_data,
            kmip_attributes::Attributes,
            kmip_data_structures::DerivationParameters,
            kmip_objects::ObjectType,
            kmip_operations::DeriveKey,
            kmip_types::{DerivationMethod, UniqueIdentifier},
        },
    };

    use crate::{
        core::operations::derive_key::derive_key, error::KmsError, middlewares::UserId,
        result::KResult,
    };

    fn request(base: &str, parameters: DerivationParameters) -> DeriveKey {
        DeriveKey {
            object_type: ObjectType::SymmetricKey,
            object_unique_identifier: vec![UniqueIdentifier::TextString(base.to_owned())],
            derivation_method: DerivationMethod::NIST800_108C,
            derivation_parameters: parameters,
            attributes: Attributes::default(),
        }
    }

    /// There is no software SP 800-108 path: a database base key is refused with the documented
    /// reason, whatever the rest of the request says.
    #[tokio::test]
    async fn nist800_108c_on_a_database_key_is_not_supported() -> KResult<()> {
        let kms = crate::tests::test_utils::test_kms().await?;
        let user = UserId::from("nist800_108c_db_key@example.com");
        let data = encode_derivation_data(b"payments", 42)
            .map_err(|e| KmsError::InvalidRequest(e.to_string()))?;
        let err = derive_key(
            &kms,
            request(
                "a-database-key",
                DerivationParameters {
                    derivation_data: Some(data.as_slice().into()),
                    ..DerivationParameters::default()
                },
            ),
            &user,
        )
        .await
        .expect_err("a database base key must be refused");
        assert!(
            matches!(
                &err,
                KmsError::Kmip21Error(ErrorReason::Feature_Not_Supported, m)
                    if m.contains("only supported for HSM base keys")
            ),
            "{err:?}"
        );
        Ok(())
    }

    /// Parameters that NIST800-108-C does not use, or derivation data that is not
    /// `Label || 0x00 || [counter]_32`, are `Invalid_Field` before any HSM is reached.
    #[tokio::test]
    async fn nist800_108c_rejects_malformed_parameters() -> KResult<()> {
        let kms = crate::tests::test_utils::test_kms().await?;
        let user = UserId::from("nist800_108c_params@example.com");
        let good = encode_derivation_data(b"payments", 42)
            .map_err(|e| KmsError::InvalidRequest(e.to_string()))?;
        let cases = [
            DerivationParameters {
                derivation_data: Some(good.as_slice().into()),
                salt: Some([1_u8; 16].as_slice().into()),
                ..DerivationParameters::default()
            },
            DerivationParameters {
                derivation_data: Some(good.as_slice().into()),
                iteration_count: Some(1000),
                ..DerivationParameters::default()
            },
            DerivationParameters::default(),
            // no counter
            DerivationParameters {
                derivation_data: Some(b"payments".as_slice().into()),
                ..DerivationParameters::default()
            },
            // 0x00 inside the label
            DerivationParameters {
                derivation_data: Some([b'a', 0, b'b', 0, 0, 0, 0, 1].as_slice().into()),
                ..DerivationParameters::default()
            },
        ];
        for parameters in cases {
            let err = derive_key(&kms, request("hsm::0::mk", parameters), &user)
                .await
                .expect_err("malformed NIST800-108-C request");
            assert!(
                matches!(&err, KmsError::Kmip21Error(ErrorReason::Invalid_Field, _)),
                "{err:?}"
            );
        }
        Ok(())
    }
}
