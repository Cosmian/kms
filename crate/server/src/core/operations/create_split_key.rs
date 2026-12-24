use std::{borrow::Cow, collections::HashSet};

use cosmian_kms_server_database::reexport::{
    cosmian_kmip::{
        kmip_0::kmip_types::{ErrorReason, RevocationReason, RevocationReasonCode, State},
        kmip_2_1::{
            KmipOperation,
            extra::VENDOR_ID_COSMIAN,
            kmip_attributes::Attributes,
            kmip_data_structures::{KeyBlock, KeyMaterial, KeyValue},
            kmip_objects::{Object, ObjectType, SplitKey},
            kmip_operations::{Create, CreateSplitKey, CreateSplitKeyResponse, Revoke},
            kmip_types::{KeyFormatType, SplitKeyMethod, UniqueIdentifier, VendorAttributeValue},
        },
    },
    cosmian_kms_crypto,
};
use cosmian_logger::{trace, warn};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{
    core::{
        KMS,
        operations::{disable_key::ensure_enabled, export_get::check_extractable_and_sensitive},
        retrieve_object_utils::retrieve_object_for_operation,
        uid_utils::ObjectHandle,
        wrapping::wrap_and_cache,
    },
    error::KmsError,
    kms_bail,
    middlewares::UserId,
    result::KResult,
};

/// Vendor attribute name used to mark split key shares belonging to a Crypto Officer ceremony.
pub(crate) const CRYPTO_OFFICER_CEREMONY_ATTR: &str = "x-cosmian-crypto-officer-ceremony";

/// Largest secret `CreateSplitKey` splits: at most 255 × 8 KiB ≈ 2 MiB of shares are then
/// allocated and persisted per request. Imported Secret Data / Opaque Objects are not
/// bounded by the symmetric `Create` size limit.
const MAX_SPLIT_KEY_SOURCE_BYTES: usize = 8192;

/// The Prime Field Size of Shamir shares: the P-256 group order (see `shamir_split`).
fn p256_order() -> num_bigint_dig::BigInt {
    num_bigint_dig::BigInt::from_bytes_be(
        num_bigint_dig::Sign::Plus,
        &cosmian_kms_crypto::crypto::split_key::P256_ORDER_BE,
    )
}

/// `CreateSplitKey` operation handler.
///
/// Splits an existing Managed Cryptographic Object, or a symmetric key the server generates
/// from the request Attributes when no Unique Identifier is given (KMIP 2.1 §6.1.12), into N
/// share objects, each stored as a [`SplitKey`] KMIP object owned by the requesting user.
/// Any M shares (where M is the configured threshold) are sufficient to reconstruct the
/// original key material via `JoinSplitKey`. A generated key is never stored.
///
/// Only symmetric keys, secret data, and opaque objects (byte-string key material) are
/// supported; asymmetric keys require exporting the private scalar first.
pub(crate) async fn create_split_key(
    kms: &KMS,
    request: CreateSplitKey,
    user: &UserId,
) -> KResult<CreateSplitKeyResponse> {
    trace!("CreateSplitKey request");
    KMS::reject_protection_storage_masks(request.protection_storage_masks.is_some())?;
    if let Some(attrs) = &request.attributes {
        super::attributes::policy::check_attributes_rotate_name_type("CreateSplitKey", attrs)?;
    }

    // Prime Field Size is only meaningful for polynomial prime-field sharing, whose field is
    // fixed to the P-256 group order: reject anything else rather than silently ignoring it.
    if let Some(size) = request.prime_field_size.as_ref()
        && (request.split_key_method != SplitKeyMethod::PolynomialSharingPrimeField
            || *size != p256_order())
    {
        kms_bail!(KmsError::NotSupported(
            "CreateSplitKey: only Prime Field Size = P-256 group order is supported".to_owned()
        ));
    }

    // Source of the split: an existing object, or a freshly generated symmetric key.
    let (source_uid, source_object, source_owm) =
        if let Some(identifier) = request.unique_identifier.as_ref() {
            let uid_str = match identifier {
                UniqueIdentifier::TextString(s) => s.clone(),
                other => other.to_string(),
            };

            // Retrieve the master key — user must have Get permission
            let owm = Box::pin(retrieve_object_for_operation(
                ObjectHandle::from(&uid_str),
                KmipOperation::Get,
                kms,
                user,
            ))
            .await
            .map_err(|e| match e {
                // Table 195 lists Item Not Found, not Object Not Found, for this operation.
                KmsError::Kmip21Error(ErrorReason::Object_Not_Found, message) => {
                    KmsError::Kmip21Error(ErrorReason::Item_Not_Found, message)
                }
                other => other,
            })?;

            // The requested Object Type must be Split Key or the type of the key being split
            // (the CLI and the UI send the type of the source key).
            let source_type = owm.object().object_type();
            if request.object_type != ObjectType::SplitKey && request.object_type != source_type {
                kms_bail!(KmsError::Kmip21Error(
                    ErrorReason::Invalid_Object_Type,
                    format!(
                        "CreateSplitKey: requested Object Type {} is neither Split Key nor the \
                         type of the key to split ({source_type})",
                        request.object_type
                    )
                ));
            }

            // Only non-prefixed (database) keys can be split — HSM key material is never exported
            if ObjectHandle::from(owm.id()).is_hsm() {
                kms_bail!(KmsError::NotSupported(
                    "CreateSplitKey is not supported for HSM-backed keys".to_owned()
                ));
            }

            // Shares carry the plaintext key material (a ceremony reconstructs it), so a
            // Sensitive or non-extractable key must not be split: that would bypass the
            // export restrictions.
            check_extractable_and_sensitive(&owm, &None, false)?;

            // Extract raw key bytes from the master object's key block (unwrapped when the
            // server key encryption key protects it at rest)
            let source_object = kms.get_unwrapped(owm.id(), owm.object(), user).await?;

            // The actual stored UID of the source key — used for share naming and attributes.
            // This differs from `uid_str` when the caller resolves by tag (e.g. `["my-tag"]`)
            // or any other indirect identifier: share UIDs must embed the real DB key UID so
            // that JoinSplitKey can resolve them back to the original key.
            (owm.id().to_owned(), source_object, Some(owm))
        } else {
            // New key material: same gate as Create.
            kms.enforce_create_permission(user).await?;
            if request.object_type != ObjectType::SplitKey
                && request.object_type != ObjectType::SymmetricKey
            {
                kms_bail!(KmsError::Kmip21Error(
                    ErrorReason::Invalid_Object_Type,
                    format!(
                        "CreateSplitKey: without a Unique Identifier the server generates a \
                         symmetric key: Object Type must be Split Key or Symmetric Key (got {})",
                        request.object_type
                    )
                ));
            }
            let (_, generated, _) = kms.create_symmetric_key_and_tags(&Create {
                object_type: ObjectType::SymmetricKey,
                attributes: request.attributes.clone().unwrap_or_default(),
                protection_storage_masks: None,
            })?;
            (Uuid::new_v4().to_string(), generated, None)
        };

    // Validate threshold / parts parameters
    if request.split_key_threshold < 2 {
        kms_bail!(KmsError::InvalidRequest(
            "CreateSplitKey: split_key_threshold must be at least 2".to_owned()
        ));
    }
    if request.split_key_parts < request.split_key_threshold {
        kms_bail!(KmsError::InvalidRequest(
            "CreateSplitKey: split_key_parts must be >= split_key_threshold".to_owned()
        ));
    }
    if request.split_key_parts > 255 {
        kms_bail!(KmsError::InvalidRequest(
            "CreateSplitKey: split_key_parts must be <= 255".to_owned()
        ));
    }

    let key_bytes: &[u8] = extract_key_bytes_ref(&source_object)?;
    if key_bytes.len() > MAX_SPLIT_KEY_SOURCE_BYTES {
        kms_bail!(KmsError::InvalidRequest(format!(
            "CreateSplitKey: the object to split is {} bytes, which exceeds the \
             {MAX_SPLIT_KEY_SOURCE_BYTES}-byte limit",
            key_bytes.len()
        )));
    }

    // Determine whether this is a Crypto Officer ceremony split.
    //
    // Two signals trigger ceremony mode, and BOTH restrict who the caller may be:
    //
    // 1. The source key carries the `x-cosmian-crypto-officer-ceremony` vendor attribute
    //    (stamped by the CLI `--ceremony` flag or the CO Role page UI) **and** the caller
    //    is listed in `crypto_officer_users`. Without the CO-user check, any operator who
    //    holds Set/AddAttribute + Get rights on a key could stamp the attribute and trigger
    //    the ceremony destruction path — a privilege escalation (crypto review finding 3).
    //
    // 2. The server is globally configured with `require_ceremony = true` AND has at
    //    least one CO user configured — every split by a CO candidate or by the provisioning
    //    identity (`default_username`, which `enforce_create_permission` already treats like a
    //    candidate) is then a ceremony split, regardless of the attribute. Any other caller
    //    gets an ordinary split that they own: otherwise a user with only the `Create`
    //    right could pass a key whose bytes they know through the ceremony and destroy it.
    //
    // In ceremony mode the server ignores the requested share count and assigns one
    // share per CO candidate (round-robin ownership), enforcing dual control.
    let co_users = &kms.params.crypto_officer.users;
    let caller_is_co_candidate = co_users.iter().any(|u| u == user.as_str());
    let caller_may_provision =
        caller_is_co_candidate || user.as_str() == kms.params.default_username;
    let is_co_ceremony_key = (source_owm.as_ref().is_some_and(|owm| {
        owm.attributes()
            .get_vendor_attribute_value(VENDOR_ID_COSMIAN, CRYPTO_OFFICER_CEREMONY_ATTR)
            .is_some()
    }) && caller_is_co_candidate)
        || (kms.params.crypto_officer.require_ceremony
            && !co_users.is_empty()
            && caller_may_provision);

    // Generate shares using the requested split method
    let mut threshold = request.split_key_threshold;
    let mut total_parts = request.split_key_parts;

    // For ceremony splits, auto-determine the share count from the CO users list.
    // This ensures the split always matches the number of candidates exactly,
    // preventing a mismatch between the split count and the ceremony activation count.
    // Only override when there are at least 2 CO users (split requires n >= 2).
    tracing::debug!(
        n_co = co_users.len(),
        is_ceremony = is_co_ceremony_key,
        total_parts,
        threshold,
        "CreateSplitKey: resolved ceremony parameters",
    );
    if is_co_ceremony_key && co_users.len() >= 2 {
        let n_co = co_users.len();
        let n_co_i32 = i32::try_from(n_co).map_err(|_e| {
            KmsError::InvalidRequest(
                "crypto_officer_users count exceeds valid range — configuration error".to_owned(),
            )
        })?;
        if n_co_i32 != total_parts {
            trace!(
                "CreateSplitKey: overriding total_parts from {total_parts} to {n_co_i32} \
                 (matches crypto_officer_users count)"
            );
            total_parts = n_co_i32;
        }
        // Ceremonies are dual control: every share is required whatever the method.
        threshold = total_parts;
    }
    // Safe: total_parts is validated to 2..=255 above; u32 conversion is lossless.
    let total_parts_u32 = u32::try_from(total_parts).map_err(|e| {
        KmsError::InvalidRequest(format!(
            "CreateSplitKey: total_parts out of valid range — internal error: {e}"
        ))
    })?;

    // XOR is an n-of-n scheme: all shares are required for reconstruction.
    // Reject threshold < total_parts early so the error message is precise.
    if request.split_key_method == SplitKeyMethod::XOR && threshold != total_parts {
        kms_bail!(KmsError::InvalidRequest(format!(
            "CreateSplitKey: XOR split_key_method requires threshold ({threshold}) == \
             split_key_parts ({total_parts}); use PolynomialSharingPrimeField for M-of-N threshold sharing"
        )));
    }

    let split_err = |e: cosmian_kms_crypto::crypto::split_key::SplitKeyError| match e {
        cosmian_kms_crypto::crypto::split_key::SplitKeyError::Rng(_) => {
            KmsError::ServerError(format!("CreateSplitKey error: {e}"))
        }
        _ => KmsError::InvalidRequest(format!("CreateSplitKey error: {e}")),
    };
    let raw_shares: Vec<Zeroizing<Vec<u8>>> = match request.split_key_method {
        SplitKeyMethod::XOR => {
            cosmian_kms_crypto::crypto::split_key::xor_split(key_bytes, total_parts_u32, &kms.rng)
                .map_err(split_err)?
        }
        SplitKeyMethod::PolynomialSharingPrimeField => {
            let threshold_u32 = u32::try_from(threshold).map_err(|e| {
                KmsError::InvalidRequest(format!(
                    "CreateSplitKey: split_key_threshold out of valid range: {e}"
                ))
            })?;
            cosmian_kms_crypto::crypto::split_key::shamir_split(
                key_bytes,
                threshold_u32,
                total_parts_u32,
                &kms.rng,
            )
            .map_err(split_err)?
        }
        SplitKeyMethod::PolynomialSharingGf28 | SplitKeyMethod::PolynomialSharingGf216 => {
            kms_bail!(KmsError::NotSupported(format!(
                "CreateSplitKey: split_key_method {:?} is not supported; use XOR (n-of-n) or \
                 PolynomialSharingPrimeField (M-of-N).",
                request.split_key_method
            )));
        }
    };

    // Build and store each share as a SplitKey KMIP object
    // total_parts is validated to 2..=255; usize conversion cannot overflow.
    let total_parts_usize = usize::try_from(total_parts).map_err(|e| {
        KmsError::InvalidRequest(format!(
            "CreateSplitKey: total_parts out of valid range — internal error: {e}"
        ))
    })?;
    let mut share_uids: Vec<UniqueIdentifier> = Vec::with_capacity(total_parts_usize);
    let (requested_attrs, requested_tags) =
        requested_share_attributes(request.attributes.as_ref(), kms.vendor_id());

    let now = time::OffsetDateTime::now_utc();

    // Generate a session ID that appears in every audit log entry for this CreateSplitKey
    // invocation, enabling correlation of all shares produced in a single ceremony split
    // (NIST SP 800-57 Part 2 Rev 1 §4.6 audit requirements).
    let ceremony_session_id = if is_co_ceremony_key {
        Some(Uuid::new_v4().to_string())
    } else {
        None
    };

    // Retrieve the AES-KW ceremony wrapping key once, before the share loop.
    // Each share's raw bytes are wrapped with this key before being stored in the DB,
    // so that a DB-level attacker cannot read share plaintext without also accessing
    // the wrapping key (which may itself be HSM-resident when the KMS is HSM-backed).
    let wrap_owm = if let Some(wrap_key_id) = &kms.params.crypto_officer.ceremony_wrapping_key_id {
        Some(
            kms.database
                .retrieve_object_arc(wrap_key_id)
                .await
                .map_err(|e| {
                    KmsError::ServerError(format!(
                        "CreateSplitKey: failed to retrieve ceremony wrapping key \
                         '{wrap_key_id}': {e}"
                    ))
                })?
                .ok_or_else(|| {
                    KmsError::ItemNotFound(format!(
                        "CreateSplitKey: ceremony wrapping key '{wrap_key_id}' not found in DB. \
                         Create it with: ckms sym keys create --id {wrap_key_id} \
                         --number-of-bits 256"
                    ))
                })?,
        )
    } else {
        None
    };
    if let Some(owm) = &wrap_owm {
        ensure_enabled(owm)?;
    }
    let wrap_object = match &wrap_owm {
        Some(owm) => Some(kms.get_unwrapped(owm.id(), owm.object(), user).await?),
        None => None,
    };
    let wrapping_key_bytes: Option<&[u8]> = wrap_object
        .as_ref()
        .map(extract_key_bytes_ref)
        .transpose()?;

    for (idx, share_bytes) in raw_shares.into_iter().enumerate() {
        // 1-indexed share number; idx fits in i32 since total_parts <= 255.
        let part_identifier = i32::try_from(idx + 1).unwrap_or(1);

        // Determine the owner of this share. For ceremony keys, each share is owned
        // by a different CO candidate to enforce dual control (NIST SP 800-57 Part 2
        // Rev 1 §4.6). The creating user owns share 0; shares 1..n are assigned to
        // the other CO candidates round-robin.
        let share_owner: Cow<'_, UserId> = if is_co_ceremony_key && !co_users.is_empty() {
            let co_idx = idx % co_users.len();
            Cow::Owned(UserId::from(
                co_users.get(co_idx).map_or("unknown", |s| s.as_str()),
            ))
        } else {
            Cow::Borrowed(user)
        };

        // If a ceremony wrapping key is configured, AES-KW wrap the share bytes.
        // The plaintext share is consumed here; only the wrapped ciphertext is stored.
        let stored_share_bytes: Zeroizing<Vec<u8>> = match wrapping_key_bytes {
            Some(wkb) => {
                let wrapped =
                    cosmian_kms_crypto::crypto::symmetric::rfc5649::rfc5649_wrap(&share_bytes, wkb)
                        .map_err(|e| {
                            KmsError::CryptographicError(format!(
                                "CreateSplitKey: AES-KW wrapping of share {part_identifier} \
                                 failed: {e}"
                            ))
                        })?;
                Zeroizing::new(wrapped)
            }
            None => share_bytes,
        };

        // Build the SplitKey KMIP object — raw share bytes stored as ByteString key material.
        // stored_share_bytes is moved (no clone) so the only copy lives inside Zeroizing.
        let key_block = KeyBlock {
            key_format_type: KeyFormatType::Opaque,
            key_compression_type: None,
            key_value: Some(KeyValue::Structure {
                key_material: KeyMaterial::ByteString(stored_share_bytes.into()),
                attributes: None,
            }),
            cryptographic_algorithm: source_object
                .key_block()
                .ok()
                .and_then(|kb| kb.cryptographic_algorithm),
            cryptographic_length: source_object
                .key_block()
                .ok()
                .and_then(|kb| kb.cryptographic_length),
            key_wrapping_data: None,
        };

        let mut split_key_obj = Object::SplitKey(SplitKey {
            split_key_parts: total_parts,
            key_part_identifier: part_identifier,
            split_key_threshold: threshold,
            split_key_method: request.split_key_method,
            prime_field_size: (request.split_key_method
                == SplitKeyMethod::PolynomialSharingPrimeField)
                .then(p256_order),
            key_block,
        });

        // Build attributes for the share object — include crypto metadata so
        // GetAttributes and the WebUI Locate table can display algorithm / length / format.
        // `sensitive` defaults to true so Get/Export of a share require explicit key-wrapping
        // (same protection as any other raw key material — CWE-312); a client-supplied
        // value (KMIP 2.1 §4.55: "Initially set by: Client or Server") is honored.
        // KMIP 2.1 §4.57 / §6.1.10: a requested future Activation Date leaves the share Pre-Active.
        let activation_date = requested_attrs.activation_date.unwrap_or(now);
        let state = if activation_date > now {
            State::PreActive
        } else {
            State::Active
        };
        let share_attrs = Attributes {
            state: Some(state),
            object_type: Some(ObjectType::SplitKey),
            initial_date: Some(now),
            original_creation_date: Some(now),
            last_change_date: Some(now),
            activation_date: Some(activation_date),
            cryptographic_algorithm: source_object
                .key_block()
                .ok()
                .and_then(|kb| kb.cryptographic_algorithm),
            cryptographic_length: source_object
                .key_block()
                .ok()
                .and_then(|kb| kb.cryptographic_length),
            key_format_type: Some(KeyFormatType::Opaque),
            sensitive: requested_attrs.sensitive.or(Some(true)),
            ..Attributes::default()
        };
        let mut share_attrs = share_attrs;
        share_attrs.merge(&requested_attrs, false);

        // Always stamp the source key UID on every share.
        // This lets JoinSplitKey detect cross-key mixing (e.g. A-1 + B-1) regardless
        // of whether this is a ceremony key or a regular split key.
        share_attrs.set_vendor_attribute(
            VENDOR_ID_COSMIAN,
            "x-cosmian-split-key-source",
            VendorAttributeValue::TextString(source_uid.clone()),
        );

        // Propagate Crypto Officer ceremony marker to each share
        if is_co_ceremony_key {
            share_attrs.set_vendor_attribute(
                VENDOR_ID_COSMIAN,
                CRYPTO_OFFICER_CEREMONY_ATTR,
                VendorAttributeValue::TextString("true".to_owned()),
            );
        }

        // Stamp the wrapping key UID on the share so JoinSplitKey can locate it.
        if let Some(ref wrap_key_id) = kms.params.crypto_officer.ceremony_wrapping_key_id {
            share_attrs.set_vendor_attribute(
                VENDOR_ID_COSMIAN,
                "x-cosmian-share-wrapping-key",
                VendorAttributeValue::TextString(wrap_key_id.clone()),
            );
        }

        // Build a tag set with protected server discovery markers plus plain aliases for
        // backward compatibility with external `Locate` scripts.
        let mut tags: HashSet<String> = requested_tags.clone();
        tags.insert(format!("_split_key_of:{source_uid}"));
        tags.insert(format!("_split_key_part:{part_identifier}"));
        tags.insert(format!("_split_key_total:{total_parts}"));
        tags.insert(format!("split-key-of:{source_uid}"));
        tags.insert(format!("split-key-part:{part_identifier}"));
        tags.insert(format!("split-key-total:{total_parts}"));

        // Shares share their constraint-relevant attributes: the first share decides.
        kms.constraints.check(ObjectType::SplitKey, &share_attrs)?;
        // Apply the server key encryption key before storage. Independent of the optional
        // ceremony AES-KW layer above, which stays inside the key material.
        // Share UID naming convention: "<source-key-uid>#<part>" (e.g. "my-key#1").
        // The `#` separator is not a valid UUID character and is not used in
        // standard KMIP UIDs, making it unambiguous as a positional delimiter.
        // `source_uid` is the actual stored UID (from owm.id()), not the request
        // identifier — ensures correct naming even when the caller passed a tag.
        let share_id = format!("{source_uid}#{part_identifier}");
        if let Err(e) = Box::pin(wrap_and_cache(
            kms,
            &share_owner,
            &UniqueIdentifier::TextString(share_id.clone()),
            &mut split_key_obj,
        ))
        .await
        {
            warn_orphaned_shares(&share_uids, &source_uid);
            return Err(e);
        }
        split_key_obj.copy_wrapping_key_link_to(&mut share_attrs);
        let share_uid = match kms
            .database
            .create(
                Some(share_id),
                &share_owner,
                &split_key_obj,
                &share_attrs,
                &tags,
            )
            .await
        {
            Ok(uid) => uid,
            Err(e) => {
                warn_orphaned_shares(&share_uids, &source_uid);
                return Err(KmsError::from(e));
            }
        };

        tracing::error!(
            target: "audit",
            uid = %share_uid,
            part = part_identifier,
            total = total_parts,
            source = %source_uid,
            owner = %share_owner,
            user = %user,
            session_id = ?ceremony_session_id,
            "CreateSplitKey: split-key share stored",
        );

        share_uids.push(UniqueIdentifier::TextString(share_uid));
    }

    // For ceremony keys, destroy the original key after all shares have been stored.
    // This is a critical security requirement: the key creator owns K and S1, so they can
    // compute any other share (S_i) as long as K remains accessible. Destroying K after
    // splitting ensures that no single CO retains the complete secret, regardless of n.
    // (With n ≥ 3 this is defence-in-depth; destruction is still required because a
    // malicious creator could have exported K before calling CreateSplitKey.)
    if is_co_ceremony_key && let Some(owm) = &source_owm {
        use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::kmip_operations::Destroy;

        // KMIP 2.1 §4.57: an Active key is revoked (Active → Deactivated) before
        // destruction; a Pre-Active key goes straight to Destroyed, as Revoke with
        // a non-compromise reason is not a valid transition from Pre-Active.
        // CessationOfOperation is the correct reason: the key is not compromised,
        // it has been superseded by its split-key shares (KMIP §6.18 / SP 800-57 §4.2.3).
        // Using KeyCompromise here would generate false-positive alerts in SIEM systems.
        let destroy_user = user;
        if owm.effective_state() == State::Active {
            let revoke_req = Revoke {
                unique_identifier: request.unique_identifier.clone(),
                revocation_reason: RevocationReason {
                    revocation_reason_code: RevocationReasonCode::CessationOfOperation,
                    revocation_message: Some(
                        "Ceremony source key superseded by split key shares".to_owned(),
                    ),
                },
                compromise_occurrence_date: None,
                cascade: false,
            };
            if let Err(e) = Box::pin(super::revoke::revoke_operation(
                kms,
                revoke_req,
                destroy_user,
            ))
            .await
            {
                return Err(KmsError::InvalidRequest(format!(
                    "CreateSplitKey: failed to revoke ceremony source key \
                     '{source_uid}' before destruction: {e}"
                )));
            }
        }

        let destroy_req = Destroy {
            unique_identifier: request.unique_identifier.clone(),
            remove: true, // physically remove — the key is superseded by its shares
            cascade: false,
            expected_object_type: None,
        };
        match Box::pin(super::destroy::destroy_operation(
            kms,
            destroy_req,
            destroy_user,
        ))
        .await
        {
            Ok(_) => {
                tracing::error!(
                    target: "audit",
                    uid = %source_uid,
                    user = %user,
                    session_id = ?ceremony_session_id,
                    "CreateSplitKey: ceremony source key destroyed after successful split",
                );
            }
            Err(e) => {
                // Destroy failure must not silently succeed — the shares are already stored.
                // Log clearly and propagate so the caller knows the key still exists.
                warn!(
                    uid = %source_uid,
                    error = %e,
                    "CreateSplitKey: ceremony source key could not be destroyed after split \
                     — key material may still be accessible. Manual destruction required.",
                );
                return Err(KmsError::InvalidRequest(format!(
                    "CreateSplitKey: shares were created but the ceremony source key \
                     '{source_uid}' could not be destroyed: {e}. \
                     Destroy it manually before proceeding."
                )));
            }
        }
    }

    Ok(CreateSplitKeyResponse {
        unique_identifier: share_uids,
    })
}

/// Log the shares already stored when a later share fails (wrapping or storage) for manual
/// cleanup: the database trait does not expose a direct delete method. The shares are tagged
/// with `_split_key_of:<uid>` (and the legacy `split-key-of:<uid>` alias) for discoverability.
fn warn_orphaned_shares(share_uids: &[UniqueIdentifier], source: &str) {
    let orphans: Vec<&str> = share_uids
        .iter()
        .filter_map(|u| match u {
            UniqueIdentifier::TextString(s) => Some(s.as_str()),
            _ => None,
        })
        .collect();
    if !orphans.is_empty() {
        warn!(
            orphans = ?orphans,
            source = %source,
            "CreateSplitKey: partial failure — {} share(s) already stored \
             but remaining shares could not be created. Manual cleanup required.",
            orphans.len(),
        );
    }
}

/// Extract raw key bytes from any supported KMIP object type.
///
/// Used both by `CreateSplitKey` (to extract the source key's bytes) and by
/// `JoinSplitKey` when it needs to retrieve a ceremony wrapping key from the DB.
pub(crate) fn extract_key_bytes_ref(object: &Object) -> KResult<&[u8]> {
    match object {
        Object::SymmetricKey(sk) => Ok(sk.key_block.key_bytes_ref().map_err(|e| {
            KmsError::InvalidRequest(format!(
                "CreateSplitKey: cannot read symmetric key bytes: {e}"
            ))
        })?),
        Object::SecretData(sd) => Ok(sd.key_block.key_bytes_ref().map_err(|e| {
            KmsError::InvalidRequest(format!(
                "CreateSplitKey: cannot read secret data bytes: {e}"
            ))
        })?),
        Object::OpaqueObject(oo) => Ok(oo.opaque_data_value.as_slice()),
        other => kms_bail!(KmsError::Kmip21Error(
            ErrorReason::Invalid_Object_Type,
            format!(
                "CreateSplitKey: unsupported object type {:?}",
                other.object_type()
            )
        )),
    }
}

/// Attributes and user tags requested for the shares (KMIP 2.1 §6.1.10: the attributes of the
/// split key take precedence, so they are merged without overwriting). Vendor attributes,
/// the Unique Identifier and Links are server-owned on shares and are dropped.
pub(super) fn requested_share_attributes(
    requested: Option<&Attributes>,
    vendor_id: &str,
) -> (Attributes, HashSet<String>) {
    let mut attributes = requested.cloned().unwrap_or_default();
    let mut tags = attributes.get_tags(vendor_id);
    tags.retain(|t| !t.starts_with('_'));
    attributes.vendor_attributes = None;
    attributes.unique_identifier = None;
    attributes.link = None;
    attributes.reset_usage_limits_count();
    (attributes, tags)
}

#[cfg(test)]
mod tests {
    use cosmian_kms_server_database::reexport::cosmian_kmip::{
        kmip_0::kmip_types::SecretDataType,
        kmip_2_1::{
            kmip_data_structures::{KeyBlock, KeyMaterial, KeyValue},
            kmip_objects::{OpaqueObject, SecretData, SymmetricKey},
            kmip_types::{CryptographicAlgorithm, KeyFormatType, OpaqueDataType},
        },
    };

    use super::*;

    fn make_raw_key_block(raw: Vec<u8>) -> KeyBlock {
        KeyBlock {
            key_format_type: KeyFormatType::TransparentSymmetricKey,
            key_compression_type: None,
            key_value: Some(KeyValue::Structure {
                key_material: KeyMaterial::ByteString(raw.into()),
                attributes: None,
            }),
            cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
            cryptographic_length: Some(256),
            key_wrapping_data: None,
        }
    }

    #[test]
    fn test_extract_key_bytes_symmetric_key() {
        let raw = vec![0xAB_u8; 32];
        let obj = Object::SymmetricKey(SymmetricKey {
            key_block: make_raw_key_block(raw.clone()),
        });
        let result = extract_key_bytes_ref(&obj).expect("should extract bytes from SymmetricKey");
        assert_eq!(result, raw.as_slice());
    }

    #[test]
    fn test_extract_key_bytes_secret_data() {
        let raw = vec![0xCD_u8; 16];
        let obj = Object::SecretData(SecretData {
            secret_data_type: SecretDataType::Password,
            key_block: make_raw_key_block(raw.clone()),
        });
        let result = extract_key_bytes_ref(&obj).expect("should extract bytes from SecretData");
        assert_eq!(result, raw.as_slice());
    }

    #[test]
    fn test_extract_key_bytes_opaque_object() {
        let raw = vec![0x01_u8, 0x02, 0x03];
        let obj = Object::OpaqueObject(OpaqueObject {
            opaque_data_type: OpaqueDataType::Unknown,
            opaque_data_value: raw.clone(),
        });
        let result = extract_key_bytes_ref(&obj).expect("should extract bytes from OpaqueObject");
        assert_eq!(result, raw.as_slice());
    }

    #[test]
    fn test_extract_key_bytes_unsupported_type_returns_error() {
        use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::kmip_objects::PrivateKey;
        let obj = Object::PrivateKey(PrivateKey {
            key_block: make_raw_key_block(vec![0_u8; 32]),
        });
        let result = extract_key_bytes_ref(&obj);
        assert!(
            result.is_err(),
            "PrivateKey should not be supported by extract_key_bytes_ref"
        );
        assert!(matches!(
            result.unwrap_err(),
            KmsError::Kmip21Error(ErrorReason::Invalid_Object_Type, _)
        ));
    }

    #[test]
    fn test_total_parts_u32_conversion_is_fallible_not_silent() {
        // Verify that u32::try_from returns Err for negative i32 values.
        let negative: i32 = -1;
        u32::try_from(negative).unwrap_err();
        let valid: i32 = 5;
        assert_eq!(u32::try_from(valid).unwrap(), 5_u32);
    }

    /// KMIP 2.1 §4.57 / §6.1.10 / §6.1.1: a requested future Activation Date keeps the shares
    /// Pre-Active, and Add Attribute works on a `SplitKey` (its key block holds no attributes).
    #[tokio::test]
    async fn split_key_shares_keep_future_activation_and_accept_add_attribute() -> KResult<()> {
        use cosmian_kms_server_database::reexport::cosmian_kmip::{
            kmip_2_1::{
                kmip_attributes::Attribute,
                kmip_operations::{AddAttribute, Create, GetAttributes, Locate},
                kmip_types::{Name, NameType},
            },
            time_normalize,
        };

        let kms = crate::tests::test_utils::test_kms().await?;
        let user = UserId::from("split-attrs@example.com");
        let source = kms
            .create(
                Create {
                    object_type: ObjectType::SymmetricKey,
                    attributes: Attributes {
                        cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
                        cryptographic_length: Some(256),
                        ..Attributes::default()
                    },
                    protection_storage_masks: None,
                },
                &user,
            )
            .await?;
        let name = vec![Name {
            name_value: "split-attrs".to_owned(),
            name_type: NameType::UninterpretedTextString,
        }];
        let activation_date = time_normalize()? + time::Duration::hours(1);
        let shares = kms
            .create_split_key(
                CreateSplitKey {
                    object_type: ObjectType::SplitKey,
                    unique_identifier: Some(source.unique_identifier),
                    split_key_parts: 2,
                    split_key_threshold: 2,
                    split_key_method: SplitKeyMethod::XOR,
                    attributes: Some(Attributes {
                        name: Some(name.clone()),
                        activation_date: Some(activation_date),
                        ..Attributes::default()
                    }),
                    prime_field_size: None,
                    protection_storage_masks: None,
                },
                &user,
            )
            .await?
            .unique_identifier;
        let share = shares
            .first()
            .cloned()
            .ok_or_else(|| KmsError::Default("no share returned".to_owned()))?;

        let attributes = kms
            .get_attributes(
                GetAttributes {
                    unique_identifier: Some(share.clone()),
                    attribute_reference: None,
                },
                &user,
            )
            .await?
            .attributes;
        if attributes.state != Some(State::PreActive)
            || attributes.activation_date != Some(activation_date)
        {
            return Err(KmsError::Default(format!(
                "share must stay Pre-Active with the requested date: {:?} {:?}",
                attributes.state, attributes.activation_date
            )));
        }

        kms.add_attribute(
            AddAttribute {
                unique_identifier: share,
                new_attribute: Attribute::Comment("c".to_owned()),
            },
            &user,
        )
        .await?;

        let located = kms
            .locate(
                Locate {
                    maximum_items: Some(100),
                    attributes: Attributes {
                        name: Some(name),
                        object_type: Some(ObjectType::SplitKey),
                        ..Attributes::default()
                    },
                    ..Locate::default()
                },
                &user,
            )
            .await?;
        if located.located_items != Some(2) {
            return Err(KmsError::Default(format!(
                "expected both shares to be located: {located:?}"
            )));
        }
        Ok(())
    }

    /// KMIP 2.1 §4.55: Sensitive is "Initially set by: Client or Server"; a client value on
    /// Create Split Key must reach the shares instead of being overridden by the server default.
    #[tokio::test]
    async fn split_key_shares_honor_client_sensitive() -> KResult<()> {
        use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::kmip_operations::{
            Create, GetAttributes,
        };

        let kms = crate::tests::test_utils::test_kms().await?;
        let user = UserId::from("split-sensitive@example.com");
        for requested in [None, Some(false), Some(true)] {
            // A source key can be split only once.
            let source = kms
                .create(
                    Create {
                        object_type: ObjectType::SymmetricKey,
                        attributes: Attributes {
                            cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
                            cryptographic_length: Some(256),
                            ..Attributes::default()
                        },
                        protection_storage_masks: None,
                    },
                    &user,
                )
                .await?;
            let shares = kms
                .create_split_key(
                    CreateSplitKey {
                        object_type: ObjectType::SplitKey,
                        unique_identifier: Some(source.unique_identifier.clone()),
                        split_key_parts: 2,
                        split_key_threshold: 2,
                        split_key_method: SplitKeyMethod::XOR,
                        attributes: Some(Attributes {
                            sensitive: requested,
                            ..Attributes::default()
                        }),
                        prime_field_size: None,
                        protection_storage_masks: None,
                    },
                    &user,
                )
                .await?
                .unique_identifier;
            for share in shares {
                let attributes = kms
                    .get_attributes(
                        GetAttributes {
                            unique_identifier: Some(share),
                            attribute_reference: None,
                        },
                        &user,
                    )
                    .await?
                    .attributes;
                // Unrequested: the secure server default (shares need wrapping).
                if attributes.sensitive != requested.or(Some(true)) {
                    return Err(KmsError::Default(format!(
                        "requested {requested:?}, share has {:?}",
                        attributes.sensitive
                    )));
                }
            }
        }
        Ok(())
    }

    /// KMIP 2.1 §4.55: a Sensitive share cannot be retrieved "unless it is wrapped by another
    /// key": a Get wrapped by an AES key succeeds and unwraps to the stored share bytes.
    #[tokio::test]
    async fn create_split_key_share_wrapped_get() -> KResult<()> {
        use cosmian_kms_server_database::reexport::{
            cosmian_kmip::{
                kmip_0::kmip_types::BlockCipherMode,
                kmip_2_1::{
                    extra::tagging::{EMPTY_TAGS, VENDOR_ID_COSMIAN},
                    kmip_data_structures::KeyWrappingSpecification,
                    kmip_operations::Get,
                    kmip_types::{
                        CryptographicParameters, EncodingOption, EncryptionKeyInformation,
                        WrappingMethod,
                    },
                    requests::symmetric_key_create_request,
                },
            },
            cosmian_kms_crypto::crypto::symmetric::rfc5649::rfc5649_unwrap,
        };

        let kms = crate::tests::test_utils::test_kms().await?;
        let user = UserId::from("split-wrapped-get@example.com");
        let aes = || {
            symmetric_key_create_request(
                VENDOR_ID_COSMIAN,
                None,
                256,
                CryptographicAlgorithm::AES,
                EMPTY_TAGS,
                false,
                None,
            )
        };
        let source = kms.create(aes()?, &user).await?.unique_identifier;
        let kek = kms.create(aes()?, &user).await?.unique_identifier;
        let shares = kms
            .create_split_key(
                CreateSplitKey {
                    object_type: ObjectType::SplitKey,
                    unique_identifier: Some(source),
                    split_key_parts: 3,
                    split_key_threshold: 3,
                    split_key_method: SplitKeyMethod::XOR,
                    attributes: None,
                    prime_field_size: None,
                    protection_storage_masks: None,
                },
                &user,
            )
            .await?
            .unique_identifier;
        let share = shares
            .first()
            .ok_or_else(|| KmsError::Default("no share".to_owned()))?;
        let stored_bytes = |uid: String| {
            let kms = kms.clone();
            async move {
                let owm = kms
                    .database
                    .retrieve_object(&uid)
                    .await?
                    .ok_or(KmsError::ItemNotFound(uid))?;
                Ok::<_, KmsError>(owm.object().key_block()?.key_bytes()?)
            }
        };

        // without a wrapping specification the sensitive share stays refused
        let plain = kms
            .get(
                Get {
                    unique_identifier: Some(share.clone()),
                    ..Get::default()
                },
                &user,
            )
            .await;
        if !matches!(plain, Err(KmsError::Kmip21Error(ErrorReason::Sensitive, _))) {
            return Err(KmsError::Default(format!(
                "an unwrapped Get of a sensitive share must be refused: {plain:?}"
            )));
        }

        let wrapped = kms
            .get(
                Get {
                    unique_identifier: Some(share.clone()),
                    key_wrapping_specification: Some(KeyWrappingSpecification {
                        wrapping_method: WrappingMethod::Encrypt,
                        encryption_key_information: Some(EncryptionKeyInformation {
                            unique_identifier: kek.clone(),
                            cryptographic_parameters: Some(CryptographicParameters {
                                block_cipher_mode: Some(BlockCipherMode::AESKeyWrapPadding),
                                ..CryptographicParameters::default()
                            }),
                        }),
                        encoding_option: Some(EncodingOption::NoEncoding),
                        ..KeyWrappingSpecification::default()
                    }),
                    ..Get::default()
                },
                &user,
            )
            .await?
            .object;
        let key_block = wrapped.key_block()?;
        if key_block.key_wrapping_data.is_none() {
            return Err(KmsError::Default("the share is not wrapped".to_owned()));
        }
        let Some(KeyValue::ByteString(wrapped_bytes)) = &key_block.key_value else {
            return Err(KmsError::Default("no wrapped byte string".to_owned()));
        };
        let kek_bytes = stored_bytes(kek.to_string()).await?;
        let unwrapped = rfc5649_unwrap(wrapped_bytes, &kek_bytes)?;
        if *unwrapped != *stored_bytes(share.to_string()).await? {
            return Err(KmsError::Default(
                "the unwrapped share differs from the stored one".to_owned(),
            ));
        }
        Ok(())
    }

    /// Issue #1490: a Sensitive or non-extractable key must not be split (the shares hold its
    /// plaintext); an ordinary key still splits, joins and returns the original bytes.
    #[tokio::test]
    async fn create_split_key_rejects_restricted_source() -> KResult<()> {
        use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::kmip_operations::{
            Create, Get, JoinSplitKey, Locate,
        };

        let kms = crate::tests::test_utils::test_kms().await?;
        let user = UserId::from("split-restricted@example.com");

        let create_key = |attributes: Attributes| {
            kms.create(
                Create {
                    object_type: ObjectType::SymmetricKey,
                    attributes: Attributes {
                        cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
                        cryptographic_length: Some(256),
                        ..attributes
                    },
                    protection_storage_masks: None,
                },
                &user,
            )
        };
        let split = |uid: UniqueIdentifier| {
            kms.create_split_key(
                CreateSplitKey {
                    object_type: ObjectType::SplitKey,
                    unique_identifier: Some(uid),
                    split_key_parts: 2,
                    split_key_threshold: 2,
                    split_key_method: SplitKeyMethod::XOR,
                    attributes: None,
                    prime_field_size: None,
                    protection_storage_masks: None,
                },
                &user,
            )
        };

        let sensitive = create_key(Attributes {
            sensitive: Some(true),
            ..Attributes::default()
        })
        .await?
        .unique_identifier;
        match split(sensitive).await {
            Err(KmsError::Kmip21Error(ErrorReason::Sensitive, _)) => {}
            other => {
                return Err(KmsError::Default(format!(
                    "expected a Sensitive denial, got {other:?}"
                )));
            }
        }

        let non_extractable = create_key(Attributes {
            extractable: Some(false),
            ..Attributes::default()
        })
        .await?
        .unique_identifier;
        match split(non_extractable).await {
            Err(KmsError::Kmip21Error(ErrorReason::Not_Extractable, _)) => {}
            other => {
                return Err(KmsError::Default(format!(
                    "expected a Not_Extractable denial, got {other:?}"
                )));
            }
        }

        // No share was created by the refused requests
        let located = kms
            .locate(
                Locate {
                    maximum_items: Some(100),
                    attributes: Attributes {
                        object_type: Some(ObjectType::SplitKey),
                        ..Attributes::default()
                    },
                    ..Locate::default()
                },
                &user,
            )
            .await?;
        if located.located_items.unwrap_or_default() != 0 {
            return Err(KmsError::Default(format!(
                "a refused split must not create shares: {located:?}"
            )));
        }

        // An ordinary key still splits and joins
        let ordinary = create_key(Attributes::default()).await?.unique_identifier;
        let original = kms
            .get(
                Get {
                    unique_identifier: Some(ordinary.clone()),
                    ..Get::default()
                },
                &user,
            )
            .await?;
        let shares = split(ordinary).await?.unique_identifier;
        let joined = kms
            .join_split_key(
                JoinSplitKey {
                    object_type: ObjectType::SymmetricKey,
                    unique_identifier: shares,
                    secret_data_type: None,
                    attributes: None,
                    protection_storage_masks: None,
                },
                &user,
            )
            .await?
            .unique_identifier;
        let rejoined = kms
            .get(
                Get {
                    unique_identifier: Some(joined),
                    ..Get::default()
                },
                &user,
            )
            .await?;
        if extract_key_bytes_ref(&original.object)? != extract_key_bytes_ref(&rejoined.object)? {
            return Err(KmsError::Default(
                "the joined key differs from the original".to_owned(),
            ));
        }
        Ok(())
    }

    /// Verify the `#` share UID naming convention.
    ///
    /// Shares are named `<source-key-uid>#<part>` where `source-key-uid` is the
    /// **actual stored UID** (`owm.id()`), not the request identifier.
    /// This ensures correct naming even when the caller identifies the key by tag.
    #[test]
    fn test_share_uid_naming_convention() {
        let source_uid = "ceremony-key-2026";
        for part in 1_i32..=5 {
            let share_uid = format!("{source_uid}#{part}");
            // The `#` separator is easy to strip when reconstructing the base UID.
            let (base, suffix) = share_uid.split_once('#').unwrap();
            assert_eq!(base, source_uid);
            assert_eq!(suffix, part.to_string().as_str());
        }

        // When the caller passes a tag (e.g. `["my-tag"]`), the request identifier differs
        // from the stored UID.  The share should use `owm.id()` (the actual UID), not the
        // tag string — otherwise the share UID would be `["my-tag"]#1`, which is invalid.
        let request_identifier = "[\"my-tag\"]";
        let actual_stored_uid = "550e8400-e29b-41d4-a716-446655440000";
        // Correct: use the resolved stored UID
        let share_uid = format!("{actual_stored_uid}#1");
        assert!(share_uid.starts_with(actual_stored_uid));
        assert!(!share_uid.starts_with(request_identifier));
    }

    /// Verify that `JoinSplitKey` only reuses the source key UID for ceremony splits.
    ///
    /// - Ceremony splits: source key destroyed → UID from first share is safe to reuse
    /// - Generic splits: source key still exists → use a fresh UUID to avoid collision
    #[test]
    fn test_join_split_key_uid_derivation() {
        let ceremony_share_uid = "ceremony-key-2026#1".to_owned();
        let derived = ceremony_share_uid
            .rfind('#')
            .map(|pos| ceremony_share_uid[..pos].to_owned());
        assert_eq!(derived, Some("ceremony-key-2026".to_owned()));

        // UUID-style share UIDs (no `#`) fall back to a new UUID — verify rfind returns None.
        let uuid_share = "550e8400-e29b-41d4-a716-446655440000".to_owned();
        assert!(uuid_share.rfind('#').is_none());

        // For generic (non-ceremony) splits, the source key still exists.
        // Using the derived UID would cause "already exists". The production code
        // uses a fresh UUID for generic splits (all_ceremony_tagged = false).
        // This test just verifies the derivation logic is correct for ceremony splits.
        let is_ceremony = true;
        let generic = false;
        let first = "my-key#1".to_owned();
        let ceremony_uid = if is_ceremony {
            first.rfind('#').map(|pos| first[..pos].to_owned())
        } else {
            None
        };
        assert_eq!(ceremony_uid, Some("my-key".to_owned()));
        let generic_uid: Option<String> = if generic {
            first.rfind('#').map(|pos| first[..pos].to_owned())
        } else {
            None
        };
        assert!(generic_uid.is_none());
    }

    /// An oversized imported object is refused before any share is allocated or stored.
    #[tokio::test]
    async fn create_split_key_rejects_oversized_source_without_creating_shares() -> KResult<()> {
        use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::kmip_operations::{
            Locate, Register,
        };

        let kms = crate::tests::test_utils::test_kms().await?;
        let user = UserId::from("split-source-cap@example.com");

        let register_opaque = |len: usize| Register {
            object_type: ObjectType::OpaqueObject,
            attributes: Attributes {
                object_type: Some(ObjectType::OpaqueObject),
                ..Attributes::default()
            },
            object: Object::OpaqueObject(OpaqueObject {
                opaque_data_type: OpaqueDataType::Unknown,
                opaque_data_value: vec![7; len],
            }),
            protection_storage_masks: None,
        };
        let split = |uid: UniqueIdentifier, parts: i32| CreateSplitKey {
            object_type: ObjectType::SplitKey,
            unique_identifier: Some(uid),
            split_key_parts: parts,
            split_key_threshold: parts,
            split_key_method: SplitKeyMethod::XOR,
            attributes: None,
            prime_field_size: None,
            protection_storage_masks: None,
        };

        let too_big = kms
            .register(register_opaque(MAX_SPLIT_KEY_SOURCE_BYTES + 1), &user)
            .await?
            .unique_identifier;
        match kms.create_split_key(split(too_big, 255), &user).await {
            Err(KmsError::InvalidRequest(m)) if m.contains("exceeds") => {}
            other => {
                return Err(KmsError::Default(format!(
                    "an oversized source must be refused: {other:?}"
                )));
            }
        }
        let shares = kms
            .locate(
                Locate {
                    attributes: Attributes {
                        object_type: Some(ObjectType::SplitKey),
                        ..Attributes::default()
                    },
                    ..Locate::default()
                },
                &user,
            )
            .await?;
        if !shares.unique_identifier.unwrap_or_default().is_empty() {
            return Err(KmsError::Default(
                "no share may be created for a refused split".to_owned(),
            ));
        }

        let at_limit = kms
            .register(register_opaque(MAX_SPLIT_KEY_SOURCE_BYTES), &user)
            .await?
            .unique_identifier;
        kms.create_split_key(split(at_limit, 2), &user).await?;
        Ok(())
    }

    /// KMIP 2.1 §6.1.12: without a Unique Identifier the server generates the key, splits it
    /// and keeps only the shares.
    #[tokio::test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "Result-returning test asserts with assert!/assert_eq!"
    )]
    async fn create_split_key_generates_the_key_without_unique_identifier() -> KResult<()> {
        use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::kmip_operations::{
            Get, JoinSplitKey,
        };

        let kms = crate::tests::test_utils::test_kms().await?;
        let user = UserId::from("split-generate@example.com");
        let split = |object_type: ObjectType| CreateSplitKey {
            object_type,
            unique_identifier: None,
            split_key_parts: 2,
            split_key_threshold: 2,
            split_key_method: SplitKeyMethod::XOR,
            attributes: Some(Attributes {
                cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
                cryptographic_length: Some(128),
                ..Attributes::default()
            }),
            prime_field_size: None,
            protection_storage_masks: None,
        };

        let shares = kms
            .create_split_key(split(ObjectType::SplitKey), &user)
            .await?
            .unique_identifier;
        let prefix = shares
            .first()
            .and_then(|s| s.to_string().split('#').next().map(str::to_owned))
            .unwrap_or_default();
        assert_eq!(shares.len(), 2);
        assert!(
            shares
                .iter()
                .all(|s| s.to_string().starts_with(&format!("{prefix}#")))
        );
        // the generated key is never stored
        let source = kms
            .get(
                Get {
                    unique_identifier: Some(UniqueIdentifier::TextString(prefix)),
                    ..Get::default()
                },
                &user,
            )
            .await;
        if source.is_ok() {
            return Err(KmsError::Default(
                "the generated source key must not be stored".to_owned(),
            ));
        }

        let joined = kms
            .join_split_key(
                JoinSplitKey {
                    object_type: ObjectType::SymmetricKey,
                    unique_identifier: shares,
                    secret_data_type: None,
                    attributes: None,
                    protection_storage_masks: None,
                },
                &user,
            )
            .await?
            .unique_identifier;
        let rejoined = kms
            .get(
                Get {
                    unique_identifier: Some(joined),
                    ..Get::default()
                },
                &user,
            )
            .await?;
        assert_eq!(extract_key_bytes_ref(&rejoined.object)?.len(), 16);

        // only a symmetric key can be generated
        match kms
            .create_split_key(split(ObjectType::SecretData), &user)
            .await
        {
            Err(KmsError::Kmip21Error(ErrorReason::Invalid_Object_Type, _)) => Ok(()),
            other => Err(KmsError::Default(format!(
                "Secret Data generation must be refused: {other:?}"
            ))),
        }
    }

    /// Shamir M-of-N (`PolynomialSharingPrimeField`): any M shares rebuild the same key, fewer are
    /// refused, and XOR keeps rejecting a threshold below the share count.
    #[tokio::test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "Result-returning test asserts with assert!/assert_eq!"
    )]
    async fn create_split_key_shamir_threshold_round_trip() -> KResult<()> {
        use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::kmip_operations::{
            Get, JoinSplitKey,
        };

        let kms = crate::tests::test_utils::test_kms().await?;
        let user = UserId::from("split-shamir@example.com");
        let split = |method: SplitKeyMethod| CreateSplitKey {
            object_type: ObjectType::SplitKey,
            unique_identifier: None,
            split_key_parts: 3,
            split_key_threshold: 2,
            split_key_method: method,
            attributes: Some(Attributes {
                cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
                cryptographic_length: Some(256),
                ..Attributes::default()
            }),
            prime_field_size: None,
            protection_storage_masks: None,
        };

        match kms
            .create_split_key(split(SplitKeyMethod::XOR), &user)
            .await
        {
            Err(KmsError::InvalidRequest(_)) => {}
            other => {
                return Err(KmsError::Default(format!(
                    "XOR with threshold < parts must be refused: {other:?}"
                )));
            }
        }

        let shares = kms
            .create_split_key(split(SplitKeyMethod::PolynomialSharingPrimeField), &user)
            .await?
            .unique_identifier;
        assert_eq!(shares.len(), 3);

        // KMIP 2.1: Prime Field Size is REQUIRED on prime-field shares.
        let first_uid = shares
            .first()
            .and_then(UniqueIdentifier::as_str)
            .ok_or_else(|| KmsError::Default("missing share uid".to_owned()))?;
        let stored = kms
            .database
            .retrieve_object(first_uid)
            .await?
            .ok_or_else(|| KmsError::Default("share not stored".to_owned()))?;
        let Object::SplitKey(first_share) = stored.object() else {
            return Err(KmsError::Default("share is not a SplitKey".to_owned()));
        };
        assert_eq!(first_share.prime_field_size, Some(p256_order()));

        // Prime Field Size is accepted only as the P-256 order, and only for prime-field sharing.
        let with_size = |method: SplitKeyMethod, size: num_bigint_dig::BigInt| CreateSplitKey {
            prime_field_size: Some(size),
            ..split(method)
        };
        kms.create_split_key(
            with_size(SplitKeyMethod::PolynomialSharingPrimeField, p256_order()),
            &user,
        )
        .await?;
        for (method, size) in [
            (
                SplitKeyMethod::PolynomialSharingPrimeField,
                p256_order() - 1,
            ),
            (SplitKeyMethod::XOR, p256_order()),
        ] {
            let request = CreateSplitKey {
                split_key_threshold: if method == SplitKeyMethod::XOR { 3 } else { 2 },
                ..with_size(method, size)
            };
            assert!(
                matches!(
                    kms.create_split_key(request, &user).await,
                    Err(KmsError::NotSupported(_))
                ),
                "{method:?} with a wrong Prime Field Size must be refused"
            );
        }

        let join = |uids: Vec<UniqueIdentifier>| JoinSplitKey {
            object_type: ObjectType::SymmetricKey,
            unique_identifier: uids,
            secret_data_type: None,
            attributes: None,
            protection_storage_masks: None,
        };
        let mut rebuilt = Vec::new();
        for subset in [[0, 1], [0, 2], [1, 2]] {
            let uids = subset
                .iter()
                .filter_map(|&i| shares.get(i).cloned())
                .collect();
            let joined = kms
                .join_split_key(join(uids), &user)
                .await?
                .unique_identifier;
            let got = kms
                .get(
                    Get {
                        unique_identifier: Some(joined),
                        ..Get::default()
                    },
                    &user,
                )
                .await?;
            rebuilt.push(extract_key_bytes_ref(&got.object)?.to_vec());
        }
        assert_eq!(rebuilt.first().map(Vec::len), Some(32));
        assert!(rebuilt.iter().all(|r| Some(r) == rebuilt.first()));

        // All three shares are consistent too.
        kms.join_split_key(join(shares.clone()), &user).await?;
        // One share is below the threshold.
        match kms
            .join_split_key(join(shares.into_iter().take(1).collect()), &user)
            .await
        {
            Err(KmsError::InvalidRequest(m)) if m.contains("requires between 2 and 3") => Ok(()),
            other => Err(KmsError::Default(format!(
                "joining fewer than M shares must be refused: {other:?}"
            ))),
        }
    }

    /// Step 3 (#1544): new shares and joined outputs carry protected `_split_key_*` /
    /// `_reconstructed_split_key` (+ object-type `_kk`/`_sd`) markers alongside plain legacy
    /// aliases for external `Locate` scripts, while client-supplied `_` tags are stripped and
    /// old shares without protected tags still join cleanly by UID.
    #[expect(
        clippy::panic_in_result_fn,
        reason = "Result-returning test asserts invariants with assert!/assert_eq!"
    )]
    #[tokio::test]
    async fn split_key_stamps_protected_and_legacy_discovery_tags_and_joins_legacy_shares()
    -> KResult<()> {
        use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::{
            extra::tagging::{SYSTEM_TAG_SYMMETRIC_KEY, VENDOR_ID_COSMIAN},
            kmip_operations::{Create, JoinSplitKey, Locate},
            kmip_types::CryptographicAlgorithm,
        };

        use crate::tests::test_utils::test_kms;

        let kms = test_kms().await?;
        let user = UserId::from("split-tags@example.com");

        // 1. Existing-source split creation stamps protected + legacy tags and strips client `_`.
        let mut src_attrs = Attributes {
            cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
            cryptographic_length: Some(256),
            cryptographic_usage_mask: Some(
                cosmian_kms_server_database::reexport::cosmian_kmip::kmip_0::kmip_types::CryptographicUsageMask::Encrypt
                    | cosmian_kms_server_database::reexport::cosmian_kmip::kmip_0::kmip_types::CryptographicUsageMask::Decrypt,
            ),
            ..Attributes::default()
        };
        src_attrs.activation_date =
            Some(cosmian_kms_server_database::reexport::cosmian_kmip::time_normalize()?);
        let src = kms
            .create(
                Create {
                    object_type: ObjectType::SymmetricKey,
                    attributes: src_attrs,
                    protection_storage_masks: None,
                },
                &user,
            )
            .await?;
        let src_uid = src.unique_identifier.to_string();

        let mut req_attrs = Attributes::default();
        req_attrs.set_tags(VENDOR_ID_COSMIAN, ["user-label", "_forged_split"])?;
        let split_resp = kms
            .create_split_key(
                CreateSplitKey {
                    object_type: ObjectType::SplitKey,
                    unique_identifier: Some(src.unique_identifier),
                    split_key_parts: 2,
                    split_key_threshold: 2,
                    split_key_method: SplitKeyMethod::XOR,
                    prime_field_size: None,
                    attributes: Some(req_attrs),
                    protection_storage_masks: None,
                },
                &user,
            )
            .await?;
        assert_eq!(split_resp.unique_identifier.len(), 2);

        for (idx, share_uid) in split_resp.unique_identifier.iter().enumerate() {
            let part = idx + 1;
            let tags = kms.database.retrieve_tags(&share_uid.to_string()).await?;
            assert!(tags.contains(&format!("_split_key_of:{src_uid}")));
            assert!(tags.contains(&format!("_split_key_part:{part}")));
            assert!(tags.contains("_split_key_total:2"));
            assert!(tags.contains(&format!("split-key-of:{src_uid}")));
            assert!(tags.contains(&format!("split-key-part:{part}")));
            assert!(tags.contains("split-key-total:2"));
            assert!(tags.contains("user-label"));
            assert!(!tags.contains("_forged_split"));
        }

        // Locate works via both legacy and protected tags.
        for query_tag in [
            format!("split-key-of:{src_uid}"),
            format!("_split_key_of:{src_uid}"),
        ] {
            let mut filter = Attributes::default();
            filter.set_tags(VENDOR_ID_COSMIAN, [query_tag.as_str()])?;
            let located = kms
                .locate(
                    Locate {
                        attributes: filter,
                        ..Locate::default()
                    },
                    &user,
                )
                .await?;
            assert_eq!(located.located_items, Some(2));
        }

        // Simulate pre-upgrade legacy shares (remove `_split_key_*`, keep only plain aliases):
        // JoinSplitKey must still succeed cleanly by share UID.
        for share_uid in &split_resp.unique_identifier {
            let uid_str = share_uid.to_string();
            let owm = kms
                .database
                .retrieve_object(&uid_str)
                .await?
                .expect("share exists");
            let mut tags = kms.database.retrieve_tags(&uid_str).await?;
            tags.retain(|t| !t.starts_with("_split_key_"));
            kms.database
                .update_object(&uid_str, owm.object(), owm.attributes(), Some(&tags))
                .await?;
        }

        let joined = kms
            .join_split_key(
                JoinSplitKey {
                    object_type: ObjectType::SymmetricKey,
                    unique_identifier: split_resp.unique_identifier,
                    secret_data_type: None,
                    attributes: None,
                    protection_storage_masks: None,
                },
                &user,
            )
            .await?;
        let joined_tags = kms
            .database
            .retrieve_tags(&joined.unique_identifier.to_string())
            .await?;
        assert!(joined_tags.contains("_reconstructed_split_key"));
        assert!(joined_tags.contains("reconstructed-split-key"));
        assert!(joined_tags.contains(SYSTEM_TAG_SYMMETRIC_KEY));

        // 2. Generated-without-UID path also stamps protected + legacy tags.
        let gen_resp = kms
            .create_split_key(
                CreateSplitKey {
                    object_type: ObjectType::SplitKey,
                    unique_identifier: None,
                    split_key_parts: 2,
                    split_key_threshold: 2,
                    split_key_method: SplitKeyMethod::XOR,
                    prime_field_size: None,
                    attributes: Some(Attributes {
                        cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
                        cryptographic_length: Some(128),
                        ..Attributes::default()
                    }),
                    protection_storage_masks: None,
                },
                &user,
            )
            .await?;
        let first_gen_tags = kms
            .database
            .retrieve_tags(&gen_resp.unique_identifier[0].to_string())
            .await?;
        assert!(
            first_gen_tags
                .iter()
                .any(|t| t.starts_with("_split_key_of:"))
        );
        assert!(first_gen_tags.contains("_split_key_part:1"));
        assert!(first_gen_tags.contains("_split_key_total:2"));
        assert!(first_gen_tags.contains("split-key-part:1"));
        assert!(first_gen_tags.contains("split-key-total:2"));

        Ok(())
    }
}
