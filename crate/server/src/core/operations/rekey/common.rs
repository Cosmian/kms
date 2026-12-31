//! Shared logic for KMIP `ReKey` (§6.1.46), `ReKeyKeyPair` (§6.1.47), and `ReCertify` (§6.1.45) operations.
//!
//! All section references are to KMIP 2.1 (OASIS Standard).
//!
//! All rotation operations follow the same pattern via the [`RekeyOperation`] trait:
//! - Validate inputs and resolve candidates for rotation.
//! - Detect wrapping context on existing objects.
//! - Generate replacement material (new key/cert) with fresh UIDs.
//! - Prepare attributes: links, lifecycle dates, rotation metadata.
//! - Re-wrap new objects if the originals were wrapped.
//! - Prepare retirement and dependant updates without publishing replacement material.
//! - Commit replacements, conditional retirement, and dependant updates atomically.
//! - Build and return the KMIP response.

use std::collections::HashSet;

use cosmian_kms_server_database::reexport::{
    cosmian_kmip::{
        kmip_0::kmip_types::{ErrorReason, State},
        kmip_2_1::{
            extra::tagging::SYSTEM_TAG_AZURE_EKM,
            kmip_attributes::Attributes,
            kmip_data_structures::KeyWrappingSpecification,
            kmip_objects::{Object, ObjectType},
            kmip_types::{
                EncodingOption, EncryptionKeyInformation, LinkType, LinkedObjectIdentifier,
                MacSignatureKeyInformation, RotateName, UniqueIdentifier,
            },
        },
    },
    cosmian_kms_interfaces::{AtomicOperation, ObjectWithMetadata},
};
use cosmian_logger::{info, warn};
use uuid::Uuid;

use crate::{
    core::{
        KMS,
        operations::key_ops::ObjectLifecycleExt,
        uid_utils::ObjectHandle,
        wrapping::{
            LocalWrappingKey, bind_to_row, embed_gcm_iv_at_rest, is_server_kek,
            unwrap_stored_object, wrap_and_cache, wrap_object, wrap_with_local_key,
        },
    },
    error::KmsError,
    middlewares::UserId,
    result::KResult,
    routes::{
        jwks::JWKS_TAG,
        spire::{transit::TRANSIT_TAG_PREFIX, transit_encryption::TRANSIT_VERSION_TAG_PREFIX},
    },
};

impl KMS {
    /// Retrieve all objects of `object_type` matching the given identifier.
    ///
    /// Lifecycle-state filtering is left to [`KMS::select_unique_key`], which runs it
    /// after the permission check so that the state of an object the caller may not use
    /// never leaks (COSMIAN-2026-037).
    pub(crate) async fn retrieve_eligible_keys(
        &self,
        object_handle: ObjectHandle<'_>,
        object_type: ObjectType,
    ) -> KResult<Vec<ObjectWithMetadata>> {
        Ok(self
            .database
            .retrieve_objects(object_handle)
            .await?
            .into_values()
            .filter(|owm| owm.object().object_type() == object_type)
            .map(std::sync::Arc::unwrap_or_clone)
            .collect())
    }

    /// Returns `true` if `attrs` represents the latest generation in its named keyset.
    pub(crate) async fn is_keyset_latest(
        &self,
        uid: &str,
        attrs: &Attributes,
        user: &UserId,
    ) -> KResult<bool> {
        let Some(name) = attrs
            .rotate_name
            .as_ref()
            .and_then(cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::kmip_types::RotateName::value)
        else {
            return Ok(true);
        };
        let current_gen = attrs.rotate_generation.unwrap_or(0);
        // Uncached: re-key eligibility must reflect the current keyset state, including
        // rotations performed by other KMS nodes sharing this database.
        let all = self
            .database
            .find_by_rotate_name_uncached(name, None, user)
            .await?;
        Ok(!all.iter().any(|(other_uid, other_attrs)| {
            other_uid != uid && other_attrs.rotate_generation.unwrap_or(0) > current_gen
        }))
    }

    /// Reject a Re-Key / Re-KeyKeyPair request when the selected key is not the latest
    /// generation in its named keyset.
    ///
    /// No-ops for keys that are not part of a named keyset (no `rotate_name`).
    pub(crate) async fn enforce_keyset_latest(
        &self,
        uid: &str,
        attrs: &Attributes,
        user: &UserId,
        op_name: &str,
    ) -> KResult<()> {
        if !self.is_keyset_latest(uid, attrs, user).await? {
            return Err(KmsError::InvalidRequest(format!(
                "{op_name}: key '{uid}' is not the latest in its keyset — only the latest \
                 generation can be rotated"
            )));
        }
        Ok(())
    }

    /// Compute the replacement UID for `uid`: a fresh UUID when bound to Azure EKM
    /// (whose `external_key.id` rejects `@`), otherwise [`UniqueIdentifier::rotation_successor`].
    pub(crate) async fn rotation_successor_uid(
        &self,
        uid: &str,
        attrs: &Attributes,
    ) -> KResult<String> {
        if self.is_azure_ekm_key(uid).await? {
            Ok(Uuid::new_v4().to_string())
        } else {
            Ok(UniqueIdentifier::rotation_successor(
                attrs.rotate_name.as_ref().and_then(RotateName::value),
                attrs.rotate_generation,
            ))
        }
    }

    /// Take from the replaced key the tags its replacement inherits, so that a lookup by tag
    /// finds the replacement only. Like the Name attribute (KMIP 2.1 Table 304), a tag moves to
    /// the replacement; the replaced key stays reachable by its Unique Identifier and keeps the
    /// tags that [`is_inheritable_tag`] excludes, plus `jwks`: the JWKS endpoint serves Deactivated
    /// public keys so that tokens signed before the rotation stay verifiable, and the replacement
    /// inherits `jwks` too. Returns the tags the replaced key keeps, or `None` when the key has
    /// no indexed tags (a Redis record written before the index held tags): its tags are then
    /// left as they are, instead of wiping the copy in its attributes.
    async fn release_inherited_tags(
        &self,
        old_uid: &str,
        object: &mut Object,
        attributes: &mut Attributes,
    ) -> KResult<Option<HashSet<String>>> {
        let indexed = self.database.retrieve_tags(old_uid).await?;
        if indexed.is_empty() {
            return Ok(None);
        }
        let kept: HashSet<String> = indexed
            .into_iter()
            .filter(|tag| !is_inheritable_tag(tag) || tag == JWKS_TAG)
            .collect();
        attributes.set_tags(self.vendor_id(), &kept)?;
        if let Ok(object_attributes) = object.attributes_mut() {
            object_attributes.set_tags(self.vendor_id(), &kept)?;
        }
        Ok(Some(kept))
    }

    /// Prepare retirement and dependant updates without persisting them.
    pub(crate) async fn default_prepare_finalization(
        &self,
        user: &UserId,
        candidates: &[RotationCandidate],
        replacements: &[ReplacementObject],
    ) -> KResult<Vec<AtomicOperation>> {
        let mut operations: Vec<AtomicOperation> = Vec::new();

        for (c, r) in candidates.iter().zip(replacements.iter()) {
            let (mut old_object, mut old_attributes) = retire_old_key(&c.owm, &r.new_uid)?;
            let kept_tags = self
                .release_inherited_tags(c.owm.id(), &mut old_object, &mut old_attributes)
                .await?;
            operations.push(versioned_update_op_with_tags(
                &c.owm,
                old_object,
                old_attributes,
                kept_tags,
            ));
            // see `retire_old_key`: only an Active object is moved to Deactivated
            if c.owm.effective_state() == State::Active {
                operations.push(AtomicOperation::UpdateState((
                    c.owm.id().to_owned(),
                    State::Deactivated,
                )));
            }
            if let Some(ref new_wrapping_uid) = r.rewrap_to {
                Box::pin(self.rewrap_dependants(
                    user,
                    ObjectHandle::from(c.owm.id()),
                    ObjectHandle::from(new_wrapping_uid),
                    Some(r),
                    &mut operations,
                ))
                .await?;
            }
        }

        Ok(operations)
    }

    /// Default implementation for [`RekeyOperation::rewrap_new_objects`].
    pub(crate) async fn default_rewrap_new_objects(
        &self,
        user: &UserId,
        replacements: &mut [ReplacementObject],
        wrap_specs: &[Option<KeyWrappingSpecification>],
    ) -> KResult<()> {
        for (replacement, spec) in replacements.iter_mut().zip(wrap_specs.iter()) {
            Box::pin(wrap_and_cache(
                self,
                user,
                &UniqueIdentifier::TextString(replacement.new_uid.clone()),
                &mut replacement.object,
            ))
            .await?;

            let Some(mut rewrap_spec) = spec.clone() else {
                continue;
            };
            if replacement.object.is_wrapped() {
                continue;
            }
            if replacement
                .object
                .key_block()
                .is_ok_and(|kb| kb.key_bytes().is_ok())
            {
                rewrap_spec.encoding_option = Some(EncodingOption::NoEncoding);
            }

            let unwrapped_object = replacement.object.clone();
            Box::pin(wrap_object(
                &mut replacement.object,
                &rewrap_spec,
                self,
                user,
            ))
            .await?;
            embed_gcm_iv_at_rest(&mut replacement.object)?;
            self.database
                .unwrapped_cache()
                .insert(
                    replacement.new_uid.clone(),
                    &replacement.object,
                    unwrapped_object,
                )
                .await?;
        }
        Ok(())
    }

    /// Re-wrap all keys that were wrapped by the old wrapping key.
    pub(crate) async fn rewrap_dependants(
        &self,
        owner: &UserId,
        old_handle: ObjectHandle<'_>,
        new_handle: ObjectHandle<'_>,
        new_key: Option<&ReplacementObject>,
        operations: &mut Vec<AtomicOperation>,
    ) -> KResult<()> {
        let old_uid = old_handle.as_str();
        let new_uid = new_handle.as_str();
        let wrapped_dependants = match self.database.find_wrapped_by(old_uid, owner).await {
            Ok(deps) => deps,
            Err(e) => {
                warn!("find_wrapped_by({old_uid}) failed — skipping re-wrap of dependants: {e}");
                vec![]
            }
        };

        for (dep_uid, _dep_state, _dep_attrs) in wrapped_dependants {
            let Some(dep_owm) = self.database.retrieve_object(&dep_uid).await? else {
                warn!("wrapped dependant {dep_uid} not found, skipping");
                continue;
            };
            if dep_owm.owner() != owner {
                warn!(
                    "skipping re-wrap of dependant {dep_uid}: owned by '{}', not by '{owner}'",
                    dep_owm.owner()
                );
                continue;
            }
            let mut dep_object = dep_owm.object().clone();
            let dep_attrs = dep_owm.attributes().clone();

            if let Some(op) = self
                .rewrap_single_dependant(
                    owner,
                    &dep_uid,
                    &mut dep_object,
                    dep_attrs,
                    new_uid,
                    new_key,
                )
                .await?
            {
                operations.push(op);
            }
        }
        Ok(())
    }

    /// Unwrap and re-wrap a single dependant object with the new wrapping key.
    async fn rewrap_single_dependant(
        &self,
        owner: &UserId,
        dep_uid: &str,
        dep_object: &mut Object,
        mut dep_attrs: Attributes,
        new_uid: &str,
        new_key: Option<&ReplacementObject>,
    ) -> KResult<Option<AtomicOperation>> {
        let dep_wrap_spec = dep_object
            .key_block()
            .ok()
            .and_then(|kb| kb.key_wrapping_data.as_ref())
            .map(|kwd| KeyWrappingSpecification {
                wrapping_method: kwd.wrapping_method,
                encryption_key_information: Some(EncryptionKeyInformation {
                    unique_identifier: UniqueIdentifier::TextString(new_uid.to_owned()),
                    cryptographic_parameters: kwd
                        .encryption_key_information
                        .as_ref()
                        .and_then(|e| e.cryptographic_parameters.clone()),
                }),
                mac_or_signature_key_information: kwd.mac_signature_key_information.clone().map(
                    |m| MacSignatureKeyInformation {
                        unique_identifier: UniqueIdentifier::TextString(new_uid.to_owned()),
                        cryptographic_parameters: m.cryptographic_parameters,
                    },
                ),
                attribute_name: None,
                encoding_option: kwd.encoding_option,
            });

        let Some(mut spec) = dep_wrap_spec else {
            return Ok(None);
        };

        if let Err(e) = Box::pin(unwrap_stored_object(dep_object, dep_uid, self, owner)).await {
            warn!("failed to unwrap dependant {dep_uid}: {e}, skipping");
            return Ok(None);
        }
        // Wrapped by the server KEK from now on: TTLV encoding carries the row binding.
        if is_server_kek(self, new_uid) {
            if let Err(e) = bind_to_row(dep_object, dep_uid) {
                warn!("failed to bind dependant {dep_uid} to its row: {e}, skipping");
                return Ok(None);
            }
            spec.encoding_option = Some(EncodingOption::TTLVEncoding);
        }
        let result = if let Some(key) = new_key {
            if key.attributes.state == Some(State::Active) {
                // The replacement belongs to the caller and is not published until the batch commits.
                wrap_with_local_key(
                    dep_object,
                    &spec,
                    self,
                    owner,
                    &LocalWrappingKey {
                        uid: &key.new_uid,
                        object: &key.object,
                        attributes: &key.attributes,
                        owner: owner.as_str(),
                    },
                )
                .await
            } else {
                Err(KmsError::NotSupported(format!(
                    "The wrapping key {new_uid} is not active"
                )))
            }
        } else {
            wrap_object(dep_object, &spec, self, owner).await
        }
        .and_then(|()| embed_gcm_iv_at_rest(dep_object));
        if let Err(e) = result {
            warn!("failed to re-wrap dependant {dep_uid} with new key: {e}, skipping");
            return Ok(None);
        }

        dep_attrs.set_link(
            LinkType::WrappingKeyLink,
            LinkedObjectIdentifier::TextString(new_uid.to_owned()),
        );
        dep_attrs.set_wrapping_key_id(self.vendor_id(), new_uid);

        Ok(Some(AtomicOperation::UpdateObject((
            dep_uid.to_owned(),
            dep_object.clone(),
            dep_attrs,
            None,
        ))))
    }
}

// ─── Trait: RekeyOperation ───────────────────────────────────────────────────

/// An existing object that is a candidate for rotation.
pub(crate) struct RotationCandidate {
    /// The object-with-metadata from the database.
    pub owm: ObjectWithMetadata,
    /// The UID of this object.
    pub uid: String,
}

impl RotationCandidate {
    /// Follow `PublicKeyLink` on this candidate's private key to resolve the paired public key UID.
    pub(crate) fn public_key_uid(&self) -> KResult<String> {
        self.owm
            .attributes()
            .get_link(LinkType::PublicKeyLink)
            .map(|l| l.to_string())
            .ok_or_else(|| {
                KmsError::InvalidRequest(
                    "ReKeyKeyPair: the private key has no PublicKeyLink. Cannot determine the \
                     paired public key."
                        .to_owned(),
                )
            })
    }
}

/// A newly generated replacement object, not yet visible in the database.
pub(crate) struct ReplacementObject {
    /// The fresh UID for the replacement.
    pub new_uid: String,
    /// The UID of the old object being replaced.
    pub old_uid: String,
    /// The new KMIP object (key or certificate).
    pub object: Object,
    /// Attributes for the new object.
    pub attributes: Attributes,
    /// Tags for the new object (used in `AtomicOperation::Create`).
    pub tags: HashSet<String>,
    /// If `Some`, dependants of the old object will be re-wrapped/re-linked
    /// to this UID in the rotation batch. `None` means no dependant processing for this slot.
    pub rewrap_to: Option<String>,
}

impl ReplacementObject {
    /// Apply replacement attributes, lifecycle setup, and tag extraction to this key slot.
    ///
    /// Combines [`setup_new_key`] + attribute/tag extraction into a single call to
    /// avoid repetition when processing both the SK and PK in `prepare_attributes`.
    pub(crate) fn finalize(
        &mut self,
        new_attrs: &Attributes,
        requested: Option<&Attributes>,
        object_type: ObjectType,
        old_uid: &str,
        paired_key: Option<(&str, LinkType)>,
        vendor_id: &str,
    ) -> KResult<()> {
        setup_new_key(
            &mut self.object,
            new_attrs,
            requested,
            object_type,
            old_uid,
            paired_key,
        )?;
        // Stamp the embedded attributes with the correct UID.
        // `create_symmetric_key_kmip_object` always assigns a random UUID to
        // `attributes.unique_identifier`; replace it with `new_uid` so that
        // GetAttributes always returns a `unique_identifier` that matches the
        // object's actual stored UID.
        if let Ok(embedded_attrs) = self.object.attributes_mut() {
            embedded_attrs.unique_identifier =
                Some(UniqueIdentifier::TextString(self.new_uid.clone()));
        }
        let attrs = self.object.attributes().cloned().unwrap_or_default();
        self.tags = attrs.get_tags(vendor_id);
        self.attributes = attrs;
        Ok(())
    }
}

/// Unified trait for all rotation operations: `ReKey`, `ReKeyKeyPair`, and `ReCertify`.
///
/// Each implementor provides type-specific logic for the rotation pipeline;
/// the shared [`execute_rekey`] orchestrator drives all steps in order.
/// Wrapping detection and atomic persist are handled directly in [`execute_rekey`];
/// the remaining 6 steps below are overridable.
///
/// The associated types `Candidates` and `Replacements` encode the expected cardinality
/// at compile time (e.g. `[RotationCandidate; 1]` for symmetric, `[RotationCandidate; 2]`
/// for key pairs), eliminating runtime indexing errors.
pub(crate) trait RekeyOperation {
    /// The KMIP request type (e.g. `ReKey`, `ReKeyKeyPair`, `Certify`).
    type Request;
    /// The KMIP response type (e.g. `ReKeyResponse`, `ReKeyKeyPairResponse`).
    type Response;
    /// The set of rotation candidates produced by [`Self::validate`].
    /// Use `[RotationCandidate; 1]` for single-object operations (symmetric, certificate)
    /// or `[RotationCandidate; 2]` for key pairs (SK + PK).
    type Candidates: AsRef<[RotationCandidate]>;
    /// The set of replacement objects produced by [`Self::generate_replacement`].
    /// Use `[ReplacementObject; 1]` for single-object operations
    /// or `[ReplacementObject; 2]` for key pairs.
    type Replacements: AsRef<[ReplacementObject]> + AsMut<[ReplacementObject]>;

    /// Step 1: Parse request, validate inputs, check permissions.
    ///
    /// Returns [`Self::Candidates`] — the existing objects eligible for rotation.
    fn validate(
        &self,
        kms: &KMS,
        request: &Self::Request,
        user: &UserId,
    ) -> impl std::future::Future<Output = KResult<Self::Candidates>>;

    /// Step 3: Generate replacement material (new key/cert + fresh UIDs).
    ///
    /// Any object read here is authorized as `user`, the requester.
    /// Returns [`Self::Replacements`] — one replacement per candidate.
    fn generate_replacement(
        &self,
        kms: &KMS,
        user: &UserId,
        candidates: &Self::Candidates,
    ) -> impl Future<Output = KResult<Self::Replacements>>;

    /// Step 4: Prepare attributes — links, lifecycle dates, rotation metadata.
    fn prepare_attributes(
        &self,
        kms: &KMS,
        candidates: &Self::Candidates,
        replacements: &mut Self::Replacements,
    ) -> KResult<()>;

    /// Step 5: Re-wrap new objects if originals were wrapped.
    ///
    /// The default implementation handles both:
    /// 1. Server-wide KEK wrapping (via `wrap_and_cache` — no-op if no KEK configured)
    /// 2. Re-wrapping with the same spec as the old object (if it was wrapped)
    ///
    /// Certificates should override with a no-op since they are never wrapped.
    fn rewrap_new_objects(
        &self,
        kms: &KMS,
        user: &UserId,
        replacements: &mut Self::Replacements,
        wrap_specs: &[Option<KeyWrappingSpecification>],
    ) -> impl std::future::Future<Output = KResult<()>> {
        kms.default_rewrap_new_objects(user, replacements.as_mut(), wrap_specs)
    }

    /// Prepare retirement and dependant updates for the atomic rotation batch.
    ///
    /// Key replacements are still in memory while dependants are rewrapped.
    /// Certificates override this to relink keys to the unpublished replacement.
    fn prepare_finalization(
        &self,
        kms: &KMS,
        user: &UserId,
        candidates: &Self::Candidates,
        replacements: &Self::Replacements,
    ) -> impl Future<Output = KResult<Vec<AtomicOperation>>> {
        kms.default_prepare_finalization(user, candidates.as_ref(), replacements.as_ref())
    }

    /// Step 8: Build the KMIP response from the completed replacements.
    fn build_response(&self, replacements: &Self::Replacements) -> Self::Response;
}

/// Execute the full rotation pipeline using a [`RekeyOperation`] implementor.
///
/// Generate and prepare in memory, then publish replacements and retire the source objects
/// in one transaction. A version conflict rolls back the entire rotation before any
/// replacement is visible to clients.
pub(crate) async fn execute_rekey<T: RekeyOperation>(
    op: &T,
    kms: &KMS,
    request: &T::Request,
    user: &UserId,
) -> KResult<T::Response> {
    let candidates = op.validate(kms, request, user).await?;
    let wrap_specs: Vec<_> = candidates
        .as_ref()
        .iter()
        .map(|c| c.owm.object().rewrap_spec())
        .collect();
    let mut replacements = op.generate_replacement(kms, user, &candidates).await?;
    op.prepare_attributes(kms, &candidates, &mut replacements)?;
    for (candidate, replacement) in candidates.as_ref().iter().zip(replacements.as_mut()) {
        inherit_user_tags(kms, &candidate.uid, replacement).await?;
        if matches!(
            replacement.object.object_type(),
            ObjectType::SymmetricKey | ObjectType::PrivateKey
        ) && kms.is_azure_ekm_key(&candidate.uid).await?
        {
            replacement.tags.insert(SYSTEM_TAG_AZURE_EKM.to_owned());
        }
    }
    op.rewrap_new_objects(kms, user, &mut replacements, &wrap_specs)
        .await?;
    let mut persist_ops = op
        .prepare_finalization(kms, user, &candidates, &replacements)
        .await?;
    // A replacement keeps the OPA domain of the object it replaces (key pairs: same index).
    let candidates = candidates.as_ref();
    persist_ops.extend(replacements.as_ref().iter().enumerate().map(|(index, r)| {
        let domain = candidates
            .get(index)
            .or_else(|| candidates.first())
            .map_or_else(String::new, |candidate| candidate.owm.domain().to_owned());
        AtomicOperation::Create((
            r.new_uid.clone(),
            user.to_owned(),
            r.object.clone(),
            r.attributes.clone(),
            r.tags.clone(),
            domain,
        ))
    }));
    kms.constraints.check_new_objects(&persist_ops)?;
    // Keyset-cache invalidation happens only after the full rotation commits.
    kms.database.atomic(user, &persist_ops).await?;
    for (candidate, replacement) in candidates.as_ref().iter().zip(replacements.as_ref()) {
        info!(
            "Rekey finalized: old={} → new={}, user={user}",
            candidate.uid, replacement.new_uid
        );
    }
    Ok(op.build_response(&replacements))
}

// ─── Replacement setup and retirement helpers ────────────────────────────────

/// Give a replacement key the user tags of the key it replaces (the replaced key then loses
/// them, see `KMS::release_inherited_tags`).
///
/// The replacement is generated from attributes stripped of their tags
/// (`Attributes::clean_for_generation`), so it only carries its own system tag. The user tags
/// are read from the tag index, not from the JSON copy in the stored attributes, which can be
/// stale. System tags (`_` prefix) are not inherited: the replacement gets its own, and the
/// server-managed markers are handled by the caller. The Vault transit tags are not inherited
/// either: transit resolves a key version from its `vault_transit:<name>` and
/// `vault_transit_version:<N>` tags, so a replacement carrying the same pair would make version
/// `N` ambiguous between two different keys. Transit has its own rotation, which creates version
/// `N + 1`. Certificates are left out: `ReCertify` already resolves the tags of the new
/// certificate from the index.
async fn inherit_user_tags(
    kms: &KMS,
    old_uid: &str,
    replacement: &mut ReplacementObject,
) -> KResult<()> {
    if replacement.object.object_type() == ObjectType::Certificate {
        return Ok(());
    }
    let user_tags: Vec<String> = kms
        .database
        .retrieve_tags(old_uid)
        .await?
        .into_iter()
        .filter(|tag| is_inheritable_tag(tag))
        .collect();
    if user_tags.is_empty() {
        return Ok(());
    }
    replacement.tags.extend(user_tags);
    replacement
        .attributes
        .set_tags(kms.vendor_id(), &replacement.tags)?;
    if let Ok(object_attributes) = replacement.object.attributes_mut() {
        object_attributes.set_tags(kms.vendor_id(), &replacement.tags)?;
    }
    Ok(())
}

/// Whether a tag of a replaced key is copied onto its replacement: user tags only, minus the
/// Vault transit tags that identify one specific key version.
fn is_inheritable_tag(tag: &str) -> bool {
    !tag.starts_with('_')
        && !tag.starts_with(TRANSIT_TAG_PREFIX)
        && !tag.starts_with(TRANSIT_VERSION_TAG_PREFIX)
}

/// Set up a newly generated key with replacement attributes and links.
///
/// Applies the `ReplacedObjectLink` pointing to the old UID, an optional
/// paired-key cross-link, and the Name from the replacement attributes.
/// Then calls [`ObjectLifecycleExt::setup_with_lifecycle`] to set state / digest, keeps
/// the dates computed by [`Attributes::for_replacement`] (KMIP 2.1 Tables 298/303/308)
/// and applies the `requested` attributes of the request (Tables 300/305/310).
pub(crate) fn setup_new_key(
    key_object: &mut Object,
    replacement_attrs: &Attributes,
    requested: Option<&Attributes>,
    object_type: ObjectType,
    old_uid: &str,
    paired_key: Option<(&str, LinkType)>,
) -> KResult<()> {
    if let Ok(key_attrs) = key_object.attributes_mut() {
        key_attrs.name.clone_from(&replacement_attrs.name);
        key_attrs.extractable = replacement_attrs.extractable;
        key_attrs.sensitive = replacement_attrs.sensitive;
        key_attrs.set_link(
            LinkType::ReplacedObjectLink,
            LinkedObjectIdentifier::TextString(old_uid.to_owned()),
        );
        if let Some((paired_uid, link_type)) = paired_key {
            key_attrs.set_link(
                link_type,
                LinkedObjectIdentifier::TextString(paired_uid.to_owned()),
            );
        }
    }

    key_object.setup_with_lifecycle(object_type, replacement_attrs.activation_date)?;

    if let Ok(key_attrs) = key_object.attributes_mut() {
        // copied (or offset-shifted) from the existing object
        if replacement_attrs.activation_date.is_some() {
            key_attrs.activation_date = replacement_attrs.activation_date;
        }
        key_attrs.deactivation_date = replacement_attrs.deactivation_date;
        key_attrs.process_start_date = replacement_attrs.process_start_date;
        key_attrs.protect_stop_date = replacement_attrs.protect_stop_date;
        if let Some(usage_limits) = &replacement_attrs.usage_limits {
            key_attrs.usage_limits = Some(usage_limits.clone());
        }
        if let Some(requested) = requested {
            key_attrs.merge(&requested_non_managed_attributes(requested), true);
            // The replacement takes over the existing names (Table 304); requested names are
            // desired attributes of the new object (Table 305), added as in Create.
            for name in requested.name.iter().flatten() {
                let names = key_attrs.name.get_or_insert_with(Vec::new);
                if !names.contains(name) {
                    names.push(name.clone());
                }
            }
        }
        // The server owns the Usage Limits Count (KMIP 2.1 §4.59): a requested Count is ignored.
        key_attrs.reset_usage_limits_count();
    }

    // For SymmetricKey, PrivateKey, and SecretData, re-initialize NeverExtractable
    // for the fresh key object based on its new Extractable setting (KMIP 2.1 §4.33).
    if matches!(
        object_type,
        ObjectType::SymmetricKey | ObjectType::PrivateKey | ObjectType::SecretData
    ) && let Ok(key_attrs) = key_object.attributes_mut()
    {
        key_attrs.initialize_never_extractable();
    }

    if let Ok(key_attrs) = key_object.attributes() {
        crate::core::operations::attributes::policy::check_chacha20_iv_length_valid(
            key_object, key_attrs,
        )?;
    }

    Ok(())
}

/// The request's desired attributes without those the server manages on a replacement
/// object (identity, links, names, lifecycle dates and state: KMIP 2.1 Tables 299/304/309)
/// and without vendor attributes (tags, wrapping and rotation metadata).
fn requested_non_managed_attributes(requested: &Attributes) -> Attributes {
    Attributes {
        unique_identifier: None,
        link: None,
        name: None,
        state: None,
        object_type: None,
        initial_date: None,
        last_change_date: None,
        original_creation_date: None,
        activation_date: None,
        deactivation_date: None,
        process_start_date: None,
        protect_stop_date: None,
        destroy_date: None,
        compromise_date: None,
        compromise_occurrence_date: None,
        revocation_reason: None,
        digest: None,
        key_format_type: None,
        vendor_attributes: None,
        rotate_automatic: None,
        rotate_date: None,
        rotate_generation: None,
        rotate_interval: None,
        rotate_latest: None,
        rotate_name: None,
        rotate_offset: None,
        ..requested.clone()
    }
}

/// KMIP 2.1 Tables 307/312 do not list Wrong Key Lifecycle State: a key whose state
/// does not allow it to be re-keyed is refused with Permission Denied.
pub(in crate::core::operations::rekey) fn rekey_state_error(e: KmsError) -> KmsError {
    match e {
        KmsError::Kmip21Error(ErrorReason::Wrong_Key_Lifecycle_State, message) => {
            KmsError::Kmip21Error(ErrorReason::Permission_Denied, message)
        }
        e => e,
    }
}

// ─── Private helpers ─────────────────────────────────────────────────────────

/// Reject a Re-Key request when the UID refers to an HSM-managed key.
///
/// HSM-managed keys have no KMIP attribute storage and are often non-extractable
/// (`CKA_EXTRACTABLE = false`) — they must be managed via the HSM's own tools.
pub(crate) fn reject_hsm_uid(uid: ObjectHandle<'_>, op_name: &str) -> KResult<()> {
    if uid.is_hsm() {
        return Err(KmsError::NotSupported(format!(
            "{op_name} is not supported for HSM-managed keys. \
             Use PKCS#11 vendor tools or the HSM administration console \
             to manage HSM key lifecycle."
        )));
    }
    Ok(())
}

/// Record on the existing object that it has been replaced by `new_uid`.
///
/// An Active object is retired by setting its Deactivation Date to now, which the
/// server may do while the object is Active (KMIP 2.1 §4.18) and which moves it to
/// Deactivated (§4.57 transition 6). Objects in any other state keep their state and
/// Deactivation Date: no other state transition is permitted to Re-key.
fn retire_old_key(owm: &ObjectWithMetadata, new_uid: &str) -> KResult<(Object, Attributes)> {
    let deactivate = owm.effective_state() == State::Active;
    let mut old_object = owm.object().clone();
    let mut old_attributes = owm.attributes().clone();
    old_attributes.retire_for_replacement(new_uid, deactivate)?;
    old_attributes.clear_rotation_flags();
    if deactivate {
        old_attributes.state = Some(State::Deactivated);
    }
    if let Ok(obj_attrs) = old_object.attributes_mut() {
        obj_attrs.retire_for_replacement(new_uid, deactivate)?;
        obj_attrs.clear_rotation_flags();
        if deactivate {
            obj_attrs.state = Some(State::Deactivated);
        }
    }
    Ok((old_object, old_attributes))
}

/// Update the object only if its stored version still equals the one in `owm`; stores without
/// versions use the unconditional update.
pub(crate) fn versioned_update_op(
    owm: &ObjectWithMetadata,
    object: Object,
    attributes: Attributes,
) -> AtomicOperation {
    versioned_update_op_with_tags(owm, object, attributes, None)
}

/// [`versioned_update_op`] that also replaces the tag index of the object when `tags` is set.
pub(crate) fn versioned_update_op_with_tags(
    owm: &ObjectWithMetadata,
    object: Object,
    attributes: Attributes,
    tags: Option<HashSet<String>>,
) -> AtomicOperation {
    match owm.version() {
        Some(version) => AtomicOperation::UpdateObjectIfVersion((
            owm.id().to_owned(),
            object,
            attributes,
            tags,
            version,
        )),
        None => AtomicOperation::UpdateObject((owm.id().to_owned(), object, attributes, tags)),
    }
}

#[cfg(test)]
mod tests {
    use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::{
        kmip_attributes::Attributes,
        kmip_objects::ObjectType,
        kmip_types::{CryptographicAlgorithm, Name, NameType},
        requests::create_symmetric_key_kmip_object,
    };

    use super::setup_new_key;

    fn name(value: &str) -> Name {
        Name {
            name_value: value.to_owned(),
            name_type: NameType::UninterpretedTextString,
        }
    }

    /// The replacement keeps the existing names and adds the requested ones once (KMIP 2.1
    /// Tables 304/305), as the OASIS TC-REKEY-1 test cases expect.
    #[test]
    fn replacement_adds_requested_names_to_existing_ones() {
        let attributes = Attributes {
            cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
            cryptographic_length: Some(256),
            ..Attributes::default()
        };
        let mut key = create_symmetric_key_kmip_object("cosmian", &[0_u8; 32], &attributes)
            .expect("symmetric key");
        let replacement = Attributes {
            name: Some(vec![name("original")]),
            ..Attributes::default()
        };
        let requested = Attributes {
            name: Some(vec![name("original"), name("first-rekey")]),
            ..Attributes::default()
        };
        setup_new_key(
            &mut key,
            &replacement,
            Some(&requested),
            ObjectType::SymmetricKey,
            "old-uid",
            None,
        )
        .expect("setup_new_key");
        assert_eq!(
            key.attributes().expect("attributes").name,
            Some(vec![name("original"), name("first-rekey")])
        );
    }
}
