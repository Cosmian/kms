//! SQL-backed symmetric key rotation (KMIP `ReKey` §6.1.46).
//!
//! This module handles `ReKey` for keys stored in the SQL database — generates fresh
//! key material, manages wrapping/unwrapping, links generations, and retires old keys.

use cosmian_kms_server_database::reexport::{
    cosmian_kmip::{
        kmip_0::kmip_types::State,
        kmip_2_1::{
            KmipOperation,
            kmip_attributes::Attributes,
            kmip_objects::ObjectType,
            kmip_operations::{Create, Operation, ReKey, ReKeyResponse},
            kmip_types::{LinkType, LinkedObjectIdentifier, UniqueIdentifier},
        },
    },
    cosmian_kms_interfaces::ObjectWithMetadata,
};
use time::{Duration, OffsetDateTime};

use super::super::common::{
    RekeyOperation, ReplacementObject, RotationCandidate, reject_hsm_uid, rekey_state_error,
};
use crate::{
    core::{
        KMS,
        operations::{
            algorithm_policy::enforce_kmip_algorithm_policy_for_request,
            derive_key_hsm::{check_rederivable, rederive_hsm_bound_key},
            key_ops::KeySelectionSpec,
        },
        uid_utils::from_request,
    },
    middlewares::UserId,
    result::KResult,
};

/// Implementor of [`RekeyOperation`] for KMIP `ReKey` (KMIP 2.1 §6.1.46) on SQL-backed
/// symmetric keys.
pub(in crate::core::operations::rekey) struct SqlSymmetricRekeyer {
    /// The `Offset` from the `ReKey` request — an interval added to the new key's
    /// `Initial Date` to compute its `Activation Date` (KMIP 2.1 §6.1.46 Table 305).
    pub offset: Option<i64>,
    /// Desired attributes of the replacement key (KMIP 2.1 Table 305).
    pub attributes: Option<Attributes>,
}

impl KeySelectionSpec for SqlSymmetricRekeyer {
    const KMIP_OP: KmipOperation = KmipOperation::Rekey;
    const OP_NAME: &'static str = "ReKey";

    fn accepted_states() -> &'static [State] {
        &[State::Active, State::Deactivated, State::Compromised]
    }

    fn strict_permission_check() -> bool {
        true
    }

    fn is_key_eligible(owm: &ObjectWithMetadata, _vendor_id: &str) -> bool {
        owm.object().object_type() == ObjectType::SymmetricKey
    }
}

impl RekeyOperation for SqlSymmetricRekeyer {
    type Candidates = [RotationCandidate; 1];
    type Replacements = [ReplacementObject; 1];
    type Request = ReKey;
    type Response = ReKeyResponse;

    async fn validate(
        &self,
        kms: &KMS,
        request: &ReKey,
        user: &UserId,
    ) -> KResult<[RotationCandidate; 1]> {
        KMS::reject_protection_storage_masks(request.protection_storage_masks.is_some())?;

        kms.enforce_create_permission(user).await?;

        let object_handle = from_request(request.unique_identifier.as_ref(), "ReKey")?;

        // HSM-managed keys cannot be re-keyed via the SQL pipeline: they have no KMIP
        // attribute storage and are often non-extractable (CKA_EXTRACTABLE = false).
        reject_hsm_uid(object_handle, "Re-Key")?;

        let candidates = kms
            .retrieve_eligible_keys(object_handle, ObjectType::SymmetricKey)
            .await?;

        let owm = kms
            .select_unique_key::<Self, _>(candidates, object_handle.as_str(), user, |owm| {
                // A new Cryptographic Length is allowed (KMIP 2.1 §6.1.46: analogous to
                // Create); a new algorithm or curve is not.
                owm.attributes()
                    .validate_same_algorithm_and_curve([request.attributes.as_ref()], "ReKey")?;
                Ok(())
            })
            .await
            .map_err(rekey_state_error)?;

        // Reject Re-Key on a retired (non-latest) member of a named keyset.
        kms.enforce_keyset_latest(owm.id(), owm.attributes(), user, "ReKey")
            .await?;

        if owm.attributes().is_hsm_bound(kms.vendor_id()) {
            // Refused before the HSM derivation of `generate_replacement`: the replacement keeps
            // the derivation parameters of the source, so request attributes would be dropped.
            if self.attributes.is_some() {
                return Err(crate::error::KmsError::InvalidRequest(
                    "Re-Key of an hsm-bound key derives the next counter and accepts no attributes"
                        .to_owned(),
                ));
            }
            hsm_bound_activation_date(self.offset)?;
            check_rederivable(kms, owm.object(), owm.attributes())?;
        } else if kms.params.kmip_policy.policy_id.is_some()
            && let Some(create_request) = self.length_change_request(kms, owm.attributes())
        {
            // A new key size is checked against the algorithm policy as a Create would be.
            // Re-keying at the same size skips it, so rotating existing keys is unchanged.
            enforce_kmip_algorithm_policy_for_request(
                &kms.params,
                &Operation::Create(Box::new(create_request)),
            )?;
        }

        let uid = owm.id().to_owned();
        Ok([RotationCandidate { owm, uid }])
    }

    async fn generate_replacement(
        &self,
        kms: &KMS,
        user: &UserId,
        candidates: &[RotationCandidate; 1],
    ) -> KResult<[ReplacementObject; 1]> {
        let [candidate] = candidates;
        let new_uid = kms
            .rotation_successor_uid(&candidate.uid, candidate.owm.attributes())
            .await?;
        if candidate.owm.attributes().is_hsm_bound(kms.vendor_id()) {
            // The key bytes exist only in HSMs: derive again with the next counter.
            let derived = rederive_hsm_bound_key(
                kms,
                user,
                candidate.owm.object(),
                candidate.owm.attributes(),
            )
            .await?;
            return Ok([ReplacementObject {
                new_uid,
                old_uid: candidate.uid.clone(),
                object: derived.object,
                attributes: derived.attributes,
                tags: derived.tags,
                rewrap_to: None, // wrapped under KEK_S: nothing is wrapped by a derived key
            }]);
        }
        self.build_replacement(kms, candidates, new_uid)
    }

    fn prepare_attributes(
        &self,
        kms: &KMS,
        candidates: &[RotationCandidate; 1],
        replacements: &mut [ReplacementObject; 1],
    ) -> KResult<()> {
        let [candidate] = candidates;
        let [replacement] = replacements;

        if candidate.owm.attributes().is_hsm_bound(kms.vendor_id()) {
            // The replacement is derived Active, with the lifecycle of a fresh derivation.
            let old = candidate.owm.attributes();
            let attributes = &mut replacement.attributes;
            attributes.unique_identifier =
                Some(UniqueIdentifier::TextString(replacement.new_uid.clone()));
            attributes.name.clone_from(&old.name);
            attributes.set_link(
                LinkType::ReplacedObjectLink,
                LinkedObjectIdentifier::TextString(candidate.uid.clone()),
            );
            attributes.set_rotation_metadata_from(old)?;
            // The Offset delays the Activation Date (KMIP 2.1 §6.1.46): Pre-Active until then.
            if let Some(activation) = hsm_bound_activation_date(self.offset)?
                && attributes
                    .activation_date
                    .is_some_and(|now| activation > now)
            {
                attributes.state = Some(State::PreActive);
                attributes.activation_date = Some(activation);
            }
            return Ok(());
        }

        let new_attrs = candidate
            .owm
            .attributes()
            .for_replacement(&candidate.uid, self.offset)?;

        replacement.finalize(
            &new_attrs,
            self.attributes.as_ref(),
            ObjectType::SymmetricKey,
            &candidate.uid,
            None,
            kms.vendor_id(),
        )?;

        // Preserve WrappingKeyLink if the old key was wrapped
        candidate
            .owm
            .object()
            .copy_wrapping_key_link_to(&mut replacement.attributes);

        // Set rotation metadata
        replacement
            .attributes
            .set_rotation_metadata_from(candidate.owm.attributes())?;

        // Rewrap dependants to the NEW key
        replacement.rewrap_to = Some(replacement.new_uid.clone());

        Ok(())
    }

    fn build_response(&self, replacements: &[ReplacementObject; 1]) -> ReKeyResponse {
        let [replacement] = replacements;
        ReKeyResponse {
            unique_identifier: UniqueIdentifier::TextString(replacement.new_uid.clone()),
        }
    }
}

impl SqlSymmetricRekeyer {
    /// The `Create` request generating the replacement of a key with `old` attributes: the
    /// old key's attributes, with the requested Cryptographic Length if one is given.
    fn generation_request(&self, kms: &KMS, old: &Attributes) -> Create {
        // Clean attributes for generation (removes identity, lifecycle dates, rotation metadata)
        let mut attributes = old.clean_for_generation(kms.vendor_id());
        if let Some(length) = self
            .attributes
            .as_ref()
            .and_then(|requested| requested.cryptographic_length)
        {
            attributes.cryptographic_length = Some(length);
        }
        Create {
            object_type: ObjectType::SymmetricKey,
            attributes,
            protection_storage_masks: None,
        }
    }

    /// The generation request when the Re-Key asks for a Cryptographic Length different from
    /// the old key's, `None` otherwise.
    fn length_change_request(&self, kms: &KMS, old: &Attributes) -> Option<Create> {
        let requested = self.attributes.as_ref()?.cryptographic_length?;
        (old.cryptographic_length != Some(requested)).then(|| self.generation_request(kms, old))
    }

    /// Generates the replacement key (synchronous CPU work).
    fn build_replacement(
        &self,
        kms: &KMS,
        candidates: &[RotationCandidate; 1],
        new_uid: String,
    ) -> KResult<[ReplacementObject; 1]> {
        let [candidate] = candidates;
        let create_request = self.generation_request(kms, candidate.owm.attributes());
        let (_, new_object, new_tags) = kms.create_symmetric_key_and_tags(&create_request)?;

        Ok([ReplacementObject {
            new_uid,
            old_uid: candidate.uid.clone(),
            object: new_object,
            attributes: Attributes::default(), // filled in prepare_attributes
            tags: new_tags,
            rewrap_to: Some(candidate.uid.clone()), // placeholder, replaced in prepare_attributes
        }])
    }
}

/// Activation Date of an `hsm-bound` replacement: `now + offset` (KMIP 2.1 §6.1.46 `Offset`),
/// `None` without an Offset.
fn hsm_bound_activation_date(offset: Option<i64>) -> KResult<Option<OffsetDateTime>> {
    offset
        .map(|secs| {
            OffsetDateTime::now_utc()
                .replace_millisecond(0)
                .map_err(|e| crate::error::KmsError::InvalidRequest(e.to_string()))?
                .checked_add(Duration::seconds(secs))
                .ok_or_else(|| {
                    crate::error::KmsError::InvalidRequest(format!(
                        "Offset {secs}s moves a date out of the supported range"
                    ))
                })
        })
        .transpose()
}

#[cfg(test)]
#[expect(
    clippy::panic_in_result_fn,
    reason = "Result-returning tests assert with assert!/assert_eq!"
)]
mod tests {
    use std::collections::HashSet;

    use base64::{Engine, engine::general_purpose};
    use cosmian_kms_server_database::reexport::{
        cosmian_kmip::{
            kmip_0::kmip_types::{BlockCipherMode, CryptographicUsageMask, KeyWrapType, State},
            kmip_2_1::{
                extra::tagging::{EMPTY_TAGS, VENDOR_ID_COSMIAN},
                kmip_attributes::Attributes,
                kmip_data_structures::KeyWrappingSpecification,
                kmip_objects::ObjectType,
                kmip_operations::{
                    Decrypt, Encrypt, EncryptResponse, Get, Import, Locate, ReKey, ReKeyResponse,
                },
                kmip_types::{
                    CryptographicAlgorithm, CryptographicParameters, EncodingOption,
                    EncryptionKeyInformation, LinkType, UniqueIdentifier, WrappingMethod,
                },
                requests::symmetric_key_create_request,
            },
        },
        cosmian_kms_crypto::crypto::wrap::aes_gcm_decrypt,
        cosmian_kms_interfaces::{AtomicOperation, ObjectWithMetadata},
    };

    use super::{RekeyOperation, ReplacementObject, RotationCandidate, SqlSymmetricRekeyer};
    use crate::{
        core::{KMS, operations::rekey::execute_rekey},
        error::KmsError,
        middlewares::UserId,
        result::KResult,
    };

    /// Re-key row of the state × operation matrix (`documentation/docs/kmip_support/lifecycle.md`).
    #[test]
    fn accepted_states_matrix() {
        use crate::core::operations::key_ops::KeySelectionSpec;
        assert_eq!(
            SqlSymmetricRekeyer::accepted_states(),
            [State::Active, State::Deactivated, State::Compromised]
        );
    }

    /// Rekeyer whose candidate is a snapshot taken before a concurrent write: it models a
    /// rotation that read the key, then lost the race to another writer.
    struct StaleCandidateRekeyer {
        inner: SqlSymmetricRekeyer,
        stale: ObjectWithMetadata,
        new_uid: std::sync::Mutex<Option<String>>,
        encrypt_before_finalize: bool,
        ciphertext: std::sync::Mutex<Option<EncryptResponse>>,
    }

    impl RekeyOperation for StaleCandidateRekeyer {
        type Candidates = [RotationCandidate; 1];
        type Replacements = [ReplacementObject; 1];
        type Request = ReKey;
        type Response = ReKeyResponse;

        fn validate(
            &self,
            _kms: &KMS,
            _request: &ReKey,
            _user: &UserId,
        ) -> impl Future<Output = KResult<[RotationCandidate; 1]>> {
            std::future::ready(Ok([RotationCandidate {
                owm: self.stale.clone(),
                uid: self.stale.id().to_owned(),
            }]))
        }

        async fn generate_replacement(
            &self,
            kms: &KMS,
            user: &UserId,
            candidates: &[RotationCandidate; 1],
        ) -> KResult<[ReplacementObject; 1]> {
            let replacements = self
                .inner
                .generate_replacement(kms, user, candidates)
                .await?;
            *self.new_uid.lock().expect("lock") = Some(replacements[0].new_uid.clone());
            Ok(replacements)
        }

        fn prepare_attributes(
            &self,
            kms: &KMS,
            candidates: &[RotationCandidate; 1],
            replacements: &mut [ReplacementObject; 1],
        ) -> KResult<()> {
            self.inner.prepare_attributes(kms, candidates, replacements)
        }

        async fn prepare_finalization(
            &self,
            kms: &KMS,
            user: &UserId,
            candidates: &[RotationCandidate; 1],
            replacements: &[ReplacementObject; 1],
        ) -> KResult<Vec<AtomicOperation>> {
            if self.encrypt_before_finalize {
                let [candidate] = candidates;
                let encrypted = kms
                    .encrypt(
                        Encrypt {
                            unique_identifier: Some(UniqueIdentifier::TextString(
                                candidate.uid.clone(),
                            )),
                            data: Some(b"rotation race".to_vec().into()),
                            ..Encrypt::default()
                        },
                        user,
                    )
                    .await?;
                *self.ciphertext.lock().expect("ciphertext lock") = Some(encrypted);
                let mut attributes = candidate.owm.attributes().clone();
                attributes.rotate_offset = Some(42);
                kms.database
                    .atomic(
                        user,
                        &[AtomicOperation::UpdateObject((
                            candidate.uid.clone(),
                            candidate.owm.object().clone(),
                            attributes,
                            None,
                        ))],
                    )
                    .await?;
            }
            kms.default_prepare_finalization(user, candidates, replacements)
                .await
        }

        fn build_response(&self, replacements: &[ReplacementObject; 1]) -> ReKeyResponse {
            self.inner.build_response(replacements)
        }
    }

    /// A rotation whose candidate was overwritten after it was read must fail with
    /// `Conflict` from the atomic retirement, before its replacement is persisted, and leave
    /// the old key untouched and rotatable.
    ///
    /// Guards: Cosmian/kms#1006
    #[tokio::test]
    async fn rekey_with_stale_candidate_conflicts_without_orphan() -> KResult<()> {
        let kms = crate::tests::test_utils::test_kms().await?;
        let user = UserId::from("stale_rekey_user@example.com");
        let request = symmetric_key_create_request(
            VENDOR_ID_COSMIAN,
            None,
            256,
            CryptographicAlgorithm::AES,
            EMPTY_TAGS,
            false,
            None,
        )
        .map_err(|e| KmsError::InvalidRequest(e.to_string()))?;
        let uid = kms
            .create(request, &user)
            .await?
            .unique_identifier
            .to_string();
        let rekey_request = || ReKey {
            unique_identifier: Some(UniqueIdentifier::TextString(uid.clone())),
            ..ReKey::default()
        };

        let stale = kms
            .database
            .retrieve_object(&uid)
            .await?
            .expect("key must exist");
        assert!(stale.version().is_some());

        // the concurrent winner's write
        kms.database
            .atomic(
                &user,
                &[AtomicOperation::UpdateObject((
                    uid.clone(),
                    stale.object().clone(),
                    stale.attributes().clone(),
                    None,
                ))],
            )
            .await?;

        let rekeyer = StaleCandidateRekeyer {
            inner: SqlSymmetricRekeyer {
                offset: None,
                attributes: None::<Attributes>,
            },
            stale,
            new_uid: std::sync::Mutex::new(None),
            encrypt_before_finalize: false,
            ciphertext: std::sync::Mutex::new(None),
        };
        let err = execute_rekey(&rekeyer, &kms, &rekey_request(), &user)
            .await
            .expect_err("stale rotation must fail");
        assert!(matches!(err, KmsError::Conflict(_)), "{err:?}");

        let new_uid = rekeyer
            .new_uid
            .lock()
            .expect("lock")
            .clone()
            .expect("replacement was generated");
        assert!(kms.database.retrieve_object(&new_uid).await?.is_none());

        let old = kms
            .database
            .retrieve_object(&uid)
            .await?
            .expect("key must exist");
        assert!(
            old.attributes()
                .get_link(LinkType::ReplacementObjectLink)
                .is_none()
        );
        assert_eq!(old.state(), State::Active);

        kms.rekey(rekey_request(), &user).await?;
        Ok(())
    }

    /// After a Re-Key, `GetAttributes` on the retired generation must report the stored
    /// `Rotate Latest = false`, not the stale `true` kept inside its key block.
    #[tokio::test]
    async fn get_attributes_reports_retired_generation_as_not_latest() -> KResult<()> {
        use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::{
            kmip_attributes::Attribute,
            kmip_operations::{GetAttributes, SetAttribute},
            kmip_types::RotateName,
        };

        let kms = crate::tests::test_utils::test_kms().await?;
        let user = UserId::from("stale_latest@example.com");
        let keyset = format!("stale-latest-{}", uuid::Uuid::new_v4().simple());
        let request = symmetric_key_create_request(
            VENDOR_ID_COSMIAN,
            Some(UniqueIdentifier::TextString(keyset.clone())),
            256,
            CryptographicAlgorithm::AES,
            EMPTY_TAGS,
            false,
            None,
        )?;
        kms.create(request, &user).await?;
        kms.set_attribute(
            SetAttribute {
                unique_identifier: Some(UniqueIdentifier::TextString(keyset.clone())),
                new_attribute: Attribute::RotateName(RotateName::text(&keyset)),
            },
            &user,
        )
        .await?;
        kms.rekey(
            ReKey {
                unique_identifier: Some(UniqueIdentifier::TextString(keyset.clone())),
                ..ReKey::default()
            },
            &user,
        )
        .await?;

        let get = |uid: String| GetAttributes {
            unique_identifier: Some(UniqueIdentifier::TextString(uid)),
            attribute_reference: None,
        };
        let old = kms.get_attributes(get(keyset.clone()), &user).await?;
        assert_eq!(old.attributes.rotate_latest, Some(false));
        // Get/Export return the key-block copy: it must be retired too.
        let stored = kms
            .database
            .retrieve_object(&keyset)
            .await?
            .expect("old key");
        assert_eq!(stored.object().attributes()?.rotate_latest, Some(false));
        let new = kms
            .get_attributes(get(format!("{keyset}@1")), &user)
            .await?;
        assert_eq!(new.attributes.rotate_latest, Some(true));
        Ok(())
    }

    /// The replacement keeps the user tags of the source key next to its own system tag.
    ///
    /// Guards: Cosmian/kms#1632
    #[tokio::test]
    async fn rekey_keeps_user_tags() -> KResult<()> {
        let kms = crate::tests::test_utils::test_kms().await?;
        let user = UserId::from("rekey_tags_user@example.com");
        let request = symmetric_key_create_request(
            VENDOR_ID_COSMIAN,
            None,
            256,
            CryptographicAlgorithm::AES,
            ["fpe-ff1", "team-a"],
            false,
            None,
        )?;
        let uid = kms
            .create(request, &user)
            .await?
            .unique_identifier
            .to_string();
        let new_uid = kms
            .rekey(
                ReKey {
                    unique_identifier: Some(UniqueIdentifier::TextString(uid)),
                    ..ReKey::default()
                },
                &user,
            )
            .await?
            .unique_identifier
            .to_string();
        let tags = kms.database.retrieve_tags(&new_uid).await?;
        for expected in ["fpe-ff1", "team-a", "_kk"] {
            assert!(tags.contains(expected), "{expected} missing from {tags:?}");
        }
        Ok(())
    }

    /// Rekey a fresh AES key whose tag index is replaced by `indexed_tags`, and return the
    /// tags of the replacement. The index is written directly so the test can hold system and
    /// transit tags that `Create` refuses or that only the transit routes set.
    async fn rekeyed_tags(indexed_tags: &[&str]) -> KResult<HashSet<String>> {
        let kms = crate::tests::test_utils::test_kms().await?;
        let user = UserId::from("rekey_tag_filter_user@example.com");
        let request = symmetric_key_create_request(
            VENDOR_ID_COSMIAN,
            None,
            256,
            CryptographicAlgorithm::AES,
            EMPTY_TAGS,
            false,
            None,
        )?;
        let uid = kms
            .create(request, &user)
            .await?
            .unique_identifier
            .to_string();
        let stored = kms
            .database
            .retrieve_object(&uid)
            .await?
            .expect("created key");
        let tags: HashSet<String> = indexed_tags.iter().map(|t| (*t).to_owned()).collect();
        kms.database
            .update_object(&uid, stored.object(), stored.attributes(), Some(&tags))
            .await?;
        let new_uid = kms
            .rekey(
                ReKey {
                    unique_identifier: Some(UniqueIdentifier::TextString(uid)),
                    ..ReKey::default()
                },
                &user,
            )
            .await?
            .unique_identifier
            .to_string();
        Ok(kms.database.retrieve_tags(&new_uid).await?)
    }

    /// Transit resolves a key version from its `vault_transit:<name>` and
    /// `vault_transit_version:<N>` tags: a replacement carrying the same pair would make
    /// version `N` ambiguous, so neither tag is inherited, nor are the old key's system tags.
    #[tokio::test]
    async fn rekey_does_not_inherit_transit_or_system_tags() -> KResult<()> {
        let tags = rekeyed_tags(&[
            "_kk",
            "_custom_marker",
            "vault_transit:orders",
            "vault_transit_version:1",
            "team-c",
        ])
        .await?;
        assert!(tags.contains("team-c"), "team-c missing from {tags:?}");
        assert!(tags.contains("_kk"), "_kk missing from {tags:?}");
        for unexpected in [
            "_custom_marker",
            "vault_transit:orders",
            "vault_transit_version:1",
        ] {
            assert!(
                !tags.contains(unexpected),
                "{unexpected} inherited: {tags:?}"
            );
        }
        Ok(())
    }

    /// A key with no user tags gives a replacement with only its own system tag.
    #[tokio::test]
    async fn rekey_without_user_tags_adds_none() -> KResult<()> {
        let tags = rekeyed_tags(&["_kk"]).await?;
        assert_eq!(tags, HashSet::from(["_kk".to_owned()]));
        Ok(())
    }

    /// A key with no indexed tags (a Redis record written before the index held tags) keeps
    /// the tag copy in its attributes when it is replaced: there is no index to move tags from.
    ///
    /// Guards: Cosmian/kms#1632
    #[tokio::test]
    async fn rekey_keeps_the_tag_copy_of_a_key_without_indexed_tags() -> KResult<()> {
        let kms = crate::tests::test_utils::test_kms().await?;
        let user = UserId::from("rekey_legacy_tags_user@example.com");
        let request = symmetric_key_create_request(
            VENDOR_ID_COSMIAN,
            None,
            256,
            CryptographicAlgorithm::AES,
            ["legacy-a"],
            false,
            None,
        )?;
        let uid = kms
            .create(request, &user)
            .await?
            .unique_identifier
            .to_string();
        let stored = kms
            .database
            .retrieve_object(&uid)
            .await?
            .expect("created key");
        kms.database
            .update_object(
                &uid,
                stored.object(),
                stored.attributes(),
                Some(&HashSet::new()),
            )
            .await?;
        kms.rekey(
            ReKey {
                unique_identifier: Some(UniqueIdentifier::TextString(uid.clone())),
                ..ReKey::default()
            },
            &user,
        )
        .await?;
        let old = kms
            .database
            .retrieve_object(&uid)
            .await?
            .expect("the replaced key is still stored");
        let copy = old.attributes().get_tags(VENDOR_ID_COSMIAN);
        assert!(copy.contains("legacy-a"), "legacy-a wiped: {copy:?}");
        Ok(())
    }

    /// Unique Identifiers returned by a Locate on one tag.
    async fn located_by_tag(kms: &KMS, user: &UserId, tag: &str) -> KResult<Vec<String>> {
        let mut attributes = Attributes::default();
        attributes.set_tags(VENDOR_ID_COSMIAN, [tag])?;
        let response = kms
            .locate(
                Locate {
                    maximum_items: Some(100),
                    attributes,
                    ..Locate::default()
                },
                user,
            )
            .await?;
        Ok(response
            .unique_identifier
            .unwrap_or_default()
            .iter()
            .map(ToString::to_string)
            .collect())
    }

    /// Like KMIP 2.1 Table 304 for the Name attribute, the user tags move to the replacement: a
    /// lookup by tag no longer reaches the replaced key, which stays readable by its Unique
    /// Identifier and keeps its system tags.
    #[tokio::test]
    async fn rekey_moves_user_tags_to_the_replacement() -> KResult<()> {
        let kms = crate::tests::test_utils::test_kms().await?;
        let user = UserId::from("rekey_tag_move_user@example.com");
        let request = symmetric_key_create_request(
            VENDOR_ID_COSMIAN,
            None,
            256,
            CryptographicAlgorithm::AES,
            ["move-a", "move-b"],
            false,
            None,
        )?;
        let uid = kms
            .create(request, &user)
            .await?
            .unique_identifier
            .to_string();
        assert_eq!(
            located_by_tag(&kms, &user, "move-a").await?,
            std::slice::from_ref(&uid)
        );

        let new_uid = kms
            .rekey(
                ReKey {
                    unique_identifier: Some(UniqueIdentifier::TextString(uid.clone())),
                    ..ReKey::default()
                },
                &user,
            )
            .await?
            .unique_identifier
            .to_string();

        for tag in ["move-a", "move-b"] {
            assert_eq!(
                located_by_tag(&kms, &user, tag).await?,
                std::slice::from_ref(&new_uid),
                "{tag} must find the replacement only"
            );
        }
        let old_tags = kms.database.retrieve_tags(&uid).await?;
        assert_eq!(old_tags, HashSet::from(["_kk".to_owned()]));
        let old = kms
            .database
            .retrieve_object(&uid)
            .await?
            .expect("the replaced key is still stored");
        assert_eq!(old.state(), State::Deactivated);
        assert_eq!(
            old.attributes().get_tags(VENDOR_ID_COSMIAN),
            old_tags,
            "the tag copy in the stored attributes follows the index"
        );
        let new_tags = kms.database.retrieve_tags(&new_uid).await?;
        assert!(new_tags.contains("move-a") && new_tags.contains("move-b"));
        Ok(())
    }

    /// The Vault transit tags are not inherited, so they are not taken from the replaced key
    /// either: transit still resolves its version `N` to that key.
    #[tokio::test]
    async fn rekey_leaves_transit_tags_on_the_replaced_key() -> KResult<()> {
        let kms = crate::tests::test_utils::test_kms().await?;
        let user = UserId::from("rekey_transit_tag_user@example.com");
        let request = symmetric_key_create_request(
            VENDOR_ID_COSMIAN,
            None,
            256,
            CryptographicAlgorithm::AES,
            EMPTY_TAGS,
            false,
            None,
        )?;
        let uid = kms
            .create(request, &user)
            .await?
            .unique_identifier
            .to_string();
        let stored = kms
            .database
            .retrieve_object(&uid)
            .await?
            .expect("created key");
        let tags = HashSet::from([
            "_kk".to_owned(),
            "vault_transit:ledger".to_owned(),
            "vault_transit_version:1".to_owned(),
            "ledger-team".to_owned(),
        ]);
        kms.database
            .update_object(&uid, stored.object(), stored.attributes(), Some(&tags))
            .await?;
        let new_uid = kms
            .rekey(
                ReKey {
                    unique_identifier: Some(UniqueIdentifier::TextString(uid.clone())),
                    ..ReKey::default()
                },
                &user,
            )
            .await?
            .unique_identifier
            .to_string();

        assert_eq!(
            located_by_tag(&kms, &user, "vault_transit_version:1").await?,
            std::slice::from_ref(&uid)
        );
        assert_eq!(located_by_tag(&kms, &user, "ledger-team").await?, [new_uid]);
        assert_eq!(
            kms.database.retrieve_tags(&uid).await?,
            HashSet::from([
                "_kk".to_owned(),
                "vault_transit:ledger".to_owned(),
                "vault_transit_version:1".to_owned(),
            ])
        );
        Ok(())
    }

    /// Encryption concurrent with a failed rotation must never use a replacement
    /// that conflict cleanup can subsequently delete.
    #[tokio::test]
    async fn rotation_conflict_keeps_precommit_ciphertext_decryptable() -> KResult<()> {
        let kms = crate::tests::test_utils::test_kms().await?;
        let user = UserId::from("publication_race@example.com");
        // A keyset name: UUIDs are never resolved as keyset references, so a UUID key would
        // not exercise the latest-generation lookup that Encrypt performs.
        let keyset = format!("publication-race-{}", uuid::Uuid::new_v4().simple());
        let request = symmetric_key_create_request(
            VENDOR_ID_COSMIAN,
            Some(UniqueIdentifier::TextString(keyset.clone())),
            256,
            CryptographicAlgorithm::AES,
            EMPTY_TAGS,
            false,
            None,
        )?;
        let uid = kms
            .create(request, &user)
            .await?
            .unique_identifier
            .to_string();
        assert_eq!(uid, keyset);
        let mut original = kms.database.retrieve_object(&uid).await?.expect("source");
        original.attributes_mut().rotate_name = Some(uid.clone().into());
        original.attributes_mut().rotate_generation = Some(0);
        kms.database
            .update_object(&uid, original.object(), original.attributes(), None)
            .await?;
        let source = kms.database.retrieve_object(&uid).await?.expect("source");
        let rekeyer = StaleCandidateRekeyer {
            inner: SqlSymmetricRekeyer {
                offset: None,
                attributes: None,
            },
            stale: source,
            new_uid: std::sync::Mutex::new(None),
            encrypt_before_finalize: true,
            ciphertext: std::sync::Mutex::new(None),
        };
        let err = execute_rekey(
            &rekeyer,
            &kms,
            &ReKey {
                unique_identifier: Some(UniqueIdentifier::TextString(uid.clone())),
                ..ReKey::default()
            },
            &user,
        )
        .await
        .expect_err("concurrent write must reject rotation");
        assert!(matches!(err, KmsError::Conflict(_)), "{err:?}");
        let encrypted = rekeyer
            .ciphertext
            .lock()
            .expect("ciphertext lock")
            .take()
            .expect("encryption completed");
        let decrypted = kms
            .decrypt(
                Decrypt {
                    unique_identifier: Some(encrypted.unique_identifier.clone()),
                    data: encrypted.data.map(|d| d.to_vec()),
                    i_v_counter_nonce: encrypted.i_v_counter_nonce,
                    authenticated_encryption_tag: encrypted.authenticated_encryption_tag,
                    cryptographic_parameters: Some(CryptographicParameters::default()),
                    ..Decrypt::default()
                },
                &user,
            )
            .await?;
        assert_eq!(
            decrypted.data.as_ref().map(|data| data.as_slice()),
            Some(b"rotation race".as_slice())
        );
        // the keyset still resolves to the original key: the replacement was never published
        assert_eq!(encrypted.unique_identifier.to_string(), keyset);
        let source = kms.database.retrieve_object(&uid).await?.expect("source");
        assert_eq!(source.state(), State::Active);
        assert_eq!(source.attributes().rotate_offset, Some(42));
        assert!(
            source
                .attributes()
                .get_link(LinkType::ReplacementObjectLink)
                .is_none()
        );
        let replacement = rekeyer
            .new_uid
            .lock()
            .expect("uid lock")
            .clone()
            .expect("generated");
        assert!(kms.database.retrieve_object(&replacement).await?.is_none());
        Ok(())
    }

    /// Creates a KEK and a DEK wrapped by it, and returns `(kek_uid, dek_uid)`.
    async fn create_wrapped_dek(kms: &KMS, user: &UserId) -> KResult<(String, String)> {
        let new_key = |wrap_key_id: Option<&String>| {
            symmetric_key_create_request(
                VENDOR_ID_COSMIAN,
                None,
                256,
                CryptographicAlgorithm::AES,
                EMPTY_TAGS,
                false,
                wrap_key_id,
            )
        };
        let kek_uid = kms
            .create(new_key(None)?, user)
            .await?
            .unique_identifier
            .to_string();
        let dek_uid = kms
            .create(new_key(Some(&kek_uid))?, user)
            .await?
            .unique_identifier
            .to_string();
        let dek = kms.database.retrieve_object(&dek_uid).await?.expect("dek");
        assert_eq!(dek.object().wrapping_key_uid(), Some(kek_uid.clone()));
        Ok((kek_uid, dek_uid))
    }

    async fn encrypt_with(
        kms: &KMS,
        user: &UserId,
        uid: &str,
        data: &[u8],
    ) -> KResult<EncryptResponse> {
        kms.encrypt(
            Encrypt {
                unique_identifier: Some(UniqueIdentifier::TextString(uid.to_owned())),
                data: Some(data.to_vec().into()),
                ..Encrypt::default()
            },
            user,
        )
        .await
    }

    async fn decrypt_with(
        kms: &KMS,
        user: &UserId,
        encrypted: EncryptResponse,
    ) -> KResult<Vec<u8>> {
        let decrypted = kms
            .decrypt(
                Decrypt {
                    unique_identifier: Some(encrypted.unique_identifier),
                    data: encrypted.data.map(|d| d.to_vec()),
                    i_v_counter_nonce: encrypted.i_v_counter_nonce,
                    authenticated_encryption_tag: encrypted.authenticated_encryption_tag,
                    cryptographic_parameters: Some(CryptographicParameters::default()),
                    ..Decrypt::default()
                },
                user,
            )
            .await?;
        Ok(decrypted.data.map(|data| data.to_vec()).unwrap_or_default())
    }

    /// Rotating a key wrapping other keys re-wraps them under the unpublished replacement
    /// in the same commit: afterwards the dependant is wrapped by the new key, which is
    /// Active, while the old key is retired, and data protected earlier is still readable.
    #[tokio::test]
    async fn rotating_a_wrapping_key_rewraps_dependants_atomically() -> KResult<()> {
        let kms = crate::tests::test_utils::test_kms().await?;
        let user = UserId::from("rewrap_dependants@example.com");
        let (kek_uid, dek_uid) = create_wrapped_dek(&kms, &user).await?;
        let before = encrypt_with(&kms, &user, &dek_uid, b"before rotation").await?;

        let new_kek_uid = kms
            .rekey(
                ReKey {
                    unique_identifier: Some(UniqueIdentifier::TextString(kek_uid.clone())),
                    ..ReKey::default()
                },
                &user,
            )
            .await?
            .unique_identifier
            .to_string();

        let dek = kms.database.retrieve_object(&dek_uid).await?.expect("dek");
        assert_eq!(dek.object().wrapping_key_uid(), Some(new_kek_uid.clone()));
        let old_kek = kms
            .database
            .retrieve_object(&kek_uid)
            .await?
            .expect("old kek");
        assert_eq!(old_kek.state(), State::Deactivated);
        assert!(
            old_kek
                .attributes()
                .get_link(LinkType::ReplacementObjectLink)
                .is_some()
        );
        let new_kek = kms
            .database
            .retrieve_object(&new_kek_uid)
            .await?
            .expect("new kek");
        assert_eq!(new_kek.state(), State::Active);
        assert_eq!(
            decrypt_with(&kms, &user, before).await?,
            b"before rotation".to_vec()
        );
        let after = encrypt_with(&kms, &user, &dek_uid, b"after rotation").await?;
        assert_eq!(
            decrypt_with(&kms, &user, after).await?,
            b"after rotation".to_vec()
        );
        Ok(())
    }

    /// Returns the plaintext key bytes of `uid`, unwrapped by the server if needed.
    async fn plain_key_bytes(kms: &KMS, user: &UserId, uid: &str) -> KResult<Vec<u8>> {
        let object = kms
            .get(
                Get {
                    unique_identifier: Some(UniqueIdentifier::TextString(uid.to_owned())),
                    key_wrap_type: Some(KeyWrapType::NotWrapped),
                    ..Get::default()
                },
                user,
            )
            .await?
            .object;
        Ok(object.key_block()?.key_bytes()?.to_vec())
    }

    /// `ReKey` re-wraps an AES-GCM wrapped dependant with its IV in front of the wrapped bytes
    /// and no `IV/Counter/Nonce`: the at-rest layout a 5.31 server reads after a downgrade.
    #[tokio::test]
    async fn rekey_rewraps_aes_gcm_dependant_with_embedded_iv() -> KResult<()> {
        let kms = crate::tests::test_utils::test_kms().await?;
        let user = UserId::from("rewrap_gcm@example.com");
        let new_key = |wrap_key_id: Option<&String>| {
            symmetric_key_create_request(
                VENDOR_ID_COSMIAN,
                None,
                256,
                CryptographicAlgorithm::AES,
                EMPTY_TAGS,
                false,
                wrap_key_id,
            )
        };
        let kek_uid = kms
            .create(new_key(None)?, &user)
            .await?
            .unique_identifier
            .to_string();
        let dek_uid = kms
            .create(new_key(None)?, &user)
            .await?
            .unique_identifier
            .to_string();
        let dek_bytes = plain_key_bytes(&kms, &user, &dek_uid).await?;

        // A client-side copy of the DEK wrapped by the KEK with AES-GCM (IV in KWD), imported as is.
        let wrapped = kms
            .get(
                Get {
                    unique_identifier: Some(UniqueIdentifier::TextString(dek_uid.clone())),
                    key_wrapping_specification: Some(KeyWrappingSpecification {
                        wrapping_method: WrappingMethod::Encrypt,
                        encryption_key_information: Some(EncryptionKeyInformation {
                            unique_identifier: UniqueIdentifier::TextString(kek_uid.clone()),
                            cryptographic_parameters: Some(CryptographicParameters {
                                block_cipher_mode: Some(BlockCipherMode::GCM),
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
        assert!(
            wrapped
                .key_block()?
                .key_wrapping_data
                .as_ref()
                .is_some_and(|kwd| kwd.iv_counter_nonce.is_some())
        );
        let imported_uid = kms
            .import(
                Import {
                    unique_identifier: UniqueIdentifier::TextString(String::new()),
                    object_type: ObjectType::SymmetricKey,
                    replace_existing: None,
                    key_wrap_type: None,
                    attributes: Attributes {
                        object_type: Some(ObjectType::SymmetricKey),
                        cryptographic_usage_mask: Some(
                            CryptographicUsageMask::Encrypt | CryptographicUsageMask::Decrypt,
                        ),
                        activation_date: Some(
                            time::OffsetDateTime::now_utc() - time::Duration::seconds(1),
                        ),
                        ..Attributes::default()
                    },
                    object: wrapped,
                },
                &user,
            )
            .await?
            .unique_identifier
            .to_string();

        let new_kek_uid = kms
            .rekey(
                ReKey {
                    unique_identifier: Some(UniqueIdentifier::TextString(kek_uid)),
                    ..ReKey::default()
                },
                &user,
            )
            .await?
            .unique_identifier
            .to_string();

        let stored = kms
            .database
            .retrieve_object(&imported_uid)
            .await?
            .expect("imported dek");
        assert_eq!(
            stored.object().wrapping_key_uid(),
            Some(new_kek_uid.clone())
        );
        let key_block = stored.object().key_block()?;
        let kwd = key_block.key_wrapping_data.as_ref().expect("wrapped");
        assert_eq!(kwd.iv_counter_nonce, None);
        let new_kek_bytes = plain_key_bytes(&kms, &user, &new_kek_uid).await?;
        // The 5.31 reader: IV ‖ ciphertext ‖ tag in the Key Value.
        let decrypted = aes_gcm_decrypt(
            &general_purpose::STANDARD.encode(key_block.wrapped_key_bytes()?),
            &new_kek_bytes,
        )?;
        assert_eq!(decrypted.as_slice(), dek_bytes.as_slice());
        assert_eq!(
            plain_key_bytes(&kms, &user, &imported_uid).await?,
            dek_bytes
        );

        // ReKey of the GCM-wrapped DEK itself: the replacement is re-wrapped by the same KEK
        // (rewrap_new_objects, with the default key-wrap mode), no IV/Counter/Nonce at rest,
        // and unwraps to fresh key material.
        let new_dek_uid = kms
            .rekey(
                ReKey {
                    unique_identifier: Some(UniqueIdentifier::TextString(imported_uid)),
                    ..ReKey::default()
                },
                &user,
            )
            .await?
            .unique_identifier
            .to_string();
        let stored = kms
            .database
            .retrieve_object(&new_dek_uid)
            .await?
            .expect("replacement dek");
        assert_eq!(stored.object().wrapping_key_uid(), Some(new_kek_uid));
        let key_block = stored.object().key_block()?;
        let kwd = key_block.key_wrapping_data.as_ref().expect("wrapped");
        assert_eq!(kwd.iv_counter_nonce, None);
        let new_dek_bytes = plain_key_bytes(&kms, &user, &new_dek_uid).await?;
        assert_eq!(new_dek_bytes.len(), dek_bytes.len());
        assert_ne!(new_dek_bytes, dek_bytes);
        Ok(())
    }

    /// A rotation that loses the race leaves the dependants wrapped by the old key,
    /// unchanged and usable, and publishes neither the new key nor any re-wrapped dependant.
    #[tokio::test]
    async fn rotation_conflict_leaves_dependants_wrapped_by_old_key() -> KResult<()> {
        let kms = crate::tests::test_utils::test_kms().await?;
        let user = UserId::from("conflict_dependants@example.com");
        let (kek_uid, dek_uid) = create_wrapped_dek(&kms, &user).await?;
        let before = encrypt_with(&kms, &user, &dek_uid, b"kept").await?;
        let stale = kms.database.retrieve_object(&kek_uid).await?.expect("kek");
        let dek_before = kms.database.retrieve_object(&dek_uid).await?.expect("dek");
        // the concurrent winner's write
        kms.database
            .atomic(
                &user,
                &[AtomicOperation::UpdateObject((
                    kek_uid.clone(),
                    stale.object().clone(),
                    stale.attributes().clone(),
                    None,
                ))],
            )
            .await?;
        let rekeyer = StaleCandidateRekeyer {
            inner: SqlSymmetricRekeyer {
                offset: None,
                attributes: None,
            },
            stale,
            new_uid: std::sync::Mutex::new(None),
            encrypt_before_finalize: false,
            ciphertext: std::sync::Mutex::new(None),
        };
        let err = execute_rekey(
            &rekeyer,
            &kms,
            &ReKey {
                unique_identifier: Some(UniqueIdentifier::TextString(kek_uid.clone())),
                ..ReKey::default()
            },
            &user,
        )
        .await
        .expect_err("stale rotation must conflict");
        assert!(matches!(err, KmsError::Conflict(_)), "{err:?}");

        let dek_after = kms.database.retrieve_object(&dek_uid).await?.expect("dek");
        assert!(
            dek_after.object() == dek_before.object(),
            "dependant was rewritten"
        );
        assert_eq!(dek_after.object().wrapping_key_uid(), Some(kek_uid.clone()));
        assert_eq!(dek_after.version(), dek_before.version());
        let replacement = rekeyer
            .new_uid
            .lock()
            .expect("uid lock")
            .clone()
            .expect("generated");
        assert!(kms.database.retrieve_object(&replacement).await?.is_none());
        assert_eq!(decrypt_with(&kms, &user, before).await?, b"kept".to_vec());
        Ok(())
    }

    /// KMIP 2.1 Table 307 does not list Wrong Key Lifecycle State: re-keying a Pre-Active key
    /// is refused with Permission Denied.
    #[tokio::test]
    async fn rekey_of_pre_active_key_is_permission_denied() -> KResult<()> {
        use cosmian_kms_server_database::reexport::cosmian_kmip::{
            kmip_0::kmip_types::ErrorReason, time_normalize,
        };

        let kms = crate::tests::test_utils::test_kms().await?;
        let user = UserId::from("rekey_pre_active_user@example.com");
        let mut request = symmetric_key_create_request(
            VENDOR_ID_COSMIAN,
            None,
            256,
            CryptographicAlgorithm::AES,
            EMPTY_TAGS,
            false,
            None,
        )
        .map_err(|e| KmsError::InvalidRequest(e.to_string()))?;
        request.attributes.activation_date = Some(time_normalize()? + time::Duration::hours(1));
        let uid = kms.create(request, &user).await?.unique_identifier;

        let result = kms
            .rekey(
                ReKey {
                    unique_identifier: Some(uid),
                    ..ReKey::default()
                },
                &user,
            )
            .await;
        assert!(
            matches!(
                result,
                Err(KmsError::Kmip21Error(ErrorReason::Permission_Denied, _))
            ),
            "{result:?}"
        );
        Ok(())
    }

    async fn create_aes(kms: &KMS, user: &UserId, length: usize) -> KResult<String> {
        let request = symmetric_key_create_request(
            VENDOR_ID_COSMIAN,
            None,
            length,
            CryptographicAlgorithm::AES,
            EMPTY_TAGS,
            false,
            None,
        )?;
        Ok(kms
            .create(request, user)
            .await?
            .unique_identifier
            .to_string())
    }

    async fn rekey_with(
        kms: &KMS,
        user: &UserId,
        uid: &str,
        attributes: Attributes,
    ) -> KResult<String> {
        Ok(kms
            .rekey(
                ReKey {
                    unique_identifier: Some(UniqueIdentifier::TextString(uid.to_owned())),
                    attributes: Some(attributes),
                    ..ReKey::default()
                },
                user,
            )
            .await?
            .unique_identifier
            .to_string())
    }

    fn length(length: i32) -> Attributes {
        Attributes {
            cryptographic_length: Some(length),
            ..Attributes::default()
        }
    }

    /// KMIP 2.1 §6.1.46: Re-key is analogous to Create, so a new Cryptographic Length
    /// generates a key of that size; data protected by the old key stays readable.
    #[tokio::test]
    async fn rekey_changes_cryptographic_length() -> KResult<()> {
        let kms = crate::tests::test_utils::test_kms().await?;
        let user = UserId::from("rekey_length@example.com");
        let old_uid = create_aes(&kms, &user, 128).await?;
        let before = encrypt_with(&kms, &user, &old_uid, b"under 128").await?;

        let new_uid = rekey_with(&kms, &user, &old_uid, length(256)).await?;

        let new = kms
            .database
            .retrieve_object(&new_uid)
            .await?
            .expect("new key");
        assert_eq!(new.object().key_block()?.key_bytes()?.len(), 32);
        assert_eq!(new.attributes().cryptographic_length, Some(256));
        assert_eq!(
            new.attributes()
                .get_link(LinkType::ReplacedObjectLink)
                .map(|l| l.to_string()),
            Some(old_uid.clone())
        );
        assert_eq!(
            decrypt_with(&kms, &user, before).await?,
            b"under 128".to_vec()
        );
        let after = encrypt_with(&kms, &user, &new_uid, b"under 256").await?;
        assert_eq!(
            decrypt_with(&kms, &user, after).await?,
            b"under 256".to_vec()
        );

        // The same length as the old key is accepted as before.
        let same_uid = rekey_with(&kms, &user, &new_uid, length(256)).await?;
        let same = kms
            .database
            .retrieve_object(&same_uid)
            .await?
            .expect("same");
        assert_eq!(same.object().key_block()?.key_bytes()?.len(), 32);
        Ok(())
    }

    /// A new length goes through the Create size checks: an AES length that Create refuses is
    /// refused, and the old key stays the latest generation.
    #[tokio::test]
    async fn rekey_refuses_a_length_create_refuses() -> KResult<()> {
        let kms = crate::tests::test_utils::test_kms().await?;
        let user = UserId::from("rekey_bad_length@example.com");
        let uid = create_aes(&kms, &user, 128).await?;
        rekey_with(&kms, &user, &uid, length(4))
            .await
            .expect_err("a 4-bit key must be refused");
        let old = kms.database.retrieve_object(&uid).await?.expect("old key");
        assert!(
            old.attributes()
                .get_link(LinkType::ReplacementObjectLink)
                .is_none()
        );
        assert_eq!(old.state(), State::Active);
        Ok(())
    }

    /// A Re-key may change the length but never the algorithm.
    #[tokio::test]
    async fn rekey_still_refuses_algorithm_change() -> KResult<()> {
        use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_0::kmip_types::ErrorReason;

        let kms = crate::tests::test_utils::test_kms().await?;
        let user = UserId::from("rekey_algo@example.com");
        let uid = create_aes(&kms, &user, 128).await?;
        let result = rekey_with(
            &kms,
            &user,
            &uid,
            Attributes {
                cryptographic_algorithm: Some(CryptographicAlgorithm::HMACSHA256),
                cryptographic_length: Some(256),
                ..Attributes::default()
            },
        )
        .await;
        assert!(
            matches!(
                &result,
                Err(KmsError::Kmip21Error(ErrorReason::Invalid_Field, msg))
                    if msg.contains("changing the cryptographic algorithm")
            ),
            "{result:?}"
        );
        Ok(())
    }

    /// A new length is checked against the AES key size allowlist of the algorithm policy;
    /// re-keying at the same length is not, so rotating existing keys keeps working.
    #[tokio::test]
    async fn rekey_length_change_obeys_algorithm_policy() -> KResult<()> {
        use crate::config::AesKeySize;

        let mut config = crate::tests::test_utils::https_clap_config();
        config.kmip_policy.policy_id = Some("CUSTOM".to_owned());
        config.kmip_policy.allowlists.aes_key_sizes = Some(vec![AesKeySize::Aes256]);
        let kms = crate::tests::test_utils::test_kms_with_config(config).await?;
        let user = UserId::from("rekey_policy@example.com");
        let uid = create_aes(&kms, &user, 256).await?;

        let result = rekey_with(&kms, &user, &uid, length(128)).await;
        assert!(result.is_err(), "AES-128 is outside the policy: {result:?}");
        let new_uid = rekey_with(&kms, &user, &uid, length(256)).await?;
        rekey_with(&kms, &user, &new_uid, Attributes::default()).await?;
        Ok(())
    }
}
