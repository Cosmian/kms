//! SQL-backed asymmetric key pair rotation (KMIP `ReKeyKeyPair` §6.1.47).
//!
//! This module handles `ReKeyKeyPair` for key pairs stored in the SQL database — generates
//! a fresh key pair, manages wrapping/unwrapping, links generations, and retires old keys.

use std::collections::HashSet;

use cosmian_kms_server_database::reexport::{
    cosmian_kmip::{
        kmip_0::kmip_types::State,
        kmip_2_1::{
            KmipOperation,
            kmip_attributes::Attributes,
            kmip_objects::ObjectType,
            kmip_operations::{CreateKeyPair, ReKeyKeyPair, ReKeyKeyPairResponse},
            kmip_types::{
                CryptographicAlgorithm, CryptographicDomainParameters, KeyFormatType, LinkType,
                RecommendedCurve, UniqueIdentifier,
            },
        },
    },
    cosmian_kms_crypto::{
        crypto::elliptic_curves::operation::curve_bits,
        openssl::{kmip_private_key_to_openssl, kmip_public_key_to_openssl},
    },
    cosmian_kms_interfaces::ObjectWithMetadata,
};
use openssl::pkey::{HasPublic, Id, PKeyRef};

use super::super::common::{
    RekeyOperation, ReplacementObject, RotationCandidate, reject_hsm_uid, rekey_state_error,
};
use crate::{
    core::{
        KMS,
        operations::{
            algorithm_policy::ec_curve_from_nid, create_key_pair::spawn_generate_key_pair,
            key_ops::KeySelectionSpec,
        },
        uid_utils::from_request,
    },
    error::KmsError,
    middlewares::UserId,
    result::KResult,
};

/// Implementor of [`RekeyOperation`] for KMIP `ReKeyKeyPair` (KMIP 1.4 §4.5 / KMIP 2.1
/// §6.1.47) on SQL-backed asymmetric key pairs.
pub(in crate::core::operations::rekey) struct SqlKeypairRekeyer {
    /// The `offset` from the `ReKeyKeyPair` request (date computation per KMIP 1.4 Table
    /// 176 / KMIP 2.1 Table 308).
    pub offset: Option<i64>,
    /// Desired attributes of the replacement private key (KMIP 2.1 Table 310).
    pub private_key_attributes: Option<Attributes>,
    /// Desired attributes of the replacement public key (KMIP 2.1 Table 310).
    pub public_key_attributes: Option<Attributes>,
}

impl KeySelectionSpec for SqlKeypairRekeyer {
    const KMIP_OP: KmipOperation = KmipOperation::Rekey;
    const OP_NAME: &'static str = "ReKeyKeyPair";

    fn accepted_states() -> &'static [State] {
        &[State::Active, State::Deactivated, State::Compromised]
    }

    fn strict_permission_check() -> bool {
        true
    }

    fn is_key_eligible(owm: &ObjectWithMetadata, _vendor_id: &str) -> bool {
        if owm.object().object_type() != ObjectType::PrivateKey {
            return false;
        }
        // Skip Covercrypt keys (handled separately before trait dispatch)
        let key_format_type = owm.attributes().key_format_type.or_else(|| {
            owm.object()
                .attributes()
                .ok()
                .and_then(|a| a.key_format_type)
        });
        key_format_type != Some(KeyFormatType::CoverCryptSecretKey)
    }
}

impl RekeyOperation for SqlKeypairRekeyer {
    type Candidates = [RotationCandidate; 2];
    type Replacements = [ReplacementObject; 2];
    type Request = ReKeyKeyPair;
    type Response = ReKeyKeyPairResponse;

    async fn validate(
        &self,
        kms: &KMS,
        request: &ReKeyKeyPair,
        user: &UserId,
    ) -> KResult<[RotationCandidate; 2]> {
        KMS::reject_protection_storage_masks(
            request.common_protection_storage_masks.is_some()
                || request.private_protection_storage_masks.is_some()
                || request.public_protection_storage_masks.is_some(),
        )?;

        kms.enforce_create_permission(user).await?;

        let object_handle = from_request(
            request.private_key_unique_identifier.as_ref(),
            "ReKeyKeyPair",
        )?;

        // HSM-managed keys cannot be re-keyed via the SQL pipeline: they have no KMIP
        // attribute storage and are often non-extractable (CKA_EXTRACTABLE = false).
        reject_hsm_uid(object_handle, "Re-Key Key Pair")?;

        let candidates = kms
            .retrieve_eligible_keys(object_handle, ObjectType::PrivateKey)
            .await?;

        let owm = kms
            .select_unique_key::<Self, _>(candidates, object_handle.as_str(), user, |owm| {
                // Validate no crypto param changes
                owm.attributes().validate_no_crypto_param_change(
                    [
                        request.common_attributes.as_ref(),
                        request.private_key_attributes.as_ref(),
                        request.public_key_attributes.as_ref(),
                    ],
                    "ReKeyKeyPair",
                )?;
                Ok(())
            })
            .await
            .map_err(rekey_state_error)?;

        // Reject Re-Key on a retired (non-latest) member of a named keyset.
        kms.enforce_keyset_latest(owm.id(), owm.attributes(), user, "ReKeyKeyPair")
            .await?;

        // Resolve paired public key (post-selection: only for the winning candidate)
        let old_sk_uid = owm.id().to_owned();
        let sk_candidate = RotationCandidate {
            uid: old_sk_uid,
            owm,
        };
        let old_pk_uid = sk_candidate.public_key_uid()?;
        let old_pk_owm = kms.retrieve_linked_public_key(&old_pk_uid, user).await?;

        Ok([
            sk_candidate,
            RotationCandidate {
                uid: old_pk_uid,
                owm: old_pk_owm,
            },
        ])
    }

    async fn generate_replacement(
        &self,
        kms: &KMS,
        user: &UserId,
        candidates: &[RotationCandidate; 2],
    ) -> KResult<[ReplacementObject; 2]> {
        let [sk_candidate, _] = candidates;
        let new_sk_uid = kms
            .rotation_successor_uid(&sk_candidate.uid, sk_candidate.owm.attributes())
            .await?;
        Self::build_replacement(kms, user, candidates, new_sk_uid).await
    }

    fn prepare_attributes(
        &self,
        kms: &KMS,
        candidates: &[RotationCandidate; 2],
        replacements: &mut [ReplacementObject; 2],
    ) -> KResult<()> {
        let [sk_candidate, pk_candidate] = candidates;

        let new_sk_attributes = sk_candidate
            .owm
            .attributes()
            .for_replacement(&sk_candidate.uid, self.offset)?;
        let new_pk_attributes = pk_candidate
            .owm
            .attributes()
            .for_replacement(&pk_candidate.uid, self.offset)?;

        let pk_new_uid = replacements[1].new_uid.clone();
        let sk_new_uid = replacements[0].new_uid.clone();

        let [sk_rep, pk_rep] = replacements;

        // Private key slot
        sk_rep.finalize(
            &new_sk_attributes,
            self.private_key_attributes.as_ref(),
            ObjectType::PrivateKey,
            &sk_candidate.uid,
            Some((&pk_new_uid, LinkType::PublicKeyLink)),
            kms.vendor_id(),
        )?;
        sk_candidate
            .owm
            .object()
            .copy_wrapping_key_link_to(&mut sk_rep.attributes);
        sk_rep
            .attributes
            .set_rotation_metadata_from(sk_candidate.owm.attributes())?;

        // Public key slot — rewrap target: dependants wrapped by old PK get re-wrapped to new PK
        pk_rep.finalize(
            &new_pk_attributes,
            self.public_key_attributes.as_ref(),
            ObjectType::PublicKey,
            &pk_candidate.uid,
            Some((&sk_new_uid, LinkType::PrivateKeyLink)),
            kms.vendor_id(),
        )?;
        pk_candidate
            .owm
            .object()
            .copy_wrapping_key_link_to(&mut pk_rep.attributes);
        pk_rep
            .attributes
            .set_rotation_metadata_from(pk_candidate.owm.attributes())?;
        pk_rep.rewrap_to = Some(pk_rep.new_uid.clone());

        Ok(())
    }

    fn build_response(&self, replacements: &[ReplacementObject; 2]) -> ReKeyKeyPairResponse {
        let [sk_rep, pk_rep] = replacements;
        ReKeyKeyPairResponse {
            private_key_unique_identifier: UniqueIdentifier::TextString(sk_rep.new_uid.clone()),
            public_key_unique_identifier: UniqueIdentifier::TextString(pk_rep.new_uid.clone()),
        }
    }
}

/// Extracts the supported KMIP curve from a parsed OpenSSL public or private key.
fn ec_curve_from_pkey<T: HasPublic>(key: &PKeyRef<T>) -> KResult<RecommendedCurve> {
    let curve = match key.id() {
        Id::X25519 => Some(RecommendedCurve::CURVE25519),
        Id::X448 => Some(RecommendedCurve::CURVE448),
        Id::EC => key
            .ec_key()?
            .group()
            .curve_name()
            .and_then(ec_curve_from_nid),
        _ => None,
    };
    curve.ok_or_else(|| {
        KmsError::NotSupported("ReKeyKeyPair: unsupported elliptic curve on stored key".to_owned())
    })
}

impl SqlKeypairRekeyer {
    /// Generates the replacement key pair (on the blocking pool).
    async fn build_replacement(
        kms: &KMS,
        user: &UserId,
        candidates: &[RotationCandidate; 2],
        new_sk_uid: String,
    ) -> KResult<[ReplacementObject; 2]> {
        let [sk_candidate, pk_candidate] = candidates;

        let mut common_attrs = sk_candidate
            .owm
            .attributes()
            .clean_for_generation(kms.vendor_id());
        let domain = common_attrs.cryptographic_domain_parameters;
        // Imported EC keys are stored as PKCS#8 without a Recommended Curve: read it from the
        // key, or the replacement would get the NIST curve of the stored length. Prefer the
        // linked public key so rotating a key wrapped under another user's public key does not
        // require unwrap access to the wrapping private key.
        if matches!(
            common_attrs.cryptographic_algorithm,
            Some(
                CryptographicAlgorithm::EC
                    | CryptographicAlgorithm::ECDH
                    | CryptographicAlgorithm::ECDSA
            )
        ) && domain.and_then(|d| d.recommended_curve).is_none()
        {
            let recommended_curve = if !pk_candidate.owm.object().is_wrapped() {
                let key = kmip_public_key_to_openssl(pk_candidate.owm.object())?;
                ec_curve_from_pkey(&key)?
            } else if let Some(curve) = pk_candidate
                .owm
                .attributes()
                .cryptographic_domain_parameters
                .and_then(|d| d.recommended_curve)
            {
                curve
            } else {
                let stored =
                    Box::pin(kms.get_unwrapped(&sk_candidate.uid, sk_candidate.owm.object(), user))
                        .await?;
                let key = kmip_private_key_to_openssl(&stored)?;
                ec_curve_from_pkey(&key)?
            };
            common_attrs.cryptographic_length = Some(i32::try_from(curve_bits(recommended_curve))?);
            common_attrs.cryptographic_domain_parameters = Some(CryptographicDomainParameters {
                qlength: domain.and_then(|d| d.qlength),
                recommended_curve: Some(recommended_curve),
            });
        }
        // The public key UID always mirrors the private key UID with the "_pk" suffix.
        let new_pk_uid = format!("{new_sk_uid}_pk");

        // Propagate the CryptographicUsageMask from the old keys so that
        // FIPS-mode key-pair generators receive the required mask value.
        let resolve_mask = |owm: &ObjectWithMetadata| {
            owm.attributes().cryptographic_usage_mask.or_else(|| {
                owm.object()
                    .attributes()
                    .ok()
                    .and_then(|a| a.cryptographic_usage_mask)
            })
        };
        let sk_mask = resolve_mask(&sk_candidate.owm);
        let pk_mask = resolve_mask(&pk_candidate.owm);
        let private_key_attributes = sk_mask.map(|m| Attributes {
            cryptographic_usage_mask: Some(m),
            ..Attributes::default()
        });
        let public_key_attributes = pk_mask.map(|m| Attributes {
            cryptographic_usage_mask: Some(m),
            ..Attributes::default()
        });

        let create_kp_request = CreateKeyPair {
            common_attributes: Some(common_attrs),
            private_key_attributes,
            public_key_attributes,
            ..Default::default()
        };

        let key_pair = spawn_generate_key_pair(
            kms,
            create_kp_request,
            new_sk_uid.clone(),
            new_pk_uid.clone(),
        )
        .await?;

        Ok([
            ReplacementObject {
                new_uid: new_sk_uid,
                old_uid: sk_candidate.uid.clone(),
                object: key_pair.private_key().to_owned(),
                attributes: Attributes::default(), // filled in prepare_attributes
                tags: HashSet::new(),              // filled in prepare_attributes
                rewrap_to: None,                   // private keys are not wrapping keys
            },
            ReplacementObject {
                new_uid: new_pk_uid,
                old_uid: pk_candidate.uid.clone(),
                object: key_pair.public_key().to_owned(),
                attributes: Attributes::default(), // filled in prepare_attributes
                tags: HashSet::new(),              // filled in prepare_attributes
                rewrap_to: None,                   // set in prepare_attributes
            },
        ])
    }
}

#[cfg(test)]
#[expect(
    clippy::panic_in_result_fn,
    reason = "Result-returning tests assert with assert!/assert_eq!"
)]
mod tests {
    use cosmian_kms_server_database::reexport::{
        cosmian_kmip::{
            kmip_0::kmip_types::State,
            kmip_2_1::{
                extra::tagging::{EMPTY_TAGS, VENDOR_ID_COSMIAN},
                kmip_attributes::Attributes,
                kmip_operations::{ReKeyKeyPair, ReKeyKeyPairResponse},
                kmip_types::{LinkType, RecommendedCurve, UniqueIdentifier},
                requests::{EcKeyUsage, create_ec_key_pair_request},
            },
        },
        cosmian_kms_interfaces::AtomicOperation,
    };

    use super::{RekeyOperation, ReplacementObject, RotationCandidate, SqlKeypairRekeyer};
    use crate::{
        core::{KMS, operations::rekey::execute_rekey},
        error::KmsError,
        middlewares::UserId,
        result::KResult,
    };

    /// Re-key Key Pair row of the state × operation matrix
    /// (`documentation/docs/kmip_support/lifecycle.md`).
    #[test]
    fn accepted_states_matrix() {
        use crate::core::operations::key_ops::KeySelectionSpec;
        assert_eq!(
            SqlKeypairRekeyer::accepted_states(),
            [State::Active, State::Deactivated, State::Compromised]
        );
    }

    /// Rekeyer that lets another writer modify the public key after the rotation read it.
    struct PublicKeyWrittenConcurrently {
        inner: SqlKeypairRekeyer,
        new_uids: std::sync::Mutex<Vec<String>>,
    }

    impl RekeyOperation for PublicKeyWrittenConcurrently {
        type Candidates = [RotationCandidate; 2];
        type Replacements = [ReplacementObject; 2];
        type Request = ReKeyKeyPair;
        type Response = ReKeyKeyPairResponse;

        fn validate(
            &self,
            kms: &KMS,
            request: &ReKeyKeyPair,
            user: &UserId,
        ) -> impl Future<Output = KResult<[RotationCandidate; 2]>> {
            self.inner.validate(kms, request, user)
        }

        fn generate_replacement(
            &self,
            kms: &KMS,
            user: &UserId,
            candidates: &[RotationCandidate; 2],
        ) -> impl Future<Output = KResult<[ReplacementObject; 2]>> {
            self.inner.generate_replacement(kms, user, candidates)
        }

        fn prepare_attributes(
            &self,
            kms: &KMS,
            candidates: &[RotationCandidate; 2],
            replacements: &mut [ReplacementObject; 2],
        ) -> KResult<()> {
            self.inner
                .prepare_attributes(kms, candidates, replacements)?;
            if let Ok(mut uids) = self.new_uids.lock() {
                *uids = replacements.iter().map(|r| r.new_uid.clone()).collect();
            }
            Ok(())
        }

        async fn prepare_finalization(
            &self,
            kms: &KMS,
            user: &UserId,
            candidates: &[RotationCandidate; 2],
            replacements: &[ReplacementObject; 2],
        ) -> KResult<Vec<AtomicOperation>> {
            let [_, pk] = candidates;
            let mut attributes = pk.owm.attributes().clone();
            attributes.rotate_offset = Some(42);
            kms.database
                .atomic(
                    user,
                    &[AtomicOperation::UpdateObject((
                        pk.uid.clone(),
                        pk.owm.object().clone(),
                        attributes,
                        None,
                    ))],
                )
                .await?;
            kms.default_prepare_finalization(user, candidates, replacements)
                .await
        }

        fn build_response(&self, replacements: &[ReplacementObject; 2]) -> ReKeyKeyPairResponse {
            self.inner.build_response(replacements)
        }
    }

    async fn create_pair(kms: &KMS, user: &UserId) -> KResult<(String, String)> {
        let request = create_ec_key_pair_request(
            VENDOR_ID_COSMIAN,
            None,
            EMPTY_TAGS,
            RecommendedCurve::P256,
            EcKeyUsage::SignAndKeyAgreement,
            false,
            None,
        )?;
        let pair = kms.create_key_pair(request, user).await?;
        Ok((
            pair.private_key_unique_identifier.to_string(),
            pair.public_key_unique_identifier.to_string(),
        ))
    }

    /// Both replacements and both retirements commit together.
    #[tokio::test]
    async fn rotating_a_key_pair_commits_both_replacements_and_retirements() -> KResult<()> {
        let kms = crate::tests::test_utils::test_kms().await?;
        let user = UserId::from("keypair_atomic@example.com");
        let (sk_uid, pk_uid) = create_pair(&kms, &user).await?;
        let response = kms
            .rekey_keypair(
                ReKeyKeyPair {
                    private_key_unique_identifier: Some(UniqueIdentifier::TextString(
                        sk_uid.clone(),
                    )),
                    ..ReKeyKeyPair::default()
                },
                &user,
            )
            .await?;
        for (old, new) in [
            (&sk_uid, response.private_key_unique_identifier.to_string()),
            (&pk_uid, response.public_key_unique_identifier.to_string()),
        ] {
            let old = kms.database.retrieve_object(old).await?.expect("old key");
            assert_eq!(old.state(), State::Deactivated);
            assert_eq!(
                old.attributes()
                    .get_link(LinkType::ReplacementObjectLink)
                    .map(|link| link.to_string()),
                Some(new.clone())
            );
            let new = kms.database.retrieve_object(&new).await?.expect("new key");
            assert_eq!(new.state(), State::Active);
        }
        Ok(())
    }

    /// Each replacement keeps the user tags of the key it replaces, and its own system tag.
    ///
    /// Guards: Cosmian/kms#1632
    #[tokio::test]
    async fn rotating_a_key_pair_keeps_user_tags() -> KResult<()> {
        let kms = crate::tests::test_utils::test_kms().await?;
        let user = UserId::from("keypair_tags@example.com");
        let request = create_ec_key_pair_request(
            VENDOR_ID_COSMIAN,
            None,
            ["signing", "team-b"],
            RecommendedCurve::P256,
            EcKeyUsage::SignAndKeyAgreement,
            false,
            None,
        )?;
        let pair = kms.create_key_pair(request, &user).await?;
        let response = kms
            .rekey_keypair(
                ReKeyKeyPair {
                    private_key_unique_identifier: Some(pair.private_key_unique_identifier.clone()),
                    ..ReKeyKeyPair::default()
                },
                &user,
            )
            .await?;
        for (new_uid, system_tag) in [
            (response.private_key_unique_identifier.to_string(), "_sk"),
            (response.public_key_unique_identifier.to_string(), "_pk"),
        ] {
            let tags = kms.database.retrieve_tags(&new_uid).await?;
            for expected in ["signing", "team-b", system_tag] {
                assert!(tags.contains(expected), "{expected} missing from {tags:?}");
            }
        }
        // the user tags moved: the replaced pair only keeps its system tags
        for (old_uid, system_tag) in [
            (pair.private_key_unique_identifier.to_string(), "_sk"),
            (pair.public_key_unique_identifier.to_string(), "_pk"),
        ] {
            let tags = kms.database.retrieve_tags(&old_uid).await?;
            assert!(
                tags.contains(system_tag),
                "{system_tag} missing from {tags:?}"
            );
            assert!(
                !tags.contains("signing") && !tags.contains("team-b"),
                "user tags left on the replaced key: {tags:?}"
            );
        }
        Ok(())
    }

    /// The JWKS endpoint serves Deactivated public keys so that tokens signed before a rotation
    /// stay verifiable: the replaced public key keeps its `jwks` tag, and the replacement
    /// inherits it, while the other user tags move.
    #[tokio::test]
    async fn rotating_a_key_pair_keeps_the_jwks_tag_on_both_public_keys() -> KResult<()> {
        let kms = crate::tests::test_utils::test_kms().await?;
        let user = UserId::from("keypair_jwks@example.com");
        let request = create_ec_key_pair_request(
            VENDOR_ID_COSMIAN,
            None,
            ["jwks", "team-jwks"],
            RecommendedCurve::P256,
            EcKeyUsage::SignAndKeyAgreement,
            false,
            None,
        )?;
        let pair = kms.create_key_pair(request, &user).await?;
        let response = kms
            .rekey_keypair(
                ReKeyKeyPair {
                    private_key_unique_identifier: Some(pair.private_key_unique_identifier.clone()),
                    ..ReKeyKeyPair::default()
                },
                &user,
            )
            .await?;
        let old_pk = kms
            .database
            .retrieve_tags(&pair.public_key_unique_identifier.to_string())
            .await?;
        assert!(old_pk.contains("jwks"), "{old_pk:?}");
        assert!(!old_pk.contains("team-jwks"), "{old_pk:?}");
        let new_pk = kms
            .database
            .retrieve_tags(&response.public_key_unique_identifier.to_string())
            .await?;
        assert!(
            new_pk.contains("jwks") && new_pk.contains("team-jwks"),
            "{new_pk:?}"
        );
        let old_object = kms
            .database
            .retrieve_object(&pair.public_key_unique_identifier.to_string())
            .await?
            .expect("the replaced public key is still stored");
        assert!(
            old_object
                .attributes()
                .get_tags(VENDOR_ID_COSMIAN)
                .contains("jwks")
        );
        Ok(())
    }

    /// A concurrent write to the public key alone rejects the whole rotation: neither
    /// replacement is persisted and the private key is not retired.
    #[tokio::test]
    async fn key_pair_rotation_conflicts_when_only_the_public_key_changed() -> KResult<()> {
        let kms = crate::tests::test_utils::test_kms().await?;
        let user = UserId::from("keypair_conflict@example.com");
        let (sk_uid, pk_uid) = create_pair(&kms, &user).await?;
        let rekeyer = PublicKeyWrittenConcurrently {
            inner: SqlKeypairRekeyer {
                offset: None,
                private_key_attributes: None::<Attributes>,
                public_key_attributes: None::<Attributes>,
            },
            new_uids: std::sync::Mutex::new(Vec::new()),
        };
        let err = Box::pin(execute_rekey(
            &rekeyer,
            &kms,
            &ReKeyKeyPair {
                private_key_unique_identifier: Some(UniqueIdentifier::TextString(sk_uid.clone())),
                ..ReKeyKeyPair::default()
            },
            &user,
        ))
        .await
        .expect_err("a concurrent public-key write must reject the rotation");
        assert!(matches!(err, KmsError::Conflict(_)), "{err:?}");

        let new_uids = rekeyer.new_uids.lock().expect("uids lock").clone();
        assert_eq!(new_uids.len(), 2);
        for uid in new_uids {
            assert!(
                kms.database.retrieve_object(&uid).await?.is_none(),
                "{uid} persisted"
            );
        }
        for uid in [&sk_uid, &pk_uid] {
            let old = kms.database.retrieve_object(uid).await?.expect("old key");
            assert_eq!(old.state(), State::Active);
            assert!(
                old.attributes()
                    .get_link(LinkType::ReplacementObjectLink)
                    .is_none()
            );
        }
        // the key pair is still rotatable
        kms.rekey_keypair(
            ReKeyKeyPair {
                private_key_unique_identifier: Some(UniqueIdentifier::TextString(sk_uid)),
                ..ReKeyKeyPair::default()
            },
            &user,
        )
        .await?;
        Ok(())
    }

    async fn import_pkcs8_key_pair(
        kms: &KMS,
        prefix: &str,
        key: &openssl::pkey::PKey<openssl::pkey::Private>,
        mask: cosmian_kms_server_database::reexport::cosmian_kmip::kmip_0::kmip_types::CryptographicUsageMask,
        owner: &UserId,
    ) -> KResult<String> {
        use cosmian_kms_server_database::reexport::{
            cosmian_kmip::{
                kmip_2_1::{
                    kmip_objects::{Object, ObjectType},
                    kmip_operations::Import,
                    kmip_types::{KeyFormatType, Link, LinkedObjectIdentifier},
                },
                time_normalize,
            },
            cosmian_kms_crypto::openssl::{
                openssl_private_key_to_kmip, openssl_public_key_to_kmip,
            },
        };

        let sk_uid = format!("{prefix}_sk");
        let pk_uid = format!("{prefix}_pk");
        let now = time_normalize()?;
        let import = |uid: String, object_type, object: Object, link_type, linked: String| Import {
            unique_identifier: UniqueIdentifier::TextString(uid),
            object_type,
            replace_existing: None,
            key_wrap_type: None,
            attributes: Attributes {
                object_type: Some(object_type),
                cryptographic_usage_mask: Some(mask),
                activation_date: Some(now),
                link: Some(vec![Link {
                    link_type,
                    linked_object_identifier: LinkedObjectIdentifier::TextString(linked),
                }]),
                ..Attributes::default()
            },
            object,
        };
        let public = openssl::pkey::PKey::public_key_from_der(&key.public_key_to_der()?)?;
        kms.import(
            import(
                pk_uid.clone(),
                ObjectType::PublicKey,
                openssl_public_key_to_kmip(&public, KeyFormatType::PKCS8, Some(mask))?,
                LinkType::PrivateKeyLink,
                sk_uid.clone(),
            ),
            owner,
        )
        .await?;
        kms.import(
            import(
                sk_uid.clone(),
                ObjectType::PrivateKey,
                openssl_private_key_to_kmip(key, KeyFormatType::PKCS8, Some(mask))?,
                LinkType::PublicKeyLink,
                pk_uid,
            ),
            owner,
        )
        .await?;
        Ok(sk_uid)
    }

    async fn rekey_and_read_curve(
        kms: &KMS,
        sk_uid: &str,
        owner: &UserId,
    ) -> KResult<Option<RecommendedCurve>> {
        use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::kmip_operations::GetAttributes;

        let rekeyed = kms
            .rekey_keypair(
                ReKeyKeyPair {
                    private_key_unique_identifier: Some(UniqueIdentifier::TextString(
                        sk_uid.to_owned(),
                    )),
                    ..ReKeyKeyPair::default()
                },
                owner,
            )
            .await?;
        Ok(kms
            .get_attributes(
                GetAttributes::from(rekeyed.private_key_unique_identifier.to_string()),
                owner,
            )
            .await?
            .attributes
            .cryptographic_domain_parameters
            .and_then(|d| d.recommended_curve))
    }

    /// #1685: imported PKCS#8 keys (X25519, secp224k1 whose OpenSSL `bits()` is 225) keep
    /// their curve on `ReKeyKeyPair`, while unsupported EC curves fail instead of rotating to P-256.
    #[cfg(feature = "non-fips")]
    #[tokio::test]
    async fn rekey_imported_non_fips_ec_curves() -> KResult<()> {
        use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_0::kmip_types::CryptographicUsageMask;
        use openssl::{
            ec::{EcGroup, EcKey},
            nid::Nid,
            pkey::PKey,
        };

        let kms = crate::tests::test_utils::test_kms().await?;
        let owner = UserId::from("ec_rekey_owner");

        let x25519 = PKey::generate_x25519()?;
        let x_uid = import_pkcs8_key_pair(
            &kms,
            "x25519",
            &x25519,
            CryptographicUsageMask::KeyAgreement,
            &owner,
        )
        .await?;
        assert_eq!(
            rekey_and_read_curve(&kms, &x_uid, &owner).await?,
            Some(RecommendedCurve::CURVE25519)
        );

        let secp224k1_group = EcGroup::from_curve_name(Nid::SECP224K1)?;
        let secp224k1 = PKey::from_ec_key(EcKey::generate(&secp224k1_group)?)?;
        let k1_uid = import_pkcs8_key_pair(
            &kms,
            "secp224k1",
            &secp224k1,
            CryptographicUsageMask::Sign,
            &owner,
        )
        .await?;
        assert_eq!(
            rekey_and_read_curve(&kms, &k1_uid, &owner).await?,
            Some(RecommendedCurve::SECP224K1)
        );

        let brainpool_group = EcGroup::from_curve_name(Nid::BRAINPOOL_P256R1)?;
        let brainpool = PKey::from_ec_key(EcKey::generate(&brainpool_group)?)?;
        let bp_uid = import_pkcs8_key_pair(
            &kms,
            "brainpool",
            &brainpool,
            CryptographicUsageMask::Sign,
            &owner,
        )
        .await?;
        assert_eq!(
            rekey_and_read_curve(&kms, &bp_uid, &owner).await?,
            Some(RecommendedCurve::BRAINPOOLP256R1)
        );

        let secp160r1_group = EcGroup::from_curve_name(Nid::SECP160R1)?;
        let secp160r1 = PKey::from_ec_key(EcKey::generate(&secp160r1_group)?)?;
        let unsupported_uid = import_pkcs8_key_pair(
            &kms,
            "secp160r1",
            &secp160r1,
            CryptographicUsageMask::Sign,
            &owner,
        )
        .await?;
        assert!(matches!(
            rekey_and_read_curve(&kms, &unsupported_uid, &owner).await,
            Err(KmsError::NotSupported(_))
        ));
        Ok(())
    }

    /// #1685: `ReKeyKeyPair` checks recovered curves against the active KMIP curve policy.
    #[tokio::test]
    async fn rekey_keypair_respects_kmip_curve_policy() -> KResult<()> {
        use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_0::kmip_types::{
            CryptographicUsageMask, ErrorReason,
        };
        use openssl::{
            ec::{EcGroup, EcKey},
            nid::Nid,
            pkey::PKey,
        };

        let mut conf = crate::tests::test_utils::https_clap_config();
        conf.kmip_policy.policy_id = Some("DEFAULT".to_owned());
        let kms = crate::tests::test_utils::test_kms_with_config(conf).await?;
        let owner = UserId::from("ec_rekey_policy_owner");

        let p224_group = EcGroup::from_curve_name(Nid::SECP224R1)?;
        let p224 = PKey::from_ec_key(EcKey::generate(&p224_group)?)?;
        let uid = import_pkcs8_key_pair(
            &kms,
            "p224_policy",
            &p224,
            CryptographicUsageMask::Sign,
            &owner,
        )
        .await?;
        assert!(matches!(
            rekey_and_read_curve(&kms, &uid, &owner).await,
            Err(KmsError::Kmip21Error(ErrorReason::Constraint_Violation, _))
        ));
        Ok(())
    }
}
