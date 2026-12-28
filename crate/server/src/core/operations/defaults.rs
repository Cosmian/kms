//! KMIP 2.1 Set Defaults (§6.1.53), Query Defaults Information (§6.1.40) and their
//! application to Create and Create Key Pair.
//!
//! The defaults are server-wide and held in memory, like the constraints of Set Constraints:
//! they are lost on restart and not shared between server instances. Set Defaults replaces
//! them; a request without Defaults Information, or with no Object Defaults, clears them.
//!
//! Validation, before anything is stored: each Object Type must be one this server manages
//! (else `Invalid Object Type`), and each attribute must be a key-generation parameter (else
//! `Invalid Field`): Cryptographic Algorithm, Length, Domain Parameters, Parameters and Usage
//! Mask, Sensitive, Extractable, Object Group, Usage Limits, Protection Level, Protection
//! Period and Quantum Safe. Identity, names, links, dates, state and vendor attributes are
//! refused, as is an empty Object Groups structure.
//!
//! Authorization: Set Defaults changes the keys every other user creates, so it is reserved to
//! Crypto Officers and refused when none is configured
//! ([`check_role_permission`](super::dispatch::check_role_permission)).
//!
//! Application: only to Create and Create Key Pair requests received over KMIP (the
//! single-operation and Request Message paths); keys the server creates for itself never pick
//! up client defaults. A default fills an attribute the request omits and never overrides one
//! it sets. An Object Defaults that lists Object Groups applies only to a request whose Object
//! Group is listed. A request completed with defaults is checked again against the algorithm
//! policy; the constraints and FIPS checks run later in the normal create path.

use std::sync::{PoisonError, RwLock};

use cosmian_kms_server_database::reexport::cosmian_kmip::{
    kmip_0::kmip_types::ErrorReason,
    kmip_2_1::{
        kmip_attributes::{Attribute, Attributes},
        kmip_data_structures::{DefaultsInformation, ObjectDefaults},
        kmip_objects::ObjectType,
        kmip_operations::{Create, CreateKeyPair, Operation, SetDefaults, SetDefaultsResponse},
        kmip_types::Tag,
    },
};
use cosmian_logger::info;

use super::{
    algorithm_policy::enforce_kmip_algorithm_policy_for_request,
    query::SUPPORTED_QUERY_OBJECT_TYPES,
};
use crate::{core::KMS, error::KmsError, result::KResult};

/// Attributes a client may set as defaults: parameters of the generated key only.
const ALLOWED_DEFAULT_TAGS: [Tag; 12] = [
    Tag::CryptographicAlgorithm,
    Tag::CryptographicLength,
    Tag::CryptographicDomainParameters,
    Tag::CryptographicParameters,
    Tag::CryptographicUsageMask,
    Tag::Sensitive,
    Tag::Extractable,
    Tag::ObjectGroup,
    Tag::UsageLimits,
    Tag::ProtectionLevel,
    Tag::ProtectionPeriod,
    Tag::QuantumSafe,
];

/// The server-wide Object Defaults, in the order they were set.
#[derive(Default)]
pub(crate) struct DefaultsStore(RwLock<Vec<ObjectDefaults>>);

impl DefaultsStore {
    /// The defaults for an object of `object_type` in `object_group`, earlier Object Defaults
    /// first; `None` when none applies.
    fn matching(
        &self,
        object_type: ObjectType,
        object_group: Option<&String>,
    ) -> Option<Attributes> {
        // The list is replaced in one assignment: it is consistent even if a writer panicked.
        let defaults = self.0.read().unwrap_or_else(PoisonError::into_inner);
        let mut merged: Option<Attributes> = None;
        for d in defaults.iter().filter(|d| d.object_type == object_type) {
            let group_matches = d.object_groups.as_ref().is_none_or(|groups| {
                object_group.is_some_and(|group| groups.object_group.contains(group))
            });
            if let (true, Some(attributes)) = (group_matches, &d.attributes) {
                merged
                    .get_or_insert_with(Attributes::default)
                    .merge(attributes, false);
            }
        }
        merged
    }
}

fn validate(defaults: &ObjectDefaults) -> KResult<()> {
    if !SUPPORTED_QUERY_OBJECT_TYPES.contains(&defaults.object_type) {
        return Err(KmsError::Kmip21Error(
            ErrorReason::Invalid_Object_Type,
            format!(
                "Set Defaults: object type {} is not supported by this server",
                defaults.object_type
            ),
        ));
    }
    let attributes = defaults
        .attributes
        .clone()
        .map(Vec::from)
        .unwrap_or_default();
    if defaults
        .object_groups
        .as_ref()
        .is_some_and(|groups| groups.object_group.is_empty())
    {
        // Would scope the defaults to no group at all, as for Set Constraints.
        return Err(KmsError::Kmip21Error(
            ErrorReason::Invalid_Field,
            "Set Defaults: an Object Groups structure must not be empty".to_owned(),
        ));
    }
    if let Some(attribute) = attributes.iter().find(|a| {
        a.tag()
            .is_none_or(|tag| !ALLOWED_DEFAULT_TAGS.contains(&tag))
    }) {
        return Err(KmsError::Kmip21Error(
            ErrorReason::Invalid_Field,
            format!("Set Defaults: {attribute} cannot be a default"),
        ));
    }
    Ok(())
}

/// Executes Set Defaults: replaces the server defaults (cleared when absent or empty).
pub(crate) fn set_defaults(
    kms: &KMS,
    request: SetDefaults,
    user: &str,
) -> KResult<SetDefaultsResponse> {
    let defaults = request
        .defaults_information
        .and_then(|information| information.object_defaults)
        .unwrap_or_default();
    defaults.iter().try_for_each(validate)?;
    info!(
        "KMIP Set Defaults from user {user:?}: {} object default(s)",
        defaults.len()
    );
    *kms.defaults
        .0
        .write()
        .unwrap_or_else(PoisonError::into_inner) = defaults;
    Ok(SetDefaultsResponse)
}

/// The server defaults for Query Defaults Information, `None` when none is set.
pub(crate) fn defaults_information(kms: &KMS) -> Option<DefaultsInformation> {
    let defaults = kms
        .defaults
        .0
        .read()
        .unwrap_or_else(PoisonError::into_inner);
    (!defaults.is_empty()).then(|| DefaultsInformation {
        object_defaults: Some(defaults.clone()),
    })
}

/// `defaults` without the attributes `set` already carries.
fn not_set_in(defaults: Attributes, set: Option<&Attributes>) -> Attributes {
    let Some(set) = set else {
        return defaults;
    };
    let set_tags: Vec<Option<Tag>> = Vec::<Attribute>::from(set.clone())
        .iter()
        .map(Attribute::tag)
        .collect();
    Vec::<Attribute>::from(defaults)
        .into_iter()
        .filter(|a| !set_tags.contains(&a.tag()))
        .collect::<Vec<_>>()
        .into()
}

impl KMS {
    /// Completes a KMIP Create request with the server defaults for its Object Type, then
    /// checks the completed request against the algorithm policy.
    pub(crate) fn apply_object_defaults_to_create(&self, request: &mut Create) -> KResult<()> {
        let Some(defaults) = self.defaults.matching(
            request.object_type,
            request.attributes.object_group.as_ref(),
        ) else {
            return Ok(());
        };
        request.attributes.merge(&defaults, false);
        if self.params.kmip_policy.policy_id.is_none() {
            return Ok(());
        }
        enforce_kmip_algorithm_policy_for_request(
            &self.params,
            &Operation::Create(Box::new(request.clone())),
        )
    }

    /// Completes a KMIP Create Key Pair request: Private Key defaults fill the private key
    /// attributes and Public Key defaults the public key attributes, never overriding an
    /// attribute the request sets in its common or per-key attributes. The completed request
    /// is checked against the algorithm policy.
    pub(crate) fn apply_object_defaults_to_create_key_pair(
        &self,
        request: &mut CreateKeyPair,
    ) -> KResult<()> {
        let group = request
            .common_attributes
            .as_ref()
            .and_then(|a| a.object_group.clone());
        let mut applied = false;
        for (object_type, target) in [
            (ObjectType::PrivateKey, &mut request.private_key_attributes),
            (ObjectType::PublicKey, &mut request.public_key_attributes),
        ] {
            let own_group = target.as_ref().and_then(|a| a.object_group.as_ref());
            let Some(defaults) = self
                .defaults
                .matching(object_type, own_group.or(group.as_ref()))
            else {
                continue;
            };
            let defaults = not_set_in(defaults, request.common_attributes.as_ref());
            target
                .get_or_insert_with(Attributes::default)
                .merge(&defaults, false);
            applied = true;
        }
        if !applied || self.params.kmip_policy.policy_id.is_none() {
            return Ok(());
        }
        enforce_kmip_algorithm_policy_for_request(
            &self.params,
            &Operation::CreateKeyPair(Box::new(request.clone())),
        )
    }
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
            kmip_attributes::Attributes,
            kmip_data_structures::{DefaultsInformation, ObjectDefaults},
            kmip_objects::ObjectType,
            kmip_operations::{Create, CreateKeyPair, ObjectGroups, Query, SetDefaults},
            kmip_types::{
                CryptographicAlgorithm, CryptographicDomainParameters, QueryFunction,
                RecommendedCurve, UniqueIdentifier,
            },
        },
    };

    use super::{defaults_information, set_defaults};
    use crate::{error::KmsError, result::KResult, tests::test_utils::test_kms};

    fn defaults(object_defaults: Vec<ObjectDefaults>) -> SetDefaults {
        SetDefaults {
            defaults_information: Some(DefaultsInformation {
                object_defaults: Some(object_defaults),
            }),
        }
    }

    fn length_default(
        object_type: ObjectType,
        length: i32,
        groups: Option<Vec<&str>>,
    ) -> ObjectDefaults {
        ObjectDefaults {
            object_type,
            attributes: Some(Attributes {
                cryptographic_length: Some(length),
                ..Attributes::default()
            }),
            object_groups: groups.map(|g| ObjectGroups {
                object_group: g.into_iter().map(ToOwned::to_owned).collect(),
            }),
        }
    }

    fn aes_create(length: Option<i32>, group: Option<&str>) -> Create {
        Create {
            object_type: ObjectType::SymmetricKey,
            attributes: Attributes {
                cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
                cryptographic_length: length,
                object_group: group.map(str::to_owned),
                ..Attributes::default()
            },
            protection_storage_masks: None,
        }
    }

    fn reason(result: KResult<impl std::fmt::Debug>) -> Option<ErrorReason> {
        match result.err()? {
            KmsError::Kmip21Error(reason, _) => Some(reason),
            _ => None,
        }
    }

    #[tokio::test]
    async fn defaults_fill_omitted_attributes_only() -> KResult<()> {
        let kms = test_kms().await?;
        set_defaults(
            &kms,
            defaults(vec![length_default(ObjectType::SymmetricKey, 128, None)]),
            "officer",
        )?;
        assert_eq!(
            defaults_information(&kms).and_then(|d| d.object_defaults),
            Some(vec![length_default(ObjectType::SymmetricKey, 128, None)])
        );
        // Query Defaults Information returns them; other query functions do not.
        let queried = kms
            .query(Query {
                query_function: Some(vec![QueryFunction::QueryDefaultsInformation]),
                object_groups: None,
            })
            .await?;
        assert_eq!(queried.defaults_information, defaults_information(&kms));
        let other = kms
            .query(Query {
                query_function: Some(vec![QueryFunction::QueryObjects]),
                object_groups: None,
            })
            .await?;
        assert!(other.defaults_information.is_none());

        let mut create = aes_create(None, None);
        kms.apply_object_defaults_to_create(&mut create)?;
        assert_eq!(create.attributes.cryptographic_length, Some(128));
        let mut explicit = aes_create(Some(256), None);
        kms.apply_object_defaults_to_create(&mut explicit)?;
        assert_eq!(explicit.attributes.cryptographic_length, Some(256));

        // Other object types are unaffected.
        let mut secret = Create {
            object_type: ObjectType::SecretData,
            ..aes_create(None, None)
        };
        kms.apply_object_defaults_to_create(&mut secret)?;
        assert_eq!(secret.attributes.cryptographic_length, None);

        // Absent and empty Defaults Information both clear.
        set_defaults(&kms, SetDefaults::default(), "officer")?;
        assert!(defaults_information(&kms).is_none());
        set_defaults(
            &kms,
            defaults(vec![length_default(ObjectType::SymmetricKey, 128, None)]),
            "officer",
        )?;
        set_defaults(&kms, defaults(vec![]), "officer")?;
        assert!(defaults_information(&kms).is_none());
        let mut cleared = aes_create(None, None);
        kms.apply_object_defaults_to_create(&mut cleared)?;
        assert_eq!(cleared.attributes.cryptographic_length, None);
        Ok(())
    }

    #[tokio::test]
    async fn group_scoped_defaults_apply_to_listed_groups_only() -> KResult<()> {
        let kms = test_kms().await?;
        set_defaults(
            &kms,
            defaults(vec![length_default(
                ObjectType::SymmetricKey,
                192,
                Some(vec!["finance"]),
            )]),
            "officer",
        )?;
        let mut finance = aes_create(None, Some("finance"));
        kms.apply_object_defaults_to_create(&mut finance)?;
        assert_eq!(finance.attributes.cryptographic_length, Some(192));
        for group in [None, Some("hr")] {
            let mut other = aes_create(None, group);
            kms.apply_object_defaults_to_create(&mut other)?;
            assert_eq!(other.attributes.cryptographic_length, None, "{group:?}");
        }
        Ok(())
    }

    #[tokio::test]
    async fn key_pair_defaults_never_override_common_attributes() -> KResult<()> {
        let kms = test_kms().await?;
        set_defaults(
            &kms,
            defaults(vec![
                length_default(ObjectType::PrivateKey, 3072, None),
                ObjectDefaults {
                    object_type: ObjectType::PublicKey,
                    attributes: Some(Attributes {
                        cryptographic_length: Some(3072),
                        sensitive: Some(false),
                        ..Attributes::default()
                    }),
                    object_groups: None,
                },
            ]),
            "officer",
        )?;
        let mut request = CreateKeyPair {
            common_attributes: Some(Attributes {
                cryptographic_algorithm: Some(CryptographicAlgorithm::RSA),
                cryptographic_length: Some(4096),
                ..Attributes::default()
            }),
            ..CreateKeyPair::default()
        };
        kms.apply_object_defaults_to_create_key_pair(&mut request)?;
        assert_eq!(
            request
                .private_key_attributes
                .and_then(|a| a.cryptographic_length),
            None
        );
        let public = request.public_key_attributes.expect("public defaults");
        assert_eq!(public.cryptographic_length, None);
        assert_eq!(public.sensitive, Some(false));
        Ok(())
    }

    #[tokio::test]
    async fn set_defaults_validates_before_storing() -> KResult<()> {
        let kms = test_kms().await?;
        set_defaults(
            &kms,
            defaults(vec![length_default(ObjectType::SymmetricKey, 128, None)]),
            "officer",
        )?;
        let refused = [
            (
                ObjectDefaults {
                    object_type: ObjectType::SymmetricKey,
                    attributes: Some(Attributes {
                        unique_identifier: Some(UniqueIdentifier::TextString("fixed".to_owned())),
                        ..Attributes::default()
                    }),
                    object_groups: None,
                },
                ErrorReason::Invalid_Field,
            ),
            (
                ObjectDefaults {
                    object_type: ObjectType::SymmetricKey,
                    attributes: Some(Attributes {
                        activation_date: Some(time::OffsetDateTime::UNIX_EPOCH),
                        ..Attributes::default()
                    }),
                    object_groups: None,
                },
                ErrorReason::Invalid_Field,
            ),
            (
                ObjectDefaults {
                    object_type: ObjectType::PrivateKey,
                    attributes: Some(Attributes {
                        cryptographic_domain_parameters: Some(CryptographicDomainParameters {
                            recommended_curve: Some(RecommendedCurve::P256),
                            ..CryptographicDomainParameters::default()
                        }),
                        comment: Some("not a key parameter".to_owned()),
                        ..Attributes::default()
                    }),
                    object_groups: None,
                },
                ErrorReason::Invalid_Field,
            ),
            (
                length_default(ObjectType::SymmetricKey, 128, Some(vec![])),
                ErrorReason::Invalid_Field,
            ),
            (
                length_default(ObjectType::CertificateRequest, 128, None),
                ErrorReason::Invalid_Object_Type,
            ),
        ];
        for (object_defaults, expected) in refused {
            let result = set_defaults(&kms, defaults(vec![object_defaults]), "officer");
            assert_eq!(reason(result), Some(expected));
        }
        // The stored defaults are unchanged by a refused request.
        assert_eq!(
            defaults_information(&kms).and_then(|d| d.object_defaults),
            Some(vec![length_default(ObjectType::SymmetricKey, 128, None)])
        );
        Ok(())
    }
}
