use std::{collections::BTreeSet, sync::Arc};

#[cfg(feature = "non-fips")]
use cosmian_kms_server_database::reexport::cosmian_kms_crypto::crypto::access_policy_from_attributes;
use cosmian_kms_server_database::reexport::{
    cosmian_kmip::{
        kmip_0::kmip_types::{ErrorReason, State},
        kmip_2_1::{
            kmip_attributes::Attributes,
            kmip_operations::{LOCATE_DATE_ATTRIBUTES, Locate, LocateDateRange, LocateResponse},
            kmip_types::{RotateNameType, StorageStatusMask, UniqueIdentifier},
        },
    },
    cosmian_kms_interfaces::{DestroyedFilter, FindOptions},
};
use cosmian_logger::{trace, warn};

use crate::{
    config::HsmInstanceParams,
    core::{
        KMS,
        retrieve_object_utils::{is_hsm_admin_of, lifecycle_transition},
        uid_utils::ObjectHandle,
    },
    error::KmsError,
    middlewares::UserId,
    result::KResult,
};

/// Server-side ceiling for Locate results per page (A04-3 / EXT2-4). Offsets are not capped so
/// that clients can page through larger result sets.
///
/// Prevents unbounded database queries and oversized response payloads when a client omits
/// `MaximumItems` or requests more objects than this threshold.
pub(super) const MAX_LOCATE_ITEMS: i32 = 1000;

/// Largest `OffsetItems` accepted: the stores fetch `offset + maximum` rows per query, so an
/// unbounded offset would make every Locate scan and discard that many rows.
const MAX_LOCATE_OFFSET_ITEMS: usize = 1_000_000;

/// HSM visibility of `user`, as the store query options expect it: the routing prefixes of the
/// HSM instances `user` administers, and the HSM uids granted to `user`, or `None` when no
/// restriction applies (administrator of every instance, or no HSM).
///
/// An HSM admin lists every key of the instances they administer, not of the others. HSMs record
/// no per-user permissions: a user who is not an HSM admin only sees the HSM keys granted to
/// them. Resolving those grants first lets the HSM store look up just these keys, so every store
/// returns only visible rows and a query limit never under-fills a page.
pub(crate) async fn hsm_visibility(
    kms: &KMS,
    user: &UserId,
) -> KResult<(Arc<BTreeSet<String>>, Option<Arc<BTreeSet<String>>>)> {
    // one snapshot: a reload in between must not make a partial admin look like a full one
    let instances = &kms.hsm_runtime().instances;
    let hsm_admin_prefixes = hsm_admin_prefixes(instances, user);
    // Every instance administered (vacuously so without HSM): no restriction.
    if hsm_admin_prefixes.len() == instances.len() {
        return Ok((Arc::new(hsm_admin_prefixes), None));
    }
    let granted = kms
        .database
        .list_user_operations_granted(user)
        .await?
        .into_iter()
        .filter(|(uid, (_, _, ops))| !ops.is_empty() && ObjectHandle::from(uid.as_str()).is_hsm())
        .map(|(uid, _)| uid)
        .collect::<BTreeSet<_>>();
    Ok((Arc::new(hsm_admin_prefixes), Some(Arc::new(granted))))
}

/// Routing prefixes of the HSM instances `user` administers.
pub(crate) fn hsm_admin_prefixes(
    instances: &[HsmInstanceParams],
    user: &UserId,
) -> BTreeSet<String> {
    instances
        .iter()
        .filter(|inst| is_hsm_admin_of(instances, &inst.prefix, user))
        .map(|inst| inst.prefix.clone())
        .collect()
}

/// Largest number of tags in one Locate filter: each tag adds an `INNER JOIN` to the query.
const MAX_LOCATE_TAGS: usize = 32;

/// A date range names one of the Date attributes (KMIP 2.1 §6.1.28); its bounds are inclusive
/// whatever their order in the request.
fn normalize_date_range(mut range: LocateDateRange) -> KResult<LocateDateRange> {
    if !LOCATE_DATE_ATTRIBUTES.contains(&range.attribute_name.as_str()) {
        return Err(KmsError::Kmip21Error(
            ErrorReason::Invalid_Field,
            format!("Locate: {} is not a Date attribute", range.attribute_name),
        ));
    }
    if range.start > range.end {
        core::mem::swap(&mut range.start, &mut range.end);
    }
    Ok(range)
}

pub(crate) async fn locate(
    kms: &KMS,
    request: Locate,
    state: Option<State>,
    user: &UserId,
) -> KResult<LocateResponse> {
    trace!("Locate request");
    if request.object_group_member.is_some() {
        return Err(KmsError::Kmip21Error(
            ErrorReason::Feature_Not_Supported,
            "Locate Object Group Member is not supported".to_owned(),
        ));
    }
    let storage_status_mask = request.storage_status_mask;
    let attributes = request.attributes;
    // The stores match a Text String identifier only: a batch-relative one (Integer, ID
    // Placeholder, ...) left unresolved by the batch, or sent outside one, would be ignored and
    // return every object (KMIP 2.1 §6.1.28, #1680).
    if let Some(uid) = attributes
        .unique_identifier
        .as_ref()
        .filter(|uid| uid.as_str().is_none())
    {
        return Err(KmsError::Kmip21Error(
            ErrorReason::Feature_Not_Supported,
            format!(
                "Locate cannot filter on UniqueIdentifier {uid:?}: only a Text String is supported"
            ),
        ));
    }
    let tag_count = attributes.get_tags(kms.vendor_id()).len();
    if tag_count > MAX_LOCATE_TAGS {
        return Err(KmsError::Kmip21Error(
            ErrorReason::Server_Limit_Exceeded,
            format!("Locate filters on {tag_count} tags; the maximum is {MAX_LOCATE_TAGS}"),
        ));
    }
    let date_ranges = request
        .date_ranges
        .into_iter()
        .map(normalize_date_range)
        .collect::<KResult<Vec<_>>>()?;
    // Determine the effective state filter: prefer explicit parameter, else Attributes.state
    let effective_state = state.or(attributes.state);

    // Apply a server-side cap on result set size (A04-3 / EXT2-4).
    // The effective limit is the smaller of: client-supplied MaximumItems (if any)
    // and the server-side MAX_LOCATE_ITEMS constant.  When MaximumItems is absent
    // the server cap is applied automatically to prevent unbounded DB result sets.
    let server_cap = usize::try_from(MAX_LOCATE_ITEMS)?;
    let effective_max = request.maximum_items.map_or(server_cap, |mi| {
        usize::try_from(mi.max(0))
            .unwrap_or(server_cap)
            .min(server_cap)
    });
    let offset = request.offset_items.map_or(Ok(0_usize), |offset| {
        usize::try_from(offset).map_err(|error| {
            KmsError::InvalidRequest(format!("OffsetItems must be non-negative: {error}"))
        })
    })?;
    if offset > MAX_LOCATE_OFFSET_ITEMS {
        return Err(KmsError::InvalidRequest(format!(
            "OffsetItems exceeds {MAX_LOCATE_OFFSET_ITEMS}"
        )));
    }
    if effective_max == 0 {
        return Ok(LocateResponse {
            located_items: None,
            unique_identifier: None,
        });
    }
    let (include_online, include_destroyed) =
        storage_status_mask.as_ref().map_or((true, false), |mask| {
            (
                mask.contains(StorageStatusMask::OnlineStorage),
                mask.contains(StorageStatusMask::DestroyedStorage),
            )
        });
    if !include_online && !include_destroyed {
        return Ok(LocateResponse {
            located_items: Some(0),
            unique_identifier: None,
        });
    }
    let query_limit = offset.checked_add(effective_max).ok_or_else(|| {
        KmsError::InvalidRequest("OffsetItems and MaximumItems are too large".to_owned())
    })?;
    // Stored objects only ever carry `RotateNameType::UninterpretedTextString` (URI persistence is
    // tracked in #1650), so any Locate filter requesting another RotateNameType matches zero rows.
    if attributes
        .rotate_name
        .as_ref()
        .is_some_and(|rn| rn.rotate_name_type != RotateNameType::UninterpretedTextString)
    {
        return Ok(LocateResponse {
            located_items: (offset == 0).then_some(0),
            unique_identifier: None,
        });
    }
    let (hsm_admin_prefixes, hsm_granted_uids) = hsm_visibility(kms, user).await?;
    let find_options = FindOptions {
        limit: Some(query_limit),
        destroyed: if include_destroyed {
            if include_online {
                DestroyedFilter::Include
            } else {
                DestroyedFilter::Only
            }
        } else {
            DestroyedFilter::Exclude
        },
        hsm_granted_uids,
        hsm_admin_prefixes,
        date_ranges,
    };
    // Find all the objects that match the attributes.
    // CryptoOfficer ownership bypass: active COs call find_all (no user filter) and
    // receive *all* matching objects in the database, while non-COs call find which
    // restricts to objects they own or hold explicit grants on.
    // NOTE: the bypass only manifests as a difference in the *returned UID list*,
    // not in the exit code. Observing the bypass requires diffing the result set across
    // CO vs non-CO callers against the same seeded objects, not just checking success/error.
    // A KMIP 2.1 §4.57 time-based transition (Pre-Active → Active → Deactivated) is applied lazily,
    // so the stored state of an untouched object can lag. Query every stored state that can
    // have reached the requested one, then filter on the effective state below.
    let is_crypto_officer = kms.is_crypto_officer(user).await?;
    let mut uids_attrs = Vec::new();
    let mut store_complete = true;
    for stored_state in stored_states_to_query(effective_state) {
        // CryptoOfficer: bypass user filtering and return all matching objects
        let found = if is_crypto_officer {
            kms.database
                .find_all_with_options(
                    Some(&attributes),
                    stored_state,
                    kms.vendor_id(),
                    &find_options,
                )
                .await?
        } else {
            kms.database
                .find_with_options(
                    Some(&attributes),
                    stored_state,
                    user,
                    false,
                    kms.vendor_id(),
                    &find_options,
                )
                .await?
        };
        // Every store returned fewer rows than requested, so the result is complete.
        store_complete &= found.len() < query_limit;
        uids_attrs.extend(found);
    }
    // KMIP 2.1 §6.1.28: results are returned in descending order of object creation. Each store
    // already orders its own page; merge them into one global order (stable, UID as tie-break).
    uids_attrs.sort_by(|a, b| {
        b.2.initial_date
            .cmp(&a.2.initial_date)
            .then_with(|| a.0.cmp(&b.0))
    });
    for (uid, _, attributes) in &uids_attrs {
        trace!("Found uid: {}, attributes: {}", uid, attributes);
    }

    let access_policy_err = access_policy_is_invalid(kms.vendor_id(), &attributes);
    let mut uids = Vec::with_capacity(uids_attrs.len().min(effective_max));
    let mut skipped = 0_usize;
    if access_policy_err {
        for (uid, state_found, attributes) in uids_attrs {
            trace!(
                "UID: {:?}, State: {:?}, Attributes: {}",
                uid, state_found, attributes
            );
            let is_hsm = ObjectHandle::from(uid.as_str()).is_hsm();
            // HSM keys derive their state from their dates on every read; nothing to persist.
            let due = if is_hsm {
                None
            } else {
                lifecycle_transition(
                    state_found,
                    attributes.activation_date,
                    attributes.deactivation_date,
                )?
            };
            let state_found = due.unwrap_or(state_found);
            if effective_state.is_some_and(|state| state_found != state) {
                continue;
            }

            let is_destroyed =
                matches!(state_found, State::Destroyed | State::Destroyed_Compromised);
            if !(if is_destroyed {
                include_destroyed
            } else {
                include_online
            }) {
                continue;
            }

            // HSM key visibility (see `hsm_granted_uids` above), re-checked here so that a
            // store ignoring the candidate list cannot leak ungranted HSM keys.
            if is_hsm
                && find_options
                    .hsm_granted_uids
                    .as_ref()
                    .is_some_and(|granted| !granted.contains(&uid))
            {
                trace!("Locate: filtering out HSM key {uid} — user {user} has no grants");
                continue;
            }

            if skipped < offset {
                skipped += 1;
                continue;
            }

            if let Some(target) = due
                && let Err(e) = kms.database.update_state(&uid, target).await
            {
                warn!("Locate: failed to persist transition of object {uid} to {target}: {e}");
            }
            uids.push(UniqueIdentifier::TextString(uid));
            if uids.len() == effective_max {
                break;
            }
        }
    }
    // Each store caps its own result; with several stores (e.g. the database
    // and an HSM), the concatenation must still be capped.
    if uids.len() > effective_max {
        uids.truncate(effective_max);
    }
    trace!("UIDs count (post-truncate): {}", uids.len());
    // KMIP 2.1 §6.1.28: Located Items MAY be omitted when the count is unknown. It is
    // known when the stores returned every match and nothing was skipped by an offset.
    let located_items = (offset == 0 && store_complete)
        .then(|| i32::try_from(uids.len()))
        .transpose()?;
    let response = LocateResponse {
        located_items,
        unique_identifier: if uids.is_empty() { None } else { Some(uids) },
    };

    Ok(response)
}

/// Stored states an object can be in while its effective state is `wanted` (see the lazy
/// transitions in `retrieve_object_utils`): `None` queries every state.
fn stored_states_to_query(wanted: Option<State>) -> Vec<Option<State>> {
    match wanted {
        Some(State::Active) => vec![Some(State::PreActive), Some(State::Active)],
        Some(State::Deactivated) => vec![
            Some(State::PreActive),
            Some(State::Active),
            Some(State::Deactivated),
        ],
        other => vec![other],
    }
}

/// `true` when the `Locate` attributes carry no resolvable Covercrypt access policy, so the
/// result list is the plain attribute match.
#[cfg(feature = "non-fips")]
fn access_policy_is_invalid(vendor_id: &str, attributes: &Attributes) -> bool {
    access_policy_from_attributes(vendor_id, attributes).is_err()
}

/// FIPS builds have no Covercrypt access policy.
#[cfg(not(feature = "non-fips"))]
const fn access_policy_is_invalid(_vendor_id: &str, _attributes: &Attributes) -> bool {
    true
}

#[cfg(test)]
mod tests {
    use std::{
        collections::{BTreeSet, HashMap, HashSet},
        sync::{Arc, Mutex},
    };

    use async_trait::async_trait;
    use cosmian_kms_server_database::reexport::{
        cosmian_kmip::{
            kmip_0::kmip_types::State,
            kmip_2_1::{
                KmipOperation,
                kmip_attributes::Attributes,
                kmip_objects::{Object, ObjectType},
                kmip_operations::{Create, Destroy, Locate},
                kmip_types::{
                    CryptographicAlgorithm, ObjectGroupMember, StorageStatusMask, UniqueIdentifier,
                },
            },
        },
        cosmian_kms_interfaces::{
            AtomicOperation, DestroyedFilter, FindOptions, InterfaceError, InterfaceResult,
            ObjectWithMetadata, ObjectsStore,
        },
    };
    use time::OffsetDateTime;

    use super::locate;
    use crate::{
        config::HsmInstanceParams, core::kms::hsm_reload::HsmRuntime, error::KmsError,
        middlewares::UserId, result::KResult, routes::health::HsmProbes,
        tests::test_utils::test_kms,
    };

    fn unused<T>() -> InterfaceResult<T> {
        Err(InterfaceError::Default("not used by Locate".to_owned()))
    }

    /// An HSM-like store holding three keys. Like `HsmStore` for a non-admin, it honours `limit`
    /// and `hsm_granted_uids` and answers an ownership query with nothing; it records the
    /// options of the other queries.
    struct FakeHsmStore(Mutex<Vec<FindOptions>>);

    #[async_trait(?Send)]
    impl ObjectsStore for FakeHsmStore {
        async fn create(
            &self,
            _: Option<String>,
            _: &UserId,
            _: &Object,
            _: &Attributes,
            _: &HashSet<String>,
            _: &str,
        ) -> InterfaceResult<String> {
            unused()
        }

        async fn retrieve(&self, _: &str) -> InterfaceResult<Option<ObjectWithMetadata>> {
            unused()
        }

        async fn retrieve_tags(&self, _: &str) -> InterfaceResult<HashSet<String>> {
            unused()
        }

        async fn update_object(
            &self,
            _: &str,
            _: &Object,
            _: &Attributes,
            _: Option<&HashSet<String>>,
        ) -> InterfaceResult<()> {
            unused()
        }

        async fn update_state(&self, _: &str, _: State) -> InterfaceResult<()> {
            unused()
        }

        async fn delete(&self, _: &str) -> InterfaceResult<()> {
            unused()
        }

        async fn atomic(&self, _: &UserId, _: &[AtomicOperation]) -> InterfaceResult<Vec<String>> {
            unused()
        }

        async fn is_object_owned_by(&self, _: &str, _: &UserId) -> InterfaceResult<bool> {
            unused()
        }

        async fn list_uids_for_tags(
            &self,
            _: &HashSet<String>,
        ) -> InterfaceResult<HashSet<String>> {
            unused()
        }

        async fn find(
            &self,
            _: Option<&Attributes>,
            _: Option<State>,
            _: &UserId,
            _: bool,
            _: &str,
        ) -> InterfaceResult<Vec<(String, State, Attributes)>> {
            unused()
        }

        async fn find_with_options(
            &self,
            _: Option<&Attributes>,
            _: Option<State>,
            _: &UserId,
            user_must_be_owner: bool,
            _: &str,
            options: &FindOptions,
        ) -> InterfaceResult<Vec<(String, State, Attributes)>> {
            if user_must_be_owner {
                return Ok(Vec::new());
            }
            self.0
                .lock()
                .map_err(|e| InterfaceError::Default(e.to_string()))?
                .push(options.clone());
            Ok(["hsm::fake::0::a", "hsm::fake::0::b", "hsm::fake::0::c"]
                .into_iter()
                .filter(|uid| {
                    options
                        .hsm_granted_uids
                        .as_ref()
                        .is_none_or(|granted| granted.contains(*uid))
                })
                .take(options.limit.unwrap_or(usize::MAX))
                .map(|uid| (uid.to_owned(), State::Active, Attributes::default()))
                .collect())
        }

        async fn find_wrapped_by(
            &self,
            _: &str,
            _: &UserId,
        ) -> InterfaceResult<Vec<(String, State, Attributes)>> {
            unused()
        }

        async fn find_due_for_rotation(
            &self,
            _: OffsetDateTime,
        ) -> InterfaceResult<Vec<(String, String)>> {
            unused()
        }

        async fn find_by_rotate_name(
            &self,
            _: &str,
            _: Option<i32>,
            _: &UserId,
        ) -> InterfaceResult<Vec<(String, Attributes)>> {
            unused()
        }

        async fn find_all(
            &self,
            _: Option<&Attributes>,
            _: Option<State>,
            _: &str,
        ) -> InterfaceResult<Vec<(String, State, Attributes)>> {
            unused()
        }
    }

    /// A test KMS with the `hsm::fake` instance (administered by someone else) and its store.
    async fn kms_with_fake_hsm() -> KResult<(crate::core::KMS, Arc<FakeHsmStore>)> {
        let kms = Arc::into_inner(test_kms().await?)
            .ok_or_else(|| KmsError::Default("test KMS is shared".to_owned()))?;
        kms.set_hsm_runtime(HsmRuntime {
            instances: vec![HsmInstanceParams {
                model: "fake".to_owned(),
                admin: vec!["hsm-admin@example.com".to_owned()],
                slot_passwords: HashMap::new(),
                prefix: "hsm::fake".to_owned(),
            }],
            hsms: Vec::new(),
            probes: HsmProbes::default(),
        });
        let store = Arc::new(FakeHsmStore(Mutex::default()));
        kms.database
            .register_objects_store("hsm::fake", store.clone())
            .await;
        Ok((kms, store))
    }

    /// The inventory of a user who is not an HSM admin lists the HSM keys granted `Get` to them,
    /// not those granted only `Encrypt`.
    #[tokio::test]
    async fn non_hsm_admin_inventory_lists_readable_hsm_grants_only() -> KResult<()> {
        use crate::core::inventory::{CbomQuery, MAX_CBOM_PAGE, cbom};

        let (kms, _store) = kms_with_fake_hsm().await?;
        let user = UserId::from("inventory-hsm@example.com");
        for (uid, operation) in [
            ("hsm::fake::0::a", KmipOperation::Get),
            ("hsm::fake::0::b", KmipOperation::Encrypt),
        ] {
            kms.database
                .grant_operations(uid, &user, HashSet::from([operation]))
                .await?;
        }
        let document = cbom(
            &kms,
            &user,
            &CbomQuery {
                owner: None,
                tags: vec![],
                state: None,
                offset: 0,
                limit: MAX_CBOM_PAGE,
            },
        )
        .await?;
        let assets: Vec<_> = document["components"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|c| c["bom-ref"].as_str())
            .filter(|r| r.starts_with("asset-"))
            .collect();
        if assets != ["asset-hsm::fake::0::a"] {
            return Err(KmsError::Default(format!(
                "expected only the readable HSM key, got {assets:?}"
            )));
        }
        Ok(())
    }

    /// `find_in_hsm_stores_with_options` skips the database store: a database key granted to
    /// the user is found by `find_with_options`, not by the HSM-only find.
    #[tokio::test]
    async fn hsm_store_find_skips_the_database_store() -> KResult<()> {
        let (kms, _store) = kms_with_fake_hsm().await?;
        let user = UserId::from("hsm-find@example.com");
        let db_uid = kms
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
                &UserId::from("hsm-find-owner@example.com"),
            )
            .await?
            .unique_identifier
            .to_string();
        kms.database
            .grant_operations(&db_uid, &user, HashSet::from([KmipOperation::Get]))
            .await?;
        let options = FindOptions {
            hsm_granted_uids: Some(Arc::new(BTreeSet::from(["hsm::fake::0::a".to_owned()]))),
            ..FindOptions::default()
        };
        let uids = |rows: Vec<(String, State, Attributes)>| {
            let mut uids: Vec<_> = rows.into_iter().map(|(uid, _, _)| uid).collect();
            uids.sort();
            uids
        };
        let hsm_only = uids(
            kms.database
                .find_in_hsm_stores_with_options(None, None, &user, kms.vendor_id(), &options)
                .await?,
        );
        let all = uids(
            kms.database
                .find_with_options(None, None, &user, false, kms.vendor_id(), &options)
                .await?,
        );
        let mut expected_all = vec!["hsm::fake::0::a".to_owned(), db_uid];
        expected_all.sort();
        if hsm_only != ["hsm::fake::0::a"] || all != expected_all {
            return Err(KmsError::Default(format!(
                "HSM-only find {hsm_only:?}, full find {all:?}"
            )));
        }
        Ok(())
    }

    /// A user who is not an HSM admin sees only the HSM keys granted to them, and the store
    /// query is bounded by `offset + maximum` without under-filling the page.
    #[tokio::test]
    async fn non_hsm_admin_locate_pages_only_granted_hsm_keys() -> KResult<()> {
        let (kms, store) = kms_with_fake_hsm().await?;
        let user = UserId::from("locate-hsm@example.com");
        let granted = ["hsm::fake::0::b".to_owned(), "hsm::fake::0::c".to_owned()];
        for uid in &granted {
            kms.database
                .grant_operations(uid, &user, HashSet::from([KmipOperation::Get]))
                .await?;
        }

        let response = locate(
            &kms,
            Locate {
                offset_items: Some(1),
                maximum_items: Some(1),
                ..Locate::default()
            },
            None,
            &user,
        )
        .await?;
        if response.unique_identifier
            != Some(vec![UniqueIdentifier::TextString(
                "hsm::fake::0::c".to_owned(),
            )])
        {
            return Err(KmsError::Default(format!(
                "expected the second granted HSM key, got {:?}",
                response.unique_identifier
            )));
        }
        let seen = store
            .0
            .lock()
            .map_err(|e| KmsError::Default(e.to_string()))?
            .clone();
        let expected = FindOptions {
            limit: Some(2),
            destroyed: DestroyedFilter::Exclude,
            hsm_granted_uids: Some(Arc::new(BTreeSet::from(granted))),
            hsm_admin_prefixes: Arc::default(),
            date_ranges: Vec::new(),
        };
        if seen != [expected] {
            return Err(KmsError::Default(format!(
                "unexpected HSM store options: {seen:?}"
            )));
        }
        Ok(())
    }

    #[tokio::test]
    async fn paged_locate_omits_an_indeterminate_count() -> KResult<()> {
        let kms = test_kms().await?;
        let user = UserId::from("locate-page@example.com");

        for _ in 0..2 {
            kms.create(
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
        }

        let response = locate(
            &kms,
            Locate {
                maximum_items: Some(1),
                attributes: Attributes {
                    object_type: Some(ObjectType::SymmetricKey),
                    ..Attributes::default()
                },
                ..Locate::default()
            },
            None,
            &user,
        )
        .await?;

        if response.located_items.is_some() {
            return Err(KmsError::Default(
                "paged Locate returned a partial LocatedItems count".to_owned(),
            ));
        }
        if response.unique_identifier.as_ref().map_or(0, Vec::len) != 1 {
            return Err(KmsError::Default(
                "paged Locate did not return one result".to_owned(),
            ));
        }
        Ok(())
    }

    #[tokio::test]
    async fn paged_locate_counts_a_complete_result() -> KResult<()> {
        let kms = test_kms().await?;
        let user = UserId::from("locate-count@example.com");

        for _ in 0..2 {
            kms.create(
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
        }

        let page = |offset_items| Locate {
            maximum_items: Some(100),
            offset_items,
            attributes: Attributes {
                object_type: Some(ObjectType::SymmetricKey),
                ..Attributes::default()
            },
            ..Locate::default()
        };

        let response = locate(&kms, page(None), None, &user).await?;
        if response.located_items != Some(2)
            || response.unique_identifier.as_ref().map_or(0, Vec::len) != 2
        {
            return Err(KmsError::Default(format!(
                "complete Locate must count both keys: {response:?}"
            )));
        }

        // An offset hides part of the matches: the total is not known from the page.
        let response = locate(&kms, page(Some(1)), None, &user).await?;
        if response.located_items.is_some()
            || response.unique_identifier.as_ref().map_or(0, Vec::len) != 1
        {
            return Err(KmsError::Default(format!(
                "offset Locate must omit the count: {response:?}"
            )));
        }
        Ok(())
    }

    #[tokio::test]
    async fn locate_with_zero_maximum_items_returns_an_empty_destroyed_page() -> KResult<()> {
        let kms = test_kms().await?;
        let user = UserId::from("locate-zero-page@example.com");
        let destroyed = kms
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
        kms.destroy(
            Destroy {
                unique_identifier: Some(destroyed.unique_identifier),
                ..Destroy::default()
            },
            &user,
        )
        .await?;

        let response = locate(
            &kms,
            Locate {
                maximum_items: Some(0),
                storage_status_mask: Some(StorageStatusMask::DestroyedStorage),
                ..Locate::default()
            },
            None,
            &user,
        )
        .await?;
        if response.unique_identifier.is_some() {
            return Err(KmsError::Default(
                "Locate returned objects despite MaximumItems being zero".to_owned(),
            ));
        }
        Ok(())
    }

    #[tokio::test]
    async fn destroyed_only_locate_is_not_limited_before_status_filtering() -> KResult<()> {
        let kms = test_kms().await?;
        let user = UserId::from("locate-destroyed-page@example.com");
        let create = || Create {
            object_type: ObjectType::SymmetricKey,
            attributes: Attributes {
                cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
                cryptographic_length: Some(256),
                ..Attributes::default()
            },
            protection_storage_masks: None,
        };
        kms.create(create(), &user).await?;
        let destroyed = kms.create(create(), &user).await?;
        kms.destroy(
            Destroy {
                unique_identifier: Some(destroyed.unique_identifier.clone()),
                ..Destroy::default()
            },
            &user,
        )
        .await?;

        let response = locate(
            &kms,
            Locate {
                maximum_items: Some(1),
                storage_status_mask: Some(StorageStatusMask::DestroyedStorage),
                attributes: Attributes {
                    object_type: Some(ObjectType::SymmetricKey),
                    ..Attributes::default()
                },
                ..Locate::default()
            },
            None,
            &user,
        )
        .await?;
        if response.unique_identifier != Some(vec![destroyed.unique_identifier]) {
            return Err(KmsError::Default(
                "destroyed-only Locate was limited before status filtering".to_owned(),
            ));
        }
        Ok(())
    }
    #[tokio::test]
    async fn locate_rejects_unsupported_object_group_member() -> KResult<()> {
        let kms = test_kms().await?;
        let user = UserId::from("locate-status@example.com");
        let fresh = kms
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

        let group_member_result = locate(
            &kms,
            Locate {
                object_group_member: Some(ObjectGroupMember::Group_Member_Fresh),
                ..Locate::default()
            },
            None,
            &user,
        )
        .await;
        if !matches!(
            group_member_result,
            Err(KmsError::Kmip21Error(
                cosmian_kms_server_database::reexport::cosmian_kmip::kmip_0::kmip_types::ErrorReason::Feature_Not_Supported,
                _
            ))
        ) {
            return Err(KmsError::Default(
                "Locate accepted unsupported Object Group Member".to_owned(),
            ));
        }

        let archival_response = locate(
            &kms,
            Locate {
                storage_status_mask: Some(StorageStatusMask::ArchivalStorage),
                attributes: Attributes {
                    unique_identifier: Some(fresh.unique_identifier.clone()),
                    ..Attributes::default()
                },
                ..Locate::default()
            },
            None,
            &user,
        )
        .await?;
        if archival_response.unique_identifier.is_some() {
            return Err(KmsError::Default(
                "Locate treated online objects as archival storage".to_owned(),
            ));
        }

        kms.destroy(
            Destroy {
                unique_identifier: Some(fresh.unique_identifier.clone()),
                ..Destroy::default()
            },
            &user,
        )
        .await?;

        let destroyed_response = locate(
            &kms,
            Locate {
                storage_status_mask: Some(StorageStatusMask::DestroyedStorage),
                attributes: Attributes {
                    unique_identifier: Some(fresh.unique_identifier.clone()),
                    ..Attributes::default()
                },
                ..Locate::default()
            },
            None,
            &user,
        )
        .await?;
        if destroyed_response.unique_identifier != Some(vec![fresh.unique_identifier]) {
            return Err(KmsError::Default(
                "Locate did not include destroyed storage when requested".to_owned(),
            ));
        }
        Ok(())
    }

    #[tokio::test]
    async fn locate_filters_by_rotate_name_and_handles_uri_type() -> KResult<()> {
        use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::kmip_types::{
            RotateName, RotateNameType,
        };

        let kms = test_kms().await?;
        let user = UserId::from("locate-rotate-name@example.com");

        // 1. Empty database: Locate with RotateName returns an empty response payload.
        let empty = locate(
            &kms,
            Locate {
                attributes: Attributes {
                    rotate_name: Some(RotateName::text("fixture-rotate")),
                    ..Attributes::default()
                },
                ..Locate::default()
            },
            None,
            &user,
        )
        .await?;
        if empty.located_items != Some(0) || empty.unique_identifier.is_some() {
            return Err(KmsError::Default(format!(
                "expected empty LocateResponse, got: {empty:?}"
            )));
        }

        // 2. Create a keyset key ("fixture-rotate") and an unrelated standalone key.
        let keyset_uid = UniqueIdentifier::TextString("fixture-rotate".to_owned());
        kms.create(
            Create {
                object_type: ObjectType::SymmetricKey,
                attributes: Attributes {
                    unique_identifier: Some(keyset_uid.clone()),
                    rotate_name: Some(RotateName::text("fixture-rotate")),
                    cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
                    cryptographic_length: Some(256),
                    ..Attributes::default()
                },
                protection_storage_masks: None,
            },
            &user,
        )
        .await?;
        kms.create(
            Create {
                object_type: ObjectType::SymmetricKey,
                attributes: Attributes {
                    unique_identifier: Some(UniqueIdentifier::TextString("other-key".to_owned())),
                    cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
                    cryptographic_length: Some(256),
                    ..Attributes::default()
                },
                protection_storage_masks: None,
            },
            &user,
        )
        .await?;

        // 3. Locate by RotateName returns only the matching keyset object, not "other-key".
        let matched = locate(
            &kms,
            Locate {
                attributes: Attributes {
                    rotate_name: Some(RotateName::text("fixture-rotate")),
                    ..Attributes::default()
                },
                ..Locate::default()
            },
            None,
            &user,
        )
        .await?;
        if matched.located_items != Some(1) || matched.unique_identifier != Some(vec![keyset_uid]) {
            return Err(KmsError::Default(format!(
                "Locate returned wrong RotateName matches: {matched:?}"
            )));
        }

        // 4. Locate with RotateNameType::URI matches zero stored objects.
        let uri_search = locate(
            &kms,
            Locate {
                attributes: Attributes {
                    rotate_name: Some(RotateName::new("fixture-rotate", RotateNameType::URI)),
                    ..Attributes::default()
                },
                ..Locate::default()
            },
            None,
            &user,
        )
        .await?;
        if uri_search.located_items != Some(0) || uri_search.unique_identifier.is_some() {
            return Err(KmsError::Default(format!(
                "Locate with RotateNameType::URI should return 0 items, got: {uri_search:?}"
            )));
        }

        // 4b. KMIP 2.1 §6.1.28: a type-only filter (no Rotate Name Value) matches every object
        // with a rotate name of that type: the keyset key, not "other-key"; URI matches none.
        for (filter, expected) in [
            (
                RotateName::type_only(RotateNameType::UninterpretedTextString),
                Some(vec![UniqueIdentifier::TextString(
                    "fixture-rotate".to_owned(),
                )]),
            ),
            (RotateName::type_only(RotateNameType::URI), None),
        ] {
            let type_only = locate(
                &kms,
                Locate {
                    attributes: Attributes {
                        rotate_name: Some(filter.clone()),
                        ..Attributes::default()
                    },
                    ..Locate::default()
                },
                None,
                &user,
            )
            .await?;
            if type_only.unique_identifier != expected {
                return Err(KmsError::Default(format!(
                    "type-only Locate {filter:?} returned {type_only:?}, expected {expected:?}"
                )));
            }
        }

        // 5. Write paths (including CreateKeyPair with mismatched UID, DeriveKey, CreateSplitKey)
        // reject RotateNameType::URI with Feature_Not_Supported before UID or crypto checks.
        let kp_err = kms
            .create_key_pair(
                cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::kmip_operations::CreateKeyPair {
                    private_key_attributes: Some(Attributes {
                        unique_identifier: Some(UniqueIdentifier::TextString("kp-1".to_owned())),
                        rotate_name: Some(RotateName::new("urn:example:kp", RotateNameType::URI)),
                        cryptographic_algorithm: Some(CryptographicAlgorithm::RSA),
                        cryptographic_length: Some(2048),
                        ..Attributes::default()
                    }),
                    ..Default::default()
                },
                &user,
            )
            .await;
        if !matches!(
            kp_err,
            Err(KmsError::Kmip21Error(
                cosmian_kms_server_database::reexport::cosmian_kmip::kmip_0::kmip_types::ErrorReason::Feature_Not_Supported,
                _
            ))
        ) {
            return Err(KmsError::Default(format!(
                "CreateKeyPair with RotateNameType::URI expected Feature_Not_Supported, got: {kp_err:?}"
            )));
        }

        let split_err = crate::core::operations::create_split_key::create_split_key(
            &kms,
            cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::kmip_operations::CreateSplitKey {
                object_type: ObjectType::SplitKey,
                unique_identifier: None,
                split_key_parts: 2,
                split_key_threshold: 2,
                split_key_method: cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::kmip_types::SplitKeyMethod::XOR,
                prime_field_size: None,
                protection_storage_masks: None,
                attributes: Some(Attributes {
                    rotate_name: Some(RotateName::new("urn:example:split", RotateNameType::URI)),
                    cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
                    cryptographic_length: Some(128),
                    ..Attributes::default()
                }),
            },
            &user,
        )
        .await;
        if !matches!(
            split_err,
            Err(KmsError::Kmip21Error(
                cosmian_kms_server_database::reexport::cosmian_kmip::kmip_0::kmip_types::ErrorReason::Feature_Not_Supported,
                _
            ))
        ) {
            return Err(KmsError::Default(format!(
                "CreateSplitKey with RotateNameType::URI expected Feature_Not_Supported, got: {split_err:?}"
            )));
        }

        Ok(())
    }
}
