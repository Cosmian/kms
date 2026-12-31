use std::{
    collections::{BTreeSet, HashSet},
    sync::Arc,
};

use async_trait::async_trait;
use cosmian_kmip::{
    kmip_0::kmip_types::State,
    kmip_2_1::{
        kmip_attributes::Attributes, kmip_objects::Object, kmip_operations::LocateDateRange,
    },
};
use cosmian_logger::warn;
use time::OffsetDateTime;

use crate::{InterfaceError, InterfaceResult, ObjectRevision, ObjectWithMetadata, UserId};

/// Maximum number of AES-GCM invocations with a random IV under one key (NIST SP 800-38D §8.3).
pub const GCM_MAX_INVOCATIONS: u64 = 1 << 32;

/// An atomic operation on the objects database
pub enum AtomicOperation {
    /// Create (uid, owner, object, attributes, tags, domain) - the state will be active.
    /// `domain` is the OPA domain stamped on the new row (`""` = none), so domain-scoped
    /// authorization rules also match objects created in a batch.
    Create((String, UserId, Object, Attributes, HashSet<String>, String)),
    /// Upsert (uid, object, attributes, tags, state, domain) - the state is updated.
    /// `domain` is stamped only when the upsert inserts a new row; an existing object keeps
    /// its stored domain, so an upsert can never move an object to another domain.
    Upsert(
        (
            String,
            Object,
            Attributes,
            Option<HashSet<String>>,
            State,
            String,
        ),
    ),
    /// Update the object (uid, object, attributes, tags) - the state will be not be updated
    UpdateObject((String, Object, Attributes, Option<HashSet<String>>)),
    /// Replace an object's content only if the caller owns it, it is not destroyed and its
    /// version still equals `expected_version` (the value read in
    /// `ObjectWithMetadata::version`), preserving its state. Any mismatch fails the whole batch
    /// with `InterfaceError::Conflict`; a success increments the version.
    CompareAndSwapObject {
        uid: String,
        expected_version: u64,
        object: Box<Object>,
        attributes: Attributes,
        tags: Option<HashSet<String>>,
    },
    /// Same as `UpdateObject` (uid, object, attributes, tags, `expected_version`), but applied only
    /// if the stored object's version still equals `expected_version` (the value read in
    /// `ObjectWithMetadata::version`). A mismatch fails the whole batch with `InterfaceError::Conflict`.
    /// Every successful write to an object increments its version.
    UpdateObjectIfVersion((String, Object, Attributes, Option<HashSet<String>>, u64)),
    /// Update the state (uid, state)
    UpdateState((String, State)),
    /// Replace the lifecycle state the store has observed (backward transition, e.g. KMIP batch
    /// UNDO), like `ObjectsStore::update_state_allow_downgrade` but inside the batch. Place it
    /// before the operations that write the object's payload.
    ResetState((String, State)),
    /// Delete (uid)
    Delete(String),
}

impl AtomicOperation {
    #[must_use]
    pub fn get_object_uid(&self) -> &str {
        match self {
            Self::Create((uid, _, _, _, _, _))
            | Self::Upsert((uid, _, _, _, _, _))
            | Self::UpdateObject((uid, _, _, _))
            | Self::UpdateObjectIfVersion((uid, _, _, _, _))
            | Self::UpdateState((uid, _))
            | Self::ResetState((uid, _))
            | Self::Delete(uid)
            | Self::CompareAndSwapObject { uid, .. } => uid,
        }
    }

    /// Return the owner of a `Create` operation, or `None` for other variants.
    #[must_use]
    pub const fn get_owner(&self) -> Option<&UserId> {
        if let Self::Create((_, owner, _, _, _, _)) = self {
            Some(owner)
        } else {
            None
        }
    }
}

/// Controls which destroyed objects a listing query returns when it does not
/// request an explicit lifecycle state.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum DestroyedFilter {
    /// Include both live and destroyed objects.
    #[default]
    Include,
    /// Exclude `Destroyed` and `Destroyed_Compromised` objects.
    Exclude,
    /// Return only `Destroyed` and `Destroyed_Compromised` objects.
    Only,
}

/// Controls how many rows a listing query (`find_with_options` /
/// `find_all_with_options`) returns, so that stores able to do so filter and
/// cap the result in the database rather than after fetching every match.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FindOptions {
    /// Maximum number of rows returned by one store. `None` means unbounded.
    pub limit: Option<usize>,
    /// How to filter destroyed objects when no exact state is requested.
    pub destroyed: DestroyedFilter,
    /// HSM uids the caller holds grants on, for a caller who is not an HSM administrator.
    ///
    /// HSMs record no per-user permissions: when set, an HSM store looks up only these keys,
    /// in this order, instead of enumerating the device, so `limit` bounds the work and every
    /// returned row is visible to the caller. Stores that filter by user in their own query
    /// ignore it.
    pub hsm_granted_uids: Option<Arc<BTreeSet<String>>>,
    /// Routing prefixes of the HSM instances the caller administers. Only read with
    /// `hsm_granted_uids`: the store of such an instance lists all its keys instead of the granted
    /// ones, because an administrator of one HSM instance holds no right on another.
    pub hsm_admin_prefixes: Arc<BTreeSet<String>>,
    /// Inclusive Date-attribute ranges (KMIP 2.1 §6.1.28) that every returned row must satisfy;
    /// stores evaluate them together with the attribute filter. `apply()` does not use them.
    pub date_ranges: Vec<LocateDateRange>,
}

impl FindOptions {
    /// Apply these options to rows already fetched, for stores that cannot push
    /// them into their own query. `requested_state` overrides `destroyed`. With a `limit`,
    /// the newest rows (by Initial Date, then UID) are kept.
    pub fn apply(
        &self,
        requested_state: Option<State>,
        rows: &mut Vec<(String, State, Attributes)>,
    ) {
        if requested_state.is_none() {
            match self.destroyed {
                DestroyedFilter::Include => {}
                DestroyedFilter::Exclude => rows.retain(|(_, state, _)| {
                    !matches!(state, State::Destroyed | State::Destroyed_Compromised)
                }),
                DestroyedFilter::Only => rows.retain(|(_, state, _)| {
                    matches!(state, State::Destroyed | State::Destroyed_Compromised)
                }),
            }
        }
        if let Some(limit) = self.limit {
            // Keep the newest rows, as the SQL stores do (KMIP 2.1 §6.1.28 Locate order): the
            // fetched rows come in no particular order, and Locate pages on top of this limit.
            rows.sort_by(|a, b| {
                b.2.initial_date
                    .cmp(&a.2.initial_date)
                    .then_with(|| a.0.cmp(&b.0))
            });
            rows.truncate(limit);
        }
    }
}

/// One group of the key inventory exported as the `kms.keys.active.count` metric.
///
/// Values are the KMIP names as stored by the backend (`"SymmetricKey"`, `"AES"`,
/// `"Active"`, …). `None` means the attribute is absent on the stored key, or the
/// backend cannot know it (an HSM does not expose the KMIP state or key length).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct KeyInventoryBucket {
    /// KMIP `ObjectType`.
    pub object_type: String,
    /// KMIP `CryptographicAlgorithm`.
    pub algorithm: Option<String>,
    /// KMIP `CryptographicLength`, in bits.
    pub key_length: Option<i32>,
    /// KMIP `State`.
    pub state: Option<String>,
}

/// Trait that must implement all object stores (DBs, HSMs, etc.) that store objects
#[async_trait(?Send)]
pub trait ObjectsStore {
    /// Create the given Object in the database.
    ///
    /// A new UUID will be created if none is supplier.
    /// This method will fail if a `uid` is supplied
    /// and an object with the same id already exists
    async fn create(
        &self,
        uid: Option<String>,
        owner: &UserId,
        object: &Object,
        attributes: &Attributes,
        tags: &HashSet<String>,
        domain: &str,
    ) -> InterfaceResult<String>;

    /// Retrieve an object from the database.
    async fn retrieve(&self, uid: &str) -> InterfaceResult<Option<ObjectWithMetadata>>;

    /// Retrieve the tags of the object with the given `uid`
    async fn retrieve_tags(&self, uid: &str) -> InterfaceResult<HashSet<String>>;

    /// Retrieve only the state and attributes of an object for lightweight cache validation.
    ///
    /// Default implementation falls back to `retrieve(uid)` and extracts `(state, attributes)`.
    async fn retrieve_state(&self, uid: &str) -> InterfaceResult<Option<(State, Attributes)>> {
        Ok(self
            .retrieve(uid)
            .await?
            .map(|owm| (owm.state(), owm.attributes().clone())))
    }

    /// [`Self::retrieve_state`] plus the content marker of the stored row, read in the same probe:
    /// the object cache compares it with the cached object's [`ObjectWithMetadata::revision`] to
    /// catch a content change that keeps the state.
    ///
    /// The default returns no revision: a store that does not override it (Redis-with-Findex, HSM
    /// stores) keeps the state-and-attributes revalidation only, so content another node replaces
    /// without changing the state stays cached until it is evicted.
    async fn retrieve_state_with_revision(
        &self,
        uid: &str,
    ) -> InterfaceResult<Option<(State, Attributes, Option<ObjectRevision>)>> {
        Ok(self
            .retrieve_state(uid)
            .await?
            .map(|(state, attributes)| (state, attributes, None)))
    }

    /// Update an object in the database.
    ///
    /// If tags is `None`, the tags will not be updated.
    async fn update_object(
        &self,
        uid: &str,
        object: &Object,
        attributes: &Attributes,
        tags: Option<&HashSet<String>>,
    ) -> InterfaceResult<()>;

    /// Update the state of an object in the database.
    async fn update_state(&self, uid: &str, state: State) -> InterfaceResult<()>;

    /// Replace the lifecycle state this store has observed (backward transition, e.g. KMIP
    /// batch UNDO). On replicated PostgreSQL, higher transitions made concurrently in another
    /// region and not yet received still win. Default implementation delegates to
    /// `update_state`.
    async fn update_state_allow_downgrade(&self, uid: &str, state: State) -> InterfaceResult<()> {
        self.update_state(uid, state).await
    }

    /// Delete an object from the database.
    async fn delete(&self, uid: &str) -> InterfaceResult<()>;

    /// Perform an atomic set of operation on the database
    /// (typically in a transaction)
    ///
    /// # Returns
    /// The list objects uid that operations were performed on
    async fn atomic(
        &self,
        user: &UserId,
        operations: &[AtomicOperation],
    ) -> InterfaceResult<Vec<String>>;

    /// Test if an object identified by its `uid` is currently owned by `owner`
    async fn is_object_owned_by(&self, uid: &str, owner: &UserId) -> InterfaceResult<bool>;

    /// List the `uid` of all the objects that have the given `tags`
    async fn list_uids_for_tags(&self, tags: &HashSet<String>) -> InterfaceResult<HashSet<String>>;

    /// Return uid, state and attributes of the object identified by its owner,
    /// and possibly by its attributes and/or its `state`
    async fn find(
        &self,
        researched_attributes: Option<&Attributes>,
        state: Option<State>,
        user: &UserId,
        user_must_be_owner: bool,
        vendor_id: &str,
    ) -> InterfaceResult<Vec<(String, State, Attributes)>>;

    /// Same as [`Self::find`], restricted by `options`.
    ///
    /// The default implementation applies `options` after [`Self::find`] has
    /// returned every match; SQL stores override it to filter and limit in the
    /// query itself. It cannot evaluate `options.date_ranges` and returns no row
    /// when any is set.
    async fn find_with_options(
        &self,
        researched_attributes: Option<&Attributes>,
        state: Option<State>,
        user: &UserId,
        user_must_be_owner: bool,
        vendor_id: &str,
        options: &FindOptions,
    ) -> InterfaceResult<Vec<(String, State, Attributes)>> {
        // `apply()` cannot filter on dates: answering anyway would return rows outside the range
        if !options.date_ranges.is_empty() {
            return Ok(Vec::new());
        }
        let mut rows = self
            .find(
                researched_attributes,
                state,
                user,
                user_must_be_owner,
                vendor_id,
            )
            .await?;
        options.apply(state, &mut rows);
        Ok(rows)
    }

    /// Return (uid, state, attributes) for every object whose
    /// `key_wrapping_data.encryption_key_information.unique_identifier` equals
    /// `wrapping_key_uid`. Used by key rotation to re-wrap all objects protected by
    /// the rotated key.
    ///
    /// SQL backends should implement an efficient JSON-path query.
    /// HSM backends should return an empty list (HSM keys are non-extractable and
    /// are never wrapped in KMIP format).
    async fn find_wrapped_by(
        &self,
        _wrapping_key_uid: &str,
        _user: &UserId,
    ) -> InterfaceResult<Vec<(String, State, Attributes)>>;

    /// Return the UID of every object wrapped by `wrapping_key_uid`, whoever owns it. Used at
    /// startup to bind the objects wrapped by the server key encryption key to their row.
    ///
    /// HSM backends return an empty list: HSM keys are never wrapped in KMIP format.
    async fn find_all_wrapped_by(&self, _wrapping_key_uid: &str) -> InterfaceResult<Vec<String>> {
        Ok(vec![])
    }

    /// Return UIDs of all Active objects that have a `rotate_interval > 0` and whose
    /// next rotation instant is ≤ `now`.
    ///
    /// The next rotation instant is computed as:
    /// - `rotate_date + rotate_interval`  (if `rotate_date` is set), or
    /// - `initial_date + rotate_interval` (if `rotate_date` is None)
    ///
    /// Each entry is `(uid, owner)` so the auto-rotation scheduler can issue a
    /// Re-Key on behalf of the correct owner without an additional DB round-trip.
    ///
    /// Backends that do not support date-driven rotation should return an empty list.
    async fn find_due_for_rotation(
        &self,
        _now: OffsetDateTime,
    ) -> InterfaceResult<Vec<(String, String)>>;

    /// Find objects by their `x-rotate-name` vendor attribute.
    ///
    /// Optionally filter by:
    /// - `generation`: match `x-rotate-generation` exactly
    /// - `latest`: match `x-rotate-latest` flag
    /// - `owner`: match the object owner
    ///
    /// Returns a list of `(uid, attributes)` pairs.
    async fn find_by_rotate_name(
        &self,
        _name: &str,
        _generation: Option<i32>,
        _owner: &UserId,
    ) -> InterfaceResult<Vec<(String, Attributes)>>;

    /// Set the human-readable label on a key object.
    ///
    /// For HSM backends this writes `CKA_LABEL` via `C_SetAttributeValue`.
    /// The SQL backends ignore this call (labels are carried in the KMIP `Name` attribute
    /// and managed separately). Default: no-op.
    async fn set_key_label(&self, _uid: &str, _label: &str) -> InterfaceResult<()> {
        Ok(())
    }

    /// Read a server-internal parameter without inserting or changing it.
    ///
    /// Returns `None` when absent. Encrypted stores decrypt the value before returning it.
    ///
    /// # Errors
    /// Fails on database or decryption errors, or when the store does not support parameters.
    async fn get_parameter(&self, _name: &'static str) -> InterfaceResult<Option<String>> {
        Err(crate::InterfaceError::NotSupported(
            "server parameters are not supported by this object store".to_owned(),
        ))
    }

    /// Return the server-internal parameter `name`, storing `value` first if it is absent.
    ///
    /// The insert is atomic: concurrent callers, including other server replicas sharing the
    /// database, all get the first stored value. Parameters are not KMIP objects, so no client
    /// operation can read or write them. Stores that encrypt their data at rest (Redis-findex)
    /// encrypt parameters too. Stores without a parameters table do not support it.
    async fn get_or_insert_parameter(
        &self,
        _name: &'static str,
        _value: &str,
    ) -> InterfaceResult<String> {
        Err(crate::InterfaceError::NotSupported(
            "server parameters are not supported by this object store".to_owned(),
        ))
    }

    /// Store or replace the server-internal parameter `name`. Encrypted stores encrypt it.
    async fn set_parameter(&self, _name: &'static str, _value: &str) -> InterfaceResult<()> {
        Err(crate::InterfaceError::NotSupported(
            "server parameters are not supported by this object store".to_owned(),
        ))
    }

    /// Persist the KMS auto-rotation schedule of an HSM key identified by `uid` in its label.
    ///
    /// `interval_days == 0` disables automatic rotation; otherwise the interval starts today.
    /// SQL backends ignore this call. Default: no-op.
    async fn set_key_rotation_schedule(
        &self,
        _uid: &str,
        _interval_days: u32,
    ) -> InterfaceResult<()> {
        Ok(())
    }

    /// Store the Activation / Deactivation Date of an HSM key identified by `uid` in
    /// `CKA_START_DATE` / `CKA_END_DATE`. Only the `Some` dates are written.
    ///
    /// The conversion to a whole UTC day never activates early nor deactivates late.
    /// SQL backends ignore this call. Default: no-op.
    async fn set_key_validity_dates(
        &self,
        _uid: &str,
        _activation: Option<OffsetDateTime>,
        _deactivation: Option<OffsetDateTime>,
    ) -> InterfaceResult<()> {
        Ok(())
    }

    /// Whether the backend storing `uid` can persist validity dates on its own
    /// (an HSM able to store `CKA_START_DATE`/`CKA_END_DATE`). Default: `false`.
    fn supports_key_validity_dates(&self) -> bool {
        false
    }

    /// Count all objects that are **not** in a terminal (destroyed) state.
    ///
    /// # Purpose — metrics only
    ///
    /// This method is called exclusively by the OTEL metrics layer to feed the
    /// `kms.objects.total` gauge. It deliberately skips all user/permission
    /// filters so the result reflects the true server-wide object inventory,
    /// not just the subset visible to a particular caller.
    ///
    /// **Never expose the result to client requests** — it bypasses access control.
    ///
    /// # Why a default of `Ok(0)`?
    ///
    /// Adding a required method to this trait would force every backend
    /// (SQL, Redis, HSM stubs) to implement it in the same commit. The default
    /// lets backends compile immediately; each one should replace it with a
    /// real implementation when ready.
    async fn count_all_non_destroyed(&self) -> InterfaceResult<u64> {
        warn!(
            "count_all_non_destroyed not implemented for this ObjectsStore backend — \
             kms.objects.total will read 0 until a real implementation is provided"
        );
        Ok(0)
    }

    /// Returns the count of non-destroyed key objects (`SymmetricKey`, `PrivateKey`,
    /// `PublicKey`, `SplitKey`) across this store.
    ///
    /// "Non-destroyed" means state ∉ {`Destroyed`, `Destroyed_Compromised`}.
    /// This covers `PreActive`, `Active`, `Deactivated`, and `Compromised` keys —
    /// all states in which the key material is still present.
    ///
    /// Backends should override this with a real implementation.  The default
    /// logs a warning and returns 0 so that the gauge shows a valid lower-bound
    /// until a proper implementation is provided.
    async fn count_non_destroyed_keys(&self) -> InterfaceResult<u64> {
        warn!(
            "count_non_destroyed_keys not implemented for this ObjectsStore backend — \
             kms.keys.active.count will read 0 until a real implementation is provided"
        );
        Ok(0)
    }

    /// Returns the non-destroyed key objects of this store grouped by object
    /// type, algorithm, key length and state (same population as
    /// [`Self::count_non_destroyed_keys`]).
    ///
    /// Like the other counting methods it bypasses access control and feeds
    /// metrics only — never expose it to client requests.
    async fn key_inventory(&self) -> InterfaceResult<Vec<(KeyInventoryBucket, u64)>> {
        warn!(
            "key_inventory not implemented for this ObjectsStore backend — \
             kms.keys.active.count will not include its keys"
        );
        Ok(vec![])
    }

    /// Returns the `DeactivationDate` of every `PreActive` or `Active` key object
    /// of this store that has one. Feeds the `kms.keys.expiring_soon.count` metric.
    ///
    /// Bypasses access control — never expose the result to client requests.
    async fn key_deactivation_dates(&self) -> InterfaceResult<Vec<OffsetDateTime>> {
        warn!(
            "key_deactivation_dates not implemented for this ObjectsStore backend — \
             kms.keys.expiring_soon.count will not include its keys"
        );
        Ok(vec![])
    }

    /// Perform an authoritative reconciliation of any cached object-count
    /// counters maintained by this store.
    ///
    /// For in-memory counters (e.g. Redis `INCRBY` counters) this should
    /// recompute the true count from the authoritative data source and overwrite
    /// the cached value.  For SQL backends this is a no-op because every COUNT(*)
    /// query is already authoritative.
    ///
    /// Called by the slow-path cron loop (every 5 minutes) to prevent counter
    /// drift from accumulating due to partial failures.
    async fn reconcile_counts(&self) -> InterfaceResult<()> {
        Ok(())
    }

    /// Reserve `invocations` invocations of AES-GCM (or GMAC) with a random IV under the key `uid`
    /// against the cap [`GCM_MAX_INVOCATIONS`] (NIST SP 800-38D §8.3).
    ///
    /// Returns the new total, or `None` when the reservation would exceed the cap, in which case
    /// nothing is reserved. An `invocations` of 0 returns the current total.
    ///
    /// The count is kept apart from the object, so reserving never changes its version. The
    /// default grants every reservation: a store that keeps no count leaves the cap to the module
    /// holding the key (an HSM, under its Security Policy) or is not used in a FIPS build.
    async fn reserve_gcm_invocations(
        &self,
        _uid: &str,
        invocations: u64,
    ) -> InterfaceResult<Option<u64>> {
        Ok(Some(invocations))
    }

    /// Forget the AES-GCM invocation count of the key `uid` (the key is destroyed).
    async fn delete_gcm_invocations(&self, _uid: &str) -> InterfaceResult<()> {
        Ok(())
    }

    /// Reserve, atomically and forever, the NIST800-108-C derivation of `counter` with the label
    /// of SHA-256 hex digest `label_digest` and `length_bits` from the master key generation
    /// `master_uid` (of keyset `keyset_base`).
    ///
    /// Returns `true` when this call reserved the tuple, `false` when it was already reserved.
    /// A reservation is never released, not even when the derived key is destroyed or removed:
    /// the HSM would derive the same key material again. The default fails closed: a store that
    /// keeps no reservations cannot vouch for uniqueness.
    async fn reserve_derivation(
        &self,
        _master_uid: &str,
        _keyset_base: &str,
        _label_digest: &str,
        _length_bits: u32,
        _counter: u32,
    ) -> InterfaceResult<bool> {
        Err(InterfaceError::NotSupported(
            "this store keeps no key derivation reservations".to_owned(),
        ))
    }

    /// The highest counter reserved by [`Self::reserve_derivation`] for the label digest and the
    /// length on any generation of the master keyset `keyset_base`, if any.
    async fn max_derivation_counter(
        &self,
        _keyset_base: &str,
        _label_digest: &str,
        _length_bits: u32,
    ) -> InterfaceResult<Option<u32>> {
        Err(InterfaceError::NotSupported(
            "this store keeps no key derivation reservations".to_owned(),
        ))
    }

    /// Return uid, state and attributes of ALL objects (bypasses all user filtering).
    ///
    /// This method is **only** called from the Administrator Locate path.
    /// Callers are responsible for ensuring the requesting user is an Administrator
    /// before invoking this method.
    async fn find_all(
        &self,
        researched_attributes: Option<&Attributes>,
        state: Option<State>,
        vendor_id: &str,
    ) -> InterfaceResult<Vec<(String, State, Attributes)>>;

    /// Same as [`Self::find_all`], restricted by `options`.
    ///
    /// The default implementation applies `options` after [`Self::find_all`]
    /// has returned every match; SQL stores override it to filter and limit in
    /// the query itself. It cannot evaluate `options.date_ranges` and returns no
    /// row when any is set.
    async fn find_all_with_options(
        &self,
        researched_attributes: Option<&Attributes>,
        state: Option<State>,
        vendor_id: &str,
        options: &FindOptions,
    ) -> InterfaceResult<Vec<(String, State, Attributes)>> {
        if !options.date_ranges.is_empty() {
            return Ok(Vec::new());
        }
        let mut rows = self
            .find_all(researched_attributes, state, vendor_id)
            .await?;
        options.apply(state, &mut rows);
        Ok(rows)
    }

    /// Find a certificate by its X.509 serial number and issuer UID.
    ///
    /// Returns `Some((uid, state))` for the first certificate whose DER-encoded
    /// serial number (converted to uppercase hex) matches `serial_hex` **and** whose
    /// `CertificateLink` points to `issuer_certificate_uid`.
    ///
    /// Returns `None` if no matching certificate exists.
    ///
    /// # Arguments
    /// * `issuer_certificate_uid` — UID of the CA certificate object in the KMS.
    /// * `serial_hex` — Uppercase (or lowercase) hex serial number extracted from
    ///   the OCSP `CertId` (e.g. `"0A1B2C3D"`). Must NOT have a `0x` prefix.
    /// * `vendor_id` — Vendor ID for attribute filtering.
    ///
    /// # Default implementation
    /// The default traverses all certificate objects linked to the issuer via
    /// `find_all` and compares serial numbers in-process.  SQL backends should
    /// override this with an indexed query for performance.
    ///
    /// # OCSP mapping
    /// - `State::Active | State::PreActive` → OCSP `good`
    /// - `State::Compromised | State::DestroyedCompromised` → OCSP `revoked / keyCompromise`
    /// - `State::Deactivated | State::Destroyed` → OCSP `revoked / cessationOfOperation`
    /// - Not found → OCSP `unknown`
    async fn find_certificate_by_serial(
        &self,
        issuer_certificate_uid: &str,
        serial_hex: &str,
        vendor_id: &str,
    ) -> InterfaceResult<Option<(String, State)>> {
        use cosmian_kmip::kmip_2_1::{
            kmip_attributes::Attributes,
            kmip_objects::ObjectType,
            kmip_types::{LinkType, LinkedObjectIdentifier},
        };

        // Build a search filter: certificate objects linked to the given issuer.
        let mut search_attrs = Attributes {
            object_type: Some(ObjectType::Certificate),
            ..Attributes::default()
        };
        search_attrs.link = Some(vec![cosmian_kmip::kmip_2_1::kmip_types::Link {
            link_type: LinkType::CertificateLink,
            linked_object_identifier: LinkedObjectIdentifier::TextString(
                issuer_certificate_uid.to_owned(),
            ),
        }]);

        // Search across all states — OCSP must distinguish good/revoked/unknown.
        for state in [
            State::Active,
            State::PreActive,
            State::Compromised,
            State::Deactivated,
            State::Destroyed,
            State::Destroyed_Compromised,
        ] {
            let candidates = self
                .find_all(Some(&search_attrs), Some(state), vendor_id)
                .await?;

            for (uid, obj_state, _attrs) in candidates {
                // Retrieve the full object to access DER bytes.
                if let Some(owm) = self.retrieve(&uid).await? {
                    let serial = extract_serial_hex_from_object(owm.object());
                    if let Some(s) = serial
                        && s.eq_ignore_ascii_case(serial_hex)
                    {
                        return Ok(Some((uid, obj_state)));
                    }
                }
            }
        }

        Ok(None)
    }
}

/// Extract the X.509 serial number from a KMS `Object` (`None` if not a certificate or not valid DER).
///
/// Returns the serial exactly as OpenSSL's `BN_bn2hex` prints it (uppercase hex), so it matches
/// the OCSP layer's serial tags and the `SYSTEM_TAG_CERTIFICATE_SERIAL_PREFIX` system tags.
#[must_use]
pub fn extract_serial_hex_from_object(object: &Object) -> Option<String> {
    use cosmian_kmip::kmip_2_1::kmip_objects::Object;

    let cert_bytes = match object {
        Object::Certificate(c) => &c.certificate_value,
        _ => return None,
    };

    // Parse with openssl.
    let x509 = openssl::x509::X509::from_der(cert_bytes).ok()?;
    let serial = x509.serial_number();
    let bn = serial.to_bn().ok()?;
    Some(bn.to_hex_str().ok()?.to_ascii_uppercase())
}

#[cfg(test)]
mod tests {
    use time::macros::datetime;

    use super::*;

    fn row(uid: &str, initial_date: OffsetDateTime) -> (String, State, Attributes) {
        let attributes = Attributes {
            initial_date: Some(initial_date),
            ..Attributes::default()
        };
        (uid.to_owned(), State::Active, attributes)
    }

    #[test]
    fn apply_limit_keeps_the_newest_rows() {
        let options = FindOptions {
            limit: Some(2),
            ..FindOptions::default()
        };
        let mut rows = vec![
            row("old", datetime!(2026-01-01 0:00 UTC)),
            row("new-b", datetime!(2026-03-01 0:00 UTC)),
            row("mid", datetime!(2026-02-01 0:00 UTC)),
            row("new-a", datetime!(2026-03-01 0:00 UTC)),
        ];
        options.apply(None, &mut rows);
        let uids: Vec<&str> = rows.iter().map(|(uid, ..)| uid.as_str()).collect();
        assert_eq!(uids, ["new-a", "new-b"]);
    }
}
