use std::{
    collections::{HashMap, HashSet},
    future::Future,
    sync::{Arc, MutexGuard, PoisonError},
    time::Instant,
};

use cosmian_kmip::{
    kmip_0::kmip_types::{ErrorReason, State},
    kmip_2_1::{kmip_attributes::Attributes, kmip_objects::Object, kmip_types::RotateName},
};
use cosmian_kms_interfaces::{
    AtomicOperation, FindOptions, GCM_MAX_INVOCATIONS, ObjectHandle, ObjectWithMetadata,
    ObjectsStore, UserId,
};
use cosmian_logger::warn;
use time::OffsetDateTime;

use crate::{
    Database,
    error::{DbError, DbResult},
};

/// Object unique identifiers that can never be assigned to a user-created object.
///
/// `"*"` is the internal sentinel under which the global `Create` right is stored
/// (see `KMS::grant_access`).
const RESERVED_UIDS: &[&str] = &["*"];

/// AES-GCM invocations a node reserves in the store at once: one store write per block instead of
/// one per encryption. The unused rest of a block is lost when the node stops, which only ever
/// over-counts (at most `GCM_LEASE_BLOCK - 1` per key and node run), never lets an IV be reused.
const GCM_LEASE_BLOCK: u64 = 4096;

/// The object stores a find runs on.
enum FindScope {
    /// Every store, the ownership requirement applying to each.
    AllStores { user_must_be_owner: bool },
    /// The HSM stores only, without ownership.
    HsmStores,
}

/// Reject `uid` if it is a reserved identifier (see [`RESERVED_UIDS`]).
fn reject_reserved_uid(uid: &str) -> DbResult<()> {
    if RESERVED_UIDS.contains(&uid) {
        return Err(DbError::InvalidRequest(format!(
            "'{uid}' is a reserved identifier and cannot be used as an object unique identifier"
        )));
    }
    Ok(())
}

/// Struct representing the database and providing methods to manipulate objects within it.
///
/// The `Database` struct provides various methods to register, unregister, retrieve, create, update,
/// and delete objects in the database. It also supports operations like migration, atomic transactions,
/// and cache management for unwrapped objects.
///
/// # Methods
///
/// - `register_objects_store`: Registers an `ObjectsStore` for objects with a specific prefix.
/// - `unregister_object_store`: Unregister the default objects store or a store for a given prefix.
/// - `get_object_store`: Retrieves the appropriate object store based on the prefix of the `uid`.
/// - `filename`: Returns the filename of the database or `None` if not supported.
/// - `create`: Creates a new object in the database.
/// - `retrieve_objects`: Retrieves objects from the database based on `uid` or tags.
/// - `retrieve_object`: Retrieves a single object from the database.
/// - `retrieve_tags`: Retrieves the tags of an object with the given `uid`.
/// - `update_object`: Updates the specified object in the database.
/// - `update_state`: Updates the state of an object in the database.
/// - `atomic`: Performs an atomic set of operations on the database.
/// - `get_unwrapped`: Unwraps the object (if needed) and returns the unwrapped object.
impl Database {
    /// Execute an async operation and, when a recorder is configured, measure its
    /// wall-clock duration and outcome (`"success"` / `"error"`).
    ///
    /// When no recorder is present the future is awaited directly with no overhead.
    pub(super) async fn record<T, Fut>(&self, operation: &'static str, fut: Fut) -> DbResult<T>
    where
        Fut: Future<Output = DbResult<T>>,
    {
        if self.recorder.is_none() {
            return fut.await;
        }
        let start = Instant::now();
        let result = fut.await;
        if let Some(ref rec) = self.recorder {
            let outcome = if result.is_ok() { "success" } else { "error" };
            rec.record_operation(operation, self.kind, outcome, start.elapsed().as_secs_f64());
        }
        result
    }

    /// Register an Objects store for Objects `uid` starting with `<prefix>::`.
    ///
    /// This function registers an `ObjectsStore` for objects whose unique identifiers
    /// start with the specified prefix. The prefix is used to route operations to the
    /// appropriate store.
    ///
    /// # Arguments
    ///
    /// * `prefix` - A string slice representing the prefix for the objects' unique identifiers.
    /// * `objects_store` - An `Arc` containing the `ObjectsStore` to be registered.
    ///
    /// # Example
    ///
    /// ```
    /// let store = Arc::new(MyObjectsStore::new());
    /// database.register_objects_store("my_prefix", store).await;
    /// ```
    pub async fn register_objects_store(
        &self,
        prefix: &str,
        objects_store: Arc<dyn ObjectsStore + Sync + Send>,
    ) {
        let mut map = self.objects.write().await;
        map.insert(prefix.to_owned(), objects_store);
    }

    /// Replace every HSM objects store (prefix `hsm` or `hsm::…`) by `stores`, under one write
    /// lock: a request is routed either to the previous HSM stores or to the new ones.
    ///
    /// The object and unwrapped-key caches are emptied too, so that no object read from, or key
    /// unwrapped by, a removed HSM keeps being served from memory.
    pub async fn replace_hsm_object_stores(
        &self,
        stores: HashMap<String, Arc<dyn ObjectsStore + Sync + Send>>,
    ) {
        {
            let mut map = self.objects.write().await;
            map.retain(|prefix, _| prefix != "hsm" && !prefix.starts_with("hsm::"));
            map.extend(stores);
        }
        self.clear_object_caches();
    }

    /// Empty the object and unwrapped-key caches (each unwrapped key is zeroized when dropped).
    pub fn clear_object_caches(&self) {
        self.object_cache.clear_all();
        self.unwrapped_cache.clear_all();
    }

    /// Unregister the default objects store or a store for the given prefix
    pub async fn unregister_object_store(&self, prefix: Option<&str>) {
        let mut map = self.objects.write().await;
        map.remove(prefix.unwrap_or(""));
    }

    /// Return the object store for the given `uid`
    ///
    /// This function retrieves the appropriate object store based on the prefix of the `uid`.
    ///
    /// Prefix matching uses **longest-prefix wins**: all registered non-empty prefixes of the form
    /// `"{prefix}::"` are tested against the start of `uid`, and the longest match is chosen.
    /// This correctly handles multi-segment prefixes such as `"hsm::softhsm2"` which would
    /// otherwise be shadowed by the shorter `"hsm"` prefix when using a plain `split_once`:
    ///
    /// - `"hsm::0::mykey"` → prefix `"hsm"` (legacy single-HSM format)
    /// - `"hsm::softhsm2::0::mykey"` → prefix `"hsm::softhsm2"` (new multi-HSM format)
    ///
    /// If no registered prefix matches, the default object store (registered under `""`) is returned.
    ///
    /// # Arguments
    ///
    /// * `uid` - A string slice representing the unique identifier of the object.
    ///
    /// # Returns
    ///
    /// * `DbResult<Arc<dyn ObjectsStore + Sync + Send>>` - A result containing the object store.
    ///
    /// # Errors
    ///
    /// This function will return an error if no object store is found for the given prefix or if no default object store is available.
    async fn get_object_store(&self, uid: &str) -> DbResult<Arc<dyn ObjectsStore + Sync + Send>> {
        // Fast path: UIDs without "::" cannot match any registered prefix,
        // so skip the prefix search and return the default store directly.
        if !uid.contains("::") {
            let map = self.objects.read().await;
            return map
                .get("")
                .ok_or_else(|| {
                    DbError::InvalidRequest("No default object store available".to_owned())
                })
                .map(Arc::clone);
        }

        let map = self.objects.read().await;
        // Longest-prefix matching: find the registered prefix (non-empty) whose
        // "<prefix>::" string is a prefix of `uid`, preferring the longest one.
        let best = map
            .keys()
            .filter(|k| !k.is_empty())
            .filter(|k| uid.starts_with(&format!("{k}::")))
            .max_by_key(|k| k.len());
        if let Some(prefix) = best
            && let Some(store) = map.get(prefix)
        {
            return Ok(store.clone());
        }
        // If the UID carries an HSM prefix (starts with "hsm::") but no HSM store
        // is registered, refuse to route it to the default SQL store.  Silently
        // storing an HSM-prefixed object in the SQL backend would corrupt the key
        // namespace and make the object unreachable once a real HSM is attached.
        if uid.starts_with("hsm::") {
            return Err(DbError::Kmip21Error(
                ErrorReason::Feature_Not_Supported,
                format!(
                    "No HSM is configured for UID '{uid}'. \
                     Start the server with an HSM plugin to create HSM keys."
                ),
            ));
        }
        // No registered prefix matched – fall back to the default store.
        map.get("")
            .ok_or_else(|| DbError::InvalidRequest("No default object store available".to_owned()))
            .map(Arc::clone)
    }

    /// Create the given Object in the database.
    /// A new UUID will be created if none is supplier.
    /// This method will fail if an ` uid ` is supplied
    /// and an object with the same id already exists
    ///
    /// A new UUID will be created if none is supplier.
    /// This method will fail if an ` uid ` is supplied
    /// and an object with the same id already exists
    /// # Arguments
    ///
    /// * `uid` - An optional string representing the unique identifier of the object.
    /// * `owner` - A `UserId` representing the owner of the object.
    /// * `object` - A reference to the `Object` to be created.
    /// * `attributes` - A reference to the `Attributes` of the object.
    /// * `tags` - A reference to a `HashSet` of tags associated with the object.
    /// * `params` - An optional reference to `ExtraStoreParams` for additional parameters.
    ///
    /// # Returns
    ///
    /// * `DbResult<String>` - A result containing the unique identifier of the created object.
    pub async fn create(
        &self,
        uid: Option<String>,
        owner: &UserId,
        object: &Object,
        attributes: &Attributes,
        tags: &HashSet<String>,
        domain: &str,
    ) -> DbResult<String> {
        if let Some(ref uid) = uid {
            reject_reserved_uid(uid)?;
        }
        let uid = self
            .record("create", async move {
                let db = self
                    .get_object_store(uid.as_deref().unwrap_or_default())
                    .await?;
                Ok(db
                    .create(uid, owner, object, attributes, tags, domain)
                    .await?)
            })
            .await?;
        if let Some(name) = attributes.rotate_name.as_ref().and_then(RotateName::value) {
            self.rotate_name_cache.invalidate_name(name);
        }
        Ok(uid)
    }

    /// Retrieve objects from the database.
    ///
    /// The `object_handle` classifies the request identifier: an [`ObjectHandle::Tags`]
    /// expands to every object carrying all of the requested tags, while any other variant
    /// resolves to the single UID it wraps.
    ///
    /// Returns a `DbResult` containing a `HashMap` where the keys are the `uid`s and the values are the `ObjectWithMetadata`.
    ///
    /// # Arguments
    ///
    /// * `object_handle` - the classified request identifier (a UID or a tag-array).
    ///
    /// # Returns
    ///
    /// * `DbResult<HashMap<String, Arc<ObjectWithMetadata>>>` - A result containing a map of `uid`s to shared `ObjectWithMetadata`.
    pub async fn retrieve_objects(
        &self,
        object_handle: ObjectHandle<'_>,
    ) -> DbResult<HashMap<String, Arc<ObjectWithMetadata>>> {
        Box::pin(self.record("retrieve_objects", async move {
            if let ObjectHandle::Tags(json) = object_handle {
                let tags: HashSet<String> = serde_json::from_str(json)?;
                let uids = self.list_uids_for_tags(&tags).await?;
                let mut results = HashMap::with_capacity(uids.len());
                for uid in uids {
                    if let Some(owm) = self.retrieve_object_arc(&uid).await? {
                        results.insert(uid, owm);
                    }
                }
                return Ok(results);
            }
            let uid = object_handle.as_str();
            let mut results = HashMap::with_capacity(1);
            if let Some(owm) = self.retrieve_object_arc(uid).await? {
                results.insert(uid.to_owned(), owm);
            }
            Ok(results)
        }))
        .await
    }

    /// Retrieve state and attributes of an object for cache validation.
    pub async fn retrieve_state(&self, uid: &str) -> DbResult<Option<(State, Attributes)>> {
        let db = self.get_object_store(uid).await?;
        Ok(db.retrieve_state(uid).await?)
    }

    /// Retrieve a single object from the database.
    ///
    /// This method retrieves an object identified by its `uid` and applies
    /// user and state filters to determine if the object should be returned.
    ///
    /// # Arguments
    ///
    /// * `uid` - A string slice that holds the unique identifier of the object.
    ///
    /// # Returns
    ///
    /// * `DbResult<Option<ObjectWithMetadata>>` - A result containing an optional `ObjectWithMetadata`.
    ///   If the object is found and passes the filters, it is returned wrapped in `Some`.
    ///   If the object is not found or does not pass the filters, `None` is returned.
    pub async fn retrieve_object(&self, uid: &str) -> DbResult<Option<ObjectWithMetadata>> {
        Ok(self
            .retrieve_object_arc(uid)
            .await?
            .map(Arc::unwrap_or_clone))
    }

    /// Retrieve a single object straight from its object store, bypassing (and not
    /// populating) the object cache.
    ///
    /// The cache revalidates a hit at most every revalidation interval, and only the SQL stores
    /// give it a content marker (the row `version`, plus `written_at` on PostgreSQL): on Redis
    /// with Findex and on HSM stores it compares the state and attributes only, so a node can
    /// serve content another node has since replaced. Use this for authorization records whose
    /// content must be current on every request, without waiting for the interval (e.g. the
    /// SSH roles).
    pub async fn retrieve_object_uncached(
        &self,
        uid: &str,
    ) -> DbResult<Option<ObjectWithMetadata>> {
        self.record("retrieve", async move {
            let db = self.get_object_store(uid).await?;
            db.retrieve(uid).await.map_err(DbError::from)
        })
        .await
    }

    /// Retrieve a cached object as `Arc<ObjectWithMetadata>` without deep-cloning.
    ///
    /// On cache hit this returns a cheap `Arc` pointer bump instead of the
    /// `~800-byte` deep clone that [`retrieve_object`] performs.  Use this on
    /// read-only hot paths (e.g. encrypt with a non-wrapped key that has no
    /// usage limits) where the caller never mutates the object.
    ///
    /// On cache miss the object is fetched from the backing store, inserted
    /// into the cache, and returned as a fresh `Arc`.
    pub async fn retrieve_object_arc(
        &self,
        uid: &str,
    ) -> DbResult<Option<Arc<ObjectWithMetadata>>> {
        // Fast path: zero-copy Arc cache hit with bounded cross-node revalidation.
        if let Some((cached_owm, needs_revalidation)) = self
            .object_cache
            .get_with_validation_status(
                uid,
                crate::core::object_cache::DEFAULT_REVALIDATION_INTERVAL,
            )
            .await
        {
            if !needs_revalidation {
                return Ok(Some(cached_owm));
            }
            let db = self.get_object_store(uid).await?;
            if let Some((current_state, current_attrs, current_revision)) =
                db.retrieve_state_with_revision(uid).await?
                && cached_owm.state() == current_state
                && cached_owm.attributes().sensitive == current_attrs.sensitive
                // The kill-switch flag must reach every node within the revalidation interval.
                && cached_owm.attributes().is_disabled() == current_attrs.is_disabled()
                // Content another node rewrote, state unchanged (#1954). Stores without a
                // content marker return `None` and keep the state-only revalidation.
                && current_revision.is_none_or(|revision| cached_owm.revision() == Some(revision))
            {
                self.object_cache.touch_validated(uid).await;
                return Ok(Some(cached_owm));
            }
            self.object_cache.invalidate(uid).await;
        }
        // Cache miss: fetch from the backing store and record the operation.
        let result: Option<ObjectWithMetadata> = self
            .record("retrieve", async move {
                let db = self.get_object_store(uid).await?;
                db.retrieve(uid).await.map_err(DbError::from)
            })
            .await?;
        // Populate cache on successful retrieval and return the Arc.
        match result {
            Some(owm) => {
                let arc = std::sync::Arc::new(owm);
                self.object_cache
                    .insert_arc(uid.to_owned(), Arc::clone(&arc))
                    .await?;
                Ok(Some(arc))
            }
            None => Ok(None),
        }
    }

    /// Retrieve the tags of the object with the given `uid`
    pub async fn retrieve_tags(&self, uid: &str) -> DbResult<HashSet<String>> {
        self.record("retrieve_tags", async move {
            let db = self.get_object_store(uid).await?;
            Ok(db.retrieve_tags(uid).await?)
        })
        .await
    }

    /// This method updates the specified object identified by its `uid` in the database.
    /// If the `tags` parameter is `None`, the tags will not be updated.
    ///
    /// # Arguments
    ///
    /// * `uid` - A string slice that holds the unique identifier of the object.
    /// * `object` - A reference to the `Object` to be updated.
    /// * `attributes` - A reference to the `Attributes` of the object.
    /// * `tags` - An optional reference to a `HashSet` of tags associated with the object.
    /// * `params` - An optional reference to `ExtraStoreParams` for additional parameters.
    ///
    /// # Returns
    ///
    /// * `DbResult<()>` - A result indicating success or failure of the update operation.
    ///
    /// # Errors
    ///
    /// This function will return an error if the object store for the given `uid` cannot be found
    /// or if the update operation fails.
    pub async fn update_object(
        &self,
        uid: &str,
        object: &Object,
        attributes: &Attributes,
        tags: Option<&HashSet<String>>,
    ) -> DbResult<()> {
        self.record("update_object", async move {
            let db = self.get_object_store(uid).await?;
            Ok(db.update_object(uid, object, attributes, tags).await?)
        })
        .await?;
        // Invalidate the object cache since attributes or key material may have changed.
        self.object_cache.invalidate(uid).await;
        self.rotate_name_cache.invalidate_member(
            uid,
            attributes.rotate_name.as_ref().and_then(RotateName::value),
        );
        // Validate the unwrapped cache: if the object fingerprint changed (e.g. a
        // re-wrap), evict the stale unwrapped entry so the next get_unwrapped call
        // performs a fresh unwrap instead of returning stale key material.
        self.unwrapped_cache.validate_cache(uid, object).await?;
        Ok(())
    }

    /// Update the state of an object in the database.
    pub async fn update_state(&self, uid: &str, state: State) -> DbResult<()> {
        self.record("update_state", async move {
            let db = self.get_object_store(uid).await?;
            Ok(db.update_state(uid, state).await?)
        })
        .await?;
        // Evict before the fallible counter cleanup: the state change is already committed.
        self.object_cache.invalidate(uid).await;
        self.rotate_name_cache.invalidate_member(uid, None);
        if matches!(state, State::Destroyed | State::Destroyed_Compromised) {
            self.unwrapped_cache.clear_cache(uid).await;
            self.delete_gcm_invocations(uid).await?;
        }
        Ok(())
    }

    /// The store that keeps the AES-GCM invocation counters: always the default one. A store
    /// of a prefixed UID (an HSM) keeps no count of its own, yet its keys used by the KMS
    /// (`hsm_transport_key`) still need the cap of NIST SP 800-38D §8.3.
    async fn gcm_counter_store(&self) -> DbResult<Arc<dyn ObjectsStore + Sync + Send>> {
        self.get_object_store("").await
    }

    fn gcm_leases(&self) -> MutexGuard<'_, HashMap<String, u64>> {
        self.gcm_leases
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Reserve `invocations` AES-GCM (or GMAC) invocations with a random IV under the key `uid`
    /// against the cap of NIST SP 800-38D §8.3.
    ///
    /// Call it before encrypting: a crash after the reservation wastes invocations, it never
    /// lets one be used twice. Invocations are served from a per-node block of
    /// `GCM_LEASE_BLOCK` leased from the store, so the store is written once per block.
    ///
    /// # Errors
    /// `Permission_Denied` when the key would exceed [`GCM_MAX_INVOCATIONS`] invocations
    pub async fn reserve_gcm_invocations(&self, uid: &str, invocations: u64) -> DbResult<()> {
        let leased = {
            let mut leases = self.gcm_leases();
            let left = leases.get(uid).copied().unwrap_or(0);
            if left >= invocations {
                if let Some(entry) = leases.get_mut(uid) {
                    *entry -= invocations;
                }
                return Ok(());
            }
            leases.remove(uid);
            left
        };
        let missing = invocations - leased;
        let reserved = self
            .record("reserve_gcm_invocations", async move {
                let db = self.gcm_counter_store().await?;
                // Lease a whole block; near the cap, fall back to exactly what is missing.
                if db
                    .reserve_gcm_invocations(uid, missing.saturating_add(GCM_LEASE_BLOCK - 1))
                    .await?
                    .is_some()
                {
                    return Ok(Some(GCM_LEASE_BLOCK - 1));
                }
                Ok(db.reserve_gcm_invocations(uid, missing).await?.map(|_| 0))
            })
            .await;
        let (extra, result) = match reserved {
            Ok(Some(extra)) => (extra, Ok(())),
            Ok(None) => (
                leased,
                Err(DbError::Kmip21Error(
                    ErrorReason::Permission_Denied,
                    format!(
                        "AES-GCM invocation limit ({GCM_MAX_INVOCATIONS}) reached for {uid}: \
                         rekey required (SP 800-38D §8.3)"
                    ),
                )),
            ),
            Err(e) => (leased, Err(e)),
        };
        // Add, never overwrite: a concurrent top-up keeps its own extra.
        if extra > 0 {
            let mut leases = self.gcm_leases();
            let entry = leases.entry(uid.to_owned()).or_default();
            *entry = entry.saturating_add(extra);
        }
        result
    }

    /// AES-GCM invocations handed out under the key `uid`: the store count minus what this node
    /// still holds in its lease (the leases of other nodes count as handed out).
    pub async fn gcm_invocations(&self, uid: &str) -> DbResult<u64> {
        let stored = self
            .gcm_counter_store()
            .await?
            .reserve_gcm_invocations(uid, 0)
            .await?
            .unwrap_or(0);
        Ok(stored.saturating_sub(self.gcm_leases().get(uid).copied().unwrap_or(0)))
    }

    /// Forget the AES-GCM invocation count of a destroyed key.
    async fn delete_gcm_invocations(&self, uid: &str) -> DbResult<()> {
        self.gcm_leases().remove(uid);
        let db = self.gcm_counter_store().await?;
        Ok(db.delete_gcm_invocations(uid).await?)
    }

    /// Update the state of an object in the database, allowing downgrade (for KMIP batch UNDO).
    pub async fn update_state_allow_downgrade(&self, uid: &str, state: State) -> DbResult<()> {
        self.record("update_state", async move {
            let db = self.get_object_store(uid).await?;
            Ok(db.update_state_allow_downgrade(uid, state).await?)
        })
        .await?;
        self.object_cache.invalidate(uid).await;
        self.rotate_name_cache.invalidate_member(uid, None);
        Ok(())
    }

    /// Delete an object from the database.
    pub async fn delete(&self, uid: &str) -> DbResult<()> {
        self.record("delete", async move {
            let db = self.get_object_store(uid).await?;
            Ok(db.delete(uid).await?)
        })
        .await?;
        // Evict before the fallible counter cleanup: the deletion is already committed.
        self.object_cache.invalidate(uid).await;
        self.unwrapped_cache.clear_cache(uid).await;
        self.rotate_name_cache.invalidate_member(uid, None);
        self.delete_gcm_invocations(uid).await
    }

    /// Test if an object identified by its `uid` is currently owned by `owner`
    pub async fn is_object_owned_by(&self, uid: &str, owner: &UserId) -> DbResult<bool> {
        self.record("is_object_owned_by", async move {
            let db = self.get_object_store(uid).await?;
            Ok(db.is_object_owned_by(uid, owner).await?)
        })
        .await
    }

    /// Read a server-internal parameter from the main database without writing it.
    ///
    /// # Errors
    /// Fails if the main store cannot read or decrypt the parameter.
    pub async fn get_parameter(&self, name: &'static str) -> DbResult<Option<String>> {
        self.record("get_parameter", async move {
            let db = self.get_object_store("").await?;
            Ok(db.get_parameter(name).await?)
        })
        .await
    }

    /// Return the server-internal parameter `name` from the main database, storing `value`
    /// first if it is absent. Concurrent callers all get the first stored value. Parameters are
    /// not KMIP objects: no client operation can read or write them.
    pub async fn get_or_insert_parameter(
        &self,
        name: &'static str,
        value: &str,
    ) -> DbResult<String> {
        self.record("get_or_insert_parameter", async move {
            let db = self.get_object_store("").await?;
            Ok(db.get_or_insert_parameter(name, value).await?)
        })
        .await
    }

    /// Store or replace the server-internal parameter `name` in the main database.
    pub async fn set_parameter(&self, name: &'static str, value: &str) -> DbResult<()> {
        self.record("set_parameter", async move {
            let db = self.get_object_store("").await?;
            Ok(db.set_parameter(name, value).await?)
        })
        .await
    }

    pub async fn list_uids_for_tags(&self, tags: &HashSet<String>) -> DbResult<HashSet<String>> {
        self.record("list_uids_for_tags", async move {
            let db_map = self.objects.read().await;
            let mut results = HashSet::new();
            for db in db_map.values() {
                results.extend(db.list_uids_for_tags(tags).await?);
            }
            Ok(results)
        })
        .await
    }

    /// Reserve a NIST800-108-C derivation tuple in the main database (see
    /// [`ObjectsStore::reserve_derivation`]): the master keys live in an HSM store, which keeps
    /// no reservations. `true` when newly reserved, `false` when already reserved.
    pub async fn reserve_derivation(
        &self,
        master_uid: &str,
        keyset_base: &str,
        label_digest: &str,
        length_bits: u32,
        counter: u32,
    ) -> DbResult<bool> {
        self.record("reserve_derivation", async move {
            let db = self.get_object_store("").await?;
            Ok(db
                .reserve_derivation(master_uid, keyset_base, label_digest, length_bits, counter)
                .await?)
        })
        .await
    }

    /// The highest derivation counter reserved in the main database for the keyset, label
    /// digest and length (see [`ObjectsStore::max_derivation_counter`]).
    pub async fn max_derivation_counter(
        &self,
        keyset_base: &str,
        label_digest: &str,
        length_bits: u32,
    ) -> DbResult<Option<u32>> {
        self.record("max_derivation_counter", async move {
            let db = self.get_object_store("").await?;
            Ok(db
                .max_derivation_counter(keyset_base, label_digest, length_bits)
                .await?)
        })
        .await
    }

    /// Return uid, state and attributes of the object identified by its owner,
    /// and possibly by its attributes and/or its `state`
    pub async fn find(
        &self,
        researched_attributes: Option<&Attributes>,
        state: Option<State>,
        user: &UserId,
        user_must_be_owner: bool,
        vendor_id: &str,
    ) -> DbResult<Vec<(String, State, Attributes)>> {
        self.find_with_options(
            researched_attributes,
            state,
            user,
            user_must_be_owner,
            vendor_id,
            &FindOptions::default(),
        )
        .await
    }

    /// Same as [`Self::find`], restricted by `options`, which each object store
    /// applies to its own result: with several stores, callers must still cap
    /// the concatenated result.
    pub async fn find_with_options(
        &self,
        researched_attributes: Option<&Attributes>,
        state: Option<State>,
        user: &UserId,
        user_must_be_owner: bool,
        vendor_id: &str,
        options: &FindOptions,
    ) -> DbResult<Vec<(String, State, Attributes)>> {
        self.find_in_stores(
            FindScope::AllStores { user_must_be_owner },
            researched_attributes,
            state,
            user,
            vendor_id,
            options,
        )
        .await
    }

    /// Same as [`Self::find_with_options`] without ownership, on the HSM stores only: their
    /// keys record no owner, so `options.hsm_granted_uids` and `options.hsm_admin_prefixes`
    /// decide which keys `user` sees. Lets a caller that already holds the database rows it
    /// needs reach the HSM keys without running the database grant query again.
    ///
    /// # Errors
    /// Any HSM store failure: an HSM-only result has nothing else to fall back on.
    pub async fn find_in_hsm_stores_with_options(
        &self,
        researched_attributes: Option<&Attributes>,
        state: Option<State>,
        user: &UserId,
        vendor_id: &str,
        options: &FindOptions,
    ) -> DbResult<Vec<(String, State, Attributes)>> {
        self.find_in_stores(
            FindScope::HsmStores,
            researched_attributes,
            state,
            user,
            vendor_id,
            options,
        )
        .await
    }

    /// [`Self::find_with_options`] on the stores `scope` selects.
    async fn find_in_stores(
        &self,
        scope: FindScope,
        researched_attributes: Option<&Attributes>,
        state: Option<State>,
        user: &UserId,
        vendor_id: &str,
        options: &FindOptions,
    ) -> DbResult<Vec<(String, State, Attributes)>> {
        let start = Instant::now();
        let (user_must_be_owner, hsm_only) = match scope {
            FindScope::AllStores { user_must_be_owner } => (user_must_be_owner, false),
            FindScope::HsmStores => (false, true),
        };
        let map = self.objects.read().await;
        let mut results: Vec<(String, State, Attributes)> = Vec::new();
        // the main database store has the empty routing prefix
        for (prefix, db) in map
            .iter()
            .filter(|(prefix, _)| !hsm_only || !prefix.is_empty())
        {
            match db
                .find_with_options(
                    researched_attributes,
                    state,
                    user,
                    user_must_be_owner,
                    vendor_id,
                    options,
                )
                .await
            {
                Ok(found) => results.extend(found),
                // A failure of the main store must not look like "nothing found": callers
                // (OCSP, CRL, Validate) would otherwise treat a revoked certificate as unknown.
                // HSM-only scans (inventory) must not report an empty HSM as success either.
                Err(e) if prefix.is_empty() || hsm_only => {
                    if let Some(rec) = &self.recorder {
                        rec.record_operation(
                            "find",
                            self.kind,
                            "failure",
                            start.elapsed().as_secs_f64(),
                        );
                    }
                    return Err(e.into());
                }
                // HSM stores hold no certificates: an HSM outage must not fail Locate.
                Err(e) => warn!("find: object store '{prefix}' failed: {e}"),
            }
        }
        if let Some(rec) = &self.recorder {
            rec.record_operation("find", self.kind, "success", start.elapsed().as_secs_f64());
        }
        Ok(results)
    }

    /// Return uid, state and attributes of ALL objects (bypasses all user filtering).
    ///
    /// Only called from the Administrator/CryptoOfficer Locate path.
    /// Callers must have already verified the requesting user has the required role.
    pub async fn find_all(
        &self,
        researched_attributes: Option<&Attributes>,
        state: Option<State>,
        vendor_id: &str,
    ) -> DbResult<Vec<(String, State, Attributes)>> {
        self.find_all_with_options(
            researched_attributes,
            state,
            vendor_id,
            &FindOptions::default(),
        )
        .await
    }

    /// Same as [`Self::find_all`], restricted by `options`, which each object
    /// store applies to its own result: with several stores, callers must still
    /// cap the concatenated result.
    pub async fn find_all_with_options(
        &self,
        researched_attributes: Option<&Attributes>,
        state: Option<State>,
        vendor_id: &str,
        options: &FindOptions,
    ) -> DbResult<Vec<(String, State, Attributes)>> {
        let map = self.objects.read().await;
        let mut results: Vec<(String, State, Attributes)> = Vec::new();
        for (prefix, db) in map.iter() {
            match db
                .find_all_with_options(researched_attributes, state, vendor_id, options)
                .await
            {
                Ok(found) => results.extend(found),
                // See `find_with_options`: only prefixed (HSM) stores may be skipped.
                Err(e) if prefix.is_empty() => return Err(e.into()),
                Err(e) => warn!("find: object store '{prefix}' failed: {e}"),
            }
        }
        Ok(results)
    }

    /// Find a certificate object by an exact match on its DER-encoded bytes.
    ///
    /// It does **not** require a known
    /// issuer UID: it scans every certificate object across all lifecycle states and
    /// compares `certificate_value` byte-for-byte against `der_bytes`. This lets
    /// callers determine whether an *externally supplied* certificate (e.g. raw DER
    /// bytes in a KMIP `Validate` request, with no `UniqueIdentifier` reference)
    /// happens to be one the KMS already tracks, and if so, its current state.
    ///
    /// Returns `(uid, state)` for the first match or `None` if no certificate object
    /// in the KMS has identical DER bytes.
    pub async fn find_certificate_state_by_der(
        &self,
        der_bytes: &[u8],
        vendor_id: &str,
    ) -> DbResult<Option<(String, cosmian_kmip::kmip_0::kmip_types::State)>> {
        use cosmian_kmip::kmip_2_1::{kmip_attributes::Attributes, kmip_objects::ObjectType};

        let search_attrs = Attributes {
            object_type: Some(ObjectType::Certificate),
            ..Attributes::default()
        };

        // Search every lifecycle state so the caller can distinguish an
        // Active/PreActive certificate from a Compromised/Deactivated/Destroyed one.
        for state in [
            cosmian_kmip::kmip_0::kmip_types::State::Active,
            cosmian_kmip::kmip_0::kmip_types::State::PreActive,
            cosmian_kmip::kmip_0::kmip_types::State::Compromised,
            cosmian_kmip::kmip_0::kmip_types::State::Deactivated,
            cosmian_kmip::kmip_0::kmip_types::State::Destroyed,
            cosmian_kmip::kmip_0::kmip_types::State::Destroyed_Compromised,
        ] {
            let candidates = self
                .find_all(Some(&search_attrs), Some(state), vendor_id)
                .await?;

            for (uid, obj_state, _attrs) in candidates {
                if let Some(owm) = self.retrieve_object_arc(&uid).await?
                    && let cosmian_kmip::kmip_2_1::kmip_objects::Object::Certificate(cert) =
                        owm.object()
                    && cert.certificate_value.as_slice() == der_bytes
                {
                    return Ok(Some((uid, obj_state)));
                }
            }
        }

        Ok(None)
    }

    /// Return (uid, state, attributes) for every object wrapped by the given wrapping key.
    pub async fn find_wrapped_by(
        &self,
        wrapping_key_uid: &str,
        user: &UserId,
    ) -> DbResult<Vec<(String, State, Attributes)>> {
        let map = self.objects.read().await;
        let mut results: Vec<(String, State, Attributes)> = Vec::new();
        for db in map.values() {
            results.extend(
                db.find_wrapped_by(wrapping_key_uid, user)
                    .await
                    .unwrap_or_default(),
            );
        }
        Ok(results)
    }

    /// Return the UID of every object wrapped by the given wrapping key, whoever owns it.
    pub async fn find_all_wrapped_by(&self, wrapping_key_uid: &str) -> DbResult<Vec<String>> {
        let map = self.objects.read().await;
        let mut results = Vec::new();
        for db in map.values() {
            results.extend(db.find_all_wrapped_by(wrapping_key_uid).await?);
        }
        Ok(results)
    }

    /// Find all Active objects that have a `rotate_interval > 0` and whose next
    /// rotation instant is ≤ `now`. Returns `(uid, owner)` pairs.
    pub async fn find_due_for_rotation(
        &self,
        now: time::OffsetDateTime,
    ) -> DbResult<Vec<(String, String)>> {
        let map = self.objects.read().await;
        let mut results: Vec<(String, String)> = Vec::new();
        for db in map.values() {
            results.extend(db.find_due_for_rotation(now).await.unwrap_or_default());
        }
        Ok(results)
    }

    /// Find objects by their `x-rotate-name` vendor attribute.
    ///
    /// Queries all registered object stores and returns matching `(uid, attributes)` pairs.
    ///
    /// Backed by a short-TTL [`crate::core::RotateNameCache`] (see its module docs): every
    /// delegated PKCS#11 Sign/Verify call resolves a keyset reference this way, even for a
    /// plain (non-rotated) HSM UID, and for an HSM-backed store this otherwise means a full
    /// `C_FindObjects` scan plus a `C_GetAttributeValue` round-trip per object on *every*
    /// cryptographic operation. Rotation is a rare, explicit administrative action, so a
    /// worst-case few-second staleness window before a new generation becomes visible is an
    /// accepted trade-off for key *resolution*. Local writes invalidate the cache eagerly;
    /// writes from other KMS nodes sharing the database are only seen after the TTL.
    ///
    /// Paths whose correctness depends on the current keyset state (re-key eligibility,
    /// next-generation allocation) must use [`Self::find_by_rotate_name_uncached`] instead.
    pub async fn find_by_rotate_name(
        &self,
        name: &str,
        generation: Option<i32>,
        owner: &UserId,
    ) -> DbResult<crate::core::rotate_name_cache::RotateNameResults> {
        if let Some(cached) = self.rotate_name_cache.get(name, generation, owner).await {
            return Ok(cached);
        }
        let results = self
            .find_by_rotate_name_uncached(name, generation, owner)
            .await?;
        Ok(self
            .rotate_name_cache
            .insert(name, generation, owner, results)
            .await)
    }

    /// Same as [`Self::find_by_rotate_name`], but always queries the object stores,
    /// bypassing (and not populating) the [`crate::core::RotateNameCache`].
    pub async fn find_by_rotate_name_uncached(
        &self,
        name: &str,
        generation: Option<i32>,
        owner: &UserId,
    ) -> DbResult<Vec<(String, Attributes)>> {
        // HSM keysets belong to one routed store. Do not turn a failed scan into an empty
        // keyset: callers use this result to refuse protection with retired generations.
        if cosmian_kms_interfaces::ObjectHandle::from(name).is_hsm() {
            return self
                .get_object_store(name)
                .await?
                .find_by_rotate_name(name, generation, owner)
                .await
                .map_err(Into::into);
        }
        let map = self.objects.read().await;
        let mut results: Vec<(String, Attributes)> = Vec::new();
        for db in map.values() {
            results.extend(
                db.find_by_rotate_name(name, generation, owner)
                    .await
                    .unwrap_or_default(),
            );
        }
        drop(map);
        Ok(results)
    }

    /// Invalidate every cached `find_by_rotate_name` entry for keyset `name`
    /// (all owners, all generation filters).
    ///
    /// Call this after a rotation (rekey) creates a new generation so the next
    /// resolution sees it immediately instead of waiting out the cache's TTL.
    pub fn invalidate_rotate_name_cache(&self, name: &str) {
        self.rotate_name_cache.invalidate_name(name);
    }

    /// Set the `CKA_LABEL` (or equivalent) on a key identified by `uid`.
    ///
    /// Routes to the object store responsible for `uid`. SQL stores silently ignore this.
    pub async fn set_key_label(&self, uid: &str, label: &str) -> DbResult<()> {
        let store = self.get_object_store(uid).await?;
        store.set_key_label(uid, label).await?;
        self.object_cache.invalidate(uid).await;
        // On HSM stores the label carries the keyset name and generation.
        self.rotate_name_cache.invalidate_member(uid, None);
        Ok(())
    }

    /// Persist the KMS auto-rotation schedule of an HSM key identified by `uid`.
    ///
    /// Routes to the object store responsible for `uid`. SQL stores silently ignore this.
    pub async fn set_key_rotation_schedule(&self, uid: &str, interval_days: u32) -> DbResult<()> {
        let store = self.get_object_store(uid).await?;
        store.set_key_rotation_schedule(uid, interval_days).await?;
        self.object_cache.invalidate(uid).await;
        Ok(())
    }

    /// Store the Activation / Deactivation Date of an HSM key identified by `uid`
    /// (`CKA_START_DATE` / `CKA_END_DATE`). Only the `Some` dates are written.
    ///
    /// Routes to the object store responsible for `uid`. SQL stores silently ignore this.
    pub async fn set_key_validity_dates(
        &self,
        uid: &str,
        activation: Option<OffsetDateTime>,
        deactivation: Option<OffsetDateTime>,
    ) -> DbResult<()> {
        let store = self.get_object_store(uid).await?;
        store
            .set_key_validity_dates(uid, activation, deactivation)
            .await?;
        self.object_cache.invalidate(uid).await;
        Ok(())
    }

    /// Whether the object store responsible for `uid` can persist validity dates itself.
    pub async fn supports_key_validity_dates(&self, uid: &str) -> DbResult<bool> {
        Ok(self
            .get_object_store(uid)
            .await?
            .supports_key_validity_dates())
    }

    /// Perform an atomic set of operations on the database.
    ///
    /// This function executes a series of operations (typically in a transaction) atomically.
    /// It assumes that all objects involved in the operations belong to the same database.
    ///
    /// # Arguments
    ///
    /// * `user` - A `UserId` representing the user performing the operations.
    /// * `operations` - A slice of `AtomicOperation` representing the operations to be performed.
    /// * `params` - An optional reference to `ExtraStoreParams` for additional parameters.
    ///
    /// # Returns
    ///
    /// * `DbResult<()>` - A result indicating success or failure of the atomic operation.
    ///
    /// # Errors
    ///
    /// This function will return an error if any of the operations fail or if the database
    /// cannot be accessed.
    pub async fn atomic(
        &self,
        user: &UserId,
        operations: &[AtomicOperation],
    ) -> DbResult<Vec<String>> {
        for op in operations {
            if let AtomicOperation::Create((uid, ..)) | AtomicOperation::Upsert((uid, ..)) = op {
                reject_reserved_uid(uid)?;
            }
        }
        let Some(first_op) = operations.first() else {
            return Ok(vec![]);
        };
        let first_uid = first_op.get_object_uid();
        let db = self.get_object_store(first_uid).await?;
        let ids = match self
            .record("atomic", async move {
                db.atomic(user, operations).await.map_err(DbError::from)
            })
            .await
        {
            Ok(ids) => ids,
            Err(error) => {
                // A conflict makes every cached version stale; a failed compare-and-swap also
                // invalidates its object so the caller's retry reads the stored content.
                let conflict = matches!(error, DbError::Conflict(_));
                for operation in operations {
                    if conflict || matches!(operation, AtomicOperation::CompareAndSwapObject { .. })
                    {
                        self.object_cache
                            .invalidate(operation.get_object_uid())
                            .await;
                    }
                }
                return Err(error);
            }
        };
        // Every operation is committed: evict all of them before any fallible step, so one
        // failure cannot leave a later operation cached. Report the first error afterwards.
        let mut first_error = None;
        for op in operations {
            let evicted = match op {
                AtomicOperation::Create((uid, _owner, object, attributes, ..)) => {
                    self.object_cache.invalidate(uid).await;
                    if let Some(name) = attributes.rotate_name.as_ref().and_then(RotateName::value)
                    {
                        self.rotate_name_cache.invalidate_name(name);
                    }
                    self.unwrapped_cache.validate_cache(uid, object).await
                }
                AtomicOperation::UpdateObject((uid, object, attributes, ..))
                | AtomicOperation::UpdateObjectIfVersion((uid, object, attributes, ..))
                | AtomicOperation::Upsert((uid, object, attributes, ..)) => {
                    self.object_cache.invalidate(uid).await;
                    self.rotate_name_cache.invalidate_member(
                        uid,
                        attributes.rotate_name.as_ref().and_then(RotateName::value),
                    );
                    self.unwrapped_cache.validate_cache(uid, object).await
                }
                AtomicOperation::CompareAndSwapObject {
                    uid,
                    object,
                    attributes,
                    ..
                } => {
                    self.object_cache.invalidate(uid).await;
                    self.rotate_name_cache.invalidate_member(
                        uid,
                        attributes.rotate_name.as_ref().and_then(RotateName::value),
                    );
                    self.unwrapped_cache
                        .validate_cache(uid, object.as_ref())
                        .await
                }
                AtomicOperation::Delete(uid)
                | AtomicOperation::UpdateState((
                    uid,
                    State::Destroyed | State::Destroyed_Compromised,
                ))
                | AtomicOperation::ResetState((
                    uid,
                    State::Destroyed | State::Destroyed_Compromised,
                )) => {
                    self.object_cache.invalidate(uid).await;
                    self.unwrapped_cache.clear_cache(uid).await;
                    self.rotate_name_cache.invalidate_member(uid, None);
                    Ok(())
                }
                AtomicOperation::UpdateState((uid, _)) | AtomicOperation::ResetState((uid, _)) => {
                    // Evict the stale object so the new lifecycle state is
                    // visible immediately on the next retrieve_object call.
                    self.object_cache.invalidate(uid).await;
                    self.rotate_name_cache.invalidate_member(uid, None);
                    Ok(())
                }
            };
            if let Err(error) = evicted {
                first_error.get_or_insert(error);
            }
        }
        for op in operations {
            if let AtomicOperation::Delete(uid)
            | AtomicOperation::UpdateState((
                uid,
                State::Destroyed | State::Destroyed_Compromised,
            ))
            | AtomicOperation::ResetState((
                uid,
                State::Destroyed | State::Destroyed_Compromised,
            )) = op
                && let Err(error) = self.delete_gcm_invocations(uid).await
            {
                first_error.get_or_insert(error);
            }
        }
        first_error.map_or(Ok(ids), Err)
    }
}

#[cfg(test)]
mod tests {
    use std::{
        collections::{HashMap, HashSet},
        num::NonZeroUsize,
        sync::{Arc, Mutex},
        time::Duration,
    };

    use async_trait::async_trait;
    use cosmian_kmip::{
        kmip_0::kmip_types::{CertificateType, State},
        kmip_2_1::{
            extra::VENDOR_ID_COSMIAN, kmip_attributes::Attributes,
            kmip_types::CryptographicAlgorithm, requests::create_symmetric_key_kmip_object,
        },
    };
    use cosmian_kms_interfaces::{
        AtomicOperation, InterfaceError, InterfaceResult, ObjectWithMetadata, ObjectsStore, UserId,
    };
    use tempfile::TempDir;
    use time::OffsetDateTime;

    use super::{Database, GCM_LEASE_BLOCK, Object};
    use crate::core::{
        DbMetricsRecorder, MainDbKind, MainDbParams, database_objects::reject_reserved_uid,
        extract_serial_hex_from_object,
    };

    async fn test_db() -> (Database, TempDir) {
        let tmp = TempDir::new().expect("Failed to create temp dir");
        let db = Database::instantiate(
            &MainDbParams::Sqlite(tmp.path().to_path_buf(), None),
            false,
            HashMap::new(),
            crate::core::CacheParams {
                max_age: Duration::from_secs(1),
                max_size: NonZeroUsize::new(100).expect("100 is non-zero"),
                max_ttl: None,
                disabled: false,
            },
            None,
            None,
        )
        .await
        .expect("Failed to instantiate test database");
        (db, tmp)
    }

    /// AES-GCM invocations are leased from the store by block: 100 encryptions cost one store write,
    /// and forgetting the key drops the lease.
    #[tokio::test]
    async fn test_gcm_invocations_are_leased_by_block() {
        let (db, _tmp) = test_db().await;
        let uid = "gcm-lease-key";
        for _ in 0..100 {
            db.reserve_gcm_invocations(uid, 1)
                .await
                .expect("reserve failed");
        }
        let store = db.get_object_store(uid).await.expect("no store");
        assert_eq!(
            store.reserve_gcm_invocations(uid, 0).await.expect("count"),
            Some(GCM_LEASE_BLOCK)
        );
        assert_eq!(db.gcm_invocations(uid).await.expect("count"), 100);
        db.delete_gcm_invocations(uid).await.expect("delete");
        assert_eq!(db.gcm_invocations(uid).await.expect("count"), 0);
    }

    /// A key of a prefixed (HSM) store is counted in the default store and capped: the HSM store
    /// itself keeps no count. The counter also survives the startup purge of orphan counters.
    #[tokio::test]
    async fn test_gcm_invocations_of_prefixed_store_are_counted_and_capped() {
        let (db, _tmp) = test_db().await;
        let real = db.get_object_store("").await.expect("default store");
        db.register_objects_store("hsm::fake", Arc::new(FailingGcmCleanupStore(real, false)))
            .await;
        let uid = "hsm::fake::1::aes";
        db.reserve_gcm_invocations(uid, 3).await.expect("reserve");
        assert_eq!(db.gcm_invocations(uid).await.expect("count"), 3);
        db.reserve_gcm_invocations(uid, super::GCM_MAX_INVOCATIONS)
            .await
            .expect_err("the cap must refuse");
        let default_store = db.get_object_store("").await.expect("default store");
        assert!(
            default_store
                .reserve_gcm_invocations(uid, 0)
                .await
                .expect("count")
                .is_some_and(|stored| stored >= 3)
        );
    }

    /// Direct unit coverage of the reserved-uid check (issue #909).
    #[test]
    fn test_reject_reserved_uid_direct() {
        assert!(reject_reserved_uid("*").is_err());
        reject_reserved_uid("some-real-uid").expect("real uid must be accepted");
    }

    fn test_key() -> Object {
        create_symmetric_key_kmip_object(
            VENDOR_ID_COSMIAN,
            &[0_u8; 32],
            &Attributes {
                cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
                ..Default::default()
            },
        )
        .expect("failed to build test key object")
    }

    /// `Database::create` must refuse to create an object with the reserved uid `"*"`.
    ///
    /// See `repro_issue_909_get_on_star_bypasses_import_gate` for the end-to-end
    /// escalation this prevents: a real object at uid `"*"` collides with the
    /// internal sentinel used to store the global `Create` right.
    #[tokio::test]
    async fn test_create_rejects_reserved_uid() {
        let (db, _tmp) = test_db().await;
        let owner = UserId::from("owner@example.com");
        let key = test_key();
        let attributes = key.attributes().expect("key has attributes").clone();

        let result = db
            .create(
                Some("*".to_owned()),
                &owner,
                &key,
                &attributes,
                &HashSet::new(),
                "",
            )
            .await;
        let err = result.expect_err("creating an object with uid '*' must fail");
        assert!(
            err.to_string().contains("reserved"),
            "expected a reserved-identifier error, got: {err}"
        );
    }

    /// `Database::atomic` must refuse a `Create` operation targeting the reserved uid `"*"`.
    #[tokio::test]
    async fn test_atomic_rejects_reserved_uid() {
        let (db, _tmp) = test_db().await;
        let owner = UserId::from("owner@example.com");
        let key = test_key();
        let attributes = key.attributes().expect("key has attributes").clone();

        let operations = vec![AtomicOperation::Create((
            "*".to_owned(),
            owner.clone(),
            key,
            attributes,
            HashSet::new(),
            String::new(),
        ))];
        let result = db.atomic(&owner, &operations).await;
        let err = result.expect_err("atomic Create with uid '*' must fail");
        assert!(
            err.to_string().contains("reserved"),
            "expected a reserved-identifier error, got: {err}"
        );
    }

    /// `Database::atomic` with `AtomicOperation::Upsert` must refuse the reserved uid `"*"` (GHSA-pvw2-jxwc-95xq).
    #[tokio::test]
    async fn test_atomic_upsert_rejects_reserved_uid() {
        let (db, _tmp) = test_db().await;
        let owner = UserId::from("owner@example.com");
        let key = test_key();
        let attributes = key.attributes().expect("key has attributes").clone();

        let operations = vec![AtomicOperation::Upsert((
            "*".to_owned(),
            key,
            attributes,
            Some(HashSet::new()),
            State::Active,
            String::new(),
        ))];
        let result = db.atomic(&owner, &operations).await;
        let err = result.expect_err("atomic Upsert with uid '*' must fail");
        assert!(
            err.to_string().contains("reserved"),
            "expected a reserved-identifier error, got: {err}"
        );
    }

    /// Verify that a UID with an HSM prefix is rejected when no HSM store is registered.
    #[tokio::test]
    async fn test_hsm_uid_rejected_without_hsm_store() {
        let tmp = TempDir::new().expect("Failed to create temp dir");
        let db = Database::instantiate(
            &MainDbParams::Sqlite(tmp.path().to_path_buf(), None),
            false,
            HashMap::new(), // no HSM stores registered
            crate::core::CacheParams {
                max_age: Duration::from_secs(1),
                max_size: NonZeroUsize::new(100).expect("100 is non-zero"),
                max_ttl: None,
                disabled: false,
            },
            None, // recorder
            None, // ceremony_keys
        )
        .await
        .expect("Failed to instantiate in-memory database");

        let result = db.get_object_store("hsm::softhsm2::0::mykey").await;
        match result {
            Ok(_) => panic!("Expected an error for an HSM-prefixed UID with no HSM store"),
            Err(e) => {
                let msg = e.to_string();
                assert!(
                    msg.contains("No HSM is configured"),
                    "Expected 'No HSM is configured' in error, got: {msg}"
                );
            }
        }
    }

    /// `unregister_object_store` must undo `register_objects_store`: UIDs under the
    /// prefix stop routing to the registered store (here falling back to the
    /// "no HSM configured" error for `hsm::` prefixes), and unregistering the default
    /// store (`None`) leaves no store for unprefixed UIDs.
    #[tokio::test]
    async fn test_unregister_object_store() {
        let (db, _tmp) = test_db().await;
        let default_store = db
            .get_object_store("plain-uid")
            .await
            .expect("default store is registered");

        let tmp = TempDir::new().expect("Failed to create temp dir");
        let extra: Arc<dyn cosmian_kms_interfaces::ObjectsStore + Sync + Send> = Arc::new(
            crate::stores::SqlitePool::instantiate(&tmp.path().join("extra.db"), true, None)
                .await
                .expect("Failed to instantiate extra store"),
        );
        db.register_objects_store("hsm::extra", Arc::clone(&extra))
            .await;

        let routed = db
            .get_object_store("hsm::extra::0::key")
            .await
            .expect("registered prefix must route to the extra store");
        assert!(Arc::ptr_eq(&routed, &extra));

        db.unregister_object_store(Some("hsm::extra")).await;
        match db.get_object_store("hsm::extra::0::key").await {
            Ok(_) => panic!("unregistered hsm prefix must no longer resolve"),
            Err(e) => assert!(
                e.to_string().contains("No HSM is configured"),
                "unexpected error: {e}"
            ),
        }
        // The default store is untouched by removing a prefixed one.
        let still_default = db
            .get_object_store("plain-uid")
            .await
            .expect("default store must remain");
        assert!(Arc::ptr_eq(&still_default, &default_store));

        db.unregister_object_store(None).await;
        assert!(db.get_object_store("plain-uid").await.is_err());
    }

    /// Verify that the `DbMetricsRecorder` injected into `Database` is called when
    /// DB facade methods are invoked.
    ///
    /// Uses a thread-safe mock recorder that collects every `(operation, backend, outcome)`
    /// triple so the test can assert that the instrumentation fires as expected.
    #[tokio::test]
    async fn test_db_recorder_called_on_operations() {
        /// Minimal mock that records every call in a shared Vec.
        #[derive(Clone, Default)]
        struct MockRecorder {
            calls: Arc<Mutex<Vec<(String, String, String)>>>,
        }
        impl DbMetricsRecorder for MockRecorder {
            fn record_operation(
                &self,
                operation: &'static str,
                backend: MainDbKind,
                outcome: &'static str,
                _duration_seconds: f64,
            ) {
                self.calls.lock().expect("mutex poisoned").push((
                    operation.to_owned(),
                    backend.as_str().to_owned(),
                    outcome.to_owned(),
                ));
            }
        }

        let tmp = TempDir::new().expect("Failed to create temp dir");
        let recorder = MockRecorder::default();
        let calls = Arc::clone(&recorder.calls);
        let recorder_arc: Arc<dyn DbMetricsRecorder> = Arc::new(recorder);

        let db = Database::instantiate(
            &MainDbParams::Sqlite(tmp.path().to_path_buf(), None),
            false,
            HashMap::new(),
            crate::core::CacheParams {
                max_age: Duration::from_secs(1),
                max_size: NonZeroUsize::new(100).expect("100 is non-zero"),
                max_ttl: None,
                disabled: false,
            },
            Some(recorder_arc),
            None,
        )
        .await
        .expect("Failed to instantiate database with mock recorder");

        // list_user_operations_granted: exercises the permissions facade path.
        drop(
            db.list_user_operations_granted(&UserId::from("test_user"))
                .await,
        );

        // retrieve_object on a non-existent uid → Ok(None) → outcome "success"
        drop(db.retrieve_object("non-existent-uid-xyz").await);

        // find with no filters → Ok([]) → outcome "success"
        drop(
            db.find(None, None, &UserId::from("test_user"), false, "")
                .await,
        );

        let recorded = calls.lock().expect("mutex poisoned").clone();

        // At least 3 calls recorded (one per method above)
        assert!(
            recorded.len() >= 3,
            "Expected ≥ 3 recorded calls, got {}",
            recorded.len()
        );

        // All outcomes must be "success" — these operations cannot fail on an empty DB.
        for (op, backend, outcome) in &recorded {
            assert_eq!(
                backend, "sqlite",
                "Expected backend 'sqlite' for op '{op}', got '{backend}'"
            );
            assert_eq!(
                outcome, "success",
                "Expected outcome 'success' for op '{op}', got '{outcome}'"
            );
        }

        // Operation names present in the recorded set.
        let op_names: Vec<&str> = recorded.iter().map(|(op, _, _)| op.as_str()).collect();
        assert!(
            op_names.contains(&"retrieve"),
            "recorder missing 'retrieve' op; got: {op_names:?}"
        );
        assert!(
            op_names.contains(&"find"),
            "recorder missing 'find' op; got: {op_names:?}"
        );
    }

    /// Build a minimal self-signed X.509 certificate DER with an explicit serial number.
    fn cert_der_with_serial(serial_bytes: &[u8]) -> Vec<u8> {
        use openssl::{
            asn1::Asn1Integer,
            bn::BigNum,
            hash::MessageDigest,
            pkey::PKey,
            x509::{X509Builder, X509NameBuilder},
        };

        let rsa = openssl::rsa::Rsa::generate(2048).expect("RSA keygen");
        let pkey = PKey::from_rsa(rsa).expect("PKey");
        let mut nb = X509NameBuilder::new().expect("X509NameBuilder");
        nb.append_entry_by_text("CN", "serial-hex-test")
            .expect("CN");
        let name = nb.build();

        let mut b = X509Builder::new().expect("X509Builder");
        b.set_subject_name(&name).expect("subject");
        b.set_issuer_name(&name).expect("issuer");
        b.set_pubkey(&pkey).expect("pubkey");
        let not_before = openssl::asn1::Asn1Time::days_from_now(0).expect("not_before");
        let not_after = openssl::asn1::Asn1Time::days_from_now(365).expect("not_after");
        b.set_not_before(&not_before).expect("set_not_before");
        b.set_not_after(&not_after).expect("set_not_after");
        let serial = Asn1Integer::from_bn(BigNum::from_slice(serial_bytes).expect("bn").as_ref())
            .expect("serial");
        b.set_serial_number(&serial).expect("set_serial");
        b.sign(&pkey, MessageDigest::sha256()).expect("sign");
        b.build().to_der().expect("to_der")
    }

    /// Regression test: `extract_serial_hex_from_object` must produce the exact same
    /// hex string as the OCSP crypto layer's `extract_serial_hex` (which goes through
    /// OpenSSL's `ASN1_INTEGER_to_BN` + `BN_bn2hex`). `BN_bn2hex` strips whole leading
    /// zero *bytes* but always prints both hex digits of the remaining most-significant
    /// byte, so a serial number whose leading byte is e.g. `0x0A` must render as `"0A…"`,
    /// not `"A…"`. Naively trimming all leading `'0'` characters previously desynced
    /// this from the OCSP layer for ~1-in-16 randomly generated serial numbers, making
    /// the `_serial=` tag lookups intermittently miss a perfectly valid, just-issued
    /// certificate.
    #[test]
    fn test_extract_serial_hex_preserves_leading_zero_nibble() {
        let der = cert_der_with_serial(&[0x0A, 0xBB, 0xCC, 0xDD, 0xEE]);
        let object = Object::Certificate(cosmian_kmip::kmip_2_1::kmip_objects::Certificate {
            certificate_type: CertificateType::X509,
            certificate_value: der,
        });
        let hex = extract_serial_hex_from_object(&object).expect("extract serial hex");
        assert_eq!(
            hex, "0ABBCCDDEE",
            "leading zero nibble of the most-significant byte must be preserved"
        );
    }

    /// Zero and high-bit serials must match `BN_to_hex_str` (the form tagged at import/certify
    /// time): `BN_bn2hex` prints zero as `"0"`, whole leading zero bytes are never printed.
    #[test]
    fn test_extract_serial_hex_matches_bn_hex_for_zero_and_high_bit() {
        for serial in [&[0x00_u8][..], &[0x00, 0x00, 0x05], &[0x80, 0x01], &[0x0F]] {
            let object = Object::Certificate(cosmian_kmip::kmip_2_1::kmip_objects::Certificate {
                certificate_type: CertificateType::X509,
                certificate_value: cert_der_with_serial(serial),
            });
            let expected = openssl::bn::BigNum::from_slice(serial)
                .expect("bn")
                .to_hex_str()
                .expect("hex")
                .to_string();
            assert_eq!(
                extract_serial_hex_from_object(&object).expect("extract serial hex"),
                expected,
                "serial {serial:02X?}"
            );
        }
    }

    /// Sanity check: a serial with no leading zero nibble round-trips unchanged.
    #[test]
    fn test_extract_serial_hex_no_leading_zero() {
        let der = cert_der_with_serial(&[0x7A, 0xBB, 0xCC, 0xDD, 0xEE]);
        let object = Object::Certificate(cosmian_kmip::kmip_2_1::kmip_objects::Certificate {
            certificate_type: CertificateType::X509,
            certificate_value: der,
        });
        let hex = extract_serial_hex_from_object(&object).expect("extract serial hex");
        assert_eq!(hex, "7ABBCCDDEE");
    }

    /// `find_certificate_state_by_der` must locate a certificate object by exact DER
    /// bytes alone — no issuer UID needed — and report its current lifecycle state.
    /// This is the lookup used by the KMIP `Validate` operation for certificates
    /// supplied as raw bytes (no `UniqueIdentifier` reference in the request).
    #[tokio::test]
    async fn test_find_certificate_state_by_der_finds_known_certificate() {
        use cosmian_kmip::kmip_2_1::kmip_objects::{Certificate, ObjectType};

        let (db, _tmp) = test_db().await;
        let owner = UserId::from("owner@example.com");
        let der = cert_der_with_serial(&[0x11, 0x22, 0x33, 0x44]);
        let cert_object = Object::Certificate(Certificate {
            certificate_type: CertificateType::X509,
            certificate_value: der.clone(),
        });
        let attributes = Attributes {
            object_type: Some(ObjectType::Certificate),
            ..Default::default()
        };
        let uid = db
            .create(None, &owner, &cert_object, &attributes, &HashSet::new(), "")
            .await
            .expect("failed to create certificate object");

        let found = Box::pin(db.find_certificate_state_by_der(&der, VENDOR_ID_COSMIAN))
            .await
            .expect("find_certificate_state_by_der must not error");
        let (found_uid, found_state) = found.expect("certificate must be found by exact DER match");
        assert_eq!(found_uid, uid);
        assert_eq!(
            found_state,
            cosmian_kmip::kmip_0::kmip_types::State::PreActive,
            "freshly created certificate defaults to PreActive"
        );
    }

    /// A certificate never stored in the KMS must not match any existing record,
    /// even when other certificates are present.
    #[tokio::test]
    async fn test_find_certificate_state_by_der_returns_none_for_unknown_certificate() {
        use cosmian_kmip::kmip_2_1::kmip_objects::{Certificate, ObjectType};

        let (db, _tmp) = test_db().await;
        let owner = UserId::from("owner@example.com");
        let known_der = cert_der_with_serial(&[0x55, 0x66, 0x77, 0x88]);
        let cert_object = Object::Certificate(Certificate {
            certificate_type: CertificateType::X509,
            certificate_value: known_der,
        });
        let attributes = Attributes {
            object_type: Some(ObjectType::Certificate),
            ..Default::default()
        };
        db.create(None, &owner, &cert_object, &attributes, &HashSet::new(), "")
            .await
            .expect("failed to create certificate object");

        let unknown_der = cert_der_with_serial(&[0x99, 0xAA, 0xBB, 0xCC]);
        let found = Box::pin(db.find_certificate_state_by_der(&unknown_der, VENDOR_ID_COSMIAN))
            .await
            .expect("find_certificate_state_by_der must not error");
        assert!(
            found.is_none(),
            "a never-stored certificate must not match any KMS record"
        );
    }

    /// Two-node cross-node cache invalidation test:
    /// Node A and Node B share the same backing database.
    /// Node B retrieves the object, warming its local in-memory cache.
    /// Node A revokes (or destroys) the object.
    /// Node B's subsequent `retrieve_object` call must observe the new state,
    /// not after TTL expiry.
    #[tokio::test]
    async fn test_cross_node_cache_invalidation_on_state_change() {
        let tmp = TempDir::new().expect("Failed to create temp dir");
        let db_params = MainDbParams::Sqlite(tmp.path().to_path_buf(), None);

        // Node A
        let node_a = Database::instantiate(
            &db_params,
            false,
            HashMap::new(),
            crate::core::CacheParams {
                max_age: Duration::from_mins(15),
                max_size: NonZeroUsize::new(100).expect("100 is non-zero"),
                max_ttl: None,
                disabled: false,
            },
            None,
            None,
        )
        .await
        .expect("Failed to instantiate Node A");

        // Node B
        let node_b = Database::instantiate(
            &db_params,
            false,
            HashMap::new(),
            crate::core::CacheParams {
                max_age: Duration::from_mins(15),
                max_size: NonZeroUsize::new(100).expect("100 is non-zero"),
                max_ttl: None,
                disabled: false,
            },
            None,
            None,
        )
        .await
        .expect("Failed to instantiate Node B");

        let owner = UserId::from("owner@example.com");
        let key = test_key();
        let attributes = Attributes {
            cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
            ..Default::default()
        };

        // Create key via Node A
        let uid = node_a
            .create(None, &owner, &key, &attributes, &HashSet::new(), "")
            .await
            .expect("create key failed");

        // Activate key
        node_a
            .update_state(&uid, State::Active)
            .await
            .expect("update state to Active failed");

        // Node B retrieves key -> warms Node B's cache
        let owm_b = node_b
            .retrieve_object(&uid)
            .await
            .expect("retrieve from Node B failed")
            .expect("key must exist");
        assert_eq!(owm_b.state(), State::Active);

        // Node A revokes the key (transitions to Deactivated or Compromised)
        node_a
            .update_state(&uid, State::Deactivated)
            .await
            .expect("Node A revoke failed");

        // Wait for bounded revalidation window to elapse
        tokio::time::sleep(crate::core::object_cache::DEFAULT_REVALIDATION_INTERVAL).await;

        // Node B retrieves key again -> must NOT serve stale Active state from cache
        let owm_b_after = node_b
            .retrieve_object(&uid)
            .await
            .expect("retrieve from Node B failed")
            .expect("key must exist");
        assert_eq!(
            owm_b_after.state(),
            State::Deactivated,
            "Node B must see revoked state from Node A after revalidation window"
        );
    }

    /// Two-node cross-node cache invalidation test for `retrieve_object_arc` and attribute change (e.g. Sensitive).
    #[tokio::test]
    async fn test_cross_node_cache_invalidation_on_sensitive_attribute_change() {
        let tmp = TempDir::new().expect("Failed to create temp dir");
        let db_params = MainDbParams::Sqlite(tmp.path().to_path_buf(), None);

        let node_a = Database::instantiate(
            &db_params,
            false,
            HashMap::new(),
            crate::core::CacheParams {
                max_age: Duration::from_mins(15),
                max_size: NonZeroUsize::new(100).expect("100 is non-zero"),
                max_ttl: None,
                disabled: false,
            },
            None,
            None,
        )
        .await
        .expect("Failed to instantiate Node A");

        let node_b = Database::instantiate(
            &db_params,
            false,
            HashMap::new(),
            crate::core::CacheParams {
                max_age: Duration::from_mins(15),
                max_size: NonZeroUsize::new(100).expect("100 is non-zero"),
                max_ttl: None,
                disabled: false,
            },
            None,
            None,
        )
        .await
        .expect("Failed to instantiate Node B");

        let owner = UserId::from("owner@example.com");
        let key = test_key();
        let mut attributes = Attributes {
            cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
            sensitive: Some(false),
            ..Default::default()
        };

        let uid = node_a
            .create(None, &owner, &key, &attributes, &HashSet::new(), "")
            .await
            .expect("create key failed");

        // Warm Node B's cache via retrieve_object_arc
        let arc_b = node_b
            .retrieve_object_arc(&uid)
            .await
            .expect("retrieve_object_arc from Node B failed")
            .expect("key must exist");
        assert_eq!(arc_b.attributes().sensitive, Some(false));

        // Node A updates sensitive attribute to true
        attributes.sensitive = Some(true);
        node_a
            .update_object(&uid, &key, &attributes, None)
            .await
            .expect("Node A update_object failed");

        // Wait for bounded revalidation window to elapse
        tokio::time::sleep(crate::core::object_cache::DEFAULT_REVALIDATION_INTERVAL).await;

        // Node B retrieves via retrieve_object_arc -> must see sensitive = true
        let arc_b_after = node_b
            .retrieve_object_arc(&uid)
            .await
            .expect("retrieve_object_arc after update failed")
            .expect("key must exist");
        assert_eq!(
            arc_b_after.attributes().sensitive,
            Some(true),
            "Node B must see sensitive attribute change from Node A after revalidation window"
        );
    }

    /// `retrieve_object_uncached` sees content another node replaced at once; the object cache
    /// sees it once the revalidation interval elapsed, through the row version.
    #[tokio::test]
    async fn test_uncached_retrieval_sees_content_replaced_by_another_node() {
        let tmp = TempDir::new().expect("Failed to create temp dir");
        let db_params = MainDbParams::Sqlite(tmp.path().to_path_buf(), None);
        let mut nodes = Vec::new();
        for _ in 0..2 {
            nodes.push(
                Database::instantiate(
                    &db_params,
                    false,
                    HashMap::new(),
                    crate::core::CacheParams {
                        max_age: Duration::from_mins(15),
                        max_size: NonZeroUsize::new(100).expect("100 is non-zero"),
                        max_ttl: None,
                        disabled: false,
                    },
                    None,
                    None,
                )
                .await
                .expect("Failed to instantiate node"),
            );
        }
        let node_b = nodes.pop().expect("node B");
        let node_a = nodes.pop().expect("node A");

        let owner = UserId::from("owner@example.com");
        let key = test_key();
        let attributes = key.attributes().expect("key has attributes").clone();
        let uid = node_a
            .create(None, &owner, &key, &attributes, &HashSet::new(), "")
            .await
            .expect("create key failed");

        // Node B warms its cache with the original content.
        let first = node_b
            .retrieve_object_arc(&uid)
            .await
            .expect("retrieve on node B")
            .expect("key must exist");
        assert_eq!(
            first
                .object()
                .key_block()
                .expect("key block")
                .key_bytes()
                .expect("key bytes")
                .as_slice(),
            &[0_u8; 32]
        );

        // Node A replaces the content; state and `sensitive` are unchanged.
        let replacement =
            create_symmetric_key_kmip_object(VENDOR_ID_COSMIAN, &[1_u8; 32], &attributes)
                .expect("failed to build replacement key");
        node_a
            .update_object(&uid, &replacement, &attributes, None)
            .await
            .expect("Node A update_object failed");

        // The uncached read sees the replacement at once, without waiting for revalidation ...
        let fresh = node_b
            .retrieve_object_uncached(&uid)
            .await
            .expect("uncached retrieve on node B")
            .expect("key must exist");
        assert_eq!(
            fresh
                .object()
                .key_block()
                .expect("key block")
                .key_bytes()
                .expect("key bytes")
                .as_slice(),
            &[1_u8; 32]
        );

        // ... and the cached read sees it once the revalidation interval elapsed: the row
        // version is the SQL stores' content marker (#1954).
        tokio::time::sleep(crate::core::object_cache::DEFAULT_REVALIDATION_INTERVAL).await;
        let revalidated = node_b
            .retrieve_object_arc(&uid)
            .await
            .expect("cached retrieve on node B")
            .expect("key must exist");
        assert_eq!(
            revalidated
                .object()
                .key_block()
                .expect("key block")
                .key_bytes()
                .expect("key bytes")
                .as_slice(),
            &[1_u8; 32],
            "the cache must not serve content another node replaced past the revalidation interval"
        );
    }

    const INJECTED_GCM_FAILURE: &str = "injected gcm_invocations cleanup failure";

    /// Delegates to the real default store, except that the AES-GCM counter cleanup fails
    /// and, when the flag is set, `find` and `find_all` fail too.
    struct FailingGcmCleanupStore(Arc<dyn ObjectsStore + Sync + Send>, bool);

    #[async_trait(?Send)]
    impl ObjectsStore for FailingGcmCleanupStore {
        async fn create(
            &self,
            uid: Option<String>,
            owner: &UserId,
            object: &Object,
            attributes: &Attributes,
            tags: &HashSet<String>,
            domain: &str,
        ) -> InterfaceResult<String> {
            self.0
                .create(uid, owner, object, attributes, tags, domain)
                .await
        }

        async fn retrieve(&self, uid: &str) -> InterfaceResult<Option<ObjectWithMetadata>> {
            self.0.retrieve(uid).await
        }

        async fn retrieve_tags(&self, uid: &str) -> InterfaceResult<HashSet<String>> {
            self.0.retrieve_tags(uid).await
        }

        async fn update_object(
            &self,
            uid: &str,
            object: &Object,
            attributes: &Attributes,
            tags: Option<&HashSet<String>>,
        ) -> InterfaceResult<()> {
            self.0.update_object(uid, object, attributes, tags).await
        }

        async fn update_state(&self, uid: &str, state: State) -> InterfaceResult<()> {
            self.0.update_state(uid, state).await
        }

        async fn delete(&self, uid: &str) -> InterfaceResult<()> {
            self.0.delete(uid).await
        }

        async fn atomic(
            &self,
            user: &UserId,
            operations: &[AtomicOperation],
        ) -> InterfaceResult<Vec<String>> {
            self.0.atomic(user, operations).await
        }

        async fn is_object_owned_by(&self, uid: &str, owner: &UserId) -> InterfaceResult<bool> {
            self.0.is_object_owned_by(uid, owner).await
        }

        async fn list_uids_for_tags(
            &self,
            tags: &HashSet<String>,
        ) -> InterfaceResult<HashSet<String>> {
            self.0.list_uids_for_tags(tags).await
        }

        async fn find(
            &self,
            researched_attributes: Option<&Attributes>,
            state: Option<State>,
            user: &UserId,
            user_must_be_owner: bool,
            vendor_id: &str,
        ) -> InterfaceResult<Vec<(String, State, Attributes)>> {
            if self.1 {
                return Err(InterfaceError::Db("injected find failure".to_owned()));
            }
            self.0
                .find(
                    researched_attributes,
                    state,
                    user,
                    user_must_be_owner,
                    vendor_id,
                )
                .await
        }

        async fn find_wrapped_by(
            &self,
            wrapping_key_uid: &str,
            user: &UserId,
        ) -> InterfaceResult<Vec<(String, State, Attributes)>> {
            self.0.find_wrapped_by(wrapping_key_uid, user).await
        }

        async fn find_all_wrapped_by(
            &self,
            wrapping_key_uid: &str,
        ) -> InterfaceResult<Vec<String>> {
            self.0.find_all_wrapped_by(wrapping_key_uid).await
        }

        async fn find_due_for_rotation(
            &self,
            now: OffsetDateTime,
        ) -> InterfaceResult<Vec<(String, String)>> {
            self.0.find_due_for_rotation(now).await
        }

        async fn find_by_rotate_name(
            &self,
            name: &str,
            generation: Option<i32>,
            owner: &UserId,
        ) -> InterfaceResult<Vec<(String, Attributes)>> {
            self.0.find_by_rotate_name(name, generation, owner).await
        }

        async fn delete_gcm_invocations(&self, _uid: &str) -> InterfaceResult<()> {
            Err(InterfaceError::Db(INJECTED_GCM_FAILURE.to_owned()))
        }

        async fn find_all(
            &self,
            researched_attributes: Option<&Attributes>,
            state: Option<State>,
            vendor_id: &str,
        ) -> InterfaceResult<Vec<(String, State, Attributes)>> {
            if self.1 {
                return Err(InterfaceError::Db("injected find_all failure".to_owned()));
            }
            self.0
                .find_all(researched_attributes, state, vendor_id)
                .await
        }
    }

    /// A database whose default store fails every AES-GCM counter cleanup. Cache entries
    /// outlive the test, so an entry is only gone if the code under test evicted it.
    async fn db_with_failing_gcm_cleanup() -> (TempDir, Database) {
        let tmp = TempDir::new().expect("Failed to create temp dir");
        let db = Database::instantiate(
            &MainDbParams::Sqlite(tmp.path().to_path_buf(), None),
            false,
            HashMap::new(),
            crate::core::CacheParams {
                max_age: Duration::from_mins(15),
                max_size: NonZeroUsize::new(100).expect("100 is non-zero"),
                max_ttl: None,
                disabled: false,
            },
            None,
            None,
        )
        .await
        .expect("Failed to instantiate database");
        let real = db.get_object_store("").await.expect("default store");
        db.register_objects_store("", Arc::new(FailingGcmCleanupStore(real, false)))
            .await;
        (tmp, db)
    }

    /// A failing default store must fail `find`/`find_all` instead of silently returning
    /// no rows (which OCSP/CRL would read as "certificate unknown / not revoked").
    #[tokio::test]
    async fn test_find_propagates_default_store_error() {
        let (db, _tmp) = test_db().await;
        let real = db.get_object_store("").await.expect("default store");
        db.register_objects_store("", Arc::new(FailingGcmCleanupStore(real, true)))
            .await;
        let user = UserId::from("owner@example.com");
        db.find_all(None, None, VENDOR_ID_COSMIAN)
            .await
            .expect_err("find_all must propagate the default store error");
        db.find(None, None, &user, false, VENDOR_ID_COSMIAN)
            .await
            .expect_err("find must propagate the default store error");
    }

    /// A failing prefixed (HSM) store is skipped: the default store's rows are still returned.
    #[tokio::test]
    async fn test_find_skips_failing_prefixed_store() {
        let (db, _tmp) = test_db().await;
        let owner = UserId::from("owner@example.com");
        let key = test_key();
        let attributes = key.attributes().expect("key has attributes").clone();
        let uid = db
            .create(None, &owner, &key, &attributes, &HashSet::new(), "")
            .await
            .expect("create key");
        let real = db.get_object_store("").await.expect("default store");
        db.register_objects_store("hsm::fake", Arc::new(FailingGcmCleanupStore(real, true)))
            .await;
        let all = db
            .find_all(None, None, VENDOR_ID_COSMIAN)
            .await
            .expect("find_all must skip the failing HSM store");
        assert!(all.iter().any(|(found, _, _)| *found == uid));
        let found = db
            .find(None, None, &owner, false, VENDOR_ID_COSMIAN)
            .await
            .expect("find must skip the failing HSM store");
        assert!(found.iter().any(|(found, _, _)| *found == uid));
        // An HSM-only scan (inventory) has nothing else to return: the failure must surface.
        db.find_in_hsm_stores_with_options(
            None,
            None,
            &owner,
            VENDOR_ID_COSMIAN,
            &cosmian_kms_interfaces::FindOptions::default(),
        )
        .await
        .expect_err("an HSM-only find must report the failing HSM store");
    }

    /// A store without its own `find_with_options` cannot evaluate Date ranges: it must
    /// answer nothing rather than rows outside the range.
    #[tokio::test]
    async fn test_default_find_with_options_refuses_date_ranges() {
        let (db, _tmp) = test_db().await;
        let owner = UserId::from("owner@example.com");
        let key = test_key();
        let attributes = key.attributes().expect("key has attributes").clone();
        db.create(None, &owner, &key, &attributes, &HashSet::new(), "")
            .await
            .expect("create key");
        let real = db.get_object_store("").await.expect("default store");
        let store = FailingGcmCleanupStore(real, false);
        let options = cosmian_kms_interfaces::FindOptions {
            date_ranges: vec![cosmian_kmip::kmip_2_1::kmip_operations::LocateDateRange {
                attribute_name: "Initial Date".to_owned(),
                start: OffsetDateTime::UNIX_EPOCH,
                end: OffsetDateTime::UNIX_EPOCH + Duration::from_secs(3600),
            }],
            ..Default::default()
        };
        let found = store
            .find_with_options(None, None, &owner, false, VENDOR_ID_COSMIAN, &options)
            .await
            .expect("find_with_options");
        assert!(found.is_empty(), "date range ignored: {found:?}");
        let all = store
            .find_all_with_options(None, None, VENDOR_ID_COSMIAN, &options)
            .await
            .expect("find_all_with_options");
        assert!(all.is_empty(), "date range ignored: {all:?}");
    }

    /// Create a key and warm its object, unwrapped (plaintext) and rotate-name cache entries.
    async fn create_cached_key(db: &Database, owner: &UserId) -> (String, Object) {
        let key = test_key();
        let attributes = key.attributes().expect("key has attributes").clone();
        let uid = db
            .create(None, owner, &key, &attributes, &HashSet::new(), "")
            .await
            .expect("create key");
        db.retrieve_object(&uid)
            .await
            .expect("retrieve key")
            .expect("key exists");
        let unwrapped =
            create_symmetric_key_kmip_object(VENDOR_ID_COSMIAN, &[1_u8; 32], &attributes)
                .expect("build unwrapped key");
        db.unwrapped_cache
            .insert(uid.clone(), &key, unwrapped)
            .await
            .expect("cache unwrapped key");
        db.rotate_name_cache
            .insert(&uid, None, owner, vec![(uid.clone(), attributes)])
            .await;
        assert!(db.object_cache.get(&uid).await.is_some());
        assert!(
            db.unwrapped_cache
                .peek(&uid, &key)
                .await
                .expect("peek")
                .is_some()
        );
        (uid, key)
    }

    /// The object and rotate-name cache entries of `uid` are gone.
    async fn assert_object_evicted(db: &Database, uid: &str, owner: &UserId) {
        assert!(
            db.object_cache.get(uid).await.is_none(),
            "object cache still holds {uid}"
        );
        assert!(
            db.rotate_name_cache.get(uid, None, owner).await.is_none(),
            "rotate-name cache still lists {uid}"
        );
    }

    /// The object, rotate-name and unwrapped (plaintext key) cache entries of `uid` are gone.
    async fn assert_evicted_with_secret(db: &Database, uid: &str, key: &Object, owner: &UserId) {
        assert_object_evicted(db, uid, owner).await;
        assert!(
            db.unwrapped_cache
                .peek(uid, key)
                .await
                .expect("peek")
                .is_none(),
            "unwrapped cache still holds the plaintext of {uid}"
        );
    }

    fn assert_injected(result: crate::error::DbResult<impl std::fmt::Debug>) {
        let err = result.expect_err("the injected counter cleanup failure must be reported");
        assert!(
            err.to_string().contains(INJECTED_GCM_FAILURE),
            "unexpected error: {err}"
        );
    }

    /// A committed `delete` evicts every cache entry even when the counter cleanup fails.
    #[tokio::test]
    async fn test_delete_evicts_caches_when_gcm_cleanup_fails() {
        let (_tmp, db) = db_with_failing_gcm_cleanup().await;
        let owner = UserId::from("owner@example.com");
        let (uid, key) = create_cached_key(&db, &owner).await;

        assert_injected(db.delete(&uid).await);

        assert_evicted_with_secret(&db, &uid, &key, &owner).await;
        assert!(db.retrieve_object(&uid).await.expect("retrieve").is_none());
    }

    /// A committed destruction evicts every cache entry, including the plaintext key,
    /// even when the counter cleanup fails.
    #[tokio::test]
    async fn test_destroy_state_evicts_caches_when_gcm_cleanup_fails() {
        let (_tmp, db) = db_with_failing_gcm_cleanup().await;
        let owner = UserId::from("owner@example.com");
        let (uid, key) = create_cached_key(&db, &owner).await;

        assert_injected(db.update_state(&uid, State::Destroyed).await);

        assert_evicted_with_secret(&db, &uid, &key, &owner).await;
        let stored = db
            .retrieve_object(&uid)
            .await
            .expect("retrieve")
            .expect("key exists");
        assert_eq!(stored.state(), State::Destroyed);
    }

    /// A committed atomic batch evicts every operation, not only those before the first
    /// failing counter cleanup.
    #[tokio::test]
    async fn test_atomic_evicts_all_operations_when_gcm_cleanup_fails() {
        let (_tmp, db) = db_with_failing_gcm_cleanup().await;
        let owner = UserId::from("owner@example.com");
        let (deleted, deleted_key) = create_cached_key(&db, &owner).await;
        let (destroyed, destroyed_key) = create_cached_key(&db, &owner).await;
        let (deactivated, _) = create_cached_key(&db, &owner).await;

        assert_injected(
            db.atomic(
                &owner,
                &[
                    AtomicOperation::Delete(deleted.clone()),
                    AtomicOperation::UpdateState((destroyed.clone(), State::Destroyed_Compromised)),
                    AtomicOperation::UpdateState((deactivated.clone(), State::Deactivated)),
                ],
            )
            .await,
        );

        assert_evicted_with_secret(&db, &deleted, &deleted_key, &owner).await;
        assert_evicted_with_secret(&db, &destroyed, &destroyed_key, &owner).await;
        assert_object_evicted(&db, &deactivated, &owner).await;
        assert!(
            db.retrieve_object(&deleted)
                .await
                .expect("retrieve")
                .is_none()
        );
        for (uid, state) in [
            (&destroyed, State::Destroyed_Compromised),
            (&deactivated, State::Deactivated),
        ] {
            let stored = db
                .retrieve_object(uid)
                .await
                .expect("retrieve")
                .expect("object exists");
            assert_eq!(stored.state(), state, "stored state of {uid}");
        }
    }
}

#[cfg(test)]
mod characterization_tests {
    //! Characterization tests pinning the BASE behavior of `Database::atomic` and of the cache
    //! parameters threaded through `Database::instantiate` (sqlite backend).

    use std::{
        collections::{HashMap, HashSet},
        num::NonZeroUsize,
        time::Duration,
    };

    use cosmian_kmip::{
        kmip_0::kmip_types::State,
        kmip_2_1::{
            extra::VENDOR_ID_COSMIAN, kmip_attributes::Attributes, kmip_objects::Object,
            kmip_types::CryptographicAlgorithm, requests::create_symmetric_key_kmip_object,
        },
    };
    use cosmian_kms_interfaces::{AtomicOperation, UserId};
    use tempfile::TempDir;

    use super::Database;
    use crate::core::MainDbParams;

    /// The ONLY place that calls `Database::instantiate` (its signature changes upstream).
    async fn instantiate_db(
        max_age: Duration,
        max_size: usize,
        max_ttl: Option<Duration>,
        disabled: bool,
    ) -> (TempDir, Database) {
        let tmp = TempDir::new().unwrap();
        let db = Database::instantiate(
            &MainDbParams::Sqlite(tmp.path().to_path_buf(), None),
            false,
            HashMap::new(),
            crate::core::CacheParams {
                max_age,
                max_size: NonZeroUsize::new(max_size).unwrap(),
                max_ttl,
                disabled,
            },
            None,
            None,
        )
        .await
        .unwrap();
        (tmp, db)
    }

    async fn test_db() -> (TempDir, Database) {
        instantiate_db(Duration::from_secs(1), 100, None, false).await
    }

    fn key(fill: u8) -> Object {
        create_symmetric_key_kmip_object(
            VENDOR_ID_COSMIAN,
            &[fill; 32],
            &Attributes {
                cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
                ..Attributes::default()
            },
        )
        .unwrap()
    }

    fn attrs(object: &Object) -> Attributes {
        object.attributes().unwrap().clone()
    }

    #[tokio::test]
    async fn characterization_atomic_empty_operations_returns_empty_vec() {
        let (_tmp, db) = test_db().await;
        let owner = UserId::from("owner@example.com");
        let ids = db.atomic(&owner, &[]).await.unwrap();
        assert_eq!(ids, Vec::<String>::new());
    }

    #[tokio::test]
    async fn characterization_atomic_empty_operations_on_fresh_db_leaves_it_empty() {
        let (_tmp, db) = test_db().await;
        let owner = UserId::from("owner@example.com");
        db.atomic(&owner, &[]).await.unwrap();
        assert_eq!(db.count_all_non_destroyed_objects().await.unwrap(), 0);
    }

    #[tokio::test]
    async fn characterization_atomic_create_two_objects_returns_ids_in_order() {
        let (_tmp, db) = test_db().await;
        let owner = UserId::from("owner@example.com");
        let (k1, k2) = (key(1), key(2));
        let operations = vec![
            AtomicOperation::Create((
                "char-b".to_owned(),
                owner.clone(),
                k1.clone(),
                attrs(&k1),
                HashSet::new(),
                String::new(),
            )),
            AtomicOperation::Create((
                "char-a".to_owned(),
                owner.clone(),
                k2.clone(),
                attrs(&k2),
                HashSet::from(["tag-1".to_owned()]),
                String::new(),
            )),
        ];
        let ids = db.atomic(&owner, &operations).await.unwrap();
        assert_eq!(ids, vec!["char-b".to_owned(), "char-a".to_owned()]);

        let a = db.retrieve_object("char-a").await.unwrap().unwrap();
        assert_eq!(a.id(), "char-a");
        assert_eq!(a.owner(), "owner@example.com");
        assert_eq!(a.state(), State::PreActive);
        let b = db.retrieve_object("char-b").await.unwrap().unwrap();
        assert_eq!(b.id(), "char-b");
        assert_eq!(b.state(), State::PreActive);
        assert_eq!(db.count_all_non_destroyed_objects().await.unwrap(), 2);
    }

    #[tokio::test]
    async fn characterization_atomic_mixed_operations_returns_ids_and_applies_effects() {
        let (_tmp, db) = test_db().await;
        let owner = UserId::from("owner@example.com");
        let (k1, k2, k3, k4) = (key(1), key(2), key(3), key(4));

        let ids = db
            .atomic(
                &owner,
                &[
                    AtomicOperation::Create((
                        "char-1".to_owned(),
                        owner.clone(),
                        k1.clone(),
                        attrs(&k1),
                        HashSet::new(),
                        String::new(),
                    )),
                    AtomicOperation::Create((
                        "char-2".to_owned(),
                        owner.clone(),
                        k2.clone(),
                        attrs(&k2),
                        HashSet::new(),
                        String::new(),
                    )),
                ],
            )
            .await
            .unwrap();
        assert_eq!(ids, vec!["char-1".to_owned(), "char-2".to_owned()]);

        // warm the object cache so that the atomic mutations must invalidate it
        let before = db.retrieve_object("char-1").await.unwrap().unwrap();
        assert_eq!(before.state(), State::PreActive);
        assert!(db.object_cache().get("char-1").await.is_some());

        let ids = db
            .atomic(
                &owner,
                &[
                    AtomicOperation::UpdateState(("char-1".to_owned(), State::Active)),
                    AtomicOperation::UpdateObject((
                        "char-2".to_owned(),
                        k4.clone(),
                        attrs(&k4),
                        None,
                    )),
                    AtomicOperation::Upsert((
                        "char-3".to_owned(),
                        k3.clone(),
                        attrs(&k3),
                        Some(HashSet::new()),
                        State::Active,
                        String::new(),
                    )),
                    AtomicOperation::Delete("char-2".to_owned()),
                ],
            )
            .await
            .unwrap();
        assert_eq!(
            ids,
            vec![
                "char-1".to_owned(),
                "char-2".to_owned(),
                "char-3".to_owned(),
                "char-2".to_owned()
            ]
        );

        assert!(db.object_cache().get("char-1").await.is_none());
        let after = db.retrieve_object("char-1").await.unwrap().unwrap();
        assert_eq!(after.state(), State::Active);
        assert!(db.retrieve_object("char-2").await.unwrap().is_none());
        let c3 = db.retrieve_object("char-3").await.unwrap().unwrap();
        assert_eq!(c3.state(), State::Active);
        assert_eq!(db.count_all_non_destroyed_objects().await.unwrap(), 2);
    }

    #[tokio::test]
    async fn characterization_atomic_first_operation_selects_store_and_rejects_reserved_uid_anywhere()
     {
        let (_tmp, db) = test_db().await;
        let owner = UserId::from("owner@example.com");
        let k = key(5);
        let operations = vec![
            AtomicOperation::Delete("does-not-exist".to_owned()),
            AtomicOperation::Create((
                "*".to_owned(),
                owner.clone(),
                k.clone(),
                attrs(&k),
                HashSet::new(),
                String::new(),
            )),
        ];
        let err = db.atomic(&owner, &operations).await.unwrap_err();
        assert_eq!(
            err.to_string(),
            "Invalid Request: '*' is a reserved identifier and cannot be used as an object unique identifier"
        );
    }

    #[tokio::test]
    async fn characterization_instantiate_sqlite_disabled_unwrapped_cache() {
        let (_tmp, db) = instantiate_db(Duration::from_secs(3600), 100, None, true).await;
        let (wrapped, unwrapped) = (key(1), key(2));
        db.unwrapped_cache()
            .insert("uid".to_owned(), &wrapped, unwrapped)
            .await
            .unwrap();
        assert!(
            db.unwrapped_cache()
                .peek("uid", &wrapped)
                .await
                .unwrap()
                .is_none()
        );
        // the object cache is NOT affected by the `disabled` flag
        assert!(db.object_cache().get("uid").await.is_none());
    }

    #[tokio::test]
    async fn characterization_instantiate_sqlite_enabled_unwrapped_cache() {
        let (_tmp, db) = instantiate_db(Duration::from_secs(3600), 100, None, false).await;
        let (wrapped, unwrapped) = (key(1), key(2));
        db.unwrapped_cache()
            .insert("uid".to_owned(), &wrapped, unwrapped.clone())
            .await
            .unwrap();
        assert_eq!(
            db.unwrapped_cache().peek("uid", &wrapped).await.unwrap(),
            Some(unwrapped)
        );
    }

    #[tokio::test]
    async fn characterization_instantiate_sqlite_max_ttl_applies_to_both_caches() {
        let (_tmp, db) = instantiate_db(
            Duration::from_secs(3600),
            100,
            Some(Duration::from_millis(300)),
            false,
        )
        .await;
        let owner = UserId::from("owner@example.com");
        let k = key(1);
        db.create(
            Some("ttl-uid".to_owned()),
            &owner,
            &k,
            &attrs(&k),
            &HashSet::new(),
            "",
        )
        .await
        .unwrap();
        db.retrieve_object("ttl-uid").await.unwrap().unwrap();
        assert!(db.object_cache().get("ttl-uid").await.is_some());
        let (wrapped, unwrapped) = (key(1), key(2));
        db.unwrapped_cache()
            .insert("ttl-uid".to_owned(), &wrapped, unwrapped)
            .await
            .unwrap();
        assert!(
            db.unwrapped_cache()
                .peek("ttl-uid", &wrapped)
                .await
                .unwrap()
                .is_some()
        );

        tokio::time::sleep(Duration::from_millis(900)).await;
        assert!(db.object_cache().get("ttl-uid").await.is_none());
        assert!(
            db.unwrapped_cache()
                .peek("ttl-uid", &wrapped)
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn characterization_instantiate_sqlite_without_max_ttl_keeps_entries() {
        let (_tmp, db) = instantiate_db(Duration::from_secs(3600), 100, None, false).await;
        let owner = UserId::from("owner@example.com");
        let k = key(1);
        db.create(
            Some("keep-uid".to_owned()),
            &owner,
            &k,
            &attrs(&k),
            &HashSet::new(),
            "",
        )
        .await
        .unwrap();
        db.retrieve_object("keep-uid").await.unwrap().unwrap();
        tokio::time::sleep(Duration::from_millis(900)).await;
        assert!(db.object_cache().get("keep-uid").await.is_some());
    }

    #[tokio::test]
    async fn characterization_instantiate_sqlite_main_db_kind() {
        let (_tmp, db) = test_db().await;
        assert_eq!(db.main_db_kind(), crate::MainDbKind::Sqlite);
    }
}
