//! In-memory concurrent cache for `retrieve_object` results.
//!
//! Eliminates repeated SQLite/PostgreSQL round-trips when the same key is used
//! for many consecutive cryptographic operations (the hot-path pattern in
//! production workloads like encryption-as-a-service).
//!
//! The cache uses [`moka::future::Cache`] which provides **lock-free concurrent
//! reads** via a sharded concurrent `HashMap` — multiple async tasks can call
//! [`ObjectCache::get`] simultaneously with no serialization, giving linear
//! throughput scaling with CPU count.
//!
//! Each entry stores an `Arc<ObjectWithMetadata>` together with a TTLV
//! fingerprint of the wrapped object.  The fingerprint enables
//! [`ObjectCache::validate_cache`] to detect stale entries when the underlying
//! DB object changes without going through the normal invalidation path (e.g.
//! a direct DB write from another process).  It also acts as a defense-in-depth
//! mechanism: a corrupted cache entry is rejected rather than silently used.
//!
//! Time-to-idle eviction and LRU capacity limits are delegated entirely to moka.

use std::{
    num::NonZeroUsize,
    sync::Arc,
    time::{Duration, Instant},
};

use cosmian_kmip::kmip_2_1::kmip_objects::Object;
use cosmian_kms_interfaces::ObjectWithMetadata;
use moka::future::Cache;

use crate::{core::fingerprinter::Fingerprinter, error::DbResult};

/// Default bounded revalidation interval for cross-node consistency checks on cache hits.
///
/// Cache hits within this interval skip the DB query entirely, preserving hot-path throughput.
/// When an entry is older than this interval, its state is checked against the DB.
pub(crate) const DEFAULT_REVALIDATION_INTERVAL: Duration = Duration::from_secs(2);

/// An entry in the object cache: the object together with the fingerprint of
/// its key material at insertion time and the timestamp of last DB state validation.
#[derive(Clone)]
struct CachedEntry {
    owm: Arc<ObjectWithMetadata>,
    fingerprint: u64,
    last_validated: Instant,
}
/// Concurrent cache for recently retrieved `ObjectWithMetadata`.
///
/// Backed by [`moka::future::Cache`] — [`get`][ObjectCache::get] is lock-free,
/// so concurrent reads from many Actix-web worker threads do not serialize on a
/// global `RwLock`.
pub struct ObjectCache {
    fingerprinter: Fingerprinter,
    inner: Cache<String, CachedEntry>,
}

impl ObjectCache {
    /// Create a new object cache.
    ///
    /// * `max_age` — time-to-idle: entries are evicted after this duration
    ///   without access.
    /// * `max_size` — maximum number of entries before LRU eviction kicks in.
    /// * `max_ttl` — optional absolute time-to-live; when set, an entry expires
    ///   at `min(last_access + max_age, insert_time + max_ttl)`.
    #[must_use]
    pub fn new(max_age: Duration, max_size: NonZeroUsize, max_ttl: Option<Duration>) -> Self {
        let mut builder = Cache::builder()
            .max_capacity(u64::try_from(max_size.get()).unwrap_or(u64::MAX))
            .time_to_idle(max_age);
        if let Some(ttl) = max_ttl {
            builder = builder.time_to_live(ttl);
        }
        Self {
            fingerprinter: Fingerprinter::new(),
            inner: builder.build(),
        }
    }

    /// Look up a cached object by UID.
    ///
    /// Returns `Some(owm)` on cache hit, `None` on miss.
    ///
    /// Uses moka's lock-free concurrent hash table — never blocks concurrent
    /// callers, even when other tasks are inserting or invalidating entries.
    /// Returns a cheap `Arc` clone — callers that need to mutate (e.g. unwrap
    /// key material) can call `Arc::unwrap_or_clone()` at the point of mutation.
    /// Look up a cached object by UID, returning the cached entry along with whether
    /// it needs revalidation based on `revalidation_interval`.
    ///
    /// Returns `Some((owm, needs_revalidation))` on cache hit, `None` on miss.
    pub async fn get_with_validation_status(
        &self,
        uid: &str,
        revalidation_interval: Duration,
    ) -> Option<(Arc<ObjectWithMetadata>, bool)> {
        self.inner.get(uid).await.map(|e| {
            let needs_revalidation = e.last_validated.elapsed() >= revalidation_interval;
            (e.owm, needs_revalidation)
        })
    }

    /// Look up a cached object by UID.
    ///
    /// Returns `Some(owm)` on cache hit, `None` on miss.
    pub async fn get(&self, uid: &str) -> Option<Arc<ObjectWithMetadata>> {
        self.inner.get(uid).await.map(|e| e.owm)
    }

    /// Mark a cached entry as validated against the DB, updating its `last_validated` timestamp.
    pub async fn touch_validated(&self, uid: &str) {
        if let Some(mut entry) = self.inner.get(uid).await {
            entry.last_validated = Instant::now();
            self.inner.insert(uid.to_owned(), entry).await;
        }
    }

    /// Validate the cache entry for `uid` against the current object from the DB.
    ///
    /// If the fingerprint of the cached entry differs from the fingerprint of
    /// `current_object`, the entry is invalidated so the next `get` will
    /// trigger a fresh DB fetch.  A match is a no-op (the entry stays warm).
    ///
    /// Call this whenever a fresh DB copy of the object is available (e.g.
    /// after a forced re-fetch) to detect out-of-band mutations.
    pub async fn validate_cache(&self, uid: &str, current_object: &Object) -> DbResult<()> {
        if let Some(entry) = self.inner.get(uid).await
            && entry.fingerprint != self.fingerprinter.fingerprint(current_object)?
        {
            self.inner.invalidate(uid).await;
        }
        Ok(())
    }

    /// Insert or update a cached object.
    pub async fn insert(&self, uid: String, owm: ObjectWithMetadata) -> DbResult<()> {
        let fingerprint = self.fingerprinter.fingerprint(owm.object())?;
        self.inner
            .insert(
                uid,
                CachedEntry {
                    owm: Arc::new(owm),
                    fingerprint,
                    last_validated: Instant::now(),
                },
            )
            .await;
        Ok(())
    }

    /// Insert or update a cached object from an existing `Arc`.
    ///
    /// Avoids an extra `Arc::new` allocation when the caller already holds an
    /// `Arc<ObjectWithMetadata>` (e.g. from `retrieve_object_arc` on cache miss).
    pub async fn insert_arc(&self, uid: String, owm: Arc<ObjectWithMetadata>) -> DbResult<()> {
        let fingerprint = self.fingerprinter.fingerprint(owm.object())?;
        self.inner
            .insert(
                uid,
                CachedEntry {
                    owm,
                    fingerprint,
                    last_validated: Instant::now(),
                },
            )
            .await;
        Ok(())
    }

    /// Invalidate a single entry (called on mutations).
    pub async fn invalidate(&self, uid: &str) {
        self.inner.invalidate(uid).await;
    }

    /// Drop every entry.
    pub fn clear_all(&self) {
        self.inner.invalidate_all();
    }
}

#[cfg(test)]
mod tests {
    use std::{num::NonZeroUsize, time::Duration};

    use cosmian_kmip::{
        kmip_0::kmip_types::State,
        kmip_2_1::{
            kmip_attributes::Attributes,
            kmip_objects::{Object, OpaqueObject},
            kmip_types::OpaqueDataType,
        },
    };
    use cosmian_kms_interfaces::ObjectWithMetadata;

    use super::ObjectCache;

    fn make_owm(uid: &str) -> ObjectWithMetadata {
        ObjectWithMetadata::new(
            uid.to_owned(),
            Object::OpaqueObject(OpaqueObject {
                opaque_data_type: OpaqueDataType::Unknown,
                // Embed the uid so every make_owm call produces a distinct object
                // (fingerprint covers all bytes, including opaque_data_value).
                opaque_data_value: uid.as_bytes().to_vec(),
            }),
            "test-owner".to_owned(),
            State::Active,
            Attributes::default(),
            String::new(),
        )
    }

    fn cache(max_age: Duration) -> ObjectCache {
        ObjectCache::new(
            max_age,
            NonZeroUsize::new(1000).expect("1000 is non-zero"),
            None,
        )
    }

    #[tokio::test]
    async fn test_cache_miss_on_empty() {
        let c = cache(Duration::from_secs(60));
        assert!(c.get("uid-1").await.is_none());
    }

    #[tokio::test]
    async fn test_insert_then_hit() {
        let c = cache(Duration::from_secs(60));
        c.insert("uid-1".to_owned(), make_owm("uid-1"))
            .await
            .unwrap();
        assert!(c.get("uid-1").await.is_some());
    }

    #[tokio::test]
    async fn test_invalidate_removes_entry() {
        let c = cache(Duration::from_secs(60));
        c.insert("uid-2".to_owned(), make_owm("uid-2"))
            .await
            .unwrap();
        c.invalidate("uid-2").await;
        assert!(c.get("uid-2").await.is_none());
    }

    #[tokio::test]
    async fn test_max_age_eviction() {
        // Very short TTI so moka evicts quickly (moka checks TTI eagerly on get).
        let c = cache(Duration::from_millis(50));
        c.insert("uid-3".to_owned(), make_owm("uid-3"))
            .await
            .unwrap();
        // Wait long enough for the TTI to have lapsed.
        tokio::time::sleep(Duration::from_millis(300)).await;
        // moka checks TTI at get-time and returns None for expired entries.
        assert!(c.get("uid-3").await.is_none());
    }

    #[tokio::test]
    async fn test_lru_eviction_cleans_timestamps() {
        let c = cache(Duration::from_secs(60));
        c.insert("uid-a".to_owned(), make_owm("uid-a"))
            .await
            .unwrap();
        c.insert("uid-b".to_owned(), make_owm("uid-b"))
            .await
            .unwrap();
        c.invalidate("uid-a").await;

        assert!(c.get("uid-a").await.is_none());
        assert!(c.get("uid-b").await.is_some());
    }

    #[tokio::test]
    async fn test_validate_cache_no_op_on_same_object() {
        let c = cache(Duration::from_secs(60));
        let owm = make_owm("uid-v");
        c.insert("uid-v".to_owned(), owm.clone()).await.unwrap();
        // Same object → fingerprints match → entry stays.
        c.validate_cache("uid-v", owm.object()).await.unwrap();
        assert!(c.get("uid-v").await.is_some());
    }

    #[tokio::test]
    async fn test_validate_cache_invalidates_on_changed_object() {
        let c = cache(Duration::from_secs(60));
        c.insert("uid-v2".to_owned(), make_owm("uid-v2"))
            .await
            .unwrap();
        // Different object → fingerprints differ → entry evicted.
        let other = make_owm("uid-other");
        c.validate_cache("uid-v2", other.object()).await.unwrap();
        assert!(c.get("uid-v2").await.is_none());
    }
}

#[cfg(test)]
mod characterization_tests {
    //! Characterization tests pinning the BASE capacity / expiry behavior of [`ObjectCache::new`].

    use std::{num::NonZeroUsize, time::Duration};

    use cosmian_kmip::{
        kmip_0::kmip_types::State,
        kmip_2_1::{
            kmip_attributes::Attributes,
            kmip_objects::{Object, OpaqueObject},
            kmip_types::OpaqueDataType,
        },
    };
    use cosmian_kms_interfaces::ObjectWithMetadata;

    use super::ObjectCache;

    fn make_owm(uid: &str) -> ObjectWithMetadata {
        ObjectWithMetadata::new(
            uid.to_owned(),
            Object::OpaqueObject(OpaqueObject {
                opaque_data_type: OpaqueDataType::Unknown,
                opaque_data_value: uid.as_bytes().to_vec(),
            }),
            "test-owner".to_owned(),
            State::Active,
            Attributes::default(),
            String::new(),
        )
    }

    fn size(n: usize) -> NonZeroUsize {
        NonZeroUsize::new(n).unwrap()
    }

    #[tokio::test]
    async fn characterization_object_cache_new_capacity_is_max_size() {
        let cache = ObjectCache::new(Duration::from_secs(3600), size(2), None);
        for i in 0..10 {
            let uid = format!("uid-{i}");
            cache.insert(uid.clone(), make_owm(&uid)).await.unwrap();
        }
        cache.inner.run_pending_tasks().await;
        assert_eq!(cache.inner.entry_count(), 2);
    }

    #[tokio::test]
    async fn characterization_object_cache_new_capacity_one() {
        let cache = ObjectCache::new(Duration::from_secs(3600), size(1), None);
        for i in 0..5 {
            let uid = format!("uid-{i}");
            cache.insert(uid.clone(), make_owm(&uid)).await.unwrap();
        }
        cache.inner.run_pending_tasks().await;
        assert_eq!(cache.inner.entry_count(), 1);
    }

    #[tokio::test]
    async fn characterization_object_cache_new_large_capacity_keeps_all() {
        let cache = ObjectCache::new(Duration::from_secs(3600), size(usize::MAX), None);
        for i in 0..20 {
            let uid = format!("uid-{i}");
            cache.insert(uid.clone(), make_owm(&uid)).await.unwrap();
        }
        cache.inner.run_pending_tasks().await;
        assert_eq!(cache.inner.entry_count(), 20);
        for i in 0..20 {
            assert!(cache.get(&format!("uid-{i}")).await.is_some());
        }
    }

    #[tokio::test]
    async fn characterization_object_cache_new_max_ttl_expires_hot_entry() {
        let cache = ObjectCache::new(
            Duration::from_secs(3600),
            size(100),
            Some(Duration::from_millis(300)),
        );
        cache
            .insert("hot".to_owned(), make_owm("hot"))
            .await
            .unwrap();
        assert!(cache.get("hot").await.is_some());
        tokio::time::sleep(Duration::from_millis(900)).await;
        assert!(cache.get("hot").await.is_none());
    }

    #[tokio::test]
    async fn characterization_object_cache_new_without_max_ttl_keeps_entry() {
        let cache = ObjectCache::new(Duration::from_secs(3600), size(100), None);
        cache
            .insert("cold".to_owned(), make_owm("cold"))
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(900)).await;
        assert!(cache.get("cold").await.is_some());
    }
}
