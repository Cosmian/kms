use std::{
    collections::{HashMap, HashSet, hash_map::Entry},
    sync::{
        Arc, LazyLock,
        atomic::{AtomicI64, Ordering},
    },
};

use async_trait::async_trait;
use cosmian_findex::{Findex, IndexADT, MemoryEncryptionLayer, generic_decode, generic_encode};
use cosmian_kmip::{
    kmip_0::kmip_types::{ErrorReason, State},
    kmip_2_1::{
        KmipOperation,
        extra::tagging::{SYSTEM_TAG_CERTIFICATE, SYSTEM_TAG_CERTIFICATE_SERIAL_PREFIX},
        kmip_attributes::Attributes,
        kmip_objects::{Object, ObjectType},
        kmip_operations::LocateDateRange,
        kmip_types::UniqueIdentifier,
    },
};
use cosmian_kms_crypto::{
    crypto::{KmsRng, password_derivation::derive_key_from_password},
    reexport::cosmian_crypto_core::{FixedSizeCBytes, Secret, SymmetricKey, kdf256},
};
use cosmian_kms_interfaces::{
    AtomicOperation, EventDeadLetterRow, EventSubscriptionRow, FindOptions, GCM_MAX_INVOCATIONS,
    InterfaceError, InterfaceResult, KeyInventoryBucket, ObjectHandle, ObjectWithMetadata,
    ObjectsStore, PermissionsStore, UserId,
};
use cosmian_logger::{debug, error, trace, warn};
use cosmian_sse_memories::{ADDRESS_LENGTH, Address, RedisMemory};
use redis::{Script, aio::ConnectionManager};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use uuid::Uuid;

use super::{
    FINDEX_KEY_LENGTH,
    objects_db::{
        ACTIVE_KEY_COUNT_KEY, DB_KEY_LENGTH, KeyScan, LIVE_COUNT_KEY, ObjectsDB, RedisDbObject,
        SCAN_BATCH_HINT, attribute_keyword, keywords_from_attributes,
    },
    permissions::PermissionDB,
};
use crate::{
    db_error,
    error::{DbError, DbResult},
    stores::{
        REDIS_WITH_FINDEX_MASTER_KEY_LENGTH,
        attribute_index::{Predicate, criteria, matches},
        migrate::{Migrate, MigrationStep, certificate_serial_tag},
        redis::{
            findex::{CUSTOM_WORD_LENGTH, FindexRedis, IndexedValue, Keyword},
            objects_db::{AtomicScriptOutcome, ScriptOp},
            permissions::{FindexUserId, ObjectUid},
        },
    },
};

/// Objects whose `attr::` keywords one backfill chunk inserts together: bounds the memory of the
/// keyword map while sharing one Findex insert between the objects carrying the same keyword.
const ATTRIBUTE_INDEX_BACKFILL_CHUNK: usize = 1000;

const REDIS_WITH_FINDEX_MASTER_KEY_DERIVATION_SALT: &[u8; 16] = b"rediswithfindex_";
const REDIS_WITH_FINDEX_MASTER_DB_KEY_DERIVATION_SALT: &[u8; 2] = b"db";

/// Adds ARGV[1] to the AES-GCM invocation count in KEYS[1] unless the result exceeds ARGV[2];
/// returns the new count, or nil (nothing reserved) when it would exceed the cap.
/// Lua numbers are doubles, exact up to 2^53, so they hold the 2^32 cap.
const RESERVE_GCM_INVOCATIONS_LUA: &str = "
local total = tonumber(redis.call('GET', KEYS[1]) or '0') + tonumber(ARGV[1])
if total > tonumber(ARGV[2]) then return false end
redis.call('SET', KEYS[1], total)
return total
";

/// JSON form of a ceremony record in Redis. The field order is the serialized order: it is
/// persisted, so it must not change.
#[derive(Serialize, Deserialize)]
struct CeremonyRecord {
    sealed: Option<String>,
    revoked_at: Option<String>,
    revoked_by: Option<String>,
}

/// JSON form of an expiry-warning claim in Redis.
#[derive(Serialize, Deserialize)]
struct ExpiryWarning {
    threshold_days: i64,
    warned_at: i64,
}

/// JSON form of a CRL record in Redis. The field order is the serialized order: it is
/// persisted, so it must not change.
#[derive(Serialize, Deserialize)]
struct CrlRecord {
    crl_der: Option<Vec<u8>>,
    crl_number: Option<u64>,
    generated_at: Option<String>,
    next_update: Option<String>,
}

static RESERVE_GCM_INVOCATIONS_SCRIPT: LazyLock<Script> =
    LazyLock::new(|| Script::new(RESERVE_GCM_INVOCATIONS_LUA));

/// Reserve a NIST800-108-C derivation tuple (`KEYS[1]`, set once, never deleted) and raise the
/// highest counter of its keyset, label and length (`KEYS[2]`) to `ARGV[1]`, atomically.
/// Returns 1 when reserved, 0 when the tuple was already reserved.
const RESERVE_DERIVATION_LUA: &str = "
if not redis.call('SET', KEYS[1], '1', 'NX') then return 0 end
local max = tonumber(redis.call('GET', KEYS[2]) or '-1')
if tonumber(ARGV[1]) > max then redis.call('SET', KEYS[2], ARGV[1]) end
return 1
";

static RESERVE_DERIVATION_SCRIPT: LazyLock<Script> =
    LazyLock::new(|| Script::new(RESERVE_DERIVATION_LUA));

/// Store the CRL record `ARGV[1]` at `KEYS[1]` unless the stored record has a CRL Number ≥
/// `ARGV[2]` (decimal), atomically. Returns 1 when stored, 0 when the stored CRL was kept.
/// The numbers are compared as digit strings (length, then lexical order): Lua numbers are
/// doubles, inexact above 2^53. `serde_json` writes `crl_number` without leading zeros, and a
/// record without a number (written before the field existed) is replaced.
const UPSERT_CRL_LUA: &str = r#"
local cur = redis.call('GET', KEYS[1])
if cur then
  local n = string.match(cur, '"crl_number":(%d+)')
  if n and (#n > #ARGV[2] or (#n == #ARGV[2] and n >= ARGV[2])) then return 0 end
end
redis.call('SET', KEYS[1], ARGV[1])
return 1
"#;

static UPSERT_CRL_SCRIPT: LazyLock<Script> = LazyLock::new(|| Script::new(UPSERT_CRL_LUA));

/// `derivation_reservations::<length>::<counter>::<label digest>::<master uid>`: the fixed-shape
/// parts first, so the free-form UID (which holds `::`) cannot make two keys collide.
fn derivation_reservation_key(
    master_uid: &str,
    label_digest: &str,
    length_bits: u32,
    counter: u32,
) -> String {
    format!("derivation_reservations::{length_bits}::{counter}::{label_digest}::{master_uid}")
}

/// `derivation_max_counter::<length>::<label digest>::<keyset base>`.
fn derivation_max_counter_key(keyset_base: &str, label_digest: &str, length_bits: u32) -> String {
    format!("derivation_max_counter::{length_bits}::{label_digest}::{keyset_base}")
}

const GCM_INVOCATIONS_KEY_PREFIX: &str = "gcm_invocations::";

fn gcm_invocations_key(uid: &str) -> String {
    format!("{GCM_INVOCATIONS_KEY_PREFIX}{uid}")
}

/// Redis hash holding the event subscriptions (field = id, value = sealed JSON row).
const EVENT_SUBSCRIPTIONS_KEY: &str = "events:subscriptions";
/// Redis hash holding the event dead letters (field = id, value = sealed JSON row).
const EVENT_DEAD_LETTERS_KEY: &str = "events:dead_letters";
/// Redis hash holding the rotation warnings already sent (field = object uid, value = sealed
/// JSON `{threshold_days, warned_at}`).
const EVENT_EXPIRY_WARNINGS_KEY: &str = "events:expiry_warnings";

/// AAD of a sealed event-hash value: binds it to its hash and field, so a value cannot be
/// moved to another entry.
fn event_aad(key: &str, field: &str) -> String {
    format!("\0{key}\0{field}")
}

/// Sets field ARGV[1] of hash KEYS[1] to ARGV[3] (empty: deletes it) only if it still holds
/// ARGV[2] (empty: absent). Returns 1 when done, 0 when another writer changed the field first.
const HASH_FIELD_CAS_LUA: &str = "
if (redis.call('HGET', KEYS[1], ARGV[1]) or '') ~= ARGV[2] then return 0 end
if ARGV[3] == '' then redis.call('HDEL', KEYS[1], ARGV[1]) else redis.call('HSET', KEYS[1], ARGV[1], ARGV[3]) end
return 1
";

static HASH_FIELD_CAS_SCRIPT: LazyLock<Script> = LazyLock::new(|| Script::new(HASH_FIELD_CAS_LUA));

/// Returns `true` when an object's state counts toward the live-object total.
///
/// `Destroyed` and `Destroyed_Compromised` are terminal states — the object is
/// no longer usable and should not appear in the `kms.objects.total` gauge.
#[inline]
const fn is_live(state: State) -> bool {
    !matches!(state, State::Destroyed | State::Destroyed_Compromised)
}

/// Returns `true` when `object_type` is a key type counted by `kms.keys.active.count`.
///
/// Key types: `SymmetricKey`, `PrivateKey`, `PublicKey`, `SplitKey`.
/// Excluded: `Certificate`, `SecretData`, `OpaqueObject`, `PGPKey`, `CertificateRequest`.
#[inline]
const fn is_key_type(object_type: ObjectType) -> bool {
    matches!(
        object_type,
        ObjectType::SymmetricKey
            | ObjectType::PrivateKey
            | ObjectType::PublicKey
            | ObjectType::SplitKey
    )
}

/// Byte length of the master-password KDF salt.
const REDIS_KDF_SALT_LENGTH: usize = 16;

/// Redis key holding the (non-secret) salt of the master-password KDF, 16 raw bytes.
/// Plain key, not an encrypted parameter: it is needed to derive the key that decrypts those.
pub(crate) const REDIS_KDF_SALT_KEY: &str = "kms_kdf_salt";

/// Derive a Redis Master Key from a password and a salt
pub(crate) fn redis_master_key_from_password_with_salt(
    master_password: &str,
    salt: &[u8; REDIS_KDF_SALT_LENGTH],
) -> DbResult<SymmetricKey<REDIS_WITH_FINDEX_MASTER_KEY_LENGTH>> {
    let output_key_material = derive_key_from_password::<REDIS_WITH_FINDEX_MASTER_KEY_LENGTH>(
        salt,
        master_password.as_bytes(),
    )?;

    let master_secret_key: SymmetricKey<REDIS_WITH_FINDEX_MASTER_KEY_LENGTH> =
        SymmetricKey::try_from_slice(&output_key_material)?;

    Ok(master_secret_key)
}

/// Derive a Redis Master Key from a password with the legacy fixed salt (databases created
/// before the per-database salt).
pub fn redis_master_key_from_password(
    master_password: &str,
) -> DbResult<SymmetricKey<REDIS_WITH_FINDEX_MASTER_KEY_LENGTH>> {
    redis_master_key_from_password_with_salt(
        master_password,
        REDIS_WITH_FINDEX_MASTER_KEY_DERIVATION_SALT,
    )
}

/// Read the KDF salt stored in the database, if any.
async fn read_kdf_salt(
    mgr: &mut ConnectionManager,
) -> DbResult<Option<[u8; REDIS_KDF_SALT_LENGTH]>> {
    let stored: Option<Vec<u8>> = redis::cmd("GET")
        .arg(REDIS_KDF_SALT_KEY)
        .query_async(mgr)
        .await
        .map_err(|e| DbError::DatabaseError(format!("Failed to read the Redis KDF salt: {e}")))?;
    stored
        .map(|bytes| {
            <[u8; REDIS_KDF_SALT_LENGTH]>::try_from(bytes.as_slice()).map_err(|_e| {
                DbError::DatabaseError(format!(
                    "The Redis KDF salt '{REDIS_KDF_SALT_KEY}' must be {REDIS_KDF_SALT_LENGTH} \
                     bytes, got {}",
                    bytes.len()
                ))
            })
        })
        .transpose()
}

/// Derive the master key of the database at `redis_url` from `password`.
///
/// The salt is stored in the database (`kms_kdf_salt`). A database created by an older KMS
/// (it holds data but no salt) keeps the legacy fixed salt, which is then recorded; an empty
/// database gets a random salt. Concurrent instances converge on the first salt written.
pub(crate) async fn redis_master_key_for_database(
    redis_url: &str,
    password: &str,
) -> DbResult<SymmetricKey<REDIS_WITH_FINDEX_MASTER_KEY_LENGTH>> {
    let mut mgr = ConnectionManager::new(redis::Client::open(redis_url)?).await?;
    let salt = if let Some(salt) = read_kdf_salt(&mut mgr).await? {
        salt
    } else {
        let dbsize: usize = redis::cmd("DBSIZE")
            .query_async(&mut mgr)
            .await
            .map_err(|e| DbError::DatabaseError(format!("Failed to get Redis DB size: {e}")))?;
        let mut candidate = *REDIS_WITH_FINDEX_MASTER_KEY_DERIVATION_SALT;
        if dbsize == 0 {
            KmsRng::new().fill_public_bytes(&mut candidate)?;
        }
        let written: Option<String> = redis::cmd("SET")
            .arg(REDIS_KDF_SALT_KEY)
            .arg(&candidate[..])
            .arg("NX")
            .query_async(&mut mgr)
            .await
            .map_err(|e| {
                DbError::DatabaseError(format!("Failed to write the Redis KDF salt: {e}"))
            })?;
        if written.is_some() {
            candidate
        } else {
            // another instance won the race
            read_kdf_salt(&mut mgr).await?.ok_or_else(|| {
                DbError::DatabaseError("The Redis KDF salt disappeared during startup".to_owned())
            })?
        }
    };
    redis_master_key_from_password_with_salt(password, &salt)
}

fn intersect_all_refs<'a>(sets: &'a Vec<HashSet<&'a IndexedValue>>) -> HashSet<&'a IndexedValue> {
    sets.iter()
        .cloned()
        .reduce(|acc, set| acc.intersection(&set).copied().collect())
        .unwrap_or_else(HashSet::new)
}

pub(crate) async fn init_findex_redis(
    findex_key: &Secret<FINDEX_KEY_LENGTH>,
    redis_url: &str,
) -> DbResult<FindexRedis> {
    let redis_memory =
        RedisMemory::<Address<ADDRESS_LENGTH>, [u8; CUSTOM_WORD_LENGTH]>::new_with_url(redis_url)
            .await?;

    let encrypted_redis_memory = MemoryEncryptionLayer::new(findex_key, redis_memory);

    Ok(Findex::new(
        encrypted_redis_memory,
        generic_encode,
        generic_decode,
    ))
}

#[derive(Clone)]
pub(crate) struct RedisWithFindex {
    pub(crate) mgr: ConnectionManager,
    objects_db: Arc<ObjectsDB>,
    permission_db: PermissionDB,
    findex: Arc<FindexRedis>,
    /// 32-byte key used to derive per-user obfuscated ceremony Redis key names.
    ceremony_derivation_key: [u8; 32],
    /// Obfuscated Redis SET key tracking the set of currently-active CO usernames.
    /// Used for efficient `is_any_crypto_officer_activated` without scanning all keys.
    ceremony_active_cos_key: String,
    /// Key inventory and deactivation dates from the last full scan, refreshed
    /// by `reconcile_counts`; `None` until the first scan.
    key_scan: Arc<tokio::sync::RwLock<Option<KeyScan>>>,
    /// Active startup migration lease token, fencing `DbParameters` writes while held.
    pub(crate) migration_lock_token: Arc<std::sync::Mutex<Option<String>>>,
    /// Highest `purge_before` the expiry warnings were purged with: a warning tick passes one
    /// cutoff for all its keys, so the full-hash purge runs once per cutoff, not once per claim.
    expiry_purged_before: Arc<AtomicI64>,
}

/// How a `UidState`'s physical write must be guarded.
enum Precondition {
    /// Key must not already exist (`AtomicOperation::Create`).
    Create,
    /// Key must still equal the raw bytes read into `baseline_raw` when this
    /// uid was first touched in the current attempt.
    Cas,
}

/// Accumulated state for one uid across every `AtomicOperation` in a batch
/// that touches it, within a single attempt of `RedisWithFindex::try_atomic`.
struct UidState {
    precondition: Precondition,
    /// Raw ciphertext read at first touch (`None` = uid was absent). Used as
    /// the CAS baseline; irrelevant for `Precondition::Create`.
    baseline_raw: Option<Vec<u8>>,
    /// Decoded baseline — used for Findex keyword diffing.
    baseline: Option<RedisDbObject>,
    /// Working value after the operations applied so far. `None` means the
    /// uid is absent / deleted when the attempt commits.
    current: Option<RedisDbObject>,
}

/// Outcome of one `try_atomic` attempt.
enum AtomicAttempt {
    Committed(Vec<String>),
    /// A `Cas` precondition lost a race with a concurrent writer; retry the
    /// whole attempt with fresh baselines.
    Retry,
}

/// Keyword-index change for one uid; `new == None` means the object is deleted.
struct IndexDiff<'a> {
    uid: &'a str,
    old: HashSet<Keyword>,
    new: Option<HashSet<Keyword>>,
}

/// Working state of one `try_atomic` attempt: per-uid state plus the net
/// counter deltas to apply once the batch commits.
#[derive(Default)]
struct Attempt {
    uids: HashMap<String, UidState>,
    /// Net change of the live-object counter.
    live_delta: i64,
    /// Net change of the non-destroyed-key counter.
    active_key_delta: i64,
}

impl Attempt {
    /// Record a liveness change of `delta` for an object; key-type objects also
    /// move the active-key counter.
    const fn add_live(&mut self, delta: i64, is_key: bool) {
        self.live_delta += delta;
        if is_key {
            self.active_key_delta += delta;
        }
    }
}

/// Upper bound on whole-batch retries after lost CAS races.
const MAX_ATOMIC_CAS_ATTEMPTS: u32 = 64;

/// Upper bound on in-place retries of the post-commit Findex index writes.
const INDEX_WRITE_ATTEMPTS: u32 = 3;

/// Capped linear backoff with random jitter: `attempt` ms (max 8) plus 0..=that
/// again, so writers hammering one uid de-synchronise.
fn retry_backoff(attempt: u32) -> std::time::Duration {
    let base = u64::from(attempt.min(8));
    // A v4 UUID is a cheap source of OS randomness (no extra dependency).
    let jitter = u64::try_from(Uuid::new_v4().as_u128() % u128::from(base + 1)).unwrap_or(0);
    std::time::Duration::from_millis(base + jitter)
}

/// The acting user, which `Create`/`Upsert` need to own the written object.
fn require_user(user: Option<&UserId>) -> DbResult<&UserId> {
    user.ok_or_else(|| db_error!("a user is required to create or upsert an object"))
}

/// Translate the final per-uid working state into the Redis script operations
/// and the keyword-index changes to apply once the script commits.
fn build_batch(states: &HashMap<String, UidState>) -> (Vec<ScriptOp<'_>>, Vec<IndexDiff<'_>>) {
    let mut script_ops = Vec::with_capacity(states.len());
    let mut index_diffs = Vec::with_capacity(states.len());
    for (uid, state) in states {
        let expected = state.baseline_raw.as_deref();
        match (&state.current, &state.precondition) {
            (Some(value), Precondition::Create) => script_ops.push(ScriptOp::Create { uid, value }),
            (Some(value), Precondition::Cas) => script_ops.push(ScriptOp::Cas {
                uid,
                expected,
                value,
            }),
            (None, Precondition::Cas) => script_ops.push(ScriptOp::Delete { uid, expected }),
            // Created then deleted within the batch: nothing to write or index,
            // but the uid must still have been absent for the `Create` to be valid.
            (None, Precondition::Create) => {
                script_ops.push(ScriptOp::Absent { uid });
                continue;
            }
        }
        index_diffs.push(IndexDiff {
            uid,
            old: state
                .baseline
                .as_ref()
                .map(RedisDbObject::keywords)
                .unwrap_or_default(),
            new: state.current.as_ref().map(RedisDbObject::keywords),
        });
    }
    (script_ops, index_diffs)
}

/// `true` if the stored object still carries every keyword in `keywords`. Used
/// to discard stale Findex hits (the index is written after the object, see
/// `try_atomic`).
fn has_all_keywords<'a>(
    object: &RedisDbObject,
    keywords: impl IntoIterator<Item = &'a Keyword>,
) -> bool {
    let stored = object.keywords();
    keywords.into_iter().all(|keyword| stored.contains(keyword))
}

/// `true` if `uid` is the requested unique identifier, or the filter has none.
fn has_requested_uid(uid: &str, attributes: Option<&Attributes>) -> bool {
    !matches!(
        attributes.and_then(|a| a.unique_identifier.as_ref()),
        Some(UniqueIdentifier::TextString(wanted)) if wanted != uid
    )
}

impl RedisWithFindex {
    /// `value` sealed under the database key, bound to `key` and `field`.
    fn seal_event<T: Serialize>(&self, key: &str, field: &str, value: &T) -> DbResult<Vec<u8>> {
        self.objects_db.seal(
            event_aad(key, field).as_bytes(),
            &serde_json::to_vec(value)?,
        )
    }

    /// Inverse of [`Self::seal_event`]; `None` (logged) when the value does not open or parse.
    fn open_event<T: DeserializeOwned>(&self, key: &str, field: &str, sealed: &[u8]) -> Option<T> {
        let plaintext = self
            .objects_db
            .open(event_aad(key, field).as_bytes(), sealed)
            .inspect_err(|e| warn!("Skipping unreadable entry {field} of {key}: {e}"))
            .ok()?;
        serde_json::from_slice(&plaintext)
            .inspect_err(|e| warn!("Skipping unparsable entry {field} of {key}: {e}"))
            .ok()
    }

    /// `HSET key field value`, the JSON value sealed under the database key.
    async fn hset_sealed<T: Serialize>(
        &self,
        key: &str,
        field: &str,
        value: &T,
    ) -> InterfaceResult<()> {
        let sealed = self.seal_event(key, field, value)?;
        redis::cmd("HSET")
            .arg(key)
            .arg(field)
            .arg(sealed)
            .query_async::<()>(&mut self.mgr.clone())
            .await
            .map_err(|e| InterfaceError::Default(format!("Redis HSET {key} failed: {e}")))
    }

    /// `HGETALL key`, every value opened; entries that fail to open or parse are skipped.
    async fn hgetall_sealed<T: DeserializeOwned>(&self, key: &str) -> InterfaceResult<Vec<T>> {
        let sealed: HashMap<String, Vec<u8>> = redis::cmd("HGETALL")
            .arg(key)
            .query_async(&mut self.mgr.clone())
            .await
            .map_err(|e| InterfaceError::Default(format!("Redis HGETALL {key} failed: {e}")))?;
        Ok(sealed
            .into_iter()
            .filter_map(|(field, value)| self.open_event(key, &field, &value))
            .collect())
    }

    /// Deletes the expiry warnings of `scanned` (a raw `HGETALL` snapshot) recorded before
    /// `purge_before`. Compare-and-delete: an entry rewritten since the snapshot (a fresh claim
    /// by another instance) stays. Housekeeping only: failures are logged, never returned.
    async fn purge_expiry_warnings(&self, scanned: HashMap<String, Vec<u8>>, purge_before: i64) {
        const KEY: &str = EVENT_EXPIRY_WARNINGS_KEY;
        for (field, raw) in scanned {
            let stale = self
                .open_event::<ExpiryWarning>(KEY, &field, &raw)
                .is_some_and(|w| w.warned_at < purge_before);
            if stale {
                let deleted: Result<u8, _> = HASH_FIELD_CAS_SCRIPT
                    .key(KEY)
                    .arg(&field)
                    .arg(raw)
                    .arg("")
                    .invoke_async(&mut self.mgr.clone())
                    .await;
                if let Err(e) = deleted {
                    warn!("Failed to purge an old expiry warning: {e}");
                }
            }
        }
    }

    /// `HDEL key field`; whether the field existed.
    async fn hdel(&self, key: &str, field: &str) -> InterfaceResult<bool> {
        let removed: u64 = redis::cmd("HDEL")
            .arg(key)
            .arg(field)
            .query_async(&mut self.mgr.clone())
            .await
            .map_err(|e| InterfaceError::Default(format!("Redis HDEL {key} failed: {e}")))?;
        Ok(removed > 0)
    }

    /// All the stored event dead letters, unordered; unreadable entries are skipped.
    async fn event_dead_letters(&self) -> InterfaceResult<Vec<EventDeadLetterRow>> {
        self.hgetall_sealed(EVENT_DEAD_LETTERS_KEY).await
    }

    /// Locate on the Findex index. The equality criteria are searched as `attr::` keywords; every
    /// criterion (ranges, usage masks, `>=` limits, instance correlation) is then evaluated
    /// exactly on the attributes of the candidates, which also discards stale index hits.
    async fn find_matching(
        &self,
        researched_attributes: Option<&Attributes>,
        state: Option<State>,
        user: &UserId,
        user_must_be_owner: bool,
        vendor_id: &str,
        date_ranges: &[LocateDateRange],
    ) -> InterfaceResult<Vec<(String, State, Attributes)>> {
        let no_attributes = Attributes::default();
        let criteria = criteria(
            researched_attributes.unwrap_or(&no_attributes),
            vendor_id,
            date_ranges,
        )?;
        let mut keywords = researched_attributes.map_or_else(HashSet::new, |attributes| {
            let tags = attributes.get_tags(vendor_id);
            trace!("find: tags: {tags:?}");
            let mut keywords = tags
                .iter()
                .map(|tag| Keyword::from(tag.as_bytes()))
                .collect::<HashSet<Keyword>>();
            // index some of the attributes
            keywords.extend(keywords_from_attributes(attributes));
            keywords
        });
        // keywords searched in the index, in addition to the ones every candidate must hold
        let mut search_keywords = keywords.clone();
        for leaf in criteria.iter().flat_map(|c| &c.leaves) {
            if let Predicate::Eq(value) = &leaf.pred {
                search_keywords.insert(Keyword::from(
                    format!("attr::{}\u{1f}{value}", leaf.name).as_bytes(),
                ));
            }
        }
        if user_must_be_owner {
            trace!("find: user must be owner");
            keywords.insert(Keyword::from(user.as_bytes()));
            search_keywords.insert(Keyword::from(user.as_bytes()));
        }
        // if the user is not the owner, we need to check the permissions
        let permissions: HashMap<String, _> = if user_must_be_owner {
            HashMap::new()
        } else {
            self.permission_db
                .list_user_permissions(&FindexUserId(user.as_str().to_owned()))
                .await?
                .into_iter()
                .map(|(k, v)| (k.0, v))
                .collect()
        };

        let uids = if search_keywords.is_empty() {
            // Nothing is searchable (an empty filter, or only ranges): the candidates are the
            // objects the user owns or was granted.
            let owned = self
                .findex
                .search(&Keyword::from(user.as_bytes()))
                .await
                .map_err(|e| db_error!("Error while searching for owner: {e}"))?;
            let mut uids = owned
                .iter()
                .map(|uid| {
                    String::from_utf8(uid.to_vec())
                        .map_err(|e| db_error!("Invalid uid. Error: {e}"))
                })
                .collect::<DbResult<HashSet<String>>>()?;
            uids.extend(permissions.keys().cloned());
            uids
        } else {
            // search the keywords in the index
            let mut uids_per_keyword = HashMap::with_capacity(search_keywords.len());
            for keyword in &search_keywords {
                let search_result = self
                    .findex
                    .search(keyword)
                    .await
                    .map_err(|e| db_error!("Error while searching for tags: {e}"))?;
                uids_per_keyword.insert(keyword, search_result);
            }
            let indexed_values_set: Vec<HashSet<&IndexedValue>> = uids_per_keyword
                .values()
                .map(|set| set.iter().collect::<HashSet<_>>())
                .collect();
            // we want the intersection of all the results
            intersect_all_refs(&indexed_values_set)
                .into_iter()
                .collect::<HashSet<&IndexedValue>>()
                .into_iter()
                .map(|uid| {
                    String::from_utf8(uid.to_vec())
                        .map_err(|e| db_error!("Invalid uid. Error: {e}"))
                })
                .collect::<DbResult<HashSet<String>>>()?
        };
        trace!("find: uids before permissions: {:?}", uids);

        // fetch the corresponding objects
        let redis_db_objects = self.objects_db.objects_get(&uids).await?;
        let mut rows = Vec::new();
        for (uid, redis_db_object) in redis_db_objects {
            if !(has_all_keywords(&redis_db_object, &keywords)
                && has_requested_uid(&uid, researched_attributes)
                && state.is_none_or(|state| redis_db_object.state == state)
                && (redis_db_object.owner == *user || permissions.contains_key(&uid)))
            {
                continue;
            }
            if !criteria.is_empty() && !matches(&redis_db_object.index_entries()?, &criteria) {
                continue;
            }
            rows.push(Self::found_row(uid, &redis_db_object));
        }
        Ok(rows)
    }

    /// Locate for `CryptoOfficer`: no user filter, so a full scan of the object store.
    async fn find_all_matching(
        &self,
        researched_attributes: Option<&Attributes>,
        state: Option<State>,
        vendor_id: &str,
        date_ranges: &[LocateDateRange],
    ) -> InterfaceResult<Vec<(String, State, Attributes)>> {
        let no_attributes = Attributes::default();
        let criteria = criteria(
            researched_attributes.unwrap_or(&no_attributes),
            vendor_id,
            date_ranges,
        )?;
        let tags = researched_attributes.map_or_else(HashSet::new, |a| a.get_tags(vendor_id));
        // Redis does not support a bypass-all-user-filtering scan via Findex.
        // Fall back to a full SCAN of the object store and filter by attributes/state.
        let mut rows = Vec::new();
        for (uid, obj) in self.objects_db.scan_all_objects().await? {
            if state.is_some_and(|s| obj.state != s)
                || !has_requested_uid(&uid, researched_attributes)
            {
                continue;
            }
            if !tags.is_empty() {
                // The stored tag set is the reference (see `retrieve_tags`); the JSON copy in
                // the attributes can be stale. Only objects written before the tag set was
                // stored fall back to the copy.
                let obj_tags = obj.tags.as_ref().map_or_else(
                    || {
                        std::borrow::Cow::Owned(
                            obj.object
                                .attributes()
                                .map(|a| a.get_tags(vendor_id))
                                .unwrap_or_default(),
                        )
                    },
                    std::borrow::Cow::Borrowed,
                );
                if !tags.iter().all(|t| obj_tags.contains(t)) {
                    continue;
                }
            }
            if !criteria.is_empty() && !matches(&obj.index_entries()?, &criteria) {
                continue;
            }
            rows.push(Self::found_row(uid, &obj));
        }
        Ok(rows)
    }

    /// The stored metadata attributes, like the SQL stores return; the key block ones are only a
    /// fallback for records written without them.
    fn found_row(uid: String, object: &RedisDbObject) -> (String, State, Attributes) {
        let mut attributes = object.attributes.as_ref().map_or_else(
            || object.object.attributes().cloned().unwrap_or_default(),
            Clone::clone,
        );
        attributes.object_type.get_or_insert(object.object_type);
        (uid, object.state, attributes)
    }

    /// Index every attribute of the stored objects under its `attr::` keywords.
    ///
    /// Run at every start, not once: an older KMS (rolling upgrade, or a downgrade followed by an
    /// upgrade) writes objects without the keywords, which no equality filter could ever find
    /// again. Re-inserting an indexed keyword is idempotent.
    pub(crate) async fn backfill_attribute_index(&self) -> DbResult<()> {
        let objects = self.objects_db.scan_all_objects().await?;
        for chunk in objects.chunks(ATTRIBUTE_INDEX_BACKFILL_CHUNK) {
            let mut by_keyword: HashMap<Keyword, Vec<IndexedValue>> = HashMap::new();
            for (uid, object) in chunk {
                let uid = IndexedValue::from(uid.as_bytes());
                for entry in object.index_entries()? {
                    by_keyword
                        .entry(attribute_keyword(&entry))
                        .or_default()
                        .push(uid.clone());
                }
            }
            for (keyword, uids) in by_keyword {
                self.findex.insert(keyword, uids).await?;
            }
        }
        Ok(())
    }

    /// Remove the `attr::` keywords of `uid`, as an older KMS that does not write them leaves
    /// an object (see the reconcile test).
    #[cfg(test)]
    pub(crate) async fn drop_attribute_keywords(&self, uid: &str) -> DbResult<()> {
        let Some(object) = self.objects_db.object_get(uid).await? else {
            return Ok(());
        };
        let indexed = IndexedValue::from(uid.as_bytes());
        for entry in object.index_entries()? {
            self.findex
                .delete(attribute_keyword(&entry), [indexed.clone()])
                .await?;
        }
        Ok(())
    }

    /// Run a full key scan and replace the cached snapshot with it.
    async fn refresh_key_scan(&self) -> DbResult<KeyScan> {
        let scan = self.objects_db.scan_keys().await?;
        *self.key_scan.write().await = Some(scan.clone());
        Ok(scan)
    }

    /// Read the cached key snapshot through `read`, bootstrapping it with a
    /// full scan when no reconcile has run yet.
    async fn with_cached_key_scan<T>(&self, read: impl Fn(&KeyScan) -> T) -> DbResult<T> {
        if let Some(scan) = self.key_scan.read().await.as_ref() {
            return Ok(read(scan));
        }
        Ok(read(&self.refresh_key_scan().await?))
    }

    pub(crate) async fn instantiate(
        redis_url: &str,
        master_key: Secret<REDIS_WITH_FINDEX_MASTER_KEY_LENGTH>,
        clear_database: bool,
    ) -> DbResult<Self> {
        let (redis_with_findex, _applied) = Self::instantiate_at_version(
            redis_url,
            master_key,
            clear_database,
            env!("CARGO_PKG_VERSION"),
        )
        .await?;
        Ok(redis_with_findex)
    }

    pub(crate) async fn instantiate_at_version(
        redis_url: &str,
        master_key: Secret<REDIS_WITH_FINDEX_MASTER_KEY_LENGTH>,
        clear_database: bool,
        target: &str,
    ) -> DbResult<(Self, Vec<MigrationStep>)> {
        // derive a DB Key
        let mut db_key = SymmetricKey::<DB_KEY_LENGTH>::default();
        kdf256!(
            &mut *db_key,
            REDIS_WITH_FINDEX_MASTER_DB_KEY_DERIVATION_SALT,
            &*master_key
        );

        let client = redis::Client::open(redis_url)?;
        let mgr = ConnectionManager::new(client).await?;

        let objects_db = Arc::new(ObjectsDB::new(mgr.clone(), &db_key));

        // there is no mistake in passing the master key to findex - the kdf key derivation is performed upon the creation of the encryption layer (method `new` line 53)
        let findex = Arc::new(init_findex_redis(&master_key, redis_url).await?);

        let permission_db = PermissionDB::new(findex.clone());

        // Derive ceremony key material from the master key.
        // Per-user ceremony record keys are computed at call time using this derivation key.
        // The `ceremony_active_cos_key` is a SET key that tracks active CO usernames.
        let mut ceremony_derivation_key = [0_u8; 32];
        kdf256!(
            &mut ceremony_derivation_key,
            &*master_key,
            b"ceremony_key_derivation"
        );
        let ceremony_active_cos_key =
            Self::derive_ceremony_key_name(&master_key, b"active_cos_set");
        let redis_with_findex = Self {
            mgr,
            objects_db,
            permission_db,
            findex,
            ceremony_derivation_key,
            ceremony_active_cos_key,
            key_scan: Arc::new(tokio::sync::RwLock::new(None)),
            migration_lock_token: Arc::new(std::sync::Mutex::new(None)),
            expiry_purged_before: Arc::new(AtomicI64::new(i64::MIN)),
        };

        let applied = redis_with_findex.bootstrap(clear_database, target).await?;
        Ok((redis_with_findex, applied))
    }

    /// Delete AES-GCM invocation counters whose object no longer exists (HSM keys excepted).
    ///
    /// An older KMS deletes keys without deleting their counters; a reused UID
    /// would otherwise inherit the stale count.
    pub(crate) async fn purge_orphan_gcm_invocations(&self) -> DbResult<()> {
        let map_err = |e: redis::RedisError| {
            DbError::DatabaseError(format!("Failed to purge AES-GCM invocation counters: {e}"))
        };
        let mut cursor: u64 = 0;
        loop {
            let (next_cursor, keys): (u64, Vec<String>) = redis::cmd("SCAN")
                .arg(cursor)
                .arg("MATCH")
                .arg(format!("{GCM_INVOCATIONS_KEY_PREFIX}*"))
                .arg("COUNT")
                .arg(SCAN_BATCH_HINT)
                .query_async(&mut self.mgr.clone())
                .await
                .map_err(map_err)?;
            for key in keys {
                let uid = key
                    .strip_prefix(GCM_INVOCATIONS_KEY_PREFIX)
                    .unwrap_or(key.as_str());
                // an HSM key has no object row: its counter stays
                if uid.starts_with("hsm::") {
                    continue;
                }
                let exists: u64 = redis::cmd("EXISTS")
                    .arg(ObjectsDB::object_key(uid))
                    .query_async(&mut self.mgr.clone())
                    .await
                    .map_err(map_err)?;
                if exists == 0 {
                    redis::cmd("DEL")
                        .arg(&key)
                        .query_async::<()>(&mut self.mgr.clone())
                        .await
                        .map_err(map_err)?;
                }
            }
            cursor = next_cursor;
            if cursor == 0 {
                return Ok(());
            }
        }
    }

    /// Backfill the `wrapped_by::<uid>` Findex index for wrapped objects that
    /// predate that index.
    ///
    /// `find_wrapped_by` (used by key rotation) relies on a `wrapped_by::<uid>`
    /// keyword that newer code writes at insert time. Objects stored by earlier
    /// versions lack it, so they would be invisible to rotation. This method
    /// scans every object once and (re-)inserts the keyword for wrapped ones.
    /// Re-inserting an already-indexed keyword is idempotent; completion markers
    /// are owned by the migration runner.
    pub(crate) async fn backfill_wrapped_by_index(&self) -> DbResult<()> {
        let wrapped = self.objects_db.scan_wrapped_objects().await?;
        for (uid, wrapping_key_uid) in wrapped {
            let keyword = Keyword::from(format!("wrapped_by::{wrapping_key_uid}").as_bytes());
            let indexed_uid = IndexedValue::from(uid.as_bytes());
            self.findex.insert(keyword, [indexed_uid]).await?;
        }
        Ok(())
    }

    /// Add the `_serial=<HEX>` tag to certificates stored before that tag existed.
    ///
    /// Candidates come from the `_cert` Findex keyword. Updating the tags through the normal
    /// atomic path re-indexes the Findex keywords. Completion markers are owned by the
    /// migration runner.
    pub(crate) async fn backfill_certificate_serial_tags(&self) -> DbResult<()> {
        let indexed_uids = self
            .findex
            .search(&Keyword::from(SYSTEM_TAG_CERTIFICATE.as_bytes()))
            .await
            .map_err(|e| db_error!(format!("Error searching certificate keyword: {e:?}")))?;
        for uid in indexed_uids
            .iter()
            .filter_map(|v| String::from_utf8(v.to_vec()).ok())
        {
            let Some(ciphertext) = self.objects_db.object_get_raw(&uid).await? else {
                continue;
            };
            let db_object = match self.objects_db.decrypt_object(&uid, &ciphertext) {
                Ok(db_object) => db_object,
                Err(e) => {
                    warn!(
                        "serial tag backfill: skipping object {uid} that failed to decrypt or deserialize: {e}"
                    );
                    continue;
                }
            };
            let mut tags = db_object.tags.clone().unwrap_or_default();
            if tags
                .iter()
                .any(|tag| tag.starts_with(SYSTEM_TAG_CERTIFICATE_SERIAL_PREFIX))
            {
                continue;
            }
            let Some(tag) = certificate_serial_tag(&uid, &db_object.object) else {
                continue;
            };
            tags.insert(tag);
            match self
                .run_atomic(
                    None,
                    &[AtomicOperation::UpdateObject((
                        uid,
                        db_object.object,
                        db_object.attributes.unwrap_or_default(),
                        Some(tags),
                    ))],
                )
                .await
            {
                // ItemNotFound: deleted since the scan started
                Ok(_) | Err(DbError::ItemNotFound(_)) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    /// Write the state clients already see into the stored attributes and the key block's
    /// embedded attributes (same precedence and destroyed-payload rule as
    /// [`crate::stores::migrate::sync_state_json`]). Only changed records are rewritten, through
    /// the normal atomic path so tags and Findex keywords stay untouched.
    pub(crate) async fn sync_stored_state(&self) -> DbResult<()> {
        // shortcut: loads every object into memory, as the other Redis migration steps do; page it if a Redis deployment exceeds the pod memory.
        for (uid, db_object) in self.objects_db.scan_all_objects().await? {
            let column = db_object.state;
            let mut object = db_object.object;
            let mut attributes = db_object.attributes.unwrap_or_default();
            let state = ObjectWithMetadata::stored_state_precedence(column, attributes.state);
            let mut changed = attributes.state != Some(state);
            attributes.state = Some(state);
            if !matches!(column, State::Destroyed | State::Destroyed_Compromised)
                && let Ok(embedded) = object.attributes_mut()
                && embedded.state != Some(state)
            {
                embedded.state = Some(state);
                changed = true;
            }
            if !changed {
                continue;
            }
            match self
                .run_atomic(
                    None,
                    &[AtomicOperation::UpdateObject((
                        uid,
                        object,
                        attributes,
                        db_object.tags,
                    ))],
                )
                .await
            {
                // ItemNotFound: deleted since the scan started
                Ok(_) | Err(DbError::ItemNotFound(_)) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    /// Test-only accessor to the underlying object store, used to seed a legacy
    /// (unindexed) object when exercising [`Self::backfill_wrapped_by_index`].
    #[cfg(test)]
    pub(crate) fn objects_db(&self) -> &ObjectsDB {
        &self.objects_db
    }

    /// Return the working state of `uid` within this attempt, reading and
    /// recording its baseline from Redis on first touch.
    async fn touch<'a>(
        &self,
        states: &'a mut HashMap<String, UidState>,
        uid: &str,
    ) -> DbResult<&'a mut UidState> {
        let state = match states.entry(uid.to_owned()) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(entry) => {
                let baseline_raw = self.objects_db.object_get_raw(uid).await?;
                let baseline = baseline_raw
                    .as_deref()
                    .map(|raw| self.objects_db.decrypt_object(uid, raw))
                    .transpose()?;
                entry.insert(UidState {
                    precondition: Precondition::Cas,
                    baseline_raw,
                    current: baseline.clone(),
                    baseline,
                })
            }
        };
        Ok(state)
    }

    /// Apply `operations` atomically, retrying the whole batch with fresh
    /// baselines whenever a concurrent writer wins a CAS race. `user` is the
    /// acting user; it is required by `Create`/`Upsert` only.
    async fn run_atomic(
        &self,
        user: Option<&UserId>,
        operations: &[AtomicOperation],
    ) -> DbResult<Vec<String>> {
        for attempt in 0..MAX_ATOMIC_CAS_ATTEMPTS {
            match self.try_atomic(user, operations).await? {
                AtomicAttempt::Committed(uids) => return Ok(uids),
                AtomicAttempt::Retry => tokio::time::sleep(retry_backoff(attempt)).await,
            }
        }
        Err(db_error!(
            "atomic: exceeded {MAX_ATOMIC_CAS_ATTEMPTS} retries due to concurrent modifications"
        ))
    }

    /// One attempt at applying `operations` atomically. Returns `Retry` on a
    /// lost CAS race; any other error (including a `Create` conflict) is
    /// returned directly and must not be retried by the caller.
    ///
    /// Findex keywords and counters are only written after the physical Redis
    /// write is confirmed, so a failed batch leaves no trace.
    async fn try_atomic(
        &self,
        user: Option<&UserId>,
        operations: &[AtomicOperation],
    ) -> DbResult<AtomicAttempt> {
        let mut attempt = Attempt::default();
        for operation in operations {
            self.apply_operation(user, operation, &mut attempt).await?;
        }
        let (script_ops, index_diffs) = build_batch(&attempt.uids);
        match self.objects_db.atomic_script(&script_ops).await? {
            AtomicScriptOutcome::CreateConflict(uid) => Err(DbError::Kmip21Error(
                ErrorReason::Object_Already_Exists,
                format!("object {uid} already exists"),
            )),
            AtomicScriptOutcome::CasConflict => Ok(AtomicAttempt::Retry),
            AtomicScriptOutcome::Committed => {
                let uids: Vec<String> = operations
                    .iter()
                    .map(|op| op.get_object_uid().to_owned())
                    .collect();
                self.after_commit(&uids, &index_diffs, &attempt).await?;
                Ok(AtomicAttempt::Committed(uids))
            }
        }
    }

    /// Fold one operation into the working state of the attempt. Several
    /// operations on the same uid build on each other through `UidState::current`.
    async fn apply_operation(
        &self,
        user: Option<&UserId>,
        operation: &AtomicOperation,
        attempt: &mut Attempt,
    ) -> DbResult<()> {
        match operation {
            AtomicOperation::Create(create) => {
                Self::apply_create(user, create, attempt)?;
            }
            AtomicOperation::Upsert(upsert) => self.apply_upsert(user, upsert, attempt).await?,
            AtomicOperation::UpdateObject((uid, object, attributes, tags)) => {
                self.apply_update(attempt, uid, object, attributes, tags.as_ref(), None)
                    .await?;
            }
            AtomicOperation::UpdateObjectIfVersion((
                uid,
                object,
                attributes,
                tags,
                expected_version,
            )) => {
                self.apply_update(
                    attempt,
                    uid,
                    object,
                    attributes,
                    tags.as_ref(),
                    Some(*expected_version),
                )
                .await?;
            }
            AtomicOperation::CompareAndSwapObject {
                uid,
                expected_version,
                object,
                attributes,
                tags,
            } => {
                let user = require_user(user)?;
                let entry = self.touch(&mut attempt.uids, uid).await?;
                let Some(db_object) = entry.current.as_mut() else {
                    return Err(DbError::Conflict(uid.clone()));
                };
                // Same outcome as PostgreSQL/SQLite, where any mismatch matches no row. A version
                // mismatch is a hard conflict, never a retry (see `apply_update`).
                if db_object.owner != user.as_str()
                    || matches!(
                        db_object.state,
                        State::Destroyed | State::Destroyed_Compromised
                    )
                    || db_object.version != *expected_version
                {
                    return Err(DbError::Conflict(uid.clone()));
                }
                db_object.object = object.as_ref().clone();
                if tags.is_some() {
                    db_object.tags.clone_from(tags);
                }
                db_object.attributes = Some(attributes.clone());
                db_object.version += 1;
            }
            AtomicOperation::UpdateState((uid, state))
            | AtomicOperation::ResetState((uid, state)) => {
                let entry = self.touch(&mut attempt.uids, uid).await?;
                let Some(db_object) = entry.current.as_mut() else {
                    return Err(DbError::ItemNotFound(uid.clone()));
                };
                let liveness_change =
                    i64::from(is_live(*state)) - i64::from(is_live(db_object.state));
                let is_key = is_key_type(db_object.object_type);
                db_object.state = *state;
                db_object.version += 1;
                attempt.add_live(liveness_change, is_key);
            }
            AtomicOperation::Delete(uid) => {
                let entry = self.touch(&mut attempt.uids, uid).await?;
                if let Some(old) = entry.current.take()
                    && is_live(old.state)
                {
                    attempt.add_live(-1, is_key_type(old.object_type));
                }
            }
        }
        Ok(())
    }

    /// `UpdateObject` / `UpdateObjectIfVersion`. The version is checked against the
    /// object loaded in this attempt; a mismatch is a hard `Conflict`, never a retry
    /// (a retry would re-read the new version and silently overwrite the other writer).
    async fn apply_update(
        &self,
        attempt: &mut Attempt,
        uid: &str,
        object: &Object,
        attributes: &Attributes,
        tags: Option<&HashSet<String>>,
        expected_version: Option<u64>,
    ) -> DbResult<()> {
        // State is unchanged by an update — no counter adjustment.
        let entry = self.touch(&mut attempt.uids, uid).await?;
        let Some(db_object) = entry.current.as_mut() else {
            return Err(expected_version.map_or_else(
                || DbError::ItemNotFound(uid.to_owned()),
                |expected| {
                    DbError::Conflict(format!(
                        "object {uid} was deleted concurrently (expected version {expected})"
                    ))
                },
            ));
        };
        if let Some(expected) = expected_version
            && db_object.version != expected
        {
            return Err(DbError::Conflict(format!(
                "object {uid} was modified concurrently: expected version {expected}, found {}",
                db_object.version
            )));
        }
        db_object.object = object.clone();
        if let Some(tags) = tags {
            db_object.tags = Some(tags.clone());
        }
        db_object.attributes = Some(attributes.clone());
        db_object.version += 1;
        Ok(())
    }

    fn apply_create(
        user: Option<&UserId>,
        (uid, _owner, object, attributes, tags, domain): &(
            String,
            UserId,
            Object,
            Attributes,
            HashSet<String>,
            String,
        ),
        attempt: &mut Attempt,
    ) -> DbResult<()> {
        let mut db_object = RedisDbObject::new(
            object.clone(),
            require_user(user)?.as_str().to_owned(),
            attributes.state.unwrap_or(State::PreActive),
            Some(tags.clone()),
            attributes.clone(),
        );
        domain.clone_into(&mut db_object.domain);
        // New objects are always live.
        attempt.add_live(1, is_key_type(db_object.object_type));
        match attempt.uids.get_mut(uid) {
            // Earlier operation in this batch already touched the uid: Create is
            // only valid if that left it absent (e.g. Delete then Create); the
            // earlier precondition is kept.
            Some(entry) if entry.current.is_some() => {
                return Err(DbError::Kmip21Error(
                    ErrorReason::Object_Already_Exists,
                    format!("object {uid} already exists"),
                ));
            }
            Some(entry) => {
                // Delete then Create in one batch: keep the version monotonic.
                db_object.version = entry.baseline.as_ref().map_or(0, |b| b.version + 1);
                entry.current = Some(db_object);
            }
            None => {
                attempt.uids.insert(
                    uid.clone(),
                    UidState {
                        precondition: Precondition::Create,
                        baseline_raw: None,
                        baseline: None,
                        current: Some(db_object),
                    },
                );
            }
        }
        Ok(())
    }

    async fn apply_upsert(
        &self,
        user: Option<&UserId>,
        (uid, object, attributes, tags, state, domain): &(
            String,
            Object,
            Attributes,
            Option<HashSet<String>>,
            State,
            String,
        ),
        attempt: &mut Attempt,
    ) -> DbResult<()> {
        let user = require_user(user)?;
        let entry = self.touch(&mut attempt.uids, uid).await?;
        let old_obj = entry.current.take();
        if let Some(old) = &old_obj
            && old.owner != user.as_str()
        {
            return Err(DbError::Unauthorized(format!(
                "User '{user}' does not own object '{uid}' and cannot overwrite it"
            )));
        }
        let old_live = old_obj.as_ref().map(|o| i64::from(is_live(o.state)));
        let old_key_live = old_obj
            .as_ref()
            .filter(|o| is_key_type(o.object_type))
            .map_or(0, |o| i64::from(is_live(o.state)));
        // `None` tags = keep the current ones (read from the same baseline the
        // CAS guards, so a concurrent change retries).
        let final_tags = tags.clone().unwrap_or_else(|| {
            old_obj
                .as_ref()
                .and_then(|o| o.tags.clone())
                .unwrap_or_default()
        });
        let mut db_object = RedisDbObject::new(
            object.clone(),
            user.as_str().to_owned(),
            *state,
            Some(final_tags),
            attributes.clone(),
        );
        db_object.version = old_obj.as_ref().map_or(0, |o| o.version + 1);
        // An existing object keeps its domain; only a new row takes the operation's.
        db_object.domain = old_obj
            .as_ref()
            .map_or_else(|| domain.clone(), |o| o.domain.clone());
        let new_live = i64::from(is_live(*state));
        let is_key = is_key_type(db_object.object_type);
        entry.current = Some(db_object);
        attempt.live_delta += new_live - old_live.unwrap_or(0);
        if is_key {
            attempt.active_key_delta += new_live - old_key_live;
        }
        Ok(())
    }

    /// Update the Findex index and the counters once the object writes are
    /// committed. Index writes are idempotent, so a transient failure is retried
    /// in place; counters (`INCRBY`) are not, and any drift is corrected by the
    /// periodic `reconcile_counts`.
    async fn after_commit(
        &self,
        uids: &[String],
        index_diffs: &[IndexDiff<'_>],
        attempt: &Attempt,
    ) -> DbResult<()> {
        let mut indexed = Ok(());
        for retry in 0..INDEX_WRITE_ATTEMPTS {
            indexed = self.write_index(index_diffs).await;
            if indexed.is_ok() {
                break;
            }
            tokio::time::sleep(retry_backoff(retry)).await;
        }
        if let Err(e) = indexed {
            error!(
                "atomic: objects {uids:?} were committed but the Findex index could not be \
                 updated after {INDEX_WRITE_ATTEMPTS} attempts (index needs repair): {e}"
            );
            return Err(e);
        }
        if let Err(e) = self.objects_db.adjust_live_count(attempt.live_delta).await {
            warn!("atomic: live-object counter not updated for {uids:?} (reconcile will fix): {e}");
        }
        if let Err(e) = self
            .objects_db
            .adjust_active_key_count(attempt.active_key_delta)
            .await
        {
            warn!("atomic: active-key counter not updated for {uids:?} (reconcile will fix): {e}");
        }
        Ok(())
    }

    /// Write the keyword-index changes of a committed batch.
    async fn write_index(&self, index_diffs: &[IndexDiff<'_>]) -> DbResult<()> {
        for IndexDiff { uid, old, new } in index_diffs {
            let removes_keywords = if let Some(new) = new {
                self.update_findex_keywords(uid, old, new).await?;
                !old.is_subset(new)
            } else {
                self.delete_findex_keywords(uid, old).await?;
                !old.is_empty()
            };
            // Post-commit index writers can interleave: a concurrent writer's
            // late removal may delete a keyword the final object still has.
            // Re-insert from fresh state so every removal is followed by a
            // re-insert (extra keywords are filtered on read).
            if removes_keywords {
                self.reconcile_findex_keywords(uid).await?;
            }
        }
        Ok(())
    }

    /// Update Findex index entries: insert new keywords, delete stale ones.
    async fn update_findex_keywords(
        &self,
        uid: &str,
        old_keywords: &HashSet<Keyword>,
        new_keywords: &HashSet<Keyword>,
    ) -> DbResult<()> {
        self.push_keywords(
            uid,
            new_keywords.iter().cloned(),
            old_keywords.difference(new_keywords).cloned(),
        )
        .await
    }

    /// Delete all Findex index entries for the given object.
    async fn delete_findex_keywords(&self, uid: &str, keywords: &HashSet<Keyword>) -> DbResult<()> {
        self.push_keywords(uid, std::iter::empty(), keywords.iter().cloned())
            .await
    }

    /// Insert `uid` under `insert` and remove it from `delete`, all pushes in flight together:
    /// each keyword is its own Findex vector, so the pushes are independent and cost about one
    /// round trip instead of one each. The first error is returned; the remaining pushes are
    /// aborted (index writes are idempotent and `after_commit` retries the whole diff).
    async fn push_keywords(
        &self,
        uid: &str,
        insert: impl IntoIterator<Item = Keyword>,
        delete: impl IntoIterator<Item = Keyword>,
    ) -> DbResult<()> {
        let value = IndexedValue::from(uid.as_bytes());
        let mut tasks = tokio::task::JoinSet::new();
        for keyword in insert {
            let (findex, value) = (Arc::clone(&self.findex), value.clone());
            tasks.spawn(async move { findex.insert(keyword, [value]).await });
        }
        for keyword in delete {
            let (findex, value) = (Arc::clone(&self.findex), value.clone());
            tasks.spawn(async move { findex.delete(keyword, [value]).await });
        }
        while let Some(joined) = tasks.join_next().await {
            joined.map_err(|e| db_error!(format!("Findex push task failed: {e}")))??;
        }
        Ok(())
    }

    /// Re-insert the Findex keywords of the object currently stored under `uid`
    /// (no-op if it is absent). Repairs keywords wrongly removed by a racing writer.
    async fn reconcile_findex_keywords(&self, uid: &str) -> DbResult<()> {
        let Some(current) = self.objects_db.object_get(uid).await? else {
            return Ok(());
        };
        self.push_keywords(uid, current.keywords(), std::iter::empty())
            .await
    }

    // ── Ceremony helpers ────────────────────────────────────────────────────

    /// Derive an obfuscated Redis key name for a ceremony role using SHAKE-256.
    fn derive_ceremony_key_name(
        master_key: &Secret<REDIS_WITH_FINDEX_MASTER_KEY_LENGTH>,
        role: &[u8],
    ) -> String {
        let mut hash = [0_u8; 8]; // 8 bytes → 16 hex chars
        kdf256!(&mut hash, &**master_key, b"ceremony_key_name", role);
        format!("c:{}", hex::encode(hash))
    }

    /// Derive an obfuscated Redis key name for a per-user ceremony record.
    fn derive_per_user_ceremony_key_name(&self, role: &str, user: &str) -> String {
        let mut hash = [0_u8; 8];
        let input = format!("{role}:{user}");
        kdf256!(&mut hash, &self.ceremony_derivation_key, input.as_bytes());
        format!("c:{}", hex::encode(hash))
    }

    /// Store a sealed ceremony record under the given Redis key.
    ///
    /// The record is a JSON object `{ "sealed": "<base64>", "revoked_at": null, "revoked_by": null }`.
    async fn store_ceremony_record(
        &self,
        redis_key: &str,
        sealed_record: &str,
    ) -> InterfaceResult<()> {
        let value = serde_json::to_string(&CeremonyRecord {
            sealed: Some(sealed_record.to_owned()),
            revoked_at: None,
            revoked_by: None,
        })
        .map_err(|e| InterfaceError::Default(format!("Failed to serialize ceremony: {e}")))?;
        redis::cmd("SET")
            .arg(redis_key)
            .arg(value)
            .query_async::<()>(&mut self.mgr.clone())
            .await
            .map_err(|e| InterfaceError::Default(format!("Failed to store ceremony: {e}")))?;
        Ok(())
    }

    /// Retrieve the sealed ceremony record from Redis, returning `None` if absent or revoked.
    async fn load_ceremony_record(&self, redis_key: &str) -> InterfaceResult<Option<String>> {
        let raw: Option<String> = redis::cmd("GET")
            .arg(redis_key)
            .query_async(&mut self.mgr.clone())
            .await
            .map_err(|e| InterfaceError::Default(format!("Failed to read ceremony: {e}")))?;
        match raw {
            None => Ok(None),
            Some(json_str) => {
                let record: CeremonyRecord = serde_json::from_str(&json_str).map_err(|e| {
                    InterfaceError::Default(format!("Failed to parse ceremony record: {e}"))
                })?;
                // If revoked_at is set, treat as non-existent (revoked).
                if record.revoked_at.is_some() {
                    return Ok(None);
                }
                Ok(record.sealed)
            }
        }
    }

    /// Revoke the ceremony record at `redis_key` by setting `revoked_at` and `revoked_by`.
    async fn revoke_ceremony_record(
        &self,
        redis_key: &str,
        revoked_by: &str,
    ) -> InterfaceResult<()> {
        let raw: Option<String> = redis::cmd("GET")
            .arg(redis_key)
            .query_async(&mut self.mgr.clone())
            .await
            .map_err(|e| InterfaceError::Default(format!("Failed to read ceremony: {e}")))?;
        if let Some(json_str) = raw {
            let mut record: CeremonyRecord = serde_json::from_str(&json_str).map_err(|e| {
                InterfaceError::Default(format!("Failed to parse ceremony record: {e}"))
            })?;
            record.revoked_at = Some("revoked".to_owned());
            record.revoked_by = Some(revoked_by.to_owned());
            // Erase the sealed record: a revoked ceremony must not be revivable by
            // clearing `revoked_at`.
            record.sealed = Some(String::new());
            let updated = serde_json::to_string(&record).map_err(|e| {
                InterfaceError::Default(format!("Failed to serialize ceremony record: {e}"))
            })?;
            redis::cmd("SET")
                .arg(redis_key)
                .arg(updated)
                .query_async::<()>(&mut self.mgr.clone())
                .await
                .map_err(|e| InterfaceError::Default(format!("Failed to update ceremony: {e}")))?;
        }
        Ok(())
    }
}

#[async_trait(?Send)]
impl ObjectsStore for RedisWithFindex {
    /// Insert the given Object in the database.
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
    ) -> InterfaceResult<String> {
        let uid = uid.unwrap_or_else(|| Uuid::new_v4().to_string());
        let operation = AtomicOperation::Create((
            uid.clone(),
            owner.clone(),
            object.clone(),
            attributes.clone(),
            tags.clone(),
            domain.to_owned(),
        ));
        self.run_atomic(Some(owner), &[operation]).await?;
        Ok(uid)
    }

    /// Retrieve objects from the database.
    ///
    /// The `uid` parameter can be either a `uid` or a comma-separated list of tags
    /// in a JSON array.
    async fn retrieve(&self, uid: &str) -> InterfaceResult<Option<ObjectWithMetadata>> {
        Ok(self.objects_db.object_get(uid).await.map(|o| {
            o.map(|o| {
                ObjectWithMetadata::new(
                    uid.to_owned(),
                    o.object,
                    o.owner,
                    o.state,
                    o.attributes.unwrap_or_default(),
                    o.domain,
                )
                .with_version(o.version)
            })
        })?)
    }

    /// Retrieve the tags of the object with the given `uid`
    async fn retrieve_tags(&self, uid: &str) -> InterfaceResult<HashSet<String>> {
        Ok(self
            .objects_db
            .object_get(uid)
            .await?
            .map(|o| o.tags.unwrap_or_default())
            .unwrap_or_default())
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
    ) -> InterfaceResult<()> {
        let operation = AtomicOperation::UpdateObject((
            uid.to_owned(),
            object.clone(),
            attributes.clone(),
            tags.cloned(),
        ));
        self.run_atomic(None, &[operation]).await?;
        Ok(())
    }

    async fn update_state(&self, uid: &str, state: State) -> InterfaceResult<()> {
        self.run_atomic(
            None,
            &[AtomicOperation::UpdateState((uid.to_owned(), state))],
        )
        .await?;
        Ok(())
    }

    async fn delete(&self, uid: &str) -> InterfaceResult<()> {
        self.run_atomic(None, &[AtomicOperation::Delete(uid.to_owned())])
            .await?;
        Ok(())
    }

    async fn atomic(
        &self,
        user: &UserId,
        operations: &[AtomicOperation],
    ) -> InterfaceResult<Vec<String>> {
        Ok(self.run_atomic(Some(user), operations).await?)
    }

    /// Test if an object identified by its `uid` is currently owned by `owner`
    async fn is_object_owned_by(&self, uid: &str, owner: &UserId) -> InterfaceResult<bool> {
        let object = self
            .objects_db
            .object_get(uid)
            .await?
            .ok_or_else(|| DbError::ItemNotFound(uid.to_owned()))?;
        Ok(object.owner == *owner)
    }

    async fn get_parameter(&self, name: &'static str) -> InterfaceResult<Option<String>> {
        Ok(self.objects_db.get_parameter(name).await?)
    }

    async fn set_parameter(&self, name: &'static str, value: &str) -> InterfaceResult<()> {
        Ok(self.objects_db.set_parameter(name, value).await?)
    }

    async fn get_or_insert_parameter(
        &self,
        name: &'static str,
        value: &str,
    ) -> InterfaceResult<String> {
        Ok(self.objects_db.get_or_insert_parameter(name, value).await?)
    }

    async fn list_uids_for_tags(&self, tags: &HashSet<String>) -> InterfaceResult<HashSet<String>> {
        let tag_keywords = tags
            .iter()
            .map(|tag| Keyword::from(tag.as_bytes()))
            .collect::<HashSet<Keyword>>();
        // find the indexed values that match at least one of the tags
        let mut uids_per_keyword = HashMap::with_capacity(tag_keywords.len());
        for keyword in &tag_keywords {
            let search_result = self
                .findex
                .search(keyword)
                .await
                .map_err(|e| db_error!(format!("Error while searching for tags: {e:?}")))?;
            uids_per_keyword.insert(keyword, search_result);
        }
        // convert to a vector of references to avoid cloning later on
        let indexed_values_set: Vec<HashSet<&IndexedValue>> = uids_per_keyword
            .values()
            .map(|set| set.iter().collect::<HashSet<_>>())
            .collect();
        // we want the intersection of all the results
        let uids = intersect_all_refs(&indexed_values_set)
            .into_iter()
            .collect::<HashSet<&IndexedValue>>();
        let uids = uids
            .into_iter()
            .map(|uid| {
                String::from_utf8(uid.to_vec())
                    .map_err(|e| db_error!(format!("Invalid uid. Error: {e:?}")))
            })
            .collect::<DbResult<HashSet<String>>>()?;
        // The index is updated after the object write, so a concurrent tag change
        // can leave a stale hit: keep only objects that really carry every tag.
        Ok(self
            .objects_db
            .objects_get(&uids)
            .await?
            .into_iter()
            .filter(|(_, object)| has_all_keywords(object, &tag_keywords))
            .map(|(uid, _)| uid)
            .collect())
    }

    /// Return uid, state and attributes of the object identified by its owner,
    /// and possibly by its attributes and/or its `state`
    async fn find(
        &self,
        researched_attributes: Option<&Attributes>,
        state: Option<State>,
        user: &UserId,
        user_must_be_owner: bool,
        vendor_id: &str,
    ) -> InterfaceResult<Vec<(String, State, Attributes)>> {
        self.find_matching(
            researched_attributes,
            state,
            user,
            user_must_be_owner,
            vendor_id,
            &[],
        )
        .await
    }

    async fn find_with_options(
        &self,
        researched_attributes: Option<&Attributes>,
        state: Option<State>,
        user: &UserId,
        user_must_be_owner: bool,
        vendor_id: &str,
        options: &FindOptions,
    ) -> InterfaceResult<Vec<(String, State, Attributes)>> {
        let mut rows = self
            .find_matching(
                researched_attributes,
                state,
                user,
                user_must_be_owner,
                vendor_id,
                &options.date_ranges,
            )
            .await?;
        options.apply(state, &mut rows);
        Ok(rows)
    }

    async fn find_all(
        &self,
        researched_attributes: Option<&Attributes>,
        state: Option<State>,
        vendor_id: &str,
    ) -> InterfaceResult<Vec<(String, State, Attributes)>> {
        self.find_all_matching(researched_attributes, state, vendor_id, &[])
            .await
    }

    async fn find_all_with_options(
        &self,
        researched_attributes: Option<&Attributes>,
        state: Option<State>,
        vendor_id: &str,
        options: &FindOptions,
    ) -> InterfaceResult<Vec<(String, State, Attributes)>> {
        let mut rows = self
            .find_all_matching(
                researched_attributes,
                state,
                vendor_id,
                &options.date_ranges,
            )
            .await?;
        options.apply(state, &mut rows);
        Ok(rows)
    }

    async fn find_by_rotate_name(
        &self,
        name: &str,
        generation: Option<i32>,
        owner: &UserId,
    ) -> InterfaceResult<Vec<(String, Attributes)>> {
        // Search Findex for objects indexed under this rotate_name keyword
        let keyword = Keyword::from(format!("rotate_name::{name}").as_bytes());
        let indexed_uids = self
            .findex
            .search(&keyword)
            .await
            .map_err(|e| db_error!(format!("Error searching rotate_name keyword: {e:?}")))?;
        if indexed_uids.is_empty() {
            return Ok(vec![]);
        }

        let candidate_uids: HashSet<String> = indexed_uids
            .iter()
            .filter_map(|v| String::from_utf8(v.to_vec()).ok())
            .collect();

        // Fetch the candidate objects
        let redis_db_objects = self.objects_db.objects_get(&candidate_uids).await?;

        // Filter by owner, generation and the (non-stale) rotate_name keyword
        let mut results = Vec::new();
        for (uid, dbo) in redis_db_objects {
            if dbo.owner != *owner || !has_all_keywords(&dbo, [&keyword]) {
                continue;
            }
            let attrs = dbo.attributes.unwrap_or_default();
            // Filter by generation if requested
            if let Some(expected_gen) = generation
                && attrs.rotate_generation != Some(expected_gen)
            {
                continue;
            }
            results.push((uid, attrs));
        }
        Ok(results)
    }

    async fn find_all_wrapped_by(&self, wrapping_key_uid: &str) -> InterfaceResult<Vec<String>> {
        let keyword = Keyword::from(format!("wrapped_by::{wrapping_key_uid}").as_bytes());
        let indexed_uids = self
            .findex
            .search(&keyword)
            .await
            .map_err(|e| db_error!(format!("Error searching wrapped_by keyword: {e:?}")))?;
        let candidate_uids: HashSet<String> = indexed_uids
            .iter()
            .filter_map(|v| String::from_utf8(v.to_vec()).ok())
            .collect();
        Ok(self
            .objects_db
            .objects_get(&candidate_uids)
            .await?
            .into_iter()
            // Discard stale index hits: the object must still carry the keyword.
            .filter(|(_, dbo)| has_all_keywords(dbo, [&keyword]))
            .map(|(uid, _)| uid)
            .collect())
    }

    async fn find_wrapped_by(
        &self,
        wrapping_key_uid: &str,
        user: &UserId,
    ) -> InterfaceResult<Vec<(String, State, Attributes)>> {
        // Search Findex for objects indexed under this wrapping key
        let keyword = Keyword::from(format!("wrapped_by::{wrapping_key_uid}").as_bytes());
        let indexed_uids = self
            .findex
            .search(&keyword)
            .await
            .map_err(|e| db_error!(format!("Error searching wrapped_by keyword: {e:?}")))?;
        if indexed_uids.is_empty() {
            return Ok(vec![]);
        }

        let candidate_uids: HashSet<String> = indexed_uids
            .iter()
            .filter_map(|v| String::from_utf8(v.to_vec()).ok())
            .collect();

        // Fetch only the candidate objects
        let redis_db_objects = self.objects_db.objects_get(&candidate_uids).await?;

        // Filter by access: user must own the object or have permissions on it
        let permissions = self
            .permission_db
            .list_user_permissions(&FindexUserId(user.as_str().to_owned()))
            .await?;

        let mut out = Vec::new();
        for (uid, dbo) in redis_db_objects {
            // Discard stale index hits: the object must still carry the keyword.
            if !has_all_keywords(&dbo, [&keyword]) {
                continue;
            }
            let has_access =
                dbo.owner == *user || permissions.contains_key(&ObjectUid(uid.clone()));
            if !has_access {
                continue;
            }
            let attrs = dbo
                .object
                .attributes()
                .cloned()
                .unwrap_or_else(|_| Attributes {
                    object_type: Some(dbo.object.object_type()),
                    ..Default::default()
                });
            out.push((uid, dbo.state, attrs));
        }
        Ok(out)
    }

    /// Scan all objects and return `(uid, owner)` pairs for `Active` objects
    /// with `rotate_automatic = true` whose next rotation instant is ≤ `now`.
    ///
    /// Implemented as an O(N) Redis SCAN.  Acceptable cost because this method
    /// is only called by the low-frequency auto-rotation cron scheduler.
    async fn find_due_for_rotation(
        &self,
        now: time::OffsetDateTime,
    ) -> InterfaceResult<Vec<(String, String)>> {
        self.objects_db
            .scan_due_for_rotation(now)
            .await
            .map_err(InterfaceError::from)
    }

    /// Return the count of live (non-destroyed) objects.
    ///
    /// # Fast path (steady state)
    ///
    /// Reads a single counter key `kms::metrics::live_object_count` that is
    /// incremented/decremented in sync with every mutating operation in this
    /// backend.  Cost: one O(1) `GET`, no decryption.
    ///
    /// # Bootstrap (first boot or after `FLUSHDB`)
    ///
    /// When the counter key is absent (counter has never been initialised or
    /// was manually deleted), a one-time SCAN of all `do::*` keys is performed,
    /// each blob is decrypted, and the result is written to the counter key.
    /// Subsequent calls return the fast path immediately.
    async fn count_all_non_destroyed(&self) -> InterfaceResult<u64> {
        // Fast path: counter key already exists.
        if let Some(count) = self.objects_db.get_live_count().await? {
            return Ok(count);
        }
        // Bootstrap: scan + decrypt once to establish the baseline.
        let count = self.objects_db.scan_count_non_destroyed().await?;
        self.objects_db.set_live_count(count).await?;
        debug!(
            "[redis-metrics] bootstrapped {} live object(s) into `{}`",
            count, LIVE_COUNT_KEY
        );
        Ok(count)
    }

    /// Count non-destroyed key objects (`SymmetricKey`, `PrivateKey`, `PublicKey`, `SplitKey`).
    ///
    /// # Fast path
    /// When `ACTIVE_KEY_COUNT_KEY` exists: one O(1) `GET`, no decryption.
    ///
    /// # Bootstrap
    /// When the key is absent (first boot or after `FLUSHDB`): scans all `do::*`
    /// keys, decrypts each, filters by key type and non-destroyed state, writes
    /// the result to `ACTIVE_KEY_COUNT_KEY`, and returns the count.
    async fn count_non_destroyed_keys(&self) -> InterfaceResult<u64> {
        if let Some(count) = self.objects_db.get_active_key_count().await? {
            return Ok(count);
        }
        let count = self.refresh_key_scan().await?.key_count();
        self.objects_db.set_active_key_count(count).await?;
        debug!(
            "[redis-metrics] bootstrapped {} non-destroyed key(s) into `{}`",
            count, ACTIVE_KEY_COUNT_KEY
        );
        Ok(count)
    }

    async fn reserve_gcm_invocations(
        &self,
        uid: &str,
        invocations: u64,
    ) -> InterfaceResult<Option<u64>> {
        RESERVE_GCM_INVOCATIONS_SCRIPT
            .key(gcm_invocations_key(uid))
            .arg(invocations)
            .arg(GCM_MAX_INVOCATIONS)
            .invoke_async::<Option<u64>>(&mut self.mgr.clone())
            .await
            .map_err(|e| {
                InterfaceError::Default(format!("Failed to reserve AES-GCM invocations: {e}"))
            })
    }

    async fn delete_gcm_invocations(&self, uid: &str) -> InterfaceResult<()> {
        redis::cmd("DEL")
            .arg(gcm_invocations_key(uid))
            .query_async::<()>(&mut self.mgr.clone())
            .await
            .map_err(|e| {
                InterfaceError::Default(format!("Failed to delete AES-GCM invocations: {e}"))
            })
    }

    async fn reserve_derivation(
        &self,
        master_uid: &str,
        keyset_base: &str,
        label_digest: &str,
        length_bits: u32,
        counter: u32,
    ) -> InterfaceResult<bool> {
        RESERVE_DERIVATION_SCRIPT
            .key(derivation_reservation_key(
                master_uid,
                label_digest,
                length_bits,
                counter,
            ))
            .key(derivation_max_counter_key(
                keyset_base,
                label_digest,
                length_bits,
            ))
            .arg(counter)
            .invoke_async::<u8>(&mut self.mgr.clone())
            .await
            .map(|reserved| reserved == 1)
            .map_err(|e| {
                InterfaceError::Default(format!("Failed to reserve a key derivation: {e}"))
            })
    }

    async fn max_derivation_counter(
        &self,
        keyset_base: &str,
        label_digest: &str,
        length_bits: u32,
    ) -> InterfaceResult<Option<u32>> {
        redis::cmd("GET")
            .arg(derivation_max_counter_key(
                keyset_base,
                label_digest,
                length_bits,
            ))
            .query_async::<Option<u32>>(&mut self.mgr.clone())
            .await
            .map_err(|e| {
                InterfaceError::Default(format!("Failed to read the key derivation counter: {e}"))
            })
    }

    /// Authoritative reconcile: recompute both Redis counter keys from a full
    /// SCAN and overwrite the cached values.
    ///
    /// Called by the slow-path cron loop (every 5 minutes) to prevent counter
    /// drift from accumulating due to partial failures.  The O(N) scan cost is
    /// acceptable at that frequency.
    async fn reconcile_counts(&self) -> InterfaceResult<()> {
        let live_count = self.objects_db.scan_count_non_destroyed().await?;
        self.objects_db.set_live_count(live_count).await?;
        let key_count = self.refresh_key_scan().await?.key_count();
        self.objects_db.set_active_key_count(key_count).await?;
        debug!(
            "[redis-metrics] reconcile: live_objects={live_count}, non_destroyed_keys={key_count}"
        );
        Ok(())
    }

    /// Served from the snapshot cached by the last reconcile (at most ~5
    /// minutes old); the first call bootstraps it with a full scan.
    async fn key_inventory(&self) -> InterfaceResult<Vec<(KeyInventoryBucket, u64)>> {
        Ok(self
            .with_cached_key_scan(|scan| scan.inventory.clone())
            .await?)
    }

    /// Same caching as [`Self::key_inventory`].
    async fn key_deactivation_dates(&self) -> InterfaceResult<Vec<time::OffsetDateTime>> {
        Ok(self
            .with_cached_key_scan(|scan| scan.deactivation_dates.clone())
            .await?)
    }
}

#[async_trait(?Send)]
impl PermissionsStore for RedisWithFindex {
    async fn list_user_operations_granted(
        &self,
        user: &UserId,
    ) -> InterfaceResult<HashMap<String, (String, State, HashSet<KmipOperation>)>> {
        let permissions = self
            .permission_db
            .list_user_permissions(&FindexUserId(user.as_str().to_owned()))
            .await?;
        let mut redis_db_objects = self
            .objects_db
            .objects_get(
                &permissions
                    .keys()
                    .map(|k| (*k).clone().into())
                    .collect::<HashSet<String>>(),
            )
            .await?;
        // Join by uid rather than zipping the two maps by iteration order:
        // `permissions` and `redis_db_objects` are independent `HashMap`s whose
        // iteration orders are not guaranteed to correspond, and `objects_get`
        // may legitimately return fewer entries (e.g. a stale permission for an
        // object that no longer exists). Missing objects are skipped, except HSM
        // keys, which live in the HSM store and never in `objects_db`.
        Ok(permissions
            .into_iter()
            .filter_map(|(uid, permissions)| {
                let uid_string: String = uid.into();
                let operations = permissions.into_iter().collect::<HashSet<KmipOperation>>();
                match redis_db_objects.remove(&uid_string) {
                    Some(object) => Some((uid_string, (object.owner, object.state, operations))),
                    None if ObjectHandle::from(uid_string.as_str()).is_hsm() => {
                        Some((uid_string, (String::new(), State::Active, operations)))
                    }
                    None => None,
                }
            })
            .collect())
    }

    /// List all the accessed granted per `user`
    /// This is called by the owner only
    async fn list_object_operations_granted(
        &self,
        uid: &str,
    ) -> InterfaceResult<HashMap<String, HashSet<KmipOperation>>> {
        Ok(self
            .permission_db
            .list_object_permissions(&ObjectUid(uid.to_owned()))
            .await?
            .into_iter()
            .map(|(k, v)| (k.0, v.into_iter().collect()))
            .collect::<HashMap<_, _>>())
    }

    /// Grant the access right to `user` to perform the `operation_type`
    /// on the object identified by its `uid`
    async fn grant_operations(
        &self,
        uid: &str,
        user: &UserId,
        operations: HashSet<KmipOperation>,
    ) -> InterfaceResult<()> {
        for operation in &operations {
            self.permission_db
                .add(
                    &ObjectUid(uid.to_owned()),
                    &FindexUserId(user.as_str().to_owned()),
                    *operation,
                )
                .await?;
        }
        Ok(())
    }

    /// Remove the access right to `user` to perform the `operation_type`
    /// on the object identified by its `uid`
    async fn remove_operations(
        &self,
        uid: &str,
        user: &UserId,
        operations: HashSet<KmipOperation>,
    ) -> InterfaceResult<()> {
        for operation in &operations {
            self.permission_db
                .remove(
                    &ObjectUid(uid.to_owned()),
                    &FindexUserId(user.as_str().to_owned()),
                    *operation,
                )
                .await?;
        }
        Ok(())
    }

    async fn list_user_operations_on_object(
        &self,
        uid: &str,
        user: &UserId,
        no_inherited_access: bool,
    ) -> InterfaceResult<HashSet<KmipOperation>> {
        Ok(self
            .permission_db
            .get(
                &ObjectUid(uid.to_owned()),
                &FindexUserId(user.as_str().to_owned()),
                no_inherited_access,
            )
            .await
            .unwrap_or_default()
            .into_iter()
            .collect())
    }

    async fn upsert_crl(
        &self,
        issuer_id: &str,
        crl_der: &[u8],
        crl_number: u64,
        generated_at: &str,
        next_update: &str,
    ) -> InterfaceResult<bool> {
        // Store as a JSON blob keyed by "crl:<issuer_id>".
        let key = format!("crl:{issuer_id}");
        let value = serde_json::to_string(&CrlRecord {
            crl_der: Some(crl_der.to_vec()),
            crl_number: Some(crl_number),
            generated_at: Some(generated_at.to_owned()),
            next_update: Some(next_update.to_owned()),
        })
        .map_err(|e| InterfaceError::Default(format!("Failed to serialize CRL for Redis: {e}")))?;
        let stored: i64 = UPSERT_CRL_SCRIPT
            .key(key)
            .arg(value)
            .arg(crl_number)
            .invoke_async(&mut self.mgr.clone())
            .await
            .map_err(|e| InterfaceError::Default(format!("Failed to store CRL in Redis: {e}")))?;
        Ok(stored == 1)
    }

    async fn get_crl(&self, issuer_id: &str) -> InterfaceResult<Option<(Vec<u8>, String)>> {
        let key = format!("crl:{issuer_id}");
        let raw: Option<String> = redis::cmd("GET")
            .arg(&key)
            .query_async(&mut self.mgr.clone())
            .await
            .map_err(|e| InterfaceError::Default(format!("Failed to read CRL from Redis: {e}")))?;
        let Some(json_str) = raw else {
            return Ok(None);
        };
        let record: CrlRecord = serde_json::from_str(&json_str)
            .map_err(|e| InterfaceError::Default(format!("Failed to parse CRL from Redis: {e}")))?;
        match (record.crl_der, record.generated_at) {
            (Some(der), Some(generated_at)) => Ok(Some((der, generated_at))),
            _ => Ok(None),
        }
    }

    async fn list_crl_issuers(&self) -> InterfaceResult<Vec<(String, String)>> {
        // Scan for all keys matching the `crl:*` pattern.
        let keys: Vec<String> = redis::cmd("KEYS")
            .arg("crl:*")
            .query_async(&mut self.mgr.clone())
            .await
            .map_err(|e| {
                InterfaceError::Default(format!("Failed to list CRL keys from Redis: {e}"))
            })?;

        let mut result = Vec::with_capacity(keys.len());
        for key in keys {
            let raw: Option<String> = redis::cmd("GET")
                .arg(&key)
                .query_async(&mut self.mgr.clone())
                .await
                .map_err(|e| {
                    InterfaceError::Default(format!("Failed to read CRL key '{key}': {e}"))
                })?;
            let Some(json_str) = raw else {
                continue;
            };
            let Ok(record) = serde_json::from_str::<CrlRecord>(&json_str) else {
                continue;
            };
            let Some(next_update) = record.next_update else {
                continue;
            };
            // Strip the "crl:" prefix to get the issuer_id.
            let issuer_id = key.strip_prefix("crl:").unwrap_or(&key).to_owned();
            result.push((issuer_id, next_update));
        }
        result.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(result)
    }

    async fn get_max_crl_number(&self) -> InterfaceResult<Option<u64>> {
        // Scan all CRL keys and return the maximum stored crl_number.
        let keys: Vec<String> = redis::cmd("KEYS")
            .arg("crl:*")
            .query_async(&mut self.mgr.clone())
            .await
            .map_err(|e| {
                InterfaceError::Default(format!(
                    "Failed to list CRL keys from Redis for max_crl_number: {e}"
                ))
            })?;

        let mut max_number: Option<u64> = None;
        for key in keys {
            let raw: Option<String> = redis::cmd("GET")
                .arg(&key)
                .query_async(&mut self.mgr.clone())
                .await
                .map_err(|e| {
                    InterfaceError::Default(format!("Failed to read CRL key '{key}': {e}"))
                })?;
            let Some(json_str) = raw else {
                continue;
            };
            let Ok(record) = serde_json::from_str::<CrlRecord>(&json_str) else {
                continue;
            };
            let Some(n) = record.crl_number else {
                continue;
            };
            max_number = Some(max_number.map_or(n, |prev| prev.max(n)));
        }
        Ok(max_number)
    }

    async fn revoke_ui_session(&self, sid: &str, expires_at: i64, now: i64) -> InterfaceResult<()> {
        // The key expires with the session: no purge needed. `NX` keeps a re-revocation a no-op.
        let ttl = expires_at.saturating_sub(now);
        if ttl <= 0 {
            return Ok(());
        }
        redis::cmd("SET")
            .arg(format!("ui_session_revoked:{sid}"))
            .arg(1)
            .arg("EX")
            .arg(ttl)
            .arg("NX")
            .query_async::<()>(&mut self.mgr.clone())
            .await
            .map_err(|e| {
                InterfaceError::Default(format!("Failed to revoke UI session in Redis: {e}"))
            })?;
        Ok(())
    }

    async fn is_ui_session_revoked(&self, sid: &str) -> InterfaceResult<bool> {
        let exists: u64 = redis::cmd("EXISTS")
            .arg(format!("ui_session_revoked:{sid}"))
            .query_async(&mut self.mgr.clone())
            .await
            .map_err(|e| {
                InterfaceError::Default(format!("Failed to read UI session revocation: {e}"))
            })?;
        Ok(exists > 0)
    }

    async fn insert_event_subscription(&self, row: &EventSubscriptionRow) -> InterfaceResult<()> {
        self.hset_sealed(EVENT_SUBSCRIPTIONS_KEY, &row.id, row)
            .await
    }

    async fn list_event_subscriptions(&self) -> InterfaceResult<Vec<EventSubscriptionRow>> {
        let mut rows: Vec<EventSubscriptionRow> =
            self.hgetall_sealed(EVENT_SUBSCRIPTIONS_KEY).await?;
        rows.sort_by(|a, b| (a.created_at, &a.id).cmp(&(b.created_at, &b.id)));
        Ok(rows)
    }

    async fn delete_event_subscription(&self, id: &str) -> InterfaceResult<bool> {
        if !self.hdel(EVENT_SUBSCRIPTIONS_KEY, id).await? {
            return Ok(false);
        }
        for letter in self.event_dead_letters().await? {
            if letter.subscription_id == id {
                self.hdel(EVENT_DEAD_LETTERS_KEY, &letter.id).await?;
            }
        }
        Ok(true)
    }

    async fn insert_event_dead_letter(
        &self,
        row: &EventDeadLetterRow,
        purge_before: i64,
    ) -> InterfaceResult<()> {
        self.hset_sealed(EVENT_DEAD_LETTERS_KEY, &row.id, row)
            .await?;
        // Housekeeping only: a failed purge must not lose the dead letter just written.
        match self.event_dead_letters().await {
            Ok(letters) => {
                for letter in letters.iter().filter(|l| l.failed_at < purge_before) {
                    if let Err(e) = self.hdel(EVENT_DEAD_LETTERS_KEY, &letter.id).await {
                        warn!("Failed to purge an old event dead letter: {e}");
                    }
                }
            }
            Err(e) => warn!("Failed to purge old event dead letters: {e}"),
        }
        Ok(())
    }

    async fn list_event_dead_letters(
        &self,
        limit: u32,
    ) -> InterfaceResult<Vec<EventDeadLetterRow>> {
        let mut rows = self.event_dead_letters().await?;
        rows.sort_by(|a, b| b.failed_at.cmp(&a.failed_at).then_with(|| a.id.cmp(&b.id)));
        rows.truncate(usize::try_from(limit).unwrap_or(usize::MAX));
        Ok(rows)
    }

    async fn delete_event_dead_letter(&self, id: &str) -> InterfaceResult<bool> {
        self.hdel(EVENT_DEAD_LETTERS_KEY, id).await
    }

    async fn claim_expiry_warning(
        &self,
        uid: &str,
        threshold_days: i64,
        now: i64,
        purge_before: i64,
    ) -> InterfaceResult<bool> {
        const KEY: &str = EVENT_EXPIRY_WARNINGS_KEY;
        // Claims store `warned_at = now`, newer than any cutoff, so a cutoff already purged
        // has nothing left to delete.
        if self
            .expiry_purged_before
            .fetch_max(purge_before, Ordering::Relaxed)
            < purge_before
        {
            let scanned: HashMap<String, Vec<u8>> = redis::cmd("HGETALL")
                .arg(KEY)
                .query_async(&mut self.mgr.clone())
                .await
                .map_err(|e| InterfaceError::Default(format!("Redis HGETALL {KEY} failed: {e}")))?;
            self.purge_expiry_warnings(scanned, purge_before).await;
        }
        let sealed = self.seal_event(
            KEY,
            uid,
            &ExpiryWarning {
                threshold_days,
                warned_at: now,
            },
        )?;
        // Compare-and-swap on the sealed bytes: another instance claiming first makes the swap
        // fail, and the retry then sees its threshold.
        for attempt in 0..MAX_ATOMIC_CAS_ATTEMPTS {
            let current: Option<Vec<u8>> = redis::cmd("HGET")
                .arg(KEY)
                .arg(uid)
                .query_async(&mut self.mgr.clone())
                .await
                .map_err(|e| InterfaceError::Default(format!("Redis HGET {KEY} failed: {e}")))?;
            let stored_threshold = current
                .as_deref()
                .and_then(|raw| self.open_event::<ExpiryWarning>(KEY, uid, raw))
                .map(|w| w.threshold_days);
            if stored_threshold == Some(threshold_days) {
                return Ok(false);
            }
            let swapped: u8 = HASH_FIELD_CAS_SCRIPT
                .key(KEY)
                .arg(uid)
                .arg(current.unwrap_or_default())
                .arg(&sealed)
                .invoke_async(&mut self.mgr.clone())
                .await
                .map_err(|e| {
                    InterfaceError::Default(format!("Failed to claim an expiry warning: {e}"))
                })?;
            if swapped == 1 {
                return Ok(true);
            }
            tokio::time::sleep(retry_backoff(attempt)).await;
        }
        Err(InterfaceError::Default(format!(
            "claim of the expiry warning of {uid}: exceeded {MAX_ATOMIC_CAS_ATTEMPTS} retries"
        )))
    }

    async fn activate_crypto_officer_ceremony(
        &self,
        sealed_record: &str,
        activated_by: &str,
        revoked_by: &str,
    ) -> InterfaceResult<()> {
        // For Redis, per-user ceremony records use a per-user obfuscated key.
        // `SET` is atomic — it replaces any prior record for this user, so the
        // revoke of the same user's prior record and the new insert are one operation.
        let user_key = self.derive_per_user_ceremony_key_name("crypto_officer", activated_by);
        // Revoke any prior record for this user.
        self.revoke_ceremony_record(&user_key, revoked_by).await?;
        // Store the new sealed record.
        self.store_ceremony_record(&user_key, sealed_record).await?;
        // Add to the active-COs set.
        redis::cmd("SADD")
            .arg(&self.ceremony_active_cos_key)
            .arg(activated_by)
            .query_async::<()>(&mut self.mgr.clone())
            .await
            .map_err(|e| {
                InterfaceError::Default(format!("Failed to add to active COs set: {e}"))
            })?;
        Ok(())
    }

    async fn get_crypto_officer_activation_by(
        &self,
        user: &str,
    ) -> InterfaceResult<Option<String>> {
        let user_key = self.derive_per_user_ceremony_key_name("crypto_officer", user);
        self.load_ceremony_record(&user_key).await
    }

    async fn is_any_crypto_officer_activated(&self) -> InterfaceResult<bool> {
        let count: i64 = redis::cmd("SCARD")
            .arg(&self.ceremony_active_cos_key)
            .query_async(&mut self.mgr.clone())
            .await
            .map_err(|e| InterfaceError::Default(format!("Failed to read active COs set: {e}")))?;
        Ok(count > 0)
    }

    async fn revoke_crypto_officer_activation(
        &self,
        revoked_by: &str,
        activated_by: &str,
    ) -> InterfaceResult<()> {
        let user_key = self.derive_per_user_ceremony_key_name("crypto_officer", activated_by);
        self.revoke_ceremony_record(&user_key, revoked_by).await?;
        // Remove from the active-COs set.
        redis::cmd("SREM")
            .arg(&self.ceremony_active_cos_key)
            .arg(activated_by)
            .query_async::<()>(&mut self.mgr.clone())
            .await
            .map_err(|e| {
                InterfaceError::Default(format!("Failed to remove from active COs set: {e}"))
            })?;
        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::HashSet;

    use cosmian_findex::IndexADT as _;
    use cosmian_kmip::kmip_2_1::{
        extra::tagging::VENDOR_ID_COSMIAN, kmip_attributes::Attributes,
        kmip_types::CryptographicAlgorithm, requests::create_symmetric_key_kmip_object,
    };
    use cosmian_kms_crypto::{crypto::KmsRng, reexport::cosmian_crypto_core::Secret};
    use cosmian_kms_interfaces::{ObjectsStore as _, PermissionsStore as _, UserId};
    use uuid::Uuid;

    use crate::{
        stores::{
            REDIS_WITH_FINDEX_MASTER_KEY_LENGTH,
            redis::{
                RedisWithFindex,
                findex::{IndexedValue, Keyword},
            },
        },
        tests::get_redis_url,
    };

    /// A Findex hit under an *attribute* keyword (here the algorithm) the stored
    /// object does not carry must not be returned by `find`.
    pub(crate) async fn test_db_redis_stale_attribute_hit_is_filtered_out()
    -> crate::error::DbResult<()> {
        let mut rng = KmsRng::new().seeded_csrng()?;
        let master_key = Secret::<REDIS_WITH_FINDEX_MASTER_KEY_LENGTH>::random(&mut rng);
        let store = RedisWithFindex::instantiate(&get_redis_url(), master_key, false).await?;
        let uid = Uuid::new_v4().to_string();
        let owner = UserId::from(format!("owner-{uid}"));
        let object = create_symmetric_key_kmip_object(
            VENDOR_ID_COSMIAN,
            &[8_u8; 32],
            &Attributes {
                cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
                ..Default::default()
            },
        )?;
        store
            .create(
                Some(uid.clone()),
                &owner,
                &object,
                object.attributes()?,
                &HashSet::new(),
                "",
            )
            .await?;
        let stale_algorithm = CryptographicAlgorithm::ChaCha20;
        store
            .findex
            .insert(
                Keyword::from(stale_algorithm.to_string().as_bytes()),
                [IndexedValue::from(uid.as_bytes())],
            )
            .await?;

        let searched = Attributes {
            cryptographic_algorithm: Some(stale_algorithm),
            ..Default::default()
        };
        let found = store
            .find(Some(&searched), None, &owner, true, VENDOR_ID_COSMIAN)
            .await?;
        assert!(found.is_empty(), "find returned stale hit: {found:?}");
        let searched = Attributes {
            cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
            ..Default::default()
        };
        let found = store
            .find(Some(&searched), None, &owner, true, VENDOR_ID_COSMIAN)
            .await?;
        assert!(found.iter().any(|(found_uid, ..)| *found_uid == uid));
        Ok(())
    }

    /// A Findex hit whose tag the stored object does not carry (stale index entry,
    /// e.g. from out-of-order post-commit index updates) must not be returned.
    pub(crate) async fn test_db_redis_stale_findex_hit_is_filtered_out()
    -> crate::error::DbResult<()> {
        let mut rng = KmsRng::new().seeded_csrng()?;
        let master_key = Secret::<REDIS_WITH_FINDEX_MASTER_KEY_LENGTH>::random(&mut rng);
        let store = RedisWithFindex::instantiate(&get_redis_url(), master_key, false).await?;
        let uid = Uuid::new_v4().to_string();
        let owner = UserId::from(format!("owner-{uid}"));
        let real_tag = format!("real-{uid}");
        let stale_tag = format!("stale-{uid}");
        let object = create_symmetric_key_kmip_object(
            VENDOR_ID_COSMIAN,
            &[7_u8; 32],
            &Attributes {
                cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
                ..Default::default()
            },
        )?;
        store
            .create(
                Some(uid.clone()),
                &owner,
                &object,
                object.attributes()?,
                &HashSet::from([real_tag.clone()]),
                "",
            )
            .await?;
        store
            .findex
            .insert(
                Keyword::from(stale_tag.as_bytes()),
                [IndexedValue::from(uid.as_bytes())],
            )
            .await?;

        let real = store
            .list_uids_for_tags(&HashSet::from([real_tag.clone()]))
            .await?;
        let stale = store
            .list_uids_for_tags(&HashSet::from([stale_tag.clone()]))
            .await?;
        assert!(real.contains(&uid), "real tag must select the object");
        assert!(stale.is_empty(), "stale hit returned: {stale:?}");

        let mut attributes = Attributes::default();
        attributes.set_tags(VENDOR_ID_COSMIAN, HashSet::from([stale_tag]))?;
        let found = store
            .find(Some(&attributes), None, &owner, true, VENDOR_ID_COSMIAN)
            .await?;
        assert!(found.is_empty(), "find returned stale hit: {found:?}");
        Ok(())
    }

    /// Revoking a ceremony record erases the sealed blob, so clearing `revoked_at` cannot
    /// bring it back.
    pub(crate) async fn test_db_redis_revoked_ceremony_record_is_tombstoned()
    -> crate::error::DbResult<()> {
        let mut rng = KmsRng::new().seeded_csrng()?;
        let master_key = Secret::<REDIS_WITH_FINDEX_MASTER_KEY_LENGTH>::random(&mut rng);
        let store = RedisWithFindex::instantiate(&get_redis_url(), master_key, false).await?;
        let user = format!("co-{}", Uuid::new_v4());
        store
            .activate_crypto_officer_ceremony("blob", &user, &user)
            .await?;
        store.revoke_crypto_officer_activation(&user, &user).await?;
        let raw: Option<String> = redis::cmd("GET")
            .arg(store.derive_per_user_ceremony_key_name("crypto_officer", &user))
            .query_async(&mut store.mgr.clone())
            .await?;
        let record: serde_json::Value =
            serde_json::from_str(&raw.ok_or_else(|| crate::db_error!("ceremony record missing"))?)?;
        assert_eq!(record["sealed"], "");
        Ok(())
    }

    /// The values of the event hashes are sealed: neither the webhook URL nor the event body
    /// nor the warning can be read from Redis, and every value still round-trips.
    pub(crate) async fn test_db_redis_event_values_are_sealed() -> crate::error::DbResult<()> {
        use cosmian_kms_interfaces::{EventDeadLetterRow, EventSubscriptionRow};

        use super::{EVENT_DEAD_LETTERS_KEY, EVENT_EXPIRY_WARNINGS_KEY, EVENT_SUBSCRIPTIONS_KEY};

        let mut rng = KmsRng::new().seeded_csrng()?;
        let master_key = Secret::<REDIS_WITH_FINDEX_MASTER_KEY_LENGTH>::random(&mut rng);
        let store = RedisWithFindex::instantiate(&get_redis_url(), master_key, false).await?;
        let id = Uuid::new_v4().to_string();
        let url = format!("https://hooks.example.com/{id}");
        let subscription = EventSubscriptionRow {
            id: id.clone(),
            owner: "alice".to_owned(),
            definition: format!(r#"{{"url":"{url}"}}"#),
            created_at: 1,
        };
        let letter = EventDeadLetterRow {
            id: id.clone(),
            subscription_id: id.clone(),
            event: format!(r#"{{"subject":"{url}"}}"#),
            attempts: 1,
            last_error: "HTTP 503".to_owned(),
            failed_at: i64::MAX,
        };
        store.insert_event_subscription(&subscription).await?;
        store.insert_event_dead_letter(&letter, 0).await?;
        assert!(store.claim_expiry_warning(&id, 30, i64::MAX, 0).await?);
        for (key, clear) in [
            (EVENT_SUBSCRIPTIONS_KEY, url.as_str()),
            (EVENT_DEAD_LETTERS_KEY, url.as_str()),
            (EVENT_EXPIRY_WARNINGS_KEY, "threshold_days"),
        ] {
            let raw: Vec<u8> = redis::cmd("HGET")
                .arg(key)
                .arg(&id)
                .query_async(&mut store.mgr.clone())
                .await?;
            assert!(!raw.is_empty(), "{key}: value missing");
            assert!(
                !raw.windows(clear.len()).any(|w| w == clear.as_bytes()),
                "{key}: value stored in clear"
            );
        }
        assert!(
            store
                .list_event_subscriptions()
                .await?
                .contains(&subscription)
        );
        assert!(
            store
                .list_event_dead_letters(u32::MAX)
                .await?
                .contains(&letter)
        );
        assert!(!store.claim_expiry_warning(&id, 30, i64::MAX, 0).await?);
        assert!(store.delete_event_subscription(&id).await?);
        Ok(())
    }

    /// Two instances purge the same stale warning: the slower purge must not delete the fresh
    /// claim the faster instance wrote since, so exactly one claim wins.
    pub(crate) async fn test_db_redis_stale_expiry_warning_claimed_once()
    -> crate::error::DbResult<()> {
        use std::collections::HashMap;

        use super::EVENT_EXPIRY_WARNINGS_KEY;

        let mut rng = KmsRng::new().seeded_csrng()?;
        let master_key = Secret::<REDIS_WITH_FINDEX_MASTER_KEY_LENGTH>::random(&mut rng);
        let store = RedisWithFindex::instantiate(&get_redis_url(), master_key, false).await?;
        let snapshot = || async {
            redis::cmd("HGETALL")
                .arg(EVENT_EXPIRY_WARNINGS_KEY)
                .query_async::<HashMap<String, Vec<u8>>>(&mut store.mgr.clone())
                .await
        };

        // Deterministic interleaving: B scans while the 30-day warning recorded at time 1 is
        // stale, A purges it and claims the 7-day warning, then B purges from its old scan.
        let uid = Uuid::new_v4().to_string();
        assert!(store.claim_expiry_warning(&uid, 30, 1, 0).await?);
        let scanned_by_b = snapshot().await?;
        assert!(store.claim_expiry_warning(&uid, 7, 100, 50).await?);
        store.purge_expiry_warnings(scanned_by_b, 50).await;
        assert!(!store.claim_expiry_warning(&uid, 7, 100, 50).await?);

        // Concurrent claims of a stale entry: exactly one wins.
        for _ in 0..20 {
            let uid = Uuid::new_v4().to_string();
            assert!(store.claim_expiry_warning(&uid, 30, 1, 0).await?);
            let (a, b) = tokio::join!(
                store.claim_expiry_warning(&uid, 7, 100, 50),
                store.claim_expiry_warning(&uid, 7, 100, 50)
            );
            assert!(a? ^ b?, "{uid}: both or neither claim won");
        }

        // The purge runs once per cutoff: a stale entry written after the purge at cutoff 50
        // stays for the other claims of that cutoff and goes with the next cutoff.
        let stale = Uuid::new_v4().to_string();
        let raw = store.seal_event(
            EVENT_EXPIRY_WARNINGS_KEY,
            &stale,
            &serde_json::json!({ "threshold_days": 30, "warned_at": 10 }),
        )?;
        redis::cmd("HSET")
            .arg(EVENT_EXPIRY_WARNINGS_KEY)
            .arg(&stale)
            .arg(raw)
            .query_async::<()>(&mut store.mgr.clone())
            .await?;
        assert!(
            store
                .claim_expiry_warning(&Uuid::new_v4().to_string(), 7, 100, 50)
                .await?
        );
        assert!(snapshot().await?.contains_key(&stale));
        assert!(
            store
                .claim_expiry_warning(&Uuid::new_v4().to_string(), 7, 200, 60)
                .await?
        );
        assert!(!snapshot().await?.contains_key(&stale));
        Ok(())
    }

    /// Writer B (u -> old) finishes its index update before the slower writer A
    /// (old -> u): A's late removal of `old` must not leave the final object
    /// (tagged `old`) unfindable.
    pub(crate) async fn test_db_redis_interleaved_index_updates_keep_object_findable()
    -> crate::error::DbResult<()> {
        let mut rng = KmsRng::new().seeded_csrng()?;
        let master_key = Secret::<REDIS_WITH_FINDEX_MASTER_KEY_LENGTH>::random(&mut rng);
        let store = RedisWithFindex::instantiate(&get_redis_url(), master_key, false).await?;
        let uid = Uuid::new_v4().to_string();
        let owner = UserId::from(format!("owner-{uid}"));
        let old_tag = format!("old-{uid}");
        let other_tag = format!("other-{uid}");
        let object = create_symmetric_key_kmip_object(
            VENDOR_ID_COSMIAN,
            &[9_u8; 32],
            &Attributes {
                cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
                ..Default::default()
            },
        )?;
        // Final committed state: tagged `old` (B's commit); B's index update is done.
        store
            .create(
                Some(uid.clone()),
                &owner,
                &object,
                object.attributes()?,
                &HashSet::from([old_tag.clone()]),
                "",
            )
            .await?;
        // A's late post-commit step: index diff old -> other, then reconcile.
        let old_kw = HashSet::from([Keyword::from(old_tag.as_bytes())]);
        let other_kw = HashSet::from([Keyword::from(other_tag.as_bytes())]);
        store
            .update_findex_keywords(&uid, &old_kw, &other_kw)
            .await?;
        let before = store
            .list_uids_for_tags(&HashSet::from([old_tag.clone()]))
            .await?;
        assert!(before.is_empty(), "precondition: index must be damaged");
        store.reconcile_findex_keywords(&uid).await?;

        let by_old = store
            .list_uids_for_tags(&HashSet::from([old_tag.clone()]))
            .await?;
        assert!(by_old.contains(&uid), "object unfindable by its tag");
        let mut attributes = Attributes::default();
        attributes.set_tags(VENDOR_ID_COSMIAN, HashSet::from([old_tag]))?;
        let found = store
            .find(Some(&attributes), None, &owner, true, VENDOR_ID_COSMIAN)
            .await?;
        assert!(
            found.iter().any(|(u, ..)| *u == uid),
            "find lost the object"
        );
        let by_other = store
            .list_uids_for_tags(&HashSet::from([other_tag]))
            .await?;
        assert!(by_other.is_empty(), "stale extra hit returned");
        Ok(())
    }

    #[test]
    fn test_intersect() {
        let set1: HashSet<_> = vec![
            IndexedValue::from(b"1".as_slice()),
            IndexedValue::from(b"2".as_slice()),
            IndexedValue::from(b"3".as_slice()),
            IndexedValue::from(b"4".as_slice()),
        ]
        .into_iter()
        .collect();
        let set2: HashSet<_> = vec![
            IndexedValue::from(b"2".as_slice()),
            IndexedValue::from(b"3".as_slice()),
            IndexedValue::from(b"4".as_slice()),
            IndexedValue::from(b"5".as_slice()),
        ]
        .into_iter()
        .collect();
        let set3: HashSet<_> = vec![
            IndexedValue::from(b"3".as_slice()),
            IndexedValue::from(b"4".as_slice()),
            IndexedValue::from(b"5".as_slice()),
            IndexedValue::from(b"6".as_slice()),
        ]
        .into_iter()
        .collect();

        // Create references to the IndexedValues
        let ref_set1: HashSet<&IndexedValue> = set1.iter().collect();
        let ref_set2: HashSet<&IndexedValue> = set2.iter().collect();
        let ref_set3: HashSet<&IndexedValue> = set3.iter().collect();

        // Create a Vec of HashSets with references
        let sets = vec![ref_set1, ref_set2, ref_set3];

        let res = super::intersect_all_refs(&sets);
        assert_eq!(res.len(), 2);
        assert!(res.contains(&IndexedValue::from(b"3".as_slice())));
        assert!(res.contains(&IndexedValue::from(b"4".as_slice())));
    }

    /// The Redis ceremony and CRL records are persisted JSON: the typed records must serialize
    /// to exactly the bytes of the `serde_json::json!` objects they replaced, and read them
    /// back.
    #[test]
    fn test_redis_record_json_is_unchanged() {
        use super::{CeremonyRecord, CrlRecord};

        let sealed = serde_json::to_string(&CeremonyRecord {
            sealed: Some("c2VhbGVk".to_owned()),
            revoked_at: None,
            revoked_by: None,
        })
        .expect("serialize ceremony");
        assert_eq!(
            sealed,
            serde_json::json!({"sealed": "c2VhbGVk", "revoked_at": null, "revoked_by": null})
                .to_string()
        );
        assert_eq!(
            sealed,
            r#"{"sealed":"c2VhbGVk","revoked_at":null,"revoked_by":null}"#
        );
        let mut record: CeremonyRecord = serde_json::from_str(&sealed).expect("parse ceremony");
        assert_eq!(record.sealed.as_deref(), Some("c2VhbGVk"));
        assert!(record.revoked_at.is_none());
        record.revoked_at = Some("revoked".to_owned());
        record.revoked_by = Some("admin".to_owned());
        record.sealed = Some(String::new());
        assert_eq!(
            serde_json::to_string(&record).expect("serialize revoked ceremony"),
            r#"{"sealed":"","revoked_at":"revoked","revoked_by":"admin"}"#
        );

        let crl_der: &[u8] = &[0, 1, 255];
        let crl = serde_json::to_string(&CrlRecord {
            crl_der: Some(crl_der.to_vec()),
            crl_number: Some(7),
            generated_at: Some("2026-01-01T00:00:00Z".to_owned()),
            next_update: Some("2026-01-02T00:00:00Z".to_owned()),
        })
        .expect("serialize crl");
        assert_eq!(
            crl,
            serde_json::json!({
                "crl_der": crl_der,
                "crl_number": 7_u64,
                "generated_at": "2026-01-01T00:00:00Z",
                "next_update": "2026-01-02T00:00:00Z",
            })
            .to_string()
        );
        assert_eq!(
            crl,
            r#"{"crl_der":[0,1,255],"crl_number":7,"generated_at":"2026-01-01T00:00:00Z","next_update":"2026-01-02T00:00:00Z"}"#
        );
        let crl: CrlRecord = serde_json::from_str(&crl).expect("parse crl");
        assert_eq!(crl.crl_der.as_deref(), Some(crl_der));
        assert_eq!(crl.crl_number, Some(7));
    }

    /// The typed event rows read the `serde_json::json!` objects stored by earlier releases.
    #[test]
    fn test_redis_event_json_reads_stored_objects() {
        use cosmian_kms_interfaces::{EventDeadLetterRow, EventSubscriptionRow};

        use super::ExpiryWarning;

        let row = EventSubscriptionRow {
            id: "s".to_owned(),
            owner: "o".to_owned(),
            definition: "{}".to_owned(),
            created_at: 3,
        };
        let stored =
            serde_json::json!({"id": "s", "owner": "o", "definition": "{}", "created_at": 3});
        assert_eq!(
            serde_json::from_value::<EventSubscriptionRow>(stored.clone()).expect("subscription"),
            row
        );
        assert_eq!(serde_json::to_value(&row).expect("serialize"), stored);

        let letter = EventDeadLetterRow {
            id: "d".to_owned(),
            subscription_id: "s".to_owned(),
            event: "{}".to_owned(),
            attempts: 5,
            last_error: "e".to_owned(),
            failed_at: 9,
        };
        let stored = serde_json::json!({
            "id": "d", "subscription_id": "s", "event": "{}",
            "attempts": 5, "last_error": "e", "failed_at": 9,
        });
        assert_eq!(
            serde_json::from_value::<EventDeadLetterRow>(stored.clone()).expect("dead letter"),
            letter
        );
        assert_eq!(serde_json::to_value(&letter).expect("serialize"), stored);

        let warning: ExpiryWarning =
            serde_json::from_value(serde_json::json!({"threshold_days": 7, "warned_at": 1}))
                .expect("expiry warning");
        assert_eq!((warning.threshold_days, warning.warned_at), (7, 1));
    }
}
