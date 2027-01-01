use std::collections::{HashMap, HashSet};

use async_trait::async_trait;
use cosmian_kmip::{kmip_0::kmip_types::State, kmip_2_1::KmipOperation};

use crate::{InterfaceResult, UserId};

/// A stored event subscription (webhook sink with its filters).
///
/// The URL and the filters travel as one JSON document, so adding a filter never changes the
/// storage layout. The webhook signing secret is never stored: it is derived from the
/// server-wide signing secret and the subscription `id`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct EventSubscriptionRow {
    /// Random identifier (UUID).
    pub id: String,
    /// User that created the subscription.
    pub owner: String,
    /// JSON document: webhook URL and filters.
    pub definition: String,
    /// Creation time, Unix seconds.
    pub created_at: i64,
}

/// An event whose delivery failed after all retries.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct EventDeadLetterRow {
    /// Random identifier (UUID).
    pub id: String,
    /// The subscription (or `config:<n>` for a webhook of the server configuration).
    pub subscription_id: String,
    /// The `CloudEvents` JSON document that could not be delivered.
    pub event: String,
    /// Number of delivery attempts made.
    pub attempts: i64,
    /// Last delivery error; contains no secret.
    pub last_error: String,
    /// Time of the last failure, Unix seconds.
    pub failed_at: i64,
}

/// Trait that the stores must implement to store permissions
#[async_trait(?Send)]
pub trait PermissionsStore {
    /// List all the KMIP operations granted to the `user`
    /// on all the objects in the database
    /// (i.e. the objects for which `user` is not the owner)
    /// The result is a list of tuples (uid, owner, state, operations, `is_wrapped`)
    /// where `operations` is a list of operations that `user` can perform on the object
    ///
    /// Operations granted to the wildcard user `*` are included as well
    /// (unless `user` itself is the wildcard), since they have effectively
    /// been "obtained" by every user.
    async fn list_user_operations_granted(
        &self,
        user: &UserId,
    ) -> InterfaceResult<HashMap<String, (String, State, HashSet<KmipOperation>)>>;

    /// List all the KMIP operations granted per `user`
    /// This is called by the owner only
    async fn list_object_operations_granted(
        &self,
        uid: &str,
    ) -> InterfaceResult<HashMap<String, HashSet<KmipOperation>>>;

    /// Grant to `user` the ability to perform the KMIP `operations`
    /// on the object identified by its `uid`
    async fn grant_operations(
        &self,
        uid: &str,
        user: &UserId,
        operations: HashSet<KmipOperation>,
    ) -> InterfaceResult<()>;

    /// Remove to `user` the ability to perform the KMIP `operations`
    /// on the object identified by its `uid`
    async fn remove_operations(
        &self,
        uid: &str,
        user: &UserId,
        operations: HashSet<KmipOperation>,
    ) -> InterfaceResult<()>;

    /// List all the KMIP operations that have been granted to a user on an object
    ///
    /// These operations may have been directly granted or via the wildcard user
    /// unless `no_inherited_access` is set to `true`
    async fn list_user_operations_on_object(
        &self,
        uid: &str,
        user: &UserId,
        no_inherited_access: bool,
    ) -> InterfaceResult<HashSet<KmipOperation>>;

    // ── Crypto Officer ceremony ─────────────────────────────────────────────

    /// Atomically revoke the activating user's prior record (if any) and insert a new one.
    ///
    /// **Per-user model**: each CO user maintains their own independent activation record.
    /// Multiple CO users can be simultaneously active. This call only touches the
    /// record for `activated_by` — it does not affect any other user's active record.
    ///
    /// The revoke and insert are performed in a single database transaction to close
    /// the TOCTOU race where two concurrent re-activations by the same user could both
    /// slip through and leave two active rows for the same user.
    ///
    /// `revoked_by` is written to the `revoked_by` audit column of the prior active
    /// record (typically equals `activated_by`).
    async fn activate_crypto_officer_ceremony(
        &self,
        sealed_record: &str,
        activated_by: &str,
        revoked_by: &str,
    ) -> InterfaceResult<()>;

    /// Retrieve the active (non-revoked) sealed ceremony record for a specific user.
    async fn get_crypto_officer_activation_by(&self, user: &str)
    -> InterfaceResult<Option<String>>;

    /// Returns `true` when at least one user has an active ceremony activation.
    async fn is_any_crypto_officer_activated(&self) -> InterfaceResult<bool>;

    /// Revoke `activated_by`'s active ceremony record (set `revoked_at` to now).
    ///
    /// `revoked_by` is the user who issued the revocation (audit trail).
    /// `activated_by` filters which user's record to revoke — only that user's
    /// record is touched; other users' records remain unaffected.
    /// No-op if the target user has no active record.
    async fn revoke_crypto_officer_activation(
        &self,
        revoked_by: &str,
        activated_by: &str,
    ) -> InterfaceResult<()>;

    // ── CRL persistence (RFC 5280 §5) ──────────────────────────────────────

    /// Persist the CRL for `issuer_id`, unless the stored one has a CRL Number
    /// greater than or equal to `crl_number`.
    ///
    /// Called by `generate_crl` after every successful CRL signing so the
    /// public CDP endpoint can resume serving after a server restart without
    /// requiring a manual re-generation.
    ///
    /// The comparison is per issuer and atomic in the store: KMS instances sharing
    /// a database can generate CRLs for one issuer at the same time, and the CRL
    /// Number of the stored (published) CRL must never decrease (RFC 5280 §5.2.3).
    ///
    /// Returns `true` when the CRL was stored, `false` when the stored CRL was kept.
    ///
    /// # Arguments
    /// * `issuer_id`    — UID of the CA certificate (primary key)
    /// * `crl_der`      — DER-encoded signed CRL bytes
    /// * `crl_number`   — Monotonically increasing CRL sequence number (RFC 5280 §5.2.3)
    /// * `generated_at` — ISO-8601 UTC timestamp of generation
    /// * `next_update`  — ISO-8601 UTC timestamp of expiry
    async fn upsert_crl(
        &self,
        issuer_id: &str,
        crl_der: &[u8],
        crl_number: u64,
        generated_at: &str,
        next_update: &str,
    ) -> InterfaceResult<bool>;

    /// Retrieve the persisted CRL DER bytes and generation timestamp for `issuer_id`.
    ///
    /// Returns `None` when no CRL has ever been generated for this issuer.
    async fn get_crl(&self, issuer_id: &str) -> InterfaceResult<Option<(Vec<u8>, String)>>;

    /// List all issuer IDs with their stored `next_update` timestamps.
    ///
    /// Used by the background CRL refresh scheduler to identify CRLs that are
    /// expiring soon without fetching the full DER bytes for every CA.
    async fn list_crl_issuers(&self) -> InterfaceResult<Vec<(String, String)>>;

    /// Return the highest `crl_number` stored across all issuers, or `None` when
    /// no CRL has ever been persisted.
    ///
    /// Used on startup to seed the monotonically-increasing CRL sequence counter
    /// so that CRL Numbers remain strictly greater than any previously issued
    /// number across server restarts (RFC 5280 §5.2.3).
    async fn get_max_crl_number(&self) -> InterfaceResult<Option<u64>>;

    // ── Web UI session revocation ──────────────────────────────────────────

    /// Record the Web UI session `sid` as revoked until `expires_at` (Unix seconds), so that
    /// every KMS instance sharing this store refuses its cookie. Entries expired at `now`
    /// (Unix seconds) are dropped. Re-revoking a session is a no-op.
    async fn revoke_ui_session(&self, sid: &str, expires_at: i64, now: i64) -> InterfaceResult<()>;

    /// Whether the Web UI session `sid` was revoked. An entry may outlive the session's
    /// expiry until the next revocation purges it; the expired session is refused anyway.
    async fn is_ui_session_revoked(&self, sid: &str) -> InterfaceResult<bool>;

    // ── Event notifications (webhook subscriptions and dead letters) ───────

    /// Persist a new event subscription.
    async fn insert_event_subscription(&self, row: &EventSubscriptionRow) -> InterfaceResult<()>;

    /// All the event subscriptions, oldest first.
    async fn list_event_subscriptions(&self) -> InterfaceResult<Vec<EventSubscriptionRow>>;

    /// Delete a subscription and its dead letters; `false` when it does not exist.
    async fn delete_event_subscription(&self, id: &str) -> InterfaceResult<bool>;

    /// Persist a dead letter and drop the dead letters whose `failed_at` is before `purge_before`
    /// (Unix seconds), so that the table stays bounded. The purge is housekeeping: its failure is
    /// logged and never fails the insert (same for the purge of [`Self::claim_expiry_warning`]).
    async fn insert_event_dead_letter(
        &self,
        row: &EventDeadLetterRow,
        purge_before: i64,
    ) -> InterfaceResult<()>;

    /// The `limit` most recent dead letters, newest first.
    async fn list_event_dead_letters(&self, limit: u32)
    -> InterfaceResult<Vec<EventDeadLetterRow>>;

    /// Delete one dead letter; `false` when it does not exist.
    async fn delete_event_dead_letter(&self, id: &str) -> InterfaceResult<bool>;

    /// Record that the rotation warning of `uid` reached `threshold_days`. Returns `true` when
    /// it was not recorded with this threshold yet (the caller then sends the warning), `false`
    /// when it already was. Atomic within one database: two instances sharing it never both get
    /// `true`. On multi-region PostgreSQL, regions that claim during the replication lag can both
    /// get `true` (a duplicate warning).
    /// Rows warned before `purge_before` (Unix seconds) are deleted first.
    async fn claim_expiry_warning(
        &self,
        uid: &str,
        threshold_days: i64,
        now: i64,
        purge_before: i64,
    ) -> InterfaceResult<bool>;
}
