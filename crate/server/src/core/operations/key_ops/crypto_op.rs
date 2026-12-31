//! KMIP cryptographic operation dispatch: key resolution, execution,
//! lifecycle enforcement, and usage-limit accounting.
//!
//! This module owns:
//! - [`CryptoOpSpec`] — operation-specific trait for crypto operations.

//! - [`KeySelectionSpec`] — generic key-selection spec shared with rekey operations.
//! - [`KeysetMode`] — how a bare keyset name is handled.
//! - [`perform_crypto_operation`] — generic entry point for all crypto ops.
//! - [`select_unique_key`] — single-candidate selection helper (also used by rekey).
//! - [`setup_object_lifecycle`] — lifecycle initialization for newly created objects.
//!
//! ## Key resolution pipeline
//!
//! ```text
//! UniqueIdentifier
//!   │
//!   ├─ Keyset detection (name / name@version)
//!   │  ├─ Explicit @version → resolve to single UID
//!   │  └─ Bare name:
//!   │     ├─ SingleLatest → resolve latest key
//!   │     └─ TryEach → walk keyset chain
//!   │
//!   ├─ Standard UID / tag resolution
//!   │
//!   ├─ Phase 1: Oracle (HSM) routing
//!   │
//!   └─ Phase 2: Database selection + uniqueness enforcement
//! ```

use std::{borrow::Borrow, collections::HashSet, sync::Arc};

use cosmian_kms_server_database::reexport::{
    cosmian_kmip::{
        kmip_0::kmip_types::{DRBGAlgorithm, ErrorReason, RNGAlgorithm, State},
        kmip_2_1::{
            KmipOperation,
            kmip_attributes::Attributes,
            kmip_objects::{Object, ObjectType},
            kmip_types::{CryptographicAlgorithm, RandomNumberGenerator, UniqueIdentifier},
        },
    },
    cosmian_kms_interfaces::ObjectWithMetadata,
};
use cosmian_logger::{trace, warn};
use time::OffsetDateTime;

use crate::{
    core::{
        KMS,
        opa::OpaMode,
        operations::{
            algorithm_policy::enforce_kmip_algorithm_policy_for_retrieved_key,
            digest::digest,
            disable_key::{disabled_error, ensure_enabled},
            rekey::versioned_update_op,
        },
        otel_metrics::outcome_label,
        retrieve_object_utils::{ensure_not_reserved_for_tsa, user_has_permission},
        uid_utils::{
            KeysetVersion, ObjectHandle, as_keyset_ref, parse_keyset_identifier,
            resolve_keyset_to_single_uid, resolve_uids, walk_keyset_chain,
        },
        wrapping::transported_hsm_key,
    },
    error::KmsError,
    middlewares::UserId,
    result::{KResult, KResultHelper},
};

/// Attempts of a version-conditional attribute update against concurrent updates of the same
/// object, before the request fails with `Conflict`.
pub(crate) const VERSIONED_UPDATE_MAX_ATTEMPTS: usize = 8;

// ─── Key lifecycle initialization ─────────────────────────────────────────────

/// Extension trait on [`Object`] for server-side lifecycle initialization.
///
/// This trait bridges the KMIP crate's [`Object::setup_lifecycle`] with the
/// server-crate-specific [`digest`] function (which requires OpenSSL). The
/// kmip crate has no OpenSSL dependency so the digest computation lives here.
pub(crate) trait ObjectLifecycleExt {
    /// Initialize lifecycle attributes on this newly created or imported object.
    ///
    /// Computes the KMIP digest (SHA-256 via OpenSSL), then delegates to
    /// [`Object::setup_lifecycle`] for the state-machine logic.
    fn setup_with_lifecycle(
        &mut self,
        object_type: ObjectType,
        requested_activation_date: Option<OffsetDateTime>,
    ) -> KResult<Attributes>;
}

impl ObjectLifecycleExt for Object {
    fn setup_with_lifecycle(
        &mut self,
        object_type: ObjectType,
        requested_activation_date: Option<OffsetDateTime>,
    ) -> KResult<Attributes> {
        let computed_digest = digest(self)?;
        // KMIP 1.4 §3.34 / §3.44: the server sets Fresh and the Random Number Generator
        // on every object it creates; `KmsRng` is described as in Query → QueryRNGs.
        let attributes = self.attributes_mut()?;
        attributes.fresh = Some(true);
        attributes.random_number_generator = Some(RandomNumberGenerator {
            rng_algorithm: RNGAlgorithm::DRBG,
            cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
            cryptographic_length: Some(256),
            hashing_algorithm: None,
            drbg_algorithm: Some(DRBGAlgorithm::CTR),
            recommended_curve: None,
            fips186_variation: None,
            prediction_resistance: Some(false),
        });
        Ok(self.setup_lifecycle(object_type, requested_activation_date, computed_digest)?)
    }
}

// ─── Keyset mode ──────────────────────────────────────────────────────────────

/// Determines how a keyset reference (bare name without `@version`) is handled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KeysetMode {
    /// Use only the latest key in the keyset (for encrypt, sign, MAC).
    SingleLatest,
    /// Try each key in the chain from newest to oldest (for decrypt, verify).
    TryEach,
}

// ─── Key selection trait ──────────────────────────────────────────────────────

/// Declarative specification for key selection shared across all KMIP operations.
///
/// Implemented by:
/// - Crypto operation marker structs (via the `CryptoOpSpec` supertrait relationship)
/// - Rekey operation structs (`SymmetricRekey`, `KeypairRekey`)
pub(crate) trait KeySelectionSpec {
    /// Human-readable operation name for error messages (e.g. `"Encrypt"`, `"ReKey"`).
    const OP_NAME: &'static str;

    /// The KMIP operation used for permission checks.
    const KMIP_OP: KmipOperation;

    /// Key states accepted by this operation.
    fn accepted_states() -> &'static [State];

    /// Whether permission checks require an exact operation grant.
    ///
    /// - `false` (default): a `Get` grant also authorizes the operation (crypto ops).
    /// - `true`: only an explicit grant of [`Self::KMIP_OP`] authorizes (rekey, destructive ops).
    fn strict_permission_check() -> bool {
        false
    }

    /// Determine if the managed object is eligible (object type + usage mask).
    fn is_key_eligible(owm: &ObjectWithMetadata, vendor_id: &str) -> bool;
}

// ─── Crypto operation specification ───────────────────────────────────────────

/// Declarative specification for KMIP cryptographic operations.
///
/// Implemented by zero-sized marker types (one per operation). A generic
/// `perform_crypto_operation` function uses these associated constants and methods
/// to perform oracle routing, database key selection, lifecycle enforcement,
/// policy checks, usage-limit accounting, and dispatches to the operation-specific
/// execution logic.
///
/// # Design
///
/// Each KMIP cryptographic operation (`Encrypt`, `Decrypt`, `Sign`, `SignatureVerify`,
/// `MAC`, `MACVerify`) implements this trait on a unit struct.
pub(crate) trait CryptoOpSpec {
    /// Human-readable operation name for error messages (e.g. `"Encrypt"`, `"Sign"`).
    const OP_NAME: &'static str;

    /// The KMIP operation enum value used for permission checks.
    const KMIP_OP: KmipOperation;

    /// The KMIP request type for this operation.
    type Request: Send + Sync;

    /// The KMIP response type for this operation.
    type Response: Send;

    /// Extract the `UniqueIdentifier` from the typed request.
    fn unique_identifier(request: &Self::Request) -> Option<&UniqueIdentifier>;

    /// How this operation handles a bare keyset name (no `@version` suffix).
    ///
    /// - `SingleLatest`: resolve to the latest key only (encrypt, sign, MAC).
    /// - `TryEach`: walk the chain and try each key newest→oldest (decrypt, verify).
    fn keyset_mode() -> KeysetMode {
        KeysetMode::SingleLatest
    }

    /// Refuse a request that cannot be run by walking a keyset ([`KeysetMode::TryEach`]):
    /// the walk keeps the first key that succeeds, so the operation must fail with a wrong
    /// key. Default: every request may walk.
    fn check_keyset_walk(_owm: &ObjectWithMetadata, _request: &Self::Request) -> KResult<()> {
        Ok(())
    }

    /// `true` when `response` means "not this key" without being an error (a verification
    /// answering `Invalid`): a keyset walk then tries the next, older key.
    fn is_wrong_key(_response: &Self::Response) -> bool {
        false
    }

    /// Compute the data length for `UsageLimits` enforcement.
    ///
    /// The meaning varies per operation:
    /// - Encrypt: plaintext length
    /// - Decrypt: ciphertext length
    /// - Sign/SignatureVerify: max(data, `digested_data`) length
    /// - MAC/MACVerify: data length
    fn usage_data_len(request: &Self::Request) -> usize;

    /// Number of AES-GCM invocations with a server-generated IV that this request makes with the
    /// key `owm`, which is already unwrapped. NIST SP 800-38D §8.3 caps them at 2^32 per key; the
    /// server refuses more.
    ///
    /// Default: 0 - override for the operations that encrypt with AES-GCM.
    fn gcm_invocations(_owm: &ObjectWithMetadata, _request: &Self::Request) -> u64 {
        0
    }

    /// Key states accepted by this operation.
    ///
    /// Per KMIP 2.1 §3.31:
    /// - Protection operations (Encrypt, Sign, MAC) require `Active` only.
    /// - Processing operations (Decrypt, Verify, `MACVerify`) accept `Active`,
    ///   `Deactivated`, and `Compromised` — because deactivated/compromised keys
    ///   must remain usable to process previously protected data.
    ///
    /// Default: `&[State::Active]` — override for processing operations.
    fn accepted_states() -> &'static [State] {
        &[State::Active]
    }

    /// Determine if the given managed object is eligible for this operation.
    ///
    /// Checks object type and `CryptographicUsageMask` as required by the operation.
    /// Returns `true` if the object can be used, `false` otherwise.
    fn is_key_eligible(owm: &ObjectWithMetadata, vendor_id: &str) -> bool;

    /// Map key-selection errors to operation-specific KMIP error messages.
    ///
    /// Default implementation collapses `ItemNotFound` and `Unauthorized` into a
    /// single `Kmip21Error(Item_Not_Found, ...)`. Operations that need distinct
    /// error variants (e.g. Encrypt, Decrypt) override this.
    fn map_selection_error(
        e: KmsError,
        unique_identifier: &UniqueIdentifier,
        _user: &UserId,
    ) -> KmsError {
        match e {
            KmsError::ItemNotFound(_) | KmsError::Unauthorized(_) => KmsError::Kmip21Error(
                ErrorReason::Item_Not_Found,
                format!(
                    "{}: no valid key for id: {unique_identifier}",
                    Self::OP_NAME
                ),
            ),
            other => other,
        }
    }

    /// Execute the operation locally using unwrapped key material.
    ///
    /// Local execution is pure CPU work on in-memory key material, hence synchronous.
    fn execute_local(
        kms: &KMS,
        owm: &ObjectWithMetadata,
        request: &Self::Request,
        user: &UserId,
    ) -> KResult<Self::Response>;

    /// Execute the operation via a crypto oracle (HSM / external key store).
    fn execute_oracle(
        kms: &KMS,
        request: &Self::Request,
        uid: &str,
        prefix: &str,
    ) -> impl Future<Output = KResult<Self::Response>> + Send;

    /// Execute the operation via a crypto oracle on the resolved object `owm`, so that its
    /// stored attributes can complete the request.
    fn execute_oracle_with_object(
        kms: &KMS,
        request: &Self::Request,
        owm: &ObjectWithMetadata,
        prefix: &str,
    ) -> impl Future<Output = KResult<Self::Response>> + Send {
        Self::execute_oracle(kms, request, owm.id(), prefix)
    }

    /// Execute one oracle member of a keyset walk without unauthenticated default fallbacks.
    fn execute_oracle_for_keyset(
        kms: &KMS,
        request: &Self::Request,
        owm: &ObjectWithMetadata,
        prefix: &str,
    ) -> impl Future<Output = KResult<Self::Response>> + Send {
        Self::execute_oracle_with_object(kms, request, owm, prefix)
    }
}

/// Every `CryptoOpSpec` implementor automatically satisfies `KeySelectionSpec`.
///
/// This avoids duplicate trait implementations for `EncryptOp`, `DecryptOp`, etc.
impl<T: CryptoOpSpec> KeySelectionSpec for T {
    const KMIP_OP: KmipOperation = T::KMIP_OP;
    const OP_NAME: &'static str = T::OP_NAME;

    fn accepted_states() -> &'static [State] {
        T::accepted_states()
    }

    fn is_key_eligible(owm: &ObjectWithMetadata, vendor_id: &str) -> bool {
        <T as CryptoOpSpec>::is_key_eligible(owm, vendor_id)
    }
}

/// Why a key the caller may use is still unusable for `operation`: the wrong object type
/// (`Invalid_Object_Type`) or a missing usage mask (`Incompatible_Cryptographic_Usage_Mask`).
/// `None` for operations that do not use this reporting.
fn ineligibility_reason(operation: KmipOperation, owm: &ObjectWithMetadata) -> Option<ErrorReason> {
    let accepted: &[ObjectType] = match operation {
        KmipOperation::Encrypt => &[
            ObjectType::Certificate,
            ObjectType::SymmetricKey,
            ObjectType::PublicKey,
            ObjectType::PGPKey,
        ],
        KmipOperation::Decrypt => &[
            ObjectType::SymmetricKey,
            ObjectType::PGPKey,
            ObjectType::PrivateKey,
        ],
        KmipOperation::Sign => &[ObjectType::PrivateKey, ObjectType::PGPKey],
        KmipOperation::SignatureVerify => &[
            ObjectType::Certificate,
            ObjectType::PublicKey,
            ObjectType::PrivateKey,
            ObjectType::PGPKey,
        ],
        KmipOperation::MAC => &[ObjectType::SymmetricKey],
        _ => return None,
    };
    Some(if accepted.contains(&owm.object().object_type()) {
        ErrorReason::Incompatible_Cryptographic_Usage_Mask
    } else {
        ErrorReason::Invalid_Object_Type
    })
}

// ─── Generic key selection ────────────────────────────────────────────────────

/// Result of key resolution for a cryptographic operation.
enum ResolvedKey {
    /// Key lives on an external crypto oracle (HSM / external key store).
    Oracle {
        uid: String,
        prefix: String,
        owm: Arc<ObjectWithMetadata>,
    },
    /// Key is in the local database: selected, Active, lifecycle-validated.
    /// NOT yet unwrapped — `perform_crypto_operation` handles unwrapping.
    Local(Arc<ObjectWithMetadata>),
    /// A keyset chain: ordered list of UIDs from newest to oldest.
    Keyset(Vec<String>),
}

impl KMS {
    /// Select exactly one key from pre-fetched candidates using the [`KeySelectionSpec`] pipeline.
    ///
    /// Applies the following filters in order:
    /// 1. **State** — `Spec::accepted_states()`
    /// 2. **Permission** — ownership or explicit grant, optionally with `Get` wildcard
    /// 3. **Eligibility** — `Spec::is_key_eligible()`
    /// 4. **Extra validation** — caller-supplied closure for operation-specific checks
    ///    (e.g. keyset-latest guard, crypto-param change rejection)
    ///
    /// Enforces uniqueness:
    /// - 0 eligible → `KmsError::ItemNotFound` or `KmsError::Unauthorized`
    /// - 1 eligible → `Ok(ObjectWithMetadata)`
    /// - \>1 eligible → `KmsError::InvalidRequest` (ambiguous)
    pub(crate) async fn select_unique_key<Spec, F>(
        &self,
        candidates: Vec<ObjectWithMetadata>,
        uid_display: &str,
        user: &UserId,
        extra_validation: F,
    ) -> KResult<ObjectWithMetadata>
    where
        Spec: KeySelectionSpec,
        F: Fn(&ObjectWithMetadata) -> KResult<()>,
    {
        self.select_unique_key_candidates::<Spec, F, ObjectWithMetadata>(
            candidates,
            uid_display,
            user,
            extra_validation,
        )
        .await
    }

    /// Select a cached local key without deep-cloning its metadata.
    async fn select_unique_key_arc<Spec, F>(
        &self,
        candidates: Vec<Arc<ObjectWithMetadata>>,
        uid_display: &str,
        user: &UserId,
        extra_validation: F,
    ) -> KResult<Arc<ObjectWithMetadata>>
    where
        Spec: KeySelectionSpec,
        F: Fn(&ObjectWithMetadata) -> KResult<()>,
    {
        self.select_unique_key_candidates::<Spec, F, Arc<ObjectWithMetadata>>(
            candidates,
            uid_display,
            user,
            extra_validation,
        )
        .await
    }

    async fn select_unique_key_candidates<Spec, F, Candidate>(
        &self,
        candidates: Vec<Candidate>,
        uid_display: &str,
        user: &UserId,
        extra_validation: F,
    ) -> KResult<Candidate>
    where
        Spec: KeySelectionSpec,
        F: Fn(&ObjectWithMetadata) -> KResult<()>,
        Candidate: Borrow<ObjectWithMetadata>,
    {
        let mut eligible: Vec<Candidate> = Vec::new();
        let mut found_but_no_permission = false;
        // Track state mismatches so we can surface a useful error instead of "not found".
        let mut wrong_state: Option<(String, State)> = None;
        // The caller is authorized on these keys, so telling why one is unusable leaks nothing.
        let mut ineligible: Option<(String, ErrorReason)> = None;
        // Same reasoning for a key an administrator disabled (reversible kill-switch).
        let mut disabled: Option<String> = None;

        for candidate in candidates {
            let owm = candidate.borrow();
            // 1. Permission check first: keys the caller may not use are reported as
            //    "not found", like a missing key, so neither their existence nor their
            //    state leaks to unauthorized callers.
            let authorized = if Spec::strict_permission_check() {
                // Strict: only exact operation grant (no Get wildcard)
                self.user_can_perform_operation(owm, user, &Spec::KMIP_OP)
                    .await?
            } else {
                // Lenient: Get grant also authorizes (standard for crypto ops).
                // `owm` is already loaded (object-cache hit on the hot path), so
                // use the owner-aware check to skip a redundant ownership query.
                self.is_owm_authorized_with_get_wildcard(owm, user, Spec::KMIP_OP)
                    .await?
            };
            if !authorized {
                // A caller that already holds an explicit grant on the key learns nothing
                // new from a permission error (XKS needs InvalidKeyUsage for a revoked
                // operation); any other caller gets "not found" (COSMIAN-2026-037).
                if !found_but_no_permission {
                    found_but_no_permission = !self
                        .database
                        .list_user_operations_on_object(owm.id(), user, true)
                        .await?
                        .is_empty();
                }
                continue;
            }

            // 2. Administrative disable: refused whatever the operation or state.
            if owm.is_disabled() {
                disabled.get_or_insert_with(|| owm.id().to_owned());
                continue;
            }

            // 3. State filter
            let effective = owm.effective_state();
            if !Spec::accepted_states().contains(&effective) {
                // Track live-but-wrong-state for a useful error message.
                // Skip Destroyed/DestroyedCompromised: those behave as "not found".
                if !matches!(effective, State::Destroyed | State::Destroyed_Compromised) {
                    wrong_state.get_or_insert_with(|| (owm.id().to_owned(), effective));
                }
                continue;
            }

            // 4. Eligibility (object type + usage mask)
            if !Spec::is_key_eligible(owm, self.vendor_id()) {
                if let Some(reason) = ineligibility_reason(Spec::KMIP_OP, owm) {
                    ineligible.get_or_insert_with(|| (owm.id().to_owned(), reason));
                }
                continue;
            }

            // 5. Extra validation (hard error on failure — not skipped)
            extra_validation(owm)?;

            eligible.push(candidate);
        }

        match eligible.len() {
            1 => eligible
                .into_iter()
                .next()
                .ok_or_else(|| KmsError::ItemNotFound("unreachable: len == 1".to_owned())),
            0 => Err(if found_but_no_permission {
                KmsError::Unauthorized(format!(
                    "{}: user {user} does not have permission to use key: {uid_display}",
                    Spec::OP_NAME,
                ))
            } else if let Some(uid) = disabled {
                disabled_error(&uid)
            } else if let Some((uid, state)) = wrong_state {
                KmsError::Kmip21Error(
                    ErrorReason::Wrong_Key_Lifecycle_State,
                    format!(
                        "{}: key {uid} is in state {state:?} but operation requires one of {:?}",
                        Spec::OP_NAME,
                        Spec::accepted_states()
                    ),
                )
            } else if let Some((uid, reason)) = ineligible {
                KmsError::Kmip21Error(
                    reason,
                    format!(
                        "{}: key {uid} is not usable for this operation: {reason:?}",
                        Spec::OP_NAME,
                    ),
                )
            } else {
                KmsError::ItemNotFound(format!(
                    "{}: no valid key found for identifier: {uid_display}",
                    Spec::OP_NAME,
                ))
            }),
            n => {
                let ids: Vec<&str> = eligible
                    .iter()
                    .map(|candidate| candidate.borrow().id())
                    .collect();
                Err(KmsError::InvalidRequest(format!(
                    "{}: identifier '{uid_display}' resolves to {n} valid keys {ids:?}; \
                     use a unique identifier",
                    Spec::OP_NAME,
                )))
            }
        }
    }

    /// Generic entry point for all cryptographic operations.
    ///
    /// Resolves the key (oracle or local), enforces algorithm policy,
    /// enforces and decrements usage limits, and dispatches to the
    /// operation-specific execution logic.
    ///
    /// The clone-before-unwrap pattern ensures wrapped key material is
    /// never persisted in plaintext (COSMIAN-2026-015).
    pub(crate) async fn perform_crypto_operation<Op: CryptoOpSpec>(
        &self,
        request: Op::Request,
        user: &UserId,
    ) -> KResult<Op::Response> {
        let unique_identifier =
            Op::unique_identifier(&request).ok_or(KmsError::UnsupportedPlaceholder)?;

        match self
            .resolve_key_for_operation::<Op>(unique_identifier, user)
            .await?
        {
            ResolvedKey::Oracle { uid, prefix, owm } => {
                self.execute_oracle_recorded::<Op>(&request, &uid, &owm, &prefix, false, user)
                    .await
            }
            ResolvedKey::Local(owm) => {
                self.execute_local_with_limits::<Op>(&owm, &request, user)
                    .await
            }
            ResolvedKey::Keyset(chain) => {
                self.execute_keyset_try_each::<Op>(&chain, &request, user)
                    .await
            }
        }
    }

    /// Execute a local operation with unwrapping and usage-limit accounting.
    ///
    /// `owm` is taken by mutable reference rather than by value: both call sites
    /// already own the object and don't need it afterward, so operating in place
    /// avoids moving the (comparatively large) `ObjectWithMetadata` struct -- `id`,
    /// `owner`, the `Object` enum, and the `Attributes` struct -- onto this
    /// function's stack frame on every cryptographic operation.
    async fn execute_local_with_limits<Op: CryptoOpSpec>(
        &self,
        owm: &ObjectWithMetadata,
        request: &Op::Request,
        user: &UserId,
    ) -> KResult<Op::Response> {
        let data_len = Op::usage_data_len(request);

        // Algorithm policy enforcement only inspects `KeyBlock`/`Attributes` metadata
        // (algorithm, length, curve), which is identical whether the key is wrapped or
        // not, so it can run once on `owm`, before any unwrapping takes place.
        ensure_not_reserved_for_tsa(self, owm, Op::KMIP_OP).await?;
        enforce_kmip_algorithm_policy_for_retrieved_key(&self.params, Op::OP_NAME, owm.id(), owm)?;
        owm.enforce_usage_limits(data_len)?;

        // Unwrapping replaces the wrapped key material with plaintext: only the disposable
        // `unwrapped` copy may ever hold it. `owm` must remain wrapped, as it is what the
        // usage-limit reservation persists (COSMIAN-2026-015). A non-wrapped key is used in
        // place, without the ~800-byte deep clone.
        let unwrapped = if owm.object().is_wrapped() {
            let object = Box::pin(self.get_unwrapped(owm.id(), owm.object(), user))
                .await
                .map_err(|e| match e {
                    // A deliberate refusal (hsm-bound key, distribution KEK, permission, KMIP
                    // reason) keeps its type instead of becoming a generic server error.
                    KmsError::NotSupported(_)
                    | KmsError::Unauthorized(_)
                    | KmsError::Kmip21Error(..)
                    | KmsError::InvalidRequest(_)
                    | KmsError::ItemNotFound(_) => e,
                    e => KmsError::ServerError(format!(
                        "{}: the key: {}, cannot be unwrapped.: {e}",
                        Op::OP_NAME,
                        owm.id()
                    )),
                })?;
            Some(ObjectWithMetadata::new(
                owm.id().to_owned(),
                object,
                owm.owner(),
                owm.state(),
                owm.attributes().clone(),
                owm.domain().to_owned(),
            ))
        } else {
            None
        };
        let key = unwrapped.as_ref().unwrap_or(owm);

        // Reserved before the operation: a failure afterwards wastes invocations, it never lets
        // one be used twice. Classified on the unwrapped key: the cipher needs its key bytes.
        let gcm_invocations = Op::gcm_invocations(key, request);
        if gcm_invocations > 0 {
            self.database
                .reserve_gcm_invocations(owm.id(), gcm_invocations)
                .await?;
        }

        // Reserved before the operation, atomically: concurrent requests can never overrun the
        // budget, a failure afterwards wastes units. The still-wrapped stored object is what
        // gets persisted (COSMIAN-2026-015).
        if owm.attributes().usage_limits.is_some() {
            self.reserve_usage_limits(owm, user, Op::OP_NAME, data_len)
                .await?;
        }
        Op::execute_local(self, key, request, user)
    }

    /// Run the operation on the HSM / crypto oracle owning `prefix` and count it in the
    /// HSM metrics. With `hsm_transport_key`, Encrypt and Decrypt with a sensitive HSM AES
    /// key run locally on the copy of the key that the HSM wrapped for the KMS.
    async fn execute_oracle_recorded<Op: CryptoOpSpec>(
        &self,
        request: &Op::Request,
        uid: &str,
        owm: &ObjectWithMetadata,
        prefix: &str,
        keyset_member: bool,
        user: &UserId,
    ) -> KResult<Op::Response> {
        // The AES-GCM invocation cap of a transported key is counted in the default database
        // under the HSM uid (`Database::reserve_gcm_invocations`); the HSM keeps no usage limits.
        if matches!(Op::KMIP_OP, KmipOperation::Encrypt | KmipOperation::Decrypt)
            && let Some(local) = transported_hsm_key(self, uid, owm, prefix).await?
        {
            return self
                .execute_local_with_limits::<Op>(&local, request, user)
                .await;
        }
        let result = if keyset_member {
            Op::execute_oracle_for_keyset(self, request, owm, prefix).await
        } else {
            Op::execute_oracle_with_object(self, request, owm, prefix).await
        };
        if let Some(metrics) = &self.metrics {
            let runtime = self.hsm_runtime();
            let model = crate::core::uid_utils::hsm_model_from_prefix(&runtime.instances, prefix);
            metrics.record_hsm_operation(Op::OP_NAME, model, outcome_label(&result));
        }
        result
    }

    /// Try each key in a keyset chain (newest→oldest) until one succeeds.
    ///
    /// The traversal is unbounded: `walk_keyset_chain` already guarantees termination
    /// via cycle detection.  A server-side warning is emitted whenever the depth is
    /// ≥ `params.keyset_warn_depth`.
    async fn execute_keyset_try_each<Op: CryptoOpSpec>(
        &self,
        chain: &[String],
        request: &Op::Request,
        user: &UserId,
    ) -> KResult<Op::Response> {
        let mut last_err: Option<KmsError> = None;
        // First (newest) member's `Invalid` verdict, returned when no member verifies.
        let mut invalid: Option<Op::Response> = None;

        for (depth, uid) in chain.iter().enumerate() {
            let Some(owm) = self.database.retrieve_object_arc(uid).await? else {
                continue;
            };

            // State filter: per KMIP 2.1 §3.31, processing operations (Decrypt, Verify)
            // accept Deactivated/Compromised keys; protection operations require Active only.
            if !Op::accepted_states().contains(&owm.effective_state()) {
                continue;
            }

            // Permission check — `owm` was just retrieved above, so use the
            // owner-aware check to avoid a redundant `is_object_owned_by` query.
            if !self
                .is_owm_authorized_with_get_wildcard(&owm, user, Op::KMIP_OP)
                .await?
            {
                continue;
            }

            // A disabled member is never used; keep the reason in case no other member works.
            if owm.is_disabled() {
                last_err = Some(disabled_error(owm.id()));
                continue;
            }

            // Eligibility check. Like on the standard oracle path, HSM members skip it: their
            // usage mask is derived from the key type, not read from the token, and the HSM
            // enforces key usage itself.
            let hsm = ObjectHandle::from(uid.as_str());
            if !hsm.is_hsm() && !Op::is_key_eligible(&owm, self.vendor_id()) {
                continue;
            }

            // Lifecycle check
            if owm.check_process_window().is_err() {
                continue;
            }

            ensure_not_reserved_for_tsa(self, &owm, Op::KMIP_OP).await?;
            Op::check_keyset_walk(&owm, request)?;

            let result = if let ObjectHandle::Hsm { prefix, .. } = hsm {
                // Same algorithm policy as for the local path (metadata only).
                async {
                    enforce_kmip_algorithm_policy_for_retrieved_key(
                        &self.params,
                        Op::OP_NAME,
                        owm.id(),
                        &owm,
                    )?;
                    self.execute_oracle_recorded::<Op>(request, uid, &owm, prefix, true, user)
                        .await
                }
                .await
            } else {
                self.execute_local_with_limits::<Op>(&owm, request, user)
                    .await
            };
            match result {
                // A verification with the wrong generation answers `Invalid`: try older ones.
                Ok(response) if Op::is_wrong_key(&response) => {
                    invalid.get_or_insert(response);
                }
                Ok(response) => {
                    let depth_u32 = u32::try_from(depth).unwrap_or(u32::MAX);
                    let warn_threshold = self.params.keyset_warn_depth;
                    if depth_u32 >= warn_threshold {
                        warn!(
                            "{}: keyset chain depth {} ≥ warn threshold {} for uid {}; \
                             consider re-encrypting with the latest key",
                            Op::OP_NAME,
                            depth_u32,
                            warn_threshold,
                            uid
                        );
                    }
                    return Ok(response);
                }
                Err(e) => {
                    trace!(
                        "execute_keyset_try_each: key {} failed for {}: {}",
                        uid,
                        Op::OP_NAME,
                        e
                    );
                    last_err = Some(e);
                }
            }
        }

        if let Some(response) = invalid {
            return Ok(response);
        }
        Err(last_err.unwrap_or_else(|| {
            KmsError::Kmip21Error(
                ErrorReason::Item_Not_Found,
                format!(
                    "{}: decryption failed — no key in the keyset could process the request",
                    Op::OP_NAME
                ),
            )
        }))
    }

    /// Check whether a user is authorized to perform `operation` on the object
    /// identified by `uid`, with `Get` wildcard for non-HSM keys.
    ///
    /// The user is authorized if they own the object, or have been granted the
    /// specific `operation` **or** `Get` (which implies read-level access).
    /// For HSM keys (prefix-based UIDs), the `Get` wildcard is **not** applied.
    ///
    /// When the caller already holds the [`ObjectWithMetadata`] — the common case
    /// on the crypto hot-path, where it is served from the object cache — prefer
    /// [`Self::is_owm_authorized_with_get_wildcard`]: it reads the owner from the
    /// in-memory object and avoids the extra `is_object_owned_by` database
    /// round-trip performed here.
    ///
    /// When OPA is active, the object is loaded and the decision delegated to
    /// [`user_has_permission`], so that ownership or a grant cannot bypass the OPA
    /// policy; an object absent from the database is denied.
    pub(crate) async fn is_user_authorized_with_get_wildcard(
        &self,
        uid: &str,
        user: &UserId,
        operation: KmipOperation,
    ) -> KResult<bool> {
        if self.opa_mode() != OpaMode::Disabled {
            return match self.database.retrieve_object_arc(uid).await? {
                Some(owm) => user_has_permission(user, Some(&*owm), &operation, self).await,
                None => Ok(false),
            };
        }
        if self.database.is_object_owned_by(uid, user).await? {
            return Ok(true);
        }
        self.user_has_granted_operation(uid, user, operation).await
    }

    /// Owner-aware variant of [`Self::is_user_authorized_with_get_wildcard`].
    ///
    /// The object owner is read directly from `owm` (already loaded, typically
    /// from the object cache), so the ownership check costs no database query.
    /// Non-owners fall back to the granted-operation lookup. This removes one
    /// database round-trip per cryptographic operation on the owner hot-path.
    ///
    /// When OPA is active, the decision is delegated to [`user_has_permission`], so
    /// that ownership or a grant cannot bypass the OPA policy.
    pub(crate) async fn is_owm_authorized_with_get_wildcard(
        &self,
        owm: &ObjectWithMetadata,
        user: &UserId,
        operation: KmipOperation,
    ) -> KResult<bool> {
        if self.opa_mode() != OpaMode::Disabled {
            return user_has_permission(user, Some(owm), &operation, self).await;
        }
        if owm.owner() == user {
            return Ok(true);
        }
        self.user_has_granted_operation(owm.id(), user, operation)
            .await
    }

    /// Shared authorization tail: does `user` hold an explicit grant for
    /// `operation` on the object `uid` (honoring the `Get` wildcard for non-HSM
    /// keys)?
    ///
    /// Ownership is **not** checked here — callers must handle the owner case
    /// first. HSM keys (prefix-based UIDs) require an explicit per-operation
    /// grant and never honor the `Get` wildcard.
    async fn user_has_granted_operation(
        &self,
        uid: &str,
        user: &UserId,
        operation: KmipOperation,
    ) -> KResult<bool> {
        let ops = self
            .database
            .list_user_operations_on_object(uid, user, false)
            .await?;

        // HSM keys: each operation must be explicitly granted — no Get wildcard
        if ObjectHandle::from(uid).is_hsm() {
            return Ok(ops.iter().any(|p| *p == operation));
        }

        Ok(ops
            .iter()
            .any(|p| *p == operation || *p == KmipOperation::Get))
    }

    /// Consume `data_len` from the key's Usage Limits before the operation runs. The update is
    /// conditional on the stored version, so concurrent requests can never overrun the budget.
    /// The stored (still wrapped) object is persisted, never an unwrapped copy (COSMIAN-2026-015).
    async fn reserve_usage_limits(
        &self,
        owm: &ObjectWithMetadata,
        user: &UserId,
        op_name: &str,
        data_len: usize,
    ) -> KResult<()> {
        self.update_attributes_versioned(owm, user, op_name, |current, target| {
            // The conflict may come from a concurrent disable: re-check the fresh copy.
            ensure_enabled(current)?;
            current.enforce_usage_limits(data_len)?;
            // The limit may have been deleted concurrently: nothing to consume.
            if let Some(mut limits) = current.attributes().usage_limits.clone() {
                limits.consume(data_len);
                target.usage_limits = Some(limits);
            }
            Ok(())
        })
        .await
    }

    /// Persists an attribute change of the stored object, conditional on its stored version and
    /// retried on a fresh read after a `Conflict`, so concurrent updates are never lost (the
    /// Usage Limits Count can never be overrun).
    ///
    /// `apply(current, target)` derives the change from `current`, the stored object, and
    /// writes it into `target`. It runs on the metadata attributes, then on the key-block copy
    /// inside the object that Get and Export return, so both stay in step; a wrapped object has
    /// no readable key-block attributes and stays untouched. An error from `apply` aborts the
    /// update. The stored (still wrapped) object is persisted, never an unwrapped copy
    /// (COSMIAN-2026-015).
    pub(crate) async fn update_attributes_versioned(
        &self,
        owm: &ObjectWithMetadata,
        user: &UserId,
        op_name: &str,
        apply: impl Fn(&ObjectWithMetadata, &mut Attributes) -> KResult<()>,
    ) -> KResult<()> {
        let mut fresh: Option<Arc<ObjectWithMetadata>> = None;
        for _ in 0..VERSIONED_UPDATE_MAX_ATTEMPTS {
            // `Database::atomic` invalidates the cache on `Conflict`, so a re-read is fresh.
            let current: &ObjectWithMetadata = fresh.as_deref().unwrap_or(owm);
            let mut attributes = current.attributes().clone();
            apply(current, &mut attributes)?;
            let mut object = current.object().clone();
            if let Ok(object_attributes) = object.attributes_mut() {
                apply(current, object_attributes)?;
            }
            let op = versioned_update_op(current, object, attributes);
            match self
                .database
                .atomic(user, &[op])
                .await
                .map_err(KmsError::from)
            {
                Ok(_) => return Ok(()),
                Err(KmsError::Conflict(_)) => {
                    fresh = Some(
                        self.database
                            .retrieve_object_arc(owm.id())
                            .await?
                            .ok_or_else(|| KmsError::ItemNotFound(owm.id().to_owned()))?,
                    );
                }
                Err(e) => {
                    return Err(KmsError::ServerError(format!(
                        "{op_name}: failed to persist the updated attributes of {}: {e}",
                        owm.id()
                    )));
                }
            }
        }
        Err(KmsError::Conflict(format!(
            "{op_name}: the attributes of {} changed concurrently, retry the request",
            owm.id()
        )))
    }

    /// Collect the single eligible crypto-oracle UID for a cryptographic operation.
    ///
    /// Returns `Ok(None)` if no oracle UID is eligible, `Ok(Some((uid, prefix)))` for
    /// exactly one, or `Err(InvalidRequest)` when multiple are ambiguously eligible.
    async fn select_eligible_oracle_uid(
        &self,
        operation: KmipOperation,
        op_name: &str,
        candidate_uids: &HashSet<String>,
        unique_identifier: &UniqueIdentifier,
        user: &UserId,
    ) -> KResult<Option<(String, String)>> {
        let mut eligible: Vec<(String, String)> = Vec::new();
        for uid in candidate_uids {
            if let ObjectHandle::Hsm { prefix, .. } = ObjectHandle::from(uid) {
                if !self
                    .is_user_authorized_with_get_wildcard(uid, user, operation)
                    .await?
                {
                    continue;
                }
                eligible.push((uid.clone(), prefix.to_owned()));
            }
        }
        match eligible.len() {
            0 => Ok(None),
            1 => Ok(eligible.into_iter().next()),
            n => {
                let ids: Vec<&str> = eligible.iter().map(|(uid, _)| uid.as_str()).collect();
                Err(KmsError::InvalidRequest(format!(
                    "{op_name}: identifier {unique_identifier} resolves to {n} valid oracle keys \
                     {ids:?}; use a unique identifier",
                )))
            }
        }
    }

    /// Load the keyset member `uid` selected for `Op`, after checking `user` may use it.
    ///
    /// Keyset members are looked up by name, not by grant (the HSM store returns every
    /// member whatever the caller), so authorization is enforced here, before the process
    /// window and state checks: a refused caller gets "not found", unless it already holds a
    /// grant on the key, so neither the key's existence nor its state leaks (COSMIAN-2026-037).
    async fn load_keyset_member<Op: CryptoOpSpec>(
        &self,
        uid: &str,
        unique_identifier: &UniqueIdentifier,
        user: &UserId,
    ) -> KResult<Arc<ObjectWithMetadata>> {
        let not_found = || {
            KmsError::ItemNotFound(format!(
                "{}: no valid key found for identifier: {unique_identifier}",
                Op::OP_NAME
            ))
        };
        let owm = self
            .database
            .retrieve_object_arc(uid)
            .await?
            .ok_or_else(not_found)?;
        // HSM ownership is HSM-admin membership, which `owm.owner()` alone does not capture
        if owm.owner() != user
            && !self
                .is_user_authorized_with_get_wildcard(uid, user, Op::KMIP_OP)
                .await?
        {
            let has_grant = !self
                .database
                .list_user_operations_on_object(uid, user, true)
                .await?
                .is_empty();
            return Err(if has_grant {
                KmsError::Unauthorized(format!(
                    "{}: user {user} does not have permission to use key: {unique_identifier}",
                    Op::OP_NAME,
                ))
            } else {
                not_found()
            });
        }
        ensure_enabled(&owm)?;
        owm.check_process_window()?;
        // KMIP §4.57: enforce state requirements for keyset-addressed keys
        let mut effective = owm.effective_state();
        // PKCS#11 has no KMIP state. Validate the live head, including for cached bare-name
        // resolutions: another KMS node can have rotated it since it entered the cache.
        if effective == State::Active
            && !Op::accepted_states().contains(&State::Deactivated)
            && ObjectHandle::from(uid).is_hsm()
            && !self
                .hsm_protection_key_is_latest(&owm, unique_identifier, user)
                .await?
        {
            effective = State::Deactivated;
        }
        if !Op::accepted_states().contains(&effective) {
            return Err(KmsError::Kmip21Error(
                ErrorReason::Wrong_Key_Lifecycle_State,
                format!(
                    "{}: key {uid} is in state {effective:?} but operation requires one of {:?}",
                    Op::OP_NAME,
                    Op::accepted_states()
                ),
            ));
        }
        Ok(owm)
    }

    /// Check the live HSM keyset, not cached attributes that can predate enrollment.
    async fn hsm_protection_key_is_latest(
        &self,
        owm: &ObjectWithMetadata,
        requested: &UniqueIdentifier,
        user: &UserId,
    ) -> KResult<bool> {
        // A generated public-key id is `base@N_pk`, not `base_pk@N`.
        let (private_uid, public_suffix) = owm
            .id()
            .strip_suffix("_pk")
            .map_or_else(|| (owm.id(), ""), |id| (id, "_pk"));
        let parsed = ObjectHandle::from(private_uid).hsm_parts()?;
        let fallback_name = format!("{}{public_suffix}", parsed.full_base_uid());
        let name = owm
            .attributes()
            .rotate_name
            .as_ref()
            .and_then(cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::kmip_types::RotateName::value).unwrap_or(fallback_name.as_str());
        let members = self
            .database
            .find_by_rotate_name_uncached(name, None, user)
            .await?;
        let Some((_, current)) = members.iter().find(|(id, _)| id == owm.id()) else {
            // A genuinely unenrolled, unversioned key has no keyset yet.
            if members.is_empty()
                && owm.attributes().rotate_name.is_none()
                && requested.as_str().is_some_and(|id| !id.contains('@'))
            {
                return Ok(true);
            }
            return Err(KmsError::Kmip21Error(
                ErrorReason::Item_Not_Found,
                format!(
                    "HSM key '{}' is absent from its live keyset '{name}'",
                    owm.id()
                ),
            ));
        };
        let generation = current.rotate_generation.unwrap_or(parsed.generation);
        Ok(!members
            .iter()
            .any(|(_, attrs)| attrs.rotate_generation.unwrap_or(0) > generation))
    }

    /// Resolve the key for a cryptographic operation using the [`CryptoOpSpec`] trait.
    ///
    /// Performs the entire key selection pipeline:
    /// 1. Keyset detection (name or name@version).
    /// 2. Standard UID / tag resolution.
    /// 3. Oracle (HSM) routing.
    /// 4. Database selection with `Op::is_key_eligible` + uniqueness enforcement.
    /// 5. Error mapping via `Op::map_selection_error`.
    /// 6. Process window enforcement (`ProcessStartDate` / `ProtectStopDate`).
    async fn resolve_key_for_operation<Op: CryptoOpSpec>(
        &self,
        unique_identifier: &UniqueIdentifier,
        user: &UserId,
    ) -> KResult<ResolvedKey> {
        let uid_str = unique_identifier
            .as_str()
            .context("The unique identifier must be a string")?;
        let object_handle = ObjectHandle::from(uid_str);

        // ── Single member: explicit HSM generation or keyset reference ───────────
        // An HSM UID with an explicit `@N` generation suffix, N >= 1 (e.g. `hsm::5::my-key@1`)
        // is a direct handle on that generation. Bare HSM UIDs and `@latest`/`@first`/`@0`
        // are keyset names that need rotation resolution: Encrypt/Sign→latest,
        // Decrypt/Verify→chain-walk. Both end up checked as keyset members, so a retired
        // generation is refused for protection operations however it is addressed.
        let explicit_hsm_generation = object_handle.is_hsm()
            && uid_str.contains('@')
            && parse_keyset_identifier(uid_str).is_none();
        let single_uid = if explicit_hsm_generation {
            Some(uid_str.to_owned())
        } else if let Some(keyset_ref) = as_keyset_ref(object_handle) {
            match (&keyset_ref.version, Op::keyset_mode()) {
                (KeysetVersion::Bare, KeysetMode::TryEach) => {
                    let chain = walk_keyset_chain(&keyset_ref.name, self, user).await?;
                    if !chain.is_empty() {
                        return Ok(ResolvedKey::Keyset(chain));
                    }
                    None
                }
                _ => resolve_keyset_to_single_uid(&keyset_ref, self, user).await?,
            }
        } else {
            None
        };
        if let Some(uid) = single_uid {
            let owm = self
                .load_keyset_member::<Op>(&uid, unique_identifier, user)
                .await?;
            // The HSM key material never leaves the token: run on the HSM, under the
            // same algorithm policy as the local path.
            if let ObjectHandle::Hsm { prefix, .. } = ObjectHandle::from(uid.as_str()) {
                enforce_kmip_algorithm_policy_for_retrieved_key(
                    &self.params,
                    Op::OP_NAME,
                    owm.id(),
                    &owm,
                )?;
                return Ok(ResolvedKey::Oracle {
                    uid: uid.clone(),
                    prefix: prefix.to_owned(),
                    owm,
                });
            }
            return Ok(ResolvedKey::Local(owm));
        }
        // Not a keyset → fall through to normal UID resolution

        // ── Standard UID / tag resolution ────────────────────────────────────────
        let uids = resolve_uids(object_handle, self)
            .await
            .context(Op::OP_NAME)?;

        // Phase 1 — Oracle (HSM / prefix) routing.
        if let Some((uid, prefix)) = self
            .select_eligible_oracle_uid(Op::KMIP_OP, Op::OP_NAME, &uids, unique_identifier, user)
            .await?
        {
            let owm = self
                .load_keyset_member::<Op>(&uid, unique_identifier, user)
                .await?;
            enforce_kmip_algorithm_policy_for_retrieved_key(
                &self.params,
                Op::OP_NAME,
                owm.id(),
                &owm,
            )?;
            return Ok(ResolvedKey::Oracle { uid, prefix, owm });
        }

        // Phase 2 — Standard database path: fetch candidates, filter, enforce uniqueness.
        let mut candidates = Vec::with_capacity(uids.len());
        for uid in &uids {
            if ObjectHandle::from(uid).is_hsm() {
                continue;
            }
            if let Some(owm) = self.database.retrieve_object_arc(uid).await? {
                candidates.push(owm);
            }
        }
        let uid_display = unique_identifier.to_string();
        let owm = self
            .select_unique_key_arc::<Op, _>(candidates, &uid_display, user, |_| Ok(()))
            .await
            .map_err(|e| Op::map_selection_error(e, unique_identifier, user))?;

        // Lifecycle enforcement: always check process window.
        owm.check_process_window()?;

        Ok(ResolvedKey::Local(owm))
    }
}

// ─── Tests ─────────────────────────────────────────────────────────────────────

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
                kmip_attributes::Attributes,
                kmip_data_structures::{KeyBlock, KeyMaterial, KeyValue},
                kmip_objects::{Object, ObjectType, SymmetricKey},
                kmip_types::{CryptographicAlgorithm, KeyFormatType},
            },
            time_normalize,
        },
        cosmian_kms_interfaces::ObjectWithMetadata,
    };
    use time::Duration;

    use super::ObjectLifecycleExt;
    use crate::result::KResult;

    fn test_object() -> Object {
        Object::SymmetricKey(SymmetricKey {
            key_block: KeyBlock {
                key_format_type: KeyFormatType::Raw,
                key_value: Some(KeyValue::Structure {
                    key_material: KeyMaterial::ByteString(vec![1, 2, 3, 4].into()),
                    attributes: Some(Box::new(Attributes::default())),
                }),
                key_compression_type: None,
                cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
                cryptographic_length: Some(256),
                key_wrapping_data: None,
            },
        })
    }

    /// Pins the states each cryptographic operation accepts, as documented in the state ×
    /// operation matrix of `documentation/docs/kmip_support/lifecycle.md`: protection needs
    /// Active, processing previously protected data also accepts Deactivated and Compromised.
    /// The Re-key rekeyers are pinned in `rekey/{symmetric,keypair}/sql.rs`.
    #[test]
    fn accepted_states_matrix() {
        use crate::core::operations::{
            DecryptOp, EncryptOp, SignOp,
            cms::{CmsOpenOp, CmsSignOp},
            key_ops::KeySelectionSpec,
            mac::{MacOp, MacVerifyOp},
            signature_verify::SignatureVerifyOp,
        };
        let protect = [State::Active];
        let process = [State::Active, State::Deactivated, State::Compromised];
        let rows: [(&str, &[State], &[State]); 8] = [
            ("Encrypt", EncryptOp::accepted_states(), &protect),
            ("Sign", SignOp::accepted_states(), &protect),
            ("MAC", MacOp::accepted_states(), &protect),
            ("CMS sign", CmsSignOp::accepted_states(), &protect),
            ("Decrypt", DecryptOp::accepted_states(), &process),
            (
                "SignatureVerify",
                SignatureVerifyOp::accepted_states(),
                &process,
            ),
            ("MACVerify", MacVerifyOp::accepted_states(), &process),
            ("CMS open", CmsOpenOp::accepted_states(), &process),
        ];
        for (name, accepted, expected) in rows {
            assert_eq!(accepted, expected, "{name}");
        }
    }

    #[test]
    fn test_effective_state_preactive_with_past_activation_date() -> KResult<()> {
        let attrs = Attributes {
            state: Some(State::PreActive),
            activation_date: Some(time_normalize()? - Duration::hours(1)),
            ..Default::default()
        };

        let owm = ObjectWithMetadata::new(
            "test-id".to_owned(),
            test_object(),
            "owner".to_owned(),
            State::PreActive,
            attrs,
            String::new(),
        );

        assert_eq!(owm.effective_state(), State::Active);
        Ok(())
    }

    #[test]
    fn test_effective_state_preactive_with_future_activation_date() -> KResult<()> {
        let attrs = Attributes {
            state: Some(State::PreActive),
            activation_date: Some(time_normalize()? + Duration::hours(1)),
            ..Default::default()
        };

        let owm = ObjectWithMetadata::new(
            "test-id".to_owned(),
            test_object(),
            "owner".to_owned(),
            State::PreActive,
            attrs,
            String::new(),
        );

        assert_eq!(owm.effective_state(), State::PreActive);
        Ok(())
    }

    #[test]
    fn test_effective_state_preactive_without_activation_date() {
        let attrs = Attributes {
            state: Some(State::PreActive),
            ..Default::default()
        };

        let owm = ObjectWithMetadata::new(
            "test-id".to_owned(),
            test_object(),
            "owner".to_owned(),
            State::PreActive,
            attrs,
            String::new(),
        );

        assert_eq!(owm.effective_state(), State::PreActive);
    }

    #[test]
    fn test_setup_object_lifecycle_past_date_gives_active() -> KResult<()> {
        let mut obj = test_object();
        let past = time_normalize()? - Duration::hours(1);
        let attrs = obj.setup_with_lifecycle(ObjectType::SymmetricKey, Some(past))?;
        assert_eq!(attrs.state, Some(State::Active));
        Ok(())
    }

    #[test]
    fn test_setup_object_lifecycle_no_date_gives_preactive() -> KResult<()> {
        let mut obj = test_object();
        let attrs = obj.setup_with_lifecycle(ObjectType::SymmetricKey, None)?;
        assert_eq!(attrs.state, Some(State::PreActive));
        assert_eq!(attrs.fresh, Some(true));
        assert_eq!(
            attrs.random_number_generator.map(|rng| rng.rng_algorithm),
            Some(super::RNGAlgorithm::DRBG)
        );
        Ok(())
    }

    #[test]
    fn test_setup_object_lifecycle_future_date_gives_preactive() -> KResult<()> {
        let mut obj = test_object();
        let future = time_normalize()? + Duration::hours(1);
        let attrs = obj.setup_with_lifecycle(ObjectType::SymmetricKey, Some(future))?;
        assert_eq!(attrs.state, Some(State::PreActive));
        assert_eq!(attrs.activation_date, Some(future));
        Ok(())
    }

    #[test]
    fn test_effective_state_active_remains_active() {
        let attrs = Attributes {
            state: Some(State::Active),
            ..Default::default()
        };

        let owm = ObjectWithMetadata::new(
            "test-id".to_owned(),
            test_object(),
            "owner".to_owned(),
            State::Active,
            attrs,
            String::new(),
        );

        assert_eq!(owm.effective_state(), State::Active);
    }

    #[test]
    fn test_effective_state_active_with_past_deactivation_date() -> KResult<()> {
        let attrs = Attributes {
            state: Some(State::Active),
            deactivation_date: Some(time_normalize()? - Duration::hours(1)),
            ..Default::default()
        };

        let owm = ObjectWithMetadata::new(
            "test-id".to_owned(),
            test_object(),
            "owner".to_owned(),
            State::Active,
            attrs,
            String::new(),
        );

        assert_eq!(owm.effective_state(), State::Deactivated);
        Ok(())
    }

    #[test]
    fn test_effective_state_active_with_future_deactivation_date() -> KResult<()> {
        let attrs = Attributes {
            state: Some(State::Active),
            deactivation_date: Some(time_normalize()? + Duration::hours(1)),
            ..Default::default()
        };

        let owm = ObjectWithMetadata::new(
            "test-id".to_owned(),
            test_object(),
            "owner".to_owned(),
            State::Active,
            attrs,
            String::new(),
        );

        assert_eq!(owm.effective_state(), State::Active);
        Ok(())
    }
}
