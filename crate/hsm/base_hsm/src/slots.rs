use std::{
    num::NonZeroUsize,
    ptr,
    sync::{
        Arc, Mutex, OnceLock, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use cosmian_logger::{debug, error, warn};
use lru::LruCache;
use pkcs11_sys::{
    CK_FLAGS, CK_MECHANISM_INFO, CK_MECHANISM_TYPE, CK_OBJECT_HANDLE, CK_SESSION_HANDLE,
    CK_SLOT_ID, CK_TOKEN_INFO, CK_ULONG, CKF_RW_SESSION, CKF_SERIAL_SESSION,
    CKF_USER_PIN_COUNT_LOW, CKF_USER_PIN_FINAL_TRY, CKF_USER_PIN_LOCKED, CKR_ARGUMENTS_BAD, CKR_OK,
    CKR_PIN_EXPIRED, CKR_PIN_INCORRECT, CKR_PIN_INVALID, CKR_PIN_LEN_RANGE, CKR_PIN_LOCKED,
    CKR_USER_ALREADY_LOGGED_IN, CKR_USER_PIN_NOT_INITIALIZED, CKU_USER,
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use zeroize::Zeroizing;

use crate::{
    HError, HResult, Session, hsm_call, hsm_capabilities::HsmCapabilities, hsm_lib::HsmLib,
    session::message_context::MessageMechanismSupport,
};

/// A cache structure that maps byte vectors to `CK_OBJECT_HANDLE` values using an LRU (Least Recently Used) strategy.
///
/// This struct wraps a mutex-protected LRU cache that associates object identifiers (as byte vectors)
/// with their corresponding PKCS#11 object handles. The cache helps improve performance by reducing
/// repeated lookups of frequently used objects.
///
/// The LRU cache automatically removes the least recently accessed entries when it reaches its capacity,
/// helping to manage memory usage while maintaining quick access to frequently used handles.
pub struct ObjectHandlesCache {
    handles: Mutex<LruCache<Vec<u8>, CK_OBJECT_HANDLE>>,
    metadata: Mutex<LruCache<CK_OBJECT_HANDLE, cosmian_kms_interfaces::SigningKeyMetadata>>,
}

const OBJECT_HANDLES_CACHE_SIZE: NonZeroUsize = NonZeroUsize::new(100).unwrap();

impl Default for ObjectHandlesCache {
    fn default() -> Self {
        Self::new()
    }
}

impl ObjectHandlesCache {
    #[must_use]
    pub fn new() -> Self {
        let max = OBJECT_HANDLES_CACHE_SIZE;
        Self {
            handles: Mutex::new(LruCache::new(max)),
            metadata: Mutex::new(LruCache::new(max)),
        }
    }

    /// Get the object handle for the specified key.
    pub fn get(&self, key: &[u8]) -> HResult<Option<CK_OBJECT_HANDLE>> {
        Ok(self
            .handles
            .lock()
            .map_err(|e| {
                HError::Default(format!(
                    "Failed to acquire lock on object handle cache: {e}"
                ))
            })?
            .get(key)
            .copied())
    }

    /// Get cached signing key metadata for the specified handle.
    pub fn get_metadata(
        &self,
        handle: CK_OBJECT_HANDLE,
    ) -> HResult<Option<cosmian_kms_interfaces::SigningKeyMetadata>> {
        Ok(self
            .metadata
            .lock()
            .map_err(|e| {
                HError::Default(format!(
                    "Failed to acquire lock on object metadata cache: {e}"
                ))
            })?
            .get(&handle)
            .cloned())
    }

    /// Insert cached signing key metadata for the specified handle.
    pub fn insert_metadata(
        &self,
        handle: CK_OBJECT_HANDLE,
        meta: cosmian_kms_interfaces::SigningKeyMetadata,
    ) -> HResult<()> {
        self.metadata
            .lock()
            .map_err(|e| {
                HError::Default(format!(
                    "Failed to acquire lock on object metadata cache: {e}"
                ))
            })?
            .put(handle, meta);
        Ok(())
    }

    /// Insert a new object handle into the cache.
    pub fn insert(&self, key: Vec<u8>, value: CK_OBJECT_HANDLE) -> HResult<()> {
        self.handles
            .lock()
            .map_err(|e| {
                HError::Default(format!(
                    "Failed to acquire lock on object handle cache: {e}"
                ))
            })?
            .put(key, value);
        Ok(())
    }

    /// Remove an object handle from the cache.
    pub fn remove(&self, key: &[u8]) -> HResult<()> {
        if let Ok(mut lock) = self.handles.lock()
            && let Some(handle) = lock.pop(key)
            && let Ok(mut meta_lock) = self.metadata.lock()
        {
            meta_lock.pop(&handle);
        }
        Ok(())
    }

    /// Remove all object handles from the cache.
    pub fn clear(&self) -> HResult<()> {
        if let Ok(mut lock) = self.handles.lock() {
            lock.clear();
        }
        if let Ok(mut meta_lock) = self.metadata.lock() {
            meta_lock.clear();
        }
        Ok(())
    }
}

/// A checked-out HSM session that is returned to its slot pool only after a
/// successful operation.
///
/// Dropping the guard without calling [`Self::checkin`] drops the underlying
/// session, which closes it instead of returning a potentially failed session
/// to the pool.
pub(crate) struct SessionGuard<'a> {
    slot: &'a SlotManager,
    session: Option<Session>,
    _permit: OwnedSemaphorePermit,
}

impl<'a> SessionGuard<'a> {
    /// Wrap a session checked out from `slot`, together with its concurrency permit.
    ///
    /// The permit is released exactly when this guard is dropped, either after `checkin`
    /// or when an operation fails and the checked-out session is closed.
    pub(crate) const fn new(
        slot: &'a SlotManager,
        session: Session,
        permit: OwnedSemaphorePermit,
    ) -> Self {
        Self {
            slot,
            session: Some(session),
            _permit: permit,
        }
    }

    /// Borrow the checked-out session while it remains owned by this guard.
    pub(crate) fn session(&self) -> HResult<&Session> {
        self.session
            .as_ref()
            .ok_or_else(|| HError::Default("HSM session guard is empty".to_owned()))
    }

    /// Return a successfully used session to its slot pool.
    pub(crate) fn checkin(mut self) {
        if let Some(session) = self.session.take() {
            self.slot.checkin_session(session);
        }
    }
}

/// How close the token's user PIN is to being locked, as reported by `C_GetTokenInfo`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserPinState {
    /// No PIN counter warning.
    Healthy,
    /// `CKF_USER_PIN_COUNT_LOW`: one or more incorrect PIN attempts were recorded.
    CountLow,
    /// `CKF_USER_PIN_FINAL_TRY`: one more failure locks the PIN.
    FinalTry,
    /// `CKF_USER_PIN_LOCKED`: the PIN is locked and needs an administrator reset.
    Locked,
}

impl UserPinState {
    /// Derive the state from the `flags` of `CK_TOKEN_INFO`; the most severe flag wins.
    #[must_use]
    pub const fn from_token_flags(flags: CK_FLAGS) -> Self {
        if flags & CKF_USER_PIN_LOCKED != 0 {
            Self::Locked
        } else if flags & CKF_USER_PIN_FINAL_TRY != 0 {
            Self::FinalTry
        } else if flags & CKF_USER_PIN_COUNT_LOW != 0 {
            Self::CountLow
        } else {
            Self::Healthy
        }
    }

    /// Error explaining why the login must be refused, or `None` when it may proceed: a wrong
    /// PIN on the final try locks the token, and a locked token needs its security officer.
    fn login_refusal(self, slot_id: usize) -> Option<HError> {
        let (flag, detail) = match self {
            Self::Locked => (
                "CKF_USER_PIN_LOCKED",
                "the PIN is locked and must be reset by the HSM security officer",
            ),
            Self::FinalTry => (
                "CKF_USER_PIN_FINAL_TRY",
                "one more wrong PIN would lock the token; fix the configured PIN first",
            ),
            Self::Healthy | Self::CountLow => return None,
        };
        Some(HError::Default(format!(
            "HSM slot {slot_id}: {flag} is set, refusing to log in: {detail}"
        )))
    }
}

fn user_pin_state_from_optional_flags(
    flags: Option<CK_FLAGS>,
    slot_id: usize,
) -> HResult<UserPinState> {
    let flags = flags.ok_or_else(|| {
        HError::Default(format!(
            "HSM slot {slot_id}: C_GetTokenInfo is unavailable; refusing login because the PIN counter cannot be checked"
        ))
    })?;
    Ok(UserPinState::from_token_flags(flags))
}

struct LoginSessionState {
    password: Option<Zeroizing<String>>,
    session: Option<Session>,
    /// Set once the token refused the PIN: no further `C_Login` is attempted, so requests cannot
    /// drive the token's retry counter to `CKR_PIN_LOCKED`.
    rejection: Option<String>,
}

impl LoginSessionState {
    /// The PIN to log in with, `None` when no login is due, or the latched rejection.
    fn next_attempt(&mut self) -> HResult<Option<Zeroizing<String>>> {
        if let Some(message) = &self.rejection {
            return Err(HError::LoginRejected(message.clone()));
        }
        if self.session.is_some() {
            return Ok(None);
        }
        Ok(self.password.take())
    }

    /// Whether the slot authenticates with a PIN, before, during or after the login. A refused
    /// PIN is dropped from `password` but still counts: the token stays flagged by health checks.
    const fn uses_login(&self) -> bool {
        self.password.is_some() || self.session.is_some() || self.rejection.is_some()
    }

    /// A PIN refusal is latched; any other failure (e.g. no free session) keeps the PIN for a retry.
    fn record_failure(&mut self, password: Zeroizing<String>, error: &HError) {
        if let HError::LoginRejected(message) = error {
            self.rejection = Some(message.clone());
        } else {
            self.password = Some(password);
        }
    }
}

/// `C_Login` return codes that mean the token refused the PIN itself.
const fn is_pin_rejection(rv: pkcs11_sys::CK_RV) -> bool {
    matches!(
        rv,
        CKR_PIN_INCORRECT
            | CKR_PIN_INVALID
            | CKR_PIN_LEN_RANGE
            | CKR_PIN_EXPIRED
            | CKR_PIN_LOCKED
            | CKR_USER_PIN_NOT_INITIALIZED
    )
}

/// Best-effort close of a session whose login failed; it is not wrapped in a `Session`, so
/// nothing else would release the handle.
fn close_failed_login_session(hsm_lib: &HsmLib, session_handle: CK_SESSION_HANDLE) {
    let closed = || -> HResult<()> {
        hsm_call!(
            hsm_lib,
            "Failed closing a session after a failed login",
            C_CloseSession,
            session_handle
        );
        Ok(())
    };
    if let Err(e) = closed() {
        warn!("{e}");
    }
}

/// A manager for a specific PKCS#11 slot in a Hardware Security Module (HSM).
///
/// This structure maintains the connection to a specific slot within an HSM,
/// managing the slot's session and object handles.
///
/// # Fields
///
/// * `hsm_lib` - A thread-safe reference to the HSM library interface
/// * `slot_id` - The unique identifier for this HSM slot
/// * `object_handles_cache` - A thread-safe cache of object handles for this slot
/// * `supported_oaep_hash_cache` - A thread-safe cache of supported hashing algorithms for rsa oaep
/// * `message_mechanism_support` - Mechanisms the token rejected for the message-signature API
/// * `login_state` - the optional password and lazily opened authenticated session
///
/// The `SlotManager` is responsible for coordinating operations on a specific HSM slot,
/// including session management and object handle caching.
pub struct SlotManager {
    hsm_lib: Arc<HsmLib>,
    slot_id: usize,
    object_handles_cache: Arc<ObjectHandlesCache>,
    supported_oaep_hash_cache: Arc<Mutex<Option<Vec<CK_MECHANISM_TYPE>>>>,
    message_mechanism_support: Arc<Mutex<MessageMechanismSupport>>,
    login_state: Mutex<LoginSessionState>,
    login_pending: AtomicBool,
    session_pool: Arc<Mutex<Vec<Session>>>,
    hsm_capabilities: HsmCapabilities,
    /// Bounds the number of PKCS#11 sessions concurrently checked out for this slot.
    /// Acquired (async) before every pooled session checkout; see `acquire_session_permit`.
    session_semaphore: Arc<Semaphore>,
    /// Supported algorithms, computed once: the mechanism list does not change while the
    /// slot is open, and querying it costs a session open/close plus PKCS#11 round-trips.
    pub(crate) supported_algorithms: OnceLock<Vec<cosmian_kms_interfaces::CryptoAlgorithm>>,
    /// Set when `C_Login` answered `CKR_USER_ALREADY_LOGGED_IN`: another session of the
    /// application kept the token logged in, so the PIN of this manager was not checked.
    pin_not_verified: AtomicBool,
}

impl SlotManager {
    /// Create a new `SlotManager` instance for the specified slot.
    /// If a login password is provided, the slot authenticates when its first session is opened.
    ///
    /// # Arguments
    /// * `hsm_lib` - A thread-safe reference to the HSM library interface.
    /// * `slot_id` - The unique identifier for this HSM slot.
    /// * `login_password` - An optional password to authenticate the slot.
    ///
    /// # Returns
    /// * `PResult<SlotManager>` - A result containing the `SlotManager` instance.
    ///
    /// # Errors
    /// * An error is returned if the configured password cannot authenticate the first session.
    ///
    /// PKCS#11 session creation and login are deferred until `open_session`, so callers can
    /// initialize a slot without performing FFI on an async executor.
    pub fn instantiate(
        hsm_lib: Arc<HsmLib>,
        slot_id: usize,
        login_password: Option<Zeroizing<String>>,
        hsm_capabilities: HsmCapabilities,
    ) -> HResult<Self> {
        let object_handles_cache = Arc::new(ObjectHandlesCache::new());
        let supported_oaep_hash_cache = Arc::new(Mutex::new(None));
        let message_mechanism_support = Arc::new(Mutex::new(MessageMechanismSupport::default()));
        let session_pool = Arc::new(Mutex::new(Vec::new()));
        let session_semaphore = Arc::new(Semaphore::new(hsm_capabilities.max_concurrent_sessions));
        let login_pending = login_password.is_some();
        Ok(Self {
            hsm_lib,
            slot_id,
            object_handles_cache,
            supported_oaep_hash_cache,
            message_mechanism_support,
            login_state: Mutex::new(LoginSessionState {
                password: login_password,
                session: None,
                rejection: None,
            }),
            login_pending: AtomicBool::new(login_pending),
            session_pool,
            hsm_capabilities,
            session_semaphore,
            supported_algorithms: OnceLock::new(),
            pin_not_verified: AtomicBool::new(false),
        })
    }

    /// Log the slot in now instead of at its first operation, to check its PIN.
    ///
    /// Returns `false` when the token answered `CKR_USER_ALREADY_LOGGED_IN`: PKCS#11 login is
    /// application-wide, so while another session of this process keeps the token logged in, the
    /// PIN cannot be checked. A slot without a PIN has nothing to check and returns `true`.
    ///
    /// # Errors
    /// Fails if the token refuses the PIN (the refusal is latched, see `LoginSessionState`) or
    /// if no session can be opened.
    pub(crate) fn login(&self) -> HResult<bool> {
        self.ensure_login_session()?;
        Ok(!self.pin_not_verified.load(Ordering::Relaxed))
    }

    /// Wait until no operation runs on this slot, at most `timeout`, and keep it so.
    ///
    /// The returned guard holds every session permit: new operations queue until it is dropped.
    ///
    /// # Errors
    /// Fails if operations still run after `timeout`; no permit is kept then.
    pub(crate) async fn drain(&self, timeout: Duration) -> HResult<OwnedSemaphorePermit> {
        acquire_all(
            self.session_semaphore.clone(),
            self.hsm_capabilities.max_concurrent_sessions,
            timeout,
        )
        .await
        .map_err(|e| HError::Default(format!("slot {}: {e}", self.slot_id)))
    }

    /// Stop using this manager after a reconfiguration replaced it (blocking: closes sessions).
    ///
    /// Its pooled and login sessions are closed, so that once every session of the token is
    /// closed the token logs the application out (PKCS#11 v2.40 §5.6, `C_CloseSession`). Any later
    /// session request on this manager fails instead of opening an unauthenticated session.
    /// Call it only while holding the guard of [`Self::drain`].
    pub(crate) fn retire(&self) {
        // a poisoned lock still holds sessions that must be closed
        let mut login_state = self
            .login_state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        login_state.rejection = Some(format!(
            "slot {} was reconfigured: retry the operation",
            self.slot_id
        ));
        login_state.password = None;
        if let Some(session) = login_state.session.take() {
            session.close_keeping_login();
        }
        drop(login_state);
        self.session_pool
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
    }

    /// Wake every request queued for a session of this retired manager: they get no permit and
    /// look the slot up again (see `BaseHsm::with_session`).
    pub(crate) fn close_session_queue(&self) {
        self.session_semaphore.close();
    }

    /// Get the HSM capabilities configured for this slot manager.
    #[must_use]
    pub const fn capabilities(&self) -> &HsmCapabilities {
        &self.hsm_capabilities
    }

    /// Retrieve the list of supported cryptographic mechanisms for this HSM slot.
    ///
    /// This function queries the HSM to determine which mechanisms (such as AES, RSA, or EC algorithms)
    /// are available for cryptographic operations within the specified slot.
    ///
    /// # Returns
    /// * `HResult<Vec<CK_MECHANISM_TYPE>>` - A result containing a vector of mechanism identifiers
    ///   supported by the HSM slot.
    ///
    /// # Errors
    /// * Returns an error if the HSM library does not provide the `C_GetMechanismList` function.
    /// * Returns an error if the HSM call to retrieve the mechanism count fails.
    /// * Returns an error if the HSM call to retrieve the mechanism list fails.
    ///
    /// # Safety
    /// This function calls unsafe FFI functions from the HSM library to query the mechanism list.
    /// The function ensures that memory is correctly allocated and truncated to the number of
    /// mechanisms actually returned by the HSM.
    pub fn get_supported_mechanisms(&self) -> HResult<Vec<CK_MECHANISM_TYPE>> {
        let mut count: CK_ULONG = 0;
        let slot_id: CK_SLOT_ID = CK_SLOT_ID::try_from(self.slot_id)?;
        // Get count of supported mechanisms
        hsm_call!(
            self.hsm_lib,
            "Failed to get mechanism count from HSM",
            C_GetMechanismList,
            slot_id,
            ptr::null_mut(),
            &raw mut count
        );

        // Get mechanism list
        let mut mechanisms = vec![0; usize::try_from(count)?];
        hsm_call!(
            self.hsm_lib,
            "Failed to get mechanism list from HSM",
            C_GetMechanismList,
            slot_id,
            mechanisms.as_mut_ptr(),
            &raw mut count
        );

        mechanisms.truncate(usize::try_from(count)?);
        Ok(mechanisms)
    }

    /// Retrieve detailed information about a specific cryptographic mechanism supported by this HSM slot.
    ///
    /// This function queries the HSM for information about the given mechanisms capabilities, such as
    /// minimum and maximum key sizes, and the supported flags (e.g., whether encryption, decryption,
    /// signing, or verification operations are available).
    ///
    /// # Arguments
    /// * `mech` - The identifier of the mechanism to query.
    ///
    /// # Returns
    /// * `HResult<CK_MECHANISM_INFO>` - A result containing a `CK_MECHANISM_INFO` structure
    ///   with details about the mechanism's capabilities and constraints.
    ///
    /// # Errors
    /// * Returns an error if the HSM library does not provide the `C_GetMechanismInfo` function.
    /// * Returns an error if the HSM call to retrieve the mechanism information fails.
    ///
    /// # Safety
    /// This function calls unsafe FFI functions from the HSM library to query mechanism information.
    pub fn get_mechanism_info(&self, mech: CK_MECHANISM_TYPE) -> HResult<CK_MECHANISM_INFO> {
        let slot_id: CK_SLOT_ID = CK_SLOT_ID::try_from(self.slot_id)?;
        let mut info = CK_MECHANISM_INFO::default();
        hsm_call!(
            self.hsm_lib,
            format!("Failed to get mechanism info for {}", mech),
            C_GetMechanismInfo,
            slot_id,
            mech,
            &raw mut info
        );
        Ok(info)
    }

    /// Read the user PIN counter flags of the token of this slot.
    ///
    /// Login is refused if the library cannot report the PIN counter state.
    ///
    /// # Errors
    /// * Returns an error if `C_GetTokenInfo` is unavailable.
    /// * Returns an error if `C_GetTokenInfo` fails.
    pub fn user_pin_state(&self) -> HResult<UserPinState> {
        if self.hsm_lib.C_GetTokenInfo.is_none() {
            debug!(
                "C_GetTokenInfo is not exported: refusing login because the PIN counter cannot be checked"
            );
            return user_pin_state_from_optional_flags(None, self.slot_id);
        }
        let slot_id: CK_SLOT_ID = CK_SLOT_ID::try_from(self.slot_id)?;
        let mut info = CK_TOKEN_INFO::default();
        hsm_call!(
            self.hsm_lib,
            format!("Failed to get token info of slot {slot_id}"),
            C_GetTokenInfo,
            slot_id,
            &raw mut info
        );
        user_pin_state_from_optional_flags(Some(info.flags), self.slot_id)
    }

    /// Whether this slot authenticates with a PIN (whether the login already happened or not).
    fn uses_login(&self) -> HResult<bool> {
        let login_state = self
            .login_state
            .lock()
            .map_err(|e| HError::Default(format!("Failed to lock HSM login state: {e}")))?;
        Ok(login_state.uses_login())
    }

    /// Report an error when the slot logs in with a PIN and the token PIN is final-try or
    /// locked, so that health checks flag the HSM without attempting any login.
    ///
    /// # Errors
    /// * Returns an error if the PIN state blocks logging in, or cannot be read.
    pub fn check_user_pin(&self) -> HResult<()> {
        if !self.uses_login()? {
            return Ok(());
        }
        self.user_pin_state()?
            .login_refusal(self.slot_id)
            .map_or(Ok(()), Err)
    }

    pub(crate) fn ensure_login_session(&self) -> HResult<()> {
        let mut login_state = self
            .login_state
            .lock()
            .map_err(|e| HError::Default(format!("Failed to lock HSM login state: {e}")))?;
        let Some(password) = login_state.next_attempt()? else {
            return Ok(());
        };
        match self.open_session_(false, Some(password.as_str())) {
            Ok(session) => {
                login_state.session = Some(session);
                self.login_pending.store(false, Ordering::SeqCst);
            }
            Err(error) => {
                login_state.record_failure(password, &error);
                return Err(error);
            }
        }
        Ok(())
    }

    pub(crate) fn login_pending(&self) -> bool {
        self.login_pending.load(Ordering::SeqCst)
    }

    /// Open a new session with the HSM slot.
    /// The session can be read-only or read-write, depending on the `read_write` parameter.
    /// # Arguments
    /// * `read_write` - A boolean flag indicating whether the session should be read-write.
    ///
    /// # Returns
    /// * `PResult<Session>` - A result containing the new session instance.
    ///
    /// # Errors
    /// * An error is returned if the session cannot be opened.
    /// * An error is returned if the HSM library does not support the necessary functions.
    /// * If the HSM returns an error during session creation, an error is returned.
    ///
    /// # Safety
    /// This function calls unsafe FFI functions from the HSM library to open a session.
    /// The function is safe to call, but care must be taken when using the resulting Session instance.
    /// The session is automatically closed when the Session instance is dropped.
    pub fn open_session(&self, read_write: bool) -> HResult<Session> {
        self.ensure_login_session()?;
        self.open_session_(read_write, None)
    }

    /// Acquire a bounded concurrency permit for this slot before checking out a session.
    ///
    /// Every pooled session checkout (`checkout_session`) must be preceded by acquiring this
    /// permit from the calling async context, keeping the number of concurrently in-flight
    /// PKCS#11 operations for this slot bounded by `HsmCapabilities::max_concurrent_sessions`
    /// instead of growing unboundedly under load. The returned permit must be held for the
    /// entire lifetime of the checked-out session (see `SessionGuard`) and released only when
    /// the session is returned or dropped.
    ///
    /// Returns `None` when a reconfiguration retired this manager while the request waited: the
    /// caller must look the slot up again.
    ///
    /// # Errors
    /// Returns an error if no session frees up within [`HSM_SESSION_PERMIT_TIMEOUT`].
    pub(crate) async fn acquire_session_permit(&self) -> HResult<Option<OwnedSemaphorePermit>> {
        acquire_with_timeout(self.session_semaphore.clone(), HSM_SESSION_PERMIT_TIMEOUT).await
    }

    /// Checkout for `sign`/`verify`: keeps any message context left open on the pooled
    /// session so consecutive signatures with the same key reuse it.
    ///
    /// The pool only ever holds read-write sessions, so callers can never receive a
    /// session with different access rights than the ones it was opened with.
    pub fn checkout_session_for_signature(&self) -> HResult<Session> {
        let pooled = {
            let mut pool = self
                .session_pool
                .lock()
                .map_err(|e| HError::Default(format!("Failed to lock session pool: {e}")))?;
            pool.pop()
        };
        pooled.map_or_else(|| self.open_session(true), Ok)
    }

    /// Checkout for every other operation: closes message contexts first, because a token
    /// may refuse other operations while one is active (`CKR_OPERATION_ACTIVE`).
    pub fn checkout_session(&self) -> HResult<Session> {
        let session = self.checkout_session_for_signature()?;
        // shortcut: mixed sign/other workloads re-init message contexts after each non-sign checkout; add a dedicated signing pool if that churn shows up in benchmarks.
        session.end_message_operations();
        Ok(session)
    }

    /// Return a healthy session to the pool for reuse.
    pub fn checkin_session(&self, session: Session) {
        if let Ok(mut pool) = self.session_pool.lock()
            && pool.len() < self.hsm_capabilities.max_concurrent_sessions
        {
            pool.push(session);
        }
        // Otherwise session drops and closes
    }

    fn open_session_(&self, read_write: bool, login_password: Option<&str>) -> HResult<Session> {
        let hsm_lib = &self.hsm_lib;
        let slot_id: CK_SLOT_ID = CK_SLOT_ID::try_from(self.slot_id)?;
        let flags: CK_FLAGS = if read_write {
            CKF_RW_SESSION | CKF_SERIAL_SESSION
        } else {
            CKF_SERIAL_SESSION
        };
        let mut session_handle: CK_SESSION_HANDLE = 0;

        // A failed login is retried on every session open: stop before the token locks.
        if login_password.is_some() {
            let pin_state = self.user_pin_state()?;
            if let Some(refusal) = pin_state.login_refusal(self.slot_id) {
                error!("{refusal}");
                return Err(refusal);
            }
            if pin_state == UserPinState::CountLow {
                warn!(
                    "HSM slot {slot_id}: CKF_USER_PIN_COUNT_LOW is set, previous logins failed; \
                     check the configured PIN before the token locks"
                );
            }
        }

        debug!(
            "Opening a session on slot: {slot_id}. Read write? {read_write}. Logging in? {}",
            login_password.is_some()
        );

        hsm_call!(
            hsm_lib,
            format!("HSM: Failed opening a session on slot: {slot_id}: return code"),
            C_OpenSession,
            slot_id,
            flags,
            ptr::null_mut(),
            None,
            &raw mut session_handle
        );

        if let Some(login_password) = login_password {
            debug!("Logging in session {session_handle} with password");
            let mut pwd_bytes = Zeroizing::new(login_password.as_bytes().to_vec());

            #[expect(unsafe_code, reason = "PKCS#11 slot/token C calls")]
            // SAFETY: `pwd_bytes` is a live owned buffer of exactly `pwd_bytes.len()` bytes (null when
            // empty), outliving the call; `session_handle` was just returned by `C_OpenSession`.
            let mut rv = unsafe {
                hsm_lib
                    .C_Login
                    .ok_or_else(|| HError::Default("C_Login not available on library".to_owned()))?(
                    session_handle,
                    CKU_USER,
                    if pwd_bytes.is_empty() {
                        ptr::null_mut()
                    } else {
                        pwd_bytes.as_mut_ptr()
                    },
                    CK_ULONG::try_from(pwd_bytes.len())?,
                )
            };
            if rv == CKR_ARGUMENTS_BAD
                && let (Some(login_user), Some((username, password))) =
                    (hsm_lib.C_LoginUser, login_password.split_once(':'))
            {
                let mut username_bytes = Zeroizing::new(username.as_bytes().to_vec());
                let mut password_bytes = Zeroizing::new(password.as_bytes().to_vec());
                #[expect(unsafe_code, reason = "PKCS#11 slot/token C calls")]
                {
                    // SAFETY: both buffers are live owned vectors passed with their exact
                    // lengths (null when empty) and outlive the `C_LoginUser` call.
                    rv = unsafe {
                        login_user(
                            session_handle,
                            CKU_USER,
                            if password_bytes.is_empty() {
                                ptr::null_mut()
                            } else {
                                password_bytes.as_mut_ptr()
                            },
                            CK_ULONG::try_from(password_bytes.len())?,
                            if username_bytes.is_empty() {
                                ptr::null_mut()
                            } else {
                                username_bytes.as_mut_ptr()
                            },
                            CK_ULONG::try_from(username_bytes.len())?,
                        )
                    };
                }
            }
            if rv == CKR_USER_ALREADY_LOGGED_IN {
                warn!("user already logged in, ignoring logging");
                self.pin_not_verified.store(true, Ordering::Relaxed);
            } else if rv != CKR_OK {
                close_failed_login_session(hsm_lib, session_handle);
                let message = format!(
                    "Failed logging in. Return code: {rv} ({})",
                    crate::pkcs11_return_code_name(rv)
                );
                return Err(if is_pin_rejection(rv) {
                    HError::LoginRejected(message)
                } else {
                    HError::Default(message)
                });
            }
        }

        Ok(Session::new(
            hsm_lib.clone(),
            session_handle,
            self.object_handles_cache.clone(),
            self.supported_oaep_hash_cache.clone(),
            self.message_mechanism_support.clone(),
            login_password.is_some(),
            self.hsm_capabilities.clone(),
        ))
    }
}

/// Longest wait for a pooled HSM session before the request fails.
const HSM_SESSION_PERMIT_TIMEOUT: Duration = Duration::from_secs(30);

/// Wait for a permit of `semaphore`, at most `timeout`; `None` once the semaphore is closed.
async fn acquire_with_timeout(
    semaphore: Arc<Semaphore>,
    timeout: Duration,
) -> HResult<Option<OwnedSemaphorePermit>> {
    let acquired = tokio::time::timeout(timeout, semaphore.acquire_owned())
        .await
        .map_err(|_elapsed| {
            HError::Default(format!(
                "timed out after {timeout:?} waiting for an HSM session"
            ))
        })?;
    Ok(acquired.ok())
}

/// Wait for all `permits` of `semaphore` at once, at most `timeout`.
///
/// Tokio semaphores are fair: while this waits, later requests queue behind it, so the wait ends
/// as soon as the operations already running finish.
async fn acquire_all(
    semaphore: Arc<Semaphore>,
    permits: usize,
    timeout: Duration,
) -> HResult<OwnedSemaphorePermit> {
    tokio::time::timeout(
        timeout,
        semaphore.acquire_many_owned(u32::try_from(permits)?),
    )
    .await
    .map_err(|_elapsed| {
        HError::Default(format!(
            "timed out after {timeout:?} waiting for the running HSM operations to finish"
        ))
    })?
    .map_err(|e| HError::Default(format!("the HSM slot is already retired: {e}")))
}

#[cfg(test)]
mod tests {
    use std::{sync::Arc, time::Duration};

    use pkcs11_sys::{
        CKF_USER_PIN_COUNT_LOW, CKF_USER_PIN_FINAL_TRY, CKF_USER_PIN_LOCKED, CKR_DEVICE_ERROR,
        CKR_PIN_INCORRECT, CKR_PIN_LOCKED,
    };
    use tokio::sync::Semaphore;
    use zeroize::Zeroizing;

    use super::{
        LoginSessionState, UserPinState, acquire_all, acquire_with_timeout, is_pin_rejection,
        user_pin_state_from_optional_flags,
    };
    use crate::HError;

    #[test]
    fn pin_state_follows_the_most_severe_token_flag() {
        assert_eq!(UserPinState::from_token_flags(0), UserPinState::Healthy);
        assert_eq!(
            UserPinState::from_token_flags(CKF_USER_PIN_COUNT_LOW),
            UserPinState::CountLow
        );
        assert_eq!(
            UserPinState::from_token_flags(CKF_USER_PIN_COUNT_LOW | CKF_USER_PIN_FINAL_TRY),
            UserPinState::FinalTry
        );
        assert_eq!(
            UserPinState::from_token_flags(CKF_USER_PIN_FINAL_TRY | CKF_USER_PIN_LOCKED),
            UserPinState::Locked
        );
    }

    #[test]
    fn only_final_try_and_locked_refuse_login() {
        assert!(UserPinState::Healthy.login_refusal(3).is_none());
        assert!(UserPinState::CountLow.login_refusal(3).is_none());
        assert!(UserPinState::FinalTry.login_refusal(3).is_some());
        assert!(UserPinState::Locked.login_refusal(3).is_some());
    }

    #[test]
    fn unavailable_token_info_refuses_to_assume_a_healthy_pin() {
        let err = user_pin_state_from_optional_flags(None, 3)
            .expect_err("an unknown PIN counter must block login");
        assert!(err.to_string().contains("PIN counter cannot be checked"));
    }

    fn state_with_pin() -> LoginSessionState {
        LoginSessionState {
            password: Some(Zeroizing::new("1234".to_owned())),
            session: None,
            rejection: None,
        }
    }

    #[test]
    fn rejected_pin_is_never_retried() {
        let mut state = state_with_pin();
        let pin = state.next_attempt().unwrap().unwrap();
        state.record_failure(pin, &HError::LoginRejected("PIN incorrect".to_owned()));
        // every later request fails fast without handing out the PIN again
        for _ in 0..3 {
            let err = state.next_attempt().unwrap_err();
            assert!(matches!(err, HError::LoginRejected(_)), "{err}");
        }
        assert!(state.password.is_none());
    }

    #[test]
    fn transient_login_failure_keeps_the_pin_for_a_retry() {
        let mut state = state_with_pin();
        let pin = state.next_attempt().unwrap().unwrap();
        state.record_failure(pin, &HError::Default("no free session".to_owned()));
        assert!(state.next_attempt().unwrap().is_some());
    }

    #[test]
    fn slot_keeps_using_login_after_the_pin_is_refused() {
        let mut state = state_with_pin();
        assert!(state.uses_login());
        let pin = state.next_attempt().unwrap().unwrap();
        state.record_failure(pin, &HError::LoginRejected("PIN incorrect".to_owned()));
        assert!(state.password.is_none());
        assert!(
            state.uses_login(),
            "a refused PIN must keep check_user_pin flagging the token"
        );
    }

    #[test]
    fn slot_without_pin_does_not_use_login() {
        let state = LoginSessionState {
            password: None,
            session: None,
            rejection: None,
        };
        assert!(!state.uses_login());
    }

    #[test]
    fn only_pin_refusals_are_latched() {
        assert!(is_pin_rejection(CKR_PIN_INCORRECT));
        assert!(is_pin_rejection(CKR_PIN_LOCKED));
        assert!(!is_pin_rejection(CKR_DEVICE_ERROR));
    }

    #[tokio::test(start_paused = true)]
    async fn session_permit_wait_times_out() {
        let semaphore = Arc::new(Semaphore::new(1));
        let _held = semaphore.clone().acquire_owned().await.unwrap();
        let err = acquire_with_timeout(semaphore.clone(), Duration::from_secs(30))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("timed out"), "{err}");
    }

    #[tokio::test]
    async fn closed_semaphore_yields_no_permit() {
        let semaphore = Arc::new(Semaphore::new(1));
        semaphore.close();
        let permit = acquire_with_timeout(semaphore, Duration::from_secs(30))
            .await
            .unwrap();
        assert!(permit.is_none());
    }

    #[tokio::test]
    async fn drain_holds_every_permit_until_released() {
        let semaphore = Arc::new(Semaphore::new(4));
        let drained = acquire_all(semaphore.clone(), 4, Duration::from_secs(30))
            .await
            .unwrap();
        assert_eq!(semaphore.available_permits(), 0);
        drop(drained);
        assert_eq!(semaphore.available_permits(), 4);
    }

    #[tokio::test(start_paused = true)]
    async fn drain_times_out_while_an_operation_runs_and_keeps_nothing() {
        let semaphore = Arc::new(Semaphore::new(4));
        let running = semaphore.clone().acquire_owned().await.unwrap();
        let err = acquire_all(semaphore.clone(), 4, Duration::from_secs(30))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("timed out"), "{err}");
        assert!(!semaphore.is_closed());
        drop(running);
        assert_eq!(semaphore.available_permits(), 4);
    }

    #[tokio::test]
    async fn drain_waits_for_the_running_operation() {
        let semaphore = Arc::new(Semaphore::new(2));
        let running = semaphore.clone().acquire_owned().await.unwrap();
        let waiter = tokio::spawn(acquire_all(semaphore.clone(), 2, Duration::from_secs(30)));
        tokio::task::yield_now().await;
        // a request arriving during the drain queues behind it
        assert_eq!(
            semaphore.clone().try_acquire_owned().unwrap_err(),
            tokio::sync::TryAcquireError::NoPermits
        );
        drop(running);
        let drained = waiter.await.unwrap().unwrap();
        assert_eq!(drained.num_permits(), 2);
    }
}
