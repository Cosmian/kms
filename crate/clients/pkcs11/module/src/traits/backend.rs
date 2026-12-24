use std::sync::{
    Arc, LazyLock, RwLock,
    atomic::{AtomicBool, Ordering},
};

use zeroize::Zeroizing;

use super::{MacAlgorithm, MacUsage, SignatureAlgorithm, SymmetricKey};
use crate::{
    ModuleError, ModuleResult,
    core::object::Object,
    traits::{
        Certificate, DataObject, EncryptionAlgorithm, KeyAlgorithm, PrivateKey, PublicKey,
        SearchOptions, Version,
    },
};

pub struct SignContext {
    pub algorithm: SignatureAlgorithm,
    pub private_key: Arc<dyn PrivateKey>,
    pub operation: SignOperation,
    /// Payload stored for multipart `C_SignUpdate` operations.
    pub payload: Option<Vec<u8>>,
    /// Signature computed during a NULL-buffer length-query call (e.g. the first
    /// call of `C_SignFinal`/`C_Sign`'s two-call convention), cached so the
    /// follow-up call that actually copies the bytes out reuses this exact
    /// signature instead of re-signing. This is required for variable-length
    /// signatures (e.g. DER-encoded ECDSA, whose length varies call-to-call due
    /// to leading-zero bytes in r/s): re-signing on the second call could
    /// produce a different-length signature than what was reported by the
    /// length query, causing a spurious `CKR_BUFFER_TOO_SMALL`.
    pub pending_signature: Option<PendingSignature>,
}

/// Prints only the lengths of the byte buffers, never their content.
impl std::fmt::Debug for SignContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SignContext")
            .field("algorithm", &self.algorithm)
            .field("private_key", &self.private_key)
            .field("operation", &self.operation)
            .field("payload_len", &self.payload.as_ref().map(Vec::len))
            .field("pending_signature", &self.pending_signature)
            .finish()
    }
}

/// A signature cached between the two calls of the PKCS#11 length-query convention,
/// bound to the exact data it was computed over.
pub struct PendingSignature {
    /// The data that was signed. The cached signature is only reused for a follow-up
    /// call over identical data; a caller that changes the data between the length
    /// query and the real call gets a fresh signature, never one over the old data.
    pub data: Vec<u8>,
    pub signature: Vec<u8>,
}

/// Prints only the lengths of the byte buffers, never their content.
impl std::fmt::Debug for PendingSignature {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PendingSignature")
            .field("data_len", &self.data.len())
            .field("signature_len", &self.signature.len())
            .finish()
    }
}

/// PKCS#11 signing API family an active sign context was initialized for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignOperation {
    /// Single-part or multi-part `C_SignInit`/`C_Sign`/`C_SignUpdate`/`C_SignFinal`.
    Classic,
    /// PKCS#11 v3.0 message-based `C_MessageSignInit`/`C_SignMessage`.
    Message,
}

/// State of an active verification operation started by `C_VerifyInit`.
pub struct VerifyContext {
    /// Signature algorithm selected by the verification mechanism.
    pub algorithm: SignatureAlgorithm,
    /// Public key used to check the signature.
    pub public_key: Arc<dyn PublicKey>,
    /// Payload stored for multipart `C_VerifyUpdate` operations.
    pub payload: Option<Vec<u8>>,
}

/// Prints only the lengths of the byte buffers, never their content.
impl std::fmt::Debug for VerifyContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VerifyContext")
            .field("algorithm", &self.algorithm)
            .field("public_key", &self.public_key)
            .field("payload_len", &self.payload.as_ref().map(Vec::len))
            .finish()
    }
}

#[derive(Clone)]
pub struct DecryptContext {
    pub remote_object_id: String,
    pub algorithm: EncryptionAlgorithm,
    pub iv: Option<Vec<u8>>,
    /// Additional Authenticated Data (AAD), used by `CKM_AES_GCM` (PKCS#11 v3.0).
    /// Always `None` for non-AEAD mechanisms.
    pub aad: Option<Vec<u8>>,
}

/// Prints only the lengths of `iv` and `aad`, never their bytes.
impl std::fmt::Debug for DecryptContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DecryptContext")
            .field("remote_object_id", &self.remote_object_id)
            .field("algorithm", &self.algorithm)
            .field("iv_len", &self.iv.as_ref().map(Vec::len))
            .field("aad_len", &self.aad.as_ref().map(Vec::len))
            .finish()
    }
}

#[derive(Clone)]
pub struct EncryptContext {
    pub remote_object_id: String,
    pub algorithm: EncryptionAlgorithm,
    pub iv: Option<Vec<u8>>,
    /// Additional Authenticated Data (AAD), used by `CKM_AES_GCM` (PKCS#11 v3.0).
    /// Always `None` for non-AEAD mechanisms.
    pub aad: Option<Vec<u8>>,
}

/// Prints only the lengths of `iv` and `aad`, never their bytes.
impl std::fmt::Debug for EncryptContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EncryptContext")
            .field("remote_object_id", &self.remote_object_id)
            .field("algorithm", &self.algorithm)
            .field("iv_len", &self.iv.as_ref().map(Vec::len))
            .field("aad_len", &self.aad.as_ref().map(Vec::len))
            .finish()
    }
}

/// State of an active AES-CMAC / AES-GMAC `C_SignInit` / `C_VerifyInit` operation on a secret key.
pub struct MacContext {
    /// KMS unique identifier of the secret key.
    pub remote_object_id: String,
    /// MAC algorithm selected by the mechanism.
    pub algorithm: MacAlgorithm,
    /// Data buffered by `C_SignUpdate` / `C_VerifyUpdate`; the KMS receives it in one MAC call.
    pub payload: Option<Vec<u8>>,
}

/// Prints only the lengths of the byte buffers, never their content.
impl std::fmt::Debug for MacContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MacContext")
            .field("remote_object_id", &self.remote_object_id)
            .field("algorithm", &self.algorithm)
            .field("payload_len", &self.payload.as_ref().map(Vec::len))
            .finish()
    }
}

/// Detached AES-GCM artifacts returned by a PKCS#11 v3 message-encryption call.
pub struct MessageEncryptionOutput {
    /// Ciphertext without the authentication tag.
    pub ciphertext: Vec<u8>,
    /// Fresh nonce generated by the KMS or HSM.
    pub iv: Vec<u8>,
    /// Detached AES-GCM authentication tag.
    pub tag: Vec<u8>,
}

/// Prints only the lengths of the byte buffers, never their content.
impl std::fmt::Debug for MessageEncryptionOutput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MessageEncryptionOutput")
            .field("ciphertext_len", &self.ciphertext.len())
            .field("iv_len", &self.iv.len())
            .field("tag_len", &self.tag.len())
            .finish()
    }
}

static BACKEND: LazyLock<RwLock<Option<Arc<dyn Backend>>>> = LazyLock::new(|| RwLock::new(None));

/// Set by `clear_backend()` (OIDC-pin mode `C_Logout`) and cleared again by
/// `register_backend()`. Distinguishes an *explicit logout* from the initial
/// pre-login state, both of which otherwise look identical (`BACKEND` is `None`).
/// Without this, `register_backend_if_absent` — called by interface discovery
/// (`C_GetInterfaceList`/`C_GetInterface`), which can run at any time, including
/// right after logout — would treat the logged-out backend as merely "not yet
/// registered" and silently re-instantiate it from the static `ckms.toml`
/// configuration, undoing the logout and using credentials that logout was
/// meant to revoke access to.
static LOGGED_OUT: AtomicBool = AtomicBool::new(false);

/// Stores (or replaces) the backend used by all PKCS#11 operations.
/// Called by the provider at `C_GetFunctionList` (modes 0/1) or at
/// `C_Login` time when OIDC-pin mode is active (mode 2).
pub fn register_backend(backend: Box<dyn Backend>) {
    if let Ok(mut guard) = BACKEND.write() {
        *guard = Some(Arc::from(backend));
        // Mutate LOGGED_OUT while still holding the BACKEND write lock so a concurrent
        // clear_backend() (C_Logout) cannot interleave between the guard update and the
        // flag update and leave the two states inconsistent (e.g. BACKEND == Some(..) but
        // LOGGED_OUT == true, or vice-versa).
        LOGGED_OUT.store(false, Ordering::SeqCst);
    }
}

/// Stores `backend` only when no backend is currently registered and the module has not
/// been explicitly logged out since the last registration.
///
/// This keeps interface discovery from replacing a backend installed concurrently
/// by an authenticated login, and from resurrecting a backend that `C_Logout`
/// deliberately cleared.
pub fn register_backend_if_absent(backend: Box<dyn Backend>) {
    if let Ok(mut guard) = BACKEND.write()
        && guard.is_none()
        // Checked while still holding the write lock (instead of a separate, earlier
        // `LOGGED_OUT.load()`) so a concurrent clear_backend() cannot flip LOGGED_OUT to
        // true right after this check passes and have this function still install the
        // backend, resurrecting a just-logged-out session.
        && !LOGGED_OUT.load(Ordering::SeqCst)
    {
        *guard = Some(Arc::from(backend));
    }
}

/// Clears the registered backend. Called by `C_Logout` when OIDC-pin mode is active.
pub fn clear_backend() {
    if let Ok(mut guard) = BACKEND.write() {
        *guard = None;
        // See register_backend(): mutate LOGGED_OUT while still holding the write lock.
        LOGGED_OUT.store(true, Ordering::SeqCst);
    }
}

/// Returns the currently registered backend.
/// Returns [`ModuleError::UserNotLoggedIn`] when no backend is registered
/// (i.e. before `C_GetFunctionList` or after `C_Logout` in OIDC-pin mode).
pub fn backend() -> ModuleResult<Arc<dyn Backend>> {
    let guard = BACKEND
        .read()
        .map_err(|e| ModuleError::Default(e.to_string()))?;
    guard.clone().ok_or(ModuleError::UserNotLoggedIn)
}

// ── OIDC pin-as-access-token mode ────────────────────────────────────────

/// Whether `pkcs11_use_pin_as_access_token = true` is set in `ckms.toml`.
///
/// Uses `AtomicBool` (not `OnceLock`) so that the value can be *updated* on
/// each call to `C_GetFunctionList`.  On Windows the DLL is kept in memory by
/// the Tokio background-I/O threads that live inside the static `RUNTIME`
/// (in the provider crate).  A second `Library::new()` in a test therefore
/// returns the **same DLL instance** with its static state intact, so every
/// `register_*` helper must support repeated calls with fresh values.
static PKCS11_USE_PIN_AS_ACCESS_TOKEN: AtomicBool = AtomicBool::new(false);

/// Registers whether `pkcs11_use_pin_as_access_token = true` is set in `ckms.toml`.
/// Called at every `C_GetFunctionList` invocation (overwriting any previous value).
pub fn register_pin_mode(enabled: bool) {
    PKCS11_USE_PIN_AS_ACCESS_TOKEN.store(enabled, Ordering::SeqCst);
}

/// Returns `true` when the OIDC-pin mode is active: the `pPin` passed to
/// `C_Login` is treated as a bearer token for every subsequent KMS request.
pub fn use_pin_as_access_token() -> bool {
    PKCS11_USE_PIN_AS_ACCESS_TOKEN.load(Ordering::SeqCst)
}

// ── Login callback (provider ↔ module bridge) ─────────────────────────────

type LoginFn = Box<dyn Fn(&str) -> ModuleResult<()> + Send + Sync>;

/// Login callback, wrapped in `RwLock<Option<…>>` so that it can be
/// *replaced* on every `C_GetFunctionList` call (see the comment on
/// `PKCS11_USE_PIN_AS_ACCESS_TOKEN` above for the rationale).
static LOGIN_FN: LazyLock<RwLock<Option<LoginFn>>> = LazyLock::new(|| RwLock::new(None));

/// Registers (or replaces) the login callback at `C_GetFunctionList` time (mode 2 only).
/// The closure receives the bearer token, builds an authenticated `KmsClient`,
/// and calls `register_backend` to replace the pre-login stub.
pub fn register_login_fn(f: LoginFn) {
    if let Ok(mut guard) = LOGIN_FN.write() {
        *guard = Some(f);
    }
}

/// Invokes the registered login callback with `token`.
/// Returns [`ModuleError::UserNotLoggedIn`] if no callback was registered.
pub fn invoke_login_fn(token: &str) -> ModuleResult<()> {
    let guard = LOGIN_FN
        .read()
        .map_err(|e| ModuleError::Default(e.to_string()))?;
    let f = guard.as_ref().ok_or(ModuleError::UserNotLoggedIn)?;
    f(token)
}

pub trait Backend: Send + Sync {
    /// The token label
    /// e.g.
    /// `*b"Foo software token              "`
    fn token_label(&self) -> [u8; 32];
    /// The id of the manufacturer of the token
    fn token_manufacturer_id(&self) -> [u8; 32];
    /// The model of the token
    fn token_model(&self) -> [u8; 16];
    /// The serial number of the token
    fn token_serial_number(&self) -> [u8; 16];
    /// The description of this library
    fn library_description(&self) -> [u8; 32];
    /// The version of this library
    fn library_version(&self) -> Version;

    fn find_certificate(&self, query: SearchOptions) -> ModuleResult<Option<Arc<dyn Certificate>>>;
    fn find_all_certificates(&self) -> ModuleResult<Vec<Arc<dyn Certificate>>>;

    fn find_private_key(&self, query: SearchOptions) -> ModuleResult<Arc<dyn PrivateKey>>;
    fn find_all_private_keys(&self) -> ModuleResult<Vec<Arc<dyn PrivateKey>>>;

    fn find_public_key(&self, query: SearchOptions) -> ModuleResult<Arc<dyn PublicKey>>;
    fn find_all_public_keys(&self) -> ModuleResult<Vec<Arc<dyn PublicKey>>>;

    fn find_symmetric_key(&self, query: SearchOptions) -> ModuleResult<Arc<dyn SymmetricKey>>;
    fn find_all_symmetric_keys(&self) -> ModuleResult<Vec<Arc<dyn SymmetricKey>>>;

    fn find_data_object(&self, query: SearchOptions) -> ModuleResult<Option<Arc<dyn DataObject>>>;
    fn find_all_data_objects(&self) -> ModuleResult<Vec<Arc<dyn DataObject>>>;

    fn find_all_objects(&self) -> ModuleResult<Vec<Arc<Object>>>;

    fn generate_key(
        &self,
        algorithm: KeyAlgorithm,
        key_length: usize,
        sensitive: bool,
        label: Option<&str>,
    ) -> ModuleResult<Arc<dyn SymmetricKey>>;

    /// Like [`Backend::generate_key`], and the key may also MAC as `mac_usage` says (`CKA_SIGN`
    /// / `CKA_VERIFY` of the `C_GenerateKey` template). Backends that cannot grant MAC usage
    /// ignore it, which is what this default does.
    fn generate_key_with_mac_usage(
        &self,
        algorithm: KeyAlgorithm,
        key_length: usize,
        sensitive: bool,
        label: Option<&str>,
        _mac_usage: MacUsage,
    ) -> ModuleResult<Arc<dyn SymmetricKey>> {
        self.generate_key(algorithm, key_length, sensitive, label)
    }

    /// Fill `buf` with random bytes for `C_GenerateRandom`.
    ///
    /// The default implementation draws from `KmsRng` (OpenSSL AES-256 CTR-DRBG, fail-closed).
    /// Backends attached to a KMS SHOULD override it to source the bytes from the server.
    fn generate_random(&self, buf: &mut [u8]) -> ModuleResult<()> {
        cosmian_kms_crypto::crypto::KmsRng::new()
            .fill_public_bytes(buf)
            .map_err(|e| ModuleError::Cryptography(format!("RNG failure: {e}")))
    }

    fn create_object(&self, label: &str, data: &[u8]) -> ModuleResult<Arc<dyn DataObject>>;
    fn revoke_object(&self, remote_id: &str) -> ModuleResult<()>;
    fn destroy_object(&self, remote_id: &str) -> ModuleResult<()>;

    fn encrypt(&self, ctx: &EncryptContext, cleartext: Vec<u8>) -> ModuleResult<Vec<u8>>;

    /// Encrypt one AES-GCM message while the KMS owns nonce generation.
    fn encrypt_message(
        &self,
        _ctx: &EncryptContext,
        _cleartext: Vec<u8>,
    ) -> ModuleResult<MessageEncryptionOutput> {
        Err(ModuleError::FunctionNotSupported)
    }

    fn decrypt(
        &self,
        ctx: &DecryptContext,
        ciphertext: Vec<u8>,
    ) -> ModuleResult<Zeroizing<Vec<u8>>>;

    fn remote_sign(
        &self,
        remote_id: &str,
        algorithm: &SignatureAlgorithm,
        data: &[u8],
        key_algorithm: KeyAlgorithm,
    ) -> ModuleResult<Vec<u8>>;

    /// Verifies `signature` over `data` for the remote public key identified by `remote_id`,
    /// via a KMIP `SignatureVerify` round trip through the KMS. Returns `Ok(())` when the
    /// KMS reports `ValidityIndicator::Valid`, and `Err(ModuleError::SignatureInvalid)` when
    /// it reports `Invalid`/`Unknown` — callers (`C_Verify`/`C_VerifyFinal`) must map that
    /// specific error to `CKR_SIGNATURE_INVALID`, not a generic failure code.
    fn remote_verify(
        &self,
        remote_id: &str,
        algorithm: &SignatureAlgorithm,
        data: &[u8],
        signature: &[u8],
        key_algorithm: KeyAlgorithm,
    ) -> ModuleResult<()>;

    /// Computes the AES-CMAC / AES-GMAC of `data` with the remote secret key `remote_id`, through
    /// a KMIP `MAC` round trip (GMAC passes the caller's IV). The result is
    /// [`MacAlgorithm::mac_len`] bytes long: the tag.
    fn mac(
        &self,
        _remote_id: &str,
        _algorithm: MacAlgorithm,
        _data: &[u8],
    ) -> ModuleResult<Vec<u8>> {
        Err(ModuleError::FunctionNotSupported)
    }

    /// Verifies `mac` (the exact output of [`Backend::mac`]) over `data` with the remote secret
    /// key `remote_id`. Returns `Err(ModuleError::SignatureInvalid)` when the KMS does not
    /// report the MAC as valid.
    fn mac_verify(
        &self,
        _remote_id: &str,
        _algorithm: MacAlgorithm,
        _data: &[u8],
        _mac: &[u8],
    ) -> ModuleResult<()> {
        Err(ModuleError::FunctionNotSupported)
    }
}
