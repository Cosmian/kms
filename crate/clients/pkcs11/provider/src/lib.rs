#[cfg(panic = "abort")]
compile_error!(
    "cosmian_pkcs11 runs inside foreign hosts and must unwind: build with `--profile pkcs11-provider`"
);

use std::{path::PathBuf, ptr::addr_of_mut, str::FromStr, sync::Once};

use ckms::reexport::cosmian_kms_cli_actions::reexport::cosmian_kms_client::{
    KmsClient,
    reexport::cosmian_http_client::{AuthVerifierLoginStep, HttpClientConfig, auth_verifier_login},
};
use cosmian_logger::reexport::tracing::Level;
use cosmian_pkcs11_module::{
    ModuleError,
    pkcs11::{
        FUNC_LIST, FUNC_LIST_3_0, FUNC_LIST_3_0_V3_0, PKCS11_INTERFACE, PKCS11_INTERFACE_V3_0,
        PKCS11_INTERFACE_V3_0_MINOR, ffi_guard, interface_name_matches,
    },
    traits::{register_backend, register_backend_if_absent, register_login_fn, register_pin_mode},
};
use pkcs11_sys::{
    CK_FLAGS, CK_FUNCTION_LIST_PTR_PTR, CK_INTERFACE_PTR, CK_INTERFACE_PTR_PTR, CK_RV, CK_ULONG,
    CK_ULONG_PTR, CK_UTF8CHAR_PTR, CK_VERSION_PTR, CKR_ARGUMENTS_BAD, CKR_BUFFER_TOO_SMALL,
    CKR_FUNCTION_FAILED, CKR_OK, CRYPTOKI_VERSION_MAJOR, CRYPTOKI_VERSION_MINOR,
};
use zeroize::Zeroizing;

use crate::{
    kms_object::{block_on, get_kms_config, runtime},
    logging::initialize_logging,
};

/// Turn the `C_Login` PIN into the bearer token sent to the KMS.
///
/// A PIN without `:` is already a token (OIDC/JWT) and is used as is. A PIN `<user>:<password>`
/// is checked by the Auth Verifier configured in `[http_config.cosmian_conf]`, and the JWT it
/// issues is returned. The split is on the first `:`: passwords may contain `:`, user names may
/// not. The PIN is never logged.
pub(crate) fn pin_to_access_token(
    http: &HttpClientConfig,
    pin: &str,
) -> Result<String, ModuleError> {
    let Some((user, password)) = pin.split_once(':') else {
        return Ok(pin.to_owned());
    };
    if user.is_empty() || password.is_empty() {
        return Err(ModuleError::PinRequired);
    }
    let Some(conf) = http.cosmian_conf.as_ref() else {
        cosmian_logger::error!(
            "C_Login: PIN has the form <user>:<password> but [http_config.cosmian_conf] is not \
             set in ckms.toml"
        );
        return Err(ModuleError::PinRequired);
    };
    let (conf, login_user, password, accept_invalid_certs) = (
        conf.clone(),
        user.to_owned(),
        Zeroizing::new(password.to_owned()),
        http.accept_invalid_certs,
    );
    let login = block_on(async move {
        auth_verifier_login(&conf, &login_user, &password, accept_invalid_certs, None).await
    })
    .map_err(ModuleError::from)?;
    match login {
        Ok(AuthVerifierLoginStep::Authenticated(jwt)) => Ok(jwt),
        Ok(AuthVerifierLoginStep::TotpRequired) => {
            cosmian_logger::error!(
                "C_Login: Auth Verifier requires TOTP, not supported for PKCS#11 login"
            );
            Err(ModuleError::PinRequired)
        }
        Err(e) => {
            cosmian_logger::error!("C_Login: Auth Verifier login failed for user '{user}': {e}");
            Err(ModuleError::PinRequired)
        }
    }
}

/// Number of `CK_INTERFACE` entries `C_GetInterfaceList` publishes: the same "PKCS 11" function
/// table under both the implemented Cryptoki version and `{3, 0}`. See `C_GetInterface` for why
/// the second entry is needed to satisfy §5.4.6's exact-version-match rule.
const INTERFACE_COUNT: CK_ULONG = 2;

static FUNC_LIST_INIT: Once = Once::new();

/// Guards the one-time population of the v3.0 `FUNC_LIST_3_0*` function-pointer tables. Both
/// `C_GetInterfaceList` and `C_GetInterface` write the same constant function pointers into
/// these `static mut`s; without synchronization, concurrent calls from different threads would
/// be a data race under Rust's memory model (see the #1156 security review, which fixed the
/// same class of issue for the sibling `pkcs11_v3_rollout` branch). `Once` ensures the writes
/// happen at most once, mirroring the existing `initialize_logging` pattern.
static FUNC_LIST_3_0_INIT: Once = Once::new();

#[derive(Clone, Copy)]
enum BackendRegistration {
    Replace,
    PreserveExisting,
}

fn register_client(client: KmsClient, registration: BackendRegistration) -> Result<(), CK_RV> {
    let backend = Box::new(
        backend::CliBackend::instantiate(client)
            .map_err(|error| CK_RV::from(ModuleError::from(error)))?,
    );
    match registration {
        BackendRegistration::Replace => register_backend(backend),
        BackendRegistration::PreserveExisting => register_backend_if_absent(backend),
    }
    Ok(())
}

fn ensure_func_list_registered() {
    FUNC_LIST_INIT.call_once(|| {
        // SAFETY: `Once::call_once` serializes this single write before any reader receives the
        // `FUNC_LIST` address, avoiding concurrent `static mut` writes across threads.
        #[expect(unsafe_code, reason = "PKCS#11 provider C ABI")]
        unsafe {
            FUNC_LIST.C_GetFunctionList = Some(C_GetFunctionList);
        }
    });
}

/// PKCS#11 v3.0 Interfaces API gap-fill: populates the `FUNC_LIST_3_0*` tables exactly once,
/// regardless of how many threads call `C_GetInterfaceList`/`C_GetInterface` concurrently. Both
/// tables carry the same three entry points; they differ only in the Cryptoki version they
/// declare (see `FUNC_LIST_3_0_V3_0` in the module crate).
fn ensure_func_list_3_0_registered() {
    FUNC_LIST_3_0_INIT.call_once(|| {
        // SAFETY: guarded by `Once::call_once`, so this write can only ever execute on a single
        // thread, exactly once, eliminating the data race that would otherwise exist between
        // concurrent calls to `C_GetInterfaceList`/`C_GetInterface`.
        #[expect(unsafe_code, reason = "PKCS#11 provider C ABI")]
        unsafe {
            FUNC_LIST_3_0.C_GetFunctionList = Some(C_GetFunctionList);
            FUNC_LIST_3_0.C_GetInterfaceList = Some(C_GetInterfaceList);
            FUNC_LIST_3_0.C_GetInterface = Some(C_GetInterface);
            FUNC_LIST_3_0_V3_0.C_GetFunctionList = Some(C_GetFunctionList);
            FUNC_LIST_3_0_V3_0.C_GetInterfaceList = Some(C_GetInterfaceList);
            FUNC_LIST_3_0_V3_0.C_GetInterface = Some(C_GetInterface);
        }
    });
}

mod backend;
mod error;
mod kms_object;
mod logging;
mod pkcs11_certificate;
mod pkcs11_data_object;
mod pkcs11_private_key;
mod pkcs11_public_key;
mod pkcs11_symmetric_key;

/// On Windows, return the directory that contains this DLL.
/// Uses `GetModuleHandleExW` with a static data anchor (more reliable than a
/// function-pointer address, which the linker may place in a thunk outside the
/// DLL's image) plus a hard-coded fallback to the well-known install location.
/// Returns `None` only if every approach fails.
#[cfg(windows)]
#[expect(unsafe_code, reason = "Win32 module-handle FFI")]
fn dll_directory() -> Option<PathBuf> {
    use std::{ffi::OsString, os::windows::ffi::OsStringExt};

    use windows_sys::Win32::{
        Foundation::HMODULE,
        System::LibraryLoader::{
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            GetModuleFileNameW, GetModuleHandleExW,
        },
    };

    const FLAGS: u32 =
        GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT;
    const BUF_CAP: u32 = 32_768;
    // A `#[used]` static lives inside this DLL's image (no function-pointer thunks); `u16`
    // matches the `lp_module_name` pointee type, avoiding alignment casts.
    #[used]
    static DLL_ANCHOR: u16 = 0;
    let addr = &raw const DLL_ANCHOR;

    let mut h_module: HMODULE = std::ptr::null_mut();
    if unsafe { GetModuleHandleExW(FLAGS, addr, addr_of_mut!(h_module)) } != 0 {
        let mut buf = vec![0_u16; 32_768_usize];
        let len = unsafe { GetModuleFileNameW(h_module, buf.as_mut_ptr(), BUF_CAP) };
        if len > 0 {
            let len_usize = usize::try_from(len).unwrap_or(0);
            if let Some(wide) = buf.get(..len_usize) {
                let dll_path = PathBuf::from(OsString::from_wide(wide));
                if let Some(parent) = dll_path.parent() {
                    return Some(parent.to_path_buf());
                }
            }
        }
    }

    // Hard-coded fallback: the well-known install location used by set_hsm.ps1.
    let fallback = PathBuf::from(r"C:\opt\oracle\extapi\64\pkcs11");
    if fallback.is_dir() {
        return Some(fallback);
    }
    None
}

/// Performs the KMS backend/config initialization that `C_GetFunctionList` used to do inline.
/// Returns `Err(CKR_FUNCTION_FAILED)` if the KMS client cannot be instantiated (e.g. missing or
/// invalid configuration). An uncaught Rust panic reaching an `extern "C"` boundary aborts
/// the host process (ORA-07445 on Oracle).
///
/// PKCS#11 v3.0 Interfaces API gap-fill (issue #1153 follow-up): this initialization is shared
/// with `C_GetInterfaceList`/`C_GetInterface` below, so that a v3.0-aware caller that skips
/// `C_GetFunctionList` entirely (using only the new v3.0 entry points instead, as the spec
/// allows) still gets a working, fully configured backend. Idempotent: safe to call multiple
/// times (e.g. if an application calls more than one of these three entry points), since
/// `register_backend`/`register_pin_mode`/`register_login_fn` simply overwrite the previous
/// registration and `initialize_logging` is guarded by a `std::sync::Once`.
fn ensure_backend_registered(registration: BackendRegistration) -> Result<(), CK_RV> {
    let debug_level =
        std::env::var("COSMIAN_PKCS11_LOGGING_LEVEL").unwrap_or_else(|_| "info".to_owned());

    // On Windows, route logging to the DLL directory so the Oracle service
    // virtual account (which has no writable home directory) can write logs.
    #[cfg(windows)]
    let dll_dir = dll_directory();
    #[cfg(not(windows))]
    let dll_dir: Option<PathBuf> = None;

    let log_home = dll_dir.as_deref().map(|d| d.to_string_lossy().into_owned());
    initialize_logging(
        "cosmian-pkcs11",
        Level::from_str(&debug_level).ok(),
        log_home,
    );

    // Determine which ckms.toml to use.
    // Priority: CKMS_CONF env var (user override) > ckms.toml alongside DLL > default search.
    let explicit_conf: Option<PathBuf> = if std::env::var("CKMS_CONF").is_ok() {
        None // ClientConfig::load will pick up CKMS_CONF itself
    } else {
        dll_dir.as_deref().and_then(|dir| {
            let candidate = dir.join("ckms.toml");
            if candidate.exists() {
                Some(candidate)
            } else {
                None
            }
        })
    };

    let config = match get_kms_config(explicit_conf) {
        Ok(c) => c,
        Err(e) => {
            cosmian_logger::error!(
                "ensure_backend_registered: failed to load ckms.toml: {}. \
                 Check that ckms.toml exists alongside the DLL \
                 (C:\\opt\\oracle\\extapi\\64\\pkcs11\\ckms.toml), \
                 at ~/.cosmian/ckms.toml, or set CKMS_CONF to its path.",
                e
            );
            return Err(CKR_FUNCTION_FAILED);
        }
    };

    let _runtime_guard = runtime()
        .map_err(|error| {
            cosmian_logger::error!("failed to initialize PKCS#11 runtime: {error}");
            CK_RV::from(ModuleError::from(error))
        })?
        .enter();
    let use_pin = config.pkcs11_use_pin_as_access_token.unwrap_or(false);
    if use_pin {
        // Mode 2 — OIDC pin: register a pre-auth backend so metadata calls
        // (C_GetTokenInfo etc.) work before C_Login, then register the login
        // callback that replaces it with an authenticated backend at C_Login time.
        let base_client = match KmsClient::new_with_config(config.clone()) {
            Ok(c) => c,
            Err(e) => {
                cosmian_logger::error!(
                    "ensure_backend_registered: failed to instantiate base KMS client: {}",
                    e
                );
                return Err(CKR_FUNCTION_FAILED);
            }
        };
        register_client(base_client, registration)?;
        register_pin_mode(true);
        register_login_fn(Box::new(move |token: &str| {
            let mut cfg = config.clone();
            let access_token = pin_to_access_token(&cfg.http_config, token)?;
            cfg.http_config.access_token = Some(access_token);
            let _runtime_guard = runtime().map_err(ModuleError::from)?.enter();
            let kms_client =
                KmsClient::new_with_config(cfg).map_err(|e| ModuleError::Backend(Box::new(e)))?;
            register_backend(Box::new(backend::CliBackend::instantiate(kms_client)?));
            Ok(())
        }));
    } else {
        // Modes 0 and 1 — no auth or static token/TLS cert: create KmsClient immediately.
        let kms_client = match KmsClient::new_with_config(config) {
            Ok(client) => client,
            Err(e) => {
                cosmian_logger::error!(
                    "ensure_backend_registered: failed to instantiate KMS client: {}. \
                     Check that ckms.toml exists alongside the DLL \
                     (C:\\opt\\oracle\\extapi\\64\\pkcs11\\ckms.toml), \
                     at ~/.cosmian/ckms.toml, or set CKMS_CONF to its path.",
                    e
                );
                return Err(CKR_FUNCTION_FAILED);
            }
        };
        register_client(kms_client, registration)?;
    }
    Ok(())
}

/// Returns the PKCS#11 v2.40 function list, or `CKR_FUNCTION_FAILED` when the KMS client
/// cannot be instantiated. Unexpected unwinding panics return `CKR_GENERAL_ERROR` and require
/// host restart.
///
/// # Safety
/// `pp_function_list` must be null or point to valid, writable storage for one
/// `CK_FUNCTION_LIST_PTR`.
#[unsafe(no_mangle)]
#[expect(unsafe_code, reason = "PKCS#11 provider C ABI")]
pub unsafe extern "C" fn C_GetFunctionList(pp_function_list: CK_FUNCTION_LIST_PTR_PTR) -> CK_RV {
    ffi_guard(|| {
        if pp_function_list.is_null() {
            return CKR_ARGUMENTS_BAD;
        }
        if let Err(rv) = ensure_backend_registered(BackendRegistration::Replace) {
            return rv;
        }
        ensure_func_list_registered();
        // SAFETY: `pp_function_list` is non-null (checked above) and writable per `# Safety`.
        unsafe {
            *pp_function_list = addr_of_mut!(FUNC_LIST);
        }
        CKR_OK
    })
}

/// PKCS#11 v3.0 Interfaces API gap-fill (issue #1153 follow-up): standard v3.0
/// interface-discovery entry point. Two-call convention (mirrors `C_GetSlotList`/
/// `C_GetMechanismList` in the module crate): called once with `pInterfacesList` null to learn
/// the count, then again with a caller-allocated buffer of at least that size.
///
/// Reports both "PKCS 11" entries — the implemented version first (it is the one returned for a
/// version-agnostic request), then the v3.0-versioned view of the same function table. Cryptoki
/// v3.0/v3.1 §5.4.5 places no limit on how many interfaces a library may publish, and the second
/// entry is what lets `C_GetInterface` honour an exact `{3, 0}` request without bending §5.4.6's
/// exact-match rule; see `FUNC_LIST_3_0_V3_0` in the module crate.
///
/// # Safety
/// `pulCount` must be non-null. If non-null, `pInterfacesList` must point to an array of at
/// least `*pulCount` valid, writable `CK_INTERFACE` slots.
#[unsafe(no_mangle)]
#[expect(unsafe_code, reason = "PKCS#11 provider C ABI")]
pub unsafe extern "C" fn C_GetInterfaceList(
    p_interfaces_list: CK_INTERFACE_PTR,
    pul_count: CK_ULONG_PTR,
) -> CK_RV {
    ffi_guard(|| {
        if pul_count.is_null() {
            return CKR_ARGUMENTS_BAD;
        }
        if let Err(rv) = ensure_backend_registered(BackendRegistration::PreserveExisting) {
            return rv;
        }
        ensure_func_list_3_0_registered();
        if p_interfaces_list.is_null() {
            // SAFETY: `pul_count` is non-null (checked above) and writable per `# Safety`.
            unsafe {
                *pul_count = INTERFACE_COUNT;
            }
            return CKR_OK;
        }
        // SAFETY: `pul_count` is non-null (checked above) and readable per `# Safety`.
        let capacity = unsafe { *pul_count };
        // SAFETY: `pul_count` is non-null (checked above) and writable per `# Safety`.
        unsafe {
            *pul_count = INTERFACE_COUNT;
        }
        if capacity < INTERFACE_COUNT {
            return CKR_BUFFER_TOO_SMALL;
        }
        // SAFETY: `p_interfaces_list` is non-null and holds at least `INTERFACE_COUNT` (2) slots.
        unsafe {
            *p_interfaces_list = PKCS11_INTERFACE;
        }
        // SAFETY: `capacity >= 2` guarantees slot 1 is in bounds and writable.
        unsafe {
            p_interfaces_list.add(1).write(PKCS11_INTERFACE_V3_0);
        }
        CKR_OK
    })
}

/// PKCS#11 v3.0 Interfaces API gap-fill (issue #1153 follow-up): standard v3.0 interface-lookup
/// entry point.
///
/// Matching follows OASIS Cryptoki v3.0/v3.1 §5.4.6 literally, and identically to how the HSM
/// loader side of this codebase reads it (see `get_v3_function_list` in
/// `cosmian_kms_base_hsm::pkcs11_v3`):
///
/// * `pInterfaceName` — if non-null, "the name of the interface returned must match", so it must
///   be exactly `"PKCS 11"`; if null, the library picks a default.
/// * `pVersion` — if non-null, "the version of the interface returned must match". This is an
///   *exact* match, not a compatibility range: a request for `{3, 0}` is answered with the
///   v3.0-versioned interface (whose `pFunctionList->version` really is `{3, 0}`, as a
///   conformance suite re-reading that field will check) and a request for the implemented
///   version with the newer one. Any other version has no matching interface. If null, the
///   library may return an interface of any version — this one returns the newest.
/// * `flags` — must be 0: this module's interfaces make no special guarantees (e.g. no
///   fork-safety claim), and a non-zero request must be matched by *all* supplied flags.
///
/// # Safety
/// `ppInterface` must be non-null and writable. If non-null, `pInterfaceName` must be readable
/// up to and including a NUL byte, or for 8 bytes (the length of `"PKCS 11"` with its
/// terminator), whichever comes first — a name *other* than `"PKCS 11"` is not undefined
/// behavior, it is simply rejected with `CKR_ARGUMENTS_BAD`. If non-null, `pVersion` must point
/// to a valid `CK_VERSION`.
#[unsafe(no_mangle)]
#[expect(unsafe_code, reason = "PKCS#11 provider C ABI")]
pub unsafe extern "C" fn C_GetInterface(
    p_interface_name: CK_UTF8CHAR_PTR,
    p_version: CK_VERSION_PTR,
    pp_interface: CK_INTERFACE_PTR_PTR,
    flags: CK_FLAGS,
) -> CK_RV {
    ffi_guard(|| {
        if pp_interface.is_null() {
            return CKR_ARGUMENTS_BAD;
        }
        if flags != 0 {
            // This module's interfaces make no special guarantees (e.g. fork-safety); no interface
            // exists that satisfies a non-zero flag request.
            return CKR_ARGUMENTS_BAD;
        }
        if !p_interface_name.is_null() {
            // SAFETY: PKCS#11 requires `pInterfaceName` to reference a NUL-terminated string.
            // `interface_name_matches` additionally stops at the length of the only name that
            // could match, so a host that forgets the terminator causes a bounded read rather
            // than the unbounded walk `CStr::from_ptr` would perform.
            if !unsafe { interface_name_matches(p_interface_name) } {
                return CKR_ARGUMENTS_BAD;
            }
        }
        let interface: CK_INTERFACE_PTR = if p_version.is_null() {
            addr_of_mut!(PKCS11_INTERFACE)
        } else {
            // SAFETY: caller guarantees p_version points to a valid CK_VERSION per this function's
            // safety contract.
            let version = unsafe { *p_version };
            // Same major version required; minor version must not exceed what this module
            // implements (3.1) — a v3.1 implementation must still satisfy a backward-compatible
            // caller explicitly requesting {major: 3, minor: 0}, per this function's own doc
            // comment above. An exact-match check here would reject that valid request.
            if version.major != CRYPTOKI_VERSION_MAJOR || version.minor > CRYPTOKI_VERSION_MINOR {
                return CKR_ARGUMENTS_BAD;
            }
            if version.minor == CRYPTOKI_VERSION_MINOR {
                addr_of_mut!(PKCS11_INTERFACE)
            } else if version.minor == PKCS11_INTERFACE_V3_0_MINOR {
                addr_of_mut!(PKCS11_INTERFACE_V3_0)
            } else {
                return CKR_ARGUMENTS_BAD;
            }
        };
        if let Err(rv) = ensure_backend_registered(BackendRegistration::PreserveExisting) {
            return rv;
        }
        ensure_func_list_3_0_registered();
        // SAFETY: `pp_interface` is non-null (checked above) and writable per the safety contract.
        unsafe {
            *pp_interface = interface;
        }
        CKR_OK
    })
}

#[cfg(test)]
mod pin_tests;

#[cfg(test)]
#[cfg(feature = "non-fips")]
#[expect(
    clippy::panic_in_result_fn,
    reason = "Result-returning tests assert with assert!/assert_eq!"
)]
mod tests;
#[cfg(test)]
#[cfg(feature = "non-fips")]
#[expect(
    clippy::panic_in_result_fn,
    reason = "Result-returning tests assert with assert!/assert_eq!"
)]
mod tests_v3;
