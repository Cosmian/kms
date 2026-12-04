//! # Cosmian KMS CNG Key Storage Provider (KSP)
//!
//! A Windows CNG Key Storage Provider DLL that stores private keys inside
//! Cosmian KMS instead of the local machine store.
//!
//! ## DLL entry point
//!
//! Windows calls `GetKeyStorageInterface` to obtain the
//! `NCRYPT_KEY_STORAGE_FUNCTION_TABLE`.
//!
//! ## Configuration
//!
//! The provider reads `ckms.toml` using the same search order as the `ckms`
//! CLI:
//!
//! 1. Path given in the `CKMS_CONF` environment variable.
//! 2. `ckms.toml` in the same directory as this DLL.
//! 3. `~/.cosmian/ckms.toml` (Windows: `%APPDATA%\.cosmian\ckms.toml`).
//!
//! ## Installation
//!
//! ```powershell
//! ckms cng register --dll "$env:LOCALAPPDATA\Cosmian KMS CLI\cosmian_cng.dll"
//! ```

#[cfg(windows)]
use std::{path::PathBuf, ptr::addr_of_mut};

pub mod backend;
#[cfg_attr(
    all(not(windows), not(test)),
    expect(
        dead_code,
        reason = "only the Windows-only `provider` module uses every item"
    )
)]
mod blob;
pub mod error;
#[cfg_attr(
    not(windows),
    expect(
        dead_code,
        reason = "only the Windows-only `provider` module uses every item"
    )
)]
mod key;
#[cfg(windows)]
mod provider;
#[cfg(windows)]
mod registry;

#[cfg(windows)]
pub use provider::{KSP_PROVIDER_NAME, KSP_PROVIDER_NAME_W};
#[cfg(windows)]
pub use registry::{is_ksp_registered, register_ksp, unregister_ksp};

// Non-Windows stubs for cross-platform compilation in CI.
#[cfg(not(windows))]
pub const KSP_PROVIDER_NAME: &str = "Cosmian KMS Key Storage Provider";
#[cfg(not(windows))]
pub const KSP_PROVIDER_NAME_W: &[u16] = &[];

#[cfg(not(windows))]
pub fn register_ksp(_dll_path: &std::path::Path) -> Result<(), String> {
    Err("KSP registration is only supported on Windows".to_owned())
}

#[cfg(not(windows))]
pub fn unregister_ksp() -> Result<(), String> {
    Err("KSP unregistration is only supported on Windows".to_owned())
}

#[cfg(not(windows))]
#[must_use]
pub const fn is_ksp_registered() -> bool {
    false
}

// ─── DLL directory detection (Windows-only) ───────────────────────────────────

/// Return the directory that contains this KSP DLL.
///
/// Uses `GetModuleHandleExW` with a `#[used]` static anchor (so the linker
/// places the anchor inside this DLL's image, not in a thunk).
///
/// Returns `None` if every approach fails.
#[cfg(windows)]
#[expect(unsafe_code, reason = "Win32 module-handle FFI")]
pub(crate) fn dll_directory() -> Option<PathBuf> {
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

    // Use a `#[used]` static anchor so the linker keeps it inside this DLL.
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

    // Hard-coded fallback: the well-known install location (%LOCALAPPDATA%\Cosmian KMS CLI).
    if let Ok(local_app_data) = std::env::var("LOCALAPPDATA") {
        let fallback = PathBuf::from(local_app_data).join("Cosmian KMS CLI");
        if fallback.is_dir() {
            return Some(fallback);
        }
    }
    None
}

// ─── Logging initialisation ───────────────────────────────────────────────────

#[cfg(windows)]
fn initialize_logging(log_home: Option<String>) {
    use cosmian_logger::reexport::tracing_subscriber::{EnvFilter, fmt};

    let level =
        std::env::var("COSMIAN_CNG_KSP_LOGGING_LEVEL").unwrap_or_else(|_| "info".to_owned());
    let filter = EnvFilter::try_new(&level).unwrap_or_else(|_| EnvFilter::new("info"));

    // Determine the log directory: prefer the DLL's own directory, then
    // %APPDATA%\.cosmian as a fallback so we always write to a file.
    let log_dir: Option<PathBuf> = log_home.map(PathBuf::from).or_else(|| {
        std::env::var("APPDATA")
            .ok()
            .map(|p| PathBuf::from(p).join(".cosmian"))
    });

    if let Some(dir) = log_dir {
        drop(std::fs::create_dir_all(&dir));
        if let Ok(file) = std::fs::File::options()
            .create(true)
            .append(true)
            .open(dir.join("cosmian_cng.log"))
        {
            let _subscriber = fmt::Subscriber::builder()
                .with_writer(std::sync::Mutex::new(file))
                .with_env_filter(filter)
                .try_init();
            return;
        }
    }
    // Last resort: stderr.
    let _subscriber = fmt::Subscriber::builder()
        .with_writer(std::io::stderr)
        .with_env_filter(filter)
        .try_init();
}

// ─── DLL entry point ─────────────────────────────────────────────────────────

/// `GetKeyStorageInterface` — mandatory DLL export for CNG KSPs.
///
/// Windows calls this function first to obtain the function-pointer table.
/// The table is static so no allocation occurs here; only logging and a
/// basic sanity-check of the out-parameter.
///
/// # Safety
/// Called by the Windows CNG subsystem.  No Rust invariants are violated on
/// the happy path.  The function is marked `unsafe` because it accepts raw
/// pointers and is callable from uncontrolled C code.
#[cfg(windows)]
#[expect(unsafe_code, reason = "CNG-mandated unsafe C ABI DLL export")]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetKeyStorageInterface(
    _psz_provider_name: *const u16,
    pp_function_table: *mut *const windows_sys::Win32::Security::Cryptography::NCRYPT_KEY_STORAGE_FUNCTION_TABLE,
    _dw_flags: u32,
) -> i32 {
    if pp_function_table.is_null() {
        return crate::error::NTE_INVALID_PARAMETER;
    }

    let dll_dir = dll_directory();
    let log_home = dll_dir.as_deref().map(|d| d.to_string_lossy().into_owned());
    initialize_logging(log_home);

    cosmian_logger::debug!("CNG KSP GetKeyStorageInterface called");

    unsafe {
        *pp_function_table = std::ptr::addr_of!(provider::KSP_FUNCTION_TABLE);
    }
    crate::error::ERROR_SUCCESS
}

/// Stub for non-Windows builds so the crate compiles cross-platform in CI.
#[cfg(not(windows))]
#[expect(unsafe_code, reason = "CNG-mandated unsafe C ABI DLL export")]
#[unsafe(no_mangle)]
/// # Safety
/// This is a C ABI entry point called by Windows CNG.
pub const unsafe extern "C" fn GetKeyStorageInterface() -> i32 {
    crate::error::NTE_NOT_SUPPORTED
}

#[cfg(test)]
#[cfg(feature = "non-fips")]
mod tests;

#[cfg(test)]
mod lint_cleanup_characterization_tests;
