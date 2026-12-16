#![expect(
    unsafe_code,
    reason = "Win32 CNG FFI: NCrypt entry points and raw handles"
)]
//! Windows CNG Key Storage Provider (KSP) function table implementation.
//!
//! This module defines the `NCRYPT_KEY_STORAGE_FUNCTION_TABLE` exported via
//! `GetKeyStorageInterface`.  Each function pointer maps a Windows `NCrypt`
//! operation to a Cosmian KMS REST API call.
//!
//! Design notes:
//! - Provider and key contexts are heap-allocated Rust structs; their raw
//!   addresses are cast to the opaque `NCRYPT_PROV_HANDLE` / `NCRYPT_KEY_HANDLE`
//!   (`usize`) types that Windows expects.
//! - No panics across FFI boundaries — errors are converted to
//!   `SECURITY_STATUS` codes and logged.
//! - The shared Tokio runtime in `backend.rs` handles all async I/O.
use std::{
    alloc::{Layout, alloc_zeroed, dealloc},
    collections::BTreeMap,
    path::PathBuf,
    sync::{Arc, Mutex, PoisonError},
};

use cosmian_logger::error;
use windows_sys::Win32::Security::Cryptography::{
    BCRYPT_OAEP_PADDING_INFO, BCRYPT_PAD_OAEP, BCRYPT_PAD_PKCS1, BCRYPT_PAD_PSS,
    BCRYPT_PKCS1_PADDING_INFO, BCRYPT_PSS_PADDING_INFO, BCryptBufferDesc, NCRYPT_ALLOW_EXPORT_FLAG,
    NCRYPT_ALLOW_PLAINTEXT_EXPORT_FLAG, NCRYPT_IMPL_SOFTWARE_FLAG, NCryptAlgorithmName,
    NCryptKeyName,
};
use zeroize::Zeroizing;

/// Convert a Win32 `DWORD` size to `usize` (lossless on every Windows target).
fn to_usize(value: u32) -> usize {
    usize::try_from(value).unwrap_or(0)
}

/// Read the first four bytes of a property value as a little-endian `u32`.
fn property_u32(input: &[u8]) -> Option<u32> {
    input
        .first_chunk::<4>()
        .map(|bytes| u32::from_le_bytes(*bytes))
}

// NCrypt constants not provided by windows-sys — values from ncryptprovider.h
const NCRYPT_SIGN_OPERATION: u32 = 0x0000_0001;
const NCRYPT_DECRYPT_OPERATION: u32 = 0x0000_0002;
const NCRYPT_ENCRYPT_OPERATION: u32 = 0x0000_0004;

use crate::{
    backend,
    error::{
        ERROR_SUCCESS, KspError, KspResult, NTE_BAD_ALGID, NTE_BAD_KEYSET, NTE_BUFFER_TOO_SMALL,
        NTE_FAIL, NTE_INVALID_HANDLE, NTE_INVALID_PARAMETER, NTE_NO_MEMORY, NTE_NO_MORE_ITEMS,
        NTE_NOT_SUPPORTED, NTE_PERM, SecurityStatus,
    },
    key::{
        CngKeyCtx, ExportPolicy, KeyAlgorithm, KeyState, KeyUsage, PendingCreation,
        PersistedKeyParams,
    },
};

// ─── Provider name ────────────────────────────────────────────────────────────

/// The display name of this KSP as registered in the Windows Registry.
pub const KSP_PROVIDER_NAME: &str = "Cosmian KMS Key Storage Provider";
pub const KSP_PROVIDER_NAME_W: &[u16] = &[
    0x0043, 0x006F, 0x0073, 0x006D, 0x0069, 0x0061, 0x006E, 0x0020, 0x004B, 0x004D, 0x0053, 0x0020,
    0x004B, 0x0065, 0x0079, 0x0020, 0x0053, 0x0074, 0x006F, 0x0072, 0x0061, 0x0067, 0x0065, 0x0020,
    0x0050, 0x0072, 0x006F, 0x0076, 0x0069, 0x0064, 0x0065, 0x0072, 0x0000,
];

// ─── Provider context ─────────────────────────────────────────────────────────

const PROVIDER_CTX_MAGIC: u32 = 0xC0_5A_1A_AC;

/// Heap-allocated provider context.  Address cast to `NCRYPT_PROV_HANDLE`.
pub(crate) struct CngProviderCtx {
    pub(crate) magic: u32,
    pub(crate) client:
        Arc<ckms::reexport::cosmian_kms_cli_actions::reexport::cosmian_kms_client::KmsClient>,
    pub(crate) vendor_id: String,
}

impl CngProviderCtx {
    unsafe fn from_handle(handle: usize) -> KspResult<&'static mut Self> {
        if handle == 0 {
            return Err(KspError::InvalidHandle);
        }
        let ptr = std::ptr::with_exposed_provenance_mut::<Self>(handle);
        // SAFETY: handle is non-zero and was returned by this KSP via Box::into_raw; the magic check below rejects foreign handles.
        let ctx = unsafe { &mut *ptr };
        if ctx.magic != PROVIDER_CTX_MAGIC {
            return Err(KspError::InvalidHandle);
        }
        Ok(ctx)
    }
}

// ─── Helper: write bytes into output buffer with size check ──────────────────

/// Copy `data` into `pb_output/cb_output` and write the actual size to
/// `*pcb_result`.  If `pb_output` is null, only fill `*pcb_result`.
unsafe fn write_output(
    pb_output: *mut u8,
    cb_output: u32,
    pcb_result: *mut u32,
    data: &[u8],
) -> SecurityStatus {
    let needed = u32::try_from(data.len()).unwrap_or(u32::MAX);
    if !pcb_result.is_null() {
        // SAFETY: pcb_result is non-null (checked above) and valid for one u32 write per the NCrypt contract.
        unsafe {
            *pcb_result = needed;
        }
    }
    if pb_output.is_null() {
        return ERROR_SUCCESS;
    }
    if cb_output < needed {
        return NTE_BUFFER_TOO_SMALL;
    }
    // SAFETY: pb_output is non-null and valid for cb_output >= data.len() bytes (checked above); data is Rust-owned so the ranges cannot overlap.
    unsafe {
        std::ptr::copy_nonoverlapping(data.as_ptr(), pb_output, data.len());
    }
    ERROR_SUCCESS
}

/// Encode a Rust `&str` as a null-terminated UTF-16 little-endian byte slice.
fn str_to_wide_bytes(s: &str) -> Vec<u8> {
    let wide: Vec<u16> = s.encode_utf16().chain(std::iter::once(0)).collect();
    wide.iter().flat_map(|c| c.to_le_bytes()).collect()
}

/// Decode a null-terminated UTF-16 wide string from a raw pointer.
/// Enforces a maximum length of 32KB to prevent unbounded reads of malformed pointers.
unsafe fn wide_ptr_to_string(ptr: *const u16) -> KspResult<String> {
    const MAX_STR_LEN: usize = 32 * 1024; // 32KB max
    if ptr.is_null() {
        return Err(KspError::InvalidParameter("null wide string".to_owned()));
    }
    let mut len = 0_usize;
    // SAFETY: ptr is non-null and NUL-terminated per the NCrypt contract; the scan stops at the first NUL or MAX_STR_LEN.
    unsafe {
        while len < MAX_STR_LEN && *ptr.add(len) != 0 {
            len += 1;
        }
    }
    if len >= MAX_STR_LEN {
        return Err(KspError::InvalidParameter(
            "wide string exceeds maximum length".to_owned(),
        ));
    }
    // SAFETY: ptr is non-null and the first `len` u16 were just read, so they are initialised and in bounds; the buffer is not mutated during the call.
    let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
    String::from_utf16(slice).map_err(|_e| KspError::StringConversion)
}

/// Parse a CNG hash algorithm name (wide string) into a `HashingAlgorithm`.
/// Returns `None` if the pointer is null or the algorithm is unknown.
unsafe fn parse_hash_alg_from_wide(ptr: *const u16) -> Option<ckms::reexport::cosmian_kms_cli_actions::reexport::cosmian_kmip::kmip_0::kmip_types::HashingAlgorithm>{
    use ckms::reexport::cosmian_kms_cli_actions::reexport::cosmian_kmip::kmip_0::kmip_types::HashingAlgorithm;
    if ptr.is_null() {
        return None;
    }
    // SAFETY: the argument is a NUL-terminated UTF-16 string per the NCrypt contract; the callee rejects null and bounds its scan.
    let name = unsafe { wide_ptr_to_string(ptr) }.ok()?;
    match name.to_ascii_uppercase().as_str() {
        "SHA1" => Some(HashingAlgorithm::SHA1),
        "SHA224" | "SHA-224" => Some(HashingAlgorithm::SHA224),
        "SHA256" | "SHA-256" => Some(HashingAlgorithm::SHA256),
        "SHA384" | "SHA-384" => Some(HashingAlgorithm::SHA384),
        "SHA512" | "SHA-512" => Some(HashingAlgorithm::SHA512),
        _ => None,
    }
}

/// Try to extract a key name from `NCryptBufferDesc` parameter list.
///
/// Windows passes a `NCRYPTBUFFER_PKCS_KEY_NAME` (type 45) buffer containing
/// the key name as a null-terminated UTF-16 string.
unsafe fn extract_key_name_from_params(params: *const BCryptBufferDesc) -> Option<String> {
    const NCRYPTBUFFER_PKCS_KEY_NAME: u32 = 45;

    if params.is_null() {
        return None;
    }
    // SAFETY: params is non-null (checked above) and points to the caller's BCryptBufferDesc, valid for the call.
    let desc = unsafe { &*params };
    if desc.cBuffers == 0 || desc.pBuffers.is_null() {
        return None;
    }
    // SAFETY: pBuffers is non-null (checked above) and, per BCryptBufferDesc, holds cBuffers entries.
    let buffers = unsafe { std::slice::from_raw_parts(desc.pBuffers, to_usize(desc.cBuffers)) };
    for buf in buffers {
        if buf.BufferType == NCRYPTBUFFER_PKCS_KEY_NAME
            && !buf.pvBuffer.is_null()
            && buf.cbBuffer > 0
        {
            let wide_ptr = buf.pvBuffer.cast::<u16>().cast_const();
            // cbBuffer is in bytes; wide chars = cbBuffer / 2
            let wide_len = to_usize(buf.cbBuffer) / 2;
            if wide_len == 0 {
                continue;
            }
            // Read up to null terminator
            // SAFETY: pvBuffer is non-null and cbBuffer bytes long (wide_len = cbBuffer / 2 u16 elements, alignment per BCryptBuffer contract).
            let slice = unsafe { std::slice::from_raw_parts(wide_ptr, wide_len) };
            let end = slice.iter().position(|&c| c == 0).unwrap_or(wide_len);
            if end == 0 {
                continue;
            }
            return slice
                .get(..end)
                .and_then(|wide| String::from_utf16(wide).ok());
        }
    }
    None
}

// ─── KSP function implementations ────────────────────────────────────────────

/// `NCryptOpenStorageProvider` — initialise a provider session.
unsafe extern "system" fn open_provider(
    ph_provider: *mut usize,
    _psz_provider_name: *const u16,
    _dw_flags: u32,
) -> SecurityStatus {
    if ph_provider.is_null() {
        return NTE_INVALID_PARAMETER;
    }

    // Locate ckms.toml: check DLL directory first, then default search.
    let dll_dir = crate::dll_directory();

    let explicit_conf: Option<PathBuf> = dll_dir.as_deref().and_then(|dir| {
        let candidate = dir.join("ckms.toml");
        if candidate.exists() {
            Some(candidate)
        } else {
            None
        }
    });

    match backend::get_kms_client(explicit_conf) {
        Ok(client) => {
            let vendor_id = backend::query_vendor_id(&client);
            let ctx = Box::new(CngProviderCtx {
                magic: PROVIDER_CTX_MAGIC,
                client: Arc::new(client),
                vendor_id,
            });
            let raw = Box::into_raw(ctx);
            // SAFETY: ph_provider is non-null (checked at entry) and valid for one usize write per the NCrypt contract.
            unsafe {
                *ph_provider = raw.expose_provenance();
            }
            ERROR_SUCCESS
        }
        Err(e) => {
            error!("CNG KSP open_provider: {e}");
            NTE_FAIL
        }
    }
}

/// `NCryptFreeProvider`
unsafe extern "system" fn free_provider(h_provider: usize) -> SecurityStatus {
    if h_provider == 0 {
        return NTE_INVALID_HANDLE;
    }
    let ptr = std::ptr::with_exposed_provenance_mut::<CngProviderCtx>(h_provider);
    // Validate magic before freeing to catch stale/invalid handles
    // SAFETY: ptr is a handle this KSP returned from Box::into_raw (non-null checked); the magic tag rejects foreign handles.
    if ptr.is_null() || unsafe { (*ptr).magic } != PROVIDER_CTX_MAGIC {
        return NTE_INVALID_HANDLE;
    }
    // SAFETY: ptr was produced by Box::into_raw in open_provider and its magic was just validated; NCrypt frees a provider handle once.
    let mut ctx = unsafe { Box::from_raw(ptr) };
    ctx.magic = 0;
    ERROR_SUCCESS
}

/// `NCryptOpenKey` — open an existing named key from the KMS.
unsafe extern "system" fn open_key(
    h_provider: usize,
    ph_key: *mut usize,
    psz_key_name: *const u16,
    _dw_legacy_key_spec: u32,
    _dw_flags: u32,
) -> SecurityStatus {
    if ph_key.is_null() || psz_key_name.is_null() {
        return NTE_INVALID_PARAMETER;
    }
    // SAFETY: h_* is a handle this KSP returned from Box::into_raw; from_handle rejects 0 and checks the magic tag, and NCrypt does not release a handle during a call that uses it.
    let Ok(prov) = (unsafe { CngProviderCtx::from_handle(h_provider) }) else {
        return NTE_INVALID_HANDLE;
    };
    // SAFETY: the argument is a NUL-terminated UTF-16 string per the NCrypt contract; the callee rejects null and bounds its scan.
    let Ok(name) = (unsafe { wide_ptr_to_string(psz_key_name) }) else {
        return NTE_INVALID_PARAMETER;
    };

    let priv_uid = match backend::locate_key_by_name(&prov.client, &prov.vendor_id, &name) {
        Ok(uid) => uid,
        Err(KspError::KeyNotFound(_)) => return NTE_BAD_KEYSET,
        Err(e) => {
            error!("CNG KSP open_key({name}): {e}");
            return NTE_FAIL;
        }
    };

    // Also locate the public key so ExportKey can return SPKI
    let pub_uid = match backend::locate_public_key_by_name(&prov.client, &prov.vendor_id, &name) {
        Ok(uid) => uid,
        Err(e) => {
            error!("CNG KSP open_key pub({name}): {e}");
            None
        }
    };

    // Fetch attributes to determine algorithm and usage
    let attrs = match backend::get_key_attributes(&prov.client, &priv_uid) {
        Ok(a) => a,
        Err(e) => {
            error!("CNG KSP open_key attrs({name}): {e}");
            return NTE_FAIL;
        }
    };

    let algorithm = attrs_to_algorithm(&attrs);
    let usage = attrs_to_usage(&attrs);

    let ctx = CngKeyCtx::new_persisted(
        Arc::clone(&prov.client),
        prov.vendor_id.clone(),
        PersistedKeyParams {
            priv_uid,
            pub_uid,
            algorithm,
            key_name: name,
            usage,
            export_policy: exported_policy(&attrs),
        },
    );
    let raw = Box::into_raw(Box::new(ctx));
    // SAFETY: ph_key is non-null (checked at entry) and valid for one usize write per the NCrypt contract.
    unsafe {
        *ph_key = raw.expose_provenance();
    }
    ERROR_SUCCESS
}

/// `NCryptCreatePersistedKey` — stage a key for creation (finalized later).
unsafe extern "system" fn create_persisted_key(
    h_provider: usize,
    ph_key: *mut usize,
    psz_alg_id: *const u16,
    psz_key_name: *const u16,
    _dw_legacy_key_spec: u32,
    _dw_flags: u32,
) -> SecurityStatus {
    if ph_key.is_null() || psz_alg_id.is_null() {
        return NTE_INVALID_PARAMETER;
    }
    // SAFETY: h_* is a handle this KSP returned from Box::into_raw; from_handle rejects 0 and checks the magic tag, and NCrypt does not release a handle during a call that uses it.
    let Ok(prov) = (unsafe { CngProviderCtx::from_handle(h_provider) }) else {
        return NTE_INVALID_HANDLE;
    };
    // SAFETY: the argument is a NUL-terminated UTF-16 string per the NCrypt contract; the callee rejects null and bounds its scan.
    let Ok(alg_name) = (unsafe { wide_ptr_to_string(psz_alg_id) }) else {
        return NTE_INVALID_PARAMETER;
    };
    let key_name: String = if psz_key_name.is_null() {
        uuid::Uuid::new_v4().to_string()
    } else {
        // SAFETY: the argument is a NUL-terminated UTF-16 string per the NCrypt contract; the callee rejects null and bounds its scan.
        unsafe { wide_ptr_to_string(psz_key_name) }
            .unwrap_or_else(|_| uuid::Uuid::new_v4().to_string())
    };

    let Ok(algorithm) = KeyAlgorithm::from_cng_name(&alg_name, 0) else {
        return NTE_BAD_ALGID;
    };
    let pending = PendingCreation {
        algorithm,
        key_name,
        usage: KeyUsage::SIGN | KeyUsage::DECRYPT,
        export_policy: ExportPolicy::default(),
        import_blob: None,
    };
    let ctx = CngKeyCtx::new_pending(Arc::clone(&prov.client), prov.vendor_id.clone(), pending);
    let raw = Box::into_raw(Box::new(ctx));
    // SAFETY: ph_key is non-null (checked at entry) and valid for one usize write per the NCrypt contract.
    unsafe {
        *ph_key = raw.expose_provenance();
    }
    ERROR_SUCCESS
}

/// `NCryptFinalizeKey` — commit a pending key to the KMS.
unsafe extern "system" fn finalize_key(
    _h_provider: usize,
    h_key: usize,
    _dw_flags: u32,
) -> SecurityStatus {
    // SAFETY: h_* is a handle this KSP returned from Box::into_raw; from_handle rejects 0 and checks the magic tag, and NCrypt does not release a handle during a call that uses it.
    let Ok(ctx) = (unsafe { CngKeyCtx::from_handle(h_key) }) else {
        return NTE_INVALID_HANDLE;
    };
    match ctx.finalize() {
        Ok(()) => ERROR_SUCCESS,
        Err(e) => {
            error!("CNG KSP finalize_key: {e}");
            e.to_security_status()
        }
    }
}

/// `NCryptDeleteKey` — revoke + destroy a key from the KMS and free the context.
unsafe extern "system" fn delete_key(
    _h_provider: usize,
    h_key: usize,
    _dw_flags: u32,
) -> SecurityStatus {
    // SAFETY: h_* is a handle this KSP returned from Box::into_raw; from_handle rejects 0 and checks the magic tag, and NCrypt does not release a handle during a call that uses it.
    let Ok(ctx) = (unsafe { CngKeyCtx::from_handle(h_key) }) else {
        return NTE_INVALID_HANDLE;
    };
    let result = match &ctx.state {
        KeyState::Persisted {
            priv_uid, pub_uid, ..
        } => {
            // Revoke both keys first (Active keys require revocation before destroy)
            drop(backend::revoke_key(&ctx.client, priv_uid));
            if let Some(pub_id) = pub_uid {
                drop(backend::revoke_key(&ctx.client, pub_id));
            }
            // Now destroy
            let r = match backend::destroy_key(&ctx.client, priv_uid) {
                Ok(()) => ERROR_SUCCESS,
                Err(e) => {
                    error!("CNG KSP delete_key: {e}");
                    e.to_security_status()
                }
            };
            if let Some(pub_id) = pub_uid {
                drop(backend::destroy_key(&ctx.client, pub_id));
            }
            r
        }
        KeyState::Pending(_) => ERROR_SUCCESS,
    };
    // SAFETY: the handle came from Box::into_raw in this KSP and NCrypt releases each handle once; free() zeroes the magic before dropping.
    unsafe { CngKeyCtx::free(h_key) };
    result
}

/// `NCryptFreeKey`
unsafe extern "system" fn free_key(_h_provider: usize, h_key: usize) -> SecurityStatus {
    // SAFETY: the handle came from Box::into_raw in this KSP and NCrypt releases each handle once; free() zeroes the magic before dropping.
    unsafe { CngKeyCtx::free(h_key) };
    ERROR_SUCCESS
}

/// Buffers handed to the caller (`EnumKeys`, `EnumAlgorithms`), keyed by address.
///
/// Every such buffer is ONE allocation (structs followed by their UTF-16 names), so
/// `NCryptFreeBuffer` only has to know its layout: the registry records it and rejects any
/// pointer this KSP did not return.
static KSP_BUFFERS: Mutex<BTreeMap<usize, Layout>> = Mutex::new(BTreeMap::new());

/// Allocate a zeroed, registered buffer of `size` bytes for `NCryptFreeBuffer` to release.
fn alloc_ksp_buffer(size: usize) -> Option<*mut u8> {
    let align = align_of::<NCryptAlgorithmName>().max(align_of::<NCryptKeyName>());
    let layout = Layout::from_size_align(size.max(1), align).ok()?;
    // SAFETY: layout has a non-zero size.
    let ptr = unsafe { alloc_zeroed(layout) };
    if ptr.is_null() {
        return None;
    }
    KSP_BUFFERS
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert(ptr.expose_provenance(), layout);
    Some(ptr)
}

/// `NCryptFreeBuffer` — free a buffer allocated by [`alloc_ksp_buffer`] (`EnumKeys` names and
/// enumeration state, `EnumAlgorithms`): one deallocation with the recorded layout; unknown pointers are rejected.
unsafe extern "system" fn free_buffer(pv_input: *mut core::ffi::c_void) -> SecurityStatus {
    if pv_input.is_null() {
        return ERROR_SUCCESS;
    }
    let layout = KSP_BUFFERS
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .remove(&pv_input.expose_provenance());
    let Some(layout) = layout else {
        return NTE_INVALID_PARAMETER;
    };
    // SAFETY: the address was returned by alloc_ksp_buffer with exactly this layout and the
    // registry entry was just removed, so it is released once.
    unsafe { dealloc(pv_input.cast::<u8>(), layout) };
    ERROR_SUCCESS
}

/// `NCryptGetKeyProperty`
unsafe extern "system" fn get_key_property(
    _h_provider: usize,
    h_key: usize,
    psz_property: *const u16,
    pb_output: *mut u8,
    cb_output: u32,
    pcb_result: *mut u32,
    _dw_flags: u32,
) -> SecurityStatus {
    if psz_property.is_null() || pcb_result.is_null() {
        return NTE_INVALID_PARAMETER;
    }
    // SAFETY: h_* is a handle this KSP returned from Box::into_raw; from_handle rejects 0 and checks the magic tag, and NCrypt does not release a handle during a call that uses it.
    let Ok(ctx) = (unsafe { CngKeyCtx::from_handle(h_key) }) else {
        return NTE_INVALID_HANDLE;
    };
    // SAFETY: the argument is a NUL-terminated UTF-16 string per the NCrypt contract; the callee rejects null and bounds its scan.
    let Ok(prop) = (unsafe { wide_ptr_to_string(psz_property) }) else {
        return NTE_INVALID_PARAMETER;
    };

    match prop.as_str() {
        "Algorithm" => {
            let alg = ctx.algorithm().cng_alg_id();
            let data = str_to_wide_bytes(alg);
            // SAFETY: output pointers are the caller's buffers per the NCrypt contract (valid for cb_* bytes / one u32); write_output null-checks them and compares sizes before copying.
            unsafe { write_output(pb_output, cb_output, pcb_result, &data) }
        }
        "Algorithm Group" => {
            let group = match ctx.algorithm() {
                KeyAlgorithm::Rsa { .. } => "RSA",
                KeyAlgorithm::Ec { .. } => "ECDSA",
            };
            let data = str_to_wide_bytes(group);
            // SAFETY: output pointers are the caller's buffers per the NCrypt contract (valid for cb_* bytes / one u32); write_output null-checks them and compares sizes before copying.
            unsafe { write_output(pb_output, cb_output, pcb_result, &data) }
        }
        "Length" | "KeyLength" => {
            let bits: u32 = match ctx.algorithm() {
                KeyAlgorithm::Rsa { bits } => *bits,
                KeyAlgorithm::Ec { curve } => u32::try_from(curve.coord_size() * 8).unwrap_or(0),
            };
            let data = bits.to_le_bytes();
            // SAFETY: output pointers are the caller's buffers per the NCrypt contract (valid for cb_* bytes / one u32); write_output null-checks them and compares sizes before copying.
            unsafe { write_output(pb_output, cb_output, pcb_result, &data) }
        }
        "Name" => {
            let data = str_to_wide_bytes(ctx.key_name());
            // SAFETY: output pointers are the caller's buffers per the NCrypt contract (valid for cb_* bytes / one u32); write_output null-checks them and compares sizes before copying.
            unsafe { write_output(pb_output, cb_output, pcb_result, &data) }
        }
        "UniqueName" => {
            let uid_or_name = ctx.priv_uid().unwrap_or_else(|_| ctx.key_name()).to_owned();
            let data = str_to_wide_bytes(&uid_or_name);
            // SAFETY: output pointers are the caller's buffers per the NCrypt contract (valid for cb_* bytes / one u32); write_output null-checks them and compares sizes before copying.
            unsafe { write_output(pb_output, cb_output, pcb_result, &data) }
        }
        "KeyUsageProperty" => {
            let bits = ctx.usage().bits();
            let data = bits.to_le_bytes();
            // SAFETY: output pointers are the caller's buffers per the NCrypt contract (valid for cb_* bytes / one u32); write_output null-checks them and compares sizes before copying.
            unsafe { write_output(pb_output, cb_output, pcb_result, &data) }
        }
        "Export Policy" => {
            let ep = ctx.export_policy();
            let mut bits: u32 = 0;
            if ep.allow_export {
                bits |= NCRYPT_ALLOW_EXPORT_FLAG;
            }
            if ep.allow_plaintext_export {
                bits |= NCRYPT_ALLOW_PLAINTEXT_EXPORT_FLAG;
            }
            let data = bits.to_le_bytes();
            // SAFETY: output pointers are the caller's buffers per the NCrypt contract (valid for cb_* bytes / one u32); write_output null-checks them and compares sizes before copying.
            unsafe { write_output(pb_output, cb_output, pcb_result, &data) }
        }
        _ => NTE_NOT_SUPPORTED,
    }
}

/// `NCryptSetKeyProperty`
unsafe extern "system" fn set_key_property(
    _h_provider: usize,
    h_key: usize,
    psz_property: *const u16,
    pb_input: *const u8,
    cb_input: u32,
    _dw_flags: u32,
) -> SecurityStatus {
    if psz_property.is_null() || pb_input.is_null() {
        return NTE_INVALID_PARAMETER;
    }
    // SAFETY: h_* is a handle this KSP returned from Box::into_raw; from_handle rejects 0 and checks the magic tag, and NCrypt does not release a handle during a call that uses it.
    let Ok(ctx) = (unsafe { CngKeyCtx::from_handle(h_key) }) else {
        return NTE_INVALID_HANDLE;
    };
    // SAFETY: the argument is a NUL-terminated UTF-16 string per the NCrypt contract; the callee rejects null and bounds its scan.
    let Ok(prop) = (unsafe { wide_ptr_to_string(psz_property) }) else {
        return NTE_INVALID_PARAMETER;
    };
    // SAFETY: the pointer is null-checked at function entry and, per the NCrypt contract, valid for the paired cb_* bytes for the duration of the call.
    let input = unsafe { std::slice::from_raw_parts(pb_input, to_usize(cb_input)) };

    match prop.as_str() {
        "KeyUsageProperty" => {
            let Some(bits) = property_u32(input) else {
                return NTE_INVALID_PARAMETER;
            };
            let usage = KeyUsage::from_bits_truncate(bits);
            match &mut ctx.state {
                KeyState::Pending(p) => p.usage = usage,
                KeyState::Persisted { usage: u, .. } => *u = usage,
            }
            ERROR_SUCCESS
        }
        "Export Policy" => {
            let Some(bits) = property_u32(input) else {
                return NTE_INVALID_PARAMETER;
            };
            let ep = ExportPolicy {
                allow_export: bits & NCRYPT_ALLOW_EXPORT_FLAG != 0,
                allow_plaintext_export: bits & NCRYPT_ALLOW_PLAINTEXT_EXPORT_FLAG != 0,
            };
            match &mut ctx.state {
                KeyState::Pending(p) => p.export_policy = ep,
                KeyState::Persisted { export_policy, .. } => {
                    // A persisted key's export policy may only be narrowed, never widened.
                    if (ep.allow_export && !export_policy.allow_export)
                        || (ep.allow_plaintext_export && !export_policy.allow_plaintext_export)
                    {
                        return NTE_PERM;
                    }
                    *export_policy = ep;
                }
            }
            ERROR_SUCCESS
        }
        "Length" | "KeyLength" => {
            let Some(bits) = property_u32(input) else {
                return NTE_INVALID_PARAMETER;
            };
            if let KeyState::Pending(p) = &mut ctx.state {
                if let KeyAlgorithm::Rsa { bits: b } = &mut p.algorithm {
                    *b = bits;
                }
            }
            ERROR_SUCCESS
        }
        // CNG key blob import: .NET CngKey.Create sets the blob as a property
        "RSAFULLPRIVATEBLOB" => {
            if let KeyState::Pending(p) = &mut ctx.state {
                p.import_blob = Some(Zeroizing::new(input.to_vec()));
            }
            ERROR_SUCCESS
        }
        // Security descriptor — silently accept (KMS has its own access control)
        "Security Descr" => ERROR_SUCCESS,
        _ => NTE_NOT_SUPPORTED,
    }
}

/// `NCryptGetProviderProperty`
unsafe extern "system" fn get_provider_property(
    _h_provider: usize,
    psz_property: *const u16,
    pb_output: *mut u8,
    cb_output: u32,
    pcb_result: *mut u32,
    _dw_flags: u32,
) -> SecurityStatus {
    if psz_property.is_null() || pcb_result.is_null() {
        return NTE_INVALID_PARAMETER;
    }
    // SAFETY: the argument is a NUL-terminated UTF-16 string per the NCrypt contract; the callee rejects null and bounds its scan.
    let Ok(prop) = (unsafe { wide_ptr_to_string(psz_property) }) else {
        return NTE_INVALID_PARAMETER;
    };

    match prop.as_str() {
        "Name" => {
            let data = str_to_wide_bytes(KSP_PROVIDER_NAME);
            // SAFETY: output pointers are the caller's buffers per the NCrypt contract (valid for cb_* bytes / one u32); write_output null-checks them and compares sizes before copying.
            unsafe { write_output(pb_output, cb_output, pcb_result, &data) }
        }
        "Implementation Type" => {
            // NCRYPT_IMPL_SOFTWARE_FLAG = 1; we advertise software (the KMS backend)
            let bits: u32 = NCRYPT_IMPL_SOFTWARE_FLAG;
            let data = bits.to_le_bytes();
            // SAFETY: output pointers are the caller's buffers per the NCrypt contract (valid for cb_* bytes / one u32); write_output null-checks them and compares sizes before copying.
            unsafe { write_output(pb_output, cb_output, pcb_result, &data) }
        }
        "Max Name Length" => {
            let max: u32 = 260; // MAX_PATH
            let data = max.to_le_bytes();
            // SAFETY: output pointers are the caller's buffers per the NCrypt contract (valid for cb_* bytes / one u32); write_output null-checks them and compares sizes before copying.
            unsafe { write_output(pb_output, cb_output, pcb_result, &data) }
        }
        _ => NTE_NOT_SUPPORTED,
    }
}

/// `NCryptSetProviderProperty` — not needed for a software KSP.
const unsafe extern "system" fn set_provider_property(
    _h_provider: usize,
    _psz_property: *const u16,
    _pb_input: *const u8,
    _cb_input: u32,
    _dw_flags: u32,
) -> SecurityStatus {
    NTE_NOT_SUPPORTED
}

/// `NCryptSignHash`
unsafe extern "system" fn sign_hash(
    _h_provider: usize,
    h_key: usize,
    pv_padding_info: *const core::ffi::c_void,
    pb_hash_value: *const u8,
    cb_hash_value: u32,
    pb_signature: *mut u8,
    cb_signature: u32,
    pcb_result: *mut u32,
    dw_flags: u32,
) -> SecurityStatus {
    use ckms::reexport::cosmian_kms_cli_actions::reexport::cosmian_kmip::kmip_0::kmip_types::PaddingMethod;
    if pb_hash_value.is_null() || pcb_result.is_null() {
        return NTE_INVALID_PARAMETER;
    }
    // SAFETY: h_* is a handle this KSP returned from Box::into_raw; from_handle rejects 0 and checks the magic tag, and NCrypt does not release a handle during a call that uses it.
    let Ok(ctx) = (unsafe { CngKeyCtx::from_handle(h_key) }) else {
        return NTE_INVALID_HANDLE;
    };
    let uid = match ctx.priv_uid() {
        Ok(u) => u.to_owned(),
        Err(e) => return e.to_security_status(),
    };
    // SAFETY: the pointer is null-checked at function entry and, per the NCrypt contract, valid for the paired cb_* bytes for the duration of the call.
    let hash = unsafe { std::slice::from_raw_parts(pb_hash_value, to_usize(cb_hash_value)) };

    // dw_flags: BCRYPT_PAD_PSS = 0x8, BCRYPT_PAD_PKCS1 = 0x2
    let (padding, hash_alg, salt_len) = match dw_flags & 0xF {
        x if x == BCRYPT_PAD_PSS => {
            // Read hash algorithm and salt length from BCRYPT_PSS_PADDING_INFO
            let (alg, salt) = if pv_padding_info.is_null() {
                (None, Some(i32::try_from(hash.len()).unwrap_or(0)))
            } else {
                // SAFETY: pv_padding_info is non-null (checked just above) and, for this padding flag, NCrypt documents that it points to this padding-info struct.
                let info = unsafe { &*(pv_padding_info.cast::<BCRYPT_PSS_PADDING_INFO>()) };
                // SAFETY: pszAlgId is null or a NUL-terminated wide string per the padding-info contract; the callee handles null.
                let alg = unsafe { parse_hash_alg_from_wide(info.pszAlgId) };
                (alg, Some(i32::try_from(info.cbSalt).unwrap_or(0)))
            };
            let alg = alg.unwrap_or_else(|| hash_alg_from_digest_len(hash.len()));
            (Some(PaddingMethod::PSS), alg, salt)
        }
        x if x == BCRYPT_PAD_PKCS1 => {
            // Read hash algorithm from BCRYPT_PKCS1_PADDING_INFO
            let alg = if pv_padding_info.is_null() {
                None
            } else {
                // SAFETY: pv_padding_info is non-null (checked just above) and, for this padding flag, NCrypt documents that it points to this padding-info struct.
                let info = unsafe { &*(pv_padding_info.cast::<BCRYPT_PKCS1_PADDING_INFO>()) };
                // SAFETY: pszAlgId is null or a NUL-terminated wide string per the padding-info contract; the callee handles null.
                unsafe { parse_hash_alg_from_wide(info.pszAlgId) }
            };
            let alg = alg.unwrap_or_else(|| hash_alg_from_digest_len(hash.len()));
            (Some(PaddingMethod::PKCS1v15), alg, None)
        }
        _ => {
            // No padding (ECDSA) or unknown — infer from hash length
            let alg = hash_alg_from_digest_len(hash.len());
            (None, alg, None)
        }
    };

    match backend::sign_hash(&ctx.client, &uid, hash, hash_alg, padding, salt_len) {
        // SAFETY: output pointers are the caller's buffers per the NCrypt contract (valid for cb_* bytes / one u32); write_output null-checks them and compares sizes before copying.
        Ok(sig) => unsafe { write_output(pb_signature, cb_signature, pcb_result, &sig) },
        Err(e) => {
            error!("CNG KSP sign_hash: {e}");
            e.to_security_status()
        }
    }
}

/// `NCryptVerifySignature` — verify a signature using the public key in the KMS.
unsafe extern "system" fn verify_signature(
    _h_provider: usize,
    h_key: usize,
    pv_padding_info: *const core::ffi::c_void,
    pb_hash_value: *const u8,
    cb_hash_value: u32,
    pb_signature: *const u8,
    cb_signature: u32,
    dw_flags: u32,
) -> SecurityStatus {
    use ckms::reexport::cosmian_kms_cli_actions::reexport::cosmian_kmip::kmip_0::kmip_types::PaddingMethod;
    if pb_hash_value.is_null() || pb_signature.is_null() {
        return NTE_INVALID_PARAMETER;
    }
    // SAFETY: h_* is a handle this KSP returned from Box::into_raw; from_handle rejects 0 and checks the magic tag, and NCrypt does not release a handle during a call that uses it.
    let Ok(ctx) = (unsafe { CngKeyCtx::from_handle(h_key) }) else {
        return NTE_INVALID_HANDLE;
    };
    // For verification, use the public key if available, otherwise fall back to private key
    let uid = match &ctx.state {
        KeyState::Persisted {
            pub_uid: Some(uid), ..
        } => uid.clone(),
        KeyState::Persisted { priv_uid, .. } => priv_uid.clone(),
        KeyState::Pending(_) => return NTE_INVALID_PARAMETER,
    };
    // SAFETY: the pointer is null-checked at function entry and, per the NCrypt contract, valid for the paired cb_* bytes for the duration of the call.
    let hash = unsafe { std::slice::from_raw_parts(pb_hash_value, to_usize(cb_hash_value)) };
    // SAFETY: the pointer is null-checked at function entry and, per the NCrypt contract, valid for the paired cb_* bytes for the duration of the call.
    let signature = unsafe { std::slice::from_raw_parts(pb_signature, to_usize(cb_signature)) };

    let (padding, hash_alg, salt_len) = match dw_flags & 0xF {
        x if x == BCRYPT_PAD_PSS => {
            let (alg, salt) = if pv_padding_info.is_null() {
                (None, Some(i32::try_from(hash.len()).unwrap_or(0)))
            } else {
                // SAFETY: pv_padding_info is non-null (checked just above) and, for this padding flag, NCrypt documents that it points to this padding-info struct.
                let info = unsafe { &*(pv_padding_info.cast::<BCRYPT_PSS_PADDING_INFO>()) };
                // SAFETY: pszAlgId is null or a NUL-terminated wide string per the padding-info contract; the callee handles null.
                let alg = unsafe { parse_hash_alg_from_wide(info.pszAlgId) };
                (alg, Some(i32::try_from(info.cbSalt).unwrap_or(0)))
            };
            let alg = alg.unwrap_or_else(|| hash_alg_from_digest_len(hash.len()));
            (Some(PaddingMethod::PSS), alg, salt)
        }
        x if x == BCRYPT_PAD_PKCS1 => {
            let alg = if pv_padding_info.is_null() {
                None
            } else {
                // SAFETY: pv_padding_info is non-null (checked just above) and, for this padding flag, NCrypt documents that it points to this padding-info struct.
                let info = unsafe { &*(pv_padding_info.cast::<BCRYPT_PKCS1_PADDING_INFO>()) };
                // SAFETY: pszAlgId is null or a NUL-terminated wide string per the padding-info contract; the callee handles null.
                unsafe { parse_hash_alg_from_wide(info.pszAlgId) }
            };
            let alg = alg.unwrap_or_else(|| hash_alg_from_digest_len(hash.len()));
            (Some(PaddingMethod::PKCS1v15), alg, None)
        }
        _ => {
            let alg = hash_alg_from_digest_len(hash.len());
            (None, alg, None)
        }
    };

    match backend::verify_signature(
        &ctx.client,
        &uid,
        hash,
        signature,
        hash_alg,
        padding,
        salt_len,
    ) {
        Ok(true) => ERROR_SUCCESS,
        Ok(false) => {
            // NTE_BAD_SIGNATURE
            0x8009_0006_u32.cast_signed()
        }
        Err(e) => {
            error!("CNG KSP verify_signature: {e}");
            e.to_security_status()
        }
    }
}

/// `NCryptEncrypt`
unsafe extern "system" fn encrypt(
    _h_provider: usize,
    h_key: usize,
    pb_input: *const u8,
    cb_input: u32,
    pv_padding_info: *const core::ffi::c_void,
    pb_output: *mut u8,
    cb_output: u32,
    pcb_result: *mut u32,
    dw_flags: u32,
) -> SecurityStatus {
    use ckms::reexport::cosmian_kms_cli_actions::reexport::cosmian_kmip::kmip_0::kmip_types::{
        HashingAlgorithm, PaddingMethod,
    };
    if pb_input.is_null() || pcb_result.is_null() {
        return NTE_INVALID_PARAMETER;
    }
    // SAFETY: h_* is a handle this KSP returned from Box::into_raw; from_handle rejects 0 and checks the magic tag, and NCrypt does not release a handle during a call that uses it.
    let Ok(ctx) = (unsafe { CngKeyCtx::from_handle(h_key) }) else {
        return NTE_INVALID_HANDLE;
    };
    // Encryption uses the public key.
    let uid = match ctx.pub_uid() {
        Ok(u) => u.to_owned(),
        Err(e) => return e.to_security_status(),
    };
    // SAFETY: the pointer is null-checked at function entry and, per the NCrypt contract, valid for the paired cb_* bytes for the duration of the call.
    let plaintext = unsafe { std::slice::from_raw_parts(pb_input, to_usize(cb_input)) };

    let (padding, hash_alg) = match dw_flags & 0xF {
        x if x == BCRYPT_PAD_OAEP => {
            // Read hash algorithm from BCRYPT_OAEP_PADDING_INFO
            let alg = if pv_padding_info.is_null() {
                None
            } else {
                // SAFETY: pv_padding_info is non-null (checked just above) and, for this padding flag, NCrypt documents that it points to this padding-info struct.
                let info = unsafe { &*(pv_padding_info.cast::<BCRYPT_OAEP_PADDING_INFO>()) };
                // SAFETY: pszAlgId is null or a NUL-terminated wide string per the padding-info contract; the callee handles null.
                unsafe { parse_hash_alg_from_wide(info.pszAlgId) }
            };
            (
                PaddingMethod::OAEP,
                Some(alg.unwrap_or(HashingAlgorithm::SHA256)),
            )
        }
        _ => (PaddingMethod::PKCS1v15, None),
    };

    match backend::encrypt_data(&ctx.client, &uid, plaintext, padding, hash_alg) {
        // SAFETY: output pointers are the caller's buffers per the NCrypt contract (valid for cb_* bytes / one u32); write_output null-checks them and compares sizes before copying.
        Ok(ct) => unsafe { write_output(pb_output, cb_output, pcb_result, &ct) },
        Err(e) => {
            error!("CNG KSP encrypt: {e}");
            e.to_security_status()
        }
    }
}

/// `NCryptDecrypt`
unsafe extern "system" fn decrypt(
    _h_provider: usize,
    h_key: usize,
    pb_input: *const u8,
    cb_input: u32,
    pv_padding_info: *const core::ffi::c_void,
    pb_output: *mut u8,
    cb_output: u32,
    pcb_result: *mut u32,
    dw_flags: u32,
) -> SecurityStatus {
    use ckms::reexport::cosmian_kms_cli_actions::reexport::cosmian_kmip::kmip_0::kmip_types::{
        HashingAlgorithm, PaddingMethod,
    };
    if pb_input.is_null() || pcb_result.is_null() {
        return NTE_INVALID_PARAMETER;
    }
    // SAFETY: h_* is a handle this KSP returned from Box::into_raw; from_handle rejects 0 and checks the magic tag, and NCrypt does not release a handle during a call that uses it.
    let Ok(ctx) = (unsafe { CngKeyCtx::from_handle(h_key) }) else {
        return NTE_INVALID_HANDLE;
    };
    let uid = match ctx.priv_uid() {
        Ok(u) => u.to_owned(),
        Err(e) => return e.to_security_status(),
    };
    // SAFETY: the pointer is null-checked at function entry and, per the NCrypt contract, valid for the paired cb_* bytes for the duration of the call.
    let ciphertext = unsafe { std::slice::from_raw_parts(pb_input, to_usize(cb_input)) };

    let (padding, hash_alg) = match dw_flags & 0xF {
        x if x == BCRYPT_PAD_OAEP => {
            let alg = if pv_padding_info.is_null() {
                None
            } else {
                // SAFETY: pv_padding_info is non-null (checked just above) and, for this padding flag, NCrypt documents that it points to this padding-info struct.
                let info = unsafe { &*(pv_padding_info.cast::<BCRYPT_OAEP_PADDING_INFO>()) };
                // SAFETY: pszAlgId is null or a NUL-terminated wide string per the padding-info contract; the callee handles null.
                unsafe { parse_hash_alg_from_wide(info.pszAlgId) }
            };
            (
                PaddingMethod::OAEP,
                Some(alg.unwrap_or(HashingAlgorithm::SHA256)),
            )
        }
        _ => (PaddingMethod::PKCS1v15, None),
    };

    match backend::decrypt_data(&ctx.client, &uid, ciphertext, padding, hash_alg) {
        // SAFETY: output pointers are the caller's buffers per the NCrypt contract (valid for cb_* bytes / one u32); write_output null-checks them and compares sizes before copying.
        Ok(pt) => unsafe { write_output(pb_output, cb_output, pcb_result, &pt) },
        Err(e) => {
            error!("CNG KSP decrypt: {e}");
            e.to_security_status()
        }
    }
}

/// `NCryptExportKey`
unsafe extern "system" fn export_key(
    _h_provider: usize,
    h_key: usize,
    _h_export_key: usize,
    psz_blob_type: *const u16,
    _p_parameter_list: *const BCryptBufferDesc,
    pb_output: *mut u8,
    cb_output: u32,
    pcb_result: *mut u32,
    _dw_flags: u32,
) -> SecurityStatus {
    if pcb_result.is_null() {
        return NTE_INVALID_PARAMETER;
    }
    // SAFETY: h_* is a handle this KSP returned from Box::into_raw; from_handle rejects 0 and checks the magic tag, and NCrypt does not release a handle during a call that uses it.
    let Ok(ctx) = (unsafe { CngKeyCtx::from_handle(h_key) }) else {
        return NTE_INVALID_HANDLE;
    };
    let blob_type = if psz_blob_type.is_null() {
        String::new()
    } else {
        // SAFETY: the argument is a NUL-terminated UTF-16 string per the NCrypt contract; the callee rejects null and bounds its scan.
        match unsafe { wide_ptr_to_string(psz_blob_type) } {
            Ok(b) => b,
            Err(_) => return NTE_INVALID_PARAMETER,
        }
    };

    // Only public key blobs are exported; private blobs require explicit allow-export
    match blob_type.as_str() {
        "RSAPUBLICBLOB" | "ECCPUBLICBLOB" | "" => match ctx.export_public_blob() {
            // SAFETY: output pointers are the caller's buffers per the NCrypt contract (valid for cb_* bytes / one u32); write_output null-checks them and compares sizes before copying.
            Ok(blob) => unsafe { write_output(pb_output, cb_output, pcb_result, &blob) },
            Err(e) => {
                error!("CNG KSP export_key: {e}");
                e.to_security_status()
            }
        },
        "PKCS8_PRIVATEKEY" | "PRIVATEKEYBLOB" | "RSAPRIVATEBLOB" | "ECCPRIVATEBLOB" => {
            if !ctx.export_policy().allow_export {
                return NTE_PERM;
            }
            match ctx.export_private_pkcs8() {
                // SAFETY: output pointers are the caller's buffers per the NCrypt contract (valid for cb_* bytes / one u32); write_output null-checks them and compares sizes before copying.
                Ok(blob) => unsafe { write_output(pb_output, cb_output, pcb_result, &blob) },
                Err(e) => {
                    error!("CNG KSP export_key private: {e}");
                    e.to_security_status()
                }
            }
        }
        _ => NTE_NOT_SUPPORTED,
    }
}

/// `NCryptImportKey` — import a key blob into the KMS.
unsafe extern "system" fn import_key(
    h_provider: usize,
    _h_import_key: usize,
    psz_blob_type: *const u16,
    p_parameter_list: *const BCryptBufferDesc,
    ph_key: *mut usize,
    pb_data: *const u8,
    cb_data: u32,
    _dw_flags: u32,
) -> SecurityStatus {
    if ph_key.is_null() || pb_data.is_null() || cb_data == 0 {
        return NTE_INVALID_PARAMETER;
    }
    // SAFETY: h_* is a handle this KSP returned from Box::into_raw; from_handle rejects 0 and checks the magic tag, and NCrypt does not release a handle during a call that uses it.
    let Ok(prov) = (unsafe { CngProviderCtx::from_handle(h_provider) }) else {
        return NTE_INVALID_HANDLE;
    };
    let blob_type = if psz_blob_type.is_null() {
        String::new()
    } else {
        // SAFETY: the argument is a NUL-terminated UTF-16 string per the NCrypt contract; the callee rejects null and bounds its scan.
        match unsafe { wide_ptr_to_string(psz_blob_type) } {
            Ok(b) => b,
            Err(_) => return NTE_INVALID_PARAMETER,
        }
    };

    // SAFETY: the pointer is null-checked at function entry and, per the NCrypt contract, valid for the paired cb_* bytes for the duration of the call.
    let blob = unsafe { std::slice::from_raw_parts(pb_data, to_usize(cb_data)) };

    // Try to extract a key name from the parameter list (NCryptBuffer with
    // NCRYPTBUFFER_PKCS_KEY_NAME type = 45).  If not provided, generate one.
    // SAFETY: p_parameter_list is null or the caller's BCryptBufferDesc valid for the call; the callee null-checks it.
    let key_name = unsafe { extract_key_name_from_params(p_parameter_list) }
        .unwrap_or_else(|| format!("imported-{:08x}", blob.len()));

    match blob_type.as_str() {
        "RSAFULLPRIVATEBLOB" => {
            let pkcs8_der = match crate::blob::pkcs8_from_rsa_full_private_blob(blob) {
                Ok(der) => Zeroizing::new(der),
                Err(e) => {
                    error!("CNG KSP import_key parse blob: {e}");
                    return e.to_security_status();
                }
            };
            let (priv_uid, _pub_uid) = match backend::import_rsa_private_key(
                &prov.client,
                &prov.vendor_id,
                &key_name,
                &pkcs8_der,
            ) {
                Ok(ids) => ids,
                Err(e) => {
                    error!("CNG KSP import_key backend: {e}");
                    return e.to_security_status();
                }
            };

            // Fetch attributes to determine key size
            let attrs = match backend::get_key_attributes(&prov.client, &priv_uid) {
                Ok(a) => a,
                Err(e) => {
                    error!("CNG KSP import_key attrs: {e}");
                    return NTE_FAIL;
                }
            };
            let algorithm = attrs_to_algorithm(&attrs);
            let usage = attrs_to_usage(&attrs);

            let ctx = CngKeyCtx::new_persisted(
                Arc::clone(&prov.client),
                prov.vendor_id.clone(),
                PersistedKeyParams {
                    priv_uid,
                    pub_uid: None,
                    algorithm,
                    key_name,
                    usage,
                    export_policy: exported_policy(&attrs),
                },
            );
            let raw = Box::into_raw(Box::new(ctx));
            // SAFETY: ph_key is non-null (checked at entry) and valid for one usize write per the NCrypt contract.
            unsafe {
                *ph_key = raw.expose_provenance();
            }
            ERROR_SUCCESS
        }
        _ => NTE_NOT_SUPPORTED,
    }
}

/// `NCryptIsAlgSupported`
unsafe extern "system" fn is_alg_supported(
    _h_provider: usize,
    psz_alg_id: *const u16,
    _dw_flags: u32,
) -> SecurityStatus {
    if psz_alg_id.is_null() {
        return NTE_INVALID_PARAMETER;
    }
    // SAFETY: the argument is a NUL-terminated UTF-16 string per the NCrypt contract; the callee rejects null and bounds its scan.
    let Ok(alg) = (unsafe { wide_ptr_to_string(psz_alg_id) }) else {
        return NTE_INVALID_PARAMETER;
    };
    match alg.to_ascii_uppercase().as_str() {
        "RSA" | "ECDSA_P256" | "ECDSA_P384" | "ECDSA_P521" | "ECDH_P256" | "ECDH_P384"
        | "ECDH_P521" => ERROR_SUCCESS,
        _ => NTE_BAD_ALGID,
    }
}

/// `NCryptEnumAlgorithms` — return a list of supported algorithms.
///
/// Allocates an array of `NCryptAlgorithmName` structs filtered by the
/// requested operation class.
unsafe extern "system" fn enum_algorithms(
    _h_provider: usize,
    dw_alg_class: u32,
    pdw_alg_count: *mut u32,
    pp_alg_list: *mut *mut NCryptAlgorithmName,
    _dw_flags: u32,
) -> SecurityStatus {
    if pdw_alg_count.is_null() || pp_alg_list.is_null() {
        return NTE_INVALID_PARAMETER;
    }
    // Algorithm definitions: (name, operations)
    // Operations: SIGN=1, DECRYPT=2 (asymmetric encryption), ENCRYPT=4
    struct AlgDef {
        name: &'static [u16],
        ops: u32,
    }

    // UTF-16LE null-terminated algorithm names
    static RSA_W: &[u16] = &[0x52, 0x53, 0x41, 0x00]; // "RSA\0"
    static ECDSA_P256_W: &[u16] = &[
        0x45, 0x43, 0x44, 0x53, 0x41, 0x5F, 0x50, 0x32, 0x35, 0x36, 0x00,
    ]; // "ECDSA_P256\0"
    static ECDSA_P384_W: &[u16] = &[
        0x45, 0x43, 0x44, 0x53, 0x41, 0x5F, 0x50, 0x33, 0x38, 0x34, 0x00,
    ]; // "ECDSA_P384\0"
    static ECDSA_P521_W: &[u16] = &[
        0x45, 0x43, 0x44, 0x53, 0x41, 0x5F, 0x50, 0x35, 0x32, 0x31, 0x00,
    ]; // "ECDSA_P521\0"
    static ECDH_P256_W: &[u16] = &[0x45, 0x43, 0x44, 0x48, 0x5F, 0x50, 0x32, 0x35, 0x36, 0x00]; // "ECDH_P256\0"
    static ECDH_P384_W: &[u16] = &[0x45, 0x43, 0x44, 0x48, 0x5F, 0x50, 0x33, 0x38, 0x34, 0x00]; // "ECDH_P384\0"
    static ECDH_P521_W: &[u16] = &[0x45, 0x43, 0x44, 0x48, 0x5F, 0x50, 0x35, 0x32, 0x31, 0x00]; // "ECDH_P521\0"

    if pdw_alg_count.is_null() || pp_alg_list.is_null() {
        return NTE_INVALID_PARAMETER;
    }
    let all_algs: &[AlgDef] = &[
        AlgDef {
            name: RSA_W,
            ops: NCRYPT_SIGN_OPERATION | NCRYPT_DECRYPT_OPERATION | NCRYPT_ENCRYPT_OPERATION,
        },
        AlgDef {
            name: ECDSA_P256_W,
            ops: NCRYPT_SIGN_OPERATION,
        },
        AlgDef {
            name: ECDSA_P384_W,
            ops: NCRYPT_SIGN_OPERATION,
        },
        AlgDef {
            name: ECDSA_P521_W,
            ops: NCRYPT_SIGN_OPERATION,
        },
        AlgDef {
            name: ECDH_P256_W,
            ops: 0,
        }, // key agreement — no CNG operation flag
        AlgDef {
            name: ECDH_P384_W,
            ops: 0,
        },
        AlgDef {
            name: ECDH_P521_W,
            ops: 0,
        },
    ];

    // Filter by requested operation class (0 = all)
    let filtered: Vec<&AlgDef> = if dw_alg_class == 0 {
        all_algs.iter().collect()
    } else {
        all_algs
            .iter()
            .filter(|a| a.ops & dw_alg_class != 0)
            .collect()
    };

    if filtered.is_empty() {
        // SAFETY: pdw_alg_count and pp_alg_list are non-null (checked at entry) and valid for writes per the NCrypt contract.
        unsafe {
            *pdw_alg_count = 0;
            *pp_alg_list = std::ptr::null_mut();
        }
        return ERROR_SUCCESS;
    }

    // One allocation: the entry array followed by a copy of every name, released by
    // NCryptFreeBuffer.
    let count = filtered.len();
    let names_len: usize = filtered.iter().map(|alg| alg.name.len()).sum();
    let entries_bytes = count * size_of::<NCryptAlgorithmName>();
    let Some(base) = alloc_ksp_buffer(entries_bytes + names_len * size_of::<u16>()) else {
        return NTE_NO_MEMORY;
    };
    let entries = base.cast::<NCryptAlgorithmName>();
    // SAFETY: base spans `entries_bytes` bytes of entries followed by `names_len` u16, so every
    // write below stays in bounds; the entry-array size is a multiple of the u16 alignment.
    unsafe {
        let mut name_dst = base.add(entries_bytes).cast::<u16>();
        for (i, alg) in filtered.iter().enumerate() {
            std::ptr::copy_nonoverlapping(alg.name.as_ptr(), name_dst, alg.name.len());
            entries.add(i).write(NCryptAlgorithmName {
                pszName: name_dst,
                dwClass: alg.ops,
                dwAlgOperations: alg.ops,
                dwFlags: 0,
            });
            name_dst = name_dst.add(alg.name.len());
        }
        *pdw_alg_count = u32::try_from(count).unwrap_or(u32::MAX);
        *pp_alg_list = entries;
    }
    ERROR_SUCCESS
}

/// `NCryptEnumKeys` — enumerate CNG KSP keys from the KMS.
unsafe extern "system" fn enum_keys(
    h_provider: usize,
    _psz_scope: *const u16,
    pp_key_name: *mut *mut NCryptKeyName,
    pp_enum_state: *mut *mut core::ffi::c_void,
    _dw_flags: u32,
) -> SecurityStatus {
    if pp_key_name.is_null() {
        return NTE_INVALID_PARAMETER;
    }
    // SAFETY: h_* is a handle this KSP returned from Box::into_raw; from_handle rejects 0 and checks the magic tag, and NCrypt does not release a handle during a call that uses it.
    let Ok(prov) = (unsafe { CngProviderCtx::from_handle(h_provider) }) else {
        return NTE_INVALID_HANDLE;
    };

    // Use enum state as index into a heap-allocated Vec of names
    let idx_ptr = pp_enum_state.cast::<*mut usize>();
    // SAFETY: idx_ptr is non-null in this branch; pp_enum_state is an NCrypt-owned slot holding null or a pointer we stored below.
    let idx: usize = if idx_ptr.is_null() || unsafe { *idx_ptr }.is_null() {
        0
    } else {
        // SAFETY: both pointer levels are non-null (checked above) and the inner one is the Box<usize> stored by a previous enum_keys call.
        unsafe { **idx_ptr }
    };

    let keys = match backend::list_cng_keys(&prov.client, &prov.vendor_id) {
        Ok(k) => k,
        Err(e) => {
            error!("CNG KSP enum_keys: {e}");
            return NTE_FAIL;
        }
    };

    let Some((name, _uid)) = keys.get(idx) else {
        // Signal end of enumeration per CNG convention
        return NTE_NO_MORE_ITEMS;
    };
    // Allocate a proper NCRYPT_KEY_NAME struct with the key name.
    // The struct contains: pszName (*const u16), pszAlgid (*const u16), dwLegacyKeySpec (u32), dwFlags (u32)
    let wide_name: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
    // One allocation: the struct followed by its name, released by NCryptFreeBuffer.
    let Some(base) =
        alloc_ksp_buffer(size_of::<NCryptKeyName>() + wide_name.len() * size_of::<u16>())
    else {
        return NTE_NO_MEMORY;
    };
    let key_name_ptr = base.cast::<NCryptKeyName>();
    // SAFETY: base spans the struct followed by `wide_name.len()` u16, so both writes are in
    // bounds; size_of::<NCryptKeyName>() is a multiple of the u16 alignment. pp_key_name is
    // non-null (checked at entry).
    unsafe {
        let name_dst = base.add(size_of::<NCryptKeyName>()).cast::<u16>();
        std::ptr::copy_nonoverlapping(wide_name.as_ptr(), name_dst, wide_name.len());
        key_name_ptr.write(NCryptKeyName {
            pszName: name_dst,
            pszAlgid: std::ptr::null_mut(),
            dwLegacyKeySpec: 0,
            dwFlags: 0,
        });
        *pp_key_name = key_name_ptr;
    }

    // Advance enum state: a registered buffer (NCrypt releases it with NCryptFreeBuffer), reused
    // in place on later calls so none is leaked.
    if !idx_ptr.is_null() {
        // SAFETY: idx_ptr is non-null (checked just above) and is the caller-owned enum-state slot.
        let state = unsafe { *idx_ptr };
        if state.is_null() {
            let Some(buf) = alloc_ksp_buffer(size_of::<usize>()) else {
                return NTE_NO_MEMORY;
            };
            let new_state = buf.cast::<usize>();
            // SAFETY: buf is a zeroed allocation of size_of::<usize>() bytes with sufficient
            // alignment; idx_ptr is the caller-owned enum-state slot.
            unsafe {
                new_state.write(idx + 1);
                *idx_ptr = new_state;
            }
        } else {
            // SAFETY: state is the registered buffer stored by a previous enum_keys call.
            unsafe { *state = idx + 1 };
        }
    }

    ERROR_SUCCESS
}

/// `NCryptNotifyChangeKey` — stub returning success (no event plumbing needed).
const unsafe extern "system" fn notify_change_key(
    _h_provider: usize,
    _ph_event: *mut windows_sys::Win32::Foundation::HANDLE,
    _dw_flags: u32,
) -> SecurityStatus {
    ERROR_SUCCESS
}

/// `NCryptSecretAgreement` — not supported.
const unsafe extern "system" fn secret_agreement(
    _h_provider: usize,
    _h_priv_key: usize,
    _h_pub_key: usize,
    _ph_agreed_secret: *mut usize,
    _dw_flags: u32,
) -> SecurityStatus {
    NTE_NOT_SUPPORTED
}

/// `NCryptDeriveKey` — not supported.
const unsafe extern "system" fn derive_key(
    _h_provider: usize,
    _h_shared_secret: usize,
    _pwsz_kdf: *const u16,
    _p_parameter_list: *const BCryptBufferDesc,
    _pb_derived_key: *mut u8,
    _cb_derived_key: u32,
    _pcb_result: *mut u32,
    _dw_flags: u32,
) -> SecurityStatus {
    NTE_NOT_SUPPORTED
}

/// `NCryptFreeSecret` — no-op.
const unsafe extern "system" fn free_secret(
    _h_provider: usize,
    _h_shared_secret: usize,
) -> SecurityStatus {
    ERROR_SUCCESS
}

/// `NCryptPromptUser` — interactive PIN dialog; not needed for automated KMS access.
const unsafe extern "system" fn prompt_user(
    _h_provider: usize,
    _h_key: usize,
    _psz_operation: *const u16,
    _dw_flags: u32,
) -> SecurityStatus {
    NTE_NOT_SUPPORTED
}

/// `NCryptKeyDerivation` — not supported.
const unsafe extern "system" fn key_derivation(
    _h_provider: usize,
    _h_key: usize,
    _p_parameter_list: *const BCryptBufferDesc,
    _pb_derived_key: *mut u8,
    _cb_derived_key: u32,
    _pcb_result: *mut u32,
    _dw_flags: u32,
) -> i32 {
    NTE_NOT_SUPPORTED
}

/// `NCryptCreateClaim` — not supported.
const unsafe extern "system" fn create_claim(
    _h_prov: usize,
    _h_subject_key: usize,
    _h_authority_key: usize,
    _dw_claim_type: u32,
    _p_parameter_list: *const BCryptBufferDesc,
    _pb_claim_blob: *mut u8,
    _cb_claim_blob: u32,
    _pcb_result: *mut u32,
    _dw_flags: u32,
) -> i32 {
    NTE_NOT_SUPPORTED
}

/// `NCryptVerifyClaim` — not supported.
const unsafe extern "system" fn verify_claim(
    _h_prov: usize,
    _h_subject_key: usize,
    _h_authority_key: usize,
    _dw_claim_type: u32,
    _p_parameter_list: *const BCryptBufferDesc,
    _pb_claim_blob: *const u8,
    _cb_claim_blob: u32,
    _p_output: *mut BCryptBufferDesc,
    _dw_flags: u32,
) -> i32 {
    NTE_NOT_SUPPORTED
}

// ─── Helpers ──────────────────────────────────────────────────────────────────

/// Infer hashing algorithm from digest byte length (fallback heuristic).
const fn hash_alg_from_digest_len(len: usize) -> ckms::reexport::cosmian_kms_cli_actions::reexport::cosmian_kmip::kmip_0::kmip_types::HashingAlgorithm{
    use ckms::reexport::cosmian_kms_cli_actions::reexport::cosmian_kmip::kmip_0::kmip_types::HashingAlgorithm;
    match len {
        20 => HashingAlgorithm::SHA1,
        28 => HashingAlgorithm::SHA224,
        48 => HashingAlgorithm::SHA384,
        64 => HashingAlgorithm::SHA512,
        _ => HashingAlgorithm::SHA256,
    }
}

// ─── Function table ───────────────────────────────────────────────────────────

/// The static `NCRYPT_KEY_STORAGE_FUNCTION_TABLE` returned by `GetKeyStorageInterface`.
///
/// Fields follow the exact order mandated by the header:
/// `OpenProvider`, `OpenKey`, `CreatePersistedKey`, `GetProviderProperty`, `GetKeyProperty`,
/// `SetProviderProperty`, `SetKeyProperty`, `FinalizeKey`, `DeleteKey`, `FreeProvider`, `FreeKey`,
/// `FreeBuffer`, `Encrypt`, `Decrypt`, `IsAlgSupported`, `EnumAlgorithms`, `EnumKeys`, `ImportKey`,
/// `ExportKey`, `SignHash`, `VerifySignature`, `PromptUser`, `NotifyChangeKey`, `SecretAgreement`,
/// `DeriveKey`, `FreeSecret`.
pub(crate) static KSP_FUNCTION_TABLE:
    windows_sys::Win32::Security::Cryptography::NCRYPT_KEY_STORAGE_FUNCTION_TABLE =
    windows_sys::Win32::Security::Cryptography::NCRYPT_KEY_STORAGE_FUNCTION_TABLE {
        Version: windows_sys::Win32::Security::Cryptography::BCRYPT_INTERFACE_VERSION {
            MajorVersion: 1,
            MinorVersion: 0,
        },
        OpenProvider: Some(open_provider),
        OpenKey: Some(open_key),
        CreatePersistedKey: Some(create_persisted_key),
        GetProviderProperty: Some(get_provider_property),
        GetKeyProperty: Some(get_key_property),
        SetProviderProperty: Some(set_provider_property),
        SetKeyProperty: Some(set_key_property),
        FinalizeKey: Some(finalize_key),
        DeleteKey: Some(delete_key),
        FreeProvider: Some(free_provider),
        FreeKey: Some(free_key),
        FreeBuffer: Some(free_buffer),
        Encrypt: Some(encrypt),
        Decrypt: Some(decrypt),
        IsAlgSupported: Some(is_alg_supported),
        EnumAlgorithms: Some(enum_algorithms),
        EnumKeys: Some(enum_keys),
        ImportKey: Some(import_key),
        ExportKey: Some(export_key),
        SignHash: Some(sign_hash),
        VerifySignature: Some(verify_signature),
        PromptUser: Some(prompt_user),
        NotifyChangeKey: Some(notify_change_key),
        SecretAgreement: Some(secret_agreement),
        DeriveKey: Some(derive_key),
        FreeSecret: Some(free_secret),
        KeyDerivation: Some(key_derivation),
        CreateClaim: Some(create_claim),
        VerifyClaim: Some(verify_claim),
    };

// ─── Attribute helpers ────────────────────────────────────────────────────────

/// Export policy of a persisted key, derived from the KMS `Extractable`/`Sensitive` attributes.
fn exported_policy(
    attrs: &ckms::reexport::cosmian_kms_cli_actions::reexport::cosmian_kmip::kmip_2_1::kmip_attributes::Attributes,
) -> ExportPolicy {
    let (allow_export, allow_plaintext_export) = backend::export_policy_from_attributes(attrs);
    ExportPolicy {
        allow_export,
        allow_plaintext_export,
    }
}

/// Convert KMS `Attributes` to a `KeyAlgorithm`.
fn attrs_to_algorithm(
    attrs: &ckms::reexport::cosmian_kms_cli_actions::reexport::cosmian_kmip::kmip_2_1::kmip_attributes::Attributes,
) -> KeyAlgorithm {
    use ckms::reexport::cosmian_kms_cli_actions::reexport::cosmian_kmip::kmip_2_1::kmip_types::{
        CryptographicAlgorithm, RecommendedCurve,
    };
    match attrs.cryptographic_algorithm {
        Some(CryptographicAlgorithm::RSA) => {
            let bits = u32::try_from(attrs.cryptographic_length.unwrap_or(2048)).unwrap_or(2048);
            KeyAlgorithm::Rsa { bits }
        }
        Some(CryptographicAlgorithm::EC) => {
            let curve = match attrs
                .cryptographic_domain_parameters
                .as_ref()
                .and_then(|p| p.recommended_curve)
            {
                Some(RecommendedCurve::P384) => EcCurve::P384,
                Some(RecommendedCurve::P521) => EcCurve::P521,
                _ => EcCurve::P256,
            };
            KeyAlgorithm::Ec { curve }
        }
        _ => KeyAlgorithm::Rsa { bits: 2048 },
    }
}

/// Convert KMS `Attributes` to `KeyUsage` flags.
fn attrs_to_usage(
    attrs: &ckms::reexport::cosmian_kms_cli_actions::reexport::cosmian_kmip::kmip_2_1::kmip_attributes::Attributes,
) -> KeyUsage {
    use ckms::reexport::cosmian_kms_cli_actions::reexport::cosmian_kmip::kmip_0::kmip_types::CryptographicUsageMask;
    let mut usage = KeyUsage::empty();
    if let Some(mask) = attrs.cryptographic_usage_mask {
        if mask.contains(CryptographicUsageMask::Sign) {
            usage |= KeyUsage::SIGN;
        }
        if mask.contains(CryptographicUsageMask::Decrypt) {
            usage |= KeyUsage::DECRYPT;
        }
        if mask.contains(CryptographicUsageMask::KeyAgreement) {
            usage |= KeyUsage::KEY_AGREEMENT;
        }
    }
    usage
}

// Re-export for use in blob.rs helpers called from key.rs
use crate::blob::EcCurve;

#[cfg(test)]
mod tests {
    use super::*;

    /// Regression: `NCryptFreeBuffer` on the `EnumAlgorithms` list used to free the static
    /// algorithm names as a boxed slice (0xC0000374 heap corruption). The list is now one
    /// registered allocation; it must be freed exactly once and foreign pointers rejected.
    #[test]
    fn enum_algorithms_list_is_freed_once() {
        let mut count = 0_u32;
        let mut list: *mut NCryptAlgorithmName = std::ptr::null_mut();
        // SAFETY: both out-pointers refer to live locals.
        let status = unsafe { enum_algorithms(0, 0, &raw mut count, &raw mut list, 0) };
        assert_eq!(status, ERROR_SUCCESS);
        assert_eq!(count, 7);
        // SAFETY: the list holds `count` entries whose names are NUL-terminated and inline.
        let first = unsafe { wide_ptr_to_string((*list).pszName) };
        assert_eq!(first.as_deref().ok(), Some("RSA"));
        // SAFETY: list was returned by enum_algorithms.
        assert_eq!(unsafe { free_buffer(list.cast()) }, ERROR_SUCCESS);
        // SAFETY: the pointer is no longer registered, so it is rejected without being touched.
        assert_eq!(unsafe { free_buffer(list.cast()) }, NTE_INVALID_PARAMETER);
    }

    #[test]
    fn free_buffer_rejects_foreign_pointer() {
        let mut local = 0_u64;
        // SAFETY: the pointer is not registered, so it is rejected without being touched.
        let status = unsafe { free_buffer((&raw mut local).cast()) };
        assert_eq!(status, NTE_INVALID_PARAMETER);
    }
}
