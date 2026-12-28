// Copyright 2024 Cosmian Tech SAS
// Changes made to the original code are
// licensed under the Business Source License version 1.1.
//
// Original code:
// Copyright 2022 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

#![expect(
    unsafe_code,
    non_snake_case,
    reason = "PKCS#11 C ABI entry points with spec-mandated names"
)]

use std::{
    cmp,
    mem::size_of,
    panic::{AssertUnwindSafe, catch_unwind},
    slice,
    sync::atomic::{AtomicBool, Ordering},
};

use cosmian_logger::{debug, error, info, trace};
use pkcs11_sys::{
    CK_ATTRIBUTE_PTR, CK_BBOOL, CK_BYTE, CK_BYTE_PTR, CK_C_INITIALIZE_ARGS, CK_FLAGS,
    CK_FUNCTION_LIST, CK_FUNCTION_LIST_3_0, CK_GCM_MESSAGE_PARAMS, CK_INFO, CK_INFO_PTR,
    CK_INTERFACE, CK_MECHANISM_INFO, CK_MECHANISM_INFO_PTR, CK_MECHANISM_PTR, CK_MECHANISM_TYPE,
    CK_MECHANISM_TYPE_PTR, CK_NOTIFY, CK_OBJECT_HANDLE, CK_OBJECT_HANDLE_PTR, CK_RV,
    CK_SESSION_HANDLE, CK_SESSION_HANDLE_PTR, CK_SESSION_INFO, CK_SESSION_INFO_PTR, CK_SLOT_ID,
    CK_SLOT_ID_PTR, CK_SLOT_INFO, CK_SLOT_INFO_PTR, CK_TOKEN_INFO, CK_TOKEN_INFO_PTR, CK_ULONG,
    CK_ULONG_PTR, CK_UNAVAILABLE_INFORMATION, CK_USER_TYPE, CK_UTF8CHAR_PTR, CK_VERSION,
    CK_VOID_PTR, CKA_UNIQUE_ID, CKF_DECRYPT, CKF_ENCRYPT, CKF_GENERATE, CKF_HW_SLOT,
    CKF_MESSAGE_SIGN, CKF_PROTECTED_AUTHENTICATION_PATH, CKF_RNG, CKF_RW_SESSION,
    CKF_SERIAL_SESSION, CKF_SIGN, CKF_TOKEN_INITIALIZED, CKF_TOKEN_PRESENT,
    CKF_USER_PIN_INITIALIZED, CKF_VERIFY, CKG_GENERATE_RANDOM, CKG_NO_GENERATE, CKM_AES_CBC,
    CKM_AES_CBC_PAD, CKM_AES_CMAC, CKM_AES_GCM, CKM_AES_GMAC, CKM_AES_KEY_GEN, CKM_EDDSA, CKR_OK,
    CKS_RO_USER_FUNCTIONS, CKS_RW_USER_FUNCTIONS, CKU_CONTEXT_SPECIFIC, CKU_SO, CKU_USER,
    CRYPTOKI_VERSION_MAJOR, CRYPTOKI_VERSION_MINOR,
};
use zeroize::Zeroizing;

use crate::{
    MResultHelper, ModuleError, ModuleResult,
    core::{
        attribute::{AttributeType, Attributes},
        mechanism::{
            AES_MAC_KEY_SIZE_RANGE, Mechanism, SUPPORTED_SIGNATURE_MECHANISMS, parse_mechanism,
        },
        object::Object,
    },
    objects_store::OBJECTS_STORE,
    sessions::{self, Session},
    traits::{
        DecryptContext, EncryptContext, EncryptionAlgorithm, MacContext, SignContext,
        SignOperation, VerifyContext, backend, clear_backend, invoke_login_fn,
        use_pin_as_access_token,
    },
};

pub(crate) const SLOT_DESCRIPTION: &[u8; 64] =
    b"Platform Cryptography Support                                   ";
pub const SLOT_ID: CK_SLOT_ID = 1;

pub(crate) static INITIALIZED: AtomicBool = AtomicBool::new(false);

static FAULTED: AtomicBool = AtomicBool::new(false);

/// Contains unwinding panics and permanently rejects work after one occurs.
/// Captured state and the panic payload are abandoned, not dropped or reused;
/// already-admitted calls can have partial effects. Aborts and invalid pointers remain fatal.
pub fn ffi_guard(operation: impl FnOnce() -> CK_RV) -> CK_RV {
    if FAULTED.load(Ordering::SeqCst) {
        return pkcs11_sys::CKR_GENERAL_ERROR;
    }
    match catch_unwind(AssertUnwindSafe(operation)) {
        Ok(CKR_OK) if FAULTED.load(Ordering::SeqCst) => pkcs11_sys::CKR_GENERAL_ERROR,
        Ok(result) => result,
        Err(payload) => {
            FAULTED.store(true, Ordering::SeqCst);
            std::mem::forget(payload);
            pkcs11_sys::CKR_GENERAL_ERROR
        }
    }
}

pub(crate) fn result_to_rv<F>(name: &str, f: F) -> CK_RV
where
    F: FnOnce() -> ModuleResult<()>,
{
    match f() {
        Ok(()) => CKR_OK,
        Err(e) => {
            cosmian_logger::error!("{}: {}", name, e);
            e.into()
        }
    }
}

#[macro_export]
macro_rules! cryptoki_fn {
    (fn $name:ident ( $($arg:ident : $type:ty),* $(,)?) $body:block) => {
        #[unsafe(no_mangle)]
        pub extern "C" fn $name($($arg: $type),*) -> pkcs11_sys::CK_RV {
            #[tracing::instrument(level = tracing::Level::TRACE, ret)]
            fn $name(($($arg,)*): ($($type,)*)) -> pkcs11_sys::CK_RV {
                $crate::pkcs11::result_to_rv(stringify!($name), || $body)
            }
            $crate::pkcs11::ffi_guard(|| $name(($($arg,)*)))
        }
    };
    (unsafe fn $name:ident ( $($arg:ident : $type:ty),* $(,)?) $body:block) => {
        /// PKCS#11 entry point.
        ///
        /// # Safety
        ///
        /// Pointer arguments must satisfy the contract of the PKCS#11 function of the same name.
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn $name($($arg: $type),*) -> pkcs11_sys::CK_RV {
            #[tracing::instrument(level = tracing::Level::TRACE, ret)]
            unsafe fn $name(($($arg,)*): ($($type,)*)) -> pkcs11_sys::CK_RV {
                $crate::pkcs11::result_to_rv(stringify!($name), || $body)
            }
            $crate::pkcs11::ffi_guard(|| {
                // SAFETY: the caller supplies the PKCS#11 operation's required pointer preconditions.
                unsafe { $name(($($arg,)*)) }
            })
        }
    };
}

macro_rules! cryptoki_fn_not_supported {
    ($name:ident, $($arg:ident: $type:ty),*) => {
        cryptoki_fn!(fn $name($($arg: $type),*) {Err(ModuleError::FunctionNotSupported)});
    };
}

#[macro_export]
macro_rules! not_null {
    ($ptr:expr, $variable_name:expr) => {
        if $ptr.is_null() {
            return Err(ModuleError::BadArguments(format!(
                "{} is a null pointer",
                $variable_name
            )));
        }
    };
}

macro_rules! initialized {
    () => {
        if INITIALIZED.load(Ordering::SeqCst) == false {
            return Err(ModuleError::CryptokiNotInitialized);
        }
    };
}

macro_rules! valid_session {
    ($handle:expr) => {
        if !sessions::exists($handle)? {
            return Err(ModuleError::SessionHandleInvalid($handle));
        }
    };
}

macro_rules! valid_slot {
    ($id:expr) => {
        if $id != SLOT_ID {
            return Err(ModuleError::SlotIdInvalid($id));
        }
    };
}

/// Borrows the `len` caller input bytes at `ptr`. A NULL pointer with a zero length is the empty
/// message, so only a non-zero length requires a non-null pointer.
///
/// # Safety
///
/// When `len` is non-zero and `ptr` is non-null, `ptr` must point to `len` initialized bytes
/// (at most `isize::MAX`) that stay readable and unmodified for `'a`.
unsafe fn input_bytes<'a>(ptr: CK_BYTE_PTR, len: CK_ULONG, name: &str) -> ModuleResult<&'a [u8]> {
    if len == 0 {
        return Ok(&[]);
    }
    not_null!(ptr, name);
    // SAFETY: `ptr` is non-null (checked above) and the caller guarantees `len` readable bytes.
    Ok(unsafe { slice::from_raw_parts(ptr, usize::try_from(len)?) })
}

/// The `(iv, aad)` pair carried by an AES mechanism.
type IvAndAad = (Option<Vec<u8>>, Option<Vec<u8>>);

/// Extract the `(iv, aad)` pair carried by an AES mechanism (`CKM_AES_CBC`,
/// `CKM_AES_CBC_PAD`, or `CKM_AES_GCM`). `aad` is always `None` for the two
/// non-AEAD CBC mechanisms. Returns an error for any other mechanism.
fn iv_and_aad_from_mechanism(mechanism: &Mechanism) -> ModuleResult<IvAndAad> {
    match mechanism {
        Mechanism::AesCbcPad { iv } | Mechanism::AesCbc { iv } => Ok((Some(iv.to_vec()), None)),
        Mechanism::AesGcm { iv, aad } => Ok((
            Some(iv.clone()),
            if aad.is_empty() {
                None
            } else {
                Some(aad.clone())
            },
        )),
        mech => Err(ModuleError::MechanismInvalid(CK_MECHANISM_TYPE::from(mech))),
    }
}

/// Resolve the `(remote id, algorithm, iv, aad)` of a `C_EncryptInit`/`C_DecryptInit` key:
/// symmetric keys and data objects carry the mechanism's `(iv, aad)`; the asymmetric key
/// (public for encrypt, private for decrypt) carries none. Other objects are `KeyHandleInvalid`.
fn crypto_init_target(
    object: Option<&Object>,
    decrypt: bool,
    mechanism: Mechanism,
    h_key: CK_OBJECT_HANDLE,
) -> ModuleResult<(String, EncryptionAlgorithm, IvAndAad)> {
    match object {
        Some(Object::PublicKey(pk)) if !decrypt => Ok((
            pk.remote_id().to_owned(),
            mechanism.try_into()?,
            (None, None),
        )),
        Some(Object::PrivateKey(sk)) if decrypt => Ok((
            sk.remote_id().to_owned(),
            mechanism.try_into()?,
            (None, None),
        )),
        Some(Object::SymmetricKey(sk)) => {
            let iv_aad = iv_and_aad_from_mechanism(&mechanism)?;
            Ok((sk.remote_id().to_owned(), mechanism.try_into()?, iv_aad))
        }
        Some(Object::DataObject(data)) => {
            let iv_aad = iv_and_aad_from_mechanism(&mechanism)?;
            Ok((data.remote_id().to_owned(), mechanism.try_into()?, iv_aad))
        }
        Some(_) | None => Err(ModuleError::KeyHandleInvalid(h_key)),
    }
}

pub static mut FUNC_LIST: CK_FUNCTION_LIST = CK_FUNCTION_LIST {
    // In this structure 'version' is the cryptoki specification version number. The major and minor
    // versions must be set to 0x02 and 0x28 indicating a version 2.40 compatible structure.
    version: CK_VERSION {
        major: 2,
        minor: 40,
    },
    C_Initialize: Some(C_Initialize),
    C_Finalize: Some(C_Finalize),
    C_GetInfo: Some(C_GetInfo),
    C_GetFunctionList: None,
    C_GetSlotList: Some(C_GetSlotList),
    C_GetSlotInfo: Some(C_GetSlotInfo),
    C_GetTokenInfo: Some(C_GetTokenInfo),
    C_GetMechanismList: Some(C_GetMechanismList),
    C_GetMechanismInfo: Some(C_GetMechanismInfo),
    C_InitToken: Some(C_InitToken),
    C_InitPIN: Some(C_InitPIN),
    C_SetPIN: Some(C_SetPIN),
    C_OpenSession: Some(C_OpenSession),
    C_CloseSession: Some(C_CloseSession),
    C_CloseAllSessions: Some(C_CloseAllSessions),
    C_GetSessionInfo: Some(C_GetSessionInfo),
    C_GetOperationState: Some(C_GetOperationState),
    C_SetOperationState: Some(C_SetOperationState),
    C_Login: Some(C_Login),
    C_Logout: Some(C_Logout),
    C_CreateObject: Some(C_CreateObject),
    C_CopyObject: Some(C_CopyObject),
    C_DestroyObject: Some(C_DestroyObject),
    C_GetObjectSize: Some(C_GetObjectSize),
    C_GetAttributeValue: Some(C_GetAttributeValue),
    C_SetAttributeValue: Some(C_SetAttributeValue),
    C_FindObjectsInit: Some(C_FindObjectsInit),
    C_FindObjects: Some(C_FindObjects),
    C_FindObjectsFinal: Some(C_FindObjectsFinal),
    C_EncryptInit: Some(C_EncryptInit),
    C_Encrypt: Some(C_Encrypt),
    C_EncryptUpdate: Some(C_EncryptUpdate),
    C_EncryptFinal: Some(C_EncryptFinal),
    C_DecryptInit: Some(C_DecryptInit),
    C_Decrypt: Some(C_Decrypt),
    C_DecryptUpdate: Some(C_DecryptUpdate),
    C_DecryptFinal: Some(C_DecryptFinal),
    C_DigestInit: Some(C_DigestInit),
    C_Digest: Some(C_Digest),
    C_DigestUpdate: Some(C_DigestUpdate),
    C_DigestKey: Some(C_DigestKey),
    C_DigestFinal: Some(C_DigestFinal),
    C_SignInit: Some(C_SignInit),
    C_Sign: Some(C_Sign),
    C_SignUpdate: Some(C_SignUpdate),
    C_SignFinal: Some(C_SignFinal),
    C_SignRecoverInit: Some(C_SignRecoverInit),
    C_SignRecover: Some(C_SignRecover),
    C_VerifyInit: Some(C_VerifyInit),
    C_Verify: Some(C_Verify),
    C_VerifyUpdate: Some(C_VerifyUpdate),
    C_VerifyFinal: Some(C_VerifyFinal),
    C_VerifyRecoverInit: Some(C_VerifyRecoverInit),
    C_VerifyRecover: Some(C_VerifyRecover),
    C_DigestEncryptUpdate: Some(C_DigestEncryptUpdate),
    C_DecryptDigestUpdate: Some(C_DecryptDigestUpdate),
    C_SignEncryptUpdate: Some(C_SignEncryptUpdate),
    C_DecryptVerifyUpdate: Some(C_DecryptVerifyUpdate),
    C_GenerateKey: Some(C_GenerateKey),
    C_GenerateKeyPair: Some(C_GenerateKeyPair),
    C_WrapKey: Some(C_WrapKey),
    C_UnwrapKey: Some(C_UnwrapKey),
    C_DeriveKey: Some(C_DeriveKey),
    C_SeedRandom: Some(C_SeedRandom),
    C_GenerateRandom: Some(C_GenerateRandom),
    C_GetFunctionStatus: Some(C_GetFunctionStatus),
    C_CancelFunction: Some(C_CancelFunction),
    C_WaitForSlotEvent: Some(C_WaitForSlotEvent),
};

/// PKCS#11 v3.1 Interfaces API gap-fill (issue #1153 follow-up): the sole `CK_FUNCTION_LIST_3_0`
/// returned via the "PKCS 11" v3.0 interface (see `PKCS11_INTERFACE` below). It carries every
/// v2.x function pointer already exposed via `FUNC_LIST` above, plus the new v3.0-only
/// functions. Per the PKCS#11 v3.0 spec, unimplemented v3.0 functions must be non-null stubs
/// returning `CKR_FUNCTION_NOT_SUPPORTED` (never a null pointer) — see the
/// `cryptoki_fn_not_supported!` stubs near the end of this file. One-shot AES-GCM
/// message encryption/decryption (`C_Message{Encrypt,Decrypt}Init`,
/// `C_{Encrypt,Decrypt}Message`, and `C_Message{Encrypt,Decrypt}Final`), one-shot
/// `EdDSA` message signing, and `C_LoginUser` are implemented; multipart `Begin`/`Next`
/// and the remaining message-operation families remain unsupported. `C_GetFunctionList`,
/// `C_GetInterfaceList`, and `C_GetInterface` are
/// patched at runtime by the `cosmian_pkcs11` provider crate (mirroring how
/// `FUNC_LIST.C_GetFunctionList` is patched above), since their real implementations must
/// perform KMS backend/config initialization that only the provider crate knows how to do.
const FUNC_LIST_3_0_TEMPLATE: CK_FUNCTION_LIST_3_0 = CK_FUNCTION_LIST_3_0 {
    version: CK_VERSION {
        major: CRYPTOKI_VERSION_MAJOR,
        minor: CRYPTOKI_VERSION_MINOR,
    },
    C_Initialize: Some(C_Initialize),
    C_Finalize: Some(C_Finalize),
    C_GetInfo: Some(C_GetInfo),
    C_GetFunctionList: None,
    C_GetSlotList: Some(C_GetSlotList),
    C_GetSlotInfo: Some(C_GetSlotInfo),
    C_GetTokenInfo: Some(C_GetTokenInfo),
    C_GetMechanismList: Some(C_GetMechanismList),
    C_GetMechanismInfo: Some(C_GetMechanismInfo),
    C_InitToken: Some(C_InitToken),
    C_InitPIN: Some(C_InitPIN),
    C_SetPIN: Some(C_SetPIN),
    C_OpenSession: Some(C_OpenSession),
    C_CloseSession: Some(C_CloseSession),
    C_CloseAllSessions: Some(C_CloseAllSessions),
    C_GetSessionInfo: Some(C_GetSessionInfo),
    C_GetOperationState: Some(C_GetOperationState),
    C_SetOperationState: Some(C_SetOperationState),
    C_Login: Some(C_Login),
    C_Logout: Some(C_Logout),
    C_CreateObject: Some(C_CreateObject),
    C_CopyObject: Some(C_CopyObject),
    C_DestroyObject: Some(C_DestroyObject),
    C_GetObjectSize: Some(C_GetObjectSize),
    C_GetAttributeValue: Some(C_GetAttributeValue),
    C_SetAttributeValue: Some(C_SetAttributeValue),
    C_FindObjectsInit: Some(C_FindObjectsInit),
    C_FindObjects: Some(C_FindObjects),
    C_FindObjectsFinal: Some(C_FindObjectsFinal),
    C_EncryptInit: Some(C_EncryptInit),
    C_Encrypt: Some(C_Encrypt),
    C_EncryptUpdate: Some(C_EncryptUpdate),
    C_EncryptFinal: Some(C_EncryptFinal),
    C_DecryptInit: Some(C_DecryptInit),
    C_Decrypt: Some(C_Decrypt),
    C_DecryptUpdate: Some(C_DecryptUpdate),
    C_DecryptFinal: Some(C_DecryptFinal),
    C_DigestInit: Some(C_DigestInit),
    C_Digest: Some(C_Digest),
    C_DigestUpdate: Some(C_DigestUpdate),
    C_DigestKey: Some(C_DigestKey),
    C_DigestFinal: Some(C_DigestFinal),
    C_SignInit: Some(C_SignInit),
    C_Sign: Some(C_Sign),
    C_SignUpdate: Some(C_SignUpdate),
    C_SignFinal: Some(C_SignFinal),
    C_SignRecoverInit: Some(C_SignRecoverInit),
    C_SignRecover: Some(C_SignRecover),
    C_VerifyInit: Some(C_VerifyInit),
    C_Verify: Some(C_Verify),
    C_VerifyUpdate: Some(C_VerifyUpdate),
    C_VerifyFinal: Some(C_VerifyFinal),
    C_VerifyRecoverInit: Some(C_VerifyRecoverInit),
    C_VerifyRecover: Some(C_VerifyRecover),
    C_DigestEncryptUpdate: Some(C_DigestEncryptUpdate),
    C_DecryptDigestUpdate: Some(C_DecryptDigestUpdate),
    C_SignEncryptUpdate: Some(C_SignEncryptUpdate),
    C_DecryptVerifyUpdate: Some(C_DecryptVerifyUpdate),
    C_GenerateKey: Some(C_GenerateKey),
    C_GenerateKeyPair: Some(C_GenerateKeyPair),
    C_WrapKey: Some(C_WrapKey),
    C_UnwrapKey: Some(C_UnwrapKey),
    C_DeriveKey: Some(C_DeriveKey),
    C_SeedRandom: Some(C_SeedRandom),
    C_GenerateRandom: Some(C_GenerateRandom),
    C_GetFunctionStatus: Some(C_GetFunctionStatus),
    C_CancelFunction: Some(C_CancelFunction),
    C_WaitForSlotEvent: Some(C_WaitForSlotEvent),
    C_GetInterfaceList: None,
    C_GetInterface: None,
    C_LoginUser: Some(C_LoginUser),
    C_SessionCancel: Some(C_SessionCancel),
    C_MessageEncryptInit: Some(C_MessageEncryptInit),
    C_EncryptMessage: Some(C_EncryptMessage),
    C_EncryptMessageBegin: Some(C_EncryptMessageBegin),
    C_EncryptMessageNext: Some(C_EncryptMessageNext),
    C_MessageEncryptFinal: Some(C_MessageEncryptFinal),
    C_MessageDecryptInit: Some(C_MessageDecryptInit),
    C_DecryptMessage: Some(C_DecryptMessage),
    C_DecryptMessageBegin: Some(C_DecryptMessageBegin),
    C_DecryptMessageNext: Some(C_DecryptMessageNext),
    C_MessageDecryptFinal: Some(C_MessageDecryptFinal),
    C_MessageSignInit: Some(C_MessageSignInit),
    C_SignMessage: Some(C_SignMessage),
    C_SignMessageBegin: Some(C_SignMessageBegin),
    C_SignMessageNext: Some(C_SignMessageNext),
    C_MessageSignFinal: Some(C_MessageSignFinal),
    C_MessageVerifyInit: Some(C_MessageVerifyInit),
    C_VerifyMessage: Some(C_VerifyMessage),
    C_VerifyMessageBegin: Some(C_VerifyMessageBegin),
    C_VerifyMessageNext: Some(C_VerifyMessageNext),
    C_MessageVerifyFinal: Some(C_MessageVerifyFinal),
};

/// The function list behind the newest "PKCS 11" interface this module exposes
/// (`PKCS11_INTERFACE`), declaring the Cryptoki version actually implemented.
pub static mut FUNC_LIST_3_0: CK_FUNCTION_LIST_3_0 = FUNC_LIST_3_0_TEMPLATE;

/// The function list behind the v3.0-versioned "PKCS 11" interface
/// (`PKCS11_INTERFACE_V3_0`): byte-for-byte the same function pointers as `FUNC_LIST_3_0`, but
/// declaring `{major: 3, minor: 0}` in its `version` field.
///
/// This exists because OASIS Cryptoki v3.0/v3.1 §5.4.6 rule 2 is an *exact*-match rule — "if
/// `pVersion` is not `NULL_PTR`, the version of the interface returned must match" — so a caller
/// requesting `{3, 0}` (exactly what the spec's own `C_GetInterface` example does) must receive
/// an interface whose `pFunctionList->version` really is `{3, 0}`, not a `{3, 1}` one. Answering
/// such a request with the newer table would satisfy the caller's intent but violate the rule,
/// and a conformance suite that re-reads the returned version would flag it. Publishing both
/// versions as separate interface entries — which §5.4.5 explicitly allows, since a library may
/// expose any number of interfaces — keeps v3.0 consumers working *and* keeps the matching rule
/// exact. The two tables are interchangeable in practice: the v3.0 and v3.1 base function-list
/// layouts are identical (3.1 added mechanisms and attributes, not functions).
pub static mut FUNC_LIST_3_0_V3_0: CK_FUNCTION_LIST_3_0 = CK_FUNCTION_LIST_3_0 {
    version: CK_VERSION {
        major: CRYPTOKI_VERSION_MAJOR,
        minor: PKCS11_INTERFACE_V3_0_MINOR,
    },
    ..FUNC_LIST_3_0_TEMPLATE
};

/// Minor version declared by [`FUNC_LIST_3_0_V3_0`]/[`PKCS11_INTERFACE_V3_0`]. Named rather than
/// spelled `0` inline so `C_GetInterface`'s version dispatch stays greppable.
pub const PKCS11_INTERFACE_V3_0_MINOR: CK_BYTE = 0;

/// ASCII name of the "PKCS 11" interface this module exposes, as required by the PKCS#11 v3.0
/// spec (§5.4.6). NUL-terminated, and its length doubles as the read bound
/// [`interface_name_matches`] applies to the caller's `pInterfaceName` — the spec's parameter
/// carries no length of its own. Shared by both versioned entries: §5.4.6 matches on name *and*
/// version independently, so two interfaces may legitimately share a name while differing in
/// version.
pub const PKCS11_INTERFACE_NAME: &[u8] = b"PKCS 11\0";

/// Compares a caller-supplied `pInterfaceName` against [`PKCS11_INTERFACE_NAME`] without
/// reading more of it than a matching name would occupy.
///
/// `C_GetInterface`'s `pInterfaceName` (§5.4.6) carries no length argument, unlike every other
/// caller-supplied string this module accepts, so the only thing bounding a read of it is a NUL
/// the host promises to have written. `CStr::from_ptr` trusts that promise unconditionally and
/// walks memory until it finds one, which turns a buggy host's unterminated buffer into an
/// *unbounded* out-of-bounds read. The length-carrying arguments are already capped against the
/// same class of caller bug — see [`MAX_USERNAME_LEN`] and [`MAX_PIN_LEN`] — and this is their
/// no-length counterpart.
///
/// The bound is the tightest one this parameter admits: the only name that can ever match is
/// [`PKCS11_INTERFACE_NAME`], so the comparison stops at the first differing byte and never
/// looks past that constant's terminating NUL. A mismatched, truncated or unterminated buffer is
/// therefore read for at most `PKCS11_INTERFACE_NAME.len()` bytes — never more than a
/// legitimately matching caller would have supplied. This cannot make an unterminated buffer
/// *sound* to pass (no C-string API can: the pointer has to be readable for at least one byte),
/// but it converts an unbounded walk into a fixed, auditable 8-byte one.
///
/// # Safety
/// `ptr` must be non-null and readable up to and including its first NUL byte, or for
/// <code>[PKCS11_INTERFACE_NAME].len()</code> bytes, whichever comes first.
pub unsafe fn interface_name_matches(ptr: CK_UTF8CHAR_PTR) -> bool {
    PKCS11_INTERFACE_NAME
        .iter()
        .enumerate()
        .all(|(index, expected)| {
            // SAFETY: `all` short-circuits, so `index` is only reached once every preceding byte
            // compared equal to `PKCS11_INTERFACE_NAME`'s — all of which are non-NUL, the
            // terminator being the final element. The caller's first NUL is therefore at `index`
            // or later, so this byte is within the range the caller guarantees is readable.
            let actual = unsafe { *ptr.add(index) };
            actual == *expected
        })
}

/// The newest "PKCS 11" interface this module exposes through
/// `C_GetInterfaceList`/`C_GetInterface`, backed by `FUNC_LIST_3_0`, and the one returned for a
/// `pVersion = NULL_PTR` request (§5.4.6 rule 2 leaves that choice to the library).
/// `pFunctionList` points at a `static mut`, so its target may be patched at runtime (see the
/// provider crate), but the pointer value itself never changes. `static mut` (rather than
/// `static`) is required here because `CK_INTERFACE` contains raw pointers, which are not `Sync`.
pub static mut PKCS11_INTERFACE: CK_INTERFACE = CK_INTERFACE {
    pInterfaceName: PKCS11_INTERFACE_NAME.as_ptr().cast_mut(),
    pFunctionList: (&raw mut FUNC_LIST_3_0).cast::<std::ffi::c_void>(),
    flags: 0,
};

/// The v3.0-versioned "PKCS 11" interface, backed by `FUNC_LIST_3_0_V3_0`. See that table for
/// why this second entry exists.
pub static mut PKCS11_INTERFACE_V3_0: CK_INTERFACE = CK_INTERFACE {
    pInterfaceName: PKCS11_INTERFACE_NAME.as_ptr().cast_mut(),
    pFunctionList: (&raw mut FUNC_LIST_3_0_V3_0).cast::<std::ffi::c_void>(),
    flags: 0,
};

cryptoki_fn!(
    fn C_Initialize(pInitArgs: CK_VOID_PTR) {
        if !pInitArgs.is_null() {
            let args = unsafe { *pInitArgs.cast::<CK_C_INITIALIZE_ARGS>() };
            if !args.pReserved.is_null() {
                return Err(ModuleError::BadArguments(
                    "C_Initialize: pReserved is not null".to_owned(),
                ));
            }
        }
        if INITIALIZED.swap(true, Ordering::SeqCst) {
            return Err(ModuleError::CryptokiAlreadyInitialized);
        }
        Ok(())
    }
);

cryptoki_fn!(
    fn C_Finalize(pReserved: CK_VOID_PTR) {
        initialized!();
        if !pReserved.is_null() {
            return Err(ModuleError::BadArguments(
                "C_Finalize: pReserved is null".to_owned(),
            ));
        }
        INITIALIZED.store(false, Ordering::SeqCst);
        Ok(())
    }
);

cryptoki_fn!(
    unsafe fn C_GetInfo(pInfo: CK_INFO_PTR) {
        initialized!();
        not_null!(pInfo, "C_GetInfo: pInfo");
        let backend = backend()?;
        let info = CK_INFO {
            cryptokiVersion: CK_VERSION {
                major: CRYPTOKI_VERSION_MAJOR,
                minor: CRYPTOKI_VERSION_MINOR,
            },
            manufacturerID: backend.token_manufacturer_id(),
            flags: 0,
            libraryDescription: backend.library_description(),
            libraryVersion: CK_VERSION {
                major: backend.library_version().major,
                minor: backend.library_version().minor,
            },
        };
        unsafe {
            *pInfo = info;
        }
        Ok(())
    }
);

cryptoki_fn!(
    unsafe fn C_GetSlotList(
        tokenPresent: CK_BBOOL,
        pSlotList: CK_SLOT_ID_PTR,
        pulCount: CK_ULONG_PTR,
    ) {
        initialized!();
        not_null!(pulCount, "C_GetSlotList: pulCount");
        unsafe {
            if !pSlotList.is_null() {
                if *pulCount < 1 {
                    return Err(ModuleError::BufferTooSmall);
                }
                *pSlotList = SLOT_ID;
            }
            *pulCount = 1;
        }
        Ok(())
    }
);

cryptoki_fn!(
    unsafe fn C_GetSlotInfo(slotID: CK_SLOT_ID, pInfo: CK_SLOT_INFO_PTR) {
        initialized!();
        valid_slot!(slotID);
        not_null!(pInfo, "C_GetSlotInfo: pInfo");
        let backend = backend()?;
        let info = CK_SLOT_INFO {
            slotDescription: *SLOT_DESCRIPTION,
            manufacturerID: backend.token_manufacturer_id(),
            flags: CKF_TOKEN_PRESENT,
            hardwareVersion: CK_VERSION {
                major: backend.library_version().major,
                minor: backend.library_version().minor,
            },
            firmwareVersion: CK_VERSION {
                major: backend.library_version().major,
                minor: backend.library_version().minor,
            },
        };
        unsafe {
            *pInfo = info;
        }
        Ok(())
    }
);

cryptoki_fn!(
    unsafe fn C_GetTokenInfo(slotID: CK_SLOT_ID, pInfo: CK_TOKEN_INFO_PTR) {
        initialized!();
        valid_slot!(slotID);
        not_null!(pInfo, "C_GetTokenInfo: pInfo");

        let backend = backend()?;

        let info = CK_TOKEN_INFO {
            label: backend.token_label(),
            manufacturerID: backend.token_manufacturer_id(),
            model: backend.token_model(),
            serialNumber: backend.token_serial_number(),
            flags: CKF_TOKEN_INITIALIZED
                | if use_pin_as_access_token() {
                    0
                } else {
                    CKF_PROTECTED_AUTHENTICATION_PATH
                }
                | CKF_USER_PIN_INITIALIZED
                | CKF_RNG
                | CKF_HW_SLOT, /* systemd-cryptenroll() requires this to be a hardware slot to
                                * be detected by auto */
            ulMaxSessionCount: CK_UNAVAILABLE_INFORMATION,
            ulSessionCount: CK_UNAVAILABLE_INFORMATION,
            ulMaxRwSessionCount: CK_UNAVAILABLE_INFORMATION,
            ulRwSessionCount: CK_UNAVAILABLE_INFORMATION,
            ulTotalPublicMemory: CK_UNAVAILABLE_INFORMATION,
            ulFreePublicMemory: CK_UNAVAILABLE_INFORMATION,
            ulTotalPrivateMemory: CK_UNAVAILABLE_INFORMATION,
            ulFreePrivateMemory: CK_UNAVAILABLE_INFORMATION,
            ..Default::default()
        };
        unsafe {
            *pInfo = info;
        }
        Ok(())
    }
);

cryptoki_fn!(
    unsafe fn C_GetMechanismList(
        slotID: CK_SLOT_ID,
        pMechanismList: CK_MECHANISM_TYPE_PTR,
        pulCount: CK_ULONG_PTR,
    ) {
        initialized!();
        not_null!(pulCount, "C_GetMechanismList: pulCount");
        valid_slot!(slotID);
        let mechanism_count = CK_ULONG::try_from(SUPPORTED_SIGNATURE_MECHANISMS.len())?;
        unsafe {
            if !pMechanismList.is_null() {
                if (usize::try_from(*pulCount)?) < SUPPORTED_SIGNATURE_MECHANISMS.len() {
                    *pulCount = mechanism_count;
                    return Err(ModuleError::BufferTooSmall);
                }
                slice::from_raw_parts_mut(pMechanismList, SUPPORTED_SIGNATURE_MECHANISMS.len())
                    .copy_from_slice(SUPPORTED_SIGNATURE_MECHANISMS);
            }
            *pulCount = mechanism_count;
        }
        Ok(())
    }
);

cryptoki_fn!(
    unsafe fn C_GetMechanismInfo(
        slotID: CK_SLOT_ID,
        mechType: CK_MECHANISM_TYPE,
        pInfo: CK_MECHANISM_INFO_PTR,
    ) {
        initialized!();
        valid_slot!(slotID);
        not_null!(pInfo, "C_GetMechanismInfo: pInfo");
        if !SUPPORTED_SIGNATURE_MECHANISMS.contains(&mechType) {
            return Err(ModuleError::MechanismInvalid(mechType));
        }
        // PKCS#11 v3.1 §5.2 Table 3: `CK_MECHANISM_INFO.flags` MUST accurately report every
        // operation the mechanism actually supports. `C_Verify` is a real, implemented
        // operation for every signature mechanism below (see `C_Verify`/`VerifyContext`), so
        // reporting `CKF_SIGN` alone here would be a conformance bug: a spec-following client
        // that checks `CKF_VERIFY` before calling `C_VerifyInit` would incorrectly conclude
        // verification is unsupported.
        let flags = match mechType {
            CKM_AES_KEY_GEN => CKF_GENERATE,
            CKM_AES_CBC | CKM_AES_CBC_PAD | CKM_AES_GCM => CKF_ENCRYPT | CKF_DECRYPT,
            CKM_EDDSA => CKF_SIGN | CKF_VERIFY | CKF_MESSAGE_SIGN,
            _ => CKF_SIGN | CKF_VERIFY,
        };
        // PKCS#11 reports the AES MAC key sizes in bytes.
        let (min_key_size, max_key_size) = if matches!(mechType, CKM_AES_CMAC | CKM_AES_GMAC) {
            AES_MAC_KEY_SIZE_RANGE
        } else {
            (0, 0)
        };
        let info = CK_MECHANISM_INFO {
            flags,
            ulMinKeySize: min_key_size,
            ulMaxKeySize: max_key_size,
        };
        unsafe {
            *pInfo = info;
        }
        Ok(())
    }
);

cryptoki_fn!(
    fn C_InitToken(
        slotID: CK_SLOT_ID,
        pPin: CK_UTF8CHAR_PTR,
        ulPinLen: CK_ULONG,
        pLabel: CK_UTF8CHAR_PTR,
    ) {
        initialized!();
        valid_slot!(slotID);
        Err(ModuleError::TokenWriteProtected)
    }
);

cryptoki_fn!(
    fn C_InitPIN(hSession: CK_SESSION_HANDLE, pPin: CK_UTF8CHAR_PTR, ulPinLen: CK_ULONG) {
        initialized!();
        valid_session!(hSession);
        Err(ModuleError::TokenWriteProtected)
    }
);

cryptoki_fn!(
    fn C_SetPIN(
        hSession: CK_SESSION_HANDLE,
        pOldPin: CK_UTF8CHAR_PTR,
        ulOldLen: CK_ULONG,
        pNewPin: CK_UTF8CHAR_PTR,
        ulNewLen: CK_ULONG,
    ) {
        initialized!();
        valid_session!(hSession);
        Err(ModuleError::TokenWriteProtected)
    }
);

cryptoki_fn!(
    unsafe fn C_OpenSession(
        slotID: CK_SLOT_ID,
        flags: CK_FLAGS,
        pApplication: CK_VOID_PTR,
        Notify: CK_NOTIFY,
        phSession: CK_SESSION_HANDLE_PTR,
    ) {
        initialized!();
        valid_slot!(slotID);
        not_null!(phSession, "C_OpenSession: phSession");
        if flags & CKF_SERIAL_SESSION == 0 {
            return Err(ModuleError::SessionParallelNotSupported);
        }
        let handle = sessions::create(flags)?;
        // phSession may be in a packed Oracle struct (misaligned) — use write_unaligned
        // to avoid Rust's debug-mode alignment panic in write_volatile/write.
        unsafe {
            core::ptr::write_unaligned(phSession, handle);
        }
        info!("C_OpenSession: slot={slotID:?} flags={flags:?} session handle written",);
        Ok(())
    }
);

cryptoki_fn!(
    fn C_CloseSession(hSession: CK_SESSION_HANDLE) {
        initialized!();
        info!("C_CloseSession: session: {:?}", hSession);
        if sessions::close(hSession)? {
            return Ok(());
        }
        Err(ModuleError::SessionHandleInvalid(hSession))
    }
);

cryptoki_fn!(
    fn C_CloseAllSessions(slotID: CK_SLOT_ID) {
        initialized!();
        valid_slot!(slotID);
        info!("C_CloseAllSessions: slot: {:?}", slotID);
        sessions::close_all()?;
        Ok(())
    }
);

cryptoki_fn!(
    unsafe fn C_GetSessionInfo(hSession: CK_SESSION_HANDLE, pInfo: CK_SESSION_INFO_PTR) {
        initialized!();
        valid_session!(hSession);
        not_null!(pInfo, "C_GetSessionInfo: pInfo");
        let flags = sessions::flags(hSession)?;
        let state = if flags & CKF_RW_SESSION == 0 {
            CKS_RO_USER_FUNCTIONS
        } else {
            CKS_RW_USER_FUNCTIONS
        };
        let info = CK_SESSION_INFO {
            slotID: SLOT_ID,
            state,
            flags,
            ulDeviceError: 0,
        };
        unsafe {
            *pInfo = info;
        }
        trace!(
            "C_GetSessionInfo: session: {:?}, slot: {:?}, state: {:?}, flags: {:?}",
            hSession, SLOT_ID, state, flags
        );
        Ok(())
    }
);

cryptoki_fn_not_supported!(
    C_GetOperationState,
    hSession: CK_SESSION_HANDLE,
    pOperationState: CK_BYTE_PTR,
    pulOperationStateLen: CK_ULONG_PTR
);

cryptoki_fn_not_supported!(
    C_SetOperationState,
    hSession: CK_SESSION_HANDLE,
    pOperationState: CK_BYTE_PTR,
    ulOperationStateLen: CK_ULONG,
    hEncryptionKey: CK_OBJECT_HANDLE,
    hAuthenticationKey: CK_OBJECT_HANDLE
);

cryptoki_fn!(
    unsafe fn C_Login(
        hSession: CK_SESSION_HANDLE,
        userType: CK_USER_TYPE,
        pPin: CK_UTF8CHAR_PTR,
        ulPinLen: CK_ULONG,
    ) {
        initialized!();
        valid_session!(hSession);
        validate_login_user_type(hSession, userType)?;
        login_with_pin(pPin, ulPinLen, "C_Login")?;
        Ok(())
    }
);

cryptoki_fn!(
    // PKCS#11 v3.1 §5.6 `C_LoginUser` — only reachable through the v3.0 `CK_FUNCTION_LIST_3_0`
    // interface (the legacy `CK_FUNCTION_LIST` stays frozen at version 2.4).
    //
    // This module exposes a single implicit backend identity per slot (unlike multi-user
    // tokens): `pUsername`/`ulUsernameLen` do not select among several identities, they are
    // only used here for diagnostics.
    unsafe fn C_LoginUser(
        hSession: CK_SESSION_HANDLE,
        userType: CK_USER_TYPE,
        pPin: CK_UTF8CHAR_PTR,
        ulPinLen: CK_ULONG,
        pUsername: CK_UTF8CHAR_PTR,
        ulUsernameLen: CK_ULONG,
    ) {
        initialized!();
        valid_session!(hSession);
        validate_login_user_type(hSession, userType)?;
        parse_utf8_argument(
            pUsername,
            ulUsernameLen,
            MAX_USERNAME_LEN,
            "C_LoginUser: pUsername",
        )?;
        login_with_pin(pPin, ulPinLen, "C_LoginUser")?;
        Ok(())
    }
);

const fn validate_login_user_type(
    session: CK_SESSION_HANDLE,
    user_type: CK_USER_TYPE,
) -> ModuleResult<()> {
    match user_type {
        // This module exposes a single implicit backend identity per slot: there is no
        // separate Security Officer role, so `CKU_SO` and `CKU_USER` are treated
        // identically (matches real-world clients such as `pkcs11-tool --login-type so`,
        // which is a standard, spec-defined user type and must not be rejected as invalid).
        CKU_USER | CKU_SO => Ok(()),
        CKU_CONTEXT_SPECIFIC => Err(ModuleError::OperationNotInitialized(session)),
        _ => Err(ModuleError::UserTypeInvalid),
    }
}

/// Defense-in-depth cap on `pUsername` argument lengths accepted by `C_LoginUser`: no
/// legitimate username is anywhere near this size, so a caller-supplied `ulUsernameLen` far
/// larger than this is refused before any allocation or `slice::from_raw_parts` call, rather
/// than trusting an arbitrarily large native `CK_ULONG` and exhausting process memory
/// (threat-model finding: FFI argument-length denial of service).
const MAX_USERNAME_LEN: usize = 4096;

/// Defense-in-depth cap on `pPin` argument lengths accepted by `C_Login`/`C_LoginUser`,
/// serving the same purpose as [`MAX_USERNAME_LEN`] but deliberately far larger.
///
/// When `pkcs11_use_pin_as_access_token = true` is set in `ckms.toml`, the "PIN" is not a PIN
/// at all: it carries a full OAuth2/OIDC bearer token. Signed JWTs carrying group, role or
/// `wids` claims routinely exceed 4 KiB — this is precisely why identity providers implement
/// group-overage indirection and why HTTP servers commonly allow 8 KiB headers — so reusing
/// the username cap here would reject those logins outright with `CKR_ARGUMENTS_BAD`. 64 KiB
/// keeps the single allocation trivially bounded while covering any realistic token.
const MAX_PIN_LEN: usize = 65_536;

fn parse_utf8_argument(
    ptr: CK_UTF8CHAR_PTR,
    len: CK_ULONG,
    max_len: usize,
    name: &str,
) -> ModuleResult<Option<Zeroizing<String>>> {
    if len == 0 {
        return Ok(None);
    }
    if ptr.is_null() {
        return Err(ModuleError::BadArguments(format!("{name} is null")));
    }
    let len = usize::try_from(len)?;
    if len > max_len {
        return Err(ModuleError::BadArguments(format!(
            "{name} length {len} exceeds the maximum of {max_len} bytes; refusing to \
             allocate (possible misbehaving or malicious caller)"
        )));
    }
    // SAFETY: PKCS#11 requires callers to provide `len` readable bytes when `ptr` is non-null.
    let bytes = unsafe { slice::from_raw_parts(ptr, len) };
    std::str::from_utf8(bytes)
        .map(|value| Some(Zeroizing::new(value.to_owned())))
        .map_err(|e| ModuleError::BadArguments(format!("{name} is not valid UTF-8: {e}")))
}

fn login_with_pin(pin: CK_UTF8CHAR_PTR, pin_len: CK_ULONG, function: &str) -> ModuleResult<()> {
    let token = parse_utf8_argument(pin, pin_len, MAX_PIN_LEN, &format!("{function}: pPin"))?;
    if use_pin_as_access_token() {
        invoke_login_fn(
            token
                .as_deref()
                .filter(|value| !value.is_empty())
                .ok_or(ModuleError::PinRequired)?,
        )?;
    }
    Ok(())
}

cryptoki_fn!(
    fn C_Logout(hSession: CK_SESSION_HANDLE) {
        initialized!();
        valid_session!(hSession);
        if use_pin_as_access_token() {
            clear_backend();
        }
        Ok(())
    }
);

cryptoki_fn!(
    unsafe fn C_CreateObject(
        hSession: CK_SESSION_HANDLE,
        pTemplate: CK_ATTRIBUTE_PTR,
        ulCount: CK_ULONG,
        phObject: CK_OBJECT_HANDLE_PTR,
    ) {
        initialized!();
        valid_session!(hSession);
        not_null!(pTemplate, "C_CreateObject: pTemplate");
        not_null!(phObject, "C_CreateObject: phObject");

        debug!(
            "C_CreateObject: session: {hSession:?}, pTemplate: {pTemplate:?}, ulCount: \
             {ulCount:?}, phObject: {phObject:?}"
        );
        let attributes = Attributes::try_from((pTemplate, ulCount))
            .context("C_CreateObject: attributes conversion failed")?;
        if attributes.get(AttributeType::UniqueId).is_some() {
            return Err(ModuleError::AttributeReadOnly);
        }

        sessions::session(hSession, |_session| -> ModuleResult<()> {
            unsafe {
                *phObject = Session::create_object(&attributes)?;
            };

            Ok(())
        })
    }
);

cryptoki_fn_not_supported!(
    C_CopyObject,
    hSession: CK_SESSION_HANDLE,
    hObject: CK_OBJECT_HANDLE,
    pTemplate: CK_ATTRIBUTE_PTR,
    ulCount: CK_ULONG,
    phNewObject: CK_OBJECT_HANDLE_PTR
);

cryptoki_fn!(
    unsafe fn C_DestroyObject(hSession: CK_SESSION_HANDLE, hObject: CK_OBJECT_HANDLE) {
        initialized!();
        valid_session!(hSession);

        debug!("C_DestroyObject: session: {hSession:?}, hObject: {hObject}");

        sessions::session(hSession, |_session| -> ModuleResult<()> {
            Session::destroy_object(hObject)?;
            Ok(())
        })
    }
);

cryptoki_fn_not_supported!(
    C_GetObjectSize,
    hSession: CK_SESSION_HANDLE,
    hObject: CK_OBJECT_HANDLE,
    pulSize: CK_ULONG_PTR
);

cryptoki_fn!(
    unsafe fn C_GetAttributeValue(
        hSession: CK_SESSION_HANDLE,
        hObject: CK_OBJECT_HANDLE,
        pTemplate: CK_ATTRIBUTE_PTR,
        ulCount: CK_ULONG,
    ) {
        trace!(
            "C_GetAttributeValue: session: {:?}, object: {:?}",
            hSession, hObject
        );
        initialized!();
        valid_session!(hSession);
        not_null!(pTemplate, "C_GetAttributeValue: pTemplate");

        sessions::session(hSession, |_session| -> ModuleResult<()> {
            let find_ctx = OBJECTS_STORE.read()?;
            let Some(object) = find_ctx.get_using_handle(hObject) else {
                return Err(ModuleError::ObjectHandleInvalid(hObject));
            };
            let template = if ulCount > 0 {
                if pTemplate.is_null() {
                    return Err(ModuleError::BadArguments(
                        "C_GetAttributeValue: pTemplate is null".to_owned(),
                    ));
                }
                unsafe { slice::from_raw_parts_mut(pTemplate, usize::try_from(ulCount)?) }
            } else {
                &mut []
            };
            // PKCS#11 §5.7: process every attribute, then report CKR_BUFFER_TOO_SMALL if
            // any caller buffer was too small (its ulValueLen is set to
            // CK_UNAVAILABLE_INFORMATION and nothing is written to it). A sensitive
            // attribute (`CKA_VALUE` of a sensitive/non-extractable key) is handled the same
            // way, but reports CKR_ATTRIBUTE_SENSITIVE, which takes precedence.
            let mut buffer_too_small = false;
            let mut attribute_sensitive = false;
            for attribute in template.iter_mut() {
                let type_: AttributeType = attribute.type_.try_into().map_err(|e| {
                    let attribute_type = attribute.type_;
                    error!(
                        "C_GetAttributeValue: error: {e}, session: {:?}, object: {:?}, type: {:?}",
                        hSession,
                        object.remote_id(),
                        attribute_type
                    );
                    ModuleError::AttributeTypeInvalid(attribute.type_)
                })?;
                info!(
                    "C_GetAttributeValue: session: {:?}, object: {:?} [handle: {}], type: {:?}",
                    hSession,
                    object.remote_id(),
                    hObject,
                    type_.to_string(),
                );
                let attribute_value = match object.attribute(type_) {
                    Err(ModuleError::AttributeSensitive) => {
                        attribute.ulValueLen = CK_UNAVAILABLE_INFORMATION;
                        attribute_sensitive = true;
                        continue;
                    }
                    other => other?,
                };
                if let Some(value) = attribute_value {
                    let value = value.as_raw_value();
                    if attribute.pValue.is_null() {
                        // Size query: report the required length only.
                        attribute.ulValueLen = CK_ULONG::try_from(value.len())?;
                        continue;
                    }
                    // Compare against the caller's buffer size *before* overwriting
                    // ulValueLen, otherwise the check is vacuous and we overflow pValue.
                    if (usize::try_from(attribute.ulValueLen)?) < value.len() {
                        attribute.ulValueLen = CK_UNAVAILABLE_INFORMATION;
                        buffer_too_small = true;
                        continue;
                    }
                    // SAFETY: pValue is non-null and the caller declared (via ulValueLen)
                    // a buffer of at least value.len() bytes.
                    unsafe {
                        slice::from_raw_parts_mut(attribute.pValue.cast::<u8>(), value.len())
                    }
                    .copy_from_slice(&value);
                    attribute.ulValueLen = CK_ULONG::try_from(value.len())?;
                } else {
                    attribute.ulValueLen = CK_UNAVAILABLE_INFORMATION;
                }
            }
            if attribute_sensitive {
                return Err(ModuleError::AttributeSensitive);
            }
            if buffer_too_small {
                return Err(ModuleError::BufferTooSmall);
            }
            Ok(())
        })
    }
);

cryptoki_fn!(
    unsafe fn C_SetAttributeValue(
        hSession: CK_SESSION_HANDLE,
        hObject: CK_OBJECT_HANDLE,
        pTemplate: CK_ATTRIBUTE_PTR,
        ulCount: CK_ULONG,
    ) {
        initialized!();
        valid_session!(hSession);
        if ulCount > 0 {
            not_null!(pTemplate, "C_SetAttributeValue: pTemplate");
            // SAFETY: PKCS#11 requires `pTemplate` to contain `ulCount` readable entries.
            let template = unsafe { slice::from_raw_parts(pTemplate, usize::try_from(ulCount)?) };
            if template
                .iter()
                .any(|attribute| attribute.type_ == CKA_UNIQUE_ID)
            {
                return Err(ModuleError::AttributeReadOnly);
            }
        }
        let _ = hObject;
        Err(ModuleError::FunctionNotSupported)
    }
);

cryptoki_fn!(
    unsafe fn C_FindObjectsInit(
        hSession: CK_SESSION_HANDLE,
        pTemplate: CK_ATTRIBUTE_PTR,
        ulCount: CK_ULONG,
    ) {
        initialized!();
        valid_session!(hSession);

        let attributes = Attributes::try_from((pTemplate, ulCount))
            .context("C_FindObjectsInit: attributes conversion failed")?;
        sessions::session(hSession, |session| -> ModuleResult<()> {
            info!(
                "C_FindObjectsInit: session: {hSession:?}, load Objects Store context for \
                 attributes: {attributes:?}"
            );
            session.load_find_context(&attributes)
        })
    }
);

cryptoki_fn!(
    unsafe fn C_FindObjects(
        hSession: CK_SESSION_HANDLE,
        phObject: CK_OBJECT_HANDLE_PTR,
        ulMaxObjectCount: CK_ULONG,
        pulObjectCount: CK_ULONG_PTR,
    ) {
        initialized!();
        valid_session!(hSession);
        not_null!(phObject, "C_FindObjects: phObject");
        not_null!(pulObjectCount, "C_FindObjects: pulObjectCount");
        sessions::session(hSession, |session| -> ModuleResult<()> {
            trace!(
                "C_FindObjects: session: {:?}, objects available: {:?}",
                hSession, session.find_objects_ctx
            );
            if session.find_objects_ctx.is_empty() {
                info!(
                    "C_FindObjects: session: {:?}, no more objects to return",
                    hSession
                );
                // pulObjectCount may be in a packed Oracle struct — use write_unaligned.
                unsafe {
                    core::ptr::write_unaligned(pulObjectCount, 0);
                }
                return Ok(());
            }
            let max_objects = cmp::min(
                session.find_objects_ctx.len(),
                usize::try_from(ulMaxObjectCount)?,
            );
            let handles = session
                .find_objects_ctx
                .drain(0..max_objects)
                .collect::<Vec<_>>();
            info!(
                "C_FindObjects: session: {:?}, returning {} object with handles {:?}",
                hSession,
                handles.len(),
                handles
            );
            // phObject / pulObjectCount may be in packed Oracle structs — use write_unaligned.
            for (i, &handle) in handles.iter().enumerate() {
                unsafe {
                    core::ptr::write_unaligned(phObject.add(i), handle);
                }
            }
            let object_count = CK_ULONG::try_from(max_objects)?;
            unsafe {
                core::ptr::write_unaligned(pulObjectCount, object_count);
            }
            Ok(())
        })
    }
);

cryptoki_fn!(
    fn C_FindObjectsFinal(hSession: CK_SESSION_HANDLE) {
        initialized!();
        valid_session!(hSession);
        Ok(())
    }
);

cryptoki_fn!(
    unsafe fn C_EncryptInit(
        hSession: CK_SESSION_HANDLE,
        pMechanism: CK_MECHANISM_PTR,
        hKey: CK_OBJECT_HANDLE,
    ) {
        initialized!();
        valid_session!(hSession);
        not_null!(pMechanism, "C_EncryptInit: pMechanism");
        sessions::session(hSession, |session| -> ModuleResult<()> {
            let parsed_mechanism = unsafe { pMechanism.read() };
            let mechanism = unsafe { parse_mechanism(parsed_mechanism) }?;
            let find_ctx = OBJECTS_STORE.read()?;
            let object = find_ctx.get_using_handle(hKey);
            debug!(
                "C_EncryptInit: session: {hSession:?}, hKey: {hKey:?}, mechanism: {mechanism:?}, \
                 object: {object:?}",
            );
            let (remote_object_id, algorithm, (iv, aad)) =
                crypto_init_target(object.as_deref(), false, mechanism, hKey)?;
            session.encrypt_ctx = Some(EncryptContext {
                remote_object_id,
                algorithm,
                iv,
                aad,
            });
            Ok(())
        })
    }
);

cryptoki_fn!(
    unsafe fn C_Encrypt(
        hSession: CK_SESSION_HANDLE,
        pData: CK_BYTE_PTR,
        ulDataLen: CK_ULONG,
        pEncryptedData: CK_BYTE_PTR,
        pulEncryptedDataLen: CK_ULONG_PTR,
    ) {
        initialized!();
        valid_session!(hSession);
        debug!(
            "C_Encrypt: pData: {pData:?}, ulDataLen: {ulDataLen:?}, pEncryptedData: \
             {pEncryptedData:?}, pulEncryptedDataLen: {pulEncryptedDataLen:?}"
        );
        if ulDataLen == 0 {
            return Err(ModuleError::BadArguments(
                "C_Encrypt: ulDataLen is 0".to_owned(),
            ));
        }
        not_null!(pData, "C_Encrypt: pData");
        not_null!(pulEncryptedDataLen, "C_Encrypt: pulEncryptedDataLen");
        sessions::session(hSession, |session| -> ModuleResult<()> {
            let cleartext_data =
                unsafe { slice::from_raw_parts(pData, usize::try_from(ulDataLen)?) };
            unsafe {
                debug!(
                    "C_Encrypt: session: {:?}, plain_data_len: {:?}, ciphertext_len: {:?}",
                    hSession,
                    cleartext_data.len(),
                    usize::try_from(*pulEncryptedDataLen)?,
                );
                session.encrypt(cleartext_data.to_vec(), pEncryptedData, pulEncryptedDataLen)
            }?;
            Ok(())
        })
    }
);

cryptoki_fn_not_supported!(
    C_EncryptUpdate,
    hSession: CK_SESSION_HANDLE,
    pPart: CK_BYTE_PTR,
    ulPartLen: CK_ULONG,
    pEncryptedPart: CK_BYTE_PTR,
    pulEncryptedPartLen: CK_ULONG_PTR
);

cryptoki_fn_not_supported!(
    C_EncryptFinal,
    hSession: CK_SESSION_HANDLE,
    pLastEncryptedPart: CK_BYTE_PTR,
    pulLastEncryptedPartLen: CK_ULONG_PTR
);

cryptoki_fn!(
    unsafe fn C_DecryptInit(
        hSession: CK_SESSION_HANDLE,
        pMechanism: CK_MECHANISM_PTR,
        hKey: CK_OBJECT_HANDLE,
    ) {
        initialized!();
        valid_session!(hSession);
        not_null!(pMechanism, "C_DecryptInit: pMechanism");
        sessions::session(hSession, |session| -> ModuleResult<()> {
            let parsed_mechanism = unsafe { pMechanism.read() };
            let mechanism = unsafe { parse_mechanism(parsed_mechanism) }?;
            let find_ctx = OBJECTS_STORE.read()?;
            let object = find_ctx.get_using_handle(hKey);
            debug!(
                "C_DecryptInit: session: {hSession:?}, hKey: {hKey:?}, mechanism: {mechanism:?}, \
                 object: {object:?}",
            );
            let (remote_object_id, algorithm, (iv, aad)) =
                crypto_init_target(object.as_deref(), true, mechanism, hKey)?;
            session.decrypt_ctx = Some(DecryptContext {
                remote_object_id,
                algorithm,
                iv,
                aad,
            });
            Ok(())
        })
    }
);

cryptoki_fn!(
    unsafe fn C_Decrypt(
        hSession: CK_SESSION_HANDLE,
        pEncryptedData: CK_BYTE_PTR,
        ulEncryptedDataLen: CK_ULONG,
        pData: CK_BYTE_PTR,
        pulDataLen: CK_ULONG_PTR,
    ) {
        initialized!();
        valid_session!(hSession);
        debug!(
            "C_Decrypt: pEncryptedData: {pEncryptedData:?}, ulEncryptedDataLen: \
             {ulEncryptedDataLen:?}, pData: {pData:?}, pulDataLen: {pulDataLen:?}"
        );

        if ulEncryptedDataLen == 0 {
            return Err(ModuleError::BadArguments(
                "C_Decrypt: ulEncryptedDataLen is 0".to_owned(),
            ));
        }
        not_null!(pEncryptedData, "C_Decrypt: pEncryptedData");
        not_null!(pulDataLen, "C_Decrypt: pulDataLen");
        sessions::session(hSession, |session| -> ModuleResult<()> {
            let encrypted_data = unsafe {
                slice::from_raw_parts(pEncryptedData, usize::try_from(ulEncryptedDataLen)?)
            };
            unsafe {
                debug!(
                    "C_Decrypt: session: {:?}, encrypted_data_len: {:?}, cleartext_len: {:?}",
                    hSession,
                    encrypted_data.len(),
                    usize::try_from(*pulDataLen)?,
                );
                session.decrypt(encrypted_data.to_vec(), pData, pulDataLen)
            }?;
            Ok(())
        })
    }
);

cryptoki_fn!(
    unsafe fn C_DecryptUpdate(
        hSession: CK_SESSION_HANDLE,
        pEncryptedPart: CK_BYTE_PTR,
        ulEncryptedPartLen: CK_ULONG,
        pPart: CK_BYTE_PTR,
        pulPartLen: CK_ULONG_PTR,
    ) {
        initialized!();
        valid_session!(hSession);
        if ulEncryptedPartLen == 0 {
            return Err(ModuleError::BadArguments(
                "C_DecryptUpdate: ulEncryptedPartLen is 0".to_owned(),
            ));
        }
        not_null!(pEncryptedPart, "C_DecryptUpdate: pEncryptedPart");
        not_null!(pPart, "C_DecryptUpdate: pPart");
        not_null!(pulPartLen, "C_DecryptUpdate: pulPartLen");
        Err(ModuleError::FunctionNotSupported)
    }
);

cryptoki_fn!(
    unsafe fn C_DecryptFinal(
        hSession: CK_SESSION_HANDLE,
        pLastPart: CK_BYTE_PTR,
        pulLastPartLen: CK_ULONG_PTR,
    ) {
        initialized!();
        valid_session!(hSession);
        not_null!(pLastPart, "C_DecryptFinal: pLastPart");
        not_null!(pulLastPartLen, "C_DecryptFinal: pulLastPartLen");
        Err(ModuleError::FunctionNotSupported)
    }
);

cryptoki_fn_not_supported!(
    C_DigestInit,
    hSession: CK_SESSION_HANDLE,
    pMechanism: CK_MECHANISM_PTR
);

cryptoki_fn_not_supported!(
    C_Digest,
    hSession: CK_SESSION_HANDLE,
    pData: CK_BYTE_PTR,
    ulDataLen: CK_ULONG,
    pDigest: CK_BYTE_PTR,
    pulDigestLen: CK_ULONG_PTR
);

cryptoki_fn_not_supported!(
    C_DigestUpdate,
    hSession: CK_SESSION_HANDLE,
    pPart: CK_BYTE_PTR,
    ulPartLen: CK_ULONG
);

cryptoki_fn_not_supported!(
    C_DigestKey,
    hSession: CK_SESSION_HANDLE,
    hKey: CK_OBJECT_HANDLE
);

cryptoki_fn_not_supported!(
    C_DigestFinal,
    hSession: CK_SESSION_HANDLE,
    pDigest: CK_BYTE_PTR,
    pulDigestLen: CK_ULONG_PTR
);

cryptoki_fn!(
    unsafe fn C_SignInit(
        hSession: CK_SESSION_HANDLE,
        pMechanism: CK_MECHANISM_PTR,
        hKey: CK_OBJECT_HANDLE,
    ) {
        initialized!();
        valid_session!(hSession);
        not_null!(pMechanism, "C_SignInit: pMechanism");
        sessions::session(hSession, |session| -> ModuleResult<()> {
            if session.sign_ctx.is_some() || session.mac_sign_ctx.is_some() {
                return Err(ModuleError::OperationActive);
            }
            let find_ctx = OBJECTS_STORE.read()?;
            // .map_err(|_| ModuleError::OperationNotInitialized(hSession))?;
            let object = find_ctx.get_using_handle(hKey);
            match object.as_deref() {
                Some(Object::PrivateKey(private_key)) => {
                    // SAFETY: `pMechanism` is non-null (checked above) and points to a
                    // caller-owned `CK_MECHANISM`; `parse_mechanism` validates
                    // `pParameter`/`ulParameterLen`.
                    let mechanism = unsafe { parse_mechanism(pMechanism.read()) }?;
                    session.sign_ctx = Some(SignContext {
                        algorithm: mechanism.try_into()?,
                        private_key: private_key.clone(),
                        operation: SignOperation::Classic,
                        payload: None,
                        pending_signature: None,
                    });
                }
                Some(Object::SymmetricKey(key)) => {
                    // SAFETY: `pMechanism` is non-null (checked above) and points to a
                    // caller-owned `CK_MECHANISM`; `parse_mechanism` validates
                    // `pParameter`/`ulParameterLen`.
                    let mechanism = unsafe { parse_mechanism(pMechanism.read()) }?;
                    session.mac_sign_ctx = Some(MacContext {
                        remote_object_id: key.remote_id().to_owned(),
                        algorithm: mechanism.try_into()?,
                        payload: None,
                    });
                }
                _ => return Err(ModuleError::KeyHandleInvalid(hKey)),
            }
            Ok(())
        })
    }
);

cryptoki_fn!(
    unsafe fn C_Sign(
        hSession: CK_SESSION_HANDLE,
        pData: CK_BYTE_PTR,
        ulDataLen: CK_ULONG,
        pSignature: CK_BYTE_PTR,
        pulSignatureLen: CK_ULONG_PTR,
    ) {
        crate::profiling::sign_scope(|| -> ModuleResult<()> {
            initialized!();
            valid_session!(hSession);
            not_null!(pulSignatureLen, "C_Sign: pulSignatureLen");
            sessions::session(hSession, |session| -> ModuleResult<()> {
                // SAFETY: the PKCS#11 caller guarantees `ulDataLen` readable bytes at `pData`.
                let data = unsafe { input_bytes(pData, ulDataLen, "C_Sign: pData") }?;
                // SAFETY: `pulSignatureLen` is non-null (checked above) and `session.sign` only
                // writes to `pSignature` after checking `*pulSignatureLen` capacity.
                unsafe { session.sign(Some(data), pSignature, pulSignatureLen) }?;
                Ok(())
            })
        })
    }
);

cryptoki_fn!(
    unsafe fn C_SignUpdate(hSession: CK_SESSION_HANDLE, pPart: CK_BYTE_PTR, ulPartLen: CK_ULONG) {
        initialized!();
        valid_session!(hSession);
        sessions::session(hSession, |session| -> ModuleResult<()> {
            // SAFETY: the caller guarantees `ulPartLen` readable bytes at `pPart` for the
            // duration of the call.
            let part = unsafe { input_bytes(pPart, ulPartLen, "C_SignUpdate: pPart") }?;
            if let Some(mac_ctx) = session.mac_sign_ctx.as_mut() {
                mac_ctx
                    .payload
                    .get_or_insert(vec![])
                    .extend_from_slice(part);
                return Ok(());
            }
            let Some(sign_ctx) = session.sign_ctx.as_mut() else {
                return Err(ModuleError::OperationNotInitialized(hSession));
            };
            if sign_ctx.operation != SignOperation::Classic {
                return Err(ModuleError::OperationNotInitialized(hSession));
            }
            sign_ctx
                .payload
                .get_or_insert(vec![])
                .extend_from_slice(part);
            Ok(())
        })
    }
);

cryptoki_fn!(
    unsafe fn C_SignFinal(
        hSession: CK_SESSION_HANDLE,
        pSignature: CK_BYTE_PTR,
        pulSignatureLen: CK_ULONG_PTR,
    ) {
        initialized!();
        valid_session!(hSession);
        // `pSignature` MAY be NULL: per the PKCS#11 spec, callers first invoke
        // C_SignFinal with a NULL `pSignature` to query the required buffer
        // length via `pulSignatureLen`, then call again with an allocated
        // buffer (the standard two-call convention `pkcs11-tool` uses for
        // multi-part signing). Only `pulSignatureLen` is required.
        not_null!(pulSignatureLen, "C_SignFinal: pulSignatureLen");
        sessions::session(hSession, |session| -> ModuleResult<()> {
            unsafe { session.sign(None, pSignature, pulSignatureLen) }?;
            Ok(())
        })
    }
);

cryptoki_fn_not_supported!(
    C_SignRecoverInit,
    hSession: CK_SESSION_HANDLE,
    pMechanism: CK_MECHANISM_PTR,
    hKey: CK_OBJECT_HANDLE
);

cryptoki_fn_not_supported!(
    C_SignRecover,
    hSession: CK_SESSION_HANDLE,
    pData: CK_BYTE_PTR,
    ulDataLen: CK_ULONG,
    pSignature: CK_BYTE_PTR,
    pulSignatureLen: CK_ULONG_PTR
);

cryptoki_fn!(
    unsafe fn C_VerifyInit(
        hSession: CK_SESSION_HANDLE,
        pMechanism: CK_MECHANISM_PTR,
        hKey: CK_OBJECT_HANDLE,
    ) {
        initialized!();
        valid_session!(hSession);
        not_null!(pMechanism, "C_VerifyInit: pMechanism");
        sessions::session(hSession, |session| -> ModuleResult<()> {
            let find_ctx = OBJECTS_STORE.read()?;
            let object = find_ctx.get_using_handle(hKey);
            match object.as_deref() {
                Some(Object::PublicKey(public_key)) => {
                    // SAFETY: `pMechanism` is non-null (checked above) and points to a
                    // caller-owned `CK_MECHANISM`; `parse_mechanism` validates
                    // `pParameter`/`ulParameterLen`.
                    let mechanism = unsafe { parse_mechanism(pMechanism.read()) }?;
                    session.mac_verify_ctx = None;
                    session.verify_ctx = Some(VerifyContext {
                        algorithm: mechanism.try_into()?,
                        public_key: public_key.clone(),
                        payload: None,
                    });
                }
                Some(Object::SymmetricKey(key)) => {
                    // SAFETY: as above.
                    let mechanism = unsafe { parse_mechanism(pMechanism.read()) }?;
                    session.verify_ctx = None;
                    session.mac_verify_ctx = Some(MacContext {
                        remote_object_id: key.remote_id().to_owned(),
                        algorithm: mechanism.try_into()?,
                        payload: None,
                    });
                }
                _ => return Err(ModuleError::KeyHandleInvalid(hKey)),
            }
            Ok(())
        })
    }
);

cryptoki_fn!(
    unsafe fn C_Verify(
        hSession: CK_SESSION_HANDLE,
        pData: CK_BYTE_PTR,
        ulDataLen: CK_ULONG,
        pSignature: CK_BYTE_PTR,
        ulSignatureLen: CK_ULONG,
    ) {
        initialized!();
        valid_session!(hSession);
        not_null!(pSignature, "C_Verify: pSignature");
        sessions::session(hSession, |session| -> ModuleResult<()> {
            // SAFETY: the caller guarantees `ulDataLen` readable bytes at `pData` for the
            // duration of the call.
            let data = unsafe { input_bytes(pData, ulDataLen, "C_Verify: pData") }?;
            // SAFETY: `pSignature` is non-null (checked above) and the caller guarantees
            // `ulSignatureLen` readable bytes for the duration of the call.
            let signature =
                unsafe { slice::from_raw_parts(pSignature, usize::try_from(ulSignatureLen)?) };
            session.verify(Some(data), signature)
        })
    }
);

cryptoki_fn!(
    unsafe fn C_VerifyUpdate(hSession: CK_SESSION_HANDLE, pPart: CK_BYTE_PTR, ulPartLen: CK_ULONG) {
        initialized!();
        valid_session!(hSession);
        sessions::session(hSession, |session| -> ModuleResult<()> {
            // SAFETY: the caller guarantees `ulPartLen` readable bytes at `pPart` for the
            // duration of the call.
            let part = unsafe { input_bytes(pPart, ulPartLen, "C_VerifyUpdate: pPart") }?;
            let payload = if let Some(mac_ctx) = session.mac_verify_ctx.as_mut() {
                &mut mac_ctx.payload
            } else if let Some(verify_ctx) = session.verify_ctx.as_mut() {
                &mut verify_ctx.payload
            } else {
                return Err(ModuleError::OperationNotInitialized(hSession));
            };
            payload.get_or_insert(vec![]).extend_from_slice(part);
            Ok(())
        })
    }
);

cryptoki_fn!(
    unsafe fn C_VerifyFinal(
        hSession: CK_SESSION_HANDLE,
        pSignature: CK_BYTE_PTR,
        ulSignatureLen: CK_ULONG,
    ) {
        initialized!();
        valid_session!(hSession);
        not_null!(pSignature, "C_VerifyFinal: pSignature");
        sessions::session(hSession, |session| -> ModuleResult<()> {
            // SAFETY: `pSignature` is non-null (checked above) and the caller guarantees
            // `ulSignatureLen` readable bytes for the duration of the call.
            let signature =
                unsafe { slice::from_raw_parts(pSignature, usize::try_from(ulSignatureLen)?) };
            session.verify(None, signature)
        })
    }
);

cryptoki_fn_not_supported!(
    C_VerifyRecoverInit,
    hSession: CK_SESSION_HANDLE,
    pMechanism: CK_MECHANISM_PTR,
    hKey: CK_OBJECT_HANDLE
);

cryptoki_fn_not_supported!(
    C_VerifyRecover,
    hSession: CK_SESSION_HANDLE,
    pSignature: CK_BYTE_PTR,
    ulSignatureLen: CK_ULONG,
    pData: CK_BYTE_PTR,
    pulDataLen: CK_ULONG_PTR
);

cryptoki_fn_not_supported!(
    C_DigestEncryptUpdate,
    hSession: CK_SESSION_HANDLE,
    pPart: CK_BYTE_PTR,
    ulPartLen: CK_ULONG,
    pEncryptedPart: CK_BYTE_PTR,
    pulEncryptedPartLen: CK_ULONG_PTR
);

cryptoki_fn_not_supported!(
    C_DecryptDigestUpdate,
    hSession: CK_SESSION_HANDLE,
    pEncryptedPart: CK_BYTE_PTR,
    ulEncryptedPartLen: CK_ULONG,
    pPart: CK_BYTE_PTR,
    pulPartLen: CK_ULONG_PTR
);

cryptoki_fn_not_supported!(
    C_SignEncryptUpdate,
    hSession: CK_SESSION_HANDLE,
    pPart: CK_BYTE_PTR,
    ulPartLen: CK_ULONG,
    pEncryptedPart: CK_BYTE_PTR,
    pulEncryptedPartLen: CK_ULONG_PTR
);

cryptoki_fn_not_supported!(
    C_DecryptVerifyUpdate,
    hSession: CK_SESSION_HANDLE,
    pEncryptedPart: CK_BYTE_PTR,
    ulEncryptedPartLen: CK_ULONG,
    pPart: CK_BYTE_PTR,
    pulPartLen: CK_ULONG_PTR
);

cryptoki_fn!(
    unsafe fn C_GenerateKey(
        hSession: CK_SESSION_HANDLE,
        pMechanism: CK_MECHANISM_PTR,
        pTemplate: CK_ATTRIBUTE_PTR,
        ulCount: CK_ULONG,
        phKey: CK_OBJECT_HANDLE_PTR,
    ) {
        initialized!();
        valid_session!(hSession);
        not_null!(pMechanism, "C_GenerateKey: pMechanism");
        not_null!(pTemplate, "C_GenerateKey: pTemplate");
        not_null!(phKey, "C_GenerateKey: phKey");

        debug!(
            "C_GenerateKey: session: {hSession:?}, pMechanism: {pMechanism:?}, pTemplate: \
             {pTemplate:?}, ulCount: {ulCount:?}, phKey: {phKey:?}"
        );
        let attributes = Attributes::try_from((pTemplate, ulCount))
            .context("C_GenerateKey: attributes conversion failed")?;

        sessions::session(hSession, |_session| -> ModuleResult<()> {
            let mechanism = unsafe { parse_mechanism(pMechanism.read()) }?;

            let key_handle = Session::generate_key(mechanism, &attributes)?;
            // phKey may be in a packed Oracle struct — use write_unaligned.
            unsafe {
                core::ptr::write_unaligned(phKey, key_handle);
            }

            Ok(())
        })
    }
);

cryptoki_fn_not_supported!(
    C_GenerateKeyPair,
    hSession: CK_SESSION_HANDLE,
    pMechanism: CK_MECHANISM_PTR,
    pPublicKeyTemplate: CK_ATTRIBUTE_PTR,
    ulPublicKeyAttributeCount: CK_ULONG,
    pPrivateKeyTemplate: CK_ATTRIBUTE_PTR,
    ulPrivateKeyAttributeCount: CK_ULONG,
    phPublicKey: CK_OBJECT_HANDLE_PTR,
    phPrivateKey: CK_OBJECT_HANDLE_PTR
);

cryptoki_fn_not_supported!(
    C_WrapKey,
    hSession: CK_SESSION_HANDLE,
    pMechanism: CK_MECHANISM_PTR,
    hWrappingKey: CK_OBJECT_HANDLE,
    hKey: CK_OBJECT_HANDLE,
    pWrappedKey: CK_BYTE_PTR,
    pulWrappedKeyLen: CK_ULONG_PTR
);

cryptoki_fn_not_supported!(
    C_UnwrapKey,
    hSession: CK_SESSION_HANDLE,
    pMechanism: CK_MECHANISM_PTR,
    hUnwrappingKey: CK_OBJECT_HANDLE,
    pWrappedKey: CK_BYTE_PTR,
    ulWrappedKeyLen: CK_ULONG,
    pTemplate: CK_ATTRIBUTE_PTR,
    ulAttributeCount: CK_ULONG,
    phKey: CK_OBJECT_HANDLE_PTR
);

cryptoki_fn_not_supported!(
    C_DeriveKey,
    hSession: CK_SESSION_HANDLE,
    pMechanism: CK_MECHANISM_PTR,
    hBaseKey: CK_OBJECT_HANDLE,
    pTemplate: CK_ATTRIBUTE_PTR,
    ulAttributeCount: CK_ULONG,
    phKey: CK_OBJECT_HANDLE_PTR
);

cryptoki_fn!(
    fn C_SeedRandom(hSession: CK_SESSION_HANDLE, pSeed: CK_BYTE_PTR, ulSeedLen: CK_ULONG) {
        initialized!();
        valid_session!(hSession);
        not_null!(pSeed, "C_SeedRandom: pSeed");
        Err(ModuleError::RandomNoRng)
    }
);

cryptoki_fn!(
    unsafe fn C_GenerateRandom(
        hSession: CK_SESSION_HANDLE,
        pRandomData: CK_BYTE_PTR,
        ulRandomLen: CK_ULONG,
    ) {
        initialized!();
        valid_session!(hSession);
        not_null!(pRandomData, "C_GenerateRandom: pRandomData");
        let len = usize::try_from(ulRandomLen)?;
        // SAFETY: `pRandomData` is non-null (checked above) and, per the PKCS#11 contract,
        // points to a caller-owned buffer of `ulRandomLen` bytes.
        let out = unsafe { slice::from_raw_parts_mut(pRandomData, len) };
        backend()?.generate_random(out)?;
        trace!("Generated {len} random bytes");
        Ok(())
    }
);

cryptoki_fn!(
    fn C_GetFunctionStatus(hSession: CK_SESSION_HANDLE) {
        initialized!();
        valid_session!(hSession);
        Err(ModuleError::FunctionNotParallel)
    }
);

cryptoki_fn!(
    fn C_CancelFunction(hSession: CK_SESSION_HANDLE) {
        initialized!();
        valid_session!(hSession);
        Err(ModuleError::FunctionNotParallel)
    }
);

cryptoki_fn_not_supported!(
    C_WaitForSlotEvent,
    flags: CK_FLAGS,
    pSlot: CK_SLOT_ID_PTR,
    pReserved: CK_VOID_PTR
);
// PKCS#11 v3.0 message AES-GCM keeps nonce generation at the KMS/HSM boundary.
// Its one-shot Encrypt/Decrypt lifecycle mirrors the implemented message-sign API;
// multipart Begin/Next remains unsupported for every message operation family.

cryptoki_fn_not_supported!(C_SessionCancel, hSession: CK_SESSION_HANDLE, flags: CK_FLAGS);

cryptoki_fn!(
    unsafe fn C_MessageEncryptInit(
        hSession: CK_SESSION_HANDLE,
        pMechanism: CK_MECHANISM_PTR,
        hKey: CK_OBJECT_HANDLE,
    ) {
        initialized!();
        valid_session!(hSession);
        not_null!(pMechanism, "C_MessageEncryptInit: pMechanism");
        // SAFETY: `pMechanism` is non-null and points to a caller-owned CK_MECHANISM.
        let mechanism = unsafe { pMechanism.read() };
        if mechanism.mechanism != CKM_AES_GCM
            || !mechanism.pParameter.is_null()
            || mechanism.ulParameterLen != 0
        {
            return Err(ModuleError::MechanismInvalid(mechanism.mechanism));
        }
        sessions::session(hSession, |session| -> ModuleResult<()> {
            if session.encrypt_ctx.is_some() {
                return Err(ModuleError::OperationActive);
            }
            let objects = OBJECTS_STORE.read()?;
            let object = objects.get_using_handle(hKey);
            let Some(Object::SymmetricKey(key)) = object.as_deref() else {
                return Err(ModuleError::KeyHandleInvalid(hKey));
            };
            session.encrypt_ctx = Some(EncryptContext {
                remote_object_id: key.remote_id().to_owned(),
                algorithm: EncryptionAlgorithm::AesGcm,
                iv: None,
                aad: None,
            });
            session.message_encrypt_active = true;
            Ok(())
        })
    }
);

cryptoki_fn!(
    unsafe fn C_EncryptMessage(
        hSession: CK_SESSION_HANDLE,
        pParameter: CK_VOID_PTR,
        ulParameterLen: CK_ULONG,
        pAssociatedData: CK_BYTE_PTR,
        ulAssociatedDataLen: CK_ULONG,
        pPlaintext: CK_BYTE_PTR,
        ulPlaintextLen: CK_ULONG,
        pCiphertext: CK_BYTE_PTR,
        pulCiphertextLen: CK_ULONG_PTR,
    ) {
        initialized!();
        valid_session!(hSession);
        not_null!(pParameter, "C_EncryptMessage: pParameter");
        not_null!(pPlaintext, "C_EncryptMessage: pPlaintext");
        not_null!(pulCiphertextLen, "C_EncryptMessage: pulCiphertextLen");
        if usize::try_from(ulParameterLen)? != size_of::<CK_GCM_MESSAGE_PARAMS>() {
            return Err(ModuleError::BadArguments(
                "C_EncryptMessage: invalid CK_GCM_MESSAGE_PARAMS length".to_owned(),
            ));
        }
        // SAFETY: `pParameter` is non-null and its size was checked against the packed C layout.
        let params = unsafe { pParameter.cast::<CK_GCM_MESSAGE_PARAMS>().read_unaligned() };
        if params.ivGenerator != CKG_GENERATE_RANDOM
            || params.ulIvFixedBits != 0
            || params.ulIvLen != 12
            || params.ulTagBits != 128
        {
            return Err(ModuleError::BadArguments(
                "C_EncryptMessage requires a 96-bit KMS-generated IV and 128-bit tag".to_owned(),
            ));
        }
        not_null!(params.pIv, "C_EncryptMessage: CK_GCM_MESSAGE_PARAMS.pIv");
        not_null!(params.pTag, "C_EncryptMessage: CK_GCM_MESSAGE_PARAMS.pTag");
        if ulAssociatedDataLen != 0 {
            not_null!(pAssociatedData, "C_EncryptMessage: pAssociatedData");
        }
        let plaintext_len = usize::try_from(ulPlaintextLen)?;
        // SAFETY: `pulCiphertextLen` is non-null and belongs to the caller for this invocation.
        let output_capacity = unsafe { usize::try_from(*pulCiphertextLen)? };
        if pCiphertext.is_null() {
            // SAFETY: this is the validated output-length pointer used for a size query.
            unsafe { *pulCiphertextLen = ulPlaintextLen };
            return Ok(());
        }
        if output_capacity < plaintext_len {
            // SAFETY: this is the validated output-length pointer used to report required capacity.
            unsafe { *pulCiphertextLen = ulPlaintextLen };
            return Err(ModuleError::BufferTooSmall);
        }
        let associated_data = if ulAssociatedDataLen == 0 {
            Vec::new()
        } else {
            let associated_data_len = usize::try_from(ulAssociatedDataLen)?;
            // SAFETY: a non-zero length requires the non-null caller buffer checked above.
            unsafe { slice::from_raw_parts(pAssociatedData, associated_data_len) }.to_vec()
        };
        // SAFETY: `pPlaintext` is non-null and spans the caller-declared plaintext length.
        let plaintext = unsafe { slice::from_raw_parts(pPlaintext, plaintext_len) }.to_vec();
        sessions::session(hSession, |session| -> ModuleResult<()> {
            if !session.message_encrypt_active {
                return Err(ModuleError::OperationNotInitialized(hSession));
            }
            let encrypt_ctx = session
                .encrypt_ctx
                .as_mut()
                .ok_or(ModuleError::OperationNotInitialized(hSession))?;
            encrypt_ctx.aad = (!associated_data.is_empty()).then_some(associated_data);
            let output = session.encrypt_message(plaintext)?;
            if output.ciphertext.len() != plaintext_len
                || output.iv.len() != 12
                || output.tag.len() != 16
            {
                return Err(ModuleError::Cryptography(
                    "KMS returned malformed AES-GCM message artifacts".to_owned(),
                ));
            }
            // SAFETY: output capacity was validated above; `pIv` and `pTag` were checked
            // non-null and their lengths were validated against the fixed AES-GCM layout.
            unsafe {
                slice::from_raw_parts_mut(pCiphertext, output.ciphertext.len())
                    .copy_from_slice(&output.ciphertext);
                slice::from_raw_parts_mut(params.pIv, output.iv.len()).copy_from_slice(&output.iv);
                slice::from_raw_parts_mut(params.pTag, output.tag.len())
                    .copy_from_slice(&output.tag);
                *pulCiphertextLen = CK_ULONG::try_from(output.ciphertext.len())?;
            }
            Ok(())
        })
    }
);

cryptoki_fn_not_supported!(
    C_EncryptMessageBegin,
    hSession: CK_SESSION_HANDLE,
    pParameter: CK_VOID_PTR,
    ulParameterLen: CK_ULONG,
    pAssociatedData: CK_BYTE_PTR,
    ulAssociatedDataLen: CK_ULONG
);

cryptoki_fn_not_supported!(
    C_EncryptMessageNext,
    hSession: CK_SESSION_HANDLE,
    pParameter: CK_VOID_PTR,
    ulParameterLen: CK_ULONG,
    pPlaintextPart: CK_BYTE_PTR,
    ulPlaintextPartLen: CK_ULONG,
    pCiphertextPart: CK_BYTE_PTR,
    pulCiphertextPartLen: CK_ULONG_PTR,
    flags: CK_FLAGS
);

cryptoki_fn!(
    fn C_MessageEncryptFinal(hSession: CK_SESSION_HANDLE) {
        initialized!();
        valid_session!(hSession);
        sessions::session(hSession, Session::finish_message_encrypt)
    }
);

cryptoki_fn!(
    unsafe fn C_MessageDecryptInit(
        hSession: CK_SESSION_HANDLE,
        pMechanism: CK_MECHANISM_PTR,
        hKey: CK_OBJECT_HANDLE,
    ) {
        initialized!();
        valid_session!(hSession);
        not_null!(pMechanism, "C_MessageDecryptInit: pMechanism");
        // SAFETY: `pMechanism` is non-null and points to a caller-owned CK_MECHANISM.
        let mechanism = unsafe { pMechanism.read() };
        if mechanism.mechanism != CKM_AES_GCM
            || !mechanism.pParameter.is_null()
            || mechanism.ulParameterLen != 0
        {
            return Err(ModuleError::MechanismInvalid(mechanism.mechanism));
        }
        sessions::session(hSession, |session| -> ModuleResult<()> {
            if session.decrypt_ctx.is_some() {
                return Err(ModuleError::OperationActive);
            }
            let objects = OBJECTS_STORE.read()?;
            let object = objects.get_using_handle(hKey);
            let Some(Object::SymmetricKey(key)) = object.as_deref() else {
                return Err(ModuleError::KeyHandleInvalid(hKey));
            };
            session.decrypt_ctx = Some(DecryptContext {
                remote_object_id: key.remote_id().to_owned(),
                algorithm: EncryptionAlgorithm::AesGcm,
                iv: None,
                aad: None,
            });
            session.message_decrypt_active = true;
            Ok(())
        })
    }
);

cryptoki_fn!(
    unsafe fn C_DecryptMessage(
        hSession: CK_SESSION_HANDLE,
        pParameter: CK_VOID_PTR,
        ulParameterLen: CK_ULONG,
        pAssociatedData: CK_BYTE_PTR,
        ulAssociatedDataLen: CK_ULONG,
        pCiphertext: CK_BYTE_PTR,
        ulCiphertextLen: CK_ULONG,
        pPlaintext: CK_BYTE_PTR,
        pulPlaintextLen: CK_ULONG_PTR,
    ) {
        initialized!();
        valid_session!(hSession);
        not_null!(pParameter, "C_DecryptMessage: pParameter");
        not_null!(pCiphertext, "C_DecryptMessage: pCiphertext");
        not_null!(pulPlaintextLen, "C_DecryptMessage: pulPlaintextLen");
        if usize::try_from(ulParameterLen)? != size_of::<CK_GCM_MESSAGE_PARAMS>() {
            return Err(ModuleError::BadArguments(
                "C_DecryptMessage: invalid CK_GCM_MESSAGE_PARAMS length".to_owned(),
            ));
        }
        // SAFETY: `pParameter` is non-null and its size was checked against the packed C layout.
        let params = unsafe { pParameter.cast::<CK_GCM_MESSAGE_PARAMS>().read_unaligned() };
        if params.ivGenerator != CKG_NO_GENERATE
            || params.ulIvFixedBits != 0
            || params.ulIvLen != 12
            || params.ulTagBits != 128
        {
            return Err(ModuleError::BadArguments(
                "C_DecryptMessage requires a caller-supplied 96-bit IV and 128-bit tag".to_owned(),
            ));
        }
        not_null!(params.pIv, "C_DecryptMessage: CK_GCM_MESSAGE_PARAMS.pIv");
        not_null!(params.pTag, "C_DecryptMessage: CK_GCM_MESSAGE_PARAMS.pTag");
        if ulAssociatedDataLen != 0 {
            not_null!(pAssociatedData, "C_DecryptMessage: pAssociatedData");
        }
        let ciphertext_len = usize::try_from(ulCiphertextLen)?;
        // SAFETY: `pulPlaintextLen` is non-null and belongs to the caller for this invocation.
        let output_capacity = unsafe { usize::try_from(*pulPlaintextLen)? };
        if pPlaintext.is_null() {
            // SAFETY: this is the validated output-length pointer used for a size query.
            unsafe { *pulPlaintextLen = ulCiphertextLen };
            return Ok(());
        }
        if output_capacity < ciphertext_len {
            // SAFETY: this is the validated output-length pointer used to report required capacity.
            unsafe { *pulPlaintextLen = ulCiphertextLen };
            return Err(ModuleError::BufferTooSmall);
        }
        // SAFETY: the IV and tag pointers are non-null and their fixed lengths were validated above.
        let iv = unsafe { slice::from_raw_parts(params.pIv, 12) }.to_vec();
        // SAFETY: the IV and tag pointers are non-null and their fixed lengths were validated above.
        let tag = unsafe { slice::from_raw_parts(params.pTag, 16) }.to_vec();
        let associated_data = if ulAssociatedDataLen == 0 {
            Vec::new()
        } else {
            let associated_data_len = usize::try_from(ulAssociatedDataLen)?;
            // SAFETY: a non-zero length requires the non-null caller buffer checked above.
            unsafe { slice::from_raw_parts(pAssociatedData, associated_data_len) }.to_vec()
        };
        // SAFETY: `pCiphertext` is non-null and spans the caller-declared ciphertext length.
        let mut ciphertext_and_tag =
            unsafe { slice::from_raw_parts(pCiphertext, ciphertext_len) }.to_vec();
        ciphertext_and_tag.extend_from_slice(&tag);
        sessions::session(hSession, |session| -> ModuleResult<()> {
            if !session.message_decrypt_active {
                return Err(ModuleError::OperationNotInitialized(hSession));
            }
            let decrypt_ctx = session
                .decrypt_ctx
                .as_mut()
                .ok_or(ModuleError::OperationNotInitialized(hSession))?;
            decrypt_ctx.iv = Some(iv);
            decrypt_ctx.aad = (!associated_data.is_empty()).then_some(associated_data);
            let plaintext = session.decrypt_message(ciphertext_and_tag)?;
            if plaintext.len() > output_capacity {
                return Err(ModuleError::BufferTooSmall);
            }
            // SAFETY: output capacity was validated above and `pPlaintext` is non-null.
            unsafe {
                slice::from_raw_parts_mut(pPlaintext, plaintext.len()).copy_from_slice(&plaintext);
                *pulPlaintextLen = CK_ULONG::try_from(plaintext.len())?;
            }
            Ok(())
        })
    }
);

cryptoki_fn_not_supported!(
    C_DecryptMessageBegin,
    hSession: CK_SESSION_HANDLE,
    pParameter: CK_VOID_PTR,
    ulParameterLen: CK_ULONG,
    pAssociatedData: CK_BYTE_PTR,
    ulAssociatedDataLen: CK_ULONG
);

cryptoki_fn_not_supported!(
    C_DecryptMessageNext,
    hSession: CK_SESSION_HANDLE,
    pParameter: CK_VOID_PTR,
    ulParameterLen: CK_ULONG,
    pCiphertextPart: CK_BYTE_PTR,
    ulCiphertextPartLen: CK_ULONG,
    pPlaintextPart: CK_BYTE_PTR,
    pulPlaintextPartLen: CK_ULONG_PTR,
    flags: CK_FLAGS
);

cryptoki_fn!(
    fn C_MessageDecryptFinal(hSession: CK_SESSION_HANDLE) {
        initialized!();
        valid_session!(hSession);
        sessions::session(hSession, Session::finish_message_decrypt)
    }
);

cryptoki_fn!(
    unsafe fn C_MessageSignInit(
        hSession: CK_SESSION_HANDLE,
        pMechanism: CK_MECHANISM_PTR,
        hKey: CK_OBJECT_HANDLE,
    ) {
        initialized!();
        valid_session!(hSession);
        not_null!(pMechanism, "C_MessageSignInit: pMechanism");
        sessions::session(hSession, |session| -> ModuleResult<()> {
            if session.sign_ctx.is_some() || session.mac_sign_ctx.is_some() {
                return Err(ModuleError::OperationActive);
            }
            let object_store = OBJECTS_STORE.read()?;
            let object = object_store.get_using_handle(hKey);
            let Some(Object::PrivateKey(private_key)) = object.as_deref() else {
                return Err(ModuleError::KeyHandleInvalid(hKey));
            };
            // SAFETY: `pMechanism` is non-null (checked above) and points to a caller-owned
            // `CK_MECHANISM`, read by value.
            let raw_mechanism = unsafe { pMechanism.read() };
            // Only EdDSA supports message-based signing: reject anything else before its
            // parameters are parsed, so the answer does not depend on how they are filled.
            if raw_mechanism.mechanism != CKM_EDDSA {
                return Err(ModuleError::FunctionNotSupported);
            }
            // SAFETY: `parse_mechanism` validates `pParameter`/`ulParameterLen` of the
            // caller-owned mechanism before dereferencing them.
            let mechanism = unsafe { parse_mechanism(raw_mechanism) }?;
            session.sign_ctx = Some(SignContext {
                algorithm: mechanism.try_into()?,
                private_key: private_key.clone(),
                operation: SignOperation::Message,
                payload: None,
                pending_signature: None,
            });
            Ok(())
        })
    }
);

cryptoki_fn!(
    unsafe fn C_SignMessage(
        hSession: CK_SESSION_HANDLE,
        pParameter: CK_VOID_PTR,
        ulParameterLen: CK_ULONG,
        pData: CK_BYTE_PTR,
        ulDataLen: CK_ULONG,
        pSignature: CK_BYTE_PTR,
        pulSignatureLen: CK_ULONG_PTR,
    ) {
        crate::profiling::sign_scope(|| -> ModuleResult<()> {
            initialized!();
            valid_session!(hSession);
            not_null!(pData, "C_SignMessage: pData");
            not_null!(pulSignatureLen, "C_SignMessage: pulSignatureLen");
            if !pParameter.is_null() || ulParameterLen != 0 {
                return Err(ModuleError::BadArguments(
                    "C_SignMessage: per-message parameters are not supported for pure EdDSA"
                        .to_owned(),
                ));
            }
            sessions::session(hSession, |session| -> ModuleResult<()> {
                // SAFETY: `pData` is non-null (checked above) and the caller guarantees
                // `ulDataLen` readable bytes; `pulSignatureLen` is non-null and `sign_message`
                // only writes to `pSignature` after checking `*pulSignatureLen` capacity.
                let data = unsafe { slice::from_raw_parts(pData, usize::try_from(ulDataLen)?) };
                unsafe { session.sign_message(data, pSignature, pulSignatureLen) }
            })
        })
    }
);

cryptoki_fn_not_supported!(
    C_SignMessageBegin,
    hSession: CK_SESSION_HANDLE,
    pParameter: CK_VOID_PTR,
    ulParameterLen: CK_ULONG
);

cryptoki_fn_not_supported!(
    C_SignMessageNext,
    hSession: CK_SESSION_HANDLE,
    pParameter: CK_VOID_PTR,
    ulParameterLen: CK_ULONG,
    pData: CK_BYTE_PTR,
    ulDataLen: CK_ULONG,
    pSignature: CK_BYTE_PTR,
    pulSignatureLen: CK_ULONG_PTR
);

cryptoki_fn!(
    fn C_MessageSignFinal(hSession: CK_SESSION_HANDLE) {
        initialized!();
        valid_session!(hSession);
        sessions::session(hSession, Session::finish_message_sign)
    }
);

cryptoki_fn_not_supported!(
    C_MessageVerifyInit,
    hSession: CK_SESSION_HANDLE,
    pMechanism: CK_MECHANISM_PTR,
    hKey: CK_OBJECT_HANDLE
);

cryptoki_fn_not_supported!(
    C_VerifyMessage,
    hSession: CK_SESSION_HANDLE,
    pParameter: CK_VOID_PTR,
    ulParameterLen: CK_ULONG,
    pData: CK_BYTE_PTR,
    ulDataLen: CK_ULONG,
    pSignature: CK_BYTE_PTR,
    ulSignatureLen: CK_ULONG
);

cryptoki_fn_not_supported!(
    C_VerifyMessageBegin,
    hSession: CK_SESSION_HANDLE,
    pParameter: CK_VOID_PTR,
    ulParameterLen: CK_ULONG
);

cryptoki_fn_not_supported!(
    C_VerifyMessageNext,
    hSession: CK_SESSION_HANDLE,
    pParameter: CK_VOID_PTR,
    ulParameterLen: CK_ULONG,
    pData: CK_BYTE_PTR,
    ulDataLen: CK_ULONG,
    pSignature: CK_BYTE_PTR,
    ulSignatureLen: CK_ULONG
);

cryptoki_fn_not_supported!(C_MessageVerifyFinal, hSession: CK_SESSION_HANDLE);

#[cfg(test)]
mod tests {
    use super::{PKCS11_INTERFACE_NAME, interface_name_matches};

    /// Calls the helper with `bytes` standing in for the caller's *entire* allocation.
    ///
    /// Each case below is sized so that reading one byte further than the helper is supposed
    /// to would be a genuine out-of-bounds read. Plain `cargo test` will not fault on that —
    /// these assertions check the boolean result, and the bound is established by reading the
    /// helper — but the sizing means a sanitizer or Miri run would flag a regression, and it
    /// keeps the intent of each case unambiguous.
    fn matches(bytes: &[u8]) -> bool {
        unsafe { interface_name_matches(bytes.as_ptr().cast_mut()) }
    }

    #[test]
    fn accepts_only_the_exact_interface_name() {
        assert!(matches(PKCS11_INTERFACE_NAME));
        assert!(matches(b"PKCS 11\0trailing garbage"));
    }

    #[test]
    fn rejects_other_names_without_reading_past_their_nul() {
        // Differs at byte 0: only that byte is read.
        assert!(!matches(b"\0"));
        assert!(!matches(b"Vendor 11\0"));
        // A prefix: the caller's NUL at index 4 differs from the expected ' ', so the
        // comparison stops there rather than running into whatever follows.
        assert!(!matches(b"PKCS\0"));
        // Longer than the expected name: byte 7 is the caller's '1' against the expected
        // terminating NUL, so the comparison ends inside the caller's own buffer.
        assert!(!matches(b"PKCS 111\0"));
    }

    #[test]
    fn stops_at_the_length_of_the_expected_name_when_unterminated() {
        // Worst case: a buffer with no NUL at all whose bytes match throughout. The helper
        // must stop after `PKCS11_INTERFACE_NAME.len()` bytes; sizing the allocation to
        // exactly that makes any further read out of bounds.
        let unterminated = *b"PKCS 111";
        assert_eq!(unterminated.len(), PKCS11_INTERFACE_NAME.len());
        assert!(!matches(&unterminated));
    }
}
