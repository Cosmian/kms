#![expect(
    unsafe_code,
    non_snake_case,
    unreachable_pub,
    reason = "tests call the PKCS#11 C ABI directly and define a `C_GetFunctionList` entry point via `cryptoki_fn!`"
)]

use std::{
    ptr::{self, addr_of, addr_of_mut},
    sync::{Arc, atomic::Ordering},
};

use cosmian_logger::log_init;
use pkcs11_sys::{
    CK_ATTRIBUTE, CK_C_INITIALIZE_ARGS, CK_FALSE, CK_FUNCTION_LIST, CK_FUNCTION_LIST_PTR_PTR,
    CK_GCM_MESSAGE_PARAMS, CK_GCM_PARAMS, CK_INFO, CK_INVALID_HANDLE, CK_KEY_TYPE, CK_MECHANISM,
    CK_MECHANISM_INFO, CK_MECHANISM_TYPE, CK_OBJECT_CLASS, CK_OBJECT_HANDLE,
    CK_RSA_PKCS_PSS_PARAMS, CK_SESSION_HANDLE, CK_SESSION_INFO, CK_SLOT_INFO, CK_TOKEN_INFO,
    CK_ULONG, CK_UNAVAILABLE_INFORMATION, CKA_CLASS, CKA_ID, CKA_KEY_TYPE, CKA_LABEL,
    CKA_SENSITIVE, CKA_VALUE, CKA_VALUE_LEN, CKF_MESSAGE_SIGN, CKF_SERIAL_SESSION, CKF_SIGN,
    CKF_VERIFY, CKG_GENERATE_RANDOM, CKG_MGF1_SHA256, CKG_NO_GENERATE, CKK_AES, CKM_AES_CBC_PAD,
    CKM_AES_CMAC, CKM_AES_GCM, CKM_AES_GMAC, CKM_AES_KEY_GEN, CKM_DSA, CKM_ECDSA, CKM_ECDSA_SHA1,
    CKM_ECDSA_SHA224, CKM_ECDSA_SHA256, CKM_ECDSA_SHA384, CKM_ECDSA_SHA512, CKM_EDDSA,
    CKM_RSA_PKCS_PSS, CKM_SHA1_RSA_PKCS_PSS, CKM_SHA224_RSA_PKCS_PSS, CKM_SHA256,
    CKM_SHA256_RSA_PKCS_PSS, CKM_SHA384, CKM_SHA384_RSA_PKCS_PSS, CKM_SHA512_RSA_PKCS_PSS,
    CKO_PRIVATE_KEY, CKO_PUBLIC_KEY, CKR_ARGUMENTS_BAD, CKR_ATTRIBUTE_SENSITIVE,
    CKR_BUFFER_TOO_SMALL, CKR_CRYPTOKI_ALREADY_INITIALIZED, CKR_CRYPTOKI_NOT_INITIALIZED,
    CKR_FUNCTION_NOT_PARALLEL, CKR_FUNCTION_NOT_SUPPORTED, CKR_MECHANISM_INVALID,
    CKR_OBJECT_HANDLE_INVALID, CKR_OK, CKR_OPERATION_ACTIVE, CKR_OPERATION_NOT_INITIALIZED,
    CKR_SESSION_HANDLE_INVALID, CKR_SESSION_PARALLEL_NOT_SUPPORTED, CKR_SIGNATURE_INVALID,
    CKR_SIGNATURE_LEN_RANGE, CKR_SLOT_ID_INVALID,
};
use serial_test::serial;
use zeroize::{Zeroize, Zeroizing};

use super::*;
use crate::{
    core::{
        mechanism::{AES_IV_SIZE, SUPPORTED_SIGNATURE_MECHANISMS},
        object::Object,
    },
    objects_store::OBJECTS_STORE,
    pkcs11::{
        C_CloseSession, C_Decrypt, C_DecryptInit, C_DecryptMessage, C_Encrypt, C_EncryptInit,
        C_EncryptMessage, C_Finalize, C_FindObjects, C_FindObjectsFinal, C_FindObjectsInit,
        C_GenerateKey, C_GetAttributeValue, C_GetFunctionStatus, C_GetInfo, C_GetMechanismInfo,
        C_GetMechanismList, C_GetSessionInfo, C_GetSlotInfo, C_GetSlotList, C_GetTokenInfo,
        C_Initialize, C_MessageDecryptFinal, C_MessageDecryptInit, C_MessageEncryptFinal,
        C_MessageEncryptInit, C_MessageSignInit, C_OpenSession, C_Sign, C_SignFinal, C_SignInit,
        C_SignUpdate, C_Verify, C_VerifyFinal, C_VerifyInit, C_VerifyUpdate, FUNC_LIST,
        INITIALIZED, SLOT_ID,
    },
    traits::{
        AES_CMAC_TAG_SIZE, AES_GMAC_TAG_SIZE, Backend, Certificate, DataObject, DecryptContext,
        EncryptContext, EncryptionAlgorithm, KeyAlgorithm, KeyProtection, MacAlgorithm,
        MessageEncryptionOutput, PrivateKey, PublicKey, SearchOptions, SignatureAlgorithm,
        SymmetricKey, Version, register_backend,
    },
    utils::{ck_len, ck_ptr},
};

cryptoki_fn!(
    fn C_PanicBoundaryTest(fault: CK_ULONG) {
        match fault {
            1 => std::panic::resume_unwind(Box::new("body fault")),
            2 => return Err(ModuleError::Backend(Box::new(PanicOnFormat))),
            3 => std::panic::resume_unwind(Box::new(PanicOnDrop)),
            4 => return Err(ModuleError::BadArguments("expected error".to_owned())),
            _ => {}
        }
        Ok(())
    }
);

cryptoki_fn!(
    unsafe fn C_UnsafePanicBoundaryTest() {
        std::panic::resume_unwind(Box::new("unsafe body fault"));
    }
);

#[derive(Debug)]
struct PanicOnFormat;

impl std::fmt::Display for PanicOnFormat {
    fn fmt(&self, _: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::panic::resume_unwind(Box::new("format fault"));
    }
}

impl std::error::Error for PanicOnFormat {}

struct PanicOnDrop;

impl Drop for PanicOnDrop {
    fn drop(&mut self) {
        std::panic::resume_unwind(Box::new(Self));
    }
}

struct FormatVisitor;

impl tracing::field::Visit for FormatVisitor {
    fn record_debug(&mut self, _: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        std::hint::black_box(format!("{value:?}"));
    }
}

struct PanicSubscriber(String);

impl tracing::Subscriber for PanicSubscriber {
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        if self.0 == "span" {
            std::panic::resume_unwind(Box::new("span fault"));
        }
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        if self.0 == "return" {
            std::panic::resume_unwind(Box::new("return fault"));
        }
        if self.0 == "format" {
            event.record(&mut FormatVisitor);
        }
    }

    fn enter(&self, _: &tracing::span::Id) {}

    fn exit(&self, _: &tracing::span::Id) {
        if self.0 == "exit" {
            std::panic::resume_unwind(Box::new("exit fault"));
        }
    }

    fn try_close(&self, _: tracing::span::Id) -> bool {
        if self.0 == "close" {
            std::panic::resume_unwind(Box::new("close fault"));
        }
        true
    }
}

#[test]
fn panic_boundary() -> Result<(), Box<dyn std::error::Error>> {
    const CASE_ENV: &str = "KMS_PKCS11_PANIC_TEST_CASE";
    if let Ok(case) = std::env::var(CASE_ENV) {
        if case.starts_with("session_map") {
            sessions::assert_create_after_poison();
            assert_eq!(C_PanicBoundaryTest(0), CKR_OK);
            return Ok(());
        }
        if case == "normal" {
            assert_eq!(C_PanicBoundaryTest(0), CKR_OK);
            assert_eq!(C_PanicBoundaryTest(4), CKR_ARGUMENTS_BAD);
            assert_eq!(
                pkcs11::ffi_guard(|| pkcs11_sys::CKR_GENERAL_ERROR),
                pkcs11_sys::CKR_GENERAL_ERROR
            );
            assert_eq!(C_PanicBoundaryTest(0), CKR_OK);
            return Ok(());
        }
        let result = match case.as_str() {
            "body" => C_PanicBoundaryTest(1),
            "payload" => C_PanicBoundaryTest(3),
            "unsafe" => {
                // SAFETY: this test export takes no pointers or other caller preconditions.
                unsafe { C_UnsafePanicBoundaryTest() }
            }
            "concurrent" => {
                let admitted = Arc::new(std::sync::Barrier::new(2));
                let worker_admitted = Arc::clone(&admitted);
                let (release, released) = std::sync::mpsc::channel();
                let worker = std::thread::spawn(move || {
                    pkcs11::ffi_guard(|| {
                        worker_admitted.wait();
                        if released.recv().is_err() {
                            return pkcs11_sys::CKR_FUNCTION_FAILED;
                        }
                        CKR_OK
                    })
                });
                admitted.wait();
                assert_eq!(C_PanicBoundaryTest(1), pkcs11_sys::CKR_GENERAL_ERROR);
                release.send(())?;
                match worker.join() {
                    Ok(result) => result,
                    Err(payload) => std::panic::resume_unwind(payload),
                }
            }
            _ => tracing::subscriber::with_default(PanicSubscriber(case.clone()), || {
                C_PanicBoundaryTest(if case == "format" { 2 } else { 0 })
            }),
        };
        assert_eq!(result, pkcs11_sys::CKR_GENERAL_ERROR);
        assert_eq!(C_PanicBoundaryTest(0), pkcs11_sys::CKR_GENERAL_ERROR);
        tracing::subscriber::with_default(PanicSubscriber("span".to_owned()), || {
            assert_eq!(C_PanicBoundaryTest(0), pkcs11_sys::CKR_GENERAL_ERROR);
            assert_eq!(C_GetFunctionStatus(0), pkcs11_sys::CKR_GENERAL_ERROR);
            assert_eq!(C_Initialize(ptr::null_mut()), pkcs11_sys::CKR_GENERAL_ERROR);
            assert_eq!(C_Finalize(ptr::null_mut()), pkcs11_sys::CKR_GENERAL_ERROR);
            assert!(!INITIALIZED.load(Ordering::SeqCst));
        });
    } else {
        for case in [
            "normal",
            "body",
            "unsafe",
            "span",
            "return",
            "exit",
            "close",
            "format",
            "payload",
            "concurrent",
            "session_map",
            "session_map_ignored",
        ] {
            let output = std::process::Command::new(std::env::current_exe()?)
                .args(["--exact", "tests::panic_boundary", "--nocapture"])
                .env(CASE_ENV, case)
                .env(
                    "COSMIAN_PKCS11_IGNORE_SESSIONS",
                    if case == "session_map_ignored" {
                        "true"
                    } else {
                        "false"
                    },
                )
                .output()?;
            assert!(
                output.status.success(),
                "{case}: {}{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }
    Ok(())
}

#[test]
fn function_list_reports_pkcs11_2_40() {
    // SAFETY: the test only reads the immutable version fields of the global
    // function list while no PKCS#11 operation mutates its metadata.
    unsafe {
        let version = (*addr_of!(FUNC_LIST)).version;
        assert_eq!(version.major, 2);
        assert_eq!(version.minor, 40);
    }
}

struct DummyDataObject {
    remote_id: String,
    value: Zeroizing<Vec<u8>>,
}

impl DummyDataObject {
    fn new(label: &str, data: &[u8]) -> Self {
        Self {
            remote_id: format!("test-data-{label}"),
            value: Zeroizing::new(data.to_vec()),
        }
    }
}

impl Zeroize for DummyDataObject {
    fn zeroize(&mut self) {
        self.value.zeroize();
    }
}

impl DataObject for DummyDataObject {
    fn remote_id(&self) -> &str {
        &self.remote_id
    }

    fn value(&self) -> Zeroizing<Vec<u8>> {
        self.value.clone()
    }

    fn application(&self) -> Vec<u8> {
        b"Test PKCS#11 Application".to_vec()
    }
}

struct DummySymKey;

impl SymmetricKey for DummySymKey {
    fn remote_id(&self) -> &'static str {
        "dummy_key"
    }

    fn algorithm(&self) -> KeyAlgorithm {
        KeyAlgorithm::Aes256
    }

    fn key_size(&self) -> usize {
        32
    }

    fn raw_bytes(&self) -> ModuleResult<Zeroizing<Vec<u8>>> {
        Ok(Zeroizing::new(vec![0; self.key_size()]))
    }
}

struct TestBackend;

impl Backend for TestBackend {
    fn token_label(&self) -> [u8; 32] {
        *b"Foo software token              "
    }

    fn token_manufacturer_id(&self) -> [u8; 32] {
        *b"Foo manufacturer id             "
    }

    fn token_model(&self) -> [u8; 16] {
        *b"Foo model       "
    }

    fn token_serial_number(&self) -> [u8; 16] {
        *b"1234567890abcdef"
    }

    fn library_description(&self) -> [u8; 32] {
        *b"Foo PKCS#11 library             "
    }

    fn library_version(&self) -> Version {
        Version { major: 1, minor: 0 }
    }

    fn find_certificate(
        &self,
        _query: SearchOptions,
    ) -> ModuleResult<Option<Arc<dyn Certificate>>> {
        Ok(None)
    }

    fn find_all_certificates(&self) -> ModuleResult<Vec<Arc<dyn Certificate>>> {
        Ok(vec![])
    }

    fn find_private_key(&self, _query: SearchOptions) -> ModuleResult<Arc<dyn PrivateKey>> {
        Err(ModuleError::FunctionNotSupported)
    }

    fn find_public_key(&self, _query: SearchOptions) -> ModuleResult<Arc<dyn PublicKey>> {
        Err(ModuleError::FunctionNotSupported)
    }

    fn find_all_private_keys(&self) -> ModuleResult<Vec<Arc<dyn PrivateKey>>> {
        Ok(vec![])
    }

    fn find_all_public_keys(&self) -> ModuleResult<Vec<Arc<dyn PublicKey>>> {
        Ok(vec![])
    }

    fn find_data_object(&self, _query: SearchOptions) -> ModuleResult<Option<Arc<dyn DataObject>>> {
        Ok(None)
    }

    fn find_all_data_objects(&self) -> ModuleResult<Vec<Arc<dyn DataObject>>> {
        Ok(vec![])
    }

    fn find_symmetric_key(&self, _query: SearchOptions) -> ModuleResult<Arc<dyn SymmetricKey>> {
        Err(ModuleError::FunctionNotSupported)
    }

    fn find_all_symmetric_keys(&self) -> ModuleResult<Vec<Arc<dyn SymmetricKey>>> {
        Ok(vec![])
    }

    fn find_all_objects(&self) -> ModuleResult<Vec<Arc<Object>>> {
        Ok(vec![])
    }

    fn generate_key(
        &self,
        _algorithm: KeyAlgorithm,
        _key_length: usize,
        _sensitive: bool,
        _label: Option<&str>,
    ) -> ModuleResult<Arc<dyn SymmetricKey>> {
        Ok(Arc::new(DummySymKey {}))
    }

    fn create_object(&self, label: &str, data: &[u8]) -> ModuleResult<Arc<dyn DataObject>> {
        Ok(Arc::new(DummyDataObject::new(label, data)))
    }

    fn revoke_object(&self, _remote_id: &str) -> ModuleResult<()> {
        Ok(())
    }

    fn destroy_object(&self, _remote_id: &str) -> ModuleResult<()> {
        Ok(())
    }

    fn encrypt(&self, _encrypt_ctx: &EncryptContext, cleartext: Vec<u8>) -> ModuleResult<Vec<u8>> {
        Ok(vec![0; cleartext.len() + AES_IV_SIZE])
    }

    fn encrypt_message(
        &self,
        encrypt_ctx: &EncryptContext,
        cleartext: Vec<u8>,
    ) -> ModuleResult<MessageEncryptionOutput> {
        if !matches!(encrypt_ctx.algorithm, EncryptionAlgorithm::AesGcm)
            || encrypt_ctx.iv.is_some()
            || encrypt_ctx.aad.as_deref() != Some(b"aad")
        {
            return Err(ModuleError::Cryptography(
                "message encryption did not preserve the generated-nonce contract".to_owned(),
            ));
        }
        Ok(MessageEncryptionOutput {
            ciphertext: cleartext,
            iv: vec![0xA1; 12],
            tag: vec![0xB2; 16],
        })
    }

    fn decrypt(
        &self,
        ctx: &DecryptContext,
        ciphertext: Vec<u8>,
    ) -> ModuleResult<Zeroizing<Vec<u8>>> {
        if matches!(ctx.algorithm, EncryptionAlgorithm::AesGcm) {
            if ctx.iv.as_deref() != Some(&[0xA1; 12])
                || ctx.aad.as_deref() != Some(b"aad")
                || !ciphertext.ends_with(&[0xB2; 16])
            {
                return Err(ModuleError::Cryptography(
                    "message decryption did not preserve AES-GCM artifacts".to_owned(),
                ));
            }
            let cleartext_len = ciphertext.len().checked_sub(16).ok_or_else(|| {
                ModuleError::Cryptography("message ciphertext omitted its AES-GCM tag".to_owned())
            })?;
            return Ok(Zeroizing::new(ciphertext[..cleartext_len].to_vec()));
        }
        Ok(Zeroizing::new(vec![0; 32]))
    }

    fn remote_sign(
        &self,
        _remote_id: &str,
        _algorithm: &SignatureAlgorithm,
        _data: &[u8],
        _key_algorithm: KeyAlgorithm,
    ) -> ModuleResult<Vec<u8>> {
        Err(ModuleError::FunctionNotSupported)
    }

    fn remote_verify(
        &self,
        _remote_id: &str,
        _algorithm: &SignatureAlgorithm,
        _data: &[u8],
        _signature: &[u8],
        _key_algorithm: KeyAlgorithm,
    ) -> ModuleResult<()> {
        Err(ModuleError::FunctionNotSupported)
    }

    fn mac(&self, _remote_id: &str, algorithm: MacAlgorithm, data: &[u8]) -> ModuleResult<Vec<u8>> {
        Ok(fake_mac(algorithm, data))
    }

    fn mac_verify(
        &self,
        _remote_id: &str,
        algorithm: MacAlgorithm,
        data: &[u8],
        mac: &[u8],
    ) -> ModuleResult<()> {
        if mac == fake_mac(algorithm, data) {
            Ok(())
        } else {
            Err(ModuleError::SignatureInvalid)
        }
    }
}

cryptoki_fn!(
    unsafe fn C_GetFunctionList(ppFunctionList: CK_FUNCTION_LIST_PTR_PTR) {
        not_null!(ppFunctionList, "C_GetFunctionList: ppFunctionList");
        unsafe {
            *ppFunctionList = addr_of_mut!(FUNC_LIST);
        }
        register_backend(Box::new(TestBackend {}));
        Ok(())
    }
);

/// Converts a `CK_ULONG` length received from the C API to `usize`.
fn ck_to_usize(len: CK_ULONG) -> usize {
    usize::try_from(len).unwrap()
}

pub(crate) fn test_init() {
    log_init(None);
    if !INITIALIZED.load(Ordering::SeqCst) {
        let func_list = &mut CK_FUNCTION_LIST::default();
        // Update the function list with this PKCS#11 entry function
        func_list.C_GetFunctionList = Some(C_GetFunctionList);
        unsafe {
            C_GetFunctionList(&mut std::ptr::from_mut(func_list));
        }
    }
}

#[test]
#[serial]
fn get_initialize() {
    test_init();
    assert_eq!(C_Initialize(ptr::null_mut()), CKR_OK);
    assert_eq!(
        { C_Initialize(ptr::null_mut()) },
        CKR_CRYPTOKI_ALREADY_INITIALIZED
    );
    assert_eq!(C_Finalize(ptr::null_mut()), CKR_OK);
    let mut args = CK_C_INITIALIZE_ARGS::default();
    assert_eq!(
        { C_Initialize((&raw mut args).cast::<std::ffi::c_void>()) },
        CKR_OK
    );
    assert_eq!(C_Finalize(ptr::null_mut()), CKR_OK);
    // Expect CKR_ARGUMENTS_BAD if pReserved is not null.
    args.pReserved = std::ptr::dangling_mut::<u32>().cast::<std::ffi::c_void>();
    assert_eq!(
        { C_Initialize((&raw mut args).cast::<std::ffi::c_void>()) },
        CKR_ARGUMENTS_BAD
    );
}

#[test]
#[serial]
fn finalize() {
    test_init();
    assert_eq!(C_Initialize(ptr::null_mut()), CKR_OK);
    // Expect CKR_ARGUMENTS_BAD if pReserved is not null.
    assert_eq!(
        C_Finalize(std::ptr::dangling_mut::<u32>().cast::<std::ffi::c_void>()),
        CKR_ARGUMENTS_BAD
    );
    assert_eq!(C_Finalize(ptr::null_mut()), CKR_OK);
}

#[test]
#[serial]
fn get_info() {
    test_init();
    assert_eq!(C_Initialize(ptr::null_mut()), CKR_OK);
    let mut info = CK_INFO::default();
    unsafe {
        assert_eq!(C_GetInfo(&raw mut info), CKR_OK);
        // Expect CKR_ARGUMENTS_BAD if pInfo is null.
        assert_eq!(C_GetInfo(ptr::null_mut()), CKR_ARGUMENTS_BAD);
        // Expect CKR_CRYPTOKI_NOT_INITIALIZED if token is not initialized.
        assert_eq!(C_Finalize(ptr::null_mut()), CKR_OK);
        assert_eq!(C_GetInfo(&raw mut info), CKR_CRYPTOKI_NOT_INITIALIZED);
    }
}

#[test]
#[serial]
fn get_function_list() {
    test_init();
    let mut function_list = CK_FUNCTION_LIST::default();
    let mut function_list_pointer: *mut CK_FUNCTION_LIST = &raw mut function_list;
    unsafe {
        assert_eq!(C_GetFunctionList(&raw mut function_list_pointer), CKR_OK);
        // Expect CKR_ARGUMENTS_BAD if ppFunctionList is null.
        assert_eq!(C_GetFunctionList(ptr::null_mut()), CKR_ARGUMENTS_BAD);
    }
}

#[test]
#[serial]
fn get_slot_list() {
    test_init();
    assert_eq!(C_Initialize(ptr::null_mut()), CKR_OK);
    let mut count = 0;
    assert_eq!(
        unsafe { C_GetSlotList(CK_FALSE, ptr::null_mut(), &raw mut count) },
        CKR_OK
    );
    assert_eq!(count, 1);
    // Expect CKR_ARGUMENTS_BAD if pulCount is null.
    assert_eq!(
        unsafe { C_GetSlotList(CK_FALSE, ptr::null_mut(), ptr::null_mut()) },
        CKR_ARGUMENTS_BAD
    );
    // Expect CKR_BUFFER_TOO_SMALL if pulCount is less than the number of
    // slots.
    let mut count = 0;
    let mut slot_list = vec![0; 0];
    assert_eq!(
        unsafe { C_GetSlotList(CK_FALSE, slot_list.as_mut_ptr(), &raw mut count) },
        CKR_BUFFER_TOO_SMALL
    );
    // Expect CKR_CRYPTOKI_NOT_INITIALIZED if token is not initialized.
    assert_eq!(C_Finalize(ptr::null_mut()), CKR_OK);
}

#[test]
#[serial]
fn get_slot_info() {
    test_init();
    assert_eq!(C_Initialize(ptr::null_mut()), CKR_OK);
    let mut slot_info = CK_SLOT_INFO::default();
    unsafe {
        assert_eq!(C_GetSlotInfo(SLOT_ID, &raw mut slot_info), CKR_OK);
        // Expect CKR_ARGUMENTS_BAD if pInfo is null.
        assert_eq!(C_GetSlotInfo(SLOT_ID, ptr::null_mut()), CKR_ARGUMENTS_BAD);
        // Expect CKR_SLOT_ID_INVALID if slotID references a nonexistent slot.
        assert_eq!(
            C_GetSlotInfo(SLOT_ID + 1, ptr::null_mut()),
            CKR_SLOT_ID_INVALID
        );
        // Expect CKR_CRYPTOKI_NOT_INITIALIZED if token is not initialized.
        assert_eq!(C_Finalize(ptr::null_mut()), CKR_OK);
    }
}

#[test]
#[serial]
fn get_token_info() {
    test_init();
    assert_eq!(C_Initialize(ptr::null_mut()), CKR_OK);
    unsafe {
        assert_eq!(
            C_GetTokenInfo(SLOT_ID, &mut CK_TOKEN_INFO::default()),
            CKR_OK
        );
        // Expect CKR_SLOT_ID_INVALID if slotID references a nonexistent slot.
        assert_eq!(
            C_GetTokenInfo(SLOT_ID + 1, ptr::null_mut()),
            CKR_SLOT_ID_INVALID
        );
        // Expect CKR_ARGUMENTS_BAD if pInfo is null.
        assert_eq!(C_GetSlotInfo(SLOT_ID, ptr::null_mut()), CKR_ARGUMENTS_BAD);
        // Expect CKR_CRYPTOKI_NOT_INITIALIZED if token is not initialized.
        assert_eq!(C_Finalize(ptr::null_mut()), CKR_OK);
        assert_eq!(
            C_GetTokenInfo(SLOT_ID, &mut CK_TOKEN_INFO::default()),
            CKR_CRYPTOKI_NOT_INITIALIZED
        );
    }
}

#[test]
#[serial]
fn get_mechanism_list() {
    test_init();
    assert_eq!(C_Initialize(ptr::null_mut()), CKR_OK);
    let mut count = 0;
    unsafe {
        assert_eq!(
            C_GetMechanismList(SLOT_ID, ptr::null_mut(), &raw mut count),
            CKR_OK
        );
        assert_ne!(count, 0);
        let mut mechanisms =
            Vec::<CK_MECHANISM_TYPE>::with_capacity(usize::try_from(count).unwrap());
        assert_eq!(
            C_GetMechanismList(SLOT_ID, mechanisms.as_mut_ptr(), &raw mut count),
            CKR_OK
        );
        mechanisms.set_len(usize::try_from(count).unwrap());
        assert_eq!(mechanisms, *SUPPORTED_SIGNATURE_MECHANISMS);
        // Expect CKR_SLOT_ID_INVALID if slotID references a nonexistent slot.
        assert_eq!(
            C_GetMechanismList(SLOT_ID + 1, ptr::null_mut(), &raw mut count),
            CKR_SLOT_ID_INVALID
        );
        // Expect CKR_ARGUMENTS_BAD if pulCount is null.
        assert_eq!(
            C_GetMechanismList(SLOT_ID, ptr::null_mut(), ptr::null_mut()),
            CKR_ARGUMENTS_BAD
        );
        // Expect CKR_BUFFER_TOO_SMALL if pulCount is less than the number of
        // mechanisms.
        assert_eq!(
            C_GetMechanismList(SLOT_ID, mechanisms.as_mut_ptr(), &mut (count - 1)),
            CKR_BUFFER_TOO_SMALL
        );
        // Expect CKR_CRYPTOKI_NOT_INITIALIZED if token is not initialized.
        assert_eq!(C_Finalize(ptr::null_mut()), CKR_OK);
        assert_eq!(
            C_GetMechanismList(SLOT_ID, ptr::null_mut(), ptr::null_mut()),
            CKR_CRYPTOKI_NOT_INITIALIZED
        );
    }
}

#[test]
#[serial]
fn get_mechanism_info() {
    test_init();
    assert_eq!(C_Initialize(ptr::null_mut()), CKR_OK);
    let mut info = CK_MECHANISM_INFO::default();
    assert_eq!(
        unsafe { C_GetMechanismInfo(SLOT_ID, SUPPORTED_SIGNATURE_MECHANISMS[0], &raw mut info,) },
        CKR_OK
    );
    assert_eq!(
        unsafe { C_GetMechanismInfo(SLOT_ID, CKM_EDDSA, &raw mut info) },
        CKR_OK
    );
    assert_ne!(info.flags & CKF_MESSAGE_SIGN, 0);
    // Expect CKR_MECHANISM_INVALID if type is an unsupported mechanism.
    assert_eq!(
        unsafe { C_GetMechanismInfo(SLOT_ID, CKM_DSA, &raw mut info) },
        CKR_MECHANISM_INVALID
    );
    // Expect CKR_ARGUMENTS_BAD if pInfo is null.
    assert_eq!(
        unsafe { C_GetMechanismInfo(SLOT_ID, SUPPORTED_SIGNATURE_MECHANISMS[0], ptr::null_mut(),) },
        CKR_ARGUMENTS_BAD
    );
    // Expect CKR_CRYPTOKI_NOT_INITIALIZED if token is not initialized.
    assert_eq!(C_Finalize(ptr::null_mut()), CKR_OK);
    assert_eq!(
        unsafe { C_GetMechanismInfo(SLOT_ID, SUPPORTED_SIGNATURE_MECHANISMS[0], ptr::null_mut(),) },
        CKR_CRYPTOKI_NOT_INITIALIZED
    );
}

#[test]
#[serial]
fn open_session() {
    test_init();
    assert_eq!(C_Initialize(ptr::null_mut()), CKR_OK);
    let flags = CKF_SERIAL_SESSION;
    let mut handle = CK_INVALID_HANDLE;
    assert_eq!(
        unsafe { C_OpenSession(SLOT_ID, flags, ptr::null_mut(), None, &raw mut handle) },
        CKR_OK
    );
    // Expect CKR_SLOT_ID_INVALID if slotID references a nonexistent slot.
    assert_eq!(
        unsafe { C_OpenSession(SLOT_ID + 1, flags, ptr::null_mut(), None, &raw mut handle,) },
        CKR_SLOT_ID_INVALID
    );
    // Expect CKR_SESSION_PARALLEL_NOT_SUPPORTED if CKF_SERIAL_SESSION flag
    // is not set.
    assert_eq!(
        unsafe { C_OpenSession(SLOT_ID, 0, ptr::null_mut(), None, &raw mut handle) },
        CKR_SESSION_PARALLEL_NOT_SUPPORTED
    );
    // Expect CKR_ARGUMENTS_BAD if phSession is null.
    assert_eq!(
        unsafe { C_OpenSession(SLOT_ID, flags, ptr::null_mut(), None, ptr::null_mut(),) },
        CKR_ARGUMENTS_BAD
    );
    assert_eq!(C_CloseSession(handle), CKR_OK);
    assert_eq!(C_Finalize(ptr::null_mut()), CKR_OK);
}

#[test]
#[serial]
fn close_session() {
    test_init();
    assert_eq!(C_Initialize(ptr::null_mut()), CKR_OK);
    let mut handle = CK_INVALID_HANDLE;
    assert_eq!(
        unsafe {
            C_OpenSession(
                SLOT_ID,
                CKF_SERIAL_SESSION,
                ptr::null_mut(),
                None,
                &raw mut handle,
            )
        },
        CKR_OK
    );
    assert_eq!(C_CloseSession(handle), CKR_OK);
    // Expect CKR_SESSION_HANDLE_INVALID if the session has already been closed.
    assert_eq!(C_CloseSession(handle), CKR_SESSION_HANDLE_INVALID);
    // Expect CKR_SESSION_HANDLE_INVALID if hSession is not a valid handle.
    assert_eq!(
        { C_CloseSession(CK_INVALID_HANDLE) },
        CKR_SESSION_HANDLE_INVALID
    );
    assert_eq!(C_Finalize(ptr::null_mut()), CKR_OK);
}

#[test]
#[serial]
fn get_session_info() {
    test_init();
    assert_eq!(C_Initialize(ptr::null_mut()), CKR_OK);
    let mut handle = CK_INVALID_HANDLE;
    assert_eq!(
        unsafe {
            C_OpenSession(
                SLOT_ID,
                CKF_SERIAL_SESSION,
                ptr::null_mut(),
                None,
                &raw mut handle,
            )
        },
        CKR_OK
    );
    let mut session_info = CK_SESSION_INFO::default();
    assert_eq!(
        unsafe { C_GetSessionInfo(handle, &raw mut session_info) },
        CKR_OK
    );
    // Expect CKR_SESSION_HANDLE_INVALID if hSession is not a valid handle.
    assert_eq!(
        unsafe { C_GetSessionInfo(CK_INVALID_HANDLE, &raw mut session_info) },
        CKR_SESSION_HANDLE_INVALID
    );
    // Expect CKR_ARGUMENTS_BAD if pInfo is null.
    assert_eq!(
        unsafe { C_GetSessionInfo(handle, ptr::null_mut()) },
        CKR_ARGUMENTS_BAD
    );
    assert_eq!(C_CloseSession(handle), CKR_OK);
    assert_eq!(C_Finalize(ptr::null_mut()), CKR_OK);
}

#[test]
#[serial]
fn get_attribute_value() {
    test_init();
    assert_eq!(C_Initialize(ptr::null_mut()), CKR_OK);
    let mut session_h = CK_INVALID_HANDLE;
    assert_eq!(
        unsafe {
            C_OpenSession(
                SLOT_ID,
                CKF_SERIAL_SESSION,
                ptr::null_mut(),
                None,
                &raw mut session_h,
            )
        },
        CKR_OK
    );
    let mut template = vec![CK_ATTRIBUTE::default()];
    assert_eq!(
        unsafe {
            C_GetAttributeValue(
                session_h,
                CK_INVALID_HANDLE,
                template.as_mut_ptr(),
                ck_len(template.len()),
            )
        },
        CKR_OBJECT_HANDLE_INVALID
    );
    assert_eq!(C_CloseSession(session_h), CKR_OK);
    assert_eq!(C_Finalize(ptr::null_mut()), CKR_OK);
    assert_eq!(
        unsafe { C_GetAttributeValue(session_h, 0, template.as_mut_ptr(), 0) },
        CKR_CRYPTOKI_NOT_INITIALIZED
    );
}

#[test]
#[serial]
fn find_objects_init() {
    test_init();
    assert_eq!(C_Initialize(ptr::null_mut()), CKR_OK);
    let mut handle = CK_INVALID_HANDLE;
    assert_eq!(
        unsafe {
            C_OpenSession(
                SLOT_ID,
                CKF_SERIAL_SESSION,
                ptr::null_mut(),
                None,
                &raw mut handle,
            )
        },
        CKR_OK
    );
    let mut template = vec![CK_ATTRIBUTE {
        type_: CKA_CLASS,
        pValue: ck_ptr(&CKO_PRIVATE_KEY),
        ulValueLen: ck_len(std::mem::size_of_val(&CKO_PRIVATE_KEY)),
    }];
    assert_eq!(
        unsafe { C_FindObjectsInit(handle, template.as_mut_ptr(), ck_len(template.len())) },
        CKR_OK
    );
    assert_eq!(C_CloseSession(handle), CKR_OK);
    assert_eq!(C_Finalize(ptr::null_mut()), CKR_OK);
    assert_eq!(
        unsafe { C_FindObjectsInit(handle, template.as_mut_ptr(), ck_len(template.len())) },
        CKR_CRYPTOKI_NOT_INITIALIZED
    );
}

#[test]
#[serial]
fn find_objects() {
    test_init();
    assert_eq!(C_Initialize(ptr::null_mut()), CKR_OK);
    let mut handle = CK_INVALID_HANDLE;
    assert_eq!(
        unsafe {
            C_OpenSession(
                SLOT_ID,
                CKF_SERIAL_SESSION,
                ptr::null_mut(),
                None,
                &raw mut handle,
            )
        },
        CKR_OK
    );
    let mut template = vec![CK_ATTRIBUTE {
        type_: CKA_CLASS,
        pValue: ck_ptr(&CKO_PRIVATE_KEY),
        ulValueLen: ck_len(std::mem::size_of_val(&CKO_PRIVATE_KEY)),
    }];
    assert_eq!(
        unsafe { C_FindObjectsInit(handle, template.as_mut_ptr(), ck_len(template.len())) },
        CKR_OK
    );
    let mut objects = vec![CK_OBJECT_HANDLE::default()];
    let mut count = 0;
    assert_eq!(
        unsafe { C_FindObjects(handle, objects.as_mut_ptr(), 1, &raw mut count) },
        CKR_OK
    );
    assert_eq!(count, 0);
    assert_eq!(C_CloseSession(handle), CKR_OK);
    assert_eq!(C_Finalize(ptr::null_mut()), CKR_OK);
    assert_eq!(
        unsafe { C_FindObjects(handle, ptr::null_mut(), 0, ptr::null_mut()) },
        CKR_CRYPTOKI_NOT_INITIALIZED
    );
}

#[test]
#[serial]
fn find_objects_final() {
    test_init();
    assert_eq!(C_Initialize(ptr::null_mut()), CKR_OK);
    let mut handle = CK_INVALID_HANDLE;
    assert_eq!(
        unsafe {
            C_OpenSession(
                SLOT_ID,
                CKF_SERIAL_SESSION,
                ptr::null_mut(),
                None,
                &raw mut handle,
            )
        },
        CKR_OK
    );
    let mut template = vec![CK_ATTRIBUTE {
        type_: CKA_CLASS,
        pValue: ck_ptr(&CKO_PRIVATE_KEY),
        ulValueLen: ck_len(std::mem::size_of_val(&CKO_PRIVATE_KEY)),
    }];
    assert_eq!(
        unsafe { C_FindObjectsInit(handle, template.as_mut_ptr(), ck_len(template.len())) },
        CKR_OK
    );
    assert_eq!(C_FindObjectsFinal(handle), CKR_OK);
    assert_eq!(C_CloseSession(handle), CKR_OK);
    assert_eq!(C_Finalize(ptr::null_mut()), CKR_OK);
}

#[test]
#[serial]
fn get_function_status() {
    test_init();
    assert_eq!(C_Initialize(ptr::null_mut()), CKR_OK);
    let mut session_h = CK_INVALID_HANDLE;
    assert_eq!(
        unsafe {
            C_OpenSession(
                SLOT_ID,
                CKF_SERIAL_SESSION,
                ptr::null_mut(),
                None,
                &raw mut session_h,
            )
        },
        CKR_OK
    );
    assert_eq!(
        { C_GetFunctionStatus(session_h) },
        CKR_FUNCTION_NOT_PARALLEL
    );
    assert_eq!(C_CloseSession(session_h), CKR_OK);
    assert_eq!(C_Finalize(ptr::null_mut()), CKR_OK);
}

#[test]
#[serial]
fn cancel_function() {
    test_init();
    assert_eq!(C_Initialize(ptr::null_mut()), CKR_OK);
    let mut session_h = CK_INVALID_HANDLE;
    assert_eq!(
        unsafe {
            C_OpenSession(
                SLOT_ID,
                CKF_SERIAL_SESSION,
                ptr::null_mut(),
                None,
                &raw mut session_h,
            )
        },
        CKR_OK
    );
    assert_eq!(
        { C_GetFunctionStatus(session_h) },
        CKR_FUNCTION_NOT_PARALLEL
    );
    assert_eq!(C_CloseSession(session_h), CKR_OK);
    assert_eq!(C_Finalize(ptr::null_mut()), CKR_OK);
}

#[test]
#[serial]
fn module_test_generate_key_encrypt_decrypt() -> ModuleResult<()> {
    test_init();
    assert_eq!(C_Initialize(ptr::null_mut()), CKR_OK);
    let mut handle = CK_INVALID_HANDLE;
    assert_eq!(
        unsafe {
            C_OpenSession(
                SLOT_ID,
                CKF_SERIAL_SESSION,
                ptr::null_mut(),
                None,
                &raw mut handle,
            )
        },
        CKR_OK
    );

    let key_handle = test_generate_key(handle);
    // call to encrypt() test function
    let plaintext = vec![0_u8; 32];
    let encrypted_data = test_encrypt(handle, key_handle, plaintext.clone());
    // call to decrypt() test function
    let decrypted_data = test_decrypt(handle, key_handle, encrypted_data);
    assert_eq!(decrypted_data, plaintext);

    assert_eq!(C_CloseSession(handle), CKR_OK);
    assert_eq!(C_Finalize(ptr::null_mut()), CKR_OK);
    Ok(())
}

/// PKCS#11 v3 AES-GCM message encryption must return the KMS-owned nonce and tag.
#[test]
#[serial]
fn message_encrypt_returns_kms_generated_artifacts() {
    test_init();
    assert_eq!(C_Initialize(ptr::null_mut()), CKR_OK);
    let mut session = CK_INVALID_HANDLE;
    // SAFETY: session output is a valid mutable handle, with standard serial-session arguments.
    assert_eq!(
        unsafe {
            C_OpenSession(
                SLOT_ID,
                CKF_SERIAL_SESSION,
                ptr::null_mut(),
                None,
                &raw mut session,
            )
        },
        CKR_OK
    );
    let key = test_generate_key(session);
    let mut mechanism = CK_MECHANISM {
        mechanism: CKM_AES_GCM,
        pParameter: ptr::null_mut(),
        ulParameterLen: 0,
    };
    // SAFETY: the mechanism and key handle remain valid through initialization.
    assert_eq!(
        unsafe { C_MessageEncryptInit(session, &raw mut mechanism, key) },
        CKR_OK
    );

    let mut iv = [0_u8; 12];
    let mut tag = [0_u8; 16];
    let mut params = CK_GCM_MESSAGE_PARAMS {
        pIv: iv.as_mut_ptr(),
        ulIvLen: ck_len(iv.len()),
        ulIvFixedBits: 0,
        ivGenerator: CKG_GENERATE_RANDOM,
        pTag: tag.as_mut_ptr(),
        ulTagBits: ck_len(tag.len() * 8),
    };
    let mut plaintext = b"plaintext".to_vec();
    let mut aad = b"aad".to_vec();
    let mut ciphertext = vec![0_u8; plaintext.len()];
    let mut ciphertext_len = ck_len(ciphertext.len());
    // SAFETY: every pointer addresses a writable or readable buffer matching its declared length.
    assert_eq!(
        unsafe {
            C_EncryptMessage(
                session,
                (&raw mut params).cast::<std::ffi::c_void>(),
                ck_len(std::mem::size_of::<CK_GCM_MESSAGE_PARAMS>()),
                aad.as_mut_ptr(),
                ck_len(aad.len()),
                plaintext.as_mut_ptr(),
                ck_len(plaintext.len()),
                ciphertext.as_mut_ptr(),
                &raw mut ciphertext_len,
            )
        },
        CKR_OK
    );
    assert_eq!(ciphertext_len, ck_len(plaintext.len()));
    assert_eq!(ciphertext, plaintext);
    assert_eq!(iv, [0xA1; 12]);
    assert_eq!(tag, [0xB2; 16]);
    assert_eq!(C_MessageEncryptFinal(session), CKR_OK);

    // SAFETY: the mechanism and key handle remain valid through initialization.
    assert_eq!(
        unsafe { C_MessageDecryptInit(session, &raw mut mechanism, key) },
        CKR_OK
    );
    let mut decrypt_params = CK_GCM_MESSAGE_PARAMS {
        pIv: iv.as_mut_ptr(),
        ulIvLen: ck_len(iv.len()),
        ulIvFixedBits: 0,
        ivGenerator: CKG_NO_GENERATE,
        pTag: tag.as_mut_ptr(),
        ulTagBits: ck_len(tag.len() * 8),
    };
    let mut decrypted = vec![0_u8; ciphertext.len()];
    let mut decrypted_len = ck_len(decrypted.len());
    // SAFETY: every pointer addresses a writable or readable buffer matching its declared length.
    assert_eq!(
        unsafe {
            C_DecryptMessage(
                session,
                (&raw mut decrypt_params).cast::<std::ffi::c_void>(),
                ck_len(std::mem::size_of::<CK_GCM_MESSAGE_PARAMS>()),
                aad.as_mut_ptr(),
                ck_len(aad.len()),
                ciphertext.as_mut_ptr(),
                ck_len(ciphertext.len()),
                decrypted.as_mut_ptr(),
                &raw mut decrypted_len,
            )
        },
        CKR_OK
    );
    decrypted.truncate(ck_to_usize(decrypted_len));
    assert_eq!(decrypted, plaintext);
    assert_eq!(C_MessageDecryptFinal(session), CKR_OK);

    assert_eq!(C_CloseSession(session), CKR_OK);
    assert_eq!(C_Finalize(ptr::null_mut()), CKR_OK);
}

/// Deterministic stand-in for the KMS MAC: depends on the algorithm, the IV (GMAC) and the data
/// length, so a test can tell whether multi-part `Update` data was buffered into a single MAC
/// call and whether the caller's GMAC IV reached the backend.
fn fake_mac(algorithm: MacAlgorithm, data: &[u8]) -> Vec<u8> {
    let fill = u8::try_from(data.len()).unwrap_or(u8::MAX);
    match algorithm {
        MacAlgorithm::AesCmac => vec![fill; AES_CMAC_TAG_SIZE],
        MacAlgorithm::AesGmac { iv } => vec![fill ^ iv[0]; AES_GMAC_TAG_SIZE],
    }
}

/// `CKM_AES_CMAC` / `CKM_AES_GMAC` are listed with `CKF_SIGN | CKF_VERIFY` and AES key sizes.
#[test]
#[serial]
fn mac_mechanisms_report_sign_verify_and_key_sizes() {
    test_init();
    assert_eq!(C_Initialize(ptr::null_mut()), CKR_OK);
    for mechanism in [CKM_AES_CMAC, CKM_AES_GMAC] {
        assert!(SUPPORTED_SIGNATURE_MECHANISMS.contains(&mechanism));
        let mut info = CK_MECHANISM_INFO::default();
        // SAFETY: `info` is a valid, writable `CK_MECHANISM_INFO`.
        assert_eq!(
            unsafe { C_GetMechanismInfo(SLOT_ID, mechanism, &raw mut info) },
            CKR_OK
        );
        let flags = info.flags; // by value: `assert_eq!` would take a reference to a packed field
        assert_eq!(flags, CKF_SIGN | CKF_VERIFY);
        assert_eq!((info.ulMinKeySize, info.ulMaxKeySize), (16, 32));
    }
    assert_eq!(C_Finalize(ptr::null_mut()), CKR_OK);
}

/// Runs sign (one-shot, length query, too-small buffer, multi-part) and verify (one-shot,
/// multi-part, tampered, wrong length) with `mechanism` against `TestBackend`.
fn check_mac_sign_verify(mut mechanism: CK_MECHANISM, algorithm: MacAlgorithm) {
    test_init();
    assert_eq!(C_Initialize(ptr::null_mut()), CKR_OK);
    let mut session = CK_INVALID_HANDLE;
    // SAFETY: session output is a valid mutable handle, with standard serial-session arguments.
    assert_eq!(
        unsafe {
            C_OpenSession(
                SLOT_ID,
                CKF_SERIAL_SESSION,
                ptr::null_mut(),
                None,
                &raw mut session,
            )
        },
        CKR_OK
    );
    let key = test_generate_key(session);
    let mut data = b"abcd".to_vec();
    let expected = fake_mac(algorithm, &data);

    // SAFETY: the mechanism, data and output buffers outlive every call below and match the
    // lengths passed alongside them.
    unsafe {
        // One-shot sign, with a length query and a too-small buffer first.
        assert_eq!(C_SignInit(session, &raw mut mechanism, key), CKR_OK);
        let mut mac_len = 0;
        assert_eq!(
            C_Sign(
                session,
                data.as_mut_ptr(),
                ck_len(data.len()),
                ptr::null_mut(),
                &raw mut mac_len
            ),
            CKR_OK
        );
        assert_eq!(ck_to_usize(mac_len), expected.len());
        let mut mac = vec![0_u8; expected.len()];
        let mut small_len = ck_len(expected.len() - 1);
        assert_eq!(
            C_Sign(
                session,
                data.as_mut_ptr(),
                ck_len(data.len()),
                mac.as_mut_ptr(),
                &raw mut small_len
            ),
            CKR_BUFFER_TOO_SMALL
        );
        assert_eq!(
            C_Sign(
                session,
                data.as_mut_ptr(),
                ck_len(data.len()),
                mac.as_mut_ptr(),
                &raw mut mac_len
            ),
            CKR_OK
        );
        assert_eq!(mac, expected);

        // Multi-part sign buffers `Update` data, then issues one MAC over the 4 bytes.
        assert_eq!(C_SignInit(session, &raw mut mechanism, key), CKR_OK);
        let (mut first, mut second) = (b"ab".to_vec(), b"cd".to_vec());
        assert_eq!(
            C_SignUpdate(session, first.as_mut_ptr(), ck_len(first.len())),
            CKR_OK
        );
        assert_eq!(
            C_SignUpdate(session, second.as_mut_ptr(), ck_len(second.len())),
            CKR_OK
        );
        let mut multi_part_mac = vec![0_u8; expected.len()];
        let mut multi_part_len = ck_len(multi_part_mac.len());
        assert_eq!(
            C_SignFinal(
                session,
                multi_part_mac.as_mut_ptr(),
                &raw mut multi_part_len
            ),
            CKR_OK
        );
        assert_eq!(multi_part_mac, expected);

        // One-shot verify, then multi-part verify.
        assert_eq!(C_VerifyInit(session, &raw mut mechanism, key), CKR_OK);
        assert_eq!(
            C_Verify(
                session,
                data.as_mut_ptr(),
                ck_len(data.len()),
                mac.as_mut_ptr(),
                ck_len(mac.len())
            ),
            CKR_OK
        );
        assert_eq!(C_VerifyInit(session, &raw mut mechanism, key), CKR_OK);
        assert_eq!(
            C_VerifyUpdate(session, first.as_mut_ptr(), ck_len(first.len())),
            CKR_OK
        );
        assert_eq!(
            C_VerifyUpdate(session, second.as_mut_ptr(), ck_len(second.len())),
            CKR_OK
        );
        assert_eq!(
            C_VerifyFinal(session, mac.as_mut_ptr(), ck_len(mac.len())),
            CKR_OK
        );

        // A tampered MAC is `CKR_SIGNATURE_INVALID`; a MAC of the wrong size is
        // `CKR_SIGNATURE_LEN_RANGE`.
        let mut tampered = mac.clone();
        tampered[0] ^= 0xFF;
        assert_eq!(C_VerifyInit(session, &raw mut mechanism, key), CKR_OK);
        assert_eq!(
            C_Verify(
                session,
                data.as_mut_ptr(),
                ck_len(data.len()),
                tampered.as_mut_ptr(),
                ck_len(tampered.len())
            ),
            CKR_SIGNATURE_INVALID
        );
        assert_eq!(C_VerifyInit(session, &raw mut mechanism, key), CKR_OK);
        assert_eq!(
            C_Verify(
                session,
                data.as_mut_ptr(),
                ck_len(data.len()),
                mac.as_mut_ptr(),
                ck_len(mac.len() - 1)
            ),
            CKR_SIGNATURE_LEN_RANGE
        );
    }
    assert_eq!(C_CloseSession(session), CKR_OK);
    assert_eq!(C_Finalize(ptr::null_mut()), CKR_OK);
}

#[test]
#[serial]
fn aes_cmac_sign_verify_round_trip() {
    check_mac_sign_verify(
        CK_MECHANISM {
            mechanism: CKM_AES_CMAC,
            pParameter: ptr::null_mut(),
            ulParameterLen: 0,
        },
        MacAlgorithm::AesCmac,
    );
}

/// `CKM_AES_GMAC` (`CK_GCM_PARAMS`): the caller's IV reaches the backend and the 16-byte tag is
/// the signature.
#[test]
#[serial]
fn aes_gmac_sign_verify_round_trip() {
    let mut iv = [0x77_u8; 12];
    let mut params = CK_GCM_PARAMS {
        pIv: iv.as_mut_ptr(),
        ulIvLen: ck_len(iv.len()),
        ulIvBits: ck_len(iv.len() * 8),
        pAAD: ptr::null_mut(),
        ulAADLen: 0,
        ulTagBits: 128,
    };
    check_mac_sign_verify(
        CK_MECHANISM {
            mechanism: CKM_AES_GMAC,
            pParameter: (&raw mut params).cast::<std::ffi::c_void>(),
            ulParameterLen: ck_len(std::mem::size_of::<CK_GCM_PARAMS>()),
        },
        MacAlgorithm::AesGmac { iv },
    );
}

/// `C_GetAttributeValue` must not write past the caller-declared `ulValueLen`:
/// a too-small buffer yields `CKR_BUFFER_TOO_SMALL`, `CK_UNAVAILABLE_INFORMATION`
/// and untouched memory (PKCS#11 v2.40 §5.7).
#[test]
#[serial]
fn get_attribute_value_buffer_too_small_does_not_overflow() {
    test_init();
    assert_eq!(C_Initialize(ptr::null_mut()), CKR_OK);
    let mut session_h = CK_INVALID_HANDLE;
    assert_eq!(
        unsafe {
            C_OpenSession(
                SLOT_ID,
                CKF_SERIAL_SESSION,
                ptr::null_mut(),
                None,
                &raw mut session_h,
            )
        },
        CKR_OK
    );
    let key_handle = test_generate_key(session_h);

    // "Symmetric Key" is 13 bytes; declare only 4 and keep guard bytes after them.
    let mut buffer = [0xAA_u8; 32];
    let mut template = vec![CK_ATTRIBUTE {
        type_: CKA_LABEL,
        pValue: buffer.as_mut_ptr().cast::<std::ffi::c_void>(),
        ulValueLen: 4,
    }];
    assert_eq!(
        unsafe {
            C_GetAttributeValue(
                session_h,
                key_handle,
                template.as_mut_ptr(),
                ck_len(template.len()),
            )
        },
        CKR_BUFFER_TOO_SMALL
    );
    let unavailable_length = template[0].ulValueLen;
    assert_eq!(unavailable_length, CK_UNAVAILABLE_INFORMATION);
    assert!(buffer.iter().all(|b| *b == 0xAA), "buffer was written");

    // Size query then a correctly sized buffer still work.
    template[0].pValue = ptr::null_mut();
    assert_eq!(
        unsafe { C_GetAttributeValue(session_h, key_handle, template.as_mut_ptr(), 1) },
        CKR_OK
    );
    let required_length = template[0].ulValueLen;
    assert_eq!(required_length, 13);
    template[0].pValue = buffer.as_mut_ptr().cast::<std::ffi::c_void>();
    assert_eq!(
        unsafe { C_GetAttributeValue(session_h, key_handle, template.as_mut_ptr(), 1) },
        CKR_OK
    );
    assert_eq!(&buffer[..13], b"Symmetric Key");
    assert!(buffer[13..].iter().all(|b| *b == 0xAA));

    assert_eq!(C_CloseSession(session_h), CKR_OK);
    assert_eq!(C_Finalize(ptr::null_mut()), CKR_OK);
}

/// `C_Encrypt` must compare the caller's buffer size before overwriting it:
/// a too-small output buffer yields `CKR_BUFFER_TOO_SMALL` and untouched memory.
#[test]
#[serial]
fn encrypt_buffer_too_small_does_not_overflow() {
    test_init();
    assert_eq!(C_Initialize(ptr::null_mut()), CKR_OK);
    let mut session_h = CK_INVALID_HANDLE;
    assert_eq!(
        unsafe {
            C_OpenSession(
                SLOT_ID,
                CKF_SERIAL_SESSION,
                ptr::null_mut(),
                None,
                &raw mut session_h,
            )
        },
        CKR_OK
    );
    let key_handle = test_generate_key(session_h);

    let mut iv = [0_u8; AES_IV_SIZE];
    let mut mechanism = CK_MECHANISM {
        mechanism: CKM_AES_CBC_PAD,
        pParameter: iv.as_mut_ptr().cast::<std::ffi::c_void>(),
        ulParameterLen: ck_len(AES_IV_SIZE),
    };
    assert_eq!(
        unsafe { C_EncryptInit(session_h, &raw mut mechanism, key_handle) },
        CKR_OK
    );
    // The test backend returns plaintext.len() + 16 bytes; offer only 16.
    let mut plaintext = [0_u8; 16];
    let mut output = [0xAA_u8; 64];
    let mut output_len: CK_ULONG = 16;
    assert_eq!(
        unsafe {
            C_Encrypt(
                session_h,
                plaintext.as_mut_ptr(),
                ck_len(plaintext.len()),
                output.as_mut_ptr(),
                &raw mut output_len,
            )
        },
        CKR_BUFFER_TOO_SMALL
    );
    assert_eq!(output_len, 32);
    assert!(
        output.iter().all(|b| *b == 0xAA),
        "output buffer was written"
    );

    assert_eq!(C_CloseSession(session_h), CKR_OK);
    assert_eq!(C_Finalize(ptr::null_mut()), CKR_OK);
}

/// `C_Decrypt` with a too-small buffer must return `CKR_BUFFER_TOO_SMALL`, report the
/// required length in `pulDataLen` and keep the operation active for the retry
/// (PKCS#11 v3.0 §5.2).
#[test]
#[serial]
fn decrypt_buffer_too_small_reports_length_and_retry_succeeds() {
    test_init();
    assert_eq!(C_Initialize(ptr::null_mut()), CKR_OK);
    let mut session_h = CK_INVALID_HANDLE;
    assert_eq!(
        unsafe {
            C_OpenSession(
                SLOT_ID,
                CKF_SERIAL_SESSION,
                ptr::null_mut(),
                None,
                &raw mut session_h,
            )
        },
        CKR_OK
    );
    let key_handle = test_generate_key(session_h);

    let mut iv = [0_u8; AES_IV_SIZE];
    let mut mechanism = CK_MECHANISM {
        mechanism: CKM_AES_CBC_PAD,
        pParameter: iv.as_mut_ptr().cast::<std::ffi::c_void>(),
        ulParameterLen: ck_len(AES_IV_SIZE),
    };
    assert_eq!(
        unsafe { C_DecryptInit(session_h, &raw mut mechanism, key_handle) },
        CKR_OK
    );
    // The test backend returns 32 bytes of cleartext for AES-CBC; offer only 16.
    let mut ciphertext = [0_u8; 48];
    let mut output = [0xAA_u8; 32];
    let mut output_len: CK_ULONG = 16;
    assert_eq!(
        unsafe {
            C_Decrypt(
                session_h,
                ciphertext.as_mut_ptr(),
                ck_len(ciphertext.len()),
                output.as_mut_ptr(),
                &raw mut output_len,
            )
        },
        CKR_BUFFER_TOO_SMALL
    );
    assert_eq!(output_len, 32);
    assert!(
        output.iter().all(|b| *b == 0xAA),
        "output buffer was written"
    );

    // Retry with the reported length on the still-active operation.
    assert_eq!(
        unsafe {
            C_Decrypt(
                session_h,
                ciphertext.as_mut_ptr(),
                ck_len(ciphertext.len()),
                output.as_mut_ptr(),
                &raw mut output_len,
            )
        },
        CKR_OK
    );
    assert_eq!(output_len, 32);
    assert_eq!(output, [0_u8; 32]);

    assert_eq!(C_CloseSession(session_h), CKR_OK);
    assert_eq!(C_Finalize(ptr::null_mut()), CKR_OK);
}

/// `C_GenerateKey` must reject a null `phKey` instead of writing through it.
#[test]
#[serial]
fn generate_key_null_handle_pointer_is_rejected() {
    test_init();
    assert_eq!(C_Initialize(ptr::null_mut()), CKR_OK);
    let mut session_h = CK_INVALID_HANDLE;
    assert_eq!(
        unsafe {
            C_OpenSession(
                SLOT_ID,
                CKF_SERIAL_SESSION,
                ptr::null_mut(),
                None,
                &raw mut session_h,
            )
        },
        CKR_OK
    );
    let mut parameter = [0_u8; 16];
    let mut mechanism = CK_MECHANISM {
        mechanism: CKM_AES_KEY_GEN,
        pParameter: parameter.as_mut_ptr().cast::<std::ffi::c_void>(),
        ulParameterLen: 16,
    };
    // A complete, valid template so the call reaches the phKey write.
    let value_len: CK_ULONG = 16;
    let mut template = vec![
        CK_ATTRIBUTE {
            type_: CKA_KEY_TYPE,
            pValue: ck_ptr(&CKK_AES),
            ulValueLen: ck_len(size_of::<CK_KEY_TYPE>()),
        },
        CK_ATTRIBUTE {
            type_: CKA_LABEL,
            pValue: b"k".as_ptr().cast_mut().cast::<std::ffi::c_void>(),
            ulValueLen: 1,
        },
        CK_ATTRIBUTE {
            type_: CKA_VALUE_LEN,
            pValue: ck_ptr(&value_len),
            ulValueLen: ck_len(size_of::<CK_ULONG>()),
        },
    ];
    assert_eq!(
        unsafe {
            C_GenerateKey(
                session_h,
                &raw mut mechanism,
                template.as_mut_ptr(),
                ck_len(template.len()),
                ptr::null_mut(),
            )
        },
        CKR_ARGUMENTS_BAD
    );
    assert_eq!(C_CloseSession(session_h), CKR_OK);
    assert_eq!(C_Finalize(ptr::null_mut()), CKR_OK);
}

// ── Regression tests for issue #1076 ──────────────────────────────────────
// OpenSSH resolves the paired private key from a public key's `CKA_ID`
// (`<base>_pk`) before `C_SignInit`. The private key is stored under the base
// UID (`<base>`), so a `CKO_PRIVATE_KEY` search by the public key's id must
// resolve to the private key — not the public key — otherwise `C_SignInit`
// fails with `CKR_KEY_HANDLE_INVALID` (0x60 = 96).

/// Minimal in-memory private key used to populate `OBJECTS_STORE` directly,
/// bypassing the (empty) `TestBackend`.
struct DummyPrivateKey {
    remote_id: String,
}

impl PrivateKey for DummyPrivateKey {
    fn remote_id(&self) -> &str {
        &self.remote_id
    }

    fn sign(&self, _algorithm: &SignatureAlgorithm, _data: &[u8]) -> ModuleResult<Vec<u8>> {
        Ok(vec![0_u8; 64])
    }

    fn algorithm(&self) -> KeyAlgorithm {
        KeyAlgorithm::EccP256
    }

    fn key_size(&self) -> usize {
        256
    }

    fn pkcs8_der_bytes(&self) -> ModuleResult<Zeroizing<Vec<u8>>> {
        Ok(Zeroizing::new(vec![]))
    }

    fn rsa_public_exponent(&self) -> ModuleResult<Vec<u8>> {
        Err(ModuleError::FunctionNotSupported)
    }
}

/// Minimal in-memory public key used to populate `OBJECTS_STORE` directly.
struct DummyPublicKey {
    remote_id: String,
}

impl PublicKey for DummyPublicKey {
    fn remote_id(&self) -> &str {
        &self.remote_id
    }

    fn fingerprint(&self) -> &[u8] {
        &[]
    }

    fn verify(
        &self,
        _algorithm: &SignatureAlgorithm,
        _data: &[u8],
        _signature: &[u8],
    ) -> ModuleResult<()> {
        Err(ModuleError::FunctionNotSupported)
    }

    fn delete(self: Arc<Self>) {}

    fn algorithm(&self) -> KeyAlgorithm {
        KeyAlgorithm::EccP256
    }

    fn rsa_public_key(&self) -> ModuleResult<openssl::rsa::Rsa<openssl::pkey::Public>> {
        Err(ModuleError::FunctionNotSupported)
    }

    fn ec_point(&self) -> ModuleResult<Vec<u8>> {
        Err(ModuleError::FunctionNotSupported)
    }
}

/// Insert a private key (`<base>`) and its paired public key (`<base>_pk`)
/// directly into the global `OBJECTS_STORE`, returning the two handles.
fn insert_test_key_pair(base: &str) {
    let sk: Arc<dyn PrivateKey> = Arc::new(DummyPrivateKey {
        remote_id: base.to_owned(),
    });
    let pk: Arc<dyn PublicKey> = Arc::new(DummyPublicKey {
        remote_id: format!("{base}_pk"),
    });
    let mut store = OBJECTS_STORE.write().unwrap();
    store.upsert(Arc::new(Object::PrivateKey(sk)));
    store.upsert(Arc::new(Object::PublicKey(pk)));
}

/// Open a serial session on the test slot.
fn open_test_session() -> CK_SESSION_HANDLE {
    let mut handle = CK_INVALID_HANDLE;
    assert_eq!(
        unsafe {
            C_OpenSession(
                SLOT_ID,
                CKF_SERIAL_SESSION,
                ptr::null_mut(),
                None,
                &raw mut handle,
            )
        },
        CKR_OK
    );
    handle
}

/// Run a `C_FindObjectsInit`/`C_FindObjects`/`C_FindObjectsFinal` sequence for
/// the given class and `CKA_ID`, returning the matched object handles.
fn find_by_class_and_id(
    session: CK_SESSION_HANDLE,
    class: CK_OBJECT_CLASS,
    id: &[u8],
) -> Vec<CK_OBJECT_HANDLE> {
    let mut id = id.to_vec();
    let mut template = [
        CK_ATTRIBUTE {
            type_: CKA_CLASS,
            pValue: ck_ptr(&class),
            ulValueLen: ck_len(std::mem::size_of_val(&class)),
        },
        CK_ATTRIBUTE {
            type_: CKA_ID,
            pValue: id.as_mut_ptr().cast::<std::ffi::c_void>(),
            ulValueLen: ck_len(id.len()),
        },
    ];
    assert_eq!(
        unsafe { C_FindObjectsInit(session, template.as_mut_ptr(), ck_len(template.len())) },
        CKR_OK
    );
    let mut objects = [CK_OBJECT_HANDLE::default(); 8];
    let mut count: CK_ULONG = 0;
    assert_eq!(
        unsafe {
            C_FindObjects(
                session,
                objects.as_mut_ptr(),
                ck_len(objects.len()),
                &raw mut count,
            )
        },
        CKR_OK
    );
    assert_eq!(C_FindObjectsFinal(session), CKR_OK);
    objects[..ck_to_usize(count)].to_vec()
}

/// Assert that `handle` refers to a private key in the store.
fn assert_is_private_key(handle: CK_OBJECT_HANDLE) {
    let store = OBJECTS_STORE.read().unwrap();
    let object = store.get_using_handle(handle).unwrap();
    assert!(
        matches!(object.as_ref(), Object::PrivateKey(_)),
        "expected handle {handle} to be a private key, got {}",
        object.name()
    );
}

/// Issue #1076: a `CKO_PRIVATE_KEY` search by the *public* key's `CKA_ID`
/// (`<base>_pk`) must resolve to the private key, and `C_SignInit` must succeed.
#[test]
#[serial]
fn find_private_key_by_public_key_id_then_sign() {
    test_init();
    assert_eq!(C_Initialize(ptr::null_mut()), CKR_OK);
    insert_test_key_pair("issue1076");
    let session = open_test_session();

    let handles = find_by_class_and_id(session, CKO_PRIVATE_KEY, b"issue1076_pk");
    assert_eq!(handles.len(), 1, "expected exactly one private key handle");
    assert_is_private_key(handles[0]);

    // C_SignInit must accept the private-key handle (previously CKR_KEY_HANDLE_INVALID).
    let mut mechanism = CK_MECHANISM {
        mechanism: CKM_ECDSA,
        pParameter: ptr::null_mut(),
        ulParameterLen: 0,
    };
    assert_eq!(
        unsafe { C_SignInit(session, &raw mut mechanism, handles[0]) },
        CKR_OK
    );

    assert_eq!(C_CloseSession(session), CKR_OK);
    assert_eq!(C_Finalize(ptr::null_mut()), CKR_OK);
}

/// `CKM_SHA{256,384,512}_RSA_PKCS_PSS` are listed with `CKF_SIGN | CKF_VERIFY`; the SHA-1 and
/// SHA-224 hash-and-sign PSS mechanisms are not supported.
#[test]
#[serial]
fn hash_and_sign_pss_mechanisms_are_advertised() {
    test_init();
    assert_eq!(C_Initialize(ptr::null_mut()), CKR_OK);
    for mechanism in [
        CKM_SHA256_RSA_PKCS_PSS,
        CKM_SHA384_RSA_PKCS_PSS,
        CKM_SHA512_RSA_PKCS_PSS,
    ] {
        assert!(SUPPORTED_SIGNATURE_MECHANISMS.contains(&mechanism));
        let mut info = CK_MECHANISM_INFO::default();
        // SAFETY: `info` is a valid, writable `CK_MECHANISM_INFO`.
        assert_eq!(
            unsafe { C_GetMechanismInfo(SLOT_ID, mechanism, &raw mut info) },
            CKR_OK
        );
        let flags = info.flags; // by value: `assert_eq!` would take a reference to a packed field
        assert_eq!(flags, CKF_SIGN | CKF_VERIFY);
    }
    for mechanism in [CKM_SHA1_RSA_PKCS_PSS, CKM_SHA224_RSA_PKCS_PSS] {
        let mut info = CK_MECHANISM_INFO::default();
        // SAFETY: `info` is a valid, writable `CK_MECHANISM_INFO`.
        assert_eq!(
            unsafe { C_GetMechanismInfo(SLOT_ID, mechanism, &raw mut info) },
            CKR_MECHANISM_INVALID
        );
    }
    assert_eq!(C_Finalize(ptr::null_mut()), CKR_OK);
}

/// `CKM_ECDSA_SHA{256,384,512}` are listed with `CKF_SIGN | CKF_VERIFY` (pkcs11-provider signs
/// TLS handshakes with them, #1833); `CKM_ECDSA_SHA1`/`CKM_ECDSA_SHA224` are not supported.
#[test]
#[serial]
fn hash_and_sign_ecdsa_mechanisms_are_advertised() {
    test_init();
    assert_eq!(C_Initialize(ptr::null_mut()), CKR_OK);
    for mechanism in [CKM_ECDSA_SHA256, CKM_ECDSA_SHA384, CKM_ECDSA_SHA512] {
        assert!(SUPPORTED_SIGNATURE_MECHANISMS.contains(&mechanism));
        let mut info = CK_MECHANISM_INFO::default();
        // SAFETY: `info` is a valid, writable `CK_MECHANISM_INFO`.
        assert_eq!(
            unsafe { C_GetMechanismInfo(SLOT_ID, mechanism, &raw mut info) },
            CKR_OK
        );
        let flags = info.flags; // by value: `assert_eq!` would take a reference to a packed field
        assert_eq!(flags, CKF_SIGN | CKF_VERIFY);
    }
    for mechanism in [CKM_ECDSA_SHA1, CKM_ECDSA_SHA224] {
        let mut info = CK_MECHANISM_INFO::default();
        // SAFETY: `info` is a valid, writable `CK_MECHANISM_INFO`.
        assert_eq!(
            unsafe { C_GetMechanismInfo(SLOT_ID, mechanism, &raw mut info) },
            CKR_MECHANISM_INVALID
        );
    }
    assert_eq!(C_Finalize(ptr::null_mut()), CKR_OK);
}

/// `C_SignInit`/`C_VerifyInit` accept `CKM_SHA256_RSA_PKCS_PSS` with a matching `hashAlg` and
/// reject a mismatched one with `CKR_MECHANISM_INVALID`, leaving no operation active.
#[test]
#[serial]
fn hash_and_sign_pss_init_checks_hash_alg() {
    test_init();
    assert_eq!(C_Initialize(ptr::null_mut()), CKR_OK);
    insert_test_key_pair("pss_hashed");
    let session = open_test_session();
    let sk = find_by_class_and_id(session, CKO_PRIVATE_KEY, b"pss_hashed");
    let pk = find_by_class_and_id(session, CKO_PUBLIC_KEY, b"pss_hashed_pk");
    assert_eq!((sk.len(), pk.len()), (1, 1));

    let pss = |params: &mut CK_RSA_PKCS_PSS_PARAMS| CK_MECHANISM {
        mechanism: CKM_SHA256_RSA_PKCS_PSS,
        pParameter: ptr::from_mut(params).cast(),
        ulParameterLen: ck_len(std::mem::size_of::<CK_RSA_PKCS_PSS_PARAMS>()),
    };
    let mut mismatched = CK_RSA_PKCS_PSS_PARAMS {
        hashAlg: CKM_SHA384,
        mgf: CKG_MGF1_SHA256,
        sLen: 32,
    };
    let mut matching = CK_RSA_PKCS_PSS_PARAMS {
        hashAlg: CKM_SHA256,
        ..mismatched
    };

    // SAFETY: the mechanisms point at live, correctly sized `CK_RSA_PKCS_PSS_PARAMS`.
    unsafe {
        let mut mechanism = pss(&mut mismatched);
        assert_eq!(
            C_SignInit(session, &raw mut mechanism, sk[0]),
            CKR_MECHANISM_INVALID
        );
        assert_eq!(
            C_VerifyInit(session, &raw mut mechanism, pk[0]),
            CKR_MECHANISM_INVALID
        );
        // the rejected init left no active operation behind
        let mut mechanism = pss(&mut matching);
        assert_eq!(C_SignInit(session, &raw mut mechanism, sk[0]), CKR_OK);
        assert_eq!(C_VerifyInit(session, &raw mut mechanism, pk[0]), CKR_OK);
    }

    assert_eq!(C_CloseSession(session), CKR_OK);
    assert_eq!(C_Finalize(ptr::null_mut()), CKR_OK);
}

/// `C_MessageSignInit` only supports `CKM_EDDSA`: any other mechanism is rejected with
/// `CKR_FUNCTION_NOT_SUPPORTED`, even when its parameters are absent (PSS without
/// `CK_RSA_PKCS_PSS_PARAMS` used to yield a parameter error instead).
#[test]
#[serial]
fn message_sign_init_rejects_non_eddsa_before_parsing_parameters() {
    test_init();
    assert_eq!(C_Initialize(ptr::null_mut()), CKR_OK);
    insert_test_key_pair("msg_sign_pss");
    let session = open_test_session();
    let handles = find_by_class_and_id(session, CKO_PRIVATE_KEY, b"msg_sign_pss");
    assert_eq!(handles.len(), 1, "expected exactly one private key handle");

    for mechanism_type in [CKM_RSA_PKCS_PSS, CKM_ECDSA] {
        let mut mechanism = CK_MECHANISM {
            mechanism: mechanism_type,
            pParameter: ptr::null_mut(),
            ulParameterLen: 0,
        };
        assert_eq!(
            unsafe { C_MessageSignInit(session, &raw mut mechanism, handles[0]) },
            CKR_FUNCTION_NOT_SUPPORTED,
            "mechanism {mechanism_type:#x}"
        );
    }

    assert_eq!(C_CloseSession(session), CKR_OK);
    assert_eq!(C_Finalize(ptr::null_mut()), CKR_OK);
}

/// Regression: a `CKO_PRIVATE_KEY` search by the private key's own id resolves
/// to the private key.
#[test]
#[serial]
fn find_private_key_by_own_id() {
    test_init();
    assert_eq!(C_Initialize(ptr::null_mut()), CKR_OK);
    insert_test_key_pair("own_id_sk");
    let session = open_test_session();

    let handles = find_by_class_and_id(session, CKO_PRIVATE_KEY, b"own_id_sk");
    assert_eq!(handles.len(), 1);
    assert_is_private_key(handles[0]);

    assert_eq!(C_CloseSession(session), CKR_OK);
    assert_eq!(C_Finalize(ptr::null_mut()), CKR_OK);
}

/// Regression: a `CKO_PUBLIC_KEY` search by the public key's own id resolves to
/// the public key.
#[test]
#[serial]
fn find_public_key_by_own_id() {
    test_init();
    assert_eq!(C_Initialize(ptr::null_mut()), CKR_OK);
    insert_test_key_pair("pub_own_id");
    let session = open_test_session();

    let handles = find_by_class_and_id(session, CKO_PUBLIC_KEY, b"pub_own_id_pk");
    assert_eq!(handles.len(), 1);
    let store = OBJECTS_STORE.read().unwrap();
    let object = store.get_using_handle(handles[0]).unwrap();
    assert!(matches!(object.as_ref(), Object::PublicKey(_)));
    drop(store);

    assert_eq!(C_CloseSession(session), CKR_OK);
    assert_eq!(C_Finalize(ptr::null_mut()), CKR_OK);
}

/// A class-scoped search never returns a wrong-class object: searching for a
/// `CKO_PUBLIC_KEY` using the private key's id must return no object.
#[test]
#[serial]
fn find_public_key_by_private_key_id_returns_empty() {
    test_init();
    assert_eq!(C_Initialize(ptr::null_mut()), CKR_OK);
    insert_test_key_pair("class_mismatch");
    let session = open_test_session();

    let handles = find_by_class_and_id(session, CKO_PUBLIC_KEY, b"class_mismatch");
    assert!(
        handles.is_empty(),
        "class-mismatched search must return no object, got {handles:?}"
    );

    assert_eq!(C_CloseSession(session), CKR_OK);
    assert_eq!(C_Finalize(ptr::null_mut()), CKR_OK);
}

/// A search for a non-existent id returns no object and no error.
#[test]
#[serial]
fn find_private_key_by_unknown_id_returns_empty() {
    test_init();
    assert_eq!(C_Initialize(ptr::null_mut()), CKR_OK);
    insert_test_key_pair("present");
    let session = open_test_session();

    let handles = find_by_class_and_id(session, CKO_PRIVATE_KEY, b"does_not_exist");
    assert_eq!(handles.len(), 0);

    assert_eq!(C_CloseSession(session), CKR_OK);
    assert_eq!(C_Finalize(ptr::null_mut()), CKR_OK);
}

// ── Regression tests for issue #1111 ──────────────────────────────────────
// When `find_all_objects` (single system tags) misses the private key, a
// `CKO_PRIVATE_KEY` search by `CKA_ID` must fall back to the backend's
// `find_all_private_keys` (user-scoped combined tags like `["ssh-auth", "_sk"]`)
// rather than silently returning zero objects.

/// Test backend that returns a single named private key from
/// `find_all_private_keys`, with everything else empty. Used to simulate the
/// scenario where the KMS locate by system tags (`["_sk"]`) misses a key but
/// the user-tag-based locate (`["ssh-auth", "_sk"]`) succeeds.
struct FallbackBackend {
    private_key_id: String,
}

impl Backend for FallbackBackend {
    fn token_label(&self) -> [u8; 32] {
        *b"Fallback test token             "
    }

    fn token_manufacturer_id(&self) -> [u8; 32] {
        *b"Test manufacturer               "
    }

    fn token_model(&self) -> [u8; 16] {
        *b"test model      "
    }

    fn token_serial_number(&self) -> [u8; 16] {
        *b"1234567890abcdef"
    }

    fn library_description(&self) -> [u8; 32] {
        *b"Fallback test library           "
    }

    fn library_version(&self) -> Version {
        Version { major: 1, minor: 0 }
    }

    fn find_certificate(
        &self,
        _query: SearchOptions,
    ) -> ModuleResult<Option<Arc<dyn Certificate>>> {
        Ok(None)
    }

    fn find_all_certificates(&self) -> ModuleResult<Vec<Arc<dyn Certificate>>> {
        Ok(vec![])
    }

    fn find_private_key(&self, _query: SearchOptions) -> ModuleResult<Arc<dyn PrivateKey>> {
        Err(ModuleError::FunctionNotSupported)
    }

    fn find_all_private_keys(&self) -> ModuleResult<Vec<Arc<dyn PrivateKey>>> {
        Ok(vec![Arc::new(DummyPrivateKey {
            remote_id: self.private_key_id.clone(),
        })])
    }

    fn find_public_key(&self, _query: SearchOptions) -> ModuleResult<Arc<dyn PublicKey>> {
        Err(ModuleError::FunctionNotSupported)
    }

    fn find_all_public_keys(&self) -> ModuleResult<Vec<Arc<dyn PublicKey>>> {
        Ok(vec![])
    }

    fn find_data_object(&self, _query: SearchOptions) -> ModuleResult<Option<Arc<dyn DataObject>>> {
        Ok(None)
    }

    fn find_all_data_objects(&self) -> ModuleResult<Vec<Arc<dyn DataObject>>> {
        Ok(vec![])
    }

    fn find_symmetric_key(&self, _query: SearchOptions) -> ModuleResult<Arc<dyn SymmetricKey>> {
        Err(ModuleError::FunctionNotSupported)
    }

    fn find_all_symmetric_keys(&self) -> ModuleResult<Vec<Arc<dyn SymmetricKey>>> {
        Ok(vec![])
    }

    fn find_all_objects(&self) -> ModuleResult<Vec<Arc<Object>>> {
        Ok(vec![])
    }

    fn generate_key(
        &self,
        _algorithm: KeyAlgorithm,
        _key_length: usize,
        _sensitive: bool,
        _label: Option<&str>,
    ) -> ModuleResult<Arc<dyn SymmetricKey>> {
        Ok(Arc::new(DummySymKey {}))
    }

    fn create_object(&self, label: &str, data: &[u8]) -> ModuleResult<Arc<dyn DataObject>> {
        Ok(Arc::new(DummyDataObject::new(label, data)))
    }

    fn revoke_object(&self, _remote_id: &str) -> ModuleResult<()> {
        Ok(())
    }

    fn destroy_object(&self, _remote_id: &str) -> ModuleResult<()> {
        Ok(())
    }

    fn encrypt(&self, _encrypt_ctx: &EncryptContext, cleartext: Vec<u8>) -> ModuleResult<Vec<u8>> {
        Ok(vec![0; cleartext.len() + AES_IV_SIZE])
    }

    fn decrypt(
        &self,
        _decrypt_ctx: &DecryptContext,
        _data: Vec<u8>,
    ) -> ModuleResult<Zeroizing<Vec<u8>>> {
        Ok(Zeroizing::new(vec![0; 32]))
    }

    fn remote_sign(
        &self,
        _remote_id: &str,
        _algorithm: &SignatureAlgorithm,
        _data: &[u8],
        _key_algorithm: KeyAlgorithm,
    ) -> ModuleResult<Vec<u8>> {
        Err(ModuleError::FunctionNotSupported)
    }

    fn remote_verify(
        &self,
        _remote_id: &str,
        _algorithm: &SignatureAlgorithm,
        _data: &[u8],
        _signature: &[u8],
        _key_algorithm: KeyAlgorithm,
    ) -> ModuleResult<()> {
        Err(ModuleError::FunctionNotSupported)
    }
}

/// Register a backend whose `find_all_private_keys` returns the given key id
/// and whose other `find_all_*` methods return empty sets.
fn register_fallback_backend(key_id: &str) {
    register_backend(Box::new(FallbackBackend {
        private_key_id: key_id.to_owned(),
    }));
}

/// Issue #1111 — happy path: the store is empty after `find_all_objects`
/// (single system tags missed the key) but the backend fallback
/// (`find_all_private_keys` → user-scoped combined tags) finds the private
/// key.  A `CKO_PRIVATE_KEY` search by the *public* key's `CKA_ID`
/// (`<base>_pk`) — the exact pattern OpenSSH uses — must resolve to the
/// private key handle, and `C_SignInit` must accept it.
#[test]
#[serial]
fn fallback_finds_private_key_by_public_key_id() {
    test_init();
    register_fallback_backend("fb1_sk");
    assert_eq!(C_Initialize(ptr::null_mut()), CKR_OK);
    let session = open_test_session();

    // Search with the public key's CKA_ID — has _pk suffix.
    let handles = find_by_class_and_id(session, CKO_PRIVATE_KEY, b"fb1_sk_pk");
    assert_eq!(
        handles.len(),
        1,
        "fallback should find the private key via _pk suffix stripping"
    );
    assert_is_private_key(handles[0]);

    // C_SignInit must accept the handle resolved via the fallback.
    let mut mechanism = CK_MECHANISM {
        mechanism: CKM_ECDSA,
        pParameter: ptr::null_mut(),
        ulParameterLen: 0,
    };
    assert_eq!(
        unsafe { C_SignInit(session, &raw mut mechanism, handles[0]) },
        CKR_OK
    );

    assert_eq!(C_CloseSession(session), CKR_OK);
    assert_eq!(C_Finalize(ptr::null_mut()), CKR_OK);
}

/// Issue #1111 — a `CKO_PRIVATE_KEY` search by the private key's **own**
/// (base) id also succeeds through the fallback when the initial store
/// lookup fails.
#[test]
#[serial]
fn fallback_finds_private_key_by_own_id() {
    test_init();
    register_fallback_backend("fb2_sk");
    assert_eq!(C_Initialize(ptr::null_mut()), CKR_OK);
    let session = open_test_session();

    // Search with the exact base id — no _pk suffix.
    let handles = find_by_class_and_id(session, CKO_PRIVATE_KEY, b"fb2_sk");
    assert_eq!(
        handles.len(),
        1,
        "fallback should find the private key by exact base id"
    );
    assert_is_private_key(handles[0]);

    assert_eq!(C_CloseSession(session), CKR_OK);
    assert_eq!(C_Finalize(ptr::null_mut()), CKR_OK);
}

/// Issue #1111 — when BOTH the initial store lookup and the backend fallback
/// return nothing, a `CKO_PRIVATE_KEY` search returns zero objects (not an
/// error).  This is the graceful-degradation path.
#[test]
#[serial]
fn fallback_returns_zero_when_backend_also_empty() {
    test_init();
    // Use the default TestBackend which returns empty for everything.
    assert_eq!(C_Initialize(ptr::null_mut()), CKR_OK);
    let session = open_test_session();

    let handles = find_by_class_and_id(session, CKO_PRIVATE_KEY, b"no_such_key_pk");
    assert!(
        handles.is_empty(),
        "search for non-existent key must return 0 objects, got {handles:?}",
    );

    assert_eq!(C_CloseSession(session), CKR_OK);
    assert_eq!(C_Finalize(ptr::null_mut()), CKR_OK);
}

/// Issue #1111 — the fallback is only triggered for `CKO_PRIVATE_KEY` searches.
/// A `CKO_PUBLIC_KEY` search by id must NOT trigger the fallback (the fallback
/// guard is `search_class == CKO_PRIVATE_KEY`), so a missing public key still
/// returns zero objects.
#[test]
#[serial]
fn no_fallback_for_non_private_key_class() {
    test_init();
    // Register a fallback backend to confirm it is NOT consulted for
    // CKO_PUBLIC_KEY searches.
    register_fallback_backend("fb3_sk");
    assert_eq!(C_Initialize(ptr::null_mut()), CKR_OK);
    let session = open_test_session();

    let handles = find_by_class_and_id(session, CKO_PUBLIC_KEY, b"fb3_sk_pk");
    assert!(
        handles.is_empty(),
        "CKO_PUBLIC_KEY search must not trigger the CKO_PRIVATE_KEY-only fallback"
    );

    assert_eq!(C_CloseSession(session), CKR_OK);
    assert_eq!(C_Finalize(ptr::null_mut()), CKR_OK);
}

/// Symmetric key whose KMS protection attributes are chosen by the test.
struct ProtectedSymKey {
    id: String,
    protection: KeyProtection,
}

impl SymmetricKey for ProtectedSymKey {
    fn remote_id(&self) -> &str {
        &self.id
    }

    fn algorithm(&self) -> KeyAlgorithm {
        KeyAlgorithm::Aes256
    }

    fn key_size(&self) -> usize {
        256
    }

    fn protection(&self) -> KeyProtection {
        self.protection
    }

    fn raw_bytes(&self) -> ModuleResult<Zeroizing<Vec<u8>>> {
        Ok(Zeroizing::new(vec![7_u8; 32]))
    }
}

/// `CKA_VALUE` of a sensitive or non-extractable secret key must not leave the module
/// (PKCS#11 v2.40 §4.9, §5.7): `CKR_ATTRIBUTE_SENSITIVE`, `ulValueLen` set to
/// `CK_UNAVAILABLE_INFORMATION`, and the remaining attributes of the template still served.
#[test]
#[serial]
fn get_attribute_value_protects_sensitive_secret_key() {
    test_init();
    assert_eq!(C_Initialize(ptr::null_mut()), CKR_OK);
    let session_h = open_test_session();

    let protected = |protection: KeyProtection| {
        OBJECTS_STORE
            .write()
            .unwrap()
            .upsert(Arc::new(Object::SymmetricKey(Arc::new(ProtectedSymKey {
                id: format!("protected_sym_key_{protection:?}"),
                protection,
            }))))
    };
    let read_value_and_sensitive = |handle: CK_OBJECT_HANDLE| {
        let mut value = [0_u8; 64];
        let mut sensitive = [0xAA_u8; 1];
        let mut template = [
            CK_ATTRIBUTE {
                type_: CKA_VALUE,
                pValue: value.as_mut_ptr().cast::<std::ffi::c_void>(),
                ulValueLen: 64,
            },
            CK_ATTRIBUTE {
                type_: CKA_SENSITIVE,
                pValue: sensitive.as_mut_ptr().cast::<std::ffi::c_void>(),
                ulValueLen: 1,
            },
        ];
        let rv = unsafe { C_GetAttributeValue(session_h, handle, template.as_mut_ptr(), 2) };
        (rv, template[0].ulValueLen, value, sensitive[0])
    };

    for protection in [
        KeyProtection {
            sensitive: Some(true),
            ..KeyProtection::default()
        },
        KeyProtection {
            extractable: Some(false),
            ..KeyProtection::default()
        },
        KeyProtection {
            never_extractable: Some(true),
            ..KeyProtection::default()
        },
    ] {
        let (rv, value_len, value, _) = read_value_and_sensitive(protected(protection));
        assert_eq!(rv, CKR_ATTRIBUTE_SENSITIVE, "{protection:?}");
        assert_eq!(value_len, CK_UNAVAILABLE_INFORMATION, "{protection:?}");
        assert!(
            value.iter().all(|b| *b == 0),
            "{protection:?}: value leaked"
        );
    }

    // The remaining attributes are still served alongside the sensitive one.
    let (_, _, _, sensitive) = read_value_and_sensitive(protected(KeyProtection {
        sensitive: Some(true),
        ..KeyProtection::default()
    }));
    assert_eq!(sensitive, 1);

    // Non-sensitive, extractable (KMS defaults): the bytes are returned.
    let (rv, value_len, value, sensitive) =
        read_value_and_sensitive(protected(KeyProtection::default()));
    assert_eq!(rv, CKR_OK);
    assert_eq!(value_len, 32);
    assert_eq!(&value[..32], &[7_u8; 32]);
    assert_eq!(sensitive, 0);

    assert_eq!(C_CloseSession(session_h), CKR_OK);
    assert_eq!(C_Finalize(ptr::null_mut()), CKR_OK);
}

// ── Regression tests for issue #1835 ──────────────────────────────────────
// `C_SignInit`/`C_VerifyInit` immediately followed by `C_SignFinal`/`C_VerifyFinal` (no `Update`)
// is the empty message, and any final call other than a length query or `CKR_BUFFER_TOO_SMALL`
// ends the operation (PKCS#11 v3.1 §5.13.4, §5.15.4).

/// Private key whose "signature" is SHA-512 of the data: deterministic, data-dependent and
/// 64 bytes long like Ed25519. `fail` makes every signature fail.
struct DigestTestPrivateKey {
    remote_id: String,
    algorithm: KeyAlgorithm,
    fail: bool,
}

impl PrivateKey for DigestTestPrivateKey {
    fn remote_id(&self) -> &str {
        &self.remote_id
    }

    fn sign(&self, _algorithm: &SignatureAlgorithm, data: &[u8]) -> ModuleResult<Vec<u8>> {
        if self.fail {
            return Err(ModuleError::FunctionNotSupported);
        }
        Ok(openssl::sha::sha512(data).to_vec())
    }

    fn algorithm(&self) -> KeyAlgorithm {
        self.algorithm
    }

    fn key_size(&self) -> usize {
        256
    }

    fn pkcs8_der_bytes(&self) -> ModuleResult<Zeroizing<Vec<u8>>> {
        Ok(Zeroizing::new(vec![]))
    }

    fn rsa_public_exponent(&self) -> ModuleResult<Vec<u8>> {
        Err(ModuleError::FunctionNotSupported)
    }
}

/// Public key accepting exactly the signatures of [`DigestTestPrivateKey`].
struct DigestTestPublicKey {
    remote_id: String,
}

impl PublicKey for DigestTestPublicKey {
    fn remote_id(&self) -> &str {
        &self.remote_id
    }

    fn fingerprint(&self) -> &[u8] {
        &[]
    }

    fn verify(
        &self,
        _algorithm: &SignatureAlgorithm,
        data: &[u8],
        signature: &[u8],
    ) -> ModuleResult<()> {
        if signature == openssl::sha::sha512(data) {
            Ok(())
        } else {
            Err(ModuleError::SignatureInvalid)
        }
    }

    fn delete(self: Arc<Self>) {}

    fn algorithm(&self) -> KeyAlgorithm {
        KeyAlgorithm::Ed25519
    }

    fn rsa_public_key(&self) -> ModuleResult<openssl::rsa::Rsa<openssl::pkey::Public>> {
        Err(ModuleError::FunctionNotSupported)
    }

    fn ec_point(&self) -> ModuleResult<Vec<u8>> {
        Err(ModuleError::FunctionNotSupported)
    }
}

/// Initializes the module, opens a session and stores a [`DigestTestPrivateKey`] /
/// [`DigestTestPublicKey`] pair; returns `(session, private key, public key)` handles.
fn digest_key_session(
    base: &str,
    algorithm: KeyAlgorithm,
    fail: bool,
) -> (CK_SESSION_HANDLE, CK_OBJECT_HANDLE, CK_OBJECT_HANDLE) {
    test_init();
    assert_eq!(C_Initialize(ptr::null_mut()), CKR_OK);
    let session = open_test_session();
    let mut store = OBJECTS_STORE.write().unwrap();
    let private_key = store.upsert(Arc::new(Object::PrivateKey(Arc::new(
        DigestTestPrivateKey {
            remote_id: base.to_owned(),
            algorithm,
            fail,
        },
    ))));
    let public_key = store.upsert(Arc::new(Object::PublicKey(Arc::new(DigestTestPublicKey {
        remote_id: format!("{base}_pk"),
    }))));
    (session, private_key, public_key)
}

fn no_parameter_mechanism(mechanism: CK_MECHANISM_TYPE) -> CK_MECHANISM {
    CK_MECHANISM {
        mechanism,
        pParameter: ptr::null_mut(),
        ulParameterLen: 0,
    }
}

fn close_test_session(session: CK_SESSION_HANDLE) {
    assert_eq!(C_CloseSession(session), CKR_OK);
    assert_eq!(C_Finalize(ptr::null_mut()), CKR_OK);
}

/// `C_SignInit` + `C_SignFinal` signs the empty message (it used to return
/// `CKR_OPERATION_NOT_INITIALIZED` and leave the operation active), for the fixed-length
/// (`EdDSA`) and the variable-length (`ECDSA`, cached signature) paths. An empty or NULL
/// `C_SignUpdate` and a one-shot `C_Sign` of the empty message (non-null or NULL `pData`) agree.
#[test]
#[serial]
fn sign_final_without_update_signs_empty_message() {
    let expected = openssl::sha::sha512(b"").to_vec();
    for (mechanism_type, algorithm) in [
        (CKM_EDDSA, KeyAlgorithm::Ed25519),
        (CKM_ECDSA, KeyAlgorithm::EccP256),
    ] {
        let (session, key, _) =
            digest_key_session(&format!("empty_sign_{mechanism_type}"), algorithm, false);
        let mut mechanism = no_parameter_mechanism(mechanism_type);
        let mut empty = Vec::<u8>::new();
        let mut signature = vec![0_u8; expected.len()];
        // SAFETY: the mechanism, data and output buffers outlive every call and match the
        // lengths passed alongside them.
        unsafe {
            assert_eq!(C_SignInit(session, &raw mut mechanism, key), CKR_OK);
            let mut len = 0;
            assert_eq!(C_SignFinal(session, ptr::null_mut(), &raw mut len), CKR_OK);
            assert_eq!(ck_to_usize(len), expected.len());
            assert_eq!(
                C_SignFinal(session, signature.as_mut_ptr(), &raw mut len),
                CKR_OK
            );
            assert_eq!(signature, expected, "mechanism {mechanism_type:#x}");

            // The operation ended: a new one starts.
            assert_eq!(C_SignInit(session, &raw mut mechanism, key), CKR_OK);
            assert_eq!(C_SignUpdate(session, empty.as_mut_ptr(), 0), CKR_OK);
            assert_eq!(C_SignUpdate(session, ptr::null_mut(), 0), CKR_OK);
            signature.fill(0);
            assert_eq!(
                C_SignFinal(session, signature.as_mut_ptr(), &raw mut len),
                CKR_OK
            );
            assert_eq!(signature, expected, "mechanism {mechanism_type:#x}");

            for data in [empty.as_mut_ptr(), ptr::null_mut()] {
                assert_eq!(C_SignInit(session, &raw mut mechanism, key), CKR_OK);
                signature.fill(0);
                assert_eq!(
                    C_Sign(session, data, 0, signature.as_mut_ptr(), &raw mut len),
                    CKR_OK
                );
                assert_eq!(signature, expected, "mechanism {mechanism_type:#x}");
            }
        }
        close_test_session(session);
    }
}

/// A too-small buffer on `C_SignFinal` of the empty message reports the length and keeps the
/// operation active; the retry signs and ends it.
#[test]
#[serial]
fn sign_final_empty_message_buffer_too_small_keeps_operation() {
    let (session, key, _) = digest_key_session("empty_sign_small", KeyAlgorithm::Ed25519, false);
    let mut mechanism = no_parameter_mechanism(CKM_EDDSA);
    let mut signature = vec![0_u8; 64];
    // SAFETY: the mechanism and output buffer outlive every call; `len` never exceeds the buffer.
    unsafe {
        assert_eq!(C_SignInit(session, &raw mut mechanism, key), CKR_OK);
        let mut len = 63;
        assert_eq!(
            C_SignFinal(session, signature.as_mut_ptr(), &raw mut len),
            CKR_BUFFER_TOO_SMALL
        );
        assert_eq!(len, 64);
        assert_eq!(
            C_SignInit(session, &raw mut mechanism, key),
            CKR_OPERATION_ACTIVE
        );
        assert_eq!(
            C_SignFinal(session, signature.as_mut_ptr(), &raw mut len),
            CKR_OK
        );
        assert_eq!(signature, openssl::sha::sha512(b""));
        assert_eq!(C_SignInit(session, &raw mut mechanism, key), CKR_OK);
    }
    close_test_session(session);
}

/// A failing `C_SignFinal` ends the operation: the next `C_SignInit` succeeds instead of
/// returning `CKR_OPERATION_ACTIVE`.
#[test]
#[serial]
fn sign_final_failure_terminates_operation() {
    let (session, key, _) = digest_key_session("empty_sign_fail", KeyAlgorithm::Ed25519, true);
    let mut mechanism = no_parameter_mechanism(CKM_EDDSA);
    let mut signature = vec![0_u8; 64];
    let mut len = ck_len(signature.len());
    // SAFETY: the mechanism and output buffer outlive every call and match `len`.
    unsafe {
        assert_eq!(C_SignInit(session, &raw mut mechanism, key), CKR_OK);
        assert_eq!(
            C_SignFinal(session, signature.as_mut_ptr(), &raw mut len),
            CKR_ARGUMENTS_BAD
        );
        assert_eq!(C_SignInit(session, &raw mut mechanism, key), CKR_OK);
    }
    close_test_session(session);
}

/// `C_VerifyInit` + `C_VerifyFinal` verifies the empty message; a signature of another message
/// is `CKR_SIGNATURE_INVALID`; both end the operation. An empty or NULL `C_VerifyUpdate` and a
/// one-shot `C_Verify` with a NULL `pData` also verify the empty message.
#[test]
#[serial]
fn verify_final_without_update_verifies_empty_message() {
    let (session, _, key) = digest_key_session("empty_verify", KeyAlgorithm::Ed25519, false);
    let mut mechanism = no_parameter_mechanism(CKM_EDDSA);
    let mut valid = openssl::sha::sha512(b"").to_vec();
    let mut other = openssl::sha::sha512(b"x").to_vec();
    let mut empty = Vec::<u8>::new();
    let len = ck_len(valid.len());
    // SAFETY: the mechanism and signature buffers outlive every call and match `len`.
    unsafe {
        for (signature, expected) in [
            (valid.as_mut_ptr(), CKR_OK),
            (other.as_mut_ptr(), CKR_SIGNATURE_INVALID),
        ] {
            assert_eq!(C_VerifyInit(session, &raw mut mechanism, key), CKR_OK);
            assert_eq!(C_VerifyFinal(session, signature, len), expected);
            assert_eq!(
                C_VerifyFinal(session, signature, len),
                CKR_OPERATION_NOT_INITIALIZED
            );
        }

        assert_eq!(C_VerifyInit(session, &raw mut mechanism, key), CKR_OK);
        assert_eq!(C_VerifyUpdate(session, empty.as_mut_ptr(), 0), CKR_OK);
        assert_eq!(C_VerifyUpdate(session, ptr::null_mut(), 0), CKR_OK);
        assert_eq!(C_VerifyFinal(session, valid.as_mut_ptr(), len), CKR_OK);

        assert_eq!(C_VerifyInit(session, &raw mut mechanism, key), CKR_OK);
        assert_eq!(
            C_Verify(session, ptr::null_mut(), 0, valid.as_mut_ptr(), len),
            CKR_OK
        );
    }
    close_test_session(session);
}

/// Without an `*Init` call, `C_SignFinal` / `C_VerifyFinal` stay `CKR_OPERATION_NOT_INITIALIZED`:
/// the empty-message default never applies without an operation. A NULL `pData`/`pPart` with a
/// non-zero length stays `CKR_ARGUMENTS_BAD`.
#[test]
#[serial]
fn final_without_init_and_null_data_with_length_are_rejected() {
    let (session, private_key, public_key) =
        digest_key_session("empty_reject", KeyAlgorithm::Ed25519, false);
    let mut mechanism = no_parameter_mechanism(CKM_EDDSA);
    let mut signature = vec![0_u8; 64];
    let mut len = ck_len(signature.len());
    // SAFETY: the mechanism and signature buffer outlive every call and match `len`; the NULL
    // data pointers are rejected before any read.
    unsafe {
        assert_eq!(
            C_SignFinal(session, signature.as_mut_ptr(), &raw mut len),
            CKR_OPERATION_NOT_INITIALIZED
        );
        assert_eq!(
            C_VerifyFinal(session, signature.as_mut_ptr(), len),
            CKR_OPERATION_NOT_INITIALIZED
        );

        assert_eq!(C_SignInit(session, &raw mut mechanism, private_key), CKR_OK);
        assert_eq!(C_SignUpdate(session, ptr::null_mut(), 4), CKR_ARGUMENTS_BAD);
        assert_eq!(
            C_Sign(
                session,
                ptr::null_mut(),
                4,
                signature.as_mut_ptr(),
                &raw mut len
            ),
            CKR_ARGUMENTS_BAD
        );
        assert_eq!(
            C_VerifyInit(session, &raw mut mechanism, public_key),
            CKR_OK
        );
        assert_eq!(
            C_VerifyUpdate(session, ptr::null_mut(), 4),
            CKR_ARGUMENTS_BAD
        );
        assert_eq!(
            C_Verify(session, ptr::null_mut(), 4, signature.as_mut_ptr(), len),
            CKR_ARGUMENTS_BAD
        );
    }
    close_test_session(session);
}
