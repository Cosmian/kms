use std::{
    collections::HashMap,
    ffi::c_void,
    fs,
    path::{Path, PathBuf},
    ptr,
};

use cosmian_kms_base_hsm::{HResult, tests_shared as shared};
use libloading::Library;
use pkcs11_sys::{
    CK_C_INITIALIZE_ARGS, CK_FUNCTION_LIST_PTR, CK_RV, CK_SESSION_HANDLE, CK_SLOT_ID, CK_ULONG,
    CKF_OS_LOCKING_OK, CKF_RW_SESSION, CKF_SERIAL_SESSION, CKR_OK, CKU_SO,
};

use crate::{KRYOPTIC_PKCS11_LIB, KryopticCapabilityProvider};

const SLOT_ID: usize = 1;
/// Second token (`HSM_SLOT_ID_2`), for the two-slot key distribution tests.
const SLOT_ID_2: usize = 2;
const SO_PIN: &str = "87654321";
const USER_PIN: &str = "12345678";

fn configure_kryoptic_token() -> PathBuf {
    let dir =
        std::env::temp_dir().join(format!("cosmian-kms-kryoptic-token-{}", std::process::id()));
    fs::create_dir_all(&dir).expect("failed to create kryoptic token directory");
    let db_path = dir.join("token.sql");
    let conf_path = dir.join("token.conf");
    fs::write(
        &conf_path,
        format!(
            "[[slots]]\nslot = {SLOT_ID}\ndbtype = \"sqlite\"\ndbargs = \"{}\"\n\n\
             [[slots]]\nslot = {SLOT_ID_2}\ndbtype = \"sqlite\"\ndbargs = \"{}.2\"\n",
            db_path.display(),
            db_path.display()
        ),
    )
    .expect("failed to write kryoptic token.conf");

    #[expect(
        unsafe_code,
        reason = "single-threaded, one-time env setup before any HSM code runs"
    )]
    unsafe {
        std::env::set_var("KRYOPTIC_CONF", &conf_path);
    }
    conf_path
}

#[expect(
    unsafe_code,
    reason = "loads the kryoptic cdylib and calls through its PKCS#11 function table"
)]
fn bootstrap_kryoptic_token(lib_path: &Path) -> Library {
    let library = unsafe { Library::new(lib_path) }.expect("failed to load kryoptic cdylib");
    unsafe {
        if let Ok(log_init) = library.get::<unsafe extern "C" fn()>(b"kryoptic_log_init") {
            log_init();
        }
    }
    unsafe {
        let get_function_list = library
            .get::<unsafe extern "C" fn(*mut CK_FUNCTION_LIST_PTR) -> CK_RV>(b"C_GetFunctionList")
            .expect("C_GetFunctionList symbol not found");
        let mut function_list_ptr: CK_FUNCTION_LIST_PTR = ptr::null_mut();
        let rv = get_function_list(&raw mut function_list_ptr);
        assert_eq!(rv, CKR_OK, "C_GetFunctionList failed with rv {rv}");
        let functions = &*function_list_ptr;

        let init = functions
            .C_Initialize
            .expect("C_Initialize function pointer is null");
        let mut init_args = CK_C_INITIALIZE_ARGS {
            CreateMutex: None,
            DestroyMutex: None,
            LockMutex: None,
            UnlockMutex: None,
            flags: CKF_OS_LOCKING_OK,
            pReserved: ptr::null_mut(),
        };
        let rv = init((&raw mut init_args).cast::<c_void>());
        assert_eq!(rv, CKR_OK, "C_Initialize failed with rv {rv}");

        for slot_id in [SLOT_ID, SLOT_ID_2] {
            let init_token = functions
                .C_InitToken
                .expect("C_InitToken function pointer is null");
            let mut so_pin = SO_PIN.as_bytes().to_vec();
            let mut label = *b"Cosmian Kryoptic Token          ";
            let rv = init_token(
                CK_SLOT_ID::try_from(slot_id).expect("slot id out of range"),
                so_pin.as_mut_ptr(),
                CK_ULONG::try_from(so_pin.len()).expect("SO PIN length out of range"),
                label.as_mut_ptr(),
            );
            assert_eq!(rv, CKR_OK, "C_InitToken failed with rv {rv}");

            let open_session = functions
                .C_OpenSession
                .expect("C_OpenSession function pointer is null");
            let mut session_handle: CK_SESSION_HANDLE = 0;
            let rv = open_session(
                CK_SLOT_ID::try_from(slot_id).expect("slot id out of range"),
                CKF_RW_SESSION | CKF_SERIAL_SESSION,
                ptr::null_mut(),
                None,
                &raw mut session_handle,
            );
            assert_eq!(rv, CKR_OK, "C_OpenSession (bootstrap) failed with rv {rv}");

            let login = functions.C_Login.expect("C_Login function pointer is null");
            let rv = login(
                session_handle,
                CKU_SO,
                so_pin.as_mut_ptr(),
                CK_ULONG::try_from(so_pin.len()).expect("SO PIN length out of range"),
            );
            assert_eq!(rv, CKR_OK, "C_Login (SO) failed with rv {rv}");

            let init_pin = functions
                .C_InitPIN
                .expect("C_InitPIN function pointer is null");
            let mut user_pin = USER_PIN.as_bytes().to_vec();
            let rv = init_pin(
                session_handle,
                user_pin.as_mut_ptr(),
                CK_ULONG::try_from(user_pin.len()).expect("user PIN length out of range"),
            );
            assert_eq!(rv, CKR_OK, "C_InitPIN failed with rv {rv}");

            let logout = functions
                .C_Logout
                .expect("C_Logout function pointer is null");
            let rv = logout(session_handle);
            assert_eq!(rv, CKR_OK, "C_Logout failed with rv {rv}");

            let close_session = functions
                .C_CloseSession
                .expect("C_CloseSession function pointer is null");
            let rv = close_session(session_handle);
            assert_eq!(rv, CKR_OK, "C_CloseSession (bootstrap) failed with rv {rv}");
        }
    }
    library
}

fn kryoptic_pkcs11_lib_path() -> PathBuf {
    let env_lib = std::env::var("KRYOPTIC_PKCS11_LIB");
    match env_lib {
        Ok(path) if !path.is_empty() => PathBuf::from(path),
        _ => {
            // Check default library path if it exists locally
            let default_path = PathBuf::from(KRYOPTIC_PKCS11_LIB);
            if default_path.exists() {
                default_path
            } else {
                panic!(
                    "KRYOPTIC_PKCS11_LIB is not set. Run this suite via `mise run \
                     test:hsm:kryoptic`, which builds the kryoptic cdylib and sets it."
                );
            }
        }
    }
}

#[test]
#[ignore = "Requires network access + cargo/curl/tar to build kryoptic out-of-tree"]
fn test_hsm_kryoptic_all() -> HResult<()> {
    if std::env::var("KRYOPTIC_CONF").is_err() {
        configure_kryoptic_token();
    }
    let lib_path = kryoptic_pkcs11_lib_path();
    // Kept alive for the whole test: see `bootstrap_kryoptic_token`'s doc comment.
    let _bootstrap_library = bootstrap_kryoptic_token(&lib_path);

    let test_cfg = shared::HsmTestConfig {
        lib_path: lib_path.to_string_lossy().into_owned(),
        slot_ids_and_passwords: HashMap::from([(SLOT_ID, Some(USER_PIN.to_owned()))]),
        slot_id_for_tests: SLOT_ID,
        threads: 4,
    };

    let hsm = shared::instantiate::<KryopticCapabilityProvider>(&test_cfg)?;
    drop(hsm.hsm_lib().get_info_struct()?);
    let slot = shared::get_slot::<KryopticCapabilityProvider>(&hsm, &test_cfg)?;
    shared::get_mechanisms_and_hashes(&slot)?;
    drop(hsm.get_algorithms(test_cfg.slot_id_for_tests)?);
    shared::destroy_all(&slot)?;
    shared::generate_aes_key(&slot)?;
    shared::generate_rsa_keypair(&slot)?;
    shared::wrap_key_through_hsm_trait(&hsm, &test_cfg)?;
    shared::kek_and_transport_scenarios(&hsm, &test_cfg)?;
    shared::generate_ec_keypair(&slot)?;
    shared::rsa_key_wrap(&slot, shared::TEST_RSA_OAEP_DIGEST)?;
    shared::rsa_pkcs_encrypt(&slot)?;
    shared::rsa_oaep_encrypt(&slot, shared::TEST_RSA_OAEP_DIGEST)?;
    shared::aes_gcm_encrypt(&slot)?;
    shared::aes_cbc_encrypt(&slot)?;
    shared::aes_cbc_multi_round(&slot)?;
    shared::aes_mac_known_answers(&slot)?;
    shared::aes_gcm_known_answers(&slot)?;
    shared::rsa_pkcs_v15_sign(&slot)?;
    shared::rsa_sha256_sign(&slot)?;
    shared::rsa_sign_all_algorithms(&slot)?;
    shared::rsa_pss_sign_all_algorithms(&slot)?;
    shared::ecdsa_sign_all_curves_and_hashes(&slot)?;
    shared::eddsa_sign_all_curves(&slot)?;
    shared::multi_threaded_rsa(&slot, shared::TEST_RSA_OAEP_DIGEST, test_cfg.threads)?;
    shared::concurrent_sign_does_not_degrade(&slot)?;
    shared::get_key_metadata(&slot)?;
    shared::list_objects(&slot)?;
    shared::search_incompatible_key(&hsm, &test_cfg)?;
    shared::destroy_all(&slot)?;

    // PKCS#11 v3 specific checks
    shared::check_pkcs11_v3_interface_list_is_populated(&hsm)?;
    shared::check_eddsa_sign_and_verify_round_trip(&hsm, &test_cfg)?;
    shared::check_hkdf_derive(&hsm, &test_cfg)?;
    shared::hsm_key_distribution(&hsm, &test_cfg)?;
    shared::check_message_based_aes_gcm_round_trip(&hsm, &test_cfg)?;

    Ok(())
}

/// Config of a token already bootstrapped by `test_hsm_kryoptic_all`, for the two-process
/// transport key test.
fn transport_key_cfg() -> HResult<(String, shared::HsmTestConfig)> {
    let dir = std::env::var("HSM_TRANSPORT_KEY_DIR").map_err(|e| {
        cosmian_kms_base_hsm::HError::Default(format!("HSM_TRANSPORT_KEY_DIR must be set: {e}"))
    })?;
    let cfg = shared::HsmTestConfig {
        lib_path: kryoptic_pkcs11_lib_path().to_string_lossy().into_owned(),
        slot_ids_and_passwords: HashMap::from([(SLOT_ID, Some(USER_PIN.to_owned()))]),
        slot_id_for_tests: SLOT_ID,
        threads: 1,
    };
    Ok((dir, cfg))
}

/// First of the two phases of the RSA certificate transport key test: load the public key of a
/// new RSA certificate in the HSM and write its PKCS#12 material in `HSM_TRANSPORT_KEY_DIR`;
/// `tests::hsm::test_hsm_transport_key_certificate` of `cosmian_kms_server` is the second.
#[test]
#[ignore = "Requires the kryoptic cdylib and a token bootstrapped by test_hsm_kryoptic_all"]
fn kryoptic_provision_transport_key() -> HResult<()> {
    let (dir, cfg) = transport_key_cfg()?;
    let hsm = shared::instantiate::<KryopticCapabilityProvider>(&cfg)?;
    shared::provision_rsa_transport_key(&hsm, &cfg, Path::new(&dir), "tk_cert")
}

/// Stand-in for the key ceremony of the `ckms` key distribution test: provision the distribution
/// KEK `HSM_DISTRIBUTION_KEK_ID`, with the same value, on the slots `HSM_SLOT_ID` and
/// `HSM_SLOT_ID_2`, from a process of its own that finishes before any KMS opens the tokens.
#[test]
#[ignore = "Requires the kryoptic cdylib and a token bootstrapped by test_hsm_kryoptic_all"]
fn kryoptic_provision_distribution_keks() -> HResult<()> {
    let env_var = |name: &str| {
        std::env::var(name)
            .map_err(|e| cosmian_kms_base_hsm::HError::Default(format!("{name} must be set: {e}")))
    };
    let (id, password) = (
        env_var("HSM_DISTRIBUTION_KEK_ID")?,
        env_var("HSM_USER_PASSWORD")?,
    );
    for slot in ["HSM_SLOT_ID", "HSM_SLOT_ID_2"] {
        let slot_id = env_var(slot)?.parse().map_err(|e| {
            cosmian_kms_base_hsm::HError::Default(format!("{slot} is not a slot id: {e}"))
        })?;
        crate::provision_distribution_kek(slot_id, &password, &id, &[0x42; 32])?;
    }
    Ok(())
}

/// Last phase of the RSA certificate transport key test: destroy the copy loaded by the provisioning test.
#[test]
#[ignore = "Requires the kryoptic cdylib and a token bootstrapped by test_hsm_kryoptic_all"]
fn kryoptic_destroy_transport_key() -> HResult<()> {
    let (dir, cfg) = transport_key_cfg()?;
    let hsm = shared::instantiate::<KryopticCapabilityProvider>(&cfg)?;
    shared::destroy_rsa_transport_key(&hsm, &cfg, Path::new(&dir), "tk_cert")
}
