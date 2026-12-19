//! These tests require a connection to a working HSM and are gated behind the `crypt2pay` feature.
//! To run a test, cd into this crate directory and run (replace `XXX` with the actual password):
//!
//! ```bash
//! HSM_USER_PASSWORD=XXX cargo test --release --target x86_64-unknown-linux-gnu --features crypt2pay -- tests::test_hsm_crypt2pay_all
//! ```

use std::{collections::HashMap, sync::Arc};

use cosmian_kms_base_hsm::{
    HError, HResult, RsaOaepDigest, SlotManager,
    test_helpers::{get_hsm_password, get_hsm_slot_id},
    tests_shared as shared,
};

use crate::{CRYPT2PAY_PKCS11_LIB, Crypt2payCapabilityProvider};

const SLOT_ID: usize = 0x01; // Crypt2pay default slot

fn cfg() -> HResult<shared::HsmTestConfig> {
    let user_password = get_hsm_password()?;
    Ok(shared::HsmTestConfig {
        lib_path: shared::lib_path("CRYPT2PAY_PKCS11_LIB", CRYPT2PAY_PKCS11_LIB),
        slot_ids_and_passwords: HashMap::from([(
            get_hsm_slot_id().unwrap_or(SLOT_ID),
            Some(user_password),
        )]),
        slot_id_for_tests: SLOT_ID,
        threads: 4,
    })
}

/// To run all the tests:
/// ```sh
///  RUST_LOG=info \
///  C2P_CONF=<PATH_TO_C2P_DIR>/c2p.xml \
///  HSM_USER_PASSWORD="" \
///  HSM_SLOT_ID=1 \
///  cargo test test_hsm_crypt2pay_all --features crypt2pay -- --ignored
/// ```
#[test]
#[ignore = "Requires Linux, Crypt2pay PKCS#11 library, and HSM environment"]
fn test_hsm_crypt2pay_all() -> HResult<()> {
    crypt2pay_all(shared::aes_gcm_encrypt_if_hsm_generates_iv)
}

// Hardware and the simulator can both lack HSM-generated AES-GCM IVs in FIPS mode.
#[test]
#[ignore = "Requires Linux, Crypt2pay PKCS#11 library, and the Crypt2pay simulator"]
fn test_crypt2pay_simulator_all() -> HResult<()> {
    crypt2pay_all(shared::aes_gcm_encrypt_token_without_iv_generation)
}

fn crypt2pay_all(aes_gcm_check: fn(&Arc<SlotManager>) -> HResult<()>) -> HResult<()> {
    // Use a single BaseHsm for the entire test to prevent repeated C_Initialize/C_Finalize
    // cycles. Some PKCS#11 native libraries are not safely re-initializable within the same
    // process: repeated load/unload cycles can corrupt internal C state and cause a SIGSEGV.
    let cfg = cfg()?;
    let hsm = shared::instantiate::<Crypt2payCapabilityProvider>(&cfg)?;
    shared::get_info(&hsm)?;
    let slot = shared::get_slot::<Crypt2payCapabilityProvider>(&hsm, &cfg)?;
    shared::get_mechanisms_and_hashes(&slot)?;
    shared::get_supported_algorithms(&hsm, &cfg)?;
    let before = shared::object_handles(&slot)?;
    shared::generate_aes_key(&slot)?;
    shared::generate_rsa_keypair(&slot)?;
    shared::wrap_key_through_hsm_trait(&hsm, &cfg)?;
    shared::kek_and_transport_scenarios(&hsm, &cfg)?;
    shared::generate_ec_keypair(&slot)?;
    shared::rsa_key_wrap(&slot, RsaOaepDigest::SHA256)?;
    shared::rsa_pkcs_encrypt(&slot)?;
    shared::rsa_oaep_encrypt(&slot, RsaOaepDigest::SHA256)?;
    aes_gcm_check(&slot)?;
    shared::aes_cbc_encrypt(&slot)?;
    shared::aes_cbc_multi_round(&slot)?;
    shared::rsa_pkcs_v15_sign(&slot)?;
    shared::rsa_sha256_sign(&slot)?;
    shared::rsa_sign_all_algorithms(&slot)?;
    shared::rsa_pss_sign_all_algorithms(&slot)?;
    ec_signatures(&slot)?;
    shared::multi_threaded_rsa(&slot, RsaOaepDigest::SHA256, cfg.threads)?;
    shared::concurrent_sign_does_not_degrade(&slot)?;
    shared::get_key_metadata(&slot)?;
    shared::list_objects(&slot)?;
    shared::search_incompatible_key(&hsm, &cfg)?;
    shared::key_distribution_matches_capability(&hsm, &cfg)?;
    shared::destroy_created_since(&slot, &before)?;
    Ok(())
}

fn ec_signatures(slot: &Arc<SlotManager>) -> HResult<()> {
    shared::ecdsa_sign_all_curves_and_hashes(slot)?;
    shared::eddsa_sign_all_curves(slot)
}

#[test]
#[ignore = "Requires Linux, Crypt2pay PKCS#11 library, and HSM environment"]
fn test_hsm_crypt2pay_low_level_test() -> HResult<()> {
    shared::low_level_init_test(&cfg()?)
}

/// Real-C2P wrapped export: in FIPS the HSM must generate the GCM IV, so the export either
/// succeeds or is refused because the HSM returned no IV; anything else is a failure.
#[cfg(not(feature = "non-fips"))]
#[test]
#[ignore = "Requires Linux, Crypt2pay PKCS#11 library, and a real Crypt2pay HSM"]
fn test_hsm_crypt2pay_exportable_aes_key() -> HResult<()> {
    let slot = shared::instantiate_and_get_slot::<Crypt2payCapabilityProvider>(&cfg()?)?;
    match shared::export_aes_key_bytes(&slot) {
        Ok(()) => Ok(()),
        Err(error) if error.to_string().contains("did not generate an AES-GCM IV") => Ok(()),
        Err(error) => Err(error),
    }
}

#[cfg(feature = "non-fips")]
#[test]
#[ignore = "Requires Linux, Crypt2pay PKCS#11 library, and a real Crypt2pay HSM"]
fn test_hsm_crypt2pay_exportable_aes_key() -> HResult<()> {
    let slot = shared::instantiate_and_get_slot::<Crypt2payCapabilityProvider>(&cfg()?)?;
    shared::export_aes_key_bytes(&slot)
}

#[test]
#[ignore = "Requires Linux, Crypt2pay PKCS#11 library, and HSM environment"]
fn test_hsm_crypt2pay_aes_gcm_encrypt() -> HResult<()> {
    let slot = shared::instantiate_and_get_slot::<Crypt2payCapabilityProvider>(&cfg()?)?;
    shared::aes_gcm_encrypt_if_hsm_generates_iv(&slot)
}

#[test]
#[ignore = "Requires Linux, Crypt2pay PKCS#11 library, and HSM environment"]
fn test_hsm_crypt2pay_multi_threaded_rsa_encrypt_decrypt_test() -> HResult<()> {
    let slot = shared::instantiate_and_get_slot::<Crypt2payCapabilityProvider>(&cfg()?)?;
    shared::multi_threaded_rsa(&slot, RsaOaepDigest::SHA256, 4)
}

#[test]
#[ignore = "Requires Linux, Crypt2pay PKCS#11 library, and HSM environment"]
fn test_hsm_crypt2pay_search_incompatible_key() -> HResult<()> {
    let config = &cfg()?;
    let hsm = shared::instantiate::<Crypt2payCapabilityProvider>(config)?;
    shared::search_incompatible_key(&hsm, &cfg()?)
}

#[test]
#[ignore = "Requires Linux, Crypt2pay PKCS#11 library, and HSM environment"]
fn test_hsm_crypt2pay_zz_cleanup_test_objects() -> HResult<()> {
    // The serial prefix runner sorts this last, after standalone tests have created their keys.
    let slot = shared::instantiate_and_get_slot::<Crypt2payCapabilityProvider>(&cfg()?)?;
    let session = slot.open_session(true)?;
    let mut before = shared::object_handles(&slot)?;
    before.retain(|handle| {
        !matches!(session.get_object_id(*handle),
            Ok(Some(id)) if id.starts_with(shared::TEST_OBJECT_ID_PREFIX.as_bytes()))
    });
    shared::generate_aes_key(&slot)?;
    shared::destroy_created_since(&slot, &before)?;
    if shared::object_handles(&slot)? != before {
        return Err(HError::Default(
            "Cleanup must remove test-created objects and preserve non-test objects".to_owned(),
        ));
    }
    Ok(())
}

/// First of the two phases of the RSA certificate transport key test (`tests::hsm::test_hsm_transport_key_certificate` of
/// `cosmian_kms_server` is the second): load the public key of a new RSA certificate in the HSM
/// and write its PKCS#12 in `HSM_TRANSPORT_KEY_DIR`. A token that keeps a loaded key in its own key store
/// shows it to a later process only, hence two test processes.
#[test]
#[ignore = "Requires Linux, Crypt2pay PKCS#11 library, and HSM environment"]
fn crypt2pay_provision_transport_key() -> HResult<()> {
    let dir = std::env::var("HSM_TRANSPORT_KEY_DIR")
        .map_err(|e| HError::Default(format!("HSM_TRANSPORT_KEY_DIR must be set: {e}")))?;
    let cfg = cfg()?;
    let hsm = shared::instantiate::<Crypt2payCapabilityProvider>(&cfg)?;
    shared::provision_rsa_transport_key(&hsm, &cfg, std::path::Path::new(&dir), "tk_cert")
}

/// Last phase of the RSA certificate transport key test: destroy the copy loaded by the provisioning test.
#[test]
#[ignore = "Requires Linux, Crypt2pay PKCS#11 library, and HSM environment"]
fn crypt2pay_destroy_transport_key() -> HResult<()> {
    let dir = std::env::var("HSM_TRANSPORT_KEY_DIR")
        .map_err(|e| HError::Default(format!("HSM_TRANSPORT_KEY_DIR must be set: {e}")))?;
    let cfg = cfg()?;
    let hsm = shared::instantiate::<Crypt2payCapabilityProvider>(&cfg)?;
    shared::destroy_rsa_transport_key(&hsm, &cfg, std::path::Path::new(&dir), "tk_cert")
}
