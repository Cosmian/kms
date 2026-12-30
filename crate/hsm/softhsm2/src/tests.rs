//! These tests  require a connection to a working HSM and are gated behind the `softhsm2` feature.
//! To run a test, cd into the crate directory and run (replace `XXX` with the actual password):
//! ```
//! HSM_USER_PASSWORD=12345678 cargo test --target x86_64-unknown-linux-gnu --features softhsm2 -- tests::test_hsm_softhsm2_all
//! ```
use std::collections::HashMap;

use cosmian_kms_base_hsm::{
    HResult, RsaOaepDigest,
    hsm_capabilities::{HsmCapabilities, HsmProvider},
    test_helpers::{get_hsm_password, get_hsm_slot_id},
    tests_shared as shared,
};

use crate::{SOFTHSM2_PKCS11_LIB, SofthsmCapabilityProvider};

const SLOT_ID: usize = 0x01; // SoftHSM2 fallback slot if HSM_SLOT_ID is not set

fn cfg() -> HResult<shared::HsmTestConfig> {
    let user_password = get_hsm_password()?;
    let slot = get_hsm_slot_id().unwrap_or(SLOT_ID);
    Ok(shared::HsmTestConfig {
        lib_path: shared::lib_path("SOFTHSM2_PKCS11_LIB", SOFTHSM2_PKCS11_LIB),
        slot_ids_and_passwords: HashMap::from([(slot, Some(user_password))]),
        slot_id_for_tests: slot,
        threads: 4,
    })
}

/// To run all the tests, try something like
/// ```sh
///  RUST_LOG=info \
///  HSM_USER_PASSWORD="12345678" \
///  HSM_SLOT_ID=63715018 \
///  cargo test test_hsm_softhsm2_all --features softhsm2 -- --ignored
/// ```
/// WARNING: Initialized tokens will be reassigned to another slot (based on the token serial number)
/// So show the available slots first to determine which slot ID to use
#[test]
#[ignore = "Requires Linux, SoftHSM2 library, and HSM environment"]
fn test_hsm_softhsm2_all() -> HResult<()> {
    // Use a single BaseHsm for the entire test to prevent repeated C_Initialize/C_Finalize
    // cycles. Some PKCS#11 native libraries are not safely re-initializable within the same
    // process: repeated load/unload cycles can corrupt internal C state and cause a SIGSEGV.
    let cfg = cfg()?;
    let hsm = shared::instantiate::<SofthsmCapabilityProvider>(&cfg)?;
    shared::get_info(&hsm)?;
    let slot = shared::get_slot::<SofthsmCapabilityProvider>(&hsm, &cfg)?;
    shared::get_mechanisms_and_hashes(&slot)?;
    shared::get_supported_algorithms(&hsm, &cfg)?;
    shared::destroy_all(&slot)?;
    shared::generate_aes_key(&slot)?;
    shared::generate_rsa_keypair(&slot)?;
    shared::wrap_key_through_hsm_trait(&hsm, &cfg)?;
    shared::generate_ec_keypair(&slot)?;
    shared::rsa_key_wrap(&slot, shared::TEST_RSA_OAEP_DIGEST)?;
    shared::rsa_pkcs_encrypt(&slot)?;
    // RSA-OAEP runs in the standalone tests below: SoftHSM2 accepts it only with SHA-1, which
    // the FIPS build refuses.
    shared::aes_gcm_encrypt_token_without_iv_generation(&slot)?;
    shared::aes_key_wrap(&slot, cfg.slot_id_for_tests)?;
    shared::aes_cbc_encrypt(&slot)?;
    shared::aes_cbc_multi_round(&slot)?;
    shared::aes_cbc_multi_part(&slot)?;
    shared::aes_mac_known_answers(&slot)?;
    shared::aes_gcm_known_answers(&slot)?;
    shared::rsa_pkcs_v15_sign(&slot)?;
    shared::rsa_sha256_sign(&slot)?;
    shared::rsa_sign_all_algorithms(&slot)?;
    shared::rsa_pss_sign_all_algorithms(&slot)?;
    shared::ecdsa_sign_all_curves_and_hashes(&slot)?;
    shared::eddsa_sign_all_curves(&slot)?;
    shared::concurrent_sign_does_not_degrade(&slot)?;
    shared::get_key_metadata(&slot)?;
    shared::key_usage_attributes(&slot)?;
    shared::list_objects(&slot)?;
    shared::search_incompatible_key(&hsm, &cfg)?;
    shared::key_distribution_matches_capability(&hsm, &cfg)?;
    shared::destroy_all(&slot)?;
    Ok(())
}

#[test]
#[ignore = "Requires Linux, SoftHSM2 library, and HSM environment"]
fn test_hsm_softhsm2_low_level_test() -> HResult<()> {
    shared::low_level_init_test(&cfg()?)
}

/// Additive PKCS#11 v3 capability probe (issue #1153).
///
/// `SoftHSM` releases differ in the Cryptoki version they expose. The probe must preserve
/// ordinary PKCS#11 operation and consistently report either no v3 discovery symbol or
/// the interfaces returned by that symbol.
#[test]
#[ignore = "Requires Linux, SoftHSM2 library, and HSM environment"]
fn test_hsm_softhsm2_pkcs11_v3_capability_probe_is_additive() -> HResult<()> {
    let cfg = cfg()?;
    let hsm = shared::instantiate::<SofthsmCapabilityProvider>(&cfg)?;

    drop(hsm.hsm_lib().get_info_struct()?);
    let supports_interfaces = hsm.hsm_lib().supports_pkcs11_v3_interfaces();
    let interfaces = hsm.hsm_lib().list_pkcs11_v3_interfaces()?;
    assert_eq!(supports_interfaces, interfaces.is_some());
    if let Some(interfaces) = interfaces {
        assert_ne!(interfaces.len(), 0);
        assert!(
            interfaces
                .iter()
                .all(|interface| !interface.name.is_empty())
        );
    }

    Ok(())
}

/// `SoftHSM2` posing as an HSM that rejects `CKA_SENSITIVE` (AWS/Azure/GCP Cloud HSM, Luna).
struct SofthsmWithoutAesSensitiveProvider;

impl HsmProvider for SofthsmWithoutAesSensitiveProvider {
    fn capabilities() -> HsmCapabilities {
        let mut capabilities = SofthsmCapabilityProvider::capabilities();
        capabilities.aes.supports_sensitive_attribute = false;
        capabilities
    }
}

/// A sensitive AES key must still be generated with `CKA_EXTRACTABLE=false` when the HSM
/// does not accept `CKA_SENSITIVE` (previously left at the token default).
#[test]
#[ignore = "Requires Linux, SoftHSM2 library, and HSM environment"]
fn test_hsm_softhsm2_sensitive_aes_key_without_sensitive_attribute() -> HResult<()> {
    let slot = shared::instantiate_and_get_slot::<SofthsmWithoutAesSensitiveProvider>(&cfg()?)?;
    shared::generate_aes_key(&slot)
}

/// RSA-OAEP-SHA1 encrypt/decrypt with an empty label. Regression test: `SoftHSM2`
/// (`MechParamCheckRSAPKCSOAEP`, 2.6.1 and 2.7.0) requires `pSourceData == NULL` for an empty
/// label and returned `CKR_ARGUMENTS_BAD` to the non-NULL pointer the KMS sent. `SoftHSM2`
/// accepts OAEP only with SHA-1, which the FIPS build refuses, hence non-fips only.
#[cfg(feature = "non-fips")]
#[test]
#[ignore = "Requires Linux, SoftHSM2 library, and HSM environment"]
fn test_hsm_softhsm2_rsa_oaep_encrypt() -> HResult<()> {
    let slot = shared::instantiate_and_get_slot::<SofthsmCapabilityProvider>(&cfg()?)?;
    shared::rsa_oaep_encrypt(&slot, RsaOaepDigest::SHA1)
}

/// `SoftHSM2` accepts RSA-OAEP only with `hashAlg = CKM_SHA_1` and `mgf = CKG_MGF1_SHA1`: SHA-256
/// is refused by the token itself (`CKR_ARGUMENTS_BAD`), in both builds.
#[test]
#[ignore = "Requires Linux, SoftHSM2 library, and HSM environment"]
fn test_hsm_softhsm2_rsa_oaep_sha256_rejected() -> HResult<()> {
    let slot = shared::instantiate_and_get_slot::<SofthsmCapabilityProvider>(&cfg()?)?;
    shared::rsa_oaep_encrypt_rejected(&slot, RsaOaepDigest::SHA256, "CKR_ARGUMENTS_BAD")
}

/// RSA-OAEP from several threads: SHA-1 only on `SoftHSM2` (see `test_hsm_softhsm2_rsa_oaep_encrypt`).
#[cfg(feature = "non-fips")]
#[test]
#[ignore = "Requires Linux, SoftHSM2 library, and HSM environment"]
fn test_hsm_softhsm2_multi_threaded_rsa_encrypt_decrypt_test() -> HResult<()> {
    let slot = shared::instantiate_and_get_slot::<SofthsmCapabilityProvider>(&cfg()?)?;
    shared::multi_threaded_rsa(&slot, RsaOaepDigest::SHA1, 4)
}

#[test]
#[ignore = "local-only: debug replay of a test_hsm_softhsm2_all step, which CI runs"]
fn test_hsm_softhsm2_search_incompatible_key() -> HResult<()> {
    let config = &cfg()?;
    let hsm = shared::instantiate::<SofthsmCapabilityProvider>(config)?;
    shared::search_incompatible_key(&hsm, &cfg()?)
}

#[test]
#[ignore = "local-only: debug replay of a test_hsm_softhsm2_all step, which CI runs"]
fn test_hsm_softhsm2_destroy_all() -> HResult<()> {
    let slot = shared::instantiate_and_get_slot::<SofthsmCapabilityProvider>(&cfg()?)?;
    shared::destroy_all(&slot)
}
