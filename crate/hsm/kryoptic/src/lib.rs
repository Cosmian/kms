//! Copyright 2025 Cosmian Tech SAS
//!
//! PKCS#11 loader for the Kryoptic HSM backend.

use cosmian_kms_base_hsm::hsm_capabilities::{
    HsmCapabilities, HsmProvider, KeyDistributionCapabilities,
};

/// Default name of the `Kryoptic` `PKCS#11` shared library.
/// Overridable at runtime via the `KRYOPTIC_PKCS11_LIB` environment variable.
#[cfg(target_os = "macos")]
pub const KRYOPTIC_PKCS11_LIB: &str = "libkryoptic_pkcs11.dylib";

/// Default name of the `Kryoptic` `PKCS#11` shared library.
/// Overridable at runtime via the `KRYOPTIC_PKCS11_LIB` environment variable.
#[cfg(not(target_os = "macos"))]
pub const KRYOPTIC_PKCS11_LIB: &str = "libkryoptic_pkcs11.so";

#[cfg(test)]
#[cfg(feature = "kryoptic")]
mod tests;

/// Capability profile for the `Kryoptic` software token.
///
/// Every value but the key-template ones is [`HsmCapabilities::default`] — no CBC chunking limit, and
/// `find_max_object_count = 1` — because `Kryoptic` is used here purely as a `PKCS#11` v3.0
/// conformance oracle rather than as a production backend, so none of its limits have been
/// measured the way the vendor HSM profiles' have. The defaults are conservative, not tuned:
/// in particular a `find_max_object_count` of 1 makes `C_FindObjects` return one handle per
/// call, which is correct but chattier than the 16–64 the vendor loaders use. Worth revisiting
/// if `Kryoptic` ever becomes a supported backend.
pub struct KryopticCapabilityProvider;

impl HsmProvider for KryopticCapabilityProvider {
    fn capabilities() -> HsmCapabilities {
        HsmCapabilities {
            // Level 1 only: kryoptic-lib 1.5.2 rejects CKA_DERIVE_TEMPLATE and
            // CKA_UNWRAP_TEMPLATE in every template (`attribute.rs`: `DenyType`), so it can neither
            // store nor enforce them (`object/key.rs`: "FIXME: handle CKA_DERIVE_TEMPLATE").
            key_distribution: KeyDistributionCapabilities {
                supports_key_templates: true,
                stores_key_templates: false,
                enforces_key_templates: false,
                // `CKA_TRUSTED` is NeverSettable in kryoptic-lib 1.5.2 (`object/key.rs`).
                supports_trusted_keys: false,
            },
            ..HsmCapabilities::default()
        }
    }
}

/// The Kryoptic software HSM is fully supported by the `BaseHsm` implementation.
pub type Kryoptic = cosmian_kms_base_hsm::BaseHsm<KryopticCapabilityProvider>;

/// Test-only stand-in for the key ceremony: load the Kryoptic library (`KRYOPTIC_PKCS11_LIB`, or
/// the default name), log in to `slot_id` with `password` and provision the distribution KEK `id`
/// of known `value` (see [`cosmian_kms_base_hsm::test_helpers::provision_distribution_kek_on_slot`]).
///
/// The temporary instance is leaked on purpose: dropping it would `C_Finalize` the library that a
/// running KMS in the same process shares.
///
/// # Errors
/// Fails if the library cannot be loaded or the token refuses the object.
pub fn provision_distribution_kek(
    slot_id: usize,
    password: &str,
    id: &str,
    value: &[u8],
) -> cosmian_kms_base_hsm::HResult<()> {
    let lib_path =
        std::env::var("KRYOPTIC_PKCS11_LIB").unwrap_or_else(|_| KRYOPTIC_PKCS11_LIB.to_owned());
    let hsm = Kryoptic::instantiate(
        lib_path,
        std::collections::HashMap::from([(slot_id, Some(password.to_owned().into()))]),
    )?;
    let result = cosmian_kms_base_hsm::test_helpers::provision_distribution_kek_on_slot(
        &hsm, slot_id, id, value,
    );
    std::mem::forget(hsm);
    result
}
