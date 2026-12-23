//! Copyright 2024 Cosmian Tech SAS

use cosmian_kms_base_hsm::hsm_capabilities::{
    AesCapabilities, AesGcmCapabilities, HsmCapabilities, HsmProvider, RsaCapabilities,
};

/// Path to the `SoftHSM2` `PKCS#11` shared library.
/// Overridable at runtime via the `SOFTHSM2_PKCS11_LIB` environment variable.
#[cfg(target_os = "linux")]
pub const SOFTHSM2_PKCS11_LIB: &str = "/usr/lib/softhsm/libsofthsm2.so";

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub const SOFTHSM2_PKCS11_LIB: &str = "/opt/homebrew/lib/softhsm/libsofthsm2.so";

#[cfg(all(target_os = "macos", target_arch = "x86_64"))]
pub const SOFTHSM2_PKCS11_LIB: &str = "/usr/local/lib/softhsm/libsofthsm2.so";

/// The Windows path is the install location of the `SoftHSM2` distribution staged by
/// `prepare_idemia_hsm.ps1` (`C:\SoftHSMv2`).
#[cfg(target_os = "windows")]
pub const SOFTHSM2_PKCS11_LIB: &str = r"C:\SoftHSMv2\lib\softhsm\libsofthsm2.dll";

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
pub const SOFTHSM2_PKCS11_LIB: &str = "libsofthsm2.so";

#[cfg(test)]
#[cfg(feature = "softhsm2")]
#[expect(
    clippy::panic_in_result_fn,
    reason = "Result-returning tests assert with assert!/assert_eq!"
)]
mod tests;

pub struct SofthsmCapabilityProvider;

impl HsmProvider for SofthsmCapabilityProvider {
    fn capabilities() -> HsmCapabilities {
        HsmCapabilities {
            find_max_object_count: 32,
            aes: AesCapabilities {
                key_wrap_pad_is_rfc5649: true,
                gcm: AesGcmCapabilities {
                    supports_message: false,
                    ..Default::default()
                },
                ..Default::default()
            },
            rsa: RsaCapabilities {
                oaep_requires_source_data_ptr: true,
                supports_oaep_key_wrap: false,
                ..Default::default()
            },
            // `C_SetAttributeValue` stores CKA_START_DATE/CKA_END_DATE in plaintext on private
            // objects, then `C_GetAttributeValue` fails to decrypt them (CKR_GENERAL_ERROR).
            supports_key_dates: false,
            reports_key_local_attribute: true,
            ..Default::default()
        }
    }
}

/// The softhsm2 is fully supported by the `BaseHsm` implementation
pub type Softhsm2 = cosmian_kms_base_hsm::BaseHsm<SofthsmCapabilityProvider>;

/// Capability profile for `hsm_model = "other"`: `SoftHSM2`'s PKCS#11 quirks, trying the
/// PKCS#11 v3 message API when the library exports it.
pub struct OtherCapabilityProvider;

impl HsmProvider for OtherCapabilityProvider {
    fn capabilities() -> HsmCapabilities {
        let mut capabilities = SofthsmCapabilityProvider::capabilities();
        capabilities.aes.gcm.supports_message = true;
        capabilities
    }
}

/// Generic PKCS#11 HSM (`hsm_model = "other"`).
pub type OtherHsm = cosmian_kms_base_hsm::BaseHsm<OtherCapabilityProvider>;

#[cfg(test)]
mod key_distribution_status_tests {
    use cosmian_kms_base_hsm::hsm_capabilities::HsmProvider;

    use super::{OtherCapabilityProvider, SofthsmCapabilityProvider};

    /// Key distribution is validated on Kryoptic and Proteccio only. These models have not been
    /// measured, so they stay disabled (fail closed) and the KMS refuses them. Enable them only
    /// after `tests_shared::key_distribution_matches_capability` reports them as working on the
    /// hardware.
    #[test]
    fn key_distribution_is_disabled_until_validated() {
        assert!(
            !SofthsmCapabilityProvider::capabilities()
                .key_distribution
                .supports_key_templates,
            "SoftHSM2 must keep key distribution disabled until it is validated on hardware"
        );
        assert!(
            !OtherCapabilityProvider::capabilities()
                .key_distribution
                .supports_key_templates,
            "the `other` model must keep key distribution disabled until it is validated on hardware"
        );
    }
}
