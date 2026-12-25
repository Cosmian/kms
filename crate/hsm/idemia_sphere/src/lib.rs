//! Copyright 2024 Cosmian Tech SAS

use cosmian_kms_base_hsm::hsm_capabilities::{
    AesCapabilities, AesGcmCapabilities, HsmCapabilities, HsmProvider, RsaCapabilities,
};

/// Path to the Idemia SPHERE `PKCS#11` shared library.
/// Overridable at runtime via the `IDEMIA_SPHERE_PKCS11_LIB` environment variable.
///
/// On Windows, defaults to the Idemia HSM Simulator DLL.
#[cfg(target_os = "windows")]
pub const IDEMIA_SPHERE_PKCS11_LIB: &str = r"C:\Idemia_HSM_Simulator\librooky-simulator.dll";

/// Path to the Idemia SPHERE `PKCS#11` shared library.
/// Overridable at runtime via the `IDEMIA_SPHERE_PKCS11_LIB` environment variable.
///
/// There is no built-in default outside Windows: `IDEMIA_SPHERE_PKCS11_LIB` must be set.
#[cfg(not(target_os = "windows"))]
pub const IDEMIA_SPHERE_PKCS11_LIB: &str = "";

#[cfg(test)]
#[cfg(feature = "idemia_sphere")]
#[expect(
    clippy::panic_in_result_fn,
    reason = "Result-returning tests assert with assert!/assert_eq!"
)]
mod tests;

/// Capability profile of the Idemia SPHERE HSM.
///
/// The Idemia HSM Simulator in `NON_FIPS` mode forwards every call to `SoftHSM2`, hence the
/// `SoftHSM2` profile.
pub struct IdemiaSphereCapabilityProvider;

impl HsmProvider for IdemiaSphereCapabilityProvider {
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
            supports_key_dates: false,
            ..Default::default()
        }
    }
}

/// The Idemia SPHERE HSM is fully supported by the `BaseHsm` implementation
pub type IdemiaSphere = cosmian_kms_base_hsm::BaseHsm<IdemiaSphereCapabilityProvider>;

#[cfg(test)]
mod key_distribution_status_tests {
    use cosmian_kms_base_hsm::hsm_capabilities::HsmProvider;

    use super::IdemiaSphereCapabilityProvider;

    /// Key distribution is validated on Kryoptic and Proteccio only. This model has not been
    /// measured, so it stays disabled (fail closed) and the KMS refuses it. Enable it only after
    /// `tests_shared::key_distribution_matches_capability` reports it as working on the hardware.
    #[test]
    fn key_distribution_is_disabled_until_validated() {
        assert!(
            !IdemiaSphereCapabilityProvider::capabilities()
                .key_distribution
                .supports_key_templates,
            "Idemia SPHERE must keep key distribution disabled until it is validated on hardware"
        );
    }
}
