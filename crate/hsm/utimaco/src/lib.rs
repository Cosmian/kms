//! Copyright 2024 Cosmian Tech SAS
use cosmian_kms_base_hsm::hsm_capabilities::{HsmCapabilities, HsmProvider};

/// Path to the Utimaco `PKCS#11` shared library
pub const UTIMACO_PKCS11_LIB: &str = "/lib/libcs_pkcs11_R3.so";

#[cfg(test)]
#[cfg(feature = "utimaco")]
mod tests;

pub struct UtimacoCapabilityProvider;

impl HsmProvider for UtimacoCapabilityProvider {
    fn capabilities() -> HsmCapabilities {
        HsmCapabilities {
            find_max_object_count: 64,
            ..Default::default()
        }
    }
}

/// The Utimaco HSM is fully supported by the `BaseHsm` implementation
pub type Utimaco = cosmian_kms_base_hsm::BaseHsm<UtimacoCapabilityProvider>;

#[cfg(test)]
mod key_distribution_status_tests {
    use cosmian_kms_base_hsm::hsm_capabilities::HsmProvider;

    use super::UtimacoCapabilityProvider;

    /// Key distribution is validated on Kryoptic and Proteccio only. This model has not been
    /// measured, so it stays disabled (fail closed) and the KMS refuses it. Enable it only after
    /// `tests_shared::key_distribution_matches_capability` reports it as working on the hardware.
    #[test]
    fn key_distribution_is_disabled_until_validated() {
        assert!(
            !UtimacoCapabilityProvider::capabilities()
                .key_distribution
                .supports_key_templates,
            "Utimaco must keep key distribution disabled until it is validated on hardware"
        );
    }
}
