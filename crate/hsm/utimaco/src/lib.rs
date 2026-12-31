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
    use cosmian_kms_base_hsm::test_helpers::assert_key_distribution_disabled;

    use super::UtimacoCapabilityProvider;

    #[test]
    fn key_distribution_is_disabled_until_validated() {
        assert_key_distribution_disabled::<UtimacoCapabilityProvider>("Utimaco");
    }
}
