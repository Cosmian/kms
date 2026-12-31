//! GCP Cloud HSM PKCS#11 provider.

use cosmian_kms_base_hsm::hsm_capabilities::{
    AesCapabilities, AesGcmCapabilities, EcCapabilities, HsmCapabilities, HsmProvider,
    RsaCapabilities,
};

/// Default path for Google's `libkmsp11.so` PKCS#11 compatibility library.
pub const GCP_CLOUD_HSM_PKCS11_LIB: &str = "/usr/lib/x86_64-linux-gnu/libkmsp11.so";

#[cfg(test)]
#[cfg(feature = "gcp_cloud_hsm")]
mod tests;

/// Capability provider for Google's Cloud KMS PKCS#11 library.
pub struct GcpCloudHsmCapabilityProvider;

impl HsmProvider for GcpCloudHsmCapabilityProvider {
    fn capabilities() -> HsmCapabilities {
        HsmCapabilities {
            find_max_object_count: 64,
            aes: AesCapabilities {
                supports_sensitive_attribute: false,
                gcm: AesGcmCapabilities {
                    supports_caller_iv: false,
                    supports_message: false,
                },
                ..Default::default()
            },
            rsa: RsaCapabilities {
                supports_sensitive_attribute: false,
                supports_oaep_key_wrap: false,
                ..Default::default()
            },
            ec: EcCapabilities {
                supports_sensitive_attribute: false,
                ..Default::default()
            },
            supports_key_dates: false,
            ..Default::default()
        }
    }
}

/// GCP Cloud HSM backed by the generic PKCS#11 HSM implementation.
/// GCP Cloud HSM backed by the generic PKCS#11 HSM implementation.
pub type GcpCloudHsm = cosmian_kms_base_hsm::BaseHsm<GcpCloudHsmCapabilityProvider>;

#[cfg(test)]
mod key_distribution_status_tests {
    use cosmian_kms_base_hsm::test_helpers::assert_key_distribution_disabled;

    use super::GcpCloudHsmCapabilityProvider;

    #[test]
    fn key_distribution_is_disabled_until_validated() {
        assert_key_distribution_disabled::<GcpCloudHsmCapabilityProvider>("GCP Cloud HSM");
    }
}
