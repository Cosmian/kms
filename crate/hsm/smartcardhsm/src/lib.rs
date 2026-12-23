//! Copyright 2024 Cosmian Tech SAS

use cosmian_kms_base_hsm::hsm_capabilities::{
    AesCapabilities, AesGcmCapabilities, EcCapabilities, HsmCapabilities, HsmProvider,
    KeyDistributionCapabilities, RsaCapabilities,
};

/// Path to the `SmartcardHSM` `PKCS#11` shared library
pub const SMARTCARDHSM_PKCS11_LIB: &str = "/usr/local/lib/libsc-hsm-pkcs11.so";

#[cfg(test)]
#[cfg(feature = "smartcardhsm")]
mod tests;

pub struct SmartcardHsmCapabilityProvider;

impl HsmProvider for SmartcardHsmCapabilityProvider {
    fn capabilities() -> HsmCapabilities {
        HsmCapabilities {
            max_cbc_data_size: Some(1024),
            find_max_object_count: 16, // Don't overwhelm the smart card
            aes: AesCapabilities {
                supports_sensitive_attribute: true,
                key_wrap_pad_is_rfc5649: false,
                gcm: AesGcmCapabilities {
                    supports_caller_iv: true,
                    supports_message: true,
                },
            },
            rsa: RsaCapabilities {
                supports_sensitive_attribute: true,
                oaep_requires_source_data_ptr: false,
                supports_oaep_key_wrap: false,
            },
            ec: EcCapabilities {
                supports_sensitive_attribute: true,
                enforces_ecdsa_digest_strength: false,
            },
            supports_message_sign_verify: false,
            max_label_len: None,
            supports_key_dates: true,
            skip_finalize_on_drop: false,
            reports_key_local_attribute: false,
            max_concurrent_sessions: 8,
            key_distribution: KeyDistributionCapabilities::default(),
        }
    }
}

/// The smartcardhsm is fully supported by the `BaseHsm` implementation
pub type Smartcardhsm = cosmian_kms_base_hsm::BaseHsm<SmartcardHsmCapabilityProvider>;

#[cfg(test)]
mod key_distribution_status_tests {
    use cosmian_kms_base_hsm::hsm_capabilities::HsmProvider;

    use super::SmartcardHsmCapabilityProvider;

    /// Key distribution is validated on Kryoptic and Proteccio only. This model has not been
    /// measured, so it stays disabled (fail closed) and the KMS refuses it. Enable it only after
    /// `tests_shared::key_distribution_matches_capability` reports it as working on the hardware.
    #[test]
    fn key_distribution_is_disabled_until_validated() {
        assert!(
            !SmartcardHsmCapabilityProvider::capabilities()
                .key_distribution
                .supports_key_templates,
            "SmartCard-HSM must keep key distribution disabled until it is validated on hardware"
        );
    }
}
