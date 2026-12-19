//! Copyright 2024 Cosmian Tech SAS

use cosmian_kms_base_hsm::hsm_capabilities::{
    AesCapabilities, AesGcmCapabilities, EcCapabilities, HsmCapabilities, HsmProvider,
    RsaCapabilities,
};

/// Path to the AWS `CloudHSM` `PKCS#11` shared library (AWS `CloudHSM` Client SDK 5).
/// See <https://docs.aws.amazon.com/cloudhsm/latest/userguide/pkcs11-library-install.html>.
pub const AWS_CLOUDHSM_PKCS11_LIB: &str = "/opt/cloudhsm/lib/libcloudhsm_pkcs11.so";

#[cfg(test)]
#[cfg(feature = "aws_cloudhsm")]
mod tests;

/// Capability provider for AWS `CloudHSM` (Client SDK 5 PKCS#11 library).
pub struct AwsCloudHsmCapabilityProvider;

impl HsmProvider for AwsCloudHsmCapabilityProvider {
    fn capabilities() -> HsmCapabilities {
        HsmCapabilities {
            // Conservative default, in line with the other proprietary HSM vendors (Utimaco).
            find_max_object_count: 64,
            aes: AesCapabilities {
                supports_sensitive_attribute: false,
                gcm: AesGcmCapabilities {
                    supports_caller_iv: false,
                    ..Default::default()
                },
                ..Default::default()
            },
            rsa: RsaCapabilities {
                supports_sensitive_attribute: false,
                ..Default::default()
            },
            ec: EcCapabilities {
                supports_sensitive_attribute: false,
                enforces_ecdsa_digest_strength: true,
            },
            // C_GetAttributeValue on CKA_START_DATE/CKA_END_DATE returns CKR_ATTRIBUTE_TYPE_INVALID.
            supports_key_dates: false,
            ..Default::default()
        }
    }
}

/// AWS `CloudHSM` is fully supported by the `BaseHsm` implementation.
///
/// Authentication note: the PKCS#11 login PIN expected by AWS `CloudHSM`'s Crypto User (CU) is
/// the string `"<cu_username>:<cu_password>"` (see
/// <https://docs.aws.amazon.com/cloudhsm/latest/userguide/pkcs11-pin.html>). This is a pure
/// configuration convention: pass it directly as the `--hsm-password` value (or
/// `KMS_HSM_PASSWORD` environment variable) — no code change is required here.
pub type AwsCloudhsm = cosmian_kms_base_hsm::BaseHsm<AwsCloudHsmCapabilityProvider>;

#[cfg(test)]
mod key_distribution_status_tests {
    use cosmian_kms_base_hsm::hsm_capabilities::HsmProvider;

    use super::AwsCloudHsmCapabilityProvider;

    /// Key distribution is validated on Kryoptic and Proteccio only. This model has not been
    /// measured, so it stays disabled (fail closed) and the KMS refuses it. Enable it only after
    /// `tests_shared::key_distribution_matches_capability` reports it as working on the hardware.
    #[test]
    fn key_distribution_is_disabled_until_validated() {
        assert!(
            !AwsCloudHsmCapabilityProvider::capabilities()
                .key_distribution
                .supports_key_templates,
            "AWS CloudHSM must keep key distribution disabled until it is validated on hardware"
        );
    }
}
