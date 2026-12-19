//! Copyright 2025 Cosmian Tech SAS
use cosmian_kms_base_hsm::{
    BaseHsm,
    hsm_capabilities::{AesCapabilities, AesGcmCapabilities, HsmCapabilities, HsmProvider},
};

/// Path to the Crypt2pay `PKCS#11` shared library
pub const CRYPT2PAY_PKCS11_LIB: &str = "/lib/libpkcs11c2p.so";

pub struct Crypt2payCapabilityProvider;

impl HsmProvider for Crypt2payCapabilityProvider {
    fn capabilities() -> HsmCapabilities {
        HsmCapabilities {
            find_max_object_count: 64,
            // libpkcs11c2p.so stubs both v3 families as notimpl.c (CKR_FUNCTION_NOT_SUPPORTED, 0x54):
            // C_MessageEncryptInit and C_MessageSignInit, on the simulator and the real HSM alike.
            // `key_wrap_pad_is_rfc5649` governs `CKM_AES_KEY_WRAP_PAD` only. The
            // `CKM_AES_KEY_WRAP_KWP` output has the RFC 5649 length on the simulator, but a real
            // HSM reported 32 bytes for a 32-byte key: to confirm on the hardware.
            aes: AesCapabilities {
                gcm: AesGcmCapabilities {
                    supports_message: false,
                    ..Default::default()
                },
                ..Default::default()
            },
            supports_key_dates: false,
            skip_finalize_on_drop: true,
            ..Default::default()
        }
    }
}

pub type Crypt2pay = BaseHsm<Crypt2payCapabilityProvider>;

#[cfg(test)]
#[cfg(feature = "crypt2pay")]
mod tests;

#[cfg(test)]
mod key_distribution_status_tests {
    use cosmian_kms_base_hsm::hsm_capabilities::HsmProvider;

    use super::Crypt2payCapabilityProvider;

    /// Key distribution is validated on Kryoptic and Proteccio only. This model has not been
    /// measured, so it stays disabled (fail closed) and the KMS refuses it. Enable it only after
    /// `tests_shared::key_distribution_matches_capability` reports it as working on the hardware.
    #[test]
    fn key_distribution_is_disabled_until_validated() {
        assert!(
            !Crypt2payCapabilityProvider::capabilities()
                .key_distribution
                .supports_key_templates,
            "Crypt2pay must keep key distribution disabled until it is validated on hardware"
        );
    }
}
