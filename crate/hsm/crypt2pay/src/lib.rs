//! Copyright 2025 Cosmian Tech SAS
use cosmian_kms_base_hsm::{
    BaseHsm,
    hsm_capabilities::{
        AesCapabilities, AesGcmCapabilities, EcCapabilities, HsmCapabilities, HsmProvider,
        KeyDistributionCapabilities, RsaCapabilities,
    },
};

/// Path to the Crypt2pay `PKCS#11` shared library
pub const CRYPT2PAY_PKCS11_LIB: &str = "/lib/libpkcs11c2p.so";

pub struct Crypt2payCapabilityProvider;

impl HsmProvider for Crypt2payCapabilityProvider {
    fn capabilities() -> HsmCapabilities {
        HsmCapabilities {
            max_cbc_data_size: None,
            find_max_object_count: 64,
            // libpkcs11c2p.so stubs both v3 families as notimpl.c (CKR_FUNCTION_NOT_SUPPORTED, 0x54):
            // C_MessageEncryptInit and C_MessageSignInit, on the simulator and the real HSM alike.
            aes: AesCapabilities {
                supports_sensitive_attribute: true,
                // This flag governs `CKM_AES_KEY_WRAP_PAD` only. The `CKM_AES_KEY_WRAP_KWP`
                // output has the RFC 5649 length on the simulator, but a real HSM reported 32
                // bytes for a 32-byte key: to confirm on the hardware.
                key_wrap_pad_is_rfc5649: false,
                gcm: AesGcmCapabilities {
                    supports_caller_iv: true,
                    supports_message: false,
                },
            },
            rsa: RsaCapabilities {
                supports_sensitive_attribute: true,
                oaep_requires_source_data_ptr: false,
                supports_oaep_key_wrap: true,
            },
            ec: EcCapabilities {
                supports_sensitive_attribute: true,
                enforces_ecdsa_digest_strength: false,
            },
            supports_message_sign_verify: false,
            max_label_len: None,
            supports_key_dates: false,
            skip_finalize_on_drop: true,
            max_concurrent_sessions: 128,
            key_distribution: KeyDistributionCapabilities::default(),
        }
    }
}

pub type Crypt2pay = BaseHsm<Crypt2payCapabilityProvider>;

#[cfg(test)]
#[cfg(feature = "crypt2pay")]
mod tests;
