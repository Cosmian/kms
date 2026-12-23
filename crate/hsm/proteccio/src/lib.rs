//! Copyright 2024 Cosmian Tech SAS
use cosmian_kms_base_hsm::{
    BaseHsm,
    hsm_capabilities::{
        AesCapabilities, AesGcmCapabilities, EcCapabilities, HsmCapabilities, HsmProvider,
        KeyDistributionCapabilities, RsaCapabilities,
    },
};

/// Path to the Proteccio `PKCS#11` shared library
pub const PROTECCIO_PKCS11_LIB: &str = "/lib/libnethsm.so";

pub struct ProteccioCapabilityProvider;

impl HsmProvider for ProteccioCapabilityProvider {
    fn capabilities() -> HsmCapabilities {
        HsmCapabilities {
            max_cbc_data_size: None,
            find_max_object_count: 64,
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
                supports_oaep_key_wrap: true,
            },
            ec: EcCapabilities {
                supports_sensitive_attribute: true,
                enforces_ecdsa_digest_strength: false,
            },
            supports_message_sign_verify: false,
            max_label_len: Some(128),
            supports_key_dates: true,
            skip_finalize_on_drop: false,
            reports_key_local_attribute: false,
            max_concurrent_sessions: 128,
            // Probed on hardware (issue #1715): SP 800-108 derivation and wrapping work; the
            // two flags below were set to the values under which the whole suite passes.
            key_distribution: KeyDistributionCapabilities {
                supports_key_templates: true,
                // C_GenerateKey with a CKA_DERIVE_TEMPLATE is refused with
                // CKR_ATTRIBUTE_TYPE_INVALID, also without CKA_WRAP_WITH_TRUSTED in it.
                stores_key_templates: false,
                enforces_key_templates: false,
                // A user session cannot create a KEK with CKA_TRUSTED=TRUE (CKR_USER_NOT_LOGGED_IN,
                // so the attribute looks Security Officer gated). The shared tests provision the
                // KEK from a user session, so this is a limit of that harness: the HSM probably
                // supports an SO-set trusted KEK, and CKA_WRAP_WITH_TRUSTED enforcement is unmeasured.
                supports_trusted_keys: false,
            },
        }
    }
}

pub type Proteccio = BaseHsm<ProteccioCapabilityProvider>;

#[cfg(test)]
#[cfg(feature = "proteccio")]
mod tests;
