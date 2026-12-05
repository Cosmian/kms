//! `C_WrapKey` of a secret key under an RSA public key or an AES key, with the mechanism the
//! caller selects (see [`KeyWrapAlgorithm`]).

use std::ptr;

use cosmian_kms_interfaces::KeyWrapAlgorithm;
use pkcs11_sys::{
    CK_MECHANISM, CK_MECHANISM_TYPE, CK_OBJECT_HANDLE, CK_RSA_AES_KEY_WRAP_PARAMS,
    CK_RSA_PKCS_OAEP_PARAMS, CK_ULONG, CKG_MGF1_SHA1, CKG_MGF1_SHA256, CKM_SHA_1, CKM_SHA256,
    CKZ_DATA_SPECIFIED,
};

use crate::{
    HError, HResult, hsm_call,
    session::{Session, session_impl::checked_output_length},
};

/// A FIPS build refuses the SHA-1 variants, like the other RSA schemes of the server.
#[cfg(not(feature = "non-fips"))]
pub(crate) const fn is_key_wrap_algorithm_supported(algorithm: KeyWrapAlgorithm) -> bool {
    !matches!(
        algorithm,
        KeyWrapAlgorithm::RsaOaepSha1 | KeyWrapAlgorithm::RsaAesKeyWrapSha1
    )
}

#[cfg(feature = "non-fips")]
pub(crate) const fn is_key_wrap_algorithm_supported(_: KeyWrapAlgorithm) -> bool {
    true
}

/// One RSA-4096 block plus the KWP of a key of 64 bytes or less (`CKM_RSA_AES_KEY_WRAP`).
const MAX_WRAPPED_LENGTH: usize = 4096 / 8 + 64 + 16;

/// Hash and MGF1 of the OAEP step of an RSA wrap variant (unused by the AES variants).
const fn oaep_hash(algorithm: KeyWrapAlgorithm) -> (CK_MECHANISM_TYPE, CK_ULONG) {
    match algorithm {
        KeyWrapAlgorithm::RsaOaepSha1 | KeyWrapAlgorithm::RsaAesKeyWrapSha1 => {
            (CKM_SHA_1, CKG_MGF1_SHA1)
        }
        _ => (CKM_SHA256, CKG_MGF1_SHA256),
    }
}

impl Session {
    /// Refuse a non-extractable key with [`HError::Sensitive`], whatever return code the HSM
    /// would give for a wrap of it.
    pub fn ensure_extractable(&self, key: CK_OBJECT_HANDLE) -> HResult<()> {
        if self.is_extractable(key)? == Some(false) {
            return Err(HError::Sensitive(
                "the key is not extractable (CKA_EXTRACTABLE=false)".to_owned(),
            ));
        }
        Ok(())
    }

    /// `C_WrapKey` of `key` under `wrapping_key` with `mechanism_type`, which the caller has
    /// resolved from `algorithm` for the slot.
    ///
    /// A non-extractable key is refused with [`HError::Sensitive`] (see
    /// [`Self::ensure_extractable`]).
    pub fn wrap_key(
        &self,
        wrapping_key: CK_OBJECT_HANDLE,
        key: CK_OBJECT_HANDLE,
        mechanism_type: CK_MECHANISM_TYPE,
        algorithm: KeyWrapAlgorithm,
    ) -> HResult<Vec<u8>> {
        if !is_key_wrap_algorithm_supported(algorithm) {
            return Err(HError::Default(format!(
                "{algorithm:?} is unavailable in FIPS mode"
            )));
        }
        self.ensure_extractable(key)?;
        let is_oaep = matches!(
            algorithm,
            KeyWrapAlgorithm::RsaOaepSha1 | KeyWrapAlgorithm::RsaOaepSha256
        );
        // `CKM_RSA_AES_KEY_WRAP` carries the same OAEP parameters
        let uses_oaep = is_oaep
            || matches!(
                algorithm,
                KeyWrapAlgorithm::RsaAesKeyWrapSha1 | KeyWrapAlgorithm::RsaAesKeyWrapSha256
            );
        if uses_oaep && !self.hsm_capabilities().rsa.supports_oaep_key_wrap {
            return Err(HError::Default(
                "RSA-OAEP key wrapping (CKM_RSA_PKCS_OAEP C_WrapKey/C_UnwrapKey) is not \
                 supported by this HSM"
                    .to_owned(),
            ));
        }

        // Empty OAEP label: some HSMs require a non-null source pointer, others a NULL one.
        let mut oaep_label = 0_u8;
        let source_data = if self.hsm_capabilities().rsa.oaep_requires_source_data_ptr {
            (&raw mut oaep_label).cast::<std::ffi::c_void>()
        } else {
            ptr::null_mut()
        };
        let (hash_alg, mgf) = oaep_hash(algorithm);
        let mut oaep_params = CK_RSA_PKCS_OAEP_PARAMS {
            hashAlg: hash_alg,
            mgf,
            source: CKZ_DATA_SPECIFIED,
            pSourceData: source_data,
            ulSourceDataLen: 0,
        };
        let mut rsa_aes_params = CK_RSA_AES_KEY_WRAP_PARAMS {
            ulAESKeyBits: 256,
            pOAEPParams: &raw mut oaep_params,
        };
        let (parameter, parameter_len) = match algorithm {
            KeyWrapAlgorithm::RsaOaepSha1 | KeyWrapAlgorithm::RsaOaepSha256 => (
                (&raw mut oaep_params).cast::<std::ffi::c_void>(),
                size_of::<CK_RSA_PKCS_OAEP_PARAMS>(),
            ),
            KeyWrapAlgorithm::RsaAesKeyWrapSha1 | KeyWrapAlgorithm::RsaAesKeyWrapSha256 => (
                (&raw mut rsa_aes_params).cast::<std::ffi::c_void>(),
                size_of::<CK_RSA_AES_KEY_WRAP_PARAMS>(),
            ),
            KeyWrapAlgorithm::AesKeyWrap | KeyWrapAlgorithm::AesKeyWrapPad => (ptr::null_mut(), 0),
        };
        let mut mechanism = CK_MECHANISM {
            mechanism: mechanism_type,
            pParameter: parameter,
            ulParameterLen: CK_ULONG::try_from(parameter_len)?,
        };

        // no length probe (SoftHSM2 rejects probes): allocate the upper bound
        let mut wrapped = vec![0_u8; MAX_WRAPPED_LENGTH];
        let mut wrapped_len = CK_ULONG::try_from(wrapped.len())?;
        hsm_call!(
            self.hsm(),
            "Failed to wrap key",
            C_WrapKey,
            self.session_handle(),
            &raw mut mechanism,
            wrapping_key,
            key,
            wrapped.as_mut_ptr(),
            &raw mut wrapped_len
        );
        wrapped.truncate(checked_output_length(wrapped_len, wrapped.len())?);
        Ok(wrapped)
    }
}
