use std::{collections::HashSet, ptr};

use pkcs11_sys::{
    CK_ATTRIBUTE, CK_BBOOL, CK_FALSE, CK_KEY_TYPE, CK_MECHANISM, CK_MECHANISM_PTR,
    CK_OBJECT_HANDLE, CK_RSA_PKCS_OAEP_PARAMS, CK_TRUE, CK_ULONG, CKA_CLASS, CKA_DECRYPT,
    CKA_ENCRYPT, CKA_EXTRACTABLE, CKA_ID, CKA_KEY_TYPE, CKA_LABEL, CKA_MODULUS_BITS, CKA_PRIVATE,
    CKA_PUBLIC_EXPONENT, CKA_SENSITIVE, CKA_SIGN, CKA_TOKEN, CKA_UNWRAP, CKA_VERIFY, CKA_WRAP,
    CKG_MGF1_SHA1, CKG_MGF1_SHA256, CKK_AES, CKK_RSA, CKM_RSA_PKCS_KEY_PAIR_GEN, CKM_RSA_PKCS_OAEP,
    CKM_SHA_1, CKM_SHA256, CKO_SECRET_KEY, CKZ_DATA_SPECIFIED,
};

use super::{serialize_tagged_label, utf8_label};
use crate::{HError, HResult, hsm_call, session::Session};

#[derive(Debug, Clone, Copy)]
pub enum RsaKeySize {
    Rsa2048,
    Rsa3072,
    Rsa4096,
}

#[derive(Debug, Clone, Copy)]
pub enum RsaOaepDigest {
    SHA1,
    SHA256,
}

impl Session {
    /// Generate RSA key pair and return the private and public key handles
    /// in this order
    ///
    /// If exportable is set to `false`, the `sensitive` flag is set to true,
    /// and the private key will not be exportable.
    /// # Arguments
    /// * `sk_id` - The ID of the private key
    /// * `pk_id` - The ID of the public key
    /// * `key_size` - The size of the RSA key
    /// * `label` - The label of the keys
    /// * `sensitive` - If the private key is sensitive
    /// # Returns
    /// * `Ok((HsmId, HsmId))` - The private and public key handles
    pub fn generate_rsa_key_pair(
        &self,
        sk_id: &[u8],
        pk_id: &[u8],
        key_size: RsaKeySize,
        sensitive: bool,
        tags: Option<&HashSet<String>>,
    ) -> HResult<(CK_OBJECT_HANDLE, CK_OBJECT_HANDLE)> {
        let key_type = CKK_RSA;
        let true_value = CK_TRUE;
        let modulus_bits: CK_ULONG = match key_size {
            RsaKeySize::Rsa2048 => 2048,
            RsaKeySize::Rsa3072 => 3072,
            RsaKeySize::Rsa4096 => 4096,
        };
        let public_exponent: [u8; 3] = [0x01, 0x00, 0x01];
        let is_sensitive = if sensitive { CK_TRUE } else { CK_FALSE };
        // A sensitive private key must not be extractable: derive CKA_EXTRACTABLE
        // from the `sensitive` flag instead of hard-coding it to CK_TRUE.
        let extractable = if sensitive { CK_FALSE } else { CK_TRUE };
        let sk_label =
            serialize_tagged_label(sk_id, tags, None, self.hsm_capabilities().max_label_len)?
                .unwrap_or_else(|| utf8_label(sk_id));
        let pk_label =
            serialize_tagged_label(pk_id, tags, None, self.hsm_capabilities().max_label_len)?
                .unwrap_or_else(|| utf8_label(pk_id));
        let mut pub_key_template = vec![
            CK_ATTRIBUTE {
                type_: CKA_KEY_TYPE,
                pValue: std::ptr::from_ref(&key_type)
                    .cast::<std::ffi::c_void>()
                    .cast_mut(),
                ulValueLen: CK_ULONG::try_from(size_of::<CK_KEY_TYPE>())?,
            },
            CK_ATTRIBUTE {
                type_: CKA_TOKEN,
                pValue: std::ptr::from_ref(&true_value)
                    .cast::<std::ffi::c_void>()
                    .cast_mut(),
                ulValueLen: CK_ULONG::try_from(size_of::<CK_BBOOL>())?,
            },
            CK_ATTRIBUTE {
                type_: CKA_PRIVATE,
                pValue: std::ptr::from_ref(&true_value)
                    .cast::<std::ffi::c_void>()
                    .cast_mut(),
                ulValueLen: CK_ULONG::try_from(size_of::<CK_BBOOL>())?,
            },
            CK_ATTRIBUTE {
                type_: CKA_ENCRYPT,
                pValue: std::ptr::from_ref(&true_value)
                    .cast::<std::ffi::c_void>()
                    .cast_mut(),
                ulValueLen: CK_ULONG::try_from(size_of::<CK_BBOOL>())?,
            },
            CK_ATTRIBUTE {
                type_: CKA_MODULUS_BITS,
                pValue: std::ptr::from_ref(&modulus_bits)
                    .cast::<std::ffi::c_void>()
                    .cast_mut(),
                ulValueLen: CK_ULONG::try_from(size_of_val(&modulus_bits))?,
            },
            CK_ATTRIBUTE {
                type_: CKA_PUBLIC_EXPONENT,
                pValue: public_exponent
                    .as_ptr()
                    .cast::<std::ffi::c_void>()
                    .cast_mut(),
                ulValueLen: CK_ULONG::try_from(public_exponent.len())?,
            },
            CK_ATTRIBUTE {
                type_: CKA_LABEL,
                pValue: pk_label.as_ptr().cast::<std::ffi::c_void>().cast_mut(),
                ulValueLen: CK_ULONG::try_from(pk_label.len())?,
            },
            CK_ATTRIBUTE {
                type_: CKA_ID,
                pValue: pk_id.as_ptr().cast::<std::ffi::c_void>().cast_mut(),
                ulValueLen: CK_ULONG::try_from(pk_id.len())?,
            },
            CK_ATTRIBUTE {
                type_: CKA_WRAP,
                pValue: std::ptr::from_ref(&true_value)
                    .cast::<std::ffi::c_void>()
                    .cast_mut(),
                ulValueLen: CK_ULONG::try_from(size_of::<CK_BBOOL>())?,
            },
            CK_ATTRIBUTE {
                type_: CKA_VERIFY,
                pValue: std::ptr::from_ref(&true_value)
                    .cast::<std::ffi::c_void>()
                    .cast_mut(),
                ulValueLen: CK_ULONG::try_from(size_of::<CK_BBOOL>())?,
            },
        ];

        let mut priv_key_template = vec![
            CK_ATTRIBUTE {
                type_: CKA_KEY_TYPE,
                pValue: std::ptr::from_ref(&key_type)
                    .cast::<std::ffi::c_void>()
                    .cast_mut(),
                ulValueLen: CK_ULONG::try_from(size_of::<CK_KEY_TYPE>())?,
            },
            CK_ATTRIBUTE {
                type_: CKA_TOKEN,
                pValue: std::ptr::from_ref(&true_value)
                    .cast::<std::ffi::c_void>()
                    .cast_mut(),
                ulValueLen: CK_ULONG::try_from(size_of::<CK_BBOOL>())?,
            },
            CK_ATTRIBUTE {
                type_: CKA_PRIVATE,
                pValue: std::ptr::from_ref(&true_value)
                    .cast::<std::ffi::c_void>()
                    .cast_mut(),
                ulValueLen: CK_ULONG::try_from(size_of::<CK_BBOOL>())?,
            },
            CK_ATTRIBUTE {
                type_: CKA_DECRYPT,
                pValue: std::ptr::from_ref(&true_value)
                    .cast::<std::ffi::c_void>()
                    .cast_mut(),
                ulValueLen: CK_ULONG::try_from(size_of::<CK_BBOOL>())?,
            },
            CK_ATTRIBUTE {
                type_: CKA_LABEL,
                pValue: sk_label.as_ptr().cast::<std::ffi::c_void>().cast_mut(),
                ulValueLen: CK_ULONG::try_from(sk_label.len())?,
            },
            CK_ATTRIBUTE {
                type_: CKA_ID,
                pValue: sk_id.as_ptr().cast::<std::ffi::c_void>().cast_mut(),
                ulValueLen: CK_ULONG::try_from(sk_id.len())?,
            },
            CK_ATTRIBUTE {
                type_: CKA_UNWRAP,
                pValue: std::ptr::from_ref(&true_value)
                    .cast::<std::ffi::c_void>()
                    .cast_mut(),
                ulValueLen: CK_ULONG::try_from(size_of::<CK_BBOOL>())?,
            },
            CK_ATTRIBUTE {
                type_: CKA_SIGN,
                pValue: std::ptr::from_ref(&true_value)
                    .cast::<std::ffi::c_void>()
                    .cast_mut(),
                ulValueLen: CK_ULONG::try_from(size_of::<CK_BBOOL>())?,
            },
            CK_ATTRIBUTE {
                type_: CKA_SENSITIVE,
                pValue: std::ptr::from_ref(&is_sensitive)
                    .cast::<std::ffi::c_void>()
                    .cast_mut(),
                ulValueLen: CK_ULONG::try_from(size_of::<CK_BBOOL>())?,
            },
            CK_ATTRIBUTE {
                type_: CKA_EXTRACTABLE,
                pValue: (&raw const extractable)
                    .cast::<std::ffi::c_void>()
                    .cast_mut(),
                ulValueLen: CK_ULONG::try_from(size_of::<CK_BBOOL>())?,
            },
        ];

        // AWS CloudHSM workaround: remove CKA_SENSITIVE attribute entirely
        // since it explicitly rejects any explicit value for RSA keys.
        // Rely on CKA_EXTRACTABLE alone to control sensitivity/extractability.
        if !self.hsm_capabilities().rsa.supports_sensitive_attribute {
            priv_key_template.retain(|attr| attr.type_ != CKA_SENSITIVE);
        }

        let mut mechanism = CK_MECHANISM {
            mechanism: CKM_RSA_PKCS_KEY_PAIR_GEN,
            pParameter: ptr::null_mut(),
            ulParameterLen: 0,
        };

        let mut pub_key_handle = CK_OBJECT_HANDLE::default();
        let mut priv_key_handle = CK_OBJECT_HANDLE::default();
        let p_mechanism: CK_MECHANISM_PTR = &raw mut mechanism;

        hsm_call!(
            self.hsm(),
            "Failed generating RSA key pair",
            C_GenerateKeyPair,
            self.session_handle(),
            p_mechanism,
            pub_key_template.as_mut_ptr(),
            CK_ULONG::try_from(pub_key_template.len())?,
            priv_key_template.as_mut_ptr(),
            CK_ULONG::try_from(priv_key_template.len())?,
            &raw mut pub_key_handle,
            &raw mut priv_key_handle
        );

        self.object_handles_cache()
            .insert(sk_id.to_vec(), priv_key_handle)?;
        self.object_handles_cache()
            .insert(pk_id.to_vec(), pub_key_handle)?;

        Ok((priv_key_handle, pub_key_handle))
    }

    pub fn wrap_aes_key_with_rsa_oaep(
        &self,
        wrapping_key_handle: CK_OBJECT_HANDLE,
        aes_key_handle: CK_OBJECT_HANDLE,
        digest: RsaOaepDigest,
    ) -> HResult<Vec<u8>> {
        if !self.hsm_capabilities().rsa.supports_oaep_key_wrap {
            return Err(HError::Default(
                "RSA-OAEP key wrapping (CKM_RSA_PKCS_OAEP C_WrapKey/C_UnwrapKey) is not \
                 supported by this HSM"
                    .to_owned(),
            ));
        }
        let mut oaep_params = match digest {
            RsaOaepDigest::SHA256 => CK_RSA_PKCS_OAEP_PARAMS {
                hashAlg: CKM_SHA256,
                mgf: CKG_MGF1_SHA256,
                source: CKZ_DATA_SPECIFIED,
                pSourceData: ptr::null_mut(),
                ulSourceDataLen: 0,
            },
            RsaOaepDigest::SHA1 => CK_RSA_PKCS_OAEP_PARAMS {
                hashAlg: CKM_SHA_1,
                mgf: CKG_MGF1_SHA1,
                source: CKZ_DATA_SPECIFIED,
                pSourceData: ptr::null_mut(),
                ulSourceDataLen: 0,
            },
        };

        let mut mechanism = CK_MECHANISM {
            mechanism: CKM_RSA_PKCS_OAEP,
            pParameter: (&raw mut oaep_params).cast::<std::ffi::c_void>(),
            ulParameterLen: CK_ULONG::try_from(size_of::<CK_RSA_PKCS_OAEP_PARAMS>())?,
        };

        // SoftHSM2 rejects the PKCS#11 two-call length probe for RSA-OAEP
        // wrapping. Allocate the largest supported RSA ciphertext buffer
        // directly; C_WrapKey returns the actual length.
        let mut wrapped_key = vec![0_u8; 4096 / 8];
        let mut wrapped_key_len = CK_ULONG::try_from(wrapped_key.len())?;

        hsm_call!(
            self.hsm(),
            "Failed to wrap key",
            C_WrapKey,
            self.session_handle(),
            &raw mut mechanism,
            wrapping_key_handle,
            aes_key_handle,
            wrapped_key.as_mut_ptr(),
            &raw mut wrapped_key_len
        );

        wrapped_key.truncate(usize::try_from(wrapped_key_len)?);
        Ok(wrapped_key)
    }

    pub fn unwrap_aes_key_with_rsa_oaep(
        &self,
        unwrapping_key_handle: CK_OBJECT_HANDLE,
        wrapped_aes_key: &[u8],
        aes_key_label: &str,
        digest: RsaOaepDigest,
    ) -> HResult<CK_OBJECT_HANDLE> {
        if !self.hsm_capabilities().rsa.supports_oaep_key_wrap {
            return Err(HError::Default(
                "RSA-OAEP key wrapping (CKM_RSA_PKCS_OAEP C_WrapKey/C_UnwrapKey) is not \
                 supported by this HSM"
                    .to_owned(),
            ));
        }
        let mut wrapped_key = wrapped_aes_key.to_vec();
        // Empty OAEP label: SoftHSM2 requires a non-null source pointer, AWS
        // CloudHSM requires NULL (see `RsaCapabilities::oaep_requires_source_data_ptr`).
        let mut oaep_label = 0_u8;
        let source_data = if self.hsm_capabilities().rsa.oaep_requires_source_data_ptr {
            (&raw mut oaep_label).cast::<std::ffi::c_void>()
        } else {
            ptr::null_mut()
        };
        let mut oaep_params = match digest {
            RsaOaepDigest::SHA256 => CK_RSA_PKCS_OAEP_PARAMS {
                hashAlg: CKM_SHA256,
                mgf: CKG_MGF1_SHA256,
                source: CKZ_DATA_SPECIFIED,
                pSourceData: source_data,
                ulSourceDataLen: 0,
            },
            RsaOaepDigest::SHA1 => CK_RSA_PKCS_OAEP_PARAMS {
                hashAlg: CKM_SHA_1,
                mgf: CKG_MGF1_SHA1,
                source: CKZ_DATA_SPECIFIED,
                pSourceData: source_data,
                ulSourceDataLen: 0,
            },
        };

        let mut mechanism = CK_MECHANISM {
            mechanism: CKM_RSA_PKCS_OAEP,
            pParameter: (&raw mut oaep_params).cast::<std::ffi::c_void>(),
            ulParameterLen: CK_ULONG::try_from(size_of::<CK_RSA_PKCS_OAEP_PARAMS>())?,
        };

        // Unwrap the key
        let mut aes_key_template = [
            CK_ATTRIBUTE {
                type_: CKA_CLASS,
                pValue: std::ptr::from_ref(&CKO_SECRET_KEY)
                    .cast::<std::ffi::c_void>()
                    .cast_mut(),
                ulValueLen: CK_ULONG::try_from(size_of::<CK_ULONG>())?,
            },
            CK_ATTRIBUTE {
                type_: CKA_KEY_TYPE,
                pValue: std::ptr::from_ref(&CKK_AES)
                    .cast::<std::ffi::c_void>()
                    .cast_mut(),
                ulValueLen: CK_ULONG::try_from(size_of::<CK_ULONG>())?,
            },
            CK_ATTRIBUTE {
                type_: CKA_TOKEN,
                pValue: std::ptr::from_ref(&CK_TRUE)
                    .cast::<std::ffi::c_void>()
                    .cast_mut(),
                ulValueLen: CK_ULONG::try_from(size_of::<CK_BBOOL>())?,
            },
            CK_ATTRIBUTE {
                type_: CKA_LABEL,
                pValue: aes_key_label.as_ptr().cast::<std::ffi::c_void>().cast_mut(),
                ulValueLen: CK_ULONG::try_from(aes_key_label.len())?,
            },
            CK_ATTRIBUTE {
                type_: CKA_PRIVATE,
                pValue: std::ptr::from_ref(&CK_TRUE)
                    .cast::<std::ffi::c_void>()
                    .cast_mut(),
                ulValueLen: CK_ULONG::try_from(size_of::<CK_BBOOL>())?,
            },
            CK_ATTRIBUTE {
                type_: CKA_SENSITIVE,
                pValue: std::ptr::from_ref(&CK_TRUE)
                    .cast::<std::ffi::c_void>()
                    .cast_mut(),
                ulValueLen: CK_ULONG::try_from(size_of::<CK_BBOOL>())?,
            },
            CK_ATTRIBUTE {
                type_: CKA_EXTRACTABLE,
                pValue: std::ptr::from_ref(&CK_TRUE)
                    .cast::<std::ffi::c_void>()
                    .cast_mut(),
                ulValueLen: CK_ULONG::try_from(size_of::<CK_BBOOL>())?,
            },
            CK_ATTRIBUTE {
                type_: CKA_ENCRYPT,
                pValue: std::ptr::from_ref(&CK_TRUE)
                    .cast::<std::ffi::c_void>()
                    .cast_mut(),
                ulValueLen: CK_ULONG::try_from(size_of::<CK_BBOOL>())?,
            },
            CK_ATTRIBUTE {
                type_: CKA_DECRYPT,
                pValue: std::ptr::from_ref(&CK_TRUE)
                    .cast::<std::ffi::c_void>()
                    .cast_mut(),
                ulValueLen: CK_ULONG::try_from(size_of::<CK_BBOOL>())?,
            },
        ];
        let mut unwrapped_key_handle: CK_OBJECT_HANDLE = 0;
        hsm_call!(
            self.hsm(),
            "Failed to unwrap key",
            C_UnwrapKey,
            self.session_handle(),
            &raw mut mechanism,
            unwrapping_key_handle,
            wrapped_key.as_mut_ptr(),
            CK_ULONG::try_from(wrapped_key.len())?,
            aes_key_template.as_mut_ptr(),
            CK_ULONG::try_from(aes_key_template.len())?,
            &raw mut unwrapped_key_handle
        );

        Ok(unwrapped_key_handle)
    }
}
