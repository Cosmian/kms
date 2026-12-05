//! Re-wrap of an RSA-OAEP wrapped AES key under an ECDH-derived key, so the AES key leaves the
//! HSM only wrapped, under a key that the peer holding the ephemeral EC private key re-derives.

use std::ptr;

use pkcs11_sys::{
    CK_ATTRIBUTE, CK_BBOOL, CK_ECDH1_DERIVE_PARAMS, CK_FALSE, CK_MECHANISM, CK_OBJECT_HANDLE,
    CK_RSA_PKCS_OAEP_PARAMS, CK_TRUE, CK_ULONG, CKA_CLASS, CKA_EXTRACTABLE, CKA_KEY_TYPE,
    CKA_PRIVATE, CKA_SENSITIVE, CKA_TOKEN, CKA_VALUE_LEN, CKA_WRAP, CKD_SHA256_KDF, CKG_MGF1_SHA1,
    CKG_MGF1_SHA256, CKK_AES, CKM_AES_KEY_WRAP, CKM_ECDH1_DERIVE, CKM_RSA_PKCS_OAEP, CKM_SHA_1,
    CKM_SHA256, CKO_SECRET_KEY, CKZ_DATA_SPECIFIED,
};

use crate::{
    HResult, hsm_call,
    session::{RsaOaepDigest, Session, session_impl::checked_output_length},
};

/// Length of the AES-256 key derived by ECDH.
const DERIVED_KEY_LENGTH: CK_ULONG = 32;

/// Largest RSA-OAEP plaintext (RSA-4096) plus the RFC 3394 integrity block.
const MAX_WRAPPED_LENGTH: usize = 4096 / 8 + 8;

fn ulong_attribute(type_: CK_ULONG, value: &CK_ULONG) -> HResult<CK_ATTRIBUTE> {
    Ok(CK_ATTRIBUTE {
        type_,
        pValue: ptr::from_ref(value).cast::<std::ffi::c_void>().cast_mut(),
        ulValueLen: CK_ULONG::try_from(size_of::<CK_ULONG>())?,
    })
}

fn bool_attribute(type_: CK_ULONG, value: &CK_BBOOL) -> HResult<CK_ATTRIBUTE> {
    Ok(CK_ATTRIBUTE {
        type_,
        pValue: ptr::from_ref(value).cast::<std::ffi::c_void>().cast_mut(),
        ulValueLen: CK_ULONG::try_from(size_of::<CK_BBOOL>())?,
    })
}

impl Session {
    /// `C_UnwrapKey` (RSA-OAEP, `digest`) of `wrapped` under `rsa_key` into a sensitive,
    /// extractable session AES key, then `C_WrapKey` (`CKM_AES_KEY_WRAP`, RFC 3394) of that key
    /// under the AES-256 session key that `CKM_ECDH1_DERIVE` derives from `ec_key` and
    /// `peer_point` (uncompressed SEC1 point) with the ANSI X9.63 SHA-256 KDF over `shared_info`.
    /// The unwrapped key leaves the HSM only in that wrapped form; both session objects are
    /// destroyed before returning.
    pub fn rewrap_rsa_oaep_under_ecdh(
        &self,
        rsa_key: CK_OBJECT_HANDLE,
        digest: RsaOaepDigest,
        wrapped: &[u8],
        ec_key: CK_OBJECT_HANDLE,
        peer_point: &[u8],
        shared_info: &[u8],
    ) -> HResult<Vec<u8>> {
        let unwrapped = self.unwrap_rsa_oaep_to_session_key(rsa_key, digest, wrapped)?;
        let rewrapped = self.wrap_under_ecdh_key(unwrapped, ec_key, peer_point, shared_info);
        let destroyed = self.destroy_object(unwrapped);
        let rewrapped = rewrapped?;
        destroyed?;
        Ok(rewrapped)
    }

    fn unwrap_rsa_oaep_to_session_key(
        &self,
        rsa_key: CK_OBJECT_HANDLE,
        digest: RsaOaepDigest,
        wrapped: &[u8],
    ) -> HResult<CK_OBJECT_HANDLE> {
        let mut wrapped = wrapped.to_vec();
        // Empty OAEP label: SoftHSM2 requires a non-null source pointer, AWS CloudHSM NULL.
        let mut oaep_label = 0_u8;
        let source_data = if self.hsm_capabilities().rsa.oaep_requires_source_data_ptr {
            (&raw mut oaep_label).cast::<std::ffi::c_void>()
        } else {
            ptr::null_mut()
        };
        let (hash_alg, mgf) = match digest {
            RsaOaepDigest::SHA256 => (CKM_SHA256, CKG_MGF1_SHA256),
            RsaOaepDigest::SHA1 => (CKM_SHA_1, CKG_MGF1_SHA1),
        };
        let mut oaep_params = CK_RSA_PKCS_OAEP_PARAMS {
            hashAlg: hash_alg,
            mgf,
            source: CKZ_DATA_SPECIFIED,
            pSourceData: source_data,
            ulSourceDataLen: 0,
        };
        let mut mechanism = CK_MECHANISM {
            mechanism: CKM_RSA_PKCS_OAEP,
            pParameter: (&raw mut oaep_params).cast::<std::ffi::c_void>(),
            ulParameterLen: CK_ULONG::try_from(size_of::<CK_RSA_PKCS_OAEP_PARAMS>())?,
        };
        // No CKA_VALUE_LEN: the length comes from the unwrapped value, and some HSMs refuse it in a
        // C_UnwrapKey template.
        let mut template = [
            ulong_attribute(CKA_CLASS, &CKO_SECRET_KEY)?,
            ulong_attribute(CKA_KEY_TYPE, &CKK_AES)?,
            bool_attribute(CKA_TOKEN, &CK_FALSE)?,
            bool_attribute(CKA_PRIVATE, &CK_TRUE)?,
            bool_attribute(CKA_SENSITIVE, &CK_TRUE)?,
            bool_attribute(CKA_EXTRACTABLE, &CK_TRUE)?,
        ];
        let mut handle: CK_OBJECT_HANDLE = 0;
        hsm_call!(
            self.hsm(),
            "Failed to unwrap the RSA-OAEP wrapped key into a session key",
            C_UnwrapKey,
            self.session_handle(),
            &raw mut mechanism,
            rsa_key,
            wrapped.as_mut_ptr(),
            CK_ULONG::try_from(wrapped.len())?,
            template.as_mut_ptr(),
            CK_ULONG::try_from(template.len())?,
            &raw mut handle
        );
        Ok(handle)
    }

    fn wrap_under_ecdh_key(
        &self,
        key: CK_OBJECT_HANDLE,
        ec_key: CK_OBJECT_HANDLE,
        peer_point: &[u8],
        shared_info: &[u8],
    ) -> HResult<Vec<u8>> {
        let mut public_data = peer_point.to_vec();
        let mut shared_data = shared_info.to_vec();
        let mut ecdh_params = CK_ECDH1_DERIVE_PARAMS {
            kdf: CKD_SHA256_KDF,
            ulSharedDataLen: CK_ULONG::try_from(shared_data.len())?,
            pSharedData: shared_data.as_mut_ptr(),
            ulPublicDataLen: CK_ULONG::try_from(public_data.len())?,
            pPublicData: public_data.as_mut_ptr(),
        };
        let mut derive_mechanism = CK_MECHANISM {
            mechanism: CKM_ECDH1_DERIVE,
            pParameter: (&raw mut ecdh_params).cast::<std::ffi::c_void>(),
            ulParameterLen: CK_ULONG::try_from(size_of::<CK_ECDH1_DERIVE_PARAMS>())?,
        };
        let mut template = [
            ulong_attribute(CKA_CLASS, &CKO_SECRET_KEY)?,
            ulong_attribute(CKA_KEY_TYPE, &CKK_AES)?,
            ulong_attribute(CKA_VALUE_LEN, &DERIVED_KEY_LENGTH)?,
            bool_attribute(CKA_TOKEN, &CK_FALSE)?,
            bool_attribute(CKA_PRIVATE, &CK_TRUE)?,
            bool_attribute(CKA_SENSITIVE, &CK_TRUE)?,
            bool_attribute(CKA_EXTRACTABLE, &CK_FALSE)?,
            bool_attribute(CKA_WRAP, &CK_TRUE)?,
        ];
        let mut derived: CK_OBJECT_HANDLE = 0;
        hsm_call!(
            self.hsm(),
            "Failed to derive the ECDH wrapping key",
            C_DeriveKey,
            self.session_handle(),
            &raw mut derive_mechanism,
            ec_key,
            template.as_mut_ptr(),
            CK_ULONG::try_from(template.len())?,
            &raw mut derived
        );
        let wrapped = (|| -> HResult<Vec<u8>> {
            let mut wrap_mechanism = CK_MECHANISM {
                mechanism: CKM_AES_KEY_WRAP,
                pParameter: ptr::null_mut(),
                ulParameterLen: 0,
            };
            // no length probe (SoftHSM2 rejects probes): allocate the upper bound
            let mut wrapped = vec![0_u8; MAX_WRAPPED_LENGTH];
            let mut wrapped_len = CK_ULONG::try_from(wrapped.len())?;
            hsm_call!(
                self.hsm(),
                "Failed to wrap the key under the ECDH wrapping key",
                C_WrapKey,
                self.session_handle(),
                &raw mut wrap_mechanism,
                derived,
                key,
                wrapped.as_mut_ptr(),
                &raw mut wrapped_len
            );
            wrapped.truncate(checked_output_length(wrapped_len, wrapped.len())?);
            Ok(wrapped)
        })();
        let destroyed = self.destroy_object(derived);
        let wrapped = wrapped?;
        destroyed?;
        Ok(wrapped)
    }
}
