//! Re-wrap of a value recovered inside the HSM (ECDH-derived, or RSA-OAEP unwrapped) under a
//! second ECDH-derived key, so it leaves the HSM only wrapped, under a key that the peer holding
//! the ephemeral EC private key re-derives.

use std::ptr;

use pkcs11_sys::{
    CK_ATTRIBUTE, CK_BBOOL, CK_ECDH1_DERIVE_PARAMS, CK_FALSE, CK_MECHANISM, CK_OBJECT_HANDLE,
    CK_RSA_PKCS_OAEP_PARAMS, CK_TRUE, CK_ULONG, CKA_CLASS, CKA_EXTRACTABLE, CKA_KEY_TYPE,
    CKA_PRIVATE, CKA_SENSITIVE, CKA_TOKEN, CKA_VALUE_LEN, CKA_WRAP, CKD_SHA256_KDF, CKG_MGF1_SHA1,
    CKG_MGF1_SHA256, CKK_AES, CKM_AES_KEY_WRAP, CKM_ECDH1_DERIVE, CKM_RSA_PKCS_OAEP, CKM_SHA_1,
    CKM_SHA256, CKO_SECRET_KEY, CKZ_DATA_SPECIFIED,
};

use crate::{
    HError, HResult, hsm_call,
    session::{RsaOaepDigest, Session, session_impl::checked_output_length},
};

/// A FIPS build refuses SHA-1 OAEP, like the HSM encrypt/decrypt and key-wrap paths.
#[cfg(not(feature = "non-fips"))]
const fn is_oaep_digest_supported(digest: RsaOaepDigest) -> bool {
    !matches!(digest, RsaOaepDigest::SHA1)
}

#[cfg(feature = "non-fips")]
const fn is_oaep_digest_supported(_: RsaOaepDigest) -> bool {
    true
}

/// Length of the AES-256 key derived by ECDH.
const DERIVED_KEY_LENGTH: CK_ULONG = 32;

/// An AES-256 key wrapped with RFC 3394: 32 bytes plus the integrity block.
const MAX_WRAPPED_LENGTH: usize = 32 + 8;

/// Role of an AES key derived by ECDH inside [`Session::rewrap_ecdh_derived_key`].
#[derive(Clone, Copy)]
enum DerivedKey {
    /// The value being re-wrapped: sensitive but extractable, so `C_WrapKey` can export it.
    Transported,
    /// The key that wraps the transported one: usable for `C_WrapKey`, never extractable.
    Wrapping,
}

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
    /// Derive the session AES key `T_s` from `encapsulated_point` (`C_DeriveKey`,
    /// `CKM_ECDH1_DERIVE`, `CKD_SHA256_KDF` over `encapsulation_info`), then `C_WrapKey`
    /// (`CKM_AES_KEY_WRAP`, RFC 3394) it under the AES-256 session key that the same `ec_key`
    /// derives from `peer_point` over `shared_info`. Points are uncompressed SEC1. `T_s` leaves
    /// the HSM only in that wrapped form; both session objects are destroyed before returning.
    pub fn rewrap_ecdh_derived_key(
        &self,
        ec_key: CK_OBJECT_HANDLE,
        encapsulated_point: &[u8],
        encapsulation_info: &[u8],
        peer_point: &[u8],
        shared_info: &[u8],
    ) -> HResult<Vec<u8>> {
        let transported = self.derive_aes_key(
            ec_key,
            encapsulated_point,
            encapsulation_info,
            DerivedKey::Transported,
        )?;
        let rewrapped = self.wrap_under_ecdh_key(transported, ec_key, peer_point, shared_info);
        let destroyed = self.destroy_object(transported);
        let rewrapped = rewrapped?;
        destroyed?;
        Ok(rewrapped)
    }

    /// `C_UnwrapKey` (RSA-OAEP, `digest`) of `wrapped` under `rsa_key` into a sensitive,
    /// extractable session AES key, then `C_WrapKey` (`CKM_AES_KEY_WRAP`) of it under the key
    /// that `ec_key` derives from `peer_point` over `shared_info`; both session objects are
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
        if !is_oaep_digest_supported(digest) {
            return Err(HError::Default(
                "RSA-OAEP with SHA-1 is not supported in a FIPS build".to_owned(),
            ));
        }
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

    /// `C_DeriveKey` of an AES-256 session key from `ec_key` and `peer_point`, with the ANSI X9.63
    /// SHA-256 KDF over `shared_info`.
    fn derive_aes_key(
        &self,
        ec_key: CK_OBJECT_HANDLE,
        peer_point: &[u8],
        shared_info: &[u8],
        role: DerivedKey,
    ) -> HResult<CK_OBJECT_HANDLE> {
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
        let (extractable, wrap) = match role {
            DerivedKey::Transported => (CK_TRUE, None),
            DerivedKey::Wrapping => (CK_FALSE, Some(CK_TRUE)),
        };
        let mut template = vec![
            ulong_attribute(CKA_CLASS, &CKO_SECRET_KEY)?,
            ulong_attribute(CKA_KEY_TYPE, &CKK_AES)?,
            ulong_attribute(CKA_VALUE_LEN, &DERIVED_KEY_LENGTH)?,
            bool_attribute(CKA_TOKEN, &CK_FALSE)?,
            bool_attribute(CKA_PRIVATE, &CK_TRUE)?,
            bool_attribute(CKA_SENSITIVE, &CK_TRUE)?,
            bool_attribute(CKA_EXTRACTABLE, &extractable)?,
        ];
        if let Some(wrap) = wrap.as_ref() {
            template.push(bool_attribute(CKA_WRAP, wrap)?);
        }
        let mut derived: CK_OBJECT_HANDLE = 0;
        hsm_call!(
            self.hsm(),
            "Failed to derive the ECDH AES key",
            C_DeriveKey,
            self.session_handle(),
            &raw mut derive_mechanism,
            ec_key,
            template.as_mut_ptr(),
            CK_ULONG::try_from(template.len())?,
            &raw mut derived
        );
        Ok(derived)
    }

    fn wrap_under_ecdh_key(
        &self,
        key: CK_OBJECT_HANDLE,
        ec_key: CK_OBJECT_HANDLE,
        peer_point: &[u8],
        shared_info: &[u8],
    ) -> HResult<Vec<u8>> {
        let derived = self.derive_aes_key(ec_key, peer_point, shared_info, DerivedKey::Wrapping)?;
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

#[cfg(test)]
mod tests {
    use super::{RsaOaepDigest, is_oaep_digest_supported};

    #[test]
    fn sha256_oaep_is_always_supported() {
        assert!(is_oaep_digest_supported(RsaOaepDigest::SHA256));
    }

    #[cfg(not(feature = "non-fips"))]
    #[test]
    fn fips_build_refuses_sha1_oaep() {
        assert!(!is_oaep_digest_supported(RsaOaepDigest::SHA1));
    }

    #[cfg(feature = "non-fips")]
    #[test]
    fn non_fips_build_keeps_sha1_oaep() {
        assert!(is_oaep_digest_supported(RsaOaepDigest::SHA1));
    }
}
