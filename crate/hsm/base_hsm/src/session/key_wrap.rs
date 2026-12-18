//! `C_WrapKey` of a secret key under an RSA public key, an EC public key or an AES key, with the
//! mechanism the caller selects (see [`KeyWrapAlgorithm`]).

use std::ptr;

use cosmian_kms_interfaces::KeyWrapAlgorithm;
use pkcs11_sys::{
    CK_ECDH_AES_KEY_WRAP_PARAMS, CK_MECHANISM, CK_MECHANISM_TYPE, CK_OBJECT_HANDLE,
    CK_RSA_AES_KEY_WRAP_PARAMS, CK_RSA_PKCS_OAEP_PARAMS, CK_ULONG, CKD_SHA256_KDF, CKG_MGF1_SHA1,
    CKG_MGF1_SHA256, CKM_SHA_1, CKM_SHA256, CKZ_DATA_SPECIFIED,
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
        let mut ecdh_params = CK_ECDH_AES_KEY_WRAP_PARAMS {
            ulAESKeyBits: 256,
            kdf: CKD_SHA256_KDF,
            ulSharedDataLen: 0,
            pSharedData: ptr::null_mut(),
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
            KeyWrapAlgorithm::EcdhAesKeyWrapSha256 => (
                (&raw mut ecdh_params).cast::<std::ffi::c_void>(),
                size_of::<CK_ECDH_AES_KEY_WRAP_PARAMS>(),
            ),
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
        if algorithm == KeyWrapAlgorithm::EcdhAesKeyWrapSha256 {
            return self.normalize_ecdh_aes_key_wrap(wrapping_key, &wrapped);
        }
        Ok(wrapped)
    }

    /// `CKM_ECDH_AES_KEY_WRAP` returns the ephemeral public key "in the format of the wrapping
    /// key's public key material", then the KWP output: see [`split_ecdh_aes_key_wrap`].
    fn normalize_ecdh_aes_key_wrap(
        &self,
        wrapping_key: CK_OBJECT_HANDLE,
        wrapped: &[u8],
    ) -> HResult<Vec<u8>> {
        split_ecdh_aes_key_wrap(&self.ec_point_attribute(wrapping_key)?, wrapped)
    }
}

/// Normalise the output of `CKM_ECDH_AES_KEY_WRAP` to the bare SEC1 point followed by the KWP
/// output. `attribute` is the `CKA_EC_POINT` of the wrapping key, DER or bare, which gives the
/// point length. HSMs return the ephemeral point either as a DER `OCTET STRING` or bare, which
/// differ in length by 2 or 3 bytes; the KWP output is a multiple of 8 bytes, which tells them
/// apart.
fn split_ecdh_aes_key_wrap(attribute: &[u8], wrapped: &[u8]) -> HResult<Vec<u8>> {
    // A bare SEC1 point has a fixed length per curve; `der_octet_string_content` would misread
    // one whose first coordinate byte happens to equal the remaining length.
    let raw_len = match attribute.len() {
        len @ (65 | 97 | 133) => len,
        _ => Session::der_octet_string_content(attribute)?.len(),
    };
    // tag and length bytes of a DER `OCTET STRING` around the point
    let der_len = raw_len + if raw_len < 128 { 2 } else { 3 };
    for (point_len, is_der) in [(der_len, true), (raw_len, false)] {
        let Some(kwp_len) = wrapped.len().checked_sub(point_len) else {
            continue;
        };
        if kwp_len < 16 || kwp_len % 8 != 0 {
            continue;
        }
        let (point, kwp) = wrapped.split_at(point_len);
        let mut normalized = if is_der {
            // `der_octet_string_content` returns a malformed input unchanged: the result must be
            // exactly the point
            let stripped = Session::der_octet_string_content(point)?;
            if stripped.len() != raw_len {
                continue;
            }
            stripped
        } else {
            point.to_vec()
        };
        normalized.extend_from_slice(kwp);
        return Ok(normalized);
    }
    Err(HError::Default(
        "CKM_ECDH_AES_KEY_WRAP: unexpected output length".to_owned(),
    ))
}

#[cfg(test)]
mod tests {
    use super::split_ecdh_aes_key_wrap;

    /// An uncompressed point of `coordinate_len`-byte coordinates, and its DER `OCTET STRING`.
    fn point(coordinate_len: usize) -> (Vec<u8>, Vec<u8>) {
        let mut raw = vec![0x04];
        raw.extend((0..2 * coordinate_len).map(|i| u8::try_from(i % 251).unwrap_or(0) | 1));
        let mut der = vec![0x04];
        if raw.len() < 128 {
            der.push(u8::try_from(raw.len()).unwrap_or(0));
        } else {
            der.extend([0x81, u8::try_from(raw.len()).unwrap_or(0)]);
        }
        der.extend_from_slice(&raw);
        (raw, der)
    }

    /// All three NIST sizes, for each way the HSM may return the point, with the point of the
    /// attribute DER or bare: always the bare point then the KWP output.
    #[test]
    fn split_accepts_der_and_bare_points_whatever_the_attribute_format() {
        let kwp = vec![0xAA_u8; 40];
        for coordinate_len in [32, 48, 66] {
            let (raw, der) = point(coordinate_len);
            let expected = [raw.as_slice(), &kwp].concat();
            for attribute in [&raw, &der] {
                for returned_point in [&raw, &der] {
                    let wrapped = [returned_point.as_slice(), &kwp].concat();
                    let split = split_ecdh_aes_key_wrap(attribute, &wrapped);
                    assert_eq!(
                        split.as_deref().ok(),
                        Some(expected.as_slice()),
                        "P-{} attribute {} bytes, returned point {} bytes",
                        coordinate_len * 8,
                        attribute.len(),
                        returned_point.len()
                    );
                }
            }
        }
    }

    /// A bare point whose first coordinate byte equals the remaining length looks like a DER
    /// `OCTET STRING`: the length must come from the curve size, not from parsing.
    #[test]
    fn split_keeps_a_bare_point_that_looks_like_der() {
        let (mut raw, _) = point(32);
        raw[1] = u8::try_from(raw.len() - 2).unwrap_or(0);
        let kwp = vec![0xAA_u8; 40];
        let wrapped = [raw.as_slice(), &kwp].concat();
        assert_eq!(
            split_ecdh_aes_key_wrap(&raw, &wrapped).ok(),
            Some(wrapped.clone())
        );
    }

    #[test]
    fn split_refuses_an_output_that_fits_neither_format() {
        let (raw, der) = point(48);
        // KWP output not a multiple of 8 bytes for either point length
        let wrapped = [raw.as_slice(), &[0_u8; 41]].concat();
        split_ecdh_aes_key_wrap(&der, &wrapped).unwrap_err();
        // shorter than the point, or no room for a 16-byte KWP output
        split_ecdh_aes_key_wrap(&der, &raw[..50]).unwrap_err();
        let wrapped = [raw.as_slice(), &[0_u8; 8]].concat();
        split_ecdh_aes_key_wrap(&raw, &wrapped).unwrap_err();
    }

    #[test]
    fn split_refuses_a_der_length_prefix_that_is_not_an_octet_string() {
        let (raw, der) = point(48);
        let mut returned = der;
        // same length as the DER form, but not a DER OCTET STRING header
        if let Some(tag) = returned.first_mut() {
            *tag = 0x30;
        }
        let wrapped = [returned.as_slice(), &[0_u8; 40]].concat();
        split_ecdh_aes_key_wrap(&raw, &wrapped).unwrap_err();
    }
}
