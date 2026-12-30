//! HSS/LMS key pairs generated and kept in the HSM (PKCS#11 3.1 §6.14, RFC 8554).
//!
//! The private key is stateful: every signature consumes a one-time key. It is therefore always
//! created sensitive, non-extractable and non-copyable, and signs only through `C_Sign`, so the
//! HSM alone advances its state.

use std::{collections::HashSet, ptr};

use cosmian_kms_interfaces::{
    HsmObject, HssKeyState, HssLevel, HssParameters, KeyMaterial, KeyMetadata, KeyType, LmOtsType,
    LmsType, RotationSchedule,
};
use pkcs11_sys::{
    CK_ATTRIBUTE, CK_ATTRIBUTE_TYPE, CK_BBOOL, CK_FALSE, CK_KEY_TYPE, CK_MECHANISM,
    CK_MECHANISM_PTR, CK_OBJECT_HANDLE, CK_TRUE, CK_ULONG, CKA_COPYABLE, CKA_EXTRACTABLE,
    CKA_HSS_KEYS_REMAINING, CKA_HSS_LEVELS, CKA_HSS_LMOTS_TYPES, CKA_HSS_LMS_TYPES, CKA_ID,
    CKA_KEY_TYPE, CKA_LABEL, CKA_PRIVATE, CKA_SENSITIVE, CKA_SIGN, CKA_TOKEN, CKA_VALUE,
    CKA_VERIFY, CKK_HSS, CKM_HSS, CKM_HSS_KEY_PAIR_GEN, CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_OBJECT_HANDLE_INVALID, CKR_OK,
};

use super::{deserialize_tagged_label, serialize_tagged_label, utf8_label};
use crate::{HError, HResult, hsm_call, session::Session};

/// A copy of an HSS private key would sign with the same one-time keys as the original (RFC 8554,
/// NIST SP 800-208 state management): sign only with a key the HSM reports as both
/// `CKA_EXTRACTABLE=false` and `CKA_COPYABLE=false`; an unknown value (`None`) is refused too.
fn ensure_hss_key_cannot_be_duplicated(
    extractable: Option<bool>,
    copyable: Option<bool>,
) -> HResult<()> {
    for (attribute, value) in [("CKA_EXTRACTABLE", extractable), ("CKA_COPYABLE", copyable)] {
        if value != Some(false) {
            return Err(HError::Default(format!(
                "HSS: refusing to sign with an HSS private key that is not {attribute}=false"
            )));
        }
    }
    Ok(())
}

/// RFC 8554 §6.1 public key: `u32str(L) || u32str(LMS type) || u32str(LM-OTS type) || I (16)`,
/// followed by the `m`-byte root `T[1]`.
const HSS_PUBLIC_KEY_HEADER_LEN: usize = 28;

/// Check that the RFC 8554 public key `value` is one of the parameter set `parameters`: an HSM
/// that ignored part of the template must not hand back a key of another strength.
pub(crate) fn check_hss_public_key(value: &[u8], parameters: &HssParameters) -> HResult<()> {
    let top = parameters.top();
    let word = |i: usize| {
        value
            .get(4 * i..4 * i + 4)
            .and_then(|bytes| <[u8; 4]>::try_from(bytes).ok())
            .map(u32::from_be_bytes)
    };
    if value.len() == HSS_PUBLIC_KEY_HEADER_LEN + top.lms.m()
        && word(0) == u32::try_from(parameters.levels().len()).ok()
        && word(1) == Some(top.lms.code())
        && word(2) == Some(top.lm_ots.code())
    {
        Ok(())
    } else {
        Err(HError::Default(format!(
            "HSS: the HSM generated a public key that is not of the requested parameter set \
             {parameters}"
        )))
    }
}

/// The parameter set of the HSM `CKA_HSS_LMS_TYPES` / `CKA_HSS_LMOTS_TYPES` arrays.
fn hss_parameters_from_types(lms: &[CK_ULONG], lm_ots: &[CK_ULONG]) -> HResult<HssParameters> {
    let invalid = || HError::Default(format!("HSS: unknown LMS/LM-OTS types {lms:?}/{lm_ots:?}"));
    let levels = lms
        .iter()
        .zip(lm_ots)
        .map(|(lms, lm_ots)| {
            Some(HssLevel {
                lms: LmsType::from_code(u32::try_from(*lms).ok()?)?,
                lm_ots: LmOtsType::from_code(u32::try_from(*lm_ots).ok()?)?,
            })
        })
        .collect::<Option<Vec<_>>>()
        .filter(|levels| levels.len() == lms.len() && lms.len() == lm_ots.len())
        .ok_or_else(invalid)?;
    HssParameters::new(&levels).map_err(|e| HError::Default(format!("HSS: {e}")))
}

fn ulong_attribute(type_: CK_ATTRIBUTE_TYPE, value: &CK_ULONG) -> HResult<CK_ATTRIBUTE> {
    Ok(CK_ATTRIBUTE {
        type_,
        pValue: ptr::from_ref(value).cast::<std::ffi::c_void>().cast_mut(),
        ulValueLen: CK_ULONG::try_from(size_of::<CK_ULONG>())?,
    })
}

fn bool_attribute(type_: CK_ATTRIBUTE_TYPE, value: &CK_BBOOL) -> HResult<CK_ATTRIBUTE> {
    Ok(CK_ATTRIBUTE {
        type_,
        pValue: ptr::from_ref(value).cast::<std::ffi::c_void>().cast_mut(),
        ulValueLen: CK_ULONG::try_from(size_of::<CK_BBOOL>())?,
    })
}

fn bytes_attribute(type_: CK_ATTRIBUTE_TYPE, value: &[u8]) -> HResult<CK_ATTRIBUTE> {
    Ok(CK_ATTRIBUTE {
        type_,
        pValue: value.as_ptr().cast::<std::ffi::c_void>().cast_mut(),
        ulValueLen: CK_ULONG::try_from(value.len())?,
    })
}

impl Session {
    /// Generate an HSS/LMS key pair (`CKM_HSS_KEY_PAIR_GEN`) of `parameters`. The private key
    /// is sensitive, non-extractable and non-copyable whatever the request.
    pub fn generate_hss_key_pair(
        &self,
        sk_id: &[u8],
        pk_id: &[u8],
        parameters: &HssParameters,
        tags: Option<&HashSet<String>>,
    ) -> HResult<(CK_OBJECT_HANDLE, CK_OBJECT_HANDLE)> {
        let key_type: CK_KEY_TYPE = CKK_HSS;
        let levels = CK_ULONG::try_from(parameters.levels().len())?;
        let lms_types = parameters
            .levels()
            .iter()
            .map(|level| CK_ULONG::from(level.lms.code()))
            .collect::<Vec<_>>();
        let lm_ots_types = parameters
            .levels()
            .iter()
            .map(|level| CK_ULONG::from(level.lm_ots.code()))
            .collect::<Vec<_>>();
        let max_label_len = self.hsm_capabilities().max_label_len;
        let sk_label = serialize_tagged_label(sk_id, tags, None, max_label_len)?
            .unwrap_or_else(|| utf8_label(sk_id));
        let pk_label = serialize_tagged_label(pk_id, tags, None, max_label_len)?
            .unwrap_or_else(|| utf8_label(pk_id));

        let mut pub_key_template = vec![
            ulong_attribute(CKA_KEY_TYPE, &key_type)?,
            bool_attribute(CKA_TOKEN, &CK_TRUE)?,
            bool_attribute(CKA_PRIVATE, &CK_TRUE)?,
            bool_attribute(CKA_VERIFY, &CK_TRUE)?,
            bytes_attribute(CKA_LABEL, &pk_label)?,
            bytes_attribute(CKA_ID, pk_id)?,
        ];
        // PKCS#11 3.1 §6.14.3: the parameter set goes in the private key template.
        let mut priv_key_template = vec![
            ulong_attribute(CKA_KEY_TYPE, &key_type)?,
            bool_attribute(CKA_TOKEN, &CK_TRUE)?,
            bool_attribute(CKA_PRIVATE, &CK_TRUE)?,
            bool_attribute(CKA_SIGN, &CK_TRUE)?,
            bool_attribute(CKA_SENSITIVE, &CK_TRUE)?,
            bool_attribute(CKA_EXTRACTABLE, &CK_FALSE)?,
            bool_attribute(CKA_COPYABLE, &CK_FALSE)?,
            ulong_attribute(CKA_HSS_LEVELS, &levels)?,
            CK_ATTRIBUTE {
                type_: CKA_HSS_LMS_TYPES,
                pValue: lms_types.as_ptr().cast::<std::ffi::c_void>().cast_mut(),
                ulValueLen: CK_ULONG::try_from(size_of_val(lms_types.as_slice()))?,
            },
            CK_ATTRIBUTE {
                type_: CKA_HSS_LMOTS_TYPES,
                pValue: lm_ots_types.as_ptr().cast::<std::ffi::c_void>().cast_mut(),
                ulValueLen: CK_ULONG::try_from(size_of_val(lm_ots_types.as_slice()))?,
            },
            bytes_attribute(CKA_LABEL, &sk_label)?,
            bytes_attribute(CKA_ID, sk_id)?,
        ];

        let mut mechanism = CK_MECHANISM {
            mechanism: CKM_HSS_KEY_PAIR_GEN,
            pParameter: ptr::null_mut(),
            ulParameterLen: 0,
        };
        let mut pub_key_handle = CK_OBJECT_HANDLE::default();
        let mut priv_key_handle = CK_OBJECT_HANDLE::default();
        let p_mechanism: CK_MECHANISM_PTR = &raw mut mechanism;
        hsm_call!(
            self.hsm(),
            "Failed generating HSS key pair",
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

        let checked = self
            .read_bytes_attribute(pub_key_handle, CKA_VALUE)?
            .ok_or_else(|| HError::Default("HSS: the public key has no CKA_VALUE".to_owned()))
            .and_then(|value| check_hss_public_key(&value, parameters));
        if let Err(e) = checked {
            // never leave a key pair of the wrong strength behind
            drop(self.destroy_object(priv_key_handle));
            drop(self.destroy_object(pub_key_handle));
            return Err(e);
        }
        self.object_handles_cache()
            .insert(sk_id.to_vec(), priv_key_handle)?;
        self.object_handles_cache()
            .insert(pk_id.to_vec(), pub_key_handle)?;
        Ok((priv_key_handle, pub_key_handle))
    }

    /// Sign `data` with the HSS private key `key_handle` (`CKM_HSS`, single-part `C_Sign`).
    ///
    /// Refuses an extractable or copyable key (a copy could reuse one-time keys) and an
    /// exhausted key before calling the HSM; `CKR_KEY_EXHAUSTED` from the HSM is
    /// [`HError::KeyExhausted`].
    pub(super) fn sign_hss(&self, key_handle: CK_OBJECT_HANDLE, data: &[u8]) -> HResult<Vec<u8>> {
        ensure_hss_key_cannot_be_duplicated(
            self.read_bool_attribute(key_handle, CKA_EXTRACTABLE)?,
            self.read_bool_attribute(key_handle, CKA_COPYABLE)?,
        )?;
        if self.hss_keys_remaining(key_handle)? == Some(0) {
            return Err(HError::KeyExhausted(
                "the HSS/LMS private key has no one-time signature left".to_owned(),
            ));
        }
        let mut mechanism = CK_MECHANISM {
            mechanism: CKM_HSS,
            pParameter: ptr::null_mut(),
            ulParameterLen: 0,
        };
        // never a message-API context: HSS state must advance once per C_Sign
        self.sign_with_classic_mechanism(key_handle, &mut mechanism, data)
    }

    /// Verify an HSS signature with the key `key_handle` (`CKM_HSS`).
    pub(super) fn verify_hss(
        &self,
        key_handle: CK_OBJECT_HANDLE,
        data: &[u8],
        signature: &[u8],
    ) -> HResult<bool> {
        self.verify_with_simple_mechanism(key_handle, CKM_HSS, data, signature)
    }

    /// The RFC 8554 public key (`CKA_VALUE`) of an HSS public key.
    pub(super) fn export_hss_public_key(
        &self,
        key_handle: CK_OBJECT_HANDLE,
    ) -> HResult<Option<HsmObject>> {
        let Some(value) = self.read_bytes_attribute(key_handle, CKA_VALUE)? else {
            return Ok(None);
        };
        let (_, label, tags, _) = self.hss_label(key_handle)?;
        Ok(Some(HsmObject::new(
            KeyMaterial::HssPublicKey(value),
            label,
            tags,
        )))
    }

    /// Metadata of an HSS key; the private key also reports its parameter set and remaining
    /// one-time keys.
    pub(super) fn get_hss_key_metadata(
        &self,
        key_handle: CK_OBJECT_HANDLE,
        key_type: KeyType,
    ) -> HResult<Option<KeyMetadata>> {
        let (raw_label, mut label, tags, rotation_schedule) = self.hss_label(key_handle)?;
        let (sensitive, hss, key_length_in_bits) = if key_type == KeyType::HssPrivateKey {
            let mut sensitive: CK_BBOOL = CK_FALSE;
            let mut template = [CK_ATTRIBUTE {
                type_: CKA_SENSITIVE,
                pValue: (&raw mut sensitive).cast::<std::ffi::c_void>(),
                ulValueLen: CK_ULONG::try_from(size_of::<CK_BBOOL>())?,
            }];
            if self
                .call_get_attributes(key_handle, &mut template)?
                .is_none()
            {
                return Ok(None);
            }
            let lms = self.read_ulong_attributes(key_handle, CKA_HSS_LMS_TYPES, 8)?;
            let lm_ots = self.read_ulong_attributes(key_handle, CKA_HSS_LMOTS_TYPES, 8)?;
            let (Some(lms), Some(lm_ots)) = (lms, lm_ots) else {
                return Ok(None);
            };
            let parameters = hss_parameters_from_types(&lms, &lm_ots)?;
            let state = HssKeyState {
                parameters,
                keys_remaining: self.hss_keys_remaining(key_handle)?,
            };
            let bits = usize::try_from(parameters.cryptographic_length())
                .map_err(|e| HError::Default(e.to_string()))?;
            (sensitive == CK_TRUE, Some(state), bits)
        } else {
            let Some(value) = self.read_bytes_attribute(key_handle, CKA_VALUE)? else {
                return Ok(None);
            };
            if !label.trim().ends_with("_pk") {
                label = format!("{}_pk", label.trim());
            }
            (
                false,
                None,
                8 * value.len().saturating_sub(HSS_PUBLIC_KEY_HEADER_LEN),
            )
        };
        let (start_date, end_date) = self.get_key_dates(key_handle)?;
        let (rotate_name, rotate_generation) = Self::parse_label_metadata(&label);
        Ok(Some(KeyMetadata {
            key_type,
            key_length_in_bits,
            sensitive,
            id: label,
            label: raw_label,
            tags,
            curve: None,
            start_date,
            end_date,
            rotation_schedule,
            rotate_name,
            rotate_generation,
            usage: None,
            hss,
        }))
    }

    /// `CKA_HSS_KEYS_REMAINING`; `None` when the HSM does not expose it.
    #[cfg_attr(
        not(windows),
        expect(clippy::useless_conversion, reason = "CK_ULONG is u32 on Windows")
    )]
    fn hss_keys_remaining(&self, key_handle: CK_OBJECT_HANDLE) -> HResult<Option<u64>> {
        Ok(self
            .read_ulong_attributes(key_handle, CKA_HSS_KEYS_REMAINING, 1)?
            .and_then(|values| values.first().copied())
            .map(u64::from))
    }

    /// The decoded `CKA_LABEL`: raw label, id, tags and rotation schedule.
    fn hss_label(
        &self,
        key_handle: CK_OBJECT_HANDLE,
    ) -> HResult<(String, String, HashSet<String>, Option<RotationSchedule>)> {
        match self.read_bytes_attribute(key_handle, CKA_LABEL)? {
            Some(bytes) if !bytes.is_empty() => {
                let raw_label = String::from_utf8_lossy(&utf8_label(&bytes)).into_owned();
                let (label, tags, schedule) = deserialize_tagged_label(bytes)?;
                Ok((raw_label, label, tags, schedule))
            }
            _ => Ok((String::new(), String::new(), HashSet::new(), None)),
        }
    }

    /// Up to `max` `CK_ULONG` values of `type_`; `None` when the token does not expose it.
    fn read_ulong_attributes(
        &self,
        key_handle: CK_OBJECT_HANDLE,
        type_: CK_ATTRIBUTE_TYPE,
        max: usize,
    ) -> HResult<Option<Vec<CK_ULONG>>> {
        let mut values: Vec<CK_ULONG> = vec![0; max];
        let mut template = [CK_ATTRIBUTE {
            type_,
            pValue: values.as_mut_ptr().cast::<std::ffi::c_void>(),
            ulValueLen: CK_ULONG::try_from(size_of_val(values.as_slice()))?,
        }];
        match self.raw_get_attributes(key_handle, &mut template)? {
            CKR_OK => {}
            CKR_ATTRIBUTE_TYPE_INVALID => return Ok(None),
            CKR_OBJECT_HANDLE_INVALID => {
                return Err(HError::ObjectNotFound(format!("handle {key_handle}")));
            }
            rv => {
                return Err(HError::Default(format!(
                    "HSS: failed to read attribute {type_:#x}. Return code: {rv}"
                )));
            }
        }
        let len = usize::try_from(template[0].ulValueLen)?;
        values.truncate(len.div_ceil(size_of::<CK_ULONG>()));
        Ok(Some(values))
    }

    /// The bytes of `type_`; `None` when the object or attribute is missing.
    fn read_bytes_attribute(
        &self,
        key_handle: CK_OBJECT_HANDLE,
        type_: CK_ATTRIBUTE_TYPE,
    ) -> HResult<Option<Vec<u8>>> {
        let mut template = [CK_ATTRIBUTE {
            type_,
            pValue: ptr::null_mut(),
            ulValueLen: 0,
        }];
        if self
            .call_get_attributes(key_handle, &mut template)?
            .is_none()
        {
            return Ok(None);
        }
        let mut value = vec![0_u8; usize::try_from(template[0].ulValueLen)?];
        let mut template = [CK_ATTRIBUTE {
            type_,
            pValue: value.as_mut_ptr().cast::<std::ffi::c_void>(),
            ulValueLen: CK_ULONG::try_from(value.len())?,
        }];
        if self
            .call_get_attributes(key_handle, &mut template)?
            .is_none()
        {
            return Ok(None);
        }
        Ok(Some(value))
    }
}

#[cfg(test)]
mod tests {
    use cosmian_kms_interfaces::HssParameters;

    use super::{
        check_hss_public_key, ensure_hss_key_cannot_be_duplicated, hss_parameters_from_types,
    };

    /// RFC 8554 Appendix F Test Case 1 public key (`L = 2`, `LMS_SHA256_M32_H5`,
    /// `LMOTS_SHA256_N32_W8`).
    const TC1_PUBLIC_KEY: &str = "000000020000000500000004\
                                  61a5d57d37f5e46bfb7520806b07a1b850650e3b31fe4a773ea29a07f09cf2ea\
                                  30e579f0df58ef8e298da0434cb2b878";
    const TC1: &str = "LMS_SHA256_M32_H5/LMOTS_SHA256_N32_W8,LMS_SHA256_M32_H5/LMOTS_SHA256_N32_W8";

    fn hex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex"))
            .collect()
    }

    #[test]
    fn hss_public_key_must_match_the_requested_parameters() {
        let key = hex(TC1_PUBLIC_KEY);
        let tc1: HssParameters = TC1.parse().expect("TC1");
        check_hss_public_key(&key, &tc1).expect("TC1 key matches TC1");
        for other in [
            "LMS_SHA256_M32_H5/LMOTS_SHA256_N32_W8",
            "LMS_SHA256_M32_H10/LMOTS_SHA256_N32_W8,LMS_SHA256_M32_H5/LMOTS_SHA256_N32_W8",
            "LMS_SHA256_M32_H5/LMOTS_SHA256_N32_W4,LMS_SHA256_M32_H5/LMOTS_SHA256_N32_W8",
        ] {
            let other: HssParameters = other.parse().expect("valid");
            check_hss_public_key(&key, &other).unwrap_err();
        }
        check_hss_public_key(&key[..key.len() - 1], &tc1).unwrap_err();
    }

    #[test]
    fn only_a_key_that_cannot_be_duplicated_signs() {
        ensure_hss_key_cannot_be_duplicated(Some(false), Some(false)).expect("neither copy path");
        for (extractable, copyable, attribute) in [
            (Some(true), Some(false), "CKA_EXTRACTABLE"),
            (None, Some(false), "CKA_EXTRACTABLE"),
            (Some(false), Some(true), "CKA_COPYABLE"),
            (Some(false), None, "CKA_COPYABLE"),
        ] {
            let error = ensure_hss_key_cannot_be_duplicated(extractable, copyable)
                .expect_err("a key that can be duplicated must not sign")
                .to_string();
            assert!(
                error.contains(&format!("not {attribute}=false")),
                "{extractable:?}/{copyable:?}: {error}"
            );
        }
    }

    #[test]
    fn hss_parameters_read_back_from_the_hsm_types() {
        let tc1: HssParameters = TC1.parse().expect("TC1");
        assert_eq!(
            hss_parameters_from_types(&[5, 5], &[4, 4]).expect("TC1"),
            tc1
        );
        hss_parameters_from_types(&[5, 5], &[4]).unwrap_err();
        hss_parameters_from_types(&[4], &[4]).unwrap_err();
        hss_parameters_from_types(&[5], &[8]).unwrap_err();
    }
}
