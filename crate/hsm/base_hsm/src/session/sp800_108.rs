//! In-HSM key distribution primitives: NIST SP 800-108r1 counter-mode derivation wrapped under a
//! distribution KEK, persistent `C_UnwrapKey`, distribution-KEK attribute checks and derive-only
//! AES key creation. No function here ever reads `CKA_VALUE` of a derived or unwrapped key.

use std::{collections::HashSet, ptr};

use cosmian_kms_interfaces::{KeyUsageFlags, KeyWrapAlgorithm};
use cosmian_logger::warn;
use pkcs11_sys::{
    CK_ATTRIBUTE, CK_ATTRIBUTE_TYPE, CK_BBOOL, CK_FALSE, CK_MECHANISM, CK_MECHANISM_TYPE,
    CK_OBJECT_HANDLE, CK_PRF_DATA_PARAM, CK_RV, CK_SP800_108_BYTE_ARRAY,
    CK_SP800_108_COUNTER_FORMAT, CK_SP800_108_ITERATION_VARIABLE, CK_SP800_108_KDF_PARAMS, CK_TRUE,
    CK_ULONG, CK_UNAVAILABLE_INFORMATION, CKA_CLASS, CKA_DECRYPT, CKA_DERIVE, CKA_DERIVE_TEMPLATE,
    CKA_ENCRYPT, CKA_EXTRACTABLE, CKA_ID, CKA_KEY_TYPE, CKA_LABEL, CKA_PRIVATE, CKA_SENSITIVE,
    CKA_SIGN, CKA_TOKEN, CKA_TRUSTED, CKA_UNWRAP, CKA_UNWRAP_TEMPLATE, CKA_VALUE_LEN, CKA_VERIFY,
    CKA_WRAP, CKA_WRAP_WITH_TRUSTED, CKK_AES, CKM_AES_CMAC, CKM_AES_KEY_GEN,
    CKM_SP800_108_COUNTER_KDF, CKO_SECRET_KEY, CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_OBJECT_HANDLE_INVALID, CKR_OK,
};

use super::{
    aes_key_wrap::{bool_attribute, ulong_attribute},
    serialize_tagged_label, utf8_label,
};
use crate::{HError, HResult, hsm_call, session::Session};

/// A distribution KEK is AES-256.
const DISTRIBUTION_KEK_LENGTH: CK_ULONG = 32;

/// Usage flags of a key, in the order of the PKCS#11 attributes that carry them.
const USAGE_ATTRIBUTES: [(CK_ATTRIBUTE_TYPE, KeyUsageFlags); 7] = [
    (CKA_ENCRYPT, KeyUsageFlags::ENCRYPT),
    (CKA_DECRYPT, KeyUsageFlags::DECRYPT),
    (CKA_WRAP, KeyUsageFlags::WRAP),
    (CKA_UNWRAP, KeyUsageFlags::UNWRAP),
    (CKA_SIGN, KeyUsageFlags::SIGN),
    (CKA_VERIFY, KeyUsageFlags::VERIFY),
    (CKA_DERIVE, KeyUsageFlags::DERIVE),
];

const fn bbool(value: bool) -> CK_BBOOL {
    if value { CK_TRUE } else { CK_FALSE }
}

/// An array attribute (`CKF_ARRAY_ATTRIBUTE`): its value is the array of `CK_ATTRIBUTE` itself.
fn array_attribute(type_: CK_ATTRIBUTE_TYPE, items: &[CK_ATTRIBUTE]) -> HResult<CK_ATTRIBUTE> {
    Ok(CK_ATTRIBUTE {
        type_,
        pValue: items.as_ptr().cast::<std::ffi::c_void>().cast_mut(),
        ulValueLen: CK_ULONG::try_from(std::mem::size_of_val(items))?,
    })
}

/// A session object destroyed on every path, including an early return or a panic, so a derived
/// key never outlives the operation in a pooled session.
struct SessionObject<'a> {
    session: &'a Session,
    handle: Option<CK_OBJECT_HANDLE>,
}

impl<'a> SessionObject<'a> {
    const fn new(session: &'a Session, handle: CK_OBJECT_HANDLE) -> Self {
        Self {
            session,
            handle: Some(handle),
        }
    }

    fn handle(&self) -> CK_OBJECT_HANDLE {
        self.handle.unwrap_or(0)
    }

    /// Destroy now and report a failure, which `drop` can only log.
    fn destroy(mut self) -> HResult<()> {
        self.handle
            .take()
            .map_or(Ok(()), |handle| self.session.destroy_object(handle))
    }
}

impl Drop for SessionObject<'_> {
    fn drop(&mut self) {
        if let Some(handle) = self.handle.take()
            && let Err(e) = self.session.destroy_object(handle)
        {
            warn!("Failed to destroy a temporary HSM session object: {e}");
        }
    }
}

impl Session {
    /// `C_DeriveKey` with `CKM_SP800_108_COUNTER_KDF` (PRF `CKM_AES_CMAC`): the AES key
    /// `PRF(base, [i]_32 || label || 0x00 || [counter]_32 || [L]_32)` of `length_in_bits`, as a
    /// session object. With `sensitive`, the key is sensitive, extractable (so it can be
    /// wrapped), usable for nothing, and wrap-with-trusted where the token supports it; without,
    /// it is readable, for known-answer tests only.
    pub(crate) fn derive_sp800_108_counter_key(
        &self,
        base_key: CK_OBJECT_HANDLE,
        label: &[u8],
        counter: u32,
        length_in_bits: usize,
        sensitive: bool,
    ) -> HResult<CK_OBJECT_HANDLE> {
        let key_length = CK_ULONG::try_from(length_in_bits / 8)?;
        let mut counter_format = CK_SP800_108_COUNTER_FORMAT {
            bLittleEndian: CK_FALSE,
            ulWidthInBits: 32,
        };
        // `[L]_32` is sent as literal bytes, not as `CK_SP800_108_DKM_LENGTH`: kryoptic-lib 1.5.2
        // encodes that parameter from `CKA_VALUE_LEN` in bytes (L = 32 for an AES-256 key), where
        // SP 800-108 wants bits (256). Literal bytes cannot be read differently by another token,
        // so every HSM of a distribution domain derives the same key.
        let mut length_bytes = u32::try_from(length_in_bits)?.to_be_bytes();
        let mut label = label.to_vec();
        let mut separator = [0_u8];
        let mut counter_bytes = counter.to_be_bytes();
        let byte_array = |bytes: &mut [u8]| -> HResult<CK_PRF_DATA_PARAM> {
            Ok(CK_PRF_DATA_PARAM {
                type_: CK_SP800_108_BYTE_ARRAY,
                pValue: bytes.as_mut_ptr().cast::<std::ffi::c_void>(),
                ulValueLen: CK_ULONG::try_from(bytes.len())?,
            })
        };
        let mut data_params = vec![CK_PRF_DATA_PARAM {
            type_: CK_SP800_108_ITERATION_VARIABLE,
            pValue: (&raw mut counter_format).cast::<std::ffi::c_void>(),
            ulValueLen: CK_ULONG::try_from(size_of::<CK_SP800_108_COUNTER_FORMAT>())?,
        }];
        // an empty label is the same input: no empty byte-array parameter, which tokens may refuse
        if !label.is_empty() {
            data_params.push(byte_array(&mut label)?);
        }
        data_params.push(byte_array(&mut separator)?);
        data_params.push(byte_array(&mut counter_bytes)?);
        data_params.push(byte_array(&mut length_bytes)?);
        let mut kdf_params = CK_SP800_108_KDF_PARAMS {
            prfType: CKM_AES_CMAC,
            ulNumberOfDataParams: CK_ULONG::try_from(data_params.len())?,
            pDataParams: data_params.as_mut_ptr(),
            ulAdditionalDerivedKeys: 0,
            pAdditionalDerivedKeys: ptr::null_mut(),
        };
        let mut mechanism = CK_MECHANISM {
            mechanism: CKM_SP800_108_COUNTER_KDF,
            pParameter: (&raw mut kdf_params).cast::<std::ffi::c_void>(),
            ulParameterLen: CK_ULONG::try_from(size_of::<CK_SP800_108_KDF_PARAMS>())?,
        };

        let trusted_only = sensitive
            && self
                .hsm_capabilities()
                .key_distribution
                .supports_trusted_keys;
        let sensitive_flag = bbool(sensitive);
        let mut template = vec![
            ulong_attribute(CKA_CLASS, &CKO_SECRET_KEY)?,
            ulong_attribute(CKA_KEY_TYPE, &CKK_AES)?,
            ulong_attribute(CKA_VALUE_LEN, &key_length)?,
            bool_attribute(CKA_TOKEN, &CK_FALSE)?,
            bool_attribute(CKA_PRIVATE, &CK_TRUE)?,
            bool_attribute(CKA_SENSITIVE, &sensitive_flag)?,
            bool_attribute(CKA_EXTRACTABLE, &CK_TRUE)?,
        ];
        for (type_, _) in &USAGE_ATTRIBUTES {
            template.push(bool_attribute(*type_, &CK_FALSE)?);
        }
        if trusted_only {
            template.push(bool_attribute(CKA_WRAP_WITH_TRUSTED, &CK_TRUE)?);
        }
        let mut derived: CK_OBJECT_HANDLE = 0;
        hsm_call!(
            self.hsm(),
            "Failed to derive the SP 800-108 counter-mode key",
            C_DeriveKey,
            self.session_handle(),
            &raw mut mechanism,
            base_key,
            template.as_mut_ptr(),
            CK_ULONG::try_from(template.len())?,
            &raw mut derived
        );
        Ok(derived)
    }

    /// Derive the SP 800-108 key (see [`Self::derive_sp800_108_counter_key`], sensitive) and
    /// `C_WrapKey` it under `wrapping_key` with `wrap_mechanism` (AES-KWP). The derived key exists
    /// only as a session object, destroyed before returning on every path, and its value is
    /// never read.
    pub(crate) fn derive_and_wrap_sp800_108(
        &self,
        base_key: CK_OBJECT_HANDLE,
        wrapping_key: CK_OBJECT_HANDLE,
        wrap_mechanism: CK_MECHANISM_TYPE,
        label: &[u8],
        counter: u32,
        length_in_bits: usize,
    ) -> HResult<Vec<u8>> {
        let derived = SessionObject::new(
            self,
            self.derive_sp800_108_counter_key(base_key, label, counter, length_in_bits, true)?,
        );
        let wrapped = self.wrap_key(
            wrapping_key,
            derived.handle(),
            wrap_mechanism,
            KeyWrapAlgorithm::AesKeyWrapPad,
        );
        // a wrap failure is the more useful error
        let destroyed = derived.destroy();
        let wrapped = wrapped?;
        destroyed?;
        Ok(wrapped)
    }

    /// `C_UnwrapKey` of `wrapped` under `unwrapping_key` with `unwrap_mechanism` into a new token
    /// AES key `id`: sensitive and never extractable, usage from `usage`, tags in the label like
    /// [`Session::generate_aes_key`]. The value never leaves the HSM.
    pub(crate) fn unwrap_to_token_aes_key(
        &self,
        unwrapping_key: CK_OBJECT_HANDLE,
        unwrap_mechanism: CK_MECHANISM_TYPE,
        id: &[u8],
        wrapped: &[u8],
        usage: KeyUsageFlags,
        tags: &HashSet<String>,
    ) -> HResult<CK_OBJECT_HANDLE> {
        let label =
            serialize_tagged_label(id, Some(tags), None, self.hsm_capabilities().max_label_len)?
                .unwrap_or_else(|| utf8_label(id));
        let mut wrapped = wrapped.to_vec();
        let mut mechanism = CK_MECHANISM {
            mechanism: unwrap_mechanism,
            pParameter: ptr::null_mut(),
            ulParameterLen: 0,
        };
        let mut template = vec![
            ulong_attribute(CKA_CLASS, &CKO_SECRET_KEY)?,
            ulong_attribute(CKA_KEY_TYPE, &CKK_AES)?,
            bool_attribute(CKA_TOKEN, &CK_TRUE)?,
            bool_attribute(CKA_PRIVATE, &CK_TRUE)?,
            bool_attribute(CKA_SENSITIVE, &CK_TRUE)?,
            bool_attribute(CKA_EXTRACTABLE, &CK_FALSE)?,
            CK_ATTRIBUTE {
                type_: CKA_LABEL,
                pValue: label.as_ptr().cast::<std::ffi::c_void>().cast_mut(),
                ulValueLen: CK_ULONG::try_from(label.len())?,
            },
            CK_ATTRIBUTE {
                type_: CKA_ID,
                pValue: id.as_ptr().cast::<std::ffi::c_void>().cast_mut(),
                ulValueLen: CK_ULONG::try_from(id.len())?,
            },
        ];
        let flags: Vec<(CK_ATTRIBUTE_TYPE, CK_BBOOL)> = USAGE_ATTRIBUTES
            .iter()
            .map(|(type_, flag)| (*type_, bbool(usage.contains(*flag))))
            .collect();
        for (type_, value) in &flags {
            template.push(bool_attribute(*type_, value)?);
        }
        let mut handle: CK_OBJECT_HANDLE = 0;
        hsm_call!(
            self.hsm(),
            "Failed to unwrap the key into the HSM",
            C_UnwrapKey,
            self.session_handle(),
            &raw mut mechanism,
            unwrapping_key,
            wrapped.as_mut_ptr(),
            CK_ULONG::try_from(wrapped.len())?,
            template.as_mut_ptr(),
            CK_ULONG::try_from(template.len())?,
            &raw mut handle
        );
        self.object_handles_cache().insert(id.to_vec(), handle)?;
        Ok(handle)
    }

    /// `C_GenerateKey` of a token AES key `id` whose usage attributes come from `usage`: sensitive
    /// and non-extractable. [`KeyUsageFlags::DERIVE`] must be alone (a derive-only master key) and
    /// adds a `CKA_DERIVE_TEMPLATE` forcing the keys derived from it to be sensitive (and
    /// wrap-with-trusted where the token supports it).
    pub(crate) fn generate_aes_key_with_usage(
        &self,
        id: &[u8],
        key_length_in_bytes: usize,
        usage: KeyUsageFlags,
        tags: &HashSet<String>,
    ) -> HResult<CK_OBJECT_HANDLE> {
        if usage.is_empty() {
            return Err(HError::Default(
                "an HSM key needs at least one usage".to_owned(),
            ));
        }
        if usage.contains(KeyUsageFlags::DERIVE) && usage != KeyUsageFlags::DERIVE {
            return Err(HError::Default(
                "a derive-only HSM key cannot have any other usage".to_owned(),
            ));
        }
        let size = CK_ULONG::try_from(key_length_in_bytes)?;
        let label =
            serialize_tagged_label(id, Some(tags), None, self.hsm_capabilities().max_label_len)?
                .unwrap_or_else(|| utf8_label(id));
        let mut mechanism = CK_MECHANISM {
            mechanism: CKM_AES_KEY_GEN,
            pParameter: ptr::null_mut(),
            ulParameterLen: 0,
        };
        let mut template = vec![
            ulong_attribute(CKA_CLASS, &CKO_SECRET_KEY)?,
            ulong_attribute(CKA_KEY_TYPE, &CKK_AES)?,
            ulong_attribute(CKA_VALUE_LEN, &size)?,
            bool_attribute(CKA_TOKEN, &CK_TRUE)?,
            bool_attribute(CKA_PRIVATE, &CK_TRUE)?,
            bool_attribute(CKA_SENSITIVE, &CK_TRUE)?,
            bool_attribute(CKA_EXTRACTABLE, &CK_FALSE)?,
            CK_ATTRIBUTE {
                type_: CKA_LABEL,
                pValue: label.as_ptr().cast::<std::ffi::c_void>().cast_mut(),
                ulValueLen: CK_ULONG::try_from(label.len())?,
            },
            CK_ATTRIBUTE {
                type_: CKA_ID,
                pValue: id.as_ptr().cast::<std::ffi::c_void>().cast_mut(),
                ulValueLen: CK_ULONG::try_from(id.len())?,
            },
        ];
        let flags: Vec<(CK_ATTRIBUTE_TYPE, CK_BBOOL)> = USAGE_ATTRIBUTES
            .iter()
            .map(|(type_, flag)| (*type_, bbool(usage.contains(*flag))))
            .collect();
        for (type_, value) in &flags {
            template.push(bool_attribute(*type_, value)?);
        }
        let derive_template = [
            bool_attribute(CKA_SENSITIVE, &CK_TRUE)?,
            bool_attribute(CKA_WRAP_WITH_TRUSTED, &CK_TRUE)?,
        ];
        if usage == KeyUsageFlags::DERIVE
            && self
                .hsm_capabilities()
                .key_distribution
                .stores_key_templates
        {
            let count = if self
                .hsm_capabilities()
                .key_distribution
                .supports_trusted_keys
            {
                2
            } else {
                1
            };
            template.push(array_attribute(
                CKA_DERIVE_TEMPLATE,
                derive_template.get(..count).unwrap_or_default(),
            )?);
        }
        let mut handle: CK_OBJECT_HANDLE = 0;
        hsm_call!(
            self.hsm(),
            "Failed generating the key",
            C_GenerateKey,
            self.session_handle(),
            &raw mut mechanism,
            template.as_mut_ptr(),
            CK_ULONG::try_from(template.len())?,
            &raw mut handle
        );
        self.object_handles_cache().insert(id.to_vec(), handle)?;
        Ok(handle)
    }

    /// Read one boolean attribute; `None` when the token does not return it.
    pub(super) fn read_bool_attribute(
        &self,
        handle: CK_OBJECT_HANDLE,
        type_: CK_ATTRIBUTE_TYPE,
    ) -> HResult<Option<bool>> {
        let mut value: CK_BBOOL = CK_FALSE;
        let mut template = [bool_attribute(type_, &CK_FALSE)?];
        if let Some(attribute) = template.first_mut() {
            attribute.pValue = (&raw mut value).cast::<std::ffi::c_void>();
        }
        match self.raw_get_attributes(handle, &mut template)? {
            CKR_OK => Ok(Some(value == CK_TRUE)),
            CKR_ATTRIBUTE_TYPE_INVALID => Ok(None),
            CKR_OBJECT_HANDLE_INVALID => Err(HError::ObjectNotFound(format!("handle {handle}"))),
            rv => Err(HError::Default(format!(
                "Failed to read attribute {type_:#x} of the HSM key. Return code: {rv}"
            ))),
        }
    }

    /// Byte length of the array attribute `type_`; `None` when the token does not expose it.
    fn array_attribute_len(
        &self,
        handle: CK_OBJECT_HANDLE,
        type_: CK_ATTRIBUTE_TYPE,
    ) -> HResult<Option<usize>> {
        let mut template = [CK_ATTRIBUTE {
            type_,
            pValue: ptr::null_mut(),
            ulValueLen: 0,
        }];
        let rv: CK_RV = self.raw_get_attributes(handle, &mut template)?;
        let len = template.first().map_or(0, |a| a.ulValueLen);
        match rv {
            CKR_OK if len != CK_UNAVAILABLE_INFORMATION => Ok(Some(usize::try_from(len)?)),
            CKR_OK | CKR_ATTRIBUTE_TYPE_INVALID => Ok(None),
            CKR_OBJECT_HANDLE_INVALID => Err(HError::ObjectNotFound(format!("handle {handle}"))),
            rv => Err(HError::Default(format!(
                "Failed to read attribute {type_:#x} of the HSM key. Return code: {rv}"
            ))),
        }
    }

    /// Whether the key has a non-empty `CKA_UNWRAP_TEMPLATE`: one `C_GetAttributeValue` length
    /// query. A token that does not expose the attribute has none.
    pub(crate) fn has_unwrap_template(&self, handle: CK_OBJECT_HANDLE) -> HResult<bool> {
        Ok(self
            .array_attribute_len(handle, CKA_UNWRAP_TEMPLATE)?
            .is_some_and(|len| len > 0))
    }

    /// Check the `CKA_UNWRAP_TEMPLATE` content (`CKA_SENSITIVE=TRUE`, `CKA_EXTRACTABLE=FALSE`).
    /// `None` when it holds both, or when the token returns the array in a form that cannot be
    /// parsed safely and does not enforce templates anyway (kryoptic returns the raw
    /// `CK_ATTRIBUTE` structs with the creator's pointers, which must not be dereferenced).
    fn unwrap_template_violation(&self, handle: CK_OBJECT_HANDLE) -> HResult<Option<&'static str>> {
        const REQUIRED: &str = "CKA_UNWRAP_TEMPLATE must contain CKA_SENSITIVE=TRUE and \
                                CKA_EXTRACTABLE=FALSE";
        let item = size_of::<CK_ATTRIBUTE>();
        let len = match self.array_attribute_len(handle, CKA_UNWRAP_TEMPLATE)? {
            Some(len) if len > 0 => len,
            _ => return Ok(Some(REQUIRED)),
        };
        // the application supplies one small buffer per element, as PKCS#11 requires of an
        // array attribute
        let count = len / item;
        let mut buffers = vec![[0_u8; 8]; count];
        let mut items: Vec<CK_ATTRIBUTE> = buffers
            .iter_mut()
            .map(|buffer| CK_ATTRIBUTE {
                type_: 0,
                pValue: buffer.as_mut_ptr().cast::<std::ffi::c_void>(),
                ulValueLen: 8,
            })
            .collect();
        let supplied: Vec<*mut std::ffi::c_void> = items.iter().map(|a| a.pValue).collect();
        let mut template = [CK_ATTRIBUTE {
            type_: CKA_UNWRAP_TEMPLATE,
            pValue: items.as_mut_ptr().cast::<std::ffi::c_void>(),
            ulValueLen: CK_ULONG::try_from(count * item)?,
        }];
        let rv = self.raw_get_attributes(handle, &mut template)?;
        if rv != CKR_OK {
            return Err(HError::Default(format!(
                "Failed to read CKA_UNWRAP_TEMPLATE of the HSM key. Return code: {rv}"
            )));
        }
        let (mut sensitive, mut extractable) = (None, None);
        for (attribute, buffer) in items.iter().zip(&supplied) {
            // only a pointer the application supplied is dereferenced
            if attribute.pValue == *buffer && attribute.ulValueLen != 1 {
                // a valid template may hold non-boolean attributes: only the two flags count
                continue;
            }
            if attribute.pValue != *buffer {
                if len % item != 0
                    || !self
                        .hsm_capabilities()
                        .key_distribution
                        .enforces_key_templates
                {
                    return Ok(None);
                }
                return Ok(Some(REQUIRED));
            }
            #[expect(unsafe_code, reason = "reads back the buffer the application supplied")]
            // SAFETY: `pValue` is the 8-byte buffer allocated above (checked just before), still
            // alive in `buffers`, and the token reported a value of one byte.
            let value = unsafe { *attribute.pValue.cast::<CK_BBOOL>() };
            match attribute.type_ {
                CKA_SENSITIVE => sensitive = Some(value == CK_TRUE),
                CKA_EXTRACTABLE => extractable = Some(value == CK_TRUE),
                _ => {}
            }
        }
        Ok((sensitive == Some(true) && extractable == Some(false))
            .then_some(())
            .map_or(Some(REQUIRED), |()| None))
    }

    /// First requirement of a distribution KEK that `handle` does not meet, as
    /// `"<attribute> must be <value>"`, or `None` when it meets them all.
    ///
    /// A distribution KEK is AES-256, can only wrap and unwrap (`CKA_ENCRYPT` and `CKA_DECRYPT`
    /// false, so no plaintext through single-part decryption), is non-extractable, is `CKA_TRUSTED`
    /// (where the token supports it) and carries a `CKA_UNWRAP_TEMPLATE` forcing what it unwraps
    /// to be sensitive and non-extractable. An attribute the token does not return fails closed.
    pub(crate) fn distribution_kek_violation(
        &self,
        handle: CK_OBJECT_HANDLE,
    ) -> HResult<Option<String>> {
        let mut key_type: CK_ULONG = 0;
        let mut value_len: CK_ULONG = 0;
        let mut template = [
            ulong_attribute(CKA_KEY_TYPE, &CK_ULONG::default())?,
            ulong_attribute(CKA_VALUE_LEN, &CK_ULONG::default())?,
        ];
        for (attribute, target) in template.iter_mut().zip([&mut key_type, &mut value_len]) {
            attribute.pValue = ptr::from_mut(target).cast::<std::ffi::c_void>();
        }
        let rv = self.raw_get_attributes(handle, &mut template)?;
        if rv == CKR_OBJECT_HANDLE_INVALID {
            return Err(HError::ObjectNotFound(format!("handle {handle}")));
        }
        if rv != CKR_OK {
            return Ok(Some(
                "CKA_KEY_TYPE and CKA_VALUE_LEN must be readable".to_owned(),
            ));
        }
        if key_type != CKK_AES {
            return Ok(Some("CKA_KEY_TYPE must be CKK_AES".to_owned()));
        }
        if value_len != DISTRIBUTION_KEK_LENGTH {
            return Ok(Some(format!(
                "CKA_VALUE_LEN must be {DISTRIBUTION_KEK_LENGTH}"
            )));
        }
        let mut bool_requirements = vec![
            (CKA_WRAP, "CKA_WRAP", true),
            (CKA_UNWRAP, "CKA_UNWRAP", true),
            (CKA_ENCRYPT, "CKA_ENCRYPT", false),
            (CKA_DECRYPT, "CKA_DECRYPT", false),
            (CKA_EXTRACTABLE, "CKA_EXTRACTABLE", false),
        ];
        if self
            .hsm_capabilities()
            .key_distribution
            .supports_trusted_keys
        {
            bool_requirements.push((CKA_TRUSTED, "CKA_TRUSTED", true));
        }
        for (type_, name, expected) in bool_requirements {
            if self.read_bool_attribute(handle, type_)? != Some(expected) {
                return Ok(Some(format!(
                    "{name} must be {}",
                    if expected { "TRUE" } else { "FALSE" }
                )));
            }
        }
        if !self
            .hsm_capabilities()
            .key_distribution
            .stores_key_templates
        {
            return Ok(None);
        }
        Ok(self.unwrap_template_violation(handle)?.map(str::to_owned))
    }
}
