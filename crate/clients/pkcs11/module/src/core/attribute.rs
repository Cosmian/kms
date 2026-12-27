// Copyright 2024 Cosmian Tech SAS
// Changes made to the original code are
// licensed under the Business Source License version 1.1.
//
// Original code:
// Copyright 2022 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use core::ops::Deref;
use std::slice;

use cosmian_logger::trace;
use pkcs11_sys::{
    CK_ATTRIBUTE, CK_ATTRIBUTE_PTR, CK_ATTRIBUTE_TYPE, CK_BBOOL, CK_CERTIFICATE_CATEGORY,
    CK_CERTIFICATE_TYPE, CK_FALSE, CK_KEY_TYPE, CK_OBJECT_CLASS, CK_PROFILE_ID, CK_TRUE, CK_ULONG,
    CKA_ALWAYS_AUTHENTICATE, CKA_ALWAYS_SENSITIVE, CKA_APPLICATION, CKA_CERTIFICATE_CATEGORY,
    CKA_CERTIFICATE_TYPE, CKA_CLASS, CKA_COEFFICIENT, CKA_DECRYPT, CKA_DERIVE, CKA_EC_PARAMS,
    CKA_EC_POINT, CKA_ENCRYPT, CKA_EXPONENT_1, CKA_EXPONENT_2, CKA_EXTRACTABLE, CKA_ID, CKA_ISSUER,
    CKA_KEY_TYPE, CKA_LABEL, CKA_MODIFIABLE, CKA_MODULUS, CKA_MODULUS_BITS, CKA_NEVER_EXTRACTABLE,
    CKA_PRIME_1, CKA_PRIME_2, CKA_PRIVATE, CKA_PRIVATE_EXPONENT, CKA_PROFILE_ID,
    CKA_PUBLIC_EXPONENT, CKA_SENSITIVE, CKA_SERIAL_NUMBER, CKA_SIGN, CKA_SIGN_RECOVER, CKA_SUBJECT,
    CKA_TOKEN, CKA_TRUSTED, CKA_UNIQUE_ID, CKA_UNWRAP, CKA_VALUE, CKA_VALUE_LEN, CKA_VERIFY,
    CKA_VERIFY_RECOVER, CKA_WRAP, CKC_X_509,
};
use strum::Display;
use zeroize::Zeroizing;

use crate::{ModuleError, ModuleResult, not_null};

#[derive(Debug, Display, PartialEq, Eq, Clone, Copy)]
pub enum AttributeType {
    AlwaysAuthenticate,
    AlwaysSensitive,
    Application,
    CertificateCategory,
    CertificateType,
    Class,
    Coefficient,
    Decrypt,
    /// Whether the key supports `C_DeriveKey`. This module never implements
    /// `C_DeriveKey` (see `pkcs11.rs::C_DeriveKey`), but `CKA_DERIVE` is a
    /// standard PKCS#11 attribute that many clients (e.g. `pkcs11-tool
    /// --keygen`) include in every key-generation template regardless — it
    /// must be recognized and accepted, not rejected as an unknown attribute.
    Derive,
    /// DER-encoding of an ANSI X9.62 Parameters value
    EcParams,
    EcPoint,
    Encrypt,
    Exponent1,
    Exponent2,
    Extractable,
    Id,
    Issuer,
    KeyType,
    Label,
    Modulus,
    ModulusBits,
    Modifiable,
    NeverExtractable,
    Prime1,
    Prime2,
    Private,
    PrivateExponent,
    ProfileId,
    PublicExponent,
    Sensitive,
    SerialNumber,
    Sign,
    SignRecover,
    Subject,
    Token,
    Trusted,
    UniqueId,
    Unwrap,
    Value,
    ValueLen,
    Verify,
    VerifyRecover,
    Wrap,
}

impl TryFrom<CK_ATTRIBUTE_TYPE> for AttributeType {
    type Error = ModuleError;

    fn try_from(type_: CK_ATTRIBUTE_TYPE) -> ModuleResult<Self> {
        match type_ {
            CKA_ALWAYS_AUTHENTICATE => Ok(Self::AlwaysAuthenticate),
            CKA_ALWAYS_SENSITIVE => Ok(Self::AlwaysSensitive),
            CKA_APPLICATION => Ok(Self::Application),
            CKA_CERTIFICATE_CATEGORY => Ok(Self::CertificateCategory),
            CKA_CERTIFICATE_TYPE => Ok(Self::CertificateType),
            CKA_CLASS => Ok(Self::Class),
            CKA_COEFFICIENT => Ok(Self::Coefficient),
            CKA_DECRYPT => Ok(Self::Decrypt),
            CKA_DERIVE => Ok(Self::Derive),
            CKA_EC_PARAMS => Ok(Self::EcParams),
            CKA_EC_POINT => Ok(Self::EcPoint),
            CKA_ENCRYPT => Ok(Self::Encrypt),
            CKA_EXPONENT_1 => Ok(Self::Exponent1),
            CKA_EXPONENT_2 => Ok(Self::Exponent2),
            CKA_EXTRACTABLE => Ok(Self::Extractable),
            CKA_ID => Ok(Self::Id),
            CKA_ISSUER => Ok(Self::Issuer),
            CKA_KEY_TYPE => Ok(Self::KeyType),
            CKA_LABEL => Ok(Self::Label),
            CKA_MODULUS => Ok(Self::Modulus),
            CKA_MODULUS_BITS => Ok(Self::ModulusBits),
            CKA_NEVER_EXTRACTABLE => Ok(Self::NeverExtractable),
            CKA_PRIME_1 => Ok(Self::Prime1),
            CKA_PRIME_2 => Ok(Self::Prime2),
            CKA_PRIVATE => Ok(Self::Private),
            CKA_PRIVATE_EXPONENT => Ok(Self::PrivateExponent),
            CKA_PROFILE_ID => Ok(Self::ProfileId),
            CKA_PUBLIC_EXPONENT => Ok(Self::PublicExponent),
            CKA_SENSITIVE => Ok(Self::Sensitive),
            CKA_SIGN => Ok(Self::Sign),
            CKA_SIGN_RECOVER => Ok(Self::SignRecover),
            CKA_SERIAL_NUMBER => Ok(Self::SerialNumber),
            CKA_SUBJECT => Ok(Self::Subject),
            CKA_TOKEN => Ok(Self::Token),
            CKA_TRUSTED => Ok(Self::Trusted),
            CKA_UNIQUE_ID => Ok(Self::UniqueId),
            CKA_UNWRAP => Ok(Self::Unwrap),
            CKA_VALUE => Ok(Self::Value),
            CKA_VALUE_LEN => Ok(Self::ValueLen),
            CKA_VERIFY => Ok(Self::Verify),
            CKA_VERIFY_RECOVER => Ok(Self::VerifyRecover),
            CKA_WRAP => Ok(Self::Wrap),
            CKA_MODIFIABLE => Ok(Self::Modifiable),
            _ => Err(ModuleError::AttributeTypeInvalid(type_)),
        }
    }
}

#[derive(PartialEq, Eq, Clone)]
pub enum Attribute {
    AlwaysAuthenticate(bool),
    AlwaysSensitive(bool),
    Application(Vec<u8>),
    CertificateCategory(CK_CERTIFICATE_CATEGORY),
    CertificateType(CK_CERTIFICATE_TYPE),
    Class(CK_OBJECT_CLASS),
    Coefficient(Vec<u8>),
    Decrypt(bool),
    /// See `AttributeType::Derive`.
    Derive(bool),
    /// DER-encoding of an ANSI X9.62 Parameters value
    EcParams(Vec<u8>),
    EcPoint(Vec<u8>),
    Encrypt(bool),
    Exponent1(Vec<u8>),
    Exponent2(Vec<u8>),
    Extractable(bool),
    Id(Vec<u8>),
    Issuer(Vec<u8>),
    KeyType(CK_KEY_TYPE),
    Label(String),
    Modulus(Vec<u8>),
    Modifiable(Vec<u8>),
    ModulusBits(CK_ULONG),
    NeverExtractable(bool),
    Prime1(Vec<u8>),
    Prime2(Vec<u8>),
    Private(bool),
    PrivateExponent(Vec<u8>),
    ProfileId(CK_PROFILE_ID),
    PublicExponent(Vec<u8>),
    Sensitive(bool),
    SerialNumber(Vec<u8>),
    Sign(bool),
    SignRecover(bool),
    Subject(Vec<u8>),
    Token(bool),
    Trusted(bool),
    UniqueId(Vec<u8>),
    Unwrap(bool),
    Value(Zeroizing<Vec<u8>>),
    ValueLen(CK_ULONG),
    Verify(bool),
    VerifyRecover(bool),
    Wrap(bool),
}

/// Byte-array attributes (`CKA_VALUE`, private-key components, ...) can hold key material,
/// so only their length is printed, never their content.
impl std::fmt::Debug for Attribute {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let name = self.attribute_type().to_string();
        let mut tuple = f.debug_tuple(&name);
        match self {
            Self::Application(v)
            | Self::Coefficient(v)
            | Self::EcParams(v)
            | Self::EcPoint(v)
            | Self::Exponent1(v)
            | Self::Exponent2(v)
            | Self::Id(v)
            | Self::Issuer(v)
            | Self::Modulus(v)
            | Self::Modifiable(v)
            | Self::Prime1(v)
            | Self::Prime2(v)
            | Self::PrivateExponent(v)
            | Self::PublicExponent(v)
            | Self::SerialNumber(v)
            | Self::Subject(v)
            | Self::UniqueId(v) => tuple.field(&format_args!("<{} bytes>", v.len())),
            Self::Value(v) => tuple.field(&format_args!("<{} bytes>", v.len())),
            Self::AlwaysAuthenticate(v)
            | Self::AlwaysSensitive(v)
            | Self::Decrypt(v)
            | Self::Derive(v)
            | Self::Encrypt(v)
            | Self::Extractable(v)
            | Self::NeverExtractable(v)
            | Self::Private(v)
            | Self::Sensitive(v)
            | Self::Sign(v)
            | Self::SignRecover(v)
            | Self::Token(v)
            | Self::Trusted(v)
            | Self::Unwrap(v)
            | Self::Verify(v)
            | Self::VerifyRecover(v)
            | Self::Wrap(v) => tuple.field(v),
            Self::CertificateCategory(v)
            | Self::CertificateType(v)
            | Self::Class(v)
            | Self::KeyType(v)
            | Self::ModulusBits(v)
            | Self::ProfileId(v)
            | Self::ValueLen(v) => tuple.field(v),
            Self::Label(v) => tuple.field(v),
        };
        tuple.finish()
    }
}

impl Attribute {
    #[must_use]
    pub const fn attribute_type(&self) -> AttributeType {
        match self {
            Self::AlwaysAuthenticate(_) => AttributeType::AlwaysAuthenticate,
            Self::AlwaysSensitive(_) => AttributeType::AlwaysSensitive,
            Self::Application(_) => AttributeType::Application,
            Self::CertificateCategory(_) => AttributeType::CertificateCategory,
            Self::CertificateType(_) => AttributeType::CertificateType,
            Self::Class(_) => AttributeType::Class,
            Self::Coefficient(_) => AttributeType::Coefficient,
            Self::Decrypt(_) => AttributeType::Decrypt,
            Self::Derive(_) => AttributeType::Derive,
            Self::EcParams(_) => AttributeType::EcParams,
            Self::EcPoint(_) => AttributeType::EcPoint,
            Self::Encrypt(_) => AttributeType::Encrypt,
            Self::Exponent1(_) => AttributeType::Exponent1,
            Self::Exponent2(_) => AttributeType::Exponent2,
            Self::Extractable(_) => AttributeType::Extractable,
            Self::Id(_) => AttributeType::Id,
            Self::Issuer(_) => AttributeType::Issuer,
            Self::KeyType(_) => AttributeType::KeyType,
            Self::Label(_) => AttributeType::Label,
            Self::Modifiable(_) => AttributeType::Modifiable,
            Self::Modulus(_) => AttributeType::Modulus,
            Self::ModulusBits(_) => AttributeType::ModulusBits,
            Self::NeverExtractable(_) => AttributeType::NeverExtractable,
            Self::Prime1(_) => AttributeType::Prime1,
            Self::Prime2(_) => AttributeType::Prime2,
            Self::Private(_) => AttributeType::Private,
            Self::PrivateExponent(_) => AttributeType::PrivateExponent,
            Self::ProfileId(_) => AttributeType::ProfileId,
            Self::PublicExponent(_) => AttributeType::PublicExponent,
            Self::Sensitive(_) => AttributeType::Sensitive,
            Self::SerialNumber(_) => AttributeType::SerialNumber,
            Self::Sign(_) => AttributeType::Sign,
            Self::SignRecover(_) => AttributeType::SignRecover,
            Self::Subject(_) => AttributeType::Subject,
            Self::Token(_) => AttributeType::Token,
            Self::Trusted(_) => AttributeType::Trusted,
            Self::UniqueId(_) => AttributeType::UniqueId,
            Self::Unwrap(_) => AttributeType::Unwrap,
            Self::Value(_) => AttributeType::Value,
            Self::ValueLen(_) => AttributeType::ValueLen,
            Self::Verify(_) => AttributeType::Verify,
            Self::VerifyRecover(_) => AttributeType::VerifyRecover,
            Self::Wrap(_) => AttributeType::Wrap,
        }
    }

    #[must_use]
    pub fn as_raw_value(&self) -> Zeroizing<Vec<u8>> {
        match self {
            Self::AlwaysAuthenticate(bool)
            | Self::AlwaysSensitive(bool)
            | Self::Decrypt(bool)
            | Self::Derive(bool)
            | Self::Encrypt(bool)
            | Self::Extractable(bool)
            | Self::NeverExtractable(bool)
            | Self::Private(bool)
            | Self::Sensitive(bool)
            | Self::Sign(bool)
            | Self::SignRecover(bool)
            | Self::Token(bool)
            | Self::Trusted(bool)
            | Self::Unwrap(bool)
            | Self::Verify(bool)
            | Self::VerifyRecover(bool)
            | Self::Wrap(bool) => Zeroizing::new(
                CK_BBOOL::to_ne_bytes(if *bool { CK_TRUE } else { CK_FALSE }).to_vec(),
            ),
            Self::CertificateCategory(int)
            | Self::CertificateType(int)
            | Self::Class(int)
            | Self::KeyType(int)
            | Self::ModulusBits(int)
            | Self::ProfileId(int)
            | Self::ValueLen(int) => Zeroizing::new(int.to_ne_bytes().to_vec()),
            Self::Coefficient(bytes)
            | Self::EcParams(bytes)
            | Self::EcPoint(bytes)
            | Self::Exponent1(bytes)
            | Self::Exponent2(bytes)
            | Self::Issuer(bytes)
            | Self::Modulus(bytes)
            | Self::Modifiable(bytes)
            | Self::Prime1(bytes)
            | Self::Prime2(bytes)
            | Self::PrivateExponent(bytes)
            | Self::PublicExponent(bytes)
            | Self::SerialNumber(bytes)
            | Self::Subject(bytes)
            | Self::Id(bytes)
            | Self::UniqueId(bytes)
            | Self::Application(bytes) => Zeroizing::new(bytes.clone()),
            Self::Value(bytes) => bytes.clone(),
            Self::Label(string) => Zeroizing::new(string.as_bytes().to_vec()),
        }
    }
}

impl TryFrom<CK_ATTRIBUTE> for Attribute {
    type Error = ModuleError;

    fn try_from(attribute: CK_ATTRIBUTE) -> ModuleResult<Self> {
        trace!("Attribute::try_from: parsing attribute: {:?}", attribute);
        let attr_type = AttributeType::try_from(attribute.type_)?;
        trace!("Attribute::try_from: type: {attr_type:?}");
        #[expect(unsafe_code, reason = "reads the C caller's attribute value buffer")]
        let val = if attribute.ulValueLen > 0 {
            not_null!(attribute.pValue, "Attribute::try_from: attribute.pValue");
            // SAFETY: `pValue` was just checked non-null and PKCS#11 requires it to point to
            // `ulValueLen` readable bytes.
            unsafe {
                std::slice::from_raw_parts(
                    attribute.pValue.cast::<u8>(),
                    attribute.ulValueLen.try_into()?,
                )
            }
        } else {
            &[]
        };
        trace!("Attribute::try_from: value: <{} bytes>", val.len());

        let attr = match attr_type {
            AttributeType::AlwaysAuthenticate => {
                Ok(Self::AlwaysAuthenticate(try_u8_into_bool(val)?))
            }
            AttributeType::AlwaysSensitive => Ok(Self::AlwaysSensitive(try_u8_into_bool(val)?)),
            AttributeType::Application => Ok(Self::Application(val.to_vec())),
            AttributeType::CertificateCategory => Ok(Self::CertificateCategory(
                CK_CERTIFICATE_CATEGORY::from_ne_bytes(val.try_into()?),
            )),
            AttributeType::CertificateType => Ok(Self::CertificateType(
                CK_CERTIFICATE_TYPE::from_ne_bytes(val.try_into()?),
            )),
            AttributeType::Class => {
                Ok(Self::Class(CK_OBJECT_CLASS::from_ne_bytes(val.try_into()?)))
            }
            AttributeType::Coefficient => Ok(Self::Coefficient(val.to_vec())),
            AttributeType::Decrypt => Ok(Self::Decrypt(try_u8_into_bool(val)?)),
            AttributeType::Derive => Ok(Self::Derive(try_u8_into_bool(val)?)),
            AttributeType::EcParams => Ok(Self::EcParams(val.to_vec())),
            AttributeType::EcPoint => Ok(Self::EcPoint(val.to_vec())),
            AttributeType::Encrypt => Ok(Self::Encrypt(try_u8_into_bool(val)?)),
            AttributeType::Exponent1 => Ok(Self::Exponent1(val.to_vec())),
            AttributeType::Exponent2 => Ok(Self::Exponent2(val.to_vec())),
            AttributeType::Extractable => Ok(Self::Extractable(try_u8_into_bool(val)?)),
            AttributeType::Id => Ok(Self::Id(val.to_vec())),
            AttributeType::Issuer => Ok(Self::Issuer(val.to_vec())),
            AttributeType::KeyType => {
                Ok(Self::KeyType(CK_KEY_TYPE::from_ne_bytes(val.try_into()?)))
            }
            AttributeType::Label => Ok(Self::Label(String::from_utf8(val.to_vec())?)),
            AttributeType::Modulus => Ok(Self::Modulus(val.to_vec())),
            AttributeType::Modifiable => Ok(Self::Modifiable(val.to_vec())),
            AttributeType::ModulusBits => {
                Ok(Self::ModulusBits(CK_ULONG::from_ne_bytes(val.try_into()?)))
            }
            AttributeType::NeverExtractable => Ok(Self::NeverExtractable(try_u8_into_bool(val)?)),
            AttributeType::Prime1 => Ok(Self::Prime1(val.to_vec())),
            AttributeType::Prime2 => Ok(Self::Prime2(val.to_vec())),
            AttributeType::Private => Ok(Self::Private(try_u8_into_bool(val)?)),
            AttributeType::PrivateExponent => Ok(Self::PrivateExponent(val.to_vec())),
            AttributeType::ProfileId => {
                Ok(Self::ProfileId(CK_ULONG::from_ne_bytes(val.try_into()?)))
            }
            AttributeType::PublicExponent => Ok(Self::PublicExponent(val.to_vec())),
            AttributeType::Sensitive => Ok(Self::Sensitive(try_u8_into_bool(val)?)),
            AttributeType::SerialNumber => Ok(Self::SerialNumber(val.to_vec())),
            AttributeType::Subject => Ok(Self::Subject(val.to_vec())),
            AttributeType::Sign => Ok(Self::Sign(try_u8_into_bool(val)?)),
            AttributeType::SignRecover => Ok(Self::SignRecover(try_u8_into_bool(val)?)),
            AttributeType::Token => Ok(Self::Token(try_u8_into_bool(val)?)),
            AttributeType::Trusted => Ok(Self::Trusted(try_u8_into_bool(val)?)),
            AttributeType::UniqueId => Ok(Self::UniqueId(val.to_vec())),
            AttributeType::Unwrap => Ok(Self::Unwrap(try_u8_into_bool(val)?)),
            AttributeType::Value => Ok(Self::Value(Zeroizing::new(val.to_vec()))),
            AttributeType::ValueLen => Ok(Self::ValueLen(CK_ULONG::from_ne_bytes(val.try_into()?))),
            AttributeType::Verify => Ok(Self::Verify(try_u8_into_bool(val)?)),
            AttributeType::VerifyRecover => Ok(Self::VerifyRecover(try_u8_into_bool(val)?)),
            AttributeType::Wrap => Ok(Self::Wrap(try_u8_into_bool(val)?)),
        };

        trace!(
            "Attribute::try_from: attribute parsed: {:?} => {:?}",
            attribute, attr
        );
        attr
    }
}

// Borrowed from:
// https://github.com/parallaxsecond/rust-cryptoki/blob/89055f2a30e30d07a99e5904e9231d743c75d8e5/cryptoki/src/object.rs#L769
fn try_u8_into_bool(slice: &[u8]) -> ModuleResult<bool> {
    let as_array: [u8; std::mem::size_of::<CK_BBOOL>()] = slice.try_into()?;
    let as_byte = CK_BBOOL::from_ne_bytes(as_array);
    Ok(!matches!(as_byte, 0_u8))
}

#[derive(Debug, Clone)]
pub struct Attributes(Vec<Attribute>);

macro_rules! get_attribute {
    ($fn_name:ident, $attr_type:expr, $enum_variant:ident, $ret_type:ty) => {
        pub(crate) fn $fn_name(&self) -> ModuleResult<$ret_type> {
            match self.get($attr_type) {
                Some(Attribute::$enum_variant(val)) => Ok(val.clone()),
                other => Err(ModuleError::BadArguments(format!(
                    "{}: unexpected attribute value: {:?}",
                    stringify!($fn_name),
                    other
                ))),
            }
        }
    };
}

impl Attributes {
    get_attribute!(get_class, AttributeType::Class, Class, CK_OBJECT_CLASS);

    get_attribute!(get_label, AttributeType::Label, Label, String);

    get_attribute!(get_id, AttributeType::Id, Id, Vec<u8>);

    get_attribute!(get_value, AttributeType::Value, Value, Zeroizing<Vec<u8>>);

    get_attribute!(get_value_len, AttributeType::ValueLen, ValueLen, CK_ULONG);

    get_attribute!(get_sensitive, AttributeType::Sensitive, Sensitive, bool);

    get_attribute!(get_sign, AttributeType::Sign, Sign, bool);

    get_attribute!(get_verify, AttributeType::Verify, Verify, bool);

    #[must_use]
    pub fn get(&self, attribute_type: AttributeType) -> Option<&Attribute> {
        self.0
            .iter()
            .find(|&attr| attr.attribute_type() == attribute_type)
    }

    /// Ensure that the attributes contain a `CKC_X_509` certificate request or None.
    #[expect(
        non_snake_case,
        reason = "public API of published crate cosmian_pkcs11_module; frozen until next major"
    )]
    pub fn ensure_X509_or_none(&self) -> ModuleResult<()> {
        match self.get(AttributeType::CertificateType) {
            Some(Attribute::CertificateType(cert_type)) => match *cert_type {
                CKC_X_509 => Ok(()),
                _ => Err(ModuleError::Todo(format!(
                    "ensure_X509_or_none: support for certificate type: {cert_type} is not \
                     implemented"
                ))),
            },
            Some(other_type) => Err(ModuleError::BadArguments(format!(
                "ensure_X509_or_none: unexpected attribute value: {other_type:?}, on class \
                 attribute type"
            ))),
            None => Ok(()),
        }
    }
}

impl Deref for Attributes {
    type Target = Vec<Attribute>;

    fn deref(&self) -> &Vec<Attribute> {
        &self.0
    }
}

impl TryFrom<(CK_ATTRIBUTE_PTR, CK_ULONG)> for Attributes {
    type Error = ModuleError;

    fn try_from(
        (attributes_ptr, attributes_len): (CK_ATTRIBUTE_PTR, CK_ULONG),
    ) -> ModuleResult<Self> {
        let attributes_usize_len = usize::try_from(attributes_len)?;
        // A NULL pTemplate with ulCount == 0 is a spec-valid "no filtering
        // criteria" template (e.g. C_FindObjectsInit(hSession, NULL, 0) means
        // "match every object") — only require a non-null pointer once the
        // caller actually claims to be passing attributes.
        if attributes_usize_len == 0 {
            return Ok(Self(Vec::new()));
        }
        not_null!(attributes_ptr, "Attributes::try_from: attributes_ptr");
        let mut attributes = Vec::with_capacity(attributes_usize_len);
        #[expect(unsafe_code, reason = "reads the C caller's attribute template array")]
        // SAFETY: `attributes_ptr` was just checked non-null and PKCS#11 requires it to point
        // to `attributes_usize_len` valid `CK_ATTRIBUTE`s.
        let slice = unsafe { slice::from_raw_parts(attributes_ptr, attributes_usize_len) };
        for attr in slice {
            trace!("Attributes::try_from: parsing single attribute: {attr:?}");
            attributes.push((*attr).try_into()?);
        }
        let template: Self = attributes.into();
        Ok(template)
    }
}

impl From<Vec<Attribute>> for Attributes {
    fn from(value: Vec<Attribute>) -> Self {
        Self(value)
    }
}
#[cfg(test)]
mod characterization_tests {
    //! Characterization tests for `Attributes::ensure_X509_or_none`.

    use pkcs11_sys::CKC_X_509;

    use super::{Attribute, Attributes};
    use crate::ModuleError;

    fn call_ensure_x509_or_none(attributes: &Attributes) -> Result<(), ModuleError> {
        attributes.ensure_X509_or_none()
    }

    #[test]
    fn characterization_ensure_x509_or_none_empty_attributes() {
        let attrs = Attributes::from(vec![]);
        call_ensure_x509_or_none(&attrs).unwrap();
    }

    #[test]
    fn characterization_ensure_x509_or_none_valid_x509() {
        let attrs = Attributes::from(vec![Attribute::CertificateType(CKC_X_509)]);
        call_ensure_x509_or_none(&attrs).unwrap();
    }

    #[test]
    fn characterization_ensure_x509_or_none_unsupported_cert_type() {
        let attrs = Attributes::from(vec![Attribute::CertificateType(999)]);
        let err = call_ensure_x509_or_none(&attrs).unwrap_err();
        assert_eq!(
            err.to_string(),
            "ensure_X509_or_none: support for certificate type: 999 is not implemented".to_owned()
        );
    }

    #[test]
    fn characterization_ensure_x509_or_none_other_attribute_value() {
        let attrs = Attributes::from(vec![Attribute::CertificateCategory(1)]);
        call_ensure_x509_or_none(&attrs).unwrap();
    }
}

#[cfg(test)]
mod redaction_tests {
    use zeroize::Zeroizing;

    use super::Attribute;

    #[test]
    fn key_material_attributes_print_only_their_length() {
        let secret = b"SECRET-MARKER".to_vec();
        for attr in [
            Attribute::Value(Zeroizing::new(secret.clone())),
            Attribute::PrivateExponent(secret),
        ] {
            let out = format!("{attr:?} {attr:#?}");
            assert!(!out.contains("SECRET") && !out.contains("83, 69"), "{out}");
            assert!(out.contains("<13 bytes>"), "{out}");
        }
    }
}
