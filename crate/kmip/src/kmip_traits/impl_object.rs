//! `KmipObject` trait implementation for `kmip_2_1::Object`.

use super::KmipObject;
use crate::kmip_2_1::{
    kmip_data_structures::KeyBlock,
    kmip_objects::{Object, ObjectType},
};

impl KmipObject for Object {
    fn object_type(&self) -> ObjectType {
        match self {
            Self::Certificate(_) => ObjectType::Certificate,
            Self::CertificateRequest(_) => ObjectType::CertificateRequest,
            Self::OpaqueObject(_) => ObjectType::OpaqueObject,
            Self::PGPKey(_) => ObjectType::PGPKey,
            Self::SecretData(_) => ObjectType::SecretData,
            Self::SplitKey(_) => ObjectType::SplitKey,
            Self::PrivateKey(_) => ObjectType::PrivateKey,
            Self::PublicKey(_) => ObjectType::PublicKey,
            Self::SymmetricKey(_) => ObjectType::SymmetricKey,
        }
    }

    fn key_block(&self) -> Option<&KeyBlock> {
        match self {
            Self::SymmetricKey(k) => Some(&k.key_block),
            Self::PrivateKey(k) => Some(&k.key_block),
            Self::PublicKey(k) => Some(&k.key_block),
            Self::SplitKey(k) => Some(&k.key_block),
            Self::SecretData(k) => Some(&k.key_block),
            Self::PGPKey(k) => Some(&k.key_block),
            Self::Certificate(_) | Self::CertificateRequest(_) | Self::OpaqueObject(_) => None,
        }
    }

    fn key_block_mut(&mut self) -> Option<&mut KeyBlock> {
        match self {
            Self::SymmetricKey(k) => Some(&mut k.key_block),
            Self::PrivateKey(k) => Some(&mut k.key_block),
            Self::PublicKey(k) => Some(&mut k.key_block),
            Self::SplitKey(k) => Some(&mut k.key_block),
            Self::SecretData(k) => Some(&mut k.key_block),
            Self::PGPKey(k) => Some(&mut k.key_block),
            Self::Certificate(_) | Self::CertificateRequest(_) | Self::OpaqueObject(_) => None,
        }
    }

    fn certificate_value(&self) -> Option<&[u8]> {
        match self {
            Self::Certificate(c) => Some(&c.certificate_value),
            _ => None,
        }
    }

    fn opaque_data_value(&self) -> Option<&[u8]> {
        match self {
            Self::OpaqueObject(o) => Some(&o.opaque_data_value),
            _ => None,
        }
    }

    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}
