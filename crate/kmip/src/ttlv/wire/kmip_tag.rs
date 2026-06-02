use std::str::FromStr;

use crate::{kmip_1_4, kmip_2_1, kmip_3_0, ttlv::TtlvError};

/// This trait is used to define the KMIP 1.4, 2.1 and 3.0 tags that can be used in TTLV serialization
pub trait KmipTag: Copy + ToString + FromStr + Into<&'static str> {
    /// Get a tag variant from a value
    fn from_u32(tag_value: u32) -> Result<Self, TtlvError>
    where
        Self: Sized;

    /// Convert the tag to an u32 value
    fn to_u32(&self) -> u32;
}

impl KmipTag for kmip_1_4::kmip_types::Tag {
    fn from_u32(tag_value: u32) -> Result<Self, TtlvError> {
        Self::from_repr(tag_value)
            .ok_or_else(|| TtlvError::from(format!("Unknown tag value: {tag_value}")))
    }

    fn to_u32(&self) -> u32 {
        u32::from(*self)
    }
}

impl KmipTag for kmip_2_1::kmip_types::Tag {
    fn from_u32(tag_value: u32) -> Result<Self, TtlvError> {
        Self::from_repr(tag_value)
            .ok_or_else(|| TtlvError::from(format!("Unknown tag value: {tag_value}")))
    }

    fn to_u32(&self) -> u32 {
        u32::from(*self)
    }
}
impl KmipTag for kmip_3_0::kmip_types::Tag {
    fn from_u32(tag_value: u32) -> Result<Self, TtlvError> {
        Self::from_repr(tag_value)
            .ok_or_else(|| TtlvError::from(format!("Unknown tag value: {tag_value}")))
    }

    fn to_u32(&self) -> u32 {
        u32::from(*self)
    }
}

#[cfg(test)]
mod tests {
    use strum::IntoEnumIterator;

    use super::*;

    #[test]
    fn test_kmip_tag_into_static_str_matches_to_string() {
        for tag in kmip_1_4::kmip_types::Tag::iter() {
            let s_into: &'static str = tag.into();
            assert_eq!(s_into, tag.to_string());
        }
        for tag in kmip_2_1::kmip_types::Tag::iter() {
            let s_into: &'static str = tag.into();
            assert_eq!(s_into, tag.to_string());
        }
        for tag in kmip_3_0::kmip_types::Tag::iter() {
            let s_into: &'static str = tag.into();
            assert_eq!(s_into, tag.to_string());
        }
    }
}
