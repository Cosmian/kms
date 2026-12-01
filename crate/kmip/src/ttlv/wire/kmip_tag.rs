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

    /// Over the 3.0 binary encoding, the 3.0-only link tags and the 2.1 tags absent from the
    /// 3.0 specification both round-trip.
    #[test]
    fn test_kmip_3_0_tag_table_covers_2_1_only_tags() {
        use crate::kmip_3_0::kmip_types::Tag;
        for (code, name) in [
            (0x42_0194, "NextLink"),
            (0x42_0173, "AsynchronousRequest"),
            (0x42_0176, "AsynchronousCorrelationValues"),
            (0x54_0001, "CertificateAttributes"),
        ] {
            let tag = Tag::from_u32(code).expect("tag is in the 3.0 table");
            assert_eq!(tag.to_string(), name);
            assert_eq!(tag.to_u32(), code);
        }
    }

    /// A tag shared by the 2.1 and 3.0 enums has the same wire code in both.
    #[test]
    fn test_shared_tags_have_the_same_code_in_2_1_and_3_0() {
        for tag in kmip_3_0::kmip_types::Tag::iter() {
            let name = tag.to_string();
            if let Some(tag_2_1) = kmip_2_1::kmip_types::Tag::iter().find(|t| t.to_string() == name)
            {
                assert_eq!(tag.to_u32(), tag_2_1.to_u32(), "{name}");
            }
        }
    }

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
