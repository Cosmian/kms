use std::fmt::Display;

use serde::{de, ser};

use crate::error::KmipError;

/// Text carried by the decoding error of a tag the KMIP version does not define.
/// Servers map such errors to the `Unknown Tag` result reason.
pub const UNKNOWN_TAG: &str = "Unknown tag value";

/// Text carried by the decoding error of a Locate filter on a tag that is not an `Attributes`
/// field: it would be dropped and the Locate would return every object. Servers map such errors
/// to the `Invalid Attribute` result reason.
pub const UNKNOWN_LOCATE_ATTRIBUTE: &str = "Locate cannot filter on unknown attribute";

/// Text carried by the decoding error of an enumeration value the KMIP enumeration does not
/// define (emitted by `kmip_derive::KmipEnumDeserialize`). Servers map such errors to the
/// `Unknown Enumeration` result reason.
pub const UNKNOWN_ENUMERATION: &str = "Unknown enumeration value";

/// Text carried by the decoding error of a Locate filter the server cannot evaluate.
/// Servers map such errors to the `Feature Not Supported` result reason (KMIP 2.1 §6.1.28).
pub const LOCATE_UNSUPPORTED_FILTER: &str = "Locate cannot filter on";

#[derive(Debug, thiserror::Error)]
#[error("{error}")]
pub struct TtlvError {
    pub error: String,
}

impl TtlvError {
    #[must_use]
    pub fn new(s: &str) -> Self {
        Self {
            error: s.to_owned(),
        }
    }
}

impl ser::Error for TtlvError {
    fn custom<T>(msg: T) -> Self
    where
        T: Display,
    {
        Self {
            error: format!("{msg}"),
        }
    }
}

impl de::Error for TtlvError {
    fn custom<T>(msg: T) -> Self
    where
        T: Display,
    {
        Self {
            error: format!("{msg}"),
        }
    }
}

impl From<std::io::Error> for TtlvError {
    fn from(err: std::io::Error) -> Self {
        Self::new(&err.to_string())
    }
}

impl From<&str> for TtlvError {
    fn from(s: &str) -> Self {
        Self { error: s.into() }
    }
}

impl From<String> for TtlvError {
    fn from(s: String) -> Self {
        Self { error: s }
    }
}

impl From<time::Error> for TtlvError {
    fn from(err: time::error::Error) -> Self {
        Self::new(&err.to_string())
    }
}

impl From<KmipError> for TtlvError {
    fn from(err: KmipError) -> Self {
        Self::new(&err.to_string())
    }
}

impl From<strum::ParseError> for TtlvError {
    fn from(err: strum::ParseError) -> Self {
        Self::new(&err.to_string())
    }
}

impl From<time::error::ComponentRange> for TtlvError {
    fn from(err: time::error::ComponentRange) -> Self {
        Self::new(&err.to_string())
    }
}

impl From<std::string::FromUtf8Error> for TtlvError {
    fn from(err: std::string::FromUtf8Error) -> Self {
        Self::new(&err.to_string())
    }
}

impl From<std::num::TryFromIntError> for TtlvError {
    fn from(err: std::num::TryFromIntError) -> Self {
        Self::new(&err.to_string())
    }
}

#[cfg(test)]
mod characterization_tests {
    use std::error::Error;

    use super::TtlvError;

    #[test]
    fn display_is_the_bare_message() {
        assert_eq!(TtlvError::new("some error").to_string(), "some error");
    }

    #[test]
    fn has_no_source() {
        assert!(TtlvError::new("x").source().is_none());
    }

    #[test]
    fn serde_custom_formats_the_message() {
        assert_eq!(
            <TtlvError as serde::ser::Error>::custom(42).to_string(),
            "42"
        );
        assert_eq!(
            <TtlvError as serde::de::Error>::custom("boom").to_string(),
            "boom"
        );
    }

    #[test]
    fn from_str_keeps_the_text() {
        assert_eq!(TtlvError::from("abc").error, "abc");
    }
}
