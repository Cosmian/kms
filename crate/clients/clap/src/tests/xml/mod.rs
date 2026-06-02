pub(crate) mod compare;
pub(crate) mod deviations;
pub(crate) mod expected_response;
pub(crate) mod kmip;
pub(crate) mod request;
pub(crate) mod runner;
pub(crate) mod versioned;

/// Trait abstracting over the structurally-identical `UniqueIdentifier` enums
/// defined in `kmip_0` and `kmip_2_1`. Allows test helpers (`substitute_uid`,
/// `log_insert`, etc.) to be generic over both versions.
pub(crate) trait UniqueIdentifierAccess {
    fn as_text_string(&self) -> Option<&str>;
    fn as_text_string_mut(&mut self) -> Option<&mut String>;
}

impl UniqueIdentifierAccess for cosmian_kmip::kmip_2_1::kmip_types::UniqueIdentifier {
    fn as_text_string(&self) -> Option<&str> {
        match self {
            Self::TextString(s) => Some(s.as_str()),
            _ => None,
        }
    }

    fn as_text_string_mut(&mut self) -> Option<&mut String> {
        match self {
            Self::TextString(s) => Some(s),
            _ => None,
        }
    }
}

impl UniqueIdentifierAccess for cosmian_kmip::kmip_0::kmip_types::UniqueIdentifier {
    fn as_text_string(&self) -> Option<&str> {
        match self {
            Self::TextString(s) => Some(s.as_str()),
            _ => None,
        }
    }

    fn as_text_string_mut(&mut self) -> Option<&mut String> {
        match self {
            Self::TextString(s) => Some(s),
            _ => None,
        }
    }
}

impl UniqueIdentifierAccess for cosmian_kmip::kmip_2_1::kmip_types::LinkedObjectIdentifier {
    fn as_text_string(&self) -> Option<&str> {
        match self {
            Self::TextString(s) => Some(s.as_str()),
            _ => None,
        }
    }

    fn as_text_string_mut(&mut self) -> Option<&mut String> {
        match self {
            Self::TextString(s) => Some(s),
            _ => None,
        }
    }
}

impl UniqueIdentifierAccess for cosmian_kmip::kmip_0::kmip_types::LinkedObjectIdentifier {
    fn as_text_string(&self) -> Option<&str> {
        match self {
            Self::TextString(s) => Some(s.as_str()),
            _ => None,
        }
    }

    fn as_text_string_mut(&mut self) -> Option<&mut String> {
        match self {
            Self::TextString(s) => Some(s),
            _ => None,
        }
    }
}
