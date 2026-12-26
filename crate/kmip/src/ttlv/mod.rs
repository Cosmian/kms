pub(crate) mod asn1_date_time;
pub(crate) mod date_time;
mod deserialize;
pub mod enum_lookup;
mod error;
pub mod interval;
mod kmip_big_int;
mod kmip_ttlv_deserializer;
mod locate_date_ranges;
mod mask_components;
mod normalize;
mod serialize;
pub mod short_uid;
mod tags;
mod ttlv_struct;
mod wire;
pub mod xml;

pub use error::{
    LOCATE_UNSUPPORTED_FILTER, TtlvError, UNKNOWN_ENUMERATION, UNKNOWN_LOCATE_ATTRIBUTE,
    UNKNOWN_TAG,
};
pub use interval::{INTERVAL_NEWTYPE, Interval};
pub(crate) use kmip_big_int::KmipBigInt;
pub use kmip_ttlv_deserializer::{TtlvDeserializer, from_ttlv};
pub use locate_date_ranges::normalize_locate_date_ranges;
pub(super) mod kmip_ttlv_serializer;
pub use kmip_ttlv_serializer::{TtlvSerializer, to_ttlv};
pub(crate) use normalize::{collapse_adjacently_tagged_structure, normalize_ttlv};
pub use ttlv_struct::{KmipEnumerationVariant, KmipFlavor, TTLV, TTLValue, TtlvType};
#[cfg(test)]
pub(crate) use wire::MAX_TTLV_DEPTH;
pub use wire::{TTLVBytesDeserializer, TTLVBytesSerializer};

#[cfg(test)]
mod tests;
