mod data_to_encrypt;
mod error;
pub mod kmip_0;
pub mod kmip_1_4;
pub mod kmip_2_1;
pub mod kmip_3_0;
pub mod kmip_traits;
mod len_display;
mod safe_bigint;
mod sensitive;
mod time_utils;
pub mod ttlv;

pub use cosmian_crypto_core::bytes_ser_de::{
    Deserializer, Serializer, test_serialization, to_leb128_len,
};
pub use data_to_encrypt::DataToEncrypt;
pub use error::{KmipError, result::KmipResultHelper};
pub use len_display::{ByteLen, LenDisplay};
pub use safe_bigint::SafeBigInt;
pub use sensitive::{Sensitive, SensitiveBytes, SensitiveSize, SensitiveString};
pub use time_utils::{creation_time, time_normalize};

pub fn pad_be_bytes(bytes: &mut Vec<u8>, size: usize) {
    while bytes.len() < size {
        bytes.insert(0, 0);
    }
}

#[cfg(test)]
mod lint_cleanup_characterization_tests;
