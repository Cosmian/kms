use clap::ValueEnum;
use cosmian_kmip::{
    kmip_0::kmip_types::BlockCipherMode,
    kmip_2_1::kmip_types::{CryptographicAlgorithm, CryptographicParameters},
};
use serde::Deserialize;
use strum::{Display, EnumIter};

use crate::error::UtilsError;

// Symmetric encryption utils
#[derive(ValueEnum, Debug, Clone, Copy, Default, EnumIter, PartialEq, Eq, Display, Deserialize)]
#[strum(serialize_all = "kebab-case")]
pub enum DataEncryptionAlgorithm {
    #[cfg(feature = "non-fips")]
    Chacha20Poly1305,
    #[default]
    AesGcm,
    AesCbc,
    #[cfg(feature = "non-fips")]
    AesXts,
    #[cfg(feature = "non-fips")]
    AesGcmSiv,
    // AES-CTR (NIST SP 800-38A): not authenticated.
    #[cfg(feature = "non-fips")]
    AesCtr,
    // AES-CFB-128 (NIST SP 800-38A): not authenticated.
    #[cfg(feature = "non-fips")]
    AesCfb,
    // AES-OFB (NIST SP 800-38A): not authenticated.
    #[cfg(feature = "non-fips")]
    AesOfb,
    // AES-CCM (NIST SP 800-38C), 96-bit nonce and 128-bit tag; cannot stream a file.
    #[cfg(feature = "non-fips")]
    AesCcm,
    #[cfg(feature = "non-fips")]
    CamelliaCbc,
    #[cfg(feature = "non-fips")]
    AriaCbc,
    #[cfg(feature = "non-fips")]
    AriaGcm,
    #[cfg(feature = "non-fips")]
    Sm4Cbc,
}

impl DataEncryptionAlgorithm {
    /// Algorithms only the server implements: no client-side (envelope) encryption.
    #[cfg(feature = "non-fips")]
    #[must_use]
    pub const fn is_server_side_only(self) -> bool {
        matches!(
            self,
            Self::CamelliaCbc | Self::AriaCbc | Self::AriaGcm | Self::Sm4Cbc
        )
    }

    /// FIPS builds have no server-side-only algorithm.
    #[cfg(not(feature = "non-fips"))]
    #[must_use]
    pub const fn is_server_side_only(self) -> bool {
        false
    }
}

impl From<DataEncryptionAlgorithm> for CryptographicParameters {
    fn from(value: DataEncryptionAlgorithm) -> Self {
        match value {
            #[cfg(feature = "non-fips")]
            DataEncryptionAlgorithm::Chacha20Poly1305 => Self {
                cryptographic_algorithm: Some(CryptographicAlgorithm::ChaCha20Poly1305),
                ..Self::default()
            },
            DataEncryptionAlgorithm::AesGcm => Self {
                cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
                block_cipher_mode: Some(BlockCipherMode::GCM),
                ..Self::default()
            },
            DataEncryptionAlgorithm::AesCbc => Self {
                cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
                block_cipher_mode: Some(BlockCipherMode::CBC),
                ..Self::default()
            },
            #[cfg(feature = "non-fips")]
            DataEncryptionAlgorithm::AesXts => Self {
                cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
                block_cipher_mode: Some(BlockCipherMode::XTS),
                ..Self::default()
            },
            #[cfg(feature = "non-fips")]
            DataEncryptionAlgorithm::AesGcmSiv => Self {
                cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
                block_cipher_mode: Some(BlockCipherMode::GCMSIV),
                ..Self::default()
            },
            #[cfg(feature = "non-fips")]
            DataEncryptionAlgorithm::AesCtr => Self {
                cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
                block_cipher_mode: Some(BlockCipherMode::CTR),
                ..Self::default()
            },
            #[cfg(feature = "non-fips")]
            DataEncryptionAlgorithm::AesCfb => Self {
                cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
                block_cipher_mode: Some(BlockCipherMode::CFB),
                ..Self::default()
            },
            #[cfg(feature = "non-fips")]
            DataEncryptionAlgorithm::AesOfb => Self {
                cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
                block_cipher_mode: Some(BlockCipherMode::OFB),
                ..Self::default()
            },
            #[cfg(feature = "non-fips")]
            DataEncryptionAlgorithm::AesCcm => Self {
                cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
                block_cipher_mode: Some(BlockCipherMode::CCM),
                ..Self::default()
            },
            #[cfg(feature = "non-fips")]
            DataEncryptionAlgorithm::CamelliaCbc => Self {
                cryptographic_algorithm: Some(CryptographicAlgorithm::Camellia),
                block_cipher_mode: Some(BlockCipherMode::CBC),
                ..Self::default()
            },
            #[cfg(feature = "non-fips")]
            DataEncryptionAlgorithm::AriaCbc => Self {
                cryptographic_algorithm: Some(CryptographicAlgorithm::ARIA),
                block_cipher_mode: Some(BlockCipherMode::CBC),
                ..Self::default()
            },
            #[cfg(feature = "non-fips")]
            DataEncryptionAlgorithm::AriaGcm => Self {
                cryptographic_algorithm: Some(CryptographicAlgorithm::ARIA),
                block_cipher_mode: Some(BlockCipherMode::GCM),
                ..Self::default()
            },
            #[cfg(feature = "non-fips")]
            DataEncryptionAlgorithm::Sm4Cbc => Self {
                cryptographic_algorithm: Some(CryptographicAlgorithm::SM4),
                block_cipher_mode: Some(BlockCipherMode::CBC),
                ..Self::default()
            },
        }
    }
}

/// AES 128 CBC key length in bytes.
pub const AES_128_CBC_KEY_LENGTH: usize = 16;
/// AES 128 CBC nonce length in bytes.
pub const AES_128_CBC_IV_LENGTH: usize = 16;
/// AES 128 CBC tag/mac length in bytes.
pub const AES_128_CBC_MAC_LENGTH: usize = 0;

/// AES 256 CBC key length in bytes.
pub const AES_256_CBC_KEY_LENGTH: usize = 32;
/// AES 256 CBC nonce length in bytes.
pub const AES_256_CBC_IV_LENGTH: usize = 16;
/// AES 256 CBC tag/mac length in bytes.
pub const AES_256_CBC_MAC_LENGTH: usize = 0;

/// AES 128 GCM key length in bytes.
pub const AES_128_GCM_KEY_LENGTH: usize = 16;
/// AES 128 GCM nonce length in bytes.
pub const AES_128_GCM_IV_LENGTH: usize = 12;
/// AES 128 GCM tag/mac length in bytes.
pub const AES_128_GCM_MAC_LENGTH: usize = 16;

/// AES 256 GCM key length in bytes.
pub const AES_256_GCM_KEY_LENGTH: usize = 32;
/// AES 256 GCM nonce length in bytes.
pub const AES_256_GCM_IV_LENGTH: usize = 12;
/// AES 256 GCM tag/mac length in bytes.
pub const AES_256_GCM_MAC_LENGTH: usize = 16;

/// AES 128 XTS key length in bytes.
pub const AES_128_XTS_KEY_LENGTH: usize = 32;
/// AES 128 XTS nonce, actually called a tweak, length in bytes.
pub const AES_128_XTS_TWEAK_LENGTH: usize = 16;
/// AES 128 XTS has no authentication.
pub const AES_128_XTS_MAC_LENGTH: usize = 0;
/// AES 256 XTS key length in bytes.
pub const AES_256_XTS_KEY_LENGTH: usize = 64;
/// AES 256 XTS nonce actually called a tweak,length in bytes.
pub const AES_256_XTS_TWEAK_LENGTH: usize = 16;
/// AES 256 XTS has no authentication.
pub const AES_256_XTS_MAC_LENGTH: usize = 0;
/// AES 128 `GCM_SIV` key length in bytes.
#[cfg(feature = "non-fips")]
pub const AES_128_GCM_SIV_KEY_LENGTH: usize = 16;
/// AES 128 `GCM_SIV` nonce length in bytes.
#[cfg(feature = "non-fips")]
pub const AES_128_GCM_SIV_IV_LENGTH: usize = 12;
/// AES 128 `GCM_SIV` mac length in bytes.
#[cfg(feature = "non-fips")]
pub const AES_128_GCM_SIV_MAC_LENGTH: usize = 16;
/// AES 256 `GCM_SIV` key length in bytes.
#[cfg(feature = "non-fips")]
pub const AES_256_GCM_SIV_KEY_LENGTH: usize = 32;
/// AES 256 `GCM_SIV` nonce length in bytes.
#[cfg(feature = "non-fips")]
pub const AES_256_GCM_SIV_IV_LENGTH: usize = 12;
/// AES 256 `GCM_SIV` mac length in bytes.
#[cfg(feature = "non-fips")]
pub const AES_256_GCM_SIV_MAC_LENGTH: usize = 16;

// RFC 3394 IV is actually a fixed overhead
pub const RFC3394_IV_LENGTH: usize = 0;
/// RFC3394 has no authentication.
pub const RFC3394_MAC_LENGTH: usize = 0;

// RFC 5649 IV is actually a fixed overhead
pub const RFC5649_IV_LENGTH: usize = 0;
/// RFC5649 has no authentication.
pub const RFC5649_MAC_LENGTH: usize = 0;

#[cfg(feature = "non-fips")]
/// Chacha20-Poly1305 key length in bytes.
pub const CHACHA20_POLY1305_KEY_LENGTH: usize = 32;
#[cfg(feature = "non-fips")]
/// Chacha20-Poly1305 iv length in bytes.
pub const CHACHA20_POLY1305_IV_LENGTH: usize = 12;
#[cfg(feature = "non-fips")]
/// Chacha20-Poly1305 tag/mac length in bytes.
pub const CHACHA20_POLY1305_MAC_LENGTH: usize = 16;

/// AES-CTR, AES-CFB and AES-OFB IV length in bytes; these modes have no tag.
#[cfg(feature = "non-fips")]
pub const AES_CTR_CFB_OFB_IV_LENGTH: usize = 16;
/// AES-CCM nonce length in bytes (96 bits, the only one the KMS accepts).
#[cfg(feature = "non-fips")]
pub const AES_CCM_NONCE_LENGTH: usize = 12;
/// AES-CCM tag length in bytes (128 bits, the only one the KMS accepts).
#[cfg(feature = "non-fips")]
pub const AES_CCM_TAG_LENGTH: usize = 16;

type ParsedSymEncrypted = (Vec<u8>, Vec<u8>, Vec<u8>);

pub fn parse_decrypt_elements(
    cryptographic_parameters: &CryptographicParameters,
    mut ciphertext: Vec<u8>,
) -> Result<ParsedSymEncrypted, UtilsError> {
    let (nonce_size, tag_size) = match &cryptographic_parameters
        .cryptographic_algorithm
        .unwrap_or(CryptographicAlgorithm::AES)
    {
        CryptographicAlgorithm::AES => match cryptographic_parameters
            .block_cipher_mode
            .unwrap_or(BlockCipherMode::GCM)
        {
            BlockCipherMode::GCM | BlockCipherMode::GCMSIV => {
                (AES_128_GCM_IV_LENGTH, AES_128_GCM_MAC_LENGTH)
            }
            BlockCipherMode::CBC => (AES_128_CBC_IV_LENGTH, AES_128_CBC_MAC_LENGTH),
            #[cfg(feature = "non-fips")]
            BlockCipherMode::XTS => (AES_128_XTS_TWEAK_LENGTH, AES_128_XTS_MAC_LENGTH),
            #[cfg(feature = "non-fips")]
            BlockCipherMode::CTR | BlockCipherMode::CFB | BlockCipherMode::OFB => {
                (AES_CTR_CFB_OFB_IV_LENGTH, 0)
            }
            #[cfg(feature = "non-fips")]
            BlockCipherMode::CCM => (AES_CCM_NONCE_LENGTH, AES_CCM_TAG_LENGTH),
            BlockCipherMode::AESKeyWrapPadding => (RFC5649_IV_LENGTH, RFC5649_MAC_LENGTH),
            BlockCipherMode::NISTKeyWrap => (RFC3394_IV_LENGTH, RFC3394_MAC_LENGTH),
            _ => {
                return Err(UtilsError::Default(
                    "Unsupported block cipher mode".to_owned(),
                ));
            }
        },
        #[cfg(feature = "non-fips")]
        CryptographicAlgorithm::ChaCha20Poly1305 | CryptographicAlgorithm::ChaCha20 => {
            (CHACHA20_POLY1305_IV_LENGTH, CHACHA20_POLY1305_MAC_LENGTH)
        }
        // 128-bit block ciphers: same IV/tag layout as AES.
        #[cfg(feature = "non-fips")]
        CryptographicAlgorithm::Camellia
        | CryptographicAlgorithm::ARIA
        | CryptographicAlgorithm::SM4 => match cryptographic_parameters
            .block_cipher_mode
            .unwrap_or(BlockCipherMode::CBC)
        {
            BlockCipherMode::CBC => (AES_128_CBC_IV_LENGTH, AES_128_CBC_MAC_LENGTH),
            BlockCipherMode::GCM => (AES_128_GCM_IV_LENGTH, AES_128_GCM_MAC_LENGTH),
            _ => {
                return Err(UtilsError::Default(
                    "Unsupported block cipher mode".to_owned(),
                ));
            }
        },
        a => {
            return Err(UtilsError::Default(format!(
                "Unsupported cryptographic algorithm: {a}"
            )));
        }
    };
    if nonce_size + tag_size > ciphertext.len() {
        return Err(UtilsError::Default(
            "The ciphertext is too short to contain the nonce/tweak and the tag".to_owned(),
        ));
    }
    let nonce = ciphertext.drain(..nonce_size).collect::<Vec<_>>();
    let tag = ciphertext
        .drain(ciphertext.len() - tag_size..)
        .collect::<Vec<_>>();
    Ok((ciphertext, nonce, tag))
}

#[cfg(test)]
mod tests {
    use super::DataEncryptionAlgorithm;

    #[cfg(feature = "non-fips")]
    #[test]
    fn splits_ctr_cfb_ofb_ccm_ciphertexts() {
        use cosmian_kmip::kmip_2_1::kmip_types::CryptographicParameters;

        use super::parse_decrypt_elements;

        let data: Vec<u8> = (0..40).collect();
        for (algorithm, nonce_len, tag_len) in [
            (DataEncryptionAlgorithm::AesCtr, 16, 0),
            (DataEncryptionAlgorithm::AesCfb, 16, 0),
            (DataEncryptionAlgorithm::AesOfb, 16, 0),
            (DataEncryptionAlgorithm::AesCcm, 12, 16),
        ] {
            let cp: CryptographicParameters = algorithm.into();
            let (ct, nonce, tag) = parse_decrypt_elements(&cp, data.clone()).unwrap();
            assert_eq!(nonce, data[..nonce_len], "{algorithm}");
            assert_eq!(ct, data[nonce_len..40 - tag_len], "{algorithm}");
            assert_eq!(tag, data[40 - tag_len..], "{algorithm}");
            // Exactly nonce || tag: an empty ciphertext.
            let (ct, ..) =
                parse_decrypt_elements(&cp, data[..nonce_len + tag_len].to_vec()).unwrap();
            assert!(ct.is_empty(), "{algorithm}");
            parse_decrypt_elements(&cp, data[..nonce_len + tag_len - 1].to_vec()).unwrap_err();
        }
    }

    #[cfg(feature = "non-fips")]
    #[test]
    fn ctr_cfb_ofb_ccm_value_names() {
        use clap::ValueEnum;
        for name in ["aes-ctr", "aes-cfb", "aes-ofb", "aes-ccm"] {
            assert_eq!(
                DataEncryptionAlgorithm::from_str(name, true)
                    .unwrap()
                    .to_string(),
                name
            );
        }
    }

    /// The FIPS build does not know these modes.
    #[cfg(not(feature = "non-fips"))]
    #[test]
    fn fips_build_has_no_ctr_cfb_ofb_ccm() {
        use clap::ValueEnum;
        for name in ["aes-ctr", "aes-cfb", "aes-ofb", "aes-ccm"] {
            DataEncryptionAlgorithm::from_str(name, true).unwrap_err();
        }
    }
}
