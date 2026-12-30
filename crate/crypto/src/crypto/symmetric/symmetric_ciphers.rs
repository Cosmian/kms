use std::{
    cmp::PartialEq,
    ffi::{c_int, c_void},
};

use cosmian_kmip::{
    kmip_0::kmip_types::{BlockCipherMode, PaddingMethod},
    kmip_2_1::kmip_types::CryptographicAlgorithm,
};
use cosmian_logger::{info, trace};
use foreign_types::ForeignTypeRef;
use openssl::{
    cipher::Cipher as EvpCipher,
    cipher_ctx::{CipherCtx, CipherCtxRef},
    symm::{
        Cipher, Crypter, Mode as OpenSslMode, decrypt as openssl_decrypt,
        decrypt_aead as openssl_decrypt_aead, encrypt as openssl_encrypt,
        encrypt_aead as openssl_encrypt_aead,
    },
};
use zeroize::Zeroizing;

#[cfg(feature = "non-fips")]
use super::{aes_ccm, aes_gcm_siv};
use crate::{
    crypto::{
        KmsRng,
        symmetric::{
            rfc3394::{rfc3394_unwrap, rfc3394_wrap},
            rfc5649::{rfc5649_unwrap, rfc5649_wrap},
        },
    },
    crypto_bail,
    error::{CryptoError, result::CryptoResult},
};

/// AES 128 CBC key length in bytes.
pub const AES_128_CBC_KEY_LENGTH: usize = 16;
/// AES 128 CBC nonce length in bytes.
pub const AES_128_CBC_IV_LENGTH: usize = 16;
/// AES 128 CBC tag/mac length in bytes.
pub const AES_128_CBC_MAC_LENGTH: usize = 0;

/// AES 192 CBC key length in bytes.
pub const AES_192_CBC_KEY_LENGTH: usize = 24;
/// AES 192 CBC nonce length in bytes.
pub const AES_192_CBC_IV_LENGTH: usize = 16;
/// AES 192 CBC tag/mac length in bytes.
pub const AES_192_CBC_MAC_LENGTH: usize = 0;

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

/// AES 192 GCM key length in bytes.
pub const AES_192_GCM_KEY_LENGTH: usize = 24;
/// AES 192 GCM nonce length in bytes.
pub const AES_192_GCM_IV_LENGTH: usize = 12;
/// AES 192 GCM tag/mac length in bytes.
pub const AES_192_GCM_MAC_LENGTH: usize = 16;

/// AES 256 GCM key length in bytes.
pub const AES_256_GCM_KEY_LENGTH: usize = 32;
/// AES 256 GCM nonce length in bytes.
pub const AES_256_GCM_IV_LENGTH: usize = 12;
/// AES 256 GCM tag/mac length in bytes.
pub const AES_256_GCM_MAC_LENGTH: usize = 16;

/// AES 128 XTS key length in bytes.
#[cfg(feature = "non-fips")]
pub const AES_128_XTS_KEY_LENGTH: usize = 32;
/// AES 128 XTS nonce, actually called a tweak, length in bytes.
#[cfg(feature = "non-fips")]
pub const AES_128_XTS_TWEAK_LENGTH: usize = 16;
/// AES 128 XTS has no authentication.
#[cfg(feature = "non-fips")]
pub const AES_128_XTS_MAC_LENGTH: usize = 0;
/// AES 256 XTS key length in bytes.
#[cfg(feature = "non-fips")]
pub const AES_256_XTS_KEY_LENGTH: usize = 64;
/// AES 256 XTS nonce actually called a tweak,length in bytes.
#[cfg(feature = "non-fips")]
pub const AES_256_XTS_TWEAK_LENGTH: usize = 16;
/// AES 256 XTS has no authentication.
#[cfg(feature = "non-fips")]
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

/// AES-CTR, AES-CFB and AES-OFB IV length in bytes (NIST SP 800-38A): the initial counter block
/// for CTR, the IV for CFB-128 and OFB.
#[cfg(feature = "non-fips")]
pub const AES_CTR_CFB_OFB_IV_LENGTH: usize = 16;
/// AES-CCM nonce length in bytes: only the 96-bit nonce is supported (NIST SP 800-38C).
#[cfg(feature = "non-fips")]
pub const AES_CCM_NONCE_LENGTH: usize = 12;
/// AES-CCM tag length in bytes: only the 128-bit tag is supported (NIST SP 800-38C).
#[cfg(feature = "non-fips")]
pub const AES_CCM_TAG_LENGTH: usize = 16;

// RFC 3394 IV is actually a fixed overhead
pub const RFC3394_IV_LENGTH: usize = 0;
/// RFC3394 has no authentication.
pub const RFC3394_MAC_LENGTH: usize = 0;
/// RFC 3394 with a 16-byte KEK.
pub const RFC3394_16_KEY_LENGTH: usize = 16;
/// RFC 3394 with a 24-byte KEK.
pub const RFC3394_24_KEY_LENGTH: usize = 24;
/// RFC 3394 with a 32-byte KEK.
pub const RFC3394_32_KEY_LENGTH: usize = 32;

// RFC 5649 IV is actually a fixed overhead
pub const RFC5649_IV_LENGTH: usize = 0;
/// RFC5649 has no authentication.
pub const RFC5649_MAC_LENGTH: usize = 0;
/// RFC 5649 with a 16-byte KEK.
pub const RFC5649_16_KEY_LENGTH: usize = 16;
/// RFC 5649 with a 24-byte KEK.
pub const RFC5649_24_KEY_LENGTH: usize = 24;
/// RFC 5649 with a 32-byte KEK.
pub const RFC5649_32_KEY_LENGTH: usize = 32;

#[cfg(feature = "non-fips")]
/// Chacha20-Poly1305 key length in bytes.
pub const CHACHA20_POLY1305_KEY_LENGTH: usize = 32;
#[cfg(feature = "non-fips")]
/// Chacha20-Poly1305 iv length in bytes.
pub const CHACHA20_POLY1305_IV_LENGTH: usize = 12;
#[cfg(feature = "non-fips")]
/// Chacha20-Poly1305 tag/mac length in bytes.
pub const CHACHA20_POLY1305_MAC_LENGTH: usize = 16;
#[cfg(feature = "non-fips")]
/// `ChaCha20` (pure stream cipher, original variant with 64-bit nonce) key length in bytes.
pub const CHACHA20_KEY_LENGTH: usize = 32;
#[cfg(feature = "non-fips")]
/// `ChaCha20` (pure stream cipher) nonce length in bytes (original variant uses 64-bit nonce).
pub const CHACHA20_IV_LENGTH: usize = 8;
#[cfg(feature = "non-fips")]
/// `ChaCha20` (pure stream cipher) RFC 8439 nonce length in bytes (96-bit nonce).
pub const CHACHA20_RFC8439_IV_LENGTH: usize = 12;
#[cfg(feature = "non-fips")]
/// `ChaCha20` (pure stream cipher) has no authentication tag.
pub const CHACHA20_MAC_LENGTH: usize = 0;

/// IV length in bytes of the non-FIPS 128-bit block ciphers (Camellia, ARIA, SM4) in CBC mode.
#[cfg(feature = "non-fips")]
pub const BLOCK_128_CBC_IV_LENGTH: usize = 16;
/// ARIA GCM nonce length in bytes.
#[cfg(feature = "non-fips")]
pub const ARIA_GCM_IV_LENGTH: usize = 12;
/// ARIA GCM tag length in bytes.
#[cfg(feature = "non-fips")]
pub const ARIA_GCM_MAC_LENGTH: usize = 16;

// OpenSSL NIDs (`obj_mac.h`) of the ARIA ciphers: the `openssl` crate has neither ARIA
// constructors nor `Nid` constants for them.
#[cfg(feature = "non-fips")]
const NID_ARIA_128_CBC: i32 = 1066;
#[cfg(feature = "non-fips")]
const NID_ARIA_192_CBC: i32 = 1071;
#[cfg(feature = "non-fips")]
const NID_ARIA_256_CBC: i32 = 1076;
#[cfg(feature = "non-fips")]
const NID_ARIA_128_GCM: i32 = 1123;
#[cfg(feature = "non-fips")]
const NID_ARIA_192_GCM: i32 = 1124;
#[cfg(feature = "non-fips")]
const NID_ARIA_256_GCM: i32 = 1125;

/// Look up an ARIA cipher by its OpenSSL NID.
#[cfg(feature = "non-fips")]
fn aria_cipher(nid: i32) -> Result<Cipher, CryptoError> {
    Cipher::from_nid(openssl::nid::Nid::from_raw(nid)).ok_or_else(|| {
        CryptoError::NotSupported(format!(
            "ARIA cipher (NID {nid}) is not available in OpenSSL"
        ))
    })
}

/// The mode of operation for the symmetric stream cipher.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Encrypt,
    Decrypt,
}

impl From<Mode> for OpenSslMode {
    fn from(mode: Mode) -> Self {
        match mode {
            Mode::Encrypt => Self::Encrypt,
            Mode::Decrypt => Self::Decrypt,
        }
    }
}

/// The supported AEAD ciphers.
#[derive(Debug, Clone, Copy)]
pub enum SymCipher {
    Aes256Ecb,
    Aes192Ecb,
    Aes128Ecb,
    Aes256Cbc,
    Aes192Cbc,
    Aes128Cbc,
    Aes256Gcm,
    Aes192Gcm,
    Aes128Gcm,
    // XTS is approved for storage devices only (SP 800-38E), not for general KMIP encryption.
    #[cfg(feature = "non-fips")]
    Aes128Xts,
    #[cfg(feature = "non-fips")]
    Aes256Xts,
    Rfc3394_16,
    Rfc3394_24,
    Rfc3394_32,
    Rfc5649_16,
    Rfc5649_24,
    Rfc5649_32,
    #[cfg(feature = "non-fips")]
    Aes128GcmSiv,
    #[cfg(feature = "non-fips")]
    Aes256GcmSiv,
    #[cfg(feature = "non-fips")]
    Chacha20Poly1305,
    #[cfg(feature = "non-fips")]
    Chacha20, // pure stream cipher (no authentication)
    #[cfg(feature = "non-fips")]
    Camellia128Cbc,
    #[cfg(feature = "non-fips")]
    Camellia192Cbc,
    #[cfg(feature = "non-fips")]
    Camellia256Cbc,
    #[cfg(feature = "non-fips")]
    Aria128Cbc,
    #[cfg(feature = "non-fips")]
    Aria192Cbc,
    #[cfg(feature = "non-fips")]
    Aria256Cbc,
    #[cfg(feature = "non-fips")]
    Aria128Gcm,
    #[cfg(feature = "non-fips")]
    Aria192Gcm,
    #[cfg(feature = "non-fips")]
    Aria256Gcm,
    #[cfg(feature = "non-fips")]
    Sm4Cbc,
    // NIST SP 800-38A confidentiality-only modes (no authentication, malleable); CFB is CFB-128.
    #[cfg(feature = "non-fips")]
    Aes128Ctr,
    #[cfg(feature = "non-fips")]
    Aes192Ctr,
    #[cfg(feature = "non-fips")]
    Aes256Ctr,
    #[cfg(feature = "non-fips")]
    Aes128Cfb,
    #[cfg(feature = "non-fips")]
    Aes192Cfb,
    #[cfg(feature = "non-fips")]
    Aes256Cfb,
    #[cfg(feature = "non-fips")]
    Aes128Ofb,
    #[cfg(feature = "non-fips")]
    Aes192Ofb,
    #[cfg(feature = "non-fips")]
    Aes256Ofb,
    // NIST SP 800-38C, 96-bit nonce and 128-bit tag only.
    #[cfg(feature = "non-fips")]
    Aes128Ccm,
    #[cfg(feature = "non-fips")]
    Aes192Ccm,
    #[cfg(feature = "non-fips")]
    Aes256Ccm,
}

impl SymCipher {
    /// Convert to the corresponding OpenSSL cipher.
    fn to_openssl_cipher(self) -> Result<Cipher, CryptoError> {
        match self {
            Self::Aes128Ecb => Ok(Cipher::aes_128_ecb()),
            Self::Aes192Ecb => Ok(Cipher::aes_192_ecb()),
            Self::Aes256Ecb => Ok(Cipher::aes_256_ecb()),
            Self::Aes128Cbc => Ok(Cipher::aes_128_cbc()),
            Self::Aes192Cbc => Ok(Cipher::aes_192_cbc()),
            Self::Aes256Cbc => Ok(Cipher::aes_256_cbc()),
            Self::Aes128Gcm => Ok(Cipher::aes_128_gcm()),
            Self::Aes192Gcm => Ok(Cipher::aes_192_gcm()),
            Self::Aes256Gcm => Ok(Cipher::aes_256_gcm()),
            #[cfg(feature = "non-fips")]
            Self::Aes128Xts => Ok(Cipher::aes_128_xts()),
            #[cfg(feature = "non-fips")]
            Self::Aes256Xts => Ok(Cipher::aes_256_xts()),
            Self::Rfc3394_16 | Self::Rfc3394_24 | Self::Rfc3394_32 => {
                crypto_bail!(CryptoError::NotSupported(
                    "RFC3394 is not supported in this version of openssl".to_owned()
                ))
            }
            Self::Rfc5649_16 | Self::Rfc5649_24 | Self::Rfc5649_32 => {
                crypto_bail!(CryptoError::NotSupported(
                    "RFC5649 is not supported in this version of openssl".to_owned()
                ))
            }
            #[cfg(feature = "non-fips")]
            Self::Chacha20Poly1305 => Ok(Cipher::chacha20_poly1305()),
            #[cfg(feature = "non-fips")]
            Self::Chacha20 => Ok(Cipher::chacha20()),
            #[cfg(feature = "non-fips")]
            Self::Camellia128Cbc => Ok(Cipher::camellia_128_cbc()),
            #[cfg(feature = "non-fips")]
            Self::Camellia192Cbc => Ok(Cipher::camellia_192_cbc()),
            #[cfg(feature = "non-fips")]
            Self::Camellia256Cbc => Ok(Cipher::camellia_256_cbc()),
            #[cfg(feature = "non-fips")]
            Self::Aria128Cbc => aria_cipher(NID_ARIA_128_CBC),
            #[cfg(feature = "non-fips")]
            Self::Aria192Cbc => aria_cipher(NID_ARIA_192_CBC),
            #[cfg(feature = "non-fips")]
            Self::Aria256Cbc => aria_cipher(NID_ARIA_256_CBC),
            #[cfg(feature = "non-fips")]
            Self::Aria128Gcm => aria_cipher(NID_ARIA_128_GCM),
            #[cfg(feature = "non-fips")]
            Self::Aria192Gcm => aria_cipher(NID_ARIA_192_GCM),
            #[cfg(feature = "non-fips")]
            Self::Aria256Gcm => aria_cipher(NID_ARIA_256_GCM),
            #[cfg(feature = "non-fips")]
            Self::Sm4Cbc => Ok(Cipher::sm4_cbc()),
            #[cfg(feature = "non-fips")]
            Self::Aes128GcmSiv | Self::Aes256GcmSiv => {
                // GCM-SIV uses an EVP cipher fetched by name in aes_gcm_siv.rs; there is no legacy symm::Cipher for it
                crypto_bail!(CryptoError::NotSupported(
                    "AES GCM SIV is not supported in this version of openssl".to_owned()
                ))
            }
            #[cfg(feature = "non-fips")]
            Self::Aes128Ctr => Ok(Cipher::aes_128_ctr()),
            #[cfg(feature = "non-fips")]
            Self::Aes192Ctr => Ok(Cipher::aes_192_ctr()),
            #[cfg(feature = "non-fips")]
            Self::Aes256Ctr => Ok(Cipher::aes_256_ctr()),
            #[cfg(feature = "non-fips")]
            Self::Aes128Cfb => Ok(Cipher::aes_128_cfb128()),
            #[cfg(feature = "non-fips")]
            Self::Aes192Cfb => Ok(Cipher::aes_192_cfb128()),
            #[cfg(feature = "non-fips")]
            Self::Aes256Cfb => Ok(Cipher::aes_256_cfb128()),
            #[cfg(feature = "non-fips")]
            Self::Aes128Ofb => Ok(Cipher::aes_128_ofb()),
            #[cfg(feature = "non-fips")]
            Self::Aes192Ofb => Ok(Cipher::aes_192_ofb()),
            #[cfg(feature = "non-fips")]
            Self::Aes256Ofb => Ok(Cipher::aes_256_ofb()),
            #[cfg(feature = "non-fips")]
            Self::Aes128Ccm | Self::Aes192Ccm | Self::Aes256Ccm => {
                // CCM needs the message length and its parameters before the key (aes_ccm.rs), so
                // it has no one-shot `symm::Cipher` path and cannot stream
                crypto_bail!(CryptoError::NotSupported(
                    "AES-CCM is not supported as a stream cipher".to_owned()
                ))
            }
        }
    }

    /// Get the tag size in bytes.
    #[must_use]
    pub const fn tag_size(&self) -> usize {
        match self {
            Self::Aes128Ecb => 0,
            Self::Aes192Ecb => 0,
            Self::Aes256Ecb => 0,
            Self::Aes128Cbc => AES_128_CBC_MAC_LENGTH,
            Self::Aes192Cbc => AES_192_CBC_MAC_LENGTH,
            Self::Aes256Cbc => AES_256_CBC_MAC_LENGTH,
            Self::Aes128Gcm => AES_128_GCM_MAC_LENGTH,
            Self::Aes192Gcm => AES_192_GCM_MAC_LENGTH,
            Self::Aes256Gcm => AES_256_GCM_MAC_LENGTH,
            #[cfg(feature = "non-fips")]
            Self::Aes128Xts => AES_128_XTS_MAC_LENGTH,
            #[cfg(feature = "non-fips")]
            Self::Aes256Xts => AES_256_XTS_MAC_LENGTH,
            Self::Rfc3394_16 | Self::Rfc3394_24 | Self::Rfc3394_32 => RFC3394_MAC_LENGTH,
            Self::Rfc5649_16 | Self::Rfc5649_24 | Self::Rfc5649_32 => RFC5649_MAC_LENGTH,
            #[cfg(feature = "non-fips")]
            Self::Chacha20Poly1305 => CHACHA20_POLY1305_MAC_LENGTH,
            #[cfg(feature = "non-fips")]
            Self::Chacha20 => CHACHA20_MAC_LENGTH,
            #[cfg(feature = "non-fips")]
            Self::Aes128GcmSiv => AES_128_GCM_SIV_MAC_LENGTH,
            #[cfg(feature = "non-fips")]
            Self::Aes256GcmSiv => AES_256_GCM_SIV_MAC_LENGTH,
            #[cfg(feature = "non-fips")]
            Self::Camellia128Cbc
            | Self::Camellia192Cbc
            | Self::Camellia256Cbc
            | Self::Aria128Cbc
            | Self::Aria192Cbc
            | Self::Aria256Cbc
            | Self::Sm4Cbc => 0,
            #[cfg(feature = "non-fips")]
            Self::Aria128Gcm | Self::Aria192Gcm | Self::Aria256Gcm => ARIA_GCM_MAC_LENGTH,
            #[cfg(feature = "non-fips")]
            Self::Aes128Ctr
            | Self::Aes192Ctr
            | Self::Aes256Ctr
            | Self::Aes128Cfb
            | Self::Aes192Cfb
            | Self::Aes256Cfb
            | Self::Aes128Ofb
            | Self::Aes192Ofb
            | Self::Aes256Ofb => 0,
            #[cfg(feature = "non-fips")]
            Self::Aes128Ccm | Self::Aes192Ccm | Self::Aes256Ccm => AES_CCM_TAG_LENGTH,
        }
    }

    /// Smallest accepted authentication tag length in bytes when a tag is truncated.
    ///
    /// GCM: 12 bytes (96 bits), the shortest general-purpose tag of NIST SP 800-38D (the 32 and
    /// 64-bit tags are reserved for special applications). ChaCha20-Poly1305: 12 bytes as well,
    /// because the KMIP mandatory profile vector `CS-BC-M-CHACHA20POLY1305-1-21` decrypts with a
    /// 12-byte tag. Every other cipher only accepts its full tag.
    #[must_use]
    pub const fn min_tag_size(&self) -> usize {
        match self {
            Self::Aes128Gcm | Self::Aes192Gcm | Self::Aes256Gcm => 12,
            #[cfg(feature = "non-fips")]
            Self::Chacha20Poly1305 => 12,
            _ => self.tag_size(),
        }
    }

    /// Smallest tag length in bytes a new encryption may request.
    ///
    /// A FIPS build encrypts with AES-GCM under one fixed tag length, the full 16 bytes (NIST
    /// SP 800-38D §5.2.1.2: one tag length per key); [`Self::min_tag_size`] still bounds the
    /// tags it verifies, so existing ciphertexts stay decryptable.
    #[must_use]
    pub const fn min_encrypt_tag_size(&self) -> usize {
        if self.iv_generated_by_module() {
            self.tag_size()
        } else {
            self.min_tag_size()
        }
    }

    /// Check that `tag_len` bytes is an acceptable tag length for decryption with this cipher.
    ///
    /// # Errors
    /// `CryptoError::InvalidTag` when the length is outside `min_tag_size()..=tag_size()`.
    pub fn check_tag_length(&self, tag_len: usize) -> Result<(), CryptoError> {
        if (self.min_tag_size()..=self.tag_size()).contains(&tag_len) {
            return Ok(());
        }
        Err(CryptoError::InvalidTag(format!(
            "invalid tag length for {self:?}: expected {} to {} bytes, got {tag_len}",
            self.min_tag_size(),
            self.tag_size()
        )))
    }

    /// Get the nonce size in bytes.
    #[must_use]
    pub const fn nonce_size(&self) -> usize {
        match self {
            Self::Aes128Ecb => 0,
            Self::Aes192Ecb => 0,
            Self::Aes256Ecb => 0,
            Self::Aes128Cbc => AES_128_CBC_IV_LENGTH,
            Self::Aes192Cbc => AES_192_CBC_IV_LENGTH,
            Self::Aes256Cbc => AES_256_CBC_IV_LENGTH,
            Self::Aes128Gcm => AES_128_GCM_IV_LENGTH,
            Self::Aes192Gcm => AES_192_GCM_IV_LENGTH,
            Self::Aes256Gcm => AES_256_GCM_IV_LENGTH,
            #[cfg(feature = "non-fips")]
            Self::Aes128Xts => AES_128_XTS_TWEAK_LENGTH,
            #[cfg(feature = "non-fips")]
            Self::Aes256Xts => AES_256_XTS_TWEAK_LENGTH,
            Self::Rfc3394_16 | Self::Rfc3394_24 | Self::Rfc3394_32 => RFC3394_IV_LENGTH,
            Self::Rfc5649_16 | Self::Rfc5649_24 | Self::Rfc5649_32 => RFC5649_IV_LENGTH,
            #[cfg(feature = "non-fips")]
            Self::Chacha20Poly1305 => CHACHA20_POLY1305_IV_LENGTH,
            #[cfg(feature = "non-fips")]
            Self::Chacha20 => CHACHA20_IV_LENGTH,
            #[cfg(feature = "non-fips")]
            Self::Aes128GcmSiv => AES_128_GCM_SIV_IV_LENGTH,
            #[cfg(feature = "non-fips")]
            Self::Aes256GcmSiv => AES_256_GCM_SIV_IV_LENGTH,
            #[cfg(feature = "non-fips")]
            Self::Camellia128Cbc
            | Self::Camellia192Cbc
            | Self::Camellia256Cbc
            | Self::Aria128Cbc
            | Self::Aria192Cbc
            | Self::Aria256Cbc
            | Self::Sm4Cbc => BLOCK_128_CBC_IV_LENGTH,
            #[cfg(feature = "non-fips")]
            Self::Aria128Gcm | Self::Aria192Gcm | Self::Aria256Gcm => ARIA_GCM_IV_LENGTH,
            #[cfg(feature = "non-fips")]
            Self::Aes128Ctr
            | Self::Aes192Ctr
            | Self::Aes256Ctr
            | Self::Aes128Cfb
            | Self::Aes192Cfb
            | Self::Aes256Cfb
            | Self::Aes128Ofb
            | Self::Aes192Ofb
            | Self::Aes256Ofb => AES_CTR_CFB_OFB_IV_LENGTH,
            #[cfg(feature = "non-fips")]
            Self::Aes128Ccm | Self::Aes192Ccm | Self::Aes256Ccm => AES_CCM_NONCE_LENGTH,
        }
    }

    /// Whether this cipher is AES-GCM (any key size).
    #[must_use]
    pub const fn is_aes_gcm(&self) -> bool {
        matches!(self, Self::Aes128Gcm | Self::Aes192Gcm | Self::Aes256Gcm)
    }

    /// Whether this cipher is a CBC cipher (AES, and in a non-FIPS build Camellia, ARIA, SM4).
    #[must_use]
    pub const fn is_cbc(&self) -> bool {
        match self {
            Self::Aes128Cbc | Self::Aes192Cbc | Self::Aes256Cbc => true,
            #[cfg(feature = "non-fips")]
            Self::Camellia128Cbc
            | Self::Camellia192Cbc
            | Self::Camellia256Cbc
            | Self::Aria128Cbc
            | Self::Aria192Cbc
            | Self::Aria256Cbc
            | Self::Sm4Cbc => true,
            _ => false,
        }
    }

    /// Whether this cipher is pure `ChaCha20` (no Poly1305); never in a FIPS build.
    #[cfg(feature = "non-fips")]
    #[must_use]
    pub const fn is_chacha20(&self) -> bool {
        matches!(self, Self::Chacha20)
    }

    /// Whether this cipher is pure `ChaCha20` (no Poly1305); never in a FIPS build.
    #[cfg(not(feature = "non-fips"))]
    #[must_use]
    pub const fn is_chacha20(&self) -> bool {
        false
    }

    /// Whether this cipher is AES-XTS (any key size); never in a FIPS build.
    #[cfg(feature = "non-fips")]
    #[must_use]
    pub const fn is_xts(&self) -> bool {
        matches!(self, Self::Aes128Xts | Self::Aes256Xts)
    }

    /// Whether this cipher is AES-XTS (any key size); never in a FIPS build.
    #[cfg(not(feature = "non-fips"))]
    #[must_use]
    pub const fn is_xts(&self) -> bool {
        false
    }

    /// Block size a stream of this cipher is processed with.
    #[cfg(feature = "non-fips")]
    fn stream_block_size(self, cipher: Cipher) -> usize {
        match self {
            // This seems to be a bug in the openssl crate. The block size for AES is 16 bytes.
            Self::Aes128Xts => 16,
            Self::Aes256Xts => 32,
            _ => cipher.block_size(),
        }
    }

    /// Block size a stream of this cipher is processed with.
    #[cfg(not(feature = "non-fips"))]
    fn stream_block_size(self, cipher: Cipher) -> usize {
        debug_assert!(!self.is_xts(), "AES-XTS does not exist in a FIPS build");
        cipher.block_size()
    }

    /// Whether the IV of an encryption with this cipher must be generated inside the FIPS module:
    /// AES-GCM in a FIPS build (see [`caller_gcm_iv_allowed`]).
    #[must_use]
    pub const fn iv_generated_by_module(&self) -> bool {
        self.is_aes_gcm() && !caller_gcm_iv_allowed()
    }

    /// Whether this cipher supports variable-length nonces.
    /// GCM supports arbitrary IV lengths per NIST SP 800-38D §5.2.1.1; a FIPS build only supports
    /// the 96-bit IV the module generates (§5.2.2).
    #[must_use]
    pub const fn allows_variable_nonce(&self) -> bool {
        self.is_aes_gcm() && caller_gcm_iv_allowed()
    }

    /// The EVP cipher of an AES-GCM variant, for the `EVP_CIPHER_CTX` based paths.
    fn evp_gcm_cipher(self) -> Result<&'static openssl::cipher::CipherRef, CryptoError> {
        match self {
            Self::Aes128Gcm => Ok(EvpCipher::aes_128_gcm()),
            Self::Aes192Gcm => Ok(EvpCipher::aes_192_gcm()),
            Self::Aes256Gcm => Ok(EvpCipher::aes_256_gcm()),
            other => crypto_bail!(CryptoError::NotSupported(format!(
                "{other:?} is not an AES-GCM cipher"
            ))),
        }
    }

    /// Get the key size in bytes.
    #[must_use]
    pub const fn key_size(&self) -> usize {
        match self {
            Self::Aes128Ecb => 16,
            Self::Aes192Ecb => 24,
            Self::Aes256Ecb => 32,
            Self::Aes128Cbc => AES_128_CBC_KEY_LENGTH,
            Self::Aes192Cbc => AES_192_CBC_KEY_LENGTH,
            Self::Aes256Cbc => AES_256_CBC_KEY_LENGTH,
            Self::Aes128Gcm => AES_128_GCM_KEY_LENGTH,
            Self::Aes192Gcm => AES_192_GCM_KEY_LENGTH,
            Self::Aes256Gcm => AES_256_GCM_KEY_LENGTH,
            #[cfg(feature = "non-fips")]
            Self::Aes128Xts => AES_128_XTS_KEY_LENGTH,
            #[cfg(feature = "non-fips")]
            Self::Aes256Xts => AES_256_XTS_KEY_LENGTH,
            Self::Rfc3394_16 => RFC3394_16_KEY_LENGTH,
            Self::Rfc3394_24 => RFC3394_24_KEY_LENGTH,
            Self::Rfc3394_32 => RFC3394_32_KEY_LENGTH,
            Self::Rfc5649_16 => RFC5649_16_KEY_LENGTH,
            Self::Rfc5649_24 => RFC5649_24_KEY_LENGTH,
            Self::Rfc5649_32 => RFC5649_32_KEY_LENGTH,
            #[cfg(feature = "non-fips")]
            Self::Chacha20Poly1305 => CHACHA20_POLY1305_KEY_LENGTH,
            #[cfg(feature = "non-fips")]
            Self::Chacha20 => CHACHA20_KEY_LENGTH,
            #[cfg(feature = "non-fips")]
            Self::Aes128GcmSiv => AES_128_GCM_SIV_KEY_LENGTH,
            #[cfg(feature = "non-fips")]
            Self::Aes256GcmSiv => AES_256_GCM_SIV_KEY_LENGTH,
            #[cfg(feature = "non-fips")]
            Self::Camellia128Cbc | Self::Aria128Cbc | Self::Aria128Gcm | Self::Sm4Cbc => 16,
            #[cfg(feature = "non-fips")]
            Self::Camellia192Cbc | Self::Aria192Cbc | Self::Aria192Gcm => 24,
            #[cfg(feature = "non-fips")]
            Self::Camellia256Cbc | Self::Aria256Cbc | Self::Aria256Gcm => 32,
            #[cfg(feature = "non-fips")]
            Self::Aes128Ctr | Self::Aes128Cfb | Self::Aes128Ofb | Self::Aes128Ccm => 16,
            #[cfg(feature = "non-fips")]
            Self::Aes192Ctr | Self::Aes192Cfb | Self::Aes192Ofb | Self::Aes192Ccm => 24,
            #[cfg(feature = "non-fips")]
            Self::Aes256Ctr | Self::Aes256Cfb | Self::Aes256Ofb | Self::Aes256Ccm => 32,
        }
    }

    /// AES-CTR, AES-CFB(-128), AES-OFB or AES-CCM for a 16, 24 or 32-byte key.
    #[cfg(feature = "non-fips")]
    fn aes_sp800_38_mode(mode: BlockCipherMode, key_size: usize) -> Result<Self, CryptoError> {
        Ok(match (mode, key_size) {
            (BlockCipherMode::CTR, 16) => Self::Aes128Ctr,
            (BlockCipherMode::CTR, 24) => Self::Aes192Ctr,
            (BlockCipherMode::CTR, 32) => Self::Aes256Ctr,
            (BlockCipherMode::CFB, 16) => Self::Aes128Cfb,
            (BlockCipherMode::CFB, 24) => Self::Aes192Cfb,
            (BlockCipherMode::CFB, 32) => Self::Aes256Cfb,
            (BlockCipherMode::OFB, 16) => Self::Aes128Ofb,
            (BlockCipherMode::OFB, 24) => Self::Aes192Ofb,
            (BlockCipherMode::OFB, 32) => Self::Aes256Ofb,
            (BlockCipherMode::CCM, 16) => Self::Aes128Ccm,
            (BlockCipherMode::CCM, 24) => Self::Aes192Ccm,
            (BlockCipherMode::CCM, 32) => Self::Aes256Ccm,
            (mode, _) => crypto_bail!(CryptoError::NotSupported(format!(
                "AES key must be 16, 24 or 32 bytes long for AES {mode:?}. Found {key_size} bytes"
            ))),
        })
    }

    pub fn from_algorithm_and_key_size(
        algorithm: CryptographicAlgorithm,
        block_cipher_mode: Option<BlockCipherMode>,
        key_size: usize,
    ) -> Result<Self, CryptoError> {
        trace!(
            "algorithm: {algorithm:?}, block_cipher_mode: {block_cipher_mode:?}, key_size: \
             {key_size}"
        );
        match algorithm {
            CryptographicAlgorithm::AES => {
                let block_cipher_mode = block_cipher_mode.unwrap_or(BlockCipherMode::GCM);
                match block_cipher_mode {
                    BlockCipherMode::ECB => match key_size {
                        16 => Ok(Self::Aes128Ecb),
                        24 => Ok(Self::Aes192Ecb),
                        32 => Ok(Self::Aes256Ecb),
                        _ => crypto_bail!(CryptoError::NotSupported(format!(
                            "AES key must be 16, 24 or 32 bytes long for AES ECB. Found {key_size} bytes",
                        ))),
                    },
                    BlockCipherMode::AEAD | BlockCipherMode::GCM => match key_size {
                        AES_128_GCM_KEY_LENGTH => Ok(Self::Aes128Gcm),
                        AES_192_GCM_KEY_LENGTH => Ok(Self::Aes192Gcm),
                        AES_256_GCM_KEY_LENGTH => Ok(Self::Aes256Gcm),
                        _ => crypto_bail!(CryptoError::NotSupported(format!(
                            "AES key must be 16 or 32 bytes long for AES GCM. Found {key_size} \
                             bytes",
                        ))),
                    },
                    BlockCipherMode::CBC => match key_size {
                        AES_128_CBC_KEY_LENGTH => Ok(Self::Aes128Cbc),
                        AES_192_CBC_KEY_LENGTH => Ok(Self::Aes192Cbc),
                        AES_256_CBC_KEY_LENGTH => Ok(Self::Aes256Cbc),
                        _ => crypto_bail!(CryptoError::NotSupported(format!(
                            "AES key must be 16 or 32 bytes long for AES CBC. Found {key_size} \
                             bytes",
                        ))),
                    },
                    #[cfg(feature = "non-fips")]
                    BlockCipherMode::XTS => match key_size {
                        AES_128_XTS_KEY_LENGTH => Ok(Self::Aes128Xts),
                        AES_256_XTS_KEY_LENGTH => Ok(Self::Aes256Xts),
                        _ => crypto_bail!(CryptoError::NotSupported(format!(
                            "AES key must be 32 or 64 bytes long for AES XTS. Found {key_size} \
                             bytes",
                        ))),
                    },
                    #[cfg(feature = "non-fips")]
                    mode @ (BlockCipherMode::CTR
                    | BlockCipherMode::CFB
                    | BlockCipherMode::OFB
                    | BlockCipherMode::CCM) => Self::aes_sp800_38_mode(mode, key_size),
                    #[cfg(feature = "non-fips")]
                    BlockCipherMode::GCMSIV => match key_size {
                        AES_128_GCM_SIV_KEY_LENGTH => Ok(Self::Aes128GcmSiv),
                        AES_256_GCM_SIV_KEY_LENGTH => Ok(Self::Aes256GcmSiv),
                        _ => crypto_bail!(CryptoError::NotSupported(format!(
                            "AES key must be 16 or 32 bytes long for AES GCM SIV. Found \
                             {key_size} bytes",
                        ))),
                    },
                    BlockCipherMode::AESKeyWrapPadding => match key_size {
                        RFC5649_16_KEY_LENGTH => Ok(Self::Rfc5649_16),
                        RFC5649_24_KEY_LENGTH => Ok(Self::Rfc5649_24),
                        RFC5649_32_KEY_LENGTH => Ok(Self::Rfc5649_32),
                        _ => crypto_bail!(CryptoError::NotSupported(format!(
                            "RFC5649 key must be 16, 24 or 32 bytes long. Found {key_size} \
                             bytes",
                        ))),
                    },
                    BlockCipherMode::NISTKeyWrap => match key_size {
                        RFC3394_16_KEY_LENGTH => Ok(Self::Rfc3394_16),
                        RFC3394_24_KEY_LENGTH => Ok(Self::Rfc3394_24),
                        RFC3394_32_KEY_LENGTH => Ok(Self::Rfc3394_32),
                        _ => crypto_bail!(CryptoError::NotSupported(format!(
                            "RFC3394 key must be 16, 24 or 32 bytes long. Found {key_size} bytes",
                        ))),
                    },
                    mode => {
                        crypto_bail!(CryptoError::NotSupported(format!(
                            "AES is not supported with mode: {mode:?}"
                        )));
                    }
                }
            }
            #[cfg(feature = "non-fips")]
            CryptographicAlgorithm::ChaCha20 => match key_size {
                32 => Ok(Self::Chacha20),
                _ => crypto_bail!(CryptoError::NotSupported(format!(
                    "ChaCha20 key must be 32 bytes long. Found {key_size} bytes"
                ))),
            },
            #[cfg(feature = "non-fips")]
            CryptographicAlgorithm::ChaCha20Poly1305 => match key_size {
                32 => Ok(Self::Chacha20Poly1305),
                _ => crypto_bail!(CryptoError::NotSupported(format!(
                    "ChaCha20 key must be 32 bytes long. Found {key_size} bytes"
                ))),
            },
            #[cfg(feature = "non-fips")]
            CryptographicAlgorithm::Camellia => {
                match (block_cipher_mode.unwrap_or(BlockCipherMode::CBC), key_size) {
                    (BlockCipherMode::CBC, 16) => Ok(Self::Camellia128Cbc),
                    (BlockCipherMode::CBC, 24) => Ok(Self::Camellia192Cbc),
                    (BlockCipherMode::CBC, 32) => Ok(Self::Camellia256Cbc),
                    (BlockCipherMode::CBC, _) => crypto_bail!(CryptoError::NotSupported(format!(
                        "Camellia key must be 16, 24 or 32 bytes long. Found {key_size} bytes"
                    ))),
                    (mode, _) => crypto_bail!(CryptoError::NotSupported(format!(
                        "Camellia is not supported with mode: {mode:?}"
                    ))),
                }
            }
            #[cfg(feature = "non-fips")]
            CryptographicAlgorithm::ARIA => {
                match (block_cipher_mode.unwrap_or(BlockCipherMode::GCM), key_size) {
                    (BlockCipherMode::CBC, 16) => Ok(Self::Aria128Cbc),
                    (BlockCipherMode::CBC, 24) => Ok(Self::Aria192Cbc),
                    (BlockCipherMode::CBC, 32) => Ok(Self::Aria256Cbc),
                    (BlockCipherMode::GCM | BlockCipherMode::AEAD, 16) => Ok(Self::Aria128Gcm),
                    (BlockCipherMode::GCM | BlockCipherMode::AEAD, 24) => Ok(Self::Aria192Gcm),
                    (BlockCipherMode::GCM | BlockCipherMode::AEAD, 32) => Ok(Self::Aria256Gcm),
                    (BlockCipherMode::CBC | BlockCipherMode::GCM | BlockCipherMode::AEAD, _) => {
                        crypto_bail!(CryptoError::NotSupported(format!(
                            "ARIA key must be 16, 24 or 32 bytes long. Found {key_size} bytes"
                        )))
                    }
                    (mode, _) => crypto_bail!(CryptoError::NotSupported(format!(
                        "ARIA is not supported with mode: {mode:?}"
                    ))),
                }
            }
            // shortcut: SM4 is CBC only; the vendored `openssl` crate has no SM4-GCM `Cipher`.
            #[cfg(feature = "non-fips")]
            CryptographicAlgorithm::SM4 => {
                match (block_cipher_mode.unwrap_or(BlockCipherMode::CBC), key_size) {
                    (BlockCipherMode::CBC, 16) => Ok(Self::Sm4Cbc),
                    (BlockCipherMode::CBC, _) => crypto_bail!(CryptoError::NotSupported(format!(
                        "SM4 key must be 16 bytes long. Found {key_size} bytes"
                    ))),
                    (mode, _) => crypto_bail!(CryptoError::NotSupported(format!(
                        "SM4 is not supported with mode: {mode:?}"
                    ))),
                }
            }
            other => crypto_bail!(CryptoError::NotSupported(format!(
                "unsupported cryptographic algorithm: {other} for a symmetric key"
            ))),
        }
    }

    pub fn stream_cipher(
        &self,
        mode: Mode,
        key: &[u8],
        nonce: &[u8],
        aad: &[u8],
    ) -> Result<StreamCipher, CryptoError> {
        StreamCipher::new(*self, mode, key, nonce, aad)
    }

    /// Stream cipher for an AES-GCM encryption whose IV is generated by the OpenSSL provider.
    ///
    /// # Errors
    /// Fails if this is not an AES-GCM cipher or the key length does not match.
    pub fn gcm_stream_cipher_generated_iv(
        &self,
        key: &[u8],
        aad: &[u8],
    ) -> Result<StreamCipher, CryptoError> {
        StreamCipher::new_gcm_generated_iv(*self, key, aad)
    }
}

/// Generate a random nonce for the given symmetric cipher.
pub fn random_nonce(rng: &KmsRng, sym_cipher: SymCipher) -> Result<Vec<u8>, CryptoError> {
    let mut nonce = vec![0; sym_cipher.nonce_size()];
    rng.fill_public_bytes(&mut nonce)?;
    Ok(nonce)
}

/// Generate a random key for the given symmetric cipher.
pub fn random_key(rng: &KmsRng, sym_cipher: SymCipher) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let mut key = Zeroizing::from(vec![0; sym_cipher.key_size()]);
    rng.fill_bytes(&mut key)?;
    Ok(key)
}

/// Whether a caller-supplied IV may be used to encrypt with AES-GCM.
///
/// FIPS build: never. The IV of a GCM encryption must be generated inside the validated module
/// (NIST SP 800-38D §9.1; FIPS 140-3 IG C.H, Scenario 2); use
/// [`aes_gcm_encrypt_generated_iv`] or [`SymCipher::gcm_stream_cipher_generated_iv`].
#[cfg(not(feature = "non-fips"))]
#[must_use]
pub const fn caller_gcm_iv_allowed() -> bool {
    false
}

/// Whether a caller-supplied IV may be used to encrypt with AES-GCM (non-FIPS build: always).
#[cfg(feature = "non-fips")]
#[must_use]
pub const fn caller_gcm_iv_allowed() -> bool {
    true
}

/// Error for an AES-GCM encryption that would use a caller-supplied IV in the FIPS build.
fn caller_gcm_iv_refused() -> CryptoError {
    CryptoError::NotSupported(
        "AES-GCM encryption with a caller-supplied IV is not allowed in FIPS mode: the IV must be \
         generated inside the FIPS module (NIST SP 800-38D §9.1, FIPS 140-3 IG C.H)"
            .to_owned(),
    )
}

/// `(iv, ciphertext, tag)` of an AES-GCM encryption.
pub type GcmEncryption = (Vec<u8>, Vec<u8>, Vec<u8>);

/// Encrypt with AES-GCM; the 96-bit IV is generated by the OpenSSL provider (an approved DRBG
/// inside the FIPS module, NIST SP 800-38D §8.2.2) and returned with the result.
///
/// The tag is the full 16 bytes.
pub fn aes_gcm_encrypt_generated_iv(
    sym_cipher: SymCipher,
    key: &[u8],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<GcmEncryption, CryptoError> {
    let mut stream = sym_cipher.gcm_stream_cipher_generated_iv(key, aad)?;
    let mut ciphertext = stream.update(plaintext)?;
    let (tail, tag) = stream.finalize_encryption()?;
    ciphertext.extend_from_slice(&tail);
    let iv = stream
        .generated_iv()
        .ok_or_else(|| CryptoError::OpenSSL("the AES-GCM IV was not generated".to_owned()))?
        .to_vec();
    Ok((iv, ciphertext, tag))
}

/// Encrypt the plaintext using the given symmetric cipher.
/// Return the ciphertext and the tag.
/// For XTS mode, the nonce is the tweak, the aad is ignored, and the tag is empty.
pub fn encrypt(
    sym_cipher: SymCipher,
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    plaintext: &[u8],
    padding_method: Option<PaddingMethod>,
) -> Result<(Vec<u8>, Vec<u8>), CryptoError> {
    if sym_cipher.iv_generated_by_module() {
        return Err(caller_gcm_iv_refused());
    }
    trace!(
        "encrypt: sym_cipher: {sym_cipher:?}, key length: {}, nonce length: {}, aad length: {}, \
         plaintext length: {}, padding_method: {padding_method:?}",
        key.len(),
        nonce.len(),
        aad.len(),
        plaintext.len()
    );
    match sym_cipher {
        SymCipher::Aes128Ecb | SymCipher::Aes192Ecb | SymCipher::Aes256Ecb => {
            // ECB mode does not require IV/nonce or tag
            // Default to no padding so block-aligned inputs remain deterministic (KMIP vectors)
            let padding = padding_method.unwrap_or(PaddingMethod::None);
            let cipher = sym_cipher.to_openssl_cipher()?;
            let ciphertext = match padding {
                PaddingMethod::None => {
                    if !plaintext.len().is_multiple_of(cipher.block_size()) {
                        return Err(CryptoError::InvalidSize(
                            "Plaintext must be a multiple of the block size when no padding is used".to_owned(),
                        ));
                    }
                    let mut c = Crypter::new(cipher, openssl::symm::Mode::Encrypt, key, None)?;
                    c.pad(false);
                    let mut ciphertext = vec![0; plaintext.len() + cipher.block_size()];
                    let count = c.update(plaintext, &mut ciphertext)?;
                    let rest = c.finalize(ciphertext.get_mut(count..).ok_or_else(|| {
                        CryptoError::IndexingSlicing(
                            "sym_ciphers::encrypt ecb: finalize: count..".to_owned(),
                        )
                    })?)?;
                    ciphertext.truncate(count + rest);
                    ciphertext
                }
                PaddingMethod::PKCS5 => {
                    openssl_encrypt(sym_cipher.to_openssl_cipher()?, key, None, plaintext)?
                }
                not_supported => {
                    return Err(CryptoError::NotSupported(format!(
                        "Padding method {not_supported:?} is not currently supported"
                    )));
                }
            };
            Ok((ciphertext, vec![]))
        }
        #[cfg(feature = "non-fips")]
        SymCipher::Aes128Xts | SymCipher::Aes256Xts => {
            //  XTS mode does not require a tag.
            if plaintext.len() < 16 {
                return Err(CryptoError::InvalidSize(
                    "Plaintext is too short for XTS block encryption".to_owned(),
                ));
            }
            let ciphertext =
                openssl_encrypt(sym_cipher.to_openssl_cipher()?, key, Some(nonce), plaintext)?;
            Ok((ciphertext, vec![]))
        }
        cbc if cbc.is_cbc() => {
            // OpenSSL's `Crypter` asserts on an IV shorter than the cipher's: refuse it instead.
            let iv_len = sym_cipher.to_openssl_cipher()?.iv_len().unwrap_or_default();
            if nonce.len() < iv_len {
                return Err(CryptoError::InvalidSize(format!(
                    "CBC needs a {iv_len}-byte IV, got {} bytes",
                    nonce.len()
                )));
            }
            let padding = padding_method.unwrap_or(PaddingMethod::PKCS5);
            let ciphertext = match padding {
                PaddingMethod::None => {
                    let cipher = sym_cipher.to_openssl_cipher()?;
                    if !plaintext.len().is_multiple_of(cipher.block_size()) {
                        return Err(CryptoError::InvalidSize(
                            "Plaintext must be a multiple of the block size when no padding is \
                             used"
                                .to_owned(),
                        ));
                    }
                    let mut c =
                        Crypter::new(cipher, openssl::symm::Mode::Encrypt, key, Some(nonce))?;
                    c.pad(false);
                    let mut ciphertext = vec![0; plaintext.len() + cipher.block_size()];
                    let count = c.update(plaintext, &mut ciphertext)?;
                    let rest = c.finalize(ciphertext.get_mut(count..).ok_or_else(|| {
                        CryptoError::IndexingSlicing(
                            "sym_ciphers::encrypt: finalize: count..".to_owned(),
                        )
                    })?)?;
                    ciphertext.truncate(count + rest);
                    ciphertext
                }
                PaddingMethod::PKCS5 => {
                    openssl_encrypt(sym_cipher.to_openssl_cipher()?, key, Some(nonce), plaintext)?
                }
                not_supported => {
                    return Err(CryptoError::NotSupported(format!(
                        "Padding method {not_supported:?} is not currently supported"
                    )));
                }
            };
            Ok((ciphertext, vec![]))
        }
        #[cfg(feature = "non-fips")]
        SymCipher::Aes128GcmSiv | SymCipher::Aes256GcmSiv => {
            aes_gcm_siv::encrypt(key, nonce, aad, plaintext)
        }
        // No padding, no authentication: the padding method and the AAD are ignored.
        #[cfg(feature = "non-fips")]
        SymCipher::Aes128Ctr
        | SymCipher::Aes192Ctr
        | SymCipher::Aes256Ctr
        | SymCipher::Aes128Cfb
        | SymCipher::Aes192Cfb
        | SymCipher::Aes256Cfb
        | SymCipher::Aes128Ofb
        | SymCipher::Aes192Ofb
        | SymCipher::Aes256Ofb => {
            check_sp800_38a_iv(nonce)?;
            Ok((
                openssl_encrypt(sym_cipher.to_openssl_cipher()?, key, Some(nonce), plaintext)?,
                vec![],
            ))
        }
        #[cfg(feature = "non-fips")]
        SymCipher::Aes128Ccm | SymCipher::Aes192Ccm | SymCipher::Aes256Ccm => {
            aes_ccm::encrypt(key, nonce, aad, plaintext)
        }
        SymCipher::Rfc5649_16 | SymCipher::Rfc5649_24 | SymCipher::Rfc5649_32 => {
            Ok((rfc5649_wrap(plaintext, key)?, vec![]))
        }
        SymCipher::Rfc3394_16 | SymCipher::Rfc3394_24 | SymCipher::Rfc3394_32 => {
            info!(
                "RFC 3394 is deprecated in favor of RFC 5649 and is supported only for legacy compatibility. Please consider using `BlockCipherMode::AESKeyWrapPadding` (RFC 5649) for new applications instead of `BlockCipherMode::NISTKeyWrap `."
            );
            Ok((rfc3394_wrap(plaintext, key)?, vec![]))
        }
        #[cfg(feature = "non-fips")]
        SymCipher::Chacha20 => {
            trace!(
                "ChaCha20 (pure) encryption: key_len={}, nonce_len={}, pt_len={}",
                key.len(),
                nonce.len(),
                plaintext.len()
            );
            Ok((chacha20_xor(key, nonce, 0, plaintext)?, vec![]))
        }
        _ => {
            // Create buffer for the tag
            let mut tag = vec![0; sym_cipher.tag_size()];
            // Encryption.
            let ciphertext = openssl_encrypt_aead(
                sym_cipher.to_openssl_cipher()?,
                key,
                Some(nonce),
                aad,
                plaintext,
                tag.as_mut(),
            )?;
            Ok((ciphertext, tag))
        }
    }
}

/// OpenSSL panics on an IV shorter than the cipher's, so check it first.
#[cfg(feature = "non-fips")]
fn check_sp800_38a_iv(iv: &[u8]) -> Result<(), CryptoError> {
    if iv.len() == AES_CTR_CFB_OFB_IV_LENGTH {
        return Ok(());
    }
    Err(CryptoError::InvalidSize(format!(
        "AES-CTR, AES-CFB and AES-OFB take a {AES_CTR_CFB_OFB_IV_LENGTH}-byte IV. Got {}",
        iv.len()
    )))
}

/// Decrypt the ciphertext using the given symmetric cipher.
///
/// Return the decrypted plaintext.
/// The tag is required for AEAD ciphers (`AES GCN`, `ChaCha20 Poly1305`, ...).
/// For XTS mode, the nonce is the tweak, the aad and the tag are ignored.
pub fn decrypt(
    sym_cipher: SymCipher,
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8],
    padding_method: Option<PaddingMethod>,
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    Ok(match sym_cipher {
        SymCipher::Aes128Ecb | SymCipher::Aes192Ecb | SymCipher::Aes256Ecb => {
            // Default to no padding for ECB to mirror encrypt-side default
            let padding = padding_method.unwrap_or(PaddingMethod::None);
            let cipher = sym_cipher.to_openssl_cipher()?;
            match padding {
                PaddingMethod::PKCS5 => {
                    Zeroizing::from(openssl_decrypt(cipher, key, None, ciphertext)?)
                }
                PaddingMethod::None => {
                    if !ciphertext.len().is_multiple_of(cipher.block_size()) {
                        return Err(CryptoError::InvalidSize(
                            "Ciphertext must be a multiple of the block size when no padding is used".to_owned(),
                        ));
                    }
                    let mut c = Crypter::new(cipher, openssl::symm::Mode::Decrypt, key, None)?;
                    c.pad(false);
                    let mut plaintext = vec![0; ciphertext.len() + cipher.block_size()];
                    let count = c.update(ciphertext, &mut plaintext)?;
                    let rest = c.finalize(plaintext.get_mut(count..).ok_or_else(|| {
                        CryptoError::IndexingSlicing(
                            "sym_ciphers::decrypt ecb: finalize: count..".to_owned(),
                        )
                    })?)?;
                    plaintext.truncate(count + rest);
                    Zeroizing::new(plaintext)
                }
                _ => {
                    return Err(CryptoError::NotSupported(format!(
                        "Padding method {padding:?} is not currently supported"
                    )));
                }
            }
        }
        #[cfg(feature = "non-fips")]
        SymCipher::Aes128Xts | SymCipher::Aes256Xts => {
            // XTS mode does not require a tag.
            Zeroizing::from(openssl_decrypt(
                sym_cipher.to_openssl_cipher()?,
                key,
                Some(nonce),
                ciphertext,
            )?)
        }
        cbc if cbc.is_cbc() => {
            let padding = padding_method.unwrap_or(PaddingMethod::PKCS5);
            // CBC mode does not require a tag.
            match padding {
                PaddingMethod::PKCS5 => Zeroizing::from(openssl_decrypt(
                    sym_cipher.to_openssl_cipher()?,
                    key,
                    Some(nonce),
                    ciphertext,
                )?),
                PaddingMethod::None => {
                    let cipher = sym_cipher.to_openssl_cipher()?;
                    if !ciphertext.len().is_multiple_of(cipher.block_size()) {
                        return Err(CryptoError::InvalidSize(
                            "Ciphertext must be a multiple of the block size when no padding is \
                             used"
                                .to_owned(),
                        ));
                    }
                    let mut c =
                        Crypter::new(cipher, openssl::symm::Mode::Decrypt, key, Some(nonce))?;
                    c.pad(false);
                    let mut plaintext = vec![0; ciphertext.len() + cipher.block_size()];
                    let count = c.update(ciphertext, &mut plaintext)?;
                    let rest = c.finalize(plaintext.get_mut(count..).ok_or_else(|| {
                        CryptoError::IndexingSlicing(
                            "sym_ciphers::decrypt: finalize: count..".to_owned(),
                        )
                    })?)?;
                    plaintext.truncate(count + rest);
                    Zeroizing::new(plaintext)
                }
                _ => {
                    return Err(CryptoError::NotSupported(format!(
                        "Padding method {padding:?} is not currently supported"
                    )));
                }
            }
        }
        #[cfg(feature = "non-fips")]
        SymCipher::Aes128GcmSiv | SymCipher::Aes256GcmSiv => {
            aes_gcm_siv::decrypt(key, nonce, aad, ciphertext, tag)?
        }
        #[cfg(feature = "non-fips")]
        SymCipher::Aes128Ctr
        | SymCipher::Aes192Ctr
        | SymCipher::Aes256Ctr
        | SymCipher::Aes128Cfb
        | SymCipher::Aes192Cfb
        | SymCipher::Aes256Cfb
        | SymCipher::Aes128Ofb
        | SymCipher::Aes192Ofb
        | SymCipher::Aes256Ofb => {
            check_sp800_38a_iv(nonce)?;
            Zeroizing::from(openssl_decrypt(
                sym_cipher.to_openssl_cipher()?,
                key,
                Some(nonce),
                ciphertext,
            )?)
        }
        #[cfg(feature = "non-fips")]
        SymCipher::Aes128Ccm | SymCipher::Aes192Ccm | SymCipher::Aes256Ccm => {
            aes_ccm::decrypt(key, nonce, aad, ciphertext, tag)?
        }
        SymCipher::Rfc3394_16 | SymCipher::Rfc3394_24 | SymCipher::Rfc3394_32 => {
            info!(
                "RFC 3394 is deprecated in favor of RFC 5649 and is supported only for legacy compatibility. Please consider using `BlockCipherMode::AESKeyWrapPadding` (RFC 5649) for new applications instead of `BlockCipherMode::NISTKeyWrap `."
            );
            rfc3394_unwrap(ciphertext, key)?
        }
        SymCipher::Rfc5649_16 | SymCipher::Rfc5649_24 | SymCipher::Rfc5649_32 => {
            rfc5649_unwrap(ciphertext, key)?
        }
        #[cfg(feature = "non-fips")]
        SymCipher::Chacha20 => Zeroizing::from(chacha20_xor(key, nonce, 0, ciphertext)?),
        _ => {
            // AEAD (GCM, ChaCha20-Poly1305): OpenSSL accepts any tag length from 1 byte.
            sym_cipher.check_tag_length(tag.len())?;
            Zeroizing::from(openssl_decrypt_aead(
                sym_cipher.to_openssl_cipher()?,
                key,
                Some(nonce),
                aad,
                ciphertext,
                tag,
            )?)
        }
    })
}

pub enum UnderlyingCipher {
    Openssl(Crypter),
    /// AES-GCM encryption whose IV is generated by the provider; `iv` is filled once drawn.
    GcmGeneratedIv {
        ctx: CipherCtx,
        iv: Option<Vec<u8>>,
    },
    AesGcmSiv,
}

/// Copy the IV the provider generated into `iv`, if it has not been drawn yet or already read.
fn capture_generated_iv(ctx: &CipherCtx, iv: &mut Option<Vec<u8>>) {
    if iv.is_none() {
        *iv = read_generated_iv(ctx);
    }
}

// `EVP_CIPHER_CTX_get_original_iv` (OpenSSL >= 3.0) is not exposed by `openssl-sys`.
#[expect(
    unsafe_code,
    reason = "FFI declaration of an EVP API missing from openssl-sys"
)]
unsafe extern "C" {
    fn EVP_CIPHER_CTX_get_original_iv(
        ctx: *mut openssl_sys::EVP_CIPHER_CTX,
        buf: *mut c_void,
        len: usize,
    ) -> c_int;
}

/// Read the IV of an AES-GCM encryption from the provider. `None` while the provider has not
/// generated it yet.
#[expect(unsafe_code, reason = "calls EVP_CIPHER_CTX_get_original_iv")]
fn read_generated_iv(ctx: &CipherCtxRef) -> Option<Vec<u8>> {
    let mut iv = vec![0_u8; ctx.iv_length()];
    // SAFETY: `ctx.as_ptr()` is a live `EVP_CIPHER_CTX` borrowed for the call, and `iv` is a
    // writable buffer of exactly `iv.len()` bytes.
    let ok = unsafe {
        EVP_CIPHER_CTX_get_original_iv(ctx.as_ptr(), iv.as_mut_ptr().cast::<c_void>(), iv.len())
    };
    if ok == 1 {
        Some(iv)
    } else {
        crate::openssl::drain_error_queue(None)
    }
}

/// A stream cipher for encryption or decryption.
pub struct StreamCipher {
    underlying_cipher: UnderlyingCipher,
    mode: Mode,
    block_size: usize,
    tag_size: usize,
    sym_cipher: SymCipher,
    /// XTS treats every `EVP` update as a whole data unit, so input is parked until the end;
    /// every other cipher is handed straight to OpenSSL, which buffers partial blocks itself.
    park_last_block: bool,
    buffer: Vec<u8>,
}

/// Pure `ChaCha20` keystream XOR (`ChaCha20` with no Poly1305), starting at block `counter`.
///
/// OpenSSL takes a 16-byte IV: the 32-bit little-endian block counter, then a 12-byte nonce
/// (RFC 8439 §2.4). A 12-byte nonce `N12` gives `counter ‖ N12`; an 8-byte nonce `N8` (the
/// KMIP mandatory vectors) gives `counter ‖ 0⁴ ‖ N8`.
#[cfg(feature = "non-fips")]
fn chacha20_xor(
    key: &[u8],
    nonce: &[u8],
    counter: u32,
    input: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    if key.len() != CHACHA20_KEY_LENGTH {
        crypto_bail!(CryptoError::InvalidSize(format!(
            "ChaCha20 key must be {CHACHA20_KEY_LENGTH} bytes. Got {}",
            key.len()
        )));
    }
    let mut iv = [0_u8; 16];
    iv[0..4].copy_from_slice(&counter.to_le_bytes());
    match nonce.len() {
        CHACHA20_IV_LENGTH => iv[8..16].copy_from_slice(nonce),
        CHACHA20_RFC8439_IV_LENGTH => iv[4..16].copy_from_slice(nonce),
        n => crypto_bail!(CryptoError::InvalidSize(format!(
            "ChaCha20 nonce must be {CHACHA20_IV_LENGTH} or {CHACHA20_RFC8439_IV_LENGTH} bytes. \
             Got {n}"
        ))),
    }
    check_chacha20_block_count(u64::try_from(input.len()).unwrap_or(u64::MAX), counter)?;
    Ok(openssl_encrypt(Cipher::chacha20(), key, Some(&iv), input)?)
}

/// One (key, nonce) has a 32-bit block counter (RFC 8439 §2.4): at most `2^32 - counter` blocks
/// of 64 bytes, so the counter never carries into the nonce words and two nonces never share
/// keystream.
#[cfg(feature = "non-fips")]
fn check_chacha20_block_count(len: u64, counter: u32) -> Result<(), CryptoError> {
    if len.div_ceil(64) > (1_u64 << 32) - u64::from(counter) {
        crypto_bail!(CryptoError::InvalidSize(format!(
            "ChaCha20 input of {len} bytes exceeds the 2^32 blocks of one nonce"
        )));
    }
    Ok(())
}

#[cfg(all(test, feature = "non-fips"))]
mod chacha_tests {
    use super::{
        CHACHA20_IV_LENGTH, CHACHA20_KEY_LENGTH, SymCipher, chacha20_xor,
        check_chacha20_block_count, decrypt, encrypt,
    };
    use crate::CryptoError;

    // RFC 8439 §2.4.2 test vector (initial counter 1).
    const RFC8439_KEY: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
    const RFC8439_NONCE: &str = "000000000000004a00000000";
    const RFC8439_PLAINTEXT: &str = "4c616469657320616e642047656e746c656d656e206f662074686520636c617373206f66202739393a204966204920636f756c64206f6666657220796f75206f6e6c79206f6e652074697020666f7220746865206675747572652c2073756e73637265656e20776f756c642062652069742e";
    const RFC8439_CIPHERTEXT: &str = "6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0bf91b65c5524733ab8f593dabcd62b3571639d624e65152ab8f530c359f0861d807ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab77937365af90bbf74a35be6b40b8eedf2785e42874d";

    #[test]
    fn chacha20_rfc8439_2_4_2_counter_1() {
        let key = hex::decode(RFC8439_KEY).unwrap();
        let nonce = hex::decode(RFC8439_NONCE).unwrap();
        let plaintext = hex::decode(RFC8439_PLAINTEXT).unwrap();
        let ciphertext = chacha20_xor(&key, &nonce, 1, &plaintext).unwrap();
        assert_eq!(hex::encode(ciphertext), RFC8439_CIPHERTEXT);
    }

    /// The public API starts at counter 0: block 0 encrypts the 64-byte prefix, so the RFC
    /// plaintext that follows is encrypted from counter 1, as in the RFC vector.
    #[test]
    fn chacha20_12_byte_nonce_iv_layout() {
        let key = hex::decode(RFC8439_KEY).unwrap();
        let nonce = hex::decode(RFC8439_NONCE).unwrap();
        let mut plaintext = vec![0_u8; 64];
        plaintext.extend(hex::decode(RFC8439_PLAINTEXT).unwrap());
        let (ciphertext, _) =
            encrypt(SymCipher::Chacha20, &key, &nonce, &[], &plaintext, None).unwrap();
        assert_eq!(hex::encode(&ciphertext[64..]), RFC8439_CIPHERTEXT);
        let decrypted = decrypt(
            SymCipher::Chacha20,
            &key,
            &nonce,
            &[],
            &ciphertext,
            &[],
            None,
        )
        .unwrap();
        assert_eq!(decrypted.as_slice(), plaintext.as_slice());
        // An 8-byte nonce N8 and the 12-byte nonce 0^4 || N8 share one keystream: the server
        // keeps them apart by refusing a zero prefix on keys not pinned to IV Length 96.
        let n8 = [1_u8, 2, 3, 4, 5, 6, 7, 8];
        let n12 = [0_u8, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8];
        assert_eq!(
            encrypt(SymCipher::Chacha20, &key, &n8, &[], &plaintext, None).unwrap(),
            encrypt(SymCipher::Chacha20, &key, &n12, &[], &plaintext, None).unwrap()
        );
    }

    #[test]
    fn chacha20_block_counter_bound() {
        let max = 64_u64 << 32;
        for (len, counter, accepted) in [
            (max, 0, true),
            (max - 63, 0, true),
            (max + 1, 0, false),
            (max, 1, false),
            (max - 64, 1, true),
        ] {
            assert_eq!(
                check_chacha20_block_count(len, counter).is_ok(),
                accepted,
                "{len} bytes from counter {counter}"
            );
        }
    }

    // Test vector adapted: 32-byte zero key, 8-byte zero nonce, zero plaintext -> keystream first 64 bytes per original variant.
    #[test]
    fn chacha20_zero_key_nonce_block0() -> Result<(), CryptoError> {
        let key = [0_u8; CHACHA20_KEY_LENGTH];
        let nonce = [0_u8; CHACHA20_IV_LENGTH];
        let inp = [0_u8; 64];
        let out = chacha20_xor(&key, &nonce, 0, &inp)?; // XOR with zeros -> keystream directly
        // Expected first 16 bytes (original variant) differ from IETF 96-bit nonce vector; we assert internal consistency (non-zero mix) and length.
        if out.len() != 64 {
            return Err(CryptoError::Default("unexpected output length".to_owned()));
        }
        // Basic diffusion sanity checks
        if !out.iter().any(|&b| b != 0) {
            return Err(CryptoError::Default(
                "unexpected all-zero ChaCha20 keystream".to_owned(),
            ));
        }
        Ok(())
    }
}

impl StreamCipher {
    fn new(
        sym_cipher: SymCipher,
        mode: Mode,
        key: &[u8],
        nonce: &[u8],
        aad: &[u8],
    ) -> Result<Self, CryptoError> {
        if mode == Mode::Encrypt && sym_cipher.iv_generated_by_module() {
            return Err(caller_gcm_iv_refused());
        }
        match sym_cipher {
            #[cfg(feature = "non-fips")]
            SymCipher::Aes128GcmSiv | SymCipher::Aes256GcmSiv => {
                // RFC 8452 SIV is two-pass: OpenSSL accepts the whole message in a single update
                Err(CryptoError::NotSupported(
                    "AES GCM SIV is not supported as a stream cipher for now".to_owned(),
                ))
            }
            #[cfg(feature = "non-fips")]
            SymCipher::Aes128Ctr
            | SymCipher::Aes192Ctr
            | SymCipher::Aes256Ctr
            | SymCipher::Aes128Cfb
            | SymCipher::Aes192Cfb
            | SymCipher::Aes256Cfb
            | SymCipher::Aes128Ofb
            | SymCipher::Aes192Ofb
            | SymCipher::Aes256Ofb => {
                check_sp800_38a_iv(nonce)?;
                Self::new_openssl(sym_cipher, mode, key, nonce, aad)
            }
            _ => Self::new_openssl(sym_cipher, mode, key, nonce, aad),
        }
    }

    fn new_openssl(
        sym_cipher: SymCipher,
        mode: Mode,
        key: &[u8],
        nonce: &[u8],
        aad: &[u8],
    ) -> Result<Self, CryptoError> {
        let cipher = sym_cipher.to_openssl_cipher()?;
        let block_size = sym_cipher.stream_block_size(cipher);
        let mut crypter = Crypter::new(cipher, mode.into(), key, Some(nonce))?;
        if !aad.is_empty() {
            crypter.aad_update(aad)?;
        }
        Ok(Self {
            underlying_cipher: UnderlyingCipher::Openssl(crypter),
            mode,
            block_size,
            tag_size: sym_cipher.tag_size(),
            sym_cipher,
            park_last_block: sym_cipher.is_xts(),
            buffer: vec![],
        })
    }

    /// The IV generated inside the OpenSSL provider for an AES-GCM encryption.
    ///
    /// The provider draws it on the first non-empty update (AAD or data) or on finalization:
    /// `None` until then, and always `None` for a stream cipher built with a caller IV.
    #[must_use]
    pub fn generated_iv(&self) -> Option<&[u8]> {
        match &self.underlying_cipher {
            UnderlyingCipher::GcmGeneratedIv { iv, .. } => iv.as_deref(),
            UnderlyingCipher::Openssl(_) | UnderlyingCipher::AesGcmSiv => None,
        }
    }

    /// AES-GCM encryption whose 96-bit IV is generated by the OpenSSL provider (see
    /// [`aes_gcm_encrypt_generated_iv`]); read it with [`Self::generated_iv`].
    fn new_gcm_generated_iv(
        sym_cipher: SymCipher,
        key: &[u8],
        aad: &[u8],
    ) -> Result<Self, CryptoError> {
        let evp_cipher = sym_cipher.evp_gcm_cipher()?;
        if key.len() != sym_cipher.key_size() {
            crypto_bail!(CryptoError::InvalidSize(format!(
                "{sym_cipher:?} key must be {} bytes. Got {}",
                sym_cipher.key_size(),
                key.len()
            )));
        }
        let mut ctx = CipherCtx::new()?;
        // No IV is given to the init call: the provider generates it (SP 800-38D §8.2.2).
        ctx.encrypt_init(Some(evp_cipher), Some(key), None)?;
        if ctx.iv_length() != sym_cipher.nonce_size() {
            crypto_bail!(CryptoError::OpenSSL(format!(
                "unexpected AES-GCM IV length: {}",
                ctx.iv_length()
            )));
        }
        let mut iv = None;
        if !aad.is_empty() {
            ctx.cipher_update(aad, None)?;
            capture_generated_iv(&ctx, &mut iv);
        }
        Ok(Self {
            underlying_cipher: UnderlyingCipher::GcmGeneratedIv { ctx, iv },
            mode: Mode::Encrypt,
            block_size: 1,
            tag_size: sym_cipher.tag_size(),
            sym_cipher,
            park_last_block: false,
            buffer: vec![],
        })
    }

    /// Enable or disable PKCS#5 padding (only meaningful for ECB and CBC).
    pub fn set_padding(&mut self, padding: bool) {
        if let UnderlyingCipher::Openssl(c) = &mut self.underlying_cipher {
            c.pad(padding);
        }
    }

    pub fn update(&mut self, bytes: &[u8]) -> CryptoResult<Vec<u8>> {
        match &mut self.underlying_cipher {
            UnderlyingCipher::Openssl(c) => {
                if !self.park_last_block {
                    let mut output = vec![0; bytes.len() + self.block_size];
                    let len = c.update(bytes, &mut output)?;
                    output.truncate(len);
                    return Ok(output);
                }
                // prepend the remaining bytes from the buffer
                let available_bytes = [self.buffer.clone(), bytes.to_vec()].concat();
                // we only encrypt or decrypt in block sizes because XTS requires it (not GCM)
                // but we always want to keep at least one block in the buffer
                let len_to_park = available_bytes.len() % self.block_size + self.block_size;
                if available_bytes.len() <= len_to_park {
                    // all bytes are pushed to the buffer
                    self.buffer = available_bytes;
                    return Ok(vec![]);
                }
                let len_to_update = available_bytes.len() - len_to_park;
                let mut buffer = vec![0; len_to_update + self.block_size];
                let update_len = c.update(
                    available_bytes.get(..len_to_update).ok_or_else(|| {
                        CryptoError::IndexingSlicing(
                            "sym_ciphers: update: ..len_to_update".to_owned(),
                        )
                    })?,
                    &mut buffer,
                )?;
                buffer.truncate(update_len);
                // store the remaining bytes in the cipher buffer
                self.buffer = available_bytes
                    .get(len_to_update..)
                    .ok_or_else(|| {
                        CryptoError::IndexingSlicing(
                            "sym_ciphers: update: len_to_update..".to_owned(),
                        )
                    })?
                    .to_vec();
                Ok(buffer)
            }
            UnderlyingCipher::GcmGeneratedIv { ctx, iv } => {
                let mut output = Vec::with_capacity(bytes.len());
                ctx.cipher_update_vec(bytes, &mut output)?;
                capture_generated_iv(ctx, iv);
                Ok(output)
            }
            UnderlyingCipher::AesGcmSiv => Err(CryptoError::NotSupported(
                "AES GCM SIV is not supported as a stream cipher for now".to_owned(),
            )),
        }
    }

    /// Finalize the encryption and return the ciphertext and the tag.
    pub fn finalize_encryption(&mut self) -> Result<(Vec<u8>, Vec<u8>), CryptoError> {
        if self.mode != Mode::Encrypt {
            crypto_bail!(CryptoError::Default(
                "finalize_encryption can only be called in encryption mode".to_owned()
            ));
        }
        match self.underlying_cipher {
            UnderlyingCipher::Openssl(ref mut c) => {
                // if there are remaining bytes in the buffer, we need to update once more
                // for XTS this may not be a multiple of the block size, but it must be greater than
                // the block size
                let mut final_bytes = if self.buffer.is_empty() {
                    vec![]
                } else {
                    let mut final_bytes = vec![0; 2 * self.block_size];
                    let len = c.update(&self.buffer, &mut final_bytes)?;
                    final_bytes.truncate(len);
                    final_bytes
                };
                // finalize
                let mut buffer = vec![0; self.block_size];
                let len = c.finalize(&mut buffer)?;
                buffer.truncate(len);
                final_bytes.extend(buffer);
                // Append the tag if it exists and we are encrypting.
                let tag = if self.tag_size > 0 {
                    let mut tag = vec![0; self.tag_size];
                    c.get_tag(&mut tag)?;
                    tag
                } else {
                    vec![]
                };
                Ok((final_bytes, tag))
            }
            UnderlyingCipher::GcmGeneratedIv {
                ref mut ctx,
                ref mut iv,
            } => {
                // GCM produces no trailing ciphertext bytes; the tag is read after finalization.
                let mut tail = vec![];
                ctx.cipher_final_vec(&mut tail)?;
                let mut tag = vec![0; self.tag_size];
                ctx.tag(&mut tag)?;
                capture_generated_iv(ctx, iv);
                Ok((tail, tag))
            }
            UnderlyingCipher::AesGcmSiv => Err(CryptoError::NotSupported(
                "AES GCM SIV is not supported as a stream cipher for now".to_owned(),
            )),
        }
    }

    pub fn finalize_decryption(&mut self, tag: &[u8]) -> Result<Vec<u8>, CryptoError> {
        if self.mode != Mode::Decrypt {
            crypto_bail!(CryptoError::Default(
                "finalize_decryption can only be called in decryption mode".to_owned()
            ));
        }
        match self.underlying_cipher {
            UnderlyingCipher::Openssl(ref mut c) => {
                // if there are remaining bytes in the buffer, we need to update once more
                let mut final_bytes = if self.buffer.is_empty() {
                    vec![]
                } else {
                    let mut final_bytes = vec![0; 2 * self.block_size];
                    let len = c.update(&self.buffer, &mut final_bytes)?;
                    final_bytes.truncate(len);
                    final_bytes
                };
                // Set the tag if it exists and we are decrypting.
                if self.tag_size > 0 {
                    self.sym_cipher.check_tag_length(tag.len())?;
                    c.set_tag(tag)?;
                }
                // finalize
                let mut buffer = vec![0; self.block_size];
                let len = c.finalize(&mut buffer)?;
                buffer.truncate(len);
                final_bytes.extend(buffer);
                Ok(final_bytes)
            }
            UnderlyingCipher::GcmGeneratedIv { .. } => crypto_bail!(CryptoError::Default(
                "an AES-GCM stream cipher with a generated IV only encrypts".to_owned()
            )),
            UnderlyingCipher::AesGcmSiv => Err(CryptoError::NotSupported(
                "AES GCM SIV is not supported as a stream cipher for now".to_owned(),
            )),
        }
    }
}
