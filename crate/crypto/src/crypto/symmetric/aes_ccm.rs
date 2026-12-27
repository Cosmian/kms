//! AES-CCM (NIST SP 800-38C) with a 96-bit nonce and a 128-bit tag.
//!
//! CCM encodes the tag length and the message length in its first block (B0), so OpenSSL must
//! receive the nonce length and the tag length (or, to decrypt, the tag) before the key, then
//! the total message length before any AAD. `openssl::symm::encrypt_aead` sets the tag length
//! after the key, hence the `CipherCtx` sequence below.

use cosmian_logger::trace;
use openssl::{cipher::CipherRef, cipher_ctx::CipherCtx};
use zeroize::Zeroizing;

use crate::{
    CryptoError,
    crypto::symmetric::symmetric_ciphers::{AES_CCM_NONCE_LENGTH, AES_CCM_TAG_LENGTH},
};

/// Largest CCM payload in bytes: a 12-byte nonce leaves a 3-byte length field
/// (q = 15 − 12, NIST SP 800-38C §A.1), so a message holds at most 2^24 − 1 bytes.
const AES_CCM_MAX_PAYLOAD_LENGTH: usize = (1 << 24) - 1;

fn evp_cipher(key: &[u8]) -> Result<&'static CipherRef, CryptoError> {
    match key.len() {
        16 => Ok(openssl::cipher::Cipher::aes_128_ccm()),
        24 => Ok(openssl::cipher::Cipher::aes_192_ccm()),
        32 => Ok(openssl::cipher::Cipher::aes_256_ccm()),
        len => Err(CryptoError::InvalidSize(format!(
            "AES-CCM key must be 16, 24 or 32 bytes. Got {len}"
        ))),
    }
}

/// Reject what `CipherCtx::*_init` would panic on (a short nonce) and what OpenSSL would only
/// refuse after allocating the output (an over-long payload).
fn check_nonce_and_length(nonce: &[u8], payload_len: usize) -> Result<(), CryptoError> {
    if nonce.len() != AES_CCM_NONCE_LENGTH {
        return Err(CryptoError::InvalidSize(format!(
            "AES-CCM nonce must be {AES_CCM_NONCE_LENGTH} bytes. Got {}",
            nonce.len()
        )));
    }
    check_ccm_payload_len(payload_len)
}

fn check_ccm_payload_len(len: usize) -> Result<(), CryptoError> {
    if len > AES_CCM_MAX_PAYLOAD_LENGTH {
        return Err(CryptoError::InvalidSize(format!(
            "AES-CCM with a {AES_CCM_NONCE_LENGTH}-byte nonce processes at most \
             {AES_CCM_MAX_PAYLOAD_LENGTH} bytes. Got {len}"
        )));
    }
    Ok(())
}

/// Encrypt with AES-CCM; returns the ciphertext and the 16-byte tag.
///
/// # Errors
/// Wrong key or nonce length, a payload above 2^24 − 1 bytes, or an OpenSSL failure.
pub(super) fn encrypt(
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), CryptoError> {
    let cipher = evp_cipher(key)?;
    check_nonce_and_length(nonce, plaintext.len())?;
    let mut ctx = CipherCtx::new()?;
    ctx.encrypt_init(Some(cipher), None, None)?;
    ctx.set_iv_length(AES_CCM_NONCE_LENGTH)?;
    ctx.set_tag_length(AES_CCM_TAG_LENGTH)?;
    ctx.encrypt_init(None, Some(key), Some(nonce))?;
    ctx.set_data_len(plaintext.len())?;
    if !aad.is_empty() {
        ctx.cipher_update(aad, None)?;
    }
    let mut ciphertext = Vec::with_capacity(plaintext.len());
    ctx.cipher_update_vec(plaintext, &mut ciphertext)?;
    ctx.cipher_final_vec(&mut ciphertext)?;
    let mut tag = vec![0_u8; AES_CCM_TAG_LENGTH];
    ctx.tag(&mut tag)?;
    Ok((ciphertext, tag))
}

/// Decrypt with AES-CCM and verify the 16-byte tag.
///
/// # Errors
/// Wrong key, nonce or tag length, a payload above 2^24 − 1 bytes, or a tag that does not
/// authenticate the ciphertext and the AAD.
pub(super) fn decrypt(
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let cipher = evp_cipher(key)?;
    check_nonce_and_length(nonce, ciphertext.len())?;
    if tag.len() != AES_CCM_TAG_LENGTH {
        return Err(CryptoError::InvalidTag(format!(
            "AES-CCM tag must be {AES_CCM_TAG_LENGTH} bytes. Got {}",
            tag.len()
        )));
    }
    let mut ctx = CipherCtx::new()?;
    ctx.decrypt_init(Some(cipher), None, None)?;
    ctx.set_iv_length(AES_CCM_NONCE_LENGTH)?;
    ctx.set_tag(tag)?;
    ctx.decrypt_init(None, Some(key), Some(nonce))?;
    ctx.set_data_len(ciphertext.len())?;
    if !aad.is_empty() {
        ctx.cipher_update(aad, None)?;
    }
    let mut plaintext = Zeroizing::new(Vec::with_capacity(ciphertext.len()));
    // CCM verifies the tag in this single update: a wrong tag fails here. The OpenSSL error stack
    // (provider source file and line) is only traced, never returned to the client.
    ctx.cipher_update_vec(ciphertext, &mut plaintext)
        .map_err(|e| {
            trace!("AES-CCM decrypt failed: {e}");
            CryptoError::InvalidTag("AES-CCM authentication failed".to_owned())
        })?;
    Ok(plaintext)
}

#[cfg(test)]
mod tests {
    use super::{AES_CCM_MAX_PAYLOAD_LENGTH, check_ccm_payload_len, decrypt, encrypt};
    use crate::CryptoError;

    #[test]
    fn payload_length_bound() {
        check_ccm_payload_len(0).unwrap();
        check_ccm_payload_len(AES_CCM_MAX_PAYLOAD_LENGTH).unwrap();
        for len in [AES_CCM_MAX_PAYLOAD_LENGTH + 1, usize::MAX] {
            assert!(matches!(
                check_ccm_payload_len(len),
                Err(CryptoError::InvalidSize(_))
            ));
        }
    }

    #[test]
    fn rejects_bad_sizes_and_tampering() {
        let key = [7_u8; 32];
        let nonce = [1_u8; 12];
        let (ct, tag) = encrypt(&key, &nonce, b"aad", b"some plaintext").unwrap();
        assert_eq!(
            *decrypt(&key, &nonce, b"aad", &ct, &tag).unwrap(),
            b"some plaintext"
        );
        let mut flipped = ct.clone();
        flipped[0] ^= 1;
        decrypt(&key, &nonce, b"aad", &flipped, &tag).unwrap_err();
        decrypt(&key, &nonce, b"other", &ct, &tag).unwrap_err();
        // An empty message still has its tag checked.
        let (empty_ct, mut empty_tag) = encrypt(&key, &nonce, b"aad", b"").unwrap();
        assert_eq!(empty_ct, b"");
        assert_eq!(
            *decrypt(&key, &nonce, b"aad", &empty_ct, &empty_tag).unwrap(),
            b""
        );
        empty_tag[0] ^= 1;
        assert!(matches!(
            decrypt(&key, &nonce, b"aad", &empty_ct, &empty_tag),
            Err(CryptoError::InvalidTag(_))
        ));
        for bad_nonce in [&nonce[..11], &[1_u8; 13][..]] {
            assert!(matches!(
                encrypt(&key, bad_nonce, b"", b"x"),
                Err(CryptoError::InvalidSize(_))
            ));
        }
        assert!(matches!(
            decrypt(&key, &nonce, b"aad", &ct, &tag[..12]),
            Err(CryptoError::InvalidTag(_))
        ));
        assert!(matches!(
            encrypt(&[0_u8; 33], &nonce, b"", b"x"),
            Err(CryptoError::InvalidSize(_))
        ));
    }
}
