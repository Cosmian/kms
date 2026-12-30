use cosmian_kmip::kmip_0::kmip_types::PaddingMethod;
use openssl::provider::Provider;

#[cfg(feature = "non-fips")]
use crate::crypto::symmetric::symmetric_ciphers::AES_128_GCM_SIV_MAC_LENGTH;
use crate::crypto::{
    KmsRng,
    symmetric::symmetric_ciphers::{
        AES_128_GCM_IV_LENGTH, AES_128_GCM_MAC_LENGTH, AES_256_GCM_IV_LENGTH,
        AES_256_GCM_MAC_LENGTH, Mode, SymCipher, aes_gcm_encrypt_generated_iv,
        caller_gcm_iv_allowed, decrypt, encrypt, random_key, random_nonce,
    },
};

/// The OpenSSL provider of the build, kept loaded while the returned handle lives.
#[cfg(not(feature = "non-fips"))]
fn provider() -> Result<Provider, crate::CryptoError> {
    Ok(Provider::load(None, "fips")?)
}

/// The OpenSSL provider of the build, kept loaded while the returned handle lives.
#[cfg(feature = "non-fips")]
fn provider() -> Result<Provider, crate::CryptoError> {
    Ok(Provider::load(None, "default")?)
}

#[test]
fn test_encrypt_decrypt_aes_gcm_128() {
    // Load FIPS provider module from OpenSSL.
    let _provider = provider().unwrap();

    let mut message = vec![0_u8; 42];
    KmsRng::new().fill_bytes(&mut message).unwrap();

    let key = random_key(&KmsRng::new(), SymCipher::Aes128Gcm).unwrap();

    let mut aad = vec![0_u8; 24];
    KmsRng::new().fill_bytes(&mut aad).unwrap();

    let (nonce, ciphertext, tag) =
        aes_gcm_encrypt_generated_iv(SymCipher::Aes128Gcm, &key, &aad, &message).unwrap();
    assert_eq!(nonce.len(), AES_128_GCM_IV_LENGTH);
    assert!(nonce.iter().any(|b| *b != 0));
    assert_eq!(ciphertext.len(), message.len());
    assert_eq!(tag.len(), AES_128_GCM_MAC_LENGTH);

    let decrypted_data = decrypt(
        SymCipher::Aes128Gcm,
        &key,
        &nonce,
        &aad,
        &ciphertext,
        &tag,
        None,
    )
    .unwrap();

    assert_eq!(decrypted_data.to_vec(), message);

    // every call draws a fresh IV
    let (nonce2, _, _) =
        aes_gcm_encrypt_generated_iv(SymCipher::Aes128Gcm, &key, &aad, &message).unwrap();
    assert_ne!(nonce, nonce2);
}

/// FIPS build: a caller-supplied IV can no longer encrypt with AES-GCM (SP 800-38D §9.1).
#[cfg(not(feature = "non-fips"))]
#[test]
fn test_fips_rejects_caller_gcm_iv() {
    Provider::load(None, "fips").unwrap();
    let key = random_key(&KmsRng::new(), SymCipher::Aes256Gcm).unwrap();
    let nonce = random_nonce(&KmsRng::new(), SymCipher::Aes256Gcm).unwrap();
    assert!(matches!(
        encrypt(SymCipher::Aes256Gcm, &key, &nonce, b"aad", b"message", None),
        Err(crate::CryptoError::NotSupported(_))
    ));
    assert!(matches!(
        SymCipher::Aes256Gcm.stream_cipher(Mode::Encrypt, &key, &nonce, b"aad"),
        Err(crate::CryptoError::NotSupported(_))
    ));
    // decryption (IG C.H Additional Comment 7) is unaffected
    SymCipher::Aes256Gcm
        .stream_cipher(Mode::Decrypt, &key, &nonce, b"aad")
        .unwrap();
}

/// Decrypt with the tag truncated to `len` bytes: `[single-part, streaming]` results.
fn decrypt_truncated(cipher: SymCipher, len: usize) -> [Result<Vec<u8>, crate::CryptoError>; 2] {
    let key = random_key(&KmsRng::new(), cipher).unwrap();
    let (nonce, ciphertext, mut tag) = if cipher.is_aes_gcm() {
        aes_gcm_encrypt_generated_iv(cipher, &key, b"aad", b"message").unwrap()
    } else {
        let nonce = random_nonce(&KmsRng::new(), cipher).unwrap();
        let (ciphertext, tag) = encrypt(cipher, &key, &nonce, b"aad", b"message", None).unwrap();
        (nonce, ciphertext, tag)
    };
    tag.truncate(len);
    let single = decrypt(cipher, &key, &nonce, b"aad", &ciphertext, &tag, None).map(|p| p.to_vec());
    let mut stream = cipher
        .stream_cipher(Mode::Decrypt, &key, &nonce, b"aad")
        .unwrap();
    let mut streamed = stream.update(&ciphertext).unwrap();
    let tail = stream.finalize_decryption(&tag).map(|t| {
        streamed.extend(t);
        streamed
    });
    [single, tail]
}

fn assert_short_tags_rejected(cipher: SymCipher) {
    for len in [1, 4, 8, 11] {
        for result in decrypt_truncated(cipher, len) {
            assert!(
                matches!(result, Err(crate::CryptoError::InvalidTag(_))),
                "{len}"
            );
        }
    }
}

#[test]
fn test_gcm_rejects_short_tags() {
    let _provider = provider().unwrap();
    assert_short_tags_rejected(SymCipher::Aes256Gcm);
    for len in 12..=16 {
        for result in decrypt_truncated(SymCipher::Aes128Gcm, len) {
            assert_eq!(result.unwrap(), b"message");
        }
    }
}

#[cfg(feature = "non-fips")]
#[test]
fn test_chacha20_poly1305_rejects_short_tags() {
    assert_short_tags_rejected(SymCipher::Chacha20Poly1305);
}

#[test]
fn test_encrypt_decrypt_aes_gcm_256() {
    // Load FIPS provider module from OpenSSL.
    let _provider = provider().unwrap();

    let mut message = vec![0_u8; 42];
    KmsRng::new().fill_bytes(&mut message).unwrap();

    let key = random_key(&KmsRng::new(), SymCipher::Aes256Gcm).unwrap();

    let mut aad = vec![0_u8; 24];
    KmsRng::new().fill_bytes(&mut aad).unwrap();

    let (nonce, ciphertext, tag) =
        aes_gcm_encrypt_generated_iv(SymCipher::Aes256Gcm, &key, &aad, &message).unwrap();
    assert_eq!(nonce.len(), AES_256_GCM_IV_LENGTH);
    assert_eq!(ciphertext.len(), message.len());
    assert_eq!(tag.len(), AES_256_GCM_MAC_LENGTH);

    let decrypted_data = decrypt(
        SymCipher::Aes256Gcm,
        &key,
        &nonce,
        &aad,
        &ciphertext,
        &tag,
        None,
    )
    .unwrap();

    assert_eq!(decrypted_data.to_vec(), message);
}

#[cfg(feature = "non-fips")]
#[test]
fn test_encrypt_decrypt_aes_xts_128() {
    // Load FIPS provider module from OpenSSL.
    let _provider = provider().unwrap();

    let mut message = vec![0_u8; 42];
    KmsRng::new().fill_bytes(&mut message).unwrap();

    let key = random_key(&KmsRng::new(), SymCipher::Aes128Xts).unwrap();

    let tweak = random_nonce(&KmsRng::new(), SymCipher::Aes128Xts).unwrap();

    let (ciphertext, tag) =
        encrypt(SymCipher::Aes128Xts, &key, &tweak, &[], &message, None).unwrap();
    assert_eq!(ciphertext.len(), message.len());
    assert_eq!(tag.len(), 0); // XTS has no tag

    let decrypted_data = decrypt(
        SymCipher::Aes128Xts,
        &key,
        &tweak,
        &[],
        &ciphertext,
        &tag,
        None,
    )
    .unwrap();

    assert_eq!(decrypted_data.to_vec(), message);
}

#[cfg(feature = "non-fips")]
#[test]
fn test_encrypt_decrypt_aes_xts_256() {
    // Load FIPS provider module from OpenSSL.
    let _provider = provider().unwrap();

    let mut message = vec![0_u8; 42];
    KmsRng::new().fill_bytes(&mut message).unwrap();

    let key = random_key(&KmsRng::new(), SymCipher::Aes256Xts).unwrap();

    let tweak = random_nonce(&KmsRng::new(), SymCipher::Aes256Xts).unwrap();

    let (ciphertext, tag) =
        encrypt(SymCipher::Aes256Xts, &key, &tweak, &[], &message, None).unwrap();
    assert_eq!(ciphertext.len(), message.len());
    assert_eq!(tag.len(), 0); // XTS has no tag

    let decrypted_data = decrypt(
        SymCipher::Aes256Xts,
        &key,
        &tweak,
        &[],
        &ciphertext,
        &tag,
        None,
    )
    .unwrap();

    assert_eq!(decrypted_data.to_vec(), message);
}

#[test]
fn test_encrypt_decrypt_aes_cbc_256_pkcs5_padding() {
    // Load FIPS provider module from OpenSSL.
    let _provider = provider().unwrap();

    let mut message = vec![0_u8; 42];
    KmsRng::new().fill_bytes(&mut message).unwrap();

    let cipher = SymCipher::Aes256Cbc;
    let key = random_key(&KmsRng::new(), cipher).unwrap();
    let iv = random_nonce(&KmsRng::new(), cipher).unwrap();

    // By default, when using None padding, PKCS5 padding is used
    let (ciphertext, tag) = encrypt(cipher, &key, &iv, &[], &message, None).unwrap();
    assert_eq!(tag.len(), 0); // CBC has no tag

    // Let us explicit PKCS5 padding method to decrypt
    let decrypted_data = decrypt(
        cipher,
        &key,
        &iv,
        &[],
        &ciphertext,
        &tag,
        Some(PaddingMethod::PKCS5),
    )
    .unwrap();

    assert_eq!(decrypted_data.to_vec(), message);
}

#[test]
fn test_encrypt_decrypt_aes_cbc_256_no_padding() {
    // Load FIPS provider module from OpenSSL.
    let _provider = provider().unwrap();

    let mut message = vec![0_u8; 32];
    KmsRng::new().fill_bytes(&mut message).unwrap();

    let cipher = SymCipher::Aes256Cbc;
    let key = random_key(&KmsRng::new(), cipher).unwrap();
    let iv = random_nonce(&KmsRng::new(), cipher).unwrap();
    let padding_method = Some(PaddingMethod::None);

    let (ciphertext, tag) = encrypt(cipher, &key, &iv, &[], &message, padding_method).unwrap();
    assert_eq!(tag.len(), 0); // CBC has no tag

    let decrypted_data = decrypt(
        SymCipher::Aes256Cbc,
        &key,
        &iv,
        &[],
        &ciphertext,
        &tag,
        padding_method,
    )
    .unwrap();

    assert_eq!(decrypted_data.to_vec(), message);
}

#[test]
fn test_encrypt_decrypt_aes_cbc_256_pkcs5_invalid_padding() {
    // Load FIPS provider module from OpenSSL.
    let _provider = provider().unwrap();

    let mut message = vec![0_u8; 32];
    KmsRng::new().fill_bytes(&mut message).unwrap();

    let cipher = SymCipher::Aes256Cbc;
    let key = random_key(&KmsRng::new(), cipher).unwrap();
    let iv = random_nonce(&KmsRng::new(), cipher).unwrap();

    for method in [
        PaddingMethod::OAEP,
        PaddingMethod::SSL3,
        PaddingMethod::Zeros,
        PaddingMethod::ANSI_X923,
        PaddingMethod::ISO10126,
        PaddingMethod::PKCS1v15,
        PaddingMethod::X931,
        PaddingMethod::PSS,
    ] {
        encrypt(cipher, &key, &iv, &[], &message, Some(method)).unwrap_err();
    }
}

#[cfg(feature = "non-fips")]
#[test]
fn test_encrypt_decrypt_chacha20_poly1305() {
    let mut message = vec![0_u8; 42];
    KmsRng::new().fill_bytes(&mut message).unwrap();

    let key = random_key(&KmsRng::new(), SymCipher::Chacha20Poly1305).unwrap();

    let nonce = random_nonce(&KmsRng::new(), SymCipher::Chacha20Poly1305).unwrap();

    let mut aad = vec![0_u8; 24];
    KmsRng::new().fill_bytes(&mut aad).unwrap();

    let (ciphertext, tag) = encrypt(
        SymCipher::Chacha20Poly1305,
        &key,
        &nonce,
        &aad,
        &message,
        None,
    )
    .unwrap();

    let decrypted_data = decrypt(
        SymCipher::Chacha20Poly1305,
        &key,
        &nonce,
        &aad,
        &ciphertext,
        &tag,
        None,
    )
    .unwrap();

    assert_eq!(decrypted_data.to_vec(), message);
}

#[cfg(feature = "non-fips")]
#[test]
fn test_encrypt_decrypt_aes_gcm_siv_128() {
    // Load default provider module from OpenSSL.
    let _provider = Provider::load(None, "default").unwrap();

    let mut message = vec![0_u8; 42];
    KmsRng::new().fill_bytes(&mut message).unwrap();

    let key = random_key(&KmsRng::new(), SymCipher::Aes128GcmSiv).unwrap();

    let nonce = random_nonce(&KmsRng::new(), SymCipher::Aes128GcmSiv).unwrap();

    let mut aad = vec![0_u8; 24];
    KmsRng::new().fill_bytes(&mut aad).unwrap();

    let (ciphertext, tag) =
        encrypt(SymCipher::Aes128GcmSiv, &key, &nonce, &aad, &message, None).unwrap();
    assert_eq!(ciphertext.len(), message.len());
    assert_eq!(tag.len(), AES_128_GCM_SIV_MAC_LENGTH);

    let decrypted_data = decrypt(
        SymCipher::Aes128GcmSiv,
        &key,
        &nonce,
        &aad,
        &ciphertext,
        &tag,
        None,
    )
    .unwrap();

    assert_eq!(decrypted_data.to_vec(), message);
}

#[cfg(feature = "non-fips")]
#[test]
fn test_encrypt_decrypt_aes_gcm_siv_256() {
    // Load default provider module from OpenSSL.
    let _provider = Provider::load(None, "default").unwrap();

    let mut message = vec![0_u8; 42];
    KmsRng::new().fill_bytes(&mut message).unwrap();

    let key = random_key(&KmsRng::new(), SymCipher::Aes256GcmSiv).unwrap();

    let nonce = random_nonce(&KmsRng::new(), SymCipher::Aes256GcmSiv).unwrap();

    let mut aad = vec![0_u8; 24];
    KmsRng::new().fill_bytes(&mut aad).unwrap();

    let (ciphertext, tag) =
        encrypt(SymCipher::Aes256GcmSiv, &key, &nonce, &aad, &message, None).unwrap();
    assert_eq!(ciphertext.len(), message.len());
    assert_eq!(tag.len(), AES_128_GCM_SIV_MAC_LENGTH);

    let decrypted_data = decrypt(
        SymCipher::Aes256GcmSiv,
        &key,
        &nonce,
        &aad,
        &ciphertext,
        &tag,
        None,
    )
    .unwrap();

    assert_eq!(decrypted_data.to_vec(), message);
}

#[test]
fn aes_gcm_streaming_test() {
    // Load FIPS provider module from OpenSSL.
    let _provider = provider().unwrap();

    let mut message1 = vec![0_u8; 42];
    KmsRng::new().fill_bytes(&mut message1).unwrap();
    let mut message2 = vec![0_u8; 29];
    KmsRng::new().fill_bytes(&mut message2).unwrap();
    let mut message3 = vec![0_u8; 17];
    KmsRng::new().fill_bytes(&mut message3).unwrap();

    let key = random_key(&KmsRng::new(), SymCipher::Aes256Gcm).unwrap();

    let mut aad = vec![0_u8; 24];
    KmsRng::new().fill_bytes(&mut aad).unwrap();

    // encrypt: the IV is drawn by the provider on the AAD update
    let mut encryption_cipher = SymCipher::Aes256Gcm
        .gcm_stream_cipher_generated_iv(&key, &aad)
        .unwrap();
    let mut result = Vec::<u8>::new();
    result.extend(encryption_cipher.update(&message1).unwrap());
    result.extend(encryption_cipher.update(&message2).unwrap());
    result.extend(encryption_cipher.update(&message3).unwrap());
    let (remainder, tag) = encryption_cipher.finalize_encryption().unwrap();
    result.extend(remainder);
    let nonce = encryption_cipher.generated_iv().unwrap().to_vec();
    assert_eq!(nonce.len(), AES_256_GCM_IV_LENGTH);
    assert_eq!(
        result.len(),
        message1.len() + message2.len() + message3.len()
    );
    assert_eq!(tag.len(), AES_256_GCM_MAC_LENGTH);
    // decrypt
    let mut decryption_cipher = SymCipher::Aes256Gcm
        .stream_cipher(Mode::Decrypt, &key, &nonce, &aad)
        .unwrap();
    let mut decrypted_data = decryption_cipher.update(&result).unwrap();
    decrypted_data.extend(decryption_cipher.finalize_decryption(&tag).unwrap());
    assert_eq!(
        decrypted_data.len(),
        message1.len() + message2.len() + message3.len()
    );
    assert_eq!(
        decrypted_data,
        [(&*message1), (&*message2), (&*message3)].concat()
    );
}

/// Without AAD the provider draws the IV on the first data update, not before.
#[test]
fn aes_gcm_streaming_iv_available_after_first_data() {
    let _provider = provider().unwrap();

    let key = random_key(&KmsRng::new(), SymCipher::Aes128Gcm).unwrap();
    let mut stream = SymCipher::Aes128Gcm
        .gcm_stream_cipher_generated_iv(&key, &[])
        .unwrap();
    assert_eq!(
        crate::openssl::assert_leaves_error_queue_empty(|| stream.update(&[])).unwrap(),
        Vec::<u8>::new()
    );
    assert!(stream.generated_iv().is_none());
    stream.update(b"first part").unwrap();
    assert_eq!(stream.generated_iv().unwrap().len(), AES_128_GCM_IV_LENGTH);
}

#[cfg(feature = "non-fips")]
#[test]
fn chacha_streaming_test() {
    let mut message1 = vec![0_u8; 42];
    KmsRng::new().fill_bytes(&mut message1).unwrap();
    let mut message2 = vec![0_u8; 29];
    KmsRng::new().fill_bytes(&mut message2).unwrap();
    let mut message3 = vec![0_u8; 17];
    KmsRng::new().fill_bytes(&mut message3).unwrap();

    let key = random_key(&KmsRng::new(), SymCipher::Chacha20Poly1305).unwrap();

    let nonce = random_nonce(&KmsRng::new(), SymCipher::Chacha20Poly1305).unwrap();

    let mut aad = vec![0_u8; 24];
    KmsRng::new().fill_bytes(&mut aad).unwrap();

    // encrypt
    let mut encryption_cipher = SymCipher::Chacha20Poly1305
        .stream_cipher(Mode::Encrypt, &key, &nonce, &aad)
        .unwrap();
    let mut result = Vec::<u8>::new();
    result.extend(encryption_cipher.update(&message1).unwrap());
    result.extend(encryption_cipher.update(&message2).unwrap());
    result.extend(encryption_cipher.update(&message3).unwrap());
    let (remainder, tag) = encryption_cipher.finalize_encryption().unwrap();
    result.extend(remainder);
    assert_eq!(
        result.len(),
        message1.len() + message2.len() + message3.len()
    );
    assert_eq!(tag.len(), AES_256_GCM_MAC_LENGTH);
    // decrypt
    let mut decryption_cipher = SymCipher::Chacha20Poly1305
        .stream_cipher(Mode::Decrypt, &key, &nonce, &aad)
        .unwrap();
    let mut decrypted_data = decryption_cipher.update(&result).unwrap();
    decrypted_data.extend(decryption_cipher.finalize_decryption(&tag).unwrap());
    assert_eq!(
        decrypted_data.len(),
        message1.len() + message2.len() + message3.len()
    );
    assert_eq!(
        decrypted_data,
        [(&*message1), (&*message2), (&*message3)].concat()
    );
}

#[cfg(feature = "non-fips")]
#[test]
fn aes_xts_streaming_test() {
    // Load FIPS provider module from OpenSSL.
    let _provider = provider().unwrap();

    let mut message1 = vec![0_u8; 42];
    KmsRng::new().fill_bytes(&mut message1).unwrap();
    let mut message2 = vec![0_u8; 27];
    KmsRng::new().fill_bytes(&mut message2).unwrap();
    let mut message3 = vec![0_u8; 17];
    KmsRng::new().fill_bytes(&mut message3).unwrap();

    let key = random_key(&KmsRng::new(), SymCipher::Aes256Xts).unwrap();

    let tweak = random_nonce(&KmsRng::new(), SymCipher::Aes256Xts).unwrap();

    // encrypt
    let mut encryption_cipher = SymCipher::Aes256Xts
        .stream_cipher(Mode::Encrypt, &key, &tweak, &[])
        .unwrap();
    let mut result = Vec::<u8>::new();
    result.extend(encryption_cipher.update(&message1).unwrap());
    result.extend(encryption_cipher.update(&message2).unwrap());
    result.extend(encryption_cipher.update(&message3).unwrap());
    let (remainder, tag) = encryption_cipher.finalize_encryption().unwrap();
    result.extend(remainder);
    assert_eq!(
        result.len(),
        message1.len() + message2.len() + message3.len()
    );
    assert_eq!(tag.len(), 0); // XTS has no tag
    // decrypt
    let mut decryption_cipher = SymCipher::Aes256Xts
        .stream_cipher(Mode::Decrypt, &key, &tweak, &[])
        .unwrap();
    let mut decrypted_data = decryption_cipher.update(&result).unwrap();
    decrypted_data.extend(decryption_cipher.finalize_decryption(&tag).unwrap());
    assert_eq!(
        decrypted_data.len(),
        message1.len() + message2.len() + message3.len()
    );
    assert_eq!(
        decrypted_data,
        [(&*message1), (&*message2), (&*message3)].concat()
    );
}

#[expect(
    clippy::panic_in_result_fn,
    reason = "tests: a failed assertion is the failure signal"
)]
mod mutation_regressions {
    use cosmian_kmip::{
        kmip_0::kmip_types::BlockCipherMode, kmip_2_1::kmip_types::CryptographicAlgorithm,
    };

    use super::*;
    use crate::CryptoError;

    #[test]
    fn aes_mode_and_key_size_selection() -> Result<(), CryptoError> {
        let cases: &[(BlockCipherMode, &[SymCipher])] = &[
            (
                BlockCipherMode::ECB,
                &[
                    SymCipher::Aes128Ecb,
                    SymCipher::Aes192Ecb,
                    SymCipher::Aes256Ecb,
                ],
            ),
            (
                BlockCipherMode::CBC,
                &[
                    SymCipher::Aes128Cbc,
                    SymCipher::Aes192Cbc,
                    SymCipher::Aes256Cbc,
                ],
            ),
            (
                BlockCipherMode::GCM,
                &[
                    SymCipher::Aes128Gcm,
                    SymCipher::Aes192Gcm,
                    SymCipher::Aes256Gcm,
                ],
            ),
            #[cfg(feature = "non-fips")]
            (
                BlockCipherMode::XTS,
                &[SymCipher::Aes128Xts, SymCipher::Aes256Xts],
            ),
            (
                BlockCipherMode::AESKeyWrapPadding,
                &[
                    SymCipher::Rfc5649_16,
                    SymCipher::Rfc5649_24,
                    SymCipher::Rfc5649_32,
                ],
            ),
            (
                BlockCipherMode::NISTKeyWrap,
                &[
                    SymCipher::Rfc3394_16,
                    SymCipher::Rfc3394_24,
                    SymCipher::Rfc3394_32,
                ],
            ),
        ];
        for &(mode, ciphers) in cases {
            for &expected in ciphers {
                let actual = SymCipher::from_algorithm_and_key_size(
                    CryptographicAlgorithm::AES,
                    Some(mode),
                    expected.key_size(),
                )?;
                assert_eq!(
                    std::mem::discriminant(&actual),
                    std::mem::discriminant(&expected)
                );
                assert_eq!(
                    actual.allows_variable_nonce(),
                    matches!(mode, BlockCipherMode::GCM) && caller_gcm_iv_allowed()
                );
            }
        }
        Ok(())
    }

    #[test]
    fn ecb_padding_and_block_alignment() -> Result<(), CryptoError> {
        let _provider = provider()?;
        for cipher in [
            SymCipher::Aes128Ecb,
            SymCipher::Aes192Ecb,
            SymCipher::Aes256Ecb,
        ] {
            let key = random_key(&KmsRng::new(), cipher)?;
            let cases: [(Option<PaddingMethod>, &[u8]); 3] = [
                (None, &[0x41; 32]),
                (Some(PaddingMethod::None), &[0x41; 32]),
                (Some(PaddingMethod::PKCS5), &[0x41; 17]),
            ];
            for (padding, plaintext) in cases {
                let (ciphertext, tag) = encrypt(cipher, &key, &[], &[], plaintext, padding)?;
                assert_eq!(ciphertext.len(), 32);
                assert_eq!(tag, Vec::<u8>::new());
                assert_eq!(
                    decrypt(cipher, &key, &[], &[], &ciphertext, &tag, padding)?.as_slice(),
                    plaintext
                );
            }
            assert!(matches!(
                encrypt(cipher, &key, &[], &[], &[0x41; 17], Some(PaddingMethod::None)),
                Err(CryptoError::InvalidSize(message))
                    if message == "Plaintext must be a multiple of the block size when no padding is used"
            ));
            assert!(matches!(
                decrypt(cipher, &key, &[], &[], &[0x41; 17], &[], Some(PaddingMethod::None)),
                Err(CryptoError::InvalidSize(message))
                    if message == "Ciphertext must be a multiple of the block size when no padding is used"
            ));
        }
        Ok(())
    }

    #[cfg(feature = "non-fips")]
    #[test]
    fn xts_accepts_one_block_and_rejects_short_plaintext() -> Result<(), CryptoError> {
        let _provider = provider()?;
        for cipher in [SymCipher::Aes128Xts, SymCipher::Aes256Xts] {
            let key = random_key(&KmsRng::new(), cipher)?;
            let nonce = random_nonce(&KmsRng::new(), cipher)?;
            let plaintext = [0x41; 16];
            let (ciphertext, tag) = encrypt(cipher, &key, &nonce, &[], &plaintext, None)?;
            assert_eq!(ciphertext.len(), plaintext.len());
            assert_eq!(tag, Vec::<u8>::new());
            assert_eq!(
                decrypt(cipher, &key, &nonce, &[], &ciphertext, &tag, None)?.as_slice(),
                plaintext
            );
            assert!(matches!(
                encrypt(cipher, &key, &nonce, &[], &[0x41; 15], None),
                Err(CryptoError::InvalidSize(message))
                    if message == "Plaintext is too short for XTS block encryption"
            ));
        }
        Ok(())
    }

    /// AES-XTS only protects storage devices (SP 800-38E): a FIPS build has no XTS cipher.
    #[cfg(not(feature = "non-fips"))]
    #[test]
    fn xts_is_not_available_in_fips() {
        for key_size in [32, 64] {
            SymCipher::from_algorithm_and_key_size(
                CryptographicAlgorithm::AES,
                Some(BlockCipherMode::XTS),
                key_size,
            )
            .unwrap_err();
        }
    }

    #[test]
    fn cbc_streaming_has_no_authentication_tag() -> Result<(), CryptoError> {
        let _provider = provider()?;
        let cipher = SymCipher::Aes256Cbc;
        let key = random_key(&KmsRng::new(), cipher)?;
        let nonce = random_nonce(&KmsRng::new(), cipher)?;
        let plaintext = [0x41; 33];
        let mut encryption = cipher.stream_cipher(Mode::Encrypt, &key, &nonce, &[])?;
        let mut ciphertext = encryption.update(&plaintext)?;
        let (remainder, tag) = encryption.finalize_encryption()?;
        ciphertext.extend(remainder);
        assert_eq!(tag, Vec::<u8>::new());
        assert_eq!(ciphertext.len(), 48);
        let mut decryption = cipher.stream_cipher(Mode::Decrypt, &key, &nonce, &[])?;
        let mut decrypted = decryption.update(&ciphertext)?;
        decrypted.extend(decryption.finalize_decryption(&tag)?);
        assert_eq!(decrypted, plaintext);
        Ok(())
    }

    #[cfg(feature = "non-fips")]
    #[test]
    fn streaming_update_parks_only_the_tail() -> Result<(), CryptoError> {
        let _provider = provider()?;
        let cipher = SymCipher::Aes128Xts;
        let key = random_key(&KmsRng::new(), cipher)?;
        let nonce = random_nonce(&KmsRng::new(), cipher)?;
        let mut encryption = cipher.stream_cipher(Mode::Encrypt, &key, &nonce, &[])?;
        // 4 blocks in: one block stays parked, 3 are encrypted and returned immediately
        assert_eq!(encryption.update(&[0x41; 64])?.len(), 48);
        // 20 bytes in: 16 (parked) + 20 = 36, tail = 36 % 16 + 16 = 20, so 16 bytes come out
        assert_eq!(encryption.update(&[0x42; 20])?.len(), 16);
        Ok(())
    }

    #[test]
    fn key_wrap_rejects_invalid_lengths_before_openssl() -> Result<(), CryptoError> {
        use crate::crypto::symmetric::{
            rfc3394::{rfc3394_unwrap, rfc3394_wrap},
            rfc5649::rfc5649_unwrap,
        };

        let _provider = provider()?;
        let key = random_key(&KmsRng::new(), SymCipher::Rfc3394_16)?;
        for size in [0, 8, 15, 17, 23] {
            assert!(matches!(
                rfc3394_wrap(&vec![0x41; size], &key),
                Err(CryptoError::InvalidSize(message))
                    if message == "The plaintext size should be >= 16 and a multiple of 8"
            ));
        }
        for size in [0, 8, 16, 23, 25] {
            assert!(matches!(
                rfc3394_unwrap(&vec![0x41; size], &key),
                Err(CryptoError::InvalidSize(message))
                    if message == "The ciphertext size should be >= 24 and a multiple of 8"
            ));
        }
        for size in [0, 8, 15, 17] {
            assert!(matches!(
                rfc5649_unwrap(&vec![0x41; size], &key),
                Err(CryptoError::InvalidSize(message))
                    if message == "The ciphertext size should be >= 16 and a multiple of 8"
            ));
        }
        Ok(())
    }

    #[cfg(feature = "non-fips")]
    #[test]
    fn non_fips_mode_and_key_size_selection() -> Result<(), CryptoError> {
        const AES: CryptographicAlgorithm = CryptographicAlgorithm::AES;
        for (algorithm, mode, expected) in [
            (
                CryptographicAlgorithm::AES,
                Some(BlockCipherMode::GCMSIV),
                SymCipher::Aes128GcmSiv,
            ),
            (
                CryptographicAlgorithm::AES,
                Some(BlockCipherMode::GCMSIV),
                SymCipher::Aes256GcmSiv,
            ),
            (CryptographicAlgorithm::ChaCha20, None, SymCipher::Chacha20),
            (
                CryptographicAlgorithm::ChaCha20Poly1305,
                None,
                SymCipher::Chacha20Poly1305,
            ),
            (AES, Some(BlockCipherMode::CTR), SymCipher::Aes128Ctr),
            (AES, Some(BlockCipherMode::CTR), SymCipher::Aes192Ctr),
            (AES, Some(BlockCipherMode::CTR), SymCipher::Aes256Ctr),
            (AES, Some(BlockCipherMode::CFB), SymCipher::Aes128Cfb),
            (AES, Some(BlockCipherMode::CFB), SymCipher::Aes192Cfb),
            (AES, Some(BlockCipherMode::CFB), SymCipher::Aes256Cfb),
            (AES, Some(BlockCipherMode::OFB), SymCipher::Aes128Ofb),
            (AES, Some(BlockCipherMode::OFB), SymCipher::Aes192Ofb),
            (AES, Some(BlockCipherMode::OFB), SymCipher::Aes256Ofb),
            (AES, Some(BlockCipherMode::CCM), SymCipher::Aes128Ccm),
            (AES, Some(BlockCipherMode::CCM), SymCipher::Aes192Ccm),
            (AES, Some(BlockCipherMode::CCM), SymCipher::Aes256Ccm),
        ] {
            let actual =
                SymCipher::from_algorithm_and_key_size(algorithm, mode, expected.key_size())?;
            assert_eq!(
                std::mem::discriminant(&actual),
                std::mem::discriminant(&expected)
            );
            assert!(!actual.allows_variable_nonce());
        }
        for mode in [
            BlockCipherMode::CTR,
            BlockCipherMode::CFB,
            BlockCipherMode::OFB,
            BlockCipherMode::CCM,
        ] {
            for key_size in [0, 15, 33, 64] {
                assert!(matches!(
                    SymCipher::from_algorithm_and_key_size(AES, Some(mode), key_size),
                    Err(CryptoError::NotSupported(_))
                ));
            }
        }
        Ok(())
    }

    #[cfg(feature = "non-fips")]
    #[test]
    fn chacha20_roundtrip_and_input_sizes() -> Result<(), CryptoError> {
        let _provider = provider()?;
        let cipher = SymCipher::Chacha20;
        let key = random_key(&KmsRng::new(), cipher)?;
        let nonce = random_nonce(&KmsRng::new(), cipher)?;
        let plaintext = [0x41; 65];
        let (ciphertext, tag) = encrypt(cipher, &key, &nonce, &[], &plaintext, None)?;
        assert_eq!(ciphertext.len(), plaintext.len());
        assert_ne!(ciphertext, plaintext);
        assert_eq!(tag, Vec::<u8>::new());
        assert_eq!(
            decrypt(cipher, &key, &nonce, &[], &ciphertext, &tag, None)?.as_slice(),
            plaintext
        );
        for (bad_key, bad_nonce, expected) in [
            (
                [0; 31].as_slice(),
                nonce.as_slice(),
                "ChaCha20 key must be 32 bytes. Got 31",
            ),
            (
                key.as_slice(),
                [0; 7].as_slice(),
                "ChaCha20 nonce must be 8 or 12 bytes. Got 7",
            ),
        ] {
            assert!(matches!(
                encrypt(cipher, bad_key, bad_nonce, &[], &plaintext, None),
                Err(CryptoError::InvalidSize(message)) if message == expected
            ));
            assert!(matches!(
                decrypt(cipher, bad_key, bad_nonce, &[], &ciphertext, &tag, None),
                Err(CryptoError::InvalidSize(message)) if message == expected
            ));
        }
        Ok(())
    }
}

mod properties {
    use proptest::{collection::vec, prelude::*};

    use super::{SymCipher, aes_gcm_encrypt_generated_iv, decrypt};
    use crate::crypto::symmetric::{
        rfc3394::{rfc3394_unwrap, rfc3394_wrap},
        rfc5649::{rfc5649_unwrap, rfc5649_wrap},
    };

    #[cfg(not(feature = "non-fips"))]
    fn load_fips_provider() {
        openssl::provider::Provider::load(None, "fips").unwrap();
    }

    #[cfg(feature = "non-fips")]
    const fn load_fips_provider() {}

    fn kek() -> impl Strategy<Value = Vec<u8>> {
        prop_oneof![Just(16_usize), Just(24), Just(32)].prop_flat_map(|n| vec(any::<u8>(), n))
    }

    fn gcm() -> impl Strategy<Value = (SymCipher, Vec<u8>)> {
        prop_oneof![Just(SymCipher::Aes128Gcm), Just(SymCipher::Aes256Gcm)]
            .prop_flat_map(|c| (Just(c), vec(any::<u8>(), c.key_size())))
    }

    proptest! {
        #[test]
        fn rfc5649_roundtrip(kek in kek(), pt in vec(any::<u8>(), 1..=512)) {
            load_fips_provider();
            let wrapped = rfc5649_wrap(&pt, &kek).unwrap();
            prop_assert_eq!(rfc5649_unwrap(&wrapped, &kek).unwrap().to_vec(), pt);
        }

        #[test]
        fn rfc5649_rejects_tampering(
            kek in kek(), pt in vec(any::<u8>(), 1..=512),
            idx in any::<prop::sample::Index>(), mask in 1_u8..,
        ) {
            load_fips_provider();
            let mut wrapped = rfc5649_wrap(&pt, &kek).unwrap();
            let i = idx.index(wrapped.len());
            if let Some(b) = wrapped.get_mut(i) {
                *b ^= mask;
            }
            prop_assert!(rfc5649_unwrap(&wrapped, &kek).is_err());
        }

        #[test]
        fn rfc3394_roundtrip(kek in kek(), blocks in vec(any::<[u8; 8]>(), 2..=64)) {
            load_fips_provider();
            let pt = blocks.concat();
            let wrapped = rfc3394_wrap(&pt, &kek).unwrap();
            prop_assert_eq!(rfc3394_unwrap(&wrapped, &kek).unwrap().to_vec(), pt);
        }

        #[test]
        fn rfc3394_rejects_tampering(
            kek in kek(), blocks in vec(any::<[u8; 8]>(), 2..=64),
            idx in any::<prop::sample::Index>(), mask in 1_u8..,
        ) {
            load_fips_provider();
            let mut wrapped = rfc3394_wrap(&blocks.concat(), &kek).unwrap();
            let i = idx.index(wrapped.len());
            if let Some(b) = wrapped.get_mut(i) {
                *b ^= mask;
            }
            prop_assert!(rfc3394_unwrap(&wrapped, &kek).is_err());
        }

        #[test]
        fn aes_gcm_roundtrip(
            (cipher, key) in gcm(),
            aad in vec(any::<u8>(), 0..=64), pt in vec(any::<u8>(), 0..=1024),
        ) {
            load_fips_provider();
            let (nonce, ct, tag) = aes_gcm_encrypt_generated_iv(cipher, &key, &aad, &pt).unwrap();
            prop_assert_eq!(ct.len(), pt.len());
            let dec = decrypt(cipher, &key, &nonce, &aad, &ct, &tag, None).unwrap();
            prop_assert_eq!(dec.to_vec(), pt);
        }

        #[test]
        fn aes_gcm_rejects_tampering(
            (cipher, key) in gcm(),
            aad in vec(any::<u8>(), 0..=64), pt in vec(any::<u8>(), 0..=1024),
            idx in any::<prop::sample::Index>(), mask in 1_u8..,
        ) {
            load_fips_provider();
            let (nonce, ct, tag) = aes_gcm_encrypt_generated_iv(cipher, &key, &aad, &pt).unwrap();
            let mut sealed = [ct.as_slice(), tag.as_slice()].concat();
            let i = idx.index(sealed.len());
            if let Some(b) = sealed.get_mut(i) {
                *b ^= mask;
            }
            let (ct2, tag2) = sealed.split_at(ct.len());
            prop_assert!(decrypt(cipher, &key, &nonce, &aad, ct2, tag2, None).is_err());
        }
    }
}

fn gcm_cipher(key: &[u8]) -> SymCipher {
    match key.len() {
        16 => SymCipher::Aes128Gcm,
        24 => SymCipher::Aes192Gcm,
        32 => SymCipher::Aes256Gcm,
        len => panic!("no AES-GCM cipher for a {len}-byte key"),
    }
}

/// `decrypt` against the official vectors, then the provider-generated IV against that
/// validated `decrypt` for every key size.
#[test]
fn test_aes_gcm_official_vectors_decrypt() {
    let _provider = provider().unwrap();

    for v in crate::kat_vectors::aes_gcm_vectors().unwrap() {
        let cipher = gcm_cipher(&v.key);
        let decrypted = decrypt(cipher, &v.key, &v.iv, &v.aad, &v.ct, &v.tag, None);
        if v.valid {
            assert_eq!(decrypted.unwrap().to_vec(), v.pt, "{} ({})", v.id, v.source);
            let (iv, ct, tag) =
                aes_gcm_encrypt_generated_iv(cipher, &v.key, &v.aad, &v.pt).unwrap();
            assert_eq!(iv.len(), 12, "{}", v.id);
            assert_eq!(ct.len(), v.pt.len(), "{}", v.id);
            let back = decrypt(cipher, &v.key, &iv, &v.aad, &ct, &tag, None).unwrap();
            assert_eq!(back.to_vec(), v.pt, "{} generated IV", v.id);
        } else {
            decrypted.unwrap_err();
        }
    }
}

/// `encrypt` with a caller IV against the official vectors (a FIPS build refuses a caller IV).
#[cfg(feature = "non-fips")]
#[test]
fn test_aes_gcm_official_vectors_encrypt() {
    for v in crate::kat_vectors::aes_gcm_vectors()
        .unwrap()
        .iter()
        .filter(|v| v.valid)
    {
        let (ct, tag) = encrypt(gcm_cipher(&v.key), &v.key, &v.iv, &v.aad, &v.pt, None).unwrap();
        assert_eq!(
            (ct, tag),
            (v.ct.clone(), v.tag.clone()),
            "{} ({})",
            v.id,
            v.source
        );
    }
}

fn ecb_cipher(key: &[u8]) -> SymCipher {
    match key.len() {
        16 => SymCipher::Aes128Ecb,
        24 => SymCipher::Aes192Ecb,
        32 => SymCipher::Aes256Ecb,
        len => panic!("no AES-ECB cipher for a {len}-byte key"),
    }
}

fn cbc_cipher(key: &[u8]) -> SymCipher {
    match key.len() {
        16 => SymCipher::Aes128Cbc,
        24 => SymCipher::Aes192Cbc,
        32 => SymCipher::Aes256Cbc,
        len => panic!("no AES-CBC cipher for a {len}-byte key"),
    }
}

/// Unpadded encrypt and decrypt must both reproduce the vector.
fn check_unpadded_cipher_vectors(
    vectors: &[crate::kat_vectors::CipherVector],
    cipher_for: fn(&[u8]) -> SymCipher,
) {
    for v in vectors {
        let cipher = cipher_for(&v.key);
        let encrypted =
            encrypt(cipher, &v.key, &v.iv, &[], &v.pt, Some(PaddingMethod::None)).unwrap();
        assert_eq!(encrypted, (v.ct.clone(), vec![]), "{} ({})", v.id, v.source);
        let decrypted = decrypt(
            cipher,
            &v.key,
            &v.iv,
            &[],
            &v.ct,
            &[],
            Some(PaddingMethod::None),
        )
        .unwrap();
        assert_eq!(decrypted.to_vec(), v.pt, "{} ({})", v.id, v.source);
    }
}

#[test]
fn test_aes_ecb_official_vectors() {
    let _provider = provider().unwrap();

    check_unpadded_cipher_vectors(&crate::kat_vectors::aes_ecb_vectors().unwrap(), ecb_cipher);
}

#[test]
fn test_aes_cbc_official_vectors() {
    let _provider = provider().unwrap();

    check_unpadded_cipher_vectors(&crate::kat_vectors::aes_cbc_vectors().unwrap(), cbc_cipher);
}

#[test]
fn test_aes_cbc_pkcs5_official_vectors() {
    let _provider = provider().unwrap();

    for v in crate::kat_vectors::aes_cbc_pkcs5_vectors().unwrap() {
        let cipher = cbc_cipher(&v.key);
        let decrypted = decrypt(
            cipher,
            &v.key,
            &v.iv,
            &[],
            &v.ct,
            &[],
            Some(PaddingMethod::PKCS5),
        );
        if v.valid {
            assert_eq!(decrypted.unwrap().to_vec(), v.pt, "{} ({})", v.id, v.source);
            let encrypted = encrypt(
                cipher,
                &v.key,
                &v.iv,
                &[],
                &v.pt,
                Some(PaddingMethod::PKCS5),
            )
            .unwrap();
            assert_eq!(encrypted.0, v.ct, "{} ({})", v.id, v.source);
        } else {
            assert!(decrypted.is_err(), "{} ({})", v.id, v.source);
        }
    }
}

#[cfg(feature = "non-fips")]
#[test]
fn test_aes_xts_official_vectors() {
    check_unpadded_cipher_vectors(
        &crate::kat_vectors::aes_xts_vectors().unwrap(),
        |key| match key.len() {
            32 => SymCipher::Aes128Xts,
            64 => SymCipher::Aes256Xts,
            len => panic!("no AES-XTS cipher for a {len}-byte key"),
        },
    );
}

/// Every CBC cipher refuses an IV shorter than its block (OpenSSL would assert) and accepts a
/// full one.
#[cfg(feature = "non-fips")]
#[test]
fn test_cbc_short_iv_refused() {
    for (cipher, key_len) in [
        (SymCipher::Aes128Cbc, 16),
        (SymCipher::Camellia256Cbc, 32),
        (SymCipher::Aria192Cbc, 24),
        (SymCipher::Sm4Cbc, 16),
    ] {
        let key = vec![7_u8; key_len];
        for iv_len in [0, 15] {
            let result = encrypt(cipher, &key, &vec![0; iv_len], &[], b"data", None);
            assert!(
                matches!(&result, Err(crate::CryptoError::InvalidSize(m)) if m.contains("16-byte IV")),
                "{cipher:?} with a {iv_len}-byte IV: {result:?}"
            );
        }
        encrypt(cipher, &key, &[0; 16], &[], b"data", None).unwrap();
    }
}

#[cfg(feature = "non-fips")]
#[test]
fn test_chacha20_official_vectors() {
    check_unpadded_cipher_vectors(&crate::kat_vectors::chacha20_vectors().unwrap(), |_| {
        SymCipher::Chacha20
    });
}

/// Encrypt with the caller nonce, then decrypt; an invalid vector must be rejected.
#[cfg(feature = "non-fips")]
fn check_aead_vectors(
    vectors: &[crate::kat_vectors::AeadVector],
    cipher_for: fn(&[u8]) -> SymCipher,
) {
    for v in vectors {
        let cipher = cipher_for(&v.key);
        let decrypted = decrypt(cipher, &v.key, &v.iv, &v.aad, &v.ct, &v.tag, None);
        if v.valid {
            assert_eq!(decrypted.unwrap().to_vec(), v.pt, "{} ({})", v.id, v.source);
            let encrypted = encrypt(cipher, &v.key, &v.iv, &v.aad, &v.pt, None).unwrap();
            assert_eq!(
                encrypted,
                (v.ct.clone(), v.tag.clone()),
                "{} ({})",
                v.id,
                v.source
            );
        } else {
            assert!(decrypted.is_err(), "{} ({})", v.id, v.source);
        }
    }
}

#[cfg(feature = "non-fips")]
#[test]
fn test_aes_gcm_siv_official_vectors() {
    check_aead_vectors(
        &crate::kat_vectors::aes_gcm_siv_vectors().unwrap(),
        |key| match key.len() {
            16 => SymCipher::Aes128GcmSiv,
            32 => SymCipher::Aes256GcmSiv,
            len => panic!("no AES-GCM-SIV cipher for a {len}-byte key"),
        },
    );
}

#[cfg(feature = "non-fips")]
#[test]
fn test_chacha20_poly1305_official_vectors() {
    check_aead_vectors(
        &crate::kat_vectors::chacha20_poly1305_vectors().unwrap(),
        |_| SymCipher::Chacha20Poly1305,
    );
}

/// Camellia, ARIA and SM4 (non-FIPS block ciphers).
#[cfg(feature = "non-fips")]
mod non_fips_block_ciphers {
    use cosmian_kmip::{
        kmip_0::kmip_types::{BlockCipherMode, PaddingMethod},
        kmip_2_1::kmip_types::CryptographicAlgorithm,
    };

    use crate::crypto::{
        KmsRng,
        symmetric::symmetric_ciphers::{SymCipher, decrypt, encrypt, random_key, random_nonce},
    };

    /// One raw block: CBC with a zero IV and no padding is the block cipher itself.
    fn encrypt_block(cipher: SymCipher, key: &str, plaintext: &str) -> String {
        let (ciphertext, tag) = encrypt(
            cipher,
            &hex::decode(key).unwrap(),
            &[0; 16],
            &[],
            &hex::decode(plaintext).unwrap(),
            Some(PaddingMethod::None),
        )
        .unwrap();
        assert_eq!(tag, Vec::<u8>::new());
        hex::encode(ciphertext)
    }

    #[test]
    fn camellia_rfc3713_known_answers() {
        let p = "0123456789abcdeffedcba9876543210";
        for (cipher, key, expected) in [
            (
                SymCipher::Camellia128Cbc,
                p.to_owned(),
                "67673138549669730857065648eabe43",
            ),
            (
                SymCipher::Camellia192Cbc,
                format!("{p}0011223344556677"),
                "b4993401b3e996f84ee5cee7d79b09b9",
            ),
            (
                SymCipher::Camellia256Cbc,
                format!("{p}00112233445566778899aabbccddeeff"),
                "9acc237dff16d76c20ef7c919e3a7509",
            ),
        ] {
            assert_eq!(encrypt_block(cipher, &key, p), expected, "{cipher:?}");
        }
    }

    #[test]
    fn aria_rfc5794_known_answers() {
        let p = "00112233445566778899aabbccddeeff";
        let key = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
        for (cipher, len, expected) in [
            (
                SymCipher::Aria128Cbc,
                32,
                "d718fbd6ab644c739da95f3be6451778",
            ),
            (
                SymCipher::Aria192Cbc,
                48,
                "26449c1805dbe7aa25a468ce263a9e79",
            ),
            (
                SymCipher::Aria256Cbc,
                64,
                "f92bd7c79fb72e2f2b8f80c1972d24fc",
            ),
        ] {
            assert_eq!(
                encrypt_block(cipher, &key[..len], p),
                expected,
                "{cipher:?}"
            );
        }
    }

    #[test]
    fn sm4_gbt32907_known_answer() {
        let k = "0123456789abcdeffedcba9876543210";
        assert_eq!(
            encrypt_block(SymCipher::Sm4Cbc, k, k),
            "681edf34d206965e86b3e94f536e4246"
        );
    }

    #[test]
    fn round_trips_and_tamper() {
        let rng = KmsRng::new();
        let message = b"not a multiple of the block size";
        let aad = b"aad";
        for cipher in [
            SymCipher::Camellia128Cbc,
            SymCipher::Camellia192Cbc,
            SymCipher::Camellia256Cbc,
            SymCipher::Aria128Cbc,
            SymCipher::Aria192Cbc,
            SymCipher::Aria256Cbc,
            SymCipher::Aria128Gcm,
            SymCipher::Aria192Gcm,
            SymCipher::Aria256Gcm,
            SymCipher::Sm4Cbc,
        ] {
            let key = random_key(&rng, cipher).unwrap();
            let nonce = random_nonce(&rng, cipher).unwrap();
            let (ciphertext, mut tag) = encrypt(cipher, &key, &nonce, aad, message, None).unwrap();
            assert_ne!(ciphertext.as_slice(), message.as_slice());
            assert_eq!(tag.len(), cipher.tag_size());
            let plaintext = decrypt(cipher, &key, &nonce, aad, &ciphertext, &tag, None).unwrap();
            assert_eq!(plaintext.as_slice(), message.as_slice(), "{cipher:?}");
            if let Some(byte) = tag.first_mut() {
                *byte ^= 1;
                decrypt(cipher, &key, &nonce, aad, &ciphertext, &tag, None).unwrap_err();
            } else {
                // CBC: the wrong key fails padding (or, rarely, yields garbage)
                let other = random_key(&rng, cipher).unwrap();
                let res = decrypt(cipher, &other, &nonce, aad, &ciphertext, &tag, None);
                assert!(res.map_or(true, |p| p.as_slice() != message.as_slice()));
            }
        }
    }

    #[test]
    fn from_algorithm_and_key_size_dispatch() {
        use BlockCipherMode::{CBC, ECB, GCM, XTS};
        use CryptographicAlgorithm::{ARIA, Camellia, SM4};
        let ok = |alg, mode, size| SymCipher::from_algorithm_and_key_size(alg, mode, size).unwrap();
        assert!(matches!(ok(Camellia, None, 32), SymCipher::Camellia256Cbc));
        assert!(matches!(
            ok(Camellia, Some(CBC), 24),
            SymCipher::Camellia192Cbc
        ));
        assert!(matches!(ok(ARIA, None, 16), SymCipher::Aria128Gcm));
        assert!(matches!(ok(ARIA, Some(CBC), 32), SymCipher::Aria256Cbc));
        assert!(matches!(ok(ARIA, Some(GCM), 24), SymCipher::Aria192Gcm));
        assert!(matches!(ok(SM4, None, 16), SymCipher::Sm4Cbc));
        for (alg, mode, size) in [
            (Camellia, Some(GCM), 32),
            (Camellia, Some(ECB), 16),
            (Camellia, None, 20),
            (ARIA, Some(XTS), 32),
            (ARIA, None, 8),
            (ARIA, Some(CBC), 64),
            (SM4, Some(GCM), 16),
            (SM4, None, 32),
        ] {
            SymCipher::from_algorithm_and_key_size(alg, mode, size).unwrap_err();
        }
    }
}

/// NIST SP 800-38A Appendix F: `(section, key, iv, ciphertext)`; every vector encrypts
/// [`SP800_38A_PLAINTEXT`].
#[cfg(feature = "non-fips")]
const SP800_38A_VECTORS: [(&str, &str, &str, &str); 9] = [
    (
        "F.3.13 CFB128-AES128.Encrypt",
        "2b7e151628aed2a6abf7158809cf4f3c",
        "000102030405060708090a0b0c0d0e0f",
        "3b3fd92eb72dad20333449f8e83cfb4ac8a64537a0b3a93fcde3cdad9f1ce58b26751f67a3cbb140b1808cf187a4f4dfc04b05357c5d1c0eeac4c66f9ff7f2e6",
    ),
    (
        "F.3.15 CFB128-AES192.Encrypt",
        "8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b",
        "000102030405060708090a0b0c0d0e0f",
        "cdc80d6fddf18cab34c25909c99a417467ce7f7f81173621961a2b70171d3d7a2e1e8a1dd59b88b1c8e60fed1efac4c9c05f9f9ca9834fa042ae8fba584b09ff",
    ),
    (
        "F.3.17 CFB128-AES256.Encrypt",
        "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4",
        "000102030405060708090a0b0c0d0e0f",
        "dc7e84bfda79164b7ecd8486985d386039ffed143b28b1c832113c6331e5407bdf10132415e54b92a13ed0a8267ae2f975a385741ab9cef82031623d55b1e471",
    ),
    (
        "F.4.1  OFB-AES128.Encrypt",
        "2b7e151628aed2a6abf7158809cf4f3c",
        "000102030405060708090a0b0c0d0e0f",
        "3b3fd92eb72dad20333449f8e83cfb4a7789508d16918f03f53c52dac54ed8259740051e9c5fecf64344f7a82260edcc304c6528f659c77866a510d9c1d6ae5e",
    ),
    (
        "F.4.3  OFB-AES192.Encrypt",
        "8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b",
        "000102030405060708090a0b0c0d0e0f",
        "cdc80d6fddf18cab34c25909c99a4174fcc28b8d4c63837c09e81700c11004018d9a9aeac0f6596f559c6d4daf59a5f26d9f200857ca6c3e9cac524bd9acc92a",
    ),
    (
        "F.4.5  OFB-AES256.Encrypt",
        "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4",
        "000102030405060708090a0b0c0d0e0f",
        "dc7e84bfda79164b7ecd8486985d38604febdc6740d20b3ac88f6ad82a4fb08d71ab47a086e86eedf39d1c5bba97c4080126141d67f37be8538f5a8be740e484",
    ),
    (
        "F.5.1  CTR-AES128.Encrypt",
        "2b7e151628aed2a6abf7158809cf4f3c",
        "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff",
        "874d6191b620e3261bef6864990db6ce9806f66b7970fdff8617187bb9fffdff5ae4df3edbd5d35e5b4f09020db03eab1e031dda2fbe03d1792170a0f3009cee",
    ),
    (
        "F.5.3  CTR-AES192.Encrypt",
        "8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b",
        "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff",
        "1abc932417521ca24f2b0459fe7e6e0b090339ec0aa6faefd5ccc2c6f4ce8e941e36b26bd1ebc670d1bd1d665620abf74f78a7f6d29809585a97daec58c6b050",
    ),
    (
        "F.5.5  CTR-AES256.Encrypt",
        "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4",
        "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff",
        "601ec313775789a5b7a7f504bbf3d228f443e3ca4d62b59aca84e990cacaf5c52b0930daa23de94ce87017ba2d84988ddfc9c58db67aada613c2dd08457941a6",
    ),
];
#[cfg(feature = "non-fips")]
const SP800_38A_PLAINTEXT: &str = "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710";

/// `(tcId, valid, key, nonce, aad, msg, ct, tag)`, hex-encoded.
#[cfg(feature = "non-fips")]
type CcmVector = (
    u32,
    bool,
    &'static str,
    &'static str,
    &'static str,
    &'static str,
    &'static str,
    &'static str,
);

/// C2SP Wycheproof `65ca494` `testvectors_v1/aes_ccm_test.json`, groups `ivSize 96, tagSize 128`.
#[cfg(feature = "non-fips")]
const WYCHEPROOF_AES_CCM_VECTORS: [CcmVector; 27] = [
    (
        1,
        true,
        "bedcfb5a011ebc84600fcb296c15af0d",
        "438a547a94ea88dce46c6c85",
        "",
        "",
        "",
        "25d1a38495a7dea45bda049705627d10",
    ),
    (
        2,
        true,
        "384ea416ac3c2f51a76e7d8226346d4e",
        "b30c084727ad1c592ac21d12",
        "",
        "35",
        "d7",
        "6be3fd13b7065afc19e3b8a3b96b39fb",
    ),
    (
        5,
        true,
        "c15ed227dd2e237ecd087eaaaad19ea4",
        "965ff6643116ac1443a2dec7",
        "",
        "fee62fde973fe025ad6b322dcdf3c63fc7",
        "0333df2a86d7f094dd8bce75da6c38c5c1",
        "417da29df85a1d134feee8aa35569081",
    ),
    (
        8,
        true,
        "3fd50741ec47ddbfc2fc090975d154f0",
        "eef1a6e651321852f0b25a31",
        "",
        "d6f6a9a24db6a7a6176d4362639c4fd77f70f3e089dd940086e12a9becbaf97f82",
        "532694bb2851ea7f3bdd37c4e806be5b953ea79d08100e74af3fa67eca8890db28",
        "9e1acee688848bca454c6d04753d3c7d",
    ),
    (
        12,
        true,
        "9415f925bcb41dc25e86c826dbc8bf68",
        "bdffaa763b916ff0ee3f3ce4",
        "705d676cd8a94451",
        "feb36167eafc02c8e2bd6e13817686ba",
        "08db327a88be7b48f430fd7bfccdf502",
        "b7c249f810adacf99abded1f3b9130f2",
    ),
    (
        13,
        true,
        "d97c9b043bdccfd59491a995e78f1696",
        "ef423240358830df915506a3",
        "3ddba7b3ab69c8b2",
        "f047594a5cffda64303a80b2fa6a957169",
        "e0caf2a9d50f70ecaa43b4a287c3b34a99",
        "cff4c61882b413b686ff35b63a3a73de",
    ),
    (
        52,
        false,
        "000102030405060708090a0b0c0d0e0f",
        "505152535455565758595a5b",
        "",
        "202122232425262728292a2b2c2d2e2f",
        "3ee9f3430f3e803c0a46b7a84cd803de",
        "3d6d5f66430ad65bb034077297f0929a",
    ),
    (
        53,
        false,
        "000102030405060708090a0b0c0d0e0f",
        "505152535455565758595a5b",
        "",
        "202122232425262728292a2b2c2d2e2f",
        "3ee9f3430f3e803c0a46b7a84cd803de",
        "3e6d5f66430ad65bb034077297f0929a",
    ),
    (
        70,
        false,
        "000102030405060708090a0b0c0d0e0f",
        "505152535455565758595a5b",
        "",
        "202122232425262728292a2b2c2d2e2f",
        "3ee9f3430f3e803c0a46b7a84cd803de",
        "3c6d5f66430ad65bb034077297f0921a",
    ),
    (
        79,
        true,
        "5019eb9fef82e5750b631758f0213e3e5fcca12748b40eb4",
        "ff0ddb0a0d7b36d219da12b5",
        "",
        "",
        "",
        "2d03f5e8c2e5a1b43c7708dd0cbf0acd",
    ),
    (
        80,
        true,
        "21218af790428f8024d3e7e1428c9fcf578c216636d60e73",
        "34047bc39b9c608384dff5b8",
        "",
        "e3",
        "39",
        "7450f55a21e717a1106ea0c11871f5ff",
    ),
    (
        83,
        true,
        "5e1d28213e092536525bbae09e214af4c891e202b2b4fa4f",
        "b6be6cd0681235d826aa28ea",
        "",
        "53d59433a7db7f41b31ccb6d4a2d789965",
        "20ebc1f5a2c9f88d1cdb182e81329cc03e",
        "bc545e91c974a744baeab2dd8ce60960",
    ),
    (
        86,
        true,
        "a9541a96b86d32b452092e8b92099ea3f45f98ca05ce692b",
        "9015b4bcd6989083046be86d",
        "",
        "9d359aad3ff5ce3735a8cffe4f087114d4d6c5e01dceb1969f40c8e0db6bb90281",
        "0a6b84de44cce14255a9cb19169695cf4660489f1e3f605334355828c5c09fb30e",
        "a19a60105fc7a03be1783f558ea23e9c",
    ),
    (
        90,
        true,
        "400eec9b06a80a8403d45dae5d58cc917bc854f51cd3ce0d",
        "447dd09a23708f3b6664e15b",
        "7320367d5b070559",
        "b784925a695f0ed14ca40249c1fd5d1a",
        "912d05c402383950e1c5a5188e6241d8",
        "ab309be2c05c941fbfb338ba064b19a1",
    ),
    (
        91,
        true,
        "e258b117c2fdd75587f07b400ae4af3e673a51dcf761e4ca",
        "5ead03aa8c720d21b77075db",
        "27702950960b9c79",
        "afe96113a684bc52a6d962cf2724f6791d",
        "7830446f333057d996a1a79b21c68d8b43",
        "72ac478a66f5637563f1f12c1d0267ca",
    ),
    (
        130,
        false,
        "000102030405060708090a0b0c0d0e0f1011121314151617",
        "505152535455565758595a5b",
        "",
        "202122232425262728292a2b2c2d2e2f",
        "ef6720509035750ecafac4b3e4fac356",
        "7455dfe5b5e6f2b67abe9575be8e4784",
    ),
    (
        131,
        false,
        "000102030405060708090a0b0c0d0e0f1011121314151617",
        "505152535455565758595a5b",
        "",
        "202122232425262728292a2b2c2d2e2f",
        "ef6720509035750ecafac4b3e4fac356",
        "7755dfe5b5e6f2b67abe9575be8e4784",
    ),
    (
        148,
        false,
        "000102030405060708090a0b0c0d0e0f1011121314151617",
        "505152535455565758595a5b",
        "",
        "202122232425262728292a2b2c2d2e2f",
        "ef6720509035750ecafac4b3e4fac356",
        "7555dfe5b5e6f2b67abe9575be8e4704",
    ),
    (
        157,
        true,
        "80ba3192c803ce965ea371d5ff073cf0f43b6a2ab576b208426e11409c09b9b0",
        "4da5bf8dfd5852c1ea12379d",
        "",
        "",
        "",
        "6dc4ef59a73ebcabb5e34c0d34d9f2d7",
    ),
    (
        158,
        true,
        "cc56b680552eb75008f5484b4cb803fa5063ebd6eab91f6ab6aef4916a766273",
        "99e23ec48985bccdeeab60f1",
        "",
        "2a",
        "06",
        "85ca1f6c46283cb5dd5960bd34a8dc36",
    ),
    (
        161,
        true,
        "3b2458d8176e1621c0cc24c0c0e24c1e80d72f7ee9149a4b166176629616d011",
        "45aaa3e5d16d2d42dc03445d",
        "",
        "3ff1514b1c503915918f0c0c31094a6e1f",
        "202297d36ca62c5a1d4437fafc7b50e764",
        "665f05a96bf8de45361dbf33c98b0905",
    ),
    (
        164,
        true,
        "5155dee9aade1cc61ee7e3f92660f7590f5e5ba82f1b59b850e3fa453d2fa6b3",
        "c26c4b3bfdb97ee6b0f63ca1",
        "",
        "2734e08eff8f5c4f84fa0c207f49c7fd78af1ad5123ff81f83f500edf4eda09edf",
        "aed24e0082e13ee15ba0506a836c78b97ef2faa3c6e8eb378dc64dd4adc998ad68",
        "5ba1b48a701684d940be244c3de938d2",
    ),
    (
        168,
        true,
        "b907a45075513fe8a8019edee3f2591487b2a030b03c6e1d771c862571d2ea1e",
        "118a6964c2d3e380071f5266",
        "034585621af8d7ff",
        "55a465644f5b650928cbee7c063214d6",
        "ab01f92db4f210bdb5edaf0a1bd19eba",
        "621630c505d24e3b29294977d8ffa4b4",
    ),
    (
        169,
        true,
        "f60c6a1b625725f76c7037b48fe3577fa7f7b87b1bd5a982176d182306ffb870",
        "f0384fb876121410633d993d",
        "9aaf299eeea78f79",
        "63858ca3e2ce69887b578a3c167b421c9c",
        "f05e290bbbc61927fa65760648dcca88b0",
        "b721be96a6b95c0931fb243dd1287c70",
    ),
    (
        208,
        false,
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        "505152535455565758595a5b",
        "",
        "202122232425262728292a2b2c2d2e2f",
        "9d2a30abc5e178f7c6317ec9498dac39",
        "8ac2dd770de58f0b92802fdcb9d7d410",
    ),
    (
        209,
        false,
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        "505152535455565758595a5b",
        "",
        "202122232425262728292a2b2c2d2e2f",
        "9d2a30abc5e178f7c6317ec9498dac39",
        "89c2dd770de58f0b92802fdcb9d7d410",
    ),
    (
        226,
        false,
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        "505152535455565758595a5b",
        "",
        "202122232425262728292a2b2c2d2e2f",
        "9d2a30abc5e178f7c6317ec9498dac39",
        "8bc2dd770de58f0b92802fdcb9d7d490",
    ),
];

#[cfg(feature = "non-fips")]
fn sp800_38a_cipher(section: &str, key: &[u8]) -> SymCipher {
    match (&section[..3], key.len()) {
        ("F.3", 16) => SymCipher::Aes128Cfb,
        ("F.3", 24) => SymCipher::Aes192Cfb,
        ("F.3", 32) => SymCipher::Aes256Cfb,
        ("F.4", 16) => SymCipher::Aes128Ofb,
        ("F.4", 24) => SymCipher::Aes192Ofb,
        ("F.4", 32) => SymCipher::Aes256Ofb,
        ("F.5", 16) => SymCipher::Aes128Ctr,
        ("F.5", 24) => SymCipher::Aes192Ctr,
        ("F.5", 32) => SymCipher::Aes256Ctr,
        other => panic!("no SP 800-38A cipher for {other:?}"),
    }
}

/// CFB-128, OFB and CTR against SP 800-38A, for the whole 4 blocks and for prefixes that are not
/// block multiples (45 bytes is what `KMIPKit` sends); padding and AAD are ignored.
#[cfg(feature = "non-fips")]
#[test]
fn test_aes_ctr_cfb_ofb_sp800_38a_vectors() {
    let pt = hex::decode(SP800_38A_PLAINTEXT).unwrap();
    for (section, key, iv, ct) in SP800_38A_VECTORS {
        let (key, iv, ct) = (
            hex::decode(key).unwrap(),
            hex::decode(iv).unwrap(),
            hex::decode(ct).unwrap(),
        );
        let cipher = sp800_38a_cipher(section, &key);
        assert_eq!((cipher.nonce_size(), cipher.tag_size()), (16, 0));
        for len in [0, 1, 16, 45, 64] {
            let (got, tag) = encrypt(
                cipher,
                &key,
                &iv,
                b"ignored",
                &pt[..len],
                Some(PaddingMethod::PKCS5),
            )
            .unwrap();
            assert_eq!(
                (got.as_slice(), tag.len()),
                (&ct[..len], 0),
                "{section} {len}"
            );
            let back = decrypt(cipher, &key, &iv, b"", &ct[..len], &[], None).unwrap();
            assert_eq!(back.as_slice(), &pt[..len], "{section} {len}");
        }
        // A 96-bit IV is not a valid initial counter block or CFB/OFB IV.
        assert!(matches!(
            encrypt(cipher, &key, &iv[..12], b"", &pt, None),
            Err(crate::CryptoError::InvalidSize(_))
        ));
        assert!(matches!(
            decrypt(cipher, &key, &[], b"", &ct, &[], None),
            Err(crate::CryptoError::InvalidSize(_))
        ));
        for mode in [Mode::Encrypt, Mode::Decrypt] {
            assert!(matches!(
                cipher.stream_cipher(mode, &key, &iv[..12], &[]),
                Err(crate::CryptoError::InvalidSize(_))
            ));
        }
        // The streaming path gives the same bytes across chunk boundaries.
        let mut stream = cipher.stream_cipher(Mode::Encrypt, &key, &iv, &[]).unwrap();
        let mut streamed = Vec::new();
        for chunk in pt.chunks(7) {
            streamed.extend(stream.update(chunk).unwrap());
        }
        let (tail, tag) = stream.finalize_encryption().unwrap();
        streamed.extend(tail);
        assert_eq!((streamed, tag.len()), (ct.clone(), 0), "{section} stream");
    }
}

/// AES-CCM against Wycheproof, valid and modified-tag cases, for 128, 192 and 256-bit keys.
#[cfg(feature = "non-fips")]
#[test]
fn test_aes_ccm_wycheproof_vectors() {
    let vectors: Vec<crate::kat_vectors::AeadVector> = WYCHEPROOF_AES_CCM_VECTORS
        .iter()
        .map(
            |&(tc_id, valid, key, iv, aad, pt, ct, tag)| crate::kat_vectors::AeadVector {
                id: format!("wycheproof-aes-ccm-{tc_id}"),
                source: "C2SP Wycheproof 65ca494 testvectors_v1/aes_ccm_test.json".to_owned(),
                key: hex::decode(key).unwrap(),
                iv: hex::decode(iv).unwrap(),
                aad: hex::decode(aad).unwrap(),
                pt: hex::decode(pt).unwrap(),
                ct: hex::decode(ct).unwrap(),
                tag: hex::decode(tag).unwrap(),
                valid,
            },
        )
        .collect();
    check_aead_vectors(&vectors, |key| match key.len() {
        16 => SymCipher::Aes128Ccm,
        24 => SymCipher::Aes192Ccm,
        32 => SymCipher::Aes256Ccm,
        len => panic!("no AES-CCM cipher for a {len}-byte key"),
    });
    let v = &vectors[3];
    let cipher = SymCipher::Aes128Ccm;
    let mut ct = v.ct.clone();
    ct[0] ^= 1;
    decrypt(cipher, &v.key, &v.iv, &v.aad, &ct, &v.tag, None).unwrap_err();
    assert!(matches!(
        decrypt(cipher, &v.key, &v.iv, &v.aad, &v.ct, &v.tag[..12], None),
        Err(crate::CryptoError::InvalidTag(_))
    ));
    for nonce_len in [11, 13] {
        assert!(matches!(
            encrypt(cipher, &v.key, &vec![0; nonce_len], &[], &v.pt, None),
            Err(crate::CryptoError::InvalidSize(_))
        ));
    }
    assert!(matches!(
        cipher.stream_cipher(Mode::Encrypt, &v.key, &v.iv, &[]),
        Err(crate::CryptoError::NotSupported(_))
    ));
}

/// The FIPS build keeps refusing CTR, CFB, OFB and CCM.
#[cfg(not(feature = "non-fips"))]
#[test]
fn test_fips_build_refuses_ctr_cfb_ofb_ccm() {
    use cosmian_kmip::{
        kmip_0::kmip_types::BlockCipherMode, kmip_2_1::kmip_types::CryptographicAlgorithm,
    };
    for mode in [
        BlockCipherMode::CTR,
        BlockCipherMode::CFB,
        BlockCipherMode::OFB,
        BlockCipherMode::CCM,
    ] {
        let err =
            SymCipher::from_algorithm_and_key_size(CryptographicAlgorithm::AES, Some(mode), 32)
                .unwrap_err();
        assert!(
            err.to_string()
                .contains(&format!("AES is not supported with mode: {mode:?}")),
            "{err}"
        );
    }
}
