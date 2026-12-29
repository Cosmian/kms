use cosmian_kmip::{
    kmip_0::kmip_types::{BlockCipherMode, CryptographicUsageMask, PaddingMethod},
    kmip_2_1::{
        kmip_data_structures::{KeyBlock, KeyValue, KeyWrappingData, KeyWrappingSpecification},
        kmip_objects::{
            Certificate, Object, PGPKey, PrivateKey, PublicKey, SecretData, SplitKey, SymmetricKey,
        },
        kmip_types::{
            CryptographicAlgorithm, CryptographicParameters, EncodingOption, KeyFormatType,
            WrappingMethod,
        },
    },
};
use cosmian_logger::{debug, trace};
use openssl::{
    pkey::{Id, PKey, Public},
    x509::X509,
};
use zeroize::Zeroizing;

use super::WRAPPING_SECRET_LENGTH;
#[cfg(feature = "non-fips")]
use crate::crypto::elliptic_curves::ecies::ecies_encrypt;
#[cfg(feature = "non-fips")]
use crate::crypto::rsa::ckm_rsa_pkcs::ckm_rsa_pkcs_key_wrap;
use crate::{
    CryptoResultHelper,
    crypto::{
        FIPS_MIN_SALT_SIZE, KmsRng,
        password_derivation::derive_key_from_password,
        rsa::{
            ckm_rsa_aes_key_wrap::ckm_rsa_aes_key_wrap,
            ckm_rsa_pkcs_oaep::ckm_rsa_pkcs_oaep_key_wrap,
        },
        symmetric::{
            rfc3394::rfc3394_wrap,
            rfc5649::rfc5649_wrap,
            symmetric_ciphers::{SymCipher, aes_gcm_encrypt_generated_iv},
        },
        wrap::common::rsa_parameters,
    },
    crypto_bail, crypto_error,
    error::{CryptoError, result::CryptoResult},
    openssl::{kmip_private_key_to_openssl, kmip_public_key_to_openssl},
};

/// Wrap a key using a password
///
/// # Arguments
/// * `key` - the key to wrap
/// * `salt` - the salt to use for the key derivation
/// * `wrapping_password` - the password to use for the key derivation
/// # Returns
/// * `KResult<Vec<u8>>` - the wrapped key
pub fn wrap_key_bytes(
    key: &[u8],
    salt: &[u8; FIPS_MIN_SALT_SIZE],
    wrapping_password: &str,
) -> Result<Vec<u8>, CryptoError> {
    let wrapping_secret =
        derive_key_from_password::<WRAPPING_SECRET_LENGTH>(salt, wrapping_password.as_bytes())?;
    rfc5649_wrap(key, wrapping_secret.as_ref()).map_err(|e| CryptoError::Default(e.to_string()))
}

/// The purpose of this function is to check the block cipher mode in the encryption key information against the wrapping key
/// It verifies the `BlockCipherMode` is only used for a `SymmetricKey` object
fn check_block_cipher_mode_in_encryption_key_information(
    wrapping_key: &Object,
    key_wrapping_specification: &KeyWrappingSpecification,
) -> CryptoResult<()> {
    if let Object::SymmetricKey { .. } = wrapping_key {
        // Do nothing
    } else if let Some(encryption_key_information) = key_wrapping_specification
        .encryption_key_information
        .as_ref()
        && let Some(cryptographic_parameters) =
            encryption_key_information.cryptographic_parameters.as_ref()
        && cryptographic_parameters.block_cipher_mode.is_some()
    {
        crypto_bail!("BlockCipherMode is only used for a SymmetricKey object")
    }
    Ok(())
}

/// Wrap an object (a key) with a wrapping key
/// The wrapping key is fetched from the database
/// The key is wrapped using the wrapping key
///
/// # Arguments
/// * `object` - the  object to wrap
/// * `wrapping_key` - the wrapping key
/// * `key_wrapping_specification` - the key wrapping specification
/// * `rng` - the KMS random number generator used for nonces and ephemeral keys
/// # Returns
/// * `KResult<()>` - the result of the operation
pub fn wrap_object_with_key(
    object: &mut Object,
    wrapping_key: &Object,
    key_wrapping_specification: &KeyWrappingSpecification,
    rng: &KmsRng,
) -> Result<(), CryptoError> {
    // extract data to wrap
    let data_to_wrap = key_data_to_wrap(object, key_wrapping_specification)?;

    // check
    check_block_cipher_mode_in_encryption_key_information(
        wrapping_key,
        key_wrapping_specification,
    )?;

    // wrap
    let wrapped_key = wrap(
        wrapping_key,
        &key_wrapping_specification.get_key_wrapping_data(),
        &data_to_wrap,
        rng,
    )?;

    // update the key block with the wrapped key
    let object_key_block = object.key_block_mut()?;
    object_key_block.key_value = Some(KeyValue::ByteString(cosmian_kmip::SensitiveBytes::from(
        wrapped_key,
    )));
    let mut kwd = key_wrapping_specification.get_key_wrapping_data();
    // For symmetric wrapping keys, store the resolved block_cipher_mode in the
    // KeyWrappingData so the unwrap path knows which algorithm was actually used.
    //
    // We use NISTKeyWrap (RFC 3394, AES Key Wrap without padding) as the default.
    // This is confirmed correct by the VAST Data production logs:
    // the PyKMIP-based VAST client calls `cryptography.hazmat.primitives.keywrap.
    // aes_key_unwrap()`, which implements RFC 3394.  Using RFC 5649 (AES Key Wrap
    // with Padding, `aes_key_unwrap_padded`) caused `InvalidUnwrap` errors on the
    // VAST side because the two standards produce different wrapped output.
    //
    // NISTKeyWrap is also the KMIP spec default when no BlockCipherMode is specified
    // (see KMIP 2.1 §4.26).
    if matches!(wrapping_key, Object::SymmetricKey { .. })
        && let Some(ref mut eki) = kwd.encryption_key_information
    {
        let current_mode = eki
            .cryptographic_parameters
            .as_ref()
            .and_then(|p| p.block_cipher_mode);
        if current_mode.is_none() {
            let cp = eki
                .cryptographic_parameters
                .get_or_insert_with(CryptographicParameters::default);
            cp.block_cipher_mode = Some(BlockCipherMode::NISTKeyWrap);
        }
    }
    object_key_block.key_wrapping_data = Some(kwd);

    Ok(())
}

/// Determine the Key data to wrap.
/// The key data is determined based on the encoding.
///
/// # Arguments
/// * `object_key_block` - the key block of the object to wrap
/// * `key_wrapping_specification` - the key wrapping specification
///
/// # Returns
/// * `KResult<Zeroizing<Vec<u8>>>` - the key data to wrap
pub fn key_data_to_wrap(
    object: &Object,
    key_wrapping_specification: &KeyWrappingSpecification,
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    trace!("key_wrapping_specification: {}", key_wrapping_specification);
    if object.key_block()?.key_wrapping_data.is_some() {
        crypto_bail!("unable to wrap the key: it is already wrapped")
    }
    // check that the wrapping method is supported
    match &key_wrapping_specification.wrapping_method {
        WrappingMethod::Encrypt => {
            // ok
        }
        x => {
            crypto_bail!("Unable to wrap the key: wrapping method is not supported: {x:?}")
        }
    }
    // wrap the key based on the encoding
    Ok(match key_wrapping_specification.get_encoding() {
        EncodingOption::TTLVEncoding => {
            let object_key_block = object.key_block()?;
            let Some(key_value) = object_key_block.key_value.as_ref() else {
                crypto_bail!("Unable to wrap the key: key value is not set")
            };
            match key_value {
                KeyValue::ByteString(_) => {
                    crypto_bail!("Unable to wrap the key: key value is already wrapped")
                }
                KeyValue::Structure { .. } => {
                    // ok
                }
            }
            let ttlv_bytes = key_value
                .to_ttlv_bytes(object_key_block.key_format_type)
                .context("key wrapping: ")?;
            Zeroizing::from(ttlv_bytes)
        }
        // According to the KMIP specs, only keys in Raw format can be wrapped
        // with no encoding.
        // The call to key_bytes() here, will get all Transparent Symmetric Keys.
        EncodingOption::NoEncoding => match object {
            Object::SymmetricKey(SymmetricKey { key_block, .. }) => key_block
                .key_bytes()
                .context("cannot recover symmetric key bytes ")?,
            Object::SecretData(SecretData { key_block, .. }) => key_block
                .key_bytes()
                .context("cannot recover secret data bytes ")?,
            Object::SplitKey(SplitKey { key_block, .. }) => key_block
                .key_bytes()
                .context("cannot recover split key bytes ")?,
            Object::PrivateKey(PrivateKey { key_block })
            | Object::PublicKey(PublicKey { key_block })
                if matches!(
                    key_block.key_format_type,
                    KeyFormatType::Raw
                        | KeyFormatType::ConfigurableKEMSecretKey
                        | KeyFormatType::ConfigurableKEMPublicKey
                        | KeyFormatType::CoverCryptSecretKey
                        | KeyFormatType::CoverCryptPublicKey
                ) =>
            {
                // No OpenSSL representation for these formats: wrap the stored bytes as-is
                key_block
                    .key_bytes()
                    .context("cannot recover asymmetric key bytes ")?
            }
            Object::PGPKey(PGPKey { key_block, .. }) => {
                // OpenPGP key material is an opaque packet sequence: wrap the stored bytes
                key_block
                    .key_bytes()
                    .context("cannot recover OpenPGP key bytes ")?
            }
            Object::PrivateKey(..) => {
                let pkey = kmip_private_key_to_openssl(object)?;
                Zeroizing::new(pkey.private_key_to_pkcs8()?)
            }
            Object::PublicKey(..) => {
                let pkey = kmip_public_key_to_openssl(object)?;
                Zeroizing::new(pkey.public_key_to_der()?)
            }
            o => {
                crypto_bail!("Unable to wrap the object: its type is not supported: {o}")
            }
        },
    })
}

/// Refuse a symmetric key-encryption key whose algorithm is not AES-compatible:
/// symmetric key wrapping is AES only (RFC 3394/5649, AES-GCM).
pub(super) fn ensure_symmetric_kek_supported(key_block: &KeyBlock) -> Result<(), CryptoError> {
    match key_block.cryptographic_algorithm() {
        Some(
            alg @ (CryptographicAlgorithm::Camellia
            | CryptographicAlgorithm::ARIA
            | CryptographicAlgorithm::SM4),
        ) => Err(CryptoError::NotSupported(format!(
            "key wrapping with a {alg} key is not supported"
        ))),
        _ => Ok(()),
    }
}

/// Encrypt bytes using the wrapping key
pub(super) fn wrap(
    wrapping_key: &Object,
    key_wrapping_data: &KeyWrappingData,
    key_to_wrap: &[u8],
    rng: &KmsRng,
) -> Result<Vec<u8>, CryptoError> {
    trace!("with object type: {:?}", wrapping_key.object_type());
    match wrapping_key {
        Object::Certificate(Certificate {
            certificate_value, ..
        }) => {
            let cert = X509::from_der(certificate_value)
                .map_err(|e| CryptoError::ConversionError(format!("invalid X509 DER: {e:?}")))?;
            let public_key = cert.public_key().map_err(|e| {
                CryptoError::ConversionError(format!(
                    "invalid certificate public key: error: {e:?}"
                ))
            })?;
            wrap_with_public_key(&public_key, key_wrapping_data, key_to_wrap, rng)
        }
        Object::PGPKey(PGPKey { key_block, .. })
        | Object::SecretData(SecretData { key_block, .. })
        | Object::SplitKey(SplitKey { key_block, .. })
        | Object::PrivateKey(PrivateKey { key_block })
        | Object::PublicKey(PublicKey { key_block })
        | Object::SymmetricKey(SymmetricKey { key_block }) => {
            trace!("wrapping key: format={}", key_block.key_format_type);
            // wrap the wrapping key if necessary
            if key_block.key_wrapping_data.is_some() {
                crypto_bail!(
                    "unable to wrap key: wrapping key is wrapped and that is not supported"
                )
            }

            // Make sure that the key used to wrap can be used to wrap.
            // The KMIP object may not expose attributes (e.g. when stored as a ByteString or when
            // the KeyValue structure has no attributes). Avoid propagating KMIP attribute errors
            // here: treat missing attributes as not-authorized and return a clear CryptoError.
            let wrapping_authorized = wrapping_key.attributes().is_ok_and(|attrs| {
                attrs
                    .is_usage_authorized_for(CryptographicUsageMask::WrapKey)
                    .unwrap_or(false)
            });
            if !wrapping_authorized {
                return Err(CryptoError::Kmip(
                    "CryptographicUsageMask not authorized for WrapKey".to_owned(),
                ));
            }

            let ciphertext = match key_block.key_format_type {
                // The default format for a symmetric key is Raw
                //  according to sec. 4.26 Key Format Type of the KMIP 2.1 specs:
                //  see https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.html#_Toc57115585
                KeyFormatType::TransparentSymmetricKey | KeyFormatType::Raw => {
                    ensure_symmetric_kek_supported(key_block)?;
                    let has_encryption_key_info =
                        key_wrapping_data.encryption_key_information.is_some();
                    let cryptographic_parameters = key_wrapping_data
                        .encryption_key_information
                        .clone()
                        .and_then(|info| info.cryptographic_parameters);
                    let cryptographic_algorithm = cryptographic_parameters
                        .as_ref()
                        .and_then(|params| params.cryptographic_algorithm)
                        .unwrap_or(CryptographicAlgorithm::AES);
                    if cryptographic_algorithm == CryptographicAlgorithm::RSA {
                        crypto_bail!(CryptoError::NotSupported(
                            "Can't use RSA algorithm for AES wrapping key".to_owned()
                        ))
                    }
                    // When EncryptionKeyInformation is present (a KMIP client specified a KEK
                    // UID) but no BlockCipherMode was given, default to NISTKeyWrap (RFC 3394).
                    // This matches the behavior of pykmip-based clients (e.g. VAST Data) which
                    // call aes_key_unwrap (RFC 3394) and send no CryptographicParameters.
                    //
                    // When no EncryptionKeyInformation exists (internal/password wrapping), keep
                    // AESKeyWrapPadding (RFC 5649) as the default for backward compatibility with
                    // existing stored wrapped keys and small-data wrapping (< 16 bytes).
                    let block_cipher_mode = cryptographic_parameters
                        .as_ref()
                        .and_then(|params| params.block_cipher_mode)
                        .unwrap_or({
                            if has_encryption_key_info {
                                BlockCipherMode::NISTKeyWrap
                            } else {
                                BlockCipherMode::AESKeyWrapPadding
                            }
                        });
                    let padding_method = cryptographic_parameters
                        .as_ref()
                        .and_then(|params| params.padding_method)
                        .unwrap_or(PaddingMethod::PKCS5);
                    debug!(
                        "symmetric wrapping using {cryptographic_algorithm} and \
                         block_cipher_mode: {:?}, padding_method: {:?}",
                        block_cipher_mode, padding_method
                    );
                    let key_bytes = key_block.key_bytes()?;
                    if block_cipher_mode == BlockCipherMode::GCM {
                        debug!("using GCM");
                        // wrap using aes GCM
                        let aead = SymCipher::from_algorithm_and_key_size(
                            cryptographic_algorithm,
                            Some(block_cipher_mode),
                            key_bytes.len(),
                        )?;

                        // the IV is drawn inside the OpenSSL provider (SP 800-38D §8.2.2)
                        let (nonce, ct, authenticated_encryption_tag) =
                            aes_gcm_encrypt_generated_iv(aead, &key_bytes, &[], key_to_wrap)?;
                        let mut ciphertext = Vec::with_capacity(
                            nonce.len() + ct.len() + authenticated_encryption_tag.len(),
                        );
                        ciphertext.extend_from_slice(&nonce);
                        ciphertext.extend_from_slice(&ct);
                        ciphertext.extend_from_slice(&authenticated_encryption_tag);

                        trace!(
                            "nonce_len={}, tag_len={}",
                            nonce.len(),
                            authenticated_encryption_tag.len(),
                        );

                        Ok(ciphertext)
                    } else if block_cipher_mode == BlockCipherMode::NISTKeyWrap {
                        trace!("using RFC-3394 (AES Key Wrap, no padding)");
                        let ciphertext = rfc3394_wrap(key_to_wrap, &key_bytes)?;
                        Ok(ciphertext)
                    } else {
                        trace!("using RFC-5649 (AES Key Wrap with Padding)");
                        let ciphertext = rfc5649_wrap(key_to_wrap, &key_bytes)?;
                        Ok(ciphertext)
                    }
                }
                KeyFormatType::TransparentECPublicKey | KeyFormatType::TransparentRSAPublicKey => {
                    // convert to transparent key and wrap
                    // note: when moving to full openssl this double conversion will be unnecessary
                    let p_key = kmip_public_key_to_openssl(wrapping_key)?;
                    wrap_with_public_key(&p_key, key_wrapping_data, key_to_wrap, rng)
                }
                // this really is SPKI
                KeyFormatType::PKCS8 => {
                    let p_key = PKey::public_key_from_der(&key_block.pkcs_der_bytes()?)?;
                    wrap_with_public_key(&p_key, key_wrapping_data, key_to_wrap, rng)
                }
                x => {
                    crypto_bail!(
                        "Unable to wrap key: wrapping key: key format not supported for wrapping: \
                         {x:?}"
                    )
                }
            }?;
            Ok(ciphertext)
        }
        _ => Err(CryptoError::NotSupported(format!(
            "Wrapping key type not supported: {:?}",
            wrapping_key.object_type()
        ))),
    }
}

fn wrap_with_public_key(
    public_key: &PKey<Public>,
    key_wrapping_data: &KeyWrappingData,
    key_to_wrap: &[u8],
    rng: &KmsRng,
) -> Result<Vec<u8>, CryptoError> {
    match public_key.id() {
        Id::RSA => wrap_with_rsa(public_key, key_wrapping_data, key_to_wrap, rng),
        #[cfg(feature = "non-fips")]
        Id::EC | Id::X25519 | Id::ED25519 => ecies_encrypt(rng, public_key, key_to_wrap),
        other => Err(crypto_error!(
            "Unable to wrap key: wrapping public key type not supported: {other:?}"
        )),
    }
}

fn wrap_with_rsa(
    public_key: &PKey<Public>,
    key_wrapping_data: &KeyWrappingData,
    key_to_wrap: &[u8],
    rng: &KmsRng,
) -> Result<Vec<u8>, CryptoError> {
    let (algorithm, padding, hashing_fn) = rsa_parameters(key_wrapping_data);
    match algorithm {
        CryptographicAlgorithm::RSA => match padding {
            PaddingMethod::None => {
                debug!("wrapping with CKM_RSA_AES_KEY_WRAP and hashing function: {hashing_fn}");
                ckm_rsa_aes_key_wrap(rng, public_key, hashing_fn, key_to_wrap)
            }
            PaddingMethod::OAEP => {
                debug!("wrapping with CKM_RSA_OAEP and hashing function: {hashing_fn}");
                ckm_rsa_pkcs_oaep_key_wrap(public_key, hashing_fn, hashing_fn, None, key_to_wrap)
            }
            #[cfg(feature = "non-fips")]
            PaddingMethod::PKCS1v15 => {
                debug!("wrapping with CKM_RSA (v1.5)");
                ckm_rsa_pkcs_key_wrap(public_key, key_to_wrap)
            }
            _ => crypto_bail!(
                "Unable to wrap key with RSA: padding method not supported: {padding:?}"
            ),
        },
        x => {
            crypto_bail!("Unable to wrap key with RSA: algorithm not supported for wrapping: {x:?}")
        }
    }
}
