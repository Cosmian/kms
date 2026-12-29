use cosmian_kms_client::{
    kmip_2_1::kmip_types::CryptographicParameters,
    reexport::cosmian_kms_client_utils::symmetric_utils::DataEncryptionAlgorithm,
};
use cosmian_kms_crypto::crypto::{
    KmsRng,
    symmetric::symmetric_ciphers::{SymCipher, random_key},
};
use zeroize::Zeroizing;

use crate::error::{KmsCliError, result::KmsCliResult};

/// Resolve the Additional Authenticated Data (AAD) based on the data encryption algorithm.
/// XTS, CBC, CTR, CFB and OFB modes do not use AAD; AEAD modes (GCM, ChaCha20-Poly1305,
/// GCM-SIV, CCM) use it.
#[must_use]
pub(crate) fn resolve_aad(
    data_encryption_algorithm: DataEncryptionAlgorithm,
    aad: Option<Vec<u8>>,
) -> Vec<u8> {
    match data_encryption_algorithm {
        DataEncryptionAlgorithm::AesCbc => vec![],
        DataEncryptionAlgorithm::AesGcm => aad.unwrap_or_default(),
        #[cfg(feature = "non-fips")]
        DataEncryptionAlgorithm::Chacha20Poly1305
        | DataEncryptionAlgorithm::AesGcmSiv
        | DataEncryptionAlgorithm::AesCcm => aad.unwrap_or_default(),
        // XTS (SP 800-38E), CTR, CFB and OFB (SP 800-38A) authenticate nothing
        #[cfg(feature = "non-fips")]
        DataEncryptionAlgorithm::AesXts
        | DataEncryptionAlgorithm::AesCtr
        | DataEncryptionAlgorithm::AesCfb
        | DataEncryptionAlgorithm::AesOfb => vec![],
        #[cfg(feature = "non-fips")]
        DataEncryptionAlgorithm::AriaGcm => aad.unwrap_or_default(),
        #[cfg(feature = "non-fips")]
        DataEncryptionAlgorithm::CamelliaCbc
        | DataEncryptionAlgorithm::AriaCbc
        | DataEncryptionAlgorithm::Sm4Cbc => vec![],
    }
}

/// Refuse algorithms the client cannot run itself (envelope encryption).
fn ensure_client_side(data_encryption_algorithm: DataEncryptionAlgorithm) -> KmsCliResult<()> {
    if data_encryption_algorithm.is_server_side_only() {
        return Err(server_side_only_error(data_encryption_algorithm));
    }
    Ok(())
}

fn server_side_only_error(data_encryption_algorithm: DataEncryptionAlgorithm) -> KmsCliError {
    KmsCliError::Default(format!(
        "{data_encryption_algorithm} is server-side only: it cannot be used with \
         --key-encryption-algorithm"
    ))
}

/// Build a `SymCipher` from the data encryption algorithm and the DEK length.
pub(crate) fn build_cipher(
    data_encryption_algorithm: DataEncryptionAlgorithm,
    dek_len: usize,
) -> KmsCliResult<SymCipher> {
    ensure_client_side(data_encryption_algorithm)?;
    let cryptographic_parameters: CryptographicParameters = data_encryption_algorithm.into();
    SymCipher::from_algorithm_and_key_size(
        cryptographic_parameters
            .cryptographic_algorithm
            .ok_or_else(|| {
                KmsCliError::Default(
                    "No data encryption cryptographic algorithm specified".to_owned(),
                )
            })?,
        cryptographic_parameters.block_cipher_mode,
        dek_len,
    )
    .map_err(Into::into)
}

/// Generate a random Data Encryption Key (DEK) with the appropriate size
/// for the given data encryption algorithm.
pub(crate) fn generate_dek(
    rng: &KmsRng,
    data_encryption_algorithm: DataEncryptionAlgorithm,
) -> KmsCliResult<Zeroizing<Vec<u8>>> {
    let cipher = match data_encryption_algorithm {
        DataEncryptionAlgorithm::AesGcm => SymCipher::Aes256Gcm,
        DataEncryptionAlgorithm::AesCbc => SymCipher::Aes256Cbc,
        #[cfg(feature = "non-fips")]
        DataEncryptionAlgorithm::AesXts => SymCipher::Aes256Xts,
        #[cfg(feature = "non-fips")]
        DataEncryptionAlgorithm::Chacha20Poly1305 => SymCipher::Chacha20Poly1305,
        #[cfg(feature = "non-fips")]
        DataEncryptionAlgorithm::AesGcmSiv => SymCipher::Aes256Gcm,
        #[cfg(feature = "non-fips")]
        DataEncryptionAlgorithm::AesCtr => SymCipher::Aes256Ctr,
        #[cfg(feature = "non-fips")]
        DataEncryptionAlgorithm::AesCfb => SymCipher::Aes256Cfb,
        #[cfg(feature = "non-fips")]
        DataEncryptionAlgorithm::AesOfb => SymCipher::Aes256Ofb,
        #[cfg(feature = "non-fips")]
        DataEncryptionAlgorithm::AesCcm => SymCipher::Aes256Ccm,
        #[cfg(feature = "non-fips")]
        DataEncryptionAlgorithm::CamelliaCbc
        | DataEncryptionAlgorithm::AriaCbc
        | DataEncryptionAlgorithm::AriaGcm
        | DataEncryptionAlgorithm::Sm4Cbc => {
            return Err(server_side_only_error(data_encryption_algorithm));
        }
    };
    Ok(random_key(rng, cipher)?)
}
