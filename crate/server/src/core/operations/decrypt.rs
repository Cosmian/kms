use std::borrow::Cow;

#[cfg(feature = "non-fips")]
use cosmian_kms_server_database::reexport::cosmian_kms_crypto::{
    crypto::{
        DecryptionSystem, cover_crypt::decryption::CovercryptDecryption,
        elliptic_curves::ecies::ecies_decrypt, fpe::decrypt_fpe,
        rsa::ckm_rsa_pkcs::ckm_rsa_pkcs_decrypt,
    },
    reexport::cosmian_cover_crypt::api::Covercrypt,
};
use cosmian_kms_server_database::reexport::{
    cosmian_kmip::{
        LenDisplay,
        kmip_0::kmip_types::{
            BlockCipherMode, CryptographicUsageMask, ErrorReason, PaddingMethod, State,
        },
        kmip_2_1::{
            KmipOperation,
            extra::BulkData,
            kmip_objects::{Object, ObjectType},
            kmip_operations::{Decrypt, DecryptResponse},
            kmip_types::{
                CryptographicAlgorithm, CryptographicParameters, KeyFormatType, UniqueIdentifier,
            },
        },
    },
    cosmian_kms_crypto::{
        crypto::{
            rsa::{
                ckm_rsa_aes_key_wrap::ckm_rsa_aes_key_unwrap,
                ckm_rsa_pkcs_oaep::ckm_rsa_pkcs_oaep_key_decrypt, default_cryptographic_parameters,
            },
            symmetric::symmetric_ciphers::{Mode, StreamCipher, SymCipher, decrypt as sym_decrypt},
        },
        openssl::kmip_private_key_to_openssl,
    },
    cosmian_kms_interfaces::{CryptoAlgorithm, ObjectWithMetadata},
};
use cosmian_logger::{debug, trace};
use openssl::pkey::{Id, PKey, Private};
use zeroize::Zeroizing;

use super::{
    encrypt::{
        chacha20_key_parameters, chacha20_nonce_length, ensure_cipher_matches_key,
        ensure_multi_part_cipher, openssl_padding, padding_method,
        reject_iv_construction_parameters, tag_length,
    },
    pgp_ops,
};
#[cfg(feature = "non-fips")]
use crate::core::operations::algorithm_policy::enforce_ecies_fixed_suite_for_attributes;
use crate::{
    config::ServerParams,
    core::{
        KMS,
        operations::{
            CryptoOpSpec, KeysetMode,
            key_ops::multi_part::{FixedFields, Part, StreamOwner, reject_multi_part_for_oracle},
        },
        wrapping::refuse_distribution_kek,
    },
    error::KmsError,
    middlewares::UserId,
    result::KResult,
};

const EMPTY_SLICE: &[u8] = &[];

/// Marker type for the Decrypt operation's key selection requirements.
pub(crate) struct DecryptOp;

impl CryptoOpSpec for DecryptOp {
    type Request = Decrypt;
    type Response = DecryptResponse;

    const KMIP_OP: KmipOperation = KmipOperation::Decrypt;
    const OP_NAME: &'static str = "Decrypt";

    fn unique_identifier(request: &Self::Request) -> Option<&UniqueIdentifier> {
        request.unique_identifier.as_ref()
    }

    fn keyset_mode() -> KeysetMode {
        KeysetMode::TryEach
    }

    /// A keyset walk keeps the first key that decrypts: only modes that reject a wrong key
    /// (authenticated encryption, key wrap, RSA OAEP) may walk. CBC/ECB/CTR/… or PKCS#1 v1.5
    /// with a wrong key can return garbage as if it were the plaintext.
    fn check_keyset_walk(owm: &ObjectWithMetadata, request: &Self::Request) -> KResult<()> {
        let requested = request.cryptographic_parameters.as_ref();
        let stored = owm.attributes().cryptographic_parameters.as_ref();
        let algorithm = requested
            .and_then(|cp| cp.cryptographic_algorithm)
            .or_else(|| stored.and_then(|cp| cp.cryptographic_algorithm))
            .or_else(|| owm.attributes().cryptographic_algorithm);
        let mode = requested
            .and_then(|cp| cp.block_cipher_mode)
            .or_else(|| stored.and_then(|cp| cp.block_cipher_mode));
        let padding = requested
            .and_then(|cp| cp.padding_method)
            .or_else(|| stored.and_then(|cp| cp.padding_method));
        let authenticated_mode = mode.is_none_or(|mode| {
            matches!(
                mode,
                BlockCipherMode::GCM
                    | BlockCipherMode::GCMSIV
                    | BlockCipherMode::CCM
                    | BlockCipherMode::AEAD
                    | BlockCipherMode::AESKeyWrapPadding
                    | BlockCipherMode::NISTKeyWrap
                    | BlockCipherMode::LegacyNISTKeyWrap
            )
        });
        if authenticated_mode
            && padding != Some(PaddingMethod::PKCS1v15)
            && !matches!(
                algorithm,
                Some(CryptographicAlgorithm::ChaCha20 | CryptographicAlgorithm::FPE_FF1)
            )
        {
            return Ok(());
        }
        Err(KmsError::Kmip21Error(
            ErrorReason::Feature_Not_Supported,
            format!(
                "Decrypt: a keyset name can only be decrypted with an authenticated mode (AES \
                 GCM, GCM-SIV, CCM, key wrap, RSA OAEP); address one generation (`name@N`) to \
                 decrypt with {algorithm:?} / {mode:?} / {padding:?}"
            ),
        ))
    }

    /// Decrypt accepts Active, Deactivated, and Compromised keys per KMIP 2.1 §3.31:
    /// "The object SHALL NOT be used for applying cryptographic protection [...]
    /// The object SHOULD only be used to process cryptographically-protected information."
    fn accepted_states() -> &'static [State] {
        &[State::Active, State::Deactivated, State::Compromised]
    }

    fn usage_data_len(request: &Self::Request) -> usize {
        request.data.as_ref().map_or(0, Vec::len)
    }

    fn is_key_eligible(owm: &ObjectWithMetadata, vendor_id: &str) -> bool {
        match owm.object() {
            Object::SymmetricKey { .. } | Object::PGPKey { .. } => {
                owm.has_usage_mask(CryptographicUsageMask::Decrypt, false)
            }
            Object::PrivateKey { .. } => {
                owm.has_usage_mask(CryptographicUsageMask::Decrypt, false)
                    && private_key_policy_allows_decrypt(owm, vendor_id)
            }
            _ => false,
        }
    }

    fn map_selection_error(
        e: KmsError,
        unique_identifier: &UniqueIdentifier,
        user: &UserId,
    ) -> KmsError {
        match e {
            KmsError::ItemNotFound(_) => KmsError::ItemNotFound(format!(
                "Decrypt: failed to retrieve the key: {unique_identifier}"
            )),
            KmsError::Unauthorized(_) => KmsError::Unauthorized(format!(
                "Decrypt: the user {user} does not have the permission to decrypt using the key: \
                 {unique_identifier}"
            )),
            other => other,
        }
    }

    fn execute_local(
        kms: &KMS,
        owm: &ObjectWithMetadata,
        request: &Self::Request,
        user: &UserId,
    ) -> KResult<Self::Response> {
        let part = Part::classify(
            request.init_indicator,
            request.final_indicator,
            request.correlation_value.as_deref(),
        )?;
        if part.is_multi_part() {
            return decrypt_multi_part(kms, owm, request, part, user);
        }
        let data = request.data.as_ref().ok_or_else(|| {
            KmsError::InvalidRequest("Decrypt: data to decrypt must be provided".to_owned())
        })?;
        BulkData::deserialize(data).map_or_else(
            |_| decrypt_single(owm, &kms.params, request),
            |bulk_data| decrypt_bulk(owm, &kms.params, request, bulk_data),
        )
    }

    async fn execute_oracle(
        kms: &KMS,
        request: &Self::Request,
        uid: &str,
        prefix: &str,
    ) -> KResult<Self::Response> {
        decrypt_with_oracle(kms, request, uid, prefix, None).await
    }

    async fn execute_oracle_for_keyset(
        kms: &KMS,
        request: &Self::Request,
        owm: &ObjectWithMetadata,
        prefix: &str,
    ) -> KResult<Self::Response> {
        // Never fall back to CBC / PKCS#1 v1.5 on tokens without GCM / OAEP support.
        let default = match owm.object().object_type() {
            ObjectType::SymmetricKey => CryptoAlgorithm::AesGcm,
            ObjectType::PrivateKey => CryptoAlgorithm::RsaOaepSha256,
            _ => {
                return Err(KmsError::Kmip21Error(
                    ErrorReason::Invalid_Object_Type,
                    "Decrypt: an HSM keyset requires an AES key or RSA private key".to_owned(),
                ));
            }
        };
        decrypt_with_oracle(kms, request, owm.id(), prefix, Some(default)).await
    }
}

/// A Covercrypt secret key is eligible only when its access policy resolves.
#[cfg(feature = "non-fips")]
fn private_key_policy_allows_decrypt(owm: &ObjectWithMetadata, vendor_id: &str) -> bool {
    use cosmian_kms_server_database::reexport::cosmian_kms_crypto::crypto::access_policy_from_attributes;
    let attributes = owm
        .object()
        .attributes()
        .unwrap_or_else(|_| owm.attributes());
    attributes.key_format_type != Some(KeyFormatType::CoverCryptSecretKey)
        || access_policy_from_attributes(vendor_id, attributes).is_ok()
}

/// FIPS builds have no Covercrypt keys, so no access policy applies.
#[cfg(not(feature = "non-fips"))]
const fn private_key_policy_allows_decrypt(_owm: &ObjectWithMetadata, _vendor_id: &str) -> bool {
    true
}

/// Decrypt on the token; a keyset walk supplies an authenticated default algorithm.
async fn decrypt_with_oracle(
    kms: &KMS,
    request: &Decrypt,
    uid: &str,
    prefix: &str,
    default: Option<CryptoAlgorithm>,
) -> KResult<DecryptResponse> {
    reject_multi_part_for_oracle(
        "Decrypt",
        Part::classify(
            request.init_indicator,
            request.final_indicator,
            request.correlation_value.as_deref(),
        )?,
    )?;
    let ciphertext = request.data.as_deref().ok_or_else(|| {
        KmsError::InvalidRequest("Decrypt: data to decrypt must be provided".to_owned())
    })?;
    let nonce = request
        .i_v_counter_nonce
        .as_deref()
        .map_or(&[][..], Vec::as_slice);
    let tag = request
        .authenticated_encryption_tag
        .as_deref()
        .map_or(&[][..], Vec::as_slice);
    let mut data = Vec::with_capacity(nonce.len() + ciphertext.len() + tag.len());
    data.extend_from_slice(nonce);
    data.extend_from_slice(ciphertext);
    data.extend_from_slice(tag);
    let algorithm = request
        .cryptographic_parameters
        .as_ref()
        .and_then(|cp| CryptoAlgorithm::from_kmip(cp).transpose())
        .transpose()?
        .or(default);
    debug!(
        "Decryption Oracle for prefix: {prefix}, total ciphertext is {} bytes long",
        data.len()
    );
    let oracles = kms.crypto_oracles.read().await;
    let oracle = oracles.get(prefix).ok_or_else(|| {
        KmsError::InvalidRequest(format!(
            "Decrypt: unknown decryption oracle prefix: {prefix}"
        ))
    })?;
    // Only a key-wrap mode can open a wrapped key: other modes cost no extra HSM call.
    if matches!(
        algorithm,
        Some(CryptoAlgorithm::AesKeyWrap | CryptoAlgorithm::AesKeyWrapPad)
    ) {
        refuse_distribution_kek(oracle.as_ref(), uid).await?;
    }
    let cleartext = oracle
        .decrypt(
            uid,
            &data,
            algorithm,
            request
                .authenticated_encryption_additional_data
                .as_deref()
                .map(Vec::as_slice),
        )
        .await?;
    Ok(DecryptResponse {
        unique_identifier: UniqueIdentifier::TextString(uid.to_owned()),
        data: Some(cleartext.into()),
        correlation_value: request.correlation_value.clone(),
    })
}

pub(crate) async fn decrypt(
    kms: &KMS,
    request: Decrypt,
    user: &UserId,
) -> KResult<DecryptResponse> {
    trace!(
        "Decrypt: uid={:?}, data: {}",
        request.unique_identifier,
        request.data.len_display()
    );
    Box::pin(kms.perform_crypto_operation::<DecryptOp>(request, user)).await
}

fn decrypt_bulk(
    owm: &ObjectWithMetadata,
    server_params: &ServerParams,
    request: &Decrypt,
    bulk_data: BulkData,
) -> KResult<DecryptResponse> {
    debug!(
        "decrypt_bulk: ==> decrypting {} ciphertexts",
        bulk_data.len()
    );
    let key_block = owm.object().key_block()?;
    let mut plaintexts = Vec::with_capacity(bulk_data.len());

    match &key_block.key_format_type {
        #[cfg(feature = "non-fips")]
        KeyFormatType::CoverCryptSecretKey => {
            // The encapsulation shared by the items is opened once, not once per item.
            plaintexts =
                CovercryptDecryption::instantiate(Covercrypt::default(), owm.id(), owm.object())?
                    .decrypt_bulk(
                    &bulk_data,
                    request
                        .authenticated_encryption_additional_data
                        .as_deref()
                        .map(Vec::as_slice),
                )?;
        }

        KeyFormatType::TransparentECPrivateKey
        | KeyFormatType::TransparentRSAPrivateKey
        | KeyFormatType::PKCS1
        | KeyFormatType::PKCS8 => {
            // Clone the request once, then only swap the `data` field per ciphertext
            // to avoid cloning the whole Decrypt request on every iteration.
            let mut request = request.clone();
            for mut ciphertext in <BulkData as Into<Vec<Zeroizing<Vec<u8>>>>>::into(bulk_data) {
                request.data = Some(std::mem::take(&mut *ciphertext));
                let response = decrypt_with_private_key(owm, &request, server_params)?;
                plaintexts.push(response.data.unwrap_or_default().into_zeroizing());
            }
        }

        KeyFormatType::TransparentSymmetricKey | KeyFormatType::Raw => {
            let (key_bytes, sym_cipher) = get_aead_and_key(owm, request)?;
            reject_iv_construction_parameters(
                DecryptOp::OP_NAME,
                sym_cipher,
                request.cryptographic_parameters.as_ref(),
                None,
            )?;
            let chacha20_pin = if sym_cipher.is_chacha20() {
                chacha20_key_parameters(owm.object(), owm.attributes())?
            } else {
                None
            };
            let nonce_size = if sym_cipher.is_chacha20() {
                chacha20_nonce_length(
                    request.cryptographic_parameters.as_ref(),
                    chacha20_pin,
                    None,
                )?
            } else {
                sym_cipher.nonce_size()
            };
            for nonce_ciphertext_tag in <BulkData as Into<Vec<Zeroizing<Vec<u8>>>>>::into(bulk_data)
            {
                if nonce_ciphertext_tag.len() < nonce_size + sym_cipher.tag_size() {
                    return Err(KmsError::InvalidRequest(
                        "Decrypt bulk: invalid nonce/ciphertext/tag length".to_owned(),
                    ));
                }
                let nonce = &nonce_ciphertext_tag.get(0..nonce_size).ok_or_else(|| {
                    KmsError::ServerError(
                        "Decrypt bulk: indexing slicing failed for nonce".to_owned(),
                    )
                })?;
                if sym_cipher.is_chacha20() {
                    chacha20_nonce_length(
                        request.cryptographic_parameters.as_ref(),
                        chacha20_pin,
                        Some(nonce),
                    )?;
                }
                let ciphertext = &nonce_ciphertext_tag
                    .get(nonce_size..nonce_ciphertext_tag.len() - sym_cipher.tag_size())
                    .ok_or_else(|| {
                        KmsError::ServerError(
                            "Decrypt bulk: indexing slicing failed for ciphertext".to_owned(),
                        )
                    })?;
                let tag = nonce_ciphertext_tag
                    .get(nonce_ciphertext_tag.len() - sym_cipher.tag_size()..)
                    .ok_or_else(|| {
                        KmsError::ServerError(
                            "Decrypt bulk: indexing slicing failed for tag".to_owned(),
                        )
                    })?;
                let padding_method = request
                    .cryptographic_parameters
                    .as_ref()
                    .and_then(|cp| cp.padding_method)
                    .unwrap_or(PaddingMethod::PKCS5);
                let plaintext = sym_decrypt(
                    sym_cipher,
                    key_bytes,
                    nonce,
                    &[],
                    ciphertext,
                    tag,
                    Some(padding_method),
                )?;
                plaintexts.push(plaintext);
            }
        }

        other => {
            return Err(KmsError::NotSupported(format!(
                "decryption with keys of format: {other}"
            )));
        }
    }

    debug!(
        "decrypt_bulk: ==> decrypted {} plaintexts",
        plaintexts.len()
    );
    Ok(DecryptResponse {
        unique_identifier: UniqueIdentifier::TextString(owm.id().to_owned()),
        data: Some(BulkData::new(plaintexts).serialize()?.into()),
        correlation_value: request.correlation_value.clone(),
    })
}

fn decrypt_single(
    owm: &ObjectWithMetadata,
    server_params: &crate::config::ServerParams,
    request: &Decrypt,
) -> KResult<DecryptResponse> {
    trace!("Extracting key block for decryption to identify key format type...");
    if let Object::PGPKey { .. } = owm.object() {
        return pgp_ops::pgp_decrypt(owm, request);
    }
    let key_block = owm.object().key_block()?;
    match &key_block.key_format_type {
        #[cfg(feature = "non-fips")]
        KeyFormatType::ConfigurableKEMSecretKey => {
            use cosmian_kms_server_database::reexport::cosmian_kms_crypto::crypto::kem::{
                kem_decaps, kem_key_components,
            };

            use crate::core::operations::algorithm_policy::enforce_kmip_algorithm_policy_for_kem_components;

            let (dk_bytes, _) = owm.object().key_block()?.key_bytes_and_attributes()?;
            enforce_kmip_algorithm_policy_for_kem_components(
                server_params,
                "Decrypt",
                owm.id(),
                kem_key_components(&dk_bytes)?,
            )?;
            let enc = request
                .data
                .as_ref()
                .ok_or_else(|| KmsError::InvalidRequest("missing KEM encapsulation".to_owned()))?;
            let key = kem_decaps(&dk_bytes, enc)?;
            Ok(DecryptResponse {
                unique_identifier: UniqueIdentifier::TextString(owm.id().to_owned()),
                data: Some(key.into()),
                correlation_value: None,
            })
        }
        #[cfg(feature = "non-fips")]
        KeyFormatType::CoverCryptSecretKey => decrypt_with_covercrypt(owm, request),

        KeyFormatType::TransparentECPrivateKey
        | KeyFormatType::TransparentRSAPrivateKey
        | KeyFormatType::PKCS1
        | KeyFormatType::PKCS8
        | KeyFormatType::Raw => {
            // Check for KEM: if the key's algorithm is ML-KEM or hybrid KEM, perform decapsulation
            // instead of standard decryption.
            {
                let key_algo = key_block
                    .cryptographic_algorithm()
                    .copied()
                    .or_else(|| owm.attributes().cryptographic_algorithm);
                if matches!(
                    key_algo,
                    Some(
                        CryptographicAlgorithm::MLKEM_512
                            | CryptographicAlgorithm::MLKEM_768
                            | CryptographicAlgorithm::MLKEM_1024
                    )
                ) {
                    use cosmian_kms_server_database::reexport::cosmian_kms_crypto::crypto::pqc::ml_kem::ml_kem_decapsulate;
                    let ciphertext = request.data.as_ref().ok_or_else(|| {
                        KmsError::InvalidRequest(
                            "Decrypt ML-KEM: ciphertext (encapsulation) must be provided"
                                .to_owned(),
                        )
                    })?;
                    let (priv_bytes, _) = key_block.key_bytes_and_attributes()?;
                    let shared_secret = ml_kem_decapsulate(&priv_bytes, ciphertext)?;
                    return Ok(DecryptResponse {
                        unique_identifier: UniqueIdentifier::TextString(owm.id().to_owned()),
                        data: Some(shared_secret.into()),
                        correlation_value: request.correlation_value.clone(),
                    });
                }
                if let Some(
                    algo @ (CryptographicAlgorithm::X25519MLKEM768
                    | CryptographicAlgorithm::X448MLKEM1024),
                ) = key_algo
                {
                    use cosmian_kms_server_database::reexport::cosmian_kms_crypto::crypto::pqc::hybrid_kem::hybrid_kem_decapsulate;
                    let ciphertext = request.data.as_ref().ok_or_else(|| {
                        KmsError::InvalidRequest(
                            "Decrypt hybrid KEM: ciphertext (encapsulation) must be provided"
                                .to_owned(),
                        )
                    })?;
                    let (priv_bytes, _) = key_block.key_bytes_and_attributes()?;
                    let shared_secret = hybrid_kem_decapsulate(algo, &priv_bytes, ciphertext)?;
                    return Ok(DecryptResponse {
                        unique_identifier: UniqueIdentifier::TextString(owm.id().to_owned()),
                        data: Some(shared_secret.into()),
                        correlation_value: request.correlation_value.clone(),
                    });
                }
            }

            // Raw format can be either a private key or a symmetric key;
            // route symmetric keys to the correct handler.
            if matches!(owm.object(), Object::SymmetricKey { .. }) {
                return decrypt_single_with_symmetric_key(owm, request)?;
            }

            trace!(
                "matching on public key format type: {:?}",
                key_block.key_format_type
            );
            decrypt_with_private_key(owm, request, server_params)
        }

        KeyFormatType::TransparentSymmetricKey => decrypt_single_with_symmetric_key(owm, request)?,

        other => Err(KmsError::NotSupported(format!(
            "decryption with keys of format: {other}"
        ))),
    }
}

#[cfg(feature = "non-fips")]
fn decrypt_with_covercrypt(
    owm: &ObjectWithMetadata,
    request: &Decrypt,
) -> Result<DecryptResponse, KmsError> {
    trace!("key id {}", owm.id());
    CovercryptDecryption::instantiate(Covercrypt::default(), owm.id(), owm.object())?
        .decrypt(request)
        .map_err(Into::into)
}

/// Decrypt with the FPE-FF1 algorithm.
#[cfg(feature = "non-fips")]
fn decrypt_fpe_ff1(
    owm: &ObjectWithMetadata,
    request: &Decrypt,
) -> Result<DecryptResponse, KmsError> {
    let ciphertext = request.data.as_ref().ok_or_else(|| {
        KmsError::InvalidRequest("Decrypt: data to decrypt must be provided".to_owned())
    })?;
    let plaintext = decrypt_fpe(
        owm.object().key_block()?.key_bytes_ref()?,
        ciphertext,
        request
            .authenticated_encryption_additional_data
            .as_deref()
            .map(Vec::as_slice),
        request.i_v_counter_nonce.as_deref().map(Vec::as_slice),
    )
    .map_err(|e| KmsError::CryptographicError(format!("FPE decrypt failed: {e}")))?;
    Ok(DecryptResponse {
        unique_identifier: UniqueIdentifier::TextString(owm.id().to_owned()),
        data: Some(plaintext.into()),
        correlation_value: request.correlation_value.clone(),
    })
}

/// FPE-FF1 is not an approved algorithm: refused in FIPS mode.
#[cfg(not(feature = "non-fips"))]
fn decrypt_fpe_ff1(
    _owm: &ObjectWithMetadata,
    _request: &Decrypt,
) -> Result<DecryptResponse, KmsError> {
    Err(KmsError::NotSupported(
        "FPE_FF1 decryption is not supported in FIPS mode".to_owned(),
    ))
}

fn decrypt_single_with_symmetric_key(
    owm: &ObjectWithMetadata,
    request: &Decrypt,
) -> Result<Result<DecryptResponse, KmsError>, KmsError> {
    let key_block = owm.object().key_block()?;
    let stored_cp = owm.attributes().cryptographic_parameters.as_ref();
    let req_cp = request.cryptographic_parameters.as_ref();
    let cryptographic_algorithm = req_cp
        .and_then(|cp| cp.cryptographic_algorithm)
        .or_else(|| stored_cp.and_then(|cp| cp.cryptographic_algorithm))
        .or_else(|| key_block.cryptographic_algorithm().copied())
        .unwrap_or(CryptographicAlgorithm::AES);

    if cryptographic_algorithm == CryptographicAlgorithm::FPE_FF1 {
        return Ok(decrypt_fpe_ff1(owm, request));
    }

    let ciphertext = request.data.as_ref().ok_or_else(|| {
        KmsError::InvalidRequest(
            "Decrypt single with symmetric key: data to decrypt must be provided".to_owned(),
        )
    })?;
    let (key_bytes, aead) = get_aead_and_key(owm, request)?;
    reject_iv_construction_parameters(DecryptOp::OP_NAME, aead, req_cp, None)?;
    trace!(
        "got key bytes of length: {}, aead: {:?}. Proceeding to get the nonce...",
        key_bytes.len(),
        aead
    );
    let provided = request.i_v_counter_nonce.as_deref().map(Vec::as_slice);
    let nonce_storage = if aead.is_chacha20() {
        chacha20_decryption_nonce(
            req_cp,
            chacha20_key_parameters(owm.object(), owm.attributes())?,
            provided,
        )?
    } else {
        decryption_nonce(provided, aead)?
    };
    let nonce: &[u8] = nonce_storage.as_ref();
    let aad = request
        .authenticated_encryption_additional_data
        .as_deref()
        .map_or(EMPTY_SLICE, Vec::as_slice);
    let tag = request
        .authenticated_encryption_tag
        .as_deref()
        .map_or(EMPTY_SLICE, Vec::as_slice);
    check_decryption_tag(req_cp, aead, tag)?;
    let padding_method = padding_method(request.cryptographic_parameters.as_ref(), aead);
    if aead.nonce_size() == 0 {
        trace!(
            "ciphertext (ECB): {} bytes, aad: {} bytes, padding_method: {padding_method:?}",
            ciphertext.len(),
            aad.len()
        );
    } else {
        trace!(
            "ciphertext: {} bytes, nonce: {} bytes, aad: {} bytes, tag: {} bytes, \
             padding_method: {padding_method:?}",
            ciphertext.len(),
            nonce.len(),
            aad.len(),
            tag.len()
        );
    }
    let plaintext = sym_decrypt(
        aead,
        key_bytes,
        nonce,
        aad,
        ciphertext,
        tag,
        Some(padding_method),
    )?;
    trace!("plaintext length: {} bytes", plaintext.len());
    Ok(Ok(DecryptResponse {
        unique_identifier: UniqueIdentifier::TextString(owm.id().to_owned()),
        data: Some(plaintext.into()),
        correlation_value: request.correlation_value.clone(),
    }))
}

/// IV/Counter/Nonce of a symmetric decryption (KMIP 2.1 §6.1.11):
/// - not used by the cipher (ECB)  → none;
/// - absent                        → `Missing Initialization Vector` (message `missing-iv`);
/// - present but empty             → all-zero IV (some clients send this to request a zero IV);
/// - correct length, or any for GCM → used as-is (OpenSSL derives J0 for non-96-bit IVs);
/// - wrong length                  → `Invalid Field` (message `invalid-iv-length`).
fn decryption_nonce(provided: Option<&[u8]>, cipher: SymCipher) -> KResult<Cow<'_, [u8]>> {
    if cipher.nonce_size() == 0 {
        return Ok(Cow::Borrowed(EMPTY_SLICE));
    }
    match provided {
        None => Err(KmsError::Kmip21Error(
            ErrorReason::Missing_Initialization_Vector,
            "missing-iv".to_owned(),
        )),
        Some([]) => Ok(Cow::Owned(vec![0_u8; cipher.nonce_size()])),
        Some(iv) if iv.len() == cipher.nonce_size() || cipher.allows_variable_nonce() => {
            Ok(Cow::Borrowed(iv))
        }
        Some(iv) => Err(KmsError::Kmip21Error(
            ErrorReason::Invalid_Field,
            format!(
                "invalid-iv-length: expected {} got {}",
                cipher.nonce_size(),
                iv.len()
            ),
        )),
    }
}

/// IV/Counter/Nonce of a pure `ChaCha20` decryption: like [`decryption_nonce`], with the nonce
/// length rules of [`chacha20_nonce_length`].
fn chacha20_decryption_nonce<'a>(
    request: Option<&CryptographicParameters>,
    stored: Option<&CryptographicParameters>,
    provided: Option<&'a [u8]>,
) -> KResult<Cow<'a, [u8]>> {
    match provided {
        None => Err(KmsError::Kmip21Error(
            ErrorReason::Missing_Initialization_Vector,
            "missing-iv".to_owned(),
        )),
        Some([]) => {
            let zero = vec![0_u8; chacha20_nonce_length(request, stored, None)?];
            // An all-zero 12-byte nonce falls under the zero-prefix rule.
            chacha20_nonce_length(request, stored, Some(&zero))?;
            Ok(Cow::Owned(zero))
        }
        Some(iv) => {
            chacha20_nonce_length(request, stored, Some(iv))?;
            Ok(Cow::Borrowed(iv))
        }
    }
}

/// Authenticated Encryption Tag of a decryption (KMIP 2.1 §6.1.11, Table 198).
///
/// A non-empty tag on a cipher without one (CBC, ECB, XTS, CTR, CFB, OFB, pure `ChaCha20`,
/// key wrap) is an `Invalid Field`: ignoring it would hide a wrong mode, such as a KMIP 1.0–1.2
/// Decrypt whose last 16 bytes were split off as a GCM tag, and return truncated plaintext.
///
/// A declared `Tag Length` must be valid for the cipher (`Bad Cryptographic Parameters`) and
/// equal the supplied tag's length; a supplied tag must be `min_tag_size()..=tag_size()` bytes
/// (12 to 16 for GCM): shorter tags make forgeries cheap (`Invalid Field`). A missing tag is
/// left to the cipher, which fails with `Cryptographic Failure`.
fn check_decryption_tag(
    cp: Option<&CryptographicParameters>,
    cipher: SymCipher,
    tag: &[u8],
) -> KResult<()> {
    if cipher.tag_size() == 0 {
        if tag.is_empty() {
            return Ok(());
        }
        return Err(KmsError::Kmip21Error(
            ErrorReason::Invalid_Field,
            format!("Decrypt: {cipher:?} takes no Authenticated Encryption Tag"),
        ));
    }
    let declared = tag_length(cp, cipher)?;
    if !tag.is_empty()
        && (declared.is_some_and(|len| len != tag.len())
            || cipher.check_tag_length(tag.len()).is_err())
    {
        return Err(KmsError::Kmip21Error(
            ErrorReason::Invalid_Field,
            format!(
                "Decrypt: invalid Authenticated Encryption Tag length {} for {cipher:?} \
                 (declared Tag Length: {declared:?})",
                tag.len()
            ),
        ));
    }
    Ok(())
}

/// State of a multi-part decryption; the tag may come with the initial or the final part.
struct DecryptState {
    stream: StreamCipher,
    cipher: SymCipher,
    fixed: FixedFields,
    tag: Option<Vec<u8>>,
}

/// Multi-part symmetric decryption (KMIP 2.1 §6.1 and §6.1.11): the OpenSSL cipher context is
/// kept server-side under the Correlation Value; the tag is checked by the final part.
///
/// **Unauthenticated plaintext.** Every part returns the plaintext of its ciphertext at once,
/// as the KMIP mandatory profile requires (OASIS `CS-BC-M-GCM-3-21` expects plaintext in the
/// initial response). For AEAD ciphers (GCM, ChaCha20-Poly1305) that plaintext is therefore
/// released *before* the tag is verified: it is unauthenticated, and may have been tampered
/// with, until the final part succeeds. Clients must discard everything received when the final
/// part fails, or use single-part Decrypt, which verifies the tag before returning anything.
/// Any failure (including a wrong tag) drops the stream, so a failed operation cannot go on.
fn decrypt_multi_part(
    kms: &KMS,
    owm: &ObjectWithMetadata,
    request: &Decrypt,
    part: Part<'_>,
    user: &UserId,
) -> KResult<DecryptResponse> {
    let owner = StreamOwner {
        op: DecryptOp::OP_NAME,
        user,
        key_uid: owm.id(),
    };
    let (data, correlation_value) = kms.multi_part.run(
        &kms.rng,
        part,
        owner,
        || {
            if !matches!(owm.object(), Object::SymmetricKey { .. }) {
                return Err(KmsError::Kmip21Error(
                    ErrorReason::Feature_Not_Supported,
                    "Decrypt: multi-part decryption is only supported with symmetric keys"
                        .to_owned(),
                ));
            }
            let (key_bytes, cipher) = get_aead_and_key(owm, request)?;
            ensure_multi_part_cipher(DecryptOp::OP_NAME, cipher)?;
            reject_iv_construction_parameters(
                DecryptOp::OP_NAME,
                cipher,
                request.cryptographic_parameters.as_ref(),
                None,
            )?;
            let nonce = decryption_nonce(
                request.i_v_counter_nonce.as_deref().map(Vec::as_slice),
                cipher,
            )?;
            let padding = openssl_padding(padding_method(
                request.cryptographic_parameters.as_ref(),
                cipher,
            ))?;
            let aad = request
                .authenticated_encryption_additional_data
                .as_deref()
                .map_or(EMPTY_SLICE, Vec::as_slice);
            let mut stream = cipher.stream_cipher(Mode::Decrypt, key_bytes, &nonce, aad)?;
            stream.set_padding(padding);
            Ok(DecryptState {
                stream,
                cipher,
                fixed: FixedFields::new(request.cryptographic_parameters.as_ref(), &nonce, aad),
                tag: None,
            })
        },
        |state, last| {
            state.fixed.check(
                DecryptOp::OP_NAME,
                request.cryptographic_parameters.as_ref(),
                request.i_v_counter_nonce.as_deref().map(Vec::as_slice),
                request
                    .authenticated_encryption_additional_data
                    .as_deref()
                    .map(Vec::as_slice),
            )?;
            if let Some(tag) = &request.authenticated_encryption_tag {
                check_decryption_tag(state.fixed.cryptographic_parameters(), state.cipher, tag)?;
                state.tag = Some(tag.to_vec());
            }
            let mut output = Zeroizing::new(
                state
                    .stream
                    .update(request.data.as_deref().unwrap_or_default())?,
            );
            if last {
                let tag = if state.cipher.tag_size() == 0 {
                    EMPTY_SLICE
                } else {
                    state.tag.as_deref().ok_or_else(|| {
                        KmsError::Kmip21Error(
                            ErrorReason::Invalid_Field,
                            "Decrypt: the Authenticated Encryption Tag is required".to_owned(),
                        )
                    })?
                };
                let tail = Zeroizing::new(state.stream.finalize_decryption(tag)?);
                output.extend_from_slice(&tail);
            }
            Ok(output)
        },
    )?;
    Ok(DecryptResponse {
        unique_identifier: UniqueIdentifier::TextString(owm.id().to_owned()),
        data: (!data.is_empty()).then_some(data.into()),
        correlation_value,
    })
}

fn get_aead_and_key<'a>(
    owm: &'a ObjectWithMetadata,
    request: &Decrypt,
) -> Result<(&'a [u8], SymCipher), KmsError> {
    let key_block = owm.object().key_block()?;
    // Prevent FPE_FF1 keys from being misused for standard symmetric operations.
    // FPE_FF1 decryption is handled before this point; reaching here with an FPE_FF1
    // key means the caller explicitly requested a different algorithm, which is a misuse.
    if key_block.cryptographic_algorithm().copied() == Some(CryptographicAlgorithm::FPE_FF1) {
        return Err(KmsError::Kmip21Error(
            ErrorReason::Incompatible_Cryptographic_Usage_Mask,
            "an FPE_FF1 key may only be used for FPE_FF1 decrypt operations".to_owned(),
        ));
    }
    // recover the cryptographic algorithm from the request or the key block or default to AES
    let cryptographic_algorithm = request
        .cryptographic_parameters
        .as_ref()
        .and_then(|cp| cp.cryptographic_algorithm)
        .or_else(|| {
            owm.attributes()
                .cryptographic_parameters
                .as_ref()
                .and_then(|cp| cp.cryptographic_algorithm)
        })
        .unwrap_or_else(|| {
            key_block
                .cryptographic_algorithm()
                .copied()
                .unwrap_or(CryptographicAlgorithm::AES)
        });
    // Fallback to stored key block mode if request omitted it (e.g., ECB cases)
    let block_cipher_mode = request
        .cryptographic_parameters
        .as_ref()
        .and_then(|cp| cp.block_cipher_mode)
        .or_else(|| {
            owm.attributes()
                .cryptographic_parameters
                .as_ref()
                .and_then(|cp| cp.block_cipher_mode)
        });
    ensure_cipher_matches_key(
        key_block.cryptographic_algorithm().copied(),
        cryptographic_algorithm,
    )?;
    let key_bytes = key_block.key_bytes_ref()?;
    let aead = SymCipher::from_algorithm_and_key_size(
        cryptographic_algorithm,
        block_cipher_mode,
        key_bytes.len(),
    )?;
    Ok((key_bytes, aead))
}

fn decrypt_with_private_key(
    owm: &ObjectWithMetadata,
    request: &Decrypt,
    server_params: &ServerParams,
) -> KResult<DecryptResponse> {
    let ciphertext = request.data.as_ref().ok_or_else(|| {
        KmsError::InvalidRequest("Decrypt: data to decrypt must be provided".to_owned())
    })?;
    let private_key = kmip_private_key_to_openssl(owm.object())?;
    // Merge stored key cryptographic parameters with request-provided parameters.
    // Request overrides stored; if request absent, use stored.
    let stored_cp = owm.attributes().cryptographic_parameters.as_ref();
    let effective_cp =
        merge_cryptographic_parameters(stored_cp, request.cryptographic_parameters.as_ref());
    if let Some(cp) = &effective_cp {
        trace!(
            "effective RSA CP -> padding={:?} hashing={:?} mgf1={:?} label_len={}",
            cp.padding_method,
            cp.hashing_algorithm,
            cp.mask_generator_hashing_algorithm,
            cp.p_source.as_ref().map_or(0, std::vec::Vec::len)
        );
    } else {
        trace!("no effective cryptographic parameters; defaults will apply");
    }

    let plaintext = match private_key.id() {
        Id::RSA => decrypt_with_rsa(&private_key, effective_cp.as_ref(), ciphertext)?,
        Id::EC | Id::X25519 | Id::ED25519 => {
            decrypt_with_ecies(server_params, owm, &private_key, ciphertext)?
        }
        other => return Err(unsupported_private_key_type(other)),
    };
    Ok(DecryptResponse {
        unique_identifier: UniqueIdentifier::TextString(owm.id().to_owned()),
        data: Some(plaintext.into()),
        correlation_value: request.correlation_value.clone(),
    })
}

fn unsupported_private_key_type(id: Id) -> KmsError {
    KmsError::Kmip21Error(
        ErrorReason::Unsupported_Cryptographic_Parameters,
        format!("Decrypt with PKey: private key type not supported: {id:?}"),
    )
}

/// ECIES decryption, once the key passes the fixed-suite policy.
#[cfg(feature = "non-fips")]
fn decrypt_with_ecies(
    server_params: &ServerParams,
    owm: &ObjectWithMetadata,
    private_key: &PKey<Private>,
    ciphertext: &[u8],
) -> KResult<Zeroizing<Vec<u8>>> {
    enforce_ecies_fixed_suite_for_attributes(server_params, "Decrypt", owm.id(), owm.attributes())?;
    Ok(ecies_decrypt(private_key, ciphertext)?)
}

/// ECIES does not exist in a FIPS build.
#[cfg(not(feature = "non-fips"))]
fn decrypt_with_ecies(
    _server_params: &ServerParams,
    _owm: &ObjectWithMetadata,
    private_key: &PKey<Private>,
    _ciphertext: &[u8],
) -> KResult<Zeroizing<Vec<u8>>> {
    Err(unsupported_private_key_type(private_key.id()))
}

/// Merge stored (from key attributes) and request cryptographic parameters.
/// Request fields, when present, override stored ones; absent request uses stored.
fn merge_cryptographic_parameters(
    stored: Option<&CryptographicParameters>,
    request: Option<&CryptographicParameters>,
) -> Option<CryptographicParameters> {
    match (stored, request) {
        (None, None) => None,
        (Some(s), None) => Some(s.clone()),
        (None, Some(r)) => Some(r.clone()),
        (Some(s), Some(r)) => Some(CryptographicParameters {
            block_cipher_mode: r.block_cipher_mode.or(s.block_cipher_mode),
            padding_method: r.padding_method.or(s.padding_method),
            hashing_algorithm: r.hashing_algorithm.or(s.hashing_algorithm),
            key_role_type: r.key_role_type.or(s.key_role_type),
            digital_signature_algorithm: r
                .digital_signature_algorithm
                .or(s.digital_signature_algorithm),
            cryptographic_algorithm: r.cryptographic_algorithm.or(s.cryptographic_algorithm),
            random_iv: r.random_iv.or(s.random_iv),
            iv_length: r.iv_length.or(s.iv_length),
            tag_length: r.tag_length.or(s.tag_length),
            fixed_field_length: r.fixed_field_length.or(s.fixed_field_length),
            invocation_field_length: r.invocation_field_length.or(s.invocation_field_length),
            counter_length: r.counter_length.or(s.counter_length),
            initial_counter_value: r.initial_counter_value.or(s.initial_counter_value),
            salt_length: r.salt_length.or(s.salt_length),
            mask_generator: r.mask_generator.or(s.mask_generator),
            mask_generator_hashing_algorithm: r
                .mask_generator_hashing_algorithm
                .or(s.mask_generator_hashing_algorithm),
            p_source: r.p_source.clone().or_else(|| s.p_source.clone()),
            trailer_field: r.trailer_field.or(s.trailer_field),
        }),
    }
}

fn decrypt_with_rsa(
    private_key: &PKey<Private>,
    cryptographic_parameters: Option<&CryptographicParameters>,
    ciphertext: &[u8],
) -> KResult<Zeroizing<Vec<u8>>> {
    let (algorithm, padding, hashing_fn, _) =
        default_cryptographic_parameters(cryptographic_parameters);
    // MGF1 hash may be specified separately
    let (mgf1_hash_fn, label) = cryptographic_parameters.map_or((hashing_fn, None), |cp| {
        (
            cp.mask_generator_hashing_algorithm.unwrap_or(hashing_fn),
            cp.p_source.as_deref(),
        )
    });
    trace!(
        "algorithm: {:?}, padding: {:?}, hashing_fn: {:?}",
        algorithm, padding, hashing_fn
    );

    Ok(match (algorithm, padding) {
        (CryptographicAlgorithm::RSA, PaddingMethod::None) => {
            ckm_rsa_aes_key_unwrap(private_key, hashing_fn, ciphertext)?
        }
        (CryptographicAlgorithm::RSA, PaddingMethod::OAEP) => {
            ckm_rsa_pkcs_oaep_key_decrypt(private_key, hashing_fn, mgf1_hash_fn, label, ciphertext)?
        }
        #[cfg(feature = "non-fips")]
        (CryptographicAlgorithm::RSA, PaddingMethod::PKCS1v15) => {
            ckm_rsa_pkcs_decrypt(private_key, ciphertext)?
        }
        _ => {
            return Err(KmsError::Kmip21Error(
                ErrorReason::Unsupported_Cryptographic_Parameters,
                "Decrypt: algorithm or padding method not supported for RSA decryption".to_owned(),
            ));
        }
    })
}

#[cfg(test)]
#[expect(
    clippy::panic_in_result_fn,
    reason = "tests: a panic is the failure signal"
)]
mod tests {
    use cosmian_kms_server_database::reexport::{
        cosmian_kmip::{
            kmip_0::kmip_types::{BlockCipherMode, ErrorReason, State},
            kmip_2_1::{
                extra::{
                    BulkData,
                    tagging::{EMPTY_TAGS, VENDOR_ID_COSMIAN},
                },
                kmip_operations::{Decrypt, Encrypt, GetAttributes, ReKey},
                kmip_types::{
                    CryptographicAlgorithm, CryptographicParameters, UniqueIdentifier, UsageLimits,
                    UsageLimitsUnit,
                },
                requests::symmetric_key_create_request,
            },
        },
        cosmian_kms_crypto::crypto::symmetric::symmetric_ciphers::caller_gcm_iv_allowed,
        cosmian_kms_interfaces::GCM_MAX_INVOCATIONS,
    };
    use futures::future::join_all;

    use crate::{
        core::KMS, error::KmsError, middlewares::UserId, result::KResult,
        tests::test_utils::test_kms,
    };

    fn reason<T: std::fmt::Debug>(r: KResult<T>) -> Option<ErrorReason> {
        match r.unwrap_err() {
            KmsError::Kmip21Error(reason, _) => Some(reason),
            _ => None,
        }
    }

    fn gcm(tag_length: Option<i32>, iv_length: Option<i32>) -> CryptographicParameters {
        CryptographicParameters {
            cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
            block_cipher_mode: Some(BlockCipherMode::GCM),
            tag_length,
            iv_length,
            ..CryptographicParameters::default()
        }
    }

    fn decrypt(
        uid: &UniqueIdentifier,
        data: &[u8],
        iv: &[u8],
        tag: Option<&[u8]>,
        tag_length: Option<i32>,
    ) -> Decrypt {
        Decrypt {
            unique_identifier: Some(uid.clone()),
            cryptographic_parameters: Some(gcm(tag_length, None)),
            data: Some(data.to_vec()),
            i_v_counter_nonce: Some(iv.to_vec().into()),
            authenticated_encryption_tag: tag.map(<[u8]>::to_vec).map(Into::into),
            ..Decrypt::default()
        }
    }

    #[tokio::test]
    async fn test_aead_tag_and_iv_hardening() -> KResult<()> {
        let kms = test_kms().await?;
        let user = UserId::from("user");
        let create = symmetric_key_create_request(
            VENDOR_ID_COSMIAN,
            None,
            256,
            CryptographicAlgorithm::AES,
            EMPTY_TAGS,
            false,
            None,
        )?;
        let uid = kms.create(create, &user).await?.unique_identifier;
        let encrypt = |data: Vec<u8>, iv: Option<Vec<u8>>, iv_length: Option<i32>| Encrypt {
            unique_identifier: Some(uid.clone()),
            cryptographic_parameters: Some(gcm(None, iv_length)),
            data: Some(data.into()),
            i_v_counter_nonce: iv.map(Into::into),
            ..Encrypt::default()
        };

        let enc = kms
            .encrypt(encrypt(b"message".to_vec(), None, None), &user)
            .await?;
        let (ct, iv, tag) = (
            enc.data.unwrap(),
            enc.i_v_counter_nonce.unwrap(),
            enc.authenticated_encryption_tag.unwrap(),
        );

        // F1: truncated tags below 96 bits are refused, single-part and multi-part.
        for len in [1, 4, 8, 11] {
            let (short, _) = tag.split_at(len);
            let r = kms
                .decrypt(decrypt(&uid, &ct, &iv, Some(short), None), &user)
                .await;
            assert_eq!(reason(r), Some(ErrorReason::Invalid_Field), "{len}");
            let init = Decrypt {
                init_indicator: Some(true),
                ..decrypt(&uid, &ct, &iv, Some(short), None)
            };
            assert_eq!(
                reason(kms.decrypt(init, &user).await),
                Some(ErrorReason::Invalid_Field)
            );
        }
        // A 12-byte tag matching the declared Tag Length is accepted, a mismatch is not.
        let (tag12, _) = tag.split_at(12);
        let ok = kms
            .decrypt(decrypt(&uid, &ct, &iv, Some(tag12), Some(12)), &user)
            .await?;
        assert_eq!(ok.data.unwrap().as_slice(), b"message");
        let r = kms
            .decrypt(decrypt(&uid, &ct, &iv, Some(tag12), Some(16)), &user)
            .await;
        assert_eq!(reason(r), Some(ErrorReason::Invalid_Field));

        // F8: a later part cannot change the AAD; the failure aborts the stream.
        let init = Decrypt {
            init_indicator: Some(true),
            ..decrypt(&uid, &ct, &iv, Some(&tag), None)
        };
        let cv = kms.decrypt(init, &user).await?.correlation_value.unwrap();
        let next = |aad: Option<Vec<u8>>| Decrypt {
            unique_identifier: Some(uid.clone()),
            correlation_value: Some(cv.clone()),
            authenticated_encryption_additional_data: aad.map(Into::into),
            final_indicator: Some(true),
            ..Decrypt::default()
        };
        let r = kms.decrypt(next(Some(b"other".to_vec())), &user).await;
        assert_eq!(reason(r), Some(ErrorReason::Invalid_Field));
        let r = kms.decrypt(next(None), &user).await;
        assert_eq!(reason(r), Some(ErrorReason::Invalid_Correlation_Value));

        // F4: one supplied IV is never reused across bulk items.
        let bulk = BulkData::from(vec![b"a".to_vec(), b"b".to_vec()])
            .serialize()?
            .to_vec();
        let r = kms
            .encrypt(encrypt(bulk, Some(vec![0; 12]), None), &user)
            .await;
        assert_eq!(reason(r), Some(ErrorReason::Invalid_Field));

        // F5: IV Length is bounded before allocation; generated GCM IVs are >= 96 bits.
        for bits in [i32::MAX - 7, 1032, 64] {
            let r = kms
                .encrypt(encrypt(b"m".to_vec(), None, Some(bits)), &user)
                .await;
            assert_eq!(
                reason(r),
                Some(ErrorReason::Bad_Cryptographic_Parameters),
                "{bits}"
            );
        }
        let r = kms
            .encrypt(encrypt(b"m".to_vec(), None, Some(128)), &user)
            .await;
        if caller_gcm_iv_allowed() {
            assert_eq!(r?.i_v_counter_nonce.unwrap().len(), 16);
        } else {
            // the FIPS provider only generates 96-bit IVs
            assert_eq!(reason(r), Some(ErrorReason::Bad_Cryptographic_Parameters));
        }
        Ok(())
    }

    /// AES-GCM IVs are generated by the server (inside the FIPS module in a FIPS build, which
    /// also refuses a caller-supplied one); the multi-part encryption returns the IV with the
    /// first part that carries data, and every output decrypts.
    #[tokio::test]
    async fn test_gcm_iv_generation_policy() -> KResult<()> {
        let kms = test_kms().await?;
        let user = UserId::from("user");
        let create = symmetric_key_create_request(
            VENDOR_ID_COSMIAN,
            None,
            256,
            CryptographicAlgorithm::AES,
            EMPTY_TAGS,
            false,
            None,
        )?;
        let uid = kms.create(create, &user).await?.unique_identifier;
        let encrypt = |data: &[u8], iv: Option<Vec<u8>>| Encrypt {
            unique_identifier: Some(uid.clone()),
            cryptographic_parameters: Some(gcm(None, None)),
            data: Some(data.to_vec().into()),
            i_v_counter_nonce: iv.map(Into::into),
            ..Encrypt::default()
        };

        // single part: a fresh 96-bit IV per call
        let first = kms.encrypt(encrypt(b"message", None), &user).await?;
        let second = kms.encrypt(encrypt(b"message", None), &user).await?;
        let iv = first.i_v_counter_nonce.unwrap();
        assert_eq!(iv.len(), 12);
        assert_ne!(Some(&iv), second.i_v_counter_nonce.as_ref());
        let tag = first.authenticated_encryption_tag.unwrap();
        let plain = kms
            .decrypt(
                decrypt(&uid, &first.data.unwrap(), &iv, Some(&tag), None),
                &user,
            )
            .await?;
        assert_eq!(plain.data.unwrap().as_slice(), b"message");

        // multi-part
        let init = Encrypt {
            init_indicator: Some(true),
            ..encrypt(b"mess", None)
        };
        let part1 = kms.encrypt(init, &user).await?;
        let iv = part1.i_v_counter_nonce.unwrap();
        assert_eq!(iv.len(), 12);
        let last = Encrypt {
            correlation_value: part1.correlation_value,
            final_indicator: Some(true),
            ..encrypt(b"age", None)
        };
        let part2 = kms.encrypt(last, &user).await?;
        assert!(part2.i_v_counter_nonce.is_none());
        let ciphertext = [
            part1.data.unwrap_or_default().to_vec(),
            part2.data.unwrap_or_default().to_vec(),
        ]
        .concat();
        let tag = part2.authenticated_encryption_tag.unwrap();
        let plain = kms
            .decrypt(decrypt(&uid, &ciphertext, &iv, Some(&tag), None), &user)
            .await?;
        assert_eq!(plain.data.unwrap().as_slice(), b"message");

        if !caller_gcm_iv_allowed() {
            for init_indicator in [None, Some(true)] {
                let r = kms
                    .encrypt(
                        Encrypt {
                            init_indicator,
                            ..encrypt(b"message", Some(vec![7; 12]))
                        },
                        &user,
                    )
                    .await;
                assert_eq!(reason(r), Some(ErrorReason::Invalid_Field));
            }
        }
        Ok(())
    }

    /// A FIPS build seals AES-GCM with the full 16-byte tag only (SP 800-38D §5.2.1.2) and
    /// decrypts only with the 96-bit IV the module generates; other builds keep the 12..16-byte
    /// tag and any IV length.
    #[tokio::test]
    async fn test_fips_gcm_tag_and_iv_lengths() -> KResult<()> {
        let kms = test_kms().await?;
        let user = UserId::from("user");
        let uid = gcm_key(&kms, &user).await?;
        let id = UniqueIdentifier::TextString(uid.clone());

        let mut request = gcm_encrypt(&uid, b"message");
        request.cryptographic_parameters = Some(gcm(Some(12), None));
        let r = kms.encrypt(request.clone(), &user).await;
        let init = Encrypt {
            init_indicator: Some(true),
            ..request
        };
        let init = kms.encrypt(init, &user).await;
        if caller_gcm_iv_allowed() {
            assert_eq!(r?.authenticated_encryption_tag.unwrap().len(), 12);
            init?;
        } else {
            assert_eq!(reason(r), Some(ErrorReason::Bad_Cryptographic_Parameters));
            assert_eq!(
                reason(init),
                Some(ErrorReason::Bad_Cryptographic_Parameters)
            );
        }

        let sealed = kms.encrypt(gcm_encrypt(&uid, b"message"), &user).await?;
        assert_eq!(
            sealed.authenticated_encryption_tag.as_ref().unwrap().len(),
            16
        );
        let r = kms
            .decrypt(
                decrypt(
                    &id,
                    &sealed.data.unwrap(),
                    &[7; 16],
                    Some(&[0_u8; 16][..]),
                    None,
                ),
                &user,
            )
            .await;
        if !caller_gcm_iv_allowed() {
            assert_eq!(reason(r), Some(ErrorReason::Invalid_Field));
        }
        Ok(())
    }

    async fn gcm_key(kms: &KMS, user: &UserId) -> KResult<String> {
        let create = symmetric_key_create_request(
            VENDOR_ID_COSMIAN,
            None,
            256,
            CryptographicAlgorithm::AES,
            EMPTY_TAGS,
            false,
            None,
        )?;
        Ok(kms
            .create(create, user)
            .await?
            .unique_identifier
            .to_string())
    }

    fn gcm_encrypt(uid: &str, data: &[u8]) -> Encrypt {
        Encrypt {
            unique_identifier: Some(UniqueIdentifier::TextString(uid.to_owned())),
            cryptographic_parameters: Some(gcm(None, None)),
            data: Some(data.to_vec().into()),
            ..Encrypt::default()
        }
    }

    /// Every server-generated GCM IV is counted once per key (SP 800-38D §8.3): one per
    /// single-part request, one per multi-part stream and one per bulk item.
    #[tokio::test]
    async fn test_gcm_invocations_are_counted() -> KResult<()> {
        let kms = test_kms().await?;
        let user = UserId::from("user");
        let uid = gcm_key(&kms, &user).await?;
        assert_gcm_invocations_counted(&kms, &user, &uid).await
    }

    /// A key stored wrapped is counted too: its cipher is only resolvable once unwrapped.
    #[tokio::test]
    async fn test_gcm_invocations_are_counted_for_wrapped_key() -> KResult<()> {
        let kms = test_kms().await?;
        let user = UserId::from("user");
        let wrapping = gcm_key(&kms, &user).await?;
        let create = symmetric_key_create_request(
            VENDOR_ID_COSMIAN,
            None,
            256,
            CryptographicAlgorithm::AES,
            EMPTY_TAGS,
            false,
            Some(&wrapping),
        )?;
        let uid = kms
            .create(create, &user)
            .await?
            .unique_identifier
            .to_string();
        let stored = kms
            .database
            .retrieve_object(&uid)
            .await?
            .expect("key stored");
        assert!(stored.object().is_wrapped());
        assert_gcm_invocations_counted(&kms, &user, &uid).await
    }

    async fn assert_gcm_invocations_counted(kms: &KMS, user: &UserId, uid: &str) -> KResult<()> {
        let total = || kms.database.gcm_invocations(uid);
        assert_eq!(total().await?, 0);

        let parallel = 16_u64;
        for response in
            join_all((0..parallel).map(|_| kms.encrypt(gcm_encrypt(uid, b"message"), user))).await
        {
            response?;
        }
        assert_eq!(total().await?, parallel);

        let init = Encrypt {
            init_indicator: Some(true),
            ..gcm_encrypt(uid, b"mess")
        };
        let part = kms.encrypt(init, user).await?;
        let last = Encrypt {
            correlation_value: part.correlation_value,
            final_indicator: Some(true),
            ..gcm_encrypt(uid, b"age")
        };
        kms.encrypt(last, user).await?;
        assert_eq!(total().await?, parallel + 1);

        let bulk = BulkData::from(vec![b"a".to_vec(), b"b".to_vec(), b"c".to_vec()])
            .serialize()?
            .to_vec();
        kms.encrypt(gcm_encrypt(uid, &bulk), user).await?;
        assert_eq!(total().await?, parallel + 4);

        // decryption is not counted, and destroying the key forgets the count
        let sealed = kms.encrypt(gcm_encrypt(uid, b"message"), user).await?;
        let (ciphertext, iv, tag) = (
            sealed.data.unwrap(),
            sealed.i_v_counter_nonce.unwrap(),
            sealed.authenticated_encryption_tag.unwrap(),
        );
        assert_eq!(total().await?, parallel + 5);
        let id = UniqueIdentifier::TextString(uid.to_owned());
        kms.decrypt(decrypt(&id, &ciphertext, &iv, Some(&tag), None), user)
            .await?;
        assert_eq!(total().await?, parallel + 5);
        kms.database.update_state(uid, State::Destroyed).await?;
        assert_eq!(total().await?, 0);
        Ok(())
    }

    /// A key is refused once it has made 2^32 invocations, but its ciphertexts stay decryptable.
    #[tokio::test]
    async fn test_gcm_invocation_limit() -> KResult<()> {
        let kms = test_kms().await?;
        let user = UserId::from("user");
        let uid = gcm_key(&kms, &user).await?;
        let sealed = kms.encrypt(gcm_encrypt(&uid, b"message"), &user).await?;

        kms.database
            .reserve_gcm_invocations(&uid, GCM_MAX_INVOCATIONS - 2)
            .await?;
        // the last invocation is granted, the next one refused
        kms.encrypt(gcm_encrypt(&uid, b"message"), &user).await?;
        assert_eq!(
            reason(kms.encrypt(gcm_encrypt(&uid, b"message"), &user).await),
            Some(ErrorReason::Permission_Denied)
        );
        assert_eq!(
            kms.database.gcm_invocations(&uid).await?,
            GCM_MAX_INVOCATIONS
        );
        let id = UniqueIdentifier::TextString(uid.clone());
        let plain = kms
            .decrypt(
                decrypt(
                    &id,
                    &sealed.data.unwrap(),
                    &sealed.i_v_counter_nonce.unwrap(),
                    sealed
                        .authenticated_encryption_tag
                        .as_deref()
                        .map(Vec::as_slice),
                    None,
                ),
                &user,
            )
            .await?;
        assert_eq!(plain.data.unwrap().as_slice(), b"message");
        Ok(())
    }

    /// Counting never writes the key object, so a `ReKey` is not made to conflict with the
    /// encryptions running at the same time.
    #[tokio::test]
    async fn test_gcm_counting_does_not_conflict_with_rekey() -> KResult<()> {
        let kms = test_kms().await?;
        let user = UserId::from("user");
        let uid = gcm_key(&kms, &user).await?;
        let rekey = ReKey {
            unique_identifier: Some(UniqueIdentifier::TextString(uid.clone())),
            ..ReKey::default()
        };
        let (rekeyed, encrypted) = tokio::join!(
            kms.rekey(rekey, &user),
            join_all((0..16).map(|_| kms.encrypt(gcm_encrypt(&uid, b"message"), &user)))
        );
        rekeyed?;
        for response in encrypted {
            if let Err(e) = response {
                assert!(!matches!(e, KmsError::Conflict(_)), "{e:?}");
            }
        }
        Ok(())
    }

    /// Usage Limits are reserved atomically before the operation: concurrent requests never
    /// overrun the budget, the client Count is ignored and the Count (not the Total) is consumed.
    #[tokio::test]
    async fn test_usage_limits_are_consumed_atomically() -> KResult<()> {
        let kms = test_kms().await?;
        let user = UserId::from("user");
        let mut create = symmetric_key_create_request(
            VENDOR_ID_COSMIAN,
            None,
            256,
            CryptographicAlgorithm::AES,
            EMPTY_TAGS,
            false,
            None,
        )?;
        create.attributes.usage_limits = Some(UsageLimits {
            usage_limits_unit: UsageLimitsUnit::Object,
            usage_limits_count: Some(999),
            usage_limits_total: 4,
        });
        let uid = kms
            .create(create, &user)
            .await?
            .unique_identifier
            .to_string();

        let results =
            join_all((0..12).map(|_| kms.encrypt(gcm_encrypt(&uid, b"message"), &user))).await;
        let succeeded = results.iter().filter(|r| r.is_ok()).count();
        assert_eq!(succeeded, 4);
        for result in results.into_iter().filter(Result::is_err) {
            assert_eq!(reason(result), Some(ErrorReason::Permission_Denied));
        }

        // The view clients get must report the consumed Count too.
        let reported = kms
            .get_attributes(
                GetAttributes {
                    unique_identifier: Some(UniqueIdentifier::TextString(uid.clone())),
                    attribute_reference: None,
                },
                &user,
            )
            .await?;
        assert_eq!(
            reported
                .attributes
                .usage_limits
                .map(|l| l.usage_limits_count),
            Some(Some(0))
        );

        let stored = kms.database.retrieve_object(&uid).await?.unwrap();
        assert_eq!(
            stored.attributes().usage_limits,
            Some(UsageLimits {
                usage_limits_unit: UsageLimitsUnit::Object,
                usage_limits_count: Some(0),
                usage_limits_total: 4,
            })
        );
        Ok(())
    }

    /// Stored CBC is subject to the same guard as a request parameter; an explicit
    /// generation still decrypts it, and a request can override stored CBC with GCM.
    #[tokio::test]
    async fn test_sql_keyset_decrypt_refuses_unauthenticated_modes() -> KResult<()> {
        let kms = test_kms().await?;
        let user = UserId::from("keyset-cbc");
        let name = format!("keyset-cbc-{}", uuid::Uuid::new_v4());
        let cbc = CryptographicParameters {
            cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
            block_cipher_mode: Some(BlockCipherMode::CBC),
            ..CryptographicParameters::default()
        };
        let mut create = symmetric_key_create_request(
            VENDOR_ID_COSMIAN,
            None,
            256,
            CryptographicAlgorithm::AES,
            EMPTY_TAGS,
            false,
            None,
        )?;
        create.attributes.unique_identifier = Some(name.clone().into());
        create.attributes.rotate_name = Some(name.clone().into());
        create.attributes.cryptographic_parameters = Some(cbc.clone());
        kms.create(create, &user).await?;
        let encrypted = kms
            .encrypt(
                Encrypt {
                    unique_identifier: Some(name.clone().into()),
                    cryptographic_parameters: Some(cbc.clone()),
                    data: Some(b"stored CBC before rotation".to_vec().into()),
                    ..Encrypt::default()
                },
                &user,
            )
            .await?;
        kms.rekey(
            ReKey {
                unique_identifier: Some(name.clone().into()),
                ..ReKey::default()
            },
            &user,
        )
        .await?;

        let cbc_request = Decrypt {
            unique_identifier: Some(name.clone().into()),
            data: encrypted.data.as_ref().map(|d| d.to_vec()),
            i_v_counter_nonce: encrypted.i_v_counter_nonce.clone(),
            ..Decrypt::default()
        };
        // No request parameters: the per-member stored CBC must not bypass the guard.
        assert_eq!(
            reason(kms.decrypt(cbc_request.clone(), &user).await),
            Some(ErrorReason::Feature_Not_Supported)
        );
        let mut explicit = cbc_request;
        explicit.unique_identifier = Some(format!("{name}@0").into());
        let plaintext = kms.decrypt(explicit, &user).await?;
        assert_eq!(
            plaintext.data.as_deref().map(Vec::as_slice),
            Some(&b"stored CBC before rotation"[..])
        );

        // Explicit GCM overrides stored CBC; the bare-name walk remains usable.
        let encrypted = kms
            .encrypt(gcm_encrypt(&name, b"authenticated"), &user)
            .await?;
        let plaintext = kms
            .decrypt(
                Decrypt {
                    unique_identifier: Some(name.into()),
                    data: encrypted.data.as_ref().map(|d| d.to_vec()),
                    i_v_counter_nonce: encrypted.i_v_counter_nonce,
                    authenticated_encryption_tag: encrypted.authenticated_encryption_tag,
                    cryptographic_parameters: Some(gcm(None, None)),
                    ..Decrypt::default()
                },
                &user,
            )
            .await?;
        assert_eq!(
            plaintext.data.as_deref().map(Vec::as_slice),
            Some(&b"authenticated"[..])
        );
        Ok(())
    }
}
