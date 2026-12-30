use std::borrow::Cow;

#[cfg(feature = "non-fips")]
use cosmian_kms_server_database::reexport::cosmian_kms_crypto::crypto::EncryptionSystem;
#[cfg(feature = "non-fips")]
use cosmian_kms_server_database::reexport::cosmian_kms_crypto::crypto::elliptic_curves::ecies::ecies_encrypt;
#[cfg(feature = "non-fips")]
use cosmian_kms_server_database::reexport::cosmian_kms_crypto::crypto::fpe::encrypt_fpe;
#[cfg(feature = "non-fips")]
use cosmian_kms_server_database::reexport::cosmian_kms_crypto::crypto::rsa::ckm_rsa_pkcs::ckm_rsa_pkcs_encrypt;
#[cfg(feature = "non-fips")]
use cosmian_kms_server_database::reexport::cosmian_kms_crypto::crypto::symmetric::symmetric_ciphers::{
    CHACHA20_IV_LENGTH, CHACHA20_RFC8439_IV_LENGTH,
};
#[cfg(feature = "non-fips")]
use cosmian_kms_server_database::reexport::cosmian_kms_crypto::{
    crypto::cover_crypt::encryption::CoverCryptEncryption,
    reexport::cosmian_cover_crypt::api::Covercrypt,
};
use cosmian_kms_server_database::reexport::{
    cosmian_kmip::{
        KmipError,
        kmip_0::kmip_types::{CryptographicUsageMask, ErrorReason, PaddingMethod},
        kmip_2_1::{
            KmipOperation,
            extra::BulkData,
            kmip_attributes::Attributes,
            kmip_objects::{Certificate, Object},
            kmip_operations::{Encrypt, EncryptResponse},
            kmip_types::{
                CryptographicAlgorithm, CryptographicParameters, KeyFormatType, UniqueIdentifier,
            },
        },
    },
    cosmian_kms_crypto::{
        crypto::{
            KmsRng,
            rsa::{
                ckm_rsa_aes_key_wrap::ckm_rsa_aes_key_wrap,
                ckm_rsa_pkcs_oaep::ckm_rsa_pkcs_oaep_encrypt, default_cryptographic_parameters,
            },
            symmetric::symmetric_ciphers::{
                Mode, StreamCipher, SymCipher, aes_gcm_encrypt_generated_iv,
                encrypt as sym_encrypt, random_nonce,
            },
        },
        openssl::kmip_public_key_to_openssl,
    },
    cosmian_kms_interfaces::{CryptoAlgorithm, ObjectWithMetadata},
};
use cosmian_logger::{debug, trace};
use openssl::{
    pkey::{Id, PKey, Public},
    x509::X509,
};
use zeroize::Zeroizing;

use super::pgp_ops;
#[cfg(feature = "non-fips")]
use crate::core::operations::algorithm_policy::{
    enforce_ecies_fixed_suite_for_attributes, enforce_ecies_fixed_suite_for_pkey_id,
};
use crate::{
    config::ServerParams,
    core::{
        KMS,
        operations::{
            CryptoOpSpec,
            key_ops::multi_part::{FixedFields, Part, StreamOwner, reject_multi_part_for_oracle},
        },
        wrapping::refuse_distribution_kek,
    },
    error::KmsError,
    kms_bail,
    middlewares::UserId,
    result::KResult,
};

const EMPTY_SLICE: &[u8] = &[];

/// Marker type for the Encrypt operation's key selection requirements.
pub(crate) struct EncryptOp;

impl CryptoOpSpec for EncryptOp {
    type Request = Encrypt;
    type Response = EncryptResponse;

    const KMIP_OP: KmipOperation = KmipOperation::Encrypt;
    const OP_NAME: &'static str = "Encrypt";

    fn unique_identifier(request: &Self::Request) -> Option<&UniqueIdentifier> {
        request.unique_identifier.as_ref()
    }

    fn usage_data_len(request: &Self::Request) -> usize {
        request.data.as_ref().map_or(0, |d| d.len())
    }

    fn gcm_invocations(owm: &ObjectWithMetadata, request: &Self::Request) -> u64 {
        // A caller-supplied IV is the caller's to keep unique; a request that does not resolve
        // to an AES-GCM key fails in `execute_local`.
        let supplied_iv = request
            .i_v_counter_nonce
            .as_deref()
            .map(Vec::as_slice)
            .is_some_and(|iv| !iv.is_empty());
        if supplied_iv
            || !matches!(owm.object(), Object::SymmetricKey { .. })
            || !get_key_and_cipher(request, owm).is_ok_and(|(_, cipher)| cipher.is_aes_gcm())
        {
            return 0;
        }
        match Part::classify(
            request.init_indicator,
            request.final_indicator,
            request.correlation_value.as_deref(),
        ) {
            // one IV per stream, drawn with its first part
            Ok(Part::Init) => 1,
            // one IV per item
            Ok(Part::Single) => request
                .data
                .as_ref()
                .and_then(|data| BulkData::deserialize(data).ok())
                .map_or(1, |bulk| u64::try_from(bulk.len()).unwrap_or(u64::MAX)),
            _ => 0,
        }
    }

    fn is_key_eligible(owm: &ObjectWithMetadata, _vendor_id: &str) -> bool {
        if let Object::Certificate { .. } = owm.object() {
            return owm.has_usage_mask(CryptographicUsageMask::Encrypt, true);
        }
        if let Object::SymmetricKey { .. } | Object::PublicKey { .. } = owm.object() {
            return owm.has_usage_mask(CryptographicUsageMask::Encrypt, false);
        }
        if let Object::PGPKey { .. } = owm.object() {
            return owm.has_usage_mask(CryptographicUsageMask::Encrypt, false);
        }
        false
    }

    fn map_selection_error(
        e: KmsError,
        unique_identifier: &UniqueIdentifier,
        user: &UserId,
    ) -> KmsError {
        match e {
            KmsError::ItemNotFound(_) => {
                KmsError::ItemNotFound(format!("Encrypt: key id: {unique_identifier}, not found"))
            }
            KmsError::Unauthorized(_) => KmsError::Unauthorized(format!(
                "Encrypt: the user {user} does not have permission to encrypt using the key: \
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
            return encrypt_multi_part(kms, owm, request, part, user);
        }
        let data = request.data.as_ref().ok_or_else(|| {
            KmsError::InvalidRequest("Encrypt: data to encrypt must be provided".to_owned())
        })?;
        BulkData::deserialize(data).map_or_else(
            |_| encrypt_single(owm, &kms.params, request, &kms.rng),
            |bulk_data| encrypt_bulk(owm, &kms.params, request, bulk_data, &kms.rng),
        )
    }

    async fn execute_oracle(
        kms: &KMS,
        request: &Self::Request,
        uid: &str,
        prefix: &str,
    ) -> KResult<Self::Response> {
        reject_multi_part_for_oracle(
            Self::OP_NAME,
            Part::classify(
                request.init_indicator,
                request.final_indicator,
                request.correlation_value.as_deref(),
            )?,
        )?;
        let data = request.data.as_ref().ok_or_else(|| {
            KmsError::InvalidRequest("Encrypt: data to encrypt must be provided".to_owned())
        })?;
        let lock = kms.crypto_oracles.read().await;
        let crypto_oracle = lock.get(prefix).ok_or_else(|| {
            KmsError::InvalidRequest(format!("Encrypt: unknown crypto oracle prefix: {prefix}"))
        })?;
        let ca = request
            .cryptographic_parameters
            .as_ref()
            .and_then(|cp| CryptoAlgorithm::from_kmip(cp).transpose())
            .transpose()?;
        // A distribution KEK only wraps inside an HSM (DeriveKey): a key-wrap Encrypt would let a
        // caller wrap a key of their choosing under it.
        if matches!(
            ca,
            Some(CryptoAlgorithm::AesKeyWrap | CryptoAlgorithm::AesKeyWrapPad)
        ) {
            refuse_distribution_kek(crypto_oracle.as_ref(), uid).await?;
        }
        let encrypted_content = crypto_oracle
            .encrypt(
                uid,
                data,
                ca.clone(),
                request
                    .authenticated_encryption_additional_data
                    .as_deref()
                    .map(Vec::as_slice),
                request.i_v_counter_nonce.as_deref().map(Vec::as_slice),
            )
            .await?;
        debug!(
            "algorithm: {ca:?}, ciphertext length: {}",
            encrypted_content.ciphertext.len()
        );
        Ok(EncryptResponse {
            unique_identifier: UniqueIdentifier::TextString(uid.to_owned()),
            data: Some(encrypted_content.ciphertext.into()),
            i_v_counter_nonce: encrypted_content.iv.map(Into::into),
            correlation_value: request.correlation_value.clone(),
            authenticated_encryption_tag: encrypted_content.tag.map(Into::into),
        })
    }
}

pub(crate) async fn encrypt(
    kms: &KMS,
    request: Encrypt,
    user: &UserId,
) -> KResult<EncryptResponse> {
    trace!(
        "uid={:?}, data_len={}",
        request.unique_identifier,
        request.data.as_ref().map_or(0, |d| d.len())
    );
    Box::pin(kms.perform_crypto_operation::<EncryptOp>(request, user)).await
}

/// Encrypt a single plaintext with the key
/// and return the corresponding ciphertext.
/// The key can be a symmetric key, a public key or a certificate.
/// # Arguments
///  * `owm` - the object with metadata of the key
///  * `request` - the encryption request
/// # Returns
/// * the encrypt response
fn encrypt_single(
    owm: &ObjectWithMetadata,
    server_params: &ServerParams,
    request: &Encrypt,
    rng: &KmsRng,
) -> KResult<EncryptResponse> {
    match owm.object() {
        Object::SymmetricKey { .. } => encrypt_with_symmetric_key(request, owm, rng),
        Object::PublicKey { .. } => encrypt_with_public_key(request, server_params, owm, rng),
        Object::PGPKey { .. } => pgp_ops::pgp_encrypt(owm, request, rng),
        Object::Certificate(Certificate {
            certificate_value, ..
        }) => encrypt_with_certificate(request, server_params, owm.id(), certificate_value, rng),
        other => kms_bail!(KmsError::NotSupported(format!(
            "encrypt: encryption with keys of type: {} is not supported",
            other.object_type()
        ))),
    }
}

/// Encrypt multiple plaintexts with the same key
/// and return the corresponding ciphertexts.
///
/// This is a hack where `request.data` is a serialized `BulkData` object.
/// The `BulkData` object is deserialized and each plaintext is encrypted.
/// The ciphertexts are concatenated and returned as a single `BulkData` object.
/// # Arguments
/// * `owm` - the object with metadata of the key
/// * `request` - the encrypt request
/// * `bulk_data` - the bulk data to encrypt
/// # Returns
/// * the encrypt response
pub(super) fn encrypt_bulk(
    owm: &ObjectWithMetadata,
    server_params: &ServerParams,
    request: &Encrypt,
    bulk_data: BulkData,
    rng: &KmsRng,
) -> KResult<EncryptResponse> {
    debug!("==> encrypting {} clear texts", bulk_data.len());
    let mut ciphertexts = Vec::with_capacity(bulk_data.len());

    match owm.object() {
        Object::SymmetricKey { .. } => {
            let aad = request
                .authenticated_encryption_additional_data
                .as_deref()
                .map_or(EMPTY_SLICE, Vec::as_slice);
            // One IV for several items would reuse a nonce under the same key (fatal for GCM):
            // every item then gets a fresh random nonce, prepended to its ciphertext.
            if request.i_v_counter_nonce.is_some() && bulk_data.len() > 1 {
                return Err(KmsError::Kmip21Error(
                    ErrorReason::Invalid_Field,
                    "Encrypt: an IV/Counter/Nonce cannot be supplied for bulk encryption of \
                     several items"
                        .to_owned(),
                ));
            }
            let (key_bytes, cipher) = get_key_and_cipher(request, owm)?;
            reject_iv_construction_parameters(
                EncryptOp::OP_NAME,
                cipher,
                request.cryptographic_parameters.as_ref(),
                owm.attributes().cryptographic_parameters.as_ref(),
            )?;
            // Key parameters and the nonce prefix length (which bulk decryption reads back) are
            // the same for every item.
            let chacha20 = if cipher.is_chacha20() {
                let stored = chacha20_key_parameters(owm.object(), owm.attributes())?;
                let prefix =
                    chacha20_nonce_length(request.cryptographic_parameters.as_ref(), stored, None)?;
                Some((stored, prefix))
            } else {
                None
            };
            for plaintext in <BulkData as Into<Vec<Zeroizing<Vec<u8>>>>>::into(bulk_data) {
                let nonce = if cipher.iv_generated_by_module() {
                    ensure_no_caller_gcm_iv(
                        cipher,
                        request.i_v_counter_nonce.as_deref().map(Vec::as_slice),
                    )?;
                    Cow::Borrowed(EMPTY_SLICE)
                } else if let Some((stored, prefix)) = chacha20 {
                    let nonce = chacha20_encryption_nonce(request, stored, rng)?.0;
                    if nonce.len() != prefix {
                        return Err(KmsError::Kmip21Error(
                            ErrorReason::Invalid_Field,
                            format!(
                                "a bulk ChaCha20 nonce must be {prefix} bytes, as set by IV Length"
                            ),
                        ));
                    }
                    nonce
                } else {
                    match request.i_v_counter_nonce.as_deref().map(Vec::as_slice) {
                        Some(n) => Cow::Borrowed(n),
                        None => Cow::Owned(random_nonce(rng, cipher)?),
                    }
                };
                if cipher.nonce_size() > 0
                    && !cipher.iv_generated_by_module()
                    && !cipher.is_chacha20()
                    && nonce.len() != cipher.nonce_size()
                    && !cipher.allows_variable_nonce()
                {
                    return Err(KmsError::InvalidRequest(format!(
                        "Encrypt: invalid IV/nonce length: expected {} bytes for {cipher:?}, \
                         got {}",
                        cipher.nonce_size(),
                        nonce.len()
                    )));
                }
                let padding_method = request
                    .cryptographic_parameters
                    .as_ref()
                    .and_then(|cp| cp.padding_method)
                    .unwrap_or(PaddingMethod::PKCS5);
                let (nonce, ciphertext, tag) =
                    encrypt_symmetric(cipher, key_bytes, nonce, aad, &plaintext, padding_method)?;
                // concatenate nonce || ciphertext || tag
                let mut nct = Vec::with_capacity(nonce.len() + ciphertext.len() + tag.len());
                nct.extend_from_slice(&nonce);
                nct.extend_from_slice(&ciphertext);
                nct.extend_from_slice(&tag);
                ciphertexts.push(Zeroizing::new(nct));
            }
        }
        Object::PublicKey { .. } => {
            let mut item_request = request_without_data(request);
            for plaintext in <BulkData as Into<Vec<Zeroizing<Vec<u8>>>>>::into(bulk_data) {
                item_request.data = Some(plaintext.into());
                let response = encrypt_with_public_key(&item_request, server_params, owm, rng)?;
                ciphertexts.push(response.data.unwrap_or_default().into());
            }
        }
        Object::Certificate(Certificate {
            certificate_value, ..
        }) => {
            let mut item_request = request_without_data(request);
            for plaintext in <BulkData as Into<Vec<Zeroizing<Vec<u8>>>>>::into(bulk_data) {
                item_request.data = Some(plaintext.into());
                let response = encrypt_with_certificate(
                    &item_request,
                    server_params,
                    owm.id(),
                    certificate_value,
                    rng,
                )?;
                ciphertexts.push(response.data.unwrap_or_default().into());
            }
        }
        other => kms_bail!(KmsError::NotSupported(format!(
            "Encrypt bulk: encryption with keys of type: {} is not supported",
            other.object_type()
        ))),
    }

    debug!("<== encrypted {} ciphertexts", ciphertexts.len());
    let mut serialized = BulkData::new(ciphertexts).serialize()?;
    Ok(EncryptResponse {
        unique_identifier: UniqueIdentifier::TextString(owm.id().to_owned()),
        // ciphertexts are not secret: move the buffer out instead of copying it
        data: Some(std::mem::take(&mut *serialized).into()),
        i_v_counter_nonce: None,
        correlation_value: request.correlation_value.clone(),
        authenticated_encryption_tag: None,
    })
}

/// Copy of `request` without its (bulk) `data`, to be filled per item.
fn request_without_data(request: &Encrypt) -> Encrypt {
    Encrypt {
        unique_identifier: request.unique_identifier.clone(),
        cryptographic_parameters: request.cryptographic_parameters.clone(),
        data: None,
        i_v_counter_nonce: request.i_v_counter_nonce.clone(),
        correlation_value: request.correlation_value.clone(),
        init_indicator: request.init_indicator,
        final_indicator: request.final_indicator,
        authenticated_encryption_additional_data: request
            .authenticated_encryption_additional_data
            .clone(),
    }
}

/// Encrypt with the FPE-FF1 algorithm.
#[cfg(feature = "non-fips")]
fn encrypt_fpe_ff1(owm: &ObjectWithMetadata, request: &Encrypt) -> KResult<EncryptResponse> {
    let plaintext = request.data.as_ref().ok_or_else(|| {
        KmsError::InvalidRequest("Encrypt: data to encrypt must be provided".to_owned())
    })?;
    let ciphertext = encrypt_fpe(
        owm.object().key_block()?.key_bytes_ref()?,
        plaintext,
        request
            .authenticated_encryption_additional_data
            .as_deref()
            .map(Vec::as_slice),
        request.i_v_counter_nonce.as_deref().map(Vec::as_slice),
    )
    .map_err(|e| KmsError::CryptographicError(format!("FPE encrypt failed: {e}")))?;
    Ok(EncryptResponse {
        unique_identifier: UniqueIdentifier::TextString(owm.id().to_owned()),
        data: Some(ciphertext.into()),
        i_v_counter_nonce: None,
        correlation_value: request.correlation_value.clone(),
        authenticated_encryption_tag: None,
    })
}

/// FPE-FF1 is not an approved algorithm: refused in FIPS mode.
#[cfg(not(feature = "non-fips"))]
fn encrypt_fpe_ff1(_owm: &ObjectWithMetadata, _request: &Encrypt) -> KResult<EncryptResponse> {
    Err(KmsError::NotSupported(
        "FPE_FF1 encryption is not supported in FIPS mode".to_owned(),
    ))
}

fn encrypt_with_symmetric_key(
    request: &Encrypt,
    owm: &ObjectWithMetadata,
    rng: &KmsRng,
) -> KResult<EncryptResponse> {
    trace!("Encrypting with symmetric key");

    let key_block = owm.object().key_block()?;
    let stored_cp = owm.attributes().cryptographic_parameters.as_ref();
    let req_cp = request.cryptographic_parameters.as_ref();
    let cryptographic_algorithm = req_cp
        .and_then(|cp| cp.cryptographic_algorithm)
        .or_else(|| stored_cp.and_then(|cp| cp.cryptographic_algorithm))
        .or_else(|| key_block.cryptographic_algorithm().copied())
        .unwrap_or(CryptographicAlgorithm::AES);

    if cryptographic_algorithm == CryptographicAlgorithm::FPE_FF1 {
        return encrypt_fpe_ff1(owm, request);
    }
    let (key_bytes, aead) = get_key_and_cipher(request, owm)?;
    let plaintext = request.data.as_ref().ok_or_else(|| {
        KmsError::InvalidRequest("Encrypt: data to encrypt must be provided".to_owned())
    })?;
    let nonce_cp = if aead.is_chacha20() {
        chacha20_key_parameters(owm.object(), owm.attributes())?
    } else {
        stored_cp
    };
    // ECB (nonce_size == 0) MUST NOT output or require a nonce; do not generate one.
    let (nonce, generated_nonce) = encryption_nonce(request, nonce_cp, aead, rng)?;
    let tag_length = encryption_tag_length(request.cryptographic_parameters.as_ref(), aead)?;
    let aad = request
        .authenticated_encryption_additional_data
        .as_deref()
        .map_or(EMPTY_SLICE, Vec::as_slice);
    let padding_method = padding_method(request.cryptographic_parameters.as_ref(), aead);
    if aead.nonce_size() == 0 {
        trace!(
            "ECB encrypt: plaintext_len={}, padding_method={padding_method:?}",
            plaintext.len()
        );
    } else {
        trace!(
            "plaintext_len={}, nonce_len={}, aad_len={}, padding_method={padding_method:?}",
            plaintext.len(),
            nonce.len(),
            aad.len()
        );
    }
    let (nonce, ciphertext, tag) =
        encrypt_symmetric(aead, key_bytes, nonce, aad, plaintext, padding_method)?;

    if aead.nonce_size() == 0 {
        trace!("ECB encrypt result: ciphertext_len={}", ciphertext.len());
    } else {
        trace!(
            "encrypt result: ciphertext_len={}, tag_len={}",
            ciphertext.len(),
            tag.len()
        );
    }
    let adjusted_tag = (aead.tag_size() != 0).then(|| truncate_tag(tag, tag_length));

    Ok(EncryptResponse {
        unique_identifier: UniqueIdentifier::TextString(owm.id().to_owned()),
        data: Some(ciphertext.into()),
        // KMIP 2.1 Table 215: the IV is returned only when the server generated it.
        i_v_counter_nonce: generated_nonce.then(|| nonce.into_owned()).map(Into::into),
        correlation_value: None,
        authenticated_encryption_tag: adjusted_tag.map(Into::into),
    })
}

/// Cryptographic Parameters field from the request, else from the key's stored attributes.
fn parameter<T>(
    request: Option<&CryptographicParameters>,
    stored: Option<&CryptographicParameters>,
    field: impl Fn(&CryptographicParameters) -> Option<T>,
) -> Option<T> {
    request.and_then(&field).or_else(|| stored.and_then(&field))
}

/// Rejects deterministic IV construction (`Fixed Field Length`, `Invocation Field Length`) and
/// counter settings (`Counter Length`, `Initial Counter Value`), from the request or the key's
/// `stored` parameters: they are not implemented, and every symmetric Encrypt and Decrypt path
/// (single, multi-part, bulk) must refuse them alike rather than silently ignore them.
/// Decrypt passes `stored = None`: the IV comes with the ciphertext, and data encrypted under a
/// key that stores these fields must stay decryptable.
pub(super) fn reject_iv_construction_parameters(
    operation: &str,
    cipher: SymCipher,
    request: Option<&CryptographicParameters>,
    stored: Option<&CryptographicParameters>,
) -> KResult<()> {
    if cipher.nonce_size() == 0 {
        return Ok(());
    }
    for cp in [request, stored].into_iter().flatten() {
        if cp.fixed_field_length.is_some()
            || cp.invocation_field_length.is_some()
            || cp.counter_length.is_some()
            || cp.initial_counter_value.is_some()
        {
            return Err(KmsError::Kmip21Error(
                ErrorReason::Unsupported_Cryptographic_Parameters,
                format!(
                    "{operation}: Fixed Field Length, Invocation Field Length, Counter Length \
                     and Initial Counter Value are not supported"
                ),
            ));
        }
    }
    Ok(())
}

/// IV/Counter/Nonce of a symmetric encryption (KMIP 2.1 §6.1.17): the request's value, or a
/// server-generated random one (returned in the response, flagged by the returned boolean).
///
/// Honours `IV Length` and `Random IV`; the parameters of
/// [`reject_iv_construction_parameters`] are rejected as unsupported.
pub(super) fn encryption_nonce<'a>(
    request: &'a Encrypt,
    stored: Option<&CryptographicParameters>,
    cipher: SymCipher,
    rng: &KmsRng,
) -> KResult<(Cow<'a, [u8]>, bool)> {
    if cipher.nonce_size() == 0 {
        return Ok((Cow::Borrowed(EMPTY_SLICE), false));
    }
    let req_cp = request.cryptographic_parameters.as_ref();
    reject_iv_construction_parameters(EncryptOp::OP_NAME, cipher, req_cp, stored)?;
    if cipher.is_chacha20() {
        return chacha20_encryption_nonce(request, stored, rng);
    }
    // `IV Length` is in bits: a multiple of 8, at most 1024 (OpenSSL's 128-byte IV limit),
    // validated before anything is allocated.
    let invalid_iv_length = |bits: i32| {
        KmsError::Kmip21Error(
            ErrorReason::Bad_Cryptographic_Parameters,
            format!("Encrypt: IV Length of {bits} bits is not valid for {cipher:?}"),
        )
    };
    // A client-supplied IV is used as is: IV Length only sizes a server-generated IV, so it is
    // not validated in that case.
    let iv_supplied = request
        .i_v_counter_nonce
        .as_deref()
        .map(Vec::as_slice)
        .is_some_and(|iv| !iv.is_empty());
    let iv_length = if iv_supplied {
        None
    } else {
        parameter(req_cp, stored, |cp| cp.iv_length)
            .map(|bits| {
                usize::try_from(bits)
                    .ok()
                    .filter(|b| (8..=1024).contains(b) && b % 8 == 0)
                    .map(|b| b / 8)
                    .filter(|len| *len == cipher.nonce_size() || cipher.allows_variable_nonce())
                    .ok_or_else(|| invalid_iv_length(bits))
            })
            .transpose()?
    };
    match request.i_v_counter_nonce.as_deref().map(Vec::as_slice) {
        Some(iv) if !iv.is_empty() => {
            ensure_no_caller_gcm_iv(cipher, Some(iv))?;
            let expected = cipher.nonce_size();
            if iv.len() != expected && !cipher.allows_variable_nonce() {
                return Err(KmsError::InvalidRequest(format!(
                    "Encrypt: invalid IV/nonce length: expected {expected} bytes for {cipher:?}, \
                     got {}",
                    iv.len()
                )));
            }
            Ok((Cow::Borrowed(iv), false))
        }
        // Random IV explicitly disabled and no IV supplied
        _ if parameter(req_cp, stored, |cp| cp.random_iv) == Some(false) => {
            Err(KmsError::Kmip21Error(
                ErrorReason::Missing_Initialization_Vector,
                "missing-iv".to_owned(),
            ))
        }
        _ => {
            let len = iv_length.unwrap_or_else(|| cipher.nonce_size());
            // A server-generated random GCM IV is at least 96 bits (NIST SP 800-38D §8.2.2).
            if cipher.allows_variable_nonce() && len < 12 {
                return Err(invalid_iv_length(
                    parameter(req_cp, stored, |cp| cp.iv_length).unwrap_or_default(),
                ));
            }
            if cipher.iv_generated_by_module() {
                // Drawn by the FIPS provider when encrypting; always the cipher's 96 bits.
                if len != cipher.nonce_size() {
                    return Err(invalid_iv_length(
                        parameter(req_cp, stored, |cp| cp.iv_length).unwrap_or_default(),
                    ));
                }
                return Ok((Cow::Borrowed(EMPTY_SLICE), true));
            }
            let mut nonce = vec![0; len];
            rng.fill_bytes(&mut nonce)?;
            Ok((Cow::Owned(nonce), true))
        }
    }
}

/// Nonce of a pure `ChaCha20` encryption: the request's, checked by [`chacha20_nonce_length`],
/// or a server-generated random one of that length (flagged by the returned boolean).
#[cfg(feature = "non-fips")]
pub(super) fn chacha20_encryption_nonce<'a>(
    request: &'a Encrypt,
    stored: Option<&CryptographicParameters>,
    rng: &KmsRng,
) -> KResult<(Cow<'a, [u8]>, bool)> {
    let req_cp = request.cryptographic_parameters.as_ref();
    let supplied = request
        .i_v_counter_nonce
        .as_deref()
        .map(Vec::as_slice)
        .filter(|iv| !iv.is_empty());
    let len = chacha20_nonce_length(req_cp, stored, supplied)?;
    if let Some(iv) = supplied {
        return Ok((Cow::Borrowed(iv), false));
    }
    if parameter(req_cp, stored, |cp| cp.random_iv) == Some(false) {
        return Err(KmsError::Kmip21Error(
            ErrorReason::Missing_Initialization_Vector,
            "missing-iv".to_owned(),
        ));
    }
    let mut nonce = vec![0; len];
    // A 12-byte nonce with a zero prefix would replay the keystream of an 8-byte one.
    loop {
        rng.fill_bytes(&mut nonce)?;
        if len == CHACHA20_IV_LENGTH || !nonce.starts_with(&[0; 4]) {
            return Ok((Cow::Owned(nonce), true));
        }
    }
}

/// Stored Cryptographic Parameters that pin the nonce mode of a pure `ChaCha20` operation.
///
/// - A key whose stored algorithm is not `ChaCha20` is refused (`Bad Cryptographic
///   Parameters`): key-usage separation, and the `IV Length` lock only covers `ChaCha20` keys.
/// - A key without a stored algorithm (a legacy row) is unpinned: its `IV Length` is not locked.
#[cfg(feature = "non-fips")]
pub(super) fn chacha20_key_parameters<'a>(
    object: &Object,
    attributes: &'a Attributes,
) -> KResult<Option<&'a CryptographicParameters>> {
    match super::attributes::policy::key_material_algorithm(object, attributes) {
        Some(CryptographicAlgorithm::ChaCha20) => Ok(attributes.cryptographic_parameters.as_ref()),
        None => Ok(None),
        Some(_) => Err(KmsError::Kmip21Error(
            ErrorReason::Bad_Cryptographic_Parameters,
            "ChaCha20 requires a ChaCha20 key".to_owned(),
        )),
    }
}

/// Pure `ChaCha20` does not exist in a FIPS build.
#[cfg(not(feature = "non-fips"))]
pub(super) fn chacha20_key_parameters<'a>(
    _object: &Object,
    _attributes: &'a Attributes,
) -> KResult<Option<&'a CryptographicParameters>> {
    Err(chacha20_not_in_fips())
}

/// Pure `ChaCha20` does not exist in a FIPS build.
#[cfg(not(feature = "non-fips"))]
pub(super) fn chacha20_encryption_nonce<'a>(
    _request: &'a Encrypt,
    _stored: Option<&CryptographicParameters>,
    _rng: &KmsRng,
) -> KResult<(Cow<'a, [u8]>, bool)> {
    Err(chacha20_not_in_fips())
}

/// Pure `ChaCha20` nonce rules (RFC 8439 §2.4), shared by Encrypt and Decrypt.
///
/// - The key's stored `IV Length` pins the nonce: 64 bits → 8 bytes, 96 bits → 12 bytes.
/// - An 8-byte nonce `N8` runs as `0⁴ ‖ N8`, so a 12-byte nonce with a zero 4-byte prefix shares
///   its keystream: it is only accepted on a key pinned to 96 bits.
/// - A request `IV Length` must agree with the pin and with the supplied nonce.
///
/// Returns the nonce length: the supplied nonce's, else the request's or the key's `IV Length`,
/// else 8 bytes (the length of a server-generated nonce or of a bulk item's nonce prefix).
#[cfg(feature = "non-fips")]
pub(super) fn chacha20_nonce_length(
    request: Option<&CryptographicParameters>,
    stored: Option<&CryptographicParameters>,
    nonce: Option<&[u8]>,
) -> KResult<usize> {
    let invalid_field =
        |message: String| KmsError::Kmip21Error(ErrorReason::Invalid_Field, message);
    let length_of = |bits: i32| match bits {
        64 => Ok(CHACHA20_IV_LENGTH),
        96 => Ok(CHACHA20_RFC8439_IV_LENGTH),
        _ => Err(invalid_field(
            "ChaCha20 IV Length must be 64 or 96 bits".to_owned(),
        )),
    };
    let pinned_bits = stored.and_then(|cp| cp.iv_length);
    let requested_bits = request.and_then(|cp| cp.iv_length);
    let pinned = pinned_bits.map(length_of).transpose()?;
    let requested = requested_bits.map(length_of).transpose()?;
    if let (Some(pin), Some(req)) = (pinned_bits, requested_bits)
        && pin != req
    {
        return Err(invalid_field(format!(
            "ChaCha20 IV Length of {req} bits conflicts with the key's IV Length of {pin} bits"
        )));
    }
    let Some(nonce) = nonce else {
        return Ok(requested.or(pinned).unwrap_or(CHACHA20_IV_LENGTH));
    };
    let len = nonce.len();
    if len != CHACHA20_IV_LENGTH && len != CHACHA20_RFC8439_IV_LENGTH {
        return Err(invalid_field(format!(
            "expected 8 or 12 bytes for ChaCha20, got {len}"
        )));
    }
    if let Some(bits) = requested_bits.or(pinned_bits)
        && requested.or(pinned) != Some(len)
    {
        return Err(invalid_field(format!(
            "a {len}-byte ChaCha20 nonce does not match IV Length {bits} bits"
        )));
    }
    if pinned != Some(CHACHA20_RFC8439_IV_LENGTH)
        && len == CHACHA20_RFC8439_IV_LENGTH
        && nonce.starts_with(&[0; 4])
    {
        return Err(invalid_field(
            "a 12-byte ChaCha20 nonce whose first 4 bytes are zero is only accepted on a key with \
             IV Length 96"
                .to_owned(),
        ));
    }
    Ok(len)
}

/// Pure `ChaCha20` does not exist in a FIPS build.
#[cfg(not(feature = "non-fips"))]
pub(super) fn chacha20_nonce_length(
    _request: Option<&CryptographicParameters>,
    _stored: Option<&CryptographicParameters>,
    _nonce: Option<&[u8]>,
) -> KResult<usize> {
    Err(chacha20_not_in_fips())
}

/// Refusal of pure `ChaCha20` in a FIPS build.
#[cfg(not(feature = "non-fips"))]
pub(crate) fn chacha20_not_in_fips() -> KmsError {
    KmsError::Kmip21Error(
        ErrorReason::Unsupported_Cryptographic_Parameters,
        "ChaCha20 is not available in FIPS mode".to_owned(),
    )
}

/// An AES-GCM IV is generated inside the FIPS module (NIST SP 800-38D §9.1, FIPS 140-3 IG C.H):
/// a FIPS build refuses one supplied by the caller.
fn ensure_no_caller_gcm_iv(cipher: SymCipher, iv: Option<&[u8]>) -> KResult<()> {
    if !cipher.iv_generated_by_module() || iv.is_none_or(<[u8]>::is_empty) {
        return Ok(());
    }
    Err(KmsError::Kmip21Error(
        ErrorReason::Invalid_Field,
        "Encrypt: an IV/Counter/Nonce cannot be supplied for AES-GCM in FIPS mode: it is \
         generated inside the FIPS module"
            .to_owned(),
    ))
}

/// IV used, ciphertext and tag of a single-shot symmetric encryption.
type SymmetricEncryption<'a> = (Cow<'a, [u8]>, Vec<u8>, Vec<u8>);

/// Single-shot symmetric encryption: the IV used, the ciphertext and the tag.
///
/// An AES-GCM IV that the FIPS module must generate is drawn by the OpenSSL provider and
/// returned in place of the (empty) `nonce`.
fn encrypt_symmetric<'a>(
    cipher: SymCipher,
    key: &[u8],
    nonce: Cow<'a, [u8]>,
    aad: &[u8],
    plaintext: &[u8],
    padding_method: PaddingMethod,
) -> KResult<SymmetricEncryption<'a>> {
    if cipher.iv_generated_by_module() {
        let (iv, ciphertext, tag) = aes_gcm_encrypt_generated_iv(cipher, key, aad, plaintext)?;
        return Ok((Cow::Owned(iv), ciphertext, tag));
    }
    let (ciphertext, tag) = sym_encrypt(cipher, key, &nonce, aad, plaintext, Some(padding_method))?;
    Ok((nonce, ciphertext, tag))
}

fn invalid_tag_length() -> KmsError {
    KmsError::Kmip21Error(
        ErrorReason::Bad_Cryptographic_Parameters,
        "L_KMIPCRYPTO_random:invalid-tag-length".to_owned(),
    )
}

/// Validated `Tag Length` (bytes) requested for an authenticated encryption, `None` for the
/// cipher's full tag. GCM and ChaCha20-Poly1305 accept 12 to 16 bytes (truncation, see
/// [`SymCipher::min_tag_size`]); other AEAD ciphers only their full tag length.
pub(super) fn tag_length(
    cp: Option<&CryptographicParameters>,
    cipher: SymCipher,
) -> KResult<Option<usize>> {
    let Some(requested) = cp.and_then(|cp| cp.tag_length) else {
        return Ok(None);
    };
    if cipher.tag_size() == 0 {
        return Err(KmsError::Kmip21Error(
            ErrorReason::Unsupported_Cryptographic_Parameters,
            "TagLength is only supported for authenticated encryption modes".to_owned(),
        ));
    }
    let requested = usize::try_from(requested).map_err(|_e| invalid_tag_length())?;
    if !(cipher.min_tag_size()..=cipher.tag_size()).contains(&requested) {
        return Err(invalid_tag_length());
    }
    Ok(Some(requested))
}

/// [`tag_length`] for a new encryption: a FIPS build only seals AES-GCM with the full tag
/// (see [`SymCipher::min_encrypt_tag_size`]); decryption keeps accepting [`tag_length`]'s range.
fn encryption_tag_length(
    cp: Option<&CryptographicParameters>,
    cipher: SymCipher,
) -> KResult<Option<usize>> {
    tag_length(cp, cipher)?
        .map(|len| {
            if len < cipher.min_encrypt_tag_size() {
                Err(invalid_tag_length())
            } else {
                Ok(len)
            }
        })
        .transpose()
}

fn truncate_tag(mut tag: Vec<u8>, tag_length: Option<usize>) -> Vec<u8> {
    if let Some(len) = tag_length {
        tag.truncate(len);
    }
    tag
}

/// Ciphers whose OpenSSL streaming matches their one-shot output, hence usable for multi-part
/// operations. XTS (one data unit per call), key wrapping, GCM-SIV and the custom `ChaCha20`
/// nonce layout are single-part only (KMIP 2.1 §6.1: multi-part support is optional).
pub(super) fn ensure_multi_part_cipher(op: &str, cipher: SymCipher) -> KResult<()> {
    let supported = match cipher {
        SymCipher::Aes128Ecb
        | SymCipher::Aes192Ecb
        | SymCipher::Aes256Ecb
        | SymCipher::Aes128Cbc
        | SymCipher::Aes192Cbc
        | SymCipher::Aes256Cbc
        | SymCipher::Aes128Gcm
        | SymCipher::Aes192Gcm
        | SymCipher::Aes256Gcm => true,
        #[cfg(feature = "non-fips")]
        SymCipher::Chacha20Poly1305 => true,
        _ => false,
    };
    if !supported {
        return Err(KmsError::Kmip21Error(
            ErrorReason::Feature_Not_Supported,
            format!("{op}: multi-part operations are not supported with {cipher:?}"),
        ));
    }
    Ok(())
}

/// Default padding: none for ECB (KMIP mandatory vectors), PKCS#5 otherwise.
pub(super) fn padding_method(
    cp: Option<&CryptographicParameters>,
    cipher: SymCipher,
) -> PaddingMethod {
    cp.and_then(|cp| cp.padding_method).unwrap_or(match cipher {
        SymCipher::Aes128Ecb | SymCipher::Aes192Ecb | SymCipher::Aes256Ecb => PaddingMethod::None,
        _ => PaddingMethod::PKCS5,
    })
}

/// Whether OpenSSL must pad (ECB/CBC only); other padding methods are unsupported.
pub(super) fn openssl_padding(padding: PaddingMethod) -> KResult<bool> {
    match padding {
        PaddingMethod::None => Ok(false),
        PaddingMethod::PKCS5 => Ok(true),
        other => Err(KmsError::Kmip21Error(
            ErrorReason::Unsupported_Cryptographic_Parameters,
            format!("Padding method {other:?} is not currently supported"),
        )),
    }
}

/// State of a multi-part encryption.
struct EncryptState {
    cipher: StreamCipher,
    tag_length: Option<usize>,
    nonce_to_return: Option<Vec<u8>>,
    /// An AES-GCM IV generated by the FIPS provider, not yet returned to the client: it is
    /// known once the provider has drawn it (first data or the final part).
    iv_pending: bool,
    fixed: FixedFields,
}

/// Multi-part symmetric encryption (KMIP 2.1 §6.1 and §6.1.17): the OpenSSL cipher context
/// is kept server-side under the Correlation Value; the tag is returned with the final part.
fn encrypt_multi_part(
    kms: &KMS,
    owm: &ObjectWithMetadata,
    request: &Encrypt,
    part: Part<'_>,
    user: &UserId,
) -> KResult<EncryptResponse> {
    let owner = StreamOwner {
        op: EncryptOp::OP_NAME,
        user,
        key_uid: owm.id(),
    };
    let ((data, nonce, tag), correlation_value) = kms.multi_part.run(
        &kms.rng,
        part,
        owner,
        || {
            if !matches!(owm.object(), Object::SymmetricKey { .. }) {
                return Err(KmsError::Kmip21Error(
                    ErrorReason::Feature_Not_Supported,
                    "Encrypt: multi-part encryption is only supported with symmetric keys"
                        .to_owned(),
                ));
            }
            let (key_bytes, cipher) = get_key_and_cipher(request, owm)?;
            ensure_multi_part_cipher(EncryptOp::OP_NAME, cipher)?;
            let stored_cp = owm.attributes().cryptographic_parameters.as_ref();
            let (nonce, generated) = encryption_nonce(request, stored_cp, cipher, &kms.rng)?;
            let tag_length =
                encryption_tag_length(request.cryptographic_parameters.as_ref(), cipher)?;
            let padding = openssl_padding(padding_method(
                request.cryptographic_parameters.as_ref(),
                cipher,
            ))?;
            let aad = request
                .authenticated_encryption_additional_data
                .as_deref()
                .map_or(EMPTY_SLICE, Vec::as_slice);
            let module_iv = cipher.iv_generated_by_module();
            let mut stream = if module_iv {
                cipher.gcm_stream_cipher_generated_iv(key_bytes, aad)?
            } else {
                cipher.stream_cipher(Mode::Encrypt, key_bytes, &nonce, aad)?
            };
            stream.set_padding(padding);
            Ok(EncryptState {
                cipher: stream,
                tag_length,
                fixed: FixedFields::new(request.cryptographic_parameters.as_ref(), &nonce, aad),
                nonce_to_return: (generated && !module_iv).then(|| nonce.into_owned()),
                iv_pending: generated && module_iv,
            })
        },
        |state, last| {
            state.fixed.check(
                EncryptOp::OP_NAME,
                request.cryptographic_parameters.as_ref(),
                request.i_v_counter_nonce.as_deref().map(Vec::as_slice),
                request
                    .authenticated_encryption_additional_data
                    .as_deref()
                    .map(Vec::as_slice),
            )?;
            let mut output = state.cipher.update(
                request
                    .data
                    .as_deref()
                    .map_or(EMPTY_SLICE, |d| d.as_slice()),
            )?;
            let tag = if last {
                let (tail, tag) = state.cipher.finalize_encryption()?;
                output.extend_from_slice(&tail);
                (!tag.is_empty()).then(|| truncate_tag(tag, state.tag_length))
            } else {
                None
            };
            let nonce = if state.iv_pending {
                let iv = state.cipher.generated_iv().map(<[u8]>::to_vec);
                state.iv_pending = iv.is_none();
                iv
            } else {
                state.nonce_to_return.take()
            };
            Ok((output, nonce, tag))
        },
    )?;
    Ok(EncryptResponse {
        unique_identifier: UniqueIdentifier::TextString(owm.id().to_owned()),
        data: (!data.is_empty()).then(|| data.into()),
        i_v_counter_nonce: nonce.map(Into::into),
        correlation_value,
        authenticated_encryption_tag: tag.map(Into::into),
    })
}

/// A symmetric key is bound to its own `Cryptographic Algorithm` (key separation, NIST SP
/// 800-57 Part 1 §5.2): a request naming another cipher is refused. A `ChaCha20` key also runs
/// `ChaCha20Poly1305` (`ckms` creates only `ChaCha20` keys). A key with no recorded algorithm
/// (a legacy row or a Raw import) is not bound. Pure `ChaCha20` is bound by
/// [`chacha20_key_parameters`], which also locks its nonce mode.
pub(super) fn ensure_cipher_matches_key(
    key_algorithm: Option<CryptographicAlgorithm>,
    requested: CryptographicAlgorithm,
) -> KResult<()> {
    match key_algorithm {
        Some(key)
            if key != requested
                && requested != CryptographicAlgorithm::ChaCha20
                && (key, requested)
                    != (
                        CryptographicAlgorithm::ChaCha20,
                        CryptographicAlgorithm::ChaCha20Poly1305,
                    ) =>
        {
            Err(KmsError::Kmip21Error(
                ErrorReason::Bad_Cryptographic_Parameters,
                format!("a {key} key cannot be used with the {requested} algorithm"),
            ))
        }
        _ => Ok(()),
    }
}

fn get_key_and_cipher<'a>(
    request: &Encrypt,
    owm: &'a ObjectWithMetadata,
) -> KResult<(&'a [u8], SymCipher)> {
    trace!("Entering get_key_and_cipher");
    // Make sure that the key used to encrypt can be used to encrypt.
    if !owm
        .object()
        .attributes()
        .unwrap_or_else(|_| owm.attributes())
        .is_usage_authorized_for(CryptographicUsageMask::Encrypt)?
    {
        return Err(KmsError::Kmip21Error(
            ErrorReason::Incompatible_Cryptographic_Usage_Mask,
            "CryptographicUsageMask not authorized for Encrypt".to_owned(),
        ));
    }
    let key_block = owm.object().key_block()?;
    // Prevent FPE_FF1 keys from being misused for standard symmetric operations.
    // FPE_FF1 encryption is handled before this point; reaching here with an FPE_FF1
    // key means the caller explicitly requested a different algorithm, which is a misuse.
    if key_block.cryptographic_algorithm().copied() == Some(CryptographicAlgorithm::FPE_FF1) {
        return Err(KmsError::Kmip21Error(
            ErrorReason::Incompatible_Cryptographic_Usage_Mask,
            "an FPE_FF1 key may only be used for FPE_FF1 encrypt operations".to_owned(),
        ));
    }
    let key_bytes = key_block.key_bytes_ref()?;
    let aead = match key_block.key_format_type {
        KeyFormatType::TransparentSymmetricKey | KeyFormatType::Raw => {
            // recover the cryptographic algorithm from the request or the key block or default to AES
            let req_cp = request.cryptographic_parameters.as_ref();
            let stored_cp = owm.attributes().cryptographic_parameters.as_ref();
            let cryptographic_algorithm = req_cp
                .and_then(|cp| cp.cryptographic_algorithm)
                .or_else(|| stored_cp.and_then(|cp| cp.cryptographic_algorithm))
                .or_else(|| key_block.cryptographic_algorithm().copied())
                .unwrap_or(CryptographicAlgorithm::AES);
            ensure_cipher_matches_key(
                key_block.cryptographic_algorithm().copied(),
                cryptographic_algorithm,
            )?;
            // Block cipher mode may be only on stored attributes (e.g. ECB). If absent in request, fallback to stored.
            let block_cipher_mode = req_cp
                .and_then(|cp| cp.block_cipher_mode)
                .or_else(|| stored_cp.and_then(|cp| cp.block_cipher_mode));
            SymCipher::from_algorithm_and_key_size(
                cryptographic_algorithm,
                block_cipher_mode,
                key_bytes.len(),
            )?
        }
        other => {
            return Err(KmsError::NotSupported(format!(
                "symmetric encryption with keys of format: {other}"
            )));
        }
    };
    Ok((key_bytes, aead))
}

fn encrypt_with_public_key(
    request: &Encrypt,
    server_params: &ServerParams,
    owm: &ObjectWithMetadata,
    rng: &KmsRng,
) -> KResult<EncryptResponse> {
    // Make sure that the key used to encrypt can be used to encrypt.
    if !owm
        .object()
        .attributes()
        .unwrap_or_else(|_| owm.attributes())
        .is_usage_authorized_for(CryptographicUsageMask::Encrypt)?
    {
        return Err(KmsError::Kmip21Error(
            ErrorReason::Incompatible_Cryptographic_Usage_Mask,
            "CryptographicUsageMask not authorized for Encrypt".to_owned(),
        ));
    }

    let key_block = owm.object().key_block()?;

    match &key_block.key_format_type {
        #[cfg(feature = "non-fips")]
        KeyFormatType::ConfigurableKEMPublicKey => {
            use cosmian_kms_server_database::reexport::cosmian_kms_crypto::crypto::kem::{
                kem_encaps, kem_key_components,
            };

            use crate::core::operations::algorithm_policy::enforce_kmip_algorithm_policy_for_kem_components;

            reject_kem_plaintext(request)?;
            let (ek_bytes, _) = owm.object().key_block()?.key_bytes_and_attributes()?;
            enforce_kmip_algorithm_policy_for_kem_components(
                server_params,
                "Encrypt",
                owm.id(),
                kem_key_components(&ek_bytes)?,
            )?;
            let (key, enc) = kem_encaps(&ek_bytes)?;
            kem_encrypt_response(owm.id(), request, key, enc)
        }
        #[cfg(feature = "non-fips")]
        KeyFormatType::CoverCryptPublicKey => {
            CoverCryptEncryption::instantiate(Covercrypt::default(), owm.id(), owm.object())?
                .encrypt(request)
                .map_err(Into::into)
        }
        KeyFormatType::TransparentECPublicKey
        | KeyFormatType::TransparentRSAPublicKey
        | KeyFormatType::PKCS1
        | KeyFormatType::PKCS8
        | KeyFormatType::Raw => {
            // Check for KEM: if the key's algorithm is ML-KEM or hybrid KEM, perform encapsulation
            // instead of standard encryption.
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
                    use cosmian_kms_server_database::reexport::cosmian_kms_crypto::crypto::pqc::ml_kem::ml_kem_encapsulate;
                    reject_kem_plaintext(request)?;
                    let (pub_bytes, _) = key_block.key_bytes_and_attributes()?;
                    let (shared_secret, ciphertext) = ml_kem_encapsulate(&pub_bytes)?;
                    return kem_encrypt_response(
                        owm.id(),
                        request,
                        Zeroizing::new(shared_secret),
                        Zeroizing::new(ciphertext),
                    );
                }
                if let Some(
                    algo @ (CryptographicAlgorithm::X25519MLKEM768
                    | CryptographicAlgorithm::X448MLKEM1024),
                ) = key_algo
                {
                    use cosmian_kms_server_database::reexport::cosmian_kms_crypto::crypto::pqc::hybrid_kem::hybrid_kem_encapsulate;
                    reject_kem_plaintext(request)?;
                    let (pub_bytes, _) = key_block.key_bytes_and_attributes()?;
                    let (shared_secret, ciphertext) = hybrid_kem_encapsulate(algo, &pub_bytes)?;
                    return kem_encrypt_response(
                        owm.id(),
                        request,
                        Zeroizing::new(shared_secret),
                        Zeroizing::new(ciphertext),
                    );
                }
            }

            let plaintext = request.data.as_ref().ok_or_else(|| {
                KmsError::InvalidRequest("Encrypt: data to encrypt must be provided".to_owned())
            })?;
            trace!(
                "matching on key format type: {:?}",
                key_block.key_format_type
            );
            let public_key = kmip_public_key_to_openssl(owm.object())?;
            trace!("OpenSSL Public Key instantiated before encryption");
            encrypt_with_pkey(
                request,
                server_params,
                owm.id(),
                owm.attributes(),
                plaintext,
                &public_key,
                rng,
            )
        }
        other => Err(KmsError::NotSupported(format!(
            "encryption with public keys of format: {other}"
        ))),
    }
}

/// A KEM encapsulation generates its own shared secret: refuse plaintext rather than
/// silently ignoring it.
fn reject_kem_plaintext(request: &Encrypt) -> KResult<()> {
    if request.data.as_ref().is_some_and(|data| !data.is_empty()) {
        return Err(KmsError::InvalidRequest(
            "Encrypt: a KEM public key encapsulates a fresh shared secret; data to encrypt must \
             be empty"
                .to_owned(),
        ));
    }
    Ok(())
}

/// The `Encrypt` response of every KEM public key: the shared secret and the encapsulation
/// packed as a serialized tuple in `Data`. The encapsulation is a ciphertext, so it must not
/// travel in `IVCounterNonce`, which carries public cipher metadata (an IV/counter/nonce).
fn kem_encrypt_response(
    uid: &str,
    request: &Encrypt,
    shared_secret: Zeroizing<Vec<u8>>,
    encapsulation: Zeroizing<Vec<u8>>,
) -> KResult<EncryptResponse> {
    use cosmian_kms_server_database::reexport::cosmian_kms_crypto::crypto::pqc::pack_kem_encapsulation;

    Ok(EncryptResponse {
        unique_identifier: UniqueIdentifier::TextString(uid.to_owned()),
        data: Some(pack_kem_encapsulation(shared_secret, encapsulation)?.into()),
        i_v_counter_nonce: None,
        correlation_value: request.correlation_value.clone(),
        authenticated_encryption_tag: None,
    })
}

fn encrypt_with_pkey(
    request: &Encrypt,
    server_params: &ServerParams,
    key_id: &str,
    key_attributes: &Attributes,
    plaintext: &[u8],
    public_key: &PKey<Public>,
    rng: &KmsRng,
) -> KResult<EncryptResponse> {
    let ciphertext = match public_key.id() {
        Id::RSA => {
            // Merge stored key cryptographic parameters (from key attributes if available via request? For encryption,
            // we only have the request parameters and the key's own attributes if we retrieved them earlier.
            // Here we do not have direct access to the key's Attributes (only key id + public key) so we rely solely
            // on request parameters for now. If future need arises we can thread Attributes through.
            encrypt_with_rsa(
                public_key,
                request.cryptographic_parameters.as_ref(),
                plaintext,
                rng,
            )?
        }
        Id::EC | Id::X25519 | Id::ED25519 => encrypt_with_ecies(
            server_params,
            key_id,
            key_attributes,
            plaintext,
            public_key,
            rng,
        )?,
        other => return Err(unsupported_public_key_type(other)),
    };
    Ok(EncryptResponse {
        unique_identifier: UniqueIdentifier::TextString(key_id.to_owned()),
        data: Some(ciphertext.into()),
        i_v_counter_nonce: None,
        correlation_value: request.correlation_value.clone(),
        authenticated_encryption_tag: None,
    })
}

fn unsupported_public_key_type(id: Id) -> KmsError {
    KmsError::Kmip21Error(
        ErrorReason::Unsupported_Cryptographic_Parameters,
        format!("Encrypt: public key type not supported: {id:?}"),
    )
}

/// ECIES encryption, once the key passes the fixed-suite policy.
#[cfg(feature = "non-fips")]
fn encrypt_with_ecies(
    server_params: &ServerParams,
    key_id: &str,
    key_attributes: &Attributes,
    plaintext: &[u8],
    public_key: &PKey<Public>,
    rng: &KmsRng,
) -> KResult<Vec<u8>> {
    enforce_ecies_fixed_suite_for_attributes(server_params, "Encrypt", key_id, key_attributes)?;
    Ok(ecies_encrypt(rng, public_key, plaintext)?)
}

/// ECIES does not exist in a FIPS build.
#[cfg(not(feature = "non-fips"))]
fn encrypt_with_ecies(
    _server_params: &ServerParams,
    _key_id: &str,
    _key_attributes: &Attributes,
    _plaintext: &[u8],
    public_key: &PKey<Public>,
    _rng: &KmsRng,
) -> KResult<Vec<u8>> {
    Err(unsupported_public_key_type(public_key.id()))
}

fn encrypt_with_rsa(
    public_key: &PKey<Public>,
    cryptographic_parameters: Option<&CryptographicParameters>,
    plaintext: &[u8],
    rng: &KmsRng,
) -> KResult<Vec<u8>> {
    let (algorithm, padding, hashing_fn, _) =
        default_cryptographic_parameters(cryptographic_parameters);
    let (mgf1_hash_fn, label) = cryptographic_parameters.map_or((hashing_fn, None), |cp| {
        (
            cp.mask_generator_hashing_algorithm.unwrap_or(hashing_fn),
            cp.p_source.as_deref(),
        )
    });
    debug!(
        "encrypting with RSA {algorithm:?} {padding:?} hashing_fn:{hashing_fn:?} mgf1:{mgf1_hash_fn:?} label_len:{}",
        label.map_or(0, <[u8]>::len)
    );

    Ok(match (algorithm, padding) {
        (CryptographicAlgorithm::RSA, PaddingMethod::None) => {
            ckm_rsa_aes_key_wrap(rng, public_key, hashing_fn, plaintext)?
        }
        (CryptographicAlgorithm::RSA, PaddingMethod::OAEP) => {
            ckm_rsa_pkcs_oaep_encrypt(public_key, hashing_fn, mgf1_hash_fn, label, plaintext)?
        }
        #[cfg(feature = "non-fips")]
        (CryptographicAlgorithm::RSA, PaddingMethod::PKCS1v15) => {
            ckm_rsa_pkcs_encrypt(public_key, plaintext)?
        }
        _ => {
            return Err(KmsError::Kmip21Error(
                ErrorReason::Unsupported_Cryptographic_Parameters,
                "Encrypt: algorithm or padding method not supported for RSA encryption".to_owned(),
            ));
        }
    })
}

/// No key `Attributes` are available when encrypting with a raw certificate: an ECIES-capable
/// certificate key falls back to strict `PKey`-id enforcement.
#[cfg(feature = "non-fips")]
fn certificate_ecies_refusal(
    server_params: &ServerParams,
    key_id: &str,
    public_key: &PKey<Public>,
) -> Option<KmsError> {
    match public_key.id() {
        Id::EC | Id::X25519 | Id::ED25519 => {
            enforce_ecies_fixed_suite_for_pkey_id(server_params, "Encrypt", key_id, public_key.id())
                .err()
        }
        _ => None,
    }
}

/// ECIES does not exist in a FIPS build.
#[cfg(not(feature = "non-fips"))]
const fn certificate_ecies_refusal(
    _server_params: &ServerParams,
    _key_id: &str,
    _public_key: &PKey<Public>,
) -> Option<KmsError> {
    None
}

fn encrypt_with_certificate(
    request: &Encrypt,
    server_params: &ServerParams,
    key_id: &str,
    certificate_value: &[u8],
    rng: &KmsRng,
) -> KResult<EncryptResponse> {
    let plaintext = request.data.as_ref().ok_or_else(|| {
        KmsError::InvalidRequest("Encrypt: data to encrypt must be provided".to_owned())
    })?;
    let cert = X509::from_der(certificate_value)
        .map_err(|e| KmipError::ConversionError(format!("invalid X509 DER: {e:?}")))?;
    let public_key = cert.public_key().map_err(|e| {
        KmipError::ConversionError(format!("invalid certificate public key: error: {e:?}"))
    })?;
    if let Some(error) = certificate_ecies_refusal(server_params, key_id, &public_key) {
        return Err(error);
    }
    encrypt_with_pkey(
        request,
        server_params,
        key_id,
        &Attributes::default(),
        plaintext,
        &public_key,
        rng,
    )
}

#[cfg(test)]
mod cipher_binding_tests {
    use cosmian_kms_server_database::reexport::cosmian_kmip::{
        kmip_0::kmip_types::{CryptographicUsageMask, ErrorReason},
        kmip_2_1::{
            extra::tagging::{EMPTY_TAGS, VENDOR_ID_COSMIAN},
            kmip_operations::{Decrypt, Encrypt},
            kmip_types::{CryptographicAlgorithm, CryptographicParameters, UniqueIdentifier},
            requests::symmetric_key_create_request,
        },
    };

    use super::ensure_cipher_matches_key;
    use crate::{
        core::KMS, error::KmsError, middlewares::UserId, result::KResult,
        tests::test_utils::test_kms,
    };

    fn is_bad(result: &KResult<()>) -> bool {
        matches!(
            result,
            Err(KmsError::Kmip21Error(
                ErrorReason::Bad_Cryptographic_Parameters,
                _
            ))
        )
    }

    #[test]
    fn requested_cipher_must_match_the_key() {
        use CryptographicAlgorithm as A;
        for (key, requested) in [
            (A::AES, A::AES),
            (A::ChaCha20, A::ChaCha20Poly1305),
            (A::ChaCha20Poly1305, A::ChaCha20Poly1305),
        ] {
            ensure_cipher_matches_key(Some(key), requested).unwrap();
        }
        // A key with no recorded algorithm is not bound.
        ensure_cipher_matches_key(None, A::ChaCha20Poly1305).unwrap();
        for (key, requested) in [
            (A::HMACSHA256, A::AES),
            (A::AES, A::ChaCha20Poly1305),
            (A::AES, A::Camellia),
            (A::AES, A::ARIA),
            (A::Camellia, A::AES),
        ] {
            assert!(
                is_bad(&ensure_cipher_matches_key(Some(key), requested)),
                "{key} / {requested}"
            );
        }
    }

    /// Creates a symmetric key of `algorithm` allowed to Encrypt and Decrypt.
    async fn key(
        kms: &KMS,
        user: &UserId,
        algorithm: CryptographicAlgorithm,
    ) -> KResult<UniqueIdentifier> {
        let mut create = symmetric_key_create_request(
            VENDOR_ID_COSMIAN,
            None,
            256,
            algorithm,
            EMPTY_TAGS,
            false,
            None,
        )?;
        create.attributes.cryptographic_usage_mask =
            Some(CryptographicUsageMask::Encrypt | CryptographicUsageMask::Decrypt);
        Ok(kms.create(create, user).await?.unique_identifier)
    }

    fn requesting(algorithm: CryptographicAlgorithm) -> CryptographicParameters {
        CryptographicParameters {
            cryptographic_algorithm: Some(algorithm),
            ..CryptographicParameters::default()
        }
    }

    /// Encrypt and Decrypt under `uid` with `algorithm` both fail with
    /// `Bad_Cryptographic_Parameters`.
    async fn assert_refused(
        kms: &KMS,
        user: &UserId,
        uid: &UniqueIdentifier,
        algorithm: CryptographicAlgorithm,
    ) {
        let encrypt = kms
            .encrypt(
                Encrypt {
                    unique_identifier: Some(uid.clone()),
                    cryptographic_parameters: Some(requesting(algorithm)),
                    data: Some(b"plaintext".to_vec().into()),
                    ..Encrypt::default()
                },
                user,
            )
            .await
            .map(|_| ());
        let decrypt = kms
            .decrypt(
                Decrypt {
                    unique_identifier: Some(uid.clone()),
                    cryptographic_parameters: Some(requesting(algorithm)),
                    data: Some(vec![0; 32]),
                    i_v_counter_nonce: Some(vec![0; 12].into()),
                    authenticated_encryption_tag: Some(vec![0; 16].into()),
                    ..Decrypt::default()
                },
                user,
            )
            .await
            .map(|_| ());
        for result in [encrypt, decrypt] {
            assert!(is_bad(&result), "{algorithm}: {result:?}");
        }
    }

    /// Encrypts then decrypts under `uid` with `algorithm`.
    async fn round_trip(
        kms: &KMS,
        user: &UserId,
        uid: &UniqueIdentifier,
        algorithm: CryptographicAlgorithm,
    ) -> KResult<()> {
        let encrypted = kms
            .encrypt(
                Encrypt {
                    unique_identifier: Some(uid.clone()),
                    cryptographic_parameters: Some(requesting(algorithm)),
                    data: Some(b"plaintext".to_vec().into()),
                    ..Encrypt::default()
                },
                user,
            )
            .await?;
        let decrypted = kms
            .decrypt(
                Decrypt {
                    unique_identifier: Some(uid.clone()),
                    cryptographic_parameters: Some(requesting(algorithm)),
                    data: encrypted.data.map(|d| d.to_vec()),
                    i_v_counter_nonce: encrypted.i_v_counter_nonce,
                    authenticated_encryption_tag: encrypted.authenticated_encryption_tag,
                    ..Decrypt::default()
                },
                user,
            )
            .await?;
        assert_eq!(decrypted.data.unwrap().as_slice(), b"plaintext");
        Ok(())
    }

    /// #1887: an HMAC key cannot encrypt or decrypt with AES; an AES key still does.
    #[tokio::test]
    async fn test_hmac_key_refuses_aes() -> KResult<()> {
        let kms = test_kms().await?;
        let user = UserId::from("user");
        let hmac = key(&kms, &user, CryptographicAlgorithm::HMACSHA256).await?;
        assert_refused(&kms, &user, &hmac, CryptographicAlgorithm::AES).await;
        let aes = key(&kms, &user, CryptographicAlgorithm::AES).await?;
        round_trip(&kms, &user, &aes, CryptographicAlgorithm::AES).await
    }

    /// #1887: an AES key refuses the other ciphers; a `ChaCha20` key runs `ChaCha20Poly1305`.
    #[cfg(feature = "non-fips")]
    #[tokio::test]
    async fn test_aes_key_refuses_other_ciphers() -> KResult<()> {
        let kms = test_kms().await?;
        let user = UserId::from("user");
        let aes = key(&kms, &user, CryptographicAlgorithm::AES).await?;
        for other in [
            CryptographicAlgorithm::ChaCha20Poly1305,
            CryptographicAlgorithm::Camellia,
            CryptographicAlgorithm::ARIA,
        ] {
            assert_refused(&kms, &user, &aes, other).await;
        }
        let chacha20 = key(&kms, &user, CryptographicAlgorithm::ChaCha20).await?;
        round_trip(
            &kms,
            &user,
            &chacha20,
            CryptographicAlgorithm::ChaCha20Poly1305,
        )
        .await
    }
}

#[cfg(test)]
#[cfg(feature = "non-fips")]
mod chacha20_tests {
    use cosmian_kms_server_database::reexport::cosmian_kmip::{
        kmip_0::kmip_types::{CryptographicUsageMask, ErrorReason},
        kmip_2_1::{
            extra::{
                BulkData,
                tagging::{EMPTY_TAGS, VENDOR_ID_COSMIAN},
            },
            kmip_attributes::{Attribute, Attributes},
            kmip_operations::{
                AddAttribute, Decrypt, DeleteAttribute, Encrypt, ModifyAttribute, ReKey,
                SetAttribute,
            },
            kmip_types::{
                AttributeReference, CryptographicAlgorithm, CryptographicParameters, Tag,
                UniqueIdentifier,
            },
            requests::{create_symmetric_key_kmip_object, import_object_request},
        },
    };

    use crate::{
        core::KMS, error::KmsError, middlewares::UserId, result::KResult,
        tests::test_utils::test_kms,
    };

    // RFC 8439 §2.4.2 test vector (initial counter 1).
    const RFC8439_KEY: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
    const RFC8439_NONCE: &str = "000000000000004a00000000";
    const RFC8439_PLAINTEXT: &str = "4c616469657320616e642047656e746c656d656e206f662074686520636c617373206f66202739393a204966204920636f756c64206f6666657220796f75206f6e6c79206f6e652074697020666f7220746865206675747572652c2073756e73637265656e20776f756c642062652069742e";
    const RFC8439_CIPHERTEXT: &str = "6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0bf91b65c5524733ab8f593dabcd62b3571639d624e65152ab8f530c359f0861d807ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab77937365af90bbf74a35be6b40b8eedf2785e42874d";
    const N8: [u8; 8] = [1, 2, 3, 4, 5, 6, 7, 8];
    const N12_ZERO_PREFIX: [u8; 12] = [0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8];
    const N12: [u8; 12] = [9, 9, 9, 9, 1, 2, 3, 4, 5, 6, 7, 8];

    fn params(iv_length: i32) -> CryptographicParameters {
        CryptographicParameters {
            iv_length: Some(iv_length),
            ..CryptographicParameters::default()
        }
    }

    /// Import a `ChaCha20` key whose stored Cryptographic Parameters carry `iv_length` (the pin).
    async fn chacha20_key(
        kms: &KMS,
        user: &UserId,
        key: &[u8],
        iv_length: Option<i32>,
    ) -> UniqueIdentifier {
        import_chacha20(kms, user, None, key, iv_length)
            .await
            .unwrap()
    }

    /// Import (replacing `uid` when given) a `ChaCha20` key whose `IV Length` is `iv_length`.
    async fn import_chacha20(
        kms: &KMS,
        user: &UserId,
        uid: Option<&UniqueIdentifier>,
        key: &[u8],
        iv_length: Option<i32>,
    ) -> KResult<UniqueIdentifier> {
        let attributes = chacha20_attributes(iv_length);
        let object = create_symmetric_key_kmip_object(VENDOR_ID_COSMIAN, key, &attributes).unwrap();
        let import = import_object_request(
            VENDOR_ID_COSMIAN,
            uid.map(ToString::to_string),
            object,
            Some(attributes),
            false,
            uid.is_some(),
            EMPTY_TAGS,
        )
        .unwrap();
        Ok(kms.import(import, user).await?.unique_identifier)
    }

    fn chacha20_attributes(iv_length: Option<i32>) -> Attributes {
        Attributes {
            cryptographic_algorithm: Some(CryptographicAlgorithm::ChaCha20),
            cryptographic_length: Some(256),
            cryptographic_usage_mask: Some(
                CryptographicUsageMask::Encrypt | CryptographicUsageMask::Decrypt,
            ),
            cryptographic_parameters: iv_length.map(params),
            ..Attributes::default()
        }
    }

    fn encrypt(
        uid: &UniqueIdentifier,
        data: &[u8],
        nonce: Option<&[u8]>,
        iv_length: Option<i32>,
    ) -> Encrypt {
        Encrypt {
            unique_identifier: Some(uid.clone()),
            cryptographic_parameters: iv_length.map(params),
            data: Some(data.to_vec().into()),
            i_v_counter_nonce: nonce.map(|n| n.to_vec().into()),
            ..Encrypt::default()
        }
    }

    fn decrypt(
        uid: &UniqueIdentifier,
        data: &[u8],
        nonce: &[u8],
        iv_length: Option<i32>,
    ) -> Decrypt {
        Decrypt {
            unique_identifier: Some(uid.clone()),
            cryptographic_parameters: iv_length.map(params),
            data: Some(data.to_vec()),
            i_v_counter_nonce: Some(nonce.to_vec().into()),
            ..Decrypt::default()
        }
    }

    fn invalid_field<T: std::fmt::Debug>(r: KResult<T>, message: &str) {
        match r {
            Err(KmsError::Kmip21Error(ErrorReason::Invalid_Field, m)) => {
                assert!(m.contains(message), "{m}");
            }
            other => panic!("expected Invalid_Field `{message}`, got {other:?}"),
        }
    }

    async fn round_trip(
        kms: &KMS,
        user: &UserId,
        uid: &UniqueIdentifier,
        nonce: Option<&[u8]>,
        iv_length: Option<i32>,
    ) -> Vec<u8> {
        let response = kms
            .encrypt(encrypt(uid, b"plaintext", nonce, iv_length), user)
            .await
            .unwrap();
        let used = response
            .i_v_counter_nonce
            .map_or_else(|| nonce.unwrap().to_vec(), |n| n.to_vec());
        let decrypted = kms
            .decrypt(
                decrypt(uid, &response.data.unwrap(), &used, iv_length),
                user,
            )
            .await
            .unwrap();
        assert_eq!(decrypted.data.unwrap().as_slice(), b"plaintext");
        used
    }

    #[tokio::test]
    async fn test_chacha20_rfc8439_pinned_96_key() {
        let kms = test_kms().await.unwrap();
        let user = UserId::from("user");
        let uid = chacha20_key(&kms, &user, &hex::decode(RFC8439_KEY).unwrap(), Some(96)).await;
        // Server encryption starts at counter 0: block 0 covers the 64-byte prefix, the RFC
        // plaintext then runs from counter 1 as in RFC 8439 §2.4.2.
        let mut plaintext = vec![0_u8; 64];
        plaintext.extend(hex::decode(RFC8439_PLAINTEXT).unwrap());
        let nonce = hex::decode(RFC8439_NONCE).unwrap();
        let response = kms
            .encrypt(encrypt(&uid, &plaintext, Some(&nonce), None), &user)
            .await
            .unwrap();
        let ciphertext = response.data.unwrap();
        assert_eq!(hex::encode(&ciphertext[64..]), RFC8439_CIPHERTEXT);
        let decrypted = kms
            .decrypt(decrypt(&uid, &ciphertext, &nonce, None), &user)
            .await
            .unwrap();
        assert_eq!(decrypted.data.unwrap().as_slice(), plaintext.as_slice());

        // The pin refuses an 8-byte nonce and a conflicting request IV Length.
        invalid_field(
            kms.encrypt(encrypt(&uid, b"m", Some(&N8), None), &user)
                .await,
            "a 8-byte ChaCha20 nonce does not match IV Length 96 bits",
        );
        invalid_field(
            kms.encrypt(encrypt(&uid, b"m", None, Some(64)), &user)
                .await,
            "ChaCha20 IV Length of 64 bits conflicts with the key's IV Length of 96 bits",
        );
        // A server-generated nonce is 12 bytes with a non-zero prefix.
        let generated = round_trip(&kms, &user, &uid, None, None).await;
        assert_eq!(generated.len(), 12);
        assert_ne!(generated[..4], [0; 4]);
        // Decrypt applies the pin too.
        invalid_field(
            kms.decrypt(decrypt(&uid, b"m", &N8, None), &user).await,
            "a 8-byte ChaCha20 nonce does not match IV Length 96 bits",
        );
    }

    fn iv_length_fixed<T: std::fmt::Debug>(r: KResult<T>) {
        match r {
            Err(KmsError::Kmip21Error(ErrorReason::Invalid_Attribute_Value, m)) => {
                assert_eq!(m, "the IV Length of a ChaCha20 key is fixed at creation");
            }
            other => panic!("expected the fixed IV Length refusal, got {other:?}"),
        }
    }

    fn set(uid: &UniqueIdentifier, cp: CryptographicParameters) -> SetAttribute {
        SetAttribute {
            unique_identifier: Some(uid.clone()),
            new_attribute: Attribute::CryptographicParameters(cp),
        }
    }

    fn modify(uid: &UniqueIdentifier, cp: CryptographicParameters) -> ModifyAttribute {
        ModifyAttribute {
            unique_identifier: Some(uid.clone()),
            new_attribute: Attribute::CryptographicParameters(cp),
            current_attribute: None,
        }
    }

    fn delete_cryptographic_parameters(uid: &UniqueIdentifier) -> DeleteAttribute {
        DeleteAttribute {
            unique_identifier: Some(uid.clone()),
            current_attribute: None,
            attribute_references: Some(vec![AttributeReference::Standard(
                Tag::CryptographicParameters,
            )]),
        }
    }

    /// The nonce mode (`IV Length`) of a `ChaCha20` key is fixed at creation: changing it
    /// would let an 8-byte and a 12-byte nonce share one keystream.
    #[tokio::test]
    async fn test_chacha20_iv_length_fixed_at_creation() {
        let kms = test_kms().await.unwrap();
        let user = UserId::from("user");

        // Unpinned key: once N8 is used, pinning it to 96 would unlock 0⁴ ‖ N8.
        let unpinned = chacha20_key(&kms, &user, &[7; 32], None).await;
        round_trip(&kms, &user, &unpinned, Some(&N8), None).await;
        iv_length_fixed(kms.set_attribute(set(&unpinned, params(96)), &user).await);
        iv_length_fixed(
            kms.add_attribute(
                AddAttribute {
                    unique_identifier: unpinned.clone(),
                    new_attribute: Attribute::CryptographicParameters(params(96)),
                },
                &user,
            )
            .await,
        );
        invalid_field(
            kms.encrypt(
                encrypt(&unpinned, b"m", Some(&N12_ZERO_PREFIX), None),
                &user,
            )
            .await,
            "first 4 bytes are zero",
        );

        // Pinned key: the pin can be neither deleted, nor changed, nor dropped.
        let pinned = chacha20_key(&kms, &user, &[8; 32], Some(96)).await;
        iv_length_fixed(
            kms.delete_attribute(delete_cryptographic_parameters(&pinned), &user)
                .await,
        );
        iv_length_fixed(
            kms.modify_attribute(modify(&pinned, params(64)), &user)
                .await,
        );
        iv_length_fixed(
            kms.set_attribute(set(&pinned, CryptographicParameters::default()), &user)
                .await,
        );
        // Other Cryptographic Parameters fields may change while the IV Length stays.
        let kept = CryptographicParameters {
            tag_length: Some(16),
            ..params(96)
        };
        kms.modify_attribute(modify(&pinned, kept.clone()), &user)
            .await
            .unwrap();
        kms.set_attribute(set(&pinned, kept), &user).await.unwrap();
        assert_eq!(round_trip(&kms, &user, &pinned, None, None).await.len(), 12);

        // Re-Key copies the pin to the replacement key.
        let replacement = kms
            .rekey(
                ReKey {
                    unique_identifier: Some(pinned.clone()),
                    ..ReKey::default()
                },
                &user,
            )
            .await
            .unwrap()
            .unique_identifier;
        invalid_field(
            kms.encrypt(encrypt(&replacement, b"m", Some(&N8), None), &user)
                .await,
            "does not match IV Length 96 bits",
        );
    }

    /// Pure `ChaCha20` only runs under a `ChaCha20` key: an AES key's `IV Length` is not
    /// locked, so it cannot act as a nonce-mode pin.
    #[tokio::test]
    async fn test_chacha20_requires_chacha20_key() {
        use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::requests::symmetric_key_create_request;

        let kms = test_kms().await.unwrap();
        let user = UserId::from("user");
        let create = symmetric_key_create_request(
            VENDOR_ID_COSMIAN,
            None,
            256,
            CryptographicAlgorithm::AES,
            EMPTY_TAGS,
            false,
            None,
        )
        .unwrap();
        let aes = kms.create(create, &user).await.unwrap().unique_identifier;
        let chacha20 = CryptographicParameters {
            cryptographic_algorithm: Some(CryptographicAlgorithm::ChaCha20),
            ..CryptographicParameters::default()
        };
        let bad = |r: KResult<_>| match r {
            Err(KmsError::Kmip21Error(ErrorReason::Bad_Cryptographic_Parameters, m)) => {
                assert_eq!(m, "ChaCha20 requires a ChaCha20 key");
            }
            other => panic!("expected Bad_Cryptographic_Parameters, got {other:?}"),
        };
        let mut request = encrypt(&aes, b"m", Some(&N8), None);
        request.cryptographic_parameters = Some(chacha20.clone());
        bad(kms.encrypt(request, &user).await.map(|_| ()));
        let bulk = BulkData::from(vec![b"m".to_vec()])
            .serialize()
            .unwrap()
            .to_vec();
        let mut request = encrypt(&aes, &bulk, None, None);
        request.cryptographic_parameters = Some(chacha20.clone());
        bad(kms.encrypt(request, &user).await.map(|_| ()));
        let mut request = decrypt(&aes, b"m", &N8, None);
        request.cryptographic_parameters = Some(chacha20);
        bad(kms.decrypt(request, &user).await.map(|_| ()));
    }

    /// Imports a Raw 256-bit key naming `algorithm` only in its key block, as the OASIS
    /// `CS-BC-M-CHACHA20-*` Register does; the server then stores AES in its attributes.
    async fn key_block_only_key(
        kms: &KMS,
        user: &UserId,
        algorithm: Option<CryptographicAlgorithm>,
    ) -> UniqueIdentifier {
        use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::{
            kmip_data_structures::{KeyBlock, KeyMaterial, KeyValue},
            kmip_objects::{Object, SymmetricKey},
            kmip_types::KeyFormatType,
        };

        let attributes = Attributes {
            cryptographic_usage_mask: Some(
                CryptographicUsageMask::Encrypt | CryptographicUsageMask::Decrypt,
            ),
            cryptographic_parameters: Some(params(96)),
            ..Attributes::default()
        };
        let object = Object::SymmetricKey(SymmetricKey {
            key_block: KeyBlock {
                key_format_type: KeyFormatType::Raw,
                key_compression_type: None,
                key_value: Some(KeyValue::Structure {
                    key_material: KeyMaterial::ByteString(vec![7_u8; 32].into()),
                    attributes: None,
                }),
                cryptographic_algorithm: algorithm,
                cryptographic_length: Some(256),
                key_wrapping_data: None,
            },
        });
        let import = import_object_request(
            VENDOR_ID_COSMIAN,
            None,
            object,
            Some(attributes),
            false,
            false,
            EMPTY_TAGS,
        )
        .unwrap();
        kms.import(import, user).await.unwrap().unique_identifier
    }

    /// A key registered with `ChaCha20` only in its key block is a `ChaCha20` key: it runs pure
    /// `ChaCha20`, its `IV Length` pin applies, and the pin is locked.
    #[tokio::test]
    async fn test_chacha20_key_block_algorithm_is_authoritative() {
        let kms = test_kms().await.unwrap();
        let user = UserId::from("user");
        let uid = key_block_only_key(&kms, &user, Some(CryptographicAlgorithm::ChaCha20)).await;
        round_trip(&kms, &user, &uid, Some(&N12), None).await;
        invalid_field(
            kms.encrypt(encrypt(&uid, b"m", Some(&N8), None), &user)
                .await,
            "does not match IV Length 96 bits",
        );
        iv_length_fixed(kms.set_attribute(set(&uid, params(64)), &user).await);
    }

    /// A key with no stored algorithm (a legacy row: Import and Register now default it to AES)
    /// may run `ChaCha20`, as an unpinned key: its `IV Length` is not locked, so it is ignored.
    #[tokio::test]
    async fn test_chacha20_key_without_algorithm_is_unpinned() {
        let kms = test_kms().await.unwrap();
        let user = UserId::from("user");
        let uid = key_block_only_key(&kms, &user, None).await;
        let (id, mut object, mut stored) = kms
            .database
            .retrieve_object(&uid.to_string())
            .await
            .unwrap()
            .unwrap()
            .into_parts();
        stored.cryptographic_algorithm = None;
        object.key_block_mut().unwrap().cryptographic_algorithm = None;
        object.attributes_mut().unwrap().cryptographic_algorithm = None;
        kms.database
            .update_object(&id, &object, &stored, None)
            .await
            .unwrap();
        let chacha20 = Some(CryptographicParameters {
            cryptographic_algorithm: Some(CryptographicAlgorithm::ChaCha20),
            ..CryptographicParameters::default()
        });
        let mut request = encrypt(&uid, b"m", Some(&N8), None);
        request.cryptographic_parameters.clone_from(&chacha20);
        kms.encrypt(request, &user).await.unwrap();
        let mut request = encrypt(&uid, b"m", Some(&N12_ZERO_PREFIX), None);
        request.cryptographic_parameters = chacha20;
        invalid_field(kms.encrypt(request, &user).await, "first 4 bytes are zero");
    }

    /// Decrypt applies the zero-prefix rule to an empty IV (read as all-zero) and to bulk items.
    #[tokio::test]
    async fn test_chacha20_unpinned_decrypt_zero_prefix_paths() {
        let kms = test_kms().await.unwrap();
        let user = UserId::from("user");
        let uid = chacha20_key(&kms, &user, &[7; 32], None).await;
        invalid_field(
            kms.decrypt(decrypt(&uid, b"m", &[], Some(96)), &user).await,
            "first 4 bytes are zero",
        );
        let mut item = N12_ZERO_PREFIX.to_vec();
        item.extend_from_slice(b"ciphertext");
        let bulk = BulkData::from(vec![item]).serialize().unwrap().to_vec();
        let request = Decrypt {
            unique_identifier: Some(uid.clone()),
            cryptographic_parameters: Some(params(96)),
            data: Some(bulk),
            ..Decrypt::default()
        };
        invalid_field(kms.decrypt(request, &user).await, "first 4 bytes are zero");
    }

    /// A bulk item's nonce prefix length is fixed by IV Length: a supplied nonce of another
    /// length would make the item undecryptable.
    #[tokio::test]
    async fn test_chacha20_bulk_supplied_nonce_length() {
        let kms = test_kms().await.unwrap();
        let user = UserId::from("user");
        let uid = chacha20_key(&kms, &user, &[7; 32], None).await;
        let bulk = BulkData::from(vec![b"only".to_vec()])
            .serialize()
            .unwrap()
            .to_vec();
        invalid_field(
            kms.encrypt(encrypt(&uid, &bulk, Some(&N12), None), &user)
                .await,
            "bulk ChaCha20 nonce must be 8 bytes",
        );
        let encrypted = kms
            .encrypt(encrypt(&uid, &bulk, Some(&N8), None), &user)
            .await
            .unwrap()
            .data
            .unwrap();
        let request = Decrypt {
            unique_identifier: Some(uid.clone()),
            data: Some(encrypted.to_vec()),
            ..Decrypt::default()
        };
        let decrypted = kms.decrypt(request, &user).await.unwrap().data.unwrap();
        assert_eq!(decrypted.as_slice(), bulk.as_slice());
    }

    #[tokio::test]
    async fn test_chacha20_unpinned_key_nonce_rules() {
        let kms = test_kms().await.unwrap();
        let user = UserId::from("user");
        let uid = chacha20_key(&kms, &user, &[7; 32], None).await;

        // 8-byte nonce: today's path; 12-byte nonce with a non-zero prefix: RFC 8439.
        round_trip(&kms, &user, &uid, Some(&N8), None).await;
        round_trip(&kms, &user, &uid, Some(&N12), None).await;
        // A zero prefix would replay the keystream of the 8-byte nonce N8.
        invalid_field(
            kms.encrypt(encrypt(&uid, b"m", Some(&N12_ZERO_PREFIX), None), &user)
                .await,
            "a 12-byte ChaCha20 nonce whose first 4 bytes are zero is only accepted on a key \
             with IV Length 96",
        );
        invalid_field(
            kms.decrypt(decrypt(&uid, b"m", &N12_ZERO_PREFIX, None), &user)
                .await,
            "first 4 bytes are zero",
        );
        invalid_field(
            kms.encrypt(encrypt(&uid, b"m", Some(&[1; 10]), None), &user)
                .await,
            "expected 8 or 12 bytes for ChaCha20, got 10",
        );
        // A request IV Length of 96 does not unlock the zero prefix, and must match the nonce.
        invalid_field(
            kms.encrypt(encrypt(&uid, b"m", Some(&N12_ZERO_PREFIX), Some(96)), &user)
                .await,
            "first 4 bytes are zero",
        );
        invalid_field(
            kms.encrypt(encrypt(&uid, b"m", Some(&N8), Some(96)), &user)
                .await,
            "a 8-byte ChaCha20 nonce does not match IV Length 96 bits",
        );
        invalid_field(
            kms.encrypt(encrypt(&uid, b"m", None, Some(128)), &user)
                .await,
            "ChaCha20 IV Length must be 64 or 96 bits",
        );
        // Server-generated nonces: 8 bytes by default, 12 with a non-zero prefix for IV Length 96.
        assert_eq!(round_trip(&kms, &user, &uid, None, None).await.len(), 8);
        assert_eq!(round_trip(&kms, &user, &uid, None, Some(64)).await.len(), 8);
        let generated = round_trip(&kms, &user, &uid, None, Some(96)).await;
        assert_eq!(generated.len(), 12);
        assert_ne!(generated[..4], [0; 4]);
    }

    #[tokio::test]
    async fn test_chacha20_pinned_64_key() {
        let kms = test_kms().await.unwrap();
        let user = UserId::from("user");
        let uid = chacha20_key(&kms, &user, &[7; 32], Some(64)).await;
        round_trip(&kms, &user, &uid, Some(&N8), None).await;
        assert_eq!(round_trip(&kms, &user, &uid, None, None).await.len(), 8);
        invalid_field(
            kms.encrypt(encrypt(&uid, b"m", Some(&N12), None), &user)
                .await,
            "a 12-byte ChaCha20 nonce does not match IV Length 64 bits",
        );
        invalid_field(
            kms.decrypt(decrypt(&uid, b"m", &N12, None), &user).await,
            "a 12-byte ChaCha20 nonce does not match IV Length 64 bits",
        );
        invalid_field(
            kms.encrypt(encrypt(&uid, b"m", None, Some(96)), &user)
                .await,
            "ChaCha20 IV Length of 96 bits conflicts with the key's IV Length of 64 bits",
        );
    }

    /// Create, Import, Register, Import-replace, Re-Key and Derive Key refuse a `ChaCha20` key
    /// whose `IV Length` is not 64 or 96 bits: every Encrypt would fail, and the lock would stop
    /// anyone fixing it.
    #[tokio::test]
    async fn test_chacha20_iv_length_validated_at_creation() {
        use cosmian_kms_server_database::reexport::cosmian_kmip::{
            kmip_0::kmip_types::HashingAlgorithm,
            kmip_2_1::{
                kmip_data_structures::DerivationParameters,
                kmip_objects::ObjectType,
                kmip_operations::{DeriveKey, Register},
                kmip_types::{DerivationMethod, KeyFormatType},
                requests::symmetric_key_create_request,
            },
            time_normalize,
        };

        let kms = test_kms().await.unwrap();
        let user = UserId::from("user");
        let rekey = |uid: &UniqueIdentifier, iv_length: Option<i32>| ReKey {
            unique_identifier: Some(uid.clone()),
            attributes: Some(Attributes {
                cryptographic_parameters: iv_length.map(params),
                ..Attributes::default()
            }),
            ..ReKey::default()
        };
        let base = {
            let attributes = Attributes {
                cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
                cryptographic_length: Some(256),
                cryptographic_usage_mask: Some(CryptographicUsageMask::DeriveKey),
                ..Attributes::default()
            };
            let object =
                create_symmetric_key_kmip_object(VENDOR_ID_COSMIAN, &[9; 32], &attributes).unwrap();
            let import = import_object_request(
                VENDOR_ID_COSMIAN,
                None,
                object,
                Some(attributes),
                false,
                false,
                EMPTY_TAGS,
            )
            .unwrap();
            kms.import(import, &user).await.unwrap().unique_identifier
        };
        let derive = |iv_length: Option<i32>| {
            DeriveKey::new_single_base(
                ObjectType::SymmetricKey,
                base.clone(),
                DerivationMethod::HKDF,
                DerivationParameters {
                    cryptographic_parameters: Some(CryptographicParameters {
                        hashing_algorithm: Some(HashingAlgorithm::SHA256),
                        ..CryptographicParameters::default()
                    }),
                    derivation_data: Some(b"info".to_vec().into()),
                    salt: Some(b"salt".to_vec().into()),
                    iteration_count: None,
                    initialization_vector: None,
                },
                Attributes {
                    object_type: Some(ObjectType::SymmetricKey),
                    key_format_type: Some(KeyFormatType::TransparentSymmetricKey),
                    activation_date: Some(time_normalize().unwrap()),
                    ..chacha20_attributes(iv_length)
                },
            )
        };
        let create = |iv_length: Option<i32>| {
            let mut request = symmetric_key_create_request(
                VENDOR_ID_COSMIAN,
                None,
                256,
                CryptographicAlgorithm::ChaCha20,
                EMPTY_TAGS,
                false,
                None,
            )
            .unwrap();
            request.attributes.cryptographic_parameters = iv_length.map(params);
            request
        };
        let register = |iv_length: Option<i32>| {
            let attributes = Attributes {
                // Active at once, as the Create and Import keys are, for the round trip below.
                activation_date: Some(time_normalize().unwrap()),
                ..chacha20_attributes(iv_length)
            };
            Register {
                object_type: ObjectType::SymmetricKey,
                object: create_symmetric_key_kmip_object(VENDOR_ID_COSMIAN, &[7; 32], &attributes)
                    .unwrap(),
                attributes,
                protection_storage_masks: None,
            }
        };
        let pinned = chacha20_key(&kms, &user, &[7; 32], Some(96)).await;
        for bits in [i32::MIN, -96, 0, 8, 63, 65, 95, 97, 128, i32::MAX] {
            let refused = |r: KResult<()>| match r {
                Err(KmsError::Kmip21Error(ErrorReason::Invalid_Attribute_Value, m)) => assert_eq!(
                    m,
                    format!("the IV Length of a ChaCha20 key must be 64 or 96 bits, got {bits}")
                ),
                other => panic!("expected Invalid_Attribute_Value for {bits}, got {other:?}"),
            };
            refused(kms.create(create(Some(bits)), &user).await.map(|_| ()));
            refused(kms.register(register(Some(bits)), &user).await.map(|_| ()));
            refused(
                import_chacha20(&kms, &user, None, &[7; 32], Some(bits))
                    .await
                    .map(|_| ()),
            );
            refused(
                import_chacha20(&kms, &user, Some(&pinned), &[8; 32], Some(bits))
                    .await
                    .map(|_| ()),
            );
            refused(
                kms.rekey(rekey(&pinned, Some(bits)), &user)
                    .await
                    .map(|_| ()),
            );
            refused(kms.derive_key(derive(Some(bits)), &user).await.map(|_| ()));
        }
        // The refused replacements left the key and its pin in place.
        assert_eq!(round_trip(&kms, &user, &pinned, None, None).await.len(), 12);

        for (iv_length, nonce_len) in [(None, 8), (Some(64), 8), (Some(96), 12)] {
            let created = kms
                .create(create(iv_length), &user)
                .await
                .unwrap()
                .unique_identifier;
            let registered = kms
                .register(register(iv_length), &user)
                .await
                .unwrap()
                .unique_identifier;
            let derived = kms
                .derive_key(derive(iv_length), &user)
                .await
                .unwrap()
                .unique_identifier;
            for uid in [&created, &registered, &derived] {
                assert_eq!(
                    round_trip(&kms, &user, uid, None, None).await.len(),
                    nonce_len
                );
            }
            // Re-Key takes the request's IV Length, else the old key's (here 96 bits).
            let old = chacha20_key(&kms, &user, &[7; 32], Some(96)).await;
            let replacement = kms
                .rekey(rekey(&old, iv_length), &user)
                .await
                .unwrap()
                .unique_identifier;
            assert_eq!(
                round_trip(&kms, &user, &replacement, None, None)
                    .await
                    .len(),
                if iv_length.is_none() { 12 } else { nonce_len }
            );
        }
    }

    #[tokio::test]
    async fn test_chacha20_bulk_iv_length_96() {
        let kms = test_kms().await.unwrap();
        let user = UserId::from("user");
        let unpinned = chacha20_key(&kms, &user, &[7; 32], None).await;
        let pinned = chacha20_key(&kms, &user, &[8; 32], Some(96)).await;
        let items = vec![b"first".to_vec(), b"second".to_vec()];
        let bulk = BulkData::from(items.clone()).serialize().unwrap().to_vec();
        for (uid, iv_length) in [(&unpinned, Some(96)), (&pinned, None)] {
            let encrypted = kms
                .encrypt(encrypt(uid, &bulk, None, iv_length), &user)
                .await
                .unwrap()
                .data
                .unwrap();
            let encrypted_items: Vec<_> = BulkData::deserialize(&encrypted).unwrap().into();
            for (item, plaintext) in encrypted_items.iter().zip(&items) {
                assert_eq!(item.len(), 12 + plaintext.len());
                assert_ne!(item[..4], [0; 4]);
            }
            let request = Decrypt {
                unique_identifier: Some(uid.clone()),
                cryptographic_parameters: iv_length.map(params),
                data: Some(encrypted.to_vec()),
                ..Decrypt::default()
            };
            let decrypted: Vec<_> =
                BulkData::deserialize(&kms.decrypt(request, &user).await.unwrap().data.unwrap())
                    .unwrap()
                    .into();
            assert_eq!(
                decrypted.iter().map(|d| d.to_vec()).collect::<Vec<_>>(),
                items
            );
        }
    }
}
