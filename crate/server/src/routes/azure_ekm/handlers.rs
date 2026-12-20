use std::{collections::HashSet, sync::Arc};

use actix_web::{HttpResponse, web::Data};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use cosmian_kms_server_database::reexport::{
    cosmian_kmip::{
        kmip_0::kmip_types::{BlockCipherMode, HashingAlgorithm, PaddingMethod, State},
        kmip_2_1::{
            KmipOperation,
            kmip_data_structures::KeyMaterial,
            kmip_objects::Object,
            kmip_operations::{Decrypt, Encrypt},
            kmip_types::{
                CryptographicAlgorithm, CryptographicParameters, LinkType, LinkedObjectIdentifier,
                UniqueIdentifier,
            },
        },
    },
    cosmian_kms_interfaces::ObjectWithMetadata,
};
use zeroize::Zeroizing;

use crate::{
    core::{
        KMS,
        operations::{DecryptOp, EncryptOp, key_ops::CryptoOpSpec},
    },
    error::KmsError,
    middlewares::UserId,
    result::KResult,
    routes::{
        azure_ekm::{
            SUPPORTED_RSA_LENGTHS,
            error::AzureEkmErrorReply,
            models::{
                KeyMetadataResponse, UnwrapKeyRequest, UnwrapKeyResponse, WrapAlgorithm,
                WrapKeyRequest, WrapKeyResponse,
            },
        },
        utils::get_rsa_key_metadata_from_public_key,
    },
};

const AZURE_EKM_REQUIRED_AES_KEY_LENGTH: i32 = 256;

/// Fail with the Azure EKM `KeyDisabled` error when the key is not in a usable state.
///
/// `accepted_states` are those of the KMIP operation that performs the wrap (`Encrypt`)
/// or unwrap (`Decrypt`). `Deactivated` keys never get here: `validate_kek_algorithm`
/// refuses them first, as `KeyDisabled`.
fn ensure_key_enabled(
    key_name: &str,
    state: State,
    accepted_states: &[State],
) -> Result<(), AzureEkmErrorReply> {
    if accepted_states.contains(&state) {
        Ok(())
    } else {
        Err(AzureEkmErrorReply::key_disabled(key_name))
    }
}

pub(crate) async fn get_key_metadata_handler(
    key_name: String,
    user: UserId,
    kms: Data<KMS>,
) -> KResult<HttpResponse> {
    let (owner, lineage) =
        match resolve_key_lineage(&kms, &key_name, &user, &[KmipOperation::Get]).await {
            Ok(v) => v,
            Err(reply) => return Ok(reply.into()),
        };
    let head = lineage
        .last()
        .ok_or_else(|| KmsError::ServerError("Empty key lineage".to_owned()))?;
    let head_uid = head.id().to_owned();
    // KMIP `Get` refuses sensitive and non-extractable keys, which EKM never exports, so the
    // stored key is read instead. It also refused Deactivated and Destroyed keys: keep that.
    if let Err(reply) = ensure_key_enabled(
        &key_name,
        head.effective_state(),
        &[State::PreActive, State::Active, State::Compromised],
    ) {
        return Ok(reply.into());
    }
    match head.object() {
        Object::SymmetricKey(_) | Object::PublicKey(_) | Object::PrivateKey(_) => {
            let key_block = head.object().key_block()?;

            let algorithm = key_block.cryptographic_algorithm().ok_or_else(|| {
                KmsError::ServerError("Cryptographic algorithm not set.".to_owned())
            })?;
            let key_length = key_block
                .cryptographic_length
                .ok_or_else(|| KmsError::ServerError("Key length not set.".to_owned()))?;
            // Check algorithm and build response
            match algorithm {
                CryptographicAlgorithm::AES => {
                    if key_length == AZURE_EKM_REQUIRED_AES_KEY_LENGTH {
                        kms.stamp_azure_ekm_lineage_best_effort(&key_name, &head_uid)
                            .await;
                        Ok(HttpResponse::Ok().json(KeyMetadataResponse::aes()))
                    } else {
                        // It's indeed uncommon to see an error wrapped in an Ok() - this was done in purpose to reduce useless conversions
                        // Returning an Err() will be interpreted as an internal server error by the caller, which is not what we want here
                        // since the key exists but its length is unsupported. The specs is not very clear on this particular case.
                        Ok(AzureEkmErrorReply::operation_not_allowed(
                                    &format!(
                                        "AES key has length {key_length}, only {AZURE_EKM_REQUIRED_AES_KEY_LENGTH} is supported for now."
                                    ),
                                    &key_name,
                                )
                                .into())
                    }
                }
                CryptographicAlgorithm::RSA => {
                    if !SUPPORTED_RSA_LENGTHS.contains(&key_length) {
                        return Ok(AzureEkmErrorReply::operation_not_allowed(
                                    &format!(
                                        "RSA key has length {key_length}. Only {SUPPORTED_RSA_LENGTHS:?} are supported for now.",
                                    ),
                                    &key_name,
                                )
                                .into());
                    }
                    // A server-wrapped private key must be unwrapped to read its modulus.
                    let unwrapped;
                    let object = if head.object().is_wrapped() {
                        unwrapped = kms.get_unwrapped(head.id(), head.object(), &owner).await?;
                        &unwrapped
                    } else {
                        head.object()
                    };

                    let (mod_bytes, exp_bytes) =
                        if let Ok(KeyMaterial::TransparentRSAPrivateKey {
                            modulus: m,
                            public_exponent: Some(pe),
                            ..
                        }) = object.key_block()?.key_material()
                        {
                            (m.to_bytes_be().1, pe.to_bytes_be().1)
                        } else {
                            let (m, e) =
                                get_rsa_key_metadata_from_public_key(&kms, &head_uid, &owner)
                                    .await?;
                            (m.to_bytes_be().1, e.to_bytes_be().1)
                        };

                    let n_base64url = URL_SAFE_NO_PAD.encode(&mod_bytes);
                    let e_base64url = URL_SAFE_NO_PAD.encode(&exp_bytes);

                    kms.stamp_azure_ekm_lineage_best_effort(&key_name, &head_uid)
                        .await;
                    Ok(HttpResponse::Ok().json(KeyMetadataResponse::rsa(
                        key_length,
                        n_base64url,
                        e_base64url,
                    )))
                }
                _ => Err(KmsError::ServerError(format!(
                    "Unsupported key algorithm: {algorithm:?}. Only AES and RSA are supported"
                ))),
            }
        }
        _ => Ok(AzureEkmErrorReply::operation_not_allowed("metadata", &key_name).into()),
    }
}

/// The registered Azure EKM key followed by its Re-Key successors, oldest first.
///
/// Azure keeps calling the id it registered, but Re-Key gives the replacement a new id
/// linked by `ReplacementObjectLink`. The caller's rights are checked on the registered key
/// only and extend to its successors, because Azure cannot be re-granted per generation;
/// a successor owned by another user, or that does not link back to its predecessor with
/// `ReplacedObjectLink` (as Re-Key does), ends the lineage. Returns the owner the KMIP
/// operations must run as.
async fn resolve_key_lineage(
    kms: &KMS,
    key_name: &str,
    user: &UserId,
    operations: &[KmipOperation],
) -> Result<(UserId, Vec<Arc<ObjectWithMetadata>>), AzureEkmErrorReply> {
    let registered = kms
        .database
        .retrieve_object_arc(key_name)
        .await
        .map_err(KmsError::from)?
        .ok_or_else(|| AzureEkmErrorReply::key_not_found(key_name))?;
    for op in operations {
        if !kms
            .is_owm_authorized_with_get_wildcard(&registered, user, *op)
            .await?
        {
            // Same split as `load_keyset_member`: a caller without any grant learns nothing.
            let has_grant = !kms
                .database
                .list_user_operations_on_object(key_name, user, true)
                .await
                .map_err(KmsError::from)?
                .is_empty();
            return Err(if has_grant {
                AzureEkmErrorReply::unauthorized(key_name)
            } else {
                AzureEkmErrorReply::key_not_found(key_name)
            });
        }
    }
    let owner = registered.owner_id().clone();
    let mut seen = HashSet::from([registered.id().to_owned()]);
    let mut lineage = vec![registered];
    while let Some(last) = lineage.last() {
        let Some(LinkedObjectIdentifier::TextString(next_uid)) =
            last.attributes().get_link(LinkType::ReplacementObjectLink)
        else {
            break;
        };
        if !seen.insert(next_uid.clone()) {
            return Err(AzureEkmErrorReply::internal_error(format!(
                "Replacement links of key '{key_name}' form a cycle"
            )));
        }
        let Some(next) = kms
            .database
            .retrieve_object_arc(&next_uid)
            .await
            .map_err(KmsError::from)?
        else {
            break;
        };
        // Re-Key writes the reciprocal `ReplacedObjectLink`. Requiring it (and the same owner)
        // stops a `ReplacementObjectLink` planted on one key from redirecting Encrypt/Decrypt to
        // another key. Residual: a user holding attribute-edit grants on both keys could plant
        // both links, so such grants must be treated as owner-equivalent.
        if next.owner_id() != &owner
            || !matches!(
                next.attributes().get_link(LinkType::ReplacedObjectLink),
                Some(LinkedObjectIdentifier::TextString(prev)) if prev == last.id()
            )
        {
            break;
        }
        lineage.push(next);
    }
    // Kill-switch (#1363): the stored keys are read directly, bypassing the KMIP retrieval that
    // refuses disabled objects, so refuse here. Fail closed on any disabled generation.
    if lineage.iter().any(|k| k.is_disabled()) {
        return Err(AzureEkmErrorReply::key_disabled(key_name));
    }
    if let Some(head) = lineage.last().filter(|h| h.id() != key_name) {
        cosmian_logger::debug!(
            "Azure EKM: key '{key_name}' resolved to '{}' for user {user}",
            head.id()
        );
    }
    Ok((owner, lineage))
}

/// Validate the head of a key lineage (the kek) against the requested wrap algorithm.
/// Shared by the wrap and unwrap handlers.
///
/// Returns the cryptographic algorithm after validation
fn validate_kek_algorithm(
    key_name: &str,
    head: &ObjectWithMetadata,
    request_alg: &WrapAlgorithm,
    accepted_states: &[State],
) -> Result<CryptographicAlgorithm, AzureEkmErrorReply> {
    // KMIP Get refuses a stored `Deactivated` key (export_get.rs); keep that refusal.
    if head.state() == State::Deactivated {
        return Err(AzureEkmErrorReply::key_disabled(key_name));
    }
    ensure_key_enabled(key_name, head.effective_state(), accepted_states)?;

    let key_block = head.object().key_block().map_err(KmsError::from)?;
    let kek_algorithm = *key_block.cryptographic_algorithm().ok_or_else(|| {
        AzureEkmErrorReply::internal_error("Key has no cryptographic algorithm set".to_owned())
    })?;

    // According to KMS docs, if the algorithm is present the length is also present, so if we reach this line, there is no more error risk
    match (&kek_algorithm, request_alg) {
        (CryptographicAlgorithm::AES, WrapAlgorithm::A256KW | WrapAlgorithm::A256KWP) => {
            let key_length = key_block.cryptographic_length.ok_or_else(|| {
                AzureEkmErrorReply::internal_error("Key has no cryptographic length.")
            })?;
            if key_length != AZURE_EKM_REQUIRED_AES_KEY_LENGTH {
                return Err(AzureEkmErrorReply::invalid_request(format!(
                    "AES KEK must be {AZURE_EKM_REQUIRED_AES_KEY_LENGTH} bits, found {key_length} bits"
                )));
            }
            Ok(kek_algorithm)
        }
        (CryptographicAlgorithm::RSA, WrapAlgorithm::RsaOaep256 | WrapAlgorithm::RsaOaep) => {
            Ok(kek_algorithm)
        }
        (CryptographicAlgorithm::AES, _) => Err(AzureEkmErrorReply::unsupported_algorithm(
            &format!("{request_alg:?}"),
            "AES",
        )),
        (CryptographicAlgorithm::RSA, _) => Err(AzureEkmErrorReply::unsupported_algorithm(
            &format!("{request_alg:?}"),
            "RSA",
        )),
        _ => Err(AzureEkmErrorReply::internal_error(format!(
            "Unsupported key algorithm: {kek_algorithm:?}",
        ))),
    }
}

pub(crate) async fn wrap_key_handler(
    kms: &KMS,
    key_name: &str,
    user: &UserId,
    request: WrapKeyRequest,
) -> Result<WrapKeyResponse, AzureEkmErrorReply> {
    // The Azure correlation id traces the request; it is not a KMIP stream Correlation Value.
    cosmian_logger::debug!(
        "Azure EKM wrap, correlation id {}",
        request.request_context.correlation_id
    );
    // Decode the input key from base64url
    let dek_bytes = Zeroizing::new(URL_SAFE_NO_PAD.decode(&request.value).map_err(|e| {
        AzureEkmErrorReply::invalid_request(format!(
            "Invalid base64url encoding in 'value' field : {e}"
        ))
    })?);

    // Validate input length - this is critical because the KMS panics if handed non valid data !
    if dek_bytes.is_empty() {
        return Err(AzureEkmErrorReply::invalid_request(
            "Cannot wrap empty key data",
        ));
    }
    match request.alg {
        WrapAlgorithm::A256KW | WrapAlgorithm::A256KWP => {
            // NIST Key Wrap requires at least 8 bytes (64 bits)
            if dek_bytes.len() < 8 {
                return Err(AzureEkmErrorReply::invalid_request(format!(
                    "Key data too short for AES Key Wrap: {} bytes (minimum 8 bytes required)",
                    dek_bytes.len()
                )));
            }
        }
        WrapAlgorithm::RsaOaep256 | WrapAlgorithm::RsaOaep => {
            // We only check for reasonable bounds here
            if dek_bytes.len() > 512 {
                return Err(AzureEkmErrorReply::invalid_request(format!(
                    "Key data too large for RSA wrapping: {} bytes (maximum ~512 bytes)",
                    dek_bytes.len()
                )));
            }
        }
    }

    let (owner, lineage) = resolve_key_lineage(
        kms,
        key_name,
        user,
        &[KmipOperation::Get, EncryptOp::KMIP_OP],
    )
    .await?;
    let head = lineage
        .last()
        .ok_or_else(|| AzureEkmErrorReply::internal_error("Empty key lineage"))?;
    let kek_algorithm =
        validate_kek_algorithm(key_name, head, &request.alg, EncryptOp::accepted_states())?;

    // Perform the wrap operation based on key type
    let wrapped_key_bytes = match kek_algorithm {
        CryptographicAlgorithm::AES => {
            // AES Key Wrap using KMIP Encrypt operation
            wrap_with_aes(kms, head.id(), &owner, dek_bytes, &request.alg).await?
        }
        CryptographicAlgorithm::RSA => {
            // RSA-OAEP wrap using KMIP Encrypt operation
            let hashing_algorithm = match request.alg {
                WrapAlgorithm::RsaOaep => HashingAlgorithm::SHA1,
                _ => HashingAlgorithm::SHA256,
            };
            wrap_with_rsa(kms, head.id(), &owner, dek_bytes, hashing_algorithm).await?
        }
        _ => {
            return Err(AzureEkmErrorReply::internal_error(format!(
                "Unsupported key algorithm: {kek_algorithm:?}",
            )));
        }
    };

    // Encode wrapped key as base64url
    let wrapped_base64url = URL_SAFE_NO_PAD.encode(&wrapped_key_bytes);

    kms.stamp_azure_ekm_lineage_best_effort(key_name, head.id())
        .await;
    Ok(WrapKeyResponse {
        value: wrapped_base64url,
    })
}

/// Pivot: encrypt `dek_bytes` with the key identified by `key_uid` using KMIP Encrypt.
///
/// Both `wrap_with_aes` and `wrap_with_rsa` share this pattern — they differ only in
/// the `key_uid` (the AES key uses the name as-is; RSA appends `"_pk"`) and the
/// `crypto_params` (AES uses `block_cipher_mode`; RSA uses algorithm/padding/hash).
async fn kmip_encrypt_dek(
    kms: &KMS,
    key_uid: String,
    user: &UserId,
    dek_bytes: Zeroizing<Vec<u8>>,
    crypto_params: CryptographicParameters,
) -> Result<Vec<u8>, AzureEkmErrorReply> {
    let encrypt_request = Encrypt {
        unique_identifier: Some(UniqueIdentifier::TextString(key_uid)),
        cryptographic_parameters: Some(crypto_params),
        data: Some(dek_bytes.into()),
        ..Default::default()
    };
    let response = kms.encrypt(encrypt_request, user).await?;
    response
        .data
        .map(|data| data.to_vec())
        .ok_or_else(|| AzureEkmErrorReply::internal_error("Encrypt response missing data."))
}

async fn wrap_with_aes(
    kms: &KMS,
    key_name: &str,
    user: &UserId,
    dek_bytes: Zeroizing<Vec<u8>>,
    alg: &WrapAlgorithm,
) -> Result<Vec<u8>, AzureEkmErrorReply> {
    let block_cipher_mode = match alg {
        WrapAlgorithm::A256KWP => BlockCipherMode::AESKeyWrapPadding,
        WrapAlgorithm::A256KW => BlockCipherMode::NISTKeyWrap,
        WrapAlgorithm::RsaOaep256 | WrapAlgorithm::RsaOaep => {
            return Err(AzureEkmErrorReply::invalid_request(
                "Invalid AES wrap algorithm",
            ));
        }
    };
    kmip_encrypt_dek(
        kms,
        key_name.to_owned(),
        user,
        dek_bytes,
        CryptographicParameters {
            block_cipher_mode: Some(block_cipher_mode),
            ..Default::default()
        },
    )
    .await
}

/// Wrap DEK with RSA public key using KMIP Encrypt (OAEP padding)
///
/// `hashing_algorithm` selects the OAEP hash: `SHA256` for `RSA-OAEP-256`, `SHA1` for `RSA-OAEP`.
async fn wrap_with_rsa(
    kms: &KMS,
    key_name: &str,
    user: &UserId,
    dek_bytes: Zeroizing<Vec<u8>>,
    hashing_algorithm: HashingAlgorithm,
) -> Result<Vec<u8>, AzureEkmErrorReply> {
    kmip_encrypt_dek(
        kms,
        format!("{key_name}_pk"),
        user,
        dek_bytes,
        CryptographicParameters {
            cryptographic_algorithm: Some(CryptographicAlgorithm::RSA),
            padding_method: Some(PaddingMethod::OAEP),
            hashing_algorithm: Some(hashing_algorithm),
            ..Default::default()
        },
    )
    .await
}

pub(crate) async fn unwrap_key_handler(
    kms: &KMS,
    key_name: &str,
    user: &UserId,
    request: UnwrapKeyRequest,
) -> Result<UnwrapKeyResponse, AzureEkmErrorReply> {
    cosmian_logger::debug!(
        "Azure EKM unwrap, correlation id {}",
        request.request_context.correlation_id
    );
    let wrapped_dek_bytes = URL_SAFE_NO_PAD.decode(&request.value).map_err(|e| {
        AzureEkmErrorReply::invalid_request(format!(
            "Invalid base64url encoding in 'value' field: {e}"
        ))
    })?;

    if wrapped_dek_bytes.is_empty() {
        return Err(AzureEkmErrorReply::invalid_request(
            "Cannot unwrap empty data",
        ));
    }
    // No other length validation here: Invalid lengths produce clean crypto errors.

    let (owner, lineage) = resolve_key_lineage(
        kms,
        key_name,
        user,
        &[KmipOperation::Get, DecryptOp::KMIP_OP],
    )
    .await?;
    let head = lineage
        .last()
        .ok_or_else(|| AzureEkmErrorReply::internal_error("Empty key lineage"))?;
    // The state gate applies to the head only: retired predecessors are Deactivated by design.
    let kek_algorithm =
        validate_kek_algorithm(key_name, head, &request.alg, DecryptOp::accepted_states())?;
    let hashing_algorithm = match request.alg {
        WrapAlgorithm::RsaOaep => HashingAlgorithm::SHA1,
        _ => HashingAlgorithm::SHA256,
    };

    // Head first, then older generations: a wrong KEK is detected by AES-KW/KWP and RSA-OAEP.
    let mut first_err = None;
    for generation in lineage.iter().rev() {
        let attempt = match kek_algorithm {
            CryptographicAlgorithm::AES => {
                unwrap_with_aes(
                    kms,
                    generation.id(),
                    &owner,
                    wrapped_dek_bytes.clone(),
                    &request.alg,
                )
                .await
            }
            CryptographicAlgorithm::RSA => {
                unwrap_with_rsa(
                    kms,
                    generation.id(),
                    &owner,
                    wrapped_dek_bytes.clone(),
                    hashing_algorithm,
                )
                .await
            }
            _ => {
                return Err(AzureEkmErrorReply::internal_error(format!(
                    "Unsupported key algorithm: {kek_algorithm:?}",
                )));
            }
        };
        match attempt {
            Ok(dek) => {
                kms.stamp_azure_ekm_lineage_best_effort(key_name, generation.id())
                    .await;
                return Ok(UnwrapKeyResponse {
                    value: URL_SAFE_NO_PAD.encode(&dek),
                });
            }
            Err(e) => {
                first_err.get_or_insert(e);
            }
        }
    }
    Err(first_err.unwrap_or_else(|| AzureEkmErrorReply::internal_error("Empty key lineage")))
}

/// Pivot: decrypt `data` with the key identified by `key_uid` using KMIP Decrypt.
///
/// Both `unwrap_with_aes` and `unwrap_with_rsa` share this pattern — they differ only in
/// the `crypto_params` (AES uses `block_cipher_mode`; RSA uses algorithm/padding/hash).
async fn kmip_decrypt_dek(
    kms: &KMS,
    key_uid: String,
    user: &UserId,
    data: Vec<u8>,
    crypto_params: CryptographicParameters,
) -> Result<Zeroizing<Vec<u8>>, AzureEkmErrorReply> {
    let decrypt_request = Decrypt {
        unique_identifier: Some(UniqueIdentifier::TextString(key_uid)),
        cryptographic_parameters: Some(crypto_params),
        data: Some(data),
        ..Default::default()
    };
    let response = kms.decrypt(decrypt_request, user).await?;
    response
        .data
        .map(Into::into)
        .ok_or_else(|| AzureEkmErrorReply::internal_error("Decrypt response missing data."))
}

async fn unwrap_with_aes(
    kms: &KMS,
    key_name: &str,
    user: &UserId,
    wrapped_dek_bytes: Vec<u8>,
    alg: &WrapAlgorithm,
) -> Result<Zeroizing<Vec<u8>>, AzureEkmErrorReply> {
    let block_cipher_mode = match alg {
        WrapAlgorithm::A256KWP => BlockCipherMode::AESKeyWrapPadding,
        WrapAlgorithm::A256KW => BlockCipherMode::NISTKeyWrap,
        WrapAlgorithm::RsaOaep256 | WrapAlgorithm::RsaOaep => {
            return Err(AzureEkmErrorReply::invalid_request(
                "Invalid AES wrap algorithm",
            ));
        }
    };
    kmip_decrypt_dek(
        kms,
        key_name.to_owned(),
        user,
        wrapped_dek_bytes,
        CryptographicParameters {
            block_cipher_mode: Some(block_cipher_mode),
            ..Default::default()
        },
    )
    .await
}

/// Unwrap DEK with RSA private key using KMIP Decrypt (OAEP padding)
///
/// `hashing_algorithm` selects the OAEP hash: `SHA256` for `RSA-OAEP-256`, `SHA1` for `RSA-OAEP`.
async fn unwrap_with_rsa(
    kms: &KMS,
    key_name: &str,
    user: &UserId,
    wrapped_dek_bytes: Vec<u8>,
    hashing_algorithm: HashingAlgorithm,
) -> Result<Zeroizing<Vec<u8>>, AzureEkmErrorReply> {
    kmip_decrypt_dek(
        kms,
        key_name.to_owned(),
        user,
        wrapped_dek_bytes,
        CryptographicParameters {
            cryptographic_algorithm: Some(CryptographicAlgorithm::RSA),
            padding_method: Some(PaddingMethod::OAEP),
            hashing_algorithm: Some(hashing_algorithm),
            ..Default::default()
        },
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn disabled(state: State, accepted_states: &[State]) -> Result<(), String> {
        ensure_key_enabled("k", state, accepted_states).map_err(|e| e.to_string())
    }

    const KEY_DISABLED: &str = "[KeyDisabled] Key 'k' is disabled";

    #[test]
    fn wrap_requires_an_active_key() {
        assert_eq!(
            disabled(State::Active, EncryptOp::accepted_states()),
            Ok(())
        );
        for state in [
            State::PreActive,
            State::Deactivated,
            State::Compromised,
            State::Destroyed,
            State::Destroyed_Compromised,
        ] {
            assert_eq!(
                disabled(state, EncryptOp::accepted_states()),
                Err(KEY_DISABLED.to_owned()),
                "state {state:?}"
            );
        }
    }

    #[test]
    fn unwrap_still_works_on_compromised_keys() {
        for state in [State::Active, State::Compromised] {
            assert_eq!(
                disabled(state, DecryptOp::accepted_states()),
                Ok(()),
                "{state:?}"
            );
        }
        for state in [
            State::PreActive,
            State::Destroyed,
            State::Destroyed_Compromised,
        ] {
            assert_eq!(
                disabled(state, DecryptOp::accepted_states()),
                Err(KEY_DISABLED.to_owned()),
                "state {state:?}"
            );
        }
    }
}
