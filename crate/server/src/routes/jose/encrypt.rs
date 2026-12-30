use std::borrow::Cow;

use actix_web::{
    HttpRequest, post,
    web::{Data, Json},
};
use cosmian_kms_server_database::reexport::{
    cosmian_kmip::{
        kmip_0::kmip_types::{CryptographicUsageMask, MaskGenerator, PaddingMethod, State},
        kmip_2_1,
        kmip_2_1::{
            KmipOperation,
            kmip_data_structures::KeyWrappingSpecification,
            kmip_operations::{Encrypt, Export, Operation},
            kmip_types::{
                CryptographicAlgorithm, CryptographicParameters, EncryptionKeyInformation,
                LinkType, UniqueIdentifier,
            },
        },
    },
    cosmian_kms_crypto::{
        crypto::rsa::ckm_rsa_pkcs_oaep::ckm_rsa_pkcs_oaep_key_wrap,
        openssl::{kmip_private_key_to_openssl, kmip_public_key_to_openssl},
    },
};
use cosmian_logger::{debug, trace};
use zeroize::Zeroizing;

use super::{
    CryptoApiError, CryptoResult, EncryptRequest, EncryptResponse as CryptoEncryptResponse,
    JoseAlgorithm,
    aes_gcm::{aes_gcm_encrypt, generate_cek},
    b64_decode, b64_encode, cek_cache, ensure_dir_key_matches_enc, jose_oaep_hashes,
    jose_to_kmip_params, stored_key,
};
use crate::{
    core::{
        KMS, ObjectHandle, operations::algorithm_policy::enforce_kmip_algorithm_policy_for_request,
        retrieve_object_utils::retrieve_object_for_operation,
    },
    middlewares::UserId,
};

/// `POST /v1/crypto/encrypt` — JOSE content encryption (JWE Flattened JSON).
///
/// Supports:
/// - `alg=dir`: direct AES-GCM encryption using the symmetric key referenced by `kid`
/// - `alg=RSA-OAEP` / `alg=RSA-OAEP-256`: RSA-OAEP key wrapping of an ephemeral CEK
///
/// Follows RFC 7516 §5.1 steps 14/15 for AAD construction:
/// - no `aad` field: AAD = `ASCII(protected_b64)`
/// - `aad` field present: AAD = `ASCII(protected_b64 + "." + aad_b64)`
#[post("/encrypt")]
pub(crate) async fn encrypt(
    req: HttpRequest,
    kms: Data<KMS>,
    body: Json<EncryptRequest>,
) -> CryptoResult<CryptoEncryptResponse> {
    let user = kms.get_user(&req);
    let body = body.into_inner();

    trace!(
        user = user.as_str(),
        "POST /v1/crypto/encrypt kid={} alg={}", body.kid, body.alg
    );
    // With `cek_kid`, the audited object is the KMS key that leaves the KMS.
    super::audit(&req, Some(body.cek_kid.as_deref().unwrap_or(&body.kid)));

    let plaintext = b64_decode("data", &body.data)?;

    match body.alg {
        JoseAlgorithm::RsaOaep | JoseAlgorithm::RsaOaep256 => {
            Box::pin(encrypt_rsa_oaep(&kms, &user, body, &plaintext)).await
        }
        JoseAlgorithm::Dir => {
            if body.cek_kid.is_some() {
                return Err(CryptoApiError::BadRequest(
                    "'cek_kid' is only supported with alg RSA-OAEP or RSA-OAEP-256.".to_owned(),
                ));
            }
            encrypt_dir(&kms, &user, body.kid, body.enc, plaintext, body.aad).await
        }
        _ => Err(CryptoApiError::UnsupportedAlgorithm(format!(
            "Algorithm '{}' is not a key-management algorithm. Supported: dir, RSA-OAEP, \
             RSA-OAEP-256.",
            body.alg
        ))),
    }
}

/// Direct AES-GCM encryption — delegates to the KMIP Encrypt pipeline.
async fn encrypt_dir(
    kms: &KMS,
    user: &UserId,
    kid: String,
    enc: super::JoseEncAlgorithm,
    plaintext: Vec<u8>,
    aad: Option<String>,
) -> CryptoResult<CryptoEncryptResponse> {
    let kmip_params = jose_to_kmip_params(JoseAlgorithm::Dir, Some(enc))?;

    // Deterministic JSON serialization — field order is fixed (alg, enc, kid)
    let protected_json = format!(r#"{{"alg":"dir","enc":"{enc}","kid":"{kid}"}}"#);
    let protected_b64 = b64_encode(protected_json.as_bytes());

    let aad_bytes = build_jwe_aad(&protected_b64, aad.as_deref())?.into_owned();

    // The policy only reads the cryptographic parameters: do not copy the plaintext for it.
    enforce_kmip_algorithm_policy_for_request(
        &kms.params,
        &Operation::Encrypt(Box::new(Encrypt {
            cryptographic_parameters: Some(kmip_params.clone()),
            ..Default::default()
        })),
    )
    .map_err(CryptoApiError::from)?;
    // KMIP picks AES-128/192/256 from the key length: an `enc` naming another size would
    // mislabel the ciphertext (#1886).
    ensure_dir_key_matches_enc(enc, &*stored_key(kms, user, &kid).await?)?;

    let encrypt_req = Encrypt {
        unique_identifier: Some(UniqueIdentifier::TextString(kid)),
        cryptographic_parameters: Some(kmip_params),
        data: Some(plaintext.into()),
        i_v_counter_nonce: None,
        authenticated_encryption_additional_data: Some(aad_bytes.into()),
        ..Default::default()
    };
    let resp = kms
        .encrypt(encrypt_req, user)
        .await
        .map_err(CryptoApiError::from)?;

    // The ciphertext is not secret: move it out of `SensitiveBytes` so its drop skips zeroizing.
    let ciphertext_bytes = std::mem::take(&mut *resp.data.ok_or_else(|| {
        CryptoApiError::InternalError("Encrypt response missing ciphertext".to_owned())
    })?);
    let iv_bytes = resp.i_v_counter_nonce.ok_or_else(|| {
        CryptoApiError::InternalError(
            "Encrypt response missing IV — server did not generate one".to_owned(),
        )
    })?;
    let tag_bytes = resp.authenticated_encryption_tag.ok_or_else(|| {
        CryptoApiError::InternalError("Encrypt response missing authentication tag".to_owned())
    })?;

    Ok(Json(CryptoEncryptResponse {
        protected: protected_b64,
        encrypted_key: String::new(),
        iv: b64_encode(&iv_bytes),
        ciphertext: b64_encode(&ciphertext_bytes),
        tag: b64_encode(&tag_bytes),
        aad,
    }))
}

/// RSA-OAEP key wrapping: generate ephemeral CEK, wrap with RSA public key, AES-GCM encrypt.
///
/// Follows RFC 7516 §5.1 (JWE Encryption):
/// 1. Generate random CEK of size matching `enc`
/// 2. Wrap CEK with RSA-OAEP using the recipient's public key
/// 3. Encrypt plaintext with AES-GCM using the CEK
/// 4. Return JWE Flattened JSON with `encrypted_key` populated
async fn encrypt_rsa_oaep(
    kms: &KMS,
    user: &UserId,
    body: EncryptRequest,
    plaintext: &[u8],
) -> CryptoResult<CryptoEncryptResponse> {
    let EncryptRequest {
        kid,
        alg,
        enc,
        aad,
        cek_kid,
        data: _,
    } = body;
    // Resolve the key — accept either private or public key UID
    let owm = Box::pin(retrieve_object_for_operation(
        ObjectHandle::from(&kid),
        KmipOperation::Encrypt,
        kms,
        user,
    ))
    .await
    .map_err(CryptoApiError::from)?;

    // Determine if this is a private key (resolve to linked public key) or already a public key.
    // `can_wrap`: the key actually used allows WrapKey, as a KMIP wrapped Export requires.
    let can_wrap = |attributes: &kmip_2_1::kmip_attributes::Attributes| {
        matches!(
            attributes.is_usage_authorized_for(CryptographicUsageMask::WrapKey),
            Ok(true)
        )
    };
    let (public_key, private_key_uid, recipient_can_wrap) = match owm.object() {
        kmip_2_1::kmip_objects::Object::PrivateKey { .. } => {
            // Resolve linked public key if available; otherwise extract from private key
            let (pkey, recipient_can_wrap) =
                if let Some(pub_key_uid) = owm.attributes().get_link(LinkType::PublicKeyLink) {
                    let pub_owm = Box::pin(retrieve_object_for_operation(
                        ObjectHandle::from(&pub_key_uid.to_string()),
                        KmipOperation::Encrypt,
                        kms,
                        user,
                    ))
                    .await
                    .map_err(CryptoApiError::from)?;
                    let object = Box::pin(kms.get_readable(pub_owm.id(), pub_owm.object(), user))
                        .await
                        .map_err(CryptoApiError::from)?;
                    let pkey = kmip_public_key_to_openssl(&object).map_err(|e| {
                        CryptoApiError::CryptoFailure(format!(
                            "RSA-OAEP encrypt: failed to load public key: {e}"
                        ))
                    })?;
                    (pkey, can_wrap(pub_owm.attributes()))
                } else {
                    // No linked public key (e.g. imported private key) — extract from private key
                    let object = Box::pin(kms.get_readable(owm.id(), owm.object(), user))
                        .await
                        .map_err(CryptoApiError::from)?;
                    let priv_pkey = kmip_private_key_to_openssl(&object).map_err(|e| {
                        CryptoApiError::CryptoFailure(format!(
                            "RSA-OAEP encrypt: failed to load private key: {e}"
                        ))
                    })?;
                    let pub_der = priv_pkey.public_key_to_der().map_err(|e| {
                        CryptoApiError::CryptoFailure(format!(
                            "RSA-OAEP encrypt: failed to extract public key: {e}"
                        ))
                    })?;
                    let pkey = openssl::pkey::PKey::public_key_from_der(&pub_der).map_err(|e| {
                        CryptoApiError::CryptoFailure(format!(
                            "RSA-OAEP encrypt: failed to parse public key DER: {e}"
                        ))
                    })?;
                    (pkey, can_wrap(owm.attributes()))
                };
            (pkey, Some(kid.clone()), recipient_can_wrap)
        }
        kmip_2_1::kmip_objects::Object::PublicKey { .. } => {
            // Already a public key — resolve linked private key UID for the protected header
            let priv_key_uid = owm
                .attributes()
                .get_link(LinkType::PrivateKeyLink)
                .map(|l| l.to_string());
            let object = Box::pin(kms.get_readable(owm.id(), owm.object(), user))
                .await
                .map_err(CryptoApiError::from)?;
            let pkey = kmip_public_key_to_openssl(&object).map_err(|e| {
                CryptoApiError::CryptoFailure(format!(
                    "RSA-OAEP encrypt: failed to load public key: {e}"
                ))
            })?;
            (pkey, priv_key_uid, can_wrap(owm.attributes()))
        }
        _ => {
            return Err(CryptoApiError::CryptoFailure(format!(
                "RSA-OAEP encrypt: key '{}' is not an RSA key pair (got {:?})",
                kid,
                owm.object().object_type()
            )));
        }
    };

    // Validate RSA key type and minimum size (2048 bits)
    if public_key.id() != openssl::pkey::Id::RSA {
        return Err(CryptoApiError::CryptoFailure(format!(
            "RSA-OAEP encrypt: key '{}' is not an RSA key (got {:?})",
            kid,
            public_key.id()
        )));
    }
    if public_key.bits() < 2048 {
        return Err(CryptoApiError::CryptoFailure(format!(
            "RSA-OAEP encrypt: RSA key too small ({} bits). Minimum: 2048 bits.",
            public_key.bits()
        )));
    }

    // Get OAEP hash algorithms for this JWA variant
    let (oaep_hash, mgf1_hash) = jose_oaep_hashes(alg)?;

    // Step 1: CEK — a KMS-held AES key when `cek_kid` is given, else a random one
    let cek = match cek_kid.as_deref() {
        Some(cek_kid) => {
            // The KMS key leaves wrapped under `kid`: apply the rules of the equivalent
            // KMIP Export with an RSA-OAEP key wrapping specification.
            if !recipient_can_wrap {
                return Err(CryptoApiError::CryptoFailure(format!(
                    "RSA-OAEP encrypt: key '{kid}' is not meant to wrap keys (no WrapKey usage)."
                )));
            }
            let export = Export::new(
                UniqueIdentifier::TextString(cek_kid.to_owned()),
                false,
                Some(KeyWrappingSpecification {
                    encryption_key_information: Some(EncryptionKeyInformation {
                        unique_identifier: UniqueIdentifier::TextString(kid.clone()),
                        cryptographic_parameters: Some(CryptographicParameters {
                            cryptographic_algorithm: Some(CryptographicAlgorithm::RSA),
                            padding_method: Some(PaddingMethod::OAEP),
                            hashing_algorithm: Some(oaep_hash),
                            mask_generator: Some(MaskGenerator::MFG1),
                            mask_generator_hashing_algorithm: Some(mgf1_hash),
                            ..Default::default()
                        }),
                    }),
                    ..Default::default()
                }),
                None,
            );
            enforce_kmip_algorithm_policy_for_request(&kms.params, &Operation::Export(export))
                .map_err(CryptoApiError::from)?;
            Box::pin(cek_from_kms_key(kms, user, cek_kid, enc)).await?
        }
        None => generate_cek(enc, &kms.rng)?,
    };

    // Step 2: Wrap CEK with RSA-OAEP
    let wrapped_cek = ckm_rsa_pkcs_oaep_key_wrap(&public_key, oaep_hash, mgf1_hash, None, &cek)
        .map_err(|e| CryptoApiError::InternalError(format!("RSA-OAEP key wrap failed: {e}")))?;

    // Cache the CEK keyed by the wrapped form so that subsequent /decrypt calls
    // for this JWE token can skip the RSA-OAEP unwrap entirely.
    // Uses owm.object() as fingerprint source; if the key is rotated or updated
    // the fingerprint changes and the entry will be rejected on next peek().
    // Skipped without a linked private key: /decrypt could never peek that entry.
    if let Some(uid) = &private_key_uid {
        cek_cache::insert_cek(kms, uid, &wrapped_cek, owm.object(), &cek).await;
    }

    debug!(
        "RSA-OAEP encrypt: wrapped CEK ({} bytes) with {} ({} bit key)",
        wrapped_cek.len(),
        alg,
        public_key.bits()
    );

    // Build protected header with private key UID (so decrypt handler can use it directly)
    let protected_json = format!(
        r#"{{"alg":"{alg}","enc":"{enc}","kid":"{}"}}"#,
        private_key_uid.as_deref().unwrap_or(&kid)
    );
    let protected_b64 = b64_encode(protected_json.as_bytes());

    // RFC 7516 §5.1 step 14 — AAD construction
    let aad_bytes = build_jwe_aad(&protected_b64, aad.as_deref())?;

    // Step 3: AES-GCM encrypt plaintext with the ephemeral CEK
    let output = aes_gcm_encrypt(&cek, enc, plaintext, aad_bytes.as_ref())?;

    // CEK is Zeroizing — dropped automatically here

    Ok(Json(CryptoEncryptResponse {
        protected: protected_b64,
        encrypted_key: b64_encode(&wrapped_cek),
        iv: b64_encode(&output.iv),
        ciphertext: b64_encode(&output.ciphertext),
        tag: b64_encode(&output.tag),
        aad,
    }))
}

/// Load an AES key held by the KMS to use as the JWE CEK (`cek_kid`).
///
/// The key leaves the KMS (wrapped under the recipient key), so it must be active,
/// extractable, and the caller needs the `Export` permission on it.
pub(crate) async fn cek_from_kms_key(
    kms: &KMS,
    user: &UserId,
    cek_kid: &str,
    enc: super::JoseEncAlgorithm,
) -> Result<Zeroizing<Vec<u8>>, CryptoApiError> {
    if ObjectHandle::from(cek_kid).is_hsm() {
        return Err(CryptoApiError::BadRequest(
            "'cek_kid' cannot reference an HSM key: its value cannot be read.".to_owned(),
        ));
    }
    let owm = Box::pin(retrieve_object_for_operation(
        ObjectHandle::from(cek_kid),
        KmipOperation::Export,
        kms,
        user,
    ))
    .await
    .map_err(CryptoApiError::from)?;
    if owm.state() != State::Active {
        return Err(CryptoApiError::BadRequest(format!(
            "CEK key '{cek_kid}' is not active."
        )));
    }
    let attributes = owm.attributes();
    if attributes.extractable == Some(false) || attributes.never_extractable == Some(true) {
        return Err(CryptoApiError::Forbidden(format!(
            "CEK key '{cek_kid}' is not extractable."
        )));
    }
    let object = Box::pin(kms.get_readable(owm.id(), owm.object(), user))
        .await
        .map_err(CryptoApiError::from)?;

    let expected_len = super::cek_size_bytes(enc);
    let bad_key = || {
        CryptoApiError::BadRequest(format!(
            "CEK key '{cek_kid}' must be a {expected_len}-byte AES key for {enc}."
        ))
    };
    if object.object_type() != kmip_2_1::kmip_objects::ObjectType::SymmetricKey {
        return Err(bad_key());
    }
    let key_block = object.key_block().map_err(|e| {
        CryptoApiError::BadRequest(format!("CEK key '{cek_kid}' has no key block: {e}"))
    })?;
    let algorithm = key_block
        .cryptographic_algorithm
        .or(attributes.cryptographic_algorithm);
    if algorithm != Some(kmip_2_1::kmip_types::CryptographicAlgorithm::AES) {
        return Err(bad_key());
    }
    let key_bytes = key_block.key_bytes().map_err(|e| {
        CryptoApiError::BadRequest(format!(
            "CEK key '{cek_kid}' has no readable key bytes: {e}"
        ))
    })?;
    if key_bytes.len() != expected_len {
        return Err(bad_key());
    }
    Ok(key_bytes)
}

/// Construct the JWE AAD bytes per RFC 7516 §5.1 step 14.
///
/// - No external `aad`: `ASCII(protected_b64)`
/// - With external `aad`: `ASCII(protected_b64 + "." + aad_b64)`
pub(crate) fn build_jwe_aad<'a>(
    protected_b64: &'a str,
    external_aad_b64: Option<&str>,
) -> Result<Cow<'a, [u8]>, CryptoApiError> {
    match external_aad_b64 {
        None => Ok(Cow::Borrowed(protected_b64.as_bytes())),
        Some(aad_b64) => {
            b64_decode("aad", aad_b64)?;
            let mut aad = Vec::with_capacity(protected_b64.len() + 1 + aad_b64.len());
            aad.extend_from_slice(protected_b64.as_bytes());
            aad.push(b'.');
            aad.extend_from_slice(aad_b64.as_bytes());
            Ok(Cow::Owned(aad))
        }
    }
}
