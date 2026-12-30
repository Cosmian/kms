use actix_web::{
    HttpRequest, HttpResponse, delete, post,
    web::{Data, Json, Path},
};
use cosmian_kms_server_database::reexport::{
    cosmian_kmip::{
        kmip_0::kmip_types::{CryptographicUsageMask, RevocationReason, RevocationReasonCode},
        kmip_2_1::{
            KmipOperation,
            extra::tagging::SYSTEM_TAG_PUBLIC_KEY,
            kmip_attributes::{Attribute, Attributes},
            kmip_data_structures::{KeyBlock, KeyMaterial, KeyValue},
            kmip_objects::{Object, PrivateKey, PublicKey, SymmetricKey},
            kmip_operations::{Destroy, Import, ImportResponse, Operation, Revoke, SetAttribute},
            kmip_types::{
                CryptographicAlgorithm, KeyFormatType, Link, LinkType, LinkedObjectIdentifier,
                RecommendedCurve, UniqueIdentifier,
            },
            requests::{
                EcKeyUsage, create_ec_key_pair_request, create_pqc_key_pair_request,
                create_rsa_key_pair_request, import_object_request, symmetric_key_create_request,
            },
        },
    },
    cosmian_kms_crypto::crypto::is_fips_build,
};
use cosmian_logger::trace;
use openssl::{
    bn::BigNum,
    ec::{EcGroup, EcKey, EcPoint},
    nid::Nid,
    pkey::PKey,
    rsa::Rsa,
};

use super::{
    CryptoApiError, KeyCreateRequest, KeyCreateResponse,
    algorithm::{
        curve_from_crv, key_bits_from_alg, symmetric_algorithm_from_alg, usage_mask_from_alg,
    },
    b64_decode,
};
use crate::{
    core::{
        KMS, ObjectHandle, operations::algorithm_policy::enforce_kmip_algorithm_policy_for_request,
        retrieve_object_utils::retrieve_object_for_operation,
    },
    middlewares::UserId,
    routes::jwks::JWKS_TAG,
};

/// `POST /v1/crypto/keys` — generate or import a JWK-style key.
///
/// Dispatch logic:
/// - If key material fields (`k`, `d`) are present → **import** the key into the KMS.
/// - Otherwise → **generate** a new key based on `kty`/`alg`/`crv`/`bits`.
#[post("/keys")]
pub(crate) async fn create_key(
    req: HttpRequest,
    kms: Data<KMS>,
    body: Json<KeyCreateRequest>,
) -> Result<Json<KeyCreateResponse>, CryptoApiError> {
    let user = kms.get_user(&req);
    let body = body.into_inner();

    trace!(
        user = user.as_str(),
        "POST /v1/crypto/keys kty={}", body.kty
    );
    super::audit(&req, body.kid.as_deref());

    // Validate algorithm ↔ key type consistency to prevent key confusion attacks.
    if let Some(alg) = body.alg.as_deref() {
        validate_alg_kty_consistency(alg, &body.kty)?;
    }

    if let Some(kid) = body.kid.as_deref() {
        if !body.is_import() {
            return Err(CryptoApiError::BadRequest(
                "Field 'kid' is only supported when importing a key (k, d, or RSA n/e).".to_owned(),
            ));
        }
        if kid.is_empty() || ObjectHandle::from(kid).is_hsm() {
            return Err(CryptoApiError::BadRequest(
                "Field 'kid' must be non-empty and must not start with 'hsm::'.".to_owned(),
            ));
        }
        // A private-key import also creates `{kid}_pk`; refuse up front when that uid is taken,
        // otherwise the private key would be stored without its public key.
        if body.d.is_some() {
            let public_uid = format!("{kid}{SYSTEM_TAG_PUBLIC_KEY}");
            if kms
                .database
                .retrieve_object(&public_uid)
                .await
                .map_err(|e| CryptoApiError::InternalError(e.to_string()))?
                .is_some()
            {
                return Err(CryptoApiError::BadRequest(format!(
                    "Cannot import '{kid}': the derived public key uid '{public_uid}' already exists."
                )));
            }
        }
    }

    let created = if body.is_import() {
        match body.kty.as_str() {
            "oct" => import_symmetric_key(&kms, &user, &body).await,
            "EC" => import_ec_key(&kms, &user, &body).await,
            "RSA" => import_rsa_key(&kms, &user, &body).await,
            "OKP" => import_okp_key(&kms, &user, &body).await,
            other => Err(CryptoApiError::BadRequest(format!(
                "Unsupported key type '{other}' for import."
            ))),
        }
    } else {
        let alg_str = body.alg.as_deref().unwrap_or("");
        match body.kty.as_str() {
            "oct" => generate_symmetric_key(&kms, &user, &body).await,
            "EC" => generate_ec_key_pair(&kms, &user, &body).await,
            "RSA" => generate_rsa_key_pair(&kms, &user, &body).await,
            "OKP" => generate_okp_key_pair(&kms, &user, &body).await,
            "AKP" => generate_akp_key_pair(&kms, &user, &body).await,
            other => Err(CryptoApiError::BadRequest(format!(
                "Unsupported key type '{other}'. Supported: oct, EC, RSA, OKP, AKP. \
                 alg={alg_str}"
            ))),
        }
    }?;
    super::audit(&req, Some(&created.kid));
    Ok(Json(created))
}

/// `DELETE /v1/crypto/keys/{kid}` — destroy a key by its KMS unique identifier.
#[delete("/keys/{kid}")]
pub(crate) async fn delete_key(
    req: HttpRequest,
    kms: Data<KMS>,
    kid: Path<String>,
) -> Result<HttpResponse, CryptoApiError> {
    let user = kms.get_user(&req);
    let kid = kid.into_inner();

    trace!(user = user.as_str(), "DELETE /v1/crypto/keys/{kid}");
    super::audit(&req, Some(&kid));

    // Revoke the key first (KMIP lifecycle requires Deactivated state before Destroy)
    let revoke_req = Revoke {
        unique_identifier: Some(UniqueIdentifier::TextString(kid.clone())),
        revocation_reason: RevocationReason {
            revocation_reason_code: RevocationReasonCode::CessationOfOperation,
            revocation_message: None,
        },
        compromise_occurrence_date: None,
        cascade: true,
    };
    // Ignore revoke errors (key may already be deactivated or pre-active)
    drop(kms.revoke(revoke_req, &user).await);

    let destroy_req = Destroy {
        unique_identifier: Some(UniqueIdentifier::TextString(kid)),
        remove: true,
        cascade: true,
        ..Default::default()
    };

    kms.destroy(destroy_req, &user)
        .await
        .map_err(CryptoApiError::from)?;

    Ok(HttpResponse::NoContent().finish())
}

/// Public JWK members (`x`, `y`, `n`, `e`, `pub`) of the generated public key `kid_public`.
///
/// All `None` for a curve without a JWK form (e.g. Ed448, secp256k1).
async fn public_jwk_members(
    kms: &KMS,
    user: &UserId,
    kid_public: &str,
) -> Result<[Option<String>; 5], CryptoApiError> {
    let owm = Box::pin(retrieve_object_for_operation(
        ObjectHandle::from(kid_public),
        KmipOperation::Get,
        kms,
        user,
    ))
    .await
    .map_err(CryptoApiError::from)?;
    let object = Box::pin(kms.get_readable(kid_public, owm.object(), user))
        .await
        .map_err(CryptoApiError::from)?;
    let Some(jwk) = crate::routes::jwks::object_to_jwk(kid_public, &object, owm.attributes())
        .map_err(CryptoApiError::from)?
    else {
        return Ok([None, None, None, None, None]);
    };
    let member = |name: &str| {
        jwk.get(name)
            .and_then(serde_json::Value::as_str)
            .map(ToOwned::to_owned)
    };
    Ok([
        member("x"),
        member("y"),
        member("n"),
        member("e"),
        member("pub"),
    ])
}

// ─── Internal: symmetric key generation ─────────────────────────────────────

async fn generate_symmetric_key(
    kms: &KMS,
    user: &UserId,
    body: &KeyCreateRequest,
) -> Result<KeyCreateResponse, CryptoApiError> {
    let alg = body.alg.as_deref().ok_or_else(|| {
        CryptoApiError::BadRequest(
            "Field 'alg' is required for symmetric key generation (e.g. HS256, A256GCM)."
                .to_owned(),
        )
    })?;

    let key_bits = key_bits_from_alg(alg).ok_or_else(|| {
        CryptoApiError::BadRequest(format!(
            "Cannot infer key size from algorithm '{alg}'. \
             Supported symmetric algs: A128GCM, A192GCM, A256GCM, HS256, HS384, HS512."
        ))
    })?;

    let crypto_alg = symmetric_algorithm_from_alg(alg)?;

    let create_req = symmetric_key_create_request(
        kms.vendor_id(),
        None, // auto-generate UID
        key_bits,
        crypto_alg,
        Vec::<&str>::new(), // no tags
        false,              // not sensitive
        None,               // no wrapping key
    )
    .map_err(|e| CryptoApiError::InternalError(e.to_string()))?;

    enforce_kmip_algorithm_policy_for_request(
        &kms.params,
        &Operation::Create(Box::new(create_req.clone())),
    )
    .map_err(CryptoApiError::from)?;
    let resp = kms
        .create(create_req, user)
        .await
        .map_err(CryptoApiError::from)?;

    let kid = resp.unique_identifier.to_string();

    let key_ops = key_ops_from_alg(alg);

    Ok(KeyCreateResponse {
        kid,
        kid_public: None,
        kty: "oct".to_owned(),
        alg: Some(alg.to_owned()),
        crv: None,
        key_ops,
        x: None,
        y: None,
        n: None,
        e: None,
        pub_key: None,
    })
}

// ─── Internal: EC key pair generation ───────────────────────────────────────

async fn generate_ec_key_pair(
    kms: &KMS,
    user: &UserId,
    body: &KeyCreateRequest,
) -> Result<KeyCreateResponse, CryptoApiError> {
    let crv = body.crv.as_deref().ok_or_else(|| {
        CryptoApiError::BadRequest(
            "Field 'crv' is required for EC key generation (e.g. P-256, P-384, P-521).".to_owned(),
        )
    })?;

    let recommended_curve = curve_from_crv(crv)?;
    let alg = body.alg.as_deref();
    ensure_es_alg_on_curve(alg, crv)?;

    let tags: &[&str] = if kms.params.jwks_endpoint.auto_tag {
        &[JWKS_TAG]
    } else {
        &[]
    };
    // ECDH-ES* algorithms agree on a key, every other algorithm signs; without an `alg` the
    // key can do both.
    let usage = match alg {
        Some("ECDH-ES" | "ECDH-ES+A128KW" | "ECDH-ES+A256KW") => EcKeyUsage::KeyAgreement,
        Some(_) => EcKeyUsage::Sign,
        None => EcKeyUsage::SignAndKeyAgreement,
    };
    let mut create_req = create_ec_key_pair_request(
        kms.vendor_id(),
        None, // auto-generate UID
        tags,
        recommended_curve,
        usage,
        false, // not sensitive
        None,  // no wrapping key
    )
    .map_err(|e| CryptoApiError::BadRequest(e.to_string()))?;

    // The builder sets the algorithm and, in FIPS builds, the usage masks from the intended
    // usage. In non-FIPS builds it leaves the masks Unrestricted: for ECDH-ES*
    // key-agreement algorithms that would let JWKS publishing treat the key as a signature
    // key (`use=sig`, `alg=ES256/384`) instead of a pure encryption/key-agreement key, so
    // override the usage mask on every attribute set to the KeyAgreement-only mask in
    // that case.
    if let Some(alg) = alg
        && matches!(alg, "ECDH-ES" | "ECDH-ES+A128KW" | "ECDH-ES+A256KW")
    {
        let key_agreement_mask = usage_mask_from_alg(alg);
        for attrs in [
            create_req.common_attributes.as_mut(),
            create_req.private_key_attributes.as_mut(),
            create_req.public_key_attributes.as_mut(),
        ]
        .into_iter()
        .flatten()
        {
            attrs.cryptographic_usage_mask = Some(key_agreement_mask);
        }
    }

    enforce_kmip_algorithm_policy_for_request(
        &kms.params,
        &Operation::CreateKeyPair(Box::new(create_req.clone())),
    )
    .map_err(CryptoApiError::from)?;
    let resp = kms
        .create_key_pair(create_req, user)
        .await
        .map_err(CryptoApiError::from)?;

    let kid = resp.private_key_unique_identifier.to_string();
    let kid_public = resp.public_key_unique_identifier.to_string();
    let [x, y, n, e, pub_key] = public_jwk_members(kms, user, &kid_public).await?;

    let key_ops = alg.map_or_else(
        || vec!["sign".to_owned(), "verify".to_owned()],
        key_ops_from_alg,
    );

    Ok(KeyCreateResponse {
        kid,
        kid_public: Some(kid_public),
        kty: "EC".to_owned(),
        alg: alg.map(ToOwned::to_owned),
        crv: Some(crv.to_owned()),
        key_ops,
        x,
        y,
        n,
        e,
        pub_key,
    })
}

// ─── Internal: RSA key pair generation ──────────────────────────────────────

/// Usage mask of the public half of an RSA pair: encryption algs → `Encrypt | WrapKey`,
/// anything else (signature algs or none) → `Verify`.
fn rsa_public_usage_from_alg(alg: Option<&str>) -> CryptographicUsageMask {
    match alg {
        Some("RSA-OAEP" | "RSA-OAEP-256") => {
            CryptographicUsageMask::Encrypt | CryptographicUsageMask::WrapKey
        }
        _ => CryptographicUsageMask::Verify,
    }
}

async fn generate_rsa_key_pair(
    kms: &KMS,
    user: &UserId,
    body: &KeyCreateRequest,
) -> Result<KeyCreateResponse, CryptoApiError> {
    let bits = body.bits.unwrap_or(2048);
    let alg = body.alg.as_deref();

    if bits < 2048 {
        return Err(CryptoApiError::BadRequest(format!(
            "RSA key size must be at least 2048 bits (got {bits})."
        )));
    }

    let mut create_req = create_rsa_key_pair_request(
        kms.vendor_id(),
        None, // auto-generate UID
        if kms.params.jwks_endpoint.auto_tag {
            vec![JWKS_TAG]
        } else {
            vec![]
        },
        bits,
        false, // not sensitive
        None,  // no wrapping key
    )
    .map_err(|e| CryptoApiError::InternalError(e.to_string()))?;

    // The default masks (Unrestricted / FIPS RSA mask) allow both Verify and Encrypt on the
    // public key, which makes the JWKS endpoint publish neither `use` nor `alg`.
    // Private masks stay within FIPS_PRIVATE_RSA_MASK (no Verify/Encrypt on a private key).
    let private_mask = if matches!(alg, Some("RSA-OAEP" | "RSA-OAEP-256")) {
        CryptographicUsageMask::Decrypt | CryptographicUsageMask::UnwrapKey
    } else {
        CryptographicUsageMask::Sign
    };
    let public_mask = rsa_public_usage_from_alg(alg);
    for (attrs, mask) in [
        (create_req.private_key_attributes.as_mut(), private_mask),
        (create_req.public_key_attributes.as_mut(), public_mask),
        (
            create_req.common_attributes.as_mut(),
            private_mask | public_mask,
        ),
    ] {
        if let Some(attrs) = attrs {
            attrs.cryptographic_usage_mask = Some(mask);
        }
    }

    enforce_kmip_algorithm_policy_for_request(
        &kms.params,
        &Operation::CreateKeyPair(Box::new(create_req.clone())),
    )
    .map_err(CryptoApiError::from)?;
    let resp = kms
        .create_key_pair(create_req, user)
        .await
        .map_err(CryptoApiError::from)?;

    let kid = resp.private_key_unique_identifier.to_string();
    let kid_public = resp.public_key_unique_identifier.to_string();
    let [x, y, n, e, pub_key] = public_jwk_members(kms, user, &kid_public).await?;

    let key_ops = alg.map_or_else(
        || vec!["sign".to_owned(), "verify".to_owned()],
        key_ops_from_alg,
    );

    Ok(KeyCreateResponse {
        kid,
        kid_public: Some(kid_public),
        kty: "RSA".to_owned(),
        alg: alg.map(ToOwned::to_owned),
        crv: None,
        key_ops,
        x,
        y,
        n,
        e,
        pub_key,
    })
}

// ─── Internal: OKP (Ed25519, X25519 non-FIPS) key pair generation ───────────

async fn generate_okp_key_pair(
    kms: &KMS,
    user: &UserId,
    body: &KeyCreateRequest,
) -> Result<KeyCreateResponse, CryptoApiError> {
    let crv = body.crv.as_deref().unwrap_or("Ed25519");
    if crv == "X25519" && is_fips_build() {
        return Err(CryptoApiError::BadRequest(
            "X25519 OKP keys are not available in a FIPS build".to_owned(),
        ));
    }
    let alg = body.alg.as_deref();

    // X25519 is a key-agreement-only curve: it cannot sign, so an `alg` must be
    // provided and must be an ECDH-ES* variant (never left to the Sign/Verify default).
    if crv == "X25519" && !matches!(alg, Some("ECDH-ES" | "ECDH-ES+A128KW" | "ECDH-ES+A256KW")) {
        return Err(CryptoApiError::BadRequest(
            "Field 'alg' must be one of ECDH-ES, ECDH-ES+A128KW, ECDH-ES+A256KW for X25519 OKP \
             keys."
                .to_owned(),
        ));
    }
    // Conversely, Ed25519 is a signature-only curve: it cannot perform ECDH key
    // agreement, so generating it with an ECDH-ES* `alg` would silently create a
    // KeyAgreement-usage key that the decrypt path (which only accepts stored
    // X25519 keys) can never actually use.
    if crv == "Ed25519" && matches!(alg, Some("ECDH-ES" | "ECDH-ES+A128KW" | "ECDH-ES+A256KW")) {
        return Err(CryptoApiError::BadRequest(
            "ECDH-ES algorithms require X25519 OKP keys, not Ed25519.".to_owned(),
        ));
    }

    let recommended_curve = curve_from_crv(crv)?;

    let tags: &[&str] = if kms.params.jwks_endpoint.auto_tag {
        &[JWKS_TAG]
    } else {
        &[]
    };
    let usage = if matches!(
        recommended_curve,
        RecommendedCurve::CURVE25519 | RecommendedCurve::CURVE448
    ) {
        EcKeyUsage::KeyAgreement
    } else {
        EcKeyUsage::Sign
    };
    let mut create_req = create_ec_key_pair_request(
        kms.vendor_id(),
        None,
        tags,
        recommended_curve,
        usage,
        false,
        None,
    )
    .map_err(|e| CryptoApiError::InternalError(e.to_string()))?;

    // `create_ec_key_pair_request` assigns CryptographicUsageMask::Unrestricted to
    // both keys on the non-FIPS path (see build_mask_from_curve), which would leave
    // a generated X25519 key authorized for arbitrary operations (e.g. generic
    // encrypt/decrypt) even though the validation above only permits it to be used
    // for ECDH-ES key agreement. Restrict it to KeyAgreement explicitly.
    if crv == "X25519"
        && let Some(alg) = alg
    {
        let key_agreement_mask = usage_mask_from_alg(alg);
        for attrs in [
            create_req.common_attributes.as_mut(),
            create_req.private_key_attributes.as_mut(),
            create_req.public_key_attributes.as_mut(),
        ]
        .into_iter()
        .flatten()
        {
            attrs.cryptographic_usage_mask = Some(key_agreement_mask);
        }
    }

    enforce_kmip_algorithm_policy_for_request(
        &kms.params,
        &Operation::CreateKeyPair(Box::new(create_req.clone())),
    )
    .map_err(CryptoApiError::from)?;
    let resp = kms
        .create_key_pair(create_req, user)
        .await
        .map_err(CryptoApiError::from)?;

    let kid = resp.private_key_unique_identifier.to_string();
    let kid_public = resp.public_key_unique_identifier.to_string();
    let [x, y, n, e, pub_key] = public_jwk_members(kms, user, &kid_public).await?;

    let key_ops = alg.map_or_else(
        || vec!["sign".to_owned(), "verify".to_owned()],
        key_ops_from_alg,
    );

    Ok(KeyCreateResponse {
        kid,
        kid_public: Some(kid_public),
        kty: "OKP".to_owned(),
        alg: alg.map(ToOwned::to_owned),
        crv: Some(crv.to_owned()),
        key_ops,
        x,
        y,
        n,
        e,
        pub_key,
    })
}

// ─── Internal: AKP (ML-DSA-44) key pair generation ──────────────────────────

/// RFC 9964 §4: an AKP key carries a required `alg` and no curve; ML-DSA-44 is the only
/// JOSE ML-DSA `alg` this API signs with.
async fn generate_akp_key_pair(
    kms: &KMS,
    user: &UserId,
    body: &KeyCreateRequest,
) -> Result<KeyCreateResponse, CryptoApiError> {
    if body.alg.as_deref() != Some("ML-DSA-44") {
        return Err(CryptoApiError::BadRequest(
            "Field 'alg' must be 'ML-DSA-44' for AKP keys (RFC 9964).".to_owned(),
        ));
    }
    if body.crv.is_some() {
        return Err(CryptoApiError::BadRequest(
            "Field 'crv' is not allowed for AKP keys (RFC 9964).".to_owned(),
        ));
    }

    let tags: &[&str] = if kms.params.jwks_endpoint.auto_tag {
        &[JWKS_TAG]
    } else {
        &[]
    };
    let create_req = create_pqc_key_pair_request(
        kms.vendor_id(),
        tags,
        CryptographicAlgorithm::MLDSA_44,
        false,
    )
    .map_err(|e| CryptoApiError::InternalError(e.to_string()))?;

    enforce_kmip_algorithm_policy_for_request(
        &kms.params,
        &Operation::CreateKeyPair(Box::new(create_req.clone())),
    )
    .map_err(CryptoApiError::from)?;
    let resp = kms
        .create_key_pair(create_req, user)
        .await
        .map_err(CryptoApiError::from)?;

    let kid = resp.private_key_unique_identifier.to_string();
    let kid_public = resp.public_key_unique_identifier.to_string();
    let [.., pub_key] = public_jwk_members(kms, user, &kid_public).await?;

    Ok(KeyCreateResponse {
        kid,
        kid_public: Some(kid_public),
        kty: "AKP".to_owned(),
        alg: body.alg.clone(),
        crv: None,
        key_ops: vec!["sign".to_owned(), "verify".to_owned()],
        x: None,
        y: None,
        n: None,
        e: None,
        pub_key,
    })
}

// ─── Internal: symmetric key import ─────────────────────────────────────────

async fn import_symmetric_key(
    kms: &KMS,
    user: &UserId,
    body: &KeyCreateRequest,
) -> Result<KeyCreateResponse, CryptoApiError> {
    let k_str = body.k.as_deref().ok_or_else(|| {
        CryptoApiError::BadRequest(
            "Field 'k' (base64url-encoded key material) is required for symmetric key import."
                .to_owned(),
        )
    })?;

    let alg = body.alg.as_deref().ok_or_else(|| {
        CryptoApiError::BadRequest(
            "Field 'alg' is required for symmetric key import (e.g. HS256, A256GCM).".to_owned(),
        )
    })?;

    let key_bytes = b64_decode("k", k_str)?;

    // Validate key length against algorithm expectation.
    // For HMAC (HS*), RFC 7518 §3.2 specifies a minimum key size; for AES, exact match required.
    let expected_bits = key_bits_from_alg(alg).ok_or_else(|| {
        CryptoApiError::BadRequest(format!(
            "Cannot infer expected key size from algorithm '{alg}'."
        ))
    })?;
    let actual_bits = key_bytes.len() * 8;
    let is_hmac = alg.starts_with("HS");

    if is_hmac {
        if actual_bits < expected_bits {
            return Err(CryptoApiError::BadRequest(format!(
                "Key length too short: algorithm '{alg}' requires at least {expected_bits} bits, \
                 but 'k' contains {actual_bits} bits."
            )));
        }
        // Cap HMAC keys at 4096 bytes (32768 bits) to prevent memory-based DoS.
        // RFC 7518 §3.2 recommends keys equal to the hash output size; anything
        // beyond 4 KiB is unreasonable and likely an attack vector.
        if actual_bits > 32_768 {
            return Err(CryptoApiError::BadRequest(format!(
                "HMAC key too large: maximum 32768 bits allowed, \
                 but 'k' contains {actual_bits} bits."
            )));
        }
    } else if actual_bits != expected_bits {
        return Err(CryptoApiError::BadRequest(format!(
            "Key length mismatch: algorithm '{alg}' requires {expected_bits} bits, \
             but 'k' contains {actual_bits} bits."
        )));
    }

    let crypto_alg = symmetric_algorithm_from_alg(alg)?;
    let key_len_bits =
        i32::try_from(actual_bits).map_err(|e| CryptoApiError::InternalError(e.to_string()))?;

    // Set usage mask based on algorithm class (HMAC → MAC ops, AES → Encrypt/Decrypt)
    let usage_mask = usage_mask_from_alg(alg);

    let attributes = Attributes {
        cryptographic_algorithm: Some(crypto_alg),
        cryptographic_length: Some(key_len_bits),
        cryptographic_usage_mask: Some(usage_mask),
        key_format_type: Some(KeyFormatType::TransparentSymmetricKey),
        ..Attributes::default()
    };

    let object = Object::SymmetricKey(SymmetricKey {
        key_block: KeyBlock {
            key_format_type: KeyFormatType::TransparentSymmetricKey,
            key_compression_type: None,
            key_value: Some(KeyValue::Structure {
                key_material: KeyMaterial::TransparentSymmetricKey {
                    key: key_bytes.into(),
                },
                attributes: Some(Box::new(attributes.clone())),
            }),
            cryptographic_algorithm: Some(crypto_alg),
            cryptographic_length: Some(key_len_bits),
            key_wrapping_data: None,
        },
    });

    let import_req = import_object_request(
        kms.vendor_id(),
        body.kid.clone(),
        object,
        Some(attributes),
        false,
        false,
        Vec::<&str>::new(),
    )
    .map_err(|e| CryptoApiError::InternalError(e.to_string()))?;

    let resp = policy_checked_import(kms, import_req, user).await?;

    let kid = resp.unique_identifier.to_string();
    let key_ops = key_ops_from_alg(alg);

    Ok(KeyCreateResponse {
        kid,
        kid_public: None,
        kty: "oct".to_owned(),
        alg: Some(alg.to_owned()),
        crv: None,
        key_ops,
        x: None,
        y: None,
        n: None,
        e: None,
        pub_key: None,
    })
}

/// Build a KMIP `PublicKey` object carrying an SPKI DER blob.
fn spki_public_key_object(spki_der: Vec<u8>, attributes: Attributes) -> Object {
    Object::PublicKey(PublicKey {
        key_block: KeyBlock {
            key_format_type: KeyFormatType::PKCS8,
            key_compression_type: None,
            key_value: Some(KeyValue::Structure {
                key_material: KeyMaterial::ByteString(spki_der.into()),
                attributes: Some(Box::new(attributes)),
            }),
            cryptographic_algorithm: None,
            cryptographic_length: None,
            key_wrapping_data: None,
        },
    })
}

/// `Import` after the request passed the `kmip.policy_id` check, as the KMIP endpoint does.
pub(super) async fn policy_checked_import(
    kms: &KMS,
    import_req: Import,
    user: &UserId,
) -> Result<ImportResponse, CryptoApiError> {
    enforce_kmip_algorithm_policy_for_request(
        &kms.params,
        &Operation::Import(Box::new(import_req.clone())),
    )
    .map_err(CryptoApiError::from)?;
    kms.import(import_req, user)
        .await
        .map_err(CryptoApiError::from)
}

// ─── Internal: derive and import the public key for an imported private key ──

/// After importing a private key, derive its public key (SPKI DER), import it
/// as a separate `PublicKey` object with UID `{private_key_uid}_pk`, and set up
/// bidirectional links (`PublicKeyLink` on the private key, `PrivateKeyLink` on
/// the public key).
async fn import_public_key_for_private(
    kms: &KMS,
    user: &UserId,
    pkey: &PKey<openssl::pkey::Private>,
    private_key_uid: &str,
    usage_mask: CryptographicUsageMask,
) -> Result<String, CryptoApiError> {
    let mut pub_uid = String::with_capacity(private_key_uid.len() + SYSTEM_TAG_PUBLIC_KEY.len());
    pub_uid.push_str(private_key_uid);
    pub_uid.push_str(SYSTEM_TAG_PUBLIC_KEY);

    let spki_der = pkey
        .public_key_to_der()
        .map_err(|e| CryptoApiError::InternalError(e.to_string()))?;

    // Build Attributes for the public key with PrivateKeyLink
    let mut pub_attributes = Attributes {
        cryptographic_usage_mask: Some(usage_mask),
        key_format_type: Some(KeyFormatType::PKCS8),
        ..Attributes::default()
    };
    pub_attributes.set_link(
        LinkType::PrivateKeyLink,
        LinkedObjectIdentifier::TextString(private_key_uid.to_owned()),
    );

    let pub_object = spki_public_key_object(spki_der, pub_attributes.clone());

    let import_req = import_object_request(
        kms.vendor_id(),
        Some(pub_uid.clone()),
        pub_object,
        Some(pub_attributes),
        false,
        false,
        Vec::<&str>::new(),
    )
    .map_err(|e| CryptoApiError::InternalError(e.to_string()))?;

    policy_checked_import(kms, import_req, user).await?;

    // Set PublicKeyLink on the private key so sign.rs can resolve the public kid
    // for the JWS protected header (RFC 7515 §4.1.4).
    kms.set_attribute(
        SetAttribute {
            unique_identifier: Some(UniqueIdentifier::TextString(private_key_uid.to_owned())),
            new_attribute: Attribute::Link(Link {
                link_type: LinkType::PublicKeyLink,
                linked_object_identifier: LinkedObjectIdentifier::TextString(pub_uid.clone()),
            }),
        },
        user,
    )
    .await
    .map_err(CryptoApiError::from)?;

    Ok(pub_uid)
}

// ─── Internal: EC key import ────────────────────────────────────────────────

async fn import_ec_key(
    kms: &KMS,
    user: &UserId,
    body: &KeyCreateRequest,
) -> Result<KeyCreateResponse, CryptoApiError> {
    let d_str = body.d.as_deref().ok_or_else(|| {
        CryptoApiError::BadRequest(
            "Field 'd' (base64url-encoded private key scalar) is required for EC key import."
                .to_owned(),
        )
    })?;

    let crv = body.crv.as_deref().ok_or_else(|| {
        CryptoApiError::BadRequest(
            "Field 'crv' is required for EC key import (e.g. P-256, P-384, P-521).".to_owned(),
        )
    })?;

    // Validate the curve is also supported by the KMIP layer
    let _recommended_curve = curve_from_crv(crv)?;
    let nid = nid_from_crv(crv)?;
    let alg = body.alg.as_deref();
    ensure_es_alg_on_curve(alg, crv)?;

    let d_bytes = b64_decode("d", d_str)?;

    // Reconstruct EC private key via OpenSSL
    let group =
        EcGroup::from_curve_name(nid).map_err(|e| CryptoApiError::InternalError(e.to_string()))?;
    let d_bn =
        BigNum::from_slice(&d_bytes).map_err(|e| CryptoApiError::InternalError(e.to_string()))?;

    // Compute public point = d * G
    let mut ctx = openssl::bn::BigNumContext::new()
        .map_err(|e| CryptoApiError::InternalError(e.to_string()))?;
    let mut public_point =
        EcPoint::new(&group).map_err(|e| CryptoApiError::InternalError(e.to_string()))?;
    public_point
        .mul_generator2(&group, &d_bn, &mut ctx)
        .map_err(|e| {
            CryptoApiError::BadRequest(format!(
                "Invalid EC private key scalar for curve '{crv}': {e}"
            ))
        })?;

    // If x,y coordinates are provided, validate they match the computed public point.
    // Reject on mismatch to prevent key confusion attacks (the KMS always derives
    // the public point from d, so inconsistent x,y indicates a malformed JWK).
    if body.x.is_some() || body.y.is_some() {
        let computed_uncompressed = public_point
            .to_bytes(
                &group,
                openssl::ec::PointConversionForm::UNCOMPRESSED,
                &mut ctx,
            )
            .map_err(|e| CryptoApiError::InternalError(e.to_string()))?;
        // Uncompressed form: 0x04 || x || y, each coordinate is field_len bytes
        let field_len = (computed_uncompressed.len().saturating_sub(1)) / 2;
        let computed_x = computed_uncompressed.get(1..=field_len).ok_or_else(|| {
            CryptoApiError::InternalError(
                "EC public point encoding too short for x coordinate".to_owned(),
            )
        })?;
        let computed_y = computed_uncompressed.get(1 + field_len..).ok_or_else(|| {
            CryptoApiError::InternalError(
                "EC public point encoding too short for y coordinate".to_owned(),
            )
        })?;

        if let Some(x_str) = body.x.as_deref() {
            let x_bytes = b64_decode("x", x_str)?;
            if x_bytes != computed_x {
                return Err(CryptoApiError::BadRequest(
                    "EC key import: provided 'x' coordinate does not match public point \
                     derived from 'd'. Remove x/y or correct the key material."
                        .to_owned(),
                ));
            }
        }
        if let Some(y_str) = body.y.as_deref() {
            let y_bytes = b64_decode("y", y_str)?;
            if y_bytes != computed_y {
                return Err(CryptoApiError::BadRequest(
                    "EC key import: provided 'y' coordinate does not match public point \
                     derived from 'd'. Remove x/y or correct the key material."
                        .to_owned(),
                ));
            }
        }
    }

    let ec_key = EcKey::from_private_components(&group, &d_bn, &public_point).map_err(|e| {
        CryptoApiError::BadRequest(format!("Invalid EC key components for curve '{crv}': {e}"))
    })?;
    ec_key.check_key().map_err(|e| {
        CryptoApiError::BadRequest(format!("EC key validation failed for curve '{crv}': {e}"))
    })?;

    let pkey =
        PKey::from_ec_key(ec_key).map_err(|e| CryptoApiError::InternalError(e.to_string()))?;
    let pkcs8_der = pkey
        .private_key_to_der()
        .map_err(|e| CryptoApiError::InternalError(e.to_string()))?;

    // Set usage mask and key_format_type based on the intended JOSE algorithm
    let ec_usage_mask = alg.map_or(
        CryptographicUsageMask::Sign | CryptographicUsageMask::Verify,
        usage_mask_from_alg,
    );
    let ec_attributes = Attributes {
        cryptographic_usage_mask: Some(ec_usage_mask),
        key_format_type: Some(KeyFormatType::PKCS8),
        ..Attributes::default()
    };

    let object = Object::PrivateKey(PrivateKey {
        key_block: KeyBlock {
            key_format_type: KeyFormatType::PKCS8,
            key_compression_type: None,
            key_value: Some(KeyValue::Structure {
                key_material: KeyMaterial::ByteString(pkcs8_der.into()),
                attributes: Some(Box::new(ec_attributes.clone())),
            }),
            cryptographic_algorithm: None,
            cryptographic_length: None,
            key_wrapping_data: None,
        },
    });

    let import_req = import_object_request(
        kms.vendor_id(),
        body.kid.clone(),
        object,
        Some(ec_attributes),
        false,
        false,
        Vec::<&str>::new(),
    )
    .map_err(|e| CryptoApiError::InternalError(e.to_string()))?;

    let resp = policy_checked_import(kms, import_req, user).await?;

    let kid = resp.unique_identifier.to_string();

    // Derive and import the public key alongside the private key.
    // Match the public key's usage to the private key's usage class: key-agreement
    // (ECDH-ES*) keys need a KeyAgreement public key, signature keys need Verify.
    let pub_usage = if matches!(alg, Some("ECDH-ES" | "ECDH-ES+A128KW" | "ECDH-ES+A256KW")) {
        CryptographicUsageMask::KeyAgreement
    } else {
        CryptographicUsageMask::Verify
    };
    let kid_public = import_public_key_for_private(kms, user, &pkey, &kid, pub_usage).await?;

    let key_ops = alg.map_or_else(
        || vec!["sign".to_owned(), "verify".to_owned()],
        key_ops_from_alg,
    );

    Ok(KeyCreateResponse {
        kid,
        kid_public: Some(kid_public),
        kty: "EC".to_owned(),
        alg: alg.map(ToOwned::to_owned),
        crv: Some(crv.to_owned()),
        key_ops,
        x: None,
        y: None,
        n: None,
        e: None,
        pub_key: None,
    })
}

// ─── Internal: RSA key import ───────────────────────────────────────────────

async fn import_rsa_key(
    kms: &KMS,
    user: &UserId,
    body: &KeyCreateRequest,
) -> Result<KeyCreateResponse, CryptoApiError> {
    if body.d.is_none() {
        return import_rsa_public_key(kms, user, body).await;
    }
    let (n_bn, e_bn) = rsa_public_components(body)?;

    // All RSA CRT components are required by OpenSSL
    let d_str = body.d.as_deref().ok_or_else(|| {
        CryptoApiError::BadRequest(
            "Field 'd' (private exponent) is required for RSA key import.".to_owned(),
        )
    })?;
    let p_str = body.p.as_deref().ok_or_else(|| {
        CryptoApiError::BadRequest(
            "Field 'p' (first prime) is required for RSA key import.".to_owned(),
        )
    })?;
    let q_str = body.q.as_deref().ok_or_else(|| {
        CryptoApiError::BadRequest(
            "Field 'q' (second prime) is required for RSA key import.".to_owned(),
        )
    })?;
    let dp_str = body.dp.as_deref().ok_or_else(|| {
        CryptoApiError::BadRequest(
            "Field 'dp' (d mod p-1) is required for RSA key import.".to_owned(),
        )
    })?;
    let dq_str = body.dq.as_deref().ok_or_else(|| {
        CryptoApiError::BadRequest(
            "Field 'dq' (d mod q-1) is required for RSA key import.".to_owned(),
        )
    })?;
    let qi_str = body.qi.as_deref().ok_or_else(|| {
        CryptoApiError::BadRequest(
            "Field 'qi' (CRT coefficient) is required for RSA key import.".to_owned(),
        )
    })?;

    let alg = body.alg.as_deref();

    // Decode the private components
    let d_bn = BigNum::from_slice(&b64_decode("d", d_str)?)
        .map_err(|e| CryptoApiError::BadRequest(format!("Invalid 'd': {e}")))?;
    let p_bn = BigNum::from_slice(&b64_decode("p", p_str)?)
        .map_err(|e| CryptoApiError::BadRequest(format!("Invalid 'p': {e}")))?;
    let q_bn = BigNum::from_slice(&b64_decode("q", q_str)?)
        .map_err(|e| CryptoApiError::BadRequest(format!("Invalid 'q': {e}")))?;
    let dp_bn = BigNum::from_slice(&b64_decode("dp", dp_str)?)
        .map_err(|e| CryptoApiError::BadRequest(format!("Invalid 'dp': {e}")))?;
    let dq_bn = BigNum::from_slice(&b64_decode("dq", dq_str)?)
        .map_err(|e| CryptoApiError::BadRequest(format!("Invalid 'dq': {e}")))?;
    let qi_bn = BigNum::from_slice(&b64_decode("qi", qi_str)?)
        .map_err(|e| CryptoApiError::BadRequest(format!("Invalid 'qi': {e}")))?;

    let rsa_key =
        Rsa::from_private_components(n_bn, e_bn, d_bn, p_bn, q_bn, dp_bn, dq_bn, qi_bn)
            .map_err(|e| CryptoApiError::BadRequest(format!("Invalid RSA key components: {e}")))?;

    let pkey = PKey::from_rsa(rsa_key).map_err(|e| CryptoApiError::InternalError(e.to_string()))?;
    let pkcs8_der = pkey
        .private_key_to_der()
        .map_err(|e| CryptoApiError::InternalError(e.to_string()))?;

    // Set usage mask and key_format_type based on the intended JOSE algorithm
    let rsa_usage_mask = alg.map_or(
        CryptographicUsageMask::Sign | CryptographicUsageMask::Verify,
        usage_mask_from_alg,
    );
    let rsa_attributes = Attributes {
        cryptographic_usage_mask: Some(rsa_usage_mask),
        key_format_type: Some(KeyFormatType::PKCS8),
        ..Attributes::default()
    };

    let object = Object::PrivateKey(PrivateKey {
        key_block: KeyBlock {
            key_format_type: KeyFormatType::PKCS8,
            key_compression_type: None,
            key_value: Some(KeyValue::Structure {
                key_material: KeyMaterial::ByteString(pkcs8_der.into()),
                attributes: Some(Box::new(rsa_attributes.clone())),
            }),
            cryptographic_algorithm: None,
            cryptographic_length: None,
            key_wrapping_data: None,
        },
    });

    let import_req = import_object_request(
        kms.vendor_id(),
        body.kid.clone(),
        object,
        Some(rsa_attributes),
        false,
        false,
        Vec::<&str>::new(),
    )
    .map_err(|e| CryptoApiError::InternalError(e.to_string()))?;

    let resp = policy_checked_import(kms, import_req, user).await?;

    let kid = resp.unique_identifier.to_string();

    // Derive and import the public key alongside the private key
    let pub_usage = rsa_public_usage_from_alg(alg);
    let kid_public = import_public_key_for_private(kms, user, &pkey, &kid, pub_usage).await?;

    let key_ops = alg.map_or_else(
        || vec!["sign".to_owned(), "verify".to_owned()],
        key_ops_from_alg,
    );

    Ok(KeyCreateResponse {
        kid,
        kid_public: Some(kid_public),
        kty: "RSA".to_owned(),
        alg: alg.map(ToOwned::to_owned),
        crv: None,
        key_ops,
        x: None,
        y: None,
        n: None,
        e: None,
        pub_key: None,
    })
}

/// Decode and validate the RSA public components (`n`, `e`) shared by the private and
/// public-only import paths.
fn rsa_public_components(body: &KeyCreateRequest) -> Result<(BigNum, BigNum), CryptoApiError> {
    let n_str = body.n.as_deref().ok_or_else(|| {
        CryptoApiError::BadRequest("Field 'n' (modulus) is required for RSA key import.".to_owned())
    })?;
    let e_str = body.e.as_deref().ok_or_else(|| {
        CryptoApiError::BadRequest(
            "Field 'e' (public exponent) is required for RSA key import.".to_owned(),
        )
    })?;
    let n_bn = BigNum::from_slice(&b64_decode("n", n_str)?)
        .map_err(|e| CryptoApiError::BadRequest(format!("Invalid 'n': {e}")))?;
    let e_bn = BigNum::from_slice(&b64_decode("e", e_str)?)
        .map_err(|e| CryptoApiError::BadRequest(format!("Invalid 'e': {e}")))?;

    // Validate minimum key size
    let key_bits = n_bn.num_bits();
    if key_bits < 2048 {
        return Err(CryptoApiError::BadRequest(format!(
            "RSA key size must be at least 2048 bits (got {key_bits})."
        )));
    }

    // Validate public exponent per FIPS 186-4 §B.3.1: e must be odd and ≥ 3.
    // Common values: 3, 17, 65537. Values of 0, 1, or 2 are cryptographically broken.
    if e_bn.num_bits() < 2 {
        return Err(CryptoApiError::BadRequest(
            "RSA public exponent 'e' must be at least 3 (got value < 3).".to_owned(),
        ));
    }
    if !e_bn.is_odd() {
        return Err(CryptoApiError::BadRequest(
            "RSA public exponent 'e' must be odd.".to_owned(),
        ));
    }
    // An oversized `e` imports fine but makes every later RSA-OAEP wrap fail (FIPS 186-5: e < 2^256).
    if e_bn.num_bits() > 256 {
        return Err(CryptoApiError::BadRequest(
            "RSA public exponent 'e' must be below 2^256 (FIPS 186-5).".to_owned(),
        ));
    }
    Ok((n_bn, e_bn))
}

/// Import a public-only RSA key (`n` + `e`, no `d`) — e.g. a third party's encryption key.
///
/// The key is stored as a standalone `PublicKey` (no private-key link, no `jwks` tag: the
/// KMS does not publish third-party keys). `key_ops` selects the usage mask.
async fn import_rsa_public_key(
    kms: &KMS,
    user: &UserId,
    body: &KeyCreateRequest,
) -> Result<KeyCreateResponse, CryptoApiError> {
    let (n_bn, e_bn) = rsa_public_components(body)?;
    let rsa_key = Rsa::from_public_components(n_bn, e_bn)
        .map_err(|e| CryptoApiError::BadRequest(format!("Invalid RSA key components: {e}")))?;
    let spki_der = PKey::from_rsa(rsa_key)
        .and_then(|pkey| pkey.public_key_to_der())
        .map_err(|e| CryptoApiError::InternalError(e.to_string()))?;

    let unsupported = |op: &str| {
        CryptoApiError::BadRequest(format!(
            "Unsupported key_ops value '{op}' for an RSA public key import. \
             Supported: encrypt, wrapKey, verify."
        ))
    };
    let (usage_mask, key_ops) = match body.key_ops.as_deref() {
        None => (
            CryptographicUsageMask::Encrypt | CryptographicUsageMask::Verify,
            vec!["encrypt".to_owned(), "verify".to_owned()],
        ),
        Some([]) => return Err(unsupported("")),
        Some(ops) => {
            let mut mask = CryptographicUsageMask::empty();
            // RFC 7517 §4.3: "Duplicate key operation values MUST NOT be present in the
            // array" — the echoed `key_ops` is deduplicated, order preserved.
            let mut unique_ops: Vec<String> = Vec::with_capacity(ops.len());
            for op in ops {
                if !unique_ops.contains(op) {
                    unique_ops.push(op.clone());
                }
                mask |= match op.as_str() {
                    "encrypt" => CryptographicUsageMask::Encrypt,
                    "wrapKey" => CryptographicUsageMask::WrapKey,
                    "verify" => CryptographicUsageMask::Verify,
                    other => return Err(unsupported(other)),
                };
            }
            (mask, unique_ops)
        }
    };

    let attributes = Attributes {
        cryptographic_usage_mask: Some(usage_mask),
        key_format_type: Some(KeyFormatType::PKCS8),
        ..Attributes::default()
    };
    let object = spki_public_key_object(spki_der, attributes.clone());

    let import_req = import_object_request(
        kms.vendor_id(),
        body.kid.clone(),
        object,
        Some(attributes),
        false,
        false,
        Vec::<&str>::new(),
    )
    .map_err(|e| CryptoApiError::InternalError(e.to_string()))?;

    let resp = policy_checked_import(kms, import_req, user).await?;

    Ok(KeyCreateResponse {
        kid: resp.unique_identifier.to_string(),
        kid_public: None,
        kty: "RSA".to_owned(),
        alg: body.alg.clone(),
        crv: None,
        key_ops,
        x: None,
        y: None,
        n: None,
        e: None,
        pub_key: None,
    })
}

// ─── Internal: OKP (Ed25519, X25519 non-FIPS) key import ────────────────────

async fn import_okp_key(
    kms: &KMS,
    user: &UserId,
    body: &KeyCreateRequest,
) -> Result<KeyCreateResponse, CryptoApiError> {
    let d_str = body.d.as_deref().ok_or_else(|| {
        CryptoApiError::BadRequest(
            "Field 'd' (base64url-encoded private key) is required for OKP key import.".to_owned(),
        )
    })?;

    let crv = body.crv.as_deref().unwrap_or("Ed25519");
    if crv == "X25519" && is_fips_build() {
        return Err(CryptoApiError::BadRequest(
            "X25519 OKP keys are not available in a FIPS build".to_owned(),
        ));
    }
    let alg = body.alg.as_deref();

    if crv != "Ed25519" && crv != "X25519" {
        return Err(CryptoApiError::BadRequest(format!(
            "Unsupported OKP curve '{crv}' for import. Supported: Ed25519, X25519."
        )));
    }

    let d_bytes = b64_decode("d", d_str)?;
    if d_bytes.len() != 32 {
        return Err(CryptoApiError::BadRequest(format!(
            "{crv} private key must be exactly 32 bytes, got {}.",
            d_bytes.len()
        )));
    }

    let okp_id = if crv == "X25519" {
        openssl::pkey::Id::X25519
    } else {
        openssl::pkey::Id::ED25519
    };
    // X25519 is a key-agreement-only curve: it cannot sign, so an `alg` must be
    // provided and must be an ECDH-ES* variant (never left to the Sign/Verify default).
    if crv == "X25519" && !matches!(alg, Some("ECDH-ES" | "ECDH-ES+A128KW" | "ECDH-ES+A256KW")) {
        return Err(CryptoApiError::BadRequest(
            "Field 'alg' must be one of ECDH-ES, ECDH-ES+A128KW, ECDH-ES+A256KW for X25519 OKP \
             keys."
                .to_owned(),
        ));
    }
    // Conversely, Ed25519 is a signature-only curve: it cannot perform ECDH key
    // agreement, so importing it with an ECDH-ES* `alg` would silently create a
    // KeyAgreement-usage key that the decrypt path (which only accepts stored
    // X25519 keys) can never actually use.
    if crv == "Ed25519" && matches!(alg, Some("ECDH-ES" | "ECDH-ES+A128KW" | "ECDH-ES+A256KW")) {
        return Err(CryptoApiError::BadRequest(
            "ECDH-ES algorithms require X25519 OKP keys, not Ed25519.".to_owned(),
        ));
    }
    let pkey = PKey::private_key_from_raw_bytes(&d_bytes, okp_id)
        .map_err(|e| CryptoApiError::BadRequest(format!("Invalid {crv} private key: {e}")))?;
    let pkcs8_der = pkey
        .private_key_to_der()
        .map_err(|e| CryptoApiError::InternalError(e.to_string()))?;

    // Set usage mask and key_format_type based on the intended JOSE algorithm
    let okp_usage_mask = alg.map_or(
        CryptographicUsageMask::Sign | CryptographicUsageMask::Verify,
        usage_mask_from_alg,
    );
    let okp_attributes = Attributes {
        cryptographic_usage_mask: Some(okp_usage_mask),
        key_format_type: Some(KeyFormatType::PKCS8),
        ..Attributes::default()
    };

    let object = Object::PrivateKey(PrivateKey {
        key_block: KeyBlock {
            key_format_type: KeyFormatType::PKCS8,
            key_compression_type: None,
            key_value: Some(KeyValue::Structure {
                key_material: KeyMaterial::ByteString(pkcs8_der.into()),
                attributes: Some(Box::new(okp_attributes.clone())),
            }),
            cryptographic_algorithm: None,
            cryptographic_length: None,
            key_wrapping_data: None,
        },
    });

    let import_req = import_object_request(
        kms.vendor_id(),
        body.kid.clone(),
        object,
        Some(okp_attributes),
        false,
        false,
        Vec::<&str>::new(),
    )
    .map_err(|e| CryptoApiError::InternalError(e.to_string()))?;

    let resp = policy_checked_import(kms, import_req, user).await?;

    let kid = resp.unique_identifier.to_string();

    // Derive and import the public key alongside the private key.
    // X25519 keys are key-agreement-only (never Verify).
    let pub_usage = if crv == "X25519" {
        CryptographicUsageMask::KeyAgreement
    } else {
        CryptographicUsageMask::Verify
    };
    let kid_public = import_public_key_for_private(kms, user, &pkey, &kid, pub_usage).await?;

    let key_ops = alg.map_or_else(
        || vec!["sign".to_owned(), "verify".to_owned()],
        key_ops_from_alg,
    );

    Ok(KeyCreateResponse {
        kid,
        kid_public: Some(kid_public),
        kty: "OKP".to_owned(),
        alg: alg.map(ToOwned::to_owned),
        crv: Some(crv.to_owned()),
        key_ops,
        x: None,
        y: None,
        n: None,
        e: None,
        pub_key: None,
    })
}

// ─── Shared helpers ─────────────────────────────────────────────────────────

/// Map a JOSE `crv` string to an OpenSSL NID.
pub(crate) fn nid_from_crv(crv: &str) -> Result<Nid, CryptoApiError> {
    match crv {
        "P-256" => Ok(Nid::X9_62_PRIME256V1),
        "P-384" => Ok(Nid::SECP384R1),
        "P-521" => Ok(Nid::SECP521R1),
        other => Err(CryptoApiError::BadRequest(format!(
            "Unsupported curve '{other}' for import. Supported: P-256, P-384, P-521."
        ))),
    }
}

/// Reject an `ES*` `alg` on a curve other than the one it signs on (RFC 7518 §3.4).
fn ensure_es_alg_on_curve(alg: Option<&str>, crv: &str) -> Result<(), CryptoApiError> {
    let Some(alg) = alg else {
        return Ok(());
    };
    let required = match alg {
        "ES256" => "P-256",
        "ES384" => "P-384",
        "ES512" => "P-521",
        _ => return Ok(()),
    };
    if crv != required {
        return Err(CryptoApiError::BadRequest(format!(
            "Algorithm '{alg}' requires crv '{required}', not '{crv}' (RFC 7518 §3.4)."
        )));
    }
    Ok(())
}

/// Derive `key_ops` strings from a JOSE algorithm.
fn key_ops_from_alg(alg: &str) -> Vec<String> {
    match alg {
        "RS256" | "RS384" | "RS512" | "PS256" | "PS384" | "PS512" | "ES256" | "ES384" | "ES512"
        | "EdDSA" | "HS256" | "HS384" | "HS512" => {
            vec!["sign".to_owned(), "verify".to_owned()]
        }
        // ECDH-ES* key management — the static key is used to derive bits, not to
        // encrypt/decrypt data directly (RFC 7517 §4.3 key_ops registry).
        "ECDH-ES" | "ECDH-ES+A128KW" | "ECDH-ES+A256KW" => vec!["deriveBits".to_owned()],
        // Encryption algorithms
        _ => vec!["encrypt".to_owned(), "decrypt".to_owned()],
    }
}

/// Validate that the JOSE `alg` is compatible with the declared `kty`.
///
/// Rejects mismatches like `kty=RSA` + `alg=ES256` which could lead to
/// algorithm confusion or key confusion attacks.
fn validate_alg_kty_consistency(alg: &str, kty: &str) -> Result<(), CryptoApiError> {
    // Up to 5.31 `OKP` + `MLDSA44` created an Ed25519 key (#1886).
    if alg == "MLDSA44" {
        return Err(CryptoApiError::BadRequest(
            "Algorithm 'MLDSA44' cannot create or import a key: ML-DSA-44 keys use kty 'AKP' \
             and alg 'ML-DSA-44' (RFC 9964)."
                .to_owned(),
        ));
    }
    let valid = match kty {
        "oct" => matches!(
            alg,
            "HS256" | "HS384" | "HS512" | "A128GCM" | "A192GCM" | "A256GCM" | "dir"
        ),
        "EC" => matches!(
            alg,
            "ES256" | "ES384" | "ES512" | "ECDH-ES" | "ECDH-ES+A128KW" | "ECDH-ES+A256KW"
        ),
        "RSA" => matches!(
            alg,
            "RS256" | "RS384" | "RS512" | "PS256" | "PS384" | "PS512" | "RSA-OAEP" | "RSA-OAEP-256"
        ),
        "OKP" => matches!(
            alg,
            "EdDSA" | "ECDH-ES" | "ECDH-ES+A128KW" | "ECDH-ES+A256KW"
        ),
        "AKP" => alg == "ML-DSA-44",
        _ => false, // Unknown kty will be rejected downstream
    };
    if !valid {
        return Err(CryptoApiError::BadRequest(format!(
            "Algorithm '{alg}' is not compatible with key type '{kty}'."
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{ensure_es_alg_on_curve, validate_alg_kty_consistency};

    /// #1886: `OKP` + `MLDSA44` created an Ed25519 key; ML-DSA-44 keys are `AKP` (RFC 9964).
    #[test]
    fn ml_dsa_44_keys_are_akp_only() {
        validate_alg_kty_consistency("ML-DSA-44", "AKP").unwrap();
        validate_alg_kty_consistency("EdDSA", "OKP").unwrap();
        for (alg, kty) in [
            ("MLDSA44", "OKP"),
            ("MLDSA44", "AKP"),
            ("MLDSA44", "oct"),
            ("MLDSA44", "EC"),
            ("MLDSA44", "RSA"),
            ("ML-DSA-44", "OKP"),
            ("ML-DSA-44", "EC"),
            ("ml-dsa-44", "AKP"),
            ("ML-DSA-65", "AKP"),
            ("EdDSA", "AKP"),
            ("", "AKP"),
        ] {
            assert!(
                validate_alg_kty_consistency(alg, kty).is_err(),
                "alg {alg:?} with kty {kty:?} must be rejected"
            );
        }
    }

    /// RFC 7518 §3.4: each `ES*` algorithm signs on one curve.
    #[test]
    fn es_alg_must_match_crv() {
        for (alg, crv) in [
            (Some("ES256"), "P-256"),
            (Some("ES384"), "P-384"),
            (Some("ES512"), "P-521"),
            (Some("ECDH-ES"), "P-384"),
            (None, "P-521"),
        ] {
            assert!(ensure_es_alg_on_curve(alg, crv).is_ok(), "{alg:?} on {crv}");
        }
        for (alg, crv) in [
            ("ES384", "P-256"),
            ("ES512", "P-256"),
            ("ES256", "P-384"),
            ("ES256", "P-521"),
            ("ES256", "p-256"),
        ] {
            assert!(
                ensure_es_alg_on_curve(Some(alg), crv).is_err(),
                "{alg} on {crv} must be rejected"
            );
        }
    }
}
