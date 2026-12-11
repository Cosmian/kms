#[cfg(feature = "non-fips")]
use cosmian_kms_server_database::reexport::cosmian_kms_crypto::crypto::kem::kem_keygen;
use cosmian_kms_server_database::reexport::cosmian_kms_crypto::crypto::pqc::{
    hybrid_kem::create_hybrid_kem_key_pair, ml_dsa::create_ml_dsa_key_pair,
    ml_kem::create_ml_kem_key_pair, slh_dsa::create_slh_dsa_key_pair,
};
#[cfg(feature = "non-fips")]
use cosmian_kms_server_database::reexport::cosmian_kms_crypto::reexport::cosmian_cover_crypt::api::Covercrypt;
#[cfg(feature = "non-fips")]
use cosmian_kms_server_database::reexport::cosmian_kms_crypto::crypto::elliptic_curves::operation::{
    create_secp_key_pair, create_x448_key_pair, create_x25519_key_pair
};
use cosmian_kms_server_database::reexport::{cosmian_kms_crypto::crypto::{
    elliptic_curves::operation::{
        EcKeySpec, create_approved_ecc_key_pair, create_ed25519_key_pair, create_ed448_key_pair,
        curve_bits
    }, rsa::operation::create_rsa_key_pair, KeyPair, KeyPairIdentity
}};
#[cfg(feature = "non-fips")]
use cosmian_kms_server_database::reexport::{ cosmian_kms_crypto::crypto::{
    cover_crypt::master_keys::create_master_keypair
}};
use cosmian_kms_server_database::reexport::cosmian_kms_crypto::crypto::KmsRng;
use cosmian_kms_server_database::reexport::cosmian_kms_interfaces::{AtomicOperation};
use cosmian_kms_server_database::reexport::cosmian_kmip::{
    kmip_0::kmip_types::{CryptographicUsageMask, ErrorReason},
    kmip_2_1::kmip_attributes::Attributes,
};
use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::{
    extra::tagging::SYSTEM_TAG_PUBLIC_KEY,
    kmip_objects::ObjectType,
    kmip_operations::{CreateKeyPair, CreateKeyPairResponse},
    kmip_types::{CryptographicAlgorithm, RecommendedCurve, UniqueIdentifier},
};
use cosmian_logger::{debug, info, trace};
use uuid::Uuid;
use crate::middlewares::UserId;
use crate::{
    config::ServerParams,
    core::{KMS, uid_utils::ObjectHandle, wrapping::wrap_and_cache},
    error::KmsError,
    kms_bail,
    result::KResult,
};
use super::{
    algorithm_policy::validate_ec_curve,
    attributes::policy::{
        check_attributes_rotate_name_type, check_hsm_creation_dates, reject_hsm_rotation_attributes,
    },
    key_ops::ObjectLifecycleExt,
};

pub(crate) async fn create_key_pair(
    kms: &KMS,
    request: CreateKeyPair,
    owner: &UserId,
) -> KResult<CreateKeyPairResponse> {
    debug!("CreateKeyPair request");

    KMS::reject_protection_storage_masks(
        request.common_protection_storage_masks.is_some()
            || request.private_protection_storage_masks.is_some()
            || request.public_protection_storage_masks.is_some(),
    )?;
    kms.enforce_create_permission(owner).await?;
    for attrs in [
        &request.common_attributes,
        &request.private_key_attributes,
        &request.public_key_attributes,
    ]
    .into_iter()
    .flatten()
    {
        super::attributes::policy::reject_server_vendor_attributes(attrs)?;
        check_attributes_rotate_name_type("CreateKeyPair", attrs)?;
    }

    // generate uids and create the key pair and tags
    let sk_uid = request
        .private_key_attributes
        .as_ref() // Convert Option to Option reference
        .and_then(|attrs| attrs.unique_identifier.as_ref()) // Safely access unique_identifier
        .map_or_else(
            || Uuid::new_v4().to_string(),
            std::string::ToString::to_string,
        );
    let pk_uid = sk_uid.clone() + SYSTEM_TAG_PUBLIC_KEY;

    // Extract rotate_name before `request` is consumed by `generate_key_pair`.
    // Keyset validation (SQL keys only): if rotate_name is set, it must equal the private key's UID.
    // HSM key pairs have opaque PKCS#11-prefixed UIDs — the UID-match constraint does not apply.
    let sk_rotate_name = request
        .private_key_attributes
        .as_ref()
        .or(request.common_attributes.as_ref())
        .and_then(|attrs| attrs.rotate_name.clone());
    if let Some(ref rotate_name) = sk_rotate_name
        && !ObjectHandle::from(&sk_uid).is_hsm()
        && rotate_name.value() != Some(sk_uid.as_str())
    {
        return Err(KmsError::InvalidRequest(format!(
            "CreateKeyPair: rotate_name ('{rotate_name}') must equal the private key's UID \
                 ('{sk_uid}') — set the private key ID to the keyset name at creation time"
        )));
    }
    if ObjectHandle::from(&sk_uid).is_hsm() {
        for attrs in [
            &request.common_attributes,
            &request.private_key_attributes,
            &request.public_key_attributes,
        ]
        .into_iter()
        .flatten()
        {
            reject_hsm_rotation_attributes("CreateKeyPair", attrs)?;
        }
        // An HSM key pair shares one validity period: both keys receive the same dates.
        let effective = |specific: &Option<Attributes>| {
            let pick = |date: fn(&Attributes) -> Option<time::OffsetDateTime>| {
                specific
                    .as_ref()
                    .and_then(date)
                    .or_else(|| request.common_attributes.as_ref().and_then(date))
            };
            (pick(|a| a.activation_date), pick(|a| a.deactivation_date))
        };
        let (sk_dates, pk_dates) = (
            effective(&request.private_key_attributes),
            effective(&request.public_key_attributes),
        );
        // The builders stamp each key's Activation Date from its own clock reading, so two
        // halves created in the same operation may differ by a second.
        let same_date =
            |a: Option<time::OffsetDateTime>, b: Option<time::OffsetDateTime>| match (a, b) {
                (Some(a), Some(b)) => (a - b).abs() <= time::Duration::SECOND,
                (a, b) => a.is_none() && b.is_none(),
            };
        if !same_date(sk_dates.0, pk_dates.0) || !same_date(sk_dates.1, pk_dates.1) {
            return Err(KmsError::Kmip21Error(
                ErrorReason::Feature_Not_Supported,
                "CreateKeyPair: an HSM key pair shares one validity period; private and public \
                 Activation/Deactivation Dates must be equal"
                    .to_owned(),
            ));
        }
        check_hsm_creation_dates(kms, "CreateKeyPair", &sk_uid, sk_dates.0, sk_dates.1).await?;
    }
    // Capture requested ActivationDate values BEFORE moving the request into key generation
    // Private key: prefer private_key_attributes.activation_date then fallback to common_attributes.activation_date
    let requested_sk_activation_date = request
        .private_key_attributes
        .as_ref()
        .and_then(|att| att.activation_date)
        .or_else(|| {
            request
                .common_attributes
                .as_ref()
                .and_then(|att| att.activation_date)
        });
    // Public key: prefer activation_date then fallback to common_attributes.activation_date
    let requested_pk_activation_date = request
        .public_key_attributes
        .as_ref()
        .and_then(|att| att.activation_date)
        .or_else(|| {
            request
                .common_attributes
                .as_ref()
                .and_then(|att| att.activation_date)
        });

    let KeyPair((mut private_key, mut public_key)) =
        spawn_generate_key_pair(kms, request, sk_uid.clone(), pk_uid.clone()).await?;

    trace!("sk_uid: {sk_uid}, pk_uid: {pk_uid}");
    let private_key_attributes =
        private_key.setup_with_lifecycle(ObjectType::PrivateKey, requested_sk_activation_date)?;
    let mut private_key_attributes = private_key_attributes;
    // The server SHALL create the AlwaysSensitive attribute (KMIP 2.1 §4.3):
    // True iff the private key is created Sensitive.
    private_key_attributes.initialize_always_sensitive();
    private_key_attributes.reset_usage_limits_count();
    private_key_attributes.initialize_never_extractable();
    if let Ok(object_attributes) = private_key.attributes_mut() {
        object_attributes.always_sensitive = private_key_attributes.always_sensitive;
        object_attributes.never_extractable = private_key_attributes.never_extractable;
        object_attributes
            .usage_limits
            .clone_from(&private_key_attributes.usage_limits);
    }
    // Initialise keyset metadata for gen-0 on SQL key pairs only.
    if sk_rotate_name.is_some() && !ObjectHandle::from(&sk_uid).is_hsm() {
        private_key_attributes.rotate_generation = Some(0);
        private_key_attributes.rotate_latest = Some(true);
    }
    trace!("Private key lifecycle attributes initialized");
    let private_key_tags = private_key_attributes.get_tags(kms.vendor_id());
    let cryptographic_algorithm = private_key_attributes.cryptographic_algorithm;

    Box::pin(wrap_and_cache(
        kms,
        owner,
        &UniqueIdentifier::TextString(sk_uid.clone()),
        &mut private_key,
    ))
    .await?;
    // If the private key was wrapped, record the WrappingKeyLink in stored attributes
    // so KMIP GetAttributes returns it correctly (KMIP 2.1 §4.31 Link).
    private_key.copy_wrapping_key_link_to(&mut private_key_attributes);

    let mut public_key_attributes =
        public_key.setup_with_lifecycle(ObjectType::PublicKey, requested_pk_activation_date)?;
    // Public keys are never Sensitive; AlwaysSensitive SHALL always have a value
    // (KMIP 2.1 §4.3, Table 34: applies to all objects).
    public_key_attributes.initialize_always_sensitive();
    public_key_attributes.reset_usage_limits_count();
    if let Ok(object_attributes) = public_key.attributes_mut() {
        object_attributes.always_sensitive = public_key_attributes.always_sensitive;
        object_attributes
            .usage_limits
            .clone_from(&public_key_attributes.usage_limits);
    }
    trace!("Public key lifecycle attributes initialized");
    let public_key_tags = public_key_attributes.get_tags(kms.vendor_id());
    Box::pin(wrap_and_cache(
        kms,
        owner,
        &UniqueIdentifier::TextString(pk_uid.clone()),
        &mut public_key,
    ))
    .await?;
    // If the public key was wrapped, record the WrappingKeyLink in stored attributes.
    public_key.copy_wrapping_key_link_to(&mut public_key_attributes);

    let operations = vec![
        AtomicOperation::Create((
            sk_uid.clone(),
            owner.to_owned(),
            private_key,
            private_key_attributes,
            private_key_tags,
        )),
        AtomicOperation::Create((
            pk_uid.clone(),
            owner.to_owned(),
            public_key,
            public_key_attributes,
            public_key_tags,
        )),
    ];
    kms.constraints.check_new_objects(&operations)?;
    let ids = kms.database.atomic(owner, &operations).await?;

    let sk_uid = ids
        .first()
        .ok_or_else(|| KmsError::ServerError("Private key id not available".to_owned()))?;
    let pk_uid = ids
        .get(1)
        .ok_or_else(|| KmsError::ServerError("Public key id not available".to_owned()))?;

    info!(
        uid = sk_uid,
        user = owner.as_str(),
        "Created Key Pair with cryptographic algorithm {:?}",
        cryptographic_algorithm
    );

    Ok(CreateKeyPairResponse {
        private_key_unique_identifier: UniqueIdentifier::TextString(sk_uid.to_owned()),
        public_key_unique_identifier: UniqueIdentifier::TextString(pk_uid.to_owned()),
    })
}

/// Resolve an attribute that must hold the same value on the private and the public key.
///
/// KMIP 2.1 §6.1.9: Private/Public Key Attributes take precedence over Common Attributes,
/// and Table 191 requires the same value on both keys; a mismatch is `Invalid_Attribute`.
fn resolve_shared_attribute<T: Clone + PartialEq>(
    name: &str,
    field: impl Fn(&Attributes) -> Option<&T>,
    common: &Attributes,
    private: Option<&Attributes>,
    public: Option<&Attributes>,
) -> KResult<Option<T>> {
    let common = field(common);
    let private = private.and_then(&field).or(common);
    let public = public.and_then(&field).or(common);
    match (private, public) {
        (Some(sk), Some(pk)) if sk != pk => Err(KmsError::Kmip21Error(
            ErrorReason::Invalid_Attribute,
            format!(
                "CreateKeyPair: {name} must have the same value for the private and public keys"
            ),
        )),
        (Some(value), _) | (_, Some(value)) => Ok(Some(value.clone())),
        (None, None) => Ok(None),
    }
}

/// In non-FIPS builds, curve-less `ECDH` without a larger NIST length keeps `CURVE25519`
/// so existing `CreateKeyPair(ECDH)` -> `DeriveKey` flows keep working (`DeriveKey` only
/// supports X25519).
#[cfg(feature = "non-fips")]
const fn default_non_fips_ecdh_curve(length: Option<i32>) -> Option<RecommendedCurve> {
    match length {
        None | Some(253 | 255 | 256) => Some(RecommendedCurve::CURVE25519),
        _ => None,
    }
}

/// FIPS builds never default `ECDH` to `CURVE25519`.
#[cfg(not(feature = "non-fips"))]
const fn default_non_fips_ecdh_curve(_length: Option<i32>) -> Option<RecommendedCurve> {
    None
}

/// Curve of an `EC`, `ECDH` or `ECDSA` key pair (#1685). An explicit Recommended Curve must
/// agree with the Cryptographic Length; without one, the NIST curve of that length is used
/// (P-384 when the length is missing too), except non-FIPS `ECDH` without signing usage and
/// without a larger NIST length, which keeps `CURVE25519` for `DeriveKey` compatibility.
fn resolve_ec_curve(
    algorithm: CryptographicAlgorithm,
    curve: Option<RecommendedCurve>,
    length: Option<i32>,
    for_signing: bool,
) -> KResult<RecommendedCurve> {
    match (curve, length) {
        (Some(curve), Some(bits))
            if u32::try_from(bits) != Ok(curve_bits(curve))
                // OpenSSL reports 253 bits for X25519 (255 is the field size some clients send)
                // and 225 bits for SECP224K1 on PKCS#8 import.
                && !(curve == RecommendedCurve::CURVE25519 && matches!(bits, 253 | 255))
                && !(curve == RecommendedCurve::SECP224K1 && bits == 225) =>
        {
            Err(KmsError::Kmip21Error(
                ErrorReason::Invalid_Attribute_Value,
                format!("CreateKeyPair: Cryptographic Length {bits} does not match curve {curve}"),
            ))
        }
        (Some(curve), _) => Ok(curve),
        (None, length)
            if algorithm == CryptographicAlgorithm::ECDH
                && !for_signing
                && let Some(curve) = default_non_fips_ecdh_curve(length) =>
        {
            Ok(curve)
        }
        (None, None | Some(384)) => Ok(RecommendedCurve::P384),
        (None, Some(224)) => Ok(RecommendedCurve::P224),
        (None, Some(256)) => Ok(RecommendedCurve::P256),
        (None, Some(521)) => Ok(RecommendedCurve::P521),
        (None, Some(bits)) => Err(KmsError::Kmip21Error(
            ErrorReason::Invalid_Attribute_Value,
            format!(
                "CreateKeyPair: no NIST curve has a Cryptographic Length of {bits}; set the \
                 Recommended Curve"
            ),
        )),
    }
}

/// Generate a key pair and the corresponding system tags.
/// Generate FIPS-140-3 compliant Key Pair for key agreement and digital signature.
///
/// Sources:
/// - NIST.SP.800-56Ar3 - Appendix D.
/// - NIST.SP.800-186 - Section 3.1.2 table 2.
///
/// The tags will contain the user tags and the following:
///  - "_sk" for the private key
///  - "_pk" for the public key
///  - the KMIP cryptographic algorithm in lower case prepended with "_"
///
/// Only Covercrypt master keys can be created using this function
fn generate_key_pair(
    params: &ServerParams,
    vendor_id: &str,
    request: CreateKeyPair,
    private_key_uid: &str,
    public_key_uid: &str,
    rng: &KmsRng,
) -> KResult<KeyPair> {
    trace!("Internal create key pair");

    let mut common_attributes = request.common_attributes.unwrap_or_default();
    let private_attributes = request.private_key_attributes.as_ref();
    let public_attributes = request.public_key_attributes.as_ref();

    // Private/Public Key Attributes take precedence over Common Attributes and these four
    // attributes must be identical on both keys (KMIP 2.1 §6.1.9, Table 191). Fold the
    // resolved values into the common attributes, which drive key generation below.
    let algorithm = resolve_shared_attribute(
        "Cryptographic Algorithm",
        |a| a.cryptographic_algorithm.as_ref(),
        &common_attributes,
        private_attributes,
        public_attributes,
    )?;
    let resolved_length = resolve_shared_attribute(
        "Cryptographic Length",
        |a| a.cryptographic_length.as_ref(),
        &common_attributes,
        private_attributes,
        public_attributes,
    )?;
    let resolved_curve_parameters = resolve_shared_attribute(
        "Cryptographic Domain Parameters",
        |a| a.cryptographic_domain_parameters.as_ref(),
        &common_attributes,
        private_attributes,
        public_attributes,
    )?;
    resolve_shared_attribute(
        "Cryptographic Parameters",
        |a| a.cryptographic_parameters.as_ref(),
        &common_attributes,
        private_attributes,
        public_attributes,
    )?;
    common_attributes.cryptographic_algorithm = algorithm;
    common_attributes.cryptographic_length = resolved_length;
    common_attributes.cryptographic_domain_parameters = resolved_curve_parameters;

    // Check that the cryptographic algorithm is specified.
    let Some(cryptographic_algorithm) = algorithm else {
        kms_bail!(KmsError::InvalidRequest(
            "the cryptographic algorithm must be specified for key pair creation".to_owned()
        ))
    };
    trace!("cryptographic_algorithm: {cryptographic_algorithm}");

    // Generate the key pair based on the cryptographic algorithm.
    let key_pair = match cryptographic_algorithm {
        // EC, ECDSA and ECDH possess the same FIPS restrictions for curves.
        CryptographicAlgorithm::EC
        | CryptographicAlgorithm::ECDH
        | CryptographicAlgorithm::ECDSA => {
            let requested_curve = common_attributes
                .cryptographic_domain_parameters
                .and_then(|d| d.recommended_curve);
            let for_signing = [
                common_attributes.cryptographic_usage_mask,
                private_attributes.and_then(|a| a.cryptographic_usage_mask),
                public_attributes.and_then(|a| a.cryptographic_usage_mask),
            ]
            .into_iter()
            .flatten()
            .any(|mask| {
                mask.intersects(CryptographicUsageMask::Sign | CryptographicUsageMask::Verify)
            });
            let curve = resolve_ec_curve(
                cryptographic_algorithm,
                requested_curve,
                common_attributes.cryptographic_length,
                for_signing,
            )?;
            validate_ec_curve(params, curve)?;
            trace!("curve: {curve}");
            match curve {
                #[cfg(feature = "non-fips")]
                // Generate a P-192 Key Pair. Not FIPS-140-3 compliant. **This curve is for
                // legacy-use only** as it provides less than 112 bits of security.
                //
                // Sources:
                // - NIST.SP.800-186 - Section 3.2.1.1
                RecommendedCurve::P192 => create_approved_ecc_key_pair(
                    KeyPairIdentity {
                        vendor_id,
                        private_key_uid,
                        public_key_uid,
                        common_attributes,
                        private_key_attributes: request.private_key_attributes,
                        public_key_attributes: request.public_key_attributes,
                    },
                    EcKeySpec {
                        curve,
                        cryptographic_algorithm,
                    },
                ),
                RecommendedCurve::P224
                | RecommendedCurve::P256
                | RecommendedCurve::P384
                | RecommendedCurve::P521 => create_approved_ecc_key_pair(
                    KeyPairIdentity {
                        vendor_id,
                        private_key_uid,
                        public_key_uid,
                        common_attributes,
                        private_key_attributes: request.private_key_attributes,
                        public_key_attributes: request.public_key_attributes,
                    },
                    EcKeySpec {
                        curve,
                        cryptographic_algorithm,
                    },
                ),
                #[cfg(feature = "non-fips")]
                RecommendedCurve::SECP224K1
                | RecommendedCurve::SECP256K1
                | RecommendedCurve::SECP192K1 => create_secp_key_pair(
                    KeyPairIdentity {
                        vendor_id,
                        private_key_uid,
                        public_key_uid,
                        common_attributes,
                        private_key_attributes: request.private_key_attributes,
                        public_key_attributes: request.public_key_attributes,
                    },
                    EcKeySpec {
                        curve,
                        cryptographic_algorithm,
                    },
                ),
                #[cfg(feature = "non-fips")]
                RecommendedCurve::CURVE25519 => create_x25519_key_pair(
                    vendor_id,
                    private_key_uid,
                    public_key_uid,
                    &cryptographic_algorithm,
                    common_attributes,
                    request.private_key_attributes,
                    request.public_key_attributes,
                ),
                #[cfg(feature = "non-fips")]
                RecommendedCurve::CURVE448 => create_x448_key_pair(
                    vendor_id,
                    private_key_uid,
                    public_key_uid,
                    &cryptographic_algorithm,
                    common_attributes,
                    request.private_key_attributes,
                    request.public_key_attributes,
                ),
                RecommendedCurve::CURVEED25519 | RecommendedCurve::CURVEED448 => {
                    // Edwards curves are for EdDSA only (NIST SP 800-186 §3.1.2 table 2).
                    kms_bail!(KmsError::NotSupported(
                        "Edwards curve can't be created for EC or ECDSA".to_owned()
                    ))
                }

                other => kms_bail!(KmsError::NotSupported(format!(
                    "Generation of Key Pair for curve: {other:?}, is not supported"
                ))),
            }
        }
        CryptographicAlgorithm::RSA => {
            let requested_length = common_attributes
                .cryptographic_length
                .ok_or_else(|| KmsError::InvalidRequest("RSA key size: error".to_owned()))?;
            let key_size_in_bits = u32::try_from(requested_length)
                .ok()
                .filter(|bits| *bits > 0)
                .ok_or_else(|| {
                    KmsError::Kmip21Error(
                        ErrorReason::Invalid_Attribute_Value,
                        format!(
                            "CreateKeyPair: invalid RSA Cryptographic Length {requested_length}"
                        ),
                    )
                })?;
            debug!("RSA key pair generation: size in bits: {key_size_in_bits}");

            create_rsa_key_pair(
                vendor_id,
                private_key_uid,
                public_key_uid,
                common_attributes,
                request.private_key_attributes,
                request.public_key_attributes,
            )
        }
        CryptographicAlgorithm::Ed25519 => create_ed25519_key_pair(
            vendor_id,
            private_key_uid,
            public_key_uid,
            common_attributes,
            request.private_key_attributes,
            request.public_key_attributes,
        ),
        CryptographicAlgorithm::Ed448 => create_ed448_key_pair(
            vendor_id,
            private_key_uid,
            public_key_uid,
            common_attributes,
            request.private_key_attributes,
            request.public_key_attributes,
        ),
        CryptographicAlgorithm::MLKEM_512
        | CryptographicAlgorithm::MLKEM_768
        | CryptographicAlgorithm::MLKEM_1024 => create_ml_kem_key_pair(
            cryptographic_algorithm,
            KeyPairIdentity {
                vendor_id,
                private_key_uid,
                public_key_uid,
                common_attributes,
                private_key_attributes: request.private_key_attributes,
                public_key_attributes: request.public_key_attributes,
            },
            Some(rng),
        ),
        CryptographicAlgorithm::MLDSA_44
        | CryptographicAlgorithm::MLDSA_65
        | CryptographicAlgorithm::MLDSA_87 => create_ml_dsa_key_pair(
            cryptographic_algorithm,
            KeyPairIdentity {
                vendor_id,
                private_key_uid,
                public_key_uid,
                common_attributes,
                private_key_attributes: request.private_key_attributes,
                public_key_attributes: request.public_key_attributes,
            },
            Some(rng),
        ),
        CryptographicAlgorithm::X25519MLKEM768 | CryptographicAlgorithm::X448MLKEM1024 => {
            create_hybrid_kem_key_pair(
                cryptographic_algorithm,
                KeyPairIdentity {
                    vendor_id,
                    private_key_uid,
                    public_key_uid,
                    common_attributes,
                    private_key_attributes: request.private_key_attributes,
                    public_key_attributes: request.public_key_attributes,
                },
                Some(rng),
            )
        }
        CryptographicAlgorithm::SLHDSA_SHA2_128s
        | CryptographicAlgorithm::SLHDSA_SHA2_128f
        | CryptographicAlgorithm::SLHDSA_SHA2_192s
        | CryptographicAlgorithm::SLHDSA_SHA2_192f
        | CryptographicAlgorithm::SLHDSA_SHA2_256s
        | CryptographicAlgorithm::SLHDSA_SHA2_256f
        | CryptographicAlgorithm::SLHDSA_SHAKE_128s
        | CryptographicAlgorithm::SLHDSA_SHAKE_128f
        | CryptographicAlgorithm::SLHDSA_SHAKE_192s
        | CryptographicAlgorithm::SLHDSA_SHAKE_192f
        | CryptographicAlgorithm::SLHDSA_SHAKE_256s
        | CryptographicAlgorithm::SLHDSA_SHAKE_256f => create_slh_dsa_key_pair(
            cryptographic_algorithm,
            KeyPairIdentity {
                vendor_id,
                private_key_uid,
                public_key_uid,
                common_attributes,
                private_key_attributes: request.private_key_attributes,
                public_key_attributes: request.public_key_attributes,
            },
            Some(rng),
        ),
        #[cfg(feature = "non-fips")]
        CryptographicAlgorithm::ConfigurableKEM => kem_keygen(
            vendor_id,
            private_key_uid.to_owned(),
            request.private_key_attributes,
            public_key_uid.to_owned(),
            request.public_key_attributes,
            &common_attributes,
        ),
        #[cfg(feature = "non-fips")]
        CryptographicAlgorithm::CoverCrypt => {
            let sensitive = request
                .private_key_attributes
                .as_ref()
                .or(Some(&common_attributes))
                .and_then(|att| att.sensitive)
                .unwrap_or_default();

            create_master_keypair(
                KeyPairIdentity {
                    vendor_id,
                    private_key_uid,
                    public_key_uid,
                    common_attributes,
                    private_key_attributes: request.private_key_attributes,
                    public_key_attributes: request.public_key_attributes,
                },
                &Covercrypt::default(),
                sensitive,
            )
        }
        other => {
            kms_bail!(KmsError::NotSupported(format!(
                "The creation of a keypair for algorithm: {other:?} is not supported"
            )))
        }
    }?;
    Ok(key_pair)
}

/// Runs [`generate_key_pair`] on the blocking pool: RSA prime search (up to
/// `MAX_RSA_MODULUS_LENGTH` bits) would otherwise stall the HTTP worker for seconds.
pub(super) async fn spawn_generate_key_pair(
    kms: &KMS,
    request: CreateKeyPair,
    private_key_uid: String,
    public_key_uid: String,
) -> KResult<KeyPair> {
    let vendor_id = kms.vendor_id().to_owned();
    let rng = kms.rng.clone();
    let params = kms.params.clone();
    tokio::task::spawn_blocking(move || {
        generate_key_pair(
            &params,
            &vendor_id,
            request,
            &private_key_uid,
            &public_key_uid,
            &rng,
        )
    })
    .await
    .map_err(|e| KmsError::Default(format!("key pair generation task failed: {e}")))?
}

#[cfg(test)]
mod tests {
    use cosmian_kms_server_database::reexport::cosmian_kmip::{
        kmip_0::kmip_types::ErrorReason,
        kmip_2_1::{
            extra::tagging::{EMPTY_TAGS, VENDOR_ID_COSMIAN},
            kmip_attributes::Attributes,
            kmip_operations::{CreateKeyPair, GetAttributes},
            kmip_types::{
                CryptographicAlgorithm, CryptographicDomainParameters, RecommendedCurve,
                UniqueIdentifier, UsageLimits, UsageLimitsUnit,
            },
            requests::{EcKeyUsage, create_ec_key_pair_request, create_rsa_key_pair_request},
        },
    };

    use super::{resolve_ec_curve, resolve_shared_attribute, spawn_generate_key_pair};
    use crate::{
        error::KmsError,
        middlewares::UserId,
        result::KResult,
        tests::test_utils::{https_clap_config, test_kms, test_kms_with_config},
    };

    fn curve(recommended_curve: RecommendedCurve) -> Attributes {
        Attributes {
            cryptographic_domain_parameters: Some(CryptographicDomainParameters {
                qlength: None,
                recommended_curve: Some(recommended_curve),
            }),
            ..Attributes::default()
        }
    }

    #[test]
    fn per_key_attribute_is_resolved_and_mismatch_rejected() {
        fn field(a: &Attributes) -> Option<&CryptographicDomainParameters> {
            a.cryptographic_domain_parameters.as_ref()
        }
        let common = Attributes::default();

        // The curve is only given on the private key: it is the effective value.
        let resolved = resolve_shared_attribute(
            "domain",
            field,
            &common,
            Some(&curve(RecommendedCurve::P256)),
            None,
        )
        .ok()
        .flatten();
        assert_eq!(
            resolved.and_then(|p| p.recommended_curve),
            Some(RecommendedCurve::P256)
        );

        // Private and public key disagree: Invalid_Attribute.
        let err = resolve_shared_attribute(
            "domain",
            field,
            &common,
            Some(&curve(RecommendedCurve::P256)),
            Some(&curve(RecommendedCurve::P384)),
        )
        .err();
        assert!(matches!(
            err,
            Some(KmsError::Kmip21Error(ErrorReason::Invalid_Attribute, _))
        ));

        // A per-key value overrides the common one, and the other key inherits the common
        // value: they differ, so this is rejected too.
        let err = resolve_shared_attribute(
            "algorithm",
            |a: &Attributes| a.cryptographic_algorithm.as_ref(),
            &Attributes {
                cryptographic_algorithm: Some(CryptographicAlgorithm::RSA),
                ..Attributes::default()
            },
            Some(&Attributes {
                cryptographic_algorithm: Some(CryptographicAlgorithm::ECDSA),
                ..Attributes::default()
            }),
            None,
        )
        .err();
        assert!(matches!(
            err,
            Some(KmsError::Kmip21Error(ErrorReason::Invalid_Attribute, _))
        ));
    }

    /// The server owns the Usage Limits Count: a client Count is ignored on both keys, and
    /// `GetAttributes` (which prefers the key-block copy) reports the Total.
    #[tokio::test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "tests: a panic is the failure signal"
    )]
    async fn key_pair_usage_limits_count_is_reset_to_total() -> KResult<()> {
        let kms = test_kms().await?;
        let user = UserId::from("user");
        let mut request = create_ec_key_pair_request(
            VENDOR_ID_COSMIAN,
            None,
            EMPTY_TAGS,
            RecommendedCurve::P256,
            EcKeyUsage::SignAndKeyAgreement,
            false,
            None,
        )?;
        request
            .common_attributes
            .get_or_insert_with(Attributes::default)
            .usage_limits = Some(UsageLimits {
            usage_limits_unit: UsageLimitsUnit::Object,
            usage_limits_count: Some(999),
            usage_limits_total: 4,
        });
        let pair = kms.create_key_pair(request, &user).await?;
        for uid in [
            pair.private_key_unique_identifier,
            pair.public_key_unique_identifier,
        ] {
            let reported = kms
                .get_attributes(
                    GetAttributes {
                        unique_identifier: Some(UniqueIdentifier::TextString(uid.to_string())),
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
                Some(Some(4)),
                "{uid}"
            );
        }
        Ok(())
    }

    /// RSA key generation runs on the blocking pool: the async runtime keeps scheduling other
    /// tasks while a large modulus is generated (see `runtime_turns_during`).
    #[tokio::test]
    async fn test_create_key_pair_runs_off_the_async_worker() -> KResult<()> {
        use crate::tests::test_utils::{
            MIN_RUNTIME_TURNS_DURING_OFFLOADED_WORK, runtime_turns_during,
        };

        let kms = test_kms().await?;
        let request =
            create_rsa_key_pair_request(VENDOR_ID_COSMIAN, None, EMPTY_TAGS, 8192, false, None)?;

        let (res, turns) = runtime_turns_during(spawn_generate_key_pair(
            &kms,
            request,
            "keygen_off_worker_sk".to_owned(),
            "keygen_off_worker_pk".to_owned(),
        ))
        .await;
        res?;
        if turns < MIN_RUNTIME_TURNS_DURING_OFFLOADED_WORK {
            return Err(KmsError::Default(format!(
                "RSA key generation blocked the runtime: the probe got only {turns} turns"
            )));
        }
        Ok(())
    }

    #[cfg(feature = "non-fips")]
    const fn expected_ecdh_default_curve() -> RecommendedCurve {
        RecommendedCurve::CURVE25519
    }

    #[cfg(not(feature = "non-fips"))]
    const fn expected_ecdh_default_curve() -> RecommendedCurve {
        RecommendedCurve::P384
    }

    #[cfg(feature = "non-fips")]
    const fn expected_ecdh_256_curve() -> RecommendedCurve {
        RecommendedCurve::CURVE25519
    }

    #[cfg(not(feature = "non-fips"))]
    const fn expected_ecdh_256_curve() -> RecommendedCurve {
        RecommendedCurve::P256
    }

    /// #1685: curve resolution for EC/ECDSA and ECDH in FIPS and non-FIPS builds.
    #[test]
    fn resolve_ec_curve_infers_nist_curves_and_rejects_conflicts() {
        use CryptographicAlgorithm::{EC, ECDH};
        use RecommendedCurve::{CURVE25519, P224, P256, P384, P521, SECP224K1};
        for (alg, curve, length, for_signing, expected) in [
            (EC, None, None, false, Some(P384)),
            (EC, None, Some(224), false, Some(P224)),
            (EC, None, Some(256), true, Some(P256)),
            (EC, None, Some(384), false, Some(P384)),
            (EC, None, Some(521), false, Some(P521)),
            (EC, None, Some(192), false, None),
            (EC, None, Some(253), false, None),
            (ECDH, None, None, false, Some(expected_ecdh_default_curve())),
            (
                ECDH,
                None,
                Some(256),
                false,
                Some(expected_ecdh_256_curve()),
            ),
            (ECDH, None, Some(256), true, Some(P256)),
            (ECDH, None, Some(384), false, Some(P384)),
            (EC, Some(P256), None, false, Some(P256)),
            (EC, Some(P256), Some(256), false, Some(P256)),
            (EC, Some(P256), Some(521), false, None),
            (ECDH, Some(CURVE25519), Some(253), false, Some(CURVE25519)),
            (ECDH, Some(CURVE25519), Some(256), false, Some(CURVE25519)),
            (EC, Some(SECP224K1), Some(224), false, Some(SECP224K1)),
            (EC, Some(SECP224K1), Some(225), false, Some(SECP224K1)),
        ] {
            let resolved = resolve_ec_curve(alg, curve, length, for_signing);
            match expected {
                Some(expected) => {
                    assert_eq!(
                        resolved.ok(),
                        Some(expected),
                        "{alg:?} {curve:?} {length:?}"
                    );
                }
                None => assert!(
                    matches!(
                        resolved,
                        Err(KmsError::Kmip21Error(
                            ErrorReason::Invalid_Attribute_Value,
                            _
                        ))
                    ),
                    "{alg:?} {curve:?} {length:?}"
                ),
            }
        }
    }

    /// An EC `CreateKeyPair` request for `usage` with no Recommended Curve.
    fn ec_request_without_curve(usage: EcKeyUsage, length: Option<i32>) -> KResult<CreateKeyPair> {
        let mut request = create_ec_key_pair_request(
            VENDOR_ID_COSMIAN,
            None,
            EMPTY_TAGS,
            RecommendedCurve::P521,
            usage,
            false,
            None,
        )?;
        for attributes in [
            request.common_attributes.as_mut(),
            request.private_key_attributes.as_mut(),
            request.public_key_attributes.as_mut(),
        ]
        .into_iter()
        .flatten()
        {
            attributes.cryptographic_domain_parameters = None;
            attributes.cryptographic_length = length;
        }
        Ok(request)
    }

    /// #1685: without a curve, signing keys infer NIST curves (P-256 for 256 bits, P-384 when
    /// length is absent), while non-FIPS ECDH keeps X25519 for `DeriveKey` compatibility.
    #[tokio::test]
    async fn create_key_pair_without_curve_uses_nist_curves() -> KResult<()> {
        let kms = test_kms().await?;
        let owner = UserId::from("ec_no_curve_owner");
        for (usage, length, expected) in [
            (
                EcKeyUsage::KeyAgreement,
                Some(256),
                expected_ecdh_256_curve(),
            ),
            (EcKeyUsage::Sign, Some(256), RecommendedCurve::P256),
            (EcKeyUsage::Sign, None, RecommendedCurve::P384),
        ] {
            let request = ec_request_without_curve(usage, length)?;
            let uid = kms
                .create_key_pair(request, &owner)
                .await?
                .private_key_unique_identifier;
            let curve = kms
                .get_attributes(GetAttributes::from(uid.to_string()), &owner)
                .await?
                .attributes
                .cryptographic_domain_parameters
                .and_then(|d| d.recommended_curve);
            if curve != Some(expected) {
                return Err(KmsError::Default(format!(
                    "{usage:?}: expected {expected}, got {curve:?}"
                )));
            }
        }
        Ok(())
    }

    /// #1685: a curve inferred from the length is checked against the KMIP curve policy.
    #[tokio::test]
    async fn create_key_pair_inferred_curve_is_policy_checked() -> KResult<()> {
        let mut conf = https_clap_config();
        conf.kmip_policy.policy_id = Some("DEFAULT".to_owned());
        let kms = test_kms_with_config(conf).await?;
        let request = ec_request_without_curve(EcKeyUsage::Sign, Some(224))?;
        match kms
            .create_key_pair(request, &UserId::from("ec_policy_owner"))
            .await
        {
            Err(KmsError::Kmip21Error(ErrorReason::Constraint_Violation, _)) => Ok(()),
            other => Err(KmsError::Default(format!(
                "P-224 must be denied by the DEFAULT policy, got {other:?}"
            ))),
        }
    }
}
