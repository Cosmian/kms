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
        EcKeySpec, create_approved_ecc_key_pair, create_ed25519_key_pair, create_ed448_key_pair
    }, rsa::operation::{MAX_RSA_MODULUS_LENGTH, create_rsa_key_pair}, KeyPair, KeyPairIdentity
}};
#[cfg(feature = "non-fips")]
use cosmian_kms_server_database::reexport::{ cosmian_kms_crypto::crypto::{
    cover_crypt::master_keys::create_master_keypair,
    ffc::{create_dh_key_pair, create_dsa_key_pair},
}};
#[cfg(feature = "non-fips")]
use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::kmip_types::CryptographicDomainParameters;
use cosmian_kms_server_database::reexport::cosmian_kms_crypto::crypto::KmsRng;
use cosmian_kms_server_database::reexport::cosmian_kms_interfaces::{AtomicOperation};
use cosmian_kms_server_database::reexport::cosmian_kmip::{
    kmip_0::kmip_types::ErrorReason,
    kmip_2_1::kmip_attributes::Attributes,
};
use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::{
    extra::tagging::SYSTEM_TAG_PUBLIC_KEY,
    kmip_objects::ObjectType,
    kmip_operations::{CreateKeyPair, CreateKeyPairResponse},
    kmip_types::{CryptographicAlgorithm, RecommendedCurve, UniqueIdentifier},
};
use cosmian_logger::{debug, trace};
use uuid::Uuid;
use crate::middlewares::UserId;
use crate::{
    config::ServerParams,
    core::{
        KMS,
        opa::request_domain,
        uid_utils::ObjectHandle,
        wrapping::{require_sensitive_bootstrap_kek, wrap_and_cache},
    },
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
    work_budget::{rsa_keygen_cost, run_cpu_heavy},
};

pub(crate) async fn create_key_pair(
    kms: &KMS,
    request: CreateKeyPair,
    owner: &UserId,
) -> KResult<CreateKeyPairResponse> {
    Box::pin(create_key_pair_with_system_tags(kms, request, owner, &[])).await
}

/// Internal `CreateKeyPair` entry point that atomically attaches server-owned system tags to
/// both generated keys in the same database transaction while still validating client tags.
pub(crate) async fn create_key_pair_with_system_tags(
    kms: &KMS,
    mut request: CreateKeyPair,
    owner: &UserId,
    system_tags: &[&str],
) -> KResult<CreateKeyPairResponse> {
    debug!("CreateKeyPair request");
    // Only an Archive sets the Archive Date (KMIP 2.1 §4.5): a new object is not archived.
    for attrs in [
        &mut request.common_attributes,
        &mut request.private_key_attributes,
        &mut request.public_key_attributes,
    ]
    .into_iter()
    .flatten()
    {
        attrs.archive_date = None;
    }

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
        super::attributes::policy::check_generation_attributes(kms.vendor_id(), attrs)?;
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
    let private_attributes = request.private_key_attributes.as_ref();
    let sensitive = private_attributes
        .and_then(|attributes| attributes.sensitive)
        .or_else(|| {
            request
                .common_attributes
                .as_ref()
                .and_then(|attributes| attributes.sensitive)
        });
    require_sensitive_bootstrap_kek(
        kms,
        ObjectType::PrivateKey,
        private_attributes.and_then(|attributes| attributes.unique_identifier.as_ref()),
        sensitive,
    )?;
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
    let mut private_key_tags = private_key_attributes.get_tags(kms.vendor_id());
    if !system_tags.is_empty() {
        private_key_tags.extend(system_tags.iter().map(|t| (*t).to_owned()));
        private_key_attributes.set_tags(kms.vendor_id(), &private_key_tags)?;
        if let Ok(object_attributes) = private_key.attributes_mut() {
            object_attributes.set_tags(kms.vendor_id(), &private_key_tags)?;
        }
    }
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
    let mut public_key_tags = public_key_attributes.get_tags(kms.vendor_id());
    if !system_tags.is_empty() {
        public_key_tags.extend(system_tags.iter().map(|t| (*t).to_owned()));
        public_key_attributes.set_tags(kms.vendor_id(), &public_key_tags)?;
        if let Ok(object_attributes) = public_key.attributes_mut() {
            object_attributes.set_tags(kms.vendor_id(), &public_key_tags)?;
        }
    }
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
            request_domain(),
        )),
        AtomicOperation::Create((
            pk_uid.clone(),
            owner.to_owned(),
            public_key,
            public_key_attributes,
            public_key_tags,
            request_domain(),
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

    debug!(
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

/// Curve of an `EC`, `ECDH` or `ECDSA` key pair (#1685): the requested Recommended Curve, else
/// the NIST curve of the Cryptographic Length, else the default `P384`.
const fn resolve_ec_curve(
    curve: Option<RecommendedCurve>,
    length: Option<i32>,
) -> RecommendedCurve {
    match (curve, length) {
        (Some(curve), _) => curve,
        (None, Some(224)) => RecommendedCurve::P224,
        (None, Some(256)) => RecommendedCurve::P256,
        (None, Some(521)) => RecommendedCurve::P521,
        (None, _) => RecommendedCurve::P384,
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
            let curve = resolve_ec_curve(
                common_attributes
                    .cryptographic_domain_parameters
                    .and_then(|d| d.recommended_curve),
                common_attributes.cryptographic_length,
            );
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
                // SEC 2 Koblitz curves and the Brainpool r1 curves of BSI TR-02102-1 (RFC 5639).
                #[cfg(feature = "non-fips")]
                RecommendedCurve::SECP224K1
                | RecommendedCurve::SECP256K1
                | RecommendedCurve::SECP192K1
                | RecommendedCurve::BRAINPOOLP256R1
                | RecommendedCurve::BRAINPOOLP384R1
                | RecommendedCurve::BRAINPOOLP512R1 => create_secp_key_pair(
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
        CryptographicAlgorithm::DSA => {
            common_attributes.cryptographic_length = Some(resolve_ffc_length(
                cryptographic_algorithm,
                common_attributes.cryptographic_length,
                common_attributes.cryptographic_domain_parameters.as_ref(),
            )?);
            create_dsa_key_pair(KeyPairIdentity {
                vendor_id,
                private_key_uid,
                public_key_uid,
                common_attributes,
                private_key_attributes: request.private_key_attributes,
                public_key_attributes: request.public_key_attributes,
            })
        }
        #[cfg(feature = "non-fips")]
        CryptographicAlgorithm::DH => {
            common_attributes.cryptographic_length = Some(resolve_ffc_length(
                cryptographic_algorithm,
                common_attributes.cryptographic_length,
                common_attributes.cryptographic_domain_parameters.as_ref(),
            )?);
            create_dh_key_pair(KeyPairIdentity {
                vendor_id,
                private_key_uid,
                public_key_uid,
                common_attributes,
                private_key_attributes: request.private_key_attributes,
                public_key_attributes: request.public_key_attributes,
            })
        }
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
        CryptographicAlgorithm::HSS_LMS => {
            return create_hsm_hss_lms_key_pair(KeyPairIdentity {
                vendor_id,
                private_key_uid,
                public_key_uid,
                common_attributes,
                private_key_attributes: request.private_key_attributes,
                public_key_attributes: request.public_key_attributes,
            });
        }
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

/// The placeholder objects of an HSS/LMS key pair, generated by the HSM store in the HSM
/// (`CKM_HSS_KEY_PAIR_GEN`): a stateful private key must never exist in software, where a
/// replicated or restored database could reuse its one-time keys.
#[cfg(feature = "non-fips")]
fn create_hsm_hss_lms_key_pair(mut identity: KeyPairIdentity<'_>) -> KResult<KeyPair> {
    use cosmian_kms_server_database::reexport::{
        cosmian_kmip::{
            kmip_0::kmip_types::CryptographicUsageMask, kmip_2_1::extra::hss::HssParameters,
        },
        cosmian_kms_crypto::crypto::pqc::hss_lms::create_hsm_hss_lms_key_pair as placeholders,
    };

    if !ObjectHandle::from(identity.private_key_uid).is_hsm() {
        return Err(KmsError::Kmip21Error(
            ErrorReason::Feature_Not_Supported,
            "software HSS/LMS keys are not supported; create the key on an HSM \
             (private key id hsm::<slot>::<id>)"
                .to_owned(),
        ));
    }
    let invalid = |message: &str| {
        Err(KmsError::Kmip21Error(
            ErrorReason::Invalid_Attribute,
            format!("CreateKeyPair HSS/LMS: {message}"),
        ))
    };
    let vendor_id = identity.vendor_id;
    let common = &mut identity.common_attributes;
    let private = identity.private_key_attributes.as_mut();
    let public = identity.public_key_attributes.as_mut();
    let parameters = match private.as_deref() {
        Some(private) => HssParameters::from_attributes(private, vendor_id)?,
        None => None,
    }
    .or(HssParameters::from_attributes(common, vendor_id)?);
    let Some(parameters) = parameters else {
        return invalid("the hss-parameters vendor attribute is required");
    };
    if common
        .cryptographic_length
        .is_some_and(|length| length != parameters.cryptographic_length())
    {
        return invalid(&format!(
            "Cryptographic Length must be {} for {parameters}",
            parameters.cryptographic_length()
        ));
    }
    let private_sensitive = private
        .as_deref()
        .and_then(|a| a.sensitive)
        .or(common.sensitive);
    if private_sensitive == Some(false) {
        return invalid("the private key is always Sensitive");
    }
    let mask = |specific: Option<&Attributes>| {
        specific
            .and_then(|a| a.cryptographic_usage_mask)
            .or(common.cryptographic_usage_mask)
    };
    if mask(private.as_deref()).is_some_and(|m| m != CryptographicUsageMask::Sign)
        || mask(public.as_deref()).is_some_and(|m| m != CryptographicUsageMask::Verify)
    {
        return invalid("the usage masks must be Sign (private key) and Verify (public key)");
    }
    let wrapped = common.remove_wrapping_key_id(vendor_id).is_some()
        | private.is_some_and(|a| a.remove_wrapping_key_id(vendor_id).is_some())
        | public.is_some_and(|a| a.remove_wrapping_key_id(vendor_id).is_some());
    if wrapped {
        return invalid("an HSM key cannot be wrapped on creation");
    }
    identity
        .private_key_attributes
        .get_or_insert_default()
        .sensitive = Some(true);
    let length = parameters.cryptographic_length();
    Ok(placeholders(identity, length)?)
}

/// Default Cryptographic Length of DSA and DH key pairs, the same as DSA `Create`.
#[cfg(feature = "non-fips")]
const DEFAULT_FFC_KEY_PAIR_BITS: i32 = 3072;

/// Allowed Cryptographic Lengths of a DSA or DH key pair. DH key pairs are generated on the
/// RFC 3526 MODP groups (14, 15 and 16).
#[cfg(feature = "non-fips")]
fn allowed_ffc_key_pair_bits(algorithm: CryptographicAlgorithm) -> Vec<u32> {
    match algorithm {
        CryptographicAlgorithm::DSA => KMS::allowed_dsa_key_sizes_bits(),
        _ => vec![2048, 3072, 4096],
    }
}

/// Cryptographic Length of a DSA or DH key pair: the requested length when allowed, else the
/// 3072-bit default. A Qlength cannot be honoured (OpenSSL chooses Q) and is refused.
#[cfg(feature = "non-fips")]
fn resolve_ffc_length(
    algorithm: CryptographicAlgorithm,
    length: Option<i32>,
    domain: Option<&CryptographicDomainParameters>,
) -> KResult<i32> {
    if domain.and_then(|d| d.qlength).is_some() {
        return Err(KmsError::Kmip21Error(
            ErrorReason::Invalid_Attribute_Value,
            format!("CreateKeyPair: a Qlength cannot be requested for a {algorithm} key pair"),
        ));
    }
    let Some(length) = length else {
        return Ok(DEFAULT_FFC_KEY_PAIR_BITS);
    };
    let allowed = allowed_ffc_key_pair_bits(algorithm);
    if u32::try_from(length).is_ok_and(|bits| allowed.contains(&bits)) {
        Ok(length)
    } else {
        Err(KmsError::Kmip21Error(
            ErrorReason::Invalid_Attribute_Value,
            format!(
                "CreateKeyPair: unsupported {algorithm} Cryptographic Length {length}; allowed: \
                 {allowed:?}"
            ),
        ))
    }
}

/// Work units of a DSA key pair: its domain-parameter prime search is of the same order as an
/// RSA key generation of the same size. A refused length costs nothing.
#[cfg(feature = "non-fips")]
fn dsa_keygen_cost(length: Option<i32>) -> u64 {
    u32::try_from(length.unwrap_or(DEFAULT_FFC_KEY_PAIR_BITS))
        .ok()
        .filter(|bits| KMS::allowed_dsa_key_sizes_bits().contains(bits))
        .map_or(0, |bits| rsa_keygen_cost(u64::from(bits)))
}

/// DSA key pairs are refused at once in FIPS builds.
#[cfg(not(feature = "non-fips"))]
const fn dsa_keygen_cost(_length: Option<i32>) -> u64 {
    0
}

/// Work units of generating the key pair of `request`: only the RSA and DSA prime searches are
/// expensive (DH key pairs use fixed groups).
fn key_pair_cost(request: &CreateKeyPair) -> u64 {
    let attributes = [
        request.common_attributes.as_ref(),
        request.private_key_attributes.as_ref(),
        request.public_key_attributes.as_ref(),
    ];
    let requests = |algorithm: CryptographicAlgorithm| {
        attributes
            .iter()
            .flatten()
            .any(|a| a.cryptographic_algorithm == Some(algorithm))
    };
    let bits = attributes
        .iter()
        .flatten()
        .filter_map(|a| a.cryptographic_length)
        .max();
    if requests(CryptographicAlgorithm::DSA) {
        return dsa_keygen_cost(bits);
    }
    if !requests(CryptographicAlgorithm::RSA) {
        return 0;
    }
    // An unsupported size is refused at once by `create_rsa_key_pair`: it must not use up the
    // budget of the request (or wait for a CPU permit).
    u64::try_from(bits.unwrap_or(0))
        .ok()
        .filter(|bits| *bits <= u64::from(MAX_RSA_MODULUS_LENGTH))
        .map_or(0, rsa_keygen_cost)
}

/// Runs [`generate_key_pair`] on the blocking pool: RSA prime search (up to
/// `MAX_RSA_MODULUS_LENGTH` bits) would otherwise stall the HTTP worker for seconds. The work
/// is charged to the request's CPU budget.
pub(super) async fn spawn_generate_key_pair(
    kms: &KMS,
    request: CreateKeyPair,
    private_key_uid: String,
    public_key_uid: String,
) -> KResult<KeyPair> {
    let vendor_id = kms.vendor_id().to_owned();
    let rng = kms.rng.clone();
    let params = kms.params.clone();
    let cost = key_pair_cost(&request);
    Box::pin(run_cpu_heavy("key pair generation", cost, move || {
        generate_key_pair(
            &params,
            &vendor_id,
            request,
            &private_key_uid,
            &public_key_uid,
            &rng,
        )
    }))
    .await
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
    /// `GetAttributes` reports the Total.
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

    /// S6: both keys of a pair are stamped with the caller's OPA domain (they are created in
    /// one `atomic()` batch, not through `ObjectsStore::create`), and a caller without a
    /// domain stamps none.
    #[tokio::test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "tests: a panic is the failure signal"
    )]
    async fn key_pair_is_stamped_with_the_caller_domain() -> KResult<()> {
        use crate::core::opa::{OPA_USER_CONTEXT, OpaUserContext};

        let kms = test_kms().await?;
        let user = UserId::from("user");
        for (domain, expected) in [(Some("acme".to_owned()), "acme"), (None, "")] {
            let request = create_ec_key_pair_request(
                VENDOR_ID_COSMIAN,
                None,
                EMPTY_TAGS,
                RecommendedCurve::P256,
                EcKeyUsage::SignAndKeyAgreement,
                false,
                None,
            )?;
            let context = OpaUserContext {
                roles: Vec::new(),
                domain,
            };
            let pair = OPA_USER_CONTEXT
                .scope(context, kms.create_key_pair(request, &user))
                .await?;
            for uid in [
                pair.private_key_unique_identifier,
                pair.public_key_unique_identifier,
            ] {
                let stored = kms
                    .database
                    .retrieve_object(&uid.to_string())
                    .await?
                    .ok_or_else(|| KmsError::ItemNotFound(uid.to_string()))?;
                assert_eq!(stored.domain(), expected, "{uid}");
            }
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

        let (res, turns) = runtime_turns_during(Box::pin(spawn_generate_key_pair(
            &kms,
            request,
            "keygen_off_worker_sk".to_owned(),
            "keygen_off_worker_pk".to_owned(),
        )))
        .await;
        res?;
        if turns < MIN_RUNTIME_TURNS_DURING_OFFLOADED_WORK {
            return Err(KmsError::Default(format!(
                "RSA key generation blocked the runtime: the probe got only {turns} turns"
            )));
        }
        Ok(())
    }

    /// #1685: same curve resolution in FIPS and non-FIPS builds.
    #[test]
    fn resolve_ec_curve_uses_requested_then_nist_length_then_p384() {
        use RecommendedCurve::{CURVE25519, P224, P256, P384, P521};
        for (curve, length, expected) in [
            (None, None, P384),
            (None, Some(224), P224),
            (None, Some(256), P256),
            (None, Some(384), P384),
            (None, Some(521), P521),
            (None, Some(255), P384),
            (Some(CURVE25519), None, CURVE25519),
            (Some(P256), Some(521), P256),
        ] {
            assert_eq!(
                resolve_ec_curve(curve, length),
                expected,
                "{curve:?} {length:?}"
            );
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

    /// #1685: without a curve, the NIST curve of the length is used, else P-384.
    #[tokio::test]
    async fn create_key_pair_without_curve_uses_nist_curves() -> KResult<()> {
        let kms = test_kms().await?;
        let owner = UserId::from("ec_no_curve_owner");
        for (usage, length, expected) in [
            (EcKeyUsage::KeyAgreement, None, RecommendedCurve::P384),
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

    /// A `CreateKeyPair` request for `algorithm`, with an optional length and curve.
    fn key_pair_request(
        algorithm: CryptographicAlgorithm,
        length: Option<i32>,
        curve: Option<RecommendedCurve>,
    ) -> CreateKeyPair {
        CreateKeyPair {
            common_attributes: Some(Attributes {
                cryptographic_algorithm: Some(algorithm),
                cryptographic_length: length,
                cryptographic_domain_parameters: curve.map(|curve| CryptographicDomainParameters {
                    qlength: None,
                    recommended_curve: Some(curve),
                }),
                ..Attributes::default()
            }),
            ..CreateKeyPair::default()
        }
    }

    /// FIPS builds keep refusing DSA, DH and Brainpool key pairs with today's messages.
    #[cfg(not(feature = "non-fips"))]
    #[tokio::test]
    async fn fips_refuses_dsa_dh_and_brainpool_key_pairs() -> KResult<()> {
        let kms = test_kms().await?;
        let owner = UserId::from("fips_ffc_owner");
        for (request, expected) in [
            (
                key_pair_request(CryptographicAlgorithm::DSA, Some(2048), None),
                "keypair for algorithm: DSA is not supported",
            ),
            (
                key_pair_request(CryptographicAlgorithm::DH, Some(2048), None),
                "keypair for algorithm: DH is not supported",
            ),
            (
                key_pair_request(
                    CryptographicAlgorithm::EC,
                    None,
                    Some(RecommendedCurve::BRAINPOOLP256R1),
                ),
                "curve: BRAINPOOLP256R1, is not supported",
            ),
        ] {
            match kms.create_key_pair(request, &owner).await {
                Err(KmsError::NotSupported(message)) if message.contains(expected) => {}
                other => {
                    return Err(KmsError::Default(format!(
                        "expected NotSupported({expected}), got {other:?}"
                    )));
                }
            }
        }
        Ok(())
    }

    #[cfg(feature = "non-fips")]
    mod non_fips {
        use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::{
            kmip_data_structures::KeyMaterial,
            kmip_objects::Object,
            kmip_operations::Get,
            kmip_types::{KeyFormatType, LinkType, LinkedObjectIdentifier},
        };
        use openssl::{nid::Nid, pkey::Id};

        use super::*;
        use crate::core::{
            KMS,
            operations::create_key_pair::{key_pair_cost, resolve_ffc_length},
        };

        async fn get_object(
            kms: &KMS,
            owner: &UserId,
            uid: &UniqueIdentifier,
            format: Option<KeyFormatType>,
        ) -> KResult<Object> {
            Ok(kms
                .get(Get::new(uid.clone(), false, None, format), owner)
                .await?
                .object)
        }

        /// Creates the key pair of `request` and checks that its keys link to each other.
        async fn create_linked_pair(
            kms: &KMS,
            owner: &UserId,
            request: CreateKeyPair,
        ) -> KResult<(UniqueIdentifier, UniqueIdentifier)> {
            let response = kms.create_key_pair(request, owner).await?;
            let (sk, pk) = (
                response.private_key_unique_identifier,
                response.public_key_unique_identifier,
            );
            for (uid, link, other) in [
                (&sk, LinkType::PublicKeyLink, &pk),
                (&pk, LinkType::PrivateKeyLink, &sk),
            ] {
                let link_target = kms
                    .get_attributes(GetAttributes::from(uid.to_string()), owner)
                    .await?
                    .attributes
                    .get_link(link);
                if link_target != Some(LinkedObjectIdentifier::TextString(other.to_string())) {
                    return Err(KmsError::Default(format!(
                        "{uid}: {link:?} is {link_target:?}, expected {other}"
                    )));
                }
            }
            Ok((sk, pk))
        }

        #[tokio::test]
        #[expect(
            clippy::panic_in_result_fn,
            reason = "Result-returning test asserts with assert!/assert_eq!"
        )]
        async fn create_key_pair_on_brainpool_r1_curves() -> KResult<()> {
            let kms = test_kms().await?;
            let owner = UserId::from("brainpool_owner");
            for (algorithm, curve, nid) in [
                (
                    CryptographicAlgorithm::EC,
                    RecommendedCurve::BRAINPOOLP256R1,
                    Nid::BRAINPOOL_P256R1,
                ),
                (
                    CryptographicAlgorithm::ECDSA,
                    RecommendedCurve::BRAINPOOLP384R1,
                    Nid::BRAINPOOL_P384R1,
                ),
                (
                    CryptographicAlgorithm::ECDH,
                    RecommendedCurve::BRAINPOOLP512R1,
                    Nid::BRAINPOOL_P512R1,
                ),
            ] {
                // The Recommended Curve takes precedence over the Cryptographic Length.
                let request = key_pair_request(algorithm, Some(384), Some(curve));
                let (sk, pk) = create_linked_pair(&kms, &owner, request).await?;
                let spki = get_object(&kms, &owner, &pk, Some(KeyFormatType::PKCS8)).await?;
                let public_key =
                    openssl::pkey::PKey::public_key_from_der(&spki.key_block()?.key_bytes()?)?;
                assert_eq!(public_key.ec_key()?.group().curve_name(), Some(nid));
                let private_key = get_object(&kms, &owner, &sk, None).await?;
                let block = private_key.key_block()?;
                assert_eq!(
                    block.key_format_type,
                    KeyFormatType::TransparentECPrivateKey
                );
                assert!(
                    matches!(
                        block.key_material()?,
                        KeyMaterial::TransparentECPrivateKey { recommended_curve, .. }
                            if *recommended_curve == curve
                    ),
                    "{curve}"
                );
            }
            for curve in [
                RecommendedCurve::BRAINPOOLP256T1,
                RecommendedCurve::BRAINPOOLP160R1,
            ] {
                let request = key_pair_request(CryptographicAlgorithm::EC, None, Some(curve));
                let result = kms.create_key_pair(request, &owner).await;
                assert!(
                    matches!(result, Err(KmsError::NotSupported(_))),
                    "{curve}: {result:?}"
                );
            }
            Ok(())
        }

        #[tokio::test]
        #[expect(
            clippy::panic_in_result_fn,
            reason = "Result-returning test asserts with assert!/assert_eq!"
        )]
        async fn create_dsa_and_dh_key_pairs() -> KResult<()> {
            let kms = test_kms().await?;
            let owner = UserId::from("ffc_owner");
            for (algorithm, length, bits, id, transparent) in [
                (
                    CryptographicAlgorithm::DSA,
                    Some(2048),
                    2048,
                    Id::DSA,
                    KeyFormatType::TransparentDSAPrivateKey,
                ),
                // The default length is 3072 bits.
                (
                    CryptographicAlgorithm::DSA,
                    None,
                    3072,
                    Id::DSA,
                    KeyFormatType::TransparentDSAPrivateKey,
                ),
                (
                    CryptographicAlgorithm::DH,
                    Some(2048),
                    2048,
                    Id::DH,
                    KeyFormatType::TransparentDHPrivateKey,
                ),
                (
                    CryptographicAlgorithm::DH,
                    None,
                    3072,
                    Id::DH,
                    KeyFormatType::TransparentDHPrivateKey,
                ),
                (
                    CryptographicAlgorithm::DH,
                    Some(4096),
                    4096,
                    Id::DH,
                    KeyFormatType::TransparentDHPrivateKey,
                ),
            ] {
                let request = key_pair_request(algorithm, length, None);
                let (sk, pk) = create_linked_pair(&kms, &owner, request).await?;
                let attributes = kms
                    .get_attributes(GetAttributes::from(sk.to_string()), &owner)
                    .await?
                    .attributes;
                assert_eq!(attributes.cryptographic_algorithm, Some(algorithm));
                assert_eq!(attributes.cryptographic_length, Some(bits));

                let spki = get_object(&kms, &owner, &pk, Some(KeyFormatType::PKCS8)).await?;
                let public_key =
                    openssl::pkey::PKey::public_key_from_der(&spki.key_block()?.key_bytes()?)?;
                assert_eq!(public_key.id(), id);
                assert_eq!(i64::from(public_key.bits()), i64::from(bits));

                let default = get_object(&kms, &owner, &sk, None).await?;
                assert_eq!(default.key_block()?.key_format_type, transparent);
                let pkcs8 = get_object(&kms, &owner, &sk, Some(KeyFormatType::PKCS8)).await?;
                let private_key =
                    openssl::pkey::PKey::private_key_from_pkcs8(&pkcs8.key_block()?.key_bytes()?)?;
                assert_eq!(private_key.id(), id);
                assert!(private_key.public_eq(&public_key));
            }
            Ok(())
        }

        #[tokio::test]
        async fn dh_key_pair_with_unsupported_length_is_refused() -> KResult<()> {
            let kms = test_kms().await?;
            let request = key_pair_request(CryptographicAlgorithm::DH, Some(1024), None);
            match kms
                .create_key_pair(request, &UserId::from("ffc_owner"))
                .await
            {
                Err(KmsError::Kmip21Error(ErrorReason::Invalid_Attribute_Value, _)) => Ok(()),
                other => Err(KmsError::Default(format!(
                    "DH-1024 must be refused with Invalid_Attribute_Value, got {other:?}"
                ))),
            }
        }

        #[test]
        #[expect(
            clippy::panic_in_result_fn,
            reason = "Result-returning test asserts with assert!/assert_eq!"
        )]
        fn ffc_length_is_resolved_against_the_allowlist() -> KResult<()> {
            let (dsa, dh) = (CryptographicAlgorithm::DSA, CryptographicAlgorithm::DH);
            for (algorithm, bits) in [(dsa, 2048), (dsa, 3072), (dh, 2048), (dh, 3072), (dh, 4096)]
            {
                assert_eq!(resolve_ffc_length(algorithm, Some(bits), None)?, bits);
            }
            assert_eq!(resolve_ffc_length(dsa, None, None)?, 3072);
            assert_eq!(resolve_ffc_length(dh, None, None)?, 3072);
            let qlength = CryptographicDomainParameters {
                qlength: Some(256),
                recommended_curve: None,
            };
            for (algorithm, length, domain) in [
                (dsa, Some(1024), None),
                (dsa, Some(4096), None),
                (dh, Some(1024), None),
                (dh, Some(1536), None),
                (dh, Some(0), None),
                (dsa, Some(-2048), None),
                (dsa, Some(2048), Some(&qlength)),
                (dh, None, Some(&qlength)),
            ] {
                let result = resolve_ffc_length(algorithm, length, domain);
                assert!(
                    matches!(
                        result,
                        Err(KmsError::Kmip21Error(
                            ErrorReason::Invalid_Attribute_Value,
                            _
                        ))
                    ),
                    "{algorithm} {length:?} {domain:?}: {result:?}"
                );
            }
            Ok(())
        }

        #[test]
        fn dsa_key_pairs_are_charged_dh_key_pairs_are_not() {
            let cost =
                |algorithm, length| key_pair_cost(&key_pair_request(algorithm, length, None));
            assert!(cost(CryptographicAlgorithm::DSA, Some(3072)) > 0);
            assert!(cost(CryptographicAlgorithm::DSA, None) > 0);
            assert!(
                cost(CryptographicAlgorithm::DSA, Some(3072))
                    > cost(CryptographicAlgorithm::DSA, Some(2048))
            );
            // A refused length must not use up the budget.
            assert_eq!(cost(CryptographicAlgorithm::DSA, Some(1024)), 0);
            assert_eq!(cost(CryptographicAlgorithm::DH, Some(4096)), 0);
        }
    }
}
