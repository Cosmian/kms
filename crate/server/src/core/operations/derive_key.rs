#[cfg(feature = "non-fips")]
use cosmian_kms_server_database::reexport::{
    cosmian_kmip::kmip_0::kmip_types::{BlockCipherMode, PaddingMethod},
    cosmian_kms_crypto::crypto::symmetric::symmetric_ciphers::{SymCipher, encrypt},
};
#[cfg(feature = "non-fips")]
use cosmian_kms_server_database::reexport::{
    cosmian_kmip::kmip_2_1::{
        kmip_objects::{PrivateKey, PublicKey},
        kmip_types::RecommendedCurve,
    },
    cosmian_kms_crypto::{
        CryptoError,
        crypto::{elliptic_curves::operation::x25519_key_agreement, ffc::dh_shared_secret},
        openssl::{kmip_private_key_to_openssl, kmip_public_key_to_openssl},
    },
    cosmian_kms_interfaces::AtomicOperation,
};
use cosmian_kms_server_database::reexport::{
    cosmian_kmip::{
        kmip_0::kmip_types::{
            CryptographicUsageMask, ErrorReason, HashingAlgorithm, SecretDataType, State,
        },
        kmip_2_1::{
            KmipOperation,
            extra::tagging::{SYSTEM_TAG_SECRET_DATA, SYSTEM_TAG_SYMMETRIC_KEY},
            kmip_attributes::Attributes,
            kmip_data_structures::{DerivationParameters, KeyBlock, KeyMaterial, KeyValue},
            kmip_objects::{Object, ObjectType, SecretData, SymmetricKey},
            kmip_operations::{DeriveKey, DeriveKeyResponse},
            kmip_types::{
                CryptographicAlgorithm, CryptographicParameters, DerivationMethod, KeyFormatType,
                LinkType, UniqueIdentifier,
            },
        },
    },
    cosmian_kms_crypto::crypto::{
        FIPS_MIN_SALT_SIZE, is_fips_build,
        kdf::sp800_108::{FixedInput, Sp800108Mode, Sp800108Prf, sp800_108_derive},
    },
    cosmian_kms_interfaces::ObjectWithMetadata,
};
use cosmian_logger::debug;
#[cfg(feature = "non-fips")]
use openssl::pkey::{PKey, Private, Public};
use openssl::{
    hash::MessageDigest,
    md::{Md, MdRef},
    pkcs5::pbkdf2_hmac,
    pkey::Id,
    pkey_ctx::PkeyCtx,
};
use uuid::Uuid;
use zeroize::Zeroizing;

#[cfg(feature = "non-fips")]
use crate::core::operations::rekey::versioned_update_op;
use crate::{
    core::{
        KMS,
        kms::{fips_create_refusal, symmetric_key_bits},
        opa::request_domain,
        operations::{
            disable_key::ensure_enabled,
            export_get::check_extractable_and_sensitive,
            key_ops::crypto_op::ObjectLifecycleExt,
            mac::{compute_hmac, hmac_algorithm_to_hashing},
            work_budget::run_cpu_heavy,
        },
        retrieve_object_utils::user_has_permission,
        uid_utils::ObjectHandle,
        wrapping::wrap_and_cache,
    },
    error::KmsError,
    kms_bail,
    middlewares::UserId,
    result::{KResult, KResultHelper},
};

// Default constants for key derivation
const DEFAULT_PBKDF2_ITERATIONS: i32 = 600_000; // OWASP recommendation for PBKDF2 with SHA-256
/// Upper bound on the PBKDF2 work: iteration count × output blocks (a few seconds of CPU on the
/// blocking pool).
const MAX_PBKDF2_ITERATIONS: u32 = 10_000_000;
/// Bounds of the derived object length, as `Create` bounds a symmetric key (8..=8192 bits).
const MIN_DERIVED_KEY_BITS: i32 = 8;
const MAX_DERIVED_KEY_BITS: i32 = 8192;

pub(crate) async fn derive_key(
    kms: &KMS,
    request: DeriveKey,
    user: &UserId,
) -> KResult<DeriveKeyResponse> {
    kms.enforce_create_permission(user).await?;
    super::attributes::policy::check_attributes_rotate_name_type("DeriveKey", &request.attributes)?;
    super::attributes::policy::check_generation_attributes(kms.vendor_id(), &request.attributes)?;
    debug!("DeriveKey operation starting");
    let hsm_base = request
        .object_unique_identifier
        .first()
        .is_some_and(|uid| ObjectHandle::try_from(uid).is_ok_and(ObjectHandle::is_hsm));
    match request.derivation_method {
        // An HSM master key derives in the HSM and the key leaves it wrapped (issue #1715).
        DerivationMethod::NIST800_108C if hsm_base => {
            Box::pin(super::derive_key_hsm::derive_key_nist800_108c(
                kms, request, user,
            ))
            .await
        }
        // For NIST800-108-C, `wrapping_key_id` names the HSM distribution KEK: deriving in
        // software would hand out a key the KMS held in the clear, so the request is refused.
        DerivationMethod::NIST800_108C
            if request
                .attributes
                .get_vendor_attribute_value(kms.vendor_id(), "wrapping_key_id")
                .is_some() =>
        {
            kms_bail!(KmsError::Kmip21Error(
                ErrorReason::Feature_Not_Supported,
                "NIST800-108-C with a distribution key (wrapping_key_id) is only supported for \
                 HSM base keys"
                    .to_owned()
            ))
        }
        DerivationMethod::PBKDF2
        | DerivationMethod::HKDF
        | DerivationMethod::NIST800_108C
        | DerivationMethod::NIST800_108F => {
            Box::pin(derive_key_symmetric(kms, request, user)).await
        }
        // A bare digest or single HMAC of the key, a block encryption and the AWS signing key
        // chain are not approved KDFs, and double-pipeline mode is not a FIPS provider service:
        // offered outside FIPS mode only.
        #[cfg(feature = "non-fips")]
        DerivationMethod::HASH
        | DerivationMethod::HMAC
        | DerivationMethod::NIST800_108DPI
        | DerivationMethod::ENCRYPT
        | DerivationMethod::AWS_Signature_Version_4 => {
            Box::pin(derive_key_symmetric(kms, request, user)).await
        }
        #[cfg(feature = "non-fips")]
        DerivationMethod::Asymmetric_Key => {
            Box::pin(derive_key_asymmetric(kms, request, user)).await
        }
        #[cfg(not(feature = "non-fips"))]
        DerivationMethod::Asymmetric_Key => kms_bail!(KmsError::NotSupported(
            "DeriveKey: asymmetric derivation is not supported in FIPS mode".to_owned(),
        )),
        #[cfg(not(feature = "non-fips"))]
        _ => kms_bail!(KmsError::Kmip21Error(
            ErrorReason::Feature_Not_Supported,
            format!(
                "DeriveKey: Unsupported derivation method: {:?}",
                request.derivation_method
            )
        )),
    }
}

async fn derive_key_symmetric(
    kms: &KMS,
    request: DeriveKey,
    user: &UserId,
) -> KResult<DeriveKeyResponse> {
    match request.derivation_method {
        DerivationMethod::PBKDF2 => {
            if request.derivation_parameters.salt.is_none() {
                kms_bail!(KmsError::InvalidRequest(
                    "DeriveKey: Salt is mandatory when derivation method is PBKDF2".to_owned()
                ));
            }
            if request.derivation_parameters.iteration_count.is_none() {
                debug!("DeriveKey: No iteration count provided for PBKDF2, using default");
            }
        }
        DerivationMethod::HKDF => {
            if request.derivation_parameters.derivation_data.is_none() {
                debug!("DeriveKey: No derivation data (info) provided for HKDF");
            }
        }
        // KMIP 2.1 §7.12: HASH requires the hash algorithm and hashes either the derivation key
        // or the derivation data; this server hashes the base object's key material.
        DerivationMethod::HASH => {
            if request
                .derivation_parameters
                .cryptographic_parameters
                .as_ref()
                .and_then(|cp| cp.hashing_algorithm)
                .is_none()
            {
                kms_bail!(KmsError::InvalidRequest(
                    "DeriveKey: HASH requires a Hashing Algorithm in the Cryptographic Parameters"
                        .to_owned()
                ));
            }
            if request.derivation_parameters.derivation_data.is_some() {
                kms_bail!(KmsError::InvalidRequest(
                    "DeriveKey: HASH hashes either the derivation key or the derivation data, not \
                     both"
                        .to_owned()
                ));
            }
        }
        DerivationMethod::HMAC => {
            if request.derivation_parameters.derivation_data.is_none() {
                kms_bail!(KmsError::InvalidRequest(
                    "DeriveKey: Derivation Data is mandatory when derivation method is HMAC"
                        .to_owned()
                ));
            }
        }
        DerivationMethod::Asymmetric_Key => {
            kms_bail!(KmsError::InvalidRequest(
                "DeriveKey: invalid symmetric derivation method".to_owned()
            ));
        }
        _ => {}
    }

    if request.derivation_parameters.derivation_data.is_none() {
        debug!(
            "DeriveKey: No derivation data provided - this may be acceptable if a Secret Data \
             object identifier is provided"
        );
    }

    let base_identifier = request
        .object_unique_identifier
        .first()
        .cloned()
        .ok_or_else(|| {
            KmsError::InvalidRequest(
                "DeriveKey: exactly one base object identifier is required".to_owned(),
            )
        })?;
    if request.object_unique_identifier.len() != 1 {
        kms_bail!(KmsError::InvalidRequest(
            "DeriveKey: exactly one base object identifier is required".to_owned()
        ));
    }

    let base_key_handle = ObjectHandle::try_from(&base_identifier)?;
    let Some(mut base_key_owm) = kms
        .database
        .retrieve_object(base_key_handle.as_str())
        .await?
    else {
        kms_bail!(KmsError::Kmip21Error(
            ErrorReason::Object_Not_Found,
            format!("object not found for identifier {base_key_handle}")
        ))
    };

    let has_permission =
        user_has_permission(user, Some(&base_key_owm), &KmipOperation::DeriveKey, kms).await?;
    if !has_permission {
        // Same reason and text as a missing object: an unauthorized caller learns nothing.
        kms_bail!(KmsError::Kmip21Error(
            ErrorReason::Object_Not_Found,
            format!("object not found for identifier {base_key_handle}")
        ));
    }

    // Table 207 / §3.31: only Active objects may be used to derive keys.
    ensure_enabled(&base_key_owm)?;
    base_key_owm.check_process_window()?;
    let base_state = base_key_owm.effective_state();
    if base_state != State::Active {
        kms_bail!(KmsError::Kmip21Error(
            ErrorReason::Wrong_Key_Lifecycle_State,
            format!("DeriveKey: base object state {base_state:?} is not accepted (must be Active)")
        ));
    }
    base_key_owm.set_object(
        Box::pin(kms.get_unwrapped(base_key_owm.id(), base_key_owm.object(), user))
            .await
            .with_context(|| {
                format!(
                    "DeriveKey: the base key: {}, cannot be unwrapped.",
                    base_key_owm.id()
                )
            })?,
    );

    // Check that the base object has the Derive Key bit set in its Cryptographic Usage Mask
    if !base_key_owm
        .attributes()
        .is_usage_authorized_for(CryptographicUsageMask::DeriveKey)?
    {
        kms_bail!(KmsError::Kmip21Error(
            ErrorReason::Incompatible_Cryptographic_Usage_Mask,
            "DeriveKey: base object does not have DeriveKey usage mask".to_owned()
        ));
    }
    // Some methods return what another operation with the base key returns: ENCRYPT the
    // encryption of caller-chosen data; on a MAC key (its MACs are generated or verified), HMAC
    // its MAC of caller-chosen data, as does PBKDF2 with a single iteration (HMAC(K, salt ‖
    // INT(1))), and HASH its digest, which is the HMAC key itself for a key longer than the hash
    // block. On top of Derive Key they need that operation's permission; HASH also the export
    // rules of a Get.
    let mac_key = base_key_owm.has_usage_mask(CryptographicUsageMask::MACGenerate, false)
        || base_key_owm.has_usage_mask(CryptographicUsageMask::MACVerify, false);
    let equivalent = match request.derivation_method {
        DerivationMethod::ENCRYPT => Some((KmipOperation::Encrypt, "Encrypt")),
        DerivationMethod::HMAC if mac_key => Some((KmipOperation::MAC, "MAC")),
        DerivationMethod::PBKDF2
            if mac_key && request.derivation_parameters.iteration_count == Some(1) =>
        {
            Some((KmipOperation::MAC, "MAC"))
        }
        DerivationMethod::HASH if mac_key => Some((KmipOperation::Get, "Get")),
        _ => None,
    };
    if let Some((operation, name)) = equivalent
        && !user_has_permission(user, Some(&base_key_owm), &operation, kms).await?
    {
        kms_bail!(KmsError::Unauthorized(format!(
            "DeriveKey: {:?} needs the {name} permission on {base_key_handle}",
            request.derivation_method
        )));
    }
    if request.derivation_method == DerivationMethod::HASH && mac_key {
        check_extractable_and_sensitive(&base_key_owm, &None, false)?;
    }
    // ENCRYPT also needs what an Encrypt with the key needs: the Encrypt usage.
    if request.derivation_method == DerivationMethod::ENCRYPT
        && !base_key_owm
            .attributes()
            .is_usage_authorized_for(CryptographicUsageMask::Encrypt)?
    {
        kms_bail!(KmsError::Kmip21Error(
            ErrorReason::Incompatible_Cryptographic_Usage_Mask,
            "DeriveKey: ENCRYPT needs a base object with the Encrypt usage mask".to_owned()
        ));
    }

    // Extract the key material from the base object (supports both SymmetricKey and SecretData)
    let base_key_bytes = match base_key_owm.object() {
        Object::SymmetricKey(SymmetricKey { key_block })
        | Object::SecretData(SecretData { key_block, .. }) => key_block.key_bytes_ref()?,
        _ => kms_bail!(KmsError::Kmip21Error(
            ErrorReason::Invalid_Object_Type,
            "DeriveKey: base object must be a SymmetricKey or SecretData".to_owned()
        )),
    };

    // Validate that required attributes are provided for the derived object
    let cryptographic_length_bits = request.attributes.cryptographic_length.ok_or_else(|| {
        KmsError::InvalidRequest("DeriveKey: Cryptographic Length must be specified".to_owned())
    })?;
    if !(MIN_DERIVED_KEY_BITS..=MAX_DERIVED_KEY_BITS).contains(&cryptographic_length_bits) {
        kms_bail!(KmsError::Kmip21Error(
            ErrorReason::Invalid_Attribute_Value,
            format!(
                "DeriveKey: invalid Cryptographic Length {cryptographic_length_bits} bits: must be \
                 between {MIN_DERIVED_KEY_BITS} and {MAX_DERIVED_KEY_BITS}"
            )
        ));
    }
    let cryptographic_length = usize::try_from(cryptographic_length_bits / 8).map_err(|_e| {
        KmsError::InvalidRequest("DeriveKey: Invalid cryptographic length".to_owned())
    })?;

    if request.object_type == ObjectType::SymmetricKey {
        let Some(algorithm) = request.attributes.cryptographic_algorithm else {
            kms_bail!(KmsError::InvalidRequest(
                "DeriveKey: Cryptographic Algorithm must be specified for symmetric keys"
                    .to_owned()
            ));
        };
        // Same algorithm and length rules as Create (e.g. SM4 is 128-bit only, no
        // Camellia key in a FIPS build).
        if let Some(error) = fips_create_refusal(algorithm) {
            return Err(error);
        }
        symmetric_key_bits(algorithm, Some(cryptographic_length_bits))?;
    }

    let hashing_algorithm = request
        .derivation_parameters
        .cryptographic_parameters
        .as_ref()
        .and_then(|cp| cp.hashing_algorithm)
        .unwrap_or(HashingAlgorithm::SHA256);

    let mut derived_key_bytes = match request.derivation_method {
        DerivationMethod::PBKDF2 => {
            let salt = request
                .derivation_parameters
                .salt
                .as_deref()
                .ok_or_else(|| {
                    KmsError::InvalidRequest("Salt is required for PBKDF2".to_owned())
                })?;
            let iterations = request
                .derivation_parameters
                .iteration_count
                .unwrap_or(DEFAULT_PBKDF2_ITERATIONS);
            let iterations_u32 = u32::try_from(iterations)
                .ok()
                .filter(|i| (1..=MAX_PBKDF2_ITERATIONS).contains(i))
                .ok_or_else(|| {
                    KmsError::InvalidRequest(format!(
                        "Invalid iteration count {iterations}: must be between 1 and \
                         {MAX_PBKDF2_ITERATIONS}"
                    ))
                })?;

            let blocks = u64::try_from(
                cryptographic_length.div_ceil(get_message_digest(hashing_algorithm)?.size()),
            )
            .unwrap_or(u64::MAX);
            if u64::from(iterations_u32).saturating_mul(blocks) > u64::from(MAX_PBKDF2_ITERATIONS) {
                kms_bail!(KmsError::InvalidRequest(format!(
                    "Invalid iteration count {iterations}: iteration count × {blocks} output \
                     blocks exceeds {MAX_PBKDF2_ITERATIONS}"
                )));
            }
            derive_pbkdf2_blocking(
                base_key_bytes,
                salt,
                iterations_u32,
                cryptographic_length,
                hashing_algorithm,
            )
            .await?
        }
        DerivationMethod::HKDF => {
            let salt = request
                .derivation_parameters
                .salt
                .as_deref()
                .map_or(&[][..], Vec::as_slice);
            let info = request
                .derivation_parameters
                .derivation_data
                .as_deref()
                .map_or(&[][..], std::vec::Vec::as_slice);
            derive_hkdf(
                base_key_bytes,
                salt,
                info,
                cryptographic_length,
                hashing_algorithm,
            )?
        }
        DerivationMethod::HASH => Zeroizing::new(
            openssl::hash::hash(get_message_digest(hashing_algorithm)?, base_key_bytes)?.to_vec(),
        ),
        DerivationMethod::HMAC => {
            // §7.12: the derivation key's attributes identify the PRF when they can (HMAC keys);
            // otherwise the Cryptographic Parameters' Hashing Algorithm (default SHA-256) is used.
            let prf = base_key_owm
                .attributes()
                .cryptographic_algorithm
                .and_then(|ca| hmac_algorithm_to_hashing(ca).ok())
                .unwrap_or(hashing_algorithm);
            let data = request
                .derivation_parameters
                .derivation_data
                .as_deref()
                .map_or(&[][..], Vec::as_slice);
            Zeroizing::new(compute_hmac(base_key_bytes, data, prf)?)
        }
        // A FIPS build refuses NIST800-108-DPI earlier, in the catch-all arm of `derive_key`.
        DerivationMethod::NIST800_108C
        | DerivationMethod::NIST800_108F
        | DerivationMethod::NIST800_108DPI => derive_sp800_108(
            request.derivation_method,
            &request.derivation_parameters,
            base_key_owm.attributes().cryptographic_algorithm,
            base_key_bytes,
            cryptographic_length_bits,
        )?,
        #[cfg(feature = "non-fips")]
        DerivationMethod::ENCRYPT => derive_encrypt(
            &request.derivation_parameters,
            base_key_owm.attributes().cryptographic_algorithm,
            base_key_bytes,
        )?,
        #[cfg(feature = "non-fips")]
        DerivationMethod::AWS_Signature_Version_4 => derive_aws_sigv4(
            base_key_bytes,
            required_derivation_data(&request.derivation_parameters, "AWS Signature Version 4")?,
        )?,
        _ => kms_bail!(KmsError::InvalidRequest(format!(
            "DeriveKey: unsupported derivation method: {:?}",
            request.derivation_method
        ))),
    };

    if derived_key_bytes.len() < cryptographic_length {
        kms_bail!(KmsError::InvalidRequest(
            "DeriveKey: specified length exceeds the output of the derivation method".to_owned()
        ));
    }
    // HASH, HMAC, ENCRYPT and AWS Signature V4 produce a fixed-size output; the derived object
    // keeps its leading bytes.
    derived_key_bytes.truncate(cryptographic_length);

    let uid = requested_derived_object_id(&request.attributes);
    let mut attributes = request.attributes.clone();
    let derived_object = match request.object_type {
        ObjectType::SymmetricKey => {
            let key_block = KeyBlock {
                key_format_type: KeyFormatType::TransparentSymmetricKey,
                key_compression_type: None,
                key_value: Some(KeyValue::Structure {
                    key_material: KeyMaterial::TransparentSymmetricKey {
                        key: derived_key_bytes.into(),
                    },
                    attributes: Some(Box::new(attributes.clone())),
                }),
                cryptographic_algorithm: attributes.cryptographic_algorithm,
                cryptographic_length: attributes.cryptographic_length,
                key_wrapping_data: None,
            };
            Object::SymmetricKey(SymmetricKey { key_block })
        }
        ObjectType::SecretData => {
            let key_block = KeyBlock {
                key_format_type: KeyFormatType::Opaque,
                key_compression_type: None,
                key_value: Some(KeyValue::Structure {
                    key_material: KeyMaterial::ByteString(derived_key_bytes.into()),
                    attributes: Some(Box::new(attributes.clone())),
                }),
                cryptographic_algorithm: None,
                cryptographic_length: Some(cryptographic_length_bits),
                key_wrapping_data: None,
            };
            Object::SecretData(SecretData {
                secret_data_type: SecretDataType::Password,
                key_block,
            })
        }
        _ => kms_bail!(KmsError::Kmip21Error(
            ErrorReason::Invalid_Object_Type,
            "DeriveKey: object type must be SymmetricKey or SecretData".to_owned()
        )),
    };

    super::attributes::policy::check_chacha20_iv_length_valid(&derived_object, &attributes)?;

    Box::pin(persist_single_base_derived_object(
        kms,
        user,
        &base_key_handle,
        &base_identifier,
        &uid,
        derived_object,
        &mut attributes,
    ))
    .await
}

#[cfg(feature = "non-fips")]
async fn derive_key_asymmetric(
    kms: &KMS,
    request: DeriveKey,
    user: &UserId,
) -> KResult<DeriveKeyResponse> {
    if request.object_unique_identifier.len() != 2 {
        kms_bail!(KmsError::InvalidRequest(
            "DeriveKey: asymmetric derivation requires exactly two identifiers".to_owned()
        ));
    }
    if request.object_type != ObjectType::SecretData {
        kms_bail!(KmsError::InvalidRequest(
            "DeriveKey: asymmetric derivation must create a SecretData object".to_owned()
        ));
    }
    if let Some(attr_object_type) = request.attributes.object_type
        && attr_object_type != ObjectType::SecretData
    {
        kms_bail!(KmsError::InvalidRequest(
            "DeriveKey: asymmetric derivation must create a SecretData object".to_owned()
        ));
    }
    let [private_identifier, peer_identifier]: [UniqueIdentifier; 2] = request
        .object_unique_identifier
        .clone()
        .try_into()
        .map_err(|_error| {
            KmsError::InvalidRequest(
                "DeriveKey: asymmetric derivation requires exactly two identifiers".to_owned(),
            )
        })?;
    let private_handle = ObjectHandle::try_from(&private_identifier)?;
    let peer_handle = ObjectHandle::try_from(&peer_identifier)?;

    let private_owm = kms
        .database
        .retrieve_object(private_handle.as_str())
        .await?;
    let peer_owm = kms.database.retrieve_object(peer_handle.as_str()).await?;
    let private_allowed =
        user_has_permission(user, private_owm.as_ref(), &KmipOperation::DeriveKey, kms).await?;
    let peer_allowed =
        user_has_permission(user, peer_owm.as_ref(), &KmipOperation::DeriveKey, kms).await?;
    if private_owm.is_none() || peer_owm.is_none() || !private_allowed || !peer_allowed {
        kms_bail!(KmsError::Kmip21Error(
            ErrorReason::Object_Not_Found,
            "DeriveKey: asymmetric derivation requires access to both referenced objects"
                .to_owned()
        ));
    }

    let mut private_owm = private_owm.ok_or_else(|| {
        KmsError::InvalidRequest(
            "DeriveKey: asymmetric derivation requires access to both referenced objects"
                .to_owned(),
        )
    })?;
    let mut peer_owm = peer_owm.ok_or_else(|| {
        KmsError::InvalidRequest(
            "DeriveKey: asymmetric derivation requires access to both referenced objects"
                .to_owned(),
        )
    })?;

    ensure_enabled(&private_owm)?;
    ensure_enabled(&peer_owm)?;
    private_owm.check_process_window()?;
    peer_owm.check_process_window()?;

    let private_state = private_owm.effective_state();
    if private_state != State::Active {
        kms_bail!(KmsError::Kmip21Error(
            ErrorReason::Wrong_Key_Lifecycle_State,
            format!(
                "DeriveKey: private key state {private_state:?} is not accepted (must be Active)"
            )
        ));
    }
    let peer_state = peer_owm.effective_state();
    if peer_state != State::Active {
        kms_bail!(KmsError::Kmip21Error(
            ErrorReason::Wrong_Key_Lifecycle_State,
            format!(
                "DeriveKey: peer public key state {peer_state:?} is not accepted (must be Active)"
            )
        ));
    }

    private_owm.set_object(
        Box::pin(kms.get_unwrapped(private_owm.id(), private_owm.object(), user))
            .await
            .with_context(|| {
                format!(
                    "DeriveKey: the base key: {}, cannot be unwrapped.",
                    private_owm.id()
                )
            })?,
    );
    peer_owm.set_object(
        Box::pin(kms.get_unwrapped(peer_owm.id(), peer_owm.object(), user))
            .await
            .with_context(|| {
                format!(
                    "DeriveKey: the peer key: {}, cannot be unwrapped.",
                    peer_owm.id()
                )
            })?,
    );

    let agreement = KeyAgreement::new(&private_owm, &peer_owm)?;
    let secret_bits = agreement.secret_bits();
    if let Some(cryptographic_length) = request.attributes.cryptographic_length
        && cryptographic_length != secret_bits
    {
        kms_bail!(KmsError::InvalidRequest(format!(
            "DeriveKey: asymmetric derivation with these keys requires a {secret_bits}-bit output"
        )));
    }
    // Usage limits count the bytes of the shared secret
    let secret_len = usize::try_from(secret_bits)?.div_ceil(8);
    private_owm.enforce_usage_limits(secret_len)?;
    peer_owm.enforce_usage_limits(secret_len)?;
    let shared_secret = agreement.shared_secret()?;

    let uid = requested_derived_object_id(&request.attributes);
    let mut attributes = build_shared_secret_attributes(&uid, &request.attributes, secret_bits);
    let mut derived_object = build_shared_secret_object(&shared_secret, &attributes, secret_bits);
    let derived_attributes =
        derived_object.setup_with_lifecycle(ObjectType::SecretData, attributes.activation_date)?;
    attributes = derived_attributes;
    attributes.apply_extractable(false);
    attributes.initialize_always_sensitive();
    attributes.reset_usage_limits_count();
    if let Ok(object_attributes) = derived_object.attributes_mut() {
        *object_attributes = attributes.clone();
    }

    let mut private_link_owm = kms
        .database
        .retrieve_object(private_handle.as_str())
        .await?
        .ok_or_else(|| {
            KmsError::InvalidRequest(
                "DeriveKey: asymmetric derivation requires access to both referenced objects"
                    .to_owned(),
            )
        })?;
    let mut peer_link_owm = kms
        .database
        .retrieve_object(peer_handle.as_str())
        .await?
        .ok_or_else(|| {
            KmsError::InvalidRequest(
                "DeriveKey: asymmetric derivation requires access to both referenced objects"
                    .to_owned(),
            )
        })?;

    private_link_owm.enforce_usage_limits(secret_len)?;
    peer_link_owm.enforce_usage_limits(secret_len)?;
    decrement_usage_limits_in_attributes(private_link_owm.attributes_mut(), secret_len);
    if let Ok(obj_attrs) = private_link_owm.object_mut().attributes_mut() {
        decrement_usage_limits_in_attributes(obj_attrs, secret_len);
    }
    decrement_usage_limits_in_attributes(peer_link_owm.attributes_mut(), secret_len);
    if let Ok(obj_attrs) = peer_link_owm.object_mut().attributes_mut() {
        decrement_usage_limits_in_attributes(obj_attrs, secret_len);
    }

    add_link_to_attributes(
        &mut private_link_owm,
        LinkType::DerivedKeyLink,
        UniqueIdentifier::TextString(uid.clone()).into(),
    );
    add_link_to_attributes(
        &mut peer_link_owm,
        LinkType::DerivedKeyLink,
        UniqueIdentifier::TextString(uid.clone()).into(),
    );
    add_link_to_object_and_attributes(
        &mut derived_object,
        &mut attributes,
        LinkType::DerivationBaseObjectLink,
        private_identifier.clone().into(),
    );
    add_link_to_object_and_attributes(
        &mut derived_object,
        &mut attributes,
        LinkType::DerivationBaseObjectLink,
        peer_identifier.clone().into(),
    );

    let mut tags = attributes.get_tags(kms.vendor_id());
    tags.insert(SYSTEM_TAG_SECRET_DATA.to_owned());
    attributes.set_tags(kms.vendor_id(), &tags)?;
    if let Ok(object_attributes) = derived_object.attributes_mut() {
        object_attributes.set_tags(kms.vendor_id(), &tags)?;
    }

    Box::pin(wrap_and_cache(
        kms,
        user,
        &UniqueIdentifier::TextString(uid.clone()),
        &mut derived_object,
    ))
    .await?;
    derived_object.copy_wrapping_key_link_to(&mut attributes);

    let operations = vec![
        AtomicOperation::Create((
            uid.clone(),
            user.to_owned(),
            derived_object,
            attributes,
            tags,
            request_domain(),
        )),
        versioned_update_op(
            &private_link_owm,
            private_link_owm.object().clone(),
            private_link_owm.attributes().clone(),
        ),
        versioned_update_op(
            &peer_link_owm,
            peer_link_owm.object().clone(),
            peer_link_owm.attributes().clone(),
        ),
    ];

    kms.constraints.check_new_objects(&operations)?;
    kms.database
        .atomic(user, &operations)
        .await
        .map_err(|e| match KmsError::from(e) {
            conflict @ KmsError::Conflict(_) => conflict,
            other => KmsError::InvalidRequest(format!(
                "DeriveKey: failed to persist asymmetric derived object and links: {other}"
            )),
        })?;
    debug!("DeriveKey asymmetric operation completed successfully");

    Ok(DeriveKeyResponse {
        unique_identifier: UniqueIdentifier::TextString(uid),
    })
}

#[cfg(feature = "non-fips")]
fn decrement_usage_limits_in_attributes(attributes: &mut Attributes, data_len: usize) {
    if let Some(limits) = attributes.usage_limits.as_mut() {
        limits.consume(data_len);
    }
}

pub(super) fn requested_derived_object_id(attributes: &Attributes) -> String {
    attributes
        .unique_identifier
        .as_ref()
        .map(ToString::to_string)
        .filter(|uid| !uid.is_empty())
        .unwrap_or_else(|| format!("derived-{}", Uuid::new_v4()))
}

async fn persist_single_base_derived_object(
    kms: &KMS,
    user: &UserId,
    base_key_handle: &ObjectHandle<'_>,
    base_identifier: &UniqueIdentifier,
    uid: &str,
    mut derived_object: Object,
    attributes: &mut Attributes,
) -> KResult<DeriveKeyResponse> {
    let object_type = object_type_for_derived_object(&derived_object);
    let derived_attributes =
        derived_object.setup_with_lifecycle(object_type, attributes.activation_date)?;
    *attributes = derived_attributes;
    attributes.reset_usage_limits_count();
    let mut tags = attributes.get_tags(kms.vendor_id());
    let system_tag = match object_type {
        ObjectType::SymmetricKey => SYSTEM_TAG_SYMMETRIC_KEY,
        _ => SYSTEM_TAG_SECRET_DATA,
    };
    tags.insert(system_tag.to_owned());
    attributes.set_tags(kms.vendor_id(), &tags)?;
    if let Ok(object_attributes) = derived_object.attributes_mut() {
        *object_attributes = attributes.clone();
    }

    kms.constraints
        .check(derived_object.object_type(), attributes)?;
    Box::pin(wrap_and_cache(
        kms,
        user,
        &UniqueIdentifier::TextString(uid.to_owned()),
        &mut derived_object,
    ))
    .await?;
    derived_object.copy_wrapping_key_link_to(attributes);
    let uid = kms
        .database
        .create(
            Some(uid.to_owned()),
            user,
            &derived_object,
            attributes,
            &tags,
            &request_domain(),
        )
        .await
        .map_err(|e| {
            KmsError::InvalidRequest(format!("DeriveKey: failed to store derived object: {e}"))
        })?;

    let mut base_object_owm = kms
        .database
        .retrieve_object(base_key_handle.as_str())
        .await?
        .ok_or_else(|| KmsError::InvalidRequest("Failed to retrieve base object".to_owned()))?;
    add_link_to_attributes(
        &mut base_object_owm,
        LinkType::DerivedKeyLink,
        UniqueIdentifier::TextString(uid.clone()).into(),
    );

    kms.database
        .update_object(
            base_key_handle.as_str(),
            base_object_owm.object(),
            base_object_owm.attributes(),
            None,
        )
        .await
        .map_err(|e| {
            KmsError::InvalidRequest(format!(
                "DeriveKey: failed to update base object with derived key link: {e}"
            ))
        })?;

    let mut derived_object_owm =
        kms.database.retrieve_object(&uid).await?.ok_or_else(|| {
            KmsError::InvalidRequest("Failed to retrieve derived object".to_owned())
        })?;
    add_link_to_attributes(
        &mut derived_object_owm,
        LinkType::DerivationBaseObjectLink,
        base_identifier.clone().into(),
    );

    kms.database
        .update_object(
            &uid,
            derived_object_owm.object(),
            derived_object_owm.attributes(),
            None,
        )
        .await
        .map_err(|e| {
            KmsError::InvalidRequest(format!(
                "DeriveKey: failed to update derived object with base object link: {e}"
            ))
        })?;

    debug!("DeriveKey operation completed successfully");
    Ok(DeriveKeyResponse {
        unique_identifier: UniqueIdentifier::TextString(uid),
    })
}

const fn object_type_for_derived_object(object: &Object) -> ObjectType {
    match object {
        Object::SymmetricKey(_) => ObjectType::SymmetricKey,
        _ => ObjectType::SecretData,
    }
}

fn add_link_to_attributes(
    object_with_metadata: &mut ObjectWithMetadata,
    link_type: LinkType,
    linked_object_identifier: cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::kmip_types::LinkedObjectIdentifier,
) {
    object_with_metadata
        .attributes_mut()
        .add_link(link_type, linked_object_identifier.clone());
    if let Ok(object_attributes) = object_with_metadata.object_mut().attributes_mut() {
        object_attributes.add_link(link_type, linked_object_identifier);
    }
}

#[cfg(feature = "non-fips")]
fn add_link_to_object_and_attributes(
    object: &mut Object,
    attributes: &mut Attributes,
    link_type: LinkType,
    linked_object_identifier: cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::kmip_types::LinkedObjectIdentifier,
) {
    attributes.add_link(link_type, linked_object_identifier.clone());
    if let Ok(object_attributes) = object.attributes_mut() {
        object_attributes.add_link(link_type, linked_object_identifier);
    }
}

/// The validated keys of an asymmetric (key agreement) derivation.
#[cfg(feature = "non-fips")]
enum KeyAgreement {
    /// RFC 7748 X25519: raw 32-byte private and peer public keys.
    X25519 {
        private_key: Zeroizing<Vec<u8>>,
        peer_public_key: Zeroizing<Vec<u8>>,
    },
    /// Finite-field Diffie-Hellman on the group of a prime of `prime_bits` bits.
    Dh {
        private_key: PKey<Private>,
        peer_public_key: PKey<Public>,
        prime_bits: i32,
    },
}

#[cfg(feature = "non-fips")]
impl KeyAgreement {
    /// Validate the private key and the peer public key: a private key whose algorithm is DH
    /// selects Diffie-Hellman, anything else X25519.
    fn new(private_owm: &ObjectWithMetadata, peer_owm: &ObjectWithMetadata) -> KResult<Self> {
        let is_dh = private_owm.object().key_block().is_ok_and(|key_block| {
            key_block.cryptographic_algorithm == Some(CryptographicAlgorithm::DH)
        });
        if is_dh {
            return validate_dh_keys(private_owm, peer_owm);
        }
        Ok(Self::X25519 {
            private_key: validate_x25519_private_object(private_owm)?,
            peer_public_key: validate_x25519_public_object(peer_owm)?,
        })
    }

    /// The length of the shared secret: 256 bits for X25519, the bit length of the prime for
    /// Diffie-Hellman.
    const fn secret_bits(&self) -> i32 {
        match self {
            Self::X25519 { .. } => 256,
            Self::Dh { prime_bits, .. } => *prime_bits,
        }
    }

    fn shared_secret(&self) -> KResult<Zeroizing<Vec<u8>>> {
        match self {
            Self::X25519 {
                private_key,
                peer_public_key,
            } => {
                x25519_key_agreement(private_key, peer_public_key).map_err(map_x25519_crypto_error)
            }
            Self::Dh {
                private_key,
                peer_public_key,
                ..
            } => dh_shared_secret(private_key, peer_public_key).map_err(|error| match error {
                CryptoError::Derivation(message) => {
                    KmsError::InvalidRequest(format!("DeriveKey: {message}"))
                }
                other => KmsError::CryptographicError(format!(
                    "DeriveKey: Diffie-Hellman key agreement failed: {other}"
                )),
            }),
        }
    }
}

/// The private key of a key agreement must allow `DeriveKey` and `KeyAgreement`.
#[cfg(feature = "non-fips")]
fn check_private_agreement_usage(private_owm: &ObjectWithMetadata) -> KResult<()> {
    if !private_owm
        .attributes()
        .is_usage_authorized_for(CryptographicUsageMask::DeriveKey)?
        || !private_owm
            .attributes()
            .is_usage_authorized_for(CryptographicUsageMask::KeyAgreement)?
    {
        kms_bail!(KmsError::Kmip21Error(
            ErrorReason::Incompatible_Cryptographic_Usage_Mask,
            "DeriveKey: private key must allow DeriveKey and KeyAgreement".to_owned()
        ));
    }
    Ok(())
}

/// The peer public key of a key agreement must allow `KeyAgreement`.
#[cfg(feature = "non-fips")]
fn check_peer_agreement_usage(peer_owm: &ObjectWithMetadata) -> KResult<()> {
    if !peer_owm
        .attributes()
        .is_usage_authorized_for(CryptographicUsageMask::KeyAgreement)?
    {
        kms_bail!(KmsError::Kmip21Error(
            ErrorReason::Incompatible_Cryptographic_Usage_Mask,
            "DeriveKey: peer public key must allow KeyAgreement".to_owned()
        ));
    }
    Ok(())
}

/// Validate a Diffie-Hellman private key and peer public key, with the usage masks X25519
/// requires: `DeriveKey` and `KeyAgreement` on the private key, `KeyAgreement` on the peer.
#[cfg(feature = "non-fips")]
fn validate_dh_keys(
    private_owm: &ObjectWithMetadata,
    peer_owm: &ObjectWithMetadata,
) -> KResult<KeyAgreement> {
    if !matches!(private_owm.object(), Object::PrivateKey(_)) {
        kms_bail!(KmsError::Kmip21Error(
            ErrorReason::Invalid_Object_Type,
            "DeriveKey: first identifier must reference a private key".to_owned()
        ));
    }
    check_private_agreement_usage(private_owm)?;
    let private_key = kmip_private_key_to_openssl(private_owm.object())?;
    // The key material decides, not the declared algorithm
    let Ok(dh) = private_key.dh() else {
        kms_bail!(KmsError::InvalidRequest(
            "DeriveKey: private key material is not a Diffie-Hellman key".to_owned()
        ));
    };
    if !matches!(peer_owm.object(), Object::PublicKey(_)) {
        kms_bail!(KmsError::Kmip21Error(
            ErrorReason::Invalid_Object_Type,
            "DeriveKey: second identifier must reference a public key".to_owned()
        ));
    }
    check_peer_agreement_usage(peer_owm)?;
    let peer_public_key = kmip_public_key_to_openssl(peer_owm.object())?;
    if peer_public_key.dh().is_err() {
        kms_bail!(KmsError::InvalidRequest(
            "DeriveKey: peer public key material is not a Diffie-Hellman key".to_owned()
        ));
    }
    Ok(KeyAgreement::Dh {
        prime_bits: dh.prime_p().num_bits(),
        private_key,
        peer_public_key,
    })
}

#[cfg(feature = "non-fips")]
fn validate_x25519_private_object(private_owm: &ObjectWithMetadata) -> KResult<Zeroizing<Vec<u8>>> {
    match private_owm.object() {
        Object::PrivateKey(PrivateKey { .. }) => {
            let Some(recommended_curve) = private_owm
                .attributes()
                .cryptographic_domain_parameters
                .as_ref()
                .and_then(|params| params.recommended_curve)
            else {
                kms_bail!(KmsError::InvalidRequest(
                    "DeriveKey: private key must declare the X25519 curve attribute".to_owned()
                ));
            };
            if recommended_curve != RecommendedCurve::CURVE25519 {
                kms_bail!(KmsError::InvalidRequest(
                    "DeriveKey: private key must use the X25519 curve".to_owned()
                ));
            }

            check_private_agreement_usage(private_owm)?;
            let openssl_private_key = kmip_private_key_to_openssl(private_owm.object())
                .map_err(map_x25519_crypto_error)?;
            // Authoritative curve check: the top-level `Attributes` curve (checked above)
            // can diverge from the curve actually embedded in the object's `KeyMaterial`,
            // which is what determines the OpenSSL `Id` used to build this key (see
            // crate/crypto/src/openssl/private_key.rs). Ed25519/X25519 raw scalars are
            // both 32 bytes, so only checking the byte length would not catch a signing
            // key (Ed25519) being reused as a Diffie-Hellman key (X25519). Re-validate
            // against the actually-constructed key's own `Id` to close that gap.
            if openssl_private_key.id() != Id::X25519 {
                kms_bail!(KmsError::InvalidRequest(
                    "DeriveKey: private key material is not an X25519 key".to_owned()
                ));
            }
            let raw_bytes = Zeroizing::new(
                openssl_private_key
                    .raw_private_key()
                    .map_err(|error| map_x25519_crypto_error(error.into()))?,
            );
            if raw_bytes.len() != 32 {
                kms_bail!(KmsError::InvalidRequest(
                    "DeriveKey: private key must contain exactly 32 raw X25519 bytes".to_owned()
                ));
            }
            Ok(raw_bytes)
        }
        _ => kms_bail!(KmsError::Kmip21Error(
            ErrorReason::Invalid_Object_Type,
            "DeriveKey: first identifier must reference a private key".to_owned()
        )),
    }
}

#[cfg(feature = "non-fips")]
fn validate_x25519_public_object(peer_owm: &ObjectWithMetadata) -> KResult<Zeroizing<Vec<u8>>> {
    match peer_owm.object() {
        Object::PublicKey(PublicKey { .. }) => {
            let Some(recommended_curve) = peer_owm
                .attributes()
                .cryptographic_domain_parameters
                .as_ref()
                .and_then(|params| params.recommended_curve)
            else {
                kms_bail!(KmsError::InvalidRequest(
                    "DeriveKey: peer public key must declare the X25519 curve attribute".to_owned()
                ));
            };
            if recommended_curve != RecommendedCurve::CURVE25519 {
                kms_bail!(KmsError::InvalidRequest(
                    "DeriveKey: peer public key must use the X25519 curve".to_owned()
                ));
            }

            check_peer_agreement_usage(peer_owm)?;
            let openssl_public_key =
                kmip_public_key_to_openssl(peer_owm.object()).map_err(map_x25519_crypto_error)?;
            // See the matching comment in `validate_x25519_private_object`: the
            // top-level `Attributes` curve can diverge from the curve actually
            // embedded in `KeyMaterial`, which drives which OpenSSL `Id` this key
            // was built with. Re-check the authoritative, actually-constructed `Id`.
            if openssl_public_key.id() != Id::X25519 {
                kms_bail!(KmsError::InvalidRequest(
                    "DeriveKey: peer public key material is not an X25519 key".to_owned()
                ));
            }
            let raw_bytes = Zeroizing::new(
                openssl_public_key
                    .raw_public_key()
                    .map_err(|error| map_x25519_crypto_error(error.into()))?,
            );
            if raw_bytes.len() != 32 {
                kms_bail!(KmsError::InvalidRequest(
                    "DeriveKey: peer public key must contain exactly 32 raw X25519 bytes"
                        .to_owned()
                ));
            }
            Ok(raw_bytes)
        }
        _ => kms_bail!(KmsError::Kmip21Error(
            ErrorReason::Invalid_Object_Type,
            "DeriveKey: second identifier must reference a public key".to_owned()
        )),
    }
}

#[cfg(feature = "non-fips")]
fn build_shared_secret_attributes(
    uid: &str,
    request_attributes: &Attributes,
    secret_bits: i32,
) -> Attributes {
    let mut attributes = request_attributes.clone();
    attributes.object_type = Some(ObjectType::SecretData);
    attributes.unique_identifier = Some(UniqueIdentifier::TextString(uid.to_owned()));
    attributes.cryptographic_length = Some(secret_bits);
    attributes.cryptographic_algorithm = None;
    attributes.cryptographic_usage_mask = Some(CryptographicUsageMask::DeriveKey);
    attributes.key_format_type = Some(KeyFormatType::Opaque);
    attributes.sensitive = Some(true);
    attributes.apply_extractable(false);
    attributes
}

#[cfg(feature = "non-fips")]
fn build_shared_secret_object(
    shared_secret: &[u8],
    attributes: &Attributes,
    secret_bits: i32,
) -> Object {
    Object::SecretData(SecretData {
        secret_data_type: SecretDataType::Seed,
        key_block: KeyBlock {
            key_format_type: KeyFormatType::Opaque,
            key_compression_type: None,
            key_value: Some(KeyValue::Structure {
                key_material: KeyMaterial::ByteString(shared_secret.to_vec().into()),
                attributes: Some(Box::new(attributes.clone())),
            }),
            cryptographic_algorithm: None,
            cryptographic_length: Some(secret_bits),
            key_wrapping_data: None,
        },
    })
}

#[cfg(feature = "non-fips")]
fn map_x25519_crypto_error(error: CryptoError) -> KmsError {
    match error {
        CryptoError::Derivation(_) => {
            KmsError::InvalidRequest("DeriveKey: invalid X25519 peer public key".to_owned())
        }
        other => {
            KmsError::CryptographicError(format!("DeriveKey: X25519 key agreement failed: {other}"))
        }
    }
}

/// Map `HashingAlgorithm` to OpenSSL `MdRef` for HKDF
fn get_md(algorithm: HashingAlgorithm) -> KResult<&'static MdRef> {
    match algorithm {
        HashingAlgorithm::SHA1 => Ok(Md::sha1()),
        HashingAlgorithm::SHA224 => Ok(Md::sha224()),
        HashingAlgorithm::SHA256 => Ok(Md::sha256()),
        HashingAlgorithm::SHA384 => Ok(Md::sha384()),
        HashingAlgorithm::SHA512 => Ok(Md::sha512()),
        _ => Err(KmsError::InvalidRequest(format!(
            "Unsupported hashing algorithm: {algorithm:?}"
        ))),
    }
}

/// Map `HashingAlgorithm` to OpenSSL `MessageDigest` for PBKDF2
fn get_message_digest(algorithm: HashingAlgorithm) -> KResult<MessageDigest> {
    match algorithm {
        HashingAlgorithm::SHA1 => Ok(MessageDigest::sha1()),
        HashingAlgorithm::SHA224 => Ok(MessageDigest::sha224()),
        HashingAlgorithm::SHA256 => Ok(MessageDigest::sha256()),
        HashingAlgorithm::SHA384 => Ok(MessageDigest::sha384()),
        HashingAlgorithm::SHA512 => Ok(MessageDigest::sha512()),
        _ => Err(KmsError::InvalidRequest(format!(
            "Unsupported hashing algorithm: {algorithm:?}"
        ))),
    }
}

/// NIST SP 800-132 §5: the derived key is at least 112 bits; §5.1: the salt is at least 128 bits;
/// §5.2: an iteration count of at least 1,000 is recommended. `PKCS5_PBKDF2_HMAC` disables the
/// FIPS provider's own lower bounds, so a FIPS build checks them here.
fn ensure_fips_pbkdf2_parameters(salt: &[u8], iterations: u32, length: usize) -> KResult<()> {
    const MIN_ITERATIONS: u32 = 1_000;
    const MIN_LENGTH: usize = 14;
    if !is_fips_build() {
        return Ok(());
    }
    if salt.len() < FIPS_MIN_SALT_SIZE || iterations < MIN_ITERATIONS || length < MIN_LENGTH {
        kms_bail!(KmsError::Kmip21Error(
            ErrorReason::Bad_Cryptographic_Parameters,
            format!(
                "DeriveKey: PBKDF2 in FIPS mode needs a salt of at least {FIPS_MIN_SALT_SIZE} \
                 bytes, at least {MIN_ITERATIONS} iterations and a derived key of at least \
                 {MIN_LENGTH} bytes (NIST SP 800-132); got {} salt bytes, {iterations} \
                 iterations, {length} key bytes",
                salt.len()
            )
        ));
    }
    Ok(())
}

/// PBKDF2 key derivation using OpenSSL's `pbkdf2_hmac`
///
/// Returns the derived key wrapped in [`Zeroizing`] so the bytes are scrubbed
/// from memory when the value is dropped (EXT1-1).
fn derive_pbkdf2(
    key: &[u8],
    salt: &[u8],
    iterations: u32,
    length: usize,
    hashing_algorithm: HashingAlgorithm,
) -> KResult<Zeroizing<Vec<u8>>> {
    ensure_fips_pbkdf2_parameters(salt, iterations, length)?;
    let digest = get_message_digest(hashing_algorithm)?;
    let mut output = Zeroizing::new(vec![0_u8; length]);

    pbkdf2_hmac(
        key,
        salt,
        usize::try_from(iterations)
            .map_err(|e| KmsError::InvalidRequest(format!("Invalid iteration count: {e}")))?,
        digest,
        &mut output,
    )
    .map_err(|e| KmsError::CryptographicError(format!("PBKDF2 derivation failed: {e}")))?;

    Ok(output)
}

/// [`derive_pbkdf2`] on the blocking pool: PBKDF2 is CPU-bound for seconds and must not pin the
/// HTTP worker.
async fn derive_pbkdf2_blocking(
    key: &[u8],
    salt: &[u8],
    iterations: u32,
    length: usize,
    hashing_algorithm: HashingAlgorithm,
) -> KResult<Zeroizing<Vec<u8>>> {
    let key = Zeroizing::new(key.to_vec());
    let salt = salt.to_vec();
    let blocks = u64::try_from(length.div_ceil(get_message_digest(hashing_algorithm)?.size()))
        .unwrap_or(u64::MAX);
    run_cpu_heavy(
        "PBKDF2 derivation",
        u64::from(iterations).saturating_mul(blocks),
        move || derive_pbkdf2(&key, &salt, iterations, length, hashing_algorithm),
    )
    .await
}

/// HKDF key derivation using OpenSSL's native HKDF implementation
///
/// Returns the derived key wrapped in [`Zeroizing`] so the bytes are scrubbed
/// from memory when the value is dropped (EXT1-1).
fn derive_hkdf(
    key: &[u8],
    salt: &[u8],
    info: &[u8],
    length: usize,
    hashing_algorithm: HashingAlgorithm,
) -> KResult<Zeroizing<Vec<u8>>> {
    ensure_fips_kdf_key_length("HKDF", key)?;
    // Get the message digest for the hashing algorithm
    let md = get_md(hashing_algorithm)?;

    // Create HKDF context
    let mut ctx = PkeyCtx::new_id(Id::HKDF)
        .map_err(|e| KmsError::CryptographicError(format!("Failed to create HKDF context: {e}")))?;

    // Initialize the context for key derivation
    ctx.derive_init().map_err(|e| {
        KmsError::CryptographicError(format!("Failed to initialize HKDF derivation: {e}"))
    })?;

    // Set the hash function
    ctx.set_hkdf_md(md).map_err(|e| {
        KmsError::CryptographicError(format!("Failed to set HKDF hash function: {e}"))
    })?;

    // Set the input key material (IKM)
    ctx.set_hkdf_key(key)
        .map_err(|e| KmsError::CryptographicError(format!("Failed to set HKDF key: {e}")))?;

    // Set salt if provided, otherwise OpenSSL will use a zero salt
    if !salt.is_empty() {
        ctx.set_hkdf_salt(salt)
            .map_err(|e| KmsError::CryptographicError(format!("Failed to set HKDF salt: {e}")))?;
    }

    // Set info if provided
    if !info.is_empty() {
        ctx.add_hkdf_info(info)
            .map_err(|e| KmsError::CryptographicError(format!("Failed to set HKDF info: {e}")))?;
    }

    // Derive the key material
    let mut output = Zeroizing::new(vec![0_u8; length]);
    ctx.derive(Some(&mut output))
        .map_err(|e| KmsError::CryptographicError(format!("HKDF derivation failed: {e}")))?;

    Ok(output)
}

/// Security Policy #5586 Table 9 / SP 800-131A r2: a FIPS build refuses a key-based KDF (HKDF,
/// SP 800-108) with a base key under 112 bits. `method` only names the KDF in the error.
fn ensure_fips_kdf_key_length(method: &str, key: &[u8]) -> KResult<()> {
    const FIPS_MIN_KDF_KEY_LENGTH: usize = 14;
    if is_fips_build() && key.len() < FIPS_MIN_KDF_KEY_LENGTH {
        kms_bail!(KmsError::Kmip21Error(
            ErrorReason::Bad_Cryptographic_Parameters,
            format!(
                "DeriveKey: {method} in FIPS mode needs a base key of at least \
                 {FIPS_MIN_KDF_KEY_LENGTH} bytes (112 bits); got {} bytes",
                key.len()
            )
        ));
    }
    Ok(())
}

/// The Derivation Data a method cannot do without: absent or empty is `Invalid_Field`.
fn required_derivation_data<'a>(
    parameters: &'a DerivationParameters,
    method: &str,
) -> KResult<&'a [u8]> {
    parameters
        .derivation_data
        .as_deref()
        .map(Vec::as_slice)
        .filter(|data| !data.is_empty())
        .ok_or_else(|| {
            KmsError::Kmip21Error(
                ErrorReason::Invalid_Field,
                format!("DeriveKey: {method} requires a non-empty Derivation Data"),
            )
        })
}

const fn bad_parameters(message: String) -> KmsError {
    KmsError::Kmip21Error(ErrorReason::Bad_Cryptographic_Parameters, message)
}

/// The SP 800-108 PRF (KMIP 2.1 §7.12: the Cryptographic Parameters identify it): a
/// Cryptographic Algorithm `AES` selects CMAC-AES and an `HMAC_SHA*` one that HMAC, else the
/// Hashing Algorithm selects HMAC with it. Without either, an AES base key selects CMAC-AES (the
/// HSM `NIST800-108-C` profile), an `HMAC_SHA*` base key its HMAC, anything else HMAC-SHA-256.
fn sp800_108_prf(
    parameters: Option<&CryptographicParameters>,
    base_algorithm: Option<CryptographicAlgorithm>,
) -> KResult<Sp800108Prf> {
    let hmac = |hash: HashingAlgorithm| {
        get_message_digest(hash)
            .map(Sp800108Prf::Hmac)
            .map_err(|e| bad_parameters(format!("DeriveKey: SP 800-108 PRF: {e}")))
    };
    let hmac_of = |algorithm: CryptographicAlgorithm| {
        hmac_algorithm_to_hashing(algorithm)
            .map_err(|_e| {
                bad_parameters(format!(
                    "DeriveKey: SP 800-108 takes CMAC-AES or HMAC as PRF, not {algorithm:?}"
                ))
            })
            .and_then(hmac)
    };
    match (
        parameters.and_then(|cp| cp.cryptographic_algorithm),
        parameters.and_then(|cp| cp.hashing_algorithm),
        base_algorithm,
    ) {
        (Some(CryptographicAlgorithm::AES), _, Some(base))
            if base != CryptographicAlgorithm::AES =>
        {
            Err(bad_parameters(format!(
                "DeriveKey: SP 800-108 with CMAC-AES needs an AES base key, not {base:?}"
            )))
        }
        (Some(CryptographicAlgorithm::AES), _, _)
        | (None, None, Some(CryptographicAlgorithm::AES)) => Ok(Sp800108Prf::CmacAes),
        (Some(algorithm), _, _) => hmac_of(algorithm),
        (None, Some(hash), _) => hmac(hash),
        (None, None, Some(algorithm)) if hmac_algorithm_to_hashing(algorithm).is_ok() => {
            hmac_of(algorithm)
        }
        (None, None, _) => hmac(HashingAlgorithm::SHA256),
    }
}

/// `NIST800-108-C`, `-F` and `-DPI` in software: the fixed input is the caller's Derivation Data
/// (`Label || 0x00 || Context`) followed by `[L]_32`, the 32-bit counter before it. Feedback
/// mode starts from the Initialization Vector, or an empty one (§7.12); the other modes ignore it.
/// `[L]_32` encodes the requested length, so it must be whole bytes.
fn derive_sp800_108(
    method: DerivationMethod,
    parameters: &DerivationParameters,
    base_algorithm: Option<CryptographicAlgorithm>,
    key: &[u8],
    length_in_bits: i32,
) -> KResult<Zeroizing<Vec<u8>>> {
    if length_in_bits % 8 != 0 {
        kms_bail!(KmsError::Kmip21Error(
            ErrorReason::Invalid_Attribute_Value,
            format!(
                "DeriveKey: {method} derives whole bytes: the Cryptographic Length \
                 {length_in_bits} is not a multiple of 8"
            )
        ));
    }
    let length = usize::try_from(length_in_bits / 8)?;
    if parameters.salt.is_some() || parameters.iteration_count.is_some() {
        kms_bail!(KmsError::Kmip21Error(
            ErrorReason::Invalid_Field,
            format!("DeriveKey: {method} takes no Salt and no Iteration Count")
        ));
    }
    let name = method.to_string();
    let data = required_derivation_data(parameters, &name)?;
    ensure_fips_kdf_key_length(&name, key)?;
    let prf = sp800_108_prf(parameters.cryptographic_parameters.as_ref(), base_algorithm)?;
    let iv = parameters
        .initialization_vector
        .as_deref()
        .map_or(&[][..], Vec::as_slice);
    let mode = match method {
        DerivationMethod::NIST800_108C => Sp800108Mode::Counter,
        DerivationMethod::NIST800_108F => Sp800108Mode::Feedback { iv },
        #[cfg(feature = "non-fips")]
        DerivationMethod::NIST800_108DPI => Sp800108Mode::DoublePipeline,
        _ => kms_bail!(KmsError::Kmip21Error(
            ErrorReason::Feature_Not_Supported,
            format!("DeriveKey: Unsupported derivation method: {method:?}")
        )),
    };
    Ok(sp800_108_derive(
        prf,
        mode,
        key,
        &FixedInput::new(data, length)?,
    )?)
}

/// `ENCRYPT`: the Derivation Data encrypted under the base key with AES in the Block Cipher Mode
/// the client must name (§7.12): `CBC` with the Initialization Vector (16 zero bytes when absent)
/// or `ECB`, padding as the Padding Method says, none by default.
#[cfg(feature = "non-fips")]
fn derive_encrypt(
    parameters: &DerivationParameters,
    base_algorithm: Option<CryptographicAlgorithm>,
    key: &[u8],
) -> KResult<Zeroizing<Vec<u8>>> {
    const ZERO_IV: [u8; 16] = [0; 16];
    let cp = parameters.cryptographic_parameters.as_ref();
    let mode = cp.and_then(|cp| cp.block_cipher_mode).ok_or_else(|| {
        KmsError::Kmip21Error(
            ErrorReason::Invalid_Field,
            "DeriveKey: ENCRYPT requires a Block Cipher Mode in the Cryptographic Parameters"
                .to_owned(),
        )
    })?;
    let algorithm = cp
        .and_then(|cp| cp.cryptographic_algorithm)
        .or(base_algorithm);
    let iv = match (algorithm, mode) {
        (Some(CryptographicAlgorithm::AES), BlockCipherMode::CBC) => {
            let iv = parameters
                .initialization_vector
                .as_deref()
                .map_or(&ZERO_IV[..], Vec::as_slice);
            if iv.len() != ZERO_IV.len() {
                kms_bail!(KmsError::Kmip21Error(
                    ErrorReason::Invalid_Field,
                    format!(
                        "DeriveKey: ENCRYPT in CBC mode needs a 16-byte IV, got {} bytes",
                        iv.len()
                    )
                ));
            }
            iv
        }
        (Some(CryptographicAlgorithm::AES), BlockCipherMode::ECB) => &[],
        _ => kms_bail!(bad_parameters(format!(
            "DeriveKey: ENCRYPT supports AES in CBC or ECB mode, not {algorithm:?} {mode:?}"
        ))),
    };
    if base_algorithm.is_some_and(|base| base != CryptographicAlgorithm::AES) {
        kms_bail!(bad_parameters(format!(
            "DeriveKey: ENCRYPT encrypts with AES: the base key is a {base_algorithm:?} key"
        )));
    }
    let data = required_derivation_data(parameters, "ENCRYPT")?;
    let cipher =
        SymCipher::from_algorithm_and_key_size(CryptographicAlgorithm::AES, Some(mode), key.len())
            .map_err(|e| bad_parameters(format!("DeriveKey: ENCRYPT: {e}")))?;
    let padding = cp
        .and_then(|cp| cp.padding_method)
        .unwrap_or(PaddingMethod::None);
    if padding == PaddingMethod::None && !data.len().is_multiple_of(ZERO_IV.len()) {
        kms_bail!(KmsError::Kmip21Error(
            ErrorReason::Invalid_Field,
            format!(
                "DeriveKey: ENCRYPT without padding needs whole 16-byte blocks of Derivation \
                 Data, got {} bytes",
                data.len()
            )
        ));
    }
    let (ciphertext, _tag) = encrypt(cipher, key, iv, &[], data, Some(padding))?;
    Ok(Zeroizing::new(ciphertext))
}

/// `AWS Signature Version 4`: the signing key chain of the AWS documentation ("Deriving a signing
/// key"), `HMAC-SHA256` from `"AWS4" || secret` over each `/`-separated part of the Derivation
/// Data (`Date/Region/Service`; 1 to 3 non-empty parts), then over `aws4_request`.
#[cfg(feature = "non-fips")]
fn derive_aws_sigv4(secret: &[u8], derivation_data: &[u8]) -> KResult<Zeroizing<Vec<u8>>> {
    let scope: Vec<&[u8]> = derivation_data.split(|byte| *byte == b'/').collect();
    if scope.len() > 3 || scope.iter().any(|part| part.is_empty()) {
        kms_bail!(KmsError::Kmip21Error(
            ErrorReason::Invalid_Field,
            "DeriveKey: AWS Signature Version 4 takes Date/Region/Service as Derivation Data: 1 \
             to 3 non-empty parts separated by '/'"
                .to_owned()
        ));
    }
    let mut key = Zeroizing::new([b"AWS4".as_slice(), secret].concat());
    for part in scope.into_iter().chain([b"aws4_request".as_slice()]) {
        key = Zeroizing::new(compute_hmac(&key, part, HashingAlgorithm::SHA256)?);
    }
    Ok(key)
}

#[cfg(test)]
mod tests {
    use cosmian_kms_server_database::reexport::cosmian_kms_crypto::{
        crypto::{FIPS_MIN_SALT_SIZE, is_fips_build},
        kat_vectors::{hkdf_vectors, pbkdf2_vectors},
    };

    use super::{
        ErrorReason, HashingAlgorithm, KmsError, derive_hkdf, derive_pbkdf2, derive_pbkdf2_blocking,
    };

    /// The signing key of the AWS documentation example "Deriving a signing key"
    /// (Signature Version 4), and the refused scopes.
    #[cfg(feature = "non-fips")]
    #[test]
    fn test_derive_aws_sigv4() {
        let secret = b"wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY";
        let key = super::derive_aws_sigv4(secret, b"20120215/us-east-1/iam").unwrap();
        assert_eq!(
            hex::encode(key.as_slice()),
            "f4780e2d9f65fa895f9c67b32ce1baf0b0d8a43505a000a1a9e090d414db404d"
        );
        assert_eq!(
            super::derive_aws_sigv4(secret, b"20120215").unwrap().len(),
            32
        );
        for scope in [&b""[..], b"a/b/c/d", b"a//b", b"/a", b"a/"] {
            assert!(
                matches!(
                    super::derive_aws_sigv4(secret, scope),
                    Err(KmsError::Kmip21Error(ErrorReason::Invalid_Field, _))
                ),
                "{scope:?}"
            );
        }
    }

    /// PBKDF2 runs on the blocking pool: the async runtime keeps scheduling other tasks while
    /// it computes (see `runtime_turns_during`).
    #[tokio::test]
    async fn test_derive_pbkdf2_runs_off_the_async_worker() {
        use crate::tests::test_utils::{
            MIN_RUNTIME_TURNS_DURING_OFFLOADED_WORK, runtime_turns_during,
        };

        let (dk, turns) = runtime_turns_during(derive_pbkdf2_blocking(
            &[7; 32],
            &[9; 16],
            10_000_000,
            32,
            HashingAlgorithm::SHA256,
        ))
        .await;
        assert_eq!(dk.expect("PBKDF2 must succeed").len(), 32);
        assert!(
            turns >= MIN_RUNTIME_TURNS_DURING_OFFLOADED_WORK,
            "PBKDF2 blocked the runtime: the probe got only {turns} turns"
        );
    }

    /// `derive_hkdf` against the Wycheproof / OpenSSL HKDF vectors.
    #[test]
    fn test_hkdf_official_vectors() {
        for v in hkdf_vectors().unwrap() {
            let okm = derive_hkdf(&v.ikm, &v.salt, &v.info, v.size, v.hash);
            if is_fips_build() && v.ikm.len() < 14 {
                assert!(okm.is_err(), "{} ({})", v.id, v.source);
            } else if v.valid {
                let okm = okm.unwrap_or_else(|e| panic!("{} ({}): {e}", v.id, v.source));
                assert_eq!(okm.to_vec(), v.okm, "{} ({})", v.id, v.source);
            } else {
                assert!(okm.is_err(), "{} ({})", v.id, v.source);
            }
        }
    }

    /// A FIPS build refuses HKDF with a base key under 112 bits (Security Policy #5586 Table 9).
    #[test]
    fn test_hkdf_fips_minimum_key_length() {
        let short = derive_hkdf(&[7; 13], &[], &[], 32, HashingAlgorithm::SHA256);
        if is_fips_build() {
            assert!(matches!(
                short,
                Err(KmsError::Kmip21Error(
                    ErrorReason::Bad_Cryptographic_Parameters,
                    _
                ))
            ));
        } else {
            short.unwrap();
        }
        derive_hkdf(&[7; 14], &[], &[], 32, HashingAlgorithm::SHA256).unwrap();
    }

    /// `derive_pbkdf2` against the ACVP / Wycheproof / OpenSSL PBKDF2 vectors; a FIPS build
    /// additionally refuses the parameters below the SP 800-132 minimums.
    #[test]
    fn test_pbkdf2_official_vectors() {
        for v in pbkdf2_vectors().unwrap() {
            let dk = derive_pbkdf2(&v.password, &v.salt, v.iterations, v.dk.len(), v.hash);
            let fips_refused = is_fips_build()
                && (v.salt.len() < FIPS_MIN_SALT_SIZE || v.iterations < 1_000 || v.dk.len() < 14);
            if fips_refused {
                assert!(dk.is_err(), "{} ({})", v.id, v.source);
            } else if v.valid {
                let dk = dk.unwrap_or_else(|e| panic!("{} ({}): {e}", v.id, v.source));
                assert_eq!(dk.to_vec(), v.dk, "{} ({})", v.id, v.source);
            } else {
                assert!(dk.is_err(), "{} ({})", v.id, v.source);
            }
        }
    }
}
