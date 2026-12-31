use std::collections::HashSet;

use cosmian_kms_server_database::reexport::{
    cosmian_kmip::{
        self, creation_time,
        kmip_0::kmip_types::{
            CertificateType, CryptographicUsageMask, ErrorReason, KeyWrapType, State,
        },
        kmip_2_1::{
            KmipOperation,
            extra::tagging::{
                SYSTEM_TAG_CERTIFICATE, SYSTEM_TAG_OPAQUE_OBJECT, SYSTEM_TAG_PGP_KEY,
                SYSTEM_TAG_PRIVATE_KEY, SYSTEM_TAG_PUBLIC_KEY, SYSTEM_TAG_SECRET_DATA,
                SYSTEM_TAG_SYMMETRIC_KEY, is_recomputed_system_tag, set_certificate_serial_tag,
            },
            kmip_attributes::Attributes,
            kmip_data_structures::{KeyBlock, KeyValue},
            kmip_objects::{Certificate, Object, ObjectType, PrivateKey},
            kmip_operations::{Import, ImportResponse},
            kmip_types::{
                CertificateAttributes, CryptographicAlgorithm, KeyFormatType, LinkType,
                LinkedObjectIdentifier, UniqueIdentifier,
            },
        },
        time_normalize,
    },
    cosmian_kms_crypto::openssl::{
        kmip_private_key_to_openssl, kmip_public_key_to_openssl, openssl_certificate_to_kmip,
        openssl_private_key_to_kmip, openssl_public_key_to_kmip,
        openssl_x509_to_certificate_attributes,
    },
    cosmian_kms_interfaces::AtomicOperation,
};
use cosmian_logger::{debug, trace, warn};
use openssl::{pkey::Id, x509::X509};
use uuid::Uuid;
use zeroize::Zeroizing;

use super::{
    attributes::{
        policy::{check_attributes_rotate_name_type, reject_server_vendor_attributes},
        reset_certificate_metadata, set_certificate_metadata,
    },
    pgp_ops,
};
use crate::{
    core::{
        KMS,
        opa::request_domain,
        operations::{
            disable_key::ensure_enabled,
            export_get::resolve_pkcs12_password,
            validate::{CrlVerdict, verify_crls},
        },
        retrieve_object_utils::retrieve_object_for_operation,
        uid_utils::ObjectHandle,
        wrapping::{unwrap_object, wrap_and_cache},
    },
    error::KmsError,
    kms_bail,
    middlewares::UserId,
    result::KResult,
};

/// Maximum number of linked certificates followed when collecting the issuer chain.
const MAX_ISSUER_CHAIN_DEPTH: usize = 8;

/// KMIP 2.1 §4.13: the Cryptographic Algorithm of an EC key is the one given when it was
/// created or registered (EC, ECDSA or ECDH); the OpenSSL conversion can only say ECDH.
/// X25519/X448 (ECDH), Ed25519/Ed448 and non-EC supplied values keep the converted value.
pub(super) fn keep_supplied_ec_algorithm(
    key_id: Id,
    supplied: Option<CryptographicAlgorithm>,
    key_block: &mut KeyBlock,
    attributes: &mut Attributes,
) {
    let Some(algorithm @ (CryptographicAlgorithm::EC | CryptographicAlgorithm::ECDSA)) = supplied
    else {
        return;
    };
    if key_id != Id::EC {
        return;
    }
    attributes.cryptographic_algorithm = Some(algorithm);
    if let Some(parameters) = attributes.cryptographic_parameters.as_mut()
        && parameters.cryptographic_algorithm == Some(CryptographicAlgorithm::ECDH)
    {
        parameters.cryptographic_algorithm = Some(algorithm);
    }
    key_block.cryptographic_algorithm = Some(algorithm);
}

/// In non-FIPS mode a missing `CryptographicUsageMask` defaults to `Unrestricted`.
#[cfg(feature = "non-fips")]
const fn default_usage_mask_unrestricted(attributes: &mut Attributes) {
    if attributes.cryptographic_usage_mask.is_none() {
        attributes.cryptographic_usage_mask = Some(CryptographicUsageMask::Unrestricted);
    }
}

/// FIPS mode keeps the usage mask as supplied.
#[cfg(not(feature = "non-fips"))]
const fn default_usage_mask_unrestricted(_attributes: &mut Attributes) {}

/// Validate an unwrapped HSS/LMS public key (RFC 8554 §6.1) and return its cryptographic
/// length (`8 * m`); `None` for any other key.
#[cfg(feature = "non-fips")]
fn hss_lms_public_key_length(object: &Object) -> KResult<Option<i32>> {
    use cosmian_kms_server_database::reexport::cosmian_kms_crypto::crypto::pqc::hss_lms::{
        HssLmsPublicKey, lms_available,
    };
    let key_block = object.key_block()?;
    if key_block.cryptographic_algorithm != Some(CryptographicAlgorithm::HSS_LMS)
        || key_block.key_wrapping_data.is_some()
    {
        return Ok(None);
    }
    if key_block.key_format_type != KeyFormatType::Raw {
        return Err(KmsError::Kmip21Error(
            ErrorReason::Invalid_Field,
            format!(
                "HSS/LMS public keys are imported in Raw format, not {:?}",
                key_block.key_format_type
            ),
        ));
    }
    let key = HssLmsPublicKey::parse(key_block.key_bytes_ref()?)
        .map_err(|e| KmsError::Kmip21Error(ErrorReason::Invalid_Field, e.to_string()))?;
    // A key this server could never verify with is refused at import (Windows vcpkg OpenSSL).
    if !lms_available() {
        return Err(KmsError::Kmip21Error(
            ErrorReason::Feature_Not_Supported,
            "HSS/LMS verification is not available: this server's OpenSSL has no LMS".to_owned(),
        ));
    }
    Ok(Some(key.cryptographic_length()))
}

/// FIPS builds refuse HSS/LMS keys: the OpenSSL FIPS provider 3.5.9 has no LMS.
#[cfg(not(feature = "non-fips"))]
fn hss_lms_public_key_length(object: &Object) -> KResult<Option<i32>> {
    if object.key_block()?.cryptographic_algorithm == Some(CryptographicAlgorithm::HSS_LMS) {
        return Err(KmsError::Kmip21Error(
            ErrorReason::Feature_Not_Supported,
            "HSS/LMS verification is available in non-FIPS builds only: the OpenSSL FIPS \
             provider 3.5.9 has no LMS"
                .to_owned(),
        ));
    }
    Ok(None)
}

/// Collect the issuers of an imported certificate by following the `CertificateLink` of the
/// import attributes, then that of each stored certificate, up to the root. The result is
/// ordered root first. Any lookup or parse failure ends the walk: the CRL check then runs on
/// what was gathered so far (possibly the leaf alone).
async fn linked_issuer_chain(kms: &KMS, attributes: &Attributes, user: &UserId) -> Vec<X509> {
    let mut chain = Vec::new();
    let mut seen = HashSet::new();
    let mut next = attributes.get_link(LinkType::CertificateLink);
    while let Some(link) = next.take() {
        let uid = link.to_string();
        if chain.len() >= MAX_ISSUER_CHAIN_DEPTH || !seen.insert(uid.clone()) {
            break;
        }
        let Ok(owm) = Box::pin(retrieve_object_for_operation(
            ObjectHandle::from(&uid),
            KmipOperation::Get,
            kms,
            user,
        ))
        .await
        else {
            break;
        };
        let Object::Certificate(Certificate {
            certificate_value, ..
        }) = owm.object()
        else {
            break;
        };
        let Ok(x509) = X509::from_der(certificate_value) else {
            break;
        };
        chain.push(x509);
        next = owm.attributes().get_link(LinkType::CertificateLink);
    }
    // an HTTP(S) CRL signature can only be verified against certificates of the checked chain
    chain.reverse();
    chain
}

/// Initial lifecycle state of an imported or registered object (KMIP 2.1 §3.1.7):
/// `Active` if `ActivationDate` is present and `<= now`, `PreActive` otherwise.
pub(super) fn initial_state(attributes: &Attributes, operation: &str) -> KResult<State> {
    let now = time_normalize()?;
    Ok(if attributes.activation_date.is_some_and(|d| d <= now) {
        debug!(
            "{operation}: activation_date={:?} <= now, setting state to Active",
            attributes.activation_date
        );
        State::Active
    } else {
        debug!("{operation}: no activation_date or future date, setting state to PreActive");
        State::PreActive
    })
}

/// Import a new object
pub(crate) async fn import(kms: &KMS, request: Import, user: &UserId) -> KResult<ImportResponse> {
    trace!(
        "Entering import KMIP operation: uid={}, object_type={}",
        request.unique_identifier, request.object_type
    );
    // Unique identifiers starting with `[` are reserved for queries on tags
    // see tagging
    // For instance, a request for a unique identifier `[tag1]` will
    // attempt to find a valid single object tagged with `tag1`
    if matches!(
        ObjectHandle::from(request.unique_identifier.as_str().unwrap_or_default()),
        ObjectHandle::Tags(_)
    ) {
        kms_bail!(KmsError::InvalidRequest(
            "Importing objects with unique identifiers starting with `[` is not supported"
                .to_owned()
        ));
    }

    // To import an object, ensure the user has the `Create` access right.
    // The `Create` right implicitly grants permission for Create, Import, and Register operations.
    kms.enforce_create_permission(user).await?;
    reject_server_vendor_attributes(kms.vendor_id(), &request.attributes)?;
    check_attributes_rotate_name_type("Import", &request.attributes)?;
    if let Ok(obj_attrs) = request.object.attributes() {
        check_attributes_rotate_name_type("Import", obj_attrs)?;
    }

    // When replace_existing is requested with an explicit UID, verify the caller owns the
    // target object. Without this check, any user with Create rights could overwrite another
    // user's object. The ownership check must happen before any processing or cache mutation.
    if request.replace_existing.unwrap_or(false)
        && let Some(uid_str) = request.unique_identifier.as_str().filter(|s| !s.is_empty())
        && let Some(existing) = kms.database.retrieve_object_arc(uid_str).await?
        && existing.owner() != user
    {
        kms_bail!(KmsError::Unauthorized(format!(
            "User '{user}' does not own object '{uid_str}' and cannot replace it"
        )));
    }
    // A replacement rewrites attributes and tags, which would silently lift a disable.
    if request.replace_existing.unwrap_or(false)
        && let Some(uid_str) = request.unique_identifier.as_str().filter(|s| !s.is_empty())
        && let Some(existing) = kms.database.retrieve_object_arc(uid_str).await?
    {
        ensure_enabled(&existing)?;
    }

    let mut request = request;
    if request.object_type != request.object.object_type() {
        kms_bail!(KmsError::InconsistentOperation(
            "Specified object type does not match the type of object to import.".to_owned()
        ))
    }
    // A wrapped key addressed to an HSM is unwrapped by the HSM, never by the KMS.
    if ObjectHandle::from(request.unique_identifier.as_str().unwrap_or_default()).is_hsm() {
        return Box::pin(super::import_hsm::import_into_hsm(kms, request, user)).await;
    }

    // KMIP 2.1 §6.1.25: "all attributes MUST be set to the supplied values rather than any
    // server generated values", so a client-supplied State is kept. Otherwise derive it as
    // Register does (see `initial_state`).
    let desired_state = if let Some(state) = request.attributes.state {
        state
    } else {
        let mut desired_state = initial_state(&request.attributes, "Import")?;

        // For Active certificates, check CRL revocation status.
        // If revoked, transition directly to Compromised instead of Active.
        if desired_state == State::Active
            && request.object.object_type() == ObjectType::Certificate
            && let Object::Certificate(cosmian_kmip::kmip_2_1::kmip_objects::Certificate {
                certificate_value,
                ..
            }) = &request.object
            && let Ok(cert) = X509::from_der(certificate_value)
        {
            // An HTTP(S) CRL signature can only be verified against certificates of the
            // checked chain: put the linked issuers (root first) before the leaf (#1461).
            let mut chain = linked_issuer_chain(kms, &request.attributes, user).await;
            chain.push(cert);
            match verify_crls(
                chain,
                kms.params.proxy_params.as_ref(),
                kms.params.kms_public_url.as_deref(),
                true,
            )
            .await
            {
                Ok(CrlVerdict::Revoked) => {
                    debug!(
                        "Import: certificate is revoked per CRL check, \
                                 setting state to Compromised"
                    );
                    desired_state = State::Compromised;
                }
                Err(e) => {
                    // A CRL that cannot be fetched, parsed or verified (blocked or
                    // unreachable distribution point, oversized body, bad signature,
                    // expired CRL) is not evidence of revocation: keep the desired state.
                    warn!(
                        "Import: CRL check could not be completed ({e}), \
                                 proceeding with {desired_state:?} state"
                    );
                }
                Ok(CrlVerdict::NotRevoked) => {}
            }
        }
        desired_state
    };

    request.attributes.state = Some(desired_state);
    if let Ok(object_attributes) = request.object.attributes_mut() {
        object_attributes.state = Some(desired_state);
    }

    // process the request based on the object type,
    let (uid, mut operations) = match request.object.object_type() {
        ObjectType::SymmetricKey => Box::pin(process_symmetric_key(kms, request, user)).await?,
        ObjectType::Certificate => process_certificate(kms.vendor_id(), request, user)?,
        ObjectType::PublicKey => Box::pin(process_public_key(kms, request, user)).await?,
        ObjectType::PrivateKey => Box::pin(process_private_key(kms, request, user)).await?,
        ObjectType::SecretData => Box::pin(process_secret_data(kms, request, user)).await?,
        ObjectType::PGPKey => Box::pin(process_pgp_key(kms, request, user)).await?,
        ObjectType::OpaqueObject => process_opaque_object(kms.vendor_id(), request, user)?,
        x => {
            return Err(KmsError::NotSupported(format!(
                "Import is not yet supported for objects of type : {x}"
            )));
        }
    };
    preserve_existing_system_feature_tags(kms, &mut operations).await?;
    kms.constraints.check_new_objects(&operations)?;
    // execute the operations
    kms.database.atomic(user, &operations).await?;
    // return the uid
    debug!("Imported object with uid: {}", uid);
    Ok(ImportResponse {
        unique_identifier: UniqueIdentifier::TextString(uid),
    })
}

/// Keep server-owned `_`-prefixed feature tags (such as `_aws_xks` or `_azure_ekm`) when
/// replace-mode `Import` overwrites an existing owned UID, while still refreshing object-type
/// and `_serial=` tags from the newly imported object.
async fn preserve_existing_system_feature_tags(
    kms: &KMS,
    operations: &mut [AtomicOperation],
) -> KResult<()> {
    for operation in operations {
        if let AtomicOperation::Upsert((op_uid, object, attributes, Some(tags), _state, _)) =
            operation
        {
            let existing_tags = kms.database.retrieve_tags(op_uid).await?;
            let mut added = false;
            for tag in existing_tags {
                if tag.starts_with('_') && !is_recomputed_system_tag(&tag) && tags.insert(tag) {
                    added = true;
                }
            }
            if added {
                attributes.set_tags(kms.vendor_id(), tags.iter())?;
                if let Ok(object_attributes) = object.attributes_mut() {
                    object_attributes.set_tags(kms.vendor_id(), tags.iter())?;
                }
            }
        }
    }
    Ok(())
}

/// If the user specified tags, we will use these and remove them from the request.
/// else we will use the tags with the object attributes
/// If no tags are found, an empty set is returned
pub(super) fn recover_tags(
    vendor_id: &str,
    request_attributes: &Attributes,
    object: &Object,
) -> HashSet<String> {
    // extract the tags from the request attributes
    let tags = request_attributes.get_tags(vendor_id);
    if !tags.is_empty() {
        return without_system_tags(tags);
    }
    // try extracting the tags from the object attributes
    if let Ok(key_block) = object.key_block()
        && let Some(KeyValue::Structure {
            attributes: Some(attributes),
            ..
        }) = key_block.key_value.as_ref()
    {
        return without_system_tags(attributes.get_tags(vendor_id));
    }
    HashSet::new()
}

/// Drop the system tags (starting with `_`): only the server sets them.
fn without_system_tags(mut tags: HashSet<String>) -> HashSet<String> {
    tags.retain(|t| !t.starts_with('_'));
    tags
}

pub(super) async fn process_symmetric_key(
    kms: &KMS,
    request: Import,
    user: &UserId,
) -> Result<(String, Vec<AtomicOperation>), KmsError> {
    // check if the object will be replaced if it already exists
    let replace_existing = request.replace_existing.unwrap_or(false);

    // Generate a new UID if none is provided.
    let uid = match request.unique_identifier {
        UniqueIdentifier::TextString(s) if !s.is_empty() => s,
        _ => Uuid::new_v4().to_string(),
    };
    let mut object = request.object;
    // Unwrap the Object if required.
    if request.key_wrap_type == Some(KeyWrapType::NotWrapped) {
        Box::pin(unwrap_object(&mut object, kms, user)).await?;
    }

    // Tag the object as a symmetric key
    let mut tags = recover_tags(kms.vendor_id(), &request.attributes, &object);
    tags.insert(SYSTEM_TAG_SYMMETRIC_KEY.to_owned());

    // Request attributes will hold the final attributes of the object.
    let mut attributes = request.attributes;
    // force the object type to be SymmetricKey
    attributes.object_type = Some(ObjectType::SymmetricKey);
    // set the unique identifier
    attributes.unique_identifier = Some(UniqueIdentifier::TextString(uid.clone()));

    // set the tags in the attributes
    attributes.set_tags(kms.vendor_id(), &tags)?;
    // merge the object attributes with the request attributes without overwriting
    // This will recover existing links, for instance
    if let Ok(object_attributes) = object.key_block()?.attributes() {
        attributes.merge(object_attributes, false);
    }
    // On registration, the server SHALL create the AlwaysSensitive attribute
    // (KMIP 2.1 §4.3) when the client did not provide one.
    if attributes.always_sensitive.is_none() {
        attributes.initialize_always_sensitive();
    }
    attributes.reset_usage_limits_count();
    attributes.initialize_never_extractable();
    // make sure we have a CryptographicAlgorithm set; default to AES
    if attributes.cryptographic_algorithm.is_none() {
        attributes.cryptographic_algorithm = Some(CryptographicAlgorithm::AES);
    }

    // Preserve the originally registered KeyFormatType for later Get semantics if not already set
    // This allows the server to return the same plaintext representation (e.g., TransparentSymmetricKey)
    // on a Get without an explicit key_format_type request, matching KMIP XML vectors like BL-M-3-21.
    if attributes.key_format_type.is_none()
        && let Ok(kb) = object.key_block()
    {
        attributes.key_format_type = Some(kb.key_format_type);
    }

    // Ensure InitialDate is always set when importing a symmetric key
    if attributes.initial_date.is_none() {
        attributes.initial_date = Some(creation_time()?);
    }

    // force the usage mask to unrestricted if not in FIPS mode
    default_usage_mask_unrestricted(&mut attributes);

    // Import and Register (which shares this path) of a ChaCha20 key.
    super::attributes::policy::check_chacha20_iv_length_valid(&object, &attributes)?;

    // Replace updated attributes in the object structure.
    if let Ok(key_block) = object.key_block_mut()
        && let Some(KeyValue::Structure {
            attributes: attrs, ..
        }) = key_block.key_value.as_mut()
    {
        *attrs = Some(Box::new(attributes.clone()));
    }

    // Wrap the object if requested by the user or on the server params
    Box::pin(wrap_and_cache(
        kms,
        user,
        &UniqueIdentifier::TextString(uid.clone()),
        &mut object,
    ))
    .await?;
    // If the object was wrapped, record the WrappingKeyLink in the stored attributes
    // so KMIP GetAttributes returns it correctly (KMIP 2.1 §4.31 Link).
    object.copy_wrapping_key_link_to(&mut attributes);

    Ok((
        uid.clone(),
        vec![single_operation(
            tags,
            replace_existing,
            object,
            attributes,
            uid,
            user,
        )],
    ))
}

pub(super) fn process_certificate(
    vendor_id: &str,
    request: Import,
    user: &UserId,
) -> Result<(String, Vec<AtomicOperation>), KmsError> {
    // check if the object will be replaced if it already exists.
    let replace_existing = request.replace_existing.unwrap_or(false);

    // Tag the object as a certificate
    let mut tags = recover_tags(vendor_id, &request.attributes, &request.object);
    tags.insert(SYSTEM_TAG_CERTIFICATE.to_owned());

    // The specification says that this should be DER bytes
    let certificate_der_bytes = match &request.object {
        Object::Certificate(Certificate {
            certificate_value, ..
        }) => Ok(certificate_value.as_slice()),
        o => Err(KmsError::Certificate(format!(
            "invalid object type {:?} on import",
            o.object_type()
        ))),
    }?;

    // parse the certificate as an OpenSSL object to extract attributes
    let certificate = X509::from_der(certificate_der_bytes)?;
    let cert_attrs = openssl_x509_to_certificate_attributes(&certificate);
    set_certificate_serial_tag(&mut tags, &cert_attrs.certificate_subject_serial_number);
    let cert_len = i32::try_from(certificate_der_bytes.len()).ok();
    let object = request.object;

    // Set the unique identifier, if not provided, generate a new one
    let uid = match request.unique_identifier {
        UniqueIdentifier::TextString(s) if !s.is_empty() => s,
        _ => Uuid::new_v4().to_string(),
    };

    // build attributes from the request attributes
    let mut attributes = request.attributes;
    attributes.certificate_type = Some(CertificateType::X509);
    attributes.key_format_type = Some(KeyFormatType::X509);
    attributes.object_type = Some(ObjectType::Certificate);
    attributes.unique_identifier = Some(UniqueIdentifier::TextString(uid.clone()));
    // set the certificate attributes
    attributes.certificate_attributes = Some(Box::new(cert_attrs));
    set_certificate_metadata(&mut attributes, &certificate)?;
    // Set Certificate Length as the DER length, per KMIP guidance
    attributes.certificate_length = cert_len;
    // KMIP 2.1 §4.21: the server SHALL set the Digest (SHA-256 of the Certificate Value) when
    // the object is registered; an imported object keeps the digests it carries.
    if attributes.digest.is_none() {
        attributes.digest = super::digest::digest(&object)?.map(|d| vec![d]);
    }
    // set the tags in the attributes
    attributes.set_tags(vendor_id, &tags)?;
    // Merge the object attributes with the request attributes without overwriting
    // Certificates do not hold attributes at this stage
    if let Ok(object_attributes) = object.attributes() {
        attributes.merge(object_attributes, false);
    }

    // Ensure InitialDate is set for imported certificates
    if attributes.initial_date.is_none() {
        attributes.initial_date = Some(creation_time()?);
    }

    // if not in FIPS mode, set the CryptographicUsageMask to Unrestricted
    default_usage_mask_unrestricted(&mut attributes);

    Ok((
        uid.clone(),
        vec![single_operation(
            tags,
            replace_existing,
            object,
            attributes,
            uid,
            user,
        )],
    ))
}

pub(super) async fn process_public_key(
    kms: &KMS,
    request: Import,
    user: &UserId,
) -> Result<(String, Vec<AtomicOperation>), KmsError> {
    // check if the object will be replaced if it already exists
    let replace_existing = request.replace_existing.unwrap_or(false);

    let mut object = request.object;
    // Unwrap the key_block if required.
    {
        if request.key_wrap_type == Some(KeyWrapType::NotWrapped) {
            Box::pin(unwrap_object(&mut object, kms, user)).await?;
        }
    }

    // Tag the object as a public key
    let mut tags = recover_tags(kms.vendor_id(), &request.attributes, &object);
    tags.insert(SYSTEM_TAG_PUBLIC_KEY.to_owned());

    // Set the unique identifier, if not provided, generate a new one
    let uid = match request.unique_identifier {
        UniqueIdentifier::TextString(s) if !s.is_empty() => s,
        _ => Uuid::new_v4().to_string(),
    };

    // build the attributes from the request attributes
    let mut attributes = request.attributes;
    // Preserve original cryptographic parameters supplied by the client (e.g., PSS/SHA256)
    let original_cp = attributes.cryptographic_parameters.clone();
    // merge the object attributes with the request attributes without overwriting
    // This will recover existing links, for instance
    if let Ok(object_attributes) = object.attributes() {
        attributes.merge(object_attributes, false);
    }
    let supplied_algorithm = attributes
        .cryptographic_algorithm
        .or(object.key_block()?.cryptographic_algorithm);
    // If AlwaysSensitive not explicitly set, the server SHALL create it from the
    // Sensitive value at registration time (KMIP 2.1 §4.3).
    if attributes.always_sensitive.is_none() {
        attributes.initialize_always_sensitive();
    }
    attributes.reset_usage_limits_count();

    // HSS/LMS keys have no SPKI form: validated and stored as Raw, with a server-set length.
    if let Some(length) = hss_lms_public_key_length(&object)? {
        object.key_block_mut()?.cryptographic_length = Some(length);
        attributes.cryptographic_algorithm = Some(CryptographicAlgorithm::HSS_LMS);
        attributes.cryptographic_length = Some(length);
        attributes.key_format_type = Some(KeyFormatType::Raw);
        // A verify-only key: without a client mask, Unrestricted would let Encrypt reach it.
        attributes
            .cryptographic_usage_mask
            .get_or_insert(CryptographicUsageMask::Verify);
    }

    // If the key is not wrapped and has no generic OpenSSL/PKCS8 representation (CoverCrypt,
    // ConfigurableKEM, a native hybrid KEM group or HSS/LMS), skip OpenSSL normalization and
    // store it in its original KeyFormatType. Encrypt/Decrypt dispatch on these formats directly
    // from the stored raw bytes (see core/operations/{encrypt,decrypt}.rs), so no PKCS8 form is
    // needed or possible: OpenSSL 3.6 cannot serialize X25519MLKEM768/X448MLKEM1024 to DER at all.
    {
        let object_key_block = object.key_block()?;
        if object_key_block.key_wrapping_data.is_none()
            && !matches!(
                object_key_block.cryptographic_algorithm,
                Some(
                    CryptographicAlgorithm::CoverCrypt
                        | CryptographicAlgorithm::ConfigurableKEM
                        | CryptographicAlgorithm::X25519MLKEM768
                        | CryptographicAlgorithm::X448MLKEM1024
                        | CryptographicAlgorithm::HSS_LMS
                )
            )
        {
            let openssl_key = kmip_public_key_to_openssl(&object)?;
            object = openssl_public_key_to_kmip(
                &openssl_key,
                KeyFormatType::PKCS8,
                attributes.cryptographic_usage_mask,
            )?;
            // Merge the correct cryptographic attributes in the attributes if present
            if let Ok(obj_attrs) = object.attributes() {
                attributes.merge(obj_attrs, true);
            }
            keep_supplied_ec_algorithm(
                openssl_key.id(),
                supplied_algorithm,
                object.key_block_mut()?,
                &mut attributes,
            );
            // If the client supplied richer cryptographic parameters (e.g., PSS/hash),
            // overlay them so they are preserved for future verify operations when request CP is omitted.
            if let Some(orig) = original_cp {
                let existing = attributes.cryptographic_parameters.get_or_insert_default();
                existing.fill_missing_fields(&orig);
            }
        }
    }

    default_usage_mask_unrestricted(&mut attributes);
    // set the tags in the attributes
    attributes.set_tags(kms.vendor_id(), &tags)?;
    // set the unique identifier
    attributes.unique_identifier = Some(UniqueIdentifier::TextString(uid.clone()));

    // Ensure InitialDate is set for imported public keys
    if attributes.initial_date.is_none() {
        attributes.initial_date = Some(creation_time()?);
    }

    // Replace updated attributes in the object structure.
    if let Ok(key_block) = object.key_block_mut()
        && let Some(KeyValue::Structure {
            attributes: attrs, ..
        }) = key_block.key_value.as_mut()
    {
        *attrs = Some(Box::new(attributes.clone()));
    }

    // Wrap the object if requested by the user or on the server params
    Box::pin(wrap_and_cache(
        kms,
        user,
        &UniqueIdentifier::TextString(uid.clone()),
        &mut object,
    ))
    .await?;
    // If the object was wrapped, record the WrappingKeyLink in the stored attributes
    // so KMIP GetAttributes returns it correctly (KMIP 2.1 §4.31 Link).
    object.copy_wrapping_key_link_to(&mut attributes);

    Ok((
        uid.clone(),
        vec![single_operation(
            tags,
            replace_existing,
            object,
            attributes,
            uid,
            user,
        )],
    ))
}

pub(super) async fn process_private_key(
    kms: &KMS,
    request: Import,
    user: &UserId,
) -> Result<(String, Vec<AtomicOperation>), KmsError> {
    // Whether the object will be replaced if it already exists.
    let replace_existing = request.replace_existing.unwrap_or(false);

    // Process based on the key block type.
    let mut object = request.object;
    if request.key_wrap_type == Some(KeyWrapType::NotWrapped) {
        Box::pin(unwrap_object(&mut object, kms, user)).await?;
    }

    // Verify-only: an HSS/LMS private key is stateful (SP 800-208) and is never held.
    if object.key_block()?.cryptographic_algorithm == Some(CryptographicAlgorithm::HSS_LMS)
        || request.attributes.cryptographic_algorithm == Some(CryptographicAlgorithm::HSS_LMS)
    {
        return Err(KmsError::Kmip21Error(
            ErrorReason::Feature_Not_Supported,
            "the KMS is verify-only for stateful hash-based signatures (SP 800-208): HSS/LMS \
             private keys are not accepted"
                .to_owned(),
        ));
    }

    // PKCS12 has its own processing
    if object.key_block()?.key_format_type == KeyFormatType::PKCS12 {
        // PKCS#12 contains more than just a private key, and performs specific processing
        return Box::pin(process_pkcs12(
            kms,
            user,
            &request.unique_identifier,
            object,
            request.attributes,
            replace_existing,
        ))
        .await;
    }

    // Tag the object as a private key
    let mut tags = recover_tags(kms.vendor_id(), &request.attributes, &object);
    tags.insert(SYSTEM_TAG_PRIVATE_KEY.to_owned());

    // Set the unique identifier, if not provided, generate a new one
    let uid = match request.unique_identifier {
        UniqueIdentifier::TextString(s) if !s.is_empty() => s,
        _ => Uuid::new_v4().to_string(),
    };

    // Recover user tags and original cryptographic parameters provided by the client.
    let mut attributes = request.attributes;
    // Preserve Fresh requested by client; some merges/conversions may drop it
    let requested_fresh = attributes.fresh;
    let original_cp = attributes.cryptographic_parameters.clone();
    // merge the object attributes with the request attributes without overwriting
    // this will recover exiting links for instance
    if let Ok(object_attributes) = object.key_block()?.attributes() {
        attributes.merge(object_attributes, false);
    }
    let supplied_algorithm = attributes
        .cryptographic_algorithm
        .or(object.key_block()?.cryptographic_algorithm);

    // If the key is not wrapped and has no generic OpenSSL/PKCS8 representation (CoverCrypt,
    // ConfigurableKEM, or a native hybrid KEM group), skip OpenSSL normalization and store it in
    // its original KeyFormatType. Encrypt/Decrypt dispatch on these formats directly from the
    // stored raw bytes (see core/operations/{encrypt,decrypt}.rs), so no PKCS8 form is needed or
    // possible: OpenSSL 3.6 cannot serialize X25519MLKEM768/X448MLKEM1024 to DER at all.
    {
        let object_key_block = object.key_block()?;
        if object_key_block.key_wrapping_data.is_none()
            && !matches!(
                object_key_block.cryptographic_algorithm,
                Some(
                    CryptographicAlgorithm::CoverCrypt
                        | CryptographicAlgorithm::ConfigurableKEM
                        | CryptographicAlgorithm::X25519MLKEM768
                        | CryptographicAlgorithm::X448MLKEM1024
                )
            )
        {
            // Skip OpenSSL re-encoding for Transparent DSA private keys; retain original structure.
            if object_key_block.key_format_type != KeyFormatType::TransparentDSAPrivateKey {
                let openssl_key = kmip_private_key_to_openssl(&object)?;
                object = openssl_private_key_to_kmip(
                    &openssl_key,
                    KeyFormatType::PKCS8,
                    attributes.cryptographic_usage_mask,
                )?;
                // Merge the correct cryptographic attributes in the attributes (overwriting to ensure consistency) if present
                if let Ok(obj_attrs) = object.attributes() {
                    attributes.merge(obj_attrs, true);
                }
                keep_supplied_ec_algorithm(
                    openssl_key.id(),
                    supplied_algorithm,
                    object.key_block_mut()?,
                    &mut attributes,
                );
            }
            // If the client supplied richer cryptographic parameters (e.g., OAEP padding/hash/mgf1/label),
            // overlay them so they are preserved for future decrypt operations when request CP is omitted.
            // This is mandatory for tests "CS-AC - Cryptographic Service - Asymmetric Cryptography"
            if let Some(orig) = original_cp {
                let existing = attributes.cryptographic_parameters.get_or_insert_default();
                existing.fill_missing_fields(&orig);
            }
        }
    }

    // If Fresh was provided by the client and is currently unset, restore it
    if attributes.fresh.is_none() {
        attributes.fresh = requested_fresh;
    }

    default_usage_mask_unrestricted(&mut attributes);
    // set the tags in the attributes
    attributes.set_tags(kms.vendor_id(), &tags)?;
    // set the unique identifier
    attributes.unique_identifier = Some(UniqueIdentifier::TextString(uid.clone()));

    // Ensure InitialDate is set for imported private keys
    if attributes.initial_date.is_none() {
        attributes.initial_date = Some(creation_time()?);
    }

    // On registration, the server SHALL create the AlwaysSensitive attribute
    // (KMIP 2.1 §4.3) when the client did not provide one.
    if attributes.always_sensitive.is_none() {
        attributes.initialize_always_sensitive();
    }
    attributes.reset_usage_limits_count();
    attributes.initialize_never_extractable();

    // Replace updated attributes in the object structure if the object is not wrapped.
    if let Ok(key_block) = object.key_block_mut()
        && let Some(KeyValue::Structure {
            attributes: attrs, ..
        }) = key_block.key_value.as_mut()
    {
        *attrs = Some(Box::new(attributes.clone()));
    }

    // Wrap the object if requested by the user or on the server params
    Box::pin(wrap_and_cache(
        kms,
        user,
        &UniqueIdentifier::TextString(uid.clone()),
        &mut object,
    ))
    .await?;
    // If the object was wrapped, record the WrappingKeyLink in the stored attributes
    // so KMIP GetAttributes returns it correctly (KMIP 2.1 §4.31 Link).
    object.copy_wrapping_key_link_to(&mut attributes);

    Ok((
        uid.clone(),
        vec![single_operation(
            tags,
            replace_existing,
            object,
            attributes,
            uid,
            user,
        )],
    ))
}

fn single_operation(
    tags: HashSet<String>,
    replace_existing: bool,
    object: Object,
    attributes: Attributes,
    uid: String,
    owner: &UserId,
) -> AtomicOperation {
    // Sync the Object::Attributes with input Attributes only when they differ
    let mut object = object;
    if let Ok(object_attributes) = object.attributes_mut()
        && object_attributes != &attributes
    {
        object_attributes.clone_from(&attributes);
    }
    // Use the state from attributes, defaulting to PreActive if not set
    let state = attributes.state.unwrap_or(State::PreActive);
    if replace_existing {
        AtomicOperation::Upsert((uid, object, attributes, Some(tags), state, request_domain()))
    } else {
        AtomicOperation::Create((
            uid,
            owner.to_owned(),
            object,
            attributes,
            tags,
            request_domain(),
        ))
    }
}

async fn process_pkcs12(
    kms: &KMS,
    user: &UserId,
    unique_identifier: &UniqueIdentifier,
    object: Object,
    request_attributes: Attributes,
    replace_existing: bool,
) -> Result<(String, Vec<AtomicOperation>), KmsError> {
    trace!("Processing PKCS12 import");
    // system tags (`_`-prefixed, e.g. the enrollment serial index) are reserved to the server
    let user_tags = without_system_tags(request_attributes.get_tags(kms.vendor_id()));
    // recover the PKCS#12 bytes from the object
    let pkcs12_bytes = match object {
        Object::PrivateKey(PrivateKey { key_block }) => key_block.pkcs_der_bytes()?,
        _ => kms_bail!("The PKCS12 object is not correctly formatted"),
    };

    // recover the password from the attributes: the PKCS#12 Password Link designates a Secret Data
    let password = match request_attributes.get_link(LinkType::PKCS12PasswordLink) {
        Some(link) => resolve_pkcs12_password(kms, user, &link.to_string()).await?,
        None => Zeroizing::new(String::new()),
    };
    // remove the password from the attributes
    let mut request_attributes = request_attributes;
    request_attributes.remove_link(LinkType::PKCS12PasswordLink);

    // parse the PKCS12
    let pkcs12_parser = openssl::pkcs12::Pkcs12::from_der(&pkcs12_bytes)?;
    let pkcs12 = pkcs12_parser.parse2(&password).map_err(|e| {
        KmsError::Certificate(format!(
            "Unable to parse PKCS12 file: (bad/missing password?). {e:?}"
        ))
    })?;
    trace!("PKCS12 parsed successfully");

    // build the leaf certificate id
    let leaf_certificate_id = match unique_identifier {
        UniqueIdentifier::TextString(s) if !s.is_empty() => s.clone(),
        _ => Uuid::new_v4().to_string(),
    };
    // Build the private key ID
    let private_key_id = format!("{leaf_certificate_id}{SYSTEM_TAG_PRIVATE_KEY}");

    // First, build the tuples (id, Object) for the private key, the leaf certificate
    // and the chain certificates

    // build the private key
    let mut private_key = {
        let openssl_sk = pkcs12.pkey.ok_or_else(|| {
            KmsError::InvalidRequest("Private key not found in PKCS12".to_owned())
        })?;
        let mut private_key = openssl_private_key_to_kmip(
            &openssl_sk,
            KeyFormatType::PKCS8,
            request_attributes.cryptographic_usage_mask,
        )?;
        let mut attributes = request_attributes.clone();
        // merge the object attributes with the request attributes; overwrite with the correct cryptographic parameters
        if let Ok(object_attributes) = private_key.key_block()?.attributes() {
            attributes.merge(object_attributes, true);
        }
        keep_supplied_ec_algorithm(
            openssl_sk.id(),
            request_attributes.cryptographic_algorithm,
            private_key.key_block_mut()?,
            &mut attributes,
        );
        // create the private key tags
        let mut private_key_tags = user_tags.clone();
        private_key_tags.insert(SYSTEM_TAG_PRIVATE_KEY.to_owned());
        // set tags in the attributes
        attributes.set_tags(kms.vendor_id(), private_key_tags.clone())?;
        // Ensure InitialDate is set for PKCS#12-derived private key
        if attributes.initial_date.is_none() {
            attributes.initial_date = Some(creation_time()?);
        }
        // set the updated attributes on the key
        if let Some(KeyValue::Structure {
            attributes: attrs, ..
        }) = private_key.key_block_mut()?.key_value.as_mut()
        {
            *attrs = Some(Box::new(attributes));
        }
        private_key
    };
    trace!("Private key extracted from PKCS12");

    // Extract the X509 certificate once to avoid multiple moves
    let openssl_cert = pkcs12.cert.ok_or_else(|| {
        KmsError::InvalidRequest("X509 certificate not found in PKCS12".to_owned())
    })?;

    // build the leaf certificate
    let (leaf_certificate, leaf_certificate_attributes) = {
        // convert to KMIP
        let leaf_certificate = openssl_certificate_to_kmip(&openssl_cert)?;

        (
            leaf_certificate,
            openssl_x509_to_certificate_attributes(&openssl_cert),
        )
    };
    trace!("Leaf certificate extracted from PKCS12");

    // Build the public key ID
    let public_key_id = format!("{leaf_certificate_id}{SYSTEM_TAG_PUBLIC_KEY}");

    // build the public key from the X509 certificate
    let public_key = {
        // Get public key from X509 certificate
        let openssl_public_key = openssl_cert.public_key()?;

        // convert to KMIP
        let mut public_key = openssl_public_key_to_kmip(
            &openssl_public_key,
            KeyFormatType::PKCS8,
            request_attributes.cryptographic_usage_mask,
        )?;

        let mut attributes = request_attributes.clone();
        // merge the object attributes with the request attributes; overwrite with the correct cryptographic parameters
        if let Ok(object_attributes) = public_key.key_block()?.attributes() {
            attributes.merge(object_attributes, true);
        }
        keep_supplied_ec_algorithm(
            openssl_public_key.id(),
            request_attributes.cryptographic_algorithm,
            public_key.key_block_mut()?,
            &mut attributes,
        );
        attributes.set_link(
            LinkType::PrivateKeyLink,
            LinkedObjectIdentifier::TextString(private_key_id.clone()),
        );

        // create the public key tags
        let mut public_key_tags = user_tags.clone();
        public_key_tags.insert(SYSTEM_TAG_PUBLIC_KEY.to_owned());
        // set tags in the attributes
        attributes.set_tags(kms.vendor_id(), public_key_tags.clone())?;
        // set the updated attributes on the key
        if let Some(KeyValue::Structure {
            attributes: attrs, ..
        }) = public_key.key_block_mut()?.key_value.as_mut()
        {
            // Ensure InitialDate is set for PKCS#12-derived public key
            if attributes.initial_date.is_none() {
                attributes.initial_date = Some(creation_time()?);
            }
            *attrs = Some(Box::new(attributes));
        }

        public_key
    };
    trace!("Public key extracted from PKCS12");

    // build the chain if any (the chain is optional)
    let mut chain: Vec<(String, Object, CertificateAttributes)> = Vec::new();
    if let Some(cas) = pkcs12.ca {
        // import the cas
        for openssl_cert in cas {
            // convert to KMIP
            let chain_certificate = openssl_certificate_to_kmip(&openssl_cert)?;

            chain.push((
                Uuid::new_v4().to_string(),
                chain_certificate,
                openssl_x509_to_certificate_attributes(&openssl_cert),
            ));
        }
    }

    debug!(
        "Importing PKCS12: private_key_id={:?}, leaf_certificate_id={:?}, chain={:?}",
        private_key_id,
        leaf_certificate_id,
        chain.iter().map(|(id, _, _)| id).collect::<Vec<_>>()
    );

    // Stage 2: update the attributes and tags
    // and create the corresponding operations
    //
    let mut operations = Vec::with_capacity(2 + chain.len());

    // add link to certificate in the private key attributes
    if let Some(KeyValue::Structure { attributes, .. }) =
        private_key.key_block_mut()?.key_value.as_mut()
    {
        let attributes = attributes.get_or_insert(Box::new(Attributes::default()));
        // Note: it is unclear what link type should be used here according to KMIP
        // CertificateLink seems to be for public key only, and there is no description
        // for PKCS12CertificateLink
        attributes.set_link(
            LinkType::PKCS12CertificateLink,
            LinkedObjectIdentifier::TextString(leaf_certificate_id.clone()),
        );
        // `hsm_transport_key` finds the HSM copy of a certificate key through this link
        attributes.set_link(
            LinkType::PublicKeyLink,
            LinkedObjectIdentifier::TextString(public_key_id.clone()),
        );
    }
    trace!("Private key linked to leaf certificate");

    // Keep private key attributes before wrapping/inserting in DB
    let mut private_key_attributes = private_key.attributes()?.clone();

    // Wrap the private key if requested by the user or on the server params
    Box::pin(wrap_and_cache(
        kms,
        user,
        &UniqueIdentifier::TextString(private_key_id.clone()),
        &mut private_key,
    ))
    .await?;
    trace!("Private key wrapped and cached");
    // If the private key was wrapped, record the WrappingKeyLink in stored attributes
    // so KMIP GetAttributes returns it correctly (KMIP 2.1 §4.31 Link).
    private_key.copy_wrapping_key_link_to(&mut private_key_attributes);

    // Create an operation to set the private key
    operations.push(single_operation(
        private_key_attributes.get_tags(kms.vendor_id()),
        replace_existing,
        private_key,
        private_key_attributes,
        private_key_id.clone(),
        user,
    ));
    trace!("Private key operation created");

    // Create an operation to set the public key
    let public_key_attributes = public_key.attributes()?.clone();
    operations.push(single_operation(
        public_key_attributes.get_tags(kms.vendor_id()),
        replace_existing,
        public_key,
        public_key_attributes,
        public_key_id.clone(),
        user,
    ));

    let leaf_serial = leaf_certificate_attributes
        .certificate_subject_serial_number
        .clone();
    let mut leaf_attributes = request_attributes.clone();
    // merge the object attributes with the request attributes; overwrite with the correct cryptographic parameters
    leaf_attributes.merge(
        &Attributes {
            certificate_type: Some(CertificateType::X509),
            key_format_type: Some(KeyFormatType::X509),
            object_type: Some(ObjectType::Certificate),
            unique_identifier: Some(UniqueIdentifier::TextString(leaf_certificate_id.clone())),
            certificate_attributes: Some(Box::new(leaf_certificate_attributes)),
            ..Attributes::default()
        },
        true,
    );
    if let Object::Certificate(Certificate {
        certificate_value, ..
    }) = &leaf_certificate
    {
        set_certificate_metadata(&mut leaf_attributes, &X509::from_der(certificate_value)?)?;
    }
    // Ensure InitialDate is set for PKCS#12-derived leaf certificate
    if leaf_attributes.initial_date.is_none() {
        leaf_attributes.initial_date = Some(creation_time()?);
    }
    // certificate tags
    let mut leaf_tags = user_tags.clone();
    leaf_tags.insert(SYSTEM_TAG_CERTIFICATE.to_owned());
    set_certificate_serial_tag(&mut leaf_tags, &leaf_serial);
    leaf_attributes.set_tags(kms.vendor_id(), leaf_tags)?;

    // Add links to the leaf certificate
    // add private key link to certificate
    // (the KMIP spec is unclear whether there should be a LinkType::PrivateKeyLink)
    leaf_attributes.set_link(
        LinkType::PrivateKeyLink,
        LinkedObjectIdentifier::TextString(private_key_id.clone()),
    );
    // Add public key link to certificate
    leaf_attributes.set_link(
        LinkType::PublicKeyLink,
        LinkedObjectIdentifier::TextString(public_key_id.clone()),
    );

    // add parent link to certificate
    // (according to the KMIP spec, this would be LinkType::CertificateLink)
    if let Some((parent_id, _, _)) = chain.first() {
        leaf_attributes.set_link(
            LinkType::CertificateLink,
            LinkedObjectIdentifier::TextString(parent_id.clone()),
        );
    }

    debug!(
        "Importing leaf certificate with attributes: {}",
        leaf_attributes
    );

    operations.push(single_operation(
        leaf_attributes.get_tags(kms.vendor_id()),
        replace_existing,
        leaf_certificate,
        leaf_attributes,
        leaf_certificate_id,
        user,
    ));

    let mut parent_certificate_id: Option<String> = None;
    for (chain_certificate_uid, chain_certificate, chain_certificate_attributes) in
        chain.into_iter().rev()
    // reverse the chain to have the root first
    {
        let chain_serial = chain_certificate_attributes
            .certificate_subject_serial_number
            .clone();
        let mut chain_attributes = request_attributes.clone();
        // Add links to the chain certificate
        chain_attributes.merge(
            &Attributes {
                certificate_type: Some(CertificateType::X509),
                key_format_type: Some(KeyFormatType::X509),
                object_type: Some(ObjectType::Certificate),
                unique_identifier: Some(UniqueIdentifier::TextString(
                    chain_certificate_uid.clone(),
                )),
                certificate_attributes: Some(Box::new(chain_certificate_attributes)),
                ..Attributes::default()
            },
            true,
        );
        if let Object::Certificate(Certificate {
            certificate_value, ..
        }) = &chain_certificate
        {
            // The request attributes describe the imported PKCS#12 (its leaf), not a CA above it
            reset_certificate_metadata(&mut chain_attributes, &X509::from_der(certificate_value)?)?;
        }
        // Ensure InitialDate is set for PKCS#12-derived chain certificate
        if chain_attributes.initial_date.is_none() {
            chain_attributes.initial_date = Some(creation_time()?);
        }
        // certificate tags
        let mut chain_tags = user_tags.clone();
        chain_tags.insert(SYSTEM_TAG_CERTIFICATE.to_owned());
        set_certificate_serial_tag(&mut chain_tags, &chain_serial);
        chain_attributes.set_tags(kms.vendor_id(), chain_tags)?;

        if let Some(parent_certificate_id) = parent_certificate_id {
            // add parent link to certificate
            // (according to the KMIP spec, this would be LinkType::CertificateLink)
            chain_attributes.set_link(
                LinkType::CertificateLink,
                LinkedObjectIdentifier::TextString(parent_certificate_id),
            );
        }
        operations.push(single_operation(
            chain_attributes.get_tags(kms.vendor_id()),
            true,
            chain_certificate,
            chain_attributes,
            chain_certificate_uid.clone(),
            user,
        ));
        parent_certificate_id = Some(chain_certificate_uid);
    }

    // return the private key
    Ok((private_key_id, operations))
}

pub(super) async fn process_secret_data(
    kms: &KMS,
    request: Import,
    user: &UserId,
) -> Result<(String, Vec<AtomicOperation>), KmsError> {
    trace!("import secret_data: uid={}", request.unique_identifier);
    // check if the object will be replaced if it already exists
    let replace_existing = request.replace_existing.unwrap_or(false);

    // Generate a new UID if none is provided.
    let uid = match request.unique_identifier {
        UniqueIdentifier::TextString(s) if !s.is_empty() => s,
        _ => Uuid::new_v4().to_string(),
    };

    let mut object = request.object;
    // Unwrap the Object if required.
    if request.key_wrap_type == Some(KeyWrapType::NotWrapped) {
        Box::pin(unwrap_object(&mut object, kms, user)).await?;
    }

    // Tag the object as a secret data
    let mut tags = recover_tags(kms.vendor_id(), &request.attributes, &object);
    tags.insert(SYSTEM_TAG_SECRET_DATA.to_owned());

    // Request attributes will hold the final attributes of the object.
    let mut attributes = request.attributes;
    // force the object type to be SecretData
    attributes.object_type = Some(ObjectType::SecretData);
    // set the unique identifier
    attributes.unique_identifier = Some(UniqueIdentifier::TextString(uid.clone()));

    // set the tags in the attributes
    attributes.set_tags(kms.vendor_id(), &tags)?;
    // merge the object attributes with the request attributes without overwriting
    // This will recover existing links, for instance
    if let Ok(object_attributes) = object.key_block()?.attributes() {
        attributes.merge(object_attributes, false);
    }

    // Ensure InitialDate is set for imported secret data
    if attributes.initial_date.is_none() {
        attributes.initial_date = Some(creation_time()?);
    }

    // On registration, the server SHALL create the AlwaysSensitive attribute
    // (KMIP 2.1 §4.3) when the client did not provide one.
    if attributes.always_sensitive.is_none() {
        attributes.initialize_always_sensitive();
    }
    attributes.reset_usage_limits_count();
    attributes.initialize_never_extractable();

    // force the usage mask to unrestricted if not in FIPS mode
    default_usage_mask_unrestricted(&mut attributes);

    // Replace updated attributes in the object structure.
    if let Ok(key_block) = object.key_block_mut()
        && let Some(KeyValue::Structure {
            attributes: attrs, ..
        }) = key_block.key_value.as_mut()
    {
        *attrs = Some(Box::new(attributes.clone()));
    }

    // Wrap the object if requested by the user or on the server params
    Box::pin(wrap_and_cache(
        kms,
        user,
        &UniqueIdentifier::TextString(uid.clone()),
        &mut object,
    ))
    .await?;
    // If the object was wrapped, record the WrappingKeyLink in the stored attributes
    // so KMIP GetAttributes returns it correctly (KMIP 2.1 §4.31 Link).
    object.copy_wrapping_key_link_to(&mut attributes);

    Ok((
        uid.clone(),
        vec![single_operation(
            tags,
            replace_existing,
            object,
            attributes,
            uid,
            user,
        )],
    ))
}
pub(super) async fn process_pgp_key(
    kms: &KMS,
    request: Import,
    user: &UserId,
) -> Result<(String, Vec<AtomicOperation>), KmsError> {
    trace!("import pgp_key: uid={}", request.unique_identifier);
    let replace_existing = request.replace_existing.unwrap_or(false);

    let uid = match request.unique_identifier {
        UniqueIdentifier::TextString(s) if !s.is_empty() => s,
        _ => Uuid::new_v4().to_string(),
    };

    let mut object = request.object;
    if request.key_wrap_type == Some(KeyWrapType::NotWrapped) {
        Box::pin(unwrap_object(&mut object, kms, user)).await?;
    }

    let mut tags = recover_tags(kms.vendor_id(), &request.attributes, &object);
    tags.insert(SYSTEM_TAG_PGP_KEY.to_owned());

    let mut attributes = request.attributes;
    attributes.object_type = Some(ObjectType::PGPKey);
    attributes.unique_identifier = Some(UniqueIdentifier::TextString(uid.clone()));

    pgp_ops::pgp_normalize_for_import(&mut object, &mut attributes)?;

    attributes.set_tags(kms.vendor_id(), &tags)?;
    if let Ok(object_attributes) = object.key_block()?.attributes() {
        attributes.merge(object_attributes, false);
    }

    if attributes.initial_date.is_none() {
        attributes.initial_date = Some(creation_time()?);
    }

    if attributes.always_sensitive.is_none() {
        attributes.initialize_always_sensitive();
    }
    attributes.reset_usage_limits_count();
    attributes.initialize_never_extractable();

    if let Ok(key_block) = object.key_block_mut()
        && let Some(KeyValue::Structure {
            attributes: attrs, ..
        }) = key_block.key_value.as_mut()
    {
        *attrs = Some(Box::new(attributes.clone()));
    }

    Box::pin(wrap_and_cache(
        kms,
        user,
        &UniqueIdentifier::TextString(uid.clone()),
        &mut object,
    ))
    .await?;
    object.copy_wrapping_key_link_to(&mut attributes);

    Ok((
        uid.clone(),
        vec![single_operation(
            tags,
            replace_existing,
            object,
            attributes,
            uid,
            user,
        )],
    ))
}

pub(super) fn process_opaque_object(
    vendor_id: &str,
    request: Import,
    user: &UserId,
) -> Result<(String, Vec<AtomicOperation>), KmsError> {
    trace!("import opaque_object: uid={}", request.unique_identifier);
    // check if the object will be replaced if it already exists
    let replace_existing = request.replace_existing.unwrap_or(false);

    // Generate a new UID if none is provided.
    let uid = match request.unique_identifier {
        UniqueIdentifier::TextString(s) if !s.is_empty() => s,
        _ => Uuid::new_v4().to_string(),
    };

    // Tag the object as a opaque object
    let mut tags = recover_tags(vendor_id, &request.attributes, &request.object);
    tags.insert(SYSTEM_TAG_OPAQUE_OBJECT.to_owned());

    // Request attributes will hold the final attributes of the object.
    let mut attributes = request.attributes;
    // force the object type to be OpaqueObject
    attributes.object_type = Some(ObjectType::OpaqueObject);
    // KMIP 2.1 §4.37: the server sets the Opaque Data Type from the object; an imported value wins
    if attributes.opaque_data_type.is_none()
        && let Object::OpaqueObject(opaque) = &request.object
    {
        attributes.opaque_data_type = Some(opaque.opaque_data_type);
    }
    // set the unique identifier
    attributes.unique_identifier = Some(UniqueIdentifier::TextString(uid.clone()));

    // set the tags in the attributes
    attributes.set_tags(vendor_id, &tags)?;

    Ok((
        uid.clone(),
        vec![single_operation(
            tags,
            replace_existing,
            request.object,
            attributes,
            uid,
            user,
        )],
    ))
}

/// Tags embedded in an imported object's own attributes are client-controlled too.
#[cfg(test)]
mod recover_tags_tests {
    use cosmian_kms_server_database::reexport::cosmian_kmip::{
        kmip_0::kmip_types::SecretDataType, kmip_2_1::requests::create_secret_data_kmip_object,
    };

    use super::*;

    #[test]
    fn embedded_system_tags_are_dropped() {
        let mut attributes = Attributes::default();
        attributes
            .set_tags("cosmian", ["_kv::metadata", "_kv::meta::app/key", "mine"])
            .expect("tags are settable");
        let object = create_secret_data_kmip_object(
            "cosmian",
            b"secret",
            SecretDataType::Password,
            &attributes,
        )
        .expect("secret data object is built");
        assert_eq!(
            recover_tags("cosmian", &Attributes::default(), &object),
            HashSet::from(["mine".to_owned()])
        );
    }
}

/// KMIP 2.1 §4.13: Import keeps the Cryptographic Algorithm supplied for an EC key (#1934).
#[cfg(test)]
#[expect(
    clippy::panic_in_result_fn,
    reason = "tests: a panic is the failure signal"
)]
mod ec_algorithm_tests {
    use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::kmip_operations::GetAttributes;
    use openssl::pkey::PKey;

    use super::*;
    use crate::tests::{test_utils::test_kms, x509_fixtures::p256_key};

    /// `key` as a PKCS#8 private key or an SPKI public key, with `algorithm` in its Key Block
    /// and no embedded attributes.
    fn ec_key_object(
        key: &PKey<openssl::pkey::Private>,
        private: bool,
        algorithm: Option<CryptographicAlgorithm>,
    ) -> KResult<Object> {
        let mut object = if private {
            openssl_private_key_to_kmip(key, KeyFormatType::PKCS8, None)?
        } else {
            openssl_public_key_to_kmip(
                &PKey::public_key_from_der(&key.public_key_to_der()?)?,
                KeyFormatType::PKCS8,
                None,
            )?
        };
        let key_block = object.key_block_mut()?;
        key_block.cryptographic_algorithm = algorithm;
        if let Some(KeyValue::Structure { attributes, .. }) = key_block.key_value.as_mut() {
            *attributes = None;
        }
        Ok(object)
    }

    /// Imports `object` under `uid` (replacing it) with `algorithm` in the Attributes and
    /// returns the stored Cryptographic Algorithm.
    async fn import_and_read(
        kms: &KMS,
        uid: &str,
        object: Object,
        algorithm: Option<CryptographicAlgorithm>,
    ) -> KResult<Option<CryptographicAlgorithm>> {
        let user = UserId::from("ec-import@example.com");
        let object_type = object.object_type();
        kms.import(
            Import {
                unique_identifier: UniqueIdentifier::TextString(uid.to_owned()),
                object_type,
                replace_existing: Some(true),
                key_wrap_type: None,
                attributes: Attributes {
                    cryptographic_algorithm: algorithm,
                    cryptographic_usage_mask: Some(CryptographicUsageMask::Sign),
                    ..Attributes::default()
                },
                object,
            },
            &user,
        )
        .await?;
        Ok(kms
            .get_attributes(GetAttributes::from(uid.to_owned()), &user)
            .await?
            .attributes
            .cryptographic_algorithm)
    }

    /// Separate Imports of a P-256 private key and its public key keep EC or ECDSA, also when
    /// an Import replaces the key with another value.
    #[tokio::test]
    async fn import_ec_pair_keeps_the_supplied_algorithm() -> KResult<()> {
        let kms = test_kms().await?;
        let key = p256_key();
        for private in [true, false] {
            let uid = format!("ec-import-{private}");
            for algorithm in [
                CryptographicAlgorithm::EC,
                CryptographicAlgorithm::ECDSA,
                CryptographicAlgorithm::EC,
            ] {
                let object = ec_key_object(&key, private, None)?;
                assert_eq!(
                    import_and_read(&kms, &uid, object, Some(algorithm)).await?,
                    Some(algorithm),
                    "private: {private}"
                );
            }
        }
        // No Attributes algorithm: the Key Block one is kept.
        let ecdsa = Some(CryptographicAlgorithm::ECDSA);
        let object = ec_key_object(&key, false, ecdsa)?;
        assert_eq!(
            import_and_read(&kms, "ec-import-kb", object, None).await?,
            ecdsa
        );
        Ok(())
    }
}

#[cfg(all(test, feature = "non-fips"))]
#[expect(
    clippy::panic_in_result_fn,
    reason = "tests: a panic is the failure signal"
)]
mod tests {
    use cosmian_kms_client_utils::import_utils::build_private_key_from_der_bytes;
    use openssl::{
        asn1::Asn1Time, hash::MessageDigest, pkcs12::Pkcs12, pkey::PKey, rsa::Rsa,
        x509::X509NameBuilder,
    };
    use zeroize::Zeroizing;

    use super::*;
    use crate::tests::test_utils::test_kms;

    /// Import a self-signed RSA certificate and its key as a PKCS#12 with the given user tags;
    /// returns the UID of the private key.
    async fn import_test_pkcs12(kms: &KMS, tags: &[&str]) -> KResult<String> {
        import_pkcs12(kms, &PKey::from_rsa(Rsa::generate(2048)?)?, tags, None).await
    }

    /// Import a self-signed certificate of `key` and `key` as a PKCS#12 with the given user tags
    /// and Cryptographic Algorithm; returns the UID of the private key.
    async fn import_pkcs12(
        kms: &KMS,
        key: &PKey<openssl::pkey::Private>,
        tags: &[&str],
        algorithm: Option<CryptographicAlgorithm>,
    ) -> KResult<String> {
        let mut name = X509NameBuilder::new()?;
        name.append_entry_by_text("CN", "p12")?;
        let name = name.build();
        let mut cert = X509::builder()?;
        cert.set_version(2)?;
        cert.set_subject_name(&name)?;
        cert.set_issuer_name(&name)?;
        cert.set_pubkey(key)?;
        let (not_before, not_after) = (Asn1Time::days_from_now(0)?, Asn1Time::days_from_now(1)?);
        cert.set_not_before(&not_before)?;
        cert.set_not_after(&not_after)?;
        cert.sign(key, MessageDigest::sha256())?;
        let p12 = Pkcs12::builder()
            .name("p12")
            .pkey(key)
            .cert(&cert.build())
            .build2("secret")?;

        let mut attributes = Attributes {
            cryptographic_algorithm: algorithm,
            ..Attributes::default()
        };
        attributes.set_link(
            LinkType::PKCS12PasswordLink,
            LinkedObjectIdentifier::TextString("secret".to_owned()),
        );
        attributes.set_tags(kms.vendor_id(), tags.iter().copied())?;
        let sk_uid = kms
            .import(
                Import {
                    unique_identifier: UniqueIdentifier::TextString(String::new()),
                    object_type: ObjectType::PrivateKey,
                    replace_existing: None,
                    key_wrap_type: None,
                    attributes,
                    object: build_private_key_from_der_bytes(
                        KeyFormatType::PKCS12,
                        Zeroizing::new(p12.to_der()?),
                    ),
                },
                &UserId::from("p12_importer"),
            )
            .await?
            .unique_identifier
            .to_string();
        Ok(sk_uid)
    }

    /// A PKCS#12 import must not let the caller set system tags (such as the
    /// `_enrolled_serial:` index trusted by the enrollment renewal check) on the objects it
    /// creates. Non-FIPS only: the FIPS provider has no PKCS12KDF to compute or check the MAC.
    #[tokio::test]
    async fn pkcs12_import_drops_system_tags() -> KResult<()> {
        let kms = test_kms().await?;
        let sk_uid = import_test_pkcs12(&kms, &["_enrolled_serial:ca:01", "mine"]).await?;

        let leaf_uid = sk_uid.strip_suffix(SYSTEM_TAG_PRIVATE_KEY).unwrap();
        for uid in [
            sk_uid.clone(),
            format!("{leaf_uid}{SYSTEM_TAG_PUBLIC_KEY}"),
            leaf_uid.to_owned(),
        ] {
            let tags = kms.database.retrieve_tags(&uid).await?;
            assert!(tags.contains("mine"), "{uid}: {tags:?}");
            assert!(
                !tags.iter().any(|t| t.starts_with("_enrolled")),
                "{uid}: {tags:?}"
            );
        }
        Ok(())
    }

    /// The private key of an imported PKCS#12 points to the public key of its certificate:
    /// `hsm_transport_key` finds the HSM copy of a certificate key through that link.
    #[tokio::test]
    async fn pkcs12_import_links_private_key_to_public_key() -> KResult<()> {
        let kms = test_kms().await?;
        let sk_uid = import_test_pkcs12(&kms, &["mine"]).await?;
        let leaf_uid = sk_uid.strip_suffix(SYSTEM_TAG_PRIVATE_KEY).unwrap();
        let sk = kms
            .database
            .retrieve_object_arc(&sk_uid)
            .await?
            .expect("imported private key");
        assert_eq!(
            sk.attributes()
                .get_link(LinkType::PublicKeyLink)
                .map(|l| l.to_string()),
            Some(format!("{leaf_uid}{SYSTEM_TAG_PUBLIC_KEY}"))
        );
        Ok(())
    }

    /// A PKCS#12 EC import stores the supplied EC or ECDSA for its private and public keys, and
    /// ECDH when no algorithm or a non-EC one is supplied.
    #[tokio::test]
    async fn pkcs12_ec_import_keeps_the_supplied_algorithm() -> KResult<()> {
        let kms = test_kms().await?;
        let key = crate::tests::x509_fixtures::p256_key();
        for (supplied, expected) in [
            (
                Some(CryptographicAlgorithm::ECDSA),
                CryptographicAlgorithm::ECDSA,
            ),
            (Some(CryptographicAlgorithm::EC), CryptographicAlgorithm::EC),
            (None, CryptographicAlgorithm::ECDH),
            (
                Some(CryptographicAlgorithm::RSA),
                CryptographicAlgorithm::ECDH,
            ),
        ] {
            let sk_uid = import_pkcs12(&kms, &key, &[], supplied).await?;
            let leaf_uid = sk_uid.strip_suffix(SYSTEM_TAG_PRIVATE_KEY).unwrap();
            for uid in [sk_uid.clone(), format!("{leaf_uid}{SYSTEM_TAG_PUBLIC_KEY}")] {
                let stored = kms
                    .database
                    .retrieve_object_arc(&uid)
                    .await?
                    .expect("imported key");
                assert_eq!(
                    stored.attributes().cryptographic_algorithm,
                    Some(expected),
                    "{uid} {supplied:?}"
                );
                assert_eq!(
                    stored.object().key_block()?.cryptographic_algorithm,
                    Some(expected),
                    "{uid} {supplied:?}"
                );
            }
        }
        Ok(())
    }

    /// The Certificate Subject items supplied with a PKCS#12 import describe its leaf (Import
    /// keeps supplied values, KMIP 2.1 §6.1.25); each CA certificate of the chain stores its own.
    #[tokio::test]
    async fn pkcs12_chain_certificate_metadata_comes_from_each_certificate() -> KResult<()> {
        let kms = test_kms().await?;
        let ca_key = PKey::from_rsa(Rsa::generate(2048)?)?;
        let leaf_key = PKey::from_rsa(Rsa::generate(2048)?)?;
        let certificate = |cn: &str, key: &PKey<openssl::pkey::Private>, issuer: Option<&X509>| {
            let mut name = X509NameBuilder::new()?;
            name.append_entry_by_text("CN", cn)?;
            let name = name.build();
            let mut cert = X509::builder()?;
            cert.set_version(2)?;
            cert.set_subject_name(&name)?;
            cert.set_issuer_name(issuer.map_or(&*name, |i| i.subject_name()))?;
            cert.set_pubkey(key)?;
            cert.set_not_before(&*Asn1Time::days_from_now(0)?)?;
            cert.set_not_after(&*Asn1Time::days_from_now(1)?)?;
            cert.sign(&ca_key, MessageDigest::sha256())?;
            KResult::Ok(cert.build())
        };
        let ca = certificate("p12 ca", &ca_key, None)?;
        let leaf = certificate("p12 leaf", &leaf_key, Some(&ca))?;
        let mut chain = openssl::stack::Stack::new()?;
        chain.push(ca)?;
        let p12 = Pkcs12::builder()
            .name("p12")
            .pkey(&leaf_key)
            .cert(&leaf)
            .ca(chain)
            .build2("secret")?;
        let mut attributes = Attributes {
            certificate_subject_cn: Some("supplied".to_owned()),
            ..Attributes::default()
        };
        attributes.set_link(
            LinkType::PKCS12PasswordLink,
            LinkedObjectIdentifier::TextString("secret".to_owned()),
        );
        let sk_uid = kms
            .import(
                Import {
                    unique_identifier: UniqueIdentifier::TextString(String::new()),
                    object_type: ObjectType::PrivateKey,
                    replace_existing: None,
                    key_wrap_type: None,
                    attributes,
                    object: build_private_key_from_der_bytes(
                        KeyFormatType::PKCS12,
                        Zeroizing::new(p12.to_der()?),
                    ),
                },
                &UserId::from("p12_importer"),
            )
            .await?
            .unique_identifier
            .to_string();
        let leaf_uid = sk_uid.strip_suffix(SYSTEM_TAG_PRIVATE_KEY).unwrap();
        let stored = |uid: String| {
            let kms = &kms;
            async move {
                KResult::Ok(
                    kms.database
                        .retrieve_object_arc(&uid)
                        .await?
                        .expect("imported certificate")
                        .attributes()
                        .clone(),
                )
            }
        };
        let leaf_attributes = stored(leaf_uid.to_owned()).await?;
        assert_eq!(
            leaf_attributes.certificate_subject_cn.as_deref(),
            Some("supplied")
        );
        let ca_uid = leaf_attributes
            .get_link(LinkType::CertificateLink)
            .expect("leaf links to its CA")
            .to_string();
        let ca_attributes = stored(ca_uid).await?;
        assert_eq!(
            ca_attributes.certificate_subject_cn.as_deref(),
            Some("p12 ca")
        );
        assert_eq!(
            ca_attributes.certificate_issuer_cn.as_deref(),
            Some("p12 ca")
        );
        Ok(())
    }
}
