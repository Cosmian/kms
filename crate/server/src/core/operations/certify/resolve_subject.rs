use std::default::Default;

#[cfg(not(feature = "non-fips"))]
use cosmian_kms_server_database::reexport::cosmian_kmip::{
    kmip_0::kmip_types::CryptographicUsageMask,
    kmip_2_1::{
        extra::fips::{
            FIPS_PRIVATE_ECC_MASK_ECDH, FIPS_PRIVATE_ECC_MASK_SIGN,
            FIPS_PRIVATE_ECC_MASK_SIGN_ECDH, FIPS_PRIVATE_RSA_MASK, FIPS_PUBLIC_ECC_MASK_ECDH,
            FIPS_PUBLIC_ECC_MASK_SIGN, FIPS_PUBLIC_ECC_MASK_SIGN_ECDH, FIPS_PUBLIC_RSA_MASK,
        },
        kmip_types::CryptographicAlgorithm,
    },
};
use cosmian_kms_server_database::reexport::{
    cosmian_kmip::{
        kmip_0::kmip_types::ErrorReason,
        kmip_2_1::{
            KmipOperation,
            extra::tagging::SYSTEM_TAG_PUBLIC_KEY,
            kmip_attributes::Attributes,
            kmip_objects::{Object, ObjectType},
            kmip_operations::{Certify, CreateKeyPair},
            kmip_types::{
                CertificateAttributes, CertificateRequestType, LinkType, UniqueIdentifier,
            },
        },
    },
    cosmian_kms_crypto::{
        crypto::KeyPair,
        openssl::{certificate_attributes_to_subject_name, kmip_certificate_to_openssl},
    },
    cosmian_kms_interfaces::ObjectWithMetadata,
};
use cosmian_logger::info;
use openssl::x509::X509Req;

use super::subject::{KeyPairData, Subject};
use crate::{
    core::{
        KMS,
        operations::{create_key_pair::spawn_generate_key_pair, disable_key::ensure_enabled},
        retrieve_object_utils::retrieve_object_for_operation,
        uid_utils::ObjectHandle,
    },
    error::KmsError,
    kms_bail,
    middlewares::UserId,
    result::KResult,
};

/// Authorize the destination UID that `Certify` will write to.
/// If the object already exists, the caller must own it or have an explicit grant.
/// If the object does not exist, the caller must hold Create rights.
async fn authorize_destination_uid(
    kms: &KMS,
    certificate_id: &UniqueIdentifier,
    user: &UserId,
) -> KResult<()> {
    let uid_str = certificate_id.to_string();
    if uid_str.trim().is_empty() {
        kms_bail!(KmsError::InvalidRequest(
            "Certify: certificate unique_identifier cannot be empty".to_owned()
        ));
    }
    if uid_str == "*" {
        kms_bail!(KmsError::InvalidRequest(
            "'*' is a reserved identifier and cannot be used as an object unique identifier"
                .to_owned()
        ));
    }
    if let Some(existing) = kms
        .database
        .retrieve_objects(ObjectHandle::from(&uid_str))
        .await?
        .values()
        .next()
    {
        if existing.owner() != user {
            kms_bail!(KmsError::Unauthorized(format!(
                "User '{user}' does not own object '{uid_str}' and cannot certify over it"
            )));
        }
        // Certifying over a disabled object would overwrite it and lift the disable.
        ensure_enabled(existing)?;
    } else {
        kms.enforce_create_permission(user).await?;
    }
    Ok(())
}

/// The public key linked to `private_key`, retrieved with the caller's `Certify` rights.
///
/// HSM objects carry no KMIP links: the public key of an HSM private key `<sk>` is `<sk>_pk`.
async fn linked_public_key(
    kms: &KMS,
    private_key: &ObjectWithMetadata,
    user: &UserId,
) -> KResult<ObjectWithMetadata> {
    let public_key_id = private_key
        .attributes()
        .get_link(LinkType::PublicKeyLink)
        .or_else(|| {
            private_key
                .object()
                .attributes()
                .ok()
                .and_then(|a| a.get_link(LinkType::PublicKeyLink))
        })
        .map(|link| link.to_string())
        .or_else(|| {
            ObjectHandle::from(private_key.id())
                .is_hsm()
                .then(|| format!("{}{SYSTEM_TAG_PUBLIC_KEY}", private_key.id()))
        })
        .ok_or_else(|| {
            KmsError::InvalidRequest(format!(
                "Certify: the private key {} has no linked public key to certify",
                private_key.id()
            ))
        })?;
    let public_key = Box::pin(retrieve_object_for_operation(
        ObjectHandle::from(public_key_id.as_str()),
        KmipOperation::Certify,
        kms,
        user,
    ))
    .await?;
    if public_key.object().object_type() != ObjectType::PublicKey {
        kms_bail!(KmsError::InvalidRequest(format!(
            "Certify: the object linked as public key of {} is not a public key",
            private_key.id()
        )));
    }
    Ok(std::sync::Arc::unwrap_or_clone(public_key))
}

#[cfg(not(feature = "non-fips"))]
fn cryptographic_usage_mask_private_key(
    cryptographic_algorithm: CryptographicAlgorithm,
) -> KResult<CryptographicUsageMask> {
    Ok(match cryptographic_algorithm {
        CryptographicAlgorithm::RSA => FIPS_PRIVATE_RSA_MASK,
        CryptographicAlgorithm::ECDH => FIPS_PRIVATE_ECC_MASK_ECDH,
        CryptographicAlgorithm::ECDSA
        | CryptographicAlgorithm::Ed25519
        | CryptographicAlgorithm::Ed448
        | CryptographicAlgorithm::MLDSA_44
        | CryptographicAlgorithm::MLDSA_65
        | CryptographicAlgorithm::MLDSA_87
        | CryptographicAlgorithm::SLHDSA_SHA2_128s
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
        | CryptographicAlgorithm::SLHDSA_SHAKE_256f => FIPS_PRIVATE_ECC_MASK_SIGN,
        CryptographicAlgorithm::EC => FIPS_PRIVATE_ECC_MASK_SIGN_ECDH,
        CryptographicAlgorithm::MLKEM_512
        | CryptographicAlgorithm::MLKEM_768
        | CryptographicAlgorithm::MLKEM_1024
        | CryptographicAlgorithm::X25519MLKEM768 => CryptographicUsageMask::Decrypt,
        c => kms_bail!(KmsError::InvalidRequest(format!(
            "Cryptographic algorithm not supported for private key in FIPS mode: {c}"
        ))),
    })
}

#[cfg(not(feature = "non-fips"))]
fn cryptographic_usage_mask_public_key(
    cryptographic_algorithm: CryptographicAlgorithm,
) -> KResult<CryptographicUsageMask> {
    Ok(match cryptographic_algorithm {
        CryptographicAlgorithm::RSA => FIPS_PUBLIC_RSA_MASK,
        CryptographicAlgorithm::ECDH => FIPS_PUBLIC_ECC_MASK_ECDH,
        CryptographicAlgorithm::ECDSA
        | CryptographicAlgorithm::Ed25519
        | CryptographicAlgorithm::Ed448
        | CryptographicAlgorithm::MLDSA_44
        | CryptographicAlgorithm::MLDSA_65
        | CryptographicAlgorithm::MLDSA_87
        | CryptographicAlgorithm::SLHDSA_SHA2_128s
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
        | CryptographicAlgorithm::SLHDSA_SHAKE_256f => FIPS_PUBLIC_ECC_MASK_SIGN,
        CryptographicAlgorithm::EC => FIPS_PUBLIC_ECC_MASK_SIGN_ECDH,
        CryptographicAlgorithm::MLKEM_512
        | CryptographicAlgorithm::MLKEM_768
        | CryptographicAlgorithm::MLKEM_1024
        | CryptographicAlgorithm::X25519MLKEM768 => CryptographicUsageMask::Encrypt,
        c => kms_bail!(KmsError::InvalidRequest(format!(
            "Cryptographic algorithm not supported for public key in FIPS mode: {c}"
        ))),
    })
}

/// Parse a certificate request of the given type (KMIP 2.1 §6.1.6.1: a bad request is
/// `Invalid_CSR`, CRMF is not supported).
fn parse_csr(
    certificate_request_type: CertificateRequestType,
    certificate_request_value: &[u8],
) -> KResult<X509Req> {
    match certificate_request_type {
        CertificateRequestType::PEM => X509Req::from_pem(certificate_request_value),
        CertificateRequestType::PKCS10 => X509Req::from_der(certificate_request_value),
        CertificateRequestType::CRMF => kms_bail!(KmsError::NotSupported(
            "Certificate Request Type CRMF not supported".to_owned()
        )),
    }
    .map_err(|error| {
        KmsError::Kmip21Error(
            ErrorReason::Invalid_CSR,
            format!("Certify: invalid certificate request: {error}"),
        )
    })
}

/// The subject requested in `attributes`: the standard `Certificate Subject *` attributes
/// (KMIP 2.1 §4.6) merged into the Cosmian `CertificateAttributes`; `None` when neither is set.
/// An item with a different value in each is `Invalid_Field`.
fn requested_subject(attributes: &Attributes) -> KResult<Option<CertificateAttributes>> {
    let mut merged = attributes
        .certificate_attributes
        .clone()
        .unwrap_or_default();
    let mut standard_set = false;
    for (item, standard, vendor) in [
        (
            "CN",
            &attributes.certificate_subject_cn,
            &mut merged.certificate_subject_cn,
        ),
        (
            "O",
            &attributes.certificate_subject_o,
            &mut merged.certificate_subject_o,
        ),
        (
            "OU",
            &attributes.certificate_subject_ou,
            &mut merged.certificate_subject_ou,
        ),
        (
            "Email",
            &attributes.certificate_subject_email,
            &mut merged.certificate_subject_email,
        ),
        (
            "C",
            &attributes.certificate_subject_c,
            &mut merged.certificate_subject_c,
        ),
        (
            "ST",
            &attributes.certificate_subject_st,
            &mut merged.certificate_subject_st,
        ),
        (
            "L",
            &attributes.certificate_subject_l,
            &mut merged.certificate_subject_l,
        ),
        (
            "UID",
            &attributes.certificate_subject_uid,
            &mut merged.certificate_subject_uid,
        ),
        (
            "Serial Number",
            &attributes.certificate_subject_serial_number,
            &mut merged.certificate_subject_serial_number,
        ),
        (
            "Title",
            &attributes.certificate_subject_title,
            &mut merged.certificate_subject_title,
        ),
        (
            "DC",
            &attributes.certificate_subject_dc,
            &mut merged.certificate_subject_dc,
        ),
        (
            "DN Qualifier",
            &attributes.certificate_subject_dn_qualifier,
            &mut merged.certificate_subject_dn_qualifier,
        ),
    ] {
        let Some(standard) = standard else { continue };
        standard_set = true;
        if vendor.is_empty() {
            standard.clone_into(vendor);
        } else if vendor != standard {
            return Err(KmsError::Kmip21Error(
                ErrorReason::Invalid_Field,
                format!(
                    "Certificate Subject {item} differs between CertificateAttributes and the \
                     standard attribute"
                ),
            ));
        }
    }
    Ok((standard_set || attributes.certificate_attributes.is_some()).then_some(*merged))
}

/// Determine the subject of the issued certificate.
/// The subject can be recovered from different sources:
/// - a public key and a subject name
/// - a certificate
/// - a key pair and a subject name
/// - a CSR, passed in the request or as a managed Certificate Request object
pub(crate) async fn get_subject(kms: &KMS, request: &Certify, user: &UserId) -> KResult<Subject> {
    let destination_id = || {
        request
            .attributes
            .as_ref()
            .and_then(|attributes| attributes.unique_identifier.clone())
    };
    // Did the user provide a CSR?
    if let Some(pkcs10_bytes) = request.certificate_request_value.as_ref() {
        // KMIP 2.1 Table 179: the type is REQUIRED when the request is present
        let certificate_request_type = request.certificate_request_type.ok_or_else(|| {
            KmsError::Kmip21Error(
                ErrorReason::Invalid_Field,
                "Certify: Certificate Request Type is required with a Certificate Request"
                    .to_owned(),
            )
        })?;
        let x509_req = parse_csr(certificate_request_type, pkcs10_bytes)?;
        let certificate_id = destination_id().unwrap_or_default();
        authorize_destination_uid(kms, &certificate_id, user).await?;
        // see if there is a link to a private key (in case of self-signed cert)
        return Ok(Subject::X509Req(certificate_id, x509_req));
    }

    // no CSR provided. Was the reference to an existing certificate or public key provided?
    let public_key = if let Some(request_id) = &request.unique_identifier {
        if let Ok(owm) = Box::pin(retrieve_object_for_operation(
            ObjectHandle::from(&request_id.to_string()),
            KmipOperation::Certify,
            kms,
            user,
        ))
        .await
        {
            let object_type = owm.object().object_type();
            match object_type {
                // If the user passed a managed Certificate Request, certify it
                ObjectType::CertificateRequest => {
                    let Object::CertificateRequest(csr) = owm.object() else {
                        kms_bail!(KmsError::Kmip21Error(
                            ErrorReason::Invalid_Object_Type,
                            format!("Certify: object {request_id} is not a Certificate Request"),
                        ))
                    };
                    let x509_req =
                        parse_csr(csr.certificate_request_type, &csr.certificate_request_value)?;
                    let certificate_id = destination_id().unwrap_or_default();
                    authorize_destination_uid(kms, &certificate_id, user).await?;
                    return Ok(Subject::X509Req(certificate_id, x509_req));
                }
                // If the user passed a certificate, attempt to renew it
                ObjectType::Certificate => {
                    let certificate_id = destination_id().unwrap_or_else(|| request_id.clone());
                    authorize_destination_uid(kms, &certificate_id, user).await?;
                    let db_tags = kms.database.retrieve_tags(owm.id()).await?;
                    return Ok(Subject::Certificate(
                        certificate_id,
                        kmip_certificate_to_openssl(owm.object())?,
                        Box::new(owm.attributes().to_owned()),
                        db_tags,
                    ));
                }
                // If the user passed a public key, it is a new certificate signing this public key
                ObjectType::PublicKey => Some(std::sync::Arc::unwrap_or_clone(owm)),
                // A private key (e.g. the ID Placeholder after CreateKeyPair): certify the
                // public key of its pair.
                ObjectType::PrivateKey => Some(linked_public_key(kms, &owm, user).await?),
                // The sensitive-HSM RSA private key stub is SymmetricKey-shaped but carries
                // `PrivateKey` in its attributes
                _ if ObjectHandle::from(owm.id()).is_hsm()
                    && owm.attributes().object_type == Some(ObjectType::PrivateKey) =>
                {
                    Some(linked_public_key(kms, &owm, user).await?)
                }
                x => {
                    return Err(KmsError::Kmip21Error(
                        ErrorReason::Invalid_Object_Type,
                        format!("Invalid Certify request for object type {x:?}"),
                    ));
                }
            }
        } else {
            return Err(KmsError::ItemNotFound(request_id.to_string()));
        }
    } else {
        None
    };

    // This is a request based on a Subject Name
    let attributes = request.attributes.as_ref().ok_or_else(|| {
        KmsError::InvalidRequest(
            "Certify from Subject: the attributes specifying the the subject name are missing"
                .to_owned(),
        )
    })?;
    let subject_name = certificate_attributes_to_subject_name(
        &requested_subject(attributes)?.ok_or_else(|| {
            KmsError::InvalidRequest(
                "Certify from Subject: the subject name is not found in the attributes".to_owned(),
            )
        })?,
    )?;

    // If we have a public key, we can create a certificate from it
    if let Some(mut public_key) = public_key {
        // The public key may be stored in wrapped form (e.g. when using a KEK).
        // Unwrap it before using it for certificate creation.
        let unwrapped_object =
            Box::pin(kms.get_unwrapped(public_key.id(), public_key.object(), user)).await?;
        public_key.set_object(unwrapped_object);
        let certificate_id = attributes.unique_identifier.clone().unwrap_or_default();
        authorize_destination_uid(kms, &certificate_id, user).await?;
        return Ok(Subject::PublicKeyAndSubjectName(
            certificate_id,
            Box::new(public_key),
            subject_name,
        ));
    }

    // If we do not have a public key, we need to create a key pair

    // For creation of an object, check that user has create access-right
    // The `Create` right implicitly grants permission for Create, Import, and Register operations.
    kms.enforce_create_permission(user).await?;

    let sk_uid = UniqueIdentifier::default();
    let pk_uid = UniqueIdentifier::default();
    info!("Creating key pair for certification - private key: {sk_uid}, public key: {pk_uid}");
    let key_pair = Box::pin(generate_certify_key_pair(kms, attributes, &sk_uid, &pk_uid)).await?;
    info!("Key pair created for certification");

    let certificate_id = attributes.unique_identifier.clone().unwrap_or_default();
    authorize_destination_uid(kms, &certificate_id, user).await?;

    Ok(Subject::KeypairAndSubjectName(
        certificate_id,
        Box::new(KeyPairData {
            private_key_id: sk_uid,
            private_key_object: key_pair.private_key().to_owned(),
            private_key_tags: key_pair
                .private_key()
                .attributes()?
                .get_tags(kms.vendor_id()),
            public_key_id: pk_uid,
            public_key_object: key_pair.public_key().to_owned(),
            public_key_tags: key_pair
                .public_key()
                .attributes()?
                .get_tags(kms.vendor_id()),
        }),
        subject_name,
    ))
}

/// FIPS: each key of the pair gets the FIPS usage mask of the requested algorithm, which
/// `attributes` must therefore name.
#[cfg(not(feature = "non-fips"))]
async fn generate_certify_key_pair(
    kms: &KMS,
    attributes: &Attributes,
    sk_uid: &UniqueIdentifier,
    pk_uid: &UniqueIdentifier,
) -> KResult<KeyPair> {
    let cryptographic_algorithm = attributes.cryptographic_algorithm.ok_or_else(|| {
        KmsError::InvalidRequest(
            "Keypair creation: the cryptographic algorithm is missing".to_owned(),
        )
    })?;
    let private_attributes = Attributes {
        cryptographic_usage_mask: Some(cryptographic_usage_mask_private_key(
            cryptographic_algorithm,
        )?),
        ..Default::default()
    };
    let public_attributes = Attributes {
        cryptographic_usage_mask: Some(cryptographic_usage_mask_public_key(
            cryptographic_algorithm,
        )?),
        ..Default::default()
    };
    spawn_certify_key_pair(
        kms,
        attributes,
        (Some(private_attributes), Some(public_attributes)),
        sk_uid,
        pk_uid,
    )
    .await
}

/// Non-FIPS: Create Key Pair derives the usage mask of each key.
#[cfg(feature = "non-fips")]
async fn generate_certify_key_pair(
    kms: &KMS,
    attributes: &Attributes,
    sk_uid: &UniqueIdentifier,
    pk_uid: &UniqueIdentifier,
) -> KResult<KeyPair> {
    spawn_certify_key_pair(kms, attributes, (None, None), sk_uid, pk_uid).await
}

/// Generate the key pair of a Certify request from its `attributes`, without the Certificate
/// Subject/Issuer items: KMIP 2.1 §4.6, they describe the certificate, not its key pair.
async fn spawn_certify_key_pair(
    kms: &KMS,
    attributes: &Attributes,
    (private_key_attributes, public_key_attributes): (Option<Attributes>, Option<Attributes>),
    sk_uid: &UniqueIdentifier,
    pk_uid: &UniqueIdentifier,
) -> KResult<KeyPair> {
    let mut common_attributes = attributes.to_owned();
    for (_, value) in common_attributes.certificate_names_mut() {
        *value = None;
    }
    let request = CreateKeyPair {
        common_attributes: Some(common_attributes),
        private_key_attributes,
        public_key_attributes,
        ..Default::default()
    };
    spawn_generate_key_pair(kms, request, sk_uid.to_string(), pk_uid.to_string()).await
}
