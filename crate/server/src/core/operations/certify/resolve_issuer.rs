use std::sync::Arc;

use cosmian_kms_server_database::reexport::{
    cosmian_kmip::{
        kmip_0::kmip_types::State,
        kmip_2_1::{
            KmipOperation,
            extra::tagging::SYSTEM_TAG_PUBLIC_KEY,
            kmip_attributes::Attributes,
            kmip_objects::{Object, ObjectType},
            kmip_operations::Certify,
            kmip_types::{LinkType, LinkedObjectIdentifier, UniqueIdentifier},
        },
    },
    cosmian_kms_crypto::openssl::{kmip_certificate_to_openssl, kmip_private_key_to_openssl},
    cosmian_kms_interfaces::ObjectWithMetadata,
};
use cosmian_logger::{debug, trace};
use openssl::pkey::{PKey, Public};

use super::{
    issuer::{Issuer, IssuerKey},
    rfc9935,
    subject::Subject,
    template::CertTemplate,
};
use crate::{
    core::{
        KMS,
        certificate::{
            oracle_signing::OracleSigningKey, retrieve_issuer_private_key_and_certificate,
        },
        operations::algorithm_policy::{
            enforce_kmip_algorithm_policy_for_public_key,
            enforce_kmip_algorithm_policy_for_retrieved_key,
        },
        retrieve_object_utils::retrieve_object_for_operation,
        uid_utils::ObjectHandle,
    },
    error::KmsError,
    kms_bail,
    middlewares::UserId,
    result::KResult,
};

/// Verify that the issuer private key is in the Active state before signing.
///
/// KMIP §4.57 mandates that a Deactivated key **SHALL NOT** be used for applying
/// cryptographic protection (including signing). Using a non-Active issuer key
/// to sign a certificate violates this constraint.
fn ensure_issuer_key_active(private_key: &ObjectWithMetadata) -> KResult<()> {
    if private_key.state() != State::Active {
        return Err(KmsError::InvalidRequest(format!(
            "Certify: the issuer private key '{}' is in state '{}' — only Active keys may sign \
             certificates",
            private_key.id(),
            private_key.state()
        )));
    }
    Ok(())
}

/// Determine the issuer of the issued certificate.
/// The issuer can be recovered from different sources or be self-signed.
pub(crate) async fn get_issuer<'a>(
    subject: &'a Subject,
    kms: &KMS,
    request: &Certify,
    user: &UserId,
) -> KResult<Issuer<'a>> {
    let (issuer_certificate_id, issuer_private_key_id) =
        request
            .attributes
            .as_ref()
            .map_or((None, None), |attributes| {
                // Retrieve the issuer certificate id if provided
                let issuer_certificate_id = attributes.get_link(LinkType::CertificateLink);
                // Retrieve the issuer private key id if provided
                let issuer_private_key_id = attributes.get_link(LinkType::PrivateKeyLink);
                (issuer_certificate_id, issuer_private_key_id)
            });

    // Debug logging
    if let Some(id) = &issuer_certificate_id {
        trace!("Issuer certificate id: {}", id);
    } else {
        trace!("No issuer certificate id provided");
    }
    if let Some(id) = &issuer_private_key_id {
        trace!("Issuer private key id: {}", id);
    } else {
        trace!("No issuer private key id provided");
    }

    // KMIP 2.1 §6.1.6: a CSR need not name its issuer; the configured default CA then signs it,
    // through the same retrieval, permission and policy checks as an explicit CertificateLink.
    let default_ca_uid = if issuer_certificate_id.is_none() && issuer_private_key_id.is_none() {
        let Some(uid) = kms
            .params
            .kmip_policy
            .certify_default_ca_uid
            .as_deref()
            .filter(|_| matches!(subject, Subject::X509Req(..)))
        else {
            // If no issuer is provided, the subject is self-signed
            return Box::pin(issuer_for_self_signed_certificate(subject, kms, user)).await;
        };
        debug!(
            "Certify: no issuer link on the certificate request, signing with the default CA \
             '{uid}'"
        );
        Some(uid)
    } else {
        None
    };
    // Bind the link identifiers to locals so the borrowed `ObjectHandle`s outlive the call.
    let issuer_private_key_id = issuer_private_key_id.map(|id| id.to_string());
    let issuer_certificate_id = issuer_certificate_id
        .map(|id| id.to_string())
        .or_else(|| default_ca_uid.map(str::to_owned));
    let (issuer_private_key, issuer_certificate) = retrieve_issuer_private_key_and_certificate(
        issuer_private_key_id.as_ref().map(ObjectHandle::from),
        issuer_certificate_id.as_ref().map(ObjectHandle::from),
        kms,
        user,
    )
    .await
    .map_err(|e| {
        // Name the setting, keep the error kind (Object_Not_Found does not tell a user without
        // a grant whether the CA exists).
        let Some(uid) = default_ca_uid else {
            return e;
        };
        let context =
            |m: String| format!("Certify: default CA `[kmip] certify_default_ca_uid` '{uid}': {m}");
        match e {
            KmsError::Kmip21Error(reason, m) => KmsError::Kmip21Error(reason, context(m)),
            KmsError::InvalidRequest(m) => KmsError::InvalidRequest(context(m)),
            e => e,
        }
    })?;
    // KMIP §4.57: Deactivated keys SHALL NOT be used for signing.
    ensure_issuer_key_active(&issuer_private_key)?;
    // Non-sensitive HSM keys are returned exported, sensitive ones as metadata stubs; either way
    // an HSM key always signs through the oracle, so the retrieved-key check is skipped and the
    // policy is enforced on the issuer public key below.
    if !ObjectHandle::from(issuer_private_key.id()).is_hsm() {
        enforce_kmip_algorithm_policy_for_retrieved_key(
            &kms.params,
            "Certify",
            issuer_private_key.id(),
            &issuer_private_key,
        )?;
    }
    let issuer_x509 = kmip_certificate_to_openssl(issuer_certificate.object())?;
    let issuer_key = Box::pin(load_issuer_key(
        kms,
        &issuer_private_key,
        issuer_x509.public_key()?,
        user,
    ))
    .await?;
    // The retrieved-key check trusts KMIP attributes, which may be absent (PKCS#8 import): also
    // check the real key material. HSM keys have no loaded material: the policy is checked on the
    // issuer certificate's public key.
    match &issuer_key {
        IssuerKey::Local(key) => enforce_kmip_algorithm_policy_for_public_key(
            &kms.params,
            "Certify",
            key,
            issuer_private_key.object().attributes().ok(),
        )?,
        IssuerKey::Oracle(key) => enforce_kmip_algorithm_policy_for_public_key(
            &kms.params,
            "Certify",
            &key.public_key,
            issuer_private_key.object().attributes().ok(),
        )?,
    }
    let profile = Box::pin(issuer_profile(
        kms,
        &issuer_private_key,
        &[issuer_certificate.id()],
    ))
    .await?;
    Ok(Issuer::PrivateKeyAndCertificate(
        UniqueIdentifier::TextString(issuer_certificate.id().to_owned()),
        issuer_key,
        issuer_x509,
        profile,
    ))
}

/// The issuance profile bound to the tags of the issuer private key, of the certificates
/// `certificate_ids`, of the certificates linked from the key (`CertificateLink`,
/// `PKCS12CertificateLink`) and of every certificate whose `PrivateKeyLink` is the key
/// (`[issuer_profiles]`, or the CA key label of a Vault PKI mount), if any.
///
/// # Errors
/// Fails closed: when the tags cannot be read, or select two different profiles.
async fn issuer_profile(
    kms: &KMS,
    private_key: &ObjectWithMetadata,
    certificate_ids: &[&str],
) -> KResult<Option<Arc<CertTemplate>>> {
    let profiles = &kms.params.issuer_profiles;
    if profiles.is_empty() {
        return Ok(None);
    }
    // The binding must not depend on the certificate the caller names: a copy of the CA
    // certificate imported untagged would lift it. Every certificate of the key counts too,
    // whoever owns it.
    let mut certificates_of_key = Attributes {
        object_type: Some(ObjectType::Certificate),
        ..Attributes::default()
    };
    certificates_of_key.set_link(
        LinkType::PrivateKeyLink,
        LinkedObjectIdentifier::TextString(private_key.id().to_owned()),
    );
    let mut linked: Vec<String> = kms
        .database
        .find_all(Some(&certificates_of_key), None, kms.vendor_id())
        .await?
        .into_iter()
        .map(|(uid, ..)| uid)
        .collect();
    linked.extend(
        [LinkType::CertificateLink, LinkType::PKCS12CertificateLink]
            .into_iter()
            .filter_map(|link| private_key.attributes().get_link(link))
            .map(|id| id.to_string()),
    );
    let uids = std::iter::once(private_key.id())
        .chain(certificate_ids.iter().copied())
        .chain(linked.iter().map(String::as_str));
    let mut found: Option<&Arc<CertTemplate>> = None;
    for uid in uids {
        for tag in kms.database.retrieve_tags(uid).await? {
            let Some(profile) = profiles.get(&tag) else {
                continue;
            };
            if let Some(other) = found.filter(|other| other.name != profile.name) {
                return Err(KmsError::InvalidRequest(format!(
                    "Certify: the tags of the issuer select two issuance profiles ('{}' and '{}')",
                    other.name, profile.name
                )));
            }
            found = Some(profile);
        }
    }
    Ok(found.cloned())
}

/// Load the issuer signing key: in memory for database keys, by reference for HSM keys
/// (which may be non-extractable and must never be exported).
pub(crate) async fn load_issuer_key(
    kms: &KMS,
    private_key: &ObjectWithMetadata,
    issuer_public_key: PKey<Public>,
    user: &UserId,
) -> KResult<IssuerKey> {
    if let Some(key) = OracleSigningKey::for_hsm_uid(private_key.id(), issuer_public_key)? {
        return Ok(IssuerKey::Oracle(key));
    }
    // The private key may be stored in wrapped form (e.g. with a server KEK): unwrap it first.
    let unwrapped =
        Box::pin(kms.get_unwrapped(private_key.id(), private_key.object(), user)).await?;
    Ok(IssuerKey::Local(kmip_private_key_to_openssl(&unwrapped)?))
}

/// Link to the private key of `public_key`. HSM objects carry no KMIP links: the private key of
/// an HSM public key `<sk>_pk` is `<sk>`.
pub(super) fn private_key_link_of(
    public_key: &ObjectWithMetadata,
) -> Option<LinkedObjectIdentifier> {
    public_key
        .attributes()
        .get_link(LinkType::PrivateKeyLink)
        .or_else(|| {
            public_key
                .id()
                .strip_suffix(SYSTEM_TAG_PUBLIC_KEY)
                .filter(|_| ObjectHandle::from(public_key.id()).is_hsm())
                .map(|sk_uid| LinkedObjectIdentifier::TextString(sk_uid.to_owned()))
        })
}

async fn fetch_object_from_attributes(
    link_type: LinkType,
    kms: &KMS,
    attributes: &Attributes,
    user: &UserId,
) -> KResult<Option<Arc<ObjectWithMetadata>>> {
    if let Some(object_id) = attributes.get_link(link_type) {
        let object = Box::pin(retrieve_object_for_operation(
            ObjectHandle::from(&object_id.to_string()),
            KmipOperation::Certify,
            kms,
            user,
        ))
        .await?;
        return Ok(Some(object));
    }
    Ok(None)
}

async fn issuer_for_self_signed_certificate<'a>(
    subject: &'a Subject,
    kms: &KMS,
    user: &UserId,
) -> KResult<Issuer<'a>> {
    match subject {
        Subject::X509Req(_, _) => kms_bail!(KmsError::NotSupported(
            "Certify: issuing a certificate from a CSR requires an issuer; set a Link of type \
             PrivateKeyLink to the issuer private key (and CertificateLink to the issuer \
             certificate) in the request Attributes, or configure `[kmip] \
             certify_default_ca_uid` on the server"
                .to_owned()
        )),
        Subject::Certificate(unique_identifier, certificate, certificate_attributes, _) => {
            // the user is renewing a self-signed certificate. See if we can find
            // a linked private key
            let private_key = fetch_object_from_attributes(
                LinkType::PrivateKeyLink,
                kms,
                certificate_attributes,
                user,
            )
            .await?
            .ok_or_else(|| {
                KmsError::InvalidRequest(
                    "No private key linked to the certificate found to renew it as self-signed"
                        .to_owned(),
                )
            })?;
            // KMIP §4.57: Deactivated keys SHALL NOT be used for signing.
            ensure_issuer_key_active(&private_key)?;
            let issuer_key = Box::pin(load_issuer_key(
                kms,
                &private_key,
                certificate.public_key()?,
                user,
            ))
            .await?;
            let certificate_id = unique_identifier.to_string();
            let profile = issuer_profile(kms, &private_key, &[&certificate_id]).await?;
            Ok(Issuer::PrivateKeyAndCertificate(
                unique_identifier.clone(),
                issuer_key,
                certificate.clone(),
                profile,
            ))
        }
        Subject::PublicKeyAndSubjectName(unique_identifier, public_key, subject_name) => {
            // the user is creating a self-signed certificate from a public key
            // try fetching the corresponding private key to sign it
            let private_key = match private_key_link_of(public_key) {
                Some(link) => Some(
                    Box::pin(retrieve_object_for_operation(
                        ObjectHandle::from(&link.to_string()),
                        KmipOperation::Certify,
                        kms,
                        user,
                    ))
                    .await?,
                ),
                None => None,
            }
            .ok_or_else(|| {
                KmsError::InvalidRequest(
                    "No private key link found to create a self-signed certificate from a public \
                     key"
                    .to_owned(),
                )
            })?;
            // KMIP §4.57: Deactivated keys SHALL NOT be used for signing.
            ensure_issuer_key_active(&private_key)?;
            let issuer_key = Box::pin(load_issuer_key(
                kms,
                &private_key,
                subject.public_key()?,
                user,
            ))
            .await?;
            // see if we can find an existing certificate to link to the public key
            let certificate = fetch_object_from_attributes(
                LinkType::CertificateLink,
                kms,
                public_key.attributes(),
                user,
            )
            .await?;
            let certificate_ids: Vec<&str> = certificate.iter().map(|c| c.id()).collect();
            let profile = issuer_profile(kms, &private_key, &certificate_ids).await?;
            match certificate {
                Some(certificate) => Ok(Issuer::PrivateKeyAndCertificate(
                    unique_identifier.clone(),
                    issuer_key,
                    kmip_certificate_to_openssl(certificate.object())?,
                    profile,
                )),
                None => Ok(Issuer::PrivateKeyAndSubjectName(
                    unique_identifier.clone(),
                    issuer_key,
                    subject_name,
                    profile,
                )),
            }
        }
        Subject::KeypairAndSubjectName(unique_identifier, keypair_data, subject_name) => {
            // RFC 9935: KEM keys cannot self-sign — they must be issued by a signing CA.
            {
                let algo = if let Object::PrivateKey(sk) = &keypair_data.private_key_object {
                    sk.key_block.cryptographic_algorithm
                } else {
                    kms_bail!(KmsError::ServerError(
                        "Expected a PrivateKey object in keypair data".to_owned()
                    ))
                };
                if !rfc9935::is_signing_capable(algo) {
                    kms_bail!(KmsError::InvalidRequest(
                        "Only signing algorithms (RSA, EC, ECDSA, Ed25519, Ed448, ML-DSA, \
                         SLH-DSA) can issue self-signed certificates. For KEM or other \
                         non-signing keys, provide issuer_private_key_id and \
                         issuer_certificate_id pointing to a signing CA."
                            .to_owned()
                    ))
                }
            }
            Ok(Issuer::PrivateKeyAndSubjectName(
                unique_identifier.clone(),
                IssuerKey::Local(kmip_private_key_to_openssl(
                    &keypair_data.private_key_object,
                )?),
                subject_name,
                // the key pair is created by this very Certify: no tag a profile could be bound to
                None,
            ))
        }
    }
}
