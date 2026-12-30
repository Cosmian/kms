//! `[kmip] certify_default_ca_uid`: a PKCS#10 request certified without issuer link is signed by
//! the configured CA (KMIP 2.1 §6.1.6 leaves the issuer to the server), through the same checks
//! as an explicit `CertificateLink` to it: the requester's `certify` rights, the Active key
//! state, the algorithm policy and `[issuer_profiles]`. Explicit links, other subjects and
//! unconfigured servers keep their behaviour.

use std::sync::Arc;

use cosmian_kms_access::access::Access;
use cosmian_kms_server_database::reexport::cosmian_kmip::{
    kmip_0::kmip_types::{ErrorReason, RevocationReason, RevocationReasonCode},
    kmip_2_1::{
        KmipOperation,
        extra::tagging::VENDOR_ID_COSMIAN,
        kmip_attributes::Attributes,
        kmip_objects::{Object, ObjectType},
        kmip_operations::{Certify, Get, GetAttributes, Locate, Revoke},
        kmip_types::{
            CertificateAttributes, CertificateRequestType, CryptographicAlgorithm, LinkType,
            LinkedObjectIdentifier, UniqueIdentifier,
        },
        requests::{create_rsa_key_pair_request, symmetric_key_create_request},
    },
};
use openssl::x509::{X509, X509Req};

use super::{
    crl_tests::CA_EXT,
    issuer_profile_tests::{GOOD, csr, tag_object, web_profile},
};
use crate::{
    config::ClapConfig,
    core::KMS,
    error::KmsError,
    middlewares::UserId,
    result::KResult,
    tests::{
        test_utils::{https_clap_config, test_kms_with_config},
        x509_fixtures::{
            self, assert_error_queue_empty, clear_error_queue, flip_last_byte, rsa_key,
        },
    },
};

const DEFAULT_CA: &str = "default-ca";
const CA_OWNER: &str = "ca-admin@example.com";
const REQUESTER: &str = "alice@example.com";

fn config(default_ca: Option<&str>) -> ClapConfig {
    let mut config = https_clap_config();
    config.kmip_policy.certify_default_ca_uid = default_ca.map(str::to_owned);
    config
}

async fn kms(default_ca: Option<&str>) -> KResult<Arc<KMS>> {
    Box::pin(test_kms_with_config(config(default_ca))).await
}

/// A self-signed RSA CA owned by `owner`, with certificate UID `uid` (random when `None`).
/// Returns `(certificate id, private key id)`.
async fn make_ca(kms: &KMS, uid: Option<&str>, owner: &str) -> KResult<(String, String)> {
    let mut attributes = Attributes {
        unique_identifier: uid.map(|uid| UniqueIdentifier::TextString(uid.to_owned())),
        cryptographic_algorithm: Some(CryptographicAlgorithm::RSA),
        cryptographic_length: Some(2048),
        activation_date: Some(time::OffsetDateTime::now_utc()),
        certificate_attributes: Some(Box::new(CertificateAttributes::parse_subject_line(
            &format!("C=FR, O=KMS Test, CN=CA {}", uid.unwrap_or("random")),
        )?)),
        ..Attributes::default()
    };
    attributes.set_x509_extension_file(VENDOR_ID_COSMIAN, CA_EXT.to_vec());
    let owner = UserId::from(owner);
    let cert = kms
        .certify(
            Certify {
                attributes: Some(attributes),
                ..Certify::default()
            },
            &owner,
        )
        .await?
        .unique_identifier
        .to_string();
    let key = kms
        .get_attributes(GetAttributes::from(cert.clone()), &owner)
        .await?
        .attributes
        .get_link(LinkType::PrivateKeyLink)
        .unwrap()
        .to_string();
    Ok((cert, key))
}

/// `Certify` the PKCS#10 request `csr_der` as `user` with `attributes` (no issuer link unless
/// the caller sets one). Returns the certificate id.
async fn certify_csr(
    kms: &KMS,
    csr_der: Vec<u8>,
    attributes: Option<Attributes>,
    user: &str,
) -> KResult<String> {
    Ok(kms
        .certify(
            Certify {
                certificate_request_type: Some(CertificateRequestType::PKCS10),
                certificate_request_value: Some(csr_der),
                attributes,
                ..Certify::default()
            },
            &UserId::from(user),
        )
        .await?
        .unique_identifier
        .to_string())
}

async fn certificate(kms: &KMS, id: &str, user: &str) -> KResult<X509> {
    let Object::Certificate(certificate) = kms
        .get(
            Get {
                unique_identifier: Some(UniqueIdentifier::TextString(id.to_owned())),
                ..Get::default()
            },
            &UserId::from(user),
        )
        .await?
        .object
    else {
        panic!("{id} is not a certificate");
    };
    Ok(X509::from_der(&certificate.certificate_value)?)
}

/// The certificates `user` can locate.
async fn located_certificates(kms: &KMS, user: &str) -> KResult<Vec<UniqueIdentifier>> {
    Ok(kms
        .locate(
            Locate {
                attributes: Attributes {
                    object_type: Some(ObjectType::Certificate),
                    ..Attributes::default()
                },
                ..Locate::default()
            },
            &UserId::from(user),
        )
        .await?
        .unique_identifier
        .unwrap_or_default())
}

/// `issued` is signed by the CA certificate `ca_id` and carries the subject and key of `csr_der`.
async fn assert_issued_by(
    kms: &KMS,
    issued_id: &str,
    user: &str,
    ca_id: &str,
    ca_owner: &str,
    csr_der: &[u8],
) -> KResult<()> {
    let issued = certificate(kms, issued_id, user).await?;
    let ca = certificate(kms, ca_id, ca_owner).await?;
    let request = X509Req::from_der(csr_der)?;
    assert_eq!(
        issued.issuer_name().to_der()?,
        ca.subject_name().to_der()?,
        "issuer DN"
    );
    let ca_key = ca.public_key()?;
    assert!(issued.verify(&ca_key)?, "CA signature");
    assert_eq!(
        issued.subject_name().to_der()?,
        request.subject_name().to_der()?,
        "subject DN"
    );
    let request_key = request.public_key()?;
    assert!(issued.public_key()?.public_eq(&request_key), "public key");
    let link = kms
        .get_attributes(
            GetAttributes::from(issued_id.to_owned()),
            &UserId::from(user),
        )
        .await?
        .attributes
        .get_link(LinkType::CertificateLink)
        .map(|link| link.to_string());
    assert_eq!(link.as_deref(), Some(ca_id), "CertificateLink");
    Ok(())
}

fn grant_certify(uid: &str, user: &str) -> Access {
    Access {
        unique_identifier: Some(UniqueIdentifier::TextString(uid.to_owned())),
        user_id: user.to_owned(),
        operation_types: vec![KmipOperation::Certify],
    }
}

#[tokio::test]
async fn csr_without_issuer_is_signed_by_the_default_ca() -> KResult<()> {
    let kms = kms(Some(DEFAULT_CA)).await?;
    make_ca(&kms, Some(DEFAULT_CA), CA_OWNER).await?;
    let request = csr(GOOD, false);
    let id = certify_csr(&kms, request.clone(), None, CA_OWNER).await?;
    assert_issued_by(&kms, &id, CA_OWNER, DEFAULT_CA, CA_OWNER, &request).await?;
    // empty Attributes are the same as no Attributes
    let id = certify_csr(&kms, request.clone(), Some(Attributes::default()), CA_OWNER).await?;
    assert_issued_by(&kms, &id, CA_OWNER, DEFAULT_CA, CA_OWNER, &request).await
}

/// A CSR whose signature does not verify is refused as `Invalid_CSR`, nothing is stored, and
/// the thread's OpenSSL error queue is left empty (#1888).
#[tokio::test]
async fn csr_with_bad_signature_is_refused_and_drains_the_error_queue() -> KResult<()> {
    let kms = kms(Some(DEFAULT_CA)).await?;
    make_ca(&kms, Some(DEFAULT_CA), CA_OWNER).await?;
    let before = located_certificates(&kms, CA_OWNER).await?;
    let request = flip_last_byte(&x509_fixtures::csr(&rsa_key()).to_der()?);
    clear_error_queue();
    let refusal = certify_csr(&kms, request, None, CA_OWNER).await;
    assert!(
        matches!(
            &refusal,
            Err(KmsError::Kmip21Error(ErrorReason::Invalid_CSR, message))
                if message.contains("the signature does not verify")
        ),
        "{refusal:?}"
    );
    assert_error_queue_empty();
    assert_eq!(located_certificates(&kms, CA_OWNER).await?, before);
    Ok(())
}

#[tokio::test]
async fn requester_needs_certify_on_the_default_ca_and_its_key() -> KResult<()> {
    let kms = kms(Some(DEFAULT_CA)).await?;
    let (cert, key) = make_ca(&kms, Some(DEFAULT_CA), CA_OWNER).await?;
    let request = csr(GOOD, false);
    // no grant: refused as if the CA did not exist, and nothing is stored
    let refusal = certify_csr(&kms, request.clone(), None, REQUESTER).await;
    assert!(
        matches!(
            &refusal,
            Err(KmsError::Kmip21Error(ErrorReason::Object_Not_Found, message))
                if message.contains("certify_default_ca_uid")
        ),
        "{refusal:?}"
    );
    assert_eq!(
        located_certificates(&kms, REQUESTER).await?,
        Vec::<UniqueIdentifier>::new()
    );
    // `certify` on the certificate only: the private key is still out of reach
    kms.grant_access(&grant_certify(&cert, REQUESTER), &UserId::from(CA_OWNER))
        .await?;
    let before = located_certificates(&kms, REQUESTER).await?;
    certify_csr(&kms, request.clone(), None, REQUESTER)
        .await
        .expect_err("no certify right on the CA private key");
    assert_eq!(located_certificates(&kms, REQUESTER).await?, before);

    kms.grant_access(&grant_certify(&key, REQUESTER), &UserId::from(CA_OWNER))
        .await?;
    let id = certify_csr(&kms, request.clone(), None, REQUESTER).await?;
    assert_issued_by(&kms, &id, REQUESTER, DEFAULT_CA, CA_OWNER, &request).await
}

#[tokio::test]
async fn default_ca_with_inactive_key_is_refused() -> KResult<()> {
    let kms = kms(Some(DEFAULT_CA)).await?;
    let (_, key) = make_ca(&kms, Some(DEFAULT_CA), CA_OWNER).await?;
    kms.revoke(
        Revoke {
            unique_identifier: Some(UniqueIdentifier::TextString(key)),
            revocation_reason: RevocationReason {
                revocation_reason_code: RevocationReasonCode::CessationOfOperation,
                revocation_message: None,
            },
            compromise_occurrence_date: None,
            cascade: false,
        },
        &UserId::from(CA_OWNER),
    )
    .await?;
    let before = located_certificates(&kms, CA_OWNER).await?;
    let error = certify_csr(&kms, csr(GOOD, false), None, CA_OWNER)
        .await
        .expect_err("a revoked CA key must not sign")
        .to_string();
    assert!(error.contains("only Active keys may sign"), "{error}");
    assert_eq!(located_certificates(&kms, CA_OWNER).await?, before);
    Ok(())
}

#[tokio::test]
async fn issuer_profile_of_the_default_ca_is_enforced() -> KResult<()> {
    const PROFILED: &str = "default-ca-profile";
    let mut config = config(Some(DEFAULT_CA));
    config.templates.insert("web".to_owned(), web_profile());
    config
        .issuer_profiles
        .insert(PROFILED.to_owned(), "web".to_owned());
    let kms = Box::pin(test_kms_with_config(config)).await?;
    let (_, key) = make_ca(&kms, Some(DEFAULT_CA), CA_OWNER).await?;
    tag_object(&kms, &key, PROFILED).await?;

    let request = csr(GOOD, false);
    let id = certify_csr(&kms, request.clone(), None, CA_OWNER).await?;
    assert_issued_by(&kms, &id, CA_OWNER, DEFAULT_CA, CA_OWNER, &request).await?;
    let error = certify_csr(
        &kms,
        csr(("CA:FALSE", "clientAuth", GOOD.2), false),
        None,
        CA_OWNER,
    )
    .await
    .expect_err("clientAuth is outside the profile")
    .to_string();
    assert!(error.contains("extended key usage"), "{error}");
    Ok(())
}

#[tokio::test]
async fn default_ca_uid_absent_from_the_database_is_refused() -> KResult<()> {
    let kms = kms(Some("missing-ca")).await?;
    let refusal = certify_csr(&kms, csr(GOOD, false), None, CA_OWNER).await;
    assert!(
        matches!(
            &refusal,
            Err(KmsError::Kmip21Error(ErrorReason::Object_Not_Found, message))
                if message.contains("certify_default_ca_uid") && message.contains("missing-ca")
        ),
        "{refusal:?}"
    );
    assert_eq!(
        located_certificates(&kms, CA_OWNER).await?,
        Vec::<UniqueIdentifier>::new()
    );
    Ok(())
}

#[tokio::test]
async fn default_ca_uid_naming_a_non_certificate_is_refused() -> KResult<()> {
    // a symmetric key
    let kms_aes = kms(Some("not-a-ca")).await?;
    kms_aes
        .create(
            symmetric_key_create_request(
                VENDOR_ID_COSMIAN,
                Some(UniqueIdentifier::TextString("not-a-ca".to_owned())),
                256,
                CryptographicAlgorithm::AES,
                std::iter::empty::<&str>(),
                false,
                None,
            )?,
            &UserId::from(CA_OWNER),
        )
        .await?;
    let error = certify_csr(&kms_aes, csr(GOOD, false), None, CA_OWNER)
        .await
        .expect_err("a symmetric key is not a CA certificate")
        .to_string();
    assert!(error.contains("certify_default_ca_uid"), "{error}");
    assert_eq!(
        located_certificates(&kms_aes, CA_OWNER).await?,
        Vec::<UniqueIdentifier>::new()
    );

    // the private key of a self-signed CA: the setting names a certificate, not a key
    let kms_key = kms(Some("ca-private-key")).await?;
    let key_pair = kms_key
        .create_key_pair(
            create_rsa_key_pair_request(
                VENDOR_ID_COSMIAN,
                Some(UniqueIdentifier::TextString("ca-private-key".to_owned())),
                std::iter::empty::<&str>(),
                2048,
                false,
                None,
            )?,
            &UserId::from(CA_OWNER),
        )
        .await?;
    let mut attributes = Attributes {
        certificate_attributes: Some(Box::new(CertificateAttributes::parse_subject_line(
            "C=FR, O=KMS Test, CN=Key CA",
        )?)),
        ..Attributes::default()
    };
    attributes.set_x509_extension_file(VENDOR_ID_COSMIAN, CA_EXT.to_vec());
    kms_key
        .certify(
            Certify {
                unique_identifier: Some(key_pair.public_key_unique_identifier),
                attributes: Some(attributes),
                ..Certify::default()
            },
            &UserId::from(CA_OWNER),
        )
        .await?;
    let before = located_certificates(&kms_key, CA_OWNER).await?;
    certify_csr(&kms_key, csr(GOOD, false), None, CA_OWNER)
        .await
        .expect_err("a private key is not a CA certificate");
    assert_eq!(located_certificates(&kms_key, CA_OWNER).await?, before);
    Ok(())
}

#[tokio::test]
async fn explicit_issuer_links_override_the_default_ca() -> KResult<()> {
    let kms = kms(Some(DEFAULT_CA)).await?;
    make_ca(&kms, Some(DEFAULT_CA), CA_OWNER).await?;
    let (other_cert, other_key) = make_ca(&kms, None, CA_OWNER).await?;
    let request = csr(GOOD, false);

    let with_link = |link_type, uid: &str| {
        let mut attributes = Attributes::default();
        attributes.set_link(
            link_type,
            LinkedObjectIdentifier::TextString(uid.to_owned()),
        );
        Some(attributes)
    };
    let id = certify_csr(
        &kms,
        request.clone(),
        with_link(LinkType::CertificateLink, &other_cert),
        CA_OWNER,
    )
    .await?;
    assert_issued_by(&kms, &id, CA_OWNER, &other_cert, CA_OWNER, &request).await?;
    // only the issuer private key: its certificate signs, not the default CA
    let id = certify_csr(
        &kms,
        request.clone(),
        with_link(LinkType::PrivateKeyLink, &other_key),
        CA_OWNER,
    )
    .await?;
    assert_issued_by(&kms, &id, CA_OWNER, &other_cert, CA_OWNER, &request).await
}

#[tokio::test]
async fn unconfigured_server_still_refuses_a_csr_without_issuer() -> KResult<()> {
    let kms = kms(None).await?;
    make_ca(&kms, Some(DEFAULT_CA), CA_OWNER).await?;
    let refusal = certify_csr(&kms, csr(GOOD, false), None, CA_OWNER).await;
    assert!(
        matches!(
            &refusal,
            Err(KmsError::NotSupported(message))
                if message.contains("requires an issuer")
                    && message.contains("certify_default_ca_uid")
        ),
        "{refusal:?}"
    );
    Ok(())
}

#[tokio::test]
async fn public_key_without_issuer_stays_self_signed_with_a_default_ca() -> KResult<()> {
    let kms = kms(Some(DEFAULT_CA)).await?;
    make_ca(&kms, Some(DEFAULT_CA), CA_OWNER).await?;
    let key_pair = kms
        .create_key_pair(
            create_rsa_key_pair_request(
                VENDOR_ID_COSMIAN,
                None,
                std::iter::empty::<&str>(),
                2048,
                false,
                None,
            )?,
            &UserId::from(CA_OWNER),
        )
        .await?;
    let id = kms
        .certify(
            Certify {
                unique_identifier: Some(key_pair.public_key_unique_identifier),
                attributes: Some(Attributes {
                    certificate_attributes: Some(Box::new(
                        CertificateAttributes::parse_subject_line("C=FR, O=KMS Test, CN=leaf")?,
                    )),
                    ..Attributes::default()
                }),
                ..Certify::default()
            },
            &UserId::from(CA_OWNER),
        )
        .await?
        .unique_identifier
        .to_string();
    let issued = certificate(&kms, &id, CA_OWNER).await?;
    assert_eq!(
        issued.issuer_name().to_der()?,
        issued.subject_name().to_der()?,
        "self-signed"
    );
    Ok(())
}
