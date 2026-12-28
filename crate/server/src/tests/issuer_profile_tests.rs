//! Issuance profiles bound to an issuer (`[issuer_profiles]`) are enforced on every way a
//! certificate gets signed: `Certify` from a key pair, a CSR or a public key, `ReCertify`, and
//! the auto-rotation of a certificate. An issuer without a profile keeps its behaviour. The
//! renewal of a self-signed certificate that adds nothing is not constrained. A Vault PKI
//! mount profile binds KMIP `Certify` too (its route is covered in `routes::spire::pki`).

use std::{collections::HashSet, sync::Arc};

use cosmian_kms_access::audit::{AuditEvent, AuditResult};
use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::{
    extra::tagging::VENDOR_ID_COSMIAN,
    kmip_attributes::Attributes,
    kmip_operations::{Certify, GetAttributes, ReCertify},
    kmip_types::{
        CertificateAttributes, CertificateRequestType, CryptographicAlgorithm, LinkType,
        LinkedObjectIdentifier, UniqueIdentifier,
    },
    requests::create_rsa_key_pair_request,
};
use openssl::{
    ec::{EcGroup, EcKey},
    hash::MessageDigest,
    nid::Nid,
    pkey::PKey,
    stack::Stack,
    x509::{
        X509, X509NameBuilder, X509ReqBuilder,
        extension::{BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectAlternativeName},
    },
};

use super::crl_tests::CA_EXT;
use crate::{
    config::ServerParams,
    core::{KMS, operations::certify::template::CertTemplate},
    middlewares::UserId,
    result::KResult,
    tests::test_utils::{https_clap_config, test_kms_with_config},
};

const PROFILED: &str = "profiled-ca";
const OWNER: &str = "pki-admin@example.com";

/// Compliant request parameters: `(basicConstraints, EKU, DNS SAN)`.
pub(super) const GOOD: (&str, &str, &str) = ("CA:FALSE", "serverAuth", "host.example.org");

fn owner() -> UserId {
    UserId::from(OWNER)
}

/// serverAuth only, 30 days at most, DNS SANs under `example.org`, no CA.
pub(super) fn web_profile() -> CertTemplate {
    CertTemplate {
        name: "web".to_owned(),
        allowed_ekus: vec!["serverAuth".to_owned()],
        max_validity_days: 30,
        default_validity_days: 30,
        subject_cn_regex: Some("[a-z0-9.-]+".to_owned()),
        san_dns_regex: Some(r"[a-z0-9-]+\.example\.org".to_owned()),
        ..CertTemplate::default()
    }
}

fn config_with_profile() -> crate::config::ClapConfig {
    let mut config = https_clap_config();
    config.templates.insert("web".to_owned(), web_profile());
    config
        .issuer_profiles
        .insert(PROFILED.to_owned(), "web".to_owned());
    config
}

async fn kms_with_profile() -> KResult<Arc<KMS>> {
    Box::pin(test_kms_with_config(config_with_profile())).await
}

/// Add `tag` to the object `uid`, as a later `ckms` tag update would.
pub(super) async fn tag_object(kms: &KMS, uid: &str, tag: &str) -> KResult<()> {
    let owm = kms.database.retrieve_object(uid).await?.unwrap();
    let mut tags = kms.database.retrieve_tags(uid).await?;
    tags.insert(tag.to_owned());
    kms.database
        .update_object(uid, owm.object(), owm.attributes(), Some(&tags))
        .await?;
    Ok(())
}

/// A self-signed RSA CA; its private key carries `tag`. Returns `(certificate id, key id)`.
async fn make_ca(kms: &KMS, tag: Option<&str>) -> KResult<(String, String)> {
    let mut attributes = Attributes {
        cryptographic_algorithm: Some(CryptographicAlgorithm::RSA),
        cryptographic_length: Some(2048),
        activation_date: Some(time::OffsetDateTime::now_utc()),
        certificate_attributes: Some(Box::new(CertificateAttributes::parse_subject_line(
            "C=FR, O=KMS Test, CN=Profile CA",
        )?)),
        ..Attributes::default()
    };
    attributes.set_x509_extension_file(VENDOR_ID_COSMIAN, CA_EXT.to_vec());
    let cert = kms
        .certify(
            Certify {
                attributes: Some(attributes),
                ..Certify::default()
            },
            &owner(),
        )
        .await?
        .unique_identifier
        .to_string();
    let key = kms
        .get_attributes(GetAttributes::from(cert.clone()), &owner())
        .await?
        .attributes
        .get_link(LinkType::PrivateKeyLink)
        .unwrap()
        .to_string();
    if let Some(tag) = tag {
        tag_object(kms, &key, tag).await?;
    }
    Ok((cert, key))
}

fn issuer_links(attributes: &mut Attributes, ca: &(String, String)) {
    attributes.set_link(
        LinkType::CertificateLink,
        LinkedObjectIdentifier::TextString(ca.0.clone()),
    );
    attributes.set_link(
        LinkType::PrivateKeyLink,
        LinkedObjectIdentifier::TextString(ca.1.clone()),
    );
}

fn extension(request: (&str, &str, &str)) -> Vec<u8> {
    let (basic, eku, san) = request;
    format!(
        "[v3_ca]\nbasicConstraints=critical,{basic}\nextendedKeyUsage={eku}\n\
         subjectAltName=DNS:{san}\n"
    )
    .into_bytes()
}

/// Attributes of an end-entity `Certify` signed by `ca`.
fn leaf_attributes(
    ca: &(String, String),
    request: (&str, &str, &str),
    days: Option<i32>,
) -> KResult<Attributes> {
    let mut attributes = Attributes {
        activation_date: Some(time::OffsetDateTime::now_utc()),
        certificate_attributes: Some(Box::new(CertificateAttributes::parse_subject_line(
            "C=FR, O=KMS Test, CN=host.example.org",
        )?)),
        ..Attributes::default()
    };
    attributes.set_x509_extension_file(VENDOR_ID_COSMIAN, extension(request));
    if let Some(days) = days {
        attributes.set_requested_validity_days(VENDOR_ID_COSMIAN, days);
    }
    issuer_links(&mut attributes, ca);
    Ok(attributes)
}

/// `Certify` a new RSA key pair: returns the certificate id.
async fn issue_key_pair(
    kms: &KMS,
    ca: &(String, String),
    request: (&str, &str, &str),
    days: Option<i32>,
) -> KResult<String> {
    let mut attributes = leaf_attributes(ca, request, days)?;
    attributes.cryptographic_algorithm = Some(CryptographicAlgorithm::RSA);
    attributes.cryptographic_length = Some(2048);
    Ok(kms
        .certify(
            Certify {
                attributes: Some(attributes),
                ..Certify::default()
            },
            &owner(),
        )
        .await?
        .unique_identifier
        .to_string())
}

/// `Certify` an existing public key.
async fn issue_public_key(
    kms: &KMS,
    ca: &(String, String),
    request: (&str, &str, &str),
) -> KResult<String> {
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
            &owner(),
        )
        .await?;
    Ok(kms
        .certify(
            Certify {
                unique_identifier: Some(key_pair.public_key_unique_identifier),
                attributes: Some(leaf_attributes(ca, request, None)?),
                ..Certify::default()
            },
            &owner(),
        )
        .await?
        .unique_identifier
        .to_string())
}

/// A PKCS#10 request (P-256 key) with the given extensions.
pub(super) fn csr(request: (&str, &str, &str), key_cert_sign: bool) -> Vec<u8> {
    let (basic, eku, san) = request;
    let key = PKey::from_ec_key(
        EcKey::generate(&EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap()).unwrap(),
    )
    .unwrap();
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", "host.example.org").unwrap();
    let mut builder = X509ReqBuilder::new().unwrap();
    builder.set_subject_name(&name.build()).unwrap();
    builder.set_pubkey(&key).unwrap();
    let ctx = builder.x509v3_context(None);
    let mut extensions = Stack::new().unwrap();
    extensions
        .push(SubjectAlternativeName::new().dns(san).build(&ctx).unwrap())
        .unwrap();
    let mut usage = ExtendedKeyUsage::new();
    if eku == "serverAuth" {
        usage.server_auth();
    } else {
        usage.client_auth();
    }
    extensions.push(usage.build().unwrap()).unwrap();
    if basic == "CA:TRUE" {
        extensions
            .push(BasicConstraints::new().critical().ca().build().unwrap())
            .unwrap();
    }
    if key_cert_sign {
        extensions
            .push(KeyUsage::new().key_cert_sign().build().unwrap())
            .unwrap();
    }
    builder.add_extensions(&extensions).unwrap();
    builder.sign(&key, MessageDigest::sha256()).unwrap();
    builder.build().to_der().unwrap()
}

async fn issue_csr(
    kms: &KMS,
    ca: &(String, String),
    csr_der: Vec<u8>,
    days: Option<i32>,
) -> KResult<String> {
    let mut attributes = Attributes::default();
    if let Some(days) = days {
        attributes.set_requested_validity_days(VENDOR_ID_COSMIAN, days);
    }
    issuer_links(&mut attributes, ca);
    Ok(kms
        .certify(
            Certify {
                certificate_request_type: Some(CertificateRequestType::PKCS10),
                certificate_request_value: Some(csr_der),
                attributes: Some(attributes),
                ..Certify::default()
            },
            &owner(),
        )
        .await?
        .unique_identifier
        .to_string())
}

async fn certificate(kms: &KMS, id: &str) -> KResult<X509> {
    use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::{
        kmip_objects::Object, kmip_operations::Get,
    };
    let Object::Certificate(certificate) = kms
        .get(
            Get {
                unique_identifier: Some(UniqueIdentifier::TextString(id.to_owned())),
                ..Get::default()
            },
            &owner(),
        )
        .await?
        .object
    else {
        panic!("not a certificate");
    };
    Ok(X509::from_der(&certificate.certificate_value)?)
}

fn assert_refused<T: std::fmt::Debug>(result: KResult<T>, constraint: &str) {
    let error = result.unwrap_err().to_string();
    assert!(error.contains(constraint), "`{constraint}` not in: {error}");
}

#[tokio::test]
async fn key_pair_certify_is_refused_outside_the_profile() -> KResult<()> {
    let kms = kms_with_profile().await?;
    let ca = make_ca(&kms, Some(PROFILED)).await?;

    // compliant: issued, validity as requested
    let id = issue_key_pair(&kms, &ca, GOOD, Some(10)).await?;
    let certificate = certificate(&kms, &id).await?;
    assert_eq!(
        certificate.not_before().diff(certificate.not_after())?.days,
        10
    );
    // no validity requested: the profile default
    let id = issue_key_pair(&kms, &ca, GOOD, None).await?;
    let certificate = self::certificate(&kms, &id).await?;
    assert_eq!(
        certificate.not_before().diff(certificate.not_after())?.days,
        30
    );

    // SAN outside the allowlist, validity above the maximum, forbidden EKU, CA:TRUE, no EKU
    assert_refused(
        issue_key_pair(&kms, &ca, ("CA:FALSE", "serverAuth", "host.evil.com"), None).await,
        "DNS SAN 'host.evil.com' does not match",
    );
    assert_refused(
        issue_key_pair(&kms, &ca, GOOD, Some(60)).await,
        "requested validity of 60 days",
    );
    for days in [0, -1] {
        assert_refused(
            issue_key_pair(&kms, &ca, GOOD, Some(days)).await,
            &format!("requested validity of {days} days"),
        );
    }
    assert_refused(
        issue_key_pair(&kms, &ca, ("CA:FALSE", "clientAuth", GOOD.2), None).await,
        "extended key usage",
    );
    assert_refused(
        issue_key_pair(&kms, &ca, ("CA:TRUE", "serverAuth", GOOD.2), None).await,
        "CA:TRUE",
    );
    let mut without_eku = leaf_attributes(&ca, GOOD, None)?;
    without_eku.set_x509_extension_file(
        VENDOR_ID_COSMIAN,
        b"[v3_ca]\nbasicConstraints=critical,CA:FALSE\nsubjectAltName=DNS:host.example.org\n"
            .to_vec(),
    );
    without_eku.cryptographic_algorithm = Some(CryptographicAlgorithm::RSA);
    without_eku.cryptographic_length = Some(2048);
    assert_refused(
        kms.certify(
            Certify {
                attributes: Some(without_eku),
                ..Certify::default()
            },
            &owner(),
        )
        .await,
        "requires an extendedKeyUsage",
    );
    Ok(())
}

#[tokio::test]
async fn csr_and_public_key_certify_are_refused_outside_the_profile() -> KResult<()> {
    let kms = kms_with_profile().await?;
    let ca = make_ca(&kms, Some(PROFILED)).await?;

    // CSR: compliant (profile default validity), then each violation
    let id = issue_csr(&kms, &ca, csr(GOOD, false), None).await?;
    let issued = certificate(&kms, &id).await?;
    assert_eq!(issued.not_before().diff(issued.not_after())?.days, 30);
    assert_refused(
        issue_csr(
            &kms,
            &ca,
            csr(("CA:FALSE", "serverAuth", "host.evil.com"), false),
            None,
        )
        .await,
        "does not match",
    );
    assert_refused(
        issue_csr(&kms, &ca, csr(GOOD, false), Some(31)).await,
        "requested validity of 31 days",
    );
    assert_refused(
        issue_csr(
            &kms,
            &ca,
            csr(("CA:FALSE", "clientAuth", GOOD.2), false),
            None,
        )
        .await,
        "extended key usage",
    );
    assert_refused(
        issue_csr(
            &kms,
            &ca,
            csr(("CA:TRUE", "serverAuth", GOOD.2), false),
            None,
        )
        .await,
        "CA:TRUE",
    );
    assert_refused(
        issue_csr(&kms, &ca, csr(GOOD, true), None).await,
        "keyCertSign",
    );

    // public key: the request carries the extensions in the attributes
    issue_public_key(&kms, &ca, GOOD).await?;
    assert_refused(
        issue_public_key(&kms, &ca, ("CA:FALSE", "serverAuth", "host.evil.com")).await,
        "does not match",
    );
    assert_refused(
        issue_public_key(&kms, &ca, ("CA:TRUE", "serverAuth", GOOD.2)).await,
        "CA:TRUE",
    );
    Ok(())
}

#[tokio::test]
async fn issuer_without_profile_is_unconstrained() -> KResult<()> {
    let kms = kms_with_profile().await?;
    let ca = make_ca(&kms, None).await?;
    issue_key_pair(
        &kms,
        &ca,
        ("CA:TRUE", "clientAuth", "host.evil.com"),
        Some(400),
    )
    .await?;
    issue_csr(
        &kms,
        &ca,
        csr(("CA:TRUE", "clientAuth", "x.evil.com"), true),
        None,
    )
    .await?;
    Ok(())
}

/// RFC 2986 §3: a CSR whose signature does not verify is refused by `Certify`, whether or not a
/// profile is bound to the issuer; a genuine CSR (and the CSR-less public-key path) still works.
#[tokio::test]
async fn certify_refuses_a_csr_whose_signature_does_not_verify() -> KResult<()> {
    let kms = kms_with_profile().await?;
    let unprofiled = make_ca(&kms, None).await?;
    let profiled = make_ca(&kms, Some(PROFILED)).await?;
    let genuine = csr(GOOD, false);
    // the last bytes of a PKCS#10 DER are the signature BIT STRING
    let mut tampered = genuine.clone();
    *tampered.last_mut().unwrap() ^= 0x01;
    for ca in [&unprofiled, &profiled] {
        assert_refused(
            issue_csr(&kms, ca, tampered.clone(), None).await,
            "the signature does not verify",
        );
        issue_csr(&kms, ca, genuine.clone(), None).await?;
        // no CSR needed: a public key and a subject name
        issue_public_key(&kms, ca, GOOD).await?;
    }
    Ok(())
}

/// The proof-of-possession check must not reject genuine CSRs of other key types.
#[cfg(feature = "non-fips")]
#[tokio::test]
async fn certify_accepts_a_genuine_ed25519_csr() -> KResult<()> {
    let kms = kms_with_profile().await?;
    let ca = make_ca(&kms, None).await?;
    let key = PKey::generate_ed25519().unwrap();
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", "host.example.org").unwrap();
    let mut builder = X509ReqBuilder::new().unwrap();
    builder.set_subject_name(&name.build()).unwrap();
    builder.set_pubkey(&key).unwrap();
    builder.sign(&key, MessageDigest::null()).unwrap();
    let csr_der = builder.build().to_der().unwrap();
    issue_csr(&kms, &ca, csr_der, None).await?;
    Ok(())
}

/// The binding must not depend on which certificate the caller names: tagging the CA
/// certificate alone constrains an issuance that names only the CA key.
#[tokio::test]
async fn certificate_tag_binds_even_when_only_the_key_is_named() -> KResult<()> {
    let kms = kms_with_profile().await?;
    let ca = make_ca(&kms, None).await?;
    tag_object(&kms, &ca.0, PROFILED).await?;
    let mut attributes = leaf_attributes(&ca, ("CA:TRUE", "serverAuth", GOOD.2), None)?;
    attributes.remove_link(LinkType::CertificateLink);
    attributes.cryptographic_algorithm = Some(CryptographicAlgorithm::RSA);
    attributes.cryptographic_length = Some(2048);
    assert_refused(
        kms.certify(
            Certify {
                attributes: Some(attributes),
                ..Certify::default()
            },
            &owner(),
        )
        .await,
        "CA:TRUE",
    );
    Ok(())
}

/// An issuer whose key and certificate tags select two different profiles is refused (fail
/// closed) rather than checked against either one.
#[tokio::test]
async fn issuer_with_two_profiles_is_refused() -> KResult<()> {
    let mut config = config_with_profile();
    config.templates.insert(
        "web2".to_owned(),
        CertTemplate {
            name: "web2".to_owned(),
            ..web_profile()
        },
    );
    config
        .issuer_profiles
        .insert("other-ca".to_owned(), "web2".to_owned());
    let kms = Box::pin(test_kms_with_config(config)).await?;
    let ca = make_ca(&kms, Some(PROFILED)).await?;
    tag_object(&kms, &ca.0, "other-ca").await?;
    assert_refused(
        issue_key_pair(&kms, &ca, GOOD, None).await,
        "two issuance profiles",
    );
    Ok(())
}

/// Binding a profile to an issuer takes effect for the certificates it already signed: renewing
/// them (`ReCertify` naming that issuer) is refused when they violate it.
#[tokio::test]
async fn recertify_is_refused_outside_the_profile() -> KResult<()> {
    let kms = kms_with_profile().await?;
    let ca = make_ca(&kms, None).await?;
    let violating = issue_key_pair(
        &kms,
        &ca,
        ("CA:FALSE", "clientAuth", "host.evil.com"),
        Some(90),
    )
    .await?;
    let compliant = issue_key_pair(&kms, &ca, GOOD, Some(10)).await?;
    tag_object(&kms, &ca.1, PROFILED).await?;

    let recertify = |id: &str| {
        let mut attributes = Attributes::default();
        issuer_links(&mut attributes, &ca);
        ReCertify {
            unique_identifier: Some(UniqueIdentifier::TextString(id.to_owned())),
            attributes: Some(attributes),
            ..ReCertify::default()
        }
    };
    assert_refused(
        kms.recertify(recertify(&violating), &owner()).await,
        "extended key usage",
    );
    let renewed = kms.recertify(recertify(&compliant), &owner()).await?;
    let renewed = certificate(&kms, &renewed.unique_identifier.to_string()).await?;
    // the profile default applies to the renewal
    assert_eq!(renewed.not_before().diff(renewed.not_after())?.days, 30);
    Ok(())
}

/// A self-signed certificate (issuer = its own key, tagged with the profile) renewed by the
/// auto-rotation job is renewed even when it violates the profile (a CA certificate here):
/// the renewal re-signs what the key already signed for itself.
#[tokio::test]
async fn auto_rotation_of_a_self_signed_certificate_skips_the_profile() -> KResult<()> {
    let kms = kms_with_profile().await?;
    let mut ids = vec![];
    for request in [("CA:TRUE", "serverAuth", GOOD.2), GOOD] {
        let mut attributes = leaf_attributes(&(String::new(), String::new()), request, Some(10))?;
        attributes.remove_link(LinkType::CertificateLink);
        attributes.remove_link(LinkType::PrivateKeyLink);
        attributes.cryptographic_algorithm = Some(CryptographicAlgorithm::RSA);
        attributes.cryptographic_length = Some(2048);
        let cert = kms
            .certify(
                Certify {
                    attributes: Some(attributes),
                    ..Certify::default()
                },
                &owner(),
            )
            .await?
            .unique_identifier
            .to_string();
        let key = kms
            .get_attributes(GetAttributes::from(cert.clone()), &owner())
            .await?
            .attributes
            .get_link(LinkType::PrivateKeyLink)
            .unwrap()
            .to_string();
        tag_object(&kms, &key, PROFILED).await?;
        let owm = kms.database.retrieve_object(&cert).await?.unwrap();
        let mut attributes = owm.attributes().clone();
        attributes.rotate_automatic = Some(true);
        attributes.rotate_interval = Some(3600);
        attributes.initial_date = Some(time::OffsetDateTime::now_utc() - time::Duration::hours(2));
        kms.database
            .update_object(&cert, owm.object(), &attributes, None)
            .await?;
        ids.push(cert);
    }

    crate::core::operations::run_auto_rotation(&kms).await;

    let replaced = |id: String| {
        let kms = kms.clone();
        async move {
            Ok::<_, crate::error::KmsError>(
                kms.database
                    .retrieve_object(&id)
                    .await?
                    .unwrap()
                    .attributes()
                    .get_link(LinkType::ReplacementObjectLink)
                    .is_some(),
            )
        }
    };
    assert!(
        replaced(ids[0].clone()).await?,
        "the self-signed CA certificate is renewed"
    );
    assert!(
        replaced(ids[1].clone()).await?,
        "a compliant certificate is renewed"
    );
    Ok(())
}

/// Renewing a self-signed certificate of a profiled key while adding an extension is a new
/// issuance: the profile applies.
#[tokio::test]
async fn self_signed_renewal_adding_an_extension_is_checked() -> KResult<()> {
    let kms = kms_with_profile().await?;
    let ca = make_ca(&kms, Some(PROFILED)).await?;
    let renew = |extension: Option<&str>| {
        let mut attributes = Attributes::default();
        if let Some(extension) = extension {
            attributes.set_x509_extension_file(VENDOR_ID_COSMIAN, extension.as_bytes().to_vec());
        }
        Certify {
            unique_identifier: Some(UniqueIdentifier::TextString(ca.0.clone())),
            attributes: Some(attributes),
            ..Certify::default()
        }
    };
    assert_refused(
        kms.certify(
            renew(Some("[v3_ca]\nsubjectAltName=DNS:host.evil.com\n")),
            &owner(),
        )
        .await,
        "CA:TRUE",
    );
    // the plain renewal of the CA:TRUE certificate goes through
    kms.certify(renew(None), &owner()).await?;
    Ok(())
}

/// A tag on another certificate of the issuer key binds it, even when the request names a
/// different, untagged certificate of that key.
#[tokio::test]
async fn tag_on_any_certificate_of_the_issuer_key_binds() -> KResult<()> {
    let kms = kms_with_profile().await?;
    let ca = make_ca(&kms, None).await?;
    let public_key = kms
        .get_attributes(GetAttributes::from(ca.1.clone()), &owner())
        .await?
        .attributes
        .get_link(LinkType::PublicKeyLink)
        .unwrap()
        .to_string();
    let mut attributes = Attributes {
        certificate_attributes: Some(Box::new(CertificateAttributes::parse_subject_line(
            "C=FR, O=KMS Test, CN=Profile CA copy",
        )?)),
        ..Attributes::default()
    };
    attributes.set_x509_extension_file(VENDOR_ID_COSMIAN, CA_EXT.to_vec());
    let copy = kms
        .certify(
            Certify {
                unique_identifier: Some(UniqueIdentifier::TextString(public_key)),
                attributes: Some(attributes),
                ..Certify::default()
            },
            &owner(),
        )
        .await?
        .unique_identifier
        .to_string();
    tag_object(&kms, &copy, PROFILED).await?;
    // the key keeps linking to the first, untagged certificate
    let owm = kms.database.retrieve_object(&ca.1).await?.unwrap();
    let mut key_attributes = owm.attributes().clone();
    key_attributes.set_link(
        LinkType::CertificateLink,
        LinkedObjectIdentifier::TextString(ca.0.clone()),
    );
    kms.database
        .update_object(&ca.1, owm.object(), &key_attributes, None)
        .await?;
    assert_refused(
        issue_key_pair(&kms, &ca, ("CA:TRUE", "serverAuth", GOOD.2), None).await,
        "CA:TRUE",
    );
    Ok(())
}

/// The profile of a Vault PKI mount binds KMIP `Certify` by its CA key like the
/// `sign-intermediate` route: URI SANs only, CA certificates with `pathlen:0` and the mount's
/// name constraints.
#[tokio::test]
async fn mount_profile_binds_kmip_certify() -> KResult<()> {
    const MOUNT_CA: &str = "mount-ca";
    let mut config = https_clap_config();
    config.vault_pki.mounts = vec![crate::config::PkiMountConfig {
        name: "eu".to_owned(),
        ca_key_label: MOUNT_CA.to_owned(),
        allowed_trust_domains: vec!["example.org".to_owned()],
        name_constraints: true,
        ..crate::config::PkiMountConfig::default()
    }];
    let kms = Box::pin(test_kms_with_config(config)).await?;
    let ca = make_ca(&kms, Some(MOUNT_CA)).await?;
    let issue = |extension: String| {
        let kms = kms.clone();
        let ca = ca.clone();
        async move {
            let mut attributes = leaf_attributes(&ca, GOOD, None)?;
            attributes.set_x509_extension_file(VENDOR_ID_COSMIAN, extension.into_bytes());
            attributes.cryptographic_algorithm = Some(CryptographicAlgorithm::RSA);
            attributes.cryptographic_length = Some(2048);
            kms.certify(
                Certify {
                    attributes: Some(attributes),
                    ..Certify::default()
                },
                &owner(),
            )
            .await
        }
    };
    let sub_ca = |basic: &str, name_constraints: &str| {
        format!(
            "[v3_ca]\nbasicConstraints=critical,{basic}\nkeyUsage=critical,keyCertSign,crlSign\n\
             subjectAltName=URI:spiffe://example.org/ca\n{name_constraints}"
        )
    };
    let constrained = "nameConstraints=critical,permitted;URI:example.org\n";

    // what sign-intermediate issues
    issue(sub_ca("CA:TRUE,pathlen:0", constrained)).await?;
    assert_refused(
        issue(
            "[v3_ca]\nsubjectAltName=URI:spiffe://example.org/w,DNS:host.example.org\n".to_owned(),
        )
        .await,
        "`host.example.org` is not a URI",
    );
    assert_refused(
        issue(sub_ca("CA:TRUE", constrained)).await,
        "must set basicConstraints pathlen:0",
    );
    assert_refused(
        issue(sub_ca("CA:TRUE,pathlen:0", "")).await,
        "must carry nameConstraints",
    );
    assert_refused(
        issue(sub_ca(
            "CA:TRUE,pathlen:0",
            "nameConstraints=critical,permitted;URI:evil.org\n",
        ))
        .await,
        "must carry nameConstraints",
    );
    Ok(())
}

/// Every refusal reaches the audit trail, naming the issuer.
#[tokio::test]
async fn profile_refusals_are_audited() -> KResult<()> {
    let path = std::env::temp_dir().join(format!(
        "issuer_profile_audit_{}.jsonl",
        uuid::Uuid::new_v4()
    ));
    let mut config = config_with_profile();
    config.audit.audit_enable = true;
    config.audit.audit_channel_capacity = 128;
    config.audit.file.audit_file_path = Some(path.clone());
    config.audit.audit_max_backlog = 64;
    let kms = Box::pin(test_kms_with_config(config)).await?;
    let ca = make_ca(&kms, Some(PROFILED)).await?;

    issue_key_pair(&kms, &ca, ("CA:TRUE", "serverAuth", GOOD.2), None)
        .await
        .unwrap_err();

    kms.audit_store.as_ref().unwrap().flush().await;
    let events: Vec<AuditEvent> = std::fs::read_to_string(&path)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    std::fs::remove_file(&path).ok();
    let refusal = events
        .iter()
        .find(|e| e.operation == "CertifyProfileRefusal")
        .unwrap_or_else(|| panic!("no refusal event in {events:?}"));
    assert_eq!(refusal.user, OWNER);
    assert_eq!(refusal.object_uid.as_deref(), Some(ca.0.as_str()));
    assert!(
        matches!(&refusal.result, AuditResult::Failure(reason) if reason.contains("CA:TRUE")),
        "{refusal:?}"
    );
    Ok(())
}

#[tokio::test]
async fn issuer_profile_configuration_is_validated() {
    let params = |mutate: &dyn Fn(&mut crate::config::ClapConfig)| {
        let mut config = config_with_profile();
        mutate(&mut config);
        ServerParams::try_from(config)
            .map(|p| p.issuer_profiles)
            .map_err(|e| e.to_string())
    };
    let profiles = params(&|_| {}).unwrap();
    assert_eq!(profiles[PROFILED].name, "web");
    assert_eq!(
        profiles.keys().collect::<HashSet<_>>(),
        HashSet::from([&PROFILED.to_owned()])
    );
    // unknown template, invalid template, empty tag, CA label already bound by a mount
    assert!(
        params(&|c| {
            c.issuer_profiles.insert("x".to_owned(), "nope".to_owned());
        })
        .unwrap_err()
        .contains("does not match any [templates.nope]")
    );
    assert!(
        params(&|c| {
            c.templates.get_mut("web").unwrap().max_validity_days = 1;
        })
        .unwrap_err()
        .contains("default_validity_days")
    );
    assert!(
        params(&|c| {
            c.issuer_profiles.insert(" ".to_owned(), "web".to_owned());
        })
        .unwrap_err()
        .contains("must not be empty")
    );
    // a padded tag would never match a KMS tag
    assert!(
        params(&|c| {
            c.issuer_profiles
                .insert(format!(" {PROFILED}"), "web".to_owned());
        })
        .unwrap_err()
        .contains("start or end with whitespace")
    );
    assert!(
        params(&|c| {
            c.vault_pki.mounts = vec![crate::config::PkiMountConfig {
                name: "eu".to_owned(),
                ca_key_label: PROFILED.to_owned(),
                ..crate::config::PkiMountConfig::default()
            }];
        })
        .unwrap_err()
        .contains("also bound in")
    );
    assert!(
        params(&|c| {
            c.templates.get_mut("web").unwrap().allowed_algorithms = vec!["dsa".to_owned()];
        })
        .unwrap_err()
        .contains("unknown algorithm 'dsa'")
    );
    assert!(
        params(&|c| {
            c.templates.get_mut("web").unwrap().san_uri_trust_domains =
                vec!["Bad..Domain".to_owned()];
        })
        .unwrap_err()
        .contains("invalid trust domain")
    );
}
