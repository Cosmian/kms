//! KMIP 2.1 §4.6, §4.22, §4.37, §4.61-§4.63, §6.1.6: Certify reads the standard
//! `Certificate Subject *` attributes, and the server sets the certificate and opaque metadata.
//!
//! Requests are built as TTLV with the KMIP tag names, as a KMIP client sends them, and decoded
//! from JSON and binary TTLV.

use std::sync::Arc;

use cosmian_kms_server_database::reexport::cosmian_kmip::{
    kmip_0::kmip_types::{CertificateType, ErrorReason},
    kmip_2_1::{
        extra::{VENDOR_ATTR_X509_EXTENSION, tagging::VENDOR_ID_COSMIAN},
        kmip_attributes::{Attribute, Attributes},
        kmip_objects::{Certificate, Object, ObjectType, OpaqueObject},
        kmip_operations::{
            AddAttribute, Certify, DeleteAttribute, Get, GetAttributes, GetAttributesResponse,
            Locate, ModifyAttribute, Register, SetAttribute,
        },
        kmip_types::{
            AttributeReference, CertificateAttributes, CertificateRequestType,
            CryptographicAlgorithm, LinkType, LinkedObjectIdentifier, OpaqueDataType, Tag,
            UniqueIdentifier, VendorAttribute, VendorAttributeValue,
        },
        requests::create_rsa_key_pair_request,
    },
    ttlv::{KmipFlavor, TTLV, TTLValue, from_ttlv, to_ttlv},
};
use openssl::{
    asn1::Asn1Time,
    bn::BigNum,
    ec::{EcGroup, EcKey},
    hash::MessageDigest,
    nid::Nid,
    pkey::{PKey, Private},
    x509::{X509, X509Name, X509NameBuilder, X509ReqBuilder, extension::SubjectAlternativeName},
};
use time::OffsetDateTime;

use crate::{
    core::KMS, error::KmsError, middlewares::UserId, result::KResult, tests::test_utils::test_kms,
};

const EMPTY_TAGS: [&str; 0] = [];

const CA_EXT: &[u8] = b"[v3_ca]
subjectKeyIdentifier=hash
basicConstraints=critical,CA:TRUE,pathlen:0
keyUsage=critical,keyCertSign,crlSign
";

fn owner() -> UserId {
    UserId::from("certificate-metadata@example.com")
}

fn err(message: &str) -> KmsError {
    KmsError::Default(message.to_owned())
}

/// The JSON TTLV and binary TTLV decodings of `ttlv`, as the server receives them.
fn json_and_binary<T: serde::de::DeserializeOwned>(ttlv: &TTLV) -> KResult<[T; 2]> {
    let json: TTLV = serde_json::from_value(serde_json::to_value(ttlv)?)?;
    let mut payload = ttlv.clone();
    payload.tag = "RequestPayload".into();
    let binary = TTLV::from_bytes(&payload.to_bytes(KmipFlavor::Kmip2)?, KmipFlavor::Kmip2)?;
    Ok([from_ttlv(&json)?, from_ttlv(&binary)?])
}

/// `request` with the Text String attribute `tag` = `value` appended to its `Attributes`.
fn with_text_attributes(request: &Certify, attributes: &[(&str, &str)]) -> KResult<TTLV> {
    let mut ttlv = to_ttlv(request)?;
    let TTLValue::Structure(children) = &mut ttlv.value else {
        return Err(err("Certify is not a Structure"));
    };
    let TTLValue::Structure(items) = &mut children
        .iter_mut()
        .find(|c| c.tag == "Attributes")
        .ok_or_else(|| err("Certify has no Attributes"))?
        .value
    else {
        return Err(err("Attributes is not a Structure"));
    };
    for (tag, value) in attributes {
        items.push(TTLV {
            tag: (*tag).to_owned().into(),
            value: TTLValue::TextString((*value).to_owned()),
        });
    }
    Ok(ttlv)
}

fn child<'a>(ttlv: &'a TTLV, tag: &str) -> KResult<&'a TTLV> {
    let TTLValue::Structure(children) = &ttlv.value else {
        return Err(err(&format!("{} is not a Structure", ttlv.tag)));
    };
    children
        .iter()
        .find(|c| c.tag == tag)
        .ok_or_else(|| err(&format!("no {tag} in {}", ttlv.tag)))
}

fn bytes_of<'a>(ttlv: &'a TTLV, tag: &str) -> KResult<&'a [u8]> {
    match &child(ttlv, tag)?.value {
        TTLValue::ByteString(bytes) => Ok(bytes),
        other => Err(err(&format!("{tag} is not a Byte String: {other:?}"))),
    }
}

fn text_of<'a>(ttlv: &'a TTLV, tag: &str) -> KResult<&'a str> {
    match &child(ttlv, tag)?.value {
        TTLValue::TextString(text) => Ok(text),
        other => Err(err(&format!("{tag} is not a Text String: {other:?}"))),
    }
}

fn subject_entries(certificate: &X509) -> Vec<(String, String)> {
    certificate
        .subject_name()
        .entries()
        .map(|e| {
            (
                e.object().nid().short_name().unwrap_or_default().to_owned(),
                e.data().to_string().unwrap_or_default(),
            )
        })
        .collect()
}

async fn rsa_public_key(kms: &KMS, owner: &UserId) -> KResult<String> {
    Ok(kms
        .create_key_pair(
            create_rsa_key_pair_request(VENDOR_ID_COSMIAN, None, EMPTY_TAGS, 2048, false, None)?,
            owner,
        )
        .await?
        .public_key_unique_identifier
        .to_string())
}

async fn certificate(kms: &KMS, owner: &UserId, uid: &str) -> KResult<X509> {
    let Object::Certificate(Certificate {
        certificate_value, ..
    }) = kms.get(Get::from(uid), owner).await?.object
    else {
        return Err(err("not a certificate"));
    };
    Ok(X509::from_der(&certificate_value)?)
}

/// Certify a public key from the standard flat subject attributes, over JSON and binary TTLV.
#[tokio::test]
async fn certify_with_standard_subject_attributes() -> KResult<()> {
    let kms = test_kms().await?;
    let owner = owner();
    let public_key_id = rsa_public_key(&kms, &owner).await?;
    let request = with_text_attributes(
        &Certify {
            unique_identifier: Some(UniqueIdentifier::TextString(public_key_id)),
            attributes: Some(Attributes::default()),
            ..Certify::default()
        },
        &[
            ("CertificateSubjectCN", "kmipkit"),
            ("CertificateSubjectO", "Cosmian"),
            ("CertificateSubjectC", "FR"),
        ],
    )?;
    for certify in json_and_binary::<Certify>(&request)? {
        let uid = kms
            .certify(certify, &owner)
            .await?
            .unique_identifier
            .to_string();
        assert_eq!(
            subject_entries(&certificate(&kms, &owner, &uid).await?),
            [
                ("CN".to_owned(), "kmipkit".to_owned()),
                ("C".to_owned(), "FR".to_owned()),
                ("O".to_owned(), "Cosmian".to_owned()),
            ]
        );
    }
    Ok(())
}

/// The same subject item with two values (Certificate Attributes and the standard attribute)
/// is refused rather than one silently winning.
#[tokio::test]
async fn certify_with_conflicting_subject_attributes_is_invalid_field() -> KResult<()> {
    let kms = test_kms().await?;
    let owner = owner();
    let public_key_id = rsa_public_key(&kms, &owner).await?;
    let request = with_text_attributes(
        &Certify {
            unique_identifier: Some(UniqueIdentifier::TextString(public_key_id)),
            attributes: Some(Attributes {
                certificate_attributes: Some(Box::new(CertificateAttributes::parse_subject_line(
                    "CN=vendor",
                )?)),
                ..Attributes::default()
            }),
            ..Certify::default()
        },
        &[("CertificateSubjectCN", "kmipkit")],
    )?;
    let [certify, _] = json_and_binary::<Certify>(&request)?;
    let result = kms.certify(certify, &owner).await;
    assert!(
        matches!(
            result,
            Err(KmsError::Kmip21Error(ErrorReason::Invalid_Field, _))
        ),
        "expected Invalid_Field, got {:?}",
        result.map(|r| r.unique_identifier)
    );
    Ok(())
}

/// KMIP 2.1 §6.1.6: the Certificate Request takes precedence over conflicting Attributes.
#[tokio::test]
async fn certify_csr_subject_wins_over_standard_subject_attributes() -> KResult<()> {
    let kms = test_kms().await?;
    let owner = owner();
    // Issuer: a self-signed CA certificate whose key pair the KMS creates
    let ca_id = kms
        .certify(
            Certify {
                attributes: Some(Attributes {
                    cryptographic_algorithm: Some(CryptographicAlgorithm::RSA),
                    cryptographic_length: Some(2048),
                    activation_date: Some(OffsetDateTime::now_utc() - time::Duration::seconds(1)),
                    certificate_attributes: Some(Box::new(
                        CertificateAttributes::parse_subject_line("CN=Metadata Test CA")?,
                    )),
                    vendor_attributes: Some(vec![VendorAttribute {
                        vendor_identification: VENDOR_ID_COSMIAN.to_owned(),
                        attribute_name: VENDOR_ATTR_X509_EXTENSION.to_owned(),
                        attribute_value: VendorAttributeValue::ByteString(CA_EXT.to_vec()),
                    }]),
                    ..Attributes::default()
                }),
                ..Certify::default()
            },
            &owner,
        )
        .await?
        .unique_identifier
        .to_string();
    let ca_key_id = kms
        .get_attributes(GetAttributes::from(ca_id.clone()), &owner)
        .await?
        .attributes
        .get_link(LinkType::PrivateKeyLink)
        .ok_or_else(|| err("the CA certificate has no PrivateKeyLink"))?;

    let csr_key = ec_key()?;
    let mut csr = X509ReqBuilder::new()?;
    let subject = name("from-csr")?;
    csr.set_subject_name(&subject)?;
    csr.set_pubkey(&csr_key)?;
    csr.sign(&csr_key, MessageDigest::sha256())?;
    let mut links = Attributes::default();
    links.set_link(
        LinkType::CertificateLink,
        LinkedObjectIdentifier::TextString(ca_id),
    );
    links.set_link(LinkType::PrivateKeyLink, ca_key_id);
    let request = with_text_attributes(
        &Certify {
            certificate_request_type: Some(CertificateRequestType::PKCS10),
            certificate_request_value: Some(csr.build().to_der()?),
            attributes: Some(links),
            ..Certify::default()
        },
        &[("CertificateSubjectCN", "kmipkit")],
    )?;
    let [certify, _] = json_and_binary::<Certify>(&request)?;
    let uid = kms
        .certify(certify, &owner)
        .await?
        .unique_identifier
        .to_string();
    assert_eq!(
        subject_entries(&certificate(&kms, &owner, &uid).await?),
        [
            ("CN".to_owned(), "from-csr".to_owned()),
            ("O".to_owned(), "Cosmian".to_owned()),
        ]
    );
    // The stored metadata describes the issued certificate, not the overridden request value
    let response = kms
        .get_attributes(
            GetAttributes {
                unique_identifier: Some(UniqueIdentifier::TextString(uid)),
                attribute_reference: Some(vec![AttributeReference::Standard(
                    Tag::CertificateSubjectCN,
                )]),
            },
            &owner,
        )
        .await?;
    assert_eq!(
        text_of(
            child(&to_ttlv(&response)?, "Attributes")?,
            "CertificateSubjectCN"
        )?,
        "from-csr"
    );
    Ok(())
}

fn ec_key() -> KResult<PKey<Private>> {
    Ok(PKey::from_ec_key(EcKey::generate(
        EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)?.as_ref(),
    )?)?)
}

fn name(cn: &str) -> KResult<X509Name> {
    let mut name = X509NameBuilder::new()?;
    name.append_entry_by_nid(Nid::COMMONNAME, cn)?;
    name.append_entry_by_nid(Nid::ORGANIZATIONNAME, "Cosmian")?;
    Ok(name.build())
}

/// A leaf certificate for `CN=leaf` issued by `CN=Test Issuer`, signed with ECDSA SHA-384.
fn issued_certificate() -> KResult<X509> {
    issued_certificate_named("leaf", "Test Issuer", 0x1A2B_3C4D)
}

fn issued_certificate_named(subject: &str, issuer: &str, serial: u32) -> KResult<X509> {
    let issuer_key = ec_key()?;
    let mut builder = X509::builder()?;
    builder.set_version(2)?;
    let serial = BigNum::from_u32(serial)?;
    builder.set_serial_number(serial.to_asn1_integer()?.as_ref())?;
    let (subject, issuer, key) = (name(subject)?, name(issuer)?, ec_key()?);
    builder.set_subject_name(&subject)?;
    builder.set_issuer_name(&issuer)?;
    builder.set_pubkey(&key)?;
    builder.set_not_before(Asn1Time::days_from_now(0)?.as_ref())?;
    builder.set_not_after(Asn1Time::days_from_now(30)?.as_ref())?;
    builder.sign(&issuer_key, MessageDigest::sha384())?;
    Ok(builder.build())
}

/// Register `x509`, then Get Attributes over binary TTLV: the UID, the encoded response
/// payload and its decoding.
async fn registered_certificate_attributes(
    kms: &KMS,
    owner: &UserId,
    x509: &X509,
) -> KResult<(UniqueIdentifier, Vec<u8>, TTLV)> {
    let uid = kms
        .register(
            Register {
                object_type: ObjectType::Certificate,
                attributes: Attributes {
                    object_type: Some(ObjectType::Certificate),
                    ..Attributes::default()
                },
                object: Object::Certificate(Certificate {
                    certificate_type: CertificateType::X509,
                    certificate_value: x509.to_der()?,
                }),
                protection_storage_masks: None,
            },
            owner,
        )
        .await?
        .unique_identifier;
    let response = kms
        .get_attributes(GetAttributes::from(uid.to_string()), owner)
        .await?;
    let mut ttlv = to_ttlv(&response)?;
    ttlv.tag = "ResponsePayload".into();
    let bytes = ttlv.to_bytes(KmipFlavor::Kmip2)?;
    let ttlv = TTLV::from_bytes(&bytes, KmipFlavor::Kmip2)?;
    Ok((uid, bytes, ttlv))
}

/// KMIP 2.1 §4.6, §4.22, §4.61-§4.63: Get Attributes of a registered certificate returns the
/// metadata the server SHALL set from it, with the spec encodings on the binary wire.
#[tokio::test]
async fn get_attributes_of_registered_certificate_returns_server_set_metadata() -> KResult<()> {
    let kms = test_kms().await?;
    let x509 = issued_certificate()?;
    let (uid, bytes, ttlv) = registered_certificate_attributes(&kms, &owner(), &x509).await?;
    let attributes = child(&ttlv, "Attributes")?;

    let identifier = child(attributes, "X509CertificateIdentifier")?;
    assert_eq!(
        bytes_of(identifier, "IssuerDistinguishedName")?,
        x509.issuer_name().to_der()?
    );
    assert_eq!(
        bytes_of(identifier, "CertificateSerialNumber")?,
        x509.serial_number().to_bn()?.to_vec()
    );
    let TTLValue::Enumeration(algorithm) = &child(attributes, "DigitalSignatureAlgorithm")?.value
    else {
        return Err(err("DigitalSignatureAlgorithm is not an Enumeration"));
    };
    // ECDSA with SHA-384 (KMIP 2.1 §11.17)
    assert_eq!(algorithm.value, 0x0F);
    assert_eq!(text_of(attributes, "CertificateSubjectCN")?, "leaf");
    assert_eq!(text_of(attributes, "CertificateSubjectO")?, "Cosmian");
    assert_eq!(text_of(attributes, "CertificateIssuerCN")?, "Test Issuer");
    assert_eq!(
        bytes_of(
            child(attributes, "X509CertificateIssuer")?,
            "IssuerDistinguishedName"
        )?,
        x509.issuer_name().to_der()?
    );
    assert_eq!(
        bytes_of(
            child(attributes, "X509CertificateSubject")?,
            "SubjectDistinguishedName"
        )?,
        x509.subject_name().to_der()?
    );
    // X.509 Certificate Issuer (0x4200B6) and Subject (0x4200B7) are Structures (type 0x01)
    for tag in [[0x42, 0x00, 0xB6, 0x01], [0x42, 0x00, 0xB7, 0x01]] {
        assert!(
            bytes.windows(4).any(|w| w == tag),
            "no Structure for tag {tag:02X?}"
        );
    }
    // A client still decodes the response into `Attributes`
    let decoded: GetAttributesResponse = from_ttlv(&ttlv)?;
    assert_eq!(decoded.unique_identifier, uid);
    Ok(())
}

/// `/kmip/2_1` leaves out the §4.62 / §4.63 Structures that the binary wire carries: 5.31 and
/// earlier clients decode these tags as Text Strings and would fail on the whole response.
/// `/kmip` returns them when `json_spec_names` is on (KMIP Profiles clients) and leaves them out
/// when it is off. The text subject items stay.
#[tokio::test]
async fn json_endpoints_x509_name_structures_follow_spec_names() -> KResult<()> {
    use cosmian_kms_server_database::reexport::cosmian_kmip::{
        kmip_0::{
            kmip_messages::{
                RequestMessage, RequestMessageBatchItemVersioned, RequestMessageHeader,
            },
            kmip_types::ProtocolVersion,
        },
        kmip_2_1::{kmip_messages::RequestMessageBatchItem, kmip_operations::Operation},
    };

    for spec_names in [true, false] {
        let mut config = crate::tests::test_utils::https_clap_config();
        config.kmip_policy.json_spec_names = spec_names;
        let kms = crate::tests::test_utils::test_kms_with_config(config).await?;
        let owner = UserId::from(kms.params.default_username.as_str());
        let (uid, _, binary) =
            registered_certificate_attributes(&kms, &owner, &issued_certificate()?).await?;
        // Present on the binary wire, so their absence below comes from the JSON endpoints
        for tag in ["X509CertificateIssuer", "X509CertificateSubject"] {
            child(child(&binary, "Attributes")?, tag)?;
        }

        let app = crate::tests::test_utils::test_app_with_kms(kms, None).await;
        let get_attributes = GetAttributes::from(uid.to_string());
        let request = RequestMessage {
            request_header: RequestMessageHeader {
                protocol_version: ProtocolVersion {
                    protocol_version_major: 2,
                    protocol_version_minor: 1,
                },
                batch_count: 1,
                ..Default::default()
            },
            batch_item: vec![RequestMessageBatchItemVersioned::V21(Box::new(
                RequestMessageBatchItem::new(Operation::GetAttributes(get_attributes.clone())),
            ))],
        };
        let responses: [(&str, bool, TTLV); 2] = [
            (
                "/kmip/2_1",
                false,
                crate::tests::test_utils::post_json_with_uri(
                    &app,
                    to_ttlv(&get_attributes)?,
                    "/kmip/2_1",
                )
                .await?,
            ),
            (
                "/kmip",
                spec_names,
                crate::tests::test_utils::post_json_with_uri(&app, to_ttlv(&request)?, "/kmip")
                    .await?,
            ),
        ];
        for (endpoint, expected, response) in responses {
            // the TTLV parser resolves the spec names (`X_509…`) back to `X509…`
            let json = serde_json::to_string(&response)?;
            assert!(json.contains("CertificateSubjectCN"), "{endpoint}: {json}");
            for tag in ["X509CertificateIssuer", "X509CertificateSubject"] {
                assert_eq!(
                    json.contains(tag),
                    expected,
                    "{endpoint} (json_spec_names = {spec_names}): {tag} in {json}"
                );
            }
        }
    }
    Ok(())
}

/// KMIP 2.1 §4.63 Table 155: the Subject Distinguished Name "MAY be the empty string", and the
/// Subject Alternative Name is REQUIRED "if the Subject Distinguished Name is an empty string".
#[tokio::test]
async fn get_attributes_of_san_only_certificate_returns_subject_alternative_names() -> KResult<()> {
    let kms = test_kms().await?;
    let key = ec_key()?;
    let mut builder = X509::builder()?;
    builder.set_version(2)?;
    builder.set_serial_number(BigNum::from_u32(7)?.to_asn1_integer()?.as_ref())?;
    builder.set_subject_name(&X509NameBuilder::new()?.build())?;
    let issuer = name("SAN Test CA")?;
    builder.set_issuer_name(&issuer)?;
    builder.set_pubkey(&key)?;
    builder.set_not_before(Asn1Time::days_from_now(0)?.as_ref())?;
    builder.set_not_after(Asn1Time::days_from_now(30)?.as_ref())?;
    let san = SubjectAlternativeName::new()
        .critical()
        .dns("san-only.example")
        .email("ops@example.com")
        .build(&builder.x509v3_context(None, None))?;
    builder.append_extension(san)?;
    builder.sign(&key, MessageDigest::sha256())?;
    let x509 = builder.build();

    let (_, _, ttlv) = registered_certificate_attributes(&kms, &owner(), &x509).await?;
    let subject = child(child(&ttlv, "Attributes")?, "X509CertificateSubject")?;
    assert_eq!(bytes_of(subject, "SubjectDistinguishedName")?, b"");
    let TTLValue::Structure(items) = &subject.value else {
        return Err(err("X509CertificateSubject is not a Structure"));
    };
    let alternative_names: Vec<&TTLValue> = items
        .iter()
        .filter(|item| item.tag == "SubjectAlternativeName")
        .map(|item| &item.value)
        .collect();
    // GeneralName DER: dNSName [2] and rfc822Name [1] are implicitly tagged IA5Strings
    let general_name = |tag: u8, value: &str| -> KResult<TTLValue> {
        let length = u8::try_from(value.len()).map_err(|e| err(&e.to_string()))?;
        Ok(TTLValue::ByteString(
            [&[tag, length], value.as_bytes()].concat(),
        ))
    };
    assert_eq!(
        alternative_names,
        [
            &general_name(0x82, "san-only.example")?,
            &general_name(0x81, "ops@example.com")?,
        ]
    );
    Ok(())
}

/// KMIP 2.1 §6.1.28: "Returned objects SHALL match all of the attributes in the request": the
/// certificate metadata Get Attributes reports is stored at Register, so Locate finds it.
#[tokio::test]
async fn locate_finds_a_registered_certificate_by_its_server_set_metadata() -> KResult<()> {
    let kms = test_kms().await?;
    let owner = owner();
    let x509 = issued_certificate()?;
    let (uid, _, _) = registered_certificate_attributes(&kms, &owner, &x509).await?;
    // A second certificate with another subject, issuer and serial must not match
    let (other, _, _) = registered_certificate_attributes(
        &kms,
        &owner,
        &issued_certificate_named("other leaf", "Other Issuer", 2)?,
    )
    .await?;
    let reported = kms
        .get_attributes(GetAttributes::from(uid.to_string()), &owner)
        .await?
        .attributes;
    let filters = [
        Attributes {
            certificate_subject_cn: reported.certificate_subject_cn.clone(),
            ..Attributes::default()
        },
        Attributes {
            certificate_issuer_cn: reported.certificate_issuer_cn.clone(),
            x_509_certificate_identifier: reported.x_509_certificate_identifier.clone(),
            ..Attributes::default()
        },
    ];
    for filter in filters {
        let located = kms
            .locate(
                Locate {
                    attributes: filter.clone(),
                    ..Locate::default()
                },
                &owner,
            )
            .await?
            .unique_identifier
            .unwrap_or_default();
        assert_eq!(
            located,
            std::slice::from_ref(&uid),
            "filter {filter:?} (other: {other})"
        );
    }
    Ok(())
}

/// KMIP 2.1 §4.6: the Certificate Subject items of a Certify that generates the key pair describe
/// the certificate only, so Locate by them does not also return the generated keys.
#[tokio::test]
async fn certify_generated_key_pair_does_not_carry_subject_items() -> KResult<()> {
    let kms = test_kms().await?;
    let owner = owner();
    let cn = "generated key pair subject";
    let uid = kms
        .certify(
            Certify {
                attributes: Some(Attributes {
                    cryptographic_algorithm: Some(CryptographicAlgorithm::RSA),
                    cryptographic_length: Some(2048),
                    certificate_subject_cn: Some(cn.to_owned()),
                    ..Attributes::default()
                }),
                ..Certify::default()
            },
            &owner,
        )
        .await?
        .unique_identifier;
    assert_eq!(
        subject_entries(&certificate(&kms, &owner, &uid.to_string()).await?),
        [("CN".to_owned(), cn.to_owned())]
    );
    let located = kms
        .locate(
            Locate {
                attributes: Attributes {
                    certificate_subject_cn: Some(cn.to_owned()),
                    ..Attributes::default()
                },
                ..Locate::default()
            },
            &owner,
        )
        .await?
        .unique_identifier
        .unwrap_or_default();
    assert_eq!(located, [uid]);
    Ok(())
}

/// KMIP 2.1 §4.37: the server sets Opaque Data Type when the object is registered.
#[tokio::test]
async fn register_opaque_object_sets_opaque_data_type() -> KResult<()> {
    let kms: Arc<KMS> = test_kms().await?;
    let owner = owner();
    let uid = kms
        .register(
            Register {
                object_type: ObjectType::OpaqueObject,
                attributes: Attributes {
                    object_type: Some(ObjectType::OpaqueObject),
                    ..Attributes::default()
                },
                object: Object::OpaqueObject(OpaqueObject {
                    opaque_data_type: OpaqueDataType::Vendor,
                    opaque_data_value: vec![1, 2, 3],
                }),
                protection_storage_masks: None,
            },
            &owner,
        )
        .await?
        .unique_identifier;
    let attributes = kms
        .get_attributes(GetAttributes::from(uid.to_string()), &owner)
        .await?
        .attributes;
    assert_eq!(attributes.opaque_data_type, Some(OpaqueDataType::Vendor));
    Ok(())
}

/// KMIP 2.1 §4.6 Table 40 ("Modifiable by client: No", "Deletable by client: No"): the standard
/// Certificate Subject/Issuer items are read-only, with the reasons of §6.1.2.1, §6.1.51.1
/// (Read Only Attribute) and §6.1.34.1, §6.1.13.1 (Attribute Read Only).
#[tokio::test]
async fn certificate_subject_and_issuer_items_are_read_only() -> KResult<()> {
    let kms = test_kms().await?;
    let owner = owner();
    let (uid, _, _) =
        registered_certificate_attributes(&kms, &owner, &issued_certificate()?).await?;
    let reason = |result: KResult<()>| match result {
        Err(KmsError::Kmip21Error(reason, _)) => Ok(reason),
        other => Err(err(&format!("expected a KMIP error, got {other:?}"))),
    };
    for attribute in [
        Attribute::CertificateSubjectCN("forged".to_owned()),
        Attribute::CertificateIssuerDNQualifier("forged".to_owned()),
    ] {
        let tag = attribute.tag().ok_or_else(|| err("no tag"))?;
        let add = kms
            .add_attribute(
                AddAttribute {
                    unique_identifier: uid.clone(),
                    new_attribute: attribute.clone(),
                },
                &owner,
            )
            .await
            .map(drop);
        assert_eq!(reason(add)?, ErrorReason::Read_Only_Attribute, "add {tag}");
        let set = kms
            .set_attribute(
                SetAttribute {
                    unique_identifier: Some(uid.clone()),
                    new_attribute: attribute.clone(),
                },
                &owner,
            )
            .await
            .map(drop);
        assert_eq!(reason(set)?, ErrorReason::Read_Only_Attribute, "set {tag}");
        let modify = kms
            .modify_attribute(
                ModifyAttribute {
                    unique_identifier: Some(uid.clone()),
                    current_attribute: None,
                    new_attribute: attribute.clone(),
                },
                &owner,
            )
            .await
            .map(drop);
        assert_eq!(
            reason(modify)?,
            ErrorReason::Attribute_Read_Only,
            "modify {tag}"
        );
        let delete = kms
            .delete_attribute(
                DeleteAttribute {
                    unique_identifier: Some(uid.clone()),
                    current_attribute: None,
                    attribute_references: Some(vec![AttributeReference::Standard(tag)]),
                },
                &owner,
            )
            .await
            .map(drop);
        assert_eq!(
            reason(delete)?,
            ErrorReason::Attribute_Read_Only,
            "delete {tag}"
        );
    }
    let stored = kms
        .get_attributes(GetAttributes::from(uid.to_string()), &owner)
        .await?
        .attributes;
    assert_eq!(stored.certificate_subject_cn.as_deref(), Some("leaf"));
    Ok(())
}

/// A stored certificate OpenSSL cannot parse (written before a stricter parser, or damaged) is
/// still served by Get Attributes, with its stored attributes, as before the metadata was derived.
#[tokio::test]
async fn get_attributes_of_an_unparsable_stored_certificate_succeeds() -> KResult<()> {
    let kms = test_kms().await?;
    let owner = owner();
    let attributes = Attributes {
        object_type: Some(ObjectType::Certificate),
        certificate_type: Some(CertificateType::X509),
        ..Attributes::default()
    };
    let uid = kms
        .database
        .create(
            None,
            &owner,
            &Object::Certificate(Certificate {
                certificate_type: CertificateType::X509,
                certificate_value: vec![0x30, 0x03, 0x02, 0x01],
            }),
            &attributes,
            &std::collections::HashSet::new(),
            "",
        )
        .await?;
    let reported = kms
        .get_attributes(GetAttributes::from(uid), &owner)
        .await?
        .attributes;
    assert_eq!(reported.certificate_type, Some(CertificateType::X509));
    assert_eq!(reported.certificate_subject_cn, None);
    Ok(())
}

/// KMIP 2.1 §4.6 Table 40 ("Initially set by: Server … When implicitly set: Register"): on
/// Register the server derives the certificate metadata; a supplied value does not win (only
/// Import keeps supplied values, §6.1.25).
#[tokio::test]
async fn register_derives_certificate_metadata_over_supplied_values() -> KResult<()> {
    let kms = test_kms().await?;
    let owner = owner();
    let uid = kms
        .register(
            Register {
                object_type: ObjectType::Certificate,
                attributes: Attributes {
                    object_type: Some(ObjectType::Certificate),
                    certificate_subject_cn: Some("forged".to_owned()),
                    ..Attributes::default()
                },
                object: Object::Certificate(Certificate {
                    certificate_type: CertificateType::X509,
                    certificate_value: issued_certificate()?.to_der()?,
                }),
                protection_storage_masks: None,
            },
            &owner,
        )
        .await?
        .unique_identifier;
    let reported = kms
        .get_attributes(GetAttributes::from(uid.to_string()), &owner)
        .await?
        .attributes;
    assert_eq!(reported.certificate_subject_cn.as_deref(), Some("leaf"));
    for (cn, expected) in [("forged", vec![]), ("leaf", vec![uid])] {
        let located = kms
            .locate(
                Locate {
                    attributes: Attributes {
                        certificate_subject_cn: Some(cn.to_owned()),
                        ..Attributes::default()
                    },
                    ..Locate::default()
                },
                &owner,
            )
            .await?
            .unique_identifier
            .unwrap_or_default();
        assert_eq!(located, expected, "Locate CN={cn}");
    }
    Ok(())
}

/// KMIP 2.1 §6.1.28 ("Returned objects SHALL match all of the attributes in the request"): the
/// X.509 Certificate Issuer/Subject Structures (§4.62, §4.63) are response-only and never
/// stored, so a binary Locate filtering on one is refused with `Feature Not Supported` instead
/// of returning every certificate.
#[tokio::test]
async fn locate_by_x509_name_structure_is_feature_not_supported() -> KResult<()> {
    use cosmian_kms_server_database::reexport::cosmian_kmip::{
        kmip_0::{
            kmip_messages::{
                RequestMessage, RequestMessageBatchItemVersioned, RequestMessageHeader,
                ResponseMessage, ResponseMessageBatchItemVersioned,
            },
            kmip_types::ProtocolVersion,
        },
        kmip_2_1::{kmip_messages::RequestMessageBatchItem, kmip_operations::Operation},
    };

    let kms = test_kms().await?;
    let owner = owner();
    let (_, _, ttlv_a) = registered_certificate_attributes(
        &kms,
        &owner,
        &issued_certificate_named("leaf a", "Issuer A", 1)?,
    )
    .await?;
    registered_certificate_attributes(
        &kms,
        &owner,
        &issued_certificate_named("leaf b", "Issuer B", 2)?,
    )
    .await?;
    let attributes_a = child(&ttlv_a, "Attributes")?;

    for tag in ["X509CertificateIssuer", "X509CertificateSubject"] {
        let structure = child(attributes_a, tag)?.clone();
        let request = RequestMessage {
            request_header: RequestMessageHeader {
                protocol_version: ProtocolVersion {
                    protocol_version_major: 2,
                    protocol_version_minor: 1,
                },
                batch_count: 1,
                ..Default::default()
            },
            batch_item: vec![RequestMessageBatchItemVersioned::V21(Box::new(
                RequestMessageBatchItem::new(Operation::Locate(Box::new(Locate {
                    attributes: Attributes {
                        object_type: Some(ObjectType::Certificate),
                        ..Attributes::default()
                    },
                    ..Locate::default()
                }))),
            ))],
        };
        let mut ttlv = to_ttlv(&request)?;
        let TTLValue::Structure(items) = &mut ttlv.value else {
            return Err(err("RequestMessage is not a Structure"));
        };
        let TTLValue::Structure(payload) = &mut items
            .iter_mut()
            .find(|c| c.tag == "BatchItem")
            .and_then(|item| match &mut item.value {
                TTLValue::Structure(fields) => {
                    fields.iter_mut().find(|c| c.tag == "RequestPayload")
                }
                _ => None,
            })
            .ok_or_else(|| err("no RequestPayload"))?
            .value
        else {
            return Err(err("RequestPayload is not a Structure"));
        };
        let Some(TTLValue::Structure(attributes)) = payload
            .iter_mut()
            .find(|c| c.tag == "Attributes")
            .map(|c| &mut c.value)
        else {
            return Err(err("no Attributes in the Locate payload"));
        };
        attributes.push(structure);

        let bytes = crate::routes::kmip::handle_ttlv_bytes(
            &owner,
            None,
            &ttlv.to_bytes(KmipFlavor::Kmip2)?,
            &kms,
        )
        .await;
        let response: ResponseMessage = from_ttlv(&TTLV::from_bytes(&bytes, KmipFlavor::Kmip2)?)?;
        let Some(ResponseMessageBatchItemVersioned::V21(item)) = response.batch_item.first() else {
            return Err(err("expected one KMIP 2.1 batch item"));
        };
        assert_eq!(
            item.result_reason,
            Some(ErrorReason::Feature_Not_Supported),
            "Locate by {tag}: {:?} {:?}",
            item.result_status,
            item.response_payload
        );
        let expected = format!("Locate cannot filter on {tag} structure");
        assert!(
            item.result_message
                .as_deref()
                .is_some_and(|m| m.contains(&expected)),
            "{:?}",
            item.result_message
        );
    }
    Ok(())
}
