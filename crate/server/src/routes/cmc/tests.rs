//! Tests of the CMC (RFC 5272) endpoint.
//!
//! The endpoint runs in an in-process actix application backed by a real `KMS` (temporary
//! `SQLite` database) whose CA is created with KMIP `Certify`. Requests are signed, and
//! responses verified, with the `openssl cms` command, an implementation independent of the
//! server's own; the `PKIData` itself is assembled here with a small DER writer.

#![expect(
    clippy::panic_in_result_fn,
    reason = "Result-returning tests assert with assert!/assert_eq!"
)]

use std::{path::Path, process::Command, sync::Arc};

use actix_web::{App, http::StatusCode, test, web::Data};
use cosmian_kms_access::access::Access;
use cosmian_kms_server_database::reexport::{
    cosmian_kmip::{
        kmip_0::kmip_types::{ErrorReason, State},
        kmip_2_1::{
            KmipOperation,
            extra::{VENDOR_ATTR_X509_EXTENSION, tagging::VENDOR_ID_COSMIAN},
            kmip_attributes::Attributes,
            kmip_objects::ObjectType,
            kmip_operations::Certify,
            kmip_types::{
                CertificateAttributes, CryptographicAlgorithm, UniqueIdentifier, VendorAttribute,
                VendorAttributeValue,
            },
        },
        time_normalize,
    },
    cosmian_kms_interfaces::ObjectHandle,
};
use openssl::{
    asn1::{Asn1Object, Asn1OctetString, Asn1Time},
    bn::BigNum,
    hash::MessageDigest,
    pkey::{PKey, Private},
    rsa::Rsa,
    sign::Signer,
    stack::Stack,
    x509::{
        X509, X509Extension, X509NameBuilder, X509Req,
        extension::{BasicConstraints, KeyUsage},
    },
};
use x509_parser::asn1_rs::{Any, FromDer};

use super::cmc_post;
use crate::{
    config::{ClapConfig, CmcConfig, RsaKeySize},
    core::{
        KMS,
        certificate::{find_ca_issued_certificates, retrieve_issuer_private_key_and_certificate},
        operations::{
            certify::template::{CertTemplate, ENROLLED_CERTIFICATE_POLICY_OID},
            cmc::{CmcBody, CmcOutcome, cmc_process},
            disable_key::{KeyDisableRequest, set_keys_disabled},
        },
    },
    error::KmsError,
    middlewares::UserId,
    result::KResult,
    tests::test_utils::{https_clap_config, test_kms_with_config},
};

const CA_UID: &str = "cmc-test-ca";
const CA_EXT: &[u8] = b"[v3_ca]
subjectKeyIdentifier=hash
basicConstraints=critical,CA:TRUE
keyUsage=critical,keyCertSign,crlSign,digitalSignature,keyEncipherment
";
const OID_PKI_DATA: &str = "1.3.6.1.5.5.7.12.2";
const OID_STATUS_INFO_V2: &str = "1.3.6.1.5.5.7.7.25";
const OID_TRANSACTION_ID: &str = "1.3.6.1.5.5.7.7.5";
const OID_RECIPIENT_NONCE: &str = "1.3.6.1.5.5.7.7.7";
const OID_SENDER_NONCE: &str = "1.3.6.1.5.5.7.7.6";
const OID_REVOKE_REQUEST: &str = "1.3.6.1.5.5.7.7.17";
const CONTENT_TYPE: &str = "application/pkcs7-mime; smime-type=CMC-request";
const PKCS10_CONTENT_TYPE: &str = "application/pkcs10";

// ── DER writer ───────────────────────────────────────────────────────────────

fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    if content.len() < 0x80 {
        out.push(u8::try_from(content.len()).unwrap());
    } else {
        let bytes = content.len().to_be_bytes();
        let significant: Vec<u8> = bytes.iter().copied().skip_while(|b| *b == 0).collect();
        out.push(0x80 | u8::try_from(significant.len()).unwrap());
        out.extend(significant);
    }
    out.extend_from_slice(content);
    out
}

fn seq(parts: &[&[u8]]) -> Vec<u8> {
    tlv(0x30, &parts.concat())
}

fn int(value: u32) -> Vec<u8> {
    let mut digits: Vec<u8> = value
        .to_be_bytes()
        .iter()
        .copied()
        .skip_while(|b| *b == 0)
        .collect();
    if digits.first().is_none_or(|b| *b >= 0x80) {
        digits.insert(0, 0);
    }
    tlv(0x02, &digits)
}

fn oid(dotted: &str) -> Vec<u8> {
    let object = Asn1Object::from_str(dotted).unwrap();
    tlv(0x06, object.as_slice())
}

fn control(id: u32, dotted: &str, value: &[u8]) -> Vec<u8> {
    seq(&[&int(id), &oid(dotted), &tlv(0x31, value)])
}

fn pki_data(controls: &[Vec<u8>], requests: &[Vec<u8>]) -> Vec<u8> {
    seq(&[
        &tlv(0x30, &controls.concat()),
        &tlv(0x30, &requests.concat()),
        &tlv(0x30, &[]),
        &tlv(0x30, &[]),
    ])
}

/// `tcr`: a PKCS#10 request with its body part ID.
fn tcr(id: u32, csr: &[u8]) -> Vec<u8> {
    tlv(0xa0, &[int(id).as_slice(), csr].concat())
}

// ── Keys, requests ───────────────────────────────────────────────────────────

fn rsa_key() -> PKey<Private> {
    PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap()
}

fn name(cn: &str) -> openssl::x509::X509Name {
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_text("C", "FR").unwrap();
    name.append_entry_by_text("O", "KMS Test").unwrap();
    name.append_entry_by_text("CN", cn).unwrap();
    name.build()
}

/// A PKCS#10 request for `key`, signed by `signing_key`.
fn pkcs10(cn: &str, key: &PKey<Private>, signing_key: &PKey<Private>) -> Vec<u8> {
    pkcs10_with(cn, key, signing_key, Vec::new())
}

/// A PKCS#10 request for `key`, signed by `signing_key`, requesting `extensions`.
fn pkcs10_with(
    cn: &str,
    key: &PKey<Private>,
    signing_key: &PKey<Private>,
    extensions: Vec<X509Extension>,
) -> Vec<u8> {
    let mut b = X509Req::builder().unwrap();
    b.set_version(0).unwrap();
    b.set_subject_name(&name(cn)).unwrap();
    b.set_pubkey(key).unwrap();
    if !extensions.is_empty() {
        let mut stack = Stack::new().unwrap();
        for extension in extensions {
            stack.push(extension).unwrap();
        }
        b.add_extensions(&stack).unwrap();
    }
    b.sign(signing_key, MessageDigest::sha256()).unwrap();
    b.build().to_der().unwrap()
}

/// A CRMF `CertReqMsg` (`certReqId` 1) with a signature POP by `popo_key`; `extra` adds a field to
/// the `certTemplate`.
fn crmf(
    cn: &str,
    key: &PKey<Private>,
    popo_key: &PKey<Private>,
    extra: Option<Vec<u8>>,
) -> Vec<u8> {
    let spki = key.public_key_to_der().unwrap();
    let (_, spki) = Any::from_der(&spki).unwrap();
    let mut template = vec![tlv(0xa5, &name(cn).to_der().unwrap()), tlv(0xa6, spki.data)];
    template.extend(extra);
    let cert_request = seq(&[&int(1), &tlv(0x30, &template.concat())]);
    let mut signer = Signer::new(MessageDigest::sha256(), popo_key).unwrap();
    let mut bits = vec![0];
    bits.extend(signer.sign_oneshot_to_vec(&cert_request).unwrap());
    let algorithm = seq(&[&oid("1.2.840.113549.1.1.11"), &tlv(0x05, &[])]);
    let popo = tlv(0xa1, &[algorithm, tlv(0x03, &bits)].concat());
    seq(&[&cert_request, &popo])
}

/// `crm` of a `CertReqMsg`.
fn crm(message: &[u8]) -> Vec<u8> {
    let (_, any) = Any::from_der(message).unwrap();
    tlv(0xa1, any.data)
}

// ── Fixture ──────────────────────────────────────────────────────────────────

fn config(enabled: bool) -> ClapConfig {
    config_with(
        enabled,
        CertTemplate {
            allow_any_identity: true,
            ..CertTemplate::default()
        },
    )
}

/// A configuration whose CMC requests are issued under `template`.
fn config_with(enabled: bool, template: CertTemplate) -> ClapConfig {
    let mut conf = https_clap_config();
    conf.templates.insert("cmc".to_owned(), template);
    conf.cmc = CmcConfig {
        enabled,
        ca_uid: Some(CA_UID.to_owned()),
        template: Some("cmc".to_owned()),
    };
    conf
}

fn template(kms: &KMS) -> &CertTemplate {
    kms.params
        .cmc
        .template
        .as_ref()
        .expect("the CMC template is configured")
}

/// The public keys `user` owns.
async fn public_keys_of(kms: &KMS, user: &UserId) -> KResult<usize> {
    Ok(kms
        .database
        .find(None, None, user, true, kms.vendor_id())
        .await?
        .into_iter()
        .filter(|(_, _, attributes)| attributes.object_type == Some(ObjectType::PublicKey))
        .count())
}

async fn make_kms(conf: ClapConfig) -> KResult<(Arc<KMS>, X509)> {
    cosmian_logger::log_init(None);
    let kms = Box::pin(test_kms_with_config(conf)).await?;
    let owner = owner(&kms);
    let attributes = Attributes {
        unique_identifier: Some(UniqueIdentifier::TextString(CA_UID.to_owned())),
        cryptographic_algorithm: Some(CryptographicAlgorithm::RSA),
        cryptographic_length: Some(3072),
        activation_date: Some(time_normalize()?),
        certificate_attributes: Some(Box::new(CertificateAttributes::parse_subject_line(
            "C=FR, O=KMS Test, CN=CMC Test CA",
        )?)),
        vendor_attributes: Some(vec![VendorAttribute {
            vendor_identification: VENDOR_ID_COSMIAN.to_owned(),
            attribute_name: VENDOR_ATTR_X509_EXTENSION.to_owned(),
            attribute_value: VendorAttributeValue::ByteString(CA_EXT.to_vec()),
        }]),
        ..Attributes::default()
    };
    kms.certify(
        Certify {
            attributes: Some(attributes),
            ..Certify::default()
        },
        &owner,
    )
    .await?;
    let ca = crate::routes::enrollment::load_ca_chain(&kms, CA_UID)
        .await?
        .remove(0);
    Ok((kms, ca))
}

fn owner(kms: &KMS) -> UserId {
    UserId::from(kms.params.default_username.as_str())
}

async fn ca_key_uid(kms: &KMS) -> KResult<String> {
    let (key, _) = Box::pin(retrieve_issuer_private_key_and_certificate(
        None,
        Some(ObjectHandle::from(CA_UID)),
        kms,
        &owner(kms),
    ))
    .await?;
    Ok(key.id().to_owned())
}

/// Let `user` certify with the CA (and so sign the responses).
async fn grant_certify(kms: &KMS, user: &UserId) -> KResult<()> {
    let key = ca_key_uid(kms).await?;
    for uid in [CA_UID.to_owned(), key] {
        kms.grant_access(
            &Access {
                unique_identifier: Some(UniqueIdentifier::TextString(uid)),
                user_id: user.to_string(),
                operation_types: vec![KmipOperation::Certify, KmipOperation::Create],
            },
            &owner(kms),
        )
        .await?;
    }
    Ok(())
}

/// Run `openssl <args>` in `dir`: whether it succeeded, and its output.
fn openssl(dir: &Path, args: &[&str]) -> (bool, String) {
    let output = Command::new("openssl")
        .args(args)
        .current_dir(dir)
        .output()
        .expect("the `openssl` command is required by the CMC tests");
    (
        output.status.success(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        ),
    )
}

/// A requester: a work directory with a self-signed signing certificate and key, and the CA
/// certificate.
struct Client {
    dir: tempfile::TempDir,
}

impl Client {
    fn new(ca: &X509) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let key = rsa_key();
        let name = name("cmc-client");
        let mut b = X509::builder().unwrap();
        b.set_version(2).unwrap();
        b.set_serial_number(&BigNum::from_u32(1).unwrap().to_asn1_integer().unwrap())
            .unwrap();
        b.set_subject_name(&name).unwrap();
        b.set_issuer_name(&name).unwrap();
        b.set_pubkey(&key).unwrap();
        b.set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        b.set_not_after(&Asn1Time::days_from_now(1).unwrap())
            .unwrap();
        b.sign(&key, MessageDigest::sha256()).unwrap();
        std::fs::write(dir.path().join("client.pem"), b.build().to_pem().unwrap()).unwrap();
        std::fs::write(
            dir.path().join("client.key"),
            key.private_key_to_pem_pkcs8().unwrap(),
        )
        .unwrap();
        std::fs::write(dir.path().join("ca.pem"), ca.to_pem().unwrap()).unwrap();
        Self { dir }
    }

    /// `openssl cms -sign` of `content` with content type `econtent_type`.
    fn sign(&self, econtent_type: &str, content: &[u8]) -> Vec<u8> {
        std::fs::write(self.dir.path().join("content.bin"), content).unwrap();
        let (ok, text) = openssl(
            self.dir.path(),
            &[
                "cms",
                "-sign",
                "-nodetach",
                "-binary",
                "-in",
                "content.bin",
                "-signer",
                "client.pem",
                "-inkey",
                "client.key",
                "-econtent_type",
                econtent_type,
                "-outform",
                "DER",
                "-out",
                "request.der",
                "-md",
                "sha256",
            ],
        );
        assert!(ok, "{text}");
        std::fs::read(self.dir.path().join("request.der")).unwrap()
    }

    fn full(&self, controls: &[Vec<u8>], requests: &[Vec<u8>]) -> Vec<u8> {
        self.sign(OID_PKI_DATA, &pki_data(controls, requests))
    }

    /// Verify a response signed by the CA with `openssl cms -verify`: the encapsulated
    /// `PKIResponse` and the certificates the message carries.
    fn read_response(&self, der: &[u8]) -> (Vec<u8>, Vec<X509>) {
        std::fs::write(self.dir.path().join("response.der"), der).unwrap();
        let (ok, text) = openssl(
            self.dir.path(),
            &[
                "cms",
                "-verify",
                "-inform",
                "DER",
                "-in",
                "response.der",
                "-CAfile",
                "ca.pem",
                "-purpose",
                "any",
                "-binary",
                "-out",
                "pki_response.der",
                "-certsout",
                "certs.pem",
            ],
        );
        assert!(ok && text.contains("Verification successful"), "{text}");
        let content = std::fs::read(self.dir.path().join("pki_response.der")).unwrap();
        let certs =
            X509::stack_from_pem(&std::fs::read(self.dir.path().join("certs.pem")).unwrap())
                .unwrap();
        (content, certs)
    }

    /// The certificates of a certificates-only response, read with `openssl pkcs7`.
    fn read_certs_only(&self, der: &[u8]) -> Vec<X509> {
        std::fs::write(self.dir.path().join("simple.der"), der).unwrap();
        let (ok, text) = openssl(
            self.dir.path(),
            &[
                "pkcs7",
                "-inform",
                "DER",
                "-in",
                "simple.der",
                "-print_certs",
                "-out",
                "simple.pem",
            ],
        );
        assert!(ok, "{text}");
        X509::stack_from_pem(&std::fs::read(self.dir.path().join("simple.pem")).unwrap()).unwrap()
    }
}

/// The elements of a DER value.
fn elements(data: &[u8]) -> Vec<Any<'_>> {
    let mut out = Vec::new();
    let mut rest = data;
    while !rest.is_empty() {
        let (next, any) = Any::from_der(rest).unwrap();
        out.push(any);
        rest = next;
    }
    out
}

fn number(any: &Any<'_>) -> u32 {
    any.data
        .iter()
        .fold(0, |acc, byte| (acc << 8) | u32::from(*byte))
}

/// One `CMCStatusInfoV2` of a `PKIResponse`.
#[derive(Debug, PartialEq, Eq)]
struct Status {
    code: u32,
    body_part_ids: Vec<u32>,
    fail_info: Option<u32>,
}

/// The statuses of a `PKIResponse`, and the values of its other controls by dotted OID.
fn parse_response(pki_response: &[u8]) -> (Vec<Status>, Vec<(String, Vec<u8>)>) {
    let top = elements(elements(pki_response)[0].data);
    let controls = elements(top[0].data);
    let mut statuses = Vec::new();
    let mut others = Vec::new();
    for control in controls {
        let fields = elements(control.data);
        let dotted = x509_parser::asn1_rs::Oid::new(std::borrow::Cow::Borrowed(fields[1].data))
            .to_id_string();
        let value = elements(fields[2].data).remove(0);
        if dotted == OID_STATUS_INFO_V2 {
            let parts = elements(value.data);
            statuses.push(Status {
                code: number(&parts[0]),
                body_part_ids: elements(parts[1].data).iter().map(number).collect(),
                fail_info: parts.iter().skip(2).find(|p| p.tag().0 == 2).map(number),
            });
        } else {
            others.push((dotted, value.to_der_vec_raw()));
        }
    }
    (statuses, others)
}

trait RawDer {
    fn to_der_vec_raw(&self) -> Vec<u8>;
}

impl RawDer for Any<'_> {
    fn to_der_vec_raw(&self) -> Vec<u8> {
        tlv(u8::try_from(self.tag().0).unwrap(), self.data)
    }
}

macro_rules! app {
    ($kms:expr) => {
        test::init_service(
            App::new()
                // as the server registers it (`start_kms_server.rs`): a `Data<KMS>`
                .app_data(Data::from($kms.clone()))
                .service(cmc_post),
        )
        .await
    };
}

/// POST `body` to `/cmc`: the status, the `Content-Type` and the body.
macro_rules! post_cmc {
    ($app:expr, $content_type:expr, $body:expr) => {{
        let response = test::call_service(
            &$app,
            test::TestRequest::post()
                .uri("/cmc")
                .insert_header(("Content-Type", $content_type))
                .set_payload($body)
                .to_request(),
        )
        .await;
        let status = response.status();
        let content_type = response
            .headers()
            .get("Content-Type")
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
            .to_owned();
        (
            status,
            content_type,
            test::read_body(response).await.to_vec(),
        )
    }};
}

fn issued(certs: &[X509], cn: &str) -> X509 {
    certs
        .iter()
        .find(|cert| {
            cert.subject_name()
                .entries()
                .any(|entry| entry.data().as_slice() == cn.as_bytes())
        })
        .unwrap_or_else(|| panic!("no certificate for {cn}"))
        .clone()
}

// ── Tests ────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn a_full_request_with_a_pkcs10_issues_a_certificate_openssl_verifies() -> KResult<()> {
    let (kms, ca) = make_kms(config(true)).await?;
    let app = app!(kms);
    let client = Client::new(&ca);
    let device_key = rsa_key();
    let transaction = int(4242);
    let nonce = tlv(0x04, &[7; 16]);
    let der = client.full(
        &[
            control(1, OID_TRANSACTION_ID, &transaction),
            control(2, OID_SENDER_NONCE, &nonce),
        ],
        &[tcr(3, &pkcs10("device-1", &device_key, &device_key))],
    );
    let (status, content_type, body) = post_cmc!(app, CONTENT_TYPE, der);
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        content_type,
        "application/pkcs7-mime; smime-type=CMC-response"
    );
    let (content, certs) = client.read_response(&body);
    let (statuses, others) = parse_response(&content);
    assert_eq!(
        statuses,
        vec![Status {
            code: 0,
            body_part_ids: vec![3],
            fail_info: None
        }]
    );
    // the transactionId is echoed, the senderNonce becomes the recipientNonce, a fresh nonce is set
    assert!(others.contains(&(OID_TRANSACTION_ID.to_owned(), transaction)));
    assert!(others.contains(&("1.3.6.1.5.5.7.7.7".to_owned(), nonce.clone())));
    let nonces: Vec<_> = others
        .iter()
        .filter(|(o, _)| o == OID_SENDER_NONCE)
        .collect();
    assert_eq!(nonces.len(), 1);
    assert_ne!(nonces[0].1, nonce);
    let cert = issued(&certs, "device-1");
    assert!(cert.verify(ca.public_key()?.as_ref())?);
    assert!(cert.public_key()?.public_eq(&device_key));
    // an independent chain check
    std::fs::write(client.dir.path().join("issued.pem"), cert.to_pem()?).unwrap();
    let (ok, text) = openssl(
        client.dir.path(),
        &[
            "verify",
            "-CAfile",
            "ca.pem",
            "-purpose",
            "any",
            "issued.pem",
        ],
    );
    assert!(ok, "{text}");
    Ok(())
}

#[tokio::test]
async fn a_simple_request_gets_a_certificate_only_response() -> KResult<()> {
    let (kms, ca) = make_kms(config(true)).await?;
    let app = app!(kms);
    let client = Client::new(&ca);
    let device_key = rsa_key();
    let der = client.sign(
        "1.2.840.113549.1.7.1",
        &pkcs10("simple-1", &device_key, &device_key),
    );
    let (status, content_type, body) = post_cmc!(app, CONTENT_TYPE, der);
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        content_type,
        "application/pkcs7-mime; smime-type=certs-only"
    );
    let certs = client.read_certs_only(&body);
    assert!(
        issued(&certs, "simple-1")
            .public_key()?
            .public_eq(&device_key)
    );
    assert!(
        certs
            .iter()
            .any(|c| c.to_der().unwrap() == ca.to_der().unwrap()),
        "the CA is included"
    );
    Ok(())
}

#[tokio::test]
async fn an_externally_defined_request_is_not_supported_and_stops_the_others() -> KResult<()> {
    let (kms, ca) = make_kms(config(true)).await?;
    let app = app!(kms);
    let client = Client::new(&ca);
    let key = rsa_key();
    let orm = tlv(0xa2, &[int(5), oid("1.2.3.4"), tlv(0x04, b"x")].concat());
    let der = client.full(&[], &[orm, tcr(6, &pkcs10("after-orm", &key, &key))]);
    let (status, _, body) = post_cmc!(app, CONTENT_TYPE, der);
    assert_eq!(status, StatusCode::OK);
    let (content, certs) = client.read_response(&body);
    assert_eq!(
        parse_response(&content).0,
        vec![Status {
            code: 4,
            body_part_ids: vec![5],
            fail_info: None
        }]
    );
    assert_eq!(certs.len(), 1, "only the CA certificate: nothing issued");
    Ok(())
}

#[tokio::test]
async fn a_simple_request_with_a_bad_pop_gets_a_failure_response() -> KResult<()> {
    let (kms, ca) = make_kms(config(true)).await?;
    let app = app!(kms);
    let client = Client::new(&ca);
    let der = client.sign(
        "1.2.840.113549.1.7.1",
        &pkcs10("simple-2", &rsa_key(), &rsa_key()),
    );
    let (status, content_type, body) = post_cmc!(app, CONTENT_TYPE, der);
    assert_eq!(status, StatusCode::OK);
    assert!(content_type.contains("CMC-response"));
    let (content, certs) = client.read_response(&body);
    assert_eq!(
        parse_response(&content).0,
        vec![Status {
            code: 2,
            body_part_ids: vec![1],
            fail_info: Some(9)
        }],
        "failed, popFailed"
    );
    assert!(
        certs
            .iter()
            .all(|cert| cert.to_der().unwrap() == ca.to_der().unwrap())
    );
    Ok(())
}

#[tokio::test]
async fn a_bare_pkcs10_simple_request_is_certified() -> KResult<()> {
    let (kms, ca) = make_kms(config(true)).await?;
    let app = app!(kms);
    let client = Client::new(&ca);
    let device_key = rsa_key();
    let csr = pkcs10("bare-1", &device_key, &device_key);
    for content_type in [PKCS10_CONTENT_TYPE, "Application/PKCS10"] {
        let (status, response_type, body) = post_cmc!(app, content_type, csr.clone());
        assert_eq!(status, StatusCode::OK, "{content_type}");
        assert_eq!(
            response_type,
            "application/pkcs7-mime; smime-type=certs-only"
        );
        let certs = client.read_certs_only(&body);
        let cert = issued(&certs, "bare-1");
        assert!(cert.public_key()?.public_eq(&device_key));
        assert!(cert.verify(ca.public_key()?.as_ref())?);
    }
    Ok(())
}

#[tokio::test]
async fn a_bare_pkcs10_with_a_bad_pop_gets_a_failure_response() -> KResult<()> {
    let (kms, ca) = make_kms(config(true)).await?;
    let app = app!(kms);
    let client = Client::new(&ca);
    let csr = pkcs10("bare-2", &rsa_key(), &rsa_key());
    let (status, content_type, body) = post_cmc!(app, PKCS10_CONTENT_TYPE, csr);
    assert_eq!(status, StatusCode::OK);
    assert!(content_type.contains("CMC-response"));
    let (content, certs) = client.read_response(&body);
    assert_eq!(
        parse_response(&content).0,
        vec![Status {
            code: 2,
            body_part_ids: vec![1],
            fail_info: Some(9)
        }],
        "failed, popFailed"
    );
    assert_eq!(certs.len(), 1, "only the CA certificate: nothing issued");
    Ok(())
}

#[tokio::test]
async fn an_unreadable_bare_pkcs10_is_a_400() -> KResult<()> {
    let (kms, _) = make_kms(config(true)).await?;
    let app = app!(kms);
    let key = rsa_key();
    let csr = pkcs10("bare-3", &key, &key);
    for body in [
        Vec::new(),
        b"not a PKCS#10".to_vec(),
        vec![0x04, 0x00],
        csr[..csr.len() / 2].to_vec(),
        [csr.as_slice(), &[0]].concat(),
    ] {
        assert_eq!(
            post_cmc!(app, PKCS10_CONTENT_TYPE, body).0,
            StatusCode::BAD_REQUEST
        );
    }
    Ok(())
}

#[tokio::test]
async fn a_bare_der_element_that_is_not_a_pkcs10_gets_a_bad_request_status() -> KResult<()> {
    let (kms, ca) = make_kms(config(true)).await?;
    let app = app!(kms);
    let client = Client::new(&ca);
    let (status, content_type, body) = post_cmc!(app, PKCS10_CONTENT_TYPE, vec![0x30, 0x00]);
    assert_eq!(status, StatusCode::OK);
    assert!(content_type.contains("CMC-response"));
    let (content, certs) = client.read_response(&body);
    assert_eq!(
        parse_response(&content).0,
        vec![Status {
            code: 2,
            body_part_ids: vec![1],
            fail_info: Some(2)
        }],
        "failed, badRequest"
    );
    assert_eq!(certs.len(), 1, "only the CA certificate: nothing issued");
    Ok(())
}

#[tokio::test]
async fn a_crmf_request_with_a_valid_pop_is_certified_for_its_key_and_subject() -> KResult<()> {
    let (kms, ca) = make_kms(config(true)).await?;
    let app = app!(kms);
    let client = Client::new(&ca);
    let device_key = rsa_key();
    let message = crmf("crmf-1", &device_key, &device_key, None);
    let der = client.full(&[], &[crm(&message)]);
    let (status, _, body) = post_cmc!(app, CONTENT_TYPE, der);
    assert_eq!(status, StatusCode::OK);
    let (content, certs) = client.read_response(&body);
    assert_eq!(
        parse_response(&content).0,
        vec![Status {
            code: 0,
            body_part_ids: vec![1],
            fail_info: None
        }]
    );
    let cert = issued(&certs, "crmf-1");
    assert!(cert.verify(ca.public_key()?.as_ref())?);
    assert!(cert.public_key()?.public_eq(&device_key));
    Ok(())
}

#[tokio::test]
async fn a_failed_proof_of_possession_issues_nothing() -> KResult<()> {
    let (kms, ca) = make_kms(config(true)).await?;
    let app = app!(kms);
    let client = Client::new(&ca);
    let device_key = rsa_key();
    // two PKCS#10 requests signed by another key
    let (status, _, body) = post_cmc!(
        app,
        CONTENT_TYPE,
        client.full(
            &[],
            &[
                tcr(1, &pkcs10("pop-csr", &device_key, &rsa_key())),
                tcr(2, &pkcs10("pop-csr-2", &device_key, &rsa_key())),
            ]
        )
    );
    assert_eq!(status, StatusCode::OK);
    let (content, certs) = client.read_response(&body);
    let (statuses, _) = parse_response(&content);
    assert_eq!(statuses.len(), 2);
    assert!(
        statuses
            .iter()
            .all(|s| s.code == 2 && s.fail_info == Some(9))
    );
    assert_eq!(certs.len(), 1, "only the CA certificate is returned");

    let message = crmf("pop-crmf", &device_key, &rsa_key(), None);
    let (_, _, body) = post_cmc!(app, CONTENT_TYPE, client.full(&[], &[crm(&message)]));
    let (content, certs) = client.read_response(&body);
    assert_eq!(
        parse_response(&content).0,
        vec![Status {
            code: 2,
            body_part_ids: vec![1],
            fail_info: Some(9)
        }]
    );
    assert_eq!(certs.len(), 1);
    Ok(())
}

#[tokio::test]
async fn a_crmf_template_with_extensions_is_refused() -> KResult<()> {
    let (kms, ca) = make_kms(config(true)).await?;
    let app = app!(kms);
    let client = Client::new(&ca);
    let key = rsa_key();
    let message = crmf("crmf-ext", &key, &key, Some(tlv(0xa9, &[])));
    let (_, _, body) = post_cmc!(app, CONTENT_TYPE, client.full(&[], &[crm(&message)]));
    let (content, _) = client.read_response(&body);
    assert_eq!(parse_response(&content).0[0].fail_info, Some(5));
    Ok(())
}

#[tokio::test]
async fn a_pkcs10_gets_only_what_the_template_allows() -> KResult<()> {
    let (kms, ca) = make_kms(config(true)).await?;
    let app = app!(kms);
    let client = Client::new(&ca);
    let key = rsa_key();
    // a CA certificate is refused, bare or in a Full PKI Request, and nothing is issued
    let requests = || -> Vec<(&str, X509Extension)> {
        vec![
            (
                "CA:TRUE",
                BasicConstraints::new().critical().ca().build().unwrap(),
            ),
            (
                "keyCertSign",
                KeyUsage::new()
                    .critical()
                    .key_cert_sign()
                    .crl_sign()
                    .build()
                    .unwrap(),
            ),
            (
                "nameConstraints",
                X509Extension::new_from_der(
                    &Asn1Object::from_str("2.5.29.30").unwrap(),
                    true,
                    &Asn1OctetString::new_from_bytes(&[0x30, 0x00]).unwrap(),
                )
                .unwrap(),
            ),
        ]
    };
    for (what, extension) in requests() {
        let csr = pkcs10_with("would-be-ca", &key, &key, vec![extension]);
        for (content_type, der, body_part_id) in [
            (PKCS10_CONTENT_TYPE, csr.clone(), 1),
            (CONTENT_TYPE, client.full(&[], &[tcr(4, &csr)]), 4),
        ] {
            let (status, response_type, body) = post_cmc!(app, content_type, der);
            assert_eq!(status, StatusCode::OK);
            assert!(response_type.contains("CMC-response"), "{what}");
            let (content, certs) = client.read_response(&body);
            assert_eq!(
                parse_response(&content).0,
                vec![Status {
                    code: 2,
                    body_part_ids: vec![body_part_id],
                    fail_info: Some(2)
                }],
                "{what}: failed, badRequest"
            );
            assert_eq!(certs.len(), 1, "only the CA certificate: nothing issued");
        }
    }
    // an end-entity request is issued with the template EKU and the enrolled-certificate policy
    let csr = pkcs10_with(
        "leaf",
        &key,
        &key,
        vec![KeyUsage::new().critical().digital_signature().build()?],
    );
    let (status, _, body) = post_cmc!(app, PKCS10_CONTENT_TYPE, csr);
    assert_eq!(status, StatusCode::OK);
    let cert = issued(&client.read_certs_only(&body), "leaf");
    std::fs::write(client.dir.path().join("leaf.pem"), cert.to_pem()?).unwrap();
    let (ok, text) = openssl(
        client.dir.path(),
        &["x509", "-in", "leaf.pem", "-noout", "-text"],
    );
    assert!(ok, "{text}");
    assert!(!text.contains("CA:TRUE"), "{text}");
    assert!(text.contains("TLS Web Client Authentication"), "{text}");
    assert!(text.contains(ENROLLED_CERTIFICATE_POLICY_OID), "{text}");
    Ok(())
}

#[tokio::test]
async fn a_crmf_request_is_checked_against_the_template() -> KResult<()> {
    let (kms, ca) = make_kms(config_with(
        true,
        CertTemplate {
            subject_cn_regex: Some("dev-[0-9]+".to_owned()),
            ..CertTemplate::default()
        },
    ))
    .await?;
    let app = app!(kms);
    let client = Client::new(&ca);
    let key = rsa_key();
    let caller = owner(&kms);
    let keys = public_keys_of(&kms, &caller).await?;
    let message = crmf("not-a-device", &key, &key, None);
    let (_, _, body) = post_cmc!(app, CONTENT_TYPE, client.full(&[], &[crm(&message)]));
    let (content, certs) = client.read_response(&body);
    assert_eq!(
        parse_response(&content).0,
        vec![Status {
            code: 2,
            body_part_ids: vec![1],
            fail_info: Some(2)
        }]
    );
    assert_eq!(certs.len(), 1, "only the CA certificate: nothing issued");
    assert_eq!(
        public_keys_of(&kms, &caller).await?,
        keys,
        "a refused key is not registered"
    );
    let message = crmf("dev-1", &key, &key, None);
    let (_, _, body) = post_cmc!(app, CONTENT_TYPE, client.full(&[], &[crm(&message)]));
    let (content, certs) = client.read_response(&body);
    assert_eq!(parse_response(&content).0[0].code, 0);
    let cert = issued(&certs, "dev-1");
    let policies = cert
        .to_text()?
        .windows(ENROLLED_CERTIFICATE_POLICY_OID.len())
        .any(|w| w == ENROLLED_CERTIFICATE_POLICY_OID.as_bytes());
    assert!(policies, "the enrolled-certificate policy is set");
    Ok(())
}

#[tokio::test]
async fn a_crmf_key_refused_by_certify_is_not_left_behind() -> KResult<()> {
    // Certify refuses RSA-2048 subject keys; the CMC template does not
    let mut conf = config(true);
    conf.kmip_policy.policy_id = Some("CUSTOM".to_owned());
    conf.kmip_policy.allowlists.rsa_key_sizes = Some(vec![RsaKeySize::Rsa3072]);
    let (kms, ca) = make_kms(conf).await?;
    let app = app!(kms);
    let client = Client::new(&ca);
    let key = rsa_key();
    let caller = owner(&kms);
    let keys = public_keys_of(&kms, &caller).await?;
    let message = crmf("too-short", &key, &key, None);
    let (status, _, body) = post_cmc!(app, CONTENT_TYPE, client.full(&[], &[crm(&message)]));
    assert_eq!(status, StatusCode::OK);
    let (content, certs) = client.read_response(&body);
    assert_eq!(
        parse_response(&content).0,
        vec![Status {
            code: 2,
            body_part_ids: vec![1],
            fail_info: Some(2)
        }]
    );
    assert_eq!(certs.len(), 1, "only the CA certificate: nothing issued");
    assert_eq!(
        public_keys_of(&kms, &caller).await?,
        keys,
        "the registered key is deleted"
    );
    Ok(())
}

#[tokio::test]
async fn a_tampered_or_malformed_request_is_a_400() -> KResult<()> {
    let (kms, ca) = make_kms(config(true)).await?;
    let app = app!(kms);
    let client = Client::new(&ca);
    let key = rsa_key();
    let der = client.full(&[], &[tcr(1, &pkcs10("tamper-me", &key, &key))]);
    // flip a byte of the signed content
    let mut tampered = der.clone();
    let at = tampered
        .windows(b"tamper-me".len())
        .position(|w| w == b"tamper-me")
        .unwrap();
    tampered[at] = b'T';
    assert_eq!(
        post_cmc!(app, CONTENT_TYPE, tampered).0,
        StatusCode::BAD_REQUEST
    );
    // truncated, garbage, empty
    assert_eq!(
        post_cmc!(app, CONTENT_TYPE, der[..der.len() / 2].to_vec()).0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        post_cmc!(app, CONTENT_TYPE, b"not CMS".to_vec()).0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        post_cmc!(app, CONTENT_TYPE, Vec::<u8>::new()).0,
        StatusCode::BAD_REQUEST
    );
    // a signed message that is not a CMC request
    let other = client.sign("1.2.840.113549.1.7.1", b"hello");
    assert_eq!(
        post_cmc!(app, CONTENT_TYPE, other).0,
        StatusCode::BAD_REQUEST
    );
    // the same body is fine once untouched
    assert_eq!(post_cmc!(app, CONTENT_TYPE, der).0, StatusCode::OK);
    Ok(())
}

#[tokio::test]
async fn a_reserved_or_duplicate_body_part_id_or_too_many_parts_is_a_400() -> KResult<()> {
    let (kms, ca) = make_kms(config(true)).await?;
    let app = app!(kms);
    let client = Client::new(&ca);
    let key = rsa_key();
    let csr = pkcs10("dup", &key, &key);
    let der = client.full(&[], &[tcr(1, &csr), tcr(1, &csr)]);
    assert_eq!(post_cmc!(app, CONTENT_TYPE, der).0, StatusCode::BAD_REQUEST);
    // bodyPartID 0 designates the PKIData itself (RFC 5272 §3.2.2)
    let der = client.full(&[], &[tcr(0, &csr)]);
    assert_eq!(post_cmc!(app, CONTENT_TYPE, der).0, StatusCode::BAD_REQUEST);
    let many: Vec<Vec<u8>> = (1..=17).map(|id| tcr(id, &csr)).collect();
    let der = client.full(&[], &many);
    assert_eq!(post_cmc!(app, CONTENT_TYPE, der).0, StatusCode::BAD_REQUEST);
    // 32 controls are read, 33 are refused before anything is processed
    let nonces = |count: u32| -> Vec<Vec<u8>> {
        (1..=count)
            .map(|id| control(id, OID_RECIPIENT_NONCE, &tlv(0x04, b"n")))
            .collect()
    };
    let der = client.full(&nonces(32), &[tcr(100, &csr)]);
    assert_eq!(post_cmc!(app, CONTENT_TYPE, der).0, StatusCode::OK);
    let der = client.full(&nonces(33), &[tcr(100, &csr)]);
    assert_eq!(post_cmc!(app, CONTENT_TYPE, der).0, StatusCode::BAD_REQUEST);
    Ok(())
}

#[tokio::test]
async fn unknown_and_repeated_controls_fail_the_request_and_issue_nothing() -> KResult<()> {
    let (kms, ca) = make_kms(config(true)).await?;
    let app = app!(kms);
    let client = Client::new(&ca);
    let key = rsa_key();
    let csr = tcr(9, &pkcs10("ctl", &key, &key));
    // an unknown control (id-cmc-dataReturn) and a repeated transactionId
    let der = client.full(
        &[
            control(1, "1.3.6.1.5.5.7.7.4", &tlv(0x04, b"x")),
            control(2, OID_TRANSACTION_ID, &int(1)),
            control(3, OID_TRANSACTION_ID, &int(2)),
        ],
        std::slice::from_ref(&csr),
    );
    let (status, _, body) = post_cmc!(app, CONTENT_TYPE, der);
    assert_eq!(status, StatusCode::OK);
    let (content, certs) = client.read_response(&body);
    let (statuses, _) = parse_response(&content);
    assert_eq!(
        statuses,
        vec![Status {
            code: 2,
            body_part_ids: vec![1, 3],
            fail_info: Some(2)
        }]
    );
    assert_eq!(certs.len(), 1);
    // a request with no request and no control is refused too
    let der = client.full(&[], &[]);
    let (_, _, body) = post_cmc!(app, CONTENT_TYPE, der);
    let (content, _) = client.read_response(&body);
    assert_eq!(
        parse_response(&content).0,
        vec![Status {
            code: 2,
            body_part_ids: vec![0],
            fail_info: Some(2)
        }],
        "failed, badRequest for the PKIData"
    );
    Ok(())
}

#[tokio::test]
async fn a_replayed_request_gets_a_fresh_response_and_a_new_certificate() -> KResult<()> {
    let (kms, ca) = make_kms(config(true)).await?;
    let app = app!(kms);
    let client = Client::new(&ca);
    let key = rsa_key();
    let der = client.full(
        &[control(1, OID_SENDER_NONCE, &tlv(0x04, &[1; 16]))],
        &[tcr(2, &pkcs10("replay", &key, &key))],
    );
    let (_, _, first) = post_cmc!(app, CONTENT_TYPE, der.clone());
    let (_, _, second) = post_cmc!(app, CONTENT_TYPE, der);
    let (c1, certs1) = client.read_response(&first);
    let (c2, certs2) = client.read_response(&second);
    let nonce = |content: &[u8]| {
        parse_response(content)
            .1
            .into_iter()
            .find(|(o, _)| o == OID_SENDER_NONCE)
            .unwrap()
            .1
    };
    assert_ne!(
        nonce(&c1),
        nonce(&c2),
        "each response has its own senderNonce"
    );
    assert_ne!(
        issued(&certs1, "replay").serial_number().to_bn()?,
        issued(&certs2, "replay").serial_number().to_bn()?
    );
    Ok(())
}

#[tokio::test]
async fn disabled_wrong_media_type_and_unconfigured_endpoint() -> KResult<()> {
    let (kms, ca) = make_kms(config(false)).await?;
    let app = app!(kms);
    let client = Client::new(&ca);
    let der = client.full(&[], &[]);
    assert_eq!(
        post_cmc!(app, CONTENT_TYPE, der.clone()).0,
        StatusCode::NOT_FOUND
    );

    let (kms, _) = make_kms(config(true)).await?;
    let app = app!(kms);
    for content_type in [
        "application/octet-stream",
        "application/json",
        "application/pkcs7-mime; smime-type=certs-only",
    ] {
        assert_eq!(
            post_cmc!(app, content_type, der.clone()).0,
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "{content_type}"
        );
    }
    // a bare media type, and the RFC 5273 spelling in other cases, are accepted
    for content_type in [
        "application/pkcs7-mime",
        "Application/PKCS7-MIME; SMIME-TYPE=cmc-request",
    ] {
        assert_ne!(
            post_cmc!(app, content_type, der.clone()).0,
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "{content_type}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn a_caller_without_the_certify_right_on_the_ca_is_refused() -> KResult<()> {
    let (kms, ca) = make_kms(config(true)).await?;
    let client = Client::new(&ca);
    let key = rsa_key();
    let der = client.full(&[], &[tcr(1, &pkcs10("mallory-dev", &key, &key))]);
    let mallory = UserId::from("mallory@example.com");
    let denied = Box::pin(cmc_process(
        &kms,
        CA_UID,
        template(&kms),
        CmcBody::SignedData(&der),
        &mallory,
    ))
    .await;
    assert!(
        matches!(
            denied,
            Err(KmsError::Kmip21Error(ErrorReason::Object_Not_Found, _))
        ),
        "{denied:?}"
    );
    // a garbage body learns nothing more than a valid one: the refusal comes first
    for garbage in [CmcBody::SignedData(b"garbage"), CmcBody::Pkcs10(b"garbage")] {
        let denied = Box::pin(cmc_process(&kms, CA_UID, template(&kms), garbage, &mallory)).await;
        assert!(
            matches!(
                denied,
                Err(KmsError::Kmip21Error(ErrorReason::Object_Not_Found, _))
            ),
            "{denied:?}"
        );
    }
    // once granted, the same request is processed
    grant_certify(&kms, &mallory).await?;
    let outcome = Box::pin(cmc_process(
        &kms,
        CA_UID,
        template(&kms),
        CmcBody::SignedData(&der),
        &mallory,
    ))
    .await?;
    assert!(matches!(
        outcome,
        CmcOutcome::Response { simple: false, .. }
    ));
    Ok(())
}

#[tokio::test]
async fn a_disabled_ca_key_is_refused() -> KResult<()> {
    let (kms, ca) = make_kms(config(true)).await?;
    let client = Client::new(&ca);
    let key = rsa_key();
    let der = client.full(&[], &[tcr(1, &pkcs10("disabled-dev", &key, &key))]);
    let ca_key = ca_key_uid(&kms).await?;
    let officer = owner(&kms);
    let toggle = |disabled| {
        set_keys_disabled(
            &kms,
            KeyDisableRequest {
                unique_identifier: Some(ca_key.clone()),
                tags: None,
            },
            disabled,
            &officer,
        )
    };
    toggle(true).await?;
    let refused = Box::pin(cmc_process(
        &kms,
        CA_UID,
        template(&kms),
        CmcBody::SignedData(&der),
        &owner(&kms),
    ))
    .await;
    assert!(
        refused.is_err_and(|e| e.to_string().contains("disabled")),
        "a disabled CA key issues nothing"
    );
    toggle(false).await?;
    let outcome = Box::pin(cmc_process(
        &kms,
        CA_UID,
        template(&kms),
        CmcBody::SignedData(&der),
        &owner(&kms),
    ))
    .await?;
    assert!(matches!(outcome, CmcOutcome::Response { .. }));
    Ok(())
}

/// A certificate of serial 99 the CA did not issue.
fn stranger(key: &PKey<Private>) -> X509 {
    let mut b = X509::builder().unwrap();
    b.set_version(2).unwrap();
    b.set_serial_number(&BigNum::from_u32(99).unwrap().to_asn1_integer().unwrap())
        .unwrap();
    b.set_subject_name(&name("stranger")).unwrap();
    b.set_issuer_name(&name("other-ca")).unwrap();
    b.set_pubkey(key).unwrap();
    b.set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    b.set_not_after(&Asn1Time::days_from_now(1).unwrap())
        .unwrap();
    b.sign(key, MessageDigest::sha256()).unwrap();
    b.build()
}

/// A `RevokeRequest` control value for `cert` (reason `keyCompromise`).
fn revoke_request(ca: &X509, cert: &X509, reason: u8) -> Vec<u8> {
    let serial = cert.serial_number().to_bn().unwrap().to_vec();
    let serial = if serial.first().is_some_and(|b| *b >= 0x80) {
        [vec![0], serial].concat()
    } else {
        serial
    };
    seq(&[
        &ca.subject_name().to_der().unwrap(),
        &tlv(0x02, &serial),
        &tlv(0x0a, &[reason]),
    ])
}

#[tokio::test]
async fn a_revoke_request_revokes_what_the_caller_may_revoke() -> KResult<()> {
    let (kms, ca) = make_kms(config(true)).await?;
    let app = app!(kms);
    let client = Client::new(&ca);
    let key = rsa_key();
    let (_, _, body) = post_cmc!(
        app,
        CONTENT_TYPE,
        client.full(&[], &[tcr(1, &pkcs10("to-revoke", &key, &key))])
    );
    let (_, certs) = client.read_response(&body);
    let cert = issued(&certs, "to-revoke");
    let serial = cert
        .serial_number()
        .to_bn()?
        .to_hex_str()?
        .to_ascii_uppercase();
    let state = || async {
        let (ca_object, _) = Box::pin(retrieve_issuer_private_key_and_certificate(
            None,
            Some(ObjectHandle::from(CA_UID)),
            &kms,
            &owner(&kms),
        ))
        .await?;
        let ca_object = kms
            .database
            .retrieve_object(CA_UID)
            .await?
            .unwrap_or_else(|| panic!("the CA {} is stored", ca_object.id()));
        let found = find_ca_issued_certificates(
            &kms,
            &ca_object,
            &ca,
            &std::iter::once(serial.clone()).collect(),
        )
        .await?;
        KResult::Ok(found[&serial][0].1)
    };
    assert_eq!(state().await?, State::Active);

    // an unknown serial, and a certificate of another issuer, are refused
    let stranger = stranger(&key);
    let (_, _, body) = post_cmc!(
        app,
        CONTENT_TYPE,
        client.full(
            &[
                control(1, OID_REVOKE_REQUEST, &revoke_request(&ca, &stranger, 1)),
                control(2, OID_REVOKE_REQUEST, &revoke_request(&stranger, &cert, 1)),
                control(3, OID_REVOKE_REQUEST, &revoke_request(&ca, &cert, 7)),
            ],
            &[]
        )
    );
    let (content, _) = client.read_response(&body);
    let (statuses, _) = parse_response(&content);
    assert_eq!(
        statuses
            .iter()
            .map(|s| (s.code, s.fail_info))
            .collect::<Vec<_>>(),
        vec![(2, Some(4)), (2, Some(4)), (2, Some(2))],
        "unknown serial, wrong issuer, unsupported reason"
    );
    assert_eq!(state().await?, State::Active);

    // a user who may certify with the CA but owns nothing and holds no revoke right
    let mallory = UserId::from("mallory@example.com");
    grant_certify(&kms, &mallory).await?;
    let outcome = Box::pin(cmc_process(
        &kms,
        CA_UID,
        template(&kms),
        CmcBody::SignedData(&client.full(
            &[control(
                1,
                OID_REVOKE_REQUEST,
                &revoke_request(&ca, &cert, 1),
            )],
            &[],
        )),
        &mallory,
    ))
    .await?;
    let CmcOutcome::Response { der, .. } = outcome else {
        panic!("a response");
    };
    let (content, _) = client.read_response(&der);
    assert_eq!(
        parse_response(&content).0,
        vec![Status {
            code: 2,
            body_part_ids: vec![1],
            fail_info: Some(2)
        }],
        "failed, badRequest: the stranger cannot see the certificate"
    );
    assert_eq!(state().await?, State::Active, "not revoked by a stranger");

    // the owner revokes it
    let (_, _, body) = post_cmc!(
        app,
        CONTENT_TYPE,
        client.full(
            &[control(
                1,
                OID_REVOKE_REQUEST,
                &revoke_request(&ca, &cert, 1)
            )],
            &[]
        )
    );
    let (content, _) = client.read_response(&body);
    assert_eq!(parse_response(&content).0[0].code, 0);
    assert_ne!(state().await?, State::Active);
    Ok(())
}

#[tokio::test]
async fn several_revoke_requests_in_one_message_each_get_their_status() -> KResult<()> {
    let (kms, ca) = make_kms(config(true)).await?;
    let app = app!(kms);
    let client = Client::new(&ca);
    let key = rsa_key();
    let (_, _, body) = post_cmc!(
        app,
        CONTENT_TYPE,
        client.full(
            &[],
            &[
                tcr(1, &pkcs10("revoke-a", &key, &key)),
                tcr(2, &pkcs10("revoke-b", &key, &key)),
            ]
        )
    );
    let (_, certs) = client.read_response(&body);
    let (a, b) = (issued(&certs, "revoke-a"), issued(&certs, "revoke-b"));
    let (_, _, body) = post_cmc!(
        app,
        CONTENT_TYPE,
        client.full(
            &[
                control(4, OID_REVOKE_REQUEST, &revoke_request(&ca, &a, 1)),
                control(
                    5,
                    OID_REVOKE_REQUEST,
                    &revoke_request(&ca, &stranger(&key), 1)
                ),
                control(6, OID_REVOKE_REQUEST, &revoke_request(&ca, &b, 4)),
                control(7, OID_REVOKE_REQUEST, &revoke_request(&ca, &b, 7)),
            ],
            &[]
        )
    );
    let (content, _) = client.read_response(&body);
    assert_eq!(
        parse_response(&content)
            .0
            .iter()
            .map(|s| (s.body_part_ids.clone(), s.code, s.fail_info))
            .collect::<Vec<_>>(),
        vec![
            (vec![4], 0, None),
            (vec![5], 2, Some(4)),
            (vec![6], 0, None),
            (vec![7], 2, Some(2)),
        ],
        "revoked, unknown serial, revoked, unsupported reason: in the order of the controls"
    );
    let ca_object = kms.database.retrieve_object(CA_UID).await?.unwrap();
    let serials = [&a, &b]
        .iter()
        .map(|cert| {
            cert.serial_number()
                .to_bn()
                .unwrap()
                .to_hex_str()
                .unwrap()
                .to_ascii_uppercase()
        })
        .collect();
    let found = find_ca_issued_certificates(&kms, &ca_object, &ca, &serials).await?;
    for serial in &serials {
        assert_ne!(found[serial][0].1, State::Active, "{serial} is revoked");
    }
    Ok(())
}
