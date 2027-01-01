//! X.509 fixtures for the OpenSSL error-queue regression tests (#1888).

use cosmian_kms_server_database::reexport::{
    cosmian_kmip::kmip_2_1::{
        kmip_objects::{Object, ObjectType},
        kmip_types::KeyFormatType,
    },
    cosmian_kms_crypto::openssl::{openssl_private_key_to_kmip, openssl_public_key_to_kmip},
};
use openssl::{
    asn1::Asn1Time,
    bn::BigNum,
    ec::{EcGroup, EcKey},
    error::ErrorStack,
    hash::MessageDigest,
    nid::Nid,
    pkey::{PKey, PKeyRef, Private},
    rsa::Rsa,
    x509::{
        X509, X509NameBuilder, X509Ref, X509Req,
        extension::{BasicConstraints, KeyUsage},
    },
};

use crate::result::KResult;

pub(crate) fn rsa_key() -> PKey<Private> {
    PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap()
}

pub(crate) fn p256_key() -> PKey<Private> {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
    PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap()
}

/// `key` in `format` as a KMIP private key, or its public half for any other `object_type`.
pub(crate) fn kmip_key(
    key: &PKey<Private>,
    object_type: ObjectType,
    format: KeyFormatType,
) -> KResult<Object> {
    Ok(if object_type == ObjectType::PrivateKey {
        openssl_private_key_to_kmip(key, format, None)?
    } else {
        openssl_public_key_to_kmip(
            &PKey::public_key_from_der(&key.public_key_to_der()?)?,
            format,
            None,
        )?
    })
}

/// A certificate for `key` named `cn`, valid for a day. Self-signed CA when `issuer` is `None`,
/// otherwise an end-entity certificate naming `issuer.0` as issuer and signed by `issuer.1`
/// (pass another key to get a bad signature). `crl_uri` adds a CRL distribution point.
pub(crate) fn certificate(
    cn: &str,
    key: &PKeyRef<Private>,
    issuer: Option<(&X509Ref, &PKeyRef<Private>)>,
    crl_uri: Option<&str>,
) -> X509 {
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", cn).unwrap();
    let name = name.build();
    let mut b = X509::builder().unwrap();
    b.set_version(2).unwrap();
    b.set_serial_number(&BigNum::from_u32(7).unwrap().to_asn1_integer().unwrap())
        .unwrap();
    b.set_subject_name(&name).unwrap();
    b.set_issuer_name(issuer.map_or(&name, |(ca, _)| ca.subject_name()))
        .unwrap();
    b.set_pubkey(key).unwrap();
    b.set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    b.set_not_after(&Asn1Time::days_from_now(1).unwrap())
        .unwrap();
    if issuer.is_none() {
        b.append_extension(BasicConstraints::new().critical().ca().build().unwrap())
            .unwrap();
        b.append_extension(
            KeyUsage::new()
                .critical()
                .key_cert_sign()
                .crl_sign()
                .build()
                .unwrap(),
        )
        .unwrap();
    }
    if let Some(uri) = crl_uri {
        #[expect(
            deprecated,
            reason = "no typed builder for crlDistributionPoints in rust-openssl"
        )]
        let cdp = openssl::x509::X509Extension::new_nid(
            None,
            None,
            Nid::CRL_DISTRIBUTION_POINTS,
            &format!("URI:{uri}"),
        )
        .unwrap();
        b.append_extension(cdp).unwrap();
    }
    b.sign(
        issuer.map_or(key, |(_, signer)| signer),
        MessageDigest::sha256(),
    )
    .unwrap();
    b.build()
}

/// A PKCS#10 request for `key`, self-signed.
pub(crate) fn csr(key: &PKeyRef<Private>) -> X509Req {
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", "error-queue.example.org")
        .unwrap();
    let mut b = X509Req::builder().unwrap();
    b.set_version(0).unwrap();
    b.set_subject_name(&name.build()).unwrap();
    b.set_pubkey(key).unwrap();
    b.sign(key, MessageDigest::sha256()).unwrap();
    b.build()
}

/// `der` with its last byte (inside the signature value) flipped.
pub(crate) fn flip_last_byte(der: &[u8]) -> Vec<u8> {
    let mut der = der.to_vec();
    *der.last_mut().unwrap() ^= 0x01;
    der
}

/// `certificate` with a corrupted signature value.
pub(crate) fn with_bad_signature(certificate: &X509Ref) -> X509 {
    X509::from_der(&flip_last_byte(&certificate.to_der().unwrap())).unwrap()
}

pub(crate) fn clear_error_queue() {
    drop(ErrorStack::get());
}

#[track_caller]
pub(crate) fn assert_error_queue_empty() {
    let errors = ErrorStack::get();
    assert!(
        errors.errors().is_empty(),
        "OpenSSL error queue not drained: {errors}"
    );
}
