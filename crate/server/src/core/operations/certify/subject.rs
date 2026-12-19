use std::collections::HashSet;

use cosmian_kms_server_database::reexport::{
    cosmian_kmip::kmip_2_1::{
        kmip_attributes::Attributes, kmip_objects::Object, kmip_types::UniqueIdentifier,
    },
    cosmian_kms_crypto::openssl::{
        kmip_public_key_to_openssl, oid::asn1_object, openssl_certificate_extensions,
    },
    cosmian_kms_interfaces::ObjectWithMetadata,
};
use openssl::{
    nid::Nid,
    pkey::{PKey, Public},
    x509::{X509, X509Extension, X509Name, X509NameRef, X509Req},
};
use x509_parser::prelude::{
    FromDer, ParsedCriAttribute, X509Certificate, X509CertificationRequest,
};

use crate::{kms_error, result::KResult};

/// This holds `KeyPair` information when one is created for the subject
pub(crate) struct KeyPairData {
    pub(crate) private_key_id: UniqueIdentifier,
    pub(crate) private_key_object: Object,
    pub(crate) private_key_tags: HashSet<String>,
    pub(crate) public_key_id: UniqueIdentifier,
    pub(crate) public_key_object: Object,
    pub(crate) public_key_tags: HashSet<String>,
}

/// The party that gets signed by the issuer and gets the certificate
pub(crate) enum Subject {
    X509Req(
        /// Unique identifier of the certificate to create
        UniqueIdentifier,
        /// Certificate request PKCS#10
        X509Req,
    ),
    Certificate(
        /// Unique identifier of the certificate to renew
        UniqueIdentifier,
        /// Certificate to renew
        X509,
        /// The attributes of the certificate to renew
        Box<Attributes>,
        /// Authoritative DB tag index entries for the certificate being renewed
        HashSet<String>,
    ),
    PublicKeyAndSubjectName(
        /// Unique identifier of the certificate to create
        UniqueIdentifier,
        /// Public key of the certificate
        Box<ObjectWithMetadata>,
        /// Subject name of the certificate
        X509Name,
    ),
    KeypairAndSubjectName(
        /// Unique identifier of the certificate to create
        UniqueIdentifier,
        /// Generated `KeyPair` from which the certificate is created
        Box<KeyPairData>,
        /// Subject name of the certificate
        X509Name,
    ),
}

impl Subject {
    pub(crate) fn subject_name(&self) -> &X509NameRef {
        match self {
            Self::X509Req(_, req) => req.subject_name(),
            Self::Certificate(_, x509, _, _) => x509.subject_name(),
            Self::PublicKeyAndSubjectName(_, _owm, sn) => sn.as_ref(),
            Self::KeypairAndSubjectName(_, _keypair, sn) => sn.as_ref(),
        }
    }

    pub(crate) fn public_key(&self) -> KResult<PKey<Public>> {
        match self {
            Self::X509Req(_, req) => req
                .public_key()
                .map_err(|e| kms_error!("No public key: {e}")),
            Self::Certificate(_, x509, _, _) => x509
                .public_key()
                .map_err(|e| kms_error!("No public key: {e}")),
            Self::PublicKeyAndSubjectName(_, owm, _sn) => {
                kmip_public_key_to_openssl(owm.object()).map_err(Into::into)
            }
            Self::KeypairAndSubjectName(_, keypair, _sn) => {
                kmip_public_key_to_openssl(&keypair.public_key_object).map_err(Into::into)
            }
        }
    }

    pub(crate) fn extensions(&self) -> KResult<Vec<X509Extension>> {
        match self {
            Self::X509Req(_, req) => req
                .extensions()
                .map(|stack| stack.into_iter().collect::<Vec<_>>())
                .map_err(|e| kms_error!("No extensions: {e}")),
            Self::Certificate(_, x509, _, _) => {
                openssl_certificate_extensions(x509).map_err(Into::into)
            }
            _ => Ok(vec![]),
        }
    }

    /// Returns `true` when the subject already carries a `crlDistributionPoints` extension
    /// (OID `2.5.29.31`, DER bytes `55 1d 1f`).
    ///
    /// This prevents [`crate::core::operations::certify::build_certificate`] from injecting
    /// a duplicate CDP when re-certifying a certificate that was previously issued with one.
    pub(crate) fn has_crl_distribution_points(&self) -> bool {
        // OID of id-ce-cRLDistributionPoints, as OpenSSL registers it (DER content octets)
        let Ok(cdp_oid) = asn1_object(Nid::CRL_DISTRIBUTION_POINTS) else {
            return false;
        };
        let cdp_oid = cdp_oid.as_slice();
        match self {
            Self::Certificate(_, x509, _, _) => {
                let Ok(der) = x509.to_der() else { return false };
                let Ok((_, parsed)) = X509Certificate::from_der(&der) else {
                    return false;
                };
                parsed
                    .extensions()
                    .iter()
                    .any(|ext| ext.oid.as_bytes() == cdp_oid)
            }
            Self::X509Req(_, req) => {
                // CSR extensions live inside the requestedExtensions (extensionRequest) attribute
                let Ok(der) = req.to_der() else { return false };
                let Ok((_, csr)) = X509CertificationRequest::from_der(&der) else {
                    // x509-parser is stricter than OpenSSL (for example duplicate extensions):
                    // a CSR OpenSSL accepted must still be checked, otherwise the caller would
                    // inject a second CDP. Raw OID search is the conservative fallback.
                    return der.windows(cdp_oid.len()).any(|window| window == cdp_oid);
                };
                csr.certification_request_info
                    .iter_attributes()
                    .any(|attr| match attr.parsed_attribute() {
                        ParsedCriAttribute::ExtensionRequest(requested) => requested
                            .extensions
                            .iter()
                            .any(|ext| ext.oid.as_bytes() == cdp_oid),
                        _ => false,
                    })
            }
            _ => false,
        }
    }

    pub(crate) fn tags(&self) -> HashSet<String> {
        match self {
            Self::Certificate(_, _, _, db_tags) => db_tags.clone(),
            // It is an open question whether the tags from an existing public key should be
            // added to those of the certificate. For now, we return an empty set.
            _ => HashSet::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::kmip_types::UniqueIdentifier;
    use openssl::{
        asn1::{Asn1Object, Asn1OctetString},
        ec::{EcGroup, EcKey},
        hash::MessageDigest,
        nid::Nid,
        pkey::PKey,
        stack::Stack,
        x509::{X509Extension, X509ReqBuilder},
    };

    use super::Subject;

    fn csr_subject(ext_oid: &str, der: &[u8]) -> Subject {
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        let key = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
        let mut stack = Stack::new().unwrap();
        stack
            .push(
                X509Extension::new_from_der(
                    &Asn1Object::from_str(ext_oid).unwrap(),
                    false,
                    &Asn1OctetString::new_from_bytes(der).unwrap(),
                )
                .unwrap(),
            )
            .unwrap();
        let mut builder = X509ReqBuilder::new().unwrap();
        builder.set_pubkey(&key).unwrap();
        builder.add_extensions(&stack).unwrap();
        builder.sign(&key, MessageDigest::sha256()).unwrap();
        Subject::X509Req(
            UniqueIdentifier::TextString("csr".to_owned()),
            builder.build(),
        )
    }

    #[test]
    fn csr_with_crl_distribution_points_is_detected() {
        // DistributionPoint { fullName [0] { uniformResourceIdentifier "http://example.com/crl" } }
        let mut crldp_der = vec![0x30, 0x1E, 0x30, 0x1C, 0xA0, 0x1A, 0xA0, 0x18, 0x86, 0x16];
        crldp_der.extend_from_slice(b"http://example.com/crl");
        assert!(csr_subject("2.5.29.31", &crldp_der).has_crl_distribution_points());
        assert!(!csr_subject("2.5.29.19", &[0x30, 0x00]).has_crl_distribution_points());
    }

    /// OpenSSL accepts a CSR carrying the same extension twice; the strict parser rejects it.
    /// The CDP must still be detected so that no second one is injected.
    #[test]
    fn csr_rejected_by_strict_parser_still_detects_crl_distribution_points() {
        let mut crldp_der = vec![0x30, 0x1E, 0x30, 0x1C, 0xA0, 0x1A, 0xA0, 0x18, 0x86, 0x16];
        crldp_der.extend_from_slice(b"http://example.com/crl");
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        let key = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
        let mut stack = Stack::new().unwrap();
        for _ in 0..2 {
            stack
                .push(
                    X509Extension::new_from_der(
                        &Asn1Object::from_str("2.5.29.31").unwrap(),
                        false,
                        &Asn1OctetString::new_from_bytes(&crldp_der).unwrap(),
                    )
                    .unwrap(),
                )
                .unwrap();
        }
        let mut builder = X509ReqBuilder::new().unwrap();
        builder.set_pubkey(&key).unwrap();
        builder.add_extensions(&stack).unwrap();
        builder.sign(&key, MessageDigest::sha256()).unwrap();
        let subject = Subject::X509Req(
            UniqueIdentifier::TextString("csr".to_owned()),
            builder.build(),
        );
        assert!(subject.has_crl_distribution_points());
    }
}
