//! # RFC 9608 — No Revocation Available for X.509 Public Key Certificates
//!
//! <https://www.rfc-editor.org/rfc/rfc9608.html>
//!
//! **§2**: Defines the `id-ce-noRevAvail` extension (OID 2.5.29.56, `{ id-ce 56 }`).
//! When present, it signals to relying parties that no revocation information is
//! available for this certificate and they should not reject it for lack of a CRL
//! or OCSP response. Criticality MUST be FALSE; DER value is NULL (`'0500'H`).
//!
//! **§3**: This extension MUST NOT be present in CA public key certificates.
//!
//! **§4**: Updates RFC 5280 §6.1.3 certification path validation — implementations
//! should skip revocation checking for certificates carrying this extension.
//!
//! This module provides:
//! - [`apply_extensions`] — conditionally appends `id-ce-noRevAvail` during issuance
//! - [`has_extension`] — checks whether a certificate carries the extension (for validation)

use cosmian_kms_server_database::reexport::cosmian_kms_crypto::openssl::oid::asn1_object;
use openssl::{
    asn1::Asn1OctetString,
    nid::Nid,
    x509::{X509, X509Builder, X509Extension},
};
use x509_parser::{
    extensions::ParsedExtension,
    prelude::{FromDer, X509Certificate},
};

use super::issuer::Issuer;
use crate::result::KResult;

/// Conditionally append the RFC 9608 `id-ce-noRevAvail` extension.
///
/// The extension is added only when **all** of the following hold:
/// - The certificate is self-signed (`Issuer::PrivateKeyAndSubjectName`)
/// - No `crlDistributionPoints` was supplied in the user extension config (`!has_cdp`)
/// - The certificate is NOT a CA (RFC 9608 §3)
///
/// OID `2.5.29.56` (`{ id-ce 56 }`), non-critical, DER NULL value `0x05 0x00`.
pub(super) fn apply_extensions(
    x509_builder: &mut X509Builder,
    issuer: &Issuer,
    is_ca: bool,
    has_cdp: bool,
) -> KResult<()> {
    let is_self_signed = matches!(issuer, Issuer::PrivateKeyAndSubjectName(..));
    if is_self_signed && !has_cdp && !is_ca {
        let oid = asn1_object(Nid::NO_REV_AVAIL)?;
        let val = Asn1OctetString::new_from_bytes(&[0x05, 0x00])?;
        x509_builder.append_extension(X509Extension::new_from_der(
            oid.as_ref(),
            false,
            val.as_ref(),
        )?)?;
    }
    Ok(())
}

/// RFC 9608 §4 — check whether a certificate carries the `id-ce-noRevAvail` extension.
///
/// OID 2.5.29.56 encoded as raw DER value bytes (without tag/length): `55 1D 38`.
/// When present, relying parties MUST NOT reject the certificate for lack of a
/// CRL or OCSP response; CRL fetching should be skipped entirely.
///
/// Used by the `Validate` operation to implement RFC 9608 §4 path validation update.
pub(crate) fn has_extension(cert: &X509) -> bool {
    let Ok(no_rev_avail) = asn1_object(Nid::NO_REV_AVAIL) else {
        return false;
    };
    let Ok(der) = cert.to_der() else { return false };
    let Ok((_, parsed)) = X509Certificate::from_der(&der) else {
        return false;
    };
    parsed
        .extensions()
        .iter()
        .any(|ext| ext.oid.as_bytes() == no_rev_avail.as_slice())
}

/// RFC 9608 §3 — return the first conflict between `id-ce-noRevAvail` and the
/// other extensions of the certificate, or `None` when the certificate has no
/// `noRevAvail` extension or is conformant.
///
/// §3: a certificate with `noRevAvail` MUST NOT be a CA (`basicConstraints cA=TRUE`),
/// MUST NOT carry CRL Distribution Points or Freshest CRL, and its Authority
/// Information Access MUST NOT contain an `id-ad-ocsp` method; "the relying party
/// MUST consider the certificate invalid" otherwise.
pub(crate) fn conflicting_extension(cert: &X509) -> Option<&'static str> {
    /// DER content bytes of OID 2.5.29.46 (`id-ce-freshestCRL`).
    const FRESHEST_CRL: &[u8] = &[0x55, 0x1d, 0x2e];
    /// `id-ad-ocsp`.
    const ID_AD_OCSP: &str = "1.3.6.1.5.5.7.48.1";

    if !has_extension(cert) {
        return None;
    }
    let der = cert.to_der().ok()?;
    let (_, parsed) = X509Certificate::from_der(&der).ok()?;
    parsed.extensions().iter().find_map(|ext| {
        match ext.parsed_extension() {
            ParsedExtension::BasicConstraints(bc) if bc.ca => {
                return Some("basicConstraints cA=TRUE");
            }
            ParsedExtension::CRLDistributionPoints(_) => return Some("CRL Distribution Points"),
            ParsedExtension::AuthorityInfoAccess(aia)
                if aia
                    .iter()
                    .any(|d| d.access_method.to_id_string() == ID_AD_OCSP) =>
            {
                return Some("Authority Information Access id-ad-ocsp");
            }
            _ => {}
        }
        (ext.oid.as_bytes() == FRESHEST_CRL).then_some("Freshest CRL")
    })
}

#[cfg(test)]
mod tests {

    use openssl::{
        asn1::{Asn1Object, Asn1OctetString, Asn1Time},
        ec::{EcGroup, EcKey},
        hash::MessageDigest,
        nid::Nid,
        pkey::PKey,
        x509::{X509, X509Builder, X509Extension},
    };

    use super::conflicting_extension;
    use crate::{error::KmsError, result::KResult};

    fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut v = vec![tag, u8::try_from(content.len()).unwrap_or(0)];
        v.extend_from_slice(content);
        v
    }

    /// DER of a `CRLDistributionPoints` / `FreshestCRL` value with one URI.
    fn crl_dp_value() -> Vec<u8> {
        let uri = tlv(0x86, b"http://a/c");
        let dp = tlv(0x30, &tlv(0xA0, &tlv(0xA0, &uri)));
        tlv(0x30, &dp)
    }

    /// DER of an `AuthorityInfoAccess` value with one access method.
    fn aia_value(method_oid_der: &[u8]) -> Vec<u8> {
        let mut desc = tlv(0x06, method_oid_der);
        desc.extend(tlv(0x86, b"http://a/o"));
        tlv(0x30, &tlv(0x30, &desc))
    }

    /// Self-signed certificate carrying noRevAvail plus the given `(oid, DER value)` extensions.
    fn cert_with(extra: &[(&str, Vec<u8>)], no_rev_avail: bool) -> KResult<X509> {
        let key = PKey::from_ec_key(EcKey::generate(
            EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)?.as_ref(),
        )?)?;
        let mut b = X509Builder::new()?;
        b.set_pubkey(&key)?;
        b.set_not_before(Asn1Time::days_from_now(0)?.as_ref())?;
        b.set_not_after(Asn1Time::days_from_now(1)?.as_ref())?;
        let mut exts: Vec<(&str, Vec<u8>)> = extra.to_vec();
        if no_rev_avail {
            exts.push(("2.5.29.56", vec![0x05, 0x00]));
        }
        for (oid, value) in exts {
            b.append_extension(X509Extension::new_from_der(
                Asn1Object::from_str(oid)?.as_ref(),
                false,
                Asn1OctetString::new_from_bytes(&value)?.as_ref(),
            )?)?;
        }
        b.sign(&key, MessageDigest::sha256())?;
        Ok(b.build())
    }

    #[test]
    fn conflicting_extensions_are_detected() -> KResult<()> {
        let ocsp = [0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01];
        let ca_issuers = [0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x02];
        let ca_true = vec![0x30, 0x03, 0x01, 0x01, 0xFF];
        let ca_false = vec![0x30, 0x00];

        for (oid, value, expected) in [
            ("2.5.29.19", ca_true, "basicConstraints cA=TRUE"),
            ("2.5.29.31", crl_dp_value(), "CRL Distribution Points"),
            ("2.5.29.46", crl_dp_value(), "Freshest CRL"),
            (
                "1.3.6.1.5.5.7.1.1",
                aia_value(&ocsp),
                "Authority Information Access id-ad-ocsp",
            ),
        ] {
            let cert = cert_with(&[(oid, value.clone())], true)?;
            let found = conflicting_extension(&cert);
            if found != Some(expected) {
                return Err(KmsError::Default(format!(
                    "{oid}: expected {expected:?}, got {found:?}"
                )));
            }
            // The same extension without noRevAvail is not an RFC 9608 matter.
            if let Some(c) = conflicting_extension(&cert_with(&[(oid, value)], false)?) {
                return Err(KmsError::Default(format!("{oid}: unexpected {c}")));
            }
        }

        // Allowed companions: cA=FALSE and an AIA with only caIssuers.
        let ok = cert_with(
            &[
                ("2.5.29.19", ca_false),
                ("1.3.6.1.5.5.7.1.1", aia_value(&ca_issuers)),
            ],
            true,
        )?;
        if let Some(c) = conflicting_extension(&ok) {
            return Err(KmsError::Default(format!("conformant cert rejected: {c}")));
        }
        Ok(())
    }
}
