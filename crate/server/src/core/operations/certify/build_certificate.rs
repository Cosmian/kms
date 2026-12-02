use std::{cmp::min, collections::HashSet};

use cosmian_kms_access::audit::{
    AuditEventDraft, AuditResult, OperationAuditContext, RequestAuditContext, audit_now,
};
use cosmian_kms_server_database::reexport::{
    cosmian_kmip::{
        creation_time,
        kmip_0::kmip_types::ErrorReason,
        kmip_2_1::{
            extra::{
                VENDOR_ATTR_X509_EXTENSION,
                tagging::{SYSTEM_TAG_CERTIFICATE, set_certificate_serial_tag},
            },
            kmip_attributes::Attributes,
            kmip_objects::{Object, ObjectType},
            kmip_operations::Certify,
            kmip_types::{CryptographicAlgorithm, KeyFormatType, LinkType, VendorAttributeValue},
        },
    },
    cosmian_kms_crypto::{
        crypto::KmsRng,
        openssl::{
            oid::asn1_object, openssl_certificate_to_kmip, openssl_x509_to_certificate_attributes,
            x509_extensions, x509_signing_digest,
        },
    },
};
use cosmian_logger::{debug, error, warn};
use openssl::{
    asn1::{Asn1Integer, Asn1OctetString, Asn1Time},
    hash::MessageDigest,
    nid::Nid,
    x509::{X509, X509Extension, extension::KeyUsage},
};
use uuid::Uuid;

use super::{
    issuer::{Issuer, IssuerKey},
    rfc9608, rfc9881, rfc9909, rfc9935,
    subject::Subject,
    template::{CertTemplate, check_requested_extensions},
};
use crate::{
    core::{
        KMS,
        certificate::oracle_signing::{placeholder_signing_key, sign_certificate_with_oracle},
    },
    error::KmsError,
    middlewares::UserId,
    result::{KResult, KResultHelper},
    routes::enrollment::log_safe,
};

const X509_VERSION3: i32 = 2;

/// Build and sign the certificate of `subject` with `issuer`, for `user`.
///
/// Single choke point of every certificate issuance (`Certify`, `ReCertify`, auto-rotation,
/// EST / SCEP and the Vault PKI mounts): the issuance profile bound to the issuer, if any, is
/// enforced here on the request and on the certificate, before anything is persisted.
pub(crate) async fn build_and_sign_certificate(
    kms: &KMS,
    issuer: &Issuer<'_>,
    subject: &Subject,
    request: Certify,
    kms_public_url: Option<&str>,
    user: &UserId,
) -> KResult<(Object, HashSet<String>, Attributes)> {
    let vendor_id = kms.vendor_id();
    debug!("Building and signing certificate");
    let profile = issuer.profile();
    // Every refusal by the profile is audited, whichever path issued the request.
    let refuse = |e: KmsError| match profile {
        Some(profile) => audit_profile_refusal(kms, user, issuer, profile, e),
        None => e,
    };
    let enforce_profile = |certificate: &X509| {
        profile
            .map_or(Ok(()), |profile| profile.check_certificate(certificate))
            .map_err(refuse)
    };
    if let Subject::X509Req(_, csr) = subject {
        // RFC 2986 §3: the requester must prove possession of the private key
        let invalid_csr = |error: &dyn std::fmt::Display| {
            KmsError::Kmip21Error(
                ErrorReason::Invalid_CSR,
                format!("Certify: invalid certificate request: {error}"),
            )
        };
        let public_key = csr.public_key().map_err(|e| invalid_csr(&e))?;
        if !csr.verify(&public_key).map_err(|e| invalid_csr(&e))? {
            return Err(invalid_csr(&"the signature does not verify"));
        }
        if profile.is_some() {
            // `Certify` copies every CSR extension into the certificate: only vetted ones pass.
            check_requested_extensions(&csr.to_der()?).map_err(refuse)?;
        }
    }
    // recover the attributes
    let mut attributes = request.attributes.unwrap_or_default();
    // Set the object type
    attributes.object_type = Some(ObjectType::Certificate);

    // remove any link that helped identify the issuer
    // these will be properly re-added later
    attributes.remove_link(LinkType::CertificateLink);
    attributes.remove_link(LinkType::PrivateKeyLink);
    attributes.remove_link(LinkType::PublicKeyLink);

    // Create an X509 struct with the desired certificate information.
    let mut x509_builder = X509::builder()?;

    // Handle the subject name and public key
    x509_builder.set_version(X509_VERSION3)?;
    x509_builder.set_subject_name(subject.subject_name())?;
    x509_builder.set_pubkey(subject.public_key()?.as_ref())?;

    // Handle expiration dates
    // Create a new Asn1Time object for the current time
    let now = Asn1Time::days_from_now(0).context("could not get a date in ASN.1")?;
    // retrieve the number of days for the validity of the certificate
    let requested_days = attributes.remove_validity_days(vendor_id);
    let mut number_of_days = match profile {
        Some(profile) => profile.validity_days(requested_days).map_err(refuse)?,
        None => u32::try_from(requested_days.unwrap_or(365))?,
    };

    // the number of days cannot exceed that of the issuer certificate
    if let Some(issuer_not_after) = issuer.not_after() {
        let days = u32::try_from(now.diff(issuer_not_after)?.days)?;
        number_of_days = min(days, number_of_days);
    }
    x509_builder.set_not_before(now.as_ref())?;
    x509_builder.set_not_after(
        Asn1Time::days_from_now(number_of_days)
            .context("could not get a date in ASN.1")?
            .as_ref(),
    )?;

    // add subject extensions (from CSR or existing certificate).
    // Also detect whether a crlDistributionPoints extension is already present so
    // that `inject_server_crl_dp` does not attempt to append a duplicate.
    let subject_has_cdp = subject.has_crl_distribution_points();
    subject
        .extensions()?
        .into_iter()
        .try_for_each(|extension| x509_builder.append_extension(extension))?;

    // RFC 9881 §5 / RFC 9909 §6 / RFC 9935 §5: auto-add PQC keyUsage
    apply_pqc_key_usage(&mut x509_builder, subject, &attributes, vendor_id)?;

    // RFC 5280 §4.2: user-supplied extensions from vendor attribute CNF
    let (has_cdp, has_user_key_usage) =
        apply_user_extensions(&mut x509_builder, &mut attributes, vendor_id, issuer)?;
    // Combine: CDP is present if it came from the subject (CSR/existing cert) OR user vendor attrs.
    let has_cdp = has_cdp || subject_has_cdp;

    // RFC 5280 §4.2.1.13: auto-inject CRL Distribution Point pointing to the KMS
    // public CRL endpoint when:
    //   - the server's public URL is known,
    //   - the user did not already supply a crlDistributionPoints extension, and
    //   - the issuer is a CA (non-self-signed) certificate so that relying parties
    //     can actually fetch a CRL signed by that CA.
    let has_cdp = has_cdp || inject_server_crl_dp(&mut x509_builder, issuer, kms_public_url)?;

    // Warn when user-supplied keyUsage overrides RFC-mandated PQC keyUsage
    if has_user_key_usage && subject_pqc_algorithm(subject).is_some() {
        warn!(
            "User-supplied keyUsage in extension config overrides the RFC-mandated PQC keyUsage \
             extension (RFC 9881/9909/9935)"
        );
    }

    // RFC 9608 §2–§3: auto-add noRevAvail for self-signed end-entity certs
    apply_no_rev_avail(&mut x509_builder, issuer, &attributes, vendor_id, has_cdp)?;

    // Set the issuer name and serial number
    x509_builder.set_issuer_name(issuer.subject_name())?;
    x509_builder.set_serial_number(generate_serial_number(&kms.rng)?.as_ref())?;
    let x509 = match issuer.key() {
        IssuerKey::Local(key) => {
            // The digest must match the *issuer's signing key* type, not the subject key.
            x509_builder.sign(key, x509_signing_digest(key))?;
            let certificate = x509_builder.build();
            enforce_profile(&certificate)?;
            certificate
        }
        IssuerKey::Oracle(key) => {
            // HSM key: OpenSSL serialises the certificate with a throwaway key, the HSM then
            // signs the real TBS bytes.
            let draft = {
                let placeholder = placeholder_signing_key()?;
                x509_builder.sign(&placeholder, MessageDigest::sha256())?;
                x509_builder.build()
            };
            // before the HSM signs anything
            enforce_profile(&draft)?;
            Box::pin(sign_certificate_with_oracle(kms, key, &draft)).await?
        }
    };
    let certificate_attributes = openssl_x509_to_certificate_attributes(&x509);

    // Process the tags
    let mut tags = attributes.remove_tags(vendor_id).unwrap_or_default();
    if !tags.is_empty() {
        Attributes::check_user_tags(&tags)?;
    }
    // add subject tags if any
    tags.extend(subject.tags(vendor_id).iter().cloned());
    // add the certificate "system" tag
    tags.insert(SYSTEM_TAG_CERTIFICATE.to_owned());
    // a renewed certificate inherits the old certificate's tags: replace the old serial tag
    set_certificate_serial_tag(
        &mut tags,
        &certificate_attributes.certificate_subject_serial_number,
    );

    // link the certificate to the issuer certificate
    attributes.set_link(
        LinkType::CertificateLink,
        issuer.unique_identifier().clone().into(),
    );

    // remove cryptographic information from the certificate attributes
    attributes.cryptographic_algorithm = None;
    attributes.cryptographic_length = None;
    attributes.cryptographic_parameters = None;
    attributes.cryptographic_usage_mask = None;
    attributes.cryptographic_domain_parameters = None;
    // Set the key format type to X509
    attributes.key_format_type = Some(KeyFormatType::X509);

    // Add certificate attributes
    attributes.certificate_attributes = Some(certificate_attributes);

    // KMIP §4.48 / §4.51: set initial_date so the auto-rotation scheduler can
    // compute the first rotation deadline via `initial_date + rotate_offset + interval`
    // without requiring a prior `rotate_date` (which is only set after the first rotation).
    attributes.initial_date = Some(creation_time()?);

    Ok((
        openssl_certificate_to_kmip(&x509).map_err(KmsError::from)?,
        tags,
        attributes,
    ))
}

/// Record the refusal of a certificate by the issuance profile of its issuer, in the audit store
/// when enabled and in the log, and hand `error` back to the caller.
fn audit_profile_refusal(
    kms: &KMS,
    user: &UserId,
    issuer: &Issuer<'_>,
    profile: &CertTemplate,
    error: KmsError,
) -> KmsError {
    let reason = log_safe(&error.to_string());
    warn!(
        "certify audit: `{user}` refused by the issuance profile `{}` of issuer {}: {reason}",
        profile.name,
        issuer.unique_identifier()
    );
    if let Some(store) = &kms.audit_store {
        let draft = AuditEventDraft::build(
            &RequestAuditContext {
                timestamp: audit_now(),
                user: user.to_string(),
                client_ip: None,
                duration_ms: 0,
                request_id: Some(Uuid::new_v4()),
            },
            OperationAuditContext {
                operation: "CertifyProfileRefusal".to_owned(),
                object_uid: Some(issuer.unique_identifier().to_string()),
                algorithm: None,
            },
            AuditResult::Failure(reason),
        );
        if !store.enqueue(std::iter::once(draft)) {
            error!("certify audit: the profile refusal event could not be queued");
        }
    }
    error
}

/// RFC 9881 (ML-DSA) / RFC 9935 (ML-KEM): extract the KMIP `CryptographicAlgorithm` from a
/// Subject that represents a fresh keypair or standalone public key. Returns `None` for
/// CSR-based and re-certification cases (they already carry RFC-compliant extensions).
const fn subject_pqc_algorithm(subject: &Subject) -> Option<CryptographicAlgorithm> {
    match subject {
        Subject::PublicKeyAndSubjectName(_, owm, _) => {
            if let Object::PublicKey(pk) = owm.object() {
                pk.key_block.cryptographic_algorithm
            } else {
                None
            }
        }
        Subject::KeypairAndSubjectName(_, keypair, _) => {
            if let Object::PublicKey(pk) = &keypair.public_key_object {
                pk.key_block.cryptographic_algorithm
            } else {
                None
            }
        }
        Subject::X509Req(..) | Subject::Certificate(..) => None,
    }
}

/// Return `true` when the vendor extension-config attribute marks this certificate as a CA
/// (`basicConstraints=CA:TRUE` or `basicConstraints=critical,CA:TRUE`).
///
/// This is used in `build_and_sign_certificate` to decide whether to include the
/// `keyCertSign` and `cRLSign` bits in the RFC-mandated PQC `keyUsage` extension,
/// and to enforce RFC 9608 §3 (noRevAvail MUST NOT appear in CA certificates).
/// RFC 5280 §4.2.1.3 requires `keyCertSign` when `keyUsage` is present *and* the
/// certificate will be used to verify certificate signatures in path validation.
/// OpenSSL's `X509_verify_cert` enforces this check.
pub(super) fn extension_config_is_ca(attributes: &Attributes, vendor_id: &str) -> bool {
    attributes
        .vendor_attributes
        .as_ref()
        .and_then(|vas| {
            vas.iter().find(|va| {
                va.vendor_identification == vendor_id
                    && va.attribute_name == VENDOR_ATTR_X509_EXTENSION
            })
        })
        .and_then(|va| {
            if let VendorAttributeValue::ByteString(ref b) = va.attribute_value {
                Some(String::from_utf8_lossy(b).to_uppercase())
            } else {
                None
            }
        })
        .is_some_and(|upper| upper.contains("CA:TRUE"))
}

/// Shared helper: build the critical `keyUsage` extension for PQC **signing** algorithms
/// (ML-DSA per RFC 9881 §5, SLH-DSA per RFC 9909 §6).
///
/// - End-entity: `digitalSignature` (critical)
/// - CA (`is_ca=true`): `digitalSignature | keyCertSign | cRLSign` (critical)
///
/// Called by [`rfc9881::apply_extensions`] and [`rfc9909::apply_extensions`].
pub(super) fn pqc_signing_key_usage(is_ca: bool) -> KResult<openssl::x509::X509Extension> {
    let mut ku = KeyUsage::new();
    ku.critical().digital_signature();
    if is_ca {
        // RFC 5280 §4.2.1.3: keyCertSign required for CA certs with keyUsage present.
        ku.key_cert_sign().crl_sign();
    }
    Ok(ku.build()?)
}

/// RFC 9881 §5 / RFC 9909 §6 / RFC 9935 §5 — auto-add the RFC-mandated critical keyUsage
/// extension for fresh PQC key certifications.
///
/// Dispatches to the per-RFC submodule based on the algorithm family.
/// CSR-based and re-certification cases already carry extensions from the original object,
/// so this only fires when `subject_pqc_algorithm` returns `Some`.
fn apply_pqc_key_usage(
    x509_builder: &mut openssl::x509::X509Builder,
    subject: &Subject,
    attributes: &Attributes,
    vendor_id: &str,
) -> KResult<()> {
    if let Some(algo) = subject_pqc_algorithm(subject) {
        let is_ca = extension_config_is_ca(attributes, vendor_id);
        match algo {
            CryptographicAlgorithm::MLDSA_44
            | CryptographicAlgorithm::MLDSA_65
            | CryptographicAlgorithm::MLDSA_87 => {
                rfc9881::apply_extensions(x509_builder, is_ca)?;
            }
            CryptographicAlgorithm::SLHDSA_SHA2_128s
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
            | CryptographicAlgorithm::SLHDSA_SHAKE_256f => {
                rfc9909::apply_extensions(x509_builder, is_ca)?;
            }
            CryptographicAlgorithm::MLKEM_512
            | CryptographicAlgorithm::MLKEM_768
            | CryptographicAlgorithm::MLKEM_1024
            | CryptographicAlgorithm::X25519MLKEM768
            | CryptographicAlgorithm::X448MLKEM1024
            | CryptographicAlgorithm::ConfigurableKEM => {
                rfc9935::apply_extensions(x509_builder)?;
            }
            _ => {} // RSA, EC, EdDSA — no automatic PQC keyUsage
        }
    }
    Ok(())
}

/// RFC 5280 §4.2 — apply user-supplied X.509v3 extensions from the vendor attribute CNF.
///
/// Returns a tuple `(has_cdp, has_key_usage)`:
/// - `has_cdp`: whether the user-supplied config contains a `crlDistributionPoints` entry
/// - `has_key_usage`: whether the user-supplied config contains a `keyUsage` entry
fn apply_user_extensions(
    x509_builder: &mut openssl::x509::X509Builder,
    attributes: &mut Attributes,
    vendor_id: &str,
    issuer: &Issuer,
) -> KResult<(bool, bool)> {
    if let Some(extensions) = attributes.remove_x509_extension_file(vendor_id) {
        let extensions_as_str = String::from_utf8(extensions)?;
        debug!("OpenSSL Extensions: {}", extensions_as_str);
        let has_cdp = extensions_as_str.contains("crlDistributionPoints");
        let has_key_usage = extensions_as_str.contains("keyUsage");
        let context = x509_builder.x509v3_context(issuer.certificate(), None);
        x509_extensions::parse_v3_ca_from_str(&extensions_as_str, &context)?
            .into_iter()
            .try_for_each(|extension| x509_builder.append_extension(extension))?;
        Ok((has_cdp, has_key_usage))
    } else {
        Ok((false, false))
    }
}

/// RFC 5280 §4.2.1.13 — auto-inject a `crlDistributionPoints` extension pointing to
/// the KMS public CRL endpoint (`/public/certificates/{issuer_id}/crl`).
///
/// The extension is only injected when **all** of the following hold:
/// - `kms_public_url` is `Some` (the server knows its own public URL).
/// - The issuer is a proper CA (`Issuer::PrivateKeyAndCertificate`); self-signed
///   certificates get `id-ce-noRevAvail` instead (RFC 9608 §2–§3).
///
/// Returns `true` when the extension was actually added, `false` otherwise.
fn inject_server_crl_dp(
    x509_builder: &mut openssl::x509::X509Builder,
    issuer: &Issuer,
    kms_public_url: Option<&str>,
) -> KResult<bool> {
    let Some(base_url) = kms_public_url else {
        return Ok(false);
    };
    // Only inject for non-self-signed certificates (issuer has a CA certificate).
    let Issuer::PrivateKeyAndCertificate(issuer_id, ..) = issuer else {
        return Ok(false);
    };
    let crl_url = format!(
        "{}/public/certificates/{}/crl",
        base_url.trim_end_matches('/'),
        issuer_id
    );
    debug!("Auto-injecting CRL Distribution Point: {crl_url}");
    // Build crlDistributionPoints with a single full-name URI entry.
    // The OID 2.5.29.31 is id-ce-cRLDistributionPoints (RFC 5280 §4.2.1.13).
    // We encode the extension value manually as ASN.1 DER:
    //   SEQUENCE { SEQUENCE { [0] { [0] { [6] <uri-bytes> } } } }
    let uri_bytes = crl_url.as_bytes();
    let uri_len = uri_bytes.len();
    // Build inner DER: [6] IMPLICIT IA5String of length uri_len
    // 0x86 = context-specific primitive tag 6
    let mut ia5 = vec![0x86_u8]; // [6] IMPLICIT
    encode_der_length(&mut ia5, uri_len)?;
    ia5.extend_from_slice(uri_bytes);
    // 0xA0 = [0] CONSTRUCTED (GeneralName CHOICE fullName)
    let mut general_name = vec![0xA0_u8]; // [0] CONSTRUCTED
    encode_der_length(&mut general_name, ia5.len())?;
    general_name.extend_from_slice(&ia5);
    // 0xA0 = [0] distributionPoint CHOICE
    let mut dp_name = vec![0xA0_u8]; // [0] CONSTRUCTED
    encode_der_length(&mut dp_name, general_name.len())?;
    dp_name.extend_from_slice(&general_name);
    // 0x30 = SEQUENCE (DistributionPoint)
    let mut dp_seq = vec![0x30_u8]; // SEQUENCE
    encode_der_length(&mut dp_seq, dp_name.len())?;
    dp_seq.extend_from_slice(&dp_name);
    // 0x30 = SEQUENCE OF DistributionPoint
    let mut outer = vec![0x30_u8]; // SEQUENCE
    encode_der_length(&mut outer, dp_seq.len())?;
    outer.extend_from_slice(&dp_seq);
    let oid = asn1_object(Nid::CRL_DISTRIBUTION_POINTS)?;
    let val = Asn1OctetString::new_from_bytes(&outer)?;
    x509_builder.append_extension(X509Extension::new_from_der(
        oid.as_ref(),
        false,
        val.as_ref(),
    )?)?;
    Ok(true)
}

/// Encode a DER length field into `buf` (short or long form).
///
/// Supports lengths up to 65 535 (two-byte long form). Lengths above this
/// limit are rejected with an error to prevent silent DER truncation.
fn encode_der_length(buf: &mut Vec<u8>, len: usize) -> KResult<()> {
    if let Ok(len_u8) = u8::try_from(len) {
        if len_u8 >= 0x80 {
            // one-byte long form (short form: len fits in 7 bits)
            buf.push(0x81_u8);
        }
        buf.push(len_u8);
    } else if let Ok(len_u16) = u16::try_from(len) {
        // two-byte long form
        buf.push(0x82_u8);
        buf.extend_from_slice(&len_u16.to_be_bytes());
    } else {
        return Err(KmsError::InvalidRequest(format!(
            "CRL Distribution Point URI produces a DER length of {len} bytes, \
which exceeds the maximum supported value of 65535. \
Shorten kms_public_url or the issuer identifier."
        )));
    }
    Ok(())
}

/// RFC 9608 §2–§3 — delegate to [`rfc9608::apply_extensions`].
fn apply_no_rev_avail(
    x509_builder: &mut openssl::x509::X509Builder,
    issuer: &Issuer,
    attributes: &Attributes,
    vendor_id: &str,
    has_cdp: bool,
) -> KResult<()> {
    rfc9608::apply_extensions(x509_builder, issuer, attributes, vendor_id, has_cdp)
}

/// Generate a fresh random certificate serial number (RFC 5280 §4.1.2.2).
///
/// The serial must be unique per issuer. It used to be SHA-1(SPKI) of the subject
/// key, so re-certifying the same public key (e.g. `ReCertify`) produced a second
/// certificate with the same issuer and serial; CRL and OCSP identify revoked
/// certificates by serial, so revoking one silently revoked (or masked) the other.
/// 159 random bits (high bit cleared so the INTEGER stays positive and fits in
/// 20 octets) also satisfy the CA/Browser Forum ≥ 64-bit entropy requirement.
pub(crate) fn generate_serial_number(rng: &KmsRng) -> KResult<Asn1Integer> {
    let mut serial_number_bytes = [0_u8; 20];
    rng.fill_public_bytes(&mut serial_number_bytes)
        .map_err(|e| KmsError::ServerError(format!("KMS RNG failed: {e}")))?;
    // Clear the high bit (positive INTEGER) and set the lowest one so the encoding
    // keeps the full 20 octets and the serial can never be zero.
    if let Some(first) = serial_number_bytes.first_mut() {
        *first = (*first & 0x7F) | 0x01;
    }
    let serial_number = openssl::asn1::Asn1Integer::from_bn(
        openssl::bn::BigNum::from_slice(&serial_number_bytes)?.as_ref(),
    )?;
    Ok(serial_number)
}

#[cfg(test)]
mod characterization_tests {
    //! Characterization tests pinning BASE behavior of `encode_der_length`.

    use super::encode_der_length;

    fn encoded(len: usize) -> Vec<u8> {
        let mut buf = vec![0xAA_u8];
        encode_der_length(&mut buf, len).unwrap();
        buf
    }

    #[test]
    fn characterization_encode_der_length_short_form() {
        assert_eq!(encoded(0), vec![0xAA, 0x00]);
        assert_eq!(encoded(1), vec![0xAA, 0x01]);
        assert_eq!(encoded(127), vec![0xAA, 0x7F]);
    }

    #[test]
    fn characterization_encode_der_length_one_byte_long_form() {
        assert_eq!(encoded(128), vec![0xAA, 0x81, 0x80]);
        assert_eq!(encoded(200), vec![0xAA, 0x81, 0xC8]);
        assert_eq!(encoded(255), vec![0xAA, 0x81, 0xFF]);
    }

    #[test]
    fn characterization_encode_der_length_two_byte_long_form() {
        assert_eq!(encoded(256), vec![0xAA, 0x82, 0x01, 0x00]);
        assert_eq!(encoded(0x1234), vec![0xAA, 0x82, 0x12, 0x34]);
        assert_eq!(encoded(65535), vec![0xAA, 0x82, 0xFF, 0xFF]);
    }

    #[test]
    fn characterization_encode_der_length_too_large() {
        let mut buf = vec![0xAA_u8];
        let err = encode_der_length(&mut buf, 65536).unwrap_err();
        assert_eq!(
            err.to_string(),
            "Invalid Request: CRL Distribution Point URI produces a DER length of 65536 bytes, which exceeds the maximum supported value of 65535. Shorten kms_public_url or the issuer identifier."
        );
        assert_eq!(buf, vec![0xAA]);
    }
}
