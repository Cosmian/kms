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
            drain_error_queue, oid::asn1_object, openssl_certificate_to_kmip,
            openssl_x509_to_certificate_attributes, x509_extensions, x509_signing_digest,
        },
    },
};
use cosmian_logger::{debug, error, warn};
use der::{Encode, asn1::Ia5String};
use openssl::{
    asn1::{Asn1Integer, Asn1OctetString, Asn1Time},
    hash::MessageDigest,
    nid::Nid,
    x509::{X509, X509Extension, X509Ref, X509VerifyResult, extension::KeyUsage},
};
use uuid::Uuid;
use x509_cert::ext::pkix::{
    CrlDistributionPoints,
    crl::dp::DistributionPoint,
    name::{DistributionPointName, GeneralName},
};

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
        operations::attributes::reset_certificate_metadata,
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
    let profile = match (issuer.profile(), subject) {
        // The issuer's own self-signed certificate re-signed as is: nothing new is issued.
        (Some(_), Subject::Certificate(_, certificate, ..))
            if is_plain_self_signed_renewal(certificate, issuer, &request, vendor_id)? =>
        {
            None
        }
        (profile, _) => profile,
    };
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
        if !drain_error_queue(csr.verify(&public_key)).map_err(|e| invalid_csr(&e))? {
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

    // `apply_user_extensions` consumes the vendor attribute carrying the extension config:
    // read whether it declares a CA now, for the RFC 9608 §3 check below.
    let user_config_is_ca = extension_config_is_ca(&attributes, vendor_id);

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
    apply_no_rev_avail(&mut x509_builder, issuer, user_config_is_ca, has_cdp)?;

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

    // Process the tags (`certify_for_owner` validated the requested user tags)
    let mut tags = attributes.remove_tags(vendor_id).unwrap_or_default();
    // add subject tags from the authoritative DB tag index if any
    tags.extend(subject.tags());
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
    attributes.certificate_attributes = Some(Box::new(certificate_attributes));
    // The standard Certificate Subject/Issuer attributes describe the issued certificate (a CSR
    // overrides the requested subject, KMIP 2.1 §6.1.6): they are set from it.
    reset_certificate_metadata(&mut attributes, &x509)?;

    // KMIP §4.48 / §4.51: set initial_date so the auto-rotation scheduler can
    // compute the first rotation deadline via `initial_date + interval`
    // without requiring a prior `rotate_date` (which is only set after the first rotation).
    attributes.initial_date = Some(creation_time()?);
    // The tag copy in the stored attributes mirrors the tags written to the index.
    attributes.set_tags(vendor_id, &tags)?;

    Ok((
        openssl_certificate_to_kmip(&x509).map_err(KmsError::from)?,
        tags,
        attributes,
    ))
}

/// Whether `certificate` is self-signed by the key of `issuer` and the request adds no
/// extension: its renewal re-signs content the key already signed for itself, so the issuance
/// profile of the issuer (which constrains what it signs for others) does not apply.
fn is_plain_self_signed_renewal(
    certificate: &X509Ref,
    issuer: &Issuer<'_>,
    request: &Certify,
    vendor_id: &str,
) -> KResult<bool> {
    if request.attributes.as_ref().is_some_and(|attributes| {
        attributes
            .get_vendor_attribute_value(vendor_id, VENDOR_ATTR_X509_EXTENSION)
            .is_some()
    }) {
        return Ok(false);
    }
    let public_key = certificate.public_key()?;
    let same_key = match issuer.key() {
        IssuerKey::Local(key) => public_key.public_eq(key),
        IssuerKey::Oracle(key) => public_key.public_eq(&key.public_key),
    };
    Ok(same_key
        && certificate.issued(certificate) == X509VerifyResult::OK
        && drain_error_queue(certificate.verify(&public_key))?)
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
    let crl_url = server_crl_url(base_url, &issuer_id.to_string())?;
    debug!("Auto-injecting CRL Distribution Point: {crl_url}");
    let outer = crl_distribution_points_der(&crl_url)?;
    let oid = asn1_object(Nid::CRL_DISTRIBUTION_POINTS)?;
    let val = Asn1OctetString::new_from_bytes(&outer)?;
    x509_builder.append_extension(X509Extension::new_from_der(
        oid.as_ref(),
        false,
        val.as_ref(),
    )?)?;
    Ok(true)
}

/// The public CRL URL of `issuer_id` under the server's public URL. The issuer identifier is
/// percent-encoded and an internationalized host is punycoded, so the URL is always ASCII (an
/// `IA5String`); the CRL route decodes the path segment.
fn server_crl_url(base_url: &str, issuer_id: &str) -> KResult<String> {
    let mut url = url::Url::parse(base_url).map_err(|e| {
        KmsError::InvalidRequest(format!(
            "kms_public_url `{base_url}` is not a valid URL: {e}"
        ))
    })?;
    url.path_segments_mut()
        .map_err(|()| {
            KmsError::InvalidRequest(format!("kms_public_url `{base_url}` cannot hold a path"))
        })?
        .pop_if_empty()
        .extend(["public", "certificates", issuer_id, "crl"]);
    Ok(url.into())
}

/// DER of a `CRLDistributionPoints` value (RFC 5280 §4.2.1.13) with a single full-name URI entry.
fn crl_distribution_points_der(crl_url: &str) -> KResult<Vec<u8>> {
    let uri = Ia5String::new(crl_url).map_err(|e| {
        KmsError::InvalidRequest(format!(
            "CRL Distribution Point URI `{crl_url}` is not an IA5String: {e}"
        ))
    })?;
    CrlDistributionPoints(vec![DistributionPoint {
        distribution_point: Some(DistributionPointName::FullName(vec![
            GeneralName::UniformResourceIdentifier(uri),
        ])),
        reasons: None,
        crl_issuer: None,
    }])
    .to_der()
    .map_err(|e| {
        KmsError::ServerError(format!("Failed to DER-encode CRL distribution points: {e}"))
    })
}

/// RFC 9608 §2–§3 — delegate to [`rfc9608::apply_extensions`].
fn apply_no_rev_avail(
    x509_builder: &mut openssl::x509::X509Builder,
    issuer: &Issuer,
    is_ca: bool,
    has_cdp: bool,
) -> KResult<()> {
    rfc9608::apply_extensions(x509_builder, issuer, is_ca, has_cdp)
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
    use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::{
        extra::tagging::VENDOR_ID_COSMIAN, kmip_operations::Certify, kmip_types::UniqueIdentifier,
    };
    use openssl::{
        ec::{EcGroup, EcKey},
        nid::Nid,
        pkey::PKey,
        x509::{X509, X509NameBuilder},
    };

    use super::{
        crl_distribution_points_der, inject_server_crl_dp, is_plain_self_signed_renewal,
        server_crl_url,
    };
    use crate::{
        core::operations::certify::issuer::{Issuer, IssuerKey},
        tests::x509_fixtures::{
            assert_error_queue_empty, certificate, clear_error_queue, rsa_key, with_bad_signature,
        },
    };

    #[test]
    fn characterization_crl_distribution_points_der_short_and_long_lengths() {
        let url = "https://kms.example.com/public/certificates/ca-1/crl";
        assert_eq!(url.len(), 52);
        assert_eq!(
            crl_distribution_points_der(url).unwrap(),
            [
                hex::decode("303c303aa038a0368634").unwrap(),
                url.as_bytes().to_vec()
            ]
            .concat()
        );
        let url = format!("https://kms.example.com/{}", "a".repeat(106));
        assert_eq!(url.len(), 130);
        assert_eq!(
            crl_distribution_points_der(&url).unwrap(),
            [
                hex::decode("30818e30818ba08188a08185868182").unwrap(),
                url.into_bytes()
            ]
            .concat()
        );
    }

    #[test]
    fn crl_url_is_ascii_and_percent_encodes_the_issuer_id() {
        assert_eq!(
            server_crl_url("https://kms.example.com/", "ca-1").unwrap(),
            "https://kms.example.com/public/certificates/ca-1/crl"
        );
        assert_eq!(
            server_crl_url("http://localhost:9998/kms", "autorité-ca").unwrap(),
            "http://localhost:9998/kms/public/certificates/autorit%C3%A9-ca/crl"
        );
        assert!(
            server_crl_url("https://société.fr", "ca")
                .unwrap()
                .is_ascii()
        );
    }

    #[test]
    fn characterization_crl_distribution_points_der_accepts_65536_bytes() {
        // The hand-written encoder rejected lengths above 65535.
        let der = crl_distribution_points_der(&"a".repeat(65_536)).unwrap();
        assert!(der.starts_with(&[0x30, 0x83]) || der.starts_with(&[0x30, 0x84]));
    }

    #[test]
    fn characterization_inject_server_crl_dp_is_skipped_without_url_or_ca() {
        let mut builder = X509::builder().unwrap();
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        let pkey = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_nid(Nid::COMMONNAME, "test").unwrap();
        let name = name.build();
        let issuer = Issuer::PrivateKeyAndSubjectName(
            UniqueIdentifier::TextString("ca".to_owned()),
            IssuerKey::Local(pkey),
            &name,
            None,
        );
        assert!(!inject_server_crl_dp(&mut builder, &issuer, None).unwrap());
        assert!(
            !inject_server_crl_dp(&mut builder, &issuer, Some("https://kms.example.com")).unwrap()
        );
    }

    /// A self-signed certificate whose signature does not verify is not a plain renewal, and
    /// the check leaves no error on the thread's OpenSSL error queue (#1888).
    #[test]
    fn plain_self_signed_renewal_check_drains_the_error_queue() {
        let key = rsa_key();
        let cert = certificate("self", &key, None, None);
        let issuer = Issuer::PrivateKeyAndCertificate(
            UniqueIdentifier::TextString("self".to_owned()),
            IssuerKey::Local(key),
            cert.clone(),
            None,
        );
        let request = Certify::default();
        clear_error_queue();
        assert!(is_plain_self_signed_renewal(&cert, &issuer, &request, VENDOR_ID_COSMIAN).unwrap());
        assert!(
            !is_plain_self_signed_renewal(
                &with_bad_signature(&cert),
                &issuer,
                &request,
                VENDOR_ID_COSMIAN
            )
            .unwrap()
        );
        assert_error_queue_empty();
    }
}
