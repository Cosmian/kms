//! CMC (Certificate Management over CMS, RFC 5272) requests: certification requests and
//! revocation requests, answered with a Full PKI Response.
//!
//! Issuance and revocation run through the KMIP `Certify` and `Revoke` operations as the
//! authenticated caller: the caller needs the same roles and rights, and the same checks apply
//! (issuer `certify` right, algorithm policy, the `create` right), plus the kill-switch on the
//! CA. The CA configured in `[cmc]` is the issuer of every certificate and signs the response.
//! Every certification request goes through the `cmc_template` issuance policy first: unlike a
//! plain `Certify`, a PKCS#10 request cannot obtain a CA certificate or an extension the
//! template does not allow.
//!
//! What the CMC layer adds is the proof of possession of each certification request (see
//! [`cosmian_kms_crypto::openssl::cmc`]); the identity of the requester is the authenticated
//! KMS user, not the signer certificate of the CMS message.
use std::collections::{HashMap, HashSet};

use cosmian_kms_server_database::reexport::{
    cosmian_kmip::{
        kmip_0::kmip_types::{RevocationReason, RevocationReasonCode},
        kmip_2_1::{
            kmip_attributes::Attributes,
            kmip_objects::ObjectType,
            kmip_operations::{Certify, Register, Revoke},
            kmip_types::{
                CertificateAttributes, CertificateRequestType, KeyFormatType, LinkType,
                LinkedObjectIdentifier, OperationEnumeration, UniqueIdentifier,
            },
        },
        time_normalize,
    },
    cosmian_kms_crypto::{
        crypto::KmsRng,
        openssl::{
            cmc::{
                Certification, CmcMessage, CmcRequest, Control, FAIL_BAD_ALG, FAIL_BAD_CERT_ID,
                FAIL_BAD_IDENTITY, FAIL_BAD_REQUEST, FAIL_INTERNAL_CA_ERROR, FAIL_POP_FAILED,
                FAIL_POP_REQUIRED, OID_CMC_RECIPIENT_NONCE, OID_CMC_REVOKE_REQUEST,
                OID_CMC_SENDER_NONCE, OID_CMC_TRANSACTION_ID, Rejection, ResponseBody,
                STATUS_FAILED, STATUS_NO_SUPPORT, STATUS_SUCCESS, StatusInfo, VerifiedRequest,
                build_full_response, certification_request, parse_bare_pkcs10, parse_request,
                parse_revoke_request, verified_pkcs10,
            },
            cms::{SignatureScheme, signer_algorithms},
            kmip_certificate_to_openssl,
            oid::nid_of,
            openssl_public_key_to_kmip,
            scep_cms::certs_only_der,
        },
    },
    cosmian_kms_interfaces::ObjectWithMetadata,
};
use cosmian_logger::{debug, warn};
use openssl::{
    nid::Nid,
    pkey::{PKey, Private},
    x509::{X509, X509Name, X509Req},
};
use x509_parser::prelude::FromDer;

use super::{
    certify::{certify, template::CertTemplate},
    check_role_permission,
    cms::{enforce_sign_policy, enforce_verify_policy},
    revoke::revoke_operation,
};
use crate::{
    core::{
        KMS,
        certificate::{CertificateRecord, find_ca_issued_certificates},
    },
    error::KmsError,
    middlewares::UserId,
    result::{KResult, KResultHelper},
    routes::enrollment::{load_ca_chain, load_ca_signing_material_as, log_safe},
};

/// Longest `transactionId` and `senderNonce` control value echoed in a response.
const MAX_ECHOED_VALUE: usize = 64;
/// Length of the `senderNonce` of a response (RFC 5272 §6.6: at least 8 octets).
const NONCE_LEN: usize = 16;

/// DER tags of the control values the server echoes.
const TAG_INTEGER: u8 = 0x02;
const TAG_OCTET_STRING: u8 = 0x04;

/// The body of a CMC request, by its media type (RFC 5273 §3, Table 1).
#[derive(Clone, Copy, Debug)]
pub(crate) enum CmcBody<'a> {
    /// `application/pkcs7-mime`: a DER `SignedData` carrying a Full PKI Request or a Simple
    /// PKI Request.
    SignedData(&'a [u8]),
    /// `application/pkcs10`: a Simple PKI Request as a bare DER PKCS#10 request.
    Pkcs10(&'a [u8]),
}

/// The answer to a CMC request.
#[derive(Debug)]
pub(crate) enum CmcOutcome {
    /// The request could not be read: not a CMS `SignedData` of a CMC request, a signature that
    /// does not verify, a malformed `PKIData`, a bare PKCS#10 body that is not one DER
    /// `SEQUENCE`. Nothing was processed. A `SEQUENCE` that is not a valid PKCS#10 request is
    /// answered with a `badRequest` failure instead, as when it is wrapped.
    ///
    /// RFC 5272 §3.2.1.3.4 asks for a Full PKI Response with `badMessageCheck` when the
    /// signature does not verify; the KMS answers HTTP 400 instead, like for any other message
    /// it cannot read (a documented deviation).
    Malformed,
    /// A response to send back.
    Response {
        /// The DER of the response.
        der: Vec<u8>,
        /// `true` for a Simple PKI Response (a certificate-only `SignedData`), `false` for a
        /// Full PKI Response.
        simple: bool,
    },
}

/// The text of a failure status. Only fixed texts reach the client: the cause is logged.
const fn failure_text(fail_info: u8) -> &'static str {
    match fail_info {
        FAIL_BAD_ALG => "an algorithm is not accepted",
        FAIL_BAD_CERT_ID => "no such certificate",
        FAIL_BAD_IDENTITY => "the request is not authorized",
        FAIL_POP_REQUIRED => "a proof of possession by signature is required",
        FAIL_POP_FAILED => "the proof of possession failed",
        FAIL_INTERNAL_CA_ERROR => "the CA could not process the request",
        _ => "the request is refused",
    }
}

fn failure(body_part_ids: Vec<u32>, rejection: &Rejection) -> StatusInfo {
    StatusInfo {
        status: rejection.status,
        body_part_ids,
        message: Some(failure_text(rejection.fail_info).to_owned()),
        // RFC 5272 §6.1.4: failInfo only accompanies a failed status
        fail_info: (rejection.status == STATUS_FAILED).then_some(rejection.fail_info),
    }
}

/// The rejection to report for an error of `Certify` or `Revoke`.
fn refusal(error: &KmsError) -> Rejection {
    let fail_info = match error {
        KmsError::Unauthorized(_) => FAIL_BAD_IDENTITY,
        KmsError::UnsupportedAlgorithm(_) => FAIL_BAD_ALG,
        KmsError::InvalidRequest(_)
        | KmsError::Kmip21Error(..)
        | KmsError::NotSupported(_)
        | KmsError::ItemNotFound(_) => FAIL_BAD_REQUEST,
        _ => FAIL_INTERNAL_CA_ERROR,
    };
    Rejection {
        status: STATUS_FAILED,
        fail_info,
        reason: error.to_string(),
    }
}

/// Process the CMC request `request` for `user`; certification requests are issued by the CA
/// `ca_uid` under `template`.
///
/// The CA `ca_uid` is loaded first, which requires the `certify` right on it: a caller without it
/// learns nothing about the request.
///
/// # Errors
/// Fails when the caller may not use the CA or its key is unusable. A request that is refused
/// as a whole or in part is answered, not failed.
pub(crate) async fn cmc_process(
    kms: &KMS,
    ca_uid: &str,
    template: &CertTemplate,
    request: CmcBody<'_>,
    user: &UserId,
) -> KResult<CmcOutcome> {
    check_role_permission(
        kms,
        user.as_str(),
        OperationEnumeration::Certify,
        &kms.params.crypto_officer,
    )
    .await?;
    let (ca_object, ca_key) = Box::pin(load_ca_signing_material_as(kms, ca_uid, user)).await?;
    let ca = kmip_certificate_to_openssl(ca_object.object())?;
    // RFC 5272 §4.1, §4.2: responses SHOULD carry the chain up to a trust anchor; loaded before
    // anything is issued so that a broken chain never leaves an issued certificate unanswered
    let ca_chain = load_ca_chain(kms, ca_uid).await?;
    let scheme = SignatureScheme::of_key(ca_key.id()).ok_or_else(|| {
        KmsError::NotSupported("CMC: the CA key must be an RSA or an EC key".to_owned())
    })?;
    enforce_sign_policy(kms, scheme, Nid::SHA256)?;

    let parsed = match request {
        CmcBody::Pkcs10(der) => parse_bare_pkcs10(der),
        CmcBody::SignedData(der) => {
            // the algorithm policy applies before any signature is checked, as for `cms_verify`
            match signer_algorithms(der) {
                Ok(signers) => {
                    enforce_verify_policy(kms, &signers)?;
                    parse_request(der).map(|CmcRequest { signer, message }| {
                        debug!("CMC: request signed by {:?}", signer.subject_name());
                        message
                    })
                }
                Err(e) => Err(e),
            }
        }
    };
    let message = match parsed {
        Ok(message) => message,
        Err(e) => {
            warn!("CMC: request refused: {}", log_safe(&e.to_string()));
            return Ok(CmcOutcome::Malformed);
        }
    };

    let nonce = {
        let mut nonce = [0_u8; NONCE_LEN];
        KmsRng::new().fill_public_bytes(&mut nonce)?;
        nonce
    };
    match message {
        CmcMessage::Simple(csr) => {
            // RFC 5272 §3.1: a Simple PKI Request is answered by a Simple PKI Response on
            // success, a Full PKI Response on failure
            let outcome = match verified_pkcs10(&csr) {
                Ok(csr) => issue(kms, ca_uid, template, &VerifiedRequest::Pkcs10(csr), user).await,
                Err(rejection) => Err(rejection),
            };
            match outcome {
                Ok(certificate) => Ok(CmcOutcome::Response {
                    der: certs_only_der(
                        &std::iter::once(certificate)
                            .chain(ca_chain)
                            .collect::<Vec<_>>(),
                    )?,
                    simple: true,
                }),
                Err(rejection) => full_response(
                    &ca,
                    &ca_key,
                    // the CA itself is added as the signer
                    ca_chain.get(1..).unwrap_or_default(),
                    &ResponseBody {
                        sender_nonce: Some(&nonce),
                        statuses: vec![failure(vec![1], &rejection)],
                        ..ResponseBody::default()
                    },
                ),
            }
        }
        CmcMessage::Full(data) => {
            let mut transaction_id = None;
            let mut recipient_nonce = None;
            let mut revocations = Vec::new();
            let mut refused_controls = Vec::new();
            for control in &data.controls {
                match control.oid.as_str() {
                    OID_CMC_TRANSACTION_ID
                        if transaction_id.is_none() && echoable(control, TAG_INTEGER) =>
                    {
                        transaction_id = Some(control.value.as_slice());
                    }
                    OID_CMC_SENDER_NONCE
                        if recipient_nonce.is_none() && echoable(control, TAG_OCTET_STRING) =>
                    {
                        recipient_nonce = Some(control.value.as_slice());
                    }
                    // a recipientNonce answers a message of the server: nothing to check here
                    OID_CMC_RECIPIENT_NONCE => {}
                    OID_CMC_REVOKE_REQUEST => revocations.push(control),
                    _ => refused_controls.push(control.body_part_id),
                }
            }
            let mut body = ResponseBody {
                transaction_id,
                recipient_nonce,
                sender_nonce: Some(&nonce),
                statuses: Vec::new(),
            };
            let mut certificates = Vec::new();
            if !refused_controls.is_empty() {
                // RFC 5272 §3.2.1.1: an unrecognized control fails the request with badRequest;
                // a failInfo goes with `failed` only (§6.1.1)
                body.statuses.push(StatusInfo {
                    status: STATUS_FAILED,
                    body_part_ids: refused_controls,
                    message: Some("a control is not supported".to_owned()),
                    fail_info: Some(FAIL_BAD_REQUEST),
                });
            } else if data.requests.is_empty() && revocations.is_empty() {
                body.statuses.push(failure(
                    vec![0],
                    &Rejection {
                        status: STATUS_FAILED,
                        fail_info: FAIL_BAD_REQUEST,
                        reason: "the PKIData carries no request".to_owned(),
                    },
                ));
            } else {
                if let Some(other) = data
                    .requests
                    .iter()
                    .find(|tagged| tagged.certification == Certification::Other)
                {
                    // RFC 5272 §3.2.1: noSupport for the orm and no other certification request
                    // is processed; a failInfo goes with `failed` only (§6.1.1)
                    body.statuses.push(StatusInfo {
                        status: STATUS_NO_SUPPORT,
                        body_part_ids: vec![other.body_part_id],
                        message: Some("an externally defined request is not supported".to_owned()),
                        fail_info: None,
                    });
                } else {
                    for tagged in &data.requests {
                        let outcome = match certification_request(&tagged.certification) {
                            Ok(verified) => issue(kms, ca_uid, template, &verified, user).await,
                            Err(rejection) => Err(rejection),
                        };
                        body.statuses.push(match outcome {
                            Ok(certificate) => {
                                certificates.push(certificate);
                                StatusInfo {
                                    status: STATUS_SUCCESS,
                                    body_part_ids: vec![tagged.body_part_id],
                                    message: None,
                                    fail_info: None,
                                }
                            }
                            Err(rejection) => {
                                warn!(
                                    "CMC: request {} refused: {}",
                                    tagged.body_part_id,
                                    log_safe(&rejection.reason)
                                );
                                failure(vec![tagged.body_part_id], &rejection)
                            }
                        });
                    }
                }
                body.statuses
                    .extend(revoke_all(kms, &ca_object, &ca, &revocations, user).await);
            }
            // the CA itself is added as the signer
            certificates.extend(ca_chain.into_iter().skip(1));
            full_response(&ca, &ca_key, &certificates, &body)
        }
    }
}

/// Whether the value of `control` can be echoed: one element of DER type `tag`, of bounded size.
fn echoable(control: &Control, tag: u8) -> bool {
    control.value.first() == Some(&tag) && control.value.len() <= MAX_ECHOED_VALUE
}

fn full_response(
    ca: &X509,
    ca_key: &PKey<Private>,
    certificates: &[X509],
    body: &ResponseBody<'_>,
) -> KResult<CmcOutcome> {
    Ok(CmcOutcome::Response {
        der: build_full_response(ca, ca_key, certificates, body)?,
        simple: false,
    })
}

/// The subject attributes `Certify` takes, from the DER `Name` of a CRMF request.
///
/// This CMC path maps only CN, O, OU, C, ST, L and e-mail, each once, one per RDN: a subject
/// outside that is refused rather than silently altered.
fn subject_attributes(name_der: &[u8]) -> Result<CertificateAttributes, Rejection> {
    let bad = |reason: &str| Rejection {
        status: STATUS_FAILED,
        fail_info: FAIL_BAD_REQUEST,
        reason: reason.to_owned(),
    };
    let (rest, name) = x509_parser::x509::X509Name::from_der(name_der)
        .map_err(|e| bad(&format!("unreadable subject: {e}")))?;
    if !rest.is_empty() {
        return Err(bad("trailing bytes after the subject"));
    }
    let mut attributes = CertificateAttributes::default();
    for rdn in name.iter_rdn() {
        let mut values = rdn.iter();
        let (Some(attribute), None) = (values.next(), values.next()) else {
            return Err(bad("a multi-valued RDN is not supported"));
        };
        let value = attribute
            .as_str()
            .map_err(|e| bad(&format!("a subject attribute is not a string: {e}")))?
            .to_owned();
        let field = match nid_of(&attribute.attr_type().to_id_string()) {
            Nid::COMMONNAME => &mut attributes.certificate_subject_cn,
            Nid::ORGANIZATIONNAME => &mut attributes.certificate_subject_o,
            Nid::ORGANIZATIONALUNITNAME => &mut attributes.certificate_subject_ou,
            Nid::COUNTRYNAME => &mut attributes.certificate_subject_c,
            Nid::STATEORPROVINCENAME => &mut attributes.certificate_subject_st,
            Nid::LOCALITYNAME => &mut attributes.certificate_subject_l,
            Nid::PKCS9_EMAILADDRESS => &mut attributes.certificate_subject_email,
            _ => return Err(bad("a subject attribute is not supported")),
        };
        if !field.is_empty() || value.is_empty() {
            return Err(bad("a subject attribute is empty or repeated"));
        }
        *field = value;
    }
    if attributes == CertificateAttributes::default() {
        return Err(bad("the subject is empty"));
    }
    Ok(attributes)
}

/// Issue a certificate for a verified request through `Certify`, signed by the CA, after
/// enforcing `template` (which also sets the validity, EKUs and enrolled-certificate policy).
///
/// A PKCS#10 request is certified as such. A CRMF key is first registered as a public key owned
/// by the caller (which needs the `create` right), then certified under the requested subject;
/// the key is deleted again when `Certify` refuses it.
async fn issue(
    kms: &KMS,
    ca_uid: &str,
    template: &CertTemplate,
    request: &VerifiedRequest,
    user: &UserId,
) -> Result<X509, Rejection> {
    let mut attributes = Attributes::default();
    attributes.set_link(
        LinkType::CertificateLink,
        LinkedObjectIdentifier::TextString(ca_uid.to_owned()),
    );
    let (registered, request_type, request_value) = match request {
        VerifiedRequest::Pkcs10(csr) => {
            let req = X509Req::from_der(csr).map_err(|e| refusal(&e.into()))?;
            template
                .apply(&req, kms.vendor_id(), &mut attributes)
                .map_err(|e| refusal(&e))?;
            (
                None,
                Some(CertificateRequestType::PKCS10),
                Some(csr.clone()),
            )
        }
        VerifiedRequest::PublicKey {
            subject,
            public_key,
        } => {
            attributes.certificate_attributes = Some(Box::new(subject_attributes(subject)?));
            let uid = register_crmf_key(kms, template, subject, public_key, &mut attributes, user)
                .await
                .map_err(|e| refusal(&e))?;
            (Some(uid), None, None)
        }
    };
    let issue = async {
        // usable as soon as it is issued: without an Activation Date Certify leaves it Pre-Active
        attributes.activation_date = Some(time_normalize()?);
        let certified = Box::pin(certify(
            kms,
            Certify {
                unique_identifier: registered.clone().map(UniqueIdentifier::TextString),
                certificate_request_type: request_type,
                certificate_request_value: request_value,
                attributes: Some(attributes),
                protection_storage_masks: None,
            },
            user,
        ))
        .await;
        if let (Err(_), Some(key_uid)) = (&certified, &registered) {
            // the key was registered for this certificate only: do not leave it behind
            if let Err(e) = kms.database.delete(key_uid).await {
                warn!("CMC: cannot delete the public key {key_uid}: {e}");
            }
        }
        let uid = certified?.unique_identifier.to_string();
        let issued = kms
            .database
            .retrieve_object(&uid)
            .await
            .context("retrieve the issued certificate")?
            .ok_or_else(|| KmsError::ItemNotFound(format!("issued certificate {uid} not found")))?;
        Ok::<X509, KmsError>(kmip_certificate_to_openssl(issued.object())?)
    };
    issue.await.map_err(|e| refusal(&e))
}

/// Check the key (DER `SubjectPublicKeyInfo` `spki`) and DER `subject` of a CRMF request against
/// `template`, writing its issuance controls into `attributes`, then register the key as a
/// public key of `user`; returns its UID. A refused key is not registered.
async fn register_crmf_key(
    kms: &KMS,
    template: &CertTemplate,
    subject: &[u8],
    spki: &[u8],
    attributes: &mut Attributes,
    user: &UserId,
) -> KResult<String> {
    let key = PKey::public_key_from_der(spki)?;
    let name = X509Name::from_der(subject)?;
    template.apply_to_key(&key, &name, kms.vendor_id(), attributes)?;
    let object = openssl_public_key_to_kmip(&key, KeyFormatType::PKCS8, None)?;
    let response = kms
        .register(
            Register {
                object_type: ObjectType::PublicKey,
                attributes: Attributes::default(),
                object,
                protection_storage_masks: None,
            },
            user,
        )
        .await?;
    Ok(response.unique_identifier.to_string())
}

/// The KMIP revocation reason of an RFC 5280 §5.3.1 `CRLReason`. `certificateHold` (6) and
/// `removeFromCRL` (8) are refused: Revoke is permanent, so a hold could never be released.
const fn revocation_reason(crl_reason: u8) -> Option<RevocationReasonCode> {
    Some(match crl_reason {
        0 => RevocationReasonCode::Unspecified,
        1 => RevocationReasonCode::KeyCompromise,
        2 => RevocationReasonCode::CACompromise,
        3 => RevocationReasonCode::AffiliationChanged,
        4 => RevocationReasonCode::Superseded,
        5 => RevocationReasonCode::CessationOfOperation,
        9 => RevocationReasonCode::PrivilegeWithdrawn,
        10 => RevocationReasonCode::AaCompromise,
        _ => return None,
    })
}

fn bad(fail_info: u8, reason: &str) -> Rejection {
    Rejection {
        status: STATUS_FAILED,
        fail_info,
        reason: reason.to_owned(),
    }
}

/// Revoke the certificates the `revokeRequest` controls name, if the CA issued them and the
/// caller may revoke them; one status per control, in their order.
///
/// The certificates of the CA are searched once for all the serials: each search scans every
/// certificate linked to the CA.
async fn revoke_all(
    kms: &KMS,
    ca_object: &ObjectWithMetadata,
    ca: &X509,
    controls: &[&Control],
    user: &UserId,
) -> Vec<StatusInfo> {
    let ca_subject = ca
        .subject_name()
        .to_der()
        .map_err(|e| bad(FAIL_INTERNAL_CA_ERROR, &e.to_string()));
    // (serial, reason) of each control, or why it is refused
    let mut requests: Vec<Result<(String, RevocationReasonCode), Rejection>> = controls
        .iter()
        .map(|control| {
            let request = parse_revoke_request(&control.value)
                .map_err(|e| bad(FAIL_BAD_REQUEST, &e.to_string()))?;
            let reason = revocation_reason(request.reason)
                .ok_or_else(|| bad(FAIL_BAD_REQUEST, "unsupported CRL reason"))?;
            if request.issuer_name != *ca_subject.as_ref().map_err(Clone::clone)? {
                return Err(bad(FAIL_BAD_CERT_ID, "the issuer is not the CA"));
            }
            Ok((request.serial_hex, reason))
        })
        .collect();
    let serials: HashSet<String> = requests
        .iter()
        .filter_map(|request| request.as_ref().ok().map(|(serial, _)| serial.clone()))
        .collect();
    let mut found = HashMap::new();
    if !serials.is_empty() {
        let lookup = async {
            check_role_permission(
                kms,
                user.as_str(),
                OperationEnumeration::Revoke,
                &kms.params.crypto_officer,
            )
            .await?;
            find_ca_issued_certificates(kms, ca_object, ca, &serials).await
        };
        match lookup.await {
            Ok(certificates) => found = certificates,
            Err(e) => {
                let rejection = refusal(&e);
                for request in requests.iter_mut().filter(|request| request.is_ok()) {
                    *request = Err(rejection.clone());
                }
            }
        }
    }
    let mut statuses = Vec::with_capacity(controls.len());
    for (control, request) in controls.iter().zip(requests) {
        let outcome = match request {
            Ok((serial, reason)) => {
                let records = found.get(&serial).map_or(&[][..], Vec::as_slice);
                revoke(kms, records, reason, user).await
            }
            Err(rejection) => Err(rejection),
        };
        statuses.push(match outcome {
            Ok(()) => StatusInfo {
                status: STATUS_SUCCESS,
                body_part_ids: vec![control.body_part_id],
                message: None,
                fail_info: None,
            },
            Err(rejection) => {
                warn!(
                    "CMC: revocation {} refused: {}",
                    control.body_part_id,
                    log_safe(&rejection.reason)
                );
                failure(vec![control.body_part_id], &rejection)
            }
        });
    }
    statuses
}

/// Revoke the stored certificates `records` of one serial through `Revoke`; succeeds when at
/// least one is revoked.
async fn revoke(
    kms: &KMS,
    records: &[CertificateRecord],
    reason: RevocationReasonCode,
    user: &UserId,
) -> Result<(), Rejection> {
    if records.is_empty() {
        return Err(bad(
            FAIL_BAD_CERT_ID,
            "no certificate of the CA has this serial",
        ));
    }
    let mut revoked = false;
    let mut first_error = None;
    for (uid, _, _) in records {
        let outcome = revoke_operation(
            kms,
            Revoke {
                unique_identifier: Some(UniqueIdentifier::TextString(uid.clone())),
                revocation_reason: RevocationReason {
                    revocation_reason_code: reason,
                    revocation_message: Some("CMC revokeRequest".to_owned()),
                },
                compromise_occurrence_date: None,
                cascade: false,
            },
            user,
        )
        .await;
        match outcome {
            Ok(_) => revoked = true,
            Err(e) => {
                // a failure on one copy is hidden from the client when another copy succeeds
                warn!("CMC: revoke of {uid} failed: {}", log_safe(&e.to_string()));
                first_error.get_or_insert(e);
            }
        }
    }
    match (revoked, first_error) {
        (false, Some(e)) => Err(refusal(&e)),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use openssl::x509::X509NameBuilder;

    use super::{FAIL_BAD_REQUEST, revocation_reason, subject_attributes};

    fn name(entries: &[(&str, &str)]) -> Vec<u8> {
        let mut builder = X509NameBuilder::new().unwrap();
        for (field, value) in entries {
            builder.append_entry_by_text(field, value).unwrap();
        }
        builder.build().to_der().unwrap()
    }

    #[test]
    fn a_crmf_subject_outside_the_kmip_attributes_is_refused() {
        let attributes =
            subject_attributes(&name(&[("C", "FR"), ("O", "Org"), ("CN", "dev")])).unwrap();
        assert_eq!(attributes.certificate_subject_cn, "dev");
        assert_eq!(attributes.certificate_subject_o, "Org");
        assert_eq!(attributes.certificate_subject_c, "FR");
        // SEQUENCE { SET { CN=a, O=b } }: one multi-valued RDN
        let multi_valued = vec![
            0x30, 0x16, 0x31, 0x14, 0x30, 0x08, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x01, b'a',
            0x30, 0x08, 0x06, 0x03, 0x55, 0x04, 0x0a, 0x0c, 0x01, b'b',
        ];
        for refused in [
            multi_valued,
            name(&[("CN", "a"), ("CN", "b")]),
            name(&[("CN", "dev"), ("serialNumber", "1")]),
            name(&[]),
            [name(&[("CN", "dev")]), vec![0]].concat(),
        ] {
            assert_eq!(
                subject_attributes(&refused).unwrap_err().fail_info,
                FAIL_BAD_REQUEST
            );
        }
    }

    #[test]
    fn a_hold_or_remove_from_crl_reason_is_refused() {
        assert!(revocation_reason(1).is_some());
        assert!(revocation_reason(6).is_none());
        assert!(revocation_reason(8).is_none());
    }
}
