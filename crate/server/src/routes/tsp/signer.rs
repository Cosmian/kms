//! Loading of the TSA signing material: the private key a caller may `sign` with and the
//! `timeStamping` certificate linked to it.

use cosmian_kms_server_database::reexport::{
    cosmian_kmip::{
        kmip_0::kmip_types::{CryptographicUsageMask, ErrorReason, State},
        kmip_2_1::{
            KmipOperation,
            kmip_objects::ObjectType,
            kmip_types::{LinkType, OperationEnumeration},
        },
    },
    cosmian_kms_crypto::openssl::{kmip_certificate_to_openssl, kmip_private_key_to_openssl},
    cosmian_kms_interfaces::ObjectWithMetadata,
};
use cosmian_logger::warn;
use openssl::{
    asn1::Asn1Time,
    pkey::{Id, PKey, Private},
    x509::X509,
};
use x509_parser::prelude::{FromDer, X509Certificate};

use crate::{
    core::{
        KMS, ObjectHandle,
        certificate::{linked_id_str, retrieve_certificate_for_private_key},
        operations::{
            algorithm_policy::{
                enforce_kmip_algorithm_policy_for_public_key,
                enforce_kmip_algorithm_policy_for_retrieved_key,
            },
            check_role_permission,
            disable_key::ensure_enabled,
        },
        retrieve_object_utils::retrieve_tsa_signing_key,
    },
    error::KmsError,
    kms_bail,
    middlewares::UserId,
    result::{KResult, KResultHelper},
};

/// The key and certificate a TSA token is signed with.
pub(super) struct TsaSigner {
    pub(super) certificate: X509,
    pub(super) key: PKey<Private>,
}

/// Check RFC 3161 §2.3: the certificate carries the `id-kp-timeStamping` extended key usage
/// as its only purpose, and the extension is critical.
pub(super) fn check_timestamping_certificate(certificate: &X509) -> KResult<()> {
    let der = certificate.to_der()?;
    let (_, parsed) = X509Certificate::from_der(&der)
        .map_err(|e| KmsError::InvalidRequest(format!("TSA certificate: {e}")))?;
    let eku = parsed
        .extended_key_usage()
        .map_err(|e| KmsError::InvalidRequest(format!("TSA certificate: extendedKeyUsage: {e}")))?
        .ok_or_else(|| {
            KmsError::InvalidRequest("TSA certificate has no extendedKeyUsage extension".to_owned())
        })?;
    let usage = eku.value;
    let only_time_stamping = usage.time_stamping
        && !(usage.any
            || usage.server_auth
            || usage.client_auth
            || usage.code_signing
            || usage.email_protection
            || usage.ocsp_signing
            || !usage.other.is_empty());
    if !eku.critical || !only_time_stamping {
        kms_bail!(KmsError::InvalidRequest(
            "the TSA certificate must have a critical extendedKeyUsage whose only purpose is \
             timeStamping (RFC 3161 §2.3)"
                .to_owned()
        ));
    }
    // The TSA key must not be able to issue certificates: a CA-capable TSA certificate would
    // let anyone allowed to certify with it mint other time-stamping certificates.
    let is_ca = parsed
        .basic_constraints()
        .map_err(|e| KmsError::InvalidRequest(format!("TSA certificate: basicConstraints: {e}")))?
        .is_some_and(|bc| bc.value.ca);
    let can_sign_certificates = parsed
        .key_usage()
        .map_err(|e| KmsError::InvalidRequest(format!("TSA certificate: keyUsage: {e}")))?
        .is_some_and(|ku| ku.value.key_cert_sign() || ku.value.crl_sign());
    if is_ca || can_sign_certificates {
        kms_bail!(KmsError::InvalidRequest(
            "the TSA certificate must not be a CA certificate (basicConstraints cA, keyCertSign \
             or cRLSign)"
                .to_owned()
        ));
    }
    if certificate.not_before() > Asn1Time::days_from_now(0)?
        || certificate.not_after() < Asn1Time::days_from_now(0)?
    {
        kms_bail!(KmsError::InvalidRequest(
            "the TSA certificate is not valid at this time".to_owned()
        ));
    }
    Ok(())
}

/// Load the TSA key `uid` for `user`, who needs the `sign` right on it, and its certificate.
/// `uid` is the TSA private key, or its certificate (which is linked to the private key). The
/// key is unwrapped on behalf of the caller, the certificate found on behalf of the key owner
/// (it is public data). The reserved key (`[tsp]`) is usable by this function only.
pub(super) async fn load_tsa_signer(kms: &KMS, uid: &str, user: &UserId) -> KResult<TsaSigner> {
    // REST handlers skip the KMIP dispatch gate: apply the role check here
    check_role_permission(
        kms,
        user.as_str(),
        OperationEnumeration::Sign,
        &kms.params.crypto_officer,
    )
    .await?;
    let configured = kms
        .database
        .retrieve_object_arc(uid)
        .await
        .context("retrieve the TSA key")?
        .ok_or_else(|| KmsError::ItemNotFound("the TSA key is not available".to_owned()))?;
    let (key_uid, configured_certificate) =
        if configured.object().object_type() == ObjectType::Certificate {
            // the UIDs are operator configuration: clients only learn that the TSA key is
            // not available, before and after authorization alike
            let link = configured
                .attributes()
                .get_link(LinkType::PrivateKeyLink)
                .ok_or_else(|| {
                    warn!("the TSA certificate {uid} has no PrivateKeyLink attribute");
                    KmsError::ItemNotFound("the TSA key is not available".to_owned())
                })?;
            (linked_id_str(&link).into_owned(), Some(configured))
        } else {
            (uid.to_owned(), None)
        };
    let sk = match Box::pin(retrieve_tsa_signing_key(
        ObjectHandle::from(key_uid.as_str()),
        kms,
        user,
    ))
    .await
    {
        // not found, or no `sign` right: the message must not echo the key UID
        Err(KmsError::Kmip21Error(ErrorReason::Object_Not_Found, _)) => {
            return Err(KmsError::ItemNotFound(
                "the TSA key is not available".to_owned(),
            ));
        }
        other => other?,
    };
    if sk.object().object_type() != ObjectType::PrivateKey {
        kms_bail!(KmsError::InvalidRequest(
            "tsp_signing_key_uid is not a private key".to_owned()
        ));
    }
    // KMIP §4.57: only Active keys sign
    if sk.effective_state() != State::Active {
        kms_bail!(KmsError::InvalidRequest(
            "the TSA private key is not Active".to_owned()
        ));
    }
    let is_hsm = ObjectHandle::from(sk.id()).is_hsm();
    if is_hsm {
        // OpenSSL signs the token with an in-process key: an HSM key would have to be exported
        kms_bail!(KmsError::NotSupported(
            "the TSA cannot use an HSM key".to_owned()
        ));
    }
    // `certify --generate-keypair` leaves the mask unset in non-FIPS builds: only an explicit
    // mask without Sign refuses the key
    if !sk.has_usage_mask(CryptographicUsageMask::Sign, true) {
        kms_bail!(KmsError::InvalidRequest(
            "the usage mask of the TSA private key does not allow Sign".to_owned()
        ));
    }
    sk.check_process_window()?;
    // shortcut: usage limits are checked, not decremented (a token signs only a hash); decrement like crypto_op::reserve_usage_limits if tokens must consume a Sign budget
    sk.enforce_usage_limits(0)?;
    enforce_kmip_algorithm_policy_for_retrieved_key(&kms.params, "Sign", sk.id(), &sk)?;

    let owner = sk.owner_id();
    let unwrapped = Box::pin(kms.get_unwrapped(sk.id(), sk.object(), user)).await?;
    let key = kmip_private_key_to_openssl(&unwrapped)?;
    // OpenSSL's time-stamp signer handles RSA and EC keys only (PKCS#7 `SignedData`)
    if !matches!(key.id(), Id::RSA | Id::EC) {
        kms_bail!(KmsError::NotSupported(
            "the TSA supports RSA and elliptic-curve keys only".to_owned()
        ));
    }
    let public_key = PKey::public_key_from_der(&key.public_key_to_der()?)?;
    enforce_kmip_algorithm_policy_for_public_key(
        &kms.params,
        "Sign",
        &public_key,
        sk.object().attributes().ok(),
    )?;

    let fetched;
    let certificate_owm: &ObjectWithMetadata = if let Some(configured) = &configured_certificate {
        configured
    } else {
        fetched = Box::pin(retrieve_certificate_for_private_key(
            &sk,
            KmipOperation::Get,
            kms,
            owner,
        ))
        .await?;
        &fetched
    };
    // RFC 3161 §4: a TSA whose certificate is revoked or no longer used stops issuing tokens,
    // and disabling the certificate (kill-switch) stops it as it does the key
    ensure_enabled(certificate_owm)?;
    if certificate_owm.effective_state() != State::Active {
        kms_bail!(KmsError::InvalidRequest(
            "the TSA certificate is not Active".to_owned()
        ));
    }
    let certificate = kmip_certificate_to_openssl(certificate_owm.object())?;
    if !certificate.public_key()?.public_eq(&key) {
        kms_bail!(KmsError::InvalidRequest(
            "the TSA certificate does not match the TSA private key".to_owned()
        ));
    }
    check_timestamping_certificate(&certificate)?;
    Ok(TsaSigner { certificate, key })
}
