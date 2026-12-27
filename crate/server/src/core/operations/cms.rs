//! Cryptographic Message Syntax (RFC 5652) operations over KMS-held keys: `SignedData` creation
//! and verification, `EnvelopedData` creation and opening.
//!
//! Signing and opening run through [`KMS::perform_crypto_operation`] as the KMIP `Sign` and
//! `Decrypt` operations do: the caller needs the same role and the same right on the key, and the
//! same checks apply (key state, disabled key, usage mask, usage limits, algorithm policy,
//! the key reserved by the timestamping authority). The private key is used in the server and
//! never leaves it; an HSM key, which cannot be loaded, is refused.

/// Most recipients of one `EnvelopedData` created or opened.
pub(crate) use cosmian_kms_server_database::reexport::cosmian_kms_crypto::openssl::cms::MAX_RECIPIENTS;
use cosmian_kms_server_database::reexport::{
    cosmian_kmip::{
        kmip_0::kmip_types::{
            BlockCipherMode, CryptographicUsageMask, HashingAlgorithm, MaskGenerator,
            PaddingMethod, State,
        },
        kmip_2_1::{
            KmipOperation,
            kmip_objects::{Object, ObjectType},
            kmip_operations::{Decrypt, Encrypt, Operation, Sign, SignatureVerify},
            kmip_types::{
                CryptographicAlgorithm, CryptographicParameters, DigitalSignatureAlgorithm,
                OperationEnumeration, UniqueIdentifier,
            },
        },
    },
    cosmian_kms_crypto::{
        CryptoError,
        openssl::{
            cms::{self, KeyTransport, SignatureScheme, VerifiedSignature},
            kmip_certificate_to_openssl, kmip_private_key_to_openssl,
        },
    },
    cosmian_kms_interfaces::ObjectWithMetadata,
};
use cosmian_logger::debug;
use openssl::{asn1::Asn1Time, hash::MessageDigest, nid::Nid, pkey::Id, symm::Cipher, x509::X509};
use zeroize::Zeroizing;

use super::{
    CryptoOpSpec,
    algorithm_policy::{
        enforce_kmip_algorithm_policy_for_public_key, enforce_kmip_algorithm_policy_for_request,
        validate_aes_key_size,
    },
    check_role_permission,
};
use crate::{
    core::{
        KMS, ObjectHandle, certificate::retrieve_certificate_for_private_key,
        retrieve_object_utils::retrieve_object_for_operation,
    },
    error::KmsError,
    kms_bail,
    middlewares::UserId,
    result::KResult,
};

/// The REST routes take an identifier, never tags: a tag lookup picks one of several matching
/// objects arbitrarily, which is not acceptable for a trust anchor, a recipient or a key.
fn ensure_unique_identifier(id: &str) -> KResult<()> {
    if id.trim_start().starts_with('[') {
        kms_bail!(KmsError::InvalidRequest(
            "CMS: tags are not accepted, use a unique identifier".to_owned()
        ));
    }
    Ok(())
}

/// The KMIP algorithm policy for the algorithms of a CMS message, the ones CMS chooses and the
/// ones a message being verified or opened declares: the same checks as for a KMIP `Sign`,
/// `SignatureVerify`, `Encrypt` or `Decrypt` naming them (a no-op without a configured policy).
fn enforce_algorithm_policy(kms: &KMS, operation: &Operation) -> KResult<()> {
    enforce_kmip_algorithm_policy_for_request(&kms.params, operation)
}

/// A digest of a CMS signature or of an OAEP key transport, as a KMIP hashing algorithm.
fn hashing_algorithm(digest: Nid) -> KResult<HashingAlgorithm> {
    Ok(match digest {
        Nid::SHA1 => HashingAlgorithm::SHA1,
        Nid::SHA224 => HashingAlgorithm::SHA224,
        Nid::SHA256 => HashingAlgorithm::SHA256,
        Nid::SHA384 => HashingAlgorithm::SHA384,
        Nid::SHA512 => HashingAlgorithm::SHA512,
        other => kms_bail!(KmsError::InvalidRequest(format!(
            "CMS: the digest {} is not supported",
            other.short_name().unwrap_or("unknown")
        ))),
    })
}

/// The KMIP parameters of a CMS signature: the algorithm, padding, digest and signature
/// algorithm a KMIP `Sign` or `SignatureVerify` would name for it.
fn signature_parameters(signer: cms::SignerAlgorithms) -> KResult<CryptographicParameters> {
    let cms::SignerAlgorithms {
        digest,
        scheme,
        pss_mgf1,
    } = signer;
    let hash = hashing_algorithm(digest)?;
    let (algorithm, padding, signature) = match (scheme, hash) {
        (SignatureScheme::RsaPkcs1v15, HashingAlgorithm::SHA256) => (
            CryptographicAlgorithm::RSA,
            Some(PaddingMethod::PKCS1v15),
            DigitalSignatureAlgorithm::SHA256WithRSAEncryption,
        ),
        (SignatureScheme::RsaPkcs1v15, HashingAlgorithm::SHA384) => (
            CryptographicAlgorithm::RSA,
            Some(PaddingMethod::PKCS1v15),
            DigitalSignatureAlgorithm::SHA384WithRSAEncryption,
        ),
        (SignatureScheme::RsaPkcs1v15, HashingAlgorithm::SHA512) => (
            CryptographicAlgorithm::RSA,
            Some(PaddingMethod::PKCS1v15),
            DigitalSignatureAlgorithm::SHA512WithRSAEncryption,
        ),
        (SignatureScheme::RsaPss, _) => (
            CryptographicAlgorithm::RSA,
            Some(PaddingMethod::PSS),
            DigitalSignatureAlgorithm::RSASSAPSS,
        ),
        (SignatureScheme::Ecdsa, HashingAlgorithm::SHA256) => (
            CryptographicAlgorithm::ECDSA,
            None,
            DigitalSignatureAlgorithm::ECDSAWithSHA256,
        ),
        (SignatureScheme::Ecdsa, HashingAlgorithm::SHA384) => (
            CryptographicAlgorithm::ECDSA,
            None,
            DigitalSignatureAlgorithm::ECDSAWithSHA384,
        ),
        (SignatureScheme::Ecdsa, HashingAlgorithm::SHA512) => (
            CryptographicAlgorithm::ECDSA,
            None,
            DigitalSignatureAlgorithm::ECDSAWithSHA512,
        ),
        _ => kms_bail!(KmsError::InvalidRequest(
            "CMS: the signature must use SHA-256, SHA-384 or SHA-512".to_owned()
        )),
    };
    // RSASSA-PSS: the hash of the MGF1 mask generation function is policed like the OAEP one
    let (mask_generator, mask_generator_hashing_algorithm) = match pss_mgf1 {
        Some(mgf1) => (Some(MaskGenerator::MFG1), Some(hashing_algorithm(mgf1)?)),
        None => (None, None),
    };
    Ok(CryptographicParameters {
        cryptographic_algorithm: Some(algorithm),
        padding_method: padding,
        hashing_algorithm: Some(hash),
        digital_signature_algorithm: Some(signature),
        mask_generator,
        mask_generator_hashing_algorithm,
        ..CryptographicParameters::default()
    })
}

/// The policy for creating the signature `scheme` with `digest` (KMIP `Sign`).
pub(super) fn enforce_sign_policy(kms: &KMS, scheme: SignatureScheme, digest: Nid) -> KResult<()> {
    if kms.params.kmip_policy.policy_id.is_none() {
        return Ok(());
    }
    enforce_algorithm_policy(
        kms,
        &Operation::Sign(Sign {
            cryptographic_parameters: Some(signature_parameters(cms::SignerAlgorithms {
                digest,
                scheme,
                pss_mgf1: None,
            })?),
            ..Sign::default()
        }),
    )
}

/// The policy for the signatures of a message being verified (KMIP `SignatureVerify`).
pub(super) fn enforce_verify_policy(kms: &KMS, signers: &[cms::SignerAlgorithms]) -> KResult<()> {
    if kms.params.kmip_policy.policy_id.is_none() {
        return Ok(());
    }
    for signer in signers {
        enforce_algorithm_policy(
            kms,
            &Operation::SignatureVerify(SignatureVerify {
                cryptographic_parameters: Some(signature_parameters(*signer)?),
                ..SignatureVerify::default()
            }),
        )?;
    }
    Ok(())
}

/// The KMIP parameters of the RSA key transport of one recipient: PKCS#1 v1.5, or OAEP with its
/// hash and MGF1 hash.
fn key_transport_parameters(transport: KeyTransport) -> KResult<CryptographicParameters> {
    let mut parameters = CryptographicParameters {
        cryptographic_algorithm: Some(CryptographicAlgorithm::RSA),
        ..CryptographicParameters::default()
    };
    match transport.oaep {
        None => parameters.padding_method = Some(PaddingMethod::PKCS1v15),
        Some((hash, mask_generation_hash)) => {
            parameters.padding_method = Some(PaddingMethod::OAEP);
            parameters.hashing_algorithm = Some(hashing_algorithm(hash)?);
            parameters.mask_generator = Some(MaskGenerator::MFG1);
            parameters.mask_generator_hashing_algorithm =
                Some(hashing_algorithm(mask_generation_hash)?);
        }
    }
    Ok(parameters)
}

/// The policy for the AES-CBC content encryption (mode, padding and key size of `content_cipher`) and
/// the RSA key transport of an `EnvelopedData`: a KMIP `Encrypt` when `create`, a `Decrypt`
/// otherwise. The key transports are those CMS chooses (RSAES-OAEP with SHA-256) or those the
/// message being opened declares.
fn enforce_envelope_policy(
    kms: &KMS,
    create: bool,
    content_cipher: Cipher,
    transports: &[KeyTransport],
) -> KResult<()> {
    if kms.params.kmip_policy.policy_id.is_none() {
        return Ok(());
    }
    let content_key_bits = i32::try_from(content_cipher.key_len().saturating_mul(8))
        .map_err(|e| KmsError::InvalidRequest(format!("CMS content key length: {e}")))?;
    validate_aes_key_size(&kms.params, content_key_bits)?;
    let content = CryptographicParameters {
        cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
        block_cipher_mode: Some(BlockCipherMode::CBC),
        padding_method: Some(PaddingMethod::PKCS5),
        ..CryptographicParameters::default()
    };
    let mut all = vec![content];
    for transport in transports {
        all.push(key_transport_parameters(*transport)?);
    }
    for parameters in all {
        let cryptographic_parameters = Some(parameters);
        let operation = if create {
            Operation::Encrypt(Box::new(Encrypt {
                cryptographic_parameters,
                ..Encrypt::default()
            }))
        } else {
            Operation::Decrypt(Box::new(Decrypt {
                cryptographic_parameters,
                ..Decrypt::default()
            }))
        };
        enforce_algorithm_policy(kms, &operation)?;
    }
    Ok(())
}

/// The key transport `cms::envelope` uses for an RSA recipient: RSAES-OAEP with SHA-256.
const CREATED_KEY_TRANSPORT: KeyTransport = KeyTransport {
    algorithm: Nid::RSAESOAEP,
    oaep: Some((Nid::SHA256, Nid::SHA256)),
};

/// Marker type of the CMS signing operation: key selection is that of KMIP `Sign`.
pub(crate) struct CmsSignOp;

/// A CMS signing request.
pub(crate) struct CmsSignRequest {
    unique_identifier: UniqueIdentifier,
    certificate: X509,
    data: Vec<u8>,
    detached: bool,
    digest: MessageDigest,
}

impl CryptoOpSpec for CmsSignOp {
    type Request = CmsSignRequest;
    type Response = Vec<u8>;

    const KMIP_OP: KmipOperation = KmipOperation::Sign;
    const OP_NAME: &'static str = "Sign";

    fn unique_identifier(request: &Self::Request) -> Option<&UniqueIdentifier> {
        Some(&request.unique_identifier)
    }

    fn usage_data_len(request: &Self::Request) -> usize {
        request.data.len()
    }

    fn is_key_eligible(owm: &ObjectWithMetadata, _vendor_id: &str) -> bool {
        matches!(owm.object(), Object::PrivateKey { .. })
            && owm.has_usage_mask(CryptographicUsageMask::Sign, false)
    }

    fn execute_local(
        _kms: &KMS,
        owm: &ObjectWithMetadata,
        request: &Self::Request,
        _user: &UserId,
    ) -> KResult<Self::Response> {
        let key = kmip_private_key_to_openssl(owm.object())?;
        if !request.certificate.public_key()?.public_eq(&key) {
            kms_bail!(KmsError::InvalidRequest(
                "CMS sign: the certificate linked to the key does not match it".to_owned()
            ));
        }
        Ok(cms::sign(
            &request.certificate,
            &key,
            &request.data,
            request.detached,
            request.digest,
        )?)
    }

    fn execute_oracle(
        _kms: &KMS,
        _request: &Self::Request,
        _uid: &str,
        _prefix: &str,
    ) -> impl Future<Output = KResult<Self::Response>> + Send {
        std::future::ready(Err(KmsError::NotSupported(
            "CMS: HSM keys cannot be used, their key material cannot be loaded".to_owned(),
        )))
    }
}

/// Marker type of the CMS opening operation: key selection is that of KMIP `Decrypt`.
pub(crate) struct CmsOpenOp;

/// A request to open a CMS `EnvelopedData`.
pub(crate) struct CmsOpenRequest {
    unique_identifier: UniqueIdentifier,
    cms: Vec<u8>,
    /// The certificate linked to the key: it selects the recipient, so a key that is not one is
    /// always refused.
    certificate: X509,
}

impl CryptoOpSpec for CmsOpenOp {
    type Request = CmsOpenRequest;
    type Response = Zeroizing<Vec<u8>>;

    const KMIP_OP: KmipOperation = KmipOperation::Decrypt;
    const OP_NAME: &'static str = "Decrypt";

    fn unique_identifier(request: &Self::Request) -> Option<&UniqueIdentifier> {
        Some(&request.unique_identifier)
    }

    fn usage_data_len(request: &Self::Request) -> usize {
        request.cms.len()
    }

    /// Decrypt processes protected data: Active, Deactivated and Compromised keys (KMIP 2.1 §3.31).
    fn accepted_states() -> &'static [State] {
        &[State::Active, State::Deactivated, State::Compromised]
    }

    fn is_key_eligible(owm: &ObjectWithMetadata, _vendor_id: &str) -> bool {
        matches!(owm.object(), Object::PrivateKey { .. })
            && owm.has_usage_mask(CryptographicUsageMask::Decrypt, false)
    }

    fn execute_local(
        _kms: &KMS,
        owm: &ObjectWithMetadata,
        request: &Self::Request,
        _user: &UserId,
    ) -> KResult<Self::Response> {
        let key = kmip_private_key_to_openssl(owm.object())?;
        if key.id() != Id::RSA {
            kms_bail!(KmsError::NotSupported(
                "CMS open: only RSA private keys are supported".to_owned()
            ));
        }
        // A configuration error of the key, not of the message: no padding oracle.
        if !request.certificate.public_key()?.public_eq(&key) {
            kms_bail!(KmsError::InvalidRequest(
                "CMS open: the certificate linked to the key does not match it".to_owned()
            ));
        }
        // One error for every failure of the decryption: no padding oracle.
        cms::open(&request.cms, &key, &request.certificate).map_err(|e| {
            debug!("CMS open failed: {e}");
            KmsError::CryptographicError("CMS open: decryption failed".to_owned())
        })
    }

    fn execute_oracle(
        _kms: &KMS,
        _request: &Self::Request,
        _uid: &str,
        _prefix: &str,
    ) -> impl Future<Output = KResult<Self::Response>> + Send {
        std::future::ready(Err(KmsError::NotSupported(
            "CMS: HSM keys cannot be used, their key material cannot be loaded".to_owned(),
        )))
    }
}

/// The certificate `uid` the caller may `Get`, as an OpenSSL certificate. It must be Active and,
/// when `check_validity`, within its validity period.
async fn load_certificate(
    kms: &KMS,
    uid: &str,
    user: &UserId,
    check_validity: bool,
) -> KResult<X509> {
    ensure_unique_identifier(uid)?;
    let owm = Box::pin(retrieve_object_for_operation(
        ObjectHandle::from(uid),
        KmipOperation::Get,
        kms,
        user,
    ))
    .await?;
    ensure_active_certificate(&owm, check_validity)
}

fn ensure_active_certificate(owm: &ObjectWithMetadata, check_validity: bool) -> KResult<X509> {
    if owm.object().object_type() != ObjectType::Certificate {
        kms_bail!(KmsError::InvalidRequest(format!(
            "{} is not a certificate",
            owm.id()
        )));
    }
    if owm.effective_state() != State::Active {
        kms_bail!(KmsError::InvalidRequest(format!(
            "the certificate {} is not Active",
            owm.id()
        )));
    }
    let certificate = kmip_certificate_to_openssl(owm.object())?;
    if check_validity {
        let now = Asn1Time::days_from_now(0)?;
        if certificate.not_before() > now || certificate.not_after() < now {
            kms_bail!(KmsError::InvalidRequest(format!(
                "the certificate {} is not valid at this time",
                owm.id()
            )));
        }
    }
    Ok(certificate)
}

/// Create a CMS `SignedData` over `data` with the private key `key_id`, which must have a
/// linked certificate (embedded in the result).
pub(crate) async fn cms_sign(
    kms: &KMS,
    key_id: &str,
    data: Vec<u8>,
    detached: bool,
    digest: MessageDigest,
    user: &UserId,
) -> KResult<Vec<u8>> {
    // The REST routes skip the KMIP dispatch gate: apply the role check here
    check_role_permission(
        kms,
        user.as_str(),
        OperationEnumeration::Sign,
        &kms.params.crypto_officer,
    )
    .await?;
    ensure_unique_identifier(key_id)?;
    let key = Box::pin(retrieve_object_for_operation(
        ObjectHandle::from(key_id),
        KmipOperation::Sign,
        kms,
        user,
    ))
    .await?;
    if key.object().object_type() != ObjectType::PrivateKey {
        kms_bail!(KmsError::InvalidRequest(
            "CMS sign: signing_key_id is not a private key".to_owned()
        ));
    }
    if ObjectHandle::from(key.id()).is_hsm() {
        kms_bail!(KmsError::NotSupported(
            "CMS: HSM keys cannot be used, their key material cannot be loaded".to_owned()
        ));
    }
    // The certificate is public data: found on behalf of the key owner, as the signer certificate
    // of a Sign grantee who has no right on the certificate.
    let certificate_owm = Box::pin(retrieve_certificate_for_private_key(
        &key,
        KmipOperation::Get,
        kms,
        key.owner_id(),
    ))
    .await?;
    let certificate = ensure_active_certificate(&certificate_owm, true)?;
    cms::ensure_signing_certificate(&certificate)
        .map_err(|e| KmsError::InvalidRequest(format!("CMS sign: {e}")))?;
    let scheme = certificate
        .public_key()
        .ok()
        .and_then(|public_key| SignatureScheme::of_key(public_key.id()))
        .ok_or_else(|| {
            KmsError::InvalidRequest("CMS sign: only RSA and EC keys can sign".to_owned())
        })?;
    enforce_sign_policy(kms, scheme, digest.type_())?;
    Box::pin(kms.perform_crypto_operation::<CmsSignOp>(
        CmsSignRequest {
            unique_identifier: UniqueIdentifier::TextString(key.id().to_owned()),
            certificate,
            data,
            detached,
            digest,
        },
        user,
    ))
    .await
}

/// A `SignedData` that cannot be verified. The crate's own reasons (detached content missing,
/// too many signers or certificates, an unsupported algorithm) are about the caller's input and
/// are returned; the OpenSSL error stack is for the server log only.
fn unusable_signed_data(e: CryptoError) -> KmsError {
    debug!("CMS verify: invalid message: {e}");
    KmsError::InvalidRequest(match e {
        CryptoError::Default(reason) => reason,
        _ => "CMS verify: the message is not a usable SignedData".to_owned(),
    })
}

/// Verify a CMS `SignedData` against the trusted CA certificate `ca_certificate_id`: see
/// [`cms::verify`] for the checks and the two kinds of failure.
pub(crate) async fn cms_verify(
    kms: &KMS,
    der: &[u8],
    data: Option<&[u8]>,
    ca_certificate_id: &str,
    user: &UserId,
) -> KResult<Result<VerifiedSignature, String>> {
    check_role_permission(
        kms,
        user.as_str(),
        OperationEnumeration::SignatureVerify,
        &kms.params.crypto_officer,
    )
    .await?;
    let signers = cms::signer_algorithms(der).map_err(unusable_signed_data)?;
    enforce_verify_policy(kms, &signers)?;
    let ca = load_certificate(kms, ca_certificate_id, user, false).await?;
    let verified = cms::verify(der, data, &[ca]).map_err(unusable_signed_data)?;
    if let Ok(verified) = &verified {
        // the public key of every signer (size, curve) is checked like a `SignatureVerify` key
        for signer in &verified.signers {
            let key = signer.public_key()?;
            enforce_kmip_algorithm_policy_for_public_key(
                &kms.params,
                "SignatureVerify",
                &key,
                None,
            )?;
        }
    }
    Ok(verified)
}

/// Create a CMS `EnvelopedData` of `data` for the certificates `recipient_ids`, which the caller
/// must be able to `Get`.
pub(crate) async fn cms_envelope(
    kms: &KMS,
    recipient_ids: &[String],
    data: &[u8],
    cipher: Cipher,
    user: &UserId,
) -> KResult<Vec<u8>> {
    check_role_permission(
        kms,
        user.as_str(),
        OperationEnumeration::Encrypt,
        &kms.params.crypto_officer,
    )
    .await?;
    enforce_envelope_policy(kms, true, cipher, &[CREATED_KEY_TRANSPORT])?;
    if recipient_ids.is_empty() || recipient_ids.len() > MAX_RECIPIENTS {
        kms_bail!(KmsError::InvalidRequest(format!(
            "between 1 and {MAX_RECIPIENTS} recipient certificates are required"
        )));
    }
    let mut recipients = Vec::with_capacity(recipient_ids.len());
    for uid in recipient_ids {
        recipients.push(load_certificate(kms, uid, user, true).await?);
    }
    for recipient in &recipients {
        // the recipient key (size) is checked like the key of a KMIP `Encrypt`
        let key = recipient.public_key()?;
        enforce_kmip_algorithm_policy_for_public_key(&kms.params, "Encrypt", &key, None)?;
    }
    cms::envelope(&recipients, data, cipher)
        .map_err(|e| KmsError::InvalidRequest(format!("CMS envelope: {e}")))
}

/// Open a CMS `EnvelopedData` with the RSA private key `key_id`.
///
/// A message that is not an `EnvelopedData` of the supported algorithms is refused before the
/// key is used, whatever the key; every later failure is the same error.
pub(crate) async fn cms_open(
    kms: &KMS,
    key_id: &str,
    der: Vec<u8>,
    user: &UserId,
) -> KResult<Zeroizing<Vec<u8>>> {
    check_role_permission(
        kms,
        user.as_str(),
        OperationEnumeration::Decrypt,
        &kms.params.crypto_officer,
    )
    .await?;
    ensure_unique_identifier(key_id)?;
    let not_accepted = |e: CryptoError| {
        debug!("CMS open: invalid message: {e}");
        KmsError::InvalidRequest(
            "CMS open: the message is not an accepted EnvelopedData".to_owned(),
        )
    };
    cms::check_envelope(&der).map_err(not_accepted)?;
    // The algorithms the message declares, checked before the key is used
    let algorithms = cms::envelope_algorithms(&der).map_err(not_accepted)?;
    // `check_envelope` accepted only AES-CBC, which OpenSSL always knows
    let content = Cipher::from_nid(algorithms.content_cipher).ok_or_else(|| {
        not_accepted(CryptoError::Default(
            "unknown content-encryption algorithm".to_owned(),
        ))
    })?;
    enforce_envelope_policy(kms, false, content, &algorithms.key_transports)?;
    // The right to decrypt with the key is checked here, before the key or the message is used.
    let key = Box::pin(retrieve_object_for_operation(
        ObjectHandle::from(key_id),
        KmipOperation::Decrypt,
        kms,
        user,
    ))
    .await?;
    if key.object().object_type() != ObjectType::PrivateKey {
        kms_bail!(KmsError::InvalidRequest(
            "CMS open: recipient_private_key_id is not a private key".to_owned()
        ));
    }
    // The certificate linked to the key selects the recipient (see `cms::open`). It is public
    // data, found on behalf of the key owner and not checked for validity (old data stays
    // readable). A key without a linked certificate cannot be used.
    let certificate_owm = Box::pin(retrieve_certificate_for_private_key(
        &key,
        KmipOperation::Get,
        kms,
        key.owner_id(),
    ))
    .await
    .map_err(|e| {
        debug!("CMS open: no certificate for the key: {e}");
        KmsError::InvalidRequest(
            "CMS open: the private key has no linked certificate, which names the recipient"
                .to_owned(),
        )
    })?;
    let certificate = kmip_certificate_to_openssl(certificate_owm.object())?;
    Box::pin(kms.perform_crypto_operation::<CmsOpenOp>(
        CmsOpenRequest {
            unique_identifier: UniqueIdentifier::TextString(key_id.to_owned()),
            cms: der,
            certificate,
        },
        user,
    ))
    .await
}
