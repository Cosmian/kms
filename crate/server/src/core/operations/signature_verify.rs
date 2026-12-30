#[cfg(feature = "non-fips")]
use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::kmip_types::CryptographicAlgorithm;
#[cfg(feature = "non-fips")]
use cosmian_kms_server_database::reexport::cosmian_kms_crypto::crypto::ffc::dsa_verify;
use cosmian_kms_server_database::reexport::{
    cosmian_kmip::{
        kmip_0::kmip_types::{CryptographicUsageMask, ErrorReason, State},
        kmip_2_1::{
            KmipOperation,
            kmip_objects::{Certificate, Object, ObjectType},
            kmip_operations::{SignatureVerify, SignatureVerifyResponse},
            kmip_types::{CryptographicParameters, UniqueIdentifier, ValidityIndicator},
        },
    },
    cosmian_kms_crypto::{
        crypto::{
            elliptic_curves::verify::{ecdsa_verify, ed_verify},
            rsa::verify::rsa_verify,
        },
        openssl::{kmip_private_key_to_openssl, kmip_public_key_to_openssl},
    },
    cosmian_kms_interfaces::ObjectWithMetadata,
};
use cosmian_logger::{debug, trace};
use openssl::{
    pkey::{Id, PKey, Public},
    x509::X509,
};

use super::{
    pgp_ops,
    sign::{
        SigningKeyKind, reject_contradictory_oracle_scheme, reject_parameters_contradicting_key,
    },
};
use crate::{
    core::{
        KMS,
        operations::{
            CryptoOpSpec, KeysetMode,
            key_ops::multi_part::{
                BoundedBuffer, Part, StreamOwner, append_bounded, reject_multi_part_for_oracle,
            },
        },
    },
    error::KmsError,
    middlewares::UserId,
    result::KResult,
};

/// Marker type for the `SignatureVerify` operation's key selection requirements.
pub(crate) struct SignatureVerifyOp;

impl CryptoOpSpec for SignatureVerifyOp {
    type Request = SignatureVerify;
    type Response = SignatureVerifyResponse;

    const KMIP_OP: KmipOperation = KmipOperation::SignatureVerify;
    const OP_NAME: &'static str = "SignatureVerify";

    fn unique_identifier(request: &Self::Request) -> Option<&UniqueIdentifier> {
        request.unique_identifier.as_ref()
    }

    fn keyset_mode() -> KeysetMode {
        KeysetMode::TryEach
    }

    fn is_wrong_key(response: &Self::Response) -> bool {
        response.validity_indicator == Some(ValidityIndicator::Invalid)
    }

    /// `SignatureVerify` accepts Active, Deactivated, and Compromised keys per KMIP 2.1 §3.31.
    fn accepted_states() -> &'static [State] {
        &[State::Active, State::Deactivated, State::Compromised]
    }

    fn usage_data_len(request: &Self::Request) -> usize {
        request
            .data
            .as_ref()
            .map_or(0, Vec::len)
            .max(request.digested_data.as_ref().map_or(0, Vec::len))
    }

    fn is_key_eligible(owm: &ObjectWithMetadata, _vendor_id: &str) -> bool {
        match owm.object() {
            // Accept both public and private keys for verification.
            // Private keys are supported for imported keys that may lack a paired public key;
            // the public component is extracted at execution time.
            // Use Verify mask with lenient=true so imported keys without an explicit mask
            // still work.
            // KMIP 2.1 §2.1: a Certificate is a Managed Cryptographic Object; its public key
            // verifies (no chain or trust validation), as for Encrypt
            Object::PublicKey { .. }
            | Object::PrivateKey { .. }
            | Object::PGPKey { .. }
            | Object::Certificate { .. } => {
                owm.has_usage_mask(CryptographicUsageMask::Verify, true)
            }
            _ => false,
        }
    }

    fn execute_local(
        kms: &KMS,
        owm: &ObjectWithMetadata,
        request: &Self::Request,
        user: &UserId,
    ) -> KResult<Self::Response> {
        let part = Part::classify(
            request.init_indicator,
            request.final_indicator,
            request.correlation_value.as_deref(),
        )?;
        if matches!(owm.object(), Object::PGPKey { .. }) {
            if part.is_multi_part() {
                return Err(KmsError::Kmip21Error(
                    ErrorReason::Feature_Not_Supported,
                    "SignatureVerify: streaming is not supported for PGP keys (multi-part \
                     verification)"
                        .to_owned(),
                ));
            }
            return pgp_ops::pgp_signature_verify(owm, request);
        }
        let verification_key = extract_verification_key(owm.object())?;
        reject_parameters_contradicting_key(
            verification_key.signing_key_kind(owm),
            request.cryptographic_parameters.as_ref(),
        )?;

        // Resolve cryptographic parameters: prefer request values, but fall back to
        // the stored key Attributes when the request omits them.
        let effective_crypto_params = CryptographicParameters::merged_with_object(
            request.cryptographic_parameters.clone(),
            owm.object(),
        );

        let (validity_indicator, correlation_value) = if part == Part::Single {
            let signature_data = request
                .signature_data
                .as_ref()
                .ok_or_else(missing_signature)?;
            let data_to_verify: &[u8] = match (&request.data, &request.digested_data) {
                (Some(data), None) => data.as_slice(),
                (None, Some(digested_data)) => digested_data.as_slice(),
                (Some(_), Some(_)) => {
                    return Err(KmsError::InvalidRequest(
                        "Cannot provide both data and digested_data".to_owned(),
                    ));
                }
                (None, None) => {
                    return Err(KmsError::InvalidRequest(
                        "Must provide either data or digested_data".to_owned(),
                    ));
                }
            };
            let validity = verify_message(
                owm,
                &verification_key,
                data_to_verify,
                signature_data,
                &effective_crypto_params,
                request.digested_data.is_some(),
            )?;
            (Some(validity), None)
        } else {
            if request.digested_data.is_some() {
                return Err(KmsError::Kmip21Error(
                    ErrorReason::Invalid_Field,
                    "SignatureVerify: multi-part verification takes Data, not Digested Data"
                        .to_owned(),
                ));
            }
            let owner = StreamOwner {
                op: Self::OP_NAME,
                user,
                key_uid: owm.id(),
            };
            kms.multi_part.run(
                &kms.rng,
                part,
                owner,
                || {
                    Ok(VerifyState {
                        data: kms.multi_part.buffer(user),
                        signature: None,
                        cryptographic_parameters: effective_crypto_params.clone(),
                    })
                },
                |state, last| {
                    append_bounded(
                        &mut state.data,
                        request.data.as_deref().unwrap_or_default(),
                        Self::OP_NAME,
                    )?;
                    if let Some(signature) = &request.signature_data {
                        state.signature = Some(signature.clone());
                    }
                    if !last {
                        return Ok(None);
                    }
                    let signature = state.signature.as_deref().ok_or_else(missing_signature)?;
                    verify_message(
                        owm,
                        &verification_key,
                        &state.data,
                        signature,
                        &state.cryptographic_parameters,
                        false,
                    )
                    .map(Some)
                },
            )?
        };

        Ok(SignatureVerifyResponse {
            unique_identifier: UniqueIdentifier::TextString(owm.id().to_owned()),
            validity_indicator,
            data: None,
            correlation_value,
        })
    }

    async fn execute_oracle(
        kms: &KMS,
        request: &Self::Request,
        uid: &str,
        prefix: &str,
    ) -> KResult<Self::Response> {
        verify_with_oracle(
            kms,
            request,
            request.cryptographic_parameters.as_ref(),
            uid,
            prefix,
        )
        .await
    }

    /// Request parameters override, stored attributes fill the missing ones (as Sign).
    async fn execute_oracle_with_object(
        kms: &KMS,
        request: &Self::Request,
        owm: &ObjectWithMetadata,
        prefix: &str,
    ) -> KResult<Self::Response> {
        reject_parameters_contradicting_key(
            SigningKeyKind::of_metadata(owm),
            request.cryptographic_parameters.as_ref(),
        )?;
        let params = CryptographicParameters::merged_with_object(
            request.cryptographic_parameters.clone(),
            owm.object(),
        );
        let (data, input_is_digest) = resolve_oracle_verify_input(request)?;
        reject_contradictory_oracle_scheme(owm, &params, input_is_digest.then_some(data.len()))?;
        verify_with_oracle(kms, request, Some(&params), owm.id(), prefix).await
    }
}

/// Verify `request`'s signature on the crypto oracle owning `prefix`, with `params`.
async fn verify_with_oracle(
    kms: &KMS,
    request: &SignatureVerify,
    params: Option<&CryptographicParameters>,
    uid: &str,
    prefix: &str,
) -> KResult<SignatureVerifyResponse> {
    reject_multi_part_for_oracle(
        SignatureVerifyOp::OP_NAME,
        Part::classify(
            request.init_indicator,
            request.final_indicator,
            request.correlation_value.as_deref(),
        )?,
    )?;
    let (data, input_is_digest) = resolve_oracle_verify_input(request)?;
    let signature = request
        .signature_data
        .as_deref()
        .ok_or_else(missing_signature)?;
    let lock = kms.crypto_oracles.read().await;
    let crypto_oracle = lock.get(prefix).ok_or_else(|| {
        KmsError::InvalidRequest(format!(
            "SignatureVerify: unknown crypto oracle prefix: {prefix}"
        ))
    })?;
    let valid = crypto_oracle
        .signature_verify(uid, data, signature, params, input_is_digest)
        .await?;
    Ok(SignatureVerifyResponse {
        unique_identifier: UniqueIdentifier::TextString(uid.to_owned()),
        validity_indicator: Some(if valid {
            ValidityIndicator::Valid
        } else {
            ValidityIndicator::Invalid
        }),
        data: None,
        correlation_value: None,
    })
}

fn missing_signature() -> KmsError {
    KmsError::Kmip21Error(
        ErrorReason::Invalid_Field,
        "SignatureVerify: Signature Data is required for a single-part operation or by the \
         final part"
            .to_owned(),
    )
}

pub(crate) async fn signature_verify(
    kms: &KMS,
    request: SignatureVerify,
    user: &UserId,
) -> KResult<SignatureVerifyResponse> {
    trace!("SignatureVerify request");

    Box::pin(kms.perform_crypto_operation::<SignatureVerifyOp>(request, user)).await
}

/// Resolve the payload a crypto oracle should verify, together with whether that
/// payload is already a digest.
///
/// `data` and `digested_data` are mutually exclusive, and both the local
/// execution path and `Sign` reject a request that sets both. Resolving them
/// independently — taking the payload from one field and the "already digested"
/// flag from the other — would let a caller that sets both have the raw bytes of
/// `data` verified as though they were a pre-computed digest, skipping the hash
/// step on input it fully controls and so choosing which question the KMS
/// actually answers. The two are therefore resolved together, from a single
/// match, so the payload and the flag can never disagree.
fn resolve_oracle_verify_input(request: &SignatureVerify) -> KResult<(&[u8], bool)> {
    match (&request.data, &request.digested_data) {
        (Some(data), None) => Ok((data.as_slice(), false)),
        (None, Some(digested_data)) => Ok((digested_data.as_slice(), true)),
        (Some(_), Some(_)) => Err(KmsError::InvalidRequest(
            "SignatureVerify request must not set both 'data' and 'digested_data' simultaneously"
                .to_owned(),
        )),
        (None, None) => Err(KmsError::InvalidRequest(
            "SignatureVerify: must provide data or digested_data".to_owned(),
        )),
    }
}

/// A verification key: an OpenSSL key, or HSS/LMS raw public key bytes, which have no
/// OpenSSL `PKey` form usable by the classical verifiers.
enum VerificationKey {
    OpenSsl(PKey<Public>),
    #[cfg(feature = "non-fips")]
    HssLms(Vec<u8>),
}

impl VerificationKey {
    /// The signing scheme family of the key, for the request-parameter consistency check.
    fn signing_key_kind(&self, owm: &ObjectWithMetadata) -> Option<SigningKeyKind> {
        match self {
            Self::OpenSsl(key) => SigningKeyKind::of_key(owm, key.id()),
            #[cfg(feature = "non-fips")]
            Self::HssLms(_) => Some(SigningKeyKind::Pqc(CryptographicAlgorithm::HSS_LMS)),
        }
    }
}

/// The HSS/LMS public key bytes of `object`, if it is an HSS/LMS public key.
#[cfg(feature = "non-fips")]
fn hss_lms_verification_key(object: &Object) -> Option<KResult<VerificationKey>> {
    let key_block = object.key_block().ok().filter(|kb| {
        object.object_type() == ObjectType::PublicKey
            && kb.cryptographic_algorithm == Some(CryptographicAlgorithm::HSS_LMS)
    })?;
    Some(
        key_block
            .key_bytes_ref()
            .map(|bytes| VerificationKey::HssLms(bytes.to_vec()))
            .map_err(KmsError::from),
    )
}

/// FIPS builds hold no HSS/LMS key (Import refuses them).
#[cfg(not(feature = "non-fips"))]
const fn hss_lms_verification_key(_object: &Object) -> Option<KResult<VerificationKey>> {
    None
}

/// Extract the verification key from a managed object.
///
/// # Errors
///
/// Returns an error if the object is not a valid key type for verification.
fn extract_verification_key(object: &Object) -> KResult<VerificationKey> {
    if let Some(key) = hss_lms_verification_key(object) {
        return key;
    }
    extract_openssl_verification_key(object).map(VerificationKey::OpenSsl)
}

/// Extract the OpenSSL public key of a certificate, public key or private key.
fn extract_openssl_verification_key(object: &Object) -> KResult<PKey<Public>> {
    if let Object::Certificate(Certificate {
        certificate_value, ..
    }) = object
    {
        return Ok(X509::from_der(certificate_value)?.public_key()?);
    }
    match object.object_type() {
        ObjectType::PublicKey => Ok(kmip_public_key_to_openssl(object)?),
        ObjectType::PrivateKey => {
            // Extract the public component from a private key (covers imported keys
            // that have no paired public key object in the store).
            let pkey = kmip_private_key_to_openssl(object)?;
            // openssl PKey<Private> can be converted to its public component via raw bytes
            let pub_der = pkey.public_key_to_der()?;
            Ok(PKey::public_key_from_der(&pub_der)?)
        }
        _ => Err(KmsError::InvalidRequest(format!(
            "Object type {} is not valid for signature verification",
            object.object_type()
        ))),
    }
}

/// Perform the actual signature verification.
///
/// # Arguments
///
/// * `verification_key` - The public key to use for verification.
/// * `data` - The data that was signed.
/// * `signature` - The signature to verify.
/// * `crypto_params` - The cryptographic parameters specifying algorithms.
/// * `is_digested` - Whether the data is already digested.
///
/// # Returns
///
/// A `KResult` containing the validity indicator.
///
/// # Errors
///
/// Returns an error if the verification process fails due to cryptographic errors.
fn verify_signature(
    verification_key: &PKey<Public>,
    data: &[u8],
    signature: &[u8],
    crypto_params: &CryptographicParameters,
    is_digested: bool,
) -> KResult<ValidityIndicator> {
    let res = match verification_key.id() {
        Id::RSA => rsa_verify(
            verification_key,
            data,
            signature,
            crypto_params,
            is_digested,
        ),
        Id::EC => ecdsa_verify(
            verification_key,
            data,
            signature,
            crypto_params,
            is_digested,
        ),
        Id::ED25519 | Id::ED448 => ed_verify(verification_key, data, signature),
        #[cfg(feature = "non-fips")]
        Id::DSA => dsa_verify(
            verification_key,
            data,
            signature,
            crypto_params,
            is_digested,
        ),
        _ => {
            return Err(KmsError::Kmip21Error(
                ErrorReason::Unsupported_Cryptographic_Parameters,
                format!(
                    "verify_signature: key type not supported: {:?}",
                    verification_key.id()
                ),
            ));
        }
    }?;
    Ok(res)
}

/// State of a multi-part Signature Verify: the message buffered so far, the signature (supplied
/// on the initial or the final part) and the parameters fixed by the initial part.
struct VerifyState {
    data: BoundedBuffer,
    signature: Option<Vec<u8>>,
    cryptographic_parameters: CryptographicParameters,
}

/// Verify a complete message (or digest) against `signature`.
fn verify_message(
    owm: &ObjectWithMetadata,
    verification_key: &VerificationKey,
    data: &[u8],
    signature: &[u8],
    crypto_params: &CryptographicParameters,
    is_digested: bool,
) -> KResult<ValidityIndicator> {
    match verification_key {
        VerificationKey::OpenSsl(key) => {
            verify_openssl_message(owm, key, data, signature, crypto_params, is_digested)
        }
        #[cfg(feature = "non-fips")]
        VerificationKey::HssLms(key) => verify_hss_lms_message(key, data, signature, is_digested),
    }
}

/// HSS/LMS verification (RFC 8554 §6.3). Cryptographic parameters do not apply: the scheme
/// fixes its hash function in the key.
#[cfg(feature = "non-fips")]
fn verify_hss_lms_message(
    public_key: &[u8],
    data: &[u8],
    signature: &[u8],
    is_digested: bool,
) -> KResult<ValidityIndicator> {
    use cosmian_kms_server_database::reexport::cosmian_kms_crypto::crypto::pqc::hss_lms::HssLmsPublicKey;
    if is_digested {
        return Err(KmsError::Kmip21Error(
            ErrorReason::Invalid_Field,
            "SignatureVerify: HSS/LMS signs the message itself, Digested Data is not supported"
                .to_owned(),
        ));
    }
    Ok(
        if HssLmsPublicKey::parse(public_key)?.verify(data, signature)? {
            ValidityIndicator::Valid
        } else {
            ValidityIndicator::Invalid
        },
    )
}

/// Verify with an OpenSSL key: ML-DSA/SLH-DSA, RSA, ECDSA or `EdDSA`.
fn verify_openssl_message(
    owm: &ObjectWithMetadata,
    verification_key: &PKey<Public>,
    data: &[u8],
    signature: &[u8],
    crypto_params: &CryptographicParameters,
    is_digested: bool,
) -> KResult<ValidityIndicator> {
    debug!(
        "signature_verify: effective CP => alg={:?} pad={:?} hash={:?} dsa={:?} mgf1_hash={:?}",
        crypto_params.cryptographic_algorithm,
        crypto_params.padding_method,
        crypto_params.hashing_algorithm,
        crypto_params.digital_signature_algorithm,
        crypto_params.mask_generator_hashing_algorithm
    );

    // ML-DSA: check the key's algorithm; if PQC, use ml_dsa_verify directly
    {
        if owm
            .resolve_key_algorithm()
            .is_some_and(|a| a.is_pqc_signature())
        {
            use cosmian_kms_server_database::reexport::cosmian_kms_crypto::crypto::pqc::ml_dsa::ml_dsa_verify;
            return Ok(if ml_dsa_verify(verification_key, data, signature)? {
                ValidityIndicator::Valid
            } else {
                ValidityIndicator::Invalid
            });
        }
    }

    let validity_indicator = verify_signature(
        verification_key,
        data,
        signature,
        crypto_params,
        is_digested,
    )?;
    debug!(
        "Signature verification with key {}: {validity_indicator:?}",
        owm.id()
    );
    Ok(validity_indicator)
}

#[cfg(test)]
mod tests {
    use hex::FromHex;
    use openssl::{hash::MessageDigest, rsa::Padding, sign::Verifier};

    use super::*;

    #[test]
    fn verify_cs_ac_m_2_21_step1_openssl() {
        // Public key from XML (PKCS1 DER, hex-encoded)
        let pk_hex = "3082010a0282010100ab7f161c0042496ccd6c6d4dadb919973435357776003acf54b7af1e440afb80b64a8755f8002cfeba6b184540a2d66086d74648346d75b8d71812b205387c0f6583bc4d7dc7ec114f3b176b7957c422e7d03fc6267fa2a6f89b9bee9e60a1d7c2d833e5a5f4bb0b1434f4e795a41100f8aa214900df8b65089f98135b1c67b701675abdbc7d5721aac9d14a7f081fcec80b64e8a0ecc8295353c795328abf70e1b42e7bb8b7f4e8ac8c810cdb66e3d21126eba8da7d0ca34142cb76f91f013da809e9c1b7ae64c54130fbc21d80e9c2cb06c5c8d7cce8946a9ac99b1c2815c3612a29a82d73a1f99374fe30e54951662a6eda29c6fc411335d5dc7426b0f6050203010001";
        let sig_hex = "2925ebf8c6c9d0585c36a44491dd28f8ffd1098d2275a505a0eba7af452e9496472fd5c4a515d1c0db16c7c59ef76863b571cbf498fb8178ffeb75667e6e51b9b9bbf09d55bba54b42acb947aa5a81dc62751727d7cad4616c0c0bf1dd666f8266f24262c5fa9cbbdc424ef5f5e345e633d111e66eb4afc4001bb02e158b2d5d4573c614655f21a688bee0e9dbde6a58324c08f42ae69697e0c51803f9de6b3df242d2915d9b1a8110ad28143ab7855ef92ede48971b484172de3b0b8957f493a74b3372ee2200f2233607735f90d0b180968ab20d74841fd3dba4fb1f225ea5c6c87f99c2a238db72a536e68be202a092cd032337d451477e568f9a48b638cb";
        let data = <[u8; 16]>::from_hex("01020304050607080910111213141516").unwrap();

        let pk_der = Vec::from_hex(pk_hex).unwrap();
        let sig = Vec::from_hex(sig_hex).unwrap();

        let rsa = openssl::rsa::Rsa::public_key_from_der_pkcs1(&pk_der).unwrap();
        let pkey = PKey::from_rsa(rsa).unwrap();

        // The vector's PSS salt is 222 bytes, longer than the SHA-256 digest: the pedantic FIPS
        // provider (`rsa-pss-saltlen-check`) refuses it, so a FIPS build cannot verify it.
        let mut v = Verifier::new(MessageDigest::sha256(), &pkey).unwrap();
        v.set_rsa_padding(Padding::PKCS1_PSS).unwrap();
        v.set_rsa_mgf1_md(MessageDigest::sha256()).unwrap();
        let verified = v.verify_oneshot(&sig, &data).unwrap();
        assert_eq!(
            verified,
            !cosmian_kms_server_database::reexport::cosmian_kms_crypto::crypto::is_fips_build()
        );
    }

    #[test]
    fn verify_cs_ac_m_2_21_step1_kms_path() {
        let pk_hex = "3082010a0282010100ab7f161c0042496ccd6c6d4dadb919973435357776003acf54b7af1e440afb80b64a8755f8002cfeba6b184540a2d66086d74648346d75b8d71812b205387c0f6583bc4d7dc7ec114f3b176b7957c422e7d03fc6267fa2a6f89b9bee9e60a1d7c2d833e5a5f4bb0b1434f4e795a41100f8aa214900df8b65089f98135b1c67b701675abdbc7d5721aac9d14a7f081fcec80b64e8a0ecc8295353c795328abf70e1b42e7bb8b7f4e8ac8c810cdb66e3d21126eba8da7d0ca34142cb76f91f013da809e9c1b7ae64c54130fbc21d80e9c2cb06c5c8d7cce8946a9ac99b1c2815c3612a29a82d73a1f99374fe30e54951662a6eda29c6fc411335d5dc7426b0f6050203010001";
        let sig_hex = "2925ebf8c6c9d0585c36a44491dd28f8ffd1098d2275a505a0eba7af452e9496472fd5c4a515d1c0db16c7c59ef76863b571cbf498fb8178ffeb75667e6e51b9b9bbf09d55bba54b42acb947aa5a81dc62751727d7cad4616c0c0bf1dd666f8266f24262c5fa9cbbdc424ef5f5e345e633d111e66eb4afc4001bb02e158b2d5d4573c614655f21a688bee0e9dbde6a58324c08f42ae69697e0c51803f9de6b3df242d2915d9b1a8110ad28143ab7855ef92ede48971b484172de3b0b8957f493a74b3372ee2200f2233607735f90d0b180968ab20d74841fd3dba4fb1f225ea5c6c87f99c2a238db72a536e68be202a092cd032337d451477e568f9a48b638cb";
        let data = <[u8; 16]>::from_hex("01020304050607080910111213141516").unwrap();

        let pk_der = Vec::from_hex(pk_hex).unwrap();
        let sig = Vec::from_hex(sig_hex).unwrap();

        let rsa = openssl::rsa::Rsa::public_key_from_der_pkcs1(&pk_der).unwrap();
        let pkey = PKey::from_rsa(rsa).unwrap();

        // imports moved to module top to satisfy clippy::items-after-statements
        let cp = CryptographicParameters {
            cryptographic_algorithm: Some(cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::kmip_types::CryptographicAlgorithm::RSA),
            padding_method: Some(cosmian_kms_server_database::reexport::cosmian_kmip::kmip_0::kmip_types::PaddingMethod::PSS),
            hashing_algorithm: Some(cosmian_kms_server_database::reexport::cosmian_kmip::kmip_0::kmip_types::HashingAlgorithm::SHA256),
            // other fields default
            ..Default::default()
        };

        let v = super::verify_signature(&pkey, &data, &sig, &cp, false).unwrap();
        // The vector's 222-byte salt exceeds the digest length: a FIPS build refuses it.
        if cosmian_kms_server_database::reexport::cosmian_kms_crypto::crypto::is_fips_build() {
            assert!(matches!(v, ValidityIndicator::Invalid));
        } else {
            assert!(matches!(v, ValidityIndicator::Valid));
        }
    }

    /// Build a `SignatureVerify` carrying only the two mutually exclusive payload
    /// fields; every other field is irrelevant to input resolution.
    fn request_with(data: Option<&[u8]>, digested_data: Option<&[u8]>) -> SignatureVerify {
        SignatureVerify {
            data: data.map(<[u8]>::to_vec),
            digested_data: digested_data.map(<[u8]>::to_vec),
            ..Default::default()
        }
    }

    #[test]
    fn test_resolve_oracle_verify_input_plain_data_is_not_a_digest() {
        let request = request_with(Some(b"message"), None);
        let resolved = resolve_oracle_verify_input(&request).unwrap();
        assert_eq!(resolved, (b"message".as_slice(), false));
    }

    #[test]
    fn test_resolve_oracle_verify_input_digested_data_is_a_digest() {
        let request = request_with(None, Some(b"digest"));
        let resolved = resolve_oracle_verify_input(&request).unwrap();
        assert_eq!(resolved, (b"digest".as_slice(), true));
    }

    #[test]
    fn test_resolve_oracle_verify_input_rejects_both_fields() {
        // Setting both must be refused outright: resolving the payload from `data`
        // while taking the "already digested" flag from `digested_data` would have
        // the oracle verify raw attacker-chosen bytes as if they were a digest.
        let request = request_with(Some(b"message"), Some(b"digest"));
        let message = resolve_oracle_verify_input(&request)
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default();
        assert!(
            message.contains("must not set both"),
            "a request setting both data and digested_data must be rejected, got: {message:?}"
        );
    }

    #[test]
    fn test_resolve_oracle_verify_input_rejects_neither_field() {
        let request = request_with(None, None);
        let rejected = resolve_oracle_verify_input(&request).is_err();
        assert!(rejected, "a request setting neither field must be rejected");
    }
}
