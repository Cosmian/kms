#[cfg(feature = "non-fips")]
use cosmian_kms_server_database::reexport::cosmian_kms_crypto::crypto::ffc::dsa_sign;
use cosmian_kms_server_database::reexport::{
    cosmian_kmip::{
        kmip_0::kmip_types::{CryptographicUsageMask, ErrorReason},
        kmip_2_1::{
            KmipOperation,
            kmip_objects::Object,
            kmip_operations::{Sign, SignResponse},
            kmip_types::{
                CryptographicAlgorithm, CryptographicParameters, KeyFormatType, RecommendedCurve,
                UniqueIdentifier,
            },
        },
    },
    cosmian_kms_crypto::{
        CryptoError,
        crypto::{
            elliptic_curves::sign::{ecdsa_sign, eddsa_sign},
            rsa::sign::sign_rsa_with_pkey,
            signature_scheme::{KeyFamily, SignInput, resolve_signature_scheme},
        },
        openssl::kmip_private_key_to_openssl,
    },
    cosmian_kms_interfaces::{InterfaceError, ObjectWithMetadata},
};
use cosmian_logger::{debug, trace};
use openssl::pkey::{Id, PKey, Private};

use super::pgp_ops;
use crate::{
    core::{
        KMS,
        operations::{
            CryptoOpSpec,
            key_ops::multi_part::{
                BoundedBuffer, Part, StreamOwner, append_bounded, reject_multi_part_for_oracle,
            },
        },
    },
    error::KmsError,
    kms_bail,
    middlewares::UserId,
    result::KResult,
};

/// Marker type for the Sign operation's key selection requirements.
pub(crate) struct SignOp;

impl CryptoOpSpec for SignOp {
    type Request = Sign;
    type Response = SignResponse;

    const KMIP_OP: KmipOperation = KmipOperation::Sign;
    const OP_NAME: &'static str = "Sign";

    fn unique_identifier(request: &Self::Request) -> Option<&UniqueIdentifier> {
        request.unique_identifier.as_ref()
    }

    fn usage_data_len(request: &Self::Request) -> usize {
        request
            .data
            .as_ref()
            .map_or(0, |d| d.len())
            .max(request.digested_data.as_ref().map_or(0, Vec::len))
    }

    fn is_key_eligible(owm: &ObjectWithMetadata, _vendor_id: &str) -> bool {
        if let Object::PrivateKey { .. } = owm.object() {
            return owm.has_usage_mask(CryptographicUsageMask::Sign, false);
        }
        if let Object::PGPKey { .. } = owm.object() {
            return owm.has_usage_mask(CryptographicUsageMask::Sign, false);
        }
        false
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
        match owm.object() {
            Object::PrivateKey { .. } => sign_with_private_key(kms, owm, request, part, user),
            Object::PGPKey { .. } => {
                reject_multi_part(part, "PGP keys")?;
                pgp_ops::pgp_sign(owm, request, &kms.rng)
            }
            other => Err(KmsError::NotSupported(format!(
                "signing with keys of type: {} is not supported",
                other.object_type()
            ))),
        }
    }

    async fn execute_oracle(
        kms: &KMS,
        request: &Self::Request,
        uid: &str,
        prefix: &str,
    ) -> KResult<Self::Response> {
        sign_with_oracle(
            kms,
            request,
            request.cryptographic_parameters.as_ref(),
            uid,
            prefix,
        )
        .await
    }

    /// Request parameters override, stored attributes fill the missing ones (as locally).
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
        reject_contradictory_oracle_scheme(
            owm,
            &params,
            request.digested_data.as_ref().map(Vec::len),
        )?;
        let response = sign_with_oracle(kms, request, Some(&params), owm.id(), prefix).await;
        // the HSM counted the signature (HSS/LMS one-time keys): the cached Count is stale
        if response.is_ok() && owm.attributes().usage_limits.is_some() {
            kms.database.object_cache().invalidate(owm.id()).await;
        }
        response
    }
}

/// The signature scheme family of a key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum SigningKeyKind {
    Rsa,
    Ec,
    Ed25519,
    Ed448,
    /// ML-DSA or SLH-DSA, with its parameter set.
    Pqc(CryptographicAlgorithm),
}

impl SigningKeyKind {
    /// From the key material: the PQC algorithm recorded for the key, else the OpenSSL key type.
    pub(super) fn of_key(owm: &ObjectWithMetadata, id: Id) -> Option<Self> {
        if let Some(algorithm) = owm
            .resolve_key_algorithm()
            .filter(CryptographicAlgorithm::is_pqc_signature)
        {
            return Some(Self::Pqc(algorithm));
        }
        match id {
            Id::RSA => Some(Self::Rsa),
            Id::EC => Some(Self::Ec),
            Id::ED25519 => Some(Self::Ed25519),
            Id::ED448 => Some(Self::Ed448),
            _ => None,
        }
    }

    /// From the stored metadata, for keys held by a crypto oracle. A generic `EC` algorithm is
    /// resolved by the recommended curve; `None` when the kind cannot be told.
    pub(super) fn of_metadata(owm: &ObjectWithMetadata) -> Option<Self> {
        let curve = || {
            owm.object()
                .attributes()
                .unwrap_or_else(|_| owm.attributes())
                .cryptographic_domain_parameters
                .as_ref()
                .and_then(|p| p.recommended_curve)
        };
        match owm.resolve_key_algorithm()? {
            CryptographicAlgorithm::RSA => Some(Self::Rsa),
            CryptographicAlgorithm::ECDSA | CryptographicAlgorithm::ECDH => Some(Self::Ec),
            CryptographicAlgorithm::EC => match curve()? {
                RecommendedCurve::CURVEED25519 => Some(Self::Ed25519),
                RecommendedCurve::CURVEED448 => Some(Self::Ed448),
                _ => Some(Self::Ec),
            },
            CryptographicAlgorithm::Ed25519 => Some(Self::Ed25519),
            CryptographicAlgorithm::Ed448 => Some(Self::Ed448),
            a if a.is_pqc_signature() => Some(Self::Pqc(a)),
            // stateful: HSS keys sign only in the HSM (issue #1890)
            CryptographicAlgorithm::HSS_LMS => Some(Self::Pqc(CryptographicAlgorithm::HSS_LMS)),
            _ => None,
        }
    }
}

impl std::fmt::Display for SigningKeyKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Rsa => f.write_str("RSA"),
            Self::Ec => f.write_str("EC"),
            Self::Ed25519 => f.write_str("Ed25519"),
            Self::Ed448 => f.write_str("Ed448"),
            Self::Pqc(algorithm) => write!(f, "{algorithm}"),
        }
    }
}

/// Refuse a request whose `Cryptographic Algorithm` or `Digital Signature Algorithm`
/// contradicts the signing key, with the Sign / Signature Verify Result Reason
/// `Bad_Cryptographic_Parameters`.
///
/// Only the request's own parameters are checked: the stored ones describe the key. Pure
/// schemes (`EdDSA`, ML-DSA, SLH-DSA) take no Digital Signature Algorithm (KMIP has no value
/// naming them); a Hashing Algorithm or Padding Method is ignored by them and tolerated.
pub(super) fn reject_parameters_contradicting_key(
    kind: Option<SigningKeyKind>,
    requested: Option<&CryptographicParameters>,
) -> KResult<()> {
    let (Some(kind), Some(requested)) = (kind, requested) else {
        return Ok(());
    };
    let pure = matches!(
        kind,
        SigningKeyKind::Ed25519 | SigningKeyKind::Ed448 | SigningKeyKind::Pqc(_)
    );
    if let (true, Some(dsa)) = (pure, requested.digital_signature_algorithm) {
        return Err(KmsError::Kmip21Error(
            ErrorReason::Bad_Cryptographic_Parameters,
            format!("a {kind} key cannot be used with the {dsa} Digital Signature Algorithm"),
        ));
    }
    let Some(algorithm) = requested.cryptographic_algorithm else {
        return Ok(());
    };
    // EC keys converted from OpenSSL carry `ECDH`; KMIP raw Create makes Ed keys as `EC`.
    let accepted = match kind {
        SigningKeyKind::Rsa => algorithm == CryptographicAlgorithm::RSA,
        SigningKeyKind::Ec => matches!(
            algorithm,
            CryptographicAlgorithm::EC
                | CryptographicAlgorithm::ECDSA
                | CryptographicAlgorithm::ECDH
        ),
        SigningKeyKind::Ed25519 => matches!(
            algorithm,
            CryptographicAlgorithm::Ed25519 | CryptographicAlgorithm::EC
        ),
        SigningKeyKind::Ed448 => matches!(
            algorithm,
            CryptographicAlgorithm::Ed448 | CryptographicAlgorithm::EC
        ),
        SigningKeyKind::Pqc(own) => algorithm == own,
    };
    if accepted {
        Ok(())
    } else {
        Err(KmsError::Kmip21Error(
            ErrorReason::Bad_Cryptographic_Parameters,
            format!("a {kind} key cannot be used with the {algorithm} algorithm"),
        ))
    }
}

/// Refuse on the crypto oracle path the contradictory signature parameters the software path
/// refuses, with the same `Bad_Cryptographic_Parameters` reason. Unsupported algorithms are
/// left to the oracle, which reports them itself.
pub(super) fn reject_contradictory_oracle_scheme(
    owm: &ObjectWithMetadata,
    params: &CryptographicParameters,
    digest_len: Option<usize>,
) -> KResult<()> {
    let family = match owm.resolve_key_algorithm() {
        Some(CryptographicAlgorithm::RSA) => KeyFamily::Rsa,
        // EC private keys converted from OpenSSL carry `ECDH`.
        Some(
            CryptographicAlgorithm::EC
            | CryptographicAlgorithm::ECDSA
            | CryptographicAlgorithm::ECDH,
        ) => KeyFamily::Ec,
        _ => return Ok(()),
    };
    // With no scheme parameter at all the oracle keeps its own per-key defaults.
    if params.digital_signature_algorithm.is_none()
        && params.padding_method.is_none()
        && params.hashing_algorithm.is_none()
    {
        return Ok(());
    }
    let input = digest_len.map_or(SignInput::Raw, |len| SignInput::Digested { len });
    match resolve_signature_scheme(params, family, input) {
        Err(e @ CryptoError::BadCryptographicParameters(_)) => Err(e.into()),
        _ => Ok(()),
    }
}

/// Sign `request`'s data on the crypto oracle owning `prefix`, with `params`.
async fn sign_with_oracle(
    kms: &KMS,
    request: &Sign,
    params: Option<&CryptographicParameters>,
    uid: &str,
    prefix: &str,
) -> KResult<SignResponse> {
    reject_multi_part_for_oracle(
        SignOp::OP_NAME,
        Part::classify(
            request.init_indicator,
            request.final_indicator,
            request.correlation_value.as_deref(),
        )?,
    )?;
    let lock = kms.crypto_oracles.read().await;
    let crypto_oracle = lock.get(prefix).ok_or_else(|| {
        KmsError::InvalidRequest(format!("Sign: unknown crypto oracle prefix: {prefix}"))
    })?;
    let (data, input_is_digest): (&[u8], bool) = match (&request.data, &request.digested_data) {
        (Some(data), None) => (data.as_slice(), false),
        (None, Some(digested_data)) => (digested_data.as_slice(), true),
        (Some(_), Some(_)) => {
            return Err(KmsError::InvalidRequest(
                "Sign request must not set both 'data' and 'digested_data' simultaneously"
                    .to_owned(),
            ));
        }
        (None, None) => {
            return Err(KmsError::InvalidRequest(
                "Sign: no data or digested data provided for oracle signing".to_owned(),
            ));
        }
    };
    let signature = crypto_oracle
        .sign(uid, data, params, input_is_digest)
        .await
        .map_err(|e| {
            let reason = match e {
                InterfaceError::InvalidRequest(_) => ErrorReason::Invalid_Field,
                // like exhausted Usage Limits: the key may no longer sign
                InterfaceError::KeyExhausted(_) => ErrorReason::Permission_Denied,
                _ => ErrorReason::Cryptographic_Failure,
            };
            KmsError::Kmip21Error(reason, format!("Sign: crypto oracle error: {e}"))
        })?;
    debug!("user signed data via crypto oracle using: {uid}");
    Ok(SignResponse {
        unique_identifier: UniqueIdentifier::TextString(uid.to_owned()),
        signature_data: Some(signature),
        correlation_value: None,
    })
}

pub(crate) async fn sign(kms: &KMS, request: Sign, user: &UserId) -> KResult<SignResponse> {
    trace!("Sign request");

    // KMIP 2.1 §6.30: data and digested_data are mutually exclusive
    if request.data.is_some() && request.digested_data.is_some() {
        kms_bail!(KmsError::InvalidRequest(
            "Sign request must not set both 'data' and 'digested_data' simultaneously".to_owned()
        ));
    }

    Box::pin(kms.perform_crypto_operation::<SignOp>(request, user)).await
}

/// Multi-part support is optional (KMIP 2.1 §6.1); reject it where the server lacks it.
fn reject_multi_part(part: Part<'_>, what: &str) -> KResult<()> {
    if part.is_multi_part() {
        return Err(KmsError::Kmip21Error(
            ErrorReason::Feature_Not_Supported,
            format!("Sign: streaming is not supported for {what} (multi-part signing)"),
        ));
    }
    Ok(())
}

/// State of a multi-part Sign: the message buffered so far (the signature schemes in use need
/// the whole message, e.g. `EdDSA` and ML-DSA) and the parameters fixed by the initial part.
struct SignState {
    data: BoundedBuffer,
    cryptographic_parameters: Option<CryptographicParameters>,
}

fn sign_with_private_key(
    kms: &KMS,
    owm: &ObjectWithMetadata,
    request: &Sign,
    part: Part<'_>,
    user: &UserId,
) -> KResult<SignResponse> {
    // Make sure that the key used to sign can be used to sign.
    if !owm
        .object()
        .attributes()
        .unwrap_or_else(|_| owm.attributes())
        .is_usage_authorized_for(CryptographicUsageMask::Sign)?
    {
        return Err(KmsError::Kmip21Error(
            ErrorReason::Incompatible_Cryptographic_Usage_Mask,
            "CryptographicUsageMask not authorized for Sign".to_owned(),
        ));
    }

    let key_block = owm.object().key_block()?;
    match &key_block.key_format_type {
        KeyFormatType::TransparentECPrivateKey
        | KeyFormatType::TransparentRSAPrivateKey
        | KeyFormatType::PKCS1
        | KeyFormatType::PKCS8 => {}
        // The DSA private keys of the legacy `Create` path
        #[cfg(feature = "non-fips")]
        KeyFormatType::TransparentDSAPrivateKey => {}
        other => {
            return Err(KmsError::NotSupported(format!(
                "signing with private keys of format: {other}"
            )));
        }
    }

    if part == Part::Single {
        if request.data.is_none() && request.digested_data.is_none() {
            return Err(KmsError::Kmip21Error(
                ErrorReason::Invalid_Field,
                "Sign: Data or Digested Data is required for a single-part operation".to_owned(),
            ));
        }
        let signature = sign_message(owm, request)?;
        return Ok(SignResponse {
            unique_identifier: UniqueIdentifier::TextString(owm.id().to_owned()),
            signature_data: Some(signature),
            correlation_value: None,
        });
    }

    if request.digested_data.is_some() {
        return Err(KmsError::Kmip21Error(
            ErrorReason::Invalid_Field,
            "Sign: multi-part signing takes Data, not Digested Data".to_owned(),
        ));
    }
    let owner = StreamOwner {
        op: SignOp::OP_NAME,
        user,
        key_uid: owm.id(),
    };
    let (signature_data, correlation_value) = kms.multi_part.run(
        &kms.rng,
        part,
        owner,
        || {
            Ok(SignState {
                data: kms.multi_part.buffer(user),
                cryptographic_parameters: request.cryptographic_parameters.clone(),
            })
        },
        |state, last| {
            append_bounded(
                &mut state.data,
                request.data.as_deref().map_or(&[][..], Vec::as_slice),
                SignOp::OP_NAME,
            )?;
            if !last {
                return Ok(None);
            }
            let whole = Sign {
                unique_identifier: request.unique_identifier.clone(),
                cryptographic_parameters: state.cryptographic_parameters.take(),
                data: Some(state.data.take().into()),
                ..Sign::default()
            };
            sign_message(owm, &whole).map(Some)
        },
    )?;
    Ok(SignResponse {
        unique_identifier: UniqueIdentifier::TextString(owm.id().to_owned()),
        signature_data,
        correlation_value,
    })
}

/// Sign a complete message (or digest) with the private key of `owm`.
fn sign_message(owm: &ObjectWithMetadata, request: &Sign) -> KResult<Vec<u8>> {
    let private_key = kmip_private_key_to_openssl(owm.object())?;
    trace!("OpenSSL Private Key instantiated before signing");
    reject_parameters_contradicting_key(
        SigningKeyKind::of_key(owm, private_key.id()),
        request.cryptographic_parameters.as_ref(),
    )?;

    // ML-DSA / SLH-DSA: handle PQC signing before the classic dispatch
    {
        if owm
            .resolve_key_algorithm()
            .is_some_and(|a| a.is_pqc_signature())
        {
            use cosmian_kms_server_database::reexport::cosmian_kms_crypto::crypto::pqc::ml_dsa::ml_dsa_sign;
            let data: &[u8] = if let Some(d) = request.data.as_ref() {
                d.as_slice()
            } else if let Some(d) = request.digested_data.as_ref() {
                d.as_slice()
            } else {
                return Err(KmsError::InvalidRequest(
                    "Sign ML-DSA: data must be provided".to_owned(),
                ));
            };
            return Ok(ml_dsa_sign(&private_key, data)?);
        }
    }

    // Resolve effective cryptographic parameters: request overrides, stored attributes fill missing
    let effective = Sign {
        cryptographic_parameters: Some(CryptographicParameters::merged_with_object(
            request.cryptographic_parameters.clone(),
            owm.object(),
        )),
        data: request.data.clone(),
        digested_data: request.digested_data.clone(),
        ..Default::default()
    };
    sign_with_pkey(&effective, &private_key)
}

fn sign_with_pkey(request: &Sign, private_key: &PKey<Private>) -> KResult<Vec<u8>> {
    let signature = match private_key.id() {
        Id::RSA => sign_rsa_with_pkey(request, private_key)?,
        Id::EC => ecdsa_sign(request, private_key)?,
        Id::ED25519 | Id::ED448 => eddsa_sign(request, private_key)?,
        #[cfg(feature = "non-fips")]
        Id::DSA => dsa_sign(request, private_key)?,
        other => {
            return Err(KmsError::Kmip21Error(
                ErrorReason::Unsupported_Cryptographic_Parameters,
                format!("Sign: private key type not supported: {other:?}"),
            ));
        }
    };
    Ok(signature)
}

#[cfg(test)]
mod tests {
    use cosmian_kms_server_database::reexport::{
        cosmian_kmip::{
            kmip_0::kmip_types::{HashingAlgorithm, PaddingMethod, State},
            kmip_2_1::{
                kmip_attributes::Attributes,
                kmip_types::{CryptographicDomainParameters, DigitalSignatureAlgorithm},
            },
        },
        cosmian_kms_crypto::openssl::openssl_private_key_to_kmip,
    };
    use openssl::{
        ec::{EcGroup, EcKey},
        nid::Nid,
        rsa::Rsa,
    };

    use super::*;

    fn owm(algorithm: CryptographicAlgorithm) -> ObjectWithMetadata {
        let key = if algorithm == CryptographicAlgorithm::RSA {
            PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap()
        } else {
            let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
            PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap()
        };
        ObjectWithMetadata::new(
            "hsm::0::key".to_owned(),
            openssl_private_key_to_kmip(&key, KeyFormatType::PKCS8, None).unwrap(),
            "owner",
            State::Active,
            Attributes::default(),
            String::new(),
        )
    }

    fn is_bad(result: &KResult<()>) -> bool {
        matches!(
            result,
            Err(KmsError::Kmip21Error(
                ErrorReason::Bad_Cryptographic_Parameters,
                _
            ))
        )
    }

    /// The oracle path refuses the contradictions the software path refuses, and leaves
    /// consistent, empty or merely unsupported parameters to the oracle.
    #[test]
    fn oracle_scheme_contradictions_are_bad_cryptographic_parameters() {
        let rsa = owm(CryptographicAlgorithm::RSA);
        let pss_with_pkcs1 = CryptographicParameters {
            padding_method: Some(PaddingMethod::PSS),
            digital_signature_algorithm: Some(DigitalSignatureAlgorithm::SHA256WithRSAEncryption),
            ..Default::default()
        };
        assert!(is_bad(&reject_contradictory_oracle_scheme(
            &rsa,
            &pss_with_pkcs1,
            None
        )));
        let sha384 = CryptographicParameters {
            hashing_algorithm: Some(HashingAlgorithm::SHA384),
            ..Default::default()
        };
        assert!(is_bad(&reject_contradictory_oracle_scheme(
            &owm(CryptographicAlgorithm::EC),
            &sha384,
            Some(32)
        )));
        reject_contradictory_oracle_scheme(&rsa, &sha384, Some(48)).unwrap();
        reject_contradictory_oracle_scheme(&rsa, &CryptographicParameters::default(), Some(33))
            .unwrap();
        // An RSA key asked for ECDSA is the oracle's error (Invalid_Field), not ours.
        let ecdsa = CryptographicParameters {
            digital_signature_algorithm: Some(DigitalSignatureAlgorithm::ECDSAWithSHA256),
            ..Default::default()
        };
        reject_contradictory_oracle_scheme(&rsa, &ecdsa, None).unwrap();
    }

    /// #1887: each key kind accepts only its own request `Cryptographic Algorithm` (and the
    /// EC aliases), and pure schemes refuse any Digital Signature Algorithm.
    #[test]
    fn parameters_contradicting_the_key_are_bad_cryptographic_parameters() {
        use CryptographicAlgorithm as A;
        use SigningKeyKind as K;

        let algorithm = |a| CryptographicParameters {
            cryptographic_algorithm: Some(a),
            ..Default::default()
        };
        let check = |kind, params: &CryptographicParameters| {
            reject_parameters_contradicting_key(Some(kind), Some(params))
        };
        let table: [(
            SigningKeyKind,
            &[CryptographicAlgorithm],
            &[CryptographicAlgorithm],
        ); 6] = [
            (K::Rsa, &[A::RSA], &[A::EC, A::ECDSA, A::Ed25519, A::AES]),
            (
                K::Ec,
                &[A::EC, A::ECDSA, A::ECDH],
                &[A::RSA, A::Ed25519, A::Ed448],
            ),
            (
                K::Ed25519,
                &[A::Ed25519, A::EC],
                &[A::Ed448, A::ECDSA, A::ECDH, A::AES],
            ),
            (K::Ed448, &[A::Ed448, A::EC], &[A::Ed25519, A::ECDSA]),
            (
                K::Pqc(A::MLDSA_44),
                &[A::MLDSA_44],
                &[A::MLDSA_87, A::SLHDSA_SHA2_128s, A::EC],
            ),
            (
                K::Pqc(A::SLHDSA_SHA2_128s),
                &[A::SLHDSA_SHA2_128s],
                &[A::SLHDSA_SHA2_128f],
            ),
        ];
        for (kind, accepted, refused) in table {
            for a in accepted {
                check(kind, &algorithm(*a)).unwrap();
            }
            for a in refused {
                assert!(is_bad(&check(kind, &algorithm(*a))), "{kind} / {a}");
            }
            check(kind, &CryptographicParameters::default()).unwrap();
            reject_parameters_contradicting_key(Some(kind), None).unwrap();
        }

        let dsa = CryptographicParameters {
            digital_signature_algorithm: Some(DigitalSignatureAlgorithm::ECDSAWithSHA256),
            ..Default::default()
        };
        let hash = CryptographicParameters {
            hashing_algorithm: Some(HashingAlgorithm::SHA256),
            padding_method: Some(PaddingMethod::PSS),
            ..Default::default()
        };
        for kind in [K::Ed25519, K::Ed448, K::Pqc(A::MLDSA_65)] {
            assert!(is_bad(&check(kind, &dsa)), "{kind}");
            check(kind, &hash).unwrap();
        }
        // RSA / EC scheme parameters are resolve_signature_scheme's job.
        check(K::Rsa, &dsa).unwrap();
        // An unknown kind (DSA, HSM key with no metadata) is not checked.
        reject_parameters_contradicting_key(None, Some(&algorithm(A::AES))).unwrap();
    }

    /// The metadata kind of an `EC` key comes from its recommended curve.
    #[test]
    fn metadata_kind_resolves_generic_ec_by_curve() {
        let ec_metadata = |curve: Option<RecommendedCurve>| {
            let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
            let key = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
            let mut object = openssl_private_key_to_kmip(&key, KeyFormatType::PKCS8, None).unwrap();
            object.key_block_mut().unwrap().cryptographic_algorithm =
                Some(CryptographicAlgorithm::EC);
            let attributes = object.attributes_mut().unwrap();
            attributes.cryptographic_algorithm = Some(CryptographicAlgorithm::EC);
            attributes.cryptographic_domain_parameters =
                curve.map(|c| CryptographicDomainParameters {
                    recommended_curve: Some(c),
                    ..Default::default()
                });
            ObjectWithMetadata::new(
                "hsm::0::key".to_owned(),
                object,
                "owner",
                State::Active,
                Attributes::default(),
                String::new(),
            )
        };
        assert_eq!(
            SigningKeyKind::of_metadata(&ec_metadata(Some(RecommendedCurve::CURVEED25519))),
            Some(SigningKeyKind::Ed25519)
        );
        assert_eq!(
            SigningKeyKind::of_metadata(&ec_metadata(Some(RecommendedCurve::CURVEED448))),
            Some(SigningKeyKind::Ed448)
        );
        assert_eq!(
            SigningKeyKind::of_metadata(&ec_metadata(Some(RecommendedCurve::P384))),
            Some(SigningKeyKind::Ec)
        );
        assert_eq!(SigningKeyKind::of_metadata(&ec_metadata(None)), None);
        assert_eq!(
            SigningKeyKind::of_metadata(&owm(CryptographicAlgorithm::RSA)),
            Some(SigningKeyKind::Rsa)
        );
    }
}
