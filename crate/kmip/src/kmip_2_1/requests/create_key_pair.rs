#[cfg(not(feature = "non-fips"))]
use crate::kmip_2_1::extra::fips::{FIPS_PRIVATE_RSA_MASK, FIPS_PUBLIC_RSA_MASK};
use crate::{
    KmipError,
    kmip_0::kmip_types::CryptographicUsageMask,
    kmip_2_1::{
        extra::{
            fips::{
                FIPS_PRIVATE_ECC_MASK_ECDH, FIPS_PRIVATE_ECC_MASK_SIGN,
                FIPS_PRIVATE_ECC_MASK_SIGN_ECDH, FIPS_PUBLIC_ECC_MASK_ECDH,
                FIPS_PUBLIC_ECC_MASK_SIGN, FIPS_PUBLIC_ECC_MASK_SIGN_ECDH,
            },
            hss::{HssParameters, VENDOR_ATTR_HSS_PARAMETERS},
        },
        kmip_attributes::Attributes,
        kmip_objects::ObjectType,
        kmip_operations::CreateKeyPair,
        kmip_types::{
            CryptographicAlgorithm, CryptographicDomainParameters, KeyFormatType, RecommendedCurve,
            UniqueIdentifier, VendorAttributeValue,
        },
    },
    kmip_2_1_bail, time_normalize,
};

/// Build a `CreateKeyPairRequest` for a RSA key pair.
pub fn create_rsa_key_pair_request<T: IntoIterator<Item = impl AsRef<str>>>(
    vendor_id: &str,
    private_key_id: Option<UniqueIdentifier>,
    tags: T,
    cryptographic_length: usize,
    sensitive: bool,
    wrapping_key_id: Option<&String>,
) -> Result<CreateKeyPair, KmipError> {
    #[cfg(not(feature = "non-fips"))]
    let private_key_mask = FIPS_PRIVATE_RSA_MASK;
    #[cfg(not(feature = "non-fips"))]
    let public_key_mask = FIPS_PUBLIC_RSA_MASK;

    #[cfg(feature = "non-fips")]
    let private_key_mask = CryptographicUsageMask::Unrestricted;
    #[cfg(feature = "non-fips")]
    let public_key_mask = CryptographicUsageMask::Unrestricted;

    let algorithm = CryptographicAlgorithm::RSA;
    let cryptographic_length = Some(i32::try_from(cryptographic_length)?);
    let mut common_attributes = Attributes {
        cryptographic_algorithm: Some(algorithm),
        cryptographic_length,
        cryptographic_domain_parameters: None,
        cryptographic_parameters: None,
        cryptographic_usage_mask: Some(private_key_mask | public_key_mask),
        key_format_type: Some(KeyFormatType::TransparentRSAPrivateKey),
        object_type: Some(ObjectType::PrivateKey),
        activation_date: Some(time_normalize()?),
        ..Attributes::default()
    };
    if let Some(wrap_key_id) = wrapping_key_id {
        common_attributes.set_wrapping_key_id(vendor_id, wrap_key_id);
    }

    // Add the tags.
    common_attributes.set_tags(vendor_id, tags)?;

    // Differentiating private key and public key attributes to differentiate
    // public key and private key usage masks on key creation.
    let private_key_attributes = Attributes {
        cryptographic_algorithm: Some(algorithm),
        cryptographic_length,
        cryptographic_domain_parameters: None,
        cryptographic_parameters: None,
        cryptographic_usage_mask: Some(private_key_mask),
        key_format_type: Some(KeyFormatType::TransparentRSAPrivateKey),
        object_type: Some(ObjectType::PrivateKey),
        unique_identifier: private_key_id,
        sensitive: sensitive.then_some(true),
        activation_date: Some(time_normalize()?),
        ..Attributes::default()
    };

    let public_key_attributes = Attributes {
        cryptographic_algorithm: Some(algorithm),
        cryptographic_length,
        cryptographic_domain_parameters: None,
        cryptographic_parameters: None,
        cryptographic_usage_mask: Some(public_key_mask),
        key_format_type: Some(KeyFormatType::TransparentRSAPrivateKey),
        object_type: Some(ObjectType::PrivateKey),
        activation_date: Some(time_normalize()?),
        ..Attributes::default()
    };

    Ok(CreateKeyPair {
        common_attributes: Some(common_attributes),
        private_key_attributes: Some(private_key_attributes),
        public_key_attributes: Some(public_key_attributes),
        ..CreateKeyPair::default()
    })
}

/// Whether EC key usage masks are unrestricted (non-FIPS builds).
#[cfg(feature = "non-fips")]
const UNRESTRICTED_EC_MASKS: bool = true;
/// Whether EC key usage masks are unrestricted (non-FIPS builds).
#[cfg(not(feature = "non-fips"))]
const UNRESTRICTED_EC_MASKS: bool = false;

/// Intended use of an elliptic-curve key pair: selects its Cryptographic Algorithm and,
/// in FIPS builds, its usage masks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EcKeyUsage {
    /// Signing only: `ECDSA` (NIST/SECG curves), `Ed25519`/`Ed448` (Edwards curves).
    Sign,
    /// Key agreement only: `ECDH`.
    KeyAgreement,
    /// Both, where the curve supports both (`EC`); otherwise the curve's only use.
    SignAndKeyAgreement,
}

/// Builds the correct usage mask depending on the curve and its intended usage. In FIPS mode,
/// curves are restricted to certain usage; in non-FIPS mode, curves are not restricted to any
/// usage.
///
/// For more information see documents
/// - NIST.SP.800-186 - Section 3.1.2 table 2.
/// - NIST.FIPS.186-5
fn build_mask_from_curve(
    curve: RecommendedCurve,
    usage: EcKeyUsage,
    is_private_mask: bool,
) -> Result<CryptographicUsageMask, KmipError> {
    if UNRESTRICTED_EC_MASKS {
        return Ok(CryptographicUsageMask::Unrestricted);
    }
    let mask = match (is_private_mask, curve) {
        (
            true,
            RecommendedCurve::P224
            | RecommendedCurve::P256
            | RecommendedCurve::P384
            | RecommendedCurve::P521
            | RecommendedCurve::SECP256K1
            | RecommendedCurve::SECP224K1,
        ) => match usage {
            EcKeyUsage::Sign => FIPS_PRIVATE_ECC_MASK_SIGN,
            EcKeyUsage::KeyAgreement => FIPS_PRIVATE_ECC_MASK_ECDH,
            EcKeyUsage::SignAndKeyAgreement => FIPS_PRIVATE_ECC_MASK_SIGN_ECDH,
        },
        (
            false,
            RecommendedCurve::P224
            | RecommendedCurve::P256
            | RecommendedCurve::P384
            | RecommendedCurve::P521
            | RecommendedCurve::SECP256K1
            | RecommendedCurve::SECP224K1,
        ) => match usage {
            EcKeyUsage::Sign => FIPS_PUBLIC_ECC_MASK_SIGN,
            EcKeyUsage::KeyAgreement => FIPS_PUBLIC_ECC_MASK_ECDH,
            EcKeyUsage::SignAndKeyAgreement => FIPS_PUBLIC_ECC_MASK_SIGN_ECDH,
        },
        (true, RecommendedCurve::CURVEED25519 | RecommendedCurve::CURVEED448) => {
            FIPS_PRIVATE_ECC_MASK_SIGN
        }
        (false, RecommendedCurve::CURVEED25519 | RecommendedCurve::CURVEED448) => {
            FIPS_PUBLIC_ECC_MASK_SIGN
        }
        (_, other) => kmip_2_1_bail!(
            "Building mask from unsupported curve in FIPS mode: curve {}",
            other
        ),
    };

    Ok(mask)
}

/// Builds the correct algorithm depending on the curve and its intended usage: `ECDSA` to
/// sign, `ECDH` for key agreement, `EC` for both (Edwards curves only sign, Montgomery curves
/// only agree on a key).
///
/// For more information see documents
/// - NIST.SP.800-186 - Section 3.1.2 table 2.
/// - NIST.FIPS.186-5
fn build_algorithm(
    curve: RecommendedCurve,
    usage: EcKeyUsage,
) -> Result<CryptographicAlgorithm, KmipError> {
    match (curve, usage) {
        (
            RecommendedCurve::CURVEED25519 | RecommendedCurve::CURVEED448,
            EcKeyUsage::KeyAgreement,
        ) => {
            kmip_2_1_bail!("curve {curve} keys can only sign: no key agreement")
        }
        (RecommendedCurve::CURVEED25519, _) => Ok(CryptographicAlgorithm::Ed25519),
        (RecommendedCurve::CURVEED448, _) => Ok(CryptographicAlgorithm::Ed448),
        (RecommendedCurve::CURVE25519 | RecommendedCurve::CURVE448, EcKeyUsage::Sign) => {
            kmip_2_1_bail!("curve {curve} keys can only be used for key agreement: no signature")
        }
        (RecommendedCurve::CURVE25519 | RecommendedCurve::CURVE448, _) => {
            Ok(CryptographicAlgorithm::ECDH)
        }
        (_, EcKeyUsage::Sign) => Ok(CryptographicAlgorithm::ECDSA),
        (_, EcKeyUsage::KeyAgreement) => Ok(CryptographicAlgorithm::ECDH),
        (_, EcKeyUsage::SignAndKeyAgreement) => Ok(CryptographicAlgorithm::EC),
    }
}

/// Build a `CreateKeyPairRequest` for an elliptic curve and its intended `usage`
pub fn create_ec_key_pair_request<T: IntoIterator<Item = impl AsRef<str>>>(
    vendor_id: &str,
    private_key_id: Option<UniqueIdentifier>,
    tags: T,
    recommended_curve: RecommendedCurve,
    usage: EcKeyUsage,
    sensitive: bool,
    wrapping_key_id: Option<&String>,
) -> Result<CreateKeyPair, KmipError> {
    let algorithm = build_algorithm(recommended_curve, usage)?;
    let private_key_mask = build_mask_from_curve(recommended_curve, usage, true)?;
    let public_key_mask = build_mask_from_curve(recommended_curve, usage, false)?;

    let mut common_attributes = Attributes {
        cryptographic_algorithm: Some(algorithm),
        cryptographic_domain_parameters: Some(CryptographicDomainParameters {
            recommended_curve: Some(recommended_curve),
            ..CryptographicDomainParameters::default()
        }),
        cryptographic_usage_mask: Some(private_key_mask | public_key_mask),
        // Do not set a key format at common level for EC, as public/private differ
        key_format_type: None,
        object_type: Some(ObjectType::PrivateKey),
        activation_date: Some(time_normalize()?),
        ..Attributes::default()
    };
    if let Some(wrap_key_id) = wrapping_key_id {
        common_attributes.set_wrapping_key_id(vendor_id, wrap_key_id);
    }

    // Add the tags.
    common_attributes.set_tags(vendor_id, tags)?;

    let private_key_attributes = Attributes {
        cryptographic_algorithm: Some(algorithm),
        cryptographic_domain_parameters: Some(CryptographicDomainParameters {
            recommended_curve: Some(recommended_curve),
            ..CryptographicDomainParameters::default()
        }),
        cryptographic_usage_mask: Some(private_key_mask),
        key_format_type: Some(KeyFormatType::ECPrivateKey),
        object_type: Some(ObjectType::PrivateKey),
        unique_identifier: private_key_id,
        sensitive: sensitive.then_some(true),
        activation_date: Some(time_normalize()?),
        ..Attributes::default()
    };

    // Differentiating private key and public key attributes to differentiate
    // public key and private key usage masks on key creation.
    let public_key_attributes = Attributes {
        cryptographic_algorithm: Some(algorithm),
        cryptographic_domain_parameters: Some(CryptographicDomainParameters {
            recommended_curve: Some(recommended_curve),
            ..CryptographicDomainParameters::default()
        }),
        cryptographic_usage_mask: Some(public_key_mask),
        key_format_type: Some(KeyFormatType::TransparentECPublicKey),
        object_type: Some(ObjectType::PublicKey),
        activation_date: Some(time_normalize()?),
        ..Attributes::default()
    };

    Ok(CreateKeyPair {
        common_attributes: Some(common_attributes),
        private_key_attributes: Some(private_key_attributes),
        public_key_attributes: Some(public_key_attributes),
        ..CreateKeyPair::default()
    })
}

/// Build a `CreateKeyPair` request for a post-quantum algorithm (ML-KEM or ML-DSA).
pub fn create_pqc_key_pair_request<T: IntoIterator<Item = impl AsRef<str>>>(
    vendor_id: &str,
    tags: T,
    algorithm: CryptographicAlgorithm,
    sensitive: bool,
) -> Result<CreateKeyPair, KmipError> {
    let mut common_attributes = Attributes {
        cryptographic_algorithm: Some(algorithm),
        cryptographic_usage_mask: Some(CryptographicUsageMask::Unrestricted),
        key_format_type: Some(KeyFormatType::PKCS8),
        object_type: Some(ObjectType::PrivateKey),
        activation_date: Some(time_normalize()?),
        ..Attributes::default()
    };
    common_attributes.set_tags(vendor_id, tags)?;

    // Unrestricted authorizes no operation in a FIPS build: standard PQC keys get explicit masks.
    let masks = match algorithm {
        CryptographicAlgorithm::MLKEM_512
        | CryptographicAlgorithm::MLKEM_768
        | CryptographicAlgorithm::MLKEM_1024
        | CryptographicAlgorithm::X25519MLKEM768 => Some((
            CryptographicUsageMask::Decrypt | CryptographicUsageMask::UnwrapKey,
            CryptographicUsageMask::Encrypt | CryptographicUsageMask::WrapKey,
        )),
        CryptographicAlgorithm::MLDSA_44
        | CryptographicAlgorithm::MLDSA_65
        | CryptographicAlgorithm::MLDSA_87
        | CryptographicAlgorithm::SLHDSA_SHA2_128s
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
            Some((CryptographicUsageMask::Sign, CryptographicUsageMask::Verify))
        }
        _ => None,
    };
    let private_key_attributes = Attributes {
        cryptographic_algorithm: Some(algorithm),
        cryptographic_usage_mask: masks.map(|(private, _)| private),
        key_format_type: Some(KeyFormatType::PKCS8),
        object_type: Some(ObjectType::PrivateKey),
        sensitive: sensitive.then_some(true),
        activation_date: Some(time_normalize()?),
        ..Attributes::default()
    };

    let public_key_attributes = Attributes {
        cryptographic_algorithm: Some(algorithm),
        cryptographic_usage_mask: masks.map(|(_, public)| public),
        key_format_type: Some(KeyFormatType::PKCS8),
        object_type: Some(ObjectType::PublicKey),
        activation_date: Some(time_normalize()?),
        ..Attributes::default()
    };

    Ok(CreateKeyPair {
        common_attributes: Some(common_attributes),
        private_key_attributes: Some(private_key_attributes),
        public_key_attributes: Some(public_key_attributes),
        ..CreateKeyPair::default()
    })
}

/// Build a `CreateKeyPair` request for an HSS/LMS key pair generated in an HSM.
///
/// `private_key_id` must be an HSM identifier (`hsm::<slot>::<id>`): the server refuses
/// software HSS keys. The private key is always sensitive; `parameters` travel in the
/// `hss-parameters` vendor attribute.
///
/// # Errors
/// Returns an error if the tags are invalid.
pub fn create_hss_lms_key_pair_request<T: IntoIterator<Item = impl AsRef<str>>>(
    vendor_id: &str,
    private_key_id: UniqueIdentifier,
    tags: T,
    parameters: &HssParameters,
) -> Result<CreateKeyPair, KmipError> {
    let algorithm = Some(CryptographicAlgorithm::HSS_LMS);
    let cryptographic_length = Some(parameters.cryptographic_length());
    let mut common_attributes = Attributes {
        cryptographic_algorithm: algorithm,
        cryptographic_length,
        activation_date: Some(time_normalize()?),
        ..Attributes::default()
    };
    common_attributes.set_tags(vendor_id, tags)?;
    common_attributes.set_vendor_attribute(
        vendor_id,
        VENDOR_ATTR_HSS_PARAMETERS,
        VendorAttributeValue::TextString(parameters.to_string()),
    );
    let key_attributes = |object_type, mask| Attributes {
        cryptographic_algorithm: algorithm,
        cryptographic_length,
        cryptographic_usage_mask: Some(mask),
        key_format_type: Some(KeyFormatType::Raw),
        object_type: Some(object_type),
        ..Attributes::default()
    };
    Ok(CreateKeyPair {
        common_attributes: Some(common_attributes),
        private_key_attributes: Some(Attributes {
            unique_identifier: Some(private_key_id),
            sensitive: Some(true),
            ..key_attributes(ObjectType::PrivateKey, CryptographicUsageMask::Sign)
        }),
        public_key_attributes: Some(key_attributes(
            ObjectType::PublicKey,
            CryptographicUsageMask::Verify,
        )),
        ..CreateKeyPair::default()
    })
}

/// Build the `CreateKeyPair` request of a key pair able to sign, from the algorithm names of
/// `ckms certificates certify --algorithm` (`rsa2048`, `nist-p256`, `ed25519`, `ml-dsa-65`, ...).
///
/// `private_key_id` is the identifier of the private key to create (an `hsm::<slot>::<id>`
/// identifier creates it in the HSM) and `sensitive` makes it non-extractable.
///
/// # Errors
/// Returns an error for an unknown name, for an algorithm that cannot sign (ML-KEM and hybrid
/// KEMs) or that the build does not support (`rsa1024` and `nist-p192` in a FIPS build).
pub fn create_signing_key_pair_request<T: IntoIterator<Item = impl AsRef<str>>>(
    vendor_id: &str,
    algorithm: &str,
    private_key_id: Option<&UniqueIdentifier>,
    tags: T,
    sensitive: bool,
) -> Result<CreateKeyPair, KmipError> {
    let tags: Vec<String> = tags.into_iter().map(|t| t.as_ref().to_owned()).collect();
    let rsa = |bits| {
        create_rsa_key_pair_request(
            vendor_id,
            private_key_id.cloned(),
            &tags,
            bits,
            sensitive,
            None,
        )
    };
    let ec = |curve| {
        create_ec_key_pair_request(
            vendor_id,
            private_key_id.cloned(),
            &tags,
            curve,
            EcKeyUsage::Sign,
            sensitive,
            None,
        )
    };
    if let Some(pqc_algorithm) = pqc_signing_algorithm(algorithm) {
        let mut request = create_pqc_key_pair_request(vendor_id, &tags, pqc_algorithm, sensitive)?;
        if let Some(attributes) = request.private_key_attributes.as_mut() {
            attributes.unique_identifier = private_key_id.cloned();
        }
        return Ok(request);
    }
    match algorithm {
        "rsa2048" => rsa(2048),
        "rsa3072" => rsa(3072),
        "rsa4096" => rsa(4096),
        "nist-p224" => ec(RecommendedCurve::P224),
        "nist-p256" => ec(RecommendedCurve::P256),
        "nist-p384" => ec(RecommendedCurve::P384),
        "nist-p521" => ec(RecommendedCurve::P521),
        #[cfg(feature = "non-fips")]
        "rsa1024" => rsa(1024),
        #[cfg(feature = "non-fips")]
        "nist-p192" => ec(RecommendedCurve::P192),
        "ed25519" => ec(RecommendedCurve::CURVEED25519),
        "ed448" => ec(RecommendedCurve::CURVEED448),
        name if name.contains("kem") => Err(KmipError::Default(format!(
            "{name} is a key encapsulation algorithm: its key cannot sign a certificate signing request"
        ))),
        name => Err(KmipError::Default(format!(
            "unknown or unsupported key algorithm '{name}'"
        ))),
    }
}

/// The ML-DSA / SLH-DSA algorithm named like the `certify --algorithm` values.
fn pqc_signing_algorithm(name: &str) -> Option<CryptographicAlgorithm> {
    Some(match name {
        "ml-dsa-44" => CryptographicAlgorithm::MLDSA_44,
        "ml-dsa-65" => CryptographicAlgorithm::MLDSA_65,
        "ml-dsa-87" => CryptographicAlgorithm::MLDSA_87,
        "slh-dsa-sha2-128s" => CryptographicAlgorithm::SLHDSA_SHA2_128s,
        "slh-dsa-sha2-128f" => CryptographicAlgorithm::SLHDSA_SHA2_128f,
        "slh-dsa-sha2-192s" => CryptographicAlgorithm::SLHDSA_SHA2_192s,
        "slh-dsa-sha2-192f" => CryptographicAlgorithm::SLHDSA_SHA2_192f,
        "slh-dsa-sha2-256s" => CryptographicAlgorithm::SLHDSA_SHA2_256s,
        "slh-dsa-sha2-256f" => CryptographicAlgorithm::SLHDSA_SHA2_256f,
        "slh-dsa-shake-128s" => CryptographicAlgorithm::SLHDSA_SHAKE_128s,
        "slh-dsa-shake-128f" => CryptographicAlgorithm::SLHDSA_SHAKE_128f,
        "slh-dsa-shake-192s" => CryptographicAlgorithm::SLHDSA_SHAKE_192s,
        "slh-dsa-shake-192f" => CryptographicAlgorithm::SLHDSA_SHAKE_192f,
        "slh-dsa-shake-256s" => CryptographicAlgorithm::SLHDSA_SHAKE_256s,
        "slh-dsa-shake-256f" => CryptographicAlgorithm::SLHDSA_SHAKE_256f,
        _ => return None,
    })
}

#[cfg(test)]
#[expect(
    clippy::panic_in_result_fn,
    reason = "Result-returning tests assert with assert!/assert_eq!"
)]
mod tests {
    use super::*;
    use crate::kmip_2_1::extra::tagging::EMPTY_TAGS;

    fn request(curve: RecommendedCurve, usage: EcKeyUsage) -> Result<CreateKeyPair, KmipError> {
        create_ec_key_pair_request("cosmian", None, EMPTY_TAGS, curve, usage, false, None)
    }

    fn algorithms(pair: CreateKeyPair) -> Vec<Option<CryptographicAlgorithm>> {
        [
            pair.common_attributes,
            pair.private_key_attributes,
            pair.public_key_attributes,
        ]
        .map(|attributes| attributes.and_then(|a| a.cryptographic_algorithm))
        .to_vec()
    }

    #[test]
    fn nist_curve_algorithm_follows_the_intended_usage() -> Result<(), KmipError> {
        for (usage, expected) in [
            (EcKeyUsage::Sign, CryptographicAlgorithm::ECDSA),
            (EcKeyUsage::KeyAgreement, CryptographicAlgorithm::ECDH),
            (EcKeyUsage::SignAndKeyAgreement, CryptographicAlgorithm::EC),
        ] {
            assert_eq!(
                algorithms(request(RecommendedCurve::P256, usage)?),
                vec![Some(expected); 3],
                "{usage:?}"
            );
        }
        Ok(())
    }

    #[test]
    fn special_curves_refuse_the_usage_they_do_not_support() -> Result<(), KmipError> {
        for (curve, usage) in [
            (RecommendedCurve::CURVEED25519, EcKeyUsage::KeyAgreement),
            (RecommendedCurve::CURVE25519, EcKeyUsage::Sign),
        ] {
            if let Ok(pair) = request(curve, usage) {
                return Err(KmipError::Default(format!(
                    "{curve} must refuse {usage:?}, got {pair:?}"
                )));
            }
        }
        assert_eq!(
            algorithms(request(
                RecommendedCurve::CURVEED25519,
                EcKeyUsage::SignAndKeyAgreement
            )?),
            vec![Some(CryptographicAlgorithm::Ed25519); 3]
        );
        Ok(())
    }

    #[cfg(not(feature = "non-fips"))]
    #[test]
    fn fips_masks_follow_the_intended_usage() -> Result<(), KmipError> {
        let private_mask = |usage| -> Result<_, KmipError> {
            Ok(request(RecommendedCurve::P256, usage)?
                .private_key_attributes
                .and_then(|a| a.cryptographic_usage_mask))
        };
        assert_eq!(
            private_mask(EcKeyUsage::Sign)?,
            Some(FIPS_PRIVATE_ECC_MASK_SIGN)
        );
        assert_eq!(
            private_mask(EcKeyUsage::KeyAgreement)?,
            Some(FIPS_PRIVATE_ECC_MASK_ECDH)
        );
        Ok(())
    }

    #[test]
    fn signing_key_pairs_are_ecdsa() -> Result<(), KmipError> {
        let pair =
            create_signing_key_pair_request("cosmian", "nist-p256", None, EMPTY_TAGS, false)?;
        assert_eq!(
            algorithms(pair),
            vec![Some(CryptographicAlgorithm::ECDSA); 3]
        );
        Ok(())
    }
}
