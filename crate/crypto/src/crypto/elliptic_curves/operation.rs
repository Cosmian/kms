#[cfg(not(feature = "non-fips"))]
use cosmian_kmip::kmip_2_1::extra::fips::{
    FIPS_PRIVATE_ECC_MASK_SIGN, FIPS_PRIVATE_ECC_MASK_SIGN_ECDH, FIPS_PUBLIC_ECC_MASK_SIGN,
    FIPS_PUBLIC_ECC_MASK_SIGN_ECDH,
};
use cosmian_kmip::{
    SafeBigInt,
    kmip_0::kmip_types::CryptographicUsageMask,
    kmip_2_1::{
        extra::tagging::{SYSTEM_TAG_PRIVATE_KEY, SYSTEM_TAG_PUBLIC_KEY},
        kmip_attributes::Attributes,
        kmip_data_structures::{KeyBlock, KeyMaterial, KeyValue},
        kmip_objects::{Object, ObjectType, PrivateKey, PublicKey},
        kmip_types::{
            CryptographicAlgorithm, CryptographicDomainParameters, CryptographicParameters,
            KeyFormatType, Link, LinkType, LinkedObjectIdentifier, RecommendedCurve,
            UniqueIdentifier,
        },
    },
};
use cosmian_logger::trace;
#[cfg(feature = "non-fips")]
use openssl::pkey::Id;
use openssl::{
    bn::{BigNum, BigNumContext},
    ec::{EcGroup, EcKey, EcPoint, PointConversionForm},
    nid::Nid,
    pkey::{PKey, Private},
    pkey_ctx::PkeyCtx,
};
use zeroize::Zeroizing;

use crate::{
    crypto::{KeyPair, KeyPairIdentity},
    crypto_bail,
    error::{CryptoError, result::CryptoResult},
};

#[cfg(not(feature = "non-fips"))]
/// Check that bits set in `mask` are only bits set in `flags`. If any bit set
/// in `mask` is not set in `flags`, raise an error.
///
/// If `mask` is None, raise an error.
fn check_ecc_mask_against_flags(
    mask: Option<CryptographicUsageMask>,
    flags: CryptographicUsageMask,
) -> Result<(), CryptoError> {
    if (flags & CryptographicUsageMask::Unrestricted).bits() != 0 {
        crypto_bail!(
            "Unrestricted CryptographicUsageMask for elliptic curves is too permissive for FIPS \
             mode."
        )
    }

    let Some(mask) = mask else {
        // Mask is `None` but FIPS mode is restrictive, so it's considered too
        // permissive.
        crypto_bail!(
            "EC: forbidden CryptographicUsageMask value, got None but expected among {:#010X} in \
             FIPS mode.",
            flags.bits()
        )
    };

    if (mask & !flags).bits() != 0 {
        crypto_bail!(
            "EC: forbidden CryptographicUsageMask flag set: {:#010X}, expected among {:#010X} in \
             FIPS mode.",
            mask.bits(),
            flags.bits()
        )
    }
    Ok(())
}

#[cfg(not(feature = "non-fips"))]
/// Check that
/// - `algorithm` is among `allowed` algorithms.
/// - `algorithm` is compliant with usage mask provided for private and public key components.
///
/// For example, `ECDH` and `Sign` are incompatible together since ECDH is for key agreement.
///
/// If `algorithm` is None, raise error.
fn check_ecc_mask_algorithm_compliance(
    private_key_mask: Option<CryptographicUsageMask>,
    public_key_mask: Option<CryptographicUsageMask>,
    algorithm: CryptographicAlgorithm,
    allowed_algorithms: &[CryptographicAlgorithm],
) -> Result<(), CryptoError> {
    if !allowed_algorithms.contains(&algorithm) {
        crypto_bail!("EC: forbidden CryptographicAlgorithm value in FIPS mode.")
    }
    match algorithm {
        CryptographicAlgorithm::ECDH | CryptographicAlgorithm::EC => {
            check_ecc_mask_against_flags(private_key_mask, FIPS_PRIVATE_ECC_MASK_SIGN_ECDH)?;
            check_ecc_mask_against_flags(public_key_mask, FIPS_PUBLIC_ECC_MASK_SIGN_ECDH)?;
        }
        CryptographicAlgorithm::ECDSA
        | CryptographicAlgorithm::Ed25519
        | CryptographicAlgorithm::Ed448 => {
            check_ecc_mask_against_flags(private_key_mask, FIPS_PRIVATE_ECC_MASK_SIGN)?;
            check_ecc_mask_against_flags(public_key_mask, FIPS_PUBLIC_ECC_MASK_SIGN)?;
        }
        // If `allowed` parameter is set correctly, should never fall in this case.
        _ => crypto_bail!("Invalid CryptographicAlgorithm value."),
    }
    Ok(())
}

/// FIPS mode refuses an EC key pair whose algorithm is not in `allowed_algorithms` or whose
/// private/public usage masks do not fit that algorithm (see
/// [`check_ecc_mask_algorithm_compliance`]).
#[cfg(not(feature = "non-fips"))]
fn fips_ecc_key_pair_refusal(
    private_key_attributes: Option<&Attributes>,
    public_key_attributes: Option<&Attributes>,
    algorithm: CryptographicAlgorithm,
    allowed_algorithms: &[CryptographicAlgorithm],
) -> Option<CryptoError> {
    check_ecc_mask_algorithm_compliance(
        private_key_attributes.and_then(|attr| attr.cryptographic_usage_mask),
        public_key_attributes.and_then(|attr| attr.cryptographic_usage_mask),
        algorithm,
        allowed_algorithms,
    )
    .err()
}

/// Non-FIPS builds put no FIPS restriction on EC usage masks.
#[cfg(feature = "non-fips")]
const fn fips_ecc_key_pair_refusal(
    _private_key_attributes: Option<&Attributes>,
    _public_key_attributes: Option<&Attributes>,
    _algorithm: CryptographicAlgorithm,
    _allowed_algorithms: &[CryptographicAlgorithm],
) -> Option<CryptoError> {
    None
}

/// Cryptographic Length, in bits, recorded on keys generated on `curve`.
#[must_use]
pub const fn curve_bits(curve: RecommendedCurve) -> u32 {
    match curve {
        RecommendedCurve::P224 | RecommendedCurve::SECP224K1 => 224,
        RecommendedCurve::P192 | RecommendedCurve::SECP192K1 => 192,
        RecommendedCurve::P384 | RecommendedCurve::BRAINPOOLP384R1 => 384,
        RecommendedCurve::P521 => 521,
        RecommendedCurve::BRAINPOOLP512R1 => 512,
        RecommendedCurve::CURVE448 => 448,
        RecommendedCurve::CURVEED448 => 456,
        // All 256-bit curves (P-256, Secp256k1, brainpoolP256r1, X25519, Ed25519) and fallback
        _ => 256,
    }
}

/// Convert to an Elliptic Curve KMIP Public Key.
/// Supported curves are:
/// X25519, Ed25519, X448, Ed448, P-192, P-224, P-256, P-384, P-521.
///
/// `pkey_bits_number` is passed independently of `len(bytes)` since some key
/// sizes are not multiple of 8, thus it cannot be computed by taking the byte
/// array length.
///
/// No check performed.
pub fn to_ec_public_key(
    bytes: &[u8],
    pkey_bits_number: u32,
    private_key_uid: &str,
    curve: RecommendedCurve,
    algorithm: Option<CryptographicAlgorithm>,
    public_key_mask: Option<CryptographicUsageMask>,
) -> CryptoResult<Object> {
    let cryptographic_length = Some(i32::try_from(curve_bits(curve))?);
    trace!(
        "bytes len: {}, bits: {}, curve_bits: {:?}",
        bytes.len(),
        pkey_bits_number,
        cryptographic_length
    );

    let q_length = cryptographic_length;
    Ok(Object::PublicKey(PublicKey {
        key_block: KeyBlock {
            cryptographic_algorithm: algorithm,
            key_format_type: KeyFormatType::TransparentECPublicKey,
            key_compression_type: None,
            key_value: Some(KeyValue::Structure {
                key_material: KeyMaterial::TransparentECPublicKey {
                    recommended_curve: curve,
                    q_string: bytes.to_vec(),
                },
                attributes: Some(Box::new(Attributes {
                    object_type: Some(ObjectType::PublicKey),
                    cryptographic_algorithm: algorithm,
                    cryptographic_length,
                    cryptographic_usage_mask: public_key_mask,
                    vendor_attributes: None,
                    key_format_type: Some(KeyFormatType::TransparentECPublicKey),
                    cryptographic_parameters: Some(CryptographicParameters {
                        cryptographic_algorithm: algorithm,
                        ..CryptographicParameters::default()
                    }),
                    cryptographic_domain_parameters: Some(CryptographicDomainParameters {
                        qlength: q_length,
                        recommended_curve: Some(curve),
                    }),
                    link: Some(vec![Link {
                        link_type: LinkType::PrivateKeyLink,
                        linked_object_identifier: LinkedObjectIdentifier::TextString(
                            private_key_uid.to_owned(),
                        ),
                    }]),
                    ..Attributes::default()
                })),
            }),
            cryptographic_length,
            key_wrapping_data: None,
        },
    }))
}

/// Convert to an Elliptic Curve KMIP Private Key.
/// Supported curves are:
/// X25519, Ed25519, X448, Ed448, P-192, P-224, P-256, P-384, P-521.
///
/// `pkey_bits_number` is passed independently of `len(bytes)` since some key
/// sizes are not multiple of 8, thus it cannot be computed by taking the byte
/// array length.
///
/// No check performed.
pub fn to_ec_private_key(
    bytes: &[u8],
    pkey_bits_number: u32,
    public_key_uid: &str,
    curve: RecommendedCurve,
    algorithm: Option<CryptographicAlgorithm>,
    private_key_mask: Option<CryptographicUsageMask>,
    sensitive: bool,
) -> CryptoResult<Object> {
    let cryptographic_length = Some(i32::try_from(curve_bits(curve))?);

    trace!(
        "bytes len: {}, bits: {}, curve_bits: {:?}",
        bytes.len(),
        pkey_bits_number,
        cryptographic_length
    );

    let q_length = cryptographic_length;
    Ok(Object::PrivateKey(PrivateKey {
        key_block: KeyBlock {
            cryptographic_algorithm: algorithm,
            key_format_type: KeyFormatType::TransparentECPrivateKey,
            key_compression_type: None,
            key_value: Some(KeyValue::Structure {
                key_material: KeyMaterial::TransparentECPrivateKey {
                    recommended_curve: curve,
                    d: Box::new(SafeBigInt::from_bytes_be(bytes)),
                },
                attributes: Some(Box::new(Attributes {
                    object_type: Some(ObjectType::PrivateKey),
                    cryptographic_algorithm: algorithm,
                    cryptographic_length,
                    cryptographic_usage_mask: private_key_mask,
                    vendor_attributes: None,
                    key_format_type: Some(KeyFormatType::TransparentECPrivateKey),
                    cryptographic_parameters: Some(CryptographicParameters {
                        cryptographic_algorithm: algorithm,
                        ..CryptographicParameters::default()
                    }),
                    cryptographic_domain_parameters: Some(CryptographicDomainParameters {
                        qlength: q_length,
                        recommended_curve: Some(curve),
                    }),
                    link: Some(vec![Link {
                        link_type: LinkType::PublicKeyLink,
                        linked_object_identifier: LinkedObjectIdentifier::TextString(
                            public_key_uid.to_owned(),
                        ),
                    }]),
                    sensitive: sensitive.then_some(true),
                    ..Attributes::default()
                })),
            }),
            cryptographic_length,
            key_wrapping_data: None,
        },
    }))
}

/// Curve and algorithm selection for an elliptic-curve key pair.
#[derive(Clone, Copy)]
pub struct EcKeySpec {
    /// The elliptic curve to generate the key pair on
    pub curve: RecommendedCurve,
    /// The cryptographic algorithm recorded on both keys
    pub cryptographic_algorithm: CryptographicAlgorithm,
}

/// Freshly generated raw key material handed to [`create_ec_key_pair`].
#[derive(Clone, Copy)]
struct EcKeyMaterial<'a> {
    private_key_bytes: &'a Zeroizing<Vec<u8>>,
    private_key_num_bits: u32,
    public_key_bytes: &'a [u8],
}

/// Builds a key pair from a raw-encoded (X25519, X448, Ed25519, Ed448) private key.
fn create_raw_ec_key_pair(
    identity: KeyPairIdentity<'_>,
    spec: EcKeySpec,
    private_key: &PKey<Private>,
) -> Result<KeyPair, CryptoError> {
    let private_key_bytes = Zeroizing::from(private_key.raw_private_key()?);
    let public_key_bytes = private_key.raw_public_key()?;
    create_ec_key_pair(
        identity,
        spec,
        EcKeyMaterial {
            private_key_bytes: &private_key_bytes,
            private_key_num_bits: private_key.bits(),
            public_key_bytes: &public_key_bytes,
        },
    )
}

/// Generate an X25519 Key Pair. Not FIPS 140-3 compliant.
#[cfg(feature = "non-fips")]
pub fn create_x25519_key_pair(
    vendor_id: &str,
    private_key_uid: &str,
    public_key_uid: &str,
    cryptographic_algorithm: &CryptographicAlgorithm,
    common_attributes: Attributes,
    private_key_attributes: Option<Attributes>,
    public_key_attributes: Option<Attributes>,
) -> Result<KeyPair, CryptoError> {
    create_raw_ec_key_pair(
        KeyPairIdentity {
            vendor_id,
            private_key_uid,
            public_key_uid,
            common_attributes,
            private_key_attributes,
            public_key_attributes,
        },
        EcKeySpec {
            curve: RecommendedCurve::CURVE25519,
            cryptographic_algorithm: *cryptographic_algorithm,
        },
        &PKey::generate_x25519()?,
    )
}

/// Perform an X25519 key agreement and return the 32-byte shared secret.
#[cfg(feature = "non-fips")]
pub fn x25519_key_agreement(
    private_key_bytes: &[u8],
    peer_public_key_bytes: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let private_key = PKey::private_key_from_raw_bytes(private_key_bytes, Id::X25519)?;
    let peer_public_key = PKey::public_key_from_raw_bytes(peer_public_key_bytes, Id::X25519)?;
    let mut ctx = PkeyCtx::new(&private_key)?;
    ctx.derive_init()?;
    ctx.derive_set_peer(&peer_public_key).map_err(|_error| {
        CryptoError::Derivation(
            "X25519 key agreement failed for invalid peer public key".to_owned(),
        )
    })?;

    let mut shared_secret = Zeroizing::new(vec![0_u8; 32]);
    let secret_len = ctx.derive(Some(&mut shared_secret)).map_err(|_error| {
        CryptoError::Derivation(
            "X25519 key agreement failed for invalid peer public key".to_owned(),
        )
    })?;
    if secret_len != shared_secret.len() {
        crypto_bail!(CryptoError::Derivation(
            "X25519 key agreement returned an unexpected shared-secret length".to_owned()
        ));
    }
    if shared_secret.iter().all(|byte| *byte == 0) {
        crypto_bail!(CryptoError::Derivation(
            "X25519 key agreement failed for invalid peer public key".to_owned()
        ));
    }

    Ok(shared_secret)
}

/// Return the SP 800-56A shared-secret length in bytes for a NIST curve, given its OpenSSL NID.
///
/// P-256 → 32 bytes, P-384 → 48 bytes, P-521 → 66 bytes (ceil(521/8)).
fn ecdh_shared_secret_len(curve_nid: Nid) -> Result<usize, CryptoError> {
    match curve_nid {
        Nid::X9_62_PRIME256V1 => Ok(32),
        Nid::SECP384R1 => Ok(48),
        Nid::SECP521R1 => Ok(66),
        other => crypto_bail!(CryptoError::NotSupported(format!(
            "ECDH key agreement: unsupported curve NID {other:?}"
        ))),
    }
}

/// Perform a NIST-curve (P-256/P-384/P-521) ECDH key agreement and return the shared secret.
///
/// `private_key_scalar` is the raw big-endian private scalar `d`; `peer_public_key_point` is the
/// peer's public key as an uncompressed SEC1 point (`0x04 || X || Y`).
///
/// This primitive implements SP 800-56Ar3 elliptic-curve Diffie-Hellman and is available in both
/// FIPS and non-FIPS builds (raw ECDH on P-256/P-384/P-521 is a FIPS 140-3 approved algorithm).
pub fn ecdh_key_agreement(
    curve_nid: Nid,
    private_key_scalar: &[u8],
    peer_public_key_point: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let shared_secret_len = ecdh_shared_secret_len(curve_nid)?;
    let group = EcGroup::from_curve_name(curve_nid)?;
    let mut bn_ctx = BigNumContext::new()?;

    // Rebuild the full EC private key (private scalar + derived public point) so that
    // OpenSSL accepts it as a valid `EcKey`/`PKey` for key derivation.
    let priv_bn = BigNum::from_slice(private_key_scalar)?;
    let mut own_public_point = EcPoint::new(&group)?;
    own_public_point
        .mul_generator2(&group, &priv_bn, &mut bn_ctx)
        .map_err(|_error| {
            CryptoError::Derivation(
                "ECDH key agreement failed to derive the local public point".to_owned(),
            )
        })?;
    let ec_private_key = EcKey::from_private_components(&group, &priv_bn, &own_public_point)
        .map_err(|_error| {
            CryptoError::Derivation("ECDH key agreement failed for invalid private key".to_owned())
        })?;
    let private_key = PKey::from_ec_key(ec_private_key)?;

    let peer_point =
        EcPoint::from_bytes(&group, peer_public_key_point, &mut bn_ctx).map_err(|_error| {
            CryptoError::Derivation(
                "ECDH key agreement failed for invalid peer public key point".to_owned(),
            )
        })?;
    let ec_peer_key = EcKey::from_public_key(&group, &peer_point).map_err(|_error| {
        CryptoError::Derivation("ECDH key agreement failed for invalid peer public key".to_owned())
    })?;
    let peer_public_key = PKey::from_ec_key(ec_peer_key)?;

    let mut ctx = PkeyCtx::new(&private_key)?;
    ctx.derive_init()?;
    ctx.derive_set_peer(&peer_public_key).map_err(|_error| {
        CryptoError::Derivation("ECDH key agreement failed for invalid peer public key".to_owned())
    })?;

    let mut shared_secret = Zeroizing::new(vec![0_u8; shared_secret_len]);
    let secret_len = ctx.derive(Some(&mut shared_secret)).map_err(|_error| {
        CryptoError::Derivation("ECDH key agreement failed for invalid peer public key".to_owned())
    })?;
    if secret_len != shared_secret.len() {
        crypto_bail!(CryptoError::Derivation(
            "ECDH key agreement returned an unexpected shared-secret length".to_owned()
        ));
    }
    if shared_secret.iter().all(|byte| *byte == 0) {
        crypto_bail!(CryptoError::Derivation(
            "ECDH key agreement failed for invalid peer public key".to_owned()
        ));
    }

    Ok(shared_secret)
}

/// Generate a SEC 2 or Brainpool r1 Key Pair. Not FIPS 140-3 compliant.
/// SEC 2: Recommended Elliptic Curve Domain Parameters: <https://www.secg.org/sec2-v2.pdf>
/// RFC 5639: ECC Brainpool Standard Curves: <https://www.rfc-editor.org/rfc/rfc5639>
#[cfg(feature = "non-fips")]
pub fn create_secp_key_pair(
    identity: KeyPairIdentity<'_>,
    spec: EcKeySpec,
) -> Result<KeyPair, CryptoError> {
    let curve_nid = match spec.curve {
        RecommendedCurve::SECP224K1 => Nid::SECP224K1,
        RecommendedCurve::SECP256K1 => Nid::SECP256K1,
        RecommendedCurve::SECP192K1 => Nid::SECP192K1,
        RecommendedCurve::BRAINPOOLP256R1 => Nid::BRAINPOOL_P256R1,
        RecommendedCurve::BRAINPOOLP384R1 => Nid::BRAINPOOL_P384R1,
        RecommendedCurve::BRAINPOOLP512R1 => Nid::BRAINPOOL_P512R1,

        other => crypto_bail!("Curve {:?} not supported by secp_key key generation", other),
    };

    // 1. Get the secp_key curve group
    let group = EcGroup::from_curve_name(curve_nid)?;
    // 2. Generate a new EC keypair
    let ec_key = EcKey::generate(&group)?;
    // 3. Extract the private and public key bytes
    let private_key_bytes = Zeroizing::from(ec_key.private_key().to_vec());
    let private_key_num_bits = u32::try_from(ec_key.private_key().num_bits())?;
    let mut ctx = BigNumContext::new()?;
    let public_key_bytes =
        ec_key
            .public_key()
            .to_bytes(&group, PointConversionForm::COMPRESSED, &mut ctx)?;

    create_ec_key_pair(
        identity,
        spec,
        EcKeyMaterial {
            private_key_bytes: &private_key_bytes,
            private_key_num_bits,
            public_key_bytes: &public_key_bytes,
        },
    )
}

/// Generate an X448 Key Pair. Not FIPS 140-3 compliant.
#[cfg(feature = "non-fips")]
pub fn create_x448_key_pair(
    vendor_id: &str,
    private_key_uid: &str,
    public_key_uid: &str,
    cryptographic_algorithm: &CryptographicAlgorithm,
    common_attributes: Attributes,
    private_key_attributes: Option<Attributes>,
    public_key_attributes: Option<Attributes>,
) -> Result<KeyPair, CryptoError> {
    create_raw_ec_key_pair(
        KeyPairIdentity {
            vendor_id,
            private_key_uid,
            public_key_uid,
            common_attributes,
            private_key_attributes,
            public_key_attributes,
        },
        EcKeySpec {
            curve: RecommendedCurve::CURVE448,
            cryptographic_algorithm: *cryptographic_algorithm,
        },
        &PKey::generate_x448()?,
    )
}

/// Generate an Ed25519 Key Pair. FIPS 140-3 compliant **for digital signature
/// only**.
///
/// Sources:
/// - NIST.SP.800-186 - Section 3.1.2 table 2.
/// - NIST.FIPS.186-5
pub fn create_ed25519_key_pair(
    vendor_id: &str,
    private_key_uid: &str,
    public_key_uid: &str,
    common_attributes: Attributes,
    private_key_attributes: Option<Attributes>,
    public_key_attributes: Option<Attributes>,
) -> Result<KeyPair, CryptoError> {
    if let Some(error) = fips_ecc_key_pair_refusal(
        private_key_attributes.as_ref(),
        public_key_attributes.as_ref(),
        CryptographicAlgorithm::Ed25519,
        &[CryptographicAlgorithm::Ed25519],
    ) {
        return Err(error);
    }

    create_raw_ec_key_pair(
        KeyPairIdentity {
            vendor_id,
            private_key_uid,
            public_key_uid,
            common_attributes,
            private_key_attributes,
            public_key_attributes,
        },
        EcKeySpec {
            curve: RecommendedCurve::CURVEED25519,
            cryptographic_algorithm: CryptographicAlgorithm::Ed25519,
        },
        &PKey::generate_ed25519()?,
    )
}

/// Generate an Ed448 Key Pair. FIPS 140-3 compliant **for digital signature
/// only**.
///
/// Sources:
/// - NIST.SP.800-186 - Section 3.1.2 table 2.
/// - NIST.FIPS.186-5
pub fn create_ed448_key_pair(
    vendor_id: &str,
    private_key_uid: &str,
    public_key_uid: &str,
    common_attributes: Attributes,
    private_key_attributes: Option<Attributes>,
    public_key_attributes: Option<Attributes>,
) -> Result<KeyPair, CryptoError> {
    if let Some(error) = fips_ecc_key_pair_refusal(
        private_key_attributes.as_ref(),
        public_key_attributes.as_ref(),
        CryptographicAlgorithm::Ed448,
        &[CryptographicAlgorithm::Ed448],
    ) {
        return Err(error);
    }

    create_raw_ec_key_pair(
        KeyPairIdentity {
            vendor_id,
            private_key_uid,
            public_key_uid,
            common_attributes,
            private_key_attributes,
            public_key_attributes,
        },
        EcKeySpec {
            curve: RecommendedCurve::CURVEED448,
            cryptographic_algorithm: CryptographicAlgorithm::Ed448,
        },
        &PKey::generate_ed448()?,
    )
}

/// Generate an approved (FIPS 140-3 compliant, where the curve allows) NIST
/// elliptic-curve key pair. In FIPS builds the usage masks and the algorithm
/// are validated against the approved set.
pub fn create_approved_ecc_key_pair(
    identity: KeyPairIdentity<'_>,
    spec: EcKeySpec,
) -> Result<KeyPair, CryptoError> {
    if let Some(error) = fips_ecc_key_pair_refusal(
        identity.private_key_attributes.as_ref(),
        identity.public_key_attributes.as_ref(),
        spec.cryptographic_algorithm,
        &[
            CryptographicAlgorithm::EC,
            CryptographicAlgorithm::ECDSA,
            CryptographicAlgorithm::ECDH,
        ],
    ) {
        return Err(error);
    }

    let curve_nid = match spec.curve {
        #[cfg(feature = "non-fips")]
        RecommendedCurve::P192 => Nid::X9_62_PRIME192V1,
        RecommendedCurve::P224 => Nid::SECP224R1,
        RecommendedCurve::P256 => Nid::X9_62_PRIME256V1,
        RecommendedCurve::P384 => Nid::SECP384R1,
        RecommendedCurve::P521 => Nid::SECP521R1,
        #[cfg(feature = "non-fips")]
        RecommendedCurve::SECP256K1 => Nid::SECP256K1,
        #[cfg(feature = "non-fips")]
        RecommendedCurve::SECP224K1 => Nid::SECP224K1,
        #[cfg(feature = "non-fips")]
        RecommendedCurve::SECP192K1 => Nid::SECP192K1,
        other => crypto_bail!("Curve Nid {:?} not supported by KMS", other),
    };

    let group = EcGroup::from_curve_name(curve_nid)?;
    let ec_private_key = EcKey::generate(&group)?;

    let private_key_bytes = Zeroizing::from(ec_private_key.private_key().to_vec());
    let private_key_num_bits = u32::try_from(ec_private_key.private_key().num_bits())?;
    let mut ctx = BigNumContext::new()?;
    let public_key_bytes =
        ec_private_key
            .public_key()
            .to_bytes(&group, PointConversionForm::COMPRESSED, &mut ctx)?;
    create_ec_key_pair(
        identity,
        spec,
        EcKeyMaterial {
            private_key_bytes: &private_key_bytes,
            private_key_num_bits,
            public_key_bytes: &public_key_bytes,
        },
    )
}

// Re-export sign helper from elliptic_curves module root
pub use crate::crypto::elliptic_curves::sign::ecdsa_sign;

fn create_ec_key_pair(
    identity: KeyPairIdentity<'_>,
    spec: EcKeySpec,
    material: EcKeyMaterial<'_>,
) -> Result<KeyPair, CryptoError> {
    let KeyPairIdentity {
        vendor_id,
        private_key_uid,
        public_key_uid,
        mut common_attributes,
        private_key_attributes,
        public_key_attributes,
    } = identity;
    let EcKeySpec {
        curve,
        cryptographic_algorithm,
    } = spec;
    let EcKeyMaterial {
        private_key_bytes,
        private_key_num_bits,
        public_key_bytes,
    } = material;

    // Cryptographic Usage Masks
    let private_key_mask = private_key_attributes
        .as_ref()
        .and_then(|attr| attr.cryptographic_usage_mask);
    let public_key_mask = public_key_attributes
        .as_ref()
        .and_then(|attr| attr.cryptographic_usage_mask);

    // recover tags and clean them up from the common attributes
    let tags = common_attributes.remove_tags(vendor_id).unwrap_or_default();
    Attributes::check_user_tags(&tags)?;

    // Generate  KMIP private Key
    let mut private_key_attributes = private_key_attributes.unwrap_or_default();
    private_key_attributes.merge(&common_attributes, false);
    let mut private_key = to_ec_private_key(
        private_key_bytes,
        private_key_num_bits,
        public_key_uid,
        curve,
        Some(cryptographic_algorithm),
        private_key_mask,
        private_key_attributes.sensitive.unwrap_or_default(),
    )?;
    // Merge the created object attributes
    private_key_attributes.merge(private_key.attributes()?, true);
    // Set the private key UID
    private_key_attributes.unique_identifier =
        Some(UniqueIdentifier::TextString(private_key_uid.to_owned()));
    // Add the tags
    let mut sk_tags = tags.clone();
    sk_tags.insert(SYSTEM_TAG_PRIVATE_KEY.to_owned());
    private_key_attributes.set_tags(vendor_id, sk_tags)?;
    // and set them on the object
    *private_key.key_block_mut()?.attributes_mut()? = private_key_attributes;
    trace!("private key converted OK");

    // Generate  KMIP public Key
    let mut public_key_attributes = public_key_attributes.unwrap_or_default();
    public_key_attributes.merge(&common_attributes, false);
    let mut public_key = to_ec_public_key(
        public_key_bytes,
        private_key_num_bits,
        private_key_uid,
        curve,
        Some(cryptographic_algorithm),
        public_key_mask,
    )?;
    // Merge the created object attributes
    public_key_attributes.merge(public_key.attributes()?, true);
    // Set the public key UID
    public_key_attributes.unique_identifier =
        Some(UniqueIdentifier::TextString(public_key_uid.to_owned()));
    // Add the tags
    let mut pk_tags = tags;
    pk_tags.insert(SYSTEM_TAG_PUBLIC_KEY.to_owned());
    public_key_attributes.set_tags(vendor_id, pk_tags)?;
    // and set them on the object
    *public_key.key_block_mut()?.attributes_mut()? = public_key_attributes;
    trace!("public key converted OK");

    Ok(KeyPair::new(private_key, public_key))
}

#[cfg(test)]
mod tests {

    #[cfg(not(feature = "non-fips"))]
    use cosmian_kmip::kmip_2_1::extra::fips::{
        FIPS_PRIVATE_ECC_MASK_ECDH, FIPS_PRIVATE_ECC_MASK_SIGN, FIPS_PRIVATE_ECC_MASK_SIGN_ECDH,
        FIPS_PUBLIC_ECC_MASK_ECDH, FIPS_PUBLIC_ECC_MASK_SIGN, FIPS_PUBLIC_ECC_MASK_SIGN_ECDH,
    };
    #[cfg(feature = "non-fips")]
    use cosmian_kmip::kmip_2_1::kmip_data_structures::KeyMaterial;
    use cosmian_kmip::{
        kmip_0::kmip_types::CryptographicUsageMask,
        kmip_2_1::{
            extra::tagging::VENDOR_ID_COSMIAN,
            kmip_attributes::Attributes,
            kmip_types::{CryptographicAlgorithm, RecommendedCurve},
        },
    };
    use openssl::nid::Nid;
    #[cfg(feature = "non-fips")]
    use openssl::pkey::{Id, PKey};
    // Load FIPS provider module from OpenSSL.
    #[cfg(not(feature = "non-fips"))]
    use openssl::provider::Provider;

    use super::{
        EcKeySpec, create_approved_ecc_key_pair, create_ed25519_key_pair, ecdh_key_agreement,
    };
    #[cfg(not(feature = "non-fips"))]
    use super::{check_ecc_mask_against_flags, check_ecc_mask_algorithm_compliance};
    #[cfg(feature = "non-fips")]
    use super::{create_x448_key_pair, create_x25519_key_pair, x25519_key_agreement};
    #[cfg(not(feature = "non-fips"))]
    use crate::crypto::elliptic_curves::operation::create_ed448_key_pair;
    #[cfg(feature = "non-fips")]
    use crate::crypto::elliptic_curves::{X448_PRIVATE_KEY_LENGTH, X25519_PRIVATE_KEY_LENGTH};
    #[cfg(feature = "non-fips")]
    use crate::pad_be_bytes;
    use crate::{
        crypto::KeyPairIdentity,
        openssl::{kmip_private_key_to_openssl, kmip_public_key_to_openssl},
    };

    #[test]
    fn test_ed25519_keypair_generation() {
        #[cfg(not(feature = "non-fips"))]
        // Load FIPS provider module from OpenSSL.
        Provider::load(None, "fips").unwrap();

        let private_key_attributes = Attributes {
            cryptographic_usage_mask: Some(CryptographicUsageMask::Sign),
            ..Attributes::default()
        };
        let public_key_attributes = Attributes {
            cryptographic_usage_mask: Some(CryptographicUsageMask::Verify),
            ..Attributes::default()
        };

        let keypair1 = create_ed25519_key_pair(
            VENDOR_ID_COSMIAN,
            "sk_uid1",
            "pk_uid1",
            Attributes::default(),
            Some(private_key_attributes.clone()),
            Some(public_key_attributes.clone()),
        )
        .unwrap();
        let keypair2 = create_ed25519_key_pair(
            VENDOR_ID_COSMIAN,
            "sk_uid2",
            "pk_uid2",
            Attributes::default(),
            Some(private_key_attributes),
            Some(public_key_attributes),
        )
        .unwrap();

        let privkey1 = kmip_private_key_to_openssl(keypair1.private_key()).unwrap();
        let privkey2 = kmip_private_key_to_openssl(keypair2.private_key()).unwrap();

        assert_ne!(
            privkey1.private_key_to_der().unwrap(),
            privkey2.private_key_to_der().unwrap()
        );

        let pubkey1 = kmip_public_key_to_openssl(keypair1.public_key()).unwrap();
        let pubkey2 = kmip_public_key_to_openssl(keypair2.public_key()).unwrap();

        assert_ne!(
            pubkey1.public_key_to_der().unwrap(),
            pubkey2.public_key_to_der().unwrap()
        );
    }

    #[test]
    fn test_ecdh_key_agreement_rfc7518_appendix_c() {
        use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};

        // RFC 7518 Appendix C — Alice's and Bob's static P-256 key pairs.
        let alice_d = URL_SAFE_NO_PAD
            .decode("0_NxaRPUMQoAJt50Gz8YiTr8gRTwyEaCumd-MToTmIo")
            .unwrap();
        let alice_x = URL_SAFE_NO_PAD
            .decode("gI0GAILBdu7T53akrFmMyGcsF3n5dO7MmwNBHKW5SV0")
            .unwrap();
        let alice_y = URL_SAFE_NO_PAD
            .decode("SLW_xSffzlPWrHEVI30DHM_4egVwt3NQqeUD7nMFpps")
            .unwrap();

        let bob_d = URL_SAFE_NO_PAD
            .decode("VEmDZpDXXK8p8N0Cndsxs924q6nS1RXFASRl6BfUqdw")
            .unwrap();
        let bob_x = URL_SAFE_NO_PAD
            .decode("weNJy2HscCSM6AEDTDg04biOvhFhyyWvOHQfeF_PxMQ")
            .unwrap();
        let bob_y = URL_SAFE_NO_PAD
            .decode("e8lnCO-AlStT-NJVX-crhB7QRYhiix03illJOVAOyck")
            .unwrap();

        // Uncompressed SEC1 point: 0x04 || X || Y
        let mut alice_point = vec![0x04_u8];
        alice_point.extend_from_slice(&alice_x);
        alice_point.extend_from_slice(&alice_y);
        let mut bob_point = vec![0x04_u8];
        bob_point.extend_from_slice(&bob_x);
        bob_point.extend_from_slice(&bob_y);

        let z_from_alice = ecdh_key_agreement(Nid::X9_62_PRIME256V1, &alice_d, &bob_point).unwrap();
        let z_from_bob = ecdh_key_agreement(Nid::X9_62_PRIME256V1, &bob_d, &alice_point).unwrap();

        let expected_z: [u8; 32] = [
            158, 86, 217, 29, 129, 113, 53, 211, 114, 131, 66, 131, 191, 132, 38, 156, 251, 49,
            110, 163, 218, 128, 106, 72, 246, 218, 167, 121, 140, 254, 144, 196,
        ];
        assert_eq!(z_from_alice.as_slice(), &expected_z[..]);
        assert_eq!(z_from_bob.as_slice(), &expected_z[..]);
    }

    #[test]
    fn test_ecdh_key_agreement_rejects_invalid_peer_point() {
        use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};

        let alice_d = URL_SAFE_NO_PAD
            .decode("0_NxaRPUMQoAJt50Gz8YiTr8gRTwyEaCumd-MToTmIo")
            .unwrap();
        // Malformed peer point (all-zero X and Y, not a valid EC point).
        let bad_point = vec![0x04_u8; 65];
        ecdh_key_agreement(Nid::X9_62_PRIME256V1, &alice_d, &bad_point).unwrap_err();
    }

    #[cfg(feature = "non-fips")]
    #[test]
    fn test_x25519_key_agreement_rfc_7748_vectors() {
        let alice_private = decode_test_hex(
            "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
            "alice private",
        );
        let alice_public = decode_test_hex(
            "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a",
            "alice public",
        );
        let bob_private = decode_test_hex(
            "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
            "bob private",
        );
        let bob_public = decode_test_hex(
            "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f",
            "bob public",
        );
        let expected_shared_secret = decode_test_hex(
            "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742",
            "shared secret",
        );

        let shared_ab_result = x25519_key_agreement(&alice_private, &bob_public);
        assert!(
            shared_ab_result.is_ok(),
            "alice/bob derivation failed: {shared_ab_result:?}"
        );
        let Ok(shared_ab) = shared_ab_result else {
            return;
        };
        let shared_ba_result = x25519_key_agreement(&bob_private, &alice_public);
        assert!(
            shared_ba_result.is_ok(),
            "bob/alice derivation failed: {shared_ba_result:?}"
        );
        let Ok(shared_ba) = shared_ba_result else {
            return;
        };

        assert_eq!(shared_ab.as_slice(), expected_shared_secret.as_slice());
        assert_eq!(shared_ba.as_slice(), expected_shared_secret.as_slice());
        assert_eq!(shared_ab.as_slice(), shared_ba.as_slice());
    }

    #[cfg(feature = "non-fips")]
    #[test]
    fn test_x25519_key_agreement_rejects_all_zero_shared_secret() {
        let private_key = decode_test_hex(
            "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
            "private key",
        );
        let low_order_public_key = vec![0_u8; 32];

        let agreement_result = x25519_key_agreement(&private_key, &low_order_public_key);
        assert!(
            agreement_result.is_err(),
            "X25519 key agreement must reject an invalid peer public key"
        );
        let Err(error) = agreement_result else {
            return;
        };
        assert!(
            error.to_string().contains("invalid peer public key"),
            "unexpected error: {error}"
        );
    }

    #[cfg(feature = "non-fips")]
    #[test]
    fn test_x25519_official_vectors() {
        for v in crate::kat_vectors::x25519_vectors().unwrap() {
            let shared = x25519_key_agreement(&v.private, &v.public);
            if v.valid {
                assert_eq!(
                    shared
                        .unwrap_or_else(|e| panic!("{} ({}): {e}", v.id, v.source))
                        .as_slice(),
                    v.shared.as_slice(),
                    "{} ({})",
                    v.id,
                    v.source
                );
            } else {
                shared.unwrap_err();
            }
        }
    }

    #[test]
    fn test_ecdh_official_vectors() {
        #[cfg(not(feature = "non-fips"))]
        Provider::load(None, "fips").unwrap();

        for v in crate::kat_vectors::ecdh_vectors().unwrap() {
            let nid = match v.curve.as_str() {
                "P-256" => Nid::X9_62_PRIME256V1,
                "P-384" => Nid::SECP384R1,
                "P-521" => Nid::SECP521R1,
                other => panic!("unknown curve {other}"),
            };
            let shared = ecdh_key_agreement(nid, &v.private, &v.public);
            // `ecdh_key_agreement` deliberately rejects an all-zero shared secret (also for the
            // Wycheproof records whose valid result is the point with x = 0).
            if v.valid && v.shared.iter().all(|b| *b == 0) {
                assert!(shared.is_err(), "{} ({})", v.id, v.source);
            } else if v.valid {
                assert_eq!(
                    shared
                        .unwrap_or_else(|e| panic!("{} ({}): {e}", v.id, v.source))
                        .as_slice(),
                    v.shared.as_slice(),
                    "{} ({})",
                    v.id,
                    v.source
                );
            } else {
                shared.unwrap_err();
            }
        }
    }

    #[cfg(feature = "non-fips")]
    fn decode_test_hex(hex_value: &str, label: &str) -> Vec<u8> {
        let decoded = hex::decode(hex_value);
        assert!(decoded.is_ok(), "invalid {label} test vector: {decoded:?}");
        decoded.unwrap_or_else(|_| Vec::new())
    }

    #[test]
    #[cfg(feature = "non-fips")]
    fn test_x25519_conversions() {
        // Create a Key pair
        // - the private key is a TransparentEcPrivateKey where the key value is the bytes of the scalar
        // - the public key is a TransparentEcPublicKey where the key value is the bytes of the Montgomery point

        use cosmian_kmip::kmip_2_1::kmip_data_structures::KeyValue;
        let algorithm = CryptographicAlgorithm::ECDH;
        let private_key_attributes = Attributes {
            cryptographic_usage_mask: Some(CryptographicUsageMask::Unrestricted),
            ..Attributes::default()
        };
        let public_key_attributes = Attributes {
            cryptographic_usage_mask: Some(CryptographicUsageMask::Unrestricted),
            ..Attributes::default()
        };
        let wrap_key_pair = create_x25519_key_pair(
            VENDOR_ID_COSMIAN,
            "sk_uid",
            "pk_uid",
            &algorithm,
            Attributes::default(),
            Some(private_key_attributes),
            Some(public_key_attributes),
        )
        .expect("failed to create x25519 key pair in test_x25519_conversions");

        // public key
        //
        let Some(KeyValue::Structure { key_material, .. }) =
            &wrap_key_pair.public_key().key_block().unwrap().key_value
        else {
            panic!("failed to get key value from public key in test_x25519_conversions")
        };
        let KeyMaterial::TransparentECPublicKey {
            q_string: original_public_key_bytes,
            ..
        } = key_material
        else {
            panic!("Not a transparent public key")
        };
        // try to convert to openssl
        let p_key = PKey::public_key_from_raw_bytes(original_public_key_bytes, Id::X25519).unwrap();
        // convert back to bytes
        let raw_bytes = p_key.raw_public_key().unwrap();
        assert_eq!(&raw_bytes, original_public_key_bytes);

        // private key
        //
        let Some(KeyValue::Structure { key_material, .. }) =
            &wrap_key_pair.private_key().key_block().unwrap().key_value
        else {
            panic!("failed to get key value from public key in test_x25519_conversions")
        };
        let mut original_private_key_bytes = match key_material {
            KeyMaterial::TransparentECPrivateKey { d, .. } => d.to_bytes_be().1,
            _ => panic!("Not a transparent private key"),
        };
        pad_be_bytes(&mut original_private_key_bytes, X25519_PRIVATE_KEY_LENGTH);
        // try to convert to openssl
        let p_key =
            PKey::private_key_from_raw_bytes(&original_private_key_bytes, Id::X25519).unwrap();
        // convert back to bytes
        let raw_bytes = p_key.raw_private_key().unwrap();
        assert_eq!(raw_bytes, original_private_key_bytes);
        // get public key from private
        let raw_public_key_bytes = p_key.raw_public_key().unwrap();
        assert_eq!(&raw_public_key_bytes, original_public_key_bytes);
    }

    fn keypair_generation(curve: RecommendedCurve) {
        let algorithm = CryptographicAlgorithm::ECDH;
        let private_key_attributes = Attributes {
            cryptographic_usage_mask: Some(CryptographicUsageMask::Sign),
            ..Attributes::default()
        };
        let public_key_attributes = Attributes {
            cryptographic_usage_mask: Some(CryptographicUsageMask::Verify),
            ..Attributes::default()
        };

        let keypair1 = create_approved_ecc_key_pair(
            KeyPairIdentity {
                vendor_id: VENDOR_ID_COSMIAN,
                private_key_uid: "sk_uid1",
                public_key_uid: "pk_uid1",
                common_attributes: Attributes::default(),
                private_key_attributes: Some(private_key_attributes.clone()),
                public_key_attributes: Some(public_key_attributes.clone()),
            },
            EcKeySpec {
                curve,
                cryptographic_algorithm: algorithm,
            },
        )
        .unwrap();
        let keypair2 = create_approved_ecc_key_pair(
            KeyPairIdentity {
                vendor_id: VENDOR_ID_COSMIAN,
                private_key_uid: "sk_uid2",
                public_key_uid: "pk_uid2",
                common_attributes: Attributes::default(),
                private_key_attributes: Some(private_key_attributes),
                public_key_attributes: Some(public_key_attributes),
            },
            EcKeySpec {
                curve,
                cryptographic_algorithm: algorithm,
            },
        )
        .unwrap();

        let privkey1 = kmip_private_key_to_openssl(keypair1.private_key()).unwrap();
        let privkey2 = kmip_private_key_to_openssl(keypair2.private_key()).unwrap();

        assert_ne!(
            privkey1.private_key_to_der().unwrap(),
            privkey2.private_key_to_der().unwrap()
        );

        let pubkey1 = kmip_public_key_to_openssl(keypair1.public_key()).unwrap();
        let pubkey2 = kmip_public_key_to_openssl(keypair2.public_key()).unwrap();

        assert_ne!(
            pubkey1.public_key_to_der().unwrap(),
            pubkey2.public_key_to_der().unwrap()
        );
    }

    #[test]
    #[cfg(feature = "non-fips")]
    fn test_p192_keypair_generation() {
        keypair_generation(RecommendedCurve::P192);
    }

    #[test]
    #[cfg(feature = "non-fips")]
    fn test_brainpool_keypair_generation() {
        use super::create_secp_key_pair;
        for (curve, nid, bits) in [
            (
                RecommendedCurve::BRAINPOOLP256R1,
                Nid::BRAINPOOL_P256R1,
                256,
            ),
            (
                RecommendedCurve::BRAINPOOLP384R1,
                Nid::BRAINPOOL_P384R1,
                384,
            ),
            (
                RecommendedCurve::BRAINPOOLP512R1,
                Nid::BRAINPOOL_P512R1,
                512,
            ),
        ] {
            let keypair = create_secp_key_pair(
                KeyPairIdentity {
                    vendor_id: VENDOR_ID_COSMIAN,
                    private_key_uid: "sk_uid",
                    public_key_uid: "pk_uid",
                    common_attributes: Attributes::default(),
                    private_key_attributes: None,
                    public_key_attributes: None,
                },
                EcKeySpec {
                    curve,
                    cryptographic_algorithm: CryptographicAlgorithm::ECDSA,
                },
            )
            .unwrap();
            assert_eq!(
                keypair
                    .private_key()
                    .attributes()
                    .unwrap()
                    .cryptographic_length,
                Some(bits)
            );
            let sk = kmip_private_key_to_openssl(keypair.private_key()).unwrap();
            let pk = kmip_public_key_to_openssl(keypair.public_key()).unwrap();
            assert_eq!(sk.ec_key().unwrap().group().curve_name(), Some(nid));
            assert_eq!(pk.ec_key().unwrap().group().curve_name(), Some(nid));
            assert!(pk.public_eq(&sk));
        }
    }

    #[test]
    #[cfg(feature = "non-fips")]
    fn test_brainpool_twisted_curve_refused() {
        use super::create_secp_key_pair;
        let result = create_secp_key_pair(
            KeyPairIdentity {
                vendor_id: VENDOR_ID_COSMIAN,
                private_key_uid: "sk_uid",
                public_key_uid: "pk_uid",
                common_attributes: Attributes::default(),
                private_key_attributes: None,
                public_key_attributes: None,
            },
            EcKeySpec {
                curve: RecommendedCurve::BRAINPOOLP256T1,
                cryptographic_algorithm: CryptographicAlgorithm::ECDSA,
            },
        );
        assert!(result.is_err());
    }

    #[test]
    fn test_approved_ecc_keypair_generation() {
        #[cfg(not(feature = "non-fips"))]
        // Load FIPS provider module from OpenSSL.
        Provider::load(None, "fips").unwrap();

        // P-CURVES
        keypair_generation(RecommendedCurve::P224);
        keypair_generation(RecommendedCurve::P256);
        keypair_generation(RecommendedCurve::P384);
        keypair_generation(RecommendedCurve::P521);
    }

    #[test]
    #[cfg(feature = "non-fips")]
    fn test_x448_conversions() {
        // Create a Key pair
        // - the private key is a TransparentEcPrivateKey where the key value is the bytes of the scalar
        // - the public key is a TransparentEcPublicKey where the key value is the bytes of the Montgomery point

        use cosmian_kmip::kmip_2_1::kmip_data_structures::KeyValue;
        let algorithm = CryptographicAlgorithm::Ed448;
        let private_key_attributes = Attributes {
            cryptographic_usage_mask: Some(CryptographicUsageMask::Sign),
            ..Attributes::default()
        };
        let public_key_attributes = Attributes {
            cryptographic_usage_mask: Some(CryptographicUsageMask::Verify),
            ..Attributes::default()
        };
        let wrap_key_pair = create_x448_key_pair(
            VENDOR_ID_COSMIAN,
            "sk_uid",
            "pk_uid",
            &algorithm,
            Attributes::default(),
            Some(private_key_attributes),
            Some(public_key_attributes),
        )
        .expect("failed to create x25519 key pair in test_x448_conversions");

        // public key
        //
        let Some(KeyValue::Structure { key_material, .. }) = wrap_key_pair
            .public_key()
            .key_block()
            .unwrap()
            .key_value
            .as_ref()
        else {
            panic!("Key value not found in public key");
        };
        let KeyMaterial::TransparentECPublicKey {
            q_string: original_public_key_bytes,
            ..
        } = key_material
        else {
            panic!("Not a transparent public key")
        };
        // try to convert to openssl
        let p_key = PKey::public_key_from_raw_bytes(original_public_key_bytes, Id::X448).unwrap();
        // convert back to bytes
        let raw_bytes = p_key.raw_public_key().unwrap();
        assert_eq!(&raw_bytes, original_public_key_bytes);

        // private key
        //
        let Some(KeyValue::Structure { key_material, .. }) = wrap_key_pair
            .private_key()
            .key_block()
            .unwrap()
            .key_value
            .as_ref()
        else {
            panic!("Key value not found in private key");
        };
        let mut original_private_key_bytes = match key_material {
            KeyMaterial::TransparentECPrivateKey { d, .. } => d.to_bytes_be().1,
            _ => panic!("Not a transparent private key"),
        };
        pad_be_bytes(&mut original_private_key_bytes, X448_PRIVATE_KEY_LENGTH);
        // try to convert to openssl
        let p_key =
            PKey::private_key_from_raw_bytes(&original_private_key_bytes, Id::X448).unwrap();
        // convert back to bytes
        let raw_bytes = p_key.raw_private_key().unwrap();
        assert_eq!(raw_bytes, original_private_key_bytes);
        // get public key from private
        let raw_public_key_bytes = p_key.raw_public_key().unwrap();
        assert_eq!(&raw_public_key_bytes, original_public_key_bytes);
    }

    #[test]
    #[cfg(not(feature = "non-fips"))]
    fn test_mask_flags_exact() {
        // Load FIPS provider module from OpenSSL.
        Provider::load(None, "fips").unwrap();

        let mask = CryptographicUsageMask::Sign
            | CryptographicUsageMask::Verify
            | CryptographicUsageMask::Encrypt
            | CryptographicUsageMask::Decrypt;

        let flags = CryptographicUsageMask::Sign
            | CryptographicUsageMask::Verify
            | CryptographicUsageMask::Encrypt
            | CryptographicUsageMask::Decrypt;

        let res = check_ecc_mask_against_flags(Some(mask), flags);

        res.unwrap();
    }

    #[test]
    #[cfg(not(feature = "non-fips"))]
    fn test_mask_flags_correct() {
        // Load FIPS provider module from OpenSSL.
        Provider::load(None, "fips").unwrap();

        let mask = CryptographicUsageMask::Authenticate;

        let flags = CryptographicUsageMask::Sign
            | CryptographicUsageMask::Verify
            | CryptographicUsageMask::CertificateSign
            | CryptographicUsageMask::CRLSign
            | CryptographicUsageMask::Authenticate;

        let res = check_ecc_mask_against_flags(Some(mask), flags);

        res.unwrap();
    }

    #[test]
    #[cfg(not(feature = "non-fips"))]
    fn test_mask_flags_none() {
        // Load FIPS provider module from OpenSSL.
        Provider::load(None, "fips").unwrap();

        let flags = CryptographicUsageMask::Unrestricted;

        let res = check_ecc_mask_against_flags(None, flags);

        assert!(res.is_err());
    }

    #[test]
    #[cfg(not(feature = "non-fips"))]
    fn test_mask_flags_all() {
        // Load FIPS provider module from OpenSSL.
        Provider::load(None, "fips").unwrap();

        let mask = FIPS_PRIVATE_ECC_MASK_SIGN;

        let flags = CryptographicUsageMask::Sign
            | CryptographicUsageMask::Verify
            | CryptographicUsageMask::Encrypt
            | CryptographicUsageMask::Decrypt
            | CryptographicUsageMask::WrapKey
            | CryptographicUsageMask::UnwrapKey
            | CryptographicUsageMask::MACGenerate
            | CryptographicUsageMask::MACVerify
            | CryptographicUsageMask::DeriveKey
            | CryptographicUsageMask::KeyAgreement
            | CryptographicUsageMask::CertificateSign
            | CryptographicUsageMask::CRLSign
            | CryptographicUsageMask::Authenticate;

        let res = check_ecc_mask_against_flags(Some(mask), flags);

        res.unwrap();
    }

    #[test]
    #[cfg(not(feature = "non-fips"))]
    fn test_mask_flags_fips_sign() {
        // Load FIPS provider module from OpenSSL.
        Provider::load(None, "fips").unwrap();

        let mask = CryptographicUsageMask::Sign;
        let res = check_ecc_mask_against_flags(Some(mask), FIPS_PRIVATE_ECC_MASK_SIGN);

        res.unwrap();

        let mask = CryptographicUsageMask::Verify;
        let res = check_ecc_mask_against_flags(Some(mask), FIPS_PUBLIC_ECC_MASK_SIGN);

        res.unwrap();
    }

    #[test]
    #[cfg(not(feature = "non-fips"))]
    fn test_mask_flags_fips_dh() {
        // Load FIPS provider module from OpenSSL.
        Provider::load(None, "fips").unwrap();

        let mask = CryptographicUsageMask::KeyAgreement;
        let res = check_ecc_mask_against_flags(Some(mask), FIPS_PRIVATE_ECC_MASK_ECDH);

        res.unwrap();

        let mask = CryptographicUsageMask::KeyAgreement;
        let res = check_ecc_mask_against_flags(Some(mask), FIPS_PUBLIC_ECC_MASK_ECDH);

        res.unwrap();

        let mask = CryptographicUsageMask::CRLSign
            | CryptographicUsageMask::CertificateSign
            | CryptographicUsageMask::KeyAgreement;
        let res = check_ecc_mask_against_flags(Some(mask), FIPS_PRIVATE_ECC_MASK_SIGN_ECDH);

        res.unwrap();

        let mask = CryptographicUsageMask::Verify | CryptographicUsageMask::KeyAgreement;
        let res = check_ecc_mask_against_flags(Some(mask), FIPS_PUBLIC_ECC_MASK_SIGN_ECDH);

        res.unwrap();
    }

    #[test]
    #[cfg(not(feature = "non-fips"))]
    /// This test should fail for unrestricted should not happen in FIPS mode.
    fn test_mask_flags_unrestricted1() {
        // Load FIPS provider module from OpenSSL.
        Provider::load(None, "fips").unwrap();

        let mask = CryptographicUsageMask::Unrestricted;
        let flags = CryptographicUsageMask::Unrestricted;

        let res = check_ecc_mask_against_flags(Some(mask), flags);

        assert!(res.is_err());
    }

    #[test]
    #[cfg(not(feature = "non-fips"))]
    /// This test should fail for unrestricted should not happen in FIPS mode.
    fn test_mask_flags_unrestricted2() {
        // Load FIPS provider module from OpenSSL.
        Provider::load(None, "fips").unwrap();

        let mask = CryptographicUsageMask::Sign
            | CryptographicUsageMask::Verify
            | CryptographicUsageMask::Encrypt
            | CryptographicUsageMask::Decrypt;
        let flags = CryptographicUsageMask::Unrestricted;

        let res = check_ecc_mask_against_flags(Some(mask), flags);

        assert!(res.is_err());
    }

    #[test]
    #[cfg(not(feature = "non-fips"))]
    /// This test should fail for unrestricted should not happen in FIPS mode.
    fn test_mask_flags_incorrect1() {
        // Load FIPS provider module from OpenSSL.
        Provider::load(None, "fips").unwrap();

        let mask = CryptographicUsageMask::Encrypt | CryptographicUsageMask::Decrypt;
        let flags = CryptographicUsageMask::Encrypt;

        let res = check_ecc_mask_against_flags(Some(mask), flags);

        assert!(res.is_err());
    }

    #[test]
    #[cfg(not(feature = "non-fips"))]
    /// This test should fail for unrestricted should not happen in FIPS mode.
    fn test_mask_flags_incorrect2() {
        // Load FIPS provider module from OpenSSL.
        Provider::load(None, "fips").unwrap();

        let mask = CryptographicUsageMask::WrapKey;
        let flags = CryptographicUsageMask::UnwrapKey;

        let res = check_ecc_mask_against_flags(Some(mask), flags);

        assert!(res.is_err());
    }

    #[test]
    #[cfg(not(feature = "non-fips"))]
    /// This test should fail for unrestricted should not happen in FIPS mode.
    fn test_mask_flags_incorrect3() {
        // Load FIPS provider module from OpenSSL.
        Provider::load(None, "fips").unwrap();

        let mask = CryptographicUsageMask::Sign
            | CryptographicUsageMask::Verify
            | CryptographicUsageMask::Encrypt
            | CryptographicUsageMask::Decrypt;
        let flags = CryptographicUsageMask::Sign
            | CryptographicUsageMask::Verify
            | CryptographicUsageMask::CRLSign
            | CryptographicUsageMask::Decrypt;

        let res = check_ecc_mask_against_flags(Some(mask), flags);

        assert!(res.is_err());
    }

    #[test]
    #[cfg(not(feature = "non-fips"))]
    fn test_check_ecc_algo_contains() {
        // Load FIPS provider module from OpenSSL.
        Provider::load(None, "fips").unwrap();

        let private_key_mask = CryptographicUsageMask::KeyAgreement;
        let public_key_mask = CryptographicUsageMask::KeyAgreement;

        let algorithm = CryptographicAlgorithm::ECDH;
        let allowed = &[
            CryptographicAlgorithm::ECDH,
            CryptographicAlgorithm::ECDSA,
            CryptographicAlgorithm::EC,
        ];
        let res = check_ecc_mask_algorithm_compliance(
            Some(private_key_mask),
            Some(public_key_mask),
            algorithm,
            allowed,
        );

        res.unwrap();
    }

    #[test]
    #[cfg(not(feature = "non-fips"))]
    fn test_check_ecc_algo_not_contains() {
        // Load FIPS provider module from OpenSSL.
        Provider::load(None, "fips").unwrap();

        let private_key_mask = CryptographicUsageMask::KeyAgreement;
        let public_key_mask = CryptographicUsageMask::KeyAgreement;

        let algorithm = CryptographicAlgorithm::ECDH;
        let allowed = &[CryptographicAlgorithm::ECDSA, CryptographicAlgorithm::EC];
        let res = check_ecc_mask_algorithm_compliance(
            Some(private_key_mask),
            Some(public_key_mask),
            algorithm,
            allowed,
        );

        assert!(res.is_err());
    }

    #[test]
    #[cfg(not(feature = "non-fips"))]
    fn test_create_ecc_keys_bad_mask() {
        // Load FIPS provider module from OpenSSL.
        Provider::load(None, "fips").unwrap();

        let algorithm = CryptographicAlgorithm::ECDH;
        let private_key_attributes = Attributes {
            cryptographic_usage_mask: Some(CryptographicUsageMask::Decrypt),
            ..Attributes::default()
        };
        let public_key_attributes = Attributes {
            cryptographic_usage_mask: Some(CryptographicUsageMask::Encrypt),
            ..Attributes::default()
        };
        let res = create_approved_ecc_key_pair(
            KeyPairIdentity {
                vendor_id: VENDOR_ID_COSMIAN,
                private_key_uid: "pubkey01",
                public_key_uid: "privkey01",
                common_attributes: Attributes::default(),
                private_key_attributes: Some(private_key_attributes),
                public_key_attributes: Some(public_key_attributes),
            },
            EcKeySpec {
                curve: RecommendedCurve::P256,
                cryptographic_algorithm: algorithm,
            },
        );

        assert!(res.is_err());

        let algorithm = CryptographicAlgorithm::ECDSA;
        let private_key_attributes = Attributes {
            cryptographic_usage_mask: Some(CryptographicUsageMask::Unrestricted),
            ..Attributes::default()
        };
        let public_key_attributes = Attributes {
            cryptographic_usage_mask: Some(CryptographicUsageMask::Unrestricted),
            ..Attributes::default()
        };
        let res = create_approved_ecc_key_pair(
            KeyPairIdentity {
                vendor_id: VENDOR_ID_COSMIAN,
                private_key_uid: "pubkey02",
                public_key_uid: "privkey02",
                common_attributes: Attributes::default(),
                private_key_attributes: Some(private_key_attributes),
                public_key_attributes: Some(public_key_attributes),
            },
            EcKeySpec {
                curve: RecommendedCurve::P384,
                cryptographic_algorithm: algorithm,
            },
        );

        assert!(res.is_err());

        let algorithm = CryptographicAlgorithm::ECDH;
        let private_key_attributes = Attributes {
            cryptographic_usage_mask: Some(CryptographicUsageMask::Unrestricted),
            ..Attributes::default()
        };
        let public_key_attributes = Attributes {
            cryptographic_usage_mask: Some(CryptographicUsageMask::KeyAgreement),
            ..Attributes::default()
        };
        let res = create_approved_ecc_key_pair(
            KeyPairIdentity {
                vendor_id: VENDOR_ID_COSMIAN,
                private_key_uid: "pubkey03",
                public_key_uid: "privkey03",
                common_attributes: Attributes::default(),
                private_key_attributes: Some(private_key_attributes),
                public_key_attributes: Some(public_key_attributes),
            },
            EcKeySpec {
                curve: RecommendedCurve::P521,
                cryptographic_algorithm: algorithm,
            },
        );

        assert!(res.is_err());

        let algorithm = CryptographicAlgorithm::ECDH;
        let private_key_attributes = Attributes {
            cryptographic_usage_mask: Some(CryptographicUsageMask::KeyAgreement),
            ..Attributes::default()
        };
        let public_key_attributes = Attributes {
            cryptographic_usage_mask: Some(CryptographicUsageMask::Unrestricted),
            ..Attributes::default()
        };
        let res = create_approved_ecc_key_pair(
            KeyPairIdentity {
                vendor_id: VENDOR_ID_COSMIAN,
                private_key_uid: "pubkey04",
                public_key_uid: "privkey04",
                common_attributes: Attributes::default(),
                private_key_attributes: Some(private_key_attributes),
                public_key_attributes: Some(public_key_attributes),
            },
            EcKeySpec {
                curve: RecommendedCurve::P521,
                cryptographic_algorithm: algorithm,
            },
        );

        assert!(res.is_err());

        let private_key_attributes = Attributes {
            cryptographic_usage_mask: Some(CryptographicUsageMask::Sign),
            ..Attributes::default()
        };
        let public_key_attributes = Attributes {
            cryptographic_usage_mask: Some(
                CryptographicUsageMask::Verify | CryptographicUsageMask::KeyAgreement,
            ),
            ..Attributes::default()
        };
        let res = create_ed448_key_pair(
            VENDOR_ID_COSMIAN,
            "pubkey05",
            "privkey05",
            Attributes::default(),
            Some(private_key_attributes),
            Some(public_key_attributes),
        );

        assert!(res.is_err());
    }

    #[test]
    #[cfg(not(feature = "non-fips"))]
    fn test_create_ecc_keys_bad_algorithm() {
        // Load FIPS provider module from OpenSSL.
        Provider::load(None, "fips").unwrap();

        let algorithm = CryptographicAlgorithm::Ed25519;
        let private_key_attributes = Attributes {
            cryptographic_usage_mask: Some(CryptographicUsageMask::Sign),
            ..Attributes::default()
        };
        let public_key_attributes = Attributes {
            cryptographic_usage_mask: Some(CryptographicUsageMask::Verify),
            ..Attributes::default()
        };
        let res = create_approved_ecc_key_pair(
            KeyPairIdentity {
                vendor_id: VENDOR_ID_COSMIAN,
                private_key_uid: "pubkey01",
                public_key_uid: "privkey01",
                common_attributes: Attributes::default(),
                private_key_attributes: Some(private_key_attributes),
                public_key_attributes: Some(public_key_attributes),
            },
            EcKeySpec {
                curve: RecommendedCurve::P256,
                cryptographic_algorithm: algorithm,
            },
        );

        assert!(res.is_err());
    }

    #[test]
    #[cfg(not(feature = "non-fips"))]
    fn test_create_ecc_keys_incorrect_mask_and_algorithm_ecdh() {
        // Load FIPS provider module from OpenSSL.
        Provider::load(None, "fips").unwrap();

        // ECDH algorithm should not have the Unrestricted mask;
        let algorithm = CryptographicAlgorithm::ECDH;
        let private_key_attributes = Attributes {
            cryptographic_usage_mask: Some(
                CryptographicUsageMask::Sign
                    | CryptographicUsageMask::KeyAgreement
                    | CryptographicUsageMask::DeriveKey
                    | CryptographicUsageMask::Unrestricted,
            ),
            ..Attributes::default()
        };
        let public_key_attributes = Attributes {
            cryptographic_usage_mask: Some(
                CryptographicUsageMask::Verify
                    | CryptographicUsageMask::KeyAgreement
                    | CryptographicUsageMask::DeriveKey,
            ),
            ..Attributes::default()
        };
        let res = create_approved_ecc_key_pair(
            KeyPairIdentity {
                vendor_id: VENDOR_ID_COSMIAN,
                private_key_uid: "pubkey01",
                public_key_uid: "privkey01",
                common_attributes: Attributes::default(),
                private_key_attributes: Some(private_key_attributes),
                public_key_attributes: Some(public_key_attributes),
            },
            EcKeySpec {
                curve: RecommendedCurve::P256,
                cryptographic_algorithm: algorithm,
            },
        );

        assert!(res.is_err());
    }

    #[test]
    #[cfg(not(feature = "non-fips"))]
    fn test_create_ecc_keys_incorrect_mask_and_algorithm_ecdsa() {
        // Load FIPS provider module from OpenSSL.
        Provider::load(None, "fips").unwrap();

        // ECDSA algorithm should not have KeyAgreement mask;
        let algorithm = CryptographicAlgorithm::ECDSA;
        let private_key_attributes = Attributes {
            cryptographic_usage_mask: Some(CryptographicUsageMask::Sign),
            ..Attributes::default()
        };
        let public_key_attributes = Attributes {
            cryptographic_usage_mask: Some(
                CryptographicUsageMask::Verify | CryptographicUsageMask::KeyAgreement,
            ),
            ..Attributes::default()
        };

        let res = create_approved_ecc_key_pair(
            KeyPairIdentity {
                vendor_id: VENDOR_ID_COSMIAN,
                private_key_uid: "pubkey01",
                public_key_uid: "privkey01",
                common_attributes: Attributes::default(),
                private_key_attributes: Some(private_key_attributes),
                public_key_attributes: Some(public_key_attributes),
            },
            EcKeySpec {
                curve: RecommendedCurve::P256,
                cryptographic_algorithm: algorithm,
            },
        );

        assert!(res.is_err());
    }

    #[test]
    #[cfg(not(feature = "non-fips"))]
    fn test_create_ecc_keys_incorrect_private_mask() {
        // Load FIPS provider module from OpenSSL.
        Provider::load(None, "fips").unwrap();

        let algorithm = CryptographicAlgorithm::ECDSA;
        let private_key_attributes = Attributes {
            cryptographic_usage_mask: Some(
                CryptographicUsageMask::Sign | CryptographicUsageMask::Verify,
            ),
            ..Attributes::default()
        };
        let public_key_attributes = Attributes {
            cryptographic_usage_mask: Some(CryptographicUsageMask::Verify),
            ..Attributes::default()
        };
        let res = create_approved_ecc_key_pair(
            KeyPairIdentity {
                vendor_id: VENDOR_ID_COSMIAN,
                private_key_uid: "pubkey01",
                public_key_uid: "privkey01",
                common_attributes: Attributes::default(),
                private_key_attributes: Some(private_key_attributes),
                public_key_attributes: Some(public_key_attributes),
            },
            EcKeySpec {
                curve: RecommendedCurve::P256,
                cryptographic_algorithm: algorithm,
            },
        );

        assert!(res.is_err());
    }

    #[test]
    #[cfg(not(feature = "non-fips"))]
    fn test_create_ecc_keys_incorrect_public_mask() {
        // Load FIPS provider module from OpenSSL.
        Provider::load(None, "fips").unwrap();

        let algorithm = CryptographicAlgorithm::ECDSA;
        let private_key_attributes = Attributes {
            cryptographic_usage_mask: Some(CryptographicUsageMask::Sign),
            ..Attributes::default()
        };
        let public_key_attributes = Attributes {
            cryptographic_usage_mask: Some(CryptographicUsageMask::Sign),
            ..Attributes::default()
        };
        let res = create_approved_ecc_key_pair(
            KeyPairIdentity {
                vendor_id: VENDOR_ID_COSMIAN,
                private_key_uid: "pubkey01",
                public_key_uid: "privkey01",
                common_attributes: Attributes::default(),
                private_key_attributes: Some(private_key_attributes),
                public_key_attributes: Some(public_key_attributes),
            },
            EcKeySpec {
                curve: RecommendedCurve::P256,
                cryptographic_algorithm: algorithm,
            },
        );

        assert!(res.is_err());
    }
}
