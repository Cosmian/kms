use cosmian_kmip::{
    kmip_0::kmip_types::CryptographicUsageMask,
    kmip_2_1::{
        kmip_attributes::Attributes,
        kmip_data_structures::{KeyBlock, KeyMaterial, KeyValue},
        kmip_objects::{Object, ObjectType, PublicKey},
        kmip_types::{
            CryptographicAlgorithm, CryptographicDomainParameters, KeyFormatType, RecommendedCurve,
        },
    },
};
use cosmian_logger::trace;
use num_bigint_dig::{BigInt, Sign};
use openssl::{
    bn::{BigNum, BigNumContext, BigNumRef},
    dsa::Dsa,
    ec::{EcGroup, EcKey, EcPoint, PointConversionForm},
    nid::Nid,
    pkey::{Id, PKey, Public},
    rsa::Rsa,
};
#[cfg(feature = "non-fips")]
use openssl::{
    dh::Dh,
    error::ErrorStack,
    pkey::{HasParams, Params},
};
use zeroize::Zeroizing;

use super::{pqc::pqc_algorithm, private_key::default_usage_mask};
use crate::{
    crypto_bail, crypto_error,
    error::{CryptoError, result::CryptoResultHelper},
};

/// Convert a KMIP Public key to openssl `PKey<Public>`
///
/// The supported `KeyFormatType` are:
/// * PKCS1
/// * PKCS8: actually a SPKI DER (RFC 5480)
/// * `TransparentRSAPublicKey`
/// * `TransparentDSAPublicKey`
/// * `TransparentDHPublicKey` (non-FIPS): Q is optional (DHX when present, PKCS #3 DH
///   otherwise), J is ignored
/// * `TransparentECPublicKey`: only the following curves are supported:
///    * P192
///    * P224
///    * P256
///    * P384
///    * P521
///    * SECP256K1, SECP224K1, SECP192K1 (non-FIPS)
///    * BRAINPOOLP256R1, BRAINPOOLP384R1, BRAINPOOLP512R1 (non-FIPS)
///    * CURVE25519
///    * CURVE448
///    * CURVEED25519
///    * CURVEED448
///
/// For the NIST P-curves the `q_string` is expected to be the octet form (as defined in RFC5480 and used in certificates and TLS records):
/// only the content octets are present, the OCTET STRING tag and length are not included.
///
/// For the last 3 curves the `q_string` is expected to be the raw bytes of the public key.
///
/// # Arguments
///
/// * `public_key` - The KMIP Public key to convert
///
/// # Returns
///
/// * `PKey<Public>` - The openssl Public key
pub fn kmip_public_key_to_openssl(public_key: &Object) -> Result<PKey<Public>, CryptoError> {
    trace!("{}", public_key);
    let key_block = match public_key {
        Object::PublicKey(PublicKey { key_block }) => key_block,
        x => crypto_bail!("Invalid Object: {}. KMIP Public Key expected", x),
    };
    // Convert the key to the default storage format: SPKI DER (RFC 5480)
    let pk: PKey<Public> = match key_block.key_format_type {
        KeyFormatType::PKCS1 => {
            let key_bytes = key_block.pkcs_der_bytes()?;
            // parse the RSA public key to make sure it is correct
            let rsa_public_key = Rsa::public_key_from_der_pkcs1(&key_bytes)?;
            PKey::from_rsa(rsa_public_key)?
        }
        // This really is a SPKI as specified by RFC 5480
        KeyFormatType::PKCS8 | KeyFormatType::X509 => {
            let key_bytes = key_block.pkcs_der_bytes()?;
            // This key may be an RSA or EC key
            let pk = PKey::public_key_from_der(&key_bytes)?;
            // Same as the private key parse: a successful decode can leave failed provider
            // attempts on the thread's error queue, which breaks the next `SSL_read` on it.
            drop(openssl::error::ErrorStack::get());
            pk
        }
        KeyFormatType::TransparentRSAPublicKey => {
            let Some(KeyValue::Structure { key_material, .. }) = key_block.key_value.as_ref()
            else {
                return Err(CryptoError::Default(
                    "Key value not found in Transparent RSA public key".to_owned(),
                ));
            };
            match key_material {
                KeyMaterial::TransparentRSAPublicKey {
                    modulus,
                    public_exponent,
                } => {
                    trace!("Key format type: TransparentRSAPublicKey");
                    let rsa_public_key = Rsa::from_public_components(
                        BigNum::from_slice(&modulus.to_bytes_be().1)?,
                        BigNum::from_slice(&public_exponent.to_bytes_be().1)?,
                    )?;
                    trace!("Key format type: convert Rsa<Public> openssl object");
                    PKey::from_rsa(rsa_public_key)?
                }
                invalid_key_material => crypto_bail!(
                    "Invalid Transparent RSA public key material: expected \
                     TransparentRSAPublicKey but got: {} ",
                    invalid_key_material
                ),
            }
        }
        KeyFormatType::TransparentECPublicKey => {
            let Some(KeyValue::Structure { key_material, .. }) = key_block.key_value.as_ref()
            else {
                return Err(CryptoError::Default(
                    "Key value not found in transparent EC public key".to_owned(),
                ));
            };
            match key_material {
                KeyMaterial::TransparentECPublicKey {
                    recommended_curve,
                    q_string,
                } => match recommended_curve {
                    // P-CURVES
                    #[cfg(feature = "non-fips")]
                    RecommendedCurve::P192 => {
                        ec_public_key_from_point_encoding(q_string, Nid::X9_62_PRIME192V1)?
                    }
                    RecommendedCurve::P224 => {
                        ec_public_key_from_point_encoding(q_string, Nid::SECP224R1)?
                    }
                    RecommendedCurve::P256 => {
                        ec_public_key_from_point_encoding(q_string, Nid::X9_62_PRIME256V1)?
                    }
                    RecommendedCurve::P384 => {
                        ec_public_key_from_point_encoding(q_string, Nid::SECP384R1)?
                    }
                    RecommendedCurve::P521 => {
                        ec_public_key_from_point_encoding(q_string, Nid::SECP521R1)?
                    }
                    #[cfg(feature = "non-fips")]
                    RecommendedCurve::SECP256K1 => {
                        ec_public_key_from_point_encoding(q_string, Nid::SECP256K1)?
                    }
                    #[cfg(feature = "non-fips")]
                    RecommendedCurve::SECP224K1 => {
                        ec_public_key_from_point_encoding(q_string, Nid::SECP224K1)?
                    }
                    #[cfg(feature = "non-fips")]
                    RecommendedCurve::SECP192K1 => {
                        ec_public_key_from_point_encoding(q_string, Nid::SECP192K1)?
                    }
                    #[cfg(feature = "non-fips")]
                    RecommendedCurve::BRAINPOOLP256R1 => {
                        ec_public_key_from_point_encoding(q_string, Nid::BRAINPOOL_P256R1)?
                    }
                    #[cfg(feature = "non-fips")]
                    RecommendedCurve::BRAINPOOLP384R1 => {
                        ec_public_key_from_point_encoding(q_string, Nid::BRAINPOOL_P384R1)?
                    }
                    #[cfg(feature = "non-fips")]
                    RecommendedCurve::BRAINPOOLP512R1 => {
                        ec_public_key_from_point_encoding(q_string, Nid::BRAINPOOL_P512R1)?
                    }

                    RecommendedCurve::CURVE25519 => {
                        PKey::public_key_from_raw_bytes(q_string, Id::X25519)?
                    }
                    RecommendedCurve::CURVE448 => {
                        PKey::public_key_from_raw_bytes(q_string, Id::X448)?
                    }
                    RecommendedCurve::CURVEED25519 => {
                        PKey::public_key_from_raw_bytes(q_string, Id::ED25519)?
                    }
                    RecommendedCurve::CURVEED448 => {
                        PKey::public_key_from_raw_bytes(q_string, Id::ED448)?
                    }
                    unsupported_curve => {
                        crypto_bail!(
                            "Unsupported curve: {:?} for a Transparent EC Public Key",
                            unsupported_curve
                        )
                    }
                },
                _ => crypto_bail!(
                    "Invalid key material for a Transparent EC public key format: \
                     TransparentECPublicKey expected"
                ),
            }
        }
        KeyFormatType::TransparentDSAPublicKey => {
            let Some(KeyValue::Structure { key_material, .. }) = key_block.key_value.as_ref()
            else {
                return Err(CryptoError::Default(
                    "Key value not found in transparent DSA public key".to_owned(),
                ));
            };
            match key_material {
                KeyMaterial::TransparentDSAPublicKey { p, q, g, y } => {
                    trace!("Key format type: TransparentDSAPublicKey");
                    if [p, q, g, y].iter().any(|v| v.sign() != Sign::Plus) {
                        crypto_bail!(
                            "Invalid Transparent DSA public key material: p, q, g, and y must be \
                             positive integers"
                        );
                    }
                    // Convert big integers to OpenSSL BigNum; skip leading sign byte from num_bigint_dig representation
                    let p_bn = BigNum::from_slice(&p.to_bytes_be().1)?;
                    let q_bn = BigNum::from_slice(&q.to_bytes_be().1)?;
                    let g_bn = BigNum::from_slice(&g.to_bytes_be().1)?;
                    let y_bn = BigNum::from_slice(&y.to_bytes_be().1)?;
                    let dsa = Dsa::from_public_components(p_bn, q_bn, g_bn, y_bn)?;
                    PKey::from_dsa(dsa)?
                }
                invalid => crypto_bail!(
                    "Invalid Transparent DSA public key material: expected TransparentDSAPublicKey but got: {} ",
                    invalid
                ),
            }
        }
        #[cfg(feature = "non-fips")]
        KeyFormatType::TransparentDHPublicKey => {
            let Some(KeyValue::Structure {
                key_material: KeyMaterial::TransparentDHPublicKey { p, q, g, y, .. },
                ..
            }) = key_block.key_value.as_ref()
            else {
                crypto_bail!(
                    "Invalid Transparent DH public key: TransparentDHPublicKey key material \
                     expected"
                )
            };
            let y = positive_bignum(y, "Y")?;
            transparent_dh_to_openssl(p, q.as_deref(), g, |dh| dh.set_public_key(y))?
        }
        f => crypto_bail!(
            "Unsupported key format type: {f:?}, for transforming a {} to openssl",
            public_key.object_type()
        ),
    };
    Ok(pk)
}

/// An OpenSSL big number as an unsigned KMIP big integer.
pub(super) fn bigint(n: &BigNumRef) -> BigInt {
    BigInt::from_bytes_be(Sign::Plus, &n.to_vec())
}

/// A strictly positive KMIP big integer of a Transparent DH or DSA key as an OpenSSL big number.
#[cfg(feature = "non-fips")]
pub(super) fn positive_bignum(n: &BigInt, name: &str) -> Result<BigNum, CryptoError> {
    if n.sign() != Sign::Plus {
        crypto_bail!(CryptoError::BadCryptographicParameters(format!(
            "Invalid Transparent key material: {name} must be a positive integer"
        )))
    }
    // The integer may be a private value X
    Ok(BigNum::from_slice(&Zeroizing::new(n.to_bytes_be().1))?)
}

/// The largest finite-field modulus P accepted in a Transparent DH or DSA key: OpenSSL's own
/// limit (`OPENSSL_DH_MAX_MODULUS_BITS`, `OPENSSL_DSA_MAX_MODULUS_BITS`). Converting a private
/// key exponentiates modulo P, so an unbounded P would let a client stall a server worker.
#[cfg(feature = "non-fips")]
const MAX_FFC_MODULUS_BITS: usize = 10_000;

/// The modulus P of a Transparent DH or DSA key, at most [`MAX_FFC_MODULUS_BITS`] long.
#[cfg(feature = "non-fips")]
pub(super) fn ffc_modulus(p: &BigInt) -> Result<BigNum, CryptoError> {
    if p.bits() > MAX_FFC_MODULUS_BITS {
        crypto_bail!(CryptoError::BadCryptographicParameters(format!(
            "Invalid Transparent key material: P must be at most {MAX_FFC_MODULUS_BITS} bits long"
        )))
    }
    positive_bignum(p, "P")
}

/// A positive integer `n` lower than `bound`: it bounds the exponent of the conversion
/// (X < Q for DSA, X < P for DH, see FIPS 186-4 §4.5 and NIST SP 800-56A Rev. 3 §5.6.1.1).
#[cfg(feature = "non-fips")]
pub(super) fn positive_bignum_below(
    n: &BigInt,
    name: &str,
    bound: &BigInt,
    bound_name: &str,
) -> Result<BigNum, CryptoError> {
    if bound.sign() != Sign::Plus {
        crypto_bail!(CryptoError::BadCryptographicParameters(format!(
            "Invalid Transparent key material: {bound_name} must be a positive integer"
        )))
    }
    if n >= bound {
        crypto_bail!(CryptoError::BadCryptographicParameters(format!(
            "Invalid Transparent key material: {name} must be lower than {bound_name}"
        )))
    }
    positive_bignum(n, name)
}

/// The OpenSSL key of a Transparent DH key with domain parameters P, optional Q and G, whose
/// X or Y `set_key` sets. OpenSSL picks the key type: PKCS #3 DH for the safe-prime groups
/// (RFC 3526, RFC 7919) and when Q is unknown, X9.42 DHX otherwise (it knows the Q of the
/// RFC 5114 groups). J (the cofactor, (P-1)/Q) is redundant and cannot be carried by OpenSSL:
/// it is ignored.
#[cfg(feature = "non-fips")]
pub(super) fn transparent_dh_to_openssl<T: HasParams>(
    p: &BigInt,
    q: Option<&BigInt>,
    g: &BigInt,
    set_key: impl FnOnce(Dh<Params>) -> Result<Dh<T>, ErrorStack>,
) -> Result<PKey<T>, CryptoError> {
    let q = q.map(|q| positive_bignum(q, "Q")).transpose()?;
    let dh = set_key(Dh::from_pqg(ffc_modulus(p)?, q, positive_bignum(g, "G")?)?)?;
    Ok(PKey::from_dh(dh)?)
}

/// The Q of the Transparent DH form of `key`: only an X9.42 DHX key carries one. OpenSSL
/// derives a Q for a PKCS #3 DH key on a named group, which its encoding never held.
#[cfg(feature = "non-fips")]
pub(super) fn transparent_dh_q<T: HasParams>(key: &PKey<T>, dh: &Dh<T>) -> Option<Box<BigInt>> {
    if key.id() == Id::DHX {
        dh.prime_q().map(|q| Box::new(bigint(q)))
    } else {
        None
    }
}

/// Instantiate an openssl Public Key from the point (`EC_POINT`) encoding on a standardized curve
///
/// The encoding of the `ECPoint` structure is expected to be in the octet form
/// (as defined in RFC5480 and used in certificates and TLS records):
/// only the content octets are present, the OCTET STRING tag and length are not included.
/// The encoding/decoding conforms with Sec. 2.3.3/2.3.4 of the SECG SEC 1 ("Elliptic Curve Cryptography") standard.
fn ec_public_key_from_point_encoding(
    point_encoding: &[u8],
    curve_nid: Nid,
) -> Result<PKey<Public>, CryptoError> {
    let group = EcGroup::from_curve_name(curve_nid)?;
    let mut ctx = BigNumContext::new()?;
    let ec_point = EcPoint::from_bytes(&group, point_encoding, &mut ctx)?;
    let key = EcKey::from_public_key(&group, &ec_point)?;
    key.check_key()?;
    Ok(PKey::from_ec_key(key)?)
}

/// Convert an openssl public key to a KMIP public Key (`Object::PublicKey`) of the given `KeyFormatType`
pub fn openssl_public_key_to_kmip(
    public_key: &PKey<Public>,
    key_format_type: KeyFormatType,
    cryptographic_usage_mask: Option<CryptographicUsageMask>,
) -> Result<Object, CryptoError> {
    let cryptographic_usage_mask = default_usage_mask(cryptographic_usage_mask);
    let cryptographic_length = Some(i32::try_from(public_key.bits())?);
    let key_block = match key_format_type {
        KeyFormatType::PKCS1 => {
            let rsa_public_key = public_key
                .rsa()
                .context("The public key is not an openssl RSA public key")?;
            let cryptographic_length = Some(i32::try_from(rsa_public_key.size())? * 8);
            KeyBlock {
                key_format_type,
                key_value: Some(KeyValue::Structure {
                    key_material: KeyMaterial::ByteString(cosmian_kmip::SensitiveBytes::from(
                        rsa_public_key.public_key_to_der_pkcs1()?,
                    )),
                    attributes: Some(Box::new(Attributes {
                        cryptographic_algorithm: Some(CryptographicAlgorithm::RSA),
                        cryptographic_length,
                        key_format_type: Some(KeyFormatType::PKCS1),
                        object_type: Some(ObjectType::PublicKey),
                        cryptographic_usage_mask,
                        ..Attributes::default()
                    })),
                }),
                cryptographic_algorithm: Some(CryptographicAlgorithm::RSA),
                cryptographic_length,
                key_wrapping_data: None,
                key_compression_type: None,
            }
        }
        KeyFormatType::PKCS8 | KeyFormatType::X509 => {
            let spki_der = Zeroizing::from(public_key.public_key_to_der()?);
            let cryptographic_algorithm = match public_key.id() {
                Id::RSA => Some(CryptographicAlgorithm::RSA),
                Id::EC | Id::X25519 | Id::X448 => Some(CryptographicAlgorithm::ECDH),
                Id::ED25519 => Some(CryptographicAlgorithm::Ed25519),
                Id::ED448 => Some(CryptographicAlgorithm::Ed448),
                Id::DSA => Some(CryptographicAlgorithm::DSA),
                #[cfg(feature = "non-fips")]
                Id::DH | Id::DHX => Some(CryptographicAlgorithm::DH),
                _ => pqc_algorithm(public_key),
            };
            KeyBlock {
                key_format_type,
                key_value: Some(KeyValue::Structure {
                    key_material: KeyMaterial::ByteString(spki_der.into()),
                    attributes: Some(Box::new(Attributes {
                        cryptographic_algorithm,
                        cryptographic_length,
                        key_format_type: Some(key_format_type),
                        object_type: Some(ObjectType::PublicKey),
                        cryptographic_usage_mask,
                        ..Attributes::default()
                    })),
                }),
                cryptographic_algorithm,
                cryptographic_length,
                key_wrapping_data: None,
                key_compression_type: None,
            }
        }
        KeyFormatType::TransparentDSAPublicKey => {
            let dsa_public_key = public_key
                .dsa()
                .context("The public key is not an openssl DSA public key")?;
            KeyBlock {
                key_format_type,
                key_value: Some(KeyValue::Structure {
                    key_material: KeyMaterial::TransparentDSAPublicKey {
                        p: Box::new(bigint(dsa_public_key.p())),
                        q: Box::new(bigint(dsa_public_key.q())),
                        g: Box::new(bigint(dsa_public_key.g())),
                        y: Box::new(bigint(dsa_public_key.pub_key())),
                    },
                    attributes: Some(Box::new(Attributes {
                        cryptographic_algorithm: Some(CryptographicAlgorithm::DSA),
                        cryptographic_length,
                        key_format_type: Some(KeyFormatType::TransparentDSAPublicKey),
                        object_type: Some(ObjectType::PublicKey),
                        cryptographic_usage_mask,
                        ..Attributes::default()
                    })),
                }),
                cryptographic_algorithm: Some(CryptographicAlgorithm::DSA),
                cryptographic_length,
                key_wrapping_data: None,
                key_compression_type: None,
            }
        }
        #[cfg(feature = "non-fips")]
        KeyFormatType::TransparentDHPublicKey => {
            let dh = public_key
                .dh()
                .context("The public key is not an openssl DH public key")?;
            KeyBlock {
                key_format_type,
                key_value: Some(KeyValue::Structure {
                    key_material: KeyMaterial::TransparentDHPublicKey {
                        p: Box::new(bigint(dh.prime_p())),
                        q: transparent_dh_q(public_key, &dh),
                        g: Box::new(bigint(dh.generator())),
                        j: None,
                        y: Box::new(bigint(dh.public_key())),
                    },
                    attributes: Some(Box::new(Attributes {
                        cryptographic_algorithm: Some(CryptographicAlgorithm::DH),
                        cryptographic_length,
                        key_format_type: Some(KeyFormatType::TransparentDHPublicKey),
                        object_type: Some(ObjectType::PublicKey),
                        cryptographic_usage_mask,
                        ..Attributes::default()
                    })),
                }),
                cryptographic_algorithm: Some(CryptographicAlgorithm::DH),
                cryptographic_length,
                key_wrapping_data: None,
                key_compression_type: None,
            }
        }
        KeyFormatType::TransparentRSAPublicKey => {
            let rsa_public_key = public_key
                .rsa()
                .context("The public key is not an openssl RSA public key")?;
            KeyBlock {
                key_format_type,
                key_value: Some(KeyValue::Structure {
                    key_material: KeyMaterial::TransparentRSAPublicKey {
                        modulus: Box::new(bigint(rsa_public_key.n())),
                        public_exponent: Box::new(bigint(rsa_public_key.e())),
                    },
                    attributes: Some(Box::new(Attributes {
                        cryptographic_algorithm: Some(CryptographicAlgorithm::RSA),
                        cryptographic_length,
                        key_format_type: Some(KeyFormatType::TransparentRSAPublicKey),
                        object_type: Some(ObjectType::PublicKey),
                        cryptographic_usage_mask,
                        ..Attributes::default()
                    })),
                }),
                cryptographic_algorithm: Some(CryptographicAlgorithm::RSA),
                cryptographic_length,
                key_wrapping_data: None,
                key_compression_type: None,
            }
        }
        KeyFormatType::TransparentECPublicKey => {
            match public_key.id() {
                Id::EC => {
                    let ec_key = public_key
                        .ec_key()
                        .context("The public key is not an openssl EC public key")?;
                    let group = ec_key.group();
                    let mut ctx = BigNumContext::new()?;
                    // Octet form (as defined in RFC5480 and used in certificates and TLS records):
                    let point_encoding = ec_key.public_key().to_bytes(
                        group,
                        PointConversionForm::UNCOMPRESSED,
                        &mut ctx,
                    )?;
                    let recommended_curve = match group
                        .curve_name()
                        .ok_or_else(|| crypto_error!("The EC group has no curve name"))?
                    {
                        // P-CURVES
                        #[cfg(feature = "non-fips")]
                        Nid::X9_62_PRIME192V1 => RecommendedCurve::P192,
                        Nid::SECP224R1 => RecommendedCurve::P224,
                        Nid::X9_62_PRIME256V1 => RecommendedCurve::P256,
                        Nid::SECP384R1 => RecommendedCurve::P384,
                        Nid::SECP521R1 => RecommendedCurve::P521,
                        #[cfg(feature = "non-fips")]
                        Nid::SECP256K1 => RecommendedCurve::SECP256K1,
                        #[cfg(feature = "non-fips")]
                        Nid::SECP224K1 => RecommendedCurve::SECP224K1,
                        #[cfg(feature = "non-fips")]
                        Nid::SECP192K1 => RecommendedCurve::SECP192K1,
                        #[cfg(feature = "non-fips")]
                        Nid::BRAINPOOL_P256R1 => RecommendedCurve::BRAINPOOLP256R1,
                        #[cfg(feature = "non-fips")]
                        Nid::BRAINPOOL_P384R1 => RecommendedCurve::BRAINPOOLP384R1,
                        #[cfg(feature = "non-fips")]
                        Nid::BRAINPOOL_P512R1 => RecommendedCurve::BRAINPOOLP512R1,
                        unsupported_curve => {
                            crypto_bail!(
                                "Unsupported curve: {:?} for a Transparent EC Public Key",
                                unsupported_curve
                            )
                        }
                    };
                    KeyBlock {
                        key_format_type,
                        key_value: Some(KeyValue::Structure {
                            key_material: KeyMaterial::TransparentECPublicKey {
                                recommended_curve,
                                q_string: point_encoding,
                            },
                            attributes: Some(Box::new(Attributes {
                                cryptographic_algorithm: Some(CryptographicAlgorithm::ECDH),
                                cryptographic_length,
                                key_format_type: Some(KeyFormatType::TransparentECPublicKey),
                                object_type: Some(ObjectType::PublicKey),
                                cryptographic_domain_parameters: Some(
                                    CryptographicDomainParameters {
                                        recommended_curve: Some(recommended_curve),
                                        ..CryptographicDomainParameters::default()
                                    },
                                ),
                                cryptographic_usage_mask,
                                ..Attributes::default()
                            })),
                        }),
                        cryptographic_algorithm: Some(CryptographicAlgorithm::ECDH),
                        cryptographic_length,
                        key_wrapping_data: None,
                        key_compression_type: None,
                    }
                }
                Id::X25519 => {
                    let q_string = public_key.raw_public_key()?;
                    KeyBlock {
                        key_format_type,
                        key_value: Some(KeyValue::Structure {
                            key_material: KeyMaterial::TransparentECPublicKey {
                                recommended_curve: RecommendedCurve::CURVE25519,
                                q_string,
                            },
                            attributes: Some(Box::new(Attributes {
                                cryptographic_algorithm: Some(CryptographicAlgorithm::ECDH),
                                cryptographic_length,
                                key_format_type: Some(KeyFormatType::TransparentECPublicKey),
                                object_type: Some(ObjectType::PublicKey),
                                cryptographic_domain_parameters: Some(
                                    CryptographicDomainParameters {
                                        recommended_curve: Some(RecommendedCurve::CURVE25519),
                                        ..CryptographicDomainParameters::default()
                                    },
                                ),
                                cryptographic_usage_mask,
                                ..Attributes::default()
                            })),
                        }),
                        cryptographic_algorithm: Some(CryptographicAlgorithm::ECDH),
                        cryptographic_length,
                        key_wrapping_data: None,
                        key_compression_type: None,
                    }
                }
                Id::ED25519 => {
                    let q_string = public_key.raw_public_key()?;
                    KeyBlock {
                        key_format_type,
                        key_value: Some(KeyValue::Structure {
                            key_material: KeyMaterial::TransparentECPublicKey {
                                recommended_curve: RecommendedCurve::CURVEED25519,
                                q_string,
                            },
                            attributes: Some(Box::new(Attributes {
                                cryptographic_algorithm: Some(CryptographicAlgorithm::Ed25519),
                                cryptographic_length,
                                key_format_type: Some(KeyFormatType::TransparentECPublicKey),
                                object_type: Some(ObjectType::PublicKey),
                                cryptographic_domain_parameters: Some(
                                    CryptographicDomainParameters {
                                        recommended_curve: Some(RecommendedCurve::CURVEED25519),
                                        ..CryptographicDomainParameters::default()
                                    },
                                ),
                                cryptographic_usage_mask,
                                ..Attributes::default()
                            })),
                        }),
                        cryptographic_algorithm: Some(CryptographicAlgorithm::Ed25519),
                        cryptographic_length,
                        key_wrapping_data: None,
                        key_compression_type: None,
                    }
                }
                Id::X448 => {
                    let q_string = public_key.raw_public_key()?;
                    KeyBlock {
                        key_format_type,
                        key_value: Some(KeyValue::Structure {
                            key_material: KeyMaterial::TransparentECPublicKey {
                                recommended_curve: RecommendedCurve::CURVE448,
                                q_string,
                            },
                            attributes: Some(Box::new(Attributes {
                                cryptographic_algorithm: Some(CryptographicAlgorithm::ECDH),
                                cryptographic_length,
                                key_format_type: Some(KeyFormatType::TransparentECPublicKey),
                                object_type: Some(ObjectType::PublicKey),
                                cryptographic_domain_parameters: Some(
                                    CryptographicDomainParameters {
                                        recommended_curve: Some(RecommendedCurve::CURVE448),
                                        ..CryptographicDomainParameters::default()
                                    },
                                ),
                                cryptographic_usage_mask,
                                ..Attributes::default()
                            })),
                        }),
                        cryptographic_algorithm: Some(CryptographicAlgorithm::ECDH),
                        cryptographic_length,
                        key_wrapping_data: None,
                        key_compression_type: None,
                    }
                }
                Id::ED448 => {
                    let q_string = public_key.raw_public_key()?;
                    KeyBlock {
                        key_format_type,
                        key_value: Some(KeyValue::Structure {
                            key_material: KeyMaterial::TransparentECPublicKey {
                                recommended_curve: RecommendedCurve::CURVEED448,
                                q_string,
                            },
                            attributes: Some(Box::new(Attributes {
                                cryptographic_algorithm: Some(CryptographicAlgorithm::Ed448),
                                cryptographic_length,
                                key_format_type: Some(KeyFormatType::TransparentECPublicKey),
                                object_type: Some(ObjectType::PublicKey),
                                cryptographic_domain_parameters: Some(
                                    CryptographicDomainParameters {
                                        recommended_curve: Some(RecommendedCurve::CURVEED448),
                                        ..CryptographicDomainParameters::default()
                                    },
                                ),
                                cryptographic_usage_mask,
                                ..Attributes::default()
                            })),
                        }),
                        cryptographic_algorithm: Some(CryptographicAlgorithm::Ed448),
                        cryptographic_length,
                        key_wrapping_data: None,
                        key_compression_type: None,
                    }
                }
                x => {
                    crypto_bail!("Unsupported curve key id: {x:?} for a Transparent EC Public Key")
                }
            }
        }
        kft => {
            crypto_bail!("Unsupported target key format type: {kft:?}, for an openssl public key")
        }
    };

    Ok(Object::PublicKey(PublicKey { key_block }))
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "non-fips")]
    use cosmian_kmip::kmip_0::kmip_types::CryptographicUsageMask;
    #[cfg(not(feature = "non-fips"))]
    use cosmian_kmip::kmip_2_1::extra::fips::{
        FIPS_PUBLIC_ECC_MASK_SIGN_ECDH, FIPS_PUBLIC_RSA_MASK,
    };
    use cosmian_kmip::kmip_2_1::{
        kmip_data_structures::{KeyBlock, KeyMaterial, KeyValue},
        kmip_objects::{Object, PublicKey},
        kmip_types::{KeyFormatType, RecommendedCurve},
    };
    use num_bigint_dig::BigInt;
    use openssl::{
        bn::{BigNum, BigNumContext},
        dsa::Dsa,
        ec::{EcGroup, EcKey, EcPoint},
        nid::Nid,
        pkey::{Id, PKey, Public},
        rsa::Rsa,
    };

    use crate::openssl::{kmip_public_key_to_openssl, public_key::openssl_public_key_to_kmip};

    fn test_public_key_conversion_pkcs(
        public_key: &PKey<Public>,
        id: Id,
        key_size: u32,
        kft: KeyFormatType,
    ) {
        #[cfg(not(feature = "non-fips"))]
        let mask = Some(FIPS_PUBLIC_RSA_MASK);
        #[cfg(feature = "non-fips")]
        let mask = Some(CryptographicUsageMask::Unrestricted);

        // SPKI (== KMIP PKCS#8 or X.509 for public keys)
        let object = openssl_public_key_to_kmip(public_key, kft, mask).unwrap();
        let object_ = object.clone();
        let Object::PublicKey(PublicKey { key_block }) = object else {
            panic!("Invalid key block")
        };
        assert_eq!(key_block.key_format_type, kft);
        let KeyBlock {
            key_value:
                Some(KeyValue::Structure {
                    key_material: KeyMaterial::ByteString(key_value),
                    attributes: inner_attrs,
                }),
            ..
        } = key_block
        else {
            panic!("Invalid key block")
        };
        assert_eq!(
            inner_attrs.as_ref().and_then(|a| a.key_format_type),
            Some(kft)
        );
        let is_spki = matches!(kft, KeyFormatType::PKCS8 | KeyFormatType::X509);
        let public_key_ = if is_spki {
            PKey::public_key_from_der(&key_value).unwrap()
        } else {
            PKey::from_rsa(Rsa::public_key_from_der_pkcs1(&key_value).unwrap()).unwrap()
        };
        assert_eq!(public_key_.id(), id);
        assert_eq!(public_key_.bits(), key_size);
        if is_spki {
            assert_eq!(public_key_.public_key_to_der().unwrap(), key_value.to_vec());
        } else {
            assert_eq!(
                public_key_
                    .rsa()
                    .unwrap()
                    .public_key_to_der_pkcs1()
                    .unwrap(),
                key_value.to_vec()
            );
        }
        let public_key_ = kmip_public_key_to_openssl(&object_).unwrap();
        assert_eq!(public_key_.bits(), key_size);
        if is_spki {
            assert_eq!(public_key_.public_key_to_der().unwrap(), key_value.to_vec());
        } else {
            assert_eq!(
                public_key_
                    .rsa()
                    .unwrap()
                    .public_key_to_der_pkcs1()
                    .unwrap(),
                key_value.to_vec()
            );
        }
    }

    fn test_public_key_conversion_transparent_rsa(
        public_key: &PKey<Public>,
        id: Id,
        key_size: u32,
    ) {
        #[cfg(not(feature = "non-fips"))]
        let mask = Some(FIPS_PUBLIC_RSA_MASK);
        #[cfg(feature = "non-fips")]
        let mask = Some(CryptographicUsageMask::Unrestricted);

        // Transparent RSA
        let object =
            openssl_public_key_to_kmip(public_key, KeyFormatType::TransparentRSAPublicKey, mask)
                .unwrap();
        let object_ = object.clone();
        let Object::PublicKey(PublicKey { key_block }) = object else {
            panic!("Invalid key block")
        };
        let KeyBlock {
            key_value:
                Some(KeyValue::Structure {
                    key_material:
                        KeyMaterial::TransparentRSAPublicKey {
                            modulus,
                            public_exponent,
                        },
                    ..
                }),
            ..
        } = key_block
        else {
            panic!("Invalid key block")
        };
        let public_key_ = PKey::from_rsa(
            Rsa::from_public_components(
                BigNum::from_slice(&modulus.to_bytes_be().1).unwrap(),
                BigNum::from_slice(&public_exponent.to_bytes_be().1).unwrap(),
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(public_key_.id(), id);
        assert_eq!(public_key_.bits(), key_size);
        assert_eq!(
            public_key.public_key_to_der().unwrap(),
            public_key_.public_key_to_der().unwrap()
        );
        let public_key_ = kmip_public_key_to_openssl(&object_).unwrap();
        assert_eq!(public_key_.id(), id);
        assert_eq!(public_key_.bits(), key_size);
        assert_eq!(
            public_key.public_key_to_der().unwrap(),
            public_key_.public_key_to_der().unwrap()
        );
    }

    fn test_public_key_conversion_transparent_ec(
        public_key: &PKey<Public>,
        ec_group: Option<&EcGroup>,
        curve: RecommendedCurve,
        id: Id,
        key_size: u32,
    ) {
        // Transparent EC.
        #[cfg(not(feature = "non-fips"))]
        let mask = Some(FIPS_PUBLIC_ECC_MASK_SIGN_ECDH);
        #[cfg(feature = "non-fips")]
        let mask = Some(CryptographicUsageMask::Unrestricted);
        let object =
            openssl_public_key_to_kmip(public_key, KeyFormatType::TransparentECPublicKey, mask)
                .unwrap();
        let object_ = object.clone();
        let Object::PublicKey(PublicKey { key_block }) = object else {
            panic!("Invalid key block")
        };

        let KeyBlock {
            key_value:
                Some(KeyValue::Structure {
                    key_material:
                        KeyMaterial::TransparentECPublicKey {
                            q_string,
                            recommended_curve,
                        },
                    ..
                }),
            ..
        } = key_block
        else {
            panic!("Invalid key block")
        };
        assert_eq!(recommended_curve, curve);

        if id == Id::EC {
            let ec_point = EcPoint::from_bytes(
                ec_group.unwrap(),
                q_string.as_slice(),
                &mut BigNumContext::new().unwrap(),
            )
            .unwrap();
            let ec_public_key = EcKey::from_public_key(ec_group.unwrap(), &ec_point).unwrap();
            let public_key_ = PKey::from_ec_key(ec_public_key).unwrap();

            assert_eq!(public_key_.id(), id);
            assert_eq!(public_key_.bits(), key_size);
            assert_eq!(
                public_key.public_key_to_der().unwrap(),
                public_key_.public_key_to_der().unwrap()
            );
            let public_key_ = kmip_public_key_to_openssl(&object_).unwrap();
            assert_eq!(public_key_.id(), id);
            assert_eq!(public_key_.bits(), key_size);
            assert_eq!(
                public_key.public_key_to_der().unwrap(),
                public_key_.public_key_to_der().unwrap()
            );
        } else {
            let public_key_ = PKey::public_key_from_raw_bytes(&q_string, id).unwrap();
            assert_eq!(public_key_.id(), id);
            assert_eq!(public_key_.bits(), key_size);
            assert_eq!(
                public_key.raw_public_key().unwrap(),
                public_key_.raw_public_key().unwrap()
            );
            let public_key_ = kmip_public_key_to_openssl(&object_).unwrap();
            assert_eq!(public_key_.id(), id);
            assert_eq!(public_key_.bits(), key_size);
            assert_eq!(
                public_key.raw_public_key().unwrap(),
                public_key_.raw_public_key().unwrap()
            );
        }
    }

    #[test]
    fn test_conversion_rsa_public_key() {
        // Load FIPS provider module from OpenSSL.
        #[cfg(not(feature = "non-fips"))]
        openssl::provider::Provider::load(None, "fips").unwrap();

        let key_size = 2048;
        let rsa_private_key = Rsa::generate(key_size).unwrap();
        let rsa_public_key = Rsa::from_public_components(
            rsa_private_key.n().to_owned().unwrap(),
            rsa_private_key.e().to_owned().unwrap(),
        )
        .unwrap();
        let public_key = PKey::from_rsa(rsa_public_key).unwrap();

        test_public_key_conversion_pkcs(&public_key, Id::RSA, key_size, KeyFormatType::PKCS8);
        test_public_key_conversion_pkcs(&public_key, Id::RSA, key_size, KeyFormatType::X509);
        test_public_key_conversion_pkcs(&public_key, Id::RSA, key_size, KeyFormatType::PKCS1);
        test_public_key_conversion_transparent_rsa(&public_key, Id::RSA, key_size);
    }

    #[test]
    #[cfg(feature = "non-fips")]
    fn test_conversion_ec_p_192_public_key() {
        let key_size = 192;
        let ec_group = EcGroup::from_curve_name(Nid::X9_62_PRIME192V1).unwrap();
        let ec_key = EcKey::generate(&ec_group).unwrap();

        let ec_point = ec_key.public_key().to_owned(&ec_group).unwrap();
        let ec_public_key = EcKey::from_public_key(&ec_group, &ec_point).unwrap();

        let public_key = PKey::from_ec_key(ec_public_key).unwrap();

        test_public_key_conversion_pkcs(&public_key, Id::EC, key_size, KeyFormatType::PKCS8);

        test_public_key_conversion_transparent_ec(
            &public_key,
            Some(&ec_group),
            RecommendedCurve::P192,
            Id::EC,
            key_size,
        );
    }

    #[test]
    #[cfg(feature = "non-fips")]
    fn test_conversion_ec_k_256_public_key() {
        let key_size = 256;
        let ec_group = EcGroup::from_curve_name(Nid::SECP256K1).unwrap();
        let ec_key = EcKey::generate(&ec_group).unwrap();

        let ec_point = ec_key.public_key().to_owned(&ec_group).unwrap();
        let ec_public_key = EcKey::from_public_key(&ec_group, &ec_point).unwrap();

        let public_key = PKey::from_ec_key(ec_public_key).unwrap();

        test_public_key_conversion_pkcs(&public_key, Id::EC, key_size, KeyFormatType::PKCS8);

        test_public_key_conversion_transparent_ec(
            &public_key,
            Some(&ec_group),
            RecommendedCurve::SECP256K1,
            Id::EC,
            key_size,
        );
    }

    #[test]
    fn test_conversion_ec_p_224_public_key() {
        // Load FIPS provider module from OpenSSL.
        #[cfg(not(feature = "non-fips"))]
        openssl::provider::Provider::load(None, "fips").unwrap();

        let key_size = 224;
        let ec_group = EcGroup::from_curve_name(Nid::SECP224R1).unwrap();
        let ec_key = EcKey::generate(&ec_group).unwrap();

        let ec_point = ec_key.public_key().to_owned(&ec_group).unwrap();
        let ec_public_key = EcKey::from_public_key(&ec_group, &ec_point).unwrap();

        let public_key = PKey::from_ec_key(ec_public_key).unwrap();

        test_public_key_conversion_pkcs(&public_key, Id::EC, key_size, KeyFormatType::PKCS8);

        test_public_key_conversion_transparent_ec(
            &public_key,
            Some(&ec_group),
            RecommendedCurve::P224,
            Id::EC,
            key_size,
        );
    }

    #[test]
    fn test_conversion_ec_p_256_public_key() {
        // Load FIPS provider module from OpenSSL.
        #[cfg(not(feature = "non-fips"))]
        openssl::provider::Provider::load(None, "fips").unwrap();

        let key_size = 256;
        let ec_group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        let ec_key = EcKey::generate(&ec_group).unwrap();

        let ec_point = ec_key.public_key().to_owned(&ec_group).unwrap();
        let ec_public_key = EcKey::from_public_key(&ec_group, &ec_point).unwrap();

        let public_key = PKey::from_ec_key(ec_public_key).unwrap();

        test_public_key_conversion_pkcs(&public_key, Id::EC, key_size, KeyFormatType::PKCS8);
        test_public_key_conversion_pkcs(&public_key, Id::EC, key_size, KeyFormatType::X509);

        test_public_key_conversion_transparent_ec(
            &public_key,
            Some(&ec_group),
            RecommendedCurve::P256,
            Id::EC,
            key_size,
        );
    }

    #[test]
    fn test_conversion_ec_p_384_public_key() {
        // Load FIPS provider module from OpenSSL.
        #[cfg(not(feature = "non-fips"))]
        openssl::provider::Provider::load(None, "fips").unwrap();

        let key_size = 384;
        let ec_group = EcGroup::from_curve_name(Nid::SECP384R1).unwrap();
        let ec_key = EcKey::generate(&ec_group).unwrap();

        let ec_point = ec_key.public_key().to_owned(&ec_group).unwrap();
        let ec_public_key = EcKey::from_public_key(&ec_group, &ec_point).unwrap();

        let public_key = PKey::from_ec_key(ec_public_key).unwrap();

        test_public_key_conversion_pkcs(&public_key, Id::EC, key_size, KeyFormatType::PKCS8);

        test_public_key_conversion_transparent_ec(
            &public_key,
            Some(&ec_group),
            RecommendedCurve::P384,
            Id::EC,
            key_size,
        );
    }

    #[test]
    fn test_conversion_ec_p_521_public_key() {
        // Load FIPS provider module from OpenSSL.
        #[cfg(not(feature = "non-fips"))]
        openssl::provider::Provider::load(None, "fips").unwrap();

        let key_size = 521;
        let ec_group = EcGroup::from_curve_name(Nid::SECP521R1).unwrap();
        let ec_key = EcKey::generate(&ec_group).unwrap();

        let ec_point = ec_key.public_key().to_owned(&ec_group).unwrap();
        let ec_public_key = EcKey::from_public_key(&ec_group, &ec_point).unwrap();

        let public_key = PKey::from_ec_key(ec_public_key).unwrap();

        test_public_key_conversion_pkcs(&public_key, Id::EC, key_size, KeyFormatType::PKCS8);

        test_public_key_conversion_transparent_ec(
            &public_key,
            Some(&ec_group),
            RecommendedCurve::P521,
            Id::EC,
            key_size,
        );
    }

    #[test]
    #[cfg(feature = "non-fips")]
    fn test_conversion_ec_x25519_public_key() {
        let key_size = 253;
        let private_key = PKey::generate_x25519().unwrap();
        let public_key =
            PKey::public_key_from_raw_bytes(&private_key.raw_public_key().unwrap(), Id::X25519)
                .unwrap();

        test_public_key_conversion_pkcs(&public_key, Id::X25519, key_size, KeyFormatType::PKCS8);
        test_public_key_conversion_transparent_ec(
            &public_key,
            None,
            RecommendedCurve::CURVE25519,
            Id::X25519,
            key_size,
        );
    }

    #[test]
    fn test_conversion_ec_ed25519_public_key() {
        // Load FIPS provider module from OpenSSL.
        #[cfg(not(feature = "non-fips"))]
        openssl::provider::Provider::load(None, "fips").unwrap();

        let key_size = 256;
        let private_key = PKey::generate_ed25519().unwrap();
        let public_key =
            PKey::public_key_from_raw_bytes(&private_key.raw_public_key().unwrap(), Id::ED25519)
                .unwrap();

        test_public_key_conversion_pkcs(&public_key, Id::ED25519, key_size, KeyFormatType::PKCS8);
        test_public_key_conversion_transparent_ec(
            &public_key,
            None,
            RecommendedCurve::CURVEED25519,
            Id::ED25519,
            key_size,
        );
    }

    #[test]
    #[cfg(feature = "non-fips")]
    fn test_conversion_ec_x448_public_key() {
        let key_size = 448;
        let private_key = PKey::generate_x448().unwrap();
        let public_key =
            PKey::public_key_from_raw_bytes(&private_key.raw_public_key().unwrap(), Id::X448)
                .unwrap();

        test_public_key_conversion_pkcs(&public_key, Id::X448, key_size, KeyFormatType::PKCS8);
        test_public_key_conversion_transparent_ec(
            &public_key,
            None,
            RecommendedCurve::CURVE448,
            Id::X448,
            key_size,
        );
    }

    #[test]
    fn test_conversion_ec_ed448_public_key() {
        // Load FIPS provider module from OpenSSL.
        #[cfg(not(feature = "non-fips"))]
        openssl::provider::Provider::load(None, "fips").unwrap();

        let key_size = 456;
        let private_key = PKey::generate_ed448().unwrap();
        let public_key =
            PKey::public_key_from_raw_bytes(&private_key.raw_public_key().unwrap(), Id::ED448)
                .unwrap();

        test_public_key_conversion_pkcs(&public_key, Id::ED448, key_size, KeyFormatType::PKCS8);
        test_public_key_conversion_transparent_ec(
            &public_key,
            None,
            RecommendedCurve::CURVEED448,
            Id::ED448,
            key_size,
        );
    }

    #[cfg(not(feature = "non-fips"))]
    fn load_test_provider() {
        openssl::provider::Provider::load(None, "fips").unwrap();
    }

    #[cfg(feature = "non-fips")]
    fn load_test_provider() {}

    #[test]
    fn test_conversion_dsa_public_key() {
        load_test_provider();

        // Toy group (p=23, q=11, g=4, y=4^3): the conversions never validate DSA parameters.
        let bn = |v: u32| BigNum::from_u32(v).unwrap();
        let dsa = Dsa::from_public_components(bn(23), bn(11), bn(4), bn(18)).unwrap();
        let public_key = PKey::from_dsa(dsa).unwrap();

        test_public_key_conversion_pkcs(&public_key, Id::DSA, 5, KeyFormatType::PKCS8);
        test_public_key_conversion_pkcs(&public_key, Id::DSA, 5, KeyFormatType::X509);

        let object = openssl_public_key_to_kmip(
            &public_key,
            KeyFormatType::TransparentDSAPublicKey,
            Some(cosmian_kmip::kmip_0::kmip_types::CryptographicUsageMask::Verify),
        )
        .unwrap();
        let Object::PublicKey(PublicKey { ref key_block }) = object else {
            panic!("Expected PublicKey");
        };
        assert_eq!(
            key_block.key_format_type,
            KeyFormatType::TransparentDSAPublicKey
        );
        assert_eq!(
            key_block.cryptographic_algorithm,
            Some(cosmian_kmip::kmip_2_1::kmip_types::CryptographicAlgorithm::DSA)
        );
        assert_eq!(key_block.cryptographic_length, Some(5));
        let Some(KeyValue::Structure {
            key_material: KeyMaterial::TransparentDSAPublicKey { p, q, g, y },
            ..
        }) = &key_block.key_value
        else {
            panic!("Expected TransparentDSAPublicKey");
        };
        assert_eq!(
            [&**p, &**q, &**g, &**y],
            [23, 11, 4, 18].map(BigInt::from).each_ref()
        );
        let roundtrip = kmip_public_key_to_openssl(&object).unwrap();
        assert_eq!(roundtrip.id(), Id::DSA);
        assert_eq!(
            roundtrip.public_key_to_der().unwrap(),
            public_key.public_key_to_der().unwrap()
        );

        // Zero and negative components are refused before reaching OpenSSL.
        for bad in [BigInt::from(0), BigInt::from(-1)] {
            let mut invalid = object.clone();
            let Object::PublicKey(PublicKey { key_block }) = &mut invalid else {
                panic!("Expected PublicKey");
            };
            let Some(KeyValue::Structure {
                key_material: KeyMaterial::TransparentDSAPublicKey { y, .. },
                ..
            }) = key_block.key_value.as_mut()
            else {
                panic!("Expected TransparentDSAPublicKey");
            };
            **y = bad;
            let err = kmip_public_key_to_openssl(&invalid).unwrap_err();
            assert!(err.to_string().contains("positive integers"), "{err}");
        }
    }

    #[test]
    #[cfg(feature = "non-fips")]
    fn test_conversion_ec_brainpool_public_key() {
        for (nid, curve, key_size) in [
            (
                Nid::BRAINPOOL_P256R1,
                RecommendedCurve::BRAINPOOLP256R1,
                256,
            ),
            (
                Nid::BRAINPOOL_P384R1,
                RecommendedCurve::BRAINPOOLP384R1,
                384,
            ),
            (
                Nid::BRAINPOOL_P512R1,
                RecommendedCurve::BRAINPOOLP512R1,
                512,
            ),
        ] {
            let ec_group = EcGroup::from_curve_name(nid).unwrap();
            let ec_key = EcKey::generate(&ec_group).unwrap();
            let ec_point = ec_key.public_key().to_owned(&ec_group).unwrap();
            let public_key =
                PKey::from_ec_key(EcKey::from_public_key(&ec_group, &ec_point).unwrap()).unwrap();

            test_public_key_conversion_pkcs(&public_key, Id::EC, key_size, KeyFormatType::PKCS8);
            test_public_key_conversion_transparent_ec(
                &public_key,
                Some(&ec_group),
                curve,
                Id::EC,
                key_size,
            );
        }
    }

    /// The Transparent DH public key material of `object`.
    #[cfg(feature = "non-fips")]
    fn dh_public_material(object: &mut Object) -> &mut KeyMaterial {
        let Object::PublicKey(PublicKey { key_block }) = object else {
            panic!("Expected PublicKey");
        };
        let Some(KeyValue::Structure { key_material, .. }) = key_block.key_value.as_mut() else {
            panic!("Expected a key value structure");
        };
        key_material
    }

    /// A DH public key in OpenSSL: RFC 5114 §2.3 (with Q) or RFC 3526 group 14 (without Q).
    #[cfg(feature = "non-fips")]
    fn dh_public_key(with_q: bool) -> PKey<Public> {
        use openssl::dh::Dh;
        let private_key = if with_q {
            PKey::from_dhx(Dh::get_2048_256().unwrap().generate_key().unwrap()).unwrap()
        } else {
            let params = Dh::from_pqg(
                BigNum::get_rfc3526_prime_2048().unwrap(),
                None,
                BigNum::from_u32(2).unwrap(),
            )
            .unwrap();
            PKey::from_dh(params.generate_key().unwrap()).unwrap()
        };
        PKey::public_key_from_der(&private_key.public_key_to_der().unwrap()).unwrap()
    }

    #[test]
    #[cfg(feature = "non-fips")]
    fn test_conversion_transparent_dh_public_key() {
        for (with_q, id) in [(true, Id::DHX), (false, Id::DH)] {
            let public_key = dh_public_key(with_q);
            assert_eq!(public_key.id(), id);
            test_public_key_conversion_pkcs(&public_key, id, 2048, KeyFormatType::PKCS8);

            let mut object = openssl_public_key_to_kmip(
                &public_key,
                KeyFormatType::TransparentDHPublicKey,
                None,
            )
            .unwrap();
            let Object::PublicKey(PublicKey { key_block }) = &object else {
                panic!("Expected PublicKey");
            };
            assert_eq!(
                key_block.cryptographic_algorithm,
                Some(cosmian_kmip::kmip_2_1::kmip_types::CryptographicAlgorithm::DH)
            );
            assert_eq!(key_block.cryptographic_length, Some(2048));
            let dh = public_key.dh().unwrap();
            let KeyMaterial::TransparentDHPublicKey { p, q, g, j, y } =
                dh_public_material(&mut object).clone()
            else {
                panic!("Expected TransparentDHPublicKey");
            };
            assert_eq!(*p, super::bigint(dh.prime_p()));
            assert_eq!(*g, super::bigint(dh.generator()));
            assert_eq!(*y, super::bigint(dh.public_key()));
            assert_eq!(
                q.map(|q| *q),
                dh.prime_q().filter(|_| with_q).map(super::bigint),
                "only DHX keys carry Q"
            );
            assert!(j.is_none(), "J is never emitted");

            let roundtrip = kmip_public_key_to_openssl(&object).unwrap();
            assert_eq!(
                roundtrip.public_key_to_der().unwrap(),
                public_key.public_key_to_der().unwrap()
            );

            // J is accepted and ignored.
            if let KeyMaterial::TransparentDHPublicKey { j, .. } = dh_public_material(&mut object) {
                *j = Some(Box::new(BigInt::from(2)));
            }
            assert_eq!(
                kmip_public_key_to_openssl(&object)
                    .unwrap()
                    .public_key_to_der()
                    .unwrap(),
                public_key.public_key_to_der().unwrap()
            );
        }
    }

    #[test]
    #[cfg(feature = "non-fips")]
    fn test_transparent_dh_public_key_refuses_non_positive_integers() {
        let object = openssl_public_key_to_kmip(
            &dh_public_key(true),
            KeyFormatType::TransparentDHPublicKey,
            None,
        )
        .unwrap();
        for (component, bad) in [
            ("P", BigInt::from(0)),
            ("G", BigInt::from(-2)),
            ("Y", BigInt::from(0)),
            ("Y", BigInt::from(-1)),
            ("Q", BigInt::from(-1)),
        ] {
            let mut invalid = object.clone();
            let KeyMaterial::TransparentDHPublicKey { p, q, g, y, .. } =
                dh_public_material(&mut invalid)
            else {
                panic!("Expected TransparentDHPublicKey");
            };
            match component {
                "P" => **p = bad,
                "G" => **g = bad,
                "Q" => *q = Some(Box::new(bad)),
                _ => **y = bad,
            }
            let err = kmip_public_key_to_openssl(&invalid).unwrap_err();
            assert!(
                err.to_string()
                    .contains(&format!("{component} must be a positive integer")),
                "{err}"
            );
        }
    }

    #[test]
    #[cfg(feature = "non-fips")]
    fn test_transparent_dh_public_key_format_requires_dh_public_material() {
        let mut object = openssl_public_key_to_kmip(
            &dh_public_key(false),
            KeyFormatType::TransparentDHPublicKey,
            None,
        )
        .unwrap();
        let material = dh_public_material(&mut object);
        let KeyMaterial::TransparentDHPublicKey { p, q, g, j, y } = material.clone() else {
            panic!("Expected TransparentDHPublicKey");
        };
        *material = KeyMaterial::TransparentDHPrivateKey {
            p,
            q,
            g,
            j,
            x: Box::new(cosmian_kmip::SafeBigInt::from(*y)),
        };
        let err = kmip_public_key_to_openssl(&object).unwrap_err();
        assert!(
            err.to_string()
                .contains("TransparentDHPublicKey key material expected"),
            "{err}"
        );
    }
}
