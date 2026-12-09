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
    bn::{BigNum, BigNumContext},
    dsa::Dsa,
    ec::{EcGroup, EcKey, EcPoint, PointConversionForm},
    nid::Nid,
    pkey::{Id, PKey, Public},
    rsa::Rsa,
};
use zeroize::Zeroizing;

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
/// * `TransparentECPublicKey`: only the following curves are supported:
///    * P192
///    * P224
///    * P256
///    * P384
///    * P521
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
                    if p.sign() != Sign::Plus
                        || q.sign() != Sign::Plus
                        || g.sign() != Sign::Plus
                        || y.sign() != Sign::Plus
                    {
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
        f => crypto_bail!(
            "Unsupported key format type: {f:?}, for transforming a {} to openssl",
            public_key.object_type()
        ),
    };
    Ok(pk)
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
    #[cfg(feature = "non-fips")]
    // When not in FIPS mode, None defaults to Unrestricted.
    let cryptographic_usage_mask = if cryptographic_usage_mask.is_none() {
        Some(CryptographicUsageMask::Unrestricted)
    } else {
        cryptographic_usage_mask
    };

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
                _ => None,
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
                        p: Box::new(BigInt::from_bytes_be(
                            Sign::Plus,
                            &dsa_public_key.p().to_vec(),
                        )),
                        q: Box::new(BigInt::from_bytes_be(
                            Sign::Plus,
                            &dsa_public_key.q().to_vec(),
                        )),
                        g: Box::new(BigInt::from_bytes_be(
                            Sign::Plus,
                            &dsa_public_key.g().to_vec(),
                        )),
                        y: Box::new(BigInt::from_bytes_be(
                            Sign::Plus,
                            &dsa_public_key.pub_key().to_vec(),
                        )),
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
        KeyFormatType::TransparentRSAPublicKey => {
            let rsa_public_key = public_key
                .rsa()
                .context("The public key is not an openssl RSA public key")?;
            KeyBlock {
                key_format_type,
                key_value: Some(KeyValue::Structure {
                    key_material: KeyMaterial::TransparentRSAPublicKey {
                        modulus: Box::new(BigInt::from_bytes_be(
                            Sign::Plus,
                            &rsa_public_key.n().to_vec(),
                        )),
                        public_exponent: Box::new(BigInt::from_bytes_be(
                            Sign::Plus,
                            &rsa_public_key.e().to_vec(),
                        )),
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
    use num_bigint_dig::{BigInt, Sign};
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

    #[test]
    fn test_conversion_dsa_public_key() {
        #[cfg(not(feature = "non-fips"))]
        openssl::provider::Provider::load(None, "fips").unwrap();

        let p_bytes = hex::decode(
            "00e237c55261ed6c66763b8df8dfef6a7c3d5288f98053771caba8ca7d0220847b35528eb7b5c0d45d4d\
             70cf6381802fd43caeca13f6b6dff89843a752082e5e6b243205f70b4a844bd5db3879dbe8ba1affaa50\
             97814f754f692116c3ef623bd5410539c7ec44b23cfc05ffa268f45743237b6ee06ddde412a81d8db913\
             76cccaecf5ea64a67d7121b48c266b614104ff776bb1f6b42cab8154359c6f8b1ffdff581003f2418c80\
             e532ff81021074f32c696c68364fe4fccc828e4e543c2758bad5aa5410c9f32b4cbd41711bedc05ee0d1\
             0a13d8508e865833279256b96834b4404c050aaeeaed379fc535536810544776f6288e1f8f641a0e9bfee\
             44c23c05b",
        )
        .unwrap();
        let q_bytes =
            hex::decode("0085483f00d8a5993e75359f8785c2d4bb2790f12ca5452dea15d04a69").unwrap();
        let g_bytes = hex::decode(
            "008767bf3788afc1452cd1340456e5862e6e57b6dc1634c8fed4f49fd6a49c804c4181d544598e00598d\
             e166df882a57ee130f05f91f2f5298f0307ba4aab34e6c5a1a3ee6a80512f69094d4c092f256cc4592d6\
             958bb549bcde5129675a3b54f0fe4594da1cc91f8c115e5a875345cb757fc1dd8b01a2b231099c1907f0\
             a5b32950e90d66cda6834de2300f5c02313a4d48df2716a3f932d9c2c6b724f2ed4ee02490419536f08b\
             bef0e69650b93c46e34233cf36703db9f902c657817f6504a606ce739aa0cb50a21435929c73f6244741\
             3445a681b6569e9dae2b888d01319148fa6bfa694eacbbfdb419eca16a053225f7e00e46ee1bcd261a3e\
             43b5651c98",
        )
        .unwrap();
        let y_bytes = hex::decode(
            "199467a820acd6b7e5189fcad9adc511f9dfca949fb16ecc940b6fae0b5ea28980be8d3a2019e26a315c\
             9f8a615b824601e59641bf3c25383f0731ca43d833ddf7030bb096a455cb99514c90840c4a3e2053189b\
             0c93d36270e31bc47e58e63f8db65ddde4306781a2a851abfba3037035c1ecf6e8a5bba732bd87dc2a90\
             ce9b2e28312fd77f72e479db539920a18f507c5b92419d965c50fbe7d3ac699a9aad2d8f2295317ef0b0\
             ec383107f60eec65283b775c9cab17ff97d80506d731eecee8af238c34751d593dd027d744ec96a5b8f1\
             8c30036a7390e4cfa421a5d6d8e347883094a45cd7042d8c69776256c9e8a9e30605f9dda7dbf4e02e75\
             e4dcff1a",
        )
        .unwrap();
        let dsa = Dsa::from_public_components(
            BigNum::from_slice(&p_bytes).unwrap(),
            BigNum::from_slice(&q_bytes).unwrap(),
            BigNum::from_slice(&g_bytes).unwrap(),
            BigNum::from_slice(&y_bytes).unwrap(),
        )
        .unwrap();
        let public_key = PKey::from_dsa(dsa).unwrap();

        test_public_key_conversion_pkcs(&public_key, Id::DSA, 2048, KeyFormatType::PKCS8);
        test_public_key_conversion_pkcs(&public_key, Id::DSA, 2048, KeyFormatType::X509);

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
        assert_eq!(key_block.cryptographic_length, Some(2048));
        let Some(KeyValue::Structure {
            key_material: KeyMaterial::TransparentDSAPublicKey { p, q, g, y },
            attributes: inner_attrs,
        }) = &key_block.key_value
        else {
            panic!("Expected TransparentDSAPublicKey");
        };
        assert_eq!(**p, BigInt::from_bytes_be(Sign::Plus, &p_bytes));
        assert_eq!(**q, BigInt::from_bytes_be(Sign::Plus, &q_bytes));
        assert_eq!(**g, BigInt::from_bytes_be(Sign::Plus, &g_bytes));
        assert_eq!(**y, BigInt::from_bytes_be(Sign::Plus, &y_bytes));
        assert_eq!(
            inner_attrs.as_ref().and_then(|a| a.key_format_type),
            Some(KeyFormatType::TransparentDSAPublicKey)
        );
        let roundtrip = kmip_public_key_to_openssl(&object).unwrap();
        assert_eq!(roundtrip.id(), Id::DSA);
        assert_eq!(
            roundtrip.public_key_to_der().unwrap(),
            public_key.public_key_to_der().unwrap()
        );
    }
}
