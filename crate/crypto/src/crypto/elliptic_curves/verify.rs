use cosmian_kmip::kmip_2_1::kmip_types::{CryptographicParameters, ValidityIndicator};
#[cfg(feature = "non-fips")]
use k256::ecdsa::{
    Signature as K256Signature, VerifyingKey as K256VerifyingKey,
    signature::hazmat::PrehashVerifier as _,
};
#[cfg(feature = "non-fips")]
use openssl::bn::BigNumContext;
use openssl::{
    hash::MessageDigest,
    pkey::{PKey, Public},
    sign::Verifier,
};

#[cfg(feature = "non-fips")]
use crate::crypto::elliptic_curves::VERIFY_256_DATA_LENGTH;
use crate::{
    crypto::{elliptic_curves::sign::ecdsa_digest, signature_scheme::SignInput},
    error::{CryptoError, result::CryptoResult},
    openssl::drain_error_queue,
};

pub fn ecdsa_verify(
    verification_key: &PKey<Public>,
    data: &[u8],
    signature: &[u8],
    crypto_params: &CryptographicParameters,
    is_digested: bool,
) -> CryptoResult<ValidityIndicator> {
    let input = if is_digested {
        SignInput::Digested { len: data.len() }
    } else {
        SignInput::Raw
    };
    let md = ecdsa_digest(crypto_params, input)?;

    if is_secp256k1_prehashed_sha256(verification_key, md, is_digested) {
        return verify_secp256k1_prehashed(verification_key, data, signature);
    }

    // For non-secp256k1 EC keys with prehashed data (P-256 included: OpenSSL is ~8x faster than
    // the pure-Rust `p256` crate), use raw EcdsaSig::verify
    // (symmetric to EcdsaSig::sign used in the sign path).  Verifier::new_without_digest
    // with verify_oneshot still applies the algorithm-default hash, so ECDSA_verify of a
    // raw digest would fail.  EcdsaSig::verify maps to ECDSA_do_verify and takes the
    // digest bytes directly without any additional hashing.
    if is_digested && let Ok(ec_key) = verification_key.ec_key() {
        // As above: a malformed `signature` (bad DER, or one OpenSSL otherwise rejects
        // during verification) must map to Invalid, not an operation error.
        let is_valid = openssl::ecdsa::EcdsaSig::from_der(signature)
            .ok()
            .and_then(|ecdsa_sig| drain_error_queue(ecdsa_sig.verify(data, &ec_key)).ok())
            .unwrap_or(false);
        return Ok(if is_valid {
            ValidityIndicator::Valid
        } else {
            ValidityIndicator::Invalid
        });
    }

    let mut verifier = if is_digested {
        Verifier::new_without_digest(verification_key)?
    } else {
        Verifier::new(md, verification_key)?
    };
    // A malformed `signature` must yield Invalid, not an operation error (see above).
    let ok = verifier.verify_oneshot(signature, data).unwrap_or(false);
    Ok(if ok {
        ValidityIndicator::Valid
    } else {
        ValidityIndicator::Invalid
    })
}

/// A prehashed SHA-256 ECDSA verification with a secp256k1 key: only non-FIPS builds serve it.
#[cfg(feature = "non-fips")]
fn is_secp256k1_prehashed_sha256(
    verification_key: &PKey<Public>,
    md: MessageDigest,
    is_digested: bool,
) -> bool {
    md == MessageDigest::sha256()
        && is_digested
        && verification_key
            .ec_key()
            .is_ok_and(|ec_key| ec_key.group().curve_name() == Some(openssl::nid::Nid::SECP256K1))
}

#[cfg(not(feature = "non-fips"))]
const fn is_secp256k1_prehashed_sha256(
    _verification_key: &PKey<Public>,
    _md: MessageDigest,
    _is_digested: bool,
) -> bool {
    false
}

/// secp256k1 (non-fips): `k256` is ~3x faster than OpenSSL and rejects high-S signatures
/// (BIP-62), which OpenSSL would accept.
#[cfg(feature = "non-fips")]
fn verify_secp256k1_prehashed(
    verification_key: &PKey<Public>,
    data: &[u8],
    signature: &[u8],
) -> CryptoResult<ValidityIndicator> {
    let ec_key = verification_key.ec_key()?;
    if data.len() != VERIFY_256_DATA_LENGTH {
        return Err(CryptoError::InvalidSize(format!(
            "SHA-256 digest for verify must be exactly {} bytes, is {} bytes.",
            VERIFY_256_DATA_LENGTH,
            data.len()
        )));
    }
    let mut ctx = BigNumContext::new()?;
    let pub_key_sec1 = ec_key.public_key().to_bytes(
        ec_key.group(),
        openssl::ec::PointConversionForm::UNCOMPRESSED,
        &mut ctx,
    )?;
    let verifying_key = K256VerifyingKey::from_sec1_bytes(&pub_key_sec1).map_err(|e| {
        CryptoError::ConversionError(format!("Verify - invalid K256 public key: {e}"))
    })?;
    // A malformed/undecodable `signature` is attacker-controlled input, not
    // a server-side error: per KMIP semantics (and PKCS#11's CKR_SIGNATURE_INVALID
    // contract), it must yield ValidityIndicator::Invalid, not propagate as Err.
    let is_valid = K256Signature::from_der(signature)
        .is_ok_and(|sig| verifying_key.verify_prehash(data, &sig).is_ok());
    Ok(if is_valid {
        ValidityIndicator::Valid
    } else {
        ValidityIndicator::Invalid
    })
}

/// Never called in a FIPS build: [`is_secp256k1_prehashed_sha256`] is always false.
#[cfg(not(feature = "non-fips"))]
fn verify_secp256k1_prehashed(
    _verification_key: &PKey<Public>,
    _data: &[u8],
    _signature: &[u8],
) -> CryptoResult<ValidityIndicator> {
    Err(CryptoError::NotSupported(
        "secp256k1 is not available in a FIPS build".to_owned(),
    ))
}

pub fn ed_verify(
    verification_key: &PKey<Public>,
    data: &[u8],
    signature: &[u8],
) -> CryptoResult<ValidityIndicator> {
    let mut verifier = Verifier::new_without_digest(verification_key)?;
    // A malformed `signature` must yield Invalid, not an operation error (see above).
    let ok = verifier.verify_oneshot(signature, data).unwrap_or(false);
    Ok(if ok {
        ValidityIndicator::Valid
    } else {
        ValidityIndicator::Invalid
    })
}

#[cfg(test)]
mod test {
    #[cfg(feature = "non-fips")]
    use {
        super::*,
        crate::crypto::elliptic_curves::operation::ecdsa_sign,
        cosmian_kmip::{
            kmip_0::kmip_types::HashingAlgorithm as KmipHash,
            kmip_2_1::{kmip_operations::Sign, kmip_types::DigitalSignatureAlgorithm},
        },
    };

    #[cfg(feature = "non-fips")]
    #[test]
    fn ecdsa_sign_verify_raw_digest_sha256() {
        let group_p256 = openssl::ec::EcGroup::from_curve_name(openssl::nid::Nid::X9_62_PRIME256V1)
            .unwrap_or_else(|e| panic!("ec group: {e}"));
        let group_k256 = openssl::ec::EcGroup::from_curve_name(openssl::nid::Nid::SECP256K1)
            .unwrap_or_else(|e| panic!("ec group: {e}"));
        let groups = vec![group_p256, group_k256];
        for group in groups {
            let ec_key =
                openssl::ec::EcKey::generate(&group).unwrap_or_else(|e| panic!("ec key gen: {e}"));
            let pkey = PKey::from_ec_key(ec_key).unwrap_or_else(|e| panic!("pkey: {e}"));

            let message = b"ecdsa raw/digest testing - both P256 and K256";
            let message_digest =
                openssl::hash::hash(MessageDigest::sha256(), message).expect("digest");

            let cp = CryptographicParameters {
                digital_signature_algorithm: Some(DigitalSignatureAlgorithm::ECDSAWithSHA256),
                ..Default::default()
            };
            let req_raw = Sign {
                data: Some(message.to_vec().into()),
                cryptographic_parameters: Some(cp.clone()),
                ..Default::default()
            };
            let req_digest = Sign {
                digested_data: Some(message_digest.to_vec()),
                cryptographic_parameters: Some(cp),
                ..Default::default()
            };

            // raw data -> sha256(raw data)
            let signature_raw = ecdsa_sign(&req_raw, &pkey).expect("ecdsa signature raw");
            // sha256 is provided
            let signature_digest = ecdsa_sign(&req_digest, &pkey).expect("ecdsa signature digest");

            // Verify signature - signature must be same raw data and digest data
            assert_eq!(
                signature_raw, signature_digest,
                "ECDSA signature must be same for raw and digest data"
            );

            // Verify signature using ecdsa_verify helper with prehashed input
            let cp_verify = CryptographicParameters {
                digital_signature_algorithm: Some(DigitalSignatureAlgorithm::ECDSAWithSHA256),
                hashing_algorithm: Some(KmipHash::SHA256),
                ..Default::default()
            };
            let public_key = PKey::public_key_from_pem(&pkey.public_key_to_pem().unwrap()).unwrap();
            let valid_raw = ecdsa_verify(
                &public_key,
                message.as_ref(),
                &signature_raw,
                &cp_verify,
                false,
            )
            .expect("ecdsa_verify raw");

            let valid_digest = ecdsa_verify(
                &public_key,
                &message_digest,
                &signature_digest,
                &cp_verify,
                true,
            )
            .expect("ecdsa_verify digest");

            assert_eq!(
                valid_raw,
                ValidityIndicator::Valid,
                "ECDSA signature must verify for raw"
            );
            assert_eq!(
                valid_digest,
                ValidityIndicator::Valid,
                "ECDSA signature must verify for digest data"
            );
        }
    }

    /// A failed prehashed ECDSA verification answers `Invalid` and leaves no error on the
    /// thread's OpenSSL error queue (#1888).
    #[test]
    fn prehashed_ecdsa_verify_drains_the_error_queue() {
        use cosmian_kmip::kmip_2_1::kmip_types::{
            CryptographicParameters, DigitalSignatureAlgorithm, ValidityIndicator,
        };
        use openssl::{
            ec::{EcGroup, EcKey},
            ecdsa::EcdsaSig,
            error::ErrorStack,
            hash::{MessageDigest, hash},
            nid::Nid,
            pkey::PKey,
        };

        use super::ecdsa_verify;

        let cases = [
            (
                Nid::X9_62_PRIME256V1,
                MessageDigest::sha256(),
                DigitalSignatureAlgorithm::ECDSAWithSHA256,
            ),
            (
                Nid::SECP384R1,
                MessageDigest::sha384(),
                DigitalSignatureAlgorithm::ECDSAWithSHA384,
            ),
        ];
        for (nid, md, algorithm) in cases {
            let group = EcGroup::from_curve_name(nid).unwrap();
            let key = EcKey::generate(&group).unwrap();
            let other = EcKey::generate(&group).unwrap();
            let public =
                PKey::from_ec_key(EcKey::from_public_key(&group, key.public_key()).unwrap())
                    .unwrap();
            let digest = hash(md, b"error queue").unwrap();
            let signature = EcdsaSig::sign(&digest, &key).unwrap().to_der().unwrap();
            let wrong_key = EcdsaSig::sign(&digest, &other).unwrap().to_der().unwrap();
            let mut flipped = signature.clone();
            *flipped.last_mut().unwrap() ^= 0x01;
            // well-formed DER, but `s` equals the group order: OpenSSL raises EC_R_BAD_SIGNATURE
            let mut order = openssl::bn::BigNum::new().unwrap();
            group
                .order(&mut order, &mut openssl::bn::BigNumContext::new().unwrap())
                .unwrap();
            let out_of_range = EcdsaSig::from_private_components(
                EcdsaSig::sign(&digest, &key)
                    .unwrap()
                    .r()
                    .to_owned()
                    .unwrap(),
                order,
            )
            .unwrap()
            .to_der()
            .unwrap();
            let params = CryptographicParameters {
                digital_signature_algorithm: Some(algorithm),
                ..Default::default()
            };
            let verify = |signature: &[u8]| {
                drop(ErrorStack::get());
                let validity = ecdsa_verify(&public, &digest, signature, &params, true).unwrap();
                assert!(
                    ErrorStack::get().errors().is_empty(),
                    "{nid:?}: OpenSSL error queue not drained"
                );
                validity
            };

            assert_eq!(verify(&signature), ValidityIndicator::Valid);
            let bad_signatures: [&[u8]; 5] =
                [&wrong_key, &flipped, &out_of_range, &signature[..8], &[]];
            for bad in bad_signatures {
                assert_eq!(verify(bad), ValidityIndicator::Invalid, "{nid:?}");
            }
        }
    }
}

#[cfg(test)]
mod official_vectors {
    use openssl::{
        bn::BigNumContext,
        ec::{EcGroup, EcKey, EcPoint},
        error::ErrorStack,
        nid::Nid,
        pkey::Id,
    };

    use super::{
        CryptoResult, CryptographicParameters, PKey, Public, ValidityIndicator, ecdsa_verify,
        ed_verify,
    };
    use crate::kat_vectors::{EcdsaVerifyGroup, EddsaGroup};

    fn curve_nid(curve: &str) -> Nid {
        match curve {
            "P-256" => Nid::X9_62_PRIME256V1,
            "P-384" => Nid::SECP384R1,
            "P-521" => Nid::SECP521R1,
            "secp256k1" => Nid::SECP256K1,
            other => panic!("unknown curve {other}"),
        }
    }

    /// Build an uncompressed-point EC public key; `Err` if the point is not on the curve.
    fn ec_public(curve: &str, point: &[u8]) -> Result<PKey<Public>, ErrorStack> {
        let group = EcGroup::from_curve_name(curve_nid(curve))?;
        let mut ctx = BigNumContext::new()?;
        let point = EcPoint::from_bytes(&group, point, &mut ctx)?;
        PKey::from_ec_key(EcKey::from_public_key(&group, &point)?)
    }

    /// A valid record must verify; an invalid one must be `Invalid` or an error.
    fn assert_verdict(
        verdict: CryptoResult<ValidityIndicator>,
        valid: bool,
        id: &str,
        source: &str,
    ) {
        if valid {
            assert_eq!(
                verdict.unwrap_or_else(|e| panic!("{id} ({source}): {e}")),
                ValidityIndicator::Valid,
                "{id} ({source})"
            );
        } else {
            assert!(
                !matches!(verdict, Ok(ValidityIndicator::Valid)),
                "{id} ({source}): invalid record verified"
            );
        }
    }

    fn check_ecdsa_groups(groups: &[EcdsaVerifyGroup]) {
        for g in groups {
            let pk = ec_public(&g.curve, &g.public);
            let params = CryptographicParameters {
                hashing_algorithm: Some(g.hash),
                ..Default::default()
            };
            for t in &g.tests {
                // An unbuildable public key (point off the curve) counts as a rejection.
                let Ok(pk) = &pk else {
                    assert!(!t.valid, "{} ({}): valid record, bad key", t.id, g.source);
                    continue;
                };
                assert_verdict(
                    ecdsa_verify(pk, &t.msg, &t.sig, &params, false),
                    t.valid,
                    &t.id,
                    &g.source,
                );
            }
        }
    }

    fn check_eddsa_groups(groups: &[EddsaGroup], id: Id) {
        for g in groups {
            let pk = PKey::public_key_from_raw_bytes(&g.public, id);
            for t in &g.tests {
                let Ok(pk) = &pk else {
                    assert!(!t.valid, "{} ({}): valid record, bad key", t.id, g.source);
                    continue;
                };
                assert_verdict(ed_verify(pk, &t.msg, &t.sig), t.valid, &t.id, &g.source);
            }
        }
    }

    #[test]
    fn test_ecdsa_verify_official_vectors() {
        #[cfg(not(feature = "non-fips"))]
        openssl::provider::Provider::load(None, "fips").unwrap();

        check_ecdsa_groups(&crate::kat_vectors::ecdsa_verify_groups().unwrap());
    }

    #[cfg(feature = "non-fips")]
    #[test]
    fn test_ecdsa_secp256k1_verify_official_vectors() {
        check_ecdsa_groups(&crate::kat_vectors::ecdsa_secp256k1_verify_groups().unwrap());
    }

    #[test]
    fn test_ed25519_official_vectors() {
        #[cfg(not(feature = "non-fips"))]
        openssl::provider::Provider::load(None, "fips").unwrap();

        check_eddsa_groups(&crate::kat_vectors::ed25519_groups().unwrap(), Id::ED25519);
    }

    #[test]
    fn test_ed448_official_vectors() {
        check_eddsa_groups(&crate::kat_vectors::ed448_groups().unwrap(), Id::ED448);
    }
}
