use base64::{Engine, engine::general_purpose};
use cosmian_kmip::{
    kmip_0::kmip_types::HashingAlgorithm as KmipHash,
    kmip_2_1::{kmip_operations::Sign, kmip_types::CryptographicParameters},
};
use openssl::{
    hash::MessageDigest,
    md::Md,
    pkey::{PKey, Private},
    pkey_ctx::PkeyCtx,
    rsa::{Padding, Rsa},
    sign::{RsaPssSaltlen, Signer},
};

use crate::{
    CryptoError,
    crypto::signature_scheme::{KeyFamily, SignInput, SignatureScheme, resolve_signature_scheme},
    error::result::CryptoResult,
    openssl::hashing_algorithm_to_openssl_ref,
};

/// Whether an RSA signature may use SHA-1: never in a FIPS build (the provider forbids it).
#[cfg(not(feature = "non-fips"))]
pub(crate) const fn sha1_signatures_allowed() -> bool {
    false
}

/// Whether an RSA signature may use SHA-1 (non-FIPS build: yes).
#[cfg(feature = "non-fips")]
pub(crate) const fn sha1_signatures_allowed() -> bool {
    true
}

/// Attempt to sign a digest using an RSA private key and the provided algorithm name.
///
/// Supported algorithms:
/// - `SHA1withRSA`
/// - `SHA256withRSA`
/// - `SHA512withRSA`
/// - `SHA1withRSA/PSS`
/// - `SHA256withRSA/PSS`
/// - `SHA512withRSA/PSS`
pub fn sign_rsa_digest_with_algorithm(
    raw_private_key: &[u8],
    algorithm: &str,
    digest_b64: &str,
    rsa_pss_salt_length: Option<i32>,
) -> CryptoResult<Vec<u8>> {
    // Refuse before loading the key: SHA-1 signatures are forbidden in FIPS builds.
    if !sha1_signatures_allowed() && matches!(algorithm, "SHA1withRSA" | "SHA1withRSA/PSS") {
        return Err(CryptoError::NotSupported(
            "SHA-1 RSA signatures are not allowed in FIPS mode".to_owned(),
        ));
    }

    // Validate the DER is a loadable private key (accept PKCS#8). If it fails, try PKCS#1.
    let private_key = match PKey::private_key_from_der(raw_private_key) {
        Ok(key) => key,
        Err(_) => {
            // For already uploaded Gmail CSE wrapped private keys, need to also handle PKCS#1 format.
            PKey::from_rsa(Rsa::<Private>::private_key_from_der(raw_private_key)?).map_err(|e| {
                CryptoError::ConversionError(format!(
                    "Neither PKCS#8 nor PKCS#1 could load RSA private key: {e}"
                ))
            })?
        }
    };

    let mut ctx = PkeyCtx::new(&private_key)?;
    ctx.sign_init()?;
    let (padding, md) = match algorithm {
        "SHA1withRSA" => (Padding::PKCS1, Md::sha1()),
        "SHA256withRSA" => (Padding::PKCS1, Md::sha256()),
        "SHA512withRSA" => (Padding::PKCS1, Md::sha512()),
        "SHA1withRSA/PSS" => (Padding::PKCS1_PSS, Md::sha1()),
        "SHA256withRSA/PSS" => (Padding::PKCS1_PSS, Md::sha256()),
        "SHA512withRSA/PSS" => (Padding::PKCS1_PSS, Md::sha512()),
        _ => {
            return Err(CryptoError::Default(
                "Padding algorithm not handled.".to_owned(),
            ));
        }
    };
    // Set the digest before the padding: selecting PSS first makes the FIPS provider
    // initialise it with the (refused) SHA-1 default.
    ctx.set_signature_md(md)?;
    ctx.set_rsa_padding(padding)?;
    if padding == Padding::PKCS1_PSS {
        // Google verifies RSASSA-PSS with MGF1 digest == message digest; the FIPS provider
        // rejects the SHA-1 MGF1 it otherwise defaults to.
        ctx.set_rsa_mgf1_md(md)?;
        ctx.set_rsa_pss_saltlen(
            rsa_pss_salt_length.map_or(RsaPssSaltlen::DIGEST_LENGTH, RsaPssSaltlen::custom),
        )?;
    }

    let digest = general_purpose::STANDARD
        .decode(digest_b64)
        .map_err(|e| CryptoError::Default(e.to_string()))?;
    let allocation_size = ctx.sign(&digest, None)?;
    let mut signature = vec![0_u8; allocation_size];
    let signature_size = ctx.sign(&digest, Some(&mut *signature))?;
    if allocation_size != signature_size {
        return Err(CryptoError::Default(
            "allocation_size MUST be equal to signature_size".to_owned(),
        ));
    }
    Ok(signature)
}

/// RSASSA-PSS MGF1 hash and salt length (`None`: the digest length).
pub(crate) type PssParameters = (KmipHash, Option<i32>);

/// Split an RSA [`SignatureScheme`] into its hash and, for RSASSA-PSS, its MGF1 hash and salt
/// length (`None`: the digest length).
pub(crate) fn rsa_scheme_parts(
    scheme: SignatureScheme,
) -> CryptoResult<(KmipHash, Option<PssParameters>)> {
    match scheme {
        SignatureScheme::RsaPkcs1v15(hash) => Ok((hash, None)),
        SignatureScheme::RsaPss {
            hash,
            mgf1_hash,
            salt_len,
        } => Ok((hash, Some((mgf1_hash, salt_len)))),
        SignatureScheme::Ecdsa(_) => Err(CryptoError::NotSupported(
            "ECDSA signature scheme for an RSA key".to_owned(),
        )),
    }
}

/// Sign using RSA with KMIP `Sign` request semantics (PKCS#1 v1.5 and RSASSA-PSS).
/// The scheme follows [`resolve_signature_scheme`]; pre-digested data is signed as is.
pub fn sign_rsa_with_pkey(request: &Sign, private_key: &PKey<Private>) -> CryptoResult<Vec<u8>> {
    let no_parameters = CryptographicParameters::default();
    let params = request
        .cryptographic_parameters
        .as_ref()
        .unwrap_or(&no_parameters);
    let input = request
        .digested_data
        .as_ref()
        .map_or(SignInput::Raw, |d| SignInput::Digested { len: d.len() });
    let (hash, pss) = rsa_scheme_parts(resolve_signature_scheme(params, KeyFamily::Rsa, input)?)?;

    // OpenSSL FIPS provider forbids SHA-1 for RSA signing.
    if !sha1_signatures_allowed() && hash == KmipHash::SHA1 {
        return Err(CryptoError::Default(
            "RSA signing with SHA-1 is not supported in FIPS mode".to_owned(),
        ));
    }
    // The MGF1 hash defaults to the signature hash: SHA-1 here was requested explicitly, and the
    // FIPS provider refuses it.
    if !sha1_signatures_allowed() && pss.is_some_and(|(mgf1_hash, _)| mgf1_hash == KmipHash::SHA1) {
        return Err(CryptoError::NotSupported(
            "RSASSA-PSS with MGF1-SHA-1 is not supported in FIPS mode".to_owned(),
        ));
    }
    let digest = map_kmip_hash_to_openssl(hash)?;

    if let Some(digested_data) = &request.digested_data {
        let mut buffer = Vec::new();
        if let Some(corr) = &request.correlation_value {
            buffer.extend_from_slice(corr);
        }
        buffer.extend_from_slice(digested_data);

        let mut ctx = PkeyCtx::new(private_key)?;
        ctx.sign_init()?;
        // Set the signature digest before the padding so OpenSSL doesn't initialise RSA-PSS
        // with the SHA-1 defaults the FIPS provider refuses.
        ctx.set_signature_md(hashing_algorithm_to_openssl_ref(hash)?)?;
        if let Some((mgf1_hash, salt_len)) = pss {
            ctx.set_rsa_padding(Padding::PKCS1_PSS)?;
            // MGF1 digest is a PSS-only parameter, so set it after PSS is selected.
            ctx.set_rsa_mgf1_md(hashing_algorithm_to_openssl_ref(mgf1_hash)?)?;
            ctx.set_rsa_pss_saltlen(pss_saltlen(salt_len))?;
        } else {
            ctx.set_rsa_padding(Padding::PKCS1)?;
        }
        let mut signature = Vec::new();
        ctx.sign_to_vec(&buffer, &mut signature).map_err(|e| {
            CryptoError::Default(format!(
                "rsa prehash sign failed (hash={hash:?}, pss={}, payload_len={}): {e}",
                pss.is_some(),
                buffer.len()
            ))
        })?;
        return Ok(signature);
    }

    let mut signer = Signer::new(digest, private_key)?;
    if let Some((mgf1_hash, salt_len)) = pss {
        signer.set_rsa_padding(Padding::PKCS1_PSS)?;
        signer.set_rsa_mgf1_md(map_kmip_hash_to_openssl(mgf1_hash)?)?;
        signer.set_rsa_pss_saltlen(pss_saltlen(salt_len))?;
    }
    if let Some(corr) = &request.correlation_value {
        signer.update(corr)?;
    }
    Ok(signer.sign_oneshot_to_vec(request.data.as_deref().map_or(&[][..], |d| d.as_slice()))?)
}

/// OpenSSL RSA-PSS salt length: the digest length when unset.
pub(crate) fn pss_saltlen(salt_len: Option<i32>) -> RsaPssSaltlen {
    salt_len.map_or(RsaPssSaltlen::DIGEST_LENGTH, RsaPssSaltlen::custom)
}

/// OpenSSL digest of an RSA signature hash.
pub(crate) fn map_kmip_hash_to_openssl(kmip_hash: KmipHash) -> CryptoResult<MessageDigest> {
    Ok(match kmip_hash {
        KmipHash::SHA1 => MessageDigest::sha1(),
        KmipHash::SHA224 => MessageDigest::sha224(),
        KmipHash::SHA256 => MessageDigest::sha256(),
        KmipHash::SHA384 => MessageDigest::sha384(),
        KmipHash::SHA512 => MessageDigest::sha512(),
        KmipHash::SHA3256 => MessageDigest::sha3_256(),
        KmipHash::SHA3384 => MessageDigest::sha3_384(),
        KmipHash::SHA3512 => MessageDigest::sha3_512(),
        h => {
            return Err(CryptoError::NotSupported(format!(
                "unsupported hashing algorithm {h:?} for RSA signature"
            )));
        }
    })
}

#[cfg(test)]
mod tests {
    use cosmian_kmip::kmip_2_1::kmip_types::DigitalSignatureAlgorithm;

    use super::*;
    use crate::crypto::rsa::verify::rsa_verify;

    fn sign_twice_and_compare(sign_req: &Sign, pkey: &PKey<Private>) -> (Vec<u8>, Vec<u8>) {
        let sig1 = sign_rsa_with_pkey(sign_req, pkey).expect("first signature");
        let sig2 = sign_rsa_with_pkey(sign_req, pkey).expect("second signature");
        (sig1, sig2)
    }

    #[test]
    fn rsa_pkcs1_v15_deterministic() {
        // Generate RSA key
        let rsa = Rsa::generate(2048).unwrap_or_else(|e| panic!("rsa gen: {e}"));
        let pkey = PKey::from_rsa(rsa).unwrap_or_else(|e| panic!("pkey: {e}"));

        // Prepare Sign request for PKCS#1 v1.5 with SHA-256
        let cp = CryptographicParameters {
            digital_signature_algorithm: Some(DigitalSignatureAlgorithm::SHA256WithRSAEncryption),
            hashing_algorithm: Some(KmipHash::SHA256),
            ..Default::default()
        };
        let req = Sign {
            data: Some(b"deterministic test".to_vec().into()),
            cryptographic_parameters: Some(cp),
            ..Default::default()
        };

        let (sig1, sig2) = sign_twice_and_compare(&req, &pkey);
        assert_eq!(sig1, sig2, "RSA PKCS#1 signatures must be deterministic");
    }

    #[test]
    fn rsa_pss_zero_salt_deterministic() {
        // Generate RSA key
        let rsa = Rsa::generate(2048).unwrap_or_else(|e| panic!("rsa gen: {e}"));
        let pkey = PKey::from_rsa(rsa).unwrap_or_else(|e| panic!("pkey: {e}"));

        // RSASSA-PSS with SHA-256 and salt_length = 0 should be deterministic
        let cp = CryptographicParameters {
            digital_signature_algorithm: Some(DigitalSignatureAlgorithm::RSASSAPSS),
            hashing_algorithm: Some(KmipHash::SHA256),
            mask_generator_hashing_algorithm: Some(KmipHash::SHA256),
            salt_length: Some(0),
            ..Default::default()
        };
        let req = Sign {
            data: Some(b"deterministic PSS".to_vec().into()),
            cryptographic_parameters: Some(cp),
            ..Default::default()
        };

        let (sig1, sig2) = sign_twice_and_compare(&req, &pkey);
        assert_eq!(sig1, sig2, "RSA-PSS with zero salt must be deterministic");
    }

    #[test]
    fn rsa_pkcs1_v15_sign_prehashed_and_verify() {
        // Generate RSA key
        let rsa = Rsa::generate(2048).unwrap_or_else(|e| panic!("rsa gen: {e}"));
        let pkey = PKey::from_rsa(rsa).unwrap_or_else(|e| panic!("pkey: {e}"));

        // Compute SHA-256 digest of the message
        let message = b"rsa pkcs1 prehashed test";
        let digest = openssl::hash::hash(MessageDigest::sha256(), message).expect("digest");

        // Prepare Sign request with digested_data for PKCS#1 v1.5 + SHA256
        let cp = CryptographicParameters {
            digital_signature_algorithm: Some(DigitalSignatureAlgorithm::SHA256WithRSAEncryption),
            hashing_algorithm: Some(KmipHash::SHA256),
            ..Default::default()
        };
        let req = Sign {
            digested_data: Some(digest.to_vec()),
            cryptographic_parameters: Some(cp),
            ..Default::default()
        };

        let sig = sign_rsa_with_pkey(&req, &pkey).expect("signature");

        // Verify signature using rsa_verify helper
        let public_key = PKey::public_key_from_pem(&pkey.public_key_to_pem().unwrap()).unwrap();
        let cp_verify = CryptographicParameters {
            digital_signature_algorithm: Some(DigitalSignatureAlgorithm::SHA256WithRSAEncryption),
            hashing_algorithm: Some(KmipHash::SHA256),
            ..Default::default()
        };
        let valid = rsa_verify(&public_key, &digest, &sig, &cp_verify, true).expect("rsa_verify");
        assert_eq!(
            valid,
            cosmian_kmip::kmip_2_1::kmip_types::ValidityIndicator::Valid,
            "Signature must verify for prehashed PKCS#1 v1.5"
        );
    }

    #[test]
    #[cfg(not(feature = "non-fips"))]
    fn rsa_pss_explicit_mgf1_sha1_is_refused_in_fips() {
        let pkey = PKey::from_rsa(Rsa::generate(2048).expect("rsa gen")).expect("pkey");
        let req = Sign {
            data: Some(b"pss mgf1 sha1".to_vec().into()),
            cryptographic_parameters: Some(CryptographicParameters {
                digital_signature_algorithm: Some(DigitalSignatureAlgorithm::RSASSAPSS),
                hashing_algorithm: Some(KmipHash::SHA256),
                mask_generator_hashing_algorithm: Some(KmipHash::SHA1),
                ..Default::default()
            }),
            ..Default::default()
        };
        let err = sign_rsa_with_pkey(&req, &pkey).expect_err("MGF1-SHA-1 must be refused");
        assert!(matches!(err, CryptoError::NotSupported(_)), "{err}");
    }

    #[test]
    #[cfg(feature = "non-fips")]
    fn rsa_pss_sign_prehashed_and_verify() {
        // Generate RSA key
        let rsa = Rsa::generate(2048).unwrap_or_else(|e| panic!("rsa gen: {e}"));
        let pkey = PKey::from_rsa(rsa).unwrap_or_else(|e| panic!("pkey: {e}"));

        // Compute SHA-256 digest of the message
        let message = b"rsa pss prehashed test";
        let digest = openssl::hash::hash(MessageDigest::sha256(), message).expect("digest");

        // RSASSA-PSS with explicit hashing + MGF1 and DIGEST_LENGTH salt
        let cp = CryptographicParameters {
            digital_signature_algorithm: Some(DigitalSignatureAlgorithm::RSASSAPSS),
            hashing_algorithm: Some(KmipHash::SHA256),
            mask_generator_hashing_algorithm: Some(KmipHash::SHA256),
            ..Default::default()
        };
        let req = Sign {
            digested_data: Some(digest.to_vec()),
            cryptographic_parameters: Some(cp),
            ..Default::default()
        };

        let sig = sign_rsa_with_pkey(&req, &pkey).expect("signature");

        // Verify signature using rsa_verify helper for RSASSA-PSS
        let public_key = PKey::public_key_from_pem(&pkey.public_key_to_pem().unwrap()).unwrap();
        let cp_verify = CryptographicParameters {
            digital_signature_algorithm: Some(DigitalSignatureAlgorithm::RSASSAPSS),
            hashing_algorithm: Some(KmipHash::SHA256),
            mask_generator_hashing_algorithm: Some(KmipHash::SHA256),
            ..Default::default()
        };
        let valid = rsa_verify(&public_key, &digest, &sig, &cp_verify, true).expect("rsa_verify");
        assert_eq!(
            valid,
            cosmian_kmip::kmip_2_1::kmip_types::ValidityIndicator::Valid,
            "Signature must verify for prehashed RSASSA-PSS"
        );
    }

    #[test]
    #[cfg(feature = "non-fips")]
    fn rsa_pss_sign_raw_digest_verify() {
        // Generate RSA key
        let rsa = Rsa::generate(2048).unwrap_or_else(|e| panic!("rsa gen: {e}"));
        let pkey = PKey::from_rsa(rsa).unwrap_or_else(|e| panic!("pkey: {e}"));

        // Compute SHA-256 digest of the message
        let message = b"rsa pss raw/digest test";
        let message_digest = openssl::hash::hash(MessageDigest::sha256(), message).expect("digest");

        // RSASSA-PSS with explicit hashing + MGF1 and DIGEST_LENGTH salt
        let cp = CryptographicParameters {
            digital_signature_algorithm: Some(DigitalSignatureAlgorithm::RSASSAPSS),
            hashing_algorithm: Some(KmipHash::SHA256),
            mask_generator_hashing_algorithm: Some(KmipHash::SHA256),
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
        // Sign raw and digest data
        let sig_raw = sign_rsa_with_pkey(&req_raw, &pkey).expect("signature raw");
        let sig_digest = sign_rsa_with_pkey(&req_digest, &pkey).expect("signature digest");
        assert_ne!(
            sig_raw, sig_digest,
            "Signature raw and digest match error - non deterministic - should be different"
        );
        // Verify signature
        let public_key = PKey::public_key_from_pem(&pkey.public_key_to_pem().unwrap()).unwrap();
        let cp_verify = CryptographicParameters {
            digital_signature_algorithm: Some(DigitalSignatureAlgorithm::RSASSAPSS),
            hashing_algorithm: Some(KmipHash::SHA256),
            mask_generator_hashing_algorithm: Some(KmipHash::SHA256),
            ..Default::default()
        };
        // raw data verification - raw data, raw signature
        let valid = rsa_verify(&public_key, message, &sig_raw, &cp_verify, false)
            .expect("rsa_verify signature raw");
        assert_eq!(
            valid,
            cosmian_kmip::kmip_2_1::kmip_types::ValidityIndicator::Valid,
            "Signature raw must verify for RSASSA-PSS"
        );
        // raw data verification - raw data, digest signature
        let valid = rsa_verify(&public_key, message, &sig_digest, &cp_verify, false)
            .expect("rsa_verify signature digest");
        assert_eq!(
            valid,
            cosmian_kmip::kmip_2_1::kmip_types::ValidityIndicator::Valid,
            "Signature digest, raw data must verify for RSASSA-PSS"
        );
        // digest data verification - digest data, digest signature
        let valid = rsa_verify(&public_key, &message_digest, &sig_digest, &cp_verify, true)
            .expect("rsa_verify signature digest");
        assert_eq!(
            valid,
            cosmian_kmip::kmip_2_1::kmip_types::ValidityIndicator::Valid,
            "Signature digest must verify for prehashed RSASSA-PSS"
        );
        // digest data verification - digest data, raw signature
        let valid = rsa_verify(&public_key, &message_digest, &sig_raw, &cp_verify, true)
            .expect("rsa_verify signature digest");
        assert_eq!(
            valid,
            cosmian_kmip::kmip_2_1::kmip_types::ValidityIndicator::Valid,
            "Signature raw, digest data verify for prehashed RSASSA-PSS"
        );
    }

    /// `{PaddingMethod: PKCS1v15, HashingAlgorithm: h}` (no Digital Signature Algorithm) signs
    /// RSASSA-PKCS1-v1_5 with `h` (KMIP 2.1 §4.16): the deterministic signature equals
    /// OpenSSL's and verifies with PKCS#1 padding.
    fn assert_pkcs1v15_matches_openssl(hash: KmipHash, md: MessageDigest) {
        let pkey = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
        let message = b"the message both ends sign";
        let request = Sign {
            data: Some(message.to_vec().into()),
            cryptographic_parameters: Some(CryptographicParameters {
                padding_method: Some(cosmian_kmip::kmip_0::kmip_types::PaddingMethod::PKCS1v15),
                hashing_algorithm: Some(hash),
                ..Default::default()
            }),
            ..Default::default()
        };
        let signature = sign_rsa_with_pkey(&request, &pkey).unwrap();

        let mut signer = Signer::new(md, &pkey).unwrap();
        signer.set_rsa_padding(Padding::PKCS1).unwrap();
        assert_eq!(
            signature,
            signer.sign_oneshot_to_vec(message).unwrap(),
            "{hash:?}"
        );
        let mut verifier = openssl::sign::Verifier::new(md, &pkey).unwrap();
        verifier.set_rsa_padding(Padding::PKCS1).unwrap();
        assert!(
            verifier.verify_oneshot(&signature, message).unwrap(),
            "{hash:?}"
        );
    }

    #[test]
    fn rsa_padding_method_pkcs1v15_selects_pkcs1v15() {
        assert_pkcs1v15_matches_openssl(KmipHash::SHA256, MessageDigest::sha256());
        assert_pkcs1v15_matches_openssl(KmipHash::SHA384, MessageDigest::sha384());
        assert_pkcs1v15_matches_openssl(KmipHash::SHA512, MessageDigest::sha512());
    }

    #[test]
    #[cfg(feature = "non-fips")]
    fn rsa_padding_method_pkcs1v15_selects_pkcs1v15_sha1() {
        assert_pkcs1v15_matches_openssl(KmipHash::SHA1, MessageDigest::sha1());
    }

    /// RSA PKCS#1 v1.5 signing against NIST CAVP `SigGen15_186-3` known answers.
    #[test]
    fn test_rsa_pkcs1_sign_official_vectors() {
        #[cfg(not(feature = "non-fips"))]
        openssl::provider::Provider::load(None, "fips").unwrap();

        for v in crate::kat_vectors::rsa_pkcs1_sign_vectors().unwrap() {
            let pk = PKey::from_rsa(
                openssl::rsa::RsaPrivateKeyBuilder::new(
                    openssl::bn::BigNum::from_slice(&v.n).unwrap(),
                    openssl::bn::BigNum::from_slice(&v.e).unwrap(),
                    openssl::bn::BigNum::from_slice(&v.d).unwrap(),
                )
                .unwrap()
                .build(),
            )
            .unwrap();
            // `sign_rsa_with_pkey` selects PKCS#1 v1.5 vs PSS from the signature algorithm
            // (default RSASSA-PSS), not from `padding_method`.
            let algorithm = match v.hash {
                KmipHash::SHA224 => DigitalSignatureAlgorithm::SHA224WithRSAEncryption,
                KmipHash::SHA256 => DigitalSignatureAlgorithm::SHA256WithRSAEncryption,
                KmipHash::SHA384 => DigitalSignatureAlgorithm::SHA384WithRSAEncryption,
                KmipHash::SHA512 => DigitalSignatureAlgorithm::SHA512WithRSAEncryption,
                other => panic!("{}: unexpected CAVP hash {other:?}", v.id),
            };
            let request = Sign {
                data: Some(v.msg.clone().into()),
                cryptographic_parameters: Some(CryptographicParameters {
                    hashing_algorithm: Some(v.hash),
                    digital_signature_algorithm: Some(algorithm),
                    ..Default::default()
                }),
                ..Default::default()
            };
            assert_eq!(
                sign_rsa_with_pkey(&request, &pk).unwrap(),
                v.sig,
                "{} ({})",
                v.id,
                v.source
            );
        }
    }
}

#[cfg(all(test, not(feature = "non-fips")))]
mod fips_tests {
    use base64::{Engine, engine::general_purpose};
    use openssl::rsa::Rsa;

    use super::sign_rsa_digest_with_algorithm;
    use crate::CryptoError;

    #[test]
    fn sign_rsa_digest_sha1_rejected_in_fips() {
        let der = Rsa::generate(2048).unwrap().private_key_to_der().unwrap();
        let digest = general_purpose::STANDARD.encode([0_u8; 20]);
        for algorithm in ["SHA1withRSA", "SHA1withRSA/PSS"] {
            let err = sign_rsa_digest_with_algorithm(&der, algorithm, &digest, None).unwrap_err();
            assert!(
                matches!(&err, CryptoError::NotSupported(m) if m.contains("SHA-1")),
                "{algorithm}: {err:?}"
            );
        }
    }
}
