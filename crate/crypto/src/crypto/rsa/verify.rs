use cosmian_kmip::{
    kmip_0::kmip_types::HashingAlgorithm as KmipHash,
    kmip_2_1::kmip_types::{CryptographicParameters, ValidityIndicator},
};
use cosmian_logger::error;
use openssl::{
    pkey::{PKey, Public},
    pkey_ctx::PkeyCtx,
    rsa::Padding,
    sign::{RsaPssSaltlen, Verifier},
};

use crate::{
    crypto::{
        rsa::sign::{
            map_kmip_hash_to_openssl, pss_saltlen, rsa_scheme_parts, sha1_signatures_allowed,
        },
        signature_scheme::{KeyFamily, SignInput, resolve_signature_scheme},
    },
    error::result::CryptoResult,
    openssl::hashing_algorithm_to_openssl_ref,
};

/// Verify an RSA signature; the scheme follows [`resolve_signature_scheme`].
pub fn rsa_verify(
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
    let scheme = resolve_signature_scheme(crypto_params, KeyFamily::Rsa, input)?;
    let (hash, pss) = rsa_scheme_parts(scheme)?;
    let message_digest = map_kmip_hash_to_openssl(hash)?;

    let is_valid = if let Some((mgf1_hash, salt_len)) = pss {
        // Try primary MGF1, then fallback to SHA-1
        let try_verify = |mgf: KmipHash| -> CryptoResult<bool> {
            if is_digested {
                let mut ctx = PkeyCtx::new(verification_key)?;
                ctx.verify_init()?;
                // Set signature digest first so OpenSSL doesn't initialize PSS with SHA-1 defaults
                // (disallowed in FIPS provider).
                ctx.set_signature_md(hashing_algorithm_to_openssl_ref(hash)?)?;
                ctx.set_rsa_padding(Padding::PKCS1_PSS)?;
                ctx.set_rsa_mgf1_md(hashing_algorithm_to_openssl_ref(mgf)?)?;
                ctx.set_rsa_pss_saltlen(pss_saltlen(salt_len))?;
                match ctx.verify(data, signature) {
                    Ok(verified) => Ok(verified),
                    Err(err) => {
                        error!(
                            "Error verifying digest ({:?}) signature: {} bytes, data: {} bytes, error: {err:?}",
                            scheme,
                            signature.len(),
                            data.len()
                        );
                        Ok(false)
                    }
                }
            } else {
                let mut v = Verifier::new(message_digest, verification_key)?;
                v.set_rsa_padding(Padding::PKCS1_PSS)?;
                v.set_rsa_mgf1_md(map_kmip_hash_to_openssl(mgf)?)?;
                // No Salt Length: OpenSSL recovers it from the signature.
                if let Some(s) = salt_len {
                    v.set_rsa_pss_saltlen(RsaPssSaltlen::custom(s))?;
                }
                match v.verify_oneshot(signature, data) {
                    Ok(verified) => Ok(verified),
                    Err(err) => {
                        error!(
                            "Error verifying raw ({:?}) signature: {} bytes, data: {} bytes, error: {err:?}",
                            scheme,
                            signature.len(),
                            data.len()
                        );
                        Ok(false)
                    }
                }
            }
        };
        // Non-FIPS builds also try an MGF1 over SHA-1 (the KMIP default) when the parameters
        // do not name the MGF1 hash: an explicit one is binding.
        try_verify(mgf1_hash)?
            || (sha1_signatures_allowed()
                && crypto_params.mask_generator_hashing_algorithm.is_none()
                && mgf1_hash != KmipHash::SHA1
                && try_verify(KmipHash::SHA1)?)
    } else {
        // RSASSA-PKCS1 v1.5
        if is_digested {
            // For pre-digested data, use PkeyCtx to explicitly set the digest algorithm
            let mut ctx = PkeyCtx::new(verification_key)?;
            ctx.verify_init()?;
            ctx.set_rsa_padding(Padding::PKCS1)?;
            ctx.set_signature_md(hashing_algorithm_to_openssl_ref(hash)?)?;
            match ctx.verify(data, signature) {
                Ok(verified) => verified,
                Err(err) => {
                    error!(
                        "Error verifying digest ({:?}) signature: {} bytes, data: {} bytes, error: {err:?}",
                        scheme,
                        signature.len(),
                        data.len()
                    );
                    false
                }
            }
        } else {
            // For raw data, use high-level Verifier API
            let mut verifier = Verifier::new(message_digest, verification_key)?;
            verifier.set_rsa_padding(Padding::PKCS1)?;
            match verifier.verify_oneshot(signature, data) {
                Ok(verified) => verified,
                Err(err) => {
                    error!(
                        "Error verifying ({:?}) signature: {} bytes, data: {} bytes, error: {err:?}",
                        scheme,
                        signature.len(),
                        data.len()
                    );
                    false
                }
            }
        }
    };

    Ok(if is_valid {
        ValidityIndicator::Valid
    } else {
        ValidityIndicator::Invalid
    })
}

#[cfg(test)]
mod tests {
    use cosmian_kmip::{
        kmip_0::kmip_types::{HashingAlgorithm, PaddingMethod},
        kmip_2_1::kmip_types::{CryptographicParameters, ValidityIndicator},
    };
    use openssl::{
        bn::BigNum,
        hash::MessageDigest,
        md::{Md, MdRef},
        pkey::{PKey, Private},
        pkey_ctx::PkeyCtx,
        rsa::{Padding, Rsa},
        sign::{RsaPssSaltlen, Signer},
    };

    use super::rsa_verify;

    #[cfg(not(feature = "non-fips"))]
    fn load_fips_provider() {
        openssl::provider::Provider::load(None, "fips").unwrap();
    }

    #[cfg(feature = "non-fips")]
    const fn load_fips_provider() {}

    /// RSASSA-PSS signature of the SHA-256 `digest` with the given MGF1 hash and salt length.
    fn pss_sign_digest(
        pkey: &PKey<Private>,
        digest: &[u8],
        mgf1: &MdRef,
        salt_len: i32,
    ) -> Vec<u8> {
        let mut ctx = PkeyCtx::new(pkey).unwrap();
        ctx.sign_init().unwrap();
        ctx.set_signature_md(Md::sha256()).unwrap();
        ctx.set_rsa_padding(Padding::PKCS1_PSS).unwrap();
        ctx.set_rsa_mgf1_md(mgf1).unwrap();
        ctx.set_rsa_pss_saltlen(RsaPssSaltlen::custom(salt_len))
            .unwrap();
        let mut signature = Vec::new();
        ctx.sign_to_vec(digest, &mut signature).unwrap();
        signature
    }

    /// A prehashed RSASSA-PSS verification uses the request's Salt Length, not the digest
    /// length.
    #[test]
    fn rsa_verify_prehashed_pss_honours_salt_length() {
        let pkey = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
        let digest = openssl::hash::hash(MessageDigest::sha256(), b"salted").unwrap();
        let signature = pss_sign_digest(&pkey, &digest, Md::sha256(), 0);

        let public_key = PKey::public_key_from_der(&pkey.public_key_to_der().unwrap()).unwrap();
        let params = CryptographicParameters {
            padding_method: Some(PaddingMethod::PSS),
            hashing_algorithm: Some(HashingAlgorithm::SHA256),
            salt_length: Some(0),
            ..Default::default()
        };
        assert_eq!(
            rsa_verify(&public_key, &digest, &signature, &params, true).unwrap(),
            ValidityIndicator::Valid
        );
    }

    /// RSASSA-PSS signature of `msg` over SHA-256 with the given MGF1 hash and salt length.
    fn pss_sign(pkey: &PKey<Private>, msg: &[u8], mgf1: MessageDigest, salt_len: i32) -> Vec<u8> {
        let mut signer = Signer::new(MessageDigest::sha256(), pkey).unwrap();
        signer.set_rsa_padding(Padding::PKCS1_PSS).unwrap();
        signer.set_rsa_mgf1_md(mgf1).unwrap();
        signer
            .set_rsa_pss_saltlen(RsaPssSaltlen::custom(salt_len))
            .unwrap();
        signer.sign_oneshot_to_vec(msg).unwrap()
    }

    /// RSASSA-PSS over SHA-256 parameters with an optional MGF1 hash and salt length.
    fn pss_params(
        mgf1: Option<HashingAlgorithm>,
        salt_length: Option<i32>,
    ) -> CryptographicParameters {
        CryptographicParameters {
            padding_method: Some(PaddingMethod::PSS),
            hashing_algorithm: Some(HashingAlgorithm::SHA256),
            mask_generator_hashing_algorithm: mgf1,
            salt_length,
            ..Default::default()
        }
    }

    /// A message RSASSA-PSS verification uses the request's Salt Length when set, and
    /// recovers it from the signature when absent (issue #1834).
    #[test]
    fn rsa_verify_raw_pss_honours_salt_length() {
        load_fips_provider();
        let pkey = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
        let public_key = PKey::public_key_from_der(&pkey.public_key_to_der().unwrap()).unwrap();
        let msg = b"salted message";
        let sig32 = pss_sign(&pkey, msg, MessageDigest::sha256(), 32);
        let sig0 = pss_sign(&pkey, msg, MessageDigest::sha256(), 0);
        let verify = |sig: &[u8], salt: Option<i32>| {
            rsa_verify(&public_key, msg, sig, &pss_params(None, salt), false).unwrap()
        };

        assert_eq!(verify(&sig32, Some(32)), ValidityIndicator::Valid);
        assert_eq!(verify(&sig32, Some(20)), ValidityIndicator::Invalid);
        assert_eq!(verify(&sig32, Some(0)), ValidityIndicator::Invalid);
        // 223 exceeds the RSA-2048 / SHA-256 maximum (256 - 32 - 2 = 222): invalid, not an error
        assert_eq!(verify(&sig32, Some(223)), ValidityIndicator::Invalid);
        assert_eq!(verify(&sig32, None), ValidityIndicator::Valid);
        assert_eq!(verify(&sig0, Some(0)), ValidityIndicator::Valid);
        assert_eq!(verify(&sig0, Some(32)), ValidityIndicator::Invalid);
        assert_eq!(verify(&sig0, None), ValidityIndicator::Valid);
    }

    /// Non-FIPS: the MGF1-SHA-1 retry applies only when the request names no MGF1 hash.
    #[cfg(feature = "non-fips")]
    #[test]
    fn rsa_verify_pss_sha1_mgf1_retry_only_when_unnamed() {
        let pkey = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
        let public_key = PKey::public_key_from_der(&pkey.public_key_to_der().unwrap()).unwrap();
        let msg = b"mgf1 over sha-1";
        let raw_sig = pss_sign(&pkey, msg, MessageDigest::sha1(), 32);
        let digest = openssl::hash::hash(MessageDigest::sha256(), msg).unwrap();
        let digested_sig = pss_sign_digest(&pkey, &digest, Md::sha1(), 32);

        for (data, sig, is_digested) in [
            (&msg[..], &raw_sig, false),
            (&digest[..], &digested_sig, true),
        ] {
            let verify = |mgf1: Option<HashingAlgorithm>| {
                rsa_verify(&public_key, data, sig, &pss_params(mgf1, None), is_digested).unwrap()
            };
            assert_eq!(verify(None), ValidityIndicator::Valid, "{is_digested}");
            assert_eq!(
                verify(Some(HashingAlgorithm::SHA256)),
                ValidityIndicator::Invalid,
                "{is_digested}"
            );
            assert_eq!(
                verify(Some(HashingAlgorithm::SHA1)),
                ValidityIndicator::Valid,
                "{is_digested}"
            );
        }
    }

    /// RSA PKCS#1 v1.5 and RSASSA-PSS verification against Wycheproof and NIST ACVP vectors.
    #[test]
    fn test_rsa_verify_official_vectors() {
        load_fips_provider();

        for g in crate::kat_vectors::rsa_verify_groups().unwrap() {
            let pk = PKey::from_rsa(
                Rsa::from_public_components(
                    BigNum::from_slice(&g.n).unwrap(),
                    BigNum::from_slice(&g.e).unwrap(),
                )
                .unwrap(),
            )
            .unwrap();
            let params = CryptographicParameters {
                padding_method: Some(if g.pss {
                    PaddingMethod::PSS
                } else {
                    PaddingMethod::PKCS1v15
                }),
                hashing_algorithm: Some(g.hash),
                mask_generator_hashing_algorithm: g.pss.then_some(g.hash),
                ..Default::default()
            };
            for t in &g.tests {
                let verdict = rsa_verify(&pk, &t.msg, &t.sig, &params, false);
                if t.valid {
                    assert_eq!(
                        verdict.unwrap(),
                        ValidityIndicator::Valid,
                        "{} ({})",
                        t.id,
                        g.source
                    );
                } else {
                    assert!(
                        matches!(verdict, Err(_) | Ok(ValidityIndicator::Invalid)),
                        "{} ({})",
                        t.id,
                        g.source
                    );
                }
            }
        }
    }
}

#[cfg(test)]
mod log_tests {
    use std::{
        fmt::{Debug, Write as _},
        sync::{Arc, Mutex},
    };

    use cosmian_kmip::{
        kmip_0::kmip_types::HashingAlgorithm,
        kmip_2_1::kmip_types::{CryptographicParameters, DigitalSignatureAlgorithm},
    };
    use cosmian_logger::reexport::tracing::{
        self, Event, Metadata,
        field::{Field, Visit},
        span::{Attributes, Id, Record},
    };
    use openssl::{pkey::PKey, rsa::Rsa};

    use super::rsa_verify;

    /// Collects every event field, formatted as `tracing` would record it.
    struct Capture(Arc<Mutex<String>>);

    struct Fields<'a>(&'a mut String);

    impl Visit for Fields<'_> {
        fn record_debug(&mut self, field: &Field, value: &dyn Debug) {
            let _ = write!(self.0, "{}={value:?} ", field.name());
        }
    }

    impl tracing::Subscriber for Capture {
        fn enabled(&self, _metadata: &Metadata<'_>) -> bool {
            true
        }

        fn new_span(&self, _span: &Attributes<'_>) -> Id {
            Id::from_u64(1)
        }

        fn record(&self, _span: &Id, _values: &Record<'_>) {}

        fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

        fn event(&self, event: &Event<'_>) {
            if let Ok(mut out) = self.0.lock() {
                event.record(&mut Fields(&mut out));
                out.push('\n');
            }
        }

        fn enter(&self, _span: &Id) {}

        fn exit(&self, _span: &Id) {}
    }

    #[test]
    fn verify_error_log_has_no_signature_bytes() {
        let rsa = Rsa::generate(2048).unwrap();
        let public_key = PKey::public_key_from_pem(&rsa.public_key_to_pem().unwrap()).unwrap();
        let params = CryptographicParameters {
            digital_signature_algorithm: Some(DigitalSignatureAlgorithm::SHA256WithRSAEncryption),
            hashing_algorithm: Some(HashingAlgorithm::SHA256),
            ..Default::default()
        };
        let out = Arc::new(Mutex::new(String::new()));
        // wrong signature length: OpenSSL reports an error rather than a mismatch
        let verdict = tracing::subscriber::with_default(Capture(out.clone()), || {
            rsa_verify(&public_key, &[0xCD; 32], &[0xAB; 10], &params, true)
        });
        assert!(verdict.is_ok(), "{verdict:?}");
        let logs = out.lock().map(|l| l.clone()).unwrap_or_default();
        assert!(!logs.contains("ABABAB"), "signature bytes logged: {logs}");
        assert!(!logs.contains("CDCDCD"), "data bytes logged: {logs}");
        assert!(logs.contains("10 bytes"), "no length log: {logs}");
    }
}
