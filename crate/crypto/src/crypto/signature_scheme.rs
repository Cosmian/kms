//! Resolution of the signature scheme of a KMIP `Sign` / `Signature Verify` request.
//!
//! KMIP 2.1 §4.16: "either the Digital Signature Algorithm can be specified or the
//! Cryptographic Algorithm and Hashing Algorithm combination can be specified". The Padding
//! Method (§11.37) selects RSASSA-PKCS1-v1_5 or RSASSA-PSS when no Digital Signature
//! Algorithm is given.

use cosmian_kmip::{
    kmip_0::kmip_types::{HashingAlgorithm as KmipHash, PaddingMethod},
    kmip_2_1::kmip_types::{CryptographicParameters, DigitalSignatureAlgorithm},
};

use crate::error::{CryptoError, result::CryptoResult};

/// Family of the signing / verification key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyFamily {
    Rsa,
    Ec,
}

/// What the request signs: the message itself, or a digest of `len` bytes computed by the
/// client (`Digested Data`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignInput {
    Raw,
    Digested { len: usize },
}

/// The resolved signature scheme.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureScheme {
    RsaPkcs1v15(KmipHash),
    /// `salt_len`: `None` means the digest length.
    RsaPss {
        hash: KmipHash,
        mgf1_hash: KmipHash,
        salt_len: Option<i32>,
    },
    Ecdsa(KmipHash),
}

/// Resolve the signature scheme of `params` for a `key` of the given family.
///
/// Precedence:
/// 1. A Digital Signature Algorithm decides the scheme; a Padding Method or Hashing
///    Algorithm that contradicts it is `BadCryptographicParameters`.
/// 2. RSA, no Digital Signature Algorithm: `PSS` (or no padding) gives RSASSA-PSS,
///    `PKCS1v15` gives RSASSA-PKCS1-v1_5, any other padding is `BadCryptographicParameters`.
///    The hash is the Hashing Algorithm, else inferred from the digest length, else SHA-256.
/// 3. EC, no Digital Signature Algorithm: ECDSA with the Hashing Algorithm, else SHA-256.
/// 4. RSA: a hash fixed by the Digital Signature Algorithm or the Hashing Algorithm must match
///    the digest length. ECDSA: only an explicit Hashing Algorithm is checked (FIPS 186-5
///    truncates the digest). A mismatch is `BadCryptographicParameters`.
///
/// # Errors
/// `BadCryptographicParameters` for contradictory parameters, `NotSupported` for an
/// algorithm or hash this server cannot sign with.
pub fn resolve_signature_scheme(
    params: &CryptographicParameters,
    key: KeyFamily,
    input: SignInput,
) -> CryptoResult<SignatureScheme> {
    match key {
        KeyFamily::Rsa => resolve_rsa(params, input),
        KeyFamily::Ec => resolve_ecdsa(params, input),
    }
}

fn resolve_rsa(
    params: &CryptographicParameters,
    input: SignInput,
) -> CryptoResult<SignatureScheme> {
    // (RSASSA-PSS?, hash fixed by the Digital Signature Algorithm)
    let (pss, dsa_hash) = match params.digital_signature_algorithm {
        Some(dsa) => {
            let (pss, hash) = match dsa {
                DigitalSignatureAlgorithm::RSASSAPSS => (true, None),
                DigitalSignatureAlgorithm::SHA1WithRSAEncryption => (false, Some(KmipHash::SHA1)),
                DigitalSignatureAlgorithm::SHA224WithRSAEncryption => {
                    (false, Some(KmipHash::SHA224))
                }
                DigitalSignatureAlgorithm::SHA256WithRSAEncryption => {
                    (false, Some(KmipHash::SHA256))
                }
                DigitalSignatureAlgorithm::SHA384WithRSAEncryption => {
                    (false, Some(KmipHash::SHA384))
                }
                DigitalSignatureAlgorithm::SHA512WithRSAEncryption => {
                    (false, Some(KmipHash::SHA512))
                }
                DigitalSignatureAlgorithm::SHA3256WithRSAEncryption => {
                    (false, Some(KmipHash::SHA3256))
                }
                DigitalSignatureAlgorithm::SHA3384WithRSAEncryption => {
                    (false, Some(KmipHash::SHA3384))
                }
                DigitalSignatureAlgorithm::SHA3512WithRSAEncryption => {
                    (false, Some(KmipHash::SHA3512))
                }
                other => {
                    return Err(CryptoError::NotSupported(format!(
                        "RSA signature: digital signature algorithm not supported: {other:?}"
                    )));
                }
            };
            let implied = if pss {
                PaddingMethod::PSS
            } else {
                PaddingMethod::PKCS1v15
            };
            if let Some(padding) = params.padding_method
                && padding != implied
            {
                return Err(CryptoError::BadCryptographicParameters(format!(
                    "padding method {padding:?} contradicts digital signature algorithm {dsa:?}"
                )));
            }
            if let (Some(implied), Some(requested)) = (hash, params.hashing_algorithm)
                && implied != requested
            {
                return Err(CryptoError::BadCryptographicParameters(format!(
                    "hashing algorithm {requested:?} contradicts digital signature algorithm \
                     {dsa:?}"
                )));
            }
            (pss, hash)
        }
        None => match params.padding_method {
            None | Some(PaddingMethod::PSS) => (true, None),
            Some(PaddingMethod::PKCS1v15) => (false, None),
            Some(other) => {
                return Err(CryptoError::BadCryptographicParameters(format!(
                    "padding method {other:?} cannot be used for an RSA signature"
                )));
            }
        },
    };
    let hash = match (dsa_hash.or(params.hashing_algorithm), input) {
        (Some(hash), _) => {
            check_digest_length(hash, input)?;
            hash
        }
        (None, SignInput::Digested { len }) => hash_for_digest_length(len)?,
        (None, SignInput::Raw) => KmipHash::SHA256,
    };
    Ok(if pss {
        SignatureScheme::RsaPss {
            hash,
            mgf1_hash: params.mask_generator_hashing_algorithm.unwrap_or(hash),
            salt_len: params.salt_length,
        }
    } else {
        SignatureScheme::RsaPkcs1v15(hash)
    })
}

fn resolve_ecdsa(
    params: &CryptographicParameters,
    input: SignInput,
) -> CryptoResult<SignatureScheme> {
    let hash = match params.digital_signature_algorithm {
        Some(dsa) => {
            let implied = match dsa {
                DigitalSignatureAlgorithm::ECDSAWithSHA1 => KmipHash::SHA1,
                DigitalSignatureAlgorithm::ECDSAWithSHA224 => KmipHash::SHA224,
                DigitalSignatureAlgorithm::ECDSAWithSHA256 => KmipHash::SHA256,
                DigitalSignatureAlgorithm::ECDSAWithSHA384 => KmipHash::SHA384,
                DigitalSignatureAlgorithm::ECDSAWithSHA512 => KmipHash::SHA512,
                other => {
                    return Err(CryptoError::NotSupported(format!(
                        "ECDSA signature: digital signature algorithm not supported: {other:?}"
                    )));
                }
            };
            if let Some(requested) = params.hashing_algorithm
                && requested != implied
            {
                return Err(CryptoError::BadCryptographicParameters(format!(
                    "hashing algorithm {requested:?} contradicts digital signature algorithm \
                     {dsa:?}"
                )));
            }
            implied
        }
        None => params.hashing_algorithm.unwrap_or(KmipHash::SHA256),
    };
    if !matches!(hash, KmipHash::SHA256 | KmipHash::SHA384 | KmipHash::SHA512) {
        return Err(CryptoError::NotSupported(format!(
            "ECDSA unsupported hash: {hash:?}"
        )));
    }
    // ECDSA signs a digest of any length (FIPS 186-5 §6.4.1 truncates it): only an explicit
    // Hashing Algorithm is checked against the digest length.
    if params.hashing_algorithm.is_some() {
        check_digest_length(hash, input)?;
    }
    Ok(SignatureScheme::Ecdsa(hash))
}

/// Output length in bytes of the hashes used for signatures.
const fn hash_output_length(hash: KmipHash) -> Option<usize> {
    match hash {
        KmipHash::SHA1 => Some(20),
        KmipHash::SHA224 | KmipHash::SHA3224 => Some(28),
        KmipHash::SHA256 | KmipHash::SHA3256 => Some(32),
        KmipHash::SHA384 | KmipHash::SHA3384 => Some(48),
        KmipHash::SHA512 | KmipHash::SHA3512 => Some(64),
        _ => None,
    }
}

fn check_digest_length(hash: KmipHash, input: SignInput) -> CryptoResult<()> {
    if let SignInput::Digested { len } = input
        && let Some(expected) = hash_output_length(hash)
        && expected != len
    {
        return Err(CryptoError::BadCryptographicParameters(format!(
            "digested data is {len} bytes but {hash:?} produces {expected} bytes"
        )));
    }
    Ok(())
}

fn hash_for_digest_length(len: usize) -> CryptoResult<KmipHash> {
    Ok(match len {
        20 => KmipHash::SHA1,
        28 => KmipHash::SHA224,
        32 => KmipHash::SHA256,
        48 => KmipHash::SHA384,
        64 => KmipHash::SHA512,
        _ => {
            return Err(CryptoError::BadCryptographicParameters(format!(
                "cannot infer the hashing algorithm of {len} bytes of digested data: set \
                 Hashing Algorithm"
            )));
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn params(
        dsa: Option<DigitalSignatureAlgorithm>,
        padding: Option<PaddingMethod>,
        hash: Option<KmipHash>,
    ) -> CryptographicParameters {
        CryptographicParameters {
            digital_signature_algorithm: dsa,
            padding_method: padding,
            hashing_algorithm: hash,
            ..Default::default()
        }
    }

    fn bad(result: &CryptoResult<SignatureScheme>) -> bool {
        matches!(result, Err(CryptoError::BadCryptographicParameters(_)))
    }

    #[test]
    fn signature_scheme_rsa_precedence() {
        let pss = |hash| SignatureScheme::RsaPss {
            hash,
            mgf1_hash: hash,
            salt_len: None,
        };
        let resolve = |p, input| resolve_signature_scheme(&p, KeyFamily::Rsa, input).unwrap();
        // No parameters: RSASSA-PSS SHA-256; digest length picks the hash.
        assert_eq!(
            resolve(params(None, None, None), SignInput::Raw),
            pss(KmipHash::SHA256)
        );
        assert_eq!(
            resolve(params(None, None, None), SignInput::Digested { len: 48 }),
            pss(KmipHash::SHA384)
        );
        assert_eq!(
            resolve(params(None, None, None), SignInput::Digested { len: 28 }),
            pss(KmipHash::SHA224)
        );
        // Padding alone selects the scheme.
        assert_eq!(
            resolve(
                params(None, Some(PaddingMethod::PKCS1v15), None),
                SignInput::Raw
            ),
            SignatureScheme::RsaPkcs1v15(KmipHash::SHA256)
        );
        assert_eq!(
            resolve(
                params(None, Some(PaddingMethod::PKCS1v15), Some(KmipHash::SHA512)),
                SignInput::Raw
            ),
            SignatureScheme::RsaPkcs1v15(KmipHash::SHA512)
        );
        // The Digital Signature Algorithm decides; consistent fields are accepted.
        assert_eq!(
            resolve(
                params(
                    Some(DigitalSignatureAlgorithm::SHA384WithRSAEncryption),
                    Some(PaddingMethod::PKCS1v15),
                    Some(KmipHash::SHA384)
                ),
                SignInput::Digested { len: 48 }
            ),
            SignatureScheme::RsaPkcs1v15(KmipHash::SHA384)
        );
        // Salt length and MGF1 hash are carried for PSS.
        let p = CryptographicParameters {
            salt_length: Some(0),
            mask_generator_hashing_algorithm: Some(KmipHash::SHA512),
            ..params(Some(DigitalSignatureAlgorithm::RSASSAPSS), None, None)
        };
        assert_eq!(
            resolve(p, SignInput::Raw),
            SignatureScheme::RsaPss {
                hash: KmipHash::SHA256,
                mgf1_hash: KmipHash::SHA512,
                salt_len: Some(0)
            }
        );
    }

    #[test]
    fn signature_scheme_rsa_refusals() {
        let resolve = |p| resolve_signature_scheme(&p, KeyFamily::Rsa, SignInput::Raw);
        assert!(bad(&resolve(params(
            Some(DigitalSignatureAlgorithm::SHA256WithRSAEncryption),
            Some(PaddingMethod::PSS),
            None
        ))));
        assert!(bad(&resolve(params(
            Some(DigitalSignatureAlgorithm::RSASSAPSS),
            Some(PaddingMethod::PKCS1v15),
            None
        ))));
        assert!(bad(&resolve(params(
            Some(DigitalSignatureAlgorithm::SHA256WithRSAEncryption),
            None,
            Some(KmipHash::SHA384)
        ))));
        assert!(bad(&resolve(params(None, Some(PaddingMethod::OAEP), None))));
        assert!(bad(&resolve_signature_scheme(
            &params(None, None, Some(KmipHash::SHA384)),
            KeyFamily::Rsa,
            SignInput::Digested { len: 32 }
        )));
        assert!(bad(&resolve_signature_scheme(
            &params(None, None, None),
            KeyFamily::Rsa,
            SignInput::Digested { len: 33 }
        )));
        assert!(matches!(
            resolve(params(
                Some(DigitalSignatureAlgorithm::ECDSAWithSHA256),
                None,
                None
            )),
            Err(CryptoError::NotSupported(m)) if m.contains("not supported: ECDSAWithSHA256")
        ));
    }

    #[test]
    fn signature_scheme_ecdsa() {
        let resolve = |p, input| resolve_signature_scheme(&p, KeyFamily::Ec, input);
        assert_eq!(
            resolve(params(None, None, None), SignInput::Raw).unwrap(),
            SignatureScheme::Ecdsa(KmipHash::SHA256)
        );
        assert_eq!(
            resolve(params(None, None, Some(KmipHash::SHA384)), SignInput::Raw).unwrap(),
            SignatureScheme::Ecdsa(KmipHash::SHA384)
        );
        // Padding is meaningless for ECDSA and ignored.
        assert_eq!(
            resolve(
                params(None, Some(PaddingMethod::PSS), Some(KmipHash::SHA512)),
                SignInput::Raw
            )
            .unwrap(),
            SignatureScheme::Ecdsa(KmipHash::SHA512)
        );
        // A Digital Signature Algorithm signs a digest of any length.
        assert_eq!(
            resolve(
                params(Some(DigitalSignatureAlgorithm::ECDSAWithSHA384), None, None),
                SignInput::Digested { len: 32 }
            )
            .unwrap(),
            SignatureScheme::Ecdsa(KmipHash::SHA384)
        );
        assert!(bad(&resolve(
            params(None, None, Some(KmipHash::SHA384)),
            SignInput::Digested { len: 32 }
        )));
        assert!(bad(&resolve(
            params(
                Some(DigitalSignatureAlgorithm::ECDSAWithSHA256),
                None,
                Some(KmipHash::SHA384)
            ),
            SignInput::Raw
        )));
        assert!(matches!(
            resolve(params(None, None, Some(KmipHash::SHA1)), SignInput::Raw),
            Err(CryptoError::NotSupported(m)) if m == "ECDSA unsupported hash: SHA1"
        ));
    }
}
