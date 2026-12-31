//! Finite-field cryptography (FFC) key pairs: DSA (FIPS 186-4) and Diffie-Hellman
//! (PKCS #3 / ANSI X9.42). Not FIPS 140-3 compliant.
//!
//! Both key pairs are stored as PKCS#8 (private) and SPKI (public) DER.

use cosmian_kmip::{
    kmip_0::kmip_types::{CryptographicUsageMask, HashingAlgorithm},
    kmip_2_1::{
        kmip_operations::Sign,
        kmip_types::{
            CryptographicAlgorithm, CryptographicParameters, DigitalSignatureAlgorithm,
            KeyFormatType, ValidityIndicator,
        },
    },
};
use cosmian_logger::debug;
use openssl::{
    bn::BigNum,
    derive::Deriver,
    dh::Dh,
    dsa::Dsa,
    hash::MessageDigest,
    pkey::{PKey, Private, Public},
    pkey_ctx::PkeyCtx,
    sign::{Signer, Verifier},
};
use zeroize::Zeroizing;

use crate::{
    crypto::{DerKeyMaterial, DerKeyPolicy, KeyPair, KeyPairIdentity, create_der_key_pair},
    crypto_bail,
    error::CryptoError,
};

/// Generate a DSA key pair (FIPS 186-4) with fresh domain parameters of the
/// `common_attributes.cryptographic_length` bits of the identity.
///
/// The caller validates the length; it is required here.
///
/// # Errors
/// The length is missing or invalid, or OpenSSL fails to generate or encode the key.
pub fn create_dsa_key_pair(identity: KeyPairIdentity<'_>) -> Result<KeyPair, CryptoError> {
    let bits = requested_bits(&identity, "DSA")?;
    let private_key = PKey::from_dsa(Dsa::generate(bits)?)?;
    der_key_pair(
        identity,
        &private_key,
        DerKeyPolicy {
            cryptographic_algorithm: CryptographicAlgorithm::DSA,
            private_key_usage_mask: CryptographicUsageMask::Sign,
            public_key_usage_mask: CryptographicUsageMask::Verify,
        },
    )
}

/// Generate a Diffie-Hellman key pair on the RFC 3526 MODP group (generator 2) of the
/// `common_attributes.cryptographic_length` bits of the identity: 2048 (group 14),
/// 3072 (group 15) or 4096 (group 16). These safe-prime groups are approved by
/// NIST SP 800-56A Rev. 3 Appendix D.
///
/// # Errors
/// The length is missing or not one of these groups, or OpenSSL fails to generate the key.
pub fn create_dh_key_pair(identity: KeyPairIdentity<'_>) -> Result<KeyPair, CryptoError> {
    let prime = match requested_bits(&identity, "DH")? {
        2048 => BigNum::get_rfc3526_prime_2048()?,
        3072 => BigNum::get_rfc3526_prime_3072()?,
        4096 => BigNum::get_rfc3526_prime_4096()?,
        other => crypto_bail!(CryptoError::InvalidSize(format!(
            "DH key pairs are generated on the RFC 3526 groups of 2048, 3072 or 4096 bits, not \
             {other} bits"
        ))),
    };
    let dh = Dh::from_pqg(prime, None, BigNum::from_u32(2)?)?.generate_key()?;
    der_key_pair(
        identity,
        &PKey::from_dh(dh)?,
        DerKeyPolicy {
            cryptographic_algorithm: CryptographicAlgorithm::DH,
            private_key_usage_mask: CryptographicUsageMask::KeyAgreement,
            public_key_usage_mask: CryptographicUsageMask::KeyAgreement,
        },
    )
}

/// The digest of a DSA signature: the Digital Signature Algorithm (`DSAWithSHA224`,
/// `DSAWithSHA256`), else the Hashing Algorithm (SHA-224, SHA-256, SHA-384 or SHA-512), else
/// SHA-256. SHA-1 is refused (NIST SP 800-131A Rev. 2 §9 disallows it for signature generation).
fn dsa_digest(params: &CryptographicParameters) -> Result<MessageDigest, CryptoError> {
    let implied = match params.digital_signature_algorithm {
        None => None,
        Some(DigitalSignatureAlgorithm::DSAWithSHA224) => Some(HashingAlgorithm::SHA224),
        Some(DigitalSignatureAlgorithm::DSAWithSHA256) => Some(HashingAlgorithm::SHA256),
        Some(other) => crypto_bail!(CryptoError::NotSupported(format!(
            "DSA signature: digital signature algorithm not supported: {other:?}"
        ))),
    };
    if let (Some(implied), Some(requested)) = (implied, params.hashing_algorithm)
        && implied != requested
    {
        crypto_bail!(CryptoError::BadCryptographicParameters(format!(
            "hashing algorithm {requested:?} contradicts the {implied:?} of the DSA digital \
             signature algorithm"
        )));
    }
    match implied
        .or(params.hashing_algorithm)
        .unwrap_or(HashingAlgorithm::SHA256)
    {
        HashingAlgorithm::SHA224 => Ok(MessageDigest::sha224()),
        HashingAlgorithm::SHA256 => Ok(MessageDigest::sha256()),
        HashingAlgorithm::SHA384 => Ok(MessageDigest::sha384()),
        HashingAlgorithm::SHA512 => Ok(MessageDigest::sha512()),
        other => crypto_bail!(CryptoError::NotSupported(format!(
            "DSA signature: unsupported hash: {other:?}"
        ))),
    }
}

/// A Digested Data signed or verified with an explicit hash must have the hash length; without
/// one, DSA truncates the digest to the bit length of Q (FIPS 186-4 §4.6).
fn check_dsa_digest_length(
    params: &CryptographicParameters,
    digest: MessageDigest,
    len: usize,
) -> Result<(), CryptoError> {
    let explicit =
        params.digital_signature_algorithm.is_some() || params.hashing_algorithm.is_some();
    if explicit && len != digest.size() {
        crypto_bail!(CryptoError::BadCryptographicParameters(format!(
            "DSA signature: the digested data is {len} bytes, the hash produces {} bytes",
            digest.size()
        )));
    }
    Ok(())
}

/// Sign the Data (hashed with [`dsa_digest`]) or the Digested Data of `request` with a DSA
/// private key. The signature is the DER `Dss-Sig-Value` of RFC 3279 §2.2.2.
///
/// # Errors
/// Unsupported or contradictory parameters, a digest of the wrong length, or an OpenSSL failure.
pub fn dsa_sign(request: &Sign, private_key: &PKey<Private>) -> Result<Vec<u8>, CryptoError> {
    let no_parameters = CryptographicParameters::default();
    let params = request
        .cryptographic_parameters
        .as_ref()
        .unwrap_or(&no_parameters);
    let digest = dsa_digest(params)?;
    if let Some(digested_data) = &request.digested_data {
        check_dsa_digest_length(params, digest, digested_data.len())?;
        // No signature digest on the context: the input is signed as is, never hashed again
        let mut ctx = PkeyCtx::new(private_key)?;
        ctx.sign_init()?;
        let mut signature = Vec::new();
        ctx.sign_to_vec(digested_data, &mut signature)?;
        return Ok(signature);
    }
    let data = request.data.as_ref().map_or(&[][..], |d| d.as_ref());
    Ok(Signer::new(digest, private_key)?.sign_oneshot_to_vec(data)?)
}

/// Verify a DSA `signature` of `data` (a digest when `is_digested`). A malformed signature is
/// `Invalid`, not an error.
///
/// # Errors
/// Unsupported or contradictory parameters, or a digest of the wrong length.
pub fn dsa_verify(
    verification_key: &PKey<Public>,
    data: &[u8],
    signature: &[u8],
    crypto_params: &CryptographicParameters,
    is_digested: bool,
) -> Result<ValidityIndicator, CryptoError> {
    let digest = dsa_digest(crypto_params)?;
    let valid = if is_digested {
        check_dsa_digest_length(crypto_params, digest, data.len())?;
        let mut ctx = PkeyCtx::new(verification_key)?;
        ctx.verify_init()?;
        ctx.verify(data, signature).unwrap_or_else(|e| {
            debug!("DSA verify: {e}");
            false
        })
    } else {
        Verifier::new(digest, verification_key)?
            .verify_oneshot(signature, data)
            .unwrap_or_else(|e| {
                debug!("DSA verify: {e}");
                false
            })
    };
    Ok(if valid {
        ValidityIndicator::Valid
    } else {
        ValidityIndicator::Invalid
    })
}

/// The Diffie-Hellman shared secret Z of a private key and a peer public key on the same group,
/// left-padded with zeros to the byte length of P (NIST SP 800-56A Rev. 3 §5.7.1.1).
///
/// # Errors
/// `Derivation` when either key is not a DH key, the groups differ or the peer public value
/// fails the OpenSSL public key check.
pub fn dh_shared_secret(
    private_key: &PKey<Private>,
    peer_public_key: &PKey<Public>,
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let not_dh = |_| CryptoError::Derivation("the keys must be Diffie-Hellman keys".to_owned());
    let (dh, peer_dh) = (
        private_key.dh().map_err(not_dh)?,
        peer_public_key.dh().map_err(not_dh)?,
    );
    if dh.prime_p() != peer_dh.prime_p() || dh.generator() != peer_dh.generator() {
        crypto_bail!(CryptoError::Derivation(
            "the peer public key is not on the Diffie-Hellman group of the private key".to_owned()
        ));
    }
    let len = usize::try_from(dh.prime_p().num_bytes())?;
    let mut deriver = Deriver::new(private_key)?;
    deriver.set_peer_ex(peer_public_key, true).map_err(|e| {
        CryptoError::Derivation(format!("invalid Diffie-Hellman peer public key: {e}"))
    })?;
    let z = Zeroizing::new(deriver.derive_to_vec()?);
    let mut padded = Zeroizing::new(vec![0_u8; len]);
    let Some(tail) = len
        .checked_sub(z.len())
        .and_then(|start| padded.get_mut(start..))
    else {
        crypto_bail!("Diffie-Hellman shared secret longer than the prime")
    };
    tail.copy_from_slice(&z);
    Ok(padded)
}

/// The Cryptographic Length the caller resolved into the common attributes.
fn requested_bits(identity: &KeyPairIdentity<'_>, algorithm: &str) -> Result<u32, CryptoError> {
    identity
        .common_attributes
        .cryptographic_length
        .and_then(|length| u32::try_from(length).ok())
        .filter(|bits| *bits > 0)
        .ok_or_else(|| {
            CryptoError::InvalidSize(format!(
                "a positive Cryptographic Length is required to generate a {algorithm} key pair"
            ))
        })
}

/// Serialize `private_key` as PKCS#8 / SPKI and build the linked KMIP key pair.
fn der_key_pair(
    identity: KeyPairIdentity<'_>,
    private_key: &PKey<Private>,
    policy: DerKeyPolicy,
) -> Result<KeyPair, CryptoError> {
    let private_key_der = Zeroizing::new(private_key.private_key_to_pkcs8()?);
    let public_key_der = private_key.public_key_to_der()?;
    create_der_key_pair(
        identity,
        DerKeyMaterial {
            private_key_der: &private_key_der,
            public_key_der: &public_key_der,
            cryptographic_length: i32::try_from(private_key.bits())?,
            key_format_type: KeyFormatType::PKCS8,
        },
        policy,
    )
}

#[cfg(test)]
mod tests {
    use cosmian_kmip::kmip_2_1::{
        extra::tagging::VENDOR_ID_COSMIAN,
        kmip_attributes::Attributes,
        kmip_types::{LinkType, LinkedObjectIdentifier},
    };
    use openssl::pkey::Id;

    use super::*;
    use crate::openssl::{kmip_private_key_to_openssl, kmip_public_key_to_openssl};

    fn identity(length: Option<i32>) -> KeyPairIdentity<'static> {
        KeyPairIdentity {
            vendor_id: VENDOR_ID_COSMIAN,
            private_key_uid: "sk",
            public_key_uid: "pk",
            common_attributes: Attributes {
                cryptographic_length: length,
                ..Attributes::default()
            },
            private_key_attributes: None,
            public_key_attributes: None,
        }
    }

    /// Checks the links, attributes and SPKI of `key_pair`, and returns the OpenSSL keys.
    fn check_key_pair(
        key_pair: &KeyPair,
        algorithm: CryptographicAlgorithm,
        bits: i32,
        masks: (CryptographicUsageMask, CryptographicUsageMask),
    ) -> (PKey<Private>, PKey<openssl::pkey::Public>) {
        let sk_attrs = key_pair.private_key().attributes().unwrap();
        let pk_attrs = key_pair.public_key().attributes().unwrap();
        assert_eq!(
            sk_attrs.get_link(LinkType::PublicKeyLink),
            Some(LinkedObjectIdentifier::TextString("pk".to_owned()))
        );
        assert_eq!(
            pk_attrs.get_link(LinkType::PrivateKeyLink),
            Some(LinkedObjectIdentifier::TextString("sk".to_owned()))
        );
        for (attrs, mask) in [(sk_attrs, masks.0), (pk_attrs, masks.1)] {
            assert_eq!(attrs.cryptographic_algorithm, Some(algorithm));
            assert_eq!(attrs.cryptographic_length, Some(bits));
            assert_eq!(attrs.key_format_type, Some(KeyFormatType::PKCS8));
            assert_eq!(attrs.cryptographic_usage_mask, Some(mask));
        }
        let sk = kmip_private_key_to_openssl(key_pair.private_key()).unwrap();
        let pk = kmip_public_key_to_openssl(key_pair.public_key()).unwrap();
        assert_eq!(i32::try_from(pk.bits()).unwrap(), bits);
        assert!(pk.public_eq(&sk));
        (sk, pk)
    }

    #[test]
    fn dsa_key_pair_is_pkcs8_and_linked() {
        let key_pair = create_dsa_key_pair(identity(Some(2048))).unwrap();
        let (sk, pk) = check_key_pair(
            &key_pair,
            CryptographicAlgorithm::DSA,
            2048,
            (CryptographicUsageMask::Sign, CryptographicUsageMask::Verify),
        );
        assert_eq!(sk.id(), Id::DSA);
        assert_eq!(pk.id(), Id::DSA);
    }

    #[test]
    fn dh_key_pairs_use_the_rfc3526_groups() {
        for (bits, prime) in [
            (2048, BigNum::get_rfc3526_prime_2048().unwrap()),
            (3072, BigNum::get_rfc3526_prime_3072().unwrap()),
            (4096, BigNum::get_rfc3526_prime_4096().unwrap()),
        ] {
            let key_pair = create_dh_key_pair(identity(Some(bits))).unwrap();
            let (sk, pk) = check_key_pair(
                &key_pair,
                CryptographicAlgorithm::DH,
                bits,
                (
                    CryptographicUsageMask::KeyAgreement,
                    CryptographicUsageMask::KeyAgreement,
                ),
            );
            assert_eq!(sk.id(), Id::DH);
            assert_eq!(pk.id(), Id::DH);
            let dh = sk.dh().unwrap();
            assert_eq!(dh.prime_p(), &prime);
            assert_eq!(dh.generator(), &BigNum::from_u32(2).unwrap());
            // Y = g^x mod p
            let mut ctx = openssl::bn::BigNumContext::new().unwrap();
            let mut y = BigNum::new().unwrap();
            y.mod_exp(dh.generator(), dh.private_key(), dh.prime_p(), &mut ctx)
                .unwrap();
            assert_eq!(dh.public_key(), &y);
        }
    }

    #[test]
    fn dh_key_pair_refuses_other_lengths() {
        for bits in [1024, 1536, 2047, 8192] {
            let err = create_dh_key_pair(identity(Some(bits))).err().expect(
                "a DH key pair outside the RFC 3526 2048/3072/4096-bit groups must be refused",
            );
            assert!(matches!(err, CryptoError::InvalidSize(_)), "{err}");
        }
    }

    fn sign_request(
        hashing_algorithm: Option<HashingAlgorithm>,
        dsa: Option<DigitalSignatureAlgorithm>,
        data: Option<&[u8]>,
        digested_data: Option<&[u8]>,
    ) -> Sign {
        Sign {
            cryptographic_parameters: Some(CryptographicParameters {
                hashing_algorithm,
                digital_signature_algorithm: dsa,
                ..CryptographicParameters::default()
            }),
            data: data.map(|d| d.to_vec().into()),
            digested_data: digested_data.map(<[u8]>::to_vec),
            ..Sign::default()
        }
    }

    fn public(private_key: &PKey<Private>) -> PKey<Public> {
        PKey::public_key_from_der(&private_key.public_key_to_der().unwrap()).unwrap()
    }

    #[test]
    fn dsa_signatures_verify_for_every_supported_hash() {
        let sk = PKey::from_dsa(Dsa::generate(2048).unwrap()).unwrap();
        let pk = public(&sk);
        let data = b"FIPS 186-4 DSA message";
        let cases = [
            (None, None, MessageDigest::sha256()),
            (
                Some(HashingAlgorithm::SHA224),
                None,
                MessageDigest::sha224(),
            ),
            (
                Some(HashingAlgorithm::SHA256),
                None,
                MessageDigest::sha256(),
            ),
            (
                Some(HashingAlgorithm::SHA384),
                None,
                MessageDigest::sha384(),
            ),
            (
                Some(HashingAlgorithm::SHA512),
                None,
                MessageDigest::sha512(),
            ),
            (
                None,
                Some(DigitalSignatureAlgorithm::DSAWithSHA224),
                MessageDigest::sha224(),
            ),
            (
                Some(HashingAlgorithm::SHA256),
                Some(DigitalSignatureAlgorithm::DSAWithSHA256),
                MessageDigest::sha256(),
            ),
        ];
        for (hash, dsa, md) in cases {
            let request = sign_request(hash, dsa, Some(data), None);
            let params = request.cryptographic_parameters.clone().unwrap();
            let signature = dsa_sign(&request, &sk).unwrap();
            // Plain OpenSSL verifies the DER Dss-Sig-Value with the same hash
            assert!(
                Verifier::new(md, &pk)
                    .unwrap()
                    .verify_oneshot(&signature, data)
                    .unwrap()
            );
            assert_eq!(
                dsa_verify(&pk, data, &signature, &params, false).unwrap(),
                ValidityIndicator::Valid
            );
            // The same signature verifies as a signature of the digest
            let digest = openssl::hash::hash(md, data).unwrap();
            assert_eq!(
                dsa_verify(&pk, &digest, &signature, &params, true).unwrap(),
                ValidityIndicator::Valid
            );
            // A signature of the Digested Data verifies against the message
            let prehashed = dsa_sign(&sign_request(hash, dsa, None, Some(&digest)), &sk).unwrap();
            assert_eq!(
                dsa_verify(&pk, data, &prehashed, &params, false).unwrap(),
                ValidityIndicator::Valid
            );
            // Tampered signature, tampered message, malformed signature: Invalid
            let mut tampered = signature.clone();
            let last = tampered.len() - 1;
            tampered[last] ^= 1;
            for (message, sig) in [
                (&data[..], &tampered[..]),
                (&b"another message"[..], &signature[..]),
                (&data[..], &b"not DER"[..]),
            ] {
                assert_eq!(
                    dsa_verify(&pk, message, sig, &params, false).unwrap(),
                    ValidityIndicator::Invalid
                );
            }
        }
    }

    #[test]
    fn dsa_refuses_sha1_and_contradictions() {
        let sk = PKey::from_dsa(Dsa::generate(2048).unwrap()).unwrap();
        for (hash, dsa) in [
            (Some(HashingAlgorithm::SHA1), None),
            (None, Some(DigitalSignatureAlgorithm::DSAWithSHA1)),
            (None, Some(DigitalSignatureAlgorithm::ECDSAWithSHA256)),
            (Some(HashingAlgorithm::SHA3256), None),
        ] {
            let err = dsa_sign(&sign_request(hash, dsa, Some(b"m"), None), &sk).unwrap_err();
            assert!(matches!(err, CryptoError::NotSupported(_)), "{err}");
        }
        let contradiction = sign_request(
            Some(HashingAlgorithm::SHA384),
            Some(DigitalSignatureAlgorithm::DSAWithSHA256),
            Some(b"m"),
            None,
        );
        assert!(matches!(
            dsa_sign(&contradiction, &sk),
            Err(CryptoError::BadCryptographicParameters(_))
        ));
        // An explicit hash fixes the digest length; without one any length is signed
        let short = sign_request(Some(HashingAlgorithm::SHA256), None, None, Some(&[7; 20]));
        assert!(matches!(
            dsa_sign(&short, &sk),
            Err(CryptoError::BadCryptographicParameters(_))
        ));
        let mut any_length = short;
        any_length.cryptographic_parameters = None;
        let signature = dsa_sign(&any_length, &sk).unwrap();
        assert_eq!(
            dsa_verify(
                &public(&sk),
                &[7; 20],
                &signature,
                &CryptographicParameters::default(),
                true
            )
            .unwrap(),
            ValidityIndicator::Valid
        );
    }

    #[test]
    fn dsa_signs_with_a_transparent_private_key() {
        let key_pair = create_dsa_key_pair(identity(Some(2048))).unwrap();
        let sk = kmip_private_key_to_openssl(key_pair.private_key()).unwrap();
        let transparent = crate::openssl::openssl_private_key_to_kmip(
            &sk,
            KeyFormatType::TransparentDSAPrivateKey,
            None,
        )
        .unwrap();
        let from_transparent = kmip_private_key_to_openssl(&transparent).unwrap();
        let request = sign_request(None, None, Some(b"message"), None);
        let signature = dsa_sign(&request, &from_transparent).unwrap();
        assert_eq!(
            dsa_verify(
                &kmip_public_key_to_openssl(key_pair.public_key()).unwrap(),
                b"message",
                &signature,
                &CryptographicParameters::default(),
                false
            )
            .unwrap(),
            ValidityIndicator::Valid
        );
    }

    #[test]
    fn dh_shared_secret_is_symmetric_and_padded_to_the_prime() {
        let alice = create_dh_key_pair(identity(Some(2048))).unwrap();
        let bob = create_dh_key_pair(identity(Some(2048))).unwrap();
        let (alice_sk, alice_pk) = (
            kmip_private_key_to_openssl(alice.private_key()).unwrap(),
            kmip_public_key_to_openssl(alice.public_key()).unwrap(),
        );
        let (bob_sk, bob_pk) = (
            kmip_private_key_to_openssl(bob.private_key()).unwrap(),
            kmip_public_key_to_openssl(bob.public_key()).unwrap(),
        );
        let z = dh_shared_secret(&alice_sk, &bob_pk).unwrap();
        assert_eq!(z.len(), 256);
        assert_eq!(z, dh_shared_secret(&bob_sk, &alice_pk).unwrap());
        // Z = Y_bob ^ X_alice mod p
        let (alice_dh, bob_dh) = (alice_sk.dh().unwrap(), bob_pk.dh().unwrap());
        let mut expected = BigNum::new().unwrap();
        expected
            .mod_exp(
                bob_dh.public_key(),
                alice_dh.private_key(),
                alice_dh.prime_p(),
                &mut openssl::bn::BigNumContext::new().unwrap(),
            )
            .unwrap();
        assert_eq!(*z, expected.to_vec_padded(256).unwrap());
    }

    #[test]
    fn dh_shared_secret_refuses_other_groups_and_keys() {
        let alice_sk = kmip_private_key_to_openssl(
            create_dh_key_pair(identity(Some(2048)))
                .unwrap()
                .private_key(),
        )
        .unwrap();
        let other_group = kmip_public_key_to_openssl(
            create_dh_key_pair(identity(Some(3072)))
                .unwrap()
                .public_key(),
        )
        .unwrap();
        let x25519 = public(&PKey::generate_x25519().unwrap());
        for peer in [other_group, x25519] {
            assert!(matches!(
                dh_shared_secret(&alice_sk, &peer),
                Err(CryptoError::Derivation(_))
            ));
        }
        // Y = 1 is on the group but fails the public key check
        let dh = alice_sk.dh().unwrap();
        let weak = Dh::from_pqg(
            dh.prime_p().to_owned().unwrap(),
            None,
            BigNum::from_u32(2).unwrap(),
        )
        .unwrap()
        .set_public_key(BigNum::from_u32(1).unwrap())
        .unwrap();
        assert!(matches!(
            dh_shared_secret(&alice_sk, &PKey::from_dh(weak).unwrap()),
            Err(CryptoError::Derivation(_))
        ));
    }

    #[test]
    fn ffc_key_pairs_require_a_positive_length() {
        for length in [None, Some(0), Some(-2048)] {
            assert!(matches!(
                create_dh_key_pair(identity(length)),
                Err(CryptoError::InvalidSize(_))
            ));
            assert!(matches!(
                create_dsa_key_pair(identity(length)),
                Err(CryptoError::InvalidSize(_))
            ));
        }
    }
}
