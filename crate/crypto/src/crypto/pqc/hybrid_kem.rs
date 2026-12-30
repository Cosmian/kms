use cosmian_kmip::{
    kmip_0::kmip_types::CryptographicUsageMask,
    kmip_2_1::kmip_types::{CryptographicAlgorithm, KeyFormatType},
};

use super::{
    hybrid_kem_algorithm_name, load_raw_private_key, load_raw_public_key,
    ml_kem::{kem_decapsulate, kem_encapsulate},
    pqc_keygen_raw,
};
use crate::{
    crypto::{DerKeyMaterial, DerKeyPolicy, KeyPair, KeyPairIdentity, create_der_key_pair},
    error::CryptoError,
};

/// Create a hybrid KEM key pair.
///
/// Supports `X25519MLKEM768` and `X448MLKEM1024` via OpenSSL 3.6+.
///
/// Note: `SecP256r1MLKEM768` and `SecP384r1MLKEM1024` are NOT supported
/// because OpenSSL 3.6.5 cannot serialize/deserialize their private keys.
///
/// Hybrid KEM keys don't support DER serialization in OpenSSL 3.6,
/// so raw key bytes are stored with `KeyFormatType::Raw`.
///
/// `rng` is unused for hybrid KEMs: OpenSSL 3.6.5 generates composite keys atomically
/// without exposing a seed parameter (see `mlx_kmgmt.c`). Key generation draws from
/// OpenSSL's internal default DRBG.
pub fn create_hybrid_kem_key_pair(
    algorithm: CryptographicAlgorithm,
    identity: KeyPairIdentity<'_>,
    rng: Option<&crate::crypto::KmsRng>,
) -> Result<KeyPair, CryptoError> {
    let algorithm_name = hybrid_kem_algorithm_name(algorithm)?;
    let (private_key_raw, public_key_raw, num_bits) = pqc_keygen_raw(algorithm_name, rng, None)?;
    create_der_key_pair(
        identity,
        DerKeyMaterial {
            private_key_der: &private_key_raw,
            public_key_der: &public_key_raw,
            cryptographic_length: i32::try_from(num_bits)?,
            key_format_type: KeyFormatType::Raw,
        },
        DerKeyPolicy {
            cryptographic_algorithm: algorithm,
            private_key_usage_mask: CryptographicUsageMask::Decrypt
                | CryptographicUsageMask::UnwrapKey,
            public_key_usage_mask: CryptographicUsageMask::Encrypt
                | CryptographicUsageMask::WrapKey,
        },
    )
}

/// Hybrid KEM encapsulation: produces a (`shared_secret`, `ciphertext`) pair.
///
/// `algorithm` identifies the hybrid KEM variant.
/// `public_key_raw` should be raw public key bytes (from `EVP_PKEY_get_raw_public_key`).
pub fn hybrid_kem_encapsulate(
    algorithm: CryptographicAlgorithm,
    public_key_raw: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), CryptoError> {
    let algorithm_name = hybrid_kem_algorithm_name(algorithm)?;
    let pkey = load_raw_public_key(algorithm_name, public_key_raw)?;
    kem_encapsulate(&pkey, "Hybrid KEM")
}

/// Hybrid KEM decapsulation: recovers the shared secret from a ciphertext.
///
/// `algorithm` identifies the hybrid KEM variant.
/// `private_key_raw` should be raw private key bytes (from `EVP_PKEY_get_raw_private_key`).
pub fn hybrid_kem_decapsulate(
    algorithm: CryptographicAlgorithm,
    private_key_raw: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let algorithm_name = hybrid_kem_algorithm_name(algorithm)?;
    let pkey = load_raw_private_key(algorithm_name, private_key_raw)?;
    kem_decapsulate(&pkey, ciphertext, "Hybrid KEM")
}

#[cfg(test)]
mod tests {

    use cosmian_kmip::kmip_2_1::kmip_attributes::Attributes;

    use super::*;
    use crate::openssl::assert_leaves_error_queue_empty;

    fn encaps_decaps_roundtrip(algorithm: CryptographicAlgorithm) {
        let algorithm_name = hybrid_kem_algorithm_name(algorithm).unwrap();
        let (priv_raw, pub_raw, _bits) =
            super::super::pqc_keygen_raw(algorithm_name, None, None).expect("keygen");
        let (ss1, ct) =
            assert_leaves_error_queue_empty(|| hybrid_kem_encapsulate(algorithm, &pub_raw))
                .expect("encapsulate");
        let ss2 =
            assert_leaves_error_queue_empty(|| hybrid_kem_decapsulate(algorithm, &priv_raw, &ct))
                .expect("decapsulate");
        assert_eq!(ss1, ss2);
        assert_ne!(ss1.len(), 0);
    }

    #[test]
    fn x25519_ml_kem_768_roundtrip() {
        encaps_decaps_roundtrip(CryptographicAlgorithm::X25519MLKEM768);
    }

    // X448MLKEM1024 is not served by the FIPS provider.
    #[cfg(feature = "non-fips")]
    #[test]
    fn x448_ml_kem_1024_roundtrip() {
        encaps_decaps_roundtrip(CryptographicAlgorithm::X448MLKEM1024);
    }

    #[test]
    fn hybrid_kem_create_key_pair() {
        let key_pair = create_hybrid_kem_key_pair(
            CryptographicAlgorithm::X25519MLKEM768,
            KeyPairIdentity {
                vendor_id: "cosmian",
                private_key_uid: "sk-uid",
                public_key_uid: "pk-uid",
                common_attributes: Attributes::default(),
                private_key_attributes: None,
                public_key_attributes: None,
            },
            None,
        )
        .expect("create key pair");

        let (sk, pk) = (key_pair.0.0, key_pair.0.1);
        assert!(matches!(
            sk,
            cosmian_kmip::kmip_2_1::kmip_objects::Object::PrivateKey(_)
        ));
        assert!(matches!(
            pk,
            cosmian_kmip::kmip_2_1::kmip_objects::Object::PublicKey(_)
        ));

        let sk_block = sk.key_block().expect("sk key block");
        assert_eq!(sk_block.key_format_type, KeyFormatType::Raw);
        assert_eq!(
            sk_block.cryptographic_algorithm,
            Some(CryptographicAlgorithm::X25519MLKEM768)
        );
    }

    // ── Limit / panic-safety tests ────────────────────────────────────────────
    // All of these MUST return Err and must NOT panic, abort, or leak memory.

    #[test]
    fn hybrid_kem_encapsulate_empty_key_returns_err() {
        let result = hybrid_kem_encapsulate(CryptographicAlgorithm::X25519MLKEM768, &[]);
        assert!(
            result.is_err(),
            "empty raw public key must return Err, not panic"
        );
    }

    #[test]
    fn hybrid_kem_encapsulate_garbage_key_returns_err() {
        let result = hybrid_kem_encapsulate(CryptographicAlgorithm::X25519MLKEM768, &[0xFF_u8; 64]);
        assert!(
            result.is_err(),
            "garbage raw public key must return Err, not panic"
        );
    }

    #[test]
    fn hybrid_kem_decapsulate_empty_private_key_returns_err() {
        let result = hybrid_kem_decapsulate(CryptographicAlgorithm::X25519MLKEM768, &[], &[]);
        assert!(
            result.is_err(),
            "empty raw private key must return Err, not panic"
        );
    }

    #[test]
    fn hybrid_kem_decapsulate_empty_ciphertext_returns_err() {
        let algorithm_name =
            hybrid_kem_algorithm_name(CryptographicAlgorithm::X25519MLKEM768).unwrap();
        let (priv_raw, _pub_raw, _bits) =
            super::super::pqc_keygen_raw(algorithm_name, None, None).expect("keygen");
        let result = hybrid_kem_decapsulate(CryptographicAlgorithm::X25519MLKEM768, &priv_raw, &[]);
        assert!(
            result.is_err(),
            "empty ciphertext must return Err, not panic"
        );
    }

    #[test]
    fn hybrid_kem_decapsulate_garbage_ciphertext_returns_err() {
        let algorithm_name =
            hybrid_kem_algorithm_name(CryptographicAlgorithm::X25519MLKEM768).unwrap();
        let (priv_raw, _pub_raw, _bits) =
            super::super::pqc_keygen_raw(algorithm_name, None, None).expect("keygen");
        let result = assert_leaves_error_queue_empty(|| {
            hybrid_kem_decapsulate(
                CryptographicAlgorithm::X25519MLKEM768,
                &priv_raw,
                &[0xFF_u8; 64],
            )
        });
        assert!(
            result.is_err(),
            "garbage ciphertext must return Err, not panic"
        );
    }

    #[test]
    fn hybrid_kem_decapsulate_truncated_ciphertext_drains_the_error_queue() {
        let algorithm = CryptographicAlgorithm::X25519MLKEM768;
        let (priv_raw, pub_raw, _bits) =
            super::super::pqc_keygen_raw(hybrid_kem_algorithm_name(algorithm).unwrap(), None, None)
                .expect("keygen");
        let (_ss, mut ct) = hybrid_kem_encapsulate(algorithm, &pub_raw).expect("encapsulate");
        ct.truncate(32);
        let err =
            assert_leaves_error_queue_empty(|| hybrid_kem_decapsulate(algorithm, &priv_raw, &ct))
                .unwrap_err();
        assert!(err.to_string().contains("Hybrid KEM decapsulate"), "{err}");
    }
}
