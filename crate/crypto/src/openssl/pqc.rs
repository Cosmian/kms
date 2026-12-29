//! Identification of the post-quantum keys `rust-openssl` reports under no known `Id`.

use cosmian_kmip::kmip_2_1::kmip_types::CryptographicAlgorithm;
use openssl::{
    asn1::Asn1Object,
    nid::Nid,
    pkey::{HasPublic, PKeyRef},
};
use x509_parser::prelude::{FromDer, SubjectPublicKeyInfo};

use super::oid::nid_of;

/// ML-KEM (FIPS 203), ML-DSA (FIPS 204) and SLH-DSA (FIPS 205) parameter sets, by `OpenSSL`
/// short name (`rust-openssl` has no constants).
const PQC_ALGORITHMS: [(&str, CryptographicAlgorithm); 18] = [
    ("id-alg-ml-kem-512", CryptographicAlgorithm::MLKEM_512),
    ("id-alg-ml-kem-768", CryptographicAlgorithm::MLKEM_768),
    ("id-alg-ml-kem-1024", CryptographicAlgorithm::MLKEM_1024),
    ("id-ml-dsa-44", CryptographicAlgorithm::MLDSA_44),
    ("id-ml-dsa-65", CryptographicAlgorithm::MLDSA_65),
    ("id-ml-dsa-87", CryptographicAlgorithm::MLDSA_87),
    (
        "id-slh-dsa-sha2-128s",
        CryptographicAlgorithm::SLHDSA_SHA2_128s,
    ),
    (
        "id-slh-dsa-sha2-128f",
        CryptographicAlgorithm::SLHDSA_SHA2_128f,
    ),
    (
        "id-slh-dsa-sha2-192s",
        CryptographicAlgorithm::SLHDSA_SHA2_192s,
    ),
    (
        "id-slh-dsa-sha2-192f",
        CryptographicAlgorithm::SLHDSA_SHA2_192f,
    ),
    (
        "id-slh-dsa-sha2-256s",
        CryptographicAlgorithm::SLHDSA_SHA2_256s,
    ),
    (
        "id-slh-dsa-sha2-256f",
        CryptographicAlgorithm::SLHDSA_SHA2_256f,
    ),
    (
        "id-slh-dsa-shake-128s",
        CryptographicAlgorithm::SLHDSA_SHAKE_128s,
    ),
    (
        "id-slh-dsa-shake-128f",
        CryptographicAlgorithm::SLHDSA_SHAKE_128f,
    ),
    (
        "id-slh-dsa-shake-192s",
        CryptographicAlgorithm::SLHDSA_SHAKE_192s,
    ),
    (
        "id-slh-dsa-shake-192f",
        CryptographicAlgorithm::SLHDSA_SHAKE_192f,
    ),
    (
        "id-slh-dsa-shake-256s",
        CryptographicAlgorithm::SLHDSA_SHAKE_256s,
    ),
    (
        "id-slh-dsa-shake-256f",
        CryptographicAlgorithm::SLHDSA_SHAKE_256f,
    ),
];

/// The ML-KEM, ML-DSA or SLH-DSA algorithm of a public or private key, from its SPKI algorithm.
/// `None` when the key is none of these.
#[must_use]
pub fn pqc_algorithm<T: HasPublic>(key: &PKeyRef<T>) -> Option<CryptographicAlgorithm> {
    let der = key.public_key_to_der().ok()?;
    let (_, spki) = SubjectPublicKeyInfo::from_der(&der).ok()?;
    let nid = nid_of(&spki.algorithm.algorithm.to_id_string());
    if nid == Nid::UNDEF {
        return None;
    }
    PQC_ALGORITHMS
        .iter()
        .find(|(name, _)| Asn1Object::from_str(name).is_ok_and(|obj| obj.nid() == nid))
        .map(|(_, algorithm)| *algorithm)
}

#[cfg(test)]
mod tests {
    use cosmian_kmip::kmip_2_1::{
        kmip_objects::Object,
        kmip_types::{CryptographicAlgorithm, KeyFormatType},
    };
    use openssl::pkey::PKey;

    use super::{PQC_ALGORITHMS, pqc_algorithm};
    use crate::{
        crypto::pqc::pqc_keygen,
        openssl::{openssl_private_key_to_kmip, openssl_public_key_to_kmip},
    };

    /// Every ML-KEM, ML-DSA and SLH-DSA key converted to KMIP keeps its algorithm, in the key
    /// block and in the attributes.
    #[test]
    fn kmip_conversion_keeps_the_pqc_algorithm() {
        let assert_algorithm = |object: &Object, expected: CryptographicAlgorithm| {
            let key_block = object.key_block().unwrap();
            assert_eq!(key_block.cryptographic_algorithm, Some(expected));
            assert_eq!(
                object.attributes().unwrap().cryptographic_algorithm,
                Some(expected)
            );
        };
        for (oid_name, expected) in PQC_ALGORITHMS {
            // `id-alg-ml-kem-512` -> `ml-kem-512`: provider algorithm names are case-insensitive
            let name = oid_name
                .trim_start_matches("id-")
                .trim_start_matches("alg-");
            let (pkcs8, spki, _) = pqc_keygen(name, None, None).unwrap();

            let private_key = PKey::private_key_from_der(&pkcs8).unwrap();
            assert_eq!(pqc_algorithm(&private_key), Some(expected));
            let object =
                openssl_private_key_to_kmip(&private_key, KeyFormatType::PKCS8, None).unwrap();
            assert_algorithm(&object, expected);

            let public_key = PKey::public_key_from_der(&spki).unwrap();
            assert_eq!(pqc_algorithm(&public_key), Some(expected));
            let object =
                openssl_public_key_to_kmip(&public_key, KeyFormatType::PKCS8, None).unwrap();
            assert_algorithm(&object, expected);
        }
    }

    #[test]
    fn classical_keys_have_no_pqc_algorithm() {
        let key = PKey::generate_ed25519().unwrap();
        assert_eq!(pqc_algorithm(&key), None);
    }
}
