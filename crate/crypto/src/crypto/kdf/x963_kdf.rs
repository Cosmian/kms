//! ANSI X9.63 key derivation function with SHA-256, as used by PKCS#11 `CKD_SHA256_KDF` for
//! `CKM_ECDH1_DERIVE` (NIST SP 800-135 Rev. 1 §4.1, an approved KDF for SP 800-56A shared
//! secrets): `K = Hash(Z || Counter || SharedInfo)` for `Counter = 1, 2, …` (32-bit big-endian),
//! concatenated and truncated to the requested length.

use openssl::hash::{Hasher, MessageDigest};
use zeroize::Zeroizing;

use crate::{crypto_bail, error::CryptoError};

const SHA256_OUTPUT_LEN_BYTES: usize = 32;

/// Derive `length` bytes from the shared secret `z` and `shared_info` with the ANSI X9.63
/// SHA-256 KDF; the result equals what a PKCS#11 token derives with `CKD_SHA256_KDF` and the
/// same `pSharedData`.
///
/// Hand-written because the `openssl` crate exposes only the HKDF and Argon2 `EVP_KDF`s, not the
/// provider's `X963KDF`; the tests pin its output to that provider.
pub fn x963_kdf_sha256(
    z: &[u8],
    shared_info: &[u8],
    length: usize,
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if length == 0 {
        crypto_bail!(CryptoError::InvalidSize(
            "X9.63 KDF: the derived length must not be zero".to_owned()
        ));
    }
    let rounds = length.div_ceil(SHA256_OUTPUT_LEN_BYTES);
    let mut output = Zeroizing::new(Vec::with_capacity(rounds * SHA256_OUTPUT_LEN_BYTES));
    for round in 1..=rounds {
        let counter = u32::try_from(round).map_err(|_error| {
            CryptoError::InvalidSize("X9.63 KDF: derived length too large".to_owned())
        })?;
        let mut hasher = Hasher::new(MessageDigest::sha256())?;
        hasher.update(z)?;
        hasher.update(&counter.to_be_bytes())?;
        hasher.update(shared_info)?;
        output.extend_from_slice(&hasher.finish()?);
    }
    output.truncate(length);
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::x963_kdf_sha256;

    /// Expected values from the pyca/cryptography `X963KDF` (SHA-256).
    #[test]
    fn test_x963_kdf_sha256_matches_reference() {
        let z: Vec<u8> = (0_u8..32).collect();
        assert_eq!(
            hex::encode(x963_kdf_sha256(&z, b"shared-info", 32).unwrap().as_slice()),
            "f51a6c937d90dec1ce1a790ca1a35408eb14bb3ca3d9425c4dc2af8f187c92c9"
        );
        // two rounds: the counter moves to 2 after the first 32 bytes
        assert_eq!(
            hex::encode(x963_kdf_sha256(&z, b"shared-info", 48).unwrap().as_slice()),
            "f51a6c937d90dec1ce1a790ca1a35408eb14bb3ca3d9425c4dc2af8f187c92c9\
             f2a1fb163eee58ceaa5ad44452d5504b"
        );
        x963_kdf_sha256(&z, b"", 0).unwrap_err();
    }

    /// Expected values from the `X963KDF` of the OpenSSL 3.6.5 provider (`openssl kdf -kdfopt
    /// digest:SHA256 -kdfopt hexkey:… -kdfopt hexinfo:… X963KDF`), an independent implementation:
    /// a P-384-sized secret over three rounds, and an empty shared info.
    #[test]
    fn test_x963_kdf_sha256_matches_openssl_provider() {
        let z = [0xA5_u8; 48];
        assert_eq!(
            hex::encode(x963_kdf_sha256(&z, &[0, 1, 2, 3], 80).unwrap().as_slice()),
            "376b58940744d5bb92f930619c7d75909edd613ccbc1c964ed49c66ae2e4b1a0\
             c8d01c5d46c17be84252c361cd022214e24302b774aeb13217b3ae767222e3c5\
             78b9db6f109a00a574c50deb669adac7"
        );
        let z: Vec<u8> = (0_u8..32).collect();
        assert_eq!(
            hex::encode(x963_kdf_sha256(&z, b"", 40).unwrap().as_slice()),
            "04a6950a06d3e3308ad7d3606ef810eb124e3943404ca746a12c51c7bf776839\
             0f8d842ac9cb6234"
        );
    }
}
