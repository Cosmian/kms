//! KEM-DEM file encryption under a KEM public key (`ckms pqc encrypt`, Web UI `PQC → Encrypt`).
//!
//! The KMS returns `(shared secret, encapsulation)` for a KEM key (ML-KEM, hybrid KEM,
//! `ConfigurableKEM`); the client turns the shared secret into an AES-256-GCM key and encrypts
//! the data locally. The format is shared with the Web UI (`ui/src/utils/kemDem.ts`):
//!
//! ```text
//! 0x01 ‖ LEB128(len(encapsulation)) ‖ encapsulation ‖ nonce (12 B) ‖ ciphertext ‖ tag (16 B)
//! ```
//!
//! - key = HKDF-SHA256(IKM = shared secret, salt = none, info = [`KEM_DEM_HKDF_INFO`], L = 32)
//!   (RFC 5869, NIST SP 800-56C Rev. 2 two-step derivation): shared secret lengths differ per KEM.
//! - AES-256-GCM (NIST SP 800-38D), AAD = everything before the nonce, so an altered version or
//!   encapsulation fails the tag check. The nonce is generated inside the OpenSSL provider.

use cosmian_crypto_core::bytes_ser_de::{Deserializer, Serializer, to_leb128_len};
use openssl::{md::Md, pkey::Id, pkey_ctx::PkeyCtx};
use zeroize::Zeroizing;

use super::KemEncapsulation;
use crate::{
    crypto::symmetric::symmetric_ciphers::{
        AES_256_GCM_IV_LENGTH, AES_256_GCM_KEY_LENGTH, AES_256_GCM_MAC_LENGTH, SymCipher,
        aes_gcm_encrypt_generated_iv, decrypt,
    },
    error::CryptoError,
};

/// First byte of every KEM-DEM file; any other value is refused.
pub const KEM_DEM_FORMAT_VERSION: u8 = 1;

/// HKDF `info` label of format version 1: binds the derived key to this construction.
pub const KEM_DEM_HKDF_INFO: &[u8] = b"Cosmian KMS PQC KEM-DEM v1";

/// Encrypt `plaintext` with the shared secret of `kem` and prepend its encapsulation.
///
/// Takes the `(shared_secret, encapsulation)` tuple returned by
/// [`super::unpack_kem_encapsulation`] unchanged.
///
/// # Errors
/// The shared secret is too short to be a KEM secret, or the encryption fails.
pub fn kem_dem_encrypt(kem: &KemEncapsulation, plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let (shared_secret, encapsulation) = kem;
    // Every KEM served by the KMS yields >= 32 bytes; a shorter "secret" means the key is not a
    // KEM key (an RSA/EC ciphertext of empty data can happen to unpack as a pair).
    if shared_secret.len() < AES_256_GCM_KEY_LENGTH {
        return Err(CryptoError::InvalidSize(format!(
            "KEM-DEM: the shared secret is {} bytes, at least {AES_256_GCM_KEY_LENGTH} expected; \
             is the key an ML-KEM or hybrid KEM public key?",
            shared_secret.len()
        )));
    }
    if encapsulation.is_empty() {
        return Err(CryptoError::InvalidSize(
            "KEM-DEM: the KEM encapsulation is empty".to_owned(),
        ));
    }
    let mut header = Serializer::new();
    header.write_array(&[KEM_DEM_FORMAT_VERSION])?;
    header.write_vec(encapsulation)?;
    let mut blob = header.finalize().to_vec();

    let key = hkdf_sha256(shared_secret)?;
    let (nonce, ciphertext, tag) =
        aes_gcm_encrypt_generated_iv(SymCipher::Aes256Gcm, &key, &blob, plaintext)?;
    blob.reserve_exact(nonce.len() + ciphertext.len() + tag.len());
    blob.extend_from_slice(&nonce);
    blob.extend_from_slice(&ciphertext);
    blob.extend_from_slice(&tag);
    Ok(blob)
}

/// A parsed KEM-DEM file, borrowing the input.
///
/// Parse first: the encapsulation must go to the KMS for decapsulation before
/// [`Self::decrypt`] can run.
#[derive(Debug)]
pub struct KemDemCiphertext<'a> {
    /// Version, length prefix and encapsulation: the AES-GCM AAD.
    header: &'a [u8],
    encapsulation: &'a [u8],
    nonce: &'a [u8; AES_256_GCM_IV_LENGTH],
    ciphertext: &'a [u8],
    tag: &'a [u8; AES_256_GCM_MAC_LENGTH],
}

impl<'a> KemDemCiphertext<'a> {
    /// Split a KEM-DEM file; refuses another format version, a bad length prefix, an empty
    /// encapsulation and truncated data. Nothing is authenticated yet.
    ///
    /// # Errors
    /// `InvalidSize` on truncated data or a bad length prefix; an error on another version.
    pub fn parse(blob: &'a [u8]) -> Result<Self, CryptoError> {
        let truncated =
            || CryptoError::InvalidSize("KEM-DEM: the encrypted data is truncated".to_owned());
        let (&version, after_version) = blob.split_first().ok_or_else(truncated)?;
        if version != KEM_DEM_FORMAT_VERSION {
            return Err(CryptoError::NotSupported(format!(
                "KEM-DEM: format version {version} is not supported (expected \
                 {KEM_DEM_FORMAT_VERSION}); is this a file from `ckms pqc encrypt`?"
            )));
        }
        let mut de = Deserializer::new(after_version);
        let length = de.read_leb128_u64().map_err(|e| {
            CryptoError::ConversionError(format!("KEM-DEM: bad encapsulation length: {e}"))
        })?;
        let length = usize::try_from(length).map_err(|e| {
            CryptoError::ConversionError(format!("KEM-DEM: bad encapsulation length: {e}"))
        })?;
        if length == 0 {
            return Err(CryptoError::InvalidSize(
                "KEM-DEM: the KEM encapsulation is empty".to_owned(),
            ));
        }
        // version + length prefix; `de.value()` is a suffix of `blob`, so no underflow
        let prefix_len = blob.len() - de.value().len();
        // only the shortest LEB128 encoding, as written by both encoders and read by the Web UI
        if prefix_len != 1 + to_leb128_len(length) {
            return Err(CryptoError::ConversionError(
                "KEM-DEM: the encapsulation length is not minimally encoded".to_owned(),
            ));
        }
        let header_len = prefix_len.checked_add(length).ok_or_else(truncated)?;
        let (header, payload) = blob.split_at_checked(header_len).ok_or_else(truncated)?;
        let encapsulation = header.get(prefix_len..).ok_or_else(truncated)?;
        let (nonce, sealed) = payload
            .split_first_chunk::<AES_256_GCM_IV_LENGTH>()
            .ok_or_else(truncated)?;
        let (ciphertext, tag) = sealed
            .split_last_chunk::<AES_256_GCM_MAC_LENGTH>()
            .ok_or_else(truncated)?;
        Ok(Self {
            header,
            encapsulation,
            nonce,
            ciphertext,
            tag,
        })
    }

    /// The KEM encapsulation to decapsulate with the private key.
    #[must_use]
    pub const fn encapsulation(&self) -> &'a [u8] {
        self.encapsulation
    }

    /// Decrypt with the decapsulated shared secret.
    ///
    /// # Errors
    /// A wrong key or altered data.
    pub fn decrypt(&self, shared_secret: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        let key = hkdf_sha256(shared_secret)?;
        decrypt(
            SymCipher::Aes256Gcm,
            &key,
            self.nonce,
            self.header,
            self.ciphertext,
            self.tag,
            None,
        )
        // the OpenSSL error of a tag mismatch carries no detail
        .ok()
        .ok_or_else(|| {
            CryptoError::InvalidTag(
                "KEM-DEM: decryption failed, wrong private key or altered data".to_owned(),
            )
        })
    }
}

/// HKDF-SHA256 (RFC 5869) of the shared secret, no salt, [`KEM_DEM_HKDF_INFO`], 32 bytes.
fn hkdf_sha256(shared_secret: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let mut ctx = PkeyCtx::new_id(Id::HKDF)?;
    ctx.derive_init()?;
    ctx.set_hkdf_md(Md::sha256())?;
    ctx.set_hkdf_key(shared_secret)?;
    ctx.add_hkdf_info(KEM_DEM_HKDF_INFO)?;
    let mut key = Zeroizing::new(vec![0_u8; AES_256_GCM_KEY_LENGTH]);
    ctx.derive(Some(&mut key))?;
    Ok(key)
}

#[cfg(test)]
mod tests {
    use cosmian_kmip::kmip_2_1::kmip_types::CryptographicAlgorithm;

    use super::*;
    use crate::crypto::pqc::{
        hybrid_kem::{hybrid_kem_decapsulate, hybrid_kem_encapsulate},
        ml_kem::{ml_kem_decapsulate, ml_kem_encapsulate},
        pqc_keygen, pqc_keygen_raw,
    };

    fn kem(shared_secret: &[u8], encapsulation: &[u8]) -> KemEncapsulation {
        (
            Zeroizing::new(shared_secret.to_vec()),
            Zeroizing::new(encapsulation.to_vec()),
        )
    }

    fn hex(s: &str) -> Vec<u8> {
        hex::decode(s).unwrap()
    }

    fn ml_kem_round_trip(name: &str) {
        let (sk, pk, _) = pqc_keygen(name, None, None).unwrap();
        let (ss, enc) = ml_kem_encapsulate(&pk).unwrap();
        let plaintext = b"KEM-DEM round trip";
        let blob = kem_dem_encrypt(&kem(&ss, &enc), plaintext).unwrap();
        assert_eq!(blob.first(), Some(&KEM_DEM_FORMAT_VERSION));
        let parsed = KemDemCiphertext::parse(&blob).unwrap();
        assert_eq!(parsed.encapsulation(), enc.as_slice());
        let recovered = ml_kem_decapsulate(&sk, parsed.encapsulation()).unwrap();
        assert_eq!(
            parsed.decrypt(&recovered).unwrap().as_slice(),
            plaintext,
            "{name}"
        );
    }

    fn hybrid_round_trip(algorithm: CryptographicAlgorithm, name: &str) {
        let (sk, pk, _) = pqc_keygen_raw(name, None, None).unwrap();
        let (ss, enc) = hybrid_kem_encapsulate(algorithm, &pk).unwrap();
        let blob = kem_dem_encrypt(&kem(&ss, &enc), b"hybrid").unwrap();
        let parsed = KemDemCiphertext::parse(&blob).unwrap();
        let recovered = hybrid_kem_decapsulate(algorithm, &sk, parsed.encapsulation()).unwrap();
        assert_eq!(parsed.decrypt(&recovered).unwrap().as_slice(), b"hybrid");
    }

    #[test]
    fn round_trip_ml_kem() {
        for name in ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"] {
            ml_kem_round_trip(name);
        }
    }

    #[test]
    fn round_trip_x25519_ml_kem_768() {
        hybrid_round_trip(CryptographicAlgorithm::X25519MLKEM768, "X25519MLKEM768");
    }

    // X448MLKEM1024 is not served by the OpenSSL FIPS provider.
    #[cfg(feature = "non-fips")]
    #[test]
    fn round_trip_x448_ml_kem_1024() {
        hybrid_round_trip(CryptographicAlgorithm::X448MLKEM1024, "X448MLKEM1024");
    }

    #[test]
    fn empty_and_large_plaintexts_round_trip() {
        let k = kem(&[3_u8; 64], &[4_u8; 1088]);
        for plaintext in [Vec::new(), vec![0xA5_u8; 1 << 20]] {
            let blob = kem_dem_encrypt(&k, &plaintext).unwrap();
            assert_eq!(
                blob.len(),
                1 + 2 + 1088 + AES_256_GCM_IV_LENGTH + plaintext.len() + AES_256_GCM_MAC_LENGTH
            );
            let parsed = KemDemCiphertext::parse(&blob).unwrap();
            assert_eq!(parsed.decrypt(&k.0).unwrap().as_slice(), plaintext);
        }
    }

    #[test]
    fn length_prefix_boundaries() {
        // 127 fits one LEB128 byte, 128 needs two (0x80 0x01)
        for (len, prefix) in [(127_usize, &[0x7F_u8][..]), (128, &[0x80, 0x01])] {
            let k = kem(&[1_u8; 32], &vec![2_u8; len]);
            let blob = kem_dem_encrypt(&k, b"x").unwrap();
            assert_eq!(blob.get(1..=prefix.len()), Some(prefix));
            let parsed = KemDemCiphertext::parse(&blob).unwrap();
            assert_eq!(parsed.encapsulation().len(), len);
            assert_eq!(parsed.decrypt(&k.0).unwrap().as_slice(), b"x");
        }
    }

    #[test]
    fn wrong_shared_secret_is_refused() {
        let blob = kem_dem_encrypt(&kem(&[1_u8; 32], &[2_u8; 768]), b"secret").unwrap();
        let parsed = KemDemCiphertext::parse(&blob).unwrap();
        assert!(matches!(
            parsed.decrypt(&[9_u8; 32]),
            Err(CryptoError::InvalidTag(_))
        ));
    }

    #[test]
    fn every_altered_part_is_refused() {
        let k = kem(&[1_u8; 32], &[2_u8; 768]);
        let blob = kem_dem_encrypt(&k, b"secret").unwrap();
        let len = blob.len();
        // length prefix (768 = 0x80 0x06): byte 1; encapsulation (AAD): 10; nonce: 1 + 2 + 768;
        // ciphertext: just after the nonce; tag: last byte
        for index in [10, 1 + 2 + 768, 1 + 2 + 768 + 12, len - 1] {
            let mut altered = blob.clone();
            altered[index] ^= 1;
            let parsed = KemDemCiphertext::parse(&altered).unwrap();
            assert!(
                matches!(parsed.decrypt(&k.0), Err(CryptoError::InvalidTag(_))),
                "byte {index}"
            );
        }
        // the version byte and the length prefix are checked by `parse`
        let mut altered = blob.clone();
        altered[0] = 2;
        assert!(matches!(
            KemDemCiphertext::parse(&altered),
            Err(CryptoError::NotSupported(_))
        ));
        let mut altered = blob;
        altered[2] = 0x7F; // length 0x80 | (0x7F << 7) > blob length
        KemDemCiphertext::parse(&altered).unwrap_err();
    }

    #[test]
    fn malformed_files_are_refused() {
        let min = [&[1_u8, 1, 0xEE][..], &[0_u8; 12], &[0_u8; 16]].concat();
        KemDemCiphertext::parse(&min).unwrap();
        for blob in [
            &[][..],               // empty
            &[1],                  // no length prefix
            &[1, 0x80],            // unterminated LEB128
            &[1, 0],               // empty encapsulation
            &[1, 5, 1, 2],         // length beyond the data
            &min[..min.len() - 1], // one byte short of nonce + tag
        ] {
            KemDemCiphertext::parse(blob).unwrap_err();
        }
        // a length that is not minimally encoded is refused even with enough data behind it
        for prefix in [&[0x81_u8, 0][..], &[0x83, 0x80, 0x80, 0x80, 0x80, 0]] {
            let blob = [&[1_u8][..], prefix, &[0xEE_u8; 3], &[0_u8; 28]].concat();
            assert!(matches!(
                KemDemCiphertext::parse(&blob),
                Err(CryptoError::ConversionError(_))
            ));
        }
        kem_dem_encrypt(&kem(&[1_u8; 32], &[]), b"x").unwrap_err();
        // a 31-byte secret: not a KEM result (e.g. an EC ciphertext that unpacked as a pair)
        assert!(matches!(
            kem_dem_encrypt(&kem(&[1_u8; 31], &[2_u8; 45]), b"x"),
            Err(CryptoError::InvalidSize(_))
        ));
    }

    /// Interoperability vectors, shared with `ui/tests/unit/kem-dem.test.ts`:
    /// A was produced by this module, B by `ui/src/utils/kemDem.ts`.
    #[test]
    fn decrypts_rust_and_web_ui_vectors() {
        let shared_secret = hex(VECTOR_SHARED_SECRET);
        for (name, blob) in [("A (Rust)", VECTOR_A), ("B (Web UI)", VECTOR_B)] {
            let blob = hex(blob);
            let parsed = KemDemCiphertext::parse(&blob).unwrap();
            assert_eq!(parsed.encapsulation(), hex(VECTOR_ENCAPSULATION), "{name}");
            assert_eq!(
                parsed.decrypt(&shared_secret).unwrap().as_slice(),
                VECTOR_PLAINTEXT,
                "{name}"
            );
        }
    }

    const VECTOR_SHARED_SECRET: &str =
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
    const VECTOR_ENCAPSULATION: &str = "c0ffee";
    const VECTOR_PLAINTEXT: &[u8] = b"Cosmian KMS KEM-DEM interop";
    const VECTOR_A: &str = "0103c0ffee83d864adc3e7a3cab5b5d71cda77c05e1eace8577f7019baf37f7ab3d8588f089cb917db4371d45f9749532472221a80d4b317425b1c00";
    const VECTOR_B: &str = "0103c0ffee3af126a54e76841daff58031a5f56341b363b3441b0d4a4059dfbcda750f1d2e321d23a7efc8b89fe9f9a81dd09266d27d836d17e0887e";
}
