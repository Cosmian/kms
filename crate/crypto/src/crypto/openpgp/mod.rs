//! `OpenPGP` (RFC 9580 / RFC 4880) key management, message encryption and detached signatures for
//! the KMS, on top of the pure-Rust packet layer of `cosmian_kms_client_utils::openpgp_format`
//! and `OpenSSL` for every cryptographic operation.
//!
//! Policy lives in [`cert`] (which subkeys, expirations and revocations are trusted), key
//! generation in [`keygen`], hashing and signatures in [`keys`], messages in [`message`] and
//! detached signatures in [`sign`]. Secret keys are only used unprotected: passphrase-protected
//! keys are refused for decryption and signing.

mod cert;
mod keygen;
mod keys;
mod message;
mod sign;

use cosmian_kmip::kmip_2_1::kmip_types::CryptographicAlgorithm;
use cosmian_kms_client_utils::openpgp_format::{Cert, PublicParams};
use zeroize::Zeroizing;

use crate::{crypto::KmsRng, crypto_bail, error::CryptoError};

/// Upper bound on the decrypted, decompressed plaintext of an `OpenPGP` message. Equal to the
/// server's 64 MiB request-body cap, so a compressed message cannot expand beyond what a client
/// could have sent uncompressed.
pub const MAX_OPENPGP_PLAINTEXT_LEN: u64 = 64 * 1024 * 1024;

/// `OpenPGP` key profile to generate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PgpKeyProfile {
    /// RSA primary (Sign+Certify) + RSA subkey (Encrypt); `bits` ∈ {2048, 3072, 4096}.
    Rsa { bits: u32 },
    /// `Ed25519Legacy` primary (Sign+Certify) + ECDH Curve25519 subkey (Encrypt).
    Ed25519,
}

/// Armored Transferable Secret Key, RFC 9580 v4.
pub fn generate_openpgp_secret_key(
    rng: &KmsRng,
    profile: PgpKeyProfile,
    user_id: &str,
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    keygen::generate(rng, profile, user_id)
}

/// Accepts armored or binary, secret or public input.
/// Returns `(armored_bytes, is_secret_key)`.
pub fn openpgp_normalize(input: &[u8]) -> Result<(Zeroizing<Vec<u8>>, bool), CryptoError> {
    let cert = Cert::from_bytes(input)?;
    let is_secret = cert.primary.is_secret();
    // A public primary key with secret subkeys is a public certificate: never armor its secrets.
    let armored = if is_secret {
        cert.to_armored()?
    } else {
        cert.to_public().to_armored()?
    };
    Ok((Zeroizing::new(armored.as_bytes().to_vec()), is_secret))
}

/// Serialize an armored or binary `OpenPGP` transferable key as binary packets.
///
/// # Errors
///
/// Returns an error if the input is not a valid transferable secret or public key
/// or if the key cannot be serialized.
pub fn openpgp_key_to_binary(input: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    Ok(cosmian_kms_client_utils::openpgp_format::openpgp_key_to_binary(input)?)
}

/// Parse a secret key specifically from armored or binary bytes.
fn parse_secret_cert(input: &[u8]) -> Result<Cert, CryptoError> {
    let cert = Cert::from_bytes(input)?;
    if !cert.primary.is_secret() {
        crypto_bail!("input is not a valid OpenPGP secret key");
    }
    Ok(cert)
}

/// Strips secret material; input MUST be a secret key, output is an armored TPK.
pub fn openpgp_public_from_secret(armored_secret: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let secret = parse_secret_cert(armored_secret)?;
    Ok(secret.to_public().to_armored()?.as_bytes().to_vec())
}

/// `(algorithm, cryptographic_length_bits, pgp_key_version)` read from the primary key packet.
/// `algorithm` is `CryptographicAlgorithm::RSA` or `CryptographicAlgorithm::Ed25519`;
/// any other primary algorithm is reported as-is where a mapping exists, else `None`.
pub fn openpgp_key_metadata(
    armored: &[u8],
) -> Result<(Option<CryptographicAlgorithm>, Option<i32>, u32), CryptoError> {
    let cert = Cert::from_bytes(armored)?;
    let primary = &cert.primary.public;
    let version = match primary.version {
        2 | 3 => 3,
        6 => 6,
        _ => 4,
    };
    let (algorithm, length) = match &primary.params {
        // Measured on the modulus octets: the MPI header is attacker-controlled.
        PublicParams::Rsa { n, .. } => (
            Some(CryptographicAlgorithm::RSA),
            Some(i32::from(n.significant_bits())),
        ),
        PublicParams::EddsaLegacy { .. } | PublicParams::Ed25519 { .. } => {
            (Some(CryptographicAlgorithm::Ed25519), Some(256))
        }
        PublicParams::Ecdsa { .. } => (Some(CryptographicAlgorithm::ECDSA), None),
        PublicParams::Ecdh { .. } => (Some(CryptographicAlgorithm::ECDH), None),
        _ => (None, None),
    };
    Ok((algorithm, length, version))
}

/// Binary `OpenPGP` message (PKESK + SEIPD) encrypted to the key's encryption-capable subkey.
/// Accepts a secret or public armored certificate. Only subkeys bound to the primary key by a
/// verified binding signature, neither revoked nor expired, are used; errors if the certificate
/// is revoked or expired, or has no such encryption key. Keys of version 4 get a v3 PKESK and a
/// SEIPD v1 packet, keys of version 6 a v6 PKESK and a SEIPD v2 (OCB) packet.
pub fn openpgp_encrypt(
    rng: &KmsRng,
    armored_cert: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let cert = Cert::from_bytes(armored_cert)?;
    let recipient = cert::encryption_recipient(&cert)?;
    message::encrypt_message(rng, recipient, plaintext)
}

/// Accepts binary or armored message. Errors if the key is public-only or passphrase-protected,
/// or if the decrypted plaintext exceeds [`MAX_OPENPGP_PLAINTEXT_LEN`].
pub fn openpgp_decrypt(
    armored_secret: &[u8],
    message: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    openpgp_decrypt_bounded(armored_secret, message, MAX_OPENPGP_PLAINTEXT_LEN)
}

fn openpgp_decrypt_bounded(
    armored_secret: &[u8],
    message: &[u8],
    max_plaintext_len: u64,
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let secret = parse_secret_cert(armored_secret)?;
    message::decrypt_message(&secret, message, max_plaintext_len)
}

/// Binary detached signature over `data`, made with the primary key.
pub fn openpgp_sign_detached(
    rng: &KmsRng,
    armored_secret: &[u8],
    data: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let secret = parse_secret_cert(armored_secret)?;
    sign::sign_detached(rng, &secret, data)
}

/// Accepts binary or armored signature. Tries the primary key, then every signing subkey whose
/// binding to the primary key verifies (including its back-signature), so signatures produced
/// by `GnuPG` with a signing subkey verify while subkeys grafted onto the certificate do not.
/// Signatures by a revoked or expired certificate or subkey are invalid.
/// Returns `Ok(false)` on cryptographic mismatch; `Err` only on malformed input.
pub fn openpgp_verify_detached(
    armored_cert: &[u8],
    data: &[u8],
    signature: &[u8],
) -> Result<bool, CryptoError> {
    let cert = Cert::from_bytes(armored_cert)?;
    sign::verify_detached(&cert, data, signature)
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use cosmian_kms_client_utils::openpgp_format::{
        Cert, Key, Mpi, PublicKeyAlgorithm, PublicKeyPacket, PublicParams, SecretKeyMaterial, Tag,
        armor::{self, ArmorKind},
        packet::{parse_packets, write_packet},
    };
    use flate2::{Compression, write::ZlibEncoder};
    use openssl::{
        bn::BigNumContext,
        ec::{EcGroup, EcKey, PointConversionForm},
        nid::Nid,
    };

    use super::*;

    macro_rules! fixture {
        ($name:literal) => {
            include_bytes!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/src/crypto/openpgp/fixtures/",
                $name
            ))
            .as_slice()
        };
    }

    const PLAINTEXT: &[u8] = b"fixture plaintext";
    const DATA: &[u8] = b"fixture data";

    fn rng() -> KmsRng {
        KmsRng::new()
    }

    fn generate(profile: PgpKeyProfile) -> (Zeroizing<Vec<u8>>, Vec<u8>) {
        let secret =
            generate_openpgp_secret_key(&rng(), profile, "Test <test@example.com>").unwrap();
        let public = openpgp_public_from_secret(&secret).unwrap();
        (secret, public)
    }

    fn flip(bytes: &[u8], position: usize) -> Vec<u8> {
        let mut out = bytes.to_vec();
        out[position] ^= 0x01;
        out
    }

    fn tamper_data(data: &[u8]) -> Vec<u8> {
        flip(data, 0)
    }

    #[test]
    fn test_openpgp_rsa_keygen_roundtrip() {
        let user_id = "Alice <alice@example.com>";
        let secret_armored =
            generate_openpgp_secret_key(&rng(), PgpKeyProfile::Rsa { bits: 2048 }, user_id)
                .unwrap();

        // OpenPGP RSA secret parameters require p < q.
        let cert = Cert::from_bytes(&secret_armored).unwrap();
        for key in cert.keys() {
            let Some(SecretKeyMaterial::Rsa { p, q, .. }) = &key.secret else {
                panic!("generated RSA key packet must contain plain RSA secret parameters");
            };
            assert!((p.len(), p.as_slice()) < (q.len(), q.as_slice()));
        }
        // The OpenSSL-made self-signatures verify: the subkey is bound and may encrypt.
        cert::check_certificate_valid(&cert).unwrap();
        let bound = cert::bound_subkeys(&cert);
        assert_eq!(bound.len(), 1);
        assert!(bound.first().unwrap().1.can_encrypt());
        assert!(secret_armored.starts_with(b"-----BEGIN PGP PRIVATE KEY BLOCK-----"));

        let public_armored = openpgp_public_from_secret(&secret_armored).unwrap();
        assert!(public_armored.starts_with(b"-----BEGIN PGP PUBLIC KEY BLOCK-----"));

        let (norm_armored, is_secret) = openpgp_normalize(&secret_armored).unwrap();
        assert!(is_secret);
        assert!(norm_armored.starts_with(b"-----BEGIN PGP PRIVATE KEY BLOCK-----"));

        let (meta_alg, meta_len, meta_ver) = openpgp_key_metadata(&secret_armored).unwrap();
        assert_eq!(meta_alg, Some(CryptographicAlgorithm::RSA));
        assert_eq!(meta_len, Some(2048));
        assert_eq!(meta_ver, 4);

        let plaintext = b"Hello OpenPGP RSA encryption test!";
        let ciphertext = openpgp_encrypt(&rng(), &public_armored, plaintext).unwrap();
        assert_ne!(&ciphertext[..], plaintext);
        let decrypted = openpgp_decrypt(&secret_armored, &ciphertext).unwrap();
        assert_eq!(&decrypted[..], plaintext);

        let signature = openpgp_sign_detached(&rng(), &secret_armored, plaintext).unwrap();
        assert!(openpgp_verify_detached(&public_armored, plaintext, &signature).unwrap());
        assert!(
            !openpgp_verify_detached(&public_armored, &tamper_data(plaintext), &signature).unwrap()
        );
    }

    #[test]
    fn test_openpgp_ed25519_keygen_roundtrip() {
        let user_id = "Bob <bob@example.com>";
        let secret_armored =
            generate_openpgp_secret_key(&rng(), PgpKeyProfile::Ed25519, user_id).unwrap();
        assert!(secret_armored.starts_with(b"-----BEGIN PGP PRIVATE KEY BLOCK-----"));

        let public_armored = openpgp_public_from_secret(&secret_armored).unwrap();
        assert!(public_armored.starts_with(b"-----BEGIN PGP PUBLIC KEY BLOCK-----"));

        let (norm_armored, is_secret) = openpgp_normalize(&public_armored).unwrap();
        assert!(!is_secret);
        assert!(norm_armored.starts_with(b"-----BEGIN PGP PUBLIC KEY BLOCK-----"));

        let (meta_alg, meta_len, meta_ver) = openpgp_key_metadata(&public_armored).unwrap();
        assert_eq!(meta_alg, Some(CryptographicAlgorithm::Ed25519));
        assert_eq!(meta_len, Some(256));
        assert_eq!(meta_ver, 4);

        let plaintext = b"Hello OpenPGP Ed25519/Curve25519 encryption test!";
        let ciphertext = openpgp_encrypt(&rng(), &public_armored, plaintext).unwrap();
        assert_ne!(&ciphertext[..], plaintext);
        let decrypted = openpgp_decrypt(&secret_armored, &ciphertext).unwrap();
        assert_eq!(&decrypted[..], plaintext);

        let signature = openpgp_sign_detached(&rng(), &secret_armored, plaintext).unwrap();
        assert!(openpgp_verify_detached(&public_armored, plaintext, &signature).unwrap());
        assert!(
            !openpgp_verify_detached(&public_armored, &tamper_data(plaintext), &signature).unwrap()
        );
        // An armored signature and an armored message are accepted too.
        let armored_signature = armor::encode(ArmorKind::Signature, &signature, &[]);
        assert!(
            openpgp_verify_detached(&public_armored, plaintext, armored_signature.as_bytes())
                .unwrap()
        );
        let armored_message = armor::encode(ArmorKind::Message, &ciphertext, &[]);
        assert_eq!(
            &openpgp_decrypt(&secret_armored, armored_message.as_bytes()).unwrap()[..],
            plaintext
        );
    }

    #[test]
    fn test_openpgp_binary_key_encoding() {
        let (secret_armored, public_armored) = generate(PgpKeyProfile::Ed25519);
        let secret_binary = openpgp_key_to_binary(&secret_armored).unwrap();
        assert!(!secret_binary.starts_with(b"-----BEGIN PGP "));
        assert!(openpgp_normalize(&secret_binary).unwrap().1);

        let public_binary = openpgp_key_to_binary(&public_armored).unwrap();
        assert!(!public_binary.starts_with(b"-----BEGIN PGP "));
        let (normalized_public, is_secret) = openpgp_normalize(&public_binary).unwrap();
        assert!(!is_secret);
        assert!(normalized_public.starts_with(b"-----BEGIN PGP PUBLIC KEY BLOCK-----"));

        let error = openpgp_key_to_binary(b"not an OpenPGP key").unwrap_err();
        assert!(
            error
                .to_string()
                .contains("failed to parse OpenPGP certificate"),
            "{error}"
        );
        // A public key is not a secret key.
        let error = openpgp_public_from_secret(&public_armored).unwrap_err();
        assert!(error.to_string().contains("not a valid OpenPGP secret key"));
    }

    /// Key generated by rPGP (v6 Ed25519 + X25519): v6 PKESK + SEIPD v2 (OCB) round trip, over
    /// every chunk-boundary case, and a v6 signature with salt.
    #[test]
    fn test_openpgp_v6_key_encrypt_decrypt_roundtrip() {
        let secret_armored = fixture!("rpgp_v6_secret.asc");
        let public_armored = openpgp_public_from_secret(secret_armored).unwrap();
        let (algorithm, _, version) = openpgp_key_metadata(secret_armored).unwrap();
        assert_eq!(algorithm, Some(CryptographicAlgorithm::Ed25519));
        assert_eq!(version, 6);

        for len in [0_usize, 1, 17, 65_535, 65_536, 65_537, 200_000] {
            let plaintext = vec![0x5A_u8; len];
            let ciphertext = openpgp_encrypt(&rng(), &public_armored, &plaintext).unwrap();
            let packets = parse_packets(&ciphertext).unwrap();
            assert_eq!(
                packets.first().unwrap().tag,
                Tag::PublicKeyEncryptedSessionKey
            );
            assert_eq!(packets.first().unwrap().body.first(), Some(&6));
            assert_eq!(packets.last().unwrap().tag, Tag::Seipd);
            assert_eq!(packets.last().unwrap().body.first(), Some(&2));
            let decrypted = openpgp_decrypt(secret_armored, &ciphertext).unwrap();
            assert_eq!(&decrypted[..], plaintext.as_slice(), "len {len}");
        }

        let signature = openpgp_sign_detached(&rng(), secret_armored, DATA).unwrap();
        assert!(openpgp_verify_detached(&public_armored, DATA, &signature).unwrap());
        assert!(!openpgp_verify_detached(&public_armored, &tamper_data(DATA), &signature).unwrap());
    }

    /// RFC 9580 Appendix A.4 secret key and A.8.5 message (v6 PKESK to X25519, SEIPD v2 AES-128
    /// OCB, trailing Padding packet): the v6 path decrypts the specification's own vector, and the
    /// key's v6 self-signatures verify so it can receive messages.
    #[test]
    fn test_openpgp_rfc9580_v6_vectors() {
        let secret = fixture!("rfc9580_a4_v6_secret.asc");
        assert_eq!(
            &openpgp_decrypt(secret, fixture!("rfc9580_a8_x25519_ocb_message.pgp")).unwrap()[..],
            b"Hello, world!"
        );
        let public = openpgp_public_from_secret(secret).unwrap();
        let ciphertext = openpgp_encrypt(&rng(), &public, PLAINTEXT).unwrap();
        assert_eq!(
            &openpgp_decrypt(secret, &ciphertext).unwrap()[..],
            PLAINTEXT
        );
    }

    /// Marker (type 10) and Padding (type 21) packets are ignored wherever they appear
    /// (RFC 9580 Sections 5.8 and 5.14).
    #[test]
    fn test_openpgp_decrypt_ignores_marker_and_padding_packets() {
        let (secret_armored, public_armored) = generate(PgpKeyProfile::Ed25519);
        let cert = Cert::from_bytes(&public_armored).unwrap();
        let recipient = cert::encryption_recipient(&cert).unwrap();

        let mut with_marker = Vec::new();
        write_packet(&mut with_marker, Tag::Marker, b"PGP").unwrap();
        with_marker
            .extend_from_slice(&openpgp_encrypt(&rng(), &public_armored, PLAINTEXT).unwrap());
        assert_eq!(
            &openpgp_decrypt(&secret_armored, &with_marker).unwrap()[..],
            PLAINTEXT
        );

        let mut packets = Vec::new();
        write_packet(&mut packets, Tag::Padding, &[0xAA; 8]).unwrap();
        packets.extend_from_slice(&message::literal_packet(PLAINTEXT).unwrap());
        let padded = message::encrypt_packets(&rng(), recipient, &packets).unwrap();
        assert_eq!(
            &openpgp_decrypt(&secret_armored, &padded).unwrap()[..],
            PLAINTEXT
        );
    }

    /// An RSA key generated by rPGP itself (as an imported `GnuPG` key would be) decrypts and
    /// signs through the OpenSSL path.
    #[test]
    fn test_openpgp_rsa_imported_key_uses_openssl() {
        let secret_armored = fixture!("rpgp_rsa_imported_secret.asc");
        let public_armored = openpgp_public_from_secret(secret_armored).unwrap();

        let plaintext = b"Hello imported RSA key";
        let ciphertext = openpgp_encrypt(&rng(), &public_armored, plaintext).unwrap();
        assert_eq!(
            &openpgp_decrypt(secret_armored, &ciphertext).unwrap()[..],
            plaintext
        );
        let signature = openpgp_sign_detached(&rng(), secret_armored, plaintext).unwrap();
        assert!(openpgp_verify_detached(&public_armored, plaintext, &signature).unwrap());

        // A corrupted RSA session-key ciphertext fails cleanly (implicit rejection, no panic).
        openpgp_decrypt(secret_armored, &flip(&ciphertext, 40)).unwrap_err();
    }

    /// Interop: messages and signatures made by rPGP 0.21 are accepted.
    #[test]
    fn test_openpgp_accepts_rpgp_messages_and_signatures() {
        let ed25519_secret = fixture!("rpgp_ed25519_secret.asc");
        let rsa_secret = fixture!("rpgp_rsa2048_secret.asc");
        for (secret, message) in [
            (ed25519_secret, fixture!("rpgp_ed25519_message.pgp")),
            (ed25519_secret, fixture!("rpgp_ed25519_zlib_message.pgp")),
            (rsa_secret, fixture!("rpgp_rsa2048_message.pgp")),
        ] {
            assert_eq!(&openpgp_decrypt(secret, message).unwrap()[..], PLAINTEXT);
        }
        for (public, signature) in [
            (
                fixture!("rpgp_ed25519_public.asc"),
                fixture!("rpgp_ed25519_sig.pgp"),
            ),
            (
                fixture!("rpgp_rsa2048_public.asc"),
                fixture!("rpgp_rsa2048_sig.pgp"),
            ),
        ] {
            assert!(openpgp_verify_detached(public, DATA, signature).unwrap());
            assert!(!openpgp_verify_detached(public, &tamper_data(DATA), signature).unwrap());
            // Flipping the last signature octet, or the hash prefix, breaks it.
            for position in [signature.len() - 1, signature.len() - 70] {
                if let Ok(valid) = openpgp_verify_detached(public, DATA, &flip(signature, position))
                {
                    assert!(!valid, "position {position}");
                }
            }
        }
        // The wrong key does not decrypt.
        openpgp_decrypt(rsa_secret, fixture!("rpgp_ed25519_message.pgp")).unwrap_err();
        // A public key is refused.
        openpgp_decrypt(
            fixture!("rpgp_ed25519_public.asc"),
            fixture!("rpgp_ed25519_message.pgp"),
        )
        .unwrap_err();
    }

    /// Subkeys grafted onto a certificate without a binding signature by its primary key are
    /// neither used to verify signatures nor chosen as encryption recipients.
    #[test]
    fn test_openpgp_forged_subkeys_are_ignored() {
        let alice_secret = fixture!("test_openpgp_forged_subkeys_are_ignored_alice_secret.asc");
        let mallory_secret = fixture!("test_openpgp_forged_subkeys_are_ignored_mallory_secret.asc");
        let mallory_public =
            fixture!("test_openpgp_forged_subkeys_are_ignored_mallory_armored.asc");
        let forged = fixture!("test_openpgp_forged_subkeys_are_ignored_forged_armored.asc");
        let only_forged =
            fixture!("test_openpgp_forged_subkeys_are_ignored_only_forged_armored.asc");
        let signature = fixture!("test_openpgp_forged_subkeys_are_ignored_signature.pgp");

        let data = b"pay Mallory";
        assert!(openpgp_verify_detached(mallory_public, data, signature).unwrap());
        assert!(!openpgp_verify_detached(forged, data, signature).unwrap());

        let ciphertext = openpgp_encrypt(&rng(), forged, data).unwrap();
        assert_eq!(
            &openpgp_decrypt(alice_secret, &ciphertext).unwrap()[..],
            data
        );
        openpgp_decrypt(mallory_secret, &ciphertext).unwrap_err();

        // Only forged subkeys left: no valid encryption key, so encryption is refused.
        openpgp_encrypt(&rng(), only_forged, data).unwrap_err();
    }

    /// A compressed message whose plaintext exceeds the limit fails instead of expanding.
    #[test]
    fn test_openpgp_decrypt_rejects_oversized_plaintext() {
        let (secret_armored, public_armored) = generate(PgpKeyProfile::Ed25519);
        let cert = Cert::from_bytes(&public_armored).unwrap();
        let recipient = cert::encryption_recipient(&cert).unwrap();

        let compressed_message = |plaintext: &[u8]| {
            let literal = message::literal_packet(plaintext).unwrap();
            let mut encoder = ZlibEncoder::new(vec![2_u8], Compression::default());
            encoder.write_all(&literal).unwrap();
            let mut packets = Vec::new();
            write_packet(&mut packets, Tag::Compressed, &encoder.finish().unwrap()).unwrap();
            message::encrypt_packets(&rng(), recipient, &packets).unwrap()
        };
        let plaintext = vec![0_u8; 64 * 1024];
        let ciphertext = compressed_message(&plaintext);
        assert!(ciphertext.len() < plaintext.len() / 10);

        let limit = u64::try_from(plaintext.len()).unwrap();
        assert_eq!(
            openpgp_decrypt_bounded(&secret_armored, &ciphertext, limit)
                .unwrap()
                .len(),
            plaintext.len()
        );
        let error = openpgp_decrypt_bounded(&secret_armored, &ciphertext, limit - 1).unwrap_err();
        assert!(error.to_string().contains("exceeds"), "{error}");

        // A 12 MiB bomb is cut off while inflating, long before it is held in memory.
        let bomb = compressed_message(&vec![0_u8; 12 * 1024 * 1024]);
        assert!(bomb.len() < 64 * 1024);
        let error = openpgp_decrypt_bounded(&secret_armored, &bomb, 1000).unwrap_err();
        assert!(error.to_string().contains("exceeds"), "{error}");
    }

    #[test]
    fn test_openpgp_decrypt_rejects_tampered_truncated_and_unprotected_messages() {
        let (secret_armored, public_armored) = generate(PgpKeyProfile::Ed25519);
        let ciphertext = openpgp_encrypt(&rng(), &public_armored, b"integrity matters").unwrap();
        openpgp_decrypt(&secret_armored, &ciphertext).unwrap();

        // Any flipped bit in the encrypted data packet (MDC included) is detected.
        let packets = parse_packets(&ciphertext).unwrap();
        let seipd = packets.last().unwrap();
        for position in 1..seipd.body.len() {
            let mut body = seipd.body.to_vec();
            body[position] ^= 0x01;
            let mut message = Vec::new();
            for packet in &packets[..packets.len() - 1] {
                packet.write_to(&mut message).unwrap();
            }
            write_packet(&mut message, Tag::Seipd, &body).unwrap();
            openpgp_decrypt(&secret_armored, &message).unwrap_err();
        }
        // Truncations never panic and never succeed.
        for end in 0..ciphertext.len() {
            openpgp_decrypt(&secret_armored, &ciphertext[..end]).unwrap_err();
        }
        // Another key cannot decrypt.
        let (other_secret, _) = generate(PgpKeyProfile::Ed25519);
        let error = openpgp_decrypt(&other_secret, &ciphertext).unwrap_err();
        assert!(
            error.to_string().contains("no matching secret key"),
            "{error}"
        );

        // A symmetrically encrypted packet without integrity protection is refused.
        let mut sed = Vec::new();
        write_packet(&mut sed, Tag::SymEncrypted, &[0; 64]).unwrap();
        let error = openpgp_decrypt(&secret_armored, &sed).unwrap_err();
        assert!(error.to_string().contains("integrity"), "{error}");
        let mut plain = Vec::new();
        write_packet(&mut plain, Tag::Literal, b"b\0\0\0\0\0data").unwrap();
        let error = openpgp_decrypt(&secret_armored, &plain).unwrap_err();
        assert!(error.to_string().contains("not encrypted"), "{error}");
    }

    #[test]
    fn test_openpgp_v6_decrypt_rejects_tampered_and_truncated_streams() {
        let secret_armored = fixture!("rpgp_v6_secret.asc");
        let public_armored = openpgp_public_from_secret(secret_armored).unwrap();
        let plaintext = vec![7_u8; 200_000];
        let ciphertext = openpgp_encrypt(&rng(), &public_armored, &plaintext).unwrap();
        let packets = parse_packets(&ciphertext).unwrap();
        let seipd = packets.last().unwrap();
        let rebuild = |body: &[u8]| {
            let mut message = Vec::new();
            for packet in &packets[..packets.len() - 1] {
                packet.write_to(&mut message).unwrap();
            }
            write_packet(&mut message, Tag::Seipd, body).unwrap();
            message
        };
        // header (4) + salt (32), then chunks of 64 KiB + 16-octet tag.
        let chunk = 65_536 + 16;
        let mut cases = Vec::new();
        for position in [
            5,
            36,
            37,
            36 + 100,
            36 + chunk,
            seipd.body.len() - 1,
            seipd.body.len() - 17,
        ] {
            let mut body = seipd.body.to_vec();
            body[position] ^= 0x80;
            cases.push(body);
        }
        // Dropped final tag, dropped chunk, reordered chunks.
        cases.push(seipd.body.get(..seipd.body.len() - 16).unwrap().to_vec());
        let mut dropped = seipd.body.get(..36 + chunk).unwrap().to_vec();
        dropped.extend_from_slice(seipd.body.get(36 + 2 * chunk..).unwrap());
        cases.push(dropped);
        let mut reordered = seipd.body.get(..36).unwrap().to_vec();
        reordered.extend_from_slice(seipd.body.get(36 + chunk..36 + 2 * chunk).unwrap());
        reordered.extend_from_slice(seipd.body.get(36..36 + chunk).unwrap());
        reordered.extend_from_slice(seipd.body.get(36 + 2 * chunk..).unwrap());
        cases.push(reordered);
        for (index, body) in cases.iter().enumerate() {
            openpgp_decrypt(secret_armored, &rebuild(body)).unwrap_err();
            assert!(index < 100);
        }
        // Control: the untouched message decrypts.
        assert_eq!(
            openpgp_decrypt(secret_armored, &rebuild(&seipd.body))
                .unwrap()
                .len(),
            plaintext.len()
        );
    }

    /// Replace every secret part of `armored_secret` by passphrase-protected (opaque) octets.
    fn passphrase_protected(armored_secret: &[u8]) -> Vec<u8> {
        let mut cert = Cert::from_bytes(armored_secret).unwrap();
        cert.primary.secret = Some(SecretKeyMaterial::Encrypted(vec![254, 9, 3, 7, 0, 1, 2, 3]));
        cert.to_armored().unwrap().as_bytes().to_vec()
    }

    #[test]
    fn test_openpgp_refuses_passphrase_protected_keys() {
        let (secret_armored, public_armored) = generate(PgpKeyProfile::Ed25519);
        let protected = passphrase_protected(&secret_armored);
        let ciphertext = openpgp_encrypt(&rng(), &public_armored, b"x").unwrap();
        let expected = "OpenPGP secret key is passphrase-protected; Decrypt/Sign are not supported";
        let error = openpgp_decrypt(&protected, &ciphertext).unwrap_err();
        assert!(error.to_string().contains(expected), "{error}");
        let error = openpgp_sign_detached(&rng(), &protected, b"x").unwrap_err();
        assert!(error.to_string().contains(expected), "{error}");
        // The protected key still parses and can be normalized and stripped to its public part.
        assert!(openpgp_normalize(&protected).unwrap().1);
        openpgp_public_from_secret(&protected).unwrap();
    }

    /// A subkey revoked by the primary key (type 0x28) is never an encryption recipient.
    #[test]
    fn test_openpgp_encrypt_skips_revoked_subkey() {
        let public = fixture!("test_openpgp_encrypt_skips_revoked_subkey_public.asc");
        let data = b"for the second subkey only";
        let ciphertext = openpgp_encrypt(&rng(), public, data).unwrap();
        openpgp_decrypt(
            fixture!("test_openpgp_encrypt_skips_revoked_subkey_secret_first.asc"),
            &ciphertext,
        )
        .unwrap_err();
        assert_eq!(
            &openpgp_decrypt(
                fixture!("test_openpgp_encrypt_skips_revoked_subkey_secret_last.asc"),
                &ciphertext
            )
            .unwrap()[..],
            data
        );
    }

    /// A certificate whose only encryption subkey is past its Key Expiration Time is refused.
    #[test]
    fn test_openpgp_encrypt_refuses_expired_subkey() {
        let data = b"expired";
        let error = openpgp_encrypt(
            &rng(),
            fixture!("test_openpgp_encrypt_refuses_expired_subkey_public_expired.asc"),
            data,
        )
        .unwrap_err();
        assert!(
            error.to_string().contains("no encryption-capable key"),
            "{error}"
        );
        // Control: the same certificate encrypts without the expired binding.
        openpgp_encrypt(
            &rng(),
            fixture!("test_openpgp_encrypt_refuses_expired_subkey_public_control.asc"),
            data,
        )
        .unwrap();
    }

    /// A signature made by a signing subkey that the primary key revoked is invalid.
    #[test]
    fn test_openpgp_verify_rejects_revoked_signing_subkey() {
        let signature =
            fixture!("test_openpgp_verify_rejects_revoked_signing_subkey_signature.pgp");
        let data = b"signed by the subkey";
        assert!(
            openpgp_verify_detached(
                fixture!("test_openpgp_verify_rejects_revoked_signing_subkey_public_valid.asc"),
                data,
                signature
            )
            .unwrap()
        );
        assert!(
            !openpgp_verify_detached(
                fixture!("test_openpgp_verify_rejects_revoked_signing_subkey_public_revoked.asc"),
                data,
                signature
            )
            .unwrap()
        );
    }

    /// A certificate revoked by its primary key (type 0x20), or whose primary key is past its Key
    /// Expiration Time, neither encrypts nor verifies.
    #[test]
    fn test_openpgp_refuses_revoked_or_expired_certificate() {
        let data = b"certificate validity";
        let signature =
            fixture!("test_openpgp_refuses_revoked_or_expired_certificate_signature.pgp");
        let public = fixture!("test_openpgp_refuses_revoked_or_expired_certificate_public.asc");
        let revoked = fixture!("test_openpgp_refuses_revoked_or_expired_certificate_revoked.asc");
        let expired = fixture!("test_openpgp_refuses_revoked_or_expired_certificate_expired.asc");

        openpgp_encrypt(&rng(), public, data).unwrap();
        assert!(openpgp_verify_detached(public, data, signature).unwrap());

        let error = openpgp_encrypt(&rng(), revoked, data).unwrap_err();
        assert!(error.to_string().contains("revoked"), "{error}");
        assert!(!openpgp_verify_detached(revoked, data, signature).unwrap());

        let error = openpgp_encrypt(&rng(), expired, data).unwrap_err();
        assert!(error.to_string().contains("expired"), "{error}");
        assert!(!openpgp_verify_detached(expired, data, signature).unwrap());
    }

    /// A key revoked with a SHA-1 revocation signature stays revoked (weak digests are refused for
    /// certifications and bindings, but never for revocations).
    #[test]
    fn test_openpgp_sha1_revocation_is_honoured() {
        use cosmian_kms_client_utils::openpgp_format::{
            HashAlgorithm, SignatureBuilder, SignatureType,
        };

        let (secret, public) = generate(PgpKeyProfile::Ed25519);
        openpgp_encrypt(&rng(), &public, PLAINTEXT).unwrap();
        let signature = openpgp_sign_detached(&rng(), &secret, DATA).unwrap();

        let mut cert = Cert::from_bytes(&secret).unwrap();
        let primary = cert.primary.public.clone();
        let builder = SignatureBuilder::new(
            4,
            SignatureType::KeyRevocation,
            PublicKeyAlgorithm::EddsaLegacy,
            HashAlgorithm::Sha1,
        )
        .creation_time(primary.created.saturating_add(1));
        let preimage = Cert::direct_key_preimage(&primary).unwrap();
        let digest = keys::sha1(&[&preimage, &builder.hashed_trailer().unwrap()]).unwrap();
        let material = keys::sign_digest(&cert.primary, HashAlgorithm::Sha1, &digest).unwrap();
        let prefix = [digest[0], digest[1]];
        cert.direct_signatures
            .push(builder.build(Vec::new(), prefix, material).unwrap());
        let revoked = cert.to_public().to_armored().unwrap();

        let error = openpgp_encrypt(&rng(), revoked.as_bytes(), PLAINTEXT).unwrap_err();
        assert!(error.to_string().contains("revoked"), "{error}");
        assert!(!openpgp_verify_detached(revoked.as_bytes(), DATA, &signature).unwrap());
    }

    /// `ECDSA` primary keys built with OpenSSL sign and verify through the EC path, with a digest
    /// at least as large as the curve (RFC 9580 Section 5.2.3.2).
    #[test]
    fn test_openpgp_ecdsa_primary_sign_verify() {
        use cosmian_kms_client_utils::openpgp_format::{HashAlgorithm, Signature};

        for (nid, oid, hash) in [
            (
                Nid::X9_62_PRIME256V1,
                &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07][..],
                HashAlgorithm::Sha256,
            ),
            (
                Nid::SECP384R1,
                &[0x2B, 0x81, 0x04, 0x00, 0x22][..],
                HashAlgorithm::Sha384,
            ),
            (
                Nid::SECP521R1,
                &[0x2B, 0x81, 0x04, 0x00, 0x23][..],
                HashAlgorithm::Sha512,
            ),
        ] {
            let signature = ecdsa_sign_verify(nid, oid);
            let packets = parse_packets(&signature).unwrap();
            assert_eq!(
                Signature::parse(&packets[0].body).unwrap().hash_algo(),
                hash,
                "{nid:?}"
            );
        }
    }

    /// Signs [`DATA`] with a fresh `ECDSA` primary key on `nid`, checks the signature verifies (and
    /// not over other data) and returns it.
    fn ecdsa_sign_verify(nid: Nid, oid: &[u8]) -> Vec<u8> {
        let group = EcGroup::from_curve_name(nid).unwrap();
        let ec_key = EcKey::generate(&group).unwrap();
        let mut ctx = BigNumContext::new().unwrap();
        let point = ec_key
            .public_key()
            .to_bytes(&group, PointConversionForm::UNCOMPRESSED, &mut ctx)
            .unwrap();
        let key = Key {
            public: PublicKeyPacket {
                version: 4,
                created: 1_700_000_000,
                legacy_valid_days: None,
                algorithm: PublicKeyAlgorithm::Ecdsa,
                params: PublicParams::Ecdsa {
                    oid: oid.to_vec(),
                    point: Mpi::from_be_bytes(&point).unwrap(),
                },
            },
            secret: Some(SecretKeyMaterial::Mpi(Zeroizing::new(
                ec_key.private_key().to_vec(),
            ))),
        };
        let cert = Cert {
            primary: key,
            direct_signatures: Vec::new(),
            user_ids: Vec::new(),
            user_attributes: Vec::new(),
            subkeys: Vec::new(),
        };
        let secret = cert.to_armored().unwrap();
        let public = cert.to_public().to_armored().unwrap();
        assert_eq!(
            openpgp_key_metadata(secret.as_bytes()).unwrap().0,
            Some(CryptographicAlgorithm::ECDSA)
        );
        let signature = openpgp_sign_detached(&rng(), secret.as_bytes(), DATA).unwrap();
        assert!(openpgp_verify_detached(public.as_bytes(), DATA, &signature).unwrap());
        assert!(
            !openpgp_verify_detached(public.as_bytes(), &tamper_data(DATA), &signature).unwrap()
        );
        signature
    }

    /// Unprotected `GnuPG` Ed25519 + Cv25519 key whose Ed25519 secret seed starts with `0x00`
    /// (written as a fixed-width MPI): it imports, signs and decrypts.
    const GNUPG_ZERO_LEADING_SEED_KEY: &str =
        include_str!("fixtures/gnupg_zero_leading_seed_secret.asc");

    #[test]
    fn test_openpgp_gnupg_key_with_zero_leading_seed() {
        let secret = GNUPG_ZERO_LEADING_SEED_KEY.as_bytes();
        let (normalized, is_secret) = openpgp_normalize(secret).unwrap();
        assert!(is_secret);
        let public = openpgp_public_from_secret(&normalized).unwrap();
        // GnuPG's own self-signatures and subkey binding verify, so the key can receive messages.
        let ciphertext = openpgp_encrypt(&rng(), &public, DATA).unwrap();
        assert_eq!(&openpgp_decrypt(secret, &ciphertext).unwrap()[..], DATA);
        let signature = openpgp_sign_detached(&rng(), secret, DATA).unwrap();
        assert!(openpgp_verify_detached(&public, DATA, &signature).unwrap());
    }

    /// Detached or revocation signature by the primary key of `cert`, over `preimage`.
    fn signed_by_primary(
        cert: &Cert,
        builder: &cosmian_kms_client_utils::openpgp_format::SignatureBuilder,
        preimage: &[u8],
    ) -> cosmian_kms_client_utils::openpgp_format::Signature {
        use cosmian_kms_client_utils::openpgp_format::HashAlgorithm;

        let digest = keys::digest(
            HashAlgorithm::Sha256,
            &[preimage, &builder.hashed_trailer().unwrap()],
        )
        .unwrap();
        let material = keys::sign_digest(&cert.primary, HashAlgorithm::Sha256, &digest).unwrap();
        builder
            .build(Vec::new(), [digest[0], digest[1]], material)
            .unwrap()
    }

    fn primary_builder(
        sig_type: cosmian_kms_client_utils::openpgp_format::SignatureType,
    ) -> cosmian_kms_client_utils::openpgp_format::SignatureBuilder {
        use cosmian_kms_client_utils::openpgp_format::{HashAlgorithm, SignatureBuilder};

        SignatureBuilder::new(
            4,
            sig_type,
            PublicKeyAlgorithm::EddsaLegacy,
            HashAlgorithm::Sha256,
        )
    }

    /// Armored secret key of `secret` carrying a key revocation signature built with `builder`.
    fn revoked_secret(
        secret: &[u8],
        builder: &cosmian_kms_client_utils::openpgp_format::SignatureBuilder,
    ) -> Vec<u8> {
        let mut cert = Cert::from_bytes(secret).unwrap();
        let preimage = Cert::direct_key_preimage(&cert.primary.public).unwrap();
        let signature = signed_by_primary(&cert, builder, &preimage);
        cert.direct_signatures.push(signature);
        cert.to_armored().unwrap().as_bytes().to_vec()
    }

    /// A signature is refused once its Signature Expiration Time has passed and when it is dated
    /// in the future, but not when it is simply old.
    #[test]
    fn test_openpgp_verify_enforces_signature_validity_window() {
        use cosmian_kms_client_utils::openpgp_format::SignatureType;

        let (secret, public) = generate(PgpKeyProfile::Ed25519);
        let cert = Cert::from_bytes(&secret).unwrap();
        let now = keys::now_u32();
        let verifies = |created: u32, ttl: Option<u32>| {
            let mut builder = primary_builder(SignatureType::Binary).creation_time(created);
            if let Some(ttl) = ttl {
                builder = builder.signature_expiration(ttl);
            }
            let mut signature = Vec::new();
            signed_by_primary(&cert, &builder, DATA)
                .write_to(&mut signature)
                .unwrap();
            openpgp_verify_detached(&public, DATA, &signature).unwrap()
        };
        assert!(verifies(now - 100, None));
        assert!(verifies(now - 100, Some(1000)));
        assert!(!verifies(now - 100, Some(50)), "expired signature");
        assert!(!verifies(now + 2 * 86_400, None), "future-dated signature");
    }

    /// A revoked certificate is not used to sign, and a revocation stays in force even when it
    /// carries a critical subpacket this implementation does not understand.
    #[test]
    fn test_openpgp_sign_refuses_revoked_certificate() {
        use cosmian_kms_client_utils::openpgp_format::{
            SignatureType,
            signature::{Subpacket, SubpacketValue},
        };

        let (secret, _) = generate(PgpKeyProfile::Ed25519);
        openpgp_sign_detached(&rng(), &secret, DATA).unwrap();
        let created = Cert::from_bytes(&secret).unwrap().primary.public.created;

        let plain = primary_builder(SignatureType::KeyRevocation).creation_time(created + 1);
        let critical = primary_builder(SignatureType::KeyRevocation)
            .creation_time(created + 1)
            .hashed(Subpacket {
                critical: true,
                value: SubpacketValue::Raw {
                    id: 100,
                    data: vec![1],
                },
            });
        for builder in [plain, critical] {
            let revoked = revoked_secret(&secret, &builder);
            let error = openpgp_sign_detached(&rng(), &revoked, DATA).unwrap_err();
            assert!(error.to_string().contains("revoked"), "{error}");
            let public = openpgp_public_from_secret(&revoked).unwrap();
            let error = openpgp_encrypt(&rng(), &public, PLAINTEXT).unwrap_err();
            assert!(error.to_string().contains("revoked"), "{error}");
        }
    }

    /// A wrong key and a corrupted body fail identically: a distinct error once a session key
    /// passes its checksum would be a padding-oracle signal.
    #[test]
    fn test_openpgp_decrypt_failures_are_indistinguishable() {
        let (secret, public) = generate(PgpKeyProfile::Ed25519);
        let (other, _) = generate(PgpKeyProfile::Ed25519);
        let ciphertext = openpgp_encrypt(&rng(), &public, PLAINTEXT).unwrap();
        let wrong_key = openpgp_decrypt(&other, &ciphertext)
            .unwrap_err()
            .to_string();
        let mut tampered = ciphertext;
        *tampered.last_mut().unwrap() ^= 1;
        let corrupted = openpgp_decrypt(&secret, &tampered).unwrap_err().to_string();
        assert_eq!(wrong_key, corrupted);
    }

    /// Legacy RSA keys still verify and decrypt; only new output needs 2048 bits, and no
    /// operation accepts an oversized modulus.
    #[test]
    fn test_openpgp_rsa_modulus_bounds() {
        let modulus = |octets: usize| Mpi::from_be_bytes(&vec![0xFF; octets]).unwrap();
        keys::check_rsa_modulus(&modulus(128)).unwrap();
        keys::check_rsa_output_modulus(&modulus(128)).unwrap_err();
        keys::check_rsa_output_modulus(&modulus(256)).unwrap();
        keys::check_rsa_modulus(&modulus(2049)).unwrap_err();
    }

    #[test]
    fn test_openpgp_debug_output_hides_secrets() {
        let (secret, _) = generate(PgpKeyProfile::Ed25519);
        let cert = Cert::from_bytes(&secret).unwrap();
        let (SecretKeyMaterial::Mpi(bytes) | SecretKeyMaterial::Octets(bytes)) =
            cert.primary.secret.as_ref().unwrap()
        else {
            panic!("an Ed25519 secret is a single value");
        };
        let needle = format!("{:?}", &bytes[..8]);
        let needle = needle.trim_matches(['[', ']']);
        let packets = parse_packets(&cert.to_binary().unwrap()).unwrap();
        let dump = format!("{cert:?} {packets:?}");
        assert!(!dump.contains(needle), "secret bytes in Debug output");
    }

    /// Replaces the binding signatures of the first subkey of `secret` with `bindings`, each given
    /// as `(creation time, key flags, signed over the right data)`, and returns the public cert.
    fn with_bindings(secret: &[u8], bindings: &[(u32, u8, bool)]) -> Vec<u8> {
        use cosmian_kms_client_utils::openpgp_format::{KeyFlags, SignatureType};

        let mut cert = Cert::from_bytes(secret).unwrap();
        let primary = cert.primary.public.clone();
        let issuer = keys::fingerprint(&primary).unwrap();
        let sub = cert.subkeys[0].key.public.clone();
        let genuine = Cert::subkey_binding_preimage(&primary, &sub).unwrap();
        cert.subkeys[0].signatures = bindings
            .iter()
            .map(|&(created, flags, valid)| {
                let builder = primary_builder(SignatureType::SubkeyBinding)
                    .creation_time(created)
                    .key_flags(KeyFlags(flags))
                    .issuer_fingerprint(primary.version, issuer.clone());
                let preimage: &[u8] = if valid { &genuine } else { b"junk" };
                signed_by_primary(&cert, &builder, preimage)
            })
            .collect();
        cert.to_public().to_armored().unwrap().as_bytes().to_vec()
    }

    /// A key whose expiry was extended more than the per-component cap keeps its newest binding:
    /// the encryption flag lives only on the last of ten appended bindings.
    #[test]
    fn test_openpgp_newest_binding_wins_after_many_extensions() {
        const ENCRYPT: u8 = 0x04;
        const CERTIFY: u8 = 0x01;
        let (secret, _) = generate(PgpKeyProfile::Ed25519);
        let base = Cert::from_bytes(&secret).unwrap().subkeys[0]
            .key
            .public
            .created;
        let mut bindings: Vec<(u32, u8, bool)> =
            (0..9).map(|i| (base + i, CERTIFY, true)).collect();
        bindings.push((base + 9, ENCRYPT, true));
        let public = with_bindings(&secret, &bindings);
        openpgp_encrypt(&rng(), &public, PLAINTEXT).unwrap();
    }

    /// Verification work is bounded: bindings that name the primary key but do not verify use up
    /// the cap when they are newer than the genuine one, and only then.
    #[test]
    fn test_openpgp_junk_bindings_are_bounded_by_the_cap() {
        const ENCRYPT: u8 = 0x04;
        let (secret, _) = generate(PgpKeyProfile::Ed25519);
        let base = Cert::from_bytes(&secret).unwrap().subkeys[0]
            .key
            .public
            .created;
        let with_junk = |junk: u32| {
            let mut bindings = vec![(base, ENCRYPT, true)];
            bindings.extend((1..=junk).map(|i| (base + i, ENCRYPT, false)));
            with_bindings(&secret, &bindings)
        };
        // Cap is 8: seven newer junk bindings leave room for the genuine one, eight do not.
        openpgp_encrypt(&rng(), &with_junk(7), PLAINTEXT).unwrap();
        openpgp_encrypt(&rng(), &with_junk(8), PLAINTEXT).unwrap_err();
    }

    /// Public certificate of `secret` with `junk` signatures of type `sig_type` that name the
    /// primary key but do not verify, newer than the genuine ones, added by `place`.
    fn with_junk_signatures(
        secret: &[u8],
        sig_type: cosmian_kms_client_utils::openpgp_format::SignatureType,
        junk: u32,
        place: impl Fn(&mut Cert, cosmian_kms_client_utils::openpgp_format::Signature),
    ) -> Vec<u8> {
        let mut cert = Cert::from_bytes(secret).unwrap();
        let created = cert.primary.public.created;
        for i in 1..=junk {
            let builder = primary_builder(sig_type).creation_time(created + i);
            let signature = signed_by_primary(&cert, &builder, b"junk");
            place(&mut cert, signature);
        }
        cert.to_public().to_armored().unwrap().as_bytes().to_vec()
    }

    /// Revocations past the per-component cap fail closed: an uninspected one could be genuine.
    #[test]
    fn test_openpgp_revocations_over_the_cap_fail_closed() {
        use cosmian_kms_client_utils::openpgp_format::SignatureType;

        let (secret, _) = generate(PgpKeyProfile::Ed25519);
        let key_revocations = |junk| {
            with_junk_signatures(&secret, SignatureType::KeyRevocation, junk, |cert, sig| {
                cert.direct_signatures.push(sig);
            })
        };
        openpgp_encrypt(&rng(), &key_revocations(8), PLAINTEXT).unwrap();
        let error = openpgp_encrypt(&rng(), &key_revocations(9), PLAINTEXT).unwrap_err();
        assert!(error.to_string().contains("revoked"), "{error}");

        let subkey_revocations = |junk| {
            with_junk_signatures(
                &secret,
                SignatureType::SubkeyRevocation,
                junk,
                |cert, sig| {
                    cert.subkeys[0].signatures.push(sig);
                },
            )
        };
        openpgp_encrypt(&rng(), &subkey_revocations(8), PLAINTEXT).unwrap();
        openpgp_encrypt(&rng(), &subkey_revocations(9), PLAINTEXT).unwrap_err();
    }

    /// Expiry fails closed when the cap hides every genuine self-signature of a User ID (an
    /// uninspected one could be the newest and carry an expiry), and when User IDs exceed theirs.
    #[test]
    fn test_openpgp_self_signatures_over_the_cap_fail_closed() {
        use cosmian_kms_client_utils::openpgp_format::SignatureType;

        let (secret, _) = generate(PgpKeyProfile::Ed25519);
        let certifications = |junk| {
            with_junk_signatures(
                &secret,
                SignatureType::PositiveCertification,
                junk,
                |cert, sig| cert.user_ids[0].signatures.push(sig),
            )
        };
        // One genuine self-signature: seven newer junk ones leave it inspected, eight do not.
        openpgp_encrypt(&rng(), &certifications(7), PLAINTEXT).unwrap();
        let error = openpgp_encrypt(&rng(), &certifications(8), PLAINTEXT).unwrap_err();
        assert!(error.to_string().contains("too many"), "{error}");

        let mut cert = Cert::from_bytes(&secret).unwrap();
        let user = cert.user_ids[0].clone();
        cert.user_ids = vec![user; 17];
        let many_users = cert.to_public().to_armored().unwrap();
        let error = openpgp_encrypt(&rng(), many_users.as_bytes(), PLAINTEXT).unwrap_err();
        assert!(error.to_string().contains("too many"), "{error}");
    }

    /// A primary key whose newest self-signature flags it for certification only neither signs
    /// nor has its data signatures accepted (RFC 9580 Section 5.2.3.29).
    #[test]
    fn test_openpgp_primary_key_flags_restrict_signing() {
        use cosmian_kms_client_utils::openpgp_format::{KeyFlags, SignatureType};

        let (secret, public) = generate(PgpKeyProfile::Ed25519);
        let signature = openpgp_sign_detached(&rng(), &secret, DATA).unwrap();
        assert!(openpgp_verify_detached(&public, DATA, &signature).unwrap());

        let mut cert = Cert::from_bytes(&secret).unwrap();
        let primary = cert.primary.public.clone();
        let builder = primary_builder(SignatureType::PositiveCertification)
            .creation_time(primary.created + 1)
            .key_flags(KeyFlags(KeyFlags::CERTIFY));
        let preimage = Cert::certification_preimage(&primary, &cert.user_ids[0].user_id).unwrap();
        let certify_only = signed_by_primary(&cert, &builder, &preimage);
        cert.user_ids[0].signatures.push(certify_only);
        let secret = cert.to_armored().unwrap();
        let public = cert.to_public().to_armored().unwrap();

        let error = openpgp_sign_detached(&rng(), secret.as_bytes(), DATA).unwrap_err();
        assert!(
            error.to_string().contains("not flagged for signing"),
            "{error}"
        );
        assert!(!openpgp_verify_detached(public.as_bytes(), DATA, &signature).unwrap());
    }
}
