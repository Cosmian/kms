//! Sealed box (`crypto_box_seal`) compatible with libsodium, built on `OpenSSL` for X25519 and on
//! `RustCrypto` for the `XSalsa20-Poly1305` part.
//!
//! Wire format: `epk (32) || tag (16) || ciphertext`, where
//! `key = HSalsa20(X25519(esk, pk), 0^16)` and `nonce = BLAKE2b-24(epk || pk)`.

use blake2::{
    Blake2bVar,
    digest::{Update, VariableOutput},
};
use cosmian_logger::trace;
use crypto_secretbox::{
    KeyInit, XSalsa20Poly1305,
    aead::{Aead, generic_array::GenericArray},
    consts::{U10, U16},
};
use openssl::{
    bn::{BigNum, BigNumContext},
    derive::Deriver,
    hash::{MessageDigest, hash},
    pkey::{Id, PKey, Private, Public},
};
use zeroize::Zeroizing;

use crate::{
    crypto::{
        KmsRng,
        elliptic_curves::{
            ED25519_PRIVATE_KEY_LENGTH, ED25519_PUBLIC_KEY_LENGTH, X25519_PRIVATE_KEY_LENGTH,
            X25519_PUBLIC_KEY_LENGTH,
        },
    },
    crypto_bail,
    error::CryptoError,
};

const NONCE_LENGTH: usize = 24;
const TAG_LENGTH: usize = 16;

/// `nonce = BLAKE2b-192(epk || recipient_pk)`
fn seal_nonce(epk: &[u8], pk: &[u8]) -> Result<[u8; NONCE_LENGTH], CryptoError> {
    let mut hasher = Blake2bVar::new(NONCE_LENGTH)
        .map_err(|e| CryptoError::Default(format!("BLAKE2b init: {e}")))?;
    hasher.update(epk);
    hasher.update(pk);
    let mut nonce = [0_u8; NONCE_LENGTH];
    hasher
        .finalize_variable(&mut nonce)
        .map_err(|e| CryptoError::Default(format!("BLAKE2b output: {e}")))?;
    Ok(nonce)
}

/// `HSalsa20(X25519(sk, pk), 0^16)`: the `crypto_box` precomputed key.
fn box_key(sk: &PKey<Private>, pk: &PKey<Public>) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    let mut deriver = Deriver::new(sk)?;
    deriver.set_peer(pk)?;
    let shared = Zeroizing::new(deriver.derive_to_vec()?);
    let shared: &[u8; 32] = shared.as_slice().try_into().map_err(|e| {
        CryptoError::Default(format!("unexpected X25519 shared secret length: {e}"))
    })?;
    // A low-order peer point yields an all-zero secret: refuse it rather than derive a key from it.
    if openssl::memcmp::eq(shared, &[0_u8; 32]) {
        crypto_bail!("invalid X25519 public key");
    }
    let key = salsa20::hsalsa::<U10>(
        GenericArray::from_slice(shared),
        &GenericArray::<u8, U16>::default(),
    );
    Ok(Zeroizing::new(key.into()))
}

/// Montgomery `u = (1 + y) / (1 - y) mod 2^255-19` of an Ed25519 public key.
fn ed25519_public_to_x25519(ed: &[u8]) -> Result<[u8; X25519_PUBLIC_KEY_LENGTH], CryptoError> {
    let mut y_be: Vec<u8> = ed.iter().rev().copied().collect();
    if let Some(first) = y_be.first_mut() {
        *first &= 0x7f; // drop the sign bit of x
    }
    let mut p_be = [0xff_u8; 32];
    p_be[0] = 0x7f;
    p_be[31] = 0xed;
    let p = BigNum::from_slice(&p_be)?;
    let y = BigNum::from_slice(&y_be)?;
    // RFC 8032 Section 5.1.3: y must be canonical (< p); libsodium refuses the others as well.
    if y >= p {
        crypto_bail!("invalid Ed25519 public key: non-canonical encoding");
    }
    let one = BigNum::from_u32(1)?;
    let mut ctx = BigNumContext::new()?;
    let mut num = BigNum::new()?;
    num.mod_add(&one, &y, &p, &mut ctx)?;
    let mut den = BigNum::new()?;
    den.mod_sub(&one, &y, &p, &mut ctx)?;
    if den.num_bits() == 0 {
        crypto_bail!("invalid Ed25519 public key: cannot convert to X25519");
    }
    let mut inv = BigNum::new()?;
    inv.mod_inverse(&den, &p, &mut ctx)?;
    let mut u = BigNum::new()?;
    u.mod_mul(&num, &inv, &p, &mut ctx)?;
    let u_be = u.to_vec_padded(32)?;
    u_be.iter()
        .rev()
        .copied()
        .collect::<Vec<u8>>()
        .try_into()
        .map_err(|v: Vec<u8>| {
            CryptoError::Default(format!("unexpected X25519 key length: {}", v.len()))
        })
}

/// Encrypt `plaintext` data using `pubkey`, a Curve 25519 public key, following ECIES
/// in a way that is compatible with libsodium `crypto_box_seal`.
///
/// The ephemeral X25519 key is drawn directly from `KmsRng`; no other entropy is needed since
/// the nonce is derived from the public keys.
pub(super) fn sealbox_encrypt(
    rng: &KmsRng,
    public_key: &PKey<Public>,
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let raw = public_key.raw_public_key()?;
    let pk_bytes: [u8; X25519_PUBLIC_KEY_LENGTH] = match public_key.id() {
        Id::ED25519 => {
            trace!("Ed25519");
            if raw.len() != ED25519_PUBLIC_KEY_LENGTH {
                crypto_bail!("invalid Ed25519 public key length: {}", raw.len());
            }
            ed25519_public_to_x25519(&raw)?
        }
        Id::X25519 => {
            trace!("X25519");
            raw.try_into().map_err(|v: Vec<u8>| {
                CryptoError::Default(format!("invalid X25519 public key length: {}", v.len()))
            })?
        }
        _ => {
            crypto_bail!(
                "Public key id not supported for SalsaSealbox encryption: {:?}",
                public_key.id()
            );
        }
    };
    let recipient = PKey::public_key_from_raw_bytes(&pk_bytes, Id::X25519)?;

    let mut esk_bytes = Zeroizing::new([0_u8; X25519_PRIVATE_KEY_LENGTH]);
    rng.fill_bytes(esk_bytes.as_mut_slice())?;
    let esk = PKey::private_key_from_raw_bytes(esk_bytes.as_slice(), Id::X25519)?;
    let epk = esk.raw_public_key()?;

    let key = box_key(&esk, &recipient)?;
    let nonce = seal_nonce(&epk, &pk_bytes)?;
    let sealed = XSalsa20Poly1305::new(GenericArray::from_slice(key.as_slice()))
        .encrypt(GenericArray::from_slice(&nonce), plaintext)
        .map_err(|e| CryptoError::Default(format!("SalsaSealbox encryption failed: {e}")))?;

    let mut out = epk;
    out.extend_from_slice(&sealed);
    Ok(out)
}

/// Decrypt `ciphertext` data using `privkey`, a curve 25519 private key following ECIES
/// in a way compatible with `crypto_box_seal_open` provided by libsodium.
pub(super) fn sealbox_decrypt(
    private_key: &PKey<Private>,
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let raw = private_key.raw_private_key()?;
    let raw = Zeroizing::new(raw);
    let sk = match private_key.id() {
        Id::ED25519 => {
            if raw.len() != ED25519_PRIVATE_KEY_LENGTH {
                crypto_bail!("invalid Ed25519 private key length: {}", raw.len());
            }
            // X25519 scalar = SHA-512(seed)[..32]; OpenSSL clamps it when used.
            let digest = Zeroizing::new(hash(MessageDigest::sha512(), &raw)?.to_vec());
            PKey::private_key_from_raw_bytes(
                digest.get(..X25519_PRIVATE_KEY_LENGTH).unwrap_or_default(),
                Id::X25519,
            )?
        }
        Id::X25519 => PKey::private_key_from_raw_bytes(&raw, Id::X25519)?,
        x => {
            crypto_bail!(
                "Private key id not supported for Salsa SealedBox decryption: {:?}",
                x
            );
        }
    };
    if ciphertext.len() < X25519_PUBLIC_KEY_LENGTH + TAG_LENGTH {
        crypto_bail!("SalsaSealbox ciphertext too short");
    }
    let (epk_bytes, sealed) = ciphertext.split_at(X25519_PUBLIC_KEY_LENGTH);
    let epk = PKey::public_key_from_raw_bytes(epk_bytes, Id::X25519)?;
    let pk = sk.raw_public_key()?;

    let key = box_key(&sk, &epk)?;
    let nonce = seal_nonce(epk_bytes, &pk)?;
    let plaintext = XSalsa20Poly1305::new(GenericArray::from_slice(key.as_slice()))
        .decrypt(GenericArray::from_slice(&nonce), sealed)
        .map_err(|e| CryptoError::Default(format!("SalsaSealbox decryption failed: {e}")))?;
    Ok(Zeroizing::new(plaintext))
}

#[cfg(test)]
mod tests {
    use super::*;

    const MSG: &[u8] = b"libsodium sealed box vector";
    // Generated with libsodium (PyNaCl 1.5.0) `SealedBox`.
    const X_PRIV: &str = "2122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f40";
    const X_PUB: &str = "5869aff450549732cbaaed5e5df9b30a6da31cb0e5742bad5ad4a1a768f1a67b";
    const X_CT: &str = "817f9a7e3146fc8a3f801d7d020829cd05415927591b5a2e00af0e7a684aaf3899538a60c340fc70125e2c1782816d1309c467d3f99bdb1646a9b16ba5ee8f9de5e9a37d4c634d3bbf0f5d";
    const ED_SEED: &str = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";
    const ED_PUB: &str = "79b5562e8fe654f94078b112e8a98ba7901f853ae695bed7e0e3910bad049664";
    const ED_CT: &str = "7e731e8e00f748f2befeb1866acf0ebd94e9dd622d41b42ef75a3a4535fb3202fcb956fed0f934cbaeef691983f5f0296c8bcacd56f864a50366b36380b4af28ca5cb47b7b9cd72c380f5d";

    fn dec(s: &str) -> Vec<u8> {
        hex::decode(s).expect("hex")
    }

    #[test]
    fn ed25519_to_x25519_refuses_non_canonical_y() {
        // y = p = 2^255 - 19 encodes the same point as y = 0 but is not canonical (little endian).
        let mut y = [0xff_u8; 32];
        y[0] = 0xed;
        y[31] = 0x7f;
        ed25519_public_to_x25519(&y).expect_err("non-canonical y");
    }

    #[test]
    fn libsodium_x25519_known_answer() {
        let sk = PKey::private_key_from_raw_bytes(&dec(X_PRIV), Id::X25519).expect("sk");
        let pk = PKey::public_key_from_raw_bytes(&dec(X_PUB), Id::X25519).expect("pk");
        assert_eq!(&*sealbox_decrypt(&sk, &dec(X_CT)).expect("decrypt"), MSG);
        let ct = sealbox_encrypt(&KmsRng::new(), &pk, MSG).expect("encrypt");
        assert_eq!(ct.len(), dec(X_CT).len());
        assert_eq!(&*sealbox_decrypt(&sk, &ct).expect("roundtrip"), MSG);
        let mut bad = dec(X_CT);
        *bad.last_mut().expect("non-empty") ^= 1;
        sealbox_decrypt(&sk, &bad).expect_err("tampered");
    }

    /// The box key derivation refuses a low-order peer point (u = 0), whose X25519 shared secret
    /// is all zeros and therefore known to anyone.
    #[test]
    fn box_key_refuses_low_order_peer() {
        let sk = PKey::private_key_from_raw_bytes(&dec(X_PRIV), Id::X25519).expect("sk");
        let low_order =
            PKey::public_key_from_raw_bytes(&[0_u8; X25519_PUBLIC_KEY_LENGTH], Id::X25519)
                .expect("u = 0 is a valid encoding");
        box_key(&sk, &low_order).expect_err("low-order peer");
    }

    #[test]
    fn libsodium_ed25519_known_answer() {
        let sk = PKey::private_key_from_raw_bytes(&dec(ED_SEED), Id::ED25519).expect("sk");
        let pk = PKey::public_key_from_raw_bytes(&dec(ED_PUB), Id::ED25519).expect("pk");
        assert_eq!(&*sealbox_decrypt(&sk, &dec(ED_CT)).expect("decrypt"), MSG);
        let ct = sealbox_encrypt(&KmsRng::new(), &pk, MSG).expect("encrypt");
        assert_eq!(&*sealbox_decrypt(&sk, &ct).expect("roundtrip"), MSG);
        // wrong recipient
        let other = PKey::private_key_from_raw_bytes(&dec(X_PRIV), Id::X25519).expect("other");
        sealbox_decrypt(&other, &dec(ED_CT)).expect_err("wrong key");
    }
}
