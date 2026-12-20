//! `OpenPGP` message encryption and decryption (RFC 9580 Sections 5.1, 5.7, 5.13).
//!
//! Recipients with a v4 key get a v3 PKESK and a SEIPD v1 packet (AES-256 CFB + SHA-1 MDC);
//! recipients with a v6 key get a v6 PKESK and a SEIPD v2 packet (AES-256 OCB, chunked).
//! Decryption also reads SEIPD v2 with GCM and AES-128/192. Plaintext is only returned after
//! the whole message authenticated (MDC, or every AEAD chunk tag and the final tag); packets
//! without integrity protection (SED) are refused.

use std::io::Read;

use cosmian_kms_client_utils::openpgp_format::{
    Cert, HashAlgorithm, Key, Mpi, Packet, PublicKeyAlgorithm, PublicKeyPacket, PublicParams,
    SecretKeyMaterial, Tag, armor,
    packet::{parse_packets, write_packet},
};
use flate2::read::{DeflateDecoder, ZlibDecoder};
use openssl::{
    md::Md,
    memcmp,
    pkey::Id,
    pkey_ctx::PkeyCtx,
    rsa::Padding,
    symm::{Cipher, decrypt, decrypt_aead, encrypt, encrypt_aead},
};
use zeroize::Zeroizing;

use super::keys::{
    OID_CURVE25519, PASSPHRASE_PROTECTED, check_rsa_output_modulus, digest, fingerprint, key_id,
    left_pad, rsa_private_key, sha1, x25519_private_key, x25519_shared,
};
use crate::{
    crypto::{
        KmsRng,
        rsa::ckm_rsa_pkcs::ckm_rsa_pkcs_decrypt,
        symmetric::rfc3394::{rfc3394_unwrap, rfc3394_wrap},
    },
    crypto_bail, crypto_error,
    error::CryptoError,
};

const SYM_AES128: u8 = 7;
const SYM_AES192: u8 = 8;
const SYM_AES256: u8 = 9;
const AEAD_OCB: u8 = 2;
const AEAD_GCM: u8 = 3;
/// SEIPD v2 chunk size octet `c`: chunks of `2^(c+6)` octets (64 KiB).
const CHUNK_SIZE_OCTET: u8 = 10;
const AEAD_TAG_LEN: usize = 16;
/// New-format encoding of the SEIPD packet tag, bound into the SEIPD v2 key derivation and AAD.
const SEIPD_TAG_OCTET: u8 = 0xD2;
/// Decompressed data may exceed the plaintext limit by the packet framing around the literal data.
const COMPRESSION_HEADROOM: u64 = 1024 * 1024;
/// A compressed packet inside a compressed packet is accepted, deeper nesting is not.
const MAX_COMPRESSION_DEPTH: u8 = 2;

const fn sym_key_len(algorithm: u8) -> Option<usize> {
    match algorithm {
        SYM_AES128 => Some(16),
        SYM_AES192 => Some(24),
        SYM_AES256 => Some(32),
        _ => None,
    }
}

fn cfb_cipher(algorithm: u8) -> Option<Cipher> {
    match algorithm {
        SYM_AES128 => Some(Cipher::aes_128_cfb128()),
        SYM_AES192 => Some(Cipher::aes_192_cfb128()),
        SYM_AES256 => Some(Cipher::aes_256_cfb128()),
        _ => None,
    }
}

/// Whether `key` is a key this module can encrypt to.
pub(super) fn supports_recipient(key: &PublicKeyPacket) -> bool {
    match &key.params {
        PublicParams::Rsa { n, .. } => {
            key.algorithm != PublicKeyAlgorithm::RsaSignOnly && check_rsa_output_modulus(n).is_ok()
        }
        PublicParams::X25519 { .. } => true,
        PublicParams::Ecdh { oid, .. } => oid == OID_CURVE25519,
        _ => false,
    }
}

fn checksum(data: &[u8]) -> [u8; 2] {
    data.iter()
        .fold(0_u16, |sum, byte| sum.wrapping_add(u16::from(*byte)))
        .to_be_bytes()
}

/// AES Key Wrap (RFC 3394) on the shared `OpenSSL` EVP implementation, whose cipher context
/// cleanses the key schedule of the (secret) key-encryption key when freed.
fn aes_wrap(kek: &[u8], input: &[u8]) -> Result<Vec<u8>, CryptoError> {
    rfc3394_wrap(input, kek)
}

/// AES Key Unwrap (RFC 3394); fails unless the integrity register matches.
fn aes_unwrap(kek: &[u8], wrapped: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    rfc3394_unwrap(wrapped, kek).map_err(|_e| crypto_error!("invalid wrapped OpenPGP session key"))
}

/// HKDF-SHA256 (RFC 5869) through `OpenSSL`.
fn hkdf_sha256(
    ikm: &[u8],
    salt: Option<&[u8]>,
    info: &[u8],
    len: usize,
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let mut ctx = PkeyCtx::new_id(Id::HKDF)?;
    ctx.derive_init()?;
    ctx.set_hkdf_md(Md::sha256())?;
    if let Some(salt) = salt {
        ctx.set_hkdf_salt(salt)?;
    }
    ctx.set_hkdf_key(ikm)?;
    ctx.add_hkdf_info(info)?;
    let mut out = Zeroizing::new(vec![0_u8; len]);
    ctx.derive(Some(&mut out))?;
    Ok(out)
}

/// Session key recovered from a PKESK.
struct SessionKey {
    /// Symmetric algorithm, present for v3 PKESKs only (v6 carries it in the SEIPD v2 header).
    sym_alg: Option<u8>,
    key: Zeroizing<Vec<u8>>,
}

/// Session key from a decrypted PKESK payload: `[algorithm] || key || checksum`
/// (RFC 9580 Sections 5.1.3 and 5.1.4; the algorithm octet only exists in v3 PKESKs).
fn decode_session_key(decrypted: &[u8], v3: bool) -> Result<SessionKey, CryptoError> {
    let invalid = || crypto_error!("invalid OpenPGP session key");
    let (sym_alg, key_and_checksum) = if v3 {
        let (&algorithm, rest) = decrypted.split_first().ok_or_else(invalid)?;
        let key_len = sym_key_len(algorithm).ok_or_else(invalid)?;
        if Some(rest.len()) != key_len.checked_add(2) {
            return Err(invalid());
        }
        (Some(algorithm), rest)
    } else {
        (None, decrypted)
    };
    let (key, sum) = key_and_checksum
        .split_at_checked(key_and_checksum.len().saturating_sub(2))
        .ok_or_else(invalid)?;
    if sum != checksum(key) {
        return Err(invalid());
    }
    Ok(SessionKey {
        sym_alg,
        key: Zeroizing::new(key.to_vec()),
    })
}

/// MPI at the start of `data` and what follows it.
fn split_mpi(data: &[u8]) -> Option<(&[u8], &[u8])> {
    let (header, rest) = data.split_at_checked(2)?;
    let bits = u16::from_be_bytes(<[u8; 2]>::try_from(header).ok()?);
    rest.split_at_checked(usize::from(bits).div_ceil(8))
}

fn mpi_bytes(value: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let mut out = Vec::new();
    Mpi::from_be_bytes(value)?.write_to(&mut out);
    Ok(out)
}

/// RFC 6637 Section 7 KDF for legacy `ECDH`: the key-encryption key.
fn ecdh_kdf(
    shared: &[u8],
    oid: &[u8],
    kdf_hash: HashAlgorithm,
    kdf_sym: u8,
    recipient_fingerprint: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let key_len =
        sym_key_len(kdf_sym).ok_or_else(|| crypto_error!("unsupported ECDH KDF cipher"))?;
    let oid_len = u8::try_from(oid.len()).map_err(|_e| crypto_error!("invalid curve OID"))?;
    let mut param = vec![oid_len];
    param.extend_from_slice(oid);
    param.extend_from_slice(&[18, 3, 1, u8::from(kdf_hash), kdf_sym]);
    param.extend_from_slice(b"Anonymous Sender    ");
    param.extend_from_slice(recipient_fingerprint);
    let hash = Zeroizing::new(digest(kdf_hash, &[&[0, 0, 0, 1], shared, &param])?);
    Ok(Zeroizing::new(
        hash.get(..key_len)
            .ok_or_else(|| crypto_error!("ECDH KDF hash too short"))?
            .to_vec(),
    ))
}

/// `x25519` public key octets of a legacy `0x40`-prefixed `ECDH` point.
fn legacy_x25519_point(point: &[u8]) -> Result<[u8; 32], CryptoError> {
    point
        .split_first()
        .filter(|(prefix, _)| **prefix == 0x40)
        .and_then(|(_, key)| <[u8; 32]>::try_from(key).ok())
        .ok_or_else(|| crypto_error!("invalid Curve25519 ECDH point"))
}

/// Algorithm-specific PKESK material encrypting `session_key` to `recipient`.
fn encrypt_session_key(
    rng: &KmsRng,
    recipient: &PublicKeyPacket,
    sym_alg: u8,
    session_key: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let v3 = recipient.version != 6;
    match &recipient.params {
        PublicParams::Rsa { n, e } => {
            let mut payload = Zeroizing::new(Vec::new());
            if v3 {
                payload.push(sym_alg);
            }
            payload.extend_from_slice(session_key);
            payload.extend_from_slice(&checksum(session_key));
            let rsa = openssl::rsa::Rsa::from_public_components(
                openssl::bn::BigNum::from_slice(n.value())?,
                openssl::bn::BigNum::from_slice(e.value())?,
            )?;
            let pkey = openssl::pkey::PKey::from_rsa(rsa)?;
            let mut ctx = PkeyCtx::new(&pkey)?;
            ctx.encrypt_init()?;
            ctx.set_rsa_padding(Padding::PKCS1)?;
            let mut ciphertext = Vec::new();
            ctx.encrypt_to_vec(&payload, &mut ciphertext)?;
            mpi_bytes(&ciphertext)
        }
        PublicParams::Ecdh {
            oid,
            point,
            kdf_hash,
            kdf_sym,
        } if oid == OID_CURVE25519 => {
            let recipient_public = legacy_x25519_point(point.value())?;
            let mut scalar = Zeroizing::new([0_u8; 32]);
            rng.fill_bytes(scalar.as_mut_slice())?;
            let ephemeral = x25519_private_key(scalar.as_slice())?;
            let shared = x25519_shared(&ephemeral, &recipient_public)?;
            let kek = ecdh_kdf(&shared, oid, *kdf_hash, *kdf_sym, &fingerprint(recipient)?)?;
            // m = [algorithm] || key || checksum, padded (PKCS#5) to a multiple of 8 octets.
            let mut m = Zeroizing::new(Vec::new());
            if v3 {
                m.push(sym_alg);
            }
            m.extend_from_slice(session_key);
            m.extend_from_slice(&checksum(session_key));
            let pad = 8_usize.saturating_sub(m.len() % 8);
            let pad_octet = u8::try_from(pad).map_err(|_e| crypto_error!("invalid padding"))?;
            m.extend(std::iter::repeat_n(pad_octet, pad));
            let wrapped = aes_wrap(&kek, &m)?;
            let mut ephemeral_point = vec![0x40];
            ephemeral_point.extend_from_slice(&ephemeral.raw_public_key()?);
            let mut out = mpi_bytes(&ephemeral_point)?;
            out.push(
                u8::try_from(wrapped.len()).map_err(|_e| crypto_error!("wrapped key too long"))?,
            );
            out.extend_from_slice(&wrapped);
            Ok(out)
        }
        PublicParams::X25519 { public } => {
            let mut scalar = Zeroizing::new([0_u8; 32]);
            rng.fill_bytes(scalar.as_mut_slice())?;
            let ephemeral = x25519_private_key(scalar.as_slice())?;
            let ephemeral_public = ephemeral.raw_public_key()?;
            let shared = x25519_shared(&ephemeral, public)?;
            let kek = x25519_kek(&ephemeral_public, public, &shared)?;
            let wrapped = aes_wrap(&kek, session_key)?;
            let mut out = ephemeral_public;
            let following = wrapped.len().saturating_add(usize::from(v3));
            out.push(u8::try_from(following).map_err(|_e| crypto_error!("wrapped key too long"))?);
            if v3 {
                out.push(sym_alg);
            }
            out.extend_from_slice(&wrapped);
            Ok(out)
        }
        _ => crypto_bail!("unsupported OpenPGP recipient key algorithm"),
    }
}

/// RFC 9580 Section 5.1.6: AES-128 key-wrap key for `X25519`.
fn x25519_kek(
    ephemeral_public: &[u8],
    recipient_public: &[u8],
    shared: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let ikm = Zeroizing::new([ephemeral_public, recipient_public, shared].concat());
    hkdf_sha256(&ikm, None, b"OpenPGP X25519", 16)
}

/// A parsed public-key encrypted session key packet.
struct Pkesk<'a> {
    version: u8,
    target: PkeskTarget<'a>,
    material: &'a [u8],
}

enum PkeskTarget<'a> {
    /// v3: Key ID, all zero meaning "anonymous recipient: try every key".
    KeyId([u8; 8]),
    /// v6: key version and fingerprint, or `None` for an anonymous recipient.
    Fingerprint(Option<(u8, &'a [u8])>),
}

fn parse_pkesk(body: &[u8]) -> Option<Pkesk<'_>> {
    let (&version, rest) = body.split_first()?;
    match version {
        3 => {
            let (key_id, rest) = rest.split_at_checked(8)?;
            let (_algorithm, material) = rest.split_first()?;
            Some(Pkesk {
                version,
                target: PkeskTarget::KeyId(<[u8; 8]>::try_from(key_id).ok()?),
                material,
            })
        }
        6 => {
            let (&len, rest) = rest.split_first()?;
            let (identity, rest) = rest.split_at_checked(usize::from(len))?;
            let (_algorithm, material) = rest.split_first()?;
            let target = identity
                .split_first()
                .map(|(key_version, fingerprint)| (*key_version, fingerprint));
            Some(Pkesk {
                version,
                target: PkeskTarget::Fingerprint(target),
                material,
            })
        }
        _ => None,
    }
}

impl Pkesk<'_> {
    fn is_addressed_to(&self, key: &PublicKeyPacket) -> bool {
        match &self.target {
            PkeskTarget::KeyId(id) => {
                *id == [0; 8] || key_id(key).is_ok_and(|candidate| candidate == *id)
            }
            PkeskTarget::Fingerprint(None) => true,
            PkeskTarget::Fingerprint(Some((version, wanted))) => {
                *version == key.version && fingerprint(key).is_ok_and(|fp| fp == *wanted)
            }
        }
    }
}

/// Decrypt one PKESK with one secret key component.
fn component_session_key(key: &Key, pkesk: &Pkesk<'_>) -> Result<SessionKey, CryptoError> {
    let v3 = pkesk.version == 3;
    let secret = key
        .secret
        .as_ref()
        .ok_or_else(|| crypto_error!("OpenPGP key has no secret part"))?;
    match (&key.public.params, secret) {
        (PublicParams::Rsa { .. }, SecretKeyMaterial::Rsa { .. }) => {
            if key.public.algorithm == PublicKeyAlgorithm::RsaSignOnly {
                crypto_bail!("OpenPGP RSA key is flagged sign-only");
            }
            let private_key = rsa_private_key(&key.public, secret)?
                .ok_or_else(|| crypto_error!("invalid OpenPGP RSA secret key"))?;
            let (mpi, _) = split_mpi(pkesk.material)
                .ok_or_else(|| crypto_error!("invalid RSA session key ciphertext"))?;
            // The MPI drops leading zero octets; restore the modulus-length ciphertext.
            let ciphertext = left_pad(mpi, private_key.size())
                .ok_or_else(|| crypto_error!("RSA session key ciphertext exceeds the modulus"))?;
            // OpenSSL >= 3.2 applies implicit rejection to PKCS#1 v1.5 decryption: invalid
            // padding yields a pseudo-random payload that then fails the checksum below.
            decode_session_key(&ckm_rsa_pkcs_decrypt(&private_key, &ciphertext)?, v3)
        }
        (
            PublicParams::Ecdh {
                oid,
                kdf_hash,
                kdf_sym,
                ..
            },
            SecretKeyMaterial::Mpi(scalar),
        ) if oid == OID_CURVE25519 => {
            let (point, rest) = split_mpi(pkesk.material)
                .ok_or_else(|| crypto_error!("invalid ECDH session key"))?;
            let (&wrapped_len, rest) = rest
                .split_first()
                .ok_or_else(|| crypto_error!("invalid ECDH session key"))?;
            let wrapped = rest
                .get(..usize::from(wrapped_len))
                .ok_or_else(|| crypto_error!("invalid ECDH session key"))?;
            let ephemeral = legacy_x25519_point(point)?;
            // The OpenPGP secret scalar is big-endian; RFC 7748 (and OpenSSL) want little-endian.
            let mut little_endian = left_pad(scalar, 32)
                .ok_or_else(|| crypto_error!("invalid Curve25519 secret key"))?;
            little_endian.reverse();
            let shared = x25519_shared(&x25519_private_key(&little_endian)?, &ephemeral)?;
            let kek = ecdh_kdf(
                &shared,
                oid,
                *kdf_hash,
                *kdf_sym,
                &fingerprint(&key.public)?,
            )?;
            let padded = aes_unwrap(&kek, wrapped)?;
            let pad = padded
                .last()
                .map(|octet| usize::from(*octet))
                .filter(|pad| (1..=8).contains(pad))
                .ok_or_else(|| crypto_error!("invalid OpenPGP session key"))?;
            let payload = padded
                .len()
                .checked_sub(pad)
                .and_then(|len| padded.get(..len))
                .ok_or_else(|| crypto_error!("invalid OpenPGP session key"))?;
            decode_session_key(payload, v3)
        }
        (PublicParams::X25519 { public }, SecretKeyMaterial::Octets(secret)) => {
            let (ephemeral, rest) = pkesk
                .material
                .split_at_checked(32)
                .ok_or_else(|| crypto_error!("invalid X25519 session key"))?;
            let (&following, rest) = rest
                .split_first()
                .ok_or_else(|| crypto_error!("invalid X25519 session key"))?;
            let rest = rest
                .get(..usize::from(following))
                .ok_or_else(|| crypto_error!("invalid X25519 session key"))?;
            let (sym_alg, wrapped) = if v3 {
                let (&algorithm, wrapped) = rest
                    .split_first()
                    .ok_or_else(|| crypto_error!("invalid X25519 session key"))?;
                (Some(algorithm), wrapped)
            } else {
                (None, rest)
            };
            let shared = x25519_shared(&x25519_private_key(secret)?, ephemeral)?;
            let kek = x25519_kek(ephemeral, public, &shared)?;
            let key = aes_unwrap(&kek, wrapped)?;
            if sym_alg.is_some_and(|algorithm| sym_key_len(algorithm) != Some(key.len())) {
                crypto_bail!("invalid OpenPGP session key");
            }
            Ok(SessionKey { sym_alg, key })
        }
        _ => crypto_bail!("unsupported OpenPGP decryption key algorithm"),
    }
}

/// Literal data packet (RFC 9580 Section 5.9): binary, no file name, no date.
pub(super) fn literal_packet(plaintext: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let mut body = Zeroizing::new(Vec::with_capacity(plaintext.len().saturating_add(6)));
    body.extend_from_slice(&[b'b', 0, 0, 0, 0, 0]);
    body.extend_from_slice(plaintext);
    let mut packet = Zeroizing::new(Vec::with_capacity(body.len().saturating_add(6)));
    write_packet(&mut packet, Tag::Literal, &body)?;
    Ok(packet)
}

/// SEIPD v1 body: version octet and the CFB-encrypted prefix, packets and MDC.
fn seipd_v1_encrypt(
    rng: &KmsRng,
    session_key: &[u8],
    packets: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    // Sized once (prefix 16 + 2, packets, MDC header 2 + SHA-1 20): growing a `Zeroizing<Vec>`
    // would leave unwiped plaintext copies behind.
    let mut plaintext = Zeroizing::new(Vec::with_capacity(packets.len().saturating_add(40)));
    plaintext.resize(16, 0_u8);
    rng.fill_bytes(&mut plaintext)?;
    // Quick-check octets: the last two prefix octets, repeated.
    let repeat = plaintext
        .get(14..16)
        .ok_or_else(|| crypto_error!("invalid prefix"))?
        .to_vec();
    plaintext.extend_from_slice(&repeat);
    plaintext.extend_from_slice(packets);
    plaintext.extend_from_slice(&[0xD3, 0x14]);
    let mdc = sha1(&[&plaintext])?;
    plaintext.extend_from_slice(&mdc);
    let ciphertext = encrypt(
        Cipher::aes_256_cfb128(),
        session_key,
        Some(&[0_u8; 16]),
        &plaintext,
    )?;
    let mut body = vec![1];
    body.extend_from_slice(&ciphertext);
    Ok(body)
}

/// Packets inside a SEIPD v1 body, after the MDC verified.
fn seipd_v1_decrypt(
    sym_alg: u8,
    session_key: &[u8],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let cipher = cfb_cipher(sym_alg).ok_or_else(|| crypto_error!("unsupported OpenPGP cipher"))?;
    let plaintext = Zeroizing::new(decrypt(cipher, session_key, Some(&[0_u8; 16]), ciphertext)?);
    let integrity = || crypto_error!("failed to decrypt OpenPGP message: integrity check failed");
    // 16 prefix octets, 2 repeated, then at least the 22-octet MDC packet.
    let split = plaintext.len().checked_sub(22).ok_or_else(integrity)?;
    let (body, mdc) = plaintext.split_at_checked(split).ok_or_else(integrity)?;
    let (header, expected) = mdc.split_at_checked(2).ok_or_else(integrity)?;
    let actual = sha1(&[body, header])?;
    if header != [0xD3, 0x14] || actual.len() != expected.len() || !memcmp::eq(&actual, expected) {
        return Err(integrity());
    }
    if body.get(14..16) != body.get(16..18) || body.len() < 18 {
        return Err(integrity());
    }
    Ok(Zeroizing::new(
        body.get(18..).ok_or_else(integrity)?.to_vec(),
    ))
}

struct AeadParams {
    cipher: Cipher,
    key_len: usize,
    nonce_len: usize,
}

fn aead_params(sym_alg: u8, aead: u8) -> Option<AeadParams> {
    let key_len = sym_key_len(sym_alg)?;
    let (cipher, nonce_len) = match (aead, sym_alg) {
        (AEAD_OCB, SYM_AES128) => (Cipher::aes_128_ocb(), 15),
        (AEAD_OCB, SYM_AES192) => (Cipher::aes_192_ocb(), 15),
        (AEAD_OCB, SYM_AES256) => (Cipher::aes_256_ocb(), 15),
        (AEAD_GCM, SYM_AES128) => (Cipher::aes_128_gcm(), 12),
        (AEAD_GCM, SYM_AES192) => (Cipher::aes_192_gcm(), 12),
        (AEAD_GCM, SYM_AES256) => (Cipher::aes_256_gcm(), 12),
        _ => return None,
    };
    Some(AeadParams {
        cipher,
        key_len,
        nonce_len,
    })
}

/// Message key and nonce prefix.
type MessageKeys = (Zeroizing<Vec<u8>>, Zeroizing<Vec<u8>>);

/// Message key and nonce prefix of a SEIPD v2 packet (RFC 9580 Section 5.13.2).
fn seipd_v2_keys(
    session_key: &[u8],
    salt: &[u8],
    info: &[u8],
    params: &AeadParams,
) -> Result<MessageKeys, CryptoError> {
    let prefix_len = params.nonce_len.saturating_sub(8);
    let derived = hkdf_sha256(
        session_key,
        Some(salt),
        info,
        params.key_len.saturating_add(prefix_len),
    )?;
    let (key, prefix) = derived
        .split_at_checked(params.key_len)
        .ok_or_else(|| crypto_error!("HKDF output too short"))?;
    Ok((
        Zeroizing::new(key.to_vec()),
        Zeroizing::new(prefix.to_vec()),
    ))
}

fn chunk_nonce(prefix: &[u8], index: u64) -> Vec<u8> {
    let mut nonce = prefix.to_vec();
    nonce.extend_from_slice(&index.to_be_bytes());
    nonce
}

/// SEIPD v2 body (AES-256, OCB, 64 KiB chunks) for `packets`.
fn seipd_v2_encrypt(
    rng: &KmsRng,
    session_key: &[u8],
    packets: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let params =
        aead_params(SYM_AES256, AEAD_OCB).ok_or_else(|| crypto_error!("OCB is not available"))?;
    let mut salt = [0_u8; 32];
    rng.fill_bytes(&mut salt)?;
    let info = [SEIPD_TAG_OCTET, 2, SYM_AES256, AEAD_OCB, CHUNK_SIZE_OCTET];
    let (key, prefix) = seipd_v2_keys(session_key, &salt, &info, &params)?;
    let chunk_size = 1_usize << (u32::from(CHUNK_SIZE_OCTET) + 6);

    let mut body = vec![2, SYM_AES256, AEAD_OCB, CHUNK_SIZE_OCTET];
    body.extend_from_slice(&salt);
    let mut index = 0_u64;
    for chunk in packets.chunks(chunk_size) {
        let mut tag = [0_u8; AEAD_TAG_LEN];
        let ciphertext = encrypt_aead(
            params.cipher,
            &key,
            Some(&chunk_nonce(&prefix, index)),
            &info,
            chunk,
            &mut tag,
        )?;
        body.extend_from_slice(&ciphertext);
        body.extend_from_slice(&tag);
        index = index.saturating_add(1);
    }
    let total = u64::try_from(packets.len()).map_err(|_e| crypto_error!("message too long"))?;
    let final_aad = [info.as_slice(), &total.to_be_bytes()].concat();
    let mut tag = [0_u8; AEAD_TAG_LEN];
    encrypt_aead(
        params.cipher,
        &key,
        Some(&chunk_nonce(&prefix, index)),
        &final_aad,
        &[],
        &mut tag,
    )?;
    body.extend_from_slice(&tag);
    Ok(body)
}

/// Packets inside a SEIPD v2 body, after every chunk and the final tag authenticated.
fn seipd_v2_decrypt(session_key: &[u8], body: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let integrity = || crypto_error!("failed to decrypt OpenPGP message: integrity check failed");
    let [_version, sym_alg, aead, chunk_octet, rest @ ..] = body else {
        return Err(integrity());
    };
    let params = aead_params(*sym_alg, *aead)
        .ok_or_else(|| crypto_error!("unsupported OpenPGP AEAD algorithm"))?;
    if *chunk_octet > 16 || session_key.len() != params.key_len {
        return Err(integrity());
    }
    let (salt, rest) = rest.split_at_checked(32).ok_or_else(integrity)?;
    let info = [SEIPD_TAG_OCTET, 2, *sym_alg, *aead, *chunk_octet];
    let (key, prefix) = seipd_v2_keys(session_key, salt, &info, &params)?;
    let chunk_size = 1_usize << (u32::from(*chunk_octet) + 6);
    let encrypted_chunk = chunk_size.saturating_add(AEAD_TAG_LEN);

    let split = rest.len().checked_sub(AEAD_TAG_LEN).ok_or_else(integrity)?;
    let (chunks, final_tag) = rest.split_at_checked(split).ok_or_else(integrity)?;
    // At most the ciphertext length: sized once so the buffer never reallocates (a reallocation
    // would leave an unwiped copy of the plaintext).
    let mut plaintext = Zeroizing::new(Vec::with_capacity(chunks.len()));
    let mut index = 0_u64;
    for chunk in chunks.chunks(encrypted_chunk) {
        let (ciphertext, tag) = chunk
            .split_at_checked(
                chunk
                    .len()
                    .checked_sub(AEAD_TAG_LEN)
                    .ok_or_else(integrity)?,
            )
            .ok_or_else(integrity)?;
        let decrypted = Zeroizing::new(
            decrypt_aead(
                params.cipher,
                &key,
                Some(&chunk_nonce(&prefix, index)),
                &info,
                ciphertext,
                tag,
            )
            .map_err(|_e| integrity())?,
        );
        plaintext.extend_from_slice(&decrypted);
        index = index.saturating_add(1);
    }
    let total = u64::try_from(plaintext.len()).map_err(|_e| integrity())?;
    let final_aad = [info.as_slice(), &total.to_be_bytes()].concat();
    decrypt_aead(
        params.cipher,
        &key,
        Some(&chunk_nonce(&prefix, index)),
        &final_aad,
        &[],
        final_tag,
    )
    .map_err(|_e| integrity())?;
    Ok(plaintext)
}

/// Binary message (PKESK + SEIPD) encrypting `plaintext` to `recipient`.
pub(super) fn encrypt_message(
    rng: &KmsRng,
    recipient: &PublicKeyPacket,
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    encrypt_packets(rng, recipient, &literal_packet(plaintext)?)
}

/// Binary message (PKESK + SEIPD) whose encrypted content is the serialized `packets`.
pub(super) fn encrypt_packets(
    rng: &KmsRng,
    recipient: &PublicKeyPacket,
    packets: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let session_key = rng.random_vec(32)?;
    let material = encrypt_session_key(rng, recipient, SYM_AES256, &session_key)?;
    let mut pkesk = Vec::new();
    let seipd = match recipient.version {
        4 => {
            pkesk.push(3);
            pkesk.extend_from_slice(&key_id(recipient)?);
            pkesk.push(u8::from(recipient.algorithm));
            pkesk.extend_from_slice(&material);
            seipd_v1_encrypt(rng, &session_key, packets)?
        }
        6 => {
            let fp = fingerprint(recipient)?;
            pkesk.extend_from_slice(&[
                6,
                u8::try_from(fp.len().saturating_add(1))
                    .map_err(|_e| crypto_error!("fingerprint too long"))?,
                6,
            ]);
            pkesk.extend_from_slice(&fp);
            pkesk.push(u8::from(recipient.algorithm));
            pkesk.extend_from_slice(&material);
            seipd_v2_encrypt(rng, &session_key, packets)?
        }
        other => crypto_bail!("unsupported OpenPGP recipient key version {other}"),
    };
    let mut out = Vec::new();
    write_packet(&mut out, Tag::PublicKeyEncryptedSessionKey, &pkesk)?;
    write_packet(&mut out, Tag::Seipd, &seipd)?;
    Ok(out)
}

/// Reads `reader` to its end into a `Zeroizing` buffer that is wiped when it grows: a plain
/// `read_to_end` would free the old, smaller buffer without clearing it.
fn read_zeroizing(mut reader: impl Read) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    const STEP: usize = 64 * 1024;
    let mut out = Zeroizing::new(Vec::with_capacity(STEP));
    let mut chunk = Zeroizing::new(vec![0_u8; STEP]);
    loop {
        let read = reader
            .read(&mut chunk)
            .map_err(|e| crypto_error!("failed to decompress OpenPGP message: {e}"))?;
        if read == 0 {
            return Ok(out);
        }
        let needed = out.len().saturating_add(read);
        if needed > out.capacity() {
            let mut grown = Zeroizing::new(Vec::with_capacity(needed.max(out.capacity() * 2)));
            grown.extend_from_slice(&out);
            out = grown;
        }
        out.extend_from_slice(chunk.get(..read).unwrap_or_default());
    }
}

/// Inflate a compressed-data packet body, bounded by `limit` octets of output.
fn inflate(
    body: &[u8],
    limit: u64,
    max_plaintext_len: u64,
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let (&algorithm, data) = body
        .split_first()
        .ok_or_else(|| crypto_error!("failed to decompress OpenPGP message"))?;
    let mut out = Zeroizing::new(Vec::new());
    let bounded = limit.saturating_add(1);
    match algorithm {
        0 => out.extend_from_slice(data),
        1 => out = read_zeroizing(DeflateDecoder::new(data).take(bounded))?,
        2 => out = read_zeroizing(ZlibDecoder::new(data).take(bounded))?,
        3 => crypto_bail!("BZip2-compressed OpenPGP messages are not supported"),
        other => crypto_bail!("unsupported OpenPGP compression algorithm {other}"),
    }
    if !u64::try_from(out.len()).is_ok_and(|len| len <= limit) {
        crypto_bail!("decrypted OpenPGP plaintext exceeds the {max_plaintext_len}-byte limit");
    }
    Ok(out)
}

/// The data of the first literal packet, descending into compressed packets and skipping
/// signature packets (their content is not verified here).
fn literal_data(
    packets: &[Packet],
    depth: u8,
    max_plaintext_len: u64,
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    for packet in packets {
        match packet.tag {
            // Marker and Padding packets MUST be ignored (RFC 9580 Sections 5.8, 5.14).
            Tag::OnePassSignature | Tag::Signature | Tag::Marker | Tag::Padding => {}
            Tag::Literal => {
                let data = packet
                    .body
                    .split_first()
                    .and_then(|(_format, rest)| rest.split_first())
                    .and_then(|(&name_len, rest)| rest.get(usize::from(name_len)..))
                    .and_then(|rest| rest.get(4..))
                    .ok_or_else(|| crypto_error!("invalid OpenPGP literal data packet"))?;
                if !u64::try_from(data.len()).is_ok_and(|len| len <= max_plaintext_len) {
                    crypto_bail!(
                        "decrypted OpenPGP plaintext exceeds the {max_plaintext_len}-byte limit"
                    );
                }
                return Ok(Zeroizing::new(data.to_vec()));
            }
            Tag::Compressed => {
                if depth >= MAX_COMPRESSION_DEPTH {
                    crypto_bail!("OpenPGP message has too many nested compressed packets");
                }
                let inflated = inflate(
                    &packet.body,
                    max_plaintext_len.saturating_add(COMPRESSION_HEADROOM),
                    max_plaintext_len,
                )?;
                let inner = parse_packets(&inflated)?;
                return literal_data(&inner, depth.saturating_add(1), max_plaintext_len);
            }
            _ => crypto_bail!("unexpected packet in OpenPGP message"),
        }
    }
    crypto_bail!("OpenPGP message contains no literal data")
}

/// Authenticated packets inside the SEIPD packet `body`, encrypted with `session`.
fn decrypt_seipd(session: &SessionKey, body: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let (&version, ciphertext) = body
        .split_first()
        .ok_or_else(|| crypto_error!("invalid OpenPGP encrypted data packet"))?;
    match (version, session.sym_alg) {
        (1, Some(sym_alg)) => seipd_v1_decrypt(sym_alg, &session.key, ciphertext),
        (2, None) => seipd_v2_decrypt(&session.key, body),
        _ => crypto_bail!("OpenPGP session key does not match the encrypted data packet version"),
    }
}

/// Most PKESK packets of one message that are tried: real messages address a handful of
/// recipients, and each attempt may be an RSA private-key operation.
const MAX_PKESK_PER_MESSAGE: usize = 256;

/// Most session keys that may fully decrypt the message body before giving up (a wrong session key
/// that passes the 16-bit checksum is rare, so a legitimate message needs one or two).
const MAX_BODY_DECRYPT_ATTEMPTS: usize = 4;

/// Decrypt a binary or armored message with the unlocked secret `cert`.
///
/// # Errors
/// If a secret key is passphrase-protected, the message is malformed, not encrypted or not
/// integrity-protected, no PKESK is addressed to a key of `cert`, or the plaintext exceeds
/// `max_plaintext_len`.
pub(super) fn decrypt_message(
    cert: &Cert,
    message: &[u8],
    max_plaintext_len: u64,
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if cert.is_encrypted() {
        crypto_bail!("{PASSPHRASE_PROTECTED}");
    }
    let blocks =
        armor::decode(message).map_err(|_e| crypto_error!("failed to parse OpenPGP message"))?;
    let binary: Zeroizing<Vec<u8>> = Zeroizing::new(
        blocks
            .iter()
            .flat_map(|block| block.data.iter().copied())
            .collect(),
    );
    let packets =
        parse_packets(&binary).map_err(|_e| crypto_error!("failed to parse OpenPGP message"))?;

    let mut pkesks = Vec::new();
    let mut seipd = None;
    for packet in &packets {
        match packet.tag {
            Tag::PublicKeyEncryptedSessionKey => pkesks.extend(parse_pkesk(&packet.body)),
            // Marker and Padding packets MUST be ignored (RFC 9580 Sections 5.8, 5.14).
            Tag::SymKeyEncryptedSessionKey | Tag::Marker | Tag::Padding => {}
            Tag::Seipd => {
                seipd = Some(packet);
                break;
            }
            Tag::SymEncrypted => {
                crypto_bail!("OpenPGP message is not integrity-protected (SED packet)")
            }
            Tag::Literal | Tag::Compressed | Tag::OnePassSignature | Tag::Signature => {
                crypto_bail!("OpenPGP message is not encrypted")
            }
            _ => crypto_bail!("unsupported OpenPGP encrypted data packet"),
        }
    }
    let Some(seipd) = seipd else {
        crypto_bail!("OpenPGP message is not encrypted");
    };

    // A message is untrusted: each PKESK may cost an RSA private-key operation and each session
    // key that passes its checksum costs a full decryption of the body, so both are bounded.
    let mut body_attempts = 0_usize;
    for pkesk in pkesks.iter().take(MAX_PKESK_PER_MESSAGE) {
        for key in cert.keys().filter(|key| pkesk.is_addressed_to(&key.public)) {
            let Ok(session) = component_session_key(key, pkesk) else {
                continue;
            };
            if body_attempts >= MAX_BODY_DECRYPT_ATTEMPTS {
                break;
            }
            body_attempts = body_attempts.saturating_add(1);
            // Every failure before the body is authenticated looks the same to the caller: a
            // distinct error for "a session key passed its checksum" would be a (weak)
            // padding-oracle signal on the RSA private key.
            let Ok(packets) = decrypt_seipd(&session, &seipd.body) else {
                continue;
            };
            // The message is authenticated from here on, so specific errors are safe.
            return literal_data(&parse_packets(&packets)?, 0, max_plaintext_len);
        }
    }
    Err(crypto_error!(
        "failed to decrypt OpenPGP message: no matching secret key or corrupted message"
    ))
}

#[cfg(test)]
mod tests {
    use super::seipd_v2_decrypt;

    /// RFC 9580 Appendix A.11: SEIPD v2 body (AES-128, GCM) and its session key decrypt to a
    /// Literal Data packet holding "Hello, world!" (followed by a Padding packet); a flipped
    /// final-tag bit is refused.
    #[test]
    fn test_seipd_v2_gcm_rfc9580_vector() {
        let session_key = hex::decode("1936fc8568980274bb900d8319360c77").unwrap();
        let body = hex::decode(concat!(
            "02070306fcb94490bcb98bbdc9d106c6090266940f72e89edc21b5596b1576b1",
            "01ed0f9ffc6fc6d65bbfd24dcd0790966e6d1e85a30053784cb1d8b6a0699ef1",
            "2155a7b2ad6258531b57651fd7777912fa95e35d9b40216f69a4c248db28ff43",
            "31f1632907399e6ff9",
        ))
        .unwrap();
        let literal = hex::decode("cb1362000000000048656c6c6f2c20776f726c6421").unwrap();
        let packets = seipd_v2_decrypt(&session_key, &body).unwrap();
        assert_eq!(packets.get(..literal.len()), Some(literal.as_slice()));

        let mut tampered = body;
        *tampered.last_mut().unwrap() ^= 1;
        seipd_v2_decrypt(&session_key, &tampered).unwrap_err();
    }
}
