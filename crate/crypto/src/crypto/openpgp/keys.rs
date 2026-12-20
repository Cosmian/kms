//! `OpenSSL`-backed primitives under the `OpenPGP` packet layer: hashing, fingerprints, and
//! signature verification and creation for the key algorithms the KMS supports.
//!
//! The packet layer (`cosmian_kms_client_utils::openpgp_format`) has no cryptography; every
//! private-key operation done here goes through `OpenSSL` (blinded RSA, constant-time `EdDSA` and
//! ECDSA), never through a pure-Rust RSA implementation (RUSTSEC-2023-0071, Marvin).

use std::time::{SystemTime, UNIX_EPOCH};

use cosmian_kms_client_utils::openpgp_format::{
    HashAlgorithm, Key, Mpi, PublicKeyPacket, PublicParams, SecretKeyMaterial, Signature,
    key::key_id_from_fingerprint,
};
use openssl::{
    bn::{BigNum, BigNumContext, BigNumRef},
    derive::Deriver,
    ec::{EcGroup, EcKey, EcPoint},
    ecdsa::EcdsaSig,
    md::{Md, MdRef},
    md_ctx::MdCtx,
    nid::Nid,
    pkey::{Id, PKey, Private},
    pkey_ctx::PkeyCtx,
    rsa::{Padding, Rsa},
    sign::{Signer, Verifier},
};
use zeroize::Zeroizing;

use crate::{crypto_bail, crypto_error, error::CryptoError};

/// Curve OID content octets of `Ed25519` in the legacy `EdDSA` and `ECDH` encodings
/// (1.3.6.1.4.1.11591.15.1).
pub(super) const OID_ED25519: &[u8] = &[0x2B, 0x06, 0x01, 0x04, 0x01, 0xDA, 0x47, 0x0F, 0x01];
/// Curve OID content octets of legacy `Curve25519` `ECDH` (1.3.6.1.4.1.3029.1.5.1).
pub(super) const OID_CURVE25519: &[u8] =
    &[0x2B, 0x06, 0x01, 0x04, 0x01, 0x97, 0x55, 0x01, 0x05, 0x01];
const OID_P256: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];
const OID_P384: &[u8] = &[0x2B, 0x81, 0x04, 0x00, 0x22];
const OID_P521: &[u8] = &[0x2B, 0x81, 0x04, 0x00, 0x23];

/// Error text shared by decrypt and sign for passphrase-protected secret keys.
pub(super) const PASSPHRASE_PROTECTED: &str =
    "OpenPGP secret key is passphrase-protected; Decrypt/Sign are not supported";

/// Seconds since the Unix epoch; 0 if the clock is before it.
pub(super) fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

/// Current time as an `OpenPGP` 32-bit timestamp.
pub(super) fn now_u32() -> u32 {
    u32::try_from(now_secs()).unwrap_or(u32::MAX)
}

/// Digest algorithms accepted for signatures. MD5, SHA-1 and RIPEMD-160 are refused unless
/// `allow_weak` is set: their collision resistance is broken, which matters for certifications
/// and bindings. Only revocations set it, because honouring a revocation can never be abused by a
/// forger and ignoring one would let a revoked key be used.
fn md(hash: HashAlgorithm, allow_weak: bool) -> Result<&'static MdRef, CryptoError> {
    Ok(match hash {
        HashAlgorithm::Sha1 if allow_weak => Md::sha1(),
        HashAlgorithm::Md5 if allow_weak => Md::md5(),
        HashAlgorithm::Ripemd160 if allow_weak => Md::ripemd160(),
        HashAlgorithm::Sha224 => Md::sha224(),
        HashAlgorithm::Sha256 => Md::sha256(),
        HashAlgorithm::Sha384 => Md::sha384(),
        HashAlgorithm::Sha512 => Md::sha512(),
        HashAlgorithm::Sha3_256 => Md::sha3_256(),
        HashAlgorithm::Sha3_512 => Md::sha3_512(),
        other => crypto_bail!("unsupported OpenPGP signature hash algorithm: {other:?}"),
    })
}

fn digest_with(md: &MdRef, parts: &[&[u8]]) -> Result<Vec<u8>, CryptoError> {
    let mut ctx = MdCtx::new()?;
    ctx.digest_init(md)?;
    for part in parts {
        ctx.digest_update(part)?;
    }
    let mut out = vec![0_u8; 64];
    let len = ctx.digest_final(&mut out)?;
    out.truncate(len);
    Ok(out)
}

/// Digest of the concatenation of `parts`.
pub(super) fn digest(hash: HashAlgorithm, parts: &[&[u8]]) -> Result<Vec<u8>, CryptoError> {
    digest_with(md(hash, false)?, parts)
}

/// SHA-1 of the concatenation of `parts`, for fingerprints and MDC packets (not for signatures).
pub(super) fn sha1(parts: &[&[u8]]) -> Result<Vec<u8>, CryptoError> {
    digest_with(Md::sha1(), parts)
}

/// v4 (SHA-1, 20 octets) or v6 (SHA-256, 32 octets) fingerprint of a key packet.
pub(super) fn fingerprint(key: &PublicKeyPacket) -> Result<Vec<u8>, CryptoError> {
    let preimage = key.fingerprint_preimage()?;
    match key.version {
        4 => sha1(&[&preimage]),
        6 => digest_with(Md::sha256(), &[&preimage]),
        other => crypto_bail!("unsupported OpenPGP key version {other}"),
    }
}

/// 8-octet Key ID of a key packet.
pub(super) fn key_id(key: &PublicKeyPacket) -> Result<[u8; 8], CryptoError> {
    key_id_from_fingerprint(key.version, &fingerprint(key)?)
        .ok_or_else(|| crypto_error!("cannot derive an OpenPGP key ID"))
}

pub(super) fn secure_bignum(bytes: &[u8]) -> Result<BigNum, CryptoError> {
    let mut value = BigNum::new_secure()?;
    value.copy_from_slice(bytes)?;
    Ok(value)
}

/// RSA CRT exponent `d mod (prime - 1)`.
fn crt_exponent(
    d: &BigNumRef,
    prime: &BigNumRef,
    context: &mut BigNumContext,
) -> Result<BigNum, CryptoError> {
    let one = BigNum::from_u32(1)?;
    let mut prime_minus_one = BigNum::new_secure()?;
    prime_minus_one.checked_sub(prime, &one)?;
    let mut exponent = BigNum::new_secure()?;
    exponent.nnmod(d, &prime_minus_one, context)?;
    Ok(exponent)
}

/// `bytes` left-padded with zero octets to `len`; `None` if it is longer.
pub(super) fn left_pad(bytes: &[u8], len: usize) -> Option<Zeroizing<Vec<u8>>> {
    let pad = len.checked_sub(bytes.len())?;
    let mut out = Zeroizing::new(vec![0_u8; pad]);
    out.extend_from_slice(bytes);
    Some(out)
}

/// Largest RSA modulus accepted, in bits: above it a single operation is a denial-of-service
/// lever. Every RSA use (verify, decrypt, encrypt, sign) is bound by it.
const RSA_MAX_BITS: u16 = 16384;

/// Smallest RSA modulus the KMS produces output with (`Encrypt` to a key, `Sign`). Existing
/// legacy keys below it can still verify signatures and decrypt messages, but nothing new is
/// protected or signed with them.
const RSA_MIN_OUTPUT_BITS: u16 = 2048;

/// Errors if the RSA modulus `n` has more than [`RSA_MAX_BITS`] bits, measured on its octets
/// (the declared bit count is attacker-controlled).
pub(super) fn check_rsa_modulus(n: &Mpi) -> Result<(), CryptoError> {
    let bits = n.significant_bits();
    if bits > RSA_MAX_BITS {
        crypto_bail!("OpenPGP RSA modulus of {bits} bits exceeds the {RSA_MAX_BITS}-bit limit");
    }
    Ok(())
}

/// [`check_rsa_modulus`] plus the [`RSA_MIN_OUTPUT_BITS`] floor, for operations that produce
/// ciphertext or signatures.
pub(super) fn check_rsa_output_modulus(n: &Mpi) -> Result<(), CryptoError> {
    check_rsa_modulus(n)?;
    let bits = n.significant_bits();
    if bits < RSA_MIN_OUTPUT_BITS {
        crypto_bail!(
            "OpenPGP RSA modulus of {bits} bits is below the {RSA_MIN_OUTPUT_BITS}-bit minimum"
        );
    }
    Ok(())
}

/// `OpenSSL` key for an unlocked `OpenPGP` RSA secret key; `None` for other algorithms.
pub(super) fn rsa_private_key(
    public: &PublicKeyPacket,
    secret: &SecretKeyMaterial,
) -> Result<Option<PKey<Private>>, CryptoError> {
    let (PublicParams::Rsa { n, e }, SecretKeyMaterial::Rsa { d, p, q, .. }) =
        (&public.params, secret)
    else {
        return Ok(None);
    };
    check_rsa_modulus(n)?;
    let d = secure_bignum(d)?;
    let p = secure_bignum(p)?;
    let q = secure_bignum(q)?;
    let mut context = BigNumContext::new_secure()?;
    let dmp1 = crt_exponent(&d, &p, &mut context)?;
    let dmq1 = crt_exponent(&d, &q, &mut context)?;
    let mut iqmp = BigNum::new_secure()?;
    iqmp.mod_inverse(&q, &p, &mut context)?;
    let rsa = Rsa::from_private_components(
        BigNum::from_slice(n.value())?,
        BigNum::from_slice(e.value())?,
        d,
        p,
        q,
        dmp1,
        dmq1,
        iqmp,
    )?;
    Ok(Some(PKey::from_rsa(rsa)?))
}

/// RSASSA-PKCS1-v1_5 signature of a pre-computed `digest`.
pub(super) fn rsa_sign(
    private_key: &PKey<Private>,
    hash: HashAlgorithm,
    digest: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let mut ctx = PkeyCtx::new(private_key)?;
    ctx.sign_init()?;
    ctx.set_signature_md(md(hash, false)?)?;
    ctx.set_rsa_padding(Padding::PKCS1)?;
    let mut signature = Vec::new();
    ctx.sign_to_vec(digest, &mut signature)?;
    Ok(signature)
}

const fn curve_nid(oid: &[u8]) -> Option<Nid> {
    match oid {
        OID_P256 => Some(Nid::X9_62_PRIME256V1),
        OID_P384 => Some(Nid::SECP384R1),
        OID_P521 => Some(Nid::SECP521R1),
        _ => None,
    }
}

/// Digest for a signature made by `signer`: SHA-384 for ECDSA P-384 and SHA-512 for ECDSA P-521
/// (RFC 9580 Section 5.2.3.2: an ECDSA hash MUST be at least the curve size, 512 bits for P-521),
/// SHA-256 for every other key.
pub(super) fn signature_hash(signer: &PublicKeyPacket) -> HashAlgorithm {
    match &signer.params {
        PublicParams::Ecdsa { oid, .. } if oid.as_slice() == OID_P384 => HashAlgorithm::Sha384,
        PublicParams::Ecdsa { oid, .. } if oid.as_slice() == OID_P521 => HashAlgorithm::Sha512,
        _ => HashAlgorithm::Sha256,
    }
}

fn ec_group(oid: &[u8]) -> Result<EcGroup, CryptoError> {
    let nid = curve_nid(oid).ok_or_else(|| crypto_error!("unsupported OpenPGP ECDSA curve"))?;
    Ok(EcGroup::from_curve_name(nid)?)
}

/// The 32 raw octets of a legacy `EdDSA` public point (`0x40 || key`) on `Ed25519`.
fn legacy_ed25519_public(oid: &[u8], point: &Mpi) -> Option<[u8; 32]> {
    if oid != OID_ED25519 {
        return None;
    }
    let (prefix, key) = point.value().split_first()?;
    (*prefix == 0x40).then_some(())?;
    <[u8; 32]>::try_from(key).ok()
}

/// Raw 32-octet `Ed25519` public key of a key packet, if it is one.
pub(super) fn ed25519_public(params: &PublicParams) -> Option<[u8; 32]> {
    match params {
        PublicParams::EddsaLegacy { oid, point } => legacy_ed25519_public(oid, point),
        PublicParams::Ed25519 { public } => Some(*public),
        _ => None,
    }
}

/// `Ed25519` private key from a secret scalar that may have lost leading zero octets (MPI form).
pub(super) fn ed25519_private_key(seed: &[u8]) -> Result<PKey<Private>, CryptoError> {
    let padded = left_pad(seed, 32).ok_or_else(|| crypto_error!("invalid Ed25519 secret key"))?;
    Ok(PKey::private_key_from_raw_bytes(&padded, Id::ED25519)?)
}

/// Whether `signature` over the pre-computed `digest` verifies under `key`.
///
/// Any malformed signature or unsupported key algorithm is simply "does not verify".
pub(super) fn verify_digest(
    key: &PublicKeyPacket,
    hash: HashAlgorithm,
    digest: &[u8],
    signature: &Signature,
    allow_weak: bool,
) -> bool {
    verify_digest_inner(key, hash, digest, signature, allow_weak).unwrap_or(false)
}

fn verify_digest_inner(
    key: &PublicKeyPacket,
    hash: HashAlgorithm,
    digest: &[u8],
    signature: &Signature,
    allow_weak: bool,
) -> Result<bool, CryptoError> {
    match &key.params {
        PublicParams::Rsa { n, e } => {
            let mpis = signature.material_mpis()?;
            let [s] = mpis.as_slice() else {
                return Ok(false);
            };
            if check_rsa_modulus(n).is_err() {
                return Ok(false);
            }
            let rsa = Rsa::from_public_components(
                BigNum::from_slice(n.value())?,
                BigNum::from_slice(e.value())?,
            )?;
            let pkey = PKey::from_rsa(rsa)?;
            let Some(padded) = left_pad(s.value(), pkey.size()) else {
                return Ok(false);
            };
            let mut ctx = PkeyCtx::new(&pkey)?;
            ctx.verify_init()?;
            ctx.set_rsa_padding(Padding::PKCS1)?;
            ctx.set_signature_md(md(hash, allow_weak)?)?;
            Ok(ctx.verify(digest, &padded).unwrap_or(false))
        }
        PublicParams::EddsaLegacy { .. } | PublicParams::Ed25519 { .. } => {
            let Some(public) = ed25519_public(&key.params) else {
                return Ok(false);
            };
            let raw = if matches!(key.params, PublicParams::Ed25519 { .. }) {
                signature.material().to_vec()
            } else {
                let mpis = signature.material_mpis()?;
                let [r, s] = mpis.as_slice() else {
                    return Ok(false);
                };
                let (Some(r), Some(s)) = (left_pad(r.value(), 32), left_pad(s.value(), 32)) else {
                    return Ok(false);
                };
                [r.as_slice(), s.as_slice()].concat()
            };
            let pkey = PKey::public_key_from_raw_bytes(&public, Id::ED25519)?;
            Ok(Verifier::new_without_digest(&pkey)?
                .verify_oneshot(&raw, digest)
                .unwrap_or(false))
        }
        PublicParams::Ecdsa { oid, point } => {
            let mpis = signature.material_mpis()?;
            let [r, s] = mpis.as_slice() else {
                return Ok(false);
            };
            let group = ec_group(oid)?;
            let mut ctx = BigNumContext::new()?;
            let point = EcPoint::from_bytes(&group, point.value(), &mut ctx)?;
            let ec_key = EcKey::from_public_key(&group, &point)?;
            let sig = EcdsaSig::from_private_components(
                BigNum::from_slice(r.value())?,
                BigNum::from_slice(s.value())?,
            )?;
            Ok(sig.verify(digest, &ec_key).unwrap_or(false))
        }
        _ => Ok(false),
    }
}

/// Verify `signature` under `signer`, where the signed data is the concatenation of `parts`
/// (for a v6 signature the salt is hashed first, then `parts`, then the hashed trailer).
///
/// Refuses signatures with an unknown critical subpacket or a weak hash, and cheaply rejects a
/// wrong left-16-bits prefix before any public-key operation.
pub(super) fn verify_signature(
    signature: &Signature,
    signer: &PublicKeyPacket,
    parts: &[&[u8]],
) -> bool {
    verify_signature_with_policy(signature, signer, parts, false)
}

/// Like [`verify_signature`] for revocation signatures (types 0x20 and 0x28), which are honoured
/// whatever their digest: a SHA-1 revocation of a key must still revoke it.
pub(super) fn verify_revocation(
    signature: &Signature,
    signer: &PublicKeyPacket,
    parts: &[&[u8]],
) -> bool {
    verify_signature_with_policy(signature, signer, parts, true)
}

/// Clock skew tolerated between the signer and this server for a signature creation time.
const FUTURE_SIGNATURE_SKEW_SECS: u64 = 3600;

/// Whether a signature carries a creation time that is not in the future and is not past its
/// Signature Expiration Time (RFC 9580 Sections 5.2.3.4 and 5.2.3.18; zero means no expiry). A
/// signature without a creation time is malformed.
fn signature_is_current(signature: &Signature) -> bool {
    let Some(created) = signature.creation_time().map(u64::from) else {
        return false;
    };
    let now = now_secs();
    created <= now.saturating_add(FUTURE_SIGNATURE_SKEW_SECS)
        && signature
            .signature_expiration()
            .is_none_or(|ttl| ttl == 0 || created.saturating_add(u64::from(ttl)) > now)
}

fn verify_signature_with_policy(
    signature: &Signature,
    signer: &PublicKeyPacket,
    parts: &[&[u8]],
    allow_weak: bool,
) -> bool {
    // `allow_weak` is the revocation policy: a revocation is honoured whatever its digest,
    // critical subpackets or age, because ignoring one would keep a revoked key usable while
    // honouring one can never help a forger.
    if !allow_weak
        && (signature.has_unknown_critical_subpacket() || !signature_is_current(signature))
    {
        return false;
    }
    let trailer = signature.hashed_trailer();
    let mut all = Vec::with_capacity(parts.len().saturating_add(2));
    all.push(signature.salt());
    all.extend_from_slice(parts);
    all.push(&trailer);
    let Ok(md) = md(signature.hash_algo(), allow_weak) else {
        return false;
    };
    let Ok(digest) = digest_with(md, &all) else {
        return false;
    };
    digest.get(..2) == Some(signature.hash_prefix().as_slice())
        && verify_digest(
            signer,
            signature.hash_algo(),
            &digest,
            signature,
            allow_weak,
        )
}

fn mpi_wire(bytes: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let mut out = Vec::new();
    Mpi::from_be_bytes(bytes)?.write_to(&mut out);
    Ok(out)
}

/// Raw signature material (MPIs or native octets) over `digest` made by the unlocked secret
/// key of `key`.
pub(super) fn sign_digest(
    key: &Key,
    hash: HashAlgorithm,
    digest: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let secret = key
        .secret
        .as_ref()
        .ok_or_else(|| crypto_error!("OpenPGP key has no secret part"))?;
    if secret.is_encrypted() {
        crypto_bail!("{PASSPHRASE_PROTECTED}");
    }
    match (&key.public.params, secret) {
        (PublicParams::Rsa { n, .. }, _) => {
            check_rsa_output_modulus(n)?;
            let private = rsa_private_key(&key.public, secret)?
                .ok_or_else(|| crypto_error!("invalid OpenPGP RSA secret key"))?;
            mpi_wire(&rsa_sign(&private, hash, digest)?)
        }
        (PublicParams::EddsaLegacy { .. }, SecretKeyMaterial::Mpi(seed)) => {
            let signature = ed25519_sign(&ed25519_private_key(seed)?, digest)?;
            let (r, s) = signature
                .split_at_checked(32)
                .ok_or_else(|| crypto_error!("invalid Ed25519 signature"))?;
            Ok([mpi_wire(r)?, mpi_wire(s)?].concat())
        }
        (PublicParams::Ed25519 { .. }, SecretKeyMaterial::Octets(seed)) => {
            ed25519_sign(&ed25519_private_key(seed)?, digest)
        }
        (PublicParams::Ecdsa { oid, point }, SecretKeyMaterial::Mpi(scalar)) => {
            let group = ec_group(oid)?;
            let mut ctx = BigNumContext::new()?;
            let public = EcPoint::from_bytes(&group, point.value(), &mut ctx)?;
            let scalar = secure_bignum(scalar)?;
            let ec_key = EcKey::from_private_components(&group, &scalar, &public)?;
            let sig = EcdsaSig::sign(digest, &ec_key)?;
            Ok([mpi_wire(&sig.r().to_vec())?, mpi_wire(&sig.s().to_vec())?].concat())
        }
        _ => crypto_bail!("unsupported OpenPGP signing key algorithm"),
    }
}

fn ed25519_sign(private: &PKey<Private>, digest: &[u8]) -> Result<Vec<u8>, CryptoError> {
    Ok(Signer::new_without_digest(private)?.sign_oneshot_to_vec(digest)?)
}

/// `X25519` shared secret; an all-zero result (low-order peer point) is an error.
pub(super) fn x25519_shared(
    private: &PKey<Private>,
    peer_public: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let peer = PKey::public_key_from_raw_bytes(peer_public, Id::X25519)?;
    let mut deriver = Deriver::new(private)?;
    deriver.set_peer(&peer)?;
    let shared = Zeroizing::new(deriver.derive_to_vec()?);
    // Accumulate over every octet: no early exit that would time the secret.
    if shared.iter().fold(0_u8, |acc, byte| acc | byte) == 0 {
        crypto_bail!("invalid X25519 public key");
    }
    Ok(shared)
}

/// `X25519` private key from the RFC 7748 little-endian scalar.
pub(super) fn x25519_private_key(scalar: &[u8]) -> Result<PKey<Private>, CryptoError> {
    Ok(PKey::private_key_from_raw_bytes(scalar, Id::X25519)?)
}
