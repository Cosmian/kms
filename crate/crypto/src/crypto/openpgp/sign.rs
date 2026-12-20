//! Detached data signatures (RFC 9580 Section 5.2) and the signature-creation helper shared with
//! key generation.

use cosmian_kms_client_utils::openpgp_format::{
    Cert, HashAlgorithm, Key, Signature, SignatureBuilder, SignatureType, Tag, armor,
    packet::parse_packets,
};

use super::{
    cert::{bound_subkeys, check_certificate_valid, primary_key_can_sign},
    keys::{
        PASSPHRASE_PROTECTED, digest, fingerprint, key_id, now_u32, sign_digest, signature_hash,
        verify_signature,
    },
};
use crate::{crypto::KmsRng, crypto_bail, crypto_error, error::CryptoError};

/// Salt length of a v6 signature for the digests [`signature_hash`] picks (RFC 9580 Section 9.5).
const fn v6_salt_len(hash: HashAlgorithm) -> usize {
    match hash {
        HashAlgorithm::Sha384 => 24,
        HashAlgorithm::Sha512 => 32,
        _ => 16,
    }
}

/// Sign the concatenation of `parts` with `signer`, following `builder`'s type and subpackets.
/// The digest is [`signature_hash`] of the signer (the one [`signature_builder`] announces); v6
/// signatures get a fresh salt of the size that digest requires from `rng`.
pub(super) fn create_signature(
    rng: &KmsRng,
    signer: &Key,
    builder: &SignatureBuilder,
    parts: &[&[u8]],
) -> Result<Signature, CryptoError> {
    let trailer = builder.hashed_trailer()?;
    let hash = signature_hash(&signer.public);
    let salt = if signer.public.version == 6 {
        let mut salt = vec![0_u8; v6_salt_len(hash)];
        rng.fill_public_bytes(&mut salt)?;
        salt
    } else {
        Vec::new()
    };
    let mut all: Vec<&[u8]> = vec![&salt];
    all.extend_from_slice(parts);
    all.push(&trailer);
    let digest = digest(hash, &all)?;
    let prefix = digest
        .get(..2)
        .and_then(|prefix| <[u8; 2]>::try_from(prefix).ok())
        .ok_or_else(|| crypto_error!("digest too short"))?;
    let material = sign_digest(signer, hash, &digest)?;
    Ok(builder.build(salt, prefix, material)?)
}

/// Builder with the subpackets every KMS-made signature carries: creation time and issuer.
pub(super) fn signature_builder(
    signer: &Key,
    sig_type: SignatureType,
) -> Result<SignatureBuilder, CryptoError> {
    let version = signer.public.version;
    let mut builder = SignatureBuilder::new(
        version,
        sig_type,
        signer.public.algorithm,
        signature_hash(&signer.public),
    )
    .creation_time(now_u32())
    .issuer_fingerprint(version, fingerprint(&signer.public)?);
    if version == 4 {
        builder = builder.issuer_key_id(key_id(&signer.public)?);
    }
    Ok(builder)
}

/// Binary detached signature over `data`, made with the primary key of `secret`.
pub(super) fn sign_detached(
    rng: &KmsRng,
    secret: &Cert,
    data: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    if secret.primary.is_encrypted() {
        crypto_bail!("{PASSPHRASE_PROTECTED}");
    }
    // The verifier refuses a revoked or expired certificate, or a primary key whose Key Flags
    // exclude signing: do not sign with one.
    check_certificate_valid(secret)?;
    if !primary_key_can_sign(secret) {
        crypto_bail!("OpenPGP primary key is not flagged for signing");
    }
    let builder = signature_builder(&secret.primary, SignatureType::Binary)?;
    let signature = create_signature(rng, &secret.primary, &builder, &[data])?;
    let mut out = Vec::new();
    signature.write_to(&mut out)?;
    Ok(out)
}

/// Whether `signature` (binary or armored) is a valid binary signature over `data` by a usable
/// key of `cert`: the primary key when its Key Flags allow signing, or a signing subkey whose
/// binding verifies.
pub(super) fn verify_detached(
    cert: &Cert,
    data: &[u8],
    signature: &[u8],
) -> Result<bool, CryptoError> {
    if check_certificate_valid(cert).is_err() {
        return Ok(false);
    }
    let parse_error = || crypto_error!("failed to parse OpenPGP detached signature");
    let blocks = armor::decode(signature).map_err(|_e| parse_error())?;
    let binary: Vec<u8> = blocks
        .iter()
        .flat_map(|block| block.data.iter().copied())
        .collect();
    let packets = parse_packets(&binary).map_err(|_e| parse_error())?;
    let [packet] = packets.as_slice() else {
        return Err(parse_error());
    };
    if packet.tag != Tag::Signature {
        return Err(parse_error());
    }
    let signature = Signature::parse(&packet.body).map_err(|_e| parse_error())?;
    if signature.sig_type() != SignatureType::Binary {
        return Ok(false);
    }

    if primary_key_can_sign(cert) && verify_signature(&signature, &cert.primary.public, &[data]) {
        return Ok(true);
    }
    Ok(bound_subkeys(cert).into_iter().any(|(subkey, flags)| {
        flags.can_sign() && verify_signature(&signature, &subkey.key.public, &[data])
    }))
}
