//! Cryptographic primitives for key splitting.
//!
//! - **XOR** *n*-of-*n* ([`xor_split`] / [`xor_join`]): every share is required.
//!   Each share is a raw byte vector of the same length as the secret and
//!   `secret = share_0 XOR share_1 XOR ... XOR share_{n-1}`. Any set of shares below *n*
//!   reveals zero information about the secret.
//! - **Shamir** *M*-of-*N* ([`shamir_split`] / [`shamir_join`], KMIP
//!   `PolynomialSharingPrimeField`): any *M* of the *N* shares rebuild the secret.
//!   Sharing is done by `cosmian_crypto_core` over the P-256 scalar field: the shared value is
//!   SHA3-256 of the polynomial constant term, used as an AES-256 key-wrapping key (RFC 5649)
//!   for the actual secret. Every share carries the wrapped secret, so below *M* shares the
//!   secret stays protected by AES-256, and any corrupted or mixed share is detected at join.

use std::{collections::BTreeMap, num::NonZeroUsize};

use cosmian_crypto_base::{
    CsRng,
    bytes_ser_de::{Deserializer, Serializer},
};
use cosmian_crypto_core_v12::{
    reexport::rand_core::SeedableRng,
    shamir::{ShamirSecretSharing, ShamirShare},
};
use cosmian_openssl_provider::{hash::Sha3_256, p256::P256Scalar};
use zeroize::Zeroizing;

use crate::crypto::{
    KmsRng,
    symmetric::rfc5649::{rfc5649_unwrap, rfc5649_wrap},
};

// ─── Public API ─────────────────────────────────────────────────────────────

/// Split `secret` into `total_parts` shares using XOR (*n*-of-*n* scheme).
///
/// All `total_parts` shares are required to reconstruct the secret.
/// The first `total_parts - 1` shares are uniformly random; the last share is
/// computed so that XOR-ing all shares yields the original secret.
///
/// Each share is wrapped in [`Zeroizing`] so heap memory is wiped on drop.
///
/// # Cryptographic requirement
/// Shares are drawn from [`KmsRng`] (OpenSSL AES-256 CTR-DRBG, fail-closed). Taking a
/// `&KmsRng` rather than a generic RNG makes this a compile-time guarantee.
///
/// # Errors
/// Returns [`SplitKeyError`] if `total_parts < 2`, `secret` is empty, or the RNG fails.
pub fn xor_split(
    secret: &[u8],
    total_parts: u32,
    rng: &KmsRng,
) -> Result<Vec<Zeroizing<Vec<u8>>>, SplitKeyError> {
    if total_parts < 2 {
        return Err(SplitKeyError::InvalidTotalParts(
            total_parts,
            "must be >= 2".to_owned(),
        ));
    }
    if secret.is_empty() {
        return Err(SplitKeyError::EmptySecret);
    }

    let n = usize::try_from(total_parts)
        .map_err(|e| SplitKeyError::InvalidTotalParts(total_parts, e.to_string()))?;
    let m = secret.len();

    // Generate n-1 uniformly random shares.
    let mut shares: Vec<Zeroizing<Vec<u8>>> = (0..n - 1)
        .map(|_| {
            let mut s = Zeroizing::new(vec![0_u8; m]);
            rng.fill_bytes(&mut s)
                .map_err(|e| SplitKeyError::Rng(e.to_string()))?;
            Ok(s)
        })
        .collect::<Result<_, SplitKeyError>>()?;

    // Last share = secret XOR share_0 XOR share_1 XOR ... XOR share_{n-2}
    let mut last = vec![0_u8; m];
    last.copy_from_slice(secret);
    for share in &shares {
        for (l, s) in last.iter_mut().zip(share.iter()) {
            *l ^= s;
        }
    }
    shares.push(Zeroizing::new(last));

    Ok(shares)
}

/// Reconstruct the secret from *all* XOR shares.
///
/// `secret[i] = shares[0][i] XOR shares[1][i] XOR ... XOR shares[n-1][i]`
///
/// The returned secret is wrapped in [`Zeroizing`] for secure cleanup.
///
/// # Errors
/// Returns [`SplitKeyError`] if shares are empty or have inconsistent lengths.
pub fn xor_join(shares: &[Zeroizing<Vec<u8>>]) -> Result<Zeroizing<Vec<u8>>, SplitKeyError> {
    if shares.is_empty() {
        return Err(SplitKeyError::NoShares);
    }
    let m = shares.first().map_or(0, |s| s.len());
    if m == 0 {
        return Err(SplitKeyError::EmptySecret);
    }
    for share in shares {
        if share.len() != m {
            return Err(SplitKeyError::InconsistentShareLength);
        }
    }

    let mut secret = Zeroizing::new(vec![0_u8; m]);
    for share in shares {
        for (s, b) in secret.iter_mut().zip(share.iter()) {
            *s ^= b;
        }
    }
    Ok(secret)
}

// ─── Shamir M-of-N over the P-256 scalar field ──────────────────────────────

type Sss = ShamirSecretSharing<32, P256Scalar, Sha3_256>;

/// Order of the P-256 group (the prime of the scalar field Shamir sharing works in), big-endian.
/// Reported as the KMIP `Prime Field Size` of Shamir shares.
pub const P256_ORDER_BE: [u8; 32] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17, 0x9E, 0x84, 0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63, 0x25, 0x51,
];

fn shamir_err(e: impl std::fmt::Display) -> SplitKeyError {
    SplitKeyError::Shamir(e.to_string())
}

/// Split `secret` into `total_parts` Shamir shares, any `threshold` of which rebuild it.
///
/// A fresh AES-256 key-wrapping key is shared with `cosmian_crypto_core` Shamir sharing; the
/// secret is RFC 5649-wrapped under it and the wrapped secret is stored in every share.
/// Share *i* (1-based, the KMIP Key Part Identifier) is `serialize(Shamir share) ||
/// serialize(wrapped secret)`.
///
/// # Cryptographic requirement
/// The sharing RNG is seeded from [`KmsRng`] (fail-closed). Taking a `&KmsRng` rather than a
/// generic RNG makes this a compile-time guarantee.
///
/// # Errors
/// Returns [`SplitKeyError`] if `secret` is empty, `2 <= threshold <= total_parts <= 255` does
/// not hold, or the RNG, sharing or wrapping fails.
pub fn shamir_split(
    secret: &[u8],
    threshold: u32,
    total_parts: u32,
    rng: &KmsRng,
) -> Result<Vec<Zeroizing<Vec<u8>>>, SplitKeyError> {
    if secret.is_empty() {
        return Err(SplitKeyError::EmptySecret);
    }
    if !(2..=total_parts).contains(&threshold) || total_parts > 255 {
        return Err(SplitKeyError::InvalidThreshold(threshold, total_parts));
    }
    let to_nz = |v: u32| {
        usize::try_from(v)
            .ok()
            .and_then(NonZeroUsize::new)
            .ok_or(SplitKeyError::InvalidThreshold(threshold, total_parts))
    };

    // `P256Scalar::random` draws every polynomial coefficient from this generator, so all
    // sharing entropy descends from `KmsRng`.
    let mut seed = Zeroizing::new([0_u8; 32]);
    rng.fill_bytes(&mut seed[..])
        .map_err(|e| SplitKeyError::Rng(e.to_string()))?;
    let mut csrng = CsRng::from_seed(*seed);

    let (kek, shares) =
        Sss::split(&mut csrng, to_nz(threshold)?, to_nz(total_parts)?).map_err(shamir_err)?;
    let wrapped = rfc5649_wrap(secret, &kek[..]).map_err(shamir_err)?;

    shares
        .iter()
        .map(|share| {
            let mut ser = Serializer::new();
            ser.write(share).map_err(shamir_err)?;
            ser.write_vec(&wrapped).map_err(shamir_err)?;
            Ok(ser.finalize())
        })
        .collect()
}

/// Reconstruct the secret from Shamir shares produced by [`shamir_split`].
///
/// The threshold is read from the shares. RFC 5649 unwrapping authenticates the rebuilt
/// key-wrapping key, so a corrupted share among the first `threshold` ones is reported as an
/// error rather than yielding a wrong secret, and every surplus share is checked against the
/// key as well.
///
/// # Errors
/// Returns [`SplitKeyError`] if no share is given, a share is malformed, shares come from
/// different splits or repeat an index, there are fewer shares than the threshold, or the
/// rebuilt key-wrapping key does not unwrap the secret.
pub fn shamir_join(shares: &[Zeroizing<Vec<u8>>]) -> Result<Zeroizing<Vec<u8>>, SplitKeyError> {
    if shares.is_empty() {
        return Err(SplitKeyError::NoShares);
    }
    let inconsistent = |msg: &str| SplitKeyError::InconsistentShares(msg.to_owned());

    let mut by_index: BTreeMap<NonZeroUsize, ShamirShare<P256Scalar>> = BTreeMap::new();
    let mut common: Option<(NonZeroUsize, Vec<u8>)> = None;
    for bytes in shares {
        let mut de = Deserializer::new(bytes);
        let share: ShamirShare<P256Scalar> = de
            .read()
            .map_err(|e| SplitKeyError::InconsistentShares(format!("malformed share: {e}")))?;
        let wrapped = de
            .read_vec()
            .map_err(|e| SplitKeyError::InconsistentShares(format!("malformed share: {e}")))?;
        if !de.value().is_empty() {
            return Err(inconsistent("malformed share: trailing bytes"));
        }
        match &common {
            None => common = Some((share.threshold(), wrapped)),
            Some((threshold, first_wrapped)) => {
                if *threshold != share.threshold() || *first_wrapped != wrapped {
                    return Err(inconsistent("shares come from different splits"));
                }
            }
        }
        let index = share.index();
        if by_index.insert(index, share).is_some() {
            return Err(SplitKeyError::InconsistentShares(format!(
                "duplicate share index {index}"
            )));
        }
    }
    let (threshold, wrapped) = common.ok_or(SplitKeyError::NoShares)?;

    let kek = Sss::merge(&by_index).map_err(shamir_err)?;
    let secret = rfc5649_unwrap(&wrapped, &kek[..]).map_err(|_e| {
        inconsistent("shares do not reconstruct the key-wrapping key: corrupted or mixed shares")
    })?;

    // `merge` only uses the first `threshold` shares: check every surplus share by rebuilding
    // the key-wrapping key from it and the first `threshold - 1` shares; AES-KW authenticates it.
    let ordered: Vec<&ShamirShare<P256Scalar>> = by_index.values().collect();
    let base = ordered.len().min(threshold.get() - 1);
    for surplus in ordered.iter().skip(threshold.get()) {
        let subset: BTreeMap<_, _> = ordered
            .iter()
            .take(base)
            .chain(std::iter::once(surplus))
            .map(|share| (share.index(), (*share).clone()))
            .collect();
        let kek = Sss::merge(&subset).map_err(shamir_err)?;
        rfc5649_unwrap(&wrapped, &kek[..]).map_err(|_e| {
            SplitKeyError::InconsistentShares(format!(
                "share {} is inconsistent with the other shares: corrupted or mixed shares",
                surplus.index()
            ))
        })?;
    }
    Ok(secret)
}

// ─── Error type ─────────────────────────────────────────────────────────────

/// Errors returned by split-key operations.
#[derive(Debug, thiserror::Error)]
pub enum SplitKeyError {
    /// `total_parts` must be >= 2 and representable as usize.
    #[error("invalid total_parts {0}: {1}")]
    InvalidTotalParts(u32, String),

    /// Secret must not be empty.
    #[error("secret is empty")]
    EmptySecret,

    /// No shares were provided to a join function.
    #[error("no shares provided for reconstruction")]
    NoShares,

    /// Shares have different lengths.
    #[error("shares have inconsistent lengths")]
    InconsistentShareLength,

    /// Shamir parameters must satisfy `2 <= threshold <= total_parts <= 255`.
    #[error("invalid Shamir parameters: threshold {0}, total parts {1}")]
    InvalidThreshold(u32, u32),

    /// Shares are malformed, come from different splits, repeat an index, or are corrupted.
    #[error("inconsistent shares: {0}")]
    InconsistentShares(String),

    /// The Shamir sharing library or the key wrapping failed.
    #[error("Shamir secret sharing error: {0}")]
    Shamir(String),

    /// The random number generator failed to produce share material.
    #[error("RNG failure: {0}")]
    Rng(String),
}

// ─── Unit tests ─────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_xor_roundtrip_2_of_2() {
        let secret = b"super secret key material 12345!";
        let shares = xor_split(secret, 2, &KmsRng::new()).unwrap();
        assert_eq!(shares.len(), 2);
        let rec = xor_join(&shares).unwrap();
        assert_eq!(&*rec, secret.as_slice());
    }

    #[test]
    fn test_xor_roundtrip_3_of_3() {
        let secret = b"three-way split test";
        let shares = xor_split(secret, 3, &KmsRng::new()).unwrap();
        assert_eq!(shares.len(), 3);
        let rec = xor_join(&shares).unwrap();
        assert_eq!(&*rec, secret.as_slice());
    }

    #[test]
    fn test_xor_roundtrip_5_of_5() {
        let secret = vec![0xAB; 32];
        let shares = xor_split(&secret, 5, &KmsRng::new()).unwrap();
        assert_eq!(shares.len(), 5);
        let rec = xor_join(&shares).unwrap();
        assert_eq!(&*rec, secret.as_slice());
    }

    #[test]
    fn test_xor_share_lengths() {
        let secret = b"hello";
        let shares = xor_split(secret, 4, &KmsRng::new()).unwrap();
        for share in &shares {
            assert_eq!(share.len(), secret.len());
        }
    }

    #[test]
    fn test_xor_missing_share_fails() {
        let secret = b"missing share test";
        let shares = xor_split(secret, 3, &KmsRng::new()).unwrap();
        // Only 2 of 3 shares — should produce wrong result
        let partial = xor_join(&shares[0..2]).unwrap();
        assert_ne!(&*partial, secret.as_slice());
    }

    #[test]
    fn test_xor_invalid_total_parts() {
        let rng = KmsRng::new();
        xor_split(b"key", 1, &rng).unwrap_err();
        xor_split(b"key", 0, &rng).unwrap_err();
    }

    #[test]
    fn test_xor_empty_secret() {
        xor_split(b"", 2, &KmsRng::new()).unwrap_err();
    }

    #[test]
    fn test_xor_join_empty() {
        xor_join(&[]).unwrap_err();
    }

    #[test]
    fn test_xor_join_length_mismatch() {
        xor_join(&[
            Zeroizing::new(vec![0_u8; 16]),
            Zeroizing::new(vec![0_u8; 15]),
        ])
        .unwrap_err();
    }

    fn pick(shares: &[Zeroizing<Vec<u8>>], idx: &[usize]) -> Vec<Zeroizing<Vec<u8>>> {
        idx.iter().map(|&i| shares[i].clone()).collect()
    }

    #[test]
    fn test_shamir_any_2_of_3_reconstructs() {
        for len in [1_usize, 32, 8192] {
            let secret = vec![0xA5_u8; len];
            let shares = shamir_split(&secret, 2, 3, &KmsRng::new()).unwrap();
            assert_eq!(shares.len(), 3);
            for subset in [[0, 1], [0, 2], [1, 2], [2, 0]] {
                let rec = shamir_join(&pick(&shares, &subset)).unwrap();
                assert_eq!(&*rec, secret.as_slice());
            }
            // Surplus share is accepted.
            assert_eq!(&*shamir_join(&shares).unwrap(), secret.as_slice());
        }
    }

    #[test]
    fn test_shamir_fewer_than_threshold_fails() {
        let shares = shamir_split(&[7_u8; 32], 2, 3, &KmsRng::new()).unwrap();
        assert!(matches!(
            shamir_join(&pick(&shares, &[1])),
            Err(SplitKeyError::Shamir(_))
        ));
        assert!(matches!(shamir_join(&[]), Err(SplitKeyError::NoShares)));
    }

    #[test]
    fn test_shamir_mixed_splits_fail() {
        let rng = KmsRng::new();
        let a = shamir_split(&[1_u8; 32], 2, 3, &rng).unwrap();
        let b = shamir_split(&[1_u8; 32], 2, 3, &rng).unwrap();
        let mixed = vec![a[0].clone(), a[1].clone(), b[2].clone()];
        assert!(matches!(
            shamir_join(&mixed),
            Err(SplitKeyError::InconsistentShares(_))
        ));
    }

    #[test]
    fn test_shamir_corrupted_scalar_detected() {
        let secret = [9_u8; 32];
        let shares = shamir_split(&secret, 2, 3, &KmsRng::new()).unwrap();
        // share = index | threshold | scalar | len-prefixed wrapped secret (32 + 8 bytes).
        let mut bad = shares[0].clone();
        let pos = bad.len() - 1 - 40 - 1;
        bad[pos] ^= 0x01;
        let res = shamir_join(&[bad, shares[1].clone()]);
        assert!(matches!(res, Err(SplitKeyError::InconsistentShares(_))));
    }

    #[test]
    fn test_shamir_corrupted_surplus_share_detected() {
        let secret = [5_u8; 32];
        let shares = shamir_split(&secret, 2, 3, &KmsRng::new()).unwrap();
        let mut bad = shares[2].clone();
        let pos = bad.len() - 1 - 40 - 1;
        bad[pos] ^= 0x01;
        let res = shamir_join(&[shares[0].clone(), shares[1].clone(), bad]);
        assert!(matches!(res, Err(SplitKeyError::InconsistentShares(_))));
    }

    #[test]
    fn test_shamir_duplicate_share_fails() {
        let shares = shamir_split(&[3_u8; 16], 2, 3, &KmsRng::new()).unwrap();
        let dup = vec![shares[0].clone(), shares[0].clone()];
        assert!(matches!(
            shamir_join(&dup),
            Err(SplitKeyError::InconsistentShares(_))
        ));
    }

    #[test]
    fn test_shamir_invalid_inputs() {
        let rng = KmsRng::new();
        assert!(matches!(
            shamir_split(b"key", 1, 3, &rng),
            Err(SplitKeyError::InvalidThreshold(1, 3))
        ));
        assert!(matches!(
            shamir_split(b"key", 4, 3, &rng),
            Err(SplitKeyError::InvalidThreshold(4, 3))
        ));
        assert!(matches!(
            shamir_split(b"key", 2, 256, &rng),
            Err(SplitKeyError::InvalidThreshold(2, 256))
        ));
        assert!(matches!(
            shamir_split(b"", 2, 3, &rng),
            Err(SplitKeyError::EmptySecret)
        ));
        assert_eq!(shamir_split(b"key", 255, 255, &rng).unwrap().len(), 255);
    }
}
