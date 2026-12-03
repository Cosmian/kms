//! Cryptographic primitives for key splitting.
//!
//! Two information-theoretically secure schemes (any set of shares below the threshold
//! reveals zero information about the secret):
//!
//! - **XOR** *n*-of-*n* ([`xor_split`] / [`xor_join`]): every share is required.
//!   Each share is a raw byte vector of the same length as the secret and
//!   `secret = share_0 XOR share_1 XOR ... XOR share_{n-1}`.
//! - **Shamir** *M*-of-*N* over GF(2^8) ([`shamir_split`] / [`shamir_join`], KMIP
//!   `PolynomialSharingGF2^8`): any *M* of the *N* shares rebuild the secret. Every secret
//!   byte is the constant term of its own random degree-(*M*-1) polynomial over GF(2^8)
//!   (AES field, reduction polynomial `x^8 + x^4 + x^3 + x + 1`); share *i* (1-based, the
//!   KMIP Key Part Identifier) is the vector of the polynomials evaluated at `x = i`.
//!   Shares have the length of the secret; the abscissa is not stored in the share.

use zeroize::Zeroizing;

use crate::crypto::KmsRng;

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

// ─── Shamir M-of-N over GF(2^8) ─────────────────────────────────────────────

/// Multiply in GF(2^8) modulo `x^8 + x^4 + x^3 + x + 1` (0x11B), without secret-dependent
/// branches or table lookups (constant time).
const fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut product = 0_u8;
    let mut i = 0;
    while i < 8 {
        product ^= a & 0_u8.wrapping_sub(b & 1);
        a = (a << 1) ^ (0x1B & 0_u8.wrapping_sub(a >> 7));
        b >>= 1;
        i += 1;
    }
    product
}

/// Multiplicative inverse in GF(2^8), `a^254` (the inverse of 0 is 0).
const fn gf_inv(a: u8) -> u8 {
    let a2 = gf_mul(a, a);
    let a3 = gf_mul(a2, a);
    let a6 = gf_mul(a3, a3);
    let a12 = gf_mul(a6, a6);
    let a15 = gf_mul(a12, a3);
    let a30 = gf_mul(a15, a15);
    let a60 = gf_mul(a30, a30);
    let a120 = gf_mul(a60, a60);
    let a240 = gf_mul(a120, a120);
    let a14 = gf_mul(a12, a2);
    gf_mul(a240, a14)
}

/// Upper bound on `shares x threshold x secret length`, the number of GF(2^8) products of a
/// split or join: it bounds the CPU a request can consume. A 255-of-255 split is limited to
/// 258-byte secrets; a 32-byte key never reaches the limit.
pub const MAX_SHAMIR_WORK: usize = 1 << 24;

fn check_shamir_work(shares: usize, threshold: u32, len: usize) -> Result<(), SplitKeyError> {
    let work = shares
        .saturating_mul(usize::try_from(threshold).unwrap_or(usize::MAX))
        .saturating_mul(len);
    if work > MAX_SHAMIR_WORK {
        return Err(SplitKeyError::TooExpensive(work));
    }
    Ok(())
}

/// Split `secret` into `total_parts` Shamir shares, any `threshold` of which rebuild it.
///
/// Share `i` (0-based position in the returned vector) belongs to the abscissa `x = i + 1`,
/// i.e. KMIP Key Part Identifier `i + 1`; shares must be re-labelled that way for
/// [`shamir_join`]. Each share has the length of `secret`.
///
/// # Cryptographic requirement
/// The random polynomial coefficients are drawn from [`KmsRng`] (fail-closed).
///
/// # Errors
/// Returns [`SplitKeyError`] if `secret` is empty, `threshold < 2`,
/// `total_parts < threshold`, `total_parts > 255`, `total_parts * threshold * secret.len()`
/// exceeds [`MAX_SHAMIR_WORK`], or the RNG fails.
pub fn shamir_split(
    secret: &[u8],
    threshold: u32,
    total_parts: u32,
    rng: &KmsRng,
) -> Result<Vec<Zeroizing<Vec<u8>>>, SplitKeyError> {
    if secret.is_empty() {
        return Err(SplitKeyError::EmptySecret);
    }
    let parts = u8::try_from(total_parts)
        .map_err(|_e| SplitKeyError::InvalidThreshold(threshold, total_parts))?;
    if threshold < 2 || total_parts < threshold {
        return Err(SplitKeyError::InvalidThreshold(threshold, total_parts));
    }
    check_shamir_work(usize::from(parts), threshold, secret.len())?;
    let degree = usize::try_from(threshold - 1)
        .map_err(|_e| SplitKeyError::InvalidThreshold(threshold, total_parts))?;
    // Coefficients of x^1..x^degree for every secret byte, laid out coefficient-major.
    let mut coefficients = Zeroizing::new(vec![0_u8; degree * secret.len()]);
    rng.fill_bytes(&mut coefficients)
        .map_err(|e| SplitKeyError::Rng(e.to_string()))?;
    Ok(shamir_evaluate(secret, &coefficients, parts))
}

/// Evaluate, for `x = 1..=total_parts`, the polynomials whose constant terms are `secret`
/// and whose higher coefficients are `coefficients` (Horner, constant time).
fn shamir_evaluate(secret: &[u8], coefficients: &[u8], total_parts: u8) -> Vec<Zeroizing<Vec<u8>>> {
    let len = secret.len();
    (1..=total_parts)
        .map(|x| {
            let mut share = Zeroizing::new(secret.to_vec());
            // Horner: ((c_d * x + c_{d-1}) * x + ... + c_1) * x + c_0.
            for (pos, y) in share.iter_mut().enumerate() {
                let mut acc = 0_u8;
                for chunk in coefficients.chunks(len).rev() {
                    acc = gf_mul(acc ^ chunk.get(pos).copied().unwrap_or(0), x);
                }
                *y ^= acc;
            }
            share
        })
        .collect()
}

/// Lagrange coefficients, for the given distinct abscissae, that evaluate the interpolated
/// polynomial at `at`. The abscissae are public, so the inversion need not be hidden.
fn lagrange_coefficients(xs: &[u8], at: u8) -> Vec<u8> {
    xs.iter()
        .enumerate()
        .map(|(i, &xi)| {
            xs.iter()
                .enumerate()
                .filter(|(j, _)| *j != i)
                .fold(1_u8, |acc, (_, &xj)| {
                    gf_mul(acc, gf_mul(at ^ xj, gf_inv(xi ^ xj)))
                })
        })
        .collect()
}

/// Interpolate the polynomials through `shares` and evaluate them at `at`.
fn interpolate(xs: &[u8], shares: &[&Zeroizing<Vec<u8>>], at: u8) -> Zeroizing<Vec<u8>> {
    let lambdas = lagrange_coefficients(xs, at);
    let mut out = Zeroizing::new(vec![0_u8; shares.first().map_or(0, |s| s.len())]);
    for (share, lambda) in shares.iter().zip(lambdas) {
        for (o, y) in out.iter_mut().zip(share.iter()) {
            *o ^= gf_mul(lambda, *y);
        }
    }
    out
}

/// Reconstruct the secret from at least `threshold` Shamir shares.
///
/// Each element of `shares` is `(key_part_identifier, share_bytes)`, the identifier being the
/// 1-based abscissa given by [`shamir_split`]. The first `threshold` shares define the
/// polynomials; every additional share must lie on them, otherwise
/// [`SplitKeyError::InconsistentShares`] is returned — this detects a corrupted or forged
/// share whenever more than `threshold` shares are supplied. With exactly `threshold`
/// shares Shamir sharing has no redundancy, so a tampered share yields a wrong secret
/// without error.
///
/// # Errors
/// Returns [`SplitKeyError`] if fewer than `threshold` shares are given, an identifier is
/// 0 or repeated, share lengths differ, or the extra shares are inconsistent.
pub fn shamir_join(
    threshold: u32,
    shares: &[(u8, Zeroizing<Vec<u8>>)],
) -> Result<Zeroizing<Vec<u8>>, SplitKeyError> {
    let needed = usize::try_from(threshold).unwrap_or(usize::MAX);
    if threshold < 2 {
        return Err(SplitKeyError::InvalidThreshold(threshold, threshold));
    }
    if shares.len() < needed {
        return Err(SplitKeyError::NotEnoughShares(threshold, shares.len()));
    }
    let len = shares.first().map_or(0, |(_, s)| s.len());
    if len == 0 {
        return Err(SplitKeyError::EmptySecret);
    }
    check_shamir_work(shares.len(), threshold, len)?;
    for (i, (x, share)) in shares.iter().enumerate() {
        if *x == 0 || shares.iter().take(i).any(|(other, _)| other == x) {
            return Err(SplitKeyError::InvalidShareIdentifier(*x));
        }
        if share.len() != len {
            return Err(SplitKeyError::InconsistentShareLength);
        }
    }

    let (base, extra) = shares.split_at(needed);
    let xs: Vec<u8> = base.iter().map(|(x, _)| *x).collect();
    let ys: Vec<&Zeroizing<Vec<u8>>> = base.iter().map(|(_, s)| s).collect();
    for (x, share) in extra {
        let expected = interpolate(&xs, &ys, *x);
        if !openssl::memcmp::eq(&expected, share) {
            return Err(SplitKeyError::InconsistentShares(*x));
        }
    }
    Ok(interpolate(&xs, &ys, 0))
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

    /// The share count x threshold x secret length product exceeds [`MAX_SHAMIR_WORK`].
    #[error("Shamir work {0} (shares x threshold x length) exceeds the limit {MAX_SHAMIR_WORK}")]
    TooExpensive(usize),

    /// Fewer shares than the threshold were provided.
    #[error("{1} shares provided but the threshold is {0}")]
    NotEnoughShares(u32, usize),

    /// A share identifier is 0 or appears twice.
    #[error("invalid or duplicate share identifier {0}")]
    InvalidShareIdentifier(u8),

    /// A share does not lie on the polynomial defined by the first `threshold` shares.
    #[error(
        "share {0} does not lie on the polynomial of the other shares: at least one share is \
         corrupted or comes from another key"
    )]
    InconsistentShares(u8),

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

    fn labelled(shares: Vec<Zeroizing<Vec<u8>>>) -> Vec<(u8, Zeroizing<Vec<u8>>)> {
        (1_u8..=255).zip(shares).collect()
    }

    #[test]
    fn test_gf_mul_fips197_vectors() {
        // FIPS 197 §4.2 and §4.2.1
        assert_eq!(gf_mul(0x57, 0x83), 0xC1);
        assert_eq!(gf_mul(0x57, 0x13), 0xFE);
        assert_eq!(gf_mul(0x53, 0xCA), 0x01);
        assert_eq!(gf_inv(0x53), 0xCA);
        assert_eq!(gf_inv(0), 0);
        for a in 1..=255_u8 {
            assert_eq!(gf_mul(a, gf_inv(a)), 1, "inverse of {a}");
        }
    }

    #[test]
    fn test_shamir_known_answer() {
        // 2-of-3, f(x) = 0x2A + 0x57·x: f(1) = 0x7D, f(2) = 0x84, f(3) = 0xD3.
        let shares = shamir_evaluate(&[0x2A], &[0x57], 3);
        let got: Vec<u8> = shares.iter().map(|s| s[0]).collect();
        assert_eq!(got, [0x7D, 0x84, 0xD3]);
        for pair in [[0_usize, 1], [0, 2], [1, 2]] {
            let subset: Vec<_> = pair
                .iter()
                .map(|&i| (u8::try_from(i + 1).unwrap(), shares[i].clone()))
                .collect();
            assert_eq!(&*shamir_join(2, &subset).unwrap(), &[0x2A]);
        }
    }

    #[test]
    fn test_shamir_any_m_of_n_reconstructs() {
        let secret: Vec<u8> = (0..32).collect();
        let (m, n) = (3_usize, 5_usize);
        let shares = labelled(shamir_split(&secret, 3, 5, &KmsRng::new()).unwrap());
        assert_eq!(shares.len(), n);
        for a in 0..n {
            for b in a + 1..n {
                for c in b + 1..n {
                    let subset = vec![shares[a].clone(), shares[b].clone(), shares[c].clone()];
                    assert_eq!(subset.len(), m);
                    assert_eq!(&*shamir_join(3, &subset).unwrap(), &secret);
                }
            }
        }
        // More than M shares, in any order, also works.
        let mut all = shares;
        all.reverse();
        assert_eq!(&*shamir_join(3, &all).unwrap(), &secret);
    }

    #[test]
    fn test_shamir_255_parts_and_long_secret() {
        let secret = vec![0xA5_u8; 1000];
        let shares = labelled(shamir_split(&secret, 2, 255, &KmsRng::new()).unwrap());
        assert_eq!(shares.len(), 255);
        let subset = vec![shares[0].clone(), shares[254].clone()];
        assert_eq!(&*shamir_join(2, &subset).unwrap(), &secret);
    }

    #[test]
    fn test_shamir_work_limit() {
        let rng = KmsRng::new();
        let big = vec![0_u8; 8192];
        assert!(matches!(
            shamir_split(&big, 128, 255, &rng),
            Err(SplitKeyError::TooExpensive(_))
        ));
        let shares = vec![(1_u8, Zeroizing::new(big)); 200];
        assert!(matches!(
            shamir_join(100, &shares),
            Err(SplitKeyError::TooExpensive(_))
        ));
        // 258 bytes x 255 x 255 is just under the limit, 259 just over.
        shamir_split(&vec![1_u8; 258], 255, 255, &rng).unwrap();
        shamir_split(&vec![1_u8; 259], 255, 255, &rng).unwrap_err();
    }

    #[test]
    fn test_shamir_fewer_than_m_rejected() {
        let secret = vec![0x11_u8; 16];
        let shares = labelled(shamir_split(&secret, 3, 5, &KmsRng::new()).unwrap());
        assert!(matches!(
            shamir_join(3, &shares[..2]),
            Err(SplitKeyError::NotEnoughShares(3, 2))
        ));
        // Interpolating M-1 shares as if the threshold were M-1 gives a wrong secret.
        assert_ne!(&*shamir_join(2, &shares[..2]).unwrap(), &secret);
    }

    #[test]
    fn test_shamir_tamper_detected_with_surplus_share() {
        let secret = vec![0x42_u8; 24];
        let mut shares = labelled(shamir_split(&secret, 2, 4, &KmsRng::new()).unwrap());
        shares[3].1[5] ^= 0x01;
        assert!(matches!(
            shamir_join(2, &shares),
            Err(SplitKeyError::InconsistentShares(4))
        ));
        // Exactly M shares: no redundancy, wrong secret but no error.
        shares[0].1[0] ^= 0x01;
        assert_ne!(&*shamir_join(2, &shares[..2]).unwrap(), &secret);
    }

    #[test]
    fn test_shamir_invalid_inputs() {
        let rng = KmsRng::new();
        shamir_split(b"", 2, 3, &rng).unwrap_err();
        shamir_split(b"k", 1, 3, &rng).unwrap_err();
        shamir_split(b"k", 4, 3, &rng).unwrap_err();
        shamir_split(b"k", 2, 256, &rng).unwrap_err();
        let one = Zeroizing::new(vec![1_u8]);
        shamir_join(2, &[(0, one.clone()), (1, one.clone())]).unwrap_err();
        shamir_join(2, &[(1, one.clone()), (1, one.clone())]).unwrap_err();
        shamir_join(2, &[(1, one.clone()), (2, Zeroizing::new(vec![1, 2]))]).unwrap_err();
        shamir_join(1, &[(1, one)]).unwrap_err();
    }
}
