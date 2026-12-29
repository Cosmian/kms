//! HSS/LMS stateful hash-based signature verification (NIST SP 800-208, RFC 8554).
//!
//! Verify-only by design: signing needs a one-time-key counter that must never be reused,
//! which a replicated KMS cannot guarantee. OpenSSL 3.6 verifies single-tree LMS signatures
//! only; the HSS chain of RFC 8554 §6.3 is walked here, each link being one OpenSSL LMS
//! verification (RFC 8554 §5.4.2, Algorithm 6).

use std::ptr;

use cosmian_kmip::{
    kmip_0::kmip_types::CryptographicUsageMask,
    kmip_2_1::kmip_types::{CryptographicAlgorithm, KeyFormatType},
};
use foreign_types::ForeignTypeRef;
use openssl::{pkey::Public, pkey_ctx::PkeyCtx};
use zeroize::Zeroizing;

use super::load_raw_public_key;
use crate::{
    crypto::{DerKeyMaterial, DerKeyPolicy, KeyPair, KeyPairIdentity, create_der_key_pair},
    error::CryptoError,
};

/// The linked, tagged KMIP objects of an HSS/LMS key pair the HSM generates: Raw, with no key
/// bytes (the HSM store discards them and generates the pair with `CKM_HSS_KEY_PAIR_GEN`).
///
/// # Errors
/// Invalid user tags.
pub fn create_hsm_hss_lms_key_pair(
    identity: KeyPairIdentity<'_>,
    cryptographic_length: i32,
) -> Result<KeyPair, CryptoError> {
    create_der_key_pair(
        identity,
        DerKeyMaterial {
            private_key_der: &Zeroizing::new(Vec::new()),
            public_key_der: &[],
            cryptographic_length,
            key_format_type: KeyFormatType::Raw,
        },
        DerKeyPolicy {
            cryptographic_algorithm: CryptographicAlgorithm::HSS_LMS,
            private_key_usage_mask: CryptographicUsageMask::Sign,
            public_key_usage_mask: CryptographicUsageMask::Verify,
        },
    )
}

/// Maximum number of HSS levels (RFC 8554 §6).
const HSS_MAX_LEVELS: u32 = 8;

/// Bytes of an LMS public key before `K`: LMS type, LM-OTS type and the 16-byte `I`
/// (RFC 8554 §5.3).
const LMS_PUBLIC_KEY_HEADER_LEN: usize = 24;

/// Hash family of a parameter set: LM-OTS and LMS types of one key must share it
/// (SP 800-208 §4).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum HashFamily {
    Sha256,
    Shake256,
}

/// LM-OTS parameters (RFC 8554 Table 1, SP 800-208 §4.1-§4.4; type codes from the IANA LMS
/// registry): hash output `n` bytes, `p` hash chains.
#[derive(Clone, Copy, Debug)]
struct LmOtsParams {
    n: usize,
    p: usize,
    family: HashFamily,
}

/// LMS parameters (RFC 8554 Table 2, SP 800-208 §4.1-§4.4; type codes from the IANA LMS
/// registry): node size `m` bytes, tree height `h`.
#[derive(Clone, Copy, Debug)]
struct LmsParams {
    m: usize,
    h: usize,
    family: HashFamily,
}

const fn lm_ots_params(lm_ots_type: u32) -> Option<LmOtsParams> {
    use HashFamily::{Sha256, Shake256};
    let (n, p, family) = match lm_ots_type {
        0x01 => (32, 265, Sha256),
        0x02 => (32, 133, Sha256),
        0x03 => (32, 67, Sha256),
        0x04 => (32, 34, Sha256),
        0x05 => (24, 200, Sha256),
        0x06 => (24, 101, Sha256),
        0x07 => (24, 51, Sha256),
        0x08 => (24, 26, Sha256),
        0x09 => (32, 265, Shake256),
        0x0A => (32, 133, Shake256),
        0x0B => (32, 67, Shake256),
        0x0C => (32, 34, Shake256),
        0x0D => (24, 200, Shake256),
        0x0E => (24, 101, Shake256),
        0x0F => (24, 51, Shake256),
        0x10 => (24, 26, Shake256),
        _ => return None,
    };
    Some(LmOtsParams { n, p, family })
}

const fn lms_params(lms_type: u32) -> Option<LmsParams> {
    use HashFamily::{Sha256, Shake256};
    let (m, family, first) = match lms_type {
        0x05..=0x09 => (32, Sha256, 0x05),
        0x0A..=0x0E => (24, Sha256, 0x0A),
        0x0F..=0x13 => (32, Shake256, 0x0F),
        0x14..=0x18 => (24, Shake256, 0x14),
        _ => return None,
    };
    // H5, H10, H15, H20, H25 in type order
    let h = match lms_type - first {
        0 => 5,
        1 => 10,
        2 => 15,
        3 => 20,
        _ => 25,
    };
    Some(LmsParams { m, h, family })
}

fn read_u32(bytes: &[u8]) -> Option<u32> {
    bytes.first_chunk::<4>().map(|b| u32::from_be_bytes(*b))
}

/// One validated LMS public key (RFC 8554 §5.3) borrowed from a larger buffer.
#[derive(Clone, Copy, Debug)]
struct LmsPublicKey<'a> {
    bytes: &'a [u8],
    lms: LmsParams,
    ots: LmOtsParams,
}

impl<'a> LmsPublicKey<'a> {
    /// Parse the LMS public key at the start of `bytes`; returns it and the remaining bytes.
    fn parse_prefix(bytes: &'a [u8]) -> Result<(Self, &'a [u8]), CryptoError> {
        let invalid =
            |reason: &str| CryptoError::InvalidSize(format!("HSS/LMS public key: {reason}"));
        let lms_type = read_u32(bytes).ok_or_else(|| invalid("truncated"))?;
        let lms = lms_params(lms_type)
            .ok_or_else(|| invalid(&format!("unknown LMS type {lms_type:#x}")))?;
        let ots_type = bytes
            .get(4..)
            .and_then(read_u32)
            .ok_or_else(|| invalid("truncated"))?;
        let ots = lm_ots_params(ots_type)
            .ok_or_else(|| invalid(&format!("unknown LM-OTS type {ots_type:#x}")))?;
        if (lms.family, lms.m) != (ots.family, ots.n) {
            return Err(invalid(&format!(
                "LMS type {lms_type:#x} and LM-OTS type {ots_type:#x} use different hash functions"
            )));
        }
        let (key, rest) = bytes
            .split_at_checked(LMS_PUBLIC_KEY_HEADER_LEN + lms.m)
            .ok_or_else(|| invalid("truncated"))?;
        Ok((
            Self {
                bytes: key,
                lms,
                ots,
            },
            rest,
        ))
    }

    /// Length of an LMS signature made with this key (RFC 8554 §5.4):
    /// `q`, the LM-OTS signature `type || C || y[p]`, the LMS type and the `h` path nodes.
    const fn signature_len(&self) -> usize {
        4 + 4 + self.ots.n * (self.ots.p + 1) + 4 + self.lms.m * self.lms.h
    }

    /// Single-tree LMS verification by OpenSSL.
    fn verify(&self, message: &[u8], signature: &[u8]) -> Result<bool, CryptoError> {
        // Without LMS, the key load fails first: report the missing algorithm, not that failure.
        let pkey = load_raw_public_key("LMS", self.bytes).map_err(|e| {
            if lms_available() {
                e
            } else {
                lms_not_supported()
            }
        })?;
        let ctx = PkeyCtx::new(&pkey)?;
        lms_verify_message(&ctx, message, signature)
    }
}

// `EVP_PKEY_verify_message_init` (OpenSSL >= 3.4) is gated on `ossl340` in `openssl-sys`,
// which is derived from the headers `openssl-sys` compiles against, not from the OpenSSL
// that `build.rs` links.
#[expect(
    unsafe_code,
    reason = "FFI declaration of an EVP API missing from ungated openssl-sys"
)]
unsafe extern "C" {
    fn EVP_PKEY_verify_message_init(
        ctx: *mut openssl_sys::EVP_PKEY_CTX,
        algo: *mut openssl_sys::EVP_SIGNATURE,
        params: *const openssl_sys::OSSL_PARAM,
    ) -> std::ffi::c_int;
}

fn lms_not_supported() -> CryptoError {
    CryptoError::NotSupported(
        "HSS/LMS verification is not available: this OpenSSL build has no LMS (it must be \
         configured with enable-lms)"
            .to_owned(),
    )
}

/// Whether the linked OpenSSL verifies LMS: OpenSSL 3.6+ configured with `enable-lms` (the
/// vcpkg OpenSSL of Windows builds is not).
#[must_use]
#[expect(
    unsafe_code,
    reason = "EVP_SIGNATURE_fetch has no safe rust-openssl binding"
)]
pub fn lms_available() -> bool {
    // SAFETY: the name is a NUL-terminated literal; a null libctx/propq selects the defaults.
    // A non-null result is owned here and freed once.
    unsafe {
        let algorithm =
            openssl_sys::EVP_SIGNATURE_fetch(ptr::null_mut(), c"LMS".as_ptr(), ptr::null());
        if algorithm.is_null() {
            drop(openssl::error::ErrorStack::get());
            return false;
        }
        openssl_sys::EVP_SIGNATURE_free(algorithm);
    }
    true
}

/// OpenSSL's LMS signature only implements the message-verify API: no `EVP_DigestVerify`,
/// so rust-openssl's `Verifier` cannot drive it.
#[expect(
    unsafe_code,
    reason = "EVP_SIGNATURE_fetch, EVP_PKEY_verify_message_init and EVP_PKEY_verify have no safe rust-openssl binding"
)]
fn lms_verify_message(
    ctx: &PkeyCtx<Public>,
    message: &[u8],
    signature: &[u8],
) -> Result<bool, CryptoError> {
    // SAFETY: the name is a NUL-terminated literal; a null libctx/propq selects the defaults.
    let algorithm =
        unsafe { openssl_sys::EVP_SIGNATURE_fetch(ptr::null_mut(), c"LMS".as_ptr(), ptr::null()) };
    if algorithm.is_null() {
        drop(openssl::error::ErrorStack::get());
        return Err(lms_not_supported());
    }
    // SAFETY: `ctx` is a live context borrowed for the call and `algorithm` is the non-null
    // signature fetched above. The context takes its own reference on `algorithm`, so it is
    // released right after the init call.
    let init = unsafe {
        let init = EVP_PKEY_verify_message_init(ctx.as_ptr(), algorithm, ptr::null());
        openssl_sys::EVP_SIGNATURE_free(algorithm);
        init
    };
    if init <= 0 {
        return Err(CryptoError::OpenSSL(format!(
            "EVP_PKEY_verify_message_init failed for LMS: {}",
            openssl::error::ErrorStack::get()
        )));
    }
    // A zero-length slice still gets a non-null pointer; OpenSSL reads `len` bytes only.
    // SAFETY: `ctx` was initialized for verification above; `signature` and `message` are
    // valid for reads of their lengths for the duration of the call.
    let verified = unsafe {
        openssl_sys::EVP_PKEY_verify(
            ctx.as_ptr(),
            signature.as_ptr(),
            signature.len(),
            message.as_ptr(),
            message.len(),
        )
    };
    // A malformed or wrong signature is a verification failure, not an error.
    drop(openssl::error::ErrorStack::get());
    Ok(verified == 1)
}

/// An HSS public key (RFC 8554 §6.1): `u32str(L) || pub[0]`, validated at parse time.
///
/// A plain LMS public key is an HSS key with `L = 1`: prefix it with `00000001`.
#[derive(Clone, Copy, Debug)]
pub struct HssLmsPublicKey<'a> {
    levels: u32,
    top: LmsPublicKey<'a>,
}

impl<'a> HssLmsPublicKey<'a> {
    /// Parse and validate an HSS public key: `1 <= L <= 8`, known LMS and LM-OTS types
    /// sharing one hash function, and the exact length (no trailing bytes).
    ///
    /// # Errors
    /// `CryptoError::InvalidSize` when the bytes are not a valid HSS public key.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, CryptoError> {
        let levels = read_u32(bytes)
            .ok_or_else(|| CryptoError::InvalidSize("HSS/LMS public key: truncated".to_owned()))?;
        if !(1..=HSS_MAX_LEVELS).contains(&levels) {
            return Err(CryptoError::InvalidSize(format!(
                "HSS/LMS public key: {levels} levels, expected 1 to {HSS_MAX_LEVELS}"
            )));
        }
        let (top, rest) = LmsPublicKey::parse_prefix(bytes.get(4..).unwrap_or_default())?;
        if !rest.is_empty() {
            return Err(CryptoError::InvalidSize(format!(
                "HSS/LMS public key: {} trailing bytes",
                rest.len()
            )));
        }
        Ok(Self { levels, top })
    }

    /// Cryptographic length in bits: `8 * m` of the top-level LMS tree (192 or 256).
    #[must_use]
    pub const fn cryptographic_length(&self) -> i32 {
        // m is 24 or 32
        if self.top.lms.m == 24 { 192 } else { 256 }
    }

    /// Verify an HSS signature (RFC 8554 §6.2 encoding) over `message`, following RFC 8554
    /// §6.3. A malformed signature, including trailing bytes, is `Ok(false)`.
    ///
    /// # Errors
    /// `CryptoError::NotSupported` when the linked OpenSSL has no LMS; other errors are
    /// OpenSSL failures unrelated to the signature value.
    pub fn verify(&self, message: &[u8], signature: &[u8]) -> Result<bool, CryptoError> {
        let Some((nspk, mut rest)) = signature.split_first_chunk::<4>() else {
            return Ok(false);
        };
        let nspk = u32::from_be_bytes(*nspk);
        if nspk.checked_add(1) != Some(self.levels) {
            return Ok(false);
        }
        let mut key = self.top;
        for _ in 0..nspk {
            let Some((link_signature, after_signature)) =
                rest.split_at_checked(key.signature_len())
            else {
                return Ok(false);
            };
            let Ok((next_key, after_key)) = LmsPublicKey::parse_prefix(after_signature) else {
                return Ok(false);
            };
            // SP 800-208 §4: every tree uses the hash function of the level-0 tree.
            if (next_key.lms.family, next_key.lms.m) != (self.top.lms.family, self.top.lms.m) {
                return Ok(false);
            }
            if !key.verify(next_key.bytes, link_signature)? {
                return Ok(false);
            }
            key = next_key;
            rest = after_key;
        }
        if rest.len() != key.signature_len() {
            return Ok(false);
        }
        key.verify(message, rest)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kat_vectors::hss_lms_verify_groups;

    /// RFC 8554 Appendix F Test Case 1: HSS `L = 2`, SHA-256/256, H5, W8.
    fn rfc8554_tc1() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        let group = hss_lms_verify_groups()
            .unwrap()
            .into_iter()
            .find(|g| g.parameter_set.contains("Test Case 1"))
            .unwrap();
        let test = group.tests.into_iter().next().unwrap();
        (group.public_key, test.msg, test.sig)
    }

    // the vcpkg OpenSSL of Windows builds has no LMS
    #[cfg(not(target_os = "windows"))]
    #[test]
    fn test_hss_lms_verify_official_vectors() {
        let groups = hss_lms_verify_groups().unwrap();
        let mut checked = 0;
        for g in groups {
            let key = HssLmsPublicKey::parse(&g.public_key).unwrap();
            for t in g.tests {
                let verified = key.verify(&t.msg, &t.sig).unwrap();
                assert_eq!(verified, t.valid, "{} ({})", t.id, g.source);
                checked += 1;
            }
        }
        assert_eq!(checked, 30, "28 ACVP and 2 RFC 8554 vectors");
    }

    /// Non-FIPS builds configure OpenSSL with `enable-lms` (`crate/crypto/build.rs`).
    #[cfg(not(target_os = "windows"))]
    #[test]
    fn lms_is_available() {
        assert!(lms_available());
    }

    #[test]
    fn parameter_tables_match_sp800_208() {
        // OpenSSL 3.6.5 crypto/lms/lm_ots_params.c and lms_params.c
        let ots = lm_ots_params(0x04).unwrap();
        assert_eq!((ots.n, ots.p, ots.family), (32, 34, HashFamily::Sha256));
        let ots = lm_ots_params(0x05).unwrap();
        assert_eq!((ots.n, ots.p), (24, 200));
        let ots = lm_ots_params(0x10).unwrap();
        assert_eq!((ots.n, ots.p, ots.family), (24, 26, HashFamily::Shake256));
        assert!(lm_ots_params(0).is_none());
        assert!(lm_ots_params(0x11).is_none());
        let lms = lms_params(0x05).unwrap();
        assert_eq!((lms.m, lms.h, lms.family), (32, 5, HashFamily::Sha256));
        let lms = lms_params(0x0E).unwrap();
        assert_eq!((lms.m, lms.h), (24, 25));
        let lms = lms_params(0x18).unwrap();
        assert_eq!((lms.m, lms.h, lms.family), (24, 25, HashFamily::Shake256));
        assert!(lms_params(0x04).is_none());
        assert!(lms_params(0x19).is_none());
    }

    #[test]
    fn parse_accepts_valid_keys() {
        let (public_key, _, _) = rfc8554_tc1();
        let key = HssLmsPublicKey::parse(&public_key).unwrap();
        assert_eq!(key.levels, 2);
        assert_eq!(key.cryptographic_length(), 256);

        // L = 8 with the right length is accepted
        let mut eight = public_key.clone();
        eight[..4].copy_from_slice(&8_u32.to_be_bytes());
        assert_eq!(HssLmsPublicKey::parse(&eight).unwrap().levels, 8);

        // ACVP key: L = 1, SHA-256/192
        let acvp = hss_lms_verify_groups().unwrap().remove(0);
        let key = HssLmsPublicKey::parse(&acvp.public_key).unwrap();
        assert_eq!((key.levels, key.cryptographic_length()), (1, 192));
    }

    #[test]
    fn parse_rejects_malformed_keys() {
        let (public_key, _, _) = rfc8554_tc1();
        let with = |offset: usize, value: u32| {
            let mut k = public_key.clone();
            k[offset..offset + 4].copy_from_slice(&value.to_be_bytes());
            k
        };
        let cases: [(&str, Vec<u8>); 9] = [
            ("empty", Vec::new()),
            ("levels only", public_key[..4].to_vec()),
            ("L = 0", with(0, 0)),
            ("L = 9", with(0, 9)),
            ("unknown LMS type", with(4, 0x19)),
            ("unknown LM-OTS type", with(8, 0x11)),
            ("SHA-256/256 LMS with SHA-256/192 LM-OTS", with(8, 0x05)),
            ("truncated", public_key[..public_key.len() - 1].to_vec()),
            ("trailing byte", [public_key.as_slice(), &[0]].concat()),
        ];
        for (name, key) in cases {
            assert!(
                matches!(
                    HssLmsPublicKey::parse(&key),
                    Err(CryptoError::InvalidSize(_))
                ),
                "{name}"
            );
        }
        // SHA-256 LMS type with a SHAKE LM-OTS type of the same size
        HssLmsPublicKey::parse(&with(8, 0x0C)).unwrap_err();
    }

    // the vcpkg OpenSSL of Windows builds has no LMS
    #[cfg(not(target_os = "windows"))]
    #[test]
    fn verify_rejects_tampered_and_malformed_signatures() {
        let (public_key, message, signature) = rfc8554_tc1();
        let key = HssLmsPublicKey::parse(&public_key).unwrap();
        assert!(key.verify(&message, &signature).unwrap());

        let lms_sig_len = key.top.signature_len();
        // sig[0] starts at 4, pub[1] at 4 + lms_sig_len, sig[1] after pub[1]
        let pub1 = 4 + lms_sig_len;
        let sig1 = pub1 + LMS_PUBLIC_KEY_HEADER_LEN + 32;
        for (name, offset) in [
            ("sig[0]", 100),
            ("pub[1] K", pub1 + LMS_PUBLIC_KEY_HEADER_LEN),
            ("sig[1]", sig1 + 100),
            ("last byte", signature.len() - 1),
        ] {
            let mut tampered = signature.clone();
            tampered[offset] ^= 1;
            assert!(!key.verify(&message, &tampered).unwrap(), "{name}");
        }

        let mut wrong_message = message.clone();
        wrong_message[0] ^= 1;
        assert!(!key.verify(&wrong_message, &signature).unwrap());
        assert!(!key.verify(&[], &signature).unwrap());

        let mut nspk = signature.clone();
        nspk[..4].copy_from_slice(&0_u32.to_be_bytes());
        let mut nspk_max = signature.clone();
        nspk_max[..4].copy_from_slice(&u32::MAX.to_be_bytes());
        let mut bad_next_key = signature.clone();
        bad_next_key[pub1..pub1 + 4].copy_from_slice(&0x19_u32.to_be_bytes());
        for (name, sig) in [
            ("empty", Vec::new()),
            ("Nspk only", signature[..4].to_vec()),
            ("Nspk != L - 1", nspk),
            ("Nspk = u32::MAX", nspk_max),
            ("unknown type in pub[1]", bad_next_key),
            ("truncated sig[0]", signature[..pub1 - 1].to_vec()),
            (
                "truncated sig[Nspk]",
                signature[..signature.len() - 1].to_vec(),
            ),
            ("trailing byte", [signature.as_slice(), &[0]].concat()),
        ] {
            assert!(!key.verify(&message, &sig).unwrap(), "{name}");
        }
    }

    /// HSS `L = 2` chain whose level-1 tree uses SHA-256/192 under a SHA-256/256 level-0 tree,
    /// every link correctly signed (generated with a throwaway RFC 8554 signer). Level 0:
    /// `LMS_SHA256_M32_H5` / `LMOTS_SHA256_N32_W8`; level 1: `LMS_SHA256_M24_H5` /
    /// `LMOTS_SHA256_N24_W8`.
    #[cfg(not(target_os = "windows"))]
    const MIXED_PUB: &str = "\
        0000000200000005000000049877604b64f5c19a3ce57116da51775b831f070c2ff9d762f7ea8c61444964db\
        493c8b2e378f54c5d3caa2752bc2e5f1";
    #[cfg(not(target_os = "windows"))]
    const MIXED_SIG: &str = "\
        000000010000000300000004a74e1439d06e4d4dfae817eb2020359dfed1c5fda218d59c0e96466f8fe6d981\
        c574544f04db7828b8e13e6794684b4234c804e5694d172b4d26a614547c2e9a5d6ca478d41a59fd4249dfff\
        a44c63194b2a505ca47216cd97669a9230865a1b78446d082ae0ae39d46a88ab9cf9574c447c0a5de98d708a\
        b47ead1a547deed14ab836616d488a4765e6c6b031626c3e42148e6d28dc30d580b9dd355c26aee9fa047ea9\
        ae511da7c0c41602c295435f65a82071ea13f86673cef0f2673c5c9b8798f4e96554b0eaeef7f5c2ee8eb122\
        28a7e69c4f97f1bd10b2999d6f26996d9caf5fa5400dd81d507a9b4bded800918457b2907e59ddfe986fa981\
        a44224df67e3619d9f752a5bbd8836154964553e0ce39bbda7f13c3fda5673c178be45f9844344f37c54e476\
        8476f5302395bbdb1169e026a4f0d163d1c8fcf7f245c30e9a0fb143f13d8506c93d16abc753719a83f90439\
        dce6a04d0cbb548fad56db526013a8e7b9523ada6396bb5e5ce62bf43d90c44f5817d9aeed5e78b725635268\
        d7a80ec119edc81a74f02ac7b2035117637e72183b55f06adf42b85ae9e36a0fc76fc2030efc1687fe9c01ce\
        ed81ab26bcd06d35bb054c97c4ac41481600bc0c40aa2ffebfefb34e0bbc1f0d9c87b949f6480a25d4952b00\
        e28dbcc99c0f7032454bc4c0c66e3acb57ae340a4e5601f584e2cb114a293e2d71f583fc4454b2d28da15577\
        9a0879727542a99e052f32a289d98f17b2d6deb1ee2d4713ee0006489f149dde43ebef98cdecee9ef5f824aa\
        c88c9d6b01cb74482e0220fa64575da3c5572d9b98e7eb4d93727e6a934dc06c6c9847253a029d0207621966\
        4b298cce93719fcbea955270fa14726c6b4ccc33a6c6c093605773ba3560777d9ed0823b157630a10bc4833a\
        4e40038456001bbbeeb9d404e5df62affc24b641d1b353cf5a88b5da5adfd44710d210a14e5705038fcef665\
        2fe637f54fec72dc7aa0c76775859f0590ebca3505ddd2bf1c57bc11c6161e59167938b61e21cb8e2e535f3a\
        9569dcc6ccb475c5d7e94e37974695b29e9429f98f685d2797779e0953e79797ac4cca14e21ece5b04eb4157\
        8208fc1f2411ce35ae7ee0e54cda5debbe749d5de0b5fb77d70c991420f750394f4518bee443ec6ec9bc4e2d\
        7321cf5ffcd6c03a23fdbde170d60aea855b497c8313565f0f3fd0e020cf4b5a78ca6757a33a5a2ccbd6f8ba\
        ed0d0b28d610373a5a5bc27819a561b758b69bc257155f3f9f23ef45c3c68076b9c7dccfe1ff750811743253\
        21c51fda119e068426bbb8d9d2fd6b91690aeaa2c43b3713e395b5f3df0cdd0eeac08061eb31246a2650d233\
        4ca486e4d20c4af11d02f40b8a8e831277213298a380de0f3ece57b7572425d66047dad50b15195ae106a93b\
        5e3a5ad47d6208b3b9ef85e235a3f854a991dd55156b28a6ea32f75f1d6330a05934a2a59ce8135632bd2756\
        ca03b25b29655d2aadb2ef9fb504b2a1f323e24270848073e2bd45aa3ce9ef46fecfcae8d6fd703d0e40a05e\
        2a95956d002a01689c313995783876888e17fdad6e44d8e1a80f90e195bb8ebe000000056d40d42fd90cb5d9\
        6abb079d70850ccafd41f9044138a38b470f494b8d15845093790e10f5fffa25cf9ba4ee27cee1f034139c3d\
        0966669f1329c13d7e8276496c1d96dae045bd3b6cf75b89ec2425fc4c97dc7906866df57354dca81fe8ed61\
        96e077044524253b51db7361755144185e9dcdc959144cb48801a36fac5170cb23147a0876aac4d66f0dbeea\
        397d147bbe23929fa67fa3b93e18e0b488f63fb70000000a000000088c5407cc3d37ea40a946deb3bc106093\
        be71d1bf0bde3ae12ba7062b64418a7966c97aae3cd597fd000000070000000853a1c4f8508de438c91bd033\
        6e422f7a886403c6131554b62a8ac4fcf76c5d41b624688bf3fcddbade00e15cd3e9744a4d724949cf2dbf37\
        b8ba9b37c97ee1d368a484bfbe550a11bd633799957ab08bcda82c6e022e606ad0a0b4d8d0ce17da1e6c4814\
        992b89fb5476442d6d999606fe456e36fb49f15cfa50257c223d458d14861856c451b317126e2d05926de306\
        52e7ede654726c87c4bfc64832b8c7d9c559dac05461c8835ee97648f851f1daf01351191e2e239a823ce4a8\
        a42688921c7ddb1ef5c4746585e96e2b948726110e1ff9013c4cb43c2d11a0b4b7b6fbadeff4936f92c80b79\
        52a81fa43e1113832cdda30785fefbe7d628d4b6b2e4d2f8fcbe8068a25f2c794916e8ad3baf99c9bf19015f\
        426f92ca035f4b4085170797613b95df2e602c4b08b7af013ca1ca6fbfd43232e497b11772365ecd9230f5c7\
        639d490c65a3daf1bfaa6e064645cd453a62a7675ecfeaabdb67f1d3c7fa16371b036d95f9d96a68872522fa\
        1b3845060185c7e2fe4cec5709773e33b78e5daa0e2e93d9d7c8c3ab20a045575a7c552ecb434010c4df16f0\
        aeb05d89c10b37a9429d7a5f0ac44a7003c2c6e05a22516d0665248547cf37dc54a9807ceefabdd9b550a6db\
        97ecd4bc23f58cf29fd9e2fd78e6cee5569971eac1053ffef66f95061d64346a29e97db7e2dc04c488dfcbd2\
        64ddc29f6d7193cb909cbcb8ba9aaafa8572518738a7e9d4488985a7dc7b959421a0ebd7df5a441f2efa241e\
        09e608406626a4c3f3bf2989160e39186dce9fe53a766dcec5d2613b9d6a44088d0b0a29c9286ae3a918c137\
        2d4ea1bc7212fa77f3f6a2fa974bbeee227cdd6373d477e3135a4deac06160890bb5bbfee9564a48474ef5bb\
        8778d5eddd1908869b3ce23866b94fadacb2826a0000000a3306732f45ae0d8f22b26988feee1c166db8a1b9\
        30d22cb265a11be7b9934a8476d3db5b37db398590fb3a8c21d2afa5fcfc37d77336b812bdf86c4e97679587\
        0d6f9d211739cd9f1de7a8bf9ba85dc64bdec7df64815664f96e46f0b3193e5b8a9acf841ae00f185856fa68\
        9a75f8a8c438c39bcdb22845";

    #[cfg(not(target_os = "windows"))]
    const MIXED_MSG: &[u8] = b"SP 800-208 section 4: one hash function for every HSS level";

    // the vcpkg OpenSSL of Windows builds has no LMS
    #[cfg(not(target_os = "windows"))]
    #[test]
    fn verify_rejects_levels_with_another_hash_function() {
        let public_key = hex::decode(MIXED_PUB).unwrap();
        let signature = hex::decode(MIXED_SIG).unwrap();
        let key = HssLmsPublicKey::parse(&public_key).unwrap();

        // each link verifies on its own: only the SP 800-208 section 4 check rejects the chain
        let (top_signature, rest) = signature[4..].split_at(key.top.signature_len());
        let (child, child_signature) = LmsPublicKey::parse_prefix(rest).unwrap();
        assert!(key.top.verify(child.bytes, top_signature).unwrap());
        assert!(child.verify(MIXED_MSG, child_signature).unwrap());

        assert!(!key.verify(MIXED_MSG, &signature).unwrap());
    }
}
