//! NIST SP 800-108r1 key derivation: counter mode (§4.1), feedback mode (§4.2) and, outside FIPS
//! builds, double-pipeline iteration mode (§4.3), with HMAC or CMAC-AES as the PRF.
//!
//! The 32-bit big-endian counter `[i]_32` comes before the fixed input data, which is the
//! caller's `Label || 0x00 || Context` followed by `[L]_32` (see [`FixedInput`]). This is the
//! layout of the HSM `NIST800-108-C` profile and of ACVP `counterLocation: before fixed data`.
//!
//! Counter and feedback modes run in the loaded OpenSSL provider's `KBKDF` (the FIPS provider in a
//! FIPS build). OpenSSL has no double-pipeline mode, so it is written here over the provider's PRFs
//! and is not offered in FIPS builds.

use std::ffi::{CString, c_uint, c_void};

use openssl::{error::ErrorStack, hash::MessageDigest};
#[cfg(feature = "non-fips")]
use openssl::{pkey::PKey, sign::Signer};
use zeroize::Zeroizing;

#[cfg(feature = "non-fips")]
use crate::crypto::symmetric::mac::AesMac;
use crate::{
    crypto_bail,
    error::{CryptoError, result::CryptoResult},
};

/// The fixed input data of one derivation: the caller's derivation data followed by `[L]_32`,
/// L being the output length in bits. Building both from one length keeps the encoded L equal to
/// the number of bytes derived.
#[derive(Debug)]
pub struct FixedInput {
    bytes: Vec<u8>,
    length: usize,
}

impl FixedInput {
    /// `derivation_data || [8 * length_in_bytes]_32`; the derivation data is taken as is
    /// (SP 800-108r1 §4 leaves `Label || 0x00 || Context` to the caller, the zero byte optional).
    ///
    /// # Errors
    /// The length is zero, or its bit count does not fit the 32-bit `[L]_32`.
    pub fn new(derivation_data: &[u8], length_in_bytes: usize) -> CryptoResult<Self> {
        if length_in_bytes == 0 {
            crypto_bail!(CryptoError::InvalidSize(
                "SP 800-108: the derived length must not be zero".to_owned()
            ));
        }
        let bits = length_in_bytes
            .checked_mul(8)
            .and_then(|bits| u32::try_from(bits).ok())
            .ok_or_else(|| {
                CryptoError::InvalidSize(
                    "SP 800-108: the derived length does not fit [L]_32".to_owned(),
                )
            })?;
        let mut bytes = Vec::with_capacity(derivation_data.len() + 4);
        bytes.extend_from_slice(derivation_data);
        bytes.extend_from_slice(&bits.to_be_bytes());
        Ok(Self {
            bytes,
            length: length_in_bytes,
        })
    }

    /// Complete fixed input data, as ACVP gives it (`[L]_32` already inside).
    #[cfg(test)]
    fn raw(bytes: &[u8], length: usize) -> Self {
        Self {
            bytes: bytes.to_vec(),
            length,
        }
    }
}

/// The pseudo-random function of the derivation.
#[derive(Clone, Copy)]
pub enum Sp800108Prf {
    /// HMAC with this digest.
    Hmac(MessageDigest),
    /// CMAC with AES; the AES key size is the derivation key's length (16, 24 or 32 bytes).
    CmacAes,
}

/// The SP 800-108r1 mode.
#[derive(Clone, Copy)]
pub enum Sp800108Mode<'a> {
    /// §4.1: `K(i) = PRF(K_IN, [i]_32 || FixedInput)`.
    Counter,
    /// §4.2: `K(i) = PRF(K_IN, K(i-1) || [i]_32 || FixedInput)`, `K(0)` = `iv` (may be empty).
    Feedback { iv: &'a [u8] },
    /// §4.3: `A(i) = PRF(K_IN, A(i-1))`, `A(0)` = `FixedInput`,
    /// `K(i) = PRF(K_IN, A(i) || [i]_32 || FixedInput)`. Not an OpenSSL provider service.
    #[cfg(feature = "non-fips")]
    DoublePipeline,
}

/// Derive the number of bytes `fixed_input` encodes in `[L]_32` from `key`, with `prf` in `mode`.
///
/// # Errors
/// The key is empty, a CMAC key is not an AES key length, a feedback IV is neither empty nor
/// one PRF output long, or the provider refuses the derivation (a FIPS provider refuses, for example, a key under 112 bits).
pub fn sp800_108_derive(
    prf: Sp800108Prf,
    mode: Sp800108Mode<'_>,
    key: &[u8],
    fixed_input: &FixedInput,
) -> CryptoResult<Zeroizing<Vec<u8>>> {
    if key.is_empty() {
        crypto_bail!(CryptoError::InvalidSize(
            "SP 800-108: the derivation key must not be empty".to_owned()
        ));
    }
    if matches!(prf, Sp800108Prf::CmacAes) && !matches!(key.len(), 16 | 24 | 32) {
        crypto_bail!(CryptoError::BadCryptographicParameters(format!(
            "SP 800-108: a CMAC-AES key is 16, 24 or 32 bytes long, got {}",
            key.len()
        )));
    }
    // The provider KBKDF takes K(0) empty or one PRF output long.
    if let Sp800108Mode::Feedback { iv } = mode {
        let prf_size = match prf {
            Sp800108Prf::Hmac(md) => md.size(),
            Sp800108Prf::CmacAes => 16,
        };
        if !iv.is_empty() && iv.len() != prf_size {
            crypto_bail!(CryptoError::BadCryptographicParameters(format!(
                "SP 800-108 feedback mode: the IV is empty or {prf_size} bytes (the PRF output \
                 length), got {}",
                iv.len()
            )));
        }
    }
    match mode {
        Sp800108Mode::Counter => kbkdf(prf, None, key, fixed_input),
        Sp800108Mode::Feedback { iv } => kbkdf(prf, Some(iv), key, fixed_input),
        #[cfg(feature = "non-fips")]
        Sp800108Mode::DoublePipeline => double_pipeline(prf, key, fixed_input),
    }
}

/// The provider `KBKDF` with `use-l` and `use-separator` off: the fixed input is passed whole as
/// the `salt` (label) parameter, so OpenSSL computes `PRF(K, [K(i-1) ||] [i]_32 || FixedInput)`.
///
/// Raw FFI because the `openssl` crate has no `KBKDF` wrapper.
#[expect(
    unsafe_code,
    reason = "raw EVP_KDF FFI; the openssl crate has no KBKDF wrapper"
)]
fn kbkdf(
    prf: Sp800108Prf,
    feedback_iv: Option<&[u8]>,
    key: &[u8],
    fixed_input: &FixedInput,
) -> CryptoResult<Zeroizing<Vec<u8>>> {
    /// `OSSL_PARAM_UTF8_STRING` (`openssl/core.h`); `openssl-sys` has no utf8 constructor.
    const OSSL_PARAM_UTF8_STRING: u32 = 4;

    let derivation_error =
        || CryptoError::Derivation(format!("SP 800-108 KBKDF: {}", ErrorStack::get()));
    let (mac, algorithm_key, algorithm): (&std::ffi::CStr, &std::ffi::CStr, CString) = match prf {
        Sp800108Prf::Hmac(md) => (
            c"HMAC",
            c"digest",
            CString::new(md.type_().short_name()?)
                .map_err(|e| CryptoError::Derivation(e.to_string()))?,
        ),
        Sp800108Prf::CmacAes => (
            c"CMAC",
            c"cipher",
            CString::from(match key.len() {
                16 => c"AES-128-CBC",
                24 => c"AES-192-CBC",
                _ => c"AES-256-CBC",
            }),
        ),
    };
    let mode = if feedback_iv.is_some() {
        c"FEEDBACK"
    } else {
        c"COUNTER"
    };
    let utf8 = |name: &std::ffi::CStr, value: &std::ffi::CStr| {
        // SAFETY: both pointers are NUL-terminated strings that outlive the derive call; OpenSSL
        // only reads them (the parameter size excludes the NUL, as for a UTF-8 parameter).
        let mut param = unsafe {
            openssl_sys::OSSL_PARAM_construct_octet_string(
                name.as_ptr(),
                value.as_ptr().cast_mut().cast::<c_void>(),
                value.to_bytes().len(),
            )
        };
        param.data_type = OSSL_PARAM_UTF8_STRING;
        param
    };
    let octets = |name: &std::ffi::CStr, value: &[u8]| {
        // SAFETY: `value` outlives the derive call and OpenSSL only reads it.
        unsafe {
            openssl_sys::OSSL_PARAM_construct_octet_string(
                name.as_ptr(),
                value.as_ptr().cast_mut().cast::<c_void>(),
                value.len(),
            )
        }
    };
    let mut use_l: c_uint = 0;
    let mut use_separator: c_uint = 0;
    let mut params = vec![
        utf8(c"mode", mode),
        utf8(c"mac", mac),
        utf8(algorithm_key, &algorithm),
        octets(c"key", key),
        octets(c"salt", &fixed_input.bytes),
        // SAFETY: the `c_uint` values outlive the derive call; OpenSSL only reads them.
        unsafe { openssl_sys::OSSL_PARAM_construct_uint(c"use-l".as_ptr(), &raw mut use_l) },
        // SAFETY: as above.
        unsafe {
            openssl_sys::OSSL_PARAM_construct_uint(
                c"use-separator".as_ptr(),
                &raw mut use_separator,
            )
        },
    ];
    if let Some(iv) = feedback_iv {
        params.push(octets(c"seed", iv));
    }
    // SAFETY: no pointer is dereferenced by this call.
    params.push(unsafe { openssl_sys::OSSL_PARAM_construct_end() });

    // SAFETY: the algorithm name is a NUL-terminated static; null ctx/properties select defaults.
    let kdf = unsafe {
        openssl_sys::EVP_KDF_fetch(std::ptr::null_mut(), c"KBKDF".as_ptr(), std::ptr::null())
    };
    if kdf.is_null() {
        return Err(derivation_error());
    }
    // SAFETY: `kdf` is a live EVP_KDF; the context holds its own reference, so it can be freed.
    let ctx = unsafe {
        let ctx = openssl_sys::EVP_KDF_CTX_new(kdf);
        openssl_sys::EVP_KDF_free(kdf);
        ctx
    };
    if ctx.is_null() {
        return Err(derivation_error());
    }
    let mut output = Zeroizing::new(vec![0_u8; fixed_input.length]);
    // SAFETY: every buffer a parameter points to outlives the call, the array ends with
    // `OSSL_PARAM_construct_end`, `ctx` is a live EVP_KDF_CTX freed exactly once (here), and
    // `output` is writable for its length.
    let rc = unsafe {
        let rc =
            openssl_sys::EVP_KDF_derive(ctx, output.as_mut_ptr(), output.len(), params.as_ptr());
        openssl_sys::EVP_KDF_CTX_free(ctx);
        rc
    };
    if rc <= 0 {
        return Err(derivation_error());
    }
    Ok(output)
}

/// SP 800-108r1 §4.3 over the provider PRFs; every intermediate value is scrubbed on drop.
#[cfg(feature = "non-fips")]
fn double_pipeline(
    prf: Sp800108Prf,
    key: &[u8],
    fixed_input: &FixedInput,
) -> CryptoResult<Zeroizing<Vec<u8>>> {
    let mut output = Zeroizing::new(Vec::with_capacity(fixed_input.length + 64));
    let mut a = Zeroizing::new(fixed_input.bytes.clone());
    let mut counter: u32 = 0;
    while output.len() < fixed_input.length {
        counter = counter
            .checked_add(1)
            .ok_or_else(|| CryptoError::InvalidSize("SP 800-108: counter overflow".to_owned()))?;
        a = mac(prf, key, &[&a])?;
        output.extend_from_slice(&mac(
            prf,
            key,
            &[&a, &counter.to_be_bytes(), &fixed_input.bytes],
        )?);
    }
    output.truncate(fixed_input.length);
    Ok(output)
}

/// One PRF value over the concatenation of `parts`.
#[cfg(feature = "non-fips")]
fn mac(prf: Sp800108Prf, key: &[u8], parts: &[&[u8]]) -> CryptoResult<Zeroizing<Vec<u8>>> {
    match prf {
        Sp800108Prf::Hmac(md) => {
            let pkey = PKey::hmac(key)?;
            let mut signer = Signer::new(md, &pkey)?;
            for part in parts {
                signer.update(part)?;
            }
            Ok(Zeroizing::new(signer.sign_to_vec()?))
        }
        Sp800108Prf::CmacAes => {
            let mut cmac = AesMac::new_cmac(key)?;
            for part in parts {
                cmac.update(part)?;
            }
            Ok(Zeroizing::new(cmac.finalize()?))
        }
    }
}

#[cfg(test)]
#[expect(
    clippy::panic_in_result_fn,
    reason = "Result-returning tests assert with assert!/assert_eq!"
)]
mod tests {
    use openssl::hash::MessageDigest;

    use super::{FixedInput, Sp800108Mode, Sp800108Prf, sp800_108_derive};
    use crate::error::result::CryptoResult;

    fn unhex(s: &str) -> Vec<u8> {
        hex::decode(s).expect("valid hex")
    }

    /// (tgId/tcId, PRF, key, fixed data, IV, expected key out) from ACVP-Server `975de31`,
    /// `gen-val/json-files/KDF-1.0/internalProjection.json`, counterLength 32, counterLocation
    /// `before fixed data`.
    type AcvpVector = (
        &'static str,
        Sp800108Prf,
        &'static str,
        &'static str,
        &'static str,
        &'static str,
    );

    fn sha256() -> Sp800108Prf {
        Sp800108Prf::Hmac(MessageDigest::sha256())
    }

    fn counter_vectors() -> [AcvpVector; 4] {
        [
            (
                "tg262/tc523",
                Sp800108Prf::CmacAes,
                "6902A89C2E6E14396D7090B4574EAB2E58D1A46614C57867FB3E7E1C1ABCD495",
                "BF5E100F07E04E64055DB2B9F5A68026",
                "",
                "A2",
            ),
            (
                "tg267/tc533",
                Sp800108Prf::CmacAes,
                "82B6688AFF409439556D53B51DD386463ECC61BBC83C50B0B1C91D8AA520854A",
                "4726CADDF66BCA18F6F243CBBE704FE4",
                "",
                "09612916B39C1D566C90F8F1B39B465FFF9E58FAF7E13AD462345745CCF57956",
            ),
            (
                "tg641/tc1281",
                sha256(),
                "948D1B1852A1BE2901D3DDFD04E4C490E560BCDA73446C66C844AD0E0E0E1F50",
                "DEEB31F2B2D4A064960C777C5F4AAFDE",
                "",
                "6A",
            ),
            (
                "tg645/tc1289",
                sha256(),
                "8251DBBCA12618AE7CC811B6170358E78189F5EAB5574DBAE92143602284641A",
                "F09CA00772E03CF23C0D714EF7B2D5FB",
                "",
                "8D46BB2A9FAF2056C40AE6D63F28DFAD742C97F6A337C91C15C0FDA62017CA54CA4794436F616B2A0531A3F6389B975DE6529D13218DE597FBCD405C8099F165",
            ),
        ]
    }

    fn feedback_vectors() -> [AcvpVector; 4] {
        [
            (
                "tg1952/tc3903 (zero-length IV)",
                Sp800108Prf::CmacAes,
                "9F998364626229BBCB510E8284BBFF7D9FD9F7C398A097BE36AADDC2D50E6E37",
                "38B9DB9B6048EA5AEA6390537B8562E9",
                "",
                "D5",
            ),
            (
                "tg1953/tc3905",
                Sp800108Prf::CmacAes,
                "AA8CE9325CC3E8B7A2F74AF2B6732570B0F9276DA41EF1183570CDC1A462C175",
                "2F021309D8ECC0CA2B26614E61514248",
                "2B91249ACF8E2D7780540925C1EB2E6B",
                "A7",
            ),
            (
                "tg2764/tc5527 (zero-length IV)",
                sha256(),
                "BF6709EC48BFF6638211BB22FE097CA2C6941F68279FE7E741174F0515107DCA",
                "EA20D73A5DE9DD00D33BBD58E742C544",
                "",
                "8C",
            ),
            (
                "tg2765/tc5529",
                sha256(),
                "70783697A6FC74B1D046B04423064955A99D495716AE5D9D2827318F53228A21",
                "77F2FB3A0324908C4382EC5691563EE5",
                "679180351BA25143710FA7777DA5698D10043ADE4B7641FE75BC1227B1F3C5BF",
                "9B",
            ),
        ]
    }

    fn check(vectors: &[AcvpVector], mode: impl Fn(&[u8]) -> Sp800108Mode<'_>) -> CryptoResult<()> {
        for (id, prf, key, fixed, iv, expected) in vectors {
            let expected = unhex(expected);
            let iv = unhex(iv);
            let derived = sp800_108_derive(
                *prf,
                mode(&iv),
                &unhex(key),
                &FixedInput::raw(&unhex(fixed), expected.len()),
            )?;
            assert_eq!(derived.as_slice(), expected.as_slice(), "{id}");
        }
        Ok(())
    }

    #[test]
    fn test_counter_mode_acvp() -> CryptoResult<()> {
        check(&counter_vectors(), |_| Sp800108Mode::Counter)
    }

    #[test]
    fn test_feedback_mode_acvp() -> CryptoResult<()> {
        check(&feedback_vectors(), |iv| Sp800108Mode::Feedback { iv })
    }

    #[cfg(feature = "non-fips")]
    #[test]
    fn test_double_pipeline_mode_acvp() -> CryptoResult<()> {
        check(
            &[
                (
                    "tg4663/tc9325",
                    Sp800108Prf::CmacAes,
                    "EC84B6D709EB0BC552657F2B62C2A5EA42BDC19D8851B1DCAC53BBA8EC483821",
                    "25D44AD09D26F6D2A1A90B414353C9F4",
                    "",
                    "C2",
                ),
                (
                    "tg5075/tc10149",
                    sha256(),
                    "8A80023FAFEE2B252B2D7E8C95E72AE8D98F4EA169EFE8746C7E4E1FB4CE680B",
                    "EA983B234ED1B87CB8C8F333D20E6568",
                    "",
                    "14",
                ),
                (
                    "tg5079/tc10157",
                    sha256(),
                    "0AFF691519680ADCE3D089012C2D89E911F5CEBAA06D618D6B7068F86D94EB31",
                    "C4873FE39A8E301AE47811A01DFB6262",
                    "",
                    "4C9FA72251E4AED62330B07BAC08A4E1736D702BEEA72B55A589C9A5AFA3445F3C5467CCCE9E9D5696511C08E9ACB34BDDEB79EF0F4155D59918F29D78801339",
                ),
            ],
            |_| Sp800108Mode::DoublePipeline,
        )
    }

    /// `FixedInput::new` appends `[L]_32`: `payments || 0x00 || [42]_32` with CMAC-AES-256 gives
    /// the HSM `NIST800-108-C` profile answer (`KAT_PAYMENTS_42_256` and `_128` of
    /// `crate/hsm/base_hsm/src/tests_shared.rs`, OpenSSL `KBKDF` with the default `use-l`).
    #[test]
    fn test_counter_mode_matches_hsm_profile() -> CryptoResult<()> {
        let key = unhex("00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff");
        let data = unhex("7061796d656e7473000000002a");
        for (length, expected) in [
            (
                32,
                "B8DAC2FA4E02DABC142190DE699F2913BAC39A1525E33258D28719F3CF8A7B13",
            ),
            (16, "9B8DA50E67B586EF7CA7B9039CA3D9B8"),
        ] {
            let derived = sp800_108_derive(
                Sp800108Prf::CmacAes,
                Sp800108Mode::Counter,
                &key,
                &FixedInput::new(&data, length)?,
            )?;
            assert_eq!(derived.as_slice(), unhex(expected).as_slice());
        }
        Ok(())
    }

    #[test]
    fn test_rejects_bad_inputs() -> CryptoResult<()> {
        let fixed = FixedInput::new(b"label", 32)?;
        sp800_108_derive(sha256(), Sp800108Mode::Counter, &[], &fixed).unwrap_err();
        sp800_108_derive(
            Sp800108Prf::CmacAes,
            Sp800108Mode::Counter,
            &[7; 20],
            &fixed,
        )
        .unwrap_err();
        sp800_108_derive(
            sha256(),
            Sp800108Mode::Feedback { iv: &[0; 16] },
            &[7; 32],
            &fixed,
        )
        .unwrap_err();
        FixedInput::new(b"label", 0).unwrap_err();
        FixedInput::new(b"label", usize::try_from(u32::MAX / 8 + 1)?).unwrap_err();
        FixedInput::new(b"label", usize::try_from(u32::MAX / 8)?)?;
        Ok(())
    }

    /// An empty feedback IV is not a zero IV, and the modes differ on the same inputs.
    #[test]
    fn test_modes_and_iv_are_distinct() -> CryptoResult<()> {
        let key = [7_u8; 32];
        let fixed = FixedInput::new(b"label\0context", 48)?;
        let counter = sp800_108_derive(sha256(), Sp800108Mode::Counter, &key, &fixed)?;
        let empty = sp800_108_derive(sha256(), Sp800108Mode::Feedback { iv: &[] }, &key, &fixed)?;
        let zero = sp800_108_derive(
            sha256(),
            Sp800108Mode::Feedback { iv: &[0; 32] },
            &key,
            &fixed,
        )?;
        assert_eq!(counter.len(), 48);
        assert_ne!(counter, empty);
        assert_ne!(empty, zero);
        Ok(())
    }
}
