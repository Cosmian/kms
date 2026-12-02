/// BCrypt/NCrypt binary blob marshaling utilities.
///
/// Windows CNG uses typed binary blobs to represent key material in public
/// `ExportKey` responses. We build these structures from KMS-returned data so
/// that callers (certificate enrollment, TLS stacks, etc.) can use the exported
/// public key in standard Windows APIs.
///
/// References:
/// - <https://learn.microsoft.com/en-us/windows/win32/api/bcrypt/ns-bcrypt-bcrypt_rsakey_blob>
/// - <https://learn.microsoft.com/en-us/windows/win32/api/bcrypt/ns-bcrypt-bcrypt_ecckey_blob>
use openssl::{
    bn::{BigNum, BigNumContext},
    ec::PointConversionForm,
    nid::Nid,
    pkey::PKey,
    rsa::Rsa,
};

use crate::error::{KspError, KspResult};

// ─── RSA ─────────────────────────────────────────────────────────────────────

/// CNG magic numbers for RSA key blobs.
///
/// These are the raw `DWORD` values from `bcrypt.h`.  When written with
/// `u32::to_le_bytes()` the four bytes read as their ASCII mnemonic:
/// - `0x3141_5352` → `[0x52, 0x53, 0x41, 0x31]` = "RSA1"
/// - `0x3241_5352` → `[0x52, 0x53, 0x41, 0x32]` = "RSA2"
/// - `0x3341_5352` → `[0x52, 0x53, 0x41, 0x33]` = "RSA3"
pub(crate) const BCRYPT_RSAPUBLIC_MAGIC: u32 = 0x3141_5352; // "RSA1"
#[cfg(test)] // only referenced by the byte-level magic assertions in the tests
pub(crate) const BCRYPT_RSAPRIVATE_MAGIC: u32 = 0x3241_5352; // "RSA2"
pub(crate) const BCRYPT_RSAFULLPRIVATE_MAGIC: u32 = 0x3341_5352; // "RSA3"

/// Serialises an RSA public key (modulus + public exponent) into a
/// `BCRYPT_RSAKEY_BLOB` as expected by Windows CNG `BCryptImportKeyPair`.
///
/// Layout (little-endian):
/// ```text
/// DWORD  Magic          // BCRYPT_RSAPUBLIC_MAGIC
/// DWORD  BitLength
/// DWORD  cbPublicExp    // byte length of exponent
/// DWORD  cbModulus      // byte length of modulus
/// DWORD  cbPrime1       // 0 for public blobs
/// DWORD  cbPrime2       // 0 for public blobs
/// BYTE[] PublicExponent
/// BYTE[] Modulus
/// ```
pub(crate) fn rsa_public_blob(public_exponent: &[u8], modulus: &[u8]) -> Vec<u8> {
    let bit_length = u32::try_from(modulus.len() * 8).unwrap_or(0);
    let cb_pub_exp = u32::try_from(public_exponent.len()).unwrap_or(0);
    let cb_modulus = u32::try_from(modulus.len()).unwrap_or(0);

    let mut blob = Vec::with_capacity(24 + public_exponent.len() + modulus.len());
    blob.extend_from_slice(&BCRYPT_RSAPUBLIC_MAGIC.to_le_bytes());
    blob.extend_from_slice(&bit_length.to_le_bytes());
    blob.extend_from_slice(&cb_pub_exp.to_le_bytes());
    blob.extend_from_slice(&cb_modulus.to_le_bytes());
    blob.extend_from_slice(&0_u32.to_le_bytes()); // cbPrime1 = 0
    blob.extend_from_slice(&0_u32.to_le_bytes()); // cbPrime2 = 0
    blob.extend_from_slice(public_exponent);
    blob.extend_from_slice(modulus);
    blob
}

/// Parse PKCS#1 RSA public-key DER bytes and return a `BCRYPT_RSAKEY_BLOB`.
///
/// PKCS#1 `RSAPublicKey` ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER }
pub(crate) fn rsa_public_blob_from_pkcs1_der(der: &[u8]) -> KspResult<Vec<u8>> {
    let rsa = Rsa::public_key_from_der_pkcs1(der).map_err(|e| invalid_rsa_public_key(&e))?;
    Ok(rsa_public_blob(&rsa.e().to_vec(), &rsa.n().to_vec()))
}

/// Parse a `SubjectPublicKeyInfo` (SPKI) DER and return a `BCRYPT_RSAKEY_BLOB`.
///
/// SPKI wraps a PKCS#1 `RSAPublicKey` in an `AlgorithmIdentifier` + BIT STRING.
pub(crate) fn rsa_public_blob_from_spki_der(spki_der: &[u8]) -> KspResult<Vec<u8>> {
    let rsa = PKey::public_key_from_der(spki_der)
        .and_then(|key| key.rsa())
        .map_err(|e| invalid_rsa_public_key(&e))?;
    Ok(rsa_public_blob(&rsa.e().to_vec(), &rsa.n().to_vec()))
}

fn invalid_rsa_public_key(e: &openssl::error::ErrorStack) -> KspError {
    KspError::InvalidParameter(format!("invalid RSA public key DER: {e}"))
}

// ─── EC ──────────────────────────────────────────────────────────────────────

/// CNG magic numbers for EC key blobs.
///
/// ECDSA public blob mnemonics (bytes in little-endian order):
/// - `0x3153_4345` → `[0x45, 0x43, 0x53, 0x31]` = "ECS1"
/// - `0x3353_4345` → `[0x45, 0x43, 0x53, 0x33]` = "ECS3"
/// - `0x3553_4345` → `[0x45, 0x43, 0x53, 0x35]` = "ECS5"
///
/// ECDH public blob mnemonics:
/// - `0x314B_4345` → `[0x45, 0x43, 0x4B, 0x31]` = "ECK1"
/// - `0x334B_4345` → `[0x45, 0x43, 0x4B, 0x33]` = "ECK3"
/// - `0x354B_4345` → `[0x45, 0x43, 0x4B, 0x35]` = "ECK5"
pub(crate) const BCRYPT_ECDSA_PUBLIC_P256_MAGIC: u32 = 0x3153_4345; // "ECS1"
pub(crate) const BCRYPT_ECDSA_PUBLIC_P384_MAGIC: u32 = 0x3353_4345; // "ECS3"
pub(crate) const BCRYPT_ECDSA_PUBLIC_P521_MAGIC: u32 = 0x3553_4345; // "ECS5"
pub(crate) const BCRYPT_ECDH_PUBLIC_P256_MAGIC: u32 = 0x314B_4345; // "ECK1"
pub(crate) const BCRYPT_ECDH_PUBLIC_P384_MAGIC: u32 = 0x334B_4345; // "ECK3"
pub(crate) const BCRYPT_ECDH_PUBLIC_P521_MAGIC: u32 = 0x354B_4345; // "ECK5"

/// Curve identifier used when choosing the EC blob magic.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum EcCurve {
    P256,
    P384,
    P521,
}

impl EcCurve {
    /// Return byte length of the coordinate for this curve.
    #[must_use]
    pub(crate) const fn coord_size(self) -> usize {
        match self {
            Self::P256 => 32,
            Self::P384 => 48,
            Self::P521 => 66,
        }
    }

    /// Return the ECDSA public blob magic for this curve.
    #[must_use]
    pub(crate) const fn ecdsa_public_magic(self) -> u32 {
        match self {
            Self::P256 => BCRYPT_ECDSA_PUBLIC_P256_MAGIC,
            Self::P384 => BCRYPT_ECDSA_PUBLIC_P384_MAGIC,
            Self::P521 => BCRYPT_ECDSA_PUBLIC_P521_MAGIC,
        }
    }

    /// Return the ECDH public blob magic for this curve.
    #[must_use]
    pub(crate) const fn ecdh_public_magic(self) -> u32 {
        match self {
            Self::P256 => BCRYPT_ECDH_PUBLIC_P256_MAGIC,
            Self::P384 => BCRYPT_ECDH_PUBLIC_P384_MAGIC,
            Self::P521 => BCRYPT_ECDH_PUBLIC_P521_MAGIC,
        }
    }
}

/// Build a `BCRYPT_ECCKEY_BLOB` for a public EC key.
///
/// Layout:
/// ```text
/// DWORD Magic
/// DWORD cbKey      // byte length of each coordinate (X and Y)
/// BYTE[cbKey] X
/// BYTE[cbKey] Y
/// ```
///
/// `x` and `y` must already be zero-padded to `curve.coord_size()`.
pub(crate) fn ec_public_blob(curve: EcCurve, x: &[u8], y: &[u8], ecdsa: bool) -> Vec<u8> {
    let magic = if ecdsa {
        curve.ecdsa_public_magic()
    } else {
        curve.ecdh_public_magic()
    };
    let cb_key = u32::try_from(curve.coord_size()).unwrap_or(0);

    let mut blob = Vec::with_capacity(8 + x.len() + y.len());
    blob.extend_from_slice(&magic.to_le_bytes());
    blob.extend_from_slice(&cb_key.to_le_bytes());
    blob.extend_from_slice(x);
    blob.extend_from_slice(y);
    blob
}

/// Build an EC public `BCRYPT_ECCKEY_BLOB` from a raw uncompressed EC point
/// (`04 || X || Y`).
pub(crate) fn ec_public_blob_from_uncompressed(
    curve: EcCurve,
    point: &[u8],
    ecdsa: bool,
) -> KspResult<Vec<u8>> {
    let coord = curve.coord_size();
    // Uncompressed point: 0x04 prefix + X (coord bytes) + Y (coord bytes)
    if point.len() != 1 + 2 * coord || point.first() != Some(&0x04) {
        return Err(KspError::InvalidParameter(
            "EC point must be uncompressed (0x04 prefix)".to_owned(),
        ));
    }
    let x = point.get(1..1 + coord).ok_or_else(|| {
        KspError::InvalidParameter("EC point too short for X coordinate".to_owned())
    })?;
    let y = point.get(1 + coord..).ok_or_else(|| {
        KspError::InvalidParameter("EC point too short for Y coordinate".to_owned())
    })?;
    Ok(ec_public_blob(curve, x, y, ecdsa))
}

/// Parse an EC `SubjectPublicKeyInfo` (SPKI) DER and produce a
/// `BCRYPT_ECCKEY_BLOB`.  Detects the curve from the key's named curve.
pub(crate) fn ec_public_blob_from_spki_der(spki_der: &[u8], ecdsa: bool) -> KspResult<Vec<u8>> {
    let invalid = |e: openssl::error::ErrorStack| {
        KspError::InvalidParameter(format!("invalid EC public key DER: {e}"))
    };
    let ec_key = PKey::public_key_from_der(spki_der)
        .and_then(|key| key.ec_key())
        .map_err(invalid)?;
    let group = ec_key.group();
    let curve = match group.curve_name() {
        Some(Nid::X9_62_PRIME256V1) => EcCurve::P256,
        Some(Nid::SECP384R1) => EcCurve::P384,
        Some(Nid::SECP521R1) => EcCurve::P521,
        other => {
            let name = other
                .and_then(|nid| nid.short_name().ok())
                .unwrap_or("explicit parameters");
            return Err(KspError::AlgorithmNotSupported(format!(
                "Unsupported EC curve: {name}"
            )));
        }
    };
    let point = BigNumContext::new()
        .and_then(|mut ctx| {
            ec_key
                .public_key()
                .to_bytes(group, PointConversionForm::UNCOMPRESSED, &mut ctx)
        })
        .map_err(invalid)?;
    ec_public_blob_from_uncompressed(curve, &point, ecdsa)
}

// ─── RSA private key import: BCRYPT_RSAFULLPRIVATE_BLOB → PKCS#8 DER ────────

/// Parse a `BCRYPT_RSAFULLPRIVATE_BLOB` and encode it as PKCS#8 DER.
///
/// The CNG blob layout:
/// ```text
/// Header (24 bytes): Magic, BitLength, cbPublicExp, cbModulus, cbPrime1, cbPrime2
/// Data: e, n, p, q, dp, dq, qInv, d
/// ```
///
/// Returns PKCS#8 `PrivateKeyInfo` DER encoding.
pub(crate) fn pkcs8_from_rsa_full_private_blob(blob: &[u8]) -> KspResult<Vec<u8>> {
    if blob.len() < RSA_BLOB_HEADER_LEN {
        return Err(KspError::InvalidParameter(
            "RSA full private blob too short for header".to_owned(),
        ));
    }

    let magic = blob_u32(blob, 0)?;
    if magic != BCRYPT_RSAFULLPRIVATE_MAGIC {
        return Err(KspError::InvalidParameter(format!(
            "Expected RSA3 magic (0x{BCRYPT_RSAFULLPRIVATE_MAGIC:08X}), got 0x{magic:08X}"
        )));
    }

    let cb_pub_exp = usize_from_u32(blob_u32(blob, 8)?)?;
    let cb_modulus = usize_from_u32(blob_u32(blob, 12)?)?;
    let cb_prime1 = usize_from_u32(blob_u32(blob, 16)?)?;
    let cb_prime2 = usize_from_u32(blob_u32(blob, 20)?)?;

    let expected_len = RSA_BLOB_HEADER_LEN
        + cb_pub_exp
        + cb_modulus
        + cb_prime1
        + cb_prime2
        + cb_prime1
        + cb_prime2
        + cb_prime1
        + cb_modulus;
    if blob.len() < expected_len {
        return Err(KspError::InvalidParameter(format!(
            "RSA full private blob too short: need {expected_len}, got {}",
            blob.len()
        )));
    }

    let mut offset = RSA_BLOB_HEADER_LEN;
    let mut next_field = |len: usize| -> KspResult<&[u8]> {
        let field = blob_field(blob, offset, len)?;
        offset += len;
        Ok(field)
    };
    let public_exponent = next_field(cb_pub_exp)?;
    let modulus = next_field(cb_modulus)?;
    let prime1 = next_field(cb_prime1)?;
    let prime2 = next_field(cb_prime2)?;
    let exponent1 = next_field(cb_prime1)?;
    let exponent2 = next_field(cb_prime2)?;
    let coefficient = next_field(cb_prime1)?;
    let private_exponent = next_field(cb_modulus)?;

    let invalid = |e: openssl::error::ErrorStack| {
        KspError::InvalidParameter(format!("invalid RSA private key blob: {e}"))
    };
    let component = |field: &[u8]| BigNum::from_slice(field).map_err(invalid);
    let key = Rsa::from_private_components(
        component(modulus)?,
        component(public_exponent)?,
        component(private_exponent)?,
        component(prime1)?,
        component(prime2)?,
        component(exponent1)?,
        component(exponent2)?,
        component(coefficient)?,
    )
    .map_err(invalid)?;
    PKey::from_rsa(key)
        .and_then(|key| key.private_key_to_pkcs8())
        .map_err(invalid)
}

/// Byte length of the `BCRYPT_RSAKEY_BLOB` header.
const RSA_BLOB_HEADER_LEN: usize = 24;

/// Return `len` bytes of `blob` starting at `offset`, or an error if truncated.
fn blob_field(blob: &[u8], offset: usize, len: usize) -> KspResult<&[u8]> {
    offset
        .checked_add(len)
        .and_then(|end| blob.get(offset..end))
        .ok_or_else(|| KspError::InvalidParameter("RSA full private blob truncated".to_owned()))
}

/// Read a little-endian `u32` at `offset`.
fn blob_u32(blob: &[u8], offset: usize) -> KspResult<u32> {
    let bytes = <[u8; 4]>::try_from(blob_field(blob, offset, 4)?)
        .map_err(|e| KspError::InvalidParameter(format!("RSA blob header: {e}")))?;
    Ok(u32::from_le_bytes(bytes))
}

fn usize_from_u32(value: u32) -> KspResult<usize> {
    usize::try_from(value)
        .map_err(|e| KspError::InvalidParameter(format!("RSA blob field length: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Verify that RSA magic constants encode as their ASCII mnemonics.
    /// These byte-level assertions catch any future copy-paste error in the
    /// constant definitions — checking against the constant itself would miss
    /// a wrong value.
    #[test]
    fn rsa_magic_bytes() {
        // "RSA1" = [0x52, 0x53, 0x41, 0x31]
        assert_eq!(
            BCRYPT_RSAPUBLIC_MAGIC.to_le_bytes(),
            [0x52, 0x53, 0x41, 0x31]
        );
        // "RSA2" = [0x52, 0x53, 0x41, 0x32]
        assert_eq!(
            BCRYPT_RSAPRIVATE_MAGIC.to_le_bytes(),
            [0x52, 0x53, 0x41, 0x32]
        );
        // "RSA3" = [0x52, 0x53, 0x41, 0x33]
        assert_eq!(
            BCRYPT_RSAFULLPRIVATE_MAGIC.to_le_bytes(),
            [0x52, 0x53, 0x41, 0x33]
        );
    }

    /// Verify that EC magic constants encode as their ASCII mnemonics.
    #[test]
    fn ec_magic_bytes() {
        // ECDSA: "ECS1/3/5"
        assert_eq!(
            BCRYPT_ECDSA_PUBLIC_P256_MAGIC.to_le_bytes(),
            [0x45, 0x43, 0x53, 0x31]
        );
        assert_eq!(
            BCRYPT_ECDSA_PUBLIC_P384_MAGIC.to_le_bytes(),
            [0x45, 0x43, 0x53, 0x33]
        );
        assert_eq!(
            BCRYPT_ECDSA_PUBLIC_P521_MAGIC.to_le_bytes(),
            [0x45, 0x43, 0x53, 0x35]
        );
        // ECDH: "ECK1/3/5"
        assert_eq!(
            BCRYPT_ECDH_PUBLIC_P256_MAGIC.to_le_bytes(),
            [0x45, 0x43, 0x4B, 0x31]
        );
        assert_eq!(
            BCRYPT_ECDH_PUBLIC_P384_MAGIC.to_le_bytes(),
            [0x45, 0x43, 0x4B, 0x33]
        );
        assert_eq!(
            BCRYPT_ECDH_PUBLIC_P521_MAGIC.to_le_bytes(),
            [0x45, 0x43, 0x4B, 0x35]
        );
    }

    #[test]
    fn rsa_public_blob_round_trip() {
        // Minimal sanity: check blob header fields are correct.
        let exponent = vec![0x01, 0x00, 0x01_u8]; // 65537
        let modulus = vec![0xAB_u8; 256]; // 2048-bit key
        let blob = rsa_public_blob(&exponent, &modulus);

        // Magic must be "RSA1" as raw bytes
        assert_eq!(&blob[0..4], &[0x52_u8, 0x53, 0x41, 0x31]);
        let bit_len = u32::from_le_bytes([blob[4], blob[5], blob[6], blob[7]]);
        assert_eq!(bit_len, 2048);
        let cb_exp = u32::from_le_bytes([blob[8], blob[9], blob[10], blob[11]]);
        assert_eq!(cb_exp, 3);
        let cb_mod = u32::from_le_bytes([blob[12], blob[13], blob[14], blob[15]]);
        assert_eq!(cb_mod, 256);
    }

    #[test]
    fn ec_public_blob_p256() {
        let x = vec![0x01_u8; 32];
        let y = vec![0x02_u8; 32];
        let blob = ec_public_blob(EcCurve::P256, &x, &y, true);

        // Magic must be "ECS1" as raw bytes
        assert_eq!(&blob[0..4], &[0x45_u8, 0x43, 0x53, 0x31]);
        let cb_key = u32::from_le_bytes([blob[4], blob[5], blob[6], blob[7]]);
        assert_eq!(cb_key, 32);
        assert_eq!(&blob[8..40], x.as_slice());
        assert_eq!(&blob[40..72], y.as_slice());
    }
}

#[cfg(test)]
mod characterization_tests {
    //! Characterization tests pinning the BASE behavior of `blob.rs`.

    use super::*;

    fn to_hex(bytes: &[u8]) -> String {
        use std::fmt::Write as _;
        bytes.iter().fold(String::new(), |mut hex, b| {
            write!(hex, "{b:02x}").unwrap();
            hex
        })
    }

    fn head_hex(bytes: &[u8], n: usize) -> String {
        to_hex(&bytes[..n])
    }

    fn tail_hex(bytes: &[u8], n: usize) -> String {
        to_hex(&bytes[bytes.len() - n..])
    }

    /// DER TLV with short or long-form length.
    fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        let len = body.len();
        if len < 0x80 {
            out.push(u8::try_from(len).unwrap());
        } else {
            out.push(0x82);
            out.extend_from_slice(&u16::try_from(len).unwrap().to_be_bytes());
        }
        out.extend_from_slice(body);
        out
    }

    fn pkcs1_der(modulus: &[u8], exponent: &[u8]) -> Vec<u8> {
        let mut body = tlv(0x02, modulus);
        body.extend_from_slice(&tlv(0x02, exponent));
        tlv(0x30, &body)
    }

    const RSA_OID: [u8; 9] = [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01];

    fn rsa_spki(pkcs1: &[u8]) -> Vec<u8> {
        let mut algo_body = tlv(0x06, &RSA_OID);
        algo_body.extend_from_slice(&[0x05, 0x00]);
        let mut bit = vec![0x00];
        bit.extend_from_slice(pkcs1);
        let mut body = tlv(0x30, &algo_body);
        body.extend_from_slice(&tlv(0x03, &bit));
        tlv(0x30, &body)
    }

    const EC_PUB_OID: [u8; 7] = [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01];
    const P256_OID: [u8; 8] = [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];
    const P384_OID: [u8; 5] = [0x2B, 0x81, 0x04, 0x00, 0x22];
    const P521_OID: [u8; 5] = [0x2B, 0x81, 0x04, 0x00, 0x23];

    fn ec_spki(curve_oid: &[u8], point: &[u8]) -> Vec<u8> {
        let mut algo_body = tlv(0x06, &EC_PUB_OID);
        algo_body.extend_from_slice(&tlv(0x06, curve_oid));
        let mut bit = vec![0x00];
        bit.extend_from_slice(point);
        let mut body = tlv(0x30, &algo_body);
        body.extend_from_slice(&tlv(0x03, &bit));
        tlv(0x30, &body)
    }

    fn point(coord: usize) -> Vec<u8> {
        let mut p = vec![0x04];
        p.extend((0..coord).map(|i| u8::try_from(i + 1).unwrap()));
        p.extend((0..coord).map(|i| u8::try_from(0xF0 - i).unwrap()));
        p
    }

    const RSA_PUB_PKCS1_BLOB: &str =
        "525341312000000003000000040000000000000000000000010001c0010203";

    #[test]
    fn characterization_rsa_public_blob_small() {
        let blob = rsa_public_blob(&[0x01, 0x00, 0x01], &[0xC0, 0x01, 0x02, 0x03]);
        assert_eq!(to_hex(&blob), RSA_PUB_PKCS1_BLOB);
    }

    #[test]
    fn characterization_rsa_public_blob_empty() {
        assert_eq!(
            to_hex(&rsa_public_blob(&[], &[])),
            "525341310000000000000000000000000000000000000000"
        );
    }

    #[test]
    fn characterization_rsa_public_blob_2048() {
        let modulus: Vec<u8> = (0..256_u16).map(|i| u8::try_from(i).unwrap()).collect();
        let blob = rsa_public_blob(&[0x01, 0x00, 0x01], &modulus);
        assert_eq!(blob.len(), 24 + 3 + 256);
        assert_eq!(
            head_hex(&blob, 24),
            "525341310008000003000000000100000000000000000000"
        );
        assert_eq!(tail_hex(&blob, 4), "fcfdfeff");
    }

    #[test]
    fn characterization_rsa_public_blob_from_pkcs1_der_strips_sign_byte() {
        let der = pkcs1_der(&[0x00, 0xC0, 0x01, 0x02, 0x03], &[0x01, 0x00, 0x01]);
        assert_eq!(to_hex(&der), "300c020500c00102030203010001");
        let blob = rsa_public_blob_from_pkcs1_der(&der).unwrap();
        assert_eq!(to_hex(&blob), RSA_PUB_PKCS1_BLOB);
    }

    #[test]
    fn characterization_rsa_public_blob_from_pkcs1_der_keeps_non_sign_zero_free() {
        let der = pkcs1_der(&[0x7F, 0x01], &[0x03]);
        let blob = rsa_public_blob_from_pkcs1_der(&der).unwrap();
        assert_eq!(
            to_hex(&blob),
            "525341311000000001000000020000000000000000000000037f01"
        );
    }

    #[test]
    fn characterization_rsa_public_blob_from_pkcs1_der_errors() {
        // OpenSSL reports malformed DER without naming the cause.
        for der in [
            &[][..],
            &[0x30],
            &[0x31, 0x00],
            &[0x30, 0x05, 0x01],
            &[0x30, 0x81],
        ] {
            let message = rsa_public_blob_from_pkcs1_der(der).unwrap_err().to_string();
            assert!(
                message.starts_with("invalid parameter: invalid RSA public key DER: "),
                "{message}"
            );
        }
        for body in [
            &[0x03, 0x01, 0x05, 0x02, 0x01, 0x03][..],
            &[0x02, 0x01, 0x05, 0x03, 0x01, 0x03],
            &[0x02, 0x01, 0x05],
        ] {
            rsa_public_blob_from_pkcs1_der(&tlv(0x30, body)).unwrap_err();
        }
    }

    #[test]
    fn characterization_rsa_public_blob_from_spki_der() {
        let der = pkcs1_der(&[0x00, 0xC0, 0x01, 0x02, 0x03], &[0x01, 0x00, 0x01]);
        let spki = rsa_spki(&der);
        assert_eq!(
            to_hex(&spki),
            "3020300d06092a864886f70d0101010500030f00300c020500c00102030203010001"
        );
        let blob = rsa_public_blob_from_spki_der(&spki).unwrap();
        assert_eq!(to_hex(&blob), RSA_PUB_PKCS1_BLOB);
    }

    #[test]
    fn characterization_rsa_public_blob_from_spki_der_errors() {
        let mut no_bit_string = tlv(0x30, &[0x05, 0x00]);
        no_bit_string.extend_from_slice(&tlv(0x04, &[0x00, 0x01]));
        let mut empty_bit_string = tlv(0x30, &[0x05, 0x00]);
        empty_bit_string.extend_from_slice(&[0x03, 0x00]);
        let mut inner_not_a_sequence = tlv(0x30, &[0x05, 0x00]);
        inner_not_a_sequence.extend_from_slice(&tlv(0x03, &[0x00, 0x31, 0x00]));
        for der in [
            vec![],
            vec![0x31, 0x00],
            vec![0x30],
            tlv(0x30, &tlv(0x30, &[0x05, 0x00])),
            tlv(0x30, &no_bit_string),
            tlv(0x30, &empty_bit_string),
            tlv(0x30, &inner_not_a_sequence),
        ] {
            // OpenSSL reports malformed DER without naming the cause.
            let message = rsa_public_blob_from_spki_der(&der).unwrap_err().to_string();
            assert!(
                message.starts_with("invalid parameter: invalid RSA public key DER: "),
                "{message}"
            );
        }
    }

    #[test]
    fn characterization_ec_curve_tables() {
        assert_eq!(EcCurve::P256.coord_size(), 32);
        assert_eq!(EcCurve::P384.coord_size(), 48);
        assert_eq!(EcCurve::P521.coord_size(), 66);
        assert_eq!(EcCurve::P256.ecdsa_public_magic(), 0x3153_4345);
        assert_eq!(EcCurve::P384.ecdsa_public_magic(), 0x3353_4345);
        assert_eq!(EcCurve::P521.ecdsa_public_magic(), 0x3553_4345);
        assert_eq!(EcCurve::P256.ecdh_public_magic(), 0x314B_4345);
        assert_eq!(EcCurve::P384.ecdh_public_magic(), 0x334B_4345);
        assert_eq!(EcCurve::P521.ecdh_public_magic(), 0x354B_4345);
    }

    #[test]
    fn characterization_ec_public_blob_all_curves() {
        for (curve, coord, ecdsa, head, tail) in [
            (EcCurve::P256, 32, true, "4543533120000000", "d4d3d2d1"),
            (EcCurve::P256, 32, false, "45434b3120000000", "d4d3d2d1"),
            (EcCurve::P384, 48, true, "4543533330000000", "c4c3c2c1"),
            (EcCurve::P384, 48, false, "45434b3330000000", "c4c3c2c1"),
            (EcCurve::P521, 66, true, "4543533542000000", "b2b1b0af"),
            (EcCurve::P521, 66, false, "45434b3542000000", "b2b1b0af"),
        ] {
            let p = point(coord);
            let x = &p[1..=coord];
            let y = &p[1 + coord..];
            {
                let blob = ec_public_blob(curve, x, y, ecdsa);
                assert_eq!(blob.len(), 8 + 2 * coord);
                assert_eq!(head_hex(&blob, 8), head);
                assert_eq!(tail_hex(&blob, 4), tail);
            }
        }
    }

    #[test]
    fn characterization_ec_public_blob_from_uncompressed_ok_and_errors() {
        let p = point(32);
        let blob = ec_public_blob_from_uncompressed(EcCurve::P256, &p, true).unwrap();
        assert_eq!(
            blob,
            ec_public_blob(EcCurve::P256, &p[1..33], &p[33..], true)
        );
        let blob = ec_public_blob_from_uncompressed(EcCurve::P256, &p, false).unwrap();
        assert_eq!(head_hex(&blob, 8), "45434b3120000000");

        let msg = "invalid parameter: EC point must be uncompressed (0x04 prefix)";
        let mut bad = p.clone();
        *bad.first_mut().unwrap() = 0x02;
        assert_eq!(
            ec_public_blob_from_uncompressed(EcCurve::P256, &bad, true)
                .unwrap_err()
                .to_string(),
            msg
        );
        assert_eq!(
            ec_public_blob_from_uncompressed(EcCurve::P256, &p[..64], true)
                .unwrap_err()
                .to_string(),
            msg
        );
        assert_eq!(
            ec_public_blob_from_uncompressed(EcCurve::P384, &p, true)
                .unwrap_err()
                .to_string(),
            msg
        );
        assert_eq!(
            ec_public_blob_from_uncompressed(EcCurve::P256, &[], true)
                .unwrap_err()
                .to_string(),
            msg
        );
    }

    #[test]
    fn characterization_ec_public_blob_from_spki_der_curves() {
        // Synthetic points are not on the curve: OpenSSL validates the key, the real-key
        // tests cover the accepted curves.
        for (oid, coord) in [
            (&P256_OID[..], 32),
            (&P384_OID[..], 48),
            (&P521_OID[..], 66),
        ] {
            let spki = ec_spki(oid, &point(coord));
            ec_public_blob_from_spki_der(&spki, true).unwrap_err();
        }
        let spki = ec_spki(&P256_OID, &point(32));
        assert_eq!(
            to_hex(&spki),
            "3059301306072a8648ce3d020106082a8648ce3d030107034200040102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20f0efeeedecebeae9e8e7e6e5e4e3e2e1e0dfdedddcdbdad9d8d7d6d5d4d3d2d1"
        );
    }

    #[test]
    fn characterization_ec_public_blob_from_spki_der_errors() {
        let mut algo = tlv(0x06, &EC_PUB_OID);
        algo.extend_from_slice(&tlv(0x06, &P256_OID));
        let mut no_bit_string = tlv(0x30, &algo);
        no_bit_string.extend_from_slice(&tlv(0x04, &[0, 1]));
        let mut empty_bit_string = tlv(0x30, &algo);
        empty_bit_string.extend_from_slice(&[0x03, 0x00]);
        let mut unknown_curve = tlv(0x06, &EC_PUB_OID);
        unknown_curve.extend_from_slice(&tlv(0x06, &[0x2A, 0x86]));
        for der in [
            vec![],
            vec![0x30],
            tlv(0x30, &tlv(0x31, &[])),
            tlv(0x30, &tlv(0x30, &tlv(0x04, &[1]))),
            tlv(0x30, &tlv(0x30, &tlv(0x06, &EC_PUB_OID))),
            tlv(0x30, &tlv(0x30, &unknown_curve)),
            tlv(0x30, &tlv(0x30, &algo)),
            tlv(0x30, &no_bit_string),
            tlv(0x30, &empty_bit_string),
        ] {
            // OpenSSL reports malformed DER without naming the cause.
            let message = ec_public_blob_from_spki_der(&der, true)
                .unwrap_err()
                .to_string();
            assert!(
                message.starts_with("invalid parameter: invalid EC public key DER: "),
                "{message}"
            );
        }
    }

    /// Build a `BCRYPT_RSAFULLPRIVATE_BLOB` with the given field lengths; each
    /// field is filled with a distinct byte pattern.
    fn full_private_blob(cb_e: usize, cb_n: usize, cb_p: usize, cb_q: usize) -> Vec<u8> {
        let mut blob = Vec::new();
        blob.extend_from_slice(&BCRYPT_RSAFULLPRIVATE_MAGIC.to_le_bytes());
        blob.extend_from_slice(&u32::try_from(cb_n * 8).unwrap().to_le_bytes());
        for cb in [cb_e, cb_n, cb_p, cb_q] {
            blob.extend_from_slice(&u32::try_from(cb).unwrap().to_le_bytes());
        }
        for (fill, len) in [
            (0x01_u8, cb_e),
            (0x11, cb_n),
            (0x21, cb_p),
            (0x31, cb_q),
            (0x41, cb_p),
            (0x51, cb_q),
            (0x61, cb_p),
            (0x71, cb_n),
        ] {
            blob.extend((0..len).map(|i| fill.wrapping_add(u8::try_from(i % 7).unwrap())));
        }
        blob
    }

    #[test]
    fn characterization_pkcs8_from_rsa_full_private_blob_small() {
        let blob = full_private_blob(3, 8, 2, 3);
        assert_eq!(
            to_hex(&blob),
            "52534133400000000300000008000000020000000300000001020311121314151617112122313233414251525361627172737475767771"
        );
        let der = pkcs8_from_rsa_full_private_blob(&blob).unwrap();
        assert_eq!(
            to_hex(&der),
            "3048020100300d06092a864886f70d0101010500043430320201000208111213141516171102030102030208717273747576777102022122020331323302024142020351525302026162"
        );
    }

    #[test]
    fn characterization_pkcs8_from_rsa_full_private_blob_sign_and_zero_padding() {
        // e = 00 00 03 (leading zeros stripped), n starts with 0x80 (sign pad),
        // p = 00 00 (all zeros -> single zero), q = 0x7f.. no pad.
        let mut blob = Vec::new();
        blob.extend_from_slice(&BCRYPT_RSAFULLPRIVATE_MAGIC.to_le_bytes());
        for v in [32_u32, 3, 4, 2, 1] {
            blob.extend_from_slice(&v.to_le_bytes());
        }
        blob.extend_from_slice(&[0, 0, 3]); // e
        blob.extend_from_slice(&[0x80, 0, 0, 1]); // n
        blob.extend_from_slice(&[0, 0]); // p
        blob.extend_from_slice(&[0x7F]); // q
        blob.extend_from_slice(&[0, 0]); // dp
        blob.extend_from_slice(&[0xFF]); // dq
        blob.extend_from_slice(&[0, 0]); // qinv
        blob.extend_from_slice(&[0x80, 0, 0, 2]); // d
        // NB: the blob parser uses cb_prime1 = 2 and cb_prime2 = 1 here via header [.., 2, 1].
        let der = pkcs8_from_rsa_full_private_blob(&blob).unwrap();
        assert_eq!(
            to_hex(&der),
            "303a020100300d06092a864886f70d010101050004263024020100020500800000010201030205008000000202010002017f020100020200ff020100"
        );
    }

    #[test]
    fn characterization_pkcs8_from_rsa_full_private_blob_trailing_bytes_ignored() {
        let mut blob = full_private_blob(3, 8, 2, 3);
        let plain = pkcs8_from_rsa_full_private_blob(&blob).unwrap();
        blob.extend_from_slice(&[0xEE; 5]);
        assert_eq!(pkcs8_from_rsa_full_private_blob(&blob).unwrap(), plain);
    }

    #[test]
    fn characterization_pkcs8_from_rsa_full_private_blob_der_length_forms() {
        // 0x81 (modulus 200), 0x82 (modulus 300), 0x83 (modulus 70000) encodings.
        for (cb_n, len, head) in [
            (200, 474, "308201d6020100300d06092a864886f70d01010105000482"),
            (300, 676, "308202a0020100300d06092a864886f70d01010105000482"),
            (
                70_000,
                140_081,
                "308302232c020100300d06092a864886f70d010101050004",
            ),
        ] {
            let blob = full_private_blob(3, cb_n, 4, 4);
            let der = pkcs8_from_rsa_full_private_blob(&blob).unwrap();
            assert_eq!(der.len(), len);
            assert_eq!(head_hex(&der, 24), head);
            assert_eq!(tail_hex(&der, 8), "5354020461626364");
        }
    }

    #[test]
    fn characterization_pkcs8_from_rsa_full_private_blob_errors() {
        let err = |d: &[u8]| pkcs8_from_rsa_full_private_blob(d).unwrap_err().to_string();
        assert_eq!(
            err(&[]),
            "invalid parameter: RSA full private blob too short for header"
        );
        assert_eq!(
            err(&[0; 23]),
            "invalid parameter: RSA full private blob too short for header"
        );
        assert_eq!(
            err(&[0; 24]),
            "invalid parameter: Expected RSA3 magic (0x33415352), got 0x00000000"
        );
        let mut blob = rsa_public_blob(&[1], &[2]);
        assert_eq!(
            err(&blob),
            "invalid parameter: Expected RSA3 magic (0x33415352), got 0x31415352"
        );
        blob = full_private_blob(3, 8, 2, 3);
        blob.pop();
        assert_eq!(
            err(&blob),
            "invalid parameter: RSA full private blob too short: need 55, got 54"
        );
    }

    // ── Real keys (OpenSSL-generated fixtures) ──────────────────────────────────

    const RSA_2048_PEM: &str =
        include_str!("../../../../test_data/certificates/openssl/rsa-2048-private-key.pem");
    const RSA_4096_PEM: &str =
        include_str!("../../../../test_data/certificates/openssl/rsa-4096-private-key.pem");

    fn rsa_fixture(pem: &str) -> openssl::rsa::Rsa<openssl::pkey::Private> {
        openssl::pkey::PKey::private_key_from_pem(pem.as_bytes())
            .unwrap()
            .rsa()
            .unwrap()
    }

    #[test]
    fn characterization_rsa_public_blob_from_real_keys() {
        for (pem, header) in [
            (
                RSA_2048_PEM,
                "525341310008000003000000000100000000000000000000",
            ),
            (
                RSA_4096_PEM,
                "525341310010000003000000000200000000000000000000",
            ),
        ] {
            let rsa = rsa_fixture(pem);
            let expected = rsa_public_blob(&rsa.e().to_vec(), &rsa.n().to_vec());
            assert_eq!(head_hex(&expected, 24), header);
            let spki = rsa.public_key_to_der().unwrap();
            let pkcs1 = rsa.public_key_to_der_pkcs1().unwrap();
            assert_eq!(rsa_public_blob_from_spki_der(&spki).unwrap(), expected);
            assert_eq!(rsa_public_blob_from_pkcs1_der(&pkcs1).unwrap(), expected);
        }
    }

    #[test]
    fn characterization_ec_public_blob_from_real_keys() {
        use openssl::{bn::BigNumContext, ec::PointConversionForm, pkey::PKey};

        for (pem, curve, head_ecdsa, head_ecdh) in [
            (
                include_str!(
                    "../../../../test_data/certificates/openssl/prime256v1-public-key.pem"
                ),
                EcCurve::P256,
                "4543533120000000",
                "45434b3120000000",
            ),
            (
                include_str!("../../../../test_data/certificates/openssl/secp384r1-public-key.pem"),
                EcCurve::P384,
                "4543533330000000",
                "45434b3330000000",
            ),
            (
                include_str!("../../../../test_data/certificates/openssl/secp521r1-public-key.pem"),
                EcCurve::P521,
                "4543533542000000",
                "45434b3542000000",
            ),
        ] {
            let key = PKey::public_key_from_pem(pem.as_bytes()).unwrap();
            let spki = key.public_key_to_der().unwrap();
            let ec = key.ec_key().unwrap();
            let point = ec
                .public_key()
                .to_bytes(
                    ec.group(),
                    PointConversionForm::UNCOMPRESSED,
                    &mut BigNumContext::new().unwrap(),
                )
                .unwrap();
            for (ecdsa, head) in [(true, head_ecdsa), (false, head_ecdh)] {
                let expected = ec_public_blob_from_uncompressed(curve, &point, ecdsa).unwrap();
                assert_eq!(head_hex(&expected, 8), head);
                assert_eq!(
                    ec_public_blob_from_spki_der(&spki, ecdsa).unwrap(),
                    expected
                );
            }
        }
    }

    #[test]
    fn characterization_ec_public_blob_from_real_key_errors() {
        let key = openssl::pkey::PKey::public_key_from_pem(include_bytes!(
            "../../../../test_data/certificates/openssl/secp224r1-public-key.pem"
        ))
        .unwrap();
        let spki = key.public_key_to_der().unwrap();
        assert_eq!(
            ec_public_blob_from_spki_der(&spki, true)
                .unwrap_err()
                .to_string(),
            "algorithm not supported: Unsupported EC curve: secp224r1"
        );
        // OpenSSL reports a truncated DER without naming the cause.
        let message = ec_public_blob_from_spki_der(&spki[..10], true)
            .unwrap_err()
            .to_string();
        assert!(
            message.starts_with("invalid parameter: invalid EC public key DER: "),
            "{message}"
        );
    }

    #[test]
    fn characterization_pkcs8_from_real_rsa_blobs_matches_openssl() {
        for pem in [RSA_2048_PEM, RSA_4096_PEM] {
            let rsa = rsa_fixture(pem);
            let pad = |bn: &openssl::bn::BigNumRef, len: usize| {
                bn.to_vec_padded(i32::try_from(len).unwrap()).unwrap()
            };
            let (cb_n, cb_p) = (
                usize::try_from(rsa.n().num_bytes()).unwrap(),
                usize::try_from(rsa.p().unwrap().num_bytes()).unwrap(),
            );
            let e = rsa.e().to_vec();
            let mut blob = Vec::new();
            blob.extend_from_slice(&BCRYPT_RSAFULLPRIVATE_MAGIC.to_le_bytes());
            blob.extend_from_slice(&u32::try_from(cb_n * 8).unwrap().to_le_bytes());
            for cb in [e.len(), cb_n, cb_p, cb_p] {
                blob.extend_from_slice(&u32::try_from(cb).unwrap().to_le_bytes());
            }
            blob.extend_from_slice(&e);
            blob.extend_from_slice(&pad(rsa.n(), cb_n));
            for bn in [
                rsa.p().unwrap(),
                rsa.q().unwrap(),
                rsa.dmp1().unwrap(),
                rsa.dmq1().unwrap(),
                rsa.iqmp().unwrap(),
            ] {
                blob.extend_from_slice(&pad(bn, cb_p));
            }
            blob.extend_from_slice(&pad(rsa.d(), cb_n));
            assert_eq!(
                pkcs8_from_rsa_full_private_blob(&blob).unwrap(),
                openssl::pkey::PKey::from_rsa(rsa)
                    .unwrap()
                    .private_key_to_pkcs8()
                    .unwrap()
            );
        }
    }
}
