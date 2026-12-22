//! ASCII armor (RFC 9580 §6): base64 with a CRC-24 checksum between `-----BEGIN PGP …-----`
//! lines.
//!
//! Decoding is tolerant of what real tools emit (text before the block, `Version:`/`Comment:`
//! headers, CRLF, a missing blank line, several concatenated blocks, a missing checksum). A
//! checksum line is skipped unchecked: RFC 9580 §6.1 says a receiver MUST NOT reject an object
//! whose CRC-24 does not match. Input that does not look armored (first non-blank
//! octet has the high bit set, as every packet header does, or no `BEGIN PGP` line exists) passes
//! through untouched.

use base64::{
    Engine as _,
    alphabet::STANDARD,
    engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig},
};
use zeroize::Zeroizing;

use super::{OpenPgpFormatError, Result};

/// Largest armored (text) input accepted (bytes). Keys are a few KiB; this only bounds memory.
pub const MAX_ARMOR_SIZE: usize = 16 * 1024 * 1024;

/// Characters per base64 line of encoded armor.
const LINE_WIDTH: usize = 76;

/// Standard alphabet, padding optional on input: some emitters strip it.
const BASE64: GeneralPurpose = GeneralPurpose::new(
    &STANDARD,
    GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent),
);

/// Armor block type, i.e. the label after `BEGIN PGP`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArmorKind {
    PublicKey,
    PrivateKey,
    Message,
    Signature,
}

impl ArmorKind {
    const fn label(self) -> &'static str {
        match self {
            Self::PublicKey => "PUBLIC KEY BLOCK",
            Self::PrivateKey => "PRIVATE KEY BLOCK",
            Self::Message => "MESSAGE",
            Self::Signature => "SIGNATURE",
        }
    }

    fn from_label(label: &[u8]) -> Result<Self> {
        [
            Self::PublicKey,
            Self::PrivateKey,
            Self::Message,
            Self::Signature,
        ]
        .into_iter()
        .find(|kind| kind.label().as_bytes() == label)
        .ok_or_else(|| armor_error("unsupported armor block type"))
    }
}

/// One decoded armor block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArmorBlock {
    /// Block type; `None` when the input was not armored and `data` is the input itself.
    pub kind: Option<ArmorKind>,
    /// Armor headers (`Version`, `Comment`, …) in order of appearance.
    pub headers: Vec<(String, String)>,
    /// Decoded packets. `Zeroizing` since private-key blocks decode to secret key packets.
    pub data: Zeroizing<Vec<u8>>,
}

fn armor_error(what: &str) -> OpenPgpFormatError {
    OpenPgpFormatError::Armor(what.to_owned())
}

/// CRC-24 of RFC 9580 §6.1 (init `0xB704CE`, polynomial `0x864CFB`).
#[must_use]
pub fn crc24(data: &[u8]) -> u32 {
    let mut crc = 0x00B7_04CE_u32;
    for byte in data {
        crc ^= u32::from(*byte) << 16;
        for _ in 0..8 {
            crc <<= 1;
            if crc & 0x0100_0000 != 0 {
                crc ^= 0x0186_4CFB;
            }
        }
    }
    crc & 0x00FF_FFFF
}

/// Armor `data` with the given block type and headers (values with line breaks are flattened).
///
/// Emits 76-column base64 and the `=` CRC-24 line.
#[must_use]
pub fn encode(kind: ArmorKind, data: &[u8], headers: &[(&str, &str)]) -> String {
    let label = kind.label();
    let body = Zeroizing::new(BASE64.encode(data));
    let mut out = String::with_capacity(body.len() + body.len() / LINE_WIDTH + 128);
    out.push_str("-----BEGIN PGP ");
    out.push_str(label);
    out.push_str("-----\n");
    for (key, value) in headers {
        out.push_str(&key.replace(['\r', '\n', ':'], " "));
        out.push_str(": ");
        out.push_str(&value.replace(['\r', '\n'], " "));
        out.push('\n');
    }
    out.push('\n');
    for line in body.as_bytes().chunks(LINE_WIDTH) {
        out.extend(line.iter().map(|b| char::from(*b)));
        out.push('\n');
    }
    let crc = crc24(data).to_be_bytes();
    out.push('=');
    out.push_str(&BASE64.encode(crc.get(1..).unwrap_or_default()));
    out.push('\n');
    out.push_str("-----END PGP ");
    out.push_str(label);
    out.push_str("-----\n");
    out
}

/// Decode every armor block of `input`, or pass non-armored (binary) input through.
///
/// # Errors
/// Fails on an unsupported block type, a missing `END` line or one that does not match the
/// `BEGIN` line, invalid base64, data after the checksum line or text input
/// larger than [`MAX_ARMOR_SIZE`]. Binary input is not bounded here: its size is the caller's.
pub fn decode(input: &[u8]) -> Result<Vec<ArmorBlock>> {
    let passthrough = || {
        vec![ArmorBlock {
            kind: None,
            headers: Vec::new(),
            data: Zeroizing::new(input.to_vec()),
        }]
    };
    if input
        .iter()
        .find(|b| !b.is_ascii_whitespace())
        .is_none_or(|b| b & 0x80 != 0)
    {
        return Ok(passthrough());
    }
    if input.len() > MAX_ARMOR_SIZE {
        return Err(armor_error("armored input too large"));
    }
    let mut lines = input.split(|b| *b == b'\n').map(<[u8]>::trim_ascii);
    let mut blocks = Vec::new();
    // One buffer for every block, sized once to the whole input: a growing `Zeroizing<Vec>` leaves
    // unwiped copies of a private key's base64 behind, and one buffer per block would wipe (on
    // drop) the full capacity once per block.
    let mut base64_text = Zeroizing::new(Vec::<u8>::with_capacity(input.len()));
    while let Some(line) = lines.next() {
        let Some(label) = line
            .strip_prefix(b"-----BEGIN PGP ")
            .and_then(|rest| rest.strip_suffix(b"-----"))
        else {
            continue; // text before/between blocks
        };
        blocks.push(decode_block(
            ArmorKind::from_label(label)?,
            &mut lines,
            &mut base64_text,
        )?);
    }
    if blocks.is_empty() {
        // Not armor at all: the caller's packet parser reports what is wrong with it.
        return Ok(passthrough());
    }
    Ok(blocks)
}

/// Decode the lines following a `BEGIN` line up to its `END` line, collecting the base64 text in
/// the caller's `base64_text` buffer (cleared first; the caller wipes it on drop).
fn decode_block<'a>(
    kind: ArmorKind,
    lines: &mut impl Iterator<Item = &'a [u8]>,
    base64_text: &mut Vec<u8>,
) -> Result<ArmorBlock> {
    base64_text.clear();
    let mut headers = Vec::new();
    let mut checksum_seen = false;
    let mut in_headers = true;
    let mut ended = false;
    for line in lines {
        if in_headers {
            if line.is_empty() {
                in_headers = false;
                continue;
            }
            if let Some(header) = parse_header(line) {
                headers.push(header);
                continue;
            }
            // No blank line between headers and data: treat this line as data.
            in_headers = false;
        }
        if let Some(end) = line
            .strip_prefix(b"-----END PGP ")
            .and_then(|rest| rest.strip_suffix(b"-----"))
        {
            if end != kind.label().as_bytes() {
                return Err(armor_error("armor END line does not match BEGIN line"));
            }
            ended = true;
            break;
        }
        if checksum_seen {
            return Err(armor_error("data after the armor checksum"));
        }
        if line.starts_with(b"=") {
            checksum_seen = true;
            continue;
        }
        if base64_text.len().saturating_add(line.len()) > MAX_ARMOR_SIZE {
            return Err(armor_error("armored input too large"));
        }
        base64_text.extend(line.iter().filter(|b| !b.is_ascii_whitespace()));
    }
    if !ended {
        return Err(armor_error("armor block has no END line"));
    }
    let data = Zeroizing::new(
        BASE64
            .decode(&*base64_text)
            .map_err(|_e| armor_error("invalid base64 in armor"))?,
    );
    Ok(ArmorBlock {
        kind: Some(kind),
        headers,
        data,
    })
}

/// `Key: Value` armor header line. Base64 never contains `:`, so data is never misread.
fn parse_header(line: &[u8]) -> Option<(String, String)> {
    let line = std::str::from_utf8(line).ok()?;
    let (key, value) = line.split_once(':')?;
    Some((key.trim().to_owned(), value.trim().to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc24_matches_rfc_reference() {
        // CRC-24 of "123456789" is 0x21CF02 for this init/poly.
        assert_eq!(crc24(b"123456789"), 0x0021_CF02);
        assert_eq!(crc24(b""), 0x00B7_04CE);
    }

    #[test]
    fn encode_decode_round_trip_with_headers() {
        let data: Vec<u8> = (0..=255).collect();
        let armored = encode(ArmorKind::PrivateKey, &data, &[("Comment", "hello")]);
        assert!(armored.starts_with("-----BEGIN PGP PRIVATE KEY BLOCK-----\nComment: hello\n\n"));
        assert!(
            armored
                .lines()
                .all(|l| l.len() <= 76 || l.starts_with("-----"))
        );
        assert!(armored.ends_with("-----END PGP PRIVATE KEY BLOCK-----\n"));
        let blocks = decode(armored.as_bytes()).expect("decode");
        assert_eq!(blocks.len(), 1);
        assert_eq!(blocks[0].kind, Some(ArmorKind::PrivateKey));
        assert_eq!(
            blocks[0].headers,
            [("Comment".to_owned(), "hello".to_owned())]
        );
        assert_eq!(blocks[0].data.as_slice(), data.as_slice());
    }

    #[test]
    fn tolerates_leading_text_crlf_and_concatenated_blocks() {
        let a = encode(ArmorKind::PublicKey, b"first", &[]);
        let b = encode(ArmorKind::Signature, b"second block", &[("Version", "x")]);
        let input = format!("some mail text\r\n{a}garbage between\n{b}").replace('\n', "\r\n");
        let blocks = decode(input.as_bytes()).expect("decode");
        assert_eq!(blocks.len(), 2);
        assert_eq!(blocks[0].data.as_slice(), b"first");
        assert_eq!(blocks[1].data.as_slice(), b"second block");
        assert_eq!(blocks[1].kind, Some(ArmorKind::Signature));
    }

    #[test]
    fn crc_is_optional_and_a_mismatch_is_ignored() {
        let armored = encode(ArmorKind::Message, b"payload!", &[]);
        let no_crc = armored
            .lines()
            .filter(|l| !l.starts_with('='))
            .collect::<Vec<_>>()
            .join("\n");
        assert_eq!(decode(no_crc.as_bytes()).expect("no crc").len(), 1);

        let crc_line = armored
            .lines()
            .find(|l| l.starts_with('='))
            .expect("crc line");
        // RFC 9580 §6.1: a receiver MUST NOT reject an object whose CRC-24 does not match.
        for footer in ["=AAAA", "=!!!!"] {
            let tampered = armored.replace(crc_line, footer);
            let blocks = decode(tampered.as_bytes()).expect("mismatched crc");
            assert_eq!(blocks[0].data.as_slice(), b"payload!");
        }

        let trailing = armored.replace(crc_line, &format!("{crc_line}\nQUJD"));
        assert!(matches!(
            decode(trailing.as_bytes()),
            Err(OpenPgpFormatError::Armor(_))
        ));
    }

    #[test]
    fn input_without_armor_header_passes_through() {
        let binary = [0xC6, 0x01, 0x02];
        let blocks = decode(&binary).expect("passthrough");
        assert_eq!(blocks[0].kind, None);
        assert_eq!(blocks[0].data.as_slice(), binary.as_slice());
        let text = decode(b"hello world").expect("passthrough");
        assert_eq!(text[0].kind, None);
        assert_eq!(text[0].data.as_slice(), b"hello world");
    }

    /// The size cap bounds armored text only: a binary message above it is a valid request (the
    /// plaintext limit is 64 MiB) and must reach the packet parser untouched.
    #[test]
    fn binary_input_above_the_armor_limit_passes_through() {
        let binary = vec![0xC0_u8; MAX_ARMOR_SIZE + 1];
        let blocks = decode(&binary).expect("binary input is not armor");
        assert_eq!(blocks.len(), 1);
        assert_eq!(blocks[0].kind, None);
        assert_eq!(blocks[0].data.len(), binary.len());

        let mut armored = b"-----BEGIN PGP MESSAGE-----\n\n".to_vec();
        armored.resize(MAX_ARMOR_SIZE + 1, b'A');
        decode(&armored).expect_err("oversized armored input is refused");
    }

    #[test]
    fn structural_errors_are_reported() {
        let armored = encode(ArmorKind::Message, b"x", &[]);
        let truncated = armored.replace("-----END PGP MESSAGE-----\n", "");
        decode(truncated.as_bytes()).expect_err("must fail");
        let mismatched = armored.replace("END PGP MESSAGE", "END PGP SIGNATURE");
        decode(mismatched.as_bytes()).expect_err("must fail");
        let bad_b64 = "-----BEGIN PGP MESSAGE-----\n\n!!!!\n-----END PGP MESSAGE-----\n";
        decode(bad_b64.as_bytes()).expect_err("must fail");
    }
}
