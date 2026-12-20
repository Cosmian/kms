//! `OpenPGP` packet framing (RFC 9580 §4) and the byte-level primitives shared by the other
//! modules: a bounds-checked [`Reader`] and multiprecision integers ([`Mpi`]).
//!
//! Packets are untrusted input: every length is checked against the bytes actually left, the
//! number of packets is capped and nothing here can panic.

use zeroize::Zeroizing;

use super::{OpenPgpFormatError, Result, malformed};

/// Maximum number of packets accepted in one input. A certificate with thousands of third-party
/// certifications stays well below this; it only bounds memory for hostile inputs.
pub const MAX_PACKETS: usize = 16_384;

byte_enum! {
    /// Packet tag. Only the packets that can appear in transferable keys, signatures and
    /// messages are named; anything else is [`Tag::Unknown`].
    Tag {
        PublicKeyEncryptedSessionKey = 1,
        Signature = 2,
        SymKeyEncryptedSessionKey = 3,
        OnePassSignature = 4,
        SecretKey = 5,
        PublicKey = 6,
        SecretSubkey = 7,
        Compressed = 8,
        SymEncrypted = 9,
        Marker = 10,
        Literal = 11,
        UserId = 13,
        PublicSubkey = 14,
        UserAttribute = 17,
        Seipd = 18,
        Mdc = 19,
        Padding = 21,
    }
}

impl Tag {
    /// Data packets are the only ones that may use partial body lengths (RFC 9580 §4.2.1.4) or
    /// an indeterminate old-format length.
    const fn allows_streaming_length(self) -> bool {
        matches!(
            self,
            Self::Compressed | Self::SymEncrypted | Self::Literal | Self::Seipd
        )
    }
}

/// One framed packet: its tag and its complete body (partial-length chunks already joined).
///
/// The body is `Zeroizing` because secret-key packets carry the plain secret material.
#[derive(Clone, PartialEq, Eq)]
pub struct Packet {
    pub tag: Tag,
    pub body: Zeroizing<Vec<u8>>,
}

/// Prints the length only: the body of a secret-key packet is plain secret material.
impl std::fmt::Debug for Packet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Packet")
            .field("tag", &self.tag)
            .field("body_len", &self.body.len())
            .finish()
    }
}

/// Split `input` (binary, not armored) into packets.
///
/// Accepts old- and new-format headers and partial body lengths for data packets. Rejects
/// truncated packets, lengths that exceed the remaining input, partial lengths on non-data
/// packets and more than [`MAX_PACKETS`] packets.
pub fn parse_packets(input: &[u8]) -> Result<Vec<Packet>> {
    let mut reader = Reader::new(input);
    let mut packets = Vec::new();
    while !reader.is_empty() {
        if packets.len() >= MAX_PACKETS {
            return Err(malformed("too many OpenPGP packets"));
        }
        packets.push(read_packet(&mut reader)?);
    }
    Ok(packets)
}

fn read_packet(reader: &mut Reader<'_>) -> Result<Packet> {
    let first = reader.u8()?;
    if first & 0x80 == 0 {
        return Err(malformed("invalid OpenPGP packet header"));
    }
    if first & 0x40 == 0 {
        // Old format: tag in bits 5-2, length type in bits 1-0.
        let tag = Tag::from((first >> 2) & 0x0F);
        let body = match first & 0x03 {
            0 => {
                let len = usize::from(reader.u8()?);
                reader.take(len)?
            }
            1 => {
                let len = usize::from(reader.u16()?);
                reader.take(len)?
            }
            2 => {
                let len = to_usize(reader.u32()?)?;
                reader.take(len)?
            }
            _ => {
                if !tag.allows_streaming_length() {
                    return Err(malformed("indeterminate length on a non-data packet"));
                }
                reader.rest()
            }
        };
        return Ok(Packet {
            tag,
            body: Zeroizing::new(body.to_vec()),
        });
    }
    let tag = Tag::from(first & 0x3F);
    let mut body = Zeroizing::new(Vec::new());
    loop {
        let first_len = reader.u8()?;
        let (len, partial) = match first_len {
            0..=191 => (usize::from(first_len), false),
            192..=223 => {
                let second = usize::from(reader.u8()?);
                let high = usize::from(first_len)
                    .checked_sub(192)
                    .ok_or_else(|| malformed("invalid packet length"))?;
                let len = (high << 8)
                    .checked_add(second)
                    .and_then(|n| n.checked_add(192))
                    .ok_or_else(|| malformed("invalid packet length"))?;
                (len, false)
            }
            224..=254 => (1_usize << (first_len & 0x1F), true),
            255 => (to_usize(reader.u32()?)?, false),
        };
        if partial && !tag.allows_streaming_length() {
            return Err(malformed("partial body length on a non-data packet"));
        }
        body.extend_from_slice(reader.take(len)?);
        if !partial {
            return Ok(Packet { tag, body });
        }
    }
}

fn to_usize(value: u32) -> Result<usize> {
    usize::try_from(value).map_err(|_e| malformed("packet length overflow"))
}

/// Append a new-format packet (`tag`, `body`) with the minimal length encoding to `out`.
pub fn write_packet(out: &mut Vec<u8>, tag: Tag, body: &[u8]) -> Result<()> {
    out.push(0xC0 | (u8::from(tag) & 0x3F));
    let len = body.len();
    if len < 192 {
        out.push(u8::try_from(len).map_err(|_e| too_long())?);
    } else if len < 8384 {
        let adjusted = len.checked_sub(192).ok_or_else(too_long)?;
        out.push(
            u8::try_from((adjusted >> 8).checked_add(192).ok_or_else(too_long)?)
                .map_err(|_e| too_long())?,
        );
        out.push(u8::try_from(adjusted & 0xFF).map_err(|_e| too_long())?);
    } else {
        out.push(255);
        out.extend_from_slice(&u32::try_from(len).map_err(|_e| too_long())?.to_be_bytes());
    }
    out.extend_from_slice(body);
    Ok(())
}

fn too_long() -> OpenPgpFormatError {
    OpenPgpFormatError::Serialize("packet body too long".to_owned())
}

impl Packet {
    /// Serialize with a new-format header.
    pub fn write_to(&self, out: &mut Vec<u8>) -> Result<()> {
        write_packet(out, self.tag, &self.body)
    }
}

/// Bounds-checked cursor over untrusted bytes.
#[derive(Debug)]
pub(super) struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub(super) const fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    pub(super) const fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    pub(super) const fn is_empty(&self) -> bool {
        self.remaining() == 0
    }

    pub(super) fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or_else(|| malformed("length overflow"))?;
        let slice = self
            .data
            .get(self.pos..end)
            .ok_or_else(|| malformed("truncated OpenPGP data"))?;
        self.pos = end;
        Ok(slice)
    }

    pub(super) fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        <[u8; N]>::try_from(self.take(N)?).map_err(|_e| malformed("truncated OpenPGP data"))
    }

    pub(super) fn u8(&mut self) -> Result<u8> {
        Ok(u8::from_be_bytes(self.array()?))
    }

    pub(super) fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_be_bytes(self.array()?))
    }

    pub(super) fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(self.array()?))
    }

    /// All the bytes not consumed yet.
    pub(super) fn rest(&mut self) -> &'a [u8] {
        let rest = self.data.get(self.pos..).unwrap_or_default();
        self.pos = self.data.len();
        rest
    }

    /// Fail when bytes remain: trailing garbage in a fixed-layout structure is malformed.
    pub(super) fn finish(&self) -> Result<()> {
        if self.is_empty() {
            Ok(())
        } else {
            Err(malformed("trailing bytes in OpenPGP structure"))
        }
    }

    pub(super) fn mpi(&mut self) -> Result<Mpi> {
        let bits = self.u16()?;
        let value = self.take(usize::from(bits).div_ceil(8))?.to_vec();
        Ok(Mpi { bits, value })
    }
}

/// A public multiprecision integer exactly as it appears on the wire (RFC 9580 §3.2).
///
/// The declared bit count is kept as read, even when it is not minimal, so that re-serializing
/// public key material reproduces the original octets and therefore the same fingerprint.
/// Secret integers are not stored as `Mpi`: they live in `Zeroizing` buffers, see
/// [`SecretKeyMaterial`](super::key::SecretKeyMaterial).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mpi {
    bits: u16,
    value: Vec<u8>,
}

impl Mpi {
    /// Build the minimal MPI for a big-endian integer (leading zero octets are dropped).
    ///
    /// Fails when the integer needs more than 65535 bits.
    pub fn from_be_bytes(bytes: &[u8]) -> Result<Self> {
        let value = strip_leading_zeros(bytes);
        Ok(Self {
            bits: minimal_bit_len(value)?,
            value: value.to_vec(),
        })
    }

    /// Declared bit length.
    #[must_use]
    pub const fn bits(&self) -> u16 {
        self.bits
    }

    /// Bit length computed from the octets, ignoring the declared count (which an attacker
    /// controls and which may be larger than the value needs).
    ///
    /// Saturates at `u16::MAX`: a 65535-bit header carries 8192 octets, i.e. up to 65536 bits,
    /// and callers use this as an upper bound, so overflow must not read as a small value.
    #[must_use]
    pub fn significant_bits(&self) -> u16 {
        minimal_bit_len(strip_leading_zeros(&self.value)).unwrap_or(u16::MAX)
    }

    /// Big-endian octets, exactly `ceil(bits / 8)` of them.
    #[must_use]
    pub fn value(&self) -> &[u8] {
        &self.value
    }

    /// Append the wire form (2-octet bit count, then the octets).
    pub fn write_to(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.bits.to_be_bytes());
        out.extend_from_slice(&self.value);
    }
}

pub(super) fn strip_leading_zeros(bytes: &[u8]) -> &[u8] {
    let start = bytes.iter().position(|b| *b != 0).unwrap_or(bytes.len());
    bytes.get(start..).unwrap_or_default()
}

/// Bit length of a big-endian integer without leading zero octets.
fn minimal_bit_len(minimal: &[u8]) -> Result<u16> {
    let Some(first) = minimal.first() else {
        return Ok(0);
    };
    let bits = minimal
        .len()
        .checked_mul(8)
        .and_then(|n| n.checked_sub(usize::try_from(first.leading_zeros()).ok()?))
        .ok_or_else(|| malformed("MPI too large"))?;
    u16::try_from(bits).map_err(|_e| malformed("MPI too large"))
}

/// Append `value` as the minimal MPI. Used for secret integers so that no non-zeroized copy is
/// created.
pub(super) fn write_minimal_mpi(out: &mut Vec<u8>, value: &[u8]) -> Result<()> {
    let value = strip_leading_zeros(value);
    out.extend_from_slice(&minimal_bit_len(value)?.to_be_bytes());
    out.extend_from_slice(value);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mpi_reports_significant_bits_not_the_declared_count() {
        // The header declares 2048 bits, the value is the single octet 0x01 left-padded to 256.
        let mut wire = vec![0x08, 0x00];
        wire.extend_from_slice(&[0; 255]);
        wire.push(1);
        let mpi = Reader::new(&wire).mpi().expect("mpi");
        assert_eq!(mpi.bits(), 2048);
        assert_eq!(mpi.significant_bits(), 1);
    }

    #[test]
    fn length_encodings_round_trip_with_minimal_headers() {
        for len in [0_usize, 1, 191, 192, 193, 8383, 8384, 70_000] {
            let body = vec![0xA5; len];
            let mut out = Vec::new();
            write_packet(&mut out, Tag::UserId, &body).expect("write");
            let header = match len {
                0..=191 => 2,
                192..=8383 => 3,
                _ => 6,
            };
            assert_eq!(out.len(), len + header, "len {len}");
            let packets = parse_packets(&out).expect("parse");
            assert_eq!(packets.len(), 1);
            assert_eq!(packets[0].tag, Tag::UserId);
            assert_eq!(packets[0].body.as_slice(), body.as_slice());
        }
    }

    #[test]
    fn old_format_headers_are_read() {
        // tag 13, one-octet length
        let one = [0x80 | (13 << 2), 3, b'a', b'b', b'c'];
        // tag 13, two-octet length
        let two = [0x80 | (13 << 2) | 1, 0, 2, b'x', b'y'];
        // tag 13, four-octet length
        let four = [0x80 | (13 << 2) | 2, 0, 0, 0, 1, b'z'];
        let mut input = one.to_vec();
        input.extend_from_slice(&two);
        input.extend_from_slice(&four);
        let packets = parse_packets(&input).expect("parse");
        let bodies: Vec<&[u8]> = packets.iter().map(|p| p.body.as_slice()).collect();
        assert_eq!(bodies, [b"abc".as_slice(), b"xy", b"z"]);
    }

    #[test]
    fn partial_lengths_are_joined_for_data_packets_only() {
        // Literal data (tag 11): partial chunk of 512 (0xE9), then final length 3.
        let mut input = vec![0xCB, 0xE9];
        input.extend_from_slice(&[7; 512]);
        input.push(3);
        input.extend_from_slice(b"end");
        let packets = parse_packets(&input).expect("parse");
        assert_eq!(packets[0].body.len(), 515);

        let mut bad = input.clone();
        if let Some(first) = bad.first_mut() {
            *first = 0xCD;
        }
        parse_packets(&bad).expect_err("must fail");
    }

    #[test]
    fn significant_bits_saturate_instead_of_reading_zero() {
        // Declared 65535 bits, 8192 octets with the top bit set: 65536 significant bits.
        let mut wire = vec![0xFF, 0xFF];
        wire.extend_from_slice(&[0xFF; 8192]);
        let mpi = Reader::new(&wire).mpi().expect("mpi");
        assert_eq!(mpi.significant_bits(), u16::MAX);
    }

    #[test]
    fn indeterminate_length_is_refused_outside_data_packets() {
        // Old-format user ID (tag 13) with length type 3 must not swallow the rest of the input.
        parse_packets(&[0x80 | (13 << 2) | 3, b'a']).expect_err("must fail");
        // Old-format literal data (tag 11) with length type 3 takes the rest.
        let packets = parse_packets(&[0x80 | (11 << 2) | 3, 1, 2, 3]).expect("data packet");
        assert_eq!(packets[0].body.as_slice(), [1, 2, 3].as_slice());
    }

    #[test]
    fn lengths_beyond_input_are_rejected() {
        parse_packets(&[0xCD, 10, 1, 2]).expect_err("must fail");
        parse_packets(&[0xCD, 255, 0xFF, 0xFF, 0xFF, 0xFF]).expect_err("must fail");
        parse_packets(&[0xCD]).expect_err("must fail");
        parse_packets(&[0x01]).expect_err("must fail");
    }

    #[test]
    fn mpi_keeps_declared_bits_and_minimal_builder_strips_zeros() {
        let mut reader = Reader::new(&[0x00, 0x09, 0x00, 0x45]);
        let mpi = reader.mpi().expect("mpi");
        assert_eq!((mpi.bits(), mpi.value()), (9, [0x00, 0x45].as_slice()));
        let minimal = Mpi::from_be_bytes(&[0, 0, 0x45]).expect("minimal");
        assert_eq!((minimal.bits(), minimal.value()), (7, [0x45].as_slice()));
        assert_eq!(Mpi::from_be_bytes(&[0, 0]).expect("zero").bits(), 0);
    }
}
