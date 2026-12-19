//! Signature packets (RFC 9580 §5.2), versions 4 and 6, with typed subpacket accessors and a
//! builder.
//!
//! Nothing here checks a signature. The model exposes the data a verifier needs
//! ([`Signature::hashed_trailer`], [`Signature::salt`], [`Signature::hash_prefix`],
//! [`Signature::material`]) and the typed subpackets a policy needs. The hashed subpacket area
//! is stored as the raw octets that were read, because those octets (and not a re-encoding) are
//! what the issuer hashed.

use super::{
    OpenPgpFormatError, Result,
    key::PublicKeyAlgorithm,
    malformed,
    packet::{Mpi, Reader, Tag, write_packet},
};

/// Subpackets accepted per area; bounds work on hostile input (each takes at least 2 octets).
const MAX_SUBPACKETS: usize = 1024;

/// Embedded signatures are parsed one level deep: a back-signature inside a binding signature.
/// A signature embedded in an embedded signature is kept as a raw subpacket.
const MAX_EMBEDDING_DEPTH: u8 = 1;

byte_enum! {
    /// Hash algorithm id (RFC 9580 §9.5).
    HashAlgorithm {
        Md5 = 1,
        Sha1 = 2,
        Ripemd160 = 3,
        Sha256 = 8,
        Sha384 = 9,
        Sha512 = 10,
        Sha224 = 11,
        Sha3_256 = 12,
        Sha3_512 = 14,
    }
}

byte_enum! {
    /// Signature type (RFC 9580 §5.2.1).
    SignatureType {
        Binary = 0x00,
        Text = 0x01,
        Standalone = 0x02,
        GenericCertification = 0x10,
        PersonaCertification = 0x11,
        CasualCertification = 0x12,
        PositiveCertification = 0x13,
        SubkeyBinding = 0x18,
        PrimaryKeyBinding = 0x19,
        DirectKey = 0x1F,
        KeyRevocation = 0x20,
        SubkeyRevocation = 0x28,
        CertificationRevocation = 0x30,
        Timestamp = 0x40,
        ThirdPartyConfirmation = 0x50,
    }
}

impl SignatureType {
    /// Key, subkey or certification revocation.
    #[must_use]
    pub const fn is_revocation(self) -> bool {
        matches!(
            self,
            Self::KeyRevocation | Self::SubkeyRevocation | Self::CertificationRevocation
        )
    }
}

/// First octet of the Key Flags subpacket (RFC 9580 §5.2.3.29). Later octets are not modeled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyFlags(pub u8);

impl KeyFlags {
    pub const AUTHENTICATE: u8 = 0x20;
    pub const CERTIFY: u8 = 0x01;
    pub const ENCRYPT_COMMUNICATIONS: u8 = 0x04;
    pub const ENCRYPT_STORAGE: u8 = 0x08;
    pub const SIGN: u8 = 0x02;

    #[must_use]
    pub const fn can_certify(self) -> bool {
        self.0 & Self::CERTIFY != 0
    }

    #[must_use]
    pub const fn can_sign(self) -> bool {
        self.0 & Self::SIGN != 0
    }

    /// Either encryption flag.
    #[must_use]
    pub const fn can_encrypt(self) -> bool {
        self.0 & (Self::ENCRYPT_COMMUNICATIONS | Self::ENCRYPT_STORAGE) != 0
    }

    #[must_use]
    pub const fn can_authenticate(self) -> bool {
        self.0 & Self::AUTHENTICATE != 0
    }
}

// Subpacket type ids (RFC 9580 §5.2.3.7).
const SP_CREATION_TIME: u8 = 2;
const SP_SIGNATURE_EXPIRATION: u8 = 3;
const SP_EXPORTABLE: u8 = 4;
const SP_REVOCABLE: u8 = 7;
const SP_KEY_EXPIRATION: u8 = 9;
const SP_PREFERRED_SYMMETRIC: u8 = 11;
const SP_ISSUER_KEY_ID: u8 = 16;
const SP_PREFERRED_HASH: u8 = 21;
const SP_PREFERRED_COMPRESSION: u8 = 22;
const SP_PRIMARY_USER_ID: u8 = 25;
const SP_KEY_FLAGS: u8 = 27;
const SP_REVOCATION_REASON: u8 = 29;
const SP_FEATURES: u8 = 30;
const SP_EMBEDDED_SIGNATURE: u8 = 32;
const SP_ISSUER_FINGERPRINT: u8 = 33;
const SP_PREFERRED_AEAD: u8 = 39;

/// A parsed signature subpacket value.
///
/// Subpackets of a known type with a malformed length are kept as [`Self::Raw`]; so are the
/// types this crate does not interpret. Times are seconds (creation time: since the epoch;
/// expirations: relative to the creation time of the key or signature).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubpacketValue {
    CreationTime(u32),
    SignatureExpiration(u32),
    KeyExpiration(u32),
    Exportable(bool),
    Revocable(bool),
    PrimaryUserId(bool),
    KeyFlags(KeyFlags),
    /// First octet of the Features subpacket (`0x01` modification detection, `0x08` `SEIPDv2`).
    Features(u8),
    IssuerKeyId([u8; 8]),
    /// Issuer key version and its fingerprint.
    IssuerFingerprint {
        version: u8,
        fingerprint: Vec<u8>,
    },
    /// Back-signature of a signing subkey (type `0x19`) or similar; parsed once, see
    /// [`MAX_EMBEDDING_DEPTH`].
    EmbeddedSignature(Box<Signature>),
    RevocationReason {
        code: u8,
        reason: Vec<u8>,
    },
    /// Preference lists, kept as raw octets: symmetric (11), hash (21), compression (22) or
    /// AEAD ciphersuite (39) ids.
    Preferences {
        id: u8,
        data: Vec<u8>,
    },
    /// Not interpreted.
    Raw {
        id: u8,
        data: Vec<u8>,
    },
}

impl SubpacketValue {
    const fn id(&self) -> u8 {
        match self {
            Self::CreationTime(_) => SP_CREATION_TIME,
            Self::SignatureExpiration(_) => SP_SIGNATURE_EXPIRATION,
            Self::KeyExpiration(_) => SP_KEY_EXPIRATION,
            Self::Exportable(_) => SP_EXPORTABLE,
            Self::Revocable(_) => SP_REVOCABLE,
            Self::PrimaryUserId(_) => SP_PRIMARY_USER_ID,
            Self::KeyFlags(_) => SP_KEY_FLAGS,
            Self::Features(_) => SP_FEATURES,
            Self::IssuerKeyId(_) => SP_ISSUER_KEY_ID,
            Self::IssuerFingerprint { .. } => SP_ISSUER_FINGERPRINT,
            Self::EmbeddedSignature(_) => SP_EMBEDDED_SIGNATURE,
            Self::RevocationReason { .. } => SP_REVOCATION_REASON,
            Self::Preferences { id, .. } | Self::Raw { id, .. } => *id,
        }
    }

    /// True if this value is one the crate (or the policy layer on top) can ignore safely even
    /// with the critical bit set: preference lists are advisory.
    const fn is_understood(&self) -> bool {
        !matches!(self, Self::Raw { .. })
    }

    fn parse(id: u8, data: &[u8], depth: u8) -> Self {
        Self::parse_typed(id, data, depth).unwrap_or_else(|| Self::Raw {
            id,
            data: data.to_vec(),
        })
    }

    fn parse_typed(id: u8, data: &[u8], depth: u8) -> Option<Self> {
        let be32 = || <[u8; 4]>::try_from(data).ok().map(u32::from_be_bytes);
        let flag = || match data {
            [value] => Some(*value != 0),
            _ => None,
        };
        Some(match id {
            SP_CREATION_TIME => Self::CreationTime(be32()?),
            SP_SIGNATURE_EXPIRATION => Self::SignatureExpiration(be32()?),
            SP_KEY_EXPIRATION => Self::KeyExpiration(be32()?),
            SP_EXPORTABLE => Self::Exportable(flag()?),
            SP_REVOCABLE => Self::Revocable(flag()?),
            SP_PRIMARY_USER_ID => Self::PrimaryUserId(flag()?),
            SP_KEY_FLAGS => Self::KeyFlags(KeyFlags(data.first().copied().unwrap_or(0))),
            SP_FEATURES => Self::Features(data.first().copied().unwrap_or(0)),
            SP_ISSUER_KEY_ID => Self::IssuerKeyId(<[u8; 8]>::try_from(data).ok()?),
            SP_ISSUER_FINGERPRINT => {
                let (version, fingerprint) = data.split_first()?;
                if fingerprint.is_empty() {
                    return None;
                }
                Self::IssuerFingerprint {
                    version: *version,
                    fingerprint: fingerprint.to_vec(),
                }
            }
            SP_EMBEDDED_SIGNATURE if depth < MAX_EMBEDDING_DEPTH => Self::EmbeddedSignature(
                Box::new(Signature::parse_at(data, depth.checked_add(1)?).ok()?),
            ),
            SP_REVOCATION_REASON => {
                let (code, reason) = data.split_first()?;
                Self::RevocationReason {
                    code: *code,
                    reason: reason.to_vec(),
                }
            }
            SP_PREFERRED_SYMMETRIC
            | SP_PREFERRED_HASH
            | SP_PREFERRED_COMPRESSION
            | SP_PREFERRED_AEAD => Self::Preferences {
                id,
                data: data.to_vec(),
            },
            _ => return None,
        })
    }

    fn write_data(&self, out: &mut Vec<u8>) -> Result<()> {
        match self {
            Self::CreationTime(v) | Self::SignatureExpiration(v) | Self::KeyExpiration(v) => {
                out.extend_from_slice(&v.to_be_bytes());
            }
            Self::Exportable(v) | Self::Revocable(v) | Self::PrimaryUserId(v) => {
                out.push(u8::from(*v));
            }
            Self::KeyFlags(flags) => out.push(flags.0),
            Self::Features(v) => out.push(*v),
            Self::IssuerKeyId(id) => out.extend_from_slice(id),
            Self::IssuerFingerprint {
                version,
                fingerprint,
            } => {
                out.push(*version);
                out.extend_from_slice(fingerprint);
            }
            Self::EmbeddedSignature(signature) => signature.write_body(out)?,
            Self::RevocationReason { code, reason } => {
                out.push(*code);
                out.extend_from_slice(reason);
            }
            Self::Preferences { data, .. } | Self::Raw { data, .. } => out.extend_from_slice(data),
        }
        Ok(())
    }
}

/// One subpacket: the critical bit and its value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Subpacket {
    /// A critical subpacket that the verifier does not understand invalidates the signature.
    pub critical: bool,
    pub value: SubpacketValue,
}

impl Subpacket {
    #[must_use]
    pub const fn new(value: SubpacketValue) -> Self {
        Self {
            critical: false,
            value,
        }
    }

    fn write_to(&self, out: &mut Vec<u8>) -> Result<()> {
        let mut data = Vec::new();
        self.value.write_data(&mut data)?;
        let len = data
            .len()
            .checked_add(1)
            .ok_or_else(|| serialize_error("subpacket too long"))?;
        if len < 192 {
            out.push(u8::try_from(len).map_err(|_e| serialize_error("subpacket too long"))?);
        } else if len < 8384 {
            let adjusted = len - 192;
            out.push(
                u8::try_from((adjusted >> 8) + 192)
                    .map_err(|_e| serialize_error("subpacket too long"))?,
            );
            out.push(
                u8::try_from(adjusted & 0xFF)
                    .map_err(|_e| serialize_error("subpacket too long"))?,
            );
        } else {
            out.push(255);
            out.extend_from_slice(
                &u32::try_from(len)
                    .map_err(|_e| serialize_error("subpacket too long"))?
                    .to_be_bytes(),
            );
        }
        out.push(self.value.id() | if self.critical { 0x80 } else { 0 });
        out.extend_from_slice(&data);
        Ok(())
    }
}

fn serialize_error(what: &str) -> OpenPgpFormatError {
    OpenPgpFormatError::Serialize(what.to_owned())
}

/// A subpacket area: the raw octets (what is hashed) and their parsed form.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SubpacketArea {
    raw: Vec<u8>,
    packets: Vec<Subpacket>,
}

impl SubpacketArea {
    fn parse(raw: &[u8], depth: u8) -> Result<Self> {
        let mut reader = Reader::new(raw);
        let mut packets = Vec::new();
        while !reader.is_empty() {
            if packets.len() >= MAX_SUBPACKETS {
                return Err(malformed("too many signature subpackets"));
            }
            let len = match reader.u8()? {
                first @ 0..=191 => usize::from(first),
                first @ 192..=254 => {
                    let second = usize::from(reader.u8()?);
                    (usize::from(first) - 192) * 256 + second + 192
                }
                255 => usize::try_from(reader.u32()?)
                    .map_err(|_e| malformed("subpacket length overflow"))?,
            };
            // The length covers the type octet, so an empty subpacket is malformed.
            let (id_octet, data) = reader
                .take(len)?
                .split_first()
                .ok_or_else(|| malformed("empty signature subpacket"))?;
            packets.push(Subpacket {
                critical: id_octet & 0x80 != 0,
                value: SubpacketValue::parse(id_octet & 0x7F, data, depth),
            });
        }
        Ok(Self {
            raw: raw.to_vec(),
            packets,
        })
    }

    fn from_packets(packets: Vec<Subpacket>) -> Result<Self> {
        let mut raw = Vec::new();
        for packet in &packets {
            packet.write_to(&mut raw)?;
        }
        Ok(Self { raw, packets })
    }

    /// The octets as hashed (without the length prefix).
    #[must_use]
    pub fn raw(&self) -> &[u8] {
        &self.raw
    }

    #[must_use]
    pub fn packets(&self) -> &[Subpacket] {
        &self.packets
    }
}

/// A parsed signature packet.
///
/// Fields are private because the raw hashed area must stay consistent with the parsed one;
/// build new signatures with [`SignatureBuilder`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signature {
    version: u8,
    sig_type: SignatureType,
    pub_algo: PublicKeyAlgorithm,
    hash_algo: HashAlgorithm,
    hashed: SubpacketArea,
    unhashed: SubpacketArea,
    hash_prefix: [u8; 2],
    salt: Vec<u8>,
    material: Vec<u8>,
}

impl Signature {
    /// Parse a signature packet body (version 4 or 6).
    pub fn parse(body: &[u8]) -> Result<Self> {
        Self::parse_at(body, 0)
    }

    fn parse_at(body: &[u8], depth: u8) -> Result<Self> {
        let mut reader = Reader::new(body);
        let version = reader.u8()?;
        if version != 4 && version != 6 {
            return Err(malformed(&format!(
                "unsupported signature version {version}"
            )));
        }
        let sig_type = SignatureType::from(reader.u8()?);
        let pub_algo = PublicKeyAlgorithm::from(reader.u8()?);
        let hash_algo = HashAlgorithm::from(reader.u8()?);
        let area_len = |reader: &mut Reader<'_>| -> Result<usize> {
            if version == 4 {
                Ok(usize::from(reader.u16()?))
            } else {
                usize::try_from(reader.u32()?).map_err(|_e| malformed("subpacket area overflow"))
            }
        };
        let hashed_len = area_len(&mut reader)?;
        let hashed = SubpacketArea::parse(reader.take(hashed_len)?, depth)?;
        let unhashed_len = area_len(&mut reader)?;
        let unhashed = SubpacketArea::parse(reader.take(unhashed_len)?, depth)?;
        let hash_prefix = reader.array()?;
        let salt = if version == 6 {
            let len = usize::from(reader.u8()?);
            reader.take(len)?.to_vec()
        } else {
            Vec::new()
        };
        let material = reader.rest().to_vec();
        if material.is_empty() {
            return Err(malformed("signature has no signature material"));
        }
        Ok(Self {
            version,
            sig_type,
            pub_algo,
            hash_algo,
            hashed,
            unhashed,
            hash_prefix,
            salt,
            material,
        })
    }

    /// Fail unless both subpacket areas and the salt fit their length fields.
    fn check_lengths(&self) -> Result<()> {
        let max = if self.version == 4 {
            usize::from(u16::MAX)
        } else {
            usize::try_from(u32::MAX).unwrap_or(usize::MAX)
        };
        if self.hashed.raw.len() > max || self.unhashed.raw.len() > max {
            return Err(serialize_error("subpacket area too long"));
        }
        if self.salt.len() > usize::from(u8::MAX) {
            return Err(serialize_error("salt too long"));
        }
        Ok(())
    }

    fn write_body(&self, out: &mut Vec<u8>) -> Result<()> {
        self.check_lengths()?;
        self.write_header_and_hashed(out);
        self.write_area_len(out, self.unhashed.raw.len());
        out.extend_from_slice(&self.unhashed.raw);
        out.extend_from_slice(&self.hash_prefix);
        if self.version == 6 {
            out.push(u8::try_from(self.salt.len()).unwrap_or(u8::MAX));
            out.extend_from_slice(&self.salt);
        }
        out.extend_from_slice(&self.material);
        Ok(())
    }

    /// Version, type, algorithms, hashed area length and hashed area. Lengths are checked by
    /// `check_lengths` (parsed signatures satisfy it by construction).
    fn write_header_and_hashed(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&[
            self.version,
            u8::from(self.sig_type),
            u8::from(self.pub_algo),
            u8::from(self.hash_algo),
        ]);
        self.write_area_len(out, self.hashed.raw.len());
        out.extend_from_slice(&self.hashed.raw);
    }

    fn write_area_len(&self, out: &mut Vec<u8>, len: usize) {
        if self.version == 4 {
            out.extend_from_slice(&u16::try_from(len).unwrap_or(u16::MAX).to_be_bytes());
        } else {
            out.extend_from_slice(&u32::try_from(len).unwrap_or(u32::MAX).to_be_bytes());
        }
    }

    /// Serialize the packet body.
    pub fn to_body(&self) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        self.write_body(&mut out)?;
        Ok(out)
    }

    /// Append the signature as a new-format packet.
    pub fn write_to(&self, out: &mut Vec<u8>) -> Result<()> {
        write_packet(out, Tag::Signature, &self.to_body()?)
    }

    /// The octets appended to the signed data before hashing (RFC 9580 §5.2.4): version, type,
    /// algorithms, hashed subpacket area, then the final trailer (`0x04 0xFF` or `0x06 0xFF`
    /// and the 4-octet length of everything before the trailer).
    ///
    /// The digest is `[salt (v6 only)] || data || hashed_trailer()`; see [`Self::salt`].
    #[must_use]
    pub fn hashed_trailer(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.write_header_and_hashed(&mut out);
        let len = u32::try_from(out.len()).unwrap_or(u32::MAX);
        out.extend_from_slice(&[self.version, 0xFF]);
        out.extend_from_slice(&len.to_be_bytes());
        out
    }

    #[must_use]
    pub const fn version(&self) -> u8 {
        self.version
    }

    #[must_use]
    pub const fn sig_type(&self) -> SignatureType {
        self.sig_type
    }

    #[must_use]
    pub const fn pub_algo(&self) -> PublicKeyAlgorithm {
        self.pub_algo
    }

    #[must_use]
    pub const fn hash_algo(&self) -> HashAlgorithm {
        self.hash_algo
    }

    /// Left 16 bits of the digest, for a cheap mismatch check before the real verification.
    #[must_use]
    pub const fn hash_prefix(&self) -> [u8; 2] {
        self.hash_prefix
    }

    /// v6 salt, hashed before the data; empty for v4.
    #[must_use]
    pub fn salt(&self) -> &[u8] {
        &self.salt
    }

    /// Raw signature octets after the salt: one MPI (RSA), two MPIs (DSA, ECDSA, `EdDSA`
    /// legacy) or the native fixed-size signature (Ed25519: 64, Ed448: 114 octets).
    #[must_use]
    pub fn material(&self) -> &[u8] {
        &self.material
    }

    /// The signature material read as a sequence of MPIs.
    pub fn material_mpis(&self) -> Result<Vec<Mpi>> {
        let mut reader = Reader::new(&self.material);
        let mut mpis = Vec::new();
        while !reader.is_empty() {
            mpis.push(reader.mpi()?);
        }
        Ok(mpis)
    }

    #[must_use]
    pub const fn hashed_area(&self) -> &SubpacketArea {
        &self.hashed
    }

    #[must_use]
    pub const fn unhashed_area(&self) -> &SubpacketArea {
        &self.unhashed
    }

    fn hashed_values(&self) -> impl Iterator<Item = &SubpacketValue> {
        self.hashed.packets.iter().map(|p| &p.value)
    }

    fn all_values(&self) -> impl Iterator<Item = &SubpacketValue> {
        self.hashed_values()
            .chain(self.unhashed.packets.iter().map(|p| &p.value))
    }

    /// Creation time (seconds since the epoch). Hashed area only: the unhashed area is not
    /// authenticated.
    #[must_use]
    pub fn creation_time(&self) -> Option<u32> {
        self.hashed_values().find_map(|v| match v {
            SubpacketValue::CreationTime(t) => Some(*t),
            _ => None,
        })
    }

    /// Key expiration, in seconds after the key creation time (hashed area only).
    #[must_use]
    pub fn key_expiration(&self) -> Option<u32> {
        self.hashed_values().find_map(|v| match v {
            SubpacketValue::KeyExpiration(t) => Some(*t),
            _ => None,
        })
    }

    /// Signature expiration, in seconds after the signature creation time (hashed area only).
    #[must_use]
    pub fn signature_expiration(&self) -> Option<u32> {
        self.hashed_values().find_map(|v| match v {
            SubpacketValue::SignatureExpiration(t) => Some(*t),
            _ => None,
        })
    }

    #[must_use]
    pub fn key_flags(&self) -> Option<KeyFlags> {
        self.hashed_values().find_map(|v| match v {
            SubpacketValue::KeyFlags(f) => Some(*f),
            _ => None,
        })
    }

    /// First Features octet (hashed area only).
    #[must_use]
    pub fn features(&self) -> Option<u8> {
        self.hashed_values().find_map(|v| match v {
            SubpacketValue::Features(f) => Some(*f),
            _ => None,
        })
    }

    /// Exportable certification flag; defaults to `true` when absent.
    #[must_use]
    pub fn exportable(&self) -> bool {
        self.hashed_values()
            .find_map(|v| match v {
                SubpacketValue::Exportable(e) => Some(*e),
                _ => None,
            })
            .unwrap_or(true)
    }

    /// Revocable flag; defaults to `true` when absent.
    #[must_use]
    pub fn revocable(&self) -> bool {
        self.hashed_values()
            .find_map(|v| match v {
                SubpacketValue::Revocable(r) => Some(*r),
                _ => None,
            })
            .unwrap_or(true)
    }

    #[must_use]
    pub fn is_primary_user_id(&self) -> bool {
        self.hashed_values()
            .any(|v| matches!(v, SubpacketValue::PrimaryUserId(true)))
    }

    /// Issuer Key ID subpacket, from either area (a hint only; verification decides).
    #[must_use]
    pub fn issuer_key_id(&self) -> Option<[u8; 8]> {
        self.all_values().find_map(|v| match v {
            SubpacketValue::IssuerKeyId(id) => Some(*id),
            _ => None,
        })
    }

    /// Issuer Fingerprint subpackets, from either area, as `(key version, fingerprint)`.
    #[must_use]
    pub fn issuer_fingerprints(&self) -> Vec<(u8, &[u8])> {
        self.all_values()
            .filter_map(|v| match v {
                SubpacketValue::IssuerFingerprint {
                    version,
                    fingerprint,
                } => Some((*version, fingerprint.as_slice())),
                _ => None,
            })
            .collect()
    }

    /// Embedded signatures (back-signatures), from either area.
    #[must_use]
    pub fn embedded_signatures(&self) -> Vec<&Self> {
        self.all_values()
            .filter_map(|v| match v {
                SubpacketValue::EmbeddedSignature(s) => Some(s.as_ref()),
                _ => None,
            })
            .collect()
    }

    /// Revocation code and reason text of a revocation signature (hashed area only).
    #[must_use]
    pub fn revocation_reason(&self) -> Option<(u8, &[u8])> {
        self.hashed_values().find_map(|v| match v {
            SubpacketValue::RevocationReason { code, reason } => Some((*code, reason.as_slice())),
            _ => None,
        })
    }

    /// Raw preference list (`11` symmetric, `21` hash, `22` compression, `39` AEAD) from the
    /// hashed area.
    #[must_use]
    pub fn preferences(&self, id: u8) -> Option<&[u8]> {
        self.hashed_values().find_map(|v| match v {
            SubpacketValue::Preferences { id: found, data } if *found == id => {
                Some(data.as_slice())
            }
            _ => None,
        })
    }

    /// True if the hashed area has a critical subpacket this crate does not understand; such a
    /// signature must be treated as invalid (RFC 9580 §5.2.3.7).
    #[must_use]
    pub fn has_unknown_critical_subpacket(&self) -> bool {
        self.hashed
            .packets
            .iter()
            .any(|p| p.critical && !p.value.is_understood())
    }
}

/// Builds a new signature packet.
///
/// Typical flow for the crypto layer: set the type, algorithms and subpackets, call
/// [`Self::hashed_trailer`], hash `[salt] || data || trailer`, sign the digest, then
/// [`Self::build`] with the signature octets. For v6 choose the salt first (its length depends
/// on the hash algorithm) and pass the same salt to `build`.
#[derive(Debug, Clone)]
pub struct SignatureBuilder {
    version: u8,
    sig_type: SignatureType,
    pub_algo: PublicKeyAlgorithm,
    hash_algo: HashAlgorithm,
    hashed: Vec<Subpacket>,
    unhashed: Vec<Subpacket>,
}

impl SignatureBuilder {
    /// Start a signature of `version` (4 or 6, checked when building).
    #[must_use]
    pub const fn new(
        version: u8,
        sig_type: SignatureType,
        pub_algo: PublicKeyAlgorithm,
        hash_algo: HashAlgorithm,
    ) -> Self {
        Self {
            version,
            sig_type,
            pub_algo,
            hash_algo,
            hashed: Vec::new(),
            unhashed: Vec::new(),
        }
    }

    /// Add any subpacket to the hashed area.
    #[must_use]
    pub fn hashed(mut self, subpacket: Subpacket) -> Self {
        self.hashed.push(subpacket);
        self
    }

    /// Add any subpacket to the unhashed area.
    #[must_use]
    pub fn unhashed(mut self, subpacket: Subpacket) -> Self {
        self.unhashed.push(subpacket);
        self
    }

    #[must_use]
    pub fn creation_time(self, seconds: u32) -> Self {
        self.hashed(Subpacket::new(SubpacketValue::CreationTime(seconds)))
    }

    #[must_use]
    pub fn key_expiration(self, seconds: u32) -> Self {
        self.hashed(Subpacket::new(SubpacketValue::KeyExpiration(seconds)))
    }

    #[must_use]
    pub fn signature_expiration(self, seconds: u32) -> Self {
        self.hashed(Subpacket::new(SubpacketValue::SignatureExpiration(seconds)))
    }

    #[must_use]
    pub fn key_flags(self, flags: KeyFlags) -> Self {
        self.hashed(Subpacket::new(SubpacketValue::KeyFlags(flags)))
    }

    #[must_use]
    pub fn features(self, features: u8) -> Self {
        self.hashed(Subpacket::new(SubpacketValue::Features(features)))
    }

    #[must_use]
    pub fn primary_user_id(self, primary: bool) -> Self {
        self.hashed(Subpacket::new(SubpacketValue::PrimaryUserId(primary)))
    }

    #[must_use]
    pub fn exportable(self, exportable: bool) -> Self {
        self.hashed(Subpacket::new(SubpacketValue::Exportable(exportable)))
    }

    #[must_use]
    pub fn revocable(self, revocable: bool) -> Self {
        self.hashed(Subpacket::new(SubpacketValue::Revocable(revocable)))
    }

    /// Preference list (`11` symmetric, `21` hash, `22` compression, `39` AEAD).
    #[must_use]
    pub fn preferences(self, id: u8, data: Vec<u8>) -> Self {
        self.hashed(Subpacket::new(SubpacketValue::Preferences { id, data }))
    }

    #[must_use]
    pub fn revocation_reason(self, code: u8, reason: Vec<u8>) -> Self {
        self.hashed(Subpacket::new(SubpacketValue::RevocationReason {
            code,
            reason,
        }))
    }

    /// Issuer fingerprint, in the hashed area as RFC 9580 recommends.
    #[must_use]
    pub fn issuer_fingerprint(self, key_version: u8, fingerprint: Vec<u8>) -> Self {
        self.hashed(Subpacket::new(SubpacketValue::IssuerFingerprint {
            version: key_version,
            fingerprint,
        }))
    }

    /// Issuer Key ID, in the unhashed area (it is only a hint).
    #[must_use]
    pub fn issuer_key_id(self, key_id: [u8; 8]) -> Self {
        self.unhashed(Subpacket::new(SubpacketValue::IssuerKeyId(key_id)))
    }

    /// Back-signature of a signing subkey, in the unhashed area (`GnuPG` layout).
    #[must_use]
    pub fn embedded_signature(self, signature: Signature) -> Self {
        self.unhashed(Subpacket::new(SubpacketValue::EmbeddedSignature(Box::new(
            signature,
        ))))
    }

    fn build_areas(&self) -> Result<(SubpacketArea, SubpacketArea)> {
        if self.version != 4 && self.version != 6 {
            return Err(serialize_error("only v4 and v6 signatures can be built"));
        }
        Ok((
            SubpacketArea::from_packets(self.hashed.clone())?,
            SubpacketArea::from_packets(self.unhashed.clone())?,
        ))
    }

    /// The trailer to hash after the data, see [`Signature::hashed_trailer`]. Identical to the
    /// trailer of the signature [`Self::build`] returns.
    pub fn hashed_trailer(&self) -> Result<Vec<u8>> {
        Ok(self.build(Vec::new(), [0; 2], Vec::new())?.hashed_trailer())
    }

    /// Finish the signature with the computed `hash_prefix` (first two digest octets), the v6
    /// `salt` (ignored for v4) and the raw signature octets (`material`).
    pub fn build(
        &self,
        salt: Vec<u8>,
        hash_prefix: [u8; 2],
        material: Vec<u8>,
    ) -> Result<Signature> {
        let (hashed, unhashed) = self.build_areas()?;
        let signature = Signature {
            version: self.version,
            sig_type: self.sig_type,
            pub_algo: self.pub_algo,
            hash_algo: self.hash_algo,
            hashed,
            unhashed,
            hash_prefix,
            salt: if self.version == 6 { salt } else { Vec::new() },
            material,
        };
        signature.check_lengths()?;
        Ok(signature)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn builder() -> SignatureBuilder {
        SignatureBuilder::new(
            4,
            SignatureType::PositiveCertification,
            PublicKeyAlgorithm::EddsaLegacy,
            HashAlgorithm::Sha256,
        )
        .creation_time(1_700_000_000)
        .key_flags(KeyFlags(KeyFlags::CERTIFY | KeyFlags::SIGN))
        .key_expiration(86_400)
        .features(1)
        .preferences(21, vec![8, 10])
        .issuer_fingerprint(4, vec![7; 20])
        .issuer_key_id([1; 8])
    }

    #[test]
    fn built_signature_round_trips_and_exposes_typed_subpackets() {
        let signature = builder()
            .build(Vec::new(), [0xAB, 0xCD], vec![0, 8, 0xFF, 0, 8, 0x01])
            .expect("build");
        let body = signature.to_body().expect("body");
        let parsed = Signature::parse(&body).expect("parse");
        assert_eq!(parsed, signature);
        assert_eq!(parsed.creation_time(), Some(1_700_000_000));
        assert_eq!(parsed.key_expiration(), Some(86_400));
        assert_eq!(parsed.key_flags().map(KeyFlags::can_sign), Some(true));
        assert_eq!(parsed.features(), Some(1));
        assert_eq!(parsed.preferences(21), Some([8, 10].as_slice()));
        assert_eq!(parsed.issuer_key_id(), Some([1; 8]));
        assert_eq!(parsed.issuer_fingerprints(), [(4, [7_u8; 20].as_slice())]);
        assert_eq!(parsed.hash_prefix(), [0xAB, 0xCD]);
        assert_eq!(parsed.material_mpis().expect("mpis").len(), 2);
        assert!(parsed.exportable() && parsed.revocable());
        assert!(!parsed.has_unknown_critical_subpacket());
    }

    #[test]
    fn trailer_has_rfc_layout_for_v4_and_v6() {
        let v4 = builder()
            .build(Vec::new(), [0; 2], vec![0, 1, 1])
            .expect("build");
        let trailer = v4.hashed_trailer();
        let hashed_len = v4.hashed_area().raw().len();
        assert_eq!(trailer.get(..4), Some([4, 0x13, 22, 8].as_slice()));
        assert_eq!(
            trailer.get(4..6),
            Some(
                u16::try_from(hashed_len)
                    .expect("len")
                    .to_be_bytes()
                    .as_slice()
            )
        );
        let tail = trailer.get(trailer.len() - 6..).expect("tail");
        let signed = u32::try_from(6 + hashed_len).expect("len");
        assert_eq!(tail.get(..2), Some([4, 0xFF].as_slice()));
        assert_eq!(tail.get(2..), Some(signed.to_be_bytes().as_slice()));
        assert_eq!(
            builder().hashed_trailer().expect("builder trailer"),
            trailer
        );

        let v6 = SignatureBuilder::new(
            6,
            SignatureType::Binary,
            PublicKeyAlgorithm::Ed25519,
            HashAlgorithm::Sha512,
        )
        .creation_time(1)
        .build(vec![9; 32], [0; 2], vec![0; 64])
        .expect("build v6");
        let trailer = v6.hashed_trailer();
        // 4 header octets + 4-octet area length + 6-octet creation-time subpacket.
        assert_eq!(trailer.len(), 4 + 4 + 6 + 6);
        assert_eq!(
            trailer.get(trailer.len() - 6..trailer.len() - 4),
            Some([6, 0xFF].as_slice())
        );
        assert_eq!(v6.salt(), [9; 32].as_slice());
        assert_eq!(
            Signature::parse(&v6.to_body().expect("body")).expect("parse"),
            v6
        );
    }

    #[test]
    fn unknown_critical_subpacket_is_flagged_only_in_hashed_area() {
        let critical = Subpacket {
            critical: true,
            value: SubpacketValue::Raw {
                id: 99,
                data: vec![1],
            },
        };
        let hashed = builder()
            .hashed(critical.clone())
            .build(Vec::new(), [0; 2], vec![0, 1, 1])
            .expect("build");
        let parsed = Signature::parse(&hashed.to_body().expect("body")).expect("parse");
        assert!(parsed.has_unknown_critical_subpacket());
        let unhashed = builder()
            .unhashed(critical)
            .build(Vec::new(), [0; 2], vec![0, 1, 1])
            .expect("build");
        assert!(!unhashed.has_unknown_critical_subpacket());
    }

    #[test]
    fn embedded_signature_is_parsed_once_and_deeper_nesting_stays_raw() {
        let leaf = builder()
            .build(Vec::new(), [1, 2], vec![0, 1, 1])
            .expect("leaf");
        let middle = builder()
            .embedded_signature(leaf)
            .build(Vec::new(), [3, 4], vec![0, 1, 1])
            .expect("middle");
        let outer = builder()
            .embedded_signature(middle)
            .build(Vec::new(), [5, 6], vec![0, 1, 1])
            .expect("outer");
        let parsed = Signature::parse(&outer.to_body().expect("body")).expect("parse");
        let embedded = parsed.embedded_signatures();
        assert_eq!(embedded.len(), 1);
        assert_eq!(embedded[0].hash_prefix(), [3, 4]);
        assert_eq!(embedded[0].embedded_signatures().len(), 0);
    }

    #[test]
    fn malformed_signatures_are_errors() {
        Signature::parse(&[]).expect_err("must fail");
        Signature::parse(&[3, 0, 1, 8]).expect_err("must fail");
        // Hashed area length beyond the body.
        Signature::parse(&[4, 0, 1, 8, 0xFF, 0xFF, 0, 0]).expect_err("must fail");
        // Subpacket claiming more octets than the area holds.
        Signature::parse(&[4, 0, 1, 8, 0, 2, 9, 2, 0, 0, 0, 0, 0, 1, 1]).expect_err("must fail");
    }
}
