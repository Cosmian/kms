//! Public and secret key packets (RFC 9580 §5.5): versions 4 and 6, plus version 2/3 public
//! keys that are parse-only (metadata of legacy certificates).
//!
//! The model keeps what is needed to re-serialize a key bit for bit (public MPIs keep their
//! declared bit count) and to build the fingerprint pre-image; hashing is left to the caller.

use zeroize::Zeroizing;

use super::{
    OpenPgpFormatError, Result, malformed,
    packet::{Mpi, Reader, Tag, strip_leading_zeros, write_minimal_mpi},
    signature::HashAlgorithm,
};

byte_enum! {
    /// Public-key algorithm id (RFC 9580 §9.1).
    PublicKeyAlgorithm {
        Rsa = 1,
        RsaEncryptOnly = 2,
        RsaSignOnly = 3,
        Elgamal = 16,
        Dsa = 17,
        Ecdh = 18,
        Ecdsa = 19,
        EddsaLegacy = 22,
        X25519 = 25,
        X448 = 26,
        Ed25519 = 27,
        Ed448 = 28,
    }
}

/// Public key material, one variant per wire layout.
///
/// The ECC variants keep the curve OID *content* octets (without the length octet) and the
/// public point MPI as read. `Ed25519`, `X25519`, `Ed448` and `X448` are the fixed-size native
/// encodings of RFC 9580 (no MPI). `Unknown` keeps the raw octets of an algorithm this crate
/// does not parse so it still round-trips.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublicParams {
    Rsa {
        n: Mpi,
        e: Mpi,
    },
    Dsa {
        p: Mpi,
        q: Mpi,
        g: Mpi,
        y: Mpi,
    },
    Elgamal {
        p: Mpi,
        g: Mpi,
        y: Mpi,
    },
    Ecdsa {
        oid: Vec<u8>,
        point: Mpi,
    },
    EddsaLegacy {
        oid: Vec<u8>,
        point: Mpi,
    },
    /// KDF parameters of RFC 9580 §5.5.5.6: hash id and key-wrap cipher id.
    Ecdh {
        oid: Vec<u8>,
        point: Mpi,
        kdf_hash: HashAlgorithm,
        kdf_sym: u8,
    },
    Ed25519 {
        public: [u8; 32],
    },
    X25519 {
        public: [u8; 32],
    },
    Ed448 {
        public: [u8; 57],
    },
    X448 {
        public: [u8; 56],
    },
    Unknown {
        data: Vec<u8>,
    },
}

fn read_oid(reader: &mut Reader<'_>) -> Result<Vec<u8>> {
    let len = reader.u8()?;
    if len == 0 || len == 0xFF {
        return Err(malformed("invalid curve OID length"));
    }
    Ok(reader.take(usize::from(len))?.to_vec())
}

fn write_oid(out: &mut Vec<u8>, oid: &[u8]) -> Result<()> {
    out.push(u8::try_from(oid.len()).map_err(|_e| serialize_error("curve OID too long"))?);
    out.extend_from_slice(oid);
    Ok(())
}

fn serialize_error(what: &str) -> OpenPgpFormatError {
    OpenPgpFormatError::Serialize(what.to_owned())
}

impl PublicParams {
    fn parse(algorithm: PublicKeyAlgorithm, reader: &mut Reader<'_>) -> Result<Self> {
        use PublicKeyAlgorithm as A;
        Ok(match algorithm {
            A::Rsa | A::RsaEncryptOnly | A::RsaSignOnly => Self::Rsa {
                n: reader.mpi()?,
                e: reader.mpi()?,
            },
            A::Dsa => Self::Dsa {
                p: reader.mpi()?,
                q: reader.mpi()?,
                g: reader.mpi()?,
                y: reader.mpi()?,
            },
            A::Elgamal => Self::Elgamal {
                p: reader.mpi()?,
                g: reader.mpi()?,
                y: reader.mpi()?,
            },
            A::Ecdsa => Self::Ecdsa {
                oid: read_oid(reader)?,
                point: reader.mpi()?,
            },
            A::EddsaLegacy => Self::EddsaLegacy {
                oid: read_oid(reader)?,
                point: reader.mpi()?,
            },
            A::Ecdh => {
                let oid = read_oid(reader)?;
                let point = reader.mpi()?;
                // KDF field: length (3), reserved (1), hash id, symmetric id.
                if reader.u8()? != 3 || reader.u8()? != 1 {
                    return Err(malformed("unsupported ECDH KDF parameters"));
                }
                Self::Ecdh {
                    oid,
                    point,
                    kdf_hash: HashAlgorithm::from(reader.u8()?),
                    kdf_sym: reader.u8()?,
                }
            }
            A::Ed25519 => Self::Ed25519 {
                public: reader.array()?,
            },
            A::X25519 => Self::X25519 {
                public: reader.array()?,
            },
            A::Ed448 => Self::Ed448 {
                public: reader.array()?,
            },
            A::X448 => Self::X448 {
                public: reader.array()?,
            },
            A::Unknown(_) => Self::Unknown {
                data: reader.rest().to_vec(),
            },
        })
    }

    fn write_to(&self, out: &mut Vec<u8>) -> Result<()> {
        match self {
            Self::Rsa { n, e } => {
                n.write_to(out);
                e.write_to(out);
            }
            Self::Dsa { p, q, g, y } => {
                for mpi in [p, q, g, y] {
                    mpi.write_to(out);
                }
            }
            Self::Elgamal { p, g, y } => {
                for mpi in [p, g, y] {
                    mpi.write_to(out);
                }
            }
            Self::Ecdsa { oid, point } | Self::EddsaLegacy { oid, point } => {
                write_oid(out, oid)?;
                point.write_to(out);
            }
            Self::Ecdh {
                oid,
                point,
                kdf_hash,
                kdf_sym,
            } => {
                write_oid(out, oid)?;
                point.write_to(out);
                out.extend_from_slice(&[3, 1, u8::from(*kdf_hash), *kdf_sym]);
            }
            Self::Ed25519 { public } | Self::X25519 { public } => out.extend_from_slice(public),
            Self::Ed448 { public } => out.extend_from_slice(public),
            Self::X448 { public } => out.extend_from_slice(public),
            Self::Unknown { data } => out.extend_from_slice(data),
        }
        Ok(())
    }
}

/// A public-key packet body (also the public part of every secret-key packet).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicKeyPacket {
    /// 2 or 3 (parse-only legacy), 4 or 6.
    pub version: u8,
    /// Creation time, seconds since the Unix epoch.
    pub created: u32,
    /// Validity period in days, present only in version 2/3 packets.
    pub legacy_valid_days: Option<u16>,
    pub algorithm: PublicKeyAlgorithm,
    pub params: PublicParams,
}

impl PublicKeyPacket {
    /// Parse a complete public-key packet body.
    pub fn parse(body: &[u8]) -> Result<Self> {
        let mut reader = Reader::new(body);
        let key = Self::parse_from(&mut reader)?;
        reader.finish()?;
        Ok(key)
    }

    fn parse_from(reader: &mut Reader<'_>) -> Result<Self> {
        let version = reader.u8()?;
        match version {
            2 | 3 => {
                let created = reader.u32()?;
                let days = reader.u16()?;
                let algorithm = PublicKeyAlgorithm::from(reader.u8()?);
                if !matches!(
                    algorithm,
                    PublicKeyAlgorithm::Rsa
                        | PublicKeyAlgorithm::RsaEncryptOnly
                        | PublicKeyAlgorithm::RsaSignOnly
                ) {
                    return Err(malformed("version 3 keys must be RSA"));
                }
                Ok(Self {
                    version,
                    created,
                    legacy_valid_days: Some(days),
                    algorithm,
                    params: PublicParams::parse(algorithm, reader)?,
                })
            }
            4 => {
                let created = reader.u32()?;
                let algorithm = PublicKeyAlgorithm::from(reader.u8()?);
                Ok(Self {
                    version,
                    created,
                    legacy_valid_days: None,
                    algorithm,
                    params: PublicParams::parse(algorithm, reader)?,
                })
            }
            6 => {
                let created = reader.u32()?;
                let algorithm = PublicKeyAlgorithm::from(reader.u8()?);
                let len = usize::try_from(reader.u32()?)
                    .map_err(|_e| malformed("key material length overflow"))?;
                let mut material = Reader::new(reader.take(len)?);
                let params = PublicParams::parse(algorithm, &mut material)?;
                material.finish()?;
                Ok(Self {
                    version,
                    created,
                    legacy_valid_days: None,
                    algorithm,
                    params,
                })
            }
            other => Err(malformed(&format!("unsupported key version {other}"))),
        }
    }

    /// Serialize the packet body (the bytes the fingerprint is computed over, after the
    /// version-specific prefix of [`Self::fingerprint_preimage`]).
    pub fn body(&self) -> Result<Vec<u8>> {
        let mut out = vec![self.version];
        out.extend_from_slice(&self.created.to_be_bytes());
        match self.version {
            2 | 3 => {
                out.extend_from_slice(&self.legacy_valid_days.unwrap_or(0).to_be_bytes());
                out.push(u8::from(self.algorithm));
                self.params.write_to(&mut out)?;
            }
            4 => {
                out.push(u8::from(self.algorithm));
                self.params.write_to(&mut out)?;
            }
            6 => {
                out.push(u8::from(self.algorithm));
                let mut material = Vec::new();
                self.params.write_to(&mut material)?;
                out.extend_from_slice(
                    &u32::try_from(material.len())
                        .map_err(|_e| serialize_error("key material too long"))?
                        .to_be_bytes(),
                );
                out.extend_from_slice(&material);
            }
            other => {
                return Err(serialize_error(&format!("unsupported key version {other}")));
            }
        }
        Ok(out)
    }

    /// The byte string a fingerprint is the hash of (RFC 9580 §5.5.4).
    ///
    /// - v4: `0x99 || body_len (2 octets) || body`, hash with SHA-1.
    /// - v6: `0x9B || body_len (4 octets) || body`, hash with SHA-256.
    /// - v2/v3: the RSA `n` and `e` octets without MPI headers, hash with MD5.
    ///
    /// Hashing is done by the caller; this crate has no cryptography.
    pub fn fingerprint_preimage(&self) -> Result<Vec<u8>> {
        match (self.version, &self.params) {
            (2 | 3, PublicParams::Rsa { n, e }) => {
                let mut out = n.value().to_vec();
                out.extend_from_slice(e.value());
                Ok(out)
            }
            (4, _) => {
                let body = self.body()?;
                let len = u16::try_from(body.len())
                    .map_err(|_e| serialize_error("key packet too long to fingerprint"))?;
                let mut out = vec![0x99];
                out.extend_from_slice(&len.to_be_bytes());
                out.extend_from_slice(&body);
                Ok(out)
            }
            (6, _) => {
                let body = self.body()?;
                let len = u32::try_from(body.len())
                    .map_err(|_e| serialize_error("key packet too long to fingerprint"))?;
                let mut out = vec![0x9B];
                out.extend_from_slice(&len.to_be_bytes());
                out.extend_from_slice(&body);
                Ok(out)
            }
            _ => Err(serialize_error("no fingerprint for this key version")),
        }
    }

    /// Preimage of the key in signature hashes: identical to the fingerprint preimage for v4
    /// and v6 (RFC 9580 §5.2.4).
    pub fn signature_preimage(&self) -> Result<Vec<u8>> {
        self.fingerprint_preimage()
    }
}

/// The 8-octet Key ID derived from a fingerprint: the last 8 octets of a v4 (20-octet)
/// fingerprint, the first 8 of a v6 (32-octet) one. `None` for other versions or lengths.
#[must_use]
pub fn key_id_from_fingerprint(version: u8, fingerprint: &[u8]) -> Option<[u8; 8]> {
    let slice = match (version, fingerprint.len()) {
        (4, 20) => fingerprint.get(12..)?,
        (6, 32) => fingerprint.get(..8)?,
        _ => return None,
    };
    <[u8; 8]>::try_from(slice).ok()
}

/// Secret key material of a secret-key or secret-subkey packet.
///
/// Integers are stored as minimal big-endian octets (no MPI header), so a `GnuPG` `EdDSA` seed
/// written as a fixed 256-bit MPI with a leading zero octet is read tolerantly and re-written
/// in the minimal form. All plain variants live in `Zeroizing` buffers.
#[derive(Clone, PartialEq, Eq)]
pub enum SecretKeyMaterial {
    /// RSA private exponent `d`, primes `p` and `q` and `u = p^-1 mod q`.
    Rsa {
        d: Zeroizing<Vec<u8>>,
        p: Zeroizing<Vec<u8>>,
        q: Zeroizing<Vec<u8>>,
        u: Zeroizing<Vec<u8>>,
    },
    /// Single secret MPI: DSA/ElGamal `x`, or the ECDSA, `EdDSA`-legacy and ECDH scalar.
    Mpi(Zeroizing<Vec<u8>>),
    /// Fixed-size native secret of Ed25519, X25519 (32), Ed448 (57) or X448 (56).
    Octets(Zeroizing<Vec<u8>>),
    /// Passphrase-protected (or otherwise s2k-protected) secret: every octet that follows the
    /// public part, beginning with the s2k usage octet, kept verbatim for round trip. Decrypting
    /// it is the caller's business.
    Encrypted(Vec<u8>),
}

/// Names the variant only: `{:?}` of a key, certificate or error must never print secrets.
impl std::fmt::Debug for SecretKeyMaterial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Rsa { .. } => "SecretKeyMaterial::Rsa(<redacted>)",
            Self::Mpi(_) => "SecretKeyMaterial::Mpi(<redacted>)",
            Self::Octets(_) => "SecretKeyMaterial::Octets(<redacted>)",
            Self::Encrypted(_) => "SecretKeyMaterial::Encrypted(<redacted>)",
        })
    }
}

impl SecretKeyMaterial {
    /// Upper bound of the serialized size, used to size output buffers once so that a
    /// `Zeroizing` buffer never reallocates (a reallocation would leave an unwiped copy).
    pub(super) fn serialized_len_bound(&self) -> usize {
        match self {
            Self::Rsa { d, p, q, u } => d
                .len()
                .saturating_add(p.len())
                .saturating_add(q.len())
                .saturating_add(u.len())
                .saturating_add(8),
            Self::Mpi(value) => value.len().saturating_add(2),
            Self::Octets(value) => value.len(),
            Self::Encrypted(raw) => raw.len(),
        }
    }

    /// True for [`Self::Encrypted`].
    #[must_use]
    pub const fn is_encrypted(&self) -> bool {
        matches!(self, Self::Encrypted(_))
    }

    /// Octets following the s2k usage octet of an unprotected key (without checksum).
    fn write_plain(&self, out: &mut Vec<u8>) -> Result<()> {
        match self {
            Self::Rsa { d, p, q, u } => {
                for value in [d, p, q, u] {
                    write_minimal_mpi(out, value)?;
                }
            }
            Self::Mpi(value) => write_minimal_mpi(out, value)?,
            Self::Octets(value) => out.extend_from_slice(value),
            Self::Encrypted(_) => return Err(serialize_error("secret key is encrypted")),
        }
        Ok(())
    }

    fn parse_plain(params: &PublicParams, reader: &mut Reader<'_>) -> Result<Self> {
        let secret_mpi = |reader: &mut Reader<'_>| -> Result<Zeroizing<Vec<u8>>> {
            let bits = reader.u16()?;
            let raw = reader.take(usize::from(bits).div_ceil(8))?;
            Ok(Zeroizing::new(strip_leading_zeros(raw).to_vec()))
        };
        let octets = |reader: &mut Reader<'_>, len: usize| -> Result<Self> {
            Ok(Self::Octets(Zeroizing::new(reader.take(len)?.to_vec())))
        };
        let material = match params {
            PublicParams::Rsa { .. } => Self::Rsa {
                d: secret_mpi(reader)?,
                p: secret_mpi(reader)?,
                q: secret_mpi(reader)?,
                u: secret_mpi(reader)?,
            },
            PublicParams::Dsa { .. }
            | PublicParams::Elgamal { .. }
            | PublicParams::Ecdsa { .. }
            | PublicParams::EddsaLegacy { .. }
            | PublicParams::Ecdh { .. } => Self::Mpi(secret_mpi(reader)?),
            PublicParams::Ed25519 { .. } | PublicParams::X25519 { .. } => octets(reader, 32)?,
            PublicParams::Ed448 { .. } => octets(reader, 57)?,
            PublicParams::X448 { .. } => octets(reader, 56)?,
            PublicParams::Unknown { .. } => {
                return Err(malformed(
                    "cannot read an unprotected secret of an unknown algorithm",
                ));
            }
        };
        Ok(material)
    }
}

/// Sum of octets modulo 2^16: the checksum of an unprotected v4 secret (RFC 4880 §5.5.3).
fn secret_checksum(data: &[u8]) -> u16 {
    data.iter()
        .fold(0_u16, |sum, byte| sum.wrapping_add(u16::from(*byte)))
}

/// A key packet as it appears in a certificate: the public part, plus the secret part when the
/// packet is a secret-key / secret-subkey packet. Whether it is a primary key or a subkey is
/// the position in the [`Cert`](super::Cert), not a property of the key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Key {
    pub public: PublicKeyPacket,
    pub secret: Option<SecretKeyMaterial>,
}

impl Key {
    /// Parse a public-key / public-subkey packet body.
    pub fn parse_public(body: &[u8]) -> Result<Self> {
        Ok(Self {
            public: PublicKeyPacket::parse(body)?,
            secret: None,
        })
    }

    /// Parse a secret-key / secret-subkey packet body.
    ///
    /// Unprotected secrets (s2k usage 0) are decoded; the v4 two-octet checksum is verified
    /// over the octets as written, so `GnuPG`'s non-minimal `EdDSA` seeds pass. Any other s2k
    /// usage is kept as [`SecretKeyMaterial::Encrypted`].
    pub fn parse_secret(body: &[u8]) -> Result<Self> {
        let mut reader = Reader::new(body);
        let public = PublicKeyPacket::parse_from(&mut reader)?;
        if public.version != 4 && public.version != 6 {
            return Err(malformed("unsupported secret key version"));
        }
        let rest = reader.rest();
        let (usage, data) = rest
            .split_first()
            .ok_or_else(|| malformed("secret key packet has no secret part"))?;
        let secret = if *usage == 0 {
            let payload = if public.version == 4 {
                let split = data
                    .len()
                    .checked_sub(2)
                    .ok_or_else(|| malformed("secret key checksum missing"))?;
                let (payload, stored) = data.split_at(split);
                if stored != secret_checksum(payload).to_be_bytes() {
                    return Err(malformed("invalid secret key checksum"));
                }
                payload
            } else {
                data
            };
            let mut secret_reader = Reader::new(payload);
            let material = SecretKeyMaterial::parse_plain(&public.params, &mut secret_reader)?;
            secret_reader.finish()?;
            material
        } else {
            SecretKeyMaterial::Encrypted(rest.to_vec())
        };
        Ok(Self {
            public,
            secret: Some(secret),
        })
    }

    /// Packet tag for this key as primary (`false`) or subkey (`true`).
    #[must_use]
    pub const fn tag(&self, subkey: bool) -> Tag {
        match (self.secret.is_some(), subkey) {
            (false, false) => Tag::PublicKey,
            (true, false) => Tag::SecretKey,
            (false, true) => Tag::PublicSubkey,
            (true, true) => Tag::SecretSubkey,
        }
    }

    /// Serialize the packet body, secret part included; `Zeroizing` since it may be plain.
    pub fn body(&self) -> Result<Zeroizing<Vec<u8>>> {
        let public = self.public.body()?;
        let capacity = public.len().saturating_add(
            self.secret
                .as_ref()
                .map_or(0, |secret| secret.serialized_len_bound().saturating_add(3)),
        );
        let mut out = Zeroizing::new(Vec::with_capacity(capacity));
        out.extend_from_slice(&public);
        match &self.secret {
            None => {}
            Some(SecretKeyMaterial::Encrypted(raw)) => out.extend_from_slice(raw),
            Some(plain) => {
                out.push(0);
                let start = out.len();
                plain.write_plain(&mut out)?;
                if self.public.version == 4 {
                    let checksum = secret_checksum(out.get(start..).unwrap_or_default());
                    out.extend_from_slice(&checksum.to_be_bytes());
                }
            }
        }
        Ok(out)
    }

    /// Copy without the secret part.
    #[must_use]
    pub fn to_public(&self) -> Self {
        Self {
            public: self.public.clone(),
            secret: None,
        }
    }

    /// True if the packet carries any secret part, protected or not.
    #[must_use]
    pub const fn is_secret(&self) -> bool {
        self.secret.is_some()
    }

    /// True if the secret part exists and is protected by a passphrase.
    #[must_use]
    pub fn is_encrypted(&self) -> bool {
        self.secret
            .as_ref()
            .is_some_and(SecretKeyMaterial::is_encrypted)
    }
}
