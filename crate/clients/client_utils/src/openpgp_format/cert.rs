//! Transferable keys (RFC 9580 §10.1), called certificates here: a primary key, its direct-key
//! and revocation signatures, user IDs and user attributes with their certifications, and
//! subkeys with their binding and revocation signatures.
//!
//! Parsing is strict about order (primary key, its signatures, user IDs / attributes, subkeys;
//! each signature belongs to the component right before it) and about packet types: a packet
//! that has no place in a transferable key is an error rather than being skipped, so what is
//! stored is exactly what was verified.

use zeroize::Zeroizing;

use super::{
    OpenPgpFormatError, Result, armor,
    key::{Key, PublicKeyPacket},
    malformed,
    packet::{Packet, Tag, parse_packets, write_packet},
    signature::{Signature, SignatureType},
};

/// Most subkeys accepted in one transferable key. Every subkey binding is re-verified on each use
/// of the certificate, so an attacker-supplied certificate with thousands of subkeys would make
/// each operation cost seconds; real keys carry a handful.
const MAX_SUBKEYS: usize = 128;

/// A user ID packet with the certifications and certification revocations that follow it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserIdBinding {
    /// Raw user ID octets, conventionally UTF-8 (`Name <email>`).
    pub user_id: Vec<u8>,
    pub signatures: Vec<Signature>,
}

/// A user attribute packet (e.g. a photo), kept raw, with its signatures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserAttributeBinding {
    /// Raw packet body; it is part of the signed data (prefix `0xD1`).
    pub data: Vec<u8>,
    pub signatures: Vec<Signature>,
}

/// A subkey with its binding signatures (type `0x18`, plus a `0x19` back-signature embedded
/// for signing subkeys) and subkey revocations (`0x28`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Subkey {
    pub key: Key,
    pub signatures: Vec<Signature>,
}

/// One transferable key.
///
/// Signatures of every component are kept in file order in one list so that nothing is lost on
/// round trip; use [`Signature::sig_type`] to tell bindings from revocations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cert {
    pub primary: Key,
    /// Signatures directly after the primary key: direct-key (`0x1F`) and key revocation
    /// (`0x20`) signatures. See [`Self::revocation_signatures`].
    pub direct_signatures: Vec<Signature>,
    pub user_ids: Vec<UserIdBinding>,
    pub user_attributes: Vec<UserAttributeBinding>,
    pub subkeys: Vec<Subkey>,
}

/// Where the next signature packet attaches.
#[derive(Clone, Copy)]
enum Target {
    Primary,
    UserId(usize),
    UserAttribute(usize),
    Subkey(usize),
}

fn serialize_error(what: &str) -> OpenPgpFormatError {
    OpenPgpFormatError::Serialize(what.to_owned())
}

impl Cert {
    /// Parse an armored or binary input holding exactly one transferable key.
    ///
    /// # Errors
    /// [`OpenPgpFormatError::NoKeyFound`] for an empty input, [`OpenPgpFormatError::MultipleKeys`]
    /// for more than one key, other errors for malformed armor or packets.
    pub fn from_bytes(input: &[u8]) -> Result<Self> {
        let mut certs = Self::parse_many(input)?.into_iter();
        let cert = certs.next().ok_or(OpenPgpFormatError::NoKeyFound)?;
        if certs.next().is_some() {
            return Err(OpenPgpFormatError::MultipleKeys);
        }
        Ok(cert)
    }

    /// Parse every transferable key of an armored (possibly several concatenated blocks) or
    /// binary input.
    pub fn parse_many(input: &[u8]) -> Result<Vec<Self>> {
        let blocks = armor::decode(input)?;
        let binary: Zeroizing<Vec<u8>> = match blocks.as_slice() {
            [single] => single.data.clone(),
            many => {
                // Sized once: a growing `Zeroizing<Vec>` leaves unwiped secret copies behind.
                let mut joined =
                    Zeroizing::new(Vec::with_capacity(many.iter().map(|b| b.data.len()).sum()));
                for block in many {
                    joined.extend_from_slice(&block.data);
                }
                joined
            }
        };
        // RFC 9580 §5.8 / §5.14: Marker and Padding packets MUST be ignored when received.
        let packets: Vec<Packet> = parse_packets(&binary)?
            .into_iter()
            .filter(|p| !matches!(p.tag, Tag::Marker | Tag::Padding))
            .collect();
        let starts: Vec<usize> = packets
            .iter()
            .enumerate()
            .filter(|(_, p)| matches!(p.tag, Tag::PublicKey | Tag::SecretKey))
            .map(|(index, _)| index)
            .collect();
        if packets.is_empty() {
            return Ok(Vec::new());
        }
        if starts.first() != Some(&0) {
            return Err(OpenPgpFormatError::NotAKey);
        }
        let ends = starts.iter().skip(1).copied().chain([packets.len()]);
        starts
            .iter()
            .copied()
            .zip(ends)
            .map(|(start, end)| {
                Self::from_packets(
                    packets
                        .get(start..end)
                        .ok_or_else(|| malformed("packet range"))?,
                )
            })
            .collect()
    }

    /// Build a certificate from the packets of exactly one transferable key.
    pub fn from_packets(packets: &[Packet]) -> Result<Self> {
        let mut iter = packets.iter();
        let first = iter.next().ok_or(OpenPgpFormatError::NoKeyFound)?;
        let mut cert = Self {
            primary: match first.tag {
                Tag::PublicKey => Key::parse_public(&first.body)?,
                Tag::SecretKey => Key::parse_secret(&first.body)?,
                _ => return Err(OpenPgpFormatError::NotAKey),
            },
            direct_signatures: Vec::new(),
            user_ids: Vec::new(),
            user_attributes: Vec::new(),
            subkeys: Vec::new(),
        };
        let mut target = Target::Primary;
        for packet in iter {
            match packet.tag {
                Tag::Signature => {
                    // RFC 9580 §5.2: a signature version we do not implement (v3 from legacy
                    // keyrings) is ignored, not fatal: it could never verify under our policy.
                    if !matches!(packet.body.first(), Some(4 | 6)) {
                        continue;
                    }
                    let signature = Signature::parse(&packet.body)?;
                    cert.signatures_mut(target)
                        .ok_or_else(|| malformed("signature without a component"))?
                        .push(signature);
                }
                Tag::UserId | Tag::UserAttribute => {
                    if !cert.subkeys.is_empty() {
                        return Err(malformed("user ID after a subkey"));
                    }
                    if packet.tag == Tag::UserId {
                        cert.user_ids.push(UserIdBinding {
                            user_id: packet.body.to_vec(),
                            signatures: Vec::new(),
                        });
                        target = Target::UserId(cert.user_ids.len() - 1);
                    } else {
                        cert.user_attributes.push(UserAttributeBinding {
                            data: packet.body.to_vec(),
                            signatures: Vec::new(),
                        });
                        target = Target::UserAttribute(cert.user_attributes.len() - 1);
                    }
                }
                Tag::PublicSubkey | Tag::SecretSubkey => {
                    if cert.subkeys.len() >= MAX_SUBKEYS {
                        return Err(malformed("too many subkeys"));
                    }
                    let key = if packet.tag == Tag::SecretSubkey {
                        Key::parse_secret(&packet.body)?
                    } else {
                        Key::parse_public(&packet.body)?
                    };
                    cert.subkeys.push(Subkey {
                        key,
                        signatures: Vec::new(),
                    });
                    target = Target::Subkey(cert.subkeys.len() - 1);
                }
                Tag::PublicKey | Tag::SecretKey => return Err(OpenPgpFormatError::MultipleKeys),
                Tag::Marker | Tag::Padding => {}
                _ => return Err(malformed("unexpected packet in a transferable key")),
            }
        }
        Ok(cert)
    }

    fn signatures_mut(&mut self, target: Target) -> Option<&mut Vec<Signature>> {
        match target {
            Target::Primary => Some(&mut self.direct_signatures),
            Target::UserId(i) => self.user_ids.get_mut(i).map(|u| &mut u.signatures),
            Target::UserAttribute(i) => self.user_attributes.get_mut(i).map(|u| &mut u.signatures),
            Target::Subkey(i) => self.subkeys.get_mut(i).map(|s| &mut s.signatures),
        }
    }

    /// Append the canonical binary form: primary, its signatures, user IDs, user attributes,
    /// then subkeys, each followed by its signatures, all with new-format headers.
    pub fn write_to(&self, out: &mut Vec<u8>) -> Result<()> {
        let write_key = |out: &mut Vec<u8>, key: &Key, subkey: bool| -> Result<()> {
            write_packet(out, key.tag(subkey), &key.body()?)
        };
        let write_signatures = |out: &mut Vec<u8>, signatures: &[Signature]| -> Result<()> {
            signatures.iter().try_for_each(|s| s.write_to(out))
        };
        write_key(out, &self.primary, false)?;
        write_signatures(out, &self.direct_signatures)?;
        for user in &self.user_ids {
            write_packet(out, Tag::UserId, &user.user_id)?;
            write_signatures(out, &user.signatures)?;
        }
        for attribute in &self.user_attributes {
            write_packet(out, Tag::UserAttribute, &attribute.data)?;
            write_signatures(out, &attribute.signatures)?;
        }
        for subkey in &self.subkeys {
            write_key(out, &subkey.key, true)?;
            write_signatures(out, &subkey.signatures)?;
        }
        Ok(())
    }

    /// Canonical binary packets. `Zeroizing` since a secret key serializes its secret part.
    pub fn to_binary(&self) -> Result<Zeroizing<Vec<u8>>> {
        // Size the buffer once: a growing `Zeroizing<Vec>` leaves unwiped secret copies behind.
        let capacity = if self.has_secret() {
            let mut public = Vec::new();
            self.to_public().write_to(&mut public)?;
            self.keys().fold(public.len(), |total, key| {
                total.saturating_add(
                    key.secret
                        .as_ref()
                        .map_or(0, |s| s.serialized_len_bound().saturating_add(8)),
                )
            })
        } else {
            0
        };
        let mut out = Zeroizing::new(Vec::with_capacity(capacity));
        self.write_to(&mut out)?;
        Ok(out)
    }

    /// Armored form (`PRIVATE KEY BLOCK` if any key carries a secret, else `PUBLIC KEY BLOCK`).
    pub fn to_armored(&self) -> Result<Zeroizing<String>> {
        let kind = if self.has_secret() {
            armor::ArmorKind::PrivateKey
        } else {
            armor::ArmorKind::PublicKey
        };
        Ok(Zeroizing::new(armor::encode(kind, &self.to_binary()?, &[])))
    }

    /// Copy of the certificate with every secret-key packet turned into its public form.
    #[must_use]
    pub fn to_public(&self) -> Self {
        Self {
            primary: self.primary.to_public(),
            direct_signatures: self.direct_signatures.clone(),
            user_ids: self.user_ids.clone(),
            user_attributes: self.user_attributes.clone(),
            subkeys: self
                .subkeys
                .iter()
                .map(|s| Subkey {
                    key: s.key.to_public(),
                    signatures: s.signatures.clone(),
                })
                .collect(),
        }
    }

    /// Primary key followed by the subkeys.
    pub fn keys(&self) -> impl Iterator<Item = &Key> {
        std::iter::once(&self.primary).chain(self.subkeys.iter().map(|s| &s.key))
    }

    /// True if the primary key or any subkey carries secret material.
    #[must_use]
    pub fn has_secret(&self) -> bool {
        self.keys().any(Key::is_secret)
    }

    /// True if any secret part is passphrase-protected.
    #[must_use]
    pub fn is_encrypted(&self) -> bool {
        self.keys().any(Key::is_encrypted)
    }

    /// Key revocation signatures (type `0x20`) found right after the primary key.
    pub fn revocation_signatures(&self) -> impl Iterator<Item = &Signature> {
        self.direct_signatures
            .iter()
            .filter(|s| s.sig_type() == SignatureType::KeyRevocation)
    }

    /// Data a key revocation (`0x20`) or direct-key (`0x1F`) signature over `primary` is
    /// computed over: the key preimage alone.
    pub fn direct_key_preimage(primary: &PublicKeyPacket) -> Result<Vec<u8>> {
        primary.signature_preimage()
    }

    /// Data a certification (`0x10`–`0x13`) or certification revocation (`0x30`) is computed
    /// over: primary key preimage, `0xB4`, 4-octet user ID length, user ID (RFC 9580 §5.2.4).
    /// The user ID framing is the same for v4 and v6 signatures; the key prefix differs
    /// (`0x99`/2 octets for v4 keys, `0x9B`/4 octets for v6 keys) and comes from the key.
    pub fn certification_preimage(primary: &PublicKeyPacket, user_id: &[u8]) -> Result<Vec<u8>> {
        framed_component(primary, 0xB4, user_id)
    }

    /// Like [`Self::certification_preimage`] for a user attribute packet (prefix `0xD1`).
    pub fn user_attribute_preimage(primary: &PublicKeyPacket, attribute: &[u8]) -> Result<Vec<u8>> {
        framed_component(primary, 0xD1, attribute)
    }

    /// Data a subkey binding (`0x18`) or subkey revocation (`0x28`) is computed over: primary
    /// key preimage followed by the subkey preimage.
    pub fn subkey_binding_preimage(
        primary: &PublicKeyPacket,
        subkey: &PublicKeyPacket,
    ) -> Result<Vec<u8>> {
        let mut out = primary.signature_preimage()?;
        out.extend_from_slice(&subkey.signature_preimage()?);
        Ok(out)
    }

    /// Data a primary key binding (`0x19`, the back-signature of a signing subkey) is computed
    /// over. RFC 9580 §5.2.4 defines it as for a subkey binding: primary key then subkey.
    pub fn primary_key_binding_preimage(
        primary: &PublicKeyPacket,
        subkey: &PublicKeyPacket,
    ) -> Result<Vec<u8>> {
        Self::subkey_binding_preimage(primary, subkey)
    }
}

fn framed_component(primary: &PublicKeyPacket, prefix: u8, data: &[u8]) -> Result<Vec<u8>> {
    let mut out = primary.signature_preimage()?;
    out.push(prefix);
    out.extend_from_slice(
        &u32::try_from(data.len())
            .map_err(|_e| serialize_error("component too long to sign"))?
            .to_be_bytes(),
    );
    out.extend_from_slice(data);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;
    use crate::openpgp_format::{
        armor::{ArmorKind, decode},
        key::{PublicKeyAlgorithm, PublicParams, SecretKeyMaterial},
        signature::{KeyFlags, SubpacketValue},
    };

    fn fixture(name: &str) -> Vec<u8> {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../crypto/src/crypto/openpgp/fixtures")
            .join(name);
        std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
    }

    fn key_fixtures() -> Vec<(String, Vec<u8>)> {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../crypto/src/crypto/openpgp/fixtures");
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .expect("fixtures dir")
            .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
            .filter(|name| name.rsplit('.').next() == Some("asc"))
            .collect();
        names.sort();
        names
            .into_iter()
            .map(|n| (n.clone(), fixture(&n)))
            .collect()
    }

    /// RFC 9580 §10.1.1: a v6 certificate may end with Padding; a Marker may appear anywhere.
    #[test]
    fn marker_and_padding_packets_are_ignored() {
        let original = Cert::from_bytes(&fixture("rpgp_v6_secret.asc")).expect("parse");
        let mut input = Vec::new();
        write_packet(&mut input, Tag::Marker, b"PGP").expect("marker");
        input.extend_from_slice(&original.to_binary().expect("binary"));
        write_packet(&mut input, Tag::Padding, &[0x55; 32]).expect("padding");
        assert_eq!(Cert::from_bytes(&input).expect("padded cert"), original);
    }

    /// A certificate with an absurd number of subkeys is refused instead of costing seconds per use.
    #[test]
    fn too_many_subkeys_are_rejected() {
        let original = Cert::from_bytes(&fixture("rpgp_ed25519_public.asc")).expect("parse");
        let packets = parse_packets(&original.to_binary().expect("binary")).expect("packets");
        let subkey_start = packets
            .iter()
            .position(|p| p.tag == Tag::PublicSubkey)
            .expect("subkey");
        let mut flooded: Vec<Packet> = packets.iter().take(subkey_start).cloned().collect();
        for _ in 0..=MAX_SUBKEYS {
            flooded.extend(packets.iter().skip(subkey_start).cloned());
        }
        Cert::from_packets(&flooded).expect_err("subkey flood must be rejected");
        let kept: Vec<Packet> = packets.iter().take(subkey_start).cloned().collect();
        Cert::from_packets(&kept).expect("key without subkeys parses");
    }

    /// A legacy v3 signature inside the transferable key is dropped instead of rejecting the key.
    #[test]
    fn v3_signature_is_ignored_not_fatal() {
        let original = Cert::from_bytes(&fixture("rpgp_ed25519_public.asc")).expect("parse");
        let mut packets = parse_packets(&original.to_binary().expect("binary")).expect("packets");
        let mut v3_body = vec![3_u8, 5, 0x13];
        v3_body.extend_from_slice(&[0_u8; 20]);
        packets.insert(
            1,
            Packet {
                tag: Tag::Signature,
                body: v3_body.into(),
            },
        );
        let cert = Cert::from_packets(&packets).expect("v3 signature must not reject the key");
        assert_eq!(
            cert.to_binary().expect("binary").as_slice(),
            original.to_binary().expect("binary").as_slice()
        );
    }

    #[test]
    fn every_fixture_key_parses_and_round_trips() {
        let fixtures = key_fixtures();
        assert!(fixtures.len() > 15);
        for (name, input) in fixtures {
            let certs = Cert::parse_many(&input).unwrap_or_else(|e| panic!("{name}: {e}"));
            assert!(!certs.is_empty(), "{name}");
            for cert in certs {
                let binary = cert.to_binary().expect("serialize");
                let reparsed = Cert::from_bytes(&binary).unwrap_or_else(|e| panic!("{name}: {e}"));
                assert_eq!(reparsed, cert, "{name}: parse/serialize/parse");
                assert_eq!(
                    *reparsed.to_binary().expect("again"),
                    *binary,
                    "{name}: stable"
                );

                let armored = cert.to_armored().expect("armor");
                // Only rPGP output is canonical; GnuPG writes old-format headers and fixed-width MPIs.
                if (name.starts_with("rpgp_") || name.starts_with("test_openpgp_"))
                    && let [block] = decode(&input).expect("dearmor input").as_slice()
                {
                    assert_eq!(*block.data, *binary, "{name}: byte-exact re-serialization");
                }
                let blocks = decode(armored.as_bytes()).expect("dearmor");
                assert_eq!(blocks.len(), 1);
                assert_eq!(*blocks[0].data, *binary, "{name}: armored packets");
                assert_eq!(Cert::from_bytes(armored.as_bytes()).expect("armored"), cert);

                let public = cert.to_public();
                assert!(!public.has_secret());
                assert_eq!(public.primary.public, cert.primary.public);
                let public_armor = public.to_armored().expect("public armor");
                assert!(public_armor.starts_with("-----BEGIN PGP PUBLIC KEY BLOCK-----"));
            }
        }
    }

    #[test]
    fn v4_ed25519_legacy_key_with_ecdh_subkey() {
        let cert = Cert::from_bytes(&fixture("rpgp_ed25519_secret.asc")).expect("parse");
        assert_eq!(cert.primary.public.version, 4);
        assert_eq!(
            cert.primary.public.algorithm,
            PublicKeyAlgorithm::EddsaLegacy
        );
        assert!(matches!(
            &cert.primary.secret,
            Some(SecretKeyMaterial::Mpi(scalar)) if scalar.len() <= 32 && !scalar.is_empty()
        ));
        assert!(!cert.is_encrypted() && cert.has_secret());
        let subkey = cert.subkeys.first().expect("subkey");
        let PublicParams::Ecdh { oid, kdf_hash, .. } = &subkey.key.public.params else {
            panic!("expected ECDH subkey")
        };
        assert_eq!(oid.first(), Some(&0x2B));
        assert_eq!(u8::from(*kdf_hash), 8);

        let preimage = cert
            .primary
            .public
            .fingerprint_preimage()
            .expect("preimage");
        assert_eq!(preimage.first(), Some(&0x99));
        let body = cert.primary.public.body().expect("body");
        assert_eq!(
            preimage.get(1..3),
            Some(
                u16::try_from(body.len())
                    .expect("len")
                    .to_be_bytes()
                    .as_slice()
            )
        );

        let user = cert.user_ids.first().expect("user id");
        let certification = user.signatures.first().expect("certification");
        assert_eq!(certification.version(), 4);
        assert!(certification.key_flags().is_some_and(KeyFlags::can_certify));
        assert!(certification.creation_time().is_some());
        assert!(!certification.has_unknown_critical_subpacket());
        assert_ne!(certification.issuer_fingerprints().len(), 0);
        let binding = subkey.signatures.first().expect("binding");
        assert_eq!(binding.sig_type(), SignatureType::SubkeyBinding);
        assert!(binding.key_flags().is_some_and(KeyFlags::can_encrypt));
        let preimage =
            Cert::certification_preimage(&cert.primary.public, &user.user_id).expect("cert");
        assert!(preimage.ends_with(&user.user_id));
    }

    #[test]
    fn rsa_key_has_rsa_secret_and_public_mpis() {
        let cert = Cert::from_bytes(&fixture("rpgp_rsa2048_secret.asc")).expect("parse");
        let PublicParams::Rsa { n, e } = &cert.primary.public.params else {
            panic!("expected RSA")
        };
        assert_eq!(n.bits(), 2048);
        assert!(e.bits() > 1);
        assert!(matches!(
            cert.primary.secret,
            Some(SecretKeyMaterial::Rsa { .. })
        ));
        let public = Cert::from_bytes(&fixture("rpgp_rsa2048_public.asc")).expect("public");
        assert!(!public.has_secret());
        assert_eq!(public.primary.public, cert.primary.public);
    }

    #[test]
    fn v6_key_uses_native_octets_and_v6_framing() {
        let cert = Cert::from_bytes(&fixture("rpgp_v6_secret.asc")).expect("parse");
        assert_eq!(cert.primary.public.version, 6);
        assert!(matches!(
            cert.primary.public.params,
            PublicParams::Ed25519 { .. }
        ));
        assert!(matches!(
            &cert.primary.secret,
            Some(SecretKeyMaterial::Octets(octets)) if octets.len() == 32
        ));
        let subkey = cert.subkeys.first().expect("subkey");
        assert!(matches!(
            subkey.key.public.params,
            PublicParams::X25519 { .. }
        ));
        let preimage = cert
            .primary
            .public
            .fingerprint_preimage()
            .expect("preimage");
        assert_eq!(preimage.first(), Some(&0x9B));
        let signature = cert
            .direct_signatures
            .first()
            .or_else(|| cert.user_ids.first().and_then(|u| u.signatures.first()))
            .expect("a signature");
        assert_eq!(signature.version(), 6);
        assert_ne!(signature.salt().len(), 0);
        let trailer = signature.hashed_trailer();
        assert_eq!(
            trailer.get(trailer.len() - 6..trailer.len() - 4),
            Some([6, 0xFF].as_slice())
        );
    }

    #[test]
    fn revocation_expiration_and_back_signatures_are_read() {
        let revoked = Cert::from_bytes(&fixture(
            "test_openpgp_refuses_revoked_or_expired_certificate_revoked.asc",
        ))
        .expect("revoked");
        assert!(revoked.revocation_signatures().count() > 0);

        let expired = Cert::from_bytes(&fixture(
            "test_openpgp_refuses_revoked_or_expired_certificate_expired.asc",
        ))
        .expect("expired");
        let has_expiration = expired
            .user_ids
            .iter()
            .flat_map(|u| &u.signatures)
            .chain(&expired.direct_signatures)
            .any(|s| s.key_expiration().is_some());
        assert!(has_expiration);

        let subkey_revoked = Cert::from_bytes(&fixture(
            "test_openpgp_encrypt_skips_revoked_subkey_public.asc",
        ))
        .expect("subkey revoked");
        assert!(
            subkey_revoked
                .subkeys
                .iter()
                .flat_map(|s| &s.signatures)
                .any(|s| s.sig_type() == SignatureType::SubkeyRevocation)
        );

        let verify = Cert::from_bytes(&fixture(
            "test_openpgp_verify_rejects_revoked_signing_subkey_public_valid.asc",
        ))
        .expect("signing subkey");
        let back_signature = verify
            .subkeys
            .iter()
            .flat_map(|s| &s.signatures)
            .filter(|s| s.sig_type() == SignatureType::SubkeyBinding)
            .flat_map(|s| s.embedded_signatures())
            .next()
            .expect("embedded back-signature");
        assert_eq!(back_signature.sig_type(), SignatureType::PrimaryKeyBinding);
        assert!(verify.subkeys.iter().any(|s| {
            s.signatures
                .iter()
                .any(|sig| sig.key_flags().is_some_and(KeyFlags::can_sign))
        }));
        // Subpacket kinds are typed, not raw.
        assert!(
            back_signature
                .hashed_area()
                .packets()
                .iter()
                .any(|p| matches!(p.value, SubpacketValue::CreationTime(_)))
        );
    }

    #[test]
    fn tampered_armor_crc_is_ignored() {
        let armored = String::from_utf8(fixture("rpgp_ed25519_public.asc")).expect("utf8");
        let crc_line = armored
            .lines()
            .rev()
            .find(|l| l.starts_with('='))
            .expect("crc");
        // RFC 9580 §6.1: an object whose CRC-24 does not match MUST NOT be rejected.
        let tampered = armored.replace(crc_line, "=AAAA");
        assert_eq!(
            Cert::from_bytes(tampered.as_bytes()).expect("tampered crc"),
            Cert::from_bytes(armored.as_bytes()).expect("original")
        );
        let blocks = decode(armored.as_bytes()).expect("original");
        assert_eq!(blocks[0].kind, Some(ArmorKind::PublicKey));
    }

    #[test]
    fn input_cardinality_is_enforced() {
        let a = fixture("rpgp_ed25519_public.asc");
        let b = fixture("rpgp_rsa2048_public.asc");
        let both = [a.as_slice(), b.as_slice()].concat();
        assert!(matches!(
            Cert::from_bytes(&both),
            Err(OpenPgpFormatError::MultipleKeys)
        ));
        assert_eq!(Cert::parse_many(&both).expect("many").len(), 2);
        assert!(matches!(
            Cert::from_bytes(b""),
            Err(OpenPgpFormatError::NoKeyFound)
        ));
        let message = fixture("rpgp_ed25519_sig.pgp");
        assert!(matches!(
            Cert::from_bytes(&message),
            Err(OpenPgpFormatError::NotAKey)
        ));
    }

    #[test]
    fn order_and_packet_types_are_strict() {
        let cert = Cert::from_bytes(&fixture("rpgp_ed25519_secret.asc")).expect("parse");
        let mut packets = parse_packets(&cert.to_binary().expect("binary")).expect("packets");
        // A subkey followed by a user ID is out of order.
        packets.push(Packet {
            tag: Tag::UserId,
            body: Zeroizing::new(b"late".to_vec()),
        });
        Cert::from_packets(&packets).expect_err("must fail");
        packets.pop();
        packets.push(Packet {
            tag: Tag::Literal,
            body: Zeroizing::new(Vec::new()),
        });
        Cert::from_packets(&packets).expect_err("must fail");
    }

    #[test]
    fn mutated_and_truncated_keys_never_panic() {
        let binary = Cert::from_bytes(&fixture("rpgp_ed25519_secret.asc"))
            .expect("parse")
            .to_binary()
            .expect("binary");
        for end in 0..binary.len() {
            drop(Cert::from_bytes(binary.get(..end).expect("prefix")));
        }
        for position in 0..binary.len() {
            for flip in [0x01_u8, 0x80, 0xFF] {
                let mut mutated = binary.to_vec();
                if let Some(byte) = mutated.get_mut(position) {
                    *byte ^= flip;
                }
                drop(Cert::from_bytes(&mutated));
            }
        }
        let armored = fixture("rpgp_ed25519_secret.asc");
        for end in 0..armored.len() {
            drop(Cert::from_bytes(armored.get(..end).expect("prefix")));
        }
    }

    /// Throwaway unprotected key generated by `gpg --generate-key` (Ed25519 + Cv25519) whose
    /// Ed25519 secret seed starts with `0x00`: written as a fixed 256-bit MPI, which the `pgp`
    /// crate rejects with "Invalid checksum".
    const GNUPG_ZERO_LEADING_SEED_KEY: &str = "-----BEGIN PGP PRIVATE KEY BLOCK-----

lFgEass3hRYJKwYBBAHaRw8BAQdAOtB8Rsg/AZkACuCUCiD2/xX9msbxi38ZKCwR
4s+PA+cAAQAARRKjMh25F9GYJBCoen099AwFrVlzeRS5bv6G4SzYjQ27tCBBcm1v
cmVkIE1zZyA8YXJtbXNnQGV4YW1wbGUuY29tPoiNBBMWCgA2FiEEccrzOfVMWny8
ZXiBjulhk6iSsoMFAmrLN4UCGwMECwkIBwQVCgkIBRYCAwEAAh4FAheAAAoJEI7p
YZOokrKD5akA+Pnp7lhryyFWgWJRFO0JtenblOy5QEtBM3DpQF7sSB4A/3D9I5E4
g1CjSXvQxMMnRQ0fwjhjDFLqGh2Ed5/Z6UECnF0Eass3hRIKKwYBBAGXVQEFAQEH
QLbUyk6t5Ul9xXvhKZQ5jJpArQ7Xf3XbUzNtmRVCeAxvAwEIBwAA/1sOp6ag/ww9
IoDA83ilVGh3rg1DbDRAMHvoEiWkoESQDwKIeAQYFgoAIBYhBHHK8zn1TFp8vGV4
gY7pYZOokrKDBQJqyzeFAhsMAAoJEI7pYZOokrKDypkA/1GgKGcbLqTc3vC5pfT9
M73zV2d+NOpr605ISWoRqI8HAQCr97MpnhSiZXMp+dLpexLGbf8bkXlc72gir6jv
xismDg==
=mGIF
-----END PGP PRIVATE KEY BLOCK-----
";

    #[test]
    fn gnupg_zero_leading_eddsa_seed_is_read_and_rewritten_minimal() {
        let cert = Cert::from_bytes(GNUPG_ZERO_LEADING_SEED_KEY.as_bytes()).expect("parse");
        let Some(SecretKeyMaterial::Mpi(seed)) = &cert.primary.secret else {
            panic!("expected an unprotected EdDSA secret")
        };
        // 32 octets on the wire, 31 once the leading zero is dropped.
        assert_eq!(seed.len(), 31);

        let binary = cert.to_binary().expect("binary");
        let reparsed = Cert::from_bytes(&binary).expect("minimal form parses");
        assert_eq!(reparsed, cert);
        // The re-serialized secret MPI header says 247 bits.
        let body = cert.primary.body().expect("body");
        let seed_header = body.len() - 2 - 31 - 2;
        assert_eq!(
            body.get(seed_header..seed_header + 2),
            Some([0x00, 0xF7].as_slice())
        );
        // Idempotent.
        assert_eq!(*reparsed.to_binary().expect("again"), *binary);
    }

    #[test]
    fn corrupted_secret_checksum_is_rejected() {
        let cert = Cert::from_bytes(GNUPG_ZERO_LEADING_SEED_KEY.as_bytes()).expect("parse");
        let mut body = cert.primary.body().expect("body").to_vec();
        let last = body.last_mut().expect("checksum");
        *last ^= 0xFF;
        Key::parse_secret(&body).expect_err("must fail");
    }
}
