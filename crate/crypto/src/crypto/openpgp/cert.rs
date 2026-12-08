//! Certificate validity policy: which components of a transferable key may be trusted.
//!
//! A certificate is untrusted input. Subkeys, expirations and revocations only count when a
//! signature that verifies against the primary key says so; anything grafted on without such a
//! signature is ignored.

use cosmian_kms_client_utils::openpgp_format::{
    Cert, KeyFlags, PublicKeyPacket, Signature, SignatureType, Subkey,
};

use super::{
    keys::{fingerprint, key_id, now_secs, verify_revocation, verify_signature},
    message::supports_recipient,
};
use crate::{crypto_bail, error::CryptoError};

/// Whether a component created at `created_at` is past the Key Expiration Time of its
/// self-signature `sig` (RFC 9580 Section 5.2.3.13: absent or zero means it never expires).
fn is_expired(created_at: u32, sig: &Signature) -> bool {
    sig.key_expiration().is_some_and(|validity| {
        validity != 0 && u64::from(created_at) + u64::from(validity) <= now_secs()
    })
}

/// Most signatures of one kind inspected per certificate component (a user ID, a subkey, the
/// direct-key signatures). A certificate is untrusted and every inspected signature may cost a
/// public-key operation, so the work of one call is bounded; a genuine component carries one or
/// two signatures by the primary key.
const MAX_SIGNATURES_PER_COMPONENT: usize = 8;

/// Most embedded Primary Key Binding signatures inspected per subkey binding (a genuine one has
/// exactly one).
const MAX_EMBEDDED_PER_BINDING: usize = 2;

/// Most User IDs inspected per certificate.
const MAX_USER_IDS: usize = 16;

/// Identity of a signing key, to skip signatures that claim another issuer without a
/// public-key operation.
struct Issuer {
    version: u8,
    fingerprint: Vec<u8>,
    key_id: [u8; 8],
}

impl Issuer {
    fn of(key: &PublicKeyPacket) -> Option<Self> {
        Some(Self {
            version: key.version,
            fingerprint: fingerprint(key).ok()?,
            key_id: key_id(key).ok()?,
        })
    }

    /// Whether `sig` does not name another key as its issuer (the subpackets are hints only:
    /// verification still decides).
    fn may_have_signed(&self, sig: &Signature) -> bool {
        let fingerprints = sig.issuer_fingerprints();
        if fingerprints.is_empty() {
            return sig.issuer_key_id().is_none_or(|id| id == self.key_id);
        }
        fingerprints.iter().any(|(version, fingerprint)| {
            *version == self.version && *fingerprint == self.fingerprint.as_slice()
        })
    }
}

/// The `limit` newest signatures of `sigs` that satisfy `keep` and may be by `issuer`.
///
/// Newest first, not packet order: `GnuPG` appends a new self-signature or binding each time an
/// expiry is extended, so the one that counts is the last, not the first.
fn candidates<'s>(
    issuer: Option<&Issuer>,
    sigs: impl IntoIterator<Item = &'s Signature>,
    limit: usize,
    keep: impl Fn(&Signature) -> bool,
) -> std::vec::IntoIter<&'s Signature> {
    let mut selected: Vec<&Signature> = sigs
        .into_iter()
        .filter(|sig| keep(sig) && issuer.is_none_or(|issuer| issuer.may_have_signed(sig)))
        .collect();
    selected.sort_by_key(|sig| std::cmp::Reverse(sig.creation_time()));
    selected.truncate(limit);
    selected.into_iter()
}

/// Subkeys of `cert` that are usable now, paired with the Key Flags of their newest Subkey
/// Binding signature that verifies against the primary key (RFC 9580 Section 10.1.3). A binding
/// that flags the subkey for signing only counts if its embedded Primary Key Binding signature
/// (type 0x19), made by the subkey, also verifies (RFC 9580 Section 5.2.1.8). A subkey is skipped
/// when the primary key revoked it (type 0x28, RFC 9580 Section 5.2.1.12) or when that newest
/// binding's Key Expiration Time is past (RFC 9580 Section 5.2.3.13).
///
/// Only the [`MAX_SIGNATURES_PER_COMPONENT`] newest signatures of each kind that may be by the
/// primary key are inspected per subkey.
pub(super) fn bound_subkeys(cert: &Cert) -> Vec<(&Subkey, KeyFlags)> {
    let primary = &cert.primary.public;
    let primary_issuer = Issuer::of(primary);
    cert.subkeys
        .iter()
        .filter_map(|subkey| {
            let sub = &subkey.key.public;
            let sub_issuer = Issuer::of(sub);
            let binding_data = Cert::subkey_binding_preimage(primary, sub).ok()?;
            let back_data = Cert::primary_key_binding_preimage(primary, sub).ok()?;
            if candidates(
                primary_issuer.as_ref(),
                &subkey.signatures,
                MAX_SIGNATURES_PER_COMPONENT,
                |sig| sig.sig_type() == SignatureType::SubkeyRevocation,
            )
            .any(|sig| verify_revocation(sig, primary, &[&binding_data]))
            {
                return None;
            }
            let binding = candidates(
                primary_issuer.as_ref(),
                &subkey.signatures,
                MAX_SIGNATURES_PER_COMPONENT,
                |sig| sig.sig_type() == SignatureType::SubkeyBinding,
            )
            .filter(|sig| {
                verify_signature(sig, primary, &[&binding_data])
                    && (!sig.key_flags().is_some_and(KeyFlags::can_sign)
                        || candidates(
                            sub_issuer.as_ref(),
                            sig.embedded_signatures(),
                            MAX_EMBEDDED_PER_BINDING,
                            |back| back.sig_type() == SignatureType::PrimaryKeyBinding,
                        )
                        .any(|back| verify_signature(back, sub, &[&back_data])))
            })
            .max_by_key(|sig| sig.creation_time())?;
            (!is_expired(sub.created, binding))
                .then(|| (subkey, binding.key_flags().unwrap_or(KeyFlags(0))))
        })
        .collect()
}

/// Direct-key and User ID self-signatures over the primary key that verify against it (bounded
/// like [`bound_subkeys`]: [`MAX_USER_IDS`] User IDs, [`MAX_SIGNATURES_PER_COMPONENT`] each).
fn primary_self_signatures(cert: &Cert) -> Vec<&Signature> {
    let primary = &cert.primary.public;
    let issuer = Issuer::of(primary);
    let issuer = issuer.as_ref();
    let direct = Cert::direct_key_preimage(primary).ok();
    let direct_sigs = candidates(
        issuer,
        &cert.direct_signatures,
        MAX_SIGNATURES_PER_COMPONENT,
        |sig| sig.sig_type() == SignatureType::DirectKey,
    )
    .filter(|sig| {
        direct
            .as_ref()
            .is_some_and(|data| verify_signature(sig, primary, &[data]))
    });
    let certifications = cert
        .user_ids
        .iter()
        .take(MAX_USER_IDS)
        .flat_map(move |user| {
            let data = Cert::certification_preimage(primary, &user.user_id).ok();
            candidates(
                issuer,
                &user.signatures,
                MAX_SIGNATURES_PER_COMPONENT,
                |sig| {
                    matches!(
                        sig.sig_type(),
                        SignatureType::GenericCertification
                            | SignatureType::PersonaCertification
                            | SignatureType::CasualCertification
                            | SignatureType::PositiveCertification
                    )
                },
            )
            .filter(move |sig| {
                data.as_ref()
                    .is_some_and(|data| verify_signature(sig, primary, &[data]))
            })
            .collect::<Vec<_>>()
        });
    direct_sigs.chain(certifications).collect()
}

/// Errors if the primary key revoked itself (type 0x20, RFC 9580 Section 5.2.1.11) or is past the
/// Key Expiration Time of its newest self-signature (RFC 9580 Section 5.2.3.13): no component of
/// such a certificate may be used.
pub(super) fn check_certificate_valid(cert: &Cert) -> Result<(), CryptoError> {
    let primary = &cert.primary.public;
    let issuer = Issuer::of(primary);
    if let Ok(data) = Cert::direct_key_preimage(primary)
        && candidates(
            issuer.as_ref(),
            &cert.direct_signatures,
            MAX_SIGNATURES_PER_COMPONENT,
            |sig| sig.sig_type() == SignatureType::KeyRevocation,
        )
        .any(|sig| verify_revocation(sig, primary, &[&data]))
    {
        crypto_bail!("OpenPGP certificate is revoked");
    }
    if primary_self_signatures(cert)
        .into_iter()
        .max_by_key(|sig| sig.creation_time())
        .is_some_and(|sig| is_expired(primary.created, sig))
    {
        crypto_bail!("OpenPGP certificate is expired");
    }
    Ok(())
}

/// Whether a self-signature that verifies against the primary key flags it for encryption.
fn primary_key_can_encrypt(cert: &Cert) -> bool {
    primary_self_signatures(cert)
        .into_iter()
        .any(|sig| sig.key_flags().is_some_and(KeyFlags::can_encrypt))
}

/// The key a message must be encrypted to: the first valid bound encryption subkey, else the
/// primary key if a verified self-signature flags it for encryption.
///
/// # Errors
/// If the certificate is revoked or expired, or has no usable encryption-capable key.
pub(super) fn encryption_recipient(cert: &Cert) -> Result<&PublicKeyPacket, CryptoError> {
    check_certificate_valid(cert)?;
    if let Some((subkey, _)) = bound_subkeys(cert)
        .into_iter()
        .find(|(subkey, flags)| flags.can_encrypt() && supports_recipient(&subkey.key.public))
    {
        return Ok(&subkey.key.public);
    }
    if primary_key_can_encrypt(cert) && supports_recipient(&cert.primary.public) {
        return Ok(&cert.primary.public);
    }
    crypto_bail!("OpenPGP certificate has no encryption-capable key")
}
