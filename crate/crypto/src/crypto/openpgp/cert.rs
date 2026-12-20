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

/// Whether [`candidates`] with the per-component cap leaves some of `sigs` uninspected.
fn over_cap<'s>(
    issuer: Option<&Issuer>,
    sigs: impl IntoIterator<Item = &'s Signature>,
    keep: impl Fn(&Signature) -> bool,
) -> bool {
    sigs.into_iter()
        .filter(|sig| keep(sig) && issuer.is_none_or(|issuer| issuer.may_have_signed(sig)))
        .nth(MAX_SIGNATURES_PER_COMPONENT)
        .is_some()
}

/// Whether the revocation signatures of type `kind` in `sigs` revoke the component signed over
/// `data`. Fails closed: more revocations than the cap count as a revocation, since an uninspected
/// one could be genuine (a component has at most one or two).
fn is_revoked(
    issuer: Option<&Issuer>,
    primary: &PublicKeyPacket,
    sigs: &[Signature],
    kind: SignatureType,
    data: &[u8],
) -> bool {
    let keep = |sig: &Signature| sig.sig_type() == kind;
    over_cap(issuer, sigs, keep)
        || candidates(issuer, sigs, MAX_SIGNATURES_PER_COMPONENT, keep)
            .any(|sig| verify_revocation(sig, primary, &[data]))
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
            if is_revoked(
                primary_issuer.as_ref(),
                primary,
                &subkey.signatures,
                SignatureType::SubkeyRevocation,
                &binding_data,
            ) {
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

/// The inspected signatures of one primary-key component that satisfy `keep` and verify over
/// `data`, or `None` when the cap left some uninspected and none of the inspected verifies: an
/// older uninspected one could then be the newest valid self-signature.
fn verified_self_signatures<'s>(
    issuer: Option<&Issuer>,
    primary: &PublicKeyPacket,
    sigs: &'s [Signature],
    data: Option<&[u8]>,
    keep: impl Fn(&Signature) -> bool,
) -> Option<Vec<&'s Signature>> {
    let verified: Vec<&Signature> = candidates(issuer, sigs, MAX_SIGNATURES_PER_COMPONENT, &keep)
        .filter(|sig| data.is_some_and(|data| verify_signature(sig, primary, &[data])))
        .collect();
    (!verified.is_empty() || !over_cap(issuer, sigs, keep)).then_some(verified)
}

/// Direct-key and User ID self-signatures over the primary key that verify against it (bounded
/// like [`bound_subkeys`]: [`MAX_USER_IDS`] User IDs, [`MAX_SIGNATURES_PER_COMPONENT`] each).
///
/// `None` when the caps hide a self-signature that could be the newest one (more than
/// [`MAX_USER_IDS`] User IDs, or a component over the signature cap with none verified): expiry
/// and Key Flags cannot be decided, so callers fail closed.
fn primary_self_signatures(cert: &Cert) -> Option<Vec<&Signature>> {
    if cert.user_ids.len() > MAX_USER_IDS {
        return None;
    }
    let primary = &cert.primary.public;
    let issuer = Issuer::of(primary);
    let issuer = issuer.as_ref();
    let direct = Cert::direct_key_preimage(primary).ok();
    let mut verified = verified_self_signatures(
        issuer,
        primary,
        &cert.direct_signatures,
        direct.as_deref(),
        |sig| sig.sig_type() == SignatureType::DirectKey,
    )?;
    for user in &cert.user_ids {
        let data = Cert::certification_preimage(primary, &user.user_id).ok();
        verified.extend(verified_self_signatures(
            issuer,
            primary,
            &user.signatures,
            data.as_deref(),
            |sig| {
                matches!(
                    sig.sig_type(),
                    SignatureType::GenericCertification
                        | SignatureType::PersonaCertification
                        | SignatureType::CasualCertification
                        | SignatureType::PositiveCertification
                )
            },
        )?);
    }
    Some(verified)
}

/// Errors if the primary key revoked itself (type 0x20, RFC 9580 Section 5.2.1.11) or is past the
/// Key Expiration Time of its newest self-signature (RFC 9580 Section 5.2.3.13): no component of
/// such a certificate may be used. Fails closed when the verification caps leave a revocation or
/// the newest self-signature undecided.
pub(super) fn check_certificate_valid(cert: &Cert) -> Result<(), CryptoError> {
    let primary = &cert.primary.public;
    let issuer = Issuer::of(primary);
    if let Ok(data) = Cert::direct_key_preimage(primary)
        && is_revoked(
            issuer.as_ref(),
            primary,
            &cert.direct_signatures,
            SignatureType::KeyRevocation,
            &data,
        )
    {
        crypto_bail!("OpenPGP certificate is revoked");
    }
    let Some(self_signatures) = primary_self_signatures(cert) else {
        crypto_bail!("OpenPGP certificate has too many user IDs or self-signatures to validate");
    };
    if self_signatures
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
        .flatten()
        .any(|sig| sig.key_flags().is_some_and(KeyFlags::can_encrypt))
}

/// Whether the primary key may make data signatures: the Key Flags of its newest verified
/// self-signature that carries them include signing (RFC 9580 Section 5.2.3.29). A primary key
/// whose self-signatures carry no Key Flags (older keys) is not restricted.
pub(super) fn primary_key_can_sign(cert: &Cert) -> bool {
    primary_self_signatures(cert).is_some_and(|sigs| {
        sigs.into_iter()
            .filter_map(|sig| Some((sig.creation_time(), sig.key_flags()?)))
            .max_by_key(|(created, _)| *created)
            .is_none_or(|(_, flags)| flags.can_sign())
    })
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
