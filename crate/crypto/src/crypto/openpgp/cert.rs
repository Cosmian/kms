//! Certificate validity policy: which components of a transferable key may be trusted.
//!
//! A certificate is untrusted input. Subkeys, expirations and revocations only count when a
//! signature that verifies against the primary key says so; anything grafted on without such a
//! signature is ignored.

use cosmian_kms_client_utils::openpgp_format::{
    Cert, KeyFlags, PublicKeyPacket, Signature, SignatureType, Subkey,
};

use super::{
    keys::{now_secs, verify_revocation, verify_signature},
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

/// Subkeys of `cert` that are usable now, paired with the Key Flags of their newest Subkey
/// Binding signature that verifies against the primary key (RFC 9580 Section 10.1.3). A binding
/// that flags the subkey for signing only counts if its embedded Primary Key Binding signature
/// (type 0x19), made by the subkey, also verifies (RFC 9580 Section 5.2.1.8). A subkey is skipped
/// when the primary key revoked it (type 0x28, RFC 9580 Section 5.2.1.12) or when that newest
/// binding's Key Expiration Time is past (RFC 9580 Section 5.2.3.13).
pub(super) fn bound_subkeys(cert: &Cert) -> Vec<(&Subkey, KeyFlags)> {
    let primary = &cert.primary.public;
    cert.subkeys
        .iter()
        .filter_map(|subkey| {
            let sub = &subkey.key.public;
            let binding_data = Cert::subkey_binding_preimage(primary, sub).ok()?;
            let back_data = Cert::primary_key_binding_preimage(primary, sub).ok()?;
            let signed_by_primary = |sig: &Signature, typ: SignatureType| {
                sig.sig_type() == typ && verify_signature(sig, primary, &[&binding_data])
            };
            if subkey.signatures.iter().any(|sig| {
                sig.sig_type() == SignatureType::SubkeyRevocation
                    && verify_revocation(sig, primary, &[&binding_data])
            }) {
                return None;
            }
            let binding = subkey
                .signatures
                .iter()
                .filter(|sig| {
                    signed_by_primary(sig, SignatureType::SubkeyBinding)
                        && (!sig.key_flags().is_some_and(KeyFlags::can_sign)
                            || sig.embedded_signatures().iter().any(|back| {
                                back.sig_type() == SignatureType::PrimaryKeyBinding
                                    && verify_signature(back, sub, &[&back_data])
                            }))
                })
                .max_by_key(|sig| sig.creation_time())?;
            (!is_expired(sub.created, binding))
                .then(|| (subkey, binding.key_flags().unwrap_or(KeyFlags(0))))
        })
        .collect()
}

/// Direct-key and User ID self-signatures over the primary key that verify against it.
fn primary_self_signatures(cert: &Cert) -> Vec<&Signature> {
    let primary = &cert.primary.public;
    let direct = Cert::direct_key_preimage(primary).ok();
    let direct = cert.direct_signatures.iter().filter(|sig| {
        sig.sig_type() == SignatureType::DirectKey
            && direct
                .as_ref()
                .is_some_and(|data| verify_signature(sig, primary, &[data]))
    });
    let certifications = cert.user_ids.iter().flat_map(|user| {
        let data = Cert::certification_preimage(primary, &user.user_id).ok();
        user.signatures.iter().filter(move |sig| {
            matches!(
                sig.sig_type(),
                SignatureType::GenericCertification
                    | SignatureType::PersonaCertification
                    | SignatureType::CasualCertification
                    | SignatureType::PositiveCertification
            ) && data
                .as_ref()
                .is_some_and(|data| verify_signature(sig, primary, &[data]))
        })
    });
    direct.chain(certifications).collect()
}

/// Errors if the primary key revoked itself (type 0x20, RFC 9580 Section 5.2.1.11) or is past the
/// Key Expiration Time of its newest self-signature (RFC 9580 Section 5.2.3.13): no component of
/// such a certificate may be used.
pub(super) fn check_certificate_valid(cert: &Cert) -> Result<(), CryptoError> {
    let primary = &cert.primary.public;
    if let Ok(data) = Cert::direct_key_preimage(primary)
        && cert
            .revocation_signatures()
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
