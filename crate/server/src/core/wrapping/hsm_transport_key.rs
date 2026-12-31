//! `hsm_transport_key`: the KMS gets the clear copy of a sensitive HSM AES key through a KMS
//! key of which the HSM holds a copy, so Encrypt and Decrypt run in the KMS.
//!
//! The HSM wraps the key (`C_WrapKey`) under its copy of the transport key: RSA-OAEP SHA-256 under
//! an RSA public key, `CKM_ECDH_AES_KEY_WRAP` under an EC public key, AES key wrap (RFC 3394)
//! under an AES key. The KMS unwraps it with the private (or symmetric) transport key it holds in
//! its database, and keeps the result in the unwrapped objects cache, in memory only.
//!
//! The setting names one KMS key. Its rotations (`ReKey`, `ReKeyKeyPair`, `ReCertify`, auto-rotation)
//! are followed through `ReplacementObjectLink`: at each cache miss the newest generation is
//! used, and the previous one stands in while the slot has no copy of the newest yet (or while
//! the newest is still `PreActive`), so a rotation needs neither a configuration change nor a
//! restart.

use std::{mem, sync::Arc};

use cosmian_kms_server_database::reexport::{
    cosmian_kmip::{
        kmip_0::kmip_types::{CryptographicUsageMask, HashingAlgorithm, State},
        kmip_2_1::{
            extra::tagging::SYSTEM_TAG_PUBLIC_KEY,
            kmip_objects::{Object, ObjectType},
            kmip_types::{CryptographicAlgorithm, LinkType},
            requests::create_symmetric_key_kmip_object,
        },
    },
    cosmian_kms_crypto::{
        crypto::{
            rsa::ckm_rsa_pkcs_oaep::ckm_rsa_pkcs_oaep_key_unwrap,
            symmetric::{rfc3394::rfc3394_unwrap, rfc5649::rfc5649_unwrap},
        },
        openssl::kmip_private_key_to_openssl,
    },
    cosmian_kms_interfaces::{InterfaceError, KeyWrapAlgorithm, ObjectWithMetadata},
};
use cosmian_logger::debug;
use openssl::{
    bn::BigNumContext,
    ec::EcPoint,
    nid::Nid,
    pkey::{Id, PKey, Private, Public},
};
use zeroize::Zeroizing;

use crate::{
    core::{
        KMS, operations::algorithm_policy::enforce_kmip_algorithm_policy_for_retrieved_key,
        otel_metrics::outcome_label, wrapping::is_stored_object_kek,
    },
    error::KmsError,
    middlewares::UserId,
    result::{KResult, KResultHelper},
};

/// The KMS side of a transport: the UID of the HSM copy and how to open what the HSM returns.
enum TransportKey {
    /// RSA-OAEP SHA-256 (`C_WrapKey` under the HSM copy of the public key).
    Rsa {
        hsm_copy: String,
        private_key: PKey<Private>,
    },
    /// `CKM_ECDH_AES_KEY_WRAP` under the HSM copy of the public key.
    Ec {
        hsm_copy: String,
        private_key: PKey<Private>,
    },
    /// AES key wrap (RFC 3394) under the HSM copy of this AES key.
    Aes {
        hsm_copy: String,
        key: Zeroizing<Vec<u8>>,
    },
}

impl TransportKey {
    fn hsm_copy(&self) -> &str {
        match self {
            Self::Rsa { hsm_copy, .. } | Self::Ec { hsm_copy, .. } | Self::Aes { hsm_copy, .. } => {
                hsm_copy
            }
        }
    }

    const fn algorithm(&self) -> KeyWrapAlgorithm {
        match self {
            Self::Rsa { .. } => KeyWrapAlgorithm::RsaOaepSha256,
            Self::Ec { .. } => KeyWrapAlgorithm::EcdhAesKeyWrapSha256,
            Self::Aes { .. } => KeyWrapAlgorithm::AesKeyWrap,
        }
    }

    /// Open what the HSM returned. A copy of the transport key that is not the KMS one makes the
    /// OAEP, KWP or KW integrity check fail.
    fn unwrap(&self, wrapped: &[u8]) -> KResult<Zeroizing<Vec<u8>>> {
        Ok(match self {
            Self::Rsa { private_key, .. } => ckm_rsa_pkcs_oaep_key_unwrap(
                private_key,
                HashingAlgorithm::SHA256,
                HashingAlgorithm::SHA256,
                None,
                wrapped,
            )?,
            Self::Ec { private_key, .. } => {
                let ec_key = private_key.ec_key()?;
                let group = ec_key.group();
                let point_len = 2 * usize::try_from(group.degree())?.div_ceil(8) + 1;
                let (point, kwp) = wrapped.split_at_checked(point_len).ok_or_else(|| {
                    KmsError::InvalidRequest("HSM key transport: wrapped key too short".to_owned())
                })?;
                let mut ctx = BigNumContext::new()?;
                let point = EcPoint::from_bytes(group, point, &mut ctx)?;
                let peer: PKey<Public> =
                    PKey::from_ec_key(openssl::ec::EcKey::from_public_key(group, &point)?)?;
                let kwp_key = super::ecdh_kek::derive(private_key, &peer, &[])?;
                rfc5649_unwrap(kwp, &kwp_key)?
            }
            Self::Aes { key, .. } => rfc3394_unwrap(wrapped, key)?,
        })
    }
}

/// What the HSM answered to a `C_WrapKey` under the copy of one transport key.
enum HsmWrap {
    Wrapped(Vec<u8>),
    /// The key is not extractable: the operation runs in the HSM.
    NotExtractable,
    /// The slot of the key holds no copy of this transport key: the previous generation may
    /// stand in.
    NoCopy,
}

/// Longest `ReplacementObjectLink` chain walked from `hsm_transport_key`; it also ends a cycle.
const MAX_GENERATIONS: usize = 64;

/// The clear copy of the HSM key `uid` (`hsm_owm` as read from the HSM store), fetched through
/// the newest generation of `hsm_transport_key` (the previous one while the slot holds no copy
/// of the newest), or `None` when the operation must run in the HSM: no transport key is
/// configured, the key is not a sensitive AES key or is a server KEK, or the HSM refuses to wrap
/// it because it is not extractable.
pub(crate) async fn transported_hsm_key(
    kms: &KMS,
    uid: &str,
    hsm_owm: &ObjectWithMetadata,
    prefix: &str,
) -> KResult<Option<ObjectWithMetadata>> {
    let Some(configured) = kms.params.hsm_transport_key.as_deref() else {
        return Ok(None);
    };
    let attributes = hsm_owm.attributes();
    // a non-sensitive HSM key is already exported in clear by the HSM store
    if hsm_owm.object().object_type() != ObjectType::SymmetricKey
        || attributes.cryptographic_algorithm != Some(CryptographicAlgorithm::AES)
        || attributes.sensitive != Some(true)
        || is_stored_object_kek(kms, uid)
        || kms.hsm_not_extractable.contains_key(uid)
    {
        return Ok(None);
    }
    let local = |object: Object| {
        ObjectWithMetadata::new(
            uid.to_owned(),
            object,
            hsm_owm.owner(),
            hsm_owm.state(),
            attributes.clone(),
            hsm_owm.domain().to_owned(),
        )
    };

    // the object of the HSM store is a metadata stub: the cache is keyed by the UID
    let cache = kms.database.unwrapped_cache();
    if let Some(object) = cache.peek(uid, hsm_owm.object()).await? {
        return Ok(Some(local(object)));
    }
    // single flight: concurrent misses wait for the first HSM round trip
    let _guard = cache.lock_miss(uid).await;
    if let Some(object) = cache.peek(uid, hsm_owm.object()).await? {
        return Ok(Some(local(object)));
    }

    let (newest, previous) = generations(kms, &opening_key_uid(kms, configured).await?).await?;
    let newest_gap = if newest.effective_state() == State::PreActive {
        format!("{} is PreActive", newest.id())
    } else {
        let key = transport_key(kms, &newest, &[State::Active]).await?;
        match wrap_in_hsm(kms, uid, prefix, &key).await? {
            HsmWrap::Wrapped(wrapped) => {
                return clear_copy(kms, uid, hsm_owm, &key, &wrapped)
                    .await
                    .map(|object| Some(local(object)));
            }
            HsmWrap::NotExtractable => return Ok(None),
            HsmWrap::NoCopy => format!("the HSM slot holds no copy of {}", key.hsm_copy()),
        }
    };
    // never a silent fallback to the HSM: a key whose slot has no usable copy fails visibly
    let Some(previous) = previous else {
        return Err(KmsError::ItemNotFound(format!(
            "HSM key transport of {uid}: {newest_gap}"
        )));
    };
    let cannot_stand_in = format!(
        "HSM key transport of {uid}: {newest_gap}, and the previous generation {} cannot stand in",
        previous.id()
    );
    // KMIP 2.1: a Deactivated key may still process (unwrap)
    let key = transport_key(kms, &previous, &[State::Active, State::Deactivated])
        .await
        .with_context(|| cannot_stand_in.clone())?;
    match wrap_in_hsm(kms, uid, prefix, &key).await? {
        HsmWrap::Wrapped(wrapped) => clear_copy(kms, uid, hsm_owm, &key, &wrapped)
            .await
            .map(|object| Some(local(object))),
        HsmWrap::NotExtractable => Ok(None),
        HsmWrap::NoCopy => Err(KmsError::ItemNotFound(format!(
            "{cannot_stand_in}: the slot holds no copy of {} either",
            key.hsm_copy()
        ))),
    }
}

/// Open what the HSM wrapped under `key` and keep the clear key in the unwrapped objects cache.
async fn clear_copy(
    kms: &KMS,
    uid: &str,
    hsm_owm: &ObjectWithMetadata,
    key: &TransportKey,
    wrapped: &[u8],
) -> KResult<Object> {
    let clear = key.unwrap(wrapped).with_context(|| {
        format!(
            "HSM key transport of {uid}: the HSM copy {} is not the KMS transport key",
            key.hsm_copy()
        )
    })?;
    let object = create_symmetric_key_kmip_object(kms.vendor_id(), &clear, hsm_owm.attributes())?;
    kms.database
        .unwrapped_cache()
        .insert(uid.to_owned(), hsm_owm.object(), object.clone())
        .await?;
    Ok(object)
}

/// `C_WrapKey` of the HSM key `uid` under the HSM copy of the transport key. A non-extractable
/// key or an absent copy is reported; any other failure is returned: the operation never falls
/// back to the HSM, so a broken transport is visible.
async fn wrap_in_hsm(
    kms: &KMS,
    uid: &str,
    prefix: &str,
    transport_key: &TransportKey,
) -> KResult<HsmWrap> {
    let lock = kms.crypto_oracles.read().await;
    let oracle = lock.get(prefix).ok_or_else(|| {
        KmsError::InvalidRequest(format!(
            "HSM key transport: unknown crypto oracle prefix: {prefix}"
        ))
    })?;
    let wrapped = oracle
        .wrap_key(uid, transport_key.hsm_copy(), transport_key.algorithm())
        .await;
    if let Some(metrics) = &kms.metrics {
        let runtime = kms.hsm_runtime();
        let model = crate::core::uid_utils::hsm_model_from_prefix(&runtime.instances, prefix);
        metrics.record_hsm_operation("Wrap", model, outcome_label(&wrapped));
    }
    match wrapped {
        Ok(wrapped) => Ok(HsmWrap::Wrapped(wrapped)),
        Err(InterfaceError::Sensitive(_)) => {
            debug!("{uid}: not extractable, the operation runs in the HSM");
            kms.hsm_not_extractable.insert(uid.to_owned(), ());
            Ok(HsmWrap::NotExtractable)
        }
        Err(InterfaceError::ItemNotFound(e)) => {
            debug!("{uid}: {e}, the previous transport key generation may stand in");
            Ok(HsmWrap::NoCopy)
        }
        Err(e) => Err(KmsError::from(e)).with_context(|| {
            format!(
                "HSM key transport of {uid} under {}",
                transport_key.hsm_copy()
            )
        }),
    }
}

async fn retrieve(kms: &KMS, uid: &str) -> KResult<Arc<ObjectWithMetadata>> {
    kms.database
        .retrieve_object_arc(uid)
        .await?
        .ok_or_else(|| KmsError::ItemNotFound(format!("hsm_transport_key generation {uid}")))
}

/// The UID of the key held by the KMS that opens what the HSM wraps, for the configured
/// `configured` (a certificate, a public or private key, or an AES key). It is resolved before
/// following the rotations, because `ReKeyKeyPair` links the key pair and not its certificate.
async fn opening_key_uid(kms: &KMS, configured: &str) -> KResult<String> {
    let owm = retrieve(kms, configured).await?;
    let private_key_link = || {
        owm.attributes()
            .get_link(LinkType::PrivateKeyLink)
            .map(|linked| linked.to_string())
            .ok_or_else(|| {
                KmsError::InvalidRequest(format!(
                    "hsm_transport_key {configured} has no PrivateKeyLink"
                ))
            })
    };
    match owm.object().object_type() {
        ObjectType::Certificate => private_key_link(),
        ObjectType::PublicKey => private_key_link().or_else(|e| {
            configured
                .strip_suffix(SYSTEM_TAG_PUBLIC_KEY)
                .map(ToOwned::to_owned)
                .ok_or(e)
        }),
        ObjectType::PrivateKey | ObjectType::SymmetricKey => Ok(configured.to_owned()),
        _ => Err(KmsError::InvalidRequest(format!(
            "hsm_transport_key {configured}: a certificate, a public or private key, \
             or a symmetric key is expected"
        ))),
    }
}

/// Follow `ReplacementObjectLink` from `opening_uid` to the newest generation of the key; also
/// returns the generation before it, if any.
async fn generations(
    kms: &KMS,
    opening_uid: &str,
) -> KResult<(Arc<ObjectWithMetadata>, Option<Arc<ObjectWithMetadata>>)> {
    let mut newest = retrieve(kms, opening_uid).await?;
    let mut previous = None;
    for _ in 0..MAX_GENERATIONS {
        let Some(next) = newest
            .attributes()
            .get_link(LinkType::ReplacementObjectLink)
        else {
            return Ok((newest, previous));
        };
        let next = retrieve(kms, &next.to_string()).await?;
        previous = Some(mem::replace(&mut newest, next));
    }
    Err(KmsError::InvalidRequest(format!(
        "hsm_transport_key: more than {MAX_GENERATIONS} generations from {opening_uid}, set \
         hsm_transport_key to a recent generation"
    )))
}

/// The UID under which the HSM holds its copy of `key_owm`, a private key (the copy is its
/// public key) or an AES key (the copy is the key itself).
fn hsm_copy_uid(key_owm: &ObjectWithMetadata) -> KResult<String> {
    let key_uid = key_owm.id();
    match key_owm.object().object_type() {
        ObjectType::PrivateKey => key_owm
            .attributes()
            .get_link(LinkType::PublicKeyLink)
            .map(|linked| linked.to_string())
            .ok_or_else(|| {
                KmsError::InvalidRequest(format!(
                    "hsm_transport_key {key_uid} has no PublicKeyLink"
                ))
            }),
        ObjectType::SymmetricKey => Ok(key_uid.to_owned()),
        _ => Err(KmsError::InvalidRequest(format!(
            "hsm_transport_key {key_uid}: the transport key must be a private or a symmetric key"
        ))),
    }
}

/// Startup check: when `hsm_transport_key` is set, every slot of every configured HSM instance
/// must hold the copy of its newest generation. Without it the first operation on a sensitive
/// key of a slot would fail, long after the server started.
pub(crate) async fn ensure_hsm_transport_key(kms: &KMS) -> KResult<()> {
    // sorted, so that the error always names the same missing slot
    let runtime = kms.hsm_runtime();
    let mut slots = runtime
        .instances
        .iter()
        .flat_map(|instance| {
            instance
                .slot_passwords
                .keys()
                .map(|slot| (instance.prefix.as_str(), *slot))
        })
        .collect::<Vec<_>>();
    slots.sort_unstable();
    // without an HSM the setting has no effect: nothing to check
    if slots.is_empty() {
        return Ok(());
    }
    ensure_hsm_transport_key_on(kms, &slots).await
}

/// [`ensure_hsm_transport_key`] on the given `(oracle prefix, slot)` pairs.
pub(crate) async fn ensure_hsm_transport_key_on(kms: &KMS, slots: &[(&str, usize)]) -> KResult<()> {
    let Some(configured) = kms.params.hsm_transport_key.as_deref() else {
        return Ok(());
    };
    let (newest, previous) = generations(kms, &opening_key_uid(kms, configured).await?).await?;
    // as at runtime, a `PreActive` newest generation is not used yet: the previous one stands in
    let used = match previous {
        Some(previous) if newest.effective_state() == State::PreActive => previous,
        _ => newest,
    };
    let copy = hsm_copy_uid(&used)?;
    let lock = kms.crypto_oracles.read().await;
    for (prefix, slot) in slots {
        let oracle = lock.get(*prefix).ok_or_else(|| {
            KmsError::InvalidRequest(format!(
                "hsm_transport_key: unknown crypto oracle prefix: {prefix}"
            ))
        })?;
        let hsm_uid = format!("{prefix}::{slot}::{copy}");
        match oracle.get_key_type(&hsm_uid).await {
            Ok(Some(_)) => {}
            outcome => {
                let reason = outcome.err().map_or_else(String::new, |e| format!(": {e}"));
                return Err(KmsError::ServerError(format!(
                    "hsm_transport_key {configured}: the HSM has no key {hsm_uid}, the copy of \
                     the generation in use {}{reason}",
                    used.id()
                )));
            }
        }
    }
    Ok(())
}

/// The UID of the HSM copy and the key that opens what the HSM wraps, from `key_owm`, a private
/// key or an AES key of one generation that must be in one of the `accepted` states. The key is
/// used on behalf of the server, like the KEK: the caller's right on the HSM key was checked
/// upstream.
async fn transport_key(
    kms: &KMS,
    key_owm: &ObjectWithMetadata,
    accepted: &[State],
) -> KResult<TransportKey> {
    let key_uid = key_owm.id();
    let hsm_copy = hsm_copy_uid(key_owm)?;
    if !accepted.contains(&key_owm.effective_state()) {
        return Err(KmsError::NotSupported(format!(
            "The key {key_uid} is {:?}",
            key_owm.effective_state()
        )));
    }
    // the same algorithm policy as for any key the server uses
    enforce_kmip_algorithm_policy_for_retrieved_key(
        &kms.params,
        "HSM key transport",
        key_uid,
        key_owm,
    )?;
    let not_for_unwrapping =
        || KmsError::NotSupported(format!("The key: {key_uid}, is not meant to unwrap keys"));
    // clear object: `key_owm` may be wrapped by the server key encryption key
    let object = kms
        .get_unwrapped(key_uid, key_owm.object(), &UserId::from(key_owm.owner()))
        .await?;
    if key_owm.object().object_type() == ObjectType::PrivateKey {
        let private_key = kmip_private_key_to_openssl(&object)?;
        let attributes = key_owm.attributes();
        return match private_key.id() {
            Id::RSA => {
                ensure_rsa_transport_strength(&private_key)?;
                if !attributes.is_usage_authorized_for(CryptographicUsageMask::UnwrapKey)? {
                    return Err(not_for_unwrapping());
                }
                Ok(TransportKey::Rsa {
                    hsm_copy,
                    private_key,
                })
            }
            Id::EC => {
                ensure_ec_transport_curve(&private_key)?;
                if !attributes.is_usage_authorized_for(CryptographicUsageMask::KeyAgreement)? {
                    return Err(not_for_unwrapping());
                }
                Ok(TransportKey::Ec {
                    hsm_copy,
                    private_key,
                })
            }
            _ => Err(KmsError::InvalidRequest(
                "hsm_transport_key: the key pair must be RSA or NIST EC".to_owned(),
            )),
        };
    }
    let key_block = object.key_block()?;
    if key_block.cryptographic_algorithm != Some(CryptographicAlgorithm::AES) {
        return Err(KmsError::InvalidRequest(
            "hsm_transport_key: the symmetric key must be an AES key".to_owned(),
        ));
    }
    if !key_owm
        .attributes()
        .is_usage_authorized_for(CryptographicUsageMask::UnwrapKey)?
    {
        return Err(not_for_unwrapping());
    }
    let key = key_block.key_bytes()?;
    ensure_aes_transport_length(key.len())?;
    Ok(TransportKey::Aes { hsm_copy, key })
}

/// Smallest RSA modulus accepted for a transport key, whatever the KMIP policy says.
const MIN_RSA_TRANSPORT_BITS: u32 = 2048;

fn ensure_rsa_transport_strength(private_key: &PKey<Private>) -> KResult<()> {
    if private_key.bits() < MIN_RSA_TRANSPORT_BITS {
        return Err(KmsError::InvalidRequest(format!(
            "hsm_transport_key: the RSA key must have at least {MIN_RSA_TRANSPORT_BITS} bits, got \
             {}",
            private_key.bits()
        )));
    }
    Ok(())
}

/// Only the curves of FIPS 186-5 that the HSMs implement for `CKM_ECDH_AES_KEY_WRAP`.
fn ensure_ec_transport_curve(private_key: &PKey<Private>) -> KResult<()> {
    let curve = private_key.ec_key()?.group().curve_name();
    if matches!(
        curve,
        Some(Nid::X9_62_PRIME256V1 | Nid::SECP384R1 | Nid::SECP521R1)
    ) {
        return Ok(());
    }
    Err(KmsError::InvalidRequest(
        "hsm_transport_key: the EC key must be on NIST P-256, P-384 or P-521".to_owned(),
    ))
}

fn ensure_aes_transport_length(len: usize) -> KResult<()> {
    if matches!(len, 16 | 24 | 32) {
        return Ok(());
    }
    Err(KmsError::InvalidRequest(format!(
        "hsm_transport_key: the AES key must be 128, 192 or 256 bits long, got {} bits",
        len.saturating_mul(8)
    )))
}

#[cfg(test)]
mod tests {
    use openssl::{
        ec::{EcGroup, EcKey},
        rsa::Rsa,
    };

    use super::*;

    #[test]
    fn rsa_below_2048_is_refused() {
        let weak = PKey::from_rsa(Rsa::generate(1024).unwrap()).unwrap();
        ensure_rsa_transport_strength(&weak).unwrap_err();
        let ok = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
        ensure_rsa_transport_strength(&ok).unwrap();
    }

    #[test]
    fn only_nist_prime_curves_are_accepted() {
        let key = |nid| -> PKey<Private> {
            let group = EcGroup::from_curve_name(nid).unwrap();
            PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap()
        };
        ensure_ec_transport_curve(&key(Nid::SECP256K1)).unwrap_err();
        ensure_ec_transport_curve(&key(Nid::SECP224R1)).unwrap_err();
        for nid in [Nid::X9_62_PRIME256V1, Nid::SECP384R1, Nid::SECP521R1] {
            ensure_ec_transport_curve(&key(nid)).unwrap();
        }
    }

    #[test]
    fn aes_lengths() {
        for len in [0, 8, 15, 17, 64] {
            assert!(ensure_aes_transport_length(len).is_err(), "{len}");
        }
        for len in [16, 24, 32] {
            assert!(ensure_aes_transport_length(len).is_ok(), "{len}");
        }
    }
}
