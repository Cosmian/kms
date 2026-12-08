//! `hsm_key_exchange_key`: the KMS gets the clear copy of a sensitive HSM AES key through a KMS
//! key of which the HSM holds a copy, so Encrypt and Decrypt run in the KMS.
//!
//! The HSM wraps the key (`C_WrapKey`) under its copy of the exchange key: RSA-OAEP SHA-256 under
//! an RSA public key, `CKM_ECDH_AES_KEY_WRAP` under an EC public key, AES key wrap (RFC 3394)
//! under an AES key. The KMS unwraps it with the private (or symmetric) exchange key it holds in
//! its database, and keeps the result in the unwrapped objects cache, in memory only.
//!
//! The setting lists exchange keys tried in order: one whose copy is not on the slot of the HSM
//! key is skipped, so a new exchange key can be listed before the HSM holds its copy.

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

/// The KMS side of an exchange: the UID of the HSM copy and how to open what the HSM returns.
enum ExchangeKey {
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

impl ExchangeKey {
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

    /// Open what the HSM returned. A copy of the exchange key that is not the KMS one makes the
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
                    KmsError::InvalidRequest("HSM key exchange: wrapped key too short".to_owned())
                })?;
                let mut ctx = BigNumContext::new()?;
                let point = EcPoint::from_bytes(group, point, &mut ctx)?;
                let peer: PKey<Public> =
                    PKey::from_ec_key(openssl::ec::EcKey::from_public_key(group, &point)?)?;
                let transport_key = super::ecdh_kek::derive(private_key, &peer, &[])?;
                rfc5649_unwrap(kwp, &transport_key)?
            }
            Self::Aes { key, .. } => rfc3394_unwrap(wrapped, key)?,
        })
    }
}

/// What the HSM answered to a `C_WrapKey` under the copy of one exchange key.
enum HsmWrap {
    Wrapped(Vec<u8>),
    /// The key is not extractable: the operation runs in the HSM.
    NotExtractable,
    /// The slot of the key holds no copy of this exchange key: try the next one.
    NoCopy,
}

/// The clear copy of the HSM key `uid` (`hsm_owm` as read from the HSM store), fetched through
/// the first `hsm_key_exchange_key` whose copy the slot holds, or `None` when the operation must
/// run in the HSM: no exchange key is configured, the key is not a sensitive AES key or is a
/// server KEK, or the HSM refuses to wrap it because it is not extractable.
pub(crate) async fn exchanged_hsm_key(
    kms: &KMS,
    uid: &str,
    hsm_owm: &ObjectWithMetadata,
    prefix: &str,
) -> KResult<Option<ObjectWithMetadata>> {
    let exchange_key_uids = &kms.params.hsm_key_exchange_key;
    if exchange_key_uids.is_empty() {
        return Ok(None);
    }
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

    let mut absent = Vec::with_capacity(exchange_key_uids.len());
    for exchange_key_uid in exchange_key_uids {
        let exchange_key = exchange_key(kms, exchange_key_uid).await?;
        let wrapped = match wrap_in_hsm(kms, uid, prefix, &exchange_key).await? {
            HsmWrap::Wrapped(wrapped) => wrapped,
            HsmWrap::NotExtractable => {
                kms.hsm_not_extractable.insert(uid.to_owned(), ());
                return Ok(None);
            }
            HsmWrap::NoCopy => {
                absent.push(exchange_key.hsm_copy().to_owned());
                continue;
            }
        };
        let key = exchange_key.unwrap(&wrapped).with_context(|| {
            format!(
                "HSM key exchange of {uid}: the HSM copy {} is not the KMS exchange key",
                exchange_key.hsm_copy()
            )
        })?;
        let object = create_symmetric_key_kmip_object(kms.vendor_id(), &key, attributes)?;
        cache
            .insert(uid.to_owned(), hsm_owm.object(), object.clone())
            .await?;
        return Ok(Some(local(object)));
    }
    // never a silent fallback to the HSM: a key whose slot has no copy fails visibly
    Err(KmsError::ItemNotFound(format!(
        "HSM key exchange of {uid}: the HSM slot holds no copy of {}",
        absent.join(", ")
    )))
}

/// `C_WrapKey` of the HSM key `uid` under the HSM copy of the exchange key. A non-extractable
/// key or an absent copy is reported; any other failure is returned: the operation never falls
/// back to the HSM, so a broken exchange is visible.
async fn wrap_in_hsm(
    kms: &KMS,
    uid: &str,
    prefix: &str,
    exchange_key: &ExchangeKey,
) -> KResult<HsmWrap> {
    let lock = kms.crypto_oracles.read().await;
    let oracle = lock.get(prefix).ok_or_else(|| {
        KmsError::InvalidRequest(format!(
            "HSM key exchange: unknown crypto oracle prefix: {prefix}"
        ))
    })?;
    let wrapped = oracle
        .wrap_key(uid, exchange_key.hsm_copy(), exchange_key.algorithm())
        .await;
    if let Some(metrics) = &kms.metrics {
        let model =
            crate::core::uid_utils::hsm_model_from_prefix(&kms.params.hsm_instances, prefix);
        metrics.record_hsm_operation("Wrap", model, outcome_label(&wrapped));
    }
    match wrapped {
        Ok(wrapped) => Ok(HsmWrap::Wrapped(wrapped)),
        Err(InterfaceError::Sensitive(_)) => {
            debug!("{uid}: not extractable, the operation runs in the HSM");
            Ok(HsmWrap::NotExtractable)
        }
        Err(InterfaceError::ItemNotFound(e)) => {
            debug!("{uid}: {e}, trying the next exchange key");
            Ok(HsmWrap::NoCopy)
        }
        Err(e) => Err(KmsError::from(e)).with_context(|| {
            format!(
                "HSM key exchange of {uid} under {}",
                exchange_key.hsm_copy()
            )
        }),
    }
}

/// Resolve `exchange_key_uid` (a certificate, a public or private key, or an AES key) into the
/// UID of its HSM copy and the key that opens what the HSM wraps. The key is used on behalf of
/// the server, like the KEK: the caller's right on the HSM key was checked upstream.
async fn exchange_key(kms: &KMS, exchange_key_uid: &str) -> KResult<ExchangeKey> {
    let owm = kms
        .database
        .retrieve_object_arc(exchange_key_uid)
        .await?
        .ok_or_else(|| {
            KmsError::ItemNotFound(format!("hsm_key_exchange_key {exchange_key_uid}"))
        })?;
    let link = |link_type: LinkType| {
        owm.attributes()
            .get_link(link_type)
            .map(|linked| linked.to_string())
            .ok_or_else(|| {
                KmsError::InvalidRequest(format!(
                    "hsm_key_exchange_key {exchange_key_uid} has no {link_type:?}"
                ))
            })
    };
    // the UID of the HSM copy, and the UID of the key held by the KMS that opens the wrap
    let (hsm_copy, key_uid) = match owm.object().object_type() {
        ObjectType::Certificate => (
            link(LinkType::PublicKeyLink)?,
            link(LinkType::PrivateKeyLink)?,
        ),
        ObjectType::PublicKey => {
            let key_uid = match link(LinkType::PrivateKeyLink) {
                Ok(key_uid) => key_uid,
                Err(e) => exchange_key_uid
                    .strip_suffix(SYSTEM_TAG_PUBLIC_KEY)
                    .map(ToOwned::to_owned)
                    .ok_or(e)?,
            };
            (exchange_key_uid.to_owned(), key_uid)
        }
        ObjectType::PrivateKey => (link(LinkType::PublicKeyLink)?, exchange_key_uid.to_owned()),
        ObjectType::SymmetricKey => (exchange_key_uid.to_owned(), exchange_key_uid.to_owned()),
        _ => {
            return Err(KmsError::InvalidRequest(format!(
                "hsm_key_exchange_key {exchange_key_uid}: a certificate, a public or private key, \
                 or a symmetric key is expected"
            )));
        }
    };
    let key_owm = if key_uid == exchange_key_uid {
        owm
    } else {
        kms.database
            .retrieve_object_arc(&key_uid)
            .await?
            .ok_or_else(|| KmsError::ItemNotFound(format!("hsm_key_exchange_key {key_uid}")))?
    };
    if key_owm.state() != State::Active {
        return Err(KmsError::NotSupported(format!(
            "The key {key_uid} is not active"
        )));
    }
    // the same algorithm policy as for any key the server uses
    enforce_kmip_algorithm_policy_for_retrieved_key(
        &kms.params,
        "HSM key exchange",
        &key_uid,
        &key_owm,
    )?;
    let not_for_unwrapping =
        || KmsError::NotSupported(format!("The key: {key_uid}, is not meant to unwrap keys"));
    // clear object: `key_owm` may be wrapped by the server key encryption key
    let object = kms
        .get_unwrapped(&key_uid, key_owm.object(), &UserId::from(key_owm.owner()))
        .await?;
    match key_owm.object().object_type() {
        ObjectType::PrivateKey => {
            let private_key = kmip_private_key_to_openssl(&object)?;
            let attributes = key_owm.attributes();
            match private_key.id() {
                Id::RSA => {
                    if !attributes.is_usage_authorized_for(CryptographicUsageMask::UnwrapKey)? {
                        return Err(not_for_unwrapping());
                    }
                    Ok(ExchangeKey::Rsa {
                        hsm_copy,
                        private_key,
                    })
                }
                Id::EC => {
                    if !attributes.is_usage_authorized_for(CryptographicUsageMask::KeyAgreement)? {
                        return Err(not_for_unwrapping());
                    }
                    Ok(ExchangeKey::Ec {
                        hsm_copy,
                        private_key,
                    })
                }
                _ => Err(KmsError::InvalidRequest(
                    "hsm_key_exchange_key: the key pair must be RSA or NIST EC".to_owned(),
                )),
            }
        }
        ObjectType::SymmetricKey => {
            let key_block = object.key_block()?;
            if key_block.cryptographic_algorithm != Some(CryptographicAlgorithm::AES) {
                return Err(KmsError::InvalidRequest(
                    "hsm_key_exchange_key: the symmetric key must be an AES key".to_owned(),
                ));
            }
            if !key_owm
                .attributes()
                .is_usage_authorized_for(CryptographicUsageMask::UnwrapKey)?
            {
                return Err(not_for_unwrapping());
            }
            Ok(ExchangeKey::Aes {
                hsm_copy,
                key: key_block.key_bytes()?,
            })
        }
        _ => Err(KmsError::InvalidRequest(format!(
            "hsm_key_exchange_key {exchange_key_uid}: the key of the exchange must be a private or \
             a symmetric key"
        ))),
    }
}
