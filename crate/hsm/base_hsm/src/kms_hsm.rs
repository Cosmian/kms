//! Implementation of the Hardware Security Module (HSM) trait for `BaseHsm`
//!
//! This implementation provides cryptographic operations using a Hardware Security Module,
//! supporting various key management and cryptographic operations.
//!
//! # Implemented Operations
//!
//! - Key Generation: Create symmetric (AES) and asymmetric (RSA) keys
//! - Key Pair Generation: Create public/private key pairs
//! - Key Export: Export HSM objects
//! - Key Deletion: Remove keys from the HSM
//! - Key Search: Find keys based on object type filters
//! - Encryption/Decryption: Perform cryptographic operations
//! - Key Information: Retrieve key types and metadata
//!
//! # Supported Algorithms
//!
//! - AES: 128-bit and 256-bit keys
//! - RSA: 2048-bit, 3072-bit, and 4096-bit keys
//!
//! # Error Handling
//!
//! All operations return `InterfaceResult<T>` which may contain:
//! - Errors for duplicate key IDs
//! - Invalid key sizes
//! - Object not found errors
//! - General HSM operation failures
//!
//! # Security Features
//!
//! - Support for sensitive key material handling
//! - Secure session management
//! - Zero-copy cleanup for sensitive data using `Zeroizing`
use std::{
    collections::{HashMap, HashSet},
    future::Future,
    sync::Arc,
};

use async_trait::async_trait;
use cosmian_kms_interfaces::{
    CryptoAlgorithm, EcCurve, EcdhRewrap, EncryptedContent, HSM, HsmKeyAlgorithm, HsmKeyPairIds,
    HsmKeypairAlgorithm, HsmLoginLock, HsmLoginLockGuard, HsmObject, HsmObjectFilter,
    InterfaceError, InterfaceResult, KeyMetadata, KeyProvenance, KeyType, KeyUsageFlags,
    KeyWrapAlgorithm, MacAlgorithm, MacKeyMetadata, RotationSchedule, RsaOaepRewrap,
    SigningAlgorithm, SigningKeyMetadata, SlotReconfiguration, Sp800108Derivation,
};
use cosmian_logger::debug;
use pkcs11_sys::{
    CK_OBJECT_HANDLE, CKF_WRAP, CKM_ECDH_AES_KEY_WRAP, CKM_RSA_AES_KEY_WRAP, CKM_RSA_PKCS_OAEP,
    CKM_SP800_108_COUNTER_KDF,
};
use zeroize::Zeroizing;

use crate::{
    AesKeySize, BaseHsm, HError, RsaKeySize, Session, SessionGuard, SlotManager,
    base_hsm::aes_key_wrap_mechanism,
    hsm_capabilities::HsmProvider,
    session::{AES_GMAC_IV_LENGTH, RsaOaepDigest},
};

#[cfg(not(feature = "non-fips"))]
fn generate_hsm_keypair(
    session: &Session,
    sk_id: &[u8],
    pk_id: &[u8],
    algorithm: HsmKeypairAlgorithm,
    key_length_in_bits: usize,
    sensitive: bool,
    tags: &HashSet<String>,
) -> InterfaceResult<()> {
    match algorithm {
        HsmKeypairAlgorithm::RSA => {
            let key_size = match key_length_in_bits {
                2048 => RsaKeySize::Rsa2048,
                3072 => RsaKeySize::Rsa3072,
                4096 => RsaKeySize::Rsa4096,
                x => {
                    return Err(InterfaceError::Default(format!(
                        "Invalid key length: {x} bits for an HSM RSA key \
                         (valid values are 2048, 3072, 4096)"
                    )));
                }
            };
            session.generate_rsa_key_pair(sk_id, pk_id, key_size, sensitive, Some(tags))?;
        }
        HsmKeypairAlgorithm::EC => {
            let curve = EcCurve::from_key_length_in_bits(key_length_in_bits)?;
            session.generate_ec_key_pair(sk_id, pk_id, curve, sensitive, Some(tags))?;
        }
        HsmKeypairAlgorithm::Ecdh => {
            let curve = EcCurve::from_key_length_in_bits(key_length_in_bits)?;
            session.generate_ecdh_key_pair(sk_id, pk_id, curve, sensitive, Some(tags))?;
        }
        HsmKeypairAlgorithm::Ed25519 => {
            session.generate_ec_key_pair(sk_id, pk_id, EcCurve::Ed25519, sensitive, Some(tags))?;
        }
        HsmKeypairAlgorithm::Ed448 => {
            session.generate_ec_key_pair(sk_id, pk_id, EcCurve::Ed448, sensitive, Some(tags))?;
        }
    }
    Ok(())
}

#[cfg(feature = "non-fips")]
fn generate_hsm_keypair(
    session: &Session,
    sk_id: &[u8],
    pk_id: &[u8],
    algorithm: HsmKeypairAlgorithm,
    key_length_in_bits: usize,
    sensitive: bool,
    tags: &HashSet<String>,
) -> InterfaceResult<()> {
    match algorithm {
        HsmKeypairAlgorithm::RSA => {
            let key_size = match key_length_in_bits {
                2048 => RsaKeySize::Rsa2048,
                3072 => RsaKeySize::Rsa3072,
                4096 => RsaKeySize::Rsa4096,
                x => {
                    return Err(InterfaceError::Default(format!(
                        "Invalid key length: {x} bits for an HSM RSA key \
                         (valid values are 2048, 3072, 4096)"
                    )));
                }
            };
            session.generate_rsa_key_pair(sk_id, pk_id, key_size, sensitive, Some(tags))?;
        }
        HsmKeypairAlgorithm::EC => {
            let curve = EcCurve::from_key_length_in_bits(key_length_in_bits)?;
            session.generate_ec_key_pair(sk_id, pk_id, curve, sensitive, Some(tags))?;
        }
        HsmKeypairAlgorithm::Ecdh => {
            let curve = EcCurve::from_key_length_in_bits(key_length_in_bits)?;
            session.generate_ecdh_key_pair(sk_id, pk_id, curve, sensitive, Some(tags))?;
        }
        HsmKeypairAlgorithm::Secp256k1 => {
            session.generate_ec_key_pair(
                sk_id,
                pk_id,
                EcCurve::Secp256k1,
                sensitive,
                Some(tags),
            )?;
        }
        HsmKeypairAlgorithm::Secp192k1 => {
            session.generate_ec_key_pair(
                sk_id,
                pk_id,
                EcCurve::Secp192k1,
                sensitive,
                Some(tags),
            )?;
        }
        HsmKeypairAlgorithm::Ed25519 => {
            session.generate_ec_key_pair(sk_id, pk_id, EcCurve::Ed25519, sensitive, Some(tags))?;
        }
        HsmKeypairAlgorithm::Ed448 => {
            session.generate_ec_key_pair(sk_id, pk_id, EcCurve::Ed448, sensitive, Some(tags))?;
        }
        HsmKeypairAlgorithm::X25519 => {
            return Err(InterfaceError::NotSupported(
                "X25519 HSM key creation is disabled until DeriveKey support is implemented"
                    .to_owned(),
            ));
        }
        // HSS private keys are always sensitive: `sensitive` is ignored
        HsmKeypairAlgorithm::Hss(parameters) => {
            session.generate_hss_key_pair(sk_id, pk_id, &parameters, Some(tags))?;
        }
    }
    Ok(())
}

#[derive(Default)]
pub(crate) struct LocalHsmLoginLock {
    lock: Arc<tokio::sync::Mutex<()>>,
}

struct LocalHsmLoginLockGuard {
    _guard: tokio::sync::OwnedMutexGuard<()>,
}

#[async_trait]
impl HsmLoginLock for LocalHsmLoginLock {
    async fn acquire(&self, _slot_id: usize) -> InterfaceResult<Box<dyn HsmLoginLockGuard>> {
        Ok(Box::new(LocalHsmLoginLockGuard {
            _guard: Arc::clone(&self.lock).lock_owned().await,
        }))
    }
}

#[async_trait]
impl HsmLoginLockGuard for LocalHsmLoginLockGuard {
    async fn release(self: Box<Self>) -> InterfaceResult<()> {
        Ok(())
    }
}

impl<P: HsmProvider> BaseHsm<P> {
    /// Run `f` on a pooled session of `slot_id` inside `spawn_blocking`.
    ///
    /// The session is checked back in only when `f` succeeds; on error the guard
    /// is dropped, which closes the session instead of returning it to the pool.
    async fn with_session<T, F>(
        &self,
        slot_id: usize,
        for_signature: bool,
        f: F,
    ) -> InterfaceResult<T>
    where
        T: Send + 'static,
        F: FnOnce(&SlotManager, &Session) -> InterfaceResult<T> + Send + 'static,
    {
        let slot = self.get_slot(slot_id)?;
        prepare_login_if_pending(slot.login_pending(), || {
            self.prepare_login(slot_id, Arc::clone(&slot))
        })
        .await?;
        let permit = slot.acquire_session_permit().await?;
        let (slot, permit) = if let Some(permit) = permit {
            (slot, permit)
        } else {
            // a reconfiguration replaced the slot while this request waited
            let slot = self.get_slot(slot_id)?;
            let permit = slot.acquire_session_permit().await?.ok_or_else(|| {
                InterfaceError::Default(format!(
                    "slot {slot_id} was reconfigured twice during the request: retry it"
                ))
            })?;
            (slot, permit)
        };
        tokio::task::spawn_blocking(move || {
            let checked_out = if for_signature {
                slot.checkout_session_for_signature()?
            } else {
                slot.checkout_session()?
            };
            let session = SessionGuard::new(&slot, checked_out, permit);
            let result = f(&slot, session.session()?)?;
            session.checkin();
            Ok(result)
        })
        .await
        .map_err(|e| InterfaceError::Default(format!("spawn_blocking error: {e}")))?
    }

    async fn prepare_login(&self, slot_id: usize, slot: Arc<SlotManager>) -> InterfaceResult<()> {
        let login_lock = self.login_lock.read().await.clone();
        let guard = login_lock.acquire(slot_id).await?;
        let worker = tokio::spawn(async move {
            let slot_for_login = Arc::clone(&slot);
            let login_task =
                tokio::task::spawn_blocking(move || slot_for_login.ensure_login_session());
            let login_result = map_login_result(login_task.await);
            let release_result = guard.release().await;
            combine_login_and_release_results(login_result, release_result)
        });
        worker
            .await
            .map_err(|e| InterfaceError::Default(format!("HSM login task failed: {e}")))?
    }
}

fn combine_login_and_release_results(
    login_result: InterfaceResult<()>,
    release_result: InterfaceResult<()>,
) -> InterfaceResult<()> {
    match (login_result, release_result) {
        (Err(login_error), Err(release_error)) => Err(InterfaceError::Default(format!(
            "HSM login failed: {login_error}; shared login lock release failed: {release_error}"
        ))),
        (Err(login_error), Ok(())) => Err(login_error),
        (Ok(()), Err(release_error)) => Err(release_error),
        (Ok(()), Ok(())) => Ok(()),
    }
}

fn map_login_result(
    result: Result<crate::HResult<()>, tokio::task::JoinError>,
) -> InterfaceResult<()> {
    result
        .map_err(|e| InterfaceError::Default(format!("spawn_blocking error: {e}")))?
        .map_err(InterfaceError::from)
}

async fn prepare_login_if_pending<F, Fut>(
    login_pending: bool,
    prepare_login: F,
) -> InterfaceResult<()>
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = InterfaceResult<()>>,
{
    if login_pending {
        prepare_login().await
    } else {
        Ok(())
    }
}

/// Fetch signing-key metadata from the handle cache, populating it on miss.
fn cached_signing_metadata(
    session: &Session,
    handle: CK_OBJECT_HANDLE,
    not_found: &str,
) -> InterfaceResult<SigningKeyMetadata> {
    if let Some(meta) = session.object_handles_cache().get_metadata(handle)? {
        return Ok(meta);
    }
    let meta = session
        .get_signing_key_metadata(handle)?
        .ok_or_else(|| InterfaceError::InvalidRequest(not_found.to_owned()))?;
    session
        .object_handles_cache()
        .insert_metadata(handle, meta.clone())?;
    Ok(meta)
}

#[async_trait]
impl<P: HsmProvider> HSM for BaseHsm<P> {
    async fn configure_login_lock(&self, login_lock: Arc<dyn HsmLoginLock>) -> InterfaceResult<()> {
        *self.login_lock.write().await = login_lock;
        Ok(())
    }

    async fn get_available_slot_list(&self) -> InterfaceResult<Vec<usize>> {
        Ok(self.get_available_slot_list()?)
    }

    async fn reconfigure_slots(
        &self,
        slot_passwords: &HashMap<usize, Option<Zeroizing<String>>>,
    ) -> InterfaceResult<SlotReconfiguration> {
        Ok(SlotReconfiguration {
            pin_not_verified: self.reconfigure_slots(slot_passwords).await?,
        })
    }

    async fn check_slot(&self, slot_id: usize) -> InterfaceResult<()> {
        let slot = self.get_slot(slot_id)?;
        tokio::task::spawn_blocking(move || {
            slot.get_supported_mechanisms()?;
            slot.check_user_pin()?;
            Ok(())
        })
        .await
        .map_err(|e| InterfaceError::Default(format!("spawn_blocking error: {e}")))?
    }

    async fn get_supported_algorithms(
        &self,
        slot_id: usize,
    ) -> InterfaceResult<Vec<CryptoAlgorithm>> {
        let slot = self.get_slot(slot_id)?;
        prepare_login_if_pending(slot.login_pending(), || {
            self.prepare_login(slot_id, Arc::clone(&slot))
        })
        .await?;
        tokio::task::spawn_blocking(move || {
            crate::base_hsm::algorithms_for_slot(&slot).map_err(InterfaceError::from)
        })
        .await
        .map_err(|e| InterfaceError::Default(format!("spawn_blocking error: {e}")))?
    }

    async fn create_key<'a>(
        &'a self,
        slot_id: usize,
        id: &'a [u8],
        algorithm: HsmKeyAlgorithm,
        key_length_in_bits: usize,
        sensitive: bool,
        tags: &'a HashSet<String>,
    ) -> InterfaceResult<()> {
        let id = id.to_vec();
        let tags = tags.clone();
        self.with_session(slot_id, false, move |_, session| {
            if session.get_object_handle(&id).is_ok() {
                return Err(InterfaceError::Default(
                    "A secret key with this id already exists".to_owned(),
                ));
            }
            match algorithm {
                HsmKeyAlgorithm::AES => {
                    let key_size = match key_length_in_bits {
                        128 => AesKeySize::Aes128,
                        256 => AesKeySize::Aes256,
                        x => {
                            return Err(InterfaceError::Default(format!(
                                "Invalid key length: {x} bits, for and HSM AES key"
                            )));
                        }
                    };
                    let _ = session.generate_aes_key(&id, key_size, sensitive, Some(&tags))?;
                }
            }

            Ok(())
        })
        .await
    }

    async fn create_key_with_usage<'a>(
        &'a self,
        slot_id: usize,
        id: &'a [u8],
        algorithm: HsmKeyAlgorithm,
        key_length_in_bits: usize,
        usage: KeyUsageFlags,
        tags: &'a HashSet<String>,
    ) -> InterfaceResult<()> {
        let id = id.to_vec();
        let tags = tags.clone();
        self.with_session(slot_id, false, move |_, session| {
            if session.get_object_handle(&id).is_ok() {
                return Err(InterfaceError::Default(
                    "A secret key with this id already exists".to_owned(),
                ));
            }
            match algorithm {
                HsmKeyAlgorithm::AES => {
                    let key_length_in_bytes = match key_length_in_bits {
                        128 => 16,
                        256 => 32,
                        x => {
                            return Err(InterfaceError::Default(format!(
                                "Invalid key length: {x} bits, for and HSM AES key"
                            )));
                        }
                    };
                    session.generate_aes_key_with_usage(&id, key_length_in_bytes, usage, &tags)?;
                }
            }
            Ok(())
        })
        .await
    }

    fn supports_key_templates(&self) -> bool {
        P::capabilities().key_distribution.supports_key_templates
    }

    fn enforces_key_templates(&self) -> bool {
        P::capabilities().key_distribution.enforces_key_templates
    }

    async fn supports_sp800_108_counter_kdf(&self, slot_id: usize) -> InterfaceResult<bool> {
        let slot = self.get_slot(slot_id)?;
        tokio::task::spawn_blocking(move || {
            Ok(slot
                .get_supported_mechanisms()?
                .contains(&CKM_SP800_108_COUNTER_KDF))
        })
        .await
        .map_err(|e| InterfaceError::Default(format!("spawn_blocking error: {e}")))?
    }

    async fn has_unwrap_template(&self, slot_id: usize, key_id: &[u8]) -> InterfaceResult<bool> {
        let key_id = key_id.to_vec();
        self.with_session(slot_id, false, move |_, session| {
            let handle = session.get_object_handle(&key_id)?;
            Ok(session.has_unwrap_template(handle)?)
        })
        .await
    }

    async fn check_distribution_kek(
        &self,
        slot_id: usize,
        key_id: &[u8],
        uid: &str,
    ) -> InterfaceResult<()> {
        let key_id = key_id.to_vec();
        let uid = uid.to_owned();
        self.with_session(slot_id, false, move |_, session| {
            let handle = session.get_object_handle(&key_id)?;
            session
                .distribution_kek_violation(handle)?
                .map_or(Ok(()), |violation| {
                    Err(InterfaceError::InvalidRequest(format!(
                        "distribution KEK {uid} does not meet the requirements: {violation}"
                    )))
                })
        })
        .await
    }

    async fn derive_and_wrap(
        &self,
        slot_id: usize,
        base_key_id: &[u8],
        wrapping_key_id: &[u8],
        derivation: Sp800108Derivation<'_>,
    ) -> InterfaceResult<Vec<u8>> {
        let base_key_id = base_key_id.to_vec();
        let wrapping_key_id = wrapping_key_id.to_vec();
        let label = derivation.label.to_vec();
        let Sp800108Derivation {
            counter,
            length_in_bits,
            ..
        } = derivation;
        self.with_session(slot_id, false, move |slot, session| {
            let base = session.get_object_handle(&base_key_id)?;
            let wrapping = session
                .get_object_handle(&wrapping_key_id)
                .map_err(|e| match e {
                    HError::ObjectNotFound(_) => InterfaceError::ItemNotFound(format!(
                        "wrapping key {} on HSM slot {slot_id}",
                        String::from_utf8_lossy(&wrapping_key_id)
                    )),
                    other => other.into(),
                })?;
            let mechanism =
                aes_key_wrap_mechanism(slot, slot_id, &CryptoAlgorithm::AesKeyWrapPad, false)?
                    .mechanism;
            Ok(session.derive_and_wrap_sp800_108(
                base,
                wrapping,
                mechanism,
                &label,
                counter,
                length_in_bits,
            )?)
        })
        .await
    }

    async fn unwrap_key(
        &self,
        slot_id: usize,
        unwrapping_key_id: &[u8],
        key_id: &[u8],
        wrapped: &[u8],
        usage: KeyUsageFlags,
        tags: &HashSet<String>,
    ) -> InterfaceResult<()> {
        let unwrapping_key_id = unwrapping_key_id.to_vec();
        let key_id = key_id.to_vec();
        let wrapped = wrapped.to_vec();
        let tags = tags.clone();
        self.with_session(slot_id, false, move |slot, session| {
            if session.get_object_handle(&key_id).is_ok() {
                return Err(InterfaceError::Default(
                    "A secret key with this id already exists".to_owned(),
                ));
            }
            let unwrapping =
                session
                    .get_object_handle(&unwrapping_key_id)
                    .map_err(|e| match e {
                        HError::ObjectNotFound(_) => InterfaceError::ItemNotFound(format!(
                            "unwrapping key {} on HSM slot {slot_id}",
                            String::from_utf8_lossy(&unwrapping_key_id)
                        )),
                        other => other.into(),
                    })?;
            let mechanism =
                aes_key_wrap_mechanism(slot, slot_id, &CryptoAlgorithm::AesKeyWrapPad, true)?
                    .mechanism;
            session
                .unwrap_to_token_aes_key(unwrapping, mechanism, &key_id, &wrapped, usage, &tags)?;
            Ok(())
        })
        .await
    }

    async fn create_keypair<'a>(
        &'a self,
        slot_id: usize,
        ids: HsmKeyPairIds<'a>,
        algorithm: HsmKeypairAlgorithm,
        key_length_in_bits: usize,
        sensitive: bool,
        tags: &'a HashSet<String>,
    ) -> InterfaceResult<()> {
        let HsmKeyPairIds {
            private: sk_id,
            public: pk_id,
        } = ids;
        let sk_id = sk_id.to_vec();
        let pk_id = pk_id.to_vec();
        let tags = tags.clone();
        self.with_session(slot_id, false, move |_, session| {
            if session.get_object_handle(&sk_id).is_ok() {
                return Err(InterfaceError::Default(
                    "A private key with this ID already exists".to_owned(),
                ));
            }
            if session.get_object_handle(&pk_id).is_ok() {
                return Err(InterfaceError::Default(
                    "A public key with this ID and the '_pk' suffix already exists".to_owned(),
                ));
            }
            generate_hsm_keypair(
                session,
                &sk_id,
                &pk_id,
                algorithm,
                key_length_in_bits,
                sensitive,
                &tags,
            )
        })
        .await
    }

    async fn export(&self, slot_id: usize, object_id: &[u8]) -> InterfaceResult<Option<HsmObject>> {
        let object_id = object_id.to_vec();
        self.with_session(slot_id, false, move |_, session| {
            let handle = session.get_object_handle(&object_id)?;
            Ok(session.export_key(handle)?)
        })
        .await
    }

    async fn delete(&self, slot_id: usize, object_id: &[u8]) -> InterfaceResult<()> {
        let object_id = object_id.to_vec();
        self.with_session(slot_id, false, move |_, session| {
            let handle = session.get_object_handle(&object_id)?;
            session.destroy_object(handle)?;
            session.delete_object_handle(&object_id)?;
            Ok(())
        })
        .await
    }

    async fn find(
        &self,
        slot_id: usize,
        object_filter: HsmObjectFilter,
    ) -> InterfaceResult<Vec<Vec<u8>>> {
        self.with_session(slot_id, false, move |_, session| {
            let handles = session.list_objects(object_filter)?;
            let mut object_ids = Vec::with_capacity(handles.len());
            for handle in handles {
                if let Ok(Some(object_id)) = session.get_object_id(handle) {
                    // Pre-populate the object handle cache so that subsequent
                    // export()/get_object_handle() calls get a cache hit instead of
                    // re-searching via find_by_id_or_label() which may fail due to
                    // CKA_ID/CKA_LABEL asymmetry.
                    drop(session.cache_object_handle(&object_id, handle));
                    object_ids.push(object_id);
                } else {
                    debug!("Invalid object, skipping");
                }
            }
            Ok(object_ids)
        })
        .await
    }

    async fn encrypt<'a>(
        &'a self,
        slot_id: usize,
        key_id: &'a [u8],
        algorithm: CryptoAlgorithm,
        data: &'a [u8],
        iv_counter_nonce: &'a [u8],
    ) -> InterfaceResult<EncryptedContent> {
        let key_id = key_id.to_vec();
        let data = Zeroizing::new(data.to_vec());
        let iv_counter_nonce = iv_counter_nonce.to_vec();
        self.with_session(slot_id, false, move |slot, session| {
            let handle = session.get_object_handle(&key_id)?;
            if matches!(
                algorithm,
                CryptoAlgorithm::AesKeyWrap | CryptoAlgorithm::AesKeyWrapPad
            ) {
                let m = aes_key_wrap_mechanism(slot, slot_id, &algorithm, false)?;
                Ok(EncryptedContent {
                    ciphertext: session.aes_key_wrap(handle, m, &data)?,
                    ..Default::default()
                })
            } else {
                Ok(session.encrypt(
                    handle,
                    algorithm.into(),
                    &data,
                    (!iv_counter_nonce.is_empty()).then_some(&iv_counter_nonce),
                )?)
            }
        })
        .await
    }

    async fn decrypt(
        &self,
        slot_id: usize,
        key_id: &[u8],
        algorithm: CryptoAlgorithm,
        data: &[u8],
    ) -> InterfaceResult<Zeroizing<Vec<u8>>> {
        let key_id = key_id.to_vec();
        let data = data.to_vec();
        self.with_session(slot_id, false, move |slot, session| {
            let handle = session.get_object_handle(&key_id)?;
            if matches!(
                algorithm,
                CryptoAlgorithm::AesKeyWrap | CryptoAlgorithm::AesKeyWrapPad
            ) {
                let m = aes_key_wrap_mechanism(slot, slot_id, &algorithm, true)?;
                Ok(session.aes_key_unwrap(handle, m, &data)?)
            } else {
                Ok(session.decrypt(handle, algorithm.into(), &data)?)
            }
        })
        .await
    }

    async fn set_key_wrap(
        &self,
        slot_id: usize,
        key_id: &[u8],
        enabled: bool,
    ) -> InterfaceResult<()> {
        let key_id = key_id.to_vec();
        self.with_session(slot_id, false, move |_, session| {
            let handle = session.get_object_handle(&key_id)?;
            Ok(session.set_wrap_attributes(handle, enabled)?)
        })
        .await
    }

    async fn wrap_key(
        &self,
        slot_id: usize,
        wrapping_key_id: &[u8],
        key_id: &[u8],
        algorithm: KeyWrapAlgorithm,
    ) -> InterfaceResult<Vec<u8>> {
        let wrapping_key_id = wrapping_key_id.to_vec();
        let key_id = key_id.to_vec();
        self.with_session(slot_id, false, move |slot, session| {
            // before the mechanism: a non-extractable key is `Sensitive` on any slot
            let key = session.get_object_handle(&key_id)?;
            session.ensure_extractable(key)?;
            // `ItemNotFound` tells the caller that this slot has no such wrapping key
            let wrapping = session
                .get_object_handle(&wrapping_key_id)
                .map_err(|e| match e {
                    HError::ObjectNotFound(_) => InterfaceError::ItemNotFound(format!(
                        "wrapping key {} on HSM slot {slot_id}",
                        String::from_utf8_lossy(&wrapping_key_id)
                    )),
                    other => other.into(),
                })?;
            let mechanism_type = match algorithm {
                KeyWrapAlgorithm::AesKeyWrap => {
                    aes_key_wrap_mechanism(slot, slot_id, &CryptoAlgorithm::AesKeyWrap, false)?
                        .mechanism
                }
                KeyWrapAlgorithm::AesKeyWrapPad => {
                    aes_key_wrap_mechanism(slot, slot_id, &CryptoAlgorithm::AesKeyWrapPad, false)?
                        .mechanism
                }
                KeyWrapAlgorithm::RsaOaepSha1 | KeyWrapAlgorithm::RsaOaepSha256 => {
                    CKM_RSA_PKCS_OAEP
                }
                KeyWrapAlgorithm::RsaAesKeyWrapSha1 | KeyWrapAlgorithm::RsaAesKeyWrapSha256 => {
                    CKM_RSA_AES_KEY_WRAP
                }
                KeyWrapAlgorithm::EcdhAesKeyWrapSha256 => CKM_ECDH_AES_KEY_WRAP,
            };
            // OAEP is left to `C_WrapKey` itself (and `supports_oaep_key_wrap`); an AES mechanism
            // may be offered single-part only, and `CKM_RSA_AES_KEY_WRAP` is not on every token
            let needs_wrap_flag = !matches!(
                algorithm,
                KeyWrapAlgorithm::RsaOaepSha1 | KeyWrapAlgorithm::RsaOaepSha256
            );
            let offers_wrap = !needs_wrap_flag
                || slot
                    .get_mechanism_info(mechanism_type)
                    .is_ok_and(|info| info.flags & CKF_WRAP != 0);
            if !offers_wrap {
                return Err(HError::Default(format!(
                    "{algorithm:?} C_WrapKey is not offered by HSM slot {slot_id}"
                ))
                .into());
            }
            Ok(session.wrap_key(wrapping, key, mechanism_type, algorithm)?)
        })
        .await
    }

    async fn rewrap_under_ecdh(
        &self,
        slot_id: usize,
        ec_key_id: &[u8],
        request: EcdhRewrap<'_>,
    ) -> InterfaceResult<Vec<u8>> {
        let ec_key_id = ec_key_id.to_vec();
        let encapsulated_point = request.encapsulated_point.to_vec();
        let encapsulation_info = request.encapsulation_info.to_vec();
        let peer_point = request.peer_point.to_vec();
        let shared_info = request.shared_info.to_vec();
        self.with_session(slot_id, false, move |_, session| {
            let ec_key = session.get_object_handle(&ec_key_id)?;
            Ok(session.rewrap_ecdh_derived_key(
                ec_key,
                &encapsulated_point,
                &encapsulation_info,
                &peer_point,
                &shared_info,
            )?)
        })
        .await
    }

    async fn rewrap_rsa_oaep_under_ecdh(
        &self,
        slot_id: usize,
        rsa_key_id: &[u8],
        ec_key_id: &[u8],
        request: RsaOaepRewrap<'_>,
    ) -> InterfaceResult<Vec<u8>> {
        let rsa_key_id = rsa_key_id.to_vec();
        let ec_key_id = ec_key_id.to_vec();
        let wrapped = request.wrapped.to_vec();
        let peer_point = request.peer_point.to_vec();
        let shared_info = request.shared_info.to_vec();
        let digest = if request.oaep_sha256 {
            RsaOaepDigest::SHA256
        } else {
            RsaOaepDigest::SHA1
        };
        self.with_session(slot_id, false, move |_, session| {
            let rsa_key = session.get_object_handle(&rsa_key_id)?;
            let ec_key = session.get_object_handle(&ec_key_id)?;
            Ok(session.rewrap_rsa_oaep_under_ecdh(
                rsa_key,
                digest,
                &wrapped,
                ec_key,
                &peer_point,
                &shared_info,
            )?)
        })
        .await
    }

    async fn sign_with_metadata(
        &self,
        slot_id: usize,
        key_id: &[u8],
        resolve_algorithm: Box<
            dyn for<'a> Fn(&'a SigningKeyMetadata) -> InterfaceResult<SigningAlgorithm>
                + Send
                + Sync
                + 'static,
        >,
        data: &[u8],
    ) -> InterfaceResult<Vec<u8>> {
        let key_id = key_id.to_vec();
        let data = data.to_vec();
        self.with_session(slot_id, true, move |_, session| {
            let handle = session.get_object_handle(&key_id)?;
            let metadata =
                cached_signing_metadata(session, handle, "Sign: key not found on the HSM")?;
            let algorithm = resolve_algorithm(&metadata)?;
            Ok(session.sign(handle, algorithm.into(), &data)?)
        })
        .await
    }

    async fn verify_with_metadata(
        &self,
        slot_id: usize,
        key_id: &[u8],
        resolve_algorithm: Box<
            dyn for<'a> Fn(&'a SigningKeyMetadata) -> InterfaceResult<SigningAlgorithm>
                + Send
                + Sync
                + 'static,
        >,
        data: &[u8],
        signature: &[u8],
    ) -> InterfaceResult<bool> {
        let key_id = key_id.to_vec();
        let data = data.to_vec();
        let signature = signature.to_vec();
        self.with_session(slot_id, true, move |_, session| {
            let handle = session.get_object_handle(&key_id)?;
            let metadata = cached_signing_metadata(
                session,
                handle,
                "SignatureVerify: key not found on the HSM",
            )?;
            let algorithm = resolve_algorithm(&metadata)?;
            Ok(session.verify(handle, algorithm.into(), &data, &signature)?)
        })
        .await
    }

    async fn mac_with_metadata(
        &self,
        slot_id: usize,
        key_id: &[u8],
        resolve_algorithm: Box<
            dyn for<'a> Fn(&'a MacKeyMetadata) -> InterfaceResult<MacAlgorithm>
                + Send
                + Sync
                + 'static,
        >,
        data: &[u8],
    ) -> InterfaceResult<Vec<u8>> {
        let key_id = key_id.to_vec();
        let data = data.to_vec();
        self.with_session(slot_id, true, move |_, session| {
            let handle = session.get_object_handle(&key_id)?;
            let metadata =
                cached_signing_metadata(session, handle, "MAC: key not found on the HSM")?;
            let algorithm = resolve_algorithm(&MacKeyMetadata {
                key_type: metadata.key_type,
            })?;
            Ok(session.mac(handle, algorithm, &data)?)
        })
        .await
    }

    async fn verify_mac_with_metadata(
        &self,
        slot_id: usize,
        key_id: &[u8],
        resolve_algorithm: Box<
            dyn for<'a> Fn(&'a MacKeyMetadata) -> InterfaceResult<MacAlgorithm>
                + Send
                + Sync
                + 'static,
        >,
        data: &[u8],
        mac_data: &[u8],
    ) -> InterfaceResult<bool> {
        let key_id = key_id.to_vec();
        let data = data.to_vec();
        let mac_data = mac_data.to_vec();
        self.with_session(slot_id, true, move |_, session| {
            let handle = session.get_object_handle(&key_id)?;
            let metadata =
                cached_signing_metadata(session, handle, "MACVerify: key not found on the HSM")?;
            let algorithm = resolve_algorithm(&MacKeyMetadata {
                key_type: metadata.key_type,
            })?;
            if algorithm == MacAlgorithm::AesGmac && mac_data.len() < AES_GMAC_IV_LENGTH {
                return Err(InterfaceError::InvalidRequest(format!(
                    "AES-GMAC MAC data must start with a {AES_GMAC_IV_LENGTH}-byte IV, got {} bytes",
                    mac_data.len()
                )));
            }
            Ok(session.verify_mac(handle, algorithm, &data, &mac_data)?)
        })
        .await
    }

    async fn get_key_type(
        &self,
        slot_id: usize,
        key_id: &[u8],
    ) -> InterfaceResult<Option<KeyType>> {
        let key_id = key_id.to_vec();
        self.with_session(slot_id, false, move |_, session| {
            let handle = session.get_object_handle(&key_id)?;
            Ok(session.get_key_type(handle)?)
        })
        .await
    }

    async fn get_key_metadata(
        &self,
        slot_id: usize,
        key_id: &[u8],
    ) -> InterfaceResult<Option<KeyMetadata>> {
        let key_id = key_id.to_vec();
        self.with_session(slot_id, false, move |_, session| {
            let handle = session.get_object_handle(&key_id)?;
            Ok(session.get_key_metadata(handle)?)
        })
        .await
    }

    async fn get_key_provenance(
        &self,
        slot_id: usize,
        key_id: &[u8],
    ) -> InterfaceResult<Option<KeyProvenance>> {
        let key_id = key_id.to_vec();
        self.with_session(slot_id, false, move |_, session| {
            if !session.object_exists(&key_id)? {
                return Ok(None);
            }
            let handle = session.get_object_handle(&key_id)?;
            Ok(Some(session.get_key_provenance(handle)?))
        })
        .await
    }

    async fn generate_random(&self, slot_id: usize, len: usize) -> InterfaceResult<Vec<u8>> {
        self.with_session(slot_id, false, move |_, session| {
            Ok(session.generate_random(len)?)
        })
        .await
    }

    async fn seed_random(&self, slot_id: usize, seed: &[u8]) -> InterfaceResult<()> {
        let seed = seed.to_vec();
        self.with_session(slot_id, false, move |_, session| {
            Ok(session.seed_random(&seed)?)
        })
        .await
    }

    /// Writes the KMIP validity period into `CKA_START_DATE`/`CKA_END_DATE` of the key.
    async fn set_key_validity_dates(
        &self,
        slot_id: usize,
        key_id: &[u8],
        start: Option<time::Date>,
        end: Option<time::Date>,
    ) -> InterfaceResult<()> {
        let key_id = key_id.to_vec();
        self.with_session(slot_id, false, move |_, session| {
            let handle = session.get_object_handle(&key_id)?;
            Ok(session.set_validity_dates(handle, start, end)?)
        })
        .await
    }

    /// Persists the rotation schedule in the tagged `CKA_LABEL` of the key.
    async fn set_key_rotation_schedule(
        &self,
        slot_id: usize,
        key_id: &[u8],
        schedule: RotationSchedule,
    ) -> InterfaceResult<()> {
        let key_id = key_id.to_vec();
        self.with_session(slot_id, false, move |_, session| {
            let handle = session.get_object_handle(&key_id)?;
            Ok(session.set_rotation_schedule(handle, &schedule)?)
        })
        .await
    }

    fn supports_key_dates(&self) -> bool {
        P::capabilities().supports_key_dates
    }

    /// Sets `CKA_LABEL` on the key identified by `key_id`.
    async fn set_key_label(
        &self,
        slot_id: usize,
        key_id: &[u8],
        label: &str,
    ) -> InterfaceResult<()> {
        let key_id = key_id.to_vec();
        let label = label.to_owned();
        self.with_session(slot_id, false, move |_, session| {
            let handle = session.get_object_handle(&key_id)?;
            Ok(session.set_label(handle, &label)?)
        })
        .await
    }

    fn hsm_lib(&self) -> Option<&dyn std::any::Any> {
        Some(self.hsm_lib())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};

    use super::{InterfaceError, combine_login_and_release_results, prepare_login_if_pending};

    #[test]
    fn login_and_release_failures_are_both_preserved() {
        let result = combine_login_and_release_results(
            Err(InterfaceError::Default("invalid HSM PIN".to_owned())),
            Err(InterfaceError::Default(
                "database lock unavailable".to_owned(),
            )),
        );

        let error = result.expect_err("both failures must be returned");
        let message = error.to_string();
        assert!(message.contains("invalid HSM PIN"), "{message}");
        assert!(message.contains("database lock unavailable"), "{message}");
    }

    #[tokio::test]
    async fn pending_login_runs_preparation_and_propagates_errors() {
        let prepared = AtomicBool::new(false);
        let result = prepare_login_if_pending(true, || async {
            prepared.store(true, Ordering::SeqCst);
            Ok(())
        })
        .await;

        result.expect("login preparation should succeed");
        assert!(prepared.load(Ordering::SeqCst));

        let result = prepare_login_if_pending(true, || async {
            Err(InterfaceError::Default(
                "login preparation failed".to_owned(),
            ))
        })
        .await;
        assert!(matches!(result, Err(InterfaceError::Default(_))));
    }

    #[tokio::test]
    async fn completed_login_skips_preparation() {
        let prepared = AtomicBool::new(false);
        let result = prepare_login_if_pending(false, || async {
            prepared.store(true, Ordering::SeqCst);
            Ok(())
        })
        .await;

        result.expect("completed login should succeed");
        assert!(!prepared.load(Ordering::SeqCst));
    }
}
