use std::{
    collections::HashMap,
    marker::PhantomData,
    sync::{Arc, Mutex, MutexGuard},
    time::{Duration, Instant},
};

use cosmian_kms_interfaces::{CryptoAlgorithm, HsmLoginLock};
use cosmian_logger::debug;
use pkcs11_sys::{
    CK_MECHANISM_TYPE, CKF_DECRYPT, CKF_ENCRYPT, CKF_UNWRAP, CKF_WRAP, CKM_AES_CBC, CKM_AES_GCM,
    CKM_AES_KEY_WRAP, CKM_AES_KEY_WRAP_KWP, CKM_AES_KEY_WRAP_PAD, CKM_RSA_PKCS_OAEP, CKM_SHA256,
};
#[cfg(feature = "non-fips")]
use pkcs11_sys::{CKM_RSA_PKCS, CKM_SHA_1};
use tokio::sync::RwLock as AsyncRwLock;
use zeroize::Zeroizing;

use crate::{
    HError, HResult, SlotManager,
    hsm_capabilities::{HsmCapabilities, HsmProvider},
    hsm_lib::HsmLib,
};

pub struct DefaultCapabilityProvider;
impl HsmProvider for DefaultCapabilityProvider {
    fn capabilities() -> HsmCapabilities {
        HsmCapabilities::default()
    }
}

#[cfg(not(feature = "non-fips"))]
fn add_supported_oaep_algorithms(
    supported_hashes: &[pkcs11_sys::CK_MECHANISM_TYPE],
    algorithms: &mut Vec<CryptoAlgorithm>,
) {
    if supported_hashes.contains(&CKM_SHA256) {
        algorithms.push(CryptoAlgorithm::RsaOaepSha256);
    }
}

#[cfg(feature = "non-fips")]
fn add_supported_oaep_algorithms(
    supported_hashes: &[pkcs11_sys::CK_MECHANISM_TYPE],
    algorithms: &mut Vec<CryptoAlgorithm>,
) {
    if supported_hashes.contains(&CKM_SHA_1) {
        algorithms.push(CryptoAlgorithm::RsaOaepSha1);
    }
    if supported_hashes.contains(&CKM_SHA256) {
        algorithms.push(CryptoAlgorithm::RsaOaepSha256);
    }
}

/// Query a slot's supported cryptographic algorithms, computed once per slot and cached.
pub(crate) fn algorithms_for_slot(slot: &SlotManager) -> HResult<Vec<CryptoAlgorithm>> {
    if let Some(algorithms) = slot.supported_algorithms.get() {
        return Ok(algorithms.clone());
    }
    let mechanisms = slot.get_supported_mechanisms()?;
    let session = slot.open_session(true)?;
    let supported_hashes = session.get_supported_oaep_hash()?;
    let mut algorithms = Vec::new();
    let kwp_pad_is_rfc5649 = slot.capabilities().aes.key_wrap_pad_is_rfc5649;

    for &mechanism in &mechanisms {
        match mechanism {
            CKM_AES_CBC => algorithms.push(CryptoAlgorithm::AesCbc),
            CKM_AES_GCM => algorithms.push(CryptoAlgorithm::AesGcm),
            // RSAES-PKCS1-v1_5 is not approved: never offered by a FIPS build.
            #[cfg(feature = "non-fips")]
            CKM_RSA_PKCS => algorithms.push(CryptoAlgorithm::RsaPkcsV15),
            CKM_RSA_PKCS_OAEP => {
                add_supported_oaep_algorithms(&supported_hashes, &mut algorithms);
            }
            CKM_AES_KEY_WRAP => push_once(&mut algorithms, CryptoAlgorithm::AesKeyWrap),
            CKM_AES_KEY_WRAP_KWP => push_once(&mut algorithms, CryptoAlgorithm::AesKeyWrapPad),
            CKM_AES_KEY_WRAP_PAD if kwp_pad_is_rfc5649 => {
                push_once(&mut algorithms, CryptoAlgorithm::AesKeyWrapPad);
            }
            _ => {}
        }
    }

    // A concurrent first call may have filled the cache already: both results are identical.
    Ok(slot.supported_algorithms.get_or_init(|| algorithms).clone())
}

fn push_once(algorithms: &mut Vec<CryptoAlgorithm>, algorithm: CryptoAlgorithm) {
    if !algorithms.contains(&algorithm) {
        algorithms.push(algorithm);
    }
}

/// PKCS#11 mechanism and API used for AES-KW/AES-KWP on a slot.
#[derive(Debug, Clone, Copy)]
pub(crate) struct AesKeyWrapMechanism {
    pub(crate) mechanism: CK_MECHANISM_TYPE,
    /// `true`: single-part `C_Encrypt`/`C_Decrypt`; `false`: `C_WrapKey`/`C_UnwrapKey` via an
    /// ephemeral session object.
    pub(crate) single_part: bool,
}

/// Pick the AES-KW/KWP mechanism for `algorithm` on `slot`, preferring single-part
/// encrypt/decrypt and falling back to `C_WrapKey`/`C_UnwrapKey`.
pub(crate) fn aes_key_wrap_mechanism(
    slot: &SlotManager,
    slot_id: usize,
    algorithm: &CryptoAlgorithm,
    unwrap: bool,
) -> HResult<AesKeyWrapMechanism> {
    let candidates: &[CK_MECHANISM_TYPE] = match algorithm {
        CryptoAlgorithm::AesKeyWrap => &[CKM_AES_KEY_WRAP],
        CryptoAlgorithm::AesKeyWrapPad if slot.capabilities().aes.key_wrap_pad_is_rfc5649 => {
            &[CKM_AES_KEY_WRAP_KWP, CKM_AES_KEY_WRAP_PAD]
        }
        CryptoAlgorithm::AesKeyWrapPad => &[CKM_AES_KEY_WRAP_KWP],
        _ => return Err(HError::Default("not an AES key-wrap algorithm".to_owned())),
    };
    let (op_flag, key_flag, op) = if unwrap {
        (CKF_DECRYPT, CKF_UNWRAP, "decrypt/unwrap")
    } else {
        (CKF_ENCRYPT, CKF_WRAP, "encrypt/wrap")
    };
    for &mechanism in candidates {
        let Ok(info) = slot.get_mechanism_info(mechanism) else {
            continue;
        };
        let single_part = info.flags & op_flag != 0;
        if !single_part && info.flags & key_flag == 0 {
            return Err(HError::Default(format!(
                "mechanism {mechanism:#x} supports neither single-part nor key {op} on this slot"
            )));
        }
        return Ok(AesKeyWrapMechanism {
            mechanism,
            single_part,
        });
    }
    Err(HError::Default(format!(
        "{algorithm:?} is not offered by HSM slot {slot_id}"
    )))
}

struct SlotState {
    password: Option<Zeroizing<String>>,
    slot: Option<Arc<SlotManager>>,
}

/// Longest wait for the running operations of a slot to finish before a reconfiguration gives up
/// and changes nothing.
const SLOT_DRAIN_TIMEOUT: Duration = Duration::from_secs(30);

/// How the slot table of an HSM instance changes, slot IDs sorted.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct SlotDiff {
    pub added: Vec<usize>,
    pub removed: Vec<usize>,
    /// Slots kept with another PIN (or a PIN added or dropped).
    pub changed: Vec<usize>,
}

impl SlotDiff {
    /// Whether the slot table does not change.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.added.is_empty() && self.removed.is_empty() && self.changed.is_empty()
    }
}

/// PIN equality in constant time for PINs of equal length.
fn same_pin(a: Option<&String>, b: Option<&String>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(a), Some(b)) => a.len() == b.len() && openssl::memcmp::eq(a.as_bytes(), b.as_bytes()),
        _ => false,
    }
}

/// Compare the slot → PIN maps of the running and of the new configuration; PINs are compared
/// in constant time.
#[must_use]
pub fn diff_slots<S: std::hash::BuildHasher>(
    old: &HashMap<usize, Option<Zeroizing<String>>, S>,
    new: &HashMap<usize, Option<Zeroizing<String>>, S>,
) -> SlotDiff {
    let mut diff = SlotDiff::default();
    for (slot, pin) in new {
        match old.get(slot) {
            None => diff.added.push(*slot),
            Some(old_pin) if !same_pin(old_pin.as_deref(), pin.as_deref()) => {
                diff.changed.push(*slot);
            }
            Some(_) => {}
        }
    }
    diff.removed = old
        .keys()
        .filter(|s| !new.contains_key(s))
        .copied()
        .collect();
    diff.added.sort_unstable();
    diff.removed.sort_unstable();
    diff.changed.sort_unstable();
    diff
}

/// How long a PIN the token refused during a reconfiguration is not tried again on its slot:
/// repeated reloads of a wrong configuration must not drive the token to `CKR_PIN_LOCKED`, and the
/// PIN may become valid later (changed on the HSM after the configuration).
const REFUSED_PIN_RETRY_DELAY: Duration = Duration::from_secs(300);

/// A PIN the token refused, and when.
type RefusedPins = HashMap<usize, (Zeroizing<String>, Instant)>;

/// The first of `slots` whose new PIN in `passwords` the token refused less than
/// [`REFUSED_PIN_RETRY_DELAY`] before `now`.
fn first_refused_again(
    refused: &RefusedPins,
    passwords: &HashMap<usize, Option<Zeroizing<String>>>,
    slots: impl IntoIterator<Item = usize>,
    now: Instant,
) -> Option<usize> {
    slots.into_iter().find(|slot| {
        refused.get(slot).is_some_and(|(refused_pin, at)| {
            now.saturating_duration_since(*at) < REFUSED_PIN_RETRY_DELAY
                && same_pin(
                    Some(&**refused_pin),
                    passwords.get(slot).and_then(Option::as_deref),
                )
        })
    })
}

pub struct BaseHsm<P: HsmProvider = DefaultCapabilityProvider> {
    hsm_lib: Arc<HsmLib>,
    slots: Mutex<HashMap<usize, SlotState>>,
    pub(crate) login_lock: AsyncRwLock<Arc<dyn HsmLoginLock>>,
    /// Serializes [`BaseHsm::reconfigure_slots`] calls.
    reconfigure_lock: tokio::sync::Mutex<()>,
    /// PINs the token refused during a reconfiguration, by slot (see
    /// [`REFUSED_PIN_RETRY_DELAY`]).
    refused_pins: Mutex<RefusedPins>,
    _provider: PhantomData<P>,
}

impl<P: HsmProvider> BaseHsm<P> {
    /// Get a reference to the underlying `HsmLib` for direct PKCS#11 function calls.
    pub const fn hsm_lib(&self) -> &Arc<HsmLib> {
        &self.hsm_lib
    }

    pub fn instantiate<Pth: AsRef<std::ffi::OsStr>>(
        path: Pth,
        passwords: HashMap<usize, Option<Zeroizing<String>>>,
    ) -> HResult<Self> {
        debug!("Using PKCS#11 library with {:?}", P::capabilities());
        let capabilities = P::capabilities();
        let hsm_lib = Arc::new(HsmLib::instantiate_with_options(
            path,
            capabilities.skip_finalize_on_drop,
        )?);
        let mut slots = HashMap::with_capacity(passwords.len());
        for (k, v) in passwords {
            slots.insert(
                k,
                SlotState {
                    password: v,
                    slot: None,
                },
            );
        }
        Ok(Self {
            hsm_lib,
            slots: Mutex::new(slots),
            login_lock: AsyncRwLock::new(Arc::new(crate::kms_hsm::LocalHsmLoginLock::default())),
            reconfigure_lock: tokio::sync::Mutex::new(()),
            refused_pins: Mutex::new(HashMap::new()),
            _provider: PhantomData,
        })
    }

    /// Replace the slot table with `passwords` (the complete new slot → PIN map) while the
    /// PKCS#11 library stays loaded: `C_Finalize` is never called.
    ///
    /// Slots that keep their PIN are not touched. Slots whose PIN changed and removed slots are
    /// drained first (their running operations finish, new ones wait, at most
    /// [`SLOT_DRAIN_TIMEOUT`]). Then the sessions of the changed slots are closed so the token
    /// logs the application out, and the changed and added slots are logged in with their new
    /// PIN, one `C_Login` each. Only when every login succeeds are the new slots swapped in and
    /// the removed ones closed; requests waiting for a session continue on the new slot.
    ///
    /// Returns the slots whose PIN could not be checked because another session of this process
    /// kept the token logged in (`CKR_USER_ALREADY_LOGGED_IN`).
    ///
    /// # Errors
    /// On a drain timeout nothing changes. On a refused login the changed slots get their previous
    /// PIN back (logged in again at their next operation) and the table is otherwise unchanged.
    /// A PIN the token refused is refused again without any `C_Login` for
    /// [`REFUSED_PIN_RETRY_DELAY`].
    pub async fn reconfigure_slots(
        &self,
        passwords: &HashMap<usize, Option<Zeroizing<String>>>,
    ) -> HResult<Vec<usize>> {
        let _serialized = self.reconfigure_lock.lock().await;
        // Managers to drain are created here when the slot was never used (no PKCS#11 call), so
        // that a request racing with the reconfiguration gets one that is drained too.
        let (diff, retiring) = {
            let mut slots = self.lock_slots()?;
            let previous: HashMap<usize, Option<Zeroizing<String>>> = slots
                .iter()
                .map(|(id, state)| (*id, state.password.clone()))
                .collect();
            let diff = diff_slots(&previous, passwords);
            let mut retiring = Vec::with_capacity(diff.changed.len() + diff.removed.len());
            for id in diff.changed.iter().chain(&diff.removed) {
                if let Some(state) = slots.get_mut(id) {
                    retiring.push((*id, self.slot_manager(*id, state)?));
                }
            }
            (diff, retiring)
        };
        if diff.is_empty() {
            return Ok(Vec::new());
        }
        let refused_again = first_refused_again(
            &self.lock_refused_pins(),
            passwords,
            diff.changed.iter().chain(&diff.added).copied(),
            Instant::now(),
        );
        if let Some(slot) = refused_again {
            return Err(HError::LoginRejected(format!(
                "slot {slot}: the token refused this PIN less than {} s ago, it is not tried \
                 again before",
                REFUSED_PIN_RETRY_DELAY.as_secs()
            )));
        }

        let mut drained = Vec::with_capacity(retiring.len());
        for (_, manager) in &retiring {
            drained.push(manager.drain(SLOT_DRAIN_TIMEOUT).await?);
        }

        let changed: Vec<Arc<SlotManager>> = retiring
            .iter()
            .filter(|(id, _)| diff.changed.contains(id))
            .map(|(_, manager)| manager.clone())
            .collect();
        let to_login: Vec<(usize, Option<Zeroizing<String>>)> = diff
            .changed
            .iter()
            .chain(&diff.added)
            .map(|id| (*id, passwords.get(id).cloned().flatten()))
            .collect();
        let hsm_lib = self.hsm_lib.clone();
        let capabilities = P::capabilities();
        let logged_in = match tokio::task::spawn_blocking(move || {
            for manager in &changed {
                manager.retire();
            }
            let mut fresh = Vec::with_capacity(to_login.len());
            let mut not_verified = Vec::new();
            let log_in_all = || {
                for (id, pin) in to_login {
                    let manager = Arc::new(
                        SlotManager::instantiate(hsm_lib.clone(), id, pin, capabilities.clone())
                            .map_err(|e| (id, e))?,
                    );
                    let verified = manager.login().map_err(|e| (id, e));
                    fresh.push((id, manager));
                    if !verified? {
                        not_verified.push(id);
                    }
                }
                Ok::<_, (usize, HError)>(())
            };
            if let Err(e) = log_in_all() {
                // closes the sessions already opened without the `C_Logout` that would also log
                // out the other instances sharing a token
                for (_, manager) in &fresh {
                    manager.retire();
                }
                return Err(e);
            }
            Ok((fresh, not_verified))
        })
        .await
        {
            Ok(Ok(logged_in)) => {
                let mut refused = self.lock_refused_pins();
                for (id, _) in &logged_in.0 {
                    refused.remove(id);
                }
                Ok(logged_in)
            }
            Ok(Err((slot, e))) => {
                if matches!(e, HError::LoginRejected(_))
                    && let Some(Some(pin)) = passwords.get(&slot)
                {
                    self.lock_refused_pins()
                        .insert(slot, (pin.clone(), Instant::now()));
                }
                Err(HError::Default(format!("slot {slot}: {e}")))
            }
            Err(e) => Err(HError::Default(format!("spawn_blocking error: {e}"))),
        };

        let result = {
            let mut slots = self.lock_slots()?;
            match logged_in {
                Ok((fresh, not_verified)) => {
                    for id in &diff.removed {
                        slots.remove(id);
                    }
                    for (id, manager) in fresh {
                        slots.insert(
                            id,
                            SlotState {
                                password: passwords.get(&id).cloned().flatten(),
                                slot: Some(manager),
                            },
                        );
                    }
                    Ok(not_verified)
                }
                Err(e) => {
                    // the table still holds the previous PINs: the next request opens a new
                    // manager with them
                    for id in &diff.changed {
                        if let Some(state) = slots.get_mut(id) {
                            state.slot = None;
                        }
                    }
                    Err(e)
                }
            }
        };

        // Requests waiting on a replaced manager now find its replacement (or its absence). On
        // failure the removed slots stay as they were and only the changed ones were replaced.
        let committed = result.is_ok();
        let replaced: Vec<Arc<SlotManager>> = retiring
            .into_iter()
            .filter(|(id, _)| committed || diff.changed.contains(id))
            .map(|(_, manager)| manager)
            .collect();
        for manager in &replaced {
            manager.close_session_queue();
        }
        if committed {
            // closes the sessions of the removed slots (the changed ones are already retired)
            tokio::task::spawn_blocking(move || {
                for manager in &replaced {
                    manager.retire();
                }
            })
            .await
            .map_err(|e| HError::Default(format!("spawn_blocking error: {e}")))?;
        }
        drop(drained);
        result
    }

    /// Lock the PINs refused by the token (still usable if a panic poisoned it).
    fn lock_refused_pins(&self) -> MutexGuard<'_, RefusedPins> {
        self.refused_pins
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Lock the slot table.
    fn lock_slots(&self) -> HResult<MutexGuard<'_, HashMap<usize, SlotState>>> {
        self.slots
            .lock()
            .map_err(|e| HError::Default(format!("Failed to acquire lock on slots: {e}")))
    }

    /// Get a slot
    /// If a slot has already been opened, returns the opened slot.
    /// To close a slot before re-opening it with another password, call `close_slot()` first
    pub fn get_slot(&self, slot_id: usize) -> HResult<Arc<SlotManager>> {
        let mut slots = self.lock_slots()?;
        let state = slots
            .get_mut(&slot_id)
            .ok_or_else(|| HError::Default(format!("slot {slot_id} is not accessible")))?;
        self.slot_manager(slot_id, state)
    }

    /// The manager of a slot, created (without any PKCS#11 call) when the slot was never used.
    fn slot_manager(&self, slot_id: usize, state: &mut SlotState) -> HResult<Arc<SlotManager>> {
        if let Some(slot) = &state.slot {
            debug!("Reusing slot {slot_id}");
            return Ok(slot.clone());
        }
        let manager = Arc::new(SlotManager::instantiate(
            self.hsm_lib.clone(),
            slot_id,
            state.password.clone(),
            P::capabilities(),
        )?);
        state.slot = Some(manager.clone());
        Ok(manager)
    }

    pub fn close_slot(&self, slot_id: usize) -> HResult<()> {
        let mut slots = self.lock_slots()?;
        slots.remove(&slot_id);
        Ok(())
    }

    /// Retrieve the list of slot identifiers for the HSM.
    ///
    /// This function returns the IDs of all slots that the HSM has been
    /// initialized with, typically from configuration.
    ///
    /// # Returns
    /// * A result containing the available slot identifiers
    ///
    /// # Errors
    /// * Returns an error if the internal slot list cannot be accessed
    ///   due to a locking failure.
    ///
    /// # Notes
    /// This function acquires a lock on the internal slot list to ensure
    /// thread-safe access.
    ///
    /// This function does not return any passwords.
    pub fn get_available_slot_list(&self) -> HResult<Vec<usize>> {
        let slots = self.lock_slots()?;
        let mut slot_list = Vec::with_capacity(slots.len());
        for k in slots.keys() {
            slot_list.push(*k);
        }
        Ok(slot_list)
    }

    /// Retrieve the list of supported cryptographic algorithms for a given HSM slot.
    ///
    /// This function queries the specified slot to determine which algorithms are available
    /// for cryptographic operations. It maps the raw PKCS#11 mechanism identifiers into
    /// the appropriate `CryptoAlgorithm` variants.
    ///
    /// The function checks both general mechanisms (such as AES CBC, AES GCM or RSA PKCS)
    /// and mechanism-specific capabilities (such as supported hash functions for RSA OAEP).
    ///
    /// # Arguments
    /// * `slot_id` - The identifier of the HSM slot to query.
    ///
    /// # Returns
    /// * `HResult<Vec<CryptoAlgorithm>>` - A result containing a vector of supported
    ///   `CryptoAlgorithm` variants.
    ///
    /// # Errors
    /// * Returns an error if the specified slot can't be accessed.
    /// * Returns an error if the list of supported mechanisms can't be retrieved.
    /// * Returns an error if the supported OAEP hashing algorithms can't be determined.
    ///
    /// # Safety
    /// This function calls unsafe FFI functions from the HSM library to query mechanism information.
    pub fn get_algorithms(&self, slot_id: usize) -> HResult<Vec<CryptoAlgorithm>> {
        let slot = self.get_slot(slot_id)?;
        algorithms_for_slot(&slot)
    }
}

#[cfg(test)]
mod tests {
    use std::{
        collections::HashMap,
        time::{Duration, Instant},
    };

    use zeroize::Zeroizing;

    use super::{REFUSED_PIN_RETRY_DELAY, SlotDiff, diff_slots, first_refused_again};

    fn pins(entries: &[(usize, Option<&str>)]) -> HashMap<usize, Option<Zeroizing<String>>> {
        entries
            .iter()
            .map(|(slot, pin)| (*slot, pin.map(|p| Zeroizing::new(p.to_owned()))))
            .collect()
    }

    #[test]
    fn diff_classifies_added_removed_and_changed_slots() {
        let old = pins(&[(1, Some("1234")), (2, Some("1234")), (3, Some("1234"))]);
        let new = pins(&[(1, Some("1234")), (2, Some("5678")), (4, Some("1234"))]);
        assert_eq!(
            diff_slots(&old, &new),
            SlotDiff {
                added: vec![4],
                removed: vec![3],
                changed: vec![2],
            }
        );
    }

    #[test]
    fn same_pins_make_an_empty_diff() {
        let old = pins(&[(1, Some("1234")), (2, None)]);
        assert_eq!(diff_slots(&old, &old.clone()), SlotDiff::default());
    }

    #[test]
    fn a_pin_added_dropped_or_of_another_length_is_a_change() {
        let old = pins(&[(1, None), (2, Some("1234")), (3, Some("1234"))]);
        let new = pins(&[(1, Some("1234")), (2, None), (3, Some("12345"))]);
        assert_eq!(diff_slots(&old, &new).changed, vec![1, 2, 3]);
    }

    #[test]
    fn a_refused_pin_is_not_tried_again_before_the_delay_but_another_one_is() {
        let at = Instant::now();
        let refused = HashMap::from([(1, (Zeroizing::new("wrong".to_owned()), at))]);
        let same = pins(&[(1, Some("wrong")), (2, Some("wrong"))]);
        assert_eq!(first_refused_again(&refused, &same, [2, 1], at), Some(1));
        let just_before = at + REFUSED_PIN_RETRY_DELAY.saturating_sub(Duration::from_secs(1));
        assert_eq!(
            first_refused_again(&refused, &same, [1], just_before),
            Some(1)
        );
        // the PIN may have become valid on the HSM since
        let after = at + REFUSED_PIN_RETRY_DELAY;
        assert_eq!(first_refused_again(&refused, &same, [1], after), None);
        let other = pins(&[(1, Some("right"))]);
        assert_eq!(first_refused_again(&refused, &other, [1], at), None);
        let none = pins(&[(1, None)]);
        assert_eq!(first_refused_again(&refused, &none, [1], at), None);
        assert_eq!(
            first_refused_again(&HashMap::new(), &same, [1, 2], at),
            None
        );
    }

    #[test]
    fn empty_maps_add_or_remove_every_slot() {
        let some = pins(&[(2, Some("1234")), (1, None)]);
        let none = HashMap::new();
        assert_eq!(diff_slots(&some, &none).removed, vec![1, 2]);
        assert_eq!(diff_slots(&none, &some).added, vec![1, 2]);
        assert_eq!(diff_slots(&none, &none), SlotDiff::default());
    }
}
