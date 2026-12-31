use crate::{
    BaseHsm, HError, HResult, hsm_capabilities::HsmProvider,
    tests_shared::provision_distribution_kek,
};

/// Stand-in for the key ceremony in tests: provision the distribution KEK `id` of known `value`
/// on `slot_id` as a token AES key (`CKA_ID` = `CKA_LABEL` = `id`) with every attribute a
/// distribution KEK must have, including `CKA_UNWRAP_TEMPLATE` where the model stores templates
/// and `CKA_TRUSTED` where it can hold one. The KMS has no API for this on purpose.
///
/// # Errors
/// Fails if the slot cannot be opened or the token refuses the object.
pub fn provision_distribution_kek_on_slot<P: HsmProvider>(
    hsm: &BaseHsm<P>,
    slot_id: usize,
    id: &str,
    value: &[u8],
) -> HResult<()> {
    let slot = hsm.get_slot(slot_id)?;
    let session = slot.open_session(true)?;
    provision_distribution_kek(&slot, &session, id, value, &[]).map(|_| ())
}

/// Assert that the HSM model `name` keeps key distribution disabled (fail closed).
///
/// Key distribution is validated on Kryoptic and Proteccio only; an unmeasured model stays
/// disabled and the KMS refuses it. Enable it only after
/// `tests_shared::key_distribution_matches_capability` reports it as working on the hardware.
///
/// # Panics
/// When `P` advertises key templates.
pub fn assert_key_distribution_disabled<P: HsmProvider>(name: &str) {
    assert!(
        !P::capabilities().key_distribution.supports_key_templates,
        "{name} must keep key distribution disabled until it is validated on hardware"
    );
}

pub fn get_hsm_password() -> HResult<String> {
    let user_password = std::env::var("HSM_USER_PASSWORD").map_err(|e| {
        HError::Default(format!(
            "The user password for the HSM is not set. Please set the HSM_USER_PASSWORD \
             environment variable: {e}"
        ))
    })?;
    Ok(user_password)
}

pub fn get_hsm_slot_id() -> HResult<usize> {
    let slot_id = std::env::var("HSM_SLOT_ID").map_err(|e| {
        HError::Default(format!(
            "The slot id for the HSM was not provided. Please set the HSM_SLOT_ID environment \
             variable: {e}"
        ))
    })?;
    slot_id.parse().map_err(|e| {
        HError::Default(format!(
            "The HSM slot id '{slot_id}' could not be parsed. Please make sure the HSM_SLOT_ID \
             environment variable is set to a valid slot id: {e}"
        ))
    })
}

/// Whether the Idemia HSM simulator under test runs `SECURITY_LEVEL=FIPS`.
///
/// The simulator level decides which mechanisms are usable (its FIPS profile drops AES-KW and
/// rejects raw `CKM_RSA_PKCS` / `CKM_ECDSA` at use), independently of how the KMS was built: the
/// Windows driver `.mise/scripts/windows/test_hsm_idemia.ps1` runs every build against both
/// levels and exports the level as `HSM_SECURITY_LEVEL` (`FIPS` | `NON_FIPS`). When the variable
/// is unset or holds another value, the level matching the build is assumed (FIPS build, FIPS
/// simulator), which is how the simulator is staged by default.
#[must_use]
pub fn idemia_simulator_is_fips() -> bool {
    match std::env::var("HSM_SECURITY_LEVEL").as_deref() {
        Ok("FIPS") => true,
        Ok("NON_FIPS") => false,
        _ => default_idemia_simulator_is_fips(),
    }
}

#[cfg(not(feature = "non-fips"))]
const fn default_idemia_simulator_is_fips() -> bool {
    true
}

#[cfg(feature = "non-fips")]
const fn default_idemia_simulator_is_fips() -> bool {
    false
}
