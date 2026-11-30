use crate::{HError, HResult};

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
