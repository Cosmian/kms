pub(crate) use activate_utils::activate;
pub(crate) use destroy_utils::{destroy, destroy_key};
pub(crate) use revoke_utils::revoke;

/// Clap value parser: accepts only valid hex and keeps the argument as the original string.
pub(crate) fn parse_hex_string(s: &str) -> Result<String, String> {
    hex::decode(s)
        .map(|_| s.to_owned())
        .map_err(|e| format!("Invalid hex format: {e}"))
}

mod activate_utils;
mod destroy_utils;
mod revoke_utils;
