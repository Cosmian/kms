use clap::Parser;
use cosmian_kms_client::{
    kmip_2_1::{kmip_attributes::Attributes, kmip_operations::CreateKeyPair},
    reexport::cosmian_kms_client_utils::create_utils::{
        set_key_pair_validity_dates, set_validity_dates,
    },
};

use crate::error::result::KmsCliResult;

/// Optional validity dates that can be added to object creation commands.
///
/// Same unit as `ckms attributes set`: Unix time in seconds (UTC). The server decides the
/// resulting state: a future activation date creates a Pre-Active object, and a deactivation
/// date in the past creates a Deactivated one.
#[derive(Parser, Default, Debug, Clone, Copy)]
pub struct ValidityDateArgs {
    /// Activation date of the new object. Unix time in seconds (UTC).
    /// A date in the future creates the object in the Pre-Active state.
    /// Defaults to the creation time.
    #[clap(long)]
    pub activation_date: Option<i64>,

    /// Deactivation date of the new object. Unix time in seconds (UTC).
    /// Once it has passed, the object becomes Deactivated and can no longer protect data.
    #[clap(long)]
    pub deactivation_date: Option<i64>,
}

impl ValidityDateArgs {
    /// Set the dates on the attributes of a `Create` or `Import` request; no-op when neither is set.
    ///
    /// # Errors
    /// Fails when a timestamp is out of range.
    pub fn apply(&self, attributes: &mut Attributes) -> KmsCliResult<()> {
        Ok(set_validity_dates(
            attributes,
            self.activation_date,
            self.deactivation_date,
        )?)
    }

    /// Set the dates on the common, private and public attributes of a `CreateKeyPair` request.
    ///
    /// # Errors
    /// Fails when a timestamp is out of range.
    pub fn apply_to_key_pair(&self, request: &mut CreateKeyPair) -> KmsCliResult<()> {
        Ok(set_key_pair_validity_dates(
            request,
            self.activation_date,
            self.deactivation_date,
        )?)
    }
}
