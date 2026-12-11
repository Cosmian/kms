use std::collections::HashMap;

use clap::{Args, builder::TypedValueParser};
use cosmian_kms_server_database::reexport::cosmian_kmip::SensitiveString;
use openssl::memcmp;
use serde::{Deserialize, Serialize};

const HSM_ADMIN_DEFAULT: &str = "admin";

fn is_no_login_password(password: &SensitiveString) -> bool {
    const NO_LOGIN: &[u8] = b"<NO_LOGIN>";
    let password_bytes = password.as_bytes();
    password_bytes.len() == NO_LOGIN.len() && memcmp::eq(password_bytes, NO_LOGIN)
}

/// Supported HSM models.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, strum::Display, strum::IntoStaticStr, strum::VariantArray,
)]
#[strum(serialize_all = "snake_case")]
pub enum HsmModel {
    Luna,
    Proteccio,
    Crypt2pay,
    Utimaco,
    Softhsm2,
    Smartcardhsm,
    Kryoptic,
    AwsCloudhsm,
    AzureCloudHsm,
    GcpCloudHsm,
    IdemiaSphere,
    Other,
}

impl HsmModel {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        self.into()
    }
}

#[derive(Args, Clone, Serialize, Deserialize, Default, Debug)]
#[serde(default)]
pub struct HsmConfig {
    /// The HSM model.
    /// `Thales Luna SA`, `Trustway Proteccio`, `Trustway Crypt2pay`, `Utimaco General Purpose HSM`,
    /// `Smartcard HSM`, `AWS CloudHSM`, `Azure Cloud HSM`, `GCP Cloud HSM`, `SoftHSM2`, `Kryoptic`,
    /// and `Idemia SPHERE`
    /// are natively supported.
    /// Other HSMs are supported too; specify `other` and check the documentation
    #[clap(
        verbatim_doc_comment,
        long,
        value_parser([
            "luna",
            "proteccio",
            "crypt2pay",
            "utimaco",
            "softhsm2",
            "smartcardhsm",
            "aws_cloudhsm",
            "azure_cloud_hsm",
            "gcp_cloud_hsm",
            "kryoptic",
            "idemia_sphere",
            "other"
        ]),
        default_value = "proteccio"
    )]
    pub hsm_model: String,

    /// List of KMS usernames that are granted HSM admin privileges.
    /// HSM admins can create, destroy, and potentially export objects on the HSM.
    /// Use "*" as the only entry to grant all authenticated users admin access.
    /// Repeat the option or use a comma-separated list to specify multiple admins:
    ///   `--hsm-admin alice@example.com --hsm-admin bob@example.com`
    ///   or set `KMS_HSM_ADMIN=alice@example.com,bob@example.com`
    #[clap(
        verbatim_doc_comment,
        long,
        env = "KMS_HSM_ADMIN",
        value_delimiter = ',',
        num_args = 1..,
        default_value = HSM_ADMIN_DEFAULT
    )]
    pub hsm_admin: Vec<String>,

    /// HSM slot number. The slots used must be listed.
    /// Repeat this option to specify multiple slots
    /// while specifying a password for each slot (or an empty string for no password)
    /// e.g.
    /// ```sh
    ///   --hsm-slot 1 --hsm-password password1 \
    ///   --hsm-slot 2 --hsm-password password2
    /// ```
    #[clap(verbatim_doc_comment, long, env = "KMS_HSM_SLOT")]
    pub hsm_slot: Vec<usize>,

    /// Password for the user logging in to the HSM Slot specified with `--hsm_slot`
    /// Provide an empty string for no password
    /// see `--hsm_slot` for more information.
    /// Set `KMS_HSM_PASSWORD` to avoid the password appearing in `ps` output.
    #[clap(
        verbatim_doc_comment,
        long,
        env = "KMS_HSM_PASSWORD",
        requires = "hsm_slot",
        value_parser = clap::builder::StringValueParser::new().map(SensitiveString::from)
    )]
    pub hsm_password: Vec<SensitiveString>,
}

impl HsmConfig {
    /// Build the `slot_passwords` map expected by `BaseHsm::instantiate`.
    #[must_use]
    pub fn slot_passwords(&self) -> HashMap<usize, Option<SensitiveString>> {
        self.hsm_slot
            .iter()
            .zip(&self.hsm_password)
            .map(|(s, p)| {
                let pw = if is_no_login_password(p) {
                    None
                } else {
                    Some(p.clone())
                };
                (*s, pw)
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use strum::VariantArray as _;

    use super::*;

    #[test]
    fn slot_passwords_redact_pins_and_preserve_no_login_sentinel() {
        let config = HsmConfig {
            hsm_slot: vec![1, 2],
            hsm_password: vec![
                SensitiveString::from("pin-secret"),
                SensitiveString::from("<NO_LOGIN>"),
            ],
            ..Default::default()
        };
        let slot_passwords = config.slot_passwords();

        assert!(matches!(slot_passwords.get(&1), Some(Some(_))));
        assert!(matches!(slot_passwords.get(&2), Some(None)));
        let debug = format!("{config:?}");
        assert!(!debug.contains("pin-secret"), "{debug}");
    }

    #[test]
    fn model_names_and_variant_order() {
        let table = [
            (HsmModel::Luna, "luna"),
            (HsmModel::Proteccio, "proteccio"),
            (HsmModel::Crypt2pay, "crypt2pay"),
            (HsmModel::Utimaco, "utimaco"),
            (HsmModel::Softhsm2, "softhsm2"),
            (HsmModel::Smartcardhsm, "smartcardhsm"),
            (HsmModel::Kryoptic, "kryoptic"),
            (HsmModel::AwsCloudhsm, "aws_cloudhsm"),
            (HsmModel::AzureCloudHsm, "azure_cloud_hsm"),
            (HsmModel::GcpCloudHsm, "gcp_cloud_hsm"),
            (HsmModel::IdemiaSphere, "idemia_sphere"),
            (HsmModel::Other, "other"),
        ];
        for (model, name) in table {
            assert_eq!(model.as_str(), name);
            assert_eq!(model.to_string(), name);
        }
        let variants: Vec<HsmModel> = table.iter().map(|(model, _)| *model).collect();
        assert_eq!(HsmModel::VARIANTS, variants.as_slice());
    }
}
