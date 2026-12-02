use std::{collections::HashMap, fmt};

use clap::Args;
use serde::{Deserialize, Serialize};

const HSM_ADMIN_DEFAULT: &str = "admin";

/// Supported HSM models.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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
    pub const VARIANTS: &'static [Self] = &[
        Self::Luna,
        Self::Proteccio,
        Self::Crypt2pay,
        Self::Utimaco,
        Self::Softhsm2,
        Self::Smartcardhsm,
        Self::Kryoptic,
        Self::AwsCloudhsm,
        Self::AzureCloudHsm,
        Self::GcpCloudHsm,
        Self::IdemiaSphere,
        Self::Other,
    ];

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Luna => "luna",
            Self::Proteccio => "proteccio",
            Self::Crypt2pay => "crypt2pay",
            Self::Utimaco => "utimaco",
            Self::Softhsm2 => "softhsm2",
            Self::Smartcardhsm => "smartcardhsm",
            Self::Kryoptic => "kryoptic",
            Self::AwsCloudhsm => "aws_cloudhsm",
            Self::AzureCloudHsm => "azure_cloud_hsm",
            Self::GcpCloudHsm => "gcp_cloud_hsm",
            Self::IdemiaSphere => "idemia_sphere",
            Self::Other => "other",
        }
    }
}

impl fmt::Display for HsmModel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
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
        requires = "hsm_slot"
    )]
    pub hsm_password: Vec<String>,
}

impl HsmConfig {
    /// Build the `slot_passwords` map expected by `BaseHsm::instantiate`.
    #[must_use]
    pub fn slot_passwords(&self) -> HashMap<usize, Option<String>> {
        self.hsm_slot
            .iter()
            .zip(&self.hsm_password)
            .map(|(s, p)| {
                let pw = if p == "<NO_LOGIN>" {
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
mod characterization_tests {
    use super::HsmModel;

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
