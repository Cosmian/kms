use std::convert::TryFrom;

use clap::Parser;
use cosmian_kms_client::{
    KmsClient,
    cosmian_kmip::kmip_2_1::kmip_types::UniqueIdentifier,
    kmip_2_1::{
        kmip_attributes::Attribute,
        kmip_operations::{SetAttribute, SetAttributeResponse},
        kmip_types::{
            self, Link, LinkType, LinkedObjectIdentifier, Name, NameType, VendorAttribute,
            VendorAttributeValue,
        },
    },
    reexport::cosmian_kms_client_utils::{
        create_utils::unix_seconds_to_datetime,
        import_utils::{KeyUsage, build_usage_mask_from_key_usage},
        locate_utils::{
            VENDOR_ATTRIBUTE_TYPES, parse_vendor_attribute, parse_vendor_attribute_value,
        },
    },
};
use cosmian_logger::{info, trace};
use serde::Deserialize;

use crate::{
    actions::{console, labels::ATTRIBUTE_ID, shared::get_key_uid},
    cli_bail,
    error::result::KmsCliResult,
};

#[derive(Parser, Deserialize, Default, Debug, Clone, PartialEq, Eq)]
pub struct VendorAttributeCli {
    /// The vendor identification.
    #[clap(long, short = 'v', requires = "attribute_name")]
    pub vendor_identification: Option<String>,
    /// The attribute name.
    #[clap(long, short = 'n', requires = "vendor_identification")]
    pub attribute_name: Option<String>,
    /// The attribute value, in the format of `--attribute-type`.
    #[clap(long, requires = "vendor_identification")]
    pub attribute_value: Option<String>,
    /// The attribute value type; the value is hex for `bytes` and Unix seconds for `date-time`.
    #[clap(
        long,
        requires = "vendor_identification",
        default_value = "bytes",
        value_parser = clap::builder::PossibleValuesParser::new(VENDOR_ATTRIBUTE_TYPES)
    )]
    pub attribute_type: String,
}

impl VendorAttributeCli {
    fn value(&self) -> Result<VendorAttributeValue, crate::error::KmsCliError> {
        parse_vendor_attribute_value(
            &self.attribute_type,
            self.attribute_value.as_deref().unwrap_or_default(),
        )
        .map_err(crate::error::KmsCliError::InvalidRequest)
    }
}

impl TryFrom<&VendorAttributeCli> for Attribute {
    type Error = crate::error::KmsCliError;

    fn try_from(vendor_attribute: &VendorAttributeCli) -> Result<Self, Self::Error> {
        let vendor_attribute = kmip_types::VendorAttribute {
            vendor_identification: vendor_attribute
                .vendor_identification
                .clone()
                .unwrap_or_default(),
            attribute_name: vendor_attribute.attribute_name.clone().unwrap_or_default(),
            attribute_value: vendor_attribute.value()?,
        };
        Ok(Self::VendorAttribute(vendor_attribute))
    }
}

impl TryFrom<&VendorAttributeCli> for VendorAttribute {
    type Error = crate::error::KmsCliError;

    fn try_from(vendor_attribute: &VendorAttributeCli) -> Result<Self, Self::Error> {
        let vendor_attribute = Self {
            vendor_identification: vendor_attribute
                .vendor_identification
                .clone()
                .unwrap_or_default(),
            attribute_name: vendor_attribute.attribute_name.clone().unwrap_or_default(),
            attribute_value: vendor_attribute.value()?,
        };
        Ok(vendor_attribute)
    }
}

#[derive(Parser, Default, Debug, Clone)]
pub struct SetOrDeleteAttributes {
    /// The unique identifier of the cryptographic object.
    /// If not specified, tags should be specified
    #[clap(long = ATTRIBUTE_ID, short = 'i', group = "id-tags")]
    pub id: Option<String>,

    /// Tag to use to retrieve the key when no key id is specified.
    /// To specify multiple tags, use the option multiple times.
    #[clap(long = "tag", short = 't', value_name = "TAG", group = "id-tags")]
    pub tags: Option<Vec<String>>,

    /// Set the activation date of the key. Unix time in seconds (UTC).
    #[clap(long, short = 'd')]
    pub activation_date: Option<i64>,

    /// Set the deactivation date of the key. Unix time in seconds (UTC).
    /// Once it has passed, the object becomes Deactivated and can no longer protect data.
    #[clap(long)]
    pub deactivation_date: Option<i64>,

    /// The key usage. Add multiple times to specify multiple key usages.
    #[clap(long, short = 'u')]
    pub key_usage: Option<Vec<KeyUsage>>,

    /// The link to the corresponding public key id if any.
    #[clap(long)]
    pub public_key_id: Option<String>,

    /// The link to the corresponding private key id if any.
    #[clap(long)]
    pub private_key_id: Option<String>,

    /// The link to the corresponding certificate id if any.
    #[clap(long)]
    pub certificate_id: Option<String>,

    /// The link to the corresponding PKCS12 certificate id if any.
    #[clap(long = "p12-id")]
    pub pkcs12_certificate_id: Option<String>,

    /// The link to the corresponding PKCS12 password certificate if any.
    #[clap(long = "p12-pwd")]
    pub pkcs12_password_certificate: Option<String>,

    /// The link to the corresponding parent id if any.
    #[clap(long)]
    pub parent_id: Option<String>,

    /// The link to the corresponding child id if any.
    #[clap(long)]
    pub child_id: Option<String>,

    /// The name of the object (standard KMIP Name attribute).
    /// The name is stored as an `UninterpretedTextString` by default.
    #[clap(long = "name")]
    pub name: Option<String>,

    /// The Sensitive attribute (True/False). When set to True the object value
    /// can only be retrieved wrapped. Setting it to False permanently clears the
    /// server-managed Always Sensitive attribute (KMIP 2.1 §4.3).
    #[clap(long)]
    pub sensitive: Option<bool>,

    #[clap(flatten)]
    pub vendor_attributes: Option<VendorAttributeCli>,

    /// A custom (vendor) attribute as `VENDOR:NAME=[TYPE:]VALUE`, the compact form of
    /// `--vendor-identification`, `--attribute-name`, `--attribute-value` and `--attribute-type`.
    /// `TYPE` is one of `text`, `integer`, `long-integer`, `big-integer`, `bytes`, `boolean`,
    /// `date-time` (Unix seconds), `interval` or `date-time-extended`; without it the value is hex bytes.
    /// To set several custom attributes, use the option multiple times.
    #[clap(
        long = "vendor-attribute",
        value_name = "VENDOR:NAME=[TYPE:]VALUE",
        value_parser = parse_vendor_attribute,
        verbatim_doc_comment
    )]
    pub vendor_attribute_list: Vec<VendorAttribute>,
}

/// Push a `Link` attribute into the result vector if the field is `Some`.
macro_rules! push_link {
    ($self:expr, $result:expr, $field:ident, $link_type:expr) => {
        if let Some(id) = &$self.$field {
            $result.push(Attribute::Link(Link {
                link_type: $link_type,
                linked_object_identifier: LinkedObjectIdentifier::TextString(id.clone()),
            }));
        }
    };
}

impl SetOrDeleteAttributes {
    pub(crate) fn get_attributes_from_args(&self) -> KmsCliResult<Vec<Attribute>> {
        let mut result = Vec::new();

        if let Some(timestamp) = self.activation_date {
            result.push(Attribute::ActivationDate(unix_seconds_to_datetime(
                timestamp,
            )?));
        }

        if let Some(timestamp) = self.deactivation_date {
            result.push(Attribute::DeactivationDate(unix_seconds_to_datetime(
                timestamp,
            )?));
        }

        if let Some(key_usage) = &self.key_usage {
            let cryptographic_usage_mask =
                build_usage_mask_from_key_usage(key_usage).ok_or_else(|| {
                    crate::error::KmsCliError::Conversion(format!(
                        "Could not convert {key_usage:?} to cryptographic usage mask"
                    ))
                })?;
            result.push(Attribute::CryptographicUsageMask(cryptographic_usage_mask));
        }

        push_link!(self, result, public_key_id, LinkType::PublicKeyLink);
        push_link!(self, result, private_key_id, LinkType::PrivateKeyLink);
        push_link!(self, result, certificate_id, LinkType::CertificateLink);
        push_link!(
            self,
            result,
            pkcs12_certificate_id,
            LinkType::PKCS12CertificateLink
        );
        push_link!(
            self,
            result,
            pkcs12_password_certificate,
            LinkType::PKCS12PasswordLink
        );
        push_link!(self, result, parent_id, LinkType::ParentLink);
        push_link!(self, result, child_id, LinkType::ChildLink);

        if let Some(name_value) = &self.name {
            result.push(Attribute::Name(Name {
                name_value: name_value.clone(),
                name_type: NameType::UninterpretedTextString,
            }));
        }

        if let Some(sensitive) = self.sensitive {
            result.push(Attribute::Sensitive(sensitive));
        }

        if let Some(vendor_attributes) = &self.vendor_attributes {
            result.push(Attribute::try_from(vendor_attributes)?);
        }

        result.extend(
            self.vendor_attribute_list
                .iter()
                .cloned()
                .map(Attribute::VendorAttribute),
        );

        Ok(result)
    }
}

/// Set the KMIP object attributes.
#[derive(Parser, Debug)]
#[clap(verbatim_doc_comment)]
pub struct SetAttributesAction {
    #[clap(flatten)]
    pub(crate) requested_attributes: SetOrDeleteAttributes,
}

impl SetAttributesAction {
    pub(crate) async fn set_attribute(
        &self,
        kms_rest_client: &KmsClient,
        id: &str,
        attribute: Attribute,
    ) -> KmsCliResult<()> {
        let id = UniqueIdentifier::TextString(id.to_owned());
        let SetAttributeResponse { unique_identifier } = kms_rest_client
            .set_attribute(SetAttribute {
                unique_identifier: Some(id.clone()),
                new_attribute: attribute.clone(),
            })
            .await?;
        info!("SetAttributes response for {unique_identifier}: {attribute}");
        let mut stdout = console::Stdout::new("Attribute set successfully");
        stdout.set_tags(self.requested_attributes.tags.as_ref());
        stdout.set_unique_identifier(&id);
        stdout.set_attribute(attribute);
        stdout.write()?;
        Ok(())
    }

    /// Processes the `SetAttributes` action.
    ///
    /// # Errors
    ///
    /// This function can return a `KmsCliError` if one of the following conditions occur:
    ///
    /// - Either `--id` or one or more `--tag` must be specified.
    pub async fn process(&self, kms_rest_client: KmsClient) -> KmsCliResult<()> {
        trace!("{self:?}");
        let id = get_key_uid(
            self.requested_attributes.id.as_ref(),
            self.requested_attributes.tags.as_ref(),
            ATTRIBUTE_ID,
        )?;

        let attributes_to_set = self.requested_attributes.get_attributes_from_args()?;
        if attributes_to_set.is_empty() {
            cli_bail!("No attribute specified")
        }

        for attribute in attributes_to_set {
            self.set_attribute(&kms_rest_client, &id, attribute).await?;
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use clap::Parser;
    use cosmian_kms_client::kmip_2_1::kmip_attributes::Attribute;
    use time::OffsetDateTime;

    use super::SetAttributesAction;
    use crate::error::result::KmsCliResult;

    /// Both date flags are Unix seconds, not milliseconds.
    #[test]
    #[expect(clippy::panic_in_result_fn, reason = "assertions in a test")]
    fn date_flags_are_unix_seconds() -> KmsCliResult<()> {
        let action = SetAttributesAction::try_parse_from([
            "set",
            "--id",
            "k",
            "--activation-date",
            "1773571883",
            "--deactivation-date",
            "1773575483",
        ])
        .map_err(|e| crate::error::KmsCliError::Conversion(e.to_string()))?;
        let attributes = action.requested_attributes.get_attributes_from_args()?;
        assert_eq!(
            attributes,
            vec![
                Attribute::ActivationDate(
                    OffsetDateTime::UNIX_EPOCH + time::Duration::seconds(1_773_571_883)
                ),
                Attribute::DeactivationDate(
                    OffsetDateTime::UNIX_EPOCH + time::Duration::seconds(1_773_575_483)
                ),
            ]
        );
        Ok(())
    }

    /// Cryptographic Algorithm/Length are server-managed (KMIP 2.1 §4.13, §4.15):
    /// the CLI no longer offers flags the server always rejects.
    #[test]
    fn read_only_cryptographic_flags_are_not_offered() {
        for flag in ["--cryptographic-algorithm", "--cryptographic-length", "-a"] {
            let err = SetAttributesAction::try_parse_from(["set", "--id", "k", flag, "aes"])
                .err()
                .map(|e| e.kind());
            assert_eq!(err, Some(clap::error::ErrorKind::UnknownArgument), "{flag}");
        }
    }
}
