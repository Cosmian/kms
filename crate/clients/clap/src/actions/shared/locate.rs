use std::ffi::OsString;

use clap::{
    Parser,
    error::{ContextKind, ContextValue, ErrorKind},
};
use cosmian_kms_client::{
    KmsClient,
    cosmian_kmip::kmip_2_1::{
        kmip_operations::LocateDateRange,
        kmip_types::{CryptographicAlgorithm, KeyFormatType, VendorAttribute},
    },
    kmip_2_1::{kmip_objects::ObjectType, kmip_types::UniqueIdentifier},
    reexport::cosmian_kms_client_utils::locate_utils::{
        LocateCriteria, ObjectLinkIds, build_locate_request, parse_date_range,
        parse_vendor_attribute,
    },
};
use strum::IntoEnumIterator;

use crate::{actions::console, error::result::KmsCliResult};

/// Locate cryptographic objects inside the KMS
///
/// This command will return one id per line.
/// There will be no output if no object is found.
#[derive(Parser, Default, Debug)]
#[clap(verbatim_doc_comment)]
pub struct LocateObjectsAction {
    /// User tags or system tags to locate the object.
    /// To specify multiple tags, use the option multiple times.
    #[clap(long = "tag", short = 't', value_name = "TAG", verbatim_doc_comment)]
    pub(crate) tags: Option<Vec<String>>,

    /// Cryptographic algorithm (case insensitive)
    ///
    /// The list of algorithms is the one specified by KMIP 2.1 in addition to "Covercrypt".
    /// Possible values include "Covercrypt", "EC", "ECDSA", "ECDH", "`ChaCha20Poly1305`", "AES", "Ed25519"
    ///
    /// Running the locate sub-command with a wrong value will list all the possible values.
    /// e.g. `ckms locate --algorithm WRONG`
    #[clap(
        long = "algorithm",
        short = 'a',
        value_parser = IterParser::<CryptographicAlgorithm>::new(),
        verbatim_doc_comment
    )]
    pub(crate) cryptographic_algorithm: Option<CryptographicAlgorithm>,

    /// Cryptographic length (e.g. key size) in bits
    #[clap(long = "cryptographic-length", short = 'l')]
    pub(crate) cryptographic_length: Option<i32>,

    /// Key format type (case insensitive)
    ///
    /// The list is the one specified by KMIP 2.1
    /// in addition to the two Covercrypt formats: "`CoverCryptSecretKey`" and "`CoverCryptPublicKey`"
    /// Possible values also include: "RAW" and "PKCS8"
    /// Note: asymmetric keys are always stored in the "PKCS8" format; symmetric keys are always stored in the "Raw" format.
    ///
    /// Running the locate sub-command with a wrong value will list all the possible values.
    /// e.g. `ckms locate --key-format-type WRONG`
    #[clap(long = "key-format-type", short = 'f',
        value_parser = IterParser::<KeyFormatType>::new(),verbatim_doc_comment)]
    pub(crate) key_format_type: Option<KeyFormatType>,

    /// Object type (case insensitive)
    ///
    /// The list is the one specified by KMIP 2.1
    /// Possible values are:
    /// * Certificate
    /// * `SymmetricKey`
    /// * `PublicKey`
    /// * `PrivateKey`
    /// * `SplitKey`
    /// * `SecretData`
    /// * `OpaqueObject`
    /// * `PGPKey`
    /// * `CertificateRequest`
    #[clap(long, short = 'o',
        value_parser = IterParser::<ObjectType>::new(),verbatim_doc_comment)]
    pub(crate) object_type: Option<ObjectType>,

    /// Locate an object which has a link to this public key id.
    #[clap(long, short = 'p')]
    pub(crate) public_key_id: Option<String>,

    /// Locate an object which has a link to this private key id.
    #[clap(long, short = 'k')]
    pub(crate) private_key_id: Option<String>,

    /// Locate an object which has a link to this certificate key id.
    #[clap(long = "certificate-id", short = 'c')]
    pub(crate) certificate_id: Option<String>,

    /// Locate objects carrying this custom (vendor) attribute, as `VENDOR:NAME=[TYPE:]VALUE`.
    /// `TYPE` is one of `text`, `integer`, `long-integer`, `big-integer`, `bytes`, `boolean`,
    /// `date-time` (Unix seconds), `interval` or `date-time-extended`.
    /// Without `TYPE` the value is hex bytes (the default of `ckms attributes set`).
    /// The type must be the stored one: an Integer attribute does not match as a long-integer.
    /// To require several attributes, use the option multiple times:
    /// every attribute must match.
    #[clap(
        long = "vendor-attribute",
        value_name = "VENDOR:NAME=[TYPE:]VALUE",
        value_parser = parse_vendor_attribute,
        verbatim_doc_comment
    )]
    pub(crate) vendor_attributes: Vec<VendorAttribute>,

    /// Locate objects whose Date attribute is in an inclusive range, as `NAME=START..END`
    /// where the bounds are Unix timestamps in seconds.
    /// `NAME` is a KMIP Date attribute, e.g. `ActivationDate`, `InitialDate`, `DeactivationDate`,
    /// `LastChangeDate` or `RotateDate` (case insensitive).
    /// To restrict several dates, use the option multiple times.
    #[clap(
        long = "date-range",
        value_name = "NAME=START..END",
        value_parser = parse_date_range,
        verbatim_doc_comment
    )]
    pub(crate) date_ranges: Vec<LocateDateRange>,

    /// Return at most this many identifiers (KMIP `MaximumItems`).
    /// The server returns at most 1000 identifiers per request, whatever the value.
    /// When more objects may match, a hint with the next `--offset-items` is printed on stderr.
    #[clap(long = "maximum-items", value_name = "N", value_parser = clap::value_parser!(i32).range(1..), verbatim_doc_comment)]
    pub(crate) maximum_items: Option<i32>,

    /// Skip this many matching objects before the first returned one (KMIP `OffsetItems`).
    /// Use it with `--maximum-items` to page through the results.
    #[clap(long = "offset-items", value_name = "N", value_parser = clap::value_parser!(i32).range(0..), verbatim_doc_comment)]
    pub(crate) offset_items: Option<i32>,
}

impl LocateObjectsAction {
    /// Export a key from the KMS
    ///
    /// # Errors
    ///
    /// Returns an error if there is a problem communicating with the KMS or if the requested key cannot be located.
    pub async fn run(&self, kms_rest_client: KmsClient) -> KmsCliResult<Vec<UniqueIdentifier>> {
        let request = build_locate_request(
            kms_rest_client.config.vendor_id.as_str(),
            self.tags.clone(),
            &LocateCriteria {
                cryptographic_algorithm: self.cryptographic_algorithm,
                cryptographic_length: self.cryptographic_length,
                key_format_type: self.key_format_type,
                object_type: self.object_type,
                vendor_attributes: self.vendor_attributes.clone(),
                date_ranges: self.date_ranges.clone(),
                maximum_items: self.maximum_items,
                offset_items: self.offset_items,
            },
            &ObjectLinkIds {
                certificate_id: self.certificate_id.clone(),
                private_key_id: self.private_key_id.clone(),
                public_key_id: self.public_key_id.clone(),
            },
        )?;

        let response = kms_rest_client.locate(request).await?;
        let ids = response.unique_identifier.unwrap_or_default();
        if ids.is_empty() {
            console::Stdout::new("No object found.").write()?;
            return Ok(ids);
        }
        let mut stdout = console::Stdout::new("List of unique identifiers:");
        stdout.set_unique_identifiers(&ids);
        stdout.write()?;
        // The server omits `LocatedItems` when a store hit the page limit, and always after an
        // offset: there, only a full page hints at more. stderr keeps stdout parseable.
        let offset = usize::try_from(self.offset_items.unwrap_or(0)).unwrap_or(0);
        let page_is_full = self
            .maximum_items
            .is_none_or(|max| usize::try_from(max).is_ok_and(|max| ids.len() >= max));
        if response.located_items.is_none() && (offset == 0 || page_is_full) {
            let next_offset = offset.saturating_add(ids.len());
            eprintln!("More objects may match: run again with --offset-items {next_offset}");
        }
        Ok(ids)
    }
}

/// Case-insensitive clap parser for any enum that is iterable and displayable;
/// on failure the error lists every accepted value.
struct IterParser<T>(std::marker::PhantomData<fn() -> T>);

impl<T> IterParser<T> {
    const fn new() -> Self {
        Self(std::marker::PhantomData)
    }
}

impl<T> Clone for IterParser<T> {
    fn clone(&self) -> Self {
        Self::new()
    }
}

impl<T> clap::builder::TypedValueParser for IterParser<T>
where
    T: IntoEnumIterator + std::fmt::Display + Clone + Send + Sync + 'static,
{
    type Value = T;

    fn parse_ref(
        &self,
        cmd: &clap::Command,
        arg: Option<&clap::Arg>,
        value: &std::ffi::OsStr,
    ) -> Result<Self::Value, clap::Error> {
        T::iter()
            .find(|item| {
                OsString::from(item.to_string().to_lowercase()) == value.to_ascii_lowercase()
            })
            .ok_or_else(|| {
                let mut err = clap::Error::new(ErrorKind::ValueValidation).with_cmd(cmd);
                if let Some(arg) = arg {
                    err.insert(
                        ContextKind::InvalidArg,
                        ContextValue::String(arg.to_string()),
                    );
                }
                err.insert(
                    ContextKind::InvalidValue,
                    ContextValue::String(value.to_string_lossy().to_string()),
                );
                err.insert(
                    ContextKind::SuggestedValue,
                    ContextValue::Strings(T::iter().map(|item| item.to_string()).collect()),
                );
                err
            })
    }
}
