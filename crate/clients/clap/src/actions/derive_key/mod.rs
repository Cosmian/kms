use clap::Parser;
use cosmian_kmip::kmip_2_1::{
    kmip_attributes::Attributes, requests::create_secret_data_kmip_object,
};
#[cfg(feature = "non-fips")]
use cosmian_kms_client::kmip_2_1::{
    kmip_attributes::Attributes as KmipAttributes, kmip_data_structures::DerivationParameters,
    kmip_objects::ObjectType, kmip_operations::DeriveKey, kmip_types::UniqueIdentifier,
};
use cosmian_kms_client::{
    KmsClient,
    kmip_2_1::{kmip_types::DerivationMethod, requests::import_object_request},
    reexport::cosmian_kms_client_utils::create_utils::{
        DerivationBlockCipherMode, KeyDerivation, Nist800108cDerivation, SymmetricAlgorithm,
        derive_key_request, nist800_108c_derive_key_request, parse_derivation_method,
    },
};
use zeroize::Zeroizing;

use crate::{
    actions::{console, mac::CHashingAlgorithm, shared::utils::parse_hex_string},
    error::{KmsCliError, result::KmsCliResult},
};

/// Derive a new key from an existing key
#[derive(Parser, Debug)]
#[clap(verbatim_doc_comment)]
pub struct DeriveKeyAction {
    /// The unique identifier of the base key to derive from
    /// Mutually exclusive with --password and --x25519
    #[clap(long, short = 'k')]
    #[cfg_attr(feature = "non-fips", clap(conflicts_with_all = ["password", "x25519"]))]
    #[cfg_attr(not(feature = "non-fips"), clap(conflicts_with = "password"))]
    pub key_id: Option<String>,

    /// UTF-8 password to use as base material for key derivation
    /// Will create a `SecretData` of type Password internally
    /// Mutually exclusive with --key-id and --x25519
    #[clap(long, short = 'p')]
    #[cfg_attr(feature = "non-fips", clap(conflicts_with_all = ["key_id", "x25519"]))]
    #[cfg_attr(not(feature = "non-fips"), clap(conflicts_with = "key_id"))]
    pub password: Option<String>,

    /// Perform an asymmetric X25519 ECDH key agreement instead of a
    /// symmetric (PBKDF2/HKDF) derivation. Requires --private-key-id and
    /// --peer-public-key-id. The result is always a non-extractable 256-bit
    /// `SecretData` object. Available in non-FIPS mode only.
    /// Mutually exclusive with --key-id and --password
    #[cfg(feature = "non-fips")]
    #[clap(
        long,
        conflicts_with_all = ["key_id", "password", "counter", "label", "wrapping_key_id"],
        requires_all = ["private_key_id", "peer_public_key_id"]
    )]
    pub x25519: bool,

    /// The unique identifier of the local X25519 private key.
    /// Required (and only used) with --x25519
    #[cfg(feature = "non-fips")]
    #[clap(long)]
    pub private_key_id: Option<String>,

    /// The unique identifier of the peer's X25519 public key.
    /// Required (and only used) with --x25519
    #[cfg(feature = "non-fips")]
    #[clap(long)]
    pub peer_public_key_id: Option<String>,

    /// The derivation method to use: PBKDF2, HKDF, NIST800-108-C, NIST800-108-F (NIST SP 800-108
    /// counter and feedback modes), and outside FIPS mode NIST800-108-DPI (double-pipeline
    /// iteration mode), ENCRYPT and AWS-SIGV4 (AWS Signature Version 4 signing key).
    /// Ignored with --x25519.
    /// NIST800-108-C with an HSM master key (`hsm::[<model>::]<slot>::<id>`), --counter, --label or
    /// --wrapping-key-id runs inside the HSM: --counter and --wrapping-key-id are required, and the
    /// derived key is returned wrapped by the distribution key and cannot be used in the KMS.
    /// Otherwise the KMS derives from the key with the --derivation-data
    #[clap(long, short = 'm', default_value = "PBKDF2")]
    pub derivation_method: String,

    /// Salt for key derivation (in hex format).
    /// Required for PBKDF2 and HKDF (not used by the other methods or --x25519)
    #[clap(long , short = 's',
        value_parser = parse_hex_string)]
    pub salt: Option<String>,

    /// Number of iterations for PBKDF2 derivation
    #[clap(long, short = 'i', default_value = "4096")]
    pub iteration_count: i32,

    /// Initialization vector for derivation (in hex format): K(0) of NIST800-108-F (empty when
    /// absent, else as long as the PRF output), the IV of ENCRYPT in CBC mode (zero when absent)
    #[clap(long , short = 'v',
        value_parser = parse_hex_string)]
    pub initialization_vector: Option<String>,

    /// Digest algorithm for derivation: PBKDF2, HKDF, and the HMAC PRF of the NIST800-108
    /// methods (SHA-3 is not supported for derivation)
    #[clap(
        long,
        short = 'd',
        default_value = "sha256",
        value_parser = clap::builder::TypedValueParser::try_map(
            clap::builder::PossibleValuesParser::new(["sha1", "sha224", "sha256", "sha384", "sha512"]),
            |s: String| <CHashingAlgorithm as clap::ValueEnum>::from_str(&s, true),
        )
    )]
    pub digest_algorithm: CHashingAlgorithm,

    /// NIST800-108-C, NIST800-108-F and NIST800-108-DPI: use CMAC-AES as the PRF (the base key
    /// is a 128, 192 or 256-bit AES key) instead of HMAC with --digest-algorithm
    #[clap(long)]
    pub cmac: bool,

    /// ENCRYPT only (required): the AES block cipher mode
    #[clap(long)]
    pub block_cipher_mode: Option<DerivationBlockCipherMode>,

    /// The derivation data (in hex format). Ignored for PBKDF2.
    /// HKDF: the context/info; two calls with the same base key, salt, and info produce the same
    /// derived key; defaults to empty (RFC 5869 permits an empty info).
    /// NIST800-108 methods (required): Label || 0x00 || Context.
    /// ENCRYPT (required): the data to encrypt (whole AES blocks).
    /// AWS-SIGV4 (required): Date/Region/Service, for example the hex of `20120215/us-east-1/iam`
    #[clap(long, short = 'n', visible_alias = "derivation-data",
        value_parser = parse_hex_string)]
    pub info: Option<String>,

    /// The algorithm
    #[clap(
        long = "algorithm",
        short = 'a',
        required = false,
        default_value = "aes"
    )]
    pub algorithm: SymmetricAlgorithm,

    /// Length of the derived key in bits
    #[clap(long = "length", short = 'l', default_value = "256")]
    pub cryptographic_length: usize,

    /// Optional unique identifier for the derived key
    #[clap(long)]
    pub derived_key_id: Option<String>,

    /// HSM NIST800-108-C only (selects the HSM path): the operator counter of the derived key
    /// (0 to 4294967295).
    /// Two derivations with the same master key generation, label, counter, length and
    /// wrapping key give the same key, so the KMS refuses a second one.
    #[clap(long)]
    pub counter: Option<u32>,

    /// HSM NIST800-108-C only (selects the HSM path): the label of the derived key, UTF-8, at
    /// most 64 bytes, no NUL byte. Empty by default. For a software derivation, put the label
    /// in --derivation-data instead.
    #[clap(long)]
    pub label: Option<String>,

    /// HSM NIST800-108-C only (selects the HSM path): the distribution key that wraps the
    /// derived key, on the same HSM slot as the master key (`hsm::[<model>::]<slot>::<id>`).
    #[clap(long)]
    pub wrapping_key_id: Option<String>,
}

/// The defaults of the CLI flags, so that callers set only what they need.
impl Default for DeriveKeyAction {
    fn default() -> Self {
        Self {
            key_id: None,
            password: None,
            #[cfg(feature = "non-fips")]
            x25519: false,
            #[cfg(feature = "non-fips")]
            private_key_id: None,
            #[cfg(feature = "non-fips")]
            peer_public_key_id: None,
            derivation_method: "PBKDF2".to_owned(),
            salt: None,
            iteration_count: 4096,
            initialization_vector: None,
            digest_algorithm: CHashingAlgorithm::SHA256,
            cmac: false,
            block_cipher_mode: None,
            info: None,
            algorithm: SymmetricAlgorithm::default(),
            cryptographic_length: 256,
            derived_key_id: None,
            counter: None,
            label: None,
            wrapping_key_id: None,
        }
    }
}

impl DeriveKeyAction {
    pub async fn run(&self, kms_rest_client: &KmsClient) -> KmsCliResult<()> {
        if let Some(x25519) = Self::x25519_derivation(self, kms_rest_client) {
            return x25519.await;
        }

        let method = parse_derivation_method(&self.derivation_method)?;
        if method == DerivationMethod::NIST800_108C && self.is_hsm_distribution() {
            return self.run_nist800_108c(kms_rest_client).await;
        }
        if self.counter.is_some() || self.label.is_some() || self.wrapping_key_id.is_some() {
            return Err(KmsCliError::Default(
                "--counter, --label and --wrapping-key-id are only used with --derivation-method \
                 NIST800-108-C"
                    .to_owned(),
            ));
        }

        // Validate that either key_id or password is provided
        if self.key_id.is_none() && self.password.is_none() {
            return Err(KmsCliError::Default(
                "Either --key-id or --password must be provided".to_owned(),
            ));
        }

        // Checked before a --password is imported as a base secret.
        if matches!(method, DerivationMethod::PBKDF2 | DerivationMethod::HKDF)
            && self.salt.is_none()
        {
            return Err(KmsCliError::Default(
                "--salt is required for PBKDF2/HKDF derivation".to_owned(),
            ));
        }

        let decode = |name: &str, value: Option<&str>| {
            value
                .map(hex::decode)
                .transpose()
                .map_err(|e| KmsCliError::Default(format!("Invalid {name} hex format: {e}")))
        };
        let salt = decode("salt", self.salt.as_deref())?;
        let initialization_vector = decode(
            "initialization vector",
            self.initialization_vector.as_deref(),
        )?;
        let derivation_data = decode("derivation data", self.info.as_deref())?.map(Zeroizing::new);

        let base_key_id = self.resolve_base_key_id(kms_rest_client).await?;
        let derive_request = derive_key_request(&KeyDerivation {
            base_key_id: &base_key_id,
            method,
            salt: salt.as_deref(),
            iteration_count: self.iteration_count,
            hashing_algorithm: self.digest_algorithm.into(),
            cmac_prf: self.cmac,
            block_cipher_mode: self.block_cipher_mode,
            initialization_vector: initialization_vector.as_deref(),
            derivation_data: derivation_data.as_deref().map(Vec::as_slice),
            length_in_bits: self.cryptographic_length,
            algorithm: self.algorithm,
            derived_key_id: self.derived_key_id.as_deref(),
        })?;

        let response = kms_rest_client.derive_key(derive_request).await?;

        console::Stdout::new(&format!(
            "DeriveKey operation successful. Derived key ID: {}",
            response.unique_identifier
        ))
        .write()?;

        Ok(())
    }

    /// NIST800-108-C runs inside the HSM, as the server routes it, when the base key is an HSM
    /// key or a flag of the HSM distribution is set.
    fn is_hsm_distribution(&self) -> bool {
        self.key_id
            .as_deref()
            .is_some_and(|id| id.starts_with("hsm::"))
            || self.counter.is_some()
            || self.label.is_some()
            || self.wrapping_key_id.is_some()
    }

    /// Derive inside an HSM (NIST SP 800-108 counter mode). Everything the KDF needs is
    /// sent as `Label || 0x00 || [counter]_32` derivation data; no salt, iteration count
    /// or digest is part of this method, so none of them is sent.
    async fn run_nist800_108c(&self, kms_rest_client: &KmsClient) -> KmsCliResult<()> {
        self.refuse_software_flags()?;
        let key_id = self.key_id.as_ref().ok_or_else(|| {
            KmsCliError::Default(
                "--key-id (the HSM master key) is required with NIST800-108-C".to_owned(),
            )
        })?;
        let counter = self.counter.ok_or_else(|| {
            KmsCliError::Default("--counter is required with NIST800-108-C".to_owned())
        })?;
        let wrapping_key_id = self.wrapping_key_id.as_ref().ok_or_else(|| {
            KmsCliError::Default("--wrapping-key-id is required with NIST800-108-C".to_owned())
        })?;
        let derive_request = nist800_108c_derive_key_request(
            kms_rest_client.config.vendor_id.as_str(),
            &Nist800108cDerivation {
                base_key_id: key_id,
                counter,
                label: self.label.as_deref().unwrap_or_default(),
                wrapping_key_id,
                length_in_bits: self.cryptographic_length,
                algorithm: self.algorithm,
                derived_key_id: self.derived_key_id.as_deref(),
            },
        )?;
        let response = kms_rest_client.derive_key(derive_request).await?;

        console::Stdout::new(&format!(
            "DeriveKey operation successful. Derived key ID: {}",
            response.unique_identifier
        ))
        .write()?;
        Ok(())
    }

    /// The HSM derivation sends only the label and counter: a software derivation flag would be
    /// silently dropped.
    fn refuse_software_flags(&self) -> KmsCliResult<()> {
        if self.password.is_some()
            || self.info.is_some()
            || self.salt.is_some()
            || self.initialization_vector.is_some()
            || self.cmac
            || self.block_cipher_mode.is_some()
        {
            return Err(KmsCliError::Default(
                "--password, --derivation-data, --salt, --initialization-vector, --cmac and \
                 --block-cipher-mode are not used by the HSM NIST800-108-C derivation"
                    .to_owned(),
            ));
        }
        Ok(())
    }

    /// The X25519 derivation when --x25519 is set.
    #[cfg(feature = "non-fips")]
    fn x25519_derivation<'a>(
        action: &'a Self,
        kms_rest_client: &'a KmsClient,
    ) -> Option<impl Future<Output = KmsCliResult<()>> + 'a> {
        action.x25519.then(|| action.run_x25519(kms_rest_client))
    }

    /// No X25519 derivation without the `non-fips` feature.
    #[cfg(not(feature = "non-fips"))]
    const fn x25519_derivation(
        _action: &Self,
        _kms_rest_client: &KmsClient,
    ) -> Option<std::future::Ready<KmsCliResult<()>>> {
        None
    }

    /// Derive a non-exportable X25519 ECDH shared secret from a local private
    /// key and a peer public key. Always produces a fixed 256-bit `SecretData`
    /// object; server access control requires only Derive Key permission on
    /// both referenced keys (no cryptographic usage mask check).
    #[cfg(feature = "non-fips")]
    async fn run_x25519(&self, kms_rest_client: &KmsClient) -> KmsCliResult<()> {
        let private_key_id = self.private_key_id.as_ref().ok_or_else(|| {
            KmsCliError::Default("--private-key-id is required with --x25519".to_owned())
        })?;
        let peer_public_key_id = self.peer_public_key_id.as_ref().ok_or_else(|| {
            KmsCliError::Default("--peer-public-key-id is required with --x25519".to_owned())
        })?;

        let mut attributes = KmipAttributes {
            object_type: Some(ObjectType::SecretData),
            ..Default::default()
        };
        if let Some(ref derived_key_id) = self.derived_key_id {
            attributes.unique_identifier =
                Some(UniqueIdentifier::TextString(derived_key_id.clone()));
        }

        let derive_request = DeriveKey::new_asymmetric(
            UniqueIdentifier::TextString(private_key_id.clone()),
            UniqueIdentifier::TextString(peer_public_key_id.clone()),
            DerivationParameters::default(),
            attributes,
        );

        let response = kms_rest_client.derive_key(derive_request).await?;

        console::Stdout::new(&format!(
            "DeriveKey operation successful. Derived key ID: {}",
            response.unique_identifier
        ))
        .write()?;

        Ok(())
    }

    /// Resolve the base key identifier: either use the provided `key_id` directly,
    /// or import a password as a temporary `SecretData` object and return its ID.
    async fn resolve_base_key_id(&self, kms_rest_client: &KmsClient) -> KmsCliResult<String> {
        if let Some(key_id) = &self.key_id {
            return Ok(key_id.clone());
        }

        let password = self.password.as_ref().ok_or_else(|| {
            KmsCliError::Default("Either key_id or password must be provided".to_owned())
        })?;

        let password_bytes = Zeroizing::from(password.as_bytes().to_vec());
        let secret_data_object = create_secret_data_kmip_object(
            kms_rest_client.config.vendor_id.as_str(),
            password_bytes.as_slice(),
            cosmian_kmip::kmip_0::kmip_types::SecretDataType::Password,
            &Attributes::default(),
        )?;

        let import_request = import_object_request(
            kms_rest_client.config.vendor_id.as_str(),
            None,
            secret_data_object,
            None,
            false,
            false,
            Vec::<String>::new(),
        )?;

        let import_response = kms_rest_client.import(import_request).await?;
        Ok(import_response.unique_identifier.to_string())
    }
}

#[cfg(test)]
mod default_tests {
    use clap::Parser;

    use super::DeriveKeyAction;

    /// `Default` is hand-written: it must keep mirroring the clap `default_value`s.
    #[test]
    fn default_matches_clap_defaults() {
        let parsed = DeriveKeyAction::try_parse_from(["derive-key"]).unwrap();
        assert_eq!(
            format!("{parsed:?}"),
            format!("{:?}", DeriveKeyAction::default())
        );
    }

    /// The server refuses SHA-3 for every derivation method.
    #[test]
    fn digest_algorithm_refuses_sha3() {
        DeriveKeyAction::try_parse_from(["derive-key", "-d", "sha3-256"]).unwrap_err();
        DeriveKeyAction::try_parse_from(["derive-key", "-d", "sha512"]).unwrap();
    }

    #[test]
    fn hsm_derivation_refuses_software_flags() {
        let hsm = ["derive-key", "-m", "NIST800-108-C", "--counter", "1"];
        let parse =
            |extra: &[&str]| DeriveKeyAction::try_parse_from(hsm.iter().chain(extra)).unwrap();
        parse(&[]).refuse_software_flags().unwrap();
        for extra in [
            &["--salt", "00"][..],
            &["--derivation-data", "00"],
            &["--initialization-vector", "00"],
            &["--cmac"],
            &["--block-cipher-mode", "cbc"],
            &["--password", "pw"],
        ] {
            parse(extra).refuse_software_flags().unwrap_err();
        }
    }
}
