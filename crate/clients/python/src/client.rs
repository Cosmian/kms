//! The asynchronous Python `KmsClient`.

use std::{fmt::Display, future::Future, path::PathBuf, str::FromStr, sync::Arc};

use ckms::config::ClientConfig;
use cosmian_kms_client::{
    ExportObjectParams, KmsClient as RustKmsClient, KmsClientConfig, KmsClientError, export_object,
    http_client::HttpClientConfig,
    kmip_0::kmip_types::{
        BlockCipherMode, HashingAlgorithm, RevocationReason, RevocationReasonCode,
    },
    kmip_2_1::{
        kmip_objects::ObjectType,
        kmip_operations::{Destroy, GetResponse, MAC, MACVerify, Sign, SignatureVerify},
        kmip_types::{
            CryptographicAlgorithm, CryptographicParameters, DigitalSignatureAlgorithm,
            KeyFormatType, UniqueIdentifier, ValidityIndicator,
        },
        requests::{
            build_revoke_key_request, create_signing_key_pair_request, decrypt_request,
            encrypt_request, import_object_request, symmetric_key_create_request,
        },
    },
    reexport::cosmian_kms_client_utils::{
        certificate_utils::{
            Algorithm, CertificationSource, CertifyRequestParams, build_certify_request,
        },
        import_utils::{
            ImportKeyFormat, KeyMaterialSource, KeyUsage, build_usage_mask_from_key_usage,
            prepare_key_import_elements,
        },
        locate_utils::{LocateCriteria, ObjectLinkIds, build_locate_request},
    },
};
use pyo3::{
    exceptions::{PyException, PyValueError},
    prelude::*,
    types::{PyAny, PyBytes},
};
use strum::IntoEnumIterator;

use crate::object::{KmsEncryptResponse, KmsObject};

/// Python exception for every failure: a message is all the caller can act on.
fn to_py(e: impl Display) -> PyErr {
    PyException::new_err(e.to_string())
}

/// Parse a KMIP enumeration name (e.g. `AES`, `SHA256`, `PKCS8`, `SymmetricKey`).
fn parse_enum<T: FromStr>(name: &str, what: &str) -> PyResult<T> {
    T::from_str(name).map_err(|_e| PyValueError::new_err(format!("unknown {what}: {name}")))
}

/// KMS objects are referenced either by unique identifier (`str`) or by tags (`List[str]`);
/// the server reads a JSON array in the identifier position as tags.
fn identifier(object: &Bound<'_, PyAny>) -> PyResult<String> {
    KeyRef::from_py(object)?.request_identifier()
}

/// Run a Rust future as a Python awaitable on the Tokio runtime.
fn run<'py, T, F>(py: Python<'py>, future: F) -> PyResult<Bound<'py, PyAny>>
where
    F: Future<Output = Result<T, KmsClientError>> + Send + 'static,
    T: for<'a> IntoPyObject<'a> + Send + 'static,
{
    run_py(py, async move { future.await.map_err(to_py) })
}

/// Like [`run`], for a future that already fails with a Python exception.
fn run_py<'py, T, F>(py: Python<'py>, future: F) -> PyResult<Bound<'py, PyAny>>
where
    F: Future<Output = PyResult<T>> + Send + 'static,
    T: for<'a> IntoPyObject<'a> + Send + 'static,
{
    pyo3_async_runtimes::tokio::future_into_py(py, future)
}

/// A key referenced by UID, or by tags.
///
/// The server answers Revoke and Destroy with the identifier it was given (the JSON array of
/// the tags) and acts on every object carrying the tags, as `ckms` does. For tags, the
/// matching UIDs are located first so that the caller gets the real identifiers back.
enum KeyRef {
    Uid(String),
    Tags(Vec<String>),
}

/// The identifier(s) a Revoke or Destroy acted on: one UID, or the UIDs matching the tags.
#[derive(IntoPyObject)]
enum Affected {
    One(String),
    Many(Vec<String>),
}

impl KeyRef {
    fn from_py(object: &Bound<'_, PyAny>) -> PyResult<Self> {
        if let Ok(uid) = object.extract::<String>() {
            return Ok(Self::Uid(uid));
        }
        let tags = object.extract::<Vec<String>>().map_err(|_e| {
            PyValueError::new_err(
                "KMS objects can only be referenced with an UID (str) or tags (List[str])",
            )
        })?;
        if tags.is_empty() {
            return Err(PyValueError::new_err("the tag list must not be empty"));
        }
        Ok(Self::Tags(tags))
    }

    /// The identifier sent to the server.
    fn request_identifier(&self) -> PyResult<String> {
        match self {
            Self::Uid(uid) => Ok(uid.clone()),
            Self::Tags(tags) => serde_json::to_string(tags).map_err(to_py),
        }
    }

    /// The UID, or the UIDs of the objects carrying the tags (`ValueError` when there is none).
    async fn affected(&self, client: &RustKmsClient) -> PyResult<Affected> {
        let Self::Tags(tags) = self else {
            return self.request_identifier().map(Affected::One);
        };
        let request = build_locate_request(
            &client.config.vendor_id,
            Some(tags.clone()),
            &LocateCriteria::default(),
            &ObjectLinkIds::default(),
        )
        .map_err(to_py)?;
        let uids = client
            .locate(request)
            .await
            .map_err(to_py)?
            .unique_identifier
            .unwrap_or_default();
        if uids.is_empty() {
            return Err(PyValueError::new_err(format!(
                "no key has the tags {tags:?}"
            )));
        }
        Ok(Affected::Many(
            uids.iter().map(ToString::to_string).collect(),
        ))
    }
}

/// Parse the key usages given by the caller; an empty list is rejected rather than sent as a
/// zero mask.
fn parse_key_usage(names: Option<Vec<String>>) -> PyResult<Option<Vec<KeyUsage>>> {
    let Some(names) = names else {
        return Ok(None);
    };
    if names.is_empty() {
        return Err(PyValueError::new_err("key_usage must not be empty"));
    }
    names
        .iter()
        .map(|name| {
            let squashed = name.replace('-', "");
            // accepts the `ckms --key-usage` kebab-case names (`mac-generate`) and the KMIP names (`MACGenerate`)
            KeyUsage::iter()
                .find(|usage| format!("{usage:?}").eq_ignore_ascii_case(&squashed))
                .ok_or_else(|| PyValueError::new_err(format!("unknown key usage: {name}")))
        })
        .collect::<PyResult<Vec<_>>>()
        .map(Some)
}

/// Cryptographic parameters selecting the MAC construction.
fn mac_parameters(mode: &str, hash: Option<&str>) -> PyResult<CryptographicParameters> {
    let block_cipher_mode = match (mode, hash) {
        // no hash: the server takes it from the key's HMAC algorithm and refuses a non-HMAC key
        ("hmac", hash) => {
            return Ok(CryptographicParameters {
                hashing_algorithm: hash
                    .map(|name| parse_enum(name, "hashing algorithm"))
                    .transpose()?,
                ..CryptographicParameters::default()
            });
        }
        (_, Some(_)) => {
            return Err(PyValueError::new_err(
                "hashing_algorithm must not be set with mode cmac or gmac",
            ));
        }
        ("cmac", None) => BlockCipherMode::CMAC,
        ("gmac", None) => BlockCipherMode::GCM,
        _ => return Err(PyValueError::new_err("mode must be hmac, cmac or gmac")),
    };
    Ok(CryptographicParameters {
        cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
        block_cipher_mode: Some(block_cipher_mode),
        ..CryptographicParameters::default()
    })
}

/// Hashing and padding of a signature, for `KmsClient.sign` and `KmsClient.signature_verify`.
///
/// RSA keys sign with RSASSA-PSS and SHA-256 when no option is given (explicitly:
/// `SignatureOptions("SHA256", "RSASSAPSS")`); PKCS#1 v1.5 is
/// `SignatureOptions(digital_signature_algorithm="SHA256WithRSAEncryption")`. EC keys accept
/// `SignatureOptions("SHA256")`; `EdDSA` and ML-DSA keys need no options.
#[pyclass(frozen, from_py_object)]
#[derive(Clone, Default)]
pub struct SignatureOptions {
    hashing_algorithm: Option<HashingAlgorithm>,
    digital_signature_algorithm: Option<DigitalSignatureAlgorithm>,
    digested: bool,
}

#[pymethods]
impl SignatureOptions {
    /// Args:
    ///     `hashing_algorithm` (Optional[str]): KMIP hash name, e.g. `SHA256`
    ///     `digital_signature_algorithm` (Optional[str]): KMIP name, e.g. `RSASSAPSS`
    ///     `digested` (bool): the data is already the digest
    #[new]
    #[pyo3(signature = (hashing_algorithm = None, digital_signature_algorithm = None, digested = false))]
    fn new(
        hashing_algorithm: Option<&str>,
        digital_signature_algorithm: Option<&str>,
        digested: bool,
    ) -> PyResult<Self> {
        Ok(Self {
            hashing_algorithm: hashing_algorithm
                .map(|name| parse_enum(name, "hashing algorithm"))
                .transpose()?,
            digital_signature_algorithm: digital_signature_algorithm
                .map(|name| parse_enum(name, "digital signature algorithm"))
                .transpose()?,
            digested,
        })
    }
}

impl SignatureOptions {
    /// The KMIP cryptographic parameters, none when no option is set.
    fn parameters(&self) -> Option<CryptographicParameters> {
        (self.hashing_algorithm.is_some() || self.digital_signature_algorithm.is_some()).then(
            || CryptographicParameters {
                hashing_algorithm: self.hashing_algorithm,
                digital_signature_algorithm: self.digital_signature_algorithm,
                mask_generator_hashing_algorithm: self
                    .digital_signature_algorithm
                    .filter(|algorithm| *algorithm == DigitalSignatureAlgorithm::RSASSAPSS)
                    .and(self.hashing_algorithm),
                ..CryptographicParameters::default()
            },
        )
    }
}

/// Issuer, validity, identifier and tags of a certificate issued by `KmsClient.certify`.
#[pyclass(frozen, from_py_object)]
#[derive(Clone)]
pub struct CertificateOptions {
    issuer_private_key_id: Option<String>,
    issuer_certificate_id: Option<String>,
    number_of_days: usize,
    certificate_id: Option<String>,
    tags: Vec<String>,
}

impl Default for CertificateOptions {
    fn default() -> Self {
        Self {
            issuer_private_key_id: None,
            issuer_certificate_id: None,
            number_of_days: 365,
            certificate_id: None,
            tags: Vec::new(),
        }
    }
}

#[pymethods]
impl CertificateOptions {
    /// Args:
    ///     `issuer_private_key_id` (Optional[str]): UID of the issuer private key
    ///     `issuer_certificate_id` (Optional[str]): UID of the issuer certificate
    ///     `number_of_days` (int): validity in days (default 365)
    ///     `certificate_id` (Optional[str]): identifier of the new certificate
    ///     `tags` (Optional[List[str]]): tags to attach to the certificate
    #[new]
    #[pyo3(signature = (
        issuer_private_key_id = None,
        issuer_certificate_id = None,
        number_of_days = 365,
        certificate_id = None,
        tags = None,
    ))]
    fn new(
        issuer_private_key_id: Option<String>,
        issuer_certificate_id: Option<String>,
        number_of_days: usize,
        certificate_id: Option<String>,
        tags: Option<Vec<String>>,
    ) -> Self {
        Self {
            issuer_private_key_id,
            issuer_certificate_id,
            number_of_days,
            certificate_id,
            tags: tags.unwrap_or_default(),
        }
    }
}

/// Client of a Cosmian KMS server.
///
/// Every operation is a coroutine function: `await client.create_symmetric_key(256)`.
#[pyclass(subclass, frozen)]
pub struct KmsClient(Arc<RustKmsClient>);

#[pymethods]
impl KmsClient {
    /// Instantiate a KMS client.
    ///
    /// Args:
    ///     `server_url` (str): URL of the KMS server
    ///     `api_key` (Optional[str]): bearer token used to authenticate to the KMS
    ///     `client_pkcs12_path` (Optional[str]): PKCS#12 client certificate (mTLS)
    ///     `client_pkcs12_password` (Optional[str]): password of the PKCS#12 file
    ///     `database_secret` (Optional[str]): secret of an encrypted KMS database
    ///     `insecure_mode` (bool): accept self-signed TLS certificates (default False)
    ///     `allowed_tee_tls_cert` (Optional[str]): PEM certificate of a TEE
    #[new]
    #[pyo3(signature = (
        server_url,
        api_key = None,
        client_pkcs12_path = None,
        client_pkcs12_password = None,
        database_secret = None,
        insecure_mode = false,
        allowed_tee_tls_cert = None,
    ))]
    fn new(
        server_url: &str,
        api_key: Option<String>,
        client_pkcs12_path: Option<String>,
        client_pkcs12_password: Option<String>,
        database_secret: Option<String>,
        insecure_mode: bool,
        allowed_tee_tls_cert: Option<String>,
    ) -> PyResult<Self> {
        let config = KmsClientConfig {
            http_config: HttpClientConfig {
                server_url: server_url.to_owned(),
                access_token: api_key,
                tls_client_pkcs12_path: client_pkcs12_path,
                tls_client_pkcs12_password: client_pkcs12_password,
                database_secret,
                accept_invalid_certs: insecure_mode,
                verified_cert: allowed_tee_tls_cert,
                ..HttpClientConfig::default()
            },
            ..KmsClientConfig::default()
        };
        RustKmsClient::new_with_config(config)
            .map(|client| Self(Arc::new(client)))
            .map_err(to_py)
    }

    /// Instantiate a KMS client from the `ckms.toml` file used by the `ckms` CLI.
    ///
    /// Args:
    ///     `conf_path` (Optional[str]): path of the file; defaults to `$CKMS_CONF`, then
    ///         `~/.cosmian/ckms.toml`, then `/etc/cosmian/ckms.toml`
    #[staticmethod]
    #[pyo3(signature = (conf_path = None))]
    fn from_config(conf_path: Option<PathBuf>) -> PyResult<Self> {
        let config = ClientConfig::load(conf_path)
            .and_then(|config| config.resolve_secrets())
            .map_err(to_py)?;
        RustKmsClient::new_with_config(config.kms_config)
            .map(|client| Self(Arc::new(client)))
            .map_err(to_py)
    }

    /// Create a symmetric key.
    ///
    /// Args:
    ///     `key_len_in_bits` (int): length of the key in bits
    ///     `algorithm` (str): KMIP algorithm name: `AES`, `HMACSHA256`, ..., `ChaCha20`
    ///         (not FIPS-approved: a FIPS server refuses to create it)
    ///     `sensitive` (bool): make the key non-extractable
    ///     `tags` (Optional[List[str]]): tags to attach to the key
    ///     `wrapping_key_id` (Optional[str]): key wrapping the new key at rest
    ///     `key_usage` (Optional[List[str]]): usages, e.g. `encrypt`, `decrypt`,
    ///         `mac-generate`, `mac-verify` (as `ckms --key-usage`; CMAC and GMAC need the two MAC usages); the
    ///         server default depends on the algorithm
    ///
    /// Returns:
    ///     Awaitable[str]: unique identifier of the key
    #[pyo3(signature = (key_len_in_bits, algorithm = "AES", sensitive = false, tags = None, wrapping_key_id = None, key_usage = None))]
    fn create_symmetric_key<'py>(
        slf: &Bound<'py, Self>,
        key_len_in_bits: usize,
        algorithm: &str,
        sensitive: bool,
        tags: Option<Vec<String>>,
        wrapping_key_id: Option<&str>,
        key_usage: Option<Vec<String>>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let wrapping_key_id = wrapping_key_id.map(str::to_owned);
        let usage_mask = parse_key_usage(key_usage)?
            .map(|usage| {
                build_usage_mask_from_key_usage(&usage)
                    .ok_or_else(|| PyValueError::new_err("invalid key usage"))
            })
            .transpose()?;
        let mut request = symmetric_key_create_request(
            &slf.get().0.config.vendor_id,
            None,
            key_len_in_bits,
            parse_enum(algorithm, "algorithm")?,
            tags.unwrap_or_default(),
            sensitive,
            wrapping_key_id.as_ref(),
        )
        .map_err(to_py)?;
        if usage_mask.is_some() {
            request.attributes.cryptographic_usage_mask = usage_mask;
        }
        let client = Arc::clone(&slf.get().0);
        run(slf.py(), async move {
            Ok(client.create(request).await?.unique_identifier.to_string())
        })
    }

    /// Create an asymmetric key pair.
    ///
    /// Args:
    ///     `algorithm` (str): `rsa3072` (default), `rsa2048`, `rsa4096`, `nist-p256`,
    ///         `nist-p384`, `nist-p521`, `ed25519`, `ml-dsa-44`, `ml-dsa-65`, `ml-dsa-87`,
    ///         `slh-dsa-*`, ... (the `ckms certificates certify --algorithm` names)
    ///     `sensitive` (bool): make the private key non-extractable
    ///     `tags` (Optional[List[str]]): tags to attach to the keys
    ///
    /// Returns:
    ///     Awaitable[Tuple[str, str]]: (public key UID, private key UID)
    #[pyo3(signature = (algorithm = "rsa3072", sensitive = false, tags = None))]
    fn create_key_pair<'py>(
        &self,
        py: Python<'py>,
        algorithm: &str,
        sensitive: bool,
        tags: Option<Vec<String>>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let request = create_signing_key_pair_request(
            &self.0.config.vendor_id,
            algorithm,
            None,
            tags.unwrap_or_default(),
            sensitive,
        )
        // the request builder only fails on the algorithm name
        .map_err(|e| PyValueError::new_err(e.to_string()))?;
        let client = Arc::clone(&self.0);
        run(py, async move {
            let response = client.create_key_pair(request).await?;
            Ok((
                response.public_key_unique_identifier.to_string(),
                response.private_key_unique_identifier.to_string(),
            ))
        })
    }

    /// Import a key into the KMS.
    ///
    /// Args:
    ///     `key` (bytes): the key bytes
    ///     `key_format` (str): `aes`, `chacha20`, `pem`, `pkcs8-priv`, `pkcs8-pub`, `pkcs1-priv`,
    ///         `pkcs1-pub`, `sec1`, `json-ttlv`, `pgp`, `hss-lms-pub` (as `ckms ... keys import -f`)
    ///     `unique_identifier` (Optional[str]): identifier of the key; generated when omitted
    ///     `tags` (Optional[List[str]]): tags to attach to the key
    ///     `replace_existing` (bool): replace a key with the same identifier
    ///     `key_usage` (Optional[List[str]]): KMIP usages, e.g. `Encrypt`, `MACGenerate`
    ///
    /// Returns:
    ///     Awaitable[str]: unique identifier of the key
    #[pyo3(signature = (key, key_format = "aes", unique_identifier = None, tags = None, replace_existing = false, key_usage = None))]
    fn import_key<'py>(
        slf: &Bound<'py, Self>,
        key: Vec<u8>,
        key_format: &str,
        unique_identifier: Option<String>,
        tags: Option<Vec<String>>,
        replace_existing: bool,
        key_usage: Option<Vec<String>>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let vendor_id = &slf.get().0.config.vendor_id;
        let (object, attributes) = prepare_key_import_elements(
            vendor_id,
            &parse_key_usage(key_usage)?,
            KeyMaterialSource {
                format: &parse_enum::<ImportKeyFormat>(key_format, "key format")?,
                bytes: key,
            },
            &ObjectLinkIds::default(),
            None,
        )
        .map_err(to_py)?;
        let request = import_object_request(
            vendor_id,
            unique_identifier,
            object,
            Some(attributes),
            false,
            replace_existing,
            tags.unwrap_or_default(),
        )
        .map_err(to_py)?;
        let client = Arc::clone(&slf.get().0);
        run(slf.py(), async move {
            Ok(client.import(request).await?.unique_identifier.to_string())
        })
    }

    /// Fetch a KMIP object (key, certificate) by identifier or tags.
    ///
    /// Args:
    ///     `unique_identifier` (Union[str, List[str]]): object UID or tags
    ///
    /// Returns:
    ///     Awaitable[`KmsObject`]
    fn get_object<'py>(
        &self,
        py: Python<'py>,
        unique_identifier: &Bound<'py, PyAny>,
    ) -> PyResult<Bound<'py, PyAny>> {
        self.export(py, unique_identifier, None, false)
    }

    /// Export a KMIP object, optionally in a given key format and even when revoked.
    ///
    /// Args:
    ///     `unique_identifier` (Union[str, List[str]]): object UID or tags
    ///     `key_format` (Optional[str]): KMIP key format name, e.g. `PKCS8`, `Raw`, `PKCS1`
    ///     `allow_revoked` (bool): export a revoked object
    ///
    /// Returns:
    ///     Awaitable[`KmsObject`]
    #[pyo3(signature = (unique_identifier, key_format = None, allow_revoked = false))]
    fn export_object<'py>(
        &self,
        py: Python<'py>,
        unique_identifier: &Bound<'py, PyAny>,
        key_format: Option<&str>,
        allow_revoked: bool,
    ) -> PyResult<Bound<'py, PyAny>> {
        self.export(py, unique_identifier, key_format, allow_revoked)
    }

    /// Locate objects by tags and/or attributes.
    ///
    /// Args:
    ///     `tags` (Optional[List[str]]): the objects must carry all these tags
    ///     `cryptographic_algorithm` (Optional[str]): KMIP algorithm name, e.g. `AES`
    ///     `cryptographic_length` (Optional[int]): key length in bits
    ///     `object_type` (Optional[str]): KMIP object type, e.g. `SymmetricKey`, `PrivateKey`
    ///
    /// Returns:
    ///     Awaitable[List[str]]: unique identifiers of the matching objects
    #[pyo3(signature = (tags = None, cryptographic_algorithm = None, cryptographic_length = None, object_type = None))]
    fn locate<'py>(
        &self,
        py: Python<'py>,
        tags: Option<Vec<String>>,
        cryptographic_algorithm: Option<&str>,
        cryptographic_length: Option<i32>,
        object_type: Option<&str>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let criteria = LocateCriteria {
            cryptographic_algorithm: cryptographic_algorithm
                .map(|name| parse_enum::<CryptographicAlgorithm>(name, "algorithm"))
                .transpose()?,
            cryptographic_length,
            object_type: object_type
                .map(|name| parse_enum::<ObjectType>(name, "object type"))
                .transpose()?,
            ..LocateCriteria::default()
        };
        let request = build_locate_request(
            &self.0.config.vendor_id,
            tags,
            &criteria,
            &ObjectLinkIds::default(),
        )
        .map_err(to_py)?;
        let client = Arc::clone(&self.0);
        run(py, async move {
            Ok(client
                .locate(request)
                .await?
                .unique_identifier
                .unwrap_or_default()
                .into_iter()
                .map(|uid| uid.to_string())
                .collect::<Vec<_>>())
        })
    }

    /// Revoke a key (a revoked key can only be exported or destroyed).
    ///
    /// Args:
    ///     `revocation_reason` (str): explanation of the revocation
    ///     `key_identifier` (Union[str, List[str]]): key UID or tags
    ///
    /// Returns:
    ///     Awaitable[Union[str, List[str]]]: the UID of the revoked key, or, when referenced by
    ///     tags, the UIDs of the keys carrying them (`ValueError` when none does); the list stops
    ///     at the server Locate cap (1000 UIDs) although every matching key is affected
    fn revoke_key<'py>(
        &self,
        py: Python<'py>,
        revocation_reason: &str,
        key_identifier: &Bound<'py, PyAny>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let key = KeyRef::from_py(key_identifier)?;
        let reason = RevocationReason {
            revocation_reason_code: RevocationReasonCode::Unspecified,
            revocation_message: Some(revocation_reason.to_owned()),
        };
        let client = Arc::clone(&self.0);
        run_py(py, async move {
            let affected = key.affected(&client).await?;
            let request =
                build_revoke_key_request(&key.request_identifier()?, reason).map_err(to_py)?;
            client.revoke(request).await.map_err(to_py)?;
            Ok(affected)
        })
    }

    /// Destroy a revoked key.
    ///
    /// Args:
    ///     `key_identifier` (Union[str, List[str]]): key UID or tags
    ///
    /// Returns:
    ///     Awaitable[Union[str, List[str]]]: the UID of the destroyed key, or, when referenced by
    ///     tags, the UIDs of the keys carrying them (`ValueError` when none does); the list stops
    ///     at the server Locate cap (1000 UIDs) although every matching key is affected
    fn destroy_key<'py>(
        &self,
        py: Python<'py>,
        key_identifier: &Bound<'py, PyAny>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let key = KeyRef::from_py(key_identifier)?;
        let client = Arc::clone(&self.0);
        run_py(py, async move {
            let affected = key.affected(&client).await?;
            let request = Destroy {
                unique_identifier: Some(UniqueIdentifier::TextString(key.request_identifier()?)),
                remove: false,
                cascade: true,
                expected_object_type: None,
            };
            client.destroy(request).await.map_err(to_py)?;
            Ok(affected)
        })
    }

    /// Encrypt data with a symmetric or asymmetric key.
    ///
    /// Args:
    ///     `data` (bytes): plaintext
    ///     `key_identifier` (Union[str, List[str]]): key UID or tags
    ///     `iv_counter_nonce` (Optional[bytes]): nonce to use; omit it to let the server generate
    ///         it. A caller nonce must never repeat under one key; a FIPS server refuses a
    ///         caller nonce for AES-GCM (the module generates it)
    ///     `authentication_data` (Optional[bytes]): additional authenticated data (AEAD ciphers)
    ///
    /// Returns:
    ///     Awaitable[`KmsEncryptResponse`]
    #[pyo3(signature = (data, key_identifier, *, iv_counter_nonce = None, authentication_data = None))]
    fn encrypt<'py>(
        &self,
        py: Python<'py>,
        data: Vec<u8>,
        key_identifier: &Bound<'py, PyAny>,
        iv_counter_nonce: Option<Vec<u8>>,
        authentication_data: Option<Vec<u8>>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let request = encrypt_request(
            &identifier(key_identifier)?,
            None,
            data,
            iv_counter_nonce,
            authentication_data,
            None,
        )
        .map_err(to_py)?;
        let client = Arc::clone(&self.0);
        run(py, async move {
            let response = client.encrypt(request).await?;
            if response.data.is_none() {
                return Err(KmsClientError::Default(
                    "the server returned no ciphertext".to_owned(),
                ));
            }
            Ok(KmsEncryptResponse(response))
        })
    }

    /// Decrypt data.
    ///
    /// Args:
    ///     `encrypted_data` (bytes): ciphertext
    ///     `key_identifier` (Union[str, List[str]]): key UID or tags
    ///     `iv_counter_nonce` (Optional[bytes]): nonce returned by `encrypt`
    ///     `authentication_encryption_tag` (Optional[bytes]): tag returned by `encrypt`
    ///     `authentication_data` (Optional[bytes]): additional authenticated data used to encrypt
    ///
    /// Returns:
    ///     Awaitable[bytes]: plaintext
    #[pyo3(signature = (encrypted_data, key_identifier, *, iv_counter_nonce = None, authentication_encryption_tag = None, authentication_data = None))]
    fn decrypt<'py>(
        &self,
        py: Python<'py>,
        encrypted_data: Vec<u8>,
        key_identifier: &Bound<'py, PyAny>,
        iv_counter_nonce: Option<Vec<u8>>,
        authentication_encryption_tag: Option<Vec<u8>>,
        authentication_data: Option<Vec<u8>>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let request = decrypt_request(
            &identifier(key_identifier)?,
            iv_counter_nonce,
            encrypted_data,
            authentication_encryption_tag,
            authentication_data,
            None,
        );
        let client = Arc::clone(&self.0);
        run(py, async move {
            // copied straight into Python: the Rust plaintext stays in its zeroized buffer
            let plaintext = client.decrypt(request).await?.data.ok_or_else(|| {
                KmsClientError::Default("the server returned no plaintext".to_owned())
            })?;
            Ok(Python::attach(|py| {
                PyBytes::new(py, AsRef::<[u8]>::as_ref(&plaintext)).unbind()
            }))
        })
    }

    /// Sign data with a private key.
    ///
    /// Args:
    ///     `data` (bytes): the data to sign (or its digest, see `SignatureOptions`)
    ///     `key_identifier` (Union[str, List[str]]): private key UID or tags
    ///     `options` (Optional[`SignatureOptions`]): hash, padding, pre-digested data
    ///
    /// Returns:
    ///     Awaitable[bytes]: the signature
    #[pyo3(signature = (data, key_identifier, options = None))]
    fn sign<'py>(
        &self,
        py: Python<'py>,
        data: Vec<u8>,
        key_identifier: &Bound<'py, PyAny>,
        options: Option<&SignatureOptions>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let options = options.cloned().unwrap_or_default();
        let (data, digested_data) = if options.digested {
            (None, Some(data))
        } else {
            (Some(data.into()), None)
        };
        let request = Sign {
            unique_identifier: Some(UniqueIdentifier::TextString(identifier(key_identifier)?)),
            cryptographic_parameters: options.parameters(),
            data,
            digested_data,
            correlation_value: None,
            init_indicator: None,
            final_indicator: None,
        };
        let client = Arc::clone(&self.0);
        run(py, async move {
            client.sign(request).await?.signature_data.ok_or_else(|| {
                KmsClientError::Default("the server returned no signature".to_owned())
            })
        })
    }

    /// Verify a signature with a public key.
    ///
    /// Args:
    ///     `data` (bytes): the signed data (or its digest, see `SignatureOptions`)
    ///     `signature` (bytes): the signature
    ///     `key_identifier` (Union[str, List[str]]): public key UID or tags
    ///     `options` (Optional[`SignatureOptions`]): the options used to sign
    ///
    /// Returns:
    ///     Awaitable[bool]: whether the signature is valid
    #[pyo3(signature = (data, signature, key_identifier, options = None))]
    fn signature_verify<'py>(
        &self,
        py: Python<'py>,
        data: Vec<u8>,
        signature: Vec<u8>,
        key_identifier: &Bound<'py, PyAny>,
        options: Option<&SignatureOptions>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let options = options.cloned().unwrap_or_default();
        let (data, digested_data) = if options.digested {
            (None, Some(data))
        } else {
            (Some(data), None)
        };
        let request = SignatureVerify {
            unique_identifier: Some(UniqueIdentifier::TextString(identifier(key_identifier)?)),
            cryptographic_parameters: options.parameters(),
            data,
            digested_data,
            signature_data: Some(signature),
            correlation_value: None,
            init_indicator: None,
            final_indicator: None,
        };
        let client = Arc::clone(&self.0);
        run(py, async move {
            Ok(client.signature_verify(request).await?.validity_indicator
                == Some(ValidityIndicator::Valid))
        })
    }

    /// Compute a MAC.
    ///
    /// Args:
    ///     `data` (bytes): the data to authenticate
    ///     `key_identifier` (Union[str, List[str]]): MAC key UID or tags
    ///     `mode` (str): `hmac` (default), `cmac` or `gmac`
    ///     `hashing_algorithm` (Optional[str]): KMIP hash name for `hmac`; by default the hash of
    ///         the key's HMAC algorithm (`HMACSHA512` → `SHA512`)
    ///
    /// Returns:
    ///     Awaitable[bytes]: the MAC
    #[pyo3(signature = (data, key_identifier, mode = "hmac", hashing_algorithm = None))]
    fn mac<'py>(
        &self,
        py: Python<'py>,
        data: Vec<u8>,
        key_identifier: &Bound<'py, PyAny>,
        mode: &str,
        hashing_algorithm: Option<&str>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let request = MAC {
            unique_identifier: Some(UniqueIdentifier::TextString(identifier(key_identifier)?)),
            cryptographic_parameters: Some(mac_parameters(mode, hashing_algorithm)?),
            data: Some(data),
            i_v_counter_nonce: None,
            correlation_value: None,
            init_indicator: None,
            final_indicator: None,
        };
        let client = Arc::clone(&self.0);
        run(py, async move {
            client
                .mac(request)
                .await?
                .mac_data
                .ok_or_else(|| KmsClientError::Default("the server returned no MAC".to_owned()))
        })
    }

    /// Verify a MAC.
    ///
    /// Args:
    ///     `data` (bytes): the authenticated data
    ///     `mac` (bytes): the MAC to verify
    ///     `key_identifier` (Union[str, List[str]]): MAC key UID or tags
    ///     `mode` (str): `hmac` (default), `cmac` or `gmac`
    ///     `hashing_algorithm` (Optional[str]): KMIP hash name for `hmac`; by default the hash of
    ///         the key's HMAC algorithm (`HMACSHA512` → `SHA512`)
    ///
    /// Returns:
    ///     Awaitable[bool]: whether the MAC is valid
    #[pyo3(signature = (data, mac, key_identifier, mode = "hmac", hashing_algorithm = None))]
    fn mac_verify<'py>(
        &self,
        py: Python<'py>,
        data: Vec<u8>,
        mac: Vec<u8>,
        key_identifier: &Bound<'py, PyAny>,
        mode: &str,
        hashing_algorithm: Option<&str>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let request = MACVerify {
            unique_identifier: UniqueIdentifier::TextString(identifier(key_identifier)?),
            cryptographic_parameters: Some(mac_parameters(mode, hashing_algorithm)?),
            data,
            mac_data: mac,
            correlation_value: None,
            init_indicator: None,
            final_indicator: None,
        };
        let client = Arc::clone(&self.0);
        run(py, async move {
            Ok(client.mac_verify(request).await?.validity_indicator
                == Some(ValidityIndicator::Valid))
        })
    }

    /// Issue an X.509 certificate. Exactly one source is required:
    /// `certificate_signing_request` (PEM), or `public_key_id` with `subject_name`, or
    /// `algorithm` with `subject_name` (a new key pair is generated and certified).
    /// Without issuer in `options` the certificate is self-signed.
    ///
    /// Args:
    ///     `subject_name` (Optional[str]): e.g. `CN=example.com,O=Acme,C=FR`
    ///     `algorithm` (Optional[str]): key pair algorithm, e.g. `rsa2048`, `nist-p256`
    ///     `public_key_id` (Optional[str]): UID of the public key to certify
    ///     `certificate_signing_request` (Optional[bytes]): PEM PKCS#10 request
    ///     `options` (Optional[`CertificateOptions`]): issuer, validity, identifier and tags
    ///
    /// Returns:
    ///     Awaitable[str]: unique identifier of the certificate
    #[pyo3(signature = (
        subject_name = None,
        algorithm = None,
        public_key_id = None,
        certificate_signing_request = None,
        options = None,
    ))]
    fn certify<'py>(
        &self,
        py: Python<'py>,
        subject_name: Option<String>,
        algorithm: Option<&str>,
        public_key_id: Option<String>,
        certificate_signing_request: Option<Vec<u8>>,
        options: Option<&CertificateOptions>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let source = match (
            certificate_signing_request,
            public_key_id,
            subject_name,
            algorithm,
        ) {
            (Some(request), None, None, None) => CertificationSource::Csr {
                request,
                format: None,
            },
            (None, Some(id), Some(subject_name), None) => {
                CertificationSource::PublicKey { id, subject_name }
            }
            (None, None, Some(subject_name), Some(algorithm)) => {
                CertificationSource::GenerateKeyPair {
                    subject_name,
                    algorithm: parse_enum::<Algorithm>(algorithm, "algorithm")?,
                }
            }
            _ => {
                return Err(PyValueError::new_err(
                    "certify needs exactly one of: certificate_signing_request, \
                     public_key_id + subject_name, algorithm + subject_name",
                ));
            }
        };
        let options = options.cloned().unwrap_or_default();
        let request = build_certify_request(
            &self.0.config.vendor_id,
            &CertifyRequestParams {
                certificate_id: options.certificate_id,
                source,
                issuer_private_key_id: options.issuer_private_key_id,
                issuer_certificate_id: options.issuer_certificate_id,
                number_of_days: options.number_of_days,
                certificate_extensions: None,
                tags: options.tags,
            },
        )
        .map_err(to_py)?;
        let client = Arc::clone(&self.0);
        run(py, async move {
            Ok(client.certify(request).await?.unique_identifier.to_string())
        })
    }
}

impl KmsClient {
    /// Get/Export an object as a `KmsObject`.
    fn export<'py>(
        &self,
        py: Python<'py>,
        unique_identifier: &Bound<'py, PyAny>,
        key_format: Option<&str>,
        allow_revoked: bool,
    ) -> PyResult<Bound<'py, PyAny>> {
        let id = identifier(unique_identifier)?;
        let key_format_type = key_format
            .map(|name| parse_enum::<KeyFormatType>(name, "key format"))
            .transpose()?;
        let client = Arc::clone(&self.0);
        run(py, async move {
            let (unique_identifier, object, _attributes) = export_object(
                &client,
                &id,
                ExportObjectParams {
                    key_format_type,
                    allow_revoked,
                    ..ExportObjectParams::new()
                },
            )
            .await?;
            Ok(KmsObject(GetResponse {
                object_type: object.object_type(),
                unique_identifier,
                object,
            }))
        })
    }
}
