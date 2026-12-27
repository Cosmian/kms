use std::{
    fmt,
    path::PathBuf,
    sync::{Arc, OnceLock},
    vec,
};

use ckms::{
    config::ClientConfig,
    reexport::cosmian_kms_cli_actions::reexport::{
        cosmian_kmip::{
            self,
            kmip_0::kmip_types::{
                BlockCipherMode, CryptographicUsageMask, ErrorReason, HashingAlgorithm,
                MaskGenerator, PaddingMethod, RevocationReason, RevocationReasonCode,
                SecretDataType, State,
            },
            kmip_2_1::{
                extra::{
                    VENDOR_ID_COSMIAN,
                    tagging::{SYSTEM_TAG_SECRET_DATA, SYSTEM_TAG_SYMMETRIC_KEY},
                },
                kmip_attributes::Attributes,
                kmip_data_structures::{KeyBlock, KeyMaterial, KeyValue},
                kmip_objects::{Object, ObjectType, SecretData, SymmetricKey},
                kmip_operations::{
                    Decrypt, Destroy, Encrypt, GetAttributes, Import, Locate, MAC, MACVerify,
                    Query, RNGRetrieve, Revoke, Sign, SignatureVerify,
                },
                kmip_types::{
                    AttributeReference, CryptographicAlgorithm, CryptographicParameters,
                    DigitalSignatureAlgorithm, KeyFormatType, QueryFunction, RecommendedCurve, Tag,
                    UniqueIdentifier, ValidityIndicator,
                },
                requests::symmetric_key_create_request,
            },
        },
        cosmian_kms_client::{
            ExportObjectParams, KmsClient, KmsClientConfig, KmsClientError, batch_export_objects,
        },
        cosmian_kms_crypto::crypto::KmsRng,
    },
};
use cosmian_logger::{debug, error, trace, warn};
use cosmian_pkcs11_module::{
    profiling::{self, SignPhase},
    traits::{
        AES_GMAC_TAG_SIZE, DecryptContext, DigestType, EncryptContext, EncryptionAlgorithm,
        KeyAlgorithm, KeyProtection, MacAlgorithm, MacUsage, MessageEncryptionOutput,
        SignatureAlgorithm,
    },
};
use openssl::{bn::BigNum, ecdsa::EcdsaSig, error::ErrorStack};
use zeroize::Zeroizing;

use crate::error::{Pkcs11Error, result::Pkcs11Result};

/// The GCM authentication tag length (in bytes) used by the KMS's AES-GCM backend
/// (`AES_128_GCM_MAC_LENGTH`/`AES_192_GCM_MAC_LENGTH`/`AES_256_GCM_MAC_LENGTH` in
/// `crate/crypto` are all 16 bytes / 128 bits). `CKM_AES_GCM` mechanism parsing on the
/// module side (`cosmian_pkcs11_module`) rejects any other `ulTagBits` value, so this
/// constant is always correct for data reaching this function.
const AES_GCM_TAG_LENGTH: usize = 16;

/// Shared Tokio runtime — created once, reused for every blocking KMS call.
/// Avoids the overhead (and potential `io::Error`) of spinning up a runtime per call.
///
/// Also entered (via `runtime()?.enter()`) around synchronous `KmsClient` construction in
/// `C_GetFunctionList`: that entrypoint is invoked directly by PKCS#11 consumers (e.g. SAP
/// ASE) with no Tokio runtime active, and the underlying `hyper` client requires one.
static RUNTIME: std::sync::LazyLock<std::io::Result<tokio::runtime::Runtime>> =
    std::sync::LazyLock::new(tokio::runtime::Runtime::new);

/// Returns the cached runtime or its construction error without aborting the host.
pub(crate) fn runtime() -> Pkcs11Result<&'static tokio::runtime::Runtime> {
    runtime_result(&RUNTIME)
}

/// Runs `request` on the runtime's worker threads and waits for its output. The calling thread
/// belongs to the host and only waits: stunnel calls from threads with a 64 KiB stack, too small
/// for an HTTP(S) request, and `HAProxy` forbids new threads after start-up (the workers exist from
/// module load). A panic in `request` resumes in the caller.
pub(crate) fn block_on<T: Send + 'static>(
    request: impl Future<Output = T> + Send + 'static,
) -> Pkcs11Result<T> {
    let runtime = runtime()?;
    runtime.block_on(runtime.spawn(request)).map_err(|e| {
        if e.is_panic() {
            std::panic::resume_unwind(e.into_panic());
        }
        Pkcs11Error::ServerError(format!("KMS request task failed: {e}"))
    })
}

fn runtime_result(
    result: &std::io::Result<tokio::runtime::Runtime>,
) -> Pkcs11Result<&tokio::runtime::Runtime> {
    result
        .as_ref()
        .map_err(|error| Pkcs11Error::ServerError(error.to_string()))
}

/// Query the KMS server for its vendor identification string.
///
/// Falls back to `VENDOR_ID_COSMIAN` if the server doesn't report one.
pub(crate) fn query_vendor_id(client: &Arc<KmsClient>) -> Pkcs11Result<String> {
    let client = Arc::clone(client);
    Ok(block_on(async move {
        let request = Query {
            query_function: Some(vec![QueryFunction::QueryServerInformation]),
            ..Default::default()
        };
        client
            .query(request)
            .await
            .ok()
            .and_then(|resp| resp.vendor_identification)
    })?
    .unwrap_or_else(|| VENDOR_ID_COSMIAN.to_owned()))
}

/// Write-once, read-many holder for sensitive key material.
///
/// Replaces the `Arc<RwLock<Zeroizing<Vec<u8>>>>` + empty-vec sentinel pattern
/// with a lock-free `OnceLock`, removing the poisonable mutex and clarifying
/// the "set at most once" semantics.
pub(crate) struct LazyKeyMaterial(OnceLock<Zeroizing<Vec<u8>>>);

impl LazyKeyMaterial {
    /// Unloaded — material will be fetched on first access.
    pub(crate) const fn new() -> Self {
        Self(OnceLock::new())
    }

    /// Pre-populated — material is already available.
    pub(crate) fn preloaded(bytes: Zeroizing<Vec<u8>>) -> Self {
        let cell = OnceLock::new();
        // cell is freshly created, so set() always succeeds.
        drop(cell.set(bytes));
        Self(cell)
    }

    /// Return the key material, calling `fetch` exactly once if not yet loaded.
    /// Thread-safe: concurrent calls are serialised by `OnceLock`; the loser's
    /// fetched copy is dropped (and therefore zeroized) automatically.
    pub(crate) fn get_or_fetch<E, F>(&self, fetch: F) -> Result<Zeroizing<Vec<u8>>, E>
    where
        F: FnOnce() -> Result<Zeroizing<Vec<u8>>, E>,
    {
        if let Some(bytes) = self.0.get() {
            return Ok(bytes.clone());
        }
        let fetched = fetch()?;
        // Clone before calling set() so we always have a value to return,
        // regardless of whether this thread wins or loses a concurrent race.
        let to_return = fetched.clone();
        // Best-effort store: if another thread already filled the cell,
        // set() returns Err(fetched) which is explicitly dropped (and zeroed).
        drop(self.0.set(fetched));
        Ok(to_return)
    }
}

impl fmt::Debug for LazyKeyMaterial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("LazyKeyMaterial")
            .field(&if self.0.get().is_some() {
                "loaded"
            } else {
                "unloaded"
            })
            .finish()
    }
}

/// A wrapper around a KMS KMIP object.
pub(crate) struct KmsObject {
    pub remote_id: String,
    pub object: Object,
    pub attributes: Attributes,
}

/// Load the `KmsClientConfig` from `ckms.toml` without creating a `KmsClient`.
/// Used by `C_GetFunctionList` when OIDC-pin mode is active (mode 2).
pub(crate) fn get_kms_config(conf_path: Option<PathBuf>) -> Pkcs11Result<KmsClientConfig> {
    Ok(ClientConfig::load(conf_path)?.resolve_secrets()?.kms_config)
}

pub(crate) fn locate_kms_objects(
    kms_rest_client: &Arc<KmsClient>,
    vendor_id: &str,
    tags: &[String],
) -> Pkcs11Result<Vec<String>> {
    let (client, vendor_id, tags) = (
        Arc::clone(kms_rest_client),
        vendor_id.to_owned(),
        tags.to_vec(),
    );
    block_on(async move { locate_kms_objects_async(&client, &vendor_id, &tags).await })?
}

pub(crate) async fn locate_kms_objects_async(
    kms_rest_client: &KmsClient,
    vendor_id: &str,
    tags: &[String],
) -> Pkcs11Result<Vec<String>> {
    locate_objects(kms_rest_client, vendor_id, tags).await
}

/// Locate and export only `SecretData` objects with the given tags.
/// This is stricter than `get_kms_objects` because it adds an `ObjectType=SecretData`
/// filter to the Locate request, preventing false matches with `SymmetricKey` objects that
/// happen to carry the same tag (e.g. old TDE master keys tagged with `_sd`).
pub(crate) fn get_kms_secret_data_objects(
    kms_rest_client: &Arc<KmsClient>,
    vendor_id: &str,
    tags: &[String],
) -> Pkcs11Result<Vec<KmsObject>> {
    let (client, vendor_id, tags) = (
        Arc::clone(kms_rest_client),
        vendor_id.to_owned(),
        tags.to_vec(),
    );
    block_on(async move { get_kms_secret_data_objects_async(&client, &vendor_id, &tags).await })?
}

/// Whether `error` is the server refusing to hand out one object (sensitive, non-extractable or
/// not permitted), as opposed to a failure of the request itself (transport, TLS, 5xx, ...).
///
/// `batch_operations` flattens a failed batch item into `Default("Error: <reason> <message>")`;
/// the reason is the KMIP `ErrorReason` name.
fn is_export_denial(error: &KmsClientError) -> bool {
    matches!(error, KmsClientError::Default(message)
    if message.strip_prefix("Error: ").is_some_and(|rest| {
        ["Sensitive", "Not_Extractable", "Permission_Denied"]
            .iter()
            .any(|reason| rest.starts_with(reason))
    }))
}

/// Export `key_ids` in one batch; if the server denies one of them, retry id by id and skip the
/// denied objects. Revoked (Deactivated or Compromised) objects are skipped too: Get returns them
/// (KMIP 2.1), but a token must not offer a revoked certificate or key as a usable credential.
///
/// The batch is all-or-nothing: one non-exportable object (e.g. a sensitive key that another
/// client or test process tagged identically on a shared database) must not hide the others.
/// Any other error (unreachable server, expired token, missing object, ...) is returned as is, so
/// callers never mistake a failure for an empty listing.
pub(crate) async fn batch_export_skipping_denied(
    kms_rest_client: &KmsClient,
    key_ids: Vec<String>,
    params: impl Fn() -> ExportObjectParams<'static>,
) -> Pkcs11Result<Vec<(UniqueIdentifier, Object, Attributes)>> {
    let mut responses = batch_export_including_revoked(kms_rest_client, key_ids, params).await?;
    responses.retain(|(id, _, attributes)| {
        let revoked = is_revoked(attributes);
        if revoked {
            debug!("skipping revoked object {id}");
        }
        !revoked
    });
    Ok(responses)
}

const fn is_revoked(attributes: &Attributes) -> bool {
    matches!(
        attributes.state,
        Some(State::Deactivated | State::Compromised)
    )
}

async fn batch_export_including_revoked(
    kms_rest_client: &KmsClient,
    key_ids: Vec<String>,
    params: impl Fn() -> ExportObjectParams<'static>,
) -> Pkcs11Result<Vec<(UniqueIdentifier, Object, Attributes)>> {
    match batch_export_objects(kms_rest_client, key_ids.clone(), params()).await {
        Ok(responses) => Ok(responses),
        Err(batch_error) if is_export_denial(&batch_error) => {
            warn!("batch export denied ({batch_error}); retrying object by object");
            let mut responses = Vec::with_capacity(key_ids.len());
            for id in key_ids {
                match batch_export_objects(kms_rest_client, vec![id.clone()], params()).await {
                    Ok(mut one) => responses.append(&mut one),
                    Err(error) if is_export_denial(&error) => {
                        warn!("skipping object {id}: {error}");
                    }
                    Err(error) => return Err(error.into()),
                }
            }
            Ok(responses)
        }
        Err(batch_error) => Err(batch_error.into()),
    }
}

/// Locate and export only `Certificate` objects with the given tags.
/// This adds an `ObjectType=Certificate` filter to the Locate request, preventing
/// false matches with non-certificate objects (e.g. symmetric disk-encryption keys
/// that share the same disk-encryption tag) which cannot be exported as X509 and
/// would otherwise cause the entire batch export to fail with `CKR_GENERAL_ERROR`.
pub(crate) fn get_kms_certificate_objects(
    kms_rest_client: &Arc<KmsClient>,
    vendor_id: &str,
    tags: &[String],
) -> Pkcs11Result<Vec<KmsObject>> {
    let (client, vendor_id, tags) = (
        Arc::clone(kms_rest_client),
        vendor_id.to_owned(),
        tags.to_vec(),
    );
    block_on(async move { get_kms_certificate_objects_async(&client, &vendor_id, &tags).await })?
}

async fn get_kms_certificate_objects_async(
    kms_rest_client: &KmsClient,
    vendor_id: &str,
    tags: &[String],
) -> Pkcs11Result<Vec<KmsObject>> {
    let key_ids = locate_objects_of_type(
        kms_rest_client,
        vendor_id,
        tags,
        Some(ObjectType::Certificate),
    )
    .await?;
    if key_ids.is_empty() {
        trace!(
            "get_kms_certificate_objects_async: no Certificate objects found for tags: {:?}",
            tags
        );
        return Ok(vec![]);
    }
    let responses = batch_export_skipping_denied(kms_rest_client, key_ids, || ExportObjectParams {
        unwrap: true,
        key_format_type: Some(KeyFormatType::X509),
        ..Default::default()
    })
    .await?;
    trace!(
        "get_kms_certificate_objects_async: found {} Certificate objects",
        responses.len()
    );
    let mut results = vec![];
    for (id, object, attributes) in responses {
        results.push(KmsObject {
            remote_id: id.to_string(),
            object,
            attributes,
        });
    }
    Ok(results)
}

async fn get_kms_secret_data_objects_async(
    kms_rest_client: &KmsClient,
    vendor_id: &str,
    tags: &[String],
) -> Pkcs11Result<Vec<KmsObject>> {
    let key_ids = locate_objects_of_type(
        kms_rest_client,
        vendor_id,
        tags,
        Some(ObjectType::SecretData),
    )
    .await?;
    if key_ids.is_empty() {
        trace!(
            "get_kms_secret_data_objects_async: no SecretData objects found for tags: {:?}",
            tags
        );
        return Ok(vec![]);
    }
    let responses = batch_export_skipping_denied(kms_rest_client, key_ids, || ExportObjectParams {
        unwrap: true,
        key_format_type: Some(KeyFormatType::Raw),
        ..Default::default()
    })
    .await?;
    trace!(
        "get_kms_secret_data_objects_async: found {} SecretData objects",
        responses.len()
    );
    let mut results = vec![];
    for (id, object, attributes) in responses {
        results.push(KmsObject {
            remote_id: id.to_string(),
            object,
            attributes,
        });
    }
    Ok(results)
}

/// Locate disk-encryption symmetric keys and return them as `KmsObject`s suitable
/// for wrapping as PKCS#11 `CKO_DATA` objects.
///
/// `VeraCrypt` discovers keyfiles via `C_FindObjects` with `CKA_CLASS = CKO_DATA`.
/// This function locates `SymmetricKey` objects tagged with `disk_encryption_tag`,
/// exports them, and rewrites `remote_id` to the first user-visible tag (e.g. `"vol1"`)
/// so the label shown in the `VeraCrypt` GUI is meaningful.
pub(crate) fn get_kms_disk_encryption_data_objects(
    kms_rest_client: &Arc<KmsClient>,
    vendor_id: &str,
    disk_encryption_tag: &str,
) -> Pkcs11Result<Vec<KmsObject>> {
    let (client, vendor_id, tag) = (
        Arc::clone(kms_rest_client),
        vendor_id.to_owned(),
        disk_encryption_tag.to_owned(),
    );
    block_on(
        async move { get_kms_disk_encryption_data_objects_async(&client, &vendor_id, &tag).await },
    )?
}

/// The label under which a disk-encryption key is exposed: the first user-visible tag.
///
/// System tags (starting with `_`), empty tags and the disk-encryption tag itself are
/// ignored. Tags are sorted so the choice is deterministic regardless of `HashSet`
/// iteration order. Falls back to `fallback_id` when no user-visible tag exists.
fn disk_encryption_label(
    tags: impl IntoIterator<Item = String>,
    disk_encryption_tag: &str,
    fallback_id: &str,
) -> String {
    tags.into_iter()
        .filter(|t| !t.is_empty() && !t.starts_with('_') && t != disk_encryption_tag)
        .min()
        .unwrap_or_else(|| fallback_id.to_owned())
}

pub(crate) async fn get_kms_disk_encryption_data_objects_async(
    kms_rest_client: &KmsClient,
    vendor_id: &str,
    disk_encryption_tag: &str,
) -> Pkcs11Result<Vec<KmsObject>> {
    let tags = [
        disk_encryption_tag.to_owned(),
        SYSTEM_TAG_SYMMETRIC_KEY.to_owned(),
    ];
    let key_ids = locate_objects_of_type(
        kms_rest_client,
        vendor_id,
        &tags,
        Some(ObjectType::SymmetricKey),
    )
    .await?;
    if key_ids.is_empty() {
        trace!(
            "get_kms_disk_encryption_data_objects_async: no SymmetricKey objects found for tag: \
             {disk_encryption_tag}",
        );
        return Ok(vec![]);
    }
    let responses = batch_export_skipping_denied(kms_rest_client, key_ids, || ExportObjectParams {
        unwrap: true,
        key_format_type: Some(KeyFormatType::TransparentSymmetricKey),
        ..Default::default()
    })
    .await?;
    trace!(
        "get_kms_disk_encryption_data_objects_async: found {} SymmetricKey objects",
        responses.len()
    );
    let mut results = vec![];
    for (id, object, attributes) in responses {
        // Use the first user label (e.g. "vol1") as remote_id so VeraCrypt displays it
        let label = disk_encryption_label(
            attributes.get_tags(vendor_id),
            disk_encryption_tag,
            &id.to_string(),
        );
        results.push(KmsObject {
            remote_id: label,
            object,
            attributes,
        });
    }
    Ok(results)
}

pub(crate) fn get_kms_object(
    kms_client: &Arc<KmsClient>,
    object_id_or_tags: &str,
    key_format_type: KeyFormatType,
) -> Pkcs11Result<KmsObject> {
    let (client, object_id_or_tags) = (Arc::clone(kms_client), object_id_or_tags.to_owned());
    block_on(
        async move { get_kms_object_async(&client, &object_id_or_tags, key_format_type).await },
    )?
}

/// Get one object by id or tags. A revoked (Deactivated or Compromised) object is refused, as in
/// the listings: Get returns it (KMIP 2.1), but a token must not use a revoked credential.
pub(crate) async fn get_kms_object_async(
    kms_client: &KmsClient,
    object_id_or_tags: &str,
    key_format_type: KeyFormatType,
) -> Pkcs11Result<KmsObject> {
    // Get + GetAttributes in one batch: the State comes from GetAttributes.
    let mut responses = batch_export_objects(
        kms_client,
        vec![object_id_or_tags.to_owned()],
        ExportObjectParams {
            unwrap: true,
            key_format_type: Some(key_format_type),
            ..Default::default()
        },
    )
    .await?;
    let (Some((id, object, stored_attributes)), None) = (responses.pop(), responses.pop()) else {
        return Err(Pkcs11Error::ServerError(format!(
            "expected exactly one object for {object_id_or_tags}"
        )));
    };
    if is_revoked(&stored_attributes) {
        return Err(Pkcs11Error::KmipError(
            ErrorReason::Wrong_Key_Lifecycle_State,
            format!("object {id} is revoked"),
        ));
    }
    // the attributes of the exported key block, which match the requested key format
    let attributes = object.attributes().cloned().unwrap_or_default();
    Ok(KmsObject {
        remote_id: id.to_string(),
        object,
        attributes,
    })
}

async fn locate_objects(
    kms_rest_client: &KmsClient,
    vendor_id: &str,
    tags: &[String],
) -> Pkcs11Result<Vec<String>> {
    locate_objects_of_type(kms_rest_client, vendor_id, tags, None).await
}

/// Locate KMS objects by tags, optionally filtering by `ObjectType`.
/// This avoids returning objects of wrong type when multiple object types share the same tag.
async fn locate_objects_of_type(
    kms_rest_client: &KmsClient,
    vendor_id: &str,
    tags: &[String],
    object_type: Option<ObjectType>,
) -> Pkcs11Result<Vec<String>> {
    let mut attributes = Attributes::default();
    attributes.set_tags(vendor_id, tags)?;
    attributes.object_type = object_type;

    let locate = Locate {
        attributes,
        ..Default::default()
    };
    let response = kms_rest_client.locate(locate).await?;
    debug!("Locate response: ids: {:?}", response.unique_identifier);
    let uniques_identifiers = response
        .unique_identifier
        .unwrap_or_default()
        .iter()
        .map(std::string::ToString::to_string)
        .filter(|id| !id.is_empty())
        .collect();
    debug!("Located objects: tags: {tags:?}, type: {object_type:?} => {uniques_identifiers:?}");
    Ok(uniques_identifiers)
}

pub(crate) fn kms_import_symmetric_key(
    kms_rest_client: &Arc<KmsClient>,
    vendor_id: &str,
    algorithm: KeyAlgorithm,
    key_length: usize,
    sensitive: bool,
    label: Option<&str>,
    mac_usage: MacUsage,
) -> Pkcs11Result<KmsObject> {
    let (client, vendor_id, label) = (
        Arc::clone(kms_rest_client),
        vendor_id.to_owned(),
        label.map(str::to_owned),
    );
    block_on(async move {
        kms_import_symmetric_key_async(
            &client,
            &vendor_id,
            algorithm,
            key_length,
            sensitive,
            label.as_deref(),
            mac_usage,
        )
        .await
    })?
}

/// Maximum number of bytes the KMS accepts in a single KMIP `RNGRetrieve` request.
const MAX_RNG_RETRIEVE_BYTES: usize = 64 * 1024;

/// Fill `buf` with random bytes retrieved from the KMS (KMIP `RNGRetrieve`), splitting the
/// request so that no single call exceeds the server limit.
pub(crate) fn kms_generate_random(
    kms_rest_client: &Arc<KmsClient>,
    buf: &mut [u8],
) -> Pkcs11Result<()> {
    let (client, len) = (Arc::clone(kms_rest_client), buf.len());
    let random = block_on(async move {
        let mut random = Zeroizing::new(vec![0; len]);
        kms_generate_random_async(&client, &mut random)
            .await
            .map(|()| random)
    })??;
    buf.copy_from_slice(&random);
    Ok(())
}

async fn kms_generate_random_async(
    kms_rest_client: &KmsClient,
    buf: &mut [u8],
) -> Pkcs11Result<()> {
    for chunk in buf.chunks_mut(MAX_RNG_RETRIEVE_BYTES) {
        let response = kms_rest_client
            .rng_retrieve(RNGRetrieve {
                data_length: i32::try_from(chunk.len())?,
            })
            .await?;
        let data = Zeroizing::new(response.data);
        if data.len() != chunk.len() {
            return Err(Pkcs11Error::Default(format!(
                "RNGRetrieve returned {} bytes, expected {}",
                data.len(),
                chunk.len()
            )));
        }
        chunk.copy_from_slice(&data);
    }
    Ok(())
}

/// Creates a new KMS key.
/// At first, the key is locally created and then imported to the KMS. There are 2 reasons why:
/// - 1/ a key with `sensitive` flag cannot be extracted and then cannot be exported afterwards
/// - 2/ is that the content of the key must be kept in cache to be reused later.
pub(crate) async fn kms_import_symmetric_key_async(
    kms_rest_client: &KmsClient,
    vendor_id: &str,
    algorithm: KeyAlgorithm,
    key_length: usize,
    sensitive: bool,
    label: Option<&str>,
    mac_usage: MacUsage,
) -> Pkcs11Result<KmsObject> {
    let cryptographic_algorithm = if algorithm == KeyAlgorithm::Aes256 {
        CryptographicAlgorithm::AES
    } else {
        error!("Unsupported key algorithm: {:?}", algorithm);
        return Err(Pkcs11Error::Default(format!(
            "unsupported key algorithm: {algorithm:?}"
        )));
    };
    let key_bits = key_length
        .checked_mul(8)
        .ok_or_else(|| Pkcs11Error::Conversion("key length overflow".to_owned()))?;
    let cryptographic_length = Some(i32::try_from(key_bits)?);
    let tags = label.map(|l| vec![l.to_owned()]).unwrap_or_default();

    // The key is generated here and then imported into the KMS: draw it from the private DRBG
    // (`KmsRng::fill_bytes`), which is the generator reserved for key material. `RNGRetrieve`
    // output comes from the public DRBG and is meant for values handed to clients.
    let mut key = Zeroizing::new(vec![0_u8; key_length]);
    KmsRng::new()
        .fill_bytes(&mut key)
        .map_err(|e| Pkcs11Error::Default(format!("failed to generate the key: {e}")))?;

    let is_hsm_key = label.is_some_and(|label| label.starts_with("hsm::"));
    // `CKA_SIGN` / `CKA_VERIFY` of the `C_GenerateKey` template grant the MAC usage bits. An HSM
    // key is created with the server's default mask (no MAC bits), so it must not advertise them.
    let mut usage_mask = CryptographicUsageMask::Encrypt
        | CryptographicUsageMask::Decrypt
        | CryptographicUsageMask::WrapKey
        | CryptographicUsageMask::UnwrapKey
        | CryptographicUsageMask::KeyAgreement;
    if mac_usage.generate && !is_hsm_key {
        usage_mask |= CryptographicUsageMask::MACGenerate;
    }
    if mac_usage.verify && !is_hsm_key {
        usage_mask |= CryptographicUsageMask::MACVerify;
    }
    let mut attributes = Attributes {
        cryptographic_algorithm: Some(cryptographic_algorithm),
        cryptographic_length,
        cryptographic_parameters: None,
        cryptographic_usage_mask: Some(usage_mask),
        // Back-dated: the server activates an import only if its date is not in the future, so
        // tolerate a client clock ahead of the KMS.
        activation_date: Some(cosmian_kmip::time_normalize()? - std::time::Duration::from_secs(60)),
        key_format_type: Some(KeyFormatType::TransparentSymmetricKey),
        object_type: Some(ObjectType::SymmetricKey),
        unique_identifier: label.map(|l| UniqueIdentifier::TextString(l.to_owned())),
        sensitive: if sensitive { Some(true) } else { None },
        ..Attributes::default()
    };
    attributes.set_tags(vendor_id, tags.clone())?;
    let object = Object::SymmetricKey(SymmetricKey {
        key_block: KeyBlock {
            cryptographic_algorithm: Some(cryptographic_algorithm),
            key_format_type: KeyFormatType::TransparentSymmetricKey,
            key_compression_type: None,
            key_value: Some(KeyValue::Structure {
                key_material: KeyMaterial::TransparentSymmetricKey { key: key.into() },
                attributes: Some(Box::new(attributes.clone())),
            }),
            cryptographic_length,
            key_wrapping_data: None,
        },
    });
    let remote_id = if is_hsm_key {
        let request = symmetric_key_create_request(
            vendor_id,
            label.map(|label| UniqueIdentifier::TextString(label.to_owned())),
            key_bits,
            cryptographic_algorithm,
            &tags,
            sensitive,
            None,
        )?;
        kms_rest_client.create(request).await?.unique_identifier
    } else {
        kms_rest_client
            .import(Import {
                unique_identifier: label
                    .map(|l| UniqueIdentifier::TextString(l.to_owned()))
                    .unwrap_or_default(),
                object_type: cosmian_kmip::kmip_2_1::kmip_objects::ObjectType::SymmetricKey,
                replace_existing: Some(true),
                key_wrap_type: None,
                attributes: attributes.clone(),
                object: object.clone(),
            })
            .await?
            .unique_identifier
    };

    let res = KmsObject {
        remote_id: remote_id.to_string(),
        object,
        attributes,
    };

    Ok(res)
}

pub(crate) fn kms_import_object(
    kms_rest_client: &Arc<KmsClient>,
    vendor_id: &str,
    label: &str,
    data: &[u8],
) -> Pkcs11Result<KmsObject> {
    let (client, vendor_id, label, data) = (
        Arc::clone(kms_rest_client),
        vendor_id.to_owned(),
        label.to_owned(),
        Zeroizing::new(data.to_vec()),
    );
    block_on(async move { kms_import_object_async(&client, &vendor_id, &label, &data).await })?
}

pub(crate) async fn kms_import_object_async(
    kms_rest_client: &KmsClient,
    vendor_id: &str,
    label: &str,
    data: &[u8],
) -> Pkcs11Result<KmsObject> {
    debug!(
        "kms_import_object_async: label: {label}, data (length): {}",
        data.len()
    );
    let tags = vec![label.to_owned(), SYSTEM_TAG_SECRET_DATA.to_owned()];
    let unique_identifier = UniqueIdentifier::TextString(label.to_owned());

    let secret_data_value = data.to_vec();

    let cryptographic_length = Some(i32::try_from(secret_data_value.len() * 8)?);

    let mut attributes = Attributes {
        // Back-dated, see `kms_import_symmetric_key_async`.
        activation_date: Some(cosmian_kmip::time_normalize()? - std::time::Duration::from_secs(60)),
        ..Attributes::default()
    };
    attributes.set_tags(vendor_id, tags)?;

    let object = Object::SecretData(SecretData {
        secret_data_type: SecretDataType::Password,
        key_block: KeyBlock {
            cryptographic_length,
            key_format_type: KeyFormatType::Raw,
            key_value: Some(KeyValue::Structure {
                key_material: KeyMaterial::ByteString(secret_data_value.into()),
                attributes: Some(Box::new(attributes.clone())),
            }),
            key_compression_type: None,
            cryptographic_algorithm: None,
            key_wrapping_data: None,
        },
    });

    let response = kms_rest_client
        .import(Import {
            unique_identifier,
            object_type: ObjectType::SecretData,
            replace_existing: Some(true),
            key_wrap_type: None,
            attributes: attributes.clone(),
            object: object.clone(),
        })
        .await?;

    let res = KmsObject {
        remote_id: response.unique_identifier.to_string(),
        object,
        attributes,
    };

    Ok(res)
}

pub(crate) fn kms_revoke_object(
    kms_rest_client: &Arc<KmsClient>,
    unique_identifier: &str,
) -> Pkcs11Result<()> {
    let (client, unique_identifier) = (Arc::clone(kms_rest_client), unique_identifier.to_owned());
    block_on(async move { kms_revoke_object_async(&client, &unique_identifier).await })?
}

pub(crate) async fn kms_revoke_object_async(
    kms_rest_client: &KmsClient,
    unique_identifier: &str,
) -> Pkcs11Result<()> {
    kms_rest_client
        .revoke(Revoke {
            unique_identifier: Some(UniqueIdentifier::TextString(unique_identifier.to_owned())),
            revocation_reason: RevocationReason {
                revocation_reason_code: RevocationReasonCode::CessationOfOperation,
                revocation_message: None,
            },
            compromise_occurrence_date: None,
            cascade: true,
        })
        .await?;

    Ok(())
}

pub(crate) fn kms_destroy_object(
    kms_rest_client: &Arc<KmsClient>,
    unique_identifier: &str,
) -> Pkcs11Result<()> {
    let (client, unique_identifier) = (Arc::clone(kms_rest_client), unique_identifier.to_owned());
    block_on(async move { kms_destroy_object_async(&client, &unique_identifier).await })?
}

pub(crate) async fn kms_destroy_object_async(
    kms_rest_client: &KmsClient,
    unique_identifier: &str,
) -> Pkcs11Result<()> {
    kms_rest_client
        .destroy(Destroy {
            unique_identifier: Some(UniqueIdentifier::TextString(unique_identifier.to_owned())),
            remove: false,
            cascade: true,
            expected_object_type: None,
        })
        .await?;

    Ok(())
}

pub(crate) fn kms_encrypt(
    kms_rest_client: &Arc<KmsClient>,
    encrypt_ctx: &EncryptContext,
    data: Vec<u8>,
) -> Pkcs11Result<Vec<u8>> {
    let (client, ctx) = (Arc::clone(kms_rest_client), encrypt_ctx.clone());
    let mut output = block_on(async move { kms_encrypt_async(&client, &ctx, data, false).await })??;
    if matches!(encrypt_ctx.algorithm, EncryptionAlgorithm::AesGcm) {
        output.ciphertext.extend_from_slice(&output.tag);
    }
    Ok(output.ciphertext)
}

/// Encrypt one PKCS#11 v3 AES-GCM message and preserve its detached artifacts.
pub(crate) fn kms_encrypt_message(
    kms_rest_client: &Arc<KmsClient>,
    encrypt_ctx: &EncryptContext,
    data: Vec<u8>,
) -> Pkcs11Result<MessageEncryptionOutput> {
    let (client, ctx) = (Arc::clone(kms_rest_client), encrypt_ctx.clone());
    block_on(async move { kms_encrypt_async(&client, &ctx, data, true).await })?
}

async fn kms_encrypt_async(
    kms_rest_client: &KmsClient,
    encrypt_ctx: &EncryptContext,
    data: Vec<u8>,
    require_generated_nonce: bool,
) -> Pkcs11Result<MessageEncryptionOutput> {
    let cryptographic_parameters = match encrypt_ctx.algorithm {
        EncryptionAlgorithm::AesCbcPad => CryptographicParameters {
            cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
            block_cipher_mode: Some(BlockCipherMode::CBC),
            padding_method: Some(PaddingMethod::PKCS5),
            ..Default::default()
        },
        EncryptionAlgorithm::AesCbc => CryptographicParameters {
            cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
            block_cipher_mode: Some(BlockCipherMode::CBC),
            padding_method: Some(PaddingMethod::None),
            ..Default::default()
        },
        EncryptionAlgorithm::AesGcm => CryptographicParameters {
            cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
            block_cipher_mode: Some(BlockCipherMode::GCM),
            ..Default::default()
        },
        EncryptionAlgorithm::RsaPkcs1v15 => CryptographicParameters {
            cryptographic_algorithm: Some(CryptographicAlgorithm::RSA),
            padding_method: Some(PaddingMethod::PKCS1v15),
            ..Default::default()
        },
        EncryptionAlgorithm::RsaOaepSha256 => CryptographicParameters {
            cryptographic_algorithm: Some(CryptographicAlgorithm::RSA),
            padding_method: Some(PaddingMethod::OAEP),
            hashing_algorithm: Some(HashingAlgorithm::SHA256),
            ..Default::default()
        },
    };
    let encryption_request = Encrypt {
        unique_identifier: Some(UniqueIdentifier::TextString(
            encrypt_ctx.remote_object_id.clone(),
        )),
        cryptographic_parameters: Some(cryptographic_parameters),
        data: Some(data.into()),
        i_v_counter_nonce: encrypt_ctx.iv.clone().map(Into::into),
        authenticated_encryption_additional_data: encrypt_ctx.aad.clone().map(Into::into),
        ..Default::default()
    };
    let response = kms_rest_client.encrypt(encryption_request).await?;
    let ciphertext = response.data.ok_or_else(|| {
        Pkcs11Error::ServerError("Encryption response does not contain data".to_owned())
    })?;
    let (iv, tag) = if matches!(encrypt_ctx.algorithm, EncryptionAlgorithm::AesGcm) {
        let iv = match response.i_v_counter_nonce {
            Some(iv) => iv.to_vec(),
            None if require_generated_nonce => {
                return Err(Pkcs11Error::ServerError(
                    "AES-GCM message encryption response does not contain a nonce".to_owned(),
                ));
            }
            None => Vec::new(),
        };
        let tag = response.authenticated_encryption_tag.ok_or_else(|| {
            Pkcs11Error::ServerError(
                "AES-GCM encryption response does not contain an authentication tag".to_owned(),
            )
        })?;
        (iv, tag.to_vec())
    } else {
        (Vec::new(), Vec::new())
    };
    debug!("kms_encrypt_async: ciphertext_len: {}", ciphertext.len());
    Ok(MessageEncryptionOutput {
        ciphertext: ciphertext.to_vec(),
        iv,
        tag,
    })
}

pub(crate) fn kms_decrypt(
    kms_rest_client: &Arc<KmsClient>,
    decrypt_ctx: &DecryptContext,
    data: Vec<u8>,
) -> Pkcs11Result<Zeroizing<Vec<u8>>> {
    let (client, ctx) = (Arc::clone(kms_rest_client), decrypt_ctx.clone());
    block_on(async move { kms_decrypt_async(&client, &ctx, data).await })?
}

pub(crate) async fn kms_decrypt_async(
    kms_rest_client: &KmsClient,
    decrypt_ctx: &DecryptContext,
    data: Vec<u8>,
) -> Pkcs11Result<Zeroizing<Vec<u8>>> {
    let cryptographic_parameters = match decrypt_ctx.algorithm {
        EncryptionAlgorithm::AesCbcPad => CryptographicParameters {
            cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
            block_cipher_mode: Some(BlockCipherMode::CBC),
            padding_method: Some(PaddingMethod::PKCS5),
            ..Default::default()
        },
        EncryptionAlgorithm::AesCbc => CryptographicParameters {
            cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
            block_cipher_mode: Some(BlockCipherMode::CBC),
            padding_method: Some(PaddingMethod::None),
            ..Default::default()
        },
        EncryptionAlgorithm::AesGcm => CryptographicParameters {
            cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
            block_cipher_mode: Some(BlockCipherMode::GCM),
            ..Default::default()
        },
        EncryptionAlgorithm::RsaPkcs1v15 => CryptographicParameters {
            cryptographic_algorithm: Some(CryptographicAlgorithm::RSA),
            padding_method: Some(PaddingMethod::PKCS1v15),
            ..Default::default()
        },
        EncryptionAlgorithm::RsaOaepSha256 => CryptographicParameters {
            cryptographic_algorithm: Some(CryptographicAlgorithm::RSA),
            padding_method: Some(PaddingMethod::OAEP),
            hashing_algorithm: Some(HashingAlgorithm::SHA256),
            ..Default::default()
        },
    };

    // `CKM_AES_GCM` (PKCS#11 v3.0): the caller supplies a single input buffer of
    // ciphertext followed by the authentication tag ("C || T"); split it back apart
    // before sending the KMIP Decrypt request, which expects them as separate fields.
    let (ciphertext, authenticated_encryption_tag) =
        if matches!(decrypt_ctx.algorithm, EncryptionAlgorithm::AesGcm) {
            if data.len() < AES_GCM_TAG_LENGTH {
                // Too-short ciphertext is a caller/input error, not a server-side failure —
                // use the dedicated `Pkcs11` variant rather than `ServerError` so it is not
                // misclassified as a KMS backend fault.
                return Err(Pkcs11Error::Pkcs11(format!(
                    "AES-GCM ciphertext too short: {} bytes, expected at least {} (tag length)",
                    data.len(),
                    AES_GCM_TAG_LENGTH
                )));
            }
            let split_at = data.len() - AES_GCM_TAG_LENGTH;
            let mut data = data;
            let tag = data.split_off(split_at);
            (data, Some(tag))
        } else {
            (data, None)
        };

    let decryption_request = Decrypt {
        unique_identifier: Some(UniqueIdentifier::TextString(
            decrypt_ctx.remote_object_id.clone(),
        )),
        cryptographic_parameters: Some(cryptographic_parameters),
        data: Some(ciphertext),
        i_v_counter_nonce: decrypt_ctx.iv.clone().map(Into::into),
        authenticated_encryption_additional_data: decrypt_ctx.aad.clone().map(Into::into),
        authenticated_encryption_tag: authenticated_encryption_tag.map(Into::into),
        ..Default::default()
    };
    let response = kms_rest_client.decrypt(decryption_request).await?;
    response.data.map(Into::into).ok_or_else(|| {
        Pkcs11Error::ServerError("Decryption response does not contain data".to_owned())
    })
}

pub(crate) fn kms_sign(
    kms_rest_client: &Arc<KmsClient>,
    unique_identifier: &str,
    algorithm: &SignatureAlgorithm,
    data: &[u8],
    key_algorithm: KeyAlgorithm,
) -> Pkcs11Result<Vec<u8>> {
    let (client, unique_identifier, algorithm, data) = (
        Arc::clone(kms_rest_client),
        unique_identifier.to_owned(),
        algorithm.clone(),
        data.to_vec(),
    );
    let runtime_block_on = profiling::phase(SignPhase::RuntimeBlockOn);
    let result = block_on(async move {
        kms_sign_async(
            &client,
            &unique_identifier,
            &algorithm,
            &data,
            key_algorithm,
        )
        .await
    });
    drop(runtime_block_on);
    result?
}

/// Map a PKCS#11 `DigestType` to its KMIP `HashingAlgorithm` counterpart.
const fn digest_type_to_hashing_algorithm(digest: &DigestType) -> HashingAlgorithm {
    match digest {
        DigestType::Sha1 => HashingAlgorithm::SHA1,
        DigestType::Sha224 => HashingAlgorithm::SHA224,
        DigestType::Sha256 => HashingAlgorithm::SHA256,
        DigestType::Sha384 => HashingAlgorithm::SHA384,
        DigestType::Sha512 => HashingAlgorithm::SHA512,
    }
}

/// Result of mapping a `SignatureAlgorithm` to KMIP request fields: `(cryptographic_parameters,
/// data, digested_data)`. See `signature_algorithm_to_kmip_params`.
type SignatureKmipParams = (
    Option<CryptographicParameters>,
    Option<Vec<u8>>,
    Option<Vec<u8>>,
);

/// DER `DigestInfo` prefixes (RFC 8017 §9.2 note 1) of the hash functions a PKCS#1 v1.5
/// signature may be computed over, with the expected digest length and matching KMIP
/// signature algorithm.
const DIGEST_INFO_PREFIXES: [(&[u8], usize, DigitalSignatureAlgorithm); 4] = [
    (
        &[
            0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00, 0x04,
            0x14,
        ],
        20,
        DigitalSignatureAlgorithm::SHA1WithRSAEncryption,
    ),
    (
        &[
            0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
            0x01, 0x05, 0x00, 0x04, 0x20,
        ],
        32,
        DigitalSignatureAlgorithm::SHA256WithRSAEncryption,
    ),
    (
        &[
            0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
            0x02, 0x05, 0x00, 0x04, 0x30,
        ],
        48,
        DigitalSignatureAlgorithm::SHA384WithRSAEncryption,
    ),
    (
        &[
            0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
            0x03, 0x05, 0x00, 0x04, 0x40,
        ],
        64,
        DigitalSignatureAlgorithm::SHA512WithRSAEncryption,
    ),
];

/// Splits `data` into `(signature algorithm, digest)` if it is exactly a DER `DigestInfo`
/// for SHA-1/256/384/512, i.e. a known prefix followed by a digest of the matching length.
fn split_digest_info(data: &[u8]) -> Option<(DigitalSignatureAlgorithm, &[u8])> {
    DIGEST_INFO_PREFIXES
        .iter()
        .find_map(|(prefix, digest_len, algorithm)| {
            let digest = data.strip_prefix(*prefix)?;
            (digest.len() == *digest_len).then_some((*algorithm, digest))
        })
}

/// Maps a PKCS#11 `SignatureAlgorithm`/payload pair to the KMIP `CryptographicParameters` and
/// `data`/`digested_data` fields used by both the `Sign` and `SignatureVerify` KMIP operations.
///
/// Shared by `kms_sign_async` and `kms_verify_async` so the two operations can never diverge on
/// whether a given mechanism sends a raw message (`data`) or a pre-computed digest
/// (`digested_data`) — a mismatch here would make valid signatures fail verification.
fn signature_algorithm_to_kmip_params(
    algorithm: &SignatureAlgorithm,
    data: &[u8],
) -> Pkcs11Result<SignatureKmipParams> {
    Ok(match algorithm {
        SignatureAlgorithm::Ecdsa => {
            // CKM_ECDSA: caller (OpenSSH) provides a pre-computed hash
            let digital_signature_algorithm = match data.len() {
                48 => Some(DigitalSignatureAlgorithm::ECDSAWithSHA384),
                64 => Some(DigitalSignatureAlgorithm::ECDSAWithSHA512),
                _ => Some(DigitalSignatureAlgorithm::ECDSAWithSHA256),
            };
            let cp = CryptographicParameters {
                digital_signature_algorithm,
                ..Default::default()
            };
            (Some(cp), None, Some(data.to_vec()))
        }
        SignatureAlgorithm::EcdsaHashed { digest } => {
            // CKM_ECDSA_SHA{256,384,512} take the message: the KMS hashes it.
            let digital_signature_algorithm = match digest {
                DigestType::Sha1 => DigitalSignatureAlgorithm::ECDSAWithSHA1,
                DigestType::Sha224 => DigitalSignatureAlgorithm::ECDSAWithSHA224,
                DigestType::Sha256 => DigitalSignatureAlgorithm::ECDSAWithSHA256,
                DigestType::Sha384 => DigitalSignatureAlgorithm::ECDSAWithSHA384,
                DigestType::Sha512 => DigitalSignatureAlgorithm::ECDSAWithSHA512,
            };
            let cp = CryptographicParameters {
                digital_signature_algorithm: Some(digital_signature_algorithm),
                ..Default::default()
            };
            (Some(cp), Some(data.to_vec()), None)
        }
        SignatureAlgorithm::EdDsa => {
            // CKM_EDDSA: raw message, Ed25519/Ed448 handles hashing internally
            (None, Some(data.to_vec()), None)
        }
        SignatureAlgorithm::RsaRaw => {
            // CKM_RSA_X_509: pass raw bytes, server uses stored key attributes
            (None, Some(data.to_vec()), None)
        }
        SignatureAlgorithm::RsaPkcs1v15Raw => match split_digest_info(data) {
            // CKM_RSA_PKCS (PKCS#11 §6.1.6): the input is a DER `DigestInfo` that only needs
            // PKCS#1 v1.5 block formatting. Callers such as `gnupg-pkcs11-scd` and OpenSSH
            // send exactly that, so forward the digest as `digested_data` to avoid the
            // server hashing the `DigestInfo` a second time.
            Some((digital_signature_algorithm, digest)) => {
                let cp = CryptographicParameters {
                    digital_signature_algorithm: Some(digital_signature_algorithm),
                    ..Default::default()
                };
                (Some(cp), None, Some(digest.to_vec()))
            }
            // Not a recognised `DigestInfo`: pass the bytes as a message.
            None => (None, Some(data.to_vec()), None),
        },
        SignatureAlgorithm::RsaPkcs1v15Sha1 => {
            let cp = CryptographicParameters {
                digital_signature_algorithm: Some(DigitalSignatureAlgorithm::SHA1WithRSAEncryption),
                ..Default::default()
            };
            (Some(cp), Some(data.to_vec()), None)
        }
        SignatureAlgorithm::RsaPkcs1v15Sha256 => {
            let cp = CryptographicParameters {
                digital_signature_algorithm: Some(
                    DigitalSignatureAlgorithm::SHA256WithRSAEncryption,
                ),
                ..Default::default()
            };
            (Some(cp), Some(data.to_vec()), None)
        }
        SignatureAlgorithm::RsaPkcs1v15Sha384 => {
            let cp = CryptographicParameters {
                digital_signature_algorithm: Some(
                    DigitalSignatureAlgorithm::SHA384WithRSAEncryption,
                ),
                ..Default::default()
            };
            (Some(cp), Some(data.to_vec()), None)
        }
        SignatureAlgorithm::RsaPkcs1v15Sha512 => {
            let cp = CryptographicParameters {
                digital_signature_algorithm: Some(
                    DigitalSignatureAlgorithm::SHA512WithRSAEncryption,
                ),
                ..Default::default()
            };
            (Some(cp), Some(data.to_vec()), None)
        }
        SignatureAlgorithm::RsaPss {
            digest,
            mask_generation_function,
            salt_length,
        }
        | SignatureAlgorithm::RsaPssHashed {
            digest,
            mask_generation_function,
            salt_length,
        } => {
            // CKM_RSA_PKCS_PSS is a "bare" PSS mechanism (PKCS#11 v3.1 §6.1.10): per the
            // spec, it "operate[s] only on the part of PKCS #1 that involves block
            // formatting and RSA, given a hash value; it does not compute a hash value
            // on the message to be signed." The caller (e.g. `pkcs11-tool --sign
            // --mechanism RSA-PKCS-PSS`) therefore always provides a pre-computed
            // digest, not the raw message — send it as `digested_data` (like CKM_ECDSA)
            // so the server does not hash it a second time.
            // CKM_SHA{256,384,512}_RSA_PKCS_PSS (§6.1.17) take the message: send it as `data`.
            let hashing_algorithm = Some(digest_type_to_hashing_algorithm(digest));
            let mask_generator_hashing_algorithm =
                Some(digest_type_to_hashing_algorithm(mask_generation_function));
            let cp = CryptographicParameters {
                digital_signature_algorithm: Some(DigitalSignatureAlgorithm::RSASSAPSS),
                hashing_algorithm,
                mask_generator: Some(MaskGenerator::MFG1),
                mask_generator_hashing_algorithm,
                salt_length: Some(i32::try_from(*salt_length)?),
                ..Default::default()
            };
            if matches!(algorithm, SignatureAlgorithm::RsaPssHashed { .. }) {
                (Some(cp), Some(data.to_vec()), None)
            } else {
                (Some(cp), None, Some(data.to_vec()))
            }
        }
    })
}
/// Convert a DER-encoded ECDSA signature to raw PKCS#11 format (r || s).
///
/// # Arguments
/// * `der` - DER-encoded signature bytes in SEQUENCE { r INTEGER, s INTEGER } format
/// * `byte_size` - The curve's field size in bytes (e.g., 32 for P-256, 48 for P-384, 66 for P-521)
///
/// # Returns
/// Raw signature in r || s format, each component zero-padded to `byte_size`
fn ecdsa_der_to_raw(der: &[u8], byte_size: usize) -> Pkcs11Result<Vec<u8>> {
    let pad = i32::try_from(byte_size)?;
    let sig = EcdsaSig::from_der(der).map_err(|e| ecdsa_error(&e))?;
    Ok([
        sig.r().to_vec_padded(pad).map_err(|e| ecdsa_error(&e))?,
        sig.s().to_vec_padded(pad).map_err(|e| ecdsa_error(&e))?,
    ]
    .concat())
}

/// Convert raw PKCS#11 ECDSA signature (r || s) to DER-encoded format.
/// Each component is expected to be exactly `byte_size` bytes, zero-padded.
pub(crate) fn ecdsa_raw_to_der(raw: &[u8], byte_size: usize) -> Pkcs11Result<Vec<u8>> {
    if raw.len() != 2 * byte_size {
        return Err(Pkcs11Error::Default(format!(
            "ECDSA raw: expected {} bytes, got {}",
            2 * byte_size,
            raw.len()
        )));
    }
    let (r, s) = raw.split_at(byte_size);
    EcdsaSig::from_private_components(
        BigNum::from_slice(r).map_err(|e| ecdsa_error(&e))?,
        BigNum::from_slice(s).map_err(|e| ecdsa_error(&e))?,
    )
    .and_then(|sig| sig.to_der())
    .map_err(|e| ecdsa_error(&e))
}

fn ecdsa_error(e: &ErrorStack) -> Pkcs11Error {
    Pkcs11Error::Default(format!("ECDSA DER: {e}"))
}

pub(crate) async fn kms_sign_async(
    kms_rest_client: &KmsClient,
    unique_identifier: &str,
    algorithm: &SignatureAlgorithm,
    data: &[u8],
    key_algorithm: KeyAlgorithm,
) -> Pkcs11Result<Vec<u8>> {
    let request_build = profiling::phase(SignPhase::RequestBuild);
    // Map the PKCS#11 mechanism to KMIP CryptographicParameters.
    // For CKM_ECDSA (SignatureAlgorithm::Ecdsa), the data is a pre-computed hash
    // passed by OpenSSH — send it as `digested_data` to prevent double-hashing on
    // the server side.
    let (cryptographic_parameters, data_bytes, digested_data_bytes) =
        signature_algorithm_to_kmip_params(algorithm, data)?;

    let sign_request = Sign {
        unique_identifier: Some(UniqueIdentifier::TextString(unique_identifier.to_owned())),
        cryptographic_parameters,
        data: data_bytes.map(Into::into),
        digested_data: digested_data_bytes,
        ..Default::default()
    };
    drop(request_build);

    let kms_client_sign = profiling::phase(SignPhase::KmsClientSign);
    let response = kms_rest_client.sign_bytes(sign_request).await;
    drop(kms_client_sign);
    let response = response?;
    let mut signature = response.signature_data.ok_or_else(|| {
        Pkcs11Error::ServerError("Sign response does not contain signature data".to_owned())
    })?;

    // ECDSA signatures from the KMS are DER-encoded, but PKCS#11 expects raw r||s format.
    // Convert DER to raw for EC keys.
    if matches!(
        algorithm,
        SignatureAlgorithm::Ecdsa | SignatureAlgorithm::EcdsaHashed { .. }
    ) {
        let curve_byte_size = match key_algorithm {
            KeyAlgorithm::EccP256 | KeyAlgorithm::Secp256k1 => 32,
            KeyAlgorithm::EccP384 => 48,
            KeyAlgorithm::EccP521 => 66,
            KeyAlgorithm::Secp224k1 => 28,
            _ => {
                // Non-EC key, signature is already in correct format
                return Ok(signature);
            }
        };
        signature = ecdsa_der_to_raw(&signature, curve_byte_size)?;
    }

    Ok(signature)
}
pub(crate) fn kms_verify(
    kms_rest_client: &Arc<KmsClient>,
    unique_identifier: &str,
    algorithm: &SignatureAlgorithm,
    data: &[u8],
    signature: &[u8],
    key_algorithm: KeyAlgorithm,
) -> Pkcs11Result<()> {
    let (client, unique_identifier, algorithm, data, signature) = (
        Arc::clone(kms_rest_client),
        unique_identifier.to_owned(),
        algorithm.clone(),
        data.to_vec(),
        signature.to_vec(),
    );
    block_on(async move {
        kms_verify_async(
            &client,
            &unique_identifier,
            &algorithm,
            &data,
            &signature,
            key_algorithm,
        )
        .await
    })?
}

/// Verifies `signature` over `data` for the public key `unique_identifier`, via a KMIP
/// `SignatureVerify` round trip. Reuses `signature_algorithm_to_kmip_params` — the exact same
/// mapping used by `kms_sign_async` — so a signature produced by `C_Sign` is always verified
/// with the matching raw-message/pre-hashed-digest convention.
pub(crate) async fn kms_verify_async(
    kms_rest_client: &KmsClient,
    unique_identifier: &str,
    algorithm: &SignatureAlgorithm,
    data: &[u8],
    signature: &[u8],
    key_algorithm: KeyAlgorithm,
) -> Pkcs11Result<()> {
    let (cryptographic_parameters, data_bytes, digested_data_bytes) =
        signature_algorithm_to_kmip_params(algorithm, data)?;

    // For ECDSA, convert raw r||s format to DER before sending to KMS
    let signature_data = if matches!(
        algorithm,
        SignatureAlgorithm::Ecdsa | SignatureAlgorithm::EcdsaHashed { .. }
    ) {
        match key_algorithm {
            KeyAlgorithm::EccP256 | KeyAlgorithm::Secp256k1 => ecdsa_raw_to_der(signature, 32)?,
            KeyAlgorithm::EccP384 => ecdsa_raw_to_der(signature, 48)?,
            KeyAlgorithm::EccP521 => ecdsa_raw_to_der(signature, 66)?,
            KeyAlgorithm::Secp224k1 => ecdsa_raw_to_der(signature, 28)?,
            _ => {
                // Non-EC key or unknown curve: pass signature through unchanged
                signature.to_vec()
            }
        }
    } else {
        signature.to_vec()
    };

    let verify_request = SignatureVerify {
        unique_identifier: Some(UniqueIdentifier::TextString(unique_identifier.to_owned())),
        cryptographic_parameters,
        data: data_bytes,
        digested_data: digested_data_bytes,
        signature_data: Some(signature_data),
        ..Default::default()
    };

    let response = kms_rest_client.signature_verify(verify_request).await?;
    match response.validity_indicator {
        Some(ValidityIndicator::Valid) => Ok(()),
        Some(ValidityIndicator::Invalid | ValidityIndicator::Unknown) | None => {
            Err(Pkcs11Error::SignatureInvalid)
        }
    }
}

/// KMIP `CryptographicParameters` selecting AES-CMAC (`block_cipher_mode = CMAC`) or AES-GMAC
/// (`GCM`) on the KMIP `MAC` / `MACVerify` operations.
fn aes_mac_parameters(block_cipher_mode: BlockCipherMode) -> CryptographicParameters {
    CryptographicParameters {
        cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
        block_cipher_mode: Some(block_cipher_mode),
        ..Default::default()
    }
}

/// Computes the AES-CMAC or the AES-GMAC tag (PKCS#11 v3.0 §2.13.4) of `data` with the KMIP
/// `MAC` operation. GMAC passes the caller's IV (the `IVCounterNonce` extension of `MAC`), so
/// it runs as the OpenSSL provider's `GMAC`; the server answers `IV || tag` and the signature
/// is the tag.
pub(crate) fn kms_mac(
    kms_rest_client: &Arc<KmsClient>,
    unique_identifier: &str,
    algorithm: MacAlgorithm,
    data: &[u8],
) -> Pkcs11Result<Vec<u8>> {
    let (mode, iv) = match algorithm {
        MacAlgorithm::AesCmac => (BlockCipherMode::CMAC, None),
        MacAlgorithm::AesGmac { iv } => (BlockCipherMode::GCM, Some(iv.to_vec())),
    };
    let request = MAC {
        unique_identifier: Some(UniqueIdentifier::TextString(unique_identifier.to_owned())),
        cryptographic_parameters: Some(aes_mac_parameters(mode)),
        data: Some(data.to_vec()),
        i_v_counter_nonce: iv.map(Into::into),
        ..Default::default()
    };
    let client = Arc::clone(kms_rest_client);
    let response = block_on(async move { client.mac(request).await })??;
    let mac_data = response.mac_data.ok_or_else(|| {
        Pkcs11Error::ServerError("MAC response does not contain MAC data".to_owned())
    })?;
    match algorithm {
        MacAlgorithm::AesCmac => Ok(mac_data),
        MacAlgorithm::AesGmac { iv } => match mac_data.strip_prefix(iv.as_slice()) {
            Some(tag) if tag.len() == AES_GMAC_TAG_SIZE => Ok(tag.to_vec()),
            _ => Err(Pkcs11Error::ServerError(format!(
                "AES-GMAC: the KMS returned {} bytes, expected the IV and a {AES_GMAC_TAG_SIZE}-byte tag",
                mac_data.len()
            ))),
        },
    }
}

/// Verifies `mac` (the exact output of [`kms_mac`]) over `data` with KMIP `MACVerify`; anything
/// but a valid MAC is [`Pkcs11Error::SignatureInvalid`]. For AES-GMAC the `MACData` is the
/// caller's IV followed by the tag.
pub(crate) fn kms_mac_verify(
    kms_rest_client: &Arc<KmsClient>,
    unique_identifier: &str,
    algorithm: MacAlgorithm,
    data: &[u8],
    mac: &[u8],
) -> Pkcs11Result<()> {
    let (mode, mac_data) = match algorithm {
        MacAlgorithm::AesCmac => (BlockCipherMode::CMAC, mac.to_vec()),
        MacAlgorithm::AesGmac { iv } => (BlockCipherMode::GCM, [iv.as_slice(), mac].concat()),
    };
    let request = MACVerify {
        unique_identifier: UniqueIdentifier::TextString(unique_identifier.to_owned()),
        cryptographic_parameters: Some(aes_mac_parameters(mode)),
        data: data.to_vec(),
        mac_data,
        correlation_value: None,
        init_indicator: None,
        final_indicator: None,
    };
    let client = Arc::clone(kms_rest_client);
    let response = block_on(async move { client.mac_verify(request).await })??;
    match response.validity_indicator {
        Some(ValidityIndicator::Valid) => Ok(()),
        Some(ValidityIndicator::Invalid | ValidityIndicator::Unknown) | None => {
            Err(Pkcs11Error::SignatureInvalid)
        }
    }
}

pub(crate) fn get_kms_object_attributes(
    kms_client: &Arc<KmsClient>,
    object_id: &str,
) -> Pkcs11Result<Attributes> {
    let (client, object_id) = (Arc::clone(kms_client), object_id.to_owned());
    block_on(async move { get_kms_object_attributes_async(&client, &object_id).await })?
}

pub(crate) async fn get_kms_object_attributes_async(
    kms_client: &KmsClient,
    object_id: &str,
) -> Pkcs11Result<Attributes> {
    let response = kms_client
        .get_attributes(GetAttributes {
            unique_identifier: Some(UniqueIdentifier::TextString(object_id.to_owned())),
            attribute_reference: Some(vec![
                AttributeReference::Standard(Tag::CryptographicAlgorithm),
                AttributeReference::Standard(Tag::CryptographicLength),
                AttributeReference::Standard(Tag::ObjectType),
                AttributeReference::Standard(Tag::CryptographicDomainParameters),
                AttributeReference::Standard(Tag::CryptographicUsageMask),
                // `PublicKeyLink` of a private key: the source of its `CKA_EC_POINT`.
                AttributeReference::Standard(Tag::Link),
            ]),
        })
        .await?;
    Ok(response.attributes)
}

/// Sensitive/extractable attributes the KMS reported for a key.
pub(crate) const fn key_protection_from_attributes(attributes: &Attributes) -> KeyProtection {
    KeyProtection {
        sensitive: attributes.sensitive,
        extractable: attributes.extractable,
        never_extractable: attributes.never_extractable,
        always_sensitive: attributes.always_sensitive,
    }
}

pub(crate) fn key_algorithm_from_attributes(attributes: &Attributes) -> Pkcs11Result<KeyAlgorithm> {
    let algorithm = match attributes.cryptographic_algorithm.ok_or_else(|| {
        Pkcs11Error::Default("missing cryptographic algorithm in attributes".to_owned())
    })? {
        CryptographicAlgorithm::AES => KeyAlgorithm::Aes256,
        CryptographicAlgorithm::RSA => KeyAlgorithm::Rsa,
        // KMIP 2.1 assigns Ed25519/Ed448 their own dedicated CryptographicAlgorithm
        // values (distinct from the generic EC/ECDSA/ECDH used for NIST/SECG curves) — see
        // crate/kmip/src/kmip_2_1/requests/create_key_pair.rs::build_algorithm.
        // The curve itself is unambiguous from the algorithm alone, so no domain
        // parameters lookup is needed here (unlike the EC/ECDSA/ECDH branch below).
        CryptographicAlgorithm::Ed25519 => KeyAlgorithm::Ed25519,
        CryptographicAlgorithm::Ed448 => KeyAlgorithm::Ed448,
        CryptographicAlgorithm::ECDH
        | CryptographicAlgorithm::EC
        | CryptographicAlgorithm::ECDSA => {
            let curve = attributes
                .cryptographic_domain_parameters
                .ok_or_else(|| {
                    Pkcs11Error::Default(
                        "missing cryptographic domain parameters in attributes".to_owned(),
                    )
                })?
                .recommended_curve
                .ok_or_else(|| {
                    Pkcs11Error::Default("missing recommended curve in attributes".to_owned())
                })?;
            match curve {
                RecommendedCurve::P256 => KeyAlgorithm::EccP256,
                RecommendedCurve::P384 => KeyAlgorithm::EccP384,
                RecommendedCurve::P521 => KeyAlgorithm::EccP521,
                RecommendedCurve::CURVE448 => KeyAlgorithm::X448,
                RecommendedCurve::CURVEED448 => KeyAlgorithm::Ed448,
                RecommendedCurve::CURVE25519 => KeyAlgorithm::X25519,
                RecommendedCurve::CURVEED25519 => KeyAlgorithm::Ed25519,
                RecommendedCurve::SECP224K1 => KeyAlgorithm::Secp224k1,
                RecommendedCurve::SECP256K1 => KeyAlgorithm::Secp256k1,
                _ => {
                    return Err(Pkcs11Error::Default(format!(
                        "unsupported curve for EC key: {curve}"
                    )));
                }
            }
        }
        x => {
            error!("Unsupported cryptographic algorithm: {:?}", x);
            return Err(Pkcs11Error::Default(format!(
                "unsupported cryptographic algorithm: {x:?}"
            )));
        }
    };
    Ok(algorithm)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Hash-and-sign ECDSA sends the message as `data` with the mechanism's hash; bare ECDSA
    /// keeps sending a digest.
    #[test]
    fn ecdsa_hashed_sends_the_message_and_bare_ecdsa_the_digest() {
        let input = b"message or digest";
        for (digest, expected) in [
            (
                DigestType::Sha256,
                DigitalSignatureAlgorithm::ECDSAWithSHA256,
            ),
            (
                DigestType::Sha384,
                DigitalSignatureAlgorithm::ECDSAWithSHA384,
            ),
            (
                DigestType::Sha512,
                DigitalSignatureAlgorithm::ECDSAWithSHA512,
            ),
        ] {
            let (cp, data, digested_data) = signature_algorithm_to_kmip_params(
                &SignatureAlgorithm::EcdsaHashed { digest },
                input,
            )
            .unwrap();
            assert_eq!(data.as_deref(), Some(&input[..]));
            assert_eq!(digested_data, None);
            assert_eq!(cp.unwrap().digital_signature_algorithm, Some(expected));
        }
        let (_, data, digested_data) =
            signature_algorithm_to_kmip_params(&SignatureAlgorithm::Ecdsa, input).unwrap();
        assert_eq!(data, None);
        assert_eq!(digested_data.as_deref(), Some(&input[..]));
    }

    /// Hash-and-sign PSS sends the message as `data`; bare PSS keeps sending a digest.
    #[test]
    fn rsa_pss_hashed_sends_the_message_and_bare_pss_the_digest() {
        let input = b"message or digest";
        let hashed = SignatureAlgorithm::RsaPssHashed {
            digest: DigestType::Sha256,
            mask_generation_function: DigestType::Sha512,
            salt_length: 32,
        };
        let (cp, data, digested_data) = signature_algorithm_to_kmip_params(&hashed, input).unwrap();
        assert_eq!(data.as_deref(), Some(&input[..]));
        assert_eq!(digested_data, None);
        let cp = cp.unwrap();
        assert_eq!(
            cp.digital_signature_algorithm,
            Some(DigitalSignatureAlgorithm::RSASSAPSS)
        );
        assert_eq!(cp.hashing_algorithm, Some(HashingAlgorithm::SHA256));
        assert_eq!(cp.mask_generator, Some(MaskGenerator::MFG1));
        assert_eq!(
            cp.mask_generator_hashing_algorithm,
            Some(HashingAlgorithm::SHA512)
        );
        assert_eq!(cp.salt_length, Some(32));

        let bare = SignatureAlgorithm::RsaPss {
            digest: DigestType::Sha256,
            mask_generation_function: DigestType::Sha256,
            salt_length: 32,
        };
        let (_, data, digested_data) = signature_algorithm_to_kmip_params(&bare, input).unwrap();
        assert_eq!(data, None);
        assert_eq!(digested_data.as_deref(), Some(&input[..]));
    }

    #[test]
    fn only_server_denials_are_skippable_export_errors() {
        for reason in [
            "Sensitive DENIED",
            "Not_Extractable x",
            "Permission_Denied x",
        ] {
            assert!(is_export_denial(&KmsClientError::Default(format!(
                "Error: {reason}"
            ))));
        }
        for error in [
            KmsClientError::Default("Error: Item_Not_Found nope".to_owned()),
            KmsClientError::Default("Error: General_Failure boom".to_owned()),
            KmsClientError::RequestFailed("connection refused".to_owned()),
            KmsClientError::Unauthorized("token expired".to_owned()),
        ] {
            assert!(!is_export_denial(&error), "{error} must surface");
        }
    }

    /// Hosts call PKCS#11 from threads whose stack they size (stunnel's default: 64 KiB). A KMS
    /// request that has to open a connection, here to a closed port, must fail with an error on
    /// such a thread instead of overflowing its stack (`SIGSEGV` in the host): the calling
    /// thread only waits for the task that runs the request. Unix only: a 64 KiB Rust thread
    /// overflows on Windows in debug builds before the request starts (CI run 51405003174).
    #[cfg(unix)]
    #[test]
    fn kms_request_on_a_small_host_stack_fails_cleanly() {
        let mut config = KmsClientConfig::default();
        config.http_config.server_url = "http://127.0.0.1:1".to_owned();
        let client = {
            let _runtime = runtime().unwrap().enter();
            Arc::new(KmsClient::new_with_config(config).unwrap())
        };
        let outcome = std::thread::Builder::new()
            .stack_size(64 * 1024)
            .spawn(move || kms_generate_random(&client, &mut [0_u8; 16]))
            .unwrap()
            .join()
            .unwrap();
        assert!(
            matches!(&outcome, Err(Pkcs11Error::KmsClientError(e)) if e.contains("127.0.0.1:1")),
            "{outcome:?}"
        );
    }

    #[test]
    fn test_setup_runtime_failure_is_cached() {
        let creations = std::sync::atomic::AtomicUsize::new(0);
        let cache = std::sync::LazyLock::new(|| {
            creations.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Err(std::io::Error::other("runtime unavailable"))
        });
        for _ in 0..2 {
            assert!(matches!(
                runtime_result(&cache),
                Err(Pkcs11Error::ServerError(_))
            ));
        }
        assert_eq!(creations.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn test_setup_key_length_checked_before_allocation() -> Pkcs11Result<()> {
        let client = KmsClient::new_with_config(KmsClientConfig::default())?;
        for length in [usize::MAX, usize::try_from(i32::MAX)?] {
            if !matches!(
                kms_import_symmetric_key_async(
                    &client,
                    VENDOR_ID_COSMIAN,
                    KeyAlgorithm::Aes256,
                    length,
                    true,
                    None,
                    MacUsage {
                        generate: false,
                        verify: false,
                    },
                )
                .await,
                Err(Pkcs11Error::Conversion(_) | Pkcs11Error::TryFromInt(_))
            ) {
                return Err(Pkcs11Error::Default(
                    "oversized key length was not rejected before allocation".to_owned(),
                ));
            }
        }
        Ok(())
    }

    #[test]
    fn test_ecdsa_der_to_raw_p256() -> Result<(), Box<dyn std::error::Error>> {
        let der_sig = vec![
            0x30, 0x45, // SEQUENCE, length 69 bytes
            0x02, 0x20, // INTEGER, length 32 bytes
            0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
            0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x01, 0x02, 0x03, 0x04,
            0x05, 0x06, 0x07, 0x08, 0x02, 0x21, // INTEGER, length 33 bytes (sign byte)
            0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
            0x77, 0x88, 0x99, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0, 0xaa, 0xbb, 0xcc,
            0xdd, 0xee, 0xff, 0x00, 0x11,
        ];
        let raw = ecdsa_der_to_raw(&der_sig, 32)?;
        if raw.len() != 64 {
            return Err(format!(
                "raw signature should be 64 bytes for P-256, got {}",
                raw.len()
            )
            .into());
        }
        let r_expected = vec![
            0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
            0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x01, 0x02, 0x03, 0x04,
            0x05, 0x06, 0x07, 0x08,
        ];
        if raw.get(0..32) != Some(r_expected.as_slice()) {
            return Err("r component mismatch".into());
        }
        let s_expected = vec![
            0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
            0x88, 0x99, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff, 0x00, 0x11,
        ];
        if raw.get(32..64) != Some(s_expected.as_slice()) {
            return Err("s component mismatch".into());
        }
        Ok(())
    }

    #[test]
    fn test_ecdsa_der_to_raw_with_padding() -> Result<(), Box<dyn std::error::Error>> {
        let der_sig = vec![
            0x30, 0x46, // SEQUENCE, length 70 bytes
            0x02, 0x21, // INTEGER r, length 33 bytes
            0x00, // padding byte
            0x99, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0x00, 0xff, 0xee, 0xdd, 0xcc,
            0xbb, 0xaa, 0x99, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0x00, 0xff, 0xee,
            0xdd, 0xcc, 0xbb, 0xaa, 0x02, 0x21, // INTEGER s, length 33 bytes
            0x00, // padding byte
            0x92, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
            0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x01, 0x02, 0x03, 0x04,
            0x05, 0x06, 0x07, 0x08,
        ];
        let raw = ecdsa_der_to_raw(&der_sig, 32)?;
        if raw.len() != 64 {
            return Err(format!("Expected raw signature of 64 bytes, got {}", raw.len()).into());
        }
        let r_expected = vec![
            0x99, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0x00, 0xff, 0xee, 0xdd, 0xcc,
            0xbb, 0xaa, 0x99, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0x00, 0xff, 0xee,
            0xdd, 0xcc, 0xbb, 0xaa,
        ];
        if raw.get(0..32) != Some(r_expected.as_slice()) {
            return Err("r component (padded) mismatch".into());
        }
        let s_expected = vec![
            0x92, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
            0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x01, 0x02, 0x03, 0x04,
            0x05, 0x06, 0x07, 0x08,
        ];
        if raw.get(32..64) != Some(s_expected.as_slice()) {
            return Err("s component (padded) mismatch".into());
        }
        Ok(())
    }

    fn tags(values: &[&str]) -> Vec<String> {
        values.iter().map(|t| (*t).to_owned()).collect()
    }

    #[test]
    fn disk_encryption_label_is_first_sorted_user_tag() {
        let label = disk_encryption_label(
            tags(&["vol2", "disk-encryption", "_sk", "vol1", ""]),
            "disk-encryption",
            "uid-1",
        );
        assert_eq!(label, "vol1");
    }

    #[test]
    fn disk_encryption_label_falls_back_to_the_object_id() {
        let label = disk_encryption_label(
            tags(&["disk-encryption", "_sk", ""]),
            "disk-encryption",
            "uid-1",
        );
        assert_eq!(label, "uid-1");
        assert_eq!(
            disk_encryption_label(Vec::new(), "disk-encryption", "uid-2"),
            "uid-2"
        );
    }

    #[test]
    fn disk_encryption_label_honours_a_custom_disk_tag() {
        let label = disk_encryption_label(tags(&["custom", "a-user-label"]), "custom", "uid");
        assert_eq!(label, "a-user-label");
    }
}

#[cfg(test)]
mod characterization_tests {
    use super::{ecdsa_der_to_raw, ecdsa_raw_to_der};

    /// `(coordinate size, raw r || s, DER ECDSA-Sig-Value)` for P-256, P-384 and P-521. Each case
    /// has a first half with the high bit set (needs a DER sign byte) and a second half with
    /// leading zero bytes (stripped by DER).
    fn vectors() -> [(usize, Vec<u8>, Vec<u8>); 3] {
        [
            (
                32,
                [&[0x80][..], &[0x11; 31], &[0x00, 0x00, 0x7f], &[0x22; 29]].concat(),
                [
                    &[0x30, 0x43, 0x02, 0x21, 0x00, 0x80][..],
                    &[0x11; 31],
                    &[0x02, 0x1e, 0x7f],
                    &[0x22; 29],
                ]
                .concat(),
            ),
            (
                48,
                [&[0xff][..], &[0x55; 47], &[0x00, 0x01], &[0x66; 46]].concat(),
                [
                    &[0x30, 0x64, 0x02, 0x31, 0x00, 0xff][..],
                    &[0x55; 47],
                    &[0x02, 0x2f, 0x01],
                    &[0x66; 46],
                ]
                .concat(),
            ),
            (
                66,
                [&[0x01][..], &[0x33; 65], &[0x00, 0x80], &[0x44; 64]].concat(),
                [
                    &[0x30, 0x81, 0x88, 0x02, 0x42, 0x01][..],
                    &[0x33; 65],
                    &[0x02, 0x42, 0x00, 0x80],
                    &[0x44; 64],
                ]
                .concat(),
            ),
        ]
    }

    #[test]
    fn valid_vectors_are_byte_exact_in_both_directions() {
        for (n, raw, der) in vectors() {
            assert_eq!(ecdsa_raw_to_der(&raw, n).unwrap(), der, "n={n}");
            assert_eq!(ecdsa_der_to_raw(&der, n).unwrap(), raw, "n={n}");
        }
    }

    #[test]
    fn raw_to_der_rejects_a_wrong_length() {
        assert_eq!(
            ecdsa_raw_to_der(&[1; 63], 32).unwrap_err().to_string(),
            "ECDSA raw: expected 64 bytes, got 63"
        );
    }

    #[test]
    fn der_to_raw_malformed_inputs() {
        let (n, raw, der) = vectors().into_iter().next().unwrap();

        // OpenSSL reports malformed DER without naming the cause.
        let truncated = &der[..der.len() - 1];
        ecdsa_der_to_raw(truncated, n).unwrap_err();

        let mut wrong_tag = der.clone();
        wrong_tag[0] = 0x31;
        ecdsa_der_to_raw(&wrong_tag, n).unwrap_err();

        // Bytes after the SEQUENCE are ignored.
        let mut trailing = der;
        trailing.push(0x00);
        assert_eq!(ecdsa_der_to_raw(&trailing, n).unwrap(), raw);

        // `r` with a redundant leading zero is not minimal DER.
        let non_minimal = [
            &[0x30, 0x44, 0x02, 0x22, 0x00, 0x00, 0x80][..],
            &[0x11; 31],
            &[0x02, 0x1e, 0x7f],
            &[0x22; 29],
        ]
        .concat();
        ecdsa_der_to_raw(&non_minimal, n).unwrap_err();
    }
}
