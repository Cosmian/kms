use std::{sync::Arc, time::Duration};

use cosmian_kms_server_database::reexport::{
    cosmian_kmip::{
        kmip_0::kmip_types::{
            BlockCipherMode, CryptographicUsageMask, ErrorReason, HashingAlgorithm, PaddingMethod,
            State,
        },
        kmip_2_1::{
            KmipOperation,
            extra::tagging::SYSTEM_TAG_PUBLIC_KEY,
            kmip_attributes::Attributes,
            kmip_data_structures::{KeyBlock, KeyValue, KeyWrappingSpecification},
            kmip_objects::{Object, ObjectType, SymmetricKey},
            kmip_types::{
                CryptographicAlgorithm, CryptographicParameters, EncodingOption,
                EncryptionKeyInformation, KeyFormatType, LinkType, UniqueIdentifier,
                WrappingMethod,
            },
        },
    },
    cosmian_kms_crypto::crypto::{
        rsa::ckm_rsa_aes_key_wrap::AES_KWP_KEY_LENGTH,
        symmetric::rfc5649::rfc5649_wrap,
        wrap::{key_data_to_wrap, wrap_object_with_key},
    },
    cosmian_kms_interfaces::{
        AtomicOperation, CryptoAlgorithm, EncryptedContent, InterfaceError, KeyType,
        KeyWrapAlgorithm, ObjectWithMetadata,
    },
};
use cosmian_logger::{debug, error, info, trace, warn};
use zeroize::Zeroizing;

use crate::{
    core::{
        KMS,
        operations::disable_key::ensure_enabled,
        otel_metrics::outcome_label,
        uid_utils::ObjectHandle,
        wrapping::{
            authorize_unwrap_with, bind_to_row,
            ecdh_kek::{ecdh_kek_wrap, is_ecdh_kek, probe_ecdh_kek},
            is_wrapped_by_server_kek, refuse_distribution_kek, take_row_binding,
            unwrap::unwrap,
            unwrap_stored_object,
        },
    },
    error::KmsError,
    kms_bail,
    middlewares::UserId,
    result::{KResult, KResultHelper},
};

/// Wrap the object using a wrapping key from the database or HSM, then cache the unwrapped copy.
///
/// An object that is already wrapped is stored as-is. If its wrapping key is the server
/// `key_encryption_key`, storing it amounts to asking the server to decrypt it with the KEK
/// (stored objects are unwrapped with the KEK on behalf of any user, see
/// `unwrap_stored_object`): it is only accepted from a user allowed to decrypt with the KEK.
pub(crate) async fn wrap_and_cache(
    kms: &KMS,
    owner: &UserId,
    unique_identifier: &UniqueIdentifier,
    object: &mut Object,
) -> Result<(), KmsError> {
    let uid_str = unique_identifier.to_string();
    let rebind = object.is_wrapped();
    if rebind {
        reject_server_kek_wrapped(kms, owner, object).await?;
        if !is_wrapped_by_server_kek(kms, object) {
            return Ok(());
        }
        // Wrapped by the server KEK, but not bound to this row: unwrap (the user may decrypt
        // with the KEK, see above) and wrap again below.
        unwrap(object, kms, owner, true).await?;
        take_row_binding(object);
    }

    // This is a Cosmian-specific extension
    // to wrap the key with a wrapping key stored in the database
    // or in the HSM.
    // Either the user has provided a wrapping key ID or a key wrapping key is
    // provided in the parameters.
    let explicit_wrapping_key_id = if rebind {
        None
    } else {
        object
            .attributes_mut()
            .ok()
            .and_then(|attrs| attrs.remove_wrapping_key_id(kms.vendor_id()))
    };
    let wrapping_key_id = if let Some(id) = explicit_wrapping_key_id {
        id
    } else {
        let Some(kek) = kms.params.key_wrapping_key.clone() else {
            // no wrapping key provided
            return Ok(());
        };
        // HSM-resident keys are hardware-protected: skip the server-wide KEK wrapping
        // to avoid creating a circular dependency where the KEK would wrap itself.
        if ObjectHandle::from(&uid_str).is_hsm() {
            return Ok(());
        }
        kek
    };

    // A key cannot be its own wrapping key.
    if wrapping_key_id == uid_str {
        return Err(KmsError::InvalidRequest(format!(
            "Key '{wrapping_key_id}' cannot be used as its own wrapping key: \
             the wrapping key ID must differ from the key ID being created"
        )));
    }

    // This is useful to store a key on the default data store but wrapped by a key stored in an HSM
    // extract the wrapping key id
    // make a copy of the unwrapped key
    let unwrapped_object = object.clone();

    // The KMIP specification defaults to TTLV encoding,
    // but most HSMs will not be able
    // to handle the larger number of bytes
    // this entails.
    // So If we can recover bytes from a symmetric key, we
    // use the more compact No Encoding, otherwise we use the default TTLV Encoding.
    // Wrapping with the server KEK always uses TTLV encoding: the wrapped plaintext then
    // carries the row binding (see `bind_to_row`).
    let key_has_bytes = object
        .key_block()
        .map_err(|e| {
            KmsError::InvalidRequest(format!("wrap_object: no key block to wrap in object: {e}"))
        })?
        .key_bytes()
        .is_ok();
    let by_server_kek = kms.params.key_wrapping_key.as_deref() == Some(wrapping_key_id.as_str());
    if by_server_kek && ObjectHandle::from(wrapping_key_id.as_str()).is_hsm() {
        ensure_kek_provenance(kms).await?;
    }
    let encoding = if key_has_bytes && !by_server_kek {
        EncodingOption::NoEncoding
    } else {
        EncodingOption::TTLVEncoding
    };
    if by_server_kek {
        if key_has_bytes {
            // as with the former compact encoding, the stored plaintext holds the key material
            // only: the attributes live in the row, not in the wrapped key value
            if let Some(KeyValue::Structure { attributes, .. }) =
                &mut object.key_block_mut()?.key_value
            {
                *attributes = None;
            }
        }
        bind_to_row(object, &uid_str)?;
    }

    trace!("Wrapping key with id: {wrapping_key_id}");
    // An operator-selected algorithm applies to the server KEK. Otherwise, HSM wrapping
    // keys default to the HSM's own mode (AES-GCM / RSA-OAEP), and software keys use
    // AESKeyWrapPadding (RFC 5649) at rest: it handles arbitrary key lengths (including
    // < 16 bytes), unlike the Get-with-wrapping default NISTKeyWrap (RFC 3394) which
    // requires input >= 16 bytes.
    let configured = kms
        .params
        .key_wrapping_algorithm
        .as_ref()
        .filter(|_| kms.params.key_wrapping_key.as_deref() == Some(wrapping_key_id.as_str()));
    let cryptographic_parameters = match configured {
        // One RSA-OAEP block cannot hold every object bound to its row: a software RSA KEK
        // wraps with CKM_RSA_AES_KEY_WRAP (padding None, same hash). HSM KEKs do it by size,
        // see `wrap_using_crypto_oracle`.
        Some(params)
            if params.cryptographic_algorithm == Some(CryptographicAlgorithm::RSA)
                && !ObjectHandle::from(wrapping_key_id.as_str()).is_hsm() =>
        {
            Some(CryptographicParameters {
                padding_method: Some(PaddingMethod::None),
                ..params.clone()
            })
        }
        Some(params) => Some(params.clone()),
        None if ObjectHandle::from(wrapping_key_id.as_str()).is_hsm() => None,
        None => Some(CryptographicParameters {
            block_cipher_mode: Some(BlockCipherMode::AESKeyWrapPadding),
            ..CryptographicParameters::default()
        }),
    };
    // wrap the current object
    Box::pin(wrap_object(
        object,
        &KeyWrappingSpecification {
            encryption_key_information: Some(EncryptionKeyInformation {
                unique_identifier: UniqueIdentifier::TextString(wrapping_key_id),
                cryptographic_parameters,
            }),
            encoding_option: Some(encoding),
            ..Default::default()
        },
        kms,
        owner,
    ))
    .await?;

    // store the unwrapped object in the unwrapped cache
    kms.database
        .unwrapped_cache()
        .insert(unique_identifier.to_string(), object, unwrapped_object)
        .await?;

    Ok(())
}

/// `parameters` marker holding the UID of the key encryption key under which every stored object
/// is bound to its row. Written only after a pass that bound or confirmed every row.
pub(crate) const KEK_ROW_BOUND_PARAM: &str = "kek_row_bound";

/// Cluster lock serializing the binding pass across server replicas.
const BIND_STORED_OBJECTS_LOCK: &str = "bind-stored-objects";

/// UID of the HSM RSA KEK whose plain RSA-OAEP rows were all re-wrapped with `rsa-aes-key-wrap`;
/// cleared (empty) when the KEK no longer uses `rsa-aes-key-wrap`, so a later switch reruns the pass.
pub(crate) const KEK_RSA_AES_REWRAPPED_PARAM: &str = "kek_rsa_aes_rewrapped";
const RSA_AES_REWRAP_LOCK: &str = "rewrap-rsa-aes-key-wrap";

/// UID of the previous key encryption key whose stored objects were all re-wrapped under the
/// server KEK; the scan is skipped while `previous_key_encryption_key` names it.
pub(crate) const KEK_MIGRATED_FROM_PARAM: &str = "kek_migrated_from";
const KEK_MIGRATION_LOCK: &str = "migrate-key-encryption-key";

/// A startup pass over the objects wrapped by the server KEK, recorded by its own marker.
#[derive(Clone, Copy)]
enum StoredPass {
    /// Bind legacy rows to their row (`kek_row_bound`).
    Bind,
    /// Re-wrap plain RSA-OAEP rows of an HSM RSA KEK with `rsa-aes-key-wrap`.
    RsaAesRewrap,
    /// Re-wrap the rows of the previous KEK under the server KEK.
    KekMigration { rebind_unbound: bool },
}

impl StoredPass {
    const fn marker(self) -> &'static str {
        match self {
            Self::Bind => KEK_ROW_BOUND_PARAM,
            Self::RsaAesRewrap => KEK_RSA_AES_REWRAPPED_PARAM,
            Self::KekMigration { .. } => KEK_MIGRATED_FROM_PARAM,
        }
    }

    const fn lock(self) -> &'static str {
        match self {
            Self::Bind => BIND_STORED_OBJECTS_LOCK,
            Self::RsaAesRewrap => RSA_AES_REWRAP_LOCK,
            Self::KekMigration { .. } => KEK_MIGRATION_LOCK,
        }
    }
}

/// Maximum time a starting replica waits for another replica's row-binding pass.
const BIND_LOCK_TIMEOUT: Duration = Duration::from_mins(31);
const BIND_LOCK_POLL_INTERVAL: Duration = Duration::from_millis(500);

/// Startup backfill of the row binding (see [`bind_to_row`]): wrap again, bound to their row,
/// the objects wrapped by the server `key_encryption_key` before binding existed, so that unbound
/// rows can then be refused on read.
///
/// The scan is skipped once the [`KEK_ROW_BOUND_PARAM`] marker equals the current KEK UID: it is
/// written only when no row hit an error, so a failed row is retried at the next start, and a new KEK
/// UID reruns the pass once. Rows bound to another row are logged, not counted as failures: they
/// never change, so they would otherwise force a full scan at every start. A cluster lock lets one
/// replica run the scan while concurrent replicas wait for [`KEK_ROW_BOUND_PARAM`] (or take over
/// the lock if the holder failed) before opening traffic.
///
/// An object whose binding names another row was moved: it is left untouched and fails on read.
/// A row that cannot be bound is logged and the scan goes on, then startup fails (the marker stays
/// unset, so the next start retries). Legacy rows are trusted as found: this cannot tell a
/// row moved before the first start of this version from a genuine one. After any run of a
/// <= 5.29.x binary on the database, delete the marker to force a new scan.
pub(crate) async fn bind_stored_objects(kms: &KMS) -> KResult<()> {
    let Some(kek) = kms.params.key_wrapping_key.as_deref() else {
        return Ok(());
    };
    if marker_matches(kms, StoredPass::Bind, kek).await? {
        info!("stored objects already bound for KEK {kek}: skipping the scan");
        return Ok(());
    }
    wait_and_bind(
        BIND_STORED_OBJECTS_LOCK,
        BIND_LOCK_TIMEOUT,
        BIND_LOCK_POLL_INTERVAL,
        async || marker_matches(kms, StoredPass::Bind, kek).await,
        async || {
            let mut outcome = None;
            let slot = &mut outcome;
            let ran = kms
                .database
                .with_cron_lock(BIND_STORED_OBJECTS_LOCK, move || async move {
                    *slot = Some(process_all_wrapped_by(kms, kek, StoredPass::Bind).await);
                })
                .await?;
            if !ran {
                return Ok(None);
            }
            Ok(outcome)
        },
    )
    .await
}

/// Startup migration to `rsa-aes-key-wrap`: when the server KEK is an HSM key configured with
/// `rsa-aes-key-wrap`, re-wrap once every row it still protects with plain RSA-OAEP, under the
/// `rewrap-rsa-aes-key-wrap` cluster lock; the marker skips the scan at later starts. Any failed
/// row fails startup (it stays readable with its old wrapping) and is retried at the next start.
pub(crate) async fn rewrap_with_rsa_aes_key_wrap(kms: &KMS) -> KResult<()> {
    let Some(kek) = kms.params.key_wrapping_key.as_deref() else {
        return Ok(());
    };
    let pass = StoredPass::RsaAesRewrap;
    let enabled = ObjectHandle::from(kek).is_hsm()
        && kms.params.key_wrapping_algorithm.as_ref().is_some_and(|p| {
            p.cryptographic_algorithm == Some(CryptographicAlgorithm::RSA)
                && p.padding_method == Some(PaddingMethod::None)
        });
    if !enabled {
        // Rows written while the KEK is back on plain OAEP need a new pass at the next switch.
        // The database API has no `delete_parameter`: an empty value never equals a KEK UID.
        if marker_matches(kms, pass, kek).await? {
            kms.database.set_parameter(pass.marker(), "").await?;
            info!(
                "key_encryption_key {kek} no longer uses rsa-aes-key-wrap: the re-wrap marker is cleared"
            );
        }
        return Ok(());
    }
    if marker_matches(kms, pass, kek).await? {
        info!(
            "stored objects already re-wrapped with rsa-aes-key-wrap for KEK {kek}: skipping the scan"
        );
        return Ok(());
    }
    wait_and_bind(
        pass.lock(),
        BIND_LOCK_TIMEOUT,
        BIND_LOCK_POLL_INTERVAL,
        async || marker_matches(kms, pass, kek).await,
        async || {
            let mut outcome = None;
            let slot = &mut outcome;
            let ran = kms
                .database
                .with_cron_lock(pass.lock(), move || async move {
                    *slot = Some(process_all_wrapped_by(kms, kek, pass).await);
                })
                .await?;
            if !ran {
                return Ok(None);
            }
            Ok(outcome)
        },
    )
    .await
}

/// Startup migration to a new `key_encryption_key`: re-wrap once, under the server KEK and
/// bound to their row, the objects still wrapped by the previous key encryption key, under the
/// `migrate-key-encryption-key` cluster lock; the `kek_migrated_from` marker skips the scan at
/// later starts. The previous KEK is `previous_key_encryption_key`, else the KEK named by the
/// `kek_row_bound` marker when it differs from the server KEK. Must run before
/// `bind_stored_objects`, which overwrites that marker. Any failed row fails startup (it stays
/// wrapped by the previous KEK) and is retried at the next start.
pub(crate) async fn migrate_from_previous_kek(kms: &KMS) -> KResult<()> {
    let Some(kek) = kms.params.key_wrapping_key.as_deref() else {
        return Ok(());
    };
    let bound_under = kms
        .database
        .get_parameter(KEK_ROW_BOUND_PARAM)
        .await?
        .filter(|v| !v.is_empty());
    let (previous, detected) = match kms.params.previous_key_wrapping_key.as_deref() {
        Some(p) => (p.to_owned(), false),
        None => match bound_under.as_deref() {
            Some(b) if b != kek => (b.to_owned(), true),
            _ => return Ok(()),
        },
    };
    // Rows of a KEK whose binding pass completed are all bound: an unbound one was refused
    // on read and stays so. Rows never bound (<= 5.29.x) are trusted as found.
    let pass = StoredPass::KekMigration {
        rebind_unbound: bound_under.as_deref() != Some(previous.as_str()),
    };
    if marker_matches(kms, pass, &previous).await? {
        info!(
            "stored objects already migrated from the previous key encryption key {previous}: \
             skipping the scan"
        );
        return Ok(());
    }
    info!(
        "migrating stored objects from the previous key encryption key {previous}{} to {kek}",
        if detected {
            " (read from kek_row_bound)"
        } else {
            ""
        }
    );
    kms.previous_kek.get_or_init(|| previous.clone());
    let previous = previous.as_str();
    wait_and_bind(
        pass.lock(),
        BIND_LOCK_TIMEOUT,
        BIND_LOCK_POLL_INTERVAL,
        async || marker_matches(kms, pass, previous).await,
        async || {
            let mut outcome = None;
            let slot = &mut outcome;
            let ran = kms
                .database
                .with_cron_lock(pass.lock(), move || async move {
                    *slot = Some(process_all_wrapped_by(kms, previous, pass).await);
                })
                .await?;
            if !ran {
                return Ok(None);
            }
            Ok(outcome)
        },
    )
    .await
}

pub(crate) async fn wait_and_bind(
    lock_name: &str,
    max_wait: Duration,
    poll_interval: Duration,
    mut is_bound: impl AsyncFnMut() -> KResult<bool>,
    mut try_bind_under_lock: impl AsyncFnMut() -> KResult<Option<KResult<()>>>,
) -> KResult<()> {
    let start = tokio::time::Instant::now();
    let mut logged_wait = false;
    loop {
        if is_bound().await? {
            return Ok(());
        }
        if let Some(outcome) = try_bind_under_lock().await? {
            return outcome;
        }
        if start.elapsed() >= max_wait {
            return Err(KmsError::ServerError(format!(
                "timed out after {max_wait:?} waiting for lock '{lock_name}' while another KMS \
                 instance processes stored objects"
            )));
        }
        if !logged_wait {
            info!("waiting for another server instance holding '{lock_name}'");
            logged_wait = true;
        }
        // Poll interval while another KMS replica holds the row-binding cluster lock.
        tokio::time::sleep(poll_interval).await;
    }
}

async fn marker_matches(kms: &KMS, pass: StoredPass, kek: &str) -> KResult<bool> {
    Ok(kms.database.get_parameter(pass.marker()).await?.as_deref() == Some(kek))
}

/// Run `pass` on every object wrapped by `kek`; set the marker only if no row failed.
async fn process_all_wrapped_by(kms: &KMS, kek: &str, pass: StoredPass) -> KResult<()> {
    // A replica that held the lock may have just finished.
    if marker_matches(kms, pass, kek).await? {
        return Ok(());
    }
    let mut bound = 0_usize;
    let mut failed = 0_usize;
    let mut first_failed: Option<String> = None;
    for uid in kms.database.find_all_wrapped_by(kek).await? {
        let outcome = match pass {
            StoredPass::Bind => bind_stored_object(kms, &uid).await,
            StoredPass::KekMigration { rebind_unbound } => {
                migrate_stored_object(kms, &uid, kek, rebind_unbound).await
            }
            StoredPass::RsaAesRewrap => rewrap_stored_object(kms, &uid).await,
        };
        match outcome {
            Ok(BindOutcome::Bound) => bound += 1,
            Ok(BindOutcome::Unchanged) => {}
            Ok(BindOutcome::Moved(bound_uid)) => {
                warn!("stored object {uid} is bound to row {bound_uid}: left untouched");
            }
            Err(e) => {
                failed += 1;
                first_failed.get_or_insert_with(|| uid.clone());
                match pass {
                    StoredPass::Bind => error!("cannot bind stored object {uid} to its row: {e}"),
                    StoredPass::RsaAesRewrap => {
                        error!("cannot re-wrap stored object {uid} with rsa-aes-key-wrap: {e}");
                    }
                    StoredPass::KekMigration { .. } => error!(
                        "cannot re-wrap stored object {uid} from the previous key encryption key {kek}: {e}"
                    ),
                }
            }
        }
    }
    match pass {
        StoredPass::Bind => info!("bound {bound} stored objects to their row ({failed} failed)"),
        StoredPass::RsaAesRewrap => {
            info!("re-wrapped {bound} stored objects with rsa-aes-key-wrap ({failed} failed)");
        }
        StoredPass::KekMigration { .. } => info!(
            "re-wrapped {bound} stored objects from the previous key encryption key {kek} ({failed} failed)"
        ),
    }
    if let Some(first) = first_failed {
        return Err(KmsError::ServerError(match pass {
            // Unbound rows are refused on read: do not serve them. The next start retries.
            StoredPass::Bind => format!(
                "{failed} stored objects wrapped by the key encryption key {kek} could not be bound \
                 to their row (first: {first}; see the error log) and would be refused on read: fix \
                 the cause and restart, or restore the pre-upgrade backup"
            ),
            StoredPass::RsaAesRewrap => format!(
                "{failed} stored objects wrapped by the key encryption key {kek} could not be \
                 re-wrapped with rsa-aes-key-wrap (first: {first}; see the error log): fix the \
                 cause and restart"
            ),
            StoredPass::KekMigration { .. } => {
                let current = kms.params.key_wrapping_key.as_deref().unwrap_or_default();
                format!(
                    "{failed} stored objects wrapped by the previous key encryption key {kek} could \
                     not be re-wrapped under key_encryption_key {current} (first: {first}; see the \
                     error log): they stay wrapped by {kek}. Keep {kek} available, fix the cause and \
                     restart. If {kek} no longer exists, its objects cannot be read any more: remove \
                     previous_key_encryption_key and delete the kek_row_bound parameter to skip the \
                     migration"
                )
            }
        }));
    }
    kms.database.set_parameter(pass.marker(), kek).await?;
    Ok(())
}

/// Outcome of binding one stored object.
enum BindOutcome {
    Bound,
    Unchanged,
    /// Bound to another row: left untouched, fails on read. Deterministic, so not retried.
    Moved(String),
}

/// Bind one stored object to its row.
async fn bind_stored_object(kms: &KMS, uid: &str) -> KResult<BindOutcome> {
    let Some(owm) = kms.database.retrieve_object(uid).await? else {
        return Ok(BindOutcome::Unchanged);
    };
    let user = UserId::from(kms.params.default_username.as_str());
    let mut object = owm.object().clone();
    if !is_wrapped_by_server_kek(kms, &object)
        || matches!(owm.state(), State::Destroyed | State::Destroyed_Compromised)
    {
        return Ok(BindOutcome::Unchanged);
    }
    Box::pin(unwrap(&mut object, kms, &user, true)).await?;
    match take_row_binding(&mut object) {
        Some(bound_uid) if bound_uid == uid => return Ok(BindOutcome::Unchanged),
        Some(bound_uid) => return Ok(BindOutcome::Moved(bound_uid)),
        None => {}
    }
    store_rewrapped(kms, &owm, uid, object, &user).await?;
    Ok(BindOutcome::Bound)
}

/// Re-wrap one row wrapped by the server KEK with plain RSA-OAEP (any stored padding other than
/// `None`), so it is stored as `CKM_RSA_AES_KEY_WRAP`: one last `C_Decrypt`, then the configured
/// `rsa-aes-key-wrap`.
async fn rewrap_stored_object(kms: &KMS, uid: &str) -> KResult<BindOutcome> {
    let Some(owm) = kms.database.retrieve_object(uid).await? else {
        return Ok(BindOutcome::Unchanged);
    };
    let user = UserId::from(kms.params.default_username.as_str());
    let mut object = owm.object().clone();
    if !is_wrapped_by_server_kek(kms, &object)
        || matches!(owm.state(), State::Destroyed | State::Destroyed_Compromised)
    {
        return Ok(BindOutcome::Unchanged);
    }
    // Already the hybrid form: no HSM call needed.
    let stored_padding = object
        .key_block()?
        .key_wrapping_data
        .as_ref()
        .and_then(|data| data.encryption_key_information.as_ref())
        .and_then(|info| info.cryptographic_parameters.as_ref())
        .and_then(|parameters| parameters.padding_method);
    if stored_padding == Some(PaddingMethod::None) {
        return Ok(BindOutcome::Unchanged);
    }
    Box::pin(unwrap(&mut object, kms, &user, true)).await?;
    match take_row_binding(&mut object) {
        Some(bound_uid) if bound_uid == uid => {}
        Some(bound_uid) => return Ok(BindOutcome::Moved(bound_uid)),
        // an unbound row is refused on read once `kek_row_bound` is set: binding it here would
        // make it readable without the operator deleting the marker
        None => return Ok(BindOutcome::Unchanged),
    }
    store_rewrapped(kms, &owm, uid, object, &user).await?;
    Ok(BindOutcome::Bound)
}

/// Re-wrap one row wrapped by the previous KEK `previous` under the server KEK, bound to its row.
async fn migrate_stored_object(
    kms: &KMS,
    uid: &str,
    previous: &str,
    rebind_unbound: bool,
) -> KResult<BindOutcome> {
    let Some(owm) = kms.database.retrieve_object(uid).await? else {
        return Ok(BindOutcome::Unchanged);
    };
    let mut object = owm.object().clone();
    let by_previous = object
        .wrapping_key_uid()
        .is_some_and(|w| w.strip_suffix(SYSTEM_TAG_PUBLIC_KEY).unwrap_or(&w) == previous);
    if !by_previous || matches!(owm.state(), State::Destroyed | State::Destroyed_Compromised) {
        return Ok(BindOutcome::Unchanged);
    }
    let user = UserId::from(kms.params.default_username.as_str());
    Box::pin(unwrap(&mut object, kms, &user, true)).await?;
    match take_row_binding(&mut object) {
        Some(bound_uid) if bound_uid == uid => {}
        Some(bound_uid) => return Ok(BindOutcome::Moved(bound_uid)),
        None if rebind_unbound => {}
        // the previous KEK's rows were bound: an unbound one is refused on read, and binding
        // it here would make it readable
        None => return Ok(BindOutcome::Unchanged),
    }
    store_rewrapped(kms, &owm, uid, object, &user).await?;
    Ok(BindOutcome::Bound)
}

/// Wrap `object` again under the server KEK, bound to its row `uid`, and store it atomically.
async fn store_rewrapped(
    kms: &KMS,
    owm: &ObjectWithMetadata,
    uid: &str,
    mut object: Object,
    user: &UserId,
) -> KResult<()> {
    Box::pin(wrap_and_cache(
        kms,
        &UserId::from(owm.owner()),
        &UniqueIdentifier::TextString(uid.to_owned()),
        &mut object,
    ))
    .await?;
    let mut attributes = owm.attributes().clone();
    object.copy_wrapping_key_link_to(&mut attributes);
    let operation = match owm.version() {
        Some(version) => AtomicOperation::UpdateObjectIfVersion((
            uid.to_owned(),
            object,
            attributes,
            None,
            version,
        )),
        None => AtomicOperation::UpdateObject((uid.to_owned(), object, attributes, None)),
    };
    kms.database.atomic(user, &[operation]).await?;
    Ok(())
}

/// HSM algorithm requested by KMIP parameters; `None` = HSM default (AES-GCM / RSA-OAEP-SHA256).
pub(super) fn requested_hsm_algorithm(
    params: Option<&CryptographicParameters>,
) -> KResult<Option<CryptoAlgorithm>> {
    let Some(params) = params.filter(|p| {
        p.cryptographic_algorithm.is_some()
            || p.block_cipher_mode.is_some()
            || p.padding_method.is_some()
    }) else {
        return Ok(None);
    };
    let mut p = params.clone();
    if p.cryptographic_algorithm.is_none() {
        p.cryptographic_algorithm = Some(if p.block_cipher_mode.is_some() {
            CryptographicAlgorithm::AES
        } else {
            CryptographicAlgorithm::RSA
        });
    }
    // CKM_RSA_AES_KEY_WRAP (RSA, padding None): the HSM computes its RSA-OAEP part
    if p.cryptographic_algorithm == Some(CryptographicAlgorithm::RSA)
        && p.padding_method == Some(PaddingMethod::None)
    {
        return Ok(Some(
            if p.hashing_algorithm == Some(HashingAlgorithm::SHA1) {
                CryptoAlgorithm::RsaOaepSha1
            } else {
                CryptoAlgorithm::RsaOaepSha256
            },
        ));
    }
    Ok(CryptoAlgorithm::from_kmip(&p)?)
}

/// Wrapped-key bytes as stored and as oracle `decrypt` expects them:
/// `[iv ‖ ciphertext ‖ tag]` (AES-KW/KWP and RSA have neither iv nor tag).
fn pack_wrapped(content: &EncryptedContent) -> Vec<u8> {
    let iv = content.iv.as_deref().unwrap_or_default();
    let tag = content.tag.as_deref().unwrap_or_default();
    [iv, content.ciphertext.as_slice(), tag].concat()
}

/// Reject a bootstrap request that does not explicitly mark the configured HSM KEK sensitive.
pub(crate) fn require_sensitive_bootstrap_kek(
    kms: &KMS,
    object_type: ObjectType,
    unique_identifier: Option<&UniqueIdentifier>,
    sensitive: Option<bool>,
) -> KResult<()> {
    let Some(kek) = kms.params.key_wrapping_key.as_deref() else {
        return Ok(());
    };
    let is_configured_hsm_kek = matches!(
        object_type,
        ObjectType::SymmetricKey | ObjectType::PrivateKey
    ) && ObjectHandle::from(kek).is_hsm()
        && unique_identifier.and_then(UniqueIdentifier::as_str) == Some(kek);
    if is_configured_hsm_kek && sensitive != Some(true) {
        return Err(KmsError::InvalidRequest(format!(
            "The configured HSM key_encryption_key '{kek}' must be created with Sensitive=true"
        )));
    }
    Ok(())
}

/// Startup check: an HSM key encryption key must be sensitive, non-extractable, never have been
/// extractable and, where the HSM reports it reliably, generated by the HSM. A KEK that can leave
/// the HSM in clear, or whose attributes cannot be read, defeats the point of an HSM-held KEK, so
/// the server refuses to start. A KEK that does not exist yet (the bootstrap flow creates it
/// after startup) is accepted here.
pub(crate) async fn ensure_kek_provenance(kms: &KMS) -> KResult<()> {
    let Some(kek) = kms.params.key_wrapping_key.as_deref() else {
        return Ok(());
    };
    let ObjectHandle::Hsm { prefix, .. } = ObjectHandle::from(kek) else {
        return Ok(());
    };
    let oracles = kms.crypto_oracles.read().await;
    let oracle = oracles.get(prefix).ok_or_else(|| {
        KmsError::InvalidRequest(format!("unknown crypto oracle prefix: {prefix}"))
    })?;
    let Some(provenance) = oracle.get_key_provenance(kek).await.map_err(|e| {
        KmsError::ServerError(format!(
            "key_encryption_key {kek}: cannot verify that the key never leaves the HSM: {e}"
        ))
    })?
    else {
        return Ok(());
    };
    let violations = provenance.violations();
    if !violations.is_empty() {
        return Err(KmsError::ServerError(format!(
            "key_encryption_key {kek} does not meet the HSM custody requirements: {}. Create a \
             new sensitive, non-extractable HSM key encryption key and re-wrap the stored \
             objects with it",
            violations.join("; ")
        )));
    }
    Ok(())
}

/// Startup check: an HSM AES key encryption key must be able to wrap with its configured
/// mode (AES-KW, AES-KWP or AES-GCM, the default). For AES-KW/KWP, a failed probe enables
/// `CKA_WRAP`/`CKA_UNWRAP` once on the KEK and retries.
pub(crate) async fn ensure_kek_wrapping(kms: &KMS) -> KResult<()> {
    let Some(kek) = kms.params.key_wrapping_key.as_deref() else {
        return Ok(());
    };
    let ObjectHandle::Hsm { prefix, .. } = ObjectHandle::from(kek) else {
        return Ok(());
    };
    let oracles = kms.crypto_oracles.read().await;
    let oracle = oracles.get(prefix).ok_or_else(|| {
        KmsError::InvalidRequest(format!("unknown crypto oracle prefix: {prefix}"))
    })?;
    if is_ecdh_kek(kms.params.key_wrapping_algorithm.as_ref()) {
        // a KEK that does not exist yet (bootstrap flow) keeps failing on first use
        if matches!(oracle.get_key_type(kek).await, Ok(Some(_))) {
            probe_ecdh_kek(kms, oracle.as_ref(), kek).await?;
        }
        return Ok(());
    }
    let alg = match requested_hsm_algorithm(kms.params.key_wrapping_algorithm.as_ref())? {
        Some(
            a @ (CryptoAlgorithm::AesKeyWrap
            | CryptoAlgorithm::AesKeyWrapPad
            | CryptoAlgorithm::AesGcm),
        ) => {
            // A KEK that does not exist yet (the bootstrap flow creates it after startup) keeps
            // failing on first use, as before this check.
            if oracle.get_key_type(kek).await.is_err() {
                return Ok(());
            }
            a
        }
        // Same for the default algorithm.
        None if matches!(oracle.get_key_type(kek).await, Ok(Some(KeyType::AesKey))) => {
            CryptoAlgorithm::AesGcm
        }
        _ => return Ok(()),
    };
    let probe = async || -> KResult<()> {
        let mut buf = Zeroizing::new(vec![0_u8; 32]);
        kms.rng.fill_bytes(&mut buf)?;
        let ct = oracle
            .encrypt(kek, &buf, Some(alg.clone()), None, None)
            .await?;
        let pt = oracle
            .decrypt(kek, &pack_wrapped(&ct), Some(alg.clone()), None)
            .await?;
        if *pt != *buf {
            kms_bail!("wrap/unwrap probe returned different bytes");
        }
        Ok(())
    };
    let Err(e1) = probe().await else {
        return Ok(());
    };
    if alg == CryptoAlgorithm::AesGcm {
        return Err(KmsError::ServerError(format!(
            "key_encryption_key {kek}: AES-GCM wrapping failed on this HSM: {e1}. Set \
             key_encryption_key_wrapping_algorithm = \"aes-key-wrap-padding\" (NIST SP \
             800-38F) or \"aes-key-wrap\" if this HSM can wrap imported keys, or use an RSA \
             key encryption key with \"rsa-oaep\""
        )));
    }
    if let Err(e2) = oracle.set_key_wrap(kek, true).await {
        return Err(KmsError::ServerError(format!(
            "key_encryption_key {kek} cannot wrap with {alg:?}: {e1}; enabling \
             CKA_WRAP/CKA_UNWRAP was refused by the HSM: {e2}. Create a new HSM key \
             encryption key with this KMS version or set \
             key_encryption_key_wrapping_algorithm = \"aes-gcm\""
        )));
    }
    info!("Enabled CKA_WRAP/CKA_UNWRAP on HSM key encryption key {kek} for {alg:?}");
    if let Err(e3) = probe().await {
        // Do not leave a widened key behind when the migration did not fix the wrapping.
        if let Err(e4) = oracle.set_key_wrap(kek, false).await {
            warn!("could not restore CKA_WRAP/CKA_UNWRAP on HSM key {kek}: {e4}");
        }
        return Err(KmsError::ServerError(format!(
            "key_encryption_key {kek} cannot wrap with {alg:?} on this HSM: {e3}. Set \
             key_encryption_key_wrapping_algorithm = \"aes-gcm\""
        )));
    }
    Ok(())
}

/// Refuse an already-wrapped object whose wrapping key is, or resolves to, the server
/// `key_encryption_key` or the previous KEK being migrated from, unless `user` may decrypt with
/// it — the same decision as an Import with `KeyWrapType::NotWrapped`. Stored objects wrapped by
/// the previous KEK are readable by any user (see `is_stored_object_kek`): an import must not
/// be a way to reach that exemption.
async fn reject_server_kek_wrapped(kms: &KMS, user: &UserId, object: &Object) -> KResult<()> {
    let keks = [
        kms.params.key_wrapping_key.as_deref(),
        kms.previous_kek.get().map(String::as_str),
    ];
    if keks.iter().all(Option::is_none) {
        return Ok(());
    }
    // `to_string`, as `unwrap` does: a numeric UID must not slip through
    let Some(wrapping_key_uid) = object
        .key_block()
        .ok()
        .and_then(|key_block| key_block.key_wrapping_data.as_ref())
        .and_then(|data| data.encryption_key_information.as_ref())
        .map(|info| info.unique_identifier.to_string())
    else {
        return Ok(());
    };
    let mut resolves = false;
    for kek in keks.into_iter().flatten() {
        resolves |= resolves_to_server_kek(kms, kek, &wrapping_key_uid).await?;
    }
    if !resolves {
        return Ok(());
    }
    // refusals become the import error; storage or HSM failures propagate unchanged
    authorize_unwrap_with(kms, user, &wrapping_key_uid)
        .await
        .map_err(|e| match e {
            KmsError::Unauthorized(_) | KmsError::NotSupported(_) => KmsError::InvalidRequest(
                "Keys wrapped by the server key encryption key can only be imported by users \
                 allowed to decrypt with it: import the key unwrapped (key wrap type \
                 NotWrapped), or wrapped by another key"
                    .to_owned(),
            ),
            other => other,
        })
}

/// Does unwrapping with `uid` decrypt with the server KEK `kek`: `uid` is the KEK, its `_pk`
/// public key, or a public key / certificate whose `PrivateKeyLink` points at the KEK?
async fn resolves_to_server_kek(kms: &KMS, kek: &str, uid: &str) -> KResult<bool> {
    if uid.strip_suffix(SYSTEM_TAG_PUBLIC_KEY).unwrap_or(uid) == kek {
        return Ok(true);
    }
    if ObjectHandle::from(uid).is_hsm() {
        return Ok(false);
    }
    let Some(key) = kms
        .database
        .retrieve_object_arc(uid)
        .await
        .context("resolve the wrapping key")?
    else {
        return Ok(false);
    };
    Ok(matches!(
        key.object().object_type(),
        ObjectType::PublicKey | ObjectType::Certificate
    ) && key
        .attributes()
        .get_link(LinkType::PrivateKeyLink)
        .is_some_and(|link| link.to_string() == kek))
}

/// Wrap an Object with a wrapping key
/// The wrapping key is fetched from the database
/// The key is wrapped using the wrapping key
///
/// # Arguments
/// * `object` - the object to wrap
/// * `key_wrapping_specification` - the key wrapping specification
/// * `kms` - the kms
/// * `user` - the user performing the call
/// * `params` - the extra database parameters
/// # Returns
/// * `KResult<()>` - the result of the operation
pub(crate) async fn wrap_object(
    object: &mut Object,
    key_wrapping_specification: &KeyWrappingSpecification,
    kms: &KMS,
    user: &UserId,
) -> KResult<()> {
    // covers both the KMS and the crypto oracle (HSM) wrapping paths below
    ensure_wrapping_method_supported(key_wrapping_specification)?;
    // recover the wrapping key uid
    let wrapping_key_uid = match &key_wrapping_specification.encryption_key_information {
        Some(eki) => eki
            .unique_identifier
            .as_str()
            .context("unable to wrap key: wrapping key uid is not a string")?,
        None => kms_bail!("unable to wrap key: wrapping key uid is missing"),
    };
    if let ObjectHandle::Hsm { prefix, .. } = ObjectHandle::from(wrapping_key_uid) {
        debug!(
            "...wrapping the key block with key uid: {wrapping_key_uid} using an encryption \
             oracle, user: {user}"
        );
        wrap_using_crypto_oracle(
            object,
            key_wrapping_specification,
            kms,
            user,
            ObjectHandle::from(wrapping_key_uid),
            prefix,
        )
        .await?;
    } else {
        debug!(
            "...wrapping the key block with key uid: {wrapping_key_uid} using the KMS, user: \
             {user}"
        );
        Box::pin(wrap_using_kms(
            object,
            key_wrapping_specification,
            kms,
            user,
            ObjectHandle::from(wrapping_key_uid),
        ))
        .await?;
    }
    debug!("Key wrapped successfully by key {}", wrapping_key_uid);
    Ok(())
}

/// Wrap a key with a wrapping key using a KMS
async fn wrap_using_kms(
    object: &mut Object,
    key_wrapping_specification: &KeyWrappingSpecification,
    kms: &KMS,
    user: &UserId,
    handle: ObjectHandle<'_>,
) -> KResult<()> {
    let wrapping_key_uid = handle.as_str();
    let wrapping_key = authorized_local_wrapping_key(kms, user, wrapping_key_uid).await?;
    // The server-configured key_encryption_key is a shared server resource accessible
    // to all users (mirrors the bypass in `wrap_using_crypto_oracle` — issue #761).
    let is_server_kek = kms
        .params
        .key_wrapping_key
        .as_deref()
        .is_some_and(|kek| kek == wrapping_key_uid);
    // `wrap_and_cache` defaults the server KEK to AES-KWP, which cannot wrap with an RSA key.
    // Only that exact default is rewritten, for a software RSA KEK without a configured
    // algorithm: it wraps like `rsa-oaep`, with CKM_RSA_AES_KEY_WRAP (padding None, SHA-256),
    // so objects larger than one OAEP block fit. Any other parameters are kept; a caller that
    // sends exactly the default for the server KEK gets the same rewrite (it failed before).
    let aes_kwp_default = CryptographicParameters {
        block_cipher_mode: Some(BlockCipherMode::AESKeyWrapPadding),
        ..CryptographicParameters::default()
    };
    let rsa_default_specification;
    let key_wrapping_specification = if is_server_kek
        && kms.params.key_wrapping_algorithm.is_none()
        && wrapping_key
            .object()
            .key_block()
            .is_ok_and(|kb| kb.cryptographic_algorithm == Some(CryptographicAlgorithm::RSA))
        && key_wrapping_specification
            .encryption_key_information
            .as_ref()
            .and_then(|eki| eki.cryptographic_parameters.as_ref())
            == Some(&aes_kwp_default)
    {
        let mut specification = key_wrapping_specification.clone();
        if let Some(eki) = specification.encryption_key_information.as_mut() {
            eki.cryptographic_parameters = Some(CryptographicParameters {
                cryptographic_algorithm: Some(CryptographicAlgorithm::RSA),
                padding_method: Some(PaddingMethod::None),
                hashing_algorithm: Some(HashingAlgorithm::SHA256),
                ..CryptographicParameters::default()
            });
        }
        rsa_default_specification = specification;
        &rsa_default_specification
    } else {
        key_wrapping_specification
    };

    wrap_with_local_key(
        object,
        key_wrapping_specification,
        kms,
        user,
        &LocalWrappingKey {
            uid: wrapping_key.id(),
            object: wrapping_key.object(),
            attributes: wrapping_key.attributes(),
            owner: wrapping_key.owner(),
        },
    )
    .await
}

/// KMIP 2.1 §11.62: only the Encrypt Wrapping Method is implemented. Another method is a feature
/// the server does not offer (`Feature_Not_Supported`); `Key_Wrap_Type_Not_Supported` is about the
/// Key Wrap Type, not the Wrapping Method.
pub(crate) fn ensure_wrapping_method_supported(spec: &KeyWrappingSpecification) -> KResult<()> {
    if spec.wrapping_method == WrappingMethod::Encrypt {
        return Ok(());
    }
    Err(KmsError::Kmip21Error(
        ErrorReason::Feature_Not_Supported,
        format!(
            "wrapping method {:?} is not supported; only Encrypt is",
            spec.wrapping_method
        ),
    ))
}

/// Fetch the software wrapping key `wrapping_key_uid` (the public key of a private one) and check
/// that `user` may wrap with it and that it is active.
async fn authorized_local_wrapping_key(
    kms: &KMS,
    user: &UserId,
    wrapping_key_uid: &str,
) -> KResult<Arc<ObjectWithMetadata>> {
    trace!("Checking permissions to wrap with key {wrapping_key_uid}");
    // fetch the wrapping key
    let wrapping_key = kms
        .database
        .retrieve_object_arc(wrapping_key_uid)
        .await
        .context("wrap using KMS")?;
    let not_accessible = || {
        KmsError::Unauthorized(format!(
            "The wrapping key {wrapping_key_uid} does not exist or is not accessible"
        ))
    };
    let wrapping_key = wrapping_key.ok_or_else(not_accessible)?;
    trace!("Wrapping key retrieved successfully: {wrapping_key}");

    // in the case the key is a Private Key, we need to fetch the corresponding private key or certificate
    let object_type = wrapping_key.object().object_type();
    let wrapping_key = match object_type {
        ObjectType::PublicKey | ObjectType::Certificate | ObjectType::SymmetricKey => wrapping_key,
        ObjectType::PrivateKey => {
            let attributes = wrapping_key.attributes();
            let pk_id = attributes.get_link(LinkType::PublicKeyLink);
            let pk_id = pk_id.map_or_else(
                || wrapping_key_uid.to_owned() + SYSTEM_TAG_PUBLIC_KEY,
                |pk_id| pk_id.to_string(),
            );
            // fetch the private key
            let wrapping_key = kms
                .database
                .retrieve_object_arc(&pk_id)
                .await
                .context("wrapping using the KMS")?;
            wrapping_key.ok_or_else(not_accessible)?
        }
        // the type of another user's object is not revealed either
        _ if wrapping_key.owner() != user => return Err(not_accessible()),
        _ => {
            return Err(KmsError::Kmip21Error(
                ErrorReason::Invalid_Object_Type,
                format!("wrap_key: a {object_type} cannot be used as a wrapping key"),
            ));
        }
    };
    let is_server_kek = kms
        .params
        .key_wrapping_key
        .as_deref()
        .is_some_and(|kek| kek == wrapping_key_uid);
    // Permission comes before any check on the key itself (state, usage mask): those errors
    // would otherwise reveal the state of another user's key.
    if !is_server_kek && wrapping_key.owner() != user {
        let ops = kms
            .database
            .list_user_operations_on_object(wrapping_key.id(), user, false)
            .await?;
        if !ops
            .iter()
            .any(|p| [KmipOperation::Encrypt, KmipOperation::Get].contains(p))
        {
            return Err(not_accessible());
        }
    }
    ensure_enabled(&wrapping_key)?;
    if wrapping_key.state() != State::Active {
        return Err(KmsError::NotSupported(format!(
            "The wrapping key {wrapping_key_uid} is not active"
        )));
    }
    Ok(wrapping_key)
}

/// Wrap the sensitive HSM symmetric key `hsm_uid` with `C_WrapKey` run by the HSM, under the key
/// named by `key_wrapping_specification`, and return the wrapped key.
///
/// A sensitive HSM key cannot be read by the KMS (the HSM refuses `CKA_VALUE`): it leaves the HSM
/// only wrapped, so the key never transits in clear between the HSM and the KMS. Only secret keys
/// are offered: PKCS#11 OAEP and AES-KW/KWP wrap secret keys, and exporting HSM private keys is
/// not supported.
///
/// The wrapping key is either a KMS database RSA public key `P`, of which the HSM holds a trusted
/// copy on the same slot (`CKA_ID` or `CKA_LABEL` is `P`'s UID; the HSM refuses the wrap
/// otherwise), or an HSM AES key or RSA public key of the same slot. The mechanism comes from the
/// request (`KeyWrapAlgorithm::resolve`). The result is the raw wrapped block naming the wrapping
/// key, with no TTLV encoding because `C_WrapKey` wraps the raw key value: once imported, the
/// existing local unwrap with the private key of `P`, or the unwrap with the HSM key, reads it.
///
/// `user` needs the same rights as for any wrap with that key (a database key: owner, or an
/// `Encrypt`/`Get` grant, and an active key allowed to wrap keys; an HSM key: `Encrypt`).
pub(crate) async fn wrap_sensitive_hsm_key(
    kms: &KMS,
    user: &UserId,
    hsm_uid: &str,
    prefix: &str,
    attributes: &Attributes,
    key_wrapping_specification: &KeyWrappingSpecification,
) -> KResult<Object> {
    let eki = key_wrapping_specification
        .encryption_key_information
        .as_ref();
    let Some(wrapping_key_uid) = eki.and_then(|eki| eki.unique_identifier.as_str()) else {
        return Err(KmsError::InvalidRequest(
            "unable to wrap key: wrapping key uid is missing".to_owned(),
        ));
    };

    let lock = kms.crypto_oracles.read().await;
    let crypto_oracle = lock.get(prefix).ok_or_else(|| {
        KmsError::InvalidRequest(format!("Wrap: unknown crypto oracle prefix: {prefix}"))
    })?;

    let (wrapping_key_id, key_type) = if let ObjectHandle::Hsm {
        prefix: wrapping_prefix,
        ..
    } = ObjectHandle::from(wrapping_key_uid)
    {
        if wrapping_prefix != prefix {
            return Err(KmsError::InvalidRequest(format!(
                "the wrapping key {wrapping_key_uid} must be on the HSM of the key {hsm_uid}"
            )));
        }
        // same decision as `wrap_using_crypto_oracle`
        let is_server_kek = kms
            .params
            .key_wrapping_key
            .as_deref()
            .is_some_and(|kek| kek == wrapping_key_uid);
        if !is_server_kek
            && !kms
                .is_user_authorized_with_get_wildcard(
                    wrapping_key_uid,
                    user,
                    KmipOperation::Encrypt,
                )
                .await?
        {
            return Err(KmsError::Unauthorized(format!(
                "The user {user} does not have the permission to wrap using the key \
                 {wrapping_key_uid}"
            )));
        }
        // A distribution KEK only wraps inside an HSM (DeriveKey): this export would wrap an HSM
        // key the caller can still use under it, and so inject it into the distribution domain.
        if !is_server_kek {
            refuse_distribution_kek(crypto_oracle.as_ref(), wrapping_key_uid).await?;
        }
        let metadata = crypto_oracle
            .get_key_metadata(wrapping_key_uid)
            .await?
            .ok_or_else(|| KmsError::ItemNotFound(wrapping_key_uid.to_owned()))?;
        (wrapping_key_uid.to_owned(), metadata.key_type)
    } else {
        let wrapping_key = authorized_local_wrapping_key(kms, user, wrapping_key_uid).await?;
        if wrapping_key.object().object_type() != ObjectType::PublicKey
            || !wrapping_key
                .object()
                .key_block()
                .is_ok_and(|kb| kb.cryptographic_algorithm == Some(CryptographicAlgorithm::RSA))
        {
            return Err(KmsError::InvalidRequest(
                "export of a sensitive HSM key: the wrapping key must be an RSA public key"
                    .to_owned(),
            ));
        }
        if !wrapping_key
            .attributes()
            .is_usage_authorized_for(CryptographicUsageMask::WrapKey)?
        {
            return Err(KmsError::NotSupported(format!(
                "The key: {wrapping_key_uid} is not meant to wrap keys"
            )));
        }
        (wrapping_key.id().to_owned(), KeyType::RsaPublicKey)
    };

    let algorithm = KeyWrapAlgorithm::resolve(
        eki.and_then(|eki| eki.cryptographic_parameters.as_ref()),
        &key_type,
    )?;
    let wrapped = crypto_oracle
        .wrap_key(hsm_uid, &wrapping_key_id, algorithm)
        .await;
    if let Some(metrics) = &kms.metrics {
        let runtime = kms.hsm_runtime();
        let model = crate::core::uid_utils::hsm_model_from_prefix(&runtime.instances, prefix);
        metrics.record_hsm_operation("Wrap", model, outcome_label(&wrapped));
    }
    let wrapped = wrapped?;

    // `C_WrapKey` wraps the raw key value, whatever encoding the client asked for
    let key_wrapping_data = KeyWrappingSpecification {
        encryption_key_information: Some(EncryptionKeyInformation {
            unique_identifier: UniqueIdentifier::TextString(wrapping_key_id),
            cryptographic_parameters: Some(algorithm.to_kmip()),
        }),
        encoding_option: Some(EncodingOption::NoEncoding),
        ..KeyWrappingSpecification::default()
    }
    .get_key_wrapping_data();
    Ok(Object::SymmetricKey(SymmetricKey {
        key_block: KeyBlock {
            key_format_type: KeyFormatType::Raw,
            key_compression_type: None,
            key_value: Some(KeyValue::ByteString(wrapped.into())),
            cryptographic_algorithm: attributes.cryptographic_algorithm,
            cryptographic_length: attributes.cryptographic_length,
            key_wrapping_data: Some(key_wrapping_data),
        },
    }))
}

/// A software wrapping key, as stored in the database or as an unpublished replacement.
pub(crate) struct LocalWrappingKey<'a> {
    /// The UID of the row holding `object`: the key itself, or the public key of a private
    /// wrapping key.
    pub uid: &'a str,
    pub object: &'a Object,
    pub attributes: &'a Attributes,
    /// The owner of the wrapping key: a certificate's linked public key must share it.
    pub owner: &'a str,
}

/// Wrap with an already authorized, Active software key, including an unpublished replacement.
///
/// Callers must check ownership/grants and lifecycle state before calling this helper.
pub(crate) async fn wrap_with_local_key(
    object: &mut Object,
    key_wrapping_specification: &KeyWrappingSpecification,
    kms: &KMS,
    user: &UserId,
    local_key: &LocalWrappingKey<'_>,
) -> KResult<()> {
    let LocalWrappingKey {
        uid: wrapping_key_row_uid,
        object: wrapping_key,
        attributes: wrapping_attributes,
        owner: wrapping_key_owner,
    } = *local_key;
    let wrapping_key_uid = key_wrapping_specification
        .encryption_key_information
        .as_ref()
        .ok_or_else(|| KmsError::InvalidRequest("missing wrapping key identifier".to_owned()))?
        .unique_identifier
        .as_str()
        .ok_or_else(|| {
            KmsError::InvalidRequest("wrapping key identifier is not a string".to_owned())
        })?;
    // If the wrapping key is itself wrapped, we must unwrap it first.
    let mut wrapping_key_object = wrapping_key.clone();
    if wrapping_key_object.is_wrapped() {
        Box::pin(unwrap_stored_object(
            &mut wrapping_key_object,
            wrapping_key_row_uid,
            kms,
            user,
        ))
        .await?;
    }

    // If unwrap produced a KeyValue::Structure without attributes, reattach attributes
    // from the ObjectWithMetadata (database) when available so lower-level crypto code
    // can read them via KMIP accessors without triggering attribute-missing errors.
    if let Ok(kb) = wrapping_key_object.key_block_mut()
        && let Some(KeyValue::Structure { attributes, .. }) = &mut kb.key_value
        && attributes.is_none()
    {
        // copy object-with-metadata attributes into the unwrapped key value
        let attrs = wrapping_attributes.clone();
        *attributes = Some(Box::new(attrs));
    }

    // Check the WrapKey usage mask (after potential unwrap). A certificate without its own mask is
    // checked against the mask of its linked public key; no usable source means no wrapping.
    trace!("Checking usage mask for wrapping key {wrapping_key_uid}");
    let authorized = if wrapping_key_object.object_type() == ObjectType::Certificate
        && wrapping_attributes.cryptographic_usage_mask.is_none()
    {
        let public_key = match wrapping_attributes.get_link(LinkType::PublicKeyLink) {
            Some(link) => kms.database.retrieve_object_arc(&link.to_string()).await?,
            None => None,
        };
        // The owner check keeps a link to another user's object from revealing its usage mask.
        public_key.is_some_and(|pk| {
            pk.object().object_type() == ObjectType::PublicKey
                && pk.owner() == wrapping_key_owner
                && pk
                    .attributes()
                    .is_usage_authorized_for(CryptographicUsageMask::WrapKey)
                    .unwrap_or(false)
        })
    } else {
        wrapping_attributes.is_usage_authorized_for(CryptographicUsageMask::WrapKey)?
    };
    if !authorized {
        return Err(KmsError::NotSupported(format!(
            "The key: {wrapping_key_uid} is not meant to wrap keys"
        )));
    }
    trace!("The wrapping key {wrapping_key_uid} is authorized to wrap keys");

    debug!(
        "The user: {user}, is authorized to wrap with the key {wrapping_key_uid}. Encoding: {:?}, \
         format: {}",
        key_wrapping_specification.get_encoding(),
        object.key_block()?.key_format_type
    );
    // An AES-GCM wrap is one invocation of the KEK with a random IV (SP 800-38D §8.3).
    if wrapping_key_object.object_type() == ObjectType::SymmetricKey
        && key_wrapping_specification
            .encryption_key_information
            .as_ref()
            .and_then(|info| info.cryptographic_parameters.as_ref())
            .is_some_and(|cp| cp.block_cipher_mode == Some(BlockCipherMode::GCM))
    {
        kms.database
            .reserve_gcm_invocations(wrapping_key_uid, 1)
            .await?;
    }
    // wrap the object
    wrap_object_with_key(
        object,
        &wrapping_key_object,
        key_wrapping_specification,
        &kms.rng,
    )?;
    Ok(())
}

/// Wrap a key with a wrapping key using a crypto oracle
async fn wrap_using_crypto_oracle(
    object: &mut Object,
    key_wrapping_specification: &KeyWrappingSpecification,
    kms: &KMS,
    user: &UserId,
    handle: ObjectHandle<'_>,
    prefix: &str,
) -> KResult<()> {
    let wrapping_key_uid = handle.as_str();
    // The server-configured key_encryption_key is a shared server resource accessible
    // to all users, so skip the ownership check for it (issue #761).
    let is_server_kek = kms
        .params
        .key_wrapping_key
        .as_deref()
        .is_some_and(|kek| kek == wrapping_key_uid);
    // Wrapping encrypts with the HSM key: require the same explicit `Encrypt` grant (or HSM
    // ownership) as a direct KMIP Encrypt — `Get` is no wildcard for HSM keys.
    if !is_server_kek
        && !kms
            .is_user_authorized_with_get_wildcard(wrapping_key_uid, user, KmipOperation::Encrypt)
            .await?
    {
        return Err(KmsError::Unauthorized(format!(
            "The user {user} does not have the permission to wrap using the key \
             {wrapping_key_uid}"
        )));
    }

    // A distribution KEK only wraps inside an HSM (DeriveKey): wrapping a caller-chosen key
    // under it would let the caller inject a known key into the distribution domain.
    if !is_server_kek {
        let oracles = kms.crypto_oracles.read().await;
        let oracle = oracles.get(prefix).ok_or_else(|| {
            KmsError::InvalidRequest(format!("Wrap: unknown crypto oracle prefix: {prefix}"))
        })?;
        refuse_distribution_kek(oracle.as_ref(), wrapping_key_uid).await?;
    }

    // Determine the key data to wrap based on the key format type and encoding
    let data_to_wrap = key_data_to_wrap(object, key_wrapping_specification)?;
    let params = key_wrapping_specification
        .encryption_key_information
        .as_ref()
        .and_then(|e| e.cryptographic_parameters.as_ref());
    if is_ecdh_kek(params) {
        if !is_server_kek {
            return Err(KmsError::NotSupported(
                "ecdh-aes-key-wrap is only available for the server key_encryption_key".to_owned(),
            ));
        }
        let wrapped = ecdh_kek_wrap(kms, wrapping_key_uid, &data_to_wrap).await?;
        let mut key_wrapping_data = key_wrapping_specification.get_key_wrapping_data();
        key_wrapping_data.encryption_key_information = Some(EncryptionKeyInformation {
            unique_identifier: UniqueIdentifier::TextString(wrapping_key_uid.to_owned()),
            cryptographic_parameters: Some(CryptographicParameters {
                cryptographic_algorithm: Some(CryptographicAlgorithm::ECDH),
                hashing_algorithm: Some(HashingAlgorithm::SHA256),
                ..CryptographicParameters::default()
            }),
        });
        let object_key_block = object.key_block_mut()?;
        object_key_block.key_value = Some(KeyValue::ByteString(wrapped.into()));
        object_key_block.key_wrapping_data = Some(key_wrapping_data);
        return Ok(());
    }
    let requested = requested_hsm_algorithm(params)?;
    // explicit CKM_RSA_AES_KEY_WRAP: wrap with an ephemeral AES key whatever the size, so the
    // HSM never receives the key material
    let rsa_aes_key_wrap = params.is_some_and(|p| {
        p.cryptographic_algorithm == Some(CryptographicAlgorithm::RSA)
            && p.padding_method == Some(PaddingMethod::None)
    });

    // encrypt the key using the crypto oracle
    let explain_missing_kek = |e: InterfaceError| match KmsError::from(e) {
        KmsError::ItemNotFound(msg) if is_server_kek => KmsError::ItemNotFound(format!(
            "the server key_encryption_key '{wrapping_key_uid}' cannot be used: {msg}. Create \
             this key on the HSM or set key_encryption_key to an existing HSM key"
        )),
        other => other,
    };
    let lock = kms.crypto_oracles.read().await;
    let crypto_oracle = lock.get(prefix).ok_or_else(|| {
        KmsError::InvalidRequest(format!("Encrypt: unknown crypto oracle prefix: {prefix}"))
    })?;
    // One RSA-OAEP block holds fewer bytes than a TTLV-encoded object bound to its row
    // (190 for RSA-2048 with SHA-256): wrap with CKM_RSA_AES_KEY_WRAP then, i.e. encrypt a
    // random AES-256 key with the HSM and wrap the data with that key (AES-KWP).
    let oaep = match &requested {
        None | Some(CryptoAlgorithm::RsaOaepSha256) => Some((CryptoAlgorithm::RsaOaepSha256, 32)),
        Some(CryptoAlgorithm::RsaOaepSha1) => Some((CryptoAlgorithm::RsaOaepSha1, 20)),
        Some(_) => None,
    };
    let hybrid = if let Some((algorithm, hash_len)) = oaep
        && let Some(metadata) = crypto_oracle
            .get_key_metadata(wrapping_key_uid)
            .await
            .map_err(explain_missing_kek)?
        && matches!(
            metadata.key_type,
            KeyType::RsaPrivateKey | KeyType::RsaPublicKey
        )
        && (rsa_aes_key_wrap
            || data_to_wrap.len()
                > (metadata.key_length_in_bits / 8).saturating_sub(2 * hash_len + 2))
    {
        let mut ephemeral = Zeroizing::new(vec![0_u8; AES_KWP_KEY_LENGTH]);
        kms.rng.fill_bytes(&mut ephemeral)?;
        Some((algorithm, ephemeral, metadata.key_type))
    } else {
        None
    };
    let encrypted_content = crypto_oracle
        .encrypt(
            wrapping_key_uid,
            hybrid
                .as_ref()
                .map_or(data_to_wrap.as_slice(), |(_, ephemeral, _)| {
                    ephemeral.as_slice()
                }),
            hybrid
                .as_ref()
                .map_or(requested, |(algorithm, _, _)| Some(algorithm.clone())),
            None,
            None,
        )
        .await;
    if let Some(metrics) = &kms.metrics {
        let runtime = kms.hsm_runtime();
        let model = crate::core::uid_utils::hsm_model_from_prefix(&runtime.instances, prefix);
        metrics.record_hsm_operation("Wrap", model, outcome_label(&encrypted_content));
    }
    let encrypted_content = encrypted_content.map_err(explain_missing_kek)?;

    let mut wrapped_key = pack_wrapped(&encrypted_content);

    // record the mode actually used, which may be the HSM default
    let mut key_wrapping_data = key_wrapping_specification.get_key_wrapping_data();
    if let Some((algorithm, ephemeral, _)) = &hybrid {
        wrapped_key.extend(rfc5649_wrap(&data_to_wrap, ephemeral)?);
        key_wrapping_data.encryption_key_information = Some(EncryptionKeyInformation {
            unique_identifier: UniqueIdentifier::TextString(wrapping_key_uid.to_owned()),
            cryptographic_parameters: Some(CryptographicParameters {
                cryptographic_algorithm: Some(CryptographicAlgorithm::RSA),
                padding_method: Some(PaddingMethod::None),
                hashing_algorithm: Some(if *algorithm == CryptoAlgorithm::RsaOaepSha1 {
                    HashingAlgorithm::SHA1
                } else {
                    HashingAlgorithm::SHA256
                }),
                ..CryptographicParameters::default()
            }),
        });
    } else if let Some(algorithm) = &encrypted_content.cryptographic_algorithm {
        key_wrapping_data.encryption_key_information = Some(EncryptionKeyInformation {
            unique_identifier: UniqueIdentifier::TextString(wrapping_key_uid.to_owned()),
            cryptographic_parameters: Some(algorithm.to_kmip()),
        });
    }

    // update the key block with the wrapped key
    let object_key_block = object.key_block_mut()?;
    object_key_block.key_value = Some(KeyValue::ByteString(wrapped_key.into()));
    object_key_block.key_wrapping_data = Some(key_wrapping_data);

    Ok(())
}
