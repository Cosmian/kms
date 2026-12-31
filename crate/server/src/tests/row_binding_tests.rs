//! Objects wrapped by the server key encryption key are bound to their database row.

use std::{cell::Cell, time::Duration};

use base64::{Engine, engine::general_purpose};
use cosmian_kms_server_database::reexport::{
    cosmian_kmip::{
        kmip_0::kmip_types::{
            BlockCipherMode, PaddingMethod, RevocationReason, RevocationReasonCode,
        },
        kmip_2_1::{
            extra::tagging::{EMPTY_TAGS, VENDOR_ID_COSMIAN},
            kmip_data_structures::{KeyValue, KeyWrappingSpecification},
            kmip_objects::Object,
            kmip_operations::{Destroy, Import, Revoke},
            kmip_types::{
                CryptographicAlgorithm, CryptographicParameters, EncodingOption,
                EncryptionKeyInformation, UniqueIdentifier,
            },
            requests::{create_rsa_key_pair_request, symmetric_key_create_request},
        },
    },
    cosmian_kms_crypto::crypto::wrap::aes_gcm_decrypt,
};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{
    core::{
        KMS,
        wrapping::{
            KEK_ROW_BOUND_PARAM, STORED_UID_ATTR, bind_stored_objects, unwrap_object,
            wait_and_bind, wrap_object,
        },
    },
    error::KmsError,
    middlewares::UserId,
    result::KResult,
    tests::test_utils::{
        assert_stored_wrapped_by_kek, https_clap_config, test_kms_with_config, test_kms_with_kek,
        unwrapped_key_bytes,
    },
};

const OWNER: &str = "row-binding-owner";

async fn create_aes_key(kms: &KMS, owner: &UserId) -> KResult<String> {
    let request = symmetric_key_create_request(
        VENDOR_ID_COSMIAN,
        None,
        256,
        CryptographicAlgorithm::AES,
        EMPTY_TAGS,
        false,
        None,
    )?;
    Ok(kms
        .create(request, owner)
        .await?
        .unique_identifier
        .to_string())
}

/// The stored object of `uid`, as it is in the database.
async fn stored_object(kms: &KMS, uid: &str) -> KResult<Object> {
    Ok(kms
        .database
        .retrieve_object(uid)
        .await?
        .unwrap_or_else(|| panic!("{uid} must exist"))
        .object()
        .clone())
}

fn assert_not_bound(result: KResult<Zeroizing<Vec<u8>>>, uid: &str) {
    let error = result.expect_err("the object must be refused").to_string();
    assert!(
        error.contains(&format!(
            "stored object {uid}: key material is not bound to this row"
        )),
        "{error}"
    );
}

/// A ciphertext moved from one row to another is refused; the key keeps working in its row and
/// the binding never leaks into the unwrapped object.
#[tokio::test]
async fn test_swapped_kek_wrapped_rows_are_refused() -> KResult<()> {
    let (kms, kek_id) = test_kms_with_kek("kek-owner", https_clap_config).await?;
    let owner = UserId::from(OWNER);
    let uid_a = create_aes_key(&kms, &owner).await?;
    let uid_b = create_aes_key(&kms, &owner).await?;
    assert_stored_wrapped_by_kek(&kms, &uid_a, &kek_id).await;
    let bytes_a = unwrapped_key_bytes(&kms, &uid_a, &owner).await?;
    let bytes_b = unwrapped_key_bytes(&kms, &uid_b, &owner).await?;
    assert_ne!(bytes_a, bytes_b);

    // an unwrapped key carries no trace of the binding
    let stored_a = stored_object(&kms, &uid_a).await?;
    let unwrapped_a = kms.get_unwrapped(&uid_a, &stored_a, &owner).await?;
    let Some(KeyValue::Structure { attributes, .. }) = unwrapped_a.key_block()?.key_value.as_ref()
    else {
        panic!("the unwrapped key value must be a structure");
    };
    assert!(attributes.as_ref().is_none_or(|attrs| {
        attrs
            .get_vendor_attribute_value(VENDOR_ID_COSMIAN, STORED_UID_ATTR)
            .is_none()
    }));

    // a database writer puts B's ciphertext in A's row
    let owm_a = kms.database.retrieve_object(&uid_a).await?.expect("A");
    kms.database
        .update_object(
            &uid_a,
            &stored_object(&kms, &uid_b).await?,
            owm_a.attributes(),
            None,
        )
        .await?;
    assert_not_bound(unwrapped_key_bytes(&kms, &uid_a, &owner).await, &uid_a);
    assert_eq!(unwrapped_key_bytes(&kms, &uid_b, &owner).await?, bytes_b);
    Ok(())
}

/// Wrap `uid`'s key the way versions without row binding did: KEK, no encoding.
async fn store_unbound(kms: &KMS, uid: &str, kek_id: &str, owner: &UserId) -> KResult<()> {
    let owm = kms.database.retrieve_object(uid).await?.expect("object");
    let mut object = kms.get_unwrapped(uid, owm.object(), owner).await?;
    wrap_object(
        &mut object,
        &KeyWrappingSpecification {
            encryption_key_information: Some(EncryptionKeyInformation {
                unique_identifier: UniqueIdentifier::TextString(kek_id.to_owned()),
                cryptographic_parameters: Some(CryptographicParameters {
                    block_cipher_mode: Some(BlockCipherMode::AESKeyWrapPadding),
                    ..CryptographicParameters::default()
                }),
            }),
            encoding_option: Some(EncodingOption::NoEncoding),
            ..Default::default()
        },
        kms,
        owner,
    )
    .await?;
    kms.database
        .update_object(uid, &object, owm.attributes(), None)
        .await?;
    Ok(())
}

/// Unbound rows are refused until the startup backfill binds them; a row bound to another row
/// is never re-bound.
#[tokio::test]
async fn test_bind_stored_objects_backfills_unbound_rows() -> KResult<()> {
    let (kms, kek_id) = test_kms_with_kek("kek-owner", https_clap_config).await?;
    let owner = UserId::from(OWNER);
    let uid_a = create_aes_key(&kms, &owner).await?;
    let uid_b = create_aes_key(&kms, &owner).await?;
    let bytes_a = unwrapped_key_bytes(&kms, &uid_a, &owner).await?;

    store_unbound(&kms, &uid_a, &kek_id, &owner).await?;
    assert_not_bound(unwrapped_key_bytes(&kms, &uid_a, &owner).await, &uid_a);

    // B's bound ciphertext in a third row
    let uid_c = create_aes_key(&kms, &owner).await?;
    let owm_c = kms.database.retrieve_object(&uid_c).await?.expect("C");
    kms.database
        .update_object(
            &uid_c,
            &stored_object(&kms, &uid_b).await?,
            owm_c.attributes(),
            None,
        )
        .await?;

    bind_stored_objects(&kms).await?;
    assert_stored_wrapped_by_kek(&kms, &uid_a, &kek_id).await;
    assert_eq!(unwrapped_key_bytes(&kms, &uid_a, &owner).await?, bytes_a);
    assert_not_bound(unwrapped_key_bytes(&kms, &uid_c, &owner).await, &uid_c);
    // a moved row is deterministic: it does not keep the marker unset
    assert_eq!(
        kms.database.get_parameter(KEK_ROW_BOUND_PARAM).await?,
        Some(kek_id.clone())
    );
    // running it again changes nothing
    bind_stored_objects(&kms).await?;
    assert_eq!(unwrapped_key_bytes(&kms, &uid_a, &owner).await?, bytes_a);
    Ok(())
}

/// The marker is written by a pass without errors, and then skips the scan: a row
/// stored unbound afterwards is not touched until the marker is removed or differs.
#[tokio::test]
async fn test_bind_stored_objects_marker_skips_scan() -> KResult<()> {
    let (kms, kek_id) = test_kms_with_kek("kek-owner", https_clap_config).await?;
    let owner = UserId::from(OWNER);
    let uid = create_aes_key(&kms, &owner).await?;
    let bytes = unwrapped_key_bytes(&kms, &uid, &owner).await?;

    let uid_c = create_aes_key(&kms, &owner).await?;
    assert_eq!(kms.database.get_parameter(KEK_ROW_BOUND_PARAM).await?, None);
    bind_stored_objects(&kms).await?;
    assert_eq!(
        kms.database.get_parameter(KEK_ROW_BOUND_PARAM).await?,
        Some(kek_id.clone())
    );

    // with the marker, the scan is skipped; without it, it runs again
    store_unbound(&kms, &uid_c, &kek_id, &owner).await?;
    bind_stored_objects(&kms).await?;
    assert_not_bound(unwrapped_key_bytes(&kms, &uid_c, &owner).await, &uid_c);
    kms.database
        .set_parameter(KEK_ROW_BOUND_PARAM, "other")
        .await?;
    bind_stored_objects(&kms).await?;
    unwrapped_key_bytes(&kms, &uid_c, &owner).await?;
    assert_eq!(unwrapped_key_bytes(&kms, &uid, &owner).await?, bytes);
    Ok(())
}

/// Importing a KEK-wrapped object under a new UID binds it to the new row.
#[tokio::test]
async fn test_import_kek_wrapped_object_binds_new_row() -> KResult<()> {
    let (kms, kek_id) = test_kms_with_kek("kek-owner", https_clap_config).await?;
    // the KEK owner may decrypt with the KEK, hence import KEK-wrapped objects
    let owner = UserId::from("kek-owner");
    let uid = create_aes_key(&kms, &owner).await?;
    let bytes = unwrapped_key_bytes(&kms, &uid, &owner).await?;
    let owm = kms.database.retrieve_object(&uid).await?.expect("object");

    // The previous release unwraps a bound object without checking the binding: the key bytes
    // are intact, and the key value keeps the binding as an attribute (docs: tables.md).
    let mut previous_release_view = owm.object().clone();
    unwrap_object(&mut previous_release_view, &kms, &owner).await?;
    assert_eq!(previous_release_view.key_block()?.key_bytes()?, bytes);
    let Some(KeyValue::Structure {
        attributes: Some(attributes),
        ..
    }) = &previous_release_view.key_block()?.key_value
    else {
        panic!("the bound key value must carry attributes");
    };
    assert!(
        attributes
            .get_vendor_attribute_value(VENDOR_ID_COSMIAN, STORED_UID_ATTR)
            .is_some()
    );

    let imported_uid = kms
        .import(
            Import {
                unique_identifier: UniqueIdentifier::TextString("imported-kek-wrapped".to_owned()),
                object_type: owm.object().object_type(),
                attributes: owm.attributes().clone(),
                replace_existing: None,
                key_wrap_type: None,
                object: owm.object().clone(),
            },
            &owner,
        )
        .await?
        .unique_identifier
        .to_string();
    assert_stored_wrapped_by_kek(&kms, &imported_uid, &kek_id).await;
    assert_eq!(
        unwrapped_key_bytes(&kms, &imported_uid, &owner).await?,
        bytes
    );
    Ok(())
}

/// An RSA key encryption key wraps with `CKM_RSA_AES_KEY_WRAP`: objects larger than one RSA-OAEP
/// block (a 100-character UID, an RSA private key) are stored wrapped and read back after a
/// restart.
#[tokio::test]
async fn test_rsa_kek_wraps_objects_larger_than_an_oaep_block() -> KResult<()> {
    Box::pin(rsa_kek_wraps_objects_larger_than_an_oaep_block(Some(
        "rsa-oaep",
    )))
    .await
}

/// The default (no `key_encryption_key_wrapping_algorithm`) uses `CKM_RSA_AES_KEY_WRAP` too: a 5.29
/// database with a software RSA KEK and UIDs longer than one OAEP block binds at the first 5.30
/// start.
#[tokio::test]
async fn test_rsa_kek_default_algorithm_wraps_objects_larger_than_an_oaep_block() -> KResult<()> {
    Box::pin(rsa_kek_wraps_objects_larger_than_an_oaep_block(None)).await
}

async fn rsa_kek_wraps_objects_larger_than_an_oaep_block(algorithm: Option<&str>) -> KResult<()> {
    let first = https_clap_config();
    let sqlite_path = first.db.sqlite_path.clone();
    let kms = Box::pin(test_kms_with_config(first)).await?;
    let kek = format!("rsa-kek-{}", Uuid::new_v4());
    let request = create_rsa_key_pair_request(
        VENDOR_ID_COSMIAN,
        Some(UniqueIdentifier::TextString(kek.clone())),
        EMPTY_TAGS,
        2048,
        false,
        None,
    )?;
    kms.create_key_pair(request, &UserId::from("kek-owner"))
        .await?;
    drop(kms);

    let mut conf = https_clap_config();
    conf.db.sqlite_path = sqlite_path.clone();
    conf.db.disable_unwrapped_cache = true;
    conf.key_encryption_key = Some(kek.clone());
    conf.key_encryption_key_wrapping_algorithm = algorithm.map(str::to_owned);
    let kms = Box::pin(test_kms_with_config(conf)).await?;
    let owner = UserId::from(OWNER);

    let long_uid = "u".repeat(100);
    let request = symmetric_key_create_request(
        VENDOR_ID_COSMIAN,
        Some(UniqueIdentifier::TextString(long_uid.clone())),
        256,
        CryptographicAlgorithm::AES,
        EMPTY_TAGS,
        false,
        None,
    )?;
    kms.create(request, &owner).await?;
    let request =
        create_rsa_key_pair_request(VENDOR_ID_COSMIAN, None, EMPTY_TAGS, 2048, false, None)?;
    let pair = kms.create_key_pair(request, &owner).await?;
    let rsa_uid = pair.private_key_unique_identifier.to_string();
    drop(kms);

    let mut conf = https_clap_config();
    conf.db.sqlite_path = sqlite_path;
    conf.db.disable_unwrapped_cache = true;
    conf.key_encryption_key = Some(kek.clone());
    conf.key_encryption_key_wrapping_algorithm = algorithm.map(str::to_owned);
    let kms = Box::pin(test_kms_with_config(conf)).await?;
    for uid in [&long_uid, &rsa_uid] {
        assert_stored_wrapped_by_kek(&kms, uid, &kek).await;
        let stored = stored_object(&kms, uid).await?;
        let padding = stored
            .key_block()?
            .key_wrapping_data
            .as_ref()
            .and_then(|data| data.encryption_key_information.as_ref())
            .and_then(|info| info.cryptographic_parameters.as_ref())
            .and_then(|parameters| parameters.padding_method);
        assert_eq!(padding, Some(PaddingMethod::None), "{uid}");
        kms.get_unwrapped(uid, &stored, &owner).await?;
    }
    assert_eq!(
        unwrapped_key_bytes(&kms, &long_uid, &owner).await?.len(),
        32
    );
    Ok(())
}

/// A row that cannot be bound stops the startup pass and keeps the marker unset.
#[tokio::test]
async fn test_bind_stored_objects_fails_on_unbindable_row() -> KResult<()> {
    let (kms, _kek_id) = test_kms_with_kek("kek-owner", https_clap_config).await?;
    let owner = UserId::from(OWNER);
    let uid = create_aes_key(&kms, &owner).await?;
    let mut object = stored_object(&kms, &uid).await?;
    object.key_block_mut()?.key_value = Some(KeyValue::ByteString(vec![0_u8; 40].into()));
    let owm = kms.database.retrieve_object(&uid).await?.expect("row");
    kms.database
        .update_object(&uid, &object, owm.attributes(), None)
        .await?;

    let error = bind_stored_objects(&kms)
        .await
        .expect_err("an unbindable row must stop the startup pass")
        .to_string();
    assert!(error.contains(&uid), "{error}");
    assert_eq!(kms.database.get_parameter(KEK_ROW_BOUND_PARAM).await?, None);
    Ok(())
}

/// A destroyed KEK-wrapped object zeroizes key material to an empty structure, leaving no
/// ciphertext to unwrap; it must be skipped by the binding scan and allow the marker to be set.
#[tokio::test]
async fn test_bind_stored_objects_skips_destroyed_objects() -> KResult<()> {
    let (kms, kek_id) = test_kms_with_kek("kek-owner", https_clap_config).await?;
    let owner = UserId::from(OWNER);
    let uid = create_aes_key(&kms, &owner).await?;

    // Revoke then destroy the key via KMIP operations
    kms.revoke(
        Revoke {
            unique_identifier: Some(UniqueIdentifier::TextString(uid.clone())),
            revocation_reason: RevocationReason {
                revocation_reason_code: RevocationReasonCode::CessationOfOperation,
                revocation_message: None,
            },
            compromise_occurrence_date: None,
            cascade: false,
        },
        &owner,
    )
    .await?;
    kms.destroy(
        Destroy {
            unique_identifier: Some(UniqueIdentifier::TextString(uid.clone())),
            ..Default::default()
        },
        &owner,
    )
    .await?;

    // Invalidate the marker to force a startup scan
    kms.database
        .set_parameter(KEK_ROW_BOUND_PARAM, "other")
        .await?;

    // Binding pass must succeed and record the marker
    bind_stored_objects(&kms).await?;
    assert_eq!(
        kms.database.get_parameter(KEK_ROW_BOUND_PARAM).await?,
        Some(kek_id)
    );
    Ok(())
}

/// While another replica holds `bind-stored-objects`, a starting replica waits until the marker
/// appears instead of opening traffic early; if the holder fails and drops the lock without
/// setting the marker, the waiting replica acquires the lock and fails closed too.
#[tokio::test]
async fn test_wait_and_bind_waits_for_peer_and_fails_closed() -> KResult<()> {
    // 1. Peer holds the lock for two polls, then sets `kek_row_bound`: waiter returns Ok without
    //    running a second scan.
    let polls = Cell::new(0_usize);
    let scans = Cell::new(0_usize);
    wait_and_bind(
        "bind-stored-objects",
        Duration::from_secs(5),
        Duration::from_millis(5),
        async || Ok(polls.get() >= 2),
        async || {
            polls.set(polls.get() + 1);
            if polls.get() <= 2 {
                return Ok(None);
            }
            scans.set(scans.get() + 1);
            Ok(Some(Ok(())))
        },
    )
    .await?;
    assert_eq!(polls.get(), 2);
    assert_eq!(scans.get(), 0);

    // 2. Peer holds the lock for one poll, then crashes/aborts without setting `kek_row_bound`:
    //    waiter acquires the lock on the next poll and propagates the failure.
    let polls = Cell::new(0_usize);
    let error = wait_and_bind(
        "bind-stored-objects",
        Duration::from_secs(5),
        Duration::from_millis(5),
        async || Ok(false),
        async || {
            polls.set(polls.get() + 1);
            if polls.get() == 1 {
                return Ok(None);
            }
            Ok(Some(Err(KmsError::ServerError(
                "peer left unbindable row".to_owned(),
            ))))
        },
    )
    .await
    .expect_err("waiter must fail closed when peer failed to bind")
    .to_string();
    assert!(error.contains("peer left unbindable row"), "{error}");
    assert_eq!(polls.get(), 2);

    // 3. Lock never released before deadline: fails closed with timeout error.
    let timeout_err = wait_and_bind(
        "bind-stored-objects",
        Duration::from_millis(20),
        Duration::from_millis(5),
        async || Ok(false),
        async || Ok(None),
    )
    .await
    .expect_err("stalled lock holder must time out")
    .to_string();
    assert!(
        timeout_err.contains("timed out") && timeout_err.contains("bind-stored-objects"),
        "{timeout_err}"
    );

    // 4. An acquired scan that runs longer than `max_wait` must never be cancelled mid-flight.
    wait_and_bind(
        "bind-stored-objects",
        Duration::from_millis(10),
        Duration::from_millis(5),
        async || Ok(false),
        async || {
            // Simulate a long active scan exceeding the peer-wait deadline once acquired.
            tokio::time::sleep(Duration::from_millis(25)).await;
            Ok(Some(Ok(())))
        },
    )
    .await?;
    Ok(())
}

/// A software KEK configured with `aes-gcm` stores rows as `IV ‖ ciphertext ‖ tag`, without
/// IV/Counter/Nonce: the layout releases up to 5.31 read (N-1 downgrade), while Get/Export
/// return the IV in the Key Wrapping Data (KMIP 2.1 §3.3).
#[tokio::test]
async fn test_software_kek_aes_gcm_keeps_embedded_iv_at_rest() -> KResult<()> {
    let first = https_clap_config();
    let sqlite_path = first.db.sqlite_path.clone();
    let kms = Box::pin(test_kms_with_config(first)).await?;
    let kek_owner = UserId::from("kek-owner");
    let kek_id = create_aes_key(&kms, &kek_owner).await?;
    let kek_bytes = unwrapped_key_bytes(&kms, &kek_id, &kek_owner).await?;
    drop(kms);

    let mut conf = https_clap_config();
    conf.db.sqlite_path = sqlite_path;
    conf.db.disable_unwrapped_cache = true;
    conf.key_encryption_key = Some(kek_id.clone());
    conf.key_encryption_key_wrapping_algorithm = Some("aes-gcm".to_owned());
    let kms = Box::pin(test_kms_with_config(conf)).await?;
    let owner = UserId::from(OWNER);
    let uid = create_aes_key(&kms, &owner).await?;
    assert_stored_wrapped_by_kek(&kms, &uid, &kek_id).await;

    let stored = stored_object(&kms, &uid).await?;
    let key_block = stored.key_block()?;
    let kwd = key_block
        .key_wrapping_data
        .as_ref()
        .expect("stored wrapped by the KEK");
    assert_eq!(kwd.iv_counter_nonce, None);
    assert_eq!(
        kwd.encryption_key_information
            .as_ref()
            .and_then(|info| info.cryptographic_parameters.as_ref())
            .and_then(|parameters| parameters.block_cipher_mode),
        Some(BlockCipherMode::GCM)
    );
    // the N-1 reader takes the first 12 bytes as the IV
    aes_gcm_decrypt(
        &general_purpose::STANDARD.encode(key_block.wrapped_key_bytes()?),
        &kek_bytes,
    )?;
    assert_eq!(unwrapped_key_bytes(&kms, &uid, &owner).await?.len(), 32);
    Ok(())
}
