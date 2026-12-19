//! Background signed (and optionally RFC 3161-timestamped) audit checkpoints.
//!
//! Enabled by `--audit-signing-key`. A checkpoint signs the committed chain head with a KMS
//! key and is itself appended to the chain as an `audit:checkpoint` event, so an attacker who
//! rewrites the log up to a checkpoint they cannot re-sign cannot forge its head. It does NOT
//! detect truncation back to an older checkpoint: the latest checkpoint (or its RFC 3161
//! token) must be exported or monitored off-host for that.

use std::{sync::Arc, time::Duration};

use cosmian_kms_access::audit::{
    AuditEventDraft, AuditResult, CHECKPOINT_OPERATION, CheckpointDetails, audit_now,
    checkpoint_message, timestamp_imprint,
};
use cosmian_kms_interfaces::UserId;
use cosmian_kms_server_database::reexport::{
    cosmian_kmip::{
        kmip_0::kmip_types::HashingAlgorithm,
        kmip_2_1::{
            kmip_operations::Sign,
            kmip_types::{CryptographicParameters, UniqueIdentifier},
        },
    },
    cosmian_kms_crypto::openssl::tsa,
};
use cosmian_logger::{debug, error};
use tokio::sync::oneshot;

use super::AuditStore;
use crate::{
    config::AuditCheckpointParams,
    core::KMS,
    error::KmsError,
    middlewares::{hardened_client_builder, read_body_capped},
    result::KResult,
};

/// `user` recorded on checkpoint events.
const CHECKPOINT_USER: &str = "system:audit-checkpoint";

/// Maximum size of a TSA response (a `TimeStampResp` is typically a few KiB).
const MAX_TSA_RESPONSE_BYTES: usize = 65_536;

/// How often the committed head is compared to the last checkpoint.
const POLL_INTERVAL: Duration = Duration::from_secs(1);

/// Writes a checkpoint every `every_events` new events, or every `every` when at least one
/// event is new, until `shutdown` fires. Failures are logged and retried after `every`.
pub(crate) async fn run_audit_checkpoints(kms: Arc<KMS>, mut shutdown: oneshot::Receiver<()>) {
    let (Some(store), Some(params)) =
        (kms.audit_store.clone(), kms.params.audit_checkpoint.clone())
    else {
        return;
    };
    let signer = UserId::from(kms.params.default_username.as_str());
    // Head id covered by the newest checkpoint written (-1: none), and how many rows after it
    // are not events to cover (the checkpoint row itself).
    let mut anchored = -1_i64;
    let mut own_rows = 0_i64;
    let mut last_attempt = tokio::time::Instant::now();
    let mut last_failed = false;
    let mut tick = tokio::time::interval(POLL_INTERVAL);

    loop {
        tokio::select! {
            _ = tick.tick() => {}
            _ = &mut shutdown => {
                debug!("[audit-checkpoint] shutdown signal received");
                return;
            }
        }
        let head = store.committed_head();
        let new_events = head.0.saturating_sub(anchored) - own_rows;
        if head.0 < 0
            || !checkpoint_due(
                new_events,
                params.every_events,
                last_attempt.elapsed(),
                params.every,
                last_failed,
            )
        {
            continue;
        }
        last_attempt = tokio::time::Instant::now();
        match write_checkpoint(&kms, &store, &params, &signer, head).await {
            Ok(()) => {
                anchored = head.0;
                own_rows = 1;
                last_failed = false;
            }
            Err(e) => {
                last_failed = true;
                error!(
                    "[audit-checkpoint] cannot write the checkpoint at id={}: {e}",
                    head.0
                );
            }
        }
    }
}

/// Whether a checkpoint should be attempted now: `new_events` rows are not covered yet, the
/// last attempt was `since_attempt` ago, and a failed attempt is only retried after `every`.
fn checkpoint_due(
    new_events: i64,
    every_events: u64,
    since_attempt: Duration,
    every: Duration,
    last_failed: bool,
) -> bool {
    if new_events <= 0 || (last_failed && since_attempt < every) {
        return false;
    }
    u64::try_from(new_events).unwrap_or(u64::MAX) >= every_events || since_attempt >= every
}

/// Signs `message` with the configured audit key (resolving keysets to the current
/// generation) and returns the concrete key UID and the signature.
async fn sign_message(
    kms: &KMS,
    params: &AuditCheckpointParams,
    signer: &UserId,
    message: Vec<u8>,
) -> KResult<(String, Vec<u8>)> {
    let sign_request = Sign {
        unique_identifier: Some(UniqueIdentifier::TextString(params.signing_key.clone())),
        cryptographic_parameters: Some(CryptographicParameters {
            hashing_algorithm: Some(HashingAlgorithm::SHA256),
            ..Default::default()
        }),
        data: Some(message.into()),
        ..Default::default()
    };
    let signed = kms.sign(sign_request, signer).await?;
    // The concrete key the server resolved: a keyset alias may point elsewhere after a re-key.
    let signing_key_uid = signed.unique_identifier.to_string();
    let signature = signed.signature_data.ok_or_else(|| {
        KmsError::ServerError("audit checkpoint: Sign returned no signature".to_owned())
    })?;
    Ok((signing_key_uid, signature))
}

/// Fails startup when the audit signing key cannot sign for the default user, instead of
/// logging an error forever while the operator believes the log is checkpointed.
///
/// # Errors
/// Returns an error if the Sign operation on `--audit-signing-key` fails.
pub(crate) async fn validate_signing_key(kms: &KMS, params: &AuditCheckpointParams) -> KResult<()> {
    let signer = UserId::from(kms.params.default_username.as_str());
    // A distinct message: the probe signature must never be valid as a checkpoint signature.
    sign_message(
        kms,
        params,
        &signer,
        b"cosmian-kms-audit-signing-key-probe".to_vec(),
    )
    .await
    .map(|_| ())
    .map_err(|e| {
        KmsError::ServerError(format!(
            "audit: the audit signing key {} cannot sign: {e}",
            params.signing_key
        ))
    })
}

/// Signs `head`, timestamps the signature when a TSA is configured, and appends the event.
async fn write_checkpoint(
    kms: &KMS,
    store: &AuditStore,
    params: &AuditCheckpointParams,
    signer: &UserId,
    (head_id, head_hash): (i64, [u8; 32]),
) -> KResult<()> {
    let (signing_key_uid, signature) =
        sign_message(kms, params, signer, checkpoint_message(head_id, &head_hash)).await?;

    let (timestamp_token, timestamp_error) = match params.tsa_url.as_deref() {
        None => (None, None),
        Some(url) => match request_timestamp(kms, url, &timestamp_imprint(&signature)).await {
            Ok(token) => (Some(hex::encode(token)), None),
            Err(e) => {
                error!("[audit-checkpoint] timestamp authority failure: {e}");
                (None, Some(e.to_string()))
            }
        },
    };

    let details = CheckpointDetails {
        version: 1,
        head_id,
        head_hash,
        signature,
        timestamp_token,
        timestamp_error,
    };
    let draft = AuditEventDraft {
        timestamp: audit_now(),
        operation: CHECKPOINT_OPERATION.to_owned(),
        user: CHECKPOINT_USER.to_owned(),
        object_uid: Some(signing_key_uid),
        algorithm: None,
        client_ip: None,
        result: AuditResult::Success,
        duration_ms: 0,
        request_id: None,
        details: Some(serde_json::to_string(&details)?),
    };
    if store.persist(vec![draft], true).await {
        Ok(())
    } else {
        Err(KmsError::ServerError(
            "audit checkpoint: the event could not be stored".to_owned(),
        ))
    }
}

/// Asks the TSA at `url` to timestamp `imprint` and returns the checked DER `TimeStampToken`.
async fn request_timestamp(kms: &KMS, url: &str, imprint: &[u8; 32]) -> KResult<Vec<u8>> {
    let tsa_error = |e: &dyn std::fmt::Display| KmsError::ServerError(format!("TSA {url}: {e}"));
    let mut nonce = [0_u8; 8];
    kms.rng.fill_bytes(&mut nonce).map_err(|e| tsa_error(&e))?;
    let request = tsa::request_der(imprint, &nonce).map_err(|e| tsa_error(&e))?;
    let response = hardened_client_builder(false)
        .build()
        .map_err(|e| tsa_error(&e))?
        .post(url)
        .header(reqwest::header::CONTENT_TYPE, "application/timestamp-query")
        .body(request.clone())
        .send()
        .await
        .and_then(reqwest::Response::error_for_status)
        .map_err(|e| tsa_error(&e))?;
    // A hostile TSA must not be able to stream an unbounded body into memory.
    let response = read_body_capped(response, MAX_TSA_RESPONSE_BYTES)
        .await
        .map_err(|e| tsa_error(&e))?;
    tsa::token_from_response(&response, &request).map_err(|e| tsa_error(&e))
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use cosmian_kms_access::audit::{
        AuditEvent, AuditEventDraft, AuditResult, CHECKPOINT_OPERATION, CheckpointDetails,
        audit_now, checkpoint_message,
    };
    use cosmian_kms_interfaces::UserId;
    use cosmian_kms_server_database::reexport::cosmian_kmip::{
        kmip_0::kmip_types::HashingAlgorithm,
        kmip_2_1::{
            extra::tagging::{EMPTY_TAGS, VENDOR_ID_COSMIAN},
            kmip_operations::SignatureVerify,
            kmip_types::{
                CryptographicAlgorithm, CryptographicParameters, RecommendedCurve,
                UniqueIdentifier, ValidityIndicator,
            },
            requests::{EcKeyUsage, create_ec_key_pair_request, create_pqc_key_pair_request},
        },
    };

    use super::write_checkpoint;
    use crate::{
        config::AuditCheckpointParams,
        tests::test_utils::{https_clap_config, test_kms_with_config},
    };

    fn draft(operation: &str) -> AuditEventDraft {
        AuditEventDraft {
            timestamp: audit_now(),
            operation: operation.to_owned(),
            user: "alice".to_owned(),
            object_uid: None,
            algorithm: None,
            client_ip: None,
            result: AuditResult::Success,
            duration_ms: 1,
            request_id: None,
            details: None,
        }
    }

    /// The checkpoint event anchors the committed head and its signature verifies under the
    /// public key of the signing key pair — and under no other head.
    #[tokio::test]
    async fn checkpoint_is_signed_and_anchors_the_committed_head() {
        let path =
            std::env::temp_dir().join(format!("kms_audit_checkpoint_{}.jsonl", std::process::id()));
        std::fs::remove_file(&path).ok();
        let mut config = https_clap_config();
        config.audit.audit_enable = true;
        config.audit.audit_channel_capacity = 128;
        config.audit.audit_max_backlog = 64;
        config.audit.file.audit_file_path = Some(path.clone());
        let kms = test_kms_with_config(config).await.unwrap();
        let user = UserId::from(kms.params.default_username.as_str());

        let pair = kms
            .create_key_pair(
                create_ec_key_pair_request(
                    VENDOR_ID_COSMIAN,
                    None,
                    EMPTY_TAGS,
                    RecommendedCurve::P256,
                    EcKeyUsage::Sign,
                    false,
                    None,
                )
                .unwrap(),
                &user,
            )
            .await
            .unwrap();
        let params = AuditCheckpointParams {
            signing_key: pair.private_key_unique_identifier.to_string(),
            every_events: 1,
            every: Duration::from_secs(1),
            tsa_url: None,
        };
        let store = kms.audit_store.clone().expect("audit is enabled");
        assert!(
            store
                .persist(vec![draft("Encrypt"), draft("Decrypt")], true)
                .await
        );

        write_checkpoint(&kms, &store, &params, &user, store.committed_head())
            .await
            .unwrap();

        let file = std::fs::File::open(&path).unwrap();
        let events: Vec<AuditEvent> = std::io::BufRead::lines(std::io::BufReader::new(file))
            .map(|line| serde_json::from_str(&line.unwrap()).unwrap())
            .collect();
        assert_eq!(events.len(), 3, "{events:?}");
        let checkpoint = &events[2];
        assert_eq!(checkpoint.operation, CHECKPOINT_OPERATION);
        let details: CheckpointDetails =
            serde_json::from_str(checkpoint.details.as_deref().unwrap()).unwrap();
        assert_eq!(
            (details.head_id, details.head_hash),
            (1, events[1].row_hash)
        );
        assert!(details.timestamp_token.is_none() && details.timestamp_error.is_none());

        let verify = |head_id: i64| {
            let kms = kms.clone();
            let user = user.clone();
            let request = SignatureVerify {
                unique_identifier: Some(UniqueIdentifier::TextString(
                    pair.public_key_unique_identifier.to_string(),
                )),
                cryptographic_parameters: Some(CryptographicParameters {
                    hashing_algorithm: Some(HashingAlgorithm::SHA256),
                    ..Default::default()
                }),
                data: Some(checkpoint_message(head_id, &details.head_hash)),
                signature_data: Some(details.signature.clone()),
                ..Default::default()
            };
            async move {
                kms.signature_verify(request, &user)
                    .await
                    .unwrap()
                    .validity_indicator
            }
        };
        assert_eq!(verify(1).await, Some(ValidityIndicator::Valid));
        assert_eq!(verify(0).await, Some(ValidityIndicator::Invalid));
        std::fs::remove_file(&path).ok();
    }

    /// An ML-DSA signing key signs the raw checkpoint message (no digest): the signature
    /// verifies for the anchored head and for no other.
    #[tokio::test]
    async fn checkpoint_is_signed_with_ml_dsa() {
        let path = std::env::temp_dir().join(format!(
            "kms_audit_checkpoint_mldsa_{}.jsonl",
            std::process::id()
        ));
        std::fs::remove_file(&path).ok();
        let mut config = https_clap_config();
        config.audit.audit_enable = true;
        config.audit.audit_channel_capacity = 128;
        config.audit.audit_max_backlog = 64;
        config.audit.file.audit_file_path = Some(path.clone());
        let kms = test_kms_with_config(config).await.unwrap();
        let user = UserId::from(kms.params.default_username.as_str());

        let pair = kms
            .create_key_pair(
                create_pqc_key_pair_request(
                    VENDOR_ID_COSMIAN,
                    EMPTY_TAGS,
                    CryptographicAlgorithm::MLDSA_65,
                    false,
                )
                .unwrap(),
                &user,
            )
            .await
            .unwrap();
        let params = AuditCheckpointParams {
            signing_key: pair.private_key_unique_identifier.to_string(),
            every_events: 1,
            every: Duration::from_secs(1),
            tsa_url: None,
        };
        let store = kms.audit_store.clone().expect("audit is enabled");
        assert!(
            store
                .persist(vec![draft("Encrypt"), draft("Decrypt")], true)
                .await
        );

        write_checkpoint(&kms, &store, &params, &user, store.committed_head())
            .await
            .unwrap();

        let events = read_events(&path);
        assert_eq!(events.len(), 3, "{events:?}");
        let details: CheckpointDetails =
            serde_json::from_str(events[2].details.as_deref().unwrap()).unwrap();
        assert_eq!(
            (details.head_id, details.head_hash),
            (1, events[1].row_hash)
        );

        let verify = |head_id: i64| {
            let kms = kms.clone();
            let user = user.clone();
            let request = SignatureVerify {
                unique_identifier: Some(UniqueIdentifier::TextString(
                    pair.public_key_unique_identifier.to_string(),
                )),
                cryptographic_parameters: None,
                data: Some(checkpoint_message(head_id, &details.head_hash)),
                signature_data: Some(details.signature.clone()),
                ..Default::default()
            };
            async move {
                kms.signature_verify(request, &user)
                    .await
                    .unwrap()
                    .validity_indicator
            }
        };
        assert_eq!(verify(1).await, Some(ValidityIndicator::Valid));
        assert_eq!(verify(0).await, Some(ValidityIndicator::Invalid));
        std::fs::remove_file(&path).ok();
    }

    /// Reads the audit file back as events, skipping a last line caught mid-append.
    fn read_events(path: &std::path::Path) -> Vec<AuditEvent> {
        std::io::BufRead::lines(std::io::BufReader::new(std::fs::File::open(path).unwrap()))
            .filter_map(|line| serde_json::from_str(&line.ok()?).ok())
            .collect()
    }

    #[test]
    fn checkpoint_due_decisions() {
        let every = Duration::from_secs(60);
        let due = |new_events, since, failed| {
            super::checkpoint_due(new_events, 100, since, every, failed)
        };
        let (soon, late) = (Duration::from_secs(1), Duration::from_secs(61));
        assert!(!due(0, late, false), "idle: nothing new");
        assert!(!due(5, soon, false), "few events, interval not elapsed");
        assert!(due(5, late, false), "interval elapsed with new events");
        assert!(due(100, soon, false), "event threshold reached");
        assert!(
            !due(100, soon, true),
            "a failed attempt waits for the interval"
        );
        assert!(
            due(100, late, true),
            "a failed attempt is retried after the interval"
        );
    }

    /// Polls the audit file until it holds `count` events (bounded, real time: the task
    /// ticks once a second).
    async fn wait_for_events(path: &std::path::Path, count: usize) -> Vec<AuditEvent> {
        for _ in 0..150 {
            let events = read_events(path);
            if events.len() >= count {
                return events;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!(
            "audit file never reached {count} events: {:?}",
            read_events(path)
        );
    }

    /// An event written after a checkpoint gets its own checkpoint, and an idle server does
    /// not keep checkpointing its own checkpoints.
    #[tokio::test]
    async fn task_covers_the_tail_then_stays_idle() {
        let path = std::env::temp_dir().join(format!(
            "kms_audit_checkpoint_task_{}.jsonl",
            std::process::id()
        ));
        std::fs::remove_file(&path).ok();
        let mut config = https_clap_config();
        config.audit.audit_enable = true;
        config.audit.audit_channel_capacity = 128;
        config.audit.audit_max_backlog = 64;
        config.audit.file.audit_file_path = Some(path.clone());
        config.audit.checkpoint.audit_signing_key = Some(r#"["audit-signing"]"#.to_owned());
        config.audit.checkpoint.audit_checkpoint_events = 1;
        config.audit.checkpoint.audit_checkpoint_seconds = 1;
        let kms = test_kms_with_config(config).await.unwrap();
        let user = UserId::from(kms.params.default_username.as_str());
        let pair = kms
            .create_key_pair(
                create_ec_key_pair_request(
                    VENDOR_ID_COSMIAN,
                    None,
                    ["audit-signing"],
                    RecommendedCurve::P256,
                    EcKeyUsage::Sign,
                    false,
                    None,
                )
                .unwrap(),
                &user,
            )
            .await
            .unwrap();
        let store = kms.audit_store.clone().expect("audit is enabled");
        assert!(
            store
                .persist(vec![draft("Encrypt"), draft("Decrypt")], true)
                .await
        );
        let (stop, shutdown) = tokio::sync::oneshot::channel();
        let details_of = |event: &AuditEvent| -> CheckpointDetails {
            assert_eq!(event.operation, CHECKPOINT_OPERATION);
            serde_json::from_str(event.details.as_deref().unwrap()).unwrap()
        };
        // The task's future is not `Send`, so it is driven next to the assertions.
        let assertions = async {
            let events = wait_for_events(&path, 3).await;
            assert_eq!(details_of(&events[2]).head_id, 1);
            assert_eq!(
                events[2].object_uid.as_deref(),
                Some(pair.private_key_unique_identifier.to_string().as_str())
            );

            // Id 2 is the checkpoint; the new event is id 3 and the next checkpoint anchors it.
            assert!(store.persist(vec![draft("Revoke")], true).await);
            let events = wait_for_events(&path, 5).await;
            assert_eq!(details_of(&events[4]).head_id, 3);

            // Idle: no checkpoint of a checkpoint.
            tokio::time::sleep(Duration::from_secs(3)).await;
            assert_eq!(read_events(&path).len(), 5);
            stop.send(()).unwrap();
        };
        tokio::join!(
            super::run_audit_checkpoints(kms.clone(), shutdown),
            assertions
        );
        std::fs::remove_file(&path).ok();
    }
}
