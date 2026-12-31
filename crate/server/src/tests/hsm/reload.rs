//! Reload of the HSM configuration against `SoftHSM2` (issue #1794): PIN change, slot added and
//! removed, admins changed, instance added, removed and added back, invalid configurations
//! refused, requests in flight, and one audit event per attempt.
//!
//! Needs three `SoftHSM2` tokens (`HSM_SLOT_ID`, `HSM_SLOT_ID_2`, `HSM_SLOT_ID_3`) with the PIN
//! `HSM_USER_PASSWORD`. It reconfigures the HSM shared by the test servers of its process, so it
//! runs alone (`tests::hsm::test_hsm_reload`).

use std::{future::Future, path::Path, pin::Pin, sync::Arc, time::Duration};

use cosmian_kms_access::audit::{AuditEvent, AuditResult};
use cosmian_kms_server_database::reexport::cosmian_kmip::{
    kmip_0::kmip_types::{BlockCipherMode, PaddingMethod},
    kmip_2_1::{
        kmip_operations::Encrypt,
        kmip_types::{CryptographicAlgorithm, CryptographicParameters, UniqueIdentifier},
    },
};
use futures::future::join_all;
use uuid::Uuid;

use crate::{
    config::{ClapConfig, HsmConfig},
    core::{
        KMS,
        kms::hsm_reload::{HSM_RELOAD_AUDIT_OPERATION, HsmConfigDiff, ReloadTrigger},
    },
    error::KmsError,
    middlewares::UserId,
    result::KResult,
    routes::{health::health_report, hsm_instance_statuses},
    tests::{
        hsm::{
            create_sym_key,
            test_helpers::{get_hsm_password, get_hsm_slot_id, hsm_cannot_generate_gcm_iv},
        },
        test_utils::{enable_file_audit, startup_checked_clap_config, test_kms_with_config},
    },
};

/// A PIN that no token accepts; it must never reach an error message or the audit trail.
const WRONG_PIN: &str = "wrong-pin-1794";
/// Another wrong PIN, not yet refused by the token.
const OTHER_WRONG_PIN: &str = "wrong-pin-1794-other";

fn slot_from_env(var: &str) -> KResult<usize> {
    std::env::var(var)
        .ok()
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| KmsError::Default(format!("set {var} to a SoftHSM2 slot id")))
}

struct Setup<'a> {
    audit_path: &'a Path,
    owner: &'a str,
}

impl Setup<'_> {
    /// The legacy `[hsm]` softhsm2 instance on `slots`, and a `[[hsm_instances]]` softhsm2
    /// instance (prefix `hsm::softhsm2`) on `extra_slot`.
    fn config(
        &self,
        slots: &[(usize, &str)],
        admins: &[&str],
        extra_slot: Option<(usize, &str)>,
    ) -> ClapConfig {
        let mut config = startup_checked_clap_config();
        enable_file_audit(&mut config, self.audit_path);
        config.hsm.hsm_model = "softhsm2".to_owned();
        config.hsm.hsm_admin = admins.iter().map(|a| (*a).to_owned()).collect();
        config.hsm.hsm_slot = slots.iter().map(|(slot, _)| *slot).collect();
        config.hsm.hsm_password = slots.iter().map(|(_, pin)| (*pin).to_owned()).collect();
        if let Some((slot, pin)) = extra_slot {
            config.hsm_instances = vec![HsmConfig {
                hsm_model: "softhsm2".to_owned(),
                hsm_admin: vec![self.owner.to_owned()],
                hsm_slot: vec![slot],
                hsm_password: vec![pin.to_owned()],
            }];
        }
        config
    }
}

/// Boxed: the future owns the whole (large) configuration.
fn reload(
    kms: &KMS,
    config: ClapConfig,
) -> Pin<Box<dyn Future<Output = KResult<HsmConfigDiff>> + '_>> {
    Box::pin(kms.reload_hsm_config(config, ReloadTrigger::Signal))
}

/// Encrypt in the HSM (AES-CBC: a FIPS `SoftHSM2` cannot generate a GCM IV).
async fn encrypt(kms: &KMS, user: &str, uid: &str) -> KResult<()> {
    let request = Encrypt {
        unique_identifier: Some(UniqueIdentifier::TextString(uid.to_owned())),
        cryptographic_parameters: Some(CryptographicParameters {
            cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
            block_cipher_mode: Some(BlockCipherMode::CBC),
            padding_method: Some(PaddingMethod::PKCS5),
            ..Default::default()
        }),
        data: Some(b"hot reload".to_vec().into()),
        ..Default::default()
    };
    kms.encrypt(request, &UserId::from(user)).await?;
    Ok(())
}

/// The HSM instances probed by `/health` and listed by `/hsm/status` (and the support bundle).
async fn reported_instances(kms: &Arc<KMS>) -> KResult<[Vec<String>; 2]> {
    let health = serde_json::to_value(health_report(kms).await)
        .map_err(|e| KmsError::Default(format!("health report: {e}")))?;
    let probed = health
        .pointer("/dependencies/hsm")
        .and_then(serde_json::Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|dep| dep.get("name").and_then(serde_json::Value::as_str))
        .map(str::to_owned)
        .collect();
    let listed = hsm_instance_statuses(&kms.hsm_runtime().instances)
        .into_iter()
        .map(|instance| instance.prefix)
        .collect();
    Ok([probed, listed])
}

#[expect(
    clippy::too_many_lines,
    reason = "one scenario walking through the reload cases"
)]
pub(super) async fn test_hsm_config_reload() -> KResult<()> {
    let pin = get_hsm_password()?;
    let s1 = get_hsm_slot_id()?;
    let s2 = slot_from_env("HSM_SLOT_ID_2")?;
    let s3 = slot_from_env("HSM_SLOT_ID_3")?;
    let owner = Uuid::new_v4().to_string();
    let dir = tempfile::tempdir()?;
    let audit_path = dir.path().join("audit.jsonl");
    let setup = Setup {
        audit_path: &audit_path,
        owner: &owner,
    };
    let s1_only = [(s1, pin.as_str())];
    let admins = [owner.as_str()];
    let mut attempts = 0;

    // Started with a wrong PIN: slot 1 refuses to log in.
    let kms = test_kms_with_config(setup.config(&[(s1, WRONG_PIN)], &admins, None)).await?;
    let k1 = format!("hsm::{s1}::{}", Uuid::new_v4());
    assert!(create_sym_key(&k1, &owner, &kms).await.is_err());

    // PIN change: the slot works without a restart.
    attempts += 1;
    let diff = reload(&kms, setup.config(&s1_only, &admins, None)).await?;
    assert_eq!(diff.changed.len(), 1, "{diff:?}");
    assert_eq!(diff.changed[0].pin_changed_slots, vec![s1]);
    create_sym_key(&k1, &owner, &kms).await?;
    encrypt(&kms, &owner, &k1).await?;

    // The same configuration again changes nothing.
    attempts += 1;
    assert!(
        reload(&kms, setup.config(&s1_only, &admins, None))
            .await?
            .is_empty()
    );
    encrypt(&kms, &owner, &k1).await?;

    // A refused PIN is reported without the PIN, and the previous one stays in force.
    attempts += 1;
    let err = reload(&kms, setup.config(&[(s1, WRONG_PIN)], &admins, None))
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains(&format!("slot {s1}")), "{err}");
    assert!(!err.contains(WRONG_PIN), "{err}");
    encrypt(&kms, &owner, &k1).await?;

    // The same refused PIN again is refused without a login, which would count against the
    // token's retry counter.
    attempts += 1;
    let err = reload(&kms, setup.config(&[(s1, WRONG_PIN)], &admins, None))
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("refused this PIN less than"), "{err}");
    encrypt(&kms, &owner, &k1).await?;

    // Slot added.
    let k2 = format!("hsm::{s2}::{}", Uuid::new_v4());
    assert!(create_sym_key(&k2, &owner, &kms).await.is_err());
    attempts += 1;
    let diff = reload(
        &kms,
        setup.config(&[(s1, pin.as_str()), (s2, pin.as_str())], &admins, None),
    )
    .await?;
    assert_eq!(diff.changed[0].slots_added, vec![s2]);
    let listed_slots: Vec<usize> = hsm_instance_statuses(&kms.hsm_runtime().instances)
        .iter()
        .flat_map(|instance| instance.slots.iter().map(|slot| slot.slot_id))
        .collect();
    assert!(listed_slots.contains(&s2), "{listed_slots:?}");
    create_sym_key(&k2, &owner, &kms).await?;
    encrypt(&kms, &owner, &k2).await?;

    // Requests in flight on slot 1 while a refused PIN change drains it, retires its sessions
    // and gives it back its PIN: the waiting requests continue on the restored slot.
    attempts += 1;
    let in_flight = join_all((0..32).map(|_| encrypt(&kms, &owner, &k1)));
    let (results, refused) = tokio::time::timeout(Duration::from_secs(120), async {
        tokio::join!(
            in_flight,
            reload(
                &kms,
                setup.config(&[(s1, OTHER_WRONG_PIN), (s2, pin.as_str())], &admins, None)
            )
        )
    })
    .await
    .map_err(|e| KmsError::Default(format!("in-flight requests or the reload hung: {e}")))?;
    let refused = refused.unwrap_err().to_string();
    assert!(refused.contains(&format!("slot {s1}")), "{refused}");
    for result in results {
        result?;
    }

    // Requests in flight on slot 2 while a reload adds an admin and removes slot 2: each either
    // ran before the drain or is refused cleanly afterwards, none hangs.
    attempts += 1;
    let in_flight = join_all((0..32).map(|_| encrypt(&kms, &owner, &k2)));
    let (results, diff) = tokio::time::timeout(Duration::from_secs(120), async {
        tokio::join!(
            in_flight,
            reload(&kms, setup.config(&s1_only, &[&owner, "auditor"], None))
        )
    })
    .await
    .map_err(|e| KmsError::Default(format!("in-flight requests or the reload hung: {e}")))?;
    let diff = diff?;
    assert!(diff.changed[0].admins_changed, "{diff:?}");
    assert_eq!(diff.changed[0].slots_removed, vec![s2]);
    for result in results {
        if let Err(e) = result {
            let e = e.to_string();
            assert!(
                e.contains("not accessible") || e.contains("reconfigured"),
                "{e}"
            );
        }
    }
    // Slot removed: its keys are out of reach.
    let err = encrypt(&kms, &owner, &k2).await.unwrap_err().to_string();
    assert!(err.contains("not accessible"), "{err}");

    // Admins changed: the owner is no longer an HSM admin, then is again.
    attempts += 2;
    reload(&kms, setup.config(&s1_only, &["someone-else"], None)).await?;
    assert!(encrypt(&kms, &owner, &k1).await.is_err());
    reload(&kms, setup.config(&s1_only, &admins, None)).await?;
    encrypt(&kms, &owner, &k1).await?;

    // An instance added, removed and added back: the PKCS#11 library stays loaded.
    let k3 = format!("hsm::softhsm2::{s3}::{}", Uuid::new_v4());
    attempts += 3;
    let diff = reload(
        &kms,
        setup.config(&s1_only, &admins, Some((s3, pin.as_str()))),
    )
    .await?;
    assert_eq!(diff.added, vec!["hsm::softhsm2".to_owned()]);
    let softhsm2 = "hsm::softhsm2".to_owned();
    let reported = reported_instances(&kms).await?;
    assert!(
        reported.iter().all(|listed| listed.contains(&softhsm2)),
        "{reported:?}"
    );
    create_sym_key(&k3, &owner, &kms).await?;
    let diff = reload(&kms, setup.config(&s1_only, &admins, None)).await?;
    assert_eq!(diff.removed, vec!["hsm::softhsm2".to_owned()]);
    let reported = reported_instances(&kms).await?;
    assert!(
        reported.iter().all(|listed| !listed.contains(&softhsm2)),
        "{reported:?}"
    );
    assert!(encrypt(&kms, &owner, &k3).await.is_err());
    reload(
        &kms,
        setup.config(&s1_only, &admins, Some((s3, pin.as_str()))),
    )
    .await?;
    encrypt(&kms, &owner, &k3).await?;
    encrypt(&kms, &owner, &k1).await?;

    // An invalid configuration is refused and the configuration in force is kept.
    attempts += 1;
    let mut unknown_model = setup.config(&s1_only, &admins, Some((s3, pin.as_str())));
    unknown_model.hsm_instances[0].hsm_model = "foo".to_owned();
    let err = reload(&kms, unknown_model).await.unwrap_err().to_string();
    assert!(err.contains("foo"), "{err}");
    assert_eq!(kms.hsm_runtime().instances.len(), 2);
    encrypt(&kms, &owner, &k1).await?;
    encrypt(&kms, &owner, &k3).await?;

    // Two instances on the same token: the second one cannot check its PIN (the first keeps the
    // token logged in), and removing it must not log the first one out.
    attempts += 2;
    let diff = reload(
        &kms,
        setup.config(&s1_only, &admins, Some((s1, pin.as_str()))),
    )
    .await?;
    assert_eq!(
        diff.pin_not_verified.get("hsm::softhsm2"),
        Some(&vec![s1]),
        "{diff:?}"
    );
    let k4 = format!("hsm::softhsm2::{s1}::{}", Uuid::new_v4());
    create_sym_key(&k4, &owner, &kms).await?;
    let diff = reload(&kms, setup.config(&s1_only, &admins, None)).await?;
    assert_eq!(diff.removed, vec!["hsm::softhsm2".to_owned()]);
    encrypt(&kms, &owner, &k1).await?;
    create_sym_key(&format!("hsm::{s1}::{}", Uuid::new_v4()), &owner, &kms).await?;

    // With a key encryption key in the HSM, a reload runs the startup wrapping checks again, and
    // a configuration dropping the slot of the key is refused before anything changes.
    let kek = format!("hsm::{s1}::{}", Uuid::new_v4());
    create_sym_key(&kek, &owner, &kms).await?;
    let with_kek = |slots: &[(usize, &str)]| {
        let mut config = setup.config(slots, &admins, None);
        // a second audit store must not write in the same file
        config.audit.audit_enable = false;
        config.key_encryption_key = Some(kek.clone());
        if hsm_cannot_generate_gcm_iv() {
            config.key_encryption_key_wrapping_algorithm = Some("aes-key-wrap-padding".to_owned());
        }
        config
    };
    let kek_kms = test_kms_with_config(with_kek(&s1_only)).await?;
    crate::core::wrapping::ensure_kek_wrapping(&kek_kms).await?;
    let diff = reload(
        &kek_kms,
        with_kek(&[(s1, pin.as_str()), (s2, pin.as_str())]),
    )
    .await?;
    assert_eq!(diff.changed[0].slots_added, vec![s2]);
    let err = reload(&kek_kms, with_kek(&[(s2, pin.as_str())]))
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("key_encryption_key"), "{err}");
    assert_eq!(kek_kms.hsm_runtime().instances[0].slot_passwords.len(), 2);

    // One audit event per attempt, never a PIN.
    let content = std::fs::read_to_string(&audit_path)?;
    assert!(!content.contains(WRONG_PIN));
    assert!(!content.contains(&pin));
    let events = content
        .lines()
        .map(serde_json::from_str::<AuditEvent>)
        .collect::<Result<Vec<_>, _>>()?
        .into_iter()
        .filter(|e| e.operation == HSM_RELOAD_AUDIT_OPERATION)
        .collect::<Vec<_>>();
    assert_eq!(events.len(), attempts, "{events:?}");
    let refused = events
        .iter()
        .filter(|e| matches!(e.result, AuditResult::Failure(_)))
        .count();
    assert_eq!(refused, 4);
    Ok(())
}
