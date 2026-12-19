//! `ckms` key distribution between two HSM slots (issue #1715).
//!
//! The ceremony is simulated by `kryoptic_provision_distribution_keks`, which provisions the
//! distribution KEK `HSM_DISTRIBUTION_KEK_ID` on both Kryoptic slots in a process of its own
//! before the KMS opens the tokens. Invoked by `mise run test:hsm:kryoptic`.

use std::{env, fs, path::PathBuf};

use cosmian_kms_cli_actions::reexport::cosmian_kms_client::reexport::cosmian_kms_client_utils::symmetric_utils::DataEncryptionAlgorithm;
use cosmian_logger::log_init;
use tempfile::TempDir;
use test_kms_server::start_test_kms_server_with_two_hsm_slots;
use uuid::Uuid;

use crate::{
    error::{CosmianError, result::CosmianResult},
    tests::{
        attributes::test_set_attribute::get_attributes,
        symmetric::{
            create_key::create_symmetric_key,
            encrypt_decrypt::{decrypt, encrypt},
        },
        utils::{force_save_kms_cli_config, run_ckms, run_ckms_expect_error},
    },
};

fn required_env(name: &str) -> CosmianResult<String> {
    env::var(name).map_err(|e| CosmianError::Default(format!("{name} must be set: {e}")))
}

fn required_slot(name: &str) -> CosmianResult<usize> {
    required_env(name)?
        .parse()
        .map_err(|e| CosmianError::Default(format!("{name} is not a slot id: {e}")))
}

/// Create a master key on slot 1, derive a key from it, ship it as a JSON TTLV file and import it
/// on both slots: data encrypted under the key on slot 1 decrypts under the key on slot 2.
#[tokio::test]
#[ignore = "Requires Kryoptic — invoked by mise run test:hsm:kryoptic"]
async fn test_ckms_hsm_key_distribution() -> CosmianResult<()> {
    log_init(None);
    assert_eq!(required_env("HSM_MODEL")?, "kryoptic");
    let kek_id = required_env("HSM_DISTRIBUTION_KEK_ID")?;
    let slot_1: usize = required_slot("HSM_SLOT_ID")?;
    let slot_2: usize = required_slot("HSM_SLOT_ID_2")?;
    let run = Uuid::new_v4().simple().to_string();

    let uid = |slot: usize, id: &str| format!("hsm::{slot}::{id}");

    let ctx = start_test_kms_server_with_two_hsm_slots()
        .await
        .map_err(|e| CosmianError::Default(format!("starting the server: {e}")))?;
    let (conf, _) = force_save_kms_cli_config(&ctx);

    // 1. a derive-only master key on slot 1
    let mk = create_symmetric_key(
        &conf,
        &[
            "--algorithm",
            "aes",
            "--number-of-bits",
            "256",
            "--sensitive",
            "true",
            "--key-usage",
            "derive-key",
            &uid(slot_1, &format!("mk-{run}")),
        ],
    )?;

    // 2. derive: the key stays wrapped under the distribution KEK
    let dk = format!("dk-{run}");
    let derive_args = |counter: &str| {
        vec![
            "derive-key".to_owned(),
            "--derivation-method".to_owned(),
            "nist800-108-c".to_owned(),
            "--key-id".to_owned(),
            mk.clone(),
            "--counter".to_owned(),
            counter.to_owned(),
            "--label".to_owned(),
            "payments".to_owned(),
            "--wrapping-key-id".to_owned(),
            uid(slot_1, &kek_id),
            "--derived-key-id".to_owned(),
            dk.clone(),
        ]
    };
    let derive = |args: Vec<String>| {
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        run_ckms(&conf, &args)
    };
    let stdout = derive(derive_args("42"))?;
    assert!(
        stdout.contains(&format!("Derived key ID: {dk}")),
        "unexpected output: {stdout}"
    );
    // the same (master key, label, counter, length, KEK) is the same key: refused, without naming
    // the existing key (the requester may not have access to it)
    let mut again = derive_args("42");
    again.retain(|a| a != &dk && a != "--derived-key-id");
    let args: Vec<&str> = again.iter().map(String::as_str).collect();
    let err = run_ckms_expect_error(&conf, &args)?;
    assert!(err.contains("already reserved"), "{err}");
    assert!(
        !err.contains(&dk),
        "the refusal must not name the existing key: {err}"
    );
    // the counter and the label are stored with the derived key
    let attributes = get_attributes(&conf, &dk)?.to_string();
    assert!(attributes.contains("derivation-counter"), "{attributes}");
    assert!(attributes.contains("derivation-label"), "{attributes}");

    // 3. the KMS never opens the blob: `export --unwrap` is refused, the stored export is not
    let tmp_dir = TempDir::new()?;
    let blob = tmp_dir.path().join("dk.json");
    let blob = blob.to_str().unwrap_or_default();
    run_ckms_expect_error(
        &conf,
        &[
            "sym",
            "keys",
            "export",
            "--key-id",
            &dk,
            "--key-format",
            "json-ttlv",
            "--unwrap",
            blob,
        ],
    )?;
    run_ckms(
        &conf,
        &[
            "sym",
            "keys",
            "export",
            "--key-id",
            &dk,
            "--key-format",
            "json-ttlv",
            blob,
        ],
    )?;

    // 4. import on both slots, unwrapping inside each HSM under its own copy of the KEK
    let mut hsm_keys = Vec::new();
    for slot in [slot_1, slot_2] {
        let target = uid(slot, &format!("dk-{run}"));
        run_ckms(
            &conf,
            &[
                "sym",
                "keys",
                "import",
                "--key-format",
                "json-ttlv",
                "--unwrap",
                "--unwrapping-key-id",
                &uid(slot, &kek_id),
                blob,
                &target,
            ],
        )?;
        hsm_keys.push(target);
    }

    // 5. same key on both HSMs
    let plain = PathBuf::from("../../../test_data/plain.txt");
    let encrypted = tmp_dir.path().join("plain.enc");
    let recovered = tmp_dir.path().join("plain.txt");
    let to_str = |p: &PathBuf| p.to_str().unwrap_or_default().to_owned();
    encrypt(
        &conf,
        &to_str(&plain),
        &hsm_keys[0],
        DataEncryptionAlgorithm::AesGcm,
        None,
        Some(&to_str(&encrypted)),
        None,
    )?;
    decrypt(
        &conf,
        &to_str(&encrypted),
        &hsm_keys[1],
        DataEncryptionAlgorithm::AesGcm,
        None,
        Some(&to_str(&recovered)),
        None,
    )?;
    assert_eq!(fs::read(&plain)?, fs::read(&recovered)?);
    Ok(())
}
