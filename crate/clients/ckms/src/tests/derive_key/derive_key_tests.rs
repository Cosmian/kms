use std::fs;

use clap::ValueEnum;
use cosmian_kms_cli_actions::{
    actions::{
        derive_key::DeriveKeyAction, mac::CHashingAlgorithm,
        secret_data::create_secret::CreateSecretDataAction,
    },
    reexport::cosmian_kms_client::{
        KmsClient,
        kmip_0::kmip_types::CryptographicUsageMask,
        kmip_2_1::{
            extra::VENDOR_ID_COSMIAN,
            kmip_attributes::Attributes,
            kmip_objects::ObjectType,
            kmip_operations::{Activate, Create, Get},
            kmip_types::{CryptographicAlgorithm, KeyFormatType},
        },
    },
};
use cosmian_logger::log_init;
use test_kms_server::start_default_test_kms_server;

use super::super::utils::{extract_uids::extract_uid, owner_config};
use crate::{
    config::CKMS_CONF_ENV,
    error::{CosmianError, result::CosmianResult},
    tests::{
        secret_data::create_secret::create_secret_data,
        symmetric::create_key::create_symmetric_key,
        utils::{ckms_bin, recover_cmd_logs, run_ckms, run_ckms_expect_error},
    },
};

const SUB_COMMAND: &str = "derive-key";

/// Run `ckms derive-key` via the CLI and return the derived key unique identifier
pub(crate) fn derive_key(cli_conf_path: &str, action: DeriveKeyAction) -> CosmianResult<String> {
    let mut cmd = ckms_bin();
    cmd.env(CKMS_CONF_ENV, cli_conf_path);

    // Build CLI args from the action
    let mut args: Vec<String> = vec![
        // Algorithm and length are explicit to avoid relying on defaults
        "--algorithm".to_owned(),
        action
            .algorithm
            .to_possible_value()
            .expect("possible value")
            .get_name()
            .to_owned(),
        "--length".to_owned(),
        action.cryptographic_length.to_string(),
        "--derivation-method".to_owned(),
        action.derivation_method.clone(),
        "--iteration-count".to_owned(),
        action.iteration_count.to_string(),
        "--digest-algorithm".to_owned(),
        action.digest_algorithm.to_string(),
    ];

    if let Some(salt) = action.salt {
        args.extend(vec!["--salt".to_owned(), salt]);
    }

    if let Some(k) = action.key_id {
        args.extend(vec!["--key-id".to_owned(), k]);
    }
    if let Some(pw) = action.password {
        args.extend(vec!["--password".to_owned(), pw]);
    }
    #[cfg(feature = "non-fips")]
    if action.x25519 {
        args.push("--x25519".to_owned());
    }
    #[cfg(feature = "non-fips")]
    if let Some(private_key_id) = action.private_key_id {
        args.extend(vec!["--private-key-id".to_owned(), private_key_id]);
    }
    #[cfg(feature = "non-fips")]
    if let Some(peer_public_key_id) = action.peer_public_key_id {
        args.extend(vec!["--peer-public-key-id".to_owned(), peer_public_key_id]);
    }
    if let Some(iv) = action.initialization_vector {
        args.extend(vec!["--initialization-vector".to_owned(), iv]);
    }
    if let Some(derived_id) = action.derived_key_id {
        args.extend(vec!["--derived-key-id".to_owned(), derived_id]);
    }
    if let Some(data) = action.info {
        args.extend(vec!["--derivation-data".to_owned(), data]);
    }
    if action.cmac {
        args.push("--cmac".to_owned());
    }
    if let Some(mode) = action.block_cipher_mode {
        args.extend(vec![
            "--block-cipher-mode".to_owned(),
            mode.to_possible_value()
                .expect("possible value")
                .get_name()
                .to_owned(),
        ]);
    }

    cmd.arg(SUB_COMMAND).args(args);

    let output = recover_cmd_logs(&mut cmd);
    if output.status.success() {
        let stdout = std::str::from_utf8(&output.stdout)?;
        // The label may appear mid-line (e.g., "... Derived key ID: <uid>")
        // Extract the substring starting at the label so extract_uid can match from line start
        if let Some(pos) = stdout.find("Derived key ID:") {
            let sliced = &stdout[pos..];
            if let Some(uid) = extract_uid(sliced, "Derived key ID") {
                return Ok(uid.to_owned());
            }
        }
        return Err(CosmianError::Default(
            "failed extracting the unique identifier".to_owned(),
        ));
    }

    Err(CosmianError::Default(
        std::str::from_utf8(&output.stderr)?.to_owned(),
    ))
}
/// Create a symmetric key that can be used for derivation using `KmsClient` directly
pub(crate) async fn create_derivable_symmetric_key_with_client(
    kms_client: &KmsClient,
    tags: Vec<String>,
    _key_id: Option<String>,
) -> CosmianResult<String> {
    let mut attributes = Attributes {
        cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
        cryptographic_length: Some(256),
        cryptographic_usage_mask: Some(
            CryptographicUsageMask::Encrypt
                | CryptographicUsageMask::Decrypt
                | CryptographicUsageMask::DeriveKey,
        ),
        key_format_type: Some(KeyFormatType::TransparentSymmetricKey),
        object_type: Some(ObjectType::SymmetricKey),
        ..Attributes::default()
    };

    // Set tags if provided
    if !tags.is_empty() {
        attributes
            .set_tags(VENDOR_ID_COSMIAN, tags)
            .map_err(|e| CosmianError::Default(format!("Failed to set tags: {e}")))?;
    }

    let request = Create {
        object_type: ObjectType::SymmetricKey,
        attributes,
        protection_storage_masks: None,
    };

    let response = kms_client
        .create(request)
        .await
        .map_err(|e| CosmianError::Default(format!("Failed to create symmetric key: {e}")))?;

    // Only an Active key can be used as a derivation base (KMIP 2.1 Table 207).
    kms_client
        .activate(Activate {
            unique_identifier: response.unique_identifier.clone(),
        })
        .await
        .map_err(|e| CosmianError::Default(format!("Failed to activate symmetric key: {e}")))?;

    Ok(response.unique_identifier.to_string())
}

#[tokio::test]
pub(crate) async fn test_derive_symmetric_key_pbkdf2() -> CosmianResult<()> {
    log_init(None);
    let ctx = start_default_test_kms_server().await;
    let kms_client = ctx.get_owner_client();
    let owner_client_conf_path = owner_config(ctx);

    // Create a base symmetric key for derivation
    let base_key_id = create_derivable_symmetric_key_with_client(
        &kms_client,
        vec!["test-derive-base".to_owned()],
        Some("test-base-symmetric-key".to_owned()),
    )
    .await?;

    // Test PBKDF2 derivation
    let derived_key_id = derive_key(
        &owner_client_conf_path,
        DeriveKeyAction {
            key_id: Some(base_key_id),
            salt: Some("0123456789abcdef0123456789abcdef".to_owned()),
            derived_key_id: Some("test-derived-symmetric-pbkdf2".to_owned()),
            ..Default::default()
        },
    )?;

    // The server honors the requested derived_key_id.
    assert_eq!(derived_key_id, "test-derived-symmetric-pbkdf2");
    Ok(())
}

#[tokio::test]
pub(crate) async fn test_derive_symmetric_key_hkdf() -> CosmianResult<()> {
    log_init(None);
    let ctx = start_default_test_kms_server().await;
    let kms_client = ctx.get_owner_client();
    let owner_client_conf_path = owner_config(ctx);

    // Create a base symmetric key for derivation
    let base_key_id = create_derivable_symmetric_key_with_client(
        &kms_client,
        vec!["test-derive-base".to_owned()],
        Some("test-base-symmetric-key-hkdf".to_owned()),
    )
    .await?;

    // Test HKDF derivation
    let derived_key_id = derive_key(
        &owner_client_conf_path,
        DeriveKeyAction {
            key_id: Some(base_key_id),
            derivation_method: "HKDF".to_owned(),
            salt: Some("fedcba9876543210".to_owned()),
            initialization_vector: Some("1122334455667788".to_owned()),
            cryptographic_length: 512,
            derived_key_id: Some("test-derived-symmetric-hkdf".to_owned()),
            ..Default::default()
        },
    )?;

    // Check that the server honored the requested derived key ID
    assert_eq!(derived_key_id, "test-derived-symmetric-hkdf");
    Ok(())
}

#[tokio::test]
pub(crate) async fn test_derive_symmetric_key_different_lengths() -> CosmianResult<()> {
    log_init(None);
    let ctx = start_default_test_kms_server().await;
    let kms_client = ctx.get_owner_client();
    let owner_client_conf_path = owner_config(ctx);

    // Create a base symmetric key for derivation
    let base_key_id = create_derivable_symmetric_key_with_client(
        &kms_client,
        vec!["test-derive-base".to_owned()],
        Some("test-base-symmetric-key-lengths".to_owned()),
    )
    .await?;

    // Test different key lengths
    let lengths = vec![128, 192, 256, 512];

    for length in lengths {
        let derived_key_id = derive_key(
            &owner_client_conf_path,
            DeriveKeyAction {
                key_id: Some(base_key_id.clone()),
                salt: Some("0123456789abcdef0123456789abcdef".to_owned()),
                cryptographic_length: length,
                derived_key_id: Some(format!("test-derived-symmetric-{length}-bits")),
                ..Default::default()
            },
        )?;

        // Check that the server honored the requested derived key ID
        assert_eq!(
            derived_key_id,
            format!("test-derived-symmetric-{length}-bits")
        );
    }

    Ok(())
}

#[tokio::test]
pub(crate) async fn test_derive_from_secret_data() -> CosmianResult<()> {
    log_init(None);
    let ctx = start_default_test_kms_server().await;
    let _kms_client = ctx.get_owner_client();
    let owner_client_conf_path = owner_config(ctx);

    // Create a secret data for derivation
    let secret_data_id = create_secret_data(
        &owner_client_conf_path,
        &CreateSecretDataAction {
            tags: vec!["test-secret".to_owned()],
            ..Default::default()
        },
    )?;

    // Derive a symmetric key from the secret data
    let derived_key_id = derive_key(
        &owner_client_conf_path,
        DeriveKeyAction {
            key_id: Some(secret_data_id),
            salt: Some("0123456789abcdef0123456789abcdef".to_owned()),
            derived_key_id: Some("test-derived-from-secret".to_owned()),
            ..Default::default()
        },
    )?;

    // Check that the server honored the requested derived key ID
    assert_eq!(derived_key_id, "test-derived-from-secret");

    Ok(())
}

#[tokio::test]
pub(crate) async fn test_derive_key_different_algorithms() -> CosmianResult<()> {
    log_init(None);
    let ctx = start_default_test_kms_server().await;
    let kms_client = ctx.get_owner_client();
    let owner_client_conf_path = owner_config(ctx);

    // Create a base symmetric key for derivation
    let base_key_id = create_derivable_symmetric_key_with_client(
        &kms_client,
        vec!["test-derive-base".to_owned()],
        Some("test-base-symmetric-key-algorithms".to_owned()),
    )
    .await?;

    // Test different derivation algorithms
    let algorithms = vec![
        ("PBKDF2", CHashingAlgorithm::SHA256),
        ("HKDF", CHashingAlgorithm::SHA256),
        ("PBKDF2", CHashingAlgorithm::SHA512),
    ];

    for (method, digest) in algorithms {
        let derived_key_id = derive_key(
            &owner_client_conf_path,
            DeriveKeyAction {
                key_id: Some(base_key_id.clone()),
                derivation_method: method.to_owned(),
                salt: Some("0123456789abcdef0123456789abcdef".to_owned()),
                digest_algorithm: digest,
                derived_key_id: Some(format!("test-derived-{method}-{digest:?}")),
                ..Default::default()
            },
        )?;

        // Check that the server honored the requested derived key ID
        assert_eq!(derived_key_id, format!("test-derived-{method}-{digest:?}"));
    }

    Ok(())
}

#[tokio::test]
pub(crate) async fn test_derive_key_from_password() -> CosmianResult<()> {
    log_init(None);
    let ctx = start_default_test_kms_server().await;
    let _kms_client = ctx.get_owner_client();
    let owner_client_conf_path = owner_config(ctx);

    // Test deriving from a password (UTF-8 string)
    let derived_key_id = derive_key(
        &owner_client_conf_path,
        DeriveKeyAction {
            password: Some("my-secure-password-123".to_owned()),
            salt: Some("0123456789abcdef0123456789abcdef".to_owned()),
            derived_key_id: Some("test-derived-from-password".to_owned()),
            ..Default::default()
        },
    )?;

    // Check that the server honored the requested derived key ID
    assert_eq!(derived_key_id, "test-derived-from-password");

    Ok(())
}

#[tokio::test]
pub(crate) async fn test_derive_key_from_unicode_password() -> CosmianResult<()> {
    log_init(None);
    let ctx = start_default_test_kms_server().await;
    let _kms_client = ctx.get_owner_client();
    let owner_client_conf_path = owner_config(ctx);

    // Test deriving from a Unicode password (UTF-8 string with special characters)
    let derived_key_id = derive_key(
        &owner_client_conf_path,
        DeriveKeyAction {
            password: Some("мой-пароль-🔐-密码-123".to_owned()), // my password
            derivation_method: "HKDF".to_owned(),
            salt: Some("fedcba9876543210".to_owned()),
            initialization_vector: Some("1122334455667788".to_owned()),
            digest_algorithm: CHashingAlgorithm::SHA512,
            cryptographic_length: 384,
            derived_key_id: Some("test-derived-from-unicode-password".to_owned()),
            ..Default::default()
        },
    )?;

    // Check that the server honored the requested derived key ID
    assert_eq!(derived_key_id, "test-derived-from-unicode-password");

    Ok(())
}

#[cfg(feature = "non-fips")]
#[tokio::test]
pub(crate) async fn test_derive_key_x25519() -> CosmianResult<()> {
    use crate::tests::{
        elliptic_curve::create_key_pair::create_ec_key_pair, utils::run_ckms_expect_error,
    };

    log_init(None);
    let ctx = start_default_test_kms_server().await;
    let owner_client_conf_path = owner_config(ctx);

    // Create two independent X25519 key pairs to simulate two parties.
    let (alice_private_key_id, _alice_public_key_id) =
        create_ec_key_pair(&owner_client_conf_path, "x25519", &[], false)?;
    let (_bob_private_key_id, bob_public_key_id) =
        create_ec_key_pair(&owner_client_conf_path, "x25519", &[], false)?;

    // Derive a shared secret from Alice's private key and Bob's public key.
    let derived_key_id = derive_key(
        &owner_client_conf_path,
        DeriveKeyAction {
            x25519: true,
            private_key_id: Some(alice_private_key_id.clone()),
            peer_public_key_id: Some(bob_public_key_id),
            derived_key_id: Some("test-derived-x25519-shared-secret".to_owned()),
            ..Default::default()
        },
    )?;

    assert_ne!(derived_key_id, "");
    // Unlike the symmetric path, asymmetric derivation honors the
    // client-supplied `--derived-key-id`.
    assert_eq!(derived_key_id, "test-derived-x25519-shared-secret");

    // Missing --peer-public-key-id must be rejected by clap ("requires").
    let stderr = run_ckms_expect_error(
        &owner_client_conf_path,
        &[
            "derive-key",
            "--x25519",
            "--private-key-id",
            &alice_private_key_id,
            "--algorithm",
            "aes",
            "--length",
            "256",
            "--digest-algorithm",
            "sha256",
        ],
    )?;
    assert!(
        stderr.contains("private-key-id") || stderr.contains("required"),
        "unexpected error: {stderr}"
    );

    Ok(())
}

/// Run `ckms derive-key --derivation-method nist800-108-c` and return the error message.
fn nist800_108c_error(cli_conf_path: &str, extra_args: &[&str]) -> CosmianResult<String> {
    let mut args = vec!["derive-key", "--derivation-method", "nist800-108-c"];
    args.extend_from_slice(extra_args);
    run_ckms_expect_error(cli_conf_path, &args)
}

#[tokio::test]
pub(crate) async fn test_derive_nist800_108c_argument_errors() -> CosmianResult<()> {
    log_init(None);
    let ctx = start_default_test_kms_server().await;
    let conf = owner_config(ctx);

    let err = nist800_108c_error(
        &conf,
        &["--counter", "1", "--wrapping-key-id", "hsm::a::1::k"],
    )?;
    assert!(err.contains("--key-id"), "{err}");

    let err = nist800_108c_error(
        &conf,
        &[
            "--key-id",
            "hsm::a::1::mk",
            "--wrapping-key-id",
            "hsm::a::1::k",
        ],
    )?;
    assert!(err.contains("--counter"), "{err}");

    let err = nist800_108c_error(&conf, &["--key-id", "hsm::a::1::mk", "--counter", "1"])?;
    assert!(err.contains("--wrapping-key-id"), "{err}");

    // the counter is a 32-bit unsigned integer
    let err = nist800_108c_error(
        &conf,
        &[
            "--key-id",
            "hsm::a::1::mk",
            "--counter",
            "4294967296",
            "--wrapping-key-id",
            "hsm::a::1::k",
        ],
    )?;
    assert!(err.contains("--counter"), "{err}");

    // at most 64 bytes of label
    let long_label = "x".repeat(65);
    let err = nist800_108c_error(
        &conf,
        &[
            "--key-id",
            "hsm::a::1::mk",
            "--counter",
            "1",
            "--label",
            &long_label,
            "--wrapping-key-id",
            "hsm::a::1::k",
        ],
    )?;
    assert!(err.contains("label"), "{err}");
    Ok(())
}

#[tokio::test]
pub(crate) async fn test_derive_hsm_flags_refused_without_nist800_108c() -> CosmianResult<()> {
    log_init(None);
    let ctx = start_default_test_kms_server().await;
    let conf = owner_config(ctx);
    for flag in [
        ["--counter", "1"],
        ["--label", "l"],
        ["--wrapping-key-id", "hsm::a::1::k"],
    ] {
        let err = run_ckms_expect_error(
            &conf,
            &[
                SUB_COMMAND,
                "--password",
                "pwd",
                "--derivation-method",
                "HKDF",
                "--salt",
                "0011",
                flag[0],
                flag[1],
            ],
        )?;
        assert!(
            err.contains("only used with --derivation-method NIST800-108-C"),
            "{err}"
        );
    }
    Ok(())
}

#[tokio::test]
pub(crate) async fn test_derive_nist800_108c_refuses_database_base_key() -> CosmianResult<()> {
    log_init(None);
    let ctx = start_default_test_kms_server().await;
    let kms_client = ctx.get_owner_client();
    let conf = owner_config(ctx);
    let base_key_id = create_derivable_symmetric_key_with_client(&kms_client, vec![], None).await?;

    let err = nist800_108c_error(
        &conf,
        &[
            "--key-id",
            &base_key_id,
            "--counter",
            "42",
            "--label",
            "payments",
            "--wrapping-key-id",
            "hsm::a::1::k",
        ],
    )?;
    assert!(err.contains("only supported for HSM base keys"), "{err}");
    Ok(())
}

#[tokio::test]
pub(crate) async fn test_sym_key_create_key_usage() -> CosmianResult<()> {
    log_init(None);
    let ctx = start_default_test_kms_server().await;
    let conf = owner_config(ctx);
    let derive = |key_id: &str| {
        run_ckms(
            &conf,
            &[
                "derive-key",
                "--key-id",
                key_id,
                "--salt",
                "0123456789abcdef0123456789abcdef",
            ],
        )
    };

    // a key restricted to `derive-key` can be derived from...
    let derivable = create_symmetric_key(&conf, &["--key-usage", "derive-key"])?;
    derive(&derivable)?;
    // ...a key restricted to `encrypt` cannot
    let encrypt_only = create_symmetric_key(&conf, &["--key-usage", "encrypt"])?;
    derive(&encrypt_only).unwrap_err();

    // the usage cannot be set on a key whose bytes are supplied
    let err = run_ckms_expect_error(
        &conf,
        &[
            "sym",
            "keys",
            "create",
            "--key-usage",
            "derive-key",
            "--bytes-b64",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        ],
    )?;
    assert!(err.contains("--bytes-b64"), "{err}");
    Ok(())
}

#[tokio::test]
pub(crate) async fn test_import_unwrapping_key_id_requires_unwrap() -> CosmianResult<()> {
    log_init(None);
    let ctx = start_default_test_kms_server().await;
    let conf = owner_config(ctx);
    let err = run_ckms_expect_error(
        &conf,
        &[
            "sym",
            "keys",
            "import",
            "--unwrapping-key-id",
            "hsm::a::1::k",
            "key.json",
        ],
    )?;
    assert!(err.contains("--unwrap"), "{err}");
    Ok(())
}

#[tokio::test]
pub(crate) async fn test_import_unwrapping_key_id_refused_on_unwrapped_key() -> CosmianResult<()> {
    log_init(None);
    let ctx = start_default_test_kms_server().await;
    let conf = owner_config(ctx);
    let key = create_symmetric_key(&conf, &[])?;
    let tmp_dir = tempfile::TempDir::new()?;
    let file = tmp_dir.path().join("plain.json");
    let file = file.to_string_lossy();
    run_ckms(
        &conf,
        &[
            "sym",
            "keys",
            "export",
            "--key-id",
            &key,
            "--key-format",
            "json-ttlv",
            "--unwrap",
            &file,
        ],
    )?;
    let err = run_ckms_expect_error(
        &conf,
        &[
            "sym",
            "keys",
            "import",
            "--unwrap",
            "--unwrapping-key-id",
            &key,
            &file,
        ],
    )?;
    assert!(err.contains("can only be set on a key wrapped"), "{err}");
    Ok(())
}

/// `--unwrapping-key-id` replaces the wrapping key named in the exported file: a key wrapped
/// under KEK1 is opened with another key holding the same bytes, and a key with other bytes
/// fails (without the option the file's own KEK1 would open it).
#[tokio::test]
pub(crate) async fn test_import_unwrapping_key_id_replaces_the_wrapping_key() -> CosmianResult<()> {
    log_init(None);
    let ctx = start_default_test_kms_server().await;
    let conf = owner_config(ctx);
    let kek = |bytes_b64: &str| create_symmetric_key(&conf, &["--bytes-b64", bytes_b64]);
    let kek_1 = kek("AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=")?;
    let same_bytes = kek("AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=")?;
    let other_bytes = kek("AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=")?;
    let wrapped_key = create_symmetric_key(&conf, &["--wrapping-key-id", &kek_1])?;

    let tmp_dir = tempfile::TempDir::new()?;
    // a default export of a key created with --wrapping-key-id stays wrapped: no plaintext
    let default_export = tmp_dir.path().join("default.json");
    let default_export = default_export.to_str().unwrap_or_default();
    run_ckms(
        &conf,
        &[
            "sym",
            "keys",
            "export",
            "--key-id",
            &wrapped_key,
            "--key-format",
            "json-ttlv",
            default_export,
        ],
    )?;
    // `KMS_HSM_KEK` (set in CI) makes the default server one with `default_unwrap_type`
    // covering symmetric keys, which unwraps on purpose: the check applies to the plain server.
    if std::env::var_os("KMS_HSM_KEK").is_none() {
        assert!(
            fs::read_to_string(default_export)?.contains("KeyWrappingData"),
            "a default export of a wrapped key must stay wrapped"
        );
    }
    let file = tmp_dir.path().join("wrapped.json");
    let file = file.to_str().unwrap_or_default();
    run_ckms(
        &conf,
        &[
            "sym",
            "keys",
            "export",
            "--key-id",
            &wrapped_key,
            "--key-format",
            "json-ttlv",
            // explicit, so the file is wrapped whatever the server does for a stored key
            "--wrap-key-id",
            &kek_1,
            file,
        ],
    )?;
    let import = |unwrapping_key: &str| {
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
                unwrapping_key,
                file,
            ],
        )
    };
    import(&same_bytes)?;
    import(&other_bytes).expect_err("a key with other bytes must not open the file");
    Ok(())
}

// ── NIST SP 800-108 in software, ENCRYPT and AWS Signature V4 (issue #1856) ────────────────

/// The key bytes of a derived key.
async fn key_bytes(kms_client: &KmsClient, uid: &str) -> CosmianResult<Vec<u8>> {
    let object = kms_client
        .get(Get::new(uid.into(), false, None, None))
        .await
        .map_err(|e| CosmianError::Default(e.to_string()))?
        .object;
    Ok(object.key_block()?.key_bytes()?.to_vec())
}

/// `-m nist800-108-c` with a database key and no HSM flag derives in software (HMAC with
/// --digest-algorithm, or CMAC-AES with --cmac); `-m nist800-108-f` too, with an IV; the
/// derivation data is required, and other data gives another key.
#[tokio::test]
pub(crate) async fn test_derive_nist800_108_software() -> CosmianResult<()> {
    log_init(None);
    let ctx = start_default_test_kms_server().await;
    let kms_client = ctx.get_owner_client();
    let conf = owner_config(ctx);
    let base_key_id = create_derivable_symmetric_key_with_client(&kms_client, vec![], None).await?;
    let derive = |method: &str, cmac: bool, iv: Option<&str>, data: Option<&str>| {
        derive_key(
            &conf,
            DeriveKeyAction {
                key_id: Some(base_key_id.clone()),
                derivation_method: method.to_owned(),
                cmac,
                initialization_vector: iv.map(ToOwned::to_owned),
                info: data.map(ToOwned::to_owned),
                ..Default::default()
            },
        )
    };
    let hmac = derive(
        "nist800-108-c",
        false,
        None,
        Some("6c6162656c00636f6e74657874"),
    )?;
    let cmac = derive(
        "nist800-108-c",
        true,
        None,
        Some("6c6162656c00636f6e74657874"),
    )?;
    let other = derive(
        "nist800-108-c",
        true,
        None,
        Some("6c6162656c00636f6e7465787f"),
    )?;
    let feedback = derive(
        "nist800-108-f",
        true,
        Some("000102030405060708090a0b0c0d0e0f"),
        Some("6c6162656c00636f6e74657874"),
    )?;
    let keys = [
        key_bytes(&kms_client, &hmac).await?,
        key_bytes(&kms_client, &cmac).await?,
        key_bytes(&kms_client, &other).await?,
        key_bytes(&kms_client, &feedback).await?,
    ];
    for (i, key) in keys.iter().enumerate() {
        assert_eq!(key.len(), 32);
        assert!(keys[i + 1..].iter().all(|k| k != key), "keys {i} repeats");
    }

    let err = derive("nist800-108-f", false, None, None).expect_err("no derivation data");
    assert!(err.to_string().contains("Derivation Data"), "{err}");
    let err = derive("nist800-108-x", false, None, Some("00")).expect_err("unknown method");
    assert!(
        err.to_string().contains("Unsupported derivation method"),
        "{err}"
    );
    Ok(())
}

/// The methods that are not approved KDFs are refused by a FIPS server.
#[cfg(not(feature = "non-fips"))]
#[tokio::test]
pub(crate) async fn test_derive_non_fips_methods_refused_in_fips() -> CosmianResult<()> {
    log_init(None);
    let ctx = start_default_test_kms_server().await;
    let kms_client = ctx.get_owner_client();
    let conf = owner_config(ctx);
    let base_key_id = create_derivable_symmetric_key_with_client(&kms_client, vec![], None).await?;
    for method in ["nist800-108-dpi", "encrypt", "aws-sigv4"] {
        let err = run_ckms_expect_error(
            &conf,
            &[
                "derive-key",
                "--key-id",
                &base_key_id,
                "-m",
                method,
                "--block-cipher-mode",
                "ecb",
                "--derivation-data",
                "00112233445566778899aabbccddeeff",
            ],
        )?;
        assert!(
            err.contains("Unsupported derivation method"),
            "{method}: {err}"
        );
    }
    Ok(())
}

/// `-m nist800-108-dpi`, `-m encrypt` (AES-ECB of one block, checked against OpenSSL) and
/// `-m aws-sigv4` (the AWS documentation signing key, from a --password secret).
#[cfg(feature = "non-fips")]
#[tokio::test]
pub(crate) async fn test_derive_dpi_encrypt_aws_sigv4() -> CosmianResult<()> {
    use cosmian_kms_cli_actions::reexport::cosmian_kms_client::reexport::cosmian_kms_client_utils::create_utils::DerivationBlockCipherMode;

    log_init(None);
    let ctx = start_default_test_kms_server().await;
    let kms_client = ctx.get_owner_client();
    let conf = owner_config(ctx);
    let base_key_id = create_derivable_symmetric_key_with_client(&kms_client, vec![], None).await?;

    let dpi = derive_key(
        &conf,
        DeriveKeyAction {
            key_id: Some(base_key_id.clone()),
            derivation_method: "nist800-108-dpi".to_owned(),
            info: Some("6c6162656c".to_owned()),
            ..Default::default()
        },
    )?;
    assert_eq!(key_bytes(&kms_client, &dpi).await?.len(), 32);

    let data = "00112233445566778899aabbccddeeff";
    let encrypt_with_iv = |mode: Option<DerivationBlockCipherMode>, iv: Option<&str>| {
        derive_key(
            &conf,
            DeriveKeyAction {
                key_id: Some(base_key_id.clone()),
                derivation_method: "encrypt".to_owned(),
                block_cipher_mode: mode,
                initialization_vector: iv.map(ToOwned::to_owned),
                info: Some(data.to_owned()),
                cryptographic_length: 128,
                ..Default::default()
            },
        )
    };
    let encrypt = |mode| encrypt_with_iv(mode, None);
    let derived = encrypt(Some(DerivationBlockCipherMode::Ecb))?;
    let base = key_bytes(&kms_client, &base_key_id).await?;
    let expected = openssl::symm::encrypt(
        openssl::symm::Cipher::aes_256_ecb(),
        &base,
        None,
        &hex::decode(data)?,
    )
    .map_err(|e| CosmianError::Default(e.to_string()))?;
    assert_eq!(key_bytes(&kms_client, &derived).await?, expected[..16]);
    let err = encrypt(None).expect_err("ENCRYPT without block cipher mode");
    assert!(err.to_string().contains("block cipher mode"), "{err}");

    // CBC with an IV: the first block of OpenSSL's (padded) AES-256-CBC output.
    let iv = "000102030405060708090a0b0c0d0e0f";
    let derived = encrypt_with_iv(Some(DerivationBlockCipherMode::Cbc), Some(iv))?;
    let expected = openssl::symm::encrypt(
        openssl::symm::Cipher::aes_256_cbc(),
        &base,
        Some(&hex::decode(iv)?),
        &hex::decode(data)?,
    )
    .map_err(|e| CosmianError::Default(e.to_string()))?;
    assert_eq!(key_bytes(&kms_client, &derived).await?, expected[..16]);
    let err = encrypt_with_iv(
        Some(DerivationBlockCipherMode::Cbc),
        Some("000102030405060708090a0b0c0d0e"),
    )
    .expect_err("ENCRYPT CBC with a 15-byte IV");
    assert!(err.to_string().contains("16-byte IV"), "{err}");

    let aws = derive_key(
        &conf,
        DeriveKeyAction {
            password: Some("wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY".to_owned()),
            derivation_method: "aws-sigv4".to_owned(),
            info: Some(hex::encode("20120215/us-east-1/iam")),
            ..Default::default()
        },
    )?;
    assert_eq!(
        hex::encode(key_bytes(&kms_client, &aws).await?),
        "f4780e2d9f65fa895f9c67b32ce1baf0b0d8a43505a000a1a9e090d414db404d"
    );
    Ok(())
}
