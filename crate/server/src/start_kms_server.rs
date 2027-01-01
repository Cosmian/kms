//! KMS server module responsible for starting and configuring the KMS server instance.
//!
//! This module provides functionality for:
//! - Starting HTTP/HTTPS KMS server
//! - Managing Google CSE RSA keypairs
//! - Handling socket server connections
//! - Configuring server authentication and TLS
//! - Setting up routes and middleware

use std::{
    collections::HashSet,
    path::PathBuf,
    sync::{Arc, mpsc},
};

use actix_cors::Cors;
use actix_files::Files;
use actix_web::{
    App, HttpRequest, HttpResponse, HttpServer, Scope,
    body::MessageBody,
    dev::{
        HttpServiceFactory, ServerHandle, ServiceFactory, ServiceRequest, ServiceResponse,
        Transform,
    },
    middleware::{Condition, DefaultHeaders, from_fn},
    web::{self, Data, JsonConfig, PayloadConfig},
};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD},
};
use cosmian_kms_server_database::reexport::{
    cosmian_kmip::kmip_2_1::{
        kmip_attributes::Attributes,
        kmip_data_structures::{KeyBlock, KeyMaterial, KeyValue},
        kmip_objects::{Object, ObjectType, PrivateKey, PublicKey},
        kmip_operations::GetAttributes,
        kmip_types::{KeyFormatType, LinkType, LinkedObjectIdentifier, UniqueIdentifier},
        requests::{create_rsa_key_pair_request, import_object_request},
    },
    cosmian_kms_crypto::{
        crypto::{
            password_derivation::{FIPS_MIN_SALT_SIZE, derive_key_from_password},
            secret::Secret,
        },
        openssl::kmip_private_key_to_openssl,
    },
};
use cosmian_logger::{debug, error, info, trace, warn};
use openssl::{
    hash::{Hasher, MessageDigest},
    ssl::SslAcceptorBuilder,
};
use tokio::{runtime::Handle, try_join};
use url::Url;
use zeroize::Zeroizing;

#[cfg(feature = "non-fips")]
use crate::routes::tokenize;
use crate::{
    config::{
        AuthVerifierConfig, AuthVerifierRuntimeConfig, IdpAuthConfig, OidcRuntimeConfig,
        ProxyParams, ServerParams, TlsParams, UnauthenticatedBind,
    },
    core::KMS,
    cron,
    error::KmsError,
    middlewares::{
        AuditMiddleware, AuthVerifier, AuthVerifierValidator, JwksManager, JwtConfig,
        LoginAsLimiter, SessionAuth, SpireTokenCache, UiSessionCookie, UserId,
        api_token_middleware, ensure_auth_middleware, extract_peer_certificate,
        hardened_client_builder, jwt_auth_middleware, otel_http_metrics_middleware,
        reject_forgeable_session_mutation, require_https_or_loopback, spire_token_middleware,
        tls_auth_fn, vault_token_optional_middleware,
    },
    result::{KResult, KResultHelper},
    routes::{
        access,
        aws_xks::{self, AWS_XKS_SERVICE_USER},
        azure_ekm, certificates, cli_archive_download, cli_archive_exists, cluster, cmc, cms, crl,
        csr, est, events, get_hsm_status, get_server_info, get_version,
        google_cse::{self, GoogleCseConfig},
        health, inventory, jose, jwks, key_disable,
        kmip::{self, handle_ttlv_bytes},
        kv, ms_dke, ocsp, reload_hsm_config, root_redirect, scep,
        spire::{
            auth_proxy::proxy_auth_request,
            pki::sign_intermediate,
            transit::{
                configure_transit_key, create_transit_key, create_transit_key_put,
                delete_transit_key, get_transit_key, list_transit_keys, sign_with_transit_key,
                sign_with_transit_key_put,
            },
            transit_encryption::{
                decrypt_with_transit_key, decrypt_with_transit_key_put, encrypt_with_transit_key,
                encrypt_with_transit_key_put, rotate_transit_key, rotate_transit_key_put,
            },
        },
        ssh, support_bundle, swagger, tsp,
        ui_auth::{configure_auth_routes, get_ui_config},
    },
    socket_server::{SocketServer, SocketServerParams},
    start_kms_server::google_cse::operations::GOOGLE_CSE_ID,
    tls_config::{TlsConfig, configure_client_cert_verification, create_base_openssl_acceptor},
};

/// Handles the creation or import of RSA keypair used for Google Client-Side Encryption (CSE).
///
/// This function ensures that the required RSA keypair exists in the KMS for Google CSE operations.
/// It either:
/// 1. Creates a new 4096-bit RSA keypair if no migration key is provided
/// 2. Imports an existing migration key if provided via configuration
///
/// The keypair is stored with the following identifiers:
/// - Private key: `{GOOGLE_CSE_ID}_rsa`
/// - Public key: `{GOOGLE_CSE_ID}_rsa_pk`
///
/// # Arguments
///
/// * `kms_server` - Reference to the KMS server instance
/// * `server_params` - Server configuration parameters including Google CSE settings
///
/// # Returns
///
/// Returns `Ok(())` if the keypair exists or was successfully created/imported.
/// Returns `Err(KmsError)` if any operation fails.
///
/// # Errors
///
///  * `KmsError::ServerError` if the keypair cannot be created/imported
///
/// # Note
///
/// This function is idempotent - if the keypair already exists, it will not create a new one.
pub async fn handle_google_cse_rsa_keypair(
    kms_server: &Arc<KMS>,
    server_params: &Arc<ServerParams>,
) -> KResult<()> {
    let uid_sk = format!("{GOOGLE_CSE_ID}_rsa");
    let uid_pk = format!("{GOOGLE_CSE_ID}_rsa_pk");

    // Fast path: if the private key already exists, we're done.
    if let Ok(resp) = kms_server
        .get_attributes(
            GetAttributes {
                unique_identifier: Some(UniqueIdentifier::TextString(uid_sk.clone())),
                attribute_reference: None,
            },
            &UserId::from(server_params.default_username.as_str()),
        )
        .await
        && resp.attributes.object_type == Some(ObjectType::PrivateKey)
    {
        info!("RSA Keypair for Google CSE already exists (pre-check).");
        return Ok(());
    }

    let response = if let Some(migration_key_pem) = &server_params.google_cse.migration_key {
        info!("Found Google CSE migration key, importing it.");
        import_cse_migration_key(
            kms_server,
            server_params,
            &uid_sk,
            &uid_pk,
            migration_key_pem,
        )
        .await
    } else {
        info!("No migration key found, creating new RSA keypair.");
        let create_request = create_rsa_key_pair_request::<Vec<String>>(
            server_params.vendor_identification.as_str(),
            Some(UniqueIdentifier::TextString(uid_sk.clone())),
            Vec::new(),
            4096,
            false,
            None,
        )?;
        kms_server
            .create_key_pair(
                create_request,
                &UserId::from(server_params.default_username.as_str()),
            )
            .await
            .map(|cr| {
                (
                    cr.private_key_unique_identifier,
                    cr.public_key_unique_identifier,
                )
            })
    };

    if let Err(e) = response {
        // If the error is due to a UNIQUE constraint, treat it as success (idempotent behavior).
        let err_str = format!("{e:?}");
        if err_str.contains("UNIQUE constraint failed") {
            info!(
                "RSA Keypair for Google CSE already exists (detected by UNIQUE constraint). Continuing without error."
            );
            return Ok(());
        }
        // We got an error (likely due to a duplicate). Treat existence as success by checking attributes.
        return match kms_server
            .get_attributes(
                GetAttributes {
                    unique_identifier: Some(UniqueIdentifier::TextString(uid_sk)),
                    attribute_reference: None,
                },
                &UserId::from(server_params.default_username.as_str()),
            )
            .await
        {
            Ok(resp) => {
                if resp.attributes.object_type == Some(ObjectType::PrivateKey) {
                    info!("RSA Keypair for Google CSE already exists.");
                    Ok(())
                } else {
                    Err(KmsError::CryptographicError(format!(
                        "Unexpected object type for Google CSE RSA keypair: {:?}",
                        resp.attributes.object_type
                    )))
                }
            }
            Err(eg) => {
                let msg = format!(
                    "RSA Keypair for Google CSE not found from existing DB ({eg:#?}), and there \
                     was an error trying to create it: {e:#?}"
                );
                error!("{}", &msg);
                Err(KmsError::ServerError(msg))
            }
        };
    }

    info!("RSA Keypair for Google CSE created.");

    Ok(())
}

/// Idempotent startup reconciliation for AWS XKS keys.
///
/// 1. For every AES-256 symmetric key owned by `default_username` (as `CreateKey` requires)
///    that already carries a direct, non-empty grant to
///    [`AWS_XKS_SERVICE_USER`], ensures the protected [`AWS_XKS_SYSTEM_TAG`] (`_aws_xks`) is
///    present without modifying or broadening its existing grants (preserving any operator
///    revocations on restricted keys).
/// 2. Inventories objects carrying the mutable legacy [`AWS_XKS_LEGACY_TAG`] (`aws-xks`) that
///    lack both `_aws_xks` and a direct `[aws-xks-service]` grant, logging them for explicit
///    operator confirmation rather than granting access automatically from a user-editable tag.
///
/// # Errors
///
/// Returns a [`KmsError`] if listing grants or legacy-tagged objects fails.
pub(crate) async fn migrate_aws_xks_key_access(kms_server: &Arc<KMS>) -> KResult<()> {
    use crate::routes::aws_xks::{
        AWS_XKS_LEGACY_TAG, AWS_XKS_SYSTEM_TAG, is_aes_256_symmetric_key, stamp_aws_xks_tag,
    };

    let default_username = kms_server.params.default_username.as_str();
    if default_username == AWS_XKS_SERVICE_USER {
        return Ok(());
    }

    let xks_service_user = UserId::from(AWS_XKS_SERVICE_USER);

    // 1. Backfill `_aws_xks` on AES-256 symmetric keys owned by `default_username` that already
    //    hold a direct `[aws-xks-service]` grant. Never alter ACLs or broaden partial grants.
    let granted_objects = kms_server
        .database
        .list_user_operations_granted(&xks_service_user)
        .await?;
    let mut stamped = 0_usize;
    for uid in granted_objects.into_keys() {
        let direct_ops = match kms_server
            .database
            .list_user_operations_on_object(&uid, &xks_service_user, true)
            .await
        {
            Ok(ops) => ops,
            Err(error) => {
                warn!("AWS XKS: skipping reconcile for key `{uid}` (grant check failed: {error})");
                continue;
            }
        };
        if direct_ops.is_empty() {
            continue;
        }
        let owm = match kms_server.database.retrieve_object(&uid).await {
            Ok(Some(owm)) => owm,
            Ok(None) => continue,
            Err(error) => {
                warn!(
                    "AWS XKS: skipping reconcile for key `{uid}` (object lookup failed: {error})"
                );
                continue;
            }
        };
        if owm.owner() != default_username || !is_aes_256_symmetric_key(&owm) {
            continue;
        }
        match stamp_aws_xks_tag(kms_server, &uid).await {
            Ok(true) => stamped += 1,
            Ok(false) => {}
            Err(error) => {
                warn!("AWS XKS: failed to backfill `{AWS_XKS_SYSTEM_TAG}` on key `{uid}`: {error}");
            }
        }
    }
    if stamped > 0 {
        info!(
            "AWS XKS: backfilled `{AWS_XKS_SYSTEM_TAG}` on {stamped} existing key(s) already \
             granted to `{AWS_XKS_SERVICE_USER}`"
        );
    }

    // 2. Report un-granted legacy `aws-xks`-tagged objects for operator confirmation without
    //    automatically modifying ACLs from a mutable user tag.
    let legacy_tags = HashSet::from([AWS_XKS_LEGACY_TAG.to_owned()]);
    let legacy_uids = kms_server.database.list_uids_for_tags(&legacy_tags).await?;
    let mut unconfirmed_uids = Vec::new();
    for uid in legacy_uids {
        let tags = match kms_server.database.retrieve_tags(&uid).await {
            Ok(tags) => tags,
            Err(error) => {
                warn!("AWS XKS: cannot read the tags of legacy-tagged key `{uid}`: {error}");
                continue;
            }
        };
        if tags.contains(AWS_XKS_SYSTEM_TAG) {
            continue;
        }
        let direct_ops = match kms_server
            .database
            .list_user_operations_on_object(&uid, &xks_service_user, true)
            .await
        {
            Ok(ops) => ops,
            Err(error) => {
                warn!("AWS XKS: cannot read the grants of legacy-tagged key `{uid}`: {error}");
                continue;
            }
        };
        if direct_ops.is_empty() {
            unconfirmed_uids.push(uid);
        }
    }
    if !unconfirmed_uids.is_empty() {
        unconfirmed_uids.sort();
        warn!(
            "AWS XKS: found {} object(s) with mutable legacy tag `{AWS_XKS_LEGACY_TAG}` and no \
             direct `{AWS_XKS_SERVICE_USER}` grant ({}); no ACLs were changed automatically. \
             Verify provenance and grant `{AWS_XKS_SERVICE_USER}` explicitly if any UID is a \
             genuine legacy XKS key.",
            unconfirmed_uids.len(),
            unconfirmed_uids.join(", ")
        );
    }

    Ok(())
}

fn validate_aws_xks_reserved_identity_config(server_params: &ServerParams) -> KResult<()> {
    if server_params.aws_xks_params.is_none() {
        return Ok(());
    }

    if server_params.default_username == AWS_XKS_SERVICE_USER {
        return Err(KmsError::ServerError(format!(
            "AWS XKS is enabled: `default_username` must not equal the reserved AWS XKS service \
             identity `{AWS_XKS_SERVICE_USER}`"
        )));
    }

    if server_params
        .crypto_officer
        .users
        .iter()
        .any(|username| username == AWS_XKS_SERVICE_USER)
    {
        return Err(KmsError::ServerError(format!(
            "AWS XKS is enabled: `crypto_officer.users` must not contain the reserved AWS XKS \
             service identity `{AWS_XKS_SERVICE_USER}`"
        )));
    }

    // AWS never calls back into the XKS proxy to list, rotate, revoke, or destroy key
    // material (the XKS proxy API spec only defines GetKeyMetadata/Encrypt/Decrypt/
    // GetHealthStatus) — lifecycle management of XKS keys is entirely this operator's
    // responsibility, exercised with the API token as `default_username`
    // (never as the reserved, unreachable-by-design `AWS_XKS_SERVICE_USER`). Warn loudly
    // when no Crypto Officer is configured, since that is the intended identity for this
    // responsibility and an empty list very likely means no one can currently reach these
    // keys through `ckms`/the Web UI.
    if server_params.crypto_officer.users.is_empty() {
        warn!(
            "AWS XKS is enabled but `crypto_officer.users` is empty: no Crypto Officer is \
             configured to monitor, rotate, revoke, or destroy XKS keys. AWS never triggers \
             these operations on your behalf — configure a Crypto Officer and use the API \
             token to manage XKS keys as `default_username`. External TLS/JWT identities must \
             differ from `default_username`. See crate/server/src/routes/aws_xks/README.md."
        );
    }

    Ok(())
}

/// Imports an existing Google CSE migration key pair into the KMS.
///
/// This function handles the import of an existing RSA private key in PEM format
/// and generates its corresponding public key. Both keys are then imported into
/// the KMS with proper linkage between them.
///
/// # Arguments
///
/// * `kms_server` - A reference-counted pointer to the KMS instance that will store the keys
/// * `server_params` - A reference-counted pointer to server configuration parameters
/// * `uid_sk` - The unique identifier string to assign to the private key
/// * `uid_pk` - The unique identifier string to assign to the public key
/// * `migration_key_pem` - The PEM-encoded private key string to import
///
/// # Returns
///
/// Returns a tuple of `(UniqueIdentifier, UniqueIdentifier)` containing the unique
/// identifiers for the imported private and public keys respectively.
///
/// # Errors
///
/// Returns a `KmsError` if:
/// * The PEM key cannot be parsed
/// * Key conversion between formats fails
/// * Key import operations fail
/// * Key linkage operations fail
async fn import_cse_migration_key(
    kms_server: &Arc<KMS>,
    server_params: &Arc<ServerParams>,
    uid_sk: &str,
    uid_pk: &str,
    migration_key_pem: &str,
) -> Result<(UniqueIdentifier, UniqueIdentifier), KmsError> {
    let key_bytes = x509_parser::pem::parse_x509_pem(migration_key_pem.as_bytes())
        .map_err(|e| {
            KmsError::CryptographicError(format!("Error parsing google_cse_migration PEM key: {e}"))
        })?
        .1
        .contents;

    // Build PrivateKey object
    let object_sk = Object::PrivateKey(PrivateKey {
        key_block: KeyBlock {
            key_format_type: KeyFormatType::PKCS8,
            key_compression_type: None,
            key_value: Some(KeyValue::Structure {
                key_material: KeyMaterial::ByteString(key_bytes.into()),
                attributes: Some(Box::new(Attributes::default())),
            }),
            cryptographic_algorithm: None,
            cryptographic_length: None,
            key_wrapping_data: None,
        },
    });

    let mut import_attributes_sk = object_sk.attributes().cloned().unwrap_or_default();
    import_attributes_sk.set_link(
        LinkType::PublicKeyLink,
        LinkedObjectIdentifier::TextString(uid_pk.to_owned()),
    );

    // Generate matching public key
    let openssl_sk = kmip_private_key_to_openssl(&object_sk)?;
    let openssl_pk_bytes = openssl_sk.public_key_to_der()?;

    let object_pk = Object::PublicKey(PublicKey {
        key_block: KeyBlock {
            key_format_type: KeyFormatType::PKCS8,
            key_compression_type: None,
            key_value: Some(KeyValue::Structure {
                key_material: KeyMaterial::ByteString(openssl_pk_bytes.into()),
                attributes: Some(Box::new(Attributes::default())),
            }),
            cryptographic_algorithm: None,
            cryptographic_length: None,
            key_wrapping_data: None,
        },
    });

    let mut import_attributes_pk = object_pk.attributes().cloned().unwrap_or_default();
    import_attributes_pk.set_link(
        LinkType::PrivateKeyLink,
        LinkedObjectIdentifier::TextString(uid_sk.to_owned()),
    );

    // Import PrivateKey
    let default_user = UserId::from(server_params.default_username.as_str());
    let import_sk_fut = {
        let import_request_sk = import_object_request::<Vec<String>>(
            server_params.vendor_identification.as_str(),
            Some(uid_sk.to_owned()),
            object_sk,
            Some(import_attributes_sk),
            false,
            false,
            vec![],
        )?;
        kms_server.import(import_request_sk, &default_user)
    };
    let import_pk_fut = {
        // Import PublicKey
        let import_request_pk = import_object_request::<Vec<String>>(
            server_params.vendor_identification.as_str(),
            Some(uid_pk.to_owned()),
            object_pk,
            Some(import_attributes_pk),
            false,
            false,
            vec![],
        )?;
        kms_server.import(import_request_pk, &default_user)
    };

    try_join!(import_sk_fut, import_pk_fut)
        .map(|(resp_sk, resp_pk)| (resp_sk.unique_identifier, resp_pk.unique_identifier))
}

/// Starts the Key Management System (KMS) server based on the provided configuration.
///
/// The server is started using one of three methods:
/// 1. Plain HTTP,
/// 2. HTTPS with PKCS#12,
///
/// The method used depends on the server settings specified in the `ServerParams` instance provided.
///
/// # Arguments
///
/// * `server_params` - An instance of `ServerParams` containing the server's settings.
/// * `kms_server_handle_tx` - An optional sender channel of type `mpsc::Sender<ServerHandle>` that can be used to manage server state.
/// * `pre_bound_http_listener` - An optional pre-bound TCP listener for the HTTP port.
///   When provided, the server uses [`HttpServer::listen()`] / [`HttpServer::listen_openssl()`]
///   instead of [`HttpServer::bind()`], which eliminates the TOCTOU race that occurs between
///   probing a free port and re-binding it later. Tests pass a listener from
///   `allocate_dynamic_port`; production callers pass `None`. A pre-bound listener also raises
///   the HTTP client request (header) timeout from 10 s to 60 s for queued test clients.
/// * `pre_bound_socket_listener` - An optional pre-bound TCP listener for the KMIP socket
///   server (only meaningful when `socket_server_start` is enabled). Same TOCTOU rationale
///   as `pre_bound_http_listener`; production callers pass `None`.
///
/// # Errors
///
/// This function will return an error if any server starting methods fail.
pub async fn start_kms_server(
    server_params: Arc<ServerParams>,
    kms_server_handle_tx: Option<mpsc::Sender<ServerHandle>>,
    pre_bound_http_listener: Option<std::net::TcpListener>,
    pre_bound_socket_listener: Option<std::net::TcpListener>,
) -> KResult<()> {
    // OpenSSL is loaded now, so that tests can use the correct provider(s)

    // For an explanation of OpenSSL providers, see
    //  https://docs.openssl.org/3.1/man7/crypto/#openssl-providers

    // First: a `SIGHUP` (HSM configuration reload) sent while the server starts must not kill it.
    let hangups = crate::core::kms::hsm_reload::listen_for_sighup();

    // Load the appropriate OpenSSL provider based on FIPS mode and OpenSSL version
    crate::openssl_providers::init_openssl_providers()
        .context("OpenSSL: unable to load the required provider")?;

    // Refuse a bad configuration before the database is migrated.
    check_startup_params(&server_params)?;

    // Instantiate KMS
    let kms_server = Arc::new(
        KMS::instantiate(server_params.clone())
            .await
            .context("start KMS server: failed instantiating the server")?,
    );
    crate::core::wrapping::ensure_kek_wrapping(&kms_server)
        .await
        .context("start KMS server: key_encryption_key wrapping check")?;
    crate::core::wrapping::ensure_hsm_transport_key(&kms_server)
        .await
        .context("start KMS server: hsm_transport_key check")?;
    crate::core::wrapping::migrate_from_previous_kek(&kms_server)
        .await
        .context(
            "start KMS server: migrating stored objects from the previous key_encryption_key",
        )?;
    crate::core::wrapping::bind_stored_objects(&kms_server)
        .await
        .context("start KMS server: binding stored objects to their database row")?;
    crate::core::wrapping::rewrap_with_rsa_aes_key_wrap(&kms_server)
        .await
        .context("start KMS server: re-wrapping stored objects with rsa-aes-key-wrap")?;
    crate::core::events::start(&kms_server);

    let cluster_heartbeat_shutdown_tx = cron::spawn_cluster_heartbeat_cron(kms_server.clone());

    // Spawn background metrics cron thread and retain shutdown signal
    let metrics_shutdown_tx = if kms_server.metrics.is_some() {
        Some(cron::spawn_metrics_cron(kms_server.clone()))
    } else {
        None
    };

    // Spawn background auto-rotation cron thread and retain shutdown signal
    let auto_rotation_shutdown_tx = if kms_server.params.auto_rotation_check_interval_secs > 0 {
        Some(cron::spawn_auto_rotation_cron(kms_server.clone()))
    } else {
        None
    };

    // Spawn the expiry alert cron thread (WARN log per object about to expire).
    let expiry_alert_shutdown_tx = if kms_server.params.expiry_alert_check_interval_secs > 0 {
        Some(cron::spawn_expiry_alert_cron(kms_server.clone()))
    } else {
        None
    };

    // Background signed audit checkpoints (only with `--audit-signing-key`).
    let audit_checkpoint_shutdown_tx =
        if let Some(checkpoint) = kms_server.params.audit_checkpoint.as_ref() {
            crate::core::audit::validate_signing_key(&kms_server, checkpoint)
                .await
                .context("start KMS server: audit signing key")?;
            Some(cron::spawn_audit_checkpoint_cron(kms_server.clone()))
        } else {
            None
        };

    // Spawn background CRL refresh cron thread and retain shutdown signal.
    // Only spawned when kms_public_url is set (CDP endpoint is active) and
    // crl_refresh_check_hours > 0.
    let crl_refresh_shutdown_tx = if kms_server.params.kms_public_url.is_some()
        && kms_server.params.crl_refresh_check_hours > 0
    {
        Some(cron::spawn_crl_refresh_cron(kms_server.clone()))
    } else {
        None
    };

    // Spawn background KV TTL-expiry cron thread and retain shutdown signal.
    let kv_ttl_shutdown_tx =
        if kms_server.params.kv.enabled && kms_server.params.kv.ttl_check_interval_secs > 0 {
            Some(cron::spawn_kv_ttl_cron(
                kms_server.clone(),
                kms_server.params.kv.ttl_check_interval_secs,
            ))
        } else {
            None
        };

    // Spawn the certificate expiry scan (needs `--events-enable`) and retain shutdown signal.
    let certificate_expiry_shutdown_tx = kms_server
        .params
        .events
        .as_ref()
        .map(|events| events.certificate_expiry_scan_interval)
        .filter(|interval| !interval.is_zero())
        .map(|interval| cron::spawn_certificate_expiry_cron(kms_server.clone(), interval));

    // Handle Google RSA Keypair for CSE Kacls migration
    if server_params.google_cse.enable {
        handle_google_cse_rsa_keypair(&kms_server, &server_params)
            .await
            .context("start KMS server: failed managing Google CSE RSA Keypair")?;
    }

    // Handle sockets
    let ss_command_tx = if server_params.start_socket_server {
        let (tx, rx) = mpsc::channel::<KResult<()>>();
        // Start the socket server
        start_socket_server(&kms_server, rx, pre_bound_socket_listener)?;
        Some(tx)
    } else {
        None
    };

    // Log the server configuration
    info!("KMS Server configuration: {server_params:#?}");
    // SIGHUP (Unix) reloads the HSM configuration while the HTTP server runs. The reload runs in
    // this task, next to the server, not in a spawned one: its database and HSM futures are not
    // `Send`.
    let res = tokio::select! {
        res = start_http_kms_server(
            kms_server.clone(),
            kms_server_handle_tx,
            pre_bound_http_listener,
        ) => res,
        () = crate::core::kms::hsm_reload::reload_hsm_config_on_sighup(&kms_server, hangups) => Ok(()),
    };
    let _ = cluster_heartbeat_shutdown_tx.send(());
    // Signal the metrics cron thread to stop
    if let Some(tx) = metrics_shutdown_tx {
        let _ = tx.send(());
    }
    if let Some(tx) = audit_checkpoint_shutdown_tx {
        let _ = tx.send(());
    }
    // Signal the auto-rotation cron thread to stop
    if let Some(tx) = auto_rotation_shutdown_tx {
        let _ = tx.send(());
    }
    // Signal the expiry alert cron thread to stop
    if let Some(tx) = expiry_alert_shutdown_tx {
        let _ = tx.send(());
    }
    // Signal the CRL refresh cron thread to stop
    if let Some(tx) = crl_refresh_shutdown_tx {
        let _ = tx.send(());
    }
    // Signal the KV TTL-expiry cron thread to stop
    if let Some(tx) = kv_ttl_shutdown_tx {
        let _ = tx.send(());
    }
    if let Some(tx) = certificate_expiry_shutdown_tx {
        let _ = tx.send(());
    }
    if let Some(ss_command_tx) = ss_command_tx {
        // Send a shutdown command to the socket server
        ss_command_tx
            .send(Ok(()))
            .context("start KMS server: failed sending shutdown command to socket server")?;
    }
    res
}

/// Start a socket server that will handle TTLV bytes
///
/// # Arguments
/// * `server_params` - An instance of `ServerParams` containing the server's settings.
/// * `pre_bound_socket_listener` - An optional pre-bound TCP listener for the socket server.
///   When provided, avoids the TOCTOU race between probing a free port and re-binding it
///   later. Tests pass a listener allocated up front; production callers pass `None`.
///
/// # Errors
/// This function returns an error if:
/// - The socket server cannot be instantiated or started
/// - The server fails to run
///
/// # Returns
/// * `Ok(())` once the socket server is listening. Its task is kept in `KMS::socket_server_task`
///   so that `GET /health` can report when it ends.
fn start_socket_server(
    kms_server: &Arc<KMS>,
    command_receiver: mpsc::Receiver<KResult<()>>,
    pre_bound_socket_listener: Option<std::net::TcpListener>,
) -> KResult<()> {
    // Start the socket server
    let socket_server =
        SocketServer::instantiate(&SocketServerParams::try_from(kms_server.params.as_ref())?)?;
    let tokio_handle = Handle::current();
    let socket_server_handle = socket_server.start_threaded(
        kms_server.clone(),
        move |username, client_ip, request, kms_server| {
            trace!("request: {username} ({} bytes)", request.len());
            // Handle the TTLV bytes received from the socket server
            // tokio: run async code in the current thread
            tokio_handle.block_on(async {
                // Handle the TTLV bytes
                handle_ttlv_bytes(&UserId::from(username), client_ip, request, &kms_server).await
            })
        },
        command_receiver,
        pre_bound_socket_listener,
    )?;
    // The socket server is started once per KMS: a second handle could only be a duplicate.
    drop(kms_server.socket_server_task.set(socket_server_handle));
    Ok(())
}

/// Start an HTTP(S) KMS server
///
/// # Arguments
///
/// * `server_params` - An instance of `ServerParams` containing the server's settings.
/// * `server_handle_transmitter` - An optional sender channel of type `mpsc::Sender<ServerHandle>` that can be used to manage server state.
///
/// # Errors
/// This function returns an error if:
/// - The server cannot be instantiated or started
/// - The server fails to run
async fn start_http_kms_server(
    kms_server: Arc<KMS>,
    server_handle_transmitter: Option<mpsc::Sender<ServerHandle>>,
    pre_bound_http_listener: Option<std::net::TcpListener>,
) -> KResult<()> {
    // Instantiate and prepare the KMS server
    let server = prepare_kms_server(kms_server, pre_bound_http_listener).await?;

    // send the server handle to the caller
    if let Some(tx) = &server_handle_transmitter {
        tx.send(server.handle())?;
    }

    info!("Starting the HTTPS KMS server...");

    // Run the server and return the result
    server.await.map_err(Into::into)
}

/// Content-Security-Policy of the Web UI (index page and static assets). `wasm-unsafe-eval` is
/// needed by the WASM module and `unsafe-inline` styles by Ant Design. There is no `form-action`
/// directive: the SAML POST binding auto-submits a form to the identity provider.
const UI_CONTENT_SECURITY_POLICY: &str = "default-src 'self'; script-src 'self' \
    'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src \
    'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'";

/// This function handles a request to an inner path of the static UI and redirects
/// it to the index.html file, so that the routing renders the appropriate component
fn spa_index_handler(req: &HttpRequest, ui_index_html_folder: &PathBuf) -> HttpResponse {
    let index_html_path = PathBuf::from(ui_index_html_folder).join("index.html");
    info!("Serving index.html from {}", index_html_path.display());
    match actix_files::NamedFile::open(index_html_path) {
        Ok(file) => {
            let mut response = file.into_response(req);
            response.headers_mut().insert(
                actix_web::http::header::CONTENT_SECURITY_POLICY,
                actix_web::http::header::HeaderValue::from_static(UI_CONTENT_SECURITY_POLICY),
            );
            response
        }
        Err(e) => {
            error!("Failed to open index.html: {e:?}");
            HttpResponse::InternalServerError().finish()
        }
    }
}

/// Derive a session cookie encryption key from the public URL and a user-provided salt.
///
/// This function creates a deterministic key from the public URL and salt to ensure that
/// multiple server instances in a load-balanced setup can decrypt session cookies
/// created by any instance.
///
/// The key derivation uses:
/// - In FIPS mode: PBKDF2 with SHA-512
/// - In non-FIPS mode: Argon2
///
/// # Security Considerations
///
/// The salt MUST be:
/// 1. A secret value configured by the user
/// 2. Identical across all KMS instances behind the same load balancer
/// 3. Kept confidential to prevent key derivation attacks
///
/// # Versioning
///
/// The domain-separation string (`cosmian-kms-ui-session-v2`) allows for future algorithm
/// changes. v2 replaced v1, which used the public URL as the password: sessions sealed
/// with a v1 key are invalid and users log in again once.
///
/// # Arguments
///
/// * `public_url` - The public URL of the KMS server (binds the key to the deployment)
/// * `user_salt` - The random `ui_session_salt` (see [`decode_session_salt`]); it is the
///   KDF password, the URL only contributes to the KDF salt
///
/// # Returns
///
/// Returns the 64-byte derived key; its first 32 bytes are the AES-256-GCM key of the UI
/// session cookie (`UiSessionCookie`).
///
/// # Errors
///
/// Returns `KmsError` if `user_salt` is not a valid random salt or key derivation fails.
fn derive_session_key_from_url(public_url: &str, user_salt: &str) -> KResult<Secret<64>> {
    let secret = decode_session_salt(user_salt)?;

    // KDF salt = first FIPS_MIN_SALT_SIZE bytes of SHA-256(domain || public_url)
    let mut hasher = Hasher::new(MessageDigest::sha256())
        .map_err(|e| KmsError::ServerError(format!("Failed to create hasher: {e}")))?;
    hasher
        .update(b"cosmian-kms-ui-session-v2")
        .and_then(|()| hasher.update(public_url.as_bytes()))
        .map_err(|e| KmsError::ServerError(format!("Failed to hash salt input: {e}")))?;
    let hash = hasher
        .finish()
        .map_err(|e| KmsError::ServerError(format!("Failed to finish hash: {e}")))?;
    let (salt, _) = hash
        .split_first_chunk::<FIPS_MIN_SALT_SIZE>()
        .ok_or_else(|| {
            KmsError::ServerError("SHA-256 digest is shorter than the FIPS salt size".to_owned())
        })?;

    derive_key_from_password::<64>(salt, &secret)
        .map_err(|e| KmsError::ServerError(format!("Failed to derive session key: {e}")))
}

/// Decode and validate the `ui_session_salt` secret.
///
/// Accepts an all-hex string of even length >= 64, else standard or URL-safe base64
/// (padded or not) decoding to >= 32 bytes. The decoded secret must contain at least 16
/// distinct byte values, which rejects passphrases and repeated patterns.
///
/// # Errors
///
/// Returns `KmsError::ServerError` if the value is not an encoded random secret.
fn decode_session_salt(salt: &str) -> KResult<Zeroizing<Vec<u8>>> {
    const MIN_BYTES: usize = 32;
    const MIN_DISTINCT_BYTES: usize = 16;
    let invalid = || {
        KmsError::ServerError(
            "ui_session_salt must be random: ≥32 bytes encoded as hex (openssl rand -hex 32) \
             or base64"
                .to_owned(),
        )
    };

    let decoded = if salt.bytes().all(|b| b.is_ascii_hexdigit()) {
        // An all-hex string is never reinterpreted as base64.
        hex::decode(salt).ok()
    } else {
        STANDARD
            .decode(salt)
            .or_else(|_| STANDARD_NO_PAD.decode(salt))
            .or_else(|_| URL_SAFE.decode(salt))
            .or_else(|_| URL_SAFE_NO_PAD.decode(salt))
            .ok()
    };
    let secret = Zeroizing::new(decoded.ok_or_else(invalid)?);
    let distinct = secret.iter().collect::<HashSet<_>>().len();
    if secret.len() < MIN_BYTES || distinct < MIN_DISTINCT_BYTES {
        return Err(invalid());
    }
    Ok(secret)
}

/// Fetch the OIDC discovery document and build an `OidcRuntimeConfig`.
///
/// Called once at server startup. The discovered `authorization_endpoint` and
/// `token_endpoint` are **cached for the lifetime of the server process**. The
/// `jwks_uri` is fetched once here to seed the `JwksManager`, but signing keys
/// are refreshed on demand afterward (refresh-on-miss on an unknown `kid` in
/// `crate::routes::ui_auth::callback`) — key rotation at the `IdP` does not
/// require a restart.
///
/// WARNING: `authorization_endpoint`/`token_endpoint` are cached at startup.
/// Changes to the `IdP` configuration (issuer URL, endpoint URLs) require a
/// **server restart** to take effect.
async fn build_oidc_runtime_config(
    oidc_config: crate::config::OidcConfig,
    proxy_params: Option<&ProxyParams>,
    primary_jwt_issuer: Option<String>,
) -> OidcRuntimeConfig {
    use crate::config::OidcDiscoveredEndpoints;

    let Some(ref issuer) = oidc_config.issuer_url else {
        return OidcRuntimeConfig {
            config: oidc_config,
            primary_jwt_issuer,
            discovered: None,
        };
    };

    let base = issuer.trim_end_matches('/');
    let discovery_url = format!("{base}/.well-known/openid-configuration");

    let client = match reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
    {
        Ok(c) => c,
        Err(e) => {
            warn!("OIDC: failed to build HTTP client for discovery: {e}");
            return OidcRuntimeConfig {
                config: oidc_config,
                primary_jwt_issuer,
                discovered: None,
            };
        }
    };

    let discovery: serde_json::Value = match client.get(&discovery_url).send().await {
        Ok(r) => match r.json().await {
            Ok(v) => v,
            Err(e) => {
                warn!("OIDC: failed to parse discovery document from {discovery_url}: {e}");
                return OidcRuntimeConfig {
                    config: oidc_config,
                    primary_jwt_issuer,
                    discovered: None,
                };
            }
        },
        Err(e) => {
            warn!("OIDC: failed to fetch discovery document from {discovery_url}: {e}");
            return OidcRuntimeConfig {
                config: oidc_config,
                primary_jwt_issuer,
                discovered: None,
            };
        }
    };

    let get_str = |key: &str| {
        discovery
            .get(key)
            .and_then(|v| v.as_str())
            .map(str::to_owned)
    };

    let (Some(authorization_endpoint), Some(token_endpoint), Some(jwks_uri)) = (
        get_str("authorization_endpoint"),
        get_str("token_endpoint"),
        get_str("jwks_uri"),
    ) else {
        warn!("OIDC: discovery document at {discovery_url} is missing required fields");
        return OidcRuntimeConfig {
            config: oidc_config,
            primary_jwt_issuer,
            discovered: None,
        };
    };

    info!("OIDC: discovered endpoints from {discovery_url}");
    debug!("OIDC: authorization_endpoint={authorization_endpoint}");
    debug!("OIDC: token_endpoint={token_endpoint}");
    debug!("OIDC: jwks_uri={jwks_uri}");

    let jwks_manager = match JwksManager::new(vec![jwks_uri], proxy_params).await {
        Ok(mgr) => Arc::new(mgr),
        Err(e) => {
            warn!("OIDC: failed to build JwksManager for UI OIDC: {e}");
            return OidcRuntimeConfig {
                config: oidc_config,
                primary_jwt_issuer,
                discovered: None,
            };
        }
    };

    OidcRuntimeConfig {
        config: oidc_config,
        primary_jwt_issuer,
        discovered: Some(OidcDiscoveredEndpoints {
            authorization_endpoint,
            token_endpoint,
            jwks_manager,
        }),
    }
}

/// Prepare the server for the application.
///
/// Creates an `HttpServer` instance,
/// configures the routes for the application, and sets the request timeout. The server can be
/// configured to use OpenSSL for SSL encryption by providing an `SslAcceptorBuilder`.
///
/// # Arguments
/// `kms_server`: A shared reference to the `KMS` instance to be used by the application.
/// `builder`: An optional `SslAcceptorBuilder` to configure the SSL encryption for the server.
///
/// # Returns
/// Returns a `Result` type that contains a `Server` instance if successful, or an error if something went wrong.
///
/// # Errors
/// This function can return the following errors:
/// - `KmsError::ServerError` - If there is an error in the server configuration or preparation.
///
/// # Panics
/// Panics if the static fallback URL `"http://localhost"` fails to parse, which
/// cannot occur in practice since the URL is syntactically valid. This URL is only
/// constructed when `vault_api_enabled = false` or `vault_auth_verifier_url` is
/// absent, and is never invoked (guarded by `Condition::new(false, …)`).
pub async fn prepare_kms_server(
    kms_server: Arc<KMS>,
    pre_bound_http_listener: Option<std::net::TcpListener>,
) -> KResult<actix_web::dev::Server> {
    // ── Startup security guards ──────────────────────────────────────────────

    // Warn loudly if the `insecure` feature flag is compiled in.
    if AUTH_BYPASS_ALLOWED {
        cosmian_logger::error!(
            "SECURITY: KMS compiled with 'insecure' feature — ALL JWT and Auth Verifier signature \
             validation is DISABLED. Any syntactically valid token is accepted without signature \
             verification. This binary MUST NOT be used in production."
        );
    }

    check_startup_params(&kms_server.params)?;

    // Warn if accept_invalid_certs is enabled for auth-verifier or vault connections.
    if kms_server
        .params
        .auth_verifier_config
        .as_ref()
        .is_some_and(|c| c.auth_verifier_accept_invalid_certs)
    {
        cosmian_logger::warn!(
            "SECURITY: auth_verifier_accept_invalid_certs is TRUE — TLS certificate verification \
             is DISABLED for Auth Verifier JWKS fetches. Only use in dev/test environments."
        );
    }
    if kms_server.params.vault.auth_verifier_accept_invalid_certs {
        cosmian_logger::warn!(
            "SECURITY: vault_auth_verifier_accept_invalid_certs is TRUE — TLS certificate \
             verification is DISABLED for Vault auth-verifier connections. Only use in dev/test."
        );
    }

    // Warn when Vault API is enabled but rate limiting is disabled.
    // The auth proxy at /v1/auth/* is unauthenticated and can be used to flood
    // the auth-verifier. The global rate limiter (if configured) mitigates this.
    if kms_server.params.vault.api_enabled && kms_server.params.rate_limit_per_second.is_none() {
        cosmian_logger::warn!(
            "SECURITY: vault_api_enabled is true but rate_limit_per_second is not set. The \
             unauthenticated auth proxy at /v1/auth/* can be used as a DoS amplifier. Set \
             rate_limit_per_second in the server config for production deployments."
        );
    }

    // Warn when Crypto Officer is configured but the global rate limiter is disabled.
    // The ceremony activation and disable endpoints perform crypto operations and DB writes
    // on every call; without rate limiting they can be used for DoS or DB flooding.
    if !kms_server.params.crypto_officer.users.is_empty()
        && kms_server.params.rate_limit_per_second.is_none()
    {
        cosmian_logger::warn!(
            "SECURITY: Crypto Officer is configured but rate_limit_per_second is not set. \
             The ceremony activation endpoint performs crypto operations on every request. \
             Set rate_limit_per_second in the server config to protect against abuse in \
             production deployments."
        );
    }

    // Validate session salt entropy when UI is enabled.
    if kms_server.params.ui.enable && kms_server.params.ui.session_salt.is_none() {
        cosmian_logger::warn!(
            "UI is enabled but ui_session_salt is not set. A random salt will be generated \
             per process, which invalidates existing sessions on restart. Set a persistent \
             salt for production use."
        );
    }

    let tls_config = if let Some(tls_params) = &kms_server.params.tls_params {
        Some(create_openssl_acceptor(tls_params)?)
    } else {
        None
    };

    // Check if this auth server is enabled for Google Client-Side Encryption
    let enable_google_cse_authentication = kms_server.params.google_cse.enable
        && !kms_server.params.google_cse.disable_tokens_validation
        && kms_server.params.kms_public_url.is_some();

    // Prepare the JWT configurations if the server uses JWT for authentication.
    // Each issuer gets its own JWKS manager: a token claiming issuer X must only verify
    // against keys fetched from X's JWKS, never against a key published by another
    // configured identity provider (cross-issuer token forgery).
    let proxy_params = kms_server.params.proxy_params.as_ref();
    let (jwt_configurations, google_cse_jwks_manager, google_cse_migration_authentication) =
        if let Some(identity_provider_configurations) =
            &kms_server.params.identity_provider_configurations
        {
            let idp_jwks_uris: Vec<_> = identity_provider_configurations
                .iter()
                .map(|idp_config| {
                    IdpAuthConfig::uri(&idp_config.jwt_issuer_uri, idp_config.jwks_uri.as_deref())
                })
                .collect();
            let google_cse_whitelist = kms_server
                .params
                .google_cse
                .incoming_url_whitelist
                .as_deref()
                .filter(|_| enable_google_cse_authentication);

            // Security guard: all JWKS URIs must use HTTPS to prevent credential exposure and
            // MITM attacks on the public-key material used to verify bearer tokens.
            // In `insecure` builds (dev / integration tests with a local HTTP JWKS mock) this
            // check is skipped to allow http:// URIs.
            validate_jwks_uris_are_https(&idp_jwks_uris)?;
            if enable_google_cse_authentication {
                validate_jwks_uris_are_https(&google_cse::list_jwks_uri(
                    google_cse_whitelist.map(<[String]>::to_vec),
                ))?;
            }

            let mut built_jwt_configurations =
                Vec::with_capacity(identity_provider_configurations.len());
            for (index, (idp_config, jwks_uri)) in identity_provider_configurations
                .iter()
                .zip(idp_jwks_uris)
                .enumerate()
            {
                built_jwt_configurations.push(JwtConfig {
                    jwt_issuer_uri: idp_config.jwt_issuer_uri.clone(),
                    jwks: Arc::new(JwksManager::new(vec![jwks_uri], proxy_params).await?),
                    jwt_audience: idp_config.jwt_audience.clone(),
                    issuer_namespace: (index > 0).then(|| idp_config.jwt_issuer_uri.clone()),
                    accept_spiffe_subject: kms_server.params.jwt_subject_auth.spiffe,
                    accept_any_subject: kms_server.params.jwt_subject_auth.any,
                    trust_authorization_claims: idp_config.trust_authorization_claims,
                });
            }

            let mut migration_configurations = Vec::new();
            let google_cse_jwks_manager = if enable_google_cse_authentication {
                // The whitelisted external KACLS issuers, each bound to its own JWKS. They are
                // kept out of `built_jwt_configurations`: that list authenticates the KMIP API,
                // which must never accept a KACLS migration token.
                if let Some(white_list) = google_cse_whitelist {
                    migration_configurations =
                        google_cse::list_jwt_configurations(white_list, proxy_params).await?;
                }
                // Google-operated token issuers only (no IdP or whitelisted KACLS keys)
                Some(Arc::new(
                    JwksManager::new(google_cse::list_jwks_uri(None), proxy_params).await?,
                ))
            } else {
                None
            };
            (
                Arc::new(built_jwt_configurations),
                google_cse_jwks_manager,
                Arc::new(migration_configurations),
            )
        } else {
            (Arc::new(Vec::new()), None, Arc::new(Vec::new()))
        };

    // Determine if Client Cert Auth should be used for authentication.
    let use_cert_auth = kms_server
        .params
        .tls_params
        .as_ref()
        .is_some_and(|tls_params| tls_params.clients_ca_cert_pem.is_some());
    // Determine if JWT Auth should be used for authentication.
    let use_jwt_auth = !jwt_configurations.is_empty();
    // Determine if API Token Auth should be used for authentication.
    let use_api_token_auth = kms_server.params.api_token_id.is_some();
    // Determine if Auth Verifier should be used for authentication.
    let (use_auth_verifier, auth_verifier) =
        if let Some(ref auth_verifier_cfg) = kms_server.params.auth_verifier_config {
            let jwks_uri = auth_verifier_cfg.jwks_uri().ok_or_else(|| {
                KmsError::ServerError(
                    "Auth Verifier is enabled but no server URL is configured".to_owned(),
                )
            })?;
            // Security guard: the Auth Verifier JWKS URI must use HTTPS to prevent credential
            // exposure and MITM attacks on the public-key material used to verify bearer
            // tokens, same as for the other JWT identity providers above.
            // When `accept_invalid_certs` is set (dev/test only) the operator explicitly
            // acknowledges insecure transport, so the scheme check is also skipped.
            if !auth_verifier_cfg.auth_verifier_accept_invalid_certs {
                validate_jwks_uris_are_https(std::slice::from_ref(&jwks_uri))?;
            }

            let proxy_params = kms_server.params.proxy_params.clone();
            let mgr = Arc::new(
                JwksManager::new_with_options(
                    vec![jwks_uri],
                    proxy_params.as_ref(),
                    auth_verifier_cfg.auth_verifier_accept_invalid_certs,
                )
                .await
                .map_err(|e| {
                    KmsError::ServerError(format!(
                        "Failed to initialise Auth Verifier JWKS manager: {e}"
                    ))
                })?,
            );
            (
                true,
                Some(Arc::new(AuthVerifierValidator::new(
                    mgr,
                    auth_verifier_cfg,
                )?)),
            )
        } else {
            (false, None)
        };
    let auth_verifier_session_realm: Option<Arc<str>> = kms_server
        .params
        .auth_verifier_config
        .as_ref()
        .and_then(AuthVerifierConfig::saml_session_realm)
        .map(Arc::from);

    // `X-Vault-Token` counts as configured authentication on every scope: a request without
    // any credential is rejected instead of running as `default_username`.
    let use_vault_token_auth =
        kms_server.params.vault.api_enabled && kms_server.params.vault.auth_verifier_url.is_some();
    let use_any_auth = any_auth_configured(&kms_server.params);
    if !use_any_auth {
        cosmian_logger::warn!(
            "SECURITY: no authentication method is configured: every request is served as the \
             default user '{}'. Configure mTLS, JWT/OIDC, an API token or the Auth Verifier for \
             production deployments.",
            kms_server.params.default_username
        );
    }
    if kms_server.params.key_wrapping_key.is_none() {
        cosmian_logger::warn!(
            "SECURITY: no key_encryption_key is configured: objects are stored without \
             server-side KEK wrapping and are not bound to their database row. Configure a KEK \
             for production deployments."
        );
    }
    if kms_server.params.rate_limit_per_second.is_none() {
        cosmian_logger::warn!(
            "SECURITY: rate_limit_per_second is not set: request rate limiting is disabled."
        );
    }
    if kms_server.audit_store.is_none() {
        cosmian_logger::warn!(
            "SECURITY: audit logging is disabled: KMIP (HTTP and socket) and provider requests \
             are not recorded. Enable it with --audit-enable (KMS_AUDIT_ENABLE) for production \
             deployments."
        );
    }

    // Determine the address to bind the server to.
    let address = format!(
        "{}:{}",
        kms_server.params.http_hostname, kms_server.params.http_port
    );

    // Get the Google Client-Side Encryption JWT authorization config
    debug!("Enable Google CSE JWT Authorization: {enable_google_cse_authentication}");
    let google_cse_jwt_config = if enable_google_cse_authentication {
        let Some(jwks_manager) = google_cse_jwks_manager else {
            return Err(KmsError::ServerError(
                "No JWKS manager to handle Google CSE JWT authorization".to_owned(),
            ));
        };
        if jwt_configurations.is_empty() {
            return Err(KmsError::ServerError(
                "Google CSE JWT authorization requires configuring at least one identity provider."
                    .to_owned(),
            ));
        }
        let google_cse_config = GoogleCseConfig {
            authentication: jwt_configurations.clone(),
            migration_authentication: google_cse_migration_authentication,
            authorization: google_cse::jwt_authorization_config(&jwks_manager),
        };
        // Only log google_cse_config on error - removed trace statement
        Some(google_cse_config)
    } else {
        None
    };

    // Should we enable the MS DKE Service ?
    let enable_ms_dke = kms_server.params.ms_dke_service_url.is_some();

    // Should we enable the Vault KV v2-compatible secret store?
    let enable_kv = kms_server.params.kv.enabled;

    // Should we enable the AWS XKS Service?
    let enable_aws_xks = kms_server.params.aws_xks_params.is_some();
    if enable_aws_xks {
        validate_aws_xks_reserved_identity_config(&kms_server.params)?;
        // Reconcile AWS XKS keys: backfill the protected `_aws_xks` tag on keys already
        // granted to the reserved XKS service identity, and log `aws-xks`-tagged objects
        // that have no grant (no ACL is changed). Run on a dedicated background thread with
        // its own current-thread runtime instead of blocking HTTP server startup: the
        // reconciliation scans the granted and legacy-tagged keys serially at every start.
        // A dedicated thread is required because the store traits are `?Send` (see
        // `PermissionsStore`/`ObjectsStore`), so the future cannot be spawned onto the main
        // multi-threaded runtime. It only adds `_aws_xks` through version-checked tag
        // writes, so running it concurrently with request serving is safe.
        let migration_kms_server = kms_server.clone();
        if let Err(error) = std::thread::Builder::new()
            .name("aws-xks-key-migration".to_owned())
            .spawn(move || {
                let runtime = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(runtime) => runtime,
                    Err(error) => {
                        error!("AWS XKS: failed to start key access migration runtime: {error}");
                        return;
                    }
                };
                if let Err(error) =
                    runtime.block_on(migrate_aws_xks_key_access(&migration_kms_server))
                {
                    error!("AWS XKS: pre-existing key access migration failed: {error}");
                }
            })
        {
            error!("AWS XKS: failed to spawn key access migration thread: {error}");
        }
    }

    // Should we enable the Azure EKM API ?
    let enable_azure_ekm = kms_server.params.azure_ekm.enable;
    if enable_azure_ekm {
        // Validate path prefix if provided
        if let Some(prefix) = &kms_server.params.azure_ekm.path_prefix {
            // Check length (max 64 characters)
            if prefix.len() > 64 {
                return Err(KmsError::ServerError(format!(
                    "Azure EKM path prefix is too long ({} chars). Maximum allowed is 64 characters.",
                    prefix.len()
                )));
            }

            if !prefix
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '/' || c == '-')
            {
                return Err(KmsError::ServerError(format!(
                    "Azure EKM path prefix contains illegal characters: '{prefix}'. Only a-z, A-Z, 0-9, '/', and '-' are allowed."
                )));
            }

            // Check for leading or trailing slashes
            if prefix.starts_with('/') || prefix.ends_with('/') {
                return Err(KmsError::ServerError(
                    "Azure EKM path prefix cannot start or end with '/'".to_owned(),
                ));
            }
        }

        if !kms_server.params.azure_ekm.disable_client_auth && !use_cert_auth {
            return Err(KmsError::ServerError(
                "Azure EKM requires mTLS authentication but the KMS server is not configured with client certificate authentication.".to_owned()
            ));
        }
    }

    // Compute the public URL first so we can use it to derive the session key
    let kms_public_url = kms_server.params.kms_public_url.clone().unwrap_or_else(|| {
        format!(
            "http{}://{}:{}",
            if tls_config.is_some() { "s" } else { "" },
            kms_server.params.http_hostname,
            kms_server.params.http_port
        )
    });

    // The Auth Verifier only redirects to https:// return URLs after SAML sign-on.
    if auth_verifier_session_realm.is_some() && !kms_public_url.starts_with("https://") {
        return Err(KmsError::ServerError(
            "auth_verifier_saml_realm requires kms_public_url to use https://".to_owned(),
        ));
    }
    if let Some(auth_verifier_config) = kms_server.params.auth_verifier_config.as_ref() {
        auth_verifier_config
            .validate_saml()
            .map_err(KmsError::ServerError)?;
    }

    // Set the `Secure` flag on the session cookie only when the server is reachable
    // via HTTPS.  Over plain HTTP the browser never sends a Secure-flagged cookie
    // back, which breaks the post-login session for auth-verifier and OIDC flows.
    // The flag is enabled when the public URL uses `https://` or when TLS is
    // configured (so the auto-generated URL will also be `https://`).
    let session_cookie_secure = kms_public_url.starts_with("https://") || tls_config.is_some();

    // Derive the session cookie encryption key.
    // - If ui_session_salt is set: derive a stable key tied to the public URL using PBKDF2.
    //   This is deterministic across restarts and identical across load-balanced instances.
    // - Otherwise: generate a random ephemeral key (secure but lost on restart).
    //   Operators who need persistent sessions or load-balanced deployments MUST set
    //   `ui_session_salt` (or KMS_SESSION_SALT).
    let mut session_key = Zeroizing::new([0_u8; 32]);
    if let Some(salt) = kms_server.params.ui.session_salt.as_deref() {
        let derived = derive_session_key_from_url(&kms_public_url, salt)?;
        let (key, _) = derived.split_first_chunk::<32>().ok_or_else(|| {
            KmsError::ServerError("derived session key is shorter than 32 bytes".to_owned())
        })?;
        session_key.copy_from_slice(key);
    } else {
        // No secret configured: generate a cryptographically random ephemeral key.
        // This is secure, but sessions will be invalidated on every server restart
        // and are not portable across load-balanced instances.
        warn!(
            "ui_session_salt is not configured — using a randomly generated ephemeral \
             session key. Sessions will be invalidated on server restart and are not \
             portable across instances. For persistent sessions and load-balanced \
             deployments, set `ui_session_salt` (or KMS_SESSION_SALT) to a strong \
             random secret value."
        );
        kms_server
            .rng
            .fill_bytes(&mut *session_key)
            .map_err(|e| KmsError::ServerError(format!("KMS RNG failed: {e}")))?;
    }
    // Logout revocations go to the KMS database, so every instance behind a load balancer
    // sees them.
    let ui_session_cookie = Data::new(
        UiSessionCookie::new(session_key, session_cookie_secure, kms_server.clone())
            .with_opa_session_lifetime(kms_server.params.opa_params.is_some()),
    );
    // One limiter for all workers: the quotas are per process, not per worker.
    let login_as_limiter = Data::new(LoginAsLimiter::new(
        kms_server.params.audit_trusted_proxy_cidrs.clone(),
    ));

    // Clone kms_server for HttpServer closure
    let kms_server_for_http = kms_server.clone();

    // Pre-build the reqwest client for auth-verifier token validation.
    // Must be done here (outside the HttpServer closure) so that `?` propagates properly.
    let vault_http_client: Arc<reqwest::Client> =
        {
            let accept_invalid_certs = kms_server.params.vault.auth_verifier_accept_invalid_certs;
            let mut builder = hardened_client_builder(accept_invalid_certs);
            if !accept_invalid_certs
                && let Some(ca_cert_path) = &kms_server.params.vault.auth_verifier_ca_cert
            {
                let cert_pem = std::fs::read(ca_cert_path).map_err(|e| {
                    KmsError::ServerError(format!(
                        "cannot read vault_auth_verifier_ca_cert '{}': {e}",
                        ca_cert_path.display()
                    ))
                })?;
                let cert = reqwest::Certificate::from_pem(&cert_pem).map_err(|e| {
                    KmsError::ServerError(format!(
                        "invalid vault_auth_verifier_ca_cert '{}': {e}",
                        ca_cert_path.display()
                    ))
                })?;
                builder = builder.add_root_certificate(cert);
            }
            Arc::new(builder.build().map_err(|e| {
                KmsError::ServerError(format!("cannot build vault HTTP client: {e}"))
            })?)
        };

    // Pre-compute the vault token authentication context so it can be shared across all
    // route scopes (KMIP, transit/PKI, crypto, MS-DKE, tokenize) without re-creating the
    // cache per scope.  The `SpireTokenCache` is wrapped in `Arc` and shared across all
    // Actix workers for this server instance (`DashMap` provides safe concurrent access).
    //
    // When `vault_api_enabled = false` or `vault_auth_verifier_url` is absent, a dummy
    // context is created but never invoked: `Condition::new(false, …)` is a no-op.
    let spire_cache = SpireTokenCache::new(kms_server.params.vault.token_cache_ttl_secs);
    let spire_auth_verifier_url: Url = match &kms_server.params.vault.auth_verifier_url {
        Some(url) => url.clone(),
        // Only constructed when use_vault_token_auth = false, where Condition::new(false, …)
        // never invokes the middleware.
        None => Url::parse("http://localhost")?,
    };
    let spire_default_username: Arc<str> = kms_server.params.default_username.as_str().into();

    // Extract http_workers before the closure moves kms_server
    let http_workers = kms_server.params.http_workers;

    // Pre-compute OIDC runtime config (async, with discovery fetch) before the
    // synchronous HttpServer closure. Only built when the UI is enabled.
    let ui_oidc_runtime_config = {
        let ui_enable = kms_server.params.ui.enable;
        let ui_index_folder = kms_server.params.ui.index_html_folder.clone();
        if ui_enable && ui_index_folder.join("index.html").exists() {
            let oidc_config = kms_server.params.ui.oidc_auth.clone();
            let proxy_params = kms_server.params.proxy_params.clone();
            Some(Arc::new(
                build_oidc_runtime_config(
                    oidc_config,
                    proxy_params.as_ref(),
                    kms_server
                        .params
                        .identity_provider_configurations
                        .as_ref()
                        .and_then(|configs| configs.first())
                        .map(|config| config.jwt_issuer_uri.clone()),
                )
                .await,
            ))
        } else {
            None
        }
    };

    // Rate limiting: keyed by peer IP.  Controlled by `ServerParams::rate_limit_per_second`.
    // The test-server helper leaves that field at `None` so parallel unit tests are never
    // throttled by the rate limiter. Production configs set it to 100 (req/s, burst 300).
    let rate_limit_enabled = kms_server.params.rate_limit_per_second.is_some();
    // When rate limiting is disabled the Condition wrapper short-circuits, so we
    // provide a permissive fallback config that is never actually invoked.
    let rate_limiter_config = crate::middlewares::RateLimiterConfig::new(
        u64::from(kms_server.params.rate_limit_per_second.unwrap_or(u32::MAX)),
        kms_server
            .params
            .rate_limit_per_second
            .map_or(u32::MAX, |rps| rps.saturating_mul(3)),
    );
    if rate_limit_enabled {
        rate_limiter_config.spawn_purge_task();
    }

    // Create the `HttpServer` instance.
    let server = HttpServer::new(move || {
        // Create an `App` instance and configure the passed data and the various scopes
        let mut app = App::new()
            .wrap(otel_http_metrics_middleware(kms_server_for_http.metrics.clone()))
            .wrap(Condition::new(
                rate_limit_enabled,
                crate::middlewares::RateLimiterMiddleware::new(&rate_limiter_config),
            ))
            .wrap(
                DefaultHeaders::new()
                    // Prevent the UI from being embedded in a foreign frame (clickjacking)
                    .add(("X-Frame-Options", "DENY"))
                    .add(("Content-Security-Policy", "frame-ancestors 'none'"))
                    // Ignored by browsers over plain HTTP (RFC 6797 §8.1), so it is always sent
                    .add(("Strict-Transport-Security", "max-age=31536000"))
                    // `same-origin`, not `no-referrer`: with `no-referrer` browsers send `Origin: null`
                    // on same-origin form POSTs (the UI logout), which the `/ui` CORS layer refuses.
                    .add(("Referrer-Policy", "same-origin"))
                    .add(("X-Content-Type-Options", "nosniff")),
            )
            .app_data(ui_session_cookie.clone())
            .app_data(login_as_limiter.clone())
            .app_data(Data::from(kms_server_for_http.clone())) // Set the shared reference to the `KMS` instance.
            // 64 MB — realistic maximum for KMIP payloads including wrapped keys and certificates.
            // The previous 10 GB limit allowed unauthenticated clients to exhaust server RAM (DoS).
            .app_data(PayloadConfig::new(64 * 1024 * 1024))
            .app_data(
                JsonConfig::default()
                    .limit(64 * 1024 * 1024)
                    .error_handler(|err, _req| {
                        let message = format!("{err}");
                        actix_web::error::InternalError::from_response(
                            err,
                            HttpResponse::BadRequest()
                                .content_type("text/plain")
                                .body(message),
                        )
                        .into()
                    }),
            );

        let native_auth = NativeAuthStack {
            kms_server: &kms_server_for_http,
            use_api_token_auth,
            use_cert_auth,
            use_vault_token_auth,
            auth_verifier: &auth_verifier,
            auth_verifier_session_realm: &auth_verifier_session_realm,
            jwt_configurations: &jwt_configurations,
            spire_cache: &spire_cache,
            spire_auth_verifier_url: &spire_auth_verifier_url,
            vault_http_client: &vault_http_client,
            spire_default_username: &spire_default_username,
        };

        if enable_kv {
            // The Vault KV v2-compatible secret store. Accepts native KMS auth and, when
            // `vault_api_enabled = true`, an `X-Vault-Token` header so that Vault/`bao`
            // clients (OpenBao) authenticate once.
            //
            // The same routes are mounted on `/<kv_mount>` (native clients, kept for backward
            // compatibility) and on `/v1/<kv_mount>` (what `vault`/`bao` always send), plus the
            // KV v2 detection the CLI performs first on `/v1/sys/internal/ui/mounts`. The mount
            // name needs no reserved-name list: the mount scopes claim only their own
            // `data/`/`metadata/` routes (`kv::mount_guard`), so they cannot shadow another scope.
            // They are registered before every unguarded scope (`/google_cse`, `/ms_dke`, ...),
            // which would otherwise swallow a mount of the same name.
            let kv_mount = &kms_server_for_http.params.kv.mount;
            let native_path = format!("/{kv_mount}");
            let v1_path = format!("/v1/{kv_mount}");
            app = app
                .service(
                    kv_scope(
                        &native_path,
                        kv::configure_routes,
                        use_any_auth,
                        &native_auth,
                    )
                    .guard(kv::mount_guard(&native_path)),
                )
                .service(
                    kv_scope(&v1_path, kv::configure_routes, use_any_auth, &native_auth)
                        .guard(kv::mount_guard(&v1_path)),
                )
                .service(kv_scope(
                    "/v1/sys/internal/ui/mounts",
                    kv::configure_mount_routes,
                    use_any_auth,
                    &native_auth,
                ));
        }

        let audit_middleware = AuditMiddleware::new(
            kms_server_for_http.audit_store.clone(),
            kms_server_for_http.params.audit_trusted_proxy_cidrs.clone(),
            kms_server_for_http.params.audit_failure_mode.clone(),
            kms_server_for_http.params.audit_fail_closed(),
        );
        if kms_server_for_http.params.google_cse_routes_enabled() {
            // The scope for the Google Client-Side Encryption endpoints served from /google_cse
            let google_cse_scope = web::scope("/google_cse")
                .app_data(Data::new(google_cse_jwt_config.clone()))
                .wrap(audit_middleware.clone())
                .wrap(Cors::permissive())
                .service(google_cse::digest)
                .service(google_cse::private_key_sign)
                .service(google_cse::private_key_decrypt)
                .service(google_cse::privileged_private_key_decrypt)
                .service(google_cse::privileged_unwrap)
                .service(google_cse::privileged_wrap)
                .service(google_cse::rewrap)
                .service(google_cse::get_status)
                .service(google_cse::unwrap)
                .service(google_cse::wrap)
                .service(google_cse::wrapprivatekey)
                .service(google_cse::certs)
                .service(google_cse::delegate);
            app = app.service(google_cse_scope);
        }

        if enable_ms_dke {
            // The scope for the Microsoft Double Key Encryption endpoints served from /ms_dke
            // SECURITY: DKE endpoints MUST be authenticated to prevent unauthenticated
            // decryption oracles. Microsoft's DKE protocol uses Azure AD tokens;
            // we enforce the same auth stack as the main KMIP scope.
            let ms_dke_scope = web::scope("/ms_dke")
                .wrap(ensure_auth_middleware(
                    kms_server_for_http.clone(),
                    use_any_auth,
                ))
                .wrap(Condition::new(
                    use_api_token_auth,
                    api_token_middleware(kms_server_for_http.clone()),
                ))
                .wrap(Condition::new(
                    use_jwt_auth,
                    jwt_auth_middleware(jwt_configurations.clone()),
                ))
                .wrap(Condition::new(use_cert_auth, from_fn(tls_auth_fn)))
                // Optional vault-token auth: accepts `X-Vault-Token` in lieu of native auth
                // when vault_api_enabled = true. Runs before native auth (LIFO wrap order).
                .wrap(Condition::new(
                    use_vault_token_auth,
                    vault_token_optional_middleware(
                        spire_cache.clone(),
                        spire_auth_verifier_url.clone(),
                        vault_http_client.clone(),
                        spire_default_username.clone(),
                    ),
                ))
                .wrap(audit_middleware.clone())
                .wrap(ms_dke_cors())
                .service(ms_dke::version)
                .service(ms_dke::get_key)
                .service(ms_dke::decrypt);
            app = app.service(ms_dke_scope);
        }

        if enable_aws_xks {
            // The scope for the AWS XKS (External Key Store) endpoints served from /aws
            let aws_xks_scope = web::scope("/aws")
                .app_data(
                    web::JsonConfig::default()
                        .limit(aws_xks::MAX_XKS_REQUEST_BODY)
                        .error_handler(|err, req| aws_xks::xks_json_error_handler(&err, req)),
                )
                .wrap(Cors::permissive())
                .wrap(aws_xks::Sigv4MWare::new(kms_server.clone()))
                .wrap(audit_middleware.clone())
                .service(aws_xks::get_health_status)
                .service(aws_xks::get_key_metadata)
                .service(aws_xks::encrypt)
                .service(aws_xks::decrypt)
                .default_service(web::to(aws_xks::xks_path_not_found_handler));

            app = app.service(aws_xks_scope);
        }

        if enable_azure_ekm {
            app = app.service(azure_ekm::scope(
                &kms_server_for_http,
                use_cert_auth,
                audit_middleware,
            ));
        }

        #[cfg(feature = "non-fips")]
        {
            // Middleware registration order: LAST registered = runs FIRST.
            // Cors must run first to handle OPTIONS preflight before auth checks.
            // Auth extractors (TlsAuth, JwtAuth, ApiTokenAuth) must inject
            // AuthenticatedUser before EnsureAuth verifies it.
            let tokenize_scope = wrap_native_auth(
                web::scope("/tokenize").app_data(web::JsonConfig::default().limit(65_536)),
                ensure_auth_middleware(kms_server_for_http.clone(), use_any_auth),
                &native_auth,
            )
                .wrap(allowed_origins_cors(&kms_server_for_http.params.cors_allowed_origins))
                .service(tokenize::hash)
                .service(tokenize::noise)
                .service(tokenize::word_mask)
                .service(tokenize::word_tokenize)
                .service(tokenize::word_pattern_mask)
                .service(tokenize::aggregate_number)
                .service(tokenize::aggregate_date)
                .service(tokenize::scale_number);
            app = app.service(tokenize_scope);
        }

        // ── Vault-compatible API (Transit + PKI) ──────────────────────────────
        // Enabled only when `vault_api_enabled = true` in server config.
        // Authentication: `X-Vault-Token` header validated by `spire_token_middleware`
        // which calls `GET <vault_auth_verifier_url>/v1/auth/token/lookup-self`.
        if kms_server_for_http.params.vault.api_enabled {
            if use_vault_token_auth {
                let transit_mount = kms_server_for_http.params.vault.transit_mount.clone();
                let transit_scope_path = format!("/v1/{transit_mount}");
                let transit_scope = web::scope(&transit_scope_path)
                    // SPIRE's `vault` KeyManager plugin (SPIRE >= 1.15.0) does
                    // not always set a `Content-Type: application/json` header on its
                    // `PUT` key-creation request; accept the JSON body regardless.
                    .app_data(JsonConfig::default().content_type_required(false))
                    .wrap(spire_token_middleware(
                        spire_cache.clone(),
                        spire_auth_verifier_url.clone(),
                        vault_http_client.clone(),
                        spire_default_username.clone(),
                    ))
                    .wrap(Cors::default())
                    .service(create_transit_key)
                    .service(create_transit_key_put)
                    .service(configure_transit_key)
                    .service(get_transit_key)
                    .service(list_transit_keys)
                    .service(delete_transit_key)
                    .service(sign_with_transit_key)
                    .service(sign_with_transit_key_put)
                    .service(encrypt_with_transit_key)
                    .service(encrypt_with_transit_key_put)
                    .service(decrypt_with_transit_key)
                    .service(decrypt_with_transit_key_put)
                    .service(rotate_transit_key)
                    .service(rotate_transit_key_put);
                app = app.service(transit_scope);

                // One scope per PKI mount: the scope's `PkiMountPolicy` selects the CA key and
                // the issuance policy; a path under no configured mount is a 404.
                let mut pki_scope_paths = Vec::new();
                for pki_mount in &kms_server_for_http.params.vault.pki_mounts {
                    let pki_scope_path = format!("/v1/{}", pki_mount.name);
                    let pki_scope = web::scope(&pki_scope_path)
                        .app_data(web::Data::new(pki_mount.clone()))
                        .wrap(spire_token_middleware(
                            spire_cache.clone(),
                            spire_auth_verifier_url.clone(),
                            vault_http_client.clone(),
                            spire_default_username.clone(),
                        ))
                        .wrap(Cors::default())
                        .service(sign_intermediate);
                    app = app.service(pki_scope);
                    pki_scope_paths.push(pki_scope_path);
                }

                // Auth proxy scope: forward /v1/auth/* to the auth-verifier.
                // SPIRE authenticates via AppRole login at vault_addr/v1/auth/approle/login,
                // which is forwarded here to the auth-verifier (or OpenBao/Vault) unchanged.
                // The KMS token-validation middleware still calls auth-verifier directly
                // (server-to-server) — transit/PKI hot-path requests are never proxied.
                //
                // NOTE: In Actix-web 4, a Scope with *only* default_service and no
                // explicit .service() registrations is silently dropped from the router.
                // We must register at least one resource; the wildcard `/{tail:.*}` catches
                // all sub-paths for all HTTP methods, which is exactly what the proxy needs.
                let auth_scope = web::scope("/v1/auth")
                    .app_data(web::Data::new(vault_http_client.clone()))
                    .app_data(web::Data::new(spire_auth_verifier_url.clone()))
                    .wrap(Cors::default())
                    .service(
                        web::resource("/{tail:.*}")
                            .route(web::route().to(proxy_auth_request)),
                    );
                app = app.service(auth_scope);

                info!(
                    "Vault-compatible API enabled: transit at {transit_scope_path}, PKI at {}, auth proxy at /v1/auth",
                    pki_scope_paths.join(", ")
                );
            } else {
                warn!(
                    "vault_api_enabled = true but vault_auth_verifier_url is not set — \
                     Vault-compatible API will NOT be registered. \
                     Set vault_auth_verifier_url in the server config."
                );
            }
        }

        let ui_index_folder = kms_server_for_http.params.ui.index_html_folder.clone();
        if kms_server_for_http.params.ui.enable && ui_index_folder.join("index.html").exists() {
            info!("Serving UI from {}", ui_index_folder.display());
            // OIDC runtime config was pre-computed before HttpServer::new (async discovery).
            let oidc_runtime_config: OidcRuntimeConfig = ui_oidc_runtime_config
                .as_ref()
                .map_or_else(
                    || OidcRuntimeConfig {
                        config: kms_server_for_http.params.ui.oidc_auth.clone(),
                        discovered: None,
                        primary_jwt_issuer: kms_server_for_http
                            .params
                            .identity_provider_configurations
                            .as_ref()
                            .and_then(|configs| configs.first())
                            .map(|config| config.jwt_issuer_uri.clone()),
                    },
                    |arc| arc.as_ref().clone(),
                );

            // Ordered list of UI login methods, highest priority first. The Web UI
            // renders the first entry as the primary login action and the rest as
            // secondary actions (a button when a single alternative exists, a
            // dropdown when several do). Priority is JWT > SPIFFE > AUTH_VERIFIER_SAML >
            // AUTH_VERIFIER > CERT: the interactive, per-user methods come before the
            // ambient client certificate probe. AUTH_VERIFIER is only offered when its UI
            // login is enabled, AUTH_VERIFIER_SAML when a SAML realm is configured. The
            // singular `auth_method` served by `get_auth_method` is
            // derived as the first entry for backward compatibility.
            //
            // SPIFFE is not an interactive login: the browser session is established by a
            // gateway that posts a JWT-SVID to `/ui/login_svid`. It is advertised so the UI
            // resolves the identity through `/ui/whoami` instead of reporting that
            // authentication is disabled.
            let use_spiffe_ui_auth = jwt_configurations
                .iter()
                .any(|config| config.accept_spiffe_subject);
            let mut auth_methods: Vec<String> = Vec::new();
            // Without a discovered UI OIDC provider the "JWT" login redirect cannot work; on a
            // SPIFFE deployment (bearer JWT-SVIDs, no UI OIDC) it would only be a broken
            // button, so it is offered only when OIDC is discovered or SPIFFE is not in use.
            if use_jwt_auth && (oidc_runtime_config.discovered.is_some() || !use_spiffe_ui_auth) {
                auth_methods.push("JWT".to_owned());
            }
            if use_spiffe_ui_auth {
                auth_methods.push("SPIFFE".to_owned());
            }
            if use_auth_verifier && auth_verifier_session_realm.is_some() {
                auth_methods.push("AUTH_VERIFIER_SAML".to_owned());
            }
            if use_auth_verifier
                && kms_server_for_http
                    .params
                    .auth_verifier_config
                    .as_ref()
                    .is_some_and(AuthVerifierConfig::ui_login_enabled)
            {
                auth_methods.push("AUTH_VERIFIER".to_owned());
            }
            if use_cert_auth {
                auth_methods.push("CERT".to_owned());
            }

            // BFF runtime config for the Auth Verifier server Web UI login
            // (`/ui/login_as`). Reuses the JWKS manager already built above for the
            // bearer-token `AuthVerifier` middleware — no second JWKS fetch.
            let auth_verifier_runtime_config = AuthVerifierRuntimeConfig {
                config: kms_server_for_http
                    .params
                    .auth_verifier_config
                    .clone()
                    .unwrap_or_default(),
                auth_verifier: auth_verifier.clone(),
            };

            // These paths mirror the React application's client-side routes
            // (declared with react-router-dom).  Actix-Web must forward every
            // deep-link request to the SPA's `index.html` so the browser can
            // perform client-side navigation; without these registrations the
            // server would return 404 when a page is loaded directly (e.g. on
            // a browser refresh or when following a bookmark).
            let spa_routes = [
                "/login",
                "/locate",
                "/archive",
                "/recover",
                "/sym{_:.*}",
                "/rsa{_:.*}",
                "/ec{_:.*}",
                "/pqc{_:.*}",
                "/pgp{_:.*}",
                "/fpe{_:.*}",
                "/mac{_:.*}",
                "/fpe{_:.*}",
                "/cc{_:.*}",
                "/secret-data{_:.*}",
                "/opaque-object{_:.*}",
                "/certificates{_:.*}",
                "/attributes{_:.*}",
                "/access-rights{_:.*}",
                "/events",
                "/derive-key{_:.*}",
                "/azure{_:.*}",
                "/aws{_:.*}",
                "/google-cse{_:.*}",
                "/tokenize{_:.*}",
                "/rotation-policy{_:.*}",
                "/hsm-status",
                "/kv-secrets{_:.*}",
                "/hsm-status{_:.*}",
                "/server-health{_:.*}",
                "/inventory{_:.*}",
                "/support-bundle{_:.*}",
                "/ssh{_:.*}",
                "/generate-password{_:.*}",
            ];
            let mut auth_routes = web::scope("/ui")
                .app_data(Data::new(oidc_runtime_config))
                .app_data(Data::new(auth_verifier_runtime_config))
                .app_data(Data::new(jwt_configurations.clone()))
                .app_data(Data::new(kms_public_url.clone()))
                .app_data(Data::new(ui_index_folder.clone()))
                .app_data(Data::new(auth_methods))
                .wrap(allowed_origins_cors(&kms_server_for_http.params.cors_allowed_origins))
                .configure(configure_auth_routes)
                .service(
                    wrap_native_auth(
                        // An empty resource path matches `/ui/config`, not `/ui/config/`.
                        web::scope("/config").service(get_ui_config),
                        ensure_auth_middleware(Arc::clone(&kms_server_for_http), use_any_auth),
                        &native_auth,
                    )
                    .wrap(AuditMiddleware::new(
                        kms_server_for_http.audit_store.clone(),
                        kms_server_for_http.params.audit_trusted_proxy_cidrs.clone(),
                        kms_server_for_http.params.audit_failure_mode.clone(),
                        kms_server_for_http.params.audit_fail_closed(),
                    )),
                );
            // Add all SPA routes
            for route in spa_routes {
                auth_routes = auth_routes.route(
                    route,
                    web::get().to(
                        move |req: HttpRequest, ui_index_folder: web::Data<PathBuf>| async move {
                            spa_index_handler(&req, &ui_index_folder)
                        },
                    ),
                );
            }
            // `DefaultHeaders` of the inner scope run first, so the UI policy wins over the global
            // `frame-ancestors 'none'` one (DefaultHeaders never overwrites a present header).
            auth_routes = auth_routes.service(
                web::scope("")
                    .wrap(DefaultHeaders::new().add((
                        actix_web::http::header::CONTENT_SECURITY_POLICY,
                        UI_CONTENT_SECURITY_POLICY,
                    )))
                    .service(
                        Files::new("/", ui_index_folder)
                            .index_file("index.html")
                            .use_last_modified(true)
                            .use_etag(true)
                            .prefer_utf8(true),
                    ),
            );
            // Add the auth_routes to the main app
            app = app.service(auth_routes);
        } else {
            trace!(
                "No UI folder containing index.html found at {}",
                ui_index_folder.display()
            );
        }

        // Public endpoints (no authentication) — health/version for connectivity checks.
        // Swagger UI and OpenAPI schema are also public so they remain reachable when
        // the server requires TLS client certificates or other auth methods that a
        // browser cannot satisfy for static assets.
        app = app
            .service(root_redirect::root_redirect_to_ui)
            .service(public_endpoints(&kms_server_for_http.params.cors_allowed_origins))
            // Public CRL distribution point (no authentication, RFC 5280 §3).
            // Registered directly on the app (not in a scope) so it takes priority over
            // the default catch-all scope without interfering with other routes.
            .service(crl::get_crl_public)
            // Public OCSP responder (no authentication, RFC 6960 §2 — public information).
            .service(ocsp::get_ocsp)
            .service(ocsp::post_ocsp)
            // EST (RFC 7030) and SCEP (RFC 8894) enrollment. Registered at app level, before
            // the `/.well-known` JWKS scope, so they are not shadowed. Authentication is done
            // by the handlers themselves (TLS client certificate / Basic / CMS signature).
            .service(est::get_cacerts)
            .service(est::get_csrattrs)
            .service(est::post_simpleenroll)
            .service(est::post_simplereenroll)
            .service(scep::scep_get)
            .service(scep::scep_post)
            .service(swagger::get_openapi_yaml)
            .service(swagger::get_swagger_ui)
            .service(swagger::get_swagger_ui_js)
            .service(swagger::get_swagger_ui_css);

        // JWKS endpoint: public, unauthenticated, CORS-open (partially).
        // The scope prefix `/.well-known` is explicit so this scope does not conflict
        // with the empty-prefix default_scope and its restrictive CORS configuration.
        if kms_server_for_http.params.jwks_endpoint.enabled {
            warn!(
                "JWKS endpoint enabled — all active public keys with the \"jwks\" tag will be publicly exposed (unauthenticated) at \
                 `{kms_public_url}/.well-known/jwks.json`. Up to {} keys will be served. \
                 Ensure this is intentional. Configure via the `[jwks_endpoint]` section in the server configuration file.",
                kms_server_for_http.params.jwks_endpoint.max_keys
            );
            app = app.service(
                web::scope("/.well-known")
                    .wrap(
                        Cors::default()
                            .allow_any_origin()
                            // HEAD is included so that CDN healthchecks and HTTP
                            // clients that probe with HEAD before GET work correctly.
                            .allowed_methods(vec!["GET", "HEAD"])
                    )
                    .service(jwks::get_jwks),
            );
        }

        // REST Native Crypto API — /v1/crypto/*
        let crypto_scope = wrap_native_auth(
            web::scope("/v1/crypto").app_data(
                web::JsonConfig::default().error_handler(|err, req| jose::crypto_json_error_handler(&err, req)),
            ),
            ensure_auth_middleware(
                kms_server_for_http.clone(),
                use_any_auth,
            ),
            &native_auth,
        )
            // Same place as in the default scope: outside every auth method, inside CORS.
            .wrap(AuditMiddleware::new(
                kms_server_for_http.audit_store.clone(),
                kms_server_for_http.params.audit_trusted_proxy_cidrs.clone(),
                kms_server_for_http.params.audit_failure_mode.clone(),
                kms_server_for_http.params.audit_fail_closed(),
            ))
            .wrap(allowed_origins_cors(&kms_server_for_http.params.cors_allowed_origins))
            .service(jose::encrypt_handler)
            .service(jose::decrypt_handler)
            .service(jose::sign_handler)
            .service(jose::verify_handler)
            .service(jose::mac_handler)
            .service(jose::create_key_handler)
            .service(jose::delete_key_handler)
            .service(jose::unwrap_key_handler)
            .service(jose::add_tags_handler)
            .service(jose::remove_tags_handler)
            .service(jose::list_tags_handler);
        app = app.service(crypto_scope);

        // REST CMS API (RFC 5652) — /v1/cms/*: same authentication, audit and CORS as /v1/crypto
        let cms_scope = wrap_native_auth(
            web::scope("/v1/cms").app_data(cms::json_config()),
            ensure_auth_middleware(
                kms_server_for_http.clone(),
                use_any_auth,
            ),
            &native_auth,
        )
            .wrap(AuditMiddleware::new(
                kms_server_for_http.audit_store.clone(),
                kms_server_for_http.params.audit_trusted_proxy_cidrs.clone(),
                kms_server_for_http.params.audit_failure_mode.clone(),
                kms_server_for_http.params.audit_fail_closed(),
            ))
            .wrap(allowed_origins_cors(&kms_server_for_http.params.cors_allowed_origins))
            .service(cms::sign)
            .service(cms::verify)
            .service(cms::envelope)
            .service(cms::open);
        app = app.service(cms_scope);

        // The default scope serves from the root / the KMIP, permissions, and TEE endpoints
        let default_scope = wrap_native_auth(
            web::scope(""),
            ensure_auth_middleware(
                kms_server_for_http.clone(),
                use_any_auth,
            ),
            &native_auth,
        )
            // Tamper-evident audit logging: wraps every auth method above so both
            // successful and failed authentication attempts are recorded (LIFO wrap order).
            .wrap(AuditMiddleware::new(
                kms_server_for_http.audit_store.clone(),
                kms_server_for_http.params.audit_trusted_proxy_cidrs.clone(),
                kms_server_for_http.params.audit_failure_mode.clone(),
                kms_server_for_http.params.audit_fail_closed(),
            ))
            // CORS: same-origin plus `cors_allowed_origins` (see `allowed_origins_cors`).
            // Enterprise-integration scopes (Google CSE, MS DKE, AWS XKS) have their own
            // permissive CORS configuration.
            .wrap(allowed_origins_cors(&kms_server_for_http.params.cors_allowed_origins))
            .service(kmip::kmip_2_1_json)
            .service(kmip::kmip)
            .service(get_server_info)
            .service(get_hsm_status)
            .service(reload_hsm_config)
            .service(cluster::get_cluster_status)
            .service(support_bundle::get_support_bundle)
            .service(access::get_current_user)
            .service(access::list_owned_objects)
            .service(access::list_access_rights_obtained)
            .service(access::list_accesses)
            .service(access::grant_access)
            .service(access::revoke_access)
            .service(access::get_create_access)
            .service(access::get_privileged_access)
            .service(inventory::get_cbom)
            .service(ssh::configure_ca)
            .service(ssh::put_role)
            .service(ssh::sign)
            .service(ssh::generate_password)
            .service(crl::get_crl)
            .service(csr::post_csr)
            .service(key_disable::disable_keys)
            .service(key_disable::enable_keys)
            .service(tsp::tsp_post)
            .service(cmc::cmc_post)
            .service(access::get_crypto_officer_status)
            .service(access::disable_crypto_officer)
            .service(access::activate_crypto_officer_ceremony)
            .service(events::create_subscription)
            .service(events::list_subscriptions)
            .service(events::delete_subscription)
            .service(events::list_dead_letters)
            .service(events::delete_dead_letter)
            .service(certificates::list)
            .service(
                web::resource("/download-cli")
                    .route(web::get().to(cli_archive_download))
                    .route(web::head().to(cli_archive_exists)),
            );

        app = app.service(ssh::get_public_key);
        app.service(default_scope)
    })
    .keep_alive(actix_web::http::KeepAlive::Timeout(
        std::time::Duration::from_secs(120),
    ))
    // Pre-authentication slow-header bound: keep it short in production (DoS margin). Only test
    // harnesses pre-bind the listener; their concurrent clients may queue before sending.
    .client_request_timeout(std::time::Duration::from_secs(
        if pre_bound_http_listener.is_some() { 60 } else { 10 },
    ));

    // Apply worker count if configured; otherwise default to available_parallelism
    // (total logical cores). HTTP workers are I/O-bound (connection handling), so
    // using total core count (including efficiency cores on hybrid architectures)
    // is appropriate here, unlike CPU-bound thread pools (tokio, SQLite) which
    // use P-core count.
    let http_workers = http_workers.unwrap_or_else(|| {
        let total = std::thread::available_parallelism().map_or(1, usize::from);
        info!("http_workers not configured; defaulting to total core count ({total})");
        total
    });
    if http_workers == 0 {
        return Err(KmsError::InvalidRequest(
            "http_workers must be greater than 0; actix-web panics on 0 workers".to_owned(),
        ));
    }
    info!("KMS HTTP server configured with {http_workers} worker thread(s)");
    let server = server.workers(http_workers);

    // The KMIP XML vector test harness keeps a single HTTP connection open across
    // many serialized requests with potentially long gaps (several seconds) while
    // preparing the next request. Actix-web's default keep-alive (~5s) was closing
    // the idle connection, leading to sporadic "connection reset by peer" errors
    // surfaced in the client test (reqwest) when it attempted to reuse the pooled
    // socket. Extending the keep-alive timeout prevents these false negatives and
    // lets us observe true protocol-level failures instead of transport resets.

    // Start and return the main KMS server
    Ok(match tls_config {
        Some(ssl_acceptor) => {
            // Per-connection TLS data: the client certificate (mTLS) and the tls-unique channel
            // binding EST verifies (RFC 7030 §3.5), with or without client certificates.
            let s = server.on_connect(extract_peer_certificate);
            if let Some(lst) = pre_bound_http_listener {
                s.listen_openssl(lst, ssl_acceptor)?
            } else {
                s.bind_openssl(address, ssl_acceptor)?
            }
            .run()
        }
        _ => if let Some(lst) = pre_bound_http_listener {
            server.listen(lst)?
        } else {
            server.bind(address)?
        }
        .run(),
    })
}

// Client Certificate Authentication
// Build an OpenSSL SslAcceptorBuilder supporting client cert auth
pub(crate) fn create_openssl_acceptor(server_config: &TlsParams) -> KResult<SslAcceptorBuilder> {
    trace!("Creating OpenSSL SslAcceptorBuilder with TLS parameters");

    // Use the common TLS configuration
    let tls_config = TlsConfig {
        #[cfg(feature = "non-fips")]
        p12: server_config.p12.as_ref(),
        cipher_suites: server_config.cipher_suites.as_deref(),
        groups: server_config.groups.as_deref(),
        server_cert_pem: &server_config.server_cert_pem,
        server_key_pem: &server_config.server_key_pem,
        server_chain_pem: server_config.server_chain_pem.as_deref(),
        client_ca_cert_pem: server_config.clients_ca_cert_pem.as_deref(),
    };

    let mut builder = create_base_openssl_acceptor(&tls_config, "http server")?;

    // Configure client certificate verification if specified
    if let Some(ca_cert_pem) = &server_config.clients_ca_cert_pem {
        configure_client_cert_verification(
            &mut builder,
            ca_cert_pem,
            "http server",
            server_config.clients_crl_dir.as_deref(),
        )?;
    }

    Ok(builder)
}

/// Refuse an unauthenticated server on a non-loopback address unless explicitly allowed:
/// without authentication every caller is served as `default_username`.
fn check_unauthenticated_bind(hostname: &str, use_any_auth: bool, allow: bool) -> KResult<()> {
    let address = hostname
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(hostname);
    if use_any_auth
        || allow
        || hostname.eq_ignore_ascii_case("localhost")
        || address
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
    {
        return Ok(());
    }
    Err(KmsError::ServerError(format!(
        "refusing to start: no authentication method is configured and the server binds the \
         non-loopback address '{hostname}'. Configure authentication, bind 127.0.0.1, or set \
         insecure_allow_unauthenticated (KMS_INSECURE_ALLOW_UNAUTHENTICATED=true) for development only"
    )))
}

/// Whether any authentication method is configured (mTLS, JWT/OIDC, API token, Auth Verifier, or
/// the `X-Vault-Token` proxy). `X-Vault-Token` counts as configured authentication on every
/// scope: a request without any credential is rejected instead of running as `default_username`.
fn any_auth_configured(params: &ServerParams) -> bool {
    (params.vault.api_enabled && params.vault.auth_verifier_url.is_some())
        || params
            .identity_provider_configurations
            .as_ref()
            .is_some_and(|c| !c.is_empty())
        || params
            .tls_params
            .as_ref()
            .is_some_and(|t| t.clients_ca_cert_pem.is_some())
        || params.api_token_id.is_some()
        || params.auth_verifier_config.is_some()
}

/// Startup refusals introduced in 5.30 that read only `params`. They run before
/// `KMS::instantiate`, so a refused configuration leaves the database untouched (no migration,
/// no KEK row binding) and the previous release still opens it.
pub(crate) fn check_startup_params(params: &ServerParams) -> KResult<()> {
    if params.ui.enable
        && let Some(salt) = &params.ui.session_salt
    {
        decode_session_salt(salt)?;
    }
    if let Some(cfg) = &params.auth_verifier_config {
        cfg.validate_realm().map_err(KmsError::ServerError)?;
        cfg.validate_realms_with_opa(params.opa_params.is_some())
            .map_err(KmsError::ServerError)?;
        require_https_or_loopback(
            cfg.auth_verifier_url.as_deref().unwrap_or_default(),
            "auth_verifier_url",
        )?;
        if let Some(jwks_uri) = cfg.auth_verifier_jwks_uri.as_deref() {
            require_https_or_loopback(jwks_uri, "auth_verifier_jwks_uri")?;
        }
    }
    reject_auth_bypasses(params)?;
    check_unauthenticated_bind(
        &params.http_hostname,
        any_auth_configured(params),
        params.unauthenticated_bind == UnauthenticatedBind::AllowAny,
    )?;
    if let Some(vault_url) = &params.vault.auth_verifier_url {
        require_https_or_loopback(vault_url.as_str(), "vault_auth_verifier_url")?;
    }
    Ok(())
}

/// Validate that every JWKS URI in `uris` uses the `https` scheme.
///
/// Prevents the KMS from starting with an HTTP JWKS endpoint, which would expose
/// JWT public-key material to interception and allow MITM-based algorithm confusion.
///
/// This check is skipped in `insecure` builds so that integration
/// tests can point the server at a local HTTP mock JWKS server.
fn validate_jwks_uris_are_https(uris: &[String]) -> KResult<()> {
    if AUTH_BYPASS_ALLOWED {
        return Ok(());
    }
    for uri in uris {
        let scheme = url::Url::parse(uri)
            .map(|u| u.scheme().to_owned())
            .unwrap_or_default();
        if scheme != "https" {
            return Err(KmsError::ServerError(format!(
                "JWKS URI must use HTTPS scheme to protect JWT public-key material, \
                 got: {uri:?}. Use the `insecure` feature flag to bypass this check \
                 in non-production environments."
            )));
        }
    }
    Ok(())
}

/// CORS policy of the `/ms_dke` scope: Office DKE clients are native applications that send no
/// browser `Origin`, so every cross-origin browser request is refused (the policy Azure EKM uses).
fn ms_dke_cors() -> Cors {
    Cors::default()
}

/// Whether the authentication bypass settings are allowed: `insecure` builds only.
#[cfg(feature = "insecure")]
const AUTH_BYPASS_ALLOWED: bool = true;
/// Whether the authentication bypass settings are allowed: `insecure` builds only.
#[cfg(not(feature = "insecure"))]
const AUTH_BYPASS_ALLOWED: bool = false;

/// Refuse the settings that switch a cloud-provider endpoint's authentication off, unless the
/// KMS is built with the `insecure` feature.
fn reject_auth_bypasses(params: &ServerParams) -> KResult<()> {
    if AUTH_BYPASS_ALLOWED {
        return Ok(());
    }
    let bypass = |setting: &str| {
        KmsError::ServerError(format!(
            "{setting} requires a KMS built with the `insecure` feature"
        ))
    };
    if params.google_cse.enable && params.google_cse.disable_tokens_validation {
        return Err(bypass("google_cse_disable_tokens_validation"));
    }
    if params.azure_ekm.enable && params.azure_ekm.disable_client_auth {
        return Err(bypass("azure_ekm_disable_client_auth"));
    }
    Ok(())
}

/// CORS policy for the scopes that accept session cookies (KMIP, `/v1/crypto`, `/tokenize`):
/// same-origin plus the configured `cors_allowed_origins`, with credentials. Any method and
/// header is allowed for those origins so browser clients (WASM `application/octet-stream`
/// POSTs, a Vite dev server in E2E tests) pass the preflight and carry the session cookie.
/// Other origins get no CORS headers, so they can neither read responses nor send
/// preflighted (JSON) requests with the user's cookie.
fn allowed_origins_cors(allowed_origins: &[String]) -> Cors {
    allowed_origins.iter().fold(
        Cors::default()
            .allow_any_method()
            .allow_any_header()
            .supports_credentials(),
        |cors, origin| cors.allowed_origin(origin),
    )
}

/// `GET /health` and `GET /version`: public (no authentication), and read by the Web UI from the
/// browser. When the UI is served from another origin (development, E2E tests) they must answer
/// it like the other UI endpoints; without the CORS headers the browser blocks the answer, and
/// the footer cannot show the version or the health.
pub(crate) fn public_endpoints(cors_allowed_origins: &[String]) -> impl HttpServiceFactory + use<> {
    (
        web::resource("/health")
            .wrap(allowed_origins_cors(cors_allowed_origins))
            .route(web::get().to(health::get_health)),
        web::resource("/version")
            .wrap(allowed_origins_cors(cors_allowed_origins))
            .route(web::get().to(get_version)),
    )
}

/// Shared native authentication extractors of the `/tokenize`, `/v1/crypto` and default scopes.
struct NativeAuthStack<'a> {
    kms_server: &'a Arc<KMS>,
    use_api_token_auth: bool,
    use_cert_auth: bool,
    use_vault_token_auth: bool,
    /// `Some` exactly when the Auth Verifier is enabled (`use_auth_verifier`).
    auth_verifier: &'a Option<Arc<AuthVerifierValidator>>,
    auth_verifier_session_realm: &'a Option<Arc<str>>,
    /// Non-empty exactly when JWT authentication is enabled (`use_jwt_auth`).
    jwt_configurations: &'a Arc<Vec<JwtConfig>>,
    spire_cache: &'a Arc<SpireTokenCache>,
    spire_auth_verifier_url: &'a Url,
    vault_http_client: &'a Arc<reqwest::Client>,
    spire_default_username: &'a Arc<str>,
}

/// Wraps `scope` with `ensure_auth` (innermost: runs last on ingress), then the session,
/// API token, Auth Verifier, JWT, client certificate and optional vault-token extractors,
/// so that every extractor injects `AuthenticatedUser` before `ensure_auth` checks it.
fn wrap_native_auth<T, M, B>(
    scope: Scope<T>,
    ensure_auth: M,
    stack: &NativeAuthStack<'_>,
) -> Scope<
    impl ServiceFactory<
        ServiceRequest,
        Config = (),
        Response = ServiceResponse<impl MessageBody + use<T, M, B>>,
        Error = actix_web::Error,
        InitError = (),
    > + use<T, M, B>,
>
where
    T: ServiceFactory<ServiceRequest, Config = (), Error = actix_web::Error, InitError = ()>
        + 'static,
    M: Transform<
            T::Service,
            ServiceRequest,
            Response = ServiceResponse<B>,
            Error = actix_web::Error,
            InitError = (),
        > + 'static,
    B: MessageBody + 'static,
{
    scope
        .wrap(ensure_auth)
        .wrap(SessionAuth)
        .wrap(Condition::new(
            stack.use_api_token_auth,
            api_token_middleware(stack.kms_server.clone()),
        ))
        .wrap(Condition::new(
            stack.auth_verifier.is_some(),
            AuthVerifier::new(
                stack.auth_verifier.clone(),
                stack.auth_verifier_session_realm.clone(),
                stack
                    .kms_server
                    .params
                    .auth_verifier_config
                    .as_ref()
                    .map_or_else(|| Arc::from([]), |config| Arc::from(config.realms())),
            ),
        ))
        .wrap(Condition::new(
            !stack.jwt_configurations.is_empty(),
            jwt_auth_middleware(stack.jwt_configurations.clone()),
        ))
        .wrap(Condition::new(stack.use_cert_auth, from_fn(tls_auth_fn)))
        // Optional vault-token auth: accepts `X-Vault-Token` in lieu of native auth
        // when vault_api_enabled = true. Runs before native auth (LIFO wrap order).
        .wrap(Condition::new(
            stack.use_vault_token_auth,
            vault_token_optional_middleware(
                stack.spire_cache.clone(),
                stack.spire_auth_verifier_url.clone(),
                stack.vault_http_client.clone(),
                stack.spire_default_username.clone(),
            ),
        ))
}

/// One Vault KV scope (`/<kv_mount>`, `/v1/<kv_mount>` or the mount preflight): the routes and
/// their Vault error envelopes from `configure`, the session-cookie CSRF guard (innermost, after
/// every authentication extractor), the native authentication stack, the audit trail and the
/// allow-list CORS policy of the default scope, so a browser cannot read secrets cross-origin.
fn kv_scope(
    path: &str,
    configure: fn(&mut web::ServiceConfig),
    use_any_auth: bool,
    stack: &NativeAuthStack<'_>,
) -> Scope<
    impl ServiceFactory<
        ServiceRequest,
        Config = (),
        Response = ServiceResponse<impl MessageBody + use<>>,
        Error = actix_web::Error,
        InitError = (),
    > + use<>,
> {
    let kms = stack.kms_server;
    wrap_native_auth(
        web::scope(path)
            .wrap(from_fn(reject_forgeable_session_mutation))
            .configure(configure),
        ensure_auth_middleware(kms.clone(), use_any_auth),
        stack,
    )
    .wrap(AuditMiddleware::new(
        kms.audit_store.clone(),
        kms.params.audit_trusted_proxy_cidrs.clone(),
        kms.params.audit_failure_mode.clone(),
        kms.params.audit_fail_closed(),
    ))
    .wrap(allowed_origins_cors(&kms.params.cors_allowed_origins))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::test_utils::https_clap_config;

    #[actix_web::test]
    async fn embedded_ui_deep_links_serve_index() {
        let ui_dir = tempfile::tempdir().unwrap();
        let index = "<!doctype html><title>KMS test UI</title>";
        std::fs::write(ui_dir.path().join("index.html"), index).unwrap();

        let mut config = https_clap_config();
        config.tls = crate::config::TlsConfig::default();
        config.http.hostname = "127.0.0.1".to_owned();
        config.ui_config.enable = true;
        config.ui_config.index_html_folder = Some(ui_dir.path().display().to_string());
        // No CSE endpoint is called: the bypass setting would only make the server refuse to start
        config.google_cse_config.disable_tokens_validation = false;
        let kms = crate::tests::test_utils::test_kms_with_config(config)
            .await
            .unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let server = Box::pin(prepare_kms_server(kms, Some(listener)))
            .await
            .unwrap();
        let handle = server.handle();
        actix_web::rt::spawn(server);

        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        for path in ["/ui/fpe/encrypt", "/ui/hsm-status"] {
            let response = client.get(format!("{base}{path}")).send().await.unwrap();
            assert_eq!(response.status(), reqwest::StatusCode::OK, "{path}");
            assert_eq!(response.text().await.unwrap(), index, "{path}");
        }
        handle.stop(false).await;
    }

    #[test]
    fn test_derive_session_key_deterministic() {
        // Load the appropriate provider if available
        #[cfg(not(feature = "non-fips"))]
        {
            drop(openssl::provider::Provider::load(None, "fips"));
        }

        let url1 = "https://kms.example.com:9998";
        let url2 = "https://kms.example.com:9998";
        let url3 = "https://kms.different.com:9998";
        let salt = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

        // Same URL and salt should generate the same key
        let key1 = derive_session_key_from_url(url1, salt).expect("Failed to derive key 1");
        let key2 = derive_session_key_from_url(url2, salt).expect("Failed to derive key 2");

        // Extract the key bytes for comparison
        let key1_bytes = &*key1;
        let key2_bytes = &*key2;

        assert_eq!(
            key1_bytes, key2_bytes,
            "Same URL and salt should generate identical keys"
        );

        // Different URL should generate different key
        let key3 = derive_session_key_from_url(url3, salt).expect("Failed to derive key 3");
        let key3_bytes = &*key3;

        assert_ne!(
            key1_bytes, key3_bytes,
            "Different URLs should generate different keys"
        );

        // Different salt should generate different key
        let key4 = derive_session_key_from_url(
            url1,
            "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f",
        )
        .expect("Failed to derive key 4");
        let key4_bytes = &*key4;

        assert_ne!(
            key1_bytes, key4_bytes,
            "Different salts should generate different keys"
        );

        // Verify key length is 64 bytes
        assert_eq!(key1_bytes.len(), 64, "Key should be 64 bytes");
    }

    #[test]
    fn test_derive_session_key_determinism() {
        // Load the appropriate provider if available
        #[cfg(not(feature = "non-fips"))]
        {
            drop(openssl::provider::Provider::load(None, "fips"));
        }

        let url = "https://kms.example.com:9998";
        let salt = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

        // Same URL and salt should always produce the same key
        let key1 = derive_session_key_from_url(url, salt).expect("Failed to derive key 1");
        let key2 = derive_session_key_from_url(url, salt).expect("Failed to derive key 2");

        // Should be deterministic
        assert_eq!(
            &*key1, &*key2,
            "Keys with same URL and salt should be identical"
        );
    }

    // ── J1–J4: JWKS HTTPS URI validation (compiled out in `insecure` builds) ─
    #[cfg(not(feature = "insecure"))]
    mod jwks_https_guard {
        use super::*;

        /// J1: A plain HTTP JWKS URI must be rejected at startup.
        #[test]
        fn j01_http_uri_is_rejected() {
            let uris = vec!["http://idp.example.com/.well-known/jwks.json".to_owned()];
            let result = validate_jwks_uris_are_https(&uris);
            assert!(result.is_err(), "HTTP JWKS URI must be rejected");
            let msg = result
                .expect_err("HTTP JWKS URI must be rejected")
                .to_string();
            assert!(
                msg.contains("HTTPS") || msg.contains("https"),
                "Error message must mention HTTPS, got: {msg}"
            );
        }

        /// J2: A valid HTTPS JWKS URI must be accepted.
        #[test]
        fn j02_https_uri_is_accepted() {
            let uris = vec!["https://idp.example.com/.well-known/jwks.json".to_owned()];
            assert!(
                validate_jwks_uris_are_https(&uris).is_ok(),
                "HTTPS JWKS URI must be accepted"
            );
        }

        /// J3: Empty URI list is always valid (no JWT auth configured).
        #[test]
        fn j03_empty_list_is_ok() {
            assert!(
                validate_jwks_uris_are_https(&[]).is_ok(),
                "Empty URI list must be accepted"
            );
        }

        /// J4: A mixed list (one HTTPS, one HTTP) must be rejected and the bad URI named.
        #[test]
        fn j04_mixed_list_rejects_http_uri() {
            let uris = vec![
                "https://good.example.com/jwks".to_owned(),
                "http://bad.example.com/jwks".to_owned(),
            ];
            let result = validate_jwks_uris_are_https(&uris);
            assert!(
                result.is_err(),
                "List containing an HTTP URI must be rejected"
            );
            let msg = result
                .expect_err("List containing an HTTP URI must be rejected")
                .to_string();
            assert!(
                msg.contains("bad.example.com"),
                "Error message must identify the offending URI, got: {msg}"
            );
        }
    }

    /// F-013: the authentication bypass settings need a KMS built with the `insecure` feature.
    #[cfg(not(feature = "insecure"))]
    #[test]
    fn reject_auth_bypasses_requires_insecure_build() {
        let mut params = ServerParams::default();
        reject_auth_bypasses(&params).unwrap();

        params.google_cse.enable = true;
        reject_auth_bypasses(&params).unwrap();
        params.google_cse.disable_tokens_validation = true;
        let error = reject_auth_bypasses(&params).unwrap_err().to_string();
        assert!(
            error.contains(
                "google_cse_disable_tokens_validation requires a KMS built with the `insecure` \
                 feature"
            ),
            "{error}"
        );

        // A disabled integration is not refused
        params.google_cse.enable = false;
        reject_auth_bypasses(&params).unwrap();

        params.azure_ekm.disable_client_auth = true;
        reject_auth_bypasses(&params).unwrap();
        params.azure_ekm.enable = true;
        let error = reject_auth_bypasses(&params).unwrap_err().to_string();
        assert!(
            error.contains(
                "azure_ekm_disable_client_auth requires a KMS built with the `insecure` feature"
            ),
            "{error}"
        );
    }

    /// F-026: a browser page of another origin gets no `Access-Control-Allow-Origin` from the
    /// `/ms_dke` scope, for the preflight or the request itself.
    #[actix_web::test]
    async fn ms_dke_scope_denies_cross_origin_requests() {
        use actix_web::{http::header, test};

        let kms = crate::tests::test_utils::test_kms().await.unwrap();
        let allow_origin_of = async |cors: Cors, request: test::TestRequest| {
            let app = test::init_service(
                App::new()
                    .app_data(Data::from(kms.clone()))
                    .service(web::scope("/ms_dke").wrap(cors).service(ms_dke::decrypt)),
            )
            .await;
            // a CORS refusal is a service error: it carries no CORS header either
            test::try_call_service(&app, request.to_request())
                .await
                .ok()
                .and_then(|response| {
                    response
                        .headers()
                        .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                        .cloned()
                })
        };
        let preflight = || {
            test::TestRequest::default()
                .method(actix_web::http::Method::OPTIONS)
                .uri("/ms_dke/key/id/decrypt")
                .insert_header((header::ORIGIN, "https://evil.example"))
                .insert_header((header::ACCESS_CONTROL_REQUEST_METHOD, "POST"))
        };
        let post = || {
            test::TestRequest::post()
                .uri("/ms_dke/key/id/decrypt")
                .insert_header((header::ORIGIN, "https://evil.example"))
                .set_json(serde_json::json!({"alg": "RSA-OAEP-256", "value": "AAAA"}))
        };

        // control: the previous permissive policy does grant the foreign origin
        assert!(
            allow_origin_of(Cors::permissive(), preflight())
                .await
                .is_some()
        );

        assert_eq!(allow_origin_of(ms_dke_cors(), preflight()).await, None);
        assert_eq!(allow_origin_of(ms_dke_cors(), post()).await, None);
    }

    fn sample_aws_xks_params() -> aws_xks::AwsXksParams {
        aws_xks::AwsXksParams {
            region: "eu-west-3".to_owned(),
            service: "kms".to_owned(),
            sigv4_access_key_id: "access-key".to_owned(),
            sigv4_secret_access_key: "secret-key".to_owned(),
        }
    }

    #[test]
    fn aws_xks_reserved_identity_rejects_default_username() {
        let params = ServerParams {
            aws_xks_params: Some(sample_aws_xks_params()),
            default_username: AWS_XKS_SERVICE_USER.to_owned(),
            ..ServerParams::default()
        };

        let error = validate_aws_xks_reserved_identity_config(&params)
            .expect_err("reserved default_username must be rejected when AWS XKS is enabled");

        assert!(error.to_string().contains("default_username"));
    }

    #[test]
    fn aws_xks_reserved_identity_rejects_crypto_officer_user() {
        let mut params = ServerParams {
            aws_xks_params: Some(sample_aws_xks_params()),
            ..ServerParams::default()
        };
        params
            .crypto_officer
            .users
            .push(AWS_XKS_SERVICE_USER.to_owned());

        let error = validate_aws_xks_reserved_identity_config(&params).expect_err(
            "reserved AWS XKS service identity must be rejected in crypto_officer.users",
        );

        assert!(error.to_string().contains("crypto_officer.users"));
    }

    #[test]
    fn aws_xks_reserved_identity_validation_is_skipped_when_xks_disabled() {
        let mut params = ServerParams {
            default_username: AWS_XKS_SERVICE_USER.to_owned(),
            ..ServerParams::default()
        };
        params
            .crypto_officer
            .users
            .push(AWS_XKS_SERVICE_USER.to_owned());

        validate_aws_xks_reserved_identity_config(&params).unwrap();
    }

    #[tokio::test]
    async fn aws_xks_migration_allows_empty_default_username() {
        let mut clap_config = https_clap_config();
        clap_config.default_username.clear();
        clap_config.aws_xks_config.enable = true;
        clap_config.aws_xks_config.region = Some("eu-west-3".to_owned());
        clap_config.aws_xks_config.service = Some("kms".to_owned());
        clap_config.aws_xks_config.sigv4_access_key_id = Some("access-key".to_owned());
        clap_config.aws_xks_config.sigv4_secret_access_key = Some("secret-key".to_owned());

        let params = ServerParams::try_from(clap_config)
            .expect("server params with empty default_username must be accepted");
        let kms = Arc::new(
            KMS::instantiate(Arc::new(params))
                .await
                .expect("KMS instantiation with empty default_username must succeed"),
        );

        migrate_aws_xks_key_access(&kms)
            .await
            .expect("AWS XKS migration must not panic or fail for empty default_username");
    }

    /// Owned values behind a test [`NativeAuthStack`].
    struct TestAuthStack {
        kms: Arc<KMS>,
        auth_verifier: Option<Arc<AuthVerifierValidator>>,
        auth_verifier_session_realm: Option<Arc<str>>,
        jwt_configurations: Arc<Vec<JwtConfig>>,
        spire_cache: Arc<SpireTokenCache>,
        spire_auth_verifier_url: Url,
        vault_http_client: Arc<reqwest::Client>,
        spire_default_username: Arc<str>,
    }

    impl TestAuthStack {
        async fn new(auth_verifier: Option<Arc<AuthVerifierValidator>>) -> Self {
            Self {
                kms: crate::tests::test_utils::test_kms()
                    .await
                    .expect("test KMS"),
                auth_verifier,
                auth_verifier_session_realm: None,
                jwt_configurations: Arc::new(Vec::new()),
                spire_cache: SpireTokenCache::new(60),
                spire_auth_verifier_url: Url::parse("http://localhost").expect("url"),
                vault_http_client: Arc::new(reqwest::Client::new()),
                spire_default_username: Arc::from("default"),
            }
        }
    }

    #[actix_web::test]
    async fn ui_config_requires_browser_auth_when_auth_is_configured() {
        use actix_web::{
            http::{
                StatusCode,
                header::{COOKIE, SET_COOKIE},
            },
            test,
        };

        use crate::middlewares::{
            UiSession,
            auth_verifier_test_helpers::{auth_verifier_token, live_auth_verifier},
            test_ui_session_cookie,
        };

        async fn login(cookie: Data<UiSessionCookie>) -> HttpResponse {
            let session = UiSession {
                user_id: Some(UserId::from("alice@example.com")),
                ..UiSession::default()
            };
            HttpResponse::Ok()
                .insert_header((
                    SET_COOKIE,
                    cookie.set_cookie(&session).expect("session cookie"),
                ))
                .finish()
        }

        let auth = TestAuthStack::new(Some(live_auth_verifier().await)).await;
        let app = test::init_service(
            App::new()
                .app_data(Data::from(Arc::clone(&auth.kms)))
                .app_data(Data::new(test_ui_session_cookie()))
                .route("/test-login", web::post().to(login))
                .service(web::scope("/ui").service(wrap_native_auth(
                    web::scope("/config").service(get_ui_config),
                    ensure_auth_middleware(Arc::clone(&auth.kms), true),
                    &auth.stack(),
                ))),
        )
        .await;
        let request = || test::TestRequest::get().uri("/ui/config");
        let anonymous = test::call_service(&app, request().to_request()).await;
        assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED);

        let bearer = request()
            .insert_header((
                actix_web::http::header::AUTHORIZATION,
                format!("Bearer {}", auth_verifier_token("alice@example.com", None)),
            ))
            .to_request();
        assert_eq!(
            test::call_service(&app, bearer).await.status(),
            StatusCode::FORBIDDEN
        );

        let login_response = test::call_service(
            &app,
            test::TestRequest::post().uri("/test-login").to_request(),
        )
        .await;
        let cookie = login_response
            .headers()
            .get(SET_COOKIE)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(';').next())
            .expect("session cookie")
            .to_owned();
        let response =
            test::call_service(&app, request().insert_header((COOKIE, cookie)).to_request()).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers().get("cache-control").unwrap(),
            "private, no-store"
        );
        let flags: serde_json::Value = test::read_body_json(response).await;
        assert_eq!(
            flags,
            serde_json::json!({"kv": false, "hsm": false, "google_cse": false, "crypto_officer": false})
        );
    }

    impl TestAuthStack {
        const fn stack(&self) -> NativeAuthStack<'_> {
            NativeAuthStack {
                kms_server: &self.kms,
                use_api_token_auth: false,
                use_cert_auth: false,
                use_vault_token_auth: false,
                auth_verifier: &self.auth_verifier,
                auth_verifier_session_realm: &self.auth_verifier_session_realm,
                jwt_configurations: &self.jwt_configurations,
                spire_cache: &self.spire_cache,
                spire_auth_verifier_url: &self.spire_auth_verifier_url,
                vault_http_client: &self.vault_http_client,
                spire_default_username: &self.spire_default_username,
            }
        }
    }

    /// Regression (#863): the KV scopes are built with the shared native authentication stack, so
    /// an Auth Verifier bearer token authenticates there like on the default scope, a bearer
    /// caller (like `vault`/`bao`) may omit the Content-Type, and an anonymous request is refused
    /// once an Auth Verifier is configured.
    #[actix_web::test]
    async fn native_auth_stack_serves_kv_routes_to_auth_verifier_identities() {
        use actix_web::{http::StatusCode, test};

        use crate::middlewares::auth_verifier_test_helpers::{
            auth_verifier_token, live_auth_verifier,
        };

        let auth = TestAuthStack::new(Some(live_auth_verifier().await)).await;
        let app = test::init_service(
            App::new().app_data(Data::from(auth.kms.clone())).service(
                kv_scope("/v1/kv", kv::configure_routes, true, &auth.stack())
                    .guard(kv::mount_guard("/v1/kv")),
            ),
        )
        .await;
        let bearer = (
            actix_web::http::header::AUTHORIZATION,
            format!("Bearer {}", auth_verifier_token("alice@example.com", None)),
        );

        let put = test::TestRequest::put()
            .uri("/v1/kv/data/av-app")
            .insert_header(bearer.clone())
            .set_payload(r#"{"data":{"k":"v"}}"#)
            .to_request();
        let response = test::call_service(&app, put).await;
        let status = response.status();
        let body = test::read_body(response).await;
        assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));

        let list = test::TestRequest::get()
            .uri("/v1/kv/metadata/?list=true")
            .insert_header(bearer)
            .to_request();
        let body: serde_json::Value = test::call_and_read_body_json(&app, list).await;
        assert_eq!(
            body["data"]["keys"],
            serde_json::json!(["av-app"]),
            "{body}"
        );

        let anonymous = test::TestRequest::get()
            .uri("/v1/kv/metadata/?list=true")
            .to_request();
        let response = test::call_service(&app, anonymous).await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    /// `/health` and `/version` are read by the Web UI from the browser: when it is served from
    /// another origin (development, E2E tests) they must answer that origin like the other UI
    /// endpoints. Another origin gets no CORS headers, and callers without an `Origin` header
    /// (load balancers, `curl`) are not affected.
    #[actix_web::test]
    async fn health_and_version_answer_the_cors_origins_of_the_web_ui() {
        use actix_web::{
            http::{StatusCode, header},
            test,
        };

        let kms = crate::tests::test_utils::test_kms()
            .await
            .expect("test KMS");
        let app = test::init_service(
            App::new()
                .app_data(Data::from(kms))
                .service(public_endpoints(&["http://ui.example".to_owned()])),
        )
        .await;

        for path in ["/health", "/version"] {
            let allowed = test::TestRequest::get()
                .uri(path)
                .insert_header((header::ORIGIN, "http://ui.example"))
                .to_request();
            let response = test::call_service(&app, allowed).await;
            assert_eq!(response.status(), StatusCode::OK, "{path}");
            assert_eq!(
                response.headers().get(header::ACCESS_CONTROL_ALLOW_ORIGIN),
                Some(&header::HeaderValue::from_static("http://ui.example")),
                "{path}"
            );
            assert_eq!(
                response
                    .headers()
                    .get(header::ACCESS_CONTROL_ALLOW_CREDENTIALS),
                Some(&header::HeaderValue::from_static("true")),
                "{path}"
            );

            let other = test::TestRequest::get()
                .uri(path)
                .insert_header((header::ORIGIN, "http://other.example"))
                .to_request();
            let response = test::call_service(&app, other).await;
            assert!(
                response
                    .headers()
                    .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                    .is_none(),
                "{path}: another origin must not be able to read the answer"
            );

            let no_origin = test::TestRequest::get().uri(path).to_request();
            let response = test::call_service(&app, no_origin).await;
            assert_eq!(response.status(), StatusCode::OK, "{path}");
        }
    }

    /// Security regression (S24): the KV JSON extractor accepts any Content-Type for Vault
    /// clients, so a write carried by the ambient UI session cookie must use a non-safelisted
    /// Content-Type; a same-site sibling origin cannot forge one without a CORS preflight.
    /// Bodies are also checked to keep the Vault `errors` envelope on the real scope (S37).
    #[actix_web::test]
    async fn kv_scope_refuses_session_cookie_writes_without_json_content_type() {
        use actix_web::{
            http::{
                StatusCode,
                header::{CONTENT_TYPE, COOKIE, SET_COOKIE},
            },
            test,
        };

        use crate::middlewares::{UiSession, test_ui_session_cookie};

        async fn login(cookie: Data<UiSessionCookie>) -> HttpResponse {
            let session = UiSession {
                user_id: Some(UserId::from("alice@example.com")),
                ..UiSession::default()
            };
            HttpResponse::Ok()
                .insert_header((
                    SET_COOKIE,
                    cookie.set_cookie(&session).expect("session cookie"),
                ))
                .finish()
        }

        let auth = TestAuthStack::new(None).await;
        let app = test::init_service(
            App::new()
                .app_data(Data::from(auth.kms.clone()))
                .app_data(Data::new(test_ui_session_cookie()))
                .route("/login", web::post().to(login))
                .service(
                    kv_scope("/v1/kv", kv::configure_routes, false, &auth.stack())
                        .guard(kv::mount_guard("/v1/kv")),
                ),
        )
        .await;
        let login_response =
            test::call_service(&app, test::TestRequest::post().uri("/login").to_request()).await;
        let cookie = login_response
            .headers()
            .get(SET_COOKIE)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(';').next())
            .expect("session cookie")
            .to_owned();
        let body = r#"{"data":{"password":"hunter2"}}"#;

        for content_type in [
            None,
            Some("text/plain"),
            Some("application/x-www-form-urlencoded"),
            Some("multipart/form-data; boundary=x"),
        ] {
            let mut forged = test::TestRequest::post()
                .uri("/v1/kv/data/csrf")
                .insert_header((COOKIE, cookie.clone()))
                .set_payload(body);
            if let Some(content_type) = content_type {
                forged = forged.insert_header((CONTENT_TYPE, content_type));
            }
            let response = test::call_service(&app, forged.to_request()).await;
            assert_eq!(
                response.status(),
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "{content_type:?}"
            );
            let error: serde_json::Value = test::read_body_json(response).await;
            assert!(error["errors"].is_array(), "{error}");
        }
        let forged_delete = test::TestRequest::delete()
            .uri("/v1/kv/metadata/csrf")
            .insert_header((COOKIE, cookie.clone()))
            .insert_header((CONTENT_TYPE, "text/plain"))
            .to_request();
        assert_eq!(
            test::call_service(&app, forged_delete).await.status(),
            StatusCode::UNSUPPORTED_MEDIA_TYPE
        );
        let read = || {
            test::TestRequest::get()
                .uri("/v1/kv/data/csrf")
                .insert_header((COOKIE, cookie.clone()))
                .to_request()
        };

        let malformed = test::TestRequest::post()
            .uri("/v1/kv/data/csrf")
            .insert_header((COOKIE, cookie.clone()))
            .insert_header((CONTENT_TYPE, "application/json"))
            .set_payload("{")
            .to_request();
        let response = test::call_service(&app, malformed).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let error: serde_json::Value = test::read_body_json(response).await;
        assert!(error["errors"].is_array(), "{error}");

        // `cas = 0` is a create-only write: it succeeds only if none of the refused writes
        // above created the path.
        let json_write = test::TestRequest::post()
            .uri("/v1/kv/data/csrf")
            .insert_header((COOKIE, cookie.clone()))
            .insert_header((CONTENT_TYPE, "application/json; charset=utf-8"))
            .set_payload(r#"{"data":{"password":"hunter2"},"options":{"cas":0}}"#)
            .to_request();
        assert_eq!(
            test::call_service(&app, json_write).await.status(),
            StatusCode::OK,
            "a refused write must not have created the secret"
        );
        let secret: serde_json::Value = test::call_and_read_body_json(&app, read()).await;
        assert_eq!(secret["data"]["data"]["password"], "hunter2", "{secret}");

        // Without the cookie the request is not ambient-authenticated: the default user of
        // this auth-less server may still write without a Content-Type, as `bao` does.
        let tokenless = test::TestRequest::post()
            .uri("/v1/kv/data/vault-style")
            .set_payload(body)
            .to_request();
        assert_eq!(
            test::call_service(&app, tokenless).await.status(),
            StatusCode::OK
        );
    }

    /// Native-auth POST endpoints that exist only in non-FIPS builds.
    #[cfg(feature = "non-fips")]
    const TOKENIZE: &[&str] = &["/tokenize/hash"];
    #[cfg(not(feature = "non-fips"))]
    const TOKENIZE: &[&str] = &[];

    /// With the Vault token as the only configured method, a request without credentials must
    /// be rejected on every authenticated scope instead of running as `default_username`.
    #[actix_web::test]
    async fn vault_token_only_auth_rejects_requests_without_credentials() {
        use reqwest::{StatusCode, header::CONTENT_TYPE};

        let mut config = https_clap_config();
        config.tls = crate::config::TlsConfig::default();
        config.socket_server.start = false;
        config.vault.api_enabled = true;
        config.vault.auth_verifier_url = Some("http://127.0.0.1:9".to_owned());
        // No CSE endpoint is called: the bypass setting would only make the server refuse to start
        config.google_cse_config.disable_tokens_validation = false;
        let kms = crate::tests::test_utils::test_kms_with_config(config)
            .await
            .unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let server = Box::pin(prepare_kms_server(kms, Some(listener)))
            .await
            .unwrap();
        let handle = server.handle();
        actix_web::rt::spawn(server);

        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let status = |response: reqwest::Result<reqwest::Response>| response.unwrap().status();
        assert_eq!(
            status(client.get(format!("{base}/version")).send().await),
            StatusCode::OK
        );
        assert_eq!(
            status(client.get(format!("{base}/me")).send().await),
            StatusCode::UNAUTHORIZED
        );
        for path in [
            "/v1/inventory/cbom",
            "/events/subscriptions",
            "/events/dead_letters",
            "/certificates",
        ] {
            assert_eq!(
                status(client.get(format!("{base}{path}")).send().await),
                StatusCode::UNAUTHORIZED,
                "{path}"
            );
        }
        for path in ["/events/subscriptions/x", "/events/dead_letters/x"] {
            assert_eq!(
                status(client.delete(format!("{base}{path}")).send().await),
                StatusCode::UNAUTHORIZED,
                "{path}"
            );
        }
        let posts = [
            "/events/subscriptions",
            "/kmip/2_1",
            "/v1/crypto/keys",
            "/v1/secrets/password",
            "/v1/cms/sign",
            "/keys/disable",
            "/hsm/reload",
        ];
        for path in posts.iter().chain(TOKENIZE) {
            let response = client
                .post(format!("{base}{path}"))
                .header(CONTENT_TYPE, "application/json")
                .body("{}")
                .send()
                .await;
            assert_eq!(status(response), StatusCode::UNAUTHORIZED, "{path}");
        }
        handle.stop(false).await;
    }

    /// F-003 (#1486): without authentication the server serves every caller as
    /// `default_username`, so it only binds loopback unless explicitly opted in.
    #[test]
    fn check_unauthenticated_bind_cases() {
        for hostname in ["0.0.0.0", "::", "[::]", "10.0.0.1", "kms.example.com"] {
            let error = check_unauthenticated_bind(hostname, false, false).unwrap_err();
            assert!(
                error.to_string().contains("refusing to start"),
                "{hostname}: unexpected error: {error}"
            );
        }
        for hostname in ["127.0.0.1", "::1", "[::1]", "localhost", "LOCALHOST"] {
            check_unauthenticated_bind(hostname, false, false).unwrap();
        }
        for hostname in ["0.0.0.0", "::", "10.0.0.1", "127.0.0.1"] {
            check_unauthenticated_bind(hostname, true, false).unwrap();
        }
        check_unauthenticated_bind("0.0.0.0", false, true).unwrap();
    }

    /// A configuration refused by the 5.30 startup guards must leave the database untouched (no
    /// migration, no KEK binding): the previous release must still be able to open it.
    #[tokio::test]
    async fn refused_configuration_leaves_the_database_untouched() {
        let dir = tempfile::tempdir().unwrap();
        let sqlite_path = dir.path().join("kms-data");
        let mut config = https_clap_config();
        config.tls = crate::config::TlsConfig::default();
        config.socket_server.start = false;
        config.google_cse_config.disable_tokens_validation = false;
        config.http.hostname = "0.0.0.0".to_owned();
        config.db.sqlite_path = sqlite_path.clone();
        let params = ServerParams::try_from(config).unwrap();

        let error = Box::pin(start_kms_server(Arc::new(params), None, None, None))
            .await
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("no authentication method is configured"),
            "unexpected error: {error}"
        );
        assert!(!sqlite_path.join("kms.db").exists());
    }

    /// The admin realm `_` is refused with the other 5.30 startup checks, before the database
    /// is migrated (it used to be refused after `KMS::instantiate`).
    #[test]
    fn check_startup_params_refuses_the_admin_realm() {
        let mut config = https_clap_config();
        config.tls = crate::config::TlsConfig::default();
        config.google_cse_config.disable_tokens_validation = false;
        config.auth_verifier.auth_verifier_url = Some("https://127.0.0.1:9".to_owned());
        config.auth_verifier.auth_verifier_realm = Some(vec!["_".to_owned()]);
        let params = ServerParams::try_from(config).unwrap();
        let error = check_startup_params(&params).unwrap_err().to_string();
        assert!(error.contains("admin realm"), "unexpected error: {error}");
    }

    /// TM-S2-02: with OPA active, the Auth Verifier must list its accepted realms, before the
    /// database is opened; once listed, or without OPA, the configuration starts.
    #[test]
    fn check_startup_params_requires_auth_verifier_realms_with_opa() {
        let config = |opa: bool, realm: Option<&str>| {
            let mut config = https_clap_config();
            config.tls = crate::config::TlsConfig::default();
            config.google_cse_config.disable_tokens_validation = false;
            config.auth_verifier.auth_verifier_url = Some("https://127.0.0.1:9".to_owned());
            config.auth_verifier.auth_verifier_realm = realm.map(|realm| vec![realm.to_owned()]);
            if opa {
                config.opa.opa_url = Some("http://127.0.0.1:8181".to_owned());
                config.opa.opa_mode = "enforcing".to_owned();
            }
            ServerParams::try_from(config).unwrap()
        };
        let error = check_startup_params(&config(true, None))
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("auth_verifier_realm"),
            "unexpected error: {error}"
        );
        check_startup_params(&config(true, Some("kms"))).unwrap();
        check_startup_params(&config(false, None)).unwrap();
    }

    /// Every response carries HSTS, `Referrer-Policy` and `nosniff`; the UI (index page and static
    /// assets) overrides the global `frame-ancestors`-only CSP with its own script/style policy,
    /// while API responses keep the minimal one.
    #[actix_web::test]
    async fn test_security_headers_present() {
        use reqwest::header::{
            CONTENT_SECURITY_POLICY, REFERRER_POLICY, STRICT_TRANSPORT_SECURITY,
            X_CONTENT_TYPE_OPTIONS,
        };

        let ui_dir = tempfile::tempdir().unwrap();
        std::fs::write(ui_dir.path().join("index.html"), "<html></html>").unwrap();
        std::fs::write(ui_dir.path().join("app.js"), "// asset").unwrap();

        let mut config = https_clap_config();
        config.tls = crate::config::TlsConfig::default();
        config.http.hostname = "127.0.0.1".to_owned();
        config.socket_server.start = false;
        config.ui_config.enable = true;
        config.ui_config.index_html_folder = Some(ui_dir.path().to_string_lossy().into_owned());
        // No CSE endpoint is called: the bypass setting would only make the server refuse to start
        config.google_cse_config.disable_tokens_validation = false;
        let kms = crate::tests::test_utils::test_kms_with_config(config)
            .await
            .unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let server = Box::pin(prepare_kms_server(kms, Some(listener)))
            .await
            .unwrap();
        let handle = server.handle();
        actix_web::rt::spawn(server);

        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let header = |response: &reqwest::Response, name: &reqwest::header::HeaderName| {
            response
                .headers()
                .get(name)
                .map(|v| v.to_str().unwrap().to_owned())
        };

        let version = client.get(format!("{base}/version")).send().await.unwrap();
        assert_eq!(version.status(), reqwest::StatusCode::OK);
        assert_eq!(
            header(&version, &STRICT_TRANSPORT_SECURITY).as_deref(),
            Some("max-age=31536000")
        );
        assert_eq!(
            header(&version, &REFERRER_POLICY).as_deref(),
            Some("same-origin")
        );
        assert_eq!(
            header(&version, &X_CONTENT_TYPE_OPTIONS).as_deref(),
            Some("nosniff")
        );
        let api_csp = header(&version, &CONTENT_SECURITY_POLICY).unwrap();
        assert!(!api_csp.contains("default-src"), "{api_csp}");

        for path in ["/ui/login", "/ui/app.js"] {
            let response = client.get(format!("{base}{path}")).send().await.unwrap();
            assert_eq!(response.status(), reqwest::StatusCode::OK, "{path}");
            let csp = header(&response, &CONTENT_SECURITY_POLICY).unwrap();
            assert!(csp.contains("default-src 'self'"), "{path}: {csp}");
            assert!(csp.contains("'wasm-unsafe-eval'"), "{path}: {csp}");
            assert_eq!(
                header(&response, &STRICT_TRANSPORT_SECURITY).as_deref(),
                Some("max-age=31536000"),
                "{path}"
            );
        }
        handle.stop(false).await;
    }
}

#[cfg(test)]
mod characterization_tests {
    //! Tests pinning the composition of `derive_session_key_from_url` (v2 domain separation,
    //! URL-bound salt, secret = decoded `ui_session_salt`) and the `ui_session_salt` validation.

    use base64::{
        Engine,
        engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    };
    use cosmian_kms_server_database::reexport::cosmian_kms_crypto::crypto::password_derivation::{
        FIPS_MIN_SALT_SIZE, derive_key_from_password,
    };
    use openssl::hash::{MessageDigest, hash};

    use super::{decode_session_salt, derive_session_key_from_url};

    /// Bytes `0..32` as hex (32 distinct values).
    const SALT_A: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
    /// Bytes `32..64` as hex.
    const SALT_B: &str = "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f";
    /// `SALT_A` with a different last byte.
    const SALT_C: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1eff";

    const INPUTS: [(&str, &str); 3] = [
        ("https://kms.example.com", SALT_A),
        ("http://localhost:9998", SALT_B),
        ("", SALT_C),
    ];

    /// 32 distinct bytes whose base64 encodings use `+` (standard) resp. `-` (URL-safe).
    fn random_looking_bytes() -> Vec<u8> {
        (0..32_u8)
            .map(|i| i.wrapping_mul(37).wrapping_add(250))
            .collect()
    }

    /// FIPS builds derive the key with PBKDF2.
    #[cfg(not(feature = "non-fips"))]
    const GOLDEN: [&str; 3] = [
        "395377feda45eaddd3e50cb8b24cc025790610393164bda2207bbb8d76ae71d29afa727badcdeba7fa07489c35fbc97af01bbe53ec186342f6b630564d51bd22",
        "741612cd4063084fa523e51c10773df74940b1fa124dbcf9e262deb2a131f74b151c17efd4ebfb17fe9666773a0a021d0c80befe48dc50ea28e3b48c192cb236",
        "bd5192a2d925f68162686a91d9090799e5215616db1885a82692e58572d05c85bc89f5cae13582dc0f80a92c517e44f9d488ca5103c5ede1c2c7764fe03f3128",
    ];

    /// Non-FIPS builds derive the key with Argon2.
    #[cfg(feature = "non-fips")]
    const GOLDEN: [&str; 3] = [
        "aa7240ef7ac6dd83b4ce60265e45f12c629f8db7e79c6f9622de4758f4a12c8759b614fe3a1ceb50906a56d9cf257b51a6d280074df7688e5d5478cc75bece51",
        "e451559d4203d2d4d5bad87b46f98e061134f8d1574bf923924e25c5fe913bbbbdb7d8afd07db827de16b2a08f97899d63165b0ce99f6dfdadbdedf79d46dc40",
        "0c8a2088ebcbc2ece543a5c8e35a72e464575d50b4b4f29235e7df1cc336a2da9b8876e6554db3c70f5d7d2546501709eb75d6b7b97be05ce0a57086777ae91e",
    ];

    /// Pins the derived bytes (a silent KDF change would log every user out) and re-derives
    /// each key by hand: salt = `SHA-256("cosmian-kms-ui-session-v2" || url)[..16]`,
    /// password = the hex-decoded `ui_session_salt`. Contract change from v1 (URL as password).
    #[test]
    fn characterization_derive_session_key_from_url_golden() {
        let mut pinned = Vec::new();
        for (url, salt_hex) in INPUTS {
            let digest = hash(
                MessageDigest::sha256(),
                &[b"cosmian-kms-ui-session-v2".as_slice(), url.as_bytes()].concat(),
            )
            .unwrap();
            let salt = digest.first_chunk::<FIPS_MIN_SALT_SIZE>().unwrap();
            let secret = hex::decode(salt_hex).unwrap();
            let expected = derive_key_from_password::<64>(salt, &secret).unwrap();
            let derived = derive_session_key_from_url(url, salt_hex).unwrap();
            assert_eq!(&*derived, &*expected, "url {url:?}");
            pinned.push(hex::encode(&*derived));
        }
        assert_eq!(pinned, GOLDEN.to_vec());
    }

    #[test]
    fn characterization_derive_session_key_from_url_is_deterministic() {
        let a = derive_session_key_from_url("https://kms.example.com", SALT_A).unwrap();
        let b = derive_session_key_from_url("https://kms.example.com", SALT_A).unwrap();
        let c = derive_session_key_from_url("https://kms.example.com", SALT_C).unwrap();
        assert_eq!(&*a, &*b);
        assert_ne!(&*a, &*c);
        assert_eq!(a.len(), 64);
    }

    #[test]
    fn derive_session_key_rejects_weak_salt() {
        derive_session_key_from_url("https://kms.example.com", "salt-seed").unwrap_err();
    }

    #[test]
    fn decode_session_salt_cases() {
        let bytes = random_looking_bytes();
        let std_b64 = STANDARD.encode(&bytes);
        let url_b64 = URL_SAFE_NO_PAD.encode(&bytes);
        assert!(std_b64.contains('+') && url_b64.contains('-'));

        // Accepted: hex (any case) and base64 (standard/URL-safe, padded or not).
        for ok in [
            SALT_A.to_owned(),
            SALT_A.to_ascii_uppercase(),
            hex::encode(&bytes),
            std_b64.clone(),
            std_b64.trim_end_matches('=').to_owned(),
            url_b64,
        ] {
            let decoded = decode_session_salt(&ok).unwrap_or_else(|e| panic!("{ok}: {e}"));
            assert!(decoded.len() >= 32, "{ok}");
        }

        // Rejected: passphrases, short or low-entropy values, odd/short hex, short base64.
        for bad in [
            String::new(),
            "passphrase".to_owned(),
            "changemechangemechangemechangeme".to_owned(),
            "not a salt but a passphrase with spaces".to_owned(),
            "a".repeat(64),
            "ab".repeat(32),
            "0123456789abcdef".repeat(4),
            SALT_A[..62].to_owned(),
            SALT_A[..63].to_owned(),
            STANDARD.encode(&bytes[..31]),
            STANDARD.encode((0..32_u8).map(|i| i % 15).collect::<Vec<_>>()),
        ] {
            let err = decode_session_salt(&bad).expect_err(&bad);
            assert!(
                err.to_string().contains("ui_session_salt must be random"),
                "{bad}: {err}"
            );
        }
    }
}
