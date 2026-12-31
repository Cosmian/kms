//! Unit tests for the AWS XKS proxy authorization model (issue #1093).
//!
//! These tests exercise the handler *inner* functions directly (bypassing the `SigV4`
//! middleware, which is validated separately) to assert that:
//! - XKS operations run as the reserved [`AWS_XKS_SERVICE_USER`] least-privilege identity,
//!   while the keys stay owned by `default_username` so operators keep administering them;
//! - any `SigV4`-authenticated caller ARN can use a key (the #1093 regression);
//! - the XKS endpoints cannot reach arbitrary non-XKS keys owned by `default_username`;
//! - already-shipped keys are migrated so the reserved identity can operate them.

use std::{collections::HashSet, sync::Arc};

use actix_web::{HttpRequest, test::TestRequest};
use base64::{Engine, engine::general_purpose::STANDARD};
use cosmian_kms_access::access::Access;
use cosmian_kms_server_database::reexport::cosmian_kmip::{
    kmip_0::kmip_types::{
        CryptographicUsageMask, ErrorReason, RevocationReason, RevocationReasonCode,
    },
    kmip_2_1::{
        KmipOperation,
        kmip_attributes::Attributes,
        kmip_objects::ObjectType,
        kmip_operations::{Create, Destroy, Get, GetAttributes, Revoke},
        kmip_types::{CryptographicAlgorithm, KeyFormatType, UniqueIdentifier},
    },
};
use time::OffsetDateTime;

use super::{
    AWS_XKS_SERVICE_USER,
    encrypt_decrypt::{
        DecryptRequest, EncryptRequest, EncryptResponse, EncryptionAlgorithm,
        RequestMetadata as CryptoRequestMetadata, decrypt_inner, encrypt_inner,
    },
    key_metadata::{
        GetKeyMetadataRequest, KeyUsage, RequestMetadata as MetadataRequestMetadata, create_key,
        get_key_metadata_inner,
    },
};
use crate::{
    core::KMS,
    error::KmsError,
    middlewares::UserId,
    result::KResult,
    start_kms_server::migrate_aws_xks_key_access,
    tests::test_utils::{https_clap_config, test_kms, test_kms_with_config},
};

fn http_req() -> HttpRequest {
    TestRequest::default().to_http_request()
}

fn revoke_request(key_id: &str) -> Revoke {
    Revoke {
        unique_identifier: Some(UniqueIdentifier::TextString(key_id.to_owned())),
        revocation_reason: RevocationReason {
            revocation_reason_code: RevocationReasonCode::CessationOfOperation,
            revocation_message: None,
        },
        compromise_occurrence_date: None,
        cascade: false,
    }
}

fn destroy_request(key_id: &str) -> Destroy {
    Destroy {
        unique_identifier: Some(UniqueIdentifier::TextString(key_id.to_owned())),
        remove: true,
        cascade: false,
        expected_object_type: None,
    }
}

/// Is this result a rejection caused by missing permissions (as opposed to, say, a key
/// lifecycle violation)? Used to assert *why* an operation was denied.
///
/// Unauthorized access is reported as "not found" on some paths, because the server
/// deliberately does not disclose the existence of objects the caller cannot access.
fn is_permission_error<T>(result: &KResult<T>) -> bool {
    match result {
        Ok(_) => false,
        Err(e) => matches!(
            e,
            KmsError::Unauthorized(_)
                | KmsError::ItemNotFound(_)
                | KmsError::Kmip21Error(
                    ErrorReason::Permission_Denied
                        | ErrorReason::Item_Not_Found
                        | ErrorReason::Object_Not_Found,
                    _
                )
        ),
    }
}

fn metadata_request(arn: &str, operation: &str) -> GetKeyMetadataRequest {
    GetKeyMetadataRequest {
        requestMetadata: MetadataRequestMetadata {
            awsPrincipalArn: arn.to_owned(),
            awsSourceVpc: None,
            awsSourceVpce: None,
            kmsOperation: operation.to_owned(),
            kmsRequestId: "req-metadata".to_owned(),
        },
    }
}

fn crypto_meta(arn: &str, operation: &str) -> CryptoRequestMetadata {
    CryptoRequestMetadata {
        awsPrincipalArn: arn.to_owned(),
        awsSourceVpc: None,
        awsSourceVpce: None,
        kmsKeyArn: "arn:aws:kms:us-east-1:123456789012:key/xks-test".to_owned(),
        kmsOperation: operation.to_owned(),
        kmsRequestId: "req-crypto".to_owned(),
        kmsViaService: None,
    }
}

fn encrypt_request(arn: &str, plaintext: &[u8]) -> EncryptRequest {
    EncryptRequest {
        requestMetadata: crypto_meta(arn, "Encrypt"),
        plaintext: STANDARD.encode(plaintext),
        encryptionAlgorithm: EncryptionAlgorithm::AES_GCM,
        additionalAuthenticatedData: None,
        ciphertextDataIntegrityValueAlgorithm: None,
    }
}

fn decrypt_request(arn: &str, enc: &EncryptResponse) -> DecryptRequest {
    DecryptRequest {
        requestMetadata: crypto_meta(arn, "Decrypt"),
        ciphertext: enc.ciphertext.clone(),
        ciphertextMetadata: enc.ciphertextMetadata.clone(),
        encryptionAlgorithm: EncryptionAlgorithm::AES_GCM,
        additionalAuthenticatedData: None,
        initializationVector: enc.initializationVector.clone(),
        authenticationTag: enc.authenticationTag.clone(),
    }
}

/// Provision an XKS key through the public `create_key` path with the given caller ARN.
async fn provision_xks_key(kms: &Arc<KMS>, key_id: &str, creator_arn: &str) -> KResult<()> {
    create_key(
        http_req(),
        metadata_request(creator_arn, "CreateKey"),
        key_id.to_owned(),
        kms,
    )
    .await
    .map_err(|e| crate::error::KmsError::ServerError(format!("create_key failed: {e:?}")))?;
    Ok(())
}

/// Create an AES-256 symmetric key owned by `owner` **without** the `aws-xks` tag, to model
/// a non-XKS key that must remain unreachable from the XKS endpoints.
async fn create_plain_symmetric_key(kms: &Arc<KMS>, key_id: &str, owner: &UserId) -> KResult<()> {
    let uid = UniqueIdentifier::TextString(key_id.to_owned());
    let mut attributes = Attributes {
        cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
        cryptographic_length: Some(256),
        cryptographic_usage_mask: Some(
            CryptographicUsageMask::Encrypt | CryptographicUsageMask::Decrypt,
        ),
        key_format_type: Some(KeyFormatType::TransparentSymmetricKey),
        object_type: Some(ObjectType::SymmetricKey),
        unique_identifier: Some(uid.clone()),
        // Backdate activation so the key is Active (mirrors `create_key`), ensuring any
        // rejection is due to authorization rather than key state.
        activation_date: Some(OffsetDateTime::now_utc() - time::Duration::minutes(1)),
        ..Attributes::default()
    };
    attributes.set_tags(&kms.params.vendor_identification, ["not-xks"])?;
    let create = Create {
        object_type: ObjectType::SymmetricKey,
        attributes,
        protection_storage_masks: None,
    };
    kms.create(create, owner).await?;
    Ok(())
}

#[tokio::test]
async fn create_key_keeps_operator_ownership_and_grants_reserved_identity() -> KResult<()> {
    let kms = test_kms().await?;
    let key_id = "xks-key-ownership";
    let creator = UserId::from("arn:aws:iam::1:role/Creator");
    let xks_service_user = UserId::from(AWS_XKS_SERVICE_USER);
    provision_xks_key(&kms, key_id, "arn:aws:iam::1:role/Creator").await?;

    // Ownership stays with `default_username` so operators keep full administrative control
    // (list / revoke / destroy / export) over XKS keys.
    assert!(
        kms.database
            .is_object_owned_by(key_id, &UserId::from(kms.params.default_username.as_str()))
            .await?
    );
    // The caller ARN gets no rights at all: usage must not be bound to a transient principal.
    let arn_ops = kms
        .database
        .list_user_operations_on_object(key_id, &creator, false)
        .await?;
    assert!(arn_ops.is_empty(), "caller ARN must not receive any grant");

    // The reserved identity holds exactly the three operations XKS needs — no more.
    let ops = kms
        .database
        .list_user_operations_on_object(key_id, &xks_service_user, false)
        .await?;
    assert_eq!(
        ops,
        HashSet::from([
            KmipOperation::Encrypt,
            KmipOperation::Decrypt,
            KmipOperation::GetAttributes,
        ]),
        "the XKS identity must be a least-privilege delegate"
    );

    // Both the protected `_aws_xks` marker and the legacy `aws-xks` discovery alias are set.
    let tags = kms.database.retrieve_tags(key_id).await?;
    assert!(tags.contains("_aws_xks"));
    assert!(tags.contains("aws-xks"));
    Ok(())
}

#[tokio::test]
async fn create_key_succeeds_when_privileged_users_are_configured() -> KResult<()> {
    // Regression guard: XKS keys must be created under an identity accepted by
    // `enforce_create_permission`. Creating them under a non-privileged identity would break
    // `CreateKey` on every deployment that configures `privileged_users`.
    let mut clap_config = https_clap_config();
    clap_config.privileged_users = Some(vec!["someone-else@acme.com".to_owned()]);
    let kms = test_kms_with_config(clap_config).await?;

    provision_xks_key(&kms, "xks-key-privileged", "arn:aws:iam::1:role/Creator").await?;

    // And the key is immediately usable through the XKS endpoints.
    let enc = encrypt_inner(
        http_req(),
        encrypt_request("arn:aws:iam::1:role/Alice", b"payload"),
        "xks-key-privileged".to_owned(),
        &kms,
    )
    .await?;
    assert_ne!(enc.ciphertext.len(), 0);
    Ok(())
}

#[tokio::test]
async fn encrypt_uses_a_fresh_random_iv_per_call() -> KResult<()> {
    let kms = test_kms().await?;
    let key_id = "xks-key-fresh-iv";
    provision_xks_key(&kms, key_id, "arn:aws:iam::1:role/Creator").await?;

    let mut ivs = HashSet::new();
    for _ in 0..8 {
        let enc = encrypt_inner(
            http_req(),
            encrypt_request("arn:aws:iam::1:role/Alice", b"same plaintext"),
            key_id.to_owned(),
            &kms,
        )
        .await?;
        assert!(
            ivs.insert(enc.initializationVector),
            "two encryptions with the same key reused an IV"
        );
    }
    Ok(())
}

#[tokio::test]
async fn create_key_is_idempotent_and_repairs_missing_grant() -> KResult<()> {
    let kms = test_kms().await?;
    let key_id = "xks-key-idempotent";
    let xks_service_user = UserId::from(AWS_XKS_SERVICE_USER);
    provision_xks_key(&kms, key_id, "arn:aws:iam::1:role/Creator").await?;

    // A second CreateKey for the same id (AWS retries) must succeed and leave the grant intact.
    provision_xks_key(&kms, key_id, "arn:aws:iam::1:role/Other").await?;

    let ops = kms
        .database
        .list_user_operations_on_object(key_id, &xks_service_user, false)
        .await?;
    assert!(ops.contains(&KmipOperation::Encrypt));
    assert!(ops.contains(&KmipOperation::Decrypt));

    // The key is still usable after the repeated call.
    let enc = encrypt_inner(
        http_req(),
        encrypt_request("arn:aws:iam::1:role/Alice", b"still works"),
        key_id.to_owned(),
        &kms,
    )
    .await?;
    let dec = decrypt_inner(
        http_req(),
        decrypt_request("arn:aws:iam::1:role/Bob", &enc),
        key_id.to_owned(),
        &kms,
    )
    .await?;
    assert_eq!(STANDARD.decode(dec.plaintext).unwrap(), b"still works");
    Ok(())
}

#[tokio::test]
async fn create_key_rejects_existing_non_xks_symmetric_key() -> KResult<()> {
    let kms = test_kms().await?;
    let key_id = "plain-key-create-collision";
    let default_username = UserId::from(kms.params.default_username.as_str());
    let xks_service_user = UserId::from(AWS_XKS_SERVICE_USER);
    create_plain_symmetric_key(&kms, key_id, &default_username).await?;

    let err = create_key(
        http_req(),
        metadata_request("arn:aws:iam::1:role/Attacker", "CreateKey"),
        key_id.to_owned(),
        &kms,
    )
    .await;
    let Err(err) = err else {
        panic!("CreateKey must reject collisions with non-XKS symmetric keys");
    };

    assert!(matches!(
        err.errorName,
        super::error::XksErrorName::Internal
    ));
    assert_eq!(
        err.errorMessage.as_deref(),
        Some(
            "Key plain-key-create-collision already exists and is not an AWS XKS key; refusing to grant XKS access"
        )
    );

    let ops = kms
        .database
        .list_user_operations_on_object(key_id, &xks_service_user, false)
        .await?;
    assert!(
        ops.is_empty(),
        "the reserved XKS identity must not gain access to a non-XKS key"
    );
    Ok(())
}

#[tokio::test]
async fn operator_retains_administrative_control() -> KResult<()> {
    // Regression guard: XKS keys must stay administrable. If the reserved identity owned
    // them, no operator could monitor, revoke, destroy, or export XKS keys, because the
    // authorization model grants nothing to non-owners without an explicit grant.
    //
    // This is the identity (the API token acting as `default_username`; a TLS certificate CN
    // or JWT subject equal to it is refused) that a designated Crypto Officer must hold in order to
    // monitor and manage the lifecycle of XKS keys — AWS never triggers any of this itself
    // (the XKS proxy spec has no list/rotate/delete endpoint), so it must be reachable
    // through the normal `ckms`/Web UI surface. See `README.md` and
    // `documentation/docs/integrations/cloud_providers/aws/xks.md`.
    let kms = test_kms().await?;
    let key_id = "xks-key-admin-control";
    provision_xks_key(&kms, key_id, "arn:aws:iam::1:role/Creator").await?;
    let operator = kms.params.default_username.clone();
    let operator_id = UserId::from(operator.clone());

    // Monitor: the operator sees the key among the objects they own (equivalent to `Locate`
    // by tag through `ckms`/Web UI) and can read its attributes.
    let owned = kms.list_owned_objects(&operator_id).await?;
    assert!(
        owned.iter().any(|o| o.object_id.to_string() == key_id),
        "operator must still see XKS keys in their owned objects"
    );
    kms.get_attributes(
        GetAttributes {
            unique_identifier: Some(UniqueIdentifier::TextString(key_id.to_owned())),
            attribute_reference: None,
        },
        &operator_id,
    )
    .await?;

    // Manage: the operator can perform the full administrative lifecycle on it.
    kms.revoke(revoke_request(key_id), &operator_id).await?;
    kms.destroy(destroy_request(key_id), &operator_id).await?;
    Ok(())
}

#[tokio::test]
async fn reserved_xks_identity_cannot_be_used_as_the_monitoring_operator() -> KResult<()> {
    // The Crypto Officer responsible for monitoring/managing XKS keys must never be the
    // reserved `AWS_XKS_SERVICE_USER` delegate: that identity is intentionally unreachable
    // through any real credential (TLS/OIDC/SPIRE/UI session — see
    // `reject_reserved_service_identity` in `middlewares/mod.rs`), and even if it were
    // reachable, it only holds Encrypt/Decrypt/GetAttributes, never Revoke/Destroy/Get.
    use crate::middlewares::reject_reserved_service_identity;

    assert!(
        reject_reserved_service_identity(&UserId::from(AWS_XKS_SERVICE_USER)).is_err(),
        "the reserved AWS XKS service identity must stay unreachable through any \
         externally-authenticated path, including for monitoring purposes"
    );
    Ok(())
}

#[tokio::test]
async fn xks_identity_cannot_perform_administrative_operations() -> KResult<()> {
    // The reserved identity is a least-privilege delegate: it may encrypt/decrypt but must
    // never be able to revoke or destroy the key. The assertions check the *reason* for the
    // rejection so the test cannot pass because of an unrelated lifecycle error.
    let kms = test_kms().await?;
    let key_id = "xks-key-least-privilege";
    let xks_service_user = UserId::from(AWS_XKS_SERVICE_USER);
    provision_xks_key(&kms, key_id, "arn:aws:iam::1:role/Creator").await?;

    let revoked = kms.revoke(revoke_request(key_id), &xks_service_user).await;
    assert!(
        is_permission_error(&revoked),
        "revoke by the XKS identity must be denied for lack of permission, got: {revoked:?}"
    );

    let destroyed = kms
        .destroy(destroy_request(key_id), &xks_service_user)
        .await;
    assert!(
        is_permission_error(&destroyed),
        "destroy by the XKS identity must be denied for lack of permission, got: {destroyed:?}"
    );

    // Most importantly, it must not be able to export the key material. The grant covers
    // `GetAttributes` only; `Get` is deliberately excluded so the XKS endpoints can never be
    // used to exfiltrate key bytes.
    let exported = kms
        .get(
            Get {
                unique_identifier: Some(UniqueIdentifier::TextString(key_id.to_owned())),
                ..Default::default()
            },
            &xks_service_user,
        )
        .await;
    assert!(
        is_permission_error(&exported),
        "the XKS identity must not be able to export key material, got: {:?}",
        exported.map(|_| "<key material returned>")
    );

    // The operator (owner) is unaffected and can still administer the key.
    let operator = UserId::from(kms.params.default_username.clone());
    kms.revoke(revoke_request(key_id), &operator).await?;
    Ok(())
}

#[tokio::test]
async fn non_creator_arn_can_encrypt_and_decrypt() -> KResult<()> {
    // Regression test for issue #1093: key usage must not depend on the caller ARN.
    let kms = test_kms().await?;
    let key_id = "xks-key-regression";
    provision_xks_key(&kms, key_id, "arn:aws:iam::1:role/Creator").await?;

    let plaintext = b"Hello XKS World!";
    // A different ARN than the creator encrypts.
    let enc = encrypt_inner(
        http_req(),
        encrypt_request("arn:aws:iam::1:role/Alice", plaintext),
        key_id.to_owned(),
        &kms,
    )
    .await?;

    // Yet another ARN decrypts and recovers the original plaintext.
    let dec = decrypt_inner(
        http_req(),
        decrypt_request("arn:aws:iam::1:role/Bob", &enc),
        key_id.to_owned(),
        &kms,
    )
    .await?;

    let recovered = STANDARD.decode(dec.plaintext).unwrap();
    assert_eq!(recovered, plaintext);
    Ok(())
}

#[tokio::test]
async fn get_key_metadata_works_for_any_arn() -> KResult<()> {
    let kms = test_kms().await?;
    let key_id = "xks-key-metadata";
    provision_xks_key(&kms, key_id, "arn:aws:iam::1:role/Creator").await?;

    let md = get_key_metadata_inner(
        http_req(),
        metadata_request("arn:aws:iam::1:role/Stranger", "GetKeyMetadata"),
        key_id.to_owned(),
        &kms,
    )
    .await
    .expect("get_key_metadata_inner failed");

    assert_eq!(md.keySpec, "AES_256");
    assert_eq!(md.keyStatus, "ENABLED");
    assert!(md.keyUsage.contains(&KeyUsage::Encrypt));
    assert!(md.keyUsage.contains(&KeyUsage::Decrypt));
    Ok(())
}

#[tokio::test]
async fn xks_cannot_reach_non_xks_admin_key() -> KResult<()> {
    // A non-XKS key owned by `default_username` must not be usable through the XKS endpoint:
    // the reserved identity neither owns it nor holds a grant.
    let kms = test_kms().await?;
    let key_id = "admin-only-key";
    let default_username = UserId::from(kms.params.default_username.as_str());
    create_plain_symmetric_key(&kms, key_id, &default_username).await?;

    let result = encrypt_inner(
        http_req(),
        encrypt_request("arn:aws:iam::1:role/Attacker", b"secret"),
        key_id.to_owned(),
        &kms,
    )
    .await;

    assert!(
        result.is_err(),
        "XKS encrypt must be rejected for a non-XKS admin-owned key"
    );
    Ok(())
}

#[tokio::test]
async fn startup_reconcile_backfills_system_tag_without_auto_granting_mutable_tag() -> KResult<()> {
    // 1. A key carrying only the mutable `aws-xks` user tag and NO direct `[aws-xks-service]`
    //    grant must NEVER receive automatic ACL grants at startup (operator confirmation is
    //    required so a user-planted `aws-xks` tag cannot trigger service access).
    let kms = test_kms().await?;
    let xks_service_user = UserId::from(AWS_XKS_SERVICE_USER);
    let previous_default_user = UserId::from("legacy-admin@acme.com");
    let owner = UserId::from(kms.params.default_username.as_str());

    let unconfirmed_id = "legacy-xks-unconfirmed";
    let mut attributes = Attributes {
        cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
        cryptographic_length: Some(256),
        cryptographic_usage_mask: Some(
            CryptographicUsageMask::Encrypt | CryptographicUsageMask::Decrypt,
        ),
        key_format_type: Some(KeyFormatType::TransparentSymmetricKey),
        object_type: Some(ObjectType::SymmetricKey),
        unique_identifier: Some(UniqueIdentifier::TextString(unconfirmed_id.to_owned())),
        activation_date: Some(OffsetDateTime::now_utc() - time::Duration::minutes(1)),
        ..Attributes::default()
    };
    attributes.set_tags(&kms.params.vendor_identification, ["aws-xks"])?;
    kms.create(
        Create {
            object_type: ObjectType::SymmetricKey,
            attributes,
            protection_storage_masks: None,
        },
        &previous_default_user,
    )
    .await?;

    // 2. An already-granted legacy key (direct restricted grant: Encrypt + GetAttributes only,
    //    no Decrypt, owned by `default_username`, lacking `_aws_xks`) keeps its exact
    //    restricted grant and receives `_aws_xks` on reconcile without broadening its ACL.
    let granted_id = "legacy-xks-granted-restricted";
    let mut granted_attrs = Attributes {
        cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
        cryptographic_length: Some(256),
        cryptographic_usage_mask: Some(
            CryptographicUsageMask::Encrypt | CryptographicUsageMask::Decrypt,
        ),
        key_format_type: Some(KeyFormatType::TransparentSymmetricKey),
        object_type: Some(ObjectType::SymmetricKey),
        unique_identifier: Some(UniqueIdentifier::TextString(granted_id.to_owned())),
        activation_date: Some(OffsetDateTime::now_utc() - time::Duration::minutes(1)),
        ..Attributes::default()
    };
    granted_attrs.set_tags(&kms.params.vendor_identification, ["aws-xks"])?;
    kms.create(
        Create {
            object_type: ObjectType::SymmetricKey,
            attributes: granted_attrs,
            protection_storage_masks: None,
        },
        &owner,
    )
    .await?;
    kms.grant_access(
        &Access {
            unique_identifier: Some(UniqueIdentifier::TextString(granted_id.to_owned())),
            user_id: AWS_XKS_SERVICE_USER.to_owned(),
            operation_types: vec![KmipOperation::Encrypt, KmipOperation::GetAttributes],
        },
        &owner,
    )
    .await?;

    // 3. A granted AES-256 key owned by another user (here a previous default user) is not
    //    an XKS key `CreateKey` would accept, so it never receives the protected tag.
    let foreign_id = "granted-foreign-owner";
    create_granted_aes_key(&kms, foreign_id, 256, &previous_default_user).await?;

    // Encrypt before reconcile to verify same UID + ciphertext continuity after reconcile.
    let enc = encrypt_inner(
        http_req(),
        encrypt_request("arn:aws:iam::1:role/Alice", b"data"),
        granted_id.to_owned(),
        &kms,
    )
    .await?;

    migrate_aws_xks_key_access(&kms).await?;

    // Unconfirmed key still has no grant and no `_aws_xks`.
    let unconfirmed_ops = kms
        .database
        .list_user_operations_on_object(unconfirmed_id, &xks_service_user, false)
        .await?;
    assert!(
        unconfirmed_ops.is_empty(),
        "mutable `aws-xks` tag must never trigger automatic grants: {unconfirmed_ops:?}"
    );
    assert!(
        !kms.database
            .retrieve_tags(unconfirmed_id)
            .await?
            .contains("_aws_xks")
    );

    assert!(
        !kms.database
            .retrieve_tags(foreign_id)
            .await?
            .contains("_aws_xks")
    );

    // Granted legacy key received `_aws_xks`, kept `aws-xks`, and did NOT have Decrypt re-granted.
    let granted_tags = kms.database.retrieve_tags(granted_id).await?;
    assert!(granted_tags.contains("_aws_xks"));
    assert!(granted_tags.contains("aws-xks"));
    let granted_ops = kms
        .database
        .list_user_operations_on_object(granted_id, &xks_service_user, true)
        .await?;
    assert_eq!(
        granted_ops,
        HashSet::from([KmipOperation::Encrypt, KmipOperation::GetAttributes]),
        "reconcile must preserve operator revocations on restricted XKS keys"
    );
    let dec_denied = decrypt_inner(
        http_req(),
        decrypt_request("arn:aws:iam::1:role/Bob", &enc),
        granted_id.to_owned(),
        &kms,
    )
    .await;
    assert!(
        matches!(dec_denied.as_ref().err(), Some(KmsError::Unauthorized(_))),
        "revoked Decrypt must remain denied after reconcile: {:?}",
        dec_denied.err()
    );

    // Once the operator grants Decrypt back, the pre-reconcile ciphertext decrypts cleanly.
    kms.grant_access(
        &Access {
            unique_identifier: Some(UniqueIdentifier::TextString(granted_id.to_owned())),
            user_id: AWS_XKS_SERVICE_USER.to_owned(),
            operation_types: vec![KmipOperation::Decrypt],
        },
        &owner,
    )
    .await?;
    let dec = decrypt_inner(
        http_req(),
        decrypt_request("arn:aws:iam::1:role/Bob", &enc),
        granted_id.to_owned(),
        &kms,
    )
    .await?;
    assert_eq!(
        STANDARD.decode(dec.plaintext).expect("valid base64"),
        b"data"
    );
    Ok(())
}

#[tokio::test]
async fn create_key_retry_preserves_restricted_grants_and_ignores_legacy_only_tag() -> KResult<()> {
    let kms = test_kms().await?;
    let owner = UserId::from(kms.params.default_username.as_str());
    let xks_service_user = UserId::from(AWS_XKS_SERVICE_USER);

    // 1. Provision a genuine XKS key, locate it by both legacy `aws-xks` and `_aws_xks`.
    let key_id = "xks-retry-restricted";
    provision_xks_key(&kms, key_id, "arn:aws:iam::1:role/Creator").await?;
    let legacy_located = kms
        .database
        .list_uids_for_tags(&HashSet::from(["aws-xks".to_owned()]))
        .await?;
    assert!(legacy_located.contains(key_id));
    let protected_located = kms
        .database
        .list_uids_for_tags(&HashSet::from(["_aws_xks".to_owned()]))
        .await?;
    assert!(protected_located.contains(key_id));

    // Revoke Decrypt to create a restricted key and delete the mutable legacy alias.
    kms.revoke_access(
        &Access {
            unique_identifier: Some(UniqueIdentifier::TextString(key_id.to_owned())),
            user_id: AWS_XKS_SERVICE_USER.to_owned(),
            operation_types: vec![KmipOperation::Decrypt],
        },
        &owner,
    )
    .await?;
    let owm = kms
        .database
        .retrieve_object(key_id)
        .await?
        .expect("xks key exists");
    let mut tags = kms.database.retrieve_tags(key_id).await?;
    tags.remove("aws-xks");
    kms.database
        .update_object(key_id, owm.object(), owm.attributes(), Some(&tags))
        .await?;

    // Idempotent CreateKey retry must succeed via `_aws_xks` and must NOT re-grant Decrypt.
    provision_xks_key(&kms, key_id, "arn:aws:iam::1:role/Creator").await?;
    let ops = kms
        .database
        .list_user_operations_on_object(key_id, &xks_service_user, true)
        .await?;
    assert_eq!(
        ops,
        HashSet::from([KmipOperation::Encrypt, KmipOperation::GetAttributes]),
        "CreateKey retry must not broaden restricted grants"
    );

    // 2. A non-XKS key with a user-planted `aws-xks` tag and no `[aws-xks-service]` grant
    //    must be refused on CreateKey collision.
    let planted_id = "xks-user-planted-tag";
    let mut planted_attrs = Attributes {
        cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
        cryptographic_length: Some(256),
        cryptographic_usage_mask: Some(
            CryptographicUsageMask::Encrypt | CryptographicUsageMask::Decrypt,
        ),
        key_format_type: Some(KeyFormatType::TransparentSymmetricKey),
        object_type: Some(ObjectType::SymmetricKey),
        unique_identifier: Some(UniqueIdentifier::TextString(planted_id.to_owned())),
        activation_date: Some(OffsetDateTime::now_utc() - time::Duration::minutes(1)),
        ..Attributes::default()
    };
    planted_attrs.set_tags(&kms.params.vendor_identification, ["aws-xks"])?;
    kms.create(
        Create {
            object_type: ObjectType::SymmetricKey,
            attributes: planted_attrs,
            protection_storage_masks: None,
        },
        &owner,
    )
    .await?;
    let err = create_key(
        http_req(),
        metadata_request("arn:aws:iam::1:role/Creator", "CreateKey"),
        planted_id.to_owned(),
        &kms,
    )
    .await
    .expect_err("CreateKey must refuse a non-XKS key carrying only the mutable `aws-xks` tag");
    assert!(
        err.errorMessage
            .as_deref()
            .unwrap_or_default()
            .contains("not an AWS XKS key"),
        "unexpected error: {err:?}"
    );
    Ok(())
}

/// Create an AES key of `length` bits owned by `owner` and grant `[aws-xks-service]` `Encrypt`
/// on it, as a user (not `CreateKey`) can do on any key they own.
async fn create_granted_aes_key(
    kms: &Arc<KMS>,
    key_id: &str,
    length: i32,
    owner: &UserId,
) -> KResult<()> {
    let attributes = Attributes {
        cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
        cryptographic_length: Some(length),
        cryptographic_usage_mask: Some(
            CryptographicUsageMask::Encrypt | CryptographicUsageMask::Decrypt,
        ),
        key_format_type: Some(KeyFormatType::TransparentSymmetricKey),
        object_type: Some(ObjectType::SymmetricKey),
        unique_identifier: Some(UniqueIdentifier::TextString(key_id.to_owned())),
        ..Attributes::default()
    };
    kms.create(
        Create {
            object_type: ObjectType::SymmetricKey,
            attributes,
            protection_storage_masks: None,
        },
        owner,
    )
    .await?;
    kms.grant_access(
        &Access {
            unique_identifier: Some(UniqueIdentifier::TextString(key_id.to_owned())),
            user_id: AWS_XKS_SERVICE_USER.to_owned(),
            operation_types: vec![KmipOperation::Encrypt],
        },
        owner,
    )
    .await
}

#[tokio::test]
async fn create_key_refuses_existing_key_owned_by_another_user_even_if_granted() -> KResult<()> {
    let kms = test_kms().await?;
    let key_id = "xks-collision-foreign-owner";
    create_granted_aes_key(&kms, key_id, 256, &UserId::from("someone-else@acme.com")).await?;
    let err = create_key(
        http_req(),
        metadata_request("arn:aws:iam::1:role/Creator", "CreateKey"),
        key_id.to_owned(),
        &kms,
    )
    .await
    .expect_err("CreateKey must refuse an existing key not owned by default_username");
    assert!(
        err.errorMessage
            .as_deref()
            .unwrap_or_default()
            .contains("not an AWS XKS key"),
        "unexpected error: {err:?}"
    );
    assert!(
        !kms.database
            .retrieve_tags(key_id)
            .await?
            .contains("_aws_xks")
    );
    Ok(())
}

#[tokio::test]
async fn startup_reconcile_does_not_stamp_granted_non_aes_256_key() -> KResult<()> {
    let kms = test_kms().await?;
    let key_id = "granted-aes-128";
    let owner = UserId::from(kms.params.default_username.as_str());
    create_granted_aes_key(&kms, key_id, 128, &owner).await?;
    migrate_aws_xks_key_access(&kms).await?;
    assert!(
        !kms.database
            .retrieve_tags(key_id)
            .await?
            .contains("_aws_xks")
    );
    Ok(())
}

#[tokio::test]
async fn encrypt_decrypt_round_trip_with_aad() -> KResult<()> {
    let kms = test_kms().await?;
    let key_id = "xks-key-aad";
    provision_xks_key(&kms, key_id, "arn:aws:iam::1:role/Creator").await?;

    let plaintext = b"payload with aad";
    let aad = STANDARD.encode(b"project=nile");

    let mut enc_req = encrypt_request("arn:aws:iam::1:role/Alice", plaintext);
    enc_req.additionalAuthenticatedData = Some(aad.clone());
    let enc = encrypt_inner(http_req(), enc_req, key_id.to_owned(), &kms).await?;

    let mut dec_req = decrypt_request("arn:aws:iam::1:role/Bob", &enc);
    dec_req.additionalAuthenticatedData = Some(aad);
    let dec = decrypt_inner(http_req(), dec_req, key_id.to_owned(), &kms).await?;

    assert_eq!(STANDARD.decode(dec.plaintext).unwrap(), plaintext);
    Ok(())
}

/// #1887: XKS names AES-GCM, so a key whose stored Cryptographic Parameters set another Block
/// Cipher Mode (here CBC) still encrypts and decrypts with GCM: a 16-byte tag that is checked.
#[tokio::test]
async fn encrypt_decrypt_pin_gcm_over_the_stored_block_cipher_mode() -> KResult<()> {
    use cosmian_kms_server_database::reexport::cosmian_kmip::{
        kmip_0::kmip_types::BlockCipherMode, kmip_2_1::kmip_types::CryptographicParameters,
    };

    let kms = test_kms().await?;
    let key_id = "xks-key-stored-cbc";
    provision_xks_key(&kms, key_id, "arn:aws:iam::1:role/Creator").await?;
    let owm = kms
        .database
        .retrieve_object(key_id)
        .await?
        .expect("provisioned key");
    let mut attributes = owm.attributes().clone();
    attributes.cryptographic_parameters = Some(CryptographicParameters {
        block_cipher_mode: Some(BlockCipherMode::CBC),
        ..CryptographicParameters::default()
    });
    kms.database
        .update_object(key_id, owm.object(), &attributes, None)
        .await?;

    let plaintext = b"payload under a CBC-tagged key";
    let enc = encrypt_inner(
        http_req(),
        encrypt_request("arn:aws:iam::1:role/Alice", plaintext),
        key_id.to_owned(),
        &kms,
    )
    .await?;
    assert_eq!(STANDARD.decode(&enc.authenticationTag).unwrap().len(), 16);
    let dec = decrypt_inner(
        http_req(),
        decrypt_request("arn:aws:iam::1:role/Bob", &enc),
        key_id.to_owned(),
        &kms,
    )
    .await?;
    assert_eq!(STANDARD.decode(dec.plaintext).unwrap(), plaintext);

    let mut tag = STANDARD.decode(&enc.authenticationTag).unwrap();
    tag[0] ^= 1;
    let mut tampered = decrypt_request("arn:aws:iam::1:role/Bob", &enc);
    tampered.authenticationTag = STANDARD.encode(tag);
    assert!(
        decrypt_inner(http_req(), tampered, key_id.to_owned(), &kms)
            .await
            .is_err()
    );
    Ok(())
}

/// Issue #1363: a disabled XKS key is reported `DISABLED`, refused by encrypt and decrypt with
/// `InvalidStateException`, and works again once enabled.
#[tokio::test]
async fn disabled_key_is_refused_with_invalid_state_and_works_after_enable() -> KResult<()> {
    use super::error::{XksErrorName, kms_error_to_xks_reply};
    use crate::core::operations::disable_key::{KeyDisableRequest, set_keys_disabled};

    let kms = test_kms().await?;
    let key_id = "xks-key-disabled";
    provision_xks_key(&kms, key_id, "arn:aws:iam::1:role/Creator").await?;
    let enc = encrypt_inner(
        http_req(),
        encrypt_request("arn:aws:iam::1:role/Alice", b"before"),
        key_id.to_owned(),
        &kms,
    )
    .await?;

    let officer = UserId::from(kms.params.default_username.as_str());
    let toggle = |disabled| {
        set_keys_disabled(
            &kms,
            KeyDisableRequest {
                unique_identifier: Some(key_id.to_owned()),
                tags: None,
            },
            disabled,
            &officer,
        )
    };
    toggle(true).await?;

    let md = get_key_metadata_inner(
        http_req(),
        metadata_request("arn:aws:iam::1:role/Stranger", "GetKeyMetadata"),
        key_id.to_owned(),
        &kms,
    )
    .await
    .expect("metadata of a disabled key");
    assert_eq!(md.keyStatus, "DISABLED");

    let refused = encrypt_inner(
        http_req(),
        encrypt_request("arn:aws:iam::1:role/Alice", b"after"),
        key_id.to_owned(),
        &kms,
    )
    .await
    .err()
    .expect("a disabled key must not encrypt");
    assert!(matches!(
        kms_error_to_xks_reply(refused, "Encrypt").errorName,
        XksErrorName::InvalidState
    ));
    let refused = decrypt_inner(
        http_req(),
        decrypt_request("arn:aws:iam::1:role/Bob", &enc),
        key_id.to_owned(),
        &kms,
    )
    .await
    .err()
    .expect("a disabled key must not decrypt");
    assert!(matches!(
        kms_error_to_xks_reply(refused, "Decrypt").errorName,
        XksErrorName::InvalidState
    ));

    toggle(false).await?;
    let md = get_key_metadata_inner(
        http_req(),
        metadata_request("arn:aws:iam::1:role/Stranger", "GetKeyMetadata"),
        key_id.to_owned(),
        &kms,
    )
    .await
    .expect("metadata");
    assert_eq!(md.keyStatus, "ENABLED");
    let dec = decrypt_inner(
        http_req(),
        decrypt_request("arn:aws:iam::1:role/Bob", &enc),
        key_id.to_owned(),
        &kms,
    )
    .await?;
    assert_eq!(STANDARD.decode(dec.plaintext).unwrap(), b"before");
    Ok(())
}
