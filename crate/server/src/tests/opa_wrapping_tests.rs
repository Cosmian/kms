//! Wrapping and unwrapping with a database key is an `Encrypt` / `Decrypt` with that key: with
//! OPA active the policy decides, and ownership, grants and the default user do not bypass it;
//! without OPA ownership or a grant decides, and the default user has no exemption either.

use cosmian_kms_access::access::Access;
use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::{
    KmipOperation,
    extra::tagging::{EMPTY_TAGS, VENDOR_ID_COSMIAN},
    kmip_data_structures::KeyWrappingSpecification,
    kmip_objects::Object,
    kmip_types::{
        CryptographicAlgorithm, EncodingOption, EncryptionKeyInformation, UniqueIdentifier,
        WrappingMethod,
    },
    requests::symmetric_key_create_request,
};

use crate::{
    config::ClapConfig,
    core::{
        KMS,
        wrapping::{authorize_unwrap_with, unwrap_object, wrap_object},
    },
    error::KmsError,
    middlewares::UserId,
    result::KResult,
    tests::test_utils::{
        https_clap_config, opa_stub, test_kms_with_config, test_kms_with_kek, unwrapped_key_bytes,
    },
};

async fn opa_config(allow: fn(&str) -> bool) -> KResult<ClapConfig> {
    let mut config = https_clap_config();
    config.opa.opa_url = Some(opa_stub(allow).await?);
    config.opa.opa_mode = "exclusive".to_owned();
    Ok(config)
}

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

async fn stored_object(kms: &KMS, uid: &str) -> KResult<Object> {
    Ok(kms
        .database
        .retrieve_object(uid)
        .await?
        .ok_or_else(|| KmsError::ItemNotFound(uid.to_owned()))?
        .object()
        .clone())
}

/// Wrap the stored object `target` with `wrapping_key`, as `user`.
async fn wrap_with(kms: &KMS, user: &UserId, target: &str, wrapping_key: &str) -> KResult<()> {
    wrapped_with(kms, user, target, wrapping_key)
        .await
        .map(drop)
}

/// The stored object `target` wrapped with `wrapping_key` by `user`: what a wrapped Export gives.
async fn wrapped_with(
    kms: &KMS,
    user: &UserId,
    target: &str,
    wrapping_key: &str,
) -> KResult<Object> {
    let mut object = stored_object(kms, target).await?;
    let specification = KeyWrappingSpecification {
        wrapping_method: WrappingMethod::Encrypt,
        encryption_key_information: Some(EncryptionKeyInformation {
            unique_identifier: UniqueIdentifier::TextString(wrapping_key.to_owned()),
            cryptographic_parameters: None,
        }),
        encoding_option: Some(EncodingOption::NoEncoding),
        ..KeyWrappingSpecification::default()
    };
    wrap_object(&mut object, &specification, kms, user).await?;
    Ok(object)
}

fn assert_refused(result: &KResult<()>, what: &str) {
    assert!(
        matches!(result, Err(KmsError::Unauthorized(_))),
        "{what}: {result:?}"
    );
}

/// A policy that denies `encrypt` and `decrypt` refuses the key owner and the default user;
/// one that allows them accepts a user without ownership or grant.
#[tokio::test]
async fn opa_decides_wrap_and_unwrap_with_a_database_key() -> KResult<()> {
    let kms = test_kms_with_config(opa_config(|op| op == "create").await?).await?;
    let owner = UserId::from("opa_wrap_owner@example.com");
    let default_user = UserId::from(kms.params.default_username.as_str());
    let key = create_aes_key(&kms, &owner).await?;
    let target = create_aes_key(&kms, &owner).await?;
    for user in [&owner, &default_user] {
        assert_refused(
            &authorize_unwrap_with(&kms, user, &key).await,
            user.as_str(),
        );
    }
    assert_refused(&wrap_with(&kms, &owner, &target, &key).await, "wrap");

    let allow_all = |op: &str| matches!(op, "create" | "encrypt" | "decrypt");
    let kms = test_kms_with_config(opa_config(allow_all).await?).await?;
    let stranger = UserId::from("opa_wrap_stranger@example.com");
    let key = create_aes_key(&kms, &owner).await?;
    let target = create_aes_key(&kms, &owner).await?;
    authorize_unwrap_with(&kms, &stranger, &key).await?;
    wrap_with(&kms, &stranger, &target, &key).await?;
    Ok(())
}

/// The server KEK stays usable by every user for the objects it wrapped at rest, whatever the
/// policy says; unwrapping caller data with it is decided by the policy.
#[tokio::test]
async fn server_kek_stays_exempt_for_stored_objects() -> KResult<()> {
    let owner = UserId::from("opa_kek_owner@example.com");
    let url = opa_stub(|op| op == "create").await?;
    let (kms, kek_id) = test_kms_with_kek(owner.as_str(), || {
        let mut config = https_clap_config();
        config.opa.opa_url = Some(url.clone());
        config.opa.opa_mode = "exclusive".to_owned();
        config
    })
    .await?;
    let stranger = UserId::from("opa_kek_stranger@example.com");
    let stored = create_aes_key(&kms, &owner).await?;
    assert_eq!(
        unwrapped_key_bytes(&kms, &stored, &stranger).await?.len(),
        32
    );
    assert_refused(
        &authorize_unwrap_with(&kms, &owner, &kek_id).await,
        "caller data",
    );
    Ok(())
}

/// SEC-PM-01: without OPA, the default user (no-auth mode, every API-token caller) unwrapped
/// with any user's key, so an Import with unwrap recovered key material wrapped under a key it
/// may neither decrypt with nor get. It now needs the `Decrypt` (or `Get`) grant like any user.
#[tokio::test]
async fn default_user_needs_a_grant_to_unwrap_with_another_users_key() -> KResult<()> {
    let kms = test_kms_with_config(https_clap_config()).await?;
    let owner = UserId::from("sec_pm_01_owner@example.com");
    let default_user = UserId::from(kms.params.default_username.as_str());
    let kek = create_aes_key(&kms, &owner).await?;
    let target = create_aes_key(&kms, &owner).await?;
    let wrapped = wrapped_with(&kms, &owner, &target, &kek).await?;

    assert_refused(
        &authorize_unwrap_with(&kms, &default_user, &kek).await,
        "authorize",
    );
    let mut object = wrapped.clone();
    assert_refused(
        &unwrap_object(&mut object, &kms, &default_user).await,
        "unwrap",
    );
    assert!(object.is_wrapped(), "nothing unwrapped on refusal");

    // the owner, and the default user once granted Decrypt, unwrap it
    let mut object = wrapped.clone();
    unwrap_object(&mut object, &kms, &owner).await?;
    assert!(!object.is_wrapped());
    let grant = |operation| Access {
        unique_identifier: Some(UniqueIdentifier::TextString(kek.clone())),
        user_id: default_user.to_string(),
        operation_types: vec![operation],
    };
    // an unrelated grant is not enough
    kms.grant_access(&grant(KmipOperation::Encrypt), &owner)
        .await?;
    let mut object = wrapped.clone();
    assert_refused(
        &unwrap_object(&mut object, &kms, &default_user).await,
        "Encrypt grant",
    );
    kms.grant_access(&grant(KmipOperation::Decrypt), &owner)
        .await?;
    let mut object = wrapped;
    unwrap_object(&mut object, &kms, &default_user).await?;
    assert!(!object.is_wrapped());
    Ok(())
}

/// Without OPA the server KEK stays usable by the default user for the objects it wrapped at
/// rest (the startup re-binding and KEK migration run as the default user), not for caller data.
#[tokio::test]
async fn server_kek_stays_exempt_for_the_default_user_without_opa() -> KResult<()> {
    let owner = UserId::from("sec_pm_01_kek_owner@example.com");
    let (kms, kek_id) = test_kms_with_kek(owner.as_str(), https_clap_config).await?;
    let default_user = UserId::from(kms.params.default_username.as_str());
    let stored = create_aes_key(&kms, &owner).await?;
    assert_eq!(
        unwrapped_key_bytes(&kms, &stored, &default_user)
            .await?
            .len(),
        32
    );
    assert_refused(
        &authorize_unwrap_with(&kms, &default_user, &kek_id).await,
        "caller data",
    );
    Ok(())
}
