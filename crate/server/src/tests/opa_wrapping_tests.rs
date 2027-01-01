//! With OPA active, wrapping and unwrapping with a database key is an `Encrypt` / `Decrypt` with
//! that key, decided by the OPA policy: ownership, grants and the default user do not bypass it.

use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::{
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
        wrapping::{authorize_unwrap_with, wrap_object},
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
    wrap_object(&mut object, &specification, kms, user).await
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
