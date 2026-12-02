use std::collections::HashSet;

use actix_web::{
    HttpRequest, delete, get, post,
    web::{Data, Json, Path},
};
use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::KmipOperation;
use cosmian_logger::trace;

use super::{CryptoApiError, TagsRequest, TagsResponse};
use crate::{
    core::{KMS, ObjectHandle, retrieve_object_utils::retrieve_object_for_operation},
    error::KmsError,
    middlewares::UserId,
};

/// `POST /v1/crypto/keys/{kid}/tags` — add user tags to a key.
///
/// Tags are merged with the existing tag set (idempotent: duplicates are ignored).
/// System tags (prefix `_`) are rejected with `400 Bad Request`.
#[post("/keys/{kid}/tags")]
pub(crate) async fn add_tags(
    req: HttpRequest,
    kms: Data<KMS>,
    kid: Path<String>,
    body: Json<TagsRequest>,
) -> Result<Json<TagsResponse>, CryptoApiError> {
    let user = kms.get_user(&req);
    let kid = kid.into_inner();
    let body = body.into_inner();

    trace!(user = user.as_str(), "POST /v1/crypto/keys/{kid}/tags");
    super::audit(&req, Some(&kid));

    validate_user_tags(&body.tags)?;

    let uid = authorize_tag_change(&kms, &kid, &user, KmipOperation::AddAttribute).await?;
    let all_tags = update_tags(&kms, &uid, |tags| {
        let before = tags.len();
        tags.extend(body.tags.iter().cloned());
        tags.len() != before
    })
    .await?;

    Ok(Json(tags_response(kid, all_tags)))
}

/// `DELETE /v1/crypto/keys/{kid}/tags` — remove user tags from a key.
///
/// Tags not present on the key are silently ignored (idempotent).
/// System tags (prefix `_`) are rejected with `400 Bad Request`.
#[delete("/keys/{kid}/tags")]
pub(crate) async fn remove_tags(
    req: HttpRequest,
    kms: Data<KMS>,
    kid: Path<String>,
    body: Json<TagsRequest>,
) -> Result<Json<TagsResponse>, CryptoApiError> {
    let user = kms.get_user(&req);
    let kid = kid.into_inner();
    let body = body.into_inner();

    trace!(user = user.as_str(), "DELETE /v1/crypto/keys/{kid}/tags");
    super::audit(&req, Some(&kid));

    validate_user_tags(&body.tags)?;

    let uid = authorize_tag_change(&kms, &kid, &user, KmipOperation::DeleteAttribute).await?;
    let to_remove: HashSet<String> = body.tags.into_iter().collect();
    let all_tags = update_tags(&kms, &uid, |tags| {
        let before = tags.len();
        tags.retain(|t| !to_remove.contains(t));
        tags.len() != before
    })
    .await?;

    Ok(Json(tags_response(kid, all_tags)))
}

/// `GET /v1/crypto/keys/{kid}/tags` — list the current user tags on a key.
///
/// System tags (prefix `_`) are never included in the response.
#[get("/keys/{kid}/tags")]
pub(crate) async fn list_tags(
    req: HttpRequest,
    kms: Data<KMS>,
    kid: Path<String>,
) -> Result<Json<TagsResponse>, CryptoApiError> {
    let user = kms.get_user(&req);
    let kid = kid.into_inner();

    trace!(user = user.as_str(), "GET /v1/crypto/keys/{kid}/tags");
    super::audit(&req, Some(&kid));

    let (_uid, all_tags) = fetch_all_tags(&kms, &kid, &user, KmipOperation::GetAttributes).await?;

    Ok(Json(tags_response(kid, all_tags)))
}

/// Validate that every tag in `tags` is non-empty and does not start with `_`.
fn validate_user_tags(tags: &[String]) -> Result<(), CryptoApiError> {
    for tag in tags {
        if tag.is_empty() {
            return Err(CryptoApiError::BadRequest(
                "Tags must not be empty strings.".to_owned(),
            ));
        }
        if tag.starts_with('_') {
            return Err(CryptoApiError::BadRequest(format!(
                "Tag '{tag}' is invalid: user tags must not start with '_' \
                 (that prefix is reserved for system tags)."
            )));
        }
    }
    Ok(())
}

/// Authorize `operation` on `kid`, then return the resolved UID and all current
/// tags from the DB column (includes system tags such as `_kk`).
///
/// Reading tags only needs `GetAttributes`, which any grant on the object satisfies.
/// Changing them must require the same permission as the equivalent KMIP operation
/// (`AddAttribute` / `DeleteAttribute`): otherwise a user holding only e.g. an
/// `Encrypt` grant could rewrite tags, breaking tag-based lookups or publishing a key
/// on the unauthenticated JWKS endpoint via the `jwks` tag.
async fn fetch_all_tags(
    kms: &KMS,
    kid: &str,
    user: &UserId,
    operation: KmipOperation,
) -> Result<(String, HashSet<String>), CryptoApiError> {
    // Auth / existence gate (Object_Not_Found when the user lacks `operation`).
    let owm = Box::pin(retrieve_object_for_operation(
        ObjectHandle::from(kid),
        operation,
        kms,
        user,
    ))
    .await
    .map_err(CryptoApiError::from)?;
    let uid = owm.id().to_owned();

    // Read the DB tags column (source of truth for tag searches and for
    // GetAttributes tag responses — NOT the VendorAttribute blob).
    let tags = kms
        .database
        .retrieve_tags(&uid)
        .await
        .map_err(|e| CryptoApiError::from(KmsError::from(e)))?;
    Ok((uid, tags))
}

/// Authorize `operation` on `kid` and return the resolved UID.
async fn authorize_tag_change(
    kms: &KMS,
    kid: &str,
    user: &UserId,
    operation: KmipOperation,
) -> Result<String, CryptoApiError> {
    let owm = Box::pin(retrieve_object_for_operation(
        ObjectHandle::from(kid),
        operation,
        kms,
        user,
    ))
    .await
    .map_err(CryptoApiError::from)?;
    Ok(owm.id().to_owned())
}

/// Apply `edit` to the tags of `uid` with a version-checked write (see [`KMS::update_tags`]):
/// a `_` system marker stamped concurrently by the server is never erased by this edit.
async fn update_tags<F>(
    kms: &KMS,
    uid: &str,
    edit: F,
) -> Result<HashSet<String>, CryptoApiError>
where
    F: FnMut(&mut HashSet<String>) -> bool,
{
    kms.update_tags(uid, edit)
        .await
        .map_err(CryptoApiError::from)?
        .ok_or_else(|| CryptoApiError::NotFound(format!("Key '{uid}' not found")))
}

fn tags_response(kid: String, all_tags: HashSet<String>) -> TagsResponse {
    let mut user_tags: Vec<String> = all_tags
        .into_iter()
        .filter(|t| !t.starts_with('_'))
        .collect();
    user_tags.sort_unstable();
    TagsResponse {
        kid,
        tags: user_tags,
    }
}

#[cfg(test)]
#[expect(
    clippy::panic_in_result_fn,
    reason = "Result-returning tests assert with assert!/assert_eq!"
)]
mod tests {

    use cosmian_kms_access::access::Access;
    use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::{
        KmipOperation, extra::tagging::VENDOR_ID_COSMIAN, kmip_types::CryptographicAlgorithm,
        requests::symmetric_key_create_request,
    };

    use super::{fetch_all_tags, update_tags};
    use crate::{middlewares::UserId, result::KResult, tests::test_utils::test_kms};

    /// A user holding only `Encrypt` may read tags but not add or remove them.
    #[tokio::test]
    async fn test_tag_changes_require_attribute_permissions() -> KResult<()> {
        let kms = test_kms().await?;
        let alice = UserId::from("alice");
        let bob = UserId::from("bob");
        let request = symmetric_key_create_request(
            VENDOR_ID_COSMIAN,
            None,
            256,
            CryptographicAlgorithm::AES,
            ["payments"],
            false,
            None,
        )?;
        let kid = kms
            .create(request, &alice)
            .await?
            .unique_identifier
            .to_string();
        kms.grant_access(
            &Access {
                unique_identifier: Some(kid.clone().into()),
                user_id: "bob".to_owned(),
                operation_types: vec![KmipOperation::Encrypt],
            },
            &alice,
        )
        .await?;

        drop(
            fetch_all_tags(&kms, &kid, &bob, KmipOperation::GetAttributes)
                .await
                .unwrap(),
        );
        for op in [KmipOperation::AddAttribute, KmipOperation::DeleteAttribute] {
            assert!(
                fetch_all_tags(&kms, &kid, &bob, op).await.is_err(),
                "an Encrypt-only grant must not allow {op:?} on tags"
            );
        }
        drop(
            fetch_all_tags(&kms, &kid, &alice, KmipOperation::AddAttribute)
                .await
                .unwrap(),
        );
        Ok(())
    }

    /// #1544: a REST tag edit must not erase a `_` marker the server stamps between the
    /// edit's read and its write. The concurrent stamp is injected inside the edit closure,
    /// so the first write is a stale-version conflict and the retry keeps both tags.
    #[tokio::test(flavor = "multi_thread")]
    async fn test_tag_edit_keeps_concurrently_stamped_system_tag() -> KResult<()> {
        let kms = test_kms().await?;
        let alice = UserId::from("alice");
        let request = symmetric_key_create_request(
            VENDOR_ID_COSMIAN,
            None,
            256,
            CryptographicAlgorithm::AES,
            ["payments"],
            false,
            None,
        )?;
        let kid = kms
            .create(request, &alice)
            .await?
            .unique_identifier
            .to_string();

        let mut calls = 0_u32;
        let final_tags = update_tags(&kms, &kid, |tags| {
            calls += 1;
            if calls == 1 {
                // Another writer stamps a system marker after this edit read the tags.
                tokio::task::block_in_place(|| {
                    tokio::runtime::Handle::current().block_on(async {
                        let owm = kms
                            .database
                            .retrieve_object(&kid)
                            .await
                            .expect("read")
                            .expect("key exists");
                        let mut stamped = kms.database.retrieve_tags(&kid).await.expect("tags");
                        stamped.insert("_azure_ekm".to_owned());
                        kms.database
                            .update_object(&kid, owm.object(), owm.attributes(), Some(&stamped))
                            .await
                            .expect("concurrent stamp");
                    });
                });
            }
            tags.insert("rest-added".to_owned())
        })
        .await
        .map_err(|e| crate::error::KmsError::ServerError(format!("{e:?}")))?;

        assert_eq!(
            calls, 2,
            "the stale first write must conflict and be retried"
        );
        let stored = kms.database.retrieve_tags(&kid).await?;
        assert_eq!(stored, final_tags);
        assert!(stored.contains("_azure_ekm"), "{stored:?}");
        assert!(stored.contains("rest-added"), "{stored:?}");
        assert!(stored.contains("payments"), "{stored:?}");
        Ok(())
    }
}
