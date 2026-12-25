//! `GetKeyMetaData`
//! ----------------
//! This API is called by KMS to get metadata about an external key or create a new external key.
use std::fmt;

use actix_web::{
    HttpRequest, HttpResponse, post,
    web::{Data, Json, Path},
};
use cosmian_kms_access::access::Access;
use cosmian_kms_server_database::reexport::cosmian_kmip::{
    kmip_0::kmip_types::CryptographicUsageMask,
    kmip_2_1::{
        KmipOperation,
        extra::tagging::SYSTEM_TAG_PRIVATE_KEY,
        kmip_attributes::Attributes,
        kmip_objects::ObjectType,
        kmip_operations::{Create, GetAttributes},
        kmip_types::{CryptographicAlgorithm, KeyFormatType, UniqueIdentifier},
    },
};
use cosmian_logger::warn;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use tracing::{debug, info};

use crate::{
    core::KMS,
    middlewares::UserId,
    routes::aws_xks::{
        AWS_XKS_LEGACY_TAG, AWS_XKS_SERVICE_USER, AWS_XKS_SYSTEM_TAG,
        error::{XksErrorName, XksErrorReply},
        is_aes_256_symmetric_key, stamp_aws_xks_tag,
    },
};

/// Returns the current UTC time with milliseconds set to zero.
///
/// This function is used to normalize timestamps across the KMIP implementation,
/// ensuring consistent time representations without millisecond precision.
///
/// # Returns
///
/// Returns the current `OffsetDateTime` with milliseconds set to 0.
///
/// # Errors
///
/// Returns a `KmipError::Default` if the millisecond replacement fails.
fn time_normalize() -> Result<OffsetDateTime, XksErrorReply> {
    OffsetDateTime::now_utc()
        .replace_millisecond(0)
        .map_err(|e| XksErrorReply {
            errorName: XksErrorName::Internal,
            errorMessage: Some(format!("Failed to normalize time: {e}")),
        })
}

/// Request Payload Parameters: The HTTP body of the request contains the requestMetadata.
#[derive(Serialize, Deserialize, Debug, Clone)]
#[expect(non_snake_case, reason = "AWS XKS proxy API JSON field names")]
pub(crate) struct RequestMetadata {
    /// This is the ARN of the principal that invoked KMS `CreateKey` (see aws:PrincipalArn).
    /// When the caller is another AWS service, this field will contain either
    /// the service principal ending in amazonaws.com, such as ec2.amazonaws.com or
    /// "AWS Internal". This field is REQUIRED.
    pub awsPrincipalArn: String,
    /// This field is OPTIONAL. It is present if and only if the KMS API request was made using
    /// a VPC endpoint.
    /// When present, this field indicates the VPC where the request originated (see aws:SourceVpc).
    pub awsSourceVpc: Option<String>,
    /// This field is OPTIONAL. It is present if and only if the KMS API request was made using
    /// a VPC endpoint.
    /// When present, this field indicates the VPC endpoint used for the request (see aws:SourceVpce)
    pub awsSourceVpce: Option<String>,
    /// This is the KMS API call that resulted in the XKS Proxy API request,
    /// e.g. `CreateKey` can result in a `GetKeyMetadata` call. This field is REQUIRED.
    /// The XKS Proxy MUST NOT reject a request as invalid if it sees a kmsOperation
    /// other than those listed for this API call.
    /// In the future, KMS may introduce a new API that can be satisfied
    /// by calling one of the XKS APIs listed in this document.
    /// For proxies that implement secondary authorization,
    /// it is acceptable for XKS API requests made as part of the new KMS API to fail authorization.
    /// It is easier for a customer to update their XKS Proxy authorization policy
    /// than to update their XKS Proxy software.
    pub kmsOperation: String,
    /// This is the requestId of the call made to KMS which is visible in AWS `CloudTrail`.
    /// The XKS proxy SHOULD log this field to allow a customer
    /// to correlate AWS `CloudTrail` entries with log entries in the XKS Proxy.
    /// This field typically follows the format for UUIDs
    /// but the XKS Proxy MUST treat this as an opaque string
    /// and MUST NOT perform any validation on its structure.
    /// This field is REQUIRED.
    pub kmsRequestId: String,
}

/// Log rendering of the request metadata (used by `debug!` only).
impl fmt::Display for RequestMetadata {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "principal: {}, source VPC: {}, source VPC endpoint: {}, operation: {}, \
             request id: {}",
            self.awsPrincipalArn,
            self.awsSourceVpc.as_deref().unwrap_or("-"),
            self.awsSourceVpce.as_deref().unwrap_or("-"),
            self.kmsOperation,
            self.kmsRequestId,
        )
    }
}

/// The HTTP body of the request contains requestMetadata fields
/// that provide additional context on the request being made.
/// This information is helpful for auditing and for implementing
/// an optional secondary layer of authorization at the XKS Proxy
/// (see a later section on Authorization).
/// There is no expectation for the XKS Proxy to validate any information
/// included in the requestMetadata beyond validating the signature
/// that covers the entire request payload.
///
/// Example:
/// ```json
/// {
///     "requestMetadata": {
///         "awsPrincipalArn": "arn:aws:iam::123456789012:user/Alice",
///         "kmsOperation": "CreateKey",
///         "kmsRequestId": "4112f4d6-db54-4af4-ae30-c55a22a8dfae"
///     }
/// }
/// ```
#[derive(Deserialize, Debug, Serialize)]
#[expect(non_snake_case, reason = "AWS XKS proxy API JSON field names")]
pub(crate) struct GetKeyMetadataRequest {
    pub requestMetadata: RequestMetadata,
}

// Defined per XKS Proxy API spec.
#[derive(Serialize, Debug, PartialEq, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub(crate) enum KeyUsage {
    Encrypt,
    Decrypt,
    Sign,
    Verify,
    Wrap,
    Unwrap,
}

/// The HTTP response body contains the keySpec, keyUsage, and keyStatus fields.
/// ```json
/// {
///     "keySpec": "AES_256",
///     "keyUsage": ["ENCRYPT", "DECRYPT"],
///     "keyStatus": "ENABLED"
/// }
/// ```
#[derive(Debug, Serialize, Default, Deserialize)]
#[expect(non_snake_case, reason = "AWS XKS proxy API JSON field names")]
pub(crate) struct GetKeyMetadataResponse {
    /// Specifies the type of external key.
    /// This field is REQUIRED.
    /// The XKS Proxy must use the string `AES_256` to indicate a 256-bit AES key.
    pub keySpec: String,
    /// Specifies an array of cryptographic operations for which external key can be used.
    /// This field is REQUIRED.
    /// The XKS Proxy must use the strings ENCRYPT and DECRYPT (all uppercase)
    /// to indicate when an external key supports encrypt and decrypt operations, respectively.
    /// The XKS Proxy response MAY include additional values supported by that external key,
    /// e.g. PKCS11-based HSMs additionally support DERIVE, SIGN, VERIFY, WRAP, UNWRAP.
    /// The response MUST NOT contain more than ten keyUsage values.
    pub keyUsage: Vec<KeyUsage>,
    /// Specifies the state of the external key.
    /// The supported values are ENABLED and DISABLED. This field is REQUIRED.
    /// If neither the external key manager nor the XKS Proxy support disabling individual keys,
    /// the XKS Proxy MUST return ENABLED for this field.
    pub keyStatus: String,
}

#[post("/kms/xks/v1/keys/{key_id}/metadata")]
pub(crate) async fn get_key_metadata(
    req_http: HttpRequest,
    key_id: Path<String>,
    request: Json<GetKeyMetadataRequest>,
    kms: Data<KMS>,
) -> HttpResponse {
    let request = request.into_inner();
    let key_id = key_id.into_inner();
    info!(
        "POST /kms/xks/v1/keys/{key_id}/metadata - operation: {} - id: {} - user: {}",
        request.requestMetadata.kmsOperation,
        request.requestMetadata.kmsRequestId,
        request.requestMetadata.awsPrincipalArn
    );
    debug!("get metadata request: {}", request.requestMetadata);
    let response = match request.requestMetadata.kmsOperation.as_str() {
        "GetKeyMetadata" | "DescribeKey" => get_key_metadata_inner(req_http, request, key_id, &kms)
            .await
            .map(Json),
        "CreateKey" => create_key(req_http, request, key_id, &kms).await.map(Json),
        x => Err(XksErrorReply {
            errorName: XksErrorName::UnsupportedOperation,
            errorMessage: Some(format!("Unsupported kmsOperation: {x}")),
        }),
    };
    match response {
        Ok(wrap_response) => HttpResponse::Ok().json(wrap_response),
        Err(e) => HttpResponse::from_error(e),
    }
}

pub(crate) async fn get_key_metadata_inner(
    _req_http: HttpRequest,
    _request: GetKeyMetadataRequest,
    key_id: String,
    kms: &KMS,
) -> Result<GetKeyMetadataResponse, XksErrorReply> {
    // Run the lookup as the reserved `AWS_XKS_SERVICE_USER`, which holds a `GetAttributes`
    // grant on every XKS key, so any SigV4-authenticated caller can read the metadata. The
    // caller ARN (`request.requestMetadata.awsPrincipalArn`) is audit-only and logged by the
    // handler.
    let user = UserId::from(AWS_XKS_SERVICE_USER);

    let response = kms
        .get_attributes(
            GetAttributes {
                unique_identifier: Some(UniqueIdentifier::TextString(key_id)),
                attribute_reference: None,
            },
            &user,
        )
        .await
        .map_err(|e| XksErrorReply {
            errorName: XksErrorName::KeyNotFound,
            errorMessage: Some(e.to_string()),
        })?;
    let cryptographic_algorithm =
        response
            .attributes
            .cryptographic_algorithm
            .ok_or_else(|| XksErrorReply {
                errorName: XksErrorName::Internal,
                errorMessage: Some("No cryptographic algorithm found".to_owned()),
            })?;
    let key_size = response
        .attributes
        .cryptographic_length
        .ok_or_else(|| XksErrorReply {
            errorName: XksErrorName::Internal,
            errorMessage: Some("No cryptographic length found".to_owned()),
        })?;
    let (key_spec, key_usage) = match cryptographic_algorithm {
        CryptographicAlgorithm::AES => (
            format!("AES_{key_size}"),
            vec![
                KeyUsage::Encrypt,
                KeyUsage::Decrypt,
                KeyUsage::Wrap,
                KeyUsage::Unwrap,
            ],
        ),
        CryptographicAlgorithm::RSA => {
            let key_spec = format!("RSA_{key_size}");
            if response
                .attributes
                .get_tags(&kms.params.vendor_identification)
                .contains(SYSTEM_TAG_PRIVATE_KEY)
            {
                // a private key
                (
                    key_spec,
                    vec![KeyUsage::Decrypt, KeyUsage::Sign, KeyUsage::Unwrap],
                )
            } else {
                (
                    key_spec,
                    vec![KeyUsage::Encrypt, KeyUsage::Verify, KeyUsage::Wrap],
                )
            }
        }
        xc => {
            return Err(XksErrorReply {
                errorName: XksErrorName::UnsupportedOperation,
                errorMessage: Some(format!("Unsupported cryptographic algorithm: {xc:?}")),
            });
        }
    };

    let key_status = if response.attributes.is_disabled() {
        "DISABLED"
    } else {
        "ENABLED"
    }
    .to_owned();
    Ok(GetKeyMetadataResponse {
        keySpec: key_spec,
        keyUsage: key_usage,
        keyStatus: key_status,
    })
}

pub(crate) async fn create_key(
    _req_http: HttpRequest,
    _request: GetKeyMetadataRequest,
    key_id: String,
    kms: &KMS,
) -> Result<GetKeyMetadataResponse, XksErrorReply> {
    // The key is owned by `default_username`, exactly as before, so that operators keep full
    // administrative control over XKS keys (list, revoke, destroy, export) and so that
    // creation passes the `privileged_users` check. Usage is then delegated to the reserved
    // `AWS_XKS_SERVICE_USER` identity via an explicit, least-privilege grant below — never to
    // the transient caller ARN. The caller ARN is audit-only and logged by the handler.
    let owner = UserId::from(kms.params.default_username.clone());
    let uid = UniqueIdentifier::TextString(key_id.clone());
    // Set the activation date  in the past to have the key immediately active
    let activation_date = time_normalize().map_err(|e| XksErrorReply {
        errorName: XksErrorName::Internal,
        errorMessage: Some(format!("Failed to get current time: {e}")),
    })? - time::Duration::minutes(1);

    let mut attributes = Attributes {
        cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
        cryptographic_length: Some(256),
        cryptographic_usage_mask: Some(
            CryptographicUsageMask::Encrypt
                | CryptographicUsageMask::Decrypt
                | CryptographicUsageMask::WrapKey
                | CryptographicUsageMask::UnwrapKey,
        ),
        key_format_type: Some(KeyFormatType::TransparentSymmetricKey),
        object_type: Some(ObjectType::SymmetricKey),
        unique_identifier: Some(uid.clone()),
        activation_date: Some(activation_date),
        ..Attributes::default()
    };
    attributes
        .set_tags(&kms.params.vendor_identification, [AWS_XKS_LEGACY_TAG])
        .map_err(|e| XksErrorReply {
            errorName: XksErrorName::Internal,
            errorMessage: Some(format!("Failed to set tags: {e}")),
        })?;
    let create = Create {
        object_type: ObjectType::SymmetricKey,
        attributes,
        protection_storage_masks: None,
    };

    let mut should_grant_default_ops = true;
    if let Err(e) = kms
        .create_with_system_tags(create, &owner, &[AWS_XKS_SYSTEM_TAG])
        .await
    {
        // Distinguish an idempotent CreateKey retry on an already-existing UID from genuine
        // creation failures (missing permission, constraint violation, database error).
        let existing =
            kms.database
                .retrieve_object(&key_id)
                .await
                .map_err(|err| XksErrorReply {
                    errorName: XksErrorName::Internal,
                    errorMessage: Some(format!(
                        "Failed to check prior existence of key {uid}: {err}"
                    )),
                })?;
        let Some(existing) = existing else {
            return Err(XksErrorReply {
                errorName: XksErrorName::Internal,
                errorMessage: Some(format!("Failed to create XKS key {uid}: {e}")),
            });
        };

        if existing.owner() != owner.as_str() || !is_aes_256_symmetric_key(&existing) {
            return Err(XksErrorReply {
                errorName: XksErrorName::Internal,
                errorMessage: Some(format!(
                    "Key {uid} already exists and is not an AWS XKS key; refusing to grant XKS access"
                )),
            });
        }

        let db_tags = kms
            .database
            .retrieve_tags(&key_id)
            .await
            .map_err(|err| XksErrorReply {
                errorName: XksErrorName::Internal,
                errorMessage: Some(format!("Failed to read tags for existing key {uid}: {err}")),
            })?;
        let xks_service_user = UserId::from(AWS_XKS_SERVICE_USER);
        let direct_ops = kms
            .database
            .list_user_operations_on_object(&key_id, &xks_service_user, true)
            .await
            .map_err(|err| XksErrorReply {
                errorName: XksErrorName::Internal,
                errorMessage: Some(format!(
                    "Failed to inspect grants for existing key {uid}: {err}"
                )),
            })?;

        if db_tags.contains(AWS_XKS_SYSTEM_TAG) {
            warn!("AWS XKS create: key {uid} already exists (ignoring creation).");
            // Preserve partial grants when an operator revoked an operation (for example
            // restricted encrypt-only or decrypt-only keys); only populate the default grant
            // if a prior CreateKey failed before granting any access.
            should_grant_default_ops = direct_ops.is_empty();
        } else if !direct_ops.is_empty() {
            // Existing pre-upgrade key that already holds a direct service grant: lazily
            // backfill the protected `_aws_xks` marker without broadening its current grant.
            warn!(
                "AWS XKS create: key {uid} already exists with a direct `{AWS_XKS_SERVICE_USER}` \
                 grant; stamping `{AWS_XKS_SYSTEM_TAG}` and preserving existing grants."
            );
            if let Err(err) = stamp_aws_xks_tag(kms, &key_id).await {
                warn!("AWS XKS create: could not stamp `{AWS_XKS_SYSTEM_TAG}` on {uid}: {err}");
            }
            should_grant_default_ops = false;
        } else {
            return Err(XksErrorReply {
                errorName: XksErrorName::Internal,
                errorMessage: Some(format!(
                    "Key {uid} already exists and is not an AWS XKS key; refusing to grant XKS access"
                )),
            });
        }
    }

    // Delegate usage to the reserved XKS service identity for newly created keys (or when an
    // interrupted CreateKey left a `_aws_xks` key with no direct grant at all). Never broaden
    // an existing non-empty grant, because operators can intentionally revoke individual ops.
    if should_grant_default_ops {
        kms.grant_access(
            &Access {
                unique_identifier: Some(uid.clone()),
                user_id: AWS_XKS_SERVICE_USER.to_owned(),
                operation_types: vec![
                    KmipOperation::Encrypt,
                    KmipOperation::Decrypt,
                    KmipOperation::GetAttributes,
                ],
            },
            &owner,
        )
        .await
        .map_err(|e| XksErrorReply {
            errorName: XksErrorName::Internal,
            errorMessage: Some(format!(
                "Failed to grant XKS usage on key {uid} to `{AWS_XKS_SERVICE_USER}`: {e}"
            )),
        })?;
    }

    // Return the key metadata
    let key_spec = "AES_256".to_owned();
    let key_usage = vec![
        KeyUsage::Encrypt,
        KeyUsage::Decrypt,
        KeyUsage::Wrap,
        KeyUsage::Unwrap,
    ];
    let key_status = "ENABLED".to_owned();
    Ok(GetKeyMetadataResponse {
        keySpec: key_spec,
        keyUsage: key_usage,
        keyStatus: key_status,
    })
}

#[cfg(test)]
mod tests {
    use super::RequestMetadata;

    #[test]
    fn request_metadata_display_with_and_without_vpc_endpoint() {
        let mut metadata = RequestMetadata {
            awsPrincipalArn: "arn:aws:iam::123456789012:user/Alice".to_owned(),
            awsSourceVpc: Some("vpc-1".to_owned()),
            awsSourceVpce: Some("vpce-2".to_owned()),
            kmsOperation: "CreateKey".to_owned(),
            kmsRequestId: "4112f4d6-db54-4af4-ae30-c55a22a8dfae".to_owned(),
        };
        assert_eq!(
            metadata.to_string(),
            "principal: arn:aws:iam::123456789012:user/Alice, source VPC: vpc-1, source VPC \
             endpoint: vpce-2, operation: CreateKey, request id: \
             4112f4d6-db54-4af4-ae30-c55a22a8dfae"
        );

        metadata.awsSourceVpc = None;
        metadata.awsSourceVpce = None;
        assert_eq!(
            metadata.to_string(),
            "principal: arn:aws:iam::123456789012:user/Alice, source VPC: -, source VPC \
             endpoint: -, operation: CreateKey, request id: 4112f4d6-db54-4af4-ae30-c55a22a8dfae"
        );
    }

    #[test]
    fn request_metadata_deserializes_with_optional_members_absent() {
        let metadata = serde_json::from_str::<RequestMetadata>(
            r#"{"awsPrincipalArn":"p","kmsOperation":"GetKeyMetadata","kmsRequestId":"r"}"#,
        )
        .ok()
        .map(|m| (m.awsSourceVpc, m.awsSourceVpce, m.kmsRequestId));
        assert_eq!(metadata, Some((None, None, "r".to_owned())));
    }
}
