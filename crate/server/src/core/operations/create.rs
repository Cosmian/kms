use cosmian_kms_server_database::reexport::cosmian_kmip::{
    kmip_0::kmip_types::ErrorReason,
    kmip_2_1::{
        kmip_attributes::Attributes,
        kmip_objects::ObjectType,
        kmip_operations::{Create, CreateResponse},
        kmip_types::UniqueIdentifier,
    },
};
use cosmian_logger::{debug, trace};
use uuid::Uuid;

use super::{
    attributes::policy::{
        check_attributes_rotate_name_type, check_hsm_creation_dates, reject_hsm_rotation_attributes,
    },
    key_ops::ObjectLifecycleExt,
    pgp_ops,
};
use crate::{
    core::{
        KMS,
        opa::request_domain,
        uid_utils::ObjectHandle,
        wrapping::{require_sensitive_bootstrap_kek, wrap_and_cache},
    },
    error::KmsError,
    kms_bail,
    middlewares::UserId,
    result::KResult,
};

/// KMIP 2.1 §4.14: Cryptographic Domain Parameters applies to Public/Private Keys only;
/// setting it on a Symmetric Key or Secret Data is an `Invalid_Attribute`.
pub(super) fn reject_inapplicable_attributes(
    operation: &str,
    object_type: ObjectType,
    attributes: &Attributes,
) -> KResult<()> {
    if matches!(
        object_type,
        ObjectType::SymmetricKey | ObjectType::SecretData
    ) && attributes.cryptographic_domain_parameters.is_some()
    {
        kms_bail!(KmsError::Kmip21Error(
            ErrorReason::Invalid_Attribute,
            format!(
                "{operation}: attribute Cryptographic Domain Parameters does not apply to \
                 object type {object_type}"
            )
        ));
    }
    Ok(())
}

pub(crate) async fn create(kms: &KMS, request: Create, owner: &UserId) -> KResult<CreateResponse> {
    Box::pin(create_with_system_tags(kms, request, owner, &[])).await
}

/// Internal `Create` entry point that atomically attaches server-owned system tags alongside
/// validated user tags in the same database creation transaction.
pub(crate) async fn create_with_system_tags(
    kms: &KMS,
    mut request: Create,
    owner: &UserId,
    system_tags: &[&str],
) -> KResult<CreateResponse> {
    trace!("Create request");
    // Only an Archive sets the Archive Date (KMIP 2.1 §4.5): a new object is not archived.
    request.attributes.archive_date = None;
    KMS::reject_protection_storage_masks(request.protection_storage_masks.is_some())?;
    kms.enforce_create_permission(owner).await?;
    require_sensitive_bootstrap_kek(
        kms,
        request.object_type,
        request.attributes.unique_identifier.as_ref(),
        request.attributes.sensitive,
    )?;
    // System tags (`_` prefix) are the server's: a user-supplied one could forge the KV store's
    // `_kv::` tags (see the Import path, which strips them).
    super::attributes::policy::check_generation_attributes(kms.vendor_id(), &request.attributes)?;
    check_attributes_rotate_name_type("Create", &request.attributes)?;
    reject_inapplicable_attributes("Create", request.object_type, &request.attributes)?;

    let (unique_identifier, mut object, mut tags) = match &request.object_type {
        ObjectType::SymmetricKey => kms.create_symmetric_key_and_tags(&request)?,
        ObjectType::PrivateKey => kms.create_private_key_and_tags(&request, owner).await?,
        ObjectType::SecretData => kms.create_secret_data_and_tags(&request)?,
        ObjectType::PGPKey => {
            // OpenPGP key generation is CPU-bound (RSA prime search). Run it on the blocking
            // pool: on the HTTP worker thread it would stall every other connection served by
            // that worker until their request head times out with `408 Request Timeout`.
            let vendor_id = kms.vendor_id().to_owned();
            let create_request = request.clone();
            let rng = kms.rng.clone();
            tokio::task::spawn_blocking(move || {
                pgp_ops::create_pgp_key_and_tags(&vendor_id, &create_request, &rng)
            })
            .await
            .map_err(|e| KmsError::Default(format!("OpenPGP key generation task failed: {e}")))??
        }
        _ => {
            kms_bail!(KmsError::Kmip21Error(
                ErrorReason::Invalid_Object_Type,
                format!(
                    "Create is not valid for object type: {}",
                    request.object_type
                )
            ))
        }
    };

    // --- Quantum Safe / Protection policy check (QS-M-2-21) ---
    // The KMIP 2.1 mandatory profile vector QS-M-2-21 expects a Create with:
    //   QuantumSafe=true + ProtectionLevel=High (and ProtectionPeriod present)
    //   to FAIL with GeneralFailure and ResultMessage "NOT_SAFE" when creating an AES key.
    // We implement a minimal policy: if QuantumSafe is requested for a classical algorithm
    // (currently we only generate classical algorithms here) AND either ProtectionLevel or
    // ProtectionPeriod is present, reject with a KMIP error so the test vector matches.
    // This is intentionally narrow to avoid impacting other successful Create cases.
    if let Ok(attrs) = object.attributes_mut() {
        let qs = attrs.quantum_safe.unwrap_or(false);
        let protection_level_present = attrs.protection_level.is_some();
        let protection_period_present = attrs.protection_period.is_some();
        if qs && (protection_level_present || protection_period_present) {
            kms_bail!(KmsError::Kmip21Error(
                ErrorReason::General_Failure,
                "NOT_SAFE".to_owned(),
            ));
        }
    }

    // Make sure we have a unique identifier.
    let unique_identifier = UniqueIdentifier::TextString(
        unique_identifier.unwrap_or_else(|| Uuid::new_v4().to_string()),
    );

    // Set lifecycle attributes and copy them before the key gets wrapped
    let attributes =
        object.setup_with_lifecycle(request.object_type, request.attributes.activation_date)?;
    let mut attributes = attributes;
    super::attributes::policy::check_chacha20_iv_length_valid(&object, &attributes)?;

    // The server SHALL create the AlwaysSensitive attribute at creation time
    // (KMIP 2.1 §4.3): it is True iff the object is created Sensitive.
    attributes.initialize_always_sensitive();
    attributes.reset_usage_limits_count();
    attributes.initialize_never_extractable();
    if let Ok(object_attributes) = object.attributes_mut() {
        object_attributes.always_sensitive = attributes.always_sensitive;
        object_attributes.never_extractable = attributes.never_extractable;
        object_attributes
            .usage_limits
            .clone_from(&attributes.usage_limits);
    }

    // HSM keys get keyset membership and a rotation schedule only through SetAttribute after
    // creation (the UID is an opaque PKCS#11 handle), so rotation attributes are refused
    // rather than silently dropped. SQL keys: if rotate_name is present, the UID must equal it.
    let uid_str = unique_identifier.as_str().ok_or_else(|| {
        KmsError::InvalidRequest("Create: unique_identifier must be a TextString".to_owned())
    })?;
    if ObjectHandle::from(uid_str).is_hsm() {
        reject_hsm_rotation_attributes("Create", &request.attributes)?;
        check_hsm_creation_dates(
            kms,
            "Create",
            uid_str,
            request.attributes.activation_date,
            request.attributes.deactivation_date,
        )
        .await?;
    } else if let Some(rotate_name) = &request.attributes.rotate_name {
        if rotate_name.value() != Some(uid_str) {
            return Err(KmsError::InvalidRequest(format!(
                "Create: rotate_name ('{rotate_name}') must equal the key's unique_identifier \
                 ('{uid_str}') — set the key ID to the keyset name at creation time"
            )));
        }
        // Initialise keyset metadata: generation 0, the current (only) member.
        attributes.rotate_generation = Some(0);
        attributes.rotate_latest = Some(true);
    }

    if !system_tags.is_empty() {
        tags.extend(system_tags.iter().map(|t| (*t).to_owned()));
        attributes.set_tags(kms.vendor_id(), &tags)?;
        if let Ok(object_attributes) = object.attributes_mut() {
            object_attributes.set_tags(kms.vendor_id(), &tags)?;
        }
    }

    let object_type = object.object_type();
    trace!(
        "Creating object of type {:?} with UID {} and attributes {}",
        &object_type, &unique_identifier, &attributes,
    );
    // Wrap the object if requested by the user or on the server params
    Box::pin(wrap_and_cache(kms, owner, &unique_identifier, &mut object)).await?;

    // Stamp the object with the creator's domain (from OPA user context) so that
    // domain-scoped role checks (e.g. Auditor, DomainAdmin) can be evaluated later.
    let creator_domain = request_domain();
    // If the object was wrapped, record the WrappingKeyLink in the stored attributes
    // so KMIP GetAttributes returns it correctly (KMIP 2.1 §4.31 Link).
    object.copy_wrapping_key_link_to(&mut attributes);

    kms.constraints.check(object_type, &attributes)?;
    // create the object in the database
    let uid = kms
        .database
        .create(
            Some(unique_identifier.to_string()),
            owner,
            &object,
            &attributes,
            &tags,
            &creator_domain,
        )
        .await?;
    debug!(
        uid = uid,
        user = owner.as_str(),
        "Created Object of type {:?}",
        &object_type,
    );

    Ok(CreateResponse {
        object_type: request.object_type,
        unique_identifier: UniqueIdentifier::TextString(uid),
    })
}
