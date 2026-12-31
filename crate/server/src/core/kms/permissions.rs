use std::collections::{BTreeSet, HashSet};

use actix_web::{HttpMessage, HttpRequest};
use cosmian_kms_access::access::{
    Access, AccessRightsObtainedResponse, ObjectOwnedResponse, UserAccessResponse,
};
use cosmian_kms_server_database::reexport::{
    cosmian_kmip::kmip_2_1::{KmipOperation, kmip_types::UniqueIdentifier},
    cosmian_kms_interfaces::ObjectWithMetadata,
};

use crate::{
    core::{
        KMS,
        opa::OpaMode,
        retrieve_object_utils::user_has_permission,
        uid_utils::{ObjectHandle, from_request},
    },
    error::KmsError,
    kms_bail,
    middlewares::{AuthenticatedUser, UserId},
    result::{KResult, KResultHelper},
};

impl KMS {
    /// Crypto Officer checks for granting or revoking the `Create` right on `*`.
    /// Returns `None` when no Crypto Officer is configured (the `Create` change is then
    /// ignored), otherwise the target user once `owner` is a Crypto Officer and the target
    /// is not.
    fn crypto_officer_create_target(
        &self,
        access: &Access,
        owner: &UserId,
    ) -> KResult<Option<UserId>> {
        let co_users = &self.params.crypto_officer.users;
        if co_users.is_empty() {
            return Ok(None);
        }
        if !co_users.iter().any(|u| u.as_str() == owner.as_str()) {
            kms_bail!(KmsError::Unauthorized(
                "Only Crypto Officer users can grant/revoke create access right to a user."
                    .to_owned()
            ))
        }
        let user_id = &access.user_id;
        if co_users.contains(user_id) {
            kms_bail!(KmsError::Unauthorized(format!(
                "User `{user_id}` is a Crypto Officer — create access right can't be granted or \
                 revoked on their behalf."
            )))
        }
        UserId::try_new(user_id.as_str())
            .map(Some)
            .map_err(|e| KmsError::InvalidRequest(e.to_string()))
    }

    /// Grant access to a user (identified by `access.userid`)
    /// to an object (identified by `access.unique_identifier`)
    /// which is owned by `owner` (identified by `access.owner`)
    pub(crate) async fn grant_access(&self, access: &Access, owner: &UserId) -> KResult<()> {
        // if create access right is set, grant access to Create for the * object
        let mut updated_operations_types = access.operation_types.clone();
        if updated_operations_types.contains(&KmipOperation::Create) {
            updated_operations_types.retain(|op| op != &KmipOperation::Create);
            if let Some(user_id_typed) = self.crypto_officer_create_target(access, owner)? {
                self.database
                    .grant_operations("*", &user_id_typed, HashSet::from([KmipOperation::Create]))
                    .await?;

                // Record metrics for Create permission grant
                if let Some(metrics) = &self.metrics {
                    metrics.record_permission_grant(access.user_id.as_str(), "Create");
                }
            }
        }

        if !updated_operations_types.is_empty() {
            let handle = from_request(access.unique_identifier.as_ref(), "GrantAccess")?;
            let uid = handle.as_str();

            // check the object identified by its `uid` is really owned by `owner`
            if !self.database.is_object_owned_by(uid, owner).await? {
                kms_bail!(KmsError::Unauthorized(format!(
                    "Object with uid `{uid}` is not owned by owner `{owner}`"
                )))
            }

            // check if an owner is trying to grant themselves
            if *owner == access.user_id {
                kms_bail!(KmsError::Unauthorized(
                    "You can't grant yourself, you have already all rights on your own objects"
                        .to_owned()
                ))
            }

            // HSM keys: block granting Destroy and Revoke — these are admin-only operations
            if handle.is_hsm() {
                let forbidden: Vec<&KmipOperation> = updated_operations_types
                    .iter()
                    .filter(|op| matches!(op, KmipOperation::Destroy | KmipOperation::Revoke))
                    .collect();
                if !forbidden.is_empty() {
                    kms_bail!(KmsError::Unauthorized(format!(
                        "Cannot grant {forbidden:?} on HSM key `{uid}`: these operations are \
                         reserved for HSM admins only"
                    )))
                }
            }

            let grant_user_id = UserId::try_new(access.user_id.as_str())
                .map_err(|e| KmsError::InvalidRequest(e.to_string()))?;
            self.database
                .grant_operations(
                    uid,
                    &grant_user_id,
                    HashSet::from_iter(updated_operations_types.clone()),
                )
                .await?;

            // Record metrics for each granted permission
            if let Some(ref metrics) = self.metrics {
                for operation in &updated_operations_types {
                    metrics.record_permission_grant(&access.user_id, &format!("{operation:?}"));
                }
            }
        }
        Ok(())
    }

    /// Remove an access authorization for a user (identified by `access.userid`)
    /// to an object (identified by `access.unique_identifier`)
    /// which is owned by `owner` (identified by `access.owner`)
    pub(crate) async fn revoke_access(&self, access: &Access, owner: &UserId) -> KResult<()> {
        // if create access right is set, revoke access Create for * object
        let mut updated_operations_types = access.operation_types.clone();
        if updated_operations_types.contains(&KmipOperation::Create) {
            updated_operations_types.retain(|op| op != &KmipOperation::Create);
            if let Some(user_id_typed) = self.crypto_officer_create_target(access, owner)? {
                self.database
                    .remove_operations("*", &user_id_typed, HashSet::from([KmipOperation::Create]))
                    .await?;
            }
        }

        if !updated_operations_types.is_empty() {
            let uid = from_request(access.unique_identifier.as_ref(), "RevokeAccess")?.as_str();

            // check the object identified by its `uid` is really owned by `owner`
            if !self.database.is_object_owned_by(uid, owner).await? {
                kms_bail!(KmsError::Unauthorized(format!(
                    "Object with uid `{uid}` is not owned by owner `{owner}`"
                )))
            }

            // check if the owner is trying to revoke itself
            if *owner == access.user_id {
                kms_bail!(KmsError::Unauthorized(
                    "You cannot revoke yourself; you should keep all rights to your objects."
                        .to_owned()
                ))
            }

            let revoke_user_id = UserId::try_new(access.user_id.as_str())
                .map_err(|e| KmsError::InvalidRequest(e.to_string()))?;
            self.database
                .remove_operations(
                    uid,
                    &revoke_user_id,
                    HashSet::from_iter(updated_operations_types),
                )
                .await?;
        }
        Ok(())
    }

    /// Get all the access granted for a given object
    /// per user
    pub(crate) async fn list_accesses(
        &self,
        object_id: &UniqueIdentifier,
        owner: &UserId,
    ) -> KResult<Vec<UserAccessResponse>> {
        let object_id = object_id
            .as_str()
            .context("unique_identifier is not a string")?;
        // check the object identified by its `uid` is really owned by `owner`
        // only the owner can list the permission of an object
        if !self.database.is_object_owned_by(object_id, owner).await? {
            kms_bail!(KmsError::Unauthorized(format!(
                "Object with uid `{object_id}` is not owned by owner `{owner}`"
            )))
        }

        let list = self
            .database
            .list_object_operations_granted(object_id)
            .await?;
        let ids = list
            .into_iter()
            .map(|(user_id, operations)| UserAccessResponse {
                user_id,
                operations: operations.into_iter().collect::<BTreeSet<_>>(),
            })
            .collect();

        Ok(ids)
    }

    /// Get all the objects owned by a given user (the owner)
    pub(crate) async fn list_owned_objects(
        &self,
        owner: &UserId,
    ) -> KResult<Vec<ObjectOwnedResponse>> {
        let list = self
            .database
            .find(None, None, owner, true, self.vendor_id())
            .await?;
        let ids = list.into_iter().map(ObjectOwnedResponse::from).collect();
        Ok(ids)
    }

    /// Get all the access rights granted to a given user
    ///
    /// Excludes objects owned by `user`: the owner already has full,
    /// implicit access to their own objects, so a wildcard `*` grant must
    /// not cause an owned object to be listed as "obtained" via a grant.
    pub(crate) async fn list_access_rights_obtained(
        &self,
        user: &UserId,
    ) -> KResult<Vec<AccessRightsObtainedResponse>> {
        let list = self.database.list_user_operations_granted(user).await?;
        let ids: Vec<AccessRightsObtainedResponse> = list
            .into_iter()
            .filter(|(_, (owner, _, _))| owner.as_str() != user.as_str())
            .map(|entry| {
                let mut resp = AccessRightsObtainedResponse::from(entry);
                // For HSM keys (not in the objects table), use the HSM
                // routing prefix as owner — avoids leaking admin identities.
                if resp.owner_id.is_empty() {
                    let uid_str = resp.object_id.as_str().unwrap_or_default();
                    if let ObjectHandle::Hsm { prefix, .. } = ObjectHandle::from(uid_str) {
                        resp.owner_id = prefix.to_owned();
                    }
                }
                resp
            })
            .collect();
        Ok(ids)
    }

    // ─── Operation-level authorization ─────────────────────────────────────

    /// Effective OPA mode: `Disabled` unless an OPA client is configured.
    ///
    /// Every authorization gate branches on this single value, so that a gate cannot
    /// consult OPA while another one silently skips it.
    pub(crate) fn opa_mode(&self) -> OpaMode {
        match (&self.opa_client, &self.params.opa_params) {
            (Some(_), Some(params)) => params.mode,
            _ => OpaMode::Disabled,
        }
    }

    /// Enforce that the caller has `Create` access-right.
    ///
    /// When `crypto_officer.users` is configured, the user must either:
    /// - have been explicitly granted the `Create` operation on any object,
    /// - be listed in `crypto_officer.users` (active **or** dormant candidate), or
    /// - be the `default_username` (unauthenticated / local access).
    ///
    /// **Applies to**: `Create`, `CreateKeyPair`, `Import`, `Register`, and `Rekey`/`RekeyKeyPair`.
    ///
    /// ## Design notes
    ///
    /// **Dormant candidates pass this gate**: listing a user in `crypto_officer.users`
    /// with `require_ceremony = true` grants them `Create`/`Import`/`Rekey` access even before
    /// the ceremony completes. This is intentional: candidates must create and split a ceremony
    /// key *before* they can activate, so they need `Create` as a ceremony prerequisite. Full
    /// ownership bypass (all other CO privileges) still requires ceremony completion.
    ///
    /// **Rekey is treated as a creation operation**: `Rekey` replaces an existing key with
    /// a newly generated one, which creates a new Managed Object. When `crypto_officer.users` is
    /// configured, object ownership alone does not grant `Rekey` — the caller must also satisfy
    /// this gate (be CO-listed or hold an explicit `Create` grant). This is asymmetric from
    /// `Destroy`/`Revoke`/`SetAttribute`, which rely solely on ownership/grants. The asymmetry is
    /// intentional: Rekey has creation semantics that warrant the same lifecycle gate as `Create`.
    pub(crate) async fn enforce_create_permission(&self, user: &UserId) -> KResult<()> {
        let co_users = &self.params.crypto_officer.users;

        // Configured CO candidates are KMS-native and retain the Create right
        // regardless of the OPA RBAC roles carried in the request's JWT.
        let is_crypto_officer = co_users.iter().any(|u| u == user.as_str());

        // When OPA is active (enforcing or exclusive mode), OPA is the
        // authoritative gatekeeper for Create for every non-privileged user.
        // This ensures that roles like Auditor, User, or no-role are denied by
        // the OPA policy even when no explicit crypto-officer list is set.
        if self.opa_mode() != OpaMode::Disabled {
            if is_crypto_officer {
                return Ok(());
            }
            if user_has_permission(user, None, &KmipOperation::Create, self).await? {
                return Ok(());
            }
            kms_bail!(KmsError::Unauthorized(
                "User does not have create access-right.".to_owned()
            ))
        }

        if !co_users.is_empty() {
            if *user == self.params.default_username
                || is_crypto_officer
                || user_has_permission(user, None, &KmipOperation::Create, self).await?
            {
                return Ok(());
            }
            kms_bail!(KmsError::Unauthorized(
                "User does not have create access-right.".to_owned()
            ))
        }
        // If no Crypto Officer users are configured, all users have the `Create` right.
        Ok(())
    }

    /// Reject requests that specify `ProtectionStorageMasks`.
    ///
    /// KMIP defines this field but the server does not implement storage-level
    /// masking.  Fail early rather than silently ignoring the field.
    pub(crate) const fn reject_protection_storage_masks(has_masks: bool) -> KResult<()> {
        if has_masks {
            kms_bail!(KmsError::UnsupportedProtectionMasks)
        }
        Ok(())
    }

    /// Check whether `user` is allowed to perform `operation` on this object.
    ///
    /// Returns `true` if the user is the owner or has been explicitly granted
    /// the requested operation.
    ///
    /// When OPA is active, the decision is delegated to [`user_has_permission`] so that
    /// ownership or a database grant cannot bypass the OPA policy.
    pub(crate) async fn user_can_perform_operation(
        &self,
        owm: &ObjectWithMetadata,
        user: &UserId,
        operation: &KmipOperation,
    ) -> KResult<bool> {
        if self.opa_mode() != OpaMode::Disabled {
            return user_has_permission(user, Some(owm), operation, self).await;
        }
        if user == owm.owner() {
            return Ok(true);
        }

        // CryptoOfficer bypass: active COs can perform any lifecycle operation on any
        // non-HSM object regardless of ownership (ISO/IEC 19790:2012 §7.4 / NIST SP
        // 800-57 Part 2 Rev 1 §4.3). HSM-backed keys are excluded — they are governed
        // by the HSM admin rules.
        if !ObjectHandle::from(owm.id()).is_hsm() && self.is_crypto_officer(user).await? {
            // NOTE: error! level is intentional — do NOT downgrade to info! or debug!
            // Audit events must survive any RUST_LOG setting (only RUST_LOG=off silences
            // error!). A CO ownership bypass is a legitimate but high-value security event
            // that must always appear in logs and SIEM exports regardless of verbosity config.
            tracing::error!(
                target: "audit",
                user = %user,
                object_id = %owm.id(),
                operation = ?operation,
                "CRYPTO_OFFICER_ACCESS: crypto officer bypassed ownership check",
            );
            return Ok(true);
        }

        let permissions = self
            .database
            .list_user_operations_on_object(owm.id(), user, false)
            .await?;
        Ok(permissions.contains(operation))
    }

    /// Get the user from the request depending on the authentication method.
    pub(crate) fn get_user(&self, req_http: &HttpRequest) -> UserId {
        if self.params.force_default_username {
            return UserId::from(self.params.default_username.as_str());
        }
        req_http
            .extensions()
            .get::<AuthenticatedUser>()
            .map_or_else(
                || UserId::from(self.params.default_username.as_str()),
                |au| au.username.clone(),
            )
    }

    /// Get the authentication method used for this request, if any.
    pub(crate) fn get_auth_method(
        &self,
        req_http: &HttpRequest,
    ) -> Option<crate::middlewares::AuthMethod> {
        if self.params.force_default_username {
            return None;
        }
        req_http
            .extensions()
            .get::<AuthenticatedUser>()
            .map(|au| au.auth_method)
    }

    /// Returns `true` when `user` currently holds the Crypto Officer role.
    ///
    /// - If `crypto_officer.users` is empty → `false`.
    /// - If `user` is not in `crypto_officer.users` → `false`.
    /// - If `crypto_officer.require_ceremony = true` → checks DB for an active activation record.
    /// - Otherwise → `true` (config-only mode).
    pub(crate) async fn is_crypto_officer(&self, user: &UserId) -> KResult<bool> {
        let cfg = &self.params.crypto_officer;
        if cfg.users.is_empty() {
            return Ok(false);
        }
        if !cfg.users.iter().any(|u| u == user.as_str()) {
            return Ok(false);
        }
        if cfg.require_ceremony {
            Ok(self
                .database
                .is_crypto_officer_activated_by(user.as_str())
                .await?)
        } else {
            Ok(true)
        }
    }

    /// Disable an active Crypto Officer ceremony (revoke the DB activation record).
    ///
    /// Two revocation paths:
    /// - **Self-revoke** (`target_user = None`): the caller must be an active CO.
    /// - **Peer revocation** (`target_user = Some(victim)`): the caller must be a configured
    ///   CO candidate (in `crypto_officer_users`) — active or dormant — and the target must be
    ///   an active CO.
    ///
    /// Allowing dormant candidates to peer-revoke is intentional: it provides a break-glass
    /// revocation path when all active COs are compromised. The trust model is that every
    /// configured candidate is a pre-vetted operator; a compromised candidate credential is an
    /// acceptable cost compared to being unable to revoke a compromised active CO.
    ///
    /// In both cases the `crypto_officer_activations` row for the target is revoked.
    /// The target's reconstructed key is **not** revoked — they retain it as an Operator.
    ///
    /// Enforces:
    /// - CO role must be configured with `require_ceremony = true`.
    /// - Caller must be a configured CO candidate (in `crypto_officer_users`).
    /// - Target user (caller for self-revoke, explicit for peer) must be an active CO.
    pub(crate) async fn disable_crypto_officer_ceremony(
        &self,
        caller: &UserId,
        target_user: Option<&UserId>,
    ) -> KResult<()> {
        crate::core::require_leader_region(self, "Crypto Officer ceremony revocation")?;
        let cfg = &self.params.crypto_officer;

        if cfg.users.is_empty() {
            kms_bail!(KmsError::Unauthorized(
                "Crypto Officer role is not configured on this server".to_owned()
            ));
        }

        if !cfg.require_ceremony {
            kms_bail!(KmsError::InvalidRequest(
                "Config-only Crypto Officer cannot be disabled at runtime. Remove the user \
                 from `crypto_officer_users` in kms.toml and restart the server."
                    .to_owned()
            ));
        }

        // Caller must be a configured CO candidate to issue any revocation.
        // Dormant candidates are permitted deliberately: they provide a break-glass path
        // to revoke a compromised active CO even when no other active CO is available.
        if !cfg.users.iter().any(|u| u == caller.as_str()) {
            kms_bail!(KmsError::Unauthorized(
                "Only a configured Crypto Officer candidate can revoke a CO ceremony".to_owned()
            ));
        }

        // Resolve the user whose activation record will be revoked.
        let victim: &UserId = target_user.unwrap_or(caller);

        // For self-revoke: caller must be the active CO.
        // For peer revocation: target must be an active CO.
        if !self.is_crypto_officer(victim).await? {
            kms_bail!(KmsError::Unauthorized(format!(
                "User '{victim}' is not an active Crypto Officer"
            )));
        }

        self.database
            .revoke_crypto_officer_activation(caller, victim)
            .await?;

        tracing::error!(
            target: "audit",
            revoked_by = %caller,
            revoked_user = %victim,
            "CRYPTO_OFFICER_DISABLED: Crypto Officer ceremony activation revoked",
        );

        // For peer revocation: automatically revoke the victim's access to the caller's
        // split-key shares so they cannot re-use previously-granted GET grants to
        // re-assemble the ceremony key without a new ceremony.
        if target_user.is_some() {
            let victim_grants = self.database.list_user_operations_granted(victim).await?;
            for (uid, (owner, _state, ops)) in &victim_grants {
                if owner == caller.as_str() && ops.contains(&KmipOperation::Get) {
                    self.database
                        .remove_operations(uid, victim, HashSet::from([KmipOperation::Get]))
                        .await?;
                    tracing::info!(
                        caller = %caller,
                        victim = %victim,
                        uid = %uid,
                        "PEER_REVOCATION_CLEANUP: revoked victim GET access on caller's share",
                    );
                }
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "the assertion verifies that default users are denied Create"
    )]
    async fn exclusive_opa_unreachable_fails_closed_on_create() -> KResult<()> {
        let mut config = crate::tests::test_utils::https_clap_config();
        config.opa.opa_url = Some("http://127.0.0.1:0".to_owned());
        config.opa.opa_mode = "exclusive".to_owned();

        let kms = crate::tests::test_utils::test_kms_with_config(config).await?;
        let default_user = UserId::from(kms.params.default_username.as_str());

        let result = kms.enforce_create_permission(&default_user).await;
        assert!(
            matches!(&result, Err(KmsError::Unauthorized(msg)) if msg == "User does not have create access-right."),
            "{result:?}"
        );
        Ok(())
    }

    /// An object owned by `owner`, never persisted: the gates read only its owner and id.
    fn owned_object(owner: &UserId) -> ObjectWithMetadata {
        use cosmian_kms_server_database::reexport::cosmian_kmip::{
            kmip_0::kmip_types::State,
            kmip_2_1::{
                kmip_attributes::Attributes,
                kmip_objects::{Object, OpaqueObject},
                kmip_types::OpaqueDataType,
            },
        };
        ObjectWithMetadata::new(
            "opa-owned-object".to_owned(),
            Object::OpaqueObject(OpaqueObject {
                opaque_data_type: OpaqueDataType::Unknown,
                opaque_data_value: Vec::new(),
            }),
            owner.clone(),
            State::Active,
            Attributes::default(),
            String::new(),
        )
    }

    /// S5: in both active modes, ownership does not bypass OPA on the crypto and lifecycle
    /// gates; an unreachable OPA fails closed even for the owner (not a Crypto Officer).
    #[tokio::test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "the assertions verify that the owner is denied"
    )]
    async fn active_opa_denies_owner_on_operation_gates() -> KResult<()> {
        for (mode_name, mode) in [
            ("exclusive", OpaMode::Exclusive),
            ("enforcing", OpaMode::Enforcing),
        ] {
            let mut config = crate::tests::test_utils::https_clap_config();
            config.opa.opa_url = Some("http://127.0.0.1:0".to_owned());
            config.opa.opa_mode = mode_name.to_owned();
            let kms = crate::tests::test_utils::test_kms_with_config(config).await?;
            let owner = UserId::from("owner@example.com");
            let owm = owned_object(&owner);

            assert_eq!(kms.opa_mode(), mode);
            assert!(
                !kms.is_owm_authorized_with_get_wildcard(&owm, &owner, KmipOperation::Encrypt)
                    .await?,
                "{mode_name}"
            );
            assert!(
                !kms.user_can_perform_operation(&owm, &owner, &KmipOperation::Destroy)
                    .await?,
                "{mode_name}"
            );
            // Not in the database: the uid variant denies without asking OPA.
            assert!(
                !kms.is_user_authorized_with_get_wildcard(owm.id(), &owner, KmipOperation::Encrypt)
                    .await?,
                "{mode_name}"
            );
        }
        Ok(())
    }

    /// With OPA disabled, the owner keeps its implicit rights and a non-grantee stays denied.
    #[tokio::test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "the assertions verify the legacy owner and grant checks"
    )]
    async fn disabled_opa_allows_owner_on_operation_gates() -> KResult<()> {
        let kms = crate::tests::test_utils::test_kms_with_config(
            crate::tests::test_utils::https_clap_config(),
        )
        .await?;
        let owner = UserId::from("owner@example.com");
        let other = UserId::from("other@example.com");
        let owm = owned_object(&owner);

        assert_eq!(kms.opa_mode(), OpaMode::Disabled);
        assert!(
            kms.is_owm_authorized_with_get_wildcard(&owm, &owner, KmipOperation::Encrypt)
                .await?
        );
        assert!(
            kms.user_can_perform_operation(&owm, &owner, &KmipOperation::Destroy)
                .await?
        );
        assert!(
            !kms.is_owm_authorized_with_get_wildcard(&owm, &other, KmipOperation::Encrypt)
                .await?
        );
        assert!(
            !kms.user_can_perform_operation(&owm, &other, &KmipOperation::Destroy)
                .await?
        );
        Ok(())
    }
}
