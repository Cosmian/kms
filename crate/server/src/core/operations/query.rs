#[cfg(not(feature = "non-fips"))]
use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_0::{
    kmip_data_structures::ValidationInformation,
    kmip_types::{ValidationAuthorityType, ValidationType},
};
use cosmian_kms_server_database::reexport::cosmian_kmip::{
    kmip_0::kmip_types::{DRBGAlgorithm, ErrorReason, RNGAlgorithm},
    kmip_2_1::{
        kmip_data_structures::{
            CapabilityInformation, ExtensionInformation, ProfileInformation, RNGParameters,
            ServerInformation, SupportedProtectionStorageMasks,
        },
        kmip_objects::ObjectType,
        kmip_operations::{Query, QueryResponse},
        kmip_types::{
            CryptographicAlgorithm, ItemType, OperationEnumeration, ProfileName, QueryFunction,
        },
    },
};
use cosmian_logger::trace;

use crate::{error::KmsError, result::KResult};

/// Item Tag of the Cosmian `CertificateAttributes` vendor extension (`Tag::CertificateAttributes`).
const CERTIFICATE_ATTRIBUTES_TAG: i32 = 0x54_0001;
pub(super) const SUPPORTED_QUERY_OBJECT_TYPES: &[ObjectType] = &[
    ObjectType::Certificate,
    ObjectType::SymmetricKey,
    ObjectType::PrivateKey,
    ObjectType::PublicKey,
    ObjectType::SecretData,
    ObjectType::SplitKey,
    ObjectType::OpaqueObject,
    #[cfg(feature = "non-fips")]
    ObjectType::PGPKey,
];

/// Validation of the module that runs the cryptography of a FIPS build (KMIP 2.1 §7.41):
/// the OpenSSL FIPS Provider pinned in `crate/crypto/openssl_versions.json` (3.5.9),
/// NIST CMVP certificate #5586 (FIPS 140-3, overall level 1, software module).
/// Re-check the certificate whenever that pinned version changes.
#[cfg(not(feature = "non-fips"))]
fn cmvp_validation() -> ValidationInformation {
    const CMVP_URI: &str = "https://csrc.nist.gov/projects/cryptographic-module-validation-program";
    ValidationInformation {
        validation_authority_type: ValidationAuthorityType::NISTCMVP,
        validation_authority_country: Some("US".to_owned()),
        validation_authority_uri: Some(CMVP_URI.to_owned()),
        validation_version_major: Some(3),
        validation_version_minor: None,
        validation_type: Some(ValidationType::Software),
        validation_level: Some(1),
        validation_certificate_identifier: Some("5586".to_owned()),
        validation_certificate_uri: Some(format!("{CMVP_URI}/certificate/5586")),
        validation_vendor_uri: None,
        validation_profile: None,
    }
}

/// This operation is used by the client to interrogate the server
/// to determine its capabilities and/or protocol mechanisms.
/// The Query operation SHOULD be invocable by unauthenticated clients
/// to interrogate server features and functions.
/// The Query Function field in the request SHALL contain one or more of the following items.
/// `pkcs11_available` is true when the PKCS#11 operation can be served (an HSM and a
/// Crypto Officer are configured); it is only then advertised in the Operations list.
pub(crate) async fn query(
    request: Query,
    vendor_identification: &str,
    pkcs11_available: bool,
) -> KResult<QueryResponse> {
    trace!("Query request");

    // The server defines no Object Groups specific information (KMIP 2.1 Table 284).
    if request
        .object_groups
        .as_ref()
        .is_some_and(|g| !g.is_empty())
    {
        return Err(KmsError::Kmip21Error(
            ErrorReason::Feature_Not_Supported,
            "Query: Object Group specific queries are not supported".to_owned(),
        ));
    }
    let mut response = QueryResponse::default();

    if let Some(functions) = request.query_function {
        for func in functions {
            match func {
                QueryFunction::QueryOperations => {
                    let mut operations = vec![
                        // Core object lifecycle and attribute ops
                        OperationEnumeration::Activate,
                        OperationEnumeration::AddAttribute,
                        OperationEnumeration::ModifyAttribute,
                        OperationEnumeration::SetAttribute,
                        OperationEnumeration::DeleteAttribute,
                        OperationEnumeration::GetAttributeList,
                        OperationEnumeration::GetAttributes,
                        // Key management ops
                        OperationEnumeration::Create,
                        OperationEnumeration::CreateKeyPair,
                        OperationEnumeration::Register,
                        OperationEnumeration::Import,
                        OperationEnumeration::Export,
                        OperationEnumeration::Get,
                        OperationEnumeration::Locate,
                        OperationEnumeration::ReKey,
                        OperationEnumeration::ReKeyKeyPair,
                        OperationEnumeration::ReCertify,
                        OperationEnumeration::Destroy,
                        OperationEnumeration::Revoke,
                        // Crypto ops
                        OperationEnumeration::Encrypt,
                        OperationEnumeration::Decrypt,
                        OperationEnumeration::Sign,
                        OperationEnumeration::SignatureVerify,
                        OperationEnumeration::MAC,
                        OperationEnumeration::MACVerify,
                        OperationEnumeration::Hash,
                        OperationEnumeration::DeriveKey,
                        // Server/platform ops
                        OperationEnumeration::Query,
                        OperationEnumeration::DiscoverVersions,
                        // Ticket authentication and server constraints (KMIP 2.1 §6.1.30,
                        // §6.1.31, §6.1.52, §6.1.22)
                        OperationEnumeration::Login,
                        OperationEnumeration::Logout,
                        OperationEnumeration::SetConstraints,
                        OperationEnumeration::GetConstraints,
                        OperationEnumeration::Ping,
                        // Optional operations (KMIP 2.1 §6.1.3, §6.1.4, §6.1.23, §6.1.42,
                        // §6.1.53)
                        OperationEnumeration::AdjustAttribute,
                        OperationEnumeration::Archive,
                        OperationEnumeration::Recover,
                        OperationEnumeration::GetUsageAllocation,
                        OperationEnumeration::SetDefaults,
                        // RNG
                        OperationEnumeration::RNGRetrieve,
                        OperationEnumeration::RNGSeed,
                        // Certificate/validation
                        OperationEnumeration::Certify,
                        OperationEnumeration::Validate,
                        // Additional supported/interop surface
                        OperationEnumeration::Log,
                        #[cfg(feature = "interop")]
                        OperationEnumeration::Interop,
                        OperationEnumeration::Check,
                        // Split key ops (KMIP 1.4 §4.38–§4.39)
                        OperationEnumeration::CreateSplitKey,
                        OperationEnumeration::JoinSplitKey,
                    ];
                    // PKCS#11 needs an HSM and a Crypto Officer (see `check_role_permission`).
                    if pkcs11_available {
                        operations.push(OperationEnumeration::PKCS11);
                    }
                    response.operation = Some(operations);
                }
                QueryFunction::QueryObjects => {
                    response.object_type = Some(SUPPORTED_QUERY_OBJECT_TYPES.to_vec());
                }
                QueryFunction::QueryServerInformation => {
                    response.vendor_identification = Some(vendor_identification.to_owned());
                    response.server_information = Some(ServerInformation {
                        server_name: Some("Cosmian KMS".to_owned()),
                        server_version: Some(env!("CARGO_PKG_VERSION").to_owned()),
                        ..Default::default()
                    });
                }
                QueryFunction::QueryRNGs => {
                    // `KmsRng`: OpenSSL AES-256 CTR-DRBG (SP 800-90A r1). OpenSSL does not
                    // request prediction resistance on ordinary generate calls.
                    response.rng_parameters = Some(vec![RNGParameters {
                        rng_algorithm: RNGAlgorithm::DRBG,
                        cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
                        cryptographic_length: Some(256),
                        hashing_algorithm: None,
                        drbg_algorithm: Some(DRBGAlgorithm::CTR),
                        recommended_curve: None,
                        fips186_variation: None,
                        prediction_resistance: Some(false),
                    }]);
                }
                // KMIP 2.1 Table 283: required when requested; empty because no mask is supported
                // (requests carrying masks are rejected with Feature_Not_Supported).
                QueryFunction::QueryStorageProtectionMasks => {
                    response.protection_storage_masks =
                        Some(SupportedProtectionStorageMasks::default());
                }
                QueryFunction::QueryExtensionList | QueryFunction::QueryExtensionMap => {
                    response.extension_information = Some(vec![ExtensionInformation {
                        extension_name: "CertificateAttributes".to_owned(),
                        extension_tag: Some(CERTIFICATE_ATTRIBUTES_TAG),
                        extension_type: Some(ItemType::Structure),
                        extension_attribute: Some(true),
                        extension_parent_structure_tag: None,
                        extension_enumeration: None,
                        extension_description: Some(
                            "Subject and issuer fields of a certificate, as an object attribute"
                                .to_owned(),
                        ),
                    }]);
                }
                // Only Baseline Server is claimed (support.md, BL-M-* vectors): claiming a
                // profile the server does not fully meet misleads clients. Version, URI and
                // port are optional and unknown to the handler (proxies).
                QueryFunction::QueryProfiles => {
                    response.profiles_information = Some(vec![ProfileInformation {
                        profile_name: ProfileName::BaselineServer,
                        profile_version: None,
                        server_uri: None,
                        server_port: None,
                    }]);
                }
                #[cfg(not(feature = "non-fips"))]
                QueryFunction::QueryValidations => {
                    response.validation_information = Some(vec![cmvp_validation()]);
                }
                // Non-FIPS builds load the non-validated default and legacy providers;
                // KMIP 2.1 §6.1.40 lets a server return no Validation Information.
                #[cfg(feature = "non-fips")]
                QueryFunction::QueryValidations => {}
                QueryFunction::QueryCapabilities => {
                    response.capability_information = Some(vec![capability_information()]);
                }
                QueryFunction::QueryApplicationNamespaces
                | QueryFunction::QueryAttestationTypes
                | QueryFunction::QueryClientRegistrationMethods
                // Server state: filled in by `KMS::query` from the Set Defaults store.
                | QueryFunction::QueryDefaultsInformation => {}
            }
        }
    }
    Ok(response)
}

/// KMIP 2.1 §7.5: only what the server implements is claimed. Streaming: multi-part Hash, MAC,
/// Encrypt, Decrypt, Sign and Signature Verify (`key_ops/multi_part`); Batch Undo and Continue:
/// `message.rs` batch error continuation; no asynchronous operations (#1701) and no attestation.
/// Fields the code does not prove (unwrap mode, destroy action, shredding, RNG mode, quantum
/// safety) stay unset.
const fn capability_information() -> CapabilityInformation {
    CapabilityInformation {
        streaming_capability: Some(true),
        asynchronous_capability: Some(false),
        attestation_capability: Some(false),
        batch_undo_capability: Some(true),
        batch_continue_capability: Some(true),
        unwrap_mode: None,
        destroy_action: None,
        shredding_algorithm: None,
        rng_mode: None,
        quantum_safe_capability: None,
    }
}

#[cfg(test)]
mod tests {
    #[cfg(not(feature = "non-fips"))]
    use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_0::kmip_types::{
        ValidationAuthorityType, ValidationType,
    };
    #[cfg(feature = "non-fips")]
    use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::kmip_objects::ObjectType;
    use cosmian_kms_server_database::reexport::cosmian_kmip::{
        kmip_0::kmip_types::{DRBGAlgorithm, ErrorReason, RNGAlgorithm},
        kmip_2_1::{
            kmip_data_structures::ProfileInformation,
            kmip_operations::Query,
            kmip_types::{OperationEnumeration, ProfileName, QueryFunction},
        },
    };

    use super::query;
    use crate::error::KmsError;

    fn request(function: QueryFunction) -> Query {
        Query {
            query_function: Some(vec![function]),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn query_rngs_describes_the_ctr_drbg() {
        let response = query(request(QueryFunction::QueryRNGs), "Cosmian", false)
            .await
            .expect("query");
        let rngs = response.rng_parameters.expect("rng_parameters");
        assert_eq!(rngs.len(), 1, "expected exactly one RNG");
        let rng = rngs.first().expect("one RNG");
        assert_eq!(rng.rng_algorithm, RNGAlgorithm::DRBG);
        assert_eq!(rng.drbg_algorithm, Some(DRBGAlgorithm::CTR));
        assert_eq!(rng.cryptographic_length, Some(256));
    }

    #[tokio::test]
    async fn query_capabilities_returns_capability_information() {
        let response = query(request(QueryFunction::QueryCapabilities), "Cosmian", false)
            .await
            .expect("query");
        let capabilities = response
            .capability_information
            .expect("capability_information");
        let [capability] = capabilities.as_slice() else {
            panic!("expected one Capability Information, got {capabilities:?}");
        };
        assert_eq!(capability.streaming_capability, Some(true));
        assert_eq!(capability.batch_undo_capability, Some(true));
        assert_eq!(capability.batch_continue_capability, Some(true));
        assert_eq!(capability.asynchronous_capability, Some(false));
        assert_eq!(capability.attestation_capability, Some(false));
        // not returned unless requested
        let response = query(request(QueryFunction::QueryObjects), "Cosmian", false)
            .await
            .expect("query");
        assert!(response.capability_information.is_none());
    }

    #[tokio::test]
    async fn rng_parameters_are_only_returned_when_requested() {
        let response = query(request(QueryFunction::QueryObjects), "Cosmian", false)
            .await
            .expect("query");
        assert!(response.rng_parameters.is_none());
    }

    #[tokio::test]
    async fn query_operations_advertises_recertify() {
        let response = query(request(QueryFunction::QueryOperations), "Cosmian", false)
            .await
            .expect("query");

        assert!(
            response
                .operation
                .is_some_and(|operations| operations.contains(&OperationEnumeration::ReCertify))
        );
    }

    #[tokio::test]
    async fn query_operations_advertises_pkcs11_only_when_available() {
        for available in [false, true] {
            let response = query(
                request(QueryFunction::QueryOperations),
                "Cosmian",
                available,
            )
            .await
            .expect("query");
            let operations = response.operation.expect("operations");
            assert_eq!(
                operations.contains(&OperationEnumeration::PKCS11),
                available
            );
        }
    }

    #[tokio::test]
    async fn query_extension_list_describes_certificate_attributes() {
        for function in [
            QueryFunction::QueryExtensionList,
            QueryFunction::QueryExtensionMap,
        ] {
            let response = query(request(function), "Cosmian", false)
                .await
                .expect("query");
            let extensions = response.extension_information.expect("extensions");
            assert!(extensions.iter().any(|extension| {
                extension.extension_name == "CertificateAttributes"
                    && extension.extension_tag == Some(0x54_0001)
            }));
        }
    }

    #[tokio::test]
    async fn query_rejects_object_groups() {
        let groups = query(
            Query {
                query_function: Some(vec![QueryFunction::QueryOperations]),
                object_groups: Some(vec!["group".to_owned()]),
            },
            "Cosmian",
            false,
        )
        .await;
        assert!(matches!(
            groups,
            Err(KmsError::Kmip21Error(ErrorReason::Feature_Not_Supported, _))
        ));
    }

    #[tokio::test]
    async fn query_profiles_returns_baseline_server() {
        let response = query(request(QueryFunction::QueryProfiles), "Cosmian", false)
            .await
            .expect("query");
        assert_eq!(
            response.profiles_information,
            Some(vec![ProfileInformation {
                profile_name: ProfileName::BaselineServer,
                profile_version: None,
                server_uri: None,
                server_port: None,
            }])
        );
    }

    #[tokio::test]
    async fn profiles_and_validations_absent_unless_requested() {
        for functions in [Some(vec![QueryFunction::QueryObjects]), Some(vec![]), None] {
            let response = query(
                Query {
                    query_function: functions,
                    ..Default::default()
                },
                "Cosmian",
                false,
            )
            .await
            .expect("query");
            assert!(response.profiles_information.is_none());
            assert!(response.validation_information.is_none());
        }
    }

    #[tokio::test]
    async fn query_profiles_repeated_function_returns_one_entry() {
        let response = query(
            Query {
                query_function: Some(vec![
                    QueryFunction::QueryProfiles,
                    QueryFunction::QueryValidations,
                    QueryFunction::QueryProfiles,
                ]),
                ..Default::default()
            },
            "Cosmian",
            false,
        )
        .await
        .expect("query");
        assert_eq!(response.profiles_information.map(|p| p.len()), Some(1));
    }

    #[cfg(not(feature = "non-fips"))]
    #[tokio::test]
    async fn query_validations_names_cmvp_certificate() {
        let response = query(request(QueryFunction::QueryValidations), "Cosmian", false)
            .await
            .expect("query");
        let validations = response.validation_information.expect("validations");
        let [validation] = validations.as_slice() else {
            panic!("expected exactly one validation, got {validations:?}");
        };
        // KMIP 2.1 Table 393 required fields
        assert_eq!(
            validation.validation_authority_type,
            ValidationAuthorityType::NISTCMVP
        );
        assert_eq!(validation.validation_version_major, Some(3));
        assert_eq!(validation.validation_type, Some(ValidationType::Software));
        assert_eq!(validation.validation_level, Some(1));
        assert_eq!(
            validation.validation_certificate_identifier.as_deref(),
            Some("5586")
        );
        assert_eq!(
            validation.validation_certificate_uri.as_deref(),
            Some(
                "https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5586"
            )
        );
    }

    /// CMVP #5586 certifies the OpenSSL FIPS Provider 3.5.9: bumping the pinned provider
    /// must fail here until the certificate returned by Query Validations is re-checked.
    #[cfg(not(feature = "non-fips"))]
    #[test]
    fn validation_certificate_matches_pinned_fips_provider() {
        let versions: serde_json::Value =
            serde_json::from_str(include_str!("../../../../crypto/openssl_versions.json"))
                .expect("openssl_versions.json");
        assert_eq!(versions["fips"]["version"], "3.5.9");
    }

    #[cfg(feature = "non-fips")]
    #[tokio::test]
    async fn query_validations_is_empty_without_fips_provider() {
        let response = query(request(QueryFunction::QueryValidations), "Cosmian", false)
            .await
            .expect("query");
        assert!(response.validation_information.is_none());
    }

    #[cfg(feature = "non-fips")]
    #[tokio::test]
    async fn query_objects_advertises_pgp_keys() {
        let response = query(request(QueryFunction::QueryObjects), "Cosmian", false)
            .await
            .expect("query");

        assert!(
            response
                .object_type
                .is_some_and(|object_types| object_types.contains(&ObjectType::PGPKey))
        );
    }
}
