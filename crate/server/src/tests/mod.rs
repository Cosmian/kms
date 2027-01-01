mod application_specific_information;
mod audit_middleware;
mod azure_ekm;
mod bulk_encrypt_decrypt_tests;
mod certificate_expiry_tests;
mod certificate_metadata_tests;
mod certify_default_ca_tests;
#[cfg(feature = "non-fips")]
mod configurable_kem_tests;
#[cfg(feature = "non-fips")]
mod cover_crypt_tests;
mod crl_tests;
#[cfg(feature = "non-fips")]
mod curve_25519_tests;
mod derive_key_tests;
mod ekm_provider;
mod enrollment_tests;
mod events_tests;
pub(crate) mod google_cse;
mod health_endpoint;
mod hsm;
#[cfg(feature = "non-fips")]
mod hss_lms_tests;
mod issuer_profile_tests;
mod jose;
mod jwks_endpoint;
#[cfg(feature = "non-fips")]
mod key_ceremony_tests;
mod key_disable_tests;
mod kmip_endpoints;
#[cfg(feature = "non-fips")]
mod kmip_messages;
mod kmip_policy;
#[cfg(feature = "non-fips")]
mod kmip_server_tests;
mod locate;
mod ms_dke;
mod mtls_db;
mod opa_wrapping_tests;
#[cfg(feature = "non-fips")]
mod pgedge_ceremony_tests;
mod pgedge_creation_conflict_tests;
mod pgedge_crl_tests;
mod pgedge_failover_tests;
mod pgedge_negative_tests;
mod pqc_import_tests;
mod revocation_authority_tests;
mod revoke_tests;
mod row_binding_tests;
mod secret_data_tests;
mod security_regression;
mod spec_result_reasons;
mod sub_ca_tests;
mod test_always_sensitive;
mod test_modify_attribute;
pub(crate) mod test_set_attribute;
#[cfg(feature = "non-fips")]
mod test_sign;
pub(crate) mod test_utils;
pub(crate) mod test_validate;
// ttlv_tests use P12 certificates for TLS client authentication, which is not FIPS-compliant
#[cfg(feature = "non-fips")]
mod ttlv_tests;
mod wrap_certificate_usage_mask;
pub(crate) mod x509_fixtures;
