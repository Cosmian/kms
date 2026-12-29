#![expect(
    clippy::panic_in_result_fn,
    reason = "Result-returning tests assert with assert!/assert_eq!"
)]
mod ensure_binary;

#[cfg(all(feature = "non-fips", not(target_os = "windows")))]
mod access;
mod archive;
mod attributes;
mod audit;
#[cfg(not(target_os = "windows"))]
#[cfg(feature = "non-fips")]
mod auth_tests;
mod bench_cek_switch;
mod certificates;
mod cms;
#[cfg(feature = "non-fips")]
mod cover_crypt;
mod create_validity_dates;
mod custom_headers_tests;
mod derive_key;
mod disable;
mod discover_versions;
mod elliptic_curve;
mod error_messages;
mod events;
mod forward_proxy_tests;
#[cfg(feature = "non-fips")]
mod fpe;
mod google_cmd;
mod hash;
mod hsm;
#[cfg(feature = "non-fips")]
mod hsm_reload;
mod inventory;
mod kv;
mod login_tests;
mod mac;
mod opaque_object;
#[cfg(all(feature = "non-fips", not(target_os = "windows")))]
mod pgp;
#[cfg(not(target_os = "windows"))]
mod pkcs11;
mod pqc;
mod query;
#[cfg(feature = "non-fips")]
mod rbac_tests;
mod rng;
mod rsa;
mod secret_backend_tests;
mod secret_data;
mod security;
mod shared;
mod ssh;
#[cfg(feature = "non-fips")]
mod support_bundle;
mod symmetric;
mod tsp;
pub(crate) mod utils;
mod vendor_id;

// Re-export the ensure function for all tests to use
pub(crate) use ensure_binary::ensure_ckms_binary;

// Ensure ckms binary is built when test module loads
// This runs once before any tests in this module execute
static ENSURE_BINARY_ON_LOAD: std::sync::LazyLock<()> = std::sync::LazyLock::new(|| {
    ensure_ckms_binary();
});

/// Force initialization of binary builder on module load
/// This test runs automatically and ensures other tests have the binary available
#[test]
fn ensure_binary_built() {
    // Access the lazy lock to trigger binary build
    *ENSURE_BINARY_ON_LOAD;
}

pub(crate) const PROG_NAME: &str = "ckms";
