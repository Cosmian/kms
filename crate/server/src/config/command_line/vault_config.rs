use clap::Args;
use clap_config_fallback::ConfigArgs;
use serde::{Deserialize, Serialize};

/// Configuration for the Vault-compatible REST API.
///
/// When `vault_api_enabled = true`, the KMS exposes `/v1/transit/` and
/// `/v1/<vault_pki_mount>/` scopes that are compatible with the Vault
/// API. This is used by SPIRE and other Vault-aware tools.
#[derive(Args, ConfigArgs, Clone, Debug, Deserialize, Serialize, Default)]
#[serde(default)]
pub struct VaultConfig {
    /// Enable the Vault-compatible `/v1/transit/` and `/v1/<vault_pki_mount>/` scopes.
    ///
    /// Defaults to `false`. Set to `true` to enable the Vault-compatible API.
    /// Requires `vault_auth_verifier_url` to be set.
    #[clap(
        long = "vault-api-enabled",
        id = "vault_api_enabled",
        value_name = "VAULT_API_ENABLED",
        env = "KMS_VAULT_API_ENABLED",
        default_value = "false"
    )]
    #[serde(rename = "vault_api_enabled")]
    pub api_enabled: bool,

    /// Base URL of the token verifier: a Cosmian Auth Verifier or an OpenBao/Vault server.
    ///
    /// The KMS validates `X-Vault-Token` with `GET <url>/v1/auth/token/lookup-self` and
    /// forwards `/v1/auth/*` (logins) to `<url>/v1/auth/*`. With the Auth Verifier, requires
    /// the version that serves `/v1/auth/*`.
    ///
    /// Required when `vault_api_enabled = true`.
    /// Example: `https://auth.example.com`
    #[clap(
        long = "vault-auth-verifier-url",
        id = "vault_auth_verifier_url",
        value_name = "VAULT_AUTH_VERIFIER_URL",
        env = "KMS_VAULT_AUTH_VERIFIER_URL"
    )]
    #[serde(rename = "vault_auth_verifier_url")]
    pub auth_verifier_url: Option<String>,

    /// Path to a PEM-encoded CA certificate used to verify the auth-verifier's TLS certificate.
    ///
    /// Optional. When set, the KMS will trust this CA when connecting to `vault_auth_verifier_url`.
    /// Useful when auth-verifier uses a self-signed or private CA certificate.
    #[clap(
        long = "vault-auth-verifier-ca-cert",
        id = "vault_auth_verifier_ca_cert",
        value_name = "VAULT_AUTH_VERIFIER_CA_CERT",
        env = "KMS_VAULT_AUTH_VERIFIER_CA_CERT"
    )]
    #[serde(rename = "vault_auth_verifier_ca_cert")]
    pub auth_verifier_ca_cert: Option<String>,

    /// Skip TLS certificate verification when calling the auth-verifier.
    ///
    /// **Security warning**: only set this to `true` in test or development environments.
    /// In production, use `vault_auth_verifier_ca_cert` to provide the correct CA certificate.
    /// Defaults to `false`.
    #[clap(
        long = "vault-auth-verifier-accept-invalid-certs",
        id = "vault_auth_verifier_accept_invalid_certs",
        value_name = "VAULT_AUTH_VERIFIER_ACCEPT_INVALID_CERTS",
        env = "KMS_VAULT_AUTH_VERIFIER_ACCEPT_INVALID_CERTS",
        default_value = "false"
    )]
    #[serde(rename = "vault_auth_verifier_accept_invalid_certs")]
    pub auth_verifier_accept_invalid_certs: bool,

    /// Vault transit mount name used by the `/v1/<mount>/keys/…` routes.
    ///
    /// Transit keys are served at `/v1/<vault_transit_mount>/keys/<name>`.
    /// Defaults to `"transit"`.
    #[clap(
        long = "vault-transit-mount",
        id = "vault_transit_mount",
        value_name = "VAULT_TRANSIT_MOUNT",
        env = "KMS_VAULT_TRANSIT_MOUNT",
        default_value = "transit",
        verbatim_doc_comment
    )]
    #[serde(rename = "vault_transit_mount")]
    pub transit_mount: String,

    /// Vault PKI mount name used by the `/v1/<mount>/root/sign-intermediate` route.
    ///
    /// Defaults to `"pki"`.
    #[clap(
        long = "vault-pki-mount",
        id = "vault_pki_mount",
        value_name = "VAULT_PKI_MOUNT",
        env = "KMS_VAULT_PKI_MOUNT",
        default_value = "pki",
        verbatim_doc_comment
    )]
    #[serde(rename = "vault_pki_mount")]
    pub pki_mount: String,

    /// KMIP label of the KMS key used as the intermediate CA signing key for the PKI engine.
    ///
    /// The key must already exist in the KMS (create with `ckms ec keys create --tag <label>`).
    /// Defaults to `"vault_pki_ca"`.
    #[clap(
        long = "vault-pki-ca-key-label",
        id = "vault_pki_ca_key_label",
        value_name = "VAULT_PKI_CA_KEY_LABEL",
        env = "KMS_VAULT_PKI_CA_KEY_LABEL",
        default_value = "vault_pki_ca",
        verbatim_doc_comment
    )]
    #[serde(rename = "vault_pki_ca_key_label")]
    pub pki_ca_key_label: String,

    /// Lifetime of vault token validation cache entries in seconds.
    ///
    /// Successful `lookup-self` responses from the auth-verifier are cached
    /// for this duration to reduce round-trips on every transit/PKI request.
    /// Set to `0` to disable caching. Defaults to `30`.
    #[clap(
        long = "vault-token-cache-ttl-secs",
        id = "vault_token_cache_ttl_secs",
        value_name = "VAULT_TOKEN_CACHE_TTL_SECS",
        env = "KMS_VAULT_TOKEN_CACHE_TTL_SECS",
        default_value = "30",
        verbatim_doc_comment
    )]
    #[serde(rename = "vault_token_cache_ttl_secs")]
    pub token_cache_ttl_secs: u64,
}

/// Vault PKI mounts (`[[vault_pki.mounts]]`), TOML-only: nested tables have no flat CLI surface.
///
/// When `mounts` is empty, the single mount made of `vault_pki_mount` and
/// `vault_pki_ca_key_label` is served, without any policy (legacy behavior). When it is not
/// empty, those two settings are ignored and every entry is served at `/v1/<name>/`.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct VaultPkiConfig {
    /// One entry per mount.
    pub mounts: Vec<PkiMountConfig>,
}

impl VaultPkiConfig {
    /// `true` when no mount is configured (the legacy single mount is served).
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.mounts.is_empty()
    }
}

/// One Vault-compatible PKI mount: a CA key and the issuance policy applied through it.
///
/// Authorization stays per CA key: a caller needs the KMIP `certify` access right on the
/// private key tagged `ca_key_label`, so a grant on one mount never opens another.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct PkiMountConfig {
    /// Mount name: a single URL path segment (`/v1/<name>/root/sign-intermediate`).
    /// Must differ from the other mounts, `vault_transit_mount`, `kv_mount`, `auth`, `cms`,
    /// `crypto`, `inventory`, `secrets`, `ssh` and `sys`.
    pub name: String,
    /// KMIP tag of the CA private key of this mount. Must be unique across mounts.
    pub ca_key_label: String,
    /// SPIFFE trust domains the CSR URI SANs may belong to (`spiffe://<domain>/...`).
    /// When set, a CSR must carry at least one URI SAN and every one must be in this list.
    pub allowed_trust_domains: Vec<String>,
    /// Anchored regular expressions every CSR URI SAN must match (at least one of them).
    pub uri_san_patterns: Vec<String>,
    /// Maximum certificate validity in days. A longer `ttl` is refused; no `ttl` means this value.
    pub max_ttl_days: Option<u32>,
    /// Accepted CSR public key algorithms: `rsa`, `prime256v1`, `secp384r1`, `secp521r1`,
    /// `ed25519`. Empty accepts any.
    pub allowed_algorithms: Vec<String>,
    /// Add a critical `nameConstraints` extension permitting only `allowed_trust_domains`
    /// URIs to the issued intermediate, so it cannot issue URI SANs outside its trust domains (other name forms are not constrained).
    pub name_constraints: bool,
}

#[cfg(test)]
mod tests {
    use crate::config::ClapConfig;

    #[test]
    fn mounts_are_read_from_toml_and_legacy_keys_are_untouched() {
        let config: ClapConfig = toml::from_str(include_str!(
            "../../../../../test_configs/server/test/vault_pki_mounts.toml"
        ))
        .unwrap();
        assert_eq!(config.vault.pki_ca_key_label, "legacy");
        assert_eq!(config.vault_pki.mounts.len(), 2);
        let eu = config.vault_pki.mounts.first().unwrap();
        assert_eq!(eu.max_ttl_days, Some(30));
        assert!(eu.name_constraints);
        assert_eq!(config.vault_pki.mounts[1].max_ttl_days, None);

        // no `[[vault_pki.mounts]]`: nothing is serialized, the legacy mount applies
        let legacy: ClapConfig = toml::from_str(include_str!(
            "../../../../../test_data/spire/config/kms.toml"
        ))
        .unwrap();
        assert!(legacy.vault_pki.is_empty());
        assert!(
            !toml::to_string(&legacy)
                .unwrap()
                .contains("vault_pki.mounts")
        );
    }

    #[test]
    fn unknown_mount_keys_are_refused() {
        let error = toml::from_str::<ClapConfig>(include_str!(
            "../../../../../test_configs/server/test/vault_pki_mounts_unknown_key.toml"
        ))
        .unwrap_err();
        assert!(error.to_string().contains("typo"), "{error}");
    }

    /// The generated reference config documents the mounts and stays loadable with them commented out.
    #[test]
    fn default_config_documents_the_mounts() {
        let template = ClapConfig::default_config_with_comments().unwrap();
        assert!(template.contains("# [[vault_pki.mounts]]"));
        assert!(
            toml::from_str::<ClapConfig>(&template)
                .unwrap()
                .vault_pki
                .is_empty()
        );
    }
}
