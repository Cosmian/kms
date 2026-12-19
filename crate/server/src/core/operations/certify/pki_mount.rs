//! Per-mount PKI policy of the Vault-compatible API (`[[vault_pki.mounts]]`).
//!
//! A [`PkiMountPolicy`] binds one mount to one CA key and resolves its constraints (SPIFFE trust
//! domains / URI SAN patterns, validity, public key algorithm) to a [`CertTemplate`], the
//! issuance profile type shared with EST / SCEP and `[issuer_profiles]`. That profile is bound
//! to the CA key, so every `Certify` signed by it (this API or KMIP) is checked against it. The
//! CSR checks read the **CSR itself**: `Certify` copies its subject and SANs into the
//! certificate, so the request body fields cannot be trusted for policy decisions.

use openssl::x509::X509Req;
use regex::Regex;

use super::template::{ALGORITHMS, CertTemplate, canonical_curve};
use crate::{
    config::{PkiMountConfig, VaultPkiConfig},
    error::KmsError,
    result::KResult,
};

/// Other fixed scopes under `/v1/` (Vault auth proxy, `/v1/crypto`, KV UI mounts, secrets).
const RESERVED_V1_SCOPES: &[&str] = &["auth", "crypto", "secrets", "ssh", "sys"];

/// Validity of a mount without `max_ttl_days`, as the profile maximum (`i32::MAX` days).
const UNLIMITED_VALIDITY_DAYS: u32 = i32::MAX.unsigned_abs();

/// Validated policy of one PKI mount. Reusable by any issuance path that needs a CA key
/// plus constraints; the route-specific parts live in `routes::spire::pki`.
#[derive(Clone, Debug)]
pub struct PkiMountPolicy {
    /// Mount name (URL path segment).
    pub name: String,
    /// KMIP tag of the CA private key.
    pub ca_key_label: String,
    /// The issuance profile of the mount; `None` for the unconstrained legacy mount, which
    /// keeps its historical CSR handling.
    pub profile: Option<CertTemplate>,
    /// Maximum validity in days, when limited.
    pub max_ttl_days: Option<u32>,
    name_constraints: bool,
}

impl PkiMountPolicy {
    /// The single mount of the legacy `vault_pki_mount` / `vault_pki_ca_key_label` settings:
    /// no constraint of any kind.
    #[must_use]
    pub fn unconstrained(name: &str, ca_key_label: &str) -> Self {
        Self {
            name: name.to_owned(),
            ca_key_label: ca_key_label.to_owned(),
            profile: None,
            max_ttl_days: None,
            name_constraints: false,
        }
    }

    /// Resolve the mounts to serve: the `[[vault_pki.mounts]]` entries, or, when there are
    /// none, the legacy single mount. `reserved` lists the other scopes under `/v1/`.
    ///
    /// # Errors
    /// Fails on an invalid entry, a duplicate name or CA label, or a reserved name.
    pub fn resolve_all(
        config: &VaultPkiConfig,
        legacy_mount: &str,
        legacy_ca_key_label: &str,
        reserved: &[&str],
    ) -> KResult<Vec<Self>> {
        if config.mounts.is_empty() {
            return Ok(vec![Self::unconstrained(legacy_mount, legacy_ca_key_label)]);
        }
        let mut policies: Vec<Self> = Vec::with_capacity(config.mounts.len());
        for mount in &config.mounts {
            let policy = Self::from_config(mount)?;
            if reserved.contains(&policy.name.as_str())
                || RESERVED_V1_SCOPES.contains(&policy.name.as_str())
            {
                return Err(server_error(format!(
                    "mount `{}` collides with another scope served under /v1/",
                    policy.name
                )));
            }
            if let Some(other) = policies
                .iter()
                .find(|p| p.name == policy.name || p.ca_key_label == policy.ca_key_label)
            {
                return Err(server_error(format!(
                    "mounts `{}` and `{}` must have different names and CA key labels",
                    other.name, policy.name
                )));
            }
            policies.push(policy);
        }
        Ok(policies)
    }

    fn from_config(config: &PkiMountConfig) -> KResult<Self> {
        let name = config.name.trim();
        if name.is_empty()
            || name.starts_with('.')
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
        {
            return Err(server_error(format!(
                "mount name `{}` must be a single URL path segment",
                config.name
            )));
        }
        if config.ca_key_label.trim().is_empty() {
            return Err(server_error(format!(
                "mount `{name}`: `ca_key_label` is required"
            )));
        }
        for domain in &config.allowed_trust_domains {
            if domain.is_empty()
                || !domain
                    .bytes()
                    .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'-' | b'_'))
                || domain.starts_with('.')
                || domain.ends_with('.')
                || domain.contains("..")
            {
                return Err(server_error(format!(
                    "mount `{name}`: invalid trust domain `{domain}` (lower-case letters, digits, \
                     `.`, `-` and `_` only)"
                )));
            }
        }
        if config.name_constraints && config.allowed_trust_domains.is_empty() {
            return Err(server_error(format!(
                "mount `{name}`: `name_constraints` requires `allowed_trust_domains`"
            )));
        }
        if config.max_ttl_days == Some(0) {
            return Err(server_error(format!(
                "mount `{name}`: `max_ttl_days` must be at least 1"
            )));
        }
        // Compile each raw pattern: wrapped only, `a)|(.*` would compile and match anything.
        let uri_san_patterns = config
            .uri_san_patterns
            .iter()
            .map(|p| {
                Regex::new(p)
                    .and_then(|_| Regex::new(&format!("^(?:{p})$")))
                    .map(|_| format!("(?:{p})"))
                    .map_err(|e| {
                        server_error(format!(
                            "mount `{name}`: invalid uri_san_patterns `{p}`: {e}"
                        ))
                    })
            })
            .collect::<KResult<Vec<_>>>()?;
        let allowed_algorithms = config
            .allowed_algorithms
            .iter()
            .map(|a| {
                let canonical = canonical_curve(a);
                if ALGORITHMS.contains(&canonical.as_str()) {
                    Ok(canonical)
                } else {
                    Err(server_error(format!(
                        "mount `{name}`: unknown algorithm `{a}` (one of {})",
                        ALGORITHMS.join(", ")
                    )))
                }
            })
            .collect::<KResult<Vec<_>>>()?;
        let profile = CertTemplate {
            name: format!("vault_pki mount {name}"),
            allowed_algorithms: if allowed_algorithms.is_empty() {
                ALGORITHMS.iter().map(|a| (*a).to_owned()).collect()
            } else {
                allowed_algorithms
            },
            // The profile constrains URIs and key algorithms only (any EKU, any other name);
            // `check_csr` also refuses non-URI SANs on `sign-intermediate`.
            allowed_ekus: vec!["anyExtendedKeyUsage".to_owned()],
            allow_any_identity: true,
            allow_ca: true,
            san_uri_regex: (!uri_san_patterns.is_empty()).then(|| uri_san_patterns.join("|")),
            san_uri_trust_domains: config.allowed_trust_domains.clone(),
            max_validity_days: config.max_ttl_days.unwrap_or(UNLIMITED_VALIDITY_DAYS),
            default_validity_days: config.max_ttl_days.unwrap_or(365),
            ..CertTemplate::default()
        };
        profile.validate().map_err(server_error)?;
        Ok(Self {
            name: name.to_owned(),
            ca_key_label: config.ca_key_label.trim().to_owned(),
            profile: Some(profile),
            max_ttl_days: config.max_ttl_days,
            name_constraints: config.name_constraints,
        })
    }

    /// `nameConstraints` line for the extension file of the issued certificate, if enabled.
    #[must_use]
    pub fn name_constraints_extension(&self) -> Option<String> {
        let profile = self.profile.as_ref().filter(|_| self.name_constraints)?;
        let permitted = profile
            .san_uri_trust_domains
            .iter()
            .map(|d| format!("permitted;URI:{d}"))
            .collect::<Vec<_>>()
            .join(",");
        Some(format!("nameConstraints=critical,{permitted}\n"))
    }

    /// Validity to request, in days: `requested` (from the `ttl` of the request, `None` when
    /// absent or unparsable) checked against `max_ttl_days`. An unlimited mount returns
    /// `requested` untouched.
    ///
    /// # Errors
    /// A message for the client when `ttl` is unparsable or exceeds `max_ttl_days`.
    pub fn effective_ttl_days(
        &self,
        ttl: Option<&str>,
        requested: Option<i32>,
    ) -> Result<Option<i32>, String> {
        let Some(max) = self.max_ttl_days else {
            return Ok(requested);
        };
        let max = i32::try_from(max).unwrap_or(i32::MAX);
        match (ttl, requested) {
            (None, _) => Ok(Some(max)),
            (Some(ttl), None) => Err(format!("invalid ttl `{ttl}`")),
            (Some(ttl), Some(days)) if days > max => Err(format!(
                "ttl `{ttl}` exceeds the {max}-day maximum of mount `{}`",
                self.name
            )),
            (Some(_), Some(days)) => Ok(Some(days)),
        }
    }

    /// Check URI SANs (of the request body) against the trust domains and patterns. A mount
    /// with neither accepts anything.
    ///
    /// # Errors
    /// A message for the client naming the first offending URI, or the absence of any.
    pub fn check_uri_sans(&self, uris: &[String]) -> Result<(), String> {
        self.profile
            .as_ref()
            .map_or(Ok(()), |profile| profile.check_uris(uris))
            .map_err(reason)
    }

    /// Refuse a CSR (DER) the mount profile does not accept. `Certify` enforces the same
    /// profile on the certificate it signs; this gives the client its own error first.
    /// Subject alternative names other than URIs (DNS, IP, e-mail, ...) are refused too: the
    /// mount only vets URI SANs, and the issued intermediate is a CA.
    ///
    /// # Errors
    /// A message for the client naming the violated constraint.
    pub fn check_csr(&self, csr_der: &[u8]) -> Result<(), String> {
        let Some(profile) = &self.profile else {
            return Ok(());
        };
        let csr = X509Req::from_der(csr_der).map_err(|e| format!("invalid CSR: {e}"))?;
        let requests = profile.validate_csr(&csr).map_err(reason)?;
        requests.first_non_uri_san().map_or(Ok(()), |name| {
            Err(format!(
                "CSR subject alternative name `{name}` is not a URI, refused by mount `{}`",
                self.name
            ))
        })
    }
}

/// Client message of a profile refusal.
fn reason(e: KmsError) -> String {
    match e {
        KmsError::InvalidRequest(message) => message,
        other => other.to_string(),
    }
}

fn server_error(msg: impl std::fmt::Display) -> KmsError {
    KmsError::ServerError(format!("[[vault_pki.mounts]]: {msg}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mount(name: &str, label: &str) -> PkiMountConfig {
        PkiMountConfig {
            name: name.to_owned(),
            ca_key_label: label.to_owned(),
            ..PkiMountConfig::default()
        }
    }

    fn resolve(mounts: Vec<PkiMountConfig>) -> KResult<Vec<PkiMountPolicy>> {
        PkiMountPolicy::resolve_all(&VaultPkiConfig { mounts }, "pki", "legacy", &["transit"])
    }

    #[test]
    fn no_mounts_resolves_the_unconstrained_legacy_mount() {
        let policies = resolve(vec![]).unwrap();
        assert_eq!(policies.len(), 1);
        let legacy = policies.first().unwrap();
        assert_eq!(
            (legacy.name.as_str(), legacy.ca_key_label.as_str()),
            ("pki", "legacy")
        );
        legacy.check_uri_sans(&[]).unwrap();
        legacy
            .check_uri_sans(&["https://anything".to_owned()])
            .unwrap();
        assert_eq!(legacy.effective_ttl_days(Some("bad"), None), Ok(None));
        assert_eq!(legacy.effective_ttl_days(None, None), Ok(None));
        assert!(legacy.name_constraints_extension().is_none());
    }

    #[test]
    fn invalid_mounts_are_rejected() {
        let bad = |m: PkiMountConfig| resolve(vec![m]).unwrap_err().to_string();
        assert!(bad(mount("", "a")).contains("single URL path segment"));
        assert!(bad(mount("a/b", "a")).contains("single URL path segment"));
        assert!(bad(mount("a", " ")).contains("ca_key_label"));
        assert!(bad(mount("transit", "a")).contains("collides"));
        assert!(bad(mount("crypto", "a")).contains("collides"));
        assert!(bad(mount("ssh", "a")).contains("collides"));
        assert!(bad(mount("..", "a")).contains("single URL path segment"));
        let mut m = mount("a", "a");
        m.allowed_trust_domains = vec!["Bad Domain".to_owned()];
        assert!(bad(m).contains("invalid trust domain"));
        let mut m = mount("a", "a");
        m.name_constraints = true;
        assert!(bad(m).contains("requires `allowed_trust_domains`"));
        let mut m = mount("a", "a");
        m.max_ttl_days = Some(0);
        assert!(bad(m).contains("max_ttl_days"));
        let mut m = mount("a", "a");
        m.uri_san_patterns = vec!["(".to_owned()];
        assert!(bad(m).contains("uri_san_patterns"));
        let mut m = mount("a", "a");
        m.allowed_algorithms = vec!["dsa".to_owned()];
        assert!(bad(m).contains("unknown algorithm"));
        resolve(vec![mount("a", "x"), mount("a", "y")]).unwrap_err();
        resolve(vec![mount("a", "x"), mount("b", "x")]).unwrap_err();
    }

    #[test]
    fn policy_checks() {
        let mut config = mount("eu", "ca-eu");
        config.allowed_trust_domains = vec!["eu.example.org".to_owned()];
        config.uri_san_patterns = vec!["spiffe://eu\\.example\\.org/(ns|sa)/.*".to_owned()];
        config.max_ttl_days = Some(30);
        config.allowed_algorithms = vec!["P-256".to_owned(), "rsa".to_owned()];
        config.name_constraints = true;
        let policy = resolve(vec![config]).unwrap().remove(0);

        let uri = |s: &str| vec![s.to_owned()];
        policy
            .check_uri_sans(&uri("spiffe://eu.example.org/ns/a"))
            .unwrap();
        // wrong trust domain, a look-alike prefix, a non-SPIFFE URI, a path outside the pattern
        for refused in [
            "spiffe://us.example.org/ns/a",
            "spiffe://eu.example.org.evil/ns/a",
            "https://eu.example.org/ns/a",
            "spiffe://eu.example.org/other",
        ] {
            assert!(policy.check_uri_sans(&uri(refused)).is_err(), "{refused}");
        }
        assert!(policy.check_uri_sans(&[]).is_err());

        assert_eq!(policy.effective_ttl_days(None, None), Ok(Some(30)));
        assert_eq!(policy.effective_ttl_days(Some("48h"), Some(2)), Ok(Some(2)));
        policy
            .effective_ttl_days(Some("31d"), Some(31))
            .unwrap_err();
        policy.effective_ttl_days(Some("x"), None).unwrap_err();

        assert_eq!(
            policy.name_constraints_extension().unwrap(),
            "nameConstraints=critical,permitted;URI:eu.example.org\n"
        );
    }
}
