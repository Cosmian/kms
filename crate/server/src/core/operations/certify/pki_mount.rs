//! Per-mount PKI policy of the Vault-compatible API (`[[vault_pki.mounts]]`).
//!
//! A [`PkiMountPolicy`] binds one mount to one CA key and constrains what a CSR submitted to
//! that mount may obtain: SPIFFE trust domains / URI SAN patterns, validity and public key
//! algorithm. The checks read the **CSR itself**: `Certify` copies its subject and SANs into
//! the certificate, so the request body fields cannot be trusted for policy decisions.

use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::extra::fips::FIPS_MIN_RSA_MODULUS_LENGTH;
use openssl::{pkey::Id, x509::X509Req};
use regex::Regex;
use x509_parser::prelude::{FromDer, GeneralName, ParsedExtension, X509CertificationRequest};

use super::template::{
    canonical_curve, check_requested_extensions, ensure_extension_requests_readable,
};
use crate::{
    config::{PkiMountConfig, VaultPkiConfig},
    error::KmsError,
    result::KResult,
};

/// Accepted values of `allowed_algorithms` (EC curves are in their canonical form).
const ALGORITHMS: &[&str] = &["rsa", "prime256v1", "secp384r1", "secp521r1", "ed25519"];

/// Other fixed scopes under `/v1/` (Vault auth proxy, `/v1/crypto`, KV UI mounts, secrets).
const RESERVED_V1_SCOPES: &[&str] = &["auth", "crypto", "inventory", "secrets", "ssh", "sys"];

/// Validated policy of one PKI mount. Reusable by any issuance path that needs a CA key
/// plus constraints; the route-specific parts live in `routes::spire::pki`.
#[derive(Clone, Debug)]
pub struct PkiMountPolicy {
    /// Mount name (URL path segment).
    pub name: String,
    /// KMIP tag of the CA private key.
    pub ca_key_label: String,
    trust_domains: Vec<String>,
    uri_san_patterns: Vec<Regex>,
    /// Maximum validity in days, when limited.
    pub max_ttl_days: Option<u32>,
    allowed_algorithms: Vec<String>,
    name_constraints: bool,
    /// The unconstrained legacy mount: keeps its historical CSR handling.
    legacy: bool,
}

impl PkiMountPolicy {
    /// The single mount of the legacy `vault_pki_mount` / `vault_pki_ca_key_label` settings:
    /// no constraint of any kind.
    #[must_use]
    pub fn unconstrained(name: &str, ca_key_label: &str) -> Self {
        Self {
            name: name.to_owned(),
            ca_key_label: ca_key_label.to_owned(),
            trust_domains: vec![],
            uri_san_patterns: vec![],
            max_ttl_days: None,
            allowed_algorithms: vec![],
            name_constraints: false,
            legacy: true,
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
        let uri_san_patterns = config
            .uri_san_patterns
            .iter()
            .map(|p| {
                Regex::new(&format!("^(?:{p})$")).map_err(|e| {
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
        Ok(Self {
            name: name.to_owned(),
            ca_key_label: config.ca_key_label.trim().to_owned(),
            trust_domains: config.allowed_trust_domains.clone(),
            uri_san_patterns,
            max_ttl_days: config.max_ttl_days,
            allowed_algorithms,
            name_constraints: config.name_constraints,
            legacy: false,
        })
    }

    /// `nameConstraints` line for the extension file of the issued certificate, if enabled.
    #[must_use]
    pub fn name_constraints_extension(&self) -> Option<String> {
        self.name_constraints.then(|| {
            let permitted = self
                .trust_domains
                .iter()
                .map(|d| format!("permitted;URI:{d}"))
                .collect::<Vec<_>>()
                .join(",");
            format!("nameConstraints=critical,{permitted}\n")
        })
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

    /// Check URI SANs (of the CSR or of the request body) against the trust domains and
    /// patterns. A mount with neither accepts anything.
    ///
    /// # Errors
    /// A message for the client naming the first offending URI, or the absence of any.
    pub fn check_uri_sans(&self, uris: &[String]) -> Result<(), String> {
        if self.trust_domains.is_empty() && self.uri_san_patterns.is_empty() {
            return Ok(());
        }
        if uris.is_empty() {
            return Err(format!(
                "mount `{}` requires a URI SAN (SPIFFE ID)",
                self.name
            ));
        }
        for uri in uris {
            if !self.trust_domains.is_empty() {
                let allowed = uri
                    .strip_prefix("spiffe://")
                    .map(|rest| rest.split_once('/').map_or(rest, |(domain, _)| domain))
                    .is_some_and(|domain| self.trust_domains.iter().any(|d| d == domain));
                if !allowed {
                    return Err(format!(
                        "URI SAN `{uri}` is not in a trust domain allowed by mount `{}`",
                        self.name
                    ));
                }
            }
            if !self.uri_san_patterns.is_empty()
                && !self.uri_san_patterns.iter().any(|re| re.is_match(uri))
            {
                return Err(format!(
                    "URI SAN `{uri}` matches no uri_san_patterns of mount `{}`",
                    self.name
                ));
            }
        }
        Ok(())
    }

    /// Refuse a CSR (DER) requesting extensions a configured mount does not vet: `Certify`
    /// copies every one into the certificate (e.g. a `crlDistributionPoints` of the requester).
    /// A `keyUsage` is refused too: the server sets its own, and a second one would be signed
    /// next to it. Subject alternative names other than URIs (DNS, IP, e-mail, ...) are refused
    /// as well: the policy only vets URI SANs, and the issued intermediate is a CA.
    ///
    /// # Errors
    /// A message for the client naming the offending extension or name.
    pub fn check_csr_extensions(&self, csr_der: &[u8]) -> Result<(), String> {
        if self.legacy {
            return Ok(());
        }
        check_requested_extensions(csr_der).map_err(|e| e.to_string())?;
        let (_, csr) =
            X509CertificationRequest::from_der(csr_der).map_err(|e| format!("invalid CSR: {e}"))?;
        for ext in csr.requested_extensions().into_iter().flatten() {
            match ext {
                ParsedExtension::KeyUsage(_) => {
                    return Err(format!(
                        "CSR keyUsage is refused by mount `{}`: the server sets it",
                        self.name
                    ));
                }
                ParsedExtension::SubjectAlternativeName(san) => {
                    if let Some(name) = san
                        .general_names
                        .iter()
                        .find(|name| !matches!(name, GeneralName::URI(_)))
                    {
                        return Err(format!(
                            "CSR subject alternative name `{name}` is not a URI, refused by \
                             mount `{}`",
                            self.name
                        ));
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// Check the public key of the CSR (DER): its algorithm against `allowed_algorithms`, and,
    /// on a configured mount, an RSA modulus of at least [`FIPS_MIN_RSA_MODULUS_LENGTH`].
    ///
    /// # Errors
    /// A message for the client when the CSR is unreadable or its key not allowed.
    pub fn check_csr_algorithm(&self, csr_der: &[u8]) -> Result<(), String> {
        if self.legacy {
            return Ok(());
        }
        let key = X509Req::from_der(csr_der)
            .and_then(|csr| csr.public_key())
            .map_err(|e| format!("invalid CSR: {e}"))?;
        if key.id() == Id::RSA && key.bits() < FIPS_MIN_RSA_MODULUS_LENGTH {
            return Err(format!(
                "CSR RSA key is smaller than {FIPS_MIN_RSA_MODULUS_LENGTH} bits, refused by mount \
                 `{}`",
                self.name
            ));
        }
        let algorithm = match key.id() {
            Id::RSA => "rsa".to_owned(),
            Id::ED25519 => "ed25519".to_owned(),
            Id::EC => key
                .ec_key()
                .ok()
                .and_then(|ec| ec.group().curve_name())
                .and_then(|nid| nid.short_name().ok())
                .map(canonical_curve)
                .unwrap_or_default(),
            _ => String::new(),
        };
        if self.allowed_algorithms.is_empty() || self.allowed_algorithms.contains(&algorithm) {
            Ok(())
        } else {
            Err(format!(
                "CSR public key algorithm is not allowed by mount `{}` (allowed: {})",
                self.name,
                self.allowed_algorithms.join(", ")
            ))
        }
    }
}

/// URI SANs requested by a DER PKCS#10 CSR.
///
/// # Errors
/// Refuses an unparsable CSR, and one whose extension requests this parser cannot read
/// (`Certify` would still copy them, bypassing the check).
pub(crate) fn csr_uri_sans(csr_der: &[u8]) -> KResult<Vec<String>> {
    let (_, csr) = X509CertificationRequest::from_der(csr_der)
        .map_err(|e| KmsError::InvalidRequest(format!("invalid CSR: {e}")))?;
    ensure_extension_requests_readable(&csr)?;
    Ok(csr
        .requested_extensions()
        .into_iter()
        .flatten()
        .filter_map(|ext| match ext {
            ParsedExtension::SubjectAlternativeName(san) => Some(&san.general_names),
            _ => None,
        })
        .flatten()
        .filter_map(|name| match name {
            GeneralName::URI(uri) => Some((*uri).to_owned()),
            _ => None,
        })
        .collect())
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
        assert!(bad(mount("inventory", "a")).contains("collides"));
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
