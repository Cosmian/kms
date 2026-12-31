//! SPIRE-compatible PKI engine — sign-intermediate.
//!
//! Route:
//!   `POST /root/sign-intermediate` — sign a CSR with the CA key of the mount
//!
//! The mount (`/v1/<mount>/...`) selects a [`PkiMountPolicy`]: the CA private key is located
//! in the KMS by its tag (`vault_pki_ca_key_label` for the legacy single mount, `ca_key_label`
//! of a `[[vault_pki.mounts]]` entry), among keys **owned** by `default_username`, and the
//! policy constrains the CSR. A path that is not a configured mount is a 404.
//!
//! Authorization: a valid Vault token only proves who the caller is. Signing an
//! intermediate CA is a privileged operation, so the caller must also hold the
//! KMIP `Certify` permission on the CA private key (granted by its owner, e.g.
//! `ckms access-rights grant spire:<entity> certify --object-uid <ca-key-uid>`).
//!
//! Request:
//!   `{ "csr": "<PEM>", "uri_sans": ["spiffe://..."], "ttl": "8760h" }`
//!
//! The signed certificate's Subject and SANs come from the CSR itself; the
//! `Certify` operation signs the CSR as presented. `common_name`/`organization`/
//! `country` are therefore not accepted — SPIRE encodes them in the CSR.
//!
//! Response:
//!   `{ "data": { "certificate": "<PEM>", "issuing_ca": "<PEM>",
//!     "ca_chain": ["<PEM>", ...] } }`

use actix_web::{
    HttpRequest, route,
    web::{Bytes, Data, Json},
};
use cosmian_kms_interfaces::UserId;
use cosmian_kms_server_database::reexport::{
    cosmian_kmip::kmip_2_1::{
        KmipOperation,
        kmip_attributes::Attributes,
        kmip_objects::ObjectType,
        kmip_operations::Certify,
        kmip_types::{CertificateRequestType, LinkType, LinkedObjectIdentifier},
    },
    cosmian_kms_crypto::openssl::kmip_certificate_to_openssl,
};
use cosmian_logger::{debug, trace, warn};
use openssl::x509::X509;
use serde::{Deserialize, Serialize};

use crate::{
    core::{
        KMS, operations::certify::pki_mount::PkiMountPolicy,
        retrieve_object_utils::user_has_permission,
    },
    error::KmsError,
    routes::spire::error::{SpireApiError, SpireResult},
};

// ── Request / Response types ──────────────────────────────────────────────────

/// Deserialize a field that may arrive as either a JSON string (comma-separated)
/// or a JSON array of strings — the Vault PKI API accepts both, and SPIRE's vault
/// `UpstreamAuthority` plugin sends `uri_sans` as a plain string.
fn deserialize_string_or_vec<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    use serde::de::{self, Visitor};
    struct StringOrVec;

    impl<'de> Visitor<'de> for StringOrVec {
        type Value = Vec<String>;

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(formatter, "a string or array of strings")
        }

        fn visit_str<E: de::Error>(self, v: &str) -> Result<Vec<String>, E> {
            // Split comma-separated values, trim whitespace
            Ok(v.split(',')
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .collect())
        }

        fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<Vec<String>, A::Error> {
            let mut out = Vec::new();
            while let Some(s) = seq.next_element::<String>()? {
                out.push(s);
            }
            Ok(out)
        }
    }

    deserializer.deserialize_any(StringOrVec)
}

#[derive(Deserialize)]
pub(crate) struct SignIntermediateRequest {
    /// PEM-encoded CSR from the workload (SPIRE SVID or intermediate CA).
    ///
    /// The signed certificate's Subject and SANs are taken **from this CSR** —
    /// the KMS `Certify` operation signs the CSR as presented. SPIRE builds the
    /// CSR with the correct Subject/URI-SANs before calling this endpoint, so no
    /// server-side Subject construction is performed.
    pub csr: String,
    /// SPIFFE URI SANs — accepts a JSON string (comma-separated) or array.
    /// The Vault Go SDK / SPIRE vault plugin sends this as a plain string.
    ///
    /// Used only to reject requests that carry no SPIFFE identity; the actual
    /// SANs on the signed certificate come from the CSR.
    #[serde(default, deserialize_with = "deserialize_string_or_vec")]
    pub uri_sans: Vec<String>,
    /// Certificate validity duration (e.g. `"8760h"`, `"1h"`, `"3600s"`, `"365d"`).
    /// Parsed and forwarded to the KMS `Certify` operation as `requested_validity_days`.
    #[serde(default)]
    pub ttl: Option<String>,
}

#[derive(Serialize)]
pub(crate) struct SignIntermediateData {
    /// Signed certificate PEM.
    pub certificate: String,
    /// Issuing CA certificate PEM.
    pub issuing_ca: String,
    /// Full chain: `[issuing_ca, intermediate, ...]` — root excluded.
    pub ca_chain: Vec<String>,
}

#[derive(Serialize)]
pub(crate) struct SignIntermediateResponse {
    pub data: SignIntermediateData,
}

// ── Helpers ───────────────────────────────────────────────────────────────────

/// Parse a Vault-format TTL string into a number of days (ceiling).
///
/// Accepted formats:
/// - `"8760h"` — hours
/// - `"3600s"` — seconds
/// - `"365d"` — days
/// - `"3600"` — bare number treated as seconds
///
/// Returns `None` when the input is empty or unparsable.
fn parse_ttl_days(ttl: &str) -> Option<i32> {
    let ttl = ttl.trim();
    if ttl.is_empty() {
        return None;
    }
    let suffix = ttl
        .chars()
        .next_back()
        .filter(|c| matches!(c, 'h' | 's' | 'd'));
    let n_str = suffix.and_then(|c| ttl.strip_suffix(c)).unwrap_or(ttl);
    let unit = suffix.unwrap_or('s'); // bare integer → treat as seconds
    let n: u64 = n_str.trim().parse().ok()?;
    let days: u64 = match unit {
        'h' => n.div_ceil(24),
        'd' => n,
        _ => n.div_ceil(86400), // seconds
    };
    i32::try_from(days).ok()
}

/// Convert an X509 DER certificate to a PEM string.
fn cert_to_pem(cert: &X509) -> Result<String, SpireApiError> {
    let pem_bytes = cert
        .to_pem()
        .map_err(|e| SpireApiError::InternalError(format!("X509 to PEM failed: {e}")))?;
    String::from_utf8(pem_bytes)
        .map_err(|e| SpireApiError::InternalError(format!("PEM utf8 error: {e}")))
}

/// Find the CA private key UID by its configured label tag.
async fn find_ca_private_key_uid(
    kms: &KMS,
    label: &str,
    user: &UserId,
) -> Result<String, SpireApiError> {
    let mut filter = Attributes {
        object_type: Some(ObjectType::PrivateKey),
        ..Default::default()
    };
    filter
        .set_tags(kms.vendor_id(), [label])
        .map_err(|e| SpireApiError::InternalError(format!("tag filter error: {e}")))?;

    // `user_must_be_owner = true`: a key merely shared with `default_username`
    // (or with `*`) by another user must never be picked as the CA key.
    let results = kms
        .database
        .find(Some(&filter), None, user, true, kms.vendor_id())
        .await
        .map_err(|e| SpireApiError::InternalError(e.to_string()))?;

    if results.len() > 1 {
        return Err(SpireApiError::InternalError(format!(
            "{} PKI CA private keys carry the tag '{label}'; exactly one is required",
            results.len()
        )));
    }
    results
        .into_iter()
        .next()
        .map(|(uid, _, _)| uid)
        .ok_or_else(|| {
            SpireApiError::InternalError(format!(
                "PKI CA private key with tag '{label}' not found in KMS. \
                 Create a key pair and tag it with '{label}' first."
            ))
        })
}

// ── Route handler ─────────────────────────────────────────────────────────────

/// `POST/PUT /root/sign-intermediate` — sign a CSR with the CA key of the mount.
///
/// Both methods accepted: the Vault Go SDK uses PUT (via `Logical().Write()`);
/// direct clients may use POST. Body parsing is Content-Type-agnostic.
///
/// The CA key and the issuance policy come from the mount the request was sent to.
/// Returns the signed certificate PEM in a Vault-compatible response.
///
/// Rejects requests with an empty `uri_sans` list (SPIFFE ID is required).
// large_futures: chains ~5 sequential DB/KMS awaits on an infrequent CA-signing
// path; boxing would add per-request allocation overhead for negligible benefit.
#[route("/root/sign-intermediate", method = "POST", method = "PUT")]
pub(crate) async fn sign_intermediate(
    req: HttpRequest,
    kms: Data<KMS>,
    mount: Data<PkiMountPolicy>,
    body: Bytes,
) -> SpireResult<Json<SignIntermediateResponse>> {
    let user = kms.get_user(&req);
    let body: SignIntermediateRequest = serde_json::from_slice(&body)
        .map_err(|e| SpireApiError::BadRequest(format!("invalid sign-intermediate body: {e}")))?;

    trace!(user = %user, "POST/PUT vault pki root/sign-intermediate");

    // Reject if uri_sans is empty — SPIFFE identity is mandatory.
    if body.uri_sans.is_empty() {
        return Err(SpireApiError::BadRequest(
            "uri_sans must not be empty — a SPIFFE ID URI SAN is required".to_owned(),
        ));
    }

    let ca_label = &mount.ca_key_label;
    if ca_label.is_empty() {
        return Err(SpireApiError::InternalError(
            "vault_pki_ca_key_label is not configured on this KMS server".to_owned(),
        ));
    }

    // The PKI CA key is a server-level resource created and owned by the server
    // admin (default_username).  AppRole authentication only proves who the caller
    // is; all CA key operations must be performed as the server admin so that any
    // authenticated SPIRE client can trigger certificate signing regardless of which
    // user identity their token maps to.
    let ca_user: UserId = kms.params.default_username.clone().into();

    // Find the CA private key
    let ca_private_key_uid = find_ca_private_key_uid(&kms, ca_label, &ca_user).await?;
    debug!("vault pki: using CA private key uid={ca_private_key_uid}");

    // Authorization: the caller must hold `Certify` on the CA private key. Without
    // this, any token the auth-verifier accepts (e.g. a transit-only tenant) could
    // obtain an intermediate CA certificate chaining to the server's PKI root.
    authorize_ca_use(&kms, &ca_private_key_uid, &user).await?;

    // The server sets basicConstraints (CA:TRUE, pathlen:0) itself; a CSR-supplied
    // basicConstraints would be copied into the certificate as a duplicate extension
    // that some relying parties resolve in the requester's favour (no pathlen).
    let csr_der = csr_pem_to_der(&body.csr)?;
    reject_csr_basic_constraints(&csr_der)?;

    // Mount policy (the mount's issuance profile, which `Certify` enforces again on the signed
    // certificate). The CSR is what `Certify` signs: its URI SANs and extensions are the ones
    // that count, the body's `uri_sans` are checked too.
    mount
        .check_uri_sans(&body.uri_sans)
        .and_then(|()| mount.check_csr(&csr_der))
        .map_err(|e| {
            warn!(
                "vault pki: mount `{}` refused a CSR from `{user}`: {e}",
                mount.name
            );
            match e {
                KmsError::InvalidRequest(reason) => SpireApiError::BadRequest(reason),
                other => SpireApiError::from(other),
            }
        })?;
    let validity_days = mount
        .effective_ttl_days(
            body.ttl.as_deref(),
            body.ttl.as_deref().and_then(parse_ttl_days),
        )
        .map_err(SpireApiError::BadRequest)?;

    // Build the Certify request
    // Activation Date now: the issued intermediate is Active immediately (KMIP 2.1 §4.57
    // transition 1); without it the certificate would start Pre-Active.
    let mut certify_attrs = Attributes {
        activation_date: Some(time::OffsetDateTime::now_utc()),
        ..Attributes::default()
    };
    certify_attrs.set_link(
        LinkType::PrivateKeyLink,
        LinkedObjectIdentifier::TextString(ca_private_key_uid.clone()),
    );

    // Mark the signed certificate as a CA certificate with pathlen:0 so that
    // it can sign SVIDs but not further intermediate CAs.  Without this,
    // OpenSSL's path-validation logic (and SPIRE's own validator) rejects the
    // certificate with "basic constraints are not valid".
    let mut extensions = String::from(
        "[v3_ca]\nbasicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,crlSign,digitalSignature\n",
    );
    if let Some(name_constraints) = mount.name_constraints_extension() {
        extensions.push_str(&name_constraints);
    }
    certify_attrs.set_x509_extension_file(kms.vendor_id(), extensions.into_bytes());

    // G4: forward TTL as requested_validity_days if provided
    if let Some(days) = validity_days {
        certify_attrs.set_requested_validity_days(kms.vendor_id(), days);
        debug!("vault pki sign-intermediate: requested_validity_days={days}");
    }

    let certify_req = Certify {
        unique_identifier: None,
        // The DER that was vetted above is what gets signed: no second parse of the PEM.
        certificate_request_type: Some(CertificateRequestType::PKCS10),
        certificate_request_value: Some(csr_der),
        attributes: Some(certify_attrs),
        protection_storage_masks: None,
    };

    let certify_resp = kms
        .certify(certify_req, &ca_user)
        .await
        .map_err(SpireApiError::from)?;

    let cert_uid = certify_resp.unique_identifier.to_string();
    debug!("vault pki: signed intermediate certificate uid={cert_uid}");

    // Retrieve the signed certificate
    let cert_owm = kms
        .database
        .retrieve_object_arc(&cert_uid)
        .await
        .map_err(|e| SpireApiError::InternalError(e.to_string()))?
        .ok_or_else(|| {
            SpireApiError::InternalError("signed certificate not found after certify".to_owned())
        })?;

    let signed_cert_x509 = kmip_certificate_to_openssl(cert_owm.object())
        .map_err(|e| SpireApiError::InternalError(format!("certificate conversion failed: {e}")))?;

    let certificate_pem = cert_to_pem(&signed_cert_x509)?;

    // Retrieve the issuing CA certificate (linked to the CA private key's public key)
    let issuing_ca_pem = Box::pin(get_issuing_ca_pem(&kms, &ca_private_key_uid)).await?;

    // Detect multi-tier CA: if the issuing CA cert is not self-signed, it chains up
    // to a higher root. The beta only supports single-tier CAs; returning a truncated
    // chain would cause SPIRE to silently adopt the intermediate as its trust root.
    let issuing_ca_x509 = X509::from_pem(issuing_ca_pem.as_bytes())
        .map_err(|e| SpireApiError::InternalError(format!("issuing CA PEM parse failed: {e}")))?;
    let issuer_der = issuing_ca_x509
        .issuer_name()
        .to_der()
        .map_err(|e| SpireApiError::InternalError(format!("issuer name DER encode failed: {e}")))?;
    let subject_der = issuing_ca_x509.subject_name().to_der().map_err(|e| {
        SpireApiError::InternalError(format!("subject name DER encode failed: {e}"))
    })?;
    if issuer_der != subject_der {
        return Err(SpireApiError::BadRequest(
            "multi-tier CA hierarchy detected (issuing CA is not self-signed); \
             only single-tier CAs are supported in the beta. \
             See ADR 2026-07-26-spire-spiffe-via-vault-api.md LIM-001."
                .to_owned(),
        ));
    }

    // Build ca_chain: [issuing_ca_pem] — root excluded, no duplication of signed cert
    let ca_chain = vec![issuing_ca_pem.clone()];

    Ok(Json(SignIntermediateResponse {
        data: SignIntermediateData {
            certificate: certificate_pem,
            issuing_ca: issuing_ca_pem,
            ca_chain,
        },
    }))
}

/// Require the caller to hold the KMIP `Certify` permission on the CA private key.
async fn authorize_ca_use(kms: &KMS, ca_sk_uid: &str, user: &UserId) -> SpireResult<()> {
    let ca_sk_owm = kms
        .database
        .retrieve_object_arc(ca_sk_uid)
        .await
        .map_err(|e| SpireApiError::InternalError(e.to_string()))?
        .ok_or_else(|| SpireApiError::InternalError("CA private key not found".to_owned()))?;
    if user_has_permission(user, Some(&ca_sk_owm), &KmipOperation::Certify, kms)
        .await
        .map_err(SpireApiError::from)?
    {
        return Ok(());
    }
    Err(SpireApiError::Forbidden(format!(
        "identity '{user}' is not authorized to sign intermediate CAs: grant it the \
         `certify` access right on the PKI CA private key"
    )))
}

/// DER bytes of a PEM-encoded CSR: exactly one block, labelled as a certificate request.
/// Another label or trailing data could make the vetted block differ from the signed one.
fn csr_pem_to_der(csr_pem: &str) -> SpireResult<Vec<u8>> {
    let (rest, pem) = x509_parser::pem::parse_x509_pem(csr_pem.as_bytes())
        .map_err(|e| SpireApiError::BadRequest(format!("invalid CSR PEM: {e}")))?;
    if !matches!(
        pem.label.as_str(),
        "CERTIFICATE REQUEST" | "NEW CERTIFICATE REQUEST"
    ) || !rest.iter().all(u8::is_ascii_whitespace)
    {
        return Err(SpireApiError::BadRequest(
            "csr must be a single PEM `CERTIFICATE REQUEST` block".to_owned(),
        ));
    }
    Ok(pem.contents)
}

/// Reject a CSR that requests its own `basicConstraints` extension.
fn reject_csr_basic_constraints(csr_der: &[u8]) -> SpireResult<()> {
    use crate::core::operations::certify::template::csr_basic_constraints;

    let basic_constraints =
        csr_basic_constraints(csr_der).map_err(|e| SpireApiError::BadRequest(e.to_string()))?;
    if basic_constraints.is_some() {
        return Err(SpireApiError::BadRequest(
            "CSR must not request basicConstraints; the server sets CA:TRUE, pathlen:0".to_owned(),
        ));
    }
    Ok(())
}

/// Error for a missing CA certificate in the PKI key chain.
fn no_ca_cert_error() -> SpireApiError {
    SpireApiError::InternalError(
        "No CA certificate found linked to vault_pki_ca_key_label. \
         Import or certify the CA certificate and link it to the CA key pair."
            .to_owned(),
    )
}

/// Retrieve the issuing CA certificate PEM by following the public-key link
/// from the CA private key to its certificate.
///
/// `ca_sk_uid` is the already-resolved UID of the CA private key (the caller
/// typically obtains it from [`find_ca_private_key_uid`] for its own purposes,
/// so we accept it here to avoid a redundant database lookup).
async fn get_issuing_ca_pem(kms: &KMS, ca_sk_uid: &str) -> Result<String, SpireApiError> {
    // Retrieve the CA private key to get the public key link
    let ca_sk_owm = kms
        .database
        .retrieve_object_arc(ca_sk_uid)
        .await
        .map_err(|e| SpireApiError::InternalError(e.to_string()))?
        .ok_or_else(|| SpireApiError::InternalError("CA private key not found".to_owned()))?;

    // Follow PublicKeyLink → CertificateLink → Certificate
    let pk_link = ca_sk_owm
        .attributes()
        .get_link(LinkType::PublicKeyLink)
        .ok_or_else(no_ca_cert_error)?;
    let pk_uid = pk_link.to_string();

    let pk_owm = kms
        .database
        .retrieve_object_arc(&pk_uid)
        .await
        .map_err(|e| SpireApiError::InternalError(e.to_string()))?
        .ok_or_else(no_ca_cert_error)?;

    let cert_link = pk_owm
        .attributes()
        .get_link(LinkType::CertificateLink)
        .ok_or_else(no_ca_cert_error)?;
    let cert_uid = cert_link.to_string();

    let cert_owm = kms
        .database
        .retrieve_object_arc(&cert_uid)
        .await
        .map_err(|e| SpireApiError::InternalError(e.to_string()))?
        .ok_or_else(no_ca_cert_error)?;

    let x509 = kmip_certificate_to_openssl(cert_owm.object())
        .map_err(|e| SpireApiError::InternalError(e.to_string()))?;
    cert_to_pem(&x509)
}

#[cfg(test)]
mod tests {
    use serde::Deserialize;

    use super::{
        csr_pem_to_der, deserialize_string_or_vec, parse_ttl_days, reject_csr_basic_constraints,
    };

    fn csr_pem(with_basic_constraints: bool) -> String {
        use openssl::{
            ec::{EcGroup, EcKey},
            nid::Nid,
            pkey::PKey,
            stack::Stack,
            x509::{
                X509NameBuilder, X509ReqBuilder,
                extension::{BasicConstraints, SubjectAlternativeName},
            },
        };
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        let key = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", "test").unwrap();
        let mut builder = X509ReqBuilder::new().unwrap();
        builder.set_subject_name(&name.build()).unwrap();
        builder.set_pubkey(&key).unwrap();
        let mut extensions = Stack::new().unwrap();
        let ctx = builder.x509v3_context(None);
        extensions
            .push(
                SubjectAlternativeName::new()
                    .uri("spiffe://example.org/x")
                    .build(&ctx)
                    .unwrap(),
            )
            .unwrap();
        if with_basic_constraints {
            extensions
                .push(BasicConstraints::new().critical().ca().build().unwrap())
                .unwrap();
        }
        builder.add_extensions(&extensions).unwrap();
        builder
            .sign(&key, openssl::hash::MessageDigest::sha256())
            .unwrap();
        String::from_utf8(builder.build().to_pem().unwrap()).unwrap()
    }

    /// A CSR requesting its own basicConstraints (e.g. CA:TRUE without pathlen)
    /// must be rejected; a plain SPIFFE CSR is accepted.
    #[test]
    fn csr_basic_constraints_are_rejected() {
        let der = |pem: &str| csr_pem_to_der(pem).unwrap();
        reject_csr_basic_constraints(&der(&csr_pem(false))).unwrap();
        assert!(reject_csr_basic_constraints(&der(&csr_pem(true))).is_err());
        csr_pem_to_der("not a csr").unwrap_err();
    }

    #[test]
    fn parse_ttl_days_handles_all_units() {
        // Hours, rounded up to whole days.
        assert_eq!(parse_ttl_days("8760h"), Some(365));
        assert_eq!(parse_ttl_days("1h"), Some(1));
        assert_eq!(parse_ttl_days("25h"), Some(2));
        // Days pass through unchanged.
        assert_eq!(parse_ttl_days("365d"), Some(365));
        // Seconds, rounded up to whole days.
        assert_eq!(parse_ttl_days("86400s"), Some(1));
        assert_eq!(parse_ttl_days("3600s"), Some(1));
        // Bare integer treated as seconds.
        assert_eq!(parse_ttl_days("86400"), Some(1));
    }

    #[test]
    fn parse_ttl_days_rejects_invalid_input() {
        assert_eq!(parse_ttl_days(""), None);
        assert_eq!(parse_ttl_days("   "), None);
        assert_eq!(parse_ttl_days("abc"), None);
        assert_eq!(parse_ttl_days("12x"), None);
    }

    #[derive(Deserialize)]
    struct Holder {
        #[serde(default, deserialize_with = "deserialize_string_or_vec")]
        values: Vec<String>,
    }

    #[test]
    fn string_or_vec_accepts_json_array() {
        let h: Holder = serde_json::from_str(r#"{"values": ["a", "b", "c"]}"#).unwrap();
        assert_eq!(h.values, vec!["a", "b", "c"]);
    }

    #[test]
    fn string_or_vec_splits_comma_separated_string() {
        let h: Holder = serde_json::from_str(r#"{"values": "a, b ,c"}"#).unwrap();
        assert_eq!(h.values, vec!["a", "b", "c"]);
    }

    #[test]
    fn string_or_vec_filters_empty_segments() {
        let h: Holder = serde_json::from_str(r#"{"values": "a,,b,"}"#).unwrap();
        assert_eq!(h.values, vec!["a", "b"]);
    }

    #[test]
    fn string_or_vec_defaults_to_empty() {
        let h: Holder = serde_json::from_str("{}").unwrap();
        assert_eq!(h.values.len(), 0);
    }
}

#[cfg(test)]
mod characterization_tests {
    //! Characterization of the SPIRE PKI helpers and `sign_intermediate` at BASE.

    use std::{collections::HashSet, sync::Arc};

    use actix_web::{App, test as actix_test, web::Data};
    use cosmian_kms_interfaces::UserId;
    use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::{
        extra::{VENDOR_ATTR_X509_EXTENSION, tagging::VENDOR_ID_COSMIAN},
        kmip_attributes::Attributes,
        kmip_operations::{Certify, GetAttributes},
        kmip_types::{
            CertificateAttributes, CryptographicAlgorithm, LinkType, VendorAttribute,
            VendorAttributeValue,
        },
        requests::create_rsa_key_pair_request,
    };
    use openssl::{
        ec::{EcGroup, EcKey},
        nid::Nid,
        pkey::PKey,
        stack::Stack,
        x509::{X509, X509NameBuilder, X509ReqBuilder, extension::SubjectAlternativeName},
    };
    use serde_json::{Value, json};

    use super::{parse_ttl_days, sign_intermediate};
    use crate::{core::KMS, result::KResult, tests::test_utils::https_clap_config};

    #[test]
    fn characterization_parse_ttl_days_table() {
        let cases: [(&str, Option<i32>); 24] = [
            ("", None),
            ("   ", None),
            ("h", None),
            ("s", None),
            ("d", None),
            ("0", Some(0)),
            ("0h", Some(0)),
            ("1s", Some(1)),
            ("86401s", Some(2)),
            ("24h", Some(1)),
            ("23h", Some(1)),
            ("48h", Some(2)),
            ("7d", Some(7)),
            (" 7d ", Some(7)),
            ("7 d", Some(7)),
            ("-1h", None),
            ("1.5h", None),
            ("1hh", None),
            ("1D", None),
            ("1m", None),
            ("2h3s", None),
            ("99999999999999d", None),
            ("172800", Some(2)),
            ("hd", None),
        ];
        for (input, expected) in cases {
            assert_eq!(parse_ttl_days(input), expected, "input {input:?}");
        }
    }

    const LABEL: &str = "vault_pki_ca";
    const CA_EXT: &[u8] = b"[v3_ca]\nsubjectKeyIdentifier=hash\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,crlSign,digitalSignature\n";

    fn csr_pem() -> String {
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        let key = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", "intermediate").unwrap();
        let mut builder = X509ReqBuilder::new().unwrap();
        builder.set_subject_name(&name.build()).unwrap();
        builder.set_pubkey(&key).unwrap();
        let mut extensions = Stack::new().unwrap();
        let ctx = builder.x509v3_context(None);
        extensions
            .push(
                SubjectAlternativeName::new()
                    .uri("spiffe://example.org/x")
                    .build(&ctx)
                    .unwrap(),
            )
            .unwrap();
        builder.add_extensions(&extensions).unwrap();
        builder
            .sign(&key, openssl::hash::MessageDigest::sha256())
            .unwrap();
        String::from_utf8(builder.build().to_pem().unwrap()).unwrap()
    }

    /// KMS with a tagged RSA CA key pair owned by the default user, and a self-signed CA certificate
    /// linked to the public key.
    async fn kms_without_key() -> KResult<Arc<KMS>> {
        let mut config = https_clap_config();
        config.vault.pki_ca_key_label = LABEL.to_owned();
        crate::tests::test_utils::test_kms_with_config(config).await
    }

    /// Self-signed CA certificate with an RSA key pair tagged `label`, owned by the default user.
    pub(super) async fn add_ca_certificate(
        kms: &KMS,
        label: &str,
        common_name: &str,
    ) -> KResult<()> {
        let owner = UserId::from(kms.params.default_username.as_str());
        let attributes = Attributes {
            cryptographic_algorithm: Some(CryptographicAlgorithm::RSA),
            cryptographic_length: Some(2048),
            certificate_attributes: Some(Box::new(CertificateAttributes::parse_subject_line(
                &format!("C=FR, O=KMS Test, CN={common_name}"),
            )?)),
            vendor_attributes: Some(vec![VendorAttribute {
                vendor_identification: VENDOR_ID_COSMIAN.to_owned(),
                attribute_name: VENDOR_ATTR_X509_EXTENSION.to_owned(),
                attribute_value: VendorAttributeValue::ByteString(CA_EXT.to_vec()),
            }]),
            // keys are created PreActive without an activation date, and only Active keys may sign
            activation_date: Some(time::OffsetDateTime::now_utc()),
            ..Attributes::default()
        };
        let cert_id = kms
            .certify(
                Certify {
                    attributes: Some(attributes),
                    ..Certify::default()
                },
                &owner,
            )
            .await?
            .unique_identifier
            .to_string();
        let sk_id = kms
            .get_attributes(GetAttributes::from(cert_id), &owner)
            .await?
            .attributes
            .get_link(LinkType::PrivateKeyLink)
            .unwrap()
            .to_string();
        let owm = kms.database.retrieve_object(&sk_id).await?.unwrap();
        kms.database
            .update_object(
                &sk_id,
                owm.object(),
                owm.attributes(),
                Some(&HashSet::from([label.to_owned()])),
            )
            .await?;
        Ok(())
    }

    async fn kms_with_ca(with_certificate: bool) -> KResult<Arc<KMS>> {
        let kms = Box::pin(kms_without_key()).await?;
        if with_certificate {
            add_ca_certificate(&kms, LABEL, "Root CA").await?;
        } else {
            // a tagged CA private key without any certificate
            let owner = UserId::from(kms.params.default_username.as_str());
            let pair = kms
                .create_key_pair(
                    create_rsa_key_pair_request(
                        VENDOR_ID_COSMIAN,
                        None,
                        [LABEL],
                        2048,
                        false,
                        None,
                    )?,
                    &owner,
                )
                .await?;
            assert_ne!(pair.private_key_unique_identifier.to_string().len(), 0);
        }
        Ok(kms)
    }

    async fn call(kms: &Arc<KMS>, body: &Value) -> (u16, Value) {
        let app = actix_test::init_service(
            App::new()
                .app_data(Data::from(kms.clone()))
                .app_data(Data::new(
                    kms.params.vault.pki_mounts.first().unwrap().clone(),
                ))
                .service(sign_intermediate),
        )
        .await;
        let req = actix_test::TestRequest::put()
            .uri("/root/sign-intermediate")
            .set_payload(body.to_string())
            .to_request();
        let resp = actix_test::call_service(&app, req).await;
        let status = resp.status().as_u16();
        let bytes = actix_test::read_body(resp).await;
        (status, serde_json::from_slice(&bytes).unwrap())
    }

    #[tokio::test]
    async fn characterization_sign_intermediate_signs_csr_with_ca() {
        let kms = Box::pin(kms_with_ca(true)).await.unwrap();
        let (status, body) = call(
            &kms,
            &json!({"csr": csr_pem(), "uri_sans": ["spiffe://example.org/x"], "ttl": "48h"}),
        )
        .await;
        assert_eq!(status, 200);
        let data = body.get("data").unwrap();
        let certificate = X509::from_pem(
            data.get("certificate")
                .unwrap()
                .as_str()
                .unwrap()
                .as_bytes(),
        )
        .unwrap();
        let issuing_ca = data.get("issuing_ca").unwrap().as_str().unwrap();
        let ca = X509::from_pem(issuing_ca.as_bytes()).unwrap();
        let chain = data.get("ca_chain").unwrap().as_array().unwrap();
        assert_eq!(chain.len(), 1);
        assert_eq!(chain.first().unwrap().as_str().unwrap(), issuing_ca);
        assert!(certificate.verify(&ca.public_key().unwrap()).unwrap());
        assert_eq!(
            certificate.issuer_name().to_der().unwrap(),
            ca.subject_name().to_der().unwrap()
        );
        let cn = certificate
            .subject_name()
            .entries_by_nid(Nid::COMMONNAME)
            .next()
            .unwrap()
            .data()
            .to_string()
            .unwrap();
        assert_eq!(cn, "intermediate");
        let lifetime = certificate
            .not_before()
            .diff(certificate.not_after())
            .unwrap();
        assert_eq!(lifetime.days, 2);
        // CA:TRUE with pathlen 0 set by the server
        let der = certificate.to_der().unwrap();
        let (_, parsed) = x509_parser::parse_x509_certificate(&der).unwrap();
        let bc = parsed.basic_constraints().unwrap().unwrap();
        assert!(bc.value.ca);
        assert_eq!(bc.value.path_len_constraint, Some(0));
    }

    #[tokio::test]
    async fn characterization_sign_intermediate_rejects_empty_uri_sans() {
        let kms = Box::pin(kms_with_ca(true)).await.unwrap();
        let (status, body) = call(&kms, &json!({"csr": csr_pem()})).await;
        assert_eq!(status, 400);
        assert_eq!(
            body.to_string(),
            r#"{"errors":["uri_sans must not be empty — a SPIFFE ID URI SAN is required"]}"#
        );
    }

    #[tokio::test]
    async fn characterization_sign_intermediate_rejects_invalid_body() {
        let kms = Box::pin(kms_with_ca(true)).await.unwrap();
        let (status, body) = call(&kms, &json!({"uri_sans": ["a"]})).await;
        assert_eq!(status, 400);
        assert_eq!(
            body.to_string(),
            r#"{"errors":["invalid sign-intermediate body: missing field `csr` at line 1 column 18"]}"#
        );
    }

    #[tokio::test]
    async fn characterization_sign_intermediate_without_ca_key() {
        let kms = Box::pin(kms_without_key()).await.unwrap();
        let (status, body) = call(&kms, &json!({"csr": csr_pem(), "uri_sans": "a"})).await;
        assert_eq!(status, 500);
        assert_eq!(
            body.to_string(),
            r#"{"errors":["PKI CA private key with tag 'vault_pki_ca' not found in KMS. Create a key pair and tag it with 'vault_pki_ca' first."]}"#
        );
    }

    #[tokio::test]
    async fn characterization_sign_intermediate_without_ca_certificate() {
        let kms = Box::pin(kms_with_ca(false)).await.unwrap();
        let (status, body) = call(&kms, &json!({"csr": csr_pem(), "uri_sans": "a"})).await;
        assert_eq!(status, 500);
        assert_eq!(
            body.to_string(),
            r#"{"errors":["Invalid Request: No CertificateLink found in the public key"]}"#
        );
    }
}

#[cfg(test)]
mod mount_policy_tests {
    //! Two PKI mounts, two CAs, two policies: the issued certificates are distinct and
    //! constrained, and nothing crosses from one mount to the other.

    use std::sync::Arc;

    use actix_web::{
        App, HttpMessage,
        body::BoxBody,
        dev::{ServiceRequest, ServiceResponse},
        middleware::{Next, from_fn},
        test as actix_test,
        web::{self, Data},
    };
    use cosmian_kms_access::access::Access;
    use cosmian_kms_interfaces::UserId;
    use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::{
        KmipOperation, kmip_types::UniqueIdentifier,
    };
    use openssl::{
        ec::{EcGroup, EcKey},
        nid::Nid,
        pkey::PKey,
        rsa::Rsa,
        stack::Stack,
        x509::{X509, X509NameBuilder, X509Req, X509ReqBuilder, extension::SubjectAlternativeName},
    };
    use serde_json::{Value, json};

    use super::{characterization_tests::add_ca_certificate, sign_intermediate};
    use crate::{
        config::PkiMountConfig,
        core::KMS,
        middlewares::{AuthMethod, AuthenticatedUser},
        result::KResult,
        tests::test_utils::https_clap_config,
    };

    const EU: &str = "eu.example.org";
    const US: &str = "us.example.org";
    const USER_HEADER: &str = "x-test-user";

    fn csr(uri: &str, rsa: bool) -> String {
        let key = if rsa {
            PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap()
        } else {
            let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
            PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap()
        };
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", "intermediate").unwrap();
        let mut builder = X509ReqBuilder::new().unwrap();
        builder.set_subject_name(&name.build()).unwrap();
        builder.set_pubkey(&key).unwrap();
        let mut extensions = Stack::new().unwrap();
        let ctx = builder.x509v3_context(None);
        extensions
            .push(SubjectAlternativeName::new().uri(uri).build(&ctx).unwrap())
            .unwrap();
        builder.add_extensions(&extensions).unwrap();
        builder
            .sign(&key, openssl::hash::MessageDigest::sha256())
            .unwrap();
        String::from_utf8(builder.build().to_pem().unwrap()).unwrap()
    }

    fn mount(name: &str, label: &str, domain: &str) -> PkiMountConfig {
        PkiMountConfig {
            name: name.to_owned(),
            ca_key_label: label.to_owned(),
            allowed_trust_domains: vec![domain.to_owned()],
            ..PkiMountConfig::default()
        }
    }

    async fn inject_user(
        req: ServiceRequest,
        next: Next<BoxBody>,
    ) -> Result<ServiceResponse<BoxBody>, actix_web::Error> {
        if let Some(user) = req.headers().get(USER_HEADER).and_then(|v| v.to_str().ok()) {
            req.extensions_mut().insert(AuthenticatedUser {
                username: UserId::from(user),
                roles: Vec::new(),
                domain: None,
                auth_method: AuthMethod::DefaultUser,
            });
        }
        next.call(req).await
    }

    /// KMS serving mounts `eu` (CA `ca-eu`, 30-day max, name constraints, EC only) and `us`
    /// (CA `ca-us`, 90-day max, RSA only), like `start_kms_server` registers them.
    async fn kms_with_two_mounts() -> KResult<Arc<KMS>> {
        let mut config = https_clap_config();
        config.vault_pki.mounts = vec![
            PkiMountConfig {
                max_ttl_days: Some(30),
                allowed_algorithms: vec!["prime256v1".to_owned()],
                name_constraints: true,
                ..mount("eu", "ca-eu", EU)
            },
            PkiMountConfig {
                max_ttl_days: Some(90),
                allowed_algorithms: vec!["rsa".to_owned()],
                uri_san_patterns: vec![format!("spiffe://{US}/.*")],
                ..mount("us", "ca-us", US)
            },
        ];
        let kms = Box::pin(crate::tests::test_utils::test_kms_with_config(config)).await?;
        add_ca_certificate(&kms, "ca-eu", "CA EU").await?;
        add_ca_certificate(&kms, "ca-us", "CA US").await?;
        Ok(kms)
    }

    /// PUT `body` to `/v1/<mount>/root/sign-intermediate` as `user` (`None`: default user).
    async fn call(kms: &Arc<KMS>, mount: &str, user: Option<&str>, body: &Value) -> (u16, Value) {
        let mut app = App::new()
            .app_data(Data::from(kms.clone()))
            .wrap(from_fn(inject_user));
        for policy in &kms.params.vault.pki_mounts {
            app = app.service(
                web::scope(&format!("/v1/{}", policy.name))
                    .app_data(Data::new(policy.clone()))
                    .service(sign_intermediate),
            );
        }
        let app = actix_test::init_service(app).await;
        let mut req = actix_test::TestRequest::put()
            .uri(&format!("/v1/{mount}/root/sign-intermediate"))
            .set_payload(body.to_string());
        if let Some(user) = user {
            req = req.insert_header((USER_HEADER, user));
        }
        let resp = actix_test::call_service(&app, req.to_request()).await;
        let status = resp.status().as_u16();
        let bytes = actix_test::read_body(resp).await;
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    fn certificate(body: &Value, field: &str) -> X509 {
        let data = body.get("data").unwrap();
        X509::from_pem(data.get(field).unwrap().as_str().unwrap().as_bytes()).unwrap()
    }

    fn cn(cert: &X509) -> String {
        cert.subject_name()
            .entries_by_nid(Nid::COMMONNAME)
            .next()
            .unwrap()
            .data()
            .to_string()
            .unwrap()
    }

    #[tokio::test]
    async fn two_mounts_issue_distinct_constrained_certificates() {
        let kms = Box::pin(kms_with_two_mounts()).await.unwrap();
        let eu_uri = format!("spiffe://{EU}");
        let us_uri = format!("spiffe://{US}/ns/a");

        // EU: P-256 key, 48h; signed by CA EU, 2 days, name-constrained to the EU domain.
        let (status, eu) = call(
            &kms,
            "eu",
            None,
            &json!({"csr": csr(&eu_uri, false), "uri_sans": [eu_uri], "ttl": "48h"}),
        )
        .await;
        assert_eq!(status, 200, "{eu}");
        let eu_cert = certificate(&eu, "certificate");
        let eu_ca = certificate(&eu, "issuing_ca");
        assert_eq!(cn(&eu_ca), "CA EU");
        assert!(eu_cert.verify(&eu_ca.public_key().unwrap()).unwrap());
        assert_eq!(
            eu_cert.not_before().diff(eu_cert.not_after()).unwrap().days,
            2
        );
        let der = eu_cert.to_der().unwrap();
        let (_, parsed) = x509_parser::parse_x509_certificate(&der).unwrap();
        assert_eq!(
            parsed
                .basic_constraints()
                .unwrap()
                .unwrap()
                .value
                .path_len_constraint,
            Some(0)
        );
        let name_constraints = parsed
            .iter_extensions()
            .find_map(|ext| match ext.parsed_extension() {
                x509_parser::extensions::ParsedExtension::NameConstraints(nc) => {
                    Some((ext.critical, nc))
                }
                _ => None,
            })
            .expect("nameConstraints extension");
        assert!(name_constraints.0, "nameConstraints must be critical");
        assert!(format!("{:?}", name_constraints.1.permitted_subtrees).contains(EU));

        // US: RSA key, no ttl (= the 90-day maximum); signed by CA US, no name constraints.
        let (status, us) = call(
            &kms,
            "us",
            None,
            &json!({"csr": csr(&us_uri, true), "uri_sans": [us_uri]}),
        )
        .await;
        assert_eq!(status, 200, "{us}");
        let us_cert = certificate(&us, "certificate");
        let us_ca = certificate(&us, "issuing_ca");
        assert_eq!(cn(&us_ca), "CA US");
        assert!(us_cert.verify(&us_ca.public_key().unwrap()).unwrap());
        assert_eq!(
            us_cert.not_before().diff(us_cert.not_after()).unwrap().days,
            90
        );
        let der = us_cert.to_der().unwrap();
        let (_, parsed) = x509_parser::parse_x509_certificate(&der).unwrap();
        assert!(parsed.iter_extensions().all(|ext| !matches!(
            ext.parsed_extension(),
            x509_parser::extensions::ParsedExtension::NameConstraints(_)
        )));

        // Distinct issuers: a certificate never verifies under the other mount's CA.
        assert!(!eu_cert.verify(&us_ca.public_key().unwrap()).unwrap());
        assert!(!us_cert.verify(&eu_ca.public_key().unwrap()).unwrap());
    }

    #[tokio::test]
    async fn mount_policies_refuse_requests_outside_their_policy() {
        let kms = Box::pin(kms_with_two_mounts()).await.unwrap();
        let eu_uri = format!("spiffe://{EU}");
        let us_uri = format!("spiffe://{US}/ns/a");
        let refused = |status: u16, body: &Value| {
            assert_eq!(status, 400, "{body}");
        };

        // cross-mount: each trust domain only exists on its own mount
        let (s, b) = call(
            &kms,
            "us",
            None,
            &json!({"csr": csr(&eu_uri, true), "uri_sans": [eu_uri]}),
        )
        .await;
        refused(s, &b);
        let (s, b) = call(
            &kms,
            "eu",
            None,
            &json!({"csr": csr(&us_uri, false), "uri_sans": [us_uri]}),
        )
        .await;
        refused(s, &b);
        // the body's `uri_sans` cannot be used to hide a foreign CSR identity, nor the reverse
        let (s, b) = call(
            &kms,
            "eu",
            None,
            &json!({"csr": csr(&us_uri, false), "uri_sans": [eu_uri]}),
        )
        .await;
        refused(s, &b);
        let (s, b) = call(
            &kms,
            "eu",
            None,
            &json!({"csr": csr(&eu_uri, false), "uri_sans": [us_uri]}),
        )
        .await;
        refused(s, &b);
        // a URI SAN of the right domain but outside `uri_san_patterns`
        let other = format!("spiffe://{US}");
        let (s, b) = call(
            &kms,
            "us",
            None,
            &json!({"csr": csr(&other, true), "uri_sans": [other]}),
        )
        .await;
        refused(s, &b);
        // above the mount maximum, unparsable ttl, algorithm not allowed
        let (s, b) = call(
            &kms,
            "eu",
            None,
            &json!({"csr": csr(&eu_uri, false), "uri_sans": [eu_uri], "ttl": "31d"}),
        )
        .await;
        refused(s, &b);
        let (s, b) = call(
            &kms,
            "eu",
            None,
            &json!({"csr": csr(&eu_uri, false), "uri_sans": [eu_uri], "ttl": "soon"}),
        )
        .await;
        refused(s, &b);
        let (s, b) = call(
            &kms,
            "eu",
            None,
            &json!({"csr": csr(&eu_uri, true), "uri_sans": [eu_uri]}),
        )
        .await;
        refused(s, &b);
        // CSR without any URI SAN while the body claims one
        let (s, b) = call(
            &kms,
            "eu",
            None,
            &json!({"csr": csr_without_san(), "uri_sans": [eu_uri]}),
        )
        .await;
        refused(s, &b);

        // unknown mount: no route
        let (s, _) = call(
            &kms,
            "nope",
            None,
            &json!({"csr": csr(&eu_uri, false), "uri_sans": [eu_uri]}),
        )
        .await;
        assert_eq!(s, 404);
    }

    #[tokio::test]
    async fn certify_grant_on_one_mount_ca_does_not_open_the_other() {
        let kms = Box::pin(kms_with_two_mounts()).await.unwrap();
        let owner = UserId::from(kms.params.default_username.as_str());
        let eu_uri = format!("spiffe://{EU}");
        let us_uri = format!("spiffe://{US}/ns/a");

        // find the CA EU private key and grant `certify` on it to alice only
        let uid = super::find_ca_private_key_uid(&kms, "ca-eu", &owner)
            .await
            .unwrap();
        kms.grant_access(
            &Access {
                unique_identifier: Some(UniqueIdentifier::TextString(uid)),
                user_id: "alice".to_owned(),
                operation_types: vec![KmipOperation::Certify],
            },
            &owner,
        )
        .await
        .unwrap();

        let eu_body = json!({"csr": csr(&eu_uri, false), "uri_sans": [eu_uri]});
        let (s, b) = call(&kms, "eu", Some("alice"), &eu_body).await;
        assert_eq!(s, 200, "{b}");
        let us_body = json!({"csr": csr(&us_uri, true), "uri_sans": [us_uri]});
        let (s, _) = call(&kms, "us", Some("alice"), &us_body).await;
        assert_eq!(s, 403);
        let (s, _) = call(&kms, "us", Some("bob"), &us_body).await;
        assert_eq!(s, 403);
        let (s, b) = call(&kms, "us", None, &us_body).await;
        assert_eq!(s, 200, "{b}");
    }

    /// A CSR with an allowed SAN plus a requester-chosen extension `nid` = `value`.
    #[expect(
        deprecated,
        reason = "no typed builder for crlDistributionPoints in rust-openssl"
    )]
    fn csr_with_extension(uri: &str, nid: Nid, value: &str) -> String {
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        let key = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
        let mut builder = X509ReqBuilder::new().unwrap();
        builder.set_pubkey(&key).unwrap();
        let mut extensions = Stack::new().unwrap();
        let ctx = builder.x509v3_context(None);
        extensions
            .push(SubjectAlternativeName::new().uri(uri).build(&ctx).unwrap())
            .unwrap();
        extensions
            .push(openssl::x509::X509Extension::new_nid(None, Some(&ctx), nid, value).unwrap())
            .unwrap();
        builder.add_extensions(&extensions).unwrap();
        builder
            .sign(&key, openssl::hash::MessageDigest::sha256())
            .unwrap();
        String::from_utf8(builder.build().to_pem().unwrap()).unwrap()
    }

    /// The CSR that is vetted must be the CSR that is signed, and only vetted extensions pass.
    #[tokio::test]
    async fn mount_policies_cannot_be_bypassed_through_the_csr_encoding() {
        let kms = Box::pin(kms_with_two_mounts()).await.unwrap();
        let eu_uri = format!("spiffe://{EU}");
        let us_uri = format!("spiffe://{US}/ns/a");
        // allowed CSR relabelled as a certificate, followed by a foreign-domain CSR
        let smuggled = format!(
            "{}{}",
            csr(&eu_uri, false).replace("CERTIFICATE REQUEST", "CERTIFICATE"),
            csr(&us_uri, false)
        );
        let (s, b) = call(
            &kms,
            "eu",
            None,
            &json!({"csr": smuggled, "uri_sans": [eu_uri]}),
        )
        .await;
        assert_eq!(s, 400, "{b}");
        // two CSR blocks
        let two = format!("{}{}", csr(&eu_uri, false), csr(&us_uri, false));
        let (s, b) = call(&kms, "eu", None, &json!({"csr": two, "uri_sans": [eu_uri]})).await;
        assert_eq!(s, 400, "{b}");
        // requester-chosen CRL distribution point
        let (s, b) = call(
            &kms,
            "eu",
            None,
            &json!({
                "csr": csr_with_extension(&eu_uri, Nid::CRL_DISTRIBUTION_POINTS, "URI:http://evil.example/crl"),
                "uri_sans": [eu_uri]
            }),
        )
        .await;
        assert_eq!(s, 400, "{b}");
    }

    /// The profile of a mount is the same `CertTemplate` as an `[issuer_profiles]` entry, so it also
    /// binds a plain KMIP `Certify` signed by the mount's CA key (not only `sign-intermediate`).
    #[tokio::test]
    async fn mount_profile_binds_kmip_certify_signed_by_the_mount_ca_key() {
        use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::{
            kmip_attributes::Attributes,
            kmip_operations::Certify,
            kmip_types::{CertificateRequestType, LinkType, LinkedObjectIdentifier},
        };

        let kms = kms_with_two_mounts().await.unwrap();
        let owner = UserId::from(kms.params.default_username.as_str());
        let ca_key = super::find_ca_private_key_uid(&kms, "ca-eu", &owner)
            .await
            .unwrap();
        let certify = |csr_pem: String| {
            let kms = kms.clone();
            let owner = owner.clone();
            let ca_key = ca_key.clone();
            async move {
                let mut attributes = Attributes::default();
                attributes.set_link(
                    LinkType::PrivateKeyLink,
                    LinkedObjectIdentifier::TextString(ca_key),
                );
                kms.certify(
                    Certify {
                        certificate_request_type: Some(CertificateRequestType::PKCS10),
                        certificate_request_value: Some(
                            X509Req::from_pem(csr_pem.as_bytes())
                                .unwrap()
                                .to_der()
                                .unwrap(),
                        ),
                        attributes: Some(attributes),
                        ..Certify::default()
                    },
                    &owner,
                )
                .await
            }
        };
        certify(csr(&format!("spiffe://{EU}/ok"), false))
            .await
            .unwrap();
        // the refusal reason distinguishes the two violations (so neither test case is vacuous)
        let error = certify(csr(&format!("spiffe://{US}/other"), false))
            .await
            .unwrap_err()
            .to_string();
        assert!(!error.contains("algorithm"), "{error}");
        let error = certify(csr(&format!("spiffe://{EU}/ok"), true))
            .await
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("public key algorithm 'rsa' is not allowed"),
            "{error}"
        );
    }

    /// The server sets the keyUsage of the intermediate: a CSR keyUsage would be signed as a
    /// second keyUsage extension (RFC 5280 §4.2 forbids duplicates).
    #[tokio::test]
    async fn configured_mounts_refuse_a_csr_key_usage() {
        let kms = Box::pin(kms_with_two_mounts()).await.unwrap();
        let eu_uri = format!("spiffe://{EU}/ns/a");
        let csr = csr_with_extension(&eu_uri, Nid::KEY_USAGE, "critical,digitalSignature");
        let (s, b) = call(&kms, "eu", None, &json!({"csr": csr, "uri_sans": [eu_uri]})).await;
        assert_eq!(s, 400, "{b}");
        assert!(b.to_string().contains("keyUsage"), "{b}");
    }

    /// A CSR whose SAN extension carries `uri` plus the non-URI names added by `extra`.
    fn csr_with_sans(uri: &str, extra: impl FnOnce(&mut SubjectAlternativeName)) -> String {
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        let key = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", "intermediate").unwrap();
        let mut builder = X509ReqBuilder::new().unwrap();
        builder.set_subject_name(&name.build()).unwrap();
        builder.set_pubkey(&key).unwrap();
        let mut extensions = Stack::new().unwrap();
        let ctx = builder.x509v3_context(None);
        let mut san = SubjectAlternativeName::new();
        san.uri(uri);
        extra(&mut san);
        extensions.push(san.build(&ctx).unwrap()).unwrap();
        builder.add_extensions(&extensions).unwrap();
        builder
            .sign(&key, openssl::hash::MessageDigest::sha256())
            .unwrap();
        String::from_utf8(builder.build().to_pem().unwrap()).unwrap()
    }

    /// A configured mount vets only URI SANs, so it refuses any other name form in the CSR.
    #[tokio::test]
    async fn configured_mounts_refuse_non_uri_sans() {
        let kms = Box::pin(kms_with_two_mounts()).await.unwrap();
        let eu_uri = format!("spiffe://{EU}/ns/a");
        let dns = csr_with_sans(&eu_uri, |san| {
            san.dns("bank.example.com");
        });
        let ip = csr_with_sans(&eu_uri, |san| {
            san.ip("10.0.0.1");
        });
        let email = csr_with_sans(&eu_uri, |san| {
            san.email("ca@example.com");
        });
        for csr in [dns, ip, email] {
            let (s, b) = call(&kms, "eu", None, &json!({"csr": csr, "uri_sans": [eu_uri]})).await;
            assert_eq!(s, 400, "{b}");
            assert!(b.to_string().contains("is not a URI"), "{b}");
        }
        // URI-only SANs still pass
        let ok = csr_with_sans(&eu_uri, |_| {});
        let (s, b) = call(&kms, "eu", None, &json!({"csr": ok, "uri_sans": [eu_uri]})).await;
        assert_eq!(s, 200, "{b}");
    }

    fn csr_without_san() -> String {
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        let key = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", "intermediate").unwrap();
        let mut builder = X509ReqBuilder::new().unwrap();
        builder.set_subject_name(&name.build()).unwrap();
        builder.set_pubkey(&key).unwrap();
        builder
            .sign(&key, openssl::hash::MessageDigest::sha256())
            .unwrap();
        String::from_utf8(builder.build().to_pem().unwrap()).unwrap()
    }
}
