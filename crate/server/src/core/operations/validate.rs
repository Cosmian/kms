use std::{
    collections::{HashMap, HashSet},
    sync::LazyLock,
    time::Instant,
};

use cosmian_kms_server_database::reexport::{
    cosmian_kmip::{
        kmip_0::kmip_types::{CertificateType, ErrorReason, State},
        kmip_2_1::{
            KmipOperation,
            kmip_objects::{Certificate, Object},
            kmip_operations::{Validate, ValidateResponse},
            kmip_types::{UniqueIdentifier, ValidityIndicator},
        },
    },
    cosmian_kms_crypto::openssl::drain_error_queue,
};
use cosmian_logger::{debug, trace, warn};
use openssl::{
    asn1::Asn1Time,
    stack::Stack,
    x509::{
        CrlStatus, DistPointNameRef, DistPointRef, GeneralNameRef, X509, X509Crl, X509StoreContext,
        store::X509StoreBuilder,
    },
};

use crate::{
    config::ProxyParams,
    core::{
        KMS,
        certificate::{resolve_crl_host, validate_crl_url, validate_resolved_addrs},
        operations::certify::rfc9608,
        retrieve_object_utils::{retrieve_object_for_operation, user_has_permission},
        uid_utils::ObjectHandle,
    },
    error::KmsError,
    middlewares::UserId,
    result::{KResult, KResultHelper},
};

/// Outcome of a CRL check that completed: a certificate listed in a CRL is `Revoked`.
///
/// Failures to obtain or validate a CRL are *not* a verdict: they are returned as errors so
/// that callers never mistake an infrastructure problem for evidence of revocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CrlVerdict {
    /// No certificate of the chain appears in the CRLs.
    NotRevoked,
    /// At least one certificate is listed in a CRL.
    Revoked,
}

/// Fetched CRLs: `uri` → `(bytes, fetched_at)`.
///
/// An entry is reused only while it is younger than [`CRL_CACHE_MAX_AGE`] and the
/// CRL itself has not passed its nextUpdate; otherwise it is fetched again, so new
/// revocations are picked up and an expired copy never causes permanent failures.
/// Bounded by [`CRL_CACHE_MAX_ENTRIES`] and [`CRL_CACHE_MAX_BYTES`]; `moka` evicts with
/// `TinyLFU` inside that budget, so a freshly fetched CRL may not be admitted (it is still
/// returned to the caller, only its reuse is affected).
static CRL_CACHE: LazyLock<moka::future::Cache<String, (Vec<u8>, Instant)>> =
    LazyLock::new(crl_cache);

/// Maximum age of a cached CRL before it is fetched again.
const CRL_CACHE_MAX_AGE: std::time::Duration = std::time::Duration::from_secs(300);

/// Return `true` if `uri` points at this server's own public URL.
///
/// Compares parsed URL components (scheme, host, port, path prefix) rather than a
/// raw string prefix: with `kms_public_url = http://kms.corp`, the strings
/// `http://kms.corp@169.254.169.254/` (userinfo) and `http://kms.corp.evil.tld/`
/// both start with the base but target other hosts, and must not bypass the SSRF
/// check. URLs carrying credentials are never considered the server's own.
fn is_own_public_url(uri: &str, kms_public_url: &str) -> bool {
    let (Ok(target), Ok(base)) = (url::Url::parse(uri), url::Url::parse(kms_public_url)) else {
        return false;
    };
    if !target.username().is_empty() || target.password().is_some() {
        return false;
    }
    let base_path = base.path().trim_end_matches('/');
    target.scheme() == base.scheme()
        && target.host_str().is_some()
        && target.host_str() == base.host_str()
        && target.port_or_known_default() == base.port_or_known_default()
        && (target.path() == base_path || target.path().starts_with(&format!("{base_path}/")))
}

/// Return `true` if cached CRL bytes may still be used.
fn cached_crl_is_usable(crl_bytes: &[u8], fetched_at: Instant, uri: &str) -> bool {
    if fetched_at.elapsed() >= CRL_CACHE_MAX_AGE {
        return false;
    }
    X509Crl::from_pem(crl_bytes)
        .or_else(|_| X509Crl::from_der(crl_bytes))
        .is_ok_and(|crl| check_crl_freshness(&crl, uri).is_ok())
}

/// A certificate's DER bytes paired with its internal KMS lifecycle state, when
/// known (see [`tag_raw_certificates_with_state`] and [`certificates_by_uid`]).
type TaggedCertificates = Vec<(Vec<u8>, Option<State>)>;

/// Maximum combined number of certificates (`certificate` + `unique_identifier`
/// entries) accepted in a single `Validate` request. Bounds the number of
/// per-certificate database lookups (UID retrieval or the raw-bytes
/// `find_certificate_state_by_der` scan) a single authenticated request can
/// trigger. Realistic PKI chains are 2-4 certificates deep; 32 leaves ample
/// headroom for unusual but legitimate chains without allowing unbounded cost.
const MAX_VALIDATE_CHAIN_LENGTH: usize = 32;

/// This operation requests the server to validate a certificate chain and return
/// information on its validity.
///
/// Only a single certificate chain SHALL be included in each request.
/// The request MAY contain a list of certificate objects, and/or a list of
/// Unique Identifiers that identify Managed Certificate objects.
///
/// Together, the two lists compose a certificate chain to be validated.
///
/// The request MAY also contain a date for which all certificates in the
/// certificate chain are REQUIRED to be valid.
///
/// The method or policy by which validation is conducted is a decision of the
/// server and is outside of the scope of this protocol. Likewise, the order in
/// which the supplied certificate chain is validated and the specification of
/// trust anchors used to terminate validation are also controlled by the server.
///
/// # Arguments
///
/// * `kms` - A reference to the KMS (Key Management Service) instance.
/// * `request` - The `Validate` request containing the unique identifier and/or certificates to be validated.
/// * `user` - A `UserId` representing the user requesting the validation.
/// * `params` - An optional reference to additional database parameters.
///
/// # Returns
///
/// A `KResult` containing a `ValidateResponse` which indicates the validity of the certificates.
///
/// # Errors
///
/// This function will return a `KmsError` if:
/// - The number of certificates found in the database does not match the number of certificates in the request.
/// - There is an error converting the certificates from bytes to X509 format.
/// - There is an error sorting the certificates.
/// - There is an error verifying the chain signature.
/// - There is an error validating the chain date.
/// - There is an error verifying the CRLs (Certificate Revocation Lists).
pub(crate) async fn validate_operation(
    kms: &KMS,
    request: Validate,
    user: &UserId,
) -> KResult<ValidateResponse> {
    trace!("Validate request");

    // Reject oversized chains up front, before any per-certificate database
    // lookup (UID retrieval or the raw-bytes `find_certificate_state_by_der`
    // scan) is performed. Realistic PKI chains are 2-4 certificates deep;
    // KMIP does not otherwise cap `Validate`'s certificate/unique_identifier
    // list length, so an unbounded chain from an authenticated caller would
    // otherwise force an unbounded number of expensive, non-indexed
    // certificate-state lookups from a single request.
    let requested_count = request.unique_identifier.as_ref().map_or(0, Vec::len)
        + request.certificate.as_ref().map_or(0, Vec::len);
    if requested_count > MAX_VALIDATE_CHAIN_LENGTH {
        return Err(KmsError::InvalidRequest(format!(
            "Validate chain contains {requested_count} certificates, exceeding the maximum \
             supported length of {MAX_VALIDATE_CHAIN_LENGTH}"
        )));
    }

    // Only X.509 certificates can be validated: refuse other types instead of failing in DER parsing.
    if request
        .certificate
        .iter()
        .flatten()
        .any(|c| c.certificate_type != CertificateType::X509)
    {
        return Err(KmsError::Kmip21Error(
            ErrorReason::Invalid_Field,
            "Validate: only X509 certificates can be validated".to_owned(),
        ));
    }

    debug!("Get input certificates as bytes");
    // Each entry pairs a certificate's DER bytes with its internal KMS lifecycle
    // state, when known: `Some(state)` when the certificate is tracked by the KMS
    // (supplied by UID, or matched by exact DER bytes for a raw-bytes chain),
    // `None` for a certificate genuinely unknown to this KMS instance.
    let (certificates, certificates_number): (TaggedCertificates, usize) =
        match (request.unique_identifier, request.certificate) {
            (None, None) => {
                return Err(KmsError::Kmip21Error(
                    ErrorReason::Invalid_Field,
                    "Validate: an empty chain cannot be validated".to_owned(),
                ));
            }
            (None, Some(certificates)) => {
                let count = certificates.len();
                let tagged =
                    Box::pin(tag_raw_certificates_with_state(certificates, kms, user)).await?;
                Ok::<_, KmsError>((tagged, count))
            }
            (Some(mut unique_identifiers), None) => {
                let set: HashSet<_> = unique_identifiers.drain(..).collect(); // dedup
                unique_identifiers.extend(set);
                let count = unique_identifiers.len();
                let by_uid = Box::pin(certificates_by_uid(unique_identifiers, kms, user)).await?;
                Ok((
                    by_uid
                        .into_iter()
                        .map(|(bytes, state)| (bytes, Some(state)))
                        .collect(),
                    count,
                ))
            }
            (Some(mut unique_identifiers), Some(certificates)) => {
                let set: HashSet<_> = unique_identifiers.drain(..).collect(); // dedup
                unique_identifiers.extend(set);
                let count = certificates.len() + unique_identifiers.len();
                let mut tagged =
                    Box::pin(tag_raw_certificates_with_state(certificates, kms, user)).await?;
                let by_uid = Box::pin(certificates_by_uid(unique_identifiers, kms, user)).await?;
                tagged.extend(
                    by_uid
                        .into_iter()
                        .map(|(bytes, state)| (bytes, Some(state))),
                );
                Ok((tagged, count))
            }
        }?;

    debug!("Number of certificates in chain: {certificates_number}");
    if certificates.len() != certificates_number {
        return Err(KmsError::Certificate(
            "Number of certificates found in database and number of certificates in request do \
             not match"
                .to_owned(),
        ));
    }

    // Convert the certificates from bytes to X509, keeping a SHA-256 fingerprint → state map
    // so the internal-state check below can look up each sorted certificate's state
    // without copying multi-kilobyte DER buffers into the map key.
    let mut state_by_digest: HashMap<[u8; 32], State> = HashMap::new();
    let certificates = certificates
        .into_iter()
        .map(|(der_bytes, state)| {
            if let Some(state) = state {
                state_by_digest.insert(openssl::sha::sha256(&der_bytes), state);
            }
            X509::from_der(der_bytes.as_slice())
        })
        .collect::<Result<Vec<X509>, _>>()?;
    // KMIP 2.1 §6.1.58 Table 341: a chain that fails validation is reported in a
    // successful response with Validity Indicator `Invalid`, not as an operation failure.
    let validity_indicator = match Box::pin(check_chain(
        kms,
        certificates,
        &state_by_digest,
        request.validity_time.as_deref(),
    ))
    .await
    {
        Ok(()) => ValidityIndicator::Valid,
        Err(KmsError::Certificate(reason)) => {
            warn!("Certificate chain is invalid: {reason}");
            ValidityIndicator::Invalid
        }
        Err(e) => return Err(e),
    };
    Ok(ValidateResponse { validity_indicator })
}

/// Run the signature, date, internal-state and CRL checks on a chain.
///
/// # Errors
/// Returns [`KmsError::Certificate`] when the chain is invalid, any other error when
/// the checks cannot be performed.
async fn check_chain(
    kms: &KMS,
    certificates: Vec<X509>,
    state_by_digest: &HashMap<[u8; 32], State>,
    validity_time: Option<&str>,
) -> KResult<()> {
    // Sort the chain in right order: ROOT/SUBCA/../LEAF.
    // Sorting the chain greatly simplify the flow in the signature and revocation verification
    let certificates = if certificates.len() > 1 {
        sort_certificates(&certificates)?
    } else {
        certificates
    };

    verify_chain_signature(&certificates)?;
    validate_chain_date(&certificates, validity_time)?;

    // Internal KMS lifecycle-state check: every certificate in the chain that the
    // KMS tracks must currently be Active or PreActive. This catches revocations
    // that would otherwise be invisible to `verify_crls` — most importantly a
    // self-signed root CA, which has no CDP of its own and therefore no external
    // CRL through which its own compromise could ever be observed. Because the
    // chain is checked root-first and this check fails on the first offending
    // certificate, a compromised (or merely deactivated) ancestor makes the whole
    // chain — including any descendant certificates — Invalid.
    check_internal_certificate_states(&certificates, state_by_digest)?;
    // CRL check: hard CRL errors (expired CRL, bad signature, explicit revocation)
    // make the chain invalid. Network errors (unreachable CRL distribution point)
    // are treated as soft failures inside `verify_crls()` and do not cause
    // this function to return an error — the certificate is treated as valid when
    // the CRL DP is simply unreachable. Only deterministic revocation evidence
    // or a malformed/expired CRL propagates here as an error.
    match verify_crls(
        certificates,
        kms.params.proxy_params.as_ref(),
        kms.params.kms_public_url.as_deref(),
        false,
    )
    .await
    .map_err(|crl_err| KmsError::Certificate(format!("CRL validation failed: {crl_err}")))?
    {
        CrlVerdict::NotRevoked => Ok(()),
        CrlVerdict::Revoked => Err(KmsError::Certificate(
            "CRL validation failed: Certificate is revoked or removed from CRL".to_owned(),
        )),
    }
}

/// Extracts the subject key identifier and authority key identifier from an X509 certificate.
///
/// # Arguments
///
/// * `certificate` - A reference to an `X509` certificate from which the identifiers will be extracted.
///
/// # Returns
///
/// A tuple containing two byte slices:
///
/// * The first element is the subject key identifier as a byte slice.
/// * The second element is the authority key identifier as a byte slice.
///
/// If either identifier is not present in the certificate, an empty byte slice is returned for that identifier.
fn get_certificate_identifiers(certificate: &X509) -> (&[u8], &[u8]) {
    (
        certificate
            .subject_key_id()
            .map(openssl::asn1::Asn1OctetStringRef::as_slice)
            .unwrap_or_default(),
        certificate
            .authority_key_id()
            .map(openssl::asn1::Asn1OctetStringRef::as_slice)
            .unwrap_or_default(),
    )
}

/// Debug the details of a given X.509 certificate along with a debug message.
///
/// This function retrieves the Subject Key Identifier (SKI) and Authority Key Identifier (AKI)
/// from the provided certificate and logs them along with the certificate's subject name and
/// a custom debug message.
///
/// # Arguments
///
/// * `debug_msg` - A string slice that holds the debug message to be logged.
/// * `certificate` - A reference to an `X509` certificate whose details are to be traced.
///
/// # Panics
///
/// This function does not panic.
///
/// # Errors
///
/// This function does not return errors.
fn trace_certificate(debug_msg: &str, certificate: &X509) {
    let (ski, aki) = get_certificate_identifiers(certificate);
    trace!(
        "{debug_msg}. Certificate: subject: {:?}, AKI: {:?}, SKI: {:?}",
        certificate.subject_name(),
        hex::encode(ski),
        hex::encode(aki),
    );
}

/// Sort a X509 certificate list according to their Authority Key Identifier (AKI) and Subject Key Identifier (SKI).
/// AKI and SKI MUST appear as CA certificate X509 extensions.
///
/// Order of output chain will be ROOT/SUBCA/../LEAF.
///
/// As a reminder: <https://datatracker.ietf.org/doc/html/rfc5280#section-4.2.1.2>:
///
/// To facilitate certification path construction, this extension MUST
/// appear in all conforming CA certificates, that is, all certificates
/// including the basic constraints extension (Section 4.2.1.9) where the
/// value of cA is TRUE.  In conforming CA certificates, the value of the
/// subject key identifier MUST be the value placed in the key identifier
/// field of the authority key identifier extension (Section 4.2.1.1) of
/// certificates issued by the subject of this certificate.  Applications
/// are not required to verify that key identifiers match when performing
/// certification path validation.
///
/// Only leaf certificates can omit AKI and SKI.
///
/// # Arguments
///
/// * `certificates` - The list of X509 certificates to sort.
///
/// # Returns
///
/// Returns a `Result` containing the sorted list of X509 certificates if successful,
/// or a `KmsError` if an error occurs during the sorting process.
fn sort_certificates(certificates: &[X509]) -> KResult<Vec<X509>> {
    let mut sorted_chains = Vec::<X509>::with_capacity(certificates.len());
    let mut certificates_copy: Vec<X509> = certificates.to_vec();
    let mut indexes_to_remove = vec![];

    // First step, identify root and leaf.
    // Certificates are identified by their Subject Key Identifier (SKI) and
    // Authority Key Identifier (AKI):
    //
    //   Root (self-signed) — two detection strategies:
    //     1. Explicit:    SKI == AKI && !SKI.is_empty()  (classical PKI with AKI set)
    //     2. Self-signed: issuer_name == subject_name    (RFC 5280 §4.2.1.1 allows
    //        AKI to be omitted for self-signed certs; required for PQC root CAs
    //        generated in-process where no issuer cert is available in the OpenSSL
    //        X.509 builder context when the AKI extension would be set).
    //
    //   Leaf (no extensions at all): AKI.is_empty() && SKI.is_empty()
    for (index, certificate) in certificates_copy.iter().enumerate() {
        let (ski, aki) = get_certificate_identifiers(certificate);
        trace_certificate("Finding root (or leaf)", certificate);

        // Root detection #1: explicit AKI == SKI (classical PKI behaviour).
        let is_root_explicit = ski == aki && !ski.is_empty();
        // Root detection #2: self-signed certificate (issuer == subject).
        // RFC 5280 §4.2.1.1: AKI MAY be omitted for self-signed certificates.
        let is_root_self_signed = certificate
            .subject_name()
            .to_der()
            .ok()
            .zip(certificate.issuer_name().to_der().ok())
            .is_some_and(|(subj, iss)| !subj.is_empty() && subj == iss);

        if is_root_explicit || is_root_self_signed {
            trace_certificate("Root found", certificate);
            if !sorted_chains.contains(certificate) {
                sorted_chains.insert(0, certificate.to_owned());
            }
            indexes_to_remove.push(index);
        } else if aki.is_empty() && ski.is_empty() {
            trace_certificate("No AKI nor SKI -> leaf found", certificate);
            if !sorted_chains.contains(certificate) {
                sorted_chains.push(certificate.to_owned());
            }
            indexes_to_remove.push(index);
        }
    }

    if sorted_chains.is_empty() {
        return Err(KmsError::Certificate(
            "No root authority found, cannot proceed full chain validation".to_owned(),
        ));
    }

    for &index in indexes_to_remove.iter().rev() {
        certificates_copy.remove(index);
    }

    trace!(
        "Root and possibly leaf removed from initial certificate list. Left: {}",
        certificates_copy.len()
    );
    // since certificates are not in the right order, we need to loop on the number of certificates - worst case
    for _ in 0..certificates.len() {
        if sorted_chains.len() == certificates.len() {
            trace!("All certificates have been sorted");
            break;
        }
        for certificate in &certificates_copy {
            if sorted_chains.len() == certificates.len() {
                trace!("All certificates have been sorted");
                break;
            }
            let (ski, aki) = get_certificate_identifiers(certificate);
            trace_certificate(
                "Trying to find the certificate position on the sorted list",
                certificate,
            );

            if sorted_chains.contains(certificate) {
                continue;
            }
            // The certificate goes right after its issuer's child, or right before its own issuer.
            let insertion =
                sorted_chains
                    .iter()
                    .enumerate()
                    .find_map(|(idx, sorted_certificate)| {
                        let (ski_2, aki_2) = get_certificate_identifiers(sorted_certificate);
                        if !aki.is_empty() && aki == ski_2 {
                            Some(idx + 1)
                        } else if !ski.is_empty() && ski == aki_2 {
                            Some(idx)
                        } else {
                            None
                        }
                    });
            if let Some(idx) = insertion {
                trace_certificate(&format!("Insert certificate at index: {idx}"), certificate);
                sorted_chains.insert(idx, certificate.to_owned());
                break;
            }
        }
    }

    if sorted_chains.len() != certificates.len() {
        return Err(KmsError::Certificate(
            "Failed to sort the certificates. Certificate chain incomplete?".to_owned(),
        ));
    }

    Ok(sorted_chains)
}

/// Verifies the signature of a chain of X509 certificates.
///
/// # Arguments
///
/// * `certificates` - A slice of X509 certificates representing the certificate chain.
///
/// # Returns
///
/// * `KResult<ValidityIndicator>` - Returns `Ok(ValidityIndicator::Valid)` if the certificate chain is valid,
///   otherwise returns an error of type `KmsError::Certificate`.
///
/// # Errors
///
/// This function will return an error in the following cases:
///
/// * If the certificate chain is empty.
/// * If there is an issue creating the X509 store builder.
/// * If there is an issue adding certificates to the store.
/// * If there is an issue building the store.
/// * If there is an issue creating the store context for verification.
/// * If the verification of the certificate chain fails.
/// * If the verification of individual certificates in the chain fails.
fn verify_chain_signature(certificates: &[X509]) -> KResult<ValidityIndicator> {
    trace!(
        "verify_chain_signature: entering: number of certificates: {}",
        certificates.len()
    );
    if certificates.is_empty() {
        return Err(KmsError::Certificate(
            "Certificate chain is empty".to_owned(),
        ));
    }

    // Create a new X509 store builder
    let mut builder = X509StoreBuilder::new()?;

    // Get leaf
    let leaf = certificates.last().ok_or_else(|| {
        KmsError::Certificate("Failed to get last element of the chain".to_owned())
    })?;

    // Add authorities to the store
    if certificates.len() == 1 {
        builder.add_cert(leaf.to_owned())?;
    } else {
        for certificate in certificates.iter().take(certificates.len() - 1) {
            builder.add_cert(certificate.to_owned())?;
        }
    }

    // Build the store
    let store = builder.build();

    // Create a store context for verification
    let mut context = X509StoreContext::new()?;
    let result = drain_error_queue(context.init(
        &store,
        leaf,
        Stack::new()?.as_ref(),
        openssl::x509::X509StoreContextRef::verify_cert,
    ))?;

    if !result {
        // Get the last error message from the context
        return Err(KmsError::Certificate(format!(
            "Result of the function verify_cert: {result:?}. Error message: {}",
            context.error()
        )));
    }

    // verify signatures in cascade
    let mut issuer_public_key = certificates
        .first()
        .ok_or_else(|| {
            KmsError::Certificate("Failed to get the first element of the chain".to_owned())
        })?
        .public_key()?;
    for cert in certificates {
        if !drain_error_queue(cert.verify(&issuer_public_key))? {
            return Err(KmsError::Certificate(format!(
                "Failed to verify the certificate: {:?}",
                cert.subject_name()
            )));
        }
        issuer_public_key = cert.public_key()?;
    }

    Ok(ValidityIndicator::Valid)
}

/// Maximum CRL body size accepted from a remote server (10 MiB).
///
/// Prevents unbounded memory allocation via a slow or large HTTP response.
/// Real-world CRLs are typically a few kilobytes to a few megabytes.
const CRL_MAX_RESPONSE_BYTES: usize = 10 * 1024 * 1024;

/// Maximum number of CRLs kept in [`CRL_CACHE`].
const CRL_CACHE_MAX_ENTRIES: usize = 256;

/// Maximum combined size of the CRLs kept in [`CRL_CACHE`] (64 MiB).
const CRL_CACHE_MAX_BYTES: usize = 64 * 1024 * 1024;

/// Maximum number of CRL downloads running at the same time.
const CRL_MAX_CONCURRENT_FETCHES: usize = 8;

/// Bounds the number of concurrent outbound CRL fetches.
static CRL_FETCH_PERMITS: LazyLock<tokio::sync::Semaphore> =
    LazyLock::new(|| tokio::sync::Semaphore::new(CRL_MAX_CONCURRENT_FETCHES));

/// Build the CRL cache: TTL [`CRL_CACHE_MAX_AGE`], at most [`CRL_CACHE_MAX_BYTES`] of CRL bytes.
///
/// Each entry weighs at least `CRL_CACHE_MAX_BYTES / CRL_CACHE_MAX_ENTRIES`, which keeps the
/// entry count under [`CRL_CACHE_MAX_ENTRIES`] inside the byte budget.
fn crl_cache() -> moka::future::Cache<String, (Vec<u8>, Instant)> {
    moka::future::Cache::builder()
        .max_capacity(u64::try_from(CRL_CACHE_MAX_BYTES).unwrap_or(u64::MAX))
        .weigher(|_uri: &String, (bytes, _fetched_at): &(Vec<u8>, Instant)| {
            u32::try_from(bytes.len().max(CRL_CACHE_MAX_BYTES / CRL_CACHE_MAX_ENTRIES))
                .unwrap_or(u32::MAX)
        })
        .time_to_live(CRL_CACHE_MAX_AGE)
        .build()
}

/// Download a CRL over HTTP(S): no redirects, 30 s total timeout, body capped at
/// [`CRL_MAX_RESPONSE_BYTES`] while streaming (a chunked response without `Content-Length`
/// cannot make the server buffer more), at most [`CRL_MAX_CONCURRENT_FETCHES`] in flight.
///
/// `pinned` is the `(host name, checked addresses)` pair the connection is restricted to.
async fn fetch_crl_http(
    uri: &str,
    proxy_params: Option<&ProxyParams>,
    pinned: Option<&(String, Vec<std::net::SocketAddr>)>,
) -> KResult<Vec<u8>> {
    let _permit = CRL_FETCH_PERMITS
        .acquire()
        .await
        .map_err(|e| KmsError::ServerError(format!("CRL fetch limiter is closed: {e}")))?;

    let mut client_builder = reqwest::Client::builder()
        // SECURITY (COSMIAN-2026-021): never follow redirects — a 3xx to an
        // internal address would bypass the URL validation.
        .redirect(reqwest::redirect::Policy::none())
        // Bound the total request time to prevent slowloris / resource exhaustion.
        .timeout(std::time::Duration::from_secs(30));

    if let Some((domain, addrs)) = pinned {
        client_builder = client_builder.resolve_to_addrs(domain, addrs);
    }

    if let Some(proxy_params) = proxy_params {
        let mut proxy = reqwest::Proxy::all(proxy_params.url.clone()).map_err(|e| {
            KmsError::Certificate(format!(
                "Failed to configure the HTTPS proxy for CRL fetch: {e}"
            ))
        })?;
        if let Some(username) = &proxy_params.basic_auth_username {
            proxy = proxy.basic_auth(
                username,
                proxy_params
                    .basic_auth_password
                    .as_deref()
                    .unwrap_or_default(),
            );
        } else if let Some(custom_auth_header) = &proxy_params.custom_auth_header {
            proxy = proxy.custom_http_auth(
                reqwest::header::HeaderValue::from_str(custom_auth_header).map_err(|e| {
                    KmsError::Certificate(format!(
                        "Failed to set custom HTTP auth header for CRL fetch: {e}"
                    ))
                })?,
            );
        }
        if !proxy_params.exclusion_list.is_empty() {
            proxy = proxy.no_proxy(reqwest::NoProxy::from_string(
                &proxy_params.exclusion_list.join(","),
            ));
        }
        client_builder = client_builder.proxy(proxy);
    }

    let mut response = client_builder
        .build()
        .map_err(|e| {
            KmsError::Certificate(format!("Failed to build reqwest client for CRL fetch: {e}"))
        })?
        .get(uri)
        .send()
        // IMPORTANT: use `?` (not `.map_err`) so that `From<reqwest::Error>`
        // converts network errors to `KmsError::ClientConnectionError`.
        // `verify_crls()` treats `ClientConnectionError` as a soft failure
        // (unreachable CRL DP) and `Certificate` as a hard failure.
        .await?;

    debug!(
        "CRL response received: uri={uri} status={}",
        response.status()
    );

    if !response.status().is_success() {
        // ServerError (not Certificate): a CRL that cannot be obtained (404 before the
        // first revocation, 5xx) is no evidence of revocation. `verify_crls` skips it
        // for `Import` (`skip_unobtainable_crls`) and fails closed for `Validate`.
        return Err(KmsError::ServerError(format!(
            "CRL at '{uri}' returned non-success status: {}",
            response.status()
        )));
    }

    // SECURITY (COSMIAN-2026-021): cap the body size to prevent memory exhaustion.
    // Use saturating conversion: on 32-bit targets a u64 > usize::MAX would overflow;
    // we treat that as "exceeds limit" which is correct.
    let content_length =
        usize::try_from(response.content_length().unwrap_or(0)).unwrap_or(usize::MAX);
    if content_length > CRL_MAX_RESPONSE_BYTES {
        return Err(KmsError::Certificate(format!(
            "CRL at '{uri}' reports Content-Length {content_length} which exceeds the \
             {CRL_MAX_RESPONSE_BYTES}-byte limit"
        )));
    }

    // Stream the body: a chunked response has no Content-Length, so the cap is enforced
    // while reading and the connection is dropped as soon as it is exceeded.
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|e| KmsError::Certificate(format!("Error reading CRL body from '{uri}': {e}")))?
    {
        if body.len().saturating_add(chunk.len()) > CRL_MAX_RESPONSE_BYTES {
            return Err(KmsError::Certificate(format!(
                "CRL body from '{uri}' exceeds the {CRL_MAX_RESPONSE_BYTES}-byte limit"
            )));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// Retrieves Certificate Revocation List (CRL) bytes from a list of URIs.
///
/// In production, only `http://` and `https://` URIs are fetched. All other URI
/// types (bare filesystem paths, LDAP, FTP, …) are rejected to prevent
/// Server-Side Request Forgery (COSMIAN-2026-021).
///
/// When the `insecure` feature is enabled (or in `#[cfg(test)]` builds),
/// `file://` URIs are additionally permitted so that integration tests and
/// air-gapped test environments can load local CRL fixtures without an HTTP
/// server. **Never enable the `insecure` feature in production.**
///
/// URLs that begin with `kms_public_url` (the server's own base URL) are
/// exempted from the SSRF host check: the KMS server may legitimately fetch
/// its own auto-generated CRL endpoint.
///
/// Each HTTP(S) URL is validated against [`validate_crl_url`] before any
/// network I/O: private/loopback/link-local IP ranges and internal hostnames
/// are rejected unless covered by the `kms_public_url` exemption above.
/// HTTP redirects are never followed. Responses are capped at
/// [`CRL_MAX_RESPONSE_BYTES`] and the request times out after 30 seconds.
///
/// Successfully fetched CRLs are cached in [`CRL_CACHE`] to avoid
/// redundant network round-trips within the same server process.
///
/// # Errors
///
/// Returns [`KmsError::Certificate`] if:
/// - A URI uses a non-HTTP(S) scheme or is a bare filesystem path (production).
/// - The URL targets a private, loopback, link-local, or internal hostname
///   (and is not the server's own URL).
/// - The HTTP request fails or times out.
/// - The response body exceeds [`CRL_MAX_RESPONSE_BYTES`].
///
/// Returns [`KmsError::ServerError`] if the server answers with a non-2xx status or the body
/// cannot be read: no CRL could be obtained, which is not evidence of revocation.
async fn get_crl_bytes(
    uri_list: Vec<String>,
    proxy_params: Option<&ProxyParams>,
    kms_public_url: Option<&str>,
) -> KResult<HashMap<String, Vec<u8>>> {
    trace!("get_crl_bytes: entering: uri_list: {uri_list:?}");

    let mut result = HashMap::new();

    for uri in uri_list {
        // SECURITY (COSMIAN-2026-021): when the `insecure` feature is enabled (or
        // in unit-test builds), `file://` URIs are resolved locally so that test
        // environments can load CRL fixtures without an HTTP server.
        // In standard production builds this branch is compiled out entirely.
        #[cfg(any(test, feature = "insecure"))]
        if uri.starts_with("file://") {
            let parsed = url::Url::parse(&uri).map_err(|e| {
                KmsError::Certificate(format!("Invalid file:// CRL URI '{uri}': {e}"))
            })?;
            let path_buf = parsed.to_file_path().map_err(|()| {
                KmsError::Certificate(format!("Cannot convert file:// URI to path: {uri}"))
            })?;
            let crl_bytes = std::fs::read(&path_buf).map_err(|e| {
                KmsError::Certificate(format!(
                    "Failed to read CRL from file '{}': {e}",
                    path_buf.display()
                ))
            })?;
            result.insert(uri, crl_bytes);
            continue;
        }

        // SECURITY (COSMIAN-2026-021): reject every non-HTTP(S) URI in production.
        // This covers bare filesystem paths, file:// (production), LDAP, FTP, etc.
        if !uri.starts_with("http://") && !uri.starts_with("https://") {
            if let Ok(parsed) = url::Url::parse(&uri) {
                return Err(KmsError::Certificate(format!(
                    "CRL Distribution Point URI scheme '{}' is not permitted; \
                     only http and https are accepted",
                    parsed.scheme()
                )));
            }
            // Bare filesystem path (not a valid URL at all).
            return Err(KmsError::Certificate(format!(
                "CRL Distribution Point value '{uri}' is not a valid URL; \
                 filesystem paths are not accepted"
            )));
        }

        // SECURITY (COSMIAN-2026-021): validate the URL against SSRF targets
        // (private IPs, loopback, link-local, internal hostnames) before any
        // network I/O.
        // Exemption: URLs that begin with the server's own public URL are trusted —
        // the KMS may legitimately fetch its own auto-generated CRL endpoint
        // (`/public/certificates/{id}/crl`), which may resolve to localhost in
        // development and test environments.
        let is_own_url = kms_public_url.is_some_and(|base| is_own_public_url(&uri, base));
        if !is_own_url {
            validate_crl_url(&uri)?;
        }

        // Do not hold the cache lock across the network fetch below: a slow or
        // tarpitting distribution point would otherwise block every CRL check.
        let cached = CRL_CACHE.get(&uri).await;
        if let Some((crl_bytes, fetched_at)) = cached {
            if cached_crl_is_usable(&crl_bytes, fetched_at, &uri) {
                debug!("CRL cache hit: {uri}");
                result.insert(uri, crl_bytes);
                continue;
            }
            debug!("CRL cache entry stale, refetching: {uri}");
        }

        // SECURITY (F-032): a public-looking host name may resolve to an internal address.
        // Resolve it here, reject any blocked address, and pin the connection to exactly the
        // checked addresses so the HTTP client cannot re-resolve to a different answer.
        // With a proxy the proxy resolves the name itself; that residual risk is documented.
        let pinned = if is_own_url {
            None
        } else {
            let parsed = url::Url::parse(&uri).map_err(|e| {
                KmsError::Certificate(format!("Invalid CRL Distribution Point URL: {e}"))
            })?;
            let addrs = resolve_crl_host(&parsed).await?;
            validate_resolved_addrs(&addrs)?;
            match parsed.host() {
                Some(url::Host::Domain(domain)) => Some((domain.to_owned(), addrs)),
                _ => None,
            }
        };

        let crl_bytes = fetch_crl_http(&uri, proxy_params, pinned.as_ref()).await?;

        // Only well-formed CRLs enter the cache. Signatures are verified on every use in
        // `verify_crls`, so caching parsed-but-unverified bytes bypasses nothing.
        X509Crl::from_pem(&crl_bytes)
            .or_else(|_| X509Crl::from_der(&crl_bytes))
            .map_err(|e| {
                KmsError::Certificate(format!(
                    "CRL fetched from '{uri}' is neither a valid PEM nor DER CRL: {e}"
                ))
            })?;
        debug!("CRL fetched: uri={uri} size={}", crl_bytes.len());
        CRL_CACHE
            .insert(uri.clone(), (crl_bytes.clone(), Instant::now()))
            .await;
        result.insert(uri, crl_bytes);
    }

    debug!(
        "get_crl_bytes: exiting in success with {} CRLs",
        result.len()
    );
    Ok(result)
}

/// Verifies the Certificate Revocation Lists (CRLs) for a given list of certificates.
///
/// This function iterates over the provided certificates and performs the following checks:
/// 1. For each certificate, if it is not the first one, it checks if the certificate is present in the parent CRLs.
/// 2. If the certificate has CRL distribution points, it fetches the CRLs from the specified URIs and verifies them.
///
/// # Arguments
///
/// * `certificates` - A vector of `X509` certificates to be verified.
/// * `proxy_params` / `kms_public_url` - outbound proxy and the server's own public URL.
/// * `skip_unobtainable_crls` - When `true`, a CRL that the distribution point cannot serve
///   (HTTP non-2xx, unreadable body) is skipped with a warning, like an unreachable one, so
///   that the remaining certificates of the chain are still checked (used by `Import`).
///   When `false` it is an error (used by `Validate`: fail closed).
///
/// # Returns
///
/// * `KResult<CrlVerdict>` - [`CrlVerdict::Revoked`] when a CRL lists a certificate,
///   [`CrlVerdict::NotRevoked`] when every certificate is absent from the CRLs.
///
/// # Errors
///
/// Any failure to obtain or validate a CRL (fetch, parse, freshness, signature, blocked
/// distribution point) is an `Err`: it says nothing about the certificate's revocation status,
/// so callers must not treat it as evidence of revocation.
pub(crate) async fn verify_crls(
    certificates: Vec<X509>,
    proxy_params: Option<&ProxyParams>,
    kms_public_url: Option<&str>,
    skip_unobtainable_crls: bool,
) -> KResult<CrlVerdict> {
    let mut current_crls: HashMap<String, Vec<u8>> = HashMap::new();

    for (idx, certificate) in certificates.iter().enumerate() {
        debug!(
            "[{idx}] Verifying certificate: subject: {:?}",
            certificate.subject_name()
        );

        // Test if certificate is in parent CRLs
        //
        if idx > 0 {
            for (crl_path, crl_value) in &current_crls {
                let crl = X509Crl::from_pem(crl_value.as_slice())
                    .or_else(|_| X509Crl::from_der(crl_value.as_slice()))?;
                trace!("CRL deserialized OK: {crl_path}");

                // RFC 5280 §6.3 step (a)(1)(ii): reject expired CRLs.
                check_crl_freshness(&crl, crl_path)?;

                let res = crl_status_to_validity_indicator(&crl.get_by_cert(certificate));
                debug!("Parent CRL verification: revocation status: {res:?}");
                if res == ValidityIndicator::Invalid {
                    return Ok(CrlVerdict::Revoked);
                }
            }
        }
        // RFC 9608 §4: skip CRL checks for certificates that carry id-ce-noRevAvail.
        // The extension signals that no revocation information is available; a
        // relying party MUST NOT reject the certificate for lack of a CRL/OCSP response.
        // RFC 9608 §3: noRevAvail combined with a CA, CRL DP, Freshest CRL or OCSP AIA
        // makes the certificate invalid.
        if let Some(conflict) = rfc9608::conflicting_extension(certificate) {
            return Err(KmsError::Certificate(format!(
                "certificate carries id-ce-noRevAvail together with {conflict} (RFC 9608 §3)"
            )));
        }
        if rfc9608::has_extension(certificate) {
            debug!("[{idx}] Certificate carries id-ce-noRevAvail (RFC 9608): skipping CRL check");
            continue;
        }

        if let Some(crl_dp) = certificate.crl_distribution_points() {
            let crl_size = crl_dp.len();
            let mut uri_list = Vec::with_capacity(crl_size);
            for i in 0..crl_size {
                if let Some(fullname) = crl_dp
                    .get(i)
                    .and_then(DistPointRef::distpoint)
                    .and_then(DistPointNameRef::fullname)
                {
                    for j in 0..fullname.len() {
                        if let Some(crl_uri) = fullname.get(j).and_then(GeneralNameRef::uri)
                            && !uri_list.contains(&crl_uri.to_owned())
                        {
                            uri_list.push(crl_uri.to_owned());
                            trace!("Found CRL URI: {crl_uri}");
                        }
                    }
                }
            }

            // RFC 5280 §6.3: if the CRL distribution point is unreachable
            // (network error, DNS failure), the revocation status cannot be
            // determined.  Treat this as a soft failure — warn and skip the
            // revocation check for this certificate.  Hard errors (expired CRL,
            // bad signature, explicit revocation) still propagate.
            match get_crl_bytes(uri_list, proxy_params, kms_public_url).await {
                Ok(crls) => {
                    current_crls = crls;
                }
                Err(KmsError::ClientConnectionError(ref e)) => {
                    warn!(
                        "[{idx}] CRL distribution point unreachable for '{:?}', skipping \
                         revocation check: {e}",
                        certificate.subject_name()
                    );
                    current_crls = HashMap::new();
                    continue;
                }
                Err(KmsError::ServerError(ref e)) if skip_unobtainable_crls => {
                    warn!(
                        "[{idx}] CRL not obtainable for '{:?}', skipping revocation check: {e}",
                        certificate.subject_name()
                    );
                    current_crls = HashMap::new();
                    continue;
                }
                Err(e) => return Err(e),
            }

            // Test if certificate is in current CRLs
            //
            for (crl_path, crl_value) in &current_crls {
                // Verifying that the CRL is properly signed by its issuer
                let crl = X509Crl::from_pem(crl_value.as_slice())
                    .or_else(|_| X509Crl::from_der(crl_value.as_slice()))?;
                trace!("CRL deserialized OK: {crl_path}");

                // RFC 5280 §6.3 step (a)(1)(ii): reject expired CRLs.
                check_crl_freshness(&crl, crl_path)?;

                // RFC 5280 §6.3 step (f): verify CRL signature.
                //
                // For HTTP(S)-fetched CRLs, an unverifiable signature is a hard error:
                // a MITM could substitute a forged CRL that omits revoked entries.
                //
                // For file:// and filesystem-path CRLs (local, OS-controlled delivery),
                // signature verification failure is a warning only — the file path itself
                // is already trusted at the OS level.
                let crl_issuer = crl.issuer_name();
                let crl_issuer_der = crl_issuer.to_der()?;
                let mut verified = false;
                for cand in certificates.iter().take(idx + 1) {
                    // Propagate DER encoding failures rather than silently skipping
                    // the issuer match (which would leave `verified = false` and reject
                    // a valid CRL as unverified).
                    let cand_subject_der = cand.subject_name().to_der().map_err(|e| {
                        KmsError::Certificate(format!(
                            "Failed to DER-encode candidate subject name for CRL issuer match: {e}"
                        ))
                    })?;
                    if cand_subject_der.as_slice() == crl_issuer_der.as_slice() {
                        let key = cand.public_key()?;
                        if drain_error_queue(crl.verify(&key))? {
                            verified = true;
                            break;
                        }
                    }
                }
                if !verified {
                    let is_http =
                        crl_path.starts_with("http://") || crl_path.starts_with("https://");
                    if is_http {
                        // Use ServerError (not Certificate) so that import.rs treats this as
                        // a soft infrastructure failure (→ Active) rather than evidence of
                        // revocation (→ Compromised). The Validate operation propagates the
                        // error to the caller regardless of error type.
                        return Err(KmsError::ServerError(format!(
                            "CRL signature verification failed for HTTP CRL '{crl_path}'; \
                             issuer: {crl_issuer:?}. Rejecting to prevent forged-CRL attack."
                        )));
                    }
                    warn!(
                        "CRL signature could not be verified against chain issuers; \
                         issuer: {crl_issuer:?}, path: {crl_path}. \
                         Continuing (trusted local delivery)."
                    );
                }

                let res = crl_status_to_validity_indicator(&crl.get_by_cert(certificate));
                debug!("Revocation status: result: {res:?}");
                if res == ValidityIndicator::Invalid {
                    return Ok(CrlVerdict::Revoked);
                }
            }
        }
    }
    trace!("verify_crls: exiting in success");
    Ok(CrlVerdict::NotRevoked)
}

// If fetching a certificate fails, the method reports the first error happening.
// Otherwise it returns a vector of (DER bytes, internal KMS lifecycle state) pairs.
async fn certificates_by_uid(
    unique_identifiers: Vec<UniqueIdentifier>,
    kms: &KMS,
    user: &UserId,
) -> KResult<Vec<(Vec<u8>, State)>> {
    for uid in &unique_identifiers {
        debug!("{} identifiers", uid);
    }
    let mut results = Vec::new();
    for unique_identifier in &unique_identifiers {
        let handle = ObjectHandle::try_from(unique_identifier)?;
        let result = Box::pin(certificate_by_uid(handle, kms, user)).await?;
        results.push(result);
    }
    Ok(results)
}

// Fetches a certificate and its current internal KMS lifecycle state.
// If it fails, returns the according error.
async fn certificate_by_uid(
    handle: ObjectHandle<'_>,
    kms: &KMS,
    user: &UserId,
) -> KResult<(Vec<u8>, State)> {
    let uid_owm = Box::pin(retrieve_object_for_operation(
        handle,
        KmipOperation::Validate,
        kms,
        user,
    ))
    .await?;

    if let Object::Certificate(Certificate {
        certificate_type: _,
        certificate_value,
    }) = uid_owm.object()
    {
        Ok((certificate_value.clone(), uid_owm.state()))
    } else {
        Err(KmsError::Kmip21Error(
            ErrorReason::Invalid_Object_Type,
            format!(
                "Validate: requested a Certificate Object, got a {}",
                uid_owm.object().object_type()
            ),
        ))
    }
}

/// Tag each raw DER-encoded certificate with its internal KMS lifecycle state, when
/// the KMS happens to already track a certificate object with identical DER bytes
/// **and** the calling user is permitted to `Validate` that specific object.
///
/// Unlike UID-supplied certificates (whose state is authoritatively known — it is
/// the very object being referenced), raw bytes carry no direct KMS reference. This
/// performs a best-effort exact-byte match ([`Database::find_certificate_state_by_der`])
/// so that a chain built entirely from raw bytes can still benefit from the internal
/// revocation check in [`check_internal_certificate_states`] whenever the supplied
/// certificate happens to be one the KMS already has a record for.
///
/// The match is then re-checked through the same ownership/Grant permission check the
/// UID path relies on ([`user_has_permission`]): a caller who does not own (and has no
/// Grant on) the matched object learns nothing beyond what the byte match itself
/// already implies (that they possess a copy of some certificate's bytes) — they
/// cannot use this path to probe another tenant's internal lifecycle state
/// (Active/Compromised/Deactivated/…) for a certificate they have no access to. A
/// certificate with no matching KMS record, or no record the caller may access, is
/// tagged `None` and only checked via [`verify_crls`], exactly as an externally-issued
/// certificate unknown to this KMS would be.
///
/// Deliberately uses [`user_has_permission`] directly rather than
/// [`retrieve_object_for_operation`]: the latter also gates retrieval on
/// state-vs-operation compatibility (e.g. `Validate` is not a permitted operation on a
/// `Compromised` object), which is the right behavior for a client-facing UID lookup
/// but would defeat the very purpose of this internal helper — even the object's own
/// owner must still be able to have their raw-bytes chain flagged as containing a
/// compromised certificate.
async fn tag_raw_certificates_with_state(
    certificates: Vec<Certificate>,
    kms: &KMS,
    user: &UserId,
) -> KResult<TaggedCertificates> {
    let mut tagged = Vec::with_capacity(certificates.len());
    for Certificate {
        certificate_value: der_bytes,
        ..
    } in certificates
    {
        let found_uid = Box::pin(
            kms.database
                .find_certificate_state_by_der(&der_bytes, kms.vendor_id()),
        )
        .await
        .context("find_certificate_state_by_der")?
        .map(|(uid, _state)| uid);

        let state = match found_uid {
            Some(uid) => {
                if let Some(owm) = kms.database.retrieve_object_arc(&uid).await? {
                    if user_has_permission(user, Some(&owm), &KmipOperation::Validate, kms).await? {
                        Some(owm.state())
                    } else {
                        None
                    }
                } else {
                    None
                }
            }
            None => None,
        };
        tagged.push((der_bytes, state));
    }
    Ok(tagged)
}

/// Verify that every certificate in the chain the KMS holds a record for is
/// currently `Active` or `PreActive`.
///
/// This is what lets [`validate_operation`] detect a compromised (or merely
/// deactivated/destroyed) certificate **anywhere in the supplied chain** — including
/// a self-signed root CA, which has no CRL Distribution Point of its own and whose
/// own revocation is therefore otherwise invisible to [`verify_crls`]. `Validate`
/// returns a single result for the whole chain, so any certificate that fails this
/// check makes the entire chain `Invalid`; since the chain is walked root-first and
/// this returns on the first offending certificate, an invalid ancestor's
/// descendants are never independently "rescued" by an otherwise-clean CRL check.
///
/// Certificates with no known KMS record (no entry in `state_by_der`) are not
/// checked here — genuinely external certificates rely solely on the signature,
/// date, and CRL checks already performed elsewhere in [`validate_operation`].
///
/// # Errors
/// Returns [`KmsError::Certificate`] naming the first non-Active certificate found,
/// and if DER re-encoding of a certificate fails (should not happen for a
/// successfully-parsed [`X509`]).
fn check_internal_certificate_states(
    certificates: &[X509],
    state_by_digest: &HashMap<[u8; 32], State>,
) -> KResult<()> {
    for certificate in certificates {
        let der = certificate
            .to_der()
            .map_err(|e| KmsError::Certificate(format!("Failed to DER-encode certificate: {e}")))?;
        let digest = openssl::sha::sha256(&der);
        let Some(state) = state_by_digest.get(&digest) else {
            continue;
        };
        if !matches!(state, State::Active | State::PreActive) {
            return Err(KmsError::Certificate(format!(
                "Certificate chain is invalid: a certificate in the chain (subject: {:?}) has \
                 been revoked (internal KMS state: {state:?}, expected Active or PreActive)",
                certificate.subject_name()
            )));
        }
    }
    Ok(())
}

fn validate_chain_date(certificates: &[X509], date: Option<&str>) -> KResult<ValidityIndicator> {
    let current_date = date.map_or_else(|| Asn1Time::days_from_now(0), Asn1Time::from_str)?;
    certificates
        .iter()
        .try_fold(ValidityIndicator::Valid, |acc, certificate| {
            let validation = validate_date(certificate, &current_date);
            if validation == ValidityIndicator::Invalid {
                Err(KmsError::Certificate(format!(
                    "According to this date ({date:?}), the following certificate will be invalid \
                     {:?}",
                    certificate.subject_name()
                )))
            } else {
                Ok(acc.and(validation))
            }
        })
}

fn validate_date(certificate: &X509, date: &Asn1Time) -> ValidityIndicator {
    let now = date.as_ref();
    let (start, stop) = (certificate.not_before(), certificate.not_after());
    if start <= now && now <= stop {
        ValidityIndicator::Valid
    } else {
        ValidityIndicator::Invalid
    }
}

const fn crl_status_to_validity_indicator(status: &CrlStatus) -> ValidityIndicator {
    match status {
        CrlStatus::NotRevoked => ValidityIndicator::Valid,
        CrlStatus::RemoveFromCrl(_) | CrlStatus::Revoked(_) => ValidityIndicator::Invalid,
    }
}

/// Check that a CRL has not passed its `nextUpdate` time (RFC 5280 §6.3 step (a)(1)(ii)).
///
/// Returns an error if the CRL is expired. A CRL whose `nextUpdate` field is absent
/// (non-conformant) is treated as expired per the RFC 5280 MUST requirement.
fn check_crl_freshness(crl: &X509Crl, crl_path: &str) -> KResult<()> {
    let now = Asn1Time::days_from_now(0).map_err(|e| {
        // Use ServerError (not Certificate) so that `import.rs` treats this as
        // a soft infrastructure failure rather than as evidence of revocation.
        KmsError::ServerError(format!(
            "Failed to get current time for CRL freshness check: {e}"
        ))
    })?;

    let next_update = crl.next_update().ok_or_else(|| {
        // Missing nextUpdate — RFC 5280 §5.1.2.5 requires the field; treat as
        // infrastructure problem, not a revocation signal.
        KmsError::ServerError(format!(
            "CRL '{crl_path}' has no nextUpdate field; treating as expired (RFC 5280 §6.3)"
        ))
    })?;

    // `next_update < now` → the CRL is past its validity period.
    // Return ServerError (not Certificate) so that import.rs treats this as
    // "CRL infrastructure unavailable / stale" (soft fail → keep Active state)
    // rather than "certificate is revoked" (hard fail → Compromised state).
    // The Validate operation returns the error to the caller regardless of type.
    if next_update < now {
        return Err(KmsError::ServerError(format!(
            "CRL '{crl_path}' is expired (nextUpdate is in the past). \
             Regenerate the CRL and retry validation (RFC 5280 §6.3)."
        )));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    use super::*;
    use crate::{
        core::certificate::validate_crl_url,
        tests::x509_fixtures::{
            assert_error_queue_empty, certificate, clear_error_queue, p256_key, rsa_key,
            with_bad_signature,
        },
    };

    // ── validate_crl_url unit tests ─────────────────────────────────────────────

    /// SR-CRL-01: loopback IPv4 addresses must be rejected (COSMIAN-2026-021).
    #[test]
    fn sr_crl_01_loopback_ipv4_blocked() {
        let err = validate_crl_url("http://127.0.0.1:8765/crl").unwrap_err();
        assert!(
            err.to_string().contains("loopback") || err.to_string().contains("private"),
            "Expected loopback/private error, got: {err}"
        );
    }

    /// SR-CRL-02: private RFC-1918 IPv4 addresses must be rejected.
    #[test]
    fn sr_crl_02_private_ipv4_blocked() {
        for url in &[
            "http://10.0.0.1/crl",
            "http://172.16.0.1/crl",
            "http://192.168.1.1/crl",
        ] {
            let err = validate_crl_url(url).unwrap_err();
            assert!(
                err.to_string().contains("private") || err.to_string().contains("loopback"),
                "Expected private-IP error for {url}, got: {err}"
            );
        }
    }

    /// SR-CRL-03: cloud metadata IP (169.254.169.254) must be rejected as link-local.
    #[test]
    fn sr_crl_03_link_local_metadata_ip_blocked() {
        let err = validate_crl_url("http://169.254.169.254/latest/meta-data/").unwrap_err();
        assert!(
            err.to_string().contains("link-local")
                || err.to_string().contains("loopback")
                || err.to_string().contains("private"),
            "Expected link-local/private error, got: {err}"
        );
    }

    /// SR-CRL-04: well-known internal hostnames must be rejected.
    #[test]
    fn sr_crl_04_internal_hostnames_blocked() {
        for url in &[
            "http://localhost/crl",
            "http://metadata.google.internal/crl",
            "http://kms.svc.cluster.local/crl",
            "http://vault.internal/crl",
        ] {
            let err = validate_crl_url(url).unwrap_err();
            assert!(
                err.to_string().contains("internal"),
                "Expected internal-hostname error for {url}, got: {err}"
            );
        }
    }

    /// SR-CRL-05: non-HTTP(S) schemes must be rejected.
    #[test]
    fn sr_crl_05_non_http_scheme_blocked() {
        for url in &[
            "ftp://crl.example.com/crl.der",
            "ldap://crl.example.com/crl",
        ] {
            let err = validate_crl_url(url).unwrap_err();
            assert!(
                err.to_string().contains("scheme"),
                "Expected scheme error for {url}, got: {err}"
            );
        }
    }

    /// SR-CRL-06: public HTTP and HTTPS URLs must pass validation.
    #[test]
    fn sr_crl_06_public_urls_allowed() {
        for url in &[
            "http://crl.example.com/crl.der",
            "https://pki.example.com/crl/intermediate.crl",
        ] {
            validate_crl_url(url).unwrap_or_else(|e| panic!("Expected Ok for {url}, got: {e}"));
        }
    }

    /// SR-CRL-11: IPv6 loopback (`::1`) must be rejected. Regression test for
    /// COSMIAN-2026-021's IPv6 gap: `Url::host_str()` returns bracketed IPv6
    /// hosts (`"[::1]"`), which previously failed to parse as `IpAddr` and
    /// silently bypassed every IP-literal check.
    #[test]
    fn sr_crl_11_loopback_ipv6_blocked() {
        let err = validate_crl_url("http://[::1]/crl").unwrap_err();
        assert!(
            err.to_string().contains("loopback") || err.to_string().contains("private"),
            "Expected loopback/private error, got: {err}"
        );
    }

    /// SR-CRL-12: IPv6 unique-local addresses (`fc00::/7`, RFC 4193 — the
    /// IPv6 equivalent of RFC-1918 private space) must be rejected.
    #[test]
    fn sr_crl_12_unique_local_ipv6_blocked() {
        let err = validate_crl_url("http://[fc00::1]/crl").unwrap_err();
        assert!(
            err.to_string().contains("private") || err.to_string().contains("loopback"),
            "Expected private-IP error, got: {err}"
        );
    }

    /// SR-CRL-13: IPv6 link-local addresses (`fe80::/10`) must be rejected.
    #[test]
    fn sr_crl_13_link_local_ipv6_blocked() {
        let err = validate_crl_url("http://[fe80::1]/crl").unwrap_err();
        assert!(
            err.to_string().contains("link-local")
                || err.to_string().contains("loopback")
                || err.to_string().contains("private"),
            "Expected link-local/private error, got: {err}"
        );
    }

    /// SR-CRL-14: the IPv6 unspecified address (`::`) must be rejected.
    #[test]
    fn sr_crl_14_unspecified_ipv6_blocked() {
        let err = validate_crl_url("http://[::]/crl").unwrap_err();
        assert!(
            err.to_string().contains("loopback") || err.to_string().contains("private"),
            "Expected loopback/private error, got: {err}"
        );
    }

    /// SR-CRL-15: IPv4-mapped IPv6 addresses (`::ffff:0:0/96`, RFC 4291) must
    /// be unwrapped and the embedded IPv4 address checked, so cloud-metadata
    /// and loopback/private targets cannot be reached via this encoding.
    #[test]
    fn sr_crl_15_ipv4_mapped_ipv6_blocked() {
        for url in &[
            "http://[::ffff:127.0.0.1]/crl",
            "http://[::ffff:10.0.0.1]/crl",
            "http://[::ffff:169.254.169.254]/latest/meta-data/",
        ] {
            let err = validate_crl_url(url).unwrap_err();
            assert!(
                err.to_string().contains("loopback")
                    || err.to_string().contains("private")
                    || err.to_string().contains("link-local"),
                "Expected loopback/private/link-local error for {url}, got: {err}"
            );
        }
    }

    /// SR-CRL-16: legitimate public IPv6 URLs must pass validation.
    #[test]
    fn sr_crl_16_public_ipv6_allowed() {
        validate_crl_url("http://[2001:4860:4860::8888]/crl")
            .unwrap_or_else(|e| panic!("Expected Ok for public IPv6 URL, got: {e}"));
    }

    // ── get_crl_bytes integration tests ────────────────────────────────────────

    /// Spawn a one-shot HTTP server that answers the first request with `response` (raw HTTP).
    async fn one_shot_server(response: String) -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = vec![0_u8; 4096];
            drop(stream.read(&mut buf).await);
            drop(stream.write_all(response.as_bytes()).await);
        });
        port
    }

    /// Spawn a one-shot HTTP server that immediately returns a 307 redirect.
    async fn one_shot_redirect_server(redirect_to: String) -> u16 {
        one_shot_server(format!(
            "HTTP/1.1 307 Temporary Redirect\r\nLocation: {redirect_to}\r\n\
             Content-Length: 0\r\nConnection: close\r\n\r\n"
        ))
        .await
    }

    /// SR-CRL-07: a 307 redirect to a loopback address must NOT be followed.
    ///
    /// The CRL-fetch client is configured with `Policy::none()` so the redirect
    /// response is returned as-is (non-2xx), preventing the KMS server from
    /// acting as an open relay to the redirected target (COSMIAN-2026-021).
    #[actix_web::test]
    async fn sr_crl_07_redirect_not_followed() {
        // "attacker-controlled" target — must never receive a request.
        let attacker_port = {
            let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            l.local_addr().unwrap().port()
            // l dropped here; port is still reserved for binding by the test
        };
        let attacker_url = format!("http://127.0.0.1:{attacker_port}/secret");

        // Redirecting server.
        let redirect_port = one_shot_redirect_server(attacker_url.clone()).await;
        let crl_url = format!("http://127.0.0.1:{redirect_port}/crl.der");

        let err = get_crl_bytes(vec![crl_url], None, None).await.unwrap_err();

        // The 307 response is non-2xx, or the URL itself is blocked by SSRF
        // validation before the network call — either way get_crl_bytes must
        // return an error, not silently follow the redirect.
        assert!(
            !err.to_string().is_empty(),
            "Expected an error when CRL server returns 307, got Ok"
        );
        // Any of these mean the redirect was not followed to the attacker target:
        // – SSRF-block error (loopback/private IP rejected before network I/O), OR
        // – non-2xx status error (redirect returned as-is, not followed).
        let msg = err.to_string();
        assert!(
            msg.contains("non-success")
                || msg.contains("307")
                || msg.contains("status")
                || msg.contains("loopback")
                || msg.contains("private")
                || msg.contains("link-local"),
            "Expected SSRF-block or non-2xx status error, got: {msg}"
        );
    }

    /// SR-CRL-08: bare filesystem paths must be rejected in production code.
    #[actix_web::test]
    async fn sr_crl_08_bare_path_blocked() {
        let err = get_crl_bytes(vec!["/etc/passwd".to_owned()], None, None)
            .await
            .unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("not a valid URL") || msg.contains("filesystem"),
            "Expected filesystem-path error, got: {msg}"
        );
    }

    /// SR-CRL-09: a loopback URL must be rejected before any network I/O.
    #[actix_web::test]
    async fn sr_crl_09_loopback_url_blocked() {
        let err = get_crl_bytes(vec!["http://127.0.0.1:9999/crl".to_owned()], None, None)
            .await
            .unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("loopback") || msg.contains("private"),
            "Expected SSRF-block error, got: {msg}"
        );
    }

    /// SR-CRL-10: `file://` URIs are permitted in test builds and resolve to disk.
    ///
    /// Creates a self-contained temp file so this test works in all CI
    /// environments regardless of whether the `test_data` submodule is present.
    #[actix_web::test]
    async fn sr_crl_10_file_uri_allowed_in_tests() {
        use std::io::Write as _;

        // Write sentinel bytes to a temp file — content does not need to be a
        // valid CRL; `get_crl_bytes` only performs I/O, not parsing.
        let mut tmp =
            tempfile::NamedTempFile::new().expect("failed to create temp file for SR-CRL-10");
        let sentinel: &[u8] = b"SR-CRL-10-sentinel";
        tmp.write_all(sentinel)
            .expect("failed to write sentinel bytes");
        tmp.flush().expect("failed to flush temp file");

        // Build the canonical file URI (three slashes: scheme + empty authority +
        // absolute path). On Windows, `tmp.path()` has no leading `/` and uses
        // `\` separators (`C:\Users\...`); normalize to forward slashes so the
        // result is a well-formed `file://` URI on every platform (backslashes
        // are not valid path separators in a URI, even though some parsers are
        // lenient about it in this particular two-slash form).
        #[cfg(windows)]
        let uri = format!(
            "file:///{}",
            tmp.path().to_string_lossy().replace('\\', "/")
        );
        #[cfg(not(windows))]
        let uri = format!("file://{}", tmp.path().display());

        let result = get_crl_bytes(vec![uri.clone()], None, None)
            .await
            .expect("file:// CRL should succeed in test builds");

        assert!(
            result.contains_key(&uri),
            "Result map must contain the file:// URI as key"
        );
        assert_eq!(
            result[&uri], sentinel,
            "Returned bytes must match the sentinel written to the temp file"
        );
    }

    /// F-025: a chunked response (no `Content-Length`) larger than the cap is cut off while
    /// streaming: the call fails and the server sees the connection close before the end.
    #[actix_web::test]
    async fn sr_crl_17_chunked_body_over_cap_is_aborted() {
        const TOTAL_CHUNKS: usize = 64;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = vec![0_u8; 4096];
            drop(stream.read(&mut buf).await);
            drop(
                stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\
                          Connection: close\r\n\r\n",
                    )
                    .await,
            );
            let chunk = vec![b'A'; 1024 * 1024];
            for sent in 0..TOTAL_CHUNKS {
                let header = format!("{:x}\r\n", chunk.len());
                if stream.write_all(header.as_bytes()).await.is_err()
                    || stream.write_all(&chunk).await.is_err()
                    || stream.write_all(b"\r\n").await.is_err()
                {
                    return sent;
                }
            }
            TOTAL_CHUNKS
        });

        // The server's own URL is exempt from the SSRF check, which allows a loopback mock.
        let base = format!("http://127.0.0.1:{port}");
        let err = get_crl_bytes(vec![format!("{base}/crl.der")], None, Some(&base))
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("exceeds the"),
            "Expected a body-cap error, got: {err}"
        );
        let sent = tokio::time::timeout(std::time::Duration::from_secs(10), server)
            .await
            .expect("mock server did not notice the closed connection")
            .unwrap();
        assert!(
            sent < TOTAL_CHUNKS,
            "server streamed the whole {TOTAL_CHUNKS} MiB body: the client did not stop reading"
        );
    }

    /// F-025: a response that is not a parseable CRL is rejected and never cached.
    #[actix_web::test]
    async fn sr_crl_18_non_crl_body_is_not_cached() {
        let port = one_shot_server(
            "HTTP/1.1 200 OK\r\nContent-Length: 12\r\nConnection: close\r\n\r\nnot a CRL!!!"
                .to_owned(),
        )
        .await;
        let base = format!("http://127.0.0.1:{port}");
        let url = format!("{base}/crl.der");
        let err = get_crl_bytes(vec![url.clone()], None, Some(&base))
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("neither a valid PEM nor DER CRL"),
            "Expected a parse error, got: {err}"
        );
        assert!(!CRL_CACHE.contains_key(&url));
    }

    /// F-025: the CRL cache never exceeds its entry-count and byte bounds.
    #[actix_web::test]
    async fn sr_crl_19_cache_is_bounded() {
        let cache = crl_cache();
        for i in 0..300 {
            cache
                .insert(
                    format!("http://crl.example.com/{i}.crl"),
                    (vec![0; 1024], Instant::now()),
                )
                .await;
        }
        cache.run_pending_tasks().await;
        assert!(
            cache.entry_count() <= u64::try_from(CRL_CACHE_MAX_ENTRIES).unwrap(),
            "{} entries",
            cache.entry_count()
        );

        let cache = crl_cache();
        for i in 0..10 {
            cache
                .insert(
                    format!("http://crl.example.com/big{i}.crl"),
                    (vec![0; CRL_MAX_RESPONSE_BYTES], Instant::now()),
                )
                .await;
        }
        cache.run_pending_tasks().await;
        assert!(
            cache.weighted_size() <= u64::try_from(CRL_CACHE_MAX_BYTES).unwrap(),
            "{} cached bytes",
            cache.weighted_size()
        );
        assert!(cache.entry_count() > 0);
    }

    // ── OpenSSL error queue (#1888) ─────────────────────────────────────────────

    /// A chain whose leaf signature does not verify is rejected and leaves no error on the
    /// thread's OpenSSL error queue.
    #[test]
    fn bad_chain_signature_drains_the_error_queue() {
        for ca_key in [rsa_key(), p256_key()] {
            let ca = certificate("CA", &ca_key, None, None);
            let leaf = certificate("leaf", &rsa_key(), Some((&ca, &ca_key)), None);
            clear_error_queue();
            assert_eq!(
                verify_chain_signature(&[ca.clone(), leaf.clone()]).unwrap(),
                ValidityIndicator::Valid
            );
            assert_error_queue_empty();

            verify_chain_signature(&[ca, with_bad_signature(&leaf)]).unwrap_err();
            assert_error_queue_empty();

            // issuer missing
            verify_chain_signature(&[leaf]).unwrap_err();
            assert_error_queue_empty();
        }
    }

    /// `X509_verify_cert` trusts an anchor without checking its self-signature: the cascade
    /// `cert.verify` rejects it, and leaves no error on the queue.
    #[test]
    fn bad_self_signature_drains_the_error_queue() {
        for key in [rsa_key(), p256_key()] {
            let corrupted = with_bad_signature(&certificate("self", &key, None, None));
            clear_error_queue();
            let error = verify_chain_signature(&[corrupted]).unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains("Failed to verify the certificate"),
                "{error}"
            );
            assert_error_queue_empty();
        }
    }

    /// A local CRL signed by another key than its issuer's is only logged, and leaves no error
    /// on the queue.
    #[actix_web::test]
    async fn crl_with_bad_signature_drains_the_error_queue() {
        use std::io::Write as _;

        use cosmian_kms_server_database::reexport::cosmian_kms_crypto::openssl::crl::build_crl;

        let ca_key = rsa_key();
        let ca = certificate("CA", &ca_key, None, None);
        for signer in [ca_key.clone(), rsa_key()] {
            let crl = build_crl(&ca, &signer, &[], 1, 1).unwrap();
            let mut file = tempfile::NamedTempFile::new().unwrap();
            file.write_all(&crl.to_der().unwrap()).unwrap();
            let uri = url::Url::from_file_path(file.path()).unwrap().to_string();
            let leaf = certificate("leaf", &rsa_key(), Some((&ca, &ca_key)), Some(&uri));
            clear_error_queue();
            let verdict = verify_crls(vec![ca.clone(), leaf], None, None, false)
                .await
                .unwrap();
            assert_eq!(verdict, CrlVerdict::NotRevoked);
            assert_error_queue_empty();
        }
    }
}

#[cfg(test)]
mod own_public_url_tests {
    use super::is_own_public_url;

    #[test]
    fn own_public_url_matches_only_same_origin() {
        let base = "http://kms.corp";
        assert!(is_own_public_url(
            "http://kms.corp/public/certificates/ca/crl",
            base
        ));
        assert!(is_own_public_url(
            "http://kms.corp:80/public/certificates/ca/crl",
            base
        ));
        // Userinfo, look-alike hosts, other schemes/ports must not bypass the SSRF check.
        assert!(!is_own_public_url(
            "http://kms.corp@169.254.169.254/latest/meta-data/",
            base
        ));
        assert!(!is_own_public_url("http://kms.corp.attacker.tld/crl", base));
        assert!(!is_own_public_url(
            "https://kms.corp/public/certificates/ca/crl",
            base
        ));
        assert!(!is_own_public_url("http://kms.corp:8080/crl", base));
        assert!(!is_own_public_url("http://user:pw@kms.corp/crl", base));
    }

    #[test]
    fn own_public_url_respects_base_path() {
        let base = "https://gw.corp/kms/";
        assert!(is_own_public_url(
            "https://gw.corp/kms/public/certificates/ca/crl",
            base
        ));
        assert!(!is_own_public_url("https://gw.corp/kmsother/crl", base));
        assert!(!is_own_public_url("https://gw.corp/admin", base));
    }
}
