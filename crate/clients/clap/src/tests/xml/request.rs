use std::collections::HashMap;

use cosmian_kmip::{
    kmip_1_4::kmip_operations::Operation as Op14, kmip_3_0::kmip_operations::Operation as Op30,
};

// Simple aliases to keep field and map types readable
type EncryptArtifacts = (Vec<u8>, Vec<u8>, Vec<u8>);
type AadArtifactsMap = HashMap<Vec<u8>, EncryptArtifacts>;

/// Whether a Ticket Value is the vector's `$TICKET_VALUE` placeholder for the ticket issued by
/// its Login (random, server-generated). The XML parser decodes the non-hex placeholder of a
/// Byte String to empty bytes.
pub(crate) fn is_ticket_value_placeholder(value: &[u8]) -> bool {
    value.is_empty() || value == b"$TICKET_VALUE"
}

use cosmian_kmip::{
    kmip_0::{
        self,
        kmip_messages::{
            RequestMessageBatchItemVersioned, ResponseMessage, ResponseMessageBatchItemVersioned,
        },
    },
    kmip_2_1::{self, kmip_operations::Operation, kmip_types::UniqueIdentifier},
};

// Import version-specific artifact updaters
use crate::tests::xml::versioned::update_cached_artifacts_versioned;

/// Contains all the state and artifacts needed for request preparation during KMIP test execution.
/// This struct consolidates the various maps, cached artifacts, and flags that are passed between
/// test iterations to handle placeholder substitution, artifact injection, and state tracking.
pub(crate) struct PrepareRequest {
    /// The current KMIP request message being processed
    pub request: kmip_0::kmip_messages::RequestMessage,
    /// Maps placeholder indices (e.g., from "uid-1") to actual unique identifiers
    pub uid_placeholder_map: HashMap<usize, String>,
    /// Maps AAD bytes to encryption artifacts (ciphertext, IV, tag) for decrypt operations
    pub encrypt_artifacts_by_aad: AadArtifactsMap,
    /// Fallback encryption artifacts from the most recent encrypt operation
    pub last_encrypt_artifacts: Option<EncryptArtifacts>,
    /// Signature data from the most recent sign operation for verification
    pub last_signature_from_sign: Option<Vec<u8>>,
    /// MAC data from the most recent MAC operation for verification
    pub last_mac_from_mac: Option<Vec<u8>>,
    /// Correlation value from the most recent PKCS11 response (for subsequent requests)
    pub last_pkcs11_correlation_value: Option<Vec<u8>>,
    /// Correlation value from the most recent multi-part crypto response (Encrypt, Hash, ...)
    pub last_crypto_correlation_value: Option<Vec<u8>>,
    /// Ticket Value from the most recent Login response, replacing `$TICKET_VALUE`
    pub last_ticket_value: Option<Vec<u8>>,
    /// Flag indicating if the response should fail with a missing IV error
    pub expected_response_is_missing_iv_error: bool,
    /// Tracks the most recently used unique identifier for implicit injection
    pub last_uid: Option<String>,
    /// Name of the test for namespacing UID placeholders (test-name-uid-N)
    pub test_name: String,
}

impl PrepareRequest {
    /// Creates a new `PrepareRequest` with the given request and empty/default values for other fields
    pub(crate) fn new(request: kmip_0::kmip_messages::RequestMessage, test_name: &str) -> Self {
        Self {
            request,
            uid_placeholder_map: HashMap::new(),
            encrypt_artifacts_by_aad: HashMap::new(),
            last_encrypt_artifacts: None,
            last_signature_from_sign: None,
            last_mac_from_mac: None,
            last_pkcs11_correlation_value: None,
            last_crypto_correlation_value: None,
            last_ticket_value: None,
            expected_response_is_missing_iv_error: false,
            last_uid: None,
            test_name: test_name.to_owned(),
        }
    }
}

impl PrepareRequest {
    /// Creates a new `PrepareRequest` with an empty request and default values for all fields
    pub(crate) fn with_empty_request(test_name: &str) -> Self {
        use cosmian_kmip::kmip_0::{
            kmip_messages::{RequestMessage, RequestMessageHeader},
            kmip_types::ProtocolVersion,
        };

        let empty_request = RequestMessage {
            request_header: RequestMessageHeader {
                protocol_version: ProtocolVersion {
                    protocol_version_major: 2,
                    protocol_version_minor: 1,
                },
                maximum_response_size: None,
                asynchronous_indicator: None,
                authentication: None,
                attestation_capable_indicator: None,
                attestation_type: None,
                batch_error_continuation_option: None,
                batch_order_option: None,
                batch_count: 0,
                client_correlation_value: None,
                server_correlation_value: None,
                time_stamp: None,
            },
            batch_item: Vec::new(),
        };

        Self::new(empty_request, test_name)
    }

    /// Determine if the expected response represents the specific negative test case where a
    /// Decrypt is expected to fail due to a missing IV. We detect this by looking for an
    /// `OperationFailed` + `InvalidMessage` with a `result_message` containing "missing-iv" (case-insensitive).
    pub(crate) fn expected_response_is_missing_iv_error(&mut self, resp: &ResponseMessage) -> bool {
        // Reset flag for this request; only set to true if we positively detect the pattern
        self.expected_response_is_missing_iv_error = false;
        for bi in &resp.batch_item {
            match bi {
                // KMIP 2.1 expected response detection
                ResponseMessageBatchItemVersioned::V21(inner) => {
                    // Fast path: only consider failed operations
                    if format!("{:?}", inner.result_status) != "OperationFailed" {
                        continue;
                    }
                    // Match reason (if present) against Invalid_Message variant name
                    let reason_is_invalid_message = inner
                        .result_reason
                        .map(|r| format!("{r:?}").to_ascii_lowercase())
                        .is_some_and(|s| s.contains("invalid") && s.contains("message"));
                    if !reason_is_invalid_message {
                        continue;
                    }
                    if let Some(msg) = &inner.result_message
                        && msg.to_ascii_lowercase().contains("missing-iv")
                    {
                        self.expected_response_is_missing_iv_error = true;
                        return true;
                    }
                }
                // KMIP 1.4 expected response detection
                ResponseMessageBatchItemVersioned::V14(inner) => {
                    // Only consider failed operations
                    if format!("{:?}", inner.result_status) != "OperationFailed" {
                        continue;
                    }
                    // Match reason name in a tolerant, case-insensitive way
                    let reason_is_invalid_message = inner
                        .result_reason
                        .as_ref()
                        .map(|r| format!("{r:?}").to_ascii_lowercase())
                        .is_some_and(|s| s.contains("invalid") && s.contains("message"));
                    if !reason_is_invalid_message {
                        continue;
                    }
                    if let Some(msg) = &inner.result_message
                        && msg.to_ascii_lowercase().contains("missing-iv")
                    {
                        self.expected_response_is_missing_iv_error = true;
                        return true;
                    }
                }
                ResponseMessageBatchItemVersioned::V30(inner) => {
                    if format!("{:?}", inner.result_status) != "OperationFailed" {
                        continue;
                    }
                    let reason_is_invalid_message = inner
                        .result_reason
                        .map(|r| format!("{r:?}").to_ascii_lowercase())
                        .is_some_and(|s| s.contains("invalid") && s.contains("message"));
                    if !reason_is_invalid_message {
                        continue;
                    }
                    if let Some(msg) = &inner.result_message
                        && msg.to_ascii_lowercase().contains("missing-iv")
                    {
                        self.expected_response_is_missing_iv_error = true;
                        return true;
                    }
                }
            }
        }
        false
    }

    /// Consolidated request preparation: applies all placeholder substitutions and injections
    /// needed to make KMIP test vectors work with our KMS implementation.
    pub(crate) fn prepare_request(&mut self) -> (bool, bool) {
        // Apply placeholder substitutions first
        self.substitute_placeholders_in_request();

        // Inject PKCS11 correlation value if needed
        self.inject_pkcs11_correlation_value();

        // Replace `$TICKET_VALUE` in Ticket credentials by the last Login ticket
        self.substitute_ticket_value();

        // Inject implicit UIDs for intra-batch operations that need them
        self.inject_implicit_uids();

        // Inject decrypt artifacts unless we expect a missing IV error
        if !self.expected_response_is_missing_iv_error {
            self.inject_decrypt_artifacts();
        }

        // Inject signature/MAC for verification and track if we did so
        let injected_sig = self.inject_signature_for_verification();
        let injected_mac = self.inject_mac_for_verification();

        (injected_sig, injected_mac)
    }

    /// Replace the `$TICKET_VALUE` placeholder of the request header's Ticket credentials and
    /// of Logout payloads by the ticket of the preceding Login response. Without one the
    /// placeholder is sent as is, and the server rejects it.
    fn substitute_ticket_value(&mut self) {
        let Some(ticket_value) = &self.last_ticket_value else {
            return;
        };
        let credentials = self
            .request
            .request_header
            .authentication
            .iter_mut()
            .flat_map(|authentication| &mut authentication.credential);
        let payload_tickets = self
            .request
            .batch_item
            .iter_mut()
            .filter_map(|bi| match bi {
                RequestMessageBatchItemVersioned::V21(inner) => match &mut inner.request_payload {
                    Operation::Logout(logout) => Some(&mut logout.ticket),
                    _ => None,
                },
                RequestMessageBatchItemVersioned::V14(_)
                | RequestMessageBatchItemVersioned::V30(_) => None,
            });
        let header_tickets =
            credentials.filter_map(|credential| match &mut credential.credential_value {
                kmip_0::kmip_types::CredentialValue::Ticket { ticket } => Some(ticket),
                _ => None,
            });
        for ticket in header_tickets.chain(payload_tickets) {
            if is_ticket_value_placeholder(&ticket.ticket_value) {
                ticket.ticket_value.clone_from(ticket_value);
            }
        }
    }

    /// Update cached artifacts from response for use in subsequent requests
    pub(crate) fn update_cached_artifacts(
        &mut self,
        resp: &ResponseMessage,
        pending_encrypt_aad: &mut Option<Vec<u8>>,
    ) {
        update_cached_artifacts_versioned(self, resp, pending_encrypt_aad);
    }

    /// Capture the AAD bytes of any Encrypt request (if present) before sending so we can
    /// associate it with the subsequent `EncryptResponse` artifacts.
    pub(crate) fn capture_encrypt_request_aad(&self, pending_aad: &mut Option<Vec<u8>>) {
        for bi in &self.request.batch_item {
            match bi {
                RequestMessageBatchItemVersioned::V21(inner) => {
                    if let Operation::Encrypt(enc) = &inner.request_payload
                        && let Some(aad) = &enc.authenticated_encryption_additional_data
                    {
                        *pending_aad = Some(aad.clone().to_vec());
                    }
                }
                RequestMessageBatchItemVersioned::V14(inner) => {
                    if let Op14::Encrypt(enc) = &inner.request_payload
                        && let Some(aad) = &enc.authenticated_encryption_additional_data
                    {
                        *pending_aad = Some(aad.clone().to_vec());
                    }
                }
                RequestMessageBatchItemVersioned::V30(inner) => {
                    if let Op30::Encrypt(enc) = &inner.request_payload
                        && let Some(aad) = &enc.authenticated_encryption_additional_data
                    {
                        *pending_aad = Some(aad.clone());
                    }
                }
            }
        }
    }

    fn substitute_placeholders_in_request(&mut self) {
        let request = &mut self.request;
        let uid_map = &self.uid_placeholder_map;
        let test_name = self.test_name.clone();
        for bi in &mut request.batch_item {
            match bi {
                RequestMessageBatchItemVersioned::V21(inner) => {
                    substitute_op_placeholders(&test_name, &mut inner.request_payload, uid_map);
                    // Fallback: if some UID placeholders (e.g., uid-0) remain unresolved
                    // because the map didn't have a value yet, try to replace uid-0 with
                    // the last seen UID captured from prior responses within this vector run.
                    // This mirrors typical KMIP vector semantics where uid-0 refers to the
                    // most recent object when only one is in context.
                    fallback_substitute_with_last_uid(
                        &test_name,
                        &mut inner.request_payload,
                        uid_map,
                        self.last_uid.as_deref(),
                    );
                }
                RequestMessageBatchItemVersioned::V14(inner) => {
                    substitute_op_placeholders_v14(&test_name, &mut inner.request_payload, uid_map);
                    fallback_substitute_with_last_uid_v14(
                        &test_name,
                        &mut inner.request_payload,
                        uid_map,
                        self.last_uid.as_deref(),
                    );
                }
                RequestMessageBatchItemVersioned::V30(inner) => {
                    substitute_op_placeholders_v30(&test_name, &mut inner.request_payload, uid_map);
                    fallback_substitute_with_last_uid_v30(
                        &test_name,
                        &mut inner.request_payload,
                        uid_map,
                        self.last_uid.as_deref(),
                    );
                }
            }
        }
    }

    /// Inject `EncryptResponse` artifacts (ciphertext, IV/nonce, tag) into any Decrypt request
    /// batch items that have missing or empty placeholder fields. Existing non-empty user supplied
    /// fields are preserved.
    fn inject_decrypt_artifacts(&mut self) {
        let request = &mut self.request;
        let artifacts_by_aad: &AadArtifactsMap = &self.encrypt_artifacts_by_aad;
        let fallback_last: Option<&EncryptArtifacts> = self.last_encrypt_artifacts.as_ref();
        // Placeholders recognized in decrypt requests that should be replaced by captured artifacts
        let is_data_placeholder = |v: &Vec<u8>| v.starts_with(b"$DATA"); // e.g., "$DATA_25"
        let is_iv_placeholder = |v: &Vec<u8>| v.as_slice() == b"$IV_COUNTER_NONCE";
        let is_tag_placeholder = |v: &Vec<u8>| v.as_slice() == b"$AUTHENTICATED_ENCRYPTION_TAG";
        for bi in &mut request.batch_item {
            match bi {
                RequestMessageBatchItemVersioned::V21(inner) => {
                    if let Operation::Decrypt(dec) = &mut inner.request_payload {
                        let desired = dec
                            .authenticated_encryption_additional_data
                            .as_ref()
                            .and_then(|aad| artifacts_by_aad.get(&**aad))
                            .or(fallback_last);
                        if let Some((ciphertext, iv, tag)) = desired {
                            let needs_data = match &dec.data {
                                None => true,
                                Some(d) if d.is_empty() => true,
                                Some(d) if is_data_placeholder(d) => true,
                                _ => false,
                            };
                            if needs_data {
                                dec.data = Some(ciphertext.clone());
                            }
                            let needs_iv = match &dec.i_v_counter_nonce {
                                None => true,
                                Some(v) if v.is_empty() => true,
                                Some(v) if is_iv_placeholder(v) => true,
                                _ => false,
                            };
                            if needs_iv {
                                dec.i_v_counter_nonce = Some(iv.clone().into());
                            }
                            let needs_tag = match &dec.authenticated_encryption_tag {
                                None => true,
                                Some(v) if v.is_empty() => true,
                                Some(v) if is_tag_placeholder(v) => true,
                                _ => false,
                            };
                            if needs_tag {
                                dec.authenticated_encryption_tag = Some(tag.clone().into());
                            }
                        }
                    }
                }
                RequestMessageBatchItemVersioned::V14(inner) => {
                    if let Op14::Decrypt(dec) = &mut inner.request_payload {
                        let desired = dec
                            .authenticated_encryption_additional_data
                            .as_ref()
                            .and_then(|aad| artifacts_by_aad.get(&**aad))
                            .or(fallback_last);
                        if let Some((ciphertext, iv, tag)) = desired {
                            let needs_data = match &dec.data {
                                None => true,
                                Some(d) if d.is_empty() => true,
                                Some(d) if is_data_placeholder(d) => true,
                                _ => false,
                            };
                            if needs_data {
                                dec.data = Some(ciphertext.clone());
                            }
                            let needs_iv = match &dec.i_v_counter_nonce {
                                None => true,
                                Some(v) if v.is_empty() => true,
                                Some(v) if is_iv_placeholder(v) => true,
                                _ => false,
                            };
                            if needs_iv {
                                dec.i_v_counter_nonce = Some(iv.clone().into());
                            }
                            let needs_tag = match &dec.authenticated_encryption_tag {
                                None => true,
                                Some(v) if v.is_empty() => true,
                                Some(v) if is_tag_placeholder(v) => true,
                                _ => false,
                            };
                            if needs_tag {
                                dec.authenticated_encryption_tag = Some(tag.clone().into());
                            }
                        }
                    }
                }
                RequestMessageBatchItemVersioned::V30(inner) => {
                    if let Op30::Decrypt(dec) = &mut inner.request_payload {
                        let desired = dec
                            .authenticated_encryption_additional_data
                            .as_ref()
                            .and_then(|aad| artifacts_by_aad.get(aad))
                            .or(fallback_last);
                        if let Some((ciphertext, iv, tag)) = desired {
                            let needs_data = match &dec.data {
                                None => true,
                                Some(d) if d.is_empty() => true,
                                Some(d) if is_data_placeholder(d) => true,
                                _ => false,
                            };
                            if needs_data {
                                dec.data = Some(ciphertext.clone());
                            }
                            let needs_iv = match &dec.i_v_counter_nonce {
                                None => true,
                                Some(v) if v.is_empty() => true,
                                Some(v) if is_iv_placeholder(v) => true,
                                _ => false,
                            };
                            // No IV was captured for an IV-less cipher (ECB): send none
                            if needs_iv && !iv.is_empty() {
                                dec.i_v_counter_nonce = Some(iv.clone());
                            }
                            let needs_tag = match &dec.authenticated_encryption_tag {
                                None => true,
                                Some(v) if v.is_empty() => true,
                                Some(v) if is_tag_placeholder(v) => true,
                                _ => false,
                            };
                            if needs_tag && !tag.is_empty() {
                                dec.authenticated_encryption_tag = Some(tag.clone());
                            }
                        }
                    }
                }
            }
        }
    }

    /// Inject the latest captured signature (from a prior `SignResponse`) into any `SignatureVerify`
    /// request payloads that are missing or have empty `signature_data`. Returns true if an
    /// injection occurred (so callers can clear the cached signature).
    fn inject_signature_for_verification(&mut self) -> bool {
        let last_signature = self.last_signature_from_sign.as_ref();
        if last_signature.is_none() {
            return false;
        }
        let mut injected = false;
        // Placeholder markers sometimes used by XML vectors to signal client-side injection
        let sig_placeholder1: &[u8] = b"$SIGNATURE_DATA";
        let sig_placeholder2: &[u8] = b"$SIGNATURE";
        for bi in &mut self.request.batch_item {
            match bi {
                RequestMessageBatchItemVersioned::V21(inner) => {
                    if let Operation::SignatureVerify(v) = &mut inner.request_payload {
                        let needs_sig = match &v.signature_data {
                            None => true,
                            Some(d) if d.is_empty() => true,
                            Some(d) if d.as_slice() == sig_placeholder1 => true,
                            Some(d) if d.as_slice() == sig_placeholder2 => true,
                            _ => false,
                        };
                        if needs_sig {
                            v.signature_data = last_signature.cloned();
                            injected = injected || v.signature_data.is_some();
                        }
                    }
                }
                RequestMessageBatchItemVersioned::V14(inner) => {
                    if let Op14::SignatureVerify(v) = &mut inner.request_payload {
                        let needs_sig = match &v.signature_data {
                            None => true,
                            Some(d) if d.is_empty() => true,
                            Some(d) if d.as_slice() == sig_placeholder1 => true,
                            Some(d) if d.as_slice() == sig_placeholder2 => true,
                            _ => false,
                        };
                        if needs_sig {
                            v.signature_data = last_signature.cloned();
                            injected = injected || v.signature_data.is_some();
                        }
                    }
                }
                RequestMessageBatchItemVersioned::V30(inner) => {
                    if let Op30::SignatureVerify(v) = &mut inner.request_payload {
                        let needs_sig = match &v.signature_data {
                            None => true,
                            Some(d) if d.is_empty() => true,
                            Some(d) if d.as_slice() == sig_placeholder1 => true,
                            Some(d) if d.as_slice() == sig_placeholder2 => true,
                            _ => false,
                        };
                        if needs_sig {
                            v.signature_data = last_signature.cloned();
                            injected = injected || v.signature_data.is_some();
                        }
                    }
                }
            }
        }
        injected
    }

    /// Inject the latest captured MAC (from a prior `MACResponse`) into any `MACVerify` request
    /// payloads that are missing or have empty `mac_data`. Returns true if an injection occurred
    /// so caller can clear the cache.
    fn inject_mac_for_verification(&mut self) -> bool {
        let last_mac = self.last_mac_from_mac.as_ref();
        let mut injected = false;
        for bi in &mut self.request.batch_item {
            match bi {
                RequestMessageBatchItemVersioned::V21(inner) => {
                    if let Operation::MACVerify(mv) = &mut inner.request_payload {
                        let needs_mac = mv.mac_data.is_empty();
                        if needs_mac && let Some(mac) = last_mac {
                            mv.mac_data = mac.clone();
                            injected = true;
                        }
                    }
                }
                RequestMessageBatchItemVersioned::V14(inner) => {
                    if let Op14::MACVerify(mv) = &mut inner.request_payload {
                        let placeholder = b"$MAC_DATA";
                        let needs_mac =
                            mv.mac_data.is_empty() || mv.mac_data.as_slice() == placeholder;
                        if needs_mac && let Some(mac) = last_mac {
                            mv.mac_data = mac.clone();
                            injected = true;
                        }
                    }
                }
                RequestMessageBatchItemVersioned::V30(inner) => {
                    if let Op30::MACVerify(mv) = &mut inner.request_payload {
                        let placeholder = b"$MAC_DATA";
                        let needs_mac =
                            mv.mac_data.is_empty() || mv.mac_data.as_slice() == placeholder;
                        if needs_mac && let Some(mac) = last_mac {
                            mv.mac_data = mac.clone();
                            injected = true;
                        }
                    }
                }
            }
        }
        injected
    }

    /// Inject PKCS11 `CorrelationValue` into requests when vectors leave a placeholder or omit it.
    /// Recognizes the literal placeholder "$`CORRELATION_VALUE`" (as bytes) and empty/missing values,
    /// replacing them with the latest correlation captured from a prior `PKCS11Response`.
    fn inject_pkcs11_correlation_value(&mut self) {
        let placeholder = b"$CORRELATION_VALUE";
        // The XML decoder turns the non-hex "$CORRELATION_VALUE" into an empty ByteString.
        let is_placeholder = |v: &Option<Vec<u8>>| {
            v.as_deref()
                .is_some_and(|v| v.is_empty() || v == placeholder.as_slice())
        };
        let last_pkcs11 = self.last_pkcs11_correlation_value.as_ref();
        let last_crypto = self.last_crypto_correlation_value.as_ref();
        for bi in &mut self.request.batch_item {
            // Multi-part crypto operations: only the explicit placeholder is replaced, an absent
            // Correlation Value is meaningful (single-part or initial part).
            let crypto_cv = match bi {
                RequestMessageBatchItemVersioned::V21(inner) => match &mut inner.request_payload {
                    Operation::PKCS11(pk) => {
                        let needs = match &pk.correlation_value {
                            None => true,
                            Some(v) if v.is_empty() => true,
                            Some(v) if v.as_slice() == placeholder => true,
                            _ => false,
                        };
                        if let (true, Some(last)) = (needs, last_pkcs11) {
                            pk.correlation_value = Some(last.clone());
                        }
                        None
                    }
                    Operation::Encrypt(r) => Some(&mut r.correlation_value),
                    Operation::Decrypt(r) => Some(&mut r.correlation_value),
                    Operation::Sign(r) => Some(&mut r.correlation_value),
                    Operation::SignatureVerify(r) => Some(&mut r.correlation_value),
                    Operation::MAC(r) => Some(&mut r.correlation_value),
                    Operation::MACVerify(r) => Some(&mut r.correlation_value),
                    Operation::Hash(r) => Some(&mut r.correlation_value),
                    _ => None,
                },
                RequestMessageBatchItemVersioned::V14(inner) => match &mut inner.request_payload {
                    Op14::Encrypt(r) => Some(&mut r.correlation_value),
                    Op14::Decrypt(r) => Some(&mut r.correlation_value),
                    Op14::Sign(r) => Some(&mut r.correlation_value),
                    Op14::SignatureVerify(r) => Some(&mut r.correlation_value),
                    Op14::MAC(r) => Some(&mut r.correlation_value),
                    Op14::MACVerify(r) => Some(&mut r.correlation_value),
                    Op14::Hash(r) => Some(&mut r.correlation_value),
                    _ => None,
                },
                RequestMessageBatchItemVersioned::V30(inner) => match &mut inner.request_payload {
                    Op30::PKCS11(pk) => {
                        let needs = match &pk.correlation_value {
                            None => true,
                            Some(v) if v.is_empty() => true,
                            Some(v) if v.as_slice() == placeholder => true,
                            _ => false,
                        };
                        if let (true, Some(last)) = (needs, last_pkcs11) {
                            pk.correlation_value = Some(last.clone());
                        }
                        None
                    }
                    Op30::Encrypt(r) => Some(&mut r.correlation_value),
                    Op30::Decrypt(r) => Some(&mut r.correlation_value),
                    Op30::Sign(r) => Some(&mut r.correlation_value),
                    Op30::SignatureVerify(r) => Some(&mut r.correlation_value),
                    Op30::MAC(r) => Some(&mut r.correlation_value),
                    Op30::Hash(r) => Some(&mut r.correlation_value),
                    _ => None,
                },
            };
            if let (Some(cv), Some(last)) = (crypto_cv, last_crypto)
                && is_placeholder(cv)
            {
                *cv = Some(last.clone());
            }
        }
    }

    /// Inject implicit UIDs in the current request based on last seen UID when permitted by
    /// the profile vectors semantics.
    fn inject_implicit_uids(&mut self) {
        let request = &mut self.request;
        let last_uid = &mut self.last_uid;
        // After a Locate or Re-key the server's ID Placeholder names an object the harness
        // cannot know before the response: later omitted UIDs of the batch are left to the server.
        let mut server_placeholder = false;
        for bi in &mut request.batch_item {
            if server_placeholder {
                continue;
            }
            server_placeholder = match bi {
                RequestMessageBatchItemVersioned::V21(inner) => matches!(
                    inner.request_payload,
                    Operation::Locate(_) | Operation::ReKey(_) | Operation::ReKeyKeyPair(_)
                ),
                RequestMessageBatchItemVersioned::V14(inner) => matches!(
                    inner.request_payload,
                    Op14::Locate(_) | Op14::ReKey(_) | Op14::ReKeyKeyPair(_)
                ),
                RequestMessageBatchItemVersioned::V30(inner) => matches!(
                    inner.request_payload,
                    Op30::Locate(_) | Op30::ReKey(_) | Op30::ReKeyKeyPair(_)
                ),
            };
            match bi {
                RequestMessageBatchItemVersioned::V21(inner) => match &mut inner.request_payload {
                    Operation::Get(g) => {
                        if g.unique_identifier.is_none()
                            && let Some(uid) = last_uid.clone()
                        {
                            g.unique_identifier = Some(UniqueIdentifier::TextString(uid));
                        }
                        if let Some(UniqueIdentifier::TextString(s)) = &g.unique_identifier {
                            *last_uid = Some(s.clone());
                        }
                    }
                    Operation::GetAttributes(g) => {
                        if g.unique_identifier.is_none()
                            && let Some(uid) = last_uid.clone()
                        {
                            g.unique_identifier = Some(UniqueIdentifier::TextString(uid));
                        }
                        if let Some(UniqueIdentifier::TextString(s)) = &g.unique_identifier {
                            *last_uid = Some(s.clone());
                        }
                    }
                    Operation::GetAttributeList(g) => {
                        if g.unique_identifier.is_none()
                            && let Some(uid) = last_uid.clone()
                        {
                            g.unique_identifier = Some(UniqueIdentifier::TextString(uid));
                        }
                        if let Some(UniqueIdentifier::TextString(s)) = &g.unique_identifier {
                            *last_uid = Some(s.clone());
                        }
                    }
                    Operation::AddAttribute(a) => {
                        if matches!(a.unique_identifier, UniqueIdentifier::TextString(ref s) if s.is_empty())
                            && let Some(uid) = last_uid.clone()
                        {
                            a.unique_identifier = UniqueIdentifier::TextString(uid);
                        }
                        if let UniqueIdentifier::TextString(s) = &a.unique_identifier
                            && !s.is_empty()
                        {
                            *last_uid = Some(s.clone());
                        }
                    }
                    Operation::ModifyAttribute(m) => {
                        if m.unique_identifier.is_none()
                            && let Some(uid) = last_uid.clone()
                        {
                            m.unique_identifier = Some(UniqueIdentifier::TextString(uid));
                        }
                        if let Some(UniqueIdentifier::TextString(s)) = &m.unique_identifier {
                            *last_uid = Some(s.clone());
                        }
                    }
                    Operation::Export(e) => {
                        if e.unique_identifier.is_none()
                            && let Some(uid) = last_uid.clone()
                        {
                            e.unique_identifier = Some(UniqueIdentifier::TextString(uid));
                        }
                        if let Some(UniqueIdentifier::TextString(s)) = &e.unique_identifier {
                            *last_uid = Some(s.clone());
                        }
                    }
                    Operation::Encrypt(enc) => {
                        if enc.unique_identifier.is_none()
                            && let Some(uid) = last_uid.clone()
                        {
                            enc.unique_identifier = Some(UniqueIdentifier::TextString(uid));
                        }
                        if let Some(UniqueIdentifier::TextString(s)) = &enc.unique_identifier {
                            *last_uid = Some(s.clone());
                        }
                    }
                    Operation::Decrypt(dec) => {
                        if dec.unique_identifier.is_none()
                            && let Some(uid) = last_uid.clone()
                        {
                            dec.unique_identifier = Some(UniqueIdentifier::TextString(uid));
                        }
                        if let Some(UniqueIdentifier::TextString(s)) = &dec.unique_identifier {
                            *last_uid = Some(s.clone());
                        }
                    }
                    Operation::Destroy(d) => {
                        if let Some(UniqueIdentifier::TextString(s)) = &d.unique_identifier {
                            *last_uid = Some(s.clone());
                        }
                    }
                    Operation::Revoke(r) => {
                        if let Some(UniqueIdentifier::TextString(s)) = &mut r.unique_identifier {
                            // Update last seen
                            *last_uid = Some(s.clone());
                            // Mirror fallback: ensure last_uid points to private key if we accidentally captured a public key variant
                            if let Some(first) = last_uid.clone()
                                && s == &format!("{first}_pk")
                            {
                                *s = first;
                            }
                        }
                    }
                    _ => {}
                },
                RequestMessageBatchItemVersioned::V14(inner) => {
                    use Op14;
                    match &mut inner.request_payload {
                        Op14::Get(g) => {
                            if g.unique_identifier.is_none()
                                && let Some(uid) = last_uid.clone()
                            {
                                g.unique_identifier = Some(uid);
                            }
                            if let Some(s) = &g.unique_identifier {
                                *last_uid = Some(s.clone());
                            }
                        }
                        Op14::GetAttributes(g) => {
                            if g.unique_identifier.is_none()
                                && let Some(uid) = last_uid.clone()
                            {
                                g.unique_identifier = Some(uid);
                            }
                            if let Some(s) = &g.unique_identifier {
                                *last_uid = Some(s.clone());
                            }
                        }
                        Op14::GetAttributeList(g) => {
                            if g.unique_identifier.is_none()
                                && let Some(uid) = last_uid.clone()
                            {
                                g.unique_identifier = Some(uid);
                            }
                            if let Some(s) = &g.unique_identifier {
                                *last_uid = Some(s.clone());
                            }
                        }
                        Op14::AddAttribute(a) => {
                            if a.unique_identifier.is_none()
                                && let Some(uid) = last_uid.clone()
                            {
                                a.unique_identifier = Some(uid);
                            }
                            if let Some(uid) = &a.unique_identifier {
                                *last_uid = Some(uid.clone());
                            }
                        }
                        Op14::ModifyAttribute(m) => {
                            if m.unique_identifier.is_none()
                                && let Some(uid) = last_uid.clone()
                            {
                                m.unique_identifier = Some(uid);
                            }
                            if let Some(s) = &m.unique_identifier {
                                *last_uid = Some(s.clone());
                            }
                        }
                        Op14::Export(e) => {
                            if e.unique_identifier.is_empty()
                                && let Some(uid) = last_uid.clone()
                            {
                                e.unique_identifier = uid;
                            }
                            if !e.unique_identifier.is_empty() {
                                *last_uid = Some(e.unique_identifier.clone());
                            }
                        }
                        Op14::Encrypt(enc) => {
                            if enc.unique_identifier.is_none() {
                                enc.unique_identifier = last_uid.clone();
                            }
                            if let Some(uid) = &enc.unique_identifier {
                                *last_uid = Some(uid.clone());
                            }
                        }
                        Op14::Decrypt(dec) => {
                            if dec.unique_identifier.is_none() {
                                dec.unique_identifier = last_uid.clone();
                            }
                            if let Some(uid) = &dec.unique_identifier {
                                *last_uid = Some(uid.clone());
                            }
                        }
                        Op14::Destroy(d) => {
                            if let Some(uid) =
                                d.unique_identifier.as_ref().filter(|u| !u.is_empty())
                            {
                                *last_uid = Some(uid.clone());
                            }
                        }
                        Op14::Revoke(r) => {
                            if let Some(s) = &mut r.unique_identifier {
                                *last_uid = Some(s.clone());
                                if let Some(first) = last_uid.clone()
                                    && s == &format!("{first}_pk")
                                {
                                    *s = first;
                                }
                            }
                        }
                        _ => {}
                    }
                }
                RequestMessageBatchItemVersioned::V30(inner) => {
                    use cosmian_kmip::kmip_0::kmip_types::UniqueIdentifier;
                    match &mut inner.request_payload {
                        Op30::Get(g) => {
                            if g.unique_identifier.is_none()
                                && let Some(uid) = last_uid.clone()
                            {
                                g.unique_identifier = Some(UniqueIdentifier::TextString(uid));
                            }
                            if let Some(UniqueIdentifier::TextString(s)) = &g.unique_identifier {
                                *last_uid = Some(s.clone());
                            }
                        }
                        Op30::GetAttributes(g) => {
                            if g.unique_identifier.is_none()
                                && let Some(uid) = last_uid.clone()
                            {
                                g.unique_identifier = Some(UniqueIdentifier::TextString(uid));
                            }
                            if let Some(UniqueIdentifier::TextString(s)) = &g.unique_identifier {
                                *last_uid = Some(s.clone());
                            }
                        }
                        Op30::GetAttributeList(g) => {
                            if g.unique_identifier.is_none()
                                && let Some(uid) = last_uid.clone()
                            {
                                g.unique_identifier = Some(UniqueIdentifier::TextString(uid));
                            }
                            if let Some(UniqueIdentifier::TextString(s)) = &g.unique_identifier {
                                *last_uid = Some(s.clone());
                            }
                        }
                        Op30::AddAttribute(a) => {
                            if matches!(a.unique_identifier, UniqueIdentifier::TextString(ref s) if s.is_empty())
                                && let Some(uid) = last_uid.clone()
                            {
                                a.unique_identifier = UniqueIdentifier::TextString(uid);
                            }
                            if let UniqueIdentifier::TextString(s) = &a.unique_identifier
                                && !s.is_empty()
                            {
                                *last_uid = Some(s.clone());
                            }
                        }
                        Op30::ModifyAttribute(m) => {
                            if m.unique_identifier.is_none()
                                && let Some(uid) = last_uid.clone()
                            {
                                m.unique_identifier = Some(UniqueIdentifier::TextString(uid));
                            }
                            if let Some(UniqueIdentifier::TextString(s)) = &m.unique_identifier {
                                *last_uid = Some(s.clone());
                            }
                        }
                        Op30::Export(e) => {
                            if e.unique_identifier.is_none()
                                && let Some(uid) = last_uid.clone()
                            {
                                e.unique_identifier = Some(UniqueIdentifier::TextString(uid));
                            }
                            if let Some(UniqueIdentifier::TextString(s)) = &e.unique_identifier {
                                *last_uid = Some(s.clone());
                            }
                        }
                        Op30::Encrypt(enc) => {
                            if enc.unique_identifier.is_none()
                                && let Some(uid) = last_uid.clone()
                            {
                                enc.unique_identifier = Some(UniqueIdentifier::TextString(uid));
                            }
                            if let Some(UniqueIdentifier::TextString(s)) = &enc.unique_identifier {
                                *last_uid = Some(s.clone());
                            }
                        }
                        Op30::Decrypt(dec) => {
                            if dec.unique_identifier.is_none()
                                && let Some(uid) = last_uid.clone()
                            {
                                dec.unique_identifier = Some(UniqueIdentifier::TextString(uid));
                            }
                            if let Some(UniqueIdentifier::TextString(s)) = &dec.unique_identifier {
                                *last_uid = Some(s.clone());
                            }
                        }
                        Op30::Destroy(d) => {
                            if let Some(UniqueIdentifier::TextString(s)) = &d.unique_identifier {
                                *last_uid = Some(s.clone());
                            }
                        }
                        Op30::Revoke(r) => {
                            if let Some(UniqueIdentifier::TextString(s)) = &mut r.unique_identifier
                            {
                                *last_uid = Some(s.clone());
                                if let Some(first) = last_uid.clone()
                                    && s == &format!("{first}_pk")
                                {
                                    *s = first;
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
    }
}

fn substitute_op_placeholders(
    test_name: &str,
    op: &mut Operation,
    uid_map: &HashMap<usize, String>,
) {
    match op {
        Operation::Activate(a) => substitute_uid(test_name, &mut a.unique_identifier, uid_map),
        Operation::Get(g) => {
            if let Some(uid) = &mut g.unique_identifier {
                substitute_uid(test_name, uid, uid_map);
            }
            if let Some(kws) = &mut g.key_wrapping_specification {
                if let Some(eki) = &mut kws.encryption_key_information {
                    substitute_uid(test_name, &mut eki.unique_identifier, uid_map);
                }
                if let Some(mki) = &mut kws.mac_or_signature_key_information {
                    substitute_uid(test_name, &mut mki.unique_identifier, uid_map);
                }
            }
        }
        Operation::GetAttributes(g) => {
            if let Some(uid) = &mut g.unique_identifier {
                substitute_uid(test_name, uid, uid_map);
            }
        }
        Operation::GetAttributeList(g) => {
            if let Some(uid) = &mut g.unique_identifier {
                substitute_uid(test_name, uid, uid_map);
            }
        }
        Operation::Destroy(d) => {
            if let Some(uid) = &mut d.unique_identifier {
                substitute_uid(test_name, uid, uid_map);
            }
        }
        Operation::Revoke(r) => {
            if let Some(uid) = &mut r.unique_identifier {
                substitute_uid(test_name, uid, uid_map);
            }
        }
        Operation::AddAttribute(a) => {
            // Substitute on target UniqueIdentifier
            substitute_uid(test_name, &mut a.unique_identifier, uid_map);
            // Also substitute inside Link attribute payloads (LinkedObjectIdentifier)
            if let cosmian_kmip::kmip_2_1::kmip_attributes::Attribute::Link(link) =
                &mut a.new_attribute
            {
                substitute_linked_uid_in_request(
                    test_name,
                    &mut link.linked_object_identifier,
                    uid_map,
                );
            }
        }
        Operation::DeleteAttribute(d) => {
            if let Some(uid) = &mut d.unique_identifier {
                substitute_uid(test_name, uid, uid_map);
            }
        }
        Operation::SetAttribute(s) => {
            if let Some(uid) = &mut s.unique_identifier {
                substitute_uid(test_name, uid, uid_map);
            }
            // Also substitute inside Link attribute payloads (LinkedObjectIdentifier)
            if let cosmian_kmip::kmip_2_1::kmip_attributes::Attribute::Link(link) =
                &mut s.new_attribute
            {
                substitute_linked_uid_in_request(
                    test_name,
                    &mut link.linked_object_identifier,
                    uid_map,
                );
            }
        }
        Operation::Certify(c) => {
            if let Some(uid) = &mut c.unique_identifier {
                substitute_uid(test_name, uid, uid_map);
            }
        }
        Operation::Export(e) => {
            if let Some(uid) = &mut e.unique_identifier {
                substitute_uid(test_name, uid, uid_map);
            }
            if let Some(kws) = &mut e.key_wrapping_specification {
                if let Some(eki) = &mut kws.encryption_key_information {
                    substitute_uid(test_name, &mut eki.unique_identifier, uid_map);
                }
                if let Some(mki) = &mut kws.mac_or_signature_key_information {
                    substitute_uid(test_name, &mut mki.unique_identifier, uid_map);
                }
            }
        }
        Operation::Encrypt(enc) => {
            if let Some(uid) = &mut enc.unique_identifier {
                substitute_uid(test_name, uid, uid_map);
            }
        }
        Operation::Decrypt(dec) => {
            if let Some(uid) = &mut dec.unique_identifier {
                substitute_uid(test_name, uid, uid_map);
            }
        }
        Operation::ModifyAttribute(m) => {
            if let Some(uid) = &mut m.unique_identifier {
                substitute_uid(test_name, uid, uid_map);
            }
            if let cosmian_kmip::kmip_2_1::kmip_attributes::Attribute::Link(link) =
                &mut m.new_attribute
            {
                substitute_linked_uid_in_request(
                    test_name,
                    &mut link.linked_object_identifier,
                    uid_map,
                );
            }
        }
        Operation::Sign(s) => {
            if let Some(uid) = &mut s.unique_identifier {
                substitute_uid(test_name, uid, uid_map);
            }
        }
        Operation::SignatureVerify(v) => {
            if let Some(uid) = &mut v.unique_identifier {
                substitute_uid(test_name, uid, uid_map);
            }
        }
        Operation::MAC(m) => {
            if let Some(uid) = &mut m.unique_identifier {
                substitute_uid(test_name, uid, uid_map);
            }
        }
        Operation::MACVerify(mv) => {
            substitute_uid(test_name, &mut mv.unique_identifier, uid_map);
        }
        Operation::Check(c) => {
            if let Some(uid) = &mut c.unique_identifier {
                substitute_uid(test_name, uid, uid_map);
            }
        }
        Operation::CreateSplitKey(c) => {
            if let Some(uid) = &mut c.unique_identifier {
                substitute_uid(test_name, uid, uid_map);
            }
        }
        Operation::JoinSplitKey(j) => {
            for uid in &mut j.unique_identifier {
                substitute_uid(test_name, uid, uid_map);
            }
        }
        Operation::DeriveKey(d) => {
            for uid in &mut d.object_unique_identifier {
                substitute_uid(test_name, uid, uid_map);
            }
        }
        Operation::ReKey(r) => {
            if let Some(uid) = &mut r.unique_identifier {
                substitute_uid(test_name, uid, uid_map);
            }
        }
        Operation::Locate(l) => substitute_attribute_links(test_name, &mut l.attributes, uid_map),
        Operation::Register(r) => {
            substitute_attribute_links(test_name, &mut r.attributes, uid_map);
        }
        _ => {}
    }
}

// Fallback substitution: if uid-0 (or namespaced/test-name-uid-0, or $UNIQUE_IDENTIFIER_0)
// remains after primary substitution due to missing map entries, and we have a last_uid,
// use it as a pragmatic replacement to keep intra-vector requests working.
fn fallback_substitute_with_last_uid(
    test_name: &str,
    op: &mut Operation,
    uid_map: &HashMap<usize, String>,
    last_uid: Option<&str>,
) {
    fn maybe_fix_uid(
        test_name: &str,
        uid: &mut impl crate::tests::xml::UniqueIdentifierAccess,
        uid_map: &HashMap<usize, String>,
        last: &str,
    ) {
        if let Some(s) = uid.as_text_string_mut()
            && let Some(idx) = parse_uid_placeholder_index(test_name, s)
            && !uid_map.contains_key(&idx)
        {
            *s = last.to_owned();
        }
    }

    let Some(last) = last_uid else {
        return;
    };

    match op {
        Operation::Get(g) => {
            if let Some(uid) = &mut g.unique_identifier {
                maybe_fix_uid(test_name, uid, uid_map, last);
            }
        }
        Operation::GetAttributes(g) => {
            if let Some(uid) = &mut g.unique_identifier {
                maybe_fix_uid(test_name, uid, uid_map, last);
            }
        }
        Operation::GetAttributeList(g) => {
            if let Some(uid) = &mut g.unique_identifier {
                maybe_fix_uid(test_name, uid, uid_map, last);
            }
        }
        Operation::Destroy(d) => {
            if let Some(uid) = &mut d.unique_identifier {
                maybe_fix_uid(test_name, uid, uid_map, last);
            }
        }
        Operation::Revoke(r) => {
            if let Some(uid) = &mut r.unique_identifier {
                maybe_fix_uid(test_name, uid, uid_map, last);
            }
        }
        Operation::AddAttribute(a) => {
            maybe_fix_uid(test_name, &mut a.unique_identifier, uid_map, last);
        }
        Operation::DeleteAttribute(d) => {
            if let Some(uid) = &mut d.unique_identifier {
                maybe_fix_uid(test_name, uid, uid_map, last);
            }
        }
        Operation::SetAttribute(s) => {
            if let Some(uid) = &mut s.unique_identifier {
                maybe_fix_uid(test_name, uid, uid_map, last);
            }
        }
        Operation::Export(e) => {
            if let Some(uid) = &mut e.unique_identifier {
                maybe_fix_uid(test_name, uid, uid_map, last);
            }
        }
        Operation::Encrypt(enc) => {
            if let Some(uid) = &mut enc.unique_identifier {
                maybe_fix_uid(test_name, uid, uid_map, last);
            }
        }
        Operation::Decrypt(dec) => {
            if let Some(uid) = &mut dec.unique_identifier {
                maybe_fix_uid(test_name, uid, uid_map, last);
            }
        }
        Operation::ModifyAttribute(m) => {
            if let Some(uid) = &mut m.unique_identifier {
                maybe_fix_uid(test_name, uid, uid_map, last);
            }
        }
        Operation::Sign(s) => {
            if let Some(uid) = &mut s.unique_identifier {
                maybe_fix_uid(test_name, uid, uid_map, last);
            }
        }
        Operation::SignatureVerify(v) => {
            if let Some(uid) = &mut v.unique_identifier {
                maybe_fix_uid(test_name, uid, uid_map, last);
            }
        }
        Operation::MAC(m) => {
            if let Some(uid) = &mut m.unique_identifier {
                maybe_fix_uid(test_name, uid, uid_map, last);
            }
        }
        Operation::MACVerify(mv) => {
            maybe_fix_uid(test_name, &mut mv.unique_identifier, uid_map, last);
        }
        Operation::Check(c) => {
            if let Some(uid) = &mut c.unique_identifier {
                maybe_fix_uid(test_name, uid, uid_map, last);
            }
        }
        _ => {}
    }
}

fn fallback_substitute_with_last_uid_v14(
    test_name: &str,
    op: &mut Op14,
    uid_map: &HashMap<usize, String>,
    last_uid: Option<&str>,
) {
    fn maybe_fix_uid(
        test_name: &str,
        uid: &mut String,
        uid_map: &HashMap<usize, String>,
        last: &str,
    ) {
        if let Some(idx) = parse_uid_placeholder_index(test_name, uid)
            && !uid_map.contains_key(&idx)
        {
            *uid = last.to_owned();
        }
    }

    let Some(last) = last_uid else {
        return;
    };

    match op {
        Op14::Get(g) => {
            if let Some(uid) = &mut g.unique_identifier {
                maybe_fix_uid(test_name, uid, uid_map, last);
            }
        }
        Op14::GetAttributes(g) => {
            if let Some(uid) = &mut g.unique_identifier {
                maybe_fix_uid(test_name, uid, uid_map, last);
            }
        }
        Op14::GetAttributeList(g) => {
            if let Some(uid) = &mut g.unique_identifier {
                maybe_fix_uid(test_name, uid, uid_map, last);
            }
        }
        Op14::Destroy(d) => {
            if let Some(uid) = &mut d.unique_identifier {
                maybe_fix_uid(test_name, uid, uid_map, last);
            }
        }
        Op14::Revoke(r) => {
            if let Some(uid) = &mut r.unique_identifier {
                maybe_fix_uid(test_name, uid, uid_map, last);
            }
        }
        Op14::AddAttribute(a) => {
            if let Some(uid) = &mut a.unique_identifier {
                maybe_fix_uid(test_name, uid, uid_map, last);
            }
        }
        Op14::DeleteAttribute(d) => {
            if let Some(uid) = &mut d.unique_identifier {
                maybe_fix_uid(test_name, uid, uid_map, last);
            }
        }
        Op14::ModifyAttribute(m) => {
            if let Some(uid) = &mut m.unique_identifier {
                maybe_fix_uid(test_name, uid, uid_map, last);
            }
        }
        Op14::Export(e) => {
            maybe_fix_uid(test_name, &mut e.unique_identifier, uid_map, last);
        }
        Op14::Encrypt(enc) => {
            if let Some(uid) = &mut enc.unique_identifier {
                maybe_fix_uid(test_name, uid, uid_map, last);
            }
        }
        Op14::Decrypt(dec) => {
            if let Some(uid) = &mut dec.unique_identifier {
                maybe_fix_uid(test_name, uid, uid_map, last);
            }
        }
        Op14::Sign(s) => {
            if let Some(uid) = &mut s.unique_identifier {
                maybe_fix_uid(test_name, uid, uid_map, last);
            }
        }
        Op14::SignatureVerify(v) => {
            if let Some(uid) = &mut v.unique_identifier {
                maybe_fix_uid(test_name, uid, uid_map, last);
            }
        }
        Op14::MAC(m) => {
            if let Some(uid) = &mut m.unique_identifier {
                maybe_fix_uid(test_name, uid, uid_map, last);
            }
        }
        Op14::MACVerify(mv) => {
            if let Some(uid) = &mut mv.unique_identifier {
                maybe_fix_uid(test_name, uid, uid_map, last);
            }
        }
        _ => {}
    }
}

fn substitute_op_placeholders_v14(
    test_name: &str,
    op: &mut Op14,
    uid_map: &HashMap<usize, String>,
) {
    match op {
        Op14::Activate(a) => {
            if let Some(uid) = &mut a.unique_identifier {
                substitute_uid_text(test_name, uid, uid_map);
            }
        }
        Op14::Get(g) => {
            if let Some(uid) = &mut g.unique_identifier {
                substitute_uid_text(test_name, uid, uid_map);
            }
            // Mirror KMIP 2.1: also substitute UIDs inside nested KeyWrappingSpecification
            if let Some(kws) = &mut g.key_wrapping_specification {
                if let Some(eki) = &mut kws.encryption_key_information {
                    substitute_uid_text(test_name, &mut eki.unique_identifier, uid_map);
                }
                if let Some(mki) = &mut kws.mac_signature_key_information {
                    substitute_uid_text(test_name, &mut mki.unique_identifier, uid_map);
                }
            }
        }
        Op14::GetAttributes(g) => {
            if let Some(uid) = &mut g.unique_identifier {
                substitute_uid_text(test_name, uid, uid_map);
            }
        }
        Op14::GetAttributeList(g) => {
            if let Some(uid) = &mut g.unique_identifier {
                substitute_uid_text(test_name, uid, uid_map);
            }
        }
        Op14::Destroy(d) => {
            if let Some(uid) = &mut d.unique_identifier {
                substitute_uid_text(test_name, uid, uid_map);
            }
        }
        Op14::Revoke(r) => {
            if let Some(uid) = &mut r.unique_identifier {
                substitute_uid_text(test_name, uid, uid_map);
            }
        }
        Op14::AddAttribute(a) => {
            if let Some(uid) = &mut a.unique_identifier {
                substitute_uid_text(test_name, uid, uid_map);
            }
            if let cosmian_kmip::kmip_1_4::kmip_attributes::Attribute::Link(link) = &mut a.attribute
            {
                substitute_uid_text(test_name, &mut link.linked_object_identifier, uid_map);
            }
        }
        Op14::DeleteAttribute(d) => {
            if let Some(uid) = &mut d.unique_identifier {
                substitute_uid_text(test_name, uid, uid_map);
            }
        }
        Op14::ModifyAttribute(m) => {
            if let Some(uid) = &mut m.unique_identifier {
                substitute_uid_text(test_name, uid, uid_map);
            }
            if let cosmian_kmip::kmip_1_4::kmip_attributes::Attribute::Link(link) = &mut m.attribute
            {
                substitute_uid_text(test_name, &mut link.linked_object_identifier, uid_map);
            }
        }
        Op14::Export(e) => {
            substitute_uid_text(test_name, &mut e.unique_identifier, uid_map);
            // Mirror KMIP 2.1: also substitute UIDs inside nested KeyWrappingSpecification
            if let Some(kws) = &mut e.key_wrapping_specification {
                if let Some(eki) = &mut kws.encryption_key_information {
                    substitute_uid_text(test_name, &mut eki.unique_identifier, uid_map);
                }
                if let Some(mki) = &mut kws.mac_signature_key_information {
                    substitute_uid_text(test_name, &mut mki.unique_identifier, uid_map);
                }
            }
        }
        Op14::Encrypt(enc) => {
            if let Some(uid) = &mut enc.unique_identifier {
                substitute_uid_text(test_name, uid, uid_map);
            }
        }
        Op14::Decrypt(dec) => {
            if let Some(uid) = &mut dec.unique_identifier {
                substitute_uid_text(test_name, uid, uid_map);
            }
        }
        Op14::Sign(s) => {
            if let Some(uid) = &mut s.unique_identifier {
                substitute_uid_text(test_name, uid, uid_map);
            }
        }
        Op14::SignatureVerify(v) => {
            if let Some(uid) = &mut v.unique_identifier {
                substitute_uid_text(test_name, uid, uid_map);
            }
        }
        Op14::MAC(m) => {
            if let Some(uid) = &mut m.unique_identifier {
                substitute_uid_text(test_name, uid, uid_map);
            }
        }
        Op14::MACVerify(mv) => {
            if let Some(uid) = &mut mv.unique_identifier {
                substitute_uid_text(test_name, uid, uid_map);
            }
        }
        Op14::Check(c) => {
            if let Some(uid) = &mut c.unique_identifier {
                substitute_uid_text(test_name, uid, uid_map);
            }
        }
        Op14::CreateSplitKey(c) => {
            if let Some(uid) = &mut c.unique_identifier {
                substitute_uid_text(test_name, uid, uid_map);
            }
        }
        Op14::JoinSplitKey(j) => {
            for uid in &mut j.unique_identifier {
                substitute_uid_text(test_name, uid, uid_map);
            }
        }
        Op14::DeriveKey(d) => {
            for uid in &mut d.unique_identifier {
                substitute_uid_text(test_name, uid, uid_map);
            }
        }
        Op14::ReKey(r) => {
            if let Some(uid) = &mut r.unique_identifier {
                substitute_uid_text(test_name, uid, uid_map);
            }
        }
        Op14::Locate(l) => {
            let template = l
                .template_attribute
                .as_mut()
                .and_then(|t| t.attribute.as_mut());
            for attr in l.attribute.iter_mut().chain(template).flatten() {
                substitute_attribute_link_v14(test_name, attr, uid_map);
            }
        }
        Op14::Register(r) => {
            for attr in r.template_attribute.attribute.iter_mut().flatten() {
                substitute_attribute_link_v14(test_name, attr, uid_map);
            }
        }
        _ => {}
    }
}

fn substitute_op_placeholders_v30(
    test_name: &str,
    op: &mut Op30,
    uid_map: &HashMap<usize, String>,
) {
    match op {
        Op30::Activate(a) => substitute_uid(test_name, &mut a.unique_identifier, uid_map),
        Op30::Get(g) => {
            if let Some(uid) = &mut g.unique_identifier {
                substitute_uid(test_name, uid, uid_map);
            }
            if let Some(kws) = &mut g.key_wrapping_specification {
                if let Some(eki) = &mut kws.encryption_key_information {
                    substitute_uid(test_name, &mut eki.unique_identifier, uid_map);
                }
                if let Some(mki) = &mut kws.mac_or_signature_key_information {
                    substitute_uid(test_name, &mut mki.unique_identifier, uid_map);
                }
            }
        }
        Op30::GetAttributes(g) => {
            if let Some(uid) = &mut g.unique_identifier {
                substitute_uid(test_name, uid, uid_map);
            }
        }
        Op30::GetAttributeList(g) => {
            if let Some(uid) = &mut g.unique_identifier {
                substitute_uid(test_name, uid, uid_map);
            }
        }
        Op30::Destroy(d) => {
            if let Some(uid) = &mut d.unique_identifier {
                substitute_uid(test_name, uid, uid_map);
            }
        }
        Op30::Revoke(r) => {
            if let Some(uid) = &mut r.unique_identifier {
                substitute_uid(test_name, uid, uid_map);
            }
        }
        Op30::AddAttribute(a) => {
            substitute_uid(test_name, &mut a.unique_identifier, uid_map);
            if let cosmian_kmip::kmip_3_0::kmip_attributes::Attribute::Link(link) =
                &mut a.new_attribute
            {
                substitute_linked_uid_in_request(
                    test_name,
                    &mut link.linked_object_identifier,
                    uid_map,
                );
            }
        }
        Op30::DeleteAttribute(d) => {
            if let Some(uid) = &mut d.unique_identifier {
                substitute_uid(test_name, uid, uid_map);
            }
        }
        Op30::SetAttribute(s) => {
            if let Some(uid) = &mut s.unique_identifier {
                substitute_uid(test_name, uid, uid_map);
            }
            if let cosmian_kmip::kmip_3_0::kmip_attributes::Attribute::Link(link) =
                &mut s.new_attribute
            {
                substitute_linked_uid_in_request(
                    test_name,
                    &mut link.linked_object_identifier,
                    uid_map,
                );
            }
        }
        Op30::Certify(c) => {
            if let Some(uid) = &mut c.unique_identifier {
                substitute_uid(test_name, uid, uid_map);
            }
        }
        Op30::Export(e) => {
            if let Some(uid) = &mut e.unique_identifier {
                substitute_uid(test_name, uid, uid_map);
            }
            if let Some(kws) = &mut e.key_wrapping_specification {
                if let Some(eki) = &mut kws.encryption_key_information {
                    substitute_uid(test_name, &mut eki.unique_identifier, uid_map);
                }
                if let Some(mki) = &mut kws.mac_or_signature_key_information {
                    substitute_uid(test_name, &mut mki.unique_identifier, uid_map);
                }
            }
        }
        Op30::Encrypt(enc) => {
            if let Some(uid) = &mut enc.unique_identifier {
                substitute_uid(test_name, uid, uid_map);
            }
        }
        Op30::Decrypt(dec) => {
            if let Some(uid) = &mut dec.unique_identifier {
                substitute_uid(test_name, uid, uid_map);
            }
        }
        Op30::ModifyAttribute(m) => {
            if let Some(uid) = &mut m.unique_identifier {
                substitute_uid(test_name, uid, uid_map);
            }
            if let cosmian_kmip::kmip_3_0::kmip_attributes::Attribute::Link(link) =
                &mut m.new_attribute
            {
                substitute_linked_uid_in_request(
                    test_name,
                    &mut link.linked_object_identifier,
                    uid_map,
                );
            }
        }
        Op30::Sign(s) => {
            if let Some(uid) = &mut s.unique_identifier {
                substitute_uid(test_name, uid, uid_map);
            }
        }
        Op30::SignatureVerify(v) => {
            if let Some(uid) = &mut v.unique_identifier {
                substitute_uid(test_name, uid, uid_map);
            }
        }
        Op30::MAC(m) => {
            if let Some(uid) = &mut m.unique_identifier {
                substitute_uid(test_name, uid, uid_map);
            }
        }
        Op30::MACVerify(mv) => {
            substitute_uid(test_name, &mut mv.unique_identifier, uid_map);
        }
        Op30::Check(c) => {
            if let Some(uid) = &mut c.unique_identifier {
                substitute_uid(test_name, uid, uid_map);
            }
        }
        Op30::ReKey(r) => {
            if let Some(uid) = &mut r.unique_identifier {
                substitute_uid(test_name, uid, uid_map);
            }
        }
        Op30::Locate(l) => {
            substitute_attribute_links_v30(test_name, &mut l.attributes, uid_map);
        }
        Op30::Register(r) => {
            substitute_attribute_links_v30(test_name, &mut r.attributes, uid_map);
        }
        _ => {}
    }
}

fn fallback_substitute_with_last_uid_v30(
    test_name: &str,
    op: &mut Op30,
    uid_map: &HashMap<usize, String>,
    last_uid: Option<&str>,
) {
    fn maybe_fix_uid(
        test_name: &str,
        uid: &mut impl crate::tests::xml::UniqueIdentifierAccess,
        uid_map: &HashMap<usize, String>,
        last: &str,
    ) {
        if let Some(s) = uid.as_text_string_mut()
            && let Some(idx) = parse_uid_placeholder_index(test_name, s)
            && !uid_map.contains_key(&idx)
        {
            *s = last.to_owned();
        }
    }

    let Some(last) = last_uid else {
        return;
    };

    match op {
        Op30::Get(g) => {
            if let Some(uid) = &mut g.unique_identifier {
                maybe_fix_uid(test_name, uid, uid_map, last);
            }
        }
        Op30::GetAttributes(g) => {
            if let Some(uid) = &mut g.unique_identifier {
                maybe_fix_uid(test_name, uid, uid_map, last);
            }
        }
        Op30::GetAttributeList(g) => {
            if let Some(uid) = &mut g.unique_identifier {
                maybe_fix_uid(test_name, uid, uid_map, last);
            }
        }
        Op30::Destroy(d) => {
            if let Some(uid) = &mut d.unique_identifier {
                maybe_fix_uid(test_name, uid, uid_map, last);
            }
        }
        Op30::Revoke(r) => {
            if let Some(uid) = &mut r.unique_identifier {
                maybe_fix_uid(test_name, uid, uid_map, last);
            }
        }
        Op30::AddAttribute(a) => {
            maybe_fix_uid(test_name, &mut a.unique_identifier, uid_map, last);
        }
        Op30::DeleteAttribute(d) => {
            if let Some(uid) = &mut d.unique_identifier {
                maybe_fix_uid(test_name, uid, uid_map, last);
            }
        }
        Op30::SetAttribute(s) => {
            if let Some(uid) = &mut s.unique_identifier {
                maybe_fix_uid(test_name, uid, uid_map, last);
            }
        }
        Op30::Export(e) => {
            if let Some(uid) = &mut e.unique_identifier {
                maybe_fix_uid(test_name, uid, uid_map, last);
            }
        }
        Op30::Encrypt(enc) => {
            if let Some(uid) = &mut enc.unique_identifier {
                maybe_fix_uid(test_name, uid, uid_map, last);
            }
        }
        Op30::Decrypt(dec) => {
            if let Some(uid) = &mut dec.unique_identifier {
                maybe_fix_uid(test_name, uid, uid_map, last);
            }
        }
        Op30::ModifyAttribute(m) => {
            if let Some(uid) = &mut m.unique_identifier {
                maybe_fix_uid(test_name, uid, uid_map, last);
            }
        }
        Op30::Sign(s) => {
            if let Some(uid) = &mut s.unique_identifier {
                maybe_fix_uid(test_name, uid, uid_map, last);
            }
        }
        Op30::SignatureVerify(v) => {
            if let Some(uid) = &mut v.unique_identifier {
                maybe_fix_uid(test_name, uid, uid_map, last);
            }
        }
        Op30::MAC(m) => {
            if let Some(uid) = &mut m.unique_identifier {
                maybe_fix_uid(test_name, uid, uid_map, last);
            }
        }
        Op30::MACVerify(mv) => {
            maybe_fix_uid(test_name, &mut mv.unique_identifier, uid_map, last);
        }
        Op30::Check(c) => {
            if let Some(uid) = &mut c.unique_identifier {
                maybe_fix_uid(test_name, uid, uid_map, last);
            }
        }
        _ => {}
    }
}

// Substitute a placeholder LinkedObjectIdentifier within KMIP 2.1 request payloads.
// Recognizes raw (uid-N / $UNIQUE_IDENTIFIER_N) and namespaced (test-name-uid-N) placeholders
// and replaces them using the provided uid_map.
fn substitute_linked_uid_in_request(
    test_name: &str,
    uid: &mut impl crate::tests::xml::UniqueIdentifierAccess,
    uid_map: &HashMap<usize, String>,
) {
    if let Some(s) = uid.as_text_string_mut()
        && let Some(index) = parse_uid_placeholder_index(test_name, s)
        && let Some(real) = uid_map.get(&index)
    {
        *s = real.clone();
    }
}

// Substitute placeholder LinkedObjectIdentifiers in the Link attributes of a KMIP 2.1
// Attributes structure (Register attributes, Locate filter).
fn substitute_attribute_links(
    test_name: &str,
    attributes: &mut cosmian_kmip::kmip_2_1::kmip_attributes::Attributes,
    uid_map: &HashMap<usize, String>,
) {
    for link in attributes.link.iter_mut().flatten() {
        substitute_linked_uid_in_request(test_name, &mut link.linked_object_identifier, uid_map);
    }
    // A Locate filter on the Unique Identifier attribute names the object by placeholder: left
    // as is it would match nothing (or a foreign object that has that literal identifier).
    if let Some(uid) = &mut attributes.unique_identifier {
        substitute_uid(test_name, uid, uid_map);
    }
}

// KMIP 3.0 counterpart of `substitute_attribute_links`.
fn substitute_attribute_links_v30(
    test_name: &str,
    attributes: &mut cosmian_kmip::kmip_3_0::kmip_attributes::Attributes,
    uid_map: &HashMap<usize, String>,
) {
    for link in attributes.link.iter_mut().flatten() {
        substitute_linked_uid_in_request(test_name, &mut link.linked_object_identifier, uid_map);
    }
    if let Some(uid) = &mut attributes.unique_identifier {
        substitute_uid(test_name, uid, uid_map);
    }
}

// KMIP 1.x counterpart of `substitute_attribute_links` for one attribute.
fn substitute_attribute_link_v14(
    test_name: &str,
    attribute: &mut cosmian_kmip::kmip_1_4::kmip_attributes::Attribute,
    uid_map: &HashMap<usize, String>,
) {
    use cosmian_kmip::kmip_1_4::kmip_attributes::Attribute;
    match attribute {
        Attribute::Link(link) => {
            substitute_uid_text(test_name, &mut link.linked_object_identifier, uid_map);
        }
        // a Locate filter on the Unique Identifier attribute (see `substitute_attribute_links`)
        Attribute::UniqueIdentifier(uid) => substitute_uid_text(test_name, uid, uid_map),
        _ => {}
    }
}

fn substitute_uid_text(test_name: &str, uid: &mut String, uid_map: &HashMap<usize, String>) {
    if let Some(index) = parse_uid_placeholder_index(test_name, uid)
        && let Some(real) = uid_map.get(&index)
    {
        *uid = real.clone();
    }
}

fn substitute_uid(
    test_name: &str,
    uid: &mut impl crate::tests::xml::UniqueIdentifierAccess,
    uid_map: &HashMap<usize, String>,
) {
    if let Some(s) = uid.as_text_string_mut()
        && let Some(index) = parse_uid_placeholder_index(test_name, s)
        && let Some(real) = uid_map.get(&index)
    {
        *s = real.clone();
    }
}

// Single source of truth to parse placeholder index from a UniqueIdentifier text string.
// Supports raw (uid-N / $UNIQUE_IDENTIFIER_N) and namespaced (test-name-uid-N) placeholders.
fn parse_uid_placeholder_index(test_name: &str, s: &str) -> Option<usize> {
    s.strip_prefix(&format!("{test_name}-uid-"))
        .and_then(|n| n.parse::<usize>().ok())
        .map_or_else(
            || {
                s.strip_prefix("uid-")
                    .and_then(|n| n.parse::<usize>().ok())
                    .map_or_else(
                        || {
                            s.strip_prefix("$UNIQUE_IDENTIFIER_")
                                .and_then(|rest| rest.parse::<usize>().ok())
                        },
                        Some,
                    )
            },
            Some,
        )
}

#[cfg(test)]
mod injection_tests {
    use cosmian_kms_client::cosmian_kmip::{
        kmip_0::kmip_messages::{
            RequestMessage, RequestMessageBatchItemVersioned, RequestMessageHeader,
        },
        kmip_2_1::kmip_operations::{Decrypt, Operation},
    };

    use super::*;

    // Build a minimal RequestMessage containing a single Decrypt operation
    fn build_request(dec: Decrypt) -> RequestMessage {
        RequestMessage {
            request_header: RequestMessageHeader {
                protocol_version: kmip_0::kmip_types::ProtocolVersion {
                    protocol_version_major: 2,
                    protocol_version_minor: 1,
                },
                maximum_response_size: None,
                asynchronous_indicator: None,
                authentication: None,
                attestation_capable_indicator: None,
                attestation_type: None,
                batch_error_continuation_option: None,
                batch_order_option: None,
                batch_count: 1,
                client_correlation_value: None,
                server_correlation_value: None,
                time_stamp: None,
            },
            batch_item: vec![RequestMessageBatchItemVersioned::V21(Box::new(
                kmip_2_1::kmip_messages::RequestMessageBatchItem::new(Operation::Decrypt(
                    Box::new(dec),
                )),
            ))],
        }
    }

    #[test]
    fn injects_only_empty_fields() {
        let ciphertext = vec![1, 2, 3];
        let iv = vec![4, 5];
        let tag = vec![6, 7, 8, 9];

        // Pre-populate data (should NOT be overwritten), leave iv & tag empty placeholders
        let dec = Decrypt {
            data: Some(vec![9, 9, 9]),
            i_v_counter_nonce: Some(Vec::new().into()),
            authenticated_encryption_tag: Some(Vec::new().into()),
            ..Default::default()
        };
        let mut req = build_request(dec);
        let mut pr = PrepareRequest::new(req.clone(), "injection_tests");
        pr.encrypt_artifacts_by_aad = AadArtifactsMap::default();
        pr.last_encrypt_artifacts = Some((ciphertext, iv.clone(), tag.clone()));
        pr.inject_decrypt_artifacts();
        req = pr.request;

        let RequestMessageBatchItemVersioned::V21(inner) = &req.batch_item[0] else {
            panic!("not v21")
        };
        let Operation::Decrypt(dec) = &inner.request_payload else {
            panic!("not decrypt")
        };
        // Data preserved
        assert_eq!(dec.data.as_ref().unwrap(), &vec![9, 9, 9]);
        // IV and Tag injected
        assert_eq!(dec.i_v_counter_nonce.as_ref().unwrap(), &iv);
        assert_eq!(dec.authenticated_encryption_tag.as_ref().unwrap(), &tag);
    }

    #[test]
    fn injects_all_when_missing() {
        let ciphertext = vec![10];
        let iv = vec![11];
        let tag = vec![12];
        let dec = Decrypt::default(); // all None
        let mut req = build_request(dec);
        let mut pr = PrepareRequest::new(req.clone(), "injection_tests");
        pr.encrypt_artifacts_by_aad = AadArtifactsMap::default();
        pr.last_encrypt_artifacts = Some((ciphertext.clone(), iv.clone(), tag.clone()));
        pr.inject_decrypt_artifacts();
        req = pr.request;
        let RequestMessageBatchItemVersioned::V21(inner) = &req.batch_item[0] else {
            panic!("not v21")
        };
        let Operation::Decrypt(dec) = &inner.request_payload else {
            panic!("not decrypt")
        };
        assert_eq!(dec.data.as_ref().unwrap(), &ciphertext);
        assert_eq!(dec.i_v_counter_nonce.as_ref().unwrap(), &iv);
        assert_eq!(dec.authenticated_encryption_tag.as_ref().unwrap(), &tag);
    }

    #[test]
    fn injects_when_placeholders_present_v21() {
        // Placeholders should be replaced even if the fields are present but contain placeholder markers
        let ciphertext = vec![0xAA, 0xBB];
        let iv = vec![0x01, 0x02, 0x03];
        let tag = vec![0xCC, 0xDD, 0xEE];

        let dec = Decrypt {
            data: Some(b"$DATA_25".to_vec()),
            i_v_counter_nonce: Some(b"$IV_COUNTER_NONCE".to_vec().into()),
            authenticated_encryption_tag: Some(b"$AUTHENTICATED_ENCRYPTION_TAG".to_vec().into()),
            ..Default::default()
        };
        let mut req = build_request(dec);
        let mut pr = PrepareRequest::new(req.clone(), "injection_tests");
        pr.encrypt_artifacts_by_aad = AadArtifactsMap::default();
        pr.last_encrypt_artifacts = Some((ciphertext.clone(), iv.clone(), tag.clone()));
        pr.inject_decrypt_artifacts();
        req = pr.request;

        let RequestMessageBatchItemVersioned::V21(inner) = &req.batch_item[0] else {
            panic!("not v21")
        };
        let Operation::Decrypt(dec) = &inner.request_payload else {
            panic!("not decrypt")
        };
        assert_eq!(dec.data.as_ref().unwrap(), &ciphertext);
        assert_eq!(dec.i_v_counter_nonce.as_ref().unwrap(), &iv);
        assert_eq!(dec.authenticated_encryption_tag.as_ref().unwrap(), &tag);
    }
}
