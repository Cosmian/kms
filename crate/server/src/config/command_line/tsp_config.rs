use clap::Args;
use serde::{Deserialize, Serialize};

/// Configuration for the TSP (Time-Stamp Protocol, RFC 3161) Timestamping Authority endpoint.
///
/// When `tsp_enabled = true` the KMS exposes `POST /tsp` (`application/timestamp-query` in,
/// `application/timestamp-reply` out, RFC 3161 §3.4). Requests are authenticated like
/// every other KMS request, and the caller needs the `sign` right on the TSA private key.
/// The hash algorithms SHA-256, SHA-384 and SHA-512 are accepted, SHA-1 never is.
///
/// In `kms.toml` these keys live under the `[tsp]` section:
/// ```toml
/// [tsp]
/// tsp_enabled = false
/// tsp_signing_key_uid = "..."
/// tsp_policy_oid = "1.3.6.1.4.1.99999.1"
/// tsp_accuracy_seconds = 1
/// tsp_include_tsa_name = true
/// ```
#[derive(Args, Clone, Debug, Deserialize, Serialize)]
#[serde(default)]
pub struct TspConfig {
    /// Enable the Timestamping Authority endpoint at `POST /tsp`.
    ///
    /// When `false` (default) the `/tsp` route returns 404.
    #[clap(
        long = "tsp-enabled",
        id = "tsp_enabled",
        value_name = "TSP_ENABLED",
        default_value = "false",
        verbatim_doc_comment
    )]
    #[serde(rename = "tsp_enabled")]
    pub enabled: bool,

    /// UID of the TSA certificate in the KMS, or of its private key (an RSA or elliptic-curve
    /// key held by the KMS, not in an HSM). Must be set when `tsp_enabled = true`.
    ///
    /// The certificate must have an extended key usage whose only purpose is `timeStamping`,
    /// marked critical (RFC 3161 §2.3), for example one issued with
    /// `extendedKeyUsage = critical, timeStamping`, and be linked to the private key. The
    /// `sign` right on the private key is required of every caller; grant it to the users of
    /// the TSA. The certificate must not be a CA certificate: `cA`, `keyCertSign` and
    /// `cRLSign` are refused.
    #[clap(
        long = "tsp-signing-key-uid",
        id = "tsp_signing_key_uid",
        value_name = "TSP_SIGNING_KEY_UID",
        verbatim_doc_comment
    )]
    #[serde(rename = "tsp_signing_key_uid")]
    pub signing_key_uid: Option<String>,

    /// TSA policy OID, in dotted form, put in every token (RFC 3161 §2.4.2).
    ///
    /// A request that names another policy is refused. Use an OID of an arc you own.
    /// Must be set when `tsp_enabled = true`.
    #[clap(
        long = "tsp-policy-oid",
        id = "tsp_policy_oid",
        value_name = "TSP_POLICY_OID",
        verbatim_doc_comment
    )]
    #[serde(rename = "tsp_policy_oid")]
    pub policy_oid: Option<String>,

    /// `accuracy.seconds` put in every token: how far the TSA clock may differ from UTC
    /// (RFC 3161 §2.4.2). `0` leaves the field out.
    #[clap(
        long = "tsp-accuracy-seconds",
        id = "tsp_accuracy_seconds",
        value_name = "TSP_ACCURACY_SECONDS",
        default_value = "1",
        verbatim_doc_comment
    )]
    #[serde(rename = "tsp_accuracy_seconds")]
    pub accuracy_seconds: u16,

    /// Put the subject of the TSA certificate in the token (`TSTInfo.tsa`, RFC 3161 §2.4.2).
    #[clap(
        long = "tsp-include-tsa-name",
        id = "tsp_include_tsa_name",
        value_name = "TSP_INCLUDE_TSA_NAME",
        default_value_t = true,
        action = clap::ArgAction::Set,
        verbatim_doc_comment
    )]
    #[serde(rename = "tsp_include_tsa_name")]
    pub include_tsa_name: bool,
}

impl Default for TspConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            signing_key_uid: None,
            policy_oid: None,
            accuracy_seconds: 1,
            include_tsa_name: true,
        }
    }
}
