use clap::Args;
use serde::{Deserialize, Serialize};

/// Configuration for the CMC (Certificate Management over CMS, RFC 5272) endpoint.
///
/// When `cmc_enabled = true` the KMS exposes `POST /cmc` (`application/pkcs7-mime`
/// `smime-type=CMC-request` or a bare `application/pkcs10` in, `CMC-response` or `certs-only`
/// out, RFC 5273 §3). Requests are authenticated
/// like every other KMS request. The caller needs the `certify` right on the CA certificate
/// and on its private key, the `create` right to store the issued certificates, and the
/// `revoke` right on a certificate to revoke it; certificates are issued with the regular
/// KMIP `Certify` pipeline under the `cmc_template` issuance policy and belong to the caller.
///
/// In `kms.toml` these keys live under the `[cmc]` section:
/// ```toml
/// [cmc]
/// cmc_enabled = false
/// cmc_ca_uid = "..."
/// cmc_template = "..."
/// ```
#[derive(Args, Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct CmcConfig {
    /// Enable the CMC endpoint at `POST /cmc`.
    ///
    /// When `false` (default) the `/cmc` route returns 404.
    #[clap(
        long = "cmc-enabled",
        id = "cmc_enabled",
        value_name = "CMC_ENABLED",
        default_value = "false",
        verbatim_doc_comment
    )]
    #[serde(rename = "cmc_enabled")]
    pub enabled: bool,

    /// UID of the CA certificate object in the KMS that signs the certificates issued through
    /// CMC and the CMC responses. Its private key must be linked to the certificate and held by
    /// the KMS (not a non-extractable HSM key). Must be set when `cmc_enabled = true`.
    #[clap(
        long = "cmc-ca-uid",
        id = "cmc_ca_uid",
        value_name = "CMC_CA_UID",
        verbatim_doc_comment
    )]
    #[serde(rename = "cmc_ca_uid")]
    pub ca_uid: Option<String>,

    /// Name of the `[templates.<name>]` section whose issuance policy (key type and size,
    /// EKU, Subject/SAN patterns, validity) is enforced on every CMC certification request.
    ///
    /// Required when `cmc_enabled = true`. A PKCS#10 request may only ask for the extensions
    /// the template allows (no CA certificate), and every issued certificate carries the
    /// enrolled-certificate policy: it is never accepted as a KMS user.
    #[clap(
        long = "cmc-template",
        id = "cmc_template",
        value_name = "CMC_TEMPLATE",
        verbatim_doc_comment
    )]
    #[serde(rename = "cmc_template")]
    pub template: Option<String>,
}
