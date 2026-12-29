mod command_line;
mod params;
pub mod wizard;

pub use command_line::*;
pub use params::{
    AuditBackendParams, AuditCheckpointParams, CmcParams, ConfigLoader, EstParams, EventsParams,
    HsmInstanceParams, JwtSubjectAuth, KmipPolicyParams, OcspParams, OpenTelemetryConfig,
    ProxyParams, ScepParams, ServerParams, TlsParams, TspParams, UiParams, UnauthenticatedBind,
    VaultParams,
};

#[derive(Debug, Clone)]
pub struct IdpConfig {
    pub jwt_issuer_uri: String,
    pub jwks_uri: Option<String>,
    pub jwt_audience: Option<Vec<String>>, // Optional list of allowed audiences
    /// Listed in `--jwt-trust-authorization-claims`: its `roles`/`as_rid` claims are used.
    pub trust_authorization_claims: bool,
}
