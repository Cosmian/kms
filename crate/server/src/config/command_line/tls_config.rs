use std::{fmt::Display, path::PathBuf};

use clap::Args;
use clap_config_fallback::ConfigArgs;
use serde::{Deserialize, Serialize};

#[derive(Args, ConfigArgs, Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
#[derive(Default)]
pub struct TlsConfig {
    /// The KMS server optional PKCS#12 Certificates and Key file as an alternative
    /// to providing the key, certificate and chain in PEM format.
    /// When provided, the Socket and HTTP server will start in TLS Mode.
    #[cfg(feature = "non-fips")]
    #[clap(
        long,
        env = "KMS_TLS_P12_FILE",
        requires = "tls_p12_password",
        verbatim_doc_comment
    )]
    pub tls_p12_file: Option<PathBuf>,

    /// The password to open the PKCS#12 Certificates and Key file
    #[cfg(feature = "non-fips")]
    #[clap(long, env = "KMS_TLS_P12_PASSWORD", verbatim_doc_comment)]
    pub tls_p12_password: Option<String>,

    /// The server's X.509 certificate in PEM format.
    /// Provide a PEM containing the server leaf certificate,
    /// optionally followed by intermediate certificates (full chain). When provided along with
    /// `--tls-key-file`, the servers will start in TLS mode.
    /// Do not use in combination with `--tls-p12-file`.
    #[clap(long, env = "KMS_TLS_CERT_FILE", verbatim_doc_comment)]
    pub tls_cert_file: Option<PathBuf>,

    /// The server's private key in PEM format (PKCS#8 or traditional format).
    /// Must correspond to the certificate in `--tls-cert-file`.
    /// Do not use in combination with `--tls-p12-file`.
    #[clap(long, env = "KMS_TLS_KEY_FILE", verbatim_doc_comment)]
    pub tls_key_file: Option<PathBuf>,

    /// Optional certificate chain in PEM format (intermediate CAs).
    /// If not provided, the chain may be appended to `--tls-cert-file` instead.
    /// Do not use in combination with `--tls-p12-file`.
    #[clap(long, env = "KMS_TLS_CHAIN_FILE", verbatim_doc_comment)]
    pub tls_chain_file: Option<PathBuf>,

    /// The server's optional X. 509 certificate in PEM format validates the client certificate presented for authentication.
    /// If provided, clients must present a certificate signed by this authority for authentication.
    /// Mandatory to start the socket server.
    #[clap(long, env = "KMS_CLIENTS_CA_CERT_FILE", verbatim_doc_comment)]
    pub clients_ca_cert_file: Option<PathBuf>,

    /// Directory of PEM certificate revocation lists (CRLs) used to reject revoked client
    /// certificates presented for mTLS authentication.
    /// The directory must be in OpenSSL hashed-directory format (run `openssl rehash <dir>`):
    /// one `<issuer-subject-hash>.r0` (then `.r1`, ...) file per issuing CA.
    /// When set, the CRL of the CA that issued each client certificate must be present and
    /// not expired, otherwise the client is rejected (fail-closed). A renewed CRL must be added
    /// under the next suffix (`.r1`, `.r2`, ...) and is then picked up without restarting the
    /// server; an overwritten `.rN` file is not reloaded until restart.
    /// Requires `--clients-ca-cert-file`.
    #[clap(long, env = "KMS_CLIENTS_CRL_DIR", verbatim_doc_comment)]
    pub clients_crl_dir: Option<PathBuf>,

    /// Colon-separated list of TLS cipher suites to enable:
    /// Example: --tls-cipher-suites `"TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256"`
    /// If not specified, OpenSSL default cipher suites will be used:
    /// ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:ECDHE-ECDSA-AES128-GCM-SHA256:\
    /// ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:\
    /// DHE-RSA-AES128-GCM-SHA256:DHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-AES128-SHA256:ECDHE-RSA-AES128-SHA256:\
    /// ECDHE-ECDSA-AES128-SHA:ECDHE-RSA-AES256-SHA384:ECDHE-RSA-AES128-SHA:ECDHE-ECDSA-AES256-SHA384:\
    /// ECDHE-ECDSA-AES256-SHA:ECDHE-RSA-AES256-SHA:DHE-RSA-AES128-SHA256:DHE-RSA-AES128-SHA:\
    /// DHE-RSA-AES256-SHA256:DHE-RSA-AES256-SHA:ECDHE-ECDSA-DES-CBC3-SHA:ECDHE-RSA-DES-CBC3-SHA:\
    /// EDH-RSA-DES-CBC3-SHA:AES128-GCM-SHA256:AES256-GCM-SHA384:AES128-SHA256:AES256-SHA256:AES128-SHA:\
    /// AES256-SHA:DES-CBC3-SHA:!DSS"
    /// Otherwise, the ANSSI TLS 1.2 guide recommends prioritizing AEAD suites using ECDHE
    /// key exchange, with AES-GCM/AES-CCM (preferred) and ChaCha20-Poly1305 as an acceptable
    /// alternative.
    ///
    /// Example (TLS 1.2):
    /// `TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384:TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256:TLS_ECDHE_ECDSA_WITH_AES_256_CCM:TLS_ECDHE_ECDSA_WITH_AES_128_CCM:TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256:TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384:TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256:TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256`
    #[clap(long, env = "KMS_TLS_CIPHER_SUITES", verbatim_doc_comment)]
    pub tls_cipher_suites: Option<String>,

    /// Colon-separated list of TLS key-exchange groups, in preference order (OpenSSL
    /// `SSL_CTX_set1_groups_list` syntax). Applies to the HTTPS and the KMIP socket listeners.
    /// Example: `X25519MLKEM768:SecP256r1MLKEM768`, hybrid post-quantum groups only for TLS 1.3.
    /// The list does not restrict the DHE key exchange of TLS 1.2: to refuse every classical key
    /// exchange also set `--tls-cipher-suites` to TLS 1.3 suites only, which makes TLS 1.3 the minimum.
    /// If not specified, the OpenSSL default list is used (X25519MLKEM768 first with OpenSSL 3.6).
    /// An unknown group name makes the server fail at startup.
    #[clap(long, env = "KMS_TLS_GROUPS", verbatim_doc_comment)]
    pub tls_groups: Option<String>,
}

impl TlsConfig {
    /// Returns `true` if TLS will be active on the HTTP listener.
    ///
    /// TLS is active when either:
    /// - A PEM certificate **and** private key are both configured, or
    /// - A PKCS#12 bundle is configured (non-FIPS only).
    #[must_use]
    pub const fn is_tls_enabled(&self) -> bool {
        #[cfg(feature = "non-fips")]
        if self.tls_p12_file.is_some() {
            return true;
        }
        self.tls_cert_file.is_some() && self.tls_key_file.is_some()
    }
}

impl Display for TlsConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        #[cfg(feature = "non-fips")]
        {
            if self.tls_p12_file.is_some() {
                write!(f, "Pkcs12 file: {:?}, ", self.tls_p12_file.as_ref())?;
                if self.tls_p12_password.is_some() {
                    write!(f, "password: [****], ")?;
                }
                return write!(
                    f,
                    "clients' CA cert file: {:?}, clients' CRL dir: {:?}, cipher suites: {:?}, TLS groups: {:?}",
                    self.clients_ca_cert_file.as_ref(),
                    self.clients_crl_dir.as_ref(),
                    self.tls_cipher_suites.as_ref(),
                    self.tls_groups.as_ref()
                );
            }
        }
        {
            if self.tls_cert_file.is_some() && self.tls_key_file.is_some() {
                return write!(
                    f,
                    "PEM cert: {:?}, key: {:?}, chain: {:?}, clients' CA cert file: {:?}, clients' CRL dir: {:?}, cipher suites: {:?}, TLS groups: {:?}",
                    self.tls_cert_file.as_ref(),
                    self.tls_key_file.as_ref(),
                    self.tls_chain_file.as_ref(),
                    self.clients_ca_cert_file.as_ref(),
                    self.clients_crl_dir.as_ref(),
                    self.tls_cipher_suites.as_ref(),
                    self.tls_groups.as_ref()
                );
            }
        }
        write!(f, "No TLS config")
    }
}

impl std::fmt::Debug for TlsConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_fmt(format_args!("{self}"))
    }
}
