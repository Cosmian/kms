use std::{
    hash::{DefaultHasher, Hash, Hasher},
    sync::Arc,
};

use actix_web::{HttpMessage, HttpRequest};
use base64::{
    Engine,
    engine::{general_purpose, general_purpose::URL_SAFE_NO_PAD},
};
use clap::crate_version;
use cosmian_kms_server_database::reexport::{
    cosmian_kmip::{
        kmip_0::kmip_types::{BlockCipherMode, ErrorReason, KeyWrapType},
        kmip_2_1::{
            kmip_data_structures::{KeyMaterial, KeyValue},
            kmip_objects::ObjectType,
            kmip_operations::{Decrypt, Encrypt, Get, GetResponse},
            kmip_types::{CryptographicParameters, KeyFormatType, UniqueIdentifier},
        },
    },
    cosmian_kms_crypto::{
        CryptoResultHelper,
        crypto::{is_fips_build, rsa::sign_rsa_digest_with_algorithm},
    },
};
use cosmian_logger::{debug, info, trace};
use openssl::{
    hash::MessageDigest,
    md::Md,
    pkey::{PKey, Private},
    pkey_ctx::PkeyCtx,
    rsa::{Padding, Rsa},
    sign::Signer,
};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use url::Url;
use zeroize::Zeroizing;

use super::GoogleCseConfig;
use crate::{
    core::{
        KMS,
        certificate::{is_blocked_hostname, is_blocked_ip},
        operations::{decrypt, encrypt},
    },
    error::KmsError,
    kms_ensure,
    middlewares::{AuthMethod, AuthenticatedUser, UserId},
    result::KResult,
    routes::{
        google_cse::{
            build_google_cse_url,
            jwt::{
                PrivilegedCaller, privileged_denied, validate_cse_authorization_token,
                validate_cse_privileged_token, validate_tokens,
            },
        },
        utils::ensure_active,
    },
};

const NONCE_LENGTH: usize = 12;
const TAG_LENGTH: usize = 16;
pub(crate) const GOOGLE_CSE_ID: &str = "google_cse";

/// Validates that a KACLS URL is safe to call and returns the HTTP client to call it with
/// (SSRF mitigation): HTTPS only, no internal hostname, and no private, loopback or
/// link-local IPv4/IPv6 target, whether given literally or obtained by resolving the
/// hostname. The checked address is pinned on the client so a second DNS answer cannot
/// redirect the request (DNS rebinding), and redirects are never followed.
async fn kacls_client(url_str: &str) -> KResult<Client> {
    let invalid = |msg: &str| KmsError::InvalidRequest(format!("original_kacls_url {msg}"));
    let parsed = Url::parse(url_str).map_err(|e| invalid(&format!("is invalid: {e}")))?;
    if parsed.scheme() != "https" {
        return Err(invalid("must use HTTPS scheme"));
    }
    let host = parsed
        .host()
        .ok_or_else(|| invalid("must contain a host"))?;
    let blocked_target = || invalid("must not target private or loopback addresses");
    let builder = Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(30));
    let builder = match host {
        url::Host::Ipv4(v4) if is_blocked_ip(v4.into()) => return Err(blocked_target()),
        url::Host::Ipv6(v6) if is_blocked_ip(v6.into()) => return Err(blocked_target()),
        url::Host::Ipv4(_) | url::Host::Ipv6(_) => builder,
        url::Host::Domain(domain) => {
            if is_blocked_hostname(domain) {
                return Err(invalid("must not target internal hostnames"));
            }
            let port = parsed.port_or_known_default().unwrap_or(443);
            let addrs: Vec<std::net::SocketAddr> = tokio::net::lookup_host((domain, port))
                .await
                .map_err(|e| invalid(&format!("host cannot be resolved: {e}")))?
                .collect();
            let Some(first) = addrs.first() else {
                return Err(invalid("host cannot be resolved"));
            };
            if addrs.iter().any(|a| is_blocked_ip(a.ip())) {
                return Err(blocked_target());
            }
            builder.resolve(domain, *first)
        }
    };
    Ok(builder.build()?)
}

#[derive(PartialEq, Eq, strum::IntoStaticStr)]
#[strum(serialize_all = "lowercase")]
pub enum Role {
    Reader,
    Signer,
    Writer,
    Upgrader,
    Migrator,
    Verifier,
    Decrypter,
}

impl Role {
    #[must_use]
    pub fn str(role: &Self) -> &'static str {
        role.into()
    }
}

fn get_hash_algorithm(algorithm: &str) -> Result<MessageDigest, KmsError> {
    match algorithm {
        "sha-256" => Ok(MessageDigest::sha256()),
        "md-5" => Ok(MessageDigest::md5()),
        "sha-1" => Ok(MessageDigest::sha1()),
        "sha-224" => Ok(MessageDigest::sha224()),
        "sha-384" => Ok(MessageDigest::sha384()),
        "sha-512" => Ok(MessageDigest::sha512()),
        "sha3-224" => Ok(MessageDigest::sha3_224()),
        "sha3-256" => Ok(MessageDigest::sha3_256()),
        "sha3-384" => Ok(MessageDigest::sha3_384()),
        "sha3-512" => Ok(MessageDigest::sha3_512()),
        _ => Err(KmsError::InvalidRequest(
            "Invalid spki hash algorithm - can handle : sha-256, md-5, sha-1, sha-224, sha-384, \
             sha-512, sha3-224, sha3-256, sha3-384, sha3-512"
                .to_owned(),
        )),
    }
}

#[derive(Deserialize, Serialize, Debug)]
pub struct StatusResponse {
    pub server_type: String,
    pub vendor_id: String,
    pub version: String,
    pub name: String,
    pub kacls_url: String,
    pub operations_supported: Vec<String>,
}

/// Returns the status of the server.
///
/// # Returns
/// - `StatusResponse`: The status of the server.
#[must_use]
pub fn get_status(kacls_url: &str) -> StatusResponse {
    debug!("get_status");
    StatusResponse {
        server_type: "KACLS".to_owned(),
        vendor_id: "Cosmian".to_owned(),
        version: crate_version!().to_owned(),
        name: "Cosmian KMS".to_owned(),
        kacls_url: kacls_url.to_owned(),
        operations_supported: vec![
            "digest".to_owned(),
            "privatekeydecrypt".to_owned(),
            "privatekeysign".to_owned(),
            "privilegedprivatekeydecrypt".to_owned(),
            "privilegedunwrap".to_owned(),
            "privilegedwrap".to_owned(),
            "rewrap".to_owned(),
            "status".to_owned(),
            "unwrap".to_owned(),
            "wrap".to_owned(),
        ],
    }
}

#[derive(Deserialize, Serialize, Debug)]
pub struct PublicKeyElements {
    pub kty: String,
    #[serde(rename = "use")]
    pub use_: String,
    pub alg: String,
    pub n: String,
    pub e: String,
    pub kid: String,
}

#[derive(Deserialize, Serialize, Debug)]
pub struct CertsResponse {
    keys: Vec<PublicKeyElements>,
}

/// Returns the public key to decode KACLS token for migration.
///
/// # Returns
/// - `CertsResponse`: The elements of RSA public key.
/// # Errors
/// - Error is raised when public RSA key can't be found
pub async fn display_rsa_public_key(kms: &KMS, current_kacls_url: &str) -> KResult<CertsResponse> {
    debug!("get rsa public key on {current_kacls_url}");
    let get_request = Get {
        unique_identifier: Some(UniqueIdentifier::TextString(format!(
            "{GOOGLE_CSE_ID}_rsa_pk"
        ))),
        key_format_type: Some(KeyFormatType::TransparentRSAPublicKey),
        key_wrap_type: Some(KeyWrapType::NotWrapped),
        key_compression_type: None,
        key_wrapping_specification: None,
    };
    let resp = kms
        .get(
            get_request,
            &UserId::from(kms.params.default_username.as_str()),
        )
        .await?;
    if resp.object_type == ObjectType::PublicKey {
        match &resp.object.key_block()?.key_value {
            Some(KeyValue::Structure { key_material, .. }) => match key_material {
                KeyMaterial::TransparentRSAPublicKey {
                    modulus,
                    public_exponent,
                } => Ok(CertsResponse {
                    keys: vec![PublicKeyElements {
                        kty: "RSA".to_owned(),
                        use_: "sig".to_owned(),
                        alg: "RS256".to_owned(),
                        n: URL_SAFE_NO_PAD.encode(modulus.to_bytes_be().1),
                        e: URL_SAFE_NO_PAD.encode(public_exponent.to_bytes_be().1),
                        kid: calculate_hash::<str>(current_kacls_url).to_string(),
                    }],
                }),
                _ => Err(KmsError::InvalidRequest(
                    "Invalid RSA Public key fetch. No exponent and modulus".to_owned(),
                )),
            },
            _ => Err(KmsError::InvalidRequest(
                "Expected structured KeyValue for RSA public key".to_owned(),
            )),
        }
    } else {
        Err(KmsError::InvalidRequest(
            "Invalid RSA Public key fetch.".to_owned(),
        ))
    }
}

#[derive(Serialize, Deserialize, Debug)]
pub struct WrapRequest {
    pub authentication: String,
    pub authorization: String,
    pub key: String,
    #[serde(default)]
    pub reason: String,
}

#[derive(Serialize, Debug, Deserialize)]
pub struct WrapResponse {
    pub wrapped_key: String,
}

/// Records the CSE user in the request extensions so that the audit middleware attributes the
/// event to it: tokens are validated here, not by a middleware.
fn record_cse_user(req_http: &HttpRequest, user: &str, kms: &KMS) {
    req_http.extensions_mut().insert(AuthenticatedUser {
        username: UserId::from(user),
        roles: Vec::new(),
        domain: None,
        auth_method: if kms.params.google_cse.disable_tokens_validation {
            AuthMethod::DefaultUser
        } else {
            AuthMethod::OidcJwt
        },
    });
}

/// Validates the provided authentication and authorization tokens, and extracts the content.
///
/// This function takes the authentication and authorization tokens from the request,
/// along with the CSE configuration, application context, and optional roles. It performs
/// validation on the tokens and extracts the relevant content if the validation is successful.
async fn get_user_and_resource_name(
    req_http: &HttpRequest,
    roles: &[Role],
    authentication_token: &str,
    authorization_token: &str,
    cse_config: &Arc<Option<GoogleCseConfig>>,
    kms: &KMS,
) -> KResult<(String, Option<Vec<u8>>)> {
    if kms.params.google_cse.disable_tokens_validation {
        debug!("no token validation");
        record_cse_user(req_http, &kms.params.default_username, kms);
        Ok((kms.params.default_username.clone(), None))
    } else {
        debug!("validate_tokens");
        let token_extracted_content = validate_tokens(
            authentication_token,
            authorization_token,
            kms,
            cse_config,
            Some(roles),
        )
        .await?;
        record_cse_user(req_http, &token_extracted_content.user, kms);
        Ok((
            token_extracted_content.user,
            token_extracted_content.resource_name,
        ))
    }
}

/// Wraps a Data Encryption Key (DEK) using the specified authentication and authorization tokens.
///
/// See [doc](https://developers.google.com/workspace/cse/reference/wrap) and
/// for more details, see [Encrypt & decrypt data](https://developers.google.com/workspace/cse/guides/encrypt-and-decrypt-data)
/// # Arguments
/// - `request`: The wrap request.
/// - `cse_config`: The Google CSE configuration.
/// - `kms`: The KMS server.
///
/// # Returns
/// - `WrapResponse`: The wrapped key.
///
/// # Errors
/// This function can return an error if there is a problem with the encryption process or if the tokens validation fails.
pub async fn wrap(
    req_http: &HttpRequest,
    request: WrapRequest,
    cse_config: &Arc<Option<GoogleCseConfig>>,
    kms: &KMS,
) -> KResult<WrapResponse> {
    debug!("entering");

    // the possible roles to wrap a key
    let roles = &[Role::Writer, Role::Upgrader];

    // get the user and resource name
    let (user, resource_name) = get_user_and_resource_name(
        req_http,
        roles,
        &request.authentication,
        &request.authorization,
        cse_config,
        kms,
    )
    .await?;

    debug!("wrap dek");
    let wrapped_dek = cse_key_encrypt(request.key, user, resource_name, kms).await?;

    debug!("exiting with success");
    Ok(WrapResponse {
        wrapped_key: wrapped_dek,
    })
}

#[derive(Serialize, Deserialize, Debug)]
pub struct UnwrapRequest {
    pub authentication: String,
    pub authorization: String,
    #[serde(default)]
    pub reason: String,
    pub wrapped_key: String,
}

#[derive(Deserialize, Serialize, Debug)]
pub struct UnwrapResponse {
    pub key: String,
}

/// Unwraps a wrapped Data Encryption Key (DEK) using the specified authentication and authorization tokens.
///
/// See [doc](https://developers.google.com/workspace/cse/reference/wrap) and
/// for more details, see [Encrypt & decrypt data](https://developers.google.com/workspace/cse/guides/encrypt-and-decrypt-data)
/// # Arguments
/// - `req_http`: The HTTP request.
/// - `request`: The unwrap request.
/// - `cse_config`: The Google CSE configuration.
/// - `kms`: The KMS server.
///
/// # Returns
/// - `UnwrapResponse`: The unwrapped key.
///
/// # Errors
/// This function can return an error if there is a problem with the decryption process or if the tokens validation fails.
pub async fn unwrap(
    req_http: &HttpRequest,
    request: UnwrapRequest,
    cse_config: &Arc<Option<GoogleCseConfig>>,
    kms: &KMS,
) -> KResult<UnwrapResponse> {
    debug!("entering");

    // the possible roles to unwrap a key
    let roles = &[Role::Writer, Role::Reader];

    // get the user and resource name
    let (user, resource_name) = get_user_and_resource_name(
        req_http,
        roles,
        &request.authentication,
        &request.authorization,
        cse_config,
        kms,
    )
    .await?;

    debug!("unwrap key");
    // AES-GCM only: a KMS <= 4.18 DEK is not bound to `resource_name` (cse_wrapped_dek_decrypt)
    let data =
        cse_wrapped_key_decrypt(&request.wrapped_key, &user, resource_name.as_deref(), kms).await?;
    debug!("exiting with success");
    Ok(UnwrapResponse {
        key: general_purpose::STANDARD.encode(data),
    })
}

/// Request to perform a private key signature.
/// The `digest` is signed using unwrapped `wrapped_private_key`,
/// and using `algorithm`.
///
/// Technical specifications of components from this request
/// can be found here: <https://support.google.com/a/answer/7300887>
#[derive(Serialize, Deserialize, Debug)]
pub struct PrivateKeySignRequest {
    pub authentication: String,
    pub authorization: String,
    /// The algorithm that was used to encrypt the Data Encryption Key (DEK) in envelope encryption.
    pub algorithm: String,
    /// Base64-encoded message digest.
    /// The digest of the DER encoded `SignedAttributes`.
    /// This value is unpadded. Max size: 128B
    pub digest: String,
    /// The salt length to use, if the signature algorithm is RSASSA-PSS.
    /// If the signature algorithm is not RSASSA-PSS, this field is ignored.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rsa_pss_salt_length: Option<i32>,
    /// A passthrough JSON string providing additional context about the operation. The JSON provided should be sanitized before being displayed. Max size: 1 KB.
    #[serde(default)]
    pub reason: String,
    /// The base64-encoded wrapped private key. Max size: 8 KB.
    pub wrapped_private_key: String,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct PrivateKeySignResponse {
    pub signature: String,
}

/// Unwraps a wrapped private key and then signs the digest provided by the client.
///
/// See Google documentation:
/// - Private Key Sign endpoint: <https://developers.google.com/workspace/cse/reference/private-key-sign>
/// - S/MIME certificate profiles: <https://support.google.com/a/answer/7300887>
/// # Arguments
/// - `req_http`: The HTTP request.
/// - `request`: The private key sign request.
/// - `cse_config`: The Google CSE configuration.
/// - `kms`: The KMS server.
///
/// # Returns
/// - `PrivateKeySignResponse`: The signature.
///
/// # Errors
/// This function can return an error if there is a problem with the encryption process or if the tokens validation fails.
pub async fn private_key_sign(
    req_http: &HttpRequest,
    request: PrivateKeySignRequest,
    cse_config: &Arc<Option<GoogleCseConfig>>,
    kms: &KMS,
) -> KResult<PrivateKeySignResponse> {
    debug!("entering");
    let roles: &[Role; 1] = &[Role::Signer];

    // get the user and resource name
    let (user, _resource_name) = get_user_and_resource_name(
        req_http,
        roles,
        &request.authentication,
        &request.authorization,
        cse_config,
        kms,
    )
    .await?;

    debug!("decrypt private key");
    // Unwrap private key which has been previously wrapped using AES
    let private_key_der =
        cse_wrapped_key_decrypt(&request.wrapped_private_key, &user, None, kms).await?;

    let signature = sign_rsa_digest_with_algorithm(
        &private_key_der,
        &request.algorithm,
        &request.digest,
        request.rsa_pss_salt_length,
    )?;

    debug!(
        "exiting with success: {}",
        general_purpose::STANDARD.encode(&signature)
    );
    Ok(PrivateKeySignResponse {
        signature: general_purpose::STANDARD.encode(signature),
    })
}

/// Request to perform a `encryption key` decryption
///
/// The `encrypted_data_encryption_key` will be decrypted with the
/// `wrapped_private_key` (once decrypted)
#[derive(Serialize, Deserialize, Debug)]
pub struct PrivateKeyDecryptRequest {
    pub authentication: String,
    pub authorization: String,
    /// The algorithm that was used to encrypt the Data Encryption Key (DEK) in envelope encryption.
    pub algorithm: String,
    /// Base64-encoded encrypted content encryption key, which is encrypted with the public key associated with the private key. Max size: 1 KB.
    pub encrypted_data_encryption_key: String,
    /// Base64-encoded label L, if the algorithm is RSAES-OAEP. If the algorithm is not RSAES-OAEP, this field is ignored.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rsa_oaep_label: Option<String>,
    /// A passthrough JSON string providing additional context about the operation. The JSON provided should be sanitized before being displayed. Max size: 1 KB.
    #[serde(default)]
    pub reason: String,
    /// The base64-encoded wrapped private key. Max size: 8 KB.
    pub wrapped_private_key: String,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct PrivateKeyDecryptResponse {
    /// A base64-encoded data encryption key.
    pub data_encryption_key: String,
}

/// Unwraps a wrapped private key and then decrypts the content encryption key that is encrypted to the public key.
///
/// See Google documentation:
/// - Private Key Decrypt endpoint: <https://developers.google.com/workspace/cse/reference/private-key-decrypt>
///
/// # Arguments
/// - `req_http`: The HTTP request.
/// - `request`: The private key decrypt request.
/// - `cse_config`: The Google CSE configuration.
/// - `kms`: The KMS server.
///
/// # Returns
/// - `PrivateKeyDecryptResponse`: The decrypted data encryption key.
///
/// # Errors
/// This function can return an error if there is a problem with the decryption process or if the tokens validation fails.
pub async fn private_key_decrypt(
    req_http: &HttpRequest,
    request: PrivateKeyDecryptRequest,
    cse_config: &Arc<Option<GoogleCseConfig>>,
    kms: &KMS,
) -> KResult<PrivateKeyDecryptResponse> {
    debug!("entering");
    let roles: &[Role; 1] = &[Role::Decrypter];

    // get the user and resource name
    let (user, _resource_name) = get_user_and_resource_name(
        req_http,
        roles,
        &request.authentication,
        &request.authorization,
        cse_config,
        kms,
    )
    .await?;

    // Base 64 decode the encrypted DEK and create a wrapped KMIP object from the key bytes
    debug!(
        "request.encrypted_data_encryption_key: {}",
        request.encrypted_data_encryption_key
    );
    let encrypted_dek = general_purpose::STANDARD.decode(&request.encrypted_data_encryption_key)?;

    debug!("[OK] base64 of encrypted_dek has been removed");
    // Unwrap private key which has been previously wrapped using AES
    let private_key_der =
        cse_wrapped_key_decrypt(&request.wrapped_private_key, &user, None, kms).await?;

    debug!(
        "[OK] recovered private_key DER bytes (len: {}). Perform RSA decryption",
        private_key_der.len()
    );

    // Decrypt with the unwrapped RSA private key
    // Assume the bytes are PKCS#1 DER encoded; if not, assume the bytes are PKCS#1 DER Encoded.
    // From openssl documentation, `private_key_from_der` should be able to auto-detect formats.
    let private_key = match PKey::private_key_from_der(&private_key_der) {
        Ok(private_key) => private_key,
        Err(_) => PKey::from_rsa(
            Rsa::<Private>::private_key_from_der(&private_key_der)
                .context("failed converting PKCS#1 DER bytes to RSA private key")?,
        )
        .context("failed to create PKey from RSA private key")?,
    };

    // Perform RSA decryption.
    let mut ctx = PkeyCtx::new(&private_key)?;
    ctx.decrypt_init()?;
    if request.algorithm == "RSA/ECB/PKCS1Padding" {
        kms_ensure!(
            !is_fips_build(),
            KmsError::InvalidRequest(
                "RSA/ECB/PKCS1Padding (RSA PKCS#1 v1.5 decryption) is not allowed in a FIPS build"
                    .to_owned()
            )
        );
        ctx.set_rsa_padding(Padding::PKCS1)?;
    } else {
        if let Some(label) = request.rsa_oaep_label {
            // Google sends the OAEP label base64-encoded
            ctx.set_rsa_oaep_label(&general_purpose::STANDARD.decode(label)?)?;
        }
        ctx.set_rsa_padding(Padding::PKCS1_OAEP)?;
        let md = match request.algorithm.as_str() {
            "RSA/ECB/OAEPwithSHA-1andMGF1Padding" => Md::sha1(),
            "RSA/ECB/OAEPwithSHA-256andMGF1Padding" => Md::sha256(),
            "RSA/ECB/OAEPwithSHA-512andMGF1Padding" => Md::sha512(),
            _ => {
                return Err(KmsError::InvalidRequest(
                    "Decryption algorithm not handled.".to_owned(),
                ));
            }
        };
        ctx.set_rsa_oaep_md(md)?;
        ctx.set_rsa_mgf1_md(md)?;
    }
    let allocation_size = ctx.decrypt(&encrypted_dek, None)?;
    debug!("allocation_size: {allocation_size}");
    let mut dek = Zeroizing::new(vec![0_u8; allocation_size]);
    let decrypt_size = ctx.decrypt(&encrypted_dek, Some(&mut *dek))?;

    debug!("exiting with success: decrypt_size: {decrypt_size}");
    let response = PrivateKeyDecryptResponse {
        data_encryption_key: general_purpose::STANDARD.encode(
            dek.get(0..decrypt_size).ok_or_else(|| {
                KmsError::InvalidRequest("Failed to get decrypted data".to_owned())
            })?,
        ),
    };
    Ok(response)
}

#[derive(Serialize, Deserialize, Debug)]
pub struct DigestRequest {
    pub authorization: String,
    pub wrapped_key: String,
    #[serde(default)]
    pub reason: String,
}

#[derive(Deserialize, Serialize, Debug)]
pub struct DigestResponse {
    pub resource_key_hash: String,
}

/// Digest
///
/// Takes a Data Encryption Key (DEK) wrapped with the wrap API, and returns the base64 encoded resource key hash
/// See [doc](https://developers.google.com/workspace/cse/reference/digest) and
/// for more details, see [Encrypt & decrypt data](https://developers.google.com/workspace/cse/guides/encrypt-and-decrypt-data)
///
/// # Errors
/// Will return `KmsError` if if authentication with tokens is incorrect, or if decryption or digest creation fails
pub async fn digest(
    req_http: &HttpRequest,
    request: DigestRequest,
    cse_config: &Arc<Option<GoogleCseConfig>>,
    kms: &KMS,
) -> KResult<DigestResponse> {
    debug!("entering");

    let google_cse_kacls_url = build_google_cse_url(kms.params.kms_public_url.as_deref())?;

    let authorization_token = validate_cse_authorization_token(
        &request.authorization,
        &google_cse_kacls_url,
        cse_config,
        Some(&[Role::Verifier]),
    )
    .await?;

    let perimeter_id = authorization_token.perimeter_id.unwrap_or_default();
    let resource_name = authorization_token.resource_name.unwrap_or_default();
    let user = authorization_token.email.ok_or_else(|| {
        KmsError::Unauthorized("Authorization token should contain an email".to_owned())
    })?;
    record_cse_user(req_http, &user, kms);

    debug!("encode base64 wrapped_dek");
    let dek_data = cse_wrapped_dek_decrypt(
        &request.wrapped_key,
        &user,
        Some(resource_name.as_bytes()),
        kms,
    )
    .await?;

    let resource_key_hash = compute_resource_key_hash(&resource_name, &perimeter_id, &dek_data)?;

    Ok(DigestResponse { resource_key_hash })
}

/// Authenticate the caller of a privileged endpoint (see [`validate_cse_privileged_token`]).
async fn authenticate_privileged(
    authentication: &str,
    resource_name: Option<&str>,
    cse_config: &Arc<Option<GoogleCseConfig>>,
    kms: &KMS,
) -> KResult<PrivilegedCaller> {
    let google_cse_kacls_url = build_google_cse_url(kms.params.kms_public_url.as_deref())?;
    validate_cse_privileged_token(
        authentication,
        cse_config,
        &google_cse_kacls_url,
        kms.params
            .google_cse
            .privileged_users
            .as_deref()
            .unwrap_or_default(),
        resource_name,
    )
    .await
}

/// Authenticate the caller of a privileged endpoint that acts on behalf of a user: a KACLS
/// migration token carries no user identity and is refused.
async fn authenticate_privileged_user(
    authentication: &str,
    cse_config: &Arc<Option<GoogleCseConfig>>,
    kms: &KMS,
) -> KResult<String> {
    match authenticate_privileged(authentication, None, cse_config, kms).await? {
        PrivilegedCaller::User(email) => Ok(email),
        PrivilegedCaller::Migration => Err(privileged_denied()),
    }
}

#[derive(Serialize, Deserialize, Debug)]
pub struct PrivilegedWrapRequest {
    pub authentication: String,
    pub key: String,
    #[serde(default)]
    pub perimeter_id: String,
    pub resource_name: String,
    #[serde(default)]
    pub reason: String,
}

#[derive(Deserialize, Serialize, Debug)]
pub struct PrivilegedWrapResponse {
    pub wrapped_key: String,
}

/// Returns a wrapped Data Encryption Key (DEK) and associated data. Use this method to encrypt data imported to Google Drive in bulk by a domain administrator.
///
/// See [doc](https://developers.google.com/workspace/cse/reference/privileged-wrap) and
/// for more details, see [Encrypt & decrypt data](https://developers.google.com/workspace/cse/guides/encrypt-and-decrypt-data)
///
/// # Errors
/// Will return `KmsError` if if authentication with tokens is incorrect, or if encryption fails
pub async fn privileged_wrap(
    req_http: &HttpRequest,
    request: PrivilegedWrapRequest,
    cse_config: &Arc<Option<GoogleCseConfig>>,
    kms: &KMS,
) -> KResult<PrivilegedWrapResponse> {
    debug!("entering");

    let user = authenticate_privileged_user(&request.authentication, cse_config, kms).await?;
    record_cse_user(req_http, &user, kms);

    debug!("wrap dek");
    let resource_name = request.resource_name.into_bytes();
    let wrapped_dek = cse_key_encrypt(request.key, user, Some(resource_name), kms).await?;

    debug!("exiting with success");
    Ok(PrivilegedWrapResponse {
        wrapped_key: wrapped_dek,
    })
}

#[derive(Serialize, Deserialize, Debug)]
pub struct PrivilegedUnwrapRequest {
    pub authentication: String,
    #[serde(default)]
    pub reason: String,
    pub resource_name: String,
    pub wrapped_key: String,
}

#[derive(Deserialize, Serialize, Debug)]
pub struct PrivilegedUnwrapResponse {
    pub key: String,
}

/// Decrypts data exported from Google in a privileged context. Previously known as `TakeoutUnwrap`.
///
/// Returns the Data Encryption Key (DEK) that was wrapped using wrap without checking the original document or file access control list (ACL).
/// See [doc](https://developers.google.com/workspace/cse/reference/privileged-unwrap) and
/// for more details, see [Encrypt & decrypt data](https://developers.google.com/workspace/cse/guides/encrypt-and-decrypt-data)
///
/// # Errors
/// Will return `KmsError` if if authentication with tokens is incorrect or if decryption fails
pub async fn privileged_unwrap(
    req_http: &HttpRequest,
    request: PrivilegedUnwrapRequest,
    cse_config: &Arc<Option<GoogleCseConfig>>,
    kms: &KMS,
) -> KResult<PrivilegedUnwrapResponse> {
    debug!("entering");
    if kms.params.google_cse.disable_tokens_validation {
        debug!("Authentication token check: validation disabled");
    } else {
        // Both a migration token and a privileged user run as the default user
        authenticate_privileged(
            &request.authentication,
            Some(&request.resource_name),
            cse_config,
            kms,
        )
        .await?;
    }
    let user = &kms.params.default_username;
    record_cse_user(req_http, user, kms);

    debug!("unwrap key");
    let data = cse_wrapped_dek_decrypt(
        &request.wrapped_key,
        user,
        Some(request.resource_name.as_bytes()),
        kms,
    )
    .await?;

    debug!("exiting with success");
    Ok(PrivilegedUnwrapResponse {
        key: general_purpose::STANDARD.encode(data),
    })
}

#[derive(Serialize, Deserialize, Debug)]
pub struct PrivilegedPrivateKeyDecryptRequest {
    pub authentication: String,
    /// The algorithm that was used to encrypt the Data Encryption Key (DEK) in envelope encryption.
    pub algorithm: String,
    /// Base64-encoded encrypted content encryption key, which is encrypted with the public key associated with the private key. Max size: 1 KB.
    pub encrypted_data_encryption_key: String,
    /// Base64-encoded label L, if the algorithm is RSAES-OAEP. If the algorithm is not RSAES-OAEP, this field is ignored.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rsa_oaep_label: Option<String>,
    /// A passthrough JSON string providing additional context about the operation. The JSON provided should be sanitized before being displayed. Max size: 1 KB.
    #[serde(default)]
    pub reason: String,
    /// The base64-encoded wrapped private key. Max size: 8 KB.
    pub wrapped_private_key: String,
    /// Standard base64-encoded digest of the DER-encoded `SubjectPublicKeyInfo` of the private key being accessed.
    pub spki_hash: String,
    /// Algorithm used to produce `spki_hash`. Can be "SHA-256".
    pub spki_hash_algorithm: String,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct PrivilegedPrivateKeyDecryptResponse {
    /// A base64-encoded data encryption key.
    pub data_encryption_key: String,
}

/// Unwraps a wrapped private key and then decrypts the content encryption key that is encrypted to the public key.
///
/// See Google documentation:
/// - Private Key Decrypt endpoint: <https://developers.google.com/workspace/cse/reference/private-key-decrypt>
///
/// # Errors
/// Will return `KmsError` if if authentication with tokens is incorrect, or if decryption fails
pub async fn privileged_private_key_decrypt(
    req_http: &HttpRequest,
    request: PrivilegedPrivateKeyDecryptRequest,
    cse_config: &Arc<Option<GoogleCseConfig>>,
    kms: &KMS,
) -> KResult<PrivilegedPrivateKeyDecryptResponse> {
    debug!("entering");
    let user = authenticate_privileged_user(&request.authentication, cse_config, kms).await?;
    record_cse_user(req_http, &user, kms);

    debug!("check algorithm");

    // Base 64 decode the encrypted DEK and create a wrapped KMIP object from the key bytes
    debug!("decode encrypted_dek");
    let encrypted_dek = general_purpose::STANDARD.decode(&request.encrypted_data_encryption_key)?;

    // Unwrap private key which has been previously wrapped using AES-GCM
    let private_key_der =
        cse_wrapped_key_decrypt(&request.wrapped_private_key, &user, None, kms).await?;

    // Decrypt with the unwrapped RSA private key
    debug!("from_rsa");
    let private_key = PKey::from_rsa(Rsa::<Private>::private_key_from_der(&private_key_der)?)?;

    // Get the associated public key to compare digest spki
    let public_key_der = private_key.public_key_to_der()?;
    // Compute the hash of the DER-encoded public key using SHA-256
    let spki_algorithm = get_hash_algorithm(&request.spki_hash_algorithm.to_lowercase())?;
    let digest = openssl::hash::hash(spki_algorithm, &public_key_der)?;
    let spki_hash = general_purpose::STANDARD.encode(digest);
    kms_ensure!(
        spki_hash == request.spki_hash,
        KmsError::CryptographicError(
            "spki_hash does not match with the associated private key.".to_owned()
        )
    );

    // Perform RSA decryption.
    let mut ctx = PkeyCtx::new(&private_key)?;
    ctx.decrypt_init()?;
    if request.algorithm == "RSA/ECB/PKCS1Padding" {
        kms_ensure!(
            !is_fips_build(),
            KmsError::InvalidRequest(
                "RSA/ECB/PKCS1Padding (RSA PKCS#1 v1.5 decryption) is not allowed in a FIPS build"
                    .to_owned()
            )
        );
        ctx.set_rsa_padding(Padding::PKCS1)?;
    } else {
        if let Some(label) = request.rsa_oaep_label {
            // Google sends the OAEP label base64-encoded
            ctx.set_rsa_oaep_label(&general_purpose::STANDARD.decode(label)?)?;
        }
        ctx.set_rsa_padding(Padding::PKCS1_OAEP)?;
        let md = match request.algorithm.as_str() {
            "RSA/ECB/OAEPwithSHA-1andMGF1Padding" => Md::sha1(),
            "RSA/ECB/OAEPwithSHA-256andMGF1Padding" => Md::sha256(),
            "RSA/ECB/OAEPwithSHA-512andMGF1Padding" => Md::sha512(),
            _ => {
                return Err(KmsError::InvalidRequest(
                    "Decryption algorithm not handled.".to_owned(),
                ));
            }
        };
        ctx.set_rsa_oaep_md(md)?;
        ctx.set_rsa_mgf1_md(md)?;
    }
    let allocation_size = ctx.decrypt(&encrypted_dek, None)?;
    debug!("allocation_size: {allocation_size}");
    let mut dek = Zeroizing::new(vec![0_u8; allocation_size]);
    let decrypt_size = ctx.decrypt(&encrypted_dek, Some(&mut *dek))?;

    debug!("exiting with success: decrypt_size: {decrypt_size}");
    let response = PrivilegedPrivateKeyDecryptResponse {
        data_encryption_key: general_purpose::STANDARD.encode(
            dek.get(0..decrypt_size).ok_or_else(|| {
                KmsError::InvalidRequest("Failed to get decrypted data".to_owned())
            })?,
        ),
    };
    Ok(response)
}

#[derive(Serialize)]
struct Claims {
    iss: String,
    aud: String,
    exp: usize,
    iat: usize,
    kacls_url: String,
    resource_name: String,
}

fn calculate_hash<T: Hash + ?Sized>(t: &T) -> u64 {
    let mut s = DefaultHasher::new();
    t.hash(&mut s);
    s.finish()
}

/// Create a signed JSON Web Token (JWT) for authenticating a KACLS migration request.
///
/// This token includes standard claims such as `iss` (issuer), `aud` (audience), `iat` (issued at),
/// and `exp` (expiration), as well as custom claims like `kacls_url` and `resource_name`.
/// The JWT is signed using the RS256 algorithm with the provided RSA private key in DER format.
///
/// The `kid` (key ID) header is set to a hash of the current KACLS URL, allowing the receiving
/// service to select the correct public key for validation.
///
/// This token is intended to be sent to the original KACLS server to authorize access to the wrapped DEK
/// during migration.
///
/// # Arguments
///
/// * `private_key_bytes` - The RSA private key in DER format used to sign the token.
/// * `current_kacls_url` - The base URL of the currently running KACLS service (used as issuer).
/// * `original_kacls_url` - The base URL of the original KACLS service (used in a custom claim).
/// * `resource_name` - The name of the encrypted resource (used in a custom claim).
///
/// # Errors
///
/// Returns `KmsError` if the current timestamp cannot be converted to a `usize`, or if JWT
/// encoding fails due to invalid key format or internal serialization errors.
pub fn create_jwt(
    private_key_bytes: &[u8],
    current_kacls_url: &str,
    original_kacls_url: &str,
    resource_name: &str,
) -> KResult<String> {
    let now = OffsetDateTime::now_utc();
    let claims = Claims {
        iss: current_kacls_url.to_owned(),
        aud: "kacls-migration".to_owned(),
        kacls_url: original_kacls_url.to_owned(),
        resource_name: resource_name.to_owned(),
        iat: usize::try_from(now.unix_timestamp())?,
        exp: usize::try_from((now + time::Duration::minutes(60)).unix_timestamp())?,
    };

    // Signed with OpenSSL: the `jsonwebtoken` RS256 signer runs the `rsa` crate (Marvin timing
    // attack, RUSTSEC-2023-0071) on the server's migration private key.
    let header = serde_json::json!({
        "alg": "RS256",
        "typ": "JWT",
        "kid": calculate_hash::<str>(current_kacls_url).to_string(),
    });
    let signing_input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header)?),
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims)?)
    );
    let digest = openssl::hash::hash(MessageDigest::sha256(), signing_input.as_bytes())?;
    let signature = sign_rsa_digest_with_algorithm(
        private_key_bytes,
        "SHA256withRSA",
        &general_purpose::STANDARD.encode(digest),
        None,
    )
    .map_err(|e| KmsError::Default(format!("Error encoding token: {e}")))?;
    Ok(format!(
        "{signing_input}.{}",
        URL_SAFE_NO_PAD.encode(signature)
    ))
}

#[derive(Serialize, Deserialize, Debug)]
pub struct RewrapRequest {
    pub authorization: String,
    pub original_kacls_url: String,
    #[serde(default)]
    pub reason: String,
    pub wrapped_key: String,
}

#[derive(Deserialize, Serialize, Debug)]
pub struct RewrapResponse {
    pub resource_key_hash: String,
    pub wrapped_key: String,
}

/// Migrate from the old Key Access Control List Service (original KACLS) to the newer KACLS2.
///
/// This function takes a Data Encryption Key (DEK) wrapped with KACLS1's wrap API and returns
/// a DEK wrapped with KACLS2's wrap API.
///
/// See the [CSE Rewrap documentation](https://developers.google.com/workspace/cse/reference/rewrap)
/// and [Encrypt & Decrypt guide](https://developers.google.com/workspace/cse/guides/encrypt-and-decrypt-data)
/// for more details.
///
/// # Errors
/// Returns `KmsError` if authentication fails, the key material is invalid, or if encryption fails.
pub async fn rewrap(
    req_http: &HttpRequest,
    request: RewrapRequest,
    kacls_url: &str,
    cse_config: &Arc<Option<GoogleCseConfig>>,
    kms: &KMS,
) -> KResult<RewrapResponse> {
    // SECURITY: the URL is validated (SSRF) and its resolved address pinned in the client.
    rewrap_with_client(req_http, request, kacls_url, cse_config, kms, kacls_client).await
}

/// The CSE RSA private key that signs the migration JWT for the original KACLS. A Deactivated key
/// is refused, as Sign refuses it (KMIP Get alone returns it).
async fn migration_signing_key(kms: &KMS) -> KResult<GetResponse> {
    debug!("retrieving RSA private key from KMS");
    let get_request = Get {
        unique_identifier: Some(UniqueIdentifier::TextString(format!("{GOOGLE_CSE_ID}_rsa"))),
        key_format_type: Some(KeyFormatType::PKCS1),
        key_wrap_type: Some(KeyWrapType::NotWrapped),
        key_compression_type: None,
        key_wrapping_specification: None,
    };
    let response = kms
        .get(
            get_request,
            &UserId::from(kms.params.default_username.as_str()),
        )
        .await?;
    ensure_active(
        kms,
        &response.unique_identifier.to_string(),
        &format!("{GOOGLE_CSE_ID}_rsa"),
    )
    .await?;
    Ok(response)
}

/// [`rewrap`], with the client used to reach the original KACLS produced by `connect`
/// (production: `kacls_client`, which enforces the SSRF guard).
///
/// # Errors
/// Same as [`rewrap`], plus any error returned by `connect`.
pub(crate) async fn rewrap_with_client<F>(
    req_http: &HttpRequest,
    request: RewrapRequest,
    kacls_url: &str,
    cse_config: &Arc<Option<GoogleCseConfig>>,
    kms: &KMS,
    connect: F,
) -> KResult<RewrapResponse>
where
    F: AsyncFnOnce(&str) -> KResult<Client>,
{
    debug!("entering");

    // Authorization & identity
    let roles = [Role::Migrator];
    let google_cse_kacls_url = build_google_cse_url(kms.params.kms_public_url.as_deref())?;
    let token = validate_cse_authorization_token(
        &request.authorization,
        &google_cse_kacls_url,
        cse_config,
        Some(&roles),
    )
    .await?;

    let perimeter_id = token.perimeter_id.unwrap_or_default();
    let resource_name = token.resource_name.unwrap_or_default();
    let user = token.email.ok_or_else(|| {
        KmsError::Unauthorized("Authorization token must contain an email.".to_owned())
    })?;
    record_cse_user(req_http, &user, kms);

    // Google may name this KACLS as the original one: unwrap locally, as `privileged_unwrap`
    // would, instead of calling ourselves with a migration token we do not whitelist.
    let unwrapped_key = if request.original_kacls_url.trim_end_matches('/') == google_cse_kacls_url
    {
        debug!("original KACLS is this KACLS: unwrapping locally");
        general_purpose::STANDARD.encode(
            cse_wrapped_dek_decrypt(
                &request.wrapped_key,
                &kms.params.default_username,
                Some(resource_name.as_bytes()),
                kms,
            )
            .await?,
        )
    } else {
        unwrap_on_original_kacls(request, kacls_url, &resource_name, kms, connect).await?
    };

    // Wrap with current KMS (KACLS2)
    debug!("re-wrapping key with current KMS");
    let resource_name_bytes = resource_name.as_bytes().to_vec();
    let re_wrapped_key =
        cse_key_encrypt(unwrapped_key.clone(), user, Some(resource_name_bytes), kms).await?;

    // Compute resource key hash
    debug!("computing resource_key_hash");
    let resource_key_hash = compute_resource_key_hash(
        &resource_name,
        &perimeter_id,
        &general_purpose::STANDARD.decode(&unwrapped_key)?.into(),
    )?;

    debug!("success");
    Ok(RewrapResponse {
        resource_key_hash,
        wrapped_key: re_wrapped_key,
    })
}

/// Ask the original KACLS to `privilegedunwrap` the DEK with a migration token signed by this
/// KACLS, and return the base64 DEK.
async fn unwrap_on_original_kacls<F>(
    request: RewrapRequest,
    kacls_url: &str,
    resource_name: &str,
    kms: &KMS,
    connect: F,
) -> KResult<String>
where
    F: AsyncFnOnce(&str) -> KResult<Client>,
{
    let response = migration_signing_key(kms).await?;
    let private_key_bytes = match response.object_type {
        ObjectType::PrivateKey => match &response.object.key_block()?.key_value {
            Some(KeyValue::Structure {
                key_material: KeyMaterial::ByteString(bytes),
                ..
            }) => bytes,
            _ => {
                return Err(KmsError::InvalidRequest(
                    "Expected ByteString key material for RSA private key.".to_owned(),
                ));
            }
        },
        _ => {
            return Err(KmsError::InvalidRequest(
                "Invalid RSA Private key ID. Not an RSA Private key.".to_owned(),
            ));
        }
    };

    // Create JWT for original KACLS
    let jwt = create_jwt(
        private_key_bytes,
        kacls_url,
        &request.original_kacls_url,
        resource_name,
    )?;
    debug!("Generated JWT for original KACLS");

    // Call privileged unwrap on original KACLS
    // Called after the token validation and the key fetch: unauthenticated callers must not
    // trigger any DNS lookup.
    let client = connect(&request.original_kacls_url).await?;
    let unwrap_request = PrivilegedUnwrapRequest {
        authentication: jwt,
        wrapped_key: request.wrapped_key,
        reason: request.reason,
        resource_name: resource_name.to_owned(),
    };

    Ok(client
        .post(format!("{}/privilegedunwrap", request.original_kacls_url))
        .json(&unwrap_request)
        .send()
        .await?
        .error_for_status()?
        .json::<PrivilegedUnwrapResponse>()
        .await?
        .key)
}
/// Decrypts a base64 wrapped key with the `google_cse` key, in the AES-256-GCM format written
/// by [`cse_key_encrypt`] (`nonce ‖ ciphertext ‖ tag`), authenticating `resource_name` as
/// additional data. No other format is accepted: `unwrap` uses it directly, because a
/// KMS <= 4.18 DEK is not bound to `resource_name`, and so do the private-key endpoints,
/// because the private keys KMS <= 4.18 wrapped hold TTLV, not the DER they parse.
///
/// # Errors
/// Returns an error if the base64 is invalid, the wrapped key is shorter than a nonce and a
/// tag, the caller may not decrypt with the `google_cse` key, or the AES-GCM authentication
/// fails (`Cryptographic_Failure`).
async fn cse_wrapped_key_decrypt(
    wrapped_key: &str,
    user: &str,
    resource_name: Option<&[u8]>,
    kms: &KMS,
) -> KResult<Zeroizing<Vec<u8>>> {
    trace!("wrapped_key length: {} chars", wrapped_key.len());
    let wrapped_key_bytes = general_purpose::STANDARD.decode(wrapped_key)?;
    cse_gcm_decrypt(&wrapped_key_bytes, user, resource_name, kms).await
}

/// Decrypts a base64 wrapped Data Encryption Key (DEK) with the `google_cse` key, for the
/// `privilegedunwrap`, `digest` and `rewrap` endpoints.
///
/// AES-256-GCM bound to `resource_name` is tried first (see [`cse_wrapped_key_decrypt`]). When
/// it fails with `Cryptographic_Failure` and the wrapped key length is a multiple of 8, the
/// wrapped key is unwrapped as KMS <= 4.18 wrote it: RFC 5649 AES key wrap with padding under
/// the same key, through KMIP `Decrypt` so the key never leaves the KMS (HSM keys included).
/// RFC 5649 has no additional data, so such a legacy DEK is not bound to `resource_name`.
/// Hence only these endpoints accept it: `privilegedunwrap` already skips the document access
/// control, `digest` (Verifier role) returns a keyed hash, not the DEK, and `rewrap` (Migrator
/// role) re-wraps a legacy DEK as AES-256-GCM bound to its `resource_name`. `unwrap` does not.
/// Nothing writes this format any more.
///
/// # Errors
/// As [`cse_wrapped_key_decrypt`]; when the legacy unwrap also fails, the AES-GCM
/// `Cryptographic_Failure` says so.
async fn cse_wrapped_dek_decrypt(
    wrapped_key: &str,
    user: &str,
    resource_name: Option<&[u8]>,
    kms: &KMS,
) -> KResult<Zeroizing<Vec<u8>>> {
    trace!("wrapped_key length: {} chars", wrapped_key.len());
    let wrapped_key_bytes = general_purpose::STANDARD.decode(wrapped_key)?;
    // RFC 5649 output is a whole number of 64-bit blocks
    let gcm_details = match cse_gcm_decrypt(&wrapped_key_bytes, user, resource_name, kms).await {
        Err(KmsError::Kmip21Error(ErrorReason::Cryptographic_Failure, details))
            if wrapped_key_bytes.len() % 8 == 0 =>
        {
            details
        }
        result => return result,
    };
    let legacy_request = Decrypt {
        unique_identifier: Some(UniqueIdentifier::TextString(GOOGLE_CSE_ID.to_owned())),
        cryptographic_parameters: Some(CryptographicParameters {
            block_cipher_mode: Some(BlockCipherMode::AESKeyWrapPadding),
            ..Default::default()
        }),
        data: Some(wrapped_key_bytes),
        ..Default::default()
    };
    match decrypt_data(kms, legacy_request, user).await {
        Ok(dek) => {
            info!(
                "unwrapped a KMS <= 4.18 RFC 5649 wrapped key for resource_name {:?}",
                String::from_utf8_lossy(resource_name.unwrap_or_default())
            );
            Ok(dek)
        }
        Err(KmsError::Kmip21Error(ErrorReason::Cryptographic_Failure, _)) => {
            Err(KmsError::Kmip21Error(
                ErrorReason::Cryptographic_Failure,
                format!("{gcm_details}; it is not a KMS <= 4.18 RFC 5649 wrapped key either"),
            ))
        }
        Err(e) => Err(e),
    }
}

/// AES-256-GCM decryption of `nonce ‖ ciphertext ‖ tag` with the `google_cse` key.
///
/// # Errors
/// `InvalidRequest` when the wrapped key is shorter than a nonce and a tag.
async fn cse_gcm_decrypt(
    wrapped_key_bytes: &[u8],
    user: &str,
    resource_name: Option<&[u8]>,
    kms: &KMS,
) -> KResult<Zeroizing<Vec<u8>>> {
    let insufficient_length =
        || KmsError::InvalidRequest("Invalid wrapped key - insufficient length.".to_owned());
    let (iv_counter_nonce, rest) = wrapped_key_bytes
        .split_at_checked(NONCE_LENGTH)
        .ok_or_else(insufficient_length)?;
    let (ciphertext, authenticated_tag) = rest
        .len()
        .checked_sub(TAG_LENGTH)
        .and_then(|ciphertext_length| rest.split_at_checked(ciphertext_length))
        .ok_or_else(insufficient_length)?;
    trace!(
        "iv_counter_nonce: {}, ciphertext: {}, authenticated_tag: {}",
        general_purpose::STANDARD.encode(iv_counter_nonce),
        general_purpose::STANDARD.encode(ciphertext),
        general_purpose::STANDARD.encode(authenticated_tag)
    );

    let decryption_request = Decrypt {
        unique_identifier: Some(UniqueIdentifier::TextString(GOOGLE_CSE_ID.to_owned())),
        cryptographic_parameters: Some(CryptographicParameters {
            block_cipher_mode: Some(BlockCipherMode::GCM),
            ..Default::default()
        }),
        data: Some(ciphertext.to_vec()),
        i_v_counter_nonce: Some(iv_counter_nonce.to_vec().into()),
        authenticated_encryption_additional_data: resource_name.map(|r| r.to_vec().into()),
        authenticated_encryption_tag: Some(authenticated_tag.to_vec().into()),
        ..Default::default()
    };
    decrypt_data(kms, decryption_request, user)
        .await
        .map_err(|e| match e {
            // An AES-GCM tag mismatch only says "OpenSSL error. ErrorStack([])"
            KmsError::Kmip21Error(ErrorReason::Cryptographic_Failure, details) => {
                KmsError::Kmip21Error(
                    ErrorReason::Cryptographic_Failure,
                    format!(
                        "Invalid wrapped key - authentication failed: it was not wrapped by this \
                         KACLS key for this resource_name ({details})"
                    ),
                )
            }
            other => other,
        })
}

/// KMIP `Decrypt` for `user`, returning the plaintext.
async fn decrypt_data(kms: &KMS, request: Decrypt, user: &str) -> KResult<Zeroizing<Vec<u8>>> {
    let data = decrypt(kms, request, &UserId::from(user))
        .await?
        .data
        .ok_or_else(|| {
            KmsError::InvalidRequest("Invalid decrypted key - missing data.".to_owned())
        })?;
    Ok(data.into_zeroizing())
}

/// Encrypt a key
/// Tries to encrypt it, using the `resource_name`.
///
/// # Arguments
/// * `key` - A base64-encoded string representing the key to wrap.
/// * `user` - A string identifying the user associated with the key.
/// * `resource_name` - Bytes identifying the resource the key has been made for.
/// * `kms` - the KMS Server instance
///
/// # Returns
/// The encrypted key bytes
///
/// # Errors
/// Returns an error if decoding base64 fails, encrypting the key fails, or extracting the key bytes fails.
async fn cse_key_encrypt(
    key: String,
    user: String,
    resource_name: Option<Vec<u8>>,
    kms: &KMS,
) -> KResult<String> {
    let encryption_request = Encrypt {
        unique_identifier: Some(UniqueIdentifier::TextString(GOOGLE_CSE_ID.to_owned())),
        data: Some(general_purpose::STANDARD.decode(&key)?.into()),
        authenticated_encryption_additional_data: resource_name.map(Into::into),
        ..Default::default()
    };
    let dek = encrypt(kms, encryption_request, &UserId::from(user.as_str())).await?;

    // re-extract the bytes from the key
    let data = dek.data.ok_or_else(|| {
        KmsError::InvalidRequest("Invalid wrapped key - missing data.".to_owned())
    })?;
    let iv_counter_nonce = dek.i_v_counter_nonce.ok_or_else(|| {
        KmsError::InvalidRequest("Invalid wrapped key - missing nonce.".to_owned())
    })?;
    let authenticated_encryption_tag = dek.authenticated_encryption_tag.ok_or_else(|| {
        KmsError::InvalidRequest("Invalid wrapped key - authenticated encryption tag.".to_owned())
    })?;

    let mut wrapped_dek = Vec::with_capacity(
        iv_counter_nonce.len() + data.len() + authenticated_encryption_tag.len(),
    );
    wrapped_dek.extend_from_slice(&iv_counter_nonce);
    wrapped_dek.extend_from_slice(&data);
    wrapped_dek.extend_from_slice(&authenticated_encryption_tag);

    Ok(general_purpose::STANDARD.encode(wrapped_dek))
}

/// Compute resource key hash
///
/// The resource key hash is a mechanism allowing Google to verify the integrity of the wrapped encryption keys without having access to the keys.
///
/// Generating the resource key hash requires access to the unwrapped key including the DEK, the `resource_name` and the `perimeter_id` specified during the key wrapping operation.
/// We use the cryptographic function HMAC-SHA256 with `unwrapped_dek` as a key and the concatenation of metadata as data ("`ResourceKeyDigest`:", `resource_name`, ":", `perimeter_id`). The `resource_name` and `perimeter_id` should be UTF-8 encoded strings.
///
/// # Arguments
/// * `resource_name` - Bytes identifying the resource the key has been made for.
/// * `perimeter_id` - An optional value tied to the document location that can be used to choose which perimeter is checked when unwrapping
/// * `unwrapped_key_bytes` - An optional `ExtraDatabaseParams` containing additional parameters for database operations.
///
/// # Returns
/// The digest of a given key
///
/// # Errors
/// Returns an error if encoding base64 fails, or if signing key fails.
pub fn compute_resource_key_hash(
    resource_name: &str,
    perimeter_id: &str,
    unwrapped_key_bytes: &Zeroizing<Vec<u8>>,
) -> KResult<String> {
    let data = format!("ResourceKeyDigest:{resource_name}:{perimeter_id}");

    // Create a PKey object from the unwrapped DEK
    let key = PKey::hmac(unwrapped_key_bytes)?;

    // Create a Signer object for HMAC-SHA256
    let mut signer = Signer::new(MessageDigest::sha256(), &key)?;

    // Input the data into the signer
    signer.update(data.as_bytes())?;

    // Finalize the HMAC and retrieve the resulting bytes
    let hmac_result = signer.sign_to_vec()?;

    // Encode the result as a base64 string
    Ok(general_purpose::STANDARD.encode(hmac_result))
}

#[cfg(test)]
mod tests {
    use cosmian_kms_server_database::reexport::cosmian_kmip::{
        kmip_0::kmip_types::{ErrorReason, RevocationReason, RevocationReasonCode},
        kmip_2_1::{
            extra::tagging::{EMPTY_TAGS, VENDOR_ID_COSMIAN},
            kmip_operations::Revoke,
            kmip_types::UniqueIdentifier,
            requests::create_rsa_key_pair_request,
        },
    };

    use super::{GOOGLE_CSE_ID, Role, get_hash_algorithm, kacls_client, migration_signing_key};
    use crate::{
        error::KmsError, middlewares::UserId, result::KResult, tests::test_utils::test_kms,
    };

    /// The migration JWT is signed with the CSE RSA key: once revoked (Deactivated) it is
    /// refused, as Sign refuses it, even though KMIP Get returns it.
    #[tokio::test]
    async fn migration_signing_key_refuses_deactivated_key() -> KResult<()> {
        let kms = test_kms().await?;
        let owner = UserId::from(kms.params.default_username.as_str());
        let uid = UniqueIdentifier::TextString(format!("{GOOGLE_CSE_ID}_rsa"));
        kms.create_key_pair(
            create_rsa_key_pair_request(
                VENDOR_ID_COSMIAN,
                Some(uid.clone()),
                EMPTY_TAGS,
                2048,
                false,
                None,
            )?,
            &owner,
        )
        .await?;
        migration_signing_key(&kms).await?;
        kms.revoke(
            Revoke {
                unique_identifier: Some(uid),
                revocation_reason: RevocationReason {
                    revocation_reason_code: RevocationReasonCode::Unspecified,
                    revocation_message: None,
                },
                compromise_occurrence_date: None,
                cascade: true,
            },
            &owner,
        )
        .await?;
        match migration_signing_key(&kms).await {
            Err(KmsError::Kmip21Error(ErrorReason::Wrong_Key_Lifecycle_State, _)) => Ok(()),
            other => Err(KmsError::Default(format!(
                "a Deactivated CSE key must not sign the migration JWT: {}",
                other
                    .err()
                    .map_or_else(|| "Ok".to_owned(), |e| e.to_string())
            ))),
        }
    }

    #[test]
    fn get_hash_algorithm_all_names() {
        for (name, size) in [
            ("sha-256", 32),
            ("md-5", 16),
            ("sha-1", 20),
            ("sha-224", 28),
            ("sha-384", 48),
            ("sha-512", 64),
            ("sha3-224", 28),
            ("sha3-256", 32),
            ("sha3-384", 48),
            ("sha3-512", 64),
        ] {
            assert_eq!(get_hash_algorithm(name).unwrap().size(), size, "{name}");
        }
        let err = get_hash_algorithm("bogus").err().unwrap();
        assert!(
            err.to_string().contains("Invalid spki hash algorithm"),
            "{err}"
        );
    }

    #[test]
    fn role_strings() {
        for (role, expected) in [
            (Role::Reader, "reader"),
            (Role::Signer, "signer"),
            (Role::Writer, "writer"),
            (Role::Upgrader, "upgrader"),
            (Role::Migrator, "migrator"),
            (Role::Verifier, "verifier"),
            (Role::Decrypter, "decrypter"),
        ] {
            assert_eq!(Role::str(&role), expected);
        }
    }

    /// IPv6 literals (bracketed in URLs), IPv4-mapped addresses and internal names are
    /// refused before any network I/O (COSMIAN-2026-035).
    #[tokio::test]
    async fn kacls_url_rejects_internal_targets() {
        for url in [
            "http://kacls.example.com",
            "https://127.0.0.1",
            "https://169.254.169.254/computeMetadata",
            "https://[::1]",
            "https://[fd00::1]",
            "https://[fe80::1]",
            "https://[::ffff:169.254.169.254]",
            "https://localhost",
            "https://metadata.google.internal",
        ] {
            assert!(kacls_client(url).await.is_err(), "{url} must be rejected");
        }
    }

    #[tokio::test]
    async fn kacls_url_accepts_public_ip() -> crate::result::KResult<()> {
        for url in ["https://[2001:4860:4860::8888]", "https://8.8.8.8"] {
            kacls_client(url).await?;
        }
        Ok(())
    }
}
