use std::path::PathBuf;

use actix_files::NamedFile;
use actix_web::{
    HttpRequest, HttpResponse, HttpResponseBuilder, Result, get,
    http::{
        StatusCode,
        header::{self, ContentDisposition, DispositionParam, DispositionType},
    },
    post,
    web::{Data, Json},
};
use clap::crate_version;
use cosmian_logger::{error, info, warn};
use serde::Serialize;

use crate::{
    config::HsmInstanceParams,
    core::{
        KMS,
        kms::hsm_reload::{HsmConfigDiff, ReloadTrigger},
    },
    error::KmsError,
    result::KResult,
};

const CLI_ARCHIVE_FOLDER: &str = "./resources";
const CLI_ARCHIVE_FILE_NAME: &str = "cli.zip";

pub mod access;
pub mod aws_xks;
pub(crate) mod azure_ekm;
pub(crate) mod certificates;
pub(crate) mod cluster;
pub(crate) mod cmc;
pub(crate) mod cms;
pub(crate) mod crl;
pub(crate) mod csr;
pub(crate) mod enrollment;
pub(crate) mod enrollment_guard;
pub(crate) mod est;
pub(crate) mod events;
pub mod google_cse;
pub mod health;
pub(crate) mod inventory;
pub(crate) mod jose;
pub(crate) mod jwks;
pub(crate) mod key_disable;
pub mod kmip;
pub(crate) mod kv;
pub mod ms_dke;
pub(crate) mod ocsp;
pub mod root_redirect;
pub(crate) mod scep;
pub(crate) mod spire;
pub(crate) mod ssh;
pub mod support_bundle;
pub mod swagger;
#[cfg(feature = "non-fips")]
pub(crate) mod tokenize;
pub(crate) mod tsp;
pub mod ui_auth;
mod utils;

impl actix_web::error::ResponseError for KmsError {
    fn status_code(&self) -> StatusCode {
        match self {
            Self::RouteNotFound(_) => StatusCode::NOT_FOUND,

            Self::Conflict(_) => StatusCode::CONFLICT,

            Self::Unauthorized(_) => StatusCode::UNAUTHORIZED,

            // Database errors that indicate a client conflict (e.g. duplicate key)
            // should be 422, not 500.
            Self::Database(db_err) => {
                let msg = db_err.to_string();
                if msg.contains("already exist") {
                    StatusCode::UNPROCESSABLE_ENTITY
                } else {
                    StatusCode::INTERNAL_SERVER_ERROR
                }
            }

            // ServerError is used generically; check for client-facing validation messages
            Self::ServerError(msg) => {
                if msg.contains("not supported") || msg.contains("Not Supported") {
                    StatusCode::UNPROCESSABLE_ENTITY
                } else {
                    StatusCode::INTERNAL_SERVER_ERROR
                }
            }

            Self::ConversionError(_)
            | Self::CryptographicError(_)
            | Self::Redis(_)
            | Self::Findex(_)
            | Self::Certificate(_)
            | Self::Tls(_)
            | Self::Default(_) => StatusCode::INTERNAL_SERVER_ERROR,

            Self::Kmip21Error(..)
            | Self::Kmip14Error(..)
            | Self::NotSupported(_)
            | Self::UnsupportedProtectionMasks
            | Self::UnsupportedPlaceholder
            | Self::InconsistentOperation(..)
            | Self::InvalidRequest(_)
            | Self::ItemNotFound(_)
            | Self::ClientConnectionError(_)
            | Self::UnsupportedAlgorithm(_)
            | Self::UrlError(_) => StatusCode::UNPROCESSABLE_ENTITY,
        }
    }

    fn error_response(&self) -> HttpResponse {
        let status_code = self.status_code();
        let message = self.to_string();

        if status_code >= StatusCode::INTERNAL_SERVER_ERROR {
            error!("{status_code} - {message}");
        } else {
            warn!("{status_code} - {message}");
        }

        // Return the actual error message for visibility, even for 5xx errors.
        // The error is already logged server-side; clients need to see the real issue.
        // Plain text + nosniff: messages can quote request data (e.g. an EST CSR Subject), and
        // this origin also serves the Web UI, so they must never be rendered as HTML.
        HttpResponseBuilder::new(status_code)
            .insert_header((header::CONTENT_TYPE, "text/plain; charset=utf-8"))
            .insert_header((header::X_CONTENT_TYPE_OPTIONS, "nosniff"))
            .body(message)
    }
}

/// Build flavour reported by `/version` and `/server-info`.
#[cfg(feature = "non-fips")]
const FLAVOUR: &str = "non-FIPS";
/// Build flavour reported by `/version` and `/server-info`.
#[cfg(not(feature = "non-fips"))]
const FLAVOUR: &str = "FIPS";
/// Whether this build runs in FIPS mode.
const FIPS_MODE: bool = cfg!(not(feature = "non-fips"));

/// Get the KMS version. The route is public: it reports the FIPS flavour (a documented property)
/// but not the OpenSSL build string.
///
/// Registered by `start_kms_server::public_endpoints`, which makes it readable by the Web UI
/// when it is served from another origin.
pub(crate) async fn get_version(req: HttpRequest, kms: Data<KMS>) -> KResult<Json<String>> {
    info!("GET /version {}", kms.get_user(&req));
    Ok(Json(format!("{} ({FLAVOUR})", crate_version!())))
}

#[derive(Serialize)]
struct ServerInfo {
    version: String,
    fips_mode: bool,
    /// All configured HSM instances (empty when no HSM is configured).
    hsm_instances: Vec<HsmInstanceStatus>,
    /// The current server default username (static, auth-independent).
    default_username: String,
}

/// Per-slot information for the HSM status endpoint.
#[derive(Serialize)]
pub(crate) struct HsmSlotStatus {
    pub slot_id: usize,
    /// Whether the slot is accessible (password provided).
    pub accessible: bool,
}

/// Status information for one HSM instance.
#[derive(Serialize)]
pub(crate) struct HsmInstanceStatus {
    /// Routing prefix for this HSM instance (e.g. `"hsm"`, `"hsm1"`).
    pub prefix: String,
    pub model: String,
    pub slots: Vec<HsmSlotStatus>,
}

/// GET /hsm/status — returns information about all configured HSM instances.
/// Authentication is required.
#[get("/hsm/status")]
pub(crate) async fn get_hsm_status(
    req: HttpRequest,
    kms: Data<KMS>,
) -> KResult<Json<Vec<HsmInstanceStatus>>> {
    info!("GET /hsm/status {}", kms.get_user(&req));
    Ok(Json(hsm_instance_statuses(&kms.hsm_runtime().instances)))
}

/// POST /hsm/reload — reload the HSM configuration (`[hsm]` keys and `[[hsm_instances]]`) from
/// the configuration sources of the server, as `SIGHUP` does; every other setting keeps its
/// startup value. Only an active Crypto Officer may call it.
///
/// Answers what changed. A refused reload leaves the previous HSM configuration in force.
/// Shared by `ckms server hsm-reload` and the Web UI HSM status page.
///
/// The JSON body (`{}`) is required: a browser form cannot send `application/json` across
/// origins without a CORS preflight, so a session cookie alone cannot trigger a reload (CSRF).
#[post("/hsm/reload")]
pub(crate) async fn reload_hsm_config(
    req: HttpRequest,
    _body: Json<serde::de::IgnoredAny>,
    kms: Data<KMS>,
) -> KResult<Json<HsmConfigDiff>> {
    let user = kms.get_user(&req);
    info!("POST /hsm/reload {user}");
    // Fail closed: `is_crypto_officer` is false when no Crypto Officer is configured.
    if !kms.is_crypto_officer(&user).await? {
        return Err(KmsError::Unauthorized(
            "an active Crypto Officer is required to reload the HSM configuration".to_owned(),
        ));
    }
    // Spawned: a client that disconnects drops this handler, and must not cancel a reload half-way.
    let kms = kms.into_inner();
    let changes = actix_web::rt::spawn(async move {
        Box::pin(kms.reload_hsm_config_from_source(ReloadTrigger::Api(&user))).await
    })
    .await
    .map_err(|e| KmsError::ServerError(format!("HSM configuration reload task: {e}")))??;
    Ok(Json(changes))
}

/// Get high-level server information: version, FIPS mode, and HSM status.
/// This endpoint is public (no authentication required) so the UI can query it before login.
#[get("/server-info")]
pub(crate) async fn get_server_info(req: HttpRequest, kms: Data<KMS>) -> KResult<Json<ServerInfo>> {
    info!("GET /server-info {}", kms.get_user(&req));
    let hsm_instances = hsm_instance_statuses(&kms.hsm_runtime().instances);
    Ok(Json(ServerInfo {
        version: format!(
            "{} ({}-{FLAVOUR})",
            crate_version!(),
            openssl::version::version(),
        ),
        fips_mode: FIPS_MODE,
        hsm_instances,
        default_username: kms.params.default_username.clone(),
    }))
}

/// The HSM instances with their slots sorted by id.
pub(crate) fn hsm_instance_statuses(instances: &[HsmInstanceParams]) -> Vec<HsmInstanceStatus> {
    instances
        .iter()
        .map(|inst| {
            let mut slots: Vec<HsmSlotStatus> = inst
                .slot_passwords
                .iter()
                .map(|(&slot_id, pw)| HsmSlotStatus {
                    slot_id,
                    accessible: pw.is_some(),
                })
                .collect();
            slots.sort_unstable_by_key(|s| s.slot_id);
            HsmInstanceStatus {
                prefix: inst.prefix.clone(),
                model: inst.model.clone(),
                slots,
            }
        })
        .collect()
}

pub(crate) async fn cli_archive_download(req: HttpRequest, kms: Data<KMS>) -> Result<NamedFile> {
    info!("GET /download-cli {}", kms.get_user(&req));

    // Path to the actual file on disk you want to serve
    let path: PathBuf = PathBuf::from(CLI_ARCHIVE_FOLDER).join(CLI_ARCHIVE_FILE_NAME);

    // Open the file (returns io::Error -> converted into actix_web::Error via ?)
    let file = NamedFile::open(path)?;

    // Set Content-Disposition: attachment; filename="cli.zip"
    let cd = ContentDisposition {
        disposition: DispositionType::Attachment,
        parameters: vec![DispositionParam::Filename(String::from(
            CLI_ARCHIVE_FILE_NAME,
        ))],
    };

    Ok(file.set_content_disposition(cd))
}

pub(crate) async fn cli_archive_exists() -> HttpResponse {
    let path = PathBuf::from(CLI_ARCHIVE_FOLDER).join(CLI_ARCHIVE_FILE_NAME);
    let exists = tokio::fs::metadata(path).await.is_ok();

    // For HEAD, no body — return 200 or 404 with appropriate headers only.
    if exists {
        HttpResponse::Ok().finish()
    } else {
        HttpResponse::NotFound().finish()
    }
}

/// Parse a positive duration into seconds: bare seconds (`"90"`) or a number followed by
/// `s`, `m`, `h` or `d` (`"30s"`, `"5m"`, `"1h"`, `"2d"`). Surrounding whitespace is ignored.
///
/// Zero, signed, overflowing or otherwise malformed durations return `None`.
pub(crate) fn parse_duration_secs(raw: &str) -> Option<u64> {
    let value = raw.trim();
    let (number, multiplier) = [('s', 1), ('m', 60), ('h', 3_600), ('d', 86_400)]
        .into_iter()
        .find_map(|(unit, multiplier)| Some((value.strip_suffix(unit)?, multiplier)))
        .unwrap_or((value, 1));
    // `u64::from_str` accepts a leading `+`: only plain digits are a duration.
    if !number.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    number
        .parse::<u64>()
        .ok()?
        .checked_mul(multiplier)
        .filter(|secs| *secs > 0)
}

#[cfg(test)]
mod lint_cleanup_characterization_tests;

#[cfg(test)]
mod tests {
    use super::parse_duration_secs;

    #[test]
    fn duration_grammar() {
        for (input, expected) in [
            ("30", Some(30)),
            (" 30s ", Some(30)),
            ("5m", Some(300)),
            ("1h", Some(3_600)),
            ("2d", Some(172_800)),
            ("0", None),
            ("0s", None),
            ("-1", None),
            ("-5m", None),
            ("+5", None),
            ("", None),
            ("s", None),
            ("5w", None),
            ("1.5h", None),
            ("1é", None),
            ("é", None),
            ("18446744073709551615m", None),
            ("99999999999999999999999", None),
        ] {
            assert_eq!(parse_duration_secs(input), expected, "{input:?}");
        }
    }
}
