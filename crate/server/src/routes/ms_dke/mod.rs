use std::default::Default;

use actix_web::{
    HttpRequest, HttpResponse, get, post,
    web::{Data, Json, Path},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use clap::crate_version;
use cosmian_kms_server_database::reexport::cosmian_kmip::{
    kmip_0::kmip_types::{HashingAlgorithm, PaddingMethod},
    kmip_2_1::{
        extra::tagging::{SYSTEM_TAG_PRIVATE_KEY, SYSTEM_TAG_PUBLIC_KEY},
        kmip_operations::Decrypt,
        kmip_types::{CryptographicAlgorithm, CryptographicParameters, UniqueIdentifier},
    },
};
use cosmian_logger::{info, trace};
use num_bigint_dig::BigInt;
use serde::{Deserialize, Serialize};
use time::{Duration, OffsetDateTime, macros::format_description};
use url::Url;

use crate::{
    core::KMS, kms_error, result::KResult, routes::utils::get_rsa_key_metadata_from_public_key,
};

#[derive(Serialize, Debug)]
pub enum KeyType {
    #[serde(rename = "RSA")]
    RSA,
}

#[derive(Deserialize, Serialize, Debug)]
pub enum Algorithm {
    /// The doc says the only supported value is 'RSA-OAEP-256'.
    #[serde(rename = "RSA-OAEP-256")]
    RsaOaep256,
    /// The example uses this value...
    #[serde(rename = "RS256")]
    Rs256,
}

#[derive(Serialize, Debug)]
pub struct DkePublicKey {
    /// The key type.
    /// The only supported value is 'RSA'.
    #[serde(rename = "kty")]
    key_type: KeyType,

    /// The public key modulus in base 64 format.
    #[serde(rename = "n")]
    modulus: String,

    /// The public key exponent in base 10 numeric format.
    #[serde(rename = "e")]
    exponent: u32,

    /// The supported algorithm that can be used to encrypt the data.
    /// The only supported value is 'RSA-OAEP-256'.
    #[serde(rename = "alg")]
    algorithm: Algorithm,

    /// The key ID.
    /// A URI that identifies the key that is in use for the key name.  The format is {URI}/{KeyName}/{KeyVersion-Guid}
    /// This URI will be called by the client to decrypt the data by appending /decrypt to the end.
    /// Ex. <https://hostname/KeyName/2BE4E378-1317-4D64-AC44-D75f638F7B29>
    #[serde(rename = "kid")]
    key_id: String,
}

#[derive(Serialize, Debug)]
pub struct DkePublicKeyCache {
    /// Gets the expiration.
    /// This member specifies the expiration date and time in format yyyy-MM-ddTHH:mm:ss -
    ///  after which a locally stored public key will expire and require a call to
    ///  the customer key store to obtain a newer version.
    #[serde(rename = "exp")]
    expiration: String,
}

#[derive(Serialize, Debug)]
pub struct KeyData {
    key: DkePublicKey,
    cache: DkePublicKeyCache,
}

#[get("/version")]
pub(crate) async fn version(req_http: HttpRequest, kms: Data<KMS>) -> KResult<Json<String>> {
    info!("GET /version {}", kms.get_user(&req_http));
    Ok(Json(crate_version!().to_owned()))
}

#[get("/{key_name}")]
pub(crate) async fn get_key(
    req_http: HttpRequest,
    path: Path<String>,
    kms: Data<KMS>,
) -> HttpResponse {
    let mut key_name = path.into_inner();
    if key_name.is_empty() {
        "dke_key".clone_into(&mut key_name);
    }
    match internal_get_key(&key_name, req_http, &kms).await {
        Ok(key_data) => {
            trace!(
                "GET KEY /{} {:?}",
                key_name,
                serde_json::to_string(&key_data)
            );
            HttpResponse::Ok().json(key_data)
        }
        Err(e) => HttpResponse::from_error(e),
    }
}

async fn internal_get_key(key_tag: &str, req_http: HttpRequest, kms: &KMS) -> KResult<KeyData> {
    let user = kms.get_user(&req_http);
    let dke_service_url = kms
        .params
        .ms_dke_service_url
        .as_ref()
        .ok_or_else(|| kms_error!("MS DKE: The MS DKE service URL is not configured"))?;
    let mut dke_service_url = Url::parse(dke_service_url)
        .map_err(|_e| kms_error!("MS DKE: Invalid MS DKE Service URL: {}", dke_service_url))?;
    let unique_identifier = UniqueIdentifier::TextString(
        serde_json::to_string(&[key_tag, SYSTEM_TAG_PUBLIC_KEY]).map_err(|e| kms_error!(e))?,
    );
    let key_id = unique_identifier.as_str().ok_or_else(|| {
        kms_error!(
            "MS DKE: The RSA public key does not have a text unique identifier. \
                             This is not supported"
        )
    })?;
    let (modulus, public_exponent) =
        get_rsa_key_metadata_from_public_key(kms, key_id, &user).await?;

    let mut existing_path = dke_service_url.path().to_owned();
    // remove the trailing / if any
    if existing_path.ends_with('/') {
        existing_path.pop();
    }
    dke_service_url.set_path(&format!("{existing_path}/{key_tag}/{key_id}"));
    Ok(KeyData {
        key: DkePublicKey {
            key_type: KeyType::RSA,
            modulus: STANDARD.encode(modulus.to_bytes_be().1),
            exponent: big_int_to_u32(&public_exponent),
            algorithm: Algorithm::Rs256,
            key_id: dke_service_url.to_string(),
        },
        cache: DkePublicKeyCache {
            expiration: {
                // make the key valid for one day
                let later = OffsetDateTime::now_utc() + Duration::days(1);

                later
                    .format(format_description!(
                        "[year]-[month]-[day]T[hour]:[minute]:[second]"
                    ))
                    .map_err(|e| kms_error!(e))?
            },
        },
    })
}

#[derive(Serialize, Debug)]
pub struct DecryptedData {
    /// The base 64 value of the decrypted bytes
    value: String,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct EncryptedData {
    /// The algorithm used to encrypt the data.
    /// Currently only RSA-OAEP-256 (or RS256 ?) is supported
    pub alg: Algorithm,
    /// The base 64 value of the encrypted bytes
    pub value: String,
}

#[post("/{key_name}/{key_id}/decrypt")]
pub(crate) async fn decrypt(
    req_http: HttpRequest,
    wrap_request: Json<EncryptedData>,
    path: Path<(String, String)>,
    kms: Data<KMS>,
) -> HttpResponse {
    let encrypted_data = wrap_request.into_inner();
    info!(
        "Encrypted Data: alg={:?} value_len={}",
        encrypted_data.alg,
        encrypted_data.value.len()
    );
    let (key_name, key_id) = path.into_inner();
    // let _key_id = key_id.into_inner();
    trace!("POST /{key_name}/{key_id}/Decrypt");
    match internal_decrypt(&key_name, encrypted_data, req_http, &kms).await {
        Ok(decrypted_data) => HttpResponse::Ok().json(decrypted_data),
        Err(e) => HttpResponse::from_error(e),
    }
}

async fn internal_decrypt(
    key_tag: &str,
    encrypted_data: EncryptedData,
    req_http: HttpRequest,
    kms: &KMS,
) -> KResult<DecryptedData> {
    let user = kms.get_user(&req_http);
    let decrypt_request = Decrypt {
        unique_identifier: Some(UniqueIdentifier::TextString(
            serde_json::to_string(&[key_tag, SYSTEM_TAG_PRIVATE_KEY]).map_err(|e| kms_error!(e))?,
        )),
        data: Some(STANDARD.decode(&encrypted_data.value)?),
        cryptographic_parameters: Some(CryptographicParameters {
            cryptographic_algorithm: Some(CryptographicAlgorithm::RSA),
            padding_method: Some(PaddingMethod::OAEP),
            hashing_algorithm: Some(HashingAlgorithm::SHA256),
            ..CryptographicParameters::default()
        }),
        ..Decrypt::default()
    };
    let response = kms.decrypt(decrypt_request, &user).await?;
    Ok(DecryptedData {
        value: STANDARD.encode(
            response
                .data
                .ok_or_else(|| kms_error!("The response does not contain the decrypted data"))?,
        ),
    })
}

fn big_int_to_u32(bu: &BigInt) -> u32 {
    let (_, bytes) = bu.to_bytes_be();
    // keep the 4 least significant bytes, big-endian
    bytes
        .iter()
        .rev()
        .take(4)
        .rev()
        .fold(0_u32, |acc, byte| (acc << 8) | u32::from(*byte))
}

#[cfg(test)]
mod tests {
    use num_bigint_dig::BigInt;
    use time::{
        OffsetDateTime, format_description::well_known::Rfc3339, macros::format_description,
    };

    use crate::routes::ms_dke::big_int_to_u32;

    #[test]
    fn test_big_uint() {
        let bu = BigInt::from(12_u8);
        assert_eq!(1, bu.to_bytes_be().1.len());
        assert_eq!(12, big_int_to_u32(&bu));

        let bu = BigInt::from(1_u32 << 31);
        assert_eq!(4, bu.to_bytes_be().1.len());
        assert_eq!(1_u32 << 31, big_int_to_u32(&bu));

        let bu = BigInt::from(1_u64 << 32);
        assert_eq!(5, bu.to_bytes_be().1.len());
        assert_eq!(0, big_int_to_u32(&bu));
    }

    #[test]
    fn test_date_format() {
        let date_time = OffsetDateTime::parse("2020-11-21T21:15:55Z", &Rfc3339).unwrap();
        assert_eq!(
            "2020-11-21T21:15:55",
            date_time
                .format(format_description!(
                    "[year]-[month]-[day]T[hour]:[minute]:[second]"
                ))
                .unwrap()
        );
    }
}

#[cfg(test)]
mod disabled_key_tests {
    //! Issue #1363: the DKE decrypt proxy refuses a key disabled by the kill-switch.

    use actix_web::test::TestRequest;
    use base64::{Engine, engine::general_purpose::STANDARD};
    use cosmian_kms_server_database::reexport::cosmian_kmip::{
        kmip_0::kmip_types::{ErrorReason, HashingAlgorithm, PaddingMethod},
        kmip_2_1::{
            extra::tagging::{SYSTEM_TAG_PUBLIC_KEY, VENDOR_ID_COSMIAN},
            kmip_operations::Encrypt,
            kmip_types::{CryptographicAlgorithm, CryptographicParameters, UniqueIdentifier},
            requests::create_rsa_key_pair_request,
        },
    };

    use super::{Algorithm, EncryptedData, internal_decrypt};
    use crate::{
        core::operations::disable_key::{KeyDisableRequest, set_keys_disabled},
        error::KmsError,
        middlewares::UserId,
        result::KResult,
        tests::test_utils::test_kms,
    };

    #[tokio::test]
    #[expect(clippy::panic_in_result_fn, reason = "test assertions")]
    async fn disabled_key_is_refused_until_enabled() -> KResult<()> {
        let kms = test_kms().await?;
        let user = UserId::from(kms.params.default_username.as_str());
        kms.create_key_pair(
            create_rsa_key_pair_request(
                VENDOR_ID_COSMIAN,
                None,
                ["dke_disable"],
                2048,
                false,
                None,
            )
            .map_err(|e| KmsError::InvalidRequest(e.to_string()))?,
            &user,
        )
        .await?;
        let encrypted = kms
            .encrypt(
                Encrypt {
                    unique_identifier: Some(UniqueIdentifier::TextString(serde_json::to_string(
                        &["dke_disable", SYSTEM_TAG_PUBLIC_KEY],
                    )?)),
                    cryptographic_parameters: Some(CryptographicParameters {
                        cryptographic_algorithm: Some(CryptographicAlgorithm::RSA),
                        padding_method: Some(PaddingMethod::OAEP),
                        hashing_algorithm: Some(HashingAlgorithm::SHA256),
                        ..CryptographicParameters::default()
                    }),
                    data: Some(b"dke secret".to_vec().into()),
                    ..Encrypt::default()
                },
                &user,
            )
            .await?
            .data
            .expect("ciphertext");
        let ciphertext = || EncryptedData {
            alg: Algorithm::RsaOaep256,
            value: STANDARD.encode(&encrypted),
        };
        let decrypt = || {
            internal_decrypt(
                "dke_disable",
                ciphertext(),
                TestRequest::default().to_http_request(),
                &kms,
            )
        };
        let toggle = |disabled| {
            set_keys_disabled(
                &kms,
                KeyDisableRequest {
                    unique_identifier: None,
                    tags: Some(vec!["dke_disable".to_owned()]),
                },
                disabled,
                &user,
            )
        };

        assert_eq!(STANDARD.decode(decrypt().await?.value)?, b"dke secret");
        toggle(true).await?;
        let refused = decrypt().await;
        assert!(
            matches!(
                refused,
                Err(KmsError::Kmip21Error(
                    ErrorReason::Wrong_Key_Lifecycle_State,
                    _
                ))
            ),
            "a disabled key must not decrypt: {refused:?}"
        );
        toggle(false).await?;
        assert_eq!(STANDARD.decode(decrypt().await?.value)?, b"dke secret");
        Ok(())
    }
}

#[cfg(test)]
mod characterization_tests {
    //! Characterization of `big_int_to_u32` at BASE.

    use num_bigint_dig::BigInt;

    use super::big_int_to_u32;

    #[test]
    fn characterization_big_int_to_u32_table() {
        for (label, bu, expected) in [
            ("zero", BigInt::from(0_u8), 0_u32),
            ("one", BigInt::from(1_u8), 1),
            ("65537", BigInt::from(65_537_u32), 65_537),
            ("0x01020304", BigInt::from(0x0102_0304_u32), 16_909_060),
            ("max_u32", BigInt::from(u32::MAX), 4_294_967_295),
            ("0x1_0000_0001", BigInt::from(0x1_0000_0001_u64), 1),
            ("0x0102030405", BigInt::from(0x01_0203_0405_u64), 33_752_069),
            (
                "0xAABBCCDDEEFF",
                BigInt::from(0xAABB_CCDD_EEFF_u64),
                3_437_096_703,
            ),
            ("neg_12", BigInt::from(-12_i32), 12),
            (
                "neg_0x0102030405",
                BigInt::from(-0x01_0203_0405_i64),
                33_752_069,
            ),
            ("256", BigInt::from(256_u32), 256),
            ("0x010000", BigInt::from(0x01_0000_u32), 65_536),
        ] {
            assert_eq!(big_int_to_u32(&bu), expected, "{label}");
        }
    }
}
