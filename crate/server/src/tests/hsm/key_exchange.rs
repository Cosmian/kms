//! BPCE scenario 3 on a real HSM: `hsm_key_exchange_key` names an RSA certificate imported from a
//! PKCS#12, of which the HSM holds the public key. Second of two phases: the first one
//! (`provision_rsa_exchange_key`, run by the vendor loader crate in its own process) loads the
//! public key in the HSM and writes the PKCS#12 in `HSM_KX_DIR`. An AES exchange key without an
//! HSM copy, listed first as during a rotation, is skipped.

use std::path::Path;

use cosmian_kms_client_utils::import_utils::build_private_key_from_der_bytes;
use cosmian_kms_interfaces::as_hsm_uid;
use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::{
    extra::tagging::VENDOR_ID_COSMIAN,
    kmip_types::{CryptographicAlgorithm, KeyFormatType, UniqueIdentifier},
    requests::{import_object_request, symmetric_key_create_request},
};
use openssl::{pkcs12::Pkcs12, pkey::PKey, x509::X509};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{
    error::KmsError,
    middlewares::UserId,
    result::KResult,
    tests::{
        hsm::{
            EMPTY_TAGS, delete_key, hsm_clap_config,
            symmetric_dek::{symmetric_decrypt, symmetric_encrypt},
        },
        test_utils::{get_tmp_sqlite_path, test_kms_with_config},
    },
};

const CERT_UID: &str = "kx_cert";

pub(super) async fn test_key_exchange_certificate() -> KResult<()> {
    let dir = std::env::var("HSM_KX_DIR")
        .map_err(|e| KmsError::Default(format!("HSM_KX_DIR must be set: {e}")))?;
    let read = |name: &str| {
        let path = Path::new(&dir).join(name);
        std::fs::read(&path).map_err(|e| KmsError::Default(format!("{}: {e}", path.display())))
    };
    // built here, with the providers loaded: the PKCS#12 MAC needs PKCS12KDF
    crate::openssl_providers::init_openssl_providers_for_tests();
    let key = PKey::private_key_from_der(&read("kx.key.der")?)?;
    let cert = X509::from_der(&read("kx.crt.der")?)?;
    let p12 = Pkcs12::builder()
        .name("kx")
        .pkey(&key)
        .cert(&cert)
        .build2("")?
        .to_der()?;
    let owner = Uuid::new_v4().to_string();

    let mut conf = hsm_clap_config(&owner, None)?;
    conf.db.sqlite_path = get_tmp_sqlite_path();
    // a KMS key whose copy the HSM does not hold: `C_WrapKey` finds no such wrapping key
    let next = format!("kx_next_{}", Uuid::new_v4());
    conf.hsm_key_exchange_key = vec![next.clone(), CERT_UID.to_owned()];
    let slot = conf.hsm.hsm_slot[0];
    let kms = test_kms_with_config(conf).await?;
    let request = symmetric_key_create_request(
        VENDOR_ID_COSMIAN,
        Some(UniqueIdentifier::TextString(next)),
        256,
        CryptographicAlgorithm::AES,
        EMPTY_TAGS,
        false,
        None,
    )?;
    kms.create(request, &UserId::from(owner.as_str())).await?;

    let private_key = build_private_key_from_der_bytes(KeyFormatType::PKCS12, Zeroizing::new(p12));
    let request = import_object_request(
        VENDOR_ID_COSMIAN,
        Some(CERT_UID.to_owned()),
        private_key,
        None,
        false,
        false,
        EMPTY_TAGS,
    )?;
    kms.import(request, &UserId::from(owner.as_str())).await?;

    // sensitive but extractable, created by the first phase: the HSM wraps it under its copy of the
    // certificate key
    let uid = as_hsm_uid!(slot, String::from_utf8_lossy(&read("kx.aes.id")?));
    let data = b"scenario 3";
    let local = async {
        let ciphertext = symmetric_encrypt(&uid, &owner, &kms, data).await?;
        // the KMS opened the HSM answer and kept the clear key in its cache: the operation did not
        // run in the HSM, which holds the key as sensitive
        assert!(
            !kms.hsm_not_extractable.contains_key(&uid),
            "the HSM refused to wrap {uid}"
        );
        let stub = kms
            .database
            .retrieve_object_arc(&uid)
            .await?
            .ok_or_else(|| KmsError::ItemNotFound(uid.clone()))?;
        assert_eq!(stub.attributes().sensitive, Some(true));
        let cached = kms
            .database
            .unwrapped_cache()
            .peek(&uid, stub.object())
            .await?
            .ok_or_else(|| {
                KmsError::Default(format!("{uid} was not fetched through the exchange"))
            })?;
        assert_eq!(cached.key_block()?.key_bytes()?.len(), 32);
        assert_eq!(
            symmetric_decrypt(&uid, &owner, &kms, &ciphertext).await?,
            data
        );
        KResult::Ok(ciphertext)
    }
    .await;
    let ciphertext = match local {
        Ok(ciphertext) => ciphertext,
        Err(e) => {
            // the HSM key has no test prefix: do not leave it on the shared token
            delete_key(&uid, &owner, &kms).await?;
            return Err(e);
        }
    };
    drop(kms);

    // without the exchange key the HSM itself decrypts what the KMS encrypted locally: both hold
    // the same key
    let mut conf = hsm_clap_config(&owner, None)?;
    conf.db.sqlite_path = get_tmp_sqlite_path();
    let kms = test_kms_with_config(conf).await?;
    let in_hsm = symmetric_decrypt(&uid, &owner, &kms, &ciphertext).await;
    delete_key(&uid, &owner, &kms).await?;
    assert_eq!(in_hsm?, data);
    Ok(())
}
