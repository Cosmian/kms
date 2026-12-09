//! The RSA certificate transport key on a real HSM: `hsm_transport_key` names an RSA certificate imported from a
//! PKCS#12, of which the HSM holds the public key. Second of two phases: the first one
//! (`provision_rsa_transport_key`, run by the vendor loader crate in its own process) loads the
//! public key in the HSM and writes the PKCS#12 in `HSM_TRANSPORT_KEY_DIR`.

use std::path::Path;

use cosmian_kms_client_utils::import_utils::build_private_key_from_der_bytes;
use cosmian_kms_interfaces::as_hsm_uid;
use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::{
    extra::tagging::VENDOR_ID_COSMIAN, kmip_types::KeyFormatType, requests::import_object_request,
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

const CERT_UID: &str = "tk_cert";

pub(super) async fn test_transport_key_certificate() -> KResult<()> {
    let dir = std::env::var("HSM_TRANSPORT_KEY_DIR")
        .map_err(|e| KmsError::Default(format!("HSM_TRANSPORT_KEY_DIR must be set: {e}")))?;
    let read = |name: &str| {
        let path = Path::new(&dir).join(name);
        std::fs::read(&path).map_err(|e| KmsError::Default(format!("{}: {e}", path.display())))
    };
    // built here, with the providers loaded: the PKCS#12 MAC needs PKCS12KDF
    crate::openssl_providers::init_openssl_providers_for_tests();
    let key = PKey::private_key_from_der(&read("tk.key.der")?)?;
    let cert = X509::from_der(&read("tk.crt.der")?)?;
    let p12 = Pkcs12::builder()
        .name("tk")
        .pkey(&key)
        .cert(&cert)
        .build2("")?
        .to_der()?;
    let owner = Uuid::new_v4().to_string();

    let mut conf = hsm_clap_config(&owner, None)?;
    conf.db.sqlite_path = get_tmp_sqlite_path();
    conf.hsm_transport_key = Some(CERT_UID.to_owned());
    let slot = conf.hsm.hsm_slot[0];
    let kms = test_kms_with_config(conf).await?;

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
    let uid = as_hsm_uid!(slot, String::from_utf8_lossy(&read("tk.aes.id")?));
    let data = b"transport key";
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
                KmsError::Default(format!("{uid} was not fetched through the transport key"))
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

    // without the transport key the HSM itself decrypts what the KMS encrypted locally: both hold
    // the same key
    let mut conf = hsm_clap_config(&owner, None)?;
    conf.db.sqlite_path = get_tmp_sqlite_path();
    let kms = test_kms_with_config(conf).await?;
    let in_hsm = symmetric_decrypt(&uid, &owner, &kms, &ciphertext).await;
    delete_key(&uid, &owner, &kms).await?;
    assert_eq!(in_hsm?, data);
    Ok(())
}
